//! egui/eframe front end for the macsandbox launcher (milestone M3).
//!
//! The UI is deliberately thin: every rule (defaults, validation, free-space and
//! CPU budgets, layout folders, sandbox names, consent and download state) lives
//! in [`crate::model`], persistence lives in [`crate::settings`], and host probes
//! and OS actions live in [`crate::sys`]. This module only draws the first-run
//! wizard, the launcher tabs and the dialogs, and applies user actions.

use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Color32, CornerRadius, Layout, Margin, RichText, Stroke};

use macsandbox_policy::{Capability, Policy};

use crate::model::{self, BudgetUsage, DiskSpaceLevel, Limits, Settings, WizardStep};
use crate::settings::ConfigStore;
use crate::sys;

// ---------------------------------------------------------------------------
// Palette (egui dark theme with a calm blue accent)
// ---------------------------------------------------------------------------

const BG: Color32 = Color32::from_rgb(16, 18, 22);
const PANEL_BG: Color32 = Color32::from_rgb(21, 24, 29);
const CARD_BG: Color32 = Color32::from_rgb(27, 31, 38);
const CARD_STROKE: Color32 = Color32::from_rgb(44, 50, 61);
const TEXT: Color32 = Color32::from_rgb(236, 240, 248);
const MUTED: Color32 = Color32::from_rgb(150, 158, 172);
const ACCENT: Color32 = Color32::from_rgb(104, 162, 255);
const ACCENT_TEXT: Color32 = Color32::from_rgb(8, 12, 20);
const OK: Color32 = Color32::from_rgb(112, 200, 142);
const WARN: Color32 = Color32::from_rgb(240, 192, 96);
const ERR: Color32 = Color32::from_rgb(246, 118, 118);
const DANGER_FILL: Color32 = Color32::from_rgb(190, 58, 58);

const TOAST_DURATION: Duration = Duration::from_secs(6);
const USAGE_POLL_INTERVAL: Duration = Duration::from_millis(120);

// ---------------------------------------------------------------------------
// Small UI state types
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Screen {
    Setup,
    Launcher,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MainTab {
    Sandboxes,
    Storage,
    Download,
    Sandbox,
    About,
}

impl MainTab {
    const ALL: [Self; 5] = [
        Self::Sandboxes,
        Self::Storage,
        Self::Download,
        Self::Sandbox,
        Self::About,
    ];

    fn title(self) -> &'static str {
        match self {
            Self::Sandboxes => "Sandboxes",
            Self::Storage => "Storage & caches",
            Self::Download => "Download",
            Self::Sandbox => "Sandbox rules",
            Self::About => "About",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WizardAction {
    Next,
    Back,
    Cancel,
}

/// Working copy of the settings while the setup pages are open.
struct WizardState {
    step: WizardStep,
    draft: Settings,
    root_input: String,
    consent_checked: bool,
    /// True when setup was already completed, so the wizard can be cancelled.
    reopen: bool,
    finish_error: Option<String>,
    persist_error: Option<String>,
}

impl WizardState {
    fn new(settings: &Settings) -> Self {
        Self {
            step: WizardStep::Welcome,
            draft: settings.clone(),
            root_input: settings.data_root.display().to_string(),
            consent_checked: settings
                .consent
                .as_ref()
                .is_some_and(model::ConsentRecord::is_current),
            reopen: settings.setup_completed,
            finish_error: None,
            persist_error: None,
        }
    }
}

/// Result of asking the free-space worker about the currently chosen data folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FreeSpaceState {
    /// The path is not absolute, so there is no drive to probe yet.
    NotApplicable,
    /// The worker is still measuring; do not treat the space as sufficient.
    Probing,
    /// The worker finished. `None` means the drive could not be matched.
    Ready(Option<u64>),
}

/// Asynchronous free-space probe. Enumerating disks can take close to a second
/// on Windows, so a background worker answers requests and the UI keeps
/// repainting while it waits instead of freezing a frame.
struct FreeSpaceProbe {
    requests: mpsc::Sender<PathBuf>,
    results: Receiver<(PathBuf, Option<u64>)>,
    requested: Option<PathBuf>,
    result: Option<Option<u64>>,
}

impl FreeSpaceProbe {
    fn spawn() -> Self {
        let (requests, request_rx) = mpsc::channel::<PathBuf>();
        let (result_tx, results) = mpsc::channel::<(PathBuf, Option<u64>)>();
        std::thread::spawn(move || {
            while let Ok(path) = request_rx.recv() {
                let free = sys::available_space_for(&path);
                if result_tx.send((path, free)).is_err() {
                    break;
                }
            }
        });
        Self {
            requests,
            results,
            requested: None,
            result: None,
        }
    }

    /// Asks the worker about `path` unless that is already the current request.
    fn request(&mut self, path: &std::path::Path) {
        if self.requested.as_deref() == Some(path) {
            return;
        }
        self.requested = Some(path.to_path_buf());
        self.result = None;
        if path.is_absolute() {
            let _ = self.requests.send(path.to_path_buf());
        }
    }

    /// Requests a fresh measurement for `path` (used by "Recheck free space").
    fn refresh(&mut self, path: &std::path::Path) {
        self.requested = None;
        self.result = None;
        self.request(path);
    }

    /// Collects finished measurements; results for stale paths are dropped.
    fn poll(&mut self) {
        while let Ok((path, free)) = self.results.try_recv() {
            if self.requested.as_deref() == Some(path.as_path()) {
                self.result = Some(free);
            }
        }
    }

    fn state(&self, path: &std::path::Path) -> FreeSpaceState {
        if !path.is_absolute() {
            return FreeSpaceState::NotApplicable;
        }
        if self.requested.as_deref() == Some(path)
            && let Some(free) = self.result
        {
            return FreeSpaceState::Ready(free);
        }
        FreeSpaceState::Probing
    }

    fn pending(&self) -> bool {
        self.requested
            .as_deref()
            .is_some_and(|path| path.is_absolute() && self.result.is_none())
    }
}

/// Free bytes for validation: only a finished measurement counts.
fn ready_free_bytes(state: FreeSpaceState) -> Option<u64> {
    match state {
        FreeSpaceState::Ready(free) => free,
        FreeSpaceState::NotApplicable | FreeSpaceState::Probing => None,
    }
}

/// Background directory-size scan for the usage bars.
#[derive(Default)]
struct UsageScanState {
    rx: Option<Receiver<Vec<BudgetUsage>>>,
    usage: Option<Vec<BudgetUsage>>,
    dirty: bool,
}

/// Input state for the shared-folder editor in the Sandbox rules UI.
struct RulesEditorState {
    path_input: String,
    name_input: String,
    read_only: bool,
    error: Option<String>,
}

impl Default for RulesEditorState {
    fn default() -> Self {
        Self {
            path_input: String::new(),
            name_input: String::new(),
            read_only: true,
            error: None,
        }
    }
}

/// State of the sandbox list dialogs.
#[derive(Default)]
struct SandboxUiState {
    new_open: bool,
    new_name: String,
    new_error: Option<String>,
    new_focus_pending: bool,
    delete_target: Option<String>,
}

/// Transient status message shown in the launcher's status bar.
struct Toast {
    text: String,
    error: bool,
    created: Instant,
}

impl Toast {
    fn ok(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            error: false,
            created: Instant::now(),
        }
    }

    fn error(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            error: true,
            created: Instant::now(),
        }
    }
}

// ---------------------------------------------------------------------------
// Application
// ---------------------------------------------------------------------------

pub struct LauncherApp {
    store: ConfigStore,
    physical_cores: u32,
    settings: Settings,
    screen: Screen,
    wizard: WizardState,
    tab: MainTab,
    usage: UsageScanState,
    sandbox_ui: SandboxUiState,
    rules_editor: RulesEditorState,
    sandboxes: Vec<model::Sandbox>,
    free: FreeSpaceProbe,
    toast: Option<Toast>,
    startup_warning: Option<String>,
}

impl LauncherApp {
    /// Builds the app for the real user configuration and this host's core count.
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        Self::with_store(cc, ConfigStore::user_default(), sys::physical_cores())
    }

    /// Builds the app around an injected configuration store and core count
    /// (used by `new` and useful for tests without touching the real config).
    pub fn with_store(
        cc: &eframe::CreationContext<'_>,
        store: ConfigStore,
        physical_cores: u32,
    ) -> Self {
        apply_theme(&cc.egui_ctx);
        Self::build(store, physical_cores)
    }

    fn build(store: ConfigStore, physical_cores: u32) -> Self {
        let physical_cores = physical_cores.max(1);
        let default_root = crate::settings::host_default_data_root();
        let fallback = Settings::fresh(default_root.clone(), physical_cores);
        let (loaded, startup_warning) = store.load_or_default(fallback);
        let settings = loaded.sanitized_for(physical_cores, &default_root);
        let screen = if settings.setup_completed {
            Screen::Launcher
        } else {
            Screen::Setup
        };
        let wizard = WizardState::new(&settings);
        let mut app = Self {
            store,
            physical_cores,
            settings,
            screen,
            wizard,
            tab: MainTab::Sandboxes,
            usage: UsageScanState::default(),
            sandbox_ui: SandboxUiState::default(),
            rules_editor: RulesEditorState::default(),
            sandboxes: Vec::new(),
            free: FreeSpaceProbe::spawn(),
            toast: None,
            startup_warning,
        };
        if app.screen == Screen::Launcher {
            app.sandboxes = model::list_sandboxes(&app.settings.data_root);
            app.free.request(&app.settings.data_root);
            app.start_usage_scan();
        }
        app
    }

    // ----- shared state helpers ------------------------------------------------

    fn set_toast(&mut self, text: impl Into<String>) {
        self.toast = Some(Toast::ok(text));
    }

    fn set_toast_error(&mut self, text: impl Into<String>) {
        self.toast = Some(Toast::error(text));
    }

    fn expire_toast(&mut self, ctx: &egui::Context) {
        if let Some(toast) = &self.toast {
            let elapsed = toast.created.elapsed();
            if elapsed >= TOAST_DURATION {
                self.toast = None;
            } else {
                ctx.request_repaint_after(TOAST_DURATION - elapsed);
            }
        }
    }

    fn start_usage_scan(&mut self) {
        self.usage.dirty = true;
        if self.usage.rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let root = self.settings.data_root.clone();
        let limits = self.settings.limits.clone();
        std::thread::spawn(move || {
            let usage = model::scan_usage(&root, &limits);
            let _ = tx.send(usage);
        });
        self.usage.rx = Some(rx);
        self.usage.dirty = false;
    }

    fn poll_usage(&mut self) {
        let result = match self.usage.rx.as_ref().map(|rx| rx.try_recv()) {
            Some(Ok(usage)) => Some(Some(usage)),
            Some(Err(TryRecvError::Disconnected)) => Some(None),
            Some(Err(TryRecvError::Empty)) | None => None,
        };
        let Some(result) = result else {
            return;
        };
        self.usage.rx = None;
        // A newer scan was requested while this one was running: discard and rescan.
        if self.usage.dirty {
            self.start_usage_scan();
            return;
        }
        if let Some(usage) = result {
            self.usage.usage = Some(usage);
        }
    }

    fn open_storage_folder(&mut self) {
        let path = self.settings.data_root.clone();
        match sys::open_folder(&path) {
            Ok(()) => self.set_toast(format!("Opened {} in the file manager.", path.display())),
            Err(err) => self.set_toast_error(err),
        }
    }

    fn enter_launcher(&mut self, message: Option<String>, error: bool) {
        self.screen = Screen::Launcher;
        self.wizard = WizardState::new(&self.settings);
        self.sandboxes = model::list_sandboxes(&self.settings.data_root);
        self.sandbox_ui = SandboxUiState::default();
        self.free.refresh(&self.settings.data_root);
        self.usage = UsageScanState::default();
        self.start_usage_scan();
        if let Some(text) = message {
            self.toast = Some(if error {
                Toast::error(text)
            } else {
                Toast::ok(text)
            });
        }
    }

    // ----- wizard logic --------------------------------------------------------

    fn sync_wizard_draft(&mut self) {
        let path = model::normalize_path_input(&self.wizard.root_input);
        self.free.request(&path);
        self.wizard.draft.data_root = path;
    }

    /// Everything that must be fixed before leaving `step` via "Next"/"Finish".
    fn wizard_blocking_errors(&self, step: WizardStep) -> Vec<String> {
        let draft = &self.wizard.draft;
        let state = self.free.state(&draft.data_root);
        let free = ready_free_bytes(state);
        let probing = (state == FreeSpaceState::Probing)
            .then_some("Checking free space on the selected drive...".to_owned());
        match step {
            WizardStep::Storage => {
                let mut errors = model::validate_step(step, draft, self.physical_cores, free);
                errors.extend(probing);
                errors
            }
            WizardStep::Caches | WizardStep::Sandbox => {
                model::validate_step(step, draft, self.physical_cores, free)
            }
            WizardStep::Finish => {
                let mut errors =
                    model::validate_step(WizardStep::Storage, draft, self.physical_cores, free);
                errors.extend(probing);
                errors.extend(model::validate_step(
                    WizardStep::Caches,
                    draft,
                    self.physical_cores,
                    free,
                ));
                errors.extend(model::validate_step(
                    WizardStep::Sandbox,
                    draft,
                    self.physical_cores,
                    free,
                ));
                errors
            }
            WizardStep::Welcome | WizardStep::Download => Vec::new(),
        }
    }

    fn apply_wizard_action(&mut self, action: WizardAction) {
        match action {
            WizardAction::Next => {
                if self.wizard.step == WizardStep::Finish {
                    self.finish_setup();
                } else if let Some(next) = self.wizard.step.next() {
                    self.wizard.step = next;
                    self.wizard.finish_error = None;
                }
            }
            WizardAction::Back => {
                if let Some(prev) = self.wizard.step.prev() {
                    self.wizard.step = prev;
                    self.wizard.finish_error = None;
                }
            }
            WizardAction::Cancel => self.return_to_launcher(),
        }
    }

    fn return_to_launcher(&mut self) {
        self.wizard = WizardState::new(&self.settings);
        self.screen = Screen::Launcher;
        self.sandboxes = model::list_sandboxes(&self.settings.data_root);
        self.free.request(&self.settings.data_root);
    }

    fn finish_setup(&mut self) {
        self.wizard.finish_error = None;
        let now = sys::now_unix();
        let mut draft = self.wizard.draft.clone();
        let path = model::normalize_path_input(&self.wizard.root_input);
        self.free.request(&path);
        draft.data_root = path;
        let state = self.free.state(&draft.data_root);
        let free = ready_free_bytes(state);
        model::apply_consent_choice(&mut draft, self.wizard.consent_checked, now);

        let mut errors =
            model::validate_step(WizardStep::Storage, &draft, self.physical_cores, free);
        errors.extend(model::validate_step(
            WizardStep::Caches,
            &draft,
            self.physical_cores,
            free,
        ));
        errors.extend(model::validate_step(
            WizardStep::Sandbox,
            &draft,
            self.physical_cores,
            free,
        ));
        if state == FreeSpaceState::Probing {
            self.wizard.draft.data_root = draft.data_root;
            self.wizard.finish_error = Some(
                "Still checking free space on the selected drive. Try again in a moment."
                    .to_owned(),
            );
            return;
        }
        if !errors.is_empty() {
            self.wizard.draft.data_root = draft.data_root;
            self.wizard.finish_error = Some(errors.join(" "));
            return;
        }

        let reopen = self.wizard.reopen;
        if !reopen {
            // First-run setup always lands on the sandbox list; saving settings
            // from the launcher keeps the tab the user came from.
            self.tab = MainTab::Sandboxes;
        }
        draft.schema_version = model::SCHEMA_VERSION;
        draft.setup_completed = true;
        draft.setup_completed_at_unix = if reopen {
            self.settings.setup_completed_at_unix.or(Some(now))
        } else {
            Some(now)
        };

        if let Err(err) = model::ensure_data_root(&draft.data_root) {
            self.wizard.finish_error = Some(err);
            return;
        }
        if let Err(err) = self.store.save(&draft) {
            self.wizard.finish_error = Some(format!(
                "Could not save settings to {}: {err}",
                self.store.path().display()
            ));
            return;
        }
        self.settings = draft;
        let message = if reopen {
            "Settings saved.".to_owned()
        } else {
            "Setup complete. macsandbox is ready.".to_owned()
        };
        self.enter_launcher(Some(message), false);
    }

    fn open_wizard(&mut self, step: WizardStep) {
        let mut wizard = WizardState::new(&self.settings);
        wizard.step = step;
        self.wizard = wizard;
        self.screen = Screen::Setup;
        self.free.request(&self.wizard.draft.data_root);
    }

    // ----- wizard rendering ----------------------------------------------------

    fn show_wizard(&mut self, ui: &mut egui::Ui) {
        let step = self.wizard.step;
        self.sync_wizard_draft();
        let step_errors = self.wizard_blocking_errors(step);

        egui::Panel::top("wizard_top")
            .frame(panel_frame())
            .show(ui, |ui| self.wizard_top(ui, step));
        let mut action = None;
        egui::Panel::bottom("wizard_bottom")
            .frame(panel_frame())
            .show(ui, |ui| {
                action = self.wizard_bottom(ui, step, &step_errors);
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG).inner_margin(Margin::same(24)))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(("wizard_scroll", step.index()))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            ui.set_max_width(ui.available_width().min(920.0));
                            self.startup_warning_banner(ui);
                            self.wizard_step_ui(ui, step, &step_errors);
                        });
                    });
            });

        if let Some(action) = action {
            self.apply_wizard_action(action);
        }
    }

    fn startup_warning_banner(&mut self, ui: &mut egui::Ui) {
        let Some(warning) = self.startup_warning.clone() else {
            return;
        };
        let mut dismiss = false;
        egui::Frame::new()
            .fill(translucent(WARN, 24))
            .stroke(Stroke::new(1.0, translucent(WARN, 150)))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(12, 9))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Settings warning:").strong().color(WARN));
                    ui.label(RichText::new(warning.as_str()).color(WARN));
                    if ui.small_button("Dismiss").clicked() {
                        dismiss = true;
                    }
                });
            });
        if dismiss {
            self.startup_warning = None;
        }
        ui.add_space(10.0);
    }

    fn wizard_top(&mut self, ui: &mut egui::Ui, step: WizardStep) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("macsandbox")
                    .size(18.0)
                    .strong()
                    .color(ACCENT),
            );
            ui.label(RichText::new("Setup").size(14.0).color(MUTED));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new("Milestone M3 - no network requests are made")
                        .size(12.0)
                        .color(MUTED),
                );
            });
        });
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            for (index, entry) in WizardStep::ALL.iter().enumerate() {
                if index > 0 {
                    ui.label(RichText::new(">").color(Color32::from_rgb(86, 94, 108)));
                }
                let color = if *entry == step {
                    ACCENT
                } else if entry.index() < step.index() {
                    OK
                } else {
                    MUTED
                };
                let mut text = RichText::new(format!("{}. {}", index + 1, entry.title()))
                    .size(13.0)
                    .color(color);
                if *entry == step {
                    text = text.strong();
                }
                ui.label(text);
            }
        });
    }

    fn wizard_bottom(
        &mut self,
        ui: &mut egui::Ui,
        step: WizardStep,
        errors: &[String],
    ) -> Option<WizardAction> {
        let mut action = None;
        ui.horizontal(|ui| {
            if self.wizard.reopen {
                if ui
                    .add(egui::Button::new("Cancel").min_size(egui::vec2(88.0, 32.0)))
                    .clicked()
                {
                    action = Some(WizardAction::Cancel);
                }
                ui.label(
                    RichText::new("Changes are applied when you finish.")
                        .small()
                        .color(MUTED),
                );
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let next_label = match (step, self.wizard.reopen) {
                    (WizardStep::Finish, true) => "Save & return",
                    (WizardStep::Finish, false) => "Finish",
                    _ => "Next >",
                };
                let next_enabled = errors.is_empty();
                if primary_button(ui, next_label, next_enabled).clicked() && next_enabled {
                    action = Some(WizardAction::Next);
                }
                if step.prev().is_some()
                    && ui
                        .add(egui::Button::new("Back").min_size(egui::vec2(88.0, 32.0)))
                        .clicked()
                {
                    action = Some(WizardAction::Back);
                }
                if !errors.is_empty() {
                    ui.label(
                        RichText::new("Fix the highlighted problems to continue.")
                            .small()
                            .color(WARN),
                    );
                }
            });
        });
        action
    }

    fn wizard_step_ui(&mut self, ui: &mut egui::Ui, step: WizardStep, errors: &[String]) {
        match step {
            WizardStep::Welcome => self.wizard_welcome(ui),
            WizardStep::Storage => self.wizard_storage(ui),
            WizardStep::Caches => {
                for err in errors {
                    banner(ui, ERR, "Invalid setting", err);
                    ui.add_space(6.0);
                }
                self.wizard_caches(ui);
            }
            WizardStep::Sandbox => {
                for err in errors {
                    banner(ui, ERR, "Invalid sandbox rule", err);
                    ui.add_space(6.0);
                }
                self.wizard_sandbox(ui);
            }
            WizardStep::Download => self.wizard_download(ui),
            WizardStep::Finish => {
                for err in errors {
                    banner(ui, ERR, "Cannot finish yet", err);
                    ui.add_space(6.0);
                }
                self.wizard_finish(ui);
            }
        }
    }

    fn wizard_welcome(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Welcome to macsandbox");
        subtitle(
            ui,
            "A user-mode macOS sandbox for Windows (first) and Linux - no VM required.",
        );
        ui.add_space(6.0);

        card(ui, |ui| {
            card_title(ui, "What setup will configure");
            bullet(
                ui,
                "Storage: the data folder plus the disk budget for the read-only macOS base system, downloads, per-sandbox data and caches.",
            );
            bullet(
                ui,
                "Caches and CPU: size limits for downloads, AOT code, shaders, the JIT disk cache and logs, and how many host cores guest threads and JIT workers may share.",
            );
            bullet(
                ui,
                "Sandbox rules: what guest programs may use on this computer - internet and Wi-Fi (allowed by default), clipboard, shared folders, audio, USB, camera, notifications and GPU.",
            );
            bullet(
                ui,
                "Download macOS: your explicit consent before anything is ever fetched from Apple. macsandbox never ships macOS images.",
            );
        });
        ui.add_space(10.0);

        card(ui, |ui| {
            card_title(ui, "How a sandbox works");
            bullet(
                ui,
                r"A sandbox is one virtual Mac userland: the read-only base system in system\ plus its own writable data folder under sandboxes\<name>\. Sandboxes do not share writable data.",
            );
        });
        ui.add_space(10.0);

        card(ui, |ui| {
            card_title(ui, "Good to know");
            bullet(
                ui,
                "Apple's license agreement limits macOS to Apple-branded hardware, so macsandbox is meant for Apple-branded hardware.",
            );
            bullet(
                ui,
                "This launcher makes no network requests in this milestone.",
            );
            bullet(
                ui,
                &format!(
                    "Settings are stored in {} so the data folder can be moved later.",
                    self.store.path().display()
                ),
            );
        });
    }

    fn wizard_storage(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Storage & disk");
        subtitle(
            ui,
            "Choose where macsandbox keeps the macOS base system, downloads, sandboxes and caches.",
        );
        ui.add_space(6.0);

        let root_path = self.wizard.draft.data_root.clone();
        let host_default = crate::settings::host_default_data_root();
        let root_error = model::validate_data_root(&root_path).err();
        let free_state = self.free.state(&root_path);
        let advice = model::disk_space_advice(ready_free_bytes(free_state));
        let mut recheck = false;

        card(ui, |ui| {
            card_title(ui, "Data folder");
            ui.label("All sandbox data lives under this folder. It can be on any drive with enough free space.");
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let button_width = if sys::NATIVE_DIALOG_AVAILABLE {
                    108.0
                } else {
                    0.0
                };
                let edit_width = (ui.available_width() - button_width).max(220.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.wizard.root_input)
                        .desired_width(edit_width)
                        .hint_text(r"D:\macos\storage"),
                );
                if sys::NATIVE_DIALOG_AVAILABLE
                    && ui
                        .add(egui::Button::new("Browse...").min_size(egui::vec2(100.0, 26.0)))
                        .clicked()
                {
                    let typed = model::normalize_path_input(&self.wizard.root_input);
                    let start = if typed.as_os_str().is_empty() {
                        host_default.clone()
                    } else {
                        typed
                    };
                    if let Some(picked) =
                        sys::pick_folder(&start, "Choose the macsandbox data folder")
                    {
                        self.wizard.root_input = picked.display().to_string();
                    }
                }
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("Default on this PC: {}", host_default.display()))
                        .small()
                        .color(MUTED),
                );
                if ui.small_button("Use default location").clicked() {
                    self.wizard.root_input = host_default.display().to_string();
                }
            });
            ui.add_space(6.0);
            if let Some(err) = &root_error {
                banner(ui, ERR, "Invalid folder", err);
            } else {
                if free_state == FreeSpaceState::Probing {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            RichText::new("Checking free space on the selected drive...")
                                .color(MUTED),
                        );
                    });
                } else {
                    let title = match advice.level {
                        DiskSpaceLevel::Ok | DiskSpaceLevel::Unknown => "Disk space",
                        DiskSpaceLevel::Warning => "Low disk space",
                        DiskSpaceLevel::Critical => "Not enough free space",
                    };
                    banner(ui, advice_color(advice.level), title, &advice.message);
                }
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let recheck_button = egui::Button::new("Recheck free space").small();
                    if ui
                        .add_enabled(free_state != FreeSpaceState::Probing, recheck_button)
                        .clicked()
                    {
                        recheck = true;
                    }
                    ui.label(
                        RichText::new(
                            "macsandbox recommends 64 GiB free for installing macOS and pauses below 5 GiB.",
                        )
                        .small()
                        .color(MUTED),
                    );
                });
            }
        });
        if recheck {
            let path = model::normalize_path_input(&self.wizard.root_input);
            self.free.refresh(&path);
        }
        ui.add_space(10.0);

        card(ui, |ui| {
            card_title(ui, "Folder layout");
            ui.label(
                RichText::new(format!("Created inside {}", root_path.display()))
                    .small()
                    .color(MUTED),
            );
            ui.add_space(6.0);
            egui::Grid::new("wizard_layout_grid")
                .num_columns(3)
                .spacing([18.0, 6.0])
                .striped(true)
                .show(ui, |ui| {
                    ui.label(RichText::new("Folder").small().color(MUTED));
                    ui.label(RichText::new("Purpose").small().color(MUTED));
                    ui.label(RichText::new("Status").small().color(MUTED));
                    ui.end_row();
                    for entry in &model::LAYOUT {
                        ui.label(RichText::new(entry.relative).monospace().color(ACCENT));
                        ui.label(entry.purpose);
                        let exists = root_path.is_absolute()
                            && model::layout_path(&root_path, entry).is_dir();
                        if exists {
                            ui.label(RichText::new("exists").small().color(OK));
                        } else {
                            ui.label(RichText::new("will be created").small().color(MUTED));
                        }
                        ui.end_row();
                    }
                });
        });
        ui.add_space(10.0);

        card(ui, |ui| {
            card_title(ui, "Per-sandbox data limit");
            ui.label(
                RichText::new(
                    r"Maximum writable data one sandbox may use under sandboxes\<name>\. Default 64 GiB.",
                )
                .small()
                .color(MUTED),
            );
            ui.add_space(6.0);
            let gib_range = gib_range(&model::SANDBOX_MAX_MIB_RANGE);
            let mut gib = gib_from_mib(self.wizard.draft.limits.sandbox_max_mib)
                .clamp(*gib_range.start(), *gib_range.end());
            let mut changed = false;
            ui.scope(|ui| {
                ui.spacing_mut().slider_width = 460.0;
                let slider = egui::Slider::new(&mut gib, gib_range)
                    .custom_formatter(|n, _| format!("{n:.0} GiB"));
                changed = ui.add(slider).changed();
            });
            if changed {
                self.wizard.draft.limits.sandbox_max_mib = gib * 1024;
            }
            if let Some(err) = model::validate_sandbox_max(self.wizard.draft.limits.sandbox_max_mib)
            {
                ui.add_space(4.0);
                banner(ui, ERR, "Invalid limit", &err);
            }
        });
    }

    fn wizard_caches(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Caches & CPU");
        subtitle(
            ui,
            "Set size limits for downloads and caches, and how many host cores the guest may use.",
        );
        ui.add_space(6.0);

        let limits = &mut self.wizard.draft.limits;
        card(ui, |ui| {
            card_title(ui, "Size limits");
            ui.label(
                RichText::new(
                    "Budgets for the folders under the data root. The runtime keeps each folder within its limit; defaults are tuned for a 64 GiB install budget.",
                )
                .small()
                .color(MUTED),
            );
            ui.add_space(8.0);
            egui::Grid::new("wizard_limits_grid")
                .num_columns(2)
                .spacing([24.0, 12.0])
                .show(ui, |ui| {
                    limit_row_gib(
                        ui,
                        "Downloads",
                        r"Apple macOS images and installers in downloads\ (default 30 GiB).",
                        &mut limits.downloads_mib,
                        &model::DOWNLOADS_MIB_RANGE,
                    );
                    limit_row_gib(
                        ui,
                        "AOT cache",
                        r"Ahead-of-time translated code in cache\aot\ (default 8 GiB).",
                        &mut limits.aot_mib,
                        &model::AOT_MIB_RANGE,
                    );
                    limit_row_gib(
                        ui,
                        "Shader cache",
                        r"Compiled shaders in cache\shaders\ (default 2 GiB).",
                        &mut limits.shaders_mib,
                        &model::SHADERS_MIB_RANGE,
                    );
                    limit_row_gib(
                        ui,
                        "JIT disk cache",
                        r"JIT translation cache in cache\jit\ (default 1 GiB).",
                        &mut limits.jit_mib,
                        &model::JIT_MIB_RANGE,
                    );
                    limit_row_mib(
                        ui,
                        "Logs",
                        r"Sandbox logs in cache\logs\ (default 0.2 GiB / 205 MiB).",
                        &mut limits.logs_mib,
                        &model::LOGS_MIB_RANGE,
                    );
                });
            ui.add_space(8.0);
            ui.label(
                RichText::new(format!(
                    "Total reserved across downloads and caches: {}",
                    model::format_bytes(limits.reserved_total_mib() * model::MIB)
                ))
                .small()
                .color(MUTED),
            );
        });
        ui.add_space(10.0);

        let physical = self.physical_cores.max(1);
        card(ui, |ui| {
            card_title(ui, "CPU budget");
            ui.label(format!(
                "This PC reports {} physical core{}.",
                physical,
                if physical == 1 { "" } else { "s" }
            ));
            ui.add_space(6.0);
            ui.scope(|ui| {
                ui.spacing_mut().slider_width = 520.0;
                ui.add(
                    egui::Slider::new(&mut self.wizard.draft.cores, 1..=physical)
                        .custom_formatter(|n, _| {
                            let cores = n as u32;
                            if cores == 1 {
                                "1 core".to_owned()
                            } else {
                                format!("{cores} cores")
                            }
                        })
                        .text("Guest threads + JIT workers"),
                );
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new(
                    "The CPU budget is the maximum number of host cores that guest threads and JIT workers may use together. The default reserves one physical core for the launcher UI, GPU work and I/O.",
                )
                .color(MUTED),
            );
            ui.add_space(6.0);
            let cores = self.wizard.draft.cores;
            if physical <= 1 {
                banner(
                    ui,
                    MUTED,
                    "Single core",
                    "Only one physical core was reported, so the budget is 1 core.",
                );
            } else if cores >= physical {
                banner(
                    ui,
                    WARN,
                    "No core reserved",
                    "All physical cores are assigned to the guest. The launcher UI, GPU work and I/O will compete with it and may feel sluggish.",
                );
            } else {
                banner(
                    ui,
                    OK,
                    "Core reserved",
                    &format!(
                        "{cores} of {physical} cores go to the guest; {} reserved for the launcher UI, GPU work and I/O.",
                        physical - cores
                    ),
                );
            }
        });
    }

    fn wizard_sandbox(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Sandbox rules");
        subtitle(
            ui,
            "Decide what the guest may use on this computer. Internet and Wi-Fi are allowed by default and can be turned off here; everything host-related is denied unless you allow it.",
        );
        ui.add_space(6.0);
        let data_root = self.wizard.draft.data_root.clone();
        sandbox_rules_ui(
            ui,
            &mut self.wizard.draft.sandbox,
            &mut self.rules_editor,
            &data_root,
            "wizard",
        );
    }

    fn wizard_download(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Download macOS");
        subtitle(
            ui,
            "macsandbox does not ship macOS. Downloading from Apple happens only after you explicitly consent.",
        );
        ui.add_space(6.0);

        card(ui, |ui| {
            card_title(ui, "Target release");
            target_grid(ui, "wizard_target_grid");
        });
        ui.add_space(10.0);

        card(ui, |ui| {
            card_title(ui, "Your consent");
            let checkbox = ui.checkbox(
                &mut self.wizard.consent_checked,
                "I have read and accept Apple's Software License Agreement for macOS, and I understand that macOS may only be run on Apple-branded hardware.",
            );
            if checkbox.changed() {
                let now = sys::now_unix();
                model::apply_consent_choice(
                    &mut self.wizard.draft,
                    self.wizard.consent_checked,
                    now,
                );
                self.wizard.persist_error = None;
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("License agreement:").color(MUTED));
                ui.hyperlink_to(model::SLA_URL, model::SLA_URL);
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Apple's license agreement limits macOS to Apple-branded hardware. macsandbox grants no right to run macOS on non-Apple hardware, ships no macOS images, and will download only from Apple after you consent.",
                )
                .color(MUTED),
            );
        });
        ui.add_space(10.0);

        card(ui, |ui| {
            card_title(ui, "Download");
            let existing = self
                .wizard
                .draft
                .download_request
                .as_ref()
                .filter(|request| request.is_current())
                .cloned();
            let already_queued = existing.is_some();
            let consent_checked = self.wizard.consent_checked;
            let can_click = consent_checked && !already_queued;
            ui.horizontal(|ui| {
                if primary_button(ui, "Download macOS", can_click).clicked() && can_click {
                    let now = sys::now_unix();
                    match model::request_macos_download(
                        &mut self.wizard.draft,
                        consent_checked,
                        now,
                    ) {
                        Err(err) => self.wizard.persist_error = Some(err),
                        Ok(_) => {
                            // Persist the consent record and download request right away so
                            // they survive closing the launcher before finishing setup.
                            self.settings.consent = self.wizard.draft.consent.clone();
                            self.settings.download_request =
                                self.wizard.draft.download_request.clone();
                            self.wizard.persist_error = match self.store.save(&self.settings) {
                                Ok(()) => None,
                                Err(err) => Some(format!(
                                    "The request was recorded, but saving {} failed: {err}",
                                    self.store.path().display()
                                )),
                            };
                        }
                    }
                }
                if !consent_checked {
                    ui.label(
                        RichText::new("Check the consent box above to enable this button.")
                            .color(MUTED),
                    );
                } else if already_queued {
                    ui.label(RichText::new("Request already recorded.").color(MUTED));
                }
            });
            if let Some(err) = &self.wizard.persist_error {
                ui.add_space(8.0);
                banner(ui, ERR, "Could not save", err);
            }
            ui.add_space(10.0);
            if let Some(request) = &self.wizard.draft.download_request {
                let message = format!(
                    "Request recorded {} for {} (~{}). The download engine is not part of this milestone, so nothing is downloading and no network request has been made.",
                    model::format_unix_utc(request.requested_at_unix),
                    request.target,
                    model::format_bytes(request.size_bytes)
                );
                banner(ui, ACCENT, request.status.label(), &message);
            } else {
                ui.label(
                    RichText::new(
                        "No download requested yet. Clicking Download macOS only records your request and consent; you can skip this and request it later from the Download tab.",
                    )
                    .color(MUTED),
                );
            }
        });
    }

    fn wizard_finish(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Finish");
        subtitle(
            ui,
            "Review your choices. You can reopen these pages at any time from the launcher.",
        );
        ui.add_space(6.0);

        let draft = self.wizard.draft.clone();
        let free_state = self.free.state(&draft.data_root);
        let free = ready_free_bytes(free_state);
        let reopen = self.wizard.reopen;
        let consent_checked = self.wizard.consent_checked;
        let finish_error = self.wizard.finish_error.clone();
        let config_path = self.store.path().display().to_string();
        let physical = self.physical_cores.max(1);

        if let Some(err) = &finish_error {
            banner(ui, ERR, "Could not finish setup", err);
            ui.add_space(10.0);
        }

        card(ui, |ui| {
            card_title(ui, "Summary");
            egui::Grid::new("wizard_summary_grid")
                .num_columns(2)
                .spacing([24.0, 7.0])
                .striped(true)
                .show(ui, |ui| {
                    let free_text = match free {
                        Some(bytes) => format!("  ({} free)", model::format_bytes(bytes)),
                        None => String::new(),
                    };
                    summary_row(
                        ui,
                        "Data folder",
                        &format!("{}{}", draft.data_root.display(), free_text),
                    );
                    summary_row(
                        ui,
                        "Folder layout",
                        r"system\, downloads\, sandboxes\, cache\{shaders,aot,jit,logs}\ (created if missing)",
                    );
                    summary_row(
                        ui,
                        "Per-sandbox data limit",
                        &model::format_limit_mib(draft.limits.sandbox_max_mib),
                    );
                    summary_row(
                        ui,
                        "Downloads limit",
                        &model::format_limit_mib(draft.limits.downloads_mib),
                    );
                    summary_row(
                        ui,
                        "AOT cache limit",
                        &model::format_limit_mib(draft.limits.aot_mib),
                    );
                    summary_row(
                        ui,
                        "Shader cache limit",
                        &model::format_limit_mib(draft.limits.shaders_mib),
                    );
                    summary_row(
                        ui,
                        "JIT disk cache limit",
                        &model::format_limit_mib(draft.limits.jit_mib),
                    );
                    summary_row(
                        ui,
                        "Logs limit",
                        &model::format_limit_mib(draft.limits.logs_mib),
                    );
                    summary_row(
                        ui,
                        "Total reserved",
                        &model::format_bytes(draft.limits.reserved_total_mib() * model::MIB),
                    );
                    let cores_text = if draft.cores < physical {
                        format!(
                            "{} of {} physical cores ({} reserved for UI, GPU and I/O)",
                            draft.cores,
                            physical,
                            physical - draft.cores
                        )
                    } else {
                        format!(
                            "{} of {} physical cores (none reserved for UI, GPU and I/O)",
                            draft.cores, physical
                        )
                    };
                    summary_row(ui, "CPU budget", &cores_text);
                    summary_row(ui, "macOS target", model::MACOS_TARGET_NAME);
                    let consent_text = if consent_checked {
                        match &draft.consent {
                            Some(record) => format!(
                                "Accepted {} for {}",
                                model::format_unix_utc(record.accepted_at_unix),
                                record.target
                            ),
                            None => "Accepted".to_owned(),
                        }
                    } else {
                        "Not accepted (optional; you can accept later in the Download tab)".to_owned()
                    };
                    summary_row(ui, "Apple license consent", &consent_text);
                    let download_text = match &draft.download_request {
                        Some(request) => format!(
                            "{} - requested {} for {} (~{})",
                            request.status.label(),
                            model::format_unix_utc(request.requested_at_unix),
                            request.target,
                            model::format_bytes(request.size_bytes)
                        ),
                        None => {
                            "Not requested yet (optional; available later in the Download tab)"
                                .to_owned()
                        }
                    };
                    summary_row(ui, "macOS download", &download_text);
                    summary_row(ui, "Config file", &config_path);
                });
        });
        ui.add_space(10.0);

        card(ui, |ui| {
            card_title(ui, "When you finish");
            bullet(
                ui,
                &format!(
                    "The folder layout is created under {} if anything is missing.",
                    draft.data_root.display()
                ),
            );
            bullet(
                ui,
                "Setup is marked complete, so later launches open the launcher directly.",
            );
            bullet(
                ui,
                &format!(
                    "Your choices are saved to {}. Use \"Open setup wizard\" in the launcher to change them.",
                    config_path
                ),
            );
            ui.add_space(6.0);
            let action_label = if reopen { "Save & return" } else { "Finish" };
            ui.label(
                RichText::new(format!(
                    "Click \"{action_label}\" below to apply these settings."
                ))
                .small()
                .color(MUTED),
            );
        });
    }

    // ----- launcher rendering ---------------------------------------------------

    fn show_launcher(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let mut open_storage = false;
        egui::Panel::top("launcher_top")
            .frame(panel_frame())
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("macsandbox")
                            .size(18.0)
                            .strong()
                            .color(ACCENT),
                    );
                    ui.label(
                        RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                            .size(12.0)
                            .color(MUTED),
                    );
                    ui.add_space(8.0);
                    for tab in MainTab::ALL {
                        ui.selectable_value(&mut self.tab, tab, tab.title());
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let button =
                            egui::Button::new(RichText::new("Open storage folder").strong())
                                .min_size(egui::vec2(168.0, 30.0));
                        if ui.add(button).clicked() {
                            open_storage = true;
                        }
                    });
                });
            });
        if open_storage {
            self.open_storage_folder();
        }

        egui::Panel::bottom("launcher_status")
            .frame(
                egui::Frame::new()
                    .fill(PANEL_BG)
                    .inner_margin(Margin::symmetric(16, 7)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("Config: {}", self.store.path().display()))
                            .size(11.0)
                            .color(MUTED),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if let Some(toast) = &self.toast {
                            let color = if toast.error { ERR } else { OK };
                            ui.label(
                                RichText::new(toast.text.as_str())
                                    .size(12.0)
                                    .color(color)
                                    .strong(),
                            );
                        }
                    });
                });
            });

        let tab = self.tab;
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG).inner_margin(Margin::same(24)))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(("launcher_scroll", tab.title()))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            ui.set_max_width(ui.available_width().min(960.0));
                            self.startup_warning_banner(ui);
                            match tab {
                                MainTab::Sandboxes => self.sandboxes_tab(ui),
                                MainTab::Storage => self.storage_tab(ui),
                                MainTab::Download => self.download_tab(ui),
                                MainTab::Sandbox => self.sandbox_tab(ui),
                                MainTab::About => self.about_tab(ui),
                            }
                        });
                    });
            });

        self.sandbox_modals(&ctx);
    }

    fn open_new_sandbox_dialog(&mut self) {
        self.sandbox_ui.new_open = true;
        self.sandbox_ui.new_name.clear();
        self.sandbox_ui.new_error = None;
        self.sandbox_ui.new_focus_pending = true;
    }

    fn sandboxes_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            heading(ui, "Sandboxes");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if primary_button(ui, "New sandbox", true).clicked() {
                    self.open_new_sandbox_dialog();
                }
            });
        });
        subtitle(
            ui,
            r"Each sandbox is one virtual Mac userland: the read-only macOS base system in system\ plus its own writable data folder under sandboxes\<name>\.",
        );
        ui.add_space(6.0);

        let sandboxes = self.sandboxes.clone();
        let root = self.settings.data_root.clone();
        if sandboxes.is_empty() {
            card(ui, |ui| {
                ui.add_space(20.0);
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new("No sandboxes yet").size(19.0).strong());
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "Create your first sandbox to get a private writable home for macOS apps and files.",
                        )
                        .color(MUTED),
                    );
                    ui.add_space(14.0);
                    if primary_button(ui, "New sandbox", true).clicked() {
                        self.open_new_sandbox_dialog();
                    }
                    ui.add_space(20.0);
                });
            });
            ui.add_space(10.0);
            ui.label(
                RichText::new(format!(
                    "Sandbox folders live in {} and are created on demand.",
                    model::sandboxes_dir(&root).display()
                ))
                .small()
                .color(MUTED),
            );
        } else {
            let noun = if sandboxes.len() == 1 {
                "sandbox"
            } else {
                "sandboxes"
            };
            ui.label(
                RichText::new(format!(
                    "{} {noun} in {}",
                    sandboxes.len(),
                    model::sandboxes_dir(&root).display()
                ))
                .small()
                .color(MUTED),
            );
            ui.add_space(6.0);
            for sandbox in &sandboxes {
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(RichText::new(sandbox.name.as_str()).size(16.0).strong());
                            ui.label(
                                RichText::new(sandbox.path.display().to_string())
                                    .monospace()
                                    .size(12.0)
                                    .color(MUTED),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let delete_button =
                                egui::Button::new(RichText::new("Delete").color(ERR))
                                    .min_size(egui::vec2(84.0, 30.0));
                            if ui.add(delete_button).clicked() {
                                self.sandbox_ui.delete_target = Some(sandbox.name.clone());
                            }
                            let open_button =
                                egui::Button::new("Open folder").min_size(egui::vec2(112.0, 30.0));
                            if ui.add(open_button).clicked() {
                                match sys::open_folder(&sandbox.path) {
                                    Ok(()) => {
                                        self.set_toast(format!(
                                            "Opened {} in the file manager.",
                                            sandbox.path.display()
                                        ));
                                    }
                                    Err(err) => self.set_toast_error(err),
                                }
                            }
                        });
                    });
                });
                ui.add_space(8.0);
            }
            ui.add_space(2.0);
            ui.label(
                RichText::new("A sandbox record is its folder under sandboxes\\. Deleting a sandbox removes that folder and its writable data.")
                    .small()
                    .color(MUTED),
            );
        }
    }

    fn storage_tab(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Storage & caches");
        subtitle(
            ui,
            "Disk budget, folder layout and current usage for the macsandbox data folder.",
        );
        ui.add_space(6.0);

        let root = self.settings.data_root.clone();
        let limits = self.settings.limits.clone();
        self.free.request(&root);
        let free_state = self.free.state(&root);
        let advice = model::disk_space_advice(ready_free_bytes(free_state));
        let mut open_wizard = false;
        let mut recheck = false;

        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("Data folder").size(16.0).strong());
                    ui.label(
                        RichText::new(root.display().to_string())
                            .monospace()
                            .color(ACCENT),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new("Open setup wizard")
                                .min_size(egui::vec2(150.0, 32.0)),
                        )
                        .clicked()
                    {
                        open_wizard = true;
                    }
                    if ui
                        .add(
                            egui::Button::new("Open storage folder")
                                .min_size(egui::vec2(164.0, 32.0)),
                        )
                        .clicked()
                    {
                        self.open_storage_folder();
                    }
                });
            });
            ui.add_space(8.0);
            if free_state == FreeSpaceState::Probing {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new("Checking free space on the selected drive...").color(MUTED),
                    );
                });
            } else {
                let title = match advice.level {
                    DiskSpaceLevel::Ok | DiskSpaceLevel::Unknown => "Disk space",
                    DiskSpaceLevel::Warning => "Low disk space",
                    DiskSpaceLevel::Critical => "Not enough free space",
                };
                banner(ui, advice_color(advice.level), title, &advice.message);
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                let recheck_button = egui::Button::new("Recheck free space").small();
                if ui
                    .add_enabled(free_state != FreeSpaceState::Probing, recheck_button)
                    .clicked()
                {
                    recheck = true;
                }
                ui.label(
                    RichText::new(
                        "macsandbox recommends 64 GiB free for installing macOS and pauses below 5 GiB.",
                    )
                    .small()
                    .color(MUTED),
                );
            });
        });
        if recheck {
            self.free.refresh(&root);
        }
        if open_wizard {
            self.open_wizard(WizardStep::Welcome);
            return;
        }
        ui.add_space(10.0);

        let mut refresh_usage = false;
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Usage").size(16.0).strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let scanning = self.usage.rx.is_some();
                    let button =
                        egui::Button::new("Refresh usage").min_size(egui::vec2(120.0, 28.0));
                    if ui.add_enabled(!scanning, button).clicked() {
                        refresh_usage = true;
                    }
                    if scanning {
                        ui.spinner();
                        ui.label(RichText::new("Scanning folders...").color(MUTED));
                    }
                });
            });
            ui.add_space(6.0);
            match &self.usage.usage {
                Some(usage) if !usage.is_empty() => {
                    for entry in usage {
                        usage_row(ui, entry, &limits);
                        ui.add_space(8.0);
                    }
                }
                _ => {
                    ui.label(
                        RichText::new(if self.usage.rx.is_some() {
                            "Scanning downloads and cache folders..."
                        } else {
                            "Usage has not been scanned yet."
                        })
                        .color(MUTED),
                    );
                }
            }
            ui.add_space(2.0);
            ui.label(
                RichText::new(
                    "Usage is a best-effort scan of the folders under the data folder. Limits are budgets; usage above a limit is highlighted.",
                )
                .small()
                .color(MUTED),
            );
        });
        if refresh_usage {
            self.start_usage_scan();
        }
        ui.add_space(10.0);

        card(ui, |ui| {
            card_title(ui, "Folder layout");
            egui::Grid::new("launcher_layout_grid")
                .num_columns(3)
                .spacing([18.0, 6.0])
                .striped(true)
                .show(ui, |ui| {
                    ui.label(RichText::new("Folder").small().color(MUTED));
                    ui.label(RichText::new("Purpose").small().color(MUTED));
                    ui.label(RichText::new("Status").small().color(MUTED));
                    ui.end_row();
                    for entry in &model::LAYOUT {
                        ui.label(RichText::new(entry.relative).monospace().color(ACCENT));
                        ui.label(entry.purpose);
                        if model::layout_path(&root, entry).is_dir() {
                            ui.label(RichText::new("exists").small().color(OK));
                        } else {
                            ui.label(RichText::new("missing").small().color(WARN));
                        }
                        ui.end_row();
                    }
                });
        });
        ui.add_space(10.0);

        let cores = self.settings.cores;
        card(ui, |ui| {
            card_title(ui, "Limits & CPU budget");
            egui::Grid::new("launcher_budget_grid")
                .num_columns(2)
                .spacing([24.0, 6.0])
                .striped(true)
                .show(ui, |ui| {
                    summary_row(
                        ui,
                        "Downloads limit",
                        &model::format_limit_mib(limits.downloads_mib),
                    );
                    summary_row(
                        ui,
                        "AOT cache limit",
                        &model::format_limit_mib(limits.aot_mib),
                    );
                    summary_row(
                        ui,
                        "Shader cache limit",
                        &model::format_limit_mib(limits.shaders_mib),
                    );
                    summary_row(
                        ui,
                        "JIT disk cache limit",
                        &model::format_limit_mib(limits.jit_mib),
                    );
                    summary_row(ui, "Logs limit", &model::format_limit_mib(limits.logs_mib));
                    summary_row(
                        ui,
                        "Per-sandbox data limit",
                        &model::format_limit_mib(limits.sandbox_max_mib),
                    );
                    summary_row(
                        ui,
                        "CPU budget",
                        &format!("{cores} of {} physical cores", self.physical_cores),
                    );
                });
            ui.add_space(6.0);
            ui.label(
                RichText::new("Use \"Open setup wizard\" above to change these values.")
                    .small()
                    .color(MUTED),
            );
        });
    }

    fn download_tab(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Download");
        subtitle(
            ui,
            "Apple's macOS release for this sandbox, your consent and the recorded download request.",
        );
        ui.add_space(6.0);

        card(ui, |ui| {
            card_title(ui, "Target release");
            target_grid(ui, "download_target_grid");
        });
        ui.add_space(10.0);

        card(ui, |ui| {
            card_title(ui, "Consent");
            if let Some(consent) = &self.settings.consent {
                if consent.is_current() {
                    let message = format!(
                        "Accepted {} for {} ({}).",
                        model::format_unix_utc(consent.accepted_at_unix),
                        consent.target,
                        consent.sla_url
                    );
                    banner(ui, OK, "Consent on file", &message);
                } else {
                    let message = format!(
                        "Consent was recorded {} for {}, but this build targets {}. Open the download setup page to review the current agreement.",
                        model::format_unix_utc(consent.accepted_at_unix),
                        consent.target,
                        model::MACOS_TARGET_NAME
                    );
                    banner(ui, WARN, "Outdated consent on file", &message);
                }
            } else {
                banner(
                    ui,
                    WARN,
                    "No consent on file",
                    "Apple's license agreement has not been accepted yet. Open the download setup page to review it and give consent.",
                );
            }
            ui.add_space(6.0);
            ui.label(
                RichText::new(
                    "Apple's Software License Agreement limits macOS to Apple-branded hardware. macsandbox never ships macOS images and downloads from Apple only after explicit consent.",
                )
                .color(MUTED),
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("License agreement:").color(MUTED));
                ui.hyperlink_to(model::SLA_URL, model::SLA_URL);
            });
        });
        ui.add_space(10.0);

        let mut open_download_setup = false;
        card(ui, |ui| {
            card_title(ui, "Download status");
            if let Some(request) = &self.settings.download_request {
                if request.is_current() {
                    let message = format!(
                        "Requested {} for {} (~{}). The download engine arrives in a later milestone: nothing has been downloaded and no network request has been made.",
                        model::format_unix_utc(request.requested_at_unix),
                        request.target,
                        model::format_bytes(request.size_bytes)
                    );
                    banner(ui, ACCENT, request.status.label(), &message);
                } else {
                    let message = format!(
                        "The last request was recorded {} for {}, but this build targets {}. Open the download setup page to request the current release.",
                        model::format_unix_utc(request.requested_at_unix),
                        request.target,
                        model::MACOS_TARGET_NAME
                    );
                    banner(ui, WARN, "Outdated request", &message);
                }
            } else {
                ui.label(RichText::new("No download requested yet.").strong());
                ui.add_space(2.0);
                ui.label(
                    RichText::new(
                        "When you are ready, open the download setup page, accept Apple's license agreement and click Download macOS. The request is then queued for the download engine.",
                    )
                    .color(MUTED),
                );
            }
            ui.add_space(10.0);
            if ui
                .add(egui::Button::new("Open download setup...").min_size(egui::vec2(200.0, 32.0)))
                .clicked()
            {
                open_download_setup = true;
            }
        });
        if open_download_setup {
            self.open_wizard(WizardStep::Download);
        }
    }

    fn sandbox_tab(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Sandbox rules");
        subtitle(
            ui,
            "What the guest may use on this computer. Internet and Wi-Fi are allowed by default; everything host-related is denied unless you allow it. Changes are saved immediately.",
        );
        ui.add_space(6.0);
        let data_root = self.settings.data_root.clone();
        let mut policy = self.settings.sandbox.clone();
        let mut editor = std::mem::take(&mut self.rules_editor);
        sandbox_rules_ui(ui, &mut policy, &mut editor, &data_root, "tab");
        self.rules_editor = editor;
        if policy != self.settings.sandbox {
            self.settings.sandbox = policy;
            let saved = self.store.save(&self.settings);
            match saved {
                Ok(()) => self.set_toast("Sandbox rules saved."),
                Err(err) => self.set_toast_error(format!(
                    "Could not save sandbox rules to {}: {err}",
                    self.store.path().display()
                )),
            }
        }
    }

    fn about_tab(&mut self, ui: &mut egui::Ui) {
        heading(ui, "About & status");
        subtitle(
            ui,
            "Version, milestone status, settings locations and third-party credits.",
        );
        ui.add_space(6.0);

        let settings = self.settings.clone();
        let config_path = self.store.path().display().to_string();
        let config_exists = self.store.exists();

        card(ui, |ui| {
            card_title(ui, "macsandbox launcher");
            ui.label(format!(
                "Version {} - milestone M3 (GUI-first launcher)",
                env!("CARGO_PKG_VERSION")
            ));
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "A user-mode sandbox that runs arm64 macOS userland on Windows (first) and Linux (second) without a VM. Our code is MIT-licensed.",
                )
                .color(MUTED),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(
                    "Included in this milestone: first-run setup wizard, persisted settings (TOML), data-root layout, sandbox records with create and delete, disk usage scan, free-space and CPU-budget guards.",
                )
                .color(MUTED),
            );
            ui.label(
                RichText::new(
                    "Not yet included: the Apple download engine (requests are only recorded as queued; no network calls are made) and running sandboxes from the GUI.",
                )
                .color(MUTED),
            );
        });
        ui.add_space(10.0);

        let layout_ready = model::LAYOUT
            .iter()
            .all(|entry| model::layout_path(&settings.data_root, entry).is_dir());
        card(ui, |ui| {
            card_title(ui, "Status");
            egui::Grid::new("about_status_grid")
                .num_columns(2)
                .spacing([24.0, 6.0])
                .striped(true)
                .show(ui, |ui| {
                    let config_text = if config_exists {
                        config_path.clone()
                    } else {
                        format!("{config_path} (not written yet)")
                    };
                    summary_row(ui, "Config file", &config_text);
                    summary_row(ui, "Data folder", &settings.data_root.display().to_string());
                    summary_row(
                        ui,
                        "Folder layout",
                        if layout_ready {
                            "all folders exist"
                        } else {
                            "some folders are missing - finish setup to create them"
                        },
                    );
                    let setup_text = settings.setup_completed_at_unix.map_or_else(
                        || "not completed yet".to_owned(),
                        |ts| format!("completed {}", model::format_unix_utc(ts)),
                    );
                    summary_row(ui, "Setup", &setup_text);
                    summary_row(ui, "macOS target", model::MACOS_TARGET_NAME);
                    let consent_text = settings.consent.as_ref().map_or_else(
                        || "not accepted".to_owned(),
                        |record| {
                            format!(
                                "accepted {}",
                                model::format_unix_utc(record.accepted_at_unix)
                            )
                        },
                    );
                    summary_row(ui, "Apple license consent", &consent_text);
                    let request_text = settings.download_request.as_ref().map_or_else(
                        || "none".to_owned(),
                        |request| {
                            format!(
                                "{} (requested {})",
                                request.status.label(),
                                model::format_unix_utc(request.requested_at_unix)
                            )
                        },
                    );
                    summary_row(ui, "Download request", &request_text);
                    summary_row(
                        ui,
                        "Physical cores reported",
                        &format!("{}", self.physical_cores),
                    );
                    summary_row(ui, "CPU budget", &format!("{} core(s)", settings.cores));
                });
        });
        ui.add_space(10.0);

        card(ui, |ui| {
            card_title(ui, "Credits");
            ui.label(
                RichText::new(
                    "Our code: MIT. Third-party crates keep their own licenses: eframe and egui (MIT or Apache-2.0), rfd (MIT), serde (MIT or Apache-2.0), toml (MIT or Apache-2.0), dirs (MIT or Apache-2.0), sysinfo (MIT).",
                )
                .color(MUTED),
            );
        });
    }

    fn sandbox_modals(&mut self, ctx: &egui::Context) {
        if self.sandbox_ui.new_open {
            self.new_sandbox_modal(ctx);
        }
        if self.sandbox_ui.delete_target.is_some() {
            self.delete_sandbox_modal(ctx);
        }
    }

    fn new_sandbox_modal(&mut self, ctx: &egui::Context) {
        let mut create_clicked = false;
        let mut close = false;
        let root = self.settings.data_root.clone();
        let modal = egui::Modal::new(egui::Id::unique("new_sandbox_modal")).show(ctx, |ui| {
            ui.set_width(470.0);
            ui.label(RichText::new("New sandbox").size(20.0).strong());
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    r"Creates a sandbox record: a new folder under sandboxes\ with its own writable data.",
                )
                .color(MUTED),
            );
            ui.add_space(12.0);
            ui.label(RichText::new("Name").strong());
            let response = ui.add(
                egui::TextEdit::singleline(&mut self.sandbox_ui.new_name)
                    .desired_width(f32::INFINITY)
                    .hint_text("for example work or test-1")
                    .char_limit(model::MAX_SANDBOX_NAME_LEN + 8),
            );
            if self.sandbox_ui.new_focus_pending {
                response.request_focus();
                self.sandbox_ui.new_focus_pending = false;
            }
            if response.changed() {
                self.sandbox_ui.new_error = None;
            }
            if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                create_clicked = true;
            }
            let trimmed = self.sandbox_ui.new_name.trim().to_owned();
            let validation = model::validate_sandbox_name(&trimmed);
            ui.add_space(4.0);
            match &validation {
                Ok(()) => {
                    ui.label(
                        RichText::new(format!(
                            "Record folder: {}",
                            model::sandbox_path(&root, &trimmed).display()
                        ))
                        .monospace()
                        .size(12.0)
                        .color(MUTED),
                    );
                }
                Err(_) if trimmed.is_empty() => {
                    ui.label(
                        RichText::new(
                            "Letters, digits, '-' and '_' only; up to 48 characters; must start with a letter or digit.",
                        )
                        .small()
                        .color(MUTED),
                    );
                }
                Err(err) => {
                    ui.label(RichText::new(err.as_str()).color(WARN));
                }
            }
            if let Some(err) = &self.sandbox_ui.new_error {
                ui.add_space(8.0);
                banner(ui, ERR, "Could not create sandbox", err);
            }
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let valid = validation.is_ok();
                    if primary_button(ui, "Create sandbox", valid).clicked() && valid {
                        create_clicked = true;
                    }
                    if ui
                        .add(egui::Button::new("Cancel").min_size(egui::vec2(88.0, 32.0)))
                        .clicked()
                    {
                        close = true;
                    }
                });
            });
            if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                close = true;
            }
        });
        if modal.backdrop_response.clicked() {
            close = true;
        }
        if close {
            self.sandbox_ui.new_open = false;
            self.sandbox_ui.new_error = None;
        }
        if create_clicked {
            let name = self.sandbox_ui.new_name.trim().to_owned();
            match model::create_sandbox(&self.settings.data_root, &name) {
                Ok(path) => {
                    self.sandbox_ui.new_open = false;
                    self.sandbox_ui.new_name.clear();
                    self.sandbox_ui.new_error = None;
                    self.sandboxes = model::list_sandboxes(&self.settings.data_root);
                    self.set_toast(format!("Created sandbox \"{name}\" at {}.", path.display()));
                }
                Err(err) => {
                    self.sandbox_ui.new_error = Some(err);
                }
            }
        }
    }

    fn delete_sandbox_modal(&mut self, ctx: &egui::Context) {
        let Some(target) = self.sandbox_ui.delete_target.clone() else {
            return;
        };
        let path = model::sandbox_path(&self.settings.data_root, &target);
        let mut confirm = false;
        let mut close = false;
        let modal = egui::Modal::new(egui::Id::unique("delete_sandbox_modal")).show(ctx, |ui| {
            ui.set_width(470.0);
            ui.label(
                RichText::new(format!("Delete sandbox \"{target}\"?"))
                    .size(20.0)
                    .strong(),
            );
            ui.add_space(6.0);
            ui.label(
                "This permanently deletes the sandbox's writable data folder and everything inside it. This cannot be undone.",
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(path.display().to_string())
                    .monospace()
                    .size(12.0)
                    .color(MUTED),
            );
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let danger = egui::Button::new(
                        RichText::new("Delete sandbox")
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(DANGER_FILL)
                    .corner_radius(CornerRadius::same(6))
                    .min_size(egui::vec2(140.0, 34.0));
                    if ui.add(danger).clicked() {
                        confirm = true;
                    }
                    if ui
                        .add(egui::Button::new("Cancel").min_size(egui::vec2(88.0, 32.0)))
                        .clicked()
                    {
                        close = true;
                    }
                });
            });
            if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                close = true;
            }
        });
        if modal.backdrop_response.clicked() {
            close = true;
        }
        if close {
            self.sandbox_ui.delete_target = None;
        }
        if confirm {
            self.sandbox_ui.delete_target = None;
            match model::delete_sandbox(&self.settings.data_root, &target) {
                Ok(()) => {
                    self.sandboxes = model::list_sandboxes(&self.settings.data_root);
                    self.start_usage_scan();
                    self.set_toast(format!("Deleted sandbox \"{target}\"."));
                }
                Err(err) => self.set_toast_error(err),
            }
        }
    }
}

impl eframe::App for LauncherApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.free.poll();
        self.poll_usage();
        self.expire_toast(ui.ctx());
        if self.usage.rx.is_some() || self.free.pending() {
            ui.ctx().request_repaint_after(USAGE_POLL_INTERVAL);
        }
        match self.screen {
            Screen::Setup => self.show_wizard(ui),
            Screen::Launcher => self.show_launcher(ui),
        }
    }
}

// ---------------------------------------------------------------------------
// Theme
// ---------------------------------------------------------------------------

/// Draws the sandbox capability toggles and the shared-folder editor, mutating
/// `policy` in place. The caller persists or submits the policy.
fn sandbox_rules_ui(
    ui: &mut egui::Ui,
    policy: &mut Policy,
    editor: &mut RulesEditorState,
    data_root: &Path,
    id_salt: &str,
) {
    card(ui, |ui| {
        card_title(ui, "Network and capabilities");
        ui.label(
            RichText::new(
                "Internet and Wi-Fi access is allowed by default but controlled here; turn it off to refuse guest network sockets. Clipboard, shared folders, host file import, USB, camera and microphone are denied unless enabled.",
            )
            .small()
            .color(MUTED),
        );
        ui.add_space(6.0);
        egui::Grid::new(format!("{id_salt}_capabilities"))
            .num_columns(2)
            .spacing([18.0, 8.0])
            .striped(true)
            .show(ui, |ui| {
                for cap in Capability::ALL {
                    if cap == Capability::SharedFolders {
                        continue;
                    }
                    let mut allowed = policy.allow(cap);
                    if ui
                        .checkbox(&mut allowed, RichText::new(cap.label()).strong())
                        .changed()
                    {
                        policy.set(cap, allowed);
                    }
                    ui.label(RichText::new(cap.description()).small().color(MUTED));
                    ui.end_row();
                }
            });
    });
    ui.add_space(10.0);

    card(ui, |ui| {
        card_title(ui, "Shared folders");
        ui.label(
            RichText::new(
                "Only folders you list here are visible to the guest, one read-only view each at /Volumes/Shared/<name>. The rest of this computer, including your home folder, system folders and macsandbox storage, stays hidden.",
            )
            .small()
            .color(MUTED),
        );
        ui.add_space(6.0);
        if policy.shared_folders.is_empty() {
            ui.label(
                RichText::new("No shared folders. Shared-folder access is denied.").color(MUTED),
            );
        } else {
            let mut remove: Option<String> = None;
            let mut toggles: Vec<(usize, bool)> = Vec::new();
            for (index, folder) in policy.shared_folders.iter().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("/Volumes/Shared/{}", folder.name))
                            .monospace()
                            .color(ACCENT),
                    );
                    ui.label(
                        RichText::new(folder.host_path.display().to_string())
                            .monospace()
                            .small()
                            .color(MUTED),
                    );
                    let mut read_only = folder.read_only;
                    if ui.checkbox(&mut read_only, "Read-only").changed() {
                        toggles.push((index, read_only));
                    }
                    if ui.small_button("Remove").clicked() {
                        remove = Some(folder.name.clone());
                    }
                });
            }
            for (index, read_only) in toggles {
                policy.shared_folders[index].read_only = read_only;
            }
            if let Some(name) = remove {
                policy.remove_shared_folder(&name);
            }
        }
        ui.add_space(8.0);
        ui.label(RichText::new("Add a host folder").strong());
        ui.horizontal(|ui| {
            let browse_width = if sys::NATIVE_DIALOG_AVAILABLE {
                100.0
            } else {
                0.0
            };
            let edit_width = (ui.available_width() - browse_width - 8.0).max(200.0);
            ui.add(
                egui::TextEdit::singleline(&mut editor.path_input)
                    .desired_width(edit_width)
                    .hint_text(r"D:\Shared\Docs"),
            );
            if sys::NATIVE_DIALOG_AVAILABLE && ui.button("Browse...").clicked() {
                let typed = model::normalize_path_input(&editor.path_input);
                let start = if typed.as_os_str().is_empty() {
                    data_root.to_path_buf()
                } else {
                    typed
                };
                if let Some(picked) =
                    sys::pick_folder(&start, "Choose a host folder to share read-only")
                {
                    let name = picked
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    editor.path_input = picked.display().to_string();
                    if editor.name_input.trim().is_empty() {
                        editor.name_input = name;
                    }
                }
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut editor.name_input)
                    .desired_width(180.0)
                    .hint_text("Name (optional)"),
            );
            ui.checkbox(&mut editor.read_only, "Read-only");
            if ui.button("Add shared folder").clicked() {
                let path = model::normalize_path_input(&editor.path_input);
                if path.as_os_str().is_empty() {
                    editor.error = Some("Enter a host folder path to share.".to_owned());
                } else {
                    let name = editor.name_input.trim();
                    let name_opt = (!name.is_empty()).then_some(name);
                    match model::add_shared_folder(policy, data_root, &path, name_opt) {
                        Ok(_) => {
                            if let Some(folder) = policy.shared_folders.last_mut() {
                                folder.read_only = editor.read_only;
                            }
                            editor.path_input.clear();
                            editor.name_input.clear();
                            editor.read_only = true;
                            editor.error = None;
                        }
                        Err(err) => editor.error = Some(err),
                    }
                }
            }
            ui.label(
                RichText::new("Stored read-only inside the guest; writes fail with EROFS.")
                    .small()
                    .color(MUTED),
            );
        });
        if let Some(err) = &editor.error {
            ui.add_space(6.0);
            banner(ui, ERR, "Cannot share this folder", err);
        }
        ui.add_space(4.0);
        ui.label(
            RichText::new(
                "Blocked on purpose: drive roots, Windows and Program Files, AppData, your home folder itself, credentials folders and the macsandbox data folder. Pick a dedicated folder such as D:\\Shared\\Docs.",
            )
            .small()
            .color(MUTED),
        );
    });
    ui.add_space(10.0);

    let denied = Capability::ALL
        .iter()
        .filter(|cap| !policy.allow(**cap))
        .count();
    let summary = format!(
        "Network {} - {} of {} capabilities allowed, {} shared folder{}.",
        if policy.network { "allowed" } else { "blocked" },
        Capability::ALL.len() - denied,
        Capability::ALL.len(),
        policy.shared_folders.len(),
        if policy.shared_folders.len() == 1 {
            ""
        } else {
            "s"
        }
    );
    banner(
        ui,
        if policy.network { OK } else { WARN },
        "Current limits",
        &summary,
    );
}

fn apply_theme(ctx: &egui::Context) {
    ctx.set_theme(egui::ThemePreference::Dark);
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = PANEL_BG;
    visuals.faint_bg_color = CARD_BG;
    visuals.extreme_bg_color = Color32::from_rgb(11, 13, 16);
    visuals.hyperlink_color = ACCENT;
    visuals.selection.bg_fill =
        Color32::from_rgba_unmultiplied(ACCENT.r(), ACCENT.g(), ACCENT.b(), 110);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    ctx.set_visuals_of(egui::Theme::Dark, visuals);
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0, 8.0);
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
    });
}

// ---------------------------------------------------------------------------
// Reusable widgets
// ---------------------------------------------------------------------------

fn panel_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(PANEL_BG)
        .inner_margin(Margin::symmetric(18, 12))
}

fn translucent(color: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
}

fn advice_color(level: DiskSpaceLevel) -> Color32 {
    match level {
        DiskSpaceLevel::Ok => OK,
        DiskSpaceLevel::Unknown => MUTED,
        DiskSpaceLevel::Warning => WARN,
        DiskSpaceLevel::Critical => ERR,
    }
}

fn heading(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).size(26.0).strong().color(TEXT));
    ui.add_space(2.0);
}

fn subtitle(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).size(14.0).color(MUTED));
    ui.add_space(4.0);
}

/// A padded, rounded panel that fills the available width.
fn card<R>(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .fill(CARD_BG)
        .stroke(Stroke::new(1.0, CARD_STROKE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        })
        .inner
}

fn card_title(ui: &mut egui::Ui, title: &str) {
    ui.label(RichText::new(title).size(16.0).strong().color(TEXT));
    ui.add_space(4.0);
}

/// A bullet line with wrapped body text.
fn bullet(ui: &mut egui::Ui, text: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("-").strong().color(ACCENT));
        ui.label(RichText::new(text).color(TEXT));
    });
}

/// A coloured inline notice: bold title followed by the message.
fn banner(ui: &mut egui::Ui, color: Color32, title: &str, text: &str) {
    egui::Frame::new()
        .fill(translucent(color, 22))
        .stroke(Stroke::new(1.0, translucent(color, 140)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(title).strong().color(color));
                ui.label(RichText::new(text).color(color));
            });
        });
}

/// Primary call-to-action button, visually disabled when `enabled` is false.
fn primary_button(ui: &mut egui::Ui, label: &str, enabled: bool) -> egui::Response {
    let text_color = if enabled {
        ACCENT_TEXT
    } else {
        Color32::from_rgb(138, 146, 158)
    };
    let fill = if enabled {
        ACCENT
    } else {
        Color32::from_rgb(50, 56, 67)
    };
    let button = egui::Button::new(RichText::new(label).strong().color(text_color))
        .fill(fill)
        .corner_radius(CornerRadius::same(6))
        .min_size(egui::vec2(128.0, 34.0));
    ui.add_enabled(enabled, button)
}

/// One row of a two-column label/value summary grid. Ends the grid row.
fn summary_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.label(RichText::new(label).color(MUTED));
    ui.label(value);
    ui.end_row();
}

/// Rounds a MiB value to the nearest GiB for display in a GiB slider.
fn gib_from_mib(mib: u32) -> u32 {
    (mib + 512) / 1024
}

/// Converts a validated MiB range into whole-GiB slider bounds.
fn gib_range(mib_range: &RangeInclusive<u32>) -> RangeInclusive<u32> {
    (*mib_range.start() / 1024)..=(*mib_range.end() / 1024)
}

/// Left column of a limit row: bold name with a small muted description.
fn limit_label(ui: &mut egui::Ui, label: &str, description: &str) {
    ui.vertical(|ui| {
        ui.set_min_width(250.0);
        ui.label(RichText::new(label).strong());
        ui.label(RichText::new(description).small().color(MUTED));
    });
}

/// One slider row of the "Size limits" grid for limits edited in whole GiB.
/// The slider works on GiB directly so typing a value in its box means GiB.
fn limit_row_gib(
    ui: &mut egui::Ui,
    label: &str,
    description: &str,
    mib: &mut u32,
    mib_range: &RangeInclusive<u32>,
) {
    limit_label(ui, label, description);
    let gib_range = gib_range(mib_range);
    let mut gib = gib_from_mib(*mib).clamp(*gib_range.start(), *gib_range.end());
    let mut changed = false;
    ui.scope(|ui| {
        ui.spacing_mut().slider_width = 430.0;
        let slider =
            egui::Slider::new(&mut gib, gib_range).custom_formatter(|n, _| format!("{n:.0} GiB"));
        changed = ui.add(slider).changed();
    });
    if changed {
        *mib = gib * 1024;
    }
    ui.end_row();
}

/// One slider row of the "Size limits" grid for the logs limit, edited in MiB.
fn limit_row_mib(
    ui: &mut egui::Ui,
    label: &str,
    description: &str,
    mib: &mut u32,
    mib_range: &RangeInclusive<u32>,
) {
    limit_label(ui, label, description);
    let mut value = (*mib).clamp(*mib_range.start(), *mib_range.end());
    let mut changed = false;
    ui.scope(|ui| {
        ui.spacing_mut().slider_width = 430.0;
        let slider = egui::Slider::new(&mut value, mib_range.clone())
            .custom_formatter(|n, _| model::format_limit_mib(n as u32));
        changed = ui.add(slider).changed();
    });
    if changed {
        *mib = value;
    }
    ui.end_row();
}

/// Target-release facts shared by the wizard's Download page and the Download tab.
fn target_grid(ui: &mut egui::Ui, id: &str) {
    egui::Grid::new(id)
        .num_columns(2)
        .spacing([20.0, 8.0])
        .show(ui, |ui| {
            ui.label(RichText::new("Release").color(MUTED));
            ui.label(RichText::new(model::MACOS_TARGET_NAME).strong());
            ui.end_row();
            ui.label(RichText::new("Download size").color(MUTED));
            ui.label(format!(
                "~{} from Apple",
                model::format_bytes(model::MACOS_DOWNLOAD_BYTES)
            ));
            ui.end_row();
            ui.label(RichText::new("Source").color(MUTED));
            ui.label("Apple only - macsandbox never ships macOS images");
            ui.end_row();
            ui.label(RichText::new("License").color(MUTED));
            ui.hyperlink_to(model::SLA_URL, model::SLA_URL);
            ui.end_row();
        });
}

/// One budget line: label, limit, percentage and a coloured usage bar.
fn usage_row(ui: &mut egui::Ui, entry: &BudgetUsage, limits: &Limits) {
    let limit_mib = entry.kind.limit_mib(limits);
    let limit_bytes = u64::from(limit_mib) * model::MIB;
    let used = entry.used_bytes;
    let ratio = if limit_bytes == 0 {
        1.0_f32
    } else {
        (used as f64 / limit_bytes as f64) as f32
    };
    let over = used > limit_bytes;
    let color = if over {
        ERR
    } else if ratio >= 0.9 {
        WARN
    } else {
        ACCENT
    };
    ui.horizontal(|ui| {
        ui.label(RichText::new(entry.kind.label()).strong());
        ui.label(
            RichText::new(format!("limit {}", model::format_limit_mib(limit_mib)))
                .small()
                .color(MUTED),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if over {
                ui.label(
                    RichText::new(format!(
                        "over limit by {}",
                        model::format_bytes(used - limit_bytes)
                    ))
                    .small()
                    .color(ERR)
                    .strong(),
                );
            } else {
                ui.label(
                    RichText::new(format!("{:.0}% used", (ratio * 100.0).max(0.0)))
                        .small()
                        .color(MUTED),
                );
            }
        });
    });
    let text = format!(
        "{} used of {}",
        model::format_bytes(used),
        model::format_bytes(limit_bytes)
    );
    ui.add(
        egui::ProgressBar::new(ratio.clamp(0.0, 1.0))
            .desired_width(ui.available_width())
            .fill(color)
            .text(text),
    );
    ui.label(RichText::new(entry.kind.description()).small().color(MUTED));
}
