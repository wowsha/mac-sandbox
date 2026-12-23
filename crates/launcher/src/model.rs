//! Pure launcher logic: constants, the settings data model, validation, free-space
//! and CPU-budget rules, the data-root layout, sandbox folders and usage scanning.
//!
//! Nothing in this module reads or writes the real user configuration: every path
//! and every host probe (free bytes, current time) is passed in by the caller.

use std::fs;
use std::ops::RangeInclusive;
use std::path::{Component, Path, PathBuf};

use macsandbox_policy::Policy;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Product constants
// ---------------------------------------------------------------------------

pub const APP_NAME: &str = "macsandbox";
pub const SCHEMA_VERSION: u32 = 1;

/// The macOS userland this build targets.
pub const MACOS_TARGET_NAME: &str = "macOS 27.3 Golden Gate (build 26C62)";
/// Approximate download size reported by Apple (~24.2 GiB).
pub const MACOS_DOWNLOAD_BYTES: u64 = 25_984_552_141;
/// Apple's Software License Agreement for macOS.
pub const SLA_URL: &str = "https://www.apple.com/legal/sla/docs/macOS27.pdf";

pub const KIB: u64 = 1024;
pub const MIB: u64 = KIB * 1024;
pub const GIB: u64 = MIB * 1024;

/// Default data root when the project disk (`D:`) exists.
pub const DEFAULT_D_DATA_ROOT: &str = r"D:\macos\storage";

/// Recommended free space on the data drive before installing macOS.
pub const RECOMMENDED_FREE_BYTES: u64 = 64 * GIB;
/// Below this much free space, downloads and installs pause.
pub const PAUSE_BELOW_FREE_BYTES: u64 = 5 * GIB;

pub const MAX_SANDBOX_NAME_LEN: usize = 48;

// Default limits, stored in MiB so the TOML file stays integer-exact.
pub const DEFAULT_DOWNLOADS_MIB: u32 = 30 * 1024;
pub const DEFAULT_AOT_MIB: u32 = 8 * 1024;
pub const DEFAULT_SHADERS_MIB: u32 = 2 * 1024;
pub const DEFAULT_JIT_MIB: u32 = 1024;
/// 0.2 GiB (204.8 MiB, rounded to the nearest MiB).
pub const DEFAULT_LOGS_MIB: u32 = 205;
pub const DEFAULT_SANDBOX_MAX_MIB: u32 = 64 * 1024;

// Sane ranges for each limit.
pub const DOWNLOADS_MIB_RANGE: RangeInclusive<u32> = 1024..=1_048_576; // 1..=1024 GiB
pub const AOT_MIB_RANGE: RangeInclusive<u32> = 1024..=262_144; // 1..=256 GiB
pub const SHADERS_MIB_RANGE: RangeInclusive<u32> = 1024..=65_536; // 1..=64 GiB
pub const JIT_MIB_RANGE: RangeInclusive<u32> = 1024..=65_536; // 1..=64 GiB
pub const LOGS_MIB_RANGE: RangeInclusive<u32> = 16..=16_384; // 16 MiB..=16 GiB
pub const SANDBOX_MAX_MIB_RANGE: RangeInclusive<u32> = 1024..=4_194_304; // 1..=4096 GiB

// ---------------------------------------------------------------------------
// Defaults that depend on the host (injected so they can be tested)
// ---------------------------------------------------------------------------

/// Picks the default data root. Drive `D:` (the project disk) wins when it exists;
/// otherwise `%LOCALAPPDATA%\macsandbox\storage` (or `~/.local/share/...`) is used.
pub fn default_data_root(
    drive_d_exists: bool,
    local_app_data: Option<&Path>,
    home_dir: Option<&Path>,
) -> PathBuf {
    if drive_d_exists {
        PathBuf::from(DEFAULT_D_DATA_ROOT)
    } else if let Some(local) = local_app_data {
        local.join("macsandbox").join("storage")
    } else if let Some(home) = home_dir {
        home.join(".local")
            .join("share")
            .join("macsandbox")
            .join("storage")
    } else {
        PathBuf::from("macsandbox-storage")
    }
}

/// Default CPU budget: reserve one physical core for the UI, GPU and I/O.
pub fn default_cores(physical_cores: u32) -> u32 {
    physical_cores.saturating_sub(1).max(1)
}

// ---------------------------------------------------------------------------
// Settings data model (persisted as TOML)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    pub downloads_mib: u32,
    pub aot_mib: u32,
    pub shaders_mib: u32,
    pub jit_mib: u32,
    pub logs_mib: u32,
    pub sandbox_max_mib: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            downloads_mib: DEFAULT_DOWNLOADS_MIB,
            aot_mib: DEFAULT_AOT_MIB,
            shaders_mib: DEFAULT_SHADERS_MIB,
            jit_mib: DEFAULT_JIT_MIB,
            logs_mib: DEFAULT_LOGS_MIB,
            sandbox_max_mib: DEFAULT_SANDBOX_MAX_MIB,
        }
    }
}

impl Limits {
    /// Clamps every limit into its sane range.
    pub fn clamped(&self) -> Self {
        Self {
            downloads_mib: clamp_to_range(self.downloads_mib, &DOWNLOADS_MIB_RANGE),
            aot_mib: clamp_to_range(self.aot_mib, &AOT_MIB_RANGE),
            shaders_mib: clamp_to_range(self.shaders_mib, &SHADERS_MIB_RANGE),
            jit_mib: clamp_to_range(self.jit_mib, &JIT_MIB_RANGE),
            logs_mib: clamp_to_range(self.logs_mib, &LOGS_MIB_RANGE),
            sandbox_max_mib: clamp_to_range(self.sandbox_max_mib, &SANDBOX_MAX_MIB_RANGE),
        }
    }

    /// Sum of the four cache limits plus logs, in MiB.
    pub fn cache_total_mib(&self) -> u64 {
        u64::from(self.aot_mib)
            + u64::from(self.shaders_mib)
            + u64::from(self.jit_mib)
            + u64::from(self.logs_mib)
    }

    /// Sum of downloads plus all caches, in MiB.
    pub fn reserved_total_mib(&self) -> u64 {
        self.cache_total_mib() + u64::from(self.downloads_mib)
    }
}

fn clamp_to_range(value: u32, range: &RangeInclusive<u32>) -> u32 {
    value.clamp(*range.start(), *range.end())
}

/// A persisted record that the user accepted Apple's Software License Agreement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRecord {
    pub accepted_at_unix: u64,
    pub target: String,
    pub sla_url: String,
}

impl ConsentRecord {
    pub fn new(accepted_at_unix: u64) -> Self {
        Self {
            accepted_at_unix,
            target: MACOS_TARGET_NAME.to_owned(),
            sla_url: SLA_URL.to_owned(),
        }
    }

    /// True when the record was given for the current target and license URL.
    pub fn is_current(&self) -> bool {
        self.target == MACOS_TARGET_NAME && self.sla_url == SLA_URL
    }
}

/// State of a recorded macOS download request. Only `Queued` exists in M3.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadStatus {
    /// The request is recorded; there is no download engine yet.
    #[default]
    Queued,
}

impl DownloadStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Queued => "Queued - waiting for download engine",
        }
    }
}

/// Recorded when the user clicks "Download macOS". The real download engine
/// arrives in a later crate; this milestone only persists the request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadRequest {
    pub requested_at_unix: u64,
    pub target: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub status: DownloadStatus,
}

impl DownloadRequest {
    pub fn new(requested_at_unix: u64) -> Self {
        Self {
            requested_at_unix,
            target: MACOS_TARGET_NAME.to_owned(),
            size_bytes: MACOS_DOWNLOAD_BYTES,
            status: DownloadStatus::Queued,
        }
    }

    /// True when the request targets the current macOS release.
    pub fn is_current(&self) -> bool {
        self.target == MACOS_TARGET_NAME
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub schema_version: u32,
    pub setup_completed: bool,
    pub setup_completed_at_unix: Option<u64>,
    pub data_root: PathBuf,
    pub cores: u32,
    pub limits: Limits,
    pub consent: Option<ConsentRecord>,
    pub download_request: Option<DownloadRequest>,
    /// Sandbox capability limits and read-only shared folders. Missing in
    /// older configs, which load with the standard defaults.
    #[serde(default)]
    pub sandbox: Policy,
}

impl Settings {
    /// First-run defaults for a host with the given default data root and core count.
    pub fn fresh(data_root: PathBuf, physical_cores: u32) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            setup_completed: false,
            setup_completed_at_unix: None,
            data_root,
            cores: default_cores(physical_cores),
            limits: Limits::default(),
            consent: None,
            download_request: None,
            sandbox: Policy::standard(),
        }
    }

    /// Makes a loaded configuration safe to use on this host: clamps the CPU and
    /// cache budgets, and replaces an unusable data root with `fallback_data_root`
    /// (forcing setup to run again when that happened).
    pub fn sanitized_for(mut self, physical_cores: u32, fallback_data_root: &Path) -> Self {
        self.schema_version = SCHEMA_VERSION;
        self.cores = clamp_cores(self.cores, physical_cores);
        self.limits = self.limits.clamped();
        if validate_data_root(&self.data_root).is_err() {
            self.data_root = fallback_data_root.to_path_buf();
            self.setup_completed = false;
            self.setup_completed_at_unix = None;
        }
        // Drop shared folders that are invalid or overlap the data root so a
        // hand-edited config can never expose a protected host location.
        self.sandbox.retain_valid(&[self.data_root.clone()]);
        self
    }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

pub fn validate_cores(cores: u32, physical_cores: u32) -> Result<(), String> {
    let max = physical_cores.max(1);
    if (1..=max).contains(&cores) {
        Ok(())
    } else {
        Err(format!(
            "CPU budget must be between 1 and {max} (this PC reports {max} physical cores), but is {cores}."
        ))
    }
}

pub fn clamp_cores(cores: u32, physical_cores: u32) -> u32 {
    cores.clamp(1, physical_cores.max(1))
}

/// Trims whitespace and strips one pair of surrounding double quotes.
pub fn normalize_path_input(input: &str) -> PathBuf {
    let trimmed = input.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(trimmed);
    PathBuf::from(unquoted.trim())
}

pub fn validate_data_root(path: &Path) -> Result<(), String> {
    let raw = path.as_os_str().to_string_lossy();
    if raw.trim().is_empty() {
        return Err("The data folder path cannot be empty.".to_owned());
    }
    if raw.contains('\0') {
        return Err("The data folder path contains an invalid character.".to_owned());
    }
    if !path.is_absolute() {
        return Err(format!(
            "The data folder path must be an absolute path (got \"{}\").",
            raw.trim()
        ));
    }
    if let Ok(meta) = fs::metadata(path)
        && !meta.is_dir()
    {
        return Err(format!(
            "The data folder path points to a file, not a folder: {}",
            path.display()
        ));
    }
    Ok(())
}

fn check_limit(
    errors: &mut Vec<String>,
    label: &str,
    mib: u32,
    range: &RangeInclusive<u32>,
    default_desc: &str,
) {
    if !range.contains(&mib) {
        errors.push(format!(
            "{label} must be between {} and {} (currently {}; default {default_desc}).",
            format_limit_mib(*range.start()),
            format_limit_mib(*range.end()),
            format_limit_mib(mib)
        ));
    }
}

/// Validates the cache and download limits (everything except the per-sandbox size).
pub fn validate_cache_limits(limits: &Limits) -> Vec<String> {
    let mut errors = Vec::new();
    check_limit(
        &mut errors,
        "Downloads limit",
        limits.downloads_mib,
        &DOWNLOADS_MIB_RANGE,
        "30 GiB",
    );
    check_limit(
        &mut errors,
        "AOT cache limit",
        limits.aot_mib,
        &AOT_MIB_RANGE,
        "8 GiB",
    );
    check_limit(
        &mut errors,
        "Shader cache limit",
        limits.shaders_mib,
        &SHADERS_MIB_RANGE,
        "2 GiB",
    );
    check_limit(
        &mut errors,
        "JIT disk cache limit",
        limits.jit_mib,
        &JIT_MIB_RANGE,
        "1 GiB",
    );
    check_limit(
        &mut errors,
        "Logs limit",
        limits.logs_mib,
        &LOGS_MIB_RANGE,
        "0.2 GiB",
    );
    errors
}

pub fn validate_sandbox_max(sandbox_max_mib: u32) -> Option<String> {
    let mut errors = Vec::new();
    check_limit(
        &mut errors,
        "Per-sandbox data limit",
        sandbox_max_mib,
        &SANDBOX_MAX_MIB_RANGE,
        "64 GiB",
    );
    errors.pop()
}

/// Validates every limit, including the per-sandbox data limit.
pub fn validate_limits(limits: &Limits) -> Vec<String> {
    let mut errors = validate_cache_limits(limits);
    if let Some(err) = validate_sandbox_max(limits.sandbox_max_mib) {
        errors.push(err);
    }
    errors
}

// ---------------------------------------------------------------------------
// Free-space guards
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskSpaceLevel {
    /// At least the recommended 64 GiB is free.
    Ok,
    /// Free space could not be determined.
    Unknown,
    /// Between 5 GiB and 64 GiB free: allowed, but warn.
    Warning,
    /// Below 5 GiB free: downloads and installs pause; setup will not continue.
    Critical,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskSpaceAdvice {
    pub level: DiskSpaceLevel,
    pub message: String,
}

/// Classifies free space on the chosen data drive.
pub fn disk_space_advice(free_bytes: Option<u64>) -> DiskSpaceAdvice {
    match free_bytes {
        None => DiskSpaceAdvice {
            level: DiskSpaceLevel::Unknown,
            message: "Free space for this folder could not be determined.".to_owned(),
        },
        Some(free) if free < PAUSE_BELOW_FREE_BYTES => DiskSpaceAdvice {
            level: DiskSpaceLevel::Critical,
            message: format!(
                "Only {} free - macsandbox pauses downloads and installs below {} free. Choose another drive or free some space.",
                format_bytes(free),
                format_bytes(PAUSE_BELOW_FREE_BYTES)
            ),
        },
        Some(free) if free < RECOMMENDED_FREE_BYTES => DiskSpaceAdvice {
            level: DiskSpaceLevel::Warning,
            message: format!(
                "Only {} free. Installing macOS needs about {} and works best with {} free; operations pause below {}. You can continue, but another drive would be safer.",
                format_bytes(free),
                format_bytes(MACOS_DOWNLOAD_BYTES),
                format_bytes(RECOMMENDED_FREE_BYTES),
                format_bytes(PAUSE_BELOW_FREE_BYTES)
            ),
        },
        Some(free) => DiskSpaceAdvice {
            level: DiskSpaceLevel::Ok,
            message: format!(
                "{} free - meets the recommended {} for installing macOS.",
                format_bytes(free),
                format_bytes(RECOMMENDED_FREE_BYTES)
            ),
        },
    }
}

/// Returns an error when free space is below the pause threshold.
pub fn storage_gate_error(free_bytes: Option<u64>) -> Option<String> {
    match free_bytes {
        Some(free) if free < PAUSE_BELOW_FREE_BYTES => Some(format!(
            "At least {} of free space is required on the data drive (currently {} free). macsandbox pauses below that level; choose another drive or free some space.",
            format_bytes(PAUSE_BELOW_FREE_BYTES),
            format_bytes(free)
        )),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Wizard steps
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WizardStep {
    Welcome,
    Storage,
    Caches,
    Sandbox,
    Download,
    Finish,
}

impl WizardStep {
    pub const ALL: [Self; 6] = [
        Self::Welcome,
        Self::Storage,
        Self::Caches,
        Self::Sandbox,
        Self::Download,
        Self::Finish,
    ];

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|s| *s == self).unwrap_or(0)
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::Welcome => "Welcome",
            Self::Storage => "Storage & disk",
            Self::Caches => "Caches & CPU",
            Self::Sandbox => "Sandbox rules",
            Self::Download => "Download macOS",
            Self::Finish => "Finish",
        }
    }

    pub fn next(self) -> Option<Self> {
        Self::ALL.get(self.index() + 1).copied()
    }

    pub fn prev(self) -> Option<Self> {
        self.index()
            .checked_sub(1)
            .and_then(|i| Self::ALL.get(i).copied())
    }
}

/// Everything that must be fixed before leaving `step` via "Next"/"Finish".
pub fn validate_step(
    step: WizardStep,
    settings: &Settings,
    physical_cores: u32,
    free_bytes: Option<u64>,
) -> Vec<String> {
    match step {
        WizardStep::Storage => {
            let mut errors = Vec::new();
            if let Err(err) = validate_data_root(&settings.data_root) {
                errors.push(err);
            }
            if let Some(err) = validate_sandbox_max(settings.limits.sandbox_max_mib) {
                errors.push(err);
            }
            if let Some(err) = storage_gate_error(free_bytes) {
                errors.push(err);
            }
            errors
        }
        WizardStep::Caches => {
            let mut errors = Vec::new();
            if let Err(err) = validate_cores(settings.cores, physical_cores) {
                errors.push(err);
            }
            errors.extend(validate_cache_limits(&settings.limits));
            errors
        }
        WizardStep::Sandbox => validate_sandbox(&settings.sandbox, &settings.data_root)
            .err()
            .into_iter()
            .collect(),
        WizardStep::Welcome | WizardStep::Download | WizardStep::Finish => Vec::new(),
    }
}

/// Validates the sandbox policy for the launcher's current data root.
pub fn validate_sandbox(policy: &Policy, data_root: &Path) -> Result<(), String> {
    policy
        .validate_with(&[data_root.to_path_buf()])
        .map_err(|err| format!("Sandbox rules: {err}"))
}

/// Builds a validated shared-folder entry for the launcher's current data root.
pub fn add_shared_folder(
    policy: &mut Policy,
    data_root: &Path,
    host_path: &Path,
    name: Option<&str>,
) -> Result<String, String> {
    let denied = [data_root.to_path_buf()];
    match name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => {
            policy
                .add_shared_folder_with(host_path, name, &denied)
                .map_err(|err| err.to_string())?;
            Ok(name.to_string())
        }
        None => policy
            .add_shared_folder_auto_with(host_path, &denied)
            .map_err(|err| err.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Consent and download request state transitions
// ---------------------------------------------------------------------------

/// Applies the consent checkbox. Checking records (or keeps) the acceptance
/// timestamp; unchecking withdraws consent and cancels any queued request.
pub fn apply_consent_choice(settings: &mut Settings, checked: bool, now_unix: u64) {
    if checked {
        let keep = settings
            .consent
            .as_ref()
            .filter(|record| record.is_current())
            .cloned();
        settings.consent = Some(keep.unwrap_or_else(|| ConsentRecord::new(now_unix)));
    } else {
        settings.consent = None;
        settings.download_request = None;
    }
}

/// Handles a click on "Download macOS". Consent must be checked. The first call
/// records the request (returning `Ok(true)`); later calls keep the existing
/// record and return `Ok(false)`.
pub fn request_macos_download(
    settings: &mut Settings,
    consent_checked: bool,
    now_unix: u64,
) -> Result<bool, String> {
    if !consent_checked {
        return Err(
            "Accept Apple's Software License Agreement before requesting the macOS download."
                .to_owned(),
        );
    }
    apply_consent_choice(settings, true, now_unix);
    if settings
        .download_request
        .as_ref()
        .is_some_and(DownloadRequest::is_current)
    {
        return Ok(false);
    }
    settings.download_request = Some(DownloadRequest::new(now_unix));
    Ok(true)
}

// ---------------------------------------------------------------------------
// Human-readable formatting
// ---------------------------------------------------------------------------

/// Formats a byte count with binary units, e.g. `0 B`, `1.5 KiB`, `30 GiB`, `24.2 GiB`.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < KIB {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / KIB as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    let text = format!("{value:.1}");
    let text = text.strip_suffix(".0").unwrap_or(&text);
    format!("{text} {}", UNITS[unit])
}

/// Formats a size given in MiB (limits are stored in MiB).
pub fn format_limit_mib(mib: u32) -> String {
    format_bytes(u64::from(mib) * MIB)
}

/// Formats a Unix timestamp as `YYYY-MM-DD HH:MM UTC`.
pub fn format_unix_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        rem / 3600,
        (rem % 3600) / 60
    )
}

/// Converts days since 1970-01-01 to a proleptic Gregorian (year, month, day).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day)
}

// ---------------------------------------------------------------------------
// Data-root layout
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutEntry {
    /// Folder path relative to the data root, using `/` as separator.
    pub relative: &'static str,
    pub purpose: &'static str,
}

/// Folders created inside the data root, in display order.
pub const LAYOUT: [LayoutEntry; 7] = [
    LayoutEntry {
        relative: "system",
        purpose: "Read-only macOS base system",
    },
    LayoutEntry {
        relative: "downloads",
        purpose: "Apple downloads and installers (size-limited)",
    },
    LayoutEntry {
        relative: "sandboxes",
        purpose: "One folder per sandbox with its private writable data",
    },
    LayoutEntry {
        relative: "cache/shaders",
        purpose: "Compiled shader cache",
    },
    LayoutEntry {
        relative: "cache/aot",
        purpose: "Ahead-of-time translated code cache",
    },
    LayoutEntry {
        relative: "cache/jit",
        purpose: "JIT translation disk cache",
    },
    LayoutEntry {
        relative: "cache/logs",
        purpose: "Sandbox logs",
    },
];

pub fn layout_path(root: &Path, entry: &LayoutEntry) -> PathBuf {
    root.join(entry.relative)
}

pub fn system_dir(root: &Path) -> PathBuf {
    root.join("system")
}

pub fn downloads_dir(root: &Path) -> PathBuf {
    root.join("downloads")
}

pub fn sandboxes_dir(root: &Path) -> PathBuf {
    root.join("sandboxes")
}

pub fn sandbox_path(root: &Path, name: &str) -> PathBuf {
    sandboxes_dir(root).join(name)
}

/// Creates the data root and every layout folder inside it (idempotent).
pub fn ensure_data_root(root: &Path) -> Result<(), String> {
    fs::create_dir_all(root)
        .map_err(|err| format!("Could not create data folder {}: {err}", root.display()))?;
    for entry in &LAYOUT {
        let path = layout_path(root, entry);
        fs::create_dir_all(&path)
            .map_err(|err| format!("Could not create {}: {err}", path.display()))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cache / download usage
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BudgetKind {
    Downloads,
    Aot,
    Shaders,
    Jit,
    Logs,
}

impl BudgetKind {
    pub const ALL: [Self; 5] = [
        Self::Downloads,
        Self::Aot,
        Self::Shaders,
        Self::Jit,
        Self::Logs,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Downloads => "Downloads",
            Self::Aot => "AOT cache",
            Self::Shaders => "Shader cache",
            Self::Jit => "JIT disk cache",
            Self::Logs => "Logs",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Downloads => "Apple macOS images and installers kept in downloads\\",
            Self::Aot => "Ahead-of-time translated code cache in cache\\aot\\",
            Self::Shaders => "Compiled shader cache in cache\\shaders\\",
            Self::Jit => "JIT translation cache in cache\\jit\\",
            Self::Logs => "Sandbox logs in cache\\logs\\",
        }
    }

    /// Folder relative to the data root that this budget covers.
    pub fn relative_dir(self) -> &'static str {
        match self {
            Self::Downloads => "downloads",
            Self::Aot => "cache/aot",
            Self::Shaders => "cache/shaders",
            Self::Jit => "cache/jit",
            Self::Logs => "cache/logs",
        }
    }

    pub fn dir(self, root: &Path) -> PathBuf {
        root.join(self.relative_dir())
    }

    pub fn limit_mib(self, limits: &Limits) -> u32 {
        match self {
            Self::Downloads => limits.downloads_mib,
            Self::Aot => limits.aot_mib,
            Self::Shaders => limits.shaders_mib,
            Self::Jit => limits.jit_mib,
            Self::Logs => limits.logs_mib,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetUsage {
    pub kind: BudgetKind,
    pub used_bytes: u64,
    pub limit_mib: u32,
}

impl BudgetUsage {
    pub fn limit_bytes(&self) -> u64 {
        u64::from(self.limit_mib) * MIB
    }

    /// Fraction of the limit in use, clamped to `0.0..=1.0` for progress bars.
    pub fn fraction(&self) -> f32 {
        let limit = self.limit_bytes().max(1) as f64;
        ((self.used_bytes as f64 / limit).min(1.0)) as f32
    }

    pub fn percent(&self) -> f32 {
        let limit = self.limit_bytes().max(1) as f64;
        (self.used_bytes as f64 / limit * 100.0) as f32
    }

    pub fn over_limit(&self) -> bool {
        self.used_bytes > self.limit_bytes()
    }
}

/// Best-effort recursive size of `root`. Unreadable entries are skipped and
/// symbolic links are not followed, so this never fails and never loops.
pub fn dir_size_bytes(root: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if file_type.is_file()
                && let Ok(meta) = entry.metadata()
            {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Scans the downloads and cache folders of `root` and reports usage per budget.
pub fn scan_usage(root: &Path, limits: &Limits) -> Vec<BudgetUsage> {
    BudgetKind::ALL
        .iter()
        .map(|kind| BudgetUsage {
            kind: *kind,
            used_bytes: dir_size_bytes(&kind.dir(root)),
            limit_mib: kind.limit_mib(limits),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Sandboxes
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sandbox {
    pub name: String,
    pub path: PathBuf,
}

/// A sandbox name is letters, digits, `-` and `_`, starting with a letter or digit,
/// at most 48 characters, and not a reserved Windows device name.
pub fn validate_sandbox_name(name: &str) -> Result<(), String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Enter a name for the sandbox.".to_owned());
    }
    if name.chars().count() > MAX_SANDBOX_NAME_LEN {
        return Err(format!(
            "Sandbox names can be at most {MAX_SANDBOX_NAME_LEN} characters long."
        ));
    }
    let Some(first) = name.chars().next() else {
        return Err("Enter a name for the sandbox.".to_owned());
    };
    if !first.is_ascii_alphanumeric() {
        return Err("Sandbox names must start with a letter or digit.".to_owned());
    }
    if let Some(bad) = name
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || *c == '-' || *c == '_'))
    {
        return Err(format!(
            "\"{bad}\" is not allowed in sandbox names. Use letters, digits, '-' and '_' only."
        ));
    }
    if is_reserved_windows_name(name) {
        return Err(format!(
            "\"{name}\" is a reserved device name on Windows. Choose another name."
        ));
    }
    Ok(())
}

fn is_reserved_windows_name(name: &str) -> bool {
    const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];
    let upper = name.to_ascii_uppercase();
    if RESERVED.contains(&upper.as_str()) {
        return true;
    }
    let digits = upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"));
    matches!(digits, Some(d) if d.len() == 1 && matches!(d.as_bytes()[0], b'1'..=b'9'))
}

/// Guards deletion: a single normal path component without separators or quotes.
fn is_safe_child_name(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    if name.contains(['/', '\\', ':', '\0']) {
        return false;
    }
    let mut components = Path::new(name).components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(_)), None)
    )
}

/// Lists sandbox folders under `<root>/sandboxes`, sorted case-insensitively.
/// A missing sandboxes folder simply yields an empty list.
pub fn list_sandboxes(root: &Path) -> Vec<Sandbox> {
    let dir = sandboxes_dir(root);
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut sandboxes: Vec<Sandbox> = entries
        .flatten()
        .filter(|entry| {
            entry
                .file_type()
                .map(|file_type| file_type.is_dir())
                .unwrap_or(false)
        })
        .map(|entry| Sandbox {
            name: entry.file_name().to_string_lossy().into_owned(),
            path: entry.path(),
        })
        .collect();
    sandboxes.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.name.cmp(&b.name))
    });
    sandboxes
}

/// Creates the writable data folder for a new sandbox record.
pub fn create_sandbox(root: &Path, name: &str) -> Result<PathBuf, String> {
    let name = name.trim();
    validate_sandbox_name(name)?;
    if list_sandboxes(root)
        .iter()
        .any(|existing| existing.name.eq_ignore_ascii_case(name))
    {
        return Err(format!("A sandbox named \"{name}\" already exists."));
    }
    let dir = sandbox_path(root, name);
    fs::create_dir_all(sandboxes_dir(root))
        .map_err(|err| format!("Could not create {}: {err}", sandboxes_dir(root).display()))?;
    fs::create_dir(&dir).map_err(|err| {
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            format!("A sandbox named \"{name}\" already exists.")
        } else {
            format!("Could not create {}: {err}", dir.display())
        }
    })?;
    Ok(dir)
}

/// Deletes a sandbox's writable data folder. Symbolic links are refused.
pub fn delete_sandbox(root: &Path, name: &str) -> Result<(), String> {
    if !is_safe_child_name(name) {
        return Err("Invalid sandbox name.".to_owned());
    }
    let dir = sandbox_path(root, name);
    let meta =
        fs::symlink_metadata(&dir).map_err(|_| format!("Sandbox \"{name}\" does not exist."))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Refusing to delete \"{}\" because it is a symbolic link.",
            dir.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!(
            "Refusing to delete \"{}\" because it is not a folder.",
            dir.display()
        ));
    }
    fs::remove_dir_all(&dir).map_err(|err| format!("Could not delete {}: {err}", dir.display()))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use macsandbox_policy::SharedFolder;
    use tempfile::TempDir;

    fn temp_root() -> (TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("storage");
        (dir, root)
    }

    #[test]
    fn target_and_defaults_match_product_decisions() {
        assert_eq!(MACOS_TARGET_NAME, "macOS 27.3 Golden Gate (build 26C62)");
        assert_eq!(SLA_URL, "https://www.apple.com/legal/sla/docs/macOS27.pdf");
        let gib = MACOS_DOWNLOAD_BYTES as f64 / GIB as f64;
        assert!((gib - 24.2).abs() < 0.01, "download size is {gib} GiB");

        let limits = Limits::default();
        assert_eq!(limits.downloads_mib, 30 * 1024);
        assert_eq!(limits.aot_mib, 8 * 1024);
        assert_eq!(limits.shaders_mib, 2 * 1024);
        assert_eq!(limits.jit_mib, 1024);
        assert_eq!(limits.logs_mib, 205);
        assert_eq!(limits.sandbox_max_mib, 64 * 1024);
        assert_eq!(DEFAULT_DOWNLOADS_MIB, 30_720);
        assert_eq!(DEFAULT_AOT_MIB, 8_192);
        assert_eq!(DEFAULT_SHADERS_MIB, 2_048);
        assert_eq!(DEFAULT_JIT_MIB, 1_024);
        assert_eq!(DEFAULT_LOGS_MIB, 205);
        assert_eq!(DEFAULT_SANDBOX_MAX_MIB, 65_536);
        assert!(validate_limits(&limits).is_empty());
        assert_eq!(RECOMMENDED_FREE_BYTES, 64 * GIB);
        assert_eq!(PAUSE_BELOW_FREE_BYTES, 5 * GIB);
    }

    #[test]
    fn default_data_root_prefers_drive_d_then_local_app_data_then_home() {
        let local = Path::new(r"C:\Users\me\AppData\Local");
        let home = Path::new(r"C:\Users\me");
        assert_eq!(
            default_data_root(true, Some(local), Some(home)),
            PathBuf::from(r"D:\macos\storage")
        );
        assert_eq!(
            default_data_root(false, Some(local), Some(home)),
            PathBuf::from(r"C:\Users\me\AppData\Local")
                .join("macsandbox")
                .join("storage")
        );
        assert_eq!(
            default_data_root(false, None, Some(home)),
            PathBuf::from(r"C:\Users\me")
                .join(".local")
                .join("share")
                .join("macsandbox")
                .join("storage")
        );
        assert_eq!(
            default_data_root(false, None, None),
            PathBuf::from("macsandbox-storage")
        );
    }

    #[test]
    fn default_cores_reserves_one_core_and_never_returns_zero() {
        assert_eq!(default_cores(16), 15);
        assert_eq!(default_cores(4), 3);
        assert_eq!(default_cores(2), 1);
        assert_eq!(default_cores(1), 1);
        assert_eq!(default_cores(0), 1);
    }

    #[test]
    fn validate_cores_checks_range() {
        assert!(validate_cores(1, 8).is_ok());
        assert!(validate_cores(8, 8).is_ok());
        assert!(validate_cores(0, 8).is_err());
        let err = validate_cores(9, 8).unwrap_err();
        assert!(err.contains("between 1 and 8"), "{err}");
        // A host that reports zero physical cores is treated as one core.
        assert!(validate_cores(1, 0).is_ok());
        assert!(validate_cores(2, 0).is_err());
    }

    #[test]
    fn clamp_cores_keeps_value_in_range() {
        assert_eq!(clamp_cores(0, 8), 1);
        assert_eq!(clamp_cores(5, 8), 5);
        assert_eq!(clamp_cores(99, 8), 8);
        assert_eq!(clamp_cores(4, 0), 1);
    }

    #[test]
    fn limit_validation_reports_each_out_of_range_field() {
        let limits = Limits {
            downloads_mib: 0,
            aot_mib: u32::MAX,
            shaders_mib: 1,
            jit_mib: 0,
            logs_mib: 1,
            sandbox_max_mib: 0,
        };
        let errors = validate_limits(&limits);
        assert_eq!(errors.len(), 6, "{errors:#?}");
        for (needle, errors) in [
            ("Downloads limit", &errors[0]),
            ("AOT cache limit", &errors[1]),
            ("Shader cache limit", &errors[2]),
            ("JIT disk cache limit", &errors[3]),
            ("Logs limit", &errors[4]),
            ("Per-sandbox data limit", &errors[5]),
        ] {
            assert!(errors.contains(needle), "{errors}");
        }
        // Cache-only validation skips the sandbox limit.
        assert_eq!(validate_cache_limits(&limits).len(), 5);
        assert!(validate_sandbox_max(DEFAULT_SANDBOX_MAX_MIB).is_none());
        assert!(validate_sandbox_max(1024).is_none());
        assert!(validate_sandbox_max(1023).is_some());
    }

    #[test]
    fn clamped_limits_fall_back_into_range() {
        let limits = Limits {
            downloads_mib: 0,
            aot_mib: u32::MAX,
            shaders_mib: 0,
            jit_mib: 1,
            logs_mib: 0,
            sandbox_max_mib: 0,
        };
        let clamped = limits.clamped();
        assert_eq!(clamped.downloads_mib, *DOWNLOADS_MIB_RANGE.start());
        assert_eq!(clamped.aot_mib, *AOT_MIB_RANGE.end());
        assert_eq!(clamped.shaders_mib, *SHADERS_MIB_RANGE.start());
        assert_eq!(clamped.jit_mib, *JIT_MIB_RANGE.start());
        assert_eq!(clamped.logs_mib, *LOGS_MIB_RANGE.start());
        assert_eq!(clamped.sandbox_max_mib, *SANDBOX_MAX_MIB_RANGE.start());
        assert!(validate_limits(&clamped).is_empty());
        assert_eq!(Limits::default().clamped(), Limits::default());
    }

    #[test]
    fn data_root_validation_rejects_empty_relative_and_file_paths() {
        assert!(validate_data_root(Path::new("")).is_err());
        assert!(validate_data_root(Path::new("   ")).is_err());
        assert!(validate_data_root(Path::new("relative/folder")).is_err());

        let dir = tempfile::tempdir().expect("temp dir");
        let absolute = dir.path().join("storage");
        assert!(validate_data_root(&absolute).is_ok());
        fs::create_dir_all(&absolute).expect("mkdir");
        assert!(validate_data_root(&absolute).is_ok());

        let file = dir.path().join("a-file");
        fs::write(&file, b"x").expect("write file");
        let err = validate_data_root(&file).unwrap_err();
        assert!(err.contains("not a folder"), "{err}");
    }

    #[test]
    fn normalize_path_input_trims_whitespace_and_quotes() {
        assert_eq!(
            normalize_path_input("  \"D:\\macos\\storage\"  "),
            PathBuf::from("D:\\macos\\storage")
        );
        assert_eq!(
            normalize_path_input(" /tmp/storage "),
            PathBuf::from("/tmp/storage")
        );
        assert_eq!(
            normalize_path_input("\"unbalanced"),
            PathBuf::from("\"unbalanced")
        );
        assert_eq!(normalize_path_input("   "), PathBuf::new());
    }

    #[test]
    fn disk_space_advice_levels_follow_thresholds() {
        assert_eq!(disk_space_advice(None).level, DiskSpaceLevel::Unknown);
        let low = disk_space_advice(Some(4 * GIB));
        assert_eq!(low.level, DiskSpaceLevel::Critical);
        assert!(low.message.contains("pauses"));
        assert_eq!(
            disk_space_advice(Some(PAUSE_BELOW_FREE_BYTES - 1)).level,
            DiskSpaceLevel::Critical
        );
        let warn = disk_space_advice(Some(PAUSE_BELOW_FREE_BYTES));
        assert_eq!(warn.level, DiskSpaceLevel::Warning);
        assert!(warn.message.contains("64 GiB"));
        assert_eq!(
            disk_space_advice(Some(RECOMMENDED_FREE_BYTES - 1)).level,
            DiskSpaceLevel::Warning
        );
        let ok = disk_space_advice(Some(RECOMMENDED_FREE_BYTES));
        assert_eq!(ok.level, DiskSpaceLevel::Ok);
        assert_eq!(disk_space_advice(Some(126 * GIB)).level, DiskSpaceLevel::Ok);
    }

    #[test]
    fn storage_gate_blocks_only_below_pause_threshold() {
        assert!(storage_gate_error(None).is_none());
        assert!(storage_gate_error(Some(PAUSE_BELOW_FREE_BYTES)).is_none());
        assert!(storage_gate_error(Some(100 * GIB)).is_none());
        let err =
            storage_gate_error(Some(PAUSE_BELOW_FREE_BYTES - 1)).expect("below pause threshold");
        assert!(err.contains("5 GiB"), "{err}");
    }

    #[test]
    fn wizard_steps_navigate_in_order() {
        assert_eq!(WizardStep::ALL.len(), 6);
        assert_eq!(WizardStep::Welcome.index(), 0);
        assert_eq!(WizardStep::Finish.index(), 5);
        assert_eq!(WizardStep::Welcome.prev(), None);
        assert_eq!(WizardStep::Finish.next(), None);
        let mut step = WizardStep::Welcome;
        let mut seen = vec![step];
        while let Some(next) = step.next() {
            assert_eq!(next.prev(), Some(step));
            seen.push(next);
            step = next;
        }
        assert_eq!(seen, WizardStep::ALL.to_vec());
        assert_eq!(WizardStep::Storage.title(), "Storage & disk");
    }

    #[test]
    fn validate_step_gates_storage_and_caches() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("storage");
        let mut settings = Settings::fresh(root.clone(), 8);
        let free = Some(100 * GIB);

        for step in [
            WizardStep::Welcome,
            WizardStep::Sandbox,
            WizardStep::Download,
            WizardStep::Finish,
        ] {
            assert!(validate_step(step, &settings, 8, None).is_empty());
        }
        assert!(validate_step(WizardStep::Storage, &settings, 8, free).is_empty());
        assert!(validate_step(WizardStep::Caches, &settings, 8, free).is_empty());

        // Invalid sandbox rules block the Sandbox step.
        settings.sandbox.shared_folders.push(SharedFolder {
            host_path: PathBuf::from("relative"),
            name: "bad".into(),
            read_only: true,
        });
        assert!(!validate_step(WizardStep::Sandbox, &settings, 8, free).is_empty());
        settings.sandbox.shared_folders.clear();

        // Bad path blocks Storage.
        settings.data_root = PathBuf::from("relative");
        assert!(!validate_step(WizardStep::Storage, &settings, 8, None).is_empty());
        settings.data_root = root;

        // Too little free space blocks Storage.
        let errors = validate_step(WizardStep::Storage, &settings, 8, Some(2 * GIB));
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("At least 5 GiB"), "{}", errors[0]);

        // Out-of-range sandbox limit blocks Storage.
        settings.limits.sandbox_max_mib = 1;
        assert!(!validate_step(WizardStep::Storage, &settings, 8, free).is_empty());
        settings.limits.sandbox_max_mib = DEFAULT_SANDBOX_MAX_MIB;

        // CPU budget out of range blocks Caches.
        settings.cores = 9;
        assert!(!validate_step(WizardStep::Caches, &settings, 8, free).is_empty());
        settings.cores = 0;
        assert!(!validate_step(WizardStep::Caches, &settings, 8, free).is_empty());
        settings.cores = 7;

        // Cache limits out of range block Caches.
        settings.limits.aot_mib = 10;
        assert!(!validate_step(WizardStep::Caches, &settings, 8, free).is_empty());
    }

    #[test]
    fn format_bytes_is_human_readable() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1 KiB");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(205 * MIB), "205 MiB");
        assert_eq!(format_bytes(30 * GIB), "30 GiB");
        assert_eq!(format_bytes(MACOS_DOWNLOAD_BYTES), "24.2 GiB");
        assert_eq!(format_bytes(64 * GIB), "64 GiB");
        assert_eq!(format_bytes(16 * 1024 * GIB), "16 TiB");
        assert_eq!(format_limit_mib(DEFAULT_DOWNLOADS_MIB), "30 GiB");
        assert_eq!(format_limit_mib(DEFAULT_LOGS_MIB), "205 MiB");
        assert_eq!(format_limit_mib(DEFAULT_SANDBOX_MAX_MIB), "64 GiB");
    }

    #[test]
    fn format_unix_utc_formats_known_timestamps() {
        assert_eq!(format_unix_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_unix_utc(1_700_000_000), "2023-11-14 22:13 UTC");
        // Leap day.
        assert_eq!(format_unix_utc(1_709_164_800), "2024-02-29 00:00 UTC");
        // End of a year.
        assert_eq!(format_unix_utc(1_735_689_599), "2024-12-31 23:59 UTC");
        assert_eq!(format_unix_utc(1_735_689_600), "2025-01-01 00:00 UTC");
    }

    #[test]
    fn ensure_data_root_creates_the_documented_layout() {
        let (_guard, root) = temp_root();
        ensure_data_root(&root).expect("create layout");
        for expected in [
            "system",
            "downloads",
            "sandboxes",
            "cache/shaders",
            "cache/aot",
            "cache/jit",
            "cache/logs",
        ] {
            assert!(root.join(expected).is_dir(), "missing {expected}");
        }
        // Idempotent.
        ensure_data_root(&root).expect("create layout again");
        assert_eq!(LAYOUT.len(), 7);

        // A file in the way is reported, not panicked on.
        let dir = tempfile::tempdir().expect("temp dir");
        let file_root = dir.path().join("storage-file");
        fs::write(&file_root, b"not a folder").expect("write");
        let err = ensure_data_root(&file_root).unwrap_err();
        assert!(err.contains("Could not create data folder"), "{err}");
    }

    #[test]
    fn layout_path_joins_relative_entries() {
        let root = Path::new("some-root");
        for entry in &LAYOUT {
            let path = layout_path(root, entry);
            assert!(path.starts_with(root));
            assert!(path.ends_with(Path::new(entry.relative)));
        }
        assert_eq!(system_dir(root), root.join("system"));
        assert_eq!(downloads_dir(root), root.join("downloads"));
        assert_eq!(sandboxes_dir(root), root.join("sandboxes"));
    }

    #[test]
    fn budget_usage_reports_fractions_and_over_limit() {
        let usage = BudgetUsage {
            kind: BudgetKind::Aot,
            used_bytes: 5 * GIB,
            limit_mib: DEFAULT_AOT_MIB,
        };
        assert_eq!(usage.limit_bytes(), 8 * GIB);
        assert!((usage.fraction() - 0.625).abs() < 1e-6);
        assert!((usage.percent() - 62.5).abs() < 1e-3);
        assert!(!usage.over_limit());

        let over = BudgetUsage {
            used_bytes: 10 * GIB,
            ..usage
        };
        assert_eq!(over.fraction(), 1.0);
        assert!(over.over_limit());

        let zero_limit = BudgetUsage {
            limit_mib: 0,
            used_bytes: 1,
            ..usage
        };
        assert_eq!(zero_limit.fraction(), 1.0);
        assert!(zero_limit.over_limit());
    }

    #[test]
    fn scan_usage_sums_sandbox_budget_folders() {
        let (_guard, root) = temp_root();
        let limits = Limits::default();
        // Missing folders read as zero.
        for usage in scan_usage(&root, &limits) {
            assert_eq!(usage.used_bytes, 0);
        }

        ensure_data_root(&root).expect("layout");
        fs::write(
            root.join("downloads").join("installer.bin"),
            vec![0u8; 4096],
        )
        .expect("write");
        fs::create_dir_all(root.join("cache/aot/nested")).expect("mkdir");
        fs::write(root.join("cache/aot/nested/code.bin"), vec![0u8; 1024]).expect("write");
        fs::write(root.join("cache/logs/run.log"), vec![0u8; 10]).expect("write");
        // Files outside budget folders are ignored.
        fs::write(root.join("system").join("ignored.bin"), vec![0u8; 9999]).expect("write");

        let usage = scan_usage(&root, &limits);
        let by_kind = |kind: BudgetKind| {
            usage
                .iter()
                .find(|u| u.kind == kind)
                .expect("kind")
                .used_bytes
        };
        assert_eq!(by_kind(BudgetKind::Downloads), 4096);
        assert_eq!(by_kind(BudgetKind::Aot), 1024);
        assert_eq!(by_kind(BudgetKind::Shaders), 0);
        assert_eq!(by_kind(BudgetKind::Jit), 0);
        assert_eq!(by_kind(BudgetKind::Logs), 10);
        assert_eq!(usage.len(), 5);
        assert_eq!(BudgetKind::Aot.limit_mib(&limits), DEFAULT_AOT_MIB);
        assert_eq!(BudgetKind::Aot.dir(&root), root.join("cache/aot"));
        assert_eq!(
            BudgetKind::Downloads.limit_mib(&limits),
            DEFAULT_DOWNLOADS_MIB
        );
    }

    #[test]
    fn total_limits_sum_correctly() {
        let limits = Limits::default();
        assert_eq!(limits.cache_total_mib(), 8192 + 2048 + 1024 + 205);
        assert_eq!(
            limits.reserved_total_mib(),
            30_720 + 8192 + 2048 + 1024 + 205
        );
    }

    #[test]
    fn sandbox_names_are_validated() {
        for good in [
            "work",
            "test-1",
            "A_b",
            "0",
            "macOS",
            &"a".repeat(48),
            " CON-x",
        ] {
            assert!(
                validate_sandbox_name(good).is_ok(),
                "{good:?} should be valid"
            );
        }
        assert!(validate_sandbox_name("  work  ").is_ok());
        for bad in [
            "",
            "   ",
            &"a".repeat(49),
            "-dash",
            "_under",
            "has space",
            "a/b",
            "a\\b",
            "a.b",
            "caf\u{e9}",
            "CON",
            "con",
            "Prn",
            "AUX",
            "nul",
            "com1",
            "COM9",
            "lpt1",
            "LPT9",
        ] {
            assert!(
                validate_sandbox_name(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
        // COM0 / COM10 are not reserved.
        assert!(validate_sandbox_name("com0").is_ok());
        assert!(validate_sandbox_name("com10").is_ok());
    }

    #[test]
    fn sandboxes_can_be_created_listed_and_deleted() {
        let (_guard, root) = temp_root();
        ensure_data_root(&root).expect("layout");
        assert!(list_sandboxes(&root).is_empty());

        let path = create_sandbox(&root, "work").expect("create work");
        assert_eq!(path, root.join("sandboxes").join("work"));
        assert!(path.is_dir());
        create_sandbox(&root, "alpha").expect("create alpha");
        create_sandbox(&root, "Beta").expect("create Beta");

        let names: Vec<String> = list_sandboxes(&root).into_iter().map(|s| s.name).collect();
        assert_eq!(names, ["alpha", "Beta", "work"]);

        // Duplicates are rejected case-insensitively, invalid names never create anything.
        assert!(create_sandbox(&root, "work").is_err());
        assert!(create_sandbox(&root, "WORK").is_err());
        assert!(create_sandbox(&root, "bad name").is_err());
        assert!(create_sandbox(&root, "../escape").is_err());
        assert_eq!(list_sandboxes(&root).len(), 3);

        delete_sandbox(&root, "work").expect("delete work");
        assert!(!path.exists());
        assert_eq!(list_sandboxes(&root).len(), 2);
        assert!(delete_sandbox(&root, "work").is_err());
        assert!(delete_sandbox(&root, "../sandboxes").is_err());
        assert!(delete_sandbox(&root, "").is_err());
        assert!(delete_sandbox(&root, "a/b").is_err());
    }

    #[test]
    fn list_sandboxes_ignores_files_and_missing_folders() {
        let (_guard, root) = temp_root();
        assert!(list_sandboxes(&root).is_empty());
        fs::create_dir_all(root.join("sandboxes").join("real")).expect("mkdir");
        fs::write(root.join("sandboxes").join("notes.txt"), b"x").expect("write");
        let sandboxes = list_sandboxes(&root);
        assert_eq!(sandboxes.len(), 1);
        assert_eq!(sandboxes[0].name, "real");
    }

    #[test]
    fn create_sandbox_creates_sandboxes_dir_when_missing() {
        let (_guard, root) = temp_root();
        let path = create_sandbox(&root, "fresh").expect("create");
        assert!(path.is_dir());
        assert!(sandboxes_dir(&root).is_dir());
    }

    #[test]
    fn consent_choice_records_keeps_and_withdraws_timestamp() {
        let mut settings = Settings::fresh(PathBuf::from("root"), 4);
        apply_consent_choice(&mut settings, false, 100);
        assert!(settings.consent.is_none());

        apply_consent_choice(&mut settings, true, 1000);
        let consent = settings.consent.clone().expect("consent recorded");
        assert_eq!(consent.accepted_at_unix, 1000);
        assert_eq!(consent.target, MACOS_TARGET_NAME);
        assert_eq!(consent.sla_url, SLA_URL);
        assert!(consent.is_current());

        // Staying checked keeps the original acceptance timestamp.
        apply_consent_choice(&mut settings, true, 2000);
        assert_eq!(
            settings.consent.as_ref().map(|c| c.accepted_at_unix),
            Some(1000)
        );

        // A record for an older target or license is replaced.
        settings.consent = Some(ConsentRecord {
            accepted_at_unix: 5,
            target: "macOS 26".to_owned(),
            sla_url: SLA_URL.to_owned(),
        });
        apply_consent_choice(&mut settings, true, 3000);
        assert_eq!(
            settings.consent.as_ref().map(|c| c.accepted_at_unix),
            Some(3000)
        );

        // Withdrawing consent clears the record and any queued request.
        settings.download_request = Some(DownloadRequest::new(3000));
        apply_consent_choice(&mut settings, false, 4000);
        assert!(settings.consent.is_none());
        assert!(settings.download_request.is_none());
    }

    #[test]
    fn download_request_requires_consent_and_is_recorded_once() {
        let mut settings = Settings::fresh(PathBuf::from("root"), 4);
        let err = request_macos_download(&mut settings, false, 1000).unwrap_err();
        assert!(err.contains("Accept Apple's"), "{err}");
        assert!(settings.consent.is_none());
        assert!(settings.download_request.is_none());

        let newly = request_macos_download(&mut settings, true, 1000).expect("record");
        assert!(newly);
        let consent = settings.consent.clone().expect("consent");
        assert_eq!(consent.accepted_at_unix, 1000);
        let request = settings.download_request.clone().expect("request");
        assert_eq!(request.requested_at_unix, 1000);
        assert_eq!(request.target, MACOS_TARGET_NAME);
        assert_eq!(request.size_bytes, MACOS_DOWNLOAD_BYTES);
        assert_eq!(request.status, DownloadStatus::Queued);
        assert_eq!(
            request.status.label(),
            "Queued - waiting for download engine"
        );
        assert!(request.is_current());

        // Clicking again keeps the original records.
        let newly = request_macos_download(&mut settings, true, 5000).expect("record again");
        assert!(!newly);
        assert_eq!(
            settings
                .download_request
                .as_ref()
                .map(|r| r.requested_at_unix),
            Some(1000)
        );
        assert_eq!(
            settings.consent.as_ref().map(|c| c.accepted_at_unix),
            Some(1000)
        );
    }

    #[test]
    fn sanitized_settings_clamp_budgets_and_repair_paths() {
        let dir = tempfile::tempdir().expect("temp dir");
        let fallback = dir.path().join("fallback");
        let valid = dir.path().join("valid");
        let mut settings = Settings::fresh(valid.clone(), 8);
        settings.cores = 99;
        settings.limits.downloads_mib = 1;
        settings.setup_completed = true;
        settings.setup_completed_at_unix = Some(42);

        let sanitized = settings.clone().sanitized_for(8, &fallback);
        assert_eq!(sanitized.cores, 8);
        assert_eq!(sanitized.limits.downloads_mib, *DOWNLOADS_MIB_RANGE.start());
        assert_eq!(sanitized.data_root, valid);
        assert!(sanitized.setup_completed);
        assert_eq!(sanitized.setup_completed_at_unix, Some(42));
        assert_eq!(sanitized.schema_version, SCHEMA_VERSION);

        // Invalid data root falls back and requires setup again.
        settings.data_root = PathBuf::from("relative/path");
        let repaired = settings.sanitized_for(8, &fallback);
        assert_eq!(repaired.data_root, fallback);
        assert!(!repaired.setup_completed);
        assert!(repaired.setup_completed_at_unix.is_none());
    }

    #[test]
    fn sandbox_rules_helper_validates_shared_folders_against_data_root() {
        // A scratch host folder under the workspace target directory, outside
        // the user profile's protected AppData/temp location.
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join("test-tmp");
        fs::create_dir_all(&base).expect("create scratch base");
        let base = fs::canonicalize(&base).unwrap_or(base);
        let share = base.join(format!("launcher-share-{}", std::process::id()));
        let _ = fs::remove_dir_all(&share);
        fs::create_dir_all(&share).expect("create share dir");

        let dir = tempfile::tempdir().expect("temp dir");
        let data_root = dir.path().join("storage");
        let mut policy = Policy::standard();
        assert!(validate_sandbox(&policy, &data_root).is_ok());

        // Auto-derived name, optional explicit name, duplicate rejected.
        let name = add_shared_folder(&mut policy, &data_root, &share, None).expect("add");
        assert_eq!(name, format!("launcher-share-{}", std::process::id()));
        assert!(validate_sandbox(&policy, &data_root).is_ok());
        assert!(add_shared_folder(&mut policy, &data_root, &share, Some("other")).is_err());
        assert!(add_shared_folder(&mut policy, &data_root, &share, Some("bad/name")).is_err());
        assert_eq!(policy.shared_folders.len(), 1);

        // A folder inside the macsandbox data root is refused.
        let inside = data_root.join("system");
        fs::create_dir_all(&inside).expect("create inside data root");
        let err = add_shared_folder(&mut policy, &data_root, &inside, Some("internal"))
            .expect_err("inside data root must be refused");
        assert!(
            err.contains("data folders") || err.contains("cannot be shared"),
            "{err}"
        );
        assert!(validate_sandbox(&policy, &data_root).is_ok());
        assert!(policy.remove_shared_folder(&name));
        assert!(policy.shared_folders.is_empty());
        assert!(!validate_sandbox(&policy, &data_root).is_err());
        let _ = fs::remove_dir_all(&share);
    }
}
