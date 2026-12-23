//! Sandbox rules for macsandbox: which host capabilities a guest sandbox may
//! use, and which explicit host folders (if any) are exposed read-only under
//! `/Volumes/Shared/<name>`.
//!
//! Everything host-related defaults to deny. The owner's requirement is that
//! internet/Wi-Fi access is allowed by default *but controlled by a setting*,
//! and that the user can decide the limits: what is allowed and what is not.
//!
//! This crate is pure policy: it stores settings, validates shared-folder
//! targets and resolves guest share paths. Enforcement lives host-side in the
//! kernel, VFS and (in later milestones) the supervisor process. See
//! `docs/SANDBOX_RULES.md`.
//!
//! Our code is original MIT.

use std::collections::VecDeque;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Guest mount point of shared host folders.
pub const SHARED_ROOT: &str = "/Volumes/Shared";
/// Maximum number of shared folders a policy may configure.
pub const MAX_SHARED_FOLDERS: usize = 16;
/// Maximum length of a shared-folder display name.
pub const MAX_SHARE_NAME_LEN: usize = 48;
/// Default size of the in-memory denial audit log.
pub const DEFAULT_DENIAL_LOG_CAPACITY: usize = 64;

// ---------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------

/// A host capability a sandbox may be granted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Internet and Wi-Fi access (guest network syscalls).
    Network,
    /// Clipboard sharing with the host.
    Clipboard,
    /// Access to configured shared host folders (`/Volumes/Shared/<name>`).
    SharedFolders,
    /// Importing/exporting host files through explicit host dialogs.
    HostFileImport,
    /// Audio playback to host devices.
    AudioOut,
    /// Microphone / audio capture from host devices.
    AudioIn,
    /// USB device access.
    Usb,
    /// Camera access.
    Camera,
    /// Host desktop notifications.
    Notifications,
    /// GPU acceleration (host GPU sidecar).
    Gpu,
}

impl Capability {
    /// Every capability in a stable display order.
    pub const ALL: [Capability; 10] = [
        Capability::Network,
        Capability::Clipboard,
        Capability::SharedFolders,
        Capability::HostFileImport,
        Capability::AudioOut,
        Capability::AudioIn,
        Capability::Usb,
        Capability::Camera,
        Capability::Notifications,
        Capability::Gpu,
    ];

    /// Short human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            Capability::Network => "Internet and Wi-Fi",
            Capability::Clipboard => "Clipboard sharing",
            Capability::SharedFolders => "Shared folders",
            Capability::HostFileImport => "Host file import/export",
            Capability::AudioOut => "Audio output",
            Capability::AudioIn => "Audio input",
            Capability::Usb => "USB devices",
            Capability::Camera => "Camera",
            Capability::Notifications => "Notifications",
            Capability::Gpu => "GPU acceleration",
        }
    }

    /// One-line explanation of what allowing the capability means.
    pub fn description(self) -> &'static str {
        match self {
            Capability::Network => {
                "Allow guest programs to open network sockets (internet and Wi-Fi)."
            }
            Capability::Clipboard => "Allow copying and pasting between guest and host.",
            Capability::SharedFolders => {
                "Expose explicitly listed host folders read-only at /Volumes/Shared/<name>."
            }
            Capability::HostFileImport => {
                "Allow choosing host files to bring into the sandbox through a dialog."
            }
            Capability::AudioOut => "Allow guest audio to play on host output devices.",
            Capability::AudioIn => "Allow guest programs to capture host microphone audio.",
            Capability::Usb => "Allow guest access to host USB devices.",
            Capability::Camera => "Allow guest programs to use the host camera.",
            Capability::Notifications => "Allow guest programs to post host desktop notifications.",
            Capability::Gpu => "Allow the guest to use host GPU acceleration.",
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

/// User-configured sandbox limits.
///
/// Defaults ([`Policy::standard`]): network allowed, audio out allowed,
/// notifications allowed, GPU allowed; clipboard, shared folders, host file
/// import/export, USB, camera and audio input denied. [`Policy::deny_all`]
/// denies everything.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    /// Internet / Wi-Fi (`Capability::Network`). Default on, user-controlled.
    pub network: bool,
    /// Clipboard sharing. Default off.
    pub clipboard: bool,
    /// Explicit host folders exposed at `/Volumes/Shared/<name>`. Default empty.
    pub shared_folders: Vec<SharedFolder>,
    /// Importing/exporting host files through explicit dialogs. Default off.
    pub host_file_import: bool,
    /// Audio playback. Default on.
    pub audio_out: bool,
    /// Audio capture / microphone. Default off.
    pub audio_in: bool,
    /// USB devices. Default off.
    pub usb: bool,
    /// Camera. Default off.
    pub camera: bool,
    /// Desktop notifications. Default on.
    pub notifications: bool,
    /// GPU acceleration. Default on.
    pub gpu: bool,
}

/// Alias for [`Policy`], the full set of sandbox rules.
pub type SandboxRules = Policy;

impl Default for Policy {
    fn default() -> Self {
        Self::standard()
    }
}

impl Policy {
    /// Product defaults: network, audio output, notifications and GPU allowed;
    /// every other capability denied and no shared folders.
    pub fn standard() -> Self {
        Self {
            network: true,
            clipboard: false,
            shared_folders: Vec::new(),
            host_file_import: false,
            audio_out: true,
            audio_in: false,
            usb: false,
            camera: false,
            notifications: true,
            gpu: true,
        }
    }

    /// Deny every capability and configure no shared folders.
    pub fn deny_all() -> Self {
        Self {
            network: false,
            clipboard: false,
            shared_folders: Vec::new(),
            host_file_import: false,
            audio_out: false,
            audio_in: false,
            usb: false,
            camera: false,
            notifications: false,
            gpu: false,
        }
    }

    /// True when `capability` is allowed by this policy.
    ///
    /// `Capability::SharedFolders` is allowed exactly when at least one shared
    /// folder is configured; there is no separate master switch to desync.
    pub fn allow(&self, capability: Capability) -> bool {
        match capability {
            Capability::Network => self.network,
            Capability::Clipboard => self.clipboard,
            Capability::SharedFolders => !self.shared_folders.is_empty(),
            Capability::HostFileImport => self.host_file_import,
            Capability::AudioOut => self.audio_out,
            Capability::AudioIn => self.audio_in,
            Capability::Usb => self.usb,
            Capability::Camera => self.camera,
            Capability::Notifications => self.notifications,
            Capability::Gpu => self.gpu,
        }
    }

    /// Sets a simple capability toggle. `SharedFolders` cannot be toggled
    /// directly (edit `shared_folders` instead) and returns `false` without
    /// changing anything.
    pub fn set(&mut self, capability: Capability, allowed: bool) -> bool {
        match capability {
            Capability::Network => self.network = allowed,
            Capability::Clipboard => self.clipboard = allowed,
            Capability::SharedFolders => return false,
            Capability::HostFileImport => self.host_file_import = allowed,
            Capability::AudioOut => self.audio_out = allowed,
            Capability::AudioIn => self.audio_in = allowed,
            Capability::Usb => self.usb = allowed,
            Capability::Camera => self.camera = allowed,
            Capability::Notifications => self.notifications = allowed,
            Capability::Gpu => self.gpu = allowed,
        }
        true
    }

    /// Returns `Ok(())` when `capability` is allowed, otherwise a
    /// [`PolicyDenied`] explaining the refusal.
    pub fn check(&self, capability: Capability) -> Result<(), PolicyDenied> {
        if self.allow(capability) {
            Ok(())
        } else {
            Err(PolicyDenied::new(capability))
        }
    }

    /// Convenience wrapper for [`Capability::Network`].
    pub fn check_network(&self) -> Result<(), PolicyDenied> {
        self.check(Capability::Network)
    }

    /// First configured shared folder with the given guest name (exact match).
    pub fn share_by_name(&self, name: &str) -> Option<&SharedFolder> {
        self.shared_folders.iter().find(|f| f.name == name)
    }

    /// Validates the entire policy with no extra host-denied roots.
    pub fn validate(&self) -> Result<(), PolicyError> {
        self.validate_with(&[])
    }

    /// Validates every shared folder, including names, duplicates, overlap and
    /// high-risk host targets. `extra_denied` holds additional host roots that
    /// must never be exposed or contain an exposed folder (the launcher passes
    /// its macsandbox data root here).
    pub fn validate_with(&self, extra_denied: &[PathBuf]) -> Result<(), PolicyError> {
        if self.shared_folders.len() > MAX_SHARED_FOLDERS {
            return Err(PolicyError::TooManyShares {
                count: self.shared_folders.len(),
                max: MAX_SHARED_FOLDERS,
            });
        }
        let mut accepted: Vec<SharedFolder> = Vec::with_capacity(self.shared_folders.len());
        for folder in &self.shared_folders {
            let valid = folder.validated_with(extra_denied)?;
            check_unique_and_disjoint(&accepted, &valid)?;
            accepted.push(valid);
        }
        Ok(())
    }

    /// Drops shared folders that fail validation (or duplicate an earlier
    /// entry) and returns human-readable reasons for the dropped entries.
    /// The launcher calls this when loading a config so a corrupt or
    /// hand-edited file never exposes a high-risk folder.
    pub fn retain_valid(&mut self, extra_denied: &[PathBuf]) -> Vec<String> {
        let mut kept: Vec<SharedFolder> = Vec::new();
        let mut dropped = Vec::new();
        for folder in std::mem::take(&mut self.shared_folders) {
            let result = folder
                .validated_with(extra_denied)
                .and_then(|valid| check_unique_and_disjoint(&kept, &valid).map(|()| valid));
            match result {
                Ok(valid) => kept.push(valid),
                Err(err) => dropped.push(format!(
                    "shared folder {} ({}) was ignored: {err}",
                    folder.name,
                    folder.host_path.display()
                )),
            }
        }
        self.shared_folders = kept;
        dropped
    }

    /// Validates and appends a shared folder with a caller-chosen name
    /// (`read_only = true`). On error the policy is unchanged.
    pub fn add_shared_folder(&mut self, host_path: &Path, name: &str) -> Result<(), PolicyError> {
        self.add_shared_folder_with(host_path, name, &[])
    }

    /// Like [`Self::add_shared_folder`], additionally refusing targets that
    /// overlap `extra_denied` host roots (for example the launcher's data root).
    pub fn add_shared_folder_with(
        &mut self,
        host_path: &Path,
        name: &str,
        extra_denied: &[PathBuf],
    ) -> Result<(), PolicyError> {
        let folder = SharedFolder::new(host_path, name)?;
        self.push_folder(folder, extra_denied)
    }

    /// Validates and appends a shared folder, deriving a safe unique name from
    /// the folder's final path component. Returns the assigned name.
    pub fn add_shared_folder_auto(&mut self, host_path: &Path) -> Result<String, PolicyError> {
        self.add_shared_folder_auto_with(host_path, &[])
    }

    /// Like [`Self::add_shared_folder_auto`], for callers that also deny extra
    /// host roots (the launcher's data root).
    pub fn add_shared_folder_auto_with(
        &mut self,
        host_path: &Path,
        extra_denied: &[PathBuf],
    ) -> Result<String, PolicyError> {
        let probe = SharedFolder {
            host_path: host_path.to_path_buf(),
            name: "probe".to_string(),
            read_only: true,
        };
        let valid = probe.validated_with(extra_denied)?;
        let stem = valid
            .host_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name = self.unique_auto_name(&stem);
        let folder = SharedFolder {
            host_path: valid.host_path,
            name,
            read_only: true,
        };
        check_unique_and_disjoint(&self.shared_folders, &folder)?;
        self.push_folder(folder, extra_denied)?;
        Ok(self
            .shared_folders
            .last()
            .map(|f| f.name.clone())
            .unwrap_or_default())
    }

    /// Removes the shared folder with the given name; returns true if removed.
    pub fn remove_shared_folder(&mut self, name: &str) -> bool {
        let before = self.shared_folders.len();
        self.shared_folders.retain(|f| f.name != name);
        self.shared_folders.len() != before
    }

    fn push_folder(
        &mut self,
        folder: SharedFolder,
        extra_denied: &[PathBuf],
    ) -> Result<(), PolicyError> {
        if self.shared_folders.len() >= MAX_SHARED_FOLDERS {
            return Err(PolicyError::TooManyShares {
                count: self.shared_folders.len() + 1,
                max: MAX_SHARED_FOLDERS,
            });
        }
        // Validate against the current list plus the new entry.
        let mut candidate = self.clone();
        candidate.shared_folders.push(folder.clone());
        candidate.validate_with(extra_denied)?;
        self.shared_folders.push(folder);
        Ok(())
    }

    fn unique_auto_name(&self, stem: &str) -> String {
        let base = sanitize_suggested_name(stem);
        if !self
            .shared_folders
            .iter()
            .any(|f| f.name.eq_ignore_ascii_case(&base))
        {
            return base;
        }
        for n in 2..=u32::MAX {
            let suffix = format!("-{n}");
            let keep = MAX_SHARE_NAME_LEN.saturating_sub(suffix.len());
            let trimmed = base[..base.len().min(keep)].trim_end_matches('.');
            let candidate = format!("{trimmed}{suffix}");
            if !self
                .shared_folders
                .iter()
                .any(|f| f.name.eq_ignore_ascii_case(&candidate))
            {
                return candidate;
            }
        }
        base
    }

    /// Resolves a guest path under `/Volumes/Shared/<name>/...` to its shared
    /// folder and a normalized relative path (empty for the share root).
    ///
    /// Returns `None` for paths outside the shared namespace, unknown share
    /// names, and any path that tries to traverse (`..`, control characters,
    /// backslashes or colons). The relative path is purely lexical; the VFS
    /// still re-roots every lookup inside the folder's host directory.
    pub fn resolve_guest_share(&self, guest_path: &str) -> Option<(&SharedFolder, String)> {
        if guest_path.len() > 4096 || guest_path.contains('\0') {
            return None;
        }
        let rest = guest_path.strip_prefix(SHARED_ROOT)?.strip_prefix('/')?;
        let mut parts = rest.split('/').filter(|s| !s.is_empty());
        let name = parts.next()?;
        let folder = self.shared_folders.iter().find(|f| f.name == name)?;
        let mut rel: Vec<&str> = Vec::new();
        for part in parts {
            if part == "." {
                continue;
            }
            if part == ".."
                || part.contains('\\')
                || part.contains(':')
                || part.chars().any(char::is_control)
            {
                return None;
            }
            rel.push(part);
        }
        Some((folder, rel.join("/")))
    }

    /// True only when `host` resolves to a location inside one of the valid,
    /// configured shared folders. Used by host-side import/export helpers.
    pub fn host_path_allowed(&self, host: &Path) -> bool {
        let Ok(canon) = fs::canonicalize(host) else {
            return false;
        };
        let canon = strip_verbatim(&canon);
        let key = path_key(&canon);
        for folder in &self.shared_folders {
            let Ok(valid) = folder.validated() else {
                continue;
            };
            if is_prefix(&path_key(&valid.host_path), &key) {
                return true;
            }
        }
        false
    }

    /// Parses a `Policy` from TOML (missing fields use [`Policy::standard`],
    /// unknown fields are ignored).
    pub fn from_toml_str(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    /// Serializes this policy as TOML (for embedding in `config.toml`).
    pub fn to_toml_string(&self) -> Result<String, toml::ser::Error> {
        toml::to_string(self)
    }

    /// Reads the `[sandbox]` section out of a launcher `config.toml` string,
    /// also returning its `data_root` (if present) so callers can deny that
    /// host folder. A config without a `[sandbox]` section yields the standard
    /// policy; unknown keys are ignored.
    pub fn from_app_config_toml(text: &str) -> Result<(Policy, Option<PathBuf>), toml::de::Error> {
        #[derive(Deserialize)]
        struct AppConfig {
            #[serde(default)]
            sandbox: Policy,
            #[serde(default)]
            data_root: Option<PathBuf>,
        }
        let config: AppConfig = toml::from_str(text)?;
        Ok((config.sandbox, config.data_root))
    }
}

// ---------------------------------------------------------------------------
// Shared folders
// ---------------------------------------------------------------------------

/// One explicit host folder exposed to the guest at `/Volumes/Shared/<name>`.
///
/// `read_only` defaults to true; the current VFS mounts every share read-only
/// regardless (writes return `EROFS`). The flag is stored so a later milestone
/// can offer explicit read-write shares without changing the config format.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SharedFolder {
    /// Absolute host directory to expose. Canonicalized by [`Self::validated`].
    pub host_path: PathBuf,
    /// Unique guest name below `/Volumes/Shared/`.
    pub name: String,
    /// Read-only (default true).
    pub read_only: bool,
}

impl Default for SharedFolder {
    fn default() -> Self {
        Self {
            host_path: PathBuf::new(),
            name: String::new(),
            read_only: true,
        }
    }
}

impl SharedFolder {
    /// Creates a validated read-only shared folder.
    pub fn new(host_path: &Path, name: &str) -> Result<Self, PolicyError> {
        let folder = Self {
            host_path: host_path.to_path_buf(),
            name: name.to_string(),
            read_only: true,
        };
        folder.validated()
    }

    /// Guest mount point `/Volumes/Shared/<name>`.
    pub fn guest_path(&self) -> String {
        format!("{SHARED_ROOT}/{}", self.name)
    }

    /// Validates name and host target with no extra denied roots, returning a
    /// canonicalized copy.
    pub fn validated(&self) -> Result<Self, PolicyError> {
        self.validated_with(&[])
    }

    /// Validates name and host target, returning a canonicalized copy.
    ///
    /// Rules:
    /// - name: 1..=48 chars, `[A-Za-z0-9][A-Za-z0-9._-]*`, never `.`/`..`, no
    ///   trailing dot, no separators or control characters.
    /// - host path: non-empty, absolute, exists, is a directory.
    /// - host target: not a drive/filesystem root, not the user's home folder
    ///   or any ancestor of it, not inside a system directory (`Windows`,
    ///   `Program Files`, `ProgramData`, AppData, `/etc`, `/usr`, ...), not a
    ///   sensitive credential directory, not overlapping the macsandbox config
    ///   or `extra_denied` roots in either direction (so neither the data root,
    ///   anything inside it, nor a parent folder that contains it can be
    ///   shared).
    pub fn validated_with(&self, extra_denied: &[PathBuf]) -> Result<Self, PolicyError> {
        validate_share_name(&self.name)?;
        let path = validate_host_dir(&self.host_path, extra_denied)?;
        Ok(Self {
            host_path: path,
            name: self.name.clone(),
            read_only: self.read_only,
        })
    }

    /// Alias for [`Self::validated`].
    pub fn validate(&self) -> Result<(), PolicyError> {
        self.validated().map(|_| ())
    }
}

/// Why a policy or shared-folder request was rejected, or a capability was
/// denied. `PolicyError` carries human-readable messages suitable for the
/// launcher UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// Shared-folder name is empty, too long, or contains forbidden characters.
    InvalidName { name: String, reason: String },
    /// Shared-folder host path is empty.
    EmptyPath,
    /// Shared-folder host path is relative.
    NotAbsolute(PathBuf),
    /// Shared-folder host path does not exist.
    NotFound(PathBuf),
    /// Shared-folder host path is not a directory.
    NotADirectory(PathBuf),
    /// Shared-folder host path is a forbidden high-risk target.
    HighRisk { path: PathBuf, reason: String },
    /// Two shared folders use the same name (case-insensitively).
    DuplicateName(String),
    /// Two shared folders use the same or nested host directories.
    Overlap { first: String, second: String },
    /// Too many shared folders.
    TooManyShares { count: usize, max: usize },
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::InvalidName { name, reason } => {
                write!(f, "invalid shared folder name {name:?}: {reason}")
            }
            PolicyError::EmptyPath => f.write_str("the shared folder path is empty"),
            PolicyError::NotAbsolute(path) => write!(
                f,
                "the shared folder path must be an absolute path (got {})",
                path.display()
            ),
            PolicyError::NotFound(path) => {
                write!(
                    f,
                    "the shared folder path does not exist: {}",
                    path.display()
                )
            }
            PolicyError::NotADirectory(path) => {
                write!(
                    f,
                    "the shared folder path is not a directory: {}",
                    path.display()
                )
            }
            PolicyError::HighRisk { path, reason } => {
                write!(f, "{} cannot be shared: {reason}", path.display())
            }
            PolicyError::DuplicateName(name) => {
                write!(f, "a shared folder named {name:?} already exists")
            }
            PolicyError::Overlap { first, second } => write!(
                f,
                "shared folder {first:?} overlaps shared folder {second:?}; choose separate host folders"
            ),
            PolicyError::TooManyShares { count, max } => write!(
                f,
                "at most {max} shared folders are supported (requested {count})"
            ),
        }
    }
}

impl std::error::Error for PolicyError {}

/// A refused capability check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyDenied {
    pub capability: Capability,
    pub reason: &'static str,
}

impl PolicyDenied {
    pub fn new(capability: Capability) -> Self {
        Self {
            capability,
            reason: "denied by sandbox policy",
        }
    }
}

impl fmt::Display for PolicyDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} is {}", self.capability.label(), self.reason)
    }
}

impl std::error::Error for PolicyDenied {}

/// Validates a shared-folder display name.
pub fn validate_share_name(name: &str) -> Result<(), PolicyError> {
    let bad = |reason: &str| PolicyError::InvalidName {
        name: name.to_string(),
        reason: reason.to_string(),
    };
    if name.is_empty() {
        return Err(bad("the name is empty"));
    }
    if name.len() > MAX_SHARE_NAME_LEN {
        return Err(bad("the name is longer than 48 characters"));
    }
    if name == "." || name == ".." {
        return Err(bad("the name cannot be . or .."));
    }
    if name.chars().any(char::is_control) {
        return Err(bad("the name contains control characters"));
    }
    if name.contains('/') || name.contains('\\') || name.contains(':') {
        return Err(bad("the name cannot contain path separators or ':'"));
    }
    let first = name.chars().next().unwrap_or('\0');
    if !first.is_ascii_alphanumeric() {
        return Err(bad("the name must start with an ASCII letter or digit"));
    }
    if name.ends_with('.') {
        return Err(bad("the name cannot end with '.'"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(bad(
            "the name may contain only ASCII letters, digits, '-', '_' and '.'",
        ));
    }
    Ok(())
}

/// Turns an arbitrary folder name into a valid share name stem.
fn sanitize_suggested_name(stem: &str) -> String {
    let mut out = String::new();
    for c in stem.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= MAX_SHARE_NAME_LEN {
            break;
        }
    }
    let out = out.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    let out = out.trim_end_matches('.');
    if out.is_empty() || validate_share_name(out).is_err() {
        "shared".to_string()
    } else {
        out.to_string()
    }
}

fn check_unique_and_disjoint(
    existing: &[SharedFolder],
    candidate: &SharedFolder,
) -> Result<(), PolicyError> {
    let candidate_key = path_key(&candidate.host_path);
    for other in existing {
        if other.name.eq_ignore_ascii_case(&candidate.name) {
            return Err(PolicyError::DuplicateName(candidate.name.clone()));
        }
        let other_key = path_key(&other.host_path);
        if overlaps(&candidate_key, &other_key) {
            return Err(PolicyError::Overlap {
                first: other.name.clone(),
                second: candidate.name.clone(),
            });
        }
    }
    Ok(())
}

/// Canonicalizes and validates a host directory for sharing.
fn validate_host_dir(path: &Path, extra_denied: &[PathBuf]) -> Result<PathBuf, PolicyError> {
    if path.as_os_str().is_empty() {
        return Err(PolicyError::EmptyPath);
    }
    if path.as_os_str().to_string_lossy().contains('\0') {
        return Err(PolicyError::HighRisk {
            path: path.to_path_buf(),
            reason: "the path contains a NUL byte".to_string(),
        });
    }
    if !path.is_absolute() {
        return Err(PolicyError::NotAbsolute(path.to_path_buf()));
    }
    let canon = fs::canonicalize(path).map_err(|_| PolicyError::NotFound(path.to_path_buf()))?;
    let canon = strip_verbatim(&canon);
    let meta = fs::metadata(&canon).map_err(|_| PolicyError::NotFound(path.to_path_buf()))?;
    if !meta.is_dir() {
        return Err(PolicyError::NotADirectory(path.to_path_buf()));
    }
    if let Some(reason) = high_risk_reason(&canon, extra_denied) {
        return Err(PolicyError::HighRisk {
            path: canon,
            reason,
        });
    }
    Ok(canon)
}

// ---------------------------------------------------------------------------
// Host path risk rules
// ---------------------------------------------------------------------------

/// Returns a human-readable reason when `candidate` (canonical) must not be
/// shared. See [`SharedFolder::validated_with`] for the rules.
fn high_risk_reason(candidate: &Path, extra_denied: &[PathBuf]) -> Option<String> {
    let ck = path_key(candidate);

    // The filesystem root and any drive root.
    if is_root(candidate) {
        return Some("a drive or filesystem root cannot be shared".to_string());
    }

    // Home directory itself or any of its ancestors; subfolders are allowed
    // unless they fall under a denied subtree below.
    if let Some(home) = home_dir() {
        let home_key = path_key(&home);
        if ck == home_key || is_prefix(&ck, &home_key) {
            return Some(
                "the user's home folder (or one of its parents) cannot be shared; choose an explicit subfolder such as Documents or a dedicated folder"
                    .to_string(),
            );
        }
        if let Some(parent) = home.parent()
            && !is_root(parent)
        {
            let parent_key = path_key(parent);
            if ck == parent_key || is_prefix(&ck, &parent_key) {
                return Some(
                    "the folder containing user home directories cannot be shared".to_string(),
                );
            }
        }
        for name in [
            ".ssh", ".gnupg", ".aws", ".azure", ".kube", ".config", ".local", ".mozilla", ".cache",
        ] {
            let sensitive = home.join(name);
            if overlaps(&ck, &path_key(&sensitive)) {
                return Some(format!(
                    "credentials and application configuration inside {} are protected",
                    sensitive.display()
                ));
            }
        }
    }

    // Platform system locations.
    let mut subtree_denied: Vec<(PathBuf, String)> = Vec::new();
    let mut self_or_ancestor: Vec<(PathBuf, String)> = Vec::new();
    collect_platform_denied(&mut subtree_denied, &mut self_or_ancestor);

    // macsandbox's own configuration and data folders are never shareable.
    for dir in macsandbox_config_dirs() {
        subtree_denied.push((
            dir,
            "macsandbox configuration and storage are protected".to_string(),
        ));
    }
    for dir in extra_denied {
        subtree_denied.push((
            strip_verbatim(dir),
            "macsandbox data folders cannot be shared".to_string(),
        ));
    }

    for (denied, reason) in &subtree_denied {
        let dk = path_key(denied);
        // Overlap in either direction: the candidate is inside the denied
        // subtree, or is a parent folder that contains it.
        if overlaps(&ck, &dk) {
            return Some(reason.clone());
        }
    }
    for (denied, reason) in &self_or_ancestor {
        let dk = path_key(denied);
        if ck == dk || is_prefix(&ck, &dk) {
            return Some(reason.clone());
        }
    }
    None
}

#[cfg(windows)]
fn collect_platform_denied(
    subtree: &mut Vec<(PathBuf, String)>,
    self_or_ancestor: &mut Vec<(PathBuf, String)>,
) {
    let env_path = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
    };
    let system_drive = std::env::var_os("SystemDrive")
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "C:".to_string());
    let drive_root = PathBuf::from(format!("{system_drive}\\"));
    self_or_ancestor.push((
        drive_root.clone(),
        "a drive root cannot be shared".to_string(),
    ));

    if let Some(windir) = env_path("WINDIR")
        .or_else(|| env_path("SystemRoot"))
        .or_else(|| {
            let default = drive_root.join("Windows");
            default.exists().then_some(default)
        })
    {
        subtree.push((windir, "Windows system folders are protected".to_string()));
    }
    for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramData"] {
        if let Some(p) = env_path(var) {
            subtree.push((p, "installed program files are protected".to_string()));
        }
    }
    for var in ["APPDATA", "LOCALAPPDATA"] {
        if let Some(p) = env_path(var) {
            subtree.push((
                p,
                "application data (browser profiles, credentials, app settings) is protected"
                    .to_string(),
            ));
        }
    }
    for name in [
        "Boot",
        "Recovery",
        "PerfLogs",
        "$Recycle.Bin",
        "System Volume Information",
        "Users",
    ] {
        let p = drive_root.join(name);
        if name == "Users" {
            self_or_ancestor.push((
                p,
                "the folder containing user profiles cannot be shared".to_string(),
            ));
        } else {
            subtree.push((p, "Windows system folders are protected".to_string()));
        }
    }
    // Also deny the parent of the current user's profile (usually C:\Users)
    // even when the profile lives on another drive.
    if let Some(home) = home_dir()
        && let Some(parent) = home.parent()
        && !is_root(parent)
    {
        self_or_ancestor.push((
            parent.to_path_buf(),
            "the folder containing user profiles cannot be shared".to_string(),
        ));
    }
}

#[cfg(not(windows))]
fn collect_platform_denied(
    subtree: &mut Vec<(PathBuf, String)>,
    self_or_ancestor: &mut Vec<(PathBuf, String)>,
) {
    for dir in [
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/lib",
        "/lib64",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/usr",
        "/var",
        "/lost+found",
        "/snap",
        "/System",
        "/Library",
        "/Applications",
        "/private",
        "/cores",
    ] {
        subtree.push((
            PathBuf::from(dir),
            "system directories are protected".to_string(),
        ));
    }
    for dir in ["/", "/home", "/Users", "/Volumes"] {
        self_or_ancestor.push((
            PathBuf::from(dir),
            "the filesystem root and top-level user folders cannot be shared".to_string(),
        ));
    }
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let var = std::env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let var = std::env::var_os("HOME");
    var.map(PathBuf::from).filter(|p| !p.as_os_str().is_empty())
}

fn macsandbox_config_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(appdata) = std::env::var_os("APPDATA") {
        dirs.push(PathBuf::from(appdata).join("macsandbox"));
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        dirs.push(PathBuf::from(local).join("macsandbox"));
    }
    if let Some(config) = std::env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
        dirs.push(PathBuf::from(config).join("macsandbox"));
    }
    if let Some(home) = home_dir() {
        dirs.push(home.join(".config").join("macsandbox"));
        dirs.push(home.join(".local").join("share").join("macsandbox"));
    }
    dirs
}

fn is_root(path: &Path) -> bool {
    let mut any = false;
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) => any = true,
            Component::CurDir => {}
            _ => return false,
        }
    }
    any
}

#[cfg(windows)]
fn strip_verbatim(path: &Path) -> PathBuf {
    let text = path.as_os_str().to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

#[cfg(not(windows))]
fn strip_verbatim(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Component-wise comparison key. On Windows, paths are compared
/// case-insensitively and with `/` and `\` treated alike.
fn path_key(path: &Path) -> Vec<String> {
    let clean = strip_verbatim(path);
    let components: Vec<String> = clean
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            Component::RootDir | Component::Prefix(_) => {
                Some(c.as_os_str().to_string_lossy().into_owned())
            }
            Component::CurDir | Component::ParentDir => None,
        })
        .collect();
    #[cfg(windows)]
    let components = components
        .into_iter()
        .map(|s| s.replace('/', "\\").to_ascii_lowercase())
        .collect();
    components
}

/// True when `prefix` is the same as or an ancestor of `path`.
fn is_prefix(prefix: &[String], path: &[String]) -> bool {
    prefix.len() <= path.len() && prefix.iter().zip(path).all(|(a, b)| a == b)
}

/// True when either path is the same as or contains the other.
fn overlaps(a: &[String], b: &[String]) -> bool {
    is_prefix(a, b) || is_prefix(b, a)
}

// ---------------------------------------------------------------------------
// Denial audit log
// ---------------------------------------------------------------------------

/// One refused action recorded for audit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Denial {
    /// Monotonic sequence number assigned by the log.
    pub seq: u64,
    /// Capability involved, or `None` for non-capability refusals.
    pub capability: Option<Capability>,
    /// Why the action was refused.
    pub reason: String,
}

/// Bounded in-memory log of refused actions. Kernel/VFS layers record here
/// so tests and diagnostics can show why a guest call failed. It never holds
/// guest-controlled unbounded data: reasons are caller-supplied summaries.
#[derive(Clone, Debug)]
pub struct DenialLog {
    capacity: usize,
    next_seq: u64,
    entries: VecDeque<Denial>,
}

impl Default for DenialLog {
    fn default() -> Self {
        Self::new(DEFAULT_DENIAL_LOG_CAPACITY)
    }
}

impl DenialLog {
    /// Creates a log holding at most `capacity` most-recent denials (minimum 1).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_seq: 1,
            entries: VecDeque::new(),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Records a refusal and returns its sequence number.
    pub fn record(&mut self, capability: Option<Capability>, reason: impl Into<String>) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.push_back(Denial {
            seq,
            capability,
            reason: reason.into(),
        });
        while self.entries.len() > self.capacity {
            self.entries.pop_front();
        }
        seq
    }

    /// Records a [`PolicyDenied`] capability refusal.
    pub fn record_denial(&mut self, denial: &PolicyDenied) -> u64 {
        self.record(
            Some(denial.capability),
            format!("{}: {}", denial.capability.label(), denial.reason),
        )
    }

    /// Most-recent-first iterator over the retained entries.
    pub fn entries(&self) -> impl Iterator<Item = &Denial> {
        self.entries.iter().rev()
    }

    pub fn last(&self) -> Option<&Denial> {
        self.entries.back()
    }

    /// Total number of denials ever recorded (including evicted ones).
    pub fn total_recorded(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Multi-line human-readable report, oldest-to-newest, empty when no
    /// denials were recorded.
    pub fn format_report(&self) -> String {
        let mut out = String::new();
        for entry in &self.entries {
            out.push_str(&format!("#{} ", entry.seq));
            if let Some(cap) = entry.capability {
                out.push_str(cap.label());
                out.push_str(": ");
            }
            out.push_str(&entry.reason);
            out.push('\n');
        }
        out
    }
}

#[cfg(test)]
mod tests;
