//! Configuration file persistence.
//!
//! The launcher keeps one TOML file in the user's config directory
//! (`%APPDATA%\macsandbox\config.toml` on Windows, `~/.config/macsandbox/config.toml`
//! on Linux). It stores the chosen data root, CPU and cache budgets, consent and
//! the recorded download request, so the data root can move independently of the
//! configuration. Everything here is path-injected and safe to test in temp dirs.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::model::{self, Settings};

pub const CONFIG_DIR_NAME: &str = "macsandbox";
pub const CONFIG_FILE_NAME: &str = "config.toml";

#[derive(Debug)]
pub enum ConfigError {
    NotFound(PathBuf),
    Io(io::Error),
    Parse(toml::de::Error),
    Serialize(toml::ser::Error),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(path) => write!(f, "no configuration file at {}", path.display()),
            Self::Io(err) => write!(f, "{err}"),
            Self::Parse(err) => write!(f, "invalid TOML: {err}"),
            Self::Serialize(err) => write!(f, "could not encode settings as TOML: {err}"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Parse(err) => Some(err),
            Self::Serialize(err) => Some(err),
            Self::NotFound(_) => None,
        }
    }
}

/// Resolves the configuration file path from platform directories supplied by
/// the caller: `<config dir>/macsandbox/config.toml`, falling back to
/// `<home>/.config/macsandbox/config.toml` and finally a relative path.
pub fn default_config_path(config_dir: Option<PathBuf>, home_dir: Option<PathBuf>) -> PathBuf {
    let base = config_dir
        .or_else(|| home_dir.map(|home| home.join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join(CONFIG_DIR_NAME).join(CONFIG_FILE_NAME)
}

/// The real configuration path on this machine.
pub fn user_config_path() -> PathBuf {
    default_config_path(dirs::config_dir(), dirs::home_dir())
}

/// Default data root for this host: `D:\macos\storage` (the project disk) when
/// drive `D:` exists, otherwise `%LOCALAPPDATA%\macsandbox\storage`.
pub fn host_default_data_root() -> PathBuf {
    #[cfg(target_os = "windows")]
    let drive_d_exists = Path::new("D:\\").exists();
    #[cfg(not(target_os = "windows"))]
    let drive_d_exists = false;

    model::default_data_root(
        drive_d_exists,
        dirs::data_local_dir().as_deref(),
        dirs::home_dir().as_deref(),
    )
}

pub fn host_default_config_path() -> PathBuf {
    user_config_path()
}

/// Handle to one configuration file. Never consults global state for its path.
#[derive(Clone, Debug)]
pub struct ConfigStore {
    path: PathBuf,
}

impl ConfigStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Store for the current user's real configuration file.
    pub fn user_default() -> Self {
        Self::new(user_config_path())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn exists(&self) -> bool {
        self.path.is_file()
    }

    /// Loads and parses the configuration file.
    pub fn load(&self) -> Result<Settings, ConfigError> {
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(ConfigError::NotFound(self.path.clone()));
            }
            Err(err) => return Err(ConfigError::Io(err)),
        };
        toml::from_str(&text).map_err(ConfigError::Parse)
    }

    /// Serializes and atomically writes the configuration file (temp file + rename),
    /// creating parent directories when needed.
    pub fn save(&self, settings: &Settings) -> Result<(), ConfigError> {
        let text = toml::to_string_pretty(settings).map_err(ConfigError::Serialize)?;
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(ConfigError::Io)?;
        }
        let tmp = sibling_path(&self.path, ".tmp");
        fs::write(&tmp, text.as_bytes()).map_err(ConfigError::Io)?;
        if let Err(err) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(ConfigError::Io(err));
        }
        Ok(())
    }

    /// Loads the configuration, or returns `fallback` plus a human-readable warning.
    /// A missing file is not a warning; an unreadable or corrupt file is copied to
    /// `<config>.corrupt` before falling back so the user does not lose it.
    pub fn load_or_default(&self, fallback: Settings) -> (Settings, Option<String>) {
        match self.load() {
            Ok(settings) => (settings, None),
            Err(ConfigError::NotFound(_)) => (fallback, None),
            Err(err) => {
                let warning = match self.backup_corrupt() {
                    Some(backup) => format!(
                        "Could not load settings from {} ({err}). The unreadable file was kept as {} and built-in defaults are being used.",
                        self.path.display(),
                        backup.display()
                    ),
                    None => format!(
                        "Could not load settings from {} ({err}). Built-in defaults are being used.",
                        self.path.display()
                    ),
                };
                (fallback, Some(warning))
            }
        }
    }

    fn backup_corrupt(&self) -> Option<PathBuf> {
        let backup = sibling_path(&self.path, ".corrupt");
        fs::copy(&self.path, &backup).ok().map(|_| backup)
    }
}

/// `path` with `suffix` appended to its file name (`config.toml` -> `config.toml.tmp`).
fn sibling_path(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        ConsentRecord, DownloadRequest, Limits, SCHEMA_VERSION, Settings, default_cores,
    };
    use tempfile::TempDir;

    fn store_in(dir: &TempDir) -> ConfigStore {
        ConfigStore::new(dir.path().join("config").join("config.toml"))
    }

    fn sample_settings(root: PathBuf) -> Settings {
        Settings::fresh(root, 8)
    }

    #[test]
    fn config_path_uses_config_dir_then_home_then_relative() {
        let config_dir = PathBuf::from(r"C:\Users\me\AppData\Roaming");
        let path = default_config_path(
            Some(config_dir.clone()),
            Some(PathBuf::from(r"C:\Users\me")),
        );
        assert_eq!(path, config_dir.join("macsandbox").join("config.toml"));

        let path = default_config_path(None, Some(PathBuf::from("/home/me")));
        assert_eq!(
            path,
            PathBuf::from("/home/me")
                .join(".config")
                .join("macsandbox")
                .join("config.toml")
        );

        let path = default_config_path(None, None);
        assert_eq!(
            path,
            PathBuf::from(".").join("macsandbox").join("config.toml")
        );
        assert!(path.ends_with(Path::new("macsandbox").join("config.toml")));
    }

    #[test]
    fn missing_file_reports_not_found_and_falls_back_quietly() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        assert!(!store.exists());
        assert!(matches!(store.load(), Err(ConfigError::NotFound(_))));

        let fallback = sample_settings(PathBuf::from("fallback-root"));
        let (settings, warning) = store.load_or_default(fallback.clone());
        assert_eq!(settings, fallback);
        assert!(warning.is_none());
        assert!(!store.exists(), "loading must not create the file");
    }

    #[test]
    fn save_then_load_roundtrips_every_field() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        let mut settings = sample_settings(dir.path().join("storage"));
        settings.setup_completed = true;
        settings.setup_completed_at_unix = Some(1_700_000_000);
        settings.cores = 6;
        settings.limits = Limits {
            downloads_mib: 20 * 1024,
            aot_mib: 4 * 1024,
            shaders_mib: 512,
            jit_mib: 512,
            logs_mib: 64,
            sandbox_max_mib: 32 * 1024,
        };
        settings.consent = Some(ConsentRecord::new(1_700_000_100));
        settings.download_request = Some(DownloadRequest::new(1_700_000_200));

        store.save(&settings).expect("save");
        assert!(store.exists());
        assert!(store.path().is_file());
        // No temp file is left behind.
        assert!(!sibling_path(store.path(), ".tmp").exists());

        let loaded = store.load().expect("load");
        assert_eq!(loaded, settings);
        assert_eq!(loaded.cores, 6);
        assert_eq!(loaded.limits.sandbox_max_mib, 32 * 1024);
        assert_eq!(
            loaded.consent.as_ref().map(|c| c.accepted_at_unix),
            Some(1_700_000_100)
        );
        assert_eq!(
            loaded
                .download_request
                .as_ref()
                .map(|r| (r.requested_at_unix, r.status)),
            Some((1_700_000_200, model::DownloadStatus::Queued))
        );

        let text = fs::read_to_string(store.path()).expect("read config");
        for needle in [
            "schema_version = 1",
            "setup_completed = true",
            "setup_completed_at_unix = 1700000000",
            "cores = 6",
            "[limits]",
            "downloads_mib = 20480",
            "aot_mib = 4096",
            "shaders_mib = 512",
            "jit_mib = 512",
            "logs_mib = 64",
            "sandbox_max_mib = 32768",
            "accepted_at_unix = 1700000100",
            "https://www.apple.com/legal/sla/docs/macOS27.pdf",
            "status = \"queued\"",
            "requested_at_unix = 1700000200",
        ] {
            assert!(
                text.contains(needle),
                "config is missing {needle:?}:\n{text}"
            );
        }
        // The data root is stored as a path string in the same file.
        assert!(text.contains("data_root"), "{text}");
    }

    #[test]
    fn save_creates_missing_parent_directories() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = ConfigStore::new(dir.path().join("a").join("b").join("c").join("config.toml"));
        let settings = sample_settings(dir.path().join("storage"));
        store.save(&settings).expect("save creates parents");
        assert!(store.exists());
        assert_eq!(store.load().expect("load"), settings);
    }

    #[test]
    fn saving_again_replaces_the_previous_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        let mut settings = sample_settings(dir.path().join("storage"));
        store.save(&settings).expect("first save");
        settings.cores = 2;
        settings.setup_completed = true;
        store.save(&settings).expect("second save");
        let loaded = store.load().expect("load");
        assert_eq!(loaded.cores, 2);
        assert!(loaded.setup_completed);
    }

    #[test]
    fn missing_limits_and_optional_fields_use_defaults() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        fs::create_dir_all(store.path().parent().expect("parent")).expect("mkdir");
        let root = dir.path().join("storage");
        let root_toml = toml::Value::String(root.display().to_string()).to_string();
        let text = format!(
            "schema_version = 1\nsetup_completed = false\ndata_root = {root_toml}\ncores = 3\n[limits]\naot_mib = 4096\n"
        );
        fs::write(store.path(), text).expect("write partial config");

        let loaded = store.load().expect("partial config loads");
        assert!(!loaded.setup_completed);
        assert_eq!(loaded.cores, 3);
        assert_eq!(loaded.limits.aot_mib, 4096);
        assert_eq!(loaded.limits.downloads_mib, model::DEFAULT_DOWNLOADS_MIB);
        assert_eq!(
            loaded.limits.sandbox_max_mib,
            model::DEFAULT_SANDBOX_MAX_MIB
        );
        assert!(loaded.consent.is_none());
        assert!(loaded.download_request.is_none());
        assert!(loaded.setup_completed_at_unix.is_none());
    }

    #[test]
    fn corrupt_file_is_backed_up_and_defaults_are_returned() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        fs::create_dir_all(store.path().parent().expect("parent")).expect("mkdir");
        let garbage = "this is = not [valid toml";
        fs::write(store.path(), garbage).expect("write garbage");

        let err = store.load().unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)), "{err}");
        assert!(err.to_string().contains("invalid TOML"));

        let fallback = sample_settings(PathBuf::from("fallback-root"));
        let (settings, warning) = store.load_or_default(fallback.clone());
        assert_eq!(settings, fallback);
        let warning = warning.expect("warning for corrupt file");
        assert!(warning.contains("Could not load settings"), "{warning}");
        let backup = sibling_path(store.path(), ".corrupt");
        assert!(warning.contains(&backup.display().to_string()), "{warning}");
        assert_eq!(fs::read_to_string(&backup).expect("backup"), garbage);
        // The original file is left untouched for inspection.
        assert_eq!(fs::read_to_string(store.path()).expect("original"), garbage);
    }

    #[test]
    fn fresh_settings_use_product_defaults() {
        let settings = sample_settings(PathBuf::from("root"));
        assert_eq!(settings.schema_version, SCHEMA_VERSION);
        assert!(!settings.setup_completed);
        assert!(settings.setup_completed_at_unix.is_none());
        assert_eq!(settings.cores, default_cores(8));
        assert_eq!(settings.limits, Limits::default());
        assert!(settings.consent.is_none());
        assert!(settings.download_request.is_none());
    }
}

#[cfg(test)]
mod sandbox_tests {
    use super::*;
    use macsandbox_policy::SharedFolder;
    use tempfile::TempDir;

    fn store_in(dir: &TempDir) -> ConfigStore {
        ConfigStore::new(dir.path().join("config").join("config.toml"))
    }

    fn sample_settings(root: PathBuf) -> Settings {
        Settings::fresh(root, 8)
    }

    #[test]
    fn config_without_sandbox_section_uses_standard_policy() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        fs::create_dir_all(store.path().parent().expect("parent")).expect("mkdir");
        let root = dir.path().join("storage");
        let root_toml = toml::Value::String(root.display().to_string()).to_string();
        let text = format!(
            "schema_version = 1\nsetup_completed = true\ndata_root = {root_toml}\ncores = 3\n[limits]\naot_mib = 4096\n"
        );
        fs::write(store.path(), text).expect("write old config");

        let loaded = store.load().expect("old config loads");
        assert_eq!(loaded.sandbox, macsandbox_policy::Policy::standard());
        assert!(loaded.sandbox.network);
        assert!(!loaded.sandbox.clipboard);
        assert!(loaded.sandbox.shared_folders.is_empty());
        assert!(loaded.sandbox.gpu);
    }

    #[test]
    fn sandbox_section_roundtrips_through_config() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = store_in(&dir);
        let mut settings = sample_settings(dir.path().join("storage"));
        settings.sandbox.network = false;
        settings.sandbox.clipboard = true;
        settings.sandbox.audio_in = true;
        settings.sandbox.usb = true;
        settings
            .sandbox
            .shared_folders
            .push(macsandbox_policy::SharedFolder {
                host_path: PathBuf::from(r"D:\Shared\Docs"),
                name: "Docs".to_string(),
                read_only: true,
            });
        store.save(&settings).expect("save");

        let text = fs::read_to_string(store.path()).expect("read config");
        for needle in [
            "[sandbox]",
            "network = false",
            "clipboard = true",
            "audio_in = true",
            "usb = true",
            "[[sandbox.shared_folders]]",
            r#"name = "Docs""#,
            "read_only = true",
        ] {
            assert!(
                text.contains(needle),
                "config is missing {needle:?}:\n{text}"
            );
        }
        let loaded = store.load().expect("load");
        assert_eq!(loaded, settings);
        assert_eq!(loaded.sandbox.shared_folders.len(), 1);
        assert_eq!(loaded.sandbox.shared_folders[0].name, "Docs");
    }

    #[test]
    fn sanitized_settings_drop_unsafe_shared_folders() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("storage");
        let inside = root.join("system");
        fs::create_dir_all(&inside).expect("mkdir inside data root");
        let mut settings = Settings::fresh(root.clone(), 8);
        settings.sandbox.shared_folders = vec![
            SharedFolder {
                host_path: PathBuf::from("relative/path"),
                name: "relative".into(),
                read_only: true,
            },
            SharedFolder {
                host_path: inside,
                name: "inside".into(),
                read_only: true,
            },
        ];
        let sanitized = settings.sanitized_for(8, &dir.path().join("fallback"));
        assert_eq!(sanitized.data_root, root);
        assert!(sanitized.sandbox.shared_folders.is_empty());
        assert_eq!(sanitized.sandbox, macsandbox_policy::Policy::standard());
    }
}
