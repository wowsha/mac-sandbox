//! Host probes and OS actions used by the launcher: current time, physical core
//! count, free space per drive, the native folder picker and "open folder".
//!
//! The decision logic (`pick_available_space`) is a pure function so it can be
//! unit tested without touching real disks.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// True when the native folder picker (`rfd`) was compiled in.
pub const NATIVE_DIALOG_AVAILABLE: bool = cfg!(feature = "native-dialog");

/// Seconds since the Unix epoch (0 if the host clock is before 1970).
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Physical CPU cores reported by the host, falling back to logical parallelism.
pub fn physical_cores() -> u32 {
    if let Ok(count) = sysinfo::System::physical_core_count() {
        let count = u32::try_from(count).unwrap_or(u32::MAX);
        if count > 0 {
            return count;
        }
    }
    let logical = std::thread::available_parallelism()
        .map_or(1, |n| u32::try_from(n.get()).unwrap_or(u32::MAX));
    logical.max(1)
}

/// Chooses the disk entry whose mount point is the longest prefix of `path`
/// and returns its available bytes. Matching ignores case and treats `/` and
/// `\` as the same separator so it works for Windows and Unix paths alike.
pub fn pick_available_space(disks: &[(PathBuf, u64)], path: &Path) -> Option<u64> {
    let target = normalize_for_match(path);
    if target.is_empty() {
        return None;
    }
    disks
        .iter()
        .filter_map(|(mount, free)| {
            let normalized = normalize_for_match(mount);
            path_has_prefix(&target, &normalized).then_some((normalized.len(), *free))
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, free)| free)
}

fn normalize_for_match(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase()
}

fn path_has_prefix(target: &str, mount: &str) -> bool {
    if mount.is_empty() {
        return false;
    }
    if target == mount {
        return true;
    }
    match target.strip_prefix(mount) {
        Some(rest) => mount.ends_with('/') || rest.starts_with('/'),
        None => false,
    }
}

/// Best-effort free space (bytes) on the drive that holds `path`. Works for
/// paths that do not exist yet; returns `None` for relative paths and unknown drives.
pub fn available_space_for(path: &Path) -> Option<u64> {
    if !path.is_absolute() {
        return None;
    }
    let disks = sysinfo::Disks::new_with_refreshed_list().ok()?;
    let entries: Vec<(PathBuf, u64)> = disks
        .iter()
        .map(|disk| (disk.mount_point().to_path_buf(), disk.available_space()))
        .collect();
    pick_available_space(&entries, path)
}

fn ensure_dir(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path)
        .map_err(|err| format!("Could not create {}: {err}", path.display()))
}

/// Opens a folder in the host file manager: Explorer on Windows, `xdg-open` on
/// Linux, `open` on macOS. Creates the folder first if it does not exist yet.
#[cfg(target_os = "windows")]
pub fn open_folder(path: &Path) -> Result<(), String> {
    ensure_dir(path)?;
    // Explorer historically mis-parses forward slashes, so normalize separators.
    let target = path.as_os_str().to_string_lossy().replace('/', "\\");
    Command::new("explorer.exe")
        .arg(target)
        .spawn()
        .map(|_| ())
        .map_err(|err| format!("Could not open {} in Explorer: {err}", path.display()))
}

#[cfg(target_os = "macos")]
pub fn open_folder(path: &Path) -> Result<(), String> {
    ensure_dir(path)?;
    Command::new("open")
        .arg(path)
        .spawn()
        .map(|_| ())
        .map_err(|err| format!("Could not open {}: {err}", path.display()))
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn open_folder(path: &Path) -> Result<(), String> {
    ensure_dir(path)?;
    Command::new("xdg-open")
        .arg(path)
        .spawn()
        .map(|_| ())
        .map_err(|err| format!("Could not open {}: {err}", path.display()))
}

#[cfg(not(any(unix, target_os = "windows")))]
pub fn open_folder(path: &Path) -> Result<(), String> {
    ensure_dir(path)?;
    Err(format!(
        "Opening folders is not supported on this platform ({}).",
        path.display()
    ))
}

/// Shows the native folder picker starting at the nearest existing ancestor of
/// `start_dir`. Returns `None` when cancelled or when the `native-dialog` feature
/// is disabled (the setup page's text field always remains available as fallback).
#[cfg(feature = "native-dialog")]
pub fn pick_folder(start_dir: &Path, title: &str) -> Option<PathBuf> {
    let mut dialog = rfd::FileDialog::new().set_title(title);
    if let Some(existing) = start_dir.ancestors().find(|dir| dir.is_dir()) {
        // Canonicalize so Windows gets a native backslash path: the shell folder
        // dialog does not accept forward slashes in its start folder.
        let dir = std::fs::canonicalize(existing).unwrap_or_else(|_| existing.to_path_buf());
        dialog = dialog.set_directory(dir);
    }
    dialog.pick_folder()
}

#[cfg(not(feature = "native-dialog"))]
pub fn pick_folder(_start_dir: &Path, _title: &str) -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pick_available_space_matches_windows_drives_case_insensitively() {
        let disks = vec![
            (PathBuf::from(r"C:\"), 100 * 1024 * 1024 * 1024),
            (PathBuf::from(r"D:\"), 130 * 1024 * 1024 * 1024),
        ];
        assert_eq!(
            pick_available_space(&disks, Path::new(r"D:\macos\storage")),
            Some(130 * 1024 * 1024 * 1024)
        );
        // Lower-case drive letters and forward slashes still match.
        assert_eq!(
            pick_available_space(&disks, Path::new("d:/macos/storage")),
            Some(130 * 1024 * 1024 * 1024)
        );
        assert_eq!(
            pick_available_space(
                &disks,
                Path::new(r"C:\Users\me\AppData\Local\macsandbox\storage")
            ),
            Some(100 * 1024 * 1024 * 1024)
        );
    }

    #[test]
    fn pick_available_space_prefers_the_longest_mount_prefix() {
        let disks = vec![
            (PathBuf::from("/"), 100),
            (PathBuf::from("/home"), 200),
            (PathBuf::from("/home/me"), 300),
        ];
        assert_eq!(pick_available_space(&disks, Path::new("/")), Some(100));
        assert_eq!(
            pick_available_space(&disks, Path::new("/srv/data")),
            Some(100)
        );
        assert_eq!(
            pick_available_space(&disks, Path::new("/home/other")),
            Some(200)
        );
        assert_eq!(
            pick_available_space(
                &disks,
                Path::new("/home/me/.local/share/macsandbox/storage")
            ),
            Some(300)
        );
        // Prefix must end at a path boundary: /home does not contain /homeuser.
        assert_eq!(
            pick_available_space(&disks, Path::new("/homeuser/data")),
            Some(100)
        );
    }

    #[test]
    fn pick_available_space_returns_none_without_a_matching_disk() {
        let disks = vec![(PathBuf::from(r"C:\"), 100)];
        assert_eq!(pick_available_space(&disks, Path::new(r"Q:\nowhere")), None);
        assert_eq!(
            pick_available_space(&disks, Path::new("relative/path")),
            None
        );
        assert_eq!(pick_available_space(&[], Path::new(r"C:\x")), None);
        assert_eq!(
            pick_available_space(&[(PathBuf::new(), 5)], Path::new("")),
            None
        );
    }

    #[test]
    fn available_space_rejects_relative_paths_without_probing() {
        assert_eq!(available_space_for(Path::new("relative/folder")), None);
        assert_eq!(available_space_for(Path::new("")), None);
    }

    #[test]
    fn host_probes_return_plausible_values() {
        assert!(physical_cores() >= 1);
        assert!(now_unix() > 1_600_000_000, "host clock should be past 2020");
    }

    #[test]
    fn pick_folder_is_safe_to_call_when_dialogs_are_disabled() {
        if !NATIVE_DIALOG_AVAILABLE {
            assert_eq!(pick_folder(Path::new("."), "title"), None);
        }
    }
}
