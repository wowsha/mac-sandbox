//! APFS volume helpers: roles, volume selection, and directory traversal that
//! streams through `apfs::ApfsVolume::list_directory`.

use std::collections::HashSet;
use std::io::{Read, Seek};

use apfs::{ApfsError, ApfsVolume, EntryKind};

use crate::error::{Result, UnpackError};

/// One filesystem entry discovered by [`walk_volume`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Volume-absolute APFS path with a leading `/`, e.g. `/bin/ls`.
    pub path: String,
    pub kind: EntryKind,
    /// Size as the volume reports it: decompressed length for decmpfs files,
    /// target length for symlinks, 0 for directories.
    pub size: u64,
    /// APFS modification time in nanoseconds since the Unix epoch.
    pub modify_time: i64,
    /// APFS inode (object) id.
    pub oid: u64,
}

/// A directory that could not be listed or descended into; its subtree is
/// skipped and traversal continues with the next sibling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryError {
    pub path: String,
    pub message: String,
}

/// Outcome of a volume walk.
#[derive(Debug, Clone, Default)]
pub struct WalkOutcome {
    pub entries: Vec<Entry>,
    pub errors: Vec<EntryError>,
    /// True when `limit` stopped the traversal before it finished.
    pub truncated: bool,
}

/// Normalize a user-supplied prefix into `""` (whole volume) or an absolute
/// path without a trailing slash (`/bin`, `/System/Library`).
///
/// Leading and trailing slashes are ignored; empty components and `.` / `..`
/// are rejected.
pub fn normalize_prefix(input: &str) -> Result<String> {
    let trimmed = input.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let mut parts = Vec::new();
    for component in trimmed.split('/') {
        if component.is_empty() || component == "." || component == ".." || component.contains('\0')
        {
            return Err(UnpackError::InvalidPath(format!(
                "invalid prefix {input:?}: bad component {component:?}"
            )));
        }
        parts.push(component);
    }
    Ok(format!("/{}", parts.join("/")))
}

struct Walker<'a, R: Read + Seek> {
    vol: &'a mut ApfsVolume<R>,
    entries: Vec<Entry>,
    errors: Vec<EntryError>,
    limit: Option<usize>,
    truncated: bool,
    visited: HashSet<u64>,
}

impl<R: Read + Seek> Walker<'_, R> {
    fn walk_dir(&mut self, dir_path: &str, depth: usize) -> apfs::Result<()> {
        if depth > apfs::MAX_WALK_DEPTH {
            return Err(ApfsError::CorruptedData(format!(
                "directory nesting under {dir_path} exceeds {} levels",
                apfs::MAX_WALK_DEPTH
            )));
        }
        let listing = self.vol.list_directory(dir_path)?;
        for dir_entry in listing {
            if let Some(limit) = self.limit
                && self.entries.len() >= limit
            {
                self.truncated = true;
                return Ok(());
            }
            let child_path = if dir_path == "/" {
                format!("/{}", dir_entry.name)
            } else {
                format!("{dir_path}/{}", dir_entry.name)
            };
            let kind = dir_entry.kind;
            let oid = dir_entry.oid;
            self.entries.push(Entry {
                path: child_path.clone(),
                kind,
                size: dir_entry.size,
                modify_time: dir_entry.modify_time,
                oid,
            });
            if kind == EntryKind::Directory {
                if !self.visited.insert(oid) {
                    self.errors.push(EntryError {
                        path: child_path,
                        message: "directory is reachable from more than one parent (cycle or shared subtree)".into(),
                    });
                    continue;
                }
                if let Err(err) = self.walk_dir(&child_path, depth + 1) {
                    self.errors.push(EntryError {
                        path: child_path,
                        message: err.to_string(),
                    });
                }
                if self.truncated {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

/// Walk a volume starting at `prefix` (`""` or `/` for the whole volume),
/// depth first, parents before children.
///
/// * For the whole volume the root directory itself is not emitted.
/// * For a non-empty prefix the prefix entry itself is emitted first (so
///   `--prefix /bin/ls` yields just that file), then its descendants.
/// * `limit` bounds the number of entries collected.
/// * A missing prefix is [`UnpackError::PrefixNotFound`]; a failure listing the
///   prefix directory itself is fatal; failures below it are recorded in
///   [`WalkOutcome::errors`] and that subtree is skipped.
pub fn walk_volume<R: Read + Seek>(
    vol: &mut ApfsVolume<R>,
    prefix: &str,
    limit: Option<usize>,
) -> Result<WalkOutcome> {
    let prefix = normalize_prefix(prefix)?;
    let mut walker = Walker {
        vol,
        entries: Vec::new(),
        errors: Vec::new(),
        limit,
        truncated: false,
        visited: HashSet::new(),
    };

    if prefix.is_empty() {
        walker.visited.insert(apfs::catalog::ROOT_DIR_RECORD);
        if limit == Some(0) {
            walker.truncated = true;
            return Ok(walker.finish());
        }
        walker.walk_dir("/", 0)?;
        return Ok(walker.finish());
    }

    let stat = match walker.vol.stat(&prefix) {
        Ok(stat) => stat,
        Err(ApfsError::FileNotFound(_)) => return Err(UnpackError::PrefixNotFound(prefix)),
        Err(err) => return Err(UnpackError::Apfs(err)),
    };
    if limit == Some(0) {
        walker.truncated = true;
        return Ok(walker.finish());
    }
    walker.entries.push(Entry {
        path: prefix.clone(),
        kind: stat.kind,
        size: stat.size,
        modify_time: stat.modify_time,
        oid: stat.oid,
    });
    if stat.kind == EntryKind::Directory {
        walker.visited.insert(stat.oid);
        walker.walk_dir(&prefix, 1)?;
    }
    Ok(walker.finish())
}

impl<R: Read + Seek> Walker<'_, R> {
    fn finish(self) -> WalkOutcome {
        WalkOutcome {
            entries: self.entries,
            errors: self.errors,
            truncated: self.truncated,
        }
    }
}

// Volume roles from the Apple File System Reference (`apfs_role`).
const ROLE_DATA: u16 = 1 << 6;
const ROLE_BASEBAND: u16 = 2 << 6;
const ROLE_UPDATE: u16 = 3 << 6;
const ROLE_XART: u16 = 4 << 6;
const ROLE_HARDWARE: u16 = 5 << 6;
const ROLE_BACKUP: u16 = 6 << 6;
const ROLE_ENTERPRISE: u16 = 9 << 6;
const ROLE_PRELOGIN: u16 = 11 << 6;

const ROLE_NAMES: &[(&str, u16)] = &[
    ("none", 0x0000),
    ("system", 0x0001),
    ("user", 0x0002),
    ("recovery", 0x0004),
    ("vm", 0x0008),
    ("preboot", 0x0010),
    ("installer", 0x0020),
    ("data", ROLE_DATA),
    ("baseband", ROLE_BASEBAND),
    ("update", ROLE_UPDATE),
    ("xart", ROLE_XART),
    ("hardware", ROLE_HARDWARE),
    ("backup", ROLE_BACKUP),
    ("enterprise", ROLE_ENTERPRISE),
    ("prelogin", ROLE_PRELOGIN),
];

/// Human-readable APFS volume role name, or `"unknown"`.
pub fn role_name(role: u16) -> &'static str {
    ROLE_NAMES
        .iter()
        .find(|(_, value)| *value == role)
        .map_or("unknown", |(name, _)| name)
}

/// Parse a `--volume` selector that names a role: `system`, `data`, ...,
/// decimal, or `0x`-prefixed hexadecimal. Returns `None` if `selector` is not
/// a role (the caller may still match it against a volume name).
pub fn parse_role_selector(selector: &str) -> Option<u16> {
    let trimmed = selector.trim();
    if let Some((_, value)) = ROLE_NAMES
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(trimmed))
    {
        return Some(*value);
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u16::from_str_radix(hex, 16).ok();
    }
    trimmed.parse::<u16>().ok()
}

/// Format a 16-byte APFS UUID as lowercase `8-4-4-4-12` hex.
pub fn format_uuid(bytes: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

/// One volume of the APFS container, with everything `info` wants to print.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeSummary {
    /// Volume slot in the container superblock (pass to `open_volume`).
    pub index: usize,
    /// Virtual object id of the volume superblock.
    pub oid: u64,
    pub name: String,
    /// Raw `apfs_role` value.
    pub role: u16,
    pub role_name: String,
    pub encrypted: bool,
    pub sealed: bool,
    pub uuid: String,
    pub volume_group_uuid: String,
    /// Container block size, when the volume opened.
    pub block_size: Option<u32>,
    pub num_files: Option<u64>,
    pub num_directories: Option<u64>,
    pub num_symlinks: Option<u64>,
    /// Set when the volume superblock itself could not be read.
    pub details_error: Option<String>,
    /// Set when the volume superblock parsed but the volume could not be
    /// opened (e.g. an encrypted volume this reader cannot decrypt).
    pub open_error: Option<String>,
}

/// Pick the volume to use.
///
/// * With `selector`: match a role name (`system`, `data`, ...), a numeric
///   role (`1`, `0x1`), or a volume name (exact match first, then
///   ASCII-case-insensitive).
/// * Without `selector`: the first readable volume with role `system` (1),
///   otherwise the first readable volume.
pub fn select_volume(summaries: &[VolumeSummary], selector: Option<&str>) -> Result<usize> {
    if summaries.is_empty() {
        return Err(UnpackError::VolumeSelection(
            "the APFS container has no volumes".into(),
        ));
    }
    let available = || {
        summaries
            .iter()
            .map(|s| {
                format!(
                    "#{} {:?} role={}({:#x})",
                    s.index, s.name, s.role_name, s.role
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    };

    if let Some(selector) = selector {
        let selector = selector.trim();
        if selector.is_empty() {
            return Err(UnpackError::VolumeSelection(
                "--volume selector is empty".into(),
            ));
        }
        if let Some(role) = parse_role_selector(selector) {
            if let Some(idx) = summaries.iter().position(|s| s.role == role) {
                return Ok(idx);
            }
            return Err(UnpackError::VolumeSelection(format!(
                "no volume with role {selector:?} ({role:#x}); available: {}",
                available()
            )));
        }
        if let Some(idx) = summaries.iter().position(|s| s.name == selector) {
            return Ok(idx);
        }
        if let Some(idx) = summaries
            .iter()
            .position(|s| s.name.eq_ignore_ascii_case(selector))
        {
            return Ok(idx);
        }
        return Err(UnpackError::VolumeSelection(format!(
            "no volume matching {selector:?} (role name, role number, or volume name); available: {}",
            available()
        )));
    }

    if let Some(idx) = summaries
        .iter()
        .position(|s| s.role == 0x0001 && s.details_error.is_none() && s.open_error.is_none())
    {
        return Ok(idx);
    }
    if let Some(idx) = summaries
        .iter()
        .position(|s| s.details_error.is_none() && s.open_error.is_none())
    {
        return Ok(idx);
    }
    Err(UnpackError::VolumeSelection(format!(
        "no readable volume; available: {}",
        available()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(index: usize, name: &str, role: u16) -> VolumeSummary {
        VolumeSummary {
            index,
            oid: 100 + index as u64,
            name: name.to_string(),
            role,
            role_name: role_name(role).to_string(),
            encrypted: false,
            sealed: role == 1,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            volume_group_uuid: "00000000-0000-0000-0000-000000000000".into(),
            block_size: Some(4096),
            num_files: Some(1),
            num_directories: Some(1),
            num_symlinks: Some(0),
            details_error: None,
            open_error: None,
        }
    }

    #[test]
    fn role_names_and_selectors() {
        assert_eq!(role_name(0x0001), "system");
        assert_eq!(role_name(0x0040), "data");
        assert_eq!(role_name(0x0010), "preboot");
        assert_eq!(role_name(11 << 6), "prelogin");
        assert_eq!(role_name(0x1234), "unknown");
        assert_eq!(parse_role_selector("system"), Some(1));
        assert_eq!(parse_role_selector("System"), Some(1));
        assert_eq!(parse_role_selector("data"), Some(0x40));
        assert_eq!(parse_role_selector("0x10"), Some(0x10));
        assert_eq!(parse_role_selector("16"), Some(16));
        assert_eq!(parse_role_selector("AppOS"), None);
        assert_eq!(parse_role_selector("65536"), None);
    }

    #[test]
    fn uuid_formatting() {
        let bytes = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ];
        assert_eq!(format_uuid(&bytes), "01234567-89ab-cdef-0123-456789abcdef");
    }

    #[test]
    fn select_volume_by_role_number_and_name() {
        let volumes = vec![
            summary(0, "Data", 0x40),
            summary(1, "Macintosh HD", 0x01),
            summary(2, "Recovery", 0x04),
        ];
        // Default prefers role=system, not slot order.
        assert_eq!(select_volume(&volumes, None).unwrap(), 1);
        assert_eq!(select_volume(&volumes, Some("data")).unwrap(), 0);
        assert_eq!(select_volume(&volumes, Some("0x4")).unwrap(), 2);
        assert_eq!(select_volume(&volumes, Some("4")).unwrap(), 2);
        assert_eq!(select_volume(&volumes, Some("Macintosh HD")).unwrap(), 1);
        assert_eq!(select_volume(&volumes, Some("macintosh hd")).unwrap(), 1);
        assert!(select_volume(&volumes, Some("preboot")).is_err());
        assert!(select_volume(&volumes, Some("")).is_err());
        assert!(select_volume(&volumes, Some("missing")).is_err());
        let err = select_volume(&volumes, Some("preboot"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("Macintosh HD"), "{err}");
    }

    #[test]
    fn select_volume_skips_unreadable_volumes_for_default() {
        let mut broken_system = summary(0, "System", 0x01);
        broken_system.open_error = Some("locked".into());
        let data = summary(1, "Data", 0x40);
        let volumes = vec![broken_system, data];
        assert_eq!(select_volume(&volumes, None).unwrap(), 1);
        // Explicit selector still returns the matching slot so opening it
        // reports the real error.
        assert_eq!(select_volume(&volumes, Some("system")).unwrap(), 0);
        assert!(select_volume(&[], None).is_err());
    }

    #[test]
    fn prefixes_are_normalized_and_validated() {
        assert_eq!(normalize_prefix("").unwrap(), "");
        assert_eq!(normalize_prefix("/").unwrap(), "");
        assert_eq!(normalize_prefix("///").unwrap(), "");
        assert_eq!(normalize_prefix("/bin").unwrap(), "/bin");
        assert_eq!(normalize_prefix("bin/").unwrap(), "/bin");
        assert_eq!(
            normalize_prefix("/System/Library/").unwrap(),
            "/System/Library"
        );
        // Repeated leading slashes are tolerated like a single one.
        assert_eq!(normalize_prefix("//bin").unwrap(), "/bin");
        for bad in ["/a/../b", "/a/./b", "a//b", "/a/./", "/a\0b"] {
            assert!(normalize_prefix(bad).is_err(), "{bad:?}");
        }
    }
}
