//! Extraction manifest: one JSON object per line in `_unpack_manifest.jsonl`.
//!
//! Windows cannot represent POSIX symlinks, ownership, modes, or APFS
//! timestamps faithfully, so the manifest is the authoritative metadata table
//! for the extracted tree. The host files are plain files and directories;
//! symlinks are regular files containing the link target bytes.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, UnpackError};
use crate::sanitize::MANIFEST_FILE_NAME;

/// Version of the record schema below.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// One extracted entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestRecord {
    /// Always [`MANIFEST_SCHEMA_VERSION`] for records written by this crate.
    pub schema_version: u32,
    /// APFS volume name the entry came from.
    pub volume: String,
    /// APFS volume role name, e.g. `system`, `data`, `preboot`.
    pub volume_role: String,
    /// Raw `apfs_role` value (e.g. `1` for `system`).
    pub volume_role_code: u16,
    /// `file`, `dir`, or `symlink`.
    pub kind: String,
    /// Sanitized path relative to the extraction root, `/` separated.
    pub path: String,
    /// Original volume-absolute APFS path, e.g. `/bin/ls`.
    pub apfs_path: String,
    /// True when `path` differs from `apfs_path` (after dropping the leading
    /// `/`) because of Windows escaping or a case-collision rename.
    pub sanitized: bool,
    /// Regular files: decompressed content length in bytes. Directories: 0.
    /// Symlinks: target length in bytes.
    pub size: u64,
    /// Full APFS `st_mode` (file type bits + permission bits), e.g.
    /// `0o100755` = 33261 for a regular executable.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// APFS modification time in nanoseconds since the Unix epoch.
    pub mtime_ns: i64,
    /// The same modification time as an RFC 3339 UTC string.
    pub mtime: String,
    /// APFS inode (object) id; entries sharing it are hard links.
    pub inode: u64,
    /// Link count from the inode.
    pub nlink: u32,
    /// True when the file was stored with decmpfs transparent compression
    /// (the extracted bytes are already decompressed).
    pub compressed: bool,
    /// Symlink target text (present only when `kind == "symlink"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
    /// Names of non-compression extended attributes, when `--xattrs` was used.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub xattrs: Vec<String>,
}

impl ManifestRecord {
    /// The kind string for an APFS entry kind.
    pub fn kind_name(kind: apfs::EntryKind) -> &'static str {
        match kind {
            apfs::EntryKind::File => "file",
            apfs::EntryKind::Directory => "dir",
            apfs::EntryKind::Symlink => "symlink",
        }
    }
}

/// Format nanoseconds since the Unix epoch as RFC 3339 UTC, e.g.
/// `2026-12-20T18:43:41Z` or `2026-12-20T18:43:41.123456789Z`.
pub fn format_rfc3339_utc(ns: i64) -> String {
    const NANOS_PER_SECOND: i64 = 1_000_000_000;
    const SECONDS_PER_DAY: i64 = 86_400;
    let seconds = ns.div_euclid(NANOS_PER_SECOND);
    let nanos = ns.rem_euclid(NANOS_PER_SECOND);
    let days = seconds.div_euclid(SECONDS_PER_DAY);
    let second_of_day = seconds.rem_euclid(SECONDS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    let hour = second_of_day / 3600;
    let minute = (second_of_day % 3600) / 60;
    let second = second_of_day % 60;
    let mut out = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
    if nanos != 0 {
        let fraction = format!("{nanos:09}");
        let trimmed = fraction.trim_end_matches('0');
        out.push('.');
        out.push_str(trimmed);
    }
    out.push('Z');
    out
}

/// Days since 1970-01-01 to (year, month, day) in the proleptic Gregorian
/// calendar (Howard Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

/// Streaming writer for `_unpack_manifest.jsonl`.
pub struct ManifestWriter {
    writer: BufWriter<File>,
    count: u64,
}

impl ManifestWriter {
    /// Create (or truncate) the manifest in `out_dir`.
    pub fn create(out_dir: &Path) -> Result<Self> {
        let path = out_dir.join(MANIFEST_FILE_NAME);
        let file = File::create(&path)
            .map_err(|e| UnpackError::Manifest(format!("cannot create {}: {e}", path.display())))?;
        Ok(Self {
            writer: BufWriter::with_capacity(64 * 1024, file),
            count: 0,
        })
    }

    /// Append one record as a JSON line.
    pub fn write(&mut self, record: &ManifestRecord) -> Result<()> {
        let line = serde_json::to_string(record)
            .map_err(|e| UnpackError::Manifest(format!("cannot serialize record: {e}")))?;
        self.writer.write_all(line.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.count += 1;
        Ok(())
    }

    /// Number of records written.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Flush and close the manifest.
    pub fn finish(mut self) -> Result<()> {
        self.writer.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_timestamps() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_000_000_000), "1970-01-01T00:00:01Z");
        assert_eq!(
            format_rfc3339_utc(1_700_000_000_000_000_000),
            "2023-11-14T22:13:20Z"
        );
        assert_eq!(
            format_rfc3339_utc(1_700_000_000_123_456_789),
            "2023-11-14T22:13:20.123456789Z"
        );
        assert_eq!(
            format_rfc3339_utc(1_700_000_000_500_000_000),
            "2023-11-14T22:13:20.5Z"
        );
        // Before the epoch, including a leap day.
        assert_eq!(format_rfc3339_utc(-1), "1969-12-31T23:59:59.999999999Z");
        assert_eq!(
            format_rfc3339_utc(951_782_400_000_000_000),
            "2000-02-29T00:00:00Z"
        );
        // End of the i64 nanosecond range.
        assert_eq!(
            format_rfc3339_utc(i64::MAX),
            "2262-04-11T23:47:16.854775807Z"
        );
    }

    #[test]
    fn manifest_writer_round_trips_jsonl() {
        let dir = tempfile::tempdir().unwrap();
        let mut writer = ManifestWriter::create(dir.path()).unwrap();
        let record = ManifestRecord {
            schema_version: MANIFEST_SCHEMA_VERSION,
            volume: "AppOS".into(),
            volume_role: "system".into(),
            volume_role_code: 1,
            kind: "symlink".into(),
            path: "etc".into(),
            apfs_path: "/etc".into(),
            sanitized: false,
            size: 11,
            mode: 0o120755,
            uid: 0,
            gid: 0,
            mtime_ns: 1_700_000_000_000_000_000,
            mtime: "2023-11-14T22:13:20Z".into(),
            inode: 42,
            nlink: 1,
            compressed: false,
            symlink_target: Some("private/etc".into()),
            xattrs: vec!["com.apple.rootless".into()],
        };
        writer.write(&record).unwrap();
        let dir_record = ManifestRecord {
            kind: "dir".into(),
            path: "private".into(),
            apfs_path: "/private".into(),
            symlink_target: None,
            xattrs: Vec::new(),
            ..record.clone()
        };
        writer.write(&dir_record).unwrap();
        assert_eq!(writer.count(), 2);
        writer.finish().unwrap();

        let text = std::fs::read_to_string(dir.path().join(MANIFEST_FILE_NAME)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: ManifestRecord = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first, record);
        let second: ManifestRecord = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second, dir_record);
        // Optional fields are omitted when empty.
        assert!(!lines[1].contains("symlink_target"));
        assert!(!lines[1].contains("xattrs"));
        assert!(lines[0].contains("\"symlink_target\":\"private/etc\""));
    }
}
