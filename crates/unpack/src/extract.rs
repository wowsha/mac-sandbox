//! Extraction engine: APFS entries in, a host directory tree plus a JSONL
//! manifest out.
//!
//! The engine works against the [`FileSource`] trait so it can be tested
//! without a real APFS image. Per-entry failures are collected in
//! [`Extraction::errors`] and do not stop the remaining entries; only global
//! failures (cannot create the output directory or the manifest, disk full
//! while writing the manifest) are returned as `Err`.

use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};

use apfs::{ApfsError, EntryKind, FileStat, XattrEntry};
use regex::Regex;

use crate::error::{Result, UnpackError};
use crate::manifest::{
    MANIFEST_SCHEMA_VERSION, ManifestRecord, ManifestWriter, format_rfc3339_utc,
};
use crate::sanitize::PathMapper;
use crate::volume::{Entry, normalize_prefix};

/// Read-only file access needed by the extractor. Implemented for
/// [`apfs::ApfsVolume`] in production and by an in-memory fake in tests.
pub trait FileSource {
    fn stat(&mut self, path: &str) -> std::result::Result<FileStat, ApfsError>;
    fn read_file_to(
        &mut self,
        path: &str,
        writer: &mut dyn Write,
    ) -> std::result::Result<u64, ApfsError>;
    fn list_xattrs(&mut self, path: &str) -> std::result::Result<Vec<XattrEntry>, ApfsError>;
}

impl<R: Read + Seek> FileSource for apfs::ApfsVolume<R> {
    fn stat(&mut self, path: &str) -> std::result::Result<FileStat, ApfsError> {
        apfs::ApfsVolume::stat(self, path)
    }

    fn read_file_to(
        &mut self,
        path: &str,
        writer: &mut dyn Write,
    ) -> std::result::Result<u64, ApfsError> {
        let mut writer = writer;
        apfs::ApfsVolume::read_file_to(self, path, &mut writer)
    }

    fn list_xattrs(&mut self, path: &str) -> std::result::Result<Vec<XattrEntry>, ApfsError> {
        apfs::ApfsVolume::list_xattrs(self, path)
    }
}

/// Options for [`extract_entries`] and [`crate::Volume::extract`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractOptions {
    /// Only extract entries at or below this volume path (e.g. `/bin`).
    pub prefix: String,
    /// Only extract entries whose volume-absolute APFS path matches this
    /// regular expression.
    pub pattern: Option<String>,
    /// Record non-compression extended-attribute names in the manifest. The
    /// attribute values themselves are not extracted.
    pub xattrs: bool,
}

impl ExtractOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    pub fn with_pattern(mut self, pattern: impl Into<String>) -> Self {
        self.pattern = Some(pattern.into());
        self
    }

    pub fn with_xattrs(mut self, xattrs: bool) -> Self {
        self.xattrs = xattrs;
        self
    }

    /// Compile [`ExtractOptions::pattern`], if any.
    pub fn compile_pattern(&self) -> Result<Option<Regex>> {
        compile_pattern(self.pattern.as_deref())
    }
}

/// Compile an optional path regex with a crate-specific error message.
pub fn compile_pattern(pattern: Option<&str>) -> Result<Option<Regex>> {
    match pattern {
        Some(source) => Regex::new(source)
            .map(Some)
            .map_err(|e| UnpackError::Pattern(e.to_string())),
        None => Ok(None),
    }
}

/// Identity of the volume stamped into every manifest record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractContext {
    pub volume: String,
    pub role_name: String,
    pub role_code: u16,
}

/// Counters for one extraction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractStats {
    /// Entries selected by prefix and pattern.
    pub matched: u64,
    /// Regular files successfully written.
    pub files: u64,
    /// Directories successfully created.
    pub dirs: u64,
    /// Symlinks written as placeholder files holding the target text.
    pub symlinks: u64,
    /// Total bytes of regular file contents written (decompressed).
    pub bytes: u64,
    /// Total bytes of symlink target text written into placeholder files.
    pub symlink_bytes: u64,
    /// Extracted entries whose host path differs from the APFS path.
    pub sanitized: u64,
    /// Extracted regular files that were decmpfs-compressed in APFS.
    pub compressed_files: u64,
    /// Per-entry errors (plus walk errors, counted again in `walk_errors`).
    pub errors: u64,
    /// Subset of `errors` that came from directory traversal.
    pub walk_errors: u64,
    /// Manifest records written (equals files + dirs + symlinks).
    pub manifest_records: u64,
}

/// A non-fatal failure on one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractError {
    pub path: String,
    pub message: String,
}

/// Result of an extraction.
#[derive(Debug, Clone, Default)]
pub struct Extraction {
    pub stats: ExtractStats,
    pub errors: Vec<ExtractError>,
}

/// Whether `apfs_path` is selected by a normalized `prefix` (`""` for the
/// whole volume, otherwise `/a/b`) and an optional regex.
pub fn matches_scope(apfs_path: &str, prefix: &str, pattern: Option<&Regex>) -> bool {
    let in_prefix = prefix.is_empty()
        || apfs_path == prefix
        || apfs_path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'));
    in_prefix && pattern.is_none_or(|re| re.is_match(apfs_path))
}

/// Create the output directory if needed, check it is a directory, and return
/// its canonical absolute path (verbatim `\\?\` form on Windows, so deep trees
/// over `MAX_PATH` work).
fn prepare_output_dir(out_dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(out_dir)?;
    let metadata = fs::metadata(out_dir)?;
    if !metadata.is_dir() {
        return Err(UnpackError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} exists and is not a directory", out_dir.display()),
        )));
    }
    Ok(fs::canonicalize(out_dir)?)
}

/// Extract `entries` from `source` into `out_dir`, writing
/// `_unpack_manifest.jsonl` at the root of `out_dir`.
///
/// Parent directories of a selected entry are created even when the parent
/// entry itself is not selected; only entries selected by prefix and pattern
/// appear in the manifest.
pub fn extract_entries<F: FileSource + ?Sized>(
    source: &mut F,
    entries: &[Entry],
    ctx: &ExtractContext,
    opts: &ExtractOptions,
    out_dir: &Path,
) -> Result<Extraction> {
    let pattern = opts.compile_pattern()?;
    let prefix = normalize_prefix(&opts.prefix)?;
    let root = prepare_output_dir(out_dir)?;
    let mut manifest = ManifestWriter::create(&root)?;
    let mut mapper = PathMapper::new();
    let mut extraction = Extraction::default();

    for entry in entries {
        if !matches_scope(&entry.path, &prefix, pattern.as_ref()) {
            continue;
        }
        extraction.stats.matched += 1;
        match extract_one(source, &mut mapper, &root, ctx, opts, entry) {
            Ok(record) => {
                match record.kind.as_str() {
                    "file" => {
                        extraction.stats.files += 1;
                        extraction.stats.bytes += record.size;
                    }
                    "dir" => extraction.stats.dirs += 1,
                    "symlink" => {
                        extraction.stats.symlinks += 1;
                        extraction.stats.symlink_bytes += record.size;
                    }
                    _ => {}
                }
                if record.sanitized {
                    extraction.stats.sanitized += 1;
                }
                if record.compressed {
                    extraction.stats.compressed_files += 1;
                }
                manifest.write(&record)?;
                extraction.stats.manifest_records += 1;
            }
            Err(err) => {
                extraction.stats.errors += 1;
                extraction.errors.push(ExtractError {
                    path: entry.path.clone(),
                    message: err.to_string(),
                });
            }
        }
    }

    manifest.finish()?;
    Ok(extraction)
}

fn extract_one<F: FileSource + ?Sized>(
    source: &mut F,
    mapper: &mut PathMapper,
    root: &Path,
    ctx: &ExtractContext,
    opts: &ExtractOptions,
    entry: &Entry,
) -> Result<ManifestRecord> {
    let stat = source.stat(&entry.path)?;
    let sanitized = mapper.map(&entry.path, stat.kind == EntryKind::Directory)?;
    let host_path = root.join(sanitized.host_relative_path());
    if !host_path.starts_with(root) || host_path == root {
        return Err(UnpackError::InvalidPath(format!(
            "path {:?} escapes the output directory",
            entry.path
        )));
    }

    let mode = stat.mode as u32;
    let mut xattrs = Vec::new();
    if opts.xattrs {
        for xattr in source.list_xattrs(&entry.path)? {
            // Skip decmpfs machinery and the internal symlink-target attribute;
            // only attributes a user would see on macOS are recorded.
            if matches!(xattr.kind, apfs::XattrKind::User)
                && xattr.name != apfs::catalog::SYMLINK_XATTR_NAME
            {
                xattrs.push(xattr.name);
            }
        }
    }

    let (size, symlink_target) = match stat.kind {
        EntryKind::Directory => {
            fs::create_dir_all(&host_path)?;
            (0u64, None)
        }
        EntryKind::File => {
            let parent = host_path.parent().ok_or_else(|| {
                UnpackError::InvalidPath(format!("{:?} has no parent directory", entry.path))
            })?;
            fs::create_dir_all(parent)?;
            let written = write_regular_file(source, &entry.path, &host_path, stat.size)?;
            (written, None)
        }
        EntryKind::Symlink => {
            let parent = host_path.parent().ok_or_else(|| {
                UnpackError::InvalidPath(format!("{:?} has no parent directory", entry.path))
            })?;
            fs::create_dir_all(parent)?;
            let mut target = Vec::new();
            let written = source.read_file_to(&entry.path, &mut target)?;
            if written != target.len() as u64 {
                return Err(UnpackError::Io(io::Error::other(format!(
                    "symlink target read returned {written} bytes for a {}-byte buffer",
                    target.len()
                ))));
            }
            // Windows cannot create POSIX symlinks reliably without extra
            // privileges, so the link becomes a small regular file holding the
            // exact target bytes. The manifest records the target as well.
            if let Err(err) = fs::write(&host_path, &target) {
                let _ = fs::remove_file(&host_path);
                return Err(err.into());
            }
            let target_text = String::from_utf8_lossy(&target).into_owned();
            (target.len() as u64, Some(target_text))
        }
    };

    Ok(ManifestRecord {
        schema_version: MANIFEST_SCHEMA_VERSION,
        volume: ctx.volume.clone(),
        volume_role: ctx.role_name.clone(),
        volume_role_code: ctx.role_code,
        kind: ManifestRecord::kind_name(stat.kind).to_string(),
        path: sanitized.relative,
        apfs_path: entry.path.clone(),
        sanitized: sanitized.changed,
        size,
        mode,
        uid: stat.uid,
        gid: stat.gid,
        mtime_ns: stat.modify_time,
        mtime: format_rfc3339_utc(stat.modify_time),
        inode: stat.oid,
        nlink: stat.nlink,
        compressed: stat.compression.is_some(),
        symlink_target,
        xattrs,
    })
}

/// Stream one regular file to `host_path`, buffered, and verify the byte
/// count against the inode size. A failed or short read removes the partial
/// host file so the tree never contains truncated content silently.
fn write_regular_file<F: FileSource + ?Sized>(
    source: &mut F,
    apfs_path: &str,
    host_path: &Path,
    expected: u64,
) -> Result<u64> {
    let written = {
        let file = File::create(host_path)?;
        let mut writer = BufWriter::with_capacity(256 * 1024, file);
        (|| -> std::result::Result<u64, ApfsError> {
            let written = source.read_file_to(apfs_path, &mut writer)?;
            writer.flush().map_err(ApfsError::from)?;
            Ok(written)
        })()
    };
    let written = match written {
        Ok(written) => written,
        Err(err) => {
            let _ = fs::remove_file(host_path);
            return Err(UnpackError::Apfs(err));
        }
    };
    if written != expected {
        let _ = fs::remove_file(host_path);
        return Err(UnpackError::Io(io::Error::other(format!(
            "short read: wrote {written} bytes, expected {expected}"
        ))));
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    use apfs::CompressionHeader;
    use apfs::XattrKind;

    struct FakeNode {
        stat: FileStat,
        data: Vec<u8>,
    }

    struct FakeSource {
        nodes: HashMap<String, FakeNode>,
        xattrs: HashMap<String, Vec<XattrEntry>>,
        xattr_calls: usize,
        short: HashSet<String>,
    }

    impl FakeSource {
        fn new() -> Self {
            Self {
                nodes: HashMap::new(),
                xattrs: HashMap::new(),
                xattr_calls: 0,
                short: HashSet::new(),
            }
        }

        fn insert(&mut self, path: &str, stat: FileStat, data: &[u8]) {
            self.nodes.insert(
                path.to_string(),
                FakeNode {
                    stat,
                    data: data.to_vec(),
                },
            );
        }
    }

    impl FileSource for FakeSource {
        fn stat(&mut self, path: &str) -> std::result::Result<FileStat, ApfsError> {
            self.nodes
                .get(path)
                .map(|node| node.stat.clone())
                .ok_or_else(|| ApfsError::FileNotFound(path.to_string()))
        }

        fn read_file_to(
            &mut self,
            path: &str,
            writer: &mut dyn Write,
        ) -> std::result::Result<u64, ApfsError> {
            let node = self
                .nodes
                .get(path)
                .ok_or_else(|| ApfsError::FileNotFound(path.to_string()))?;
            let data = &node.data;
            let n = if self.short.contains(path) {
                data.len().saturating_sub(1)
            } else {
                data.len()
            };
            writer.write_all(&data[..n])?;
            Ok(n as u64)
        }

        fn list_xattrs(&mut self, path: &str) -> std::result::Result<Vec<XattrEntry>, ApfsError> {
            self.xattr_calls += 1;
            Ok(self.xattrs.get(path).cloned().unwrap_or_default())
        }
    }

    fn stat(
        oid: u64,
        kind: EntryKind,
        size: u64,
        mode: u16,
        mtime: i64,
        compression: Option<CompressionHeader>,
    ) -> FileStat {
        FileStat {
            oid,
            kind,
            size,
            create_time: mtime,
            modify_time: mtime,
            uid: 0,
            gid: 80,
            mode,
            nlink: 1,
            compression,
        }
    }

    fn entry(path: &str, kind: EntryKind, size: u64, mtime: i64) -> Entry {
        Entry {
            path: path.to_string(),
            kind,
            size,
            modify_time: mtime,
            oid: 1,
        }
    }

    fn ctx() -> ExtractContext {
        ExtractContext {
            volume: "TestVol".into(),
            role_name: "system".into(),
            role_code: 1,
        }
    }

    fn read_manifest(dir: &Path) -> Vec<ManifestRecord> {
        let text = fs::read_to_string(dir.join(crate::sanitize::MANIFEST_FILE_NAME)).unwrap();
        text.lines()
            .map(|line| serde_json::from_str::<ManifestRecord>(line).unwrap())
            .collect()
    }

    #[test]
    fn extracts_tree_with_sanitized_names_and_manifest() {
        let mtime = 1_700_000_000_123_456_789i64;
        let mut source = FakeSource::new();
        source.insert(
            "/bin",
            stat(2, EntryKind::Directory, 0, 0o040755, mtime, None),
            &[],
        );
        source.insert(
            "/bin/ls",
            stat(3, EntryKind::File, 12, 0o100755, mtime, None),
            b"#!/bin/sh\\\\n",
        );
        source.insert(
            "/etc",
            stat(4, EntryKind::Symlink, 11, 0o120755, mtime, None),
            b"private/etc",
        );
        source.insert(
            "/System/Library/a:b?c/CON",
            stat(5, EntryKind::File, 5, 0o100644, mtime, None),
            b"hello",
        );
        let entries = vec![
            entry("/bin", EntryKind::Directory, 0, mtime),
            entry("/bin/ls", EntryKind::File, 12, mtime),
            entry("/etc", EntryKind::Symlink, 11, mtime),
            entry("/System/Library/a:b?c/CON", EntryKind::File, 5, mtime),
        ];
        let out = tempfile::tempdir().unwrap();

        let result = extract_entries(
            &mut source,
            &entries,
            &ctx(),
            &ExtractOptions::default(),
            out.path(),
        )
        .unwrap();

        assert!(result.errors.is_empty(), "{:?}", result.errors);
        let s = &result.stats;
        assert_eq!((s.files, s.dirs, s.symlinks), (2, 1, 1));
        assert_eq!(s.bytes, 17);
        assert_eq!(s.symlink_bytes, 11);
        assert_eq!(s.sanitized, 1);
        assert_eq!(s.manifest_records, 4);

        assert_eq!(
            fs::read(out.path().join("bin/ls")).unwrap(),
            b"#!/bin/sh\\\\n"
        );
        // Symlink is a regular file holding the target text.
        let etc = out.path().join("etc");
        assert!(etc.is_file());
        assert_eq!(fs::read(&etc).unwrap(), b"private/etc");
        assert_eq!(
            fs::read(out.path().join("System/Library/a%3Ab%3Fc/%43ON")).unwrap(),
            b"hello"
        );
        // Implicit parents were created.
        assert!(out.path().join("System").is_dir());
        assert!(out.path().join("System/Library/a%3Ab%3Fc").is_dir());

        let records = read_manifest(out.path());
        assert_eq!(records.len(), 4);
        let ls = records.iter().find(|r| r.apfs_path == "/bin/ls").unwrap();
        assert_eq!(ls.schema_version, MANIFEST_SCHEMA_VERSION);
        assert_eq!(ls.volume, "TestVol");
        assert_eq!(ls.volume_role, "system");
        assert_eq!(ls.volume_role_code, 1);
        assert_eq!(ls.kind, "file");
        assert_eq!(ls.path, "bin/ls");
        assert!(!ls.sanitized);
        assert_eq!(ls.size, 12);
        assert_eq!(ls.mode, 0o100755);
        assert_eq!(ls.uid, 0);
        assert_eq!(ls.gid, 80);
        assert_eq!(ls.mtime_ns, mtime);
        assert_eq!(ls.mtime, "2023-11-14T22:13:20.123456789Z");
        assert_eq!(ls.inode, 3);
        assert_eq!(ls.nlink, 1);
        assert!(!ls.compressed);
        assert_eq!(ls.symlink_target, None);

        let etc = records.iter().find(|r| r.apfs_path == "/etc").unwrap();
        assert_eq!(etc.kind, "symlink");
        assert_eq!(etc.symlink_target.as_deref(), Some("private/etc"));
        assert_eq!(etc.size, 11);
        assert_eq!(etc.mode, 0o120755);

        let escaped = records
            .iter()
            .find(|r| r.apfs_path == "/System/Library/a:b?c/CON")
            .unwrap();
        assert_eq!(escaped.path, "System/Library/a%3Ab%3Fc/%43ON");
        assert!(escaped.sanitized);
    }

    #[test]
    fn prefix_and_pattern_filtering() {
        let mut source = FakeSource::new();
        for (i, path) in ["/bin", "/bin/ls", "/bin/cat", "/bin/ls.1", "/usr/bin/ls"]
            .iter()
            .enumerate()
        {
            let is_dir = *path == "/bin";
            let data: &[u8] = if is_dir { b"" } else { b"x" };
            source.insert(
                path,
                stat(
                    i as u64 + 1,
                    if is_dir {
                        EntryKind::Directory
                    } else {
                        EntryKind::File
                    },
                    data.len() as u64,
                    if is_dir { 0o040755 } else { 0o100755 },
                    0,
                    None,
                ),
                data,
            );
        }
        let entries = vec![
            entry("/bin", EntryKind::Directory, 0, 0),
            entry("/bin/ls", EntryKind::File, 1, 0),
            entry("/bin/cat", EntryKind::File, 1, 0),
            entry("/bin/ls.1", EntryKind::File, 1, 0),
            entry("/usr/bin/ls", EntryKind::File, 1, 0),
        ];

        // Prefix only: /bin and its children, not /bin* siblings like /binary.
        let out = tempfile::tempdir().unwrap();
        let opts = ExtractOptions::new().with_prefix("/bin");
        let result = extract_entries(&mut source, &entries, &ctx(), &opts, out.path()).unwrap();
        assert_eq!(result.stats.dirs, 1);
        assert_eq!(result.stats.files, 3);
        assert!(!out.path().join("usr").exists());
        let paths: Vec<String> = read_manifest(out.path())
            .into_iter()
            .map(|r| r.path)
            .collect();
        assert_eq!(paths, ["bin", "bin/ls", "bin/cat", "bin/ls.1"]);

        // Prefix + pattern on the absolute APFS path.
        let out = tempfile::tempdir().unwrap();
        let opts = ExtractOptions::new()
            .with_prefix("/bin")
            .with_pattern(r"^/bin/ls");
        let result = extract_entries(&mut source, &entries, &ctx(), &opts, out.path()).unwrap();
        assert_eq!(result.stats.files, 2);
        assert_eq!(result.stats.dirs, 0);
        assert!(out.path().join("bin/ls").is_file());
        assert!(out.path().join("bin/ls.1").is_file());
        assert!(!out.path().join("bin/cat").exists());
        let paths: Vec<String> = read_manifest(out.path())
            .into_iter()
            .map(|r| r.path)
            .collect();
        assert_eq!(paths, ["bin/ls", "bin/ls.1"]);
        // Manifest has no implicit-parent record for /bin.
        let depths: Vec<bool> = paths.iter().map(|p| p == "bin").collect();
        assert!(!depths.iter().any(|&d| d));

        // Exact file prefix; implicit parent created, manifest holds one file.
        let out = tempfile::tempdir().unwrap();
        let opts = ExtractOptions::new().with_prefix("/usr/bin/ls");
        let result = extract_entries(&mut source, &entries, &ctx(), &opts, out.path()).unwrap();
        assert_eq!(result.stats.files, 1);
        assert!(out.path().join("usr/bin/ls").is_file());
        assert_eq!(read_manifest(out.path()).len(), 1);

        // Prefix must not match a sibling with the same string prefix.
        let out = tempfile::tempdir().unwrap();
        let opts = ExtractOptions::new().with_prefix("/bin/l");
        let result = extract_entries(&mut source, &entries, &ctx(), &opts, out.path()).unwrap();
        assert_eq!(result.stats.matched, 0);
        assert_eq!(result.stats.files, 0);

        // Invalid regex and invalid prefixes are global errors.
        let bad = ExtractOptions::new().with_pattern("(");
        assert!(matches!(
            extract_entries(&mut source, &entries, &ctx(), &bad, out.path()),
            Err(UnpackError::Pattern(_))
        ));
        let bad = ExtractOptions::new().with_prefix("/bin/../etc");
        assert!(matches!(
            extract_entries(&mut source, &entries, &ctx(), &bad, out.path()),
            Err(UnpackError::InvalidPath(_))
        ));
    }

    #[test]
    fn traversal_paths_are_rejected_and_never_written() {
        let mut source = FakeSource::new();
        source.insert(
            "/../outside.txt",
            stat(10, EntryKind::File, 4, 0o100644, 0, None),
            b"evil",
        );
        source.insert(
            "/a/../../outside2.txt",
            stat(11, EntryKind::File, 4, 0o100644, 0, None),
            b"evil",
        );
        let entries = vec![
            entry("/../outside.txt", EntryKind::File, 4, 0),
            entry("/a/../../outside2.txt", EntryKind::File, 4, 0),
        ];
        let parent = tempfile::tempdir().unwrap();
        let out = parent.path().join("out");
        let result = extract_entries(
            &mut source,
            &entries,
            &ctx(),
            &ExtractOptions::default(),
            &out,
        )
        .unwrap();
        assert_eq!(result.stats.files, 0);
        assert_eq!(result.stats.errors, 2);
        assert_eq!(result.errors.len(), 2);
        assert!(!parent.path().join("outside.txt").exists());
        assert!(!parent.path().join("outside2.txt").exists());
        assert_eq!(read_manifest(&out).len(), 0);
    }

    #[test]
    fn short_read_is_an_error_and_leaves_no_partial_file() {
        let mut source = FakeSource::new();
        source.insert(
            "/short.bin",
            stat(20, EntryKind::File, 10, 0o100644, 0, None),
            b"12345",
        );
        source.short.insert("/short.bin".to_string());
        let entries = vec![entry("/short.bin", EntryKind::File, 10, 0)];
        let out = tempfile::tempdir().unwrap();
        let result = extract_entries(
            &mut source,
            &entries,
            &ctx(),
            &ExtractOptions::default(),
            out.path(),
        )
        .unwrap();
        assert_eq!(result.stats.errors, 1);
        assert_eq!(result.stats.files, 0);
        assert!(result.errors[0].message.contains("short read"));
        assert!(!out.path().join("short.bin").exists());
        assert_eq!(read_manifest(out.path()).len(), 0);

        // Missing file: stat fails, counted as an error, manifest untouched.
        let entries = vec![entry("/missing", EntryKind::File, 1, 0)];
        let result = extract_entries(
            &mut source,
            &entries,
            &ctx(),
            &ExtractOptions::default(),
            out.path(),
        )
        .unwrap();
        assert_eq!(result.stats.errors, 1);
        assert!(result.errors[0].message.contains("file not found"));
    }

    #[test]
    fn case_collisions_and_manifest_name_are_handled() {
        let mut source = FakeSource::new();
        source.insert(
            "/README",
            stat(30, EntryKind::File, 1, 0o100644, 0, None),
            b"A",
        );
        source.insert(
            "/readme",
            stat(31, EntryKind::File, 1, 0o100644, 0, None),
            b"B",
        );
        source.insert(
            "/_unpack_manifest.jsonl",
            stat(32, EntryKind::File, 1, 0o100644, 0, None),
            b"C",
        );
        source.insert(
            "/dir/_unpack_manifest.jsonl",
            stat(33, EntryKind::File, 1, 0o100644, 0, None),
            b"D",
        );
        let entries = vec![
            entry("/README", EntryKind::File, 1, 0),
            entry("/readme", EntryKind::File, 1, 0),
            entry("/_unpack_manifest.jsonl", EntryKind::File, 1, 0),
            entry("/dir/_unpack_manifest.jsonl", EntryKind::File, 1, 0),
        ];
        let out = tempfile::tempdir().unwrap();
        let result = extract_entries(
            &mut source,
            &entries,
            &ctx(),
            &ExtractOptions::default(),
            out.path(),
        )
        .unwrap();
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(result.stats.files, 4);
        assert_eq!(result.stats.sanitized, 2);
        assert_eq!(fs::read(out.path().join("README")).unwrap(), b"A");
        assert_eq!(fs::read(out.path().join("readme~1")).unwrap(), b"B");
        assert_eq!(
            fs::read(out.path().join("_unpack_manifest.jsonl~1")).unwrap(),
            b"C"
        );
        assert_eq!(
            fs::read(out.path().join("dir/_unpack_manifest.jsonl")).unwrap(),
            b"D"
        );
        let records = read_manifest(out.path());
        assert_eq!(records.len(), 4);
        let renamed = records.iter().find(|r| r.apfs_path == "/readme").unwrap();
        assert_eq!(renamed.path, "readme~1");
        assert!(renamed.sanitized);
        let manifest_clash = records
            .iter()
            .find(|r| r.apfs_path == "/_unpack_manifest.jsonl")
            .unwrap();
        assert_eq!(manifest_clash.path, "_unpack_manifest.jsonl~1");
    }

    #[test]
    fn xattrs_and_compression_are_recorded() {
        let mut source = FakeSource::new();
        let header = CompressionHeader {
            compression_type: 3,
            uncompressed_size: 5,
        };
        source.insert(
            "/compressed.plist",
            stat(40, EntryKind::File, 5, 0o100644, 0, Some(header)),
            b"hello",
        );
        source.xattrs.insert(
            "/compressed.plist".into(),
            vec![
                XattrEntry {
                    name: "com.apple.decmpfs".into(),
                    kind: XattrKind::Compression,
                },
                XattrEntry {
                    name: "com.apple.rootless".into(),
                    kind: XattrKind::User,
                },
            ],
        );
        let entries = vec![entry("/compressed.plist", EntryKind::File, 5, 0)];
        let out = tempfile::tempdir().unwrap();

        // Without --xattrs: no xattr calls, no xattrs in manifest.
        let result = extract_entries(
            &mut source,
            &entries,
            &ctx(),
            &ExtractOptions::default(),
            out.path(),
        )
        .unwrap();
        assert_eq!(source.xattr_calls, 0);
        assert_eq!(result.stats.compressed_files, 1);
        let records = read_manifest(out.path());
        assert!(records[0].compressed);
        assert!(records[0].xattrs.is_empty());

        // With --xattrs: only the user attribute name is recorded.
        let out = tempfile::tempdir().unwrap();
        let opts = ExtractOptions::new().with_xattrs(true);
        let result = extract_entries(&mut source, &entries, &ctx(), &opts, out.path()).unwrap();
        assert_eq!(result.errors.len(), 0, "{:?}", result.errors);
        assert_eq!(source.xattr_calls, 1);
        let records = read_manifest(out.path());
        assert_eq!(records[0].xattrs, ["com.apple.rootless"]);
    }

    #[test]
    fn matches_scope_handles_prefix_boundaries() {
        let re = Regex::new(r"^/bin/").unwrap();
        assert!(matches_scope("/bin", "/bin", None));
        assert!(matches_scope("/bin/ls", "/bin", None));
        assert!(!matches_scope("/binary", "/bin", None));
        assert!(matches_scope("/anything", "", None));
        assert!(matches_scope("/bin/ls", "/bin", Some(&re)));
        assert!(!matches_scope("/bin", "/bin", Some(&re)));
        assert!(!matches_scope("/usr/bin/ls", "/bin", None));
    }

    #[test]
    fn long_paths_beyond_max_path_extract() {
        let mut source = FakeSource::new();
        let mut apfs_path = String::new();
        for i in 0..10 {
            apfs_path.push_str(&format!("/long_directory_name_{i:02}_abcdefghijkl"));
        }
        apfs_path.push_str("/file.txt");
        assert!(apfs_path.len() > 300, "{}", apfs_path.len());
        source.insert(
            &apfs_path,
            stat(50, EntryKind::File, 2, 0o100644, 0, None),
            b"ok",
        );
        let entries = vec![entry(&apfs_path, EntryKind::File, 2, 0)];
        let out = tempfile::tempdir().unwrap();
        let result = extract_entries(
            &mut source,
            &entries,
            &ctx(),
            &ExtractOptions::default(),
            out.path(),
        )
        .unwrap();
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(result.stats.files, 1);
        let records = read_manifest(out.path());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].path, apfs_path.trim_start_matches('/'));
        let rel = crate::sanitize::PathMapper::new()
            .map(&records[0].apfs_path, false)
            .unwrap()
            .host_relative_path();
        assert_eq!(fs::read(out.path().join(rel)).unwrap(), b"ok");
    }

    #[test]
    fn output_directory_must_be_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-dir");
        fs::write(&file, b"x").unwrap();
        let mut source = FakeSource::new();
        let err = extract_entries(&mut source, &[], &ctx(), &ExtractOptions::default(), &file)
            .unwrap_err();
        assert!(matches!(err, UnpackError::Io(_)));
    }
}
