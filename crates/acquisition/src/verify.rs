//! Whole-file hashing and verification (size + SHA-1 + SHA-256).

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::error::{AcquireError, Result};

/// Size of the read buffer used for hashing.
const HASH_BUFFER_SIZE: usize = 1024 * 1024;

/// Validate a hex digest and return it lower-cased.
///
/// `expected_len` is the number of hex characters (40 for SHA-1, 64 for SHA-256).
pub fn normalize_hex(value: &str, expected_len: usize, what: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.len() != expected_len {
        return Err(AcquireError::InvalidPinned(format!(
            "{what} must be {expected_len} hex characters, got {} characters",
            trimmed.len()
        )));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AcquireError::InvalidPinned(format!(
            "{what} contains non-hex characters"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validate and lower-case a SHA-1 digest.
pub fn normalize_sha1(value: &str) -> Result<String> {
    normalize_hex(value, 40, "SHA-1")
}

/// Validate and lower-case a SHA-256 digest.
pub fn normalize_sha256(value: &str) -> Result<String> {
    normalize_hex(value, 64, "SHA-256")
}

/// Lower-case hex encoding.
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Actual measured properties of a file or byte stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileHashes {
    pub size: u64,
    pub sha1: String,
    pub sha256: String,
}

/// Expected properties a file must match. Every `Some` field is checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedDigests {
    pub size: Option<u64>,
    pub sha1: Option<String>,
    pub sha256: Option<String>,
}

impl ExpectedDigests {
    /// Build an expectation, normalizing (validating + lower-casing) any hashes.
    pub fn new(size: Option<u64>, sha1: Option<&str>, sha256: Option<&str>) -> Result<Self> {
        Ok(Self {
            size,
            sha1: sha1.map(normalize_sha1).transpose()?,
            sha256: sha256.map(normalize_sha256).transpose()?,
        })
    }

    /// True when at least one property is pinned.
    pub fn has_any(&self) -> bool {
        self.size.is_some() || self.sha1.is_some() || self.sha256.is_some()
    }
}

/// Outcome of comparing measured hashes against expectations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    pub ok: bool,
    pub size: u64,
    pub expected_size: Option<u64>,
    pub sha1: String,
    pub expected_sha1: Option<String>,
    pub sha256: String,
    pub expected_sha256: Option<String>,
    pub failures: Vec<String>,
}

impl VerificationReport {
    /// Human-readable summary of failed checks.
    pub fn failure_summary(&self) -> String {
        if self.failures.is_empty() {
            "all checks passed".to_string()
        } else {
            self.failures.join("; ")
        }
    }
}

/// Incremental SHA-1 + SHA-256 hasher with byte counting.
pub struct DualHasher {
    sha1: Sha1,
    sha256: Sha256,
    size: u64,
}

impl DualHasher {
    pub fn new() -> Self {
        Self {
            sha1: Sha1::new(),
            sha256: Sha256::new(),
            size: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.sha1.update(data);
        self.sha256.update(data);
        self.size += data.len() as u64;
    }

    pub fn finish(self) -> FileHashes {
        let sha1 = to_hex(&self.sha1.finalize());
        let sha256 = to_hex(&self.sha256.finalize());
        FileHashes {
            size: self.size,
            sha1,
            sha256,
        }
    }
}

impl Default for DualHasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Hash a reader in a single pass. `on_progress` receives cumulative bytes hashed.
pub fn hash_reader<R: Read>(
    reader: &mut R,
    mut on_progress: Option<&mut dyn FnMut(u64)>,
) -> std::io::Result<FileHashes> {
    let mut hasher = DualHasher::new();
    let mut buf = vec![0u8; HASH_BUFFER_SIZE];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if let Some(cb) = on_progress.as_deref_mut() {
            cb(hasher.size);
        }
    }
    Ok(hasher.finish())
}

/// Hash a file in a single pass.
pub fn hash_file(path: &Path) -> Result<FileHashes> {
    let mut file = File::open(path).map_err(|e| AcquireError::io(path, e))?;
    let hashes = hash_reader(&mut file, None).map_err(|e| AcquireError::io(path, e))?;
    Ok(hashes)
}

/// Compare measured hashes with expectations and produce a report.
pub fn evaluate(
    path: Option<&Path>,
    actual: &FileHashes,
    expected: &ExpectedDigests,
) -> VerificationReport {
    let mut failures = Vec::new();
    if let Some(size) = expected.size
        && actual.size != size
    {
        failures.push(format!(
            "size mismatch: expected {size} bytes, got {}",
            actual.size
        ));
    }
    if let Some(sha1) = &expected.sha1
        && &actual.sha1 != sha1
    {
        failures.push(format!(
            "SHA-1 mismatch: expected {sha1}, got {}",
            actual.sha1
        ));
    }
    if let Some(sha256) = &expected.sha256
        && &actual.sha256 != sha256
    {
        failures.push(format!(
            "SHA-256 mismatch: expected {sha256}, got {}",
            actual.sha256
        ));
    }
    VerificationReport {
        path: path.map(Path::to_path_buf),
        ok: failures.is_empty(),
        size: actual.size,
        expected_size: expected.size,
        sha1: actual.sha1.clone(),
        expected_sha1: expected.sha1.clone(),
        sha256: actual.sha256.clone(),
        expected_sha256: expected.sha256.clone(),
        failures,
    }
}

/// Hash `path` and compare it against `expected`.
pub fn verify_file(path: &Path, expected: &ExpectedDigests) -> Result<VerificationReport> {
    let actual = hash_file(path)?;
    Ok(evaluate(Some(path), &actual, expected))
}

/// Hash a reader and compare it against `expected` (used with assembly-time hashing).
pub fn verify_hashes(
    path: Option<&Path>,
    actual: &FileHashes,
    expected: &ExpectedDigests,
) -> VerificationReport {
    evaluate(path, actual, expected)
}

/// Write `data` to a sibling temporary file and rename it over `path` atomically
/// (as far as the platform allows), then return the number of bytes written.
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = sibling_tmp_path(path);
    {
        let mut file = File::create(&tmp).map_err(|e| AcquireError::io(&tmp, e))?;
        file.write_all(data)
            .map_err(|e| AcquireError::io(&tmp, e))?;
        file.sync_all().map_err(|e| AcquireError::io(&tmp, e))?;
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(AcquireError::io(path, e));
    }
    Ok(())
}

pub(crate) fn sibling_tmp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".tmp");
    path.with_file_name(name)
}

pub(crate) fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| AcquireError::Internal(format!("serialize {}: {e}", path.display())))?;
    bytes.push(b'\n');
    write_atomic(path, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_normalization() {
        assert_eq!(
            normalize_sha1("01A520263721633A6F67B70DD7C3B54D544824B6").unwrap(),
            "01a520263721633a6f67b70dd7c3b54d544824b6"
        );
        assert!(normalize_sha1("abc").is_err());
        assert!(normalize_sha1(&"z".repeat(40)).is_err());
        assert!(normalize_sha256(&"a".repeat(64)).is_ok());
        assert!(normalize_sha256(&"a".repeat(40)).is_err());
    }

    #[test]
    fn hashes_known_vectors() {
        // SHA-1("abc") = a9993e364706816aba3e25717850c26c9cd0d89d
        // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        let mut reader = &b"abc"[..];
        let hashes = hash_reader(&mut reader, None).unwrap();
        assert_eq!(hashes.size, 3);
        assert_eq!(hashes.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            hashes.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn empty_input_vectors() {
        let mut reader = &b""[..];
        let hashes = hash_reader(&mut reader, None).unwrap();
        assert_eq!(hashes.size, 0);
        assert_eq!(hashes.sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hashes.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn evaluate_reports_each_failure() {
        let actual = FileHashes {
            size: 10,
            sha1: "a".repeat(40),
            sha256: "b".repeat(64),
        };
        let expected =
            ExpectedDigests::new(Some(11), Some(&"c".repeat(40)), Some(&"d".repeat(64))).unwrap();
        let report = evaluate(None, &actual, &expected);
        assert!(!report.ok);
        assert_eq!(report.failures.len(), 3);
        let ok = evaluate(
            None,
            &actual,
            &ExpectedDigests::new(Some(10), Some(&"A".repeat(40)), Some(&"B".repeat(64))).unwrap(),
        );
        assert!(ok.ok);
        assert!(ok.failures.is_empty());
    }

    #[test]
    fn verify_file_matches_and_mismatches() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.bin");
        std::fs::write(&path, b"hello world").unwrap();
        let expected = ExpectedDigests::new(
            Some(11),
            Some("2aae6c35c94fcfb415dbe95f408b9ce91ee846ed"),
            Some("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"),
        )
        .unwrap();
        let report = verify_file(&path, &expected).unwrap();
        assert!(report.ok, "{:?}", report.failures);
        assert_eq!(report.path.as_deref(), Some(path.as_path()));

        let bad = ExpectedDigests::new(Some(12), None, None).unwrap();
        let report = verify_file(&path, &bad).unwrap();
        assert!(!report.ok);
        assert_eq!(report.failures.len(), 1);
    }

    #[test]
    fn expected_digests_reject_bad_hex() {
        assert!(ExpectedDigests::new(None, Some("xyz"), None).is_err());
        let e = ExpectedDigests::new(None, None, None).unwrap();
        assert!(!e.has_any());
    }

    #[test]
    fn atomic_json_write_leaves_no_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("meta.json");
        write_json_atomic(&path, &serde_json::json!({"a": 1})).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"a\": 1"));
        assert!(!dir.path().join("meta.json.tmp").exists());
    }
}
