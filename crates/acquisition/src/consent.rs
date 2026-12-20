//! License-consent record stored beside the download in `<dir>/consent.json`.
//!
//! The UI must obtain an explicit user acceptance before starting a download. This
//! module only records and reads that decision; it does not render UI.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{AcquireError, Result};
use crate::http::USER_AGENT;
use crate::time::now_rfc3339;
use crate::verify::write_json_atomic;

/// File name of the consent record inside the download directory.
pub const CONSENT_FILE: &str = "consent.json";
/// Schema version of the consent record.
pub const CONSENT_SCHEMA_VERSION: u32 = 1;
/// Text that must be shown wherever consent is requested.
pub const CONSENT_NOTICE: &str = "macsandbox does not distribute macOS; Apple's Software License Agreement limits macOS to Apple-branded hardware";
/// Link to the current macOS Software License Agreement (shown next to the notice).
pub const LICENSE_URL: &str = "https://www.apple.com/legal/sla/docs/macOS27.pdf";

/// Recorded user decision about Apple's license for a specific target version/build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRecord {
    pub schema_version: u32,
    /// Whether the user accepted the license.
    pub accepted: bool,
    /// RFC 3339 UTC timestamp of the decision.
    pub timestamp: String,
    /// Target macOS version the decision applies to (e.g. "27.3").
    pub version: String,
    /// Target build the decision applies to (e.g. "26C62"), when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    pub license_url: String,
    pub notice: String,
    pub tool: String,
}

/// Path of the consent record inside `dir`.
pub fn consent_path(dir: &Path) -> PathBuf {
    dir.join(CONSENT_FILE)
}

fn build_record(
    accepted: bool,
    version: &str,
    build: Option<&str>,
    timestamp: String,
) -> Result<ConsentRecord> {
    let version = version.trim();
    if version.is_empty() {
        return Err(AcquireError::Config(
            "consent record needs a target version".into(),
        ));
    }
    let build = build
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .map(str::to_string);
    Ok(ConsentRecord {
        schema_version: CONSENT_SCHEMA_VERSION,
        accepted,
        timestamp,
        version: version.to_string(),
        build,
        license_url: LICENSE_URL.to_string(),
        notice: CONSENT_NOTICE.to_string(),
        tool: USER_AGENT.to_string(),
    })
}

/// Record that the user accepted Apple's license for `version` (and optional `build`).
///
/// Creates `dir` if needed and atomically writes `<dir>/consent.json`.
pub fn record_consent(dir: &Path, version: &str, build: Option<&str>) -> Result<ConsentRecord> {
    let record = build_record(true, version, build, now_rfc3339())?;
    write_consent(dir, &record)?;
    Ok(record)
}

/// Record that the user declined Apple's license for `version` (and optional `build`).
pub fn record_declined(dir: &Path, version: &str, build: Option<&str>) -> Result<ConsentRecord> {
    let record = build_record(false, version, build, now_rfc3339())?;
    write_consent(dir, &record)?;
    Ok(record)
}

fn write_consent(dir: &Path, record: &ConsentRecord) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| AcquireError::io(dir, e))?;
    let path = consent_path(dir);
    write_json_atomic(&path, record)
}

/// Load the consent record from `dir`, or `None` if no record exists.
///
/// A record that exists but cannot be parsed is an error (consent must be unambiguous).
pub fn load_consent(dir: &Path) -> Result<Option<ConsentRecord>> {
    let path = consent_path(dir);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(AcquireError::io(&path, e)),
    };
    let record: ConsentRecord = serde_json::from_slice(&bytes).map_err(|e| {
        AcquireError::Catalog(format!(
            "consent record {} is not valid JSON: {e}",
            path.display()
        ))
    })?;
    Ok(Some(record))
}

/// True when `dir/consent.json` records an accepted license covering `version`/`build`.
pub fn has_valid_consent(dir: &Path, version: &str, build: Option<&str>) -> Result<bool> {
    let Some(record) = load_consent(dir)? else {
        return Ok(false);
    };
    if !record.accepted || record.version != version {
        return Ok(false);
    }
    let build_ok = match (&record.build, build) {
        (Some(recorded), Some(requested)) => recorded == requested,
        _ => true,
    };
    Ok(build_ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_text_is_exact() {
        assert_eq!(
            CONSENT_NOTICE,
            "macsandbox does not distribute macOS; Apple's Software License Agreement limits macOS to Apple-branded hardware"
        );
    }

    #[test]
    fn missing_record_is_not_consent() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_consent(dir.path()).unwrap().is_none());
        assert!(!has_valid_consent(dir.path(), "27.3", Some("26C62")).unwrap());
    }

    #[test]
    fn accepted_record_round_trips_and_matches_version() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("downloads").join("27.3");
        let record = record_consent(&sub, "27.3", Some("26C62")).unwrap();
        assert!(record.accepted);
        assert_eq!(record.version, "27.3");
        assert_eq!(record.build.as_deref(), Some("26C62"));
        assert_eq!(record.license_url, LICENSE_URL);
        assert_eq!(record.notice, CONSENT_NOTICE);
        assert!(record.timestamp.ends_with('Z'));
        assert_eq!(record.schema_version, CONSENT_SCHEMA_VERSION);

        let loaded = load_consent(&sub).unwrap().unwrap();
        assert_eq!(loaded, record);
        assert!(has_valid_consent(&sub, "27.3", Some("26C62")).unwrap());
        assert!(has_valid_consent(&sub, "27.3", None).unwrap());
        // Different version or build is not covered.
        assert!(!has_valid_consent(&sub, "27.4", Some("26D1")).unwrap());
        assert!(!has_valid_consent(&sub, "27.3", Some("26D1")).unwrap());
        // The file is literally consent.json beside the download.
        assert!(sub.join("consent.json").is_file());
    }

    #[test]
    fn declined_record_does_not_count_as_consent() {
        let dir = tempfile::tempdir().unwrap();
        let record = record_declined(dir.path(), "27.3", None).unwrap();
        assert!(!record.accepted);
        assert!(load_consent(dir.path()).unwrap().is_some());
        assert!(!has_valid_consent(dir.path(), "27.3", Some("26C62")).unwrap());
    }

    #[test]
    fn version_without_build_matches_any_build() {
        let dir = tempfile::tempdir().unwrap();
        record_consent(dir.path(), "27.3", None).unwrap();
        assert!(has_valid_consent(dir.path(), "27.3", Some("26C62")).unwrap());
    }

    #[test]
    fn corrupt_or_empty_version_records_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        fs_err_write(&consent_path(dir.path()), b"{ not json");
        assert!(load_consent(dir.path()).is_err());
        assert!(has_valid_consent(dir.path(), "27.3", None).is_err());
        let other = tempfile::tempdir().unwrap();
        assert!(record_consent(other.path(), "  ", None).is_err());
    }

    fn fs_err_write(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
    }
}
