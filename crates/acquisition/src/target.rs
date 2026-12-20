//! End-to-end target discovery: Apple catalogs -> validated URL -> `HEAD` probe ->
//! pinned version, build, size, SHA-1, SHA-256, ETag.

use serde::{Deserialize, Serialize};

use crate::catalog::{
    GdmfEntry, VIRTUAL_MAC_MODEL, find_firmware_sha1_for_url, find_virtual_mac_restore, parse_gdmf,
    parse_mesu, select_latest_macos27,
};
use crate::error::{AcquireError, Result};
use crate::http::{HttpClient, PROBE_TIMEOUT, RemoteFileInfo, probe_remote};
use crate::time::now_rfc3339;
use crate::url::{expected_ipsw_filename, validate_ipsw_url, validate_ipsw_url_without_identity};
use crate::verify::{normalize_sha1, normalize_sha256};

/// Everything pinned before a download starts. Stored in `acquisition.json` and used
/// as the verification expectation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedTarget {
    pub version: String,
    pub build: String,
    /// Apple's canonical filename (`UniversalMac_<version>_<build>_Restore.ipsw`).
    pub filename: String,
    pub url: String,
    pub size: u64,
    /// Apple's `FirmwareSHA1` (lower-case hex).
    pub sha1: String,
    /// CDN `x-amz-meta-digest-sha256` and/or a user pin (lower-case hex).
    pub sha256: String,
    /// Where the SHA-1 came from (e.g. `mesu:Macmini9,1`, `mesu:VirtualMac2,1`, `user-supplied`).
    pub sha1_source: String,
    /// Where the SHA-256 came from (`cdn-header`, `cdn-header+user-pinned`, `user-supplied`).
    pub sha256_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    /// GDMF `PostingDate` for the selected release, when discovered through GDMF.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub posting_date: Option<String>,
    /// The selected GDMF entry (absent for `--from` targets).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gdmf: Option<GdmfEntry>,
    pub probed_at: String,
}

fn sha256_from_sources(
    header_value: Option<&str>,
    user_pin: Option<&str>,
) -> Result<(String, String)> {
    let header_sha = header_value
        .map(|v| {
            normalize_sha256(v).map_err(|e| {
                AcquireError::InvalidPinned(format!("CDN x-amz-meta-digest-sha256 header: {e}"))
            })
        })
        .transpose()?;
    let user_sha = user_pin.map(normalize_sha256).transpose()?;
    match (header_sha, user_sha) {
        (Some(header), Some(user)) => {
            if header != user {
                return Err(AcquireError::InvalidPinned(format!(
                    "pinned SHA-256 {user} does not match the CDN header value {header}"
                )));
            }
            Ok((header, "cdn-header+user-pinned".to_string()))
        }
        (Some(header), None) => Ok((header, "cdn-header".to_string())),
        (None, Some(user)) => Ok((user, "user-supplied".to_string())),
        (None, None) => Err(AcquireError::http(
            "IPSW probe",
            "CDN response has no x-amz-meta-digest-sha256 header; cannot verify SHA-256 without an explicit pin",
        )),
    }
}

fn validate_probe(info: &RemoteFileInfo, url: &str) -> Result<u64> {
    if info.url != url {
        return Err(AcquireError::Internal("probe URL mismatch".into()));
    }
    let Some(size) = info.content_length else {
        return Err(AcquireError::http(
            "IPSW probe",
            "HEAD response has no valid Content-Length",
        ));
    };
    if size == 0 {
        return Err(AcquireError::http(
            "IPSW probe",
            "HEAD response reports a zero-length file",
        ));
    }
    if !info.supports_ranges() {
        return Err(AcquireError::http(
            "IPSW probe",
            format!(
                "CDN does not advertise byte ranges (Accept-Ranges: {:?}); chunked download is not possible",
                info.accept_ranges
            ),
        ));
    }
    Ok(size)
}

/// Discover the latest public arm64 macOS 27 through Apple's catalogs and pin it.
///
/// 1. `GET gdmf.apple.com/v2/pmv` -> newest `PublicAssetSets.macOS` entry with
///    `ProductVersion` starting `27.` (version, build, posting date).
/// 2. `GET mesu.apple.com/.../com_apple_macOSIPSW.xml` ->
///    `VirtualMac2,1."<build>".Restore` (version, build, FirmwareURL) and its
///    `FirmwareSHA1` borrowed from a physical-Mac entry with the same URL.
/// 3. Cross-check version/build, validate the URL (https, exact host, canonical filename).
/// 4. `HEAD` the IPSW for Content-Length, `Accept-Ranges: bytes`, ETag, Last-Modified,
///    and `x-amz-meta-digest-sha256`.
pub fn resolve_latest(client: &HttpClient) -> Result<ResolvedTarget> {
    let gdmf_text = client.fetch_gdmf()?;
    let gdmf_entries = parse_gdmf(&gdmf_text)?;
    let gdmf = select_latest_macos27(&gdmf_entries)?;

    let mesu_text = client.fetch_mesu()?;
    let root = parse_mesu(&mesu_text)?;
    let restore = find_virtual_mac_restore(&root, VIRTUAL_MAC_MODEL, &gdmf.build)?;
    if restore.product_version != gdmf.product_version {
        return Err(AcquireError::Catalog(format!(
            "catalog mismatch for build {}: GDMF says ProductVersion {}, mesu {VIRTUAL_MAC_MODEL} says {}",
            gdmf.build, gdmf.product_version, restore.product_version
        )));
    }
    let url = validate_ipsw_url(
        &restore.firmware_url,
        &restore.product_version,
        &restore.build_version,
    )?;
    let url_str = url.as_str().to_string();
    let info = probe_remote(client, &url_str, PROBE_TIMEOUT)?;
    let size = validate_probe(&info, &url_str)?;
    let (sha256, sha256_source) = sha256_from_sources(info.sha256_header.as_deref(), None)?;

    Ok(ResolvedTarget {
        version: restore.product_version.clone(),
        build: restore.build_version.clone(),
        filename: expected_ipsw_filename(&restore.product_version, &restore.build_version),
        url: url_str,
        size,
        sha1: restore.firmware_sha1.clone(),
        sha256,
        sha1_source: format!("mesu:{}", restore.firmware_sha1_source),
        sha256_source,
        etag: info.etag,
        last_modified: info.last_modified,
        posting_date: gdmf.posting_date.clone(),
        gdmf: Some(gdmf),
        probed_at: now_rfc3339(),
    })
}

/// Pin an explicitly supplied IPSW URL.
///
/// The URL must still pass strict validation (https, exact host `updates.cdn-apple.com`,
/// path `/<train>/<uuid>/UniversalMac_<version>_<build>_Restore.ipsw`). Its SHA-1 is
/// taken from Apple's current `mesu` catalog when the URL appears there (preferring
/// the `VirtualMac2,1` entry for the build), otherwise `sha1_pin` is required- The
/// SHA-256 comes from the CDN digest header and/or `sha256_pin`; if both exist they
/// must agree.
pub fn resolve_from_url(
    client: &HttpClient,
    from_url: &str,
    sha1_pin: Option<&str>,
    sha256_pin: Option<&str>,
) -> Result<ResolvedTarget> {
    let location = validate_ipsw_url_without_identity(from_url)?;
    let url_str = location.url_str().to_string();
    let user_sha1 = sha1_pin.map(normalize_sha1).transpose()?;

    let catalog_lookup: Result<Option<(String, String)>> = (|| {
        let mesu_text = client.fetch_mesu()?;
        let root = parse_mesu(&mesu_text)?;
        // Prefer the VirtualMac2,1 entry (validates version/build + SHA-1 together).
        if let Ok(restore) = find_virtual_mac_restore(&root, VIRTUAL_MAC_MODEL, &location.build)
            && restore.firmware_url == url_str
        {
            if restore.product_version != location.version {
                return Err(AcquireError::Catalog(format!(
                    "URL filename says version {} but mesu {VIRTUAL_MAC_MODEL} says {} for build {}",
                    location.version, restore.product_version, location.build
                )));
            }
            return Ok(Some((
                restore.firmware_sha1,
                format!("mesu:{}", restore.firmware_sha1_source),
            )));
        }
        Ok(find_firmware_sha1_for_url(&root, &url_str)?
            .map(|(sha1, model)| (sha1, format!("mesu:{model}"))))
    })();

    let (sha1, sha1_source) = match catalog_lookup {
        Ok(Some((catalog_sha1, source))) => {
            if let Some(user) = &user_sha1
                && user != &catalog_sha1
            {
                return Err(AcquireError::InvalidPinned(format!(
                    "pinned SHA-1 {user} does not match Apple's catalog value {catalog_sha1} ({source})"
                )));
            }
            (catalog_sha1, source)
        }
        Ok(None) => match user_sha1 {
            Some(user) => (user, "user-supplied".to_string()),
            None => {
                return Err(AcquireError::Catalog(format!(
                    "explicit URL {url_str} is not in Apple's current mesu IPSW catalog; supply its SHA-1 pin explicitly to download it"
                )));
            }
        },
        // The catalog could not be reached at all, but the caller pinned SHA-1: allow
        // the explicit URL. Catalog inconsistencies or malformed documents still fail.
        Err(err @ AcquireError::Http { .. }) => match user_sha1 {
            Some(user) => (user, "user-supplied".to_string()),
            None => return Err(err),
        },
        Err(other) => return Err(other),
    };

    let info = probe_remote(client, &url_str, PROBE_TIMEOUT)?;
    let size = validate_probe(&info, &url_str)?;
    let (sha256, sha256_source) = sha256_from_sources(info.sha256_header.as_deref(), sha256_pin)?;

    Ok(ResolvedTarget {
        version: location.version.clone(),
        build: location.build.clone(),
        filename: location.filename.clone(),
        url: url_str,
        size,
        sha1,
        sha256,
        sha1_source,
        sha256_source,
        etag: info.etag,
        last_modified: info.last_modified,
        posting_date: None,
        gdmf: None,
        probed_at: now_rfc3339(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_sources_must_agree() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let (sha, source) = sha256_from_sources(Some(&a), None).unwrap();
        assert_eq!(sha, a);
        assert_eq!(source, "cdn-header");
        let (sha, source) = sha256_from_sources(None, Some(&b)).unwrap();
        assert_eq!(sha, b);
        assert_eq!(source, "user-supplied");
        let (sha, source) = sha256_from_sources(Some(&a.to_uppercase()), Some(&a)).unwrap();
        assert_eq!(sha, a);
        assert_eq!(source, "cdn-header+user-pinned");
        let err = sha256_from_sources(Some(&a), Some(&b)).unwrap_err();
        assert!(matches!(err, AcquireError::InvalidPinned(_)));
        let err = sha256_from_sources(None, None).unwrap_err();
        assert!(matches!(err, AcquireError::Http { .. }));
        let err = sha256_from_sources(Some("short"), None).unwrap_err();
        assert!(matches!(err, AcquireError::InvalidPinned(_)));
        let err = sha256_from_sources(None, Some("short")).unwrap_err();
        assert!(matches!(err, AcquireError::InvalidPinned(_)));
    }

    #[test]
    fn probe_validation_requires_size_and_ranges() {
        let url = "https://updates.cdn-apple.com/t/u/UniversalMac_27.3_26C62_Restore.ipsw";
        let mut info = RemoteFileInfo {
            url: url.into(),
            status: 200,
            content_length: Some(25_967_679_363),
            accept_ranges: Some("bytes".into()),
            etag: Some("\"x\"".into()),
            last_modified: None,
            sha256_header: None,
        };
        assert_eq!(validate_probe(&info, url).unwrap(), 25_967_679_363);
        info.content_length = None;
        assert!(validate_probe(&info, url).is_err());
        info.content_length = Some(0);
        assert!(validate_probe(&info, url).is_err());
        info.content_length = Some(10);
        info.accept_ranges = Some("none".into());
        assert!(validate_probe(&info, url).is_err());
        info.accept_ranges = None;
        assert!(validate_probe(&info, url).is_err());
        info.accept_ranges = Some("bytes".into());
        assert!(validate_probe(&info, "https://updates.cdn-apple.com/other").is_err());
    }

    #[test]
    fn explicit_url_inputs_are_validated_before_any_network_access() {
        let client = HttpClient::new();
        let err = resolve_from_url(
            &client,
            "https://evil.example/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw",
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, AcquireError::InvalidUrl(_)), "{err}");
        let err = resolve_from_url(
            &client,
            "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw",
            Some("not-hex"),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, AcquireError::InvalidPinned(_)), "{err}");
        let err = resolve_from_url(
            &client,
            "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/RestoreImage.ipsw",
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, AcquireError::InvalidUrl(_)), "{err}");
    }

    #[test]
    fn resolved_target_serializes_round_trip() {
        let target = ResolvedTarget {
            version: "27.3".into(),
            build: "26C62".into(),
            filename: "UniversalMac_27.3_26C62_Restore.ipsw".into(),
            url: "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw".into(),
            size: 25_967_679_363,
            sha1: "01a520263721633a6f67b70dd7c3b54d544824b6".into(),
            sha256: "4a7db30fe135832b8955753c21722894324640f6cf772a5cb7522cda31d9cb87".into(),
            sha1_source: "mesu:Macmini9,1".into(),
            sha256_source: "cdn-header".into(),
            etag: Some("\"45be8698333d9113be682892f7559a40-3095\"".into()),
            last_modified: Some("Fri, 11 Dec 2026 15:59:38 GMT".into()),
            posting_date: Some("2026-12-14".into()),
            gdmf: None,
            probed_at: "2026-12-20T00:00:00Z".into(),
        };
        let json = serde_json::to_string(&target).unwrap();
        let back: ResolvedTarget = serde_json::from_str(&json).unwrap();
        assert_eq!(back, target);
    }
}
