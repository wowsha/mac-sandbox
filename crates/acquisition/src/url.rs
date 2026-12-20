//! Strict validation of Apple IPSW download URLs and filenames.

use url::{Host, Url};

use crate::error::{AcquireError, Result};

/// The only host we will ever download an IPSW from.
pub const IPSW_HOST: &str = "updates.cdn-apple.com";
/// Apple's filename prefix for universal Mac restore images.
pub const IPSW_FILENAME_PREFIX: &str = "UniversalMac_";
/// Apple's filename suffix for universal Mac restore images.
pub const IPSW_FILENAME_SUFFIX: &str = "_Restore.ipsw";

/// The canonical Apple filename: `UniversalMac_<version>_<build>_Restore.ipsw`.
pub fn expected_ipsw_filename(version: &str, build: &str) -> String {
    format!("{IPSW_FILENAME_PREFIX}{version}_{build}{IPSW_FILENAME_SUFFIX}")
}

/// A validated IPSW location with the identity parsed from its filename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpswLocation {
    pub url: Url,
    pub version: String,
    pub build: String,
    pub filename: String,
}

impl IpswLocation {
    pub fn url_str(&self) -> &str {
        self.url.as_str()
    }
}

/// Version strings look like `27`, `27.3`, or `27.3.1`: dot-separated decimal numbers.
pub fn is_valid_version(version: &str) -> bool {
    if version.is_empty() || version.len() > 32 {
        return false;
    }
    let mut parts = 0usize;
    for part in version.split('.') {
        if part.is_empty() || part.len() > 9 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        parts += 1;
    }
    parts >= 1
}

/// Build strings look like `26C62` or `26B7131`: short ASCII alphanumerics.
pub fn is_valid_build(build: &str) -> bool {
    (3..=16).contains(&build.len()) && build.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Parse `UniversalMac_<version>_<build>_Restore.ipsw`, returning `(version, build)`.
pub fn parse_ipsw_filename(filename: &str) -> Option<(String, String)> {
    let middle = filename.strip_prefix(IPSW_FILENAME_PREFIX)?;
    let middle = middle.strip_suffix(IPSW_FILENAME_SUFFIX)?;
    let (version, build) = middle.rsplit_once('_')?;
    // Apple's restore images always carry a dotted version such as `27.3`.
    if !version.contains('.') || !is_valid_version(version) || !is_valid_build(build) {
        return None;
    }
    Some((version.to_string(), build.to_string()))
}

fn segment_ok(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= 128
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validate the general shape of an IPSW URL and extract version/build from its filename.
///
/// Rules:
/// - `https` only, no userinfo, no explicit non-default port, no query, no fragment;
/// - host must be exactly `updates.cdn-apple.com`;
/// - path must be `/<train>/<uuid>/UniversalMac_<version>_<build>_Restore.ipsw`
///   with conservative ASCII segments (no percent-encoding, no dot segments);
/// - filename must match Apple's canonical restore-image name.
pub fn validate_ipsw_url_without_identity(raw: &str) -> Result<IpswLocation> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(AcquireError::InvalidUrl("URL is empty".into()));
    }
    if raw
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(AcquireError::InvalidUrl(
            "URL contains whitespace or control characters".into(),
        ));
    }
    let url =
        Url::parse(raw).map_err(|e| AcquireError::InvalidUrl(format!("cannot parse URL: {e}")))?;
    if url.scheme() != "https" {
        return Err(AcquireError::InvalidUrl(format!(
            "scheme must be https, got {:?}",
            url.scheme()
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AcquireError::InvalidUrl(
            "URL must not contain userinfo".into(),
        ));
    }
    if url.port().is_some() {
        return Err(AcquireError::InvalidUrl(
            "URL must not specify a non-default port".into(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(AcquireError::InvalidUrl(
            "URL must not contain a query string or fragment".into(),
        ));
    }
    match url.host() {
        Some(Host::Domain(domain)) if domain == IPSW_HOST => {}
        other => {
            return Err(AcquireError::InvalidUrl(format!(
                "host must be exactly {IPSW_HOST}, got {other:?}"
            )));
        }
    }
    let path = url.path();
    let rest = path
        .strip_prefix('/')
        .ok_or_else(|| AcquireError::InvalidUrl("URL path must be absolute".into()))?;
    let segments: Vec<&str> = rest.split('/').collect();
    if segments.len() != 3 {
        return Err(AcquireError::InvalidUrl(format!(
            "expected path /<train>/<uuid>/<filename>, got {path:?}"
        )));
    }
    let (train, uuid, filename) = (segments[0], segments[1], segments[2]);
    if !segment_ok(train) || !segment_ok(uuid) {
        return Err(AcquireError::InvalidUrl(format!(
            "path segment {:?} contains unexpected characters",
            if segment_ok(train) { uuid } else { train }
        )));
    }
    let Some((version, build)) = parse_ipsw_filename(filename) else {
        return Err(AcquireError::InvalidUrl(format!(
            "filename must match UniversalMac_<version>_<build>_Restore.ipsw, got {filename:?}"
        )));
    };
    let filename = filename.to_string();
    Ok(IpswLocation {
        url,
        version,
        build,
        filename,
    })
}

/// Validate an IPSW URL and require it to identify exactly `version` and `build`.
pub fn validate_ipsw_url(raw: &str, version: &str, build: &str) -> Result<Url> {
    let location = validate_ipsw_url_without_identity(raw)?;
    if location.version != version || location.build != build {
        return Err(AcquireError::InvalidUrl(format!(
            "URL identifies {}/{} but the catalog says {}/{} (expected filename {})",
            location.version,
            location.build,
            version,
            build,
            expected_ipsw_filename(version, build)
        )));
    }
    Ok(location.url)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_URL: &str = "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw";

    #[test]
    fn accepts_the_real_catalog_url() {
        let url = validate_ipsw_url(GOOD_URL, "27.3", "26C62").unwrap();
        assert_eq!(url.as_str(), GOOD_URL);
        let loc = validate_ipsw_url_without_identity(GOOD_URL).unwrap();
        assert_eq!(loc.version, "27.3");
        assert_eq!(loc.build, "26C62");
        assert_eq!(loc.filename, "UniversalMac_27.3_26C62_Restore.ipsw");
    }

    #[test]
    fn rejects_wrong_hosts() {
        for bad in [
            "https://updates.cdn-apple.com.evil.example/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw",
            "https://evilupdates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw",
            "https://updates.cdn-apple.com@evil.example/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw",
            "https://127.0.0.1/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw",
            "https://[::1]/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw",
            "https://mesu.apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw",
        ] {
            let err = validate_ipsw_url(bad, "27.3", "26C62").unwrap_err();
            assert!(matches!(err, AcquireError::InvalidUrl(_)), "{bad} -> {err}");
        }
    }

    #[test]
    fn rejects_wrong_scheme_and_url_parts() {
        for bad in [
            "http://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw",
            "ftp://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw",
            "file:///C:/UniversalMac_27.3_26C62_Restore.ipsw",
            "https://user:pass@updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw",
            "https://updates.cdn-apple.com:8443/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw",
            "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw?x=1",
            "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw#frag",
            "  ",
            "not a url",
        ] {
            let err = validate_ipsw_url_without_identity(bad).unwrap_err();
            assert!(matches!(err, AcquireError::InvalidUrl(_)), "{bad} -> {err}");
        }
    }

    #[test]
    fn rejects_wrong_filenames_and_paths() {
        for bad in [
            "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/RestoreImage.ipsw",
            "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62.ipsw",
            "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw.exe",
            "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/evil_UniversalMac_27.3_26C62_Restore.ipsw",
            "https://updates.cdn-apple.com/UniversalMac_27.3_26C62_Restore.ipsw",
            "https://updates.cdn-apple.com/a/b/c/UniversalMac_27.3_26C62_Restore.ipsw",
            "https://updates.cdn-apple.com//4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw",
            "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/../UniversalMac_27.3_26C62_Restore.ipsw",
            "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84%2f/UniversalMac_27.3_26C62_Restore.ipsw",
            "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore%2eipsw",
            "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw/",
        ] {
            let err = validate_ipsw_url_without_identity(bad).unwrap_err();
            assert!(matches!(err, AcquireError::InvalidUrl(_)), "{bad} -> {err}");
        }
    }

    #[test]
    fn identity_must_match_catalog() {
        let err = validate_ipsw_url(GOOD_URL, "27.4", "26D1").unwrap_err();
        assert!(matches!(err, AcquireError::InvalidUrl(_)));
        assert!(parse_ipsw_filename("UniversalMac_27.3_26C62_Restore.ipsw").is_some());
        assert!(parse_ipsw_filename("UniversalMac_27_C62_Restore.ipsw").is_none());
        assert_eq!(
            expected_ipsw_filename("27.3", "26C62"),
            "UniversalMac_27.3_26C62_Restore.ipsw"
        );
    }

    #[test]
    fn version_and_build_rules() {
        assert!(is_valid_version("27"));
        assert!(is_valid_version("27.3"));
        assert!(is_valid_version("27.3.1"));
        assert!(!is_valid_version("27."));
        assert!(!is_valid_version("27..1"));
        assert!(!is_valid_version("v27.3"));
        assert!(is_valid_build("26C62"));
        assert!(!is_valid_build("26"));
        assert!(!is_valid_build("26C62;rm"));
        assert!(!is_valid_build("26C62_"));
    }

    #[test]
    fn host_and_scheme_are_case_insensitive() {
        let upper = "HTTPS://UPDATES.CDN-APPLE.COM/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw";
        assert!(validate_ipsw_url(upper, "27.3", "26C62").is_ok());
    }
}
