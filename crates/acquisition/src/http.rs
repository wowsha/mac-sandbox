//! Thin HTTP layer over `ureq` + rustls (no OpenSSL), plus ranged HTTP downloads.

use std::fmt;
use std::io::{Read, Write};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use ureq::Agent;
use ureq::http::HeaderMap;
use ureq::tls::{Certificate, RootCerts, TlsConfig};

use crate::catalog::{GDMF_URL, MESU_URL};
use crate::error::{AcquireError, Result};

/// Apple's published root certificates (DER), from
/// `https://www.apple.com/certificateauthority/` and
/// `https://www.apple.com/appleca/AppleIncRootCertificate.cer`.
///
/// `gdmf.apple.com` currently serves a certificate chained to `Apple Root CA`
/// (Apple's private PKI), which is not in the Mozilla root program and not trusted
/// by a stock Windows or Linux trust store. Since this crate talks only to Apple's
/// allow-listed hosts, it trusts the Mozilla roots *plus* these three Apple roots.
pub const APPLE_ROOT_CERTS_DER: [&[u8]; 3] = [
    include_bytes!("apple_roots/AppleRootCA.cer"),
    include_bytes!("apple_roots/AppleRootCA-G2.cer"),
    include_bytes!("apple_roots/AppleRootCA-G3.cer"),
];

/// User-Agent sent to Apple's hosts.
pub const USER_AGENT: &str = concat!("macsandbox-acquire/", env!("CARGO_PKG_VERSION"));
/// Timeout for catalog GET requests.
pub const CATALOG_TIMEOUT: Duration = Duration::from_secs(30);
/// Timeout for the `HEAD` probe of the IPSW.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(30);
/// Hard cap for the GDMF JSON document (live document is ~80 KiB).
pub const MAX_GDMF_BYTES: u64 = 8 * 1024 * 1024;
/// Hard cap for the `mesu` XML plist document (live document is ~109 KiB).
pub const MAX_MESU_BYTES: u64 = 16 * 1024 * 1024;

/// Classification of ranged-transfer failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// Transient (network error, timeout, throttling status, short body): retry with backoff.
    Retryable(String),
    /// Permanent (bad range response, 403/404/410, remote file changed, local I/O error).
    Fatal(String),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::Retryable(msg) => write!(f, "{msg} (retryable)"),
            FetchError::Fatal(msg) => write!(f, "{msg}"),
        }
    }
}

impl FetchError {
    pub fn is_retryable(&self) -> bool {
        matches!(self, FetchError::Retryable(_))
    }

    pub fn message(&self) -> &str {
        match self {
            FetchError::Retryable(msg) | FetchError::Fatal(msg) => msg,
        }
    }
}

/// Fields learned from a `HEAD` (or ranged-GET fallback) probe of the IPSW URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteFileInfo {
    pub url: String,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept_ranges: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    /// Value of `x-amz-meta-digest-sha256`, if the CDN provided one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256_header: Option<String>,
}

impl RemoteFileInfo {
    /// True when `Accept-Ranges` advertises byte ranges.
    pub fn supports_ranges(&self) -> bool {
        self.accept_ranges
            .as_deref()
            .map(|v| {
                v.split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("bytes"))
            })
            .unwrap_or(false)
    }
}

/// Blocking HTTPS client with redirects disabled and rustls + webpki-roots.
#[derive(Clone)]
pub struct HttpClient {
    agent: Agent,
}

impl Default for HttpClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Build the TLS configuration: Mozilla's root program plus Apple's own roots.
fn tls_config() -> TlsConfig {
    let mut roots: Vec<Certificate<'static>> = Vec::with_capacity(
        webpki_root_certs::TLS_SERVER_ROOT_CERTS.len() + APPLE_ROOT_CERTS_DER.len(),
    );
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        roots.push(Certificate::from_der(der.as_ref()).to_owned());
    }
    for der in APPLE_ROOT_CERTS_DER {
        roots.push(Certificate::from_der(der).to_owned());
    }
    TlsConfig::builder()
        .root_certs(RootCerts::new_with_certs(&roots))
        .build()
}

impl HttpClient {
    pub fn new() -> Self {
        let agent: Agent = Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .http_status_as_error(false)
            .user_agent(USER_AGENT)
            .tls_config(tls_config())
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_global(Some(CATALOG_TIMEOUT))
            .build()
            .into();
        Self { agent }
    }

    /// GET a small text document, refusing redirects and capping the body size.
    pub fn get_text(
        &self,
        url: &str,
        max_bytes: u64,
        timeout: Duration,
        context: &str,
    ) -> Result<String> {
        let mut resp = self
            .agent
            .get(url)
            .header("Accept-Encoding", "identity")
            .config()
            .timeout_global(Some(timeout))
            .build()
            .call()
            .map_err(|e| AcquireError::http(context, describe_ureq_error(&e)))?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Err(AcquireError::http(
                context,
                format!("GET {url} returned HTTP {status}{}", redirect_note(status)),
            ));
        }
        let body = resp
            .body_mut()
            .with_config()
            .limit(max_bytes)
            .read_to_vec()
            .map_err(|e| AcquireError::http(context, describe_ureq_error(&e)))?;
        String::from_utf8(body)
            .map_err(|e| AcquireError::http(context, format!("response is not valid UTF-8: {e}")))
    }

    /// Fetch the GDMF public asset catalog.
    pub fn fetch_gdmf(&self) -> Result<String> {
        self.get_text(GDMF_URL, MAX_GDMF_BYTES, CATALOG_TIMEOUT, "GDMF catalog")
    }

    /// Fetch the `mesu` macOS IPSW catalog.
    pub fn fetch_mesu(&self) -> Result<String> {
        self.get_text(
            MESU_URL,
            MAX_MESU_BYTES,
            CATALOG_TIMEOUT,
            "mesu IPSW catalog",
        )
    }

    fn head_raw(&self, url: &str, timeout: Duration) -> Result<(u16, HeaderMap)> {
        let resp = self
            .agent
            .head(url)
            .header("Accept-Encoding", "identity")
            .config()
            .timeout_global(Some(timeout))
            .build()
            .call()
            .map_err(|e| AcquireError::http("IPSW probe", describe_ureq_error(&e)))?;
        let status = resp.status().as_u16();
        Ok((status, resp.headers().clone()))
    }

    /// GET a single byte range and return its body. Only 206 responses with an exact
    /// `Content-Range` and length are accepted. Used for ZIP tail / central directory
    /// / manifest reads.
    pub fn get_range_bytes(
        &self,
        url: &str,
        start: u64,
        len: u64,
        timeout: Duration,
    ) -> std::result::Result<Vec<u8>, FetchError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let end_inclusive = start
            .checked_add(len - 1)
            .ok_or_else(|| FetchError::Fatal("range end overflows u64".into()))?;
        let mut resp = self
            .agent
            .get(url)
            .header("Range", format!("bytes={start}-{end_inclusive}"))
            .header("Accept-Encoding", "identity")
            .config()
            .timeout_global(Some(timeout))
            .build()
            .call()
            .map_err(|e| map_fetch_error(&e, "range GET"))?;
        let status = resp.status().as_u16();
        check_range_status(status)?;
        let content_range = header_str(resp.headers(), "content-range")
            .ok_or_else(|| FetchError::Retryable("206 response without Content-Range".into()))?;
        let (s, e, _total) = parse_content_range(content_range)
            .map_err(|msg| FetchError::Retryable(format!("bad Content-Range: {msg}")))?;
        if s != start || e != end_inclusive {
            return Err(FetchError::Retryable(format!(
                "range mismatch: asked {start}-{end_inclusive}, got {s}-{e}"
            )));
        }
        let body = resp
            .body_mut()
            .with_config()
            .limit(len)
            .read_to_vec()
            .map_err(|e| FetchError::Retryable(format!("reading range body failed: {e}")))?;
        if body.len() as u64 != len {
            return Err(FetchError::Retryable(format!(
                "short range body: got {} bytes, expected {len}",
                body.len()
            )));
        }
        Ok(body)
    }
}

fn redirect_note(status: u16) -> &'static str {
    if (300..400).contains(&status) {
        " (redirects are not followed)"
    } else {
        ""
    }
}

fn describe_ureq_error(err: &ureq::Error) -> String {
    match err {
        ureq::Error::Timeout(t) => format!("timed out ({t})"),
        _ => err.to_string(),
    }
}

fn map_fetch_error(err: &ureq::Error, what: &str) -> FetchError {
    match err {
        ureq::Error::Io(_)
        | ureq::Error::Timeout(_)
        | ureq::Error::Protocol(_)
        | ureq::Error::HostNotFound
        | ureq::Error::ConnectionFailed
        | ureq::Error::BodyStalled
        | ureq::Error::TooManyRedirects => FetchError::Retryable(format!("{what}: {err}")),
        _ => FetchError::Fatal(format!("{what}: {err}")),
    }
}

fn check_range_status(status: u16) -> std::result::Result<(), FetchError> {
    match status {
        206 => Ok(()),
        200 => Err(FetchError::Fatal(
            "server ignored the Range header (HTTP 200 instead of 206)".into(),
        )),
        412 => Err(FetchError::Fatal(
            "remote file changed while downloading (HTTP 412 precondition failed)".into(),
        )),
        408 | 425 | 429 => Err(FetchError::Retryable(format!("HTTP {status} (throttled)"))),
        500..=599 => Err(FetchError::Retryable(format!(
            "HTTP {status} (server error)"
        ))),
        301..=399 => Err(FetchError::Fatal(format!(
            "unexpected HTTP {status} redirect (redirects are not followed)"
        ))),
        other => Err(FetchError::Fatal(format!("HTTP {other}"))),
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn header_trimmed(headers: &HeaderMap, name: &str) -> Option<String> {
    header_str(headers, name)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Parse a `Content-Range: bytes <start>-<end>/<total|*>` header value.
pub fn parse_content_range(value: &str) -> std::result::Result<(u64, u64, Option<u64>), String> {
    let value = value.trim();
    let rest = value
        .strip_prefix("bytes ")
        .or_else(|| value.strip_prefix("BYTES "))
        .ok_or_else(|| format!("unsupported unit in {value:?}"))?;
    let (range, total) = rest
        .split_once('/')
        .ok_or_else(|| format!("missing '/' in {value:?}"))?;
    let (start, end) = range
        .split_once('-')
        .ok_or_else(|| format!("missing '-' in {value:?}"))?;
    let start: u64 = start
        .trim()
        .parse()
        .map_err(|_| format!("invalid range start in {value:?}"))?;
    let end: u64 = end
        .trim()
        .parse()
        .map_err(|_| format!("invalid range end in {value:?}"))?;
    if end < start {
        return Err(format!("range end precedes start in {value:?}"));
    }
    let total = if total.trim() == "*" {
        None
    } else {
        Some(
            total
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid total in {value:?}"))?,
        )
    };
    Ok((start, end, total))
}

/// HEAD the IPSW URL and collect its length, range support, validators, and digest header.
///
/// Some origins reject HEAD with 405/501; in that case a one-byte ranged GET is used
/// to read the same headers.
pub fn probe_remote(client: &HttpClient, url: &str, timeout: Duration) -> Result<RemoteFileInfo> {
    let (mut status, mut headers) = client.head_raw(url, timeout)?;
    let mut content_length =
        header_trimmed(&headers, "content-length").and_then(|v| v.parse::<u64>().ok());
    let mut used_range_fallback = false;
    if status == 405 || status == 501 {
        // Some origins reject HEAD; a one-byte ranged GET exposes the same headers.
        let resp = client
            .agent
            .get(url)
            .header("Range", "bytes=0-0")
            .header("Accept-Encoding", "identity")
            .config()
            .timeout_global(Some(timeout))
            .build()
            .call()
            .map_err(|e| AcquireError::http("IPSW probe", describe_ureq_error(&e)))?;
        status = resp.status().as_u16();
        headers = resp.headers().clone();
        used_range_fallback = true;
        if status == 206
            && let Some(cr) = header_str(&headers, "content-range")
            && let Ok((_, _, Some(total))) = parse_content_range(cr)
        {
            content_length = Some(total);
        }
    }
    let ok = status == 200 || (used_range_fallback && status == 206);
    if !ok {
        return Err(AcquireError::http(
            "IPSW probe",
            format!(
                "probing {url} returned HTTP {status}{}",
                redirect_note(status)
            ),
        ));
    }
    Ok(RemoteFileInfo {
        url: url.to_string(),
        status,
        content_length,
        accept_ranges: header_trimmed(&headers, "accept-ranges"),
        etag: header_trimmed(&headers, "etag"),
        last_modified: header_trimmed(&headers, "last-modified"),
        sha256_header: header_trimmed(&headers, "x-amz-meta-digest-sha256"),
    })
}

/// Source of ranged byte reads; implemented by [`HttpRangeSource`] for the real CDN
/// and by in-memory fakes in tests.
pub trait RangeSource: Sync {
    /// Total size of the remote file in bytes.
    fn total_len(&self) -> u64;
    /// Fetch `[start, end_inclusive]`, write it to `out`, and report each written piece
    /// via `on_bytes` (so progress can include in-flight bytes).
    fn fetch_range(
        &self,
        start: u64,
        end_inclusive: u64,
        out: &mut dyn Write,
        on_bytes: &mut dyn FnMut(usize),
    ) -> std::result::Result<(), FetchError>;
}

/// [`RangeSource`] backed by `HttpClient` and a pinned CDN URL.
///
/// Every chunk request sends `Range: bytes=start-end`, requires `206` with an exact
/// `Content-Range`, and (when an ETag is known) `If-Match: <etag>` so a changed remote
/// object fails instead of being spliced into the download.
pub struct HttpRangeSource {
    client: HttpClient,
    url: String,
    total_len: u64,
    etag: Option<String>,
    timeout: Duration,
}

impl HttpRangeSource {
    pub fn new(
        client: HttpClient,
        url: impl Into<String>,
        total_len: u64,
        etag: Option<String>,
        timeout: Duration,
    ) -> Self {
        Self {
            client,
            url: url.into(),
            total_len,
            etag,
            timeout,
        }
    }
}

impl RangeSource for HttpRangeSource {
    fn total_len(&self) -> u64 {
        self.total_len
    }

    fn fetch_range(
        &self,
        start: u64,
        end_inclusive: u64,
        out: &mut dyn Write,
        on_bytes: &mut dyn FnMut(usize),
    ) -> std::result::Result<(), FetchError> {
        if end_inclusive < start || end_inclusive >= self.total_len {
            return Err(FetchError::Fatal(format!(
                "invalid range {start}-{end_inclusive} for file of {} bytes",
                self.total_len
            )));
        }
        let expected = end_inclusive - start + 1;
        let mut request = self
            .client
            .agent
            .get(&self.url)
            .header("Range", format!("bytes={start}-{end_inclusive}"))
            .header("Accept-Encoding", "identity");
        if let Some(etag) = &self.etag {
            request = request.header("If-Match", etag.as_str());
        }
        let mut resp = request
            .config()
            .timeout_global(Some(self.timeout))
            .build()
            .call()
            .map_err(|e| map_fetch_error(&e, "chunk GET"))?;
        let status = resp.status().as_u16();
        check_range_status(status)?;
        let content_range = header_str(resp.headers(), "content-range")
            .ok_or_else(|| FetchError::Retryable("206 response without Content-Range".into()))?;
        let (s, e, total) = parse_content_range(content_range)
            .map_err(|msg| FetchError::Retryable(format!("bad Content-Range: {msg}")))?;
        if s != start || e != end_inclusive {
            return Err(FetchError::Retryable(format!(
                "range mismatch: asked {start}-{end_inclusive}, got {s}-{e}"
            )));
        }
        if let Some(total) = total
            && total != self.total_len
        {
            return Err(FetchError::Retryable(format!(
                "remote size changed: expected {} bytes, Content-Range reports {total}",
                self.total_len
            )));
        }
        if let Some(cl) = header_str(resp.headers(), "content-length")
            && let Ok(cl) = cl.trim().parse::<u64>()
            && cl != expected
        {
            return Err(FetchError::Retryable(format!(
                "Content-Length {cl} does not match requested range length {expected}"
            )));
        }

        let mut reader = resp.body_mut().with_config().limit(expected + 1).reader();
        let mut buf = vec![0u8; 256 * 1024];
        let mut written = 0u64;
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    return Err(FetchError::Retryable(format!(
                        "reading chunk body failed after {written} bytes: {e}"
                    )));
                }
            };
            written += n as u64;
            if written > expected {
                return Err(FetchError::Retryable(format!(
                    "server sent more than the requested {expected} bytes"
                )));
            }
            out.write_all(&buf[..n])
                .map_err(|e| FetchError::Fatal(format!("local write failed: {e}")))?;
            on_bytes(n);
        }
        if written != expected {
            return Err(FetchError::Retryable(format!(
                "short range body: got {written} bytes, expected {expected}"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::to_hex;
    use sha2::{Digest, Sha256};

    #[test]
    fn apple_root_certificates_are_the_expected_anchors() {
        // SHA-256 fingerprints of the DER certificates published by Apple.
        let expected = [
            "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024", // Apple Root CA
            "c2b9b042dd57830e7d117dac55ac8ae19407d38e41d88f3215bc3a890444a050", // Apple Root CA - G2
            "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179", // Apple Root CA - G3
        ];
        for (der, want) in APPLE_ROOT_CERTS_DER.iter().zip(expected) {
            let got = to_hex(&Sha256::digest(der));
            assert_eq!(got, want);
        }
    }

    #[test]
    fn client_builds_with_combined_trust_store() {
        let client = HttpClient::new();
        let cloned = client.clone();
        drop(cloned);
    }

    #[test]
    fn content_range_parsing() {
        assert_eq!(
            parse_content_range("bytes 0-99/12345").unwrap(),
            (0, 99, Some(12345))
        );
        assert_eq!(
            parse_content_range("bytes 100-199/*").unwrap(),
            (100, 199, None)
        );
        assert_eq!(
            parse_content_range("bytes 0-0/25967679363").unwrap(),
            (0, 0, Some(25_967_679_363))
        );
        assert!(parse_content_range("bytes 5-4/10").is_err());
        assert!(parse_content_range("items 0-1/2").is_err());
        assert!(parse_content_range("bytes 0-1").is_err());
        assert!(parse_content_range("bytes a-b/c").is_err());
        assert!(parse_content_range("bytes 0-1/x").is_err());
    }

    #[test]
    fn range_support_detection() {
        let mut info = RemoteFileInfo {
            url: "u".into(),
            status: 200,
            content_length: Some(10),
            accept_ranges: Some("bytes".into()),
            etag: None,
            last_modified: None,
            sha256_header: None,
        };
        assert!(info.supports_ranges());
        info.accept_ranges = Some("none".into());
        assert!(!info.supports_ranges());
        info.accept_ranges = None;
        assert!(!info.supports_ranges());
    }

    #[test]
    fn status_classification() {
        assert!(check_range_status(206).is_ok());
        assert!(matches!(check_range_status(200), Err(FetchError::Fatal(_))));
        assert!(matches!(check_range_status(412), Err(FetchError::Fatal(_))));
        assert!(matches!(check_range_status(403), Err(FetchError::Fatal(_))));
        assert!(matches!(check_range_status(404), Err(FetchError::Fatal(_))));
        assert!(matches!(check_range_status(410), Err(FetchError::Fatal(_))));
        assert!(matches!(
            check_range_status(429),
            Err(FetchError::Retryable(_))
        ));
        assert!(matches!(
            check_range_status(408),
            Err(FetchError::Retryable(_))
        ));
        assert!(matches!(
            check_range_status(425),
            Err(FetchError::Retryable(_))
        ));
        assert!(matches!(
            check_range_status(503),
            Err(FetchError::Retryable(_))
        ));
        assert!(matches!(check_range_status(302), Err(FetchError::Fatal(_))));
    }

    #[test]
    fn range_source_rejects_out_of_bounds_ranges() {
        let source = HttpRangeSource::new(
            HttpClient::new(),
            "https://updates.cdn-apple.com/t/u/UniversalMac_27.3_26C62_Restore.ipsw",
            100,
            None,
            Duration::from_secs(1),
        );
        let mut sink = Vec::new();
        let mut cb = |_n: usize| {};
        let err = source.fetch_range(90, 100, &mut sink, &mut cb).unwrap_err();
        assert!(matches!(err, FetchError::Fatal(_)));
        let err = source.fetch_range(10, 5, &mut sink, &mut cb).unwrap_err();
        assert!(matches!(err, FetchError::Fatal(_)));
        assert_eq!(source.total_len(), 100);
    }
}
