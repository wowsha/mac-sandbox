//! Live-network sanity tests against Apple's real catalogs and CDN.
//!
//! These are `#[ignore]`d so `cargo test` never touches the network. Run them
//! explicitly when online:
//!
//! ```text
//! cargo test -p macsandbox-acquisition --test live -- --ignored --nocapture
//! ```
//!
//! They only fetch small documents and a few KiB of the IPSW by range; the full
//! 24 GiB archive is never downloaded here.

use std::time::Duration;

use macsandbox_acquisition::{
    FetchError, HttpClient, HttpRangeReader, HttpRangeSource, RangeSource, ZipIndex,
    inspect_remote_members, resolve_latest,
};

fn is_hex(value: &str) -> bool {
    value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[test]
#[ignore = "hits Apple's live catalog and CDN endpoints"]
fn live_preflight_resolves_latest_macos27() {
    let client = HttpClient::new();
    let target =
        resolve_latest(&client).expect("resolve the latest macOS 27 from Apple's catalogs");
    assert!(
        target.version.starts_with("27."),
        "version {}",
        target.version
    );
    assert!(!target.build.is_empty());
    assert!(target.url.starts_with("https://updates.cdn-apple.com/"));
    assert!(target.url.ends_with(&format!("/{}", target.filename)));
    assert!(
        target.size > 1_000_000_000,
        "suspiciously small IPSW: {}",
        target.size
    );
    assert_eq!(target.sha1.len(), 40);
    assert!(is_hex(&target.sha1));
    assert_eq!(target.sha256.len(), 64);
    assert!(is_hex(&target.sha256));
    assert!(target.etag.is_some(), "CDN returned no ETag");
    assert!(
        target.last_modified.is_some(),
        "CDN returned no Last-Modified"
    );
    assert!(target.sha1_source.starts_with("mesu:"));
    assert_eq!(target.sha256_source, "cdn-header");
    assert!(target.posting_date.is_some());
    println!(
        "live target: macOS {} ({}) {} bytes\n  url: {}\n  sha1: {} ({})\n  sha256: {} ({})\n  etag: {:?}\n  last-modified: {:?}",
        target.version,
        target.build,
        target.size,
        target.url,
        target.sha1,
        target.sha1_source,
        target.sha256,
        target.sha256_source,
        target.etag,
        target.last_modified
    );
}

#[test]
#[ignore = "hits Apple's live catalog and CDN endpoints"]
fn live_zip_members_and_ranged_source() {
    let client = HttpClient::new();
    let target = resolve_latest(&client).expect("resolve latest");
    let reader = HttpRangeReader::new(&client, &target.url, target.size, Duration::from_secs(90));

    let index = ZipIndex::from_reader(&reader).expect("read remote ZIP central directory by range");
    assert!(
        index.len() > 100,
        "unexpectedly few ZIP entries: {}",
        index.len()
    );
    assert!(index.get("BuildManifest.plist").is_some());
    println!(
        "live ZIP index: {} entries, zip64={}, central directory {} bytes at offset {}, {} bytes uncompressed total",
        index.len(),
        index.is_zip64(),
        index.cd_size(),
        index.cd_offset(),
        index.total_uncompressed_size()
    );

    let info = inspect_remote_members(&reader);
    assert!(info.resolved, "member inspection failed: {:?}", info.error);
    assert_eq!(info.members.len(), 3);
    for member in &info.members {
        assert!(
            index.get(&member.path).is_some(),
            "missing member {}",
            member.path
        );
        assert!(member.packed_size.unwrap_or(0) > 0);
        assert_eq!(member.sha384.as_deref().map(str::len), Some(96));
        println!(
            "  {:<18} {:<28} method={:?} packed={:?} uncompressed={:?}",
            member.component,
            member.path,
            member.method,
            member.packed_size,
            member.uncompressed_size
        );
    }
    println!("  identity: {:?}", info.identity);

    // Exercise HttpRangeSource against the real CDN with a couple of small ranges.
    let source = HttpRangeSource::new(
        client.clone(),
        target.url.clone(),
        target.size,
        target.etag.clone(),
        Duration::from_secs(60),
    );
    assert_eq!(source.total_len(), target.size);
    let mut cb = |_n: usize| {};
    let mut head = Vec::new();
    source
        .fetch_range(0, 65_535, &mut head, &mut cb)
        .expect("first 64 KiB by range");
    assert_eq!(head.len(), 65_536);
    assert_eq!(
        &head[..4],
        b"PK\x03\x04",
        "IPSW should start with a ZIP local header"
    );

    let mut tail = Vec::new();
    source
        .fetch_range(target.size - 4_096, target.size - 1, &mut tail, &mut cb)
        .expect("last 4 KiB by range");
    assert_eq!(tail.len(), 4_096);
    assert!(
        tail.windows(4).any(|w| w == [0x50, 0x4b, 0x05, 0x06]),
        "EOCD signature should be within the last 4 KiB"
    );

    // A stale ETag must fail permanently (HTTP 412) rather than splice a changed file.
    let stale = HttpRangeSource::new(
        client.clone(),
        target.url.clone(),
        target.size,
        Some("\"stale-etag-for-live-test\"".into()),
        Duration::from_secs(30),
    );
    let mut sink = Vec::new();
    let err = stale
        .fetch_range(0, 1_023, &mut sink, &mut cb)
        .expect_err("If-Match with a stale ETag must be rejected");
    assert!(
        matches!(err, FetchError::Fatal(_)),
        "expected fatal error, got {err:?}"
    );
    println!(
        "live range source: first bytes {:?}, stale ETag -> {}",
        &head[..4],
        err.message()
    );
}
