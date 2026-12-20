//! In-app macOS acquisition layer for macsandbox (MIT).
//!
//! This crate discovers the latest arm64 macOS 27 restore IPSW from Apple's public
//! catalogs, downloads it resumably in ranged chunks, verifies it, and records what
//! was acquired. It never bundles, mirrors, or redistributes Apple images: every
//! byte is fetched directly from `updates.cdn-apple.com` at the user's request.
//!
//! # Flow
//!
//! 1. [`target::resolve_latest`] (or [`target::resolve_from_url`]) queries
//!    `https://gdmf.apple.com/v2/pmv` and
//!    `https://mesu.apple.com/assets/macos/com_apple_macOSIPSW/com_apple_macOSIPSW.xml`,
//!    validates the CDN URL, and `HEAD`s the IPSW to pin version, build, size,
//!    SHA-1, SHA-256, ETag, and Last-Modified.
//! 2. [`download::download_ipsw`] fetches missing 64 MiB chunks in parallel with
//!    per-chunk timeouts and retries, resumes from completed chunks, concatenates +
//!    hashes in one pass, and only publishes the final Apple filename once size,
//!    SHA-1, and SHA-256 match.
//! 3. [`consent`] records the user's license acceptance beside the download.
//! 4. [`zip`] and [`members`] optionally inspect the IPSW's ZIP64 central directory
//!    (remotely by range or locally) and report the `VirtualMac2,1` userland members.
//!
//! # Consent notice
//!
//! The UI and CLI must display [`CONSENT_NOTICE`] before asking for consent and
//! before downloading:
//!
//! > macsandbox does not distribute macOS; Apple's Software License Agreement limits macOS to Apple-branded hardware
//!
//! See `docs/ACQUISITION.md` for the full design and legal notes.

pub mod catalog;
pub mod consent;
pub mod download;
pub mod error;
pub mod http;
pub mod members;
pub mod plist;
pub mod target;
pub mod time;
pub mod url;
pub mod verify;
pub mod zip;

pub use catalog::{GDMF_URL, GdmfEntry, MESU_URL, VIRTUAL_MAC_MODEL, VirtualMacIpsw};
pub use consent::{
    CONSENT_FILE, CONSENT_NOTICE, ConsentRecord, LICENSE_URL, consent_path, has_valid_consent,
    load_consent, record_consent, record_declined,
};
pub use download::{
    AcquisitionMetadata, CancelToken, Chunk, DEFAULT_CHUNK_SIZE, DEFAULT_WORKERS, DownloadOptions,
    DownloadReport, FailedMetadata, Phase, Progress, ProgressCallback, download_ipsw, plan_chunks,
};
pub use error::{AcquireError, Result};
pub use http::{
    FetchError, HttpClient, HttpRangeSource, RangeSource, RemoteFileInfo, probe_remote,
};
pub use members::{MembersInfo, UserlandMember, inspect_remote_members};
pub use target::{ResolvedTarget, resolve_from_url, resolve_latest};
pub use verify::{ExpectedDigests, FileHashes, VerificationReport, verify_file};
pub use zip::{HttpRangeReader, RangeReader, ZipEntry, ZipIndex};
