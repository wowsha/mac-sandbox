//! Chunked, resumable, verified IPSW downloader.
//!
//! Layout inside the destination directory `<dir>`:
//!
//! ```text
//! <dir>/<UniversalMac_..._Restore.ipsw>.chunks/chunk-00000.bin   completed chunk
//! <dir>/<UniversalMac_..._Restore.ipsw>.chunks/chunk-00000.tmp   in-progress chunk
//! <dir>/<UniversalMac_..._Restore.ipsw>.part                     assembled, being verified
//! <dir>/<UniversalMac_..._Restore.ipsw>                          final verified archive
//! <dir>/download-state.json                                      resume pin (removed on success)
//! <dir>/acquisition.json                                         verified metadata
//! <dir>/acquisition.failed.json                                  mismatch record (failure path)
//! ```
//!
//! A file only ever appears under the final Apple filename after every chunk has
//! been concatenated and the assembled bytes matched the pinned size, SHA-1, and
//! SHA-256. Cancellation and retry exhaustion keep completed chunks and the state
//! file so the next run resumes; a verification mismatch wipes the chunks (they
//! contain the corruption) and records `acquisition.failed.json`.

use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{AcquireError, Result};
use crate::http::{FetchError, RangeSource};
use crate::members::MembersInfo;
use crate::target::ResolvedTarget;
use crate::time::now_rfc3339;
use crate::url::expected_ipsw_filename;
use crate::verify::{
    DualHasher, ExpectedDigests, FileHashes, VerificationReport, evaluate, verify_file,
    write_json_atomic,
};

/// Metadata file written after a verified download.
pub const METADATA_FILE: &str = "acquisition.json";
/// Failure record written when assembled bytes fail verification.
pub const FAILED_METADATA_FILE: &str = "acquisition.failed.json";
/// Resume pin kept while a download is incomplete.
pub const STATE_FILE: &str = "download-state.json";
/// Schema version for `acquisition.json`, `acquisition.failed.json`, and `download-state.json`.
pub const SCHEMA_VERSION: u32 = 1;
/// Default chunk size: 64 MiB.
pub const DEFAULT_CHUNK_SIZE: u64 = 64 * 1024 * 1024;
/// Default worker count.
pub const DEFAULT_WORKERS: usize = 8;
/// Upper bound on worker threads.
pub const MAX_WORKERS: usize = 64;
/// Default total attempts per chunk (1 initial try + retries).
pub const DEFAULT_MAX_RETRIES: u32 = 8;
/// Default first backoff delay.
pub const DEFAULT_RETRY_BASE: Duration = Duration::from_secs(2);
/// Default maximum backoff delay.
pub const DEFAULT_RETRY_MAX: Duration = Duration::from_secs(30);
/// Default interval between throttled progress callbacks.
pub const DEFAULT_PROGRESS_INTERVAL: Duration = Duration::from_millis(200);
/// Maximum number of chunks allowed for one archive.
const MAX_CHUNKS: u64 = 1_000_000;
const ASSEMBLY_BUFFER_SIZE: usize = 1024 * 1024;

/// Cooperative cancellation / pause token. Completed chunks are always kept on
/// cancellation, so a cancelled download resumes where it stopped.
#[derive(Clone, Default, Debug)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Request cancellation. Safe to call from any thread, including from a progress callback.
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

/// Download lifecycle phases reported through [`Progress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Fetching missing chunks.
    Downloading,
    /// Concatenating chunks into `.part` while computing SHA-1 and SHA-256 in one pass.
    Verifying,
    /// Final archive renamed into place and metadata written.
    Done,
}

/// Progress snapshot delivered to the [`ProgressCallback`].
#[derive(Debug, Clone, PartialEq)]
pub struct Progress {
    pub phase: Phase,
    /// Bytes downloaded (download phase) or assembled/hashed (verifying/done phase).
    pub bytes: u64,
    pub total_bytes: u64,
    pub chunks_done: usize,
    pub chunks_total: usize,
    pub chunks_reused: usize,
    pub speed_bps: f64,
    pub elapsed: Duration,
    pub eta_secs: Option<f64>,
}

impl Progress {
    /// Completion fraction in `0.0..=1.0`.
    pub fn fraction(&self) -> f64 {
        if self.total_bytes == 0 {
            1.0
        } else {
            (self.bytes as f64 / self.total_bytes as f64).clamp(0.0, 1.0)
        }
    }

    /// Completion percentage in `0.0..=100.0`.
    pub fn percent(&self) -> f64 {
        self.fraction() * 100.0
    }
}

/// Callback invoked on the calling worker thread. Keep it cheap; it is called at
/// most every `progress_interval` during transfers plus on phase/chunk transitions.
/// It is an `Arc` so callers can keep a handle (and progress callbacks can call
/// [`CancelToken::cancel`] for pause).
pub type ProgressCallback = Arc<dyn Fn(&Progress) + Send + Sync + 'static>;

/// Options for [`download_ipsw`].
pub struct DownloadOptions {
    /// Destination directory (created if missing).
    pub dir: PathBuf,
    /// Parallel chunk workers (1..=[`MAX_WORKERS`]).
    pub workers: usize,
    /// Chunk size in bytes. 64 MiB recommended for Apple's CDN; small values are useful for tests.
    pub chunk_size: u64,
    /// Retries per chunk after the first failed attempt (backoff is applied between attempts).
    pub max_retries: u32,
    pub retry_base: Duration,
    pub retry_max: Duration,
    pub progress_interval: Duration,
    pub progress: Option<ProgressCallback>,
    pub cancel: CancelToken,
    /// Optional userland member summary (from `members::inspect_*`) to record in `acquisition.json`.
    pub members: Option<MembersInfo>,
}

impl DownloadOptions {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            workers: DEFAULT_WORKERS,
            chunk_size: DEFAULT_CHUNK_SIZE,
            max_retries: DEFAULT_MAX_RETRIES,
            retry_base: DEFAULT_RETRY_BASE,
            retry_max: DEFAULT_RETRY_MAX,
            progress_interval: DEFAULT_PROGRESS_INTERVAL,
            progress: None,
            cancel: CancelToken::new(),
            members: None,
        }
    }

    pub fn with_workers(mut self, workers: usize) -> Self {
        self.workers = workers;
        self
    }

    pub fn with_chunk_size(mut self, chunk_size: u64) -> Self {
        self.chunk_size = chunk_size;
        self
    }

    pub fn with_progress(mut self, progress: impl Fn(&Progress) + Send + Sync + 'static) -> Self {
        self.progress = Some(Arc::new(progress));
        self
    }

    /// Attach an already-shared progress callback.
    pub fn with_progress_callback(mut self, progress: ProgressCallback) -> Self {
        self.progress = Some(progress);
        self
    }

    pub fn with_cancel(mut self, cancel: CancelToken) -> Self {
        self.cancel = cancel;
        self
    }

    pub fn with_members(mut self, members: Option<MembersInfo>) -> Self {
        self.members = members;
        self
    }
}

/// One planned byte range `[start, end)` of the archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk {
    pub index: usize,
    pub start: u64,
    /// Exclusive end offset.
    pub end: u64,
}

impl Chunk {
    pub fn len(&self) -> u64 {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Inclusive HTTP range header value (`bytes=start-last`).
    pub fn range_header(&self) -> String {
        format!("bytes={}-{}", self.start, self.end - 1)
    }
}

/// Split `total_len` bytes into fixed-size chunks (the last one may be shorter).
pub fn plan_chunks(total_len: u64, chunk_size: u64) -> Result<Vec<Chunk>> {
    if chunk_size == 0 {
        return Err(AcquireError::Config(
            "chunk size must be greater than zero".into(),
        ));
    }
    if total_len == 0 {
        return Ok(Vec::new());
    }
    let count = total_len.div_ceil(chunk_size);
    if count > MAX_CHUNKS {
        return Err(AcquireError::Config(format!(
            "chunk size {chunk_size} would create {count} chunks (limit {MAX_CHUNKS}); use a larger chunk size"
        )));
    }
    let mut chunks = Vec::with_capacity(count as usize);
    let mut start = 0u64;
    let mut index = 0usize;
    while start < total_len {
        let end = start.saturating_add(chunk_size).min(total_len);
        chunks.push(Chunk { index, start, end });
        start = end;
        index += 1;
    }
    Ok(chunks)
}

/// Verified metadata stored in `<dir>/acquisition.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcquisitionMetadata {
    pub schema_version: u32,
    pub status: String,
    pub filename: String,
    pub version: String,
    pub build: String,
    pub url: String,
    pub size: u64,
    pub sha1: String,
    pub sha256: String,
    pub sha1_source: String,
    pub sha256_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub posting_date: Option<String>,
    pub probed_at: String,
    pub started_at: String,
    pub completed_at: String,
    pub downloaded_bytes: u64,
    pub reused_bytes: u64,
    pub chunk_size: u64,
    pub chunks_total: usize,
    pub chunks_reused: usize,
    pub elapsed_seconds: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub members: Option<MembersInfo>,
    pub tool: String,
}

/// Record written to `<dir>/acquisition.failed.json` when verification fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedMetadata {
    pub schema_version: u32,
    pub status: String,
    pub filename: String,
    pub version: String,
    pub build: String,
    pub url: String,
    pub timestamp: String,
    pub failures: Vec<String>,
    pub expected_size: Option<u64>,
    pub actual_size: u64,
    pub expected_sha1: Option<String>,
    pub actual_sha1: String,
    pub expected_sha256: Option<String>,
    pub actual_sha256: String,
}

/// Result of a successful [`download_ipsw`] call.
#[derive(Debug, Clone)]
pub struct DownloadReport {
    /// Final verified archive path.
    pub path: PathBuf,
    /// True when an already-present final file was verified and reused without downloading.
    pub reused_existing: bool,
    /// Bytes fetched from the network in this run.
    pub downloaded_bytes: u64,
    /// Bytes reused from completed chunks of earlier runs (or the whole file when `reused_existing`).
    pub reused_bytes: u64,
    pub chunks_total: usize,
    pub chunks_reused: usize,
    pub verification: VerificationReport,
    pub metadata: AcquisitionMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DownloadState {
    schema_version: u32,
    filename: String,
    url: String,
    size: u64,
    chunk_size: u64,
    etag: Option<String>,
    last_modified: Option<String>,
    created_at: String,
}

impl DownloadState {
    fn compatible_with(&self, other: &DownloadState) -> bool {
        self.schema_version == other.schema_version
            && self.filename == other.filename
            && self.url == other.url
            && self.size == other.size
            && self.chunk_size == other.chunk_size
            && self.etag == other.etag
            && self.last_modified == other.last_modified
    }
}

fn chunk_bin_name(index: usize) -> String {
    format!("chunk-{index:05}.bin")
}

fn chunk_tmp_name(index: usize) -> String {
    format!("chunk-{index:05}.tmp")
}

struct Reporter {
    progress: Option<ProgressCallback>,
    interval: Duration,
    start: Instant,
    last_emit: Instant,
    last_time: Instant,
    last_bytes: u64,
    speed_bps: f64,
    phase: Phase,
}

impl Reporter {
    #[allow(clippy::too_many_arguments)]
    fn emit(
        &mut self,
        phase: Phase,
        bytes: u64,
        total_bytes: u64,
        chunks_done: usize,
        chunks_total: usize,
        chunks_reused: usize,
        force: bool,
    ) {
        let now = Instant::now();
        if phase != self.phase {
            // New phase: restart speed sampling for this phase.
            self.phase = phase;
            self.last_time = now;
            self.last_bytes = bytes;
            self.speed_bps = 0.0;
        } else if !force && now.duration_since(self.last_emit) < self.interval {
            return;
        }
        let dt = now.duration_since(self.last_time).as_secs_f64();
        if dt >= 0.05 {
            let inst = (bytes.saturating_sub(self.last_bytes)) as f64 / dt;
            self.speed_bps = if self.speed_bps <= 0.0 {
                inst
            } else {
                self.speed_bps * 0.75 + inst * 0.25
            };
            self.last_time = now;
            self.last_bytes = bytes;
        }
        self.last_emit = now;
        let eta_secs = if self.speed_bps > 1.0 && bytes < total_bytes {
            Some((total_bytes - bytes) as f64 / self.speed_bps)
        } else {
            None
        };
        let snapshot = Progress {
            phase,
            bytes,
            total_bytes,
            chunks_done,
            chunks_total,
            chunks_reused,
            speed_bps: self.speed_bps,
            elapsed: now.duration_since(self.start),
            eta_secs,
        };
        if let Some(cb) = &self.progress {
            cb(&snapshot);
        }
    }
}

struct Shared {
    total_bytes: u64,
    chunks_total: usize,
    chunks_reused: usize,
    /// Caller-owned cancellation token; never set by internal failures.
    cancel: CancelToken,
    /// Internal stop flag set when a worker hits a fatal error (kept separate so the
    /// caller's token stays reusable for a later resume attempt).
    stop: AtomicBool,
    fatal: Mutex<Option<AcquireError>>,
    completed_bytes: AtomicU64,
    in_flight_bytes: AtomicU64,
    chunks_done: AtomicUsize,
    reporter: Mutex<Reporter>,
}

impl Shared {
    fn has_fatal(&self) -> bool {
        self.fatal.lock().map(|g| g.is_some()).unwrap_or(true)
    }

    fn should_stop(&self) -> bool {
        self.cancel.is_cancelled() || self.stop.load(Ordering::SeqCst) || self.has_fatal()
    }

    fn take_fatal(&self) -> Option<AcquireError> {
        self.fatal.lock().ok().and_then(|mut g| g.take())
    }

    fn fail(&self, err: AcquireError) {
        if let Ok(mut guard) = self.fatal.lock()
            && guard.is_none()
        {
            *guard = Some(err);
        }
        // Stop the other workers; `take_fatal` still reports the real error.
        self.stop.store(true, Ordering::SeqCst);
    }

    fn emit_download(&self, force: bool) {
        let completed = self.completed_bytes.load(Ordering::Relaxed);
        let in_flight = self.in_flight_bytes.load(Ordering::Relaxed);
        let bytes = completed.saturating_add(in_flight).min(self.total_bytes);
        let done = self.chunks_done.load(Ordering::Relaxed);
        self.emit_phase(Phase::Downloading, bytes, done, force);
    }

    fn emit_phase(&self, phase: Phase, bytes: u64, chunks_done: usize, force: bool) {
        let Ok(mut reporter) = self.reporter.lock() else {
            return;
        };
        reporter.emit(
            phase,
            bytes.min(self.total_bytes),
            self.total_bytes,
            chunks_done.min(self.chunks_total),
            self.chunks_total,
            self.chunks_reused,
            force,
        );
    }
}

enum ChunkFailure {
    Retryable(String, u64),
    Fatal(String, u64),
}

/// Compute an exponential backoff delay with bounded jitter (50%..100% of the
/// capped exponential value).
pub fn retry_delay(base: Duration, max: Duration, attempt: u32, chunk_index: usize) -> Duration {
    let exponent = attempt.saturating_sub(1).min(20);
    let raw = base.saturating_mul(1u32 << exponent).min(max);
    let nanos = raw.as_nanos();
    if nanos == 0 {
        return Duration::ZERO;
    }
    let seed = (chunk_index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (attempt as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ (nanos as u64).wrapping_mul(0x94D0_49BB_1331_11EB);
    let mut x = seed;
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    let unit = (x >> 11) as f64 / (1u64 << 53) as f64; // [0, 1)
    let jittered = (nanos as f64 * (0.5 + 0.5 * unit)).min(nanos as f64) as u64;
    Duration::from_nanos(jittered)
}

/// Sleep for `duration`, waking every 25 ms to observe cancellation or an internal stop.
/// Returns `false` if the wait was interrupted.
fn sleep_with_cancel(duration: Duration, cancel: &CancelToken, stop: &AtomicBool) -> bool {
    let interrupted = || cancel.is_cancelled() || stop.load(Ordering::SeqCst);
    let mut remaining = duration;
    while !remaining.is_zero() {
        if interrupted() {
            return false;
        }
        let step = remaining.min(Duration::from_millis(25));
        std::thread::sleep(step);
        remaining = remaining.saturating_sub(step);
    }
    !interrupted()
}

fn fetch_chunk_once(
    source: &dyn RangeSource,
    chunk: &Chunk,
    tmp: &Path,
    bin: &Path,
    shared: &Shared,
) -> std::result::Result<(), ChunkFailure> {
    let _ = fs::remove_file(tmp);
    let file = File::create(tmp)
        .map_err(|e| ChunkFailure::Fatal(format!("cannot create {}: {e}", tmp.display()), 0))?;
    let mut writer = BufWriter::with_capacity(256 * 1024, file);
    let mut written = 0u64;
    let result = {
        let mut on_bytes = |n: usize| {
            written += n as u64;
            shared
                .in_flight_bytes
                .fetch_add(n as u64, Ordering::Relaxed);
        };
        source.fetch_range(chunk.start, chunk.end - 1, &mut writer, &mut on_bytes)
    };
    if let Err(err) = result {
        drop(writer);
        let _ = fs::remove_file(tmp);
        let partial = written;
        return Err(match err {
            FetchError::Retryable(msg) => ChunkFailure::Retryable(msg, partial),
            FetchError::Fatal(msg) => ChunkFailure::Fatal(msg, partial),
        });
    }
    if written != chunk.len() {
        drop(writer);
        let _ = fs::remove_file(tmp);
        return Err(ChunkFailure::Retryable(
            format!("source returned {written} bytes, expected {}", chunk.len()),
            written,
        ));
    }
    if let Err(err) = writer.flush() {
        drop(writer);
        let _ = fs::remove_file(tmp);
        return Err(ChunkFailure::Fatal(
            format!("flushing chunk failed: {err}"),
            written,
        ));
    }
    let file = match writer.into_inner() {
        Ok(f) => f,
        Err(err) => {
            let msg = format!("flushing chunk failed: {}", err.error());
            drop(err);
            let _ = fs::remove_file(tmp);
            return Err(ChunkFailure::Fatal(msg, written));
        }
    };
    if let Err(err) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(tmp);
        return Err(ChunkFailure::Fatal(
            format!("syncing chunk failed: {err}"),
            written,
        ));
    }
    drop(file);
    if let Err(err) = fs::rename(tmp, bin) {
        let _ = fs::remove_file(tmp);
        return Err(ChunkFailure::Fatal(
            format!("finalizing chunk {} failed: {err}", chunk.index),
            written,
        ));
    }
    Ok(())
}

fn download_one_chunk(
    source: &dyn RangeSource,
    chunks_dir: &Path,
    chunk: &Chunk,
    opts: &DownloadOptions,
    shared: &Shared,
) -> Result<()> {
    let tmp = chunks_dir.join(chunk_tmp_name(chunk.index));
    let bin = chunks_dir.join(chunk_bin_name(chunk.index));
    let expected_len = chunk.len();
    let mut attempt: u32 = 0;
    loop {
        if shared.should_stop() {
            return Err(AcquireError::Cancelled);
        }
        attempt += 1;
        match fetch_chunk_once(source, chunk, &tmp, &bin, shared) {
            Ok(()) => {
                shared
                    .completed_bytes
                    .fetch_add(expected_len, Ordering::Relaxed);
                shared
                    .in_flight_bytes
                    .fetch_sub(expected_len, Ordering::Relaxed);
                shared.chunks_done.fetch_add(1, Ordering::Relaxed);
                shared.emit_download(true);
                return Ok(());
            }
            Err(ChunkFailure::Fatal(msg, partial)) => {
                if partial > 0 {
                    shared.in_flight_bytes.fetch_sub(partial, Ordering::Relaxed);
                }
                let _ = fs::remove_file(&tmp);
                return Err(AcquireError::RangeSource(format!(
                    "chunk {} (bytes {}-{}): {msg}",
                    chunk.index,
                    chunk.start,
                    chunk.end - 1
                )));
            }
            Err(ChunkFailure::Retryable(msg, partial)) => {
                if partial > 0 {
                    shared.in_flight_bytes.fetch_sub(partial, Ordering::Relaxed);
                }
                let _ = fs::remove_file(&tmp);
                shared.emit_download(false);
                if attempt > opts.max_retries {
                    return Err(AcquireError::RangeSource(format!(
                        "chunk {} (bytes {}-{}) failed after {attempt} attempts: {msg}",
                        chunk.index,
                        chunk.start,
                        chunk.end - 1
                    )));
                }
                let delay = retry_delay(opts.retry_base, opts.retry_max, attempt, chunk.index);
                if !sleep_with_cancel(delay, &shared.cancel, &shared.stop) {
                    return Err(AcquireError::Cancelled);
                }
            }
        }
    }
}

fn cleanup_tmp_files(chunks_dir: &Path) {
    let Ok(entries) = fs::read_dir(chunks_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".tmp"))
        {
            let _ = fs::remove_file(path);
        }
    }
}

struct RunStats {
    downloaded_bytes: u64,
    reused_bytes: u64,
    chunks_total: usize,
    chunks_reused: usize,
    started_at: String,
    completed_at: String,
    elapsed_seconds: f64,
}

fn build_metadata(
    target: &ResolvedTarget,
    opts: &DownloadOptions,
    stats: RunStats,
) -> AcquisitionMetadata {
    AcquisitionMetadata {
        schema_version: SCHEMA_VERSION,
        status: "verified".to_string(),
        filename: target.filename.clone(),
        version: target.version.clone(),
        build: target.build.clone(),
        url: target.url.clone(),
        size: target.size,
        sha1: target.sha1.clone(),
        sha256: target.sha256.clone(),
        sha1_source: target.sha1_source.clone(),
        sha256_source: target.sha256_source.clone(),
        etag: target.etag.clone(),
        last_modified: target.last_modified.clone(),
        posting_date: target.posting_date.clone(),
        probed_at: target.probed_at.clone(),
        started_at: stats.started_at,
        completed_at: stats.completed_at,
        downloaded_bytes: stats.downloaded_bytes,
        reused_bytes: stats.reused_bytes,
        chunk_size: opts.chunk_size,
        chunks_total: stats.chunks_total,
        chunks_reused: stats.chunks_reused,
        elapsed_seconds: stats.elapsed_seconds,
        members: opts.members.clone(),
        tool: crate::http::USER_AGENT.to_string(),
    }
}

fn failed_metadata(target: &ResolvedTarget, report: &VerificationReport) -> FailedMetadata {
    FailedMetadata {
        schema_version: SCHEMA_VERSION,
        status: "failed".to_string(),
        filename: target.filename.clone(),
        version: target.version.clone(),
        build: target.build.clone(),
        url: target.url.clone(),
        timestamp: now_rfc3339(),
        failures: report.failures.clone(),
        expected_size: report.expected_size,
        actual_size: report.size,
        expected_sha1: report.expected_sha1.clone(),
        actual_sha1: report.sha1.clone(),
        expected_sha256: report.expected_sha256.clone(),
        actual_sha256: report.sha256.clone(),
    }
}

/// Download, assemble, and verify `target` from `source` into `opts.dir`.
///
/// - Missing chunks are fetched in parallel (up to `opts.workers`) as HTTP ranges.
/// - Completed chunks from earlier runs are skipped after validating the resume pin.
/// - Each chunk retries transient failures with exponential backoff + jitter.
/// - On cancellation, completed chunks and `download-state.json` are kept and
///   [`AcquireError::Cancelled`] is returned.
/// - Chunks are concatenated into `<filename>.part` while SHA-1/SHA-256 are computed;
///   only after size + SHA-1 + SHA-256 match is the file renamed to `<filename>` and
///   `acquisition.json` written. On mismatch the `.part` file and chunks are deleted,
///   `acquisition.failed.json` is written, and [`AcquireError::Verification`] returned.
pub fn download_ipsw(
    source: &dyn RangeSource,
    target: &ResolvedTarget,
    opts: &DownloadOptions,
) -> Result<DownloadReport> {
    if opts.workers == 0 || opts.workers > MAX_WORKERS {
        return Err(AcquireError::Config(format!(
            "workers must be between 1 and {MAX_WORKERS}, got {}",
            opts.workers
        )));
    }
    if opts.chunk_size == 0 {
        return Err(AcquireError::Config(
            "chunk size must be greater than zero".into(),
        ));
    }
    if opts.max_retries > 1000 {
        return Err(AcquireError::Config(
            "max_retries is unreasonably large (limit 1000)".into(),
        ));
    }
    let total = source.total_len();
    if total != target.size {
        return Err(AcquireError::Config(format!(
            "range source reports {total} bytes but the pinned target size is {}",
            target.size
        )));
    }
    if target.filename != expected_ipsw_filename(&target.version, &target.build) {
        return Err(AcquireError::Internal(format!(
            "target filename {} does not match version/build {}/{}",
            target.filename, target.version, target.build
        )));
    }
    let expected =
        ExpectedDigests::new(Some(target.size), Some(&target.sha1), Some(&target.sha256))?;

    fs::create_dir_all(&opts.dir).map_err(|e| AcquireError::io(&opts.dir, e))?;
    let final_path = opts.dir.join(&target.filename);
    let chunks_dir = opts.dir.join(format!("{}.chunks", target.filename));
    let state_path = opts.dir.join(STATE_FILE);
    let metadata_path = opts.dir.join(METADATA_FILE);
    let failed_path = opts.dir.join(FAILED_METADATA_FILE);

    // 0. An existing final archive is accepted only if it verifies; never overwrite it blindly.
    if final_path.is_file() {
        let report = verify_file(&final_path, &expected)?;
        if !report.ok {
            return Err(AcquireError::ExistingFileInvalid(format!(
                "{} ({}) failed verification; remove or rename it and retry",
                final_path.display(),
                report.failure_summary()
            )));
        }
        // Best-effort cleanup of stale resume state from an interrupted earlier attempt.
        let _ = fs::remove_dir_all(&chunks_dir);
        let _ = fs::remove_file(&state_path);
        let _ = fs::remove_file(&failed_path);
        let now = now_rfc3339();
        let plan_len = plan_chunks(total, opts.chunk_size)?.len();
        let metadata = build_metadata(
            target,
            opts,
            RunStats {
                downloaded_bytes: 0,
                reused_bytes: total,
                chunks_total: plan_len,
                chunks_reused: plan_len,
                started_at: now.clone(),
                completed_at: now,
                elapsed_seconds: 0.0,
            },
        );
        write_json_atomic(&metadata_path, &metadata)?;
        return Ok(DownloadReport {
            path: final_path,
            reused_existing: true,
            downloaded_bytes: 0,
            reused_bytes: total,
            chunks_total: plan_len,
            chunks_reused: plan_len,
            verification: report,
            metadata,
        });
    }

    let plan = plan_chunks(total, opts.chunk_size)?;
    let started_at = now_rfc3339();
    let fresh_state = DownloadState {
        schema_version: SCHEMA_VERSION,
        filename: target.filename.clone(),
        url: target.url.clone(),
        size: total,
        chunk_size: opts.chunk_size,
        etag: target.etag.clone(),
        last_modified: target.last_modified.clone(),
        created_at: started_at.clone(),
    };
    let previous_state: Option<DownloadState> = fs::read(&state_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<DownloadState>(&bytes).ok());
    let resumable = chunks_dir.is_dir()
        && previous_state
            .as_ref()
            .is_some_and(|s| s.compatible_with(&fresh_state));
    let state = if resumable {
        previous_state.unwrap_or(fresh_state)
    } else {
        if chunks_dir.exists() {
            fs::remove_dir_all(&chunks_dir).map_err(|e| AcquireError::io(&chunks_dir, e))?;
        }
        fresh_state
    };
    fs::create_dir_all(&chunks_dir).map_err(|e| AcquireError::io(&chunks_dir, e))?;
    write_json_atomic(&state_path, &state)?;
    // Stale markers from earlier runs no longer describe the directory contents.
    let _ = fs::remove_file(&failed_path);
    let _ = fs::remove_file(&metadata_path);

    // 1. Classify chunks: reuse complete ones, discard truncated leftovers.
    let mut pending: Vec<Chunk> = Vec::new();
    let mut reused_bytes = 0u64;
    let mut reused_chunks = 0usize;
    for chunk in &plan {
        let bin = chunks_dir.join(chunk_bin_name(chunk.index));
        let tmp = chunks_dir.join(chunk_tmp_name(chunk.index));
        let complete = fs::metadata(&bin)
            .map(|m| m.is_file() && m.len() == chunk.len())
            .unwrap_or(false);
        if complete {
            reused_bytes += chunk.len();
            reused_chunks += 1;
            let _ = fs::remove_file(&tmp);
        } else {
            if bin.exists() {
                let _ = fs::remove_file(&bin);
            }
            let _ = fs::remove_file(&tmp);
            pending.push(*chunk);
        }
    }

    let progress_started = Instant::now();
    let now = Instant::now();
    let shared = Shared {
        total_bytes: total,
        chunks_total: plan.len(),
        chunks_reused: reused_chunks,
        cancel: opts.cancel.clone(),
        stop: AtomicBool::new(false),
        fatal: Mutex::new(None),
        completed_bytes: AtomicU64::new(reused_bytes),
        in_flight_bytes: AtomicU64::new(0),
        chunks_done: AtomicUsize::new(reused_chunks),
        reporter: Mutex::new(Reporter {
            progress: opts.progress.clone(),
            interval: opts.progress_interval,
            start: progress_started,
            last_emit: now,
            last_time: now,
            last_bytes: reused_bytes,
            speed_bps: 0.0,
            phase: Phase::Downloading,
        }),
    };
    shared.emit_download(true);

    // 2. Fetch missing chunks in parallel.
    if !pending.is_empty() {
        if shared.cancel.is_cancelled() {
            return Err(AcquireError::Cancelled);
        }
        let next = AtomicUsize::new(0);
        let pending_ref = &pending;
        let chunks_dir_ref = &chunks_dir;
        let shared_ref = &shared;
        std::thread::scope(|scope| {
            for _ in 0..opts.workers {
                scope.spawn(|| {
                    loop {
                        if shared_ref.should_stop() {
                            break;
                        }
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(chunk) = pending_ref.get(i) else {
                            break;
                        };
                        if let Err(err) =
                            download_one_chunk(source, chunks_dir_ref, chunk, opts, shared_ref)
                        {
                            if !matches!(err, AcquireError::Cancelled) {
                                shared_ref.fail(err);
                            }
                            break;
                        }
                    }
                });
            }
        });
        cleanup_tmp_files(&chunks_dir);
        if let Some(err) = shared.take_fatal() {
            // Completed chunks and state stay on disk so the download can resume.
            return Err(err);
        }
        if shared.cancel.is_cancelled() {
            return Err(AcquireError::Cancelled);
        }
    }

    // 3. Concatenate chunks into `.part` and hash in the same pass.
    let part_path = opts.dir.join(format!("{}.part", target.filename));
    let _ = fs::remove_file(&part_path);
    shared.emit_phase(Phase::Verifying, 0, plan.len(), true);
    let assemble_result: Result<(FileHashes, u64)> = (|| {
        let part_file = File::create(&part_path).map_err(|e| AcquireError::io(&part_path, e))?;
        let mut writer = BufWriter::with_capacity(ASSEMBLY_BUFFER_SIZE, part_file);
        let mut hasher = DualHasher::new();
        let mut processed = 0u64;
        let mut buf = vec![0u8; ASSEMBLY_BUFFER_SIZE];
        for chunk in &plan {
            let bin = chunks_dir.join(chunk_bin_name(chunk.index));
            let mut file = File::open(&bin).map_err(|e| AcquireError::io(&bin, e))?;
            let mut chunk_read = 0u64;
            loop {
                let n = file.read(&mut buf).map_err(|e| AcquireError::io(&bin, e))?;
                if n == 0 {
                    break;
                }
                writer
                    .write_all(&buf[..n])
                    .map_err(|e| AcquireError::io(&part_path, e))?;
                hasher.update(&buf[..n]);
                processed += n as u64;
                chunk_read += n as u64;
                shared.emit_phase(Phase::Verifying, processed, plan.len(), false);
            }
            if chunk_read != chunk.len() {
                return Err(AcquireError::Internal(format!(
                    "chunk {} changed size during assembly (expected {} bytes, read {chunk_read})",
                    chunk.index,
                    chunk.len()
                )));
            }
        }
        writer
            .flush()
            .map_err(|e| AcquireError::io(&part_path, e))?;
        let file = writer.into_inner().map_err(|e| AcquireError::Io {
            path: Some(part_path.clone()),
            message: format!("flushing assembled file failed: {}", e.error()),
        })?;
        file.sync_all()
            .map_err(|e| AcquireError::io(&part_path, e))?;
        drop(file);
        let assembled_size = fs::metadata(&part_path)
            .map_err(|e| AcquireError::io(&part_path, e))?
            .len();
        Ok((hasher.finish(), assembled_size))
    })();
    let (hashes, assembled_size) = match assemble_result {
        Ok(value) => value,
        Err(err) => {
            let _ = fs::remove_file(&part_path);
            return Err(err);
        }
    };

    // 4. Verify before publishing anything under the final filename.
    let mut report = evaluate(Some(&part_path), &hashes, &expected);
    if assembled_size != total {
        report.ok = false;
        report.failures.push(format!(
            "assembled file size mismatch: expected {total} bytes, found {assembled_size}"
        ));
    }
    if !report.ok {
        // Corrupt chunks must not be reused: delete `.part`, the chunks, and the state.
        let _ = fs::remove_file(&part_path);
        let _ = fs::remove_dir_all(&chunks_dir);
        let _ = fs::remove_file(&state_path);
        let _ = write_json_atomic(&failed_path, &failed_metadata(target, &report));
        return Err(AcquireError::Verification(Box::new(report)));
    }

    // 5. Atomic finalize: rename `.part` to Apple's filename, then write metadata.
    fs::rename(&part_path, &final_path).map_err(|e| {
        let _ = fs::remove_file(&part_path);
        AcquireError::io(&final_path, e)
    })?;
    let _ = fs::remove_dir_all(&chunks_dir);
    let _ = fs::remove_file(&state_path);
    report.path = Some(final_path.clone());

    let completed_at = now_rfc3339();
    let downloaded_bytes = total.saturating_sub(reused_bytes);
    let stats = RunStats {
        downloaded_bytes,
        reused_bytes,
        chunks_total: plan.len(),
        chunks_reused: reused_chunks,
        started_at,
        completed_at,
        elapsed_seconds: progress_started.elapsed().as_secs_f64(),
    };
    let metadata = build_metadata(target, opts, stats);
    write_json_atomic(&metadata_path, &metadata)?;
    shared.emit_phase(Phase::Done, total, plan.len(), true);

    Ok(DownloadReport {
        path: final_path,
        reused_existing: false,
        downloaded_bytes,
        reused_bytes,
        chunks_total: plan.len(),
        chunks_reused: reused_chunks,
        verification: report,
        metadata,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize as TestAtomicUsize;

    use crate::verify::to_hex;

    const REF_VERSION: &str = "27.3";
    const REF_BUILD: &str = "26C62";
    const REF_FILENAME: &str = "UniversalMac_27.3_26C62_Restore.ipsw";
    const REF_URL: &str = "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw";

    fn test_data(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8)
            .collect()
    }

    fn target_for(data: &[u8]) -> ResolvedTarget {
        use sha1::Sha1;
        use sha2::{Digest, Sha256};
        let mut h1 = Sha1::new();
        h1.update(data);
        let mut h2 = Sha256::new();
        h2.update(data);
        ResolvedTarget {
            version: REF_VERSION.into(),
            build: REF_BUILD.into(),
            filename: REF_FILENAME.into(),
            url: REF_URL.into(),
            size: data.len() as u64,
            sha1: to_hex(&h1.finalize()),
            sha256: to_hex(&h2.finalize()),
            sha1_source: "mesu:VirtualMac2,1".into(),
            sha256_source: "cdn-header".into(),
            etag: Some("\"etag-1\"".into()),
            last_modified: Some("Fri, 11 Dec 2026 15:59:38 GMT".into()),
            posting_date: Some("2026-12-14".into()),
            gdmf: None,
            probed_at: "2026-12-20T00:00:00Z".into(),
        }
    }

    #[derive(Default)]
    struct Faults {
        /// chunk index -> number of initial attempts that fail transiently.
        fail_transient: HashMap<usize, u32>,
        /// chunk index -> server returns a fatal error.
        fail_fatal: std::collections::HashSet<usize>,
        /// Write half the chunk before failing transiently (tests partial accounting).
        partial_before_fail: bool,
        /// Cancel after this many successful chunks.
        cancel_after_chunks: Option<usize>,
        /// Cancel token to trigger.
        cancel: Option<CancelToken>,
        /// Chunks that were requested (index, start, end).
        requested: Mutex<Vec<(usize, u64, u64)>>,
        attempts: Arc<Mutex<HashMap<usize, u32>>>,
        completed_fetches: TestAtomicUsize,
        piece_size: usize,
    }

    /// Fake source with chunks of varying size; identifies chunk index from the range list
    /// computed from the chunk size.
    struct RangedFake {
        data: Vec<u8>,
        chunk_size: usize,
        faults: Faults,
    }

    impl RangedFake {
        fn new(data: Vec<u8>, chunk_size: usize) -> Self {
            Self {
                data,
                chunk_size,
                faults: Faults {
                    piece_size: 777,
                    attempts: Arc::new(Mutex::new(HashMap::new())),
                    ..Faults::default()
                },
            }
        }

        fn index_for(&self, start: u64) -> usize {
            (start as usize) / self.chunk_size
        }
    }

    impl RangeSource for RangedFake {
        fn total_len(&self) -> u64 {
            self.data.len() as u64
        }

        fn fetch_range(
            &self,
            start: u64,
            end_inclusive: u64,
            out: &mut dyn Write,
            on_bytes: &mut dyn FnMut(usize),
        ) -> std::result::Result<(), FetchError> {
            let index = self.index_for(start);
            self.faults
                .requested
                .lock()
                .unwrap()
                .push((index, start, end_inclusive + 1));
            let attempt = {
                let mut attempts = self.faults.attempts.lock().unwrap();
                let entry = attempts.entry(index).or_insert(0);
                *entry += 1;
                *entry
            };
            if self.faults.fail_fatal.contains(&index) {
                return Err(FetchError::Fatal(format!("HTTP 404 (chunk {index})")));
            }
            let transient_left = self.faults.fail_transient.get(&index).copied().unwrap_or(0);
            if attempt <= transient_left {
                if self.faults.partial_before_fail {
                    let len = (end_inclusive - start + 1) as usize;
                    let half = (len / 2).max(1);
                    let piece = self.data[start as usize..start as usize + half].to_vec();
                    out.write_all(&piece)
                        .map_err(|e| FetchError::Fatal(e.to_string()))?;
                    on_bytes(piece.len());
                }
                return Err(FetchError::Retryable(format!(
                    "HTTP 503 (simulated stall, chunk {index}, attempt {attempt})"
                )));
            }
            let slice = &self.data[start as usize..=end_inclusive as usize];
            for piece in slice.chunks(self.faults.piece_size.max(1)) {
                out.write_all(piece)
                    .map_err(|e| FetchError::Fatal(format!("local write failed: {e}")))?;
                on_bytes(piece.len());
            }
            let completed = self.faults.completed_fetches.fetch_add(1, Ordering::SeqCst) + 1;
            if let (Some(limit), Some(token)) =
                (self.faults.cancel_after_chunks, &self.faults.cancel)
                && completed >= limit
            {
                token.cancel();
            }
            Ok(())
        }
    }

    fn fast_options(dir: &Path, chunk_size: u64, workers: usize) -> DownloadOptions {
        let mut opts = DownloadOptions::new(dir)
            .with_chunk_size(chunk_size)
            .with_workers(workers);
        opts.retry_base = Duration::from_millis(1);
        opts.retry_max = Duration::from_millis(4);
        opts.progress_interval = Duration::from_millis(1);
        opts
    }

    #[test]
    fn chunk_plan_boundaries() {
        let plan = plan_chunks(10, 4).unwrap();
        assert_eq!(
            plan,
            vec![
                Chunk {
                    index: 0,
                    start: 0,
                    end: 4
                },
                Chunk {
                    index: 1,
                    start: 4,
                    end: 8
                },
                Chunk {
                    index: 2,
                    start: 8,
                    end: 10
                },
            ]
        );
        assert_eq!(plan[2].len(), 2);
        assert_eq!(plan[1].range_header(), "bytes=4-7");
        assert!(plan_chunks(0, 4).unwrap().is_empty());
        assert!(plan_chunks(10, 0).is_err());
        let exact = plan_chunks(8, 4).unwrap();
        assert_eq!(exact.len(), 2);
        assert_eq!(exact[1].end, 8);
        // 64 MiB plan for the reference archive size (25,967,679,363 bytes) -> 387 chunks.
        assert_eq!(
            plan_chunks(25_967_679_363, DEFAULT_CHUNK_SIZE)
                .unwrap()
                .len(),
            387
        );
        assert!(plan_chunks(u64::MAX / 2, 1).is_err());
    }

    #[test]
    fn retry_delay_is_exponential_bounded_and_jittered() {
        let base = Duration::from_secs(2);
        let max = Duration::from_secs(30);
        let d1 = retry_delay(base, max, 1, 0);
        let d2 = retry_delay(base, max, 2, 0);
        let d3 = retry_delay(base, max, 3, 0);
        let d5 = retry_delay(base, max, 5, 0);
        let d20 = retry_delay(base, max, 20, 0);
        assert!(
            d1 >= Duration::from_secs(1) && d1 <= Duration::from_secs(2),
            "{d1:?}"
        );
        assert!(
            d2 >= Duration::from_secs(2) && d2 <= Duration::from_secs(4),
            "{d2:?}"
        );
        assert!(
            d3 >= Duration::from_secs(4) && d3 <= Duration::from_secs(8),
            "{d3:?}"
        );
        assert!(d5 <= max, "{d5:?}");
        assert!(d20 <= max, "{d20:?}");
        assert_eq!(retry_delay(Duration::ZERO, max, 1, 0), Duration::ZERO);
        // Different chunks get different jitter.
        let a = retry_delay(base, max, 4, 1);
        let b = retry_delay(base, max, 4, 2);
        assert_ne!(a, b);
    }

    #[test]
    fn downloads_in_chunks_and_writes_metadata() {
        let data = test_data(10_000);
        let target = target_for(&data);
        let dir = tempfile::tempdir().unwrap();
        let source = RangedFake::new(data.clone(), 1024);
        let seen: Arc<Mutex<Vec<Progress>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_cb = seen.clone();
        let opts = fast_options(dir.path(), 1024, 4).with_progress(move |p| {
            seen_cb.lock().unwrap().push(p.clone());
        });
        let report = download_ipsw(&source, &target, &opts).unwrap();
        let final_path = dir.path().join(REF_FILENAME);
        assert_eq!(report.path, final_path);
        assert!(report.verification.ok);
        assert!(!report.reused_existing);
        assert_eq!(report.downloaded_bytes, 10_000);
        assert_eq!(report.reused_bytes, 0);
        assert_eq!(report.chunks_total, 10);
        assert_eq!(report.chunks_reused, 0);
        assert_eq!(fs::read(&final_path).unwrap(), data);
        // No partial/chunk/state leftovers.
        assert!(!dir.path().join(format!("{REF_FILENAME}.part")).exists());
        assert!(!dir.path().join(format!("{REF_FILENAME}.chunks")).exists());
        assert!(!dir.path().join(STATE_FILE).exists());
        assert!(!dir.path().join(FAILED_METADATA_FILE).exists());
        // acquisition.json
        let meta: AcquisitionMetadata =
            serde_json::from_slice(&fs::read(dir.path().join(METADATA_FILE)).unwrap()).unwrap();
        assert_eq!(meta.status, "verified");
        assert_eq!(meta.version, "27.3");
        assert_eq!(meta.build, "26C62");
        assert_eq!(meta.url, REF_URL);
        assert_eq!(meta.size, 10_000);
        assert_eq!(meta.sha1, target.sha1);
        assert_eq!(meta.sha256, target.sha256);
        assert_eq!(meta.etag.as_deref(), Some("\"etag-1\""));
        assert_eq!(
            meta.last_modified.as_deref(),
            Some("Fri, 11 Dec 2026 15:59:38 GMT")
        );
        assert_eq!(meta.posting_date.as_deref(), Some("2026-12-14"));
        assert_eq!(meta.downloaded_bytes, 10_000);
        assert_eq!(meta.chunks_total, 10);
        assert_eq!(meta.members, None);
        assert_eq!(meta.schema_version, SCHEMA_VERSION);
        assert!(meta.tool.starts_with("macsandbox-acquire/"));
        assert!(meta.started_at.ends_with('Z'));
        assert!(meta.completed_at.ends_with('Z'));
        assert_eq!(report.metadata, meta);
        // Every chunk requested exactly once, in-bounds, covering the whole file.
        let mut requested = source.faults.requested.lock().unwrap().clone();
        requested.sort_by_key(|r| r.1);
        assert_eq!(requested.len(), 10);
        assert_eq!(requested[0], (0, 0, 1024));
        assert_eq!(requested[9], (9, 9216, 10_000));
        // Progress: phases observed, bytes monotonic within a phase, ends at Done.
        let events = seen.lock().unwrap().clone();
        assert!(events.iter().any(|p| p.phase == Phase::Downloading));
        assert!(events.iter().any(|p| p.phase == Phase::Verifying));
        let done = events.last().unwrap();
        assert_eq!(done.phase, Phase::Done);
        assert_eq!(done.bytes, 10_000);
        assert_eq!(done.chunks_done, 10);
        assert_eq!(done.chunks_total, 10);
        assert!((done.percent() - 100.0).abs() < f64::EPSILON);
        let mut last_verify = 0;
        for event in events.iter().filter(|p| p.phase == Phase::Verifying) {
            assert!(event.bytes >= last_verify);
            last_verify = event.bytes;
            assert!(event.bytes <= event.total_bytes);
        }
    }

    #[test]
    fn resumes_from_completed_chunks_and_skips_them() {
        let data = test_data(8_000);
        let target = target_for(&data);
        let dir = tempfile::tempdir().unwrap();
        let chunk_size = 1000u64;
        // First run: cancel after 3 chunks complete.
        let cancel = CancelToken::new();
        let mut source = RangedFake::new(data.clone(), chunk_size as usize);
        source.faults.cancel_after_chunks = Some(3);
        source.faults.cancel = Some(cancel.clone());
        let opts = fast_options(dir.path(), chunk_size, 1).with_cancel(cancel.clone());
        let err = download_ipsw(&source, &target, &opts).unwrap_err();
        assert!(matches!(err, AcquireError::Cancelled), "{err}");
        let final_path = dir.path().join(REF_FILENAME);
        assert!(
            !final_path.exists(),
            "cancelled download must not publish final name"
        );
        assert!(!dir.path().join(format!("{REF_FILENAME}.part")).exists());
        assert!(dir.path().join(STATE_FILE).is_file());
        let chunks_dir = dir.path().join(format!("{REF_FILENAME}.chunks"));
        let present: Vec<String> = fs::read_dir(&chunks_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(present.len(), 3, "{present:?}");
        // Also leave a stale partial chunk file to ensure it is discarded.
        fs::write(chunks_dir.join(chunk_tmp_name(5)), b"garbage").unwrap();
        fs::write(chunks_dir.join(chunk_bin_name(6)), b"truncated").unwrap();

        // Second run (fresh, uncancelled options): only missing chunks are fetched.
        let source2 = RangedFake::new(data.clone(), chunk_size as usize);
        let opts2 = fast_options(dir.path(), chunk_size, 2);
        let report = download_ipsw(&source2, &target, &opts2).unwrap();
        assert_eq!(report.chunks_total, 8);
        assert_eq!(report.chunks_reused, 3);
        assert_eq!(report.reused_bytes, 3000);
        assert_eq!(report.downloaded_bytes, 5000);
        let fetched: Vec<usize> = source2
            .faults
            .requested
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.0)
            .collect();
        for reused in [0, 1, 2] {
            assert!(
                !fetched.contains(&reused),
                "chunk {reused} should be skipped: {fetched:?}"
            );
        }
        for missing in 3..8 {
            assert!(
                fetched.contains(&missing),
                "chunk {missing} should be fetched: {fetched:?}"
            );
        }
        assert_eq!(fs::read(&final_path).unwrap(), data);
        assert!(report.verification.ok);
        assert_eq!(report.metadata.reused_bytes, 3000);
        assert_eq!(report.metadata.chunks_reused, 3);
        assert_eq!(report.metadata.downloaded_bytes, 5000);
        assert!(!dir.path().join(STATE_FILE).exists());
        assert!(!chunks_dir.exists());
    }

    #[test]
    fn retries_transient_failures_with_partial_writes() {
        let data = test_data(6_000);
        let target = target_for(&data);
        let dir = tempfile::tempdir().unwrap();
        let mut source = RangedFake::new(data.clone(), 1000);
        source.faults.fail_transient.insert(2, 3);
        source.faults.fail_transient.insert(4, 1);
        source.faults.partial_before_fail = true;
        let events: Arc<Mutex<Vec<Progress>>> = Arc::new(Mutex::new(Vec::new()));
        let events_cb = events.clone();
        let opts = fast_options(dir.path(), 1000, 3).with_progress(move |p| {
            events_cb.lock().unwrap().push(p.clone());
        });
        let report = download_ipsw(&source, &target, &opts).unwrap();
        assert!(report.verification.ok);
        assert_eq!(fs::read(dir.path().join(REF_FILENAME)).unwrap(), data);
        let attempts = source.faults.attempts.lock().unwrap().clone();
        assert_eq!(attempts.get(&2), Some(&4));
        assert_eq!(attempts.get(&4), Some(&2));
        assert_eq!(attempts.get(&0), Some(&1));
        // In-flight accounting must not leak: no progress event exceeds total bytes.
        for event in events.lock().unwrap().iter() {
            assert!(
                event.bytes <= event.total_bytes,
                "progress overflow: {event:?}"
            );
        }
        // Completed chunks are not fetched again.
        let requested = source.faults.requested.lock().unwrap();
        assert_eq!(requested.iter().filter(|r| r.0 == 2).count(), 4);
    }

    #[test]
    fn retry_exhaustion_keeps_completed_chunks_for_resume() {
        let data = test_data(4_000);
        let target = target_for(&data);
        let dir = tempfile::tempdir().unwrap();
        let mut source = RangedFake::new(data.clone(), 1000);
        source.faults.fail_transient.insert(1, 99);
        source.faults.partial_before_fail = true;
        let mut opts = fast_options(dir.path(), 1000, 1);
        opts.max_retries = 2;
        let err = download_ipsw(&source, &target, &opts).unwrap_err();
        assert!(matches!(err, AcquireError::RangeSource(_)), "{err}");
        assert!(err.to_string().contains("failed after 3 attempts"), "{err}");
        let attempts = source.faults.attempts.lock().unwrap().clone();
        assert_eq!(attempts.get(&1), Some(&3));
        // No final name, no .part, state kept, chunks dir holds completed chunks only.
        let final_path = dir.path().join(REF_FILENAME);
        assert!(!final_path.exists());
        assert!(!dir.path().join(format!("{REF_FILENAME}.part")).exists());
        assert!(dir.path().join(STATE_FILE).is_file());
        let chunks_dir = dir.path().join(format!("{REF_FILENAME}.chunks"));
        let names: Vec<String> = fs::read_dir(&chunks_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!names.iter().any(|n| n.ends_with(".tmp")));
        assert!(names.iter().all(|n| n.ends_with(".bin")));
        // Chunk 0 was processed first by the single worker and completed.
        assert!(names.contains(&chunk_bin_name(0)));
        // A healthy second run resumes and succeeds.
        let healthy = RangedFake::new(data.clone(), 1000);
        let report = download_ipsw(&healthy, &target, &opts).unwrap();
        assert!(report.verification.ok);
        assert_eq!(fs::read(&final_path).unwrap(), data);
        assert_eq!(report.chunks_reused, 1);
        assert_eq!(report.downloaded_bytes, 3000);
    }

    #[test]
    fn fatal_chunk_error_stops_workers() {
        let data = test_data(5_000);
        let target = target_for(&data);
        let dir = tempfile::tempdir().unwrap();
        let mut source = RangedFake::new(data, 1000);
        source.faults.fail_fatal.insert(0);
        let opts = fast_options(dir.path(), 1000, 2);
        let err = download_ipsw(&source, &target, &opts).unwrap_err();
        assert!(matches!(err, AcquireError::RangeSource(_)), "{err}");
        assert!(err.to_string().contains("HTTP 404"), "{err}");
        assert!(!dir.path().join(REF_FILENAME).exists());
        // Fatal errors are not retried.
        let attempts = source.faults.attempts.lock().unwrap().clone();
        assert_eq!(attempts.get(&0), Some(&1));
    }

    #[test]
    fn verification_mismatch_wipes_chunks_and_marks_failed() {
        let data = test_data(4_000);
        let mut target = target_for(&data);
        // Pin a wrong SHA-256 (as if the CDN header or pin disagreed with the bytes).
        target.sha256 = "0".repeat(64);
        let dir = tempfile::tempdir().unwrap();
        let source = RangedFake::new(data, 1000);
        let opts = fast_options(dir.path(), 1000, 2);
        let err = download_ipsw(&source, &target, &opts).unwrap_err();
        let AcquireError::Verification(report) = err else {
            panic!("expected verification error, got {err}");
        };
        assert!(!report.ok);
        assert_eq!(report.failures.len(), 1);
        assert!(report.failures[0].contains("SHA-256 mismatch"));
        let final_path = dir.path().join(REF_FILENAME);
        assert!(
            !final_path.exists(),
            "corrupt data must never appear under the final name"
        );
        assert!(!dir.path().join(format!("{REF_FILENAME}.part")).exists());
        assert!(!dir.path().join(format!("{REF_FILENAME}.chunks")).exists());
        assert!(!dir.path().join(STATE_FILE).exists());
        assert!(!dir.path().join(METADATA_FILE).exists());
        let failed: FailedMetadata =
            serde_json::from_slice(&fs::read(dir.path().join(FAILED_METADATA_FILE)).unwrap())
                .unwrap();
        assert_eq!(failed.status, "failed");
        assert_eq!(failed.filename, REF_FILENAME);
        assert_eq!(failed.version, "27.3");
        assert_eq!(
            failed.expected_sha256.as_deref(),
            Some("0".repeat(64).as_str())
        );
        assert_eq!(failed.actual_sha256, target_for(&test_data(4_000)).sha256);
        assert_eq!(failed.actual_size, 4000);
        assert_eq!(failed.failures, report.failures.clone());
        // A later successful run removes the stale failed marker.
        let good_target = target_for(&test_data(4_000));
        let source2 = RangedFake::new(test_data(4_000), 1000);
        download_ipsw(&source2, &good_target, &opts).unwrap();
        assert!(!dir.path().join(FAILED_METADATA_FILE).exists());
        assert!(dir.path().join(METADATA_FILE).is_file());
    }

    #[test]
    fn size_mismatch_is_also_a_verification_failure() {
        let data = test_data(2_000);
        let mut target = target_for(&data);
        target.size = 2_001; // source says 2000 -> config mismatch is caught earlier
        let dir = tempfile::tempdir().unwrap();
        let source = RangedFake::new(data, 1000);
        let opts = fast_options(dir.path(), 1000, 1);
        let err = download_ipsw(&source, &target, &opts).unwrap_err();
        assert!(matches!(err, AcquireError::Config(_)), "{err}");
    }

    #[test]
    fn existing_valid_archive_is_reused_without_fetching() {
        let data = test_data(3_000);
        let target = target_for(&data);
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(REF_FILENAME), &data).unwrap();
        let source = RangedFake::new(data.clone(), 1000);
        let opts = fast_options(dir.path(), 1000, 2);
        let report = download_ipsw(&source, &target, &opts).unwrap();
        assert!(report.reused_existing);
        assert_eq!(report.reused_bytes, 3_000);
        assert_eq!(report.downloaded_bytes, 0);
        assert_eq!(report.chunks_reused, report.chunks_total);
        assert!(source.faults.requested.lock().unwrap().is_empty());
        assert!(report.verification.ok);
        assert_eq!(report.metadata.status, "verified");
        assert!(dir.path().join(METADATA_FILE).is_file());
    }

    #[test]
    fn existing_invalid_archive_is_not_overwritten() {
        let data = test_data(3_000);
        let target = target_for(&data);
        let dir = tempfile::tempdir().unwrap();
        let final_path = dir.path().join(REF_FILENAME);
        fs::write(&final_path, b"not the real archive").unwrap();
        let source = RangedFake::new(data, 1000);
        let opts = fast_options(dir.path(), 1000, 2);
        let err = download_ipsw(&source, &target, &opts).unwrap_err();
        assert!(matches!(err, AcquireError::ExistingFileInvalid(_)), "{err}");
        assert_eq!(fs::read(&final_path).unwrap(), b"not the real archive");
        assert!(source.faults.requested.lock().unwrap().is_empty());
        assert!(!dir.path().join(METADATA_FILE).exists());
    }

    #[test]
    fn changed_remote_pin_discards_old_chunks() {
        let data = test_data(4_000);
        let target = target_for(&data);
        let dir = tempfile::tempdir().unwrap();
        let chunks_dir = dir.path().join(format!("{REF_FILENAME}.chunks"));
        fs::create_dir_all(&chunks_dir).unwrap();
        // Old chunk files with right sizes for the OLD plan, but the state says a different ETag.
        fs::write(chunks_dir.join(chunk_bin_name(0)), &data[..1000]).unwrap();
        let old_state = DownloadState {
            schema_version: SCHEMA_VERSION,
            filename: REF_FILENAME.into(),
            url: REF_URL.into(),
            size: 4000,
            chunk_size: 1000,
            etag: Some("\"old-etag\"".into()),
            last_modified: Some("Fri, 11 Dec 2026 15:59:38 GMT".into()),
            created_at: "2026-12-01T00:00:00Z".into(),
        };
        fs::write(
            dir.path().join(STATE_FILE),
            serde_json::to_vec(&old_state).unwrap(),
        )
        .unwrap();
        let source = RangedFake::new(data.clone(), 1000);
        let opts = fast_options(dir.path(), 1000, 1);
        let report = download_ipsw(&source, &target, &opts).unwrap();
        assert_eq!(report.chunks_reused, 0);
        assert_eq!(report.downloaded_bytes, 4000);
        assert!(report.verification.ok);
        assert_eq!(fs::read(dir.path().join(REF_FILENAME)).unwrap(), data);
    }

    #[test]
    fn changed_chunk_size_invalidates_old_chunks() {
        let data = test_data(4_000);
        let target = target_for(&data);
        let dir = tempfile::tempdir().unwrap();
        let chunks_dir = dir.path().join(format!("{REF_FILENAME}.chunks"));
        fs::create_dir_all(&chunks_dir).unwrap();
        fs::write(chunks_dir.join(chunk_bin_name(0)), &data[..1000]).unwrap();
        let old_state = DownloadState {
            schema_version: SCHEMA_VERSION,
            filename: REF_FILENAME.into(),
            url: REF_URL.into(),
            size: 4000,
            chunk_size: 500, // different from the new run's 1000
            etag: Some("\"etag-1\"".into()),
            last_modified: Some("Fri, 11 Dec 2026 15:59:38 GMT".into()),
            created_at: "2026-12-01T00:00:00Z".into(),
        };
        fs::write(
            dir.path().join(STATE_FILE),
            serde_json::to_vec(&old_state).unwrap(),
        )
        .unwrap();
        let source = RangedFake::new(data.clone(), 1000);
        let opts = fast_options(dir.path(), 1000, 2);
        let report = download_ipsw(&source, &target, &opts).unwrap();
        assert_eq!(report.chunks_reused, 0);
        assert!(report.verification.ok);
    }

    #[test]
    fn invalid_options_are_rejected() {
        let data = test_data(100);
        let target = target_for(&data);
        let dir = tempfile::tempdir().unwrap();
        let source = RangedFake::new(data, 50);
        let err = download_ipsw(&source, &target, &fast_options(dir.path(), 50, 0)).unwrap_err();
        assert!(matches!(err, AcquireError::Config(_)));
        let err = download_ipsw(&source, &target, &fast_options(dir.path(), 0, 2)).unwrap_err();
        assert!(matches!(err, AcquireError::Config(_)));
        let mut opts = fast_options(dir.path(), 50, 65);
        opts.chunk_size = 50;
        let err = download_ipsw(&source, &target, &opts).unwrap_err();
        assert!(matches!(err, AcquireError::Config(_)));
        let mut opts = fast_options(dir.path(), 50, 1);
        opts.max_retries = 5000;
        let err = download_ipsw(&source, &target, &opts).unwrap_err();
        assert!(matches!(err, AcquireError::Config(_)));
    }

    #[test]
    fn pre_cancelled_token_returns_cancelled_without_fetching() {
        let data = test_data(1_000);
        let target = target_for(&data);
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancelToken::new();
        cancel.cancel();
        let source = RangedFake::new(data, 500);
        let opts = fast_options(dir.path(), 500, 2).with_cancel(cancel);
        let err = download_ipsw(&source, &target, &opts).unwrap_err();
        assert!(matches!(err, AcquireError::Cancelled));
        assert!(source.faults.requested.lock().unwrap().is_empty());
        assert!(!dir.path().join(REF_FILENAME).exists());
    }

    #[test]
    fn cancel_during_retry_backoff_is_prompt() {
        let data = test_data(1_000);
        let target = target_for(&data);
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancelToken::new();
        let mut source = RangedFake::new(data, 1000);
        source.faults.fail_transient.insert(0, 10);
        let mut opts = fast_options(dir.path(), 1000, 1).with_cancel(cancel.clone());
        // Long backoff; cancel from another thread after a short delay.
        opts.retry_base = Duration::from_secs(10);
        opts.retry_max = Duration::from_secs(10);
        let c = cancel.clone();
        let attempts = source.faults.attempts.clone();
        let started = Instant::now();
        let canceller = std::thread::spawn(move || {
            // Wait until the first attempt has actually failed and the worker is in backoff.
            let wait_start = Instant::now();
            while wait_start.elapsed() < Duration::from_secs(5) {
                if attempts.lock().unwrap().get(&0).copied().unwrap_or(0) >= 1 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            c.cancel();
        });
        let err = download_ipsw(&source, &target, &opts).unwrap_err();
        canceller.join().unwrap();
        assert!(matches!(err, AcquireError::Cancelled), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "cancel took {:?}",
            started.elapsed()
        );
        assert!(!dir.path().join(REF_FILENAME).exists());
        assert!(dir.path().join(STATE_FILE).is_file());
        assert_eq!(source.faults.attempts.lock().unwrap().get(&0), Some(&1));
    }

    #[test]
    fn members_info_is_recorded_in_metadata() {
        use crate::members::{MembersInfo, UserlandMember};
        let data = test_data(2_000);
        let target = target_for(&data);
        let dir = tempfile::tempdir().unwrap();
        let members = MembersInfo {
            resolved: true,
            identity: Some("vma2macosap / Customer Erase Install (IPSW)".into()),
            members: vec![UserlandMember {
                component: "OS".into(),
                path: "141-78788-086.dmg.aea".into(),
                sha384: None,
                method: Some(0),
                packed_size: Some(11_274_289_152),
                uncompressed_size: Some(11_274_289_152),
            }],
            error: None,
        };
        let source = RangedFake::new(data, 1_000);
        let opts = fast_options(dir.path(), 1_000, 2).with_members(Some(members.clone()));
        let report = download_ipsw(&source, &target, &opts).unwrap();
        assert_eq!(report.metadata.members, Some(members));
        let meta: AcquisitionMetadata =
            serde_json::from_slice(&fs::read(dir.path().join(METADATA_FILE)).unwrap()).unwrap();
        assert_eq!(
            meta.members.unwrap().members[0].path,
            "141-78788-086.dmg.aea"
        );
    }

    #[test]
    fn percent_and_fraction_clamp() {
        let p = Progress {
            phase: Phase::Downloading,
            bytes: 150,
            total_bytes: 100,
            chunks_done: 1,
            chunks_total: 2,
            chunks_reused: 0,
            speed_bps: 0.0,
            elapsed: Duration::ZERO,
            eta_secs: None,
        };
        assert_eq!(p.percent(), 100.0);
        let zero = Progress {
            bytes: 0,
            total_bytes: 0,
            ..p
        };
        assert_eq!(zero.fraction(), 1.0);
    }
}
