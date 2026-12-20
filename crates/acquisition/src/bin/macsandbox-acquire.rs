//! `macsandbox-acquire`: preflight, download, verify, and consent CLI.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use macsandbox_acquisition::download::{MAX_WORKERS, METADATA_FILE, ProgressCallback};
use macsandbox_acquisition::members::{MembersInfo, inspect_remote_members};
use macsandbox_acquisition::verify::{ExpectedDigests, evaluate, hash_file};
use macsandbox_acquisition::{
    AcquireError, CONSENT_NOTICE, CancelToken, DownloadOptions, HttpClient, HttpRangeReader,
    HttpRangeSource, LICENSE_URL, Phase, Progress, ResolvedTarget, Result, consent, download_ipsw,
    resolve_from_url, resolve_latest,
};

/// Timeout for ranged reads used by member inspection (tail, central directory, BuildManifest).
const MEMBERS_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Parser)]
#[command(
    name = "macsandbox-acquire",
    version,
    about = "Discover, download, and verify arm64 macOS 27 IPSW images directly from Apple",
    long_about = "macsandbox-acquire talks to Apple's public catalogs and CDN only. It never bundles or redistributes macOS. Apple's Software License Agreement limits macOS to Apple-branded hardware."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Query Apple's catalogs and the CDN without downloading the IPSW
    Preflight(PreflightArgs),
    /// Download and verify the latest macOS 27 IPSW (or an explicit --from URL)
    Download(DownloadArgs),
    /// Verify a local file against expected size and/or SHA-1/SHA-256
    Verify(VerifyArgs),
    /// Show or record Apple license consent beside a download directory
    Consent(ConsentArgs),
}

#[derive(Args)]
struct PinArgs {
    /// Use an explicit IPSW URL (must be https://updates.cdn-apple.com/.../UniversalMac_<version>_<build>_Restore.ipsw)
    #[arg(long, value_name = "URL")]
    from: Option<String>,
    /// Expected SHA-1 (required for --from URLs that are not in Apple's current catalog)
    #[arg(long, value_name = "HEX")]
    sha1: Option<String>,
    /// Expected SHA-256 (defaults to the CDN's x-amz-meta-digest-sha256 header)
    #[arg(long, value_name = "HEX")]
    sha256: Option<String>,
}

#[derive(Args)]
struct PreflightArgs {
    #[command(flatten)]
    pin: PinArgs,
    /// Print a machine-readable JSON document
    #[arg(long)]
    json: bool,
    /// Skip ZIP central-directory / BuildManifest member inspection
    #[arg(long)]
    no_members: bool,
}

#[derive(Args)]
struct DownloadArgs {
    /// Destination directory for the IPSW, chunks, consent.json, and acquisition.json
    #[arg(long, value_name = "DIR")]
    dir: PathBuf,
    #[command(flatten)]
    pin: PinArgs,
    /// Parallel chunk workers (1-64)
    #[arg(long, default_value_t = 8)]
    workers: usize,
    /// Chunk size in MiB (HTTP Range request size)
    #[arg(long, default_value_t = 64)]
    chunk_size_mib: u64,
    /// Hard timeout per chunk request in seconds
    #[arg(long, default_value_t = 180)]
    chunk_timeout_secs: u64,
    /// Retries per chunk after the first failed attempt, with exponential backoff
    #[arg(long, default_value_t = 8)]
    retries: u32,
    /// Record that you have read and accept Apple's Software License Agreement for this target
    #[arg(long)]
    accept_license: bool,
    /// Skip ZIP central-directory / BuildManifest member inspection
    #[arg(long)]
    no_members: bool,
    /// Do not print progress updates
    #[arg(long)]
    quiet: bool,
    /// Print a machine-readable JSON summary at the end
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct VerifyArgs {
    /// File to hash and check
    file: PathBuf,
    /// Expected SHA-1 (40 hex characters)
    #[arg(long)]
    sha1: Option<String>,
    /// Expected SHA-256 (64 hex characters)
    #[arg(long)]
    sha256: Option<String>,
    /// Expected size in bytes
    #[arg(long)]
    size: Option<u64>,
    /// Print a machine-readable JSON report
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ConsentArgs {
    #[command(subcommand)]
    command: ConsentCommand,
}

#[derive(Subcommand)]
enum ConsentCommand {
    /// Print the consent record in a directory, if any
    Show {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Record acceptance of Apple's license for a target version/build
    Accept {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long)]
        build: Option<String>,
    },
    /// Record that the license was declined
    Decline {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long)]
        build: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Preflight(args) => run_preflight(args),
        Command::Download(args) => run_download(args),
        Command::Verify(args) => run_verify(args),
        Command::Consent(args) => run_consent(args),
    }
}

fn resolve_target(client: &HttpClient, pin: &PinArgs) -> Result<ResolvedTarget> {
    match &pin.from {
        Some(url) => resolve_from_url(client, url, pin.sha1.as_deref(), pin.sha256.as_deref()),
        None => {
            if pin.sha1.is_some() || pin.sha256.is_some() {
                return Err(AcquireError::Config(
                    "--sha1/--sha256 pins are only valid together with --from URL".into(),
                ));
            }
            resolve_latest(client)
        }
    }
}

fn inspect_members(client: &HttpClient, target: &ResolvedTarget) -> MembersInfo {
    let reader = HttpRangeReader::new(client, &target.url, target.size, MEMBERS_TIMEOUT);
    inspect_remote_members(&reader)
}

fn run_preflight(args: PreflightArgs) -> Result<()> {
    let client = HttpClient::new();
    let target = resolve_target(&client, &args.pin)?;
    let members = if args.no_members {
        None
    } else {
        Some(inspect_members(&client, &target))
    };

    if args.json {
        let doc = serde_json::json!({
            "notice": CONSENT_NOTICE,
            "license_url": LICENSE_URL,
            "target": target,
            "members": members,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc)
                .map_err(|e| AcquireError::Internal(e.to_string()))?
        );
    } else {
        print_preflight_text(&target, members.as_ref(), args.no_members);
    }
    Ok(())
}

fn print_preflight_text(target: &ResolvedTarget, members: Option<&MembersInfo>, skipped: bool) {
    println!("notice: {CONSENT_NOTICE}");
    println!("license: {LICENSE_URL}");
    match &target.posting_date {
        Some(date) => println!(
            "release: macOS {} (build {}, posted {date})",
            target.version, target.build
        ),
        None => println!("release: macOS {} (build {})", target.version, target.build),
    }
    println!("filename: {}", target.filename);
    println!("url: {}", target.url);
    println!("size: {}", format_size(target.size));
    println!("sha1: {} (source: {})", target.sha1, target.sha1_source);
    println!(
        "sha256: {} (source: {})",
        target.sha256, target.sha256_source
    );
    if let Some(etag) = &target.etag {
        println!("etag: {etag}");
    }
    if let Some(last_modified) = &target.last_modified {
        println!("last-modified: {last_modified}");
    }
    println!("probed-at: {}", target.probed_at);
    match members {
        None if skipped => println!("members: skipped (--no-members)"),
        None => {}
        Some(info) if info.resolved => {
            println!(
                "members: identity {}",
                info.identity.as_deref().unwrap_or("(unknown)")
            );
            for member in &info.members {
                let method = match member.method {
                    Some(0) => "stored".to_string(),
                    Some(8) => "deflated".to_string(),
                    Some(other) => format!("method {other}"),
                    None => "not in archive".to_string(),
                };
                let packed = member
                    .packed_size
                    .map(|n| format!("{n} bytes"))
                    .unwrap_or_else(|| "?".to_string());
                let uncompressed = member
                    .uncompressed_size
                    .map(|n| format!("{n} bytes"))
                    .unwrap_or_else(|| "?".to_string());
                let digest = member
                    .sha384
                    .as_deref()
                    .map(|d| format!("  sha384={d}"))
                    .unwrap_or_default();
                println!(
                    "  {:<18} {:<28} {:<10} packed={packed} uncompressed={uncompressed}{digest}",
                    member.component, member.path, method
                );
            }
        }
        Some(info) => println!(
            "members: unavailable ({})",
            info.error.as_deref().unwrap_or("unknown error")
        ),
    }
}

fn run_download(args: DownloadArgs) -> Result<()> {
    // Validate limits before touching consent or the network.
    if args.workers == 0 || args.workers > MAX_WORKERS {
        return Err(AcquireError::Config(format!(
            "--workers must be between 1 and {MAX_WORKERS}, got {}",
            args.workers
        )));
    }
    if args.chunk_size_mib == 0 || args.chunk_size_mib > 1024 {
        return Err(AcquireError::Config(format!(
            "--chunk-size-mib must be between 1 and 1024, got {}",
            args.chunk_size_mib
        )));
    }
    if args.chunk_timeout_secs == 0 || args.chunk_timeout_secs > 3600 {
        return Err(AcquireError::Config(format!(
            "--chunk-timeout-secs must be between 1 and 3600, got {}",
            args.chunk_timeout_secs
        )));
    }
    if args.retries > 100 {
        return Err(AcquireError::Config(format!(
            "--retries must be at most 100, got {}",
            args.retries
        )));
    }

    eprintln!("notice: {CONSENT_NOTICE}");
    eprintln!("license: {LICENSE_URL}");

    let client = HttpClient::new();
    let target = resolve_target(&client, &args.pin)?;

    // Explicit, recorded consent is required before any IPSW bytes are fetched.
    if !consent::has_valid_consent(&args.dir, &target.version, Some(&target.build))? {
        if args.accept_license {
            let record = consent::record_consent(&args.dir, &target.version, Some(&target.build))?;
            eprintln!(
                "consent: recorded acceptance of Apple's license for macOS {} ({}) at {} in {}",
                record.version,
                record.build.as_deref().unwrap_or("unknown build"),
                record.timestamp,
                consent::consent_path(&args.dir).display()
            );
        } else {
            return Err(AcquireError::Config(format!(
                "Apple's license has not been accepted for macOS {} ({}). {CONSENT_NOTICE}. \
                 Read the license at {LICENSE_URL}, then re-run with --accept-license to record consent in {}.",
                target.version,
                target.build,
                consent::consent_path(&args.dir).display()
            )));
        }
    }

    let members = if args.no_members {
        None
    } else {
        Some(inspect_members(&client, &target))
    };

    let chunk_size = args.chunk_size_mib * 1024 * 1024;
    let source = HttpRangeSource::new(
        client.clone(),
        target.url.clone(),
        target.size,
        target.etag.clone(),
        Duration::from_secs(args.chunk_timeout_secs),
    );

    let printer = Arc::new(Mutex::new(ProgressPrinter::new(args.quiet)));
    let mut opts = DownloadOptions::new(&args.dir)
        .with_workers(args.workers)
        .with_chunk_size(chunk_size)
        .with_members(members)
        .with_cancel(CancelToken::new());
    opts.max_retries = args.retries;
    if !args.quiet {
        let printer_cb = printer.clone();
        let callback: ProgressCallback = Arc::new(move |progress: &Progress| {
            if let Ok(mut guard) = printer_cb.lock() {
                guard.on_progress(progress);
            }
        });
        opts = opts.with_progress_callback(callback);
    }

    eprintln!(
        "downloading macOS {} ({}) from {} into {} ({} workers, {} MiB chunks)",
        target.version,
        target.build,
        target.url,
        args.dir.display(),
        args.workers,
        args.chunk_size_mib
    );
    let result = download_ipsw(&source, &target, &opts);
    if let Ok(mut guard) = printer.lock() {
        guard.finish_line();
    }
    let report = result?;

    if args.json {
        let doc = serde_json::json!({
            "notice": CONSENT_NOTICE,
            "path": report.path,
            "reused_existing": report.reused_existing,
            "chunks_total": report.chunks_total,
            "chunks_reused": report.chunks_reused,
            "metadata": report.metadata,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc)
                .map_err(|e| AcquireError::Internal(e.to_string()))?
        );
    } else {
        println!("verified: {}", report.path.display());
        println!("release: macOS {} ({})", target.version, target.build);
        println!("size: {}", format_size(target.size));
        println!("sha1: {}", report.verification.sha1);
        println!("sha256: {}", report.verification.sha256);
        if report.reused_existing {
            println!("archive was already present and verified; nothing downloaded");
        } else {
            println!(
                "downloaded {} this run, reused {} from completed chunks ({} of {} chunks reused, {:.1}s)",
                format_size(report.downloaded_bytes),
                format_size(report.reused_bytes),
                report.chunks_reused,
                report.chunks_total,
                report.metadata.elapsed_seconds
            );
        }
        println!("metadata: {}", args.dir.join(METADATA_FILE).display());
    }
    Ok(())
}

fn run_verify(args: VerifyArgs) -> Result<()> {
    if args.sha1.is_none() && args.sha256.is_none() && args.size.is_none() {
        return Err(AcquireError::Config(
            "verify needs at least one of --sha1, --sha256, or --size".into(),
        ));
    }
    let expected = ExpectedDigests::new(args.size, args.sha1.as_deref(), args.sha256.as_deref())?;
    let actual = hash_file(&args.file)?;
    let report = evaluate(Some(&args.file), &actual, &expected);
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|e| AcquireError::Internal(e.to_string()))?
        );
    } else {
        println!("file: {}", args.file.display());
        println!("size: {} bytes", report.size);
        println!("sha1: {}", report.sha1);
        println!("sha256: {}", report.sha256);
        if report.ok {
            println!("result: OK (all expected values matched)");
        } else {
            println!("result: FAILED");
            for failure in &report.failures {
                println!("  - {failure}");
            }
        }
    }
    if report.ok {
        Ok(())
    } else {
        Err(AcquireError::Verification(Box::new(report)))
    }
}

fn run_consent(args: ConsentArgs) -> Result<()> {
    match args.command {
        ConsentCommand::Show { dir } => match consent::load_consent(&dir)? {
            Some(record) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&record)
                        .map_err(|e| AcquireError::Internal(e.to_string()))?
                );
            }
            None => println!(
                "no consent recorded in {} (run `consent accept --dir <DIR> --version <VERSION>`)",
                dir.display()
            ),
        },
        ConsentCommand::Accept {
            dir,
            version,
            build,
        } => {
            let record = consent::record_consent(&dir, &version, build.as_deref())?;
            println!(
                "recorded acceptance of Apple's license for macOS {} ({}) at {} in {}",
                record.version,
                record.build.as_deref().unwrap_or("unknown build"),
                record.timestamp,
                consent::consent_path(&dir).display()
            );
            println!("notice: {CONSENT_NOTICE}");
        }
        ConsentCommand::Decline {
            dir,
            version,
            build,
        } => {
            let record = consent::record_declined(&dir, &version, build.as_deref())?;
            println!(
                "recorded decline for macOS {} ({}) at {} in {}",
                record.version,
                record.build.as_deref().unwrap_or("unknown build"),
                record.timestamp,
                consent::consent_path(&dir).display()
            );
        }
    }
    Ok(())
}

fn format_size(bytes: u64) -> String {
    let mut digits = bytes.to_string();
    let mut grouped = String::new();
    while digits.len() > 3 {
        let split = digits.len() - 3;
        grouped = format!(",{}{}", &digits[split..], grouped);
        digits.truncate(split);
    }
    grouped = format!("{digits}{grouped}");
    let gib = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    format!("{grouped} bytes ({gib:.2} GiB)")
}

fn format_duration(seconds: f64) -> String {
    if !seconds.is_finite() || seconds < 0.0 {
        return "?".to_string();
    }
    let total = seconds.round() as u64;
    let hours = total / 3600;
    let minutes = (total % 3600) / 60;
    let secs = total % 60;
    if hours > 0 {
        format!("{hours}h{minutes:02}m{secs:02}s")
    } else if minutes > 0 {
        format!("{minutes}m{secs:02}s")
    } else {
        format!("{secs}s")
    }
}

fn progress_line(progress: &Progress) -> String {
    let phase = match progress.phase {
        Phase::Downloading => "downloading",
        Phase::Verifying => "verifying  ",
        Phase::Done => "done       ",
    };
    let gib = 1024.0 * 1024.0 * 1024.0;
    let mut line = format!(
        "[{phase}] {:5.1}%  {:.2}/{total:.2} GiB  {:.1} MiB/s",
        progress.percent(),
        progress.bytes as f64 / gib,
        progress.speed_bps / (1024.0 * 1024.0),
        total = progress.total_bytes as f64 / gib,
    );
    if progress.phase == Phase::Downloading {
        line.push_str(&format!(
            "  chunks {}/{}",
            progress.chunks_done, progress.chunks_total
        ));
        if progress.chunks_reused > 0 {
            line.push_str(&format!(" (+{} reused)", progress.chunks_reused));
        }
    }
    if let Some(eta) = progress.eta_secs
        && progress.phase != Phase::Done
    {
        line.push_str(&format!("  ETA {}", format_duration(eta)));
    }
    line
}

struct ProgressPrinter {
    quiet: bool,
    tty: bool,
    last_phase: Option<Phase>,
    dirty: bool,
}

impl ProgressPrinter {
    fn new(quiet: bool) -> Self {
        Self {
            quiet,
            tty: std::io::stderr().is_terminal(),
            last_phase: None,
            dirty: false,
        }
    }

    fn on_progress(&mut self, progress: &Progress) {
        if self.quiet {
            return;
        }
        let line = progress_line(progress);
        let phase_changed = self.last_phase != Some(progress.phase);
        let mut stderr = std::io::stderr().lock();
        if self.tty {
            if phase_changed && self.dirty {
                let _ = writeln!(stderr);
            }
            let _ = write!(stderr, "\r{line}\x1b[K");
            let _ = stderr.flush();
            self.dirty = true;
        } else if phase_changed || progress.phase == Phase::Done {
            let _ = writeln!(stderr, "{line}");
        }
        self.last_phase = Some(progress.phase);
    }

    fn finish_line(&mut self) {
        if self.quiet || !self.tty || !self.dirty {
            return;
        }
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr);
        let _ = stderr.flush();
        self.dirty = false;
    }
}
