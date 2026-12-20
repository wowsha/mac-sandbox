//! `macsandbox-unpack` command line tool.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use macsandbox_unpack::{
    DiskImage, ExtractOptions, ExtractStats, ManifestRecord, OpenOptions, UnpackError,
    VolumeSummary, compile_pattern, matches_scope, normalize_prefix,
};

#[derive(Parser, Debug)]
#[command(
    name = "macsandbox-unpack",
    version,
    about = "Inspect and extract decrypted macOS APFS disk images (UDIF .dmg or raw APFS container)"
)]
struct Cli {
    /// Skip UDIF CRC-32 verification when opening a DMG (faster, unverified)
    #[arg(long, global = true)]
    no_verify: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Show UDIF partitions and APFS volumes
    Info(InfoArgs),
    /// List files in an APFS volume
    List(ListArgs),
    /// Extract files from an APFS volume to a host directory
    Extract(ExtractArgs),
}

#[derive(Args, Debug)]
struct InfoArgs {
    /// Decrypted UDIF .dmg or raw APFS container image
    image: PathBuf,
}

#[derive(Args, Debug)]
struct ListArgs {
    /// Decrypted UDIF .dmg or raw APFS container image
    image: PathBuf,
    /// Only list entries at or below this volume path (e.g. /bin)
    #[arg(long)]
    prefix: Option<String>,
    /// Maximum number of entries to print (applied after --prefix and --pattern)
    #[arg(long)]
    limit: Option<usize>,
    /// APFS volume to use: role (system, data, ...), role number, or volume name
    #[arg(long)]
    volume: Option<String>,
    /// Only list paths matching this regex, matched against the absolute APFS path (e.g. ^/bin/)
    #[arg(long)]
    pattern: Option<String>,
    /// Print entry counts and total bytes to stderr
    #[arg(long)]
    stats: bool,
}

#[derive(Args, Debug)]
struct ExtractArgs {
    /// Decrypted UDIF .dmg or raw APFS container image
    image: PathBuf,
    /// Output directory (created if missing; the manifest is written at its root)
    #[arg(long)]
    out: PathBuf,
    /// Only extract entries at or below this volume path (e.g. /bin/ls)
    #[arg(long)]
    prefix: Option<String>,
    /// Only extract paths matching this regex, matched against the absolute APFS path (e.g. ^/bin/)
    #[arg(long)]
    pattern: Option<String>,
    /// APFS volume to use: role (system, data, ...), role number, or volume name
    #[arg(long)]
    volume: Option<String>,
    /// Print extraction statistics to stdout
    #[arg(long)]
    stats: bool,
    /// Record non-compression extended-attribute names in the manifest (values are not extracted)
    #[arg(long)]
    xattrs: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let verify = !cli.no_verify;
    let result = match &cli.command {
        Commands::Info(args) => cmd_info(&args.image, verify),
        Commands::List(args) => cmd_list(args, verify),
        Commands::Extract(args) => cmd_extract(args, verify),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

fn describe_volume(volume: &VolumeSummary) -> String {
    match (&volume.details_error, &volume.open_error) {
        (Some(err), _) => format!("  #{} <unreadable volume superblock: {err}>", volume.index),
        (None, open_error) => {
            let mut line = format!(
                "  #{} name={:?} role={} ({:#x}) sealed={} encrypted={} uuid={}",
                volume.index,
                volume.name,
                volume.role_name,
                volume.role,
                volume.sealed,
                volume.encrypted,
                volume.uuid,
            );
            if let (Some(files), Some(dirs), Some(symlinks)) = (
                volume.num_files,
                volume.num_directories,
                volume.num_symlinks,
            ) {
                line.push_str(&format!(
                    " block_size={} files={} dirs={} symlinks={}",
                    volume.block_size.unwrap_or(0),
                    files,
                    dirs,
                    symlinks
                ));
            }
            if let Some(err) = open_error {
                line.push_str(&format!(" open_error={err:?}"));
            }
            line
        }
    }
}

fn cmd_info(image_path: &Path, verify: bool) -> Result<bool, UnpackError> {
    let image = DiskImage::open_with_options(
        image_path,
        OpenOptions {
            verify_checksums: verify,
        },
    )?;
    println!("Image: {}", image.path().display());
    println!("Format: {}", image.format());
    println!(
        "File size: {} bytes ({})",
        image.file_len(),
        human_bytes(image.file_len())
    );
    match image.dmg_info() {
        Some(dmg) => {
            println!("UDIF version: {}", dmg.version);
            println!(
                "UDIF sectors: {} ({})",
                dmg.sector_count,
                human_bytes(dmg.sector_count.saturating_mul(512))
            );
            println!("Data fork length: {} bytes", dmg.data_fork_length);
            println!(
                "CRC-32 checksums: {}",
                if dmg.checksums_verified {
                    "verified"
                } else {
                    "skipped (--no-verify)"
                }
            );
            println!("Partitions ({}):", dmg.partitions.len());
            for partition in &dmg.partitions {
                let types = partition
                    .block_types
                    .iter()
                    .map(|(name, count)| format!("{name} x{count}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                println!(
                    "  {}[id {}] {:?} first_sector={} sectors={} size={} ({}) compressed={} chunks={} [{}]",
                    if partition.is_apfs { "* " } else { "  " },
                    partition.id,
                    partition.name,
                    partition.first_sector,
                    partition.sectors,
                    partition.size,
                    human_bytes(partition.size),
                    partition.compressed_size,
                    partition.chunks,
                    types
                );
            }
            println!(
                "APFS partition: [id {}] {:?}",
                dmg.apfs_partition_id, dmg.apfs_partition_name
            );
        }
        None => {
            println!("APFS container: raw image starting at offset 0 (no UDIF wrapper)");
        }
    }

    let volumes = image.volumes()?;
    println!("APFS volumes ({}):", volumes.len());
    for volume in &volumes {
        println!("{}", describe_volume(volume));
    }
    Ok(true)
}

fn cmd_list(args: &ListArgs, verify: bool) -> Result<bool, UnpackError> {
    let pattern = compile_pattern(args.pattern.as_deref())?;
    let prefix = normalize_prefix(args.prefix.as_deref().unwrap_or(""))?;
    let image = DiskImage::open_with_options(
        &args.image,
        OpenOptions {
            verify_checksums: verify,
        },
    )?;
    let mut volume = image.open_volume(args.volume.as_deref())?;
    // With a pattern, walk the whole prefix first so --limit counts matches.
    let walk_limit = if pattern.is_some() { None } else { args.limit };
    let outcome = volume.walk(&prefix, walk_limit)?;

    let mut entries = 0u64;
    let mut files = 0u64;
    let mut dirs = 0u64;
    let mut symlinks = 0u64;
    let mut bytes = 0u64;
    let mut truncated = outcome.truncated;
    for entry in &outcome.entries {
        if !matches_scope(&entry.path, &prefix, pattern.as_ref()) {
            continue;
        }
        if let Some(limit) = args.limit
            && entries >= limit as u64
        {
            truncated = true;
            break;
        }
        println!(
            "{}\t{}\t{}",
            ManifestRecord::kind_name(entry.kind),
            entry.size,
            entry.path
        );
        entries += 1;
        bytes = bytes.saturating_add(entry.size);
        match entry.kind {
            apfs::EntryKind::File => files += 1,
            apfs::EntryKind::Directory => dirs += 1,
            apfs::EntryKind::Symlink => symlinks += 1,
        }
    }

    for error in &outcome.errors {
        eprintln!("warning: {}: {}", error.path, error.message);
    }
    if args.stats {
        eprintln!(
            "list stats: entries={entries} files={files} dirs={dirs} symlinks={symlinks} bytes={bytes} walk_errors={} truncated={truncated}",
            outcome.errors.len()
        );
    }
    Ok(true)
}

fn print_extract_stats(stats: &ExtractStats, volume: &VolumeSummary) {
    println!(
        "extract stats: volume={:?} role={} files={} bytes={} dirs={} symlinks={} symlink_bytes={} sanitized={} compressed={} errors={} walk_errors={} manifest_records={}",
        volume.name,
        volume.role_name,
        stats.files,
        stats.bytes,
        stats.dirs,
        stats.symlinks,
        stats.symlink_bytes,
        stats.sanitized,
        stats.compressed_files,
        stats.errors,
        stats.walk_errors,
        stats.manifest_records
    );
}

fn cmd_extract(args: &ExtractArgs, verify: bool) -> Result<bool, UnpackError> {
    let image = DiskImage::open_with_options(
        &args.image,
        OpenOptions {
            verify_checksums: verify,
        },
    )?;
    let mut volume = image.open_volume(args.volume.as_deref())?;
    let summary = volume.summary().clone();
    let options = ExtractOptions {
        prefix: args.prefix.clone().unwrap_or_default(),
        pattern: args.pattern.clone(),
        xattrs: args.xattrs,
    };
    let extraction = volume.extract(&options, &args.out)?;
    for error in &extraction.errors {
        eprintln!("error: {}: {}", error.path, error.message);
    }
    if args.stats {
        print_extract_stats(&extraction.stats, &summary);
    }
    if extraction.stats.errors > 0 {
        eprintln!(
            "extraction finished with {} error(s)",
            extraction.stats.errors
        );
        return Ok(false);
    }
    Ok(true)
}
