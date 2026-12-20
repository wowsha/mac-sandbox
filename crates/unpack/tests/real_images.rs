//! Real macOS 27.3 arm64 image checks.
//!
//! Ignored by default because they need the decrypted images, which are never
//! stored in the repository. Run them with:
//!
//! ```text
//! cargo test -p macsandbox-unpack --release --test real_images -- --ignored --nocapture
//! ```
//!
//! The image directory defaults to `D:\macos\storage\work\macos-27.3-26C62`
//! and can be overridden with `MACSANDBOX_UNPACK_REAL_DIR`. Each test skips
//! itself when its image is missing or still being written.

use std::path::PathBuf;

use macsandbox_unpack::{
    DiskImage, ExtractOptions, ImageFormat, MANIFEST_FILE_NAME, ManifestRecord,
};

fn real_root() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("MACSANDBOX_UNPACK_REAL_DIR") {
        let path = PathBuf::from(dir);
        if path.is_dir() {
            return Some(path);
        }
        eprintln!(
            "skipping: MACSANDBOX_UNPACK_REAL_DIR={} is not a directory",
            path.display()
        );
        return None;
    }
    let default = PathBuf::from(r"D:\macos\storage\work\macos-27.3-26C62");
    if default.is_dir() {
        Some(default)
    } else {
        eprintln!("skipping: {} does not exist", default.display());
        None
    }
}

/// Return the image path only when it exists, is substantial, and its size is
/// stable (not still being written by a decryptor).
fn ready_image(path: PathBuf) -> Option<PathBuf> {
    let first = match std::fs::metadata(&path) {
        Ok(meta) if meta.is_file() && meta.len() >= 4096 => meta.len(),
        _ => {
            eprintln!("skipping: {} is missing or incomplete", path.display());
            return None;
        }
    };
    std::thread::sleep(std::time::Duration::from_millis(300));
    match std::fs::metadata(&path) {
        Ok(meta) if meta.len() == first => Some(path),
        _ => {
            eprintln!("skipping: {} is still being written", path.display());
            None
        }
    }
}

fn appos_image() -> Option<PathBuf> {
    let root = real_root()?;
    ready_image(root.join("26C62__MacOS").join("141-78526-089.dmg"))
}

fn systemos_image() -> Option<PathBuf> {
    let root = real_root()?;
    ready_image(root.join("26C62__VirtualMac2,1").join("141-78703-088.dmg"))
}

fn os_image() -> Option<PathBuf> {
    let root = real_root()?;
    ready_image(root.join("26C62__MacOS").join("141-78788-086.dmg"))
}

fn read_manifest(dir: &std::path::Path) -> Vec<ManifestRecord> {
    std::fs::read_to_string(dir.join(MANIFEST_FILE_NAME))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<ManifestRecord>(line).unwrap())
        .collect()
}

#[test]
#[ignore = "needs the real decrypted AppOS image"]
fn appos_info_list_and_extract() {
    let Some(path) = appos_image() else { return };
    let image = DiskImage::open(&path).unwrap();
    eprintln!(
        "AppOS: format={} file_len={}",
        image.format(),
        image.file_len()
    );
    let volumes = image.volumes().unwrap();
    assert_eq!(volumes.len(), 1, "{volumes:?}");
    let volume = &volumes[0];
    eprintln!(
        "AppOS volume: name={:?} role={} sealed={} files={:?} dirs={:?} symlinks={:?}",
        volume.name,
        volume.role_name,
        volume.sealed,
        volume.num_files,
        volume.num_directories,
        volume.num_symlinks
    );
    assert!(volume.details_error.is_none());
    assert!(volume.open_error.is_none(), "{:?}", volume.open_error);

    let mut opened = image.open_volume(None).unwrap();
    let all = opened.walk("", None).unwrap();
    assert!(all.errors.is_empty(), "{:?}", all.errors);
    assert!(all.entries.len() > 1000, "{}", all.entries.len());
    let safaridriver = all
        .entries
        .iter()
        .find(|e| e.path == "/usr/bin/safaridriver")
        .expect("/usr/bin/safaridriver is listed");
    assert_eq!(safaridriver.kind, apfs::EntryKind::File);
    assert!(safaridriver.size > 0);

    let out = tempfile::tempdir().unwrap();
    let result = opened
        .extract(&ExtractOptions::new().with_prefix("/usr/bin"), out.path())
        .unwrap();
    eprintln!("AppOS extract /usr/bin: {:?}", result.stats);
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert!(result.stats.files >= 1);
    let records = read_manifest(out.path());
    assert_eq!(records.len() as u64, result.stats.manifest_records);
    let record = records
        .iter()
        .find(|r| r.apfs_path == "/usr/bin/safaridriver")
        .unwrap();
    assert_eq!(record.kind, "file");
    assert_eq!(record.volume, volume.name);
    let host = out.path().join("usr/bin/safaridriver");
    assert_eq!(std::fs::metadata(&host).unwrap().len(), record.size);
    let bytes = std::fs::read(&host).unwrap();
    // Mach-O 64-bit little-endian (`cf fa ed fe`) or a fat header.
    assert!(
        bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
            || bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe]),
        "unexpected safaridriver magic: {:02x?}",
        &bytes[..bytes.len().min(8)]
    );
    // AppOS is a raw APFS container even though Apple names it `.dmg`.
    assert_eq!(image.format(), ImageFormat::RawApfs);
}

#[test]
#[ignore = "needs the real decrypted SystemOS image"]
fn systemos_dyld_cache_listing_and_small_extract() {
    let Some(path) = systemos_image() else { return };
    let image = DiskImage::open(&path).unwrap();
    eprintln!(
        "SystemOS: format={} file_len={}",
        image.format(),
        image.file_len()
    );
    let mut volume = image.open_volume(None).unwrap();
    let summary = volume.summary().clone();
    eprintln!(
        "SystemOS volume: name={:?} sealed={} files={:?} dirs={:?} symlinks={:?}",
        summary.name,
        summary.sealed,
        summary.num_files,
        summary.num_directories,
        summary.num_symlinks
    );
    assert!(summary.sealed);
    assert!(summary.open_error.is_none());

    let dyld = volume.walk("/System/Library/dyld", None).unwrap();
    assert!(dyld.errors.is_empty(), "{:?}", dyld.errors);
    // The prefix directory itself is the first entry, followed by its children.
    assert_eq!(dyld.entries[0].path, "/System/Library/dyld");
    assert_eq!(dyld.entries[0].kind, apfs::EntryKind::Directory);
    eprintln!("dyld entries: {}", dyld.entries.len());
    assert!(dyld.entries.len() > 10);
    let main = dyld
        .entries
        .iter()
        .find(|e| e.path == "/System/Library/dyld/dyld_shared_cache_arm64e")
        .expect("main dyld cache is listed");
    assert_eq!(main.kind, apfs::EntryKind::File);
    assert!(main.size > 0);
    let mut subcaches = 0;
    for entry in &dyld.entries[1..] {
        assert_eq!(entry.kind, apfs::EntryKind::File, "{}", entry.path);
        let name = entry.path.rsplit('/').next().unwrap();
        assert!(name.starts_with("dyld_shared_cache_arm64e"), "{name}");
        if name
            .rsplit_once('.')
            .is_some_and(|(_, ext)| ext.len() == 2 && ext.bytes().all(|b| b.is_ascii_digit()))
        {
            subcaches += 1;
        }
    }
    eprintln!("dyld subcache files: {subcaches}");
    assert!(subcaches >= 1);

    let out = tempfile::tempdir().unwrap();
    let result = volume
        .extract(
            &ExtractOptions::new()
                .with_prefix("/System/Library/dyld")
                .with_pattern(r"dyld_shared_cache_arm64e(\.map)?$"),
            out.path(),
        )
        .unwrap();
    eprintln!("SystemOS dyld extract: {:?}", result.stats);
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert_eq!(result.stats.files, 2);
    let cache = std::fs::read(
        out.path()
            .join("System/Library/dyld/dyld_shared_cache_arm64e"),
    )
    .unwrap();
    assert!(
        cache.starts_with(b"dyld_v1"),
        "unexpected cache magic: {:02x?}",
        &cache[..cache.len().min(16)]
    );
    assert_eq!(cache.len() as u64, main.size);
    assert!(
        out.path()
            .join("System/Library/dyld/dyld_shared_cache_arm64e.map")
            .is_file()
    );

    // Symlinks are extracted as small regular files holding the target text
    // and are recorded as symlinks in the manifest.
    let out = tempfile::tempdir().unwrap();
    let result = volume
        .extract(
            &ExtractOptions::new().with_prefix("/usr/lib/libstdc++.dylib"),
            out.path(),
        )
        .unwrap();
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert_eq!(result.stats.symlinks, 1);
    let records = read_manifest(out.path());
    let record = records
        .iter()
        .find(|r| r.apfs_path == "/usr/lib/libstdc++.dylib")
        .unwrap();
    assert_eq!(record.kind, "symlink");
    let target = record.symlink_target.clone().unwrap();
    let placeholder = std::fs::read(out.path().join("usr/lib/libstdc++.dylib")).unwrap();
    assert_eq!(placeholder, target.as_bytes());
    assert!(placeholder.len() < 256);
}

#[test]
#[ignore = "needs the real decrypted OS image"]
fn os_image_info_list_and_bin_ls() {
    let Some(path) = os_image() else { return };
    let image = DiskImage::open(&path).unwrap();
    eprintln!(
        "OS: format={} file_len={}",
        image.format(),
        image.file_len()
    );
    if let Some(dmg) = image.dmg_info() {
        eprintln!(
            "OS UDIF: version={} partitions={}",
            dmg.version,
            dmg.partitions.len()
        );
        for partition in &dmg.partitions {
            eprintln!(
                "  {}[id {}] {:?} size={} chunks={} types={:?}",
                if partition.is_apfs { "* " } else { "  " },
                partition.id,
                partition.name,
                partition.size,
                partition.chunks,
                partition.block_types
            );
        }
    }
    let volumes = image.volumes().unwrap();
    for volume in &volumes {
        eprintln!(
            "OS volume: #{} name={:?} role={} sealed={} encrypted={} files={:?} dirs={:?} symlinks={:?} open_error={:?}",
            volume.index,
            volume.name,
            volume.role_name,
            volume.sealed,
            volume.encrypted,
            volume.num_files,
            volume.num_directories,
            volume.num_symlinks,
            volume.open_error
        );
    }
    let mut volume = image.open_volume(None).unwrap();
    let bin = volume.walk("/bin", None).unwrap();
    eprintln!("entries under /bin: {}", bin.entries.len());
    assert!(bin.errors.is_empty(), "{:?}", bin.errors);
    let ls = bin
        .entries
        .iter()
        .find(|e| e.path == "/bin/ls")
        .expect("/bin/ls is listed");
    assert_eq!(ls.kind, apfs::EntryKind::File);
    assert!(ls.size > 0, "/bin/ls is not empty");
    eprintln!("/bin/ls size={} mtime={}", ls.size, ls.modify_time);

    let out = tempfile::tempdir().unwrap();
    let result = volume
        .extract(&ExtractOptions::new().with_prefix("/bin/ls"), out.path())
        .unwrap();
    eprintln!("/bin/ls extract: {:?}", result.stats);
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert_eq!(result.stats.files, 1);
    let records = read_manifest(out.path());
    let record = records.iter().find(|r| r.apfs_path == "/bin/ls").unwrap();
    assert_eq!(record.kind, "file");
    assert_eq!(record.size, ls.size);
    assert_ne!(
        record.mode & 0o111,
        0,
        "ls should be executable: {:o}",
        record.mode
    );
    let bytes = std::fs::read(out.path().join("bin/ls")).unwrap();
    assert_eq!(bytes.len() as u64, ls.size);
    assert!(
        bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
            || bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe]),
        "unexpected /bin/ls magic: {:02x?}",
        &bytes[..bytes.len().min(8)]
    );
}
