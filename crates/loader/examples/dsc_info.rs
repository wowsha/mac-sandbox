//! Prints facts about a dyld shared cache directory using the loader's parser.
//!
//! Usage:
//!   cargo run -p macsandbox-loader --example dsc_info -- <dyld-dir> [arch] [--full]
//!
//! Without `--full` only the main cache file's header is parsed. With `--full`
//! the whole cache (main + all subcache files, several GiB) is loaded into
//! memory and the combined view is inspected.

use std::path::PathBuf;

use macsandbox_loader::dyld_cache::{DyldCacheHeader, format_uuid, load_cache_dir};

fn main() {
    let mut dir_arg: Option<String> = None;
    let mut arch = String::from("arm64e");
    let mut full = false;

    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--full" => full = true,
            _ if dir_arg.is_none() => dir_arg = Some(arg),
            _ => arch = arg,
        }
    }

    let Some(dir) = dir_arg else {
        eprintln!("usage: dsc_info <dyld-dir> [arch] [--full]");
        std::process::exit(292);
    };
    let dir = PathBuf::from(dir);

    let main_path = dir.join(format!("dyld_shared_cache_{arch}"));
    let main_bytes = match std::fs::read(&main_path) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("cannot read {}: {e}", main_path.display());
            std::process::exit(1);
        }
    };
    println!(
        "main file: {} ({} bytes)",
        main_path.display(),
        main_bytes.len()
    );

    match DyldCacheHeader::parse(&main_bytes) {
        Ok(h) => {
            println!("magic: {:?}", String::from_utf8_lossy(&h.magic));
            println!("arch: {}", h.arch);
            println!(
                "mapping table: offset={:#x} count={}",
                h.mapping_offset, h.mapping_count
            );
            println!(
                "old images table: offset={:#x} count={}",
                h.images_offset_old, h.images_count_old
            );
            if let Some(uuid) = h.uuid {
                println!("uuid: {}", format_uuid(&uuid));
            }
            println!("cache_type: {:?}", h.cache_type);
            println!("dyld_base_address: {:#x}", h.dyld_base_address.unwrap_or(0));
            println!(
                "shared_region_start: {:#x}",
                h.shared_region_start.unwrap_or(0)
            );
            println!(
                "shared_region_size: {:#x}",
                h.shared_region_size.unwrap_or(0)
            );
            println!("max_slide: {:#x}", h.max_slide.unwrap_or(0));
            println!("dyld_in_cache_mh: {:#x}", h.dyld_in_cache_mh.unwrap_or(0));
            println!(
                "dyld_in_cache_entry: {:#x}",
                h.dyld_in_cache_entry.unwrap_or(0)
            );
            println!(
                "local_symbols: offset={:#x} size={:#x}",
                h.local_symbols_offset.unwrap_or(0),
                h.local_symbols_size.unwrap_or(0)
            );
            println!("os_version: {:#x}", h.os_version.unwrap_or(0));
        }
        Err(e) => {
            eprintln!("header parse failed: {e}");
            std::process::exit(1);
        }
    }

    if !full {
        return;
    }

    println!("loading all cache files into memory (this can take a while)...");
    let loaded = match load_cache_dir(&dir, &arch) {
        Ok(loaded) => loaded,
        Err(e) => {
            eprintln!("full load failed: {e}");
            std::process::exit(1);
        }
    };
    let cache = &loaded.cache;
    println!("files: {}", cache.files.len());
    println!("mappings: {}", cache.mappings.len());
    println!("images: {}", cache.image_count());
    println!("slide_info_version: {:?}", cache.slide_info_version());
    if let Some(img) = cache.dyld_image() {
        println!("dyld image: {} @ {:#x}", img.path, img.address);
    }
    for path in [
        "/usr/lib/dyld",
        "/usr/lib/libSystem.B.dylib",
        "/usr/lib/libobjc.A.dylib",
        "/usr/lib/system/libdyld.dylib",
        "/usr/lib/system/libdispatch.dylib",
        "/usr/lib/libc++.1.dylib",
        "/usr/lib/libc.dylib",
        "/bin/ls",
    ] {
        match cache.image_by_path(path) {
            Some(img) => println!("image {path}: @ {:#x}", img.address),
            None => println!("image {path}: (not found)"),
        }
    }
    for img in cache.images().iter().take(8) {
        println!("  image: {} @ {:#x}", img.path, img.address);
    }
}
