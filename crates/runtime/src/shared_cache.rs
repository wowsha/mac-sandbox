//! Pre-maps a dyld shared cache into guest memory at its unslid address.
//!
//! The loader's [`CacheLayout`] supplies file paths and the unified mapping
//! table without reading multi-gigabyte subcaches into host memory. We reserve
//! one contiguous writable region at the cache header's `sharedRegionStart`
//! (rounded up to the 64 KiB Windows allocation granularity) and stream each
//! mapping's file bytes directly into the corresponding guest addresses.
//! Guest virtual addresses equal host addresses, so the streamed bytes land
//! exactly where the cached dyld and its images expect them.
//!
//! The region is left unslid (slide 0) and is reported to dyld through
//! `shared_region_check_np`; dyld's own reuse-existing-cache path then sees a
//! valid cache header at the expected base and skips its mapping syscalls.

use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use macsandbox_kernel::{GuestMemory, MemoryError};
use macsandbox_loader::dyld_cache::{
    CacheLayout, DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE, SlideInfo, SlidePointer5,
};

/// 64 KiB host allocation granularity (Windows `VirtualAlloc`). Rounding the
/// region size up to this keeps the fixed mapping acceptable on every host.
const HOST_GRANULARITY: u64 = 0x1_0000;

/// Facts about a mapped shared cache that the runtime/CLI needs to start dyld.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedSharedCache {
    /// Unslid base address of the cache (`sharedRegionStart`).
    pub base: u64,
    /// Mapped region size in bytes (rounded up to host granularity).
    pub size: u64,
    /// Unslid address of the cached dyld `mach_header`.
    pub dyld_mach_header: u64,
    /// Unslid entry point of the cached dyld (the kernel jumps here).
    pub dyld_entry: u64,
    /// Total number of mapped cache mappings.
    pub mapping_count: usize,
}

/// Why pre-mapping the shared cache failed.
#[derive(Debug)]
pub enum SharedCacheMapError {
    InvalidLayout(String),
    Memory(MemoryError),
    Io {
        path: std::path::PathBuf,
        source: std::io::Error,
    },
}

impl fmt::Display for SharedCacheMapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SharedCacheMapError::InvalidLayout(detail) => {
                write!(f, "invalid dyld shared cache layout: {detail}")
            }
            SharedCacheMapError::Memory(e) => write!(f, "could not map shared cache: {e}"),
            SharedCacheMapError::Io { path, source } => {
                write!(f, "could not read {}: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for SharedCacheMapError {}

impl From<MemoryError> for SharedCacheMapError {
    fn from(e: MemoryError) -> Self {
        SharedCacheMapError::Memory(e)
    }
}

/// Reserves and fills guest memory with the cache described by `layout`.
///
/// The whole `[sharedRegionStart, sharedRegionStart + sharedRegionSize)` span
/// is mapped writable and zero-filled first (which also covers the trailing
/// dynamic-config page), then each cache mapping's bytes are copied from its
/// backing file. Returns the dyld entry/header addresses from the main header.
pub fn map_cache_layout(
    memory: &mut GuestMemory,
    layout: &CacheLayout,
) -> Result<MappedSharedCache, SharedCacheMapError> {
    let base = layout
        .header
        .shared_region_start
        .filter(|&v| v != 0)
        .ok_or_else(|| SharedCacheMapError::InvalidLayout("missing sharedRegionStart".into()))?;
    let raw_size = layout
        .header
        .shared_region_size
        .filter(|&v| v != 0)
        .ok_or_else(|| SharedCacheMapError::InvalidLayout("missing sharedRegionSize".into()))?;
    let size = raw_size
        .checked_add(HOST_GRANULARITY - 1)
        .map(|v| v & !(HOST_GRANULARITY - 1))
        .ok_or_else(|| SharedCacheMapError::InvalidLayout("shared region size overflows".into()))?;
    let region_end = base.checked_add(size).ok_or_else(|| {
        SharedCacheMapError::InvalidLayout("shared region range overflows".into())
    })?;
    if base % HOST_GRANULARITY != 0 {
        return Err(SharedCacheMapError::InvalidLayout(format!(
            "sharedRegionStart {base:#x} is not aligned to {HOST_GRANULARITY:#x}"
        )));
    }

    let mapping_count = layout.mappings.len();
    for mapping in &layout.mappings {
        let Some(file) = layout.files.get(mapping.file_index) else {
            return Err(SharedCacheMapError::InvalidLayout(format!(
                "mapping at {:#x} names missing file index {}",
                mapping.address, mapping.file_index
            )));
        };
        let _ = file;
        let end = mapping.address.checked_add(mapping.size).ok_or_else(|| {
            SharedCacheMapError::InvalidLayout(format!(
                "mapping at {:#x} size {:#x} overflows",
                mapping.address, mapping.size
            ))
        })?;
        if mapping.address < base || end > region_end {
            return Err(SharedCacheMapError::InvalidLayout(format!(
                "mapping {:#x}+{:#x} lies outside shared region {base:#x}+{size:#x}",
                mapping.address, mapping.size
            )));
        }
        if mapping
            .file_offset
            .checked_add(mapping.size)
            .is_none_or(|e| e > file.size)
        {
            return Err(SharedCacheMapError::InvalidLayout(format!(
                "mapping at {:#x} exceeds file {} ({})",
                mapping.address,
                mapping.file_index,
                file.path.display()
            )));
        }
    }

    let timing = std::env::var_os("MACSANDBOX_TIMING").is_some();
    let started = std::time::Instant::now();
    let size_usize = usize::try_from(size)
        .map_err(|_| SharedCacheMapError::InvalidLayout("shared region is too large".into()))?;
    memory.map_fixed(base, size_usize, &[], true)?;
    // The shared cache is system-owned like on macOS: guest munmap cannot
    // remove parts of it (dyld's old-dyld cleanup loop walks a header that
    // overlaps the cache and tolerates those unmaps failing).
    memory.seal_mapping(base, size_usize)?;
    if timing {
        eprintln!(
            "[cache] reserved {size:#x} bytes in {:.2?}",
            started.elapsed()
        );
    }
    let copy_start = std::time::Instant::now();
    let mut copied = 0u64;

    for (index, file) in layout.files.iter().enumerate() {
        let file_mappings: Vec<_> = layout
            .mappings
            .iter()
            .filter(|mapping| mapping.file_index == index)
            .collect();
        if file_mappings.is_empty() {
            continue;
        }
        let mut handle = File::open(&file.path).map_err(|source| SharedCacheMapError::Io {
            path: file.path.clone(),
            source,
        })?;
        for mapping in file_mappings {
            let len = usize::try_from(mapping.size).map_err(|_| {
                SharedCacheMapError::InvalidLayout(format!(
                    "mapping size {:#x} does not fit in host memory",
                    mapping.size
                ))
            })?;
            let Some(dst) = memory.read_bytes_mut(mapping.address, len) else {
                return Err(SharedCacheMapError::InvalidLayout(format!(
                    "mapping at {:#x}+{:#x} is not inside the mapped region",
                    mapping.address, mapping.size
                )));
            };
            handle
                .seek(SeekFrom::Start(mapping.file_offset))
                .map_err(|source| SharedCacheMapError::Io {
                    path: file.path.clone(),
                    source,
                })?;
            handle
                .read_exact(dst)
                .map_err(|source| SharedCacheMapError::Io {
                    path: file.path.clone(),
                    source,
                })?;
            copied += mapping.size;
        }
    }
    if timing {
        eprintln!(
            "[cache] copied {copied:#x} bytes in {:.2?}",
            copy_start.elapsed()
        );
    }
    let slide_start = std::time::Instant::now();
    apply_slide_info(memory, layout)?;
    populate_dynamic_region(memory, layout)?;
    populate_sandbox_bootstrap_flags(memory, layout);
    if std::env::var_os("MACSANDBOX_DEBUG_CACHE").is_some() {
        for &addr in &[
            0x1ed921658u64,
            0x1ed921678,
            0x1ed921680,
            0x1e21308b0,
            0x1e21308b8,
            0x1e21308c0,
        ] {
            eprintln!("[cache-debug] {addr:#x} = {:#x?}", memory.read_u64(addr));
        }
    }
    if timing {
        eprintln!(
            "[cache] applied slide info in {:.2?}",
            slide_start.elapsed()
        );
    }

    let dyld_mach_header = layout.header.dyld_in_cache_mh.unwrap_or(0);
    let dyld_entry = layout.header.dyld_in_cache_entry.unwrap_or(0);
    Ok(MappedSharedCache {
        base,
        size,
        dyld_mach_header,
        dyld_entry,
        mapping_count,
    })
}

/// Applies each shared-cache mapping's initial VM protection from the cache
/// mapping table to the guest page table.
///
/// Call this after all cache image/slide/bootstrap writes are finished; it
/// makes `__TEXT` mappings read+execute, `__LINKEDIT`/const mappings
/// read-only, `__DATA_DIRTY` mappings read-write, etc., so the JIT's R/W/X
/// checks match the real shared cache layout.
pub fn protect_cache_layout(
    memory: &mut GuestMemory,
    layout: &CacheLayout,
) -> Result<(), SharedCacheMapError> {
    for mapping in &layout.mappings {
        if mapping.size == 0 {
            continue;
        }
        let size = usize::try_from(mapping.size).map_err(|_| {
            SharedCacheMapError::InvalidLayout(format!(
                "mapping size {:#x} does not fit in host memory",
                mapping.size
            ))
        })?;
        if mapping.address % 0x1000 != 0 || size % 0x1000 != 0 {
            return Err(SharedCacheMapError::InvalidLayout(format!(
                "cache mapping at {:#x}+{:#x} is not page aligned",
                mapping.address, mapping.size
            )));
        }
        memory
            .protect(mapping.address, size, mapping.init_prot & 7)
            .map_err(|e| {
                SharedCacheMapError::InvalidLayout(format!(
                    "could not apply protection to cache mapping at {:#x}+{:#x}: {e}",
                    mapping.address, mapping.size
                ))
            })?;
    }
    Ok(())
}

/// Selects libxpc's direct bootstrap MIG path instead of its launchd XPC
/// pipe path. In `libxpc`'s `bootstrap_look_up2` the XPC path builds an XPC
/// dictionary and routes routine 0xcf through launchd; our sandbox serves
/// the bootstrap namespace through the synthetic MIG/bootstrap broker, so
/// the direct MIG lookup branch (MIG routine 439) is the compatible one.
/// Patch the branch instruction to fall through to that branch while the
/// cache is still mapped writable during startup. The patch is guarded by
/// the macOS 27.3 cache version and the exact instruction bytes.
fn populate_sandbox_bootstrap_flags(memory: &mut GuestMemory, layout: &CacheLayout) {
    const LIBXPC_BOOTSTRAP_BRANCH_MACOS_27_3: u64 = 0x184bc0010;
    const ORIGINAL: [u8; 4] = [0xc1, 0x03, 0x00, 0x54]; // b.ne 0x184bc0088
    const NOP: [u8; 4] = [0x1f, 0x20, 0x03, 0xd5];
    if layout.header.os_version == Some(0x1b_0300)
        && memory
            .read_bytes(LIBXPC_BOOTSTRAP_BRANCH_MACOS_27_3, 4)
            .is_some_and(|bytes| bytes == ORIGINAL)
    {
        let _ = memory.write_bytes(LIBXPC_BOOTSTRAP_BRANCH_MACOS_27_3, &NOP);
    }
}

/// Fills the trailing cache dynamic-config page with a valid
/// `DyldSharedCache::DynamicRegion`, matching what the kernel writes when it
/// maps the cache system-wide. Without this `DyldSharedCache::dynamicRegion()`
/// returns null and dyld's atlas/snapshot code dereferences it.
fn populate_dynamic_region(
    memory: &mut GuestMemory,
    layout: &CacheLayout,
) -> Result<(), SharedCacheMapError> {
    let Some(offset) = layout
        .header
        .dynamic_data_offset
        .filter(|&offset| offset != 0)
    else {
        return Ok(());
    };
    let base = layout
        .header
        .shared_region_start
        .ok_or_else(|| SharedCacheMapError::InvalidLayout("missing sharedRegionStart".into()))?;
    let addr = base.checked_add(offset).ok_or_else(|| {
        SharedCacheMapError::InvalidLayout("dynamic data offset overflows".into())
    })?;
    const REGION_SIZE: usize = 0x4000;
    const HEADER_SIZE: usize = 0x50;
    let cache_path = b"/System/Library/dyld/dyld_shared_cache_arm64e";
    let mut blob = vec![0u8; HEADER_SIZE + cache_path.len() + 1];
    blob[0..16].copy_from_slice(b"dyld_data    v3\0");
    // _dyldCache FileIdTuple: nonzero fsid + fsobjid so getDyldCacheFileID()
    // reports success.
    blob[0x10..0x18].copy_from_slice(&1u64.to_le_bytes());
    blob[0x18..0x20].copy_from_slice(&2u64.to_le_bytes());
    // _osCryptexPathOffset = 0, _cachePathOffset = sizeof(DynamicRegion).
    blob[0x20..0x24].copy_from_slice(&0u32.to_le_bytes());
    blob[0x24..0x28].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
    blob[HEADER_SIZE..HEADER_SIZE + cache_path.len()].copy_from_slice(cache_path);
    if blob.len() > REGION_SIZE {
        return Err(SharedCacheMapError::InvalidLayout(
            "dynamic region path exceeds page size".into(),
        ));
    }
    if !memory.is_mapped(addr, REGION_SIZE) || !memory.write_bytes(addr, &blob) {
        return Err(SharedCacheMapError::InvalidLayout(format!(
            "dynamic region at {addr:#x} is not mapped"
        )));
    }
    Ok(())
}

/// Address of a small scratch page used to bootstrap direct in-cache dyld.
pub const DYLD_BOOTSTRAP_SCRATCH: u64 = 0x0000_0001_2000_0000;

/// Prepares the cached dyld's `dyld_all_image_infos` for a direct start at the
/// in-cache entry point (without the on-disk `/usr/lib/dyld` bootstrap stub
/// that normally runs first).
///
/// The in-cache `start()` calls `ExternallyViewableState::completeAllImageInfoTransition`,
/// which reads `sProcessInfo->coreSymbolicationShmPage` (stashed by the
/// on-disk dyld as a pointer to the old `ExternallyViewableState`) and, if
/// `compact_dyld_image_info_size` is zero, dereferences
/// `oldExternalState->_allImageInfo` at offset `0x20`. We synthesize a minimal
/// old state at [`DYLD_BOOTSTRAP_SCRATCH`] whose `_allImageInfo` points back
/// at the cached `dyld_all_image_infos`, so the transition switches
/// `sProcessInfo` to that struct and reports that no new process info was
/// installed (the cached struct is already private and writable here).
///
/// Returns the address of the cached `dyld_all_image_infos`.
pub fn prepare_direct_in_cache_bootstrap(
    memory: &mut GuestMemory,
    dyld_mach_header: u64,
) -> Result<u64, SharedCacheMapError> {
    let header = memory.read_bytes(dyld_mach_header, 32).ok_or_else(|| {
        SharedCacheMapError::InvalidLayout(format!(
            "cached dyld header at {dyld_mach_header:#x} is not mapped"
        ))
    })?;
    if header.len() < 32 {
        return Err(SharedCacheMapError::InvalidLayout(
            "cached dyld header is truncated".into(),
        ));
    }
    let magic = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    if magic != 0xFEED_FACF {
        return Err(SharedCacheMapError::InvalidLayout(format!(
            "cached dyld header has bad magic {magic:#x}"
        )));
    }
    let ncmds = u32::from_le_bytes([header[16], header[17], header[18], header[19]]);
    let sizeofcmds = u32::from_le_bytes([header[20], header[21], header[22], header[23]]);
    let cmds = memory
        .read_bytes(
            dyld_mach_header + 32,
            usize::try_from(sizeofcmds).unwrap_or(usize::MAX),
        )
        .ok_or_else(|| {
            SharedCacheMapError::InvalidLayout("cached dyld load commands are not mapped".into())
        })?
        .to_vec();

    let mut all_image_info = None;
    let mut offset = 0usize;
    for _ in 0..ncmds {
        if offset + 8 > cmds.len() {
            break;
        }
        let cmd = u32::from_le_bytes(cmds[offset..offset + 4].try_into().expect("4 bytes"));
        let cmdsize =
            u32::from_le_bytes(cmds[offset + 4..offset + 8].try_into().expect("4 bytes")) as usize;
        if cmdsize < 8 || offset + cmdsize > cmds.len() {
            break;
        }
        if cmd == 0x19 && cmdsize >= 72 {
            let nsects =
                u32::from_le_bytes(cmds[offset + 64..offset + 68].try_into().expect("4 bytes"))
                    as usize;
            for sect in 0..nsects {
                let s = offset + 72 + sect * 80;
                if s + 80 > offset + cmdsize {
                    break;
                }
                let sectname = &cmds[s..s + 16];
                let name_end = sectname
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(sectname.len());
                if &sectname[..name_end] == b"__all_image_info" {
                    let addr =
                        u64::from_le_bytes(cmds[s + 32..s + 40].try_into().expect("8 bytes"));
                    all_image_info = Some(addr);
                    break;
                }
            }
        }
        offset += cmdsize;
    }
    let info_addr = all_image_info.ok_or_else(|| {
        SharedCacheMapError::InvalidLayout("cached dyld has no __all_image_info section".into())
    })?;

    const PAGE: usize = 0x4000;
    if !memory.is_mapped(DYLD_BOOTSTRAP_SCRATCH, PAGE) {
        memory.map_fixed(DYLD_BOOTSTRAP_SCRATCH, PAGE, &[], true)?;
    }
    // dyld_all_image_infos: coreSymbolicationShmPage at +0x48; the old
    // ExternallyViewableState's _allImageInfo pointer at +0x20.
    if !memory.write_u64(info_addr + 0x48, DYLD_BOOTSTRAP_SCRATCH) {
        return Err(SharedCacheMapError::InvalidLayout(format!(
            "cached dyld_all_image_infos at {info_addr:#x} is not writable"
        )));
    }
    if !memory.write_u64(DYLD_BOOTSTRAP_SCRATCH + 0x20, info_addr) {
        return Err(SharedCacheMapError::InvalidLayout(
            "bootstrap scratch page is not writable".into(),
        ));
    }
    Ok(info_addr)
}

/// Applies version 5 slide-info rebase chains to the mapped pages at slide 0.
///
/// On real macOS the kernel applies these fixups while mapping the cache into
/// the shared region; because we pre-map raw file bytes, dyld assumes they are
/// already rebased once `shared_region_check_np` reports the region active.
///
/// Authenticated pointers are written as their plain target address: our PAC
/// model treats signatures as opaque/absent, matching what dyld's own
/// `signPointer()` produces when signing instructions are no-ops under the
/// JIT. Non-authenticated pointers preserve their `high8` byte.
fn apply_slide_info(
    memory: &mut GuestMemory,
    layout: &CacheLayout,
) -> Result<(), SharedCacheMapError> {
    let timing = std::env::var_os("MACSANDBOX_TIMING").is_some();
    let mut pointers = 0u64;
    for mapping_slide in &layout.slide_infos {
        let Some(mapping) = layout.mappings.get(mapping_slide.mapping_index) else {
            return Err(SharedCacheMapError::InvalidLayout(format!(
                "slide info references missing mapping {}",
                mapping_slide.mapping_index
            )));
        };
        let SlideInfo::V5(info) = &mapping_slide.info else {
            return Err(SharedCacheMapError::InvalidLayout(format!(
                "unsupported slide info version {} (only v5 caches are handled)",
                mapping_slide.info.version()
            )));
        };
        let page_size = u64::from(info.page_size);
        let mapping_len = usize::try_from(mapping.size).map_err(|_| {
            SharedCacheMapError::InvalidLayout("mapping size does not fit in memory".into())
        })?;
        let pages = memory
            .read_bytes_mut(mapping.address, mapping_len)
            .ok_or_else(|| {
                SharedCacheMapError::InvalidLayout(format!(
                    "slide info mapping at {:#x}+{:#x} is not mapped",
                    mapping.address, mapping.size
                ))
            })?;
        for (page_index, &start_entry) in info.page_starts.iter().enumerate() {
            if start_entry == DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE {
                continue;
            }
            let page_base = (page_index as u64).checked_mul(page_size).ok_or_else(|| {
                SharedCacheMapError::InvalidLayout("slide page offset overflows".into())
            })?;
            let page_end = page_base
                .checked_add(page_size)
                .ok_or_else(|| SharedCacheMapError::InvalidLayout("slide page overflow".into()))?;
            if page_end > mapping.size {
                return Err(SharedCacheMapError::InvalidLayout(format!(
                    "slide info page {page_index} lies past its mapping"
                )));
            }
            let mut offset = u64::from(start_entry);
            loop {
                let loc = page_base
                    .checked_add(offset)
                    .filter(|&loc| loc + 8 <= page_end)
                    .ok_or_else(|| {
                        SharedCacheMapError::InvalidLayout(format!(
                            "slide chain at {page_base:#x}+{offset:#x} leaves its page"
                        ))
                    })?;
                let loc = usize::try_from(loc).map_err(|_| {
                    SharedCacheMapError::InvalidLayout("slide offset overflow".into())
                })?;
                let raw = u64::from_le_bytes(pages[loc..loc + 8].try_into().expect("8 bytes"));
                let (next, replacement) = match SlidePointer5::decode(raw) {
                    SlidePointer5::Regular {
                        runtime_offset,
                        high8,
                        next,
                        ..
                    } => (
                        next,
                        info.value_add.wrapping_add(runtime_offset) | (u64::from(high8) << 56),
                    ),
                    SlidePointer5::Auth {
                        runtime_offset,
                        next,
                        ..
                    } => (next, info.value_add.wrapping_add(runtime_offset)),
                };
                pages[loc..loc + 8].copy_from_slice(&replacement.to_le_bytes());
                pointers += 1;
                if next == 0 {
                    break;
                }
                offset = offset.checked_add(u64::from(next) * 8).ok_or_else(|| {
                    SharedCacheMapError::InvalidLayout("slide chain offset overflows".into())
                })?;
            }
        }
    }
    if timing {
        eprintln!("[cache] rebased {pointers} chained pointers");
    }
    Ok(())
}
