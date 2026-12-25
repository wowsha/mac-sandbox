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
    /// True when the region is a copy-on-write view of a cross-process shared
    /// section, so other workers can map the same physical cache pages without
    /// reading the cache files again.
    pub shared: bool,
    /// Number of cache bytes read from the backing files into the mapping
    /// (zero when an already-populated shared section was reused).
    pub bytes_copied: u64,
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

impl SharedCacheMapError {
    /// True when the fixed cache address collided with host memory, so the
    /// CLI should retry in a fresh host address-space layout.
    pub fn is_host_collision(&self) -> bool {
        matches!(
            self,
            SharedCacheMapError::Memory(MemoryError::HostMappingOccupied { .. })
        )
    }
}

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
    let size_usize = usize::try_from(size)
        .map_err(|_| SharedCacheMapError::InvalidLayout("shared region is too large".into()))?;
    let dyld_mach_header = layout.header.dyld_in_cache_mh.unwrap_or(0);
    let dyld_entry = layout.header.dyld_in_cache_entry.unwrap_or(0);

    #[cfg(windows)]
    if shared_cache_sharing_enabled()
        && let Some(mapped) = try_map_shared_cache_region(
            memory,
            layout,
            base,
            size,
            size_usize,
            dyld_mach_header,
            dyld_entry,
            mapping_count,
            timing,
        )?
    {
        return Ok(mapped);
    }
    #[cfg(not(windows))]
    let _ = (timing, dyld_mach_header, dyld_entry);

    let started = std::time::Instant::now();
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
    let bytes_copied = fill_cache_region(memory, layout, timing)?;
    Ok(MappedSharedCache {
        base,
        size,
        dyld_mach_header,
        dyld_entry,
        mapping_count,
        shared: false,
        bytes_copied,
    })
}

/// Streams the cache files into an already-mapped writable region, applies
/// slide-info rebases, and fills the dynamic-config page. Returns the number
/// of cache bytes copied from the backing files.
fn fill_cache_region(
    memory: &mut GuestMemory,
    layout: &CacheLayout,
    timing: bool,
) -> Result<u64, SharedCacheMapError> {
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
    Ok(copied)
}

/// Windows named section helpers for the cross-worker shared cache.
#[cfg(windows)]
mod shared_section {
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::sync::{Mutex, OnceLock};

    type Handle = *mut c_void;

    const PAGE_READWRITE: u32 = 0x04;
    const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;
    const EVENT_ALL_ACCESS: u32 = 0x001F_0003;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_ABANDONED: u32 = 0x80;
    const LOCK_TIMEOUT_MS: u32 = 120_000;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateMutexW(
            lp_mutex_attributes: *const c_void,
            b_initial_owner: i32,
            lp_name: *const u16,
        ) -> Handle;
        fn ReleaseMutex(h_mutex: Handle) -> i32;
        fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
        fn CreateEventW(
            lp_event_attributes: *const c_void,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> Handle;
        fn OpenEventW(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            lp_name: *const u16,
        ) -> Handle;
        fn SetEvent(h_event: Handle) -> i32;
        fn CreateFileMappingW(
            h_file: Handle,
            lp_file_mapping_attributes: *mut c_void,
            fl_protect: u32,
            dw_maximum_size_high: u32,
            dw_maximum_size_low: u32,
            lp_name: *const u16,
        ) -> Handle;
        fn OpenFileMappingW(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            lp_name: *const u16,
        ) -> Handle;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    fn wide(name: &str) -> Vec<u16> {
        name.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn keepalive() -> &'static Mutex<HashMap<String, (usize, usize)>> {
        static KEEPALIVE: OnceLock<Mutex<HashMap<String, (usize, usize)>>> = OnceLock::new();
        KEEPALIVE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn keepalive_get(name: &str) -> Option<(usize, usize)> {
        let guard = keepalive().lock().unwrap_or_else(|e| e.into_inner());
        guard.get(name).copied()
    }

    fn keepalive_insert(name: &str, section: usize, event: usize) {
        let mut guard = keepalive().lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(name.to_string(), (section, event));
    }

    fn release_mutex(mutex: usize) {
        unsafe {
            ReleaseMutex(mutex as Handle);
            CloseHandle(mutex as Handle);
        }
    }

    /// A section handle plus, when this process created it, the init lock and
    /// readiness event to release after populating.
    pub(super) struct SectionAccess {
        name: String,
        handle: usize,
        created: bool,
        ready: bool,
        mutex: Option<usize>,
        event: Option<usize>,
    }

    impl SectionAccess {
        pub(super) fn handle(&self) -> usize {
            self.handle
        }

        pub(super) fn is_created(&self) -> bool {
            self.created
        }

        /// Publishes a newly populated section to other workers.
        pub(super) fn mark_ready(mut self) {
            if let Some(event) = self.event.take() {
                keepalive_insert(&self.name, self.handle, event);
                unsafe {
                    SetEvent(event as Handle);
                }
            }
            if let Some(mutex) = self.mutex.take() {
                release_mutex(mutex);
            }
            self.ready = true;
        }
    }

    impl Drop for SectionAccess {
        fn drop(&mut self) {
            if self.ready {
                return;
            }
            if let Some(event) = self.event.take() {
                unsafe {
                    CloseHandle(event as Handle);
                }
            }
            if self.created && self.handle != 0 {
                unsafe {
                    CloseHandle(self.handle as Handle);
                }
            }
            if let Some(mutex) = self.mutex.take() {
                release_mutex(mutex);
            }
        }
    }

    /// Opens an already-ready shared section or creates a fresh one under a
    /// cross-process lock. Returns `None` when shared backing is unavailable
    /// (the caller then maps a private cache copy).
    pub(super) fn acquire(name: &str, size: usize) -> Option<SectionAccess> {
        if let Some((handle, _)) = keepalive_get(name) {
            return Some(SectionAccess {
                name: name.to_string(),
                handle,
                created: false,
                ready: true,
                mutex: None,
                event: None,
            });
        }
        let lock_name = format!("{name}-lock");
        let lock_wide = wide(&lock_name);
        let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, lock_wide.as_ptr()) };
        if mutex.is_null() {
            return None;
        }
        let wait = unsafe { WaitForSingleObject(mutex, LOCK_TIMEOUT_MS) };
        if wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED {
            unsafe {
                CloseHandle(mutex);
            }
            return None;
        }
        if let Some((handle, _)) = keepalive_get(name) {
            release_mutex(mutex as usize);
            return Some(SectionAccess {
                name: name.to_string(),
                handle,
                created: false,
                ready: true,
                mutex: None,
                event: None,
            });
        }
        let name_wide = wide(name);
        let opened = unsafe { OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, name_wide.as_ptr()) };
        if !opened.is_null() {
            let event_name = format!("{name}-ready");
            let event_wide = wide(&event_name);
            let event = unsafe { OpenEventW(EVENT_ALL_ACCESS, 0, event_wide.as_ptr()) };
            let ready = !event.is_null() && unsafe { WaitForSingleObject(event, 0) } == WAIT_OBJECT_0;
            if ready {
                keepalive_insert(name, opened as usize, event as usize);
                let handle = keepalive_get(name).map_or(opened as usize, |(h, _)| h);
                release_mutex(mutex as usize);
                return Some(SectionAccess {
                    name: name.to_string(),
                    handle,
                    created: false,
                    ready: true,
                    mutex: None,
                    event: None,
                });
            }
            unsafe {
                if !event.is_null() {
                    CloseHandle(event);
                }
                CloseHandle(opened);
            }
            release_mutex(mutex as usize);
            // A stale/partially initialized section exists; do not touch it.
            return None;
        }
        let size_high = (size as u64 >> 32) as u32;
        let size_low = size as u32;
        let section = unsafe {
            CreateFileMappingW(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                PAGE_READWRITE,
                size_high,
                size_low,
                name_wide.as_ptr(),
            )
        };
        if section.is_null() {
            release_mutex(mutex as usize);
            return None;
        }
        let event_name = format!("{name}-ready");
        let event_wide = wide(&event_name);
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, event_wide.as_ptr()) };
        if event.is_null() {
            unsafe {
                CloseHandle(section);
            }
            release_mutex(mutex as usize);
            return None;
        }
        Some(SectionAccess {
            name: name.to_string(),
            handle: section as usize,
            created: true,
            ready: false,
            mutex: Some(mutex as usize),
            event: Some(event as usize),
        })
    }
}

/// Cross-worker shared cache views can be disabled with
/// `MACSANDBOX_SHARED_CACHE=0` for hosts where section sharing is undesirable;
/// every worker then falls back to a private cache copy.
#[cfg(windows)]
fn shared_cache_sharing_enabled() -> bool {
    !matches!(
        std::env::var("MACSANDBOX_SHARED_CACHE").ok().as_deref(),
        Some("0" | "off" | "false")
    )
}

/// Hash of the cache layout that identifies the canonical shared section.
#[cfg(windows)]
pub(super) fn shared_cache_section_name(layout: &CacheLayout, base: u64, size: u64) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    "macsandbox-shared-cache-v1".hash(&mut hasher);
    layout.header.uuid.hash(&mut hasher);
    layout.header.dyld_in_cache_mh.hash(&mut hasher);
    layout.header.dyld_in_cache_entry.hash(&mut hasher);
    base.hash(&mut hasher);
    size.hash(&mut hasher);
    layout.mappings.len().hash(&mut hasher);
    for file in &layout.files {
        file.size.hash(&mut hasher);
    }
    for mapping in &layout.mappings {
        mapping.address.hash(&mut hasher);
        mapping.size.hash(&mut hasher);
        mapping.file_index.hash(&mut hasher);
        mapping.file_offset.hash(&mut hasher);
        mapping.init_prot.hash(&mut hasher);
    }
    format!("Local\\macsandbox-cache-v1-{:016x}", hasher.finish())
}

/// Maps the shared cache from a cross-process section when possible. The
/// section is populated once from the cache files and then shared clean;
/// each worker gets a copy-on-write view so writable cache data (and dyld's
/// per-process writes) stay private while the multi-gigabyte read-only pages
/// are shared physical memory.
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn try_map_shared_cache_region(
    memory: &mut GuestMemory,
    layout: &CacheLayout,
    base: u64,
    size: u64,
    size_usize: usize,
    dyld_mach_header: u64,
    dyld_entry: u64,
    mapping_count: usize,
    timing: bool,
) -> Result<Option<MappedSharedCache>, SharedCacheMapError> {
    let name = shared_cache_section_name(layout, base, size);
    let Some(access) = shared_section::acquire(&name, size_usize) else {
        return Ok(None);
    };
    let handle = access.handle();
    let mut bytes_copied = 0u64;
    if access.is_created() {
        let mut staging = GuestMemory::new();
        let started = std::time::Instant::now();
        staging.map_shared_view(base, size_usize, handle, true)?;
        if timing {
            eprintln!(
                "[cache] reserved shared section {size:#x} bytes in {:.2?}",
                started.elapsed()
            );
        }
        bytes_copied = fill_cache_region(&mut staging, layout, timing)?;
        drop(staging);
        access.mark_ready();
    } else if timing {
        eprintln!("[cache] reusing populated shared cache section");
    }
    memory.map_shared_view(base, size_usize, handle, false)?;
    memory.seal_mapping(base, size_usize)?;
    Ok(Some(MappedSharedCache {
        base,
        size,
        dyld_mach_header,
        dyld_entry,
        mapping_count,
        shared: true,
        bytes_copied,
    }))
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
