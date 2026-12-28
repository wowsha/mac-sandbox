//! Cross-process shared-memory backing objects.
//!
//! A shared-memory object is a host OS object that several sandbox worker
//! processes can map into their guest address spaces at the same time. Guest
//! virtual addresses are host addresses (identity mapped), so two workers map
//! different host virtual aliases of the same physical pages; writes through
//! either mapping are visible through every other mapping immediately.
//!
//! # Object identity and lifetime
//!
//! Object ids are 64-bit tokens allocated by the shared Mach broker (or by
//! [`allocate_local_id`] in single-process fallback paths). The broker also
//! owns a canonical host handle for every broker-allocated object so the
//! backing survives original guest mappings being unmapped while a memory
//! entry/port or IOSurface still refers to it. Worker mappings duplicate the
//! section handle they receive and release it on unmap/drop.
//!
//! # Windows backend
//!
//! Objects are page-file backed named sections created with
//! `CreateFileMappingW(INVALID_HANDLE_VALUE, ..., PAGE_READWRITE, ...)` and
//! opened with `OpenFileMappingW`. The name lives in the session-local
//! `Local\` namespace (`Local\macsandbox-shm-v1-<id>`), which keeps it out of
//! the global namespace and inherits the creating logon user's default DACL;
//! other users/sessions cannot open it. Section sizes are rounded up to the
//! 64 KiB Windows allocation granularity so fixed views satisfy
//! `MapViewOfFileEx` alignment. `CreateFileMappingW` reports
//! `ERROR_ALREADY_EXISTS` if an id collides, which is treated as an error
//! instead of silently aliasing another object.
//!
//! # Other hosts (planned)
//!
//! On Linux the same abstraction maps to `memfd_create`/`shm_open` +
//! `ftruncate` + `mmap(MAP_SHARED)` (or `O_TMPFILE` on filesystems without
//! memfd); ids stay broker-assigned and are passed to peers out of band, so
//! the object model and callers here do not depend on path naming. Until that
//! backend is implemented the non-Windows stub returns
//! [`SharedMemError::Unsupported`] and callers fall back to their private
//! mapping path.

use std::fmt;
#[cfg(windows)]
use std::ffi::c_void;

/// Host page/allocation granularity used for backing section sizes and named
/// view alignment. Windows requires 64 KiB for `MapViewOfFileEx`; using the
/// same granularity everywhere keeps the cross-platform object layout stable.
pub const SHARED_SECTION_GRANULARITY: u64 = 0x1_0000;

/// Maximum logical object size accepted by the broker/local allocator
/// (64 GiB). This is a sanity bound, not a copy cap: shared objects are never
/// copied through messages.
pub const MAX_SHARED_OBJECT_SIZE: u64 = 64 * 1024 * 1024 * 1024;

/// Name prefix for session-local named sections.
#[cfg(windows)]
pub const SECTION_NAME_PREFIX: &str = "Local\\macsandbox-shm-v1-";

/// Rounds a requested logical object size up to the host section granularity.
pub fn section_size(size: u64) -> Option<u64> {
    if size == 0 {
        return None;
    }
    size.checked_add(SHARED_SECTION_GRANULARITY - 1)
        .map(|v| v & !(SHARED_SECTION_GRANULARITY - 1))
}

/// Why a shared-memory host object operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SharedMemError {
    /// This host does not implement shared section backing yet.
    Unsupported,
    /// Size is zero, overflows, exceeds [`MAX_SHARED_OBJECT_SIZE`], or is not
    /// aligned to the required granularity.
    InvalidSize(u64),
    /// A section for the id already exists (id collision / stale object).
    AlreadyExists(u64),
    /// The section id is not present in the current host namespace.
    NotFound(u64),
    /// Host call failed with an OS error description.
    Host {
        id: u64,
        detail: String,
    },
}

impl fmt::Display for SharedMemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SharedMemError::Unsupported => {
                write!(f, "cross-process shared memory is not implemented on this host")
            }
            SharedMemError::InvalidSize(size) => {
                write!(f, "invalid shared object size {size:#x}")
            }
            SharedMemError::AlreadyExists(id) => {
                write!(f, "shared object {id:#x} already exists")
            }
            SharedMemError::NotFound(id) => {
                write!(f, "shared object {id:#x} was not found")
            }
            SharedMemError::Host { id, detail } => {
                write!(f, "shared object {id:#x}: {detail}")
            }
        }
    }
}

impl std::error::Error for SharedMemError {}

/// Generates a process-local fallback id (used when no shared-memory broker
/// service is available, for example direct `Iokit`/kernel unit tests).
///
/// Broker-backed workers never use this for cross-worker objects; the broker
/// owns the session-unique id space.
pub fn allocate_local_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);

    loop {
        let current = NEXT.load(Ordering::Relaxed);
        if current != 0 {
            let next = current.wrapping_add(2).max(1);
            if NEXT
                .compare_exchange(current, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return current | 1;
            }
            continue;
        }
        let pid = u64::from(std::process::id());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let mixed = pid.rotate_left(32)
            ^ nanos.wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ 0x6d73_2d73_686d_656d;
        let candidate = mixed | 1;
        let next = candidate.wrapping_add(2).max(1);
        if NEXT
            .compare_exchange(0, next, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return candidate;
        }
    }
}

/// An owned host section handle for one shared-memory object.
///
/// Dropping closes this process's handle. The underlying section is destroyed
/// by the host once the last handle (canonical broker handle and every mapped
/// view/duplicate) is closed.
#[derive(Debug)]
pub struct SharedSection {
    id: u64,
    size: u64,
    #[cfg(windows)]
    handle: usize,
    #[cfg(not(windows))]
    _private: (),
}

impl SharedSection {
    /// Creates a fresh named section for `id`. Fails with
    /// [`SharedMemError::AlreadyExists`] if another live section already uses
    /// the id so objects can never alias accidentally.
    #[cfg(windows)]
    pub fn create(id: u64, size: u64) -> Result<Self, SharedMemError> {
        validate_section_size(size)?;
        if id == 0 {
            return Err(SharedMemError::Host {
                id,
                detail: "object id must be non-zero".into(),
            });
        }
        let name = wide(&section_name(id));
        let handle = unsafe {
            CreateFileMappingW(
                !0usize as *mut c_void,
                std::ptr::null_mut(),
                PAGE_READWRITE,
                (size >> 32) as u32,
                size as u32,
                name.as_ptr(),
            )
        };
        if handle.is_null() {
            return Err(SharedMemError::Host {
                id,
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        let last = unsafe { GetLastError() };
        if last == ERROR_ALREADY_EXISTS {
            unsafe {
                CloseHandle(handle);
            }
            return Err(SharedMemError::AlreadyExists(id));
        }
        Ok(Self {
            id,
            size,
            handle: handle as usize,
        })
    }

    /// Creates a fresh named section for `id` (non-Windows stub).
    #[cfg(not(windows))]
    pub fn create(id: u64, size: u64) -> Result<Self, SharedMemError> {
        validate_section_size(size)?;
        let _ = id;
        Err(SharedMemError::Unsupported)
    }

    /// Opens an existing section by id.
    #[cfg(windows)]
    pub fn open(id: u64) -> Result<Self, SharedMemError> {
        let name = wide(&section_name(id));
        let handle = unsafe { OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, name.as_ptr()) };
        if handle.is_null() {
            let err = std::io::Error::last_os_error();
            return Err(match err.raw_os_error() {
                Some(2) => SharedMemError::NotFound(id),
                _ => SharedMemError::Host {
                    id,
                    detail: err.to_string(),
                },
            });
        }
        Ok(Self {
            id,
            size: 0,
            handle: handle as usize,
        })
    }

    /// Opens an existing section by id (non-Windows stub).
    #[cfg(not(windows))]
    pub fn open(id: u64) -> Result<Self, SharedMemError> {
        Err(match id {
            0 => SharedMemError::NotFound(id),
            _ => SharedMemError::Unsupported,
        })
    }

    /// Validates that an existing section is present and returns whether this
    /// process can open it. Used by cleanup/regression tests.
    pub fn exists(id: u64) -> bool {
        Self::open(id).is_ok()
    }

    /// Object id this section belongs to.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Logical size passed when the section was created (zero when only
    /// opened without a known size).
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Raw section handle usable with `DuplicateHandle`/`MapViewOfFileEx`.
    #[cfg(windows)]
    pub fn handle(&self) -> usize {
        self.handle
    }

    /// Raw section handle (non-Windows stub; never called because create/open
    /// fail first).
    #[cfg(not(windows))]
    pub fn handle(&self) -> usize {
        0
    }
}

impl Drop for SharedSection {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            CloseHandle(self.handle as *mut c_void);
        }
    }
}

/// A host mapping of an existing shared-memory section.
///
/// This is the out-of-worker view used by host services such as the GPU/display
/// sidecar: it opens a session-local section by object id, without mapping it
/// into a guest address space. The mapping keeps its own section handle alive
/// and unmaps the view on drop. No guest memory-validation rules apply to this
/// host-side view.
#[derive(Debug)]
pub struct MappedSection {
    id: u64,
    len: usize,
    writable: bool,
    #[cfg(windows)]
    _section: SharedSection,
    #[cfg(windows)]
    base: *const u8,
    #[cfg(not(windows))]
    _private: (),
}

impl MappedSection {
    /// Maps the existing section `id` read-only with `size` bytes.
    pub fn open_read_only(id: u64, size: usize) -> Result<Self, SharedMemError> {
        Self::open_with_access(id, size, false)
    }

    /// Maps the existing section `id` read/write with `size` bytes.
    pub fn open_read_write(id: u64, size: usize) -> Result<Self, SharedMemError> {
        Self::open_with_access(id, size, true)
    }

    #[cfg(windows)]
    fn open_with_access(id: u64, size: usize, writable: bool) -> Result<Self, SharedMemError> {
        if size == 0 || size as u64 > MAX_SHARED_OBJECT_SIZE {
            return Err(SharedMemError::InvalidSize(size as u64));
        }
        let section = SharedSection::open(id)?;
        let access = if writable { FILE_MAP_WRITE } else { FILE_MAP_READ };
        let view = unsafe {
            MapViewOfFile(
                section.handle() as *mut c_void,
                access,
                0,
                0,
                size,
            )
        };
        if view.is_null() {
            return Err(SharedMemError::Host {
                id,
                detail: format!(
                    "MapViewOfFile failed: {}",
                    std::io::Error::last_os_error()
                ),
            });
        }
        Ok(Self {
            id,
            len: size,
            writable,
            _section: section,
            base: view as *const u8,
        })
    }

    #[cfg(not(windows))]
    fn open_with_access(id: u64, size: usize, _writable: bool) -> Result<Self, SharedMemError> {
        if size == 0 || size as u64 > MAX_SHARED_OBJECT_SIZE {
            return Err(SharedMemError::InvalidSize(size as u64));
        }
        Err(SharedMemError::Host {
            id,
            detail: "shared host sections are only implemented on Windows".to_string(),
        })
    }

    /// Object id of the mapped section.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Mapped length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the mapping is empty (always false for a live mapping).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether this handle may mutate the mapped bytes.
    pub fn is_writable(&self) -> bool {
        self.writable
    }

    /// Read-only view of the mapped bytes.
    pub fn as_slice(&self) -> &[u8] {
        #[cfg(windows)]
        {
            // SAFETY: the view was mapped for `len` bytes and lives as long as
            // `self`; read-only access is always permitted.
            unsafe { std::slice::from_raw_parts(self.base, self.len) }
        }
        #[cfg(not(windows))]
        {
            &[]
        }
    }

    /// Writable view of the mapped bytes; panics in debug builds if this
    /// mapping was opened read-only.
    pub fn as_slice_mut(&mut self) -> &mut [u8] {
        debug_assert!(self.writable, "mapped section is read-only");
        #[cfg(windows)]
        {
            // SAFETY: the view was mapped for `len` bytes with write access
            // when `writable` is true and lives as long as `self`.
            unsafe { std::slice::from_raw_parts_mut(self.base as *mut u8, self.len) }
        }
        #[cfg(not(windows))]
        {
            &mut []
        }
    }
}

impl Drop for MappedSection {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            UnmapViewOfFile(self.base as *const c_void);
        }
    }
}

fn validate_section_size(size: u64) -> Result<(), SharedMemError> {
    if size == 0
        || size > MAX_SHARED_OBJECT_SIZE
        || !size.is_multiple_of(SHARED_SECTION_GRANULARITY)
    {
        return Err(SharedMemError::InvalidSize(size));
    }
    Ok(())
}

/// Canonical named-section name for a shared object id.
pub fn section_name(id: u64) -> String {
    format!("{}{:016x}", name_prefix(), id)
}

#[cfg(windows)]
fn name_prefix() -> &'static str {
    SECTION_NAME_PREFIX
}

#[cfg(not(windows))]
fn name_prefix() -> &'static str {
    "macsandbox-shm-v1-"
}

#[cfg(windows)]
const PAGE_READWRITE: u32 = 0x04;
#[cfg(windows)]
const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;
#[cfg(windows)]
const FILE_MAP_READ: u32 = 0x0004;
#[cfg(windows)]
const FILE_MAP_WRITE: u32 = 0x0002;
#[cfg(windows)]
const ERROR_ALREADY_EXISTS: u32 = 183;

#[cfg(windows)]
type Handle = *mut c_void;

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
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
    fn GetLastError() -> u32;
    fn MapViewOfFile(
        h_file_mapping: Handle,
        dw_desired_access: u32,
        dw_file_offset_high: u32,
        dw_file_offset_low: u32,
        dw_number_of_bytes_to_map: usize,
    ) -> *mut c_void;
    fn UnmapViewOfFile(lp_base_address: *const c_void) -> i32;
}

#[cfg(windows)]
fn wide(name: &str) -> Vec<u16> {
    name.encode_utf16().chain(std::iter::once(0)).collect()
}
