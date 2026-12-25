//! Guest address-space bookkeeping and host mappings.
//!
//! Guest virtual addresses are mapped one-to-one into the sandbox process, so
//! a guest pointer is also a host pointer. Every access is gated by a
//! sandbox-owned page table (4 KiB host-page granule) that records read,
//! write and execute permissions only for pages allocated by [`GuestMemory`].
//! Host memory that was not mapped through `GuestMemory` is never in the page
//! table and is never touched by guest memory operations.

use std::ffi::c_void;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

/// Permission bit: guest page may be read.
/// Small sealed non-executable data runs (e.g. dyld's `__TPRO_CONST`
/// per-process state) are captured in fork snapshots instead of relying on
/// pristine cache-file contents.
const SEALED_RO_RUNTIME_MAX: usize = 1024 * 1024;

pub const PAGE_READ: u8 = 1;
/// Permission bit: guest page may be written.
pub const PAGE_WRITE: u8 = 2;
/// Permission bit: guest page may be fetched as code.
pub const PAGE_EXEC: u8 = 4;

/// Copy/access direction used by [`GuestMemory::validate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Exec,
}

impl Access {
    const fn bits(self) -> u8 {
        match self {
            Access::Read => PAGE_READ,
            Access::Write => PAGE_WRITE,
            Access::Exec => PAGE_EXEC,
        }
    }
}

/// Why a memory operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryError {
    OutOfMemory {
        size: usize,
        detail: String,
    },
    FixedMappingUnavailable {
        addr: u64,
        size: usize,
        detail: String,
    },
    /// The host process already has memory mapped where a fixed guest
    /// mapping is required. Guest memory is identity-mapped, so the caller
    /// can retry in a fresh host address-space layout (host ASLR chooses new
    /// thread-stack/heap locations).
    HostMappingOccupied {
        addr: u64,
        size: usize,
        detail: String,
    },
    InvalidRange {
        addr: u64,
        size: usize,
    },
    ProtectFailed {
        addr: u64,
        size: usize,
        detail: String,
    },
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemoryError::OutOfMemory { size, detail } => {
                write!(
                    f,
                    "could not allocate {size} bytes of guest memory: {detail}"
                )
            }
            MemoryError::FixedMappingUnavailable { addr, size, detail } => write!(
                f,
                "could not map {size} bytes at guest address {addr:#x}: {detail}"
            ),
            MemoryError::HostMappingOccupied { addr, size, detail } => write!(
                f,
                "host address space already occupies guest mapping range {addr:#x}+{size:#x}: {detail}"
            ),
            MemoryError::InvalidRange { addr, size } => {
                write!(f, "invalid guest memory range {addr:#x}+{size:#x}")
            }
            MemoryError::ProtectFailed { addr, size, detail } => {
                write!(
                    f,
                    "could not change protection of {addr:#x}+{size:#x}: {detail}"
                )
            }
        }
    }
}

impl std::error::Error for MemoryError {}

/// One host-page-granular range of mapped guest pages with uniform
/// permissions. Runs are sorted, non-overlapping, and never adjacent with the
/// same permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PageRun {
    start: u64,
    end: u64,
    perms: u8,
}

/// How a host allocation is backed, which also determines how it must be
/// released. Private allocations come from `VirtualAlloc`/`mmap`; shared views
/// are copy-on-write (shared cache) or direct writable/readonly views of a
/// cross-process section (memory entries and IOSurface backings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MappingKind {
    Private,
    SharedView { handle: usize },
    SharedObject {
        handle: usize,
        object_id: u64,
        /// Object byte offset corresponding to the host view base
        /// (`HostAlloc::start`), aligned down to the host view granularity.
        offset: u64,
        /// Total backing section size of the shared object.
        section_size: u64,
    },
}

/// Describes a guest range that is backed by a cross-process shared section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedBacking {
    /// Broker-assigned shared object id.
    pub object_id: u64,
    /// Byte offset of the range start inside the shared object.
    pub offset: u64,
    /// Length of the described range.
    pub size: u64,
    /// Total backing section size allocated for the object.
    pub backing_size: u64,
    /// Intersection of guest permissions across every page in the range.
    pub perms: u8,
}

impl SharedBacking {
    pub fn writable(self) -> bool {
        self.perms & PAGE_WRITE != 0
    }
}

/// A host allocation owned by [`GuestMemory`].
///
/// Host allocations are tracked separately from guest page permissions so
/// host release/protect operations are only ever applied to spans this object
/// created. Windows `VirtualFree(MEM_RELEASE)` requires releasing the whole
/// reservation, so partial guest unmaps keep the allocation until its last
/// mapped page is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostAlloc {
    start: u64,
    len: u64,
    /// Sealed allocations (the pre-mapped shared cache) cannot be unmapped
    /// or shrunk by guest `munmap`/`vm_deallocate`; the shared cache is a
    /// system mapping in real macOS, and dyld's old-dyld unmap loop walks a
    /// header that overlaps it.
    sealed: bool,
    kind: MappingKind,
}

impl HostAlloc {
    fn end(self) -> u64 {
        self.start + self.len
    }

    /// Copy-on-write shared cache view (uses writable-copy host protections
    /// and can be refreshed from the canonical section contents).
    fn is_cow_view(self) -> bool {
        matches!(self.kind, MappingKind::SharedView { .. })
    }

    /// True for both COW shared views and actual shared-object mappings.
    fn is_shared_view(self) -> bool {
        matches!(
            self.kind,
            MappingKind::SharedView { .. } | MappingKind::SharedObject { .. }
        )
    }

}

/// Saved page-table run plus optional host bytes captured before a private
/// allocation is replaced with a shared-object view.
struct SavedRun {
    start: u64,
    end: u64,
    perms: u8,
    bytes: Option<Vec<u8>>,
}

/// Immutable snapshot of the guest page table read lock-free by the JIT
/// memory validator. Published snapshots are replaced under a writer lease
/// and freed only when no validator reader can still observe them.
#[derive(Debug)]
struct PageTableSnapshot {
    runs: Vec<PageRun>,
}

/// Synchronizes lock-free page-table validation with page-table/host-memory
/// mutations.
///
/// Readers (JIT memory callbacks) acquire a lease with two atomic operations;
/// writers (mmap/mprotect/munmap) set `writer_active`, wait for in-flight
/// accesses to finish, mutate host mappings and publish a new snapshot, then
/// release the writer lease. New readers spin briefly behind a writer instead
/// of racing host unmaps. This is a tiny reader-writer gate with no OS lock
/// on the hot validation path.
#[derive(Debug)]
struct PageTableShared {
    current: AtomicPtr<PageTableSnapshot>,
    readers: AtomicUsize,
    writer_active: AtomicUsize,
}

impl PageTableShared {
    fn new() -> Self {
        let initial = Box::into_raw(Box::new(PageTableSnapshot { runs: Vec::new() }));
        Self {
            current: AtomicPtr::new(initial),
            readers: AtomicUsize::new(0),
            writer_active: AtomicUsize::new(0),
        }
    }

    /// Acquires a read lease, blocking (spinning) while a writer is active.
    fn acquire_read(&self) {
        loop {
            if self.writer_active.load(Ordering::SeqCst) != 0 {
                std::hint::spin_loop();
                continue;
            }
            self.readers.fetch_add(1, Ordering::SeqCst);
            if self.writer_active.load(Ordering::SeqCst) == 0 {
                return;
            }
            self.readers.fetch_sub(1, Ordering::SeqCst);
            std::hint::spin_loop();
        }
    }

    fn release_read(&self) {
        self.readers.fetch_sub(1, Ordering::SeqCst);
    }

    fn read(&self) -> ReadLease<'_> {
        self.acquire_read();
        ReadLease { shared: self }
    }

    /// Current immutable page-table runs. Caller must hold a read lease (or
    /// otherwise prevent writers from swapping the snapshot).
    fn runs(&self) -> &[PageRun] {
        let ptr = self.current.load(Ordering::SeqCst);
        debug_assert!(!ptr.is_null());
        // SAFETY: writers only free the old snapshot after all read leases are
        // released, and initial snapshot is non-null.
        unsafe { &(*ptr).runs }
    }

    /// Begins a writer critical section: waits until all in-flight JIT memory
    /// accesses have released their leases and prevents new ones from
    /// starting. Callers serialize writers (kernel operations are serialized
    /// under the runtime's kernel lock).
    fn begin_write(&self) -> WriteLease<'_> {
        while self
            .writer_active
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            std::hint::spin_loop();
        }
        while self.readers.load(Ordering::SeqCst) != 0 {
            std::hint::spin_loop();
        }
        WriteLease { shared: self }
    }

    fn replace_snapshot(&self, runs: &[PageRun]) {
        let new = Box::into_raw(Box::new(PageTableSnapshot {
            runs: runs.to_vec(),
        }));
        let old = self.current.swap(new, Ordering::SeqCst);
        if !old.is_null() {
            // SAFETY: no reader holds the old snapshot: writers waited for
            // readers to drain before beginning and block new readers.
            unsafe {
                drop(Box::from_raw(old));
            }
        }
    }
}

struct ReadLease<'a> {
    shared: &'a PageTableShared,
}

impl Drop for ReadLease<'_> {
    fn drop(&mut self) {
        self.shared.release_read();
    }
}

/// Validates `[addr, addr+len)` with permission mask `bits` against immutable
/// page-table runs. Caller must guarantee `runs` is the active snapshot.
fn validate_runs(runs: &[PageRun], addr: u64, len: u64, bits: u8) -> bool {
    if bits == 0 || bits & !(PAGE_READ | PAGE_WRITE | PAGE_EXEC) != 0 {
        return false;
    }
    if len == 0 {
        return true;
    }
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    let last_page = (end - 1) & !(PAGE_SIZE as u64 - 1);
    let mut page = addr & !(PAGE_SIZE as u64 - 1);
    loop {
        // Runs are sorted and non-overlapping: partition_point locates the
        // first run starting above `page`; the candidate is the one before it.
        let index = runs.partition_point(|r| r.start <= page);
        if index == 0 {
            return false;
        }
        let run = runs[index - 1];
        if page >= run.end {
            return false;
        }
        if run.perms & bits != bits {
            return false;
        }
        if run.end > last_page {
            return true;
        }
        page = run.end;
        if page == 0 {
            return true;
        }
    }
}

struct WriteLease<'a> {
    shared: &'a PageTableShared,
}

impl Drop for WriteLease<'_> {
    fn drop(&mut self) {
        self.shared.writer_active.store(0, Ordering::SeqCst);
    }
}

impl Drop for PageTableShared {
    fn drop(&mut self) {
        let ptr = *self.current.get_mut();
        if !ptr.is_null() {
            // SAFETY: uniquely owned at drop, no readers remain.
            unsafe {
                drop(Box::from_raw(ptr));
            }
        }
    }
}

/// One host allocation recorded in a fork snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkMemoryAlloc {
    pub start: u64,
    pub len: u64,
    pub sealed: bool,
}

/// One mapped run in a fork snapshot. `data` is `None` for uncommitted
/// (`perms == 0`) pages and for read-only sealed shared-cache pages that the
/// child reconstructs from the cache files; otherwise it holds the bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkMemoryRun {
    pub start: u64,
    pub end: u64,
    pub perms: u8,
    pub data: Option<Vec<u8>>,
}

/// Serializable guest address-space snapshot used to start a forked child
/// worker at the same memory image as its parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkMemorySnapshot {
    pub allocs: Vec<ForkMemoryAlloc>,
    pub runs: Vec<ForkMemoryRun>,
}

/// Tracks mapped guest memory pages and their permissions.
pub struct GuestMemory {
    runs: Vec<PageRun>,
    allocs: Vec<HostAlloc>,
    /// Incremented whenever the guest page table changes (map/unmap/protect).
    /// The runtime compares this after syscalls to invalidate translated code
    /// when execute permissions or mappings change.
    generation: u64,
    /// Set when a fixed guest mapping could not be created because the host
    /// process already has memory at that address. The runtime turns this into
    /// [`crate::RunError`]-level relayout so the CLI can retry with a fresh
    /// host address-space layout.
    host_collision: bool,
    /// Shared lock-free snapshot used by JIT memory validators on any thread.
    shared: Arc<PageTableShared>,
}

impl Default for GuestMemory {
    fn default() -> Self {
        Self::new()
    }
}

impl GuestMemory {
    pub fn new() -> Self {
        Self {
            runs: Vec::new(),
            allocs: Vec::new(),
            generation: 0,
            host_collision: false,
            shared: Arc::new(PageTableShared::new()),
        }
    }

    /// Monotonic counter bumped on every guest page-table change.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Drops every non-sealed guest allocation (image, stack, heap, commpage)
    /// while keeping sealed system mappings such as the pre-mapped shared
    /// cache. Used to rebuild guest memory in place for `execve`.
    pub fn reset_preserving_sealed(&mut self) {
        let shared = Arc::clone(&self.shared);
        let _writer = shared.begin_write();
        let mut kept = Vec::new();
        for alloc in self.allocs.drain(..) {
            if alloc.sealed {
                kept.push(alloc);
            } else {
                platform::unmap(alloc.start, alloc.len as usize, alloc.kind);
            }
        }
        self.allocs = kept;
        self.runs.retain(|run| {
            self.allocs
                .iter()
                .any(|alloc| run.start >= alloc.start && run.end <= alloc.end())
        });
        self.generation = self.generation.wrapping_add(1);
        self.host_collision = false;
        self.shared.replace_snapshot(&self.runs);
    }

    /// Reloads every sealed shared-section view at its existing guest address
    /// from the section's canonical contents, dropping private copy-on-write
    /// modifications while reusing the section's shared physical pages.
    ///
    /// Used across in-place `execve`: the cache's read-only pages stay backed
    /// by the same shared pages, while writable cache data and dyld's
    /// per-process writes (`__TPRO_CONST`, mprotected subranges) return to
    /// their pristine state for the new image. Returns how many shared views
    /// were refreshed.
    pub fn refresh_shared_sealed_views(&mut self) -> Result<usize, MemoryError> {
        let shared = Arc::clone(&self.shared);
        let _writer = shared.begin_write();
        let shared_views: Vec<HostAlloc> = self
            .allocs
            .iter()
            .copied()
            .filter(|alloc| alloc.sealed && alloc.is_cow_view())
            .collect();
        let mut refreshed = 0;
        for alloc in shared_views {
            let MappingKind::SharedView { handle } = alloc.kind else {
                continue;
            };
            platform::refresh_shared_view(alloc.start, alloc.len as usize, handle)?;
            self.set_runs(alloc.start, alloc.end(), PAGE_READ | PAGE_WRITE);
            refreshed += 1;
        }
        Ok(refreshed)
    }

    /// True when `[addr, addr + size)` lies inside a sealed guest allocation.
    pub fn is_sealed_mapping(&self, addr: u64, size: usize) -> bool {
        let Some(end) = addr.checked_add(size as u64) else {
            return false;
        };
        self.allocs
            .iter()
            .any(|a| a.sealed && a.start <= addr && end <= a.end())
    }

    /// Number of sealed shared-section views currently mapped.
    pub fn shared_sealed_view_count(&self) -> usize {
        self.allocs
            .iter()
            .filter(|a| a.sealed && a.is_cow_view())
            .count()
    }

    /// Maps a view of a host shared section at exactly `addr`. `section_handle`
    /// is a platform section handle ([`Self::map_shared_view`] duplicates it).
    /// A copy-on-write view (`writable == false`) shares clean host pages with
    /// other processes and keeps writes private; a writable view is used by
    /// the section creator to populate it once.
    ///
    /// Only Windows currently provides cross-process section views; other
    /// hosts report a fixed-mapping failure and callers fall back to private
    /// mappings.
    pub fn map_shared_view(
        &mut self,
        addr: u64,
        size: usize,
        section_handle: usize,
        writable: bool,
    ) -> Result<(), MemoryError> {
        let Some(page_size) = page_align(size) else {
            return Err(MemoryError::InvalidRange { addr, size });
        };
        if page_size == 0 || !is_page_aligned(addr) {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        let Some(end) = addr.checked_add(page_size as u64) else {
            return Err(MemoryError::InvalidRange { addr, size });
        };
        if self.overlaps_allocs(addr, end) {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        #[cfg(windows)]
        {
            let shared = Arc::clone(&self.shared);
            let _writer = shared.begin_write();
            let size = page_size;
            let handle = match platform::map_shared_view(addr, size, section_handle, writable) {
                Ok(handle) => handle,
                Err(err) => {
                    if matches!(err, MemoryError::HostMappingOccupied { .. }) {
                        self.host_collision = true;
                    }
                    return Err(err);
                }
            };
            self.insert_alloc(HostAlloc {
                start: addr,
                len: size as u64,
                sealed: false,
                kind: MappingKind::SharedView { handle },
            });
            self.set_runs(addr, addr + size as u64, PAGE_READ | PAGE_WRITE);
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = (section_handle, writable);
            Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: "shared host sections are only implemented on Windows".to_string(),
            })
        }
    }

    /// Returns the shared-memory backing metadata for a guest range wholly
    /// inside one shared-object mapping. The range must be mapped and
    /// readable; `perms` is the intersection of its page permissions.
    pub fn shared_backing(&self, addr: u64, size: usize) -> Option<SharedBacking> {
        if size == 0 {
            return None;
        }
        let end = addr.checked_add(size as u64)?;
        let alloc = self
            .allocs
            .iter()
            .find(|a| a.start <= addr && end <= a.end())?;
        let MappingKind::SharedObject {
            object_id,
            offset,
            section_size,
            ..
        } = alloc.kind
        else {
            return None;
        };
        let mut page = addr;
        let mut perms = PAGE_READ | PAGE_WRITE | PAGE_EXEC;
        while page < end {
            let index = self.run_index_containing(page)?;
            let run = self.runs[index];
            if run.end <= page {
                return None;
            }
            perms &= run.perms;
            page = run.end.min(end);
        }
        Some(SharedBacking {
            object_id,
            offset: offset + (addr - alloc.start),
            size: size as u64,
            backing_size: section_size,
            perms,
        })
    }

    /// Computes the 64 KiB-aligned host block and section size that a private
    /// guest range must be promoted to so it can be remapped onto a shared
    /// host section view. The block must lie wholly inside one private,
    /// unsealed host allocation.
    pub fn shared_promotion_block(
        &self,
        addr: u64,
        size: usize,
    ) -> Result<(u64, u64), MemoryError> {
        let gran = crate::sharedmem::SHARED_SECTION_GRANULARITY;
        if size == 0 {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        let end = addr
            .checked_add(size as u64)
            .ok_or(MemoryError::InvalidRange { addr, size })?;
        let block_base = addr & !(gran - 1);
        let block_end = end
            .checked_add(gran - 1)
            .map(|v| v & !(gran - 1))
            .ok_or(MemoryError::InvalidRange { addr, size })?;
        let Some(index) = self.allocs.iter().position(|a| {
            let host_end = a.start.saturating_add(
                a.len
                    .checked_add(gran - 1)
                    .map(|v| v & !(gran - 1))
                    .unwrap_or(u64::MAX),
            );
            a.start <= block_base && block_end <= host_end
        }) else {
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: "range is not covered by a promotable private allocation".into(),
            });
        };
        let alloc = self.allocs[index];
        if alloc.kind != MappingKind::Private || alloc.sealed {
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: "range is already shared or sealed".into(),
            });
        }
        for (other_index, other) in self.allocs.iter().enumerate() {
            if other_index != index && other.start < block_end && other.end() > block_base {
                return Err(MemoryError::FixedMappingUnavailable {
                    addr,
                    size,
                    detail: "promotion block spans multiple host allocations".into(),
                });
            }
        }
        Ok((block_base, block_end - block_base))
    }

    fn capture_saved_runs(&self, alloc_start: u64, alloc_end: u64) -> Vec<SavedRun> {
        let mut saved = Vec::new();
        for run in &self.runs {
            let start = run.start.max(alloc_start);
            let end = run.end.min(alloc_end);
            if start >= end {
                continue;
            }
            let bytes = if run.perms != 0 {
                // SAFETY: the run lies in this GuestMemory allocation and
                // host protections grant read access for every nonzero guest
                // permission set.
                Some(unsafe {
                    std::slice::from_raw_parts(start as *const u8, (end - start) as usize)
                        .to_vec()
                })
            } else {
                None
            };
            saved.push(SavedRun {
                start,
                end,
                perms: run.perms,
                bytes,
            });
        }
        saved
    }

    fn restore_saved_runs(
        &mut self,
        piece_start: u64,
        piece_end: u64,
        saved: &[SavedRun],
    ) -> Result<(), MemoryError> {
        for run in saved {
            let start = run.start.max(piece_start);
            let end = run.end.min(piece_end);
            if start >= end {
                continue;
            }
            if let Some(bytes) = &run.bytes {
                let lo = (start - run.start) as usize;
                let hi = (end - run.start) as usize;
                if hi <= bytes.len() {
                    // SAFETY: [start, end) is inside the freshly mapped host
                    // piece, which is writable at this point.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            bytes[lo..hi].as_ptr(),
                            start as *mut u8,
                            hi - lo,
                        );
                    }
                }
            }
            platform::protect(start, (end - start) as usize, run.perms as u32, false)?;
            self.set_runs(start, end, run.perms);
        }
        Ok(())
    }

    fn remap_private_piece(
        &mut self,
        start: u64,
        end: u64,
        saved: &[SavedRun],
    ) -> Result<(), MemoryError> {
        if start >= end {
            return Ok(());
        }
        self.map_fresh(start, end, &[], true)?;
        self.remove_runs(start, end);
        self.restore_saved_runs(start, end, saved)
    }

    /// Promotes the 64 KiB-aligned private block `[block_base, block_end)` to a
    /// writable view of `section_handle`, preserving bytes and guest page
    /// permissions of every mapped run in the allocation. The rest of the
    /// original allocation (before/after the block) is rebuilt as private
    /// mappings at the same addresses with its original content/perms.
    ///
    /// The new allocation is recorded with shared-object metadata so later
    /// writes through the original range and through every memory-entry view
    /// hit the same physical pages.
    pub fn promote_block_to_shared(
        &mut self,
        block_base: u64,
        block_len: u64,
        section_size: u64,
        section_handle: usize,
        object_id: u64,
    ) -> Result<(), MemoryError> {
        let gran = crate::sharedmem::SHARED_SECTION_GRANULARITY;
        if block_len == 0
            || !block_base.is_multiple_of(gran)
            || !block_len.is_multiple_of(gran)
            || block_len > section_size
        {
            return Err(MemoryError::InvalidRange {
                addr: block_base,
                size: block_len as usize,
            });
        }
        let block_end = block_base + block_len;
        let Some(index) = self.allocs.iter().position(|a| {
            let host_end = a.start.saturating_add(
                a.len
                    .checked_add(gran - 1)
                    .map(|v| v & !(gran - 1))
                    .unwrap_or(u64::MAX),
            );
            a.start <= block_base && block_end <= host_end
        }) else {
            return Err(MemoryError::FixedMappingUnavailable {
                addr: block_base,
                size: block_len as usize,
                detail: "range is not covered by a promotable private allocation".into(),
            });
        };
        let alloc = self.allocs[index];
        if alloc.kind != MappingKind::Private || alloc.sealed {
            return Err(MemoryError::FixedMappingUnavailable {
                addr: block_base,
                size: block_len as usize,
                detail: "range is already shared or sealed".into(),
            });
        }
        for (other_index, other) in self.allocs.iter().enumerate() {
            if other_index != index && other.start < block_end && other.end() > block_base {
                return Err(MemoryError::FixedMappingUnavailable {
                    addr: block_base,
                    size: block_len as usize,
                    detail: "promotion block spans multiple host allocations".into(),
                });
            }
        }
        let saved = self.capture_saved_runs(alloc.start, alloc.end());
        self.allocs.remove(index);
        self.remove_runs(alloc.start, alloc.end());
        platform::unmap(alloc.start, alloc.len as usize, alloc.kind);

        self.remap_private_piece(alloc.start, block_base, &saved)?;

        let handle = match platform::map_shared_object(
            block_base,
            block_len as usize,
            section_handle,
            0,
        ) {
            Ok(handle) => handle,
            Err(err) => {
                if matches!(err, MemoryError::HostMappingOccupied { .. }) {
                    self.host_collision = true;
                }
                // Best effort: put the original private mapping back so the
                // caller can still use memory after a failed export.
                let _ = self.remap_private_piece(
                    block_base,
                    alloc.end().min(block_base + block_len),
                    &saved,
                );
                let _ = self.remap_private_piece(
                    (block_base + block_len).min(alloc.end()),
                    alloc.end(),
                    &saved,
                );
                return Err(err);
            }
        };
        self.insert_alloc(HostAlloc {
            start: block_base,
            len: block_len,
            sealed: false,
            kind: MappingKind::SharedObject {
                handle,
                object_id,
                offset: 0,
                section_size,
            },
        });
        self.restore_saved_runs(block_base, block_end, &saved)?;
        self.remap_private_piece(block_end.min(alloc.end()), alloc.end(), &saved)?;
        Ok(())
    }

    /// Maps a shared object view at a caller-chosen guest address. On Windows
    /// the view base must be 64 KiB aligned, so the host view starts at
    /// `guest_addr - (object_offset % 64 KiB)`; non-zero object offsets are
    /// therefore representable when that host base is aligned and free.
    pub fn map_shared_object_fixed(
        &mut self,
        guest_addr: u64,
        size: usize,
        section_handle: usize,
        object_offset: u64,
        section_size: u64,
        object_id: u64,
    ) -> Result<(), MemoryError> {
        let gran = crate::sharedmem::SHARED_SECTION_GRANULARITY;
        let Some(page_size) = page_align(size) else {
            return Err(MemoryError::InvalidRange {
                addr: guest_addr,
                size,
            });
        };
        if page_size == 0 || !is_page_aligned(guest_addr) {
            return Err(MemoryError::InvalidRange {
                addr: guest_addr,
                size,
            });
        }
        let aligned_offset = object_offset & !(gran - 1);
        let delta = object_offset - aligned_offset;
        if !delta.is_multiple_of(PAGE_SIZE as u64) {
            return Err(MemoryError::InvalidRange {
                addr: guest_addr,
                size,
            });
        }
        let Some(host_base) = guest_addr.checked_sub(delta) else {
            return Err(MemoryError::InvalidRange {
                addr: guest_addr,
                size,
            });
        };
        if !host_base.is_multiple_of(gran) {
            return Err(MemoryError::FixedMappingUnavailable {
                addr: guest_addr,
                size,
                detail: format!(
                    "host view base {host_base:#x} is not aligned to {gran:#x} for object offset {object_offset:#x}"
                ),
            });
        }
        let view_len = delta
            .checked_add(page_size as u64)
            .ok_or(MemoryError::InvalidRange {
                addr: guest_addr,
                size,
            })?;
        let view_len_usize = usize::try_from(view_len).map_err(|_| MemoryError::InvalidRange {
            addr: guest_addr,
            size,
        })?;
        if aligned_offset
            .checked_add(view_len)
            .is_none_or(|end| end > section_size)
        {
            return Err(MemoryError::InvalidRange {
                addr: guest_addr,
                size,
            });
        }
        let host_end = host_base
            .checked_add(view_len)
            .ok_or(MemoryError::InvalidRange {
                addr: guest_addr,
                size,
            })?;
        let guest_end = guest_addr
            .checked_add(page_size as u64)
            .ok_or(MemoryError::InvalidRange {
                addr: guest_addr,
                size,
            })?;
        if self.overlaps_allocs(host_base, host_end) || self.overlaps_runs(guest_addr, guest_end) {
            return Err(MemoryError::HostMappingOccupied {
                addr: guest_addr,
                size,
                detail: "requested guest range overlaps an existing mapping".into(),
            });
        }
        let shared = Arc::clone(&self.shared);
        let _writer = shared.begin_write();
        let handle = match platform::map_shared_object(
            host_base,
            view_len_usize,
            section_handle,
            aligned_offset,
        ) {
            Ok(handle) => handle,
            Err(err) => {
                if matches!(err, MemoryError::HostMappingOccupied { .. }) {
                    self.host_collision = true;
                }
                return Err(err);
            }
        };
        self.insert_alloc(HostAlloc {
            start: host_base,
            len: view_len,
            sealed: false,
            kind: MappingKind::SharedObject {
                handle,
                object_id,
                offset: aligned_offset,
                section_size,
            },
        });
        self.set_runs(guest_addr, guest_end, PAGE_READ | PAGE_WRITE);
        Ok(())
    }

    /// Maps a shared object view at a fresh guest address aligned to
    /// `alignment` (a power of two at least the 16 KiB guest page). Returns the
    /// guest address corresponding to `object_offset`.
    pub fn map_shared_object_anywhere(
        &mut self,
        size: usize,
        alignment: u64,
        section_handle: usize,
        object_offset: u64,
        section_size: u64,
        object_id: u64,
    ) -> Result<u64, MemoryError> {
        let gran = crate::sharedmem::SHARED_SECTION_GRANULARITY;
        let Some(page_size) = page_align(size) else {
            return Err(MemoryError::InvalidRange { addr: 0, size });
        };
        if page_size == 0
            || alignment < crate::abi::GUEST_PAGE_SIZE
            || !alignment.is_power_of_two()
            || !alignment.is_multiple_of(crate::abi::GUEST_PAGE_SIZE)
        {
            return Err(MemoryError::InvalidRange { addr: 0, size });
        }
        let aligned_offset = object_offset & !(gran - 1);
        let delta = object_offset - aligned_offset;
        if !delta.is_multiple_of(PAGE_SIZE as u64)
            || !delta.is_multiple_of(alignment)
        {
            return Err(MemoryError::InvalidRange { addr: 0, size });
        }
        let view_len = delta
            .checked_add(page_size as u64)
            .ok_or(MemoryError::InvalidRange { addr: 0, size })?;
        if aligned_offset
            .checked_add(view_len)
            .is_none_or(|end| end > section_size)
        {
            return Err(MemoryError::InvalidRange { addr: 0, size });
        }
        let view_len_usize = usize::try_from(view_len)
            .map_err(|_| MemoryError::InvalidRange { addr: 0, size })?;
        let host_align = alignment.max(gran);
        let align_up = |value: u64| -> Option<u64> {
            value
                .checked_add(host_align - 1)
                .map(|v| v & !(host_align - 1))
        };
        const ARENA_BASE: u64 = 0x0000_0100_0000_0000;
        const ARENA_LIMIT: u64 = 0x0000_7fff_0000_0000;
        let mut at = ARENA_BASE;
        let shared = Arc::clone(&self.shared);
        let _writer = shared.begin_write();
        for _ in 0..1_000_000 {
            let Some(aligned_at) = align_up(at) else {
                break;
            };
            at = aligned_at;
            let Some(candidate_end) = at.checked_add(view_len) else {
                break;
            };
            if candidate_end > ARENA_LIMIT {
                break;
            }
            let mut bumped = at;
            for alloc in &self.allocs {
                if at < alloc.end() && alloc.start < candidate_end {
                    let next = align_up(alloc.end()).unwrap_or(ARENA_LIMIT);
                    if next > bumped {
                        bumped = next;
                    }
                }
            }
            if bumped != at {
                if bumped >= ARENA_LIMIT {
                    break;
                }
                at = bumped;
                continue;
            }
            match platform::map_shared_object(at, view_len_usize, section_handle, aligned_offset)
            {
                Ok(handle) => {
                    self.insert_alloc(HostAlloc {
                        start: at,
                        len: view_len,
                        sealed: false,
                        kind: MappingKind::SharedObject {
                            handle,
                            object_id,
                            offset: aligned_offset,
                            section_size,
                        },
                    });
                    let guest_addr = at + delta;
                    self.set_runs(
                        guest_addr,
                        guest_addr + page_size as u64,
                        PAGE_READ | PAGE_WRITE,
                    );
                    return Ok(guest_addr);
                }
                Err(MemoryError::HostMappingOccupied { .. }) => {
                    let next = align_up(candidate_end).unwrap_or(ARENA_LIMIT);
                    if next <= at {
                        break;
                    }
                    at = next;
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        Err(MemoryError::OutOfMemory {
            size,
            detail: "guest shared-mapping arena exhausted".into(),
        })
    }

    /// True if a fixed guest mapping failed because the host already had
    /// memory mapped at the requested address range (for example a host
    /// thread stack placed there by Windows ASLR). Guest memory itself was
    /// not modified. Callers can retry in a fresh process layout.
    pub fn host_collision(&self) -> bool {
        self.host_collision
    }

    /// Captures the guest address space for fork. Non-sealed allocations carry
    /// their mapped bytes; the sealed shared-cache region only carries its
    /// writable runs (read-only cache pages are rebuilt from the cache files
    /// by the child worker).
    pub fn export_fork_snapshot(&self) -> ForkMemorySnapshot {
        let allocs = self
            .allocs
            .iter()
            .map(|a| ForkMemoryAlloc {
                start: a.start,
                len: a.len,
                sealed: a.sealed,
            })
            .collect();
        let mut runs = Vec::with_capacity(self.runs.len());
        for run in &self.runs {
            let len = (run.end - run.start) as usize;
            let in_sealed = self
                .allocs
                .iter()
                .any(|a| a.sealed && a.start <= run.start && run.end <= a.end());
            // Sealed read-only cache pages are normally rebuilt from the
            // cache files by the child worker. Small non-executable sealed
            // data runs are the exception: dyld populates per-process state
            // such as `__TPRO_CONST` there after mapping the cache and then
            // protects it read-only, so the file contents are stale/zero.
            let preserve_small_sealed_ro = in_sealed
                && run.perms & (PAGE_WRITE | PAGE_EXEC) == 0
                && len <= SEALED_RO_RUNTIME_MAX;
            let data = if run.perms == 0
                || (in_sealed && run.perms & PAGE_WRITE == 0 && !preserve_small_sealed_ro)
            {
                None
            } else {
                // SAFETY: the run is inside a live host allocation owned by
                // this GuestMemory and has nonzero permissions; Windows/Linux
                // maps readable pages for any nonzero protection.
                let slice = unsafe { std::slice::from_raw_parts(run.start as *const u8, len) };
                Some(slice.to_vec())
            };
            runs.push(ForkMemoryRun {
                start: run.start,
                end: run.end,
                perms: run.perms,
                data,
            });
        }
        ForkMemorySnapshot { allocs, runs }
    }

    /// Restores a snapshot produced by [`Self::export_fork_snapshot`] into a
    /// fresh `GuestMemory` that already has any sealed shared-cache mapping
    /// mapped at the same address (or has no sealed mappings if the parent had
    /// none). Replaces all non-sealed mappings.
    pub fn import_fork_snapshot(
        &mut self,
        snapshot: &ForkMemorySnapshot,
    ) -> Result<(), MemoryError> {
        // Validate sealed allocations match the mappings this worker created.
        for alloc in &snapshot.allocs {
            if !alloc.sealed {
                continue;
            }
            let present = self.allocs.iter().any(|a| {
                a.sealed && a.start == alloc.start && a.len == alloc.len
            });
            if !present {
                return Err(MemoryError::InvalidRange {
                    addr: alloc.start,
                    size: alloc.len as usize,
                });
            }
        }
        self.reset_preserving_sealed();
        // Rebuild sealed runs from the snapshot (permissions and writable data).
        for alloc in snapshot.allocs.iter().filter(|a| a.sealed) {
            let shared_view = self
                .allocs
                .iter()
                .find(|a| a.sealed && a.start == alloc.start && a.len == alloc.len)
                .is_some_and(|a| a.is_shared_view());
            for run in snapshot.runs.iter().filter(|r| {
                r.start >= alloc.start && r.end <= alloc.start + alloc.len && r.end > r.start
            }) {
                let len = (run.end - run.start) as usize;
                if let Some(data) = &run.data {
                    if run.perms != 0 && run.perms & PAGE_WRITE == 0 {
                        platform::protect(
                            run.start,
                            len,
                            (PAGE_READ | PAGE_WRITE) as u32,
                            shared_view,
                        )?;
                    }
                    // SAFETY: sealed allocation is owned by this GuestMemory
                    // and protected writable for a snapshot run that carries
                    // data.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            data.as_ptr(),
                            run.start as *mut u8,
                            data.len().min(len),
                        );
                    }
                }
                if run.perms != 0 {
                    platform::protect(run.start, len, run.perms as u32, shared_view)?;
                }
                self.set_runs(run.start, run.end, run.perms);
            }
        }
        // Recreate every non-sealed allocation and its mapped runs.
        for alloc in snapshot.allocs.iter().filter(|a| !a.sealed) {
            if alloc.len == 0 {
                continue;
            }
            self.map_fixed_reserved(alloc.start, alloc.len as usize)?;
            for run in snapshot.runs.iter() {
                let start = run.start.max(alloc.start);
                let end = run.end.min(alloc.start + alloc.len);
                if start >= end || run.perms == 0 {
                    continue;
                }
                let len = (end - start) as usize;
                let offset = (start - run.start) as usize;
                let empty: &[u8] = &[];
                let data = match &run.data {
                    Some(d) if offset + len <= d.len() => &d[offset..offset + len],
                    _ => empty,
                };
                let writable = run.perms & PAGE_WRITE != 0;
                self.map_fixed_replace(start, len, data, writable)?;
                self.protect(start, len, run.perms as u32)?;
            }
        }
        Ok(())
    }

    /// Maps `size` bytes at exactly `addr` and copies `data` into the start.
    ///
    /// `writable` selects read-write or read-only host protection and guest
    /// page permissions.
    pub fn map_fixed(
        &mut self,
        addr: u64,
        size: usize,
        data: &[u8],
        writable: bool,
    ) -> Result<(), MemoryError> {
        let Some(size) = page_align(size) else {
            return Err(MemoryError::InvalidRange {
                addr,
                size: data.len(),
            });
        };
        if size == 0 || data.len() > size || !is_page_aligned(addr) {
            return Err(MemoryError::InvalidRange {
                addr,
                size: data.len(),
            });
        }
        let Some(end) = addr.checked_add(size as u64) else {
            return Err(MemoryError::InvalidRange { addr, size });
        };
        if self.overlaps_runs(addr, end) {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        let overlapping: Vec<HostAlloc> = self
            .allocs
            .iter()
            .copied()
            .filter(|a| a.start < end && a.end() > addr)
            .collect();
        if overlapping.is_empty() {
            return self.map_fresh(addr, end, data, writable);
        }
        if overlapping.len() == 1 {
            let alloc = overlapping[0];
            if alloc.start <= addr && end <= alloc.end() {
                // Reuse a hole inside an allocation we already own (created
                // by a partial unmap). Never touches unowned host memory.
                return self.map_into_alloc(alloc, addr, end, data, writable);
            }
        }
        Err(MemoryError::FixedMappingUnavailable {
            addr,
            size,
            detail: "range overlaps an existing guest allocation".to_string(),
        })
    }

    /// Maps `size` bytes at exactly `addr`, replacing any guest mapping fully
    /// covered by the new range.
    ///
    /// Used by `mmap(MAP_FIXED)` and `vm_allocate(VM_FLAGS_OVERWRITE)`. A
    /// replacement range inside one existing guest allocation reuses that
    /// allocation (zeroing the subrange and applying the requested
    /// permissions); a fresh range gets a new host allocation at `addr` via a
    /// non-clobbering platform mapping. Ranges partially overlapping an
    /// existing allocation are rejected.
    pub fn map_fixed_replace(
        &mut self,
        addr: u64,
        size: usize,
        data: &[u8],
        writable: bool,
    ) -> Result<(), MemoryError> {
        let Some(size) = page_align(size) else {
            return Err(MemoryError::InvalidRange {
                addr,
                size: data.len(),
            });
        };
        if size == 0 || data.len() > size || !is_page_aligned(addr) {
            return Err(MemoryError::InvalidRange {
                addr,
                size: data.len(),
            });
        }
        let Some(end) = addr.checked_add(size as u64) else {
            return Err(MemoryError::InvalidRange { addr, size });
        };
        let overlapping: Vec<HostAlloc> = self
            .allocs
            .iter()
            .copied()
            .filter(|a| a.start < end && a.end() > addr)
            .collect();
        match overlapping.as_slice() {
            [] => self.map_fresh(addr, end, data, writable),
            [alloc] if alloc.start <= addr && end <= alloc.end() => {
                self.map_into_alloc(*alloc, addr, end, data, writable)
            }
            _ => Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: "range partially overlaps or spans existing guest allocations".to_string(),
            }),
        }
    }

    fn map_fresh(
        &mut self,
        addr: u64,
        end: u64,
        data: &[u8],
        writable: bool,
    ) -> Result<(), MemoryError> {
        let shared = Arc::clone(&self.shared);
        let _writer = shared.begin_write();
        let size = (end - addr) as usize;
        let ptr = match platform::map_fixed(addr, size) {
            Ok(ptr) => ptr,
            Err(err) => {
                if matches!(err, MemoryError::HostMappingOccupied { .. }) {
                    self.host_collision = true;
                }
                return Err(err);
            }
        };
        if !data.is_empty() {
            // SAFETY: `platform::map_fixed` returned a fresh writable
            // allocation covering [addr, end).
            unsafe {
                std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
            }
        }
        let final_perms = if writable {
            PAGE_READ | PAGE_WRITE
        } else {
            PAGE_READ
        };
        if !writable && let Err(err) = platform::protect(addr, size, final_perms as u32, false) {
            platform::unmap(addr, size, MappingKind::Private);
            return Err(err);
        }
        self.insert_alloc(HostAlloc {
            start: addr,
            len: end - addr,
            sealed: false,
            kind: MappingKind::Private,
        });
        self.set_runs(addr, end, final_perms);
        Ok(())
    }

    fn map_into_alloc(
        &mut self,
        alloc: HostAlloc,
        addr: u64,
        end: u64,
        data: &[u8],
        writable: bool,
    ) -> Result<(), MemoryError> {
        let shared = Arc::clone(&self.shared);
        let _writer = shared.begin_write();
        let size = (end - addr) as usize;
        debug_assert!(alloc.start <= addr && end <= alloc.end());
        let cow_view = alloc.is_cow_view();
        // Make the range host-writable (committing reserved Windows pages if
        // needed) before zeroing and copying data through our own allocation.
        platform::protect(addr, size, (PAGE_READ | PAGE_WRITE) as u32, cow_view)?;
        // SAFETY: [addr, end) lies inside a host allocation owned by this
        // GuestMemory and has just been made host-writable.
        unsafe {
            std::ptr::write_bytes(addr as *mut u8, 0, size);
            if !data.is_empty() {
                std::ptr::copy_nonoverlapping(data.as_ptr(), addr as *mut u8, data.len());
            }
        }
        let final_perms = if writable {
            PAGE_READ | PAGE_WRITE
        } else {
            PAGE_READ
        };
        if !writable {
            platform::protect(addr, size, final_perms as u32, cow_view)?;
        }
        self.set_runs(addr, end, final_perms);
        Ok(())
    }

    /// Reserves `size` bytes at exactly `addr` without committing backing
    /// pages. The range is inaccessible until `protect` (or a subrange
    /// replacement such as `map_fixed_replace`) grants access.
    ///
    /// Used for large `VM_PROT_NONE` reservations such as libsystem_malloc's
    /// pointer-range arena, which on 64-bit Darwin can be tens of gigabytes
    /// and would otherwise consume Windows commit charge up front.
    pub fn map_fixed_reserved(&mut self, addr: u64, size: usize) -> Result<(), MemoryError> {
        let Some(size) = page_align(size) else {
            return Err(MemoryError::InvalidRange { addr, size });
        };
        if size == 0 || !is_page_aligned(addr) {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        let Some(end) = addr.checked_add(size as u64) else {
            return Err(MemoryError::InvalidRange { addr, size });
        };
        if self.overlaps_allocs(addr, end) {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        let shared = Arc::clone(&self.shared);
        let _writer = shared.begin_write();
        if let Err(err) = platform::reserve(addr, size) {
            if matches!(err, MemoryError::HostMappingOccupied { .. }) {
                self.host_collision = true;
            }
            return Err(err);
        }
        self.insert_alloc(HostAlloc {
            start: addr,
            len: size as u64,
            sealed: false,
            kind: MappingKind::Private,
        });
        self.set_runs(addr, end, 0);
        Ok(())
    }

    /// Maps anonymous zeroed memory, preferring `hint` when it is non-zero.
    ///
    /// Returns the guest address of the mapping. The returned base is aligned
    /// to the arm64 guest page size (16 KiB) on every host.
    pub fn map_anon(&mut self, size: usize, hint: u64) -> Result<u64, MemoryError> {
        self.map_anon_aligned(size, hint, crate::abi::GUEST_PAGE_SIZE)
    }

    /// Maps anonymous zeroed memory whose base is aligned to `alignment`
    /// (a power of two at least the 16 KiB guest page). `mach_vm_map`'s
    /// `mask` argument requests this alignment; libsystem_malloc's medium
    /// zone relies on it to derive page metadata from pointer bits.
    pub fn map_anon_aligned(
        &mut self,
        size: usize,
        hint: u64,
        alignment: u64,
    ) -> Result<u64, MemoryError> {
        if alignment < crate::abi::GUEST_PAGE_SIZE
            || !alignment.is_power_of_two()
            || !alignment.is_multiple_of(crate::abi::GUEST_PAGE_SIZE)
        {
            return Err(MemoryError::InvalidRange { addr: hint, size });
        }
        let Some(size) = page_align(size) else {
            return Err(MemoryError::InvalidRange { addr: hint, size });
        };
        if size == 0 {
            return Err(MemoryError::InvalidRange { addr: hint, size });
        }
        let shared = Arc::clone(&self.shared);
        let _writer = shared.begin_write();
        let (addr, _ptr) = platform::map_anon(size, hint, alignment, &self.allocs)?;
        let Some(end) = addr.checked_add(size as u64) else {
            platform::unmap(addr, size, MappingKind::Private);
            return Err(MemoryError::InvalidRange { addr, size });
        };
        self.insert_alloc(HostAlloc {
            start: addr,
            len: size as u64,
            sealed: false,
            kind: MappingKind::Private,
        });
        self.set_runs(addr, end, PAGE_READ | PAGE_WRITE);
        Ok(addr)
    }

    /// Removes mapped guest pages in `[addr, addr + size)`.
    ///
    /// `addr` and `size` must be host-page (4 KiB) aligned. Partial unmaps are
    /// supported at page granularity; the backing host allocation is released
    /// when its last mapped page is gone. Returns `InvalidRange` if the range
    /// contains no mapped guest pages.
    pub fn unmap(&mut self, addr: u64, size: usize) -> Result<(), MemoryError> {
        if size == 0 || !is_page_aligned(addr) || !size.is_multiple_of(PAGE_SIZE) {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        let Some(end) = addr.checked_add(size as u64) else {
            return Err(MemoryError::InvalidRange { addr, size });
        };
        if self.overlaps_sealed(addr, end) {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        if !self.overlaps_runs(addr, end) {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        let shared = Arc::clone(&self.shared);
        let _writer = shared.begin_write();
        self.remove_runs(addr, end);

        let mut index = 0;
        while index < self.allocs.len() {
            let alloc = self.allocs[index];
            let used = self
                .runs
                .iter()
                .any(|r| r.start < alloc.end() && r.end > alloc.start);
            if !used {
                self.allocs.remove(index);
                platform::unmap(alloc.start, alloc.len as usize, alloc.kind);
            } else {
                let inter_start = addr.max(alloc.start);
                let inter_end = end.min(alloc.end());
                if inter_start < inter_end {
                    // Make the removed pages inaccessible at the host level as
                    // well, but only inside an allocation we own.
                    let len = (inter_end - inter_start) as usize;
                    let _ = platform::protect(
                        inter_start,
                        len,
                        0,
                        alloc.is_cow_view(),
                    );
                }
                index += 1;
            }
        }
        Ok(())
    }

    /// Changes permissions for `[addr, addr + size)`.
    ///
    /// The range must be page-aligned, lie completely inside currently mapped
    /// guest pages, and never extends to unowned host memory. `prot` uses
    /// Darwin VM_PROT bits: read=1, write=2, execute=4.
    pub fn protect(&mut self, addr: u64, size: usize, prot: u32) -> Result<(), MemoryError> {
        if size == 0
            || !is_page_aligned(addr)
            || !size.is_multiple_of(PAGE_SIZE)
            || prot & !(PAGE_READ | PAGE_WRITE | PAGE_EXEC) as u32 != 0
        {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        let Some(end) = addr.checked_add(size as u64) else {
            return Err(MemoryError::InvalidRange { addr, size });
        };
        if !self.range_mapped(addr, end) {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        let shared = Arc::clone(&self.shared);
        let _writer = shared.begin_write();
        let cow_view = self
            .allocs
            .iter()
            .any(|a| a.is_cow_view() && a.start <= addr && end <= a.end());
        platform::protect(addr, size, prot, cow_view)?;
        self.set_runs(addr, end, prot as u8);
        Ok(())
    }

    // -- page-table helpers ------------------------------------------------

    fn insert_alloc(&mut self, alloc: HostAlloc) {
        let index = self.allocs.partition_point(|a| a.start < alloc.start);
        self.allocs.insert(index, alloc);
    }

    fn overlaps_runs(&self, start: u64, end: u64) -> bool {
        self.runs.iter().any(|r| r.start < end && r.end > start)
    }

    fn overlaps_allocs(&self, start: u64, end: u64) -> bool {
        self.allocs.iter().any(|a| a.start < end && a.end() > start)
    }

    fn overlaps_sealed(&self, start: u64, end: u64) -> bool {
        self.allocs
            .iter()
            .any(|a| a.sealed && a.start < end && a.end() > start)
    }

    /// Marks an already-mapped range as sealed against guest unmap. Used for
    /// the pre-mapped shared cache region.
    pub fn seal_mapping(&mut self, addr: u64, size: usize) -> Result<(), MemoryError> {
        if size == 0 || !is_page_aligned(addr) || !size.is_multiple_of(PAGE_SIZE) {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        let Some(end) = addr.checked_add(size as u64) else {
            return Err(MemoryError::InvalidRange { addr, size });
        };
        let mut found = false;
        for alloc in &mut self.allocs {
            if alloc.start <= addr && end <= alloc.end() {
                alloc.sealed = true;
                found = true;
                break;
            }
        }
        if found {
            Ok(())
        } else {
            Err(MemoryError::InvalidRange { addr, size })
        }
    }

    fn run_index_containing(&self, page: u64) -> Option<usize> {
        let index = self.runs.partition_point(|r| r.start <= page);
        if index == 0 {
            return None;
        }
        let run = self.runs[index - 1];
        if page < run.end {
            Some(index - 1)
        } else {
            None
        }
    }

    fn alloc_index_containing(&self, addr: u64) -> Option<usize> {
        let index = self.allocs.partition_point(|a| a.start <= addr);
        if index == 0 {
            return None;
        }
        let alloc = self.allocs[index - 1];
        if addr < alloc.end() {
            Some(index - 1)
        } else {
            None
        }
    }

    /// True when every page in `[start, end)` is present in the page table
    /// (regardless of permission bits).
    fn range_mapped(&self, start: u64, end: u64) -> bool {
        let mut page = start;
        while page < end {
            let Some(index) = self.run_index_containing(page) else {
                return false;
            };
            let run = self.runs[index];
            if run.end >= end {
                return true;
            }
            page = run.end;
        }
        true
    }

    fn set_runs(&mut self, start: u64, end: u64, perms: u8) {
        let mut updated: Vec<PageRun> = Vec::with_capacity(self.runs.len() + 2);
        for run in self.runs.drain(..) {
            if run.end <= start || run.start >= end {
                updated.push(run);
                continue;
            }
            if run.start < start {
                updated.push(PageRun {
                    start: run.start,
                    end: start,
                    perms: run.perms,
                });
            }
            if run.end > end {
                updated.push(PageRun {
                    start: end,
                    end: run.end,
                    perms: run.perms,
                });
            }
        }
        updated.push(PageRun { start, end, perms });
        updated.sort_by_key(|r| r.start);
        let mut coalesced: Vec<PageRun> = Vec::with_capacity(updated.len());
        for run in updated {
            if let Some(last) = coalesced.last_mut()
                && last.end == run.start
                && last.perms == run.perms
            {
                last.end = run.end;
                continue;
            }
            coalesced.push(run);
        }
        self.runs = coalesced;
        self.generation = self.generation.wrapping_add(1);
        self.shared.replace_snapshot(&self.runs);
    }

    fn remove_runs(&mut self, start: u64, end: u64) {
        let mut updated: Vec<PageRun> = Vec::with_capacity(self.runs.len());
        for run in self.runs.drain(..) {
            if run.end <= start || run.start >= end {
                updated.push(run);
                continue;
            }
            if run.start < start {
                updated.push(PageRun {
                    start: run.start,
                    end: start,
                    perms: run.perms,
                });
            }
            if run.end > end {
                updated.push(PageRun {
                    start: end,
                    end: run.end,
                    perms: run.perms,
                });
            }
        }
        self.runs = updated;
        self.generation = self.generation.wrapping_add(1);
        self.shared.replace_snapshot(&self.runs);
    }

    // -- access validation -------------------------------------------------

    /// Validates that every byte in `[addr, addr + len)` is mapped with all
    /// permission bits in `bits` (a mask of `PAGE_READ`/`PAGE_WRITE`/
    /// `PAGE_EXEC`). Empty ranges succeed; overflow and zero/unknown masks
    /// fail closed.
    pub fn validate_bits(&self, addr: u64, len: u64, bits: u8) -> bool {
        let _lease = self.shared.read();
        validate_runs(self.shared.runs(), addr, len, bits)
    }

    /// Validates an access of `Access` kind over `[addr, addr + len)`.
    pub fn validate(&self, addr: u64, len: u64, access: Access) -> bool {
        self.validate_bits(addr, len, access.bits())
    }

    /// True if `[addr, addr + len)` is mapped readable.
    pub fn check_read(&self, addr: u64, len: u64) -> bool {
        self.validate_bits(addr, len, PAGE_READ)
    }

    /// True if `[addr, addr + len)` is mapped writable.
    pub fn check_write(&self, addr: u64, len: u64) -> bool {
        self.validate_bits(addr, len, PAGE_WRITE)
    }

    /// True if `[addr, addr + len)` is mapped executable.
    pub fn check_exec(&self, addr: u64, len: u64) -> bool {
        self.validate_bits(addr, len, PAGE_EXEC)
    }

    /// Returns `(start, len)` of the page-table run containing `addr`.
    pub fn region_containing(&self, addr: u64) -> Option<(u64, u64)> {
        let _lease = self.shared.read();
        let runs = self.shared.runs();
        let index = runs.partition_point(|r| r.start <= addr);
        if index == 0 {
            return None;
        }
        let run = runs[index - 1];
        (addr < run.end).then(|| (run.start, run.end - run.start))
    }

    /// Returns `(start, len)` of the contiguous readable run containing
    /// `addr`, if any. Used for bounded C-string copyin.
    pub fn readable_region_containing(&self, addr: u64) -> Option<(u64, u64)> {
        let _lease = self.shared.read();
        let runs = self.shared.runs();
        let index = runs.partition_point(|r| r.start <= addr);
        if index == 0 {
            return None;
        }
        let run = runs[index - 1];
        if addr >= run.end || run.perms & PAGE_READ == 0 {
            return None;
        }
        Some((run.start, run.end - run.start))
    }

    /// Total bytes currently mapped (present in the page table).
    pub fn total_mapped_bytes(&self) -> u64 {
        let _lease = self.shared.read();
        self.shared.runs().iter().map(|r| r.end - r.start).sum()
    }

    /// True if `[addr, addr + len)` is mapped readable.
    pub fn is_mapped(&self, addr: u64, len: usize) -> bool {
        self.check_read(addr, len as u64)
    }

    /// Returns a read-only view of guest memory, or `None` unless the whole
    /// range is mapped readable.
    pub fn read_bytes(&self, addr: u64, len: usize) -> Option<&[u8]> {
        if len == 0 {
            return Some(&[]);
        }
        if !self.check_read(addr, len as u64) {
            return None;
        }
        // SAFETY: the page table proved the whole range lies in live,
        // readable guest mappings backed by owned host memory.
        Some(unsafe { std::slice::from_raw_parts(addr as *const u8, len) })
    }

    /// Returns a mutable view of guest memory, or `None` unless the whole
    /// range is mapped writable.
    pub fn read_bytes_mut(&mut self, addr: u64, len: usize) -> Option<&mut [u8]> {
        if len == 0 {
            return Some(unsafe {
                std::slice::from_raw_parts_mut(std::ptr::NonNull::<u8>::dangling().as_ptr(), 0)
            });
        }
        if !self.check_write(addr, len as u64) {
            return None;
        }
        // SAFETY: the page table proved the whole range lies in live,
        // writable guest mappings backed by owned host memory.
        Some(unsafe { std::slice::from_raw_parts_mut(addr as *mut u8, len) })
    }

    /// Reads a little-endian instruction word from executable guest memory.
    pub fn read_code_u32(&self, addr: u64) -> Option<u32> {
        if !self.check_exec(addr, 4) {
            return None;
        }
        // SAFETY: executable guest pages are host-readable too, and the page
        // table proved all four bytes are mapped executable.
        let bytes = unsafe { std::slice::from_raw_parts(addr as *const u8, 4) };
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Reads a little-endian instruction word from readable guest memory.
    pub fn read_u32(&self, addr: u64) -> Option<u32> {
        let bytes = self.read_bytes(addr, 4)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Reads a little-endian 64-bit word from readable guest memory.
    pub fn read_u64(&self, addr: u64) -> Option<u64> {
        let bytes = self.read_bytes(addr, 8)?;
        Some(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    /// Copies `data` into writable guest memory. Returns false if the range
    /// is not fully mapped writable.
    pub fn write_bytes(&mut self, addr: u64, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        match self.read_bytes_mut(addr, data.len()) {
            Some(dst) => {
                dst.copy_from_slice(data);
                true
            }
            None => false,
        }
    }

    /// Writes a little-endian 32-bit word to writable guest memory.
    pub fn write_u32(&mut self, addr: u64, value: u32) -> bool {
        self.write_bytes(addr, &value.to_le_bytes())
    }

    /// Writes a little-endian 64-bit word to writable guest memory.
    pub fn write_u64(&mut self, addr: u64, value: u64) -> bool {
        self.write_bytes(addr, &value.to_le_bytes())
    }

    /// True if `addr` lies inside an allocation owned by this `GuestMemory`.
    pub fn owns_address(&self, addr: u64) -> bool {
        self.alloc_index_containing(addr).is_some()
    }

    /// Stable context pointer for the guarded JIT memory validator
    /// ([`validate_guest_memory_guarded`] / [`release_guest_memory_guarded`]).
    /// The returned pointer stays valid while this `GuestMemory` is alive and
    /// does not alias the mutable mapping bookkeeping, so multiple JIT host
    /// threads may validate concurrently while a kernel thread mutates maps.
    pub fn validator_context(&self) -> *mut c_void {
        Arc::as_ptr(&self.shared) as *mut PageTableShared as *mut c_void
    }
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        for alloc in self.allocs.drain(..) {
            platform::unmap(alloc.start, alloc.len as usize, alloc.kind);
        }
    }
}

/// C-ABI validator installed into the JIT (`crates/arch`). `context` must
/// point at a live [`GuestMemory`]. `access` is a bitmask using
/// [`PAGE_READ`]/[`PAGE_WRITE`]/[`PAGE_EXEC`]. Returns 1 if allowed, 0 on any
/// fault, null context, or invalid mask.
///
/// # Safety
/// `context` must be null or point to a live, initialized [`GuestMemory`] that
/// stays alive for the duration of the call.
pub unsafe extern "C" fn validate_guest_memory(
    context: *mut c_void,
    addr: u64,
    size: u64,
    access: u8,
) -> u8 {
    if context.is_null() {
        return 0;
    }
    // SAFETY: the runtime installs a pointer to its live GuestMemory for the
    // duration of one executor run; the page table is immutable during that
    // run (memory permissions only change in syscalls between runs).
    let memory = unsafe { &*(context as *const GuestMemory) };
    u8::from(memory.validate_bits(addr, size, access))
}

/// Guarded JIT memory validator paired with [`release_guest_memory_guarded`].
/// `context` must be a pointer returned by [`GuestMemory::validator_context`].
///
/// On success the callback holds a shared page-table read lease that keeps
/// host pages mapped and unchanged until the JIT callback invokes the release
/// function after completing the actual guest memory access. On failure no
/// lease is left held (the release callback must not be called).
///
/// # Safety
/// `context` must be null or a live validator context pointer.
pub unsafe extern "C" fn validate_guest_memory_guarded(
    context: *mut c_void,
    addr: u64,
    size: u64,
    access: u8,
) -> u8 {
    if context.is_null() {
        return 0;
    }
    // SAFETY: context comes from `GuestMemory::validator_context()` and the
    // GuestMemory (and thus its Arc) outlives every running executor.
    let shared = unsafe { &*(context as *const PageTableShared) };
    shared.acquire_read();
    let allowed = validate_runs(shared.runs(), addr, size, access);
    if !allowed {
        shared.release_read();
    }
    u8::from(allowed)
}

/// Releases the read lease acquired by a successful
/// [`validate_guest_memory_guarded`] call.
///
/// # Safety
/// `context` must be null or the context passed to a successful guarded
/// validation that has not been released yet.
pub unsafe extern "C" fn release_guest_memory_guarded(context: *mut c_void) {
    if context.is_null() {
        return;
    }
    // SAFETY: same provenance/lifetime as validate_guest_memory_guarded.
    let shared = unsafe { &*(context as *const PageTableShared) };
    shared.release_read();
}

/// Size of a host/guest page-table granule.
const PAGE_SIZE: usize = 4096;

fn is_page_aligned(addr: u64) -> bool {
    addr & (PAGE_SIZE as u64 - 1) == 0
}

/// Rounds `n` up to a host page. Returns `None` on overflow.
fn page_align(n: usize) -> Option<usize> {
    n.checked_add(PAGE_SIZE - 1).map(|v| v & !(PAGE_SIZE - 1))
}

#[cfg(windows)]
mod platform {
    use super::*;
    use core::ffi::c_void;

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_READONLY: u32 = 0x02;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_WRITECOPY: u32 = 0x08;
    const PAGE_EXECUTE_READ: u32 = 0x20;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    const FILE_MAP_COPY: u32 = 0x0001;
    const FILE_MAP_WRITE: u32 = 0x0002;
    const FILE_MAP_READ: u32 = 0x0004;
    const DUPLICATE_SAME_ACCESS: u32 = 0x0002;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(
            lp_address: *mut c_void,
            size: usize,
            allocation_type: u32,
            protect: u32,
        ) -> *mut c_void;
        fn VirtualProtect(
            lp_address: *mut c_void,
            size: usize,
            new_protect: u32,
            old_protect: *mut u32,
        ) -> i32;
        fn VirtualFree(lp_address: *mut c_void, size: usize, free_type: u32) -> i32;
        fn DuplicateHandle(
            source_process: *mut c_void,
            source_handle: *mut c_void,
            target_process: *mut c_void,
            target_handle: *mut *mut c_void,
            desired_access: u32,
            inherit_handle: i32,
            options: u32,
        ) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn MapViewOfFileEx(
            file_mapping: *mut c_void,
            desired_access: u32,
            file_offset_high: u32,
            file_offset_low: u32,
            number_of_bytes_to_map: usize,
            base_address: *mut c_void,
        ) -> *mut c_void;
        fn UnmapViewOfFile(base_address: *const c_void) -> i32;
        fn CloseHandle(object: *mut c_void) -> i32;
    }

    fn host_page_prot(prot: u32) -> u32 {
        if prot & 7 == 0 {
            return PAGE_NOACCESS;
        }
        // Host x86 has no execute-only or write-only pages, and the JIT shim
        // reads guest code/data with memcpy after validation, so any granted
        // guest permission needs host read access.
        let write = prot & 2 != 0;
        let exec = prot & 4 != 0;
        match (write, exec) {
            (true, true) => PAGE_EXECUTE_READWRITE,
            (true, false) => PAGE_READWRITE,
            (false, true) => PAGE_EXECUTE_READ,
            (false, false) => PAGE_READONLY,
        }
    }

    pub(super) fn map_fixed(addr: u64, size: usize) -> Result<*mut u8, MemoryError> {
        if addr & 0xFFFF != 0 {
            // VirtualAlloc requires an explicit address to be aligned to the
            // 64 KiB allocation granularity; otherwise it fails with
            // ERROR_INVALID_ADDRESS. That is a guest alignment error, not a
            // host address-space collision.
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: "address is not aligned to the Windows allocation granularity".to_string(),
            });
        }
        let p = unsafe {
            VirtualAlloc(
                addr as *mut c_void,
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if p.is_null() {
            return Err(MemoryError::HostMappingOccupied {
                addr,
                size,
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        if p as u64 != addr {
            // VirtualAlloc rounds an explicit address down to the allocation
            // granularity. Mapping elsewhere would lie about where it landed.
            unsafe {
                VirtualFree(p, 0, MEM_RELEASE);
            }
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: "address is not aligned to the Windows allocation granularity".to_string(),
            });
        }
        Ok(p.cast::<u8>())
    }

    pub(super) fn map_anon(
        size: usize,
        hint: u64,
        alignment: u64,
        allocs: &[HostAlloc],
    ) -> Result<(u64, *mut u8), MemoryError> {
        let attempt = |at: u64| -> *mut c_void {
            unsafe {
                VirtualAlloc(
                    at as *mut c_void,
                    size,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                )
            }
        };
        let align = alignment.max(0x10000); // allocation granularity
        let align_up = |value: u64| -> Option<u64> {
            value
                .checked_add(align - 1)
                .map(|v| v & !(align - 1))
        };
        if hint != 0
            && let Some(wanted) = align_up(hint)
        {
            let wanted_end = wanted.checked_add(size as u64);
            let overlaps = match wanted_end {
                Some(wanted_end) => allocs
                    .iter()
                    .any(|a| wanted < a.end() && a.start < wanted_end),
                None => true,
            };
            if !overlaps {
                let p = attempt(wanted);
                if !p.is_null() {
                    return Ok((p as u64, p.cast::<u8>()));
                }
            }
        }
        // Use a deterministic guest arena instead of VirtualAlloc(NULL).
        // Windows can hand out arbitrary process addresses that collide with
        // later fixed guest mappings (for example libsystem_malloc's pointer
        // range arena), and the randomized placement makes runs
        // non-reproducible.
        const ARENA_BASE: u64 = 0x0000_0100_0000_0000;
        const ARENA_LIMIT: u64 = 0x0000_7fff_0000_0000;
        let mut at = ARENA_BASE;
        loop {
            let Some(aligned_at) = align_up(at) else {
                return Err(MemoryError::OutOfMemory {
                    size,
                    detail: "guest anonymous mapping arena exhausted".to_string(),
                });
            };
            at = aligned_at;
            let end = at.saturating_add(size as u64);
            if end > ARENA_LIMIT {
                return Err(MemoryError::OutOfMemory {
                    size,
                    detail: "guest anonymous mapping arena exhausted".to_string(),
                });
            }
            let mut bumped = at;
            for a in allocs {
                let a_end = a.end();
                if at < a_end && a.start < end {
                    let next = align_up(a_end).unwrap_or(u64::MAX);
                    if next > bumped {
                        bumped = next;
                    }
                }
            }
            if bumped != at {
                if bumped > ARENA_LIMIT {
                    return Err(MemoryError::OutOfMemory {
                        size,
                        detail: "guest anonymous mapping arena exhausted".to_string(),
                    });
                }
                at = bumped;
                continue;
            }
            let p = attempt(at);
            if !p.is_null() {
                return Ok((p as u64, p.cast::<u8>()));
            }
            // Another host mapping owns this address; skip past it.
            at = align_up(end).unwrap_or(u64::MAX);
        }
    }

    /// Maps a view of `section_handle` at exactly `addr` and returns a
    /// duplicated section handle owned by the `GuestMemory` allocation.
    pub(super) fn map_shared_view(
        addr: u64,
        size: usize,
        section_handle: usize,
        writable: bool,
    ) -> Result<usize, MemoryError> {
        if addr & 0xFFFF != 0 {
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: "address is not aligned to the Windows allocation granularity".to_string(),
            });
        }
        let process = unsafe { GetCurrentProcess() };
        let mut dup = std::ptr::null_mut();
        let duplicated = unsafe {
            DuplicateHandle(
                process,
                section_handle as *mut c_void,
                process,
                &mut dup,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if duplicated == 0 {
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: format!(
                    "could not duplicate section handle: {}",
                    std::io::Error::last_os_error()
                ),
            });
        }
        let access = if writable { FILE_MAP_WRITE } else { FILE_MAP_COPY };
        let view = unsafe {
            MapViewOfFileEx(
                dup,
                access,
                0,
                0,
                size,
                addr as *mut c_void,
            )
        };
        if view.is_null() {
            unsafe {
                CloseHandle(dup);
            }
            return Err(MemoryError::HostMappingOccupied {
                addr,
                size,
                detail: format!(
                    "MapViewOfFileEx failed: {}",
                    std::io::Error::last_os_error()
                ),
            });
        }
        if view as u64 != addr {
            unsafe {
                UnmapViewOfFile(view);
                CloseHandle(dup);
            }
            return Err(MemoryError::HostMappingOccupied {
                addr,
                size,
                detail: format!("MapViewOfFileEx landed at {:#x}", view as u64),
            });
        }
        Ok(dup as usize)
    }

    /// Maps a view of `section_handle` at exactly `addr` covering
    /// `[offset, offset + size)` of the section and returns a duplicated
    /// section handle owned by the `GuestMemory` allocation. Callers pass a
    /// 64 KiB-aligned `addr` and `offset`; guest protections are applied with
    /// `VirtualProtect` later.
    pub(super) fn map_shared_object(
        addr: u64,
        size: usize,
        section_handle: usize,
        offset: u64,
    ) -> Result<usize, MemoryError> {
        if addr & 0xFFFF != 0 || offset & 0xFFFF != 0 {
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: "shared object view base/offset is not aligned to the Windows allocation granularity".to_string(),
            });
        }
        let process = unsafe { GetCurrentProcess() };
        let mut dup = std::ptr::null_mut();
        let duplicated = unsafe {
            DuplicateHandle(
                process,
                section_handle as *mut c_void,
                process,
                &mut dup,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if duplicated == 0 {
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: format!(
                    "could not duplicate section handle: {}",
                    std::io::Error::last_os_error()
                ),
            });
        }
        let view = unsafe {
            MapViewOfFileEx(
                dup,
                FILE_MAP_READ | FILE_MAP_WRITE,
                (offset >> 32) as u32,
                offset as u32,
                size,
                addr as *mut c_void,
            )
        };
        if view.is_null() {
            let detail = std::io::Error::last_os_error().to_string();
            unsafe {
                CloseHandle(dup);
            }
            return Err(MemoryError::HostMappingOccupied {
                addr,
                size,
                detail: format!("MapViewOfFileEx shared view failed: {detail}"),
            });
        }
        if view as u64 != addr {
            unsafe {
                UnmapViewOfFile(view);
                CloseHandle(dup);
            }
            return Err(MemoryError::HostMappingOccupied {
                addr,
                size,
                detail: format!("MapViewOfFileEx shared view landed at {:#x}", view as u64),
            });
        }
        Ok(dup as usize)
    }

    /// Replaces a copy-on-write shared view at the same address with a fresh
    /// view of the section, discarding private COW pages without copying the
    /// shared backing bytes.
    pub(super) fn refresh_shared_view(
        addr: u64,
        size: usize,
        handle: usize,
    ) -> Result<(), MemoryError> {
        unsafe {
            UnmapViewOfFile(addr as *const c_void);
        }
        let view = unsafe {
            MapViewOfFileEx(
                handle as *mut c_void,
                FILE_MAP_COPY,
                0,
                0,
                size,
                addr as *mut c_void,
            )
        };
        if view.is_null() || view as u64 != addr {
            if !view.is_null() {
                unsafe {
                    UnmapViewOfFile(view);
                }
            }
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: format!(
                    "could not refresh shared view: {}",
                    std::io::Error::last_os_error()
                ),
            });
        }
        Ok(())
    }

    pub(super) fn unmap(addr: u64, _size: usize, kind: MappingKind) {
        match kind {
            MappingKind::Private => unsafe {
                VirtualFree(addr as *mut c_void, 0, MEM_RELEASE);
            },
            MappingKind::SharedView { handle }
            | MappingKind::SharedObject { handle, .. } => unsafe {
                UnmapViewOfFile(addr as *const c_void);
                CloseHandle(handle as *mut c_void);
            },
        }
    }

    pub(super) fn reserve(addr: u64, size: usize) -> Result<(), MemoryError> {
        if addr & 0xFFFF != 0 {
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: "address is not aligned to the Windows allocation granularity".to_string(),
            });
        }
        let p = unsafe { VirtualAlloc(addr as *mut c_void, size, MEM_RESERVE, PAGE_NOACCESS) };
        if p.is_null() {
            return Err(MemoryError::HostMappingOccupied {
                addr,
                size,
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        if p as u64 != addr {
            unsafe {
                VirtualFree(p, 0, MEM_RELEASE);
            }
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: "address is not aligned to the Windows allocation granularity".to_string(),
            });
        }
        Ok(())
    }

    fn virtual_protect(addr: u64, size: usize, page_prot: u32) -> bool {
        let mut old = 0u32;
        unsafe { VirtualProtect(addr as *mut c_void, size, page_prot, &mut old) != 0 }
    }

    fn shared_host_page_prot(prot: u32) -> u32 {
        if prot & 7 == 0 {
            return PAGE_NOACCESS;
        }
        // A section copy-on-write view only accepts NOACCESS, READONLY and
        // WRITECOPY transitions; guest execute permission is enforced by the
        // sandbox page table and the JIT reads code as data.
        if prot & 2 != 0 {
            PAGE_WRITECOPY
        } else {
            PAGE_READONLY
        }
    }

    pub(super) fn protect(
        addr: u64,
        size: usize,
        prot: u32,
        shared_view: bool,
    ) -> Result<(), MemoryError> {
        let page_prot = if shared_view {
            shared_host_page_prot(prot)
        } else {
            host_page_prot(prot)
        };
        if virtual_protect(addr, size, page_prot) {
            return Ok(());
        }
        if shared_view {
            return Err(MemoryError::ProtectFailed {
                addr,
                size,
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        // A page inside a reservation created with MEM_RESERVE only (for
        // example libsystem_malloc's PROT_NONE pointer-range arena) is not
        // committed yet. Leaving it inaccessible needs no commit.
        if prot & 7 == 0 {
            return Ok(());
        }
        // Try committing the whole range first (fast path for a fully
        // reserved range), then fall back to page-by-page for mixed ranges.
        let p = unsafe { VirtualAlloc(addr as *mut c_void, size, MEM_COMMIT, PAGE_READWRITE) };
        if !p.is_null() && virtual_protect(addr, size, page_prot) {
            return Ok(());
        }
        let mut offset = 0usize;
        while offset < size {
            let page = addr.wrapping_add(offset as u64);
            if !virtual_protect(page, PAGE_SIZE, page_prot) {
                let p = unsafe {
                    VirtualAlloc(page as *mut c_void, PAGE_SIZE, MEM_COMMIT, PAGE_READWRITE)
                };
                if p.is_null() || !virtual_protect(page, PAGE_SIZE, page_prot) {
                    return Err(MemoryError::ProtectFailed {
                        addr,
                        size,
                        detail: std::io::Error::last_os_error().to_string(),
                    });
                }
            }
            offset += PAGE_SIZE;
        }
        Ok(())
    }
}

#[cfg(all(unix, target_arch = "x86_64"))]
mod platform {
    use super::*;
    use core::ffi::c_void;

    const PROT_NONE: i32 = 0;
    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const PROT_EXEC: i32 = 4;
    const MAP_PRIVATE: i32 = 0x02;
    const MAP_ANONYMOUS: i32 = 0x20;
    const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

    unsafe extern "C" {
        fn mmap(
            addr: *mut c_void,
            length: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
        fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
    }

    pub(super) fn map_fixed(addr: u64, size: usize) -> Result<*mut u8, MemoryError> {
        // Deliberately no MAP_FIXED: a hint that lands on existing host memory
        // makes mmap choose another address (which we immediately unmap and
        // report as failure) instead of silently replacing host mappings.
        let p = unsafe {
            mmap(
                addr as *mut c_void,
                size,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if p == MAP_FAILED {
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        if p as u64 != addr {
            // Without MAP_FIXED the host kernel placed the mapping elsewhere
            // (the hint was already occupied). Release it and report the
            // collision so the caller can retry in a fresh layout.
            unsafe {
                munmap(p, size);
            }
            return Err(MemoryError::HostMappingOccupied {
                addr,
                size,
                detail: format!("host mapped the request at {:#x} instead", p as u64),
            });
        }
        Ok(p.cast::<u8>())
    }

    pub(super) fn reserve(addr: u64, size: usize) -> Result<(), MemoryError> {
        let p = unsafe {
            mmap(
                addr as *mut c_void,
                size,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if p == MAP_FAILED {
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        if p as u64 != addr {
            unsafe {
                munmap(p, size);
            }
            return Err(MemoryError::HostMappingOccupied {
                addr,
                size,
                detail: format!("host mapped the request at {:#x} instead", p as u64),
            });
        }
        Ok(())
    }

    pub(super) fn map_anon(
        size: usize,
        hint: u64,
        alignment: u64,
        _allocs: &[HostAlloc],
    ) -> Result<(u64, *mut u8), MemoryError> {
        // Guest arm64 binaries expect 16 KiB aligned allocations, while the
        // host page is 4 KiB. Over-map by the requested alignment, align the
        // base up, and release the unused prefix and suffix.
        let extra = usize::try_from(alignment).map_err(|_| MemoryError::OutOfMemory {
            size,
            detail: "alignment does not fit in usize".to_string(),
        })?;
        let map_len = size
            .checked_add(extra)
            .ok_or(MemoryError::OutOfMemory {
                size,
                detail: "mapping size overflow".to_string(),
            })?;
        let p = unsafe {
            mmap(
                hint as *mut c_void,
                map_len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if p == MAP_FAILED {
            return Err(MemoryError::OutOfMemory {
                size,
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        let base = p as u64;
        let aligned = (base + (alignment - 1)) & !(alignment - 1);
        let map_end = base + map_len as u64;
        let end = aligned + size as u64;
        unsafe {
            if aligned > base {
                munmap(base as *mut c_void, (aligned - base) as usize);
            }
            if map_end > end {
                munmap(end as *mut c_void, (map_end - end) as usize);
            }
        }
        Ok((aligned, aligned as *mut u8))
    }

    pub(super) fn unmap(addr: u64, size: usize, _kind: MappingKind) {
        unsafe {
            munmap(addr as *mut c_void, size);
        }
    }

    pub(super) fn protect(
        addr: u64,
        size: usize,
        prot: u32,
        _shared_view: bool,
    ) -> Result<(), MemoryError> {
        let mut p = PROT_NONE;
        if prot & 7 == 0 {
            // Inaccessible.
        } else {
            // Host pages need read access whenever any guest permission is
            // granted: the JIT reads validated code/data through memcpy and
            // x86 has no write-only pages.
            p |= PROT_READ;
            if prot & 2 != 0 {
                p |= PROT_WRITE;
            }
            if prot & 4 != 0 {
                p |= PROT_EXEC;
            }
        }
        let rc = unsafe { mprotect(addr as *mut c_void, size, p) };
        if rc != 0 {
            return Err(MemoryError::ProtectFailed {
                addr,
                size,
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn map_shared_object(
        addr: u64,
        size: usize,
        _section_handle: usize,
        _offset: u64,
    ) -> Result<usize, MemoryError> {
        Err(MemoryError::FixedMappingUnavailable {
            addr,
            size,
            detail: "shared host sections are only implemented on Windows".to_string(),
        })
    }

    pub(super) fn refresh_shared_view(
        addr: u64,
        size: usize,
        _handle: usize,
    ) -> Result<(), MemoryError> {
        Err(MemoryError::FixedMappingUnavailable {
            addr,
            size,
            detail: "shared host sections are only implemented on Windows".to_string(),
        })
    }
}

#[cfg(not(any(windows, all(unix, target_arch = "x86_64"))))]
compile_error!("guest memory is implemented for Windows and Unix x86-64 hosts only");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymous_mapping_is_readable_and_writable() {
        let mut memory = GuestMemory::new();
        let addr = memory.map_anon(0x2000, 0).expect("map");
        assert!(memory.is_mapped(addr, 0x2000));
        assert_eq!(memory.read_bytes(addr, 8).unwrap(), &[0u8; 8]);

        memory
            .read_bytes_mut(addr + 0x100, 4)
            .unwrap()
            .copy_from_slice(&[1, 2, 3, 4]);
        assert_eq!(memory.read_u32(addr + 0x100), Some(0x0403_0201));
        assert!(memory.read_bytes(addr + 0x2000, 1).is_none());

        memory.protect(addr, 0x2000, 1).expect("protect read-only");
        assert!(memory.read_bytes_mut(addr + 0x100, 4).is_none());
        memory.unmap(addr, 0x2000).expect("unmap");
        assert!(!memory.is_mapped(addr, 1));
    }

    #[test]
    fn read_u32_reads_instruction_bytes() {
        let mut memory = GuestMemory::new();
        let addr = memory.map_anon(0x1000, 0).expect("map");
        memory
            .read_bytes_mut(addr, 4)
            .unwrap()
            .copy_from_slice(&0xD280_0020u32.to_le_bytes());
        assert_eq!(memory.read_u32(addr), Some(0xD280_0020));
    }
}
