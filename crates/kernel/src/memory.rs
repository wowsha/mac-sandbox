//! Guest address-space bookkeeping and host mappings.
//!
//! M1 maps guest virtual addresses one-to-one into the sandbox process, so a
//! guest pointer is also a host pointer. Every guest access made by the kernel
//! layer is validated against the recorded regions first.

use std::fmt;

/// A mapped range of guest memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Region {
    start: u64,
    len: u64,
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

/// Tracks mapped guest memory regions.
pub struct GuestMemory {
    regions: Vec<Region>,
}

impl Default for GuestMemory {
    fn default() -> Self {
        Self::new()
    }
}

impl GuestMemory {
    pub fn new() -> Self {
        Self {
            regions: Vec::new(),
        }
    }

    /// Maps `size` bytes at exactly `addr` and copies `data` into the start.
    ///
    /// `writable` selects read-write or read-only host protection.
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
        if size == 0 || data.len() > size {
            return Err(MemoryError::InvalidRange {
                addr,
                size: data.len(),
            });
        }
        if self.overlaps(addr, size as u64) {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        let ptr = platform::map_fixed(addr, size)?;
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
        }
        if !writable {
            let _ = platform::protect(addr, size, 1);
        }
        self.regions.push(Region {
            start: addr,
            len: size as u64,
        });
        Ok(())
    }

    /// Maps `size` bytes at exactly `addr`, first unmapping any recorded
    /// regions fully covered by the new range.
    ///
    /// Used by `mmap(MAP_FIXED)` and `vm_allocate(VM_FLAGS_OVERWRITE)` to
    /// replace an existing mapping. Partially overlapping regions are rejected
    /// because `GuestMemory` only tracks whole-region unmaps.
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
        if size == 0 || data.len() > size {
            return Err(MemoryError::InvalidRange {
                addr,
                size: data.len(),
            });
        }
        let Some(end) = addr.checked_add(size as u64) else {
            return Err(MemoryError::InvalidRange { addr, size });
        };
        // Overwriting a strict subrange of an existing mapping (e.g. malloc
        // replacing the interior of a guard-page reservation) can be done in
        // place: zero the bytes and make the subrange writable again. Keeping
        // the outer host allocation avoids unmap/remap at host granularity.
        if self
            .regions
            .iter()
            .any(|r| addr >= r.start && end <= r.start + r.len)
        {
            platform::protect(addr, size, 3).map_err(|_| MemoryError::ProtectFailed {
                addr,
                size,
                detail: "failed to restore write access for overwritten subrange".to_string(),
            })?;
            let Some(dst) = self.read_bytes_mut(addr, size) else {
                return Err(MemoryError::InvalidRange { addr, size });
            };
            dst.fill(0);
            return Ok(());
        }
        for r in &self.regions {
            let r_end = r.start + r.len;
            if addr < r_end && r.start < end && !(addr <= r.start && r_end <= end) {
                return Err(MemoryError::FixedMappingUnavailable {
                    addr,
                    size,
                    detail: format!(
                        "range partially overlaps existing mapping {:#x}+{:#x}",
                        r.start, r.len
                    ),
                });
            }
        }
        let covered: Vec<Region> = self
            .regions
            .iter()
            .copied()
            .filter(|r| {
                let r_end = r.start + r.len;
                addr <= r.start && r_end <= end
            })
            .collect();
        for r in covered {
            self.regions.retain(|x| *x != r);
            platform::unmap(r.start, r.len as usize);
        }
        self.map_fixed(addr, size, data, writable)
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
        if size == 0 {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        if self.overlaps(addr, size as u64) {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        platform::reserve(addr, size)?;
        self.regions.push(Region {
            start: addr,
            len: size as u64,
        });
        Ok(())
    }

    /// Maps anonymous zeroed memory, preferring `hint` when it is non-zero.
    ///
    /// Returns the guest address of the mapping. The returned base is aligned
    /// to the arm64 guest page size (16 KiB) on every host.
    pub fn map_anon(&mut self, size: usize, hint: u64) -> Result<u64, MemoryError> {
        let Some(size) = page_align(size) else {
            return Err(MemoryError::InvalidRange { addr: hint, size });
        };
        if size == 0 {
            return Err(MemoryError::InvalidRange { addr: hint, size });
        }
        let (addr, _ptr) = platform::map_anon(size, hint, &self.regions)?;
        self.regions.push(Region {
            start: addr,
            len: size as u64,
        });
        Ok(addr)
    }

    /// Removes a mapping whose recorded region starts at `addr`.
    ///
    /// `size` may cover the whole region or exceed it, but partial unmaps of a
    /// region are not supported yet (the host allocation is released whole).
    pub fn unmap(&mut self, addr: u64, size: usize) -> Result<(), MemoryError> {
        let Some(index) = self.regions.iter().position(|r| r.start == addr) else {
            return Err(MemoryError::InvalidRange { addr, size });
        };
        if size == 0 || (size as u64) < self.regions[index].len {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        let region = self.regions.remove(index);
        platform::unmap(region.start, region.len as usize);
        Ok(())
    }

    /// Changes host protection for `[addr, addr + size)`.
    ///
    /// The range must be page-aligned and lie inside one recorded region; it
    /// may be a subrange of that region (for example making one `__DATA_CONST`
    /// page read-only). `prot` uses Darwin VM_PROT bits: read=1, write=2,
    /// execute=4.
    pub fn protect(&mut self, addr: u64, size: usize, prot: u32) -> Result<(), MemoryError> {
        if size == 0 {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        let end = addr
            .checked_add(size as u64)
            .ok_or(MemoryError::InvalidRange { addr, size })?;
        let inside = self
            .regions
            .iter()
            .any(|r| addr >= r.start && end <= r.start + r.len);
        if !inside {
            return Err(MemoryError::InvalidRange { addr, size });
        }
        platform::protect(addr, size, prot)
    }

    fn overlaps(&self, addr: u64, len: u64) -> bool {
        let Some(end) = addr.checked_add(len) else {
            return true;
        };
        self.regions.iter().any(|r| {
            let r_end = r.start + r.len;
            addr < r_end && r.start < end
        })
    }

    fn region_index(&self, addr: u64, len: usize) -> Option<usize> {
        if len == 0 {
            return None;
        }
        let end = addr.checked_add(len as u64)?;
        self.regions
            .iter()
            .position(|r| addr >= r.start && end <= r.start + r.len)
    }

    /// Returns a read-only view of guest memory, or `None` if any byte is unmapped.
    pub fn read_bytes(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let index = self.region_index(addr, len)?;
        let _ = index;
        // SAFETY: `region_index` proved the whole range lies in a live mapping.
        Some(unsafe { std::slice::from_raw_parts(addr as *const u8, len) })
    }

    /// Returns a mutable view of guest memory, or `None` if any byte is unmapped.
    pub fn read_bytes_mut(&mut self, addr: u64, len: usize) -> Option<&mut [u8]> {
        let index = self.region_index(addr, len)?;
        let _ = index;
        // SAFETY: `region_index` proved the whole range lies in a live mapping.
        Some(unsafe { std::slice::from_raw_parts_mut(addr as *mut u8, len) })
    }

    /// Reads a little-endian instruction word from guest memory.
    pub fn read_u32(&self, addr: u64) -> Option<u32> {
        let bytes = self.read_bytes(addr, 4)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Reads a little-endian 64-bit word from guest memory.
    pub fn read_u64(&self, addr: u64) -> Option<u64> {
        let bytes = self.read_bytes(addr, 8)?;
        Some(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    /// Copies `data` into guest memory. Returns false if the range is unmapped.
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

    /// Writes a little-endian 32-bit word to guest memory.
    pub fn write_u32(&mut self, addr: u64, value: u32) -> bool {
        self.write_bytes(addr, &value.to_le_bytes())
    }

    /// Writes a little-endian 64-bit word to guest memory.
    pub fn write_u64(&mut self, addr: u64, value: u64) -> bool {
        self.write_bytes(addr, &value.to_le_bytes())
    }

    /// Returns `(start, len)` of the recorded region containing `addr`.
    pub fn region_containing(&self, addr: u64) -> Option<(u64, u64)> {
        self.regions
            .iter()
            .find(|r| addr >= r.start && addr < r.start + r.len)
            .map(|r| (r.start, r.len))
    }

    /// Total bytes currently mapped in the guest address space.
    pub fn total_mapped_bytes(&self) -> u64 {
        self.regions.iter().map(|r| r.len).sum()
    }

    /// True if `[addr, addr + len)` is fully mapped.
    pub fn is_mapped(&self, addr: u64, len: usize) -> bool {
        self.region_index(addr, len).is_some()
    }
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        for region in self.regions.drain(..) {
            platform::unmap(region.start, region.len as usize);
        }
    }
}

/// Rounds `n` up to a host page. Returns `None` on overflow.
fn page_align(n: usize) -> Option<usize> {
    const PAGE: usize = 4096;
    n.checked_add(PAGE - 1).map(|v| v & !(PAGE - 1))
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
    const PAGE_EXECUTE_READ: u32 = 0x20;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;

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
    }

    pub(super) fn map_fixed(addr: u64, size: usize) -> Result<*mut u8, MemoryError> {
        let p = unsafe {
            VirtualAlloc(
                addr as *mut c_void,
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if p.is_null() {
            return Err(MemoryError::FixedMappingUnavailable {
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
        regions: &[Region],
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
        if hint != 0 {
            let wanted = hint & !0xFFFF; // allocation granularity
            let wanted_end = wanted.checked_add(size as u64);
            let overlaps = match wanted_end {
                Some(wanted_end) => regions.iter().any(|r| {
                    let r_end = r.start.saturating_add(r.len);
                    wanted < r_end && r.start < wanted_end
                }),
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
            let end = at.saturating_add(size as u64);
            if end > ARENA_LIMIT {
                return Err(MemoryError::OutOfMemory {
                    size,
                    detail: "guest anonymous mapping arena exhausted".to_string(),
                });
            }
            let mut bumped = at;
            for r in regions {
                let r_end = r.start.saturating_add(r.len);
                if at < r_end && r.start < end {
                    let aligned = (r_end + 0xFFFF) & !0xFFFF;
                    if aligned > bumped {
                        bumped = aligned;
                    }
                }
            }
            if bumped != at {
                at = bumped;
                continue;
            }
            let p = attempt(at);
            if !p.is_null() {
                return Ok((p as u64, p.cast::<u8>()));
            }
            // Another host mapping owns this address; skip past it.
            at = (end + 0xFFFF) & !0xFFFF;
        }
    }

    pub(super) fn unmap(addr: u64, _size: usize) {
        unsafe {
            VirtualFree(addr as *mut c_void, 0, MEM_RELEASE);
        }
    }

    pub(super) fn reserve(addr: u64, size: usize) -> Result<(), MemoryError> {
        let p = unsafe { VirtualAlloc(addr as *mut c_void, size, MEM_RESERVE, PAGE_NOACCESS) };
        if p.is_null() || p as u64 != addr {
            if !p.is_null() {
                unsafe {
                    VirtualFree(p, 0, MEM_RELEASE);
                }
            }
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn protect(addr: u64, size: usize, prot: u32) -> Result<(), MemoryError> {
        let page_prot = match (prot & 1 != 0, prot & 2 != 0, prot & 4 != 0) {
            (false, _, _) => PAGE_NOACCESS,
            (true, true, true) => PAGE_EXECUTE_READWRITE,
            (true, false, true) => PAGE_EXECUTE_READ,
            (true, true, false) => PAGE_READWRITE,
            (true, false, false) => PAGE_READONLY,
        };
        let mut old = 0u32;
        let ok = unsafe { VirtualProtect(addr as *mut c_void, size, page_prot, &mut old) };
        if ok != 0 {
            return Ok(());
        }
        // A page inside a reservation created with MEM_RESERVE only (for
        // example libsystem_malloc's PROT_NONE pointer-range arena) is not
        // committed yet. Commit it on first access, then apply the requested
        // protection. Leaving it PAGE_NOACCESS needs no commit.
        if prot & 1 == 0 {
            return Ok(());
        }
        let p = unsafe { VirtualAlloc(addr as *mut c_void, size, MEM_COMMIT, PAGE_READWRITE) };
        if p.is_null() {
            return Err(MemoryError::ProtectFailed {
                addr,
                size,
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        let ok = unsafe { VirtualProtect(addr as *mut c_void, size, page_prot, &mut old) };
        if ok == 0 {
            return Err(MemoryError::ProtectFailed {
                addr,
                size,
                detail: std::io::Error::last_os_error().to_string(),
            });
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
    const MAP_FIXED: i32 = 0x10;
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
        let p = unsafe {
            mmap(
                addr as *mut c_void,
                size,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                -1,
                0,
            )
        };
        if p == MAP_FAILED || p as u64 != addr {
            if p != MAP_FAILED {
                unsafe {
                    munmap(p, size);
                }
            }
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: std::io::Error::last_os_error().to_string(),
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
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                -1,
                0,
            )
        };
        if p == MAP_FAILED || p as u64 != addr {
            if p != MAP_FAILED {
                unsafe {
                    munmap(p, size);
                }
            }
            return Err(MemoryError::FixedMappingUnavailable {
                addr,
                size,
                detail: std::io::Error::last_os_error().to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn map_anon(
        size: usize,
        hint: u64,
        _regions: &[Region],
    ) -> Result<(u64, *mut u8), MemoryError> {
        // Guest arm64 binaries expect 16 KiB aligned allocations, while the
        // host page is 4 KiB. Over-map by one guest page, align the base up to
        // 16 KiB, and release the unused prefix and suffix.
        const GUEST_PAGE: usize = 0x4000;
        let map_len = size
            .checked_add(GUEST_PAGE)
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
        let aligned = (base + (GUEST_PAGE as u64 - 1)) & !(GUEST_PAGE as u64 - 1);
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

    pub(super) fn unmap(addr: u64, size: usize) {
        unsafe {
            munmap(addr as *mut c_void, size);
        }
    }

    pub(super) fn protect(addr: u64, size: usize, prot: u32) -> Result<(), MemoryError> {
        let mut p = PROT_NONE;
        if prot & 1 != 0 {
            p |= PROT_READ;
        }
        if prot & 2 != 0 {
            p |= PROT_WRITE;
        }
        if prot & 4 != 0 {
            p |= PROT_EXEC;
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
