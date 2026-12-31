//! Memory-management syscalls and Mach VM traps.
//!
//! All guest memory is backed by [`crate::GuestMemory`] at guest VA == host
//! VA. Guest arm64 allocations are page-aligned to 16 KiB and zero-filled.
//!
//! BSD: `mmap` (197, anonymous and file-backed `MAP_PRIVATE`),
//! `munmap` (73), `mprotect` (74), `madvise` (75), `mincore` (78),
//! `msync` (65/405).
//! Mach traps (positive trap numbers): `_kernelrpc_mach_vm_allocate_trap`
//! (-10), `_kernelrpc_mach_vm_purgable_control_trap` (-11),
//! `_kernelrpc_mach_vm_deallocate_trap` (-12),
//! `_kernelrpc_mach_vm_protect_trap` (-14), `_kernelrpc_mach_vm_map_trap`
//! (-15).
//!
//! Guest mappings are page-granular (4 KiB) in [`crate::GuestMemory`]:
//! `munmap`/`vm_deallocate` remove mapped guest pages in the range (freeing
//! the host allocation once its last mapped page is gone), and `mprotect` /
//! `vm_protect` update permissions only on pages owned by `GuestMemory`.
//! Operations on addresses that are not guest mappings fail without touching
//! host memory. Fixed mappings are subject to host allocation granularity
//! (64 KiB on Windows, one page on Unix), which the 16 KiB-aligned guest may
//! hit with `MAP_FIXED`/`VM_FLAGS_FIXED`; failures map to
//! `ENOMEM`/`KERN_NO_SPACE`.

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi as vabi;

use super::{TrapKind, return_error, return_mach, return_value};
use crate::Kernel;
use crate::abi::*;
use crate::ports::TASK_SELF_PORT;

/// Rounds `size` up to the 16 KiB guest page. Returns `None` on overflow.
fn guest_align_up(size: u64) -> Option<u64> {
    size.checked_add(GUEST_PAGE_SIZE - 1)
        .map(|v| v & !(GUEST_PAGE_SIZE - 1))
}

/// Rounds `size` up to the guest page and returns it as `usize`.
pub(crate) fn guest_size_usize(size: u64) -> Option<usize> {
    let aligned = guest_align_up(size)?;
    usize::try_from(aligned).ok()
}

fn valid_prot(prot: u32) -> bool {
    prot & !(VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE) == 0
}

/// Converts `mach_vm_map`'s alignment mask (a power of two minus one) into a
/// guest-page-aligned power of two. `mask == 0` keeps the 16 KiB guest page.
pub(crate) fn vm_map_alignment(mask: u64) -> Option<u64> {
    if mask == 0 {
        return Some(GUEST_PAGE_SIZE);
    }
    let alignment = mask.checked_add(1)?;
    if !alignment.is_power_of_two() {
        return None;
    }
    Some(alignment.max(GUEST_PAGE_SIZE))
}

impl Kernel {
    // -- BSD memory syscalls -------------------------------------------------

    /// `mmap(197)`: `(addr, len, prot, flags, fd, offset)`.
    ///
    /// Anonymous mappings (`MAP_ANON`) support `MAP_FIXED` (replaces covered
    /// mappings), `MAP_PRIVATE`/`MAP_SHARED`, and `MAP_JIT` (accepted; W^X
    /// toggling of JIT pages is not enforced yet).
    ///
    /// File-backed `MAP_PRIVATE` mappings (including `MAP_FIXED`) copy `len`
    /// bytes from a VFS/shm descriptor at `offset` into fresh anonymous
    /// pages, so later writes to the mapping never touch the file. The guest
    /// page size is 16 KiB: lengths are rounded up, `offset` and `MAP_FIXED`
    /// addresses must be 16 KiB aligned (`EINVAL`), and file bytes past EOF
    /// read as zero. File-backed `MAP_SHARED` is accepted as the same
    /// snapshot mapping (no writeback into the backing object): daemons such
    /// as notifyd map their shm cache with `MAP_SHARED`, and failing the map
    /// leaves them with MAP_FAILED.
    pub(crate) fn sys_mmap(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        let len = state.x[1];
        let prot = state.x[2] as u32;
        let flags = state.x[3];
        let fd = state.x[4] as i32;
        let offset = state.x[5];

        if len == 0 || !valid_prot(prot) {
            return_error(state, EINVAL);
            return;
        }
        let Some(size) = guest_size_usize(len) else {
            return_error(state, ENOMEM);
            return;
        };
        let anonymous = flags & MAP_ANON != 0;
        if !anonymous {
            let has_shared = flags & MAP_SHARED != 0;
            let has_private = flags & MAP_PRIVATE != 0;
            if !has_shared && !has_private {
                return_error(state, EINVAL);
                return;
            }
            if (offset as i64) < 0 || !offset.is_multiple_of(GUEST_PAGE_SIZE) {
                return_error(state, EINVAL);
                return;
            }
            if flags & MAP_FIXED != 0 && (addr == 0 || !addr.is_multiple_of(GUEST_PAGE_SIZE)) {
                return_error(state, EINVAL);
                return;
            }
            if fd < 0 {
                return_error(state, EBADF);
                return;
            }
            if fd < 3 {
                return_error(state, ENODEV);
                return;
            }
            let Some(vfs) = self.vfs.as_ref() else {
                return_error(state, EBADF);
                return;
            };
            if !vfs.is_open(fd) {
                return_error(state, EBADF);
                return;
            }
            let status = match vfs.fd_status_flags(fd) {
                Ok(flags) => flags,
                Err(e) => {
                    return_error(state, e.errno());
                    return;
                }
            };
            let accmode = status & vabi::O_ACCMODE;
            if prot & VM_PROT_READ != 0 && accmode == vabi::O_WRONLY {
                return_error(state, EACCES);
                return;
            }
        }

        let mapped = if flags & MAP_FIXED != 0 {
            if addr == 0 || !addr.is_multiple_of(GUEST_PAGE_SIZE) {
                return_error(state, EINVAL);
                return;
            }
            if self
                .memory
                .map_fixed_replace(addr, size, &[], true)
                .is_err()
            {
                return_error(state, ENOMEM);
                return;
            }
            addr
        } else {
            let hint = addr & !(GUEST_PAGE_SIZE - 1);
            match self.memory.map_anon(size, hint) {
                Ok(mapped) => mapped,
                Err(_) => {
                    return_error(state, ENOMEM);
                    return;
                }
            }
        };

        if !anonymous {
            let copy_len = match usize::try_from(len) {
                Ok(n) => n,
                Err(_) => {
                    let _ = self.memory.unmap(mapped, size);
                    return_error(state, ENOMEM);
                    return;
                }
            };
            let copied: Result<(), u64> = {
                let dst = self.memory.read_bytes_mut(mapped, copy_len);
                let vfs = self.vfs.as_ref();
                match (dst, vfs) {
                    (Some(dst), Some(vfs)) => vfs
                        .mmap_read(fd, offset, dst)
                        .map(|_| ())
                        .map_err(|e| e.errno()),
                    (None, _) => Err(EFAULT),
                    (_, None) => Err(EBADF),
                }
            };
            if let Err(errno) = copied {
                let _ = self.memory.unmap(mapped, size);
                return_error(state, errno);
                return;
            }
        }

        if prot != (VM_PROT_READ | VM_PROT_WRITE)
            && self.memory.protect(mapped, size, prot).is_err()
        {
            let _ = self.memory.unmap(mapped, size);
            return_error(state, EINVAL);
            return;
        }
        return_value(state, mapped);
    }

    /// `munmap(73)`: `(addr, len)`. Removes mapped guest pages in the
    /// (guest-page aligned) range; partial unmaps are supported.
    pub(crate) fn sys_munmap(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        let len = state.x[1];
        if len == 0 {
            return_error(state, EINVAL);
            return;
        }
        let Ok(size) = usize::try_from(len) else {
            return_error(state, EINVAL);
            return;
        };
        let Some(size) = guest_align_up(size as u64).and_then(|s| usize::try_from(s).ok()) else {
            return_error(state, EINVAL);
            return;
        };
        let start = addr & !(GUEST_PAGE_SIZE - 1);
        self.capture_shmem_mapping(start, size);
        match self.memory.unmap(start, size) {
            Ok(()) => return_value(state, 0),
            Err(_) => return_error(state, EINVAL),
        }
    }

    /// `mprotect(74)`: `(addr, len, prot)`; supports subranges of a region.
    pub(crate) fn sys_mprotect(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        let len = state.x[1];
        let prot = state.x[2] as u32;
        if len == 0 {
            return_error(state, EINVAL);
            return;
        }
        let Some(size) = guest_size_usize(len) else {
            return_error(state, EINVAL);
            return;
        };
        if !valid_prot(prot) {
            return_error(state, EINVAL);
            return;
        }
        let start = addr & !(GUEST_PAGE_SIZE - 1);
        match self.memory.protect(start, size, prot) {
            Ok(()) => return_value(state, 0),
            Err(_) => return_error(state, EINVAL),
        }
    }

    /// `madvise(75)`: `(addr, len, advice)`.
    ///
    /// Most advice values are performance hints and accepted as no-ops.
    /// `MADV_ZERO` (11) zeroes the range without faulting in untouched pages
    /// on Darwin; libsystem_malloc's xzone allocator uses it to clear recycled
    /// chunks before handing them to `calloc`/zero-hint allocations. If the
    /// range cannot be zeroed, report `ENOTSUP` so callers take their own
    /// fallback (`bzero`).
    pub(crate) fn sys_madvise(&mut self, state: &mut GuestState) {
        const MADV_ZERO: u64 = 11;
        let addr = state.x[0];
        let len = state.x[1];
        let advice = state.x[2];
        if advice == MADV_ZERO && len != 0 {
            let start = addr & !(GUEST_PAGE_SIZE - 1);
            let Some(end) = addr.checked_add(len) else {
                return_error(state, EINVAL);
                return;
            };
            let Some(size) = guest_align_up(end.saturating_sub(start))
                .and_then(|size| usize::try_from(size).ok())
            else {
                return_error(state, ENOTSUP);
                return;
            };
            let Some(bytes) = self.memory.read_bytes_mut(start, size) else {
                return_error(state, ENOTSUP);
                return;
            };
            bytes.fill(0);
        }
        return_value(state, 0);
    }

    /// `mincore(78)`: `(addr, len, char *vec)`. Reports every guest page in the
    /// range as resident (`MINCORE_INCORE`, bit 0).
    pub(crate) fn sys_mincore(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        let len = state.x[1];
        let vec_ptr = state.x[2];
        if len == 0 || !addr.is_multiple_of(GUEST_PAGE_SIZE) {
            return_error(state, EINVAL);
            return;
        }
        let Some(size) = guest_size_usize(len) else {
            return_error(state, ENOMEM);
            return;
        };
        if !self.memory.is_mapped(addr, size) {
            return_error(state, ENOMEM);
            return;
        }
        let Some(page_count) = len
            .checked_add(GUEST_PAGE_SIZE - 1)
            .map(|v| v / GUEST_PAGE_SIZE)
            .and_then(|v| usize::try_from(v).ok())
        else {
            return_error(state, ENOMEM);
            return;
        };
        if vec_ptr == 0 {
            return_error(state, EFAULT);
            return;
        }
        let vec = vec![1u8; page_count];
        if !self.memory.write_bytes(vec_ptr, &vec) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    /// `msync(65)` / `msync_nocancel(405)`: `(addr, len, flags)`. The sandbox
    /// has no dirty-page writeback (file mappings are copies), so this only
    /// validates the range and flags.
    pub(crate) fn sys_msync(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        let len = state.x[1];
        let flags = state.x[2];
        if len == 0 || !addr.is_multiple_of(GUEST_PAGE_SIZE) {
            return_error(state, EINVAL);
            return;
        }
        const MS_ALLOWED: u64 = MS_ASYNC | MS_INVALIDATE | MS_SYNC | MS_KILLPAGES | MS_DEACTIVATE;
        if flags & !MS_ALLOWED != 0 {
            return_error(state, EINVAL);
            return;
        }
        let Some(size) = guest_size_usize(len) else {
            return_error(state, ENOMEM);
            return;
        };
        if !self.memory.is_mapped(addr, size) {
            return_error(state, ENOMEM);
            return;
        }
        return_value(state, 0);
    }

    /// `shared_region_check_np(294)`: `(uint64_t *start_address)`.
    ///
    /// When a shared region is attached (because the runtime pre-mapped the
    /// dyld shared cache), a non-null pointer receives its base address and
    /// the call succeeds. `start_address == DYLD_VM_END_MWL (-1)` is XNU's
    /// special "disable map_with_linking" probe and also succeeds without a
    /// copyout. A null pointer tells the kernel dyld unmapped the region, so
    /// the shared-region reference is dropped (the host mapping itself stays
    /// in place until the sandbox ends). With no shared region attached the
    /// call fails with `ENOENT`.
    pub(crate) fn sys_shared_region_check_np(&mut self, state: &mut GuestState) {
        let start_address = state.x[0];
        // DYLD_VM_END_MWL (osfmk/mach/dyld_pager.h): disallow MWL in this
        // process; never a valid user pointer.
        if start_address == u64::MAX {
            return_value(state, 0);
            return;
        }
        let Some(base) = self.shared_region_base else {
            return_error(state, ENOENT);
            return;
        };
        if start_address == 0 {
            self.shared_region_base = None;
            self.shared_region_size = None;
            return_value(state, 0);
            return;
        }
        if !self.memory.write_u64(start_address, base) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    /// `map_with_linking_np(550)`: `(const mwl_region *regions,
    /// uint32_t region_count, const mwl_info_hdr *link_info,
    /// uint32_t link_info_size)`.
    ///
    /// dyld uses XNU's private linking pager to map shared-cache subcaches
    /// whose fixups are applied at page-in. This sandbox pre-maps the cache
    /// without the pager, and dyld has a built-in in-process fallback that
    /// triggers on any error (`__map_with_linking_np(...) failed, falling
    /// back to linking in-process`). XNU's own invalid/unsupported pager
    /// paths return `EINVAL` through the BSD syscall wrapper, so report that
    /// deterministic error instead of `ENOSYS`/unimplemented accounting.
    pub(crate) fn sys_map_with_linking_np(&mut self, state: &mut GuestState) {
        let _regions = state.x[0];
        let _region_count = state.x[1];
        let _link_info = state.x[2];
        let _link_info_size = state.x[3];
        return_error(state, EINVAL);
    }

    // -- Mach VM traps -------------------------------------------------------

    /// `_kernelrpc_mach_vm_allocate_trap` (-10): `(target_task, address*,
    /// size, flags)`. Allocates page-aligned, zero-filled anonymous memory; on
    /// success writes the chosen address back through `address*`.
    pub(crate) fn handle_mach_vm_allocate(&mut self, state: &mut GuestState) {
        let task = state.x[0] as u32;
        let addr_ptr = state.x[1];
        let size = state.x[2];
        let flags = state.x[3];

        if task != TASK_SELF_PORT {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        if addr_ptr == 0 || size == 0 {
            return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        }
        let Some(size) = guest_size_usize(size) else {
            return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        };
        let Some(requested) = self.memory.read_u64(addr_ptr) else {
            return_mach(state, KERN_INVALID_ADDRESS);
            return;
        };

        if flags & VM_FLAGS_ANYWHERE != 0 {
            let hint = if flags & VM_FLAGS_RANDOM_ADDR != 0 {
                0
            } else {
                requested & !(GUEST_PAGE_SIZE - 1)
            };
            match self.memory.map_anon(size, hint) {
                Ok(mapped) => {
                    if !self.memory.write_u64(addr_ptr, mapped) {
                        let _ = self.memory.unmap(mapped, size);
                        return_mach(state, KERN_INVALID_ADDRESS);
                        return;
                    }
                    return_mach(state, KERN_SUCCESS);
                }
                Err(_) => return_mach(state, KERN_NO_SPACE),
            }
            return;
        }

        // Fixed allocation: address must be page-aligned and free unless
        // VM_FLAGS_OVERWRITE asks to replace existing mappings.
        if requested == 0 || !requested.is_multiple_of(GUEST_PAGE_SIZE) {
            return_mach(state, KERN_INVALID_ADDRESS);
            return;
        }
        let result = if flags & VM_FLAGS_OVERWRITE != 0 {
            self.memory.map_fixed_replace(requested, size, &[], true)
        } else {
            self.memory.map_fixed(requested, size, &[], true)
        };
        match result {
            Ok(()) => return_mach(state, KERN_SUCCESS),
            Err(_) => return_mach(state, KERN_NO_SPACE),
        }
    }

    /// `_kernelrpc_mach_vm_deallocate_trap` (-12): `(target_task, address,
    /// size)`. Releases mapped guest pages in the range (page-granular).
    /// Unmapped ranges are tolerated with `KERN_SUCCESS` (idempotent).
    pub(crate) fn handle_mach_vm_deallocate(&mut self, state: &mut GuestState) {
        let task = state.x[0] as u32;
        let address = state.x[1];
        let size = state.x[2];

        if task != TASK_SELF_PORT {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        if size == 0 {
            return_mach(state, KERN_SUCCESS);
            return;
        }
        let Some(aligned_size) = guest_align_up(size) else {
            return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        };
        let Ok(unmap_size) = usize::try_from(aligned_size) else {
            return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        };
        let start = address & !(GUEST_PAGE_SIZE - 1);
        self.capture_shmem_mapping(start, unmap_size);
        match self.memory.unmap(start, unmap_size) {
            Ok(()) => return_mach(state, KERN_SUCCESS),
            // Deallocating an already-unmapped range is idempotent in Mach.
            Err(_) => return_mach(state, KERN_SUCCESS),
        }
    }

    /// `_kernelrpc_mach_vm_protect_trap` (-14): `(target_task, address, size,
    /// set_maximum, new_protection)`.
    pub(crate) fn handle_mach_vm_protect(&mut self, state: &mut GuestState) {
        let task = state.x[0] as u32;
        let address = state.x[1];
        let size = state.x[2];
        let _set_maximum = state.x[3];
        let prot = state.x[4] as u32;

        if task != TASK_SELF_PORT {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        if size == 0 {
            return_mach(state, KERN_SUCCESS);
            return;
        }
        let Some(size) = guest_size_usize(size) else {
            return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        };
        if !valid_prot(prot) {
            return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        }
        let start = address & !(GUEST_PAGE_SIZE - 1);
        match self.memory.protect(start, size, prot) {
            Ok(()) => return_mach(state, KERN_SUCCESS),
            Err(_) => return_mach(state, KERN_INVALID_ADDRESS),
        }
    }

    /// Shared implementation for anonymous `mach_vm_map` requests (both the
    /// `_kernelrpc_mach_vm_map_trap` fast path and the MIG `mach_vm_map`
    /// fallback). Returns the mapped guest address or a `kern_return_t`.
    pub(crate) fn map_vm_anonymous(
        &mut self,
        requested: u64,
        size: u64,
        mask: u64,
        flags: u64,
        prot: u32,
    ) -> Result<u64, u64> {
        if size == 0 {
            return Err(KERN_INVALID_ARGUMENT);
        }
        let Some(size) = guest_size_usize(size) else {
            return Err(KERN_INVALID_ARGUMENT);
        };
        if !valid_prot(prot) {
            return Err(KERN_INVALID_ARGUMENT);
        }
        let mapped = if flags & VM_FLAGS_ANYWHERE != 0 {
            let Some(alignment) = vm_map_alignment(mask) else {
                return Err(KERN_INVALID_ARGUMENT);
            };
            let hint = if flags & VM_FLAGS_RANDOM_ADDR != 0 {
                0
            } else {
                (requested & !mask) & !(GUEST_PAGE_SIZE - 1)
            };
            self.memory
                .map_anon_aligned(size, hint, alignment)
                .map_err(|_| KERN_NO_SPACE)?
        } else {
            if requested == 0 || !requested.is_multiple_of(GUEST_PAGE_SIZE) {
                return Err(KERN_INVALID_ADDRESS);
            }
            let result = if flags & VM_FLAGS_OVERWRITE != 0 {
                self.memory.map_fixed_replace(requested, size, &[], true)
            } else if prot == 0 {
                // A PROT_NONE mapping only reserves address space. Avoid
                // committing tens of gigabytes of host commit charge for
                // libsystem_malloc's pointer-range arena; pages are committed
                // when protect/replace later grants access.
                self.memory.map_fixed_reserved(requested, size)
            } else {
                self.memory.map_fixed(requested, size, &[], true)
            };
            result.map(|()| requested).map_err(|e| {
                if self.trace {
                    eprintln!(
                        "[vm-debug] map failed requested={requested:#x} size={size:#x} prot={prot} err={e:?} region_at_req={:?} region_at_end={:?}",
                        self.memory.region_containing(requested),
                        self.memory.region_containing(requested.wrapping_add(1)),
                    );
                }
                KERN_NO_SPACE
            })?
        };
        if prot != (VM_PROT_READ | VM_PROT_WRITE)
            && self.memory.protect(mapped, size, prot).is_err()
        {
            let _ = self.memory.unmap(mapped, size);
            return Err(KERN_PROTECTION_FAILURE);
        }
        Ok(mapped)
    }

    /// `_kernelrpc_mach_vm_map_trap` (-15): `(target_task, address*, size,
    /// mask, flags, new_protection)`. Maps zero-filled anonymous memory (file
    /// backing is not available in these traps yet).
    pub(crate) fn handle_mach_vm_map(&mut self, state: &mut GuestState) {
        let task = state.x[0] as u32;
        let addr_ptr = state.x[1];
        let size = state.x[2];
        let mask = state.x[3];
        let flags = state.x[4];
        let prot = state.x[5] as u32;

        if task != TASK_SELF_PORT {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        if addr_ptr == 0 || size == 0 {
            return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        }
        let Some(size) = guest_size_usize(size) else {
            return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        };
        if !valid_prot(prot) {
            return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        }
        let Some(requested) = self.memory.read_u64(addr_ptr) else {
            return_mach(state, KERN_INVALID_ADDRESS);
            return;
        };

        let mapped = if flags & VM_FLAGS_ANYWHERE != 0 {
            let Some(alignment) = vm_map_alignment(mask) else {
                return_mach(state, KERN_INVALID_ARGUMENT);
                return;
            };
            let hint = if flags & VM_FLAGS_RANDOM_ADDR != 0 {
                0
            } else {
                (requested & !mask) & !(GUEST_PAGE_SIZE - 1)
            };
            match self.memory.map_anon_aligned(size, hint, alignment) {
                Ok(mapped) => mapped,
                Err(_) => {
                    return_mach(state, KERN_NO_SPACE);
                    return;
                }
            }
        } else {
            if requested == 0 || !requested.is_multiple_of(GUEST_PAGE_SIZE) {
                return_mach(state, KERN_INVALID_ADDRESS);
                return;
            }
            let result = if flags & VM_FLAGS_OVERWRITE != 0 {
                self.memory.map_fixed_replace(requested, size, &[], true)
            } else {
                self.memory.map_fixed(requested, size, &[], true)
            };
            match result {
                Ok(()) => requested,
                Err(_) => {
                    return_mach(state, KERN_NO_SPACE);
                    return;
                }
            }
        };

        if prot != (VM_PROT_READ | VM_PROT_WRITE)
            && self.memory.protect(mapped, size, prot).is_err()
        {
            let _ = self.memory.unmap(mapped, size);
            return_mach(state, KERN_PROTECTION_FAILURE);
            return;
        }
        if !self.memory.write_u64(addr_ptr, mapped) {
            let _ = self.memory.unmap(mapped, size);
            return_mach(state, KERN_INVALID_ADDRESS);
            return;
        }
        return_mach(state, KERN_SUCCESS);
    }

    /// `_kernelrpc_mach_vm_purgable_control_trap` (-11): `(target_task,
    /// address, control, state*)`.
    ///
    /// We do not reclaim pages; every known control succeeds and reports the
    /// memory as `VM_PURGABLE_NONVOLATILE` through `state*`.
    pub(crate) fn handle_mach_vm_purgable_control(&mut self, state: &mut GuestState) {
        let task = state.x[0] as u32;
        let _address = state.x[1];
        let control = state.x[2];
        let state_ptr = state.x[3];

        if task != TASK_SELF_PORT {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        match control {
            VM_PURGABLE_SET_STATE | VM_PURGABLE_GET_STATE | VM_PURGABLE_PURGE_ALL => {}
            _ => {
                self.note_unimplemented(
                    TrapKind::Mach,
                    MACH_VM_PURGABLE_CONTROL as i64,
                    "vm_purgable_control",
                    state,
                    Some(format!("unknown control {control}")),
                );
                return_mach(state, KERN_INVALID_ARGUMENT);
                return;
            }
        }
        if state_ptr == 0 {
            // XNU's kernelrpc wrapper copies the `int` state in and out.
            return_mach(state, KERN_INVALID_ADDRESS);
            return;
        }
        // The state argument is a 32-bit `int` (copyin + copyout). We accept
        // any incoming value and report nonvolatile.
        let valid = self.memory.read_bytes(state_ptr, 4).is_some()
            && self
                .memory
                .write_u32(state_ptr, VM_PURGABLE_NONVOLATILE as u32);
        if !valid {
            return_mach(state, KERN_INVALID_ADDRESS);
            return;
        }
        return_mach(state, KERN_SUCCESS);
    }
}
