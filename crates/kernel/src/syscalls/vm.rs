//! Memory-management syscalls and Mach VM traps.
//!
//! All guest memory is backed by [`crate::GuestMemory`] at guest VA == host
//! VA. Guest arm64 allocations are page-aligned to 16 KiB and zero-filled.
//!
//! BSD: `mmap` (197, anonymous only for now), `munmap` (73), `mprotect` (74),
//! `madvise` (75).
//! Mach traps (positive trap numbers): `_kernelrpc_mach_vm_allocate_trap`
//! (-10), `_kernelrpc_mach_vm_purgable_control_trap` (-11),
//! `_kernelrpc_mach_vm_deallocate_trap` (-12),
//! `_kernelrpc_mach_vm_protect_trap` (-14), `_kernelrpc_mach_vm_map_trap`
//! (-15).
//!
//! Limitations while `GuestMemory` tracks whole regions only: `munmap` and
//! `vm_deallocate` free a region as a whole; partial-region unmaps are not
//! supported yet. `mprotect`/`vm_protect` do support subranges. Fixed
//! mappings are subject to host allocation granularity (64 KiB on Windows,
//! one page on Unix), which the 16 KiB-aligned guest may hit with
//! `MAP_FIXED`/`VM_FLAGS_FIXED`; failures map to `ENOMEM`/`KERN_NO_SPACE`.

use macsandbox_arch::GuestState;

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
fn guest_size_usize(size: u64) -> Option<usize> {
    let aligned = guest_align_up(size)?;
    usize::try_from(aligned).ok()
}

fn valid_prot(prot: u32) -> bool {
    prot & !(VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE) == 0
}

impl Kernel {
    // -- BSD memory syscalls -------------------------------------------------

    /// `mmap(197)`: `(addr, len, prot, flags, fd, offset)`.
    ///
    /// Anonymous mappings (`MAP_ANON`) are supported with `MAP_FIXED`
    /// (replaces covered mappings), `MAP_PRIVATE`/`MAP_SHARED`, and `MAP_JIT`
    /// (accepted; W^X toggling of JIT pages is not enforced yet). File-backed
    /// mappings need the VFS and return `ENOSYS` (counted as
    /// `mmap(file-backed)`).
    pub(crate) fn sys_mmap(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        let len = state.x[1];
        let prot = state.x[2] as u32;
        let flags = state.x[3];
        let fd = state.x[4] as i32;
        let offset = state.x[5];

        if len == 0 {
            return_error(state, EINVAL);
            return;
        }
        let Some(size) = guest_size_usize(len) else {
            return_error(state, ENOMEM);
            return;
        };
        if flags & MAP_ANON == 0 {
            self.note_unimplemented(
                TrapKind::Bsd,
                SYS_MMAP as i64,
                "mmap(file-backed)",
                state,
                Some(format!("fd={fd} offset={offset:#x} len={len:#x}")),
            );
            return_error(state, ENOSYS);
            return;
        }
        if !valid_prot(prot) {
            return_error(state, EINVAL);
            return;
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

        if prot != (VM_PROT_READ | VM_PROT_WRITE)
            && self.memory.protect(mapped, size, prot).is_err()
        {
            let _ = self.memory.unmap(mapped, size);
            return_error(state, EINVAL);
            return;
        }
        return_value(state, mapped);
    }

    /// `munmap(73)`: `(addr, len)`. The range must match a mapped region
    /// start; the whole region is released.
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

    /// `madvise(75)`: `(addr, len, advice)`. Advice is a performance hint;
    /// accept and return success (no reclaim/COW bookkeeping yet).
    pub(crate) fn sys_madvise(&mut self, state: &mut GuestState) {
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
    /// size)`. Releases a mapped region. Unknown address ranges and partial
    /// ranges are tolerated with `KERN_SUCCESS` (whole-region unmaps only).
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
        let start = address & !(GUEST_PAGE_SIZE - 1);
        let Some((region_start, region_len)) = self.memory.region_containing(start) else {
            // Deallocating an unmapped range is idempotent in Mach.
            return_mach(state, KERN_SUCCESS);
            return;
        };
        if start == region_start && aligned_size >= region_len {
            match self.memory.unmap(region_start, region_len as usize) {
                Ok(()) => return_mach(state, KERN_SUCCESS),
                Err(_) => return_mach(state, KERN_INVALID_ARGUMENT),
            }
        } else {
            // Partial-region deallocation is not possible with whole-region
            // host allocations yet; leave the mapping intact.
            return_mach(state, KERN_SUCCESS);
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
            let hint = if flags & VM_FLAGS_RANDOM_ADDR != 0 {
                0
            } else {
                (requested & !mask) & !(GUEST_PAGE_SIZE - 1)
            };
            self.memory
                .map_anon(size, hint)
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
            let hint = if flags & VM_FLAGS_RANDOM_ADDR != 0 {
                0
            } else {
                (requested & !mask) & !(GUEST_PAGE_SIZE - 1)
            };
            match self.memory.map_anon(size, hint) {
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
