//! Executable memory for JIT blocks.
//!
//! Memory is allocated read-write, filled with code, then flipped to
//! read-execute. This keeps the W^X invariant for generated code.

use std::ptr::NonNull;

/// A page-aligned allocation holding executable JIT code.
pub struct ExecutableMemory {
    ptr: NonNull<u8>,
    len: usize,
}

// The allocation is owned exclusively and immutable after construction.
unsafe impl Send for ExecutableMemory {}
unsafe impl Sync for ExecutableMemory {}

impl ExecutableMemory {
    /// Copies `code` into a fresh executable mapping.
    pub fn from_code(code: &[u8]) -> Result<Self, String> {
        if code.is_empty() {
            return Err("cannot allocate empty code block".to_string());
        }
        let len = page_align(code.len());
        let ptr = alloc_rw(len)?;
        unsafe {
            std::ptr::copy_nonoverlapping(code.as_ptr(), ptr.as_ptr(), code.len());
        }
        if let Err(e) = make_rx(ptr, len) {
            free(ptr, len);
            return Err(e);
        }
        Ok(Self { ptr, len })
    }

    pub fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }
}

impl Drop for ExecutableMemory {
    fn drop(&mut self) {
        free(self.ptr, self.len);
    }
}

fn page_align(n: usize) -> usize {
    const PAGE: usize = 4096;
    (n + PAGE - 1) & !(PAGE - 1)
}

#[cfg(windows)]
mod platform {
    use super::*;
    use core::ffi::c_void;

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_EXECUTE_READ: u32 = 0x20;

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
        fn GetCurrentProcess() -> *mut c_void;
        fn FlushInstructionCache(
            process: *mut c_void,
            base_address: *const c_void,
            size: usize,
        ) -> i32;
    }

    pub(super) fn alloc_rw(len: usize) -> Result<NonNull<u8>, String> {
        let p = unsafe {
            VirtualAlloc(
                std::ptr::null_mut(),
                len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        NonNull::new(p.cast::<u8>()).ok_or_else(|| {
            format!(
                "VirtualAlloc({len}) failed: {}",
                std::io::Error::last_os_error()
            )
        })
    }

    pub(super) fn make_rx(ptr: NonNull<u8>, len: usize) -> Result<(), String> {
        let mut old = 0u32;
        let ok = unsafe { VirtualProtect(ptr.as_ptr().cast(), len, PAGE_EXECUTE_READ, &mut old) };
        if ok == 0 {
            return Err(format!(
                "VirtualProtect(RX) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        unsafe {
            FlushInstructionCache(GetCurrentProcess(), ptr.as_ptr().cast(), len);
        }
        Ok(())
    }

    pub(super) fn free(ptr: NonNull<u8>, _len: usize) {
        unsafe {
            VirtualFree(ptr.as_ptr().cast(), 0, MEM_RELEASE);
        }
    }
}

#[cfg(all(unix, target_arch = "x86_64"))]
mod platform {
    use super::*;
    use core::ffi::c_void;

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

    pub(super) fn alloc_rw(len: usize) -> Result<NonNull<u8>, String> {
        let p = unsafe {
            mmap(
                std::ptr::null_mut(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if p == MAP_FAILED {
            return Err(format!(
                "mmap({len}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        NonNull::new(p.cast::<u8>()).ok_or_else(|| "mmap returned null".to_string())
    }

    pub(super) fn make_rx(ptr: NonNull<u8>, len: usize) -> Result<(), String> {
        let rc = unsafe { mprotect(ptr.as_ptr().cast(), len, PROT_READ | PROT_EXEC) };
        if rc != 0 {
            return Err(format!(
                "mprotect(RX) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    pub(super) fn free(ptr: NonNull<u8>, len: usize) {
        unsafe {
            munmap(ptr.as_ptr().cast(), len);
        }
    }
}

#[cfg(not(any(windows, all(unix, target_arch = "x86_64"))))]
compile_error!("executable memory is implemented for Windows and Unix x86-64 hosts only");

use platform::{alloc_rw, free, make_rx};
