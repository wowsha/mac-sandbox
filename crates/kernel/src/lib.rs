//! Minimal Darwin kernel layer for M1.
//!
//! The kernel answers the small set of BSD syscalls the hello fixture needs
//! (`write`, `exit`) plus anonymous `mmap`/`munmap`/`mprotect` so the runtime
//! can be exercised beyond the first milestone. Unknown syscalls return
//! `ENOSYS` using the Darwin arm64 convention: carry set, errno in x0.

pub mod memory;

use std::io::{Read, Write};

use macsandbox_arch::GuestState;
use macsandbox_loader::MachO;

use crate::memory::{GuestMemory, MemoryError};

// Darwin BSD syscall numbers (arm64 uses the same table as x86-64).
pub const SYS_EXIT: u64 = 1;
pub const SYS_READ: u64 = 3;
pub const SYS_WRITE: u64 = 4;
pub const SYS_MUNMAP: u64 = 73;
pub const SYS_MPROTECT: u64 = 74;
pub const SYS_MMAP: u64 = 197;

// Darwin errno values used by M1.
pub const EBADF: u64 = 9;
pub const ENOMEM: u64 = 12;
pub const EFAULT: u64 = 14;
pub const EINVAL: u64 = 22;
pub const ENOSYS: u64 = 78;

// mmap flags we understand.
const MAP_FIXED: u64 = 0x0010;
const MAP_ANON: u64 = 0x1000;

/// Result of handling one syscall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyscallOutcome {
    /// Return to userland at `state.pc`.
    Continue,
    /// Terminate the process with this exit status.
    Exit(i32),
}

/// The kernel layer: guest memory plus syscall handling.
pub struct Kernel {
    pub memory: GuestMemory,
    /// Print each syscall to stderr when true.
    pub trace: bool,
}

impl Default for Kernel {
    fn default() -> Self {
        Self::new()
    }
}

impl Kernel {
    pub fn new() -> Self {
        Self {
            memory: GuestMemory::new(),
            trace: false,
        }
    }

    /// Maps every segment of a Mach-O image into guest memory.
    pub fn map_image(&mut self, image: &MachO) -> Result<(), KernelError> {
        for seg in &image.segments {
            if seg.vmsize == 0 || seg.name == "__PAGEZERO" {
                continue;
            }
            let data = image.segment_bytes(seg);
            let size = usize::try_from(seg.vmsize)
                .map_err(|_| KernelError::ImageSegmentTooLarge(seg.name.clone()))?;
            let writable = seg.initprot & 2 != 0;
            self.memory
                .map_fixed(seg.vmaddr, size, data, writable)
                .map_err(KernelError::Memory)?;
        }
        Ok(())
    }

    /// Handles the syscall described by `state.x[16]` and returns what to do next.
    pub fn handle_syscall(&mut self, state: &mut GuestState) -> SyscallOutcome {
        let number = state.x[16];
        if self.trace {
            eprintln!(
                "[syscall] x16={number:#x} x0={:#x} x1={:#x} x2={:#x} x3={:#x} x4={:#x} x5={:#x} pc={:#x}",
                state.x[0], state.x[1], state.x[2], state.x[3], state.x[4], state.x[5], state.pc
            );
        }

        // Negative syscall numbers are Mach traps; M1 does not implement any.
        if (number as i64) < 0 {
            return_error(state, ENOSYS);
            return SyscallOutcome::Continue;
        }

        match number {
            SYS_EXIT => {
                let status = state.x[0] as i32;
                SyscallOutcome::Exit(status)
            }
            SYS_WRITE => {
                self.sys_write(state);
                SyscallOutcome::Continue
            }
            SYS_READ => {
                self.sys_read(state);
                SyscallOutcome::Continue
            }
            SYS_MMAP => {
                self.sys_mmap(state);
                SyscallOutcome::Continue
            }
            SYS_MUNMAP => {
                self.sys_munmap(state);
                SyscallOutcome::Continue
            }
            SYS_MPROTECT => {
                self.sys_mprotect(state);
                SyscallOutcome::Continue
            }
            _ => {
                return_error(state, ENOSYS);
                SyscallOutcome::Continue
            }
        }
    }

    fn sys_write(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let buf = state.x[1];
        let len = usize::try_from(state.x[2]).unwrap_or(usize::MAX);
        if len == 0 {
            return_value(state, 0);
            return;
        }
        if fd != 1 && fd != 2 {
            return_error(state, EBADF);
            return;
        }
        let Some(bytes) = self.memory.read_bytes(buf, len) else {
            return_error(state, EFAULT);
            return;
        };
        // Copy out so the mutable borrow of `self` ends before touching state.
        let data = bytes.to_vec();
        let result = if fd == 1 {
            let mut out = std::io::stdout().lock();
            out.write_all(&data).and_then(|_| out.flush())
        } else {
            let mut err = std::io::stderr().lock();
            err.write_all(&data).and_then(|_| err.flush())
        };
        match result {
            Ok(()) => return_value(state, len as u64),
            Err(_) => return_error(state, 5), // EIO
        }
    }

    fn sys_read(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let buf = state.x[1];
        let len = usize::try_from(state.x[2]).unwrap_or(usize::MAX);
        if fd != 0 {
            return_error(state, EBADF);
            return;
        }
        if len == 0 {
            return_value(state, 0);
            return;
        }
        let Some(dst) = self.memory.read_bytes_mut(buf, len) else {
            return_error(state, EFAULT);
            return;
        };
        let mut stdin = std::io::stdin().lock();
        match stdin.read(dst) {
            Ok(n) => return_value(state, n as u64),
            Err(_) => return_error(state, 5), // EIO
        }
    }

    fn sys_mmap(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        let len = state.x[1];
        let _prot = state.x[2];
        let flags = state.x[3];
        let fd = state.x[4] as i32;
        let _offset = state.x[5];

        if len == 0 {
            return_error(state, EINVAL);
            return;
        }
        let Ok(size) = usize::try_from(len) else {
            return_error(state, ENOMEM);
            return;
        };

        // M1 supports anonymous mappings only.
        if flags & MAP_ANON == 0 || (fd != -1 && fd != 0) {
            return_error(state, ENOSYS);
            return;
        }

        if flags & MAP_FIXED != 0 {
            if addr == 0 {
                return_error(state, EINVAL);
                return;
            }
            match self.memory.map_fixed(addr, size, &[], true) {
                Ok(()) => return_value(state, addr),
                Err(_) => return_error(state, ENOMEM),
            }
            return;
        }

        match self.memory.map_anon(size, addr) {
            Ok(mapped) => return_value(state, mapped),
            Err(_) => return_error(state, ENOMEM),
        }
    }

    fn sys_munmap(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        let len = state.x[1];
        match usize::try_from(len) {
            Ok(size) => match self.memory.unmap(addr, size) {
                Ok(()) => return_value(state, 0),
                Err(_) => return_error(state, EINVAL),
            },
            Err(_) => return_error(state, EINVAL),
        }
    }

    fn sys_mprotect(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        let len = state.x[1];
        let prot = state.x[2] as u32;
        match usize::try_from(len) {
            Ok(size) => match self.memory.protect(addr, size, prot) {
                Ok(()) => return_value(state, 0),
                Err(_) => return_error(state, EINVAL),
            },
            Err(_) => return_error(state, EINVAL),
        }
    }
}

fn return_value(state: &mut GuestState, value: u64) {
    state.x[0] = value;
    state.set_carry(false);
}

fn return_error(state: &mut GuestState, errno: u64) {
    state.x[0] = errno;
    state.set_carry(true);
}

/// Errors while setting up the kernel layer.
#[derive(Debug)]
pub enum KernelError {
    Memory(MemoryError),
    ImageSegmentTooLarge(String),
}

impl std::fmt::Display for KernelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KernelError::Memory(e) => write!(f, "{e}"),
            KernelError::ImageSegmentTooLarge(name) => {
                write!(f, "Mach-O segment {name} is too large to map")
            }
        }
    }
}

impl std::error::Error for KernelError {}

impl From<MemoryError> for KernelError {
    fn from(e: MemoryError) -> Self {
        KernelError::Memory(e)
    }
}
