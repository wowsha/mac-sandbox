//! File-descriptor syscalls.
//!
//! M2's VFS layer (open/close/stat/pread/lseek/fcntl/ioctl/readlink/
//! getdirentries64, file-backed mmap, /dev/null, dyld shared cache files) is
//! not in this milestone. What exists here is the M1 console subset:
//!
//! * `read(3)`  – fd 0 only, reads from the host stdin.
//! * `write(4)` – fd 1/2 only, writes to the host stdout/stderr.
//!
//! All other descriptors return `EBADF`. When the VFS lands it should
//! introduce a per-process fd table in `Kernel` and route these two handlers
//! through it; the syscall table itself stays unchanged.

use std::io::{Read, Write};

use macsandbox_arch::GuestState;

use super::{return_error, return_value};
use crate::Kernel;
use crate::abi::{EBADF, EFAULT, EIO};

impl Kernel {
    /// `read(3)`: `read(fd, buf, nbyte)`.
    pub(crate) fn sys_read(&mut self, state: &mut GuestState) {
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
            Err(_) => return_error(state, EIO),
        }
    }

    /// `write(4)`: `write(fd, buf, nbyte)`.
    pub(crate) fn sys_write(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let buf = state.x[1];
        let len = usize::try_from(state.x[2]).unwrap_or(usize::MAX);
        if fd != 1 && fd != 2 {
            return_error(state, EBADF);
            return;
        }
        if len == 0 {
            return_value(state, 0);
            return;
        }
        let Some(bytes) = self.memory.read_bytes(buf, len) else {
            return_error(state, EFAULT);
            return;
        };
        // Copy out so the immutable borrow of `self` ends before writing.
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
            Err(_) => return_error(state, EIO),
        }
    }
}
