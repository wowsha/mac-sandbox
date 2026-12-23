//! Filesystem control syscalls: `fsctl` (242) and `ffsctl` (245).
//!
//! The sandbox exposes a synthetic read-only root and synthetic `/dev`
//! descriptors; filesystem-specific control requests are not meaningful there.
//! Unsupported requests return `ENOTTY`, which is also what Darwin returns
//! when a filesystem does not implement a particular `fsctl` command and what
//! dyld's root-device-status probe tolerates.

use macsandbox_arch::GuestState;

use super::return_error;
use crate::Kernel;
use crate::abi::*;

impl Kernel {
    /// `fsctl(242)`: `(const char *path, unsigned long request, void *data,
    /// unsigned int flags)`.
    ///
    /// Validates the guest path and rejects unsupported filesystem requests
    /// with `ENOTTY` instead of the generic `ENOSYS` fallthrough. In
    /// particular, dyld probes `/` with request `0x40084a6a` (root device
    /// status) and treats `ENOTTY`/`EPERM` as "status unavailable" rather than
    /// a fatal error.
    pub(crate) fn sys_fsctl(&mut self, state: &mut GuestState) {
        let path_ptr = state.x[0];
        let request = state.x[1];
        let data = state.x[2];
        let flags = state.x[3];
        if path_ptr == 0 {
            return_error(state, EFAULT);
            return;
        }
        let path = match self.read_guest_path(path_ptr) {
            Ok(path) => path,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if self.trace {
            eprintln!(
                "[fsctl] path={path:?} request={request:#x} data={data:#x} flags={flags:#x} -> ENOTTY"
            );
        }
        return_error(state, ENOTTY);
    }

    /// `ffsctl(245)`: `(int fd, unsigned long request, void *data,
    /// unsigned int flags)`.
    pub(crate) fn sys_ffsctl(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let request = state.x[1];
        let data = state.x[2];
        let flags = state.x[3];
        let fd_valid = fd >= 0
            && (fd < 3
                || self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(fd))
                || self.sync.kqueues.fds.contains_key(&fd));
        if !fd_valid {
            return_error(state, EBADF);
            return;
        }
        if self.trace {
            eprintln!(
                "[ffsctl] fd={fd} request={request:#x} data={data:#x} flags={flags:#x} -> ENOTTY"
            );
        }
        return_error(state, ENOTTY);
    }
}
