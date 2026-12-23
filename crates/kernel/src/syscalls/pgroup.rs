//! Process-group and session identity syscalls: `setpgid` (82),
//! `getpgrp` (81), `getpgid` (151), `setsid` (147), `getsid` (310).
//!
//! The sandbox has a single synthetic process record (`pid`, `pgid`). As on
//! XNU, `setsid` fails with `EPERM` when the caller is already a process-group
//! leader (`pgid == pid`); launchd tolerates that specific errno while treating
//! an unimplemented `ENOSYS` as fatal.

use macsandbox_arch::GuestState;

use super::{return_error, return_value};
use crate::Kernel;
use crate::abi::*;

impl Kernel {
    /// `getpgrp(81)`: returns the caller's process group ID.
    pub(crate) fn sys_getpgrp(&mut self, state: &mut GuestState) {
        return_value(state, self.pgid as u64);
    }

    /// `getpgid(151)`: `(pid_t pid)`; `pid == 0` means the caller.
    pub(crate) fn sys_getpgid(&mut self, state: &mut GuestState) {
        let pid = state.x[0] as i32;
        if pid == 0 || pid == self.pid || pid == self.pgid {
            return_value(state, self.pgid as u64);
        } else {
            return_error(state, ESRCH);
        }
    }

    /// `setpgid(82)`: `(pid_t pid, pid_t pgid)`.
    ///
    /// Only the caller's own synthetic process exists. Joining its own group
    /// (`pgid == pid`/`pgid == 0`) is a no-op; any other group is rejected
    /// because no such process group exists in the sandbox.
    pub(crate) fn sys_setpgid(&mut self, state: &mut GuestState) {
        let pid = state.x[0] as i32;
        let pgid = state.x[1] as i32;
        if pid < 0 || pgid < 0 {
            return_error(state, EINVAL);
            return;
        }
        if pid != 0 && pid != self.pid {
            return_error(state, ESRCH);
            return;
        }
        if pgid == 0 || pgid == self.pid || pgid == self.pgid {
            self.pgid = if pgid == 0 { self.pid } else { pgid };
            return_value(state, 0);
        } else {
            return_error(state, EPERM);
        }
    }

    /// `setsid(147)`: creates a new session and process group.
    ///
    /// A process-group leader cannot call `setsid` (`EPERM`). The synthetic
    /// init process (`pid == 1`) starts with `pgid == pid` in
    /// [`Kernel::set_process`], but launchd calls `setsid` to become the
    /// session leader at boot and treats any error as fatal unless
    /// `XPC_USERSPACE_REBOOTED` is set; allow pid 1 to establish its session.
    /// Otherwise the caller becomes its own group/session leader and
    /// `setsid` returns the new process group ID (the caller's PID).
    pub(crate) fn sys_setsid(&mut self, state: &mut GuestState) {
        if self.pgid == self.pid && self.pid != 1 {
            return_error(state, EPERM);
            return;
        }
        self.pgid = self.pid;
        return_value(state, self.pid as u64);
    }

    /// `setlogin(50)`: `(const char *name)`. Root may replace the session's
    /// login name; launchd sets `"root"` during early boot and treats failure
    /// as fatal.
    pub(crate) fn sys_setlogin(&mut self, state: &mut GuestState) {
        if self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        let name_ptr = state.x[0];
        if name_ptr == 0 {
            return_error(state, EFAULT);
            return;
        }
        let name = match self.read_guest_path(name_ptr) {
            Ok(name) => name,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if name.len() > 255 {
            return_error(state, EINVAL);
            return;
        }
        self.login_name = Some(name);
        return_value(state, 0);
    }

    /// `getsid(310)`: `(pid_t pid)`; `pid == 0` means the caller.
    pub(crate) fn sys_getsid(&mut self, state: &mut GuestState) {
        let pid = state.x[0] as i32;
        if pid == 0 || pid == self.pid || pid == self.pgid {
            // The synthetic process records its session ID in `pgid`.
            return_value(state, self.pgid as u64);
        } else {
            return_error(state, ESRCH);
        }
    }
}
