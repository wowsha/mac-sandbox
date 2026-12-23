//! Session login-name syscall: `setlogin` (50).
//!
//! Process-group and session identity syscalls (`getpgrp`, `setpgid`,
//! `getpgid`, `setsid`, `getsid`) live with the process table in
//! `syscalls/process.rs`.

use macsandbox_arch::GuestState;

use super::{return_error, return_value};
use crate::Kernel;
use crate::abi::*;

impl Kernel {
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
}
