//! Session login-name syscalls: `getlogin` (49) and `setlogin` (50).
//!
//! Process-group and session identity syscalls (`getpgrp`, `setpgid`,
//! `getpgid`, `setsid`, `getsid`) live with the process table in
//! `syscalls/process.rs`.

use macsandbox_arch::GuestState;

use super::{return_error, return_value};
use crate::Kernel;
use crate::abi::*;

const MAXLOGNAME: usize = 256;

impl Kernel {
    /// `getlogin(49)`: `(char *namebuf, u_int namelen)`. Copies the session
    /// login name (zero-padded, like XNU's fixed `s_login` buffer) into the
    /// caller's buffer; an unset login name yields all zero bytes rather than
    /// an error.
    pub(crate) fn sys_getlogin(&mut self, state: &mut GuestState) {
        let namebuf = state.x[0];
        let namelen = (state.x[1] as u32 as usize).min(MAXLOGNAME);
        if namelen == 0 {
            return_value(state, 0);
            return;
        }
        if namebuf == 0 {
            return_error(state, EFAULT);
            return;
        }
        let mut out = vec![0u8; namelen];
        if let Some(name) = &self.login_name {
            let bytes = name.as_bytes();
            let n = bytes.len().min(namelen);
            out[..n].copy_from_slice(&bytes[..n]);
        }
        if self.memory.write_bytes(namebuf, &out) {
            return_value(state, 0);
        } else {
            return_error(state, EFAULT);
        }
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
}
