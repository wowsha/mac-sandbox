//! `statfs(157)`, `fstatfs(158)`, `getfsstat(18)`, `statfs64(345)`,
//! `fstatfs64(346)`, and `getfsstat64(347)`.
//!
//! On LP64 Darwin `struct statfs` and `struct statfs64` share the same
//! 2168-byte layout.  The sandbox reports a synthetic read-only APFS root
//! volume and a devfs mount at `/dev`; space figures are fixed guest values
//! and never read host storage usage.

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi as vabi;
use macsandbox_vfs::statfs::Statfs64;

use super::fsutil::write_bytes;
use super::{return_error, return_value};
use crate::Kernel;
use crate::abi::*;

impl Kernel {
    fn deliver_statfs(&mut self, state: &mut GuestState, addr: u64, s: &Statfs64) {
        let bytes = s.encode();
        match write_bytes(self, addr, &bytes) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    fn statfs_for_path(&self, path: &str) -> Result<Statfs64, u64> {
        match self.vfs.as_ref() {
            Some(vfs) => vfs.statfs_for_path(path, self.uid).map_err(|e| e.errno()),
            None => Err(ENOENT),
        }
    }

    fn statfs_for_fd(&self, fd: i32) -> Result<Statfs64, u64> {
        if fd < 0 {
            return Err(EBADF);
        }
        if fd < 3 {
            return Ok(Statfs64::root(self.uid));
        }
        let Some(vfs) = self.vfs.as_ref() else {
            return Err(EBADF);
        };
        if !vfs.is_open(fd) {
            return Err(EBADF);
        }
        vfs.statfs_for_fd(fd, self.uid).map_err(|e| e.errno())
    }

    /// `statfs(157)` / `statfs64(345)`: `(const char *path, struct statfs *buf)`.
    pub(crate) fn sys_statfs(&mut self, state: &mut GuestState) {
        let path = match self.read_guest_path(state.x[0]) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let info = match self.statfs_for_path(&path) {
            Ok(s) => s,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        self.deliver_statfs(state, state.x[1], &info);
    }

    /// `fstatfs(158)` / `fstatfs64(346)`: `(int fd, struct statfs *buf)`.
    pub(crate) fn sys_fstatfs(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let info = match self.statfs_for_fd(fd) {
            Ok(s) => s,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        self.deliver_statfs(state, state.x[1], &info);
    }

    /// `getfsstat(18)` / `getfsstat64(347)`: `(struct statfs *buf, int
    /// bufsize, int flags)`.
    pub(crate) fn sys_getfsstat(&mut self, state: &mut GuestState) {
        let buf = state.x[0];
        let bufsize = state.x[1] as i32;
        let _flags = state.x[2] as i32;
        if bufsize < 0 {
            return_error(state, EINVAL);
            return;
        }
        let mounts = match self.vfs.as_ref() {
            Some(vfs) => vfs.mounts(self.uid),
            None => vec![Statfs64::root(self.uid)],
        };
        if buf == 0 {
            return_value(state, mounts.len() as u64);
            return;
        }
        let maxcount = bufsize as usize / vabi::STATFS64_SIZE;
        let count = maxcount.min(mounts.len());
        let mut bytes = Vec::with_capacity(count * vabi::STATFS64_SIZE);
        for mount in &mounts[..count] {
            bytes.extend_from_slice(&mount.encode());
        }
        if !bytes.is_empty()
            && let Err(e) = write_bytes(self, buf, &bytes)
        {
            return_error(state, e);
            return;
        }
        return_value(state, count as u64);
    }
}
