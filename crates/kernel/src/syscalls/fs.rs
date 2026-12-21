//! File-descriptor syscalls.
//!
//! File descriptors 0/1/2 are the synthetic console: `read(3)` on fd 0 reads
//! host stdin, `write(4)` on fd 1/2 writes host stdout/stderr, and `fstat`
//! reports a character device. Descriptors from 3 upward belong to the
//! optional host-backed read-only VFS ([`Kernel::vfs`], a
//! [`macsandbox_vfs::Vfs`]).
//!
//! Implemented here (BSD arm64 numbers):
//!
//! * `read` 3 / `read_nocancel` 396, `write` 4 / `write_nocancel` 397
//! * `open` 5 / `open_nocancel` 398, `openat` 463 / `openat_nocancel` 464
//! * `close` 6 / `close_nocancel` 399
//! * `chdir` 12, `fchdir` 13, `__pthread_chdir` 348, `__pthread_fchdir` 349
//! * `access` 33, `faccessat` 466
//! * `dup` 41, `dup2` 90
//! * `ioctl` 54 (`ENOTTY`: nothing in the sandbox is a tty)
//! * `readlink` 58, `readlinkat` 473
//! * `getdtablesize` 89
//! * `fcntl` 92 / `fcntl_nocancel` 406
//! * `fsync` 95 / `fsync_nocancel` 408
//! * `pread` 153 / `pread_nocancel` 414
//! * `stat` 188, `fstat` 189, `lstat` 190
//! * `getdirentries` 196
//! * `lseek` 199
//! * `stat64` 338, `fstat64` 339, `lstat64` 340, `getdirentries64` 344
//! * `fstatat` 469, `fstatat64` 470
//!
//! On arm64 both the plain and `*64` stat families write the same 144-byte
//! [`macsandbox_vfs::abi::Stat64`] record. `getcwd(3)` is not a Darwin
//! syscall (326 is `nosys`); libc resolves cwd through `fcntl(F_GETPATH)`,
//! and the kernel exposes [`Kernel::getcwd`] for the runtime/tests.
//!
//! When [`Kernel::vfs`] is `None`, `open`/`openat`/`close`/`ioctl` keep the
//! pre-VFS behavior (counted as unimplemented and returning `ENOSYS`, which
//! the M2 foundation tests rely on); the remaining file syscalls fail
//! cleanly with `EBADF` (descriptor operations), `ENOENT` (path operations),
//! or `ESPIPE` (`lseek`/`pread` on the console).

use std::io::{Read, Write};

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi as vabi;
use macsandbox_vfs::abi::Stat64;
use macsandbox_vfs::{ROOT_DEV, VfsError};

use super::{return_error, return_value};
use crate::Kernel;
use crate::abi::*;
use crate::limits::RLIMIT_NOFILE;

/// `struct flock` on LP64 Darwin: `l_start i64, l_len i64, l_pid i32,
/// l_type i16, l_whence i16` = 24 bytes.
const FLOCK_SIZE: usize = 24;
const FLOCK_OFF_TYPE: usize = 20;
const F_UNLCK: i16 = 2;

fn errno_from_vfs(e: VfsError) -> u64 {
    e.errno()
}

fn put_cstr(dst: &mut [u8], text: &[u8]) {
    let len = text.len().min(dst.len().saturating_sub(1));
    dst[..len].copy_from_slice(&text[..len]);
}

/// Synthetic `struct stat64` for the console descriptors 0/1/2.
fn console_stat(fd: i32) -> Stat64 {
    Stat64 {
        st_dev: ROOT_DEV,
        st_mode: vabi::S_IFCHR | 0o620,
        st_nlink: 1,
        st_ino: 0x434f_4e53_0000_0000 | (fd as u64 + 1),
        st_rdev: 0x0300_0000,
        st_blksize: 4096,
        ..Default::default()
    }
}

impl Kernel {
    // -- guest memory helpers ----------------------------------------------

    /// Reads a NUL-terminated guest path. Returns `EFAULT` when the string
    /// crosses unmapped memory and `ENAMETOOLONG` when it reaches
    /// `PATH_MAX` without a terminator.
    fn read_guest_path(&self, addr: u64) -> Result<String, u64> {
        if addr == 0 {
            return Err(EFAULT);
        }
        let mut cur = addr;
        let mut bytes: Vec<u8> = Vec::new();
        loop {
            let Some((start, len)) = self.memory.region_containing(cur) else {
                return Err(EFAULT);
            };
            let region_end = start.saturating_add(len);
            let avail = region_end.saturating_sub(cur);
            if avail == 0 {
                return Err(EFAULT);
            }
            let Ok(avail_usize) = usize::try_from(avail) else {
                return Err(EFAULT);
            };
            let Some(chunk) = self.memory.read_bytes(cur, avail_usize) else {
                return Err(EFAULT);
            };
            if let Some(pos) = chunk.iter().position(|&b| b == 0) {
                if bytes.len() + pos >= vabi::MAXPATHLEN {
                    return Err(ENAMETOOLONG);
                }
                bytes.extend_from_slice(&chunk[..pos]);
                return Ok(String::from_utf8_lossy(&bytes).into_owned());
            }
            if bytes.len() + avail_usize >= vabi::MAXPATHLEN {
                return Err(ENAMETOOLONG);
            }
            bytes.extend_from_slice(chunk);
            let Some(next) = cur.checked_add(avail) else {
                return Err(EFAULT);
            };
            cur = next;
        }
    }

    fn deliver_stat(&mut self, state: &mut GuestState, addr: u64, stat: &Stat64) {
        let bytes = stat.encode();
        if self.memory.write_bytes(addr, &bytes) {
            return_value(state, 0);
        } else {
            return_error(state, EFAULT);
        }
    }

    // -- open / close / dup -------------------------------------------------

    /// `open(5)` / `open_nocancel(398)`.
    pub(crate) fn sys_open(&mut self, state: &mut GuestState, number: u16) {
        if self.vfs.is_none() {
            self.unimplemented_bsd(number, state);
            return;
        }
        let path_addr = state.x[0];
        let flags = state.x[1] as i32;
        let path = match self.read_guest_path(path_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        match vfs.open(&path, flags) {
            Ok(fd) => return_value(state, fd as u64),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `openat(463)` / `openat_nocancel(464)`.
    pub(crate) fn sys_openat(&mut self, state: &mut GuestState, number: u16) {
        if self.vfs.is_none() {
            self.unimplemented_bsd(number, state);
            return;
        }
        let dirfd = state.x[0] as i32;
        let path_addr = state.x[1];
        let flags = state.x[2] as i32;
        let path = match self.read_guest_path(path_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        match vfs.openat(dirfd, &path, flags) {
            Ok(fd) => return_value(state, fd as u64),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `close(6)` / `close_nocancel(399)`.
    pub(crate) fn sys_close(&mut self, state: &mut GuestState, number: u16) {
        if self.vfs.is_none() {
            self.unimplemented_bsd(number, state);
            return;
        }
        let fd = state.x[0] as i32;
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd < 3 {
            // Console descriptors are permanent; closing them is a no-op.
            return_value(state, 0);
            return;
        }
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        match vfs.close(fd) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `dup(41)`.
    pub(crate) fn sys_dup(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        if fd < 3 {
            return_error(state, EBADF);
            return;
        }
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        match vfs.dup(fd) {
            Ok(newfd) => return_value(state, newfd as u64),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `dup2(90)`.
    pub(crate) fn sys_dup2(&mut self, state: &mut GuestState) {
        let from = state.x[0] as i32;
        let to = state.x[1] as i32;
        if from < 0 || to < 0 {
            return_error(state, EBADF);
            return;
        }
        if from == to {
            let valid = if from < 3 {
                true
            } else {
                self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(from))
            };
            if valid {
                return_value(state, from as u64);
            } else {
                return_error(state, EBADF);
            }
            return;
        }
        // Re-targeting the console descriptors 0/1/2 is not supported.
        if from < 3 || to < 3 {
            return_error(state, EBADF);
            return;
        }
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        match vfs.dup2(from, to) {
            Ok(newfd) => return_value(state, newfd as u64),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    // -- read / write / pread / lseek --------------------------------------

    /// `read(3)` / `read_nocancel(396)`.
    pub(crate) fn sys_read(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let buf = state.x[1];
        let len_raw = state.x[2];
        if fd == 0 {
            let len = usize::try_from(len_raw).unwrap_or(usize::MAX);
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
            return;
        }
        if fd < 3 {
            return_error(state, EBADF);
            return;
        }
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        if !vfs.is_open(fd) {
            return_error(state, EBADF);
            return;
        }
        let Ok(len) = usize::try_from(len_raw) else {
            return_error(state, EFAULT);
            return;
        };
        if len == 0 {
            match vfs.read(fd, &mut []) {
                Ok(_) => return_value(state, 0),
                Err(e) => return_error(state, errno_from_vfs(e)),
            }
            return;
        }
        let Some(dst) = self.memory.read_bytes_mut(buf, len) else {
            return_error(state, EFAULT);
            return;
        };
        match vfs.read(fd, dst) {
            Ok(n) => return_value(state, n as u64),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `write(4)` / `write_nocancel(397)`.
    pub(crate) fn sys_write(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let buf = state.x[1];
        let len_raw = state.x[2];
        if fd == 1 || fd == 2 {
            let len = usize::try_from(len_raw).unwrap_or(usize::MAX);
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
            return;
        }
        if fd < 3 {
            return_error(state, EBADF);
            return;
        }
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        if !vfs.is_open(fd) {
            return_error(state, EBADF);
            return;
        }
        let Ok(len) = usize::try_from(len_raw) else {
            return_error(state, EFAULT);
            return;
        };
        if len == 0 {
            match vfs.write(fd, &[]) {
                Ok(_) => return_value(state, 0),
                Err(e) => return_error(state, errno_from_vfs(e)),
            }
            return;
        }
        let Some(bytes) = self.memory.read_bytes(buf, len) else {
            return_error(state, EFAULT);
            return;
        };
        match vfs.write(fd, bytes) {
            Ok(n) => return_value(state, n as u64),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `pread(153)` / `pread_nocancel(414)`.
    pub(crate) fn sys_pread(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let buf = state.x[1];
        let len_raw = state.x[2];
        let offset = state.x[3] as i64;
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd < 3 {
            return_error(state, ESPIPE);
            return;
        }
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        if !vfs.is_open(fd) {
            return_error(state, EBADF);
            return;
        }
        let Ok(len) = usize::try_from(len_raw) else {
            return_error(state, EFAULT);
            return;
        };
        if len == 0 {
            match vfs.pread(fd, &mut [], offset) {
                Ok(_) => return_value(state, 0),
                Err(e) => return_error(state, errno_from_vfs(e)),
            }
            return;
        }
        let Some(dst) = self.memory.read_bytes_mut(buf, len) else {
            return_error(state, EFAULT);
            return;
        };
        match vfs.pread(fd, dst, offset) {
            Ok(n) => return_value(state, n as u64),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `lseek(199)`.
    pub(crate) fn sys_lseek(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let offset = state.x[1] as i64;
        let whence = state.x[2] as i32;
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd < 3 {
            return_error(state, ESPIPE);
            return;
        }
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        match vfs.lseek(fd, offset, whence) {
            Ok(n) => return_value(state, n as u64),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    // -- stat family --------------------------------------------------------

    fn sys_stat_path(&mut self, state: &mut GuestState, follow: bool) {
        if self.vfs.is_none() {
            return_error(state, ENOENT);
            return;
        }
        let path = match self.read_guest_path(state.x[0]) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let result = {
            let Some(vfs) = self.vfs.as_ref() else {
                return_error(state, ENOENT);
                return;
            };
            if follow {
                vfs.stat(&path)
            } else {
                vfs.lstat(&path)
            }
        };
        match result {
            Ok(st) => self.deliver_stat(state, state.x[1], &st),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `stat(188)` / `stat64(338)`.
    pub(crate) fn sys_stat(&mut self, state: &mut GuestState) {
        self.sys_stat_path(state, true);
    }

    /// `lstat(190)` / `lstat64(340)`.
    pub(crate) fn sys_lstat(&mut self, state: &mut GuestState) {
        self.sys_stat_path(state, false);
    }

    /// `fstat(189)` / `fstat64(339)`.
    pub(crate) fn sys_fstat(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let st = if fd < 0 {
            Err(VfsError::new(EBADF))
        } else if fd < 3 {
            Ok(console_stat(fd))
        } else {
            match self.vfs.as_ref() {
                Some(vfs) => vfs.fstat(fd),
                None => Err(VfsError::new(EBADF)),
            }
        };
        match st {
            Ok(st) => self.deliver_stat(state, state.x[1], &st),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `fstatat(469)` / `fstatat64(470)`.
    pub(crate) fn sys_fstatat(&mut self, state: &mut GuestState) {
        let dirfd = state.x[0] as i32;
        let path_addr = state.x[1];
        let stat_addr = state.x[2];
        let flags = state.x[3] as i32;
        if self.vfs.is_none() {
            return_error(state, ENOENT);
            return;
        }
        let path = if flags & vabi::AT_FDONLY != 0 {
            String::new()
        } else {
            match self.read_guest_path(path_addr) {
                Ok(p) => p,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            }
        };
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.fstatat(dirfd, &path, flags),
            None => Err(VfsError::new(ENOENT)),
        };
        match result {
            Ok(st) => self.deliver_stat(state, stat_addr, &st),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    // -- path checks / links / directories ---------------------------------

    /// `access(33)`.
    pub(crate) fn sys_access(&mut self, state: &mut GuestState) {
        if self.vfs.is_none() {
            return_error(state, ENOENT);
            return;
        }
        let path = match self.read_guest_path(state.x[0]) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let amode = state.x[1] as i32;
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.access(&path, amode),
            None => Err(VfsError::new(ENOENT)),
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `faccessat(466)`.
    pub(crate) fn sys_faccessat(&mut self, state: &mut GuestState) {
        if self.vfs.is_none() {
            return_error(state, ENOENT);
            return;
        }
        let dirfd = state.x[0] as i32;
        let path = match self.read_guest_path(state.x[1]) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let amode = state.x[2] as i32;
        let flags = state.x[3] as i32;
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.faccessat(dirfd, &path, amode, flags),
            None => Err(VfsError::new(ENOENT)),
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    fn sys_readlink_common(
        &mut self,
        state: &mut GuestState,
        dirfd: Option<i32>,
        path_addr: u64,
        buf_addr: u64,
        count_raw: u64,
    ) {
        if self.vfs.is_none() {
            return_error(state, ENOENT);
            return;
        }
        let count = count_raw as i32;
        if count <= 0 {
            return_error(state, EINVAL);
            return;
        }
        let path = match self.read_guest_path(path_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        // Symlink targets are far shorter than PATH_MAX; cap the scratch
        // buffer so a huge guest `count` cannot force a large allocation.
        let cap = (count as usize).min(vabi::MAXPATHLEN);
        let mut scratch = vec![0u8; cap];
        let result = match self.vfs.as_ref() {
            Some(vfs) => match dirfd {
                Some(dirfd) => vfs.readlinkat(dirfd, &path, &mut scratch),
                None => vfs.readlink(&path, &mut scratch),
            },
            None => Err(VfsError::new(ENOENT)),
        };
        match result {
            Ok(n) => {
                if n > 0 && !self.memory.write_bytes(buf_addr, &scratch[..n]) {
                    return_error(state, EFAULT);
                } else {
                    return_value(state, n as u64);
                }
            }
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `readlink(58)`.
    pub(crate) fn sys_readlink(&mut self, state: &mut GuestState) {
        let (path, buf, count) = (state.x[0], state.x[1], state.x[2]);
        self.sys_readlink_common(state, None, path, buf, count);
    }

    /// `readlinkat(473)`.
    pub(crate) fn sys_readlinkat(&mut self, state: &mut GuestState) {
        let dirfd = state.x[0] as i32;
        let (path, buf, count) = (state.x[1], state.x[2], state.x[3]);
        self.sys_readlink_common(state, Some(dirfd), path, buf, count);
    }

    /// `chdir(12)` / `__pthread_chdir(348)`.
    pub(crate) fn sys_chdir(&mut self, state: &mut GuestState) {
        if self.vfs.is_none() {
            return_error(state, ENOENT);
            return;
        }
        let path = match self.read_guest_path(state.x[0]) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let result = match self.vfs.as_mut() {
            Some(vfs) => vfs.chdir(&path),
            None => Err(VfsError::new(ENOENT)),
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `fchdir(13)` / `__pthread_fchdir(349)`.
    pub(crate) fn sys_fchdir(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd < 3 {
            return_error(state, ENOTDIR);
            return;
        }
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        match vfs.fchdir(fd) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `getdirentries64(344)`.
    pub(crate) fn sys_getdirentries64(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let buf = state.x[1];
        let bufsize = state.x[2];
        let pos_ptr = state.x[3];
        if self.vfs.is_none() {
            return_error(state, EBADF);
            return;
        }
        let Ok(len) = usize::try_from(bufsize) else {
            return_error(state, EFAULT);
            return;
        };
        if len > 0 && !self.memory.is_mapped(buf, len) {
            return_error(state, EFAULT);
            return;
        }
        let extended = len >= vabi::GETDIRENTRIES64_EXTENDED_BUFSIZE;
        let effective = if extended { len - 4 } else { len };
        let result = if effective == 0 {
            match self.vfs.as_mut() {
                Some(vfs) => vfs.getdirentries64(fd, &mut []),
                None => Err(VfsError::new(EBADF)),
            }
        } else {
            match (
                self.memory.read_bytes_mut(buf, effective),
                self.vfs.as_mut(),
            ) {
                (Some(dst), Some(vfs)) => vfs.getdirentries64(fd, dst),
                (None, _) => Err(VfsError::new(EFAULT)),
                (_, None) => Err(VfsError::new(EBADF)),
            }
        };
        match result {
            Ok(de) => {
                if extended {
                    let flags = if de.eof { vabi::GETDIRENTRIES64_EOF } else { 0 };
                    if !self.memory.write_u32(buf + effective as u64, flags) {
                        return_error(state, EFAULT);
                        return;
                    }
                }
                if !self.memory.write_u64(pos_ptr, de.position as u64) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, de.bytes as u64);
            }
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `fstatfs64(346)`: `(fd, struct statfs64 *)`.
    ///
    /// Reports one synthetic read-only APFS mount covering the VFS tree.
    pub(crate) fn sys_fstatfs64(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let buf = state.x[1];
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd >= 3 {
            let open = self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(fd));
            if !open {
                return_error(state, EBADF);
                return;
            }
        }
        if buf == 0 {
            return_error(state, EFAULT);
            return;
        }
        // struct statfs64 (__DARWIN_STRUCT_STATFS64): 2168 bytes on LP64.
        let mut out = [0u8; 2168];
        out[0..4].copy_from_slice(&4096u32.to_le_bytes()); // f_bsize
        out[4..8].copy_from_slice(&4096i32.to_le_bytes()); // f_iosize
        out[8..16].copy_from_slice(&(16_000_000u64).to_le_bytes()); // f_blocks
        out[16..24].copy_from_slice(&(8_000_000u64).to_le_bytes()); // f_bfree
        out[24..32].copy_from_slice(&(8_000_000u64).to_le_bytes()); // f_bavail
        out[32..40].copy_from_slice(&(1_000_000u64).to_le_bytes()); // f_files
        out[40..48].copy_from_slice(&(500_000u64).to_le_bytes()); // f_ffree
        out[56..60].copy_from_slice(&self.uid.to_le_bytes()); // f_owner
        out[60..64].copy_from_slice(&0x1au32.to_le_bytes()); // f_type (local)
        out[64..68].copy_from_slice(&1u32.to_le_bytes()); // f_flags: MNT_RDONLY
        put_cstr(&mut out[72..88], b"apfs");
        put_cstr(&mut out[88..1112], b"/");
        put_cstr(&mut out[1112..2136], b"apfs");
        if !self.memory.write_bytes(buf, &out) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    /// Legacy `getdirentries(196)`: same LP64 `struct dirent` records as
    /// `getdirentries64`, no extended trailing flags, and `basep` receives
    /// the starting cookie as a 64-bit `long`.
    pub(crate) fn sys_getdirentries(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let buf = state.x[1];
        let count = state.x[2] as u32 as usize;
        let basep = state.x[3];
        if self.vfs.is_none() {
            return_error(state, EBADF);
            return;
        }
        if count > 0 && !self.memory.is_mapped(buf, count) {
            return_error(state, EFAULT);
            return;
        }
        let result = if count == 0 {
            match self.vfs.as_mut() {
                Some(vfs) => vfs.getdirentries64(fd, &mut []),
                None => Err(VfsError::new(EBADF)),
            }
        } else {
            match (self.memory.read_bytes_mut(buf, count), self.vfs.as_mut()) {
                (Some(dst), Some(vfs)) => vfs.getdirentries64(fd, dst),
                (None, _) => Err(VfsError::new(EFAULT)),
                (_, None) => Err(VfsError::new(EBADF)),
            }
        };
        match result {
            Ok(de) => {
                if !self.memory.write_u64(basep, de.position as u64) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, de.bytes as u64);
            }
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    // -- control ------------------------------------------------------------

    /// `ioctl(54)`: no descriptor is a tty, so `TIOCGWINSZ`, `FIONREAD`, and
    /// every other request report `ENOTTY` (making libc `isatty()` false).
    pub(crate) fn sys_ioctl(&mut self, state: &mut GuestState) {
        if self.vfs.is_none() {
            self.unimplemented_bsd(SYS_IOCTL, state);
            return;
        }
        let fd = state.x[0] as i32;
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd >= 3 && !self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(fd)) {
            return_error(state, EBADF);
            return;
        }
        return_error(state, ENOTTY);
    }

    /// `fcntl(92)` / `fcntl_nocancel(406)`.
    pub(crate) fn sys_fcntl(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let cmd = state.x[1] as i32;
        let arg = state.x[2];
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd < 3 {
            let result: Result<u64, u64> = match cmd {
                vabi::F_GETFD
                | vabi::F_SETFD
                | vabi::F_SETFL
                | vabi::F_NOCACHE
                | vabi::F_RDAHEAD
                | vabi::F_SETNOSIGPIPE
                | vabi::F_FULLFSYNC
                | vabi::F_SETLK
                | vabi::F_SETLKW => Ok(0),
                vabi::F_GETFL => Ok((if fd == 0 {
                    vabi::O_RDONLY
                } else {
                    vabi::O_WRONLY
                }) as u64),
                vabi::F_GETNOSIGPIPE => Ok(0),
                vabi::F_GETPATH | vabi::F_GETPATH_NOFIRMLINK => {
                    if self.memory.write_bytes(arg, b"/dev/console\0") {
                        Ok(0)
                    } else {
                        Err(EFAULT)
                    }
                }
                _ => Err(EBADF),
            };
            match result {
                Ok(value) => return_value(state, value),
                Err(e) => return_error(state, e),
            }
            return;
        }
        if !self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(fd)) {
            return_error(state, EBADF);
            return;
        }
        match cmd {
            vabi::F_GETPATH | vabi::F_GETPATH_NOFIRMLINK => {
                let Some(path) = self.vfs.as_ref().and_then(|vfs| vfs.fd_path(fd)) else {
                    return_error(state, EBADF);
                    return;
                };
                let mut bytes = path.into_bytes();
                bytes.push(0);
                if bytes.len() > vabi::MAXPATHLEN {
                    return_error(state, ENAMETOOLONG);
                    return;
                }
                if self.memory.write_bytes(arg, &bytes) {
                    return_value(state, 0);
                } else {
                    return_error(state, EFAULT);
                }
            }
            vabi::F_GETLK | vabi::F_OFD_GETLK | vabi::F_GETLKPID => {
                // Report "no lock". l_type = F_UNLCK at offset 20.
                let mut lock = [0u8; FLOCK_SIZE];
                lock[FLOCK_OFF_TYPE..FLOCK_OFF_TYPE + 2].copy_from_slice(&F_UNLCK.to_le_bytes());
                if self.memory.write_bytes(arg, &lock) {
                    return_value(state, 0);
                } else {
                    return_error(state, EFAULT);
                }
            }
            _ => {
                let Some(vfs) = self.vfs.as_mut() else {
                    return_error(state, EBADF);
                    return;
                };
                match vfs.fcntl(fd, cmd, arg as i64) {
                    Ok(value) => return_value(state, value as u64),
                    Err(e) => return_error(state, errno_from_vfs(e)),
                }
            }
        }
    }

    /// `fsync(95)` / `fsync_nocancel(408)`.
    pub(crate) fn sys_fsync(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd < 3 {
            return_value(state, 0);
            return;
        }
        let Some(vfs) = self.vfs.as_ref() else {
            return_error(state, EBADF);
            return;
        };
        match vfs.fsync(fd) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `getdtablesize(89)`: the soft `RLIMIT_NOFILE` limit.
    pub(crate) fn sys_getdtablesize(&mut self, state: &mut GuestState) {
        return_value(state, self.limits[RLIMIT_NOFILE].cur);
    }
}
