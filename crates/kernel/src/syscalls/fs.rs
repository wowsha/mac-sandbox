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

use super::{return_error, return_value, trace_detail, trace_detail_enabled};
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
    /// Maps a redirected console slot (0/1/2) to the hidden VFS descriptor
    /// backing it, leaving all other descriptors unchanged.
    pub(crate) fn resolve_stdio_fd(&self, fd: i32) -> i32 {
        if (0..3).contains(&fd)
            && let Some(backing) = self.stdio_redirect[fd as usize]
        {
            return backing;
        }
        fd
    }

    /// Closes any hidden VFS descriptor backing console slot `fd`.
    pub(crate) fn clear_stdio_redirect(&mut self, fd: i32) {
        if !(0..3).contains(&fd) {
            return;
        }
        self.stdio_tty[fd as usize] = None;
        self.stdio_nonblock[fd as usize] = false;
        if let Some(backing) = self.stdio_redirect[fd as usize].take() {
            if let Some(vfs) = self.vfs.as_mut() {
                let _ = vfs.close(backing);
            }
            self.signals.forget_fd(backing);
        }
    }

    /// Resolves `path` relative to `dirfd` and, when it names a redirected
    /// console slot via `/dev/fd/<0..2>` (or its `/dev/std*` alias), returns
    /// `(slot, hidden_vfs_descriptor)` so the caller can operate on the real
    /// backing descriptor.
    fn redirected_dev_fd_at(
        &self,
        dirfd: i32,
        path: &str,
        follow_final: bool,
        no_follow_any: bool,
    ) -> Option<(i32, i32)> {
        let vfs = self.vfs.as_ref()?;
        match vfs.dev_fd_target_at(dirfd, path, follow_final, no_follow_any) {
            Ok(Some(slot)) if (0..3).contains(&slot) => {
                self.stdio_redirect[slot as usize].map(|backing| (slot, backing))
            }
            _ => None,
        }
    }

    /// Opens a redirected console slot's `/dev/fd/<slot>` path by duplicating
    /// its hidden VFS descriptor with `open_dev_fd` access/flag semantics.
    fn open_redirected_dev_fd(
        &mut self,
        state: &mut GuestState,
        dirfd: i32,
        path: &str,
        flags: i32,
    ) -> bool {
        let follow_final = flags & vabi::O_NOFOLLOW == 0;
        let no_follow_any = flags & vabi::O_NOFOLLOW_ANY != 0;
        let Some((slot, backing)) =
            self.redirected_dev_fd_at(dirfd, path, follow_final, no_follow_any)
        else {
            return false;
        };
        let result = match self.vfs.as_mut() {
            Some(vfs) => vfs.open_dev_fd(backing, flags),
            None => Err(VfsError::new(EBADF)),
        };
        match result {
            Ok(fd) => {
                self.signals.copy_fd_flags(slot, fd);
                return_value(state, fd as u64);
            }
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
        true
    }

    // -- guest memory helpers ----------------------------------------------

    /// Reads a NUL-terminated guest path. Returns `EFAULT` when the string
    /// crosses unmapped memory and `ENAMETOOLONG` when it reaches
    /// `PATH_MAX` without a terminator.
    pub(crate) fn read_guest_path(&self, addr: u64) -> Result<String, u64> {
        let result = self.read_guest_path_raw(addr);
        if self.trace && trace_detail_enabled() {
            match &result {
                Ok(path) => trace_detail(format_args!("path {path}")),
                Err(errno) => trace_detail(format_args!("path <err {errno}> addr={addr:#x}")),
            }
        }
        result
    }

    fn read_guest_path_raw(&self, addr: u64) -> Result<String, u64> {
        if addr == 0 {
            return Err(EFAULT);
        }
        let mut cur = addr;
        let mut bytes: Vec<u8> = Vec::new();
        loop {
            let Some((start, len)) = self.memory.readable_region_containing(cur) else {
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
        if self.open_redirected_dev_fd(state, vabi::AT_FDCWD, &path, flags) {
            return;
        }
        if let Some(result) = self.tty_try_open(&path, flags) {
            match result {
                Ok(fd) => return_value(state, fd as u64),
                Err(e) => return_error(state, e),
            }
            return;
        }
        let create_meta = if flags & vabi::O_CREAT != 0 {
            let mode = state.x[2] as u16;
            let umask = (self.current_process().umask & 0o777) as u16;
            Some(macsandbox_vfs::CreationMeta {
                mode: (mode & 0o7777) & !umask,
                uid: self.euid,
                gid: self.egid,
            })
        } else {
            None
        };
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        let result = match create_meta {
            Some(creation) => vfs.open_with_create(&path, flags, creation),
            None => vfs.open(&path, flags),
        };
        match result {
            Ok(fd) => return_value(state, fd as u64),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `guarded_open_np(441)` / `guarded_open_dprotected_np(484)`.
    /// `(path, guard, guardflags, flags, mode[, dpclass])`: the guard is a
    /// userspace pointer used by libsystem's guarded-file machinery; the
    /// sandbox VFS has no guarded-file restrictions, so open the path with
    /// the supplied flags like `open`.
    pub(crate) fn sys_guarded_open(&mut self, state: &mut GuestState, number: u16) {
        if self.vfs.is_none() {
            self.unimplemented_bsd(number, state);
            return;
        }
        let path_addr = state.x[0];
        let flags = state.x[3] as i32;
        let path = match self.read_guest_path(path_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if self.open_redirected_dev_fd(state, vabi::AT_FDCWD, &path, flags) {
            return;
        }
        if let Some(result) = self.tty_try_open(&path, flags) {
            match result {
                Ok(fd) => return_value(state, fd as u64),
                Err(e) => return_error(state, e),
            }
            return;
        }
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
        if flags & vabi::O_RESOLVE_BENEATH != 0 {
            let follow = flags & vabi::O_NOFOLLOW == 0;
            let no_follow_any = flags & vabi::O_NOFOLLOW_ANY != 0;
            let allow_missing = flags & vabi::O_CREAT != 0;
            let check = match self.vfs.as_ref() {
                Some(vfs) => vfs.check_resolve_beneath(
                    dirfd,
                    &path,
                    follow,
                    no_follow_any,
                    allow_missing,
                ),
                None => Err(VfsError::new(ENOENT)),
            };
            if let Err(e) = check {
                return_error(state, errno_from_vfs(e));
                return;
            }
        }
        if self.open_redirected_dev_fd(state, dirfd, &path, flags) {
            return;
        }
        let special_path = if !path.starts_with('/') && dirfd != vabi::AT_FDCWD {
            self.vfs
                .as_ref()
                .and_then(|vfs| vfs.fd_path(dirfd))
                .map(|base| format!("{}/{}", base.trim_end_matches('/'), path))
        } else {
            None
        };
        let lookup = special_path.as_deref().unwrap_or(&path);
        if let Some(result) = self.tty_try_open(lookup, flags) {
            match result {
                Ok(fd) => return_value(state, fd as u64),
                Err(e) => return_error(state, e),
            }
            return;
        }
        let create_meta = if flags & vabi::O_CREAT != 0 {
            let mode = state.x[3] as u16;
            let umask = (self.current_process().umask & 0o777) as u16;
            Some(macsandbox_vfs::CreationMeta {
                mode: (mode & 0o7777) & !umask,
                uid: self.euid,
                gid: self.egid,
            })
        } else {
            None
        };
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        let result = match create_meta {
            Some(creation) => vfs.openat_with_create(dirfd, &path, flags, creation),
            None => vfs.openat(dirfd, &path, flags),
        };
        match result {
            Ok(fd) => return_value(state, fd as u64),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `close(6)` / `close_nocancel(399)`.
    pub(crate) fn sys_close(&mut self, state: &mut GuestState, number: u16) {
        let fd = state.x[0] as i32;
        if fd >= 3 && self.close_kqueue_fd(fd) {
            return_value(state, 0);
            return;
        }
        if fd >= 3 && self.close_tty_fd(fd) {
            return_value(state, 0);
            return;
        }
        if self.vfs.is_none() {
            self.unimplemented_bsd(number, state);
            return;
        }
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd < 3 {
            if self.stdio_tty[fd as usize].is_some() {
                self.stdio_tty[fd as usize] = None;
                self.stdio_nonblock[fd as usize] = false;
                self.signals.forget_fd(fd);
                self.sync_ptys();
                return_value(state, 0);
                return;
            }
            if self.stdio_redirect[fd as usize].is_some() {
                self.stdio_tty[fd as usize] = None;
                let backing = self.stdio_redirect[fd as usize].take().unwrap();
                self.sync_ptys();
                if let Some(vfs) = self.vfs.as_mut() {
                    match vfs.close(backing) {
                        Ok(()) => {
                            self.signals.forget_fd(backing);
                            return_value(state, 0);
                        }
                        Err(e) => return_error(state, errno_from_vfs(e)),
                    }
                } else {
                    return_value(state, 0);
                }
                return;
            }
            // Console descriptors are permanent; closing them is a no-op.
            return_value(state, 0);
            return;
        }
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        match vfs.close(fd) {
            Ok(()) => {
                self.signals.forget_fd(fd);
                return_value(state, 0);
            }
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `dup(41)`.
    pub(crate) fn sys_dup(&mut self, state: &mut GuestState) {
        let raw_fd = state.x[0] as i32;
        let fd = self.resolve_stdio_fd(raw_fd);
        if self.is_tty_fd(fd)
            && let Some(res) = self.tty_dup_fd(fd)
        {
            match res {
                Ok(newfd) => return_value(state, newfd as u64),
                Err(e) => return_error(state, e),
            }
            return;
        }
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd < 3 {
            let Some(vfs) = self.vfs.as_mut() else {
                return_error(state, EBADF);
                return;
            };
            match vfs.dup_stdio(fd, 3, false) {
                Ok(newfd) => return_value(state, newfd as u64),
                Err(e) => return_error(state, errno_from_vfs(e)),
            }
            return;
        }
        if let Some(res) = self.dup_kqueue_fd(fd) {
            match res {
                Ok(newfd) => return_value(state, newfd as u64),
                Err(e) => return_error(state, e),
            }
            return;
        }
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        match vfs.dup(fd) {
            Ok(newfd) => {
                self.signals.copy_fd_flags(raw_fd, newfd);
                return_value(state, newfd as u64)
            }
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
        if let Some(res) = self.tty_dup2(from, to) {
            match res {
                Ok(newfd) => return_value(state, newfd as u64),
                Err(e) => return_error(state, e),
            }
            return;
        }
        if let Some(res) = self.dup2_kqueue_fd(from, to) {
            match res {
                Ok(newfd) => return_value(state, newfd as u64),
                Err(e) => return_error(state, e),
            }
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
        let source = self.resolve_stdio_fd(from);
        if to < 3 {
            // Duplicate a VFS descriptor onto stdin/stdout/stderr. The
            // original descriptor remains open; a hidden duplicate backs the
            // console slot until it is closed or replaced. Duplicating one
            // unredirected console slot onto another installs a hidden
            // console-stream backing for the target slot.
            if source < 3 {
                let backing = match self.vfs.as_mut() {
                    Some(vfs) => vfs.dup_stdio(source, 3, false),
                    None => Err(VfsError::new(EBADF)),
                };
                match backing {
                    Ok(backing) => {
                        self.clear_stdio_redirect(to);
                        self.stdio_redirect[to as usize] = Some(backing);
                        self.signals.copy_fd_flags(from, to);
                        self.sync_ptys();
                        return_value(state, to as u64);
                    }
                    Err(e) => return_error(state, errno_from_vfs(e)),
                }
                return;
            }
            let source_open = self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(source));
            if !source_open {
                return_error(state, EBADF);
                return;
            }
            let duplicated = match self.vfs.as_mut() {
                Some(vfs) => vfs.dup(source),
                None => Err(VfsError::new(EBADF)),
            };
            match duplicated {
                Ok(backing) => {
                    self.clear_stdio_redirect(to);
                    self.stdio_redirect[to as usize] = Some(backing);
                    self.signals.copy_fd_flags(from, to);
                    self.sync_ptys();
                    return_value(state, to as u64);
                }
                Err(e) => return_error(state, errno_from_vfs(e)),
            }
            return;
        }
        // Duplicating an unredirected console slot onto a VFS descriptor
        // installs a synthetic console-stream duplicate at `to`.
        if source < 3 {
            let Some(vfs) = self.vfs.as_mut() else {
                return_error(state, EBADF);
                return;
            };
            match vfs.dup_stdio_at(source, to) {
                Ok(newfd) => {
                    self.signals.copy_fd_flags(from, to);
                    return_value(state, newfd as u64);
                }
                Err(e) => return_error(state, errno_from_vfs(e)),
            }
            return;
        }
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        match vfs.dup2(source, to) {
            Ok(newfd) => {
                self.signals.copy_fd_flags(from, to);
                return_value(state, newfd as u64)
            }
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    // -- read / write / pread / lseek --------------------------------------

    /// `read(3)` / `read_nocancel(396)`.
    pub(crate) fn sys_read(&mut self, state: &mut GuestState) {
        let fd = self.resolve_stdio_fd(state.x[0] as i32);
        let buf = state.x[1];
        let len_raw = state.x[2];
        if self.is_tty_fd(fd) {
            let Ok(len) = usize::try_from(len_raw) else {
                return_error(state, EFAULT);
                return;
            };
            if len == 0 {
                return_value(state, 0);
                return;
            }
            if self.memory.read_bytes_mut(buf, len).is_none() {
                return_error(state, EFAULT);
                return;
            }
            let want = len.min(64 * 1024);
            let mut tmp = vec![0u8; want];
            let nonblock = self.tty_fd_info(fd).is_some_and(|i| i.nonblock);
            let read = if self.blocking_enabled {
                self.tty_read_fd_nonblocking(fd, &mut tmp)
            } else {
                self.tty_read_fd(fd, &mut tmp)
            };
            match read {
                Ok(n) => {
                    if n > 0 && !self.memory.write_bytes(buf, &tmp[..n]) {
                        return_error(state, EFAULT);
                    } else {
                        return_value(state, n as u64);
                    }
                }
                Err(EAGAIN) if self.blocking_enabled && !nonblock => {
                    if self.request_block(
                        crate::wait::WaitKind::TtyRead { fd },
                        None,
                        crate::wait::WaitContext::TtyRead { fd, buf, len: want },
                    ) {
                        return_value(state, 0);
                        return;
                    }
                    return_error(state, EAGAIN);
                }
                Err(e) => return_error(state, e),
            }
            return;
        }
        if fd >= 3 && self.vfs.as_ref().is_some_and(|vfs| vfs.is_net_socket(fd)) {
            self.net_sys_read(state, fd, buf, len_raw);
            return;
        }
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
            Err(e) => {
                let errno = errno_from_vfs(e);
                if errno == EAGAIN
                    && self.blocking_enabled
                    && !self.fd_is_nonblock(fd)
                    && self.request_block(
                        crate::wait::WaitKind::FdRead { fd },
                        None,
                        crate::wait::WaitContext::FdRead { fd, buf, len },
                    )
                {
                    return_value(state, 0);
                    return;
                }
                return_error(state, errno);
            }
        }
    }

    /// Resumes a blocking pipe/broker-fd read once the descriptor is ready.
    pub(crate) fn resume_fd_read(
        &mut self,
        fd: i32,
        buf: u64,
        len: usize,
        wake: crate::wait::WaitWake,
        state: &mut GuestState,
    ) {
        use crate::wait::WaitWake;
        if matches!(wake, WaitWake::Interrupted | WaitWake::Terminated) {
            return_error(state, EINTR);
            return;
        }
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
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
        let fd = self.resolve_stdio_fd(state.x[0] as i32);
        let buf = state.x[1];
        let len_raw = state.x[2];
        if self.is_tty_fd(fd) {
            let Ok(len) = usize::try_from(len_raw) else {
                return_error(state, EFAULT);
                return;
            };
            if len == 0 {
                match self.tty_write_fd(fd, &[]) {
                    Ok(_) => return_value(state, 0),
                    Err(e) => return_error(state, e),
                }
                return;
            }
            let Some(bytes) = self.memory.read_bytes(buf, len) else {
                return_error(state, EFAULT);
                return;
            };
            let data = bytes.to_vec();
            match self.tty_write_fd(fd, &data) {
                Ok(n) => return_value(state, n as u64),
                Err(e) => return_error(state, e),
            }
            return;
        }
        if fd >= 3 && self.vfs.as_ref().is_some_and(|vfs| vfs.is_net_socket(fd)) {
            self.net_sys_write(state, fd, buf, len_raw);
            return;
        }
        if fd >= 3 && self.vfs.as_ref().is_some_and(|vfs| vfs.is_log_sink(fd)) {
            let Ok(len) = usize::try_from(len_raw) else {
                return_error(state, EFAULT);
                return;
            };
            let capture_len = len.min(crate::syslog::MAX_LOG_PACKET);
            if capture_len > 0 {
                let Some(bytes) = self.memory.read_bytes(buf, capture_len) else {
                    return_error(state, EFAULT);
                    return;
                };
                let data = bytes.to_vec();
                self.capture_log_datagram(&data);
            }
            return_value(state, len as u64);
            return;
        }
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
            let write_result = vfs.write(fd, &[]);
            match write_result {
                Ok(_) => return_value(state, 0),
                Err(e) => {
                    let errno = self.note_write_error(fd, errno_from_vfs(e));
                    return_error(state, errno);
                }
            }
            return;
        }
        let Some(bytes) = self.memory.read_bytes(buf, len) else {
            return_error(state, EFAULT);
            return;
        };
        let write_result = vfs.write(fd, bytes);
        match write_result {
            Ok(n) => return_value(state, n as u64),
            Err(e) => {
                let errno = self.note_write_error(fd, errno_from_vfs(e));
                return_error(state, errno);
            }
        }
    }

    /// `pread(153)` / `pread_nocancel(414)`.
    pub(crate) fn sys_pread(&mut self, state: &mut GuestState) {
        let fd = self.resolve_stdio_fd(state.x[0] as i32);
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
        if self.is_tty_fd(fd) {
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
        let fd = self.resolve_stdio_fd(state.x[0] as i32);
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
        if self.is_tty_fd(fd) {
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
        if let Some(result) = self.pty_path_stat(&path, follow) {
            match result {
                Ok(st) => self.deliver_stat(state, state.x[1], &st),
                Err(e) => return_error(state, e),
            }
            return;
        }
        if let Some((slot, backing)) =
            self.redirected_dev_fd_at(vabi::AT_FDCWD, &path, follow, false)
        {
            let Some(vfs) = self.vfs.as_ref() else {
                return_error(state, ENOENT);
                return;
            };
            let st = vfs.dev_fd_stat(backing, &format!("/dev/fd/{slot}"));
            let stat_addr = state.x[1];
            self.deliver_stat(state, stat_addr, &st);
            return;
        }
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
        let fd = self.resolve_stdio_fd(state.x[0] as i32);
        let st = if fd < 0 {
            Err(VfsError::new(EBADF))
        } else if fd < 3 {
            if self.stdio_tty[fd as usize].is_some() {
                match self.tty_fd_stat(fd) {
                    Some(st) => Ok(st),
                    None => Ok(console_stat(fd)),
                }
            } else {
                Ok(console_stat(fd))
            }
        } else if let Some(st) = self.tty_fd_stat(fd) {
            Ok(st)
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
        let follow = flags & vabi::AT_SYMLINK_NOFOLLOW == 0;
        let no_follow_any = flags & vabi::AT_SYMLINK_NOFOLLOW_ANY != 0;
        if flags & vabi::AT_RESOLVE_BENEATH != 0 {
            let check = match self.vfs.as_ref() {
                Some(vfs) => vfs.check_resolve_beneath(dirfd, &path, follow, no_follow_any, false),
                None => Err(VfsError::new(ENOENT)),
            };
            if let Err(e) = check {
                return_error(state, errno_from_vfs(e));
                return;
            }
        }
        let lookup =
            if flags & vabi::AT_FDONLY == 0 && !path.starts_with('/') && dirfd != vabi::AT_FDCWD {
                self.vfs
                    .as_ref()
                    .and_then(|vfs| vfs.fd_path(dirfd))
                    .map(|base| format!("{}/{}", base.trim_end_matches('/'), path))
                    .unwrap_or_else(|| path.clone())
            } else {
                path.clone()
            };
        if let Some(result) = self.pty_path_stat(&lookup, follow) {
            match result {
                Ok(st) => self.deliver_stat(state, stat_addr, &st),
                Err(e) => return_error(state, e),
            }
            return;
        }
        if let Some((slot, backing)) =
            self.redirected_dev_fd_at(dirfd, &path, follow, no_follow_any)
        {
            let Some(vfs) = self.vfs.as_ref() else {
                return_error(state, ENOENT);
                return;
            };
            let st = vfs.dev_fd_stat(backing, &format!("/dev/fd/{slot}"));
            self.deliver_stat(state, stat_addr, &st);
            return;
        }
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
        if let Some(result) = self.pty_path_access(&path, amode) {
            match result {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, e),
            }
            return;
        }
        if let Some((slot, backing)) = self.redirected_dev_fd_at(vabi::AT_FDCWD, &path, true, false)
        {
            let result = match self.vfs.as_ref() {
                Some(vfs) => vfs.access_dev_fd(backing, &format!("/dev/fd/{slot}"), amode),
                None => Err(VfsError::new(ENOENT)),
            };
            match result {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, errno_from_vfs(e)),
            }
            return;
        }
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.access_cred(&path, amode, self.uid, self.gid),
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
        let follow = flags & vabi::AT_SYMLINK_NOFOLLOW == 0;
        let no_follow_any = flags & vabi::AT_SYMLINK_NOFOLLOW_ANY != 0;
        let lookup = if !path.starts_with('/') && dirfd != vabi::AT_FDCWD {
            self.vfs
                .as_ref()
                .and_then(|vfs| vfs.fd_path(dirfd))
                .map(|base| format!("{}/{}", base.trim_end_matches('/'), path))
                .unwrap_or_else(|| path.clone())
        } else {
            path.clone()
        };
        if let Some(result) = self.pty_path_access(&lookup, amode) {
            match result {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, e),
            }
            return;
        }
        if let Some((slot, backing)) =
            self.redirected_dev_fd_at(dirfd, &path, follow, no_follow_any)
        {
            let result = match self.vfs.as_ref() {
                Some(vfs) => vfs.access_dev_fd(backing, &format!("/dev/fd/{slot}"), amode),
                None => Err(VfsError::new(ENOENT)),
            };
            match result {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, errno_from_vfs(e)),
            }
            return;
        }
        let (uid, gid) = if flags & vabi::AT_EACCESS != 0 {
            (self.euid, self.egid)
        } else {
            (self.uid, self.gid)
        };
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.faccessat_cred(dirfd, &path, amode, flags, uid, gid),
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

    /// `ioctl(54)`: no descriptor is a tty (`TIOCGWINSZ` and other tty
    /// requests report `ENOTTY`, making libc `isatty()` false). The generic
    /// descriptor ioctls `FIONREAD`, `FIONBIO`, `FIOCLEX` and `FIONCLEX` are
    /// supported on VFS descriptors (files, pipes, sockets, shared memory).
    pub(crate) fn sys_ioctl(&mut self, state: &mut GuestState) {
        let fd = self.resolve_stdio_fd(state.x[0] as i32);
        let req = state.x[1];
        let arg = state.x[2];
        if fd >= 0 && self.is_tty_fd(fd) && self.tty_ioctl(fd, req, arg, state) {
            return;
        }
        if self.vfs.is_none() {
            self.unimplemented_bsd(SYS_IOCTL, state);
            return;
        }
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd < 3 {
            // Console descriptors without a tty expose no fd ioctls.
            return_error(state, ENOTTY);
            return;
        }
        if !self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(fd)) {
            return_error(state, EBADF);
            return;
        }
        if self.net_ioctl(req, arg, state) {
            return;
        }
        match req {
            FIONREAD => {
                let n = match self.vfs.as_ref() {
                    Some(vfs) => vfs.fionread(fd),
                    None => {
                        return_error(state, EBADF);
                        return;
                    }
                };
                match n {
                    Ok(n) => {
                        if self.memory.write_u32(arg, n as u32) {
                            return_value(state, 0);
                        } else {
                            return_error(state, EFAULT);
                        }
                    }
                    Err(e) => return_error(state, e.errno()),
                }
            }
            FIONBIO => {
                let value = match self.memory.read_u32(arg) {
                    Some(v) => v != 0,
                    None => {
                        return_error(state, EFAULT);
                        return;
                    }
                };
                let result = match self.vfs.as_mut() {
                    Some(vfs) => vfs.set_nonblock(fd, value),
                    None => {
                        return_error(state, EBADF);
                        return;
                    }
                };
                match result {
                    Ok(()) => return_value(state, 0),
                    Err(e) => return_error(state, e.errno()),
                }
            }
            FIOCLEX | FIONCLEX => {
                let result = match self.vfs.as_mut() {
                    Some(vfs) => vfs.set_cloexec(fd, req == FIOCLEX),
                    None => {
                        return_error(state, EBADF);
                        return;
                    }
                };
                match result {
                    Ok(()) => return_value(state, 0),
                    Err(e) => return_error(state, e.errno()),
                }
            }
            _ => {
                if !self.sys_disk_ioctl(fd, req, arg, state) {
                    return_error(state, ENOTTY);
                }
            }
        }
    }

    /// `fcntl(92)` / `fcntl_nocancel(406)`.
    pub(crate) fn sys_fcntl(&mut self, state: &mut GuestState) {
        let fd = self.resolve_stdio_fd(state.x[0] as i32);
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
                | vabi::F_FULLFSYNC
                | vabi::F_SETLK
                | vabi::F_SETLKW => Ok(0),
                vabi::F_SETNOSIGPIPE => {
                    self.signals.set_nosigpipe(fd, arg != 0);
                    Ok(0)
                }
                vabi::F_GETFL => Ok((if fd == 0 {
                    vabi::O_RDONLY
                } else {
                    vabi::O_WRONLY
                }) as u64),
                vabi::F_DUPFD | vabi::F_DUPFD_CLOEXEC => match i32::try_from(arg) {
                    Ok(min) if min >= 0 => match self.vfs.as_mut() {
                        Some(vfs) => vfs
                            .dup_stdio(fd, min, cmd == vabi::F_DUPFD_CLOEXEC)
                            .map(|newfd| newfd as u64)
                            .map_err(errno_from_vfs),
                        None => Err(EBADF),
                    },
                    _ => Err(EINVAL),
                },
                vabi::F_GETNOSIGPIPE => Ok(if self.signals.nosigpipe(fd) { 1 } else { 0 }),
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
            vabi::F_SETNOSIGPIPE => {
                self.signals.set_nosigpipe(fd, arg != 0);
                if let Some(vfs) = self.vfs.as_mut() {
                    let _ = vfs.fcntl(fd, vabi::F_SETNOSIGPIPE, i64::from(arg != 0));
                }
                self.net_sync_nosigpipe(fd, arg != 0);
                return_value(state, 0);
            }
            vabi::F_GETNOSIGPIPE => {
                return_value(state, u64::from(self.signals.nosigpipe(fd)));
            }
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
        let fd = self.resolve_stdio_fd(state.x[0] as i32);
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd < 3 {
            return_value(state, 0);
            return;
        }
        if self.is_tty_fd(fd) {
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

    // -- fsgetpath / posix shm / policy hooks -------------------------------

    /// `fsgetpath(427)`: `(char *buf, size_t bufsize, fsid_t *fsid,
    /// uint64_t objid)`. Resolves the synthetic VFS identity to a canonical
    /// guest path, writes it NUL-terminated, and returns the length including
    /// the NUL. Returns `ENOENT` for an unknown identity.
    pub(crate) fn sys_fsgetpath(&mut self, state: &mut GuestState) {
        let buf = state.x[0];
        let bufsize = state.x[1];
        let fsid_ptr = state.x[2];
        let objid = state.x[3];
        if bufsize == 0 || bufsize > 8192 {
            return_error(state, EINVAL);
            return;
        }
        if fsid_ptr == 0 || bufsize < 2 {
            if fsid_ptr == 0 {
                return_error(state, EFAULT);
            } else {
                return_error(state, ENOSPC);
            }
            return;
        }
        let Some(fsid_bytes) = self.memory.read_bytes(fsid_ptr, 8) else {
            return_error(state, EFAULT);
            return;
        };
        let fsid0 =
            i32::from_le_bytes([fsid_bytes[0], fsid_bytes[1], fsid_bytes[2], fsid_bytes[3]]);
        if fsid0 != ROOT_DEV && fsid0 != ROOT_DEV + 1 && fsid0 != ROOT_DEV + 2 {
            return_error(state, ENOENT);
            return;
        }
        let path = self.vfs.as_ref().and_then(|vfs| vfs.path_for_inode(objid));
        let Some(path) = path else {
            return_error(state, ENOENT);
            return;
        };
        let mut bytes = path.into_bytes();
        bytes.push(0);
        let needed = bytes.len() as u64;
        if needed > bufsize {
            return_error(state, ENOSPC);
            return;
        }
        if !self.memory.write_bytes(buf, &bytes) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, needed);
    }

    /// `crossarch_trap(38)`: `(uint32_t name)`. The only valid namespace is
    /// Rosetta (0), which is unavailable in this user-mode kernel.
    pub(crate) fn sys_crossarch_trap(&mut self, state: &mut GuestState) {
        let name = state.x[0] as u32;
        if name > 0 {
            return_error(state, EINVAL);
        } else {
            return_error(state, ENOTSUP);
        }
    }

    /// `__mac_syscall(381)`: `(char *policy, int call, user_addr_t arg)`.
    /// Delegates to the policy dispatcher in [`super::policy`] (Sandbox
    /// permissive, Quarantine calls 80..=83 permissive, AMFI known calls
    /// handled per policy).
    pub(crate) fn sys_mac_syscall(&mut self, state: &mut GuestState) {
        self.policy_mac_syscall(state);
    }

    // -- read-only VFS mutation replies -------------------------------------

    fn readonly_path_arg_addr(number: u16) -> u64 {
        match number {
            SYS_MKDIRAT | SYS_FCHMODAT | SYS_FCHOWNAT | SYS_UNLINKAT | SYS_MKFIFOAT
            | SYS_MKNODAT => 1,
            _ => 0,
        }
    }

    /// `mkdir(136)` / `mkdirat(475)`: allowed only inside the writable
    /// `/tmp` overlay; the host-backed system tree stays `EROFS`.
    pub(crate) fn sys_mkdir(&mut self, state: &mut GuestState, number: u16) {
        let (dirfd, addr) = if number == SYS_MKDIRAT {
            (state.x[0] as i32, state.x[1])
        } else {
            (vabi::AT_FDCWD, state.x[0])
        };
        let path = match self.read_guest_path(addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EROFS);
            return;
        };
        match vfs.mkdir(dirfd, &path) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `unlink(10)` / `rmdir(137)` / `unlinkat(472)`: allowed only inside
    /// the writable `/tmp` overlay (`unlinkat` with `AT_REMOVEDIR` acts like
    /// `rmdir`); the system tree stays `EROFS`.
    pub(crate) fn sys_unlink(&mut self, state: &mut GuestState, number: u16) {
        let (dirfd, addr, remove_dir) = match number {
            SYS_RMDIR => (vabi::AT_FDCWD, state.x[0], true),
            SYS_UNLINK => (vabi::AT_FDCWD, state.x[0], false),
            _ => (
                state.x[0] as i32,
                state.x[1],
                state.x[2] as i32 & vabi::AT_REMOVEDIR != 0,
            ),
        };
        let path = match self.read_guest_path(addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EROFS);
            return;
        };
        match vfs.unlink(dirfd, &path, remove_dir) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// `rename(128)` / `renameat(465)` / `renameatx_np(488)`: both paths
    /// must be inside the writable `/tmp` overlay, otherwise `EROFS`.
    pub(crate) fn sys_rename(&mut self, state: &mut GuestState, number: u16) {
        let (oldfd, old_addr, newfd, new_addr, flags) = match number {
            SYS_RENAME => (vabi::AT_FDCWD, state.x[0], vabi::AT_FDCWD, state.x[1], 0),
            SYS_RENAMEAT => (
                state.x[0] as i32,
                state.x[1],
                state.x[2] as i32,
                state.x[3],
                0,
            ),
            _ => (
                state.x[0] as i32,
                state.x[1],
                state.x[2] as i32,
                state.x[3],
                state.x[4] as i32,
            ),
        };
        let old_path = match self.read_guest_path(old_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let new_path = match self.read_guest_path(new_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EROFS);
            return;
        };
        match vfs.rename(oldfd, &old_path, newfd, &new_path, flags) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, errno_from_vfs(e)),
        }
    }

    /// Path-based metadata/mutation syscalls that always fail `EROFS` on the
    /// read-only tree after the path argument has been copied in.
    pub(crate) fn sys_readonly_path_mutation(&mut self, state: &mut GuestState, number: u16) {
        let addr = usize::try_from(Self::readonly_path_arg_addr(number))
            .ok()
            .and_then(|i| state.x.get(i).copied())
            .unwrap_or(0);
        if let Err(e) = self.read_guest_path(addr) {
            return_error(state, e);
            return;
        }
        return_error(state, EROFS);
    }

    /// Rename/link/symlink family: copy in both path arguments, then `EROFS`.
    pub(crate) fn sys_readonly_pair_mutation(&mut self, state: &mut GuestState, number: u16) {
        let (first, second) = match number {
            SYS_RENAMEAT | SYS_RENAMEATX_NP => (state.x[1], state.x[3]),
            SYS_LINKAT => (state.x[1], state.x[3]),
            SYS_SYMLINKAT => (state.x[0], state.x[2]),
            _ => (state.x[0], state.x[1]),
        };
        if let Err(e) = self.read_guest_path(first) {
            return_error(state, e);
            return;
        }
        if let Err(e) = self.read_guest_path(second) {
            return_error(state, e);
            return;
        }
        return_error(state, EROFS);
    }

    /// Descriptor-based mutation syscalls (`fchmod`, `fchown`, `fchflags`,
    /// `futimes`, `ftruncate`): validate the descriptor then `EROFS`.
    pub(crate) fn sys_readonly_fd_mutation(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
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
        return_error(state, EROFS);
    }

    /// `stat_extended`/`stat64_extended`/`lstat_extended`/`lstat64_extended`:
    /// stat the path and report "no extended security blob" by writing zero
    /// to the `xsecurity_size` output pointer.
    pub(crate) fn sys_stat_extended(&mut self, state: &mut GuestState, follow: bool) {
        let xsecurity = state.x[2];
        let size_ptr = state.x[3];
        self.sys_stat_path(state, follow);
        if state.carry() {
            return;
        }
        if xsecurity != 0 && (size_ptr == 0 || !self.memory.write_u64(size_ptr, 0)) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    /// `fstat_extended(281)` / `fstat64_extended(343)`.
    pub(crate) fn sys_fstat_extended(&mut self, state: &mut GuestState) {
        let xsecurity = state.x[2];
        let size_ptr = state.x[3];
        self.sys_fstat(state);
        if state.carry() {
            return;
        }
        if xsecurity != 0 && (size_ptr == 0 || !self.memory.write_u64(size_ptr, 0)) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    /// `listxattr(240)` / `flistxattr(241)`: no file in the synthetic tree
    /// carries extended attributes, so the list is empty (0 bytes).
    pub(crate) fn sys_listxattr(&mut self, state: &mut GuestState, fd_variant: bool) {
        if fd_variant {
            let fd = state.x[0] as i32;
            if fd < 0 || (fd >= 3 && !self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(fd))) {
                return_error(state, EBADF);
                return;
            }
        } else {
            let options = state.x[3] as i32;
            let path = match self.read_guest_path(state.x[0]) {
                Ok(path) => path,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            let follow = options & 1 == 0;
            let result = match self.vfs.as_ref() {
                Some(vfs) => vfs.stat_with_path(&path, follow),
                None => Err(VfsError::new(ENOENT)),
            };
            if let Err(e) = result {
                return_error(state, e.errno());
                return;
            }
        }
        return_value(state, 0);
    }

    /// `getxattr(234)` / `fgetxattr(235)`: legacy pre-fsgaps stub (kept for
    /// the old dispatch arms; `xattr.rs` intercepts these syscalls).
    pub(crate) fn sys_getxattr_legacy(&mut self, state: &mut GuestState, fd_variant: bool) {
        if fd_variant {
            let fd = state.x[0] as i32;
            if fd < 0 || (fd >= 3 && !self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(fd))) {
                return_error(state, EBADF);
                return;
            }
        } else {
            let path = match self.read_guest_path(state.x[0]) {
                Ok(path) => path,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            let name = match self.read_guest_path(state.x[1]) {
                Ok(name) => name,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            let _ = name;
            let result = match self.vfs.as_ref() {
                Some(vfs) => vfs.stat_with_path(&path, true),
                None => Err(VfsError::new(ENOENT)),
            };
            if let Err(e) = result {
                return_error(state, e.errno());
                return;
            }
        }
        return_error(state, ENOATTR);
    }

    /// `setxattr`/`removexattr` on the read-only tree: validate the path then
    /// report `EROFS`.
    pub(crate) fn sys_readonly_xattr_path(&mut self, state: &mut GuestState, _number: u16) {
        if let Err(e) = self.read_guest_path(state.x[0]) {
            return_error(state, e);
            return;
        }
        return_error(state, EROFS);
    }
}
