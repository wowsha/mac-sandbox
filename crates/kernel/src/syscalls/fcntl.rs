//! `fcntl(92)` / `fcntl_nocancel(406)` command coverage and `flock(131)`.
//!
//! All Darwin `F_*` selectors are dispatched here.  Commands that exchange a
//! structure with user memory validate the structure layout before doing any
//! work; advisory/hint commands succeed on read-only objects once validated.
//! Record-lock semantics live in `macsandbox_vfs::locks`.

use macsandbox_arch::GuestState;
use macsandbox_vfs::VfsError;
use macsandbox_vfs::abi as vabi;
use macsandbox_vfs::locks::{Flock, RecordLockOp};

use super::fsutil::*;
use super::{return_error, return_value};
use crate::Kernel;
use crate::abi::*;

const FLOCK_SIZE: usize = 24;
const FLOCK_TIMEOUT_SIZE: usize = 40;
const FSTORE_SIZE: usize = 32;
const RDADVISE_SIZE: usize = 12;
const PUNCHHOLE_SIZE: usize = 24;
const TRIM_SIZE: usize = 16;
const SPECREAD_SIZE: usize = 24;
const ATTRIBUTION_TAG_SIZE: usize = 272;
const LOG2PHYS_SIZE: usize = 20;
const CHECKLV_SIZE: usize = 24;
const FSIGN_BASIC: usize = 24;
const FSIGN_INFO: usize = 32;
const FSIGSINFO_SIZE: usize = 16;
const FSUPPLEMENT_SIZE: usize = 32;
const MAX_CS_BLOB_SIZE: u64 = 40 * 1024 * 1024;

fn decode_flock(buf: &[u8]) -> Flock {
    Flock {
        l_start: get_i64(buf, 0),
        l_len: get_i64(buf, 8),
        l_pid: get_i32(buf, 16),
        l_type: get_i16(buf, 20),
        l_whence: get_i16(buf, 22),
    }
}

fn encode_flock(fl: &Flock) -> [u8; FLOCK_SIZE] {
    let mut out = [0u8; FLOCK_SIZE];
    put_i64(&mut out, 0, fl.l_start);
    put_i64(&mut out, 8, fl.l_len);
    put_i32(&mut out, 16, fl.l_pid);
    out[20..22].copy_from_slice(&fl.l_type.to_le_bytes());
    out[22..24].copy_from_slice(&fl.l_whence.to_le_bytes());
    out
}

impl Kernel {
    fn vfs_errno(e: VfsError) -> u64 {
        e.errno()
    }

    /// True when the descriptor is open and refers to a vnode-backed object.
    fn fd_is_vnode(&self, fd: i32) -> Result<bool, u64> {
        let Some(vfs) = self.vfs.as_ref() else {
            return Ok(false);
        };
        match vfs.fd_kind(fd) {
            Ok(kind) => Ok(kind != macsandbox_vfs::meta::FdKind::Pipe),
            Err(e) => Err(Self::vfs_errno(e)),
        }
    }

    fn fd_is_writable(&self, fd: i32) -> Result<bool, u64> {
        let Some(vfs) = self.vfs.as_ref() else {
            return Err(EBADF);
        };
        let flags = vfs.fd_status_flags(fd).map_err(Self::vfs_errno)?;
        Ok(flags & vabi::O_ACCMODE != vabi::O_RDONLY)
    }

    fn fcntl_console(&mut self, state: &mut GuestState, fd: i32, cmd: i32, arg: u64) {
        let result: Result<u64, u64> = match cmd {
            vabi::F_GETFD => Ok(0),
            vabi::F_SETFD => Ok(0),
            vabi::F_GETFL => Ok(if fd == 0 {
                vabi::O_RDONLY as u64
            } else {
                vabi::O_WRONLY as u64
            }),
            vabi::F_DUPFD | vabi::F_DUPFD_CLOEXEC => match i32::try_from(arg) {
                Ok(min) if min >= 0 => match self.vfs.as_mut() {
                    Some(vfs) => vfs
                        .dup_stdio(fd, min, cmd == vabi::F_DUPFD_CLOEXEC)
                        .map(|newfd| newfd as u64)
                        .map_err(Self::vfs_errno),
                    None => Err(EBADF),
                },
                _ => Err(EINVAL),
            },
            vabi::F_SETFL
            | vabi::F_GETOWN
            | vabi::F_SETOWN
            | vabi::F_SETNOSIGPIPE
            | vabi::F_GETNOSIGPIPE
            | vabi::F_FULLFSYNC
            | vabi::F_BARRIERFSYNC
            | vabi::F_FLUSH_DATA
            | vabi::F_CHKCLEAN
            | vabi::F_NOCACHE
            | vabi::F_RDAHEAD
            | vabi::F_SETLK
            | vabi::F_SETLKW
            | vabi::F_OFD_SETLK
            | vabi::F_OFD_SETLKW => Ok(0),
            vabi::F_GETPATH | vabi::F_GETPATH_NOFIRMLINK | vabi::F_GETPATH_MTMINFO => {
                if write_bytes(self, arg, b"/dev/console\0").is_ok() {
                    Ok(0)
                } else {
                    Err(EFAULT)
                }
            }
            vabi::F_GETLK | vabi::F_OFD_GETLK | vabi::F_GETLKPID => {
                if write_bytes(self, arg, &encode_flock(&Flock::default())).is_ok() {
                    Ok(0)
                } else {
                    Err(EFAULT)
                }
            }
            _ => Err(EBADF),
        };
        match result {
            Ok(value) => {
                if matches!(cmd, vabi::F_DUPFD | vabi::F_DUPFD_CLOEXEC) {
                    self.signals.copy_fd_flags(fd, value as i32);
                }
                return_value(state, value)
            }
            Err(e) => return_error(state, e),
        }
    }

    /// `fcntl(92)` / `fcntl_nocancel(406)`.
    pub(crate) fn sys_fcntl_full(&mut self, state: &mut GuestState) {
        let raw_fd = state.x[0] as i32;
        let cmd = state.x[1] as i32;
        let arg = state.x[2];
        if raw_fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if self.tty_fcntl(state, raw_fd, cmd, arg) {
            return;
        }
        let fd = self.resolve_stdio_fd(raw_fd);
        if fd < 3 {
            self.fcntl_console(state, fd, cmd, arg);
            return;
        }
        let open = self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(fd));
        if !open {
            return_error(state, EBADF);
            return;
        }
        let result: Result<u64, u64> = self.fcntl_vfs(fd, cmd, arg);
        match result {
            Ok(v) => {
                if matches!(cmd, vabi::F_DUPFD | vabi::F_DUPFD_CLOEXEC) {
                    self.signals.copy_fd_flags(raw_fd, v as i32);
                }
                return_value(state, v)
            }
            Err(e) => return_error(state, e),
        }
    }

    fn fcntl_vfs(&mut self, fd: i32, cmd: i32, arg: u64) -> Result<u64, u64> {
        match cmd {
            vabi::F_DUPFD
            | vabi::F_DUPFD_CLOEXEC
            | vabi::F_GETFD
            | vabi::F_SETFD
            | vabi::F_GETFL
            | vabi::F_SETFL => {
                let vfs = self.vfs.as_mut().ok_or(EBADF)?;
                vfs.fcntl(fd, cmd, arg as i64)
                    .map(|v| v as u64)
                    .map_err(Self::vfs_errno)
            }
            vabi::F_GETOWN => {
                let owner = self
                    .vfs
                    .as_ref()
                    .ok_or(EBADF)?
                    .get_owner(fd)
                    .map_err(Self::vfs_errno)?;
                Ok(owner as i64 as u64)
            }
            vabi::F_SETOWN => {
                let owner = arg as i32;
                if owner > 0 && owner != self.pid && owner != self.ppid {
                    return Err(ESRCH);
                }
                self.vfs
                    .as_mut()
                    .ok_or(EBADF)?
                    .set_owner(fd, owner)
                    .map_err(Self::vfs_errno)?;
                Ok(0)
            }
            vabi::F_SETNOSIGPIPE => {
                let on = arg as i32 != 0;
                self.vfs
                    .as_mut()
                    .ok_or(EBADF)?
                    .set_nosigpipe(fd, on)
                    .map_err(Self::vfs_errno)?;
                self.signals.set_nosigpipe(fd, on);
                self.net_sync_nosigpipe(fd, on);
                Ok(0)
            }
            vabi::F_GETNOSIGPIPE => {
                let v = self
                    .vfs
                    .as_ref()
                    .ok_or(EBADF)?
                    .get_nosigpipe(fd)
                    .map_err(Self::vfs_errno)?;
                Ok(if v { 1 } else { 0 })
            }
            vabi::F_GETPATH | vabi::F_GETPATH_NOFIRMLINK | vabi::F_GETPATH_MTMINFO => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let path = self.vfs.as_ref().ok_or(EBADF)?.fd_path(fd).ok_or(EBADF)?;
                let mut bytes = path.into_bytes();
                bytes.push(0);
                if bytes.len() > vabi::MAXPATHLEN {
                    return Err(ENAMETOOLONG);
                }
                write_bytes(self, arg, &bytes)?;
                Ok(0)
            }
            vabi::F_SETLK | vabi::F_SETLKW | vabi::F_OFD_SETLK | vabi::F_OFD_SETLKW => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let buf = read_bytes(self, arg, FLOCK_SIZE)?;
                let mut fl = decode_flock(&buf);
                let op = match cmd {
                    vabi::F_SETLKW => RecordLockOp::Set { wait: true },
                    vabi::F_OFD_SETLKW => RecordLockOp::OfdSet { wait: true },
                    vabi::F_OFD_SETLK => RecordLockOp::OfdSet { wait: false },
                    _ => RecordLockOp::Set { wait: false },
                };
                let pid = self.pid;
                self.vfs
                    .as_mut()
                    .ok_or(EBADF)?
                    .record_lock(fd, op, &mut fl, pid)
                    .map_err(Self::vfs_errno)?;
                Ok(0)
            }
            vabi::F_SETLKWTIMEOUT | vabi::F_OFD_SETLKWTIMEOUT => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let buf = read_bytes(self, arg, FLOCK_TIMEOUT_SIZE)?;
                let sec = get_i64(&buf, 24);
                let nsec = get_i64(&buf, 32);
                if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                    return Err(EINVAL);
                }
                let mut fl = decode_flock(&buf[..FLOCK_SIZE]);
                let op = if cmd == vabi::F_OFD_SETLKWTIMEOUT {
                    RecordLockOp::OfdSet { wait: true }
                } else {
                    RecordLockOp::Set { wait: true }
                };
                let pid = self.pid;
                self.vfs
                    .as_mut()
                    .ok_or(EBADF)?
                    .record_lock(fd, op, &mut fl, pid)
                    .map_err(Self::vfs_errno)?;
                Ok(0)
            }
            vabi::F_GETLK | vabi::F_OFD_GETLK | vabi::F_GETLKPID => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let buf = read_bytes(self, arg, FLOCK_SIZE)?;
                let mut fl = decode_flock(&buf);
                let op = match cmd {
                    vabi::F_OFD_GETLK => RecordLockOp::OfdGet,
                    vabi::F_GETLKPID => RecordLockOp::GetLkPid,
                    _ => RecordLockOp::Get,
                };
                let pid = self.pid;
                self.vfs
                    .as_mut()
                    .ok_or(EBADF)?
                    .record_lock(fd, op, &mut fl, pid)
                    .map_err(Self::vfs_errno)?;
                write_bytes(self, arg, &encode_flock(&fl))?;
                Ok(0)
            }
            vabi::F_OFD_GETLKPID => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let buf = read_bytes(self, arg, FLOCK_SIZE)?;
                let mut fl = decode_flock(&buf);
                let pid = self.pid;
                self.vfs
                    .as_mut()
                    .ok_or(EBADF)?
                    .record_lock(fd, RecordLockOp::OfdGetLkPid, &mut fl, pid)
                    .map_err(Self::vfs_errno)?;
                write_bytes(self, arg, &encode_flock(&fl))?;
                Ok(0)
            }
            vabi::F_PREALLOCATE => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                if !self.fd_is_writable(fd)? {
                    return Err(EBADF);
                }
                let buf = read_bytes(self, arg, FSTORE_SIZE)?;
                let flags = get_u32(&buf, 0);
                let posmode = get_i32(&buf, 4);
                let offset = get_i64(&buf, 8);
                let length = get_i64(&buf, 16);
                if flags & !(vabi::F_ALLOCATECONTIG | vabi::F_ALLOCATEALL | vabi::F_ALLOCATEPERSIST)
                    != 0
                {
                    return Err(EINVAL);
                }
                match posmode {
                    vabi::F_PEOFPOSMODE => {
                        if offset != 0 {
                            return Err(EINVAL);
                        }
                    }
                    vabi::F_VOLPOSMODE => {
                        if offset <= 0 {
                            return Err(EINVAL);
                        }
                    }
                    _ => return Err(EINVAL),
                }
                if length < 0 {
                    return Err(EINVAL);
                }
                // Writable descriptors in the synthetic tree are devices;
                // preallocating on them is unsupported.
                Err(ENOTSUP)
            }
            vabi::F_SETSIZE => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                if !self.fd_is_writable(fd)? {
                    return Err(EBADF);
                }
                let buf = read_bytes(self, arg, 8)?;
                let size = get_i64(&buf, 0);
                if size < 0 {
                    return Err(EINVAL);
                }
                Err(EROFS)
            }
            vabi::F_RDADVISE => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let buf = read_bytes(self, arg, RDADVISE_SIZE)?;
                let offset = get_i64(&buf, 0);
                let count = get_i32(&buf, 8);
                if offset < 0 || count < 0 {
                    return Err(EINVAL);
                }
                Ok(0)
            }
            vabi::F_RDAHEAD => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                self.vfs
                    .as_mut()
                    .ok_or(EBADF)?
                    .set_rdahead(fd, arg as i32 != 0)
                    .map_err(Self::vfs_errno)?;
                Ok(0)
            }
            vabi::F_NOCACHE | vabi::F_NOCACHE_EXT => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                if cmd == vabi::F_NOCACHE_EXT
                    && self
                        .vfs
                        .as_ref()
                        .ok_or(EBADF)?
                        .fd_kind(fd)
                        .map_err(Self::vfs_errno)?
                        != macsandbox_vfs::meta::FdKind::File
                {
                    return Err(EBADF);
                }
                self.vfs
                    .as_mut()
                    .ok_or(EBADF)?
                    .set_nocache(fd, arg as i32 != 0)
                    .map_err(Self::vfs_errno)?;
                Ok(0)
            }
            vabi::F_NODIRECT => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                self.vfs
                    .as_mut()
                    .ok_or(EBADF)?
                    .set_nodirect(fd, arg as i32 != 0)
                    .map_err(Self::vfs_errno)?;
                Ok(0)
            }
            vabi::F_SINGLE_WRITER => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                self.vfs
                    .as_mut()
                    .ok_or(EBADF)?
                    .set_single_writer(fd, arg as i32 != 0)
                    .map_err(Self::vfs_errno)?;
                Ok(0)
            }
            vabi::F_GLOBAL_NOCACHE => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let previous = self
                    .vfs
                    .as_mut()
                    .ok_or(EBADF)?
                    .set_global_nocache_fd(fd, arg as i32 != 0)
                    .map_err(Self::vfs_errno)?;
                Ok(if previous { 1 } else { 0 })
            }
            vabi::F_FULLFSYNC | vabi::F_BARRIERFSYNC | vabi::F_FLUSH_DATA | vabi::F_CHKCLEAN => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                self.vfs
                    .as_ref()
                    .ok_or(EBADF)?
                    .fsync(fd)
                    .map_err(Self::vfs_errno)?;
                Ok(0)
            }
            vabi::F_FREEZE_FS | vabi::F_THAW_FS => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                if self.uid != 0 {
                    return Err(EPERM);
                }
                Err(EROFS)
            }
            vabi::F_LOG2PHYS => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let offset = self
                    .vfs
                    .as_ref()
                    .ok_or(EBADF)?
                    .fd_offset(fd)
                    .map_err(Self::vfs_errno)?;
                let mut out = [0u8; LOG2PHYS_SIZE];
                put_u32(&mut out, 0, 0);
                put_i64(&mut out, 4, 0);
                put_i64(&mut out, 12, offset);
                write_bytes(self, arg, &out)?;
                Ok(0)
            }
            vabi::F_LOG2PHYS_EXT => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let buf = read_bytes(self, arg, LOG2PHYS_SIZE)?;
                let contig = get_i64(&buf, 4);
                let file_offset = get_i64(&buf, 12);
                if contig < 0 || file_offset < 0 {
                    return Err(EINVAL);
                }
                let size = self
                    .vfs
                    .as_ref()
                    .ok_or(EBADF)?
                    .fstat(fd)
                    .map_err(Self::vfs_errno)?
                    .st_size
                    .max(0);
                let remaining = (size - file_offset).max(0);
                let out_contig = contig.min(remaining);
                let mut out = [0u8; LOG2PHYS_SIZE];
                put_u32(&mut out, 0, 0);
                put_i64(&mut out, 4, out_contig);
                put_i64(&mut out, 12, file_offset);
                write_bytes(self, arg, &out)?;
                Ok(0)
            }
            vabi::F_PUNCHHOLE => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                if !self.fd_is_writable(fd)? {
                    return Err(EPERM);
                }
                let buf = read_bytes(self, arg, PUNCHHOLE_SIZE)?;
                let flags = get_u32(&buf, 0);
                let reserved = get_u32(&buf, 4);
                let offset = get_i64(&buf, 8);
                let length = get_i64(&buf, 16);
                if flags != 0 || reserved != 0 || offset < 0 || length < 0 {
                    return Err(EINVAL);
                }
                if offset.checked_add(length).is_none() {
                    return Err(EOVERFLOW);
                }
                Err(EROFS)
            }
            vabi::F_TRIM_ACTIVE_FILE => {
                if self.uid != 0 {
                    return Err(EACCES);
                }
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                if !self.fd_is_writable(fd)? {
                    return Err(EPERM);
                }
                let buf = read_bytes(self, arg, TRIM_SIZE)?;
                let offset = get_i64(&buf, 0);
                let length = get_i64(&buf, 8);
                if offset < 0 || length < 0 {
                    return Err(EINVAL);
                }
                Err(EROFS)
            }
            vabi::F_SPECULATIVE_READ => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let buf = read_bytes(self, arg, SPECREAD_SIZE)?;
                let _flags = get_u32(&buf, 0);
                let offset = get_i64(&buf, 8);
                let length = get_i64(&buf, 16);
                macsandbox_vfs::Vfs::spec_read_range(offset, length).map_err(Self::vfs_errno)?;
                Ok(0)
            }
            vabi::F_ATTRIBUTION_TAG => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let buf = read_bytes(self, arg, ATTRIBUTION_TAG_SIZE)?;
                let flags = get_u32(&buf, 0);
                if flags == 0
                    || flags & !(vabi::F_CREATE_TAG | vabi::F_DELETE_TAG | vabi::F_QUERY_TAG) != 0
                {
                    return Err(EINVAL);
                }
                if flags & (vabi::F_CREATE_TAG | vabi::F_DELETE_TAG) != 0 {
                    return Err(EROFS);
                }
                Err(ENOATTR)
            }
            vabi::F_CHECK_LV => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let buf = read_bytes(self, arg, CHECKLV_SIZE)?;
                let file_start = get_i64(&buf, 0);
                if file_start < 0 {
                    return Err(EINVAL);
                }
                Ok(0)
            }
            vabi::F_ADDSIGS | vabi::F_ADDSIGS_MAIN_BINARY => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let buf = read_bytes(self, arg, FSIGN_BASIC)?;
                let file_start = get_i64(&buf, 0);
                let blob_start = get_u64(&buf, 8);
                let blob_size = get_u64(&buf, 16);
                if file_start < 0 {
                    return Err(EINVAL);
                }
                if blob_size > MAX_CS_BLOB_SIZE {
                    return Err(E2BIG);
                }
                if blob_size > 0
                    && (blob_start == 0 || !self.memory.is_mapped(blob_start, blob_size as usize))
                {
                    return Err(EFAULT);
                }
                Ok(0)
            }
            vabi::F_ADDFILESIGS
            | vabi::F_ADDFILESIGS_FOR_DYLD_SIM
            | vabi::F_ADDFILESIGS_RETURN
            | vabi::F_ADDFILESIGS_INFO => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let is_info = cmd == vabi::F_ADDFILESIGS_INFO;
                let size = if is_info { FSIGN_INFO } else { FSIGN_BASIC };
                let buf = read_bytes(self, arg, size)?;
                let file_start = get_i64(&buf, 0);
                let blob_start = get_u64(&buf, 8);
                let blob_size = get_u64(&buf, 16);
                if file_start < 0 {
                    return Err(EINVAL);
                }
                if blob_size > MAX_CS_BLOB_SIZE {
                    return Err(E2BIG);
                }
                if cmd == vabi::F_ADDFILESIGS_RETURN
                    || cmd == vabi::F_ADDFILESIGS_FOR_DYLD_SIM
                    || is_info
                {
                    let end = file_start
                        .checked_add(blob_start as i64)
                        .and_then(|v| v.checked_add(blob_size as i64))
                        .ok_or(EOVERFLOW)?;
                    write_bytes(self, arg, &end.to_le_bytes())?;
                }
                if is_info {
                    let fs_size = get_u64(&buf, 24);
                    if fs_size >= 56 {
                        write_bytes(self, arg + 32, &[0u8; 20])?;
                        write_bytes(self, arg + 52, &0i32.to_le_bytes())?;
                    }
                }
                Ok(0)
            }
            vabi::F_ADDFILESUPPL => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let buf = read_bytes(self, arg, FSUPPLEMENT_SIZE)?;
                let blob_size = get_u64(&buf, 16);
                let orig_fd = get_i32(&buf, 24);
                if blob_size > MAX_CS_BLOB_SIZE {
                    return Err(E2BIG);
                }
                if orig_fd < 0 || !self.vfs.as_ref().ok_or(EBADF)?.is_open(orig_fd) {
                    return Err(EBADF);
                }
                if !self.fd_is_vnode(orig_fd)? {
                    return Err(EBADF);
                }
                Ok(0)
            }
            vabi::F_GETSIGSINFO => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                let buf = read_bytes(self, arg, FSIGSINFO_SIZE)?;
                let _file_start = get_i64(&buf, 0);
                let _request = get_i32(&buf, 8);
                // No code-signature blobs are attached to synthetic files:
                // XNU looks up the blob before dispatching on fg_info_request.
                Err(ENOENT)
            }
            vabi::F_GETPROTECTIONCLASS => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                Ok(0)
            }
            vabi::F_SETPROTECTIONCLASS => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                if !self.fd_is_writable(fd)? {
                    return Err(EBADF);
                }
                Err(EROFS)
            }
            vabi::F_GETPROTECTIONLEVEL | vabi::F_GETDEFAULTPROTLEVEL => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                Ok(0)
            }
            vabi::F_TRANSCODEKEY => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                Err(ENOTSUP)
            }
            vabi::F_GETCODEDIR | vabi::F_FINDSIGS => Err(ENOTSUP),
            vabi::F_SETBACKINGSTORE => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                // Only HFS+ vnodes support backing-store tagging; ours is APFS.
                Err(EINVAL)
            }
            vabi::F_TRANSFEREXTENTS => {
                let fd2 = arg as i32;
                if fd2 < 0 {
                    return Err(EINVAL);
                }
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                if !self.vfs.as_ref().ok_or(EBADF)?.is_open(fd2) || !self.fd_is_vnode(fd2)? {
                    return Err(EBADF);
                }
                Err(EROFS)
            }
            vabi::F_SETLEASE | vabi::F_GETLEASE => {
                if !self.fd_is_vnode(fd)? {
                    return Err(EBADF);
                }
                if cmd == vabi::F_GETLEASE {
                    return Ok(0);
                }
                let fl_type = (arg as i32) & 3;
                if fl_type != vabi::F_RDLCK as i32
                    && fl_type != vabi::F_WRLCK as i32
                    && fl_type != vabi::F_UNLCK as i32
                {
                    return Err(EINVAL);
                }
                Err(EROFS)
            }
            _ => Err(EINVAL),
        }
    }

    /// `flock(131)`.
    pub(crate) fn sys_flock(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let how = state.x[1] as i32;
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd < 3 {
            return_error(state, ENOTSUP);
            return;
        }
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        match vfs.flock(fd, how) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e.errno()),
        }
    }
}
