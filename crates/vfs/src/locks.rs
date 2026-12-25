//! Open-file-description state and advisory locking (flock + POSIX/OFD
//! record locks) for the synthetic VFS.
//!
//! XNU keeps record locks on the vnode, keyed by owner:
//!
//! * POSIX `fcntl` locks belong to the process.  Closing *any* descriptor
//!   for an inode releases all of that process's POSIX locks on the inode.
//! * Open-file-description locks (`F_OFD_*`, `flock(2)`, and the locks
//!   taken by `O_SHLOCK`/`O_EXLOCK` at open time) belong to the open file
//!   description and are released when its last descriptor is closed.
//!
//! Since the sandbox has a single synthetic process, conflict detection
//! between independent "processes" is only observable for flock/OFD locks
//! held by different open file descriptions; the lock table still models
//! process ownership explicitly so POSIX close semantics can be implemented
//! and unit-tested.

use std::collections::BTreeSet;

use crate::abi::*;
use crate::{Vfs, VfsError};

const PAGE: i64 = 4096;

fn err(errno: u64) -> VfsError {
    VfsError::new(errno)
}

/// Per-open-file-description state shared by all descriptors referring to
/// the same open file description.
#[derive(Debug, Clone)]
pub(crate) struct OfdState {
    /// Unique open-file-description identity (used as a lock owner key).
    pub(crate) id: u64,
    /// `F_SETNOSIGPIPE` state.
    pub(crate) nosigpipe: bool,
    /// `SO_PASSCRED` compatibility state on sockets.
    pub(crate) passcred: bool,
    /// `SO_SNDBUF`/`SO_RCVBUF` reported values (default: socket capacity).
    pub(crate) sndbuf: Option<usize>,
    pub(crate) rcvbuf: Option<usize>,
    /// `F_SETOWN`/`F_GETOWN` value.
    pub(crate) owner: i32,
    /// `F_RDAHEAD` (true = read ahead enabled, the default).
    pub(crate) rdahead: bool,
    /// `F_NOCACHE` state.
    pub(crate) nocache: bool,
    /// `F_SINGLE_WRITER` state.
    pub(crate) single_writer: bool,
    /// `F_NODIRECT` state.
    pub(crate) nodirect: bool,
    /// Target path when this descriptor is a synthetic logging sink
    /// (`/var/run/syslog` and aliases). The kernel intercepts writes to such
    /// descriptors and forwards the datagrams to the log broker.
    pub(crate) log_sink: Option<String>,
}

impl OfdState {
    pub(crate) fn new(id: u64) -> Self {
        Self {
            id,
            nosigpipe: false,
            passcred: false,
            sndbuf: None,
            rcvbuf: None,
            owner: 0,
            rdahead: true,
            nocache: false,
            single_writer: false,
            nodirect: false,
            log_sink: None,
        }
    }
}

/// A `struct flock` as exchanged with the kernel layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flock {
    pub l_start: i64,
    pub l_len: i64,
    pub l_pid: i32,
    pub l_type: i16,
    pub l_whence: i16,
}

impl Default for Flock {
    fn default() -> Self {
        Self {
            l_start: 0,
            l_len: 0,
            l_pid: 0,
            l_type: F_UNLCK,
            l_whence: SEEK_SET as i16,
        }
    }
}

/// Byte-range lock class / owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockOwner {
    /// Process-owned POSIX lock (owner is the synthetic process pid).
    Posix(i32),
    /// Open-file-description lock (owner is the OFD id and original pid).
    Ofd { ofd: u64, pid: i32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ByteLock {
    inode: u64,
    owner: LockOwner,
    /// Half-open range `[start, end)`; `end == i64::MAX` means "to EOF".
    start: i64,
    end: i64,
    typ: i16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FlockLock {
    inode: u64,
    ofd: u64,
    exclusive: bool,
}

/// Which operation is being performed for a record lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordLockOp {
    Get,
    Set { wait: bool },
    OfdGet,
    OfdSet { wait: bool },
    GetLkPid,
    OfdGetLkPid,
}

/// VFS-wide lock bookkeeping.
#[derive(Debug, Default)]
pub(crate) struct LockState {
    next_ofd_id: u64,
    byte_locks: Vec<ByteLock>,
    flock_locks: Vec<FlockLock>,
    nocache_inodes: BTreeSet<u64>,
}

impl LockState {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn alloc_ofd_id(&mut self) -> u64 {
        self.next_ofd_id = self.next_ofd_id.wrapping_add(1).max(1);
        self.next_ofd_id
    }

    fn overlap(a_start: i64, a_end: i64, b_start: i64, b_end: i64) -> bool {
        a_start < b_end && b_start < a_end
    }

    /// Converts the user range to a normalized half-open `[start, end)` range.
    fn normalize_range(start: i64, len: i64, inode_size: i64) -> Result<(i64, i64), VfsError> {
        if start < 0 {
            return Err(err(EINVAL));
        }
        let (start, end) = if len < 0 {
            if start == 0 {
                return Err(err(EINVAL));
            }
            let s = start.checked_add(len).ok_or_else(|| err(EOVERFLOW))?;
            if s < 0 {
                return Err(err(EINVAL));
            }
            (s, start)
        } else if len == 0 {
            (start, i64::MAX)
        } else {
            let end = start.checked_add(len).ok_or_else(|| err(EOVERFLOW))?;
            if end <= start {
                return Err(err(EOVERFLOW));
            }
            (start, end)
        };
        let _ = inode_size;
        Ok((start, end))
    }

    fn find_conflict(
        &self,
        inode: u64,
        requester: LockOwner,
        start: i64,
        end: i64,
        typ: i16,
    ) -> Option<ByteLock> {
        if typ == F_UNLCK {
            return None;
        }
        for lock in &self.byte_locks {
            if lock.inode != inode || !Self::overlap(start, end, lock.start, lock.end) {
                continue;
            }
            // Locks owned by the same owner never conflict.
            let same_owner = match (requester, lock.owner) {
                (LockOwner::Posix(a), LockOwner::Posix(b)) => a == b,
                (LockOwner::Ofd { ofd: a, .. }, LockOwner::Ofd { ofd: b, .. }) => a == b,
                _ => false,
            };
            if same_owner {
                continue;
            }
            if typ == F_WRLCK || lock.typ == F_WRLCK {
                return Some(*lock);
            }
        }
        None
    }

    fn apply_byte_lock(&mut self, inode: u64, owner: LockOwner, start: i64, end: i64, typ: i16) {
        // Remove/subtract the requested range from locks owned by `owner`.
        let mut next = Vec::with_capacity(self.byte_locks.len() + 1);
        for lock in self.byte_locks.drain(..) {
            if lock.inode != inode || lock.owner != owner {
                next.push(lock);
                continue;
            }
            if !Self::overlap(start, end, lock.start, lock.end) {
                next.push(lock);
                continue;
            }
            if lock.start < start {
                next.push(ByteLock { end: start, ..lock });
            }
            if lock.end > end {
                next.push(ByteLock { start: end, ..lock });
            }
        }
        self.byte_locks = next;
        if typ == F_UNLCK {
            return;
        }
        let mut inserted = ByteLock {
            inode,
            owner,
            start,
            end,
            typ,
        };
        // Merge with adjacent/overlapping locks of the same owner and type.
        let mut merged = Vec::with_capacity(self.byte_locks.len() + 1);
        for mut lock in self.byte_locks.drain(..) {
            if lock.inode == inode
                && lock.owner == owner
                && lock.typ == typ
                && lock.start <= inserted.end
                && inserted.start <= lock.end
            {
                inserted.start = inserted.start.min(lock.start);
                inserted.end = inserted.end.max(lock.end);
                lock.start = i64::MAX;
                lock.end = i64::MIN;
            }
            if lock.start != i64::MAX {
                merged.push(lock);
            }
        }
        merged.push(inserted);
        self.byte_locks = merged;
    }

    fn clear_byte_locks(&mut self, inode: u64, owner: LockOwner, start: i64, end: i64) {
        self.apply_byte_lock(inode, owner, start, end, F_UNLCK);
    }

    fn release_posix_for_inode(&mut self, inode: u64) {
        self.byte_locks
            .retain(|lock| !(lock.inode == inode && matches!(lock.owner, LockOwner::Posix(_))));
    }

    fn release_ofd(&mut self, ofd: u64) {
        self.byte_locks
            .retain(|lock| !matches!(lock.owner, LockOwner::Ofd { ofd: o, .. } if o == ofd));
        self.flock_locks.retain(|lock| lock.ofd != ofd);
    }

    fn flock_acquire(
        &mut self,
        inode: u64,
        ofd: u64,
        exclusive: bool,
        nonblock: bool,
    ) -> Result<(), VfsError> {
        // Re-locking with the same OFD converts the existing lock type.
        for lock in &self.flock_locks {
            if lock.inode == inode && lock.ofd != ofd && (exclusive || lock.exclusive) {
                let _ = nonblock;
                return Err(err(EAGAIN));
            }
        }
        self.flock_locks
            .retain(|lock| !(lock.inode == inode && lock.ofd == ofd));
        self.flock_locks.push(FlockLock {
            inode,
            ofd,
            exclusive,
        });
        Ok(())
    }

    fn flock_unlock(&mut self, inode: u64, ofd: u64) {
        self.flock_locks
            .retain(|lock| !(lock.inode == inode && lock.ofd == ofd));
    }

    pub(crate) fn set_global_nocache(&mut self, inode: u64, enable: bool) -> bool {
        let previous = self.nocache_inodes.contains(&inode);
        if enable {
            self.nocache_inodes.insert(inode);
        } else {
            self.nocache_inodes.remove(&inode);
        }
        previous
    }
}

impl Vfs {
    pub(crate) fn next_ofd_id(&mut self) -> u64 {
        self.lock_state.alloc_ofd_id()
    }

    /// Releases locks associated with a descriptor that has just been
    /// removed from the descriptor table.
    pub(crate) fn release_closed_fd(&mut self, entry: &crate::FdEntry) {
        let (inode, ofd_id) = {
            let of = entry.file.borrow();
            (of.stat.st_ino, of.extra.id)
        };
        // POSIX locks are dropped when *any* descriptor for the inode closes.
        self.lock_state.release_posix_for_inode(inode);
        // OFD/flock locks live until the last descriptor for the OFD closes.
        let still_open = self
            .fds
            .values()
            .any(|other| std::rc::Rc::ptr_eq(&other.file, &entry.file));
        if !still_open {
            self.lock_state.release_ofd(ofd_id);
        }
    }

    pub(crate) fn acquire_open_lock(
        &mut self,
        inode: u64,
        ofd_id: u64,
        flags: i32,
    ) -> Result<(), VfsError> {
        if flags & O_EXLOCK != 0 {
            self.lock_state.flock_acquire(inode, ofd_id, true, true)?;
        } else if flags & O_SHLOCK != 0 {
            self.lock_state.flock_acquire(inode, ofd_id, false, true)?;
        }
        Ok(())
    }

    /// `flock(2)`: whole-file advisory lock on the open file description.
    pub fn flock(&mut self, fd: i32, how: i32) -> Result<(), VfsError> {
        let file = self.file_of(fd)?;
        if matches!(file.borrow().kind, crate::Kind::Pipe { .. }) {
            return Err(err(ENOTSUP));
        }
        let (inode, ofd) = {
            let of = file.borrow();
            (of.stat.st_ino, of.extra.id)
        };
        if how & LOCK_UN != 0 {
            self.lock_state.flock_unlock(inode, ofd);
            return Ok(());
        }
        let exclusive = if how & LOCK_EX != 0 {
            true
        } else if how & LOCK_SH != 0 {
            false
        } else {
            return Err(err(EBADF));
        };
        let nonblock = how & LOCK_NB != 0;
        self.lock_state
            .flock_acquire(inode, ofd, exclusive, nonblock)
    }

    /// Returns the open-file-description offset for `fd`.
    pub fn fd_offset(&self, fd: i32) -> Result<i64, VfsError> {
        let file = self.file_of(fd)?;
        Ok(file.borrow().offset)
    }

    /// `fcntl` record locking.  `fl` carries the user's `struct flock`; on
    /// success for GET operations it is updated with the conflicting lock (or
    /// `l_type = F_UNLCK` when no lock conflicts).
    pub fn record_lock(
        &mut self,
        fd: i32,
        op: RecordLockOp,
        fl: &mut Flock,
        pid: i32,
    ) -> Result<(), VfsError> {
        let file = self.file_of(fd)?;
        let (is_pipe, offset, inode, size, ofd_id, flags) = {
            let of = file.borrow();
            (
                matches!(of.kind, crate::Kind::Pipe { .. }),
                of.offset,
                of.stat.st_ino,
                of.stat.st_size,
                of.extra.id,
                of.flags,
            )
        };
        if is_pipe {
            return Err(err(EBADF));
        }
        // Validate l_type/l_whence.
        if !matches!(fl.l_type, F_RDLCK | F_WRLCK | F_UNLCK) {
            return Err(err(EINVAL));
        }
        if !matches!(fl.l_whence as i32, SEEK_SET | SEEK_CUR | SEEK_END) {
            return Err(err(EINVAL));
        }
        // Access checks for SET operations.
        let is_ofd = matches!(
            op,
            RecordLockOp::OfdGet | RecordLockOp::OfdSet { .. } | RecordLockOp::OfdGetLkPid
        );
        match op {
            RecordLockOp::Set { .. }
            | RecordLockOp::GetLkPid
            | RecordLockOp::OfdSet { .. }
            | RecordLockOp::OfdGetLkPid => match fl.l_type {
                F_RDLCK => {
                    if flags & O_ACCMODE == O_WRONLY {
                        return Err(err(EBADF));
                    }
                }
                F_WRLCK => {
                    if flags & O_ACCMODE == O_RDONLY {
                        return Err(err(EBADF));
                    }
                }
                F_UNLCK => {}
                _ => unreachable!(),
            },
            RecordLockOp::Get | RecordLockOp::OfdGet => {}
        }
        // Compute absolute start.
        let start = match fl.l_whence as i32 {
            SEEK_SET => fl.l_start,
            SEEK_CUR => fl
                .l_start
                .checked_add(offset)
                .ok_or_else(|| err(EOVERFLOW))?,
            SEEK_END => fl.l_start.checked_add(size).ok_or_else(|| err(EOVERFLOW))?,
            _ => return Err(err(EINVAL)),
        };
        if start < 0 {
            return Err(err(EINVAL));
        }
        let (start, end) = LockState::normalize_range(start, fl.l_len, size)?;
        let requester = if is_ofd {
            LockOwner::Ofd { ofd: ofd_id, pid }
        } else {
            LockOwner::Posix(pid)
        };
        match op {
            RecordLockOp::Get
            | RecordLockOp::OfdGet
            | RecordLockOp::GetLkPid
            | RecordLockOp::OfdGetLkPid => {
                if let Some(conflict) = self
                    .lock_state
                    .find_conflict(inode, requester, start, end, fl.l_type)
                {
                    if matches!(op, RecordLockOp::OfdGet | RecordLockOp::OfdGetLkPid)
                        && let LockOwner::Ofd { ofd, .. } = conflict.owner
                        && ofd == ofd_id
                    {
                        fl.l_type = F_UNLCK;
                        return Ok(());
                    }
                    fl.l_type = conflict.typ;
                    fl.l_whence = SEEK_SET as i16;
                    fl.l_start = conflict.start;
                    fl.l_len = if conflict.end == i64::MAX {
                        0
                    } else {
                        conflict.end - conflict.start
                    };
                    let reported_pid = match conflict.owner {
                        LockOwner::Posix(pid) => pid,
                        LockOwner::Ofd { .. } => -1,
                    };
                    if matches!(op, RecordLockOp::GetLkPid | RecordLockOp::OfdGetLkPid) {
                        // Only locks owned by the matching pid (OFD/flock
                        // locks report pid -1) are returned.
                        let match_pid = fl.l_pid;
                        if reported_pid != match_pid {
                            fl.l_type = F_UNLCK;
                        } else {
                            fl.l_pid = reported_pid;
                        }
                    } else {
                        fl.l_pid = reported_pid;
                    }
                } else {
                    fl.l_type = F_UNLCK;
                }
                Ok(())
            }
            RecordLockOp::Set { wait: _ } | RecordLockOp::OfdSet { wait: _ } => {
                if fl.l_type == F_UNLCK {
                    self.lock_state
                        .clear_byte_locks(inode, requester, start, end);
                    return Ok(());
                }
                if self
                    .lock_state
                    .find_conflict(inode, requester, start, end, fl.l_type)
                    .is_some()
                {
                    return Err(err(EAGAIN));
                }
                self.lock_state
                    .apply_byte_lock(inode, requester, start, end, fl.l_type);
                Ok(())
            }
        }
    }

    /// Number of live byte-range locks (diagnostics/tests).
    pub fn byte_lock_count(&self) -> usize {
        self.lock_state.byte_locks.len()
    }

    /// Number of live flock/O_*LOCK locks (diagnostics/tests).
    pub fn flock_lock_count(&self) -> usize {
        self.lock_state.flock_locks.len()
    }

    /// Maps a `F_SPECULATIVE_READ` range to page-rounded normalized bounds.
    pub fn spec_read_range(offset: i64, length: i64) -> Result<(i64, i64), VfsError> {
        if offset < 0 || length < 0 {
            return Err(err(EINVAL));
        }
        let base = offset & !(PAGE - 1);
        let delta = offset - base;
        let len = length.checked_add(delta).ok_or_else(|| err(EOVERFLOW))?;
        base.checked_add(len).ok_or_else(|| err(EOVERFLOW))?;
        Ok((base, len))
    }

    fn with_ofd<R>(&self, fd: i32, f: impl FnOnce(&OfdState) -> R) -> Result<R, VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        Ok(f(&of.extra))
    }

    fn with_ofd_mut<R>(
        &mut self,
        fd: i32,
        f: impl FnOnce(&mut OfdState) -> R,
    ) -> Result<R, VfsError> {
        let file = self.file_of(fd)?;
        let mut of = file.borrow_mut();
        Ok(f(&mut of.extra))
    }

    pub fn ofd_id(&self, fd: i32) -> Result<u64, VfsError> {
        self.with_ofd(fd, |s| s.id)
    }

    pub fn get_nosigpipe(&self, fd: i32) -> Result<bool, VfsError> {
        self.with_ofd(fd, |s| s.nosigpipe)
    }

    pub fn set_nosigpipe(&mut self, fd: i32, value: bool) -> Result<(), VfsError> {
        self.with_ofd_mut(fd, |s| s.nosigpipe = value)
    }

    pub fn get_owner(&self, fd: i32) -> Result<i32, VfsError> {
        self.with_ofd(fd, |s| s.owner)
    }

    pub fn set_owner(&mut self, fd: i32, owner: i32) -> Result<(), VfsError> {
        self.with_ofd_mut(fd, |s| s.owner = owner)
    }

    pub fn set_rdahead(&mut self, fd: i32, enable: bool) -> Result<(), VfsError> {
        self.with_ofd_mut(fd, |s| s.rdahead = enable)
    }

    pub fn set_nocache(&mut self, fd: i32, enable: bool) -> Result<(), VfsError> {
        self.with_ofd_mut(fd, |s| s.nocache = enable)
    }

    pub fn set_nodirect(&mut self, fd: i32, enable: bool) -> Result<(), VfsError> {
        self.with_ofd_mut(fd, |s| s.nodirect = enable)
    }

    pub fn set_single_writer(&mut self, fd: i32, enable: bool) -> Result<(), VfsError> {
        self.with_ofd_mut(fd, |s| s.single_writer = enable)
    }

    pub fn set_global_nocache_fd(&mut self, fd: i32, enable: bool) -> Result<bool, VfsError> {
        let inode = self.with_ofd_inode(fd)?;
        Ok(self.lock_state.set_global_nocache(inode, enable))
    }

    fn with_ofd_inode(&self, fd: i32) -> Result<u64, VfsError> {
        let file = self.file_of(fd)?;
        Ok(file.borrow().stat.st_ino)
    }

    /// Inode used to identify the object behind `fd` for locking.
    pub fn fd_inode(&self, fd: i32) -> Result<u64, VfsError> {
        self.with_ofd_inode(fd)
    }
}
