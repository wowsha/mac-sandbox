//! IPC and multiplexing syscalls: pipes (42), POSIX shared memory
//! (`shm_open` 266 / `shm_unlink` 267 / `ftruncate` 201), local sockets
//! (`socket` 97, `socketpair` 135, `shutdown` 134, `getsockopt` 118,
//! `setsockopt` 105), and `select` (93) / `pselect` (394) / `poll` (230).
//!
//! Pipes, socket pairs and shared-memory objects live in the [`Vfs`]
//! descriptor table so they share fd numbers, `dup`/`dup2`, `fcntl`, `fstat`
//! and `close` with host-backed files.
//!
//! Multiplexing never blocks indefinitely: because the kernel is
//! single-threaded nothing can change descriptor readiness while a syscall
//! waits, so a timed wait sleeps at most [`MAX_POLL_WAIT`] (100 ms) and then
//! reports timeout (`0`), and a negative/infinite timeout returns `0`
//! immediately. This is documented behavior, not a hang.
//!
//! [`Vfs`]: macsandbox_vfs::Vfs

use std::time::Duration;

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi::{O_CLOEXEC, O_CLOFORK, O_NONBLOCK};
use macsandbox_vfs::ipc::FdPoll;

use super::{return_error, return_value, return_value2};
use crate::abi::*;
use crate::limits::RLIMIT_NOFILE;
use crate::wait::{
    PollWaitCtx, PollWaitKind, SelectWaitCtx, WaitContext, WaitKind, WaitWake,
};
use crate::{GuestMemory, Kernel};

/// Upper bound on how long `select`/`poll` ever sleeps before reporting a
/// timeout (single-threaded kernel: no other guest code can run meanwhile).
const MAX_POLL_WAIT: Duration = Duration::from_millis(100);

fn le_i32(bytes: &[u8], offset: usize) -> i32 {
    let mut b = [0u8; 4];
    if let Some(src) = bytes.get(offset..offset + 4) {
        b.copy_from_slice(src);
    }
    i32::from_le_bytes(b)
}

fn le_i64(bytes: &[u8], offset: usize) -> i64 {
    let mut b = [0u8; 8];
    if let Some(src) = bytes.get(offset..offset + 8) {
        b.copy_from_slice(src);
    }
    i64::from_le_bytes(b)
}

fn read_fd_set(memory: &GuestMemory, ptr: u64, words: usize) -> Result<Vec<u32>, u64> {
    if words == 0 || ptr == 0 {
        return Ok(vec![0u32; words]);
    }
    let len = words * 4;
    let Some(bytes) = memory.read_bytes(ptr, len) else {
        return Err(EFAULT);
    };
    let mut out = Vec::with_capacity(words);
    for chunk in bytes.as_chunks::<4>().0 {
        out.push(u32::from_le_bytes(*chunk));
    }
    Ok(out)
}

fn write_fd_set(memory: &mut GuestMemory, ptr: u64, words: &[u32]) -> Result<(), u64> {
    if words.is_empty() || ptr == 0 {
        return Ok(());
    }
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for word in words {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    if memory.write_bytes(ptr, &bytes) {
        Ok(())
    } else {
        Err(EFAULT)
    }
}

/// `struct timeval` on LP64 Darwin: `{ i64 tv_sec; i32 tv_usec; }` padded to 16.
fn read_timeval(memory: &GuestMemory, ptr: u64) -> Result<Option<Duration>, u64> {
    if ptr == 0 {
        return Ok(None);
    }
    let Some(bytes) = memory.read_bytes(ptr, 16) else {
        return Err(EFAULT);
    };
    let sec = le_i64(bytes, 0);
    let usec = le_i32(bytes, 8);
    if sec < 0 || !(0..1_000_000).contains(&usec) {
        return Err(EINVAL);
    }
    Ok(Some(Duration::new(
        sec as u64,
        usec.unsigned_abs() * 1000,
    )))
}

/// `struct timespec` on LP64 Darwin: `{ i64 tv_sec; i64 tv_nsec; }`.
fn read_timespec(memory: &GuestMemory, ptr: u64) -> Result<Option<Duration>, u64> {
    if ptr == 0 {
        return Ok(None);
    }
    let Some(bytes) = memory.read_bytes(ptr, 16) else {
        return Err(EFAULT);
    };
    let sec = le_i64(bytes, 0);
    let nsec = le_i64(bytes, 8);
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(EINVAL);
    }
    Ok(Some(Duration::new(sec as u64, nsec as u32)))
}

fn sleep_brief(timeout: Option<Duration>) {
    if let Some(duration) = timeout
        && !duration.is_zero()
    {
        std::thread::sleep(duration.min(MAX_POLL_WAIT));
    }
}

type SelectScan = (Vec<u32>, Vec<u32>, Vec<u32>, usize);

impl Kernel {
    // -- shared helper ------------------------------------------------------

    /// Readiness of a console, tty or VFS descriptor. Returns `None` when the
    /// descriptor does not exist (closed / out of range).
    pub(crate) fn fd_poll(&mut self, fd: i32) -> Option<FdPoll> {
        if fd < 0 {
            return None;
        }
        if self.is_tty_fd(fd) {
            let (readable, writable, hup) = self.tty_poll_ready(fd)?;
            return Some(FdPoll {
                readable,
                writable,
                hup,
                err: false,
            });
        }
        if fd < 3 {
            return Some(FdPoll {
                readable: fd == 0,
                writable: fd == 1 || fd == 2,
                hup: false,
                err: false,
            });
        }
        let vfs = self.vfs.as_ref()?;
        vfs.poll_fd(fd).ok()
    }

    /// True when a blocking read on `fd` can make progress without waiting.
    pub(crate) fn fd_read_ready(&mut self, fd: i32) -> bool {
        match self.fd_poll(fd) {
            Some(p) => p.readable || p.hup || p.err,
            None => true,
        }
    }

    /// True when `fd` has O_NONBLOCK set in its open file description.
    pub(crate) fn fd_is_nonblock(&self, fd: i32) -> bool {
        self.vfs.as_ref().is_some_and(|vfs| {
            vfs.fd_status_flags(fd)
                .is_ok_and(|flags| flags & macsandbox_vfs::abi::O_NONBLOCK != 0)
        })
    }

    fn vfs_socket_fd(&self, fd: i32) -> Result<(), u64> {
        if fd < 0 {
            return Err(EBADF);
        }
        if fd < 3 {
            return Err(ENOTSOCK);
        }
        let open = self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(fd));
        if open {
            Ok(())
        } else {
            Err(EBADF)
        }
    }

    // -- pipe ---------------------------------------------------------------

    /// `pipe(42)`: Darwin's `pipe` syscall takes no arguments and returns the
    /// two descriptors as a two-word result in `x0` (read end) and `x1`
    /// (write end); libSystem's `___pipe` wrapper stores them into `fds[2]`.
    pub(crate) fn sys_pipe(&mut self, state: &mut GuestState) {
        if self.vfs.is_none() {
            let _ = self.unimplemented_bsd(SYS_PIPE, state);
            return;
        }
        let result = match self.vfs.as_mut() {
            Some(vfs) => Some(vfs.pipe()),
            None => {
                return_error(state, EBADF);
                return;
            }
        };
        match result {
            Some(Ok((rfd, wfd))) => {
                return_value2(state, rfd as u32 as u64, wfd as u32 as u64);
            }
            Some(Err(e)) => return_error(state, e.errno()),
            None => return_error(state, EBADF),
        }
    }

    /// `__pipe2` (148): `(int *fds, int flags)` as exported by
    /// libsystem_kernel. The kernel returns the descriptor pair in `x0`/`x1`
    /// (the libSystem wrapper stores them to `fds`), and `flags` carries
    /// `O_CLOEXEC`, `O_CLOFORK` and/or `O_NONBLOCK`.
    pub(crate) fn sys_pipe2(&mut self, state: &mut GuestState) {
        if self.vfs.is_none() {
            let _ = self.unimplemented_bsd(SYS_PIPE2, state);
            return;
        }
        let flags = state.x[1] as i32;
        let allowed = O_CLOEXEC | O_CLOFORK | O_NONBLOCK;
        if flags & !allowed != 0 {
            return_error(state, EINVAL);
            return;
        }
        let (rfd, wfd) = match self.vfs.as_mut() {
            Some(vfs) => match vfs.pipe() {
                Ok(pair) => pair,
                Err(e) => {
                    return_error(state, e.errno());
                    return;
                }
            },
            None => {
                return_error(state, EBADF);
                return;
            }
        };
        if let Some(vfs) = self.vfs.as_mut() {
            if flags & O_CLOEXEC != 0 {
                let _ = vfs.set_cloexec(rfd, true);
                let _ = vfs.set_cloexec(wfd, true);
            }
            if flags & O_CLOFORK != 0 {
                let _ = vfs.set_clofork(rfd, true);
                let _ = vfs.set_clofork(wfd, true);
            }
            if flags & O_NONBLOCK != 0 {
                let _ = vfs.set_nonblock(rfd, true);
                let _ = vfs.set_nonblock(wfd, true);
            }
        }
        return_value2(state, rfd as u32 as u64, wfd as u32 as u64);
    }

    // -- shared memory ------------------------------------------------------

    /// `shm_open(266)`: `(name, oflag, mode)`.
    pub(crate) fn sys_shm_open(&mut self, state: &mut GuestState, number: u16) {
        if self.vfs.is_none() {
            let _ = self.unimplemented_bsd(number, state);
            return;
        }
        let name = match self.read_guest_path(state.x[0]) {
            Ok(name) => name,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let oflag = state.x[1] as i32;
        let mode = state.x[2] as i32;
        let result = match self.vfs.as_mut() {
            Some(vfs) => vfs.shm_open(&name, oflag, mode),
            None => {
                return_error(state, EBADF);
                return;
            }
        };
        match result {
            Ok(fd) => return_value(state, fd as u64),
            Err(e) => return_error(state, e.errno()),
        }
    }

    /// `shm_unlink(267)`: `(name)`.
    pub(crate) fn sys_shm_unlink(&mut self, state: &mut GuestState, number: u16) {
        if self.vfs.is_none() {
            let _ = self.unimplemented_bsd(number, state);
            return;
        }
        let name = match self.read_guest_path(state.x[0]) {
            Ok(name) => name,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let result = match self.vfs.as_mut() {
            Some(vfs) => vfs.shm_unlink(&name),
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

    /// `ftruncate(201)`: `(fd, length)`. Supports POSIX shared-memory objects;
    /// host-backed files are read-only (`EROFS`).
    pub(crate) fn sys_ftruncate(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let length = state.x[1] as i64;
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd < 3 {
            return_error(state, EINVAL);
            return;
        }
        let result = match self.vfs.as_mut() {
            Some(vfs) => vfs.ftruncate(fd, length),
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

    // -- sockets ------------------------------------------------------------

    /// `socket(97)`: `(domain, type, protocol)`. Only `AF_UNIX` stream and
    /// datagram sockets are created (unconnected); other domains return
    /// `EAFNOSUPPORT`.
    pub(crate) fn sys_socket(&mut self, state: &mut GuestState, number: u16) {
        if self.vfs.is_none() {
            let _ = self.unimplemented_bsd(number, state);
            return;
        }
        let domain = state.x[0] as i32;
        let sock_type = state.x[1] as i32;
        let protocol = state.x[2] as i32;
        if domain == AF_INET || domain == AF_INET6 {
            self.net_sys_socket(state, number);
            return;
        }
        let result = match self.vfs.as_mut() {
            Some(vfs) => vfs.socket(domain, sock_type, protocol),
            None => {
                return_error(state, EBADF);
                return;
            }
        };
        match result {
            Ok(fd) => return_value(state, fd as u64),
            Err(e) => return_error(state, e.errno()),
        }
    }

    /// `socketpair(135)`: `(domain, type, protocol, int sv[2])`.
    pub(crate) fn sys_socketpair(&mut self, state: &mut GuestState, number: u16) {
        if self.vfs.is_none() {
            let _ = self.unimplemented_bsd(number, state);
            return;
        }
        let domain = state.x[0] as i32;
        let sock_type = state.x[1] as i32;
        let protocol = state.x[2] as i32;
        let sv_ptr = state.x[3];
        if !self.memory.is_mapped(sv_ptr, 8) {
            return_error(state, EFAULT);
            return;
        }
        let result = match self.vfs.as_mut() {
            Some(vfs) => vfs.socketpair(domain, sock_type, protocol),
            None => {
                return_error(state, EBADF);
                return;
            }
        };
        match result {
            Ok((fd0, fd1)) => {
                let mut bytes = [0u8; 8];
                bytes[0..4].copy_from_slice(&fd0.to_le_bytes());
                bytes[4..8].copy_from_slice(&fd1.to_le_bytes());
                if self.memory.write_bytes(sv_ptr, &bytes) {
                    return_value(state, 0);
                } else {
                    if let Some(vfs) = self.vfs.as_mut() {
                        let _ = vfs.close(fd0);
                        let _ = vfs.close(fd1);
                    }
                    return_error(state, EFAULT);
                }
            }
            Err(e) => return_error(state, e.errno()),
        }
    }

    /// `shutdown(134)`: `(socket, how)`.
    pub(crate) fn sys_shutdown(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let how = state.x[1] as i32;
        if self.vfs.as_ref().is_some_and(|vfs| vfs.is_net_socket(fd)) {
            self.net_sys_shutdown(state);
            return;
        }
        if let Err(e) = self.vfs_socket_fd(fd) {
            return_error(state, e);
            return;
        }
        let result = match self.vfs.as_mut() {
            Some(vfs) => vfs.shutdown(fd, how),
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

    /// `setsockopt(105)`: `(socket, level, name, val, valsize)`.
    pub(crate) fn sys_setsockopt(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let level = state.x[1] as i32;
        let name = state.x[2] as i32;
        let val_ptr = state.x[3];
        let valsize = state.x[4] as u32 as usize;
        if self.vfs.as_ref().is_some_and(|vfs| vfs.is_net_socket(fd)) {
            self.net_sys_setsockopt(state);
            return;
        }
        if let Err(e) = self.vfs_socket_fd(fd) {
            return_error(state, e);
            return;
        }
        if valsize > 256 {
            return_error(state, EINVAL);
            return;
        }
        let value = if valsize == 0 {
            Vec::new()
        } else {
            match self.memory.read_bytes(val_ptr, valsize) {
                Some(bytes) => bytes.to_vec(),
                None => {
                    return_error(state, EFAULT);
                    return;
                }
            }
        };
        let result = match self.vfs.as_mut() {
            Some(vfs) => vfs.setsockopt(fd, level, name, &value),
            None => {
                return_error(state, EBADF);
                return;
            }
        };
        match result {
            Ok(()) => {
                if level == SOL_SOCKET && name == SO_NOSIGPIPE && value.len() >= 4 {
                    let v = i32::from_le_bytes([value[0], value[1], value[2], value[3]]);
                    self.signals.set_nosigpipe(fd, v != 0);
                }
                return_value(state, 0);
            }
            Err(e) => return_error(state, e.errno()),
        }
    }

    /// `getsockopt(118)`: `(socket, level, name, val, socklen_t *avalsize)`.
    pub(crate) fn sys_getsockopt(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let level = state.x[1] as i32;
        let name = state.x[2] as i32;
        let val_ptr = state.x[3];
        let valsize_ptr = state.x[4];
        if self.vfs.as_ref().is_some_and(|vfs| vfs.is_net_socket(fd)) {
            self.net_sys_getsockopt(state);
            return;
        }
        if let Err(e) = self.vfs_socket_fd(fd) {
            return_error(state, e);
            return;
        }
        let Some(valsize) = self.memory.read_u32(valsize_ptr) else {
            return_error(state, EFAULT);
            return;
        };
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.getsockopt_bytes(fd, level, name, valsize as usize),
            None => {
                return_error(state, EBADF);
                return;
            }
        };
        let mut val = match result {
            Ok(val) => val,
            Err(e) => {
                return_error(state, e.errno());
                return;
            }
        };
        if level == SOL_LOCAL && name == LOCAL_PEERCRED && val.len() >= 76 {
            val[4..8].copy_from_slice(&self.euid.to_le_bytes());
            val[8..10].copy_from_slice(&1i16.to_le_bytes());
            val[12..16].copy_from_slice(&self.egid.to_le_bytes());
        } else if level == SOL_LOCAL
            && (name == LOCAL_PEERPID || name == LOCAL_PEEREPID)
            && val.len() >= 4
        {
            val[0..4].copy_from_slice(&self.pid.to_le_bytes());
        }
        if !val.is_empty() && !self.memory.write_bytes(val_ptr, &val) {
            return_error(state, EFAULT);
            return;
        }
        if !self.memory.write_u32(valsize_ptr, val.len() as u32) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    // -- select / pselect / poll -------------------------------------------

    /// Reads one of the three fd_sets and evaluates readiness. Returns the
    /// number of ready bits, or an errno (including `EBADF` for a bit naming
    /// a closed descriptor).
    fn select_scan(
        &mut self,
        nfds: usize,
        reads: &[u32],
        writes: &[u32],
        excepts: &[u32],
    ) -> Result<SelectScan, u64> {
        let words = nfds.div_ceil(32);
        let mut read_out = vec![0u32; words];
        let mut write_out = vec![0u32; words];
        let except_out = vec![0u32; words];
        let mut count = 0usize;
        for word in 0..words {
            let base = word * 32;
            for bit in 0..32 {
                let fd_index = base + bit;
                if fd_index >= nfds {
                    break;
                }
                let mask = 1u32 << bit;
                let want_read = reads.get(word).is_some_and(|w| w & mask != 0);
                let want_write = writes.get(word).is_some_and(|w| w & mask != 0);
                let want_except = excepts.get(word).is_some_and(|w| w & mask != 0);
                if !want_read && !want_write && !want_except {
                    continue;
                }
                let fd = fd_index as i32;
                let Some(poll) = self.fd_poll(fd) else {
                    return Err(EBADF);
                };
                if want_read && poll.readable {
                    read_out[word] |= mask;
                    count += 1;
                }
                if want_write && poll.writable {
                    write_out[word] |= mask;
                    count += 1;
                }
                // Exceptional conditions (OOB data) are never reported.
                let _ = want_except;
            }
        }
        Ok((read_out, write_out, except_out, count))
    }

    fn sys_select_common(
        &mut self,
        state: &mut GuestState,
        is_pselect: bool,
    ) {
        let nfds_raw = state.x[0] as i32;
        let in_ptr = state.x[1];
        let out_ptr = state.x[2];
        let ex_ptr = state.x[3];
        if nfds_raw < 0 || nfds_raw as usize > FD_SETSIZE {
            return_error(state, EINVAL);
            return;
        }
        let nfds = nfds_raw as usize;
        let timeout = if is_pselect {
            match read_timespec(&self.memory, state.x[4]) {
                Ok(t) => t,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            }
        } else {
            match read_timeval(&self.memory, state.x[4]) {
                Ok(t) => t,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            }
        };
        if is_pselect && state.x[5] != 0 && self.memory.read_u32(state.x[5]).is_none() {
            return_error(state, EFAULT);
            return;
        }
        let words = nfds.div_ceil(32);
        let reads = match read_fd_set(&self.memory, in_ptr, words) {
            Ok(v) => v,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let writes = match read_fd_set(&self.memory, out_ptr, words) {
            Ok(v) => v,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let excepts = match read_fd_set(&self.memory, ex_ptr, words) {
            Ok(v) => v,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let (mut read_out, mut write_out, except_out, mut count) =
            match self.select_scan(nfds, &reads, &writes, &excepts) {
                Ok(result) => result,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
        if count == 0 {
            let timeout_zero = timeout.is_some_and(|d| d.is_zero());
            let tty_read = (0..nfds).any(|fd| {
                reads
                    .get(fd / 32)
                    .is_some_and(|w| w & (1u32 << (fd % 32)) != 0)
                    && self.is_tty_fd(fd as i32)
            });
            if self.blocking_enabled && !timeout_zero {
                if crate::sync::deliverable_signal(&self.signals).is_some() {
                    return_error(state, EINTR);
                    return;
                }
                let now = self.absolute_time_ns();
                let deadline_ns = timeout.map(|d| {
                    now.saturating_add(d.as_nanos().min(u64::MAX as u128) as u64)
                });
                let ctx = SelectWaitCtx {
                    nfds,
                    in_ptr,
                    out_ptr,
                    ex_ptr,
                    reads,
                    writes,
                    excepts,
                };
                if self.request_block(
                    WaitKind::Poll,
                    deadline_ns,
                    WaitContext::Poll(PollWaitKind::Select(ctx)),
                ) {
                    return_value(state, 0);
                    return;
                }
                if timeout.is_some() {
                    sleep_brief(timeout);
                }
            } else if tty_read {
                if timeout != Some(Duration::ZERO)
                    && self.tty_wait_input(timeout)
                    && let Ok((r, w, _e, c)) =
                        self.select_scan(nfds, &reads, &writes, &excepts)
                {
                    read_out = r;
                    write_out = w;
                    count = c;
                }
            } else if timeout.is_some() {
                sleep_brief(timeout);
            }
        }
        if let Err(e) = write_fd_set(&mut self.memory, in_ptr, &read_out)
            .and_then(|()| write_fd_set(&mut self.memory, out_ptr, &write_out))
            .and_then(|()| write_fd_set(&mut self.memory, ex_ptr, &except_out))
        {
            return_error(state, e);
            return;
        }
        return_value(state, count as u64);
    }

    /// `select(93)` / `select_nocancel(407)`.
    pub(crate) fn sys_select(&mut self, state: &mut GuestState) {
        self.sys_select_common(state, false);
    }

    /// `pselect(394)` / `pselect_nocancel(395)`.
    pub(crate) fn sys_pselect(&mut self, state: &mut GuestState) {
        self.sys_select_common(state, true);
    }

    fn poll_scan(&mut self, nfds: usize, bytes: &mut [u8]) -> (usize, bool) {
        let mut count = 0usize;
        let mut tty_read = false;
        for i in 0..nfds {
            let off = i * 8;
            let fd = le_i32(bytes, off);
            let events = i16::from_le_bytes([bytes[off + 4], bytes[off + 5]]);
            let mut revents: i16 = 0;
            if fd >= 0 {
                if self.is_tty_fd(fd)
                    && events & (POLLIN | POLLRDNORM | POLLPRI | POLLRDBAND) != 0
                {
                    tty_read = true;
                }
                match self.fd_poll(fd) {
                    None => {
                        revents |= POLLNVAL;
                        count += 1;
                    }
                    Some(poll) => {
                        if poll.readable
                            && events & (POLLIN | POLLRDNORM | POLLPRI | POLLRDBAND) != 0
                        {
                            revents |= events & (POLLIN | POLLRDNORM | POLLPRI | POLLRDBAND);
                        }
                        if poll.writable && events & (POLLOUT | POLLWRBAND) != 0 {
                            revents |= events & (POLLOUT | POLLWRBAND);
                        }
                        if poll.err {
                            revents |= POLLERR;
                        }
                        if poll.hup {
                            revents |= POLLHUP;
                        }
                        if revents != 0 {
                            count += 1;
                        }
                    }
                }
            }
            bytes[off + 6..off + 8].copy_from_slice(&revents.to_le_bytes());
        }
        (count, tty_read)
    }

    /// `poll(230)` / `poll_nocancel(417)`:
    /// `(struct pollfd *fds, nfds_t nfds, int timeout_ms)`.
    pub(crate) fn sys_poll(&mut self, state: &mut GuestState) {
        let fds_ptr = state.x[0];
        let nfds = state.x[1] as u32 as usize;
        let timeout_ms = state.x[2] as i32;

        // XNU rejects nfds above the per-process limit (at least FD_SETSIZE
        // entries are always allowed for non-root callers).
        let nofile = self.limits[RLIMIT_NOFILE].cur as usize;
        let limit = nofile.max(FD_SETSIZE);
        if nfds > limit {
            return_error(state, EINVAL);
            return;
        }
        let bytes_len = nfds.saturating_mul(8);
        if nfds > 0 && !self.memory.is_mapped(fds_ptr, bytes_len) {
            return_error(state, EFAULT);
            return;
        }
        let mut bytes = if bytes_len == 0 {
            Vec::new()
        } else {
            match self.memory.read_bytes(fds_ptr, bytes_len) {
                Some(b) => b.to_vec(),
                None => {
                    return_error(state, EFAULT);
                    return;
                }
            }
        };
        let original_bytes = bytes.clone();
        let timeout = if timeout_ms < 0 {
            None
        } else if timeout_ms == 0 {
            Some(Duration::ZERO)
        } else {
            Some(Duration::from_millis(timeout_ms as u64))
        };
        let timeout_zero = timeout.is_some_and(|d| d.is_zero());
        let (mut count, tty_read) = self.poll_scan(nfds, &mut bytes);
        if count == 0 {
            if self.blocking_enabled && !timeout_zero {
                if crate::sync::deliverable_signal(&self.signals).is_some() {
                    return_error(state, EINTR);
                    return;
                }
                let now = self.absolute_time_ns();
                let deadline_ns = timeout.map(|d| {
                    now.saturating_add(d.as_nanos().min(u64::MAX as u128) as u64)
                });
                let ctx = PollWaitCtx {
                    fds_ptr,
                    nfds,
                    bytes: original_bytes,
                };
                if self.request_block(
                    WaitKind::Poll,
                    deadline_ns,
                    WaitContext::Poll(PollWaitKind::Poll(ctx)),
                ) {
                    return_value(state, 0);
                    return;
                }
                if timeout_ms > 0 {
                    sleep_brief(Some(Duration::from_millis(timeout_ms as u64)));
                }
            } else if tty_read && timeout_ms != 0 {
                if self.tty_wait_input(timeout) {
                    let (c, _) = self.poll_scan(nfds, &mut bytes);
                    count = c;
                }
            } else if timeout_ms > 0 {
                sleep_brief(Some(Duration::from_millis(timeout_ms as u64)));
            }
        }
        if nfds > 0 && !self.memory.write_bytes(fds_ptr, &bytes) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, count as u64);
    }

    /// Evaluates `struct pollfd[nfds]` in place (writes `revents`) without
    /// touching guest memory; returns the ready count.
    fn poll_scan_bytes(&mut self, nfds: usize, bytes: &mut [u8]) -> usize {
        let mut count = 0usize;
        for i in 0..nfds {
            let off = i * 8;
            if off + 8 > bytes.len() {
                break;
            }
            let fd = le_i32(bytes, off);
            let events = i16::from_le_bytes([bytes[off + 4], bytes[off + 5]]);
            let mut revents: i16 = 0;
            if fd >= 0 {
                match self.fd_poll(fd) {
                    None => {
                        revents |= POLLNVAL;
                        count += 1;
                    }
                    Some(poll) => {
                        if poll.readable
                            && events & (POLLIN | POLLRDNORM | POLLPRI | POLLRDBAND) != 0
                        {
                            revents |= events & (POLLIN | POLLRDNORM | POLLPRI | POLLRDBAND);
                        }
                        if poll.writable && events & (POLLOUT | POLLWRBAND) != 0 {
                            revents |= events & (POLLOUT | POLLWRBAND);
                        }
                        if poll.err {
                            revents |= POLLERR;
                        }
                        if poll.hup {
                            revents |= POLLHUP;
                        }
                        if revents != 0 {
                            count += 1;
                        }
                    }
                }
            }
            bytes[off + 6..off + 8].copy_from_slice(&revents.to_le_bytes());
        }
        count
    }

    /// Non-destructive readiness probe for a blocked poll/select.
    pub(crate) fn poll_wait_ready(&mut self, kind: &PollWaitKind, _now: u64) -> Option<()> {
        match kind {
            PollWaitKind::Select(ctx) => match self.select_scan(
                ctx.nfds,
                &ctx.reads,
                &ctx.writes,
                &ctx.excepts,
            ) {
                Ok((_, _, _, count)) if count > 0 => Some(()),
                Err(_) => Some(()),
                _ => None,
            },
            PollWaitKind::Poll(ctx) => {
                let mut bytes = ctx.bytes.clone();
                if self.poll_scan_bytes(ctx.nfds, &mut bytes) > 0 {
                    Some(())
                } else {
                    None
                }
            }
        }
    }

    /// Resumes a blocking `select`/`pselect`/`poll` syscall.
    pub(crate) fn resume_poll_wait(
        &mut self,
        kind: &PollWaitKind,
        wake: WaitWake,
        state: &mut GuestState,
    ) {
        if matches!(wake, WaitWake::Interrupted | WaitWake::Terminated) {
            return_error(state, EINTR);
            return;
        }
        match kind {
            PollWaitKind::Select(ctx) => {
                let (read_out, write_out, except_out, count) = match self.select_scan(
                    ctx.nfds,
                    &ctx.reads,
                    &ctx.writes,
                    &ctx.excepts,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        return_error(state, e);
                        return;
                    }
                };
                if let Err(e) = write_fd_set(&mut self.memory, ctx.in_ptr, &read_out)
                    .and_then(|()| write_fd_set(&mut self.memory, ctx.out_ptr, &write_out))
                    .and_then(|()| write_fd_set(&mut self.memory, ctx.ex_ptr, &except_out))
                {
                    return_error(state, e);
                    return;
                }
                return_value(state, count as u64);
            }
            PollWaitKind::Poll(ctx) => {
                let mut bytes = ctx.bytes.clone();
                let count = self.poll_scan_bytes(ctx.nfds, &mut bytes);
                if ctx.nfds > 0 && !self.memory.write_bytes(ctx.fds_ptr, &bytes) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, count as u64);
            }
        }
    }
}

