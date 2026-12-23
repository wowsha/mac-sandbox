//! Kernel-side wiring for the TTY subsystem: attaching backends, opening
//! `/dev/console` and `/dev/tty`, routing reads/writes/ioctls/fcntls and
//! delivering terminal-generated signals to the foreground process group.
//!
//! The state object and line discipline live in [`crate::tty`].

use macsandbox_arch::GuestState;
use macsandbox_vfs::ROOT_DEV;
use macsandbox_vfs::abi as vabi;
use macsandbox_vfs::abi::Stat64;

use super::{return_error, return_value};
use crate::Kernel;
use crate::abi::*;
use crate::signals::{SIGCONT, SIGHUP, SIGTTIN, SIGTTOU, SIGWINCH, SigInfo};
use crate::tty::{self as ttymod};
use crate::tty::{
    FIOASYNC, TIOCDRAIN, TIOCEXCL, TIOCFLUSH, TIOCGDRAINWAIT, TIOCGETA, TIOCGETD, TIOCGPGRP,
    TIOCGWINSZ, TIOCIXOFF, TIOCIXON, TIOCMBIC, TIOCMBIS, TIOCMGET, TIOCMSET, TIOCNOTTY, TIOCNXCL,
    TIOCOUTQ, TIOCSCTTY, TIOCSDRAINWAIT, TIOCSETA, TIOCSETAF, TIOCSETAW, TIOCSETD, TIOCSPGRP,
    TIOCSTART, TIOCSTAT, TIOCSTI, TIOCSTOP, TIOCSWINSZ, TOSTOP, TtyBackend, TtyFd, TtyRead,
};

const FREAD: i32 = 0x1;
const F_UNLCK: i16 = 2;
const FLOCK_SIZE: usize = 24;
const FLOCK_OFF_TYPE: usize = 20;
/// `_IOR('f', 122, int)` (`<sys/filio.h>`): descriptor file type (`DT_CHR`).
const FIODTYPE: u64 = 0x4004_667a;
/// `_IOR('f', 123, int)`: descriptor owner (unused on a synthetic tty).
const FIOGETOWN: u64 = 0x4004_667b;

fn normalize_guest_path(cwd: &str, path: &str) -> String {
    let mut comps: Vec<&str> = Vec::new();
    if !path.starts_with('/') {
        for part in cwd.split('/') {
            if !part.is_empty() && part != "." {
                if part == ".." {
                    comps.pop();
                } else {
                    comps.push(part);
                }
            }
        }
    }
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            comps.pop();
        } else {
            comps.push(part);
        }
    }
    if comps.is_empty() {
        "/".to_string()
    } else {
        let mut out = String::new();
        for c in comps {
            out.push('/');
            out.push_str(c);
        }
        out
    }
}

impl Kernel {
    // -- attachment ---------------------------------------------------------

    /// Attaches a TTY backend and makes it the controlling terminal of the
    /// current session. Returns false when a tty is already attached.
    pub fn attach_tty_backend(&mut self, backend: Box<dyn TtyBackend>) -> bool {
        if self.tty.is_some() {
            return false;
        }
        self.sync_current_process();
        let pid = self.pid;
        let sid = self.sid;
        let pgid = self.pgid;
        let mut tty = ttymod::Tty::new(backend);
        tty.activate();
        tty.fg_pgid = pgid;
        tty.controlling_sessions.insert(sid);
        self.tty = Some(tty);
        if let Some(rec) = self.processes.get_mut(pid) {
            rec.controlling_tty = Some("/dev/console".to_string());
        }
        true
    }

    /// Detects the Windows host console and attaches it as the guest tty.
    /// Returns false when stdin/stdout are redirected or no console exists,
    /// leaving the existing synthetic console behavior untouched.
    pub fn attach_console_if_available(&mut self) -> bool {
        match ttymod::detect_host_console() {
            Some(backend) => self.attach_tty_backend(backend),
            None => false,
        }
    }

    /// True when a kernel tty is attached to the console streams.
    pub fn tty_attached(&self) -> bool {
        self.tty.is_some()
    }

    /// True when the current session's controlling terminal is this tty.
    pub fn tty_controlling_current(&self) -> bool {
        self.tty
            .as_ref()
            .is_some_and(|t| t.controlling_sessions.contains(&self.sid))
    }

    /// Detaches `sid`'s controlling terminal association (used by `setsid`).
    pub(crate) fn tty_detach_session(&mut self, sid: i32) {
        if let Some(tty) = self.tty.as_mut() {
            tty.controlling_sessions.remove(&sid);
            if tty.controlling_sessions.is_empty() {
                tty.fg_pgid = 0;
            }
        }
        for rec in self.processes.records_mut() {
            if rec.sid == sid {
                rec.controlling_tty = None;
            }
        }
    }

    // -- descriptor classification -----------------------------------------

    /// True when `fd` is backed by the kernel tty (console streams 0/1/2 in
    /// console mode, tty overrides installed by dup2, or kernel tty fds >= 3).
    pub(crate) fn is_tty_fd(&self, fd: i32) -> bool {
        if self.tty.is_none() || fd < 0 {
            return false;
        }
        if fd < 3 {
            self.stdio_redirect[fd as usize].is_none()
        } else {
            self.tty_fds.contains_key(&fd)
        }
    }

    /// Descriptor metadata for a tty fd.
    pub(crate) fn tty_fd_info(&self, fd: i32) -> Option<TtyFd> {
        if !self.is_tty_fd(fd) {
            return None;
        }
        if fd < 3 {
            if let Some(over) = &self.stdio_tty[fd as usize] {
                return Some(over.clone());
            }
            return Some(TtyFd {
                path: "/dev/console".to_string(),
                readable: fd == 0,
                writable: fd == 1 || fd == 2,
                nonblock: self.stdio_nonblock[fd as usize],
                cloexec: false,
                stderr: fd == 2,
            });
        }
        self.tty_fds.get(&fd).cloned()
    }

    fn set_tty_nonblock(&mut self, fd: i32, value: bool) {
        if fd < 3 {
            if let Some(info) = &mut self.stdio_tty[fd as usize] {
                info.nonblock = value;
            } else {
                self.stdio_nonblock[fd as usize] = value;
            }
        } else if let Some(info) = self.tty_fds.get_mut(&fd) {
            info.nonblock = value;
        }
    }

    fn set_tty_cloexec(&mut self, fd: i32, value: bool) {
        if fd >= 3
            && let Some(info) = self.tty_fds.get_mut(&fd)
        {
            info.cloexec = value;
        }
    }

    /// Closes a kernel tty descriptor >= 3, releasing the reserved VFS slot.
    pub(crate) fn close_tty_fd(&mut self, fd: i32) -> bool {
        if self.tty_fds.remove(&fd).is_some() {
            if let Some(vfs) = self.vfs.as_mut()
                && vfs.is_reserved(fd)
            {
                vfs.release_fd(fd);
            }
            self.signals.forget_fd(fd);
            true
        } else {
            false
        }
    }

    /// `stat64` metadata for a kernel tty descriptor >= 3.
    pub(crate) fn tty_fd_stat(&self, fd: i32) -> Option<Stat64> {
        let info = self.tty_fd_info(fd)?;
        let rdev = if info.path == "/dev/console" || info.path.starts_with("/dev/std") {
            0x0300_0007
        } else {
            0x0300_0008
        };
        Some(Stat64 {
            st_dev: ROOT_DEV,
            st_mode: vabi::S_IFCHR | 0o620,
            st_nlink: 1,
            st_ino: 0x5454_5900_0000_0000 | (fd as u64 + 1),
            st_rdev: rdev,
            st_blksize: 4096,
            ..Default::default()
        })
    }

    /// Returns the canonical path when `path` names one of the kernel tty
    /// special files (`/dev/console`, `/dev/tty`, `/dev/stdin/out/err`).
    fn special_tty_path(&self, path: &str) -> Option<&'static str> {
        let cwd: String = match self.vfs.as_ref() {
            Some(vfs) => vfs.getcwd().to_owned(),
            None => "/".to_string(),
        };
        let canonical = normalize_guest_path(&cwd, path);
        match canonical.as_str() {
            "/dev/console" => Some("/dev/console"),
            "/dev/tty" => Some("/dev/tty"),
            "/dev/stdin" => Some("/dev/stdin"),
            "/dev/stdout" => Some("/dev/stdout"),
            "/dev/stderr" => Some("/dev/stderr"),
            _ => None,
        }
    }

    /// Intercepts opens of the tty special files. Returns `None` to let the
    /// normal VFS open path run (`/dev/console` without an attached tty keeps
    /// its previous placeholder device behavior).
    pub(crate) fn tty_try_open(&mut self, path: &str, flags: i32) -> Option<Result<i32, u64>> {
        let name = self.special_tty_path(path)?;
        match name {
            "/dev/console" => {
                self.tty.as_ref()?;
            }
            "/dev/tty" => {
                if self.tty.is_none() || !self.tty_controlling_current() {
                    return Some(Err(ENXIO));
                }
            }
            _ => {
                if self.tty.is_none() {
                    // Without an attached console, let the VFS resolve
                    // /dev/stdin|stdout|stderr through its /dev/fd aliases
                    // (redirected slots and the synthetic console).
                    return None;
                }
            }
        }
        // Access mode must be valid (O_RDONLY/O_WRONLY/O_RDWR).
        if flags & vabi::O_ACCMODE == vabi::O_ACCMODE {
            return Some(Err(EINVAL));
        }
        let fd = match self.vfs.as_mut() {
            Some(vfs) => match vfs.reserve_fd() {
                Ok(fd) => fd,
                Err(e) => return Some(Err(e.errno())),
            },
            None => return Some(Err(EBADF)),
        };
        let info = TtyFd::from_open_flags(name, flags);
        self.tty_fds.insert(fd, info);
        Some(Ok(fd))
    }

    // -- dup helpers --------------------------------------------------------

    fn alloc_tty_fd_slot(&mut self, min_fd: i32) -> Result<i32, u64> {
        let min_fd = min_fd.max(3);
        let mut skipped: Vec<i32> = Vec::new();
        let result = loop {
            let Some(vfs) = self.vfs.as_mut() else {
                break Err(EBADF);
            };
            match vfs.reserve_fd() {
                Ok(fd) if fd >= min_fd => break Ok(fd),
                Ok(fd) => skipped.push(fd),
                Err(e) => break Err(e.errno()),
            }
        };
        if let Some(vfs) = self.vfs.as_mut() {
            for fd in skipped {
                vfs.release_fd(fd);
            }
        }
        result
    }

    fn claim_tty_fd_slot(&mut self, fd: i32) -> Result<(), u64> {
        if !(3..1024).contains(&fd) {
            return Err(EBADF);
        }
        self.tty_fds.remove(&fd);
        let Some(vfs) = self.vfs.as_mut() else {
            return Err(EBADF);
        };
        vfs.reserve_fd_at(fd).map_err(|e| e.errno())?;
        self.signals.forget_fd(fd);
        Ok(())
    }

    /// Duplicates a kernel tty fd (used by `dup` and `fcntl(F_DUPFD)`).
    pub(crate) fn tty_dup_fd_from(
        &mut self,
        fd: i32,
        min_fd: i32,
        cloexec: bool,
    ) -> Option<Result<i32, u64>> {
        let info = self.tty_fd_info(fd)?;
        if min_fd < 0 {
            return Some(Err(EINVAL));
        }
        let newfd = match self.alloc_tty_fd_slot(min_fd) {
            Ok(fd) => fd,
            Err(e) => return Some(Err(e)),
        };
        let mut new_info = info;
        new_info.cloexec = cloexec;
        self.tty_fds.insert(newfd, new_info);
        Some(Ok(newfd))
    }

    pub(crate) fn tty_dup_fd(&mut self, fd: i32) -> Option<Result<i32, u64>> {
        self.tty_dup_fd_from(fd, 3, false)
    }

    /// `dup2` handling when either endpoint is a kernel tty fd.
    pub(crate) fn tty_dup2(&mut self, from: i32, to: i32) -> Option<Result<i32, u64>> {
        let from_tty = self.is_tty_fd(from);
        let to_tty = self.is_tty_fd(to);
        if !from_tty && !to_tty {
            return None;
        }
        if from_tty {
            let Some(info) = self.tty_fd_info(from) else {
                return Some(Err(EBADF));
            };
            if from == to {
                return Some(Ok(to));
            }
            if to < 0 {
                return Some(Err(EBADF));
            }
            if to < 3 {
                // Replace any VFS redirect on this console slot and install
                // the tty open file description.
                self.clear_stdio_redirect(to);
                self.stdio_tty[to as usize] = Some(info);
                self.stdio_nonblock[to as usize] = false;
                return Some(Ok(to));
            }
            if let Err(e) = self.claim_tty_fd_slot(to) {
                return Some(Err(e));
            }
            self.tty_fds.insert(to, info);
            return Some(Ok(to));
        }
        // Target is tty but source is not: release the target tty slot so the
        // normal VFS/kqueue dup2 path can claim it.
        if to < 3 {
            self.stdio_tty[to as usize] = None;
            self.stdio_nonblock[to as usize] = false;
            return None;
        }
        if self.tty_fds.remove(&to).is_some() {
            if let Some(vfs) = self.vfs.as_mut()
                && vfs.is_reserved(to)
            {
                vfs.release_fd(to);
            }
            self.signals.forget_fd(to);
        }
        None
    }

    // -- signal delivery ----------------------------------------------------

    /// Delivers one terminal-generated signal to the foreground process
    /// group (or to the current process in the single-process model).
    pub(crate) fn deliver_tty_signal_to_fg(&mut self, sig: u32) {
        let fg = self.tty.as_ref().map(|t| t.fg_pgid).unwrap_or(0);
        self.deliver_tty_signal_to_pgrp(fg, sig);
    }

    fn deliver_tty_signal_to_pgrp(&mut self, fg: i32, sig: u32) {
        if fg == 0 || fg == self.pgid {
            self.signals
                .post_process(sig, SigInfo::user(sig, 0, self.uid));
            self.kqueue_notify_signal(sig);
            return;
        }
        let targets: Vec<i32> = self
            .processes
            .records()
            .filter(|r| r.pgid == fg && r.state.is_alive() && r.pid != self.pid)
            .map(|r| r.pid)
            .collect();
        for pid in targets {
            self.kernel_deliver_signal(pid, sig, 0, 0);
        }
    }

    pub(crate) fn deliver_tty_pending_signals(&mut self) {
        let signals = match self.tty.as_mut() {
            Some(tty) => tty.take_signals(),
            None => return,
        };
        for sig in signals {
            self.deliver_tty_signal_to_fg(sig);
        }
    }

    fn tty_is_background(&self) -> bool {
        match self.tty.as_ref() {
            Some(tty) => tty.fg_pgid != 0 && tty.fg_pgid != self.pgid,
            None => false,
        }
    }

    // -- read / write / poll ------------------------------------------------

    /// Reads from a kernel tty descriptor into `out`. Returns bytes read or a
    /// Darwin errno (`EAGAIN`, `EINTR`, `EBADF`, ...).
    pub(crate) fn tty_read_fd(&mut self, fd: i32, out: &mut [u8]) -> Result<usize, u64> {
        let Some(info) = self.tty_fd_info(fd) else {
            return Err(EBADF);
        };
        if !info.readable {
            return Err(EBADF);
        }
        if self.tty_is_background() {
            self.signals
                .post_process(SIGTTIN, SigInfo::user(SIGTTIN, self.pid, self.uid));
            self.kqueue_notify_signal(SIGTTIN);
            return Err(EINTR);
        }
        let nonblock = info.nonblock;
        let Some(tty) = self.tty.as_mut() else {
            return Err(EBADF);
        };
        let result = tty.read(out, nonblock);
        self.deliver_tty_pending_signals();
        match result {
            TtyRead::Bytes(n) => Ok(n),
            TtyRead::Eof => Ok(0),
            TtyRead::WouldBlock => Err(EAGAIN),
            TtyRead::Interrupted => Err(EINTR),
            TtyRead::Error(e) => Err(e),
        }
    }

    /// Writes to a kernel tty descriptor with termios output processing.
    pub(crate) fn tty_write_fd(&mut self, fd: i32, data: &[u8]) -> Result<usize, u64> {
        let Some(info) = self.tty_fd_info(fd) else {
            return Err(EBADF);
        };
        if !info.writable {
            return Err(EBADF);
        }
        if self.tty_is_background()
            && self
                .tty
                .as_ref()
                .is_some_and(|t| t.termios.c_lflag & TOSTOP != 0)
        {
            self.signals
                .post_process(SIGTTOU, SigInfo::user(SIGTTOU, self.pid, self.uid));
            self.kqueue_notify_signal(SIGTTOU);
            return Err(EINTR);
        }
        let Some(tty) = self.tty.as_mut() else {
            return Err(EBADF);
        };
        let result = tty.write(data, info.stderr);
        self.deliver_tty_pending_signals();
        match result {
            Ok(n) => Ok(n),
            Err(e) => Err(e),
        }
    }

    /// Polls the backend non-blockingly and returns `(readable, writable)`
    /// for a tty fd, or `None` when `fd` is not a tty.
    pub(crate) fn tty_poll_ready(&mut self, fd: i32) -> Option<(bool, bool)> {
        let info = self.tty_fd_info(fd)?;
        let readable = if info.readable {
            self.tty.as_mut().is_some_and(|tty| tty.poll_readable())
        } else {
            false
        };
        self.deliver_tty_pending_signals();
        Some((readable, info.writable))
    }

    /// Waits for host input on a tty fd up to `timeout` (used by select/poll
    /// when no descriptor is ready yet).
    pub(crate) fn tty_wait_input(&mut self, timeout: Option<std::time::Duration>) -> bool {
        match self.tty.as_mut() {
            Some(tty) => tty.wait_input(timeout),
            None => false,
        }
    }

    // -- ioctl --------------------------------------------------------------

    fn ioctl_get_i32(&self, arg: u64) -> Result<i32, u64> {
        self.memory.read_u32(arg).map(|v| v as i32).ok_or(EFAULT)
    }

    fn ioctl_put_i32(&mut self, arg: u64, value: i32) -> Result<(), u64> {
        if self.memory.write_u32(arg, value as u32) {
            Ok(())
        } else {
            Err(EFAULT)
        }
    }

    /// Handles `ioctl` for a kernel tty descriptor. Always sets the syscall
    /// return state and returns true when `fd` is a tty fd.
    pub(crate) fn tty_ioctl(
        &mut self,
        fd: i32,
        req: u64,
        arg: u64,
        state: &mut GuestState,
    ) -> bool {
        let Some(info) = self.tty_fd_info(fd) else {
            return false;
        };
        let result: Result<(), u64> = match req {
            FIONREAD => {
                let n = self
                    .tty
                    .as_ref()
                    .map(|t| t.readable_bytes() as i32)
                    .unwrap_or(0);
                self.ioctl_put_i32(arg, n)
            }
            FIONBIO => match self.ioctl_get_i32(arg) {
                Ok(v) => {
                    self.set_tty_nonblock(fd, v != 0);
                    Ok(())
                }
                Err(e) => Err(e),
            },
            TIOCGETA => {
                let bytes = match self.tty.as_ref() {
                    Some(tty) => tty.termios.encode(),
                    None => return true,
                };
                if self.memory.write_bytes(arg, &bytes) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            TIOCSETA | TIOCSETAW | TIOCSETAF => {
                let Some(raw) = self.memory.read_bytes(arg, 72) else {
                    return_error(state, EFAULT);
                    return true;
                };
                let Some(new_termios) = ttymod::Termios::decode(raw) else {
                    return_error(state, EINVAL);
                    return true;
                };
                if let Some(tty) = self.tty.as_mut() {
                    tty.set_termios(new_termios, req == TIOCSETAF);
                }
                Ok(())
            }
            TIOCGETD => self.ioctl_put_i32(arg, 0),
            TIOCSETD => match self.ioctl_get_i32(arg) {
                Ok(0) => Ok(()),
                Ok(_) => Err(ENXIO),
                Err(e) => Err(e),
            },
            TIOCGWINSZ => {
                let ws = match self.tty.as_mut() {
                    Some(tty) => tty.refresh_winsize(),
                    None => ttymod::Winsize::default(),
                };
                if self.memory.write_bytes(arg, &ws.encode()) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            TIOCSWINSZ => {
                let Some(raw) = self.memory.read_bytes(arg, 8) else {
                    return_error(state, EFAULT);
                    return true;
                };
                let Some(ws) = ttymod::Winsize::decode(raw) else {
                    return_error(state, EINVAL);
                    return true;
                };
                let changed = match self.tty.as_mut() {
                    Some(tty) => tty.set_winsize(ws),
                    None => false,
                };
                if changed {
                    self.deliver_tty_signal_to_fg(SIGWINCH);
                }
                Ok(())
            }
            TIOCGPGRP => {
                if !self.tty_controlling_current() {
                    Err(ENOTTY)
                } else {
                    let pgid = self.tty.as_ref().map(|t| t.fg_pgid).unwrap_or(0);
                    self.ioctl_put_i32(arg, pgid)
                }
            }
            TIOCSPGRP => {
                if !self.tty_controlling_current() {
                    Err(ENOTTY)
                } else {
                    match self.ioctl_get_i32(arg) {
                        Err(e) => Err(e),
                        Ok(new_pgid) if new_pgid <= 0 => Err(EINVAL),
                        Ok(new_pgid) => {
                            let ok = new_pgid == self.pgid
                                || self
                                    .processes
                                    .records()
                                    .any(|r| r.pgid == new_pgid && r.sid == self.sid);
                            let belongs_other_session =
                                !ok && self.processes.records().any(|r| r.pgid == new_pgid);
                            if ok {
                                if let Some(tty) = self.tty.as_mut() {
                                    tty.fg_pgid = new_pgid;
                                }
                                Ok(())
                            } else if belongs_other_session {
                                Err(EPERM)
                            } else {
                                Err(EINVAL)
                            }
                        }
                    }
                }
            }
            TIOCSCTTY => {
                if self.sid != self.pid {
                    Err(EPERM)
                } else if self.tty_controlling_current() {
                    Ok(())
                } else {
                    let occupied = self
                        .tty
                        .as_ref()
                        .is_some_and(|t| !t.controlling_sessions.is_empty());
                    if occupied {
                        Err(EPERM)
                    } else {
                        let sid = self.sid;
                        let pgid = self.pgid;
                        let pid = self.pid;
                        if let Some(tty) = self.tty.as_mut() {
                            tty.controlling_sessions.insert(sid);
                            if tty.fg_pgid == 0 {
                                tty.fg_pgid = pgid;
                            }
                        }
                        if let Some(rec) = self.processes.get_mut(pid) {
                            rec.controlling_tty = Some("/dev/console".to_string());
                        }
                        Ok(())
                    }
                }
            }
            TIOCNOTTY => {
                if !self.tty_controlling_current() {
                    Err(ENOTTY)
                } else {
                    let old_fg = self.tty.as_ref().map(|t| t.fg_pgid).unwrap_or(0);
                    let is_leader = self.sid == self.pid;
                    let sid = self.sid;
                    let pid = self.pid;
                    if let Some(tty) = self.tty.as_mut() {
                        tty.controlling_sessions.remove(&sid);
                        if is_leader {
                            tty.fg_pgid = 0;
                        }
                    }
                    if let Some(rec) = self.processes.get_mut(pid) {
                        rec.controlling_tty = None;
                    }
                    if is_leader && old_fg != 0 {
                        // Session leader disconnect: hang up the foreground
                        // group and resume it.
                        self.deliver_tty_signal_to_pgrp(old_fg, SIGHUP);
                        self.deliver_tty_signal_to_pgrp(old_fg, SIGCONT);
                    }
                    Ok(())
                }
            }
            TIOCFLUSH => match self.ioctl_get_i32(arg) {
                Ok(flags) => {
                    let flags = if flags == 0 { FREAD | 0x2 } else { flags };
                    if flags & FREAD != 0
                        && let Some(tty) = self.tty.as_mut()
                    {
                        tty.flush_input();
                    }
                    Ok(())
                }
                Err(e) => Err(e),
            },
            TIOCSTART | TIOCIXON => {
                if let Some(tty) = self.tty.as_mut() {
                    tty.start_output();
                }
                Ok(())
            }
            TIOCSTOP | TIOCIXOFF => {
                if let Some(tty) = self.tty.as_mut() {
                    tty.stop_output();
                }
                Ok(())
            }
            TIOCOUTQ | TIOCGDRAINWAIT | TIOCMGET | FIODTYPE => {
                let value = if req == FIODTYPE { 2 } else { 0 }; // DT_CHR
                self.ioctl_put_i32(arg, value)
            }
            FIOGETOWN => self.ioctl_put_i32(arg, 0),
            TIOCDRAIN | TIOCSTAT => Ok(()),
            TIOCEXCL => {
                if let Some(tty) = self.tty.as_mut() {
                    tty.exclusive = true;
                }
                Ok(())
            }
            TIOCNXCL => {
                if let Some(tty) = self.tty.as_mut() {
                    tty.exclusive = false;
                }
                Ok(())
            }
            TIOCMSET | TIOCMBIS | TIOCMBIC | FIOASYNC | TIOCSDRAINWAIT => {
                // Modem/async/drain-wait settings are accepted no-ops on the
                // synthetic console.
                match self.memory.read_u32(arg) {
                    Some(_) => Ok(()),
                    None => Err(EFAULT),
                }
            }
            TIOCSTI => {
                let Some(bytes) = self.memory.read_bytes(arg, 1) else {
                    return_error(state, EFAULT);
                    return true;
                };
                if self.euid != 0 && !info.readable {
                    Err(EPERM)
                } else {
                    if let Some(tty) = self.tty.as_mut() {
                        tty.inject_byte(bytes[0]);
                    }
                    self.deliver_tty_pending_signals();
                    Ok(())
                }
            }
            _ => Err(ENOTTY),
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
        true
    }

    // -- fcntl --------------------------------------------------------------

    fn tty_status_flags(&self, fd: i32, info: &TtyFd) -> u64 {
        let access = if fd < 3 && info.path == "/dev/console" {
            if fd == 0 {
                vabi::O_RDONLY
            } else {
                vabi::O_WRONLY
            }
        } else if info.readable && info.writable {
            vabi::O_RDWR
        } else if info.readable {
            vabi::O_RDONLY
        } else {
            vabi::O_WRONLY
        };
        let mut flags = access as u64;
        if info.nonblock {
            flags |= vabi::O_NONBLOCK as u64;
        }
        flags
    }

    /// Handles `fcntl` on a kernel tty descriptor. Returns true when `fd` is
    /// a tty fd (and sets the syscall result).
    pub(crate) fn tty_fcntl(
        &mut self,
        state: &mut GuestState,
        fd: i32,
        cmd: i32,
        arg: u64,
    ) -> bool {
        let Some(info) = self.tty_fd_info(fd) else {
            return false;
        };
        let result: Result<u64, u64> = match cmd {
            vabi::F_GETFD => Ok(if info.cloexec {
                vabi::FD_CLOEXEC as u64
            } else {
                0
            }),
            vabi::F_SETFD => {
                self.set_tty_cloexec(fd, arg & vabi::FD_CLOEXEC as u64 != 0);
                Ok(0)
            }
            vabi::F_GETFL => Ok(self.tty_status_flags(fd, &info)),
            vabi::F_SETFL => {
                self.set_tty_nonblock(fd, arg & vabi::O_NONBLOCK as u64 != 0);
                Ok(0)
            }
            vabi::F_GETOWN | vabi::F_SETOWN => Ok(0),
            vabi::F_GETPATH | vabi::F_GETPATH_NOFIRMLINK | vabi::F_GETPATH_MTMINFO => {
                let mut bytes = info.path.clone().into_bytes();
                bytes.push(0);
                if bytes.len() > vabi::MAXPATHLEN {
                    Err(ENAMETOOLONG)
                } else if self.memory.write_bytes(arg, &bytes) {
                    Ok(0)
                } else {
                    Err(EFAULT)
                }
            }
            vabi::F_DUPFD | vabi::F_DUPFD_CLOEXEC => {
                match self.tty_dup_fd_from(fd, arg as i32, cmd == vabi::F_DUPFD_CLOEXEC) {
                    Some(Ok(newfd)) => Ok(newfd as u64),
                    Some(Err(e)) => Err(e),
                    None => Err(EBADF),
                }
            }
            vabi::F_SETNOSIGPIPE => {
                self.signals.set_nosigpipe(fd, arg != 0);
                Ok(0)
            }
            vabi::F_GETNOSIGPIPE => Ok(u64::from(self.signals.nosigpipe(fd))),
            vabi::F_GETLK | vabi::F_OFD_GETLK | vabi::F_GETLKPID => {
                let mut lock = [0u8; FLOCK_SIZE];
                lock[FLOCK_OFF_TYPE..FLOCK_OFF_TYPE + 2].copy_from_slice(&F_UNLCK.to_le_bytes());
                if self.memory.write_bytes(arg, &lock) {
                    Ok(0)
                } else {
                    Err(EFAULT)
                }
            }
            vabi::F_FULLFSYNC
            | vabi::F_BARRIERFSYNC
            | vabi::F_FLUSH_DATA
            | vabi::F_CHKCLEAN
            | vabi::F_NOCACHE
            | vabi::F_RDAHEAD
            | vabi::F_SETLK
            | vabi::F_SETLKW
            | vabi::F_OFD_SETLK
            | vabi::F_OFD_SETLKW => Ok(0),
            _ => Err(EBADF),
        };
        match result {
            Ok(value) => return_value(state, value),
            Err(e) => return_error(state, e),
        }
        true
    }
}
