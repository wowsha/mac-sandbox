//! Kernel-side wiring for the TTY subsystem: attaching backends, managing
//! the console tty and BSD pseudo-terminals (`/dev/ptmx`, `/dev/pts/N`),
//! routing reads/writes/ioctls/fcntls and delivering terminal-generated
//! signals to the foreground process group.
//!
//! The state object and line discipline live in [`crate::tty`].

use std::time::Duration;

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
    TIOCGPTN, TIOCGWINSZ, TIOCIXOFF, TIOCIXON, TIOCMBIC, TIOCMBIS, TIOCMGET, TIOCMSET, TIOCNOTTY,
    TIOCNXCL, TIOCOUTQ, TIOCPKT, TIOCPTYGNAME, TIOCPTYGRANT, TIOCPTYUNLK, TIOCSCTTY,
    TIOCSDRAINWAIT, TIOCSETA, TIOCSETAF, TIOCSETAW, TIOCSETD, TIOCSIG, TIOCSPGRP, TIOCSPTLCK,
    TIOCSTART, TIOCSTAT, TIOCSTI, TIOCSTOP, TIOCSWINSZ, TOSTOP, TtyBackend, TtyEndpoint, TtyFd,
    TtyRead, pty_slave_path,
};

const FREAD: i32 = 0x1;
const FWRITE: i32 = 0x2;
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

/// Parsed pseudo-terminal path under `/dev`.
enum PtyPath {
    Ptmx,
    PtsDir,
    Slave(u32),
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

    /// The controlling terminal endpoint of the current session, if any.
    pub fn tty_controlling_endpoint(&self) -> Option<TtyEndpoint> {
        if self
            .tty
            .as_ref()
            .is_some_and(|t| t.controlling_sessions.contains(&self.sid))
        {
            return Some(TtyEndpoint::Console);
        }
        for (id, pty) in &self.ptys {
            if pty.slave.controlling_sessions.contains(&self.sid) {
                return Some(TtyEndpoint::PtySlave(*id));
            }
        }
        None
    }

    /// True when the current session's controlling terminal is a tty.
    pub fn tty_controlling_current(&self) -> bool {
        self.tty_controlling_endpoint().is_some()
    }

    fn endpoint_controlling_current(&self, endpoint: TtyEndpoint) -> bool {
        match endpoint {
            TtyEndpoint::Console => self
                .tty
                .as_ref()
                .is_some_and(|t| t.controlling_sessions.contains(&self.sid)),
            TtyEndpoint::PtySlave(id) | TtyEndpoint::PtyMaster(id) => self
                .ptys
                .get(&id)
                .is_some_and(|p| p.slave.controlling_sessions.contains(&self.sid)),
        }
    }

    fn endpoint_tty(&self, endpoint: TtyEndpoint) -> Option<&ttymod::Tty> {
        match endpoint {
            TtyEndpoint::Console => self.tty.as_ref(),
            TtyEndpoint::PtySlave(id) | TtyEndpoint::PtyMaster(id) => {
                self.ptys.get(&id).map(|p| &p.slave)
            }
        }
    }

    fn endpoint_tty_mut(&mut self, endpoint: TtyEndpoint) -> Option<&mut ttymod::Tty> {
        match endpoint {
            TtyEndpoint::Console => self.tty.as_mut(),
            TtyEndpoint::PtySlave(id) | TtyEndpoint::PtyMaster(id) => {
                self.ptys.get_mut(&id).map(|p| &mut p.slave)
            }
        }
    }

    fn endpoint_fg_pgid(&self, endpoint: TtyEndpoint) -> i32 {
        self.endpoint_tty(endpoint).map(|t| t.fg_pgid).unwrap_or(0)
    }

    fn endpoint_path(endpoint: TtyEndpoint) -> String {
        match endpoint {
            TtyEndpoint::Console => "/dev/console".to_string(),
            TtyEndpoint::PtySlave(id) | TtyEndpoint::PtyMaster(id) => pty_slave_path(id),
        }
    }

    /// Detaches `sid`'s controlling terminal association (used by `setsid`).
    pub(crate) fn tty_detach_session(&mut self, sid: i32) {
        if let Some(tty) = self.tty.as_mut() {
            tty.controlling_sessions.remove(&sid);
            if tty.controlling_sessions.is_empty() {
                tty.fg_pgid = 0;
            }
        }
        let ids: Vec<u32> = self.ptys.keys().copied().collect();
        for id in ids {
            if let Some(pty) = self.ptys.get_mut(&id) {
                pty.slave.controlling_sessions.remove(&sid);
                if pty.slave.controlling_sessions.is_empty() {
                    pty.slave.fg_pgid = 0;
                }
            }
        }
        for rec in self.processes.records_mut() {
            if rec.sid == sid {
                rec.controlling_tty = None;
            }
        }
    }

    /// Session-leader exit / terminal hangup: detach `sid` from every
    /// controlling terminal whose foreground group was that session and send
    /// SIGHUP + SIGCONT to the orphaned foreground process group (including
    /// members published by other host workers).
    pub(crate) fn tty_hangup_session(&mut self, sid: i32) {
        let mut hangup_fgs: Vec<i32> = Vec::new();
        if let Some(tty) = self.tty.as_mut()
            && tty.controlling_sessions.remove(&sid)
            && tty.controlling_sessions.is_empty()
        {
            let fg = tty.fg_pgid;
            tty.fg_pgid = 0;
            if fg > 0 {
                hangup_fgs.push(fg);
            }
        }
        let ids: Vec<u32> = self.ptys.keys().copied().collect();
        for id in ids {
            if let Some(pty) = self.ptys.get_mut(&id)
                && pty.slave.controlling_sessions.remove(&sid)
                && pty.slave.controlling_sessions.is_empty()
            {
                let fg = pty.slave.fg_pgid;
                pty.slave.fg_pgid = 0;
                if fg > 0 {
                    hangup_fgs.push(fg);
                }
            }
        }
        for rec in self.processes.records_mut() {
            if rec.sid == sid {
                rec.controlling_tty = None;
            }
        }
        hangup_fgs.sort_unstable();
        hangup_fgs.dedup();
        for fg in hangup_fgs {
            self.deliver_tty_signal_to_pgrp(fg, SIGHUP);
            self.deliver_tty_signal_to_pgrp(fg, SIGCONT);
        }
    }

    fn acquire_controlling_tty(&mut self, endpoint: TtyEndpoint, path: &str, force_fg: bool) {
        let sid = self.sid;
        let pgid = self.pgid;
        let pid = self.pid;
        if let Some(tty) = self.endpoint_tty_mut(endpoint) {
            tty.controlling_sessions.insert(sid);
            if force_fg || tty.fg_pgid == 0 {
                tty.fg_pgid = pgid;
            }
        }
        if let Some(rec) = self.processes.get_mut(pid) {
            rec.controlling_tty = Some(path.to_string());
        }
    }

    // -- pty registry -------------------------------------------------------

    fn endpoint_fd_count(&self, endpoint: TtyEndpoint) -> usize {
        self.tty_fds
            .values()
            .filter(|i| i.endpoint == endpoint)
            .count()
            + self
                .stdio_tty
                .iter()
                .flatten()
                .filter(|i| i.endpoint == endpoint)
                .count()
    }

    /// Recomputes pty master/slave descriptor counts after any tty fd table
    /// change, triggering slave hangup on master close and releasing fully
    /// closed pairs (their ids become reusable).
    pub(crate) fn sync_ptys(&mut self) {
        if self.ptys.is_empty() {
            return;
        }
        let ids: Vec<u32> = self.ptys.keys().copied().collect();
        let mut hangup_fgs: Vec<i32> = Vec::new();
        let mut remove: Vec<u32> = Vec::new();
        for id in ids {
            let master_fds = self.endpoint_fd_count(TtyEndpoint::PtyMaster(id));
            let slave_fds = self.endpoint_fd_count(TtyEndpoint::PtySlave(id));
            let Some(pty) = self.ptys.get_mut(&id) else {
                continue;
            };
            let old_m = pty.master_fds;
            let old_s = pty.slave_fds;
            pty.master_fds = master_fds;
            pty.slave_fds = slave_fds;
            if old_m == 0 && master_fds > 0 {
                pty.master_open = true;
                pty.master_closed = false;
                pty.queues.borrow_mut().master_closed = false;
            }
            if old_m > 0 && master_fds == 0 && !pty.master_closed {
                pty.master_open = false;
                pty.master_closed = true;
                let fg = pty.slave.fg_pgid;
                pty.hangup_slave();
                hangup_fgs.push(fg);
            }
            if old_s > 0 && slave_fds == 0 && !pty.slave_closed {
                pty.slave_open = false;
                pty.slave_closed = true;
                pty.queues.borrow_mut().slave_closed = true;
            }
            if old_s == 0 && slave_fds > 0 {
                if pty.slave_closed {
                    pty.reset_slave();
                    pty.slave_closed = false;
                    pty.queues.borrow_mut().slave_closed = false;
                }
                pty.slave_open = true;
                pty.slave_ever_opened = true;
                pty.slave_closed = false;
            }
            if master_fds == 0 && slave_fds == 0 && (old_m > 0 || old_s > 0) {
                remove.push(id);
            }
        }
        for id in remove {
            self.ptys.remove(&id);
        }
        for fg in hangup_fgs {
            self.deliver_tty_signal_to_pgrp(fg, SIGHUP);
            self.deliver_tty_signal_to_pgrp(fg, SIGCONT);
        }
    }

    // -- descriptor classification -----------------------------------------

    /// True when `fd` is backed by a kernel tty (console streams 0/1/2 in
    /// console mode, tty overrides installed by dup2, or kernel tty fds >= 3).
    pub(crate) fn is_tty_fd(&self, fd: i32) -> bool {
        if fd < 0 {
            return false;
        }
        if fd < 3 {
            self.stdio_tty[fd as usize].is_some()
                || (self.tty.is_some() && self.stdio_redirect[fd as usize].is_none())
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
                endpoint: TtyEndpoint::Console,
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
            self.sync_ptys();
            true
        } else {
            false
        }
    }

    /// `stat64` metadata for a kernel tty descriptor (console or pty).
    pub(crate) fn tty_fd_stat(&self, fd: i32) -> Option<Stat64> {
        let info = self.tty_fd_info(fd)?;
        match info.endpoint {
            TtyEndpoint::PtyMaster(_) => Some(Stat64 {
                st_dev: ROOT_DEV,
                st_mode: vabi::S_IFCHR | 0o666,
                st_nlink: 1,
                st_ino: 0x5054_4d58_0000_0001,
                st_rdev: 0x1100_0000,
                st_blksize: 4096,
                ..Default::default()
            }),
            TtyEndpoint::PtySlave(id) => Some(Stat64 {
                st_dev: ROOT_DEV,
                st_mode: vabi::S_IFCHR | 0o620,
                st_nlink: 1,
                st_ino: 0x5054_5300_0001_0000 | id as u64,
                st_rdev: 0x1000_0000 | id as i32,
                st_blksize: 4096,
                ..Default::default()
            }),
            TtyEndpoint::Console => {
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
        }
    }

    // -- pty path metadata (`stat`/`access`) --------------------------------

    fn classify_pty_path(&self, canonical: &str) -> Option<Result<PtyPath, u64>> {
        if canonical == "/dev/ptmx" {
            return Some(Ok(PtyPath::Ptmx));
        }
        if canonical == "/dev/pts" {
            return Some(Ok(PtyPath::PtsDir));
        }
        if let Some(rest) = canonical.strip_prefix("/dev/pts/") {
            if !rest.is_empty()
                && rest.bytes().all(|b| b.is_ascii_digit())
                && let Ok(id) = rest.parse::<u32>()
                && self.ptys.contains_key(&id)
            {
                return Some(Ok(PtyPath::Slave(id)));
            }
            return Some(Err(ENOENT));
        }
        if canonical == "/dev/ttys" {
            return Some(Err(ENOENT));
        }
        if let Some(rest) = canonical.strip_prefix("/dev/ttys") {
            if !rest.is_empty()
                && rest.bytes().all(|b| b.is_ascii_digit())
                && let Ok(id) = rest.parse::<u32>()
                && self.ptys.contains_key(&id)
            {
                return Some(Ok(PtyPath::Slave(id)));
            }
            return Some(Err(ENOENT));
        }
        None
    }

    /// Synthetic metadata for `/dev/ptmx`, `/dev/pts` and `/dev/pts/<id>`
    /// (plus the `/dev/ttysNNN` alias). Returns `None` for other paths.
    pub(crate) fn pty_path_stat(&self, path: &str, _follow: bool) -> Option<Result<Stat64, u64>> {
        let cwd: String = self
            .vfs
            .as_ref()
            .map(|v| v.getcwd().to_owned())
            .unwrap_or_else(|| "/".to_string());
        let canonical = normalize_guest_path(&cwd, path);
        let parsed = self.classify_pty_path(&canonical)?;
        Some(match parsed {
            Err(e) => Err(e),
            Ok(PtyPath::Ptmx) => Ok(Stat64 {
                st_dev: ROOT_DEV,
                st_mode: vabi::S_IFCHR | 0o666,
                st_nlink: 1,
                st_ino: 0x5054_4d58_0000_0001,
                st_rdev: 0x1100_0000,
                st_blksize: 4096,
                ..Default::default()
            }),
            Ok(PtyPath::PtsDir) => Ok(Stat64 {
                st_dev: ROOT_DEV,
                st_mode: vabi::S_IFDIR | 0o755,
                st_nlink: 2,
                st_ino: 0x5054_5300_0000_0000,
                st_blksize: 4096,
                ..Default::default()
            }),
            Ok(PtyPath::Slave(id)) => Ok(Stat64 {
                st_dev: ROOT_DEV,
                st_mode: vabi::S_IFCHR | 0o620,
                st_nlink: 1,
                st_ino: 0x5054_5300_0001_0000 | id as u64,
                st_rdev: 0x1000_0000 | id as i32,
                st_blksize: 4096,
                ..Default::default()
            }),
        })
    }

    /// `access`/`faccessat` for the synthetic pty device nodes.
    pub(crate) fn pty_path_access(&self, path: &str, amode: i32) -> Option<Result<(), u64>> {
        let cwd: String = self
            .vfs
            .as_ref()
            .map(|v| v.getcwd().to_owned())
            .unwrap_or_else(|| "/".to_string());
        let canonical = normalize_guest_path(&cwd, path);
        let parsed = self.classify_pty_path(&canonical)?;
        Some(match parsed {
            Err(e) => Err(e),
            Ok(PtyPath::Ptmx) | Ok(PtyPath::Slave(_)) => {
                if amode & vabi::X_OK != 0 && amode & (vabi::R_OK | vabi::W_OK) == 0 {
                    Err(EACCES)
                } else {
                    Ok(())
                }
            }
            Ok(PtyPath::PtsDir) => Ok(()),
        })
    }

    // -- open routing -------------------------------------------------------

    fn open_tty_endpoint(
        &mut self,
        endpoint: TtyEndpoint,
        path: &str,
        flags: i32,
    ) -> Result<i32, u64> {
        let fd = match self.vfs.as_mut() {
            Some(vfs) => vfs.reserve_fd().map_err(|e| e.errno())?,
            None => return Err(EBADF),
        };
        let info = TtyFd::from_open_flags(path, flags).with_endpoint(endpoint);
        self.tty_fds.insert(fd, info);
        self.sync_ptys();
        Ok(fd)
    }

    fn open_ptmx(&mut self, flags: i32) -> Result<i32, u64> {
        let id = (0..ttymod::PTY_MAX)
            .find(|id| !self.ptys.contains_key(id))
            .ok_or(EMFILE)?;
        let fd = match self.vfs.as_mut() {
            Some(vfs) => vfs.reserve_fd().map_err(|e| e.errno())?,
            None => return Err(EBADF),
        };
        self.ptys.insert(id, ttymod::Pty::new(id));
        let info =
            TtyFd::from_open_flags("/dev/ptmx", flags).with_endpoint(TtyEndpoint::PtyMaster(id));
        self.tty_fds.insert(fd, info);
        self.sync_ptys();
        Ok(fd)
    }

    fn open_pty_slave(&mut self, id: u32, flags: i32) -> Result<i32, u64> {
        let Some(pty) = self.ptys.get(&id) else {
            return Err(ENXIO);
        };
        if !pty.unlocked {
            return Err(EIO);
        }
        if pty.slave_open && pty.slave.exclusive && self.euid == 0 {
            return Err(EBUSY);
        }
        let fd = match self.vfs.as_mut() {
            Some(vfs) => vfs.reserve_fd().map_err(|e| e.errno())?,
            None => return Err(EBADF),
        };
        let path = pty_slave_path(id);
        let info = TtyFd::from_open_flags(&path, flags).with_endpoint(TtyEndpoint::PtySlave(id));
        self.tty_fds.insert(fd, info);
        self.sync_ptys();
        if flags & vabi::O_NOCTTY == 0
            && self.sid == self.pid
            && self.tty_controlling_endpoint().is_none()
        {
            self.acquire_controlling_tty(TtyEndpoint::PtySlave(id), &path, true);
        }
        Ok(fd)
    }

    /// Intercepts opens of the tty special files and synthetic pty nodes.
    /// Returns `None` to let the normal VFS open path run (`/dev/console`
    /// without an attached tty keeps its previous placeholder behavior).
    pub(crate) fn tty_try_open(&mut self, path: &str, flags: i32) -> Option<Result<i32, u64>> {
        let cwd: String = self
            .vfs
            .as_ref()
            .map(|v| v.getcwd().to_owned())
            .unwrap_or_else(|| "/".to_string());
        let canonical = normalize_guest_path(&cwd, path);

        enum Target {
            Console(&'static str),
            Ctty,
            Ptmx,
            Slave(u32),
        }
        let target = match canonical.as_str() {
            "/dev/console" => {
                self.tty.as_ref()?;
                Target::Console("/dev/console")
            }
            "/dev/tty" => Target::Ctty,
            "/dev/stdin" => {
                self.tty.as_ref()?;
                Target::Console("/dev/stdin")
            }
            "/dev/stdout" => {
                self.tty.as_ref()?;
                Target::Console("/dev/stdout")
            }
            "/dev/stderr" => {
                self.tty.as_ref()?;
                Target::Console("/dev/stderr")
            }
            "/dev/ptmx" => Target::Ptmx,
            _ => match self.classify_pty_path(&canonical) {
                Some(Ok(PtyPath::Slave(id))) => Target::Slave(id),
                Some(Err(e)) => return Some(Err(e)),
                Some(Ok(PtyPath::Ptmx)) => Target::Ptmx,
                // Directories are handled by the VFS open path.
                Some(Ok(PtyPath::PtsDir)) => return None,
                None => return None,
            },
        };

        // Access mode must be valid (O_RDONLY/O_WRONLY/O_RDWR).
        if flags & vabi::O_ACCMODE == vabi::O_ACCMODE {
            return Some(Err(EINVAL));
        }
        match target {
            Target::Ptmx => Some(self.open_ptmx(flags)),
            Target::Slave(id) => Some(self.open_pty_slave(id, flags)),
            Target::Ctty => {
                let Some(endpoint) = self.tty_controlling_endpoint() else {
                    return Some(Err(ENXIO));
                };
                if endpoint == TtyEndpoint::Console && self.tty.is_none() {
                    return Some(Err(ENXIO));
                }
                Some(self.open_tty_endpoint(endpoint, "/dev/tty", flags))
            }
            Target::Console(name) => {
                Some(self.open_tty_endpoint(TtyEndpoint::Console, name, flags))
            }
        }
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
        self.sync_ptys();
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
                self.sync_ptys();
                return Some(Ok(to));
            }
            if let Err(e) = self.claim_tty_fd_slot(to) {
                return Some(Err(e));
            }
            self.tty_fds.insert(to, info);
            self.sync_ptys();
            return Some(Ok(to));
        }
        // Target is tty but source is not: release the target tty slot so the
        // normal VFS/kqueue dup2 path can claim it.
        if to < 3 {
            self.stdio_tty[to as usize] = None;
            self.stdio_nonblock[to as usize] = false;
            self.sync_ptys();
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
        self.sync_ptys();
        None
    }

    // -- signal delivery ----------------------------------------------------

    fn deliver_signal_to_endpoint(&mut self, endpoint: TtyEndpoint, sig: u32) {
        let fg = self.endpoint_fg_pgid(endpoint);
        self.deliver_tty_signal_to_pgrp(fg, sig);
    }

    fn deliver_tty_signal_to_pgrp(&mut self, fg: i32, sig: u32) {
        if fg == 0 {
            self.signals
                .post_process(sig, SigInfo::user(sig, 0, self.uid));
            self.kqueue_notify_signal(sig);
            return;
        }
        self.deliver_signal_to_pgrp_all(fg, sig, 0, self.uid, true);
    }

    fn pgrp_exists_any(&self, pgid: i32) -> bool {
        if self.processes.records().any(|r| r.pgid == pgid) {
            return true;
        }
        self.process_host.as_ref().is_some_and(|host| {
            host.published_processes()
                .into_iter()
                .any(|r| r.pgid == pgid)
        })
    }

    fn pgrp_exists_in_session_any(&self, pgid: i32, sid: i32) -> bool {
        if self
            .processes
            .records()
            .any(|r| r.pgid == pgid && r.sid == sid)
        {
            return true;
        }
        self.process_host.as_ref().is_some_and(|host| {
            host.published_processes()
                .into_iter()
                .any(|r| r.pgid == pgid && r.sid == sid)
        })
    }

    /// Returns true (and posts SIGTTOU to the caller's group) when a
    /// background process attempts a terminal-modifying operation and
    /// SIGTTOU is neither ignored nor blocked.
    fn background_tty_op_blocked(&mut self) -> bool {
        if !self.signals.is_ignored(SIGTTOU) && !self.signals.is_blocked(SIGTTOU) {
            let pgid = self.pgid;
            let pid = self.pid;
            let uid = self.uid;
            self.deliver_signal_to_pgrp_all(pgid, SIGTTOU, pid, uid, true);
            true
        } else {
            false
        }
    }

    fn deliver_endpoint_signals(&mut self, endpoint: TtyEndpoint) {
        let (signals, fg) = {
            let Some(tty) = self.endpoint_tty_mut(endpoint) else {
                return;
            };
            (tty.take_signals(), tty.fg_pgid)
        };
        for sig in signals {
            self.deliver_tty_signal_to_pgrp(fg, sig);
        }
    }

    fn endpoint_is_background(&self, endpoint: TtyEndpoint) -> bool {
        let fg = self.endpoint_fg_pgid(endpoint);
        fg != 0 && fg != self.pgid
    }

    // -- read / write / poll ------------------------------------------------

    /// Reads from a kernel tty descriptor into `out`. Returns bytes read or a
    /// Darwin errno (`EAGAIN`, `EINTR`, `EBADF`, ...).
    pub(crate) fn tty_read_fd(&mut self, fd: i32, out: &mut [u8]) -> Result<usize, u64> {
        self.tty_read_fd_inner(fd, out, None)
    }

    /// Non-blocking variant used by the scheduler's blocking-wait engine so
    /// a guest blocking read never stalls a host worker while holding the
    /// kernel lock.
    pub(crate) fn tty_read_fd_nonblocking(
        &mut self,
        fd: i32,
        out: &mut [u8],
    ) -> Result<usize, u64> {
        self.tty_read_fd_inner(fd, out, Some(true))
    }

    fn tty_read_fd_inner(
        &mut self,
        fd: i32,
        out: &mut [u8],
        nonblock_override: Option<bool>,
    ) -> Result<usize, u64> {
        let Some(info) = self.tty_fd_info(fd) else {
            return Err(EBADF);
        };
        if !info.readable {
            return Err(EBADF);
        }
        if let TtyEndpoint::PtyMaster(id) = info.endpoint {
            let result = match self.ptys.get_mut(&id) {
                Some(pty) => pty.master_read(out, info.nonblock),
                None => return Err(EIO),
            };
            return match result {
                TtyRead::Bytes(n) => Ok(n),
                TtyRead::Eof => Ok(0),
                TtyRead::WouldBlock => Err(EAGAIN),
                TtyRead::Interrupted => Err(EINTR),
                TtyRead::Error(e) => Err(e),
            };
        }
        if self.endpoint_is_background(info.endpoint) {
            let pgid = self.pgid;
            let pid = self.pid;
            let uid = self.uid;
            self.deliver_signal_to_pgrp_all(pgid, SIGTTIN, pid, uid, true);
            return Err(EINTR);
        }
        let nonblock = nonblock_override.unwrap_or(info.nonblock);
        let endpoint = info.endpoint;
        let Some(tty) = self.endpoint_tty_mut(endpoint) else {
            return Err(EBADF);
        };
        let result = tty.read(out, nonblock);
        self.deliver_endpoint_signals(endpoint);
        match result {
            TtyRead::Bytes(n) => Ok(n),
            TtyRead::Eof => Ok(0),
            TtyRead::WouldBlock => Err(EAGAIN),
            TtyRead::Interrupted => Err(EINTR),
            TtyRead::Error(e) => Err(e),
        }
    }

    /// True when a blocking read from tty `fd` could complete (or fail)
    /// without waiting for more host input.
    pub(crate) fn tty_read_ready(&mut self, fd: i32) -> bool {
        let Some(info) = self.tty_fd_info(fd) else {
            return true;
        };
        if !info.readable {
            return true;
        }
        let endpoint = info.endpoint;
        if let TtyEndpoint::PtyMaster(id) = endpoint {
            return self
                .ptys
                .get_mut(&id)
                .is_none_or(|pty| pty.master_readable());
        }
        if self.endpoint_is_background(endpoint) {
            return true;
        }
        let master_closed = match endpoint {
            TtyEndpoint::PtySlave(id) => self
                .ptys
                .get(&id)
                .is_some_and(|p| p.master_closed || p.queues.borrow().master_closed),
            _ => false,
        };
        let ready = master_closed
            || self
                .endpoint_tty_mut(endpoint)
                .is_some_and(|tty| tty.read_ready());
        // A queued signal character makes read return EINTR, not data; still
        // wake so the caller observes the interruption.
        self.deliver_endpoint_signals(endpoint);
        ready
    }

    /// Polls the tty backend non-blockingly and delivers terminal-generated
    /// signals to the foreground process group. Called by the wait scheduler
    /// so host input can wake arbitrary blocked threads (sigsuspend, poll,
    /// kevent, ...).
    pub(crate) fn tty_poll_input(&mut self) {
        if let Some(tty) = self.tty.as_mut() {
            let _ = tty.poll_readable();
        }
        self.deliver_endpoint_signals(TtyEndpoint::Console);
        // PTY input is delivered synchronously by master writes; poll the
        // slave backends too so pending signal characters wake waiters.
        let ids: Vec<u32> = self.ptys.keys().copied().collect();
        for id in ids {
            if let Some(pty) = self.ptys.get_mut(&id) {
                let _ = pty.slave.poll_readable();
                let signals = pty.slave.take_signals();
                let fg = pty.slave.fg_pgid;
                for sig in signals {
                    self.deliver_tty_signal_to_pgrp(fg, sig);
                }
            }
        }
    }

    /// Resumes a blocking tty `read` once input or an interruption arrives.
    pub(crate) fn resume_tty_read(
        &mut self,
        fd: i32,
        buf: u64,
        len: usize,
        wake: crate::wait::WaitWake,
        state: &mut GuestState,
    ) {
        use crate::wait::WaitWake;
        if matches!(wake, WaitWake::Interrupted | WaitWake::Terminated) {
            super::return_error(state, EINTR);
            return;
        }
        let want = len.min(64 * 1024);
        let mut tmp = vec![0u8; want];
        match self.tty_read_fd_nonblocking(fd, &mut tmp) {
            Ok(n) => {
                if n > 0 && !self.memory.write_bytes(buf, &tmp[..n]) {
                    super::return_error(state, EFAULT);
                } else {
                    super::return_value(state, n as u64);
                }
            }
            Err(e) => super::return_error(state, e),
        }
    }

    /// Writes to a kernel tty descriptor with termios output processing
    /// (slave/console) or feeding the slave line discipline (master).
    pub(crate) fn tty_write_fd(&mut self, fd: i32, data: &[u8]) -> Result<usize, u64> {
        let Some(info) = self.tty_fd_info(fd) else {
            return Err(EBADF);
        };
        if !info.writable {
            return Err(EBADF);
        }
        if let TtyEndpoint::PtyMaster(id) = info.endpoint {
            let result = match self.ptys.get_mut(&id) {
                Some(pty) => pty.master_write(data),
                None => return Err(EIO),
            };
            match result {
                Ok(n) => {
                    // Deliver signal characters to the slave foreground pgrp
                    // now, but leave them queued in the slave tty so the
                    // slave's next read returns EINTR.
                    let (signals, fg) = match self.ptys.get(&id) {
                        Some(pty) => (pty.slave.pending_signal_list(), pty.slave.fg_pgid),
                        None => (Vec::new(), 0),
                    };
                    for sig in signals {
                        self.deliver_tty_signal_to_pgrp(fg, sig);
                    }
                    Ok(n)
                }
                Err(e) => Err(e),
            }
        } else {
            let endpoint = info.endpoint;
            if self.endpoint_is_background(endpoint)
                && self
                    .endpoint_tty(endpoint)
                    .is_some_and(|t| t.termios.c_lflag & TOSTOP != 0)
            {
                let pgid = self.pgid;
                let pid = self.pid;
                let uid = self.uid;
                self.deliver_signal_to_pgrp_all(pgid, SIGTTOU, pid, uid, true);
                return Err(EINTR);
            }
            let Some(tty) = self.endpoint_tty_mut(endpoint) else {
                return Err(EBADF);
            };
            let result = tty.write(data, info.stderr);
            self.deliver_endpoint_signals(endpoint);
            match result {
                Ok(n) => Ok(n),
                Err(e) => Err(e),
            }
        }
    }

    /// Polls non-blockingly and returns `(readable, writable, hup)` for a tty
    /// fd, or `None` when `fd` is not a tty.
    pub(crate) fn tty_poll_ready(&mut self, fd: i32) -> Option<(bool, bool, bool)> {
        let info = self.tty_fd_info(fd)?;
        let endpoint = info.endpoint;
        let (readable, writable, hup) = match endpoint {
            TtyEndpoint::PtyMaster(id) => {
                let pty = self.ptys.get_mut(&id)?;
                (
                    pty.master_readable(),
                    pty.master_writable(),
                    pty.master_hup(),
                )
            }
            _ => {
                let master_closed = match endpoint {
                    TtyEndpoint::PtySlave(id) => self
                        .ptys
                        .get(&id)
                        .is_some_and(|p| p.master_closed || p.queues.borrow().master_closed),
                    _ => false,
                };
                let readable = if info.readable {
                    self.endpoint_tty_mut(endpoint)
                        .is_some_and(|tty| tty.poll_readable())
                } else {
                    false
                };
                let hup = master_closed;
                (readable, info.writable && !master_closed, hup)
            }
        };
        if !matches!(endpoint, TtyEndpoint::PtyMaster(_)) {
            self.deliver_endpoint_signals(endpoint);
        }
        Some((readable, writable, hup))
    }

    /// Available bytes reported as kevent `data`/`FIONREAD` for a tty fd.
    pub(crate) fn tty_fd_queued(&self, fd: i32) -> usize {
        match self.tty_fd_info(fd).map(|i| i.endpoint) {
            Some(TtyEndpoint::PtyMaster(id)) => {
                self.ptys.get(&id).map(|p| p.master_queued()).unwrap_or(0)
            }
            Some(ep) => self
                .endpoint_tty(ep)
                .map(|t| t.readable_bytes())
                .unwrap_or(0),
            None => 0,
        }
    }

    /// Waits for host input on a tty fd up to `timeout` (used by select/poll
    /// when no descriptor is ready yet).
    pub(crate) fn tty_wait_input(&mut self, timeout: Option<Duration>) -> bool {
        let any_pty_ready = self
            .ptys
            .values_mut()
            .any(|p| p.master_readable() || p.slave.poll_readable());
        if any_pty_ready {
            return true;
        }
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
        let endpoint = info.endpoint;
        let result: Result<(), u64> = match req {
            FIONREAD => {
                let n = match endpoint {
                    TtyEndpoint::PtyMaster(id) => self
                        .ptys
                        .get(&id)
                        .map(|p| p.master_queued() as i32)
                        .unwrap_or(0),
                    ep => self
                        .endpoint_tty(ep)
                        .map(|t| t.readable_bytes() as i32)
                        .unwrap_or(0),
                };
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
                let bytes = match self.endpoint_tty(endpoint) {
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
                if self.endpoint_is_background(endpoint)
                    && self.background_tty_op_blocked()
                {
                    return_error(state, EINTR);
                    return true;
                }
                if let Some(tty) = self.endpoint_tty_mut(endpoint) {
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
                let ws = match self.endpoint_tty_mut(endpoint) {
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
                let changed = match self.endpoint_tty_mut(endpoint) {
                    Some(tty) => tty.set_winsize(ws),
                    None => false,
                };
                if changed {
                    self.deliver_signal_to_endpoint(endpoint, SIGWINCH);
                }
                Ok(())
            }
            TIOCGPGRP => {
                if !matches!(endpoint, TtyEndpoint::PtyMaster(_))
                    && !self.endpoint_controlling_current(endpoint)
                {
                    Err(ENOTTY)
                } else {
                    let pgid = self.endpoint_fg_pgid(endpoint);
                    self.ioctl_put_i32(arg, pgid)
                }
            }
            TIOCSPGRP => {
                let allowed = matches!(endpoint, TtyEndpoint::PtyMaster(_))
                    || self.endpoint_controlling_current(endpoint);
                if !allowed {
                    Err(ENOTTY)
                } else if self.endpoint_is_background(endpoint)
                    && self.background_tty_op_blocked()
                {
                    Err(EINTR)
                } else {
                    match self.ioctl_get_i32(arg) {
                        Err(e) => Err(e),
                        Ok(new_pgid) if new_pgid <= 0 => Err(EINVAL),
                        Ok(new_pgid) => {
                            let ok = new_pgid == self.pgid
                                || self.pgrp_exists_in_session_any(new_pgid, self.sid);
                            let belongs_other_session =
                                !ok && self.pgrp_exists_any(new_pgid);
                            if ok {
                                if let Some(tty) = self.endpoint_tty_mut(endpoint) {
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
                // On Darwin the master ioctl path falls through to the slave
                // line discipline once the replica is open.
                let effective = match endpoint {
                    TtyEndpoint::PtyMaster(id) if self.ptys.contains_key(&id) => {
                        TtyEndpoint::PtySlave(id)
                    }
                    other => other,
                };
                if self.sid != self.pid {
                    Err(EPERM)
                } else if self.endpoint_controlling_current(effective) {
                    Ok(())
                } else if let Some(other) = self.tty_controlling_endpoint() {
                    if other == effective {
                        Ok(())
                    } else {
                        Err(EPERM)
                    }
                } else {
                    let occupied = self
                        .endpoint_tty(effective)
                        .is_some_and(|t| !t.controlling_sessions.is_empty());
                    if occupied {
                        Err(EPERM)
                    } else {
                        let path = Self::endpoint_path(effective);
                        self.acquire_controlling_tty(effective, &path, false);
                        Ok(())
                    }
                }
            }
            TIOCNOTTY => {
                let effective = match endpoint {
                    TtyEndpoint::PtyMaster(id) if self.ptys.contains_key(&id) => {
                        TtyEndpoint::PtySlave(id)
                    }
                    other => other,
                };
                if matches!(effective, TtyEndpoint::PtyMaster(_))
                    || !self.endpoint_controlling_current(effective)
                {
                    Err(ENOTTY)
                } else {
                    let old_fg = self.endpoint_fg_pgid(effective);
                    let is_leader = self.sid == self.pid;
                    let sid = self.sid;
                    let pid = self.pid;
                    if let Some(tty) = self.endpoint_tty_mut(effective) {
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
                    let flags = if flags == 0 { FREAD | FWRITE } else { flags };
                    if flags & FREAD != 0
                        && let Some(tty) = self.endpoint_tty_mut(endpoint)
                    {
                        tty.flush_input();
                    }
                    if flags & FWRITE != 0
                        && let TtyEndpoint::PtyMaster(id) | TtyEndpoint::PtySlave(id) = endpoint
                        && let Some(pty) = self.ptys.get_mut(&id)
                    {
                        let mut q = pty.queues.borrow_mut();
                        q.output.clear();
                        q.packet_events.clear();
                    }
                    Ok(())
                }
                Err(e) => Err(e),
            },
            TIOCSTART | TIOCIXON => {
                if let Some(tty) = self.endpoint_tty_mut(endpoint) {
                    tty.start_output();
                }
                Ok(())
            }
            TIOCSTOP | TIOCIXOFF => {
                if let Some(tty) = self.endpoint_tty_mut(endpoint) {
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
                if let Some(tty) = self.endpoint_tty_mut(endpoint) {
                    tty.exclusive = true;
                }
                Ok(())
            }
            TIOCNXCL => {
                if let Some(tty) = self.endpoint_tty_mut(endpoint) {
                    tty.exclusive = false;
                }
                Ok(())
            }
            TIOCMSET | TIOCMBIS | TIOCMBIC | FIOASYNC | TIOCSDRAINWAIT => {
                // Modem/async/drain-wait settings are accepted no-ops.
                match self.memory.read_u32(arg) {
                    Some(_) => Ok(()),
                    None => Err(EFAULT),
                }
            }
            TIOCSTI => {
                let Some(byte) = self.memory.read_bytes(arg, 1).map(|b| b[0]) else {
                    return_error(state, EFAULT);
                    return true;
                };
                if self.euid != 0 && !info.readable {
                    Err(EPERM)
                } else {
                    if let Some(tty) = self.endpoint_tty_mut(endpoint) {
                        tty.inject_byte(byte);
                    }
                    self.deliver_endpoint_signals(endpoint);
                    Ok(())
                }
            }
            TIOCPTYGRANT => {
                if let TtyEndpoint::PtyMaster(id) = endpoint {
                    if let Some(pty) = self.ptys.get_mut(&id) {
                        pty.granted = true;
                        Ok(())
                    } else {
                        Err(EIO)
                    }
                } else {
                    Err(ENOTTY)
                }
            }
            TIOCPTYUNLK => {
                if let TtyEndpoint::PtyMaster(id) = endpoint {
                    if let Some(pty) = self.ptys.get_mut(&id) {
                        pty.unlocked = true;
                        Ok(())
                    } else {
                        Err(EIO)
                    }
                } else {
                    Err(ENOTTY)
                }
            }
            TIOCPTYGNAME => {
                if let TtyEndpoint::PtyMaster(id) = endpoint {
                    let mut name = [0u8; 128];
                    let path = pty_slave_path(id);
                    let bytes = path.as_bytes();
                    let n = bytes.len().min(name.len() - 1);
                    name[..n].copy_from_slice(&bytes[..n]);
                    if self.memory.write_bytes(arg, &name) {
                        Ok(())
                    } else {
                        Err(EFAULT)
                    }
                } else {
                    Err(ENOTTY)
                }
            }
            TIOCGPTN => {
                if let TtyEndpoint::PtyMaster(id) = endpoint {
                    self.ioctl_put_i32(arg, id as i32)
                } else {
                    Err(ENOTTY)
                }
            }
            TIOCSPTLCK => {
                if let TtyEndpoint::PtyMaster(id) = endpoint {
                    match self.ioctl_get_i32(arg) {
                        Ok(v) => {
                            if let Some(pty) = self.ptys.get_mut(&id) {
                                pty.unlocked = v == 0;
                            }
                            Ok(())
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    Err(ENOTTY)
                }
            }
            TIOCPKT => {
                if let TtyEndpoint::PtyMaster(id) = endpoint {
                    match self.ioctl_get_i32(arg) {
                        Ok(v) => {
                            if let Some(pty) = self.ptys.get_mut(&id) {
                                pty.packet_mode = v != 0;
                                if v == 0 {
                                    pty.queues.borrow_mut().packet_events.clear();
                                }
                            }
                            Ok(())
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    Err(ENOTTY)
                }
            }
            TIOCSIG => match self.ioctl_get_i32(arg) {
                Ok(sig) if (1..32).contains(&sig) => {
                    self.deliver_signal_to_endpoint(endpoint, sig as u32);
                    Ok(())
                }
                Ok(_) => Err(EINVAL),
                Err(e) => Err(e),
            },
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
        let access =
            if fd < 3 && info.path == "/dev/console" && info.endpoint == TtyEndpoint::Console {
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
