//! `kqueue` (362), `kevent` (363), `kevent64` (369), `kevent_qos` (374),
//! `kevent_id` (375), `kqueue_workloop_ctl` (530) and
//! `guarded_kqueue_np` (443).
//!
//! # ABI layouts
//!
//! * `struct kevent` (arm64 LP64, 32 bytes): `ident u64 @0`, `filter i16 @8`,
//!   `flags u16 @10`, `fflags u32 @12`, `data i64 @16`, `udata u64 @24`.
//! * `struct kevent64_s` (48 bytes): adds `ext[2] u64 @32`.
//! * `struct kevent_qos_s` (72 bytes): `ident @0`, `filter @8`, `flags @10`,
//!   `qos i32 @12`, `udata u64 @16`, `fflags u32 @24`, `xflags u32 @28`,
//!   `data i64 @32`, `ext[4] u64 @40`.
//!
//! # Non-blocking delivery model
//!
//! `kevent` processes all changes, validates the timeout, rechecks each
//! enabled knote's readiness at delivery time, and returns up to `nevents`
//! currently-ready events (zero when none are ready). It never sleeps on the
//! host; timeouts are validated and timers are evaluated against the monotonic
//! clock. `EV_RECEIPT` produces an `EV_ERROR` record with `data = 0` on
//! success or the positive errno on failure. `kevent_qos` / `kevent_id` accept
//! the `data_out` / `data_available` area: `EVFILT_MACHPORT` with
//! `MACH_RCV_MSG` drains one queued message into that area when it fits and
//! updates the residual capacity.
//!
//! # Supported filters
//!
//! `READ`, `WRITE` (console, regular files, `/dev` devices and pipes),
//! `VNODE`, `PROC`, `SIGNAL`, `TIMER`, `MACHPORT`, `FS`, `USER`, `VM`,
//! `MEMORYSTATUS` and `WORKLOOP`. `AIO`, `SOCK`, `EXCEPT` and `NW_CHANNEL`
//! return `ENOTSUP` (the base tree has no socket fd types yet and they are
//! deferred).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use macsandbox_arch::GuestState;

use crate::Kernel;
use crate::abi::*;
use crate::wait::{KeventWaitCtx, KqueueKey, WaitContext, WaitKind, WaitWake};

pub const KEVENT_SIZE: usize = 32;
pub const KEVENT64_SIZE: usize = 48;
pub const KEVENT_QOS_SIZE: usize = 72;

/// Internal decoded kevent record (layout independent).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeventQos {
    pub ident: u64,
    pub filter: i16,
    pub flags: u16,
    pub qos: i32,
    pub udata: u64,
    pub fflags: u32,
    pub xflags: u32,
    pub data: i64,
    pub ext: [u64; 4],
}

impl KeventQos {
    pub fn decode_kevent(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < KEVENT_SIZE {
            return None;
        }
        Some(Self {
            ident: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
            filter: i16::from_le_bytes(bytes[8..10].try_into().ok()?),
            flags: u16::from_le_bytes(bytes[10..12].try_into().ok()?),
            qos: 0,
            fflags: u32::from_le_bytes(bytes[12..16].try_into().ok()?),
            xflags: 0,
            data: i64::from_le_bytes(bytes[16..24].try_into().ok()?),
            udata: u64::from_le_bytes(bytes[24..32].try_into().ok()?),
            ext: [0; 4],
        })
    }

    pub fn encode_kevent(&self) -> [u8; KEVENT_SIZE] {
        let mut out = [0u8; KEVENT_SIZE];
        out[0..8].copy_from_slice(&self.ident.to_le_bytes());
        out[8..10].copy_from_slice(&self.filter.to_le_bytes());
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.fflags.to_le_bytes());
        out[16..24].copy_from_slice(&self.data.to_le_bytes());
        out[24..32].copy_from_slice(&self.udata.to_le_bytes());
        out
    }

    pub fn decode_kevent64(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < KEVENT64_SIZE {
            return None;
        }
        let mut kev = Self::decode_kevent(&bytes[..KEVENT_SIZE])?;
        kev.ext[0] = u64::from_le_bytes(bytes[32..40].try_into().ok()?);
        kev.ext[1] = u64::from_le_bytes(bytes[40..48].try_into().ok()?);
        Some(kev)
    }

    pub fn encode_kevent64(&self) -> [u8; KEVENT64_SIZE] {
        let mut out = [0u8; KEVENT64_SIZE];
        out[..KEVENT_SIZE].copy_from_slice(&self.encode_kevent());
        out[32..40].copy_from_slice(&self.ext[0].to_le_bytes());
        out[40..48].copy_from_slice(&self.ext[1].to_le_bytes());
        out
    }

    pub fn decode_qos(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < KEVENT_QOS_SIZE {
            return None;
        }
        Some(Self {
            ident: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
            filter: i16::from_le_bytes(bytes[8..10].try_into().ok()?),
            flags: u16::from_le_bytes(bytes[10..12].try_into().ok()?),
            qos: i32::from_le_bytes(bytes[12..16].try_into().ok()?),
            udata: u64::from_le_bytes(bytes[16..24].try_into().ok()?),
            fflags: u32::from_le_bytes(bytes[24..28].try_into().ok()?),
            xflags: u32::from_le_bytes(bytes[28..32].try_into().ok()?),
            data: i64::from_le_bytes(bytes[32..40].try_into().ok()?),
            ext: [
                u64::from_le_bytes(bytes[40..48].try_into().ok()?),
                u64::from_le_bytes(bytes[48..56].try_into().ok()?),
                u64::from_le_bytes(bytes[56..64].try_into().ok()?),
                u64::from_le_bytes(bytes[64..72].try_into().ok()?),
            ],
        })
    }

    pub fn encode_qos(&self) -> [u8; KEVENT_QOS_SIZE] {
        let mut out = [0u8; KEVENT_QOS_SIZE];
        out[0..8].copy_from_slice(&self.ident.to_le_bytes());
        out[8..10].copy_from_slice(&self.filter.to_le_bytes());
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.qos.to_le_bytes());
        out[16..24].copy_from_slice(&self.udata.to_le_bytes());
        out[24..28].copy_from_slice(&self.fflags.to_le_bytes());
        out[28..32].copy_from_slice(&self.xflags.to_le_bytes());
        out[32..40].copy_from_slice(&self.data.to_le_bytes());
        for (i, v) in self.ext.iter().enumerate() {
            out[40 + i * 8..48 + i * 8].copy_from_slice(&v.to_le_bytes());
        }
        out
    }
}

const PERSISTENT_FLAGS: u16 =
    EV_ONESHOT | EV_CLEAR | EV_DISPATCH | EV_UDATA_SPECIFIC | EV_VANISHED | EV_FLAG0 | EV_FLAG1;
const CHANGE_FLAGS: u16 =
    EV_ADD | EV_DELETE | EV_ENABLE | EV_DISABLE | EV_RECEIPT | PERSISTENT_FLAGS;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TimerState {
    /// Next deadline in Mach absolute nanoseconds.
    deadline: u64,
    interval_ns: u64,
    leeway_ns: u64,
}

#[derive(Debug, Clone)]
struct WlState {
    command: u32,
    thread: u64,
    waiting: bool,
    woken: bool,
}

#[derive(Debug, Clone)]
enum FilterState {
    Fd,
    Vnode {
        pending: u32,
    },
    Proc {
        pending: u32,
        exit_data: i64,
    },
    Signal {
        count: u32,
    },
    Timer(TimerState),
    MachPort,
    Fs {
        pending: u32,
    },
    User {
        triggered: bool,
        saved_fflags: u32,
        saved_data: i64,
    },
    Vm {
        pending: u32,
    },
    MemoryStatus {
        pending: u32,
    },
    Workloop(WlState),
}

#[derive(Debug, Clone)]
pub struct Knote {
    pub ident: u64,
    pub filter: i16,
    pub flags: u16,
    pub fflags: u32,
    pub data: i64,
    pub udata: u64,
    pub qos: i32,
    pub ext: [u64; 4],
    pub enabled: bool,
    pub out_flags: u16,
    pub pending: bool,
    state: FilterState,
}

impl Knote {
    fn udata_specific(&self) -> bool {
        self.flags & EV_UDATA_SPECIFIC != 0
    }

    #[cfg(test)]
    pub(crate) fn timer_leeway_for_test(&self) -> Option<u64> {
        match &self.state {
            FilterState::Timer(t) => Some(t.leeway_ns),
            _ => None,
        }
    }

    pub(crate) fn timer_deadline_for_wait(&self) -> Option<u64> {
        match &self.state {
            FilterState::Timer(t) => Some(t.deadline),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Workloop {
    pub id: u64,
    pub owner: Option<u64>,
    pub sched_pri: i32,
    pub sched_pol: i32,
    pub cpu_percent: i32,
    pub cpu_refillms: i32,
    pub wi_port: u32,
    pub qos: i32,
    pub thread_request: bool,
    pub watchdog_rearms: u64,
    /// SYNC_WAKE tokens that arrived before their SYNC_WAIT.
    pub sync_wakes: BTreeMap<u64, u32>,
    pub last_activity_ns: u64,
}

#[derive(Debug, Default)]
pub struct Kqueue {
    pub knotes: Vec<Knote>,
    pub workloop: Option<Workloop>,
    #[allow(dead_code)]
    pub guard: Option<u64>,
    #[allow(dead_code)]
    pub guard_flags: u32,
}

impl Kqueue {
    fn is_workloop(&self) -> bool {
        self.workloop.is_some()
    }

    fn find_knote_idx(
        &self,
        ident: u64,
        filter: i16,
        udata: u64,
        udata_specific: bool,
    ) -> Option<usize> {
        self.knotes.iter().position(|k| {
            k.ident == ident
                && k.filter == filter
                && (!udata_specific && !k.udata_specific() || k.udata == udata)
        })
    }
}

#[derive(Debug, Default)]
pub struct KqueueTable {
    pub fds: BTreeMap<i32, Rc<RefCell<Kqueue>>>,
    pub workloops: BTreeMap<u64, Rc<RefCell<Kqueue>>>,
    /// Default per-process workqueue kqueue used by `kevent_qos` with
    /// `KEVENT_FLAG_WORKQ` (libdispatch's workqueue kevent).
    pub workq: Option<Rc<RefCell<Kqueue>>>,
}

impl KqueueTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the shared default workqueue kqueue, creating it on first use.
    pub fn workq_kqueue(&mut self) -> Rc<RefCell<Kqueue>> {
        if let Some(kq) = &self.workq {
            return Rc::clone(kq);
        }
        let kq = Rc::new(RefCell::new(Kqueue::default()));
        self.workq = Some(Rc::clone(&kq));
        kq
    }

    pub fn create_kqueue(&mut self, fd: i32, guard: Option<u64>, guard_flags: u32) {
        self.fds.insert(
            fd,
            Rc::new(RefCell::new(Kqueue {
                guard,
                guard_flags,
                ..Default::default()
            })),
        );
    }

    pub fn is_kqueue_fd(&self, fd: i32) -> bool {
        self.fds.contains_key(&fd)
    }

    #[allow(dead_code)]
    pub fn kqueue_fd_count(&self) -> usize {
        self.fds.len()
    }

    #[allow(dead_code)]
    pub fn workloop_count(&self) -> usize {
        self.workloops.len()
    }

    fn unique_kqueues(&self) -> Vec<Rc<RefCell<Kqueue>>> {
        let mut out: Vec<Rc<RefCell<Kqueue>>> = Vec::new();
        for kq in self
            .fds
            .values()
            .chain(self.workloops.values())
            .chain(self.workq.iter())
        {
            if !out.iter().any(|existing| Rc::ptr_eq(existing, kq)) {
                out.push(Rc::clone(kq));
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy)]
struct EvalOut {
    data: i64,
    fflags: u32,
    flags: u16,
    /// Replacement `kevent.ext[..]` data (e.g. MachPort message pointer/size).
    ext: Option<[u64; 4]>,
}

enum EvalResult {
    Inactive,
    Active(EvalOut),
    Remove,
}

struct DataArea {
    ptr: u64,
    offset: usize,
    remaining: usize,
    used: bool,
}

impl DataArea {
    fn none() -> Self {
        Self {
            ptr: 0,
            offset: 0,
            remaining: 0,
            used: false,
        }
    }

    fn from_guest(kernel: &Kernel, data_out: u64, data_available: u64) -> Result<Self, u64> {
        if data_out == 0 || data_available == 0 {
            return Ok(Self::none());
        }
        let cap = kernel.memory.read_u64(data_available).ok_or(EFAULT)? as usize;
        Ok(Self {
            ptr: data_out,
            offset: 0,
            remaining: cap,
            used: false,
        })
    }
}

struct ChangeCtx {
    is_qos: bool,
    change_addr: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeventSyscall {
    Legacy,
    Kevent64,
    Qos,
}

impl Kernel {
    // -- descriptor integration ---------------------------------------------

    fn alloc_kqueue_fd(&mut self) -> Result<i32, u64> {
        if let Some(vfs) = self.vfs.as_mut() {
            return vfs.reserve_fd().map_err(|e| e.errno());
        }
        for fd in 3..1024 {
            if !self.sync.kqueues.fds.contains_key(&fd) {
                return Ok(fd);
            }
        }
        Err(EMFILE)
    }

    fn free_kqueue_fd_slot(&mut self, fd: i32) {
        if let Some(vfs) = self.vfs.as_mut()
            && vfs.is_reserved(fd)
        {
            vfs.release_fd(fd);
        }
    }

    /// Closes a kqueue descriptor if `fd` refers to one. Returns `true` when
    /// the descriptor was a kqueue (and is now closed).
    pub(crate) fn close_kqueue_fd(&mut self, fd: i32) -> bool {
        if self.sync.kqueues.fds.remove(&fd).is_some() {
            self.free_kqueue_fd_slot(fd);
            true
        } else {
            false
        }
    }

    /// Duplicates a kqueue descriptor if `fd` is one. Returns `None` when
    /// `fd` is not a kqueue fd.
    pub(crate) fn dup_kqueue_fd(&mut self, fd: i32) -> Option<Result<i32, u64>> {
        let kq = self.sync.kqueues.fds.get(&fd).cloned()?;
        let newfd = match self.alloc_kqueue_fd() {
            Ok(fd) => fd,
            Err(e) => return Some(Err(e)),
        };
        self.sync.kqueues.fds.insert(newfd, kq);
        Some(Ok(newfd))
    }

    /// `dup2` for kqueue descriptors: duplicates `from` onto `to` when either
    /// endpoint is a kqueue.
    pub(crate) fn dup2_kqueue_fd(&mut self, from: i32, to: i32) -> Option<Result<i32, u64>> {
        let from_kq = self.sync.kqueues.fds.get(&from).cloned();
        let to_is_kq = self.sync.kqueues.fds.contains_key(&to);
        if from_kq.is_none() && !to_is_kq {
            return None;
        }
        let Some(from_kq) = from_kq else {
            // VFS fd onto a kqueue slot: validate the source, drop the target
            // kqueue and let VFS dup2 take the released slot.
            let from_ok = from >= 3 && self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(from));
            if !from_ok {
                return Some(Err(EBADF));
            }
            self.sync.kqueues.fds.remove(&to);
            if let Some(vfs) = self.vfs.as_mut() {
                vfs.release_fd(to);
            }
            return None;
        };
        if from == to {
            return Some(Ok(to));
        }
        if !(3..1024).contains(&to) {
            return Some(Err(EBADF));
        }
        if let Some(slot) = self.sync.kqueues.fds.get_mut(&to) {
            *slot = from_kq;
            return Some(Ok(to));
        }
        if let Some(vfs) = self.vfs.as_mut()
            && vfs.reserve_fd_at(to).is_err()
        {
            return Some(Err(EBADF));
        }
        self.sync.kqueues.fds.insert(to, from_kq);
        Some(Ok(to))
    }

    /// `kqueue()` (362): allocates a descriptor and returns it.
    pub(crate) fn sys_kqueue(&mut self, state: &mut GuestState) {
        let fd = match self.alloc_kqueue_fd() {
            Ok(fd) => fd,
            Err(e) => {
                super::super::syscalls::return_error(state, e);
                return;
            }
        };
        self.sync.kqueues.create_kqueue(fd, None, 0);
        super::super::syscalls::return_value(state, fd as u64);
    }

    /// `guarded_kqueue_np` (443): `(const guardid_t *guard, u_int flags)`.
    pub(crate) fn sys_guarded_kqueue_np(&mut self, state: &mut GuestState) {
        let guard_ptr = state.x[0];
        let guard_flags = state.x[1] as u32;
        let guard = if guard_ptr != 0 {
            match self.memory.read_u64(guard_ptr) {
                Some(g) => Some(g),
                None => {
                    super::super::syscalls::return_error(state, EFAULT);
                    return;
                }
            }
        } else {
            None
        };
        if guard_ptr == 0 && guard_flags != 0 {
            super::super::syscalls::return_error(state, EINVAL);
            return;
        }
        let fd = match self.alloc_kqueue_fd() {
            Ok(fd) => fd,
            Err(e) => {
                super::super::syscalls::return_error(state, e);
                return;
            }
        };
        self.sync.kqueues.create_kqueue(fd, guard, guard_flags);
        super::super::syscalls::return_value(state, fd as u64);
    }

    // -- queue lookups -------------------------------------------------------

    fn kqueue_for_fd(&self, fd: i32, state: &mut GuestState) -> Option<Rc<RefCell<Kqueue>>> {
        if let Some(kq) = self.sync.kqueues.fds.get(&fd) {
            return Some(Rc::clone(kq));
        }
        let fd_exists = fd >= 0
            && (fd < 3
                || self.is_tty_fd(fd)
                || self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(fd))
                || self.sync.kqueues.is_kqueue_fd(fd));
        if fd_exists {
            super::super::syscalls::return_error(state, EINVAL);
        } else {
            super::super::syscalls::return_error(state, EBADF);
        }
        None
    }

    fn get_or_create_workloop(&mut self, id: u64, flags: u32) -> Result<Rc<RefCell<Kqueue>>, u64> {
        if id == 0 || id == u64::MAX {
            return Err(EINVAL);
        }
        if let Some(kq) = self.sync.kqueues.workloops.get(&id) {
            if flags & KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST != 0 {
                return Err(EEXIST);
            }
            return Ok(Rc::clone(kq));
        }
        if flags & KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST != 0 {
            return Err(ENOENT);
        }
        let kq = Rc::new(RefCell::new(Kqueue {
            workloop: Some(Workloop {
                id,
                ..Default::default()
            }),
            ..Default::default()
        }));
        self.sync.kqueues.workloops.insert(id, Rc::clone(&kq));
        Ok(kq)
    }

    // -- syscalls ------------------------------------------------------------

    /// `kevent` (363): `(fd, changelist, nchanges, eventlist, nevents,
    /// timeout)`.
    pub(crate) fn sys_kevent(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let change = state.x[1];
        let nchanges = state.x[2] as i32;
        let event = state.x[3];
        let nevents = state.x[4] as i32;
        let timeout = state.x[5];
        self.kevent_dispatch(
            state,
            KeventSyscall::Legacy,
            Some(fd),
            None,
            0,
            change,
            nchanges,
            event,
            nevents,
            0,
            0,
            timeout,
        );
    }

    /// `kevent64` (369): `(fd, changelist, nchanges, eventlist, nevents,
    /// flags, timeout)`.
    pub(crate) fn sys_kevent64(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let change = state.x[1];
        let nchanges = state.x[2] as i32;
        let event = state.x[3];
        let nevents = state.x[4] as i32;
        let flags = state.x[5] as u32;
        let timeout = state.x[6];
        self.kevent_dispatch(
            state,
            KeventSyscall::Kevent64,
            Some(fd),
            None,
            flags & KEVENT_FLAG_USER,
            change,
            nchanges,
            event,
            nevents,
            0,
            0,
            timeout,
        );
    }

    /// `kevent_qos` (374): `(fd, changelist, nchanges, eventlist, nevents,
    /// data_out, data_available, flags)`.
    pub(crate) fn sys_kevent_qos(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let change = state.x[1];
        let nchanges = state.x[2] as i32;
        let event = state.x[3];
        let nevents = state.x[4] as i32;
        let data_out = state.x[5];
        let data_available = state.x[6];
        let flags = state.x[7] as u32;
        if (flags & KEVENT_FLAG_USER & KEVENT_ID_FLAG_USER) != 0 {
            super::super::syscalls::return_error(state, EINVAL);
            return;
        }
        self.kevent_dispatch(
            state,
            KeventSyscall::Qos,
            Some(fd),
            None,
            flags & KEVENT_FLAG_USER,
            change,
            nchanges,
            event,
            nevents,
            data_out,
            data_available,
            0,
        );
    }

    /// `kevent_id` (375): `(id, changelist, nchanges, eventlist, nevents,
    /// data_out, data_available, flags)`.
    pub(crate) fn sys_kevent_id(&mut self, state: &mut GuestState) {
        let id = state.x[0];
        let change = state.x[1];
        let nchanges = state.x[2] as i32;
        let event = state.x[3];
        let nevents = state.x[4] as i32;
        let data_out = state.x[5];
        let data_available = state.x[6];
        let flags = state.x[7] as u32;
        let user_flags = flags & KEVENT_FLAG_USER;
        if (user_flags & (KEVENT_FLAG_WORKQ | KEVENT_FLAG_WORKLOOP)) != KEVENT_FLAG_WORKLOOP {
            super::super::syscalls::return_error(state, EINVAL);
            return;
        }
        if user_flags & KEVENT_FLAG_WORKLOOP == 0 {
            super::super::syscalls::return_error(state, EINVAL);
            return;
        }
        self.kevent_dispatch(
            state,
            KeventSyscall::Qos,
            None,
            Some(id),
            user_flags,
            change,
            nchanges,
            event,
            nevents,
            data_out,
            data_available,
            0,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn kevent_dispatch(
        &mut self,
        state: &mut GuestState,
        syscall: KeventSyscall,
        fd: Option<i32>,
        workloop_id: Option<u64>,
        flags: u32,
        change: u64,
        nchanges: i32,
        event: u64,
        nevents: i32,
        data_out: u64,
        data_available: u64,
        timeout_ptr: u64,
    ) {
        let err = |state: &mut GuestState, e: u64| {
            super::super::syscalls::return_error(state, e);
        };
        if nchanges < 0 || nevents < 0 {
            err(state, EINVAL);
            return;
        }
        let nchanges = nchanges as usize;
        let nevents = nevents as usize;
        if nchanges > 0 && change == 0 {
            err(state, EFAULT);
            return;
        }
        if nevents > 0 && event == 0 {
            err(state, EFAULT);
            return;
        }
        let mut timeout_ns: Option<u64> = None;
        if timeout_ptr != 0 && flags & KEVENT_FLAG_IMMEDIATE == 0 {
            let Some(bytes) = self.memory.read_bytes(timeout_ptr, 16) else {
                err(state, EFAULT);
                return;
            };
            let sec = i64::from_le_bytes(bytes[0..8].try_into().unwrap());
            let nsec = i64::from_le_bytes(bytes[8..16].try_into().unwrap());
            if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                err(state, EINVAL);
                return;
            }
            timeout_ns = Some(
                (sec as u64)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(nsec as u64),
            );
        }
        let (kq, key) = if flags & KEVENT_FLAG_WORKQ != 0 {
            // libdispatch's default workqueue kevent: `kevent_qos(-1, ...)`
            // with KEVENT_FLAG_WORKQ operates on the shared per-process
            // workqueue kqueue.
            (self.sync.kqueues.workq_kqueue(), KqueueKey::Workq)
        } else if let Some(id) = workloop_id {
            match self.get_or_create_workloop(id, flags) {
                Ok(kq) => (kq, KqueueKey::Workloop(id)),
                Err(e) => {
                    err(state, e);
                    return;
                }
            }
        } else {
            let fd = fd.unwrap_or(-1);
            match self.kqueue_for_fd(fd, state) {
                Some(kq) => {
                    if flags & KEVENT_FLAG_WORKLOOP != 0 && !kq.borrow().is_workloop() {
                        // Workloop flag is only meaningful for workloops.
                    }
                    (kq, KqueueKey::Fd(fd))
                }
                None => return,
            }
        };

        let mut area = match DataArea::from_guest(self, data_out, data_available) {
            Ok(a) => a,
            Err(e) => {
                err(state, e);
                return;
            }
        };
        let now = self.absolute_time_ns();
        let mut outputs: Vec<KeventQos> = Vec::new();
        let mut change_error: Option<u64> = None;
        let mut sync_wait_ident: Option<u64> = None;

        // Apply changes.
        for i in 0..nchanges {
            let elem_size = match syscall {
                KeventSyscall::Legacy => KEVENT_SIZE,
                KeventSyscall::Kevent64 => KEVENT64_SIZE,
                KeventSyscall::Qos => KEVENT_QOS_SIZE,
            };
            let addr = match change.checked_add((i * elem_size) as u64) {
                Some(a) => a,
                None => {
                    err(state, EFAULT);
                    return;
                }
            };
            let Some(bytes) = self.memory.read_bytes(addr, elem_size) else {
                err(state, EFAULT);
                return;
            };
            let kev = match syscall {
                KeventSyscall::Legacy => KeventQos::decode_kevent(bytes),
                KeventSyscall::Kevent64 => KeventQos::decode_kevent64(bytes),
                KeventSyscall::Qos => KeventQos::decode_qos(bytes),
            };
            let Some(kev) = kev else {
                err(state, EFAULT);
                return;
            };
            let ctx = ChangeCtx {
                is_qos: matches!(syscall, KeventSyscall::Qos),
                change_addr: addr,
            };
            let receipt = kev.flags & EV_RECEIPT != 0;
            let res = self.process_change(&kq, kev, &ctx);
            match res {
                Ok(()) => {
                    if syscall == KeventSyscall::Qos
                        && kev.filter == EVFILT_WORKLOOP
                        && kev.flags & EV_DELETE == 0
                    {
                        let cmd = kev.fflags & NOTE_WL_COMMANDS_MASK;
                        if matches!(cmd, NOTE_WL_SYNC_WAIT | NOTE_WL_SYNC_IPC) {
                            sync_wait_ident = Some(kev.ident);
                        }
                    }
                    if receipt && outputs.len() < nevents {
                        outputs.push(KeventQos {
                            ident: kev.ident,
                            filter: kev.filter,
                            flags: EV_ERROR,
                            qos: kev.qos,
                            udata: kev.udata,
                            fflags: kev.fflags,
                            xflags: 0,
                            data: 0,
                            ext: kev.ext,
                        });
                    }
                }
                Err(e) => {
                    // XNU turns failed changes into EV_ERROR events in the
                    // output list while space remains (libdispatch relies on
                    // this for kevent_id with KEVENT_FLAG_ERROR_EVENTS). Only
                    // when the list is full does the change error make the
                    // syscall itself fail.
                    if outputs.len() < nevents {
                        outputs.push(KeventQos {
                            ident: kev.ident,
                            filter: kev.filter,
                            flags: EV_ERROR,
                            qos: kev.qos,
                            udata: kev.udata,
                            fflags: kev.fflags,
                            xflags: 0,
                            data: e as i64,
                            ext: kev.ext,
                        });
                    } else {
                        change_error = Some(e);
                        break;
                    }
                }
            }
        }
        if let Some(e) = change_error {
            if !outputs.is_empty() {
                let _ = self.write_event_outputs(state, syscall, event, &outputs, &mut area);
            }
            err(state, e);
            return;
        }

        // A freshly registered workloop sync wait parks the calling thread
        // until the current owner hands off queue ownership (NOTE_WL_SYNC_WAKE).
        // This blocks even with KEVENT_FLAG_IMMEDIATE, which libdispatch pairs
        // with KEVENT_FLAG_ERROR_EVENTS for the sync-wait registration.
        if self.blocking_enabled
            && outputs.is_empty()
            && let Some(ident) = sync_wait_ident
            && self.workloop_sync_wait_waiting(key, ident)
        {
            if super::deliverable_signal(&self.signals).is_some() {
                err(state, EINTR);
                return;
            }
            let wait_ctx = KeventWaitCtx {
                syscall,
                key,
                flags,
                event,
                nevents,
                data_out,
                data_available,
                sync_wait_ident: Some(ident),
            };
            if self.request_block(
                WaitKind::Kevent { key },
                None,
                WaitContext::Kevent(wait_ctx),
            ) {
                super::super::syscalls::return_value(state, 0);
                return;
            }
        }

        // XNU only scans for pending events when no change produced an
        // EV_ERROR/EV_RECEIPT output and KEVENT_FLAG_ERROR_EVENTS is clear.
        if flags & KEVENT_FLAG_ERROR_EVENTS == 0 && outputs.is_empty() {
            let ready = self.scan_ready_events(&kq, syscall, nevents, now, &mut area);
            outputs.extend(ready);
        }

        // Real blocking wait when enabled and no events/receipts were ready.
        if self.blocking_enabled
            && outputs.is_empty()
            && nevents > 0
            && flags & KEVENT_FLAG_IMMEDIATE == 0
        {
            if timeout_ns == Some(0) {
                super::super::syscalls::return_value(state, 0);
                return;
            }
            if super::deliverable_signal(&self.signals).is_some() {
                err(state, EINTR);
                return;
            }
            let deadline_ns = timeout_ns.map(|ns| now.saturating_add(ns));
            let wait_ctx = KeventWaitCtx {
                syscall,
                key,
                flags,
                event,
                nevents,
                data_out,
                data_available,
                sync_wait_ident: None,
            };
            if self.request_block(
                WaitKind::Kevent { key },
                deadline_ns,
                WaitContext::Kevent(wait_ctx),
            ) {
                super::super::syscalls::return_value(state, 0);
                return;
            }
        }

        // Write residual data area size if it was used.
        if area.used && data_out != 0 && data_available != 0 {
            let remaining = area.remaining as u64;
            if !self.memory.write_u64(data_available, remaining) {
                err(state, EFAULT);
                return;
            }
        }
        match self.write_event_outputs(state, syscall, event, &outputs, &mut area) {
            Ok(()) => super::super::syscalls::return_value(state, outputs.len() as u64),
            Err(e) => err(state, e),
        }
    }

    /// Scans enabled knotes and consumes up to `capacity` ready events.
    fn scan_ready_events(
        &mut self,
        kq: &Rc<RefCell<Kqueue>>,
        syscall: KeventSyscall,
        capacity: usize,
        now: u64,
        area: &mut DataArea,
    ) -> Vec<KeventQos> {
        if capacity == 0 {
            return Vec::new();
        }
        let _ = syscall;
        let mut kq = kq.borrow_mut();
        // Best-effort workloop watchdog: re-arm the thread request if a
        // workloop has pending work but no owner and no active request.
        let active_workloop = kq
            .workloop
            .as_ref()
            .is_some_and(|wl| !self.workqueue.workloop_worker_active(wl.id));
        if kq.workloop.is_some() && active_workloop {
            self.workloop_watchdog_inner(&mut kq, now);
        }
        self.scan_ready_events_inner(&mut kq, capacity, now, area, false)
    }

    fn scan_ready_events_inner(
        &mut self,
        kq: &mut Kqueue,
        capacity: usize,
        now: u64,
        area: &mut DataArea,
        worker_stack: bool,
    ) -> Vec<KeventQos> {
        let mut outputs = Vec::new();
        let mut idx = 0usize;
        while idx < kq.knotes.len() && outputs.len() < capacity {
            if !kq.knotes[idx].enabled && !knote_forced_deliver(&kq.knotes[idx]) {
                idx += 1;
                continue;
            }
            let msg_offset = area.offset;
            let msg_ptr = area.ptr.saturating_add(area.offset as u64);
            let (res, remove_after) = self.eval_knote(kq, idx, now, area);
            match res {
                EvalResult::Inactive => {
                    idx += 1;
                }
                EvalResult::Remove => {
                    kq.knotes.remove(idx);
                }
                EvalResult::Active(out) => {
                    let kn = &kq.knotes[idx];
                    let mut out_flags = out.flags;
                    let mut persistent = kn.flags & PERSISTENT_FLAGS;
                    // EV_VANISHED is an output indication, not retained.
                    persistent &= !EV_VANISHED;
                    out_flags |= persistent;
                    let mut ext = out.ext.unwrap_or(kn.ext);
                    if kn.filter == EVFILT_TIMER {
                        ext[0] = 0;
                    }
                    let mut data = out.data;
                    if worker_stack
                        && kn.filter == EVFILT_MACHPORT
                        && kn.fflags & MACH_RCV_MSG as u32 != 0
                    {
                        // XNU kevent_workq_internal receives the message into
                        // the worker's stack data area and reports its address
                        // and size in ext[0]/ext[1] (data carries the port name,
                        // which is MACH_PORT_NULL on success).
                        let size = area.offset.saturating_sub(msg_offset) as u64;
                        ext[0] = msg_ptr;
                        ext[1] = size;
                        ext[2] = 0;
                        ext[3] = 0;
                        data = 0;
                    }
                    outputs.push(KeventQos {
                        ident: kn.ident,
                        filter: kn.filter,
                        qos: kn.qos,
                        flags: out_flags,
                        udata: kn.udata,
                        fflags: out.fflags,
                        xflags: 0,
                        data,
                        ext,
                    });
                    let mut remove = remove_after;
                    let dispatch = kn.flags & EV_DISPATCH != 0;
                    let oneshot = kn.flags & EV_ONESHOT != 0;
                    let dispatch2 = kn.flags & EV_DISPATCH2 == EV_DISPATCH2;
                    if dispatch {
                        kq.knotes[idx].enabled = false;
                    }
                    if oneshot && !dispatch2 {
                        remove = true;
                    }
                    if remove {
                        kq.knotes.remove(idx);
                    } else {
                        // EV_DISPATCH2 oneshot stays disabled until owner EV_DELETE.
                        idx += 1;
                    }
                }
            }
        }
        outputs
    }

    /// Looks up a kqueue by scheduler-safe key.
    pub(crate) fn get_kqueue_by_key(&self, key: KqueueKey) -> Option<Rc<RefCell<Kqueue>>> {
        match key {
            KqueueKey::Fd(fd) => self.sync.kqueues.fds.get(&fd).cloned(),
            KqueueKey::Workloop(id) => self.sync.kqueues.workloops.get(&id).cloned(),
            KqueueKey::Workq => self.sync.kqueues.workq.clone(),
        }
    }

    /// Readiness predicate for a thread blocked on `NOTE_WL_SYNC_WAIT`: it
    /// wakes when its waiter knote is signalled, or when a persistent per-ident
    /// wake token survives removal of that knote (for example a worker return
    /// changelist combining `NOTE_WL_SYNC_WAKE` with `EV_DELETE`).
    pub(crate) fn kqueue_sync_wait_ready(&self, key: KqueueKey, ident: u64) -> bool {
        let Some(kq) = self.get_kqueue_by_key(key) else {
            return true;
        };
        let kq = kq.borrow();
        if kq
            .workloop
            .as_ref()
            .is_some_and(|wl| wl.sync_wakes.get(&ident).copied().unwrap_or(0) > 0)
        {
            return true;
        }
        kq.knotes.iter().any(|kn| {
            kn.filter == EVFILT_WORKLOOP
                && kn.ident == ident
                && matches!(&kn.state, FilterState::Workloop(s)
                    if matches!(s.command, NOTE_WL_SYNC_WAIT | NOTE_WL_SYNC_IPC)
                        && s.woken)
        })
    }

    /// Completes a blocked workloop sync wait on the waiter side: consumes the
    /// persistent wake token created when a combined delete/wake removed the
    /// waiter knote. The knote itself is left intact for libdispatch cleanup
    /// changes (an eager kernel-side delete turns the later cleanup into an
    /// unexpected `ENOENT` EV_ERROR).
    fn finish_workloop_sync_wait(&mut self, key: KqueueKey, ident: u64) {
        let Some(kq) = self.get_kqueue_by_key(key) else {
            return;
        };
        let mut kq = kq.borrow_mut();
        if let Some(wl) = kq.workloop.as_mut()
            && let Some(count) = wl.sync_wakes.get_mut(&ident)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                wl.sync_wakes.remove(&ident);
            }
        }
    }

    /// Returns the tid of a thread blocked in a workloop sync wait on `wl_id`
    /// for `ident`.
    fn workloop_sync_wait_blocked(&self, wl_id: u64, ident: u64) -> Option<u64> {
        self.waits.diagnostic_entries().find_map(|(tid, entry)| {
            matches!(
                &entry.context,
                WaitContext::Kevent(ctx)
                    if ctx.sync_wait_ident == Some(ident)
                        && ctx.key == KqueueKey::Workloop(wl_id)
            )
            .then_some(tid)
        })
    }

    fn workloop_sync_wait_waiting(&self, key: KqueueKey, ident: u64) -> bool {
        let Some(kq) = self.get_kqueue_by_key(key) else {
            return false;
        };
        let kq = kq.borrow();
        kq.knotes.iter().any(|kn| {
            kn.filter == EVFILT_WORKLOOP
                && kn.ident == ident
                && matches!(&kn.state, FilterState::Workloop(s)
                    if matches!(s.command, NOTE_WL_SYNC_WAIT | NOTE_WL_SYNC_IPC)
                        && s.waiting
                        && !s.woken)
        })
    }

    /// Non-destructive readiness probe used by the wait model.
    pub(crate) fn kqueue_peek_ready(&self, key: KqueueKey, now: u64) -> bool {
        let Some(kq) = self.get_kqueue_by_key(key) else {
            // A deleted kqueue wakes its waiter so resume can report EBADF.
            return true;
        };
        let kq = kq.borrow();
        kq.knotes
            .iter()
            .any(|kn| self.knote_ready_for_wait(kn, now))
    }

    fn knote_ready_for_wait(&self, kn: &Knote, now: u64) -> bool {
        if !kn.enabled && !knote_forced_deliver(kn) {
            return false;
        }
        match &kn.state {
            FilterState::Fd => {
                let Ok(fd) = i32::try_from(kn.ident) else {
                    return true;
                };
                if fd < 3 {
                    return matches!(
                        (fd, kn.filter),
                        (0, EVFILT_READ) | (1, EVFILT_WRITE) | (2, EVFILT_WRITE)
                    );
                }
                let Some(poll) = self.vfs.as_ref().and_then(|v| v.fd_poll(fd).ok()) else {
                    return false;
                };
                match kn.filter {
                    EVFILT_READ => poll.kind == macsandbox_vfs::FdPollKind::Dir || poll.readable,
                    EVFILT_WRITE => poll.writable,
                    _ => false,
                }
            }
            FilterState::MachPort => self.ports.queued_messages_for(kn.ident as u32) > 0,
            FilterState::Workloop(s) => {
                knote_forced_deliver(kn)
                    || (s.command == NOTE_WL_THREAD_REQUEST && kn.pending)
                    || (kn.filter == EVFILT_WORKLOOP
                        && matches!(s.command, NOTE_WL_SYNC_WAIT | NOTE_WL_SYNC_IPC)
                        && s.woken)
            }
            _ => knote_pending_work(kn, now) || knote_forced_deliver(kn),
        }
    }

    /// True when `kn` represents actual deliverable work that should cause a
    /// workloop owner/wakeup (unlike the conservative idle-queue guard, an
    /// `EVFILT_MACHPORT` knote is only ready while the watched port has a
    /// queued message).
    fn knote_work_ready_for_workloop(&self, kn: &Knote, now: u64) -> bool {
        if !kn.enabled {
            return false;
        }
        match &kn.state {
            FilterState::Workloop(_) => false,
            FilterState::MachPort => self.ports.queued_messages_for(kn.ident as u32) > 0,
            FilterState::Fd => self.knote_ready_for_wait(kn, now),
            _ => knote_pending_work(kn, now),
        }
    }

    /// Resume a blocking `kevent` syscall.
    pub(crate) fn resume_kevent_wait(
        &mut self,
        ctx: &KeventWaitCtx,
        wake: WaitWake,
        state: &mut GuestState,
    ) {
        if matches!(wake, WaitWake::Interrupted | WaitWake::Terminated) {
            super::super::syscalls::return_error(state, EINTR);
            return;
        }
        if wake == WaitWake::Timeout {
            super::super::syscalls::return_value(state, 0);
            return;
        }
        if let Some(ident) = ctx.sync_wait_ident {
            self.finish_workloop_sync_wait(ctx.key, ident);
            super::super::syscalls::return_value(state, 0);
            return;
        }
        let Some(kq) = self.get_kqueue_by_key(ctx.key) else {
            super::super::syscalls::return_error(state, EBADF);
            return;
        };
        let now = self.absolute_time_ns();
        let mut area = match DataArea::from_guest(self, ctx.data_out, ctx.data_available) {
            Ok(a) => a,
            Err(e) => {
                super::super::syscalls::return_error(state, e);
                return;
            }
        };
        let outputs = if ctx.flags & KEVENT_FLAG_ERROR_EVENTS == 0 {
            self.scan_ready_events(&kq, ctx.syscall, ctx.nevents, now, &mut area)
        } else {
            Vec::new()
        };
        if area.used && ctx.data_out != 0 && ctx.data_available != 0 {
            let remaining = area.remaining as u64;
            if !self.memory.write_u64(ctx.data_available, remaining) {
                super::super::syscalls::return_error(state, EFAULT);
                return;
            }
        }
        match self.write_event_outputs(state, ctx.syscall, ctx.event, &outputs, &mut area) {
            Ok(()) => super::super::syscalls::return_value(state, outputs.len() as u64),
            Err(e) => super::super::syscalls::return_error(state, e),
        }
    }

    fn write_event_outputs(
        &mut self,
        state: &mut GuestState,
        syscall: KeventSyscall,
        event: u64,
        outputs: &[KeventQos],
        _area: &mut DataArea,
    ) -> Result<(), u64> {
        let _ = state;
        let elem_size = match syscall {
            KeventSyscall::Legacy => KEVENT_SIZE,
            KeventSyscall::Kevent64 => KEVENT64_SIZE,
            KeventSyscall::Qos => KEVENT_QOS_SIZE,
        };
        for (i, out) in outputs.iter().enumerate() {
            let Some(addr) = event.checked_add((i * elem_size) as u64) else {
                return Err(EFAULT);
            };
            let bytes: Vec<u8> = match syscall {
                KeventSyscall::Legacy => out.encode_kevent().to_vec(),
                KeventSyscall::Kevent64 => out.encode_kevent64().to_vec(),
                KeventSyscall::Qos => out.encode_qos().to_vec(),
            };
            if !self.memory.write_bytes(addr, &bytes) {
                return Err(EFAULT);
            }
        }
        Ok(())
    }

    // -- change processing ---------------------------------------------------

    fn process_change(
        &mut self,
        kq: &Rc<RefCell<Kqueue>>,
        kev: KeventQos,
        ctx: &ChangeCtx,
    ) -> Result<(), u64> {
        // Validate generic change flags.
        if kev.flags & !CHANGE_FLAGS != 0 {
            return Err(EINVAL);
        }
        if kev.flags & EV_VANISHED != 0
            && (kev.flags & (EV_ADD | EV_DISPATCH2)) != (EV_ADD | EV_DISPATCH2)
        {
            return Err(EINVAL);
        }
        // Validate filter id before dispatch.
        let known = matches!(
            kev.filter,
            EVFILT_READ
                | EVFILT_WRITE
                | EVFILT_VNODE
                | EVFILT_PROC
                | EVFILT_SIGNAL
                | EVFILT_TIMER
                | EVFILT_MACHPORT
                | EVFILT_FS
                | EVFILT_USER
                | EVFILT_VM
                | EVFILT_MEMORYSTATUS
                | EVFILT_WORKLOOP
        );
        let unsupported = matches!(
            kev.filter,
            EVFILT_AIO | EVFILT_SOCK | EVFILT_EXCEPT | EVFILT_NW_CHANNEL
        );
        if unsupported {
            return Err(ENOTSUP);
        }
        if !known {
            return Err(EINVAL);
        }

        let mut kq = kq.borrow_mut();
        if kev.filter == EVFILT_WORKLOOP {
            return self.process_workloop_change(&mut kq, kev, ctx);
        }

        // EV_DELETE overrules EV_ADD; EV_DISABLE overrules EV_ENABLE.
        let flags = kev.flags;
        let delete = flags & EV_DELETE != 0;
        let disable = flags & EV_DISABLE != 0;
        let enable = flags & EV_ENABLE != 0 && !disable;

        let udata_specific = flags & EV_UDATA_SPECIFIC != 0;
        let existing = kq.find_knote_idx(kev.ident, kev.filter, kev.udata, udata_specific);

        if delete {
            match existing {
                Some(idx) => {
                    kq.knotes.remove(idx);
                    return Ok(());
                }
                None => return Err(ENOENT),
            }
        }
        if existing.is_none() && flags & EV_ADD == 0 {
            return Err(ENOENT);
        }

        if let Some(idx) = existing {
            // Update/touch existing knote.
            if flags & EV_ADD != 0 {
                let kn = &mut kq.knotes[idx];
                if enable {
                    kn.enabled = true;
                }
                if disable {
                    kn.enabled = false;
                }
                // EV_ADD implies enabled unless EV_DISABLE was also given.
                kn.enabled = !disable;
                kn.flags = flags & PERSISTENT_FLAGS;
                // Re-run filter-specific touch validation/state update.
                self.touch_knote(&mut kq, idx, &kev, ctx, true)?;
            } else {
                let kn = &mut kq.knotes[idx];
                if enable {
                    kn.enabled = true;
                }
                if disable {
                    kn.enabled = false;
                }
            }
            return Ok(());
        }

        // Attach new knote.
        let (state, flags_extra) = self.make_knote_state(&kq, &kev, ctx)?;
        let pending = match &state {
            FilterState::User {
                triggered: true, ..
            } => true,
            FilterState::Workloop(s) => s.woken,
            _ => false,
        };
        let mut stored_flags = flags & PERSISTENT_FLAGS;
        stored_flags |= flags_extra;
        let enabled = !disable;
        kq.knotes.push(Knote {
            ident: kev.ident,
            filter: kev.filter,
            flags: stored_flags,
            fflags: kev.fflags,
            data: kev.data,
            udata: kev.udata,
            qos: kev.qos,
            ext: kev.ext,
            enabled,
            out_flags: 0,
            pending,
            state,
        });
        if enable {
            let kn = kq.knotes.last_mut().unwrap();
            kn.enabled = true;
        }
        Ok(())
    }

    fn make_knote_state(
        &mut self,
        kq: &Kqueue,
        kev: &KeventQos,
        ctx: &ChangeCtx,
    ) -> Result<(FilterState, u16), u64> {
        let _ = ctx;
        let now = self.absolute_time_ns();
        let wall_now = self.wall_time().as_nanos() as u64;
        match kev.filter {
            EVFILT_READ | EVFILT_WRITE => {
                self.vnode_fd_check(kev.ident, kev.filter)?;
                Ok((FilterState::Fd, 0))
            }
            EVFILT_VNODE => {
                self.vnode_fd_check(kev.ident, EVFILT_READ)?;
                Ok((FilterState::Vnode { pending: 0 }, 0))
            }
            EVFILT_PROC => {
                let Ok(pid) = i32::try_from(kev.ident) else {
                    return Err(ESRCH);
                };
                if !self.proc_knote_target(kev.ident) && self.snapshot_for_pid(pid).is_none() {
                    return Err(ESRCH);
                }
                if kev.fflags & (NOTE_TRACK | NOTE_TRACKERR | NOTE_CHILD) != 0 {
                    return Err(ENOTSUP);
                }
                Ok((
                    FilterState::Proc {
                        pending: 0,
                        exit_data: 0,
                    },
                    EV_CLEAR,
                ))
            }
            EVFILT_SIGNAL => {
                if kev.ident == 0 || kev.ident >= NSIG as u64 {
                    return Err(EINVAL);
                }
                Ok((FilterState::Signal { count: 0 }, 0))
            }
            EVFILT_TIMER => {
                let (timer, extra_flags) = self.build_timer_state(kev, now, wall_now)?;
                Ok((FilterState::Timer(timer), extra_flags))
            }
            EVFILT_MACHPORT => {
                if !self.ports.is_valid(kev.ident as u32) {
                    return Err(EBADF);
                }
                Ok((FilterState::MachPort, 0))
            }
            EVFILT_FS => Ok((FilterState::Fs { pending: 0 }, 0)),
            EVFILT_USER => {
                let (triggered, saved_fflags) = apply_user_fflags(0, kev.fflags);
                Ok((
                    FilterState::User {
                        triggered: triggered || kev.fflags & NOTE_TRIGGER != 0,
                        saved_fflags,
                        saved_data: kev.data,
                    },
                    0,
                ))
            }
            EVFILT_VM => Ok((FilterState::Vm { pending: 0 }, 0)),
            EVFILT_MEMORYSTATUS => Ok((FilterState::MemoryStatus { pending: 0 }, 0)),
            EVFILT_WORKLOOP => {
                let _ = kq;
                Err(ENOTSUP)
            }
            _ => Err(EINVAL),
        }
    }

    fn touch_knote(
        &mut self,
        kq: &mut Kqueue,
        idx: usize,
        kev: &KeventQos,
        ctx: &ChangeCtx,
        is_update: bool,
    ) -> Result<(), u64> {
        let _ = is_update;
        let now = self.absolute_time_ns();
        let wall_now = self.wall_time().as_nanos() as u64;
        // Validate filter-specific properties before mutating.
        match kev.filter {
            EVFILT_READ | EVFILT_WRITE => {
                self.vnode_fd_check(kev.ident, kev.filter)?;
            }
            EVFILT_VNODE => {
                self.vnode_fd_check(kev.ident, EVFILT_READ)?;
            }
            EVFILT_PROC => {
                let Ok(pid) = i32::try_from(kev.ident) else {
                    return Err(ESRCH);
                };
                if !self.proc_knote_target(kev.ident) && self.snapshot_for_pid(pid).is_none() {
                    return Err(ESRCH);
                }
            }
            EVFILT_SIGNAL => {
                if kev.ident == 0 || kev.ident >= NSIG as u64 {
                    return Err(EINVAL);
                }
            }
            EVFILT_TIMER => {
                let _ = self.build_timer_state(kev, now, wall_now)?;
            }
            EVFILT_MACHPORT if !self.ports.is_valid(kev.ident as u32) => {
                return Err(EBADF);
            }
            EVFILT_MACHPORT => {}
            _ => {}
        }
        let kn = &mut kq.knotes[idx];
        kn.fflags = kev.fflags;
        kn.data = kev.data;
        kn.udata = kev.udata;
        kn.qos = kev.qos;
        kn.ext = kev.ext;
        if matches!(kn.state, FilterState::Timer(_)) {
            let (timer, extra_flags) = self.build_timer_state(kev, now, wall_now)?;
            kn.state = FilterState::Timer(timer);
            kn.flags |= extra_flags;
        } else if let FilterState::User {
            triggered,
            saved_fflags,
            saved_data,
        } = &mut kn.state
        {
            let (trig, ff) = apply_user_fflags(*saved_fflags, kev.fflags);
            *saved_fflags = ff;
            *saved_data = kev.data;
            if trig {
                *triggered = true;
            }
        }
        let _ = ctx;
        Ok(())
    }

    /// Whether `EVFILT_PROC` may attach to `ident`. Real XNU resolves the pid
    /// through `proc_find()`, so any live process is watchable, not just the
    /// caller. The sandbox process table may only mirror the current process,
    /// so accept the synthetic parent (`self.ppid`, e.g. launchd pid 1 in a
    /// standalone daemon launch) even when it has no materialized record.
    fn proc_knote_target(&self, ident: u64) -> bool {
        let Ok(pid) = i32::try_from(ident) else {
            return false;
        };
        if pid <= 0 {
            return false;
        }
        pid == self.pid
            || pid == 1
            || self.processes.contains(pid)
            || (self.ppid > 0 && pid == self.ppid)
    }

    /// Validates that `ident` is an open descriptor whose access mode suits
    /// `filter` (`EVFILT_READ` or `EVFILT_WRITE`).
    fn vnode_fd_check(&self, ident: u64, filter: i16) -> Result<(), u64> {
        let Ok(fd) = i32::try_from(ident) else {
            return Err(EBADF);
        };
        if self.is_tty_fd(fd) {
            let info = self.tty_fd_info(fd).ok_or(EBADF)?;
            return match filter {
                EVFILT_READ if info.readable => Ok(()),
                EVFILT_WRITE if info.writable => Ok(()),
                EVFILT_READ | EVFILT_WRITE => Err(EBADF),
                _ => Ok(()),
            };
        }
        if fd < 3 {
            return match (fd, filter) {
                (0, EVFILT_READ) | (1, EVFILT_WRITE) | (2, EVFILT_WRITE) => Ok(()),
                _ => Err(EBADF),
            };
        }
        let Some(vfs) = self.vfs.as_ref() else {
            return Err(EBADF);
        };
        let access = vfs.fd_access(fd).map_err(|e| e.errno());
        match access {
            Ok((can_read, can_write)) => match filter {
                EVFILT_READ if can_read => Ok(()),
                EVFILT_WRITE if can_write => Ok(()),
                EVFILT_READ | EVFILT_WRITE => Err(EBADF),
                _ => Ok(()),
            },
            Err(e) => Err(e),
        }
    }

    fn build_timer_state(
        &self,
        kev: &KeventQos,
        now_mach: u64,
        wall_now_ns: u64,
    ) -> Result<(TimerState, u16), u64> {
        let units = kev.fflags & (NOTE_SECONDS | NOTE_USECONDS | NOTE_NSECONDS | NOTE_MACHTIME);
        let (multiplier, machtime) = match units {
            NOTE_SECONDS => (1_000_000_000u64, false),
            NOTE_USECONDS => (1_000u64, false),
            NOTE_NSECONDS => (1u64, false),
            NOTE_MACHTIME => (1u64, true),
            0 => (1_000_000u64, false), // milliseconds default
            _ => return Err(EINVAL),
        };
        let mut leeway_ns = 0u64;
        if kev.fflags & NOTE_LEEWAY != 0 {
            let raw = kev.ext[1];
            if machtime {
                leeway_ns = raw;
            } else {
                leeway_ns = raw.checked_mul(multiplier).ok_or(ERANGE)?;
            }
        }
        let value = kev.data;
        let mut extra_flags = 0u16;
        let (deadline, interval_ns, _absolute) = if kev.fflags & NOTE_ABSOLUTE != 0 {
            extra_flags |= EV_ONESHOT;
            if machtime {
                let dl = if value < 0 { 0 } else { value as u64 };
                (dl, 0u64, true)
            } else if value < 0 {
                (0u64, 0u64, true)
            } else {
                let cal_deadline_ns = (value as u64).checked_mul(multiplier).ok_or(ERANGE)?;
                let deadline = if wall_now_ns < cal_deadline_ns {
                    now_mach.saturating_add(cal_deadline_ns - wall_now_ns)
                } else {
                    0
                };
                (deadline, 0u64, true)
            }
        } else if value < 0 {
            // Negative interval timers fire immediately, once (XNU clamp).
            extra_flags |= EV_ONESHOT;
            (0u64, 0u64, false)
        } else if value == 0 {
            extra_flags |= EV_ONESHOT;
            (now_mach, 0u64, false)
        } else {
            let interval_ns = if machtime {
                value as u64
            } else {
                (value as u64).checked_mul(multiplier).ok_or(ERANGE)?
            };
            (now_mach.saturating_add(interval_ns), interval_ns, false)
        };
        Ok((
            TimerState {
                deadline,
                interval_ns,
                leeway_ns,
            },
            extra_flags,
        ))
    }

    // -- workloop filter -----------------------------------------------------

    /// Requests a workloop worker when a pending thread request can run.
    /// XNU suppresses thread-request delivery while a sync owner holds the
    /// workloop (`kqwl_owner != NULL`); once ownership ends the request must
    /// wake a worker again, even if the thread_request latch was already set
    /// by a previous worker return.
    fn wake_workloop_after_owner_release(&mut self, kq: &Kqueue) {
        let Some(wl) = kq.workloop.as_ref() else {
            return;
        };
        if wl.owner.is_some() {
            return;
        }
        let pending = kq.knotes.iter().any(|kn| {
            kn.enabled
                && kn.pending
                && kn.filter == EVFILT_WORKLOOP
                && matches!(
                    kn.state,
                    FilterState::Workloop(WlState {
                        command: NOTE_WL_THREAD_REQUEST,
                        ..
                    })
                )
        });
        if !pending
            || self.workqueue.workloop_worker_active(wl.id)
            || self.workqueue.has_pending_workloop_request(wl.id)
        {
            return;
        }
        let mut qos = crate::threads::priority_thread_qos(u64::from(wl.qos as u32));
        if qos == THREAD_QOS_UNSPECIFIED {
            qos = THREAD_QOS_LEGACY;
        }
        let _ = self.workq_request_workloop_worker(qos, wl.id);
    }

    /// Preserves a wake for a blocked sync waiter when a combined
    /// `EV_DELETE | NOTE_WL_SYNC_WAKE` change removes its waiter knote before
    /// the waiter's wait scan. The persistent token is scoped to an actually
    /// blocked waiter and is consumed by `finish_workloop_sync_wait`.
    fn preserve_workloop_sync_wake(kq: &mut Kqueue, kev: &KeventQos, waiter_tid: u64) {
        if let Some(kn) = kq.knotes.iter_mut().find(|kn| {
            kn.filter == EVFILT_WORKLOOP
                && kn.ident == kev.ident
                && matches!(
                    &kn.state,
                    FilterState::Workloop(s)
                        if (s.command == NOTE_WL_SYNC_WAIT
                            || s.command == NOTE_WL_SYNC_IPC)
                            && s.waiting
                            && !s.woken
                )
        }) {
            let FilterState::Workloop(s) = &mut kn.state else {
                unreachable!()
            };
            s.woken = true;
            s.waiting = false;
            kn.pending = true;
            if kev.fflags & NOTE_WL_UPDATE_QOS != 0 {
                kn.qos = kev.qos;
            }
        }
        let wl = kq.workloop.as_mut().unwrap();
        wl.owner = Some(waiter_tid);
        if wl.sync_wakes.get(&kev.ident).copied().unwrap_or(0) == 0 {
            wl.sync_wakes.insert(kev.ident, 1);
        }
    }

    fn process_workloop_change(
        &mut self,
        kq: &mut Kqueue,
        kev: KeventQos,
        ctx: &ChangeCtx,
    ) -> Result<(), u64> {
        if !ctx.is_qos {
            return Err(EINVAL);
        }
        let Some(_) = kq.workloop else {
            return Err(ENOTSUP);
        };
        let tid = self.thread.thread_id;
        let wl_id = kq.workloop.as_ref().unwrap().id;
        let cmd = kev.fflags & NOTE_WL_COMMANDS_MASK;
        if crate::syscalls::trace_detail_enabled() {
            let st = self.memory.read_u64(wl_id.wrapping_add(0x38));
            crate::syscalls::trace_detail(format_args!(
                "wl_change tid={} wl={:#x} ident={:#x} udata={:#x} flags={:#x} fflags={:#x} qos={:#x} state={:?}",
                tid, wl_id, kev.ident, kev.udata, kev.flags, kev.fflags, kev.qos, st
            ));
        }

        // Debounce address/value check (ext[1] = addr, ext[2] = mask,
        // ext[3] = expected value; output writes the loaded value back).
        let uaddr = kev.ext[EV_EXTIDX_WL_ADDR];
        let mask = kev.ext[EV_EXTIDX_WL_MASK];
        let loaded = if uaddr != 0 {
            let v = self.memory.read_u64(uaddr).ok_or(EFAULT)?;
            if ctx.change_addr != 0 {
                let _ = self.memory.write_u64(ctx.change_addr + 64, v);
            }
            Some(v)
        } else {
            None
        };
        if let Some(v) = loaded
            && (v & mask) != (kev.ext[EV_EXTIDX_WL_VALUE] & mask)
        {
            if kev.fflags & NOTE_WL_IGNORE_ESTALE != 0 {
                // Drop silently: no knote change and no activation, but
                // END_OWNERSHIP still applies.
                if kev.fflags & NOTE_WL_END_OWNERSHIP != 0
                    && kq.workloop.as_ref().unwrap().owner == Some(tid)
                {
                    kq.workloop.as_mut().unwrap().owner = None;
                    self.wake_workloop_after_owner_release(kq);
                }
                return Ok(());
            }
            return Err(ESTALE);
        }

        // Ownership and discover updates.  XNU decodes the thread port name
        // stored in the workloop's dq_state; it is the owner, which is not
        // necessarily the thread issuing this kevent change.
        if kev.fflags & NOTE_WL_DISCOVER_OWNER != 0
            && let Some(v) = loaded
        {
            let raw = v as u32;
            // Real XNU port names carry flag bits in the low two bits (which
            // are masked off before translation). Our synthetic names always
            // encode the generation there (`name & 3 == 3`), so accept the
            // raw name, the masked form, and the canonical `...11` form.
            let masked = raw & !0x3;
            if raw & !0x3 != 0 {
                let owner_tid = self
                    .threads
                    .tid_by_port(raw)
                    .or_else(|| self.threads.tid_by_port(masked))
                    .or_else(|| self.threads.tid_by_port(masked | 0x3));
                let Some(owner_tid) = owner_tid else {
                    return Err(EOWNERDEAD);
                };
                kq.workloop.as_mut().unwrap().owner = Some(owner_tid);
            }
        }
        if kev.fflags & NOTE_WL_END_OWNERSHIP != 0
            && kq.workloop.as_ref().unwrap().owner == Some(tid)
        {
            kq.workloop.as_mut().unwrap().owner = None;
            self.wake_workloop_after_owner_release(kq);
        }

        let flags = kev.flags;
        let delete = flags & EV_DELETE != 0;
        let idx = kq.find_knote_idx(
            kev.ident,
            EVFILT_WORKLOOP,
            kev.udata,
            flags & EV_UDATA_SPECIFIC != 0,
        );

        if delete {
            let sync_wake = cmd == NOTE_WL_SYNC_WAKE && kev.ident != wl_id;
            if sync_wake && let Some(waiter_tid) = self.workloop_sync_wait_blocked(wl_id, kev.ident)
            {
                // A returned workloop changelist can combine wake and delete
                // for a parked waiter. Preserve the wake before removing the
                // knote; the waiter consumes the token when it resumes.
                Self::preserve_workloop_sync_wake(kq, &kev, waiter_tid);
                if idx.is_none() {
                    return Ok(());
                }
            }
            let Some(idx) = idx else {
                // SYNC_WAKE knotes are tracked as per-ident wake tokens in
                // this model (they do not allocate a waiting knote).  Dropping
                // one with END_OWNERSHIP consumes that token; report success
                // just like removing the attached kqueue knote in XNU.
                if cmd == NOTE_WL_SYNC_WAKE {
                    let wl = kq.workloop.as_mut().unwrap();
                    if let Some(count) = wl.sync_wakes.get_mut(&kev.ident) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            wl.sync_wakes.remove(&kev.ident);
                        }
                        return Ok(());
                    }
                }
                if flags & EV_ADD != 0 {
                    return Ok(()); // workloop soft delete
                }
                return Err(ENOENT);
            };
            let is_thread_req = matches!(
                kq.knotes[idx].state,
                FilterState::Workloop(WlState {
                    command: NOTE_WL_THREAD_REQUEST,
                    ..
                })
            );
            kq.knotes.remove(idx);
            if is_thread_req {
                kq.workloop.as_mut().unwrap().thread_request = false;
            }
            return Ok(());
        }

        if flags & EV_ADD == 0 {
            // Enable/disable-only change on an existing workloop knote.
            let Some(idx) = idx else {
                return Err(ENOENT);
            };
            if flags & EV_ENABLE != 0 {
                kq.knotes[idx].enabled = true;
            }
            if flags & EV_DISABLE != 0 {
                kq.knotes[idx].enabled = false;
            }
            kq.knotes[idx].fflags = kev.fflags;
            kq.knotes[idx].qos = kev.qos;
            kq.knotes[idx].ext = kev.ext;
            return Ok(());
        }

        match cmd {
            NOTE_WL_THREAD_REQUEST => {
                if kev.ident != wl_id {
                    return Err(EINVAL);
                }
                if let Some(other) = kq.knotes.iter().position(|k| {
                    k.filter == EVFILT_WORKLOOP
                        && matches!(
                            k.state,
                            FilterState::Workloop(WlState {
                                command: NOTE_WL_THREAD_REQUEST,
                                ..
                            })
                        )
                        && !(k.ident == kev.ident && k.udata == kev.udata)
                }) {
                    let _ = other;
                    return Err(EALREADY);
                }
                let wl = kq.workloop.as_mut().unwrap();
                wl.qos = kev.qos;
                wl.thread_request = true;
                if let Some(i) = idx {
                    kq.knotes[i].flags = flags & PERSISTENT_FLAGS | EV_CLEAR;
                    kq.knotes[i].fflags = kev.fflags;
                    kq.knotes[i].qos = kev.qos;
                    kq.knotes[i].ext = kev.ext;
                    if flags & EV_DISABLE == 0 {
                        kq.knotes[i].enabled = true;
                    }
                    kq.knotes[i].pending = true;
                } else {
                    kq.knotes.push(Knote {
                        ident: kev.ident,
                        filter: EVFILT_WORKLOOP,
                        flags: flags & PERSISTENT_FLAGS | EV_CLEAR,
                        fflags: kev.fflags,
                        data: kev.data,
                        udata: kev.udata,
                        qos: kev.qos,
                        ext: kev.ext,
                        enabled: flags & EV_DISABLE == 0,
                        out_flags: 0,
                        pending: true,
                        state: FilterState::Workloop(WlState {
                            command: NOTE_WL_THREAD_REQUEST,
                            thread: tid,
                            waiting: false,
                            woken: false,
                        }),
                    });
                }
                self.wake_workloop_after_owner_release(kq);
                Ok(())
            }
            NOTE_WL_SYNC_WAIT | NOTE_WL_SYNC_IPC => {
                if kev.ident == wl_id {
                    return Err(EINVAL);
                }
                if cmd == NOTE_WL_SYNC_WAIT && kev.fflags & NOTE_WL_END_OWNERSHIP != 0 {
                    return Err(EINVAL);
                }
                if cmd == NOTE_WL_SYNC_IPC
                    && kev.fflags
                        & (NOTE_WL_UPDATE_QOS | NOTE_WL_DISCOVER_OWNER | NOTE_WL_END_OWNERSHIP)
                        != 0
                {
                    return Err(EINVAL);
                }
                // A pre-delivered wake satisfies the wait immediately.
                let prewake = {
                    let wl = kq.workloop.as_mut().unwrap();
                    match wl.sync_wakes.get_mut(&kev.ident) {
                        Some(n) if *n > 0 => {
                            *n -= 1;
                            if *n == 0 {
                                wl.sync_wakes.remove(&kev.ident);
                            }
                            true
                        }
                        _ => false,
                    }
                };
                if prewake {
                    if kq.workloop.as_ref().unwrap().owner == Some(tid)
                        && !delete
                        && flags & EV_DISABLE == 0
                    {
                        // Caller becomes owner only when it is allowed to run.
                    }
                    if flags & EV_ADD != 0 || idx.is_some() {
                        // No wait needed.
                    }
                    kq.workloop.as_mut().unwrap().owner = Some(tid);
                    return Ok(());
                }
                if let Some(i) = idx {
                    let woken = matches!(
                        &kq.knotes[i].state,
                        FilterState::Workloop(s) if s.woken
                    );
                    if woken {
                        kq.knotes.remove(i);
                        kq.workloop.as_mut().unwrap().owner = Some(tid);
                        return Ok(());
                    }
                    kq.knotes[i].fflags = kev.fflags;
                    kq.knotes[i].qos = kev.qos;
                    kq.knotes[i].ext = kev.ext;
                    if flags & EV_DISABLE != 0 {
                        kq.knotes[i].enabled = false;
                    }
                    return Ok(());
                }
                // New sync wait: Darwin requires EV_DISABLE on attach.
                if flags & EV_DISABLE == 0 {
                    return Err(EINVAL);
                }
                kq.knotes.push(Knote {
                    ident: kev.ident,
                    filter: EVFILT_WORKLOOP,
                    flags: flags & PERSISTENT_FLAGS & !EV_CLEAR,
                    fflags: kev.fflags,
                    data: kev.data,
                    udata: kev.udata,
                    qos: kev.qos,
                    ext: kev.ext,
                    enabled: false,
                    out_flags: 0,
                    pending: false,
                    state: FilterState::Workloop(WlState {
                        command: cmd,
                        thread: tid,
                        waiting: true,
                        woken: false,
                    }),
                });
                Ok(())
            }
            NOTE_WL_SYNC_WAKE => {
                if kev.ident == wl_id {
                    return Err(EINVAL);
                }
                // Prefer an existing waiting knote with the same ident.
                if let Some(i) = kq.knotes.iter().position(|k| {
                    k.filter == EVFILT_WORKLOOP
                        && k.ident == kev.ident
                        && matches!(
                            &k.state,
                            FilterState::Workloop(s)
                                if (s.command == NOTE_WL_SYNC_WAIT
                                    || s.command == NOTE_WL_SYNC_IPC)
                                    && s.waiting
                                    && !s.woken
                        )
                }) {
                    let waiter_thread = match &mut kq.knotes[i].state {
                        FilterState::Workloop(s) => {
                            s.woken = true;
                            s.waiting = false;
                            s.thread
                        }
                        _ => tid,
                    };
                    kq.knotes[i].pending = true;
                    kq.workloop.as_mut().unwrap().owner = Some(waiter_thread);
                    if kev.fflags & NOTE_WL_UPDATE_QOS != 0 {
                        kq.knotes[i].qos = kev.qos;
                    }
                    return Ok(());
                }
                // No waiter yet: remember the wake token so it is not lost.
                let wl = kq.workloop.as_mut().unwrap();
                *wl.sync_wakes.entry(kev.ident).or_insert(0) += 1;
                if kev.fflags & NOTE_WL_UPDATE_QOS != 0 {
                    wl.qos = kev.qos;
                }
                Ok(())
            }
            NOTE_WL_UPDATE_QOS => {
                // Compatibility modifier used alone: accept as a QoS hint.
                kq.workloop.as_mut().unwrap().qos = kev.qos;
                Ok(())
            }
            _ => Err(EINVAL),
        }
    }

    /// True when a knote has ready work that a workloop watchdog should wake
    /// a worker for. Unlike the static helper this checks live port queues and
    /// descriptor readiness instead of treating every fd/Mach-port watch as
    /// perpetually ready.
    fn knote_pending_work_now(&mut self, k: &Knote, now: u64) -> bool {
        if !k.enabled {
            return false;
        }
        match &k.state {
            FilterState::MachPort => self.ports.queued_messages_for(k.ident as u32) > 0,
            FilterState::Fd => {
                let Ok(fd) = i32::try_from(k.ident) else {
                    return false;
                };
                if self.is_tty_fd(fd) {
                    let (readable, writable, _) =
                        self.tty_poll_ready(fd).unwrap_or((false, false, false));
                    return match k.filter {
                        EVFILT_READ => readable,
                        EVFILT_WRITE => writable,
                        _ => false,
                    };
                }
                if fd < 3 {
                    return matches!(
                        (fd, k.filter),
                        (0, EVFILT_READ) | (1, EVFILT_WRITE) | (2, EVFILT_WRITE)
                    );
                }
                let Some(poll) = self.vfs.as_ref().and_then(|v| v.fd_poll(fd).ok()) else {
                    return false;
                };
                match k.filter {
                    EVFILT_READ => poll.readable,
                    EVFILT_WRITE => poll.writable,
                    _ => false,
                }
            }
            _ => knote_pending_work(k, now),
        }
    }

    fn workloop_watchdog_inner(&mut self, kq: &mut Kqueue, now: u64) {
        let Some(wl) = kq.workloop.as_ref() else {
            return;
        };
        if wl.owner.is_some()
            || wl.thread_request
            || self.workqueue.has_active_workloop_worker(wl.id)
        {
            return;
        }
        // Any ready non-workloop knote means the workloop has work but no
        // owner and no pending thread request.
        let mut has_work = false;
        for k in kq.knotes.iter() {
            if k.filter != EVFILT_WORKLOOP && self.knote_pending_work_now(k, now) {
                has_work = true;
                break;
            }
        }
        if !has_work {
            return;
        }
        if let Some(req) = kq.knotes.iter_mut().find(|k| {
            k.filter == EVFILT_WORKLOOP
                && matches!(
                    k.state,
                    FilterState::Workloop(WlState {
                        command: NOTE_WL_THREAD_REQUEST,
                        ..
                    })
                )
        }) {
            req.pending = true;
        }
        let wl = kq.workloop.as_mut().unwrap();
        wl.thread_request = true;
        wl.watchdog_rearms = wl.watchdog_rearms.saturating_add(1);
    }

    /// True when a non-workloop knote currently has a deliverable event.
    fn knote_has_ready_work(&self, kn: &Knote, now: u64) -> bool {
        if !kn.enabled {
            return false;
        }
        match &kn.state {
            FilterState::User { triggered, .. } => *triggered,
            FilterState::Timer(timer) => timer.deadline <= now,
            FilterState::Signal { count } => *count > 0,
            FilterState::Proc { pending, .. }
            | FilterState::Vnode { pending }
            | FilterState::Fs { pending }
            | FilterState::Vm { pending }
            | FilterState::MemoryStatus { pending } => *pending != 0,
            FilterState::MachPort => self.ports.queued_messages_for(kn.ident as u32) > 0,
            FilterState::Workloop(_) | FilterState::Fd => false,
        }
    }

    /// Requests a workloop worker when an asynchronously queued event (a
    /// Mach message arriving over the bridge, a process exit, a signal, ...)
    /// makes a workloop's knote deliverable while no worker is active.
    /// Real XNU activates the workloop from the event source; the sandbox's
    /// userspace workqueue only learns about it by being handed a worker.
    pub(crate) fn kqueue_activate_ready_workloops(&mut self) {
        let now = self.absolute_time_ns();
        let kqs: Vec<_> = self.sync.kqueues.workloops.values().cloned().collect();
        let mut requests = Vec::new();
        for kq_rc in kqs {
            let kq = kq_rc.borrow_mut();
            let Some(wl) = kq.workloop.as_ref() else {
                continue;
            };
            if wl.owner.is_some()
                || self.workqueue.has_active_workloop_worker(wl.id)
                || self.workqueue.has_pending_workloop_request(wl.id)
            {
                continue;
            }
            let ready: Vec<_> = kq
                .knotes
                .iter()
                .filter(|kn| kn.filter != EVFILT_WORKLOOP && self.knote_has_ready_work(kn, now))
                .map(|kn| (kn.qos, kn.filter, kn.ident, kn.fflags))
                .collect();
            let Some(&(kn_qos, _, _, _)) = ready.first() else {
                continue;
            };
            let wl_id = wl.id;
            let mut qos = crate::threads::priority_thread_qos(u64::from(kn_qos as u32));
            if qos == THREAD_QOS_UNSPECIFIED {
                qos = crate::threads::priority_thread_qos(u64::from(wl.qos as u32));
            }
            if qos == THREAD_QOS_UNSPECIFIED {
                qos = THREAD_QOS_LEGACY;
            }
            if crate::syscalls::trace_detail_enabled() {
                let work: Vec<_> = ready
                    .iter()
                    .map(|(_, f, i, ff)| format!("({},{:#x},{:#x})", f, i, ff))
                    .collect();
                let st = self.memory.read_u64(wl_id.wrapping_add(0x38));
                crate::syscalls::trace_detail(format_args!(
                    "wl_activate wl={:#x} qos={:#x} work=[{}] state={:?}",
                    wl_id,
                    qos,
                    work.join(" "),
                    st
                ));
            }
            requests.push((qos, wl_id));
        }
        for (qos, workloop_id) in requests {
            let _ = self.workq_request_workloop_worker(qos, workloop_id);
        }
    }

    /// Watchdog entry point: re-arms workloop thread requests for workloops
    /// that have deliverable events but no owner/thread request.
    pub fn workloop_watchdog(&mut self) -> usize {
        let now = self.absolute_time_ns();
        let kqs = self.sync.kqueues.unique_kqueues();
        let mut rearmed = 0usize;
        let mut requests: Vec<(u8, u64)> = Vec::new();
        for kq_rc in kqs {
            let mut kq = kq_rc.borrow_mut();
            if let Some(wl) = kq.workloop.as_ref() {
                if self.workqueue.workloop_worker_active(wl.id) {
                    continue;
                }
                let before = wl.watchdog_rearms;
                self.workloop_watchdog_inner(&mut kq, now);
                let after = kq.workloop.as_ref().map(|w| w.watchdog_rearms).unwrap_or(0);
                if after > before {
                    rearmed += 1;
                    let id = kq.workloop.as_ref().map(|w| w.id).unwrap_or(0);
                    let qos = kq.workloop.as_ref().map(|w| w.qos).unwrap_or(0);
                    let mut qos = crate::threads::priority_thread_qos(qos.max(0) as u64);
                    if qos == THREAD_QOS_UNSPECIFIED {
                        qos = THREAD_QOS_LEGACY;
                    }
                    requests.push((qos, id));
                }
            }
        }
        for (qos, id) in requests {
            if id != 0 {
                let _ = self.workq_request_workloop_worker(qos, id);
            }
        }
        rearmed
    }

    /// Wakes workloop workers whose workloops have deliverable knotes (for
    /// example a Mach port with a newly queued message from the bridge). Called
    /// when polling waits so asynchronous events reach libdispatch even while
    /// every guest thread is parked.
    pub(crate) fn wake_ready_workloops(&mut self) {
        let now = self.absolute_time_ns();
        let kqs: Vec<(u64, Rc<RefCell<Kqueue>>)> = self
            .sync
            .kqueues
            .workloops
            .iter()
            .map(|(&id, kq)| (id, Rc::clone(kq)))
            .collect();
        for (id, kq_rc) in kqs {
            let (rearmed, qos) = {
                let mut kq = kq_rc.borrow_mut();
                let Some(wl) = kq.workloop.as_ref() else {
                    continue;
                };
                if wl.owner.is_some() || wl.thread_request {
                    continue;
                }
                let has_active_worker = self.workqueue.workers.values().any(|w| {
                    w.workloop_id == id
                        && matches!(
                            w.state,
                            crate::workqueue::WorkqWorkerState::Runnable
                                | crate::workqueue::WorkqWorkerState::Blocked
                        )
                        && w.tid != 0
                        && (!self.is_thread_blocked(w.tid)
                            || self.wait_wake_reason(w.tid).is_some())
                });
                if has_active_worker {
                    continue;
                }
                let has_work = kq
                    .knotes
                    .iter()
                    .any(|k| self.knote_work_ready_for_workloop(k, now));
                if !has_work {
                    continue;
                }
                let wl = kq.workloop.as_mut().unwrap();
                wl.watchdog_rearms = wl.watchdog_rearms.saturating_add(1);
                (true, wl.qos)
            };
            if !rearmed {
                continue;
            }
            let mut qos = crate::threads::priority_thread_qos(u64::from(qos as u32));
            if qos == THREAD_QOS_UNSPECIFIED {
                qos = THREAD_QOS_LEGACY;
            }
            let _ = self.workq_request_workloop_worker(qos, id);
        }
    }

    // -- kqueue_workloop_ctl -------------------------------------------------

    /// `kqueue_workloop_ctl` (530): `(cmd, options, addr, sz)`.
    pub(crate) fn sys_kqueue_workloop_ctl(&mut self, state: &mut GuestState) {
        let cmd = state.x[0] as u32;
        let _options = state.x[1];
        let addr = state.x[2];
        let sz = state.x[3];
        if sz < 4 {
            super::super::syscalls::return_error(state, EINVAL);
            return;
        }
        let copy_sz = (sz as usize).min(36);
        let Some(bytes) = (if addr != 0 {
            self.memory.read_bytes(addr, copy_sz)
        } else {
            None
        }) else {
            super::super::syscalls::return_error(state, EFAULT);
            return;
        };
        let mut buf = [0u8; 36];
        buf[..copy_sz].copy_from_slice(bytes);
        let version = i32::from_le_bytes(buf[0..4].try_into().unwrap());
        if version != sz as i32 {
            super::super::syscalls::return_error(state, EINVAL);
            return;
        }
        let wl_flags = i32::from_le_bytes(buf[4..8].try_into().unwrap());
        let id = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let sched_pri = i32::from_le_bytes(buf[16..20].try_into().unwrap());
        let sched_pol = i32::from_le_bytes(buf[20..24].try_into().unwrap());
        let cpu_percent = i32::from_le_bytes(buf[24..28].try_into().unwrap());
        let cpu_refillms = i32::from_le_bytes(buf[28..32].try_into().unwrap());
        let wi_port = u32::from_le_bytes(buf[32..36].try_into().unwrap());

        match cmd {
            KQ_WORKLOOP_CREATE => {
                let known = KQ_WORKLOOP_CREATE_SCHED_PRI
                    | KQ_WORKLOOP_CREATE_SCHED_POL
                    | KQ_WORKLOOP_CREATE_CPU_PERCENT
                    | KQ_WORKLOOP_CREATE_WORK_INTERVAL
                    | KQ_WORKLOOP_CREATE_WITH_BOUND_THREAD;
                if wl_flags == 0 || wl_flags & !known != 0 {
                    super::super::syscalls::return_error(state, EINVAL);
                    return;
                }
                if wl_flags & KQ_WORKLOOP_CREATE_SCHED_PRI != 0 && !(1..=63).contains(&sched_pri) {
                    super::super::syscalls::return_error(state, EINVAL);
                    return;
                }
                if wl_flags & KQ_WORKLOOP_CREATE_SCHED_POL != 0 && !(0..=5).contains(&sched_pol) {
                    super::super::syscalls::return_error(state, EINVAL);
                    return;
                }
                if wl_flags & KQ_WORKLOOP_CREATE_CPU_PERCENT != 0
                    && (!(1..=100).contains(&cpu_percent)
                        || cpu_refillms <= 0
                        || cpu_refillms > 0x00ff_ffff)
                {
                    super::super::syscalls::return_error(state, EINVAL);
                    return;
                }
                if wl_flags & KQ_WORKLOOP_CREATE_WORK_INTERVAL != 0 && !self.ports.is_valid(wi_port)
                {
                    super::super::syscalls::return_error(state, EINVAL);
                    return;
                }
                let kq =
                    match self.get_or_create_workloop(id, KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST) {
                        Ok(kq) => kq,
                        Err(e) => {
                            super::super::syscalls::return_error(state, e);
                            return;
                        }
                    };
                if let Some(wl) = kq.borrow_mut().workloop.as_mut() {
                    wl.sched_pri = sched_pri;
                    wl.sched_pol = sched_pol;
                    wl.cpu_percent = cpu_percent;
                    wl.cpu_refillms = cpu_refillms;
                    wl.wi_port = wi_port;
                }
                super::super::syscalls::return_value(state, 0);
            }
            KQ_WORKLOOP_DESTROY => {
                if !self.sync.kqueues.workloops.contains_key(&id) {
                    super::super::syscalls::return_error(state, ENOENT);
                    return;
                }
                let removed = self.sync.kqueues.workloops.remove(&id);
                if let Some(kq) = removed {
                    let mut kq = kq.borrow_mut();
                    if let Some(wl) = kq.workloop.as_mut() {
                        wl.owner = None;
                        wl.thread_request = false;
                    }
                }
                super::super::syscalls::return_value(state, 0);
            }
            _ => super::super::syscalls::return_error(state, EINVAL),
        }
    }

    // -- filter readiness evaluation ----------------------------------------

    fn eval_knote(
        &mut self,
        kq: &mut Kqueue,
        idx: usize,
        now: u64,
        area: &mut DataArea,
    ) -> (EvalResult, bool) {
        let filter = kq.knotes[idx].filter;
        match filter {
            EVFILT_READ | EVFILT_WRITE => self.eval_fd_knote(idx, kq),
            EVFILT_VNODE => self.eval_pending_fflags(kq, idx, now),
            EVFILT_PROC => {
                let kn = &mut kq.knotes[idx];
                let FilterState::Proc { pending, exit_data } = &mut kn.state else {
                    return (EvalResult::Inactive, false);
                };
                if *pending == 0 && !kn.pending {
                    return (EvalResult::Inactive, false);
                }
                let fflags = *pending;
                let data = *exit_data;
                *pending = 0;
                *exit_data = 0;
                let exit = fflags & (NOTE_EXIT | NOTE_REAP) != 0;
                let out = EvalOut {
                    data,
                    fflags,
                    flags: kn.out_flags | if exit { EV_EOF } else { 0 },
                    ext: None,
                };
                kn.out_flags = 0;
                kn.pending = false;
                (EvalResult::Active(out), exit)
            }
            EVFILT_SIGNAL => {
                let kn = &mut kq.knotes[idx];
                let count = match &mut kn.state {
                    FilterState::Signal { count } => {
                        let c = *count;
                        *count = 0;
                        c
                    }
                    _ => 0,
                };
                if count == 0 {
                    (EvalResult::Inactive, false)
                } else {
                    (
                        EvalResult::Active(EvalOut {
                            data: count as i64,
                            fflags: 0,
                            flags: 0,
                            ext: None,
                        }),
                        false,
                    )
                }
            }
            EVFILT_TIMER => self.eval_timer_knote(kq, idx, now),
            EVFILT_MACHPORT => self.eval_machport_knote(kq, idx, area),
            EVFILT_FS => self.eval_pending_fflags(kq, idx, now),
            EVFILT_USER => {
                let kn = &mut kq.knotes[idx];
                let (triggered, saved_fflags, saved_data) = match &mut kn.state {
                    FilterState::User {
                        triggered,
                        saved_fflags,
                        saved_data,
                    } => (*triggered, *saved_fflags, *saved_data),
                    _ => (false, 0, 0),
                };
                if !triggered {
                    return (EvalResult::Inactive, false);
                }
                if kn.flags & EV_CLEAR != 0
                    && let FilterState::User { triggered, .. } = &mut kn.state
                {
                    *triggered = false;
                }
                (
                    EvalResult::Active(EvalOut {
                        data: saved_data,
                        fflags: saved_fflags & NOTE_FFLAGSMASK,
                        flags: 0,
                        ext: None,
                    }),
                    false,
                )
            }
            EVFILT_VM | EVFILT_MEMORYSTATUS => {
                let kn = &mut kq.knotes[idx];
                let pending = match &mut kn.state {
                    FilterState::Vm { pending } | FilterState::MemoryStatus { pending } => {
                        let p = *pending;
                        *pending = 0;
                        p
                    }
                    _ => 0,
                };
                if pending == 0 {
                    (EvalResult::Inactive, false)
                } else {
                    (
                        EvalResult::Active(EvalOut {
                            data: 0,
                            fflags: pending,
                            flags: 0,
                            ext: None,
                        }),
                        false,
                    )
                }
            }
            EVFILT_WORKLOOP => self.eval_workloop_knote(kq, idx, now),
            _ => (EvalResult::Inactive, false),
        }
    }

    fn eval_pending_fflags(
        &mut self,
        kq: &mut Kqueue,
        idx: usize,
        _now: u64,
    ) -> (EvalResult, bool) {
        let kn = &mut kq.knotes[idx];
        let pending = match &mut kn.state {
            FilterState::Vnode { pending } | FilterState::Fs { pending } => {
                let p = *pending;
                *pending = 0;
                p
            }
            _ => 0,
        };
        if pending == 0 {
            (EvalResult::Inactive, false)
        } else {
            (
                EvalResult::Active(EvalOut {
                    data: 0,
                    fflags: pending,
                    flags: 0,
                    ext: None,
                }),
                false,
            )
        }
    }

    fn eval_fd_knote(&mut self, idx: usize, kq: &mut Kqueue) -> (EvalResult, bool) {
        let kn = &kq.knotes[idx];
        let filter = kn.filter;
        let ident = kn.ident;
        let fflags = kn.fflags;
        let data = kn.data;
        let ev_poll = kn.flags & EV_FLAG0 != 0;
        let vanished_requested = kn.flags & EV_VANISHED != 0;
        let Ok(fd) = i32::try_from(ident) else {
            return (EvalResult::Remove, false);
        };
        if self.is_tty_fd(fd) {
            let (readable, writable, hup) =
                self.tty_poll_ready(fd).unwrap_or((false, false, false));
            let active = match filter {
                EVFILT_READ => readable,
                EVFILT_WRITE => writable,
                _ => false,
            };
            if !active {
                return (EvalResult::Inactive, false);
            }
            let out_data = if filter == EVFILT_READ {
                let avail = self.tty_fd_queued(fd) as i64;
                if hup && avail == 0 { 0 } else { avail.max(1) }
            } else {
                1
            };
            return (
                EvalResult::Active(EvalOut {
                    data: out_data,
                    fflags: 0,
                    flags: if hup { EV_EOF } else { 0 },
                    ext: None,
                }),
                false,
            );
        }
        if fd < 3 {
            let (active, eof, out_data) = match (fd, filter) {
                (0, EVFILT_READ) => (true, false, 1i64),
                (1, EVFILT_WRITE) | (2, EVFILT_WRITE) => (true, false, 1i64),
                _ => (false, false, 0),
            };
            if !active {
                return (EvalResult::Inactive, false);
            }
            return (
                EvalResult::Active(EvalOut {
                    data: out_data,
                    fflags: 0,
                    flags: if eof { EV_EOF } else { 0 },
                    ext: None,
                }),
                false,
            );
        }
        let poll = match self.vfs.as_ref().and_then(|v| v.fd_poll(fd).ok()) {
            Some(p) => p,
            None => {
                if vanished_requested {
                    return (
                        EvalResult::Active(EvalOut {
                            data: 0,
                            fflags: 0,
                            flags: EV_VANISHED | EV_EOF,
                            ext: None,
                        }),
                        true,
                    );
                }
                return (EvalResult::Remove, false);
            }
        };
        use macsandbox_vfs::FdPollKind;
        let lowat = if fflags & NOTE_LOWAT != 0 {
            data.max(0)
        } else {
            1
        };
        match (filter, poll.kind, poll.readable, poll.writable) {
            (EVFILT_READ, FdPollKind::File, true, _) => {
                let avail = poll.read_bytes;
                let active = ev_poll || (avail >= lowat && avail > 0) || (lowat <= 0 && avail >= 0);
                if !active {
                    return (EvalResult::Inactive, false);
                }
                let eof = if ev_poll && poll.read_eof { EV_EOF } else { 0 };
                (
                    EvalResult::Active(EvalOut {
                        data: avail,
                        fflags: 0,
                        flags: eof,
                        ext: None,
                    }),
                    false,
                )
            }
            (EVFILT_READ, FdPollKind::PipeRead, true, _) => {
                let avail = poll.read_bytes;
                if poll.read_eof {
                    return (
                        EvalResult::Active(EvalOut {
                            data: avail,
                            fflags: 0,
                            flags: EV_EOF,
                            ext: None,
                        }),
                        false,
                    );
                }
                if avail >= lowat && avail > 0 {
                    (
                        EvalResult::Active(EvalOut {
                            data: avail,
                            fflags: 0,
                            flags: 0,
                            ext: None,
                        }),
                        false,
                    )
                } else {
                    (EvalResult::Inactive, false)
                }
            }
            (EVFILT_READ, FdPollKind::Socket, true, _) => {
                let avail = poll.read_bytes;
                if poll.read_eof {
                    return (
                        EvalResult::Active(EvalOut {
                            data: avail,
                            fflags: 0,
                            flags: EV_EOF,
                            ext: None,
                        }),
                        false,
                    );
                }
                if ev_poll || (avail >= lowat && avail > 0) {
                    (
                        EvalResult::Active(EvalOut {
                            data: avail,
                            fflags: 0,
                            flags: 0,
                            ext: None,
                        }),
                        false,
                    )
                } else {
                    (EvalResult::Inactive, false)
                }
            }
            (EVFILT_WRITE, FdPollKind::Socket, _, true) => {
                if poll.write_eof {
                    return (
                        EvalResult::Active(EvalOut {
                            data: 0,
                            fflags: 0,
                            flags: EV_EOF,
                            ext: None,
                        }),
                        false,
                    );
                }
                let space = poll.write_bytes;
                if space >= lowat && space > 0 {
                    (
                        EvalResult::Active(EvalOut {
                            data: space,
                            fflags: 0,
                            flags: 0,
                            ext: None,
                        }),
                        false,
                    )
                } else {
                    (EvalResult::Inactive, false)
                }
            }
            (EVFILT_READ, FdPollKind::Device, true, _) => {
                if poll.read_eof {
                    (
                        EvalResult::Active(EvalOut {
                            data: 0,
                            fflags: 0,
                            flags: EV_EOF,
                            ext: None,
                        }),
                        false,
                    )
                } else {
                    (
                        EvalResult::Active(EvalOut {
                            data: poll.read_bytes.max(1),
                            fflags: 0,
                            flags: 0,
                            ext: None,
                        }),
                        false,
                    )
                }
            }
            (EVFILT_WRITE, FdPollKind::PipeWrite, _, true) => {
                if poll.write_eof {
                    return (
                        EvalResult::Active(EvalOut {
                            data: 0,
                            fflags: 0,
                            flags: EV_EOF,
                            ext: None,
                        }),
                        false,
                    );
                }
                let space = poll.write_bytes;
                if space >= lowat && space > 0 {
                    (
                        EvalResult::Active(EvalOut {
                            data: space,
                            fflags: 0,
                            flags: 0,
                            ext: None,
                        }),
                        false,
                    )
                } else {
                    (EvalResult::Inactive, false)
                }
            }
            (EVFILT_WRITE, FdPollKind::Device, _, true) => (
                EvalResult::Active(EvalOut {
                    data: poll.write_bytes.max(1),
                    fflags: 0,
                    flags: 0,
                    ext: None,
                }),
                false,
            ),
            (EVFILT_WRITE, FdPollKind::File, _, true) => (
                EvalResult::Active(EvalOut {
                    data: poll.write_bytes.max(1),
                    fflags: 0,
                    flags: 0,
                    ext: None,
                }),
                false,
            ),
            _ => (EvalResult::Inactive, false),
        }
    }

    fn eval_timer_knote(&mut self, kq: &mut Kqueue, idx: usize, now: u64) -> (EvalResult, bool) {
        let kn = &mut kq.knotes[idx];
        let FilterState::Timer(timer) = &mut kn.state else {
            return (EvalResult::Inactive, false);
        };
        if now < timer.deadline {
            return (EvalResult::Inactive, false);
        }
        let data;
        if timer.interval_ns > 0 {
            let interval = timer.interval_ns;
            let first = timer.deadline;
            let orig_arm = first.saturating_sub(interval);
            let elapsed = now.saturating_sub(orig_arm);
            let num_fired = (elapsed / interval).max(1);
            data = num_fired.min(i64::MAX as u64) as i64;
            if kn.flags & EV_ONESHOT == 0 {
                let next_wide = (first as u128)
                    .saturating_add((num_fired as u128).saturating_mul(interval as u128));
                let next = if next_wide > u64::MAX as u128 || next_wide as u64 <= now {
                    now.saturating_add(interval)
                } else {
                    next_wide as u64
                };
                timer.deadline = next;
            } else {
                timer.interval_ns = 0;
            }
        } else {
            data = 1;
            timer.interval_ns = 0;
        }
        // One-shot timers are removed by the caller when EV_ONESHOT is set.
        (
            EvalResult::Active(EvalOut {
                data,
                fflags: 0,
                flags: 0,
                ext: None,
            }),
            false,
        )
    }

    fn eval_machport_knote(
        &mut self,
        kq: &mut Kqueue,
        idx: usize,
        area: &mut DataArea,
    ) -> (EvalResult, bool) {
        let kn = &kq.knotes[idx];
        let ident = kn.ident as u32;
        let fflags = kn.fflags;
        let queued = self.ports.queued_messages_for(ident);
        if queued == 0 {
            return (EvalResult::Inactive, false);
        }
        if (fflags & MACH_RCV_MSG as u32) != 0
            && area.remaining > 0
            && let Some(msg) = self.ports.dequeue_message_for(ident)
        {
            let remaining = area.remaining;
            let msg_addr = area.ptr.wrapping_add(area.offset as u64);
            let rcv_size = remaining.min(u32::MAX as usize) as u32;
            match self.copyout_received_message(msg, ident, msg_addr, rcv_size, u64::from(fflags)) {
                Ok((msg_size, written)) => {
                    let written = written as usize;
                    let trailer_len = written.saturating_sub(msg_size as usize);
                    area.offset += written;
                    area.remaining -= written;
                    area.used = true;
                    return (
                        EvalResult::Active(EvalOut {
                            data: i64::from(msg_size),
                            fflags: 0,
                            flags: 0,
                            ext: Some([
                                msg_addr,
                                u64::from(msg_size),
                                (trailer_len as u64) << 32,
                                0,
                            ]),
                        }),
                        false,
                    );
                }
                Err(_kr) => {
                    // The message was requeued (e.g. too large for this copyout
                    // area). Report no data rather than consuming it.
                    return (
                        EvalResult::Active(EvalOut {
                            data: 0,
                            fflags: 0,
                            flags: 0,
                            ext: Some([0, 0, 0, 0]),
                        }),
                        false,
                    );
                }
            }
        }
        (
            EvalResult::Active(EvalOut {
                data: 0,
                fflags: 0,
                flags: 0,
                ext: None,
            }),
            false,
        )
    }

    fn eval_workloop_knote(&mut self, kq: &mut Kqueue, idx: usize, now: u64) -> (EvalResult, bool) {
        let kn = &kq.knotes[idx];
        let kn_fflags = kn.fflags;
        let FilterState::Workloop(state) = &kn.state else {
            return (EvalResult::Inactive, false);
        };
        let command = state.command;
        let woken = state.woken;
        match command {
            NOTE_WL_THREAD_REQUEST => {
                if !kn.pending {
                    return (EvalResult::Inactive, false);
                }
                // While a sync owner owns the workloop, XNU's
                // filt_wlprocess reactivates the thread request instead of
                // delivering it.  Keep the request pending until ownership
                // ends so a returning worker cannot spin on itself.
                if kq.workloop.as_ref().is_some_and(|wl| wl.owner.is_some()) {
                    return (EvalResult::Inactive, false);
                }
                // Idle-queue guard: only hand out a thread when there is
                // other deliverable work.
                let has_work = kq
                    .knotes
                    .iter()
                    .enumerate()
                    .any(|(i, k)| i != idx && knote_pending_work(k, now));
                if !has_work {
                    return (EvalResult::Inactive, false);
                }
                kq.knotes[idx].pending = false;
                if let Some(wl) = kq.workloop.as_mut() {
                    wl.thread_request = false;
                    wl.last_activity_ns = now;
                }
                (
                    EvalResult::Active(EvalOut {
                        data: 0,
                        fflags: kn_fflags,
                        flags: 0,
                        ext: None,
                    }),
                    false,
                )
            }
            NOTE_WL_SYNC_WAIT | NOTE_WL_SYNC_IPC => {
                if !woken {
                    return (EvalResult::Inactive, false);
                }
                if let Some(wl) = kq.workloop.as_mut() {
                    wl.last_activity_ns = now;
                }
                (
                    EvalResult::Active(EvalOut {
                        data: 0,
                        fflags: NOTE_WL_SYNC_WAKE,
                        flags: 0,
                        ext: None,
                    }),
                    true,
                )
            }
            _ => (EvalResult::Inactive, false),
        }
    }

    /// Applies the kevent changes a workqueue worker returned from a
    /// workloop through `workq_kernreturn(WQOPS_THREAD_WORKLOOP_RETURN)`
    /// (XNU `kevent_workq_internal` applies the returned changelist before
    /// rescanning the workloop).
    pub(crate) fn apply_workloop_return_changes(
        &mut self,
        workloop_id: u64,
        changelist: u64,
        nchanges: i32,
    ) -> usize {
        if changelist == 0 || nchanges <= 0 {
            return 0;
        }
        let Some(kq) = self.sync.kqueues.workloops.get(&workloop_id).cloned() else {
            return 0;
        };
        let mut applied = 0usize;
        for i in 0..nchanges as usize {
            let Some(addr) = changelist.checked_add((i * KEVENT_QOS_SIZE) as u64) else {
                break;
            };
            let Some(bytes) = self.memory.read_bytes(addr, KEVENT_QOS_SIZE) else {
                break;
            };
            let Some(kev) = KeventQos::decode_qos(bytes) else {
                break;
            };
            let ctx = ChangeCtx {
                is_qos: true,
                change_addr: addr,
            };
            if self.process_change(&kq, kev, &ctx).is_ok() {
                applied += 1;
            }
        }
        applied
    }

    /// Non-destructive check for whether a workloop currently has work that a
    /// worker could pick up (used after applying returned changes).
    pub(crate) fn workloop_has_ready_events(&mut self, workloop_id: u64) -> bool {
        let Some(kq) = self.sync.kqueues.workloops.get(&workloop_id).cloned() else {
            return false;
        };
        let now = self.absolute_time_ns();
        let kq = kq.borrow();
        for k in &kq.knotes {
            if !k.enabled {
                continue;
            }
            if k.filter == EVFILT_WORKLOOP {
                // A pending thread request is itself work: libdispatch queues
                // blocks on a workloop through this request even when no
                // source knote is currently ready. prepare_workloop_worker_events
                // consumes (clears) the pending flag when it builds the event
                // list, so a worker that returns without re-requesting parks.
                if let FilterState::Workloop(state) = &k.state
                    && state.command == NOTE_WL_THREAD_REQUEST
                    && k.pending
                    && kq.workloop.as_ref().is_none_or(|wl| wl.owner.is_none())
                {
                    return true;
                }
                continue;
            }
            if self.knote_pending_work_now(k, now) {
                return true;
            }
        }
        false
    }

    /// Populates a workloop workqueue worker's stack event list (and data
    /// area for Mach messages). Explicit `NOTE_WL_THREAD_REQUEST` events and
    /// ready source knotes (MachPort, timers, ...) are both drained exactly
    /// like `kevent_id` would deliver them.
    pub(crate) fn prepare_workloop_worker_events(
        &mut self,
        workloop_id: u64,
        event_list: u64,
        data_buf: u64,
        data_capacity: usize,
        max_events: usize,
    ) -> Option<usize> {
        let kq_rc = self.sync.kqueues.workloops.get(&workloop_id).cloned()?;
        let now = self.absolute_time_ns();
        let mut area = DataArea {
            ptr: data_buf,
            offset: 0,
            remaining: data_capacity,
            used: false,
        };
        let mut outputs: Vec<KeventQos> = Vec::new();
        {
            let mut kq = kq_rc.borrow_mut();
            let mut idx = 0usize;
            while idx < kq.knotes.len() && outputs.len() < max_events {
                if kq.knotes[idx].filter == EVFILT_WORKLOOP {
                    idx += 1;
                    continue;
                }
                if !kq.knotes[idx].enabled && !knote_forced_deliver(&kq.knotes[idx]) {
                    idx += 1;
                    continue;
                }
                let (res, remove_after) = self.eval_knote(&mut kq, idx, now, &mut area);
                match res {
                    EvalResult::Inactive => idx += 1,
                    EvalResult::Remove => {
                        kq.knotes.remove(idx);
                    }
                    EvalResult::Active(out) => {
                        let kn = &kq.knotes[idx];
                        let mut out_flags = out.flags;
                        let mut persistent = kn.flags & PERSISTENT_FLAGS;
                        persistent &= !EV_VANISHED;
                        out_flags |= persistent;
                        let mut ext = out.ext.unwrap_or(kn.ext);
                        if kn.filter == EVFILT_TIMER {
                            ext[0] = 0;
                        }
                        let data = if kn.filter == EVFILT_MACHPORT
                            && (kn.fflags & MACH_RCV_MSG as u32) != 0
                        {
                            // XNU reports MACH_PORT_NULL in kev->data on a
                            // successful EVFILT_MACHPORT receive.
                            0
                        } else {
                            out.data
                        };
                        outputs.push(KeventQos {
                            ident: kn.ident,
                            filter: kn.filter,
                            qos: kn.qos,
                            flags: out_flags,
                            udata: kn.udata,
                            fflags: out.fflags,
                            xflags: 0,
                            data,
                            ext,
                        });
                        let mut remove = remove_after;
                        let dispatch = kn.flags & EV_DISPATCH != 0 && kn.filter != EVFILT_MACHPORT;
                        let oneshot = kn.flags & EV_ONESHOT != 0;
                        let dispatch2 = kn.flags & EV_DISPATCH2 == EV_DISPATCH2;
                        if dispatch {
                            kq.knotes[idx].enabled = false;
                        }
                        if oneshot && !dispatch2 {
                            remove = true;
                        }
                        if remove {
                            kq.knotes.remove(idx);
                        } else {
                            idx += 1;
                        }
                    }
                }
            }
            if outputs.len() < max_events
                && kq.workloop.as_ref().is_some_and(|wl| wl.owner.is_none())
                && let Some(idx) = kq.knotes.iter().position(|kn| {
                    kn.filter == EVFILT_WORKLOOP
                        && kn.enabled
                        && kn.pending
                        && matches!(
                            kn.state,
                            FilterState::Workloop(WlState {
                                command: NOTE_WL_THREAD_REQUEST,
                                ..
                            })
                        )
                })
            {
                let kn = &kq.knotes[idx];
                if crate::syscalls::trace_detail_enabled() {
                    let st = self.memory.read_u64(workloop_id.wrapping_add(0x38));
                    crate::syscalls::trace_detail(format_args!(
                        "wl_take wl={:#x} ident={:#x} udata={:#x} fflags={:#x} state={:?}",
                        workloop_id, kn.ident, kn.udata, kn.fflags, st
                    ));
                }
                outputs.push(KeventQos {
                    ident: kn.ident,
                    filter: EVFILT_WORKLOOP,
                    flags: kn.flags & PERSISTENT_FLAGS,
                    qos: kn.qos,
                    udata: kn.udata,
                    fflags: kn.fflags,
                    xflags: 0,
                    data: 0,
                    ext: kn.ext,
                });
                kq.knotes[idx].pending = false;
                if let Some(wl) = kq.workloop.as_mut() {
                    wl.thread_request = false;
                    wl.last_activity_ns = now;
                }
            }
        }
        if crate::syscalls::trace_detail_enabled() {
            for (i, ev) in outputs.iter().enumerate() {
                crate::syscalls::trace_detail(format_args!(
                    "wl_prepare idx={} ident={:#x} filter={} flags={:#x} fflags={:#x} qos={:#x} udata={:#x} data={} ext={:?}",
                    i, ev.ident, ev.filter, ev.flags, ev.fflags, ev.qos, ev.udata, ev.data, ev.ext
                ));
            }
        }
        for (i, event) in outputs.iter().enumerate() {
            let addr = event_list.checked_add((i * KEVENT_QOS_SIZE) as u64)?;
            if !self.memory.write_bytes(addr, &event.encode_qos()) {
                return None;
            }
        }
        Some(outputs.len())
    }

    // -- notifications -------------------------------------------------------

    fn all_kqueues(&self) -> Vec<Rc<RefCell<Kqueue>>> {
        self.sync.kqueues.unique_kqueues()
    }

    /// Records a signal for every `EVFILT_SIGNAL` knote watching `sig`.
    /// Called from `kill` / `__pthread_kill`; fires even if the signal is
    /// masked, ignored, or handled.
    pub fn kqueue_notify_signal(&mut self, sig: u32) {
        if sig == 0 || sig >= NSIG as u32 {
            return;
        }
        for kq in self.all_kqueues() {
            let mut kq = kq.borrow_mut();
            for kn in kq.knotes.iter_mut() {
                if kn.filter == EVFILT_SIGNAL
                    && kn.ident == sig as u64
                    && let FilterState::Signal { count } = &mut kn.state
                {
                    *count = count.saturating_add(1);
                }
            }
        }
    }

    /// Delivers a process event (`NOTE_EXIT`, `NOTE_EXITSTATUS`, `NOTE_FORK`,
    /// `NOTE_EXEC`, `NOTE_SIGNAL`, `NOTE_REAP`) to matching `EVFILT_PROC`
    /// knotes. `exit_status` is reported when `NOTE_EXITSTATUS` was requested.
    pub fn kqueue_notify_proc_event(&mut self, pid: i32, fflags: u32, exit_status: i32) {
        for kq in self.all_kqueues() {
            let mut kq = kq.borrow_mut();
            for kn in kq.knotes.iter_mut() {
                if kn.filter != EVFILT_PROC || kn.ident != pid as u64 {
                    continue;
                }
                let interested = kn.fflags;
                let event = fflags & NOTE_PCTRLMASK;
                if event & interested == 0 && (event == NOTE_REAP && interested & NOTE_REAP == 0) {
                    continue;
                }
                if let FilterState::Proc { pending, exit_data } = &mut kn.state {
                    if event & NOTE_EXIT != 0 {
                        *pending |= NOTE_EXIT;
                        if interested & NOTE_EXITSTATUS != 0 {
                            *pending |= NOTE_EXITSTATUS;
                            *exit_data = exit_status as i64;
                        }
                        if interested & NOTE_EXIT_DETAIL != 0 {
                            *pending |= NOTE_EXIT_DETAIL;
                        }
                        kn.out_flags |= EV_EOF;
                    } else if event & NOTE_FORK != 0 {
                        *pending |= NOTE_FORK;
                    } else if event & NOTE_EXEC != 0 {
                        *pending |= NOTE_EXEC;
                    } else if event & NOTE_SIGNAL != 0 {
                        *pending |= NOTE_SIGNAL | (fflags & NOTE_PDATAMASK);
                    } else if event & NOTE_REAP != 0 {
                        *pending |= NOTE_REAP;
                        kn.out_flags |= EV_EOF;
                    } else {
                        *pending |= event;
                    }
                    kn.pending = true;
                }
            }
        }
    }

    /// Queues vnode events for `EVFILT_VNODE` knotes attached to `ident`
    /// (the fd number used at attach time).
    pub fn kqueue_notify_vnode(&mut self, ident: u64, fflags: u32) {
        for kq in self.all_kqueues() {
            let mut kq = kq.borrow_mut();
            for kn in kq.knotes.iter_mut() {
                if kn.filter == EVFILT_VNODE
                    && kn.ident == ident
                    && let FilterState::Vnode { pending } = &mut kn.state
                {
                    *pending |= fflags & kn.fflags;
                }
            }
        }
    }

    /// Queues filesystem mount events for `EVFILT_FS` knotes.
    pub fn kqueue_notify_fs(&mut self, fflags: u32) {
        for kq in self.all_kqueues() {
            let mut kq = kq.borrow_mut();
            for kn in kq.knotes.iter_mut() {
                if kn.filter == EVFILT_FS
                    && let FilterState::Fs { pending } = &mut kn.state
                {
                    *pending |= fflags;
                }
            }
        }
    }

    /// Queues memory-pressure events for `EVFILT_VM` knotes.
    pub fn kqueue_notify_vm(&mut self, fflags: u32) {
        for kq in self.all_kqueues() {
            let mut kq = kq.borrow_mut();
            for kn in kq.knotes.iter_mut() {
                if kn.filter == EVFILT_VM
                    && let FilterState::Vm { pending } = &mut kn.state
                {
                    *pending |= fflags;
                }
            }
        }
    }

    /// Queues jetsam/memorystatus events for `EVFILT_MEMORYSTATUS` knotes.
    pub fn kqueue_notify_memorystatus(&mut self, fflags: u32) {
        for kq in self.all_kqueues() {
            let mut kq = kq.borrow_mut();
            for kn in kq.knotes.iter_mut() {
                if kn.filter == EVFILT_MEMORYSTATUS
                    && let FilterState::MemoryStatus { pending } = &mut kn.state
                {
                    *pending |= fflags;
                }
            }
        }
    }
}

fn knote_pending_work(k: &Knote, now: u64) -> bool {
    if !k.enabled {
        return false;
    }
    match &k.state {
        FilterState::User { triggered, .. } => *triggered,
        FilterState::Timer(t) => t.deadline <= now,
        FilterState::Signal { count } => *count > 0,
        FilterState::Proc { pending, .. }
        | FilterState::Vnode { pending }
        | FilterState::Fs { pending }
        | FilterState::Vm { pending }
        | FilterState::MemoryStatus { pending } => *pending != 0,
        FilterState::Workloop(_) => false,
        // Fd/MachPort readiness depends on live kernel state; treat them as
        // potentially deliverable so the idle guard never suppresses a queue
        // that still has fd/port watches.
        FilterState::Fd | FilterState::MachPort => true,
    }
}

fn knote_forced_deliver(knote: &Knote) -> bool {
    matches!(
        &knote.state,
        FilterState::Workloop(s) if s.command == NOTE_WL_SYNC_WAIT && s.woken
            || s.command == NOTE_WL_SYNC_IPC && s.woken
    )
}

fn apply_user_fflags(current: u32, input: u32) -> (bool, u32) {
    let low = input & NOTE_FFLAGSMASK;
    let next = match input & NOTE_FFCTRLMASK {
        NOTE_FFNOP => current,
        NOTE_FFAND => current & low,
        NOTE_FFOR => current | low,
        NOTE_FFCOPY => low,
        _ => current,
    };
    (input & NOTE_TRIGGER != 0, next & NOTE_FFLAGSMASK)
}
