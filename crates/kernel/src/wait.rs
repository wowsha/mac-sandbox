//! Kernel-side blocking/wait model for the runtime thread scheduler.
//!
//! The original sandbox executed one guest thread at a time and answered
//! "would block" with a synthetic error/timeout status. That is still the
//! default so single-threaded tests and the pre-scheduler runtime keep their
//! historical behaviour. Once a runtime scheduler enables blocking waits
//! ([`Kernel::set_blocking_waits`]), a syscall that must wait instead:
//!
//! 1. records its waiter in the underlying primitive (semaphore, ulock,
//!    psynch, eventlink, kqueue, port queue, signal mask, ...);
//! 2. stores a [`WaitEntry`] in [`Kernel`]'s wait table; and
//! 3. returns [`SyscallOutcome::Blocked`] with a copyable [`WaitInfo`].
//!
//! The scheduler is expected to:
//!
//! * keep the thread's `GuestState` in its thread record and schedule another
//!   runnable thread after observing `Blocked`;
//! * call [`Kernel::poll_waits_now`] after each syscall/event and periodically
//!   (or sleep until [`Kernel::next_wakeup_ns`]) so deadlines, timers, port
//!   deliveries and signals mark blocked threads runnable;
//! * before resuming a thread that has a ready wait, call
//!   [`Kernel::resume_blocked_thread`] with that thread's `GuestState` (it
//!   writes the syscall return value/copyout and consumes the wait entry);
//! * call [`Kernel::prepare_thread_resume`] just before entering the JIT to
//!   flush pending signal delivery into the thread's `GuestState`;
//! * call [`Kernel::poll_waits_at`] when advancing virtual/real time.
//!
//! Time is the same monotonic Mach-nanosecond clock the existing timers and
//! primitives use (`Kernel::absolute_time_ns`).

use std::collections::BTreeMap;

use macsandbox_arch::GuestState;

use crate::Kernel;
use crate::SyscallOutcome;
use crate::abi::*;
use crate::ports::THREAD_SELF_PORT;
use crate::signals::{SigInfo, SignalOutcome};
use crate::threads::ThreadRunState;

/// Identifies a kqueue independently of its `Rc` allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KqueueKey {
    Fd(i32),
    Workloop(u64),
    Workq,
}

/// What a blocked thread is waiting for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitKind {
    Semaphore { name: u32 },
    Eventlink { port: u32, wait_count: u64 },
    Ulock { addr: u64 },
    PsynchMutex { addr: u64 },
    PsynchCv { cv: u64 },
    PsynchRw { addr: u64 },
    Kevent { key: KqueueKey },
    SignalSuspend,
    SignalWait { set: u32 },
    MachMsg { rcv_name: u32 },
    Poll,
    Net,
    TtyRead { fd: i32 },
    FdRead { fd: i32 },
    MachWaitUntil,
    WorkqPark,
    /// Blocking `wait4(2)` / `waitid(2)` waiting for a matching child event.
    ChildExit {
        pid_arg: i32,
    },
}

/// Lightweight description returned in [`SyscallOutcome::Blocked`] and
/// stored in the thread record while blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitInfo {
    pub tid: u64,
    pub kind: WaitKind,
    pub deadline_ns: Option<u64>,
}

/// Why a blocked wait became runnable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitWake {
    /// The awaited condition/event occurred.
    Woken,
    /// The absolute Mach-nanosecond deadline passed.
    Timeout,
    /// An unmasked (or sigwait-selected) signal arrived.
    Interrupted,
    /// The process/thread was terminated or otherwise torn down.
    Terminated,
}

/// Parsed arguments needed to resume a blocking `kevent` scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeventWaitCtx {
    pub syscall: crate::sync::kqueue::KeventSyscall,
    pub key: KqueueKey,
    pub flags: u32,
    pub event: u64,
    pub nevents: usize,
    pub data_out: u64,
    pub data_available: u64,
    /// When set, this wait is a workloop `NOTE_WL_SYNC_WAIT` registration for
    /// `ident` and completes only when that waiter knote is woken.
    pub sync_wait_ident: Option<u64>,
}

/// Parsed arguments needed to resume a blocking `mach_msg` receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MachMsgWaitCtx {
    pub rcv_name: u32,
    pub rcv_ptr: u64,
    pub rcv_size: u32,
    pub options: u64,
    pub abortable: bool,
}

/// Snapshot of a `select` wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SelectWaitCtx {
    pub nfds: usize,
    pub in_ptr: u64,
    pub out_ptr: u64,
    pub ex_ptr: u64,
    pub reads: Vec<u32>,
    pub writes: Vec<u32>,
    pub excepts: Vec<u32>,
}

/// Snapshot of a `poll` wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PollWaitCtx {
    pub fds_ptr: u64,
    pub nfds: usize,
    pub bytes: Vec<u8>,
}

/// Syscall shape to resume after a blocking wait for a child state change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChildWaitKind {
    Wait4 {
        pid_arg: i32,
        options: i32,
        status_ptr: u64,
        rusage_ptr: u64,
    },
    WaitId {
        idtype: i32,
        id: i32,
        infop: u64,
        options: i32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChildExitWaitCtx {
    pub kind: ChildWaitKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PollWaitKind {
    Select(SelectWaitCtx),
    Poll(PollWaitCtx),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WaitContext {
    Semaphore {
        name: u32,
        /// True for the BSD `__semwait_signal` ABI (errno/carry return
        /// convention) instead of the Mach trap return convention.
        bsd: bool,
        /// True when an absolute timeout exceeded the 32-bit Mach seconds
        /// range; a successful wait must still report EINTR.
        truncated: bool,
    },
    Eventlink {
        port: u32,
        wait_count: u64,
    },
    Ulock {
        addr: u64,
        expected: u64,
        opcode: u8,
        flags: u32,
    },
    PsynchMutex {
        addr: u64,
    },
    PsynchCv {
        cv: u64,
        mutex: u64,
    },
    PsynchRw {
        addr: u64,
        kind: crate::sync::psynch::RwWaiterKind,
    },
    Kevent(KeventWaitCtx),
    SignalSuspend {
        old_mask: u32,
    },
    SignalWait {
        set: u32,
        sig_ptr: u64,
    },
    MachMsg(MachMsgWaitCtx),
    Poll(PollWaitKind),
    Net(crate::net::NetWaitCtx),
    TtyRead {
        fd: i32,
        buf: u64,
        len: usize,
    },
    FdRead {
        fd: i32,
        buf: u64,
        len: usize,
    },
    MachWaitUntil,
    WorkqPark {
        worker_id: u64,
    },
    ChildExit(ChildExitWaitCtx),
}

#[derive(Debug, Clone)]
pub(crate) struct WaitEntry {
    pub info: WaitInfo,
    pub wake: Option<WaitWake>,
    pub context: WaitContext,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct WaitTable {
    entries: BTreeMap<u64, WaitEntry>,
}

impl WaitTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, tid: u64) -> Option<&WaitEntry> {
        self.entries.get(&tid)
    }

    pub fn get_mut(&mut self, tid: u64) -> Option<&mut WaitEntry> {
        self.entries.get_mut(&tid)
    }

    /// Snapshot iterator for diagnostics.
    pub(crate) fn diagnostic_entries(&self) -> impl Iterator<Item = (u64, &WaitEntry)> {
        self.entries.iter().map(|(&tid, entry)| (tid, entry))
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn waiting_tids(&self) -> Vec<u64> {
        self.entries.keys().copied().collect()
    }

    pub fn remove(&mut self, tid: u64) -> Option<WaitEntry> {
        self.entries.remove(&tid)
    }

    fn insert(&mut self, entry: WaitEntry) {
        self.entries.insert(entry.info.tid, entry);
    }
}

impl Kernel {
    /// Enables (or disables) real blocking waits. Disabled is the historical
    /// single-threaded behavior: waits return synthetic would-block/busy
    /// statuses and never produce [`SyscallOutcome::Blocked`].
    pub fn set_blocking_waits(&mut self, enabled: bool) {
        self.blocking_enabled = enabled;
    }

    /// Enables real blocking waits for the runtime scheduler.
    pub fn enable_blocking_waits(&mut self) {
        self.blocking_enabled = true;
    }

    pub fn blocking_waits_enabled(&self) -> bool {
        self.blocking_enabled
    }

    /// True when `tid` currently has a recorded blocked wait.
    pub fn is_thread_blocked(&self, tid: u64) -> bool {
        self.waits.get(tid).is_some()
    }

    /// True while any guest thread has a recorded blocked wait.
    pub fn has_blocked_waits(&self) -> bool {
        !self.waits.is_empty()
    }

    /// True once at least one blocked wait has a wake reason ready for
    /// [`Self::resume_blocked_thread`].
    pub fn has_ready_waits(&self) -> bool {
        self.waits.entries.values().any(|entry| entry.wake.is_some())
    }

    /// Number of currently blocked waits (diagnostics/tests).
    pub fn blocked_wait_count(&self) -> usize {
        self.waits.entries.len()
    }

    /// True when the scheduler should wake periodically to poll an external
    /// event source (the tty backend, an active process supervisor, or the
    /// cross-process Mach bridge, whose reader thread delivers messages from
    /// other workers while every guest thread is parked in a wait).
    pub fn needs_polling_wakeup(&self) -> bool {
        self.tty.is_some()
            || self.process_host_needs_poll()
            || self.mach_bridge.is_some()
            || self.iokit.notification_count() > 0
            || !self.deferred_synthetic_replies.is_empty()
    }

    /// True when the installed process host has workers or an upstream
    /// channel whose events must be pumped periodically while all threads
    /// sleep.
    pub fn process_host_needs_poll(&self) -> bool {
        self.process_host
            .as_ref()
            .is_some_and(|host| host.needs_poll())
    }

    /// Information about the blocked wait of `tid`, if any.
    pub fn wait_info(&self, tid: u64) -> Option<WaitInfo> {
        self.waits.get(tid).map(|e| e.info)
    }

    /// Wake reason once a wait became runnable but before it is resumed.
    pub fn wait_wake_reason(&self, tid: u64) -> Option<WaitWake> {
        self.waits.get(tid).and_then(|e| e.wake)
    }

    /// True when `tid` has a completed wait ready for
    /// [`Self::resume_blocked_thread`].
    pub fn has_ready_wait(&self, tid: u64) -> bool {
        self.waits
            .get(tid)
            .is_some_and(|entry| entry.wake.is_some())
    }

    /// True when a thread record is runnable (active, not suspended/stopped,
    /// and not blocked in the kernel).
    pub fn thread_is_runnable(&self, tid: u64) -> bool {
        if self.waits.get(tid).is_some_and(|e| e.wake.is_none()) {
            return false;
        }
        match self.threads.record(tid) {
            Some(rec) => {
                rec.is_active()
                    && rec.suspend_count <= 0
                    && !matches!(
                        rec.effective_run_state(),
                        ThreadRunState::Stopped
                            | ThreadRunState::Halted
                            | ThreadRunState::Waiting
                    )
            }
            None => false,
        }
    }

    /// Records a blocking wait for the current thread. Returns false when
    /// blocking waits are disabled (the caller should keep legacy behavior).
    pub(crate) fn request_block(
        &mut self,
        kind: WaitKind,
        deadline_ns: Option<u64>,
        context: WaitContext,
    ) -> bool {
        if !self.blocking_enabled {
            return false;
        }
        self.check_itimers();
        let deadline_ns = match (deadline_ns, self.itimers.next_deadline_ns()) {
            (Some(wait), Some(timer)) => Some(wait.min(timer)),
            (None, Some(timer)) => Some(timer),
            (wait, None) => wait,
        };
        let tid = self.thread.thread_id;
        let info = WaitInfo {
            tid,
            kind,
            deadline_ns,
        };
        self.waits.insert(WaitEntry {
            info,
            wake: None,
            context,
        });
        self.pending_block = Some(info);
        if let Some(rec) = self.threads.record_mut(tid) {
            rec.run_state = ThreadRunState::Waiting;
            rec.blocked_on = Some(info);
        }
        true
    }

    /// Marks a blocked thread runnable and records its wake reason.
    fn mark_wait_wake(&mut self, tid: u64, wake: WaitWake) {
        let mut woke = false;
        if let Some(entry) = self.waits.get_mut(tid)
            && entry.wake.is_none()
        {
            entry.wake = Some(wake);
            woke = true;
        }
        if woke && let Some(rec) = self.threads.record_mut(tid) {
            rec.blocked_on = None;
            if rec.is_active() && rec.suspend_count <= 0 {
                rec.run_state = ThreadRunState::Running;
            }
        }
        if woke && tid == self.threads.current_tid() {
            // Keep legacy mirrors consistent for code/tests reading
            // self.thread directly.
            self.thread.cancel_pending = self.threads.current().cancel_pending;
        }
    }

    /// Wakes all blocked waits with `wake` (process termination/takeover).
    /// Unlike normal condition wakes, a terminating process overrides an
    /// already-recorded interrupt wake reason.
    pub fn wake_all_waits(&mut self, wake: WaitWake) {
        let tids = self.waits.waiting_tids();
        for tid in tids {
            if let Some(entry) = self.waits.get_mut(tid) {
                entry.wake = Some(wake);
            }
            if let Some(rec) = self.threads.record_mut(tid) {
                rec.blocked_on = None;
                if wake != WaitWake::Terminated
                    && rec.is_active()
                    && rec.suspend_count <= 0
                {
                    rec.run_state = ThreadRunState::Running;
                }
            }
        }
    }

    /// Best-effort cleanup of primitive-side waiter records for `tid`.
    fn cleanup_waiter_state(&mut self, tid: u64) {
        for state in self.sync.semaphores.entries.values_mut() {
            state.waiters.retain(|w| w.thread != tid);
        }
        for state in self.sync.eventlinks.entries.values_mut() {
            state.waiters.retain(|w| w.thread != tid);
        }
        for state in self.sync.psynch.mutexes.values_mut() {
            state.waiters.retain(|w| w.thread != tid);
        }
        for state in self.sync.psynch.cvs.values_mut() {
            state.waiters.retain(|w| w.thread != tid);
        }
        for state in self.sync.psynch.rwlocks.values_mut() {
            state.waiters.retain(|w| w.thread != tid);
        }
        for state in self.sync.ulocks.entries_mut() {
            state.waiters.retain(|w| w.thread != tid);
        }
    }

    /// Removes a wait entry without resuming (scheduler cleanup helper).
    pub fn drop_wait(&mut self, tid: u64) -> Option<WaitInfo> {
        let entry = self.waits.remove(tid)?;
        self.cleanup_waiter_state(tid);
        if let Some(rec) = self.threads.record_mut(tid) {
            rec.blocked_on = None;
        }
        Some(entry.info)
    }

    /// Per-thread `__disable_threadsignal` flag for `tid`.
    fn thread_no_sigmask(&self, tid: u64) -> bool {
        if tid == self.thread.thread_id {
            self.signals.no_sigmask
        } else {
            self.threads
                .record(tid)
                .is_some_and(|rec| rec.no_sigmask)
        }
    }

    /// Effective pending signal mask for a thread (thread + process sets).
    fn thread_pending_mask(&self, tid: u64) -> u32 {
        if tid == self.thread.thread_id {
            return self.signals.effective_pending();
        }
        match self.threads.record(tid) {
            Some(rec) => rec.pending_signals | self.signals.process_pending,
            None => self.signals.effective_pending(),
        }
    }

    /// Effective blocking mask for a thread.
    fn thread_signal_mask(&self, tid: u64) -> u32 {
        if tid == self.thread.thread_id {
            return self.signals.mask;
        }
        match self.threads.record(tid) {
            Some(rec) => rec.signal_mask,
            None => self.signals.mask,
        }
    }

    /// Lowest deliverable signal for `tid`, if any.
    fn deliverable_signal_for(&self, tid: u64) -> Option<u32> {
        if self.thread_no_sigmask(tid) {
            return None;
        }
        let pending = self.thread_pending_mask(tid);
        let mask = if self.signals.stopped {
            pending & (sigmask(crate::signals::SIGKILL) | sigmask(crate::signals::SIGCONT))
        } else {
            pending & (!self.thread_signal_mask(tid) | SIG_CANTMASK)
        };
        if mask == 0 {
            None
        } else {
            Some(mask.trailing_zeros() + 1)
        }
    }

    /// Advances timers and resolves blocked waits at the current clock.
    pub fn poll_waits_now(&mut self) {
        let now = self.absolute_time_ns();
        self.poll_waits_at(now);
    }

    /// Advances virtual time to `now_ns` (absolute Mach nanoseconds).
    /// Fires due `mk_timer`s and marks every wait whose deadline/signal/
    /// condition is satisfied runnable. Idempotent and safe to call often.
    pub fn poll_waits_at(&mut self, now_ns: u64) {
        let current = self.absolute_time_ns();
        if now_ns > current {
            self.advance_time_ns(now_ns - current);
        }
        let now = self.absolute_time_ns().max(now_ns);
        // Poll the tty backend non-blockingly so host input (and signal
        // characters such as Ctrl-C) can wake blocked threads even when they
        // are not themselves waiting on a tty descriptor.
        if self.tty.is_some() {
            self.tty_poll_input();
        }
        self.fire_mk_timers_at(now);
        self.flush_deferred_synthetic_replies(now);
        // Events arriving on a dispatch workloop (for example a Mach port
        // message queued into a libxpc listener source) must re-arm the
        // workloop's thread request and wake a worker even when no thread is
        // currently inside a kevent syscall.
        let _ = self.workloop_watchdog();
        self.scan_waits_at(now);
    }

    fn flush_deferred_synthetic_replies(&mut self, now: u64) {
        if self.deferred_synthetic_replies.is_empty() {
            return;
        }
        let mut due = Vec::new();
        let deferred = std::mem::take(&mut self.deferred_synthetic_replies);
        for (deadline, port, bytes) in deferred {
            if deadline <= now {
                due.push((port, bytes));
            } else {
                self.deferred_synthetic_replies.push((deadline, port, bytes));
            }
        }
        for (port, bytes) in due {
            self.enqueue_synthetic_system_reply(port, bytes);
        }
    }

    pub(crate) fn fire_mk_timers_at(&mut self, now: u64) {
        // Fire timers without recursively scanning waits; reuse the same
        // message enqueue path as mk_timer_poll_at.
        let due: Vec<u32> = self
            .sync
            .timers
            .entries
            .iter_mut()
            .filter_map(|(&name, timer)| {
                // Timers are armed with Mach absolute ticks; compare the
                // converted nanosecond deadline against the nanosecond clock.
                if timer.armed && timer.deadline_ns <= now {
                    timer.armed = false;
                    timer.total_fires = timer.total_fires.saturating_add(1);
                    Some(name)
                } else {
                    None
                }
            })
            .collect();
        for name in due {
            if self.ports.kind(name) == Some(crate::ports::PortKind::Timer) {
                let msg = Kernel::mk_timer_message_for(name);
                let _ = self.ports.enqueue_message(
                    name,
                    MACH_MSG_TYPE_COPY_SEND,
                    msg,
                    0,
                    0,
                    true,
                );
            }
        }
    }

    /// Re-evaluates every blocked wait against signals, deadlines and
    /// primitive/port/kqueue readiness.
    pub fn scan_waits_at(&mut self, now: u64) {
        self.wake_ready_workloops();
        let tids = self.waits.waiting_tids();
        for tid in tids {
            let Some(entry) = self.waits.get(tid) else {
                continue;
            };
            if entry.wake.is_some() {
                continue;
            }
            let info = entry.info;
            let context = entry.context.clone();
            let wake = self.eval_wait(&info, &context, now);
            if let Some(reason) = wake {
                self.mark_wait_wake(tid, reason);
            }
        }
    }

    fn eval_wait(&mut self, info: &WaitInfo, ctx: &WaitContext, now: u64) -> Option<WaitWake> {
        let tid = info.tid;
        // A ready child result wins even if SIGCHLD (or another signal) is
        // pending: wait4/waitid should report/reap the terminated child.
        if let WaitContext::ChildExit(child) = ctx
            && self.child_wait_condition_ready(child)
        {
            return Some(WaitWake::Woken);
        }
        // Signals first (matches XNU's wait gate order).
        match &ctx {
            WaitContext::SignalSuspend { .. } => {
                if self.deliverable_signal_for(tid).is_some() {
                    return Some(WaitWake::Woken);
                }
            }
            WaitContext::SignalWait { set, .. } => {
                let pending = self.thread_pending_mask(tid) & *set;
                if pending != 0 {
                    return Some(WaitWake::Woken);
                }
            }
            WaitContext::MachMsg(m) => {
                if m.abortable && self.deliverable_signal_for(tid).is_some() {
                    return Some(WaitWake::Interrupted);
                }
            }
            _ => {
                if self.deliverable_signal_for(tid).is_some() {
                    return Some(WaitWake::Interrupted);
                }
            }
        }

        // Conditions.
        let ready = match ctx {
            WaitContext::Semaphore { name, .. } => self
                .sync
                .semaphores
                .entries
                .get(name)
                .is_some_and(|s| {
                    s.waiters
                        .iter()
                        .any(|w| w.thread == tid && w.woken)
                        || s.count > 0
                }),
            WaitContext::Eventlink { port, wait_count } => {
                let deadline_reached = info
                    .deadline_ns
                    .is_some_and(|d| now >= d);
                self.sync
                    .eventlinks
                    .entries
                    .get(port)
                    .is_some_and(|s| s.sync_counter > *wait_count)
                    || deadline_reached
            }
            WaitContext::Ulock {
                addr,
                expected,
                opcode,
                ..
            } => {
                let woken = self.sync.ulocks.get(*addr).is_some_and(|u| {
                    u.waiters
                        .iter()
                        .any(|w| w.thread == tid && w.woken)
                });
                let changed = match *opcode as u32 {
                    UL_COMPARE_AND_WAIT | UL_UNFAIR_LOCK | UL_COMPARE_AND_WAIT_SHARED => self
                        .memory
                        .read_u32(*addr)
                        .is_some_and(|v| u64::from(v) != *expected),
                    _ => self
                        .memory
                        .read_u64(*addr)
                        .is_some_and(|v| v != *expected),
                };
                woken || changed
            }
            WaitContext::PsynchMutex { addr } => self
                .sync
                .psynch
                .mutexes
                .get(addr)
                .is_some_and(|m| {
                    m.waiters
                        .iter()
                        .any(|w| w.thread == tid && w.woken)
                }),
            WaitContext::PsynchCv { cv, .. } => self
                .sync
                .psynch
                .cvs
                .get(cv)
                .is_some_and(|c| {
                    c.waiters
                        .iter()
                        .any(|w| w.thread == tid && w.woken)
                }),
            WaitContext::PsynchRw { addr, kind } => self
                .sync
                .psynch
                .rwlocks
                .get(addr)
                .is_some_and(|l| {
                    l.waiters
                        .iter()
                        .any(|w| w.thread == tid && w.kind == *kind && w.woken)
                }),
            WaitContext::Kevent(kc) => match kc.sync_wait_ident {
                Some(ident) => self.kqueue_sync_wait_ready(kc.key, ident),
                None => self.kqueue_peek_ready(kc.key, now),
            },
            WaitContext::MachMsg(m) => {
                self.ports.queued_messages_for(m.rcv_name) > 0
                    || self.ports.receive_dead(m.rcv_name)
                    || !self.ports.is_valid(m.rcv_name)
            }
            WaitContext::Poll(p) => self.poll_wait_ready(p, now).is_some(),
            WaitContext::Net(ctx) => self.net_wait_ready(ctx),
            WaitContext::TtyRead { fd, .. } => self.tty_read_ready(*fd),
            WaitContext::FdRead { fd, .. } => self.fd_read_ready(*fd),
            WaitContext::MachWaitUntil => info.deadline_ns.is_some_and(|d| now >= d),
            WaitContext::SignalSuspend { .. } | WaitContext::SignalWait { .. } => false,
            WaitContext::WorkqPark { worker_id } => self
                .workqueue
                .worker(*worker_id)
                .is_some_and(|w| w.state == crate::workqueue::WorkqWorkerState::Runnable),
            WaitContext::ChildExit(child) => self.child_wait_condition_ready(child),
        };
        if ready {
            return Some(WaitWake::Woken);
        }
        // Deadlines. Poll/eventlink readiness checks above already consider
        // timeout for eventlink's return value, so only treat timeout here.
        if let Some(deadline) = info.deadline_ns
            && now >= deadline
            && !matches!(ctx, WaitContext::MachWaitUntil)
        {
            return Some(WaitWake::Timeout);
        }
        None
    }

    /// Earliest absolute Mach-nanosecond deadline across blocked waits,
    /// armed mk_timers and kqueue timers, for scheduler sleep calculation.
    pub fn next_wakeup_ns(&self) -> Option<u64> {
        let mut next: Option<u64> = None;
        let mut consider = |v: u64| {
            next = Some(next.map_or(v, |old| old.min(v)));
        };
        let mut kevent_keys: Vec<KqueueKey> = Vec::new();
        let mut has_mach_receive = false;
        for entry in self.waits.entries.values() {
            if entry.wake.is_some() {
                continue;
            }
            if let Some(d) = entry.info.deadline_ns {
                consider(d);
            }
            match &entry.context {
                WaitContext::Kevent(kc) => {
                    if !kevent_keys.contains(&kc.key) {
                        kevent_keys.push(kc.key);
                    }
                }
                WaitContext::MachMsg(_) => has_mach_receive = true,
                _ => {}
            }
        }
        if let Some(deadline) = self
            .deferred_synthetic_replies
            .iter()
            .map(|(deadline, _, _)| *deadline)
            .min()
        {
            consider(deadline);
        }
        // Armed mk_timer expiry can only satisfy a blocked Mach receive; an
        // unrelated timer must not make an idle scheduler spin or wake early.
        if has_mach_receive {
            for timer in self.sync.timers.entries.values() {
                if timer.armed {
                    // `next_wakeup_ns` is consumed by a nanosecond scheduler;
                    // convert the timer's Mach-tick deadline.
                    consider(timer.deadline_ns);
                }
            }
        }
        // Only kqueue timers watched by an active blocked kevent wait can wake
        // the scheduler; unawaited timers fire when their kqueue is next
        // polled by the guest.
        for key in kevent_keys {
            let Some(kq) = self.get_kqueue_by_key(key) else {
                continue;
            };
            let kq = kq.borrow();
            for kn in &kq.knotes {
                if kn.enabled
                    && kn.filter == EVFILT_TIMER
                    && let Some(d) = kn.timer_deadline_for_wait()
                {
                    consider(d);
                }
            }
        }
        next
    }

    /// Splits a raw `kevent` timeout (relative timespec) into an absolute
    /// Mach deadline. Called by the kqueue syscall layer.
    pub(crate) fn wait_deadline_after_ns(&self, delta_ns: u64) -> u64 {
        self.absolute_time_ns().saturating_add(delta_ns)
    }

    /// Resumes a blocked syscall once its wait is ready. Writes the syscall
    /// result/copyout into `state` and returns `Some(Continue)` (or `None`
    /// when `tid` has no ready wait). The wait entry is removed on success.
    ///
    /// If `tid` is not the kernel's current thread it is switched in first so
    /// per-thread signal masks/pending state (and `self.thread`) match the
    /// waiter before the syscall result is produced.
    pub fn resume_blocked_thread(
        &mut self,
        tid: u64,
        state: &mut GuestState,
    ) -> Option<SyscallOutcome> {
        let timer_signal = self.check_itimers();
        let mut wake = self.waits.get(tid)?.wake?;
        if timer_signal && wake == WaitWake::Timeout {
            wake = WaitWake::Interrupted;
        }
        if self.threads.current_tid() != tid {
            let _ = self.switch_current_thread(tid);
        }
        let entry = self.waits.remove(tid)?;
        if let Some(rec) = self.threads.record_mut(tid) {
            rec.blocked_on = None;
            if rec.is_active() && rec.suspend_count <= 0 && rec.run_state == ThreadRunState::Waiting
            {
                rec.run_state = ThreadRunState::Running;
            }
        }
        self.resume_wait_entry(&entry, wake, state);
        Some(SyscallOutcome::Continue)
    }

    fn resume_wait_entry(&mut self, entry: &WaitEntry, wake: WaitWake, state: &mut GuestState) {
        match &entry.context {
            WaitContext::Semaphore {
                name,
                bsd,
                truncated,
            } => {
                self.resume_semaphore(*name, *bsd, *truncated, entry.info.tid, wake, state);
            }
            WaitContext::Eventlink { port, wait_count } => {
                self.resume_eventlink(*port, *wait_count, entry.info.tid, wake, state);
            }
            WaitContext::Ulock {
                addr,
                expected: _,
                opcode,
                flags,
            } => {
                self.resume_ulock(*addr, *opcode, *flags, entry.info.tid, wake, state);
            }
            WaitContext::PsynchMutex { addr } => {
                self.resume_psynch_mutex(*addr, entry.info.tid, wake, state);
            }
            WaitContext::PsynchCv { cv, mutex } => {
                self.resume_psynch_cv(*cv, *mutex, entry.info.tid, wake, state);
            }
            WaitContext::PsynchRw { addr, kind } => {
                self.resume_psynch_rw(*addr, *kind, entry.info.tid, wake, state);
            }
            WaitContext::Kevent(kc) => {
                self.resume_kevent_wait(kc, wake, state);
            }
            WaitContext::SignalSuspend { old_mask } => {
                self.signals.sigsuspend_old_mask = Some(*old_mask);
                crate::syscalls::return_error(state, EINTR);
            }
            WaitContext::SignalWait { set, sig_ptr } => {
                self.resume_signal_wait(*set, *sig_ptr, state);
            }
            WaitContext::MachMsg(m) => {
                self.resume_mach_msg_wait(m, wake, state);
            }
            WaitContext::Poll(p) => {
                self.resume_poll_wait(p, wake, state);
            }
            WaitContext::Net(ctx) => {
                let ctx = ctx.clone();
                self.resume_net_wait(&ctx, wake, state);
            }
            WaitContext::TtyRead { fd, buf, len } => {
                self.resume_tty_read(*fd, *buf, *len, wake, state);
            }
            WaitContext::FdRead { fd, buf, len } => {
                self.resume_fd_read(*fd, *buf, *len, wake, state);
            }
            WaitContext::MachWaitUntil => {
                crate::syscalls::return_mach(state, KERN_SUCCESS);
            }
            WaitContext::WorkqPark { worker_id } => {
                if wake == WaitWake::Woken
                    && self.resume_workqueue_worker_state(entry.info.tid, *worker_id, state)
                {
                    return;
                }
                crate::syscalls::return_value(state, 0);
            }
            WaitContext::ChildExit(child) => {
                self.resume_child_wait(child, wake, state);
            }
        }
    }

    fn resume_semaphore(
        &mut self,
        name: u32,
        bsd: bool,
        truncated: bool,
        tid: u64,
        wake: WaitWake,
        state: &mut GuestState,
    ) {
        let mut consumed_woken = false;
        if let Some(state_sema) = self.sync.semaphores.entries.get_mut(&name) {
            if let Some(idx) = state_sema
                .waiters
                .iter()
                .position(|w| w.thread == tid && w.woken)
            {
                state_sema.waiters.remove(idx);
                consumed_woken = true;
            } else {
                state_sema.waiters.retain(|w| w.thread != tid);
            }
            if wake == WaitWake::Woken {
                if !consumed_woken && state_sema.count > 0 {
                    state_sema.count -= 1;
                }
                state_sema.total_waits = state_sema.total_waits.saturating_add(1);
            }
        }
        if bsd {
            match wake {
                WaitWake::Woken if truncated => {
                    crate::syscalls::return_error(state, EINTR);
                }
                WaitWake::Woken => crate::syscalls::return_value(state, 0),
                WaitWake::Timeout => crate::syscalls::return_error(state, ETIMEDOUT),
                WaitWake::Interrupted | WaitWake::Terminated => {
                    crate::syscalls::return_error(state, EINTR);
                }
            }
            return;
        }
        let kr = match wake {
            WaitWake::Woken => KERN_SUCCESS,
            WaitWake::Timeout => KERN_OPERATION_TIMED_OUT,
            WaitWake::Interrupted | WaitWake::Terminated => KERN_ABORTED,
        };
        crate::syscalls::return_mach(state, kr);
    }

    fn resume_eventlink(
        &mut self,
        port: u32,
        wait_count: u64,
        tid: u64,
        wake: WaitWake,
        state: &mut GuestState,
    ) {
        let mut count = 0u64;
        if let Some(entry) = self.sync.eventlinks.entries.get_mut(&port) {
            entry.waiters.retain(|w| w.thread != tid);
            count = entry.sync_counter;
        }
        let kr = match wake {
            WaitWake::Woken => {
                if count > wait_count {
                    KERN_SUCCESS
                } else {
                    KERN_OPERATION_TIMED_OUT
                }
            }
            WaitWake::Timeout => KERN_OPERATION_TIMED_OUT,
            WaitWake::Interrupted | WaitWake::Terminated => KERN_ABORTED,
        };
        let ret = crate::sync::eventlink::encode_eventlink(count, kr);
        crate::syscalls::return_value(state, ret);
    }

    fn resume_ulock(
        &mut self,
        addr: u64,
        opcode: u8,
        flags: u32,
        tid: u64,
        wake: WaitWake,
        state: &mut GuestState,
    ) {
        let use_no_errno = flags & ULF_NO_ERRNO != 0;
        let finish_err = |state: &mut GuestState, err: u64| {
            if use_no_errno {
                state.x[0] = (-(err as i64)) as u64;
                state.x[1] = 0;
                state.set_carry(false);
            } else {
                crate::syscalls::return_error(state, err);
            }
        };
        let mut remaining = 0usize;
        if let Some(entry) = self.sync.ulocks.get_mut(addr) {
            let idx = entry
                .waiters
                .iter()
                .position(|w| w.thread == tid && (w.woken || wake != WaitWake::Woken));
            if let Some(idx) = idx {
                entry.waiters.remove(idx);
            } else {
                entry.waiters.retain(|w| w.thread != tid);
            }
            if wake == WaitWake::Woken && (opcode as u32) == UL_UNFAIR_LOCK {
                entry.owner_thread = Some(tid);
            }
            remaining = entry.waiters.len();
        }
        match wake {
            WaitWake::Woken => crate::syscalls::return_value(state, remaining as u64),
            WaitWake::Timeout => finish_err(state, ETIMEDOUT),
            WaitWake::Interrupted | WaitWake::Terminated => finish_err(state, EINTR),
        }
    }

    fn resume_psynch_mutex(
        &mut self,
        addr: u64,
        tid: u64,
        wake: WaitWake,
        state: &mut GuestState,
    ) {
        if let Some(mutex) = self.sync.psynch.mutexes.get_mut(&addr) {
            mutex.waiters.retain(|w| w.thread != tid);
            if wake == WaitWake::Woken {
                mutex.owner = Some(tid);
                mutex.mgen = mutex.mgen.wrapping_add(1);
            }
        }
        match wake {
            WaitWake::Woken => crate::syscalls::return_value(state, 0),
            WaitWake::Timeout => crate::syscalls::return_error(state, ETIMEDOUT),
            WaitWake::Interrupted | WaitWake::Terminated => {
                crate::syscalls::return_error(state, EINTR)
            }
        }
    }

    fn resume_psynch_cv(
        &mut self,
        cv: u64,
        mutex: u64,
        tid: u64,
        wake: WaitWake,
        state: &mut GuestState,
    ) {
        if let Some(cvst) = self.sync.psynch.cvs.get_mut(&cv) {
            cvst.waiters.retain(|w| w.thread != tid);
        }
        match wake {
            WaitWake::Woken => {
                if let Some(m) = self.sync.psynch.mutexes.get_mut(&mutex)
                    && m.owner.is_none()
                {
                    m.owner = Some(tid);
                    m.mgen = m.mgen.wrapping_add(1);
                    m.prepost = m.prepost.saturating_sub(1);
                }
                crate::syscalls::return_value(state, 0);
            }
            WaitWake::Timeout => crate::syscalls::return_error(state, ETIMEDOUT),
            WaitWake::Interrupted | WaitWake::Terminated => {
                crate::syscalls::return_error(state, EINTR)
            }
        }
    }

    fn resume_psynch_rw(
        &mut self,
        addr: u64,
        kind: crate::sync::psynch::RwWaiterKind,
        tid: u64,
        wake: WaitWake,
        state: &mut GuestState,
    ) {
        use crate::sync::psynch::RwWaiterKind;
        if let Some(lock) = self.sync.psynch.rwlocks.get_mut(&addr) {
            lock.waiters
                .retain(|w| !(w.thread == tid && w.kind == kind));
            let acquired = match kind {
                RwWaiterKind::Reader => {
                    let waiting_writer = lock
                        .waiters
                        .iter()
                        .any(|w| {
                            matches!(w.kind, RwWaiterKind::Writer | RwWaiterKind::Upgrade)
                                && !w.woken
                        });
                    if lock.writer.is_none()
                        && (!waiting_writer || lock.readers.contains_key(&tid))
                    {
                        *lock.readers.entry(tid).or_insert(0) += 1;
                        lock.lgen = lock.lgen.wrapping_add(1);
                        lock.total_rdlocks = lock.total_rdlocks.saturating_add(1);
                        true
                    } else {
                        false
                    }
                }
                RwWaiterKind::Writer => {
                    if lock.writer.is_none() && lock.reader_total() == 0 {
                        lock.writer = Some(tid);
                        lock.lgen = lock.lgen.wrapping_add(1);
                        lock.total_wrlocks = lock.total_wrlocks.saturating_add(1);
                        true
                    } else {
                        false
                    }
                }
                RwWaiterKind::Upgrade => {
                    let mine = lock.readers.get(&tid).copied().unwrap_or(0);
                    if lock.writer.is_none() && mine > 0 && lock.reader_total() == mine {
                        lock.readers.remove(&tid);
                        lock.writer = Some(tid);
                        lock.lgen = lock.lgen.wrapping_add(1);
                        true
                    } else {
                        false
                    }
                }
            };
            if wake == WaitWake::Woken && acquired {
                crate::syscalls::return_value(state, 0);
                return;
            }
            if wake == WaitWake::Woken {
                // Re-register if another waiter raced in.
                lock.waiters.push(crate::sync::psynch::RwWaiter {
                    thread: tid,
                    kind,
                    woken: false,
                });
                crate::syscalls::return_error(state, EAGAIN);
                return;
            }
        }
        match wake {
            WaitWake::Interrupted | WaitWake::Terminated => {
                crate::syscalls::return_error(state, EINTR)
            }
            WaitWake::Timeout => crate::syscalls::return_error(state, ETIMEDOUT),
            WaitWake::Woken => crate::syscalls::return_error(state, EAGAIN),
        }
    }

    fn resume_signal_wait(&mut self, set: u32, sig_ptr: u64, state: &mut GuestState) {
        let pending = self.signals.effective_pending() & set;
        if pending == 0 {
            crate::syscalls::return_error(state, EAGAIN);
            return;
        }
        let sig = pending.trailing_zeros() + 1;
        self.signals.consume_pending(sig);
        if sig_ptr != 0 && !self.memory.write_bytes(sig_ptr, &(sig as i32).to_le_bytes()) {
            crate::syscalls::return_error(state, EFAULT);
            return;
        }
        crate::syscalls::return_value(state, 0);
    }

    /// Finds the port name associated with a thread wait (diagnostics).
    pub fn blocked_port_waits(&self) -> Vec<(u64, u32)> {
        self.waits
            .entries
            .values()
            .filter_map(|e| match e.info.kind {
                WaitKind::MachMsg { rcv_name } if e.wake.is_none() => {
                    Some((e.info.tid, rcv_name))
                }
                _ => None,
            })
            .collect()
    }
}

/// Helper for constructing a `ThreadSelf` port id check in tests/hooks.
#[allow(dead_code)]
pub(crate) fn is_thread_self_port(port: u32) -> bool {
    port == THREAD_SELF_PORT
}

/// Used by the scheduler integration to test whether a wake requires signal
/// delivery before returning to userland.
#[allow(dead_code)]
pub(crate) fn wake_interrupts_syscall(wake: WaitWake) -> bool {
    matches!(wake, WaitWake::Interrupted)
}

/// Re-exported for callers that need to construct signal wake payloads in
/// tests (kept private to the kernel otherwise).
#[allow(dead_code)]
pub(crate) fn dummy_siginfo(sig: u32) -> SigInfo {
    SigInfo::for_signal(sig)
}

/// Boolean observation helper used by wait-consumer logic.
#[allow(dead_code)]
pub(crate) fn signal_outcome_terminates(outcome: SignalOutcome) -> bool {
    matches!(outcome, SignalOutcome::Terminate { .. })
}

