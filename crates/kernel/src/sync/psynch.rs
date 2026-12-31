//! Darwin `psynch` syscall family (BSD 297..312).
//!
//! Numbers and argument shapes come from `bsd/kern/syscalls.master` and
//! `bsd/sys/pthread_shims.h`:
//!
//! * 297 `psynch_rw_longrdlock(rwlock, lgenval, ugenval, rw_wc, flags)`
//! * 298 `psynch_rw_yieldwrlock(rwlock, lgenval, ugenval, rw_wc, flags)`
//! * 299 `psynch_rw_downgrade(rwlock, lgenval, ugenval, rw_wc, flags)`
//! * 300 `psynch_rw_upgrade(rwlock, lgenval, ugenval, rw_wc, flags)`
//! * 301 `psynch_mutexwait(mutex, mgen, ugen, tid, flags)`
//! * 302 `psynch_mutexdrop(mutex, mgen, ugen, tid, flags)`
//! * 303 `psynch_cvbroad(cv, cvlsgen, cvudgen, flags, mutex, mugen, tid)`
//! * 304 `psynch_cvsignal(cv, cvlsgen, cvugen, thread_port, mutex, mugen,
//!   tid, flags)`
//! * 305 `psynch_cvwait(cv, cvlsgen, cvugen, mutex, mugen, flags, sec, nsec)`
//! * 306 `psynch_rw_rdlock(rwlock, lgenval, ugenval, rw_wc, flags)`
//! * 307 `psynch_rw_wrlock(...)`
//! * 308 `psynch_rw_unlock(...)`
//! * 309 `psynch_rw_unlock2(...)`
//! * 312 `psynch_cvclrprepost(cv, cvgen, cvugen, cvsgen, prepocnt, preposeq,
//!   flags)`
//!
//! # State model
//!
//! The opaque Darwin `pthread_*_t` objects are not modified by the sandbox;
//! all protocol state lives in kernel-side registries keyed by user address.
//! That keeps the ABI opaque structs untouched while still implementing the
//! sequence-number protocol:
//!
//! * Every mutex tracks `mgen` (incremented on each acquisition) and `ugen`
//!   (incremented on each drop/unlock). `psynch_mutexdrop` is the unlock path
//!   that transfers ownership or wakes one waiter; if no waiter is registered
//!   it counts as a preposted unlock (`prepost`), so an unlock that arrives
//!   before its locker cannot be lost.
//! * Condition variables keep waiters plus preposted signal records
//!   `(preposeq, prepocnt)`. `psynch_cvsignal` with no waiter records a
//!   prepost; a later `psynch_cvwait` consumes it instead of blocking, and
//!   `psynch_cvclrprepost` clears records once userspace has consumed them.
//! * Read/write locks maintain reader owners, an exclusive writer, waiting
//!   readers/writers/upgraders, and preposted unlocks. `upgrade` and
//!   `downgrade` transition ownership; `yieldwrlock` wakes the next writer;
//!   `unlock2` shares the unlock implementation (XNU's shim returns `ENOTSUP`
//!   and returns 0 for upgrade/downgrade; we implement the state transitions).
//! * A pending unmasked signal observed before or during a wait yields
//!   `EINTR` and removes the waiter record; a wake delivered while the guest
//!   was not blocked stays as a woken token and is consumed on the next call.
//!   A wait that would block returns `EAGAIN` while keeping its waiter record
//!   (the non-blocking single-execution model; see `sync/mod.rs`).

use std::collections::BTreeMap;

use macsandbox_arch::GuestState;

use super::{WaitStatus, check_wait_gates};
use crate::Kernel;
use crate::abi::*;
use crate::ports::THREAD_SELF_PORT;
use crate::wait::{WaitContext, WaitKind};

const PSYNCH_ALIGN: u64 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsynchWaiter {
    pub thread: u64,
    pub woken: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PsynchMutex {
    /// Incremented each time ownership is acquired.
    pub mgen: u32,
    /// Incremented each time ownership is released/dropped.
    pub ugen: u32,
    pub owner: Option<u64>,
    /// Unlocks/drops that arrived before a locker registered a wait.
    pub prepost: u32,
    pub waiters: Vec<PsynchWaiter>,
    pub total_waits: u64,
    pub total_drops: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsynchPrepost {
    pub preposeq: u32,
    pub prepocnt: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CvWaiter {
    pub thread: u64,
    /// Mutex address passed to cvwait (reacquired after wake).
    pub mutex: u64,
    pub deadline: Option<u64>,
    pub woken: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PsynchCv {
    /// Generation incremented on every signal/broadcast (for stale snapshots).
    pub cgen: u64,
    pub waiters: Vec<CvWaiter>,
    pub preposts: Vec<PsynchPrepost>,
    pub total_waits: u64,
    pub total_signals: u64,
    pub total_broadcasts: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RwWaiterKind {
    Reader,
    Writer,
    Upgrade,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RwWaiter {
    pub thread: u64,
    pub kind: RwWaiterKind,
    pub woken: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PsynchRwLock {
    /// Reader count per thread id (supports recursive read locks and
    /// upgrades).
    pub readers: BTreeMap<u64, u32>,
    pub writer: Option<u64>,
    pub waiters: Vec<RwWaiter>,
    pub lgen: u32,
    pub ugen: u32,
    /// Unlocks that arrived before any locker/writer/reader existed.
    pub prepost_unlocks: u32,
    pub total_rdlocks: u64,
    pub total_wrlocks: u64,
    pub total_unlocks: u64,
}

impl PsynchRwLock {
    pub fn reader_total(&self) -> u32 {
        self.readers.values().copied().sum()
    }
}

#[derive(Debug, Default, Clone)]
pub struct PsynchState {
    pub mutexes: BTreeMap<u64, PsynchMutex>,
    pub cvs: BTreeMap<u64, PsynchCv>,
    pub rwlocks: BTreeMap<u64, PsynchRwLock>,
}

impl PsynchState {
    pub fn new() -> Self {
        Self::default()
    }
}

fn valid_psynch_addr(kernel: &Kernel, addr: u64) -> Result<(), u64> {
    if addr == 0 || !addr.is_multiple_of(PSYNCH_ALIGN) {
        return Err(EINVAL);
    }
    if !kernel.memory.is_mapped(addr, 4) {
        return Err(EFAULT);
    }
    Ok(())
}

/// Releases the mutex passed to `psynch_cvwait`. Mirrors XNU's internal
/// mutexdrop: user space has already dropped its copy of the lock, so the
/// kernel always processes the drop and wakes the next mutex waiter even when
/// its cached owner is unknown or stale.
fn release_mutex_for_cv(kernel: &mut Kernel, mutex_addr: u64) {
    if mutex_addr == 0 {
        return;
    }
    {
        let mutex = kernel.sync.psynch.mutexes.entry(mutex_addr).or_default();
        mutex.owner = None;
        mutex.ugen = mutex.ugen.wrapping_add(1);
        mutex.total_drops = mutex.total_drops.saturating_add(1);
        if let Some(waiter) = mutex.waiters.iter_mut().find(|w| !w.woken) {
            waiter.woken = true;
        } else {
            mutex.prepost = mutex.prepost.saturating_add(1);
        }
    }
    let now = kernel.absolute_time_ns();
    kernel.scan_waits_at(now);
}

/// Reacquires a mutex after a condition wait when it is free.
fn reacquire_mutex_after_cv(kernel: &mut Kernel, mutex_addr: u64, tid: u64) {
    if mutex_addr == 0 {
        return;
    }
    let Some(mutex) = kernel.sync.psynch.mutexes.get_mut(&mutex_addr) else {
        return;
    };
    if mutex.owner.is_none() {
        mutex.owner = Some(tid);
        mutex.mgen = mutex.mgen.wrapping_add(1);
        mutex.prepost = mutex.prepost.saturating_sub(1);
    } else if mutex.owner == Some(tid) {
        // Already held (reentrant); consume any preposted unlock.
        mutex.prepost = mutex.prepost.saturating_sub(1);
    }
}

impl Kernel {
    fn psynch_addr(&self, state: &mut GuestState, addr: u64) -> bool {
        match valid_psynch_addr(self, addr) {
            Ok(()) => true,
            Err(e) => {
                super::super::syscalls::return_error(state, e);
                false
            }
        }
    }

    // -- mutex ---------------------------------------------------------------

    /// `psynch_mutexwait` (301):
    /// `(mutex, mgen, ugen, tid_hint, flags)`.
    ///
    /// The final `tid` argument is an owner hint observed in user space by
    /// libpthread, not the calling thread id. The real caller is the kernel's
    /// current thread; using the hint as the waiter id would mistake unrelated
    /// waiters for a recursive owner and make libpthread spin on `EDEADLK`
    /// (its syscall wrapper retries every `-1` return forever).
    pub(crate) fn sys_psynch_mutexwait(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        let _mgen = state.x[1] as u32;
        let _ugen = state.x[2] as u32;
        let _owner_hint = state.x[3];
        let _flags = state.x[4] as u32;
        if !self.psynch_addr(state, addr) {
            return;
        }
        let tid = self.thread.thread_id;
        let blocking = self.blocking_enabled;

        let mut granted = false;
        let mut recursive_legacy = false;
        {
            let mutex = self.sync.psynch.mutexes.entry(addr).or_default();
            // Consume a delivered wake token first (legacy non-blocking retry
            // path; blocking waiters are resumed directly by the scheduler).
            if let Some(idx) = mutex
                .waiters
                .iter()
                .position(|w| w.thread == tid && w.woken)
            {
                mutex.waiters.remove(idx);
                mutex.owner = Some(tid);
                mutex.mgen = mutex.mgen.wrapping_add(1);
                granted = true;
            } else if mutex.prepost > 0 {
                // A contended unlock arrived before this waiter: consume the
                // preposted grant immediately.
                mutex.prepost -= 1;
                mutex.owner = Some(tid);
                mutex.mgen = mutex.mgen.wrapping_add(1);
                granted = true;
            } else if !blocking && mutex.owner == Some(tid) {
                recursive_legacy = true;
            } else if !blocking && mutex.owner.is_none() {
                // Legacy non-blocking tests lock a fresh mutex without a
                // prepost; runtime blocking mode must wait for a real drop.
                mutex.owner = Some(tid);
                mutex.mgen = mutex.mgen.wrapping_add(1);
                granted = true;
            }
        }

        if recursive_legacy {
            super::super::syscalls::return_error(state, EDEADLK);
            return;
        }
        if granted {
            super::super::syscalls::return_value(state, 0);
            return;
        }

        // Re-check an existing waiter for this actual thread (non-blocking
        // retry path).
        if let Some(idx) = self
            .sync
            .psynch
            .mutexes
            .get(&addr)
            .and_then(|m| m.waiters.iter().position(|w| w.thread == tid))
        {
            if super::deliverable_signal(&self.signals).is_some() {
                self.sync
                    .psynch
                    .mutexes
                    .get_mut(&addr)
                    .unwrap()
                    .waiters
                    .remove(idx);
                super::super::syscalls::return_error(state, EINTR);
                return;
            }
            super::super::syscalls::return_error(state, EAGAIN);
            return;
        }

        // Pre-wait signal status.
        if super::deliverable_signal(&self.signals).is_some() {
            super::super::syscalls::return_error(state, EINTR);
            return;
        }
        let mutex = self.sync.psynch.mutexes.entry(addr).or_default();
        mutex.waiters.push(PsynchWaiter {
            thread: tid,
            woken: false,
        });
        mutex.total_waits = mutex.total_waits.saturating_add(1);
        let blocked = self.request_block(
            WaitKind::PsynchMutex { addr },
            None,
            WaitContext::PsynchMutex { addr },
        );
        if blocked {
            return;
        }
        // Non-blocking legacy mode leaves the waiter registered for a later
        // wake token (matching historical synthetic behavior).
        super::super::syscalls::return_error(state, EAGAIN);
    }

    /// `psynch_mutexdrop` (302):
    /// `(mutex, mgen, ugen, tid, flags)`.
    ///
    /// Releases ownership for `tid`; wakes one waiter (ownership transfer is
    /// completed by the waiter's next `psynch_mutexwait`) or, when there is no
    /// waiter, records a preposted unlock so unlock-before-locker is preserved.
    pub(crate) fn sys_psynch_mutexdrop(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        let _mgen = state.x[1] as u32;
        let _ugen = state.x[2] as u32;
        let _owner_hint = state.x[3];
        let _flags = state.x[4] as u32;
        if !self.psynch_addr(state, addr) {
            return;
        }
        let mutex = self.sync.psynch.mutexes.entry(addr).or_default();
        // XNU's psynch_mutexdrop is a contended-unlock wake/sequence update;
        // it does not reject a drop based on cached ownership. Fast-path
        // firstfit lock stealing can change the owner in user space, and
        // libpthread intentionally passes tid=0 when calling mutexdrop.
        mutex.owner = None;
        mutex.ugen = mutex.ugen.wrapping_add(1);
        mutex.total_drops = mutex.total_drops.saturating_add(1);
        let mut woken = false;
        if let Some(waiter) = mutex.waiters.iter_mut().find(|w| !w.woken) {
            waiter.woken = true;
            woken = true;
        } else {
            mutex.prepost = mutex.prepost.saturating_add(1);
        }
        if woken {
            let now = self.absolute_time_ns();
            self.scan_waits_at(now);
        }
        super::super::syscalls::return_value(state, 0);
    }

    // -- condition variables -------------------------------------------------

    /// `psynch_cvwait` (305):
    /// `(cv, cvlsgen, cvugen, mutex, mugen, flags, sec, nsec)`.
    pub(crate) fn sys_psynch_cvwait(&mut self, state: &mut GuestState) {
        let cv = state.x[0];
        let cvlsgen = state.x[1];
        let _cvugen = state.x[2] as u32;
        let mutex = state.x[3];
        let _mugen = state.x[4];
        let _flags = state.x[5] as u32;
        let sec = state.x[6] as i64;
        let nsec = state.x[7] as u32;
        if !self.psynch_addr(state, cv) {
            return;
        }
        if mutex != 0 && !self.psynch_addr(state, mutex) {
            return;
        }
        if sec < 0 || nsec >= 1_000_000_000 {
            super::super::syscalls::return_error(state, EINVAL);
            return;
        }
        let now = self.absolute_time_ns();
        let timeout_ns = (sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(nsec as u64);
        let deadline = if timeout_ns == 0 {
            None
        } else {
            Some(now.saturating_add(timeout_ns))
        };
        let tid = self.thread.thread_id;

        // Existing waiter retry.
        let existing = self
            .sync
            .psynch
            .cvs
            .get(&cv)
            .and_then(|c| c.waiters.iter().position(|w| w.thread == tid));
        if let Some(idx) = existing {
            let woken = self.sync.psynch.cvs[&cv].waiters[idx].woken;
            if woken {
                self.sync
                    .psynch
                    .cvs
                    .get_mut(&cv)
                    .unwrap()
                    .waiters
                    .remove(idx);
                reacquire_mutex_after_cv(self, mutex, tid);
                super::super::syscalls::return_value(state, 0);
                return;
            }
            let waiter_deadline = self.sync.psynch.cvs[&cv].waiters[idx].deadline;
            match check_wait_gates(now, waiter_deadline.or(deadline), &self.signals) {
                WaitStatus::Interrupted => {
                    self.sync
                        .psynch
                        .cvs
                        .get_mut(&cv)
                        .unwrap()
                        .waiters
                        .remove(idx);
                    super::super::syscalls::return_error(state, EINTR);
                }
                WaitStatus::TimedOut => {
                    self.sync
                        .psynch
                        .cvs
                        .get_mut(&cv)
                        .unwrap()
                        .waiters
                        .remove(idx);
                    super::super::syscalls::return_error(state, ETIMEDOUT);
                }
                _ => super::super::syscalls::return_error(state, EAGAIN),
            }
            return;
        }

        // Pre-wait signal status: a signal that came before the wait returns
        // EINTR-style instead of sleeping.
        if super::deliverable_signal(&self.signals).is_some() {
            super::super::syscalls::return_error(state, EINTR);
            return;
        }

        // STUB(windowserver): real libpthread passes `cvlsgen` as the packed
        // user-space lseq/Sseq counters (`(scnt << 32) | lcnt`), not the
        // kernel's synthetic `cgen`; comparing them made every wait look
        // stale and return 0 immediately (spinning WindowServer's waiters).
        // Rely on the prepost records below for pre-wait wakeups.
        let _ = cvlsgen;

        // Consume a preposted signal if one arrived before this waiter.
        let prepost = {
            let cvst = self.sync.psynch.cvs.entry(cv).or_default();
            if let Some(pos) = cvst.preposts.iter().position(|p| p.prepocnt > 0) {
                let p = &mut cvst.preposts[pos];
                p.prepocnt -= 1;
                if p.prepocnt == 0 {
                    cvst.preposts.remove(pos);
                }
                true
            } else {
                false
            }
        };
        if prepost {
            reacquire_mutex_after_cv(self, mutex, tid);
            super::super::syscalls::return_value(state, 0);
            return;
        }

        if let Some(d) = deadline
            && now >= d
        {
            super::super::syscalls::return_error(state, ETIMEDOUT);
            return;
        }

        // If the caller holds the mutex, cond_wait releases it while waiting.
        release_mutex_for_cv(self, mutex);

        let cvst = self.sync.psynch.cvs.entry(cv).or_default();
        cvst.waiters.push(CvWaiter {
            thread: tid,
            mutex,
            deadline,
            woken: false,
        });
        cvst.total_waits = cvst.total_waits.saturating_add(1);
        if self.request_block(
            WaitKind::PsynchCv { cv },
            deadline,
            WaitContext::PsynchCv { cv, mutex },
        ) {
            return;
        }
        super::super::syscalls::return_error(state, EAGAIN);
    }

    /// `psynch_cvsignal` (304): `(cv, cvlsgen, cvugen, thread_port, mutex,
    /// mugen, tid, flags)`.
    pub(crate) fn sys_psynch_cvsignal(&mut self, state: &mut GuestState) {
        let cv = state.x[0];
        let _cvlsgen = state.x[1];
        let _cvugen = state.x[2] as u32;
        let thread_port = state.x[3] as u32;
        let _mutex = state.x[4];
        let _mugen = state.x[5];
        let _tid = state.x[6];
        let _flags = state.x[7] as u32;
        if !self.psynch_addr(state, cv) {
            return;
        }
        let target = if thread_port == 0 {
            None
        } else if thread_port == THREAD_SELF_PORT
            || thread_port == self.thread.thread_id as u32
            || self.ports.kind(thread_port) == Some(crate::ports::PortKind::Thread)
        {
            Some(self.thread.thread_id)
        } else {
            super::super::syscalls::return_error(state, ESRCH);
            return;
        };

        let cvst = self.sync.psynch.cvs.entry(cv).or_default();
        cvst.cgen = cvst.cgen.wrapping_add(1);
        cvst.total_signals = cvst.total_signals.saturating_add(1);
        let woken = if let Some(t) = target {
            if let Some(w) = cvst.waiters.iter_mut().find(|w| !w.woken && w.thread == t) {
                w.woken = true;
                true
            } else {
                false
            }
        } else if let Some(w) = cvst.waiters.iter_mut().find(|w| !w.woken) {
            w.woken = true;
            true
        } else {
            false
        };
        if !woken {
            let seq = cvst.cgen as u32;
            if let Some(last) = cvst.preposts.last_mut()
                && last.preposeq == seq
            {
                last.prepocnt = last.prepocnt.saturating_add(1);
            } else {
                cvst.preposts.push(PsynchPrepost {
                    preposeq: seq,
                    prepocnt: 1,
                });
            }
        }
        let now = self.absolute_time_ns();
        self.scan_waits_at(now);
        super::super::syscalls::return_value(state, 0);
    }

    /// `psynch_cvbroad` (303): `(cv, cvlsgen, cvudgen, flags, mutex, mugen,
    /// tid)`.
    pub(crate) fn sys_psynch_cvbroad(&mut self, state: &mut GuestState) {
        let cv = state.x[0];
        let _cvlsgen = state.x[1];
        let _cvudgen = state.x[2];
        let _flags = state.x[3] as u32;
        let _mutex = state.x[4];
        let _mugen = state.x[5];
        let _tid = state.x[6];
        if !self.psynch_addr(state, cv) {
            return;
        }
        {
            let cvst = self.sync.psynch.cvs.entry(cv).or_default();
            cvst.cgen = cvst.cgen.wrapping_add(1);
            cvst.total_broadcasts = cvst.total_broadcasts.saturating_add(1);
            for waiter in cvst.waiters.iter_mut() {
                waiter.woken = true;
            }
        }
        let now = self.absolute_time_ns();
        self.scan_waits_at(now);
        super::super::syscalls::return_value(state, 0);
    }

    /// `psynch_cvclrprepost` (312): `(cv, cvgen, cvugen, cvsgen, prepocnt,
    /// preposeq, flags)`.
    pub(crate) fn sys_psynch_cvclrprepost(&mut self, state: &mut GuestState) {
        let cv = state.x[0];
        let _cvgen = state.x[1] as u32;
        let _cvugen = state.x[2] as u32;
        let _cvsgen = state.x[3] as u32;
        let prepocnt = state.x[4] as u32;
        let preposeq = state.x[5] as u32;
        let _flags = state.x[6] as u32;
        if !self.psynch_addr(state, cv) {
            return;
        }
        let Some(cvst) = self.sync.psynch.cvs.get_mut(&cv) else {
            super::super::syscalls::return_value(state, 0);
            return;
        };
        let cnt = prepocnt.max(1);
        if let Some(pos) = cvst
            .preposts
            .iter()
            .position(|p| preposeq == 0 || p.preposeq == preposeq)
        {
            let p = &mut cvst.preposts[pos];
            if p.prepocnt <= cnt {
                cvst.preposts.remove(pos);
            } else {
                p.prepocnt -= cnt;
            }
        }
        super::super::syscalls::return_value(state, 0);
    }

    // -- read/write locks ----------------------------------------------------

    fn rw_register_or_retry(
        &mut self,
        state: &mut GuestState,
        addr: u64,
        tid: u64,
        kind: RwWaiterKind,
        acquire: impl FnOnce(&mut PsynchRwLock, u64) -> bool,
    ) {
        // Existing waiter for this thread?
        let idx = self.sync.psynch.rwlocks.get(&addr).and_then(|l| {
            l.waiters
                .iter()
                .position(|w| w.thread == tid && w.kind == kind)
        });
        if let Some(i) = idx {
            let woken = self.sync.psynch.rwlocks[&addr].waiters[i].woken;
            if woken {
                let lock = self.sync.psynch.rwlocks.get_mut(&addr).unwrap();
                lock.waiters.remove(i);
                if acquire(lock, tid) {
                    super::super::syscalls::return_value(state, 0);
                } else {
                    // Re-register if still not eligible.
                    lock.waiters.push(RwWaiter {
                        thread: tid,
                        kind,
                        woken: false,
                    });
                    if self.request_block(
                        WaitKind::PsynchRw { addr },
                        None,
                        WaitContext::PsynchRw { addr, kind },
                    ) {
                        return;
                    }
                    super::super::syscalls::return_error(state, EAGAIN);
                }
                return;
            }
            if super::deliverable_signal(&self.signals).is_some() {
                self.sync
                    .psynch
                    .rwlocks
                    .get_mut(&addr)
                    .unwrap()
                    .waiters
                    .remove(i);
                super::super::syscalls::return_error(state, EINTR);
                return;
            }
            if self.request_block(
                WaitKind::PsynchRw { addr },
                None,
                WaitContext::PsynchRw { addr, kind },
            ) {
                return;
            }
            super::super::syscalls::return_error(state, EAGAIN);
            return;
        }
        if super::deliverable_signal(&self.signals).is_some() {
            super::super::syscalls::return_error(state, EINTR);
            return;
        }
        let lock = self.sync.psynch.rwlocks.entry(addr).or_default();
        if acquire(lock, tid) {
            super::super::syscalls::return_value(state, 0);
            return;
        }
        lock.waiters.push(RwWaiter {
            thread: tid,
            kind,
            woken: false,
        });
        if self.request_block(
            WaitKind::PsynchRw { addr },
            None,
            WaitContext::PsynchRw { addr, kind },
        ) {
            return;
        }
        super::super::syscalls::return_error(state, EAGAIN);
    }

    /// `psynch_rw_rdlock` (306) and `psynch_rw_longrdlock` (297).
    fn psynch_rw_read(&mut self, state: &mut GuestState, long: bool) {
        let addr = state.x[0];
        let _lgenval = state.x[1] as u32;
        let _ugenval = state.x[2] as u32;
        let _rw_wc = state.x[3] as u32;
        let _flags = state.x[4] as i32;
        if !self.psynch_addr(state, addr) {
            return;
        }
        let tid = self.thread.thread_id;
        // Fast path plus preposted unlock consumption.
        {
            let lock = self.sync.psynch.rwlocks.entry(addr).or_default();
            let waiting_writer = lock.waiters.iter().any(|w| {
                (w.kind == RwWaiterKind::Writer || w.kind == RwWaiterKind::Upgrade) && !w.woken
            });
            if lock.writer.is_none() && (long || !waiting_writer || lock.readers.contains_key(&tid))
            {
                lock.waiters.retain(|w| w.thread != tid);
                if lock.readers.is_empty() && lock.prepost_unlocks > 0 {
                    lock.prepost_unlocks -= 1;
                }
                *lock.readers.entry(tid).or_insert(0) += 1;
                lock.lgen = lock.lgen.wrapping_add(1);
                lock.total_rdlocks = lock.total_rdlocks.saturating_add(1);
                super::super::syscalls::return_value(state, 0);
                return;
            }
        }
        self.rw_register_or_retry(state, addr, tid, RwWaiterKind::Reader, |lock, tid| {
            let waiting_writer = lock.waiters.iter().any(|w| {
                (w.kind == RwWaiterKind::Writer || w.kind == RwWaiterKind::Upgrade) && !w.woken
            });
            if lock.writer.is_none() && (long || !waiting_writer || lock.readers.contains_key(&tid))
            {
                lock.waiters.retain(|w| w.thread != tid);
                *lock.readers.entry(tid).or_insert(0) += 1;
                lock.lgen = lock.lgen.wrapping_add(1);
                lock.total_rdlocks = lock.total_rdlocks.saturating_add(1);
                true
            } else {
                false
            }
        });
    }

    pub(crate) fn sys_psynch_rw_rdlock(&mut self, state: &mut GuestState) {
        self.psynch_rw_read(state, false);
    }

    pub(crate) fn sys_psynch_rw_longrdlock(&mut self, state: &mut GuestState) {
        self.psynch_rw_read(state, true);
    }

    /// `psynch_rw_wrlock` (307).
    pub(crate) fn sys_psynch_rw_wrlock(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        if !self.psynch_addr(state, addr) {
            return;
        }
        let tid = self.thread.thread_id;
        {
            let lock = self.sync.psynch.rwlocks.entry(addr).or_default();
            if lock.writer == Some(tid) {
                super::super::syscalls::return_error(state, EDEADLK);
                return;
            }
            if lock.writer.is_none() && lock.reader_total() == 0 {
                lock.waiters.retain(|w| w.thread != tid);
                lock.prepost_unlocks = lock.prepost_unlocks.saturating_sub(1);
                lock.writer = Some(tid);
                lock.lgen = lock.lgen.wrapping_add(1);
                lock.total_wrlocks = lock.total_wrlocks.saturating_add(1);
                super::super::syscalls::return_value(state, 0);
                return;
            }
        }
        self.rw_register_or_retry(state, addr, tid, RwWaiterKind::Writer, |lock, tid| {
            if lock.writer.is_none() && lock.reader_total() == 0 {
                lock.writer = Some(tid);
                lock.lgen = lock.lgen.wrapping_add(1);
                lock.total_wrlocks = lock.total_wrlocks.saturating_add(1);
                true
            } else {
                false
            }
        });
    }

    /// `psynch_rw_yieldwrlock` (298): yield to the next waiting writer.
    pub(crate) fn sys_psynch_rw_yieldwrlock(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        if !self.psynch_addr(state, addr) {
            return;
        }
        let lock = self.sync.psynch.rwlocks.entry(addr).or_default();
        if let Some(w) = lock
            .waiters
            .iter_mut()
            .find(|w| w.kind == RwWaiterKind::Writer && !w.woken)
        {
            w.woken = true;
        }
        super::super::syscalls::return_value(state, 0);
    }

    /// `psynch_rw_upgrade` (300): convert the caller's read lock to a write
    /// lock, waiting for other readers to drain.
    pub(crate) fn sys_psynch_rw_upgrade(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        if !self.psynch_addr(state, addr) {
            return;
        }
        let tid = self.thread.thread_id;
        {
            let lock = self.sync.psynch.rwlocks.entry(addr).or_default();
            if lock.writer == Some(tid) {
                super::super::syscalls::return_value(state, 0);
                return;
            }
            let holds_read = lock.readers.get(&tid).copied().unwrap_or(0) > 0;
            if !holds_read {
                super::super::syscalls::return_error(state, EINVAL);
                return;
            }
            if lock.writer.is_none() && lock.reader_total() == 1 {
                lock.readers.remove(&tid);
                lock.writer = Some(tid);
                lock.lgen = lock.lgen.wrapping_add(1);
                super::super::syscalls::return_value(state, 0);
                return;
            }
        }
        self.rw_register_or_retry(state, addr, tid, RwWaiterKind::Upgrade, |lock, tid| {
            if lock.writer.is_none()
                && lock.readers.get(&tid).copied().unwrap_or(0) > 0
                && lock.reader_total() == lock.readers.get(&tid).copied().unwrap_or(0)
            {
                lock.readers.remove(&tid);
                lock.writer = Some(tid);
                lock.lgen = lock.lgen.wrapping_add(1);
                true
            } else {
                false
            }
        });
    }

    /// `psynch_rw_downgrade` (299): convert a write lock into a read lock.
    pub(crate) fn sys_psynch_rw_downgrade(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        if !self.psynch_addr(state, addr) {
            return;
        }
        let tid = self.thread.thread_id;
        let lock = self.sync.psynch.rwlocks.entry(addr).or_default();
        if lock.writer != Some(tid) {
            super::super::syscalls::return_error(state, EINVAL);
            return;
        }
        lock.writer = None;
        *lock.readers.entry(tid).or_insert(0) += 1;
        lock.ugen = lock.ugen.wrapping_add(1);
        lock.lgen = lock.lgen.wrapping_add(1);
        // Downgrade makes the lock readable for waiting readers.
        for w in lock.waiters.iter_mut() {
            if (w.kind == RwWaiterKind::Reader || w.kind == RwWaiterKind::Upgrade) && !w.woken {
                w.woken = true;
            }
        }
        super::super::syscalls::return_value(state, 0);
    }

    /// `psynch_rw_unlock` (308) and `psynch_rw_unlock2` (309).
    fn psynch_rw_unlock_common(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        if !self.psynch_addr(state, addr) {
            return;
        }
        let tid = self.thread.thread_id;
        let lock = self.sync.psynch.rwlocks.entry(addr).or_default();
        if lock.writer == Some(tid) {
            lock.writer = None;
            lock.ugen = lock.ugen.wrapping_add(1);
            lock.total_unlocks = lock.total_unlocks.saturating_add(1);
            // Writer preference: wake one waiting writer; if none, wake all
            // waiting readers/upgraders.
            if let Some(w) = lock
                .waiters
                .iter_mut()
                .find(|w| w.kind == RwWaiterKind::Writer && !w.woken)
            {
                w.woken = true;
            } else {
                let readers_free = lock.reader_total() == 0;
                for w in lock.waiters.iter_mut() {
                    if w.kind == RwWaiterKind::Reader
                        || (w.kind == RwWaiterKind::Upgrade && readers_free)
                    {
                        w.woken = true;
                    }
                }
            }
            if lock.waiters.is_empty() {
                lock.prepost_unlocks = lock.prepost_unlocks.saturating_add(1);
            }
            super::super::syscalls::return_value(state, 0);
            return;
        }
        if let Some(count) = lock.readers.get_mut(&tid)
            && *count > 0
        {
            *count -= 1;
            if *count == 0 {
                lock.readers.remove(&tid);
            }
            lock.ugen = lock.ugen.wrapping_add(1);
            lock.total_unlocks = lock.total_unlocks.saturating_add(1);
            if lock.reader_total() == 0 {
                if let Some(w) = lock
                    .waiters
                    .iter_mut()
                    .find(|w| w.kind == RwWaiterKind::Writer && !w.woken)
                {
                    w.woken = true;
                } else {
                    for w in lock.waiters.iter_mut() {
                        if w.kind == RwWaiterKind::Upgrade && !w.woken {
                            w.woken = true;
                        }
                    }
                }
            }
            if lock.waiters.is_empty() {
                lock.prepost_unlocks = lock.prepost_unlocks.saturating_add(1);
            }
            super::super::syscalls::return_value(state, 0);
            return;
        }
        // Unlock-before-locker: remember the unlock as a prepost and satisfy
        // any waiters that may already be queued.
        lock.ugen = lock.ugen.wrapping_add(1);
        lock.prepost_unlocks = lock.prepost_unlocks.saturating_add(1);
        lock.total_unlocks = lock.total_unlocks.saturating_add(1);
        if lock.writer.is_none() {
            if let Some(w) = lock
                .waiters
                .iter_mut()
                .find(|w| w.kind == RwWaiterKind::Writer && !w.woken)
            {
                w.woken = true;
            } else if lock.reader_total() == 0 {
                for w in lock.waiters.iter_mut() {
                    if w.kind == RwWaiterKind::Reader && !w.woken {
                        w.woken = true;
                    }
                }
            }
        }
        super::super::syscalls::return_value(state, 0);
    }

    pub(crate) fn sys_psynch_rw_unlock(&mut self, state: &mut GuestState) {
        self.psynch_rw_unlock_common(state);
    }

    pub(crate) fn sys_psynch_rw_unlock2(&mut self, state: &mut GuestState) {
        self.psynch_rw_unlock_common(state);
    }
}

#[cfg(test)]
mod tests {
    use macsandbox_arch::GuestState;

    use crate::abi::*;
    use crate::ports::THREAD_SELF_PORT;
    use crate::*;

    fn call(kernel: &mut Kernel, number: u16, args: &[u64]) -> GuestState {
        let mut state = GuestState::default();
        state.x[16] = number as u64;
        for (i, a) in args.iter().enumerate() {
            state.x[i] = *a;
        }
        let outcome = kernel.handle_syscall(&mut state);
        assert_eq!(outcome, SyscallOutcome::Continue);
        state
    }

    fn ok(state: &GuestState, x0: u64) {
        assert!(!state.carry(), "expected success: {:?}", state);
        assert_eq!(state.x[0], x0);
    }

    fn err(state: &GuestState, e: u64) {
        assert!(state.carry(), "expected error {e}: {:?}", state);
        assert_eq!(state.x[0], e);
    }

    fn setup() -> (Kernel, u64) {
        let mut kernel = Kernel::new();
        let addr = kernel.memory.map_anon(0x8000, 0).unwrap();
        (kernel, addr)
    }

    #[test]
    fn mutex_prepost_and_signal_interruption() {
        let (mut kernel, mutex) = setup();
        // Unlock/drop before any locker registers: preposted unlock.
        let st = call(&mut kernel, SYS_PSYNCH_MUTEXDROP, &[mutex, 0, 0, 1, 0]);
        ok(&st, 0);
        let m = kernel.sync.psynch.mutexes.get(&mutex).unwrap();
        assert_eq!(m.prepost, 1);
        assert_eq!(m.ugen, 1);
        assert!(m.owner.is_none());

        // A locker consumes the prepost and owns the mutex immediately.
        let st = call(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex, 0, 1, 1, 0]);
        ok(&st, 0);
        let m = kernel.sync.psynch.mutexes.get(&mutex).unwrap();
        assert_eq!(m.owner, Some(1));
        assert_eq!(m.mgen, 1);
        assert_eq!(m.prepost, 0);

        // A second thread waits: would-block records a waiter.
        kernel.thread.thread_id = 2;
        let st = call(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex, 1, 1, 2, 0]);
        err(&st, EAGAIN);
        assert_eq!(kernel.sync.psynch.mutexes[&mutex].waiters.len(), 1);

        // Pending signal turns the retry into EINTR and removes the waiter.
        kernel.signals.mark_pending(SIGABRT);
        let st = call(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex, 1, 1, 2, 0]);
        err(&st, EINTR);
        assert!(kernel.sync.psynch.mutexes[&mutex].waiters.is_empty());
        kernel.signals.pending = 0;
    }

    #[test]
    fn mutex_wake_transfers_ownership_without_loss() {
        let (mut kernel, mutex) = setup();
        ok(
            &call(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex, 0, 0, 1, 0]),
            0,
        );
        kernel.thread.thread_id = 2;
        err(
            &call(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex, 1, 0, 2, 0]),
            EAGAIN,
        );

        // Thread 1 drops: waiter 2 is marked woken; not lost even before retry.
        kernel.thread.thread_id = 1;
        ok(
            &call(&mut kernel, SYS_PSYNCH_MUTEXDROP, &[mutex, 1, 0, 1, 0]),
            0,
        );
        assert!(kernel.sync.psynch.mutexes[&mutex].waiters[0].woken);
        assert_eq!(kernel.sync.psynch.mutexes[&mutex].ugen, 1);

        // Thread 2 retries and becomes owner, incrementing mgen.
        kernel.thread.thread_id = 2;
        ok(
            &call(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex, 1, 1, 2, 0]),
            0,
        );
        let m = kernel.sync.psynch.mutexes[&mutex].clone();
        assert_eq!(m.owner, Some(2));
        assert_eq!((m.mgen, m.ugen), (2, 1));
    }

    #[test]
    fn mutex_deadlock_and_invalid_addresses() {
        let (mut kernel, mutex) = setup();
        ok(
            &call(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex, 0, 0, 1, 0]),
            0,
        );
        // Same owner -> recursive lock is rejected.
        err(
            &call(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex, 1, 0, 1, 0]),
            EDEADLK,
        );
        // psynch_mutexdrop is a contended unlock wake: libpthread passes
        // tid=0 (or a different tid after firstfit lock stealing), and XNU
        // accepts it instead of returning EPERM.
        kernel.thread.thread_id = 2;
        ok(
            &call(&mut kernel, SYS_PSYNCH_MUTEXDROP, &[mutex, 1, 0, 0, 0]),
            0,
        );
        assert_eq!(kernel.sync.psynch.mutexes[&mutex].owner, None);
        // Invalid addresses.
        kernel.thread.thread_id = 1;
        err(
            &call(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[0, 0, 0, 1, 0]),
            EINVAL,
        );
        err(
            &call(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex + 2, 0, 0, 1, 0]),
            EINVAL,
        );
        err(
            &call(
                &mut kernel,
                SYS_PSYNCH_MUTEXWAIT,
                &[0x7000_0000, 0, 0, 1, 0],
            ),
            EFAULT,
        );
    }

    #[test]
    fn cv_pre_wait_signal_prepost_signal_and_clear() {
        let (mut kernel, base) = setup();
        let cv = base;
        let mutex = base + 0x100;
        ok(
            &call(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex, 0, 0, 1, 0]),
            0,
        );

        // A signal or broadcast with no waiter records a prepost.
        ok(
            &call(
                &mut kernel,
                SYS_PSYNCH_CVSIGNAL,
                &[cv, 0, 0, 0, mutex, 0, 1, 0],
            ),
            0,
        );
        assert_eq!(kernel.sync.psynch.cvs[&cv].preposts.len(), 1);
        // Waiter consumes prepost, returns 0, and reacquires the mutex.
        ok(
            &call(
                &mut kernel,
                SYS_PSYNCH_CVWAIT,
                &[cv, 0, 0, mutex, 0, 0, 0, 0],
            ),
            0,
        );
        assert_eq!(kernel.sync.psynch.cvs[&cv].preposts.len(), 0);
        assert_eq!(kernel.sync.psynch.mutexes[&mutex].owner, Some(1));

        // Queue a waiter on cv2 with an infinite wait.
        let cv2 = base + 0x200;
        ok(
            &call(
                &mut kernel,
                SYS_PSYNCH_CVSIGNAL,
                &[cv2, 0, 0, 0, 0, 0, 1, 0],
            ),
            0,
        );
        // Clear the prepost.
        ok(
            &call(
                &mut kernel,
                SYS_PSYNCH_CVCLRPREPOST,
                &[cv2, 0, 0, 0, 1, 0, 0],
            ),
            0,
        );
        assert!(kernel.sync.psynch.cvs[&cv2].preposts.is_empty());

        // Pre-wait signal yields EINTR before registering a waiter.
        kernel.signals.mark_pending(SIGABRT);
        err(
            &call(
                &mut kernel,
                SYS_PSYNCH_CVWAIT,
                &[cv2, 0, 0, mutex, 0, 0, 0, 0],
            ),
            EINTR,
        );
        assert!(kernel.sync.psynch.cvs[&cv2].waiters.is_empty());
        kernel.signals.pending = 0;

        // Invalid timespec.
        err(
            &call(
                &mut kernel,
                SYS_PSYNCH_CVWAIT,
                &[cv2, 0, 0, mutex, 0, 0, (-1i64) as u64, 0],
            ),
            EINVAL,
        );
        err(
            &call(
                &mut kernel,
                SYS_PSYNCH_CVWAIT,
                &[cv2, 0, 0, mutex, 0, 0, 0, 1_500_000_000],
            ),
            EINVAL,
        );
    }

    #[test]
    fn cv_signal_target_and_broadcast_wake_all() {
        let (mut kernel, base) = setup();
        let cv = base;
        // Thread 2 blocks.
        kernel.thread.thread_id = 2;
        err(
            &call(&mut kernel, SYS_PSYNCH_CVWAIT, &[cv, 0, 0, 0, 0, 0, 0, 0]),
            EAGAIN,
        );
        // Signal targeting an invalid port -> ESRCH, no wake lost.
        err(
            &call(
                &mut kernel,
                SYS_PSYNCH_CVSIGNAL,
                &[cv, 0, 0, 0xdead, 0, 0, 2, 0],
            ),
            ESRCH,
        );
        // Signal targeting our thread port wakes thread 2.
        ok(
            &call(
                &mut kernel,
                SYS_PSYNCH_CVSIGNAL,
                &[cv, 0, 0, THREAD_SELF_PORT as u64, 0, 0, 1, 0],
            ),
            0,
        );
        assert!(kernel.sync.psynch.cvs[&cv].waiters[0].woken);
        ok(
            &call(&mut kernel, SYS_PSYNCH_CVWAIT, &[cv, 0, 0, 0, 0, 0, 0, 0]),
            0,
        );

        // Broadcast wakes multiple waiters.
        let cv2 = base + 0x100;
        kernel.thread.thread_id = 1;
        err(
            &call(&mut kernel, SYS_PSYNCH_CVWAIT, &[cv2, 0, 0, 0, 0, 0, 0, 0]),
            EAGAIN,
        );
        kernel.thread.thread_id = 2;
        err(
            &call(&mut kernel, SYS_PSYNCH_CVWAIT, &[cv2, 0, 0, 0, 0, 0, 0, 0]),
            EAGAIN,
        );
        ok(
            &call(&mut kernel, SYS_PSYNCH_CVBROAD, &[cv2, 0, 0, 0, 0, 0, 0]),
            0,
        );
        assert!(kernel.sync.psynch.cvs[&cv2].waiters.iter().all(|w| w.woken));
        ok(
            &call(&mut kernel, SYS_PSYNCH_CVWAIT, &[cv2, 0, 0, 0, 0, 0, 0, 0]),
            0,
        );
        kernel.thread.thread_id = 1;
        ok(
            &call(&mut kernel, SYS_PSYNCH_CVWAIT, &[cv2, 0, 0, 0, 0, 0, 0, 0]),
            0,
        );
    }

    #[test]
    fn cv_timeout_returns_etimedout() {
        let (mut kernel, cv) = setup();
        // 1ns timeout: wait records, then after host sleep retry reports
        // ETIMEDOUT or EAGAIN depending on whether the deadline passed; force
        // with an explicit past deadline by sleeping.
        let st = call(
            &mut kernel,
            SYS_PSYNCH_CVWAIT,
            &[cv, 0, 0, 0, 0, 0, 0, 1_000_000],
        );
        err(&st, EAGAIN);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let st = call(
            &mut kernel,
            SYS_PSYNCH_CVWAIT,
            &[cv, 0, 0, 0, 0, 0, 0, 1_000_000],
        );
        err(&st, ETIMEDOUT);
        assert!(kernel.sync.psynch.cvs[&cv].waiters.is_empty());
    }

    #[test]
    fn rwlock_read_write_lock_unlock_and_prepost() {
        let (mut kernel, rw) = setup();
        // Unlock before any locker is preposted.
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_UNLOCK, &[rw, 0, 0, 0, 0]),
            0,
        );
        assert_eq!(kernel.sync.psynch.rwlocks[&rw].prepost_unlocks, 1);

        // Two readers can hold the lock simultaneously.
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_RDLOCK, &[rw, 0, 0, 0, 0]),
            0,
        );
        kernel.thread.thread_id = 2;
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_RDLOCK, &[rw, 0, 0, 0, 0]),
            0,
        );
        assert_eq!(kernel.sync.psynch.rwlocks[&rw].reader_total(), 2);

        // Writer blocks (would-block), reader preference for writers.
        kernel.thread.thread_id = 3;
        err(
            &call(&mut kernel, SYS_PSYNCH_RW_WRLOCK, &[rw, 0, 0, 0, 0]),
            EAGAIN,
        );
        // New reader is blocked behind waiting writer.
        kernel.thread.thread_id = 4;
        err(
            &call(&mut kernel, SYS_PSYNCH_RW_RDLOCK, &[rw, 0, 0, 0, 0]),
            EAGAIN,
        );
        // longrdlock bypasses writer preference.
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_LONGRDLOCK, &[rw, 0, 0, 0, 0]),
            0,
        );

        // Readers unlock; last reader wakes the waiting writer.
        kernel.thread.thread_id = 1;
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_UNLOCK, &[rw, 0, 0, 0, 0]),
            0,
        );
        kernel.thread.thread_id = 2;
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_UNLOCK, &[rw, 0, 0, 0, 0]),
            0,
        );
        kernel.thread.thread_id = 4;
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_UNLOCK, &[rw, 0, 0, 0, 0]),
            0,
        );
        kernel.thread.thread_id = 3;
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_WRLOCK, &[rw, 0, 0, 0, 0]),
            0,
        );
        assert_eq!(kernel.sync.psynch.rwlocks[&rw].writer, Some(3));

        // Unlock2 releases the writer and wakes the reader.
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_UNLOCK2, &[rw, 0, 0, 0, 0]),
            0,
        );
        kernel.thread.thread_id = 4;
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_RDLOCK, &[rw, 0, 0, 0, 0]),
            0,
        );

        // Recursive writer deadlock is caught.
        let rw2 = rw + 0x100;
        kernel.thread.thread_id = 1;
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_WRLOCK, &[rw2, 0, 0, 0, 0]),
            0,
        );
        err(
            &call(&mut kernel, SYS_PSYNCH_RW_WRLOCK, &[rw2, 0, 0, 0, 0]),
            EDEADLK,
        );
    }

    #[test]
    fn rwlock_upgrade_downgrade_yield() {
        let (mut kernel, rw) = setup();
        // Upgrade with no read lock -> EINVAL.
        err(
            &call(&mut kernel, SYS_PSYNCH_RW_UPGRADE, &[rw, 0, 0, 0, 0]),
            EINVAL,
        );
        // Uncontended upgrade succeeds.
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_RDLOCK, &[rw, 0, 0, 0, 0]),
            0,
        );
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_UPGRADE, &[rw, 0, 0, 0, 0]),
            0,
        );
        assert_eq!(kernel.sync.psynch.rwlocks[&rw].writer, Some(1));
        // Downgrade turns writer back into reader.
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_DOWNGRADE, &[rw, 0, 0, 0, 0]),
            0,
        );
        let lock = &kernel.sync.psynch.rwlocks[&rw];
        assert!(lock.writer.is_none());
        assert_eq!(lock.reader_total(), 1);

        // Blocked upgrade while another reader exists.
        let rw2 = rw + 0x100;
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_RDLOCK, &[rw2, 0, 0, 0, 0]),
            0,
        );
        kernel.thread.thread_id = 2;
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_RDLOCK, &[rw2, 0, 0, 0, 0]),
            0,
        );
        kernel.thread.thread_id = 1;
        err(
            &call(&mut kernel, SYS_PSYNCH_RW_UPGRADE, &[rw2, 0, 0, 0, 0]),
            EAGAIN,
        );
        // Other reader releases -> upgrade waiter woken.
        kernel.thread.thread_id = 2;
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_UNLOCK, &[rw2, 0, 0, 0, 0]),
            0,
        );
        kernel.thread.thread_id = 1;
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_UPGRADE, &[rw2, 0, 0, 0, 0]),
            0,
        );
        assert_eq!(kernel.sync.psynch.rwlocks[&rw2].writer, Some(1));
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_UNLOCK, &[rw2, 0, 0, 0, 0]),
            0,
        );

        // yieldwrlock marks a waiting writer woken.
        kernel.thread.thread_id = 3;
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_WRLOCK, &[rw2, 0, 0, 0, 0]),
            0,
        );
        kernel.thread.thread_id = 4;
        err(
            &call(&mut kernel, SYS_PSYNCH_RW_WRLOCK, &[rw2, 0, 0, 0, 0]),
            EAGAIN,
        );
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_YIELDWRLOCK, &[rw2, 0, 0, 0, 0]),
            0,
        );
        assert!(
            kernel.sync.psynch.rwlocks[&rw2]
                .waiters
                .iter()
                .any(|w| w.woken)
        );
    }

    #[test]
    fn rwlock_signal_interrupts_wait_and_removes_waiter() {
        let (mut kernel, rw) = setup();
        ok(
            &call(&mut kernel, SYS_PSYNCH_RW_WRLOCK, &[rw, 0, 0, 0, 0]),
            0,
        );
        kernel.thread.thread_id = 2;
        err(
            &call(&mut kernel, SYS_PSYNCH_RW_RDLOCK, &[rw, 0, 0, 0, 0]),
            EAGAIN,
        );
        kernel.signals.mark_pending(SIGABRT);
        err(
            &call(&mut kernel, SYS_PSYNCH_RW_RDLOCK, &[rw, 0, 0, 0, 0]),
            EINTR,
        );
        assert!(kernel.sync.psynch.rwlocks[&rw].waiters.is_empty());
    }

    #[test]
    fn cvwait_accepts_packed_libpthread_cvlsgen() {
        // STUB(windowserver): libpthread passes cvlsgen as packed user-space
        // lseq/Sseq counters; it must not read as a stale generation and
        // return immediately on the first wait.
        let (mut kernel, base) = setup();
        let cv = base;
        let mutex = base + 0x100;
        ok(
            &call(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex, 0, 0, 1, 0]),
            0,
        );
        let packed = 0x0000_0001_0000_0100u64;
        err(
            &call(
                &mut kernel,
                SYS_PSYNCH_CVWAIT,
                &[cv, packed, 0, mutex, 0, 0, 0, 0],
            ),
            EAGAIN,
        );
        assert_eq!(kernel.sync.psynch.cvs[&cv].waiters.len(), 1);

        // A preposted signal still wakes a waiter using the packed value.
        let cv2 = base + 0x200;
        ok(
            &call(
                &mut kernel,
                SYS_PSYNCH_CVSIGNAL,
                &[cv2, 0, 0, 0, mutex, 0, 1, 0],
            ),
            0,
        );
        assert_eq!(kernel.sync.psynch.cvs[&cv2].preposts.len(), 1);
        ok(
            &call(
                &mut kernel,
                SYS_PSYNCH_CVWAIT,
                &[cv2, packed, 0, mutex, 0, 0, 0, 0],
            ),
            0,
        );
        assert_eq!(kernel.sync.psynch.cvs[&cv2].preposts.len(), 0);
    }
    #[test]
    fn cvwait_packed_generation_does_not_compare_with_synthetic_cgen() {
        // A signal bumps the synthetic cgen and records a prepost; a later
        // cvwait with libpthread's packed lseq/Sseq generation must consume
        // that prepost (not treat the packed value as stale and leave it).
        let (mut kernel, base) = setup();
        let cv = base;
        let mutex = base + 0x100;
        ok(
            &call(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex, 0, 0, 1, 0]),
            0,
        );
        ok(
            &call(
                &mut kernel,
                SYS_PSYNCH_CVSIGNAL,
                &[cv, 0, 0, 0, mutex, 0, 0, 0],
            ),
            0,
        );
        assert_eq!(kernel.sync.psynch.cvs[&cv].preposts.len(), 1);
        let packed = 0x0000_0002_0000_0100u64;
        ok(
            &call(
                &mut kernel,
                SYS_PSYNCH_CVWAIT,
                &[cv, packed, 0, mutex, 0, 0, 0, 0],
            ),
            0,
        );
        assert_eq!(kernel.sync.psynch.cvs[&cv].preposts.len(), 0);
    }

}
