//! Synchronisation state shared by ulock, psynch, Mach semaphores,
//! eventlinks, `mk_timer` and kqueue.
//!
//! # Single-guest-execution model
//!
//! The sandbox runs one guest execution context at a time and never blocks
//! the host thread inside a syscall. Every primitive therefore keeps the
//! bookkeeping a real kernel would keep while a thread is blocked (waiters
//! keyed by address/port, sequence numbers, prepost counters, deadlines, wake
//! tokens) and returns a bounded, documented "would block" status when the
//! operation cannot complete immediately:
//!
//! * BSD waits (ulock, psynch) return `EAGAIN` when they would block, `EINTR`
//!   when an unmasked signal is already pending, and `ETIMEDOUT` once a
//!   deadline has passed. The waiter stays registered, so a later retry of the
//!   same wait consumes a wake delivered in the meantime (`0` success) rather
//!   than losing it.
//! * Mach waits (semaphores, eventlink) return `KERN_OPERATION_TIMED_OUT` when
//!   they would block (the same status XNU uses for `NOBLOCK` waits and
//!   expired deadlines), `KERN_ABORTED` on a pending signal, and preserve
//!   signals/counters so no wake is lost.
//! * `kevent` never sleeps: it processes changes, rechecks every filter's
//!   readiness at delivery time and returns the currently ready events (or
//!   zero). Timeouts are validated but a would-block scan does not stall the
//!   guest.

pub(crate) mod eventlink;
pub(crate) mod kqueue;
#[cfg(test)]
mod kqueue_tests;
pub(crate) mod psynch;
pub(crate) mod semaphore;
pub(crate) mod timer;
pub(crate) mod ulock;

use crate::signals::SignalState;

/// All primitive state owned by [`crate::Kernel`].
pub struct SyncState {
    pub(crate) ulocks: ulock::UlockTable,
    pub(crate) psynch: psynch::PsynchState,
    pub(crate) semaphores: semaphore::SemaphoreTable,
    pub(crate) eventlinks: eventlink::EventlinkTable,
    pub(crate) timers: timer::TimerTable,
    pub(crate) kqueues: kqueue::KqueueTable,
}

impl SyncState {
    pub fn new() -> Self {
        Self {
            ulocks: ulock::UlockTable::new(),
            psynch: psynch::PsynchState::new(),
            semaphores: semaphore::SemaphoreTable::new(),
            eventlinks: eventlink::EventlinkTable::new(),
            timers: timer::TimerTable::new(),
            kqueues: kqueue::KqueueTable::new(),
        }
    }
}

impl Default for SyncState {
    fn default() -> Self {
        Self::new()
    }
}

/// Lowest-numbered unmasked pending signal (`1..NSIG`), if any. Used for the
/// EINTR-style pre-wait check of ulock/psynch and the abortable Mach waits.
pub(crate) fn deliverable_signal(signals: &SignalState) -> Option<u32> {
    let deliverable = signals.pending & !signals.mask;
    if deliverable == 0 {
        None
    } else {
        Some(deliverable.trailing_zeros() + 1)
    }
}

/// Outcome of a non-blocking wait attempt shared by ulock/psynch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WaitStatus {
    /// The caller must wait; state was recorded.
    WouldBlock,
    /// The pending deadline has passed.
    TimedOut,
    /// An unmasked signal is already pending.
    Interrupted,
}

/// Converts an absolute Mach deadline into one of the wait statuses.
/// `deadline == None` means "wait forever".
pub(crate) fn check_wait_gates(
    now: u64,
    deadline: Option<u64>,
    signals: &SignalState,
) -> WaitStatus {
    if deliverable_signal(signals).is_some() {
        return WaitStatus::Interrupted;
    }
    if let Some(d) = deadline
        && now >= d
    {
        return WaitStatus::TimedOut;
    }
    WaitStatus::WouldBlock
}
