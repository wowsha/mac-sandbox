//! `mach_eventlink_signal` (496), `mach_eventlink_wait_until` (497) and
//! `mach_eventlink_signal_wait_until` (498).
//!
//! These are BSD syscalls (not Mach traps) because they return a 64-bit value:
//! `(error << 56) | (count & 0x00ff_ffff_ffff_ffff)` as defined in
//! `osfmk/mach/mach_eventlink_types.h`. Argument order follows
//! `bsd/kern/syscalls.master`:
//!
//! * 496 `(eventlink_port, signal_count)`
//! * 497 `(eventlink_port, wait_count, deadline, clock_id, option)`
//! * 498 `(eventlink_port, wait_count, signal_count, deadline, clock_id,
//!   option)`
//!
//! `signal_count` is accepted and ignored, matching XNU's trap (each signal
//! increments the sync counter by one). `clock_id` must be
//! `KERN_CLOCK_MACH_ABSOLUTE_TIME` (1). A deadline of `0` means no deadline.
//! The non-blocking model returns `KERN_OPERATION_TIMED_OUT` with the current
//! count when a wait would block, while recording the waiter; a later signal
//! satisfies the retry with `KERN_SUCCESS`. `MELSW_OPTION_NO_WAIT` returns the
//! same status without recording a waiter.

use std::collections::BTreeMap;

use macsandbox_arch::GuestState;

use crate::Kernel;
use crate::abi::*;
use crate::wait::{WaitContext, WaitKind};

/// Encodes a signal count and a `kern_return_t` error in one 64-bit return
/// value.
pub fn encode_eventlink(count: u64, error: u64) -> u64 {
    (count & EVENTLINK_SIGNAL_COUNT_MASK) | ((error & 0xff) << EVENTLINK_SIGNAL_ERROR_SHIFT)
}

/// Low 56 bits of an eventlink return value.
#[allow(dead_code)]
pub fn decode_eventlink_count(retval: u64) -> u64 {
    retval & EVENTLINK_SIGNAL_COUNT_MASK
}

/// High 8 bits of an eventlink return value as `kern_return_t`.
#[allow(dead_code)]
pub fn decode_eventlink_error(retval: u64) -> u64 {
    (retval >> EVENTLINK_SIGNAL_ERROR_SHIFT) & 0xff
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventlinkWaiter {
    pub thread: u64,
    pub wait_count: u64,
    pub deadline: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventlinkState {
    pub sync_counter: u64,
    pub waiters: Vec<EventlinkWaiter>,
    pub total_signals: u64,
    pub total_waits: u64,
}

#[derive(Debug, Default, Clone)]
pub struct EventlinkTable {
    pub entries: BTreeMap<u32, EventlinkState>,
}

impl EventlinkTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Current eventlink state (diagnostics/tests).
    #[allow(dead_code)]
    pub fn get(&self, port: u32) -> Option<&EventlinkState> {
        self.entries.get(&port)
    }

    /// Increments the sync counter for `port`, creating state lazily.
    pub fn signal(&mut self, port: u32) {
        let entry = self.entries.entry(port).or_default();
        entry.sync_counter = entry.sync_counter.saturating_add(1);
        entry.total_signals = entry.total_signals.saturating_add(1);
    }
}

impl Kernel {
    fn eventlink_port_valid(&self, port: u32) -> bool {
        if port == 0 {
            return false;
        }
        self.ports.is_valid(port)
    }

    /// Shared wait body for syscalls 497/498. Returns the encoded 64-bit
    /// result.
    fn eventlink_wait_common(
        &mut self,
        port: u32,
        wait_count: u64,
        deadline: u64,
        clock_id: u32,
        option: u32,
    ) -> u64 {
        if clock_id != KERN_CLOCK_MACH_ABSOLUTE_TIME {
            return encode_eventlink(wait_count, KERN_INVALID_ARGUMENT);
        }
        if !self.eventlink_port_valid(port) {
            return encode_eventlink(wait_count, KERN_INVALID_ARGUMENT);
        }
        let now = self.absolute_time_ns();
        let tid = self.thread.thread_id;
        let deadline = if deadline == 0 { None } else { Some(deadline) };

        // Pending unmasked signal aborts the wait before it starts, or a
        // recorded waiter is dropped.
        let has_signal = super::deliverable_signal(&self.signals).is_some();
        if has_signal {
            if let Some(state) = self.sync.eventlinks.entries.get_mut(&port) {
                state.waiters.retain(|w| w.thread != tid);
            }
            let count = self
                .sync
                .eventlinks
                .entries
                .get(&port)
                .map(|s| s.sync_counter)
                .unwrap_or(0);
            return encode_eventlink(count, KERN_ABORTED);
        }

        let entry = self.sync.eventlinks.entries.entry(port).or_default();
        let count = entry.sync_counter;
        if count > wait_count {
            // Condition already satisfied; retire any waiter record.
            entry.waiters.retain(|w| w.thread != tid);
            return encode_eventlink(count, KERN_SUCCESS);
        }
        if option & MELSW_OPTION_NO_WAIT != 0 {
            return encode_eventlink(count, KERN_OPERATION_TIMED_OUT);
        }
        if let Some(d) = deadline
            && now >= d
        {
            entry.waiters.retain(|w| w.thread != tid);
            return encode_eventlink(count, KERN_OPERATION_TIMED_OUT);
        }
        // Record (or refresh) the blocked waiter; would-block status carries
        // the current count, matching XNU's timeout/no-wait result shape.
        if let Some(w) = entry.waiters.iter_mut().find(|w| w.thread == tid) {
            w.wait_count = wait_count;
            if let Some(d) = deadline {
                w.deadline = Some(w.deadline.map_or(d, |old| old.min(d)));
            }
        } else {
            entry.waiters.push(EventlinkWaiter {
                thread: tid,
                wait_count,
                deadline,
            });
            entry.total_waits = entry.total_waits.saturating_add(1);
        }
        if self.request_block(
            WaitKind::Eventlink { port, wait_count },
            deadline,
            WaitContext::Eventlink { port, wait_count },
        ) {
            return encode_eventlink(count, KERN_SUCCESS);
        }
        encode_eventlink(count, KERN_OPERATION_TIMED_OUT)
    }

    /// `mach_eventlink_signal` (496): `(eventlink_port, signal_count)`.
    pub(crate) fn sys_mach_eventlink_signal(&mut self, state: &mut GuestState) {
        let port = state.x[0] as u32;
        let _signal_count = state.x[1];
        if !self.eventlink_port_valid(port) {
            super::super::syscalls::return_value(state, encode_eventlink(0, KERN_INVALID_ARGUMENT));
            return;
        }
        self.sync.eventlinks.signal(port);
        super::super::syscalls::return_value(state, encode_eventlink(0, KERN_SUCCESS));
    }

    /// `mach_eventlink_wait_until` (497):
    /// `(port, wait_count, deadline, clock_id, option)`.
    pub(crate) fn sys_mach_eventlink_wait_until(&mut self, state: &mut GuestState) {
        let port = state.x[0] as u32;
        let wait_count = state.x[1];
        let deadline = state.x[2];
        let clock_id = state.x[3] as u32;
        let option = state.x[4] as u32;
        let ret = self.eventlink_wait_common(port, wait_count, deadline, clock_id, option);
        super::super::syscalls::return_value(state, ret);
    }

    /// `mach_eventlink_signal_wait_until` (498):
    /// `(port, wait_count, signal_count, deadline, clock_id, option)`.
    pub(crate) fn sys_mach_eventlink_signal_wait_until(&mut self, state: &mut GuestState) {
        let port = state.x[0] as u32;
        let wait_count = state.x[1];
        let _signal_count = state.x[2];
        let deadline = state.x[3];
        let clock_id = state.x[4] as u32;
        let option = state.x[5] as u32;
        if clock_id != KERN_CLOCK_MACH_ABSOLUTE_TIME {
            super::super::syscalls::return_value(
                state,
                encode_eventlink(wait_count, KERN_INVALID_ARGUMENT),
            );
            return;
        }
        if !self.eventlink_port_valid(port) {
            super::super::syscalls::return_value(
                state,
                encode_eventlink(wait_count, KERN_INVALID_ARGUMENT),
            );
            return;
        }
        // Signal the local side first (XNU trap passes the same port as both
        // wait and signal port).
        self.sync.eventlinks.signal(port);
        let ret = self.eventlink_wait_common(port, wait_count, deadline, clock_id, option);
        super::super::syscalls::return_value(state, ret);
    }
}

#[cfg(test)]
mod tests {
    use macsandbox_arch::GuestState;

    use super::{decode_eventlink_count, decode_eventlink_error, encode_eventlink};
    use crate::abi::*;
    use crate::ports::PortKind;
    use crate::*;

    fn call(kernel: &mut Kernel, number: u16, args: &[u64]) -> GuestState {
        let mut state = GuestState::default();
        state.x[16] = number as u64;
        for (i, a) in args.iter().enumerate() {
            state.x[i] = *a;
        }
        let outcome = kernel.handle_syscall(&mut state);
        assert_eq!(outcome, SyscallOutcome::Continue);
        // Eventlink syscalls are BSD-style but always succeed at the syscall
        // level with the encoded count/error in x0.
        assert!(!state.carry());
        state
    }

    #[test]
    fn encoding_roundtrip() {
        let v = encode_eventlink(0x00ff_ffff_ffff_ff12, KERN_OPERATION_TIMED_OUT);
        assert_eq!(decode_eventlink_count(v), 0x00ff_ffff_ffff_ff12);
        assert_eq!(decode_eventlink_error(v), KERN_OPERATION_TIMED_OUT);
        // Errors never bleed into the low 56-bit count.
        assert_eq!(v >> 56, KERN_OPERATION_TIMED_OUT & 0xff);
    }

    #[test]
    fn signal_and_wait_counts_and_no_wait() {
        let mut kernel = Kernel::new();
        let port = kernel.ports.allocate_send_right(PortKind::Generic);

        // wait for >0 with no wait option: would-block timeout with count 0.
        let st = call(
            &mut kernel,
            SYS_MACH_EVENTLINK_WAIT_UNTIL,
            &[port as u64, 0, 0, KERN_CLOCK_MACH_ABSOLUTE_TIME as u64, 0],
        );
        assert_eq!(decode_eventlink_count(st.x[0]), 0);
        assert_eq!(decode_eventlink_error(st.x[0]), KERN_OPERATION_TIMED_OUT);
        assert_eq!(kernel.sync.eventlinks.get(port).unwrap().waiters.len(), 1);

        // NO_WAIT does not record another waiter.
        let st = call(
            &mut kernel,
            SYS_MACH_EVENTLINK_WAIT_UNTIL,
            &[
                port as u64,
                0,
                0,
                KERN_CLOCK_MACH_ABSOLUTE_TIME as u64,
                MELSW_OPTION_NO_WAIT as u64,
            ],
        );
        assert_eq!(decode_eventlink_count(st.x[0]), 0);
        assert_eq!(decode_eventlink_error(st.x[0]), KERN_OPERATION_TIMED_OUT);

        // Signal increments the counter and satisfies wait_count < counter.
        let st = call(&mut kernel, SYS_MACH_EVENTLINK_SIGNAL, &[port as u64, 999]);
        assert_eq!(st.x[0], encode_eventlink(0, KERN_SUCCESS));
        assert_eq!(kernel.sync.eventlinks.get(port).unwrap().sync_counter, 1);
        // Retry wait_until(0): success, count 1, waiter retired.
        let st = call(
            &mut kernel,
            SYS_MACH_EVENTLINK_WAIT_UNTIL,
            &[port as u64, 0, 0, KERN_CLOCK_MACH_ABSOLUTE_TIME as u64, 0],
        );
        assert_eq!(decode_eventlink_count(st.x[0]), 1);
        assert_eq!(decode_eventlink_error(st.x[0]), KERN_SUCCESS);
        assert!(kernel.sync.eventlinks.get(port).unwrap().waiters.is_empty());

        // Waiting for a future count: would-block then signal_wait_until adds
        // one and satisfies it in the same call.
        let st = call(
            &mut kernel,
            SYS_MACH_EVENTLINK_WAIT_UNTIL,
            &[port as u64, 5, 0, KERN_CLOCK_MACH_ABSOLUTE_TIME as u64, 0],
        );
        assert_eq!(decode_eventlink_error(st.x[0]), KERN_OPERATION_TIMED_OUT);
        let st = call(
            &mut kernel,
            SYS_MACH_EVENTLINK_SIGNAL_WAIT_UNTIL,
            &[
                port as u64,
                5,
                0,
                0,
                KERN_CLOCK_MACH_ABSOLUTE_TIME as u64,
                0,
            ],
        );
        // After signal counter is 2, still <= 5 -> timeout status with count 2.
        assert_eq!(decode_eventlink_count(st.x[0]), 2);
        assert_eq!(decode_eventlink_error(st.x[0]), KERN_OPERATION_TIMED_OUT);
        for _ in 0..4 {
            call(&mut kernel, SYS_MACH_EVENTLINK_SIGNAL, &[port as u64, 0]);
        }
        let st = call(
            &mut kernel,
            SYS_MACH_EVENTLINK_WAIT_UNTIL,
            &[port as u64, 5, 0, KERN_CLOCK_MACH_ABSOLUTE_TIME as u64, 0],
        );
        assert_eq!(decode_eventlink_count(st.x[0]), 6);
        assert_eq!(decode_eventlink_error(st.x[0]), KERN_SUCCESS);
    }

    #[test]
    fn invalid_arguments_ports_clock_deadline_and_signal() {
        let mut kernel = Kernel::new();
        let port = kernel.ports.allocate_send_right(PortKind::Generic);
        // Invalid clock id.
        let st = call(
            &mut kernel,
            SYS_MACH_EVENTLINK_WAIT_UNTIL,
            &[port as u64, 3, 0, 99, 0],
        );
        assert_eq!(decode_eventlink_count(st.x[0]), 3);
        assert_eq!(decode_eventlink_error(st.x[0]), KERN_INVALID_ARGUMENT);
        // Invalid port.
        let st = call(&mut kernel, SYS_MACH_EVENTLINK_SIGNAL, &[0xbeef, 0]);
        assert_eq!(decode_eventlink_error(st.x[0]), KERN_INVALID_ARGUMENT);
        // Past deadline -> timed out with count.
        let past = kernel.absolute_time_ns().saturating_sub(1);
        let st = call(
            &mut kernel,
            SYS_MACH_EVENTLINK_WAIT_UNTIL,
            &[
                port as u64,
                0,
                past,
                KERN_CLOCK_MACH_ABSOLUTE_TIME as u64,
                0,
            ],
        );
        assert_eq!(decode_eventlink_error(st.x[0]), KERN_OPERATION_TIMED_OUT);
        // Pending signal aborts with KERN_ABORTED and current count.
        call(&mut kernel, SYS_MACH_EVENTLINK_SIGNAL, &[port as u64, 0]);
        kernel.signals.mark_pending(SIGABRT);
        let st = call(
            &mut kernel,
            SYS_MACH_EVENTLINK_WAIT_UNTIL,
            &[port as u64, 5, 0, KERN_CLOCK_MACH_ABSOLUTE_TIME as u64, 0],
        );
        assert_eq!(decode_eventlink_count(st.x[0]), 1);
        assert_eq!(decode_eventlink_error(st.x[0]), KERN_ABORTED);
    }
}
