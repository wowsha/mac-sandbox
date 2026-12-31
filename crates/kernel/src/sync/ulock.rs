//! `__ulock_wait` (515), `__ulock_wait2` (544) and `__ulock_wake` (516).
//!
//! ABI facts from `bsd/sys/ulock.h` and `bsd/kern/sys_ulock.c`:
//!
//! * operation bits `[7:0]` are the opcode: `UL_COMPARE_AND_WAIT` (1),
//!   `UL_UNFAIR_LOCK` (2), `UL_COMPARE_AND_WAIT_SHARED` (3),
//!   `UL_UNFAIR_LOCK64_SHARED` (4), `UL_COMPARE_AND_WAIT64` (5),
//!   `UL_COMPARE_AND_WAIT64_SHARED` (6).
//! * wait flags live in the upper bits (`ULF_NO_ERRNO`, `ULF_DEADLINE`,
//!   `ULF_WAIT_*`); wake flags use `ULF_WAKE_ALL`, `ULF_WAKE_THREAD`,
//!   `ULF_WAKE_ALLOW_NON_OWNER`, `ULF_NO_ERRNO`.
//! * `__ulock_wait(operation, addr, value, timeout_us)`; timeout is
//!   microseconds. `__ulock_wait2(operation, addr, value, timeout, value2)`
//!   uses nanoseconds (or an absolute Mach deadline with `ULF_DEADLINE`).
//!   `value2` is accepted and ignored, like XNU's implementation.
//! * On success the syscall result is the number of waiters left on the
//!   address after this waiter removed itself (`--ull_nwaiters`). With
//!   `ULF_NO_ERRNO` an error `e` is returned as success with result `-e`.
//! * `__ulock_wake` returns `ENOENT` when no waiter state exists for the
//!   address, `EDOM` when the opcode differs from the recorded one, `EINVAL`
//!   for invalid flag combinations, `ESRCH` for an invalid thread port and
//!   `EALREADY` when `ULF_WAKE_THREAD` targets a thread that is not waiting.
//!
//! In the non-blocking sandbox model a wait whose value matches but whose wake
//! has not arrived registers a waiter and returns `EAGAIN`. A later wait by
//! the same thread consumes the wake (returns `0` and the remaining waiter
//! count), a later wake marks the waiter woken, and deadlines/signals are
//! checked on every call.

use std::collections::BTreeMap;

use macsandbox_arch::GuestState;

use super::{WaitStatus, check_wait_gates};
use crate::Kernel;
use crate::abi::*;
use crate::ports::THREAD_SELF_PORT;
use crate::wait::{WaitContext, WaitKind};

/// Per-thread waiter record on one ulock address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UlockWaiter {
    pub thread: u64,
    /// Absolute Mach deadline in nanoseconds, or `None` for "forever".
    pub deadline: Option<u64>,
    /// Set by `__ulock_wake`; consumed by the waiter's next wait call.
    pub woken: bool,
}

/// Bookkeeping for one user address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ulock {
    pub opcode: u8,
    /// Raw owner hint passed as `value` on an `UL_UNFAIR_LOCK` wait.
    pub owner_hint: Option<u32>,
    /// Resolved owner thread id for `UL_UNFAIR_LOCK` if known.
    pub owner_thread: Option<u64>,
    pub waiters: Vec<UlockWaiter>,
    pub total_waits: u64,
    pub total_wakes: u64,
}

#[derive(Debug, Default, Clone)]
pub struct UlockTable {
    entries: BTreeMap<u64, Ulock>,
}

impl UlockTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of registered waiters on `addr` (diagnostics/tests).
    #[allow(dead_code)]
    pub fn waiter_count(&self, addr: u64) -> usize {
        self.entries
            .get(&addr)
            .map(|u| u.waiters.len())
            .unwrap_or(0)
    }

    /// Snapshot of the state for `addr` (diagnostics/tests).
    #[allow(dead_code)]
    pub fn get(&self, addr: u64) -> Option<&Ulock> {
        self.entries.get(&addr)
    }

    /// Mutable access to the state for `addr` (wait resume).
    pub(crate) fn get_mut(&mut self, addr: u64) -> Option<&mut Ulock> {
        self.entries.get_mut(&addr)
    }

    /// Mutable iterator over all ulock entries (wait cancellation cleanup).
    pub(crate) fn entries_mut(&mut self) -> impl Iterator<Item = &mut Ulock> {
        self.entries.values_mut()
    }

    /// Read-only iterator over all ulock entries (diagnostics).
    pub(crate) fn diagnostic_entries(&self) -> impl Iterator<Item = (u64, &Ulock)> {
        self.entries.iter().map(|(&addr, entry)| (addr, entry))
    }

    /// Removes an entry once it has no waiters left.
    fn prune(&mut self, addr: u64) {
        if self
            .entries
            .get(&addr)
            .is_some_and(|entry| entry.waiters.is_empty())
        {
            self.entries.remove(&addr);
        }
    }
}

const MAX_WAITERS_PER_ADDRESS: usize = 4096;

fn lock_size(opcode: u8) -> Option<usize> {
    match opcode as u32 {
        UL_COMPARE_AND_WAIT | UL_UNFAIR_LOCK | UL_COMPARE_AND_WAIT_SHARED => Some(4),
        UL_COMPARE_AND_WAIT64 | UL_COMPARE_AND_WAIT64_SHARED => Some(8),
        _ => None,
    }
}

fn is_shared(opcode: u8) -> bool {
    matches!(
        opcode as u32,
        UL_COMPARE_AND_WAIT_SHARED | UL_COMPARE_AND_WAIT64_SHARED
    )
}

fn is_unfair(opcode: u8) -> bool {
    opcode as u32 == UL_UNFAIR_LOCK
}

impl Kernel {
    /// Resolves a `UL_UNFAIR_LOCK` owner hint from the lock word.
    fn ulock_resolve_owner(&self, value: u32) -> Option<u64> {
        if value == 0 {
            return None;
        }
        // Userland stores a mach thread port name (low bits carry flags).
        let token = (value & !0x3) | 0x3;
        if let Some(tid) = self
            .thread_id_for_port(value)
            .or_else(|| self.thread_id_for_port(token))
        {
            return Some(tid);
        }
        if value == self.thread.thread_id as u32 {
            return Some(self.thread.thread_id);
        }
        if self.threads.record(u64::from(value)).is_some() {
            return Some(u64::from(value));
        }
        // Fallback for synthetic thread ports not in the thread table.
        if self.ports.kind(value) == Some(crate::ports::PortKind::Thread) {
            return Some(self.thread.thread_id);
        }
        None
    }

    /// Shared body of `__ulock_wait` (515) and `__ulock_wait2` (544).
    fn ulock_wait_common(
        &mut self,
        state: &mut GuestState,
        operation: u32,
        addr: u64,
        expected: u64,
        timeout_ns: u64,
        flags: u32,
    ) {
        let opcode = (operation & UL_OPCODE_MASK) as u8;
        let use_no_errno = flags & ULF_NO_ERRNO != 0;

        // Result helper: error conversion with ULF_NO_ERRNO.
        let finish_err = |state: &mut GuestState, err: u64| {
            if use_no_errno {
                state.x[0] = (-(err as i64)) as u64;
                state.x[1] = 0;
                state.set_carry(false);
            } else {
                super::super::syscalls::return_error(state, err);
            }
        };

        if flags & !ULF_WAIT_MASK != 0 {
            finish_err(state, EINVAL);
            return;
        }
        let Some(size) = lock_size(opcode) else {
            finish_err(state, EINVAL);
            return;
        };
        if addr == 0 || !addr.is_multiple_of(size as u64) {
            finish_err(state, EINVAL);
            return;
        }
        if is_shared(opcode) {
            // Shared locks must live in a mapped object.
            if !self.memory.is_mapped(addr, size) {
                finish_err(state, EINVAL);
                return;
            }
        }
        let raw = match self.memory.read_bytes(addr, size) {
            Some(bytes) => bytes,
            None => {
                finish_err(state, EFAULT);
                return;
            }
        };
        let value: u64 = if size == 4 {
            u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64
        } else {
            u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ])
        };

        let now = self.absolute_time_ns();
        let deadline = if timeout_ns == 0 {
            None
        } else if flags & ULF_DEADLINE != 0 {
            Some(timeout_ns)
        } else {
            Some(now.saturating_add(timeout_ns))
        };
        let tid = self.thread.thread_id;
        let resolved_owner = if is_unfair(opcode) {
            self.ulock_resolve_owner(value as u32)
        } else {
            None
        };

        // Opcode compatibility check before mutating waiter state.
        if let Some(entry) = self.sync.ulocks.entries.get(&addr)
            && entry.opcode != opcode
        {
            finish_err(state, EDOM);
            return;
        }

        // 1. Consume a delivered wake for this thread if present.
        let has_woken = self
            .sync
            .ulocks
            .entries
            .get(&addr)
            .is_some_and(|e| e.waiters.iter().any(|w| w.thread == tid && w.woken));
        if has_woken {
            let remaining = {
                let entry = self.sync.ulocks.entries.get_mut(&addr).expect("entry");
                entry.waiters.retain(|w| !(w.thread == tid && w.woken));
                if is_unfair(opcode) {
                    entry.owner_thread = Some(tid);
                }
                entry.waiters.len()
            };
            self.sync.ulocks.prune(addr);
            crate::syscalls::return_value(state, remaining as u64);
            return;
        }

        // 2. If the caller already has a blocked waiter record, re-evaluate
        //    gates on retry.
        let existing_idx = self
            .sync
            .ulocks
            .entries
            .get(&addr)
            .and_then(|e| e.waiters.iter().position(|w| w.thread == tid));

        if value != expected {
            // Lock value changed while we were waiting (or before we slept):
            // drop our waiter record if any and report success.
            let remaining = {
                let Some(entry) = self.sync.ulocks.entries.get_mut(&addr) else {
                    crate::syscalls::return_value(state, 0);
                    return;
                };
                if let Some(idx) = existing_idx {
                    entry.waiters.remove(idx);
                }
                if is_unfair(opcode) {
                    entry.owner_hint = Some(value as u32);
                    entry.owner_thread = resolved_owner;
                }
                entry.waiters.len()
            };
            self.sync.ulocks.prune(addr);
            crate::syscalls::return_value(state, remaining as u64);
            return;
        }

        if let Some(idx) = existing_idx {
            if is_unfair(opcode) {
                let entry = self.sync.ulocks.entries.get_mut(&addr).expect("entry");
                entry.owner_hint = Some(value as u32);
                entry.owner_thread = resolved_owner;
            }
            let waiter_deadline = self.sync.ulocks.entries[&addr].waiters[idx].deadline;
            match check_wait_gates(now, waiter_deadline.or(deadline), &self.signals) {
                WaitStatus::WouldBlock => {
                    if self.request_block(
                        WaitKind::Ulock { addr },
                        waiter_deadline.or(deadline),
                        WaitContext::Ulock {
                            addr,
                            expected: value,
                            opcode,
                            flags,
                        },
                    ) {
                        return;
                    }
                    finish_err(state, EAGAIN);
                    return;
                }
                WaitStatus::TimedOut => {
                    {
                        let entry = self.sync.ulocks.entries.get_mut(&addr).expect("entry");
                        entry.waiters.remove(idx);
                    }
                    self.sync.ulocks.prune(addr);
                    finish_err(state, ETIMEDOUT);
                    return;
                }
                WaitStatus::Interrupted => {
                    let _ = {
                        let entry = self.sync.ulocks.entries.get_mut(&addr).expect("entry");
                        entry.waiters.remove(idx);
                        entry.waiters.len()
                    };
                    self.sync.ulocks.prune(addr);
                    finish_err(state, EINTR);
                    return;
                }
            }
        }

        // 3. Pre-wait signal check (a signal that arrived before the wait
        //    yields EINTR-style status instead of sleeping).
        if super::deliverable_signal(&self.signals).is_some() {
            if let Some(entry) = self.sync.ulocks.entries.get_mut(&addr) {
                entry.waiters.retain(|w| w.thread != tid);
            }
            self.sync.ulocks.prune(addr);
            finish_err(state, EINTR);
            return;
        }

        // 4. Deadline already passed.
        if let Some(d) = deadline
            && now >= d
        {
            finish_err(state, ETIMEDOUT);
            return;
        }

        // 5. Value matched and no wake yet: register and report would-block.
        let too_many = self
            .sync
            .ulocks
            .entries
            .get(&addr)
            .is_some_and(|e| e.waiters.len() >= MAX_WAITERS_PER_ADDRESS);
        if too_many {
            finish_err(state, ENOMEM);
            return;
        }
        let entry = self
            .sync
            .ulocks
            .entries
            .entry(addr)
            .or_insert_with(|| Ulock {
                opcode,
                owner_hint: None,
                owner_thread: None,
                waiters: Vec::new(),
                total_waits: 0,
                total_wakes: 0,
            });
        if is_unfair(opcode) {
            entry.owner_hint = Some(value as u32);
            entry.owner_thread = resolved_owner;
        }
        if !entry.waiters.iter().any(|w| w.thread == tid) {
            entry.waiters.push(UlockWaiter {
                thread: tid,
                deadline,
                woken: false,
            });
            entry.total_waits = entry.total_waits.saturating_add(1);
        }
        if self.request_block(
            WaitKind::Ulock { addr },
            deadline,
            WaitContext::Ulock {
                addr,
                expected: value,
                opcode,
                flags,
            },
        ) {
            return;
        }
        finish_err(state, EAGAIN);
    }

    /// `__ulock_wait` (515): `(operation, addr, value, timeout_us)`.
    pub(crate) fn sys_ulock_wait(&mut self, state: &mut GuestState) {
        let operation = state.x[0] as u32;
        let addr = state.x[1];
        let value = state.x[2];
        let timeout_us = state.x[3] as u32;
        let timeout_ns = (timeout_us as u64).saturating_mul(1000);
        self.ulock_wait_common(
            state,
            operation,
            addr,
            value,
            timeout_ns,
            operation & UL_FLAGS_MASK,
        );
    }

    /// `__ulock_wait2` (544): `(operation, addr, value, timeout, value2)`.
    pub(crate) fn sys_ulock_wait2(&mut self, state: &mut GuestState) {
        let operation = state.x[0] as u32;
        let addr = state.x[1];
        let value = state.x[2];
        let timeout_ns = state.x[3];
        let _value2 = state.x[4];
        self.ulock_wait_common(
            state,
            operation,
            addr,
            value,
            timeout_ns,
            operation & UL_FLAGS_MASK,
        );
    }

    /// `__ulock_wake` (516): `(operation, addr, wake_value)`.
    pub(crate) fn sys_ulock_wake(&mut self, state: &mut GuestState) {
        let operation = state.x[0] as u32;
        let addr = state.x[1];
        let wake_value = state.x[2];
        let opcode = (operation & UL_OPCODE_MASK) as u8;
        let flags = operation & UL_FLAGS_MASK;
        let use_no_errno = flags & ULF_NO_ERRNO != 0;

        let finish_err = |state: &mut GuestState, err: u64| {
            if use_no_errno {
                state.x[0] = (-(err as i64)) as u64;
                state.x[1] = 0;
                state.set_carry(false);
            } else {
                super::super::syscalls::return_error(state, err);
            }
        };

        let set_owner = is_unfair(opcode);
        if lock_size(opcode).is_none() {
            finish_err(state, EINVAL);
            return;
        }
        if flags & !ULF_WAKE_MASK != 0 {
            finish_err(state, EINVAL);
            return;
        }
        if flags & ULF_WAKE_THREAD != 0 && (flags & ULF_WAKE_ALL != 0 || set_owner) {
            finish_err(state, EINVAL);
            return;
        }
        if flags & ULF_WAKE_ALLOW_NON_OWNER != 0 && !set_owner {
            finish_err(state, EINVAL);
            return;
        }
        if addr == 0 {
            finish_err(state, EINVAL);
            return;
        }
        let allow_non_owner = flags & ULF_WAKE_ALLOW_NON_OWNER != 0;

        // Resolve the target thread for ULF_WAKE_THREAD (wake_value is a
        // thread port name).
        let target_thread = if flags & ULF_WAKE_THREAD != 0 {
            let name = wake_value as u32;
            let current_tid = self.thread.thread_id;
            let resolved = if name == THREAD_SELF_PORT || name == current_tid as u32 {
                Some(current_tid)
            } else {
                self.thread_id_for_port(name)
            };
            match resolved {
                Some(tid) => Some(tid),
                None => {
                    finish_err(state, ESRCH);
                    return;
                }
            }
        } else {
            None
        };

        let current_tid = self.thread.thread_id;
        // Prefer the current user lock word over the speculative cached
        // owner_thread: the latter is overwritten by wake-one handoff and
        // resume. Unresolved or zero lock words fail open instead of
        // dropping a potentially legitimate wake.
        let authoritative_owner = if set_owner {
            self.memory
                .read_u32(addr)
                .and_then(|word| self.ulock_resolve_owner(word))
        } else {
            None
        };
        let Some(entry) = self.sync.ulocks.entries.get_mut(&addr) else {
            finish_err(state, ENOENT);
            return;
        };
        if entry.opcode != opcode {
            finish_err(state, EDOM);
            return;
        }
        if set_owner
            && !allow_non_owner
            && let Some(owner) = authoritative_owner
            && owner != current_tid
        {
            // Late wake from a thread that no longer owns the lock.
            crate::syscalls::return_value(state, 0);
            return;
        }

        if let Some(target) = target_thread {
            let found = entry
                .waiters
                .iter_mut()
                .find(|w| w.thread == target && !w.woken);
            match found {
                Some(waiter) => {
                    waiter.woken = true;
                    entry.total_wakes = entry.total_wakes.saturating_add(1);
                    crate::syscalls::return_value(state, 0);
                }
                None => finish_err(state, EALREADY),
            }
            return;
        }

        if flags & ULF_WAKE_ALL != 0 {
            let mut woke = false;
            for waiter in entry.waiters.iter_mut() {
                if !waiter.woken {
                    waiter.woken = true;
                    woke = true;
                }
            }
            if woke {
                entry.total_wakes = entry.total_wakes.saturating_add(1);
            }
            if set_owner {
                entry.owner_thread = None;
            }
            crate::syscalls::return_value(state, 0);
            return;
        }

        // Wake one waiter (if any). Waking an empty turnstile is a success in
        // XNU as long as the ull exists.
        let woken_owner = {
            let mut picked = None;
            for waiter in entry.waiters.iter_mut() {
                if !waiter.woken {
                    waiter.woken = true;
                    picked = Some(waiter.thread);
                    break;
                }
            }
            if picked.is_some() {
                entry.total_wakes = entry.total_wakes.saturating_add(1);
            }
            picked
        };
        if set_owner {
            entry.owner_thread = woken_owner;
        }
        crate::syscalls::return_value(state, 0);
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
        let addr = kernel.memory.map_anon(0x4000, 0).unwrap();
        (kernel, addr)
    }

    fn add_thread(kernel: &mut Kernel) -> (u64, u32) {
        let port = kernel
            .ports
            .allocate_send_right(crate::ports::PortKind::Thread);
        let record = crate::threads::ThreadRecord::new_pthread(
            kernel.pid, port, 0, 0, 0, 0, 0, 0, false,
        );
        let tid = kernel.threads.insert(record).expect("thread slot");
        (tid, port)
    }

    #[test]
    fn lock_value_mismatch_returns_immediately() {
        let (mut kernel, addr) = setup();
        assert!(kernel.memory.write_u32(addr, 7));
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT,
            &[UL_COMPARE_AND_WAIT as u64, addr, 0, 0],
        );
        ok(&st, 0);
        assert_eq!(kernel.sync.ulocks.waiter_count(addr), 0);
    }

    #[test]
    fn wait_registers_then_wake_and_retry_consumes_wake() {
        let (mut kernel, addr) = setup();
        assert!(kernel.memory.write_u32(addr, 1));
        let op = UL_COMPARE_AND_WAIT as u64;
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[op, addr, 1, 0]);
        err(&st, EAGAIN);
        assert_eq!(kernel.sync.ulocks.waiter_count(addr), 1);

        let wake = UL_COMPARE_AND_WAIT as u64;
        let st = call(&mut kernel, SYS_ULOCK_WAKE, &[wake, addr, 0]);
        ok(&st, 0);
        assert_eq!(kernel.sync.ulocks.get(addr).unwrap().total_wakes, 1);

        // Retry: consumes the delivered wake and reports remaining waiters (0).
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[op, addr, 1, 0]);
        ok(&st, 0);
        assert_eq!(kernel.sync.ulocks.waiter_count(addr), 0);

        // After the waiter leaves, wake reports ENOENT like XNU.
        let st = call(&mut kernel, SYS_ULOCK_WAKE, &[wake, addr, 0]);
        err(&st, ENOENT);
    }

    #[test]
    fn opcode_validation_and_mismatch() {
        let (mut kernel, addr) = setup();
        // Bad opcode / flags / alignment / null.
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[99, addr, 0, 0]);
        err(&st, EINVAL);
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[0x8000_0001, addr, 0, 0]);
        err(&st, EINVAL);
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[1, addr + 2, 0, 0]);
        err(&st, EINVAL);
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[1, 0, 0, 0]);
        err(&st, EINVAL);
        // UL_UNFAIR_LOCK64_SHARED is not accepted by XNU's switch.
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[4, addr, 0, 0]);
        err(&st, EINVAL);

        // Opcode mismatch -> EDOM on wait and wake.
        assert!(kernel.memory.write_u32(addr, 3));
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[1, addr, 3, 0]);
        err(&st, EAGAIN);
        let st = call(&mut kernel, SYS_ULOCK_WAKE, &[2, addr, 0]);
        err(&st, EDOM);
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[2, addr, 3, 0]);
        err(&st, EDOM);
    }

    #[test]
    fn wake_all_and_wake_thread() {
        let (mut kernel, addr) = setup();
        assert!(kernel.memory.write_u32(addr, 5));
        kernel.thread.thread_id = 1;
        let op = UL_COMPARE_AND_WAIT as u64;
        err(
            &call(&mut kernel, SYS_ULOCK_WAIT, &[op, addr, 5, 0]),
            EAGAIN,
        );
        // Add a second synthetic waiter to test wake-all.
        kernel
            .sync
            .ulocks
            .entries
            .get_mut(&addr)
            .unwrap()
            .waiters
            .push(crate::sync::ulock::UlockWaiter {
                thread: 2,
                deadline: None,
                woken: false,
            });
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAKE,
            &[op | ULF_WAKE_ALL as u64, addr, 0],
        );
        ok(&st, 0);
        assert!(
            kernel
                .sync
                .ulocks
                .get(addr)
                .unwrap()
                .waiters
                .iter()
                .all(|w| w.woken)
        );

        // Reset and test ULF_WAKE_THREAD.
        kernel.sync.ulocks.entries.clear();
        assert!(kernel.memory.write_u32(addr, 9));
        err(
            &call(&mut kernel, SYS_ULOCK_WAIT, &[op, addr, 9, 0]),
            EAGAIN,
        );
        // WAKE_THREAD with WAKE_ALL is invalid.
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAKE,
            &[
                op | (ULF_WAKE_THREAD | ULF_WAKE_ALL) as u64,
                addr,
                THREAD_SELF_PORT as u64,
            ],
        );
        err(&st, EINVAL);
        // WAKE_THREAD with UNFAIR_LOCK is invalid.
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAKE,
            &[
                UL_UNFAIR_LOCK as u64 | ULF_WAKE_THREAD as u64,
                addr,
                THREAD_SELF_PORT as u64,
            ],
        );
        err(&st, EINVAL);
        // WAKE_ALLOW_NON_OWNER without UNFAIR_LOCK is invalid.
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAKE,
            &[op | ULF_WAKE_ALLOW_NON_OWNER as u64, addr, 0],
        );
        err(&st, EINVAL);
        // Invalid thread port -> ESRCH.
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAKE,
            &[op | ULF_WAKE_THREAD as u64, addr, 0xdead],
        );
        err(&st, ESRCH);
        // Valid thread port wakes our own waiter.
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAKE,
            &[op | ULF_WAKE_THREAD as u64, addr, THREAD_SELF_PORT as u64],
        );
        ok(&st, 0);
        // Thread is not waiting anymore -> EALREADY.
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAKE,
            &[op | ULF_WAKE_THREAD as u64, addr, THREAD_SELF_PORT as u64],
        );
        err(&st, EALREADY);
    }

    #[test]
    fn no_errno_and_timeouts() {
        let (mut kernel, addr) = setup();
        assert!(kernel.memory.write_u32(addr, 1));
        let op = UL_COMPARE_AND_WAIT as u64;
        // Would-block with ULF_NO_ERRNO reports -EAGAIN as a success value.
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT,
            &[op | ULF_NO_ERRNO as u64, addr, 1, 0],
        );
        assert!(!st.carry());
        assert_eq!(st.x[0] as i32, -(EAGAIN as i32));

        // Fresh address with a past absolute deadline: immediate ETIMEDOUT.
        let addr2 = kernel.memory.map_anon(0x4000, 0).unwrap();
        assert!(kernel.memory.write_u32(addr2, 1));
        let past = kernel.absolute_time_ns().saturating_sub(1);
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT2,
            &[op | ULF_DEADLINE as u64, addr2, 1, past, 0],
        );
        err(&st, ETIMEDOUT);
        assert_eq!(kernel.sync.ulocks.waiter_count(addr2), 0);

        // ULF_NO_ERRNO converts ETIMEDOUT to -ETIMEDOUT.
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT2,
            &[
                op | ULF_DEADLINE as u64 | ULF_NO_ERRNO as u64,
                addr2,
                1,
                past,
                0,
            ],
        );
        assert!(!st.carry());
        assert_eq!(st.x[0] as i32, -(ETIMEDOUT as i32));

        // Expiring deadline on a recorded waiter removes it on retry.
        let addr3 = kernel.memory.map_anon(0x4000, 0).unwrap();
        assert!(kernel.memory.write_u32(addr3, 1));
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT2,
            &[op, addr3, 1, 1_000_000, 0], // 1 ms in ns
        );
        err(&st, EAGAIN);
        assert_eq!(kernel.sync.ulocks.waiter_count(addr3), 1);
        std::thread::sleep(std::time::Duration::from_millis(3));
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT2,
            &[op, addr3, 1, 60_000_000_000, 0],
        );
        err(&st, ETIMEDOUT);
        assert_eq!(kernel.sync.ulocks.waiter_count(addr3), 0);

        // Wait2 with a future delta registers the waiter.
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT2,
            &[op, addr3, 1, 60_000_000_000, 0],
        );
        err(&st, EAGAIN);
        assert_eq!(kernel.sync.ulocks.waiter_count(addr3), 1);
    }

    #[test]
    fn pending_signal_interrupts_and_clears_waiter() {
        let (mut kernel, addr) = setup();
        assert!(kernel.memory.write_u32(addr, 4));
        let op = UL_COMPARE_AND_WAIT as u64;
        err(
            &call(&mut kernel, SYS_ULOCK_WAIT, &[op, addr, 4, 0]),
            EAGAIN,
        );
        kernel.signals.mark_pending(SIGABRT);
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[op, addr, 4, 0]);
        err(&st, EINTR);
        assert_eq!(kernel.sync.ulocks.waiter_count(addr), 0);
        // Masked signal does not interrupt.
        kernel.signals.mask |= sigmask(SIGABRT);
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[op, addr, 4, 0]);
        err(&st, EAGAIN);
    }

    #[test]
    fn unfair_lock_owner_hint_and_late_wake() {
        let (mut kernel, addr) = setup();
        // Owner hint names the self thread port.
        assert!(kernel.memory.write_u32(addr, THREAD_SELF_PORT));
        let op = UL_UNFAIR_LOCK as u64;
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT,
            &[op, addr, THREAD_SELF_PORT as u64, 0],
        );
        err(&st, EAGAIN);
        let entry = kernel.sync.ulocks.get(addr).unwrap();
        assert_eq!(entry.owner_hint, Some(THREAD_SELF_PORT));
        assert_eq!(entry.owner_thread, Some(1));
        // Wake from the owner succeeds and hands ownership to the waiter.
        let st = call(&mut kernel, SYS_ULOCK_WAKE, &[op, addr, 0]);
        ok(&st, 0);

        // Make the user lock word name a real foreign owner: a wake from
        // another thread is a late no-op success unless
        // ULF_WAKE_ALLOW_NON_OWNER.
        let (foreign_tid, foreign_port) = add_thread(&mut kernel);
        assert!(kernel.memory.write_u32(addr, foreign_port));
        kernel
            .sync
            .ulocks
            .entries
            .get_mut(&addr)
            .unwrap()
            .owner_thread = Some(foreign_tid);
        kernel
            .sync
            .ulocks
            .entries
            .get_mut(&addr)
            .unwrap()
            .waiters
            .clear();
        kernel
            .sync
            .ulocks
            .entries
            .get_mut(&addr)
            .unwrap()
            .waiters
            .push(crate::sync::ulock::UlockWaiter {
                thread: 7,
                deadline: None,
                woken: false,
            });
        let st = call(&mut kernel, SYS_ULOCK_WAKE, &[op, addr, 0]);
        ok(&st, 0);
        assert!(!kernel.sync.ulocks.get(addr).unwrap().waiters[0].woken);
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAKE,
            &[op | ULF_WAKE_ALLOW_NON_OWNER as u64, addr, 0],
        );
        ok(&st, 0);
        assert!(kernel.sync.ulocks.get(addr).unwrap().waiters[0].woken);
    }

    #[test]
    fn wake_thread_targets_specific_thread_port() {
        let (mut kernel, addr) = setup();
        let (t2, t2_port) = add_thread(&mut kernel);
        assert!(kernel.memory.write_u32(addr, 5));
        let op = UL_COMPARE_AND_WAIT as u64;

        // Main thread (tid 1) and T2 both wait on the same address.
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[op, addr, 5, 0]);
        err(&st, EAGAIN);
        assert!(kernel.switch_current_thread(t2));
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[op, addr, 5, 0]);
        err(&st, EAGAIN);

        // From T1, ULF_WAKE_THREAD with T2's port must wake T2, not T1.
        assert!(kernel.switch_current_thread(1));
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAKE,
            &[op | ULF_WAKE_THREAD as u64, addr, u64::from(t2_port)],
        );
        ok(&st, 0);
        let entry = kernel.sync.ulocks.get(addr).unwrap();
        assert!(entry.waiters.iter().any(|w| w.thread == t2 && w.woken));
        assert!(!entry.waiters.iter().any(|w| w.thread == 1 && w.woken));
        assert_eq!(entry.total_wakes, 1);

        // THREAD_SELF_PORT still resolves to the calling thread.
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAKE,
            &[op | ULF_WAKE_THREAD as u64, addr, THREAD_SELF_PORT as u64],
        );
        ok(&st, 0);
        let entry = kernel.sync.ulocks.get(addr).unwrap();
        assert!(entry.waiters.iter().any(|w| w.thread == 1 && w.woken));

        // T2 is already marked woken: targeting it again is EALREADY.
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAKE,
            &[op | ULF_WAKE_THREAD as u64, addr, u64::from(t2_port)],
        );
        err(&st, EALREADY);
    }

    #[test]
    fn stale_handoff_owner_does_not_drop_owner_wake() {
        let (mut kernel, addr) = setup();
        let op = UL_UNFAIR_LOCK as u64;
        let (t2, _) = add_thread(&mut kernel);
        let (t4, _) = add_thread(&mut kernel);

        // T1 owns the lock; T2 and T4 block behind it.
        assert!(kernel.memory.write_u32(addr, THREAD_SELF_PORT));
        assert!(kernel.switch_current_thread(t2));
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT,
            &[op, addr, THREAD_SELF_PORT as u64, 0],
        );
        err(&st, EAGAIN);
        assert!(kernel.switch_current_thread(t4));
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT,
            &[op, addr, THREAD_SELF_PORT as u64, 0],
        );
        err(&st, EAGAIN);

        // T1 wakes one waiter (T2); the kernel speculatively records T2 as
        // the handoff owner in entry.owner_thread.
        assert!(kernel.switch_current_thread(1));
        let st = call(&mut kernel, SYS_ULOCK_WAKE, &[op, addr, 0]);
        ok(&st, 0);
        assert_eq!(kernel.sync.ulocks.get(addr).unwrap().owner_thread, Some(t2));

        // T2 consumes the wake while T4 stays queued; owner_thread remains T2.
        assert!(kernel.switch_current_thread(t2));
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT,
            &[op, addr, THREAD_SELF_PORT as u64, 0],
        );
        ok(&st, 1);
        assert_eq!(kernel.sync.ulocks.get(addr).unwrap().owner_thread, Some(t2));

        // T1 is the real owner again per the lock word. Its wake must not be
        // dropped just because the speculative owner_thread still says T2.
        assert!(kernel.memory.write_u32(addr, THREAD_SELF_PORT));
        assert!(kernel.switch_current_thread(1));
        let st = call(&mut kernel, SYS_ULOCK_WAKE, &[op, addr, 0]);
        ok(&st, 0);
        let entry = kernel.sync.ulocks.get(addr).unwrap();
        assert!(entry.waiters.iter().any(|w| w.thread == t4 && w.woken));
        assert_eq!(entry.owner_thread, Some(t4));
    }

    #[test]
    fn zero_or_unresolved_lock_word_fails_open_for_owner_wake() {
        let (mut kernel, addr) = setup();
        let op = UL_UNFAIR_LOCK as u64;
        let (t2, _) = add_thread(&mut kernel);

        // Zero lock word: owner is unresolved, stale bookkeeping names a
        // foreign thread, and the wake must still proceed.
        assert!(kernel.memory.write_u32(addr, 0));
        assert!(kernel.switch_current_thread(t2));
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[op, addr, 0, 0]);
        err(&st, EAGAIN);
        kernel
            .sync
            .ulocks
            .entries
            .get_mut(&addr)
            .unwrap()
            .owner_thread = Some(42);
        assert!(kernel.switch_current_thread(1));
        let st = call(&mut kernel, SYS_ULOCK_WAKE, &[op, addr, 0]);
        ok(&st, 0);
        assert!(
            kernel
                .sync
                .ulocks
                .get(addr)
                .unwrap()
                .waiters
                .iter()
                .any(|w| w.thread == t2 && w.woken)
        );

        // Nonzero word naming neither a port nor a known tid also fails open.
        let addr2 = kernel.memory.map_anon(0x4000, 0).unwrap();
        assert!(kernel.memory.write_u32(addr2, 99));
        assert!(kernel.switch_current_thread(t2));
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[op, addr2, 99, 0]);
        err(&st, EAGAIN);
        kernel
            .sync
            .ulocks
            .entries
            .get_mut(&addr2)
            .unwrap()
            .owner_thread = Some(42);
        assert!(kernel.switch_current_thread(1));
        let st = call(&mut kernel, SYS_ULOCK_WAKE, &[op, addr2, 0]);
        ok(&st, 0);
        assert!(
            kernel
                .sync
                .ulocks
                .get(addr2)
                .unwrap()
                .waiters
                .iter()
                .any(|w| w.thread == t2 && w.woken)
        );
    }

    #[test]
    fn stale_owner_is_refreshed_when_waiter_reblocks_after_barging() {
        let (mut kernel, addr) = setup();
        let op = UL_UNFAIR_LOCK as u64;

        let (t2, _) = add_thread(&mut kernel);
        let (t3, t3_port) = add_thread(&mut kernel);
        let (t4, _) = add_thread(&mut kernel);

        // T2 and T4 block behind main thread (T1, THREAD_SELF_PORT).
        assert!(kernel.memory.write_u32(addr, THREAD_SELF_PORT));
        assert!(kernel.switch_current_thread(t2));
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT,
            &[op, addr, THREAD_SELF_PORT as u64, 0],
        );
        err(&st, EAGAIN);
        assert_eq!(kernel.sync.ulocks.get(addr).unwrap().owner_thread, Some(1));

        assert!(kernel.switch_current_thread(t4));
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT,
            &[op, addr, THREAD_SELF_PORT as u64, 0],
        );
        err(&st, EAGAIN);

        // T1 wakes both. T2 consumes its wake while T4's woken record keeps
        // the ulock entry alive, leaving owner_thread pointing at T2.
        assert!(kernel.switch_current_thread(1));
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAKE,
            &[op | ULF_WAKE_ALL as u64, addr, 0],
        );
        ok(&st, 0);
        assert!(kernel.switch_current_thread(t2));
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT,
            &[op, addr, THREAD_SELF_PORT as u64, 0],
        );
        ok(&st, 1);
        assert_eq!(kernel.sync.ulocks.get(addr).unwrap().owner_thread, Some(t2));

        // T3 barges in and becomes the actual lock owner before T2 reacquires.
        assert!(kernel.memory.write_u32(addr, t3_port));
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[op, addr, t3_port as u64, 0]);
        err(&st, EAGAIN);
        let entry = kernel.sync.ulocks.get(addr).unwrap();
        assert_eq!(entry.owner_hint, Some(t3_port));
        assert_eq!(entry.owner_thread, Some(t3));

        // A stale non-owner wake still does nothing...
        assert!(kernel.switch_current_thread(1));
        let st = call(&mut kernel, SYS_ULOCK_WAKE, &[op, addr, 0]);
        ok(&st, 0);
        assert!(
            !kernel
                .sync
                .ulocks
                .get(addr)
                .unwrap()
                .waiters
                .iter()
                .any(|w| w.thread == t2 && w.woken)
        );

        // ...but the real owner T3 wakes T2 instead of trusting stale owner T2.
        assert!(kernel.switch_current_thread(t3));
        let st = call(&mut kernel, SYS_ULOCK_WAKE, &[op, addr, 0]);
        ok(&st, 0);
        let entry = kernel.sync.ulocks.get(addr).unwrap();
        assert!(entry.waiters.iter().any(|w| w.thread == t2 && w.woken));
        assert_eq!(entry.owner_thread, Some(t2));
    }

    #[test]
    fn shared_and_64bit_variants_require_mapping_and_support_8_bytes() {
        let (mut kernel, addr) = setup();
        let op = UL_COMPARE_AND_WAIT64 as u64;
        assert!(kernel.memory.write_u64(addr, 0x1234_5678_9abc_def0));
        let st = call(&mut kernel, SYS_ULOCK_WAIT, &[op, addr, 0, 0]);
        ok(&st, 0); // mismatch success
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT,
            &[op, addr, 0x1234_5678_9abc_def0, 0],
        );
        err(&st, EAGAIN);
        // Shared variant on an unmapped address -> EINVAL.
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT,
            &[UL_COMPARE_AND_WAIT_SHARED as u64, 0x7000_0000, 0, 0],
        );
        err(&st, EINVAL);
        // Opcode mismatch on the same address is EDOM (as above).
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT,
            &[UL_COMPARE_AND_WAIT_SHARED as u64, addr, 0, 0],
        );
        err(&st, EDOM);
        // A fresh shared address reads the 4-byte low word and returns
        // immediately on value mismatch.
        let addr2 = kernel.memory.map_anon(0x4000, 0).unwrap();
        assert!(kernel.memory.write_u64(addr2, 0x1234_5678_9abc_def0));
        let st = call(
            &mut kernel,
            SYS_ULOCK_WAIT,
            &[UL_COMPARE_AND_WAIT_SHARED as u64, addr2, 0, 0],
        );
        ok(&st, 0);
    }
}
