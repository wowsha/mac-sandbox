//! Mach semaphore traps (33..39) and semaphore state.
//!
//! Traps (`osfmk/kern/syscall_sw.c`, `osfmk/kern/sync_sema.c`):
//!
//! * 33 `semaphore_signal_trap(semaphore_name)`
//! * 34 `semaphore_signal_all_trap(semaphore_name)`
//! * 35 `semaphore_signal_thread_trap(semaphore_name, thread_name)`
//! * 36 `semaphore_wait_trap(semaphore_name)`
//! * 37 `semaphore_wait_signal_trap(wait_semaphore, signal_semaphore)`
//! * 38 `semaphore_timedwait_trap(semaphore_name, sec, nsec)`
//! * 39 `semaphore_timedwait_signal_trap(wait_semaphore, signal_semaphore,
//!   sec, nsec)`
//!
//! Non-blocking model: a successful wait decrements `count`; a wait with
//! `count == 0` records a waiter (with an optional deadline) and returns
//! `KERN_OPERATION_TIMED_OUT` (the status XNU uses for non-blocking and
//! expired semaphore waits). A later signal marks that waiter woken instead
//! of incrementing `count`, so the wake is preserved and the next wait by the
//! same thread returns `KERN_SUCCESS`. A pending unmasked signal aborts a wait
//! with `KERN_ABORTED`. `timedwait` with `{0, 0}` is a non-blocking poll.

use std::collections::BTreeMap;

use macsandbox_arch::GuestState;

use crate::Kernel;
use crate::abi::*;
use crate::ports::PortKind;
use crate::wait::{WaitContext, WaitKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemaWaiter {
    pub thread: u64,
    pub deadline: Option<u64>,
    pub woken: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SemaState {
    pub count: i32,
    pub waiters: Vec<SemaWaiter>,
    pub total_signals: u64,
    pub total_waits: u64,
}

#[derive(Debug, Default, Clone)]
pub struct SemaphoreTable {
    pub entries: BTreeMap<u32, SemaState>,
}

impl SemaphoreTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Initializes state for a freshly created semaphore port.
    pub fn create(&mut self, name: u32, value: i32) {
        self.entries.insert(
            name,
            SemaState {
                count: value,
                ..Default::default()
            },
        );
    }

    /// Current state for a semaphore name (diagnostics/tests).
    #[allow(dead_code)]
    pub fn get(&self, name: u32) -> Option<&SemaState> {
        self.entries.get(&name)
    }

    /// Removes a semaphore entry (port destruction hook).
    #[allow(dead_code)]
    pub fn destroy(&mut self, name: u32) {
        self.entries.remove(&name);
    }

    pub fn signal_one(&mut self, name: u32) -> (u64, bool) {
        let state = self.entries.entry(name).or_default();
        state.total_signals = state.total_signals.saturating_add(1);
        if let Some(waiter) = state.waiters.iter_mut().find(|w| !w.woken) {
            waiter.woken = true;
            (KERN_SUCCESS, true)
        } else {
            state.count = state.count.saturating_add(1);
            (KERN_SUCCESS, false)
        }
    }

    pub fn signal_all(&mut self, name: u32) -> u64 {
        let state = self.entries.entry(name).or_default();
        state.total_signals = state.total_signals.saturating_add(1);
        let mut woke = false;
        for waiter in state.waiters.iter_mut() {
            if !waiter.woken {
                waiter.woken = true;
                woke = true;
            }
        }
        if !woke {
            state.count = state.count.saturating_add(1);
        }
        KERN_SUCCESS
    }
}

impl Kernel {
    fn sema_valid(&self, name: u32) -> bool {
        self.ports.kind(name) == Some(PortKind::Semaphore)
    }

    /// `semaphore_signal_trap` (-33): `(semaphore_name)`.
    pub(crate) fn mach_semaphore_signal(&mut self, state: &mut GuestState) {
        let name = state.x[0] as u32;
        if !self.sema_valid(name) {
            super::super::syscalls::return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        }
        let (kr, _) = self.sync.semaphores.signal_one(name);
        super::super::syscalls::return_mach(state, kr);
    }

    /// `semaphore_signal_all_trap` (-34): `(semaphore_name)`.
    pub(crate) fn mach_semaphore_signal_all(&mut self, state: &mut GuestState) {
        let name = state.x[0] as u32;
        if !self.sema_valid(name) {
            super::super::syscalls::return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        }
        let kr = self.sync.semaphores.signal_all(name);
        super::super::syscalls::return_mach(state, kr);
    }

    /// `semaphore_signal_thread_trap` (-35): `(semaphore_name, thread_name)`.
    pub(crate) fn mach_semaphore_signal_thread(&mut self, state: &mut GuestState) {
        let name = state.x[0] as u32;
        let thread_port = state.x[1] as u32;
        if !self.sema_valid(name) {
            super::super::syscalls::return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        }
        let target_tid = if thread_port == crate::ports::THREAD_SELF_PORT
            || thread_port == self.thread.thread_id as u32
            || self.ports.kind(thread_port) == Some(PortKind::Thread)
        {
            Some(self.thread.thread_id)
        } else {
            None
        };
        let Some(tid) = target_tid else {
            super::super::syscalls::return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        };
        let state_sema = self.sync.semaphores.entries.entry(name).or_default();
        if let Some(waiter) = state_sema
            .waiters
            .iter_mut()
            .find(|w| !w.woken && w.thread == tid)
        {
            waiter.woken = true;
            state_sema.total_signals = state_sema.total_signals.saturating_add(1);
            super::super::syscalls::return_mach(state, KERN_SUCCESS);
        } else {
            super::super::syscalls::return_mach(state, KERN_NOT_WAITING);
        }
    }

    /// Common wait body. `abortable` enables the pending-signal check;
    /// `deadline` is an absolute Mach nanosecond deadline.
    fn sema_wait(
        &mut self,
        name: u32,
        abortable: bool,
        deadline: Option<u64>,
        no_block: bool,
        bsd: bool,
        truncated: bool,
    ) -> u64 {
        if !self.sema_valid(name) {
            return KERN_INVALID_ARGUMENT;
        }
        let tid = self.thread.thread_id;
        let now = self.absolute_time_ns();
        if abortable && super::deliverable_signal(&self.signals).is_some() {
            if let Some(state) = self.sync.semaphores.entries.get_mut(&name) {
                state.waiters.retain(|w| !(w.thread == tid && !w.woken));
            }
            return KERN_ABORTED;
        }
        let state = self.sync.semaphores.entries.entry(name).or_default();

        // Consume a woken waiter token for this thread first.
        if let Some(idx) = state
            .waiters
            .iter()
            .position(|w| w.thread == tid && w.woken)
        {
            state.waiters.remove(idx);
            state.total_waits = state.total_waits.saturating_add(1);
            return KERN_SUCCESS;
        }
        if state.count > 0 {
            state.count -= 1;
            state.total_waits = state.total_waits.saturating_add(1);
            return KERN_SUCCESS;
        }
        if no_block {
            return KERN_OPERATION_TIMED_OUT;
        }
        let existing_deadline = state
            .waiters
            .iter()
            .find(|w| w.thread == tid)
            .map(|w| w.deadline)
            .unwrap_or(None);
        let effective_deadline = existing_deadline.or(deadline);
        if let Some(d) = effective_deadline
            && now >= d
        {
            state.waiters.retain(|w| w.thread != tid);
            return KERN_OPERATION_TIMED_OUT;
        }
        // Record (or refresh) the blocked waiter and report non-blocking
        // would-block status.
        if let Some(w) = state.waiters.iter_mut().find(|w| w.thread == tid) {
            if w.deadline.is_none() {
                w.deadline = deadline;
            }
        } else {
            state.waiters.push(SemaWaiter {
                thread: tid,
                deadline: effective_deadline,
                woken: false,
            });
            state.total_waits = state.total_waits.saturating_add(1);
        }
        if self.request_block(
            WaitKind::Semaphore { name },
            effective_deadline,
            WaitContext::Semaphore {
                name,
                bsd,
                truncated,
            },
        ) {
            return KERN_SUCCESS;
        }
        KERN_OPERATION_TIMED_OUT
    }

    /// `semaphore_wait_trap` (-36): `(semaphore_name)`.
    pub(crate) fn mach_semaphore_wait(&mut self, state: &mut GuestState) {
        let name = state.x[0] as u32;
        let kr = self.sema_wait(name, true, None, false, false, false);
        super::super::syscalls::return_mach(state, kr);
    }

    /// `semaphore_wait_signal_trap` (-37): `(wait_sema, signal_sema)`.
    /// Signals `signal_sema` first (as XNU does before blocking).
    pub(crate) fn mach_semaphore_wait_signal(&mut self, state: &mut GuestState) {
        let wait_name = state.x[0] as u32;
        let signal_name = state.x[1] as u32;
        if !self.sema_valid(signal_name) {
            super::super::syscalls::return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        }
        let _ = self.sync.semaphores.signal_one(signal_name);
        let kr = self.sema_wait(wait_name, true, None, false, false, false);
        super::super::syscalls::return_mach(state, kr);
    }

    /// `semaphore_timedwait_trap` (-38): `(semaphore_name, sec, nsec)`.
    pub(crate) fn mach_semaphore_timedwait(&mut self, state: &mut GuestState) {
        let name = state.x[0] as u32;
        let sec = state.x[1] as u32 as u64;
        let nsec = state.x[2] as u32;
        if nsec >= 1_000_000_000 {
            super::super::syscalls::return_mach(state, KERN_INVALID_VALUE);
            return;
        }
        if sec == 0 && nsec == 0 {
            let kr = self.sema_wait(name, true, None, true, false, false);
            super::super::syscalls::return_mach(state, kr);
            return;
        }
        let now = self.absolute_time_ns();
        let delta = sec
            .saturating_mul(1_000_000_000)
            .saturating_add(nsec as u64);
        let deadline = Some(now.saturating_add(delta));
        let kr = self.sema_wait(name, true, deadline, false, false, false);
        super::super::syscalls::return_mach(state, kr);
    }

    /// `semaphore_timedwait_signal_trap` (-39): `(wait_sema, signal_sema,
    /// sec, nsec)`.
    pub(crate) fn mach_semaphore_timedwait_signal(&mut self, state: &mut GuestState) {
        let wait_name = state.x[0] as u32;
        let signal_name = state.x[1] as u32;
        let sec = state.x[2] as u32 as u64;
        let nsec = state.x[3] as u32;
        if nsec >= 1_000_000_000 {
            super::super::syscalls::return_mach(state, KERN_INVALID_VALUE);
            return;
        }
        if !self.sema_valid(signal_name) {
            super::super::syscalls::return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        }
        let _ = self.sync.semaphores.signal_one(signal_name);
        if sec == 0 && nsec == 0 {
            let kr = self.sema_wait(wait_name, true, None, true, false, false);
            super::super::syscalls::return_mach(state, kr);
            return;
        }
        let now = self.absolute_time_ns();
        let delta = sec
            .saturating_mul(1_000_000_000)
            .saturating_add(nsec as u64);
        let deadline = Some(now.saturating_add(delta));
        let kr = self.sema_wait(wait_name, true, deadline, false, false, false);
        super::super::syscalls::return_mach(state, kr);
    }

    /// `__semwait_signal(334)` / `__semwait_signal_nocancel(423)`:
    /// `(int cond_sem, int mutex_sem, int timeout, int relative,
    /// int64_t tv_sec, int32_t tv_nsec)`.
    ///
    /// Maps the POSIX semaphore wait onto the Mach semaphore primitives and
    /// returns the BSD errno/carry convention (0, EINTR, ETIMEDOUT or EINVAL).
    pub(crate) fn sys_semwait_signal(&mut self, state: &mut GuestState) {
        let cond_sem = state.x[0] as u32;
        let mutex_sem = state.x[1] as u32;
        let has_timeout = state.x[2] as i32 != 0;
        let relative = state.x[3] as i32 != 0;
        let sec_raw = state.x[4];
        let nsec_raw = state.x[5] as i32;
        if !self.sema_valid(cond_sem)
            || (mutex_sem != 0 && !self.sema_valid(mutex_sem))
        {
            super::super::syscalls::return_error(state, EINVAL);
            return;
        }
        let mut truncated = false;
        let (no_block, deadline) = if has_timeout {
            let (mut sec, mut nsec) = (sec_raw, nsec_raw);
            if sec_raw & 0xFFFF_FFFF_0000_0000 != 0 {
                sec = u64::from(u32::MAX);
                nsec = 0;
                truncated = true;
            }
            if !(0..1_000_000_000).contains(&nsec) {
                super::super::syscalls::return_error(state, EINVAL);
                return;
            }
            let delta_ns = if relative {
                (sec & 0xFFFF_FFFF) * 1_000_000_000 + nsec as u64
            } else {
                let target_ns = sec
                    .saturating_mul(1_000_000_000)
                    .saturating_add(nsec as u64);
                let now_ns = self.wall_time().as_nanos().min(u128::from(u64::MAX)) as u64;
                target_ns.saturating_sub(now_ns)
            };
            if delta_ns == 0 {
                (true, None)
            } else {
                (false, Some(self.absolute_time_ns().saturating_add(delta_ns)))
            }
        } else {
            (false, None)
        };
        if mutex_sem != 0 {
            let _ = self.sync.semaphores.signal_one(mutex_sem);
        }
        let kr = self.sema_wait(
            cond_sem,
            true,
            deadline,
            no_block,
            true,
            truncated,
        );
        let errno = if kr == KERN_SUCCESS {
            if truncated { EINTR } else { 0 }
        } else if kr == KERN_ABORTED {
            EINTR
        } else if kr == KERN_OPERATION_TIMED_OUT {
            ETIMEDOUT
        } else {
            EINVAL
        };
        if errno == 0 {
            super::super::syscalls::return_value(state, 0);
        } else {
            super::super::syscalls::return_error(state, errno);
        }
    }
}

#[cfg(test)]
mod tests {
    use macsandbox_arch::GuestState;

    use crate::abi::*;
    use crate::ports::PortKind;
    use crate::*;

    fn call(kernel: &mut Kernel, trap: u32, args: &[u64]) -> GuestState {
        let mut state = GuestState::default();
        state.x[16] = (-(trap as i64)) as u64;
        for (i, a) in args.iter().enumerate() {
            state.x[i] = *a;
        }
        let outcome = kernel.handle_syscall(&mut state);
        assert_eq!(outcome, SyscallOutcome::Continue);
        state
    }

    fn new_sema(kernel: &mut Kernel, count: i32) -> u32 {
        let name = kernel.ports.allocate_send_right(PortKind::Semaphore);
        kernel.sync.semaphores.create(name, count);
        name
    }

    #[test]
    fn signal_and_wait_count_semantics() {
        let mut kernel = Kernel::new();
        let s = new_sema(&mut kernel, 2);
        let st = call(&mut kernel, MACH_SEMAPHORE_WAIT, &[s as u64]);
        assert_eq!(st.x[0], KERN_SUCCESS);
        let st = call(&mut kernel, MACH_SEMAPHORE_WAIT, &[s as u64]);
        assert_eq!(st.x[0], KERN_SUCCESS);
        // Count exhausted: would-block status, waiter recorded.
        let st = call(&mut kernel, MACH_SEMAPHORE_WAIT, &[s as u64]);
        assert_eq!(st.x[0], KERN_OPERATION_TIMED_OUT);
        assert_eq!(kernel.sync.semaphores.get(s).unwrap().waiters.len(), 1);
        // Signal marks the waiter woken (does not just bump count).
        let st = call(&mut kernel, MACH_SEMAPHORE_SIGNAL, &[s as u64]);
        assert_eq!(st.x[0], KERN_SUCCESS);
        assert_eq!(kernel.sync.semaphores.get(s).unwrap().count, 0);
        assert!(kernel.sync.semaphores.get(s).unwrap().waiters[0].woken);
        // Retry consumes the wake.
        let st = call(&mut kernel, MACH_SEMAPHORE_WAIT, &[s as u64]);
        assert_eq!(st.x[0], KERN_SUCCESS);
        assert!(kernel.sync.semaphores.get(s).unwrap().waiters.is_empty());
        // Extra signal increments count for the next wait.
        call(&mut kernel, MACH_SEMAPHORE_SIGNAL, &[s as u64]);
        assert_eq!(kernel.sync.semaphores.get(s).unwrap().count, 1);
        let st = call(&mut kernel, MACH_SEMAPHORE_WAIT, &[s as u64]);
        assert_eq!(st.x[0], KERN_SUCCESS);
        // Bad port -> KERN_INVALID_ARGUMENT.
        let st = call(&mut kernel, MACH_SEMAPHORE_WAIT, &[0xdead]);
        assert_eq!(st.x[0], KERN_INVALID_ARGUMENT);
    }

    #[test]
    fn signal_all_and_signal_thread() {
        let mut kernel = Kernel::new();
        let s = new_sema(&mut kernel, 0);
        // Two synthetic waiters.
        kernel.sync.semaphores.entries.get_mut(&s).unwrap().waiters = vec![
            crate::sync::semaphore::SemaWaiter {
                thread: 1,
                deadline: None,
                woken: false,
            },
            crate::sync::semaphore::SemaWaiter {
                thread: 2,
                deadline: None,
                woken: false,
            },
        ];
        let st = call(&mut kernel, MACH_SEMAPHORE_SIGNAL_ALL, &[s as u64]);
        assert_eq!(st.x[0], KERN_SUCCESS);
        assert!(
            kernel
                .sync
                .semaphores
                .get(s)
                .unwrap()
                .waiters
                .iter()
                .all(|w| w.woken)
        );
        // signal_all with no waiters increments count.
        kernel
            .sync
            .semaphores
            .entries
            .get_mut(&s)
            .unwrap()
            .waiters
            .clear();
        call(&mut kernel, MACH_SEMAPHORE_SIGNAL_ALL, &[s as u64]);
        assert_eq!(kernel.sync.semaphores.get(s).unwrap().count, 1);

        // signal_thread targets only matching waiter.
        call(&mut kernel, MACH_SEMAPHORE_WAIT, &[s as u64]); // consume count
        let st = call(&mut kernel, MACH_SEMAPHORE_WAIT, &[s as u64]);
        assert_eq!(st.x[0], KERN_OPERATION_TIMED_OUT);
        let tid = kernel.thread.thread_id;
        let st = call(
            &mut kernel,
            MACH_SEMAPHORE_SIGNAL_THREAD,
            &[s as u64, crate::ports::THREAD_SELF_PORT as u64],
        );
        assert_eq!(st.x[0], KERN_SUCCESS);
        assert!(kernel.sync.semaphores.get(s).unwrap().waiters[0].woken);
        assert_eq!(
            kernel.sync.semaphores.get(s).unwrap().waiters[0].thread,
            tid
        );
        // No longer waiting -> KERN_NOT_WAITING.
        let st = call(
            &mut kernel,
            MACH_SEMAPHORE_SIGNAL_THREAD,
            &[s as u64, crate::ports::THREAD_SELF_PORT as u64],
        );
        assert_eq!(st.x[0], KERN_NOT_WAITING);
    }

    #[test]
    fn timedwait_noblock_timeout_and_signal_variants() {
        let mut kernel = Kernel::new();
        let s = new_sema(&mut kernel, 0);
        // {0,0} is a non-blocking poll: no waiter recorded.
        let st = call(&mut kernel, MACH_SEMAPHORE_TIMEDWAIT, &[s as u64, 0, 0]);
        assert_eq!(st.x[0], KERN_OPERATION_TIMED_OUT);
        assert!(kernel.sync.semaphores.get(s).unwrap().waiters.is_empty());
        // Invalid nsec.
        let st = call(
            &mut kernel,
            MACH_SEMAPHORE_TIMEDWAIT,
            &[s as u64, 0, 2_000_000_000],
        );
        assert_eq!(st.x[0], KERN_INVALID_VALUE);
        // Short timeout records a waiter, then expires -> timed out.
        let st = call(
            &mut kernel,
            MACH_SEMAPHORE_TIMEDWAIT,
            &[s as u64, 0, 1_000_000],
        );
        assert_eq!(st.x[0], KERN_OPERATION_TIMED_OUT);
        assert_eq!(kernel.sync.semaphores.get(s).unwrap().waiters.len(), 1);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let st = call(
            &mut kernel,
            MACH_SEMAPHORE_TIMEDWAIT,
            &[s as u64, 0, 1_000_000],
        );
        assert_eq!(st.x[0], KERN_OPERATION_TIMED_OUT);
        assert!(kernel.sync.semaphores.get(s).unwrap().waiters.is_empty());

        // wait_signal signals the second semaphore before waiting.
        let s2 = new_sema(&mut kernel, 0);
        let st = call(
            &mut kernel,
            MACH_SEMAPHORE_WAIT_SIGNAL,
            &[s as u64, s2 as u64],
        );
        assert_eq!(st.x[0], KERN_OPERATION_TIMED_OUT);
        assert_eq!(kernel.sync.semaphores.get(s2).unwrap().count, 1);
        // wait_signal succeeds when the count is available.
        let s3 = new_sema(&mut kernel, 1);
        let st = call(
            &mut kernel,
            MACH_SEMAPHORE_WAIT_SIGNAL,
            &[s3 as u64, s2 as u64],
        );
        assert_eq!(st.x[0], KERN_SUCCESS);
        assert_eq!(kernel.sync.semaphores.get(s2).unwrap().count, 2);

        // timedwait_signal with zero timeout.
        let s4 = new_sema(&mut kernel, 0);
        let st = call(
            &mut kernel,
            MACH_SEMAPHORE_WAIT_SIGNAL,
            &[s4 as u64, s2 as u64],
        );
        assert_eq!(st.x[0], KERN_OPERATION_TIMED_OUT);
        let st = call(
            &mut kernel,
            MACH_SEMAPHORE_TIMEDWAIT_SIGNAL,
            &[s4 as u64, s2 as u64, 0, 0],
        );
        assert_eq!(st.x[0], KERN_OPERATION_TIMED_OUT);
        assert_eq!(kernel.sync.semaphores.get(s2).unwrap().count, 4);
    }

    #[test]
    fn pending_signal_aborts_semaphore_wait() {
        let mut kernel = Kernel::new();
        let s = new_sema(&mut kernel, 0);
        let st = call(&mut kernel, MACH_SEMAPHORE_WAIT, &[s as u64]);
        assert_eq!(st.x[0], KERN_OPERATION_TIMED_OUT);
        kernel.signals.mark_pending(SIGABRT);
        let st = call(&mut kernel, MACH_SEMAPHORE_WAIT, &[s as u64]);
        assert_eq!(st.x[0], KERN_ABORTED);
        assert!(kernel.sync.semaphores.get(s).unwrap().waiters.is_empty());
        // A masked signal does not abort.
        kernel.signals.mask |= sigmask(SIGABRT);
        let st = call(&mut kernel, MACH_SEMAPHORE_WAIT, &[s as u64]);
        assert_eq!(st.x[0], KERN_OPERATION_TIMED_OUT);
    }
}
