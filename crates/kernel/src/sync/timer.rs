//! `mk_timer_*` Mach traps (91..95) and timer state.
//!
//! Traps (`osfmk/kern/syscall_sw.c`, `osfmk/kern/mk_timer.c`):
//!
//! * 91 `mk_timer_create_trap()` -> timer port name
//! * 92 `mk_timer_destroy_trap(name)` -> `kern_return_t`
//! * 93 `mk_timer_arm_trap(name, expire_time)` -> `kern_return_t`
//! * 94 `mk_timer_cancel_trap(name, result_time*)` -> `kern_return_t`
//! * 95 `mk_timer_arm_leeway_trap(name, flags, expire_time, leeway)`
//!
//! `expire_time` and `leeway` are in Mach absolute-time units (the 24 MHz
//! timebase ticks returned by `mach_absolute_time`), matching XNU's
//! `mk_timer_arm_trap_internal`, which compares `expire_time` directly with
//! `mach_absolute_time()` and passes it as a `thread_call` deadline. Timers
//! keep the original tick deadline for `mk_timer_cancel` and a converted
//! nanosecond deadline for the kernel's nanosecond poll/wait machinery.
//!
//! Arming a timer whose deadline is already in the past makes it expire on
//! the next poll; otherwise expiry is lazy: [`Kernel::mk_timer_poll`] is
//! called by the timer traps and kqueue scans, and enqueues the 48-byte
//! `mk_timer_expire_msg_t` on the timer port's receive queue.

use std::collections::BTreeMap;

use macsandbox_arch::GuestState;

use crate::Kernel;
use crate::abi::*;
use crate::ports::PortKind;
use crate::timebase;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MkTimer {
    pub armed: bool,
    /// Absolute deadline in Mach timebase ticks, as passed to `mk_timer_arm`.
    pub deadline: u64,
    /// Kernel-nanosecond equivalent of `deadline` used for polling/wakeups.
    pub deadline_ns: u64,
    pub leeway: u64,
    pub flags: u64,
    pub total_fires: u64,
}

#[derive(Debug, Default, Clone)]
pub struct TimerTable {
    pub entries: BTreeMap<u32, MkTimer>,
}

impl TimerTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Current timer state (diagnostics/tests).
    #[allow(dead_code)]
    pub fn get(&self, name: u32) -> Option<&MkTimer> {
        self.entries.get(&name)
    }
}

impl Kernel {
    /// Creates the 48-byte `mk_timer_expire_msg_t` message.
    pub(crate) fn mk_timer_message_for(name: u32) -> Vec<u8> {
        let mut msg = vec![0u8; 48];
        msg[0..4].copy_from_slice(&0x13u32.to_le_bytes()); // COPY_SEND bits
        msg[4..8].copy_from_slice(&48u32.to_le_bytes());
        msg[8..12].copy_from_slice(&name.to_le_bytes());
        msg
    }

    /// Fires all armed timers whose deadline has been reached.
    pub fn mk_timer_poll(&mut self) {
        let now = self.absolute_time_ns();
        self.mk_timer_poll_at(now);
    }

    /// Fires all armed timers due at `now` (absolute Mach nanoseconds) and
    /// wakes any port receiver waiting on a timer expiry message.
    ///
    /// Guest-supplied `mk_timer_arm*` deadlines are Mach timebase ticks; the
    /// comparison uses [`MkTimer::deadline_ns`], their kernel-nanosecond
    /// conversion, because `now` is on the nanosecond clock.
    pub fn mk_timer_poll_at(&mut self, now: u64) {
        self.fire_mk_timers_at(now);
        self.scan_waits_at(now);
    }

    /// `mk_timer_create_trap` (-91): no arguments; returns a timer port name.
    pub(crate) fn handle_mk_timer_create(&mut self, state: &mut GuestState) {
        let name = self.ports.allocate_send_receive(PortKind::Timer);
        self.sync.timers.entries.insert(name, MkTimer::default());
        super::super::syscalls::return_mach(state, name as u64);
    }

    /// `mk_timer_destroy_trap` (-92): `(name)`.
    pub(crate) fn handle_mk_timer_destroy(&mut self, state: &mut GuestState) {
        let name = state.x[0] as u32;
        if !self.ports.is_valid(name) {
            super::super::syscalls::return_mach(state, KERN_INVALID_NAME);
            return;
        }
        if self.ports.kind(name) != Some(PortKind::Timer) {
            super::super::syscalls::return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        }
        self.sync.timers.entries.remove(&name);
        // Destroy the timer's receive right and name (consuming the matching
        // send right created with the timer rather than leaving a dead name).
        let _ = self.ports.destruct(name, 1, 0);
        super::super::syscalls::return_mach(state, KERN_SUCCESS);
    }

    fn mk_timer_validate(&self, name: u32) -> u64 {
        if !self.ports.is_valid(name) {
            return KERN_INVALID_NAME;
        }
        if self.ports.kind(name) != Some(PortKind::Timer) {
            return KERN_INVALID_ARGUMENT;
        }
        KERN_SUCCESS
    }

    /// Shared body of `mk_timer_arm_trap` (-93) and
    /// `mk_timer_arm_leeway_trap` (-95).
    fn mk_timer_arm_internal(
        &mut self,
        name: u32,
        flags: u64,
        expire_time: u64,
        leeway: u64,
    ) -> u64 {
        let kr = self.mk_timer_validate(name);
        if kr != KERN_SUCCESS {
            return kr;
        }
        self.mk_timer_poll();
        let now_ticks = self.absolute_time_ticks();
        let now_ns = self.absolute_time_ns();
        let deadline_ns = timebase::ticks_to_ns(expire_time);
        let immediate = expire_time <= now_ticks;
        let timer = self.sync.timers.entries.entry(name).or_default();
        timer.armed = true;
        timer.deadline = expire_time;
        // XNU enters the timer call immediately when the deadline is not in
        // the future. Clamp the ns view so a sub-tick rounding discrepancy at
        // a virtual-clock offset cannot defer an already-due timer.
        timer.deadline_ns = if immediate {
            deadline_ns.min(now_ns)
        } else {
            deadline_ns
        };
        timer.leeway = leeway;
        timer.flags = flags;
        // Immediate expiry is delivered by the poll below.
        if immediate {
            self.mk_timer_poll();
        }
        KERN_SUCCESS
    }

    /// `mk_timer_arm_trap` (-93): `(name, expire_time)`.
    pub(crate) fn handle_mk_timer_arm(&mut self, state: &mut GuestState) {
        let name = state.x[0] as u32;
        let expire_time = state.x[1];
        let kr = self.mk_timer_arm_internal(name, 0, expire_time, 0);
        super::super::syscalls::return_mach(state, kr);
    }

    /// `mk_timer_arm_leeway_trap` (-95):
    /// `(name, flags, expire_time, leeway)`.
    pub(crate) fn handle_mk_timer_arm_leeway(&mut self, state: &mut GuestState) {
        let name = state.x[0] as u32;
        let flags = state.x[1];
        let expire_time = state.x[2];
        let leeway = state.x[3];
        let kr = self.mk_timer_arm_internal(name, flags, expire_time, leeway);
        super::super::syscalls::return_mach(state, kr);
    }

    /// `mk_timer_cancel_trap` (-94): `(name, result_time*)`.
    pub(crate) fn handle_mk_timer_cancel(&mut self, state: &mut GuestState) {
        let name = state.x[0] as u32;
        let result_time = state.x[1];
        let kr = self.mk_timer_validate(name);
        if kr != KERN_SUCCESS {
            super::super::syscalls::return_mach(state, kr);
            return;
        }
        self.mk_timer_poll();
        // XNU returns the armed thread-call deadline in Mach absolute ticks.
        let armed_time = if let Some(timer) = self.sync.timers.entries.get_mut(&name) {
            if timer.armed {
                timer.armed = false;
                timer.deadline
            } else {
                0
            }
        } else {
            0
        };
        if result_time != 0 && !self.memory.write_u64(result_time, armed_time) {
            super::super::syscalls::return_mach(state, KERN_FAILURE);
            return;
        }
        super::super::syscalls::return_mach(state, KERN_SUCCESS);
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

    #[test]
    fn create_arm_cancel_destroy_and_poll() {
        let mut kernel = Kernel::new();
        let cell = kernel.memory.map_anon(0x4000, 0).unwrap();
        let st = call(&mut kernel, MACH_MK_TIMER_CREATE, &[]);
        let timer = st.x[0] as u32;
        assert!(kernel.ports.is_valid(timer));
        assert_eq!(kernel.ports.kind(timer), Some(PortKind::Timer));
        assert!(kernel.sync.timers.get(timer).is_some());

        // Arm in the future (Mach absolute-time ticks): not fired yet.
        let now_ns = kernel.absolute_time_ns();
        let now_ticks = kernel.absolute_time_ticks();
        let deadline_ticks = now_ticks + timebase::ns_to_ticks(10_000_000_000);
        let deadline_ns = timebase::ticks_to_ns(deadline_ticks);
        let st = call(&mut kernel, MACH_MK_TIMER_ARM, &[timer as u64, deadline_ticks]);
        assert_eq!(st.x[0], KERN_SUCCESS);
        let t = kernel.sync.timers.get(timer).unwrap();
        assert!(t.armed);
        assert_eq!(t.deadline, deadline_ticks);
        assert_eq!(t.deadline_ns, deadline_ns);
        kernel.mk_timer_poll_at(now_ns + 5_000_000_000);
        assert_eq!(kernel.ports.queued_messages(timer), 0);
        // Poll at the deadline fires the expiry message.
        kernel.mk_timer_poll_at(deadline_ns);
        assert!(!kernel.sync.timers.get(timer).unwrap().armed);
        assert_eq!(kernel.sync.timers.get(timer).unwrap().total_fires, 1);
        assert_eq!(kernel.ports.queued_messages(timer), 1);

        // Re-arm with past deadline: immediate expiry message.
        let st = call(&mut kernel, MACH_MK_TIMER_ARM, &[timer as u64, 1]);
        assert_eq!(st.x[0], KERN_SUCCESS);
        assert_eq!(kernel.ports.queued_messages(timer), 2);

        // Arm future, cancel writes the armed tick deadline and disarms.
        let deadline2_ticks = now_ticks + timebase::ns_to_ticks(20_000_000_000);
        call(&mut kernel, MACH_MK_TIMER_ARM, &[timer as u64, deadline2_ticks]);
        let st = call(&mut kernel, MACH_MK_TIMER_CANCEL, &[timer as u64, cell]);
        assert_eq!(st.x[0], KERN_SUCCESS);
        assert_eq!(kernel.memory.read_u64(cell).unwrap(), deadline2_ticks);
        assert!(!kernel.sync.timers.get(timer).unwrap().armed);
        // Second cancel reports armed_time 0.
        let st = call(&mut kernel, MACH_MK_TIMER_CANCEL, &[timer as u64, cell]);
        assert_eq!(st.x[0], KERN_SUCCESS);
        assert_eq!(kernel.memory.read_u64(cell).unwrap(), 0);

        // arm_leeway argument order: (name, flags, expire, leeway).
        let deadline3_ticks = now_ticks + timebase::ns_to_ticks(30_000_000_000);
        let st = call(
            &mut kernel,
            MACH_MK_TIMER_ARM_LEEWAY,
            &[timer as u64, 1, deadline3_ticks, 1234],
        );
        assert_eq!(st.x[0], KERN_SUCCESS);
        let t = kernel.sync.timers.get(timer).unwrap();
        assert_eq!(t.flags, 1);
        assert_eq!(t.deadline, deadline3_ticks);
        assert_eq!(t.deadline_ns, timebase::ticks_to_ns(deadline3_ticks));
        assert_eq!(t.leeway, 1234);

        // Destroy removes the timer and port.
        let st = call(&mut kernel, MACH_MK_TIMER_DESTROY, &[timer as u64]);
        assert_eq!(st.x[0], KERN_SUCCESS);
        assert!(kernel.sync.timers.get(timer).is_none());
        assert!(!kernel.ports.is_valid(timer));
        // Operations on the destroyed name fail.
        let st = call(&mut kernel, MACH_MK_TIMER_ARM, &[timer as u64, 1]);
        assert_eq!(st.x[0], KERN_INVALID_NAME);

        // Non-timer port -> KERN_INVALID_ARGUMENT.
        let generic = kernel.ports.allocate_send_right(PortKind::Generic);
        let st = call(&mut kernel, MACH_MK_TIMER_ARM, &[generic as u64, 1]);
        assert_eq!(st.x[0], KERN_INVALID_ARGUMENT);
    }

    #[test]
    fn tick_deadline_is_converted_not_compared_as_nanoseconds() {
        let mut kernel = Kernel::new();
        let st = call(&mut kernel, MACH_MK_TIMER_CREATE, &[]);
        let timer = st.x[0] as u32;

        let now_ticks = kernel.absolute_time_ticks();
        let deadline_ticks = now_ticks + timebase::ns_to_ticks(1_000_000); // 1 ms of ticks
        let deadline_ns = timebase::ticks_to_ns(deadline_ticks);
        // A tick count is numerically ~42x smaller than its ns equivalent;
        // the old ns comparison treated this future deadline as long past.
        assert!(deadline_ticks < kernel.absolute_time_ns());

        let st = call(&mut kernel, MACH_MK_TIMER_ARM, &[timer as u64, deadline_ticks]);
        assert_eq!(st.x[0], KERN_SUCCESS);
        let t = kernel.sync.timers.get(timer).unwrap();
        assert!(t.armed);
        assert_eq!(kernel.ports.queued_messages(timer), 0);
        assert_eq!(t.deadline, deadline_ticks);
        assert_eq!(t.deadline_ns, deadline_ns);

        kernel.mk_timer_poll_at(deadline_ns.saturating_sub(1));
        assert_eq!(kernel.ports.queued_messages(timer), 0);
        kernel.mk_timer_poll_at(deadline_ns);
        assert_eq!(kernel.ports.queued_messages(timer), 1);
        assert_eq!(kernel.sync.timers.get(timer).unwrap().total_fires, 1);
    }
}
