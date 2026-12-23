//! Thread/pthread-related syscalls and traps.
//!
//! M2 runs the guest on a single thread, so these handlers maintain the
//! main-thread state in [`crate::ThreadState`]. Creating and destroying
//! threads (`bsdthread_create` 360 / `bsdthread_terminate` 361) is a separate
//! milestone and currently returns `ENOSYS` from the BSD table.

use macsandbox_arch::GuestState;

use super::{return_mach, return_value};
use crate::abi::*;
use crate::{Kernel, SyscallOutcome};

impl Kernel {
    /// Platform trap: `x16 == 0x80000000`, code in `x3`.
    ///
    /// * code 2: `cthread_self = x0` (`_thread_set_tsd_base`)
    /// * code 3: `x0 = cthread_self`
    /// * anything else (including the removed cache-flush codes 0/1): no-op.
    ///
    /// There is no carry-flag convention for this trap.
    pub(crate) fn handle_platform_trap(&mut self, state: &mut GuestState) -> SyscallOutcome {
        self.platform_trap_count = self.platform_trap_count.saturating_add(1);
        let code = state.x[3];
        if self.trace {
            eprintln!(
                "[syscall] platform code={code} x0={:#x} x1={:#x} x2={:#x} pc={:#x}",
                state.x[0], state.x[1], state.x[2], state.pc
            );
        }
        match code {
            PLATFORM_SYSCALL_SET_CTHREAD => {
                self.thread.cthread_self = state.x[0];
                self.threads.set_current_tsd_base(state.x[0]);
            }
            PLATFORM_SYSCALL_GET_CTHREAD => {
                state.x[0] = self.threads.current().cthread_self;
                self.thread.cthread_self = state.x[0];
            }
            _ => {}
        }
        if self.trace {
            eprintln!("[syscall] platform code={code} -> x0={:#x}", state.x[0]);
        }
        SyscallOutcome::Continue
    }

    /// `bsdthread_register(366)`: called by libpthread at initialization with
    /// the thread entry points, offsets, and stack hint. Delegates to the
    /// registration parser in `thread_syscalls.rs`.
    pub(crate) fn sys_bsdthread_register(&mut self, state: &mut GuestState) {
        self.handle_bsdthread_register(state);
    }

    /// `bsdthread_ctl(478)`: QoS override / `SET_SELF` control. Accepted as a
    /// no-op success on the single-threaded kernel.
    pub(crate) fn sys_bsdthread_ctl(&mut self, state: &mut GuestState) {
        let _ = (state.x[0], state.x[1], state.x[2], state.x[3]);
        return_value(state, 0);
    }

    /// `thread_selfid(372)`: stable 64-bit id of the current thread.
    pub(crate) fn sys_thread_selfid(&mut self, state: &mut GuestState) {
        return_value(state, self.threads.current_tid());
    }

    /// `thread_selfusage(482)`: CPU time consumed by this thread in timebase
    /// ticks. The kernel clock is nanosecond based (timebase {1,1}), so the
    /// value is synthetic CPU time in nanoseconds; it is always non-zero
    /// because WebKit asserts on a zero result.
    pub(crate) fn sys_thread_selfusage(&mut self, state: &mut GuestState) {
        return_value(state, self.absolute_time_ns());
    }

    /// `swtch_pri` (-59), `swtch` (-60), `thread_switch` (-61): yielding is an
    /// immediate no-op success while single-threaded. `swtch`/`swtch_pri`
    /// return boolean false ("did not switch"); `thread_switch` returns
    /// `KERN_SUCCESS`.
    pub(crate) fn handle_mach_yield(&mut self, state: &mut GuestState) {
        return_mach(state, 0);
    }

    /// `pfz_exit` (-58): leaving a commpage preemption-free zone is a no-op.
    pub(crate) fn handle_pfz_exit(&mut self, state: &mut GuestState) {
        return_mach(state, KERN_SUCCESS);
    }
}
