//! Time-related traps and syscalls.
//!
//! # Clock model
//!
//! The sandbox has one monotonic 24 MHz timebase clock (one tick = `125 / 3`
//! ns), offset by a synthetic one-second uptime base (`24_000_000` ticks) so
//! timestamps are never zero. `mach_absolute_time` (`x16 = -3`),
//! `mach_continuous_time` (`x16 = -4`) and the `mach_absolute_time`
//! out-parameter of `gettimeofday` (116) all return **timebase ticks** from
//! this clock. `mach_timebase_info_trap` (-89) reports
//! `{ numer = 125, denom = 3 }`, matching Apple Silicon's 24 MHz counter
//! (`hw.tbfrequency = 24_000_000`). There is no suspend state in the sandbox,
//! so absolute and continuous time are identical.
//!
//! Wall time for `gettimeofday` is the host's wall clock at kernel creation
//! plus elapsed time from the same monotonic clock.

use std::time::Duration;

use macsandbox_arch::GuestState;

use super::{TrapKind, return_error, return_mach, return_value, write_bytes};
use crate::abi::*;
use crate::timebase;
use crate::wait::{WaitContext, WaitKind};
use crate::{Kernel, SyscallOutcome};

/// Upper bound for a single `mach_wait_until` sleep while the kernel is still
/// single-threaded and has no timer wheel: a far-future deadline returns
/// `KERN_SUCCESS` early (callers re-check their deadline) instead of hanging
/// the sandbox for a long time.
const MAX_MACH_WAIT: Duration = Duration::from_millis(100);

impl Kernel {
    /// Special traps `x16 = -3` (`mach_absolute_time`) and `-4`
    /// (`mach_continuous_time`): timebase ticks in `x0`, no carry convention.
    pub(crate) fn handle_special_time(
        &mut self,
        state: &mut GuestState,
        absolute: bool,
    ) -> SyscallOutcome {
        let name = if absolute {
            "mach_absolute_time"
        } else {
            "mach_continuous_time"
        };
        let number = if absolute {
            MACH_ARM_TRAP_ABSTIME as i64
        } else {
            MACH_ARM_TRAP_CONTTIME as i64
        };
        if self.trace {
            self.trace_entry(TrapKind::Time, name, number, state);
        }
        let now = if absolute {
            self.absolute_time_ticks()
        } else {
            self.continuous_time_ticks()
        };
        state.x[0] = now;
        if self.trace {
            eprintln!("[syscall] time {name}() -> {now:#x} ({now} ticks)");
        }
        SyscallOutcome::Continue
    }

    /// `gettimeofday(116)`: `(struct timeval *tp, struct timezone *tzp,
    /// uint64_t *mach_absolute_time)`.
    ///
    /// The third argument is arm64-specific and receives the same timebase
    /// ticks as `mach_absolute_time()`. Like XNU's arm64 path, `tv_sec` is
    /// truncated through `uint32_t` to stay consistent with the commpage fast
    /// path.
    pub(crate) fn sys_gettimeofday(&mut self, state: &mut GuestState) {
        let tp = state.x[0];
        let tzp = state.x[1];
        let mat = state.x[2];

        let (secs, usecs, mach_ticks) = self.clock_snapshot();

        if tp != 0 {
            let mut tv = [0u8; 16];
            tv[0..8].copy_from_slice(&((secs as u32) as u64).to_le_bytes());
            tv[8..12].copy_from_slice(&usecs.to_le_bytes());
            if !write_bytes(self, tp, &tv) {
                return_error(state, EFAULT);
                return;
            }
        }
        if tzp != 0 {
            // struct timezone { int tz_minuteswest; int tz_dsttime; } — UTC.
            let tz = [0u8; 8];
            if !write_bytes(self, tzp, &tz) {
                return_error(state, EFAULT);
                return;
            }
        }
        if mat != 0 && !self.memory.write_u64(mat, mach_ticks) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    /// `mach_timebase_info_trap` (-89): writes `{ numer = 125, denom = 3 }`.
    pub(crate) fn handle_mach_timebase_info(&mut self, state: &mut GuestState) {
        let out_ptr = state.x[0];
        let mut info = [0u8; 8];
        info[0..4].copy_from_slice(&timebase::TIMEBASE_NUMER.to_le_bytes()); // numer
        info[4..8].copy_from_slice(&timebase::TIMEBASE_DENOM.to_le_bytes()); // denom
        let kr = if write_bytes(self, out_ptr, &info) {
            KERN_SUCCESS
        } else {
            KERN_INVALID_ADDRESS
        };
        return_mach(state, kr);
    }

    /// `mach_wait_until_trap` (-90): sleep until the absolute-time deadline
    /// (timebase ticks), capped at [`MAX_MACH_WAIT`] per call.
    ///
    /// The remaining ticks are converted to nanoseconds with
    /// [`timebase::ticks_to_ns`] (truncating toward zero).
    pub(crate) fn handle_mach_wait_until(&mut self, state: &mut GuestState) {
        let deadline = state.x[0];
        let now = self.absolute_time_ticks();
        if deadline > now {
            let remaining = deadline - now;
            let remaining_ns = timebase::ticks_to_ns(remaining);
            if self.blocking_enabled {
                let now_ns = self.absolute_time_ns();
                let deadline_ns = now_ns.saturating_add(remaining_ns);
                if self.request_block(
                    WaitKind::MachWaitUntil,
                    Some(deadline_ns),
                    WaitContext::MachWaitUntil,
                ) {
                    return_mach(state, KERN_SUCCESS);
                    return;
                }
            }
            let sleep_ns = remaining_ns.min(MAX_MACH_WAIT.as_nanos() as u64);
            std::thread::sleep(Duration::from_nanos(sleep_ns));
        }
        return_mach(state, KERN_SUCCESS);
    }
}
