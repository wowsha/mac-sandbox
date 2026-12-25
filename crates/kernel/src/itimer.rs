//! POSIX interval timers: `setitimer(83)` / `getitimer(86)`.
//!
//! Supports `ITIMER_REAL` (SIGALRM), `ITIMER_VIRTUAL` (SIGVTALRM) and
//! `ITIMER_PROF` (SIGPROF). The sandbox has a single monotonic clock, so all
//! three timers count against it; expired timers post the corresponding
//! signal to the process and re-arm by `it_interval` or disarm when the
//! interval is zero. Expiry is checked at syscall entry (and before blocking
//! waits are armed) so a process polling with any syscall observes it.

use macsandbox_arch::GuestState;

use crate::Kernel;
use crate::abi::*;
use crate::signals::{SIGALRM, SIGPROF, SIGVTALRM, SigInfo};
use crate::syscalls::{return_error, return_value};

const ITIMER_COUNT: usize = 3;
const ITIMERVAL_SIZE: usize = 32;
const NSEC_PER_SEC: u64 = 1_000_000_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Itimer {
    pub interval_ns: u64,
    pub deadline_ns: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ItimerState {
    timers: [Itimer; ITIMER_COUNT],
}

impl ItimerState {
    /// Earliest deadline among armed timers.
    pub fn next_deadline_ns(&self) -> Option<u64> {
        self.timers.iter().filter_map(|t| t.deadline_ns).min()
    }

    /// Advances expired timers to `now_ns`, posting their signals. Returns
    /// true when at least one signal was posted.
    pub fn advance(&mut self, now_ns: u64, signals: &mut crate::signals::SignalState) -> bool {
        let mut posted = false;
        for (idx, timer) in self.timers.iter_mut().enumerate() {
            let Some(deadline) = timer.deadline_ns else {
                continue;
            };
            if now_ns < deadline {
                continue;
            }
            let sig = match idx {
                0 => SIGALRM,
                1 => SIGVTALRM,
                _ => SIGPROF,
            };
            signals.post_process(sig, SigInfo::for_signal(sig));
            posted = true;
            let elapsed = now_ns.saturating_sub(deadline);
            timer.deadline_ns = elapsed.checked_div(timer.interval_ns).map(|steps| {
                deadline.saturating_add(steps.saturating_add(1).saturating_mul(timer.interval_ns))
            });
        }
        posted
    }

    fn read_itimerval(&self, idx: usize, now_ns: u64) -> (u64, u64) {
        let timer = self.timers[idx];
        let remaining = timer
            .deadline_ns
            .map(|d| d.saturating_sub(now_ns))
            .unwrap_or(0);
        (timer.interval_ns, remaining)
    }

    fn arm(&mut self, idx: usize, interval_ns: u64, value_ns: u64, now_ns: u64) {
        let timer = &mut self.timers[idx];
        timer.interval_ns = interval_ns;
        timer.deadline_ns = (value_ns != 0).then(|| now_ns.saturating_add(value_ns));
    }
}

fn decode_timeval(buf: &[u8], off: usize) -> Result<u64, u64> {
    let sec = i64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
    let usec = i32::from_le_bytes(buf[off + 8..off + 12].try_into().unwrap());
    if sec < 0 || !(0..1_000_000).contains(&usec) {
        return Err(EINVAL);
    }
    Ok((sec as u64)
        .saturating_mul(NSEC_PER_SEC)
        .saturating_add((usec as u64) * 1000))
}

fn encode_timeval(ns: u64, out: &mut [u8], off: usize) {
    let sec = (ns / NSEC_PER_SEC) as i64;
    let usec = ((ns % NSEC_PER_SEC) / 1000) as i32;
    out[off..off + 8].copy_from_slice(&sec.to_le_bytes());
    out[off + 8..off + 12].copy_from_slice(&usec.to_le_bytes());
    out[off + 12..off + 16].fill(0);
}

fn encode_itimerval(interval_ns: u64, value_ns: u64) -> [u8; ITIMERVAL_SIZE] {
    let mut out = [0u8; ITIMERVAL_SIZE];
    encode_timeval(interval_ns, &mut out, 0);
    encode_timeval(value_ns, &mut out, 16);
    out
}

impl Kernel {
    /// Advances expired interval timers. Called at syscall entry and when a
    /// blocked wait resumes. Returns true when a signal was posted.
    pub(crate) fn check_itimers(&mut self) -> bool {
        let now = self.absolute_time_ns();
        self.itimers.advance(now, &mut self.signals)
    }

    /// Dispatches `setitimer`/`getitimer`; returns `None` for other syscalls.
    pub(crate) fn dispatch_itimer(
        &mut self,
        number: u16,
        state: &mut GuestState,
    ) -> Option<crate::SyscallOutcome> {
        match number {
            SYS_SETITIMER => {
                self.sys_setitimer(state);
                Some(crate::SyscallOutcome::Continue)
            }
            SYS_GETITIMER => {
                self.sys_getitimer(state);
                Some(crate::SyscallOutcome::Continue)
            }
            _ => None,
        }
    }

    /// `setitimer(int which, const struct itimerval *new, struct itimerval *old)`.
    fn sys_setitimer(&mut self, state: &mut GuestState) {
        let which = state.x[0] as i32;
        let new_ptr = state.x[1];
        let old_ptr = state.x[2];
        if !(0..ITIMER_COUNT as i32).contains(&which) {
            return_error(state, EINVAL);
            return;
        }
        if new_ptr == 0 {
            return_error(state, EFAULT);
            return;
        }
        let Some(bytes) = self.memory.read_bytes(new_ptr, ITIMERVAL_SIZE) else {
            return_error(state, EFAULT);
            return;
        };
        let interval_ns = match decode_timeval(bytes, 0) {
            Ok(v) => v,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let value_ns = match decode_timeval(bytes, 16) {
            Ok(v) => v,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let now = self.absolute_time_ns();
        self.check_itimers();
        let idx = which as usize;
        let old = self.itimers.read_itimerval(idx, now);
        if old_ptr != 0 {
            let out = encode_itimerval(old.0, old.1);
            if !self.memory.write_bytes(old_ptr, &out) {
                return_error(state, EFAULT);
                return;
            }
        }
        self.itimers.arm(idx, interval_ns, value_ns, now);
        return_value(state, 0);
    }

    /// `getitimer(int which, struct itimerval *cur)`.
    fn sys_getitimer(&mut self, state: &mut GuestState) {
        let which = state.x[0] as i32;
        let cur_ptr = state.x[1];
        if !(0..ITIMER_COUNT as i32).contains(&which) {
            return_error(state, EINVAL);
            return;
        }
        if cur_ptr == 0 {
            return_error(state, EFAULT);
            return;
        }
        let now = self.absolute_time_ns();
        self.itimers.advance(now, &mut self.signals);
        let (interval_ns, value_ns) = self.itimers.read_itimerval(which as usize, now);
        let out = encode_itimerval(interval_ns, value_ns);
        if !self.memory.write_bytes(cur_ptr, &out) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }
}
