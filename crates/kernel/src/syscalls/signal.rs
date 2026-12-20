//! Signal state syscalls.
//!
//! Handlers, masks, pending bits, and the alternate stack are kept in
//! [`crate::SignalState`]. Delivery (signal frames, `sigtramp`, `sigreturn`
//! 184) is not implemented yet, so synchronous faults are reported by the
//! runtime and `__pthread_kill`/`kill` only mark signals pending.
//!
//! Layouts on arm64 (XNU `bsd/sys/signal.h`):
//! * `struct __sigaction` (input to 46): 24 bytes —
//!   `handler: u64 @0, trampoline: u64 @8, mask: u32 @16, flags: u32 @20`.
//! * `struct sigaction` (output of 46): 16 bytes —
//!   `handler: u64 @0, mask: u32 @8, flags: u32 @12`.
//! * `struct sigaltstack`: 24 bytes —
//!   `ss_sp: u64 @0, ss_size: u64 @8, ss_flags: i32 @16` (+4 padding).

use macsandbox_arch::GuestState;

use super::{return_error, return_value, write_bytes, write_u32};
use crate::Kernel;
use crate::abi::*;
use crate::signals::SigAction;

impl Kernel {
    /// `sigaction(46)`: `(int signum, struct __sigaction *nsa,
    /// struct sigaction *osa)`. XNU validates and copies out `osa` before
    /// installing `nsa`.
    pub(crate) fn sys_sigaction(&mut self, state: &mut GuestState) {
        let signum = state.x[0] as i32;
        let nsa = state.x[1];
        let osa = state.x[2];

        if signum <= 0
            || signum >= NSIG as i32
            || signum == SIGKILL as i32
            || signum == SIGSTOP as i32
        {
            return_error(state, EINVAL);
            return;
        }
        let idx = signum as usize;

        let new_action = if nsa != 0 {
            let Some(bytes) = self.memory.read_bytes(nsa, 24) else {
                return_error(state, EFAULT);
                return;
            };
            let handler = u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes"));
            let tramp = u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes"));
            let mask = u32::from_le_bytes(bytes[16..20].try_into().expect("4 bytes"));
            let flags = u32::from_le_bytes(bytes[20..24].try_into().expect("4 bytes"));
            Some(SigAction {
                handler,
                tramp,
                mask: mask & !SIG_CANTMASK,
                flags: flags & SA_USERSPACE_MASK,
            })
        } else {
            None
        };

        if osa != 0 {
            let old = self.signals.actions[idx];
            let mut out = [0u8; 16];
            out[0..8].copy_from_slice(&old.handler.to_le_bytes());
            out[8..12].copy_from_slice(&old.mask.to_le_bytes());
            out[12..16].copy_from_slice(&old.flags.to_le_bytes());
            if !write_bytes(self, osa, &out) {
                return_error(state, EFAULT);
                return;
            }
        }

        if let Some(action) = new_action {
            self.signals.actions[idx] = action;
        }
        return_value(state, 0);
    }

    /// Shared body of `sigprocmask(48)` and `__pthread_sigmask(329)`.
    ///
    /// With `set == NULL` the call only reports the old mask and `how` is not
    /// validated (matching XNU). `SIGKILL`/`SIGSTOP` can never be blocked.
    fn do_sigmask(&mut self, state: &mut GuestState) {
        let how = state.x[0];
        let set_ptr = state.x[1];
        let oset_ptr = state.x[2];
        let old = self.signals.mask;

        if set_ptr != 0 {
            let nset = match self.memory.read_bytes(set_ptr, 4) {
                Some(b) => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                None => {
                    return_error(state, EFAULT);
                    return;
                }
            };
            match how {
                SIG_BLOCK => self.signals.mask |= nset & !SIG_CANTMASK,
                SIG_UNBLOCK => self.signals.mask &= !nset,
                SIG_SETMASK => self.signals.mask = nset & !SIG_CANTMASK,
                _ => {
                    return_error(state, EINVAL);
                    return;
                }
            }
        }

        if oset_ptr != 0 && !write_u32(self, oset_ptr, old) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    /// `sigprocmask(48)`: `(int how, sigset_t *mask, sigset_t *omask)`.
    pub(crate) fn sys_sigprocmask(&mut self, state: &mut GuestState) {
        self.do_sigmask(state);
    }

    /// `__pthread_sigmask(329)`: same layout/behavior as `sigprocmask` on our
    /// single-threaded process.
    pub(crate) fn sys_pthread_sigmask(&mut self, state: &mut GuestState) {
        self.do_sigmask(state);
    }

    /// `sigpending(52)`: `(sigset_t *osv)` receives the pending mask.
    pub(crate) fn sys_sigpending(&mut self, state: &mut GuestState) {
        let osv = state.x[0];
        if osv != 0 && !write_u32(self, osv, self.signals.pending) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    /// `sigaltstack(53)`: `(struct sigaltstack *nss, struct sigaltstack *oss)`.
    pub(crate) fn sys_sigaltstack(&mut self, state: &mut GuestState) {
        let nss = state.x[0];
        let oss = state.x[1];

        if oss != 0 {
            let current = self.signals.altstack;
            let mut flags = current.ss_flags;
            if self.signals.on_altstack {
                flags |= SS_ONSTACK;
            }
            let mut out = [0u8; 24];
            out[0..8].copy_from_slice(&current.ss_sp.to_le_bytes());
            out[8..16].copy_from_slice(&current.ss_size.to_le_bytes());
            out[16..20].copy_from_slice(&flags.to_le_bytes());
            if !write_bytes(self, oss, &out) {
                return_error(state, EFAULT);
                return;
            }
        }
        if nss == 0 {
            return_value(state, 0);
            return;
        }

        let Some(bytes) = self.memory.read_bytes(nss, 24) else {
            return_error(state, EFAULT);
            return;
        };
        let ss_sp = u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes"));
        let ss_size = u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes"));
        let ss_flags = i32::from_le_bytes(bytes[16..20].try_into().expect("4 bytes"));

        if ss_flags & !SS_DISABLE != 0 {
            return_error(state, EINVAL);
            return;
        }
        if ss_flags & SS_DISABLE != 0 {
            if self.signals.on_altstack {
                return_error(state, EINVAL);
                return;
            }
            // Disabling only sets the flag (XNU keeps the recorded sp/size).
            self.signals.altstack.ss_flags = SS_DISABLE;
            return_value(state, 0);
            return;
        }
        if self.signals.on_altstack {
            return_error(state, EPERM);
            return;
        }
        if ss_size < SIGALTSTACK_MIN_SIZE {
            return_error(state, ENOMEM);
            return;
        }
        self.signals.altstack.ss_sp = ss_sp;
        self.signals.altstack.ss_size = ss_size;
        self.signals.altstack.ss_flags = 0;
        return_value(state, 0);
    }

    /// `__pthread_kill(328)`: `(int thread_port, int sig)`. Delivery does not
    /// exist yet, so a signal to the current thread is recorded as pending.
    pub(crate) fn sys_pthread_kill(&mut self, state: &mut GuestState) {
        let port = state.x[0] as u32;
        let sig = state.x[1] as i32;
        if !(0..NSIG as i32).contains(&sig) {
            return_error(state, EINVAL);
            return;
        }
        if port == MACH_PORT_NULL || !self.ports.is_valid(port) {
            return_error(state, ESRCH);
            return;
        }
        if sig != 0 {
            self.signals.mark_pending(sig as u32);
        }
        return_value(state, 0);
    }

    /// `kill(37)`: `(int pid, int signum, int posix)`. Only the sandbox
    /// process (or pid 0 / -1) exists; signals are recorded as pending.
    pub(crate) fn sys_kill(&mut self, state: &mut GuestState) {
        let pid = state.x[0] as i32;
        let sig = state.x[1] as i32;
        if !(0..NSIG as i32).contains(&sig) {
            return_error(state, EINVAL);
            return;
        }
        let targets_self = pid == 0 || pid == self.pid || pid == -1;
        if !targets_self {
            return_error(state, ESRCH);
            return;
        }
        if sig != 0 {
            self.signals.mark_pending(sig as u32);
        }
        return_value(state, 0);
    }
}
