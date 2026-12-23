//! Signal syscalls and signal-delivery hooks (spec §5).
//!
//! # Syscalls
//!
//! | number | call | notes |
//! |---|---|---|
//! | 37 | `kill(pid, sig, posix)` | self/process-group/broadcast on the single-process model; `cansignal`-style permission errors; `sig == 0` existence check |
//! | 46 | `sigaction(sig, nsa, osa)` | `__sigaction` in (24 bytes), `sigaction` out (16 bytes); `SIGKILL`/`SIGSTOP` → `EINVAL` |
//! | 48 | `sigprocmask(how, set, oset)` | process-wide mask (mirrored to the thread) |
//! | 52 | `sigpending(osv)` | union of pending bits |
//! | 53 | `sigaltstack(nss, oss)` | 24-byte struct, min 8 KiB, `SS_ONSTACK`/`SS_DISABLE` |
//! | 111 / 410 | `sigsuspend(mask)` | mask by value; non-blocking: returns `EINTR`; frame restores pre-suspend mask |
//! | 184 | `sigreturn(uctx, infostyle, token)` | restores GPRs/SP/PC/NZCV/mask; `UC_SET_ALT_STACK`/`UC_RESET_ALT_STACK` |
//! | 328 | `__pthread_kill(thread_port, sig)` | thread-directed; bad port `ESRCH` |
//! | 329 | `__pthread_sigmask(how, set, oset)` | thread mask only |
//! | 330 / 422 | `__sigwait(set, sig)` | non-blocking: consumes a pending member of `set` or returns `EAGAIN` |
//! | 331 | `__disable_threadsignal(value)` | suppresses delivery and makes `__pthread_kill` return `ESRCH` |
//!
//! Darwin has no `raise`, `killpg`, `sigwait`, `sigtimedwait`, `sigqueue` or
//! `sigqueueinfo` syscalls: libSystem implements `raise`/`killpg` as `kill`
//! variants and `sigwait` through `__sigwait` (330). Negative `kill` pids are
//! process groups here so `killpg` works through the wrapper.
//!
//! # Delivery hook
//!
//! The runtime calls [`Kernel::deliver_pending_signal`] (or
//! [`Kernel::deliver_pending_signal_with_fp`] when it can export FP/SIMD
//! state) after every syscall and after translating a guest fault, before
//! resuming guest code. `SignalOutcome::Handler` has already updated the
//! `GuestState` (PC/SP/x0-x5/NZCV) and written the 976-byte Darwin frame to
//! guest memory; `Terminate`/`Stop`/`Continue` tell the runtime what to do.
//!
//! After `sigreturn`, drain [`Kernel::take_sigreturn_neon`] and write the
//! returned FP/SIMD state back into the JIT. `sigreturn` itself restores
//! x0-x30, SP, PC and NZCV in `GuestState`.

use macsandbox_arch::GuestState;

use super::{return_error, return_value, write_bytes, write_u32};
use crate::Kernel;
use crate::abi::{
    EAGAIN, EFAULT, EINTR, EINVAL, ENOMEM, EPERM, EPIPE, ESRCH, NSIG, SIG_CANTMASK,
    SIGALTSTACK_MIN_SIZE, SS_DISABLE, sigmask,
};
use crate::process::ProcessState;
use crate::signals::frame;
use crate::wait::{WaitContext, WaitKind};
use crate::signals::{
    DefaultAction, NeonState, SIGKILL, SIGPIPE, SIGSTOP, SIGXFSZ, SigAction, SigInfo, SignalCred,
    SignalDeliveryInfo, SignalOutcome, UC_RESET_ALT_STACK, UC_SET_ALT_STACK, default_action,
    signal_exit_code,
};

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
            Some(SigAction::sanitized(handler, tramp, mask, flags))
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
            // Validated above, so set_action cannot fail here.
            let _ = self.signals.set_action(idx as u32, action);
        }
        return_value(state, 0);
    }

    /// Shared body of `sigprocmask(48)` and `__pthread_sigmask(329)`.
    ///
    /// With `set == NULL` the call only reports the old mask and `how` is not
    /// validated (matching XNU). `SIGKILL`/`SIGSTOP` can never be blocked.
    /// `sigprocmask` also mirrors the new mask into `process_mask`.
    fn do_sigmask(&mut self, state: &mut GuestState, process_wide: bool) {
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
            if let Err(errno) = self.signals.apply_sigmask(how, nset, process_wide) {
                return_error(state, errno);
                return;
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
        self.do_sigmask(state, true);
    }

    /// `__pthread_sigmask(329)`: `(int how, sigset_t *set, sigset_t *oset)`.
    pub(crate) fn sys_pthread_sigmask(&mut self, state: &mut GuestState) {
        self.do_sigmask(state, false);
    }

    /// `sigpending(52)`: `(sigset_t *osv)` receives the pending mask.
    pub(crate) fn sys_sigpending(&mut self, state: &mut GuestState) {
        let osv = state.x[0];
        let pending = self.signals.effective_pending();
        if osv != 0 && !write_u32(self, osv, pending) {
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
                flags |= crate::abi::SS_ONSTACK;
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

    /// `__pthread_kill(328)`: `(int thread_port, int sig)`. A thread-directed
    /// signal; `sig == 0` only validates the port.
    pub(crate) fn sys_pthread_kill(&mut self, state: &mut GuestState) {
        let port = state.x[0] as u32;
        let sig = state.x[1] as i32;

        if port == 0 || !self.ports.is_valid(port) {
            return_error(state, ESRCH);
            return;
        }
        let Some(target_tid) = self.thread_id_for_port(port) else {
            return_error(state, ESRCH);
            return;
        };
        if (sig as u32) >= NSIG as u32 {
            return_error(state, EINVAL);
            return;
        }
        let current_tid = self.threads.current_tid();
        let target_no_sigmask = if target_tid == current_tid {
            self.signals.no_sigmask
        } else {
            self.threads
                .record(target_tid)
                .is_some_and(|rec| rec.no_sigmask)
        };
        if target_no_sigmask {
            return_error(state, ESRCH);
            return;
        }
        if sig != 0 {
            let sig = sig as u32;
            if target_tid == current_tid || target_tid == self.thread.thread_id {
                self.signals
                    .post_thread(sig, SigInfo::user(sig, self.pid, self.uid));
            } else if self.threads.record(target_tid).is_some() {
                // Thread-directed signal to a non-current guest thread:
                // queue it on the thread record and let the wait scan wake it.
                let action = self.signals.action(sig);
                let ignored = sig != crate::signals::SIGCONT
                    && (action.handler == crate::abi::SIG_IGN
                        || (action.handler == crate::abi::SIG_DFL
                            && crate::signals::default_action(sig)
                                == crate::signals::DefaultAction::Ignore));
                if !ignored {
                    let info = SigInfo::user(sig, self.pid, self.uid);
                    if let Some(rec) = self.threads.record_mut(target_tid) {
                        rec.pending_signals |= sigmask(sig);
                        rec.pending_infos.insert(sig, info);
                    }
                }
            }
            self.kqueue_notify_signal(sig);
        }
        return_value(state, 0);
    }

    /// `kill(37)`: `(int pid, int signum, int posix)`.
    ///
    /// Targets are resolved against the local process table first and then
    /// against process records published by other host workers. `pid > 0`
    /// selects one process (zombies report success, missing pids `ESRCH`),
    /// `pid == 0` selects the caller's process group, `pid == -1` broadcasts
    /// (excluding pid 1), and `pid < -1` selects process group `-pid`.
    /// `cansignal` permissions apply per target; pid 1 cannot be signalled
    /// from another process even by root. Local non-running target records
    /// update immediately; remote targets are routed through the supervisor
    /// broker via [`Kernel::notify_host_remote_signal`].
    pub(crate) fn sys_kill(&mut self, state: &mut GuestState) {
        let pid = state.x[0] as i32;
        let sig = state.x[1] as i32;
        let posix = state.x[2] as i32 != 0;
        if (sig as u32) >= NSIG as u32 {
            return_error(state, EINVAL);
            return;
        }
        self.sync_current_process();
        let signal = sig as u32;
        let sender_pid = self.pid;
        let sender_uid = self.uid;
        let sender_cred = SignalCred {
            pid: self.pid,
            uid: self.uid,
            euid: self.euid,
            svuid: self.svuid,
            sid: self.sid,
        };
        let published = self
            .process_host
            .as_ref()
            .map(|host| host.published_processes())
            .unwrap_or_default();
        let local_pids: std::collections::BTreeSet<i32> =
            self.processes.records().map(|r| r.pid).collect();
        let not_found = |posix: bool| if posix { EPERM } else { ESRCH };

        let mut local_targets: Vec<i32> = Vec::new();
        let mut remote_targets: Vec<i32> = Vec::new();

        if pid > 0 {
            if pid == sender_pid {
                local_targets.push(pid);
            } else if let Some(rec) = self.processes.get(pid) {
                if rec.state == ProcessState::Zombie {
                    // POSIX: signalling a zombie succeeds.
                    return_value(state, 0);
                    return;
                }
                if !crate::signals::can_signal(&sender_cred, &rec.signal_cred(), signal) {
                    return_error(state, EPERM);
                    return;
                }
                local_targets.push(pid);
            } else if let Some(rec) = published.iter().find(|r| r.pid == pid) {
                if rec.state == ProcessState::Zombie {
                    return_value(state, 0);
                    return;
                }
                if !crate::signals::can_signal(&sender_cred, &rec.signal_cred(), signal) {
                    return_error(state, EPERM);
                    return;
                }
                if signal == 0 {
                    return_value(state, 0);
                    return;
                }
                match self.notify_host_remote_signal(pid, signal, sender_cred, false) {
                    Ok(()) => return_value(state, 0),
                    Err(e) => return_error(state, e),
                }
                return;
            } else {
                return_error(state, ESRCH);
                return;
            }
        } else if pid == 0 || pid < -1 {
            let pgid = if pid == 0 {
                self.pgid
            } else {
                pid.unsigned_abs() as i32
            };
            if pid < -1
                && !self.processes.records().any(|r| r.pgid == pgid)
                && !published.iter().any(|r| r.pgid == pgid)
            {
                return_error(state, ESRCH);
                return;
            }
            for rec in self.processes.records() {
                if rec.pgid != pgid || rec.pid == 1 || rec.state == ProcessState::Zombie {
                    continue;
                }
                if rec.pid == sender_pid
                    || crate::signals::can_signal(&sender_cred, &rec.signal_cred(), signal)
                {
                    local_targets.push(rec.pid);
                }
            }
            for rec in &published {
                if local_pids.contains(&rec.pid)
                    || rec.pgid != pgid
                    || rec.pid <= 1
                    || rec.state == ProcessState::Zombie
                {
                    continue;
                }
                if rec.pid == sender_pid
                    || crate::signals::can_signal(&sender_cred, &rec.signal_cred(), signal)
                {
                    remote_targets.push(rec.pid);
                }
            }
            if local_targets.is_empty() && remote_targets.is_empty() {
                return_error(state, not_found(posix));
                return;
            }
        } else {
            // pid == -1: broadcast to every permitted process except pid 1.
            for rec in self.processes.records() {
                if rec.pid <= 1 || rec.state == ProcessState::Zombie {
                    continue;
                }
                if rec.pid == sender_pid
                    || crate::signals::can_signal(&sender_cred, &rec.signal_cred(), signal)
                {
                    local_targets.push(rec.pid);
                }
            }
            for rec in &published {
                if local_pids.contains(&rec.pid)
                    || rec.pid <= 1
                    || rec.state == ProcessState::Zombie
                {
                    continue;
                }
                if rec.pid == sender_pid
                    || crate::signals::can_signal(&sender_cred, &rec.signal_cred(), signal)
                {
                    remote_targets.push(rec.pid);
                }
            }
            if local_targets.is_empty() && remote_targets.is_empty() {
                return_error(state, not_found(posix));
                return;
            }
        }

        for target in local_targets {
            if signal != 0 {
                self.kernel_deliver_signal(target, signal, sender_pid, sender_uid);
            }
        }
        if signal != 0 {
            for target in remote_targets {
                let _ = self.notify_host_remote_signal(target, signal, sender_cred, false);
            }
        }
        return_value(state, 0);
    }

    /// Delivers a kernel/tty-generated signal to every live member of a
    /// process group, both in this kernel's table and across host workers
    /// (via published process records). Returns true if any member matched.
    pub(crate) fn deliver_signal_to_pgrp_all(
        &mut self,
        pgid: i32,
        sig: u32,
        sender_pid: i32,
        sender_uid: u32,
        privileged: bool,
    ) -> bool {
        if pgid <= 0 || sig == 0 || sig >= NSIG as u32 {
            return false;
        }
        self.sync_current_process();
        let local_targets: Vec<i32> = self
            .processes
            .records()
            .filter(|r| r.pgid == pgid && r.pid != 1 && r.state.is_alive())
            .map(|r| r.pid)
            .collect();
        let local_set: std::collections::BTreeSet<i32> =
            local_targets.iter().copied().collect();
        let mut any = false;
        for target in local_targets {
            self.kernel_deliver_signal(target, sig, sender_pid, sender_uid);
            any = true;
        }
        let sender = SignalCred {
            pid: sender_pid,
            uid: sender_uid,
            euid: self.euid,
            svuid: self.svuid,
            sid: self.sid,
        };
        let published = self
            .process_host
            .as_ref()
            .map(|host| host.published_processes())
            .unwrap_or_default();
        for rec in published {
            if rec.pgid != pgid || rec.pid <= 1 || !rec.state.is_alive() {
                continue;
            }
            if local_set.contains(&rec.pid) {
                continue;
            }
            if !privileged && !crate::signals::can_signal(&sender, &rec.signal_cred(), sig) {
                continue;
            }
            if self
                .notify_host_remote_signal(rec.pid, sig, sender, privileged)
                .is_ok()
            {
                any = true;
            }
        }
        any
    }

    /// `sigsuspend(111)` / `sigsuspend_nocancel(410)`:
    /// `(sigset_t mask)` passed by value.
    ///
    /// Non-blocking: installs `mask & !SIG_CANTMASK` and returns `EINTR`. If a
    /// signal is deliverable under the temporary mask, the pre-suspend mask is
    /// saved in `sigsuspend_old_mask`; the next delivery uses it as the
    /// `ucontext.uc_sigmask` so `sigreturn` restores it. With nothing pending
    /// the original mask is restored immediately, so the thread is never left
    /// in a suspended state.
    pub(crate) fn sys_sigsuspend(&mut self, state: &mut GuestState) {
        let new_mask = (state.x[0] as u32) & !SIG_CANTMASK;
        let old = self.signals.mask;
        self.signals.mask = new_mask;
        if self.signals.next_deliverable().is_some() {
            self.signals.sigsuspend_old_mask = Some(old);
            return_error(state, EINTR);
            return;
        }
        if self.blocking_enabled
            && self.request_block(
                WaitKind::SignalSuspend,
                None,
                WaitContext::SignalSuspend { old_mask: old },
            )
        {
            return_error(state, EINTR);
            return;
        }
        self.signals.mask = old;
        self.signals.sigsuspend_old_mask = None;
        return_error(state, EINTR);
    }

    /// `__sigwait(330)` / `__sigwait_nocancel(422)`:
    /// `(user_addr_t set, user_addr_t sig)`.
    ///
    /// Consumes the lowest-numbered pending signal in `set` without running
    /// its handler and stores the signal number (as `int`) at `*sig` when
    /// non-null. Non-blocking: with nothing pending returns `EAGAIN`.
    /// `set == NULL` or a set with only `SIGKILL`/`SIGSTOP` is `EINVAL`; a bad
    /// `set` pointer is `EFAULT`.
    pub(crate) fn sys_sigwait(&mut self, state: &mut GuestState) {
        let set_ptr = state.x[0];
        let sig_ptr = state.x[1];
        if set_ptr == 0 {
            return_error(state, EINVAL);
            return;
        }
        let Some(bytes) = self.memory.read_bytes(set_ptr, 4) else {
            return_error(state, EFAULT);
            return;
        };
        let set = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let wait_set = set & !SIG_CANTMASK;
        if wait_set == 0 {
            return_error(state, EINVAL);
            return;
        }
        let pending = self.signals.effective_pending() & wait_set;
        if pending == 0 {
            if self.blocking_enabled
                && self.request_block(
                    WaitKind::SignalWait { set: wait_set },
                    None,
                    WaitContext::SignalWait {
                        set: wait_set,
                        sig_ptr,
                    },
                )
            {
                return_error(state, EAGAIN);
                return;
            }
            return_error(state, EAGAIN);
            return;
        }
        let sig = pending.trailing_zeros() + 1;
        self.signals.consume_pending(sig);
        if sig_ptr != 0 {
            let value = sig as i32;
            if !write_bytes(self, sig_ptr, &value.to_le_bytes()) {
                return_error(state, EFAULT);
                return;
            }
        }
        return_value(state, 0);
    }

    /// `__disable_threadsignal(331)`: `(int value)`. Marks the thread as no
    /// longer accepting signal delivery (`UT_NO_SIGMASK`): pending delivery
    /// stops and `__pthread_kill` on the thread returns `ESRCH`.
    pub(crate) fn sys_disable_threadsignal(&mut self, state: &mut GuestState) {
        let _ = state.x[0];
        self.signals.no_sigmask = true;
        return_value(state, 0);
    }

    /// `sigreturn(184)`: `(struct ucontext *uctx, int infostyle,
    /// user_addr_t token)`.
    ///
    /// `UC_SET_ALT_STACK` / `UC_RESET_ALT_STACK` only toggle the thread's
    /// alternate-stack flag. Otherwise the `ucontext64` + `mcontext64` are
    /// copied in, `uc_mcsize` must be 816 (`EINVAL`), the mask is restored
    /// from `uc_sigmask & !SIG_CANTMASK`, `SS_ONSTACK` from `uc_onstack & 1`,
    /// and the saved GPRs/SP/PC/CPSR-NZCV are written into `state` without
    /// touching x0/carry as a normal return value (the restored context owns
    /// them). FP/SIMD state is left in `signals.neon_restore` for
    /// [`Kernel::take_sigreturn_neon`]. The PAC validation token in `x2` is
    /// accepted without verification (XNU's validation is opt-in and off by
    /// default).
    pub(crate) fn sys_sigreturn(&mut self, state: &mut GuestState) {
        let uctx_addr = state.x[0];
        let infostyle = state.x[1] as u32;

        if infostyle == UC_SET_ALT_STACK {
            self.signals.on_altstack = true;
            return_value(state, 0);
            return;
        }
        if infostyle == UC_RESET_ALT_STACK {
            self.signals.on_altstack = false;
            return_value(state, 0);
            return;
        }

        let ctx = match frame::read_sigreturn_context(&self.memory, uctx_addr) {
            Ok(ctx) => ctx,
            Err(errno) => {
                return_error(state, errno);
                return;
            }
        };
        self.signals.mask = ctx.mask;
        self.signals.on_altstack = ctx.on_altstack;
        self.signals.neon_restore = Some(ctx.neon);
        ctx.saved.apply(state);
        // No return_value(): the restored x0/x1 and NZCV (carry) are final.
    }

    // -- posting helpers ----------------------------------------------------

    /// Posts a process-directed signal (`kill`/`raise`/kernel events).
    pub fn post_signal_process(&mut self, sig: u32, info: SigInfo) -> bool {
        let posted = self.signals.post_process(sig, info);
        self.scan_waits_now();
        posted
    }

    /// Posts a thread-directed signal (`__pthread_kill`).
    pub fn post_signal_thread(&mut self, sig: u32, info: SigInfo) -> bool {
        let posted = self.signals.post_thread(sig, info);
        self.scan_waits_now();
        posted
    }

    fn scan_waits_now(&mut self) {
        if !self.waits.is_empty() {
            self.poll_waits_now();
        }
    }

    /// Posts `SIGCHLD` for a child state change (hook for future
    /// fork/`wait4`). `code` is a `CLD_*` value; `SA_NOCLDSTOP` filters
    /// `CLD_STOPPED`/`CLD_CONTINUED`, and default-ignored `SIGCHLD` is
    /// discarded.
    pub fn note_child_status(&mut self, child_pid: i32, uid: u32, code: i32, status: i32) -> bool {
        let posted = self.signals.post_child_status(child_pid, uid, code, status);
        self.scan_waits_now();
        posted
    }

    /// Posts `SIGXFSZ` (hook for future `RLIMIT_FSIZE` enforcement on
    /// writable files; the current VFS rejects regular-file writes with
    /// `EROFS` before a size limit could be exceeded).
    pub fn note_sigxfsz(&mut self) -> bool {
        self.signals
            .post_process(SIGXFSZ, SigInfo::user(SIGXFSZ, self.pid, self.uid))
    }

    /// Posts `SIGPIPE` for a broken pipe write unless `F_SETNOSIGPIPE` is set
    /// on `fd`. Returns `errno` unchanged for convenient tail calls.
    pub(crate) fn note_write_error(&mut self, fd: i32, errno: u64) -> u64 {
        if errno == EPIPE && !self.signals.nosigpipe(fd) {
            self.signals
                .post_process(SIGPIPE, SigInfo::user(SIGPIPE, self.pid, self.uid));
        }
        errno
    }

    // -- per-thread signal state / scheduler resume hook --------------------

    /// Mirrors the current thread's signal mask/pending payload into its
    /// [`crate::threads::ThreadRecord`] before switching away.
    pub(crate) fn stash_current_thread_signal_state(&mut self) {
        let tid = self.threads.current_tid();
        let mask = self.signals.mask;
        let thread_only = self.signals.pending & !self.signals.process_pending;
        let mut infos = Vec::new();
        for sig in 1..NSIG as u32 {
            if thread_only & sigmask(sig) != 0 {
                infos.push((sig, self.signals.pending_info[sig as usize]));
            }
        }
        if let Some(rec) = self.threads.record_mut(tid) {
            rec.signal_mask = mask;
            rec.no_sigmask = self.signals.no_sigmask;
            rec.pending_signals = thread_only;
            rec.pending_infos.clear();
            for (sig, info) in infos {
                rec.pending_infos.insert(sig, info);
            }
        }
    }

    /// Loads `tid`'s saved signal mask and thread-directed pending bits into
    /// `self.signals` after switching to it.
    pub(crate) fn load_thread_signal_state(&mut self, tid: u64) {
        let Some(rec) = self.threads.record(tid).cloned() else {
            return;
        };
        self.signals.mask = rec.signal_mask;
        self.signals.no_sigmask = rec.no_sigmask;
        self.signals.pending = rec.pending_signals;
        for sig in 1..NSIG as u32 {
            let bit = sigmask(sig);
            if rec.pending_signals & bit != 0 {
                self.signals.pending_info[sig as usize] = rec
                    .pending_infos
                    .get(&sig)
                    .copied()
                    .unwrap_or_else(|| SigInfo::for_signal(sig));
            } else if self.signals.process_pending & bit != 0 {
                self.signals.pending_info[sig as usize] =
                    self.signals.process_pending_info[sig as usize];
            } else {
                self.signals.pending_info[sig as usize] = SigInfo::default();
            }
        }
    }

    /// Scheduler hook: delivers any pending signal to `tid`'s `GuestState`
    /// and persists the resulting registers/signal state in the thread
    /// record. Call just before resuming `tid` in the JIT. Returns the same
    /// [`SignalOutcome`] as [`Kernel::deliver_pending_signal`].
    pub fn prepare_thread_resume(
        &mut self,
        tid: u64,
        state: &mut GuestState,
    ) -> SignalOutcome {
        if !self.threads.record(tid).is_some_and(|r| r.is_active()) {
            return SignalOutcome::None;
        }
        if self.threads.current_tid() != tid && !self.switch_current_thread(tid) {
            return SignalOutcome::None;
        }
        let outcome = self.deliver_pending_signal(state);
        match outcome {
            SignalOutcome::Handler(_) => {
                if let Some(rec) = self.threads.record_mut(tid) {
                    rec.run_state = crate::threads::ThreadRunState::Running;
                }
            }
            SignalOutcome::Stop { signal } => {
                self.mark_process_signal_stop(signal);
            }
            SignalOutcome::Continue { .. } => {
                self.mark_process_signal_continue();
            }
            SignalOutcome::Terminate { .. } => {
                self.wake_all_waits(crate::wait::WaitWake::Terminated);
            }
            SignalOutcome::None => {}
        }
        self.stash_current_thread_signal_state();
        let cpu = crate::threads::ArmThreadState64::from_guest_state(state);
        if let Some(rec) = self.threads.record_mut(tid) {
            rec.cpu_state = cpu;
            if matches!(outcome, SignalOutcome::Terminate { .. }) {
                rec.terminated = true;
                rec.run_state = crate::threads::ThreadRunState::Halted;
            }
        }
        outcome
    }

    /// Delivers pending signals to a thread by id (alias for
    /// [`Self::prepare_thread_resume`] with the scheduler-facing name).
    pub fn deliver_pending_signal_to_thread(
        &mut self,
        tid: u64,
        state: &mut GuestState,
    ) -> SignalOutcome {
        self.prepare_thread_resume(tid, state)
    }

    fn mark_process_signal_stop(&mut self, signal: u32) {
        self.sync_current_process();
        let pid = self.pid;
        if let Some(rec) = self.processes.get_mut(pid) {
            rec.state = ProcessState::Stopped;
            rec.stop_signal = Some(signal);
            rec.stop_reported = false;
        }
        for rec in self.threads.records_mut() {
            if rec.task_pid == pid && rec.is_active() {
                rec.run_state = crate::threads::ThreadRunState::Stopped;
            }
        }
        self.notify_host_child_event(pid, crate::process::ChildEvent::Stopped(signal));
    }

    fn mark_process_signal_continue(&mut self) {
        self.sync_current_process();
        let pid = self.pid;
        let was_stopped = self
            .processes
            .get(pid)
            .is_some_and(|rec| rec.state == ProcessState::Stopped);
        if let Some(rec) = self.processes.get_mut(pid) {
            rec.state = ProcessState::Runnable;
            rec.stop_signal = None;
            rec.stop_reported = false;
            rec.continued = true;
        }
        for rec in self.threads.records_mut() {
            if rec.task_pid == pid
                && rec.is_active()
                && rec.run_state == crate::threads::ThreadRunState::Stopped
            {
                rec.run_state = if rec.blocked_on.is_some() {
                    crate::threads::ThreadRunState::Waiting
                } else {
                    crate::threads::ThreadRunState::Running
                };
            }
        }
        if was_stopped {
            self.notify_host_child_event(pid, crate::process::ChildEvent::Continued);
        }
    }

    // -- delivery hook ------------------------------------------------------

    /// Drains the FP/SIMD context restored by the most recent `sigreturn`.
    /// The runtime calls this after handling a syscall and writes the state
    /// back to the JIT when `Some` is returned.
    pub fn take_sigreturn_neon(&mut self) -> Option<NeonState> {
        self.signals.neon_restore.take()
    }

    /// Checks for a deliverable pending signal and, for a caught signal,
    /// writes the Darwin arm64 frame to guest memory and redirects
    /// `GuestState` to the handler/trampoline.
    ///
    /// Convenience wrapper over [`Self::deliver_pending_signal_with_fp`] with
    /// zeroed FP/SIMD state. The runtime should call the `_with_fp` form with
    /// the JIT's current `q0..q31`/`FPSR`/`FPCR` once it can export them.
    ///
    /// Never blocks. Call it after every syscall and after translating a
    /// guest fault (with the fault mapped to a signal via [`SigInfo::fault`]).
    pub fn deliver_pending_signal(&mut self, state: &mut GuestState) -> SignalOutcome {
        self.deliver_pending_signal_with_fp(state, NeonState::default())
    }

    /// Full delivery hook with an explicit FP/SIMD snapshot for the saved
    /// `mcontext.__ns`.
    ///
    /// Returns:
    /// * `None` when nothing is pending (or delivery is suppressed by
    ///   `__disable_threadsignal`, or the process is stopped and only
    ///   non-KILL/CONT signals are pending);
    /// * `Handler(info)` after consuming the signal, writing the frame and
    ///   updating `state`;
    /// * `Stop { signal }` for a default-stop signal (the kernel records
    ///   `signals.stopped`; the runtime may park or report it);
    /// * `Continue { signal }` for SIGCONT (stop state and pending stop
    ///   signals are cleared);
    /// * `Terminate { signal, exit_code, core }` for a fatal default action
    ///   (`exit_code = 128 + signal`), including `SIGKILL` while stopped or
    ///   blocked.
    pub fn deliver_pending_signal_with_fp(
        &mut self,
        state: &mut GuestState,
        neon: NeonState,
    ) -> SignalOutcome {
        // At most NSIG ignored/undeliverable bits can be skipped per call; the
        // guard keeps this loop bounded even if state is inconsistent.
        for _ in 0..=NSIG {
            let Some(sig) = self.signals.next_deliverable() else {
                return SignalOutcome::None;
            };
            let action = self.signals.action(sig);

            if sig == crate::signals::SIGCONT {
                // Resuming clears the stop state and queued stop signals but
                // leaves the SIGCONT pending bit for the consume below.
                self.signals.resume_from_stop();
                let blocked = self.signals.mask & sigmask(sig) != 0;
                if !action.is_caught() || blocked {
                    self.signals.consume_pending(sig);
                    if action.is_caught() && blocked {
                        // SIGCONT resumes the process even while blocked, but
                        // its handler waits until the mask allows it.
                        self.signals.post_thread(sig, SigInfo::for_signal(sig));
                    }
                    return SignalOutcome::Continue { signal: sig };
                }
                // A caught, unblocked SIGCONT runs its handler from here.
            } else if action.is_ignore()
                || (action.is_default() && default_action(sig) == DefaultAction::Ignore)
            {
                self.signals.consume_pending(sig);
                continue;
            } else if action.is_default() {
                match default_action(sig) {
                    DefaultAction::Ignore => {
                        self.signals.consume_pending(sig);
                        continue;
                    }
                    DefaultAction::Continue => {
                        self.signals.consume_pending(sig);
                        self.signals.resume_from_stop();
                        return SignalOutcome::Continue { signal: sig };
                    }
                    DefaultAction::Stop => {
                        self.signals.consume_pending(sig);
                        self.signals.stopped = true;
                        self.signals.stop_signal = Some(sig);
                        return SignalOutcome::Stop { signal: sig };
                    }
                    DefaultAction::Terminate => {
                        self.signals.consume_pending(sig);
                        self.apply_current_signal_default(sig, false);
                        return SignalOutcome::Terminate {
                            signal: sig,
                            exit_code: signal_exit_code(sig),
                            core: false,
                        };
                    }
                    DefaultAction::CoreDump => {
                        self.signals.consume_pending(sig);
                        self.apply_current_signal_default(sig, true);
                        return SignalOutcome::Terminate {
                            signal: sig,
                            exit_code: signal_exit_code(sig),
                            core: true,
                        };
                    }
                }
            }

            // Caught signal. While stopped only SIGKILL/SIGCONT are selected
            // by next_deliverable, so this is defensive.
            if self.signals.stopped && sig != crate::signals::SIGCONT {
                return SignalOutcome::None;
            }
            let Some(mut info) = self.signals.consume_pending(sig) else {
                continue;
            };
            if info.signo == 0 {
                info.signo = sig;
            }
            // XNU places the interrupted PC in si_addr for non-fault signals
            // and the interrupted SP in pad[0]; faults keep their address.
            if !(frame::signal_carries_fault_addr(sig) && info.addr != 0) {
                info.addr = state.pc;
            }
            info.pad0 = state.sp;

            let old_mask = self.signals.mask;
            let return_mask =
                self.signals.sigsuspend_old_mask.take().unwrap_or(old_mask) & !SIG_CANTMASK;
            let mut mask_after = old_mask | action.mask;
            if !action.nodefer() {
                mask_after |= sigmask(sig);
            }
            mask_after &= !SIG_CANTMASK;

            let use_alt = action.uses_altstack()
                && self.signals.altstack.enabled()
                && !self.signals.on_altstack
                && self.signals.altstack.ss_sp != 0;
            let altstack = if use_alt {
                Some((self.signals.altstack.ss_sp, self.signals.altstack.ss_size))
            } else {
                None
            };
            let was_on_altstack = self.signals.on_altstack;
            let secret = self.signals.sigreturn_secret;

            let layout = match frame::build_signal_frame(
                &mut self.memory,
                state,
                &neon,
                sig,
                &info,
                return_mask,
                altstack,
                was_on_altstack,
                secret,
            ) {
                Ok(layout) => layout,
                Err(_) => {
                    // XNU's sendsig failure path forces SIGILL with the default
                    // disposition (the original signal is lost).
                    return SignalOutcome::Terminate {
                        signal: crate::signals::SIGILL,
                        exit_code: signal_exit_code(crate::signals::SIGILL),
                        core: true,
                    };
                }
            };

            let (pc, regs, tramp) = frame::entry_registers(&action, sig, &layout);
            state.pc = pc;
            state.sp = layout.frame_sp;
            state.x[..6].copy_from_slice(&regs);
            // PSR64_USER64_DEFAULT: NZCV cleared on handler/trampoline entry.
            state.nzcv = 0;

            self.signals.mask = mask_after;
            self.signals.on_altstack = was_on_altstack || use_alt;
            if action.resets_on_delivery()
                && sig != crate::signals::SIGILL
                && sig != crate::signals::SIGTRAP
            {
                self.signals.reset_action(sig);
            }

            return SignalOutcome::Handler(SignalDeliveryInfo {
                signal: sig,
                handler: action.handler,
                tramp,
                frame_sp: layout.frame_sp,
                siginfo_addr: layout.siginfo,
                ucontext_addr: layout.ucontext,
                mcontext_addr: layout.mcontext,
                used_altstack: use_alt,
                mask_before: old_mask,
                mask_after,
                return_mask,
            });
        }
        SignalOutcome::None
    }
}
