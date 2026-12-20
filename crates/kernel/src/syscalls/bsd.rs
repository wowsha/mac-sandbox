//! BSD syscall table (positive `x16`, or indirect via `x16 == 0`).
//!
//! This file is the single place to add a BSD syscall number: match the
//! number and call a handler implemented in the relevant family module
//! (`fs`, `proc`, `signal`, `thread`, `time`, `vm`). Numbers that fall through
//! to `_` return `ENOSYS` and are recorded under their canonical name (or
//! `bsd#<number>` when the number is not in the ABI table).

use macsandbox_arch::GuestState;

use super::{TrapKind, bsd_syscall_name, return_error, return_value};
use crate::abi::*;
use crate::{Kernel, SyscallOutcome};

impl Kernel {
    pub(crate) fn dispatch_bsd(&mut self, number: u16, state: &mut GuestState) -> SyscallOutcome {
        match number {
            // -- process lifetime / console I/O (fs.rs holds the fd logic) --
            SYS_EXIT => SyscallOutcome::Exit(state.x[0] as i32),
            SYS_READ => {
                self.sys_read(state);
                SyscallOutcome::Continue
            }
            SYS_WRITE => {
                self.sys_write(state);
                SyscallOutcome::Continue
            }

            // -- process identity and credentials (proc.rs) --
            SYS_GETPID => {
                return_value(state, self.pid as u64);
                SyscallOutcome::Continue
            }
            SYS_GETPPID => {
                return_value(state, self.ppid as u64);
                SyscallOutcome::Continue
            }
            SYS_GETUID => {
                return_value(state, self.uid as u64);
                SyscallOutcome::Continue
            }
            SYS_GETEUID => {
                return_value(state, self.euid as u64);
                SyscallOutcome::Continue
            }
            SYS_GETGID => {
                return_value(state, self.gid as u64);
                SyscallOutcome::Continue
            }
            SYS_GETEGID => {
                return_value(state, self.egid as u64);
                SyscallOutcome::Continue
            }
            SYS_SETUID => {
                self.sys_setuid(state);
                SyscallOutcome::Continue
            }
            SYS_SETEUID => {
                self.sys_seteuid(state);
                SyscallOutcome::Continue
            }
            SYS_SETREUID => {
                self.sys_setreuid(state);
                SyscallOutcome::Continue
            }
            SYS_SETGID => {
                self.sys_setgid(state);
                SyscallOutcome::Continue
            }
            SYS_SETEGID => {
                self.sys_setegid(state);
                SyscallOutcome::Continue
            }
            SYS_SETREGID => {
                self.sys_setregid(state);
                SyscallOutcome::Continue
            }
            SYS_ISSETUGID => {
                return_value(state, 0);
                SyscallOutcome::Continue
            }

            // -- signals (signal.rs) --
            SYS_SIGACTION => {
                self.sys_sigaction(state);
                SyscallOutcome::Continue
            }
            SYS_SIGPROCMASK => {
                self.sys_sigprocmask(state);
                SyscallOutcome::Continue
            }
            SYS_PTHREAD_SIGMASK => {
                self.sys_pthread_sigmask(state);
                SyscallOutcome::Continue
            }
            SYS_SIGPENDING => {
                self.sys_sigpending(state);
                SyscallOutcome::Continue
            }
            SYS_SIGALTSTACK => {
                self.sys_sigaltstack(state);
                SyscallOutcome::Continue
            }
            SYS_PTHREAD_KILL => {
                self.sys_pthread_kill(state);
                SyscallOutcome::Continue
            }
            SYS_KILL => {
                self.sys_kill(state);
                SyscallOutcome::Continue
            }

            // -- memory (vm.rs) --
            SYS_MMAP => {
                self.sys_mmap(state);
                SyscallOutcome::Continue
            }
            SYS_MUNMAP => {
                self.sys_munmap(state);
                SyscallOutcome::Continue
            }
            SYS_MPROTECT => {
                self.sys_mprotect(state);
                SyscallOutcome::Continue
            }
            SYS_MADVISE => {
                self.sys_madvise(state);
                SyscallOutcome::Continue
            }

            // -- time (time.rs) --
            SYS_GETTIMEOFDAY => {
                self.sys_gettimeofday(state);
                SyscallOutcome::Continue
            }

            // -- resource usage and limits (proc.rs) --
            SYS_GETRUSAGE => {
                self.sys_getrusage(state);
                SyscallOutcome::Continue
            }
            SYS_GETRLIMIT => {
                self.sys_getrlimit(state);
                SyscallOutcome::Continue
            }
            SYS_SETRLIMIT => {
                self.sys_setrlimit(state);
                SyscallOutcome::Continue
            }

            // -- kernel information (proc.rs) --
            SYS_SYSCTL => {
                self.sys_sysctl(state);
                SyscallOutcome::Continue
            }
            SYS_SYSCTLBYNAME => {
                self.sys_sysctlbyname(state);
                SyscallOutcome::Continue
            }
            SYS_PROC_INFO => {
                self.sys_proc_info(state);
                SyscallOutcome::Continue
            }
            SYS_CSOPS => {
                self.sys_csops(state);
                SyscallOutcome::Continue
            }
            SYS_GETENTROPY => {
                self.sys_getentropy(state);
                SyscallOutcome::Continue
            }

            // -- diagnostics / no-op telemetry (proc.rs) --
            SYS_KDEBUG_TRACE => {
                self.sys_kdebug_trace(state);
                SyscallOutcome::Continue
            }
            SYS_KDEBUG_TRACE64 => {
                self.sys_kdebug_trace(state);
                SyscallOutcome::Continue
            }
            SYS_KDEBUG_TRACE_STRING => {
                self.sys_kdebug_trace_string(state);
                SyscallOutcome::Continue
            }
            SYS_LOG_DATA => {
                self.sys_log_data(state);
                SyscallOutcome::Continue
            }
            SYS_MEMORYSTATUS_AVAILABLE_MEMORY => {
                return_value(state, AVAILABLE_MEMORY);
                SyscallOutcome::Continue
            }
            SYS_MACH_BRIDGE_REMOTE_TIME => {
                // Identity: no remote time bridge exists in the sandbox.
                return_value(state, state.x[0]);
                SyscallOutcome::Continue
            }
            SYS_OBJC_BP_ASSIST_CFG_NP => {
                // Deliberately unavailable: libobjc treats ENOSYS as "feature
                // off" and falls back to its normal breakpoint path.
                self.unimplemented_bsd(SYS_OBJC_BP_ASSIST_CFG_NP, state)
            }

            // -- thread / pthread registration (thread.rs) --
            SYS_BSDTHREAD_REGISTER => {
                self.sys_bsdthread_register(state);
                SyscallOutcome::Continue
            }
            SYS_BSDTHREAD_CTL => {
                self.sys_bsdthread_ctl(state);
                SyscallOutcome::Continue
            }
            SYS_THREAD_SELFID => {
                self.sys_thread_selfid(state);
                SyscallOutcome::Continue
            }
            SYS_THREAD_SELFUSAGE => {
                self.sys_thread_selfusage(state);
                SyscallOutcome::Continue
            }

            // -- shared region probes: report "not configured" so dyld uses
            //    its own mapping path once VFS/mmap file support lands. --
            SYS_SHARED_REGION_CHECK_NP => {
                return_error(state, ENOENT);
                SyscallOutcome::Continue
            }

            // -- fatal crash exits: never return to userland --
            SYS_ABORT_WITH_PAYLOAD => self.sys_abort_with_payload(state),
            SYS_OS_FAULT_WITH_PAYLOAD => self.sys_os_fault_with_payload(state),
            SYS_TERMINATE_WITH_PAYLOAD => {
                // launchd's job-kill interface; a self-managed sandbox has no
                // launchd to ask.
                self.note_unimplemented(
                    TrapKind::Bsd,
                    number as i64,
                    "terminate_with_payload",
                    state,
                    Some("launchd terminate_with_payload is not available".to_string()),
                );
                return_error(state, EPERM);
                SyscallOutcome::Continue
            }

            // Everything else (VFS, sockets, Mach message-adjacent BSD calls,
            // psynch/semaphores, kqueue/ulock, shared_region_map, ...) is not
            // implemented yet: ENOSYS and counted for observability.
            _ => self.unimplemented_bsd(number, state),
        }
    }

    /// Records an unimplemented BSD syscall under its canonical name and
    /// returns `ENOSYS`.
    pub(crate) fn unimplemented_bsd(
        &mut self,
        number: u16,
        state: &mut GuestState,
    ) -> SyscallOutcome {
        let key = match bsd_syscall_name(number) {
            Some(name) => name.to_string(),
            None => format!("bsd#{number}"),
        };
        self.note_unimplemented(TrapKind::Bsd, number as i64, key, state, None);
        return_error(state, ENOSYS);
        SyscallOutcome::Continue
    }
}
