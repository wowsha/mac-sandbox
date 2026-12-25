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
use crate::signals::{
    SYS_DISABLE_THREADSIGNAL, SYS_SIGSUSPEND, SYS_SIGSUSPEND_NOCANCEL, SYS_SIGWAIT,
    SYS_SIGWAIT_NOCANCEL,
};
use crate::syscalls::ext_abi as eabi;
use crate::{Kernel, SyscallOutcome};

impl Kernel {
    pub(crate) fn dispatch_bsd(&mut self, number: u16, state: &mut GuestState) -> SyscallOutcome {
        // Capability gate for network-capable syscalls: deny before any AF_UNIX
        // or socket-stack implementation can run.
        if is_network_syscall(number)
            && let Err(denied) = self.policy.check_network()
        {
            let name = bsd_syscall_name(number).unwrap_or("network syscall");
            self.record_denial(
                Some(denied.capability),
                format!("{name} denied: network access is disabled by sandbox policy"),
            );
            return_error(state, EPERM);
            return SyscallOutcome::Continue;
        }
        if let Some(outcome) = self.dispatch_fs_extra(number, state) {
            return outcome;
        }
        match number {
            // -- process lifetime / console + VFS I/O (process.rs, fs.rs) --
            SYS_EXIT => self.sys_exit(state),
            SYS_FORK => {
                self.sys_fork(state, crate::process::SpawnKind::Fork);
                SyscallOutcome::Continue
            }
            SYS_VFORK => {
                self.sys_fork(state, crate::process::SpawnKind::VFork);
                SyscallOutcome::Continue
            }
            SYS_EXECVE | SYS_MAC_EXECVE => {
                self.sys_execve(state);
                SyscallOutcome::Continue
            }
            SYS_POSIX_SPAWN => {
                self.sys_posix_spawn(state);
                SyscallOutcome::Continue
            }
            SYS_WAIT4 | SYS_WAIT4_NOCANCEL => {
                self.sys_wait4(state);
                SyscallOutcome::Continue
            }
            SYS_WAITID | SYS_WAITID_NOCANCEL => {
                self.sys_waitid(state);
                SyscallOutcome::Continue
            }
            SYS_READ | SYS_READ_NOCANCEL => {
                self.sys_read(state);
                SyscallOutcome::Continue
            }
            SYS_WRITE | SYS_WRITE_NOCANCEL => {
                self.sys_write(state);
                SyscallOutcome::Continue
            }
            SYS_OPEN => {
                self.sys_open(state, number);
                SyscallOutcome::Continue
            }
            SYS_OPEN_NOCANCEL => {
                self.sys_open(state, number);
                SyscallOutcome::Continue
            }
            SYS_OPENAT => {
                self.sys_openat(state, number);
                SyscallOutcome::Continue
            }
            SYS_OPENAT_NOCANCEL => {
                self.sys_openat(state, number);
                SyscallOutcome::Continue
            }
            SYS_GUARDED_OPEN_NP | SYS_GUARDED_OPEN_DPROTECTED_NP => {
                self.sys_guarded_open_np(state, number);
                SyscallOutcome::Continue
            }
            SYS_GUARDED_CLOSE_NP => {
                self.sys_close(state, number);
                SyscallOutcome::Continue
            }
            SYS_CLOSE => {
                self.sys_close(state, number);
                SyscallOutcome::Continue
            }
            SYS_CLOSE_NOCANCEL => {
                self.sys_close(state, number);
                SyscallOutcome::Continue
            }
            SYS_CHDIR | SYS_PTHREAD_CHDIR => {
                self.sys_chdir(state);
                SyscallOutcome::Continue
            }
            SYS_FCHDIR | SYS_PTHREAD_FCHDIR => {
                self.sys_fchdir(state);
                SyscallOutcome::Continue
            }
            SYS_ACCESS => {
                self.sys_access(state);
                SyscallOutcome::Continue
            }
            SYS_FACCESSAT => {
                self.sys_faccessat(state);
                SyscallOutcome::Continue
            }
            SYS_DUP => {
                self.sys_dup(state);
                SyscallOutcome::Continue
            }
            SYS_DUP2 => {
                self.sys_dup2(state);
                SyscallOutcome::Continue
            }
            SYS_IOCTL => {
                self.sys_ioctl(state);
                SyscallOutcome::Continue
            }
            SYS_READLINK => {
                self.sys_readlink(state);
                SyscallOutcome::Continue
            }
            SYS_READLINKAT => {
                self.sys_readlinkat(state);
                SyscallOutcome::Continue
            }
            SYS_GETDTABLESIZE => {
                self.sys_getdtablesize(state);
                SyscallOutcome::Continue
            }
            SYS_FCNTL | SYS_FCNTL_NOCANCEL => {
                self.sys_fcntl(state);
                SyscallOutcome::Continue
            }
            SYS_FSYNC | SYS_FSYNC_NOCANCEL => {
                self.sys_fsync(state);
                SyscallOutcome::Continue
            }
            SYS_READV | SYS_READV_NOCANCEL => {
                self.sys_readv(state);
                SyscallOutcome::Continue
            }
            SYS_WRITEV | SYS_WRITEV_NOCANCEL => {
                self.sys_writev(state);
                SyscallOutcome::Continue
            }
            SYS_PREADV | SYS_PREADV_NOCANCEL => {
                self.sys_preadv(state);
                SyscallOutcome::Continue
            }
            SYS_PREAD | SYS_PREAD_NOCANCEL => {
                self.sys_pread(state);
                SyscallOutcome::Continue
            }
            SYS_STAT | SYS_STAT64 => {
                self.sys_stat(state);
                SyscallOutcome::Continue
            }
            SYS_FSTAT | SYS_FSTAT64 => {
                self.sys_fstat(state);
                SyscallOutcome::Continue
            }
            SYS_LSTAT | SYS_LSTAT64 => {
                self.sys_lstat(state);
                SyscallOutcome::Continue
            }
            SYS_FSTATAT | SYS_FSTATAT64 => {
                self.sys_fstatat(state);
                SyscallOutcome::Continue
            }
            SYS_STAT_EXTENDED | SYS_STAT64_EXTENDED => {
                self.sys_stat_extended(state, true);
                SyscallOutcome::Continue
            }
            SYS_LSTAT_EXTENDED | SYS_LSTAT64_EXTENDED => {
                self.sys_stat_extended(state, false);
                SyscallOutcome::Continue
            }
            SYS_FSTAT_EXTENDED | SYS_FSTAT64_EXTENDED => {
                self.sys_fstat_extended(state);
                SyscallOutcome::Continue
            }
            SYS_LISTXATTR => {
                self.sys_listxattr(state, false);
                SyscallOutcome::Continue
            }
            SYS_FLISTXATTR => {
                self.sys_listxattr(state, true);
                SyscallOutcome::Continue
            }
            SYS_GETXATTR => {
                self.sys_getxattr_legacy(state, false);
                SyscallOutcome::Continue
            }
            SYS_FGETXATTR => {
                self.sys_getxattr_legacy(state, true);
                SyscallOutcome::Continue
            }
            SYS_SETXATTR | SYS_REMOVEXATTR => {
                self.sys_readonly_xattr_path(state, number);
                SyscallOutcome::Continue
            }
            SYS_FSETXATTR | SYS_FREMOVEXATTR => {
                self.sys_readonly_fd_mutation(state);
                SyscallOutcome::Continue
            }
            SYS_GETDIRENTRIES => {
                self.sys_getdirentries(state);
                SyscallOutcome::Continue
            }
            SYS_GETDIRENTRIES64 => {
                self.sys_getdirentries64(state);
                SyscallOutcome::Continue
            }
            SYS_LSEEK => {
                self.sys_lseek(state);
                SyscallOutcome::Continue
            }
            SYS_FSTATFS64 => {
                self.sys_fstatfs64(state);
                SyscallOutcome::Continue
            }
            SYS_MOUNT => {
                self.sys_mount(state);
                SyscallOutcome::Continue
            }
            SYS_UNMOUNT => {
                self.sys_unmount(state);
                SyscallOutcome::Continue
            }
            SYS_GETATTRLIST => {
                self.sys_getattrlist(state);
                SyscallOutcome::Continue
            }
            SYS_FGETATTRLIST => {
                self.sys_fgetattrlist(state);
                SyscallOutcome::Continue
            }
            SYS_GETATTRLISTAT => {
                self.sys_getattrlistat(state);
                SyscallOutcome::Continue
            }
            SYS_GETATTRLISTBULK => {
                self.sys_getattrlistbulk(state);
                SyscallOutcome::Continue
            }
            SYS_FSGETPATH => {
                self.sys_fsgetpath(state);
                SyscallOutcome::Continue
            }
            SYS_MKDIR | SYS_MKDIRAT => {
                self.sys_mkdir(state, number);
                SyscallOutcome::Continue
            }
            SYS_RMDIR | SYS_UNLINK | SYS_UNLINKAT => {
                self.sys_unlink(state, number);
                SyscallOutcome::Continue
            }
            SYS_RENAME | SYS_RENAMEAT | SYS_RENAMEATX_NP => {
                self.sys_rename(state, number);
                SyscallOutcome::Continue
            }
            SYS_CHMOD | SYS_FCHMODAT | SYS_CHOWN | SYS_FCHOWNAT | SYS_LCHOWN | SYS_CHFLAGS
            | SYS_MKFIFO | SYS_MKFIFOAT | SYS_MKNOD | SYS_MKNODAT | SYS_UTIMES | SYS_TRUNCATE => {
                self.sys_readonly_path_mutation(state, number);
                SyscallOutcome::Continue
            }
            SYS_LINK | SYS_LINKAT | SYS_SYMLINK | SYS_SYMLINKAT => {
                self.sys_readonly_pair_mutation(state, number);
                SyscallOutcome::Continue
            }
            SYS_FCHMOD | SYS_FCHOWN | SYS_FCHFLAGS | SYS_FUTIMES => {
                self.sys_readonly_fd_mutation(state);
                SyscallOutcome::Continue
            }
            SYS_FSCTL => {
                self.sys_fsctl(state);
                SyscallOutcome::Continue
            }
            SYS_FFSCTL => {
                self.sys_ffsctl(state);
                SyscallOutcome::Continue
            }

            // -- pipes, shared memory, sockets, multiplexing (ipc.rs) --
            SYS_PIPE => {
                self.sys_pipe(state);
                SyscallOutcome::Continue
            }
            SYS_PIPE2 => {
                self.sys_pipe2(state);
                SyscallOutcome::Continue
            }
            SYS_SHM_OPEN => {
                self.sys_shm_open(state, number);
                SyscallOutcome::Continue
            }
            SYS_SHM_UNLINK => {
                self.sys_shm_unlink(state, number);
                SyscallOutcome::Continue
            }
            SYS_FTRUNCATE => {
                self.sys_ftruncate(state);
                SyscallOutcome::Continue
            }
            SYS_SOCKET => {
                self.sys_socket(state, number);
                SyscallOutcome::Continue
            }
            SYS_SOCKETPAIR => {
                self.sys_socketpair(state, number);
                SyscallOutcome::Continue
            }
            SYS_BIND => {
                self.sys_bind(state);
                SyscallOutcome::Continue
            }
            SYS_CONNECT | SYS_CONNECT_NOCANCEL => {
                self.sys_connect(state);
                SyscallOutcome::Continue
            }
            SYS_LISTEN => {
                self.sys_listen(state);
                SyscallOutcome::Continue
            }
            SYS_CONNECTX => {
                self.net_sys_connectx(state);
                SyscallOutcome::Continue
            }
            SYS_DISCONNECTX => {
                self.net_sys_disconnectx(state);
                SyscallOutcome::Continue
            }
            SYS_ACCEPT | SYS_ACCEPT_NOCANCEL => {
                self.sys_accept(state);
                SyscallOutcome::Continue
            }
            SYS_GETSOCKNAME => {
                self.sys_getsockname(state);
                SyscallOutcome::Continue
            }
            SYS_GETPEERNAME => {
                self.sys_getpeername(state);
                SyscallOutcome::Continue
            }
            SYS_SENDTO | SYS_SENDTO_NOCANCEL => {
                self.sys_sendto(state);
                SyscallOutcome::Continue
            }
            SYS_RECVFROM | SYS_RECVFROM_NOCANCEL => {
                self.sys_recvfrom(state);
                SyscallOutcome::Continue
            }
            SYS_SENDMSG | SYS_SENDMSG_NOCANCEL => {
                self.sys_sendmsg(state);
                SyscallOutcome::Continue
            }
            SYS_RECVMSG | SYS_RECVMSG_NOCANCEL => {
                self.sys_recvmsg(state);
                SyscallOutcome::Continue
            }
            SYS_SHUTDOWN => {
                self.sys_shutdown(state);
                SyscallOutcome::Continue
            }
            SYS_SETSOCKOPT => {
                self.sys_setsockopt(state);
                SyscallOutcome::Continue
            }
            SYS_GETSOCKOPT => {
                self.sys_getsockopt(state);
                SyscallOutcome::Continue
            }
            SYS_SELECT | SYS_SELECT_NOCANCEL => {
                self.sys_select(state);
                SyscallOutcome::Continue
            }
            SYS_PSELECT | SYS_PSELECT_NOCANCEL => {
                self.sys_pselect(state);
                SyscallOutcome::Continue
            }
            SYS_POLL | SYS_POLL_NOCANCEL => {
                self.sys_poll(state);
                SyscallOutcome::Continue
            }

            // -- process identity and credentials (proc.rs) --
            SYS_GETPID => {
                return_value(state, self.pid as u64);
                SyscallOutcome::Continue
            }
            SYS_GETPPID => {
                self.sync_current_process();
                let ppid = self.ppid;
                return_value(state, ppid as u64);
                SyscallOutcome::Continue
            }
            SYS_GETPGRP => {
                self.sync_current_process();
                return_value(state, self.pgid as u64);
                SyscallOutcome::Continue
            }
            SYS_SETPGID => {
                self.sys_setpgid(state);
                SyscallOutcome::Continue
            }
            SYS_GETPGID => {
                self.sys_getpgid(state);
                SyscallOutcome::Continue
            }
            SYS_SETSID => {
                self.sys_setsid(state);
                SyscallOutcome::Continue
            }
            SYS_GETSID => {
                self.sys_getsid(state);
                SyscallOutcome::Continue
            }
            SYS_GETGROUPS => {
                self.sys_getgroups(state);
                SyscallOutcome::Continue
            }
            SYS_SETGROUPS => {
                self.sys_setgroups(state);
                SyscallOutcome::Continue
            }
            SYS_INITGROUPS => {
                self.sys_initgroups(state);
                SyscallOutcome::Continue
            }
            SYS_UMASK | SYS_UMASK_EXTENDED => {
                self.sys_umask(state);
                SyscallOutcome::Continue
            }
            SYS_GETPRIORITY => {
                self.sys_getpriority(state);
                SyscallOutcome::Continue
            }
            SYS_SETPRIORITY => {
                self.sys_setpriority(state);
                SyscallOutcome::Continue
            }
            SYS_GETLOGIN => {
                self.sys_getlogin(state);
                SyscallOutcome::Continue
            }
            SYS_SETLOGIN => {
                self.sys_setlogin(state);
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
                self.sys_issetugid(state);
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
            SYS_SIGSUSPEND | SYS_SIGSUSPEND_NOCANCEL => {
                self.sys_sigsuspend(state);
                SyscallOutcome::Continue
            }
            SYS_SIGWAIT | SYS_SIGWAIT_NOCANCEL => {
                self.sys_sigwait(state);
                SyscallOutcome::Continue
            }
            SYS_DISABLE_THREADSIGNAL => {
                self.sys_disable_threadsignal(state);
                SyscallOutcome::Continue
            }
            SYS_SEMWAIT_SIGNAL | SYS_SEMWAIT_SIGNAL_NOCANCEL => {
                self.sys_semwait_signal(state);
                SyscallOutcome::Continue
            }
            SYS_SIGRETURN => {
                self.sys_sigreturn(state);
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
            SYS_MINCORE => {
                self.sys_mincore(state);
                SyscallOutcome::Continue
            }
            SYS_MSYNC | SYS_MSYNC_NOCANCEL => {
                self.sys_msync(state);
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
            SYS_IOPOLICYSYS => {
                self.sys_iopolicysys(state);
                SyscallOutcome::Continue
            }
            SYS_PROC_INFO_EXTENDED_ID => {
                self.sys_proc_info_extended_id(state);
                SyscallOutcome::Continue
            }
            SYS_CSOPS => {
                self.sys_csops(state);
                SyscallOutcome::Continue
            }
            SYS_CSOPS_AUDITTOKEN => {
                self.sys_csops_audittoken(state);
                SyscallOutcome::Continue
            }
            SYS_CROSSARCH_TRAP => {
                self.sys_crossarch_trap(state);
                SyscallOutcome::Continue
            }
            SYS_MAC_SYSCALL => {
                self.sys_mac_syscall(state);
                SyscallOutcome::Continue
            }
            SYS_CSRCTL => {
                self.sys_csrctl(state);
                SyscallOutcome::Continue
            }
            SYS_GETENTROPY => {
                self.sys_getentropy(state);
                SyscallOutcome::Continue
            }
            SYS_RECORD_SYSTEM_EVENT => {
                self.sys_record_system_event(state);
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
            SYS_BSDTHREAD_CREATE => {
                self.handle_bsdthread_create(state);
                SyscallOutcome::Continue
            }
            SYS_BSDTHREAD_TERMINATE => {
                self.handle_bsdthread_terminate(state);
                SyscallOutcome::Continue
            }
            SYS_BSDTHREAD_REGISTER => {
                self.sys_bsdthread_register(state);
                SyscallOutcome::Continue
            }
            SYS_BSDTHREAD_CTL => {
                self.sys_bsdthread_ctl(state);
                SyscallOutcome::Continue
            }
            SYS_PTHREAD_MARKCANCEL => {
                self.handle_pthread_markcancel(state);
                SyscallOutcome::Continue
            }
            SYS_PTHREAD_CANCELED => {
                self.handle_pthread_canceled(state);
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
            SYS_WORKQ_OPEN => {
                self.handle_workq_open(state);
                SyscallOutcome::Continue
            }
            SYS_WORKQ_KERNRETURN => {
                self.handle_workq_kernreturn(state);
                SyscallOutcome::Continue
            }

            // -- synchronisation primitives (sync/*.rs) --
            SYS_PSYNCH_RW_LONGRDLOCK => {
                self.sys_psynch_rw_longrdlock(state);
                SyscallOutcome::Continue
            }
            SYS_PSYNCH_RW_YIELDWRLOCK => {
                self.sys_psynch_rw_yieldwrlock(state);
                SyscallOutcome::Continue
            }
            SYS_PSYNCH_RW_DOWNGRADE => {
                self.sys_psynch_rw_downgrade(state);
                SyscallOutcome::Continue
            }
            SYS_PSYNCH_RW_UPGRADE => {
                self.sys_psynch_rw_upgrade(state);
                SyscallOutcome::Continue
            }
            SYS_PSYNCH_MUTEXWAIT => {
                self.sys_psynch_mutexwait(state);
                SyscallOutcome::Continue
            }
            SYS_PSYNCH_MUTEXDROP => {
                self.sys_psynch_mutexdrop(state);
                SyscallOutcome::Continue
            }
            SYS_PSYNCH_CVBROAD => {
                self.sys_psynch_cvbroad(state);
                SyscallOutcome::Continue
            }
            SYS_PSYNCH_CVSIGNAL => {
                self.sys_psynch_cvsignal(state);
                SyscallOutcome::Continue
            }
            SYS_PSYNCH_CVWAIT => {
                self.sys_psynch_cvwait(state);
                SyscallOutcome::Continue
            }
            SYS_PSYNCH_RW_RDLOCK => {
                self.sys_psynch_rw_rdlock(state);
                SyscallOutcome::Continue
            }
            SYS_PSYNCH_RW_WRLOCK => {
                self.sys_psynch_rw_wrlock(state);
                SyscallOutcome::Continue
            }
            SYS_PSYNCH_RW_UNLOCK => {
                self.sys_psynch_rw_unlock(state);
                SyscallOutcome::Continue
            }
            SYS_PSYNCH_RW_UNLOCK2 => {
                self.sys_psynch_rw_unlock2(state);
                SyscallOutcome::Continue
            }
            SYS_PSYNCH_CVCLRPREPOST => {
                self.sys_psynch_cvclrprepost(state);
                SyscallOutcome::Continue
            }
            SYS_ULOCK_WAIT => {
                self.sys_ulock_wait(state);
                SyscallOutcome::Continue
            }
            SYS_ULOCK_WAIT2 => {
                self.sys_ulock_wait2(state);
                SyscallOutcome::Continue
            }
            SYS_ULOCK_WAKE => {
                self.sys_ulock_wake(state);
                SyscallOutcome::Continue
            }
            SYS_MACH_EVENTLINK_SIGNAL => {
                self.sys_mach_eventlink_signal(state);
                SyscallOutcome::Continue
            }
            SYS_MACH_EVENTLINK_WAIT_UNTIL => {
                self.sys_mach_eventlink_wait_until(state);
                SyscallOutcome::Continue
            }
            SYS_MACH_EVENTLINK_SIGNAL_WAIT_UNTIL => {
                self.sys_mach_eventlink_signal_wait_until(state);
                SyscallOutcome::Continue
            }
            SYS_KQUEUE => {
                self.sys_kqueue(state);
                SyscallOutcome::Continue
            }
            SYS_KEVENT => {
                self.sys_kevent(state);
                SyscallOutcome::Continue
            }
            SYS_KEVENT64 => {
                self.sys_kevent64(state);
                SyscallOutcome::Continue
            }
            SYS_KEVENT_QOS => {
                self.sys_kevent_qos(state);
                SyscallOutcome::Continue
            }
            SYS_KEVENT_ID => {
                self.sys_kevent_id(state);
                SyscallOutcome::Continue
            }
            SYS_GUARDED_KQUEUE_NP => {
                self.sys_guarded_kqueue_np(state);
                SyscallOutcome::Continue
            }
            SYS_KQUEUE_WORKLOOP_CTL => {
                self.sys_kqueue_workloop_ctl(state);
                SyscallOutcome::Continue
            }

            // -- shared region: reports the pre-mapped dyld cache region when
            //    the runtime attached one, ENOENT otherwise. --
            SYS_SHARED_REGION_CHECK_NP => {
                self.sys_shared_region_check_np(state);
                SyscallOutcome::Continue
            }

            // -- syscall identity, policy, audit, personas, coalitions (policy.rs) --
            eabi::SYS_SETTID => {
                self.sys_settid(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_GETTID => {
                self.sys_gettid(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_IDENTITYSVC => {
                self.sys_identitysvc(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_SETTID_WITH_PID => {
                self.sys_settid_with_pid(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_AUDIT => {
                self.sys_audit(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_GETAUID => {
                self.sys_getauid(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_SETAUID => {
                self.sys_setauid(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_GETAUDIT => {
                self.sys_getaudit_legacy(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_SETAUDIT => {
                self.sys_setaudit_legacy(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_AUDITON => {
                self.sys_auditon(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_GETAUDIT_ADDR => {
                self.sys_getaudit_addr(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_SETAUDIT_ADDR => {
                self.sys_setaudit_addr(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_AUDITCTL => {
                self.sys_auditctl(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_MAC_GET_FILE => {
                self.sys_mac_get_set_path(state, false);
                SyscallOutcome::Continue
            }
            eabi::SYS_MAC_SET_FILE => {
                self.sys_mac_get_set_path(state, true);
                SyscallOutcome::Continue
            }
            eabi::SYS_MAC_GET_LINK => {
                self.sys_mac_get_set_path(state, false);
                SyscallOutcome::Continue
            }
            eabi::SYS_MAC_SET_LINK => {
                self.sys_mac_get_set_path(state, true);
                SyscallOutcome::Continue
            }
            eabi::SYS_MAC_GET_PROC => {
                self.sys_mac_get_set_proc(state, false);
                SyscallOutcome::Continue
            }
            eabi::SYS_MAC_SET_PROC => {
                self.sys_mac_get_set_proc(state, true);
                SyscallOutcome::Continue
            }
            eabi::SYS_MAC_GET_FD => {
                self.sys_mac_get_set_fd(state, false);
                SyscallOutcome::Continue
            }
            eabi::SYS_MAC_SET_FD => {
                self.sys_mac_get_set_fd(state, true);
                SyscallOutcome::Continue
            }
            eabi::SYS_MAC_GET_PID => {
                self.sys_mac_get_pid(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_MAC_MOUNT => {
                self.sys_mac_mount(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_MAC_GET_MOUNT => {
                self.sys_mac_get_mount(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_MAC_GETFSSTAT => {
                self.sys_mac_getfsstat(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_AUDIT_SESSION_SELF => {
                self.sys_audit_session_self(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_AUDIT_SESSION_JOIN => {
                self.sys_audit_session_join(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_AUDIT_SESSION_PORT => {
                self.sys_audit_session_port(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_PID_SUSPEND | eabi::SYS_PID_RESUME | eabi::SYS_PID_HIBERNATE => {
                self.sys_pid_suspend_family(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_PID_SHUTDOWN_SOCKETS => {
                self.sys_pid_shutdown_sockets(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_KAS_INFO => {
                self.sys_kas_info(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_MEMORYSTATUS_CONTROL => {
                self.sys_memorystatus_control(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_USRCTL => {
                self.sys_usrctl(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_PROC_RLIMIT_CONTROL => {
                self.sys_proc_rlimit_control(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_TELEMETRY => {
                self.sys_telemetry(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_PROC_UUID_POLICY => {
                self.sys_proc_uuid_policy(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_MEMORYSTATUS_GET_LEVEL => {
                self.sys_memorystatus_get_level(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_SYSTEM_OVERRIDE => {
                self.sys_system_override(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_COALITION => {
                self.sys_coalition(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_COALITION_INFO => {
                self.sys_coalition_info(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_PROC_TRACE_LOG => {
                self.sys_proc_trace_log(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_THREAD_SELFCOUNTS => {
                self.sys_thread_selfcounts(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_PERSONA => {
                self.sys_persona(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_WORK_INTERVAL_CTL => {
                self.sys_work_interval_ctl(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_COALITION_LEDGER => {
                self.sys_coalition_ledger(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP => {
                self.sys_shared_region_map_and_slide_2_np(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_TASK_INSPECT_FOR_PID | eabi::SYS_TASK_READ_FOR_PID => {
                self.sys_task_inspect_or_read_for_pid(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_COALITION_POLICY_SET => {
                self.sys_coalition_policy(state, true);
                SyscallOutcome::Continue
            }
            eabi::SYS_COALITION_POLICY_GET => {
                self.sys_coalition_policy(state, false);
                SyscallOutcome::Continue
            }
            eabi::SYS_KDEBUG_TYPEFILTER => {
                self.sys_kdebug_typefilter(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_REBOOT => {
                self.sys_reboot(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_LEDGER => {
                self.sys_ledger(state);
                SyscallOutcome::Continue
            }
            eabi::SYS_PROCESS_POLICY => {
                self.sys_process_policy(state);
                SyscallOutcome::Continue
            }
            SYS_MAP_WITH_LINKING_NP => {
                self.sys_map_with_linking_np(state);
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

            // -- network-capable syscalls: gated by the sandbox policy. While
            //    Capability::Network is denied they fail with EPERM (the
            //    Darwin sandbox convention) and are recorded in the denial
            //    log; when allowed they reach the not-yet-implemented path
            //    (ENOSYS, counted for observability). A future socket stack
            //    must keep this gate in front of it. --
            _ if is_network_syscall(number) => {
                self.sys_network_syscall(number, state);
                SyscallOutcome::Continue
            }

            // Everything else (VFS, sockets, Mach message-adjacent BSD calls,
            // psynch/semaphores, kqueue/ulock, shared_region_map, ...) is not
            // implemented yet: ENOSYS and counted for observability.
            _ => self.unimplemented_bsd(number, state),
        }
    }

    /// Policy gate for network-capable BSD syscalls.
    ///
    /// Denied by `Policy::network == false`: `EPERM` plus an entry in the
    /// kernel's denial log. Allowed: the call still has no implementation in
    /// this milestone, so it is recorded as unimplemented and returns `ENOSYS`.
    fn sys_network_syscall(&mut self, number: u16, state: &mut GuestState) {
        if let Err(denied) = self.policy.check_network() {
            let name = bsd_syscall_name(number).unwrap_or("network syscall");
            self.record_denial(
                Some(denied.capability),
                format!("{name} denied: network access is disabled by sandbox policy"),
            );
            return_error(state, EPERM);
            return;
        }
        self.unimplemented_bsd(number, state);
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
