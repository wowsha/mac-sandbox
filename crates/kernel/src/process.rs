//! Supervisor-ready process table and per-process records.
//!
//! The sandbox runtime executes a single guest thread in a single guest
//! process at a time. This module adds the kernel-side *model* needed by
//! `launchd` and process-oriented syscalls without changing that execution
//! model:
//!
//! * [`ProcessRecord`] holds the Darwin-visible metadata for one process:
//!   identity (`pid`/`ppid`/`pgid`/`sid`), credentials (real/effective/saved
//!   uid/gid plus supplementary groups), resource limits, umask, cwd/root,
//!   executable path, `argv`/`env`, controlling tty, start/exec times, state,
//!   wait status, rusage, children/thread ownership, audit token references,
//!   persona/coalition ids, Mach task-port name, and descriptor-table
//!   ownership notes.
//! * [`ProcessTable`] owns the records keyed by pid and implements Darwin's
//!   sequential pid allocation with wrap-around (pid 1 is reserved for init
//!   and never allocated), parent/children links, zombie reaping and orphan
//!   reparenting to pid 1.
//! * [`ProcessHost`] is the supervisor/runtime hook used by `fork`, `vfork`
//!   and `posix_spawn`. The kernel creates the child record, signal snapshot
//!   and single-thread snapshot, then asks the host to start a worker. With
//!   no host installed, those syscalls return `ENOSYS` (matching the
//!   pre-process-model behavior) and leave the current process untouched.
//! * [`SpawnRequest`] / [`ExecRequest`] are the serialisable contracts a
//!   supervisor uses to build a child `Kernel`/execution worker. The host
//!   also receives `&mut Kernel` so it can copy VM/VFS state itself (the
//!   kernel's [`crate::memory::GuestMemory`] and [`macsandbox_vfs::Vfs`] are
//!   not cloneable here; `fork` is copy-on-write in Darwin and the supervisor
//!   owns the actual second address space).
//!
//! # Current-process mirroring
//!
//! Existing subsystems read and write the legacy [`Kernel`] fields (`pid`,
//! `ppid`, `pgid`, `uid`, `euid`, `svuid`, `gid`, `egid`, `svgid`,
//! `exec_path`, `process_name`, `limits`, `signals`, `threads`, ...). Those
//! fields remain authoritative for the live process; the table record for
//! the current pid is refreshed from them by
//! [`Kernel::sync_current_process`] before every process-table operation and
//! by [`Kernel::current_process_snapshot`] for read-only inspection. Fields
//! that have no legacy counterpart (`sid`, `umask`, `argv`, `env`, `groups`,
//! `children`, `rusage`, ...) live in the record and survive the sync.
//!
//! # PID 1 / init
//!
//! Pid 1 is special: it is never allocated by [`ProcessTable::allocate_pid`],
//! ordinary signals from other processes are refused (see
//! [`crate::signals::can_signal`]), orphaned children are reparented to it,
//! and [`Kernel::configure_init_process`] configures the running guest as
//! root init (`/sbin/launchd`). A placeholder init record is created lazily
//! when an orphan needs a parent so the default single-process setup still
//! reports exactly one process in `kern.proc.all`.
//!
//! # Descriptor-table ownership
//!
//! The kernel owns one [`macsandbox_vfs::Vfs`] for the running process. The
//! table does not clone descriptor tables; each child record carries
//! [`FdOwnership`] telling the supervisor who owns the child's table
//! (`SupervisorWorker` for a spawned child) and whether CLOEXEC/CLOFORK
//! defaults were requested. The supervisor is responsible for cloning the
//! parent's open file descriptions into the child worker's VFS and applying
//! the validated [`SpawnFileAction`] list and CLOEXEC/CLOFORK flags; the
//! kernel validates the action blob and exposes it on [`SpawnRequest`].

use std::collections::{BTreeMap, BTreeSet};

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::limits::{RLIMIT_NLIMITS, Rlimit, default_limits};
use crate::ports::TASK_SELF_PORT;
use crate::signals::{
    CLD_CONTINUED, CLD_DUMPED, CLD_EXITED, CLD_KILLED, CLD_STOPPED, SIGHUP, SIGCHLD, SIGCONT,
    SigInfo, SignalCred, SignalState,
};
use crate::threads::ThreadTable;
use crate::{Kernel, Workqueue};

/// First pid that can be allocated (pid 1 is reserved for init).
pub const PID_MIN: i32 = 2;
/// Largest pid on Darwin (`PID_MAX` in `bsd/sys/proc.h`).
pub const PID_MAX: i32 = 99_999;
/// Default process-table capacity (`kern.maxproc`-style).
pub const DEFAULT_MAX_PROCESSES: usize = 2048;

// ---------------------------------------------------------------------------
// Process state / exit status / wait events
// ---------------------------------------------------------------------------

/// Process state as reported through `p_stat` / `proc_bsd*info.pbi_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessState {
    /// Runnable (Darwin `SRUN` = 2).
    Runnable,
    /// Born suspended (`POSIX_SPAWN_START_SUSPENDED`) or parked by a
    /// supervisor; reported as `SSTOP` until resumed.
    Suspended,
    /// Job-control stopped (Darwin `SSTOP` = 4).
    Stopped,
    /// Exited and waiting to be reaped by its parent (Darwin `SZOMB` = 5).
    Zombie,
}

impl ProcessState {
    /// Darwin `p_stat` value (`SRUN`, `SSTOP`, `SZOMB`).
    pub fn as_darwin_stat(self) -> u32 {
        match self {
            ProcessState::Runnable | ProcessState::Suspended => SRUN,
            ProcessState::Stopped => SSTOP,
            ProcessState::Zombie => SZOMB,
        }
    }

    /// True when the process is still alive (runnable or stopped).
    pub fn is_alive(self) -> bool {
        !matches!(self, ProcessState::Zombie)
    }

    pub fn is_zombie(self) -> bool {
        matches!(self, ProcessState::Zombie)
    }
}

/// How a process terminated. Encoded into the wait status word with
/// `(code & 0xff) << 8` for normal exits and `signal | core<<7` for signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitStatus {
    /// `exit(code)` / `_exit(code)`.
    Exited(i32),
    /// Killed by a signal (`core` sets `WCOREFLAG` 0x80).
    Signaled { signal: u32, core: bool },
}

impl ExitStatus {
    /// `int` wait status returned by `wait4(2)`.
    pub fn wait_status(self) -> i32 {
        match self {
            ExitStatus::Exited(code) => (code & 0xff) << 8,
            ExitStatus::Signaled { signal, core } => {
                (signal & 0x7f) as i32 | if core { 0x80 } else { 0 }
            }
        }
    }

    /// The `si_status`/`si_code` pair reported by `waitid(2)`.
    pub fn waitid_code_status(self) -> (i32, i32) {
        match self {
            ExitStatus::Exited(code) => (CLD_EXITED, code & 0x00ff_ffff),
            ExitStatus::Signaled { signal, core } => {
                let code = if core { CLD_DUMPED } else { CLD_KILLED };
                (code, signal as i32)
            }
        }
    }

    /// Shell-style status (`code` for normal exit, `128 + signal` when
    /// signalled), matching the runtime's `SyscallOutcome::Exit` convention.
    pub fn shell_code(self) -> i32 {
        match self {
            ExitStatus::Exited(code) => code,
            ExitStatus::Signaled { signal, .. } => 128 + signal as i32,
        }
    }

    /// Signal number if terminated by a signal.
    pub fn signal(self) -> Option<u32> {
        match self {
            ExitStatus::Signaled { signal, .. } => Some(signal),
            ExitStatus::Exited(_) => None,
        }
    }
}

/// Decoded wait status helpers (`WIF*` macros from Darwin `sys/wait.h`).
pub mod wait_status {
    /// `WIFEXITED(status)`.
    pub fn exited(status: i32) -> bool {
        status & 0x7f == 0
    }

    /// `WEXITSTATUS(status)`.
    pub fn exit_status(status: i32) -> i32 {
        (status >> 8) & 0xff
    }

    /// `WIFSIGNALED(status)`.
    pub fn signaled(status: i32) -> bool {
        let low = status & 0x7f;
        low != 0 && low != 0x7f
    }

    /// `WTERMSIG(status)`.
    pub fn term_sig(status: i32) -> u32 {
        (status & 0x7f) as u32
    }

    /// `WCOREDUMP(status)`.
    pub fn core_dumped(status: i32) -> bool {
        status & 0x80 != 0
    }

    /// `WIFSTOPPED(status)`.
    pub fn stopped(status: i32) -> bool {
        status & 0x7f == 0x7f && ((status >> 8) & 0xff) != 0x13
    }

    /// `WSTOPSIG(status)`.
    pub fn stop_sig(status: i32) -> u32 {
        ((status >> 8) & 0xff) as u32
    }

    /// `WIFCONTINUED(status)`.
    pub fn continued(status: i32) -> bool {
        status & 0x7f == 0x7f && ((status >> 8) & 0xff) == 0x13
    }

    /// `W_STOPCODE(sig)`.
    pub fn stop_code(sig: u32) -> i32 {
        ((sig & 0xff) as i32) << 8 | 0x7f
    }
}

/// State-change event reported by the host/supervisor (or synthesized by a
/// signal delivered to a non-running process) for a child process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildEvent {
    /// Normal exit with the raw status passed to `exit`/`_exit`.
    Exited(i32),
    /// Terminated by a signal.
    Signaled { signal: u32, core: bool },
    /// Job-control stop by `signal`.
    Stopped(u32),
    /// Resumed after a stop (`SIGCONT`).
    Continued,
}

impl ChildEvent {
    fn exit_status(self) -> Option<ExitStatus> {
        match self {
            ChildEvent::Exited(code) => Some(ExitStatus::Exited(code)),
            ChildEvent::Signaled { signal, core } => Some(ExitStatus::Signaled { signal, core }),
            _ => None,
        }
    }

    /// `(si_code, si_status)` for a `SIGCHLD` `siginfo_t` / wait status.
    pub fn sigchld_code_status(self) -> (i32, i32) {
        match self {
            ChildEvent::Exited(code) => (CLD_EXITED, code & 0x00ff_ffff),
            ChildEvent::Signaled { signal, core } => {
                (if core { CLD_DUMPED } else { CLD_KILLED }, signal as i32)
            }
            ChildEvent::Stopped(sig) => (CLD_STOPPED, sig as i32),
            ChildEvent::Continued => (CLD_CONTINUED, SIGCONT as i32),
        }
    }

    /// `int` wait status for `wait4`.
    pub fn wait_status(self) -> i32 {
        match self {
            ChildEvent::Exited(code) => (code & 0xff) << 8,
            ChildEvent::Signaled { signal, core } => {
                (signal & 0x7f) as i32 | if core { 0x80 } else { 0 }
            }
            ChildEvent::Stopped(sig) => wait_status::stop_code(sig),
            ChildEvent::Continued => wait_status::stop_code(SIGCONT),
        }
    }
}

/// Errors from table operations; mapped to Darwin errno by callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessError {
    NoSuchProcess,
    TableFull,
    AlreadyExists,
    InvalidArgument,
    PermissionDenied,
}

impl ProcessError {
    pub fn errno(self) -> u64 {
        match self {
            ProcessError::NoSuchProcess => ESRCH,
            ProcessError::TableFull => EAGAIN,
            ProcessError::AlreadyExists => EEXIST,
            ProcessError::InvalidArgument => EINVAL,
            ProcessError::PermissionDenied => EPERM,
        }
    }
}

// ---------------------------------------------------------------------------
// rusage / timeval
// ---------------------------------------------------------------------------

/// Darwin `struct timeval` (16 bytes on LP64).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Timeval {
    pub sec: i64,
    pub usec: i32,
}

impl Timeval {
    pub fn new(sec: i64, usec: i32) -> Self {
        Self { sec, usec }
    }

    pub fn from_duration(d: std::time::Duration) -> Self {
        Self {
            sec: d.as_secs().min(i64::MAX as u64) as i64,
            usec: d.subsec_micros() as i32,
        }
    }

    pub fn write_to(&self, out: &mut [u8]) {
        out[0..8].copy_from_slice(&self.sec.to_le_bytes());
        out[8..12].copy_from_slice(&self.usec.to_le_bytes());
        out[12..16].fill(0);
    }
}

/// Darwin `struct rusage` (144 bytes on LP64).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rusage {
    pub utime: Timeval,
    pub stime: Timeval,
    pub maxrss: i64,
    pub ixrss: i64,
    pub idrss: i64,
    pub isrss: i64,
    pub minflt: i64,
    pub majflt: i64,
    pub nswap: i64,
    pub inblock: i64,
    pub oublock: i64,
    pub msgsnd: i64,
    pub msgrcv: i64,
    pub nsignals: i64,
    pub nvcsw: i64,
    pub nivcsw: i64,
}

impl Rusage {
    pub const SIZE: usize = 144;

    /// Encodes the LP64 `struct rusage` (144 bytes).
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        self.utime.write_to(&mut out[0..16]);
        self.stime.write_to(&mut out[16..32]);
        let fields = [
            self.maxrss,
            self.ixrss,
            self.idrss,
            self.isrss,
            self.minflt,
            self.majflt,
            self.nswap,
            self.inblock,
            self.oublock,
            self.msgsnd,
            self.msgrcv,
            self.nsignals,
            self.nvcsw,
            self.nivcsw,
        ];
        for (i, value) in fields.iter().enumerate() {
            let off = 32 + i * 8;
            out[off..off + 8].copy_from_slice(&value.to_le_bytes());
        }
        out
    }

    /// Accumulates another rusage record (used for `RUSAGE_CHILDREN`).
    pub fn add(&mut self, other: &Rusage) {
        self.utime = add_timeval(self.utime, other.utime);
        self.stime = add_timeval(self.stime, other.stime);
        self.maxrss = self.maxrss.max(other.maxrss);
        self.ixrss = self.ixrss.saturating_add(other.ixrss);
        self.idrss = self.idrss.saturating_add(other.idrss);
        self.isrss = self.isrss.saturating_add(other.isrss);
        self.minflt = self.minflt.saturating_add(other.minflt);
        self.majflt = self.majflt.saturating_add(other.majflt);
        self.nswap = self.nswap.saturating_add(other.nswap);
        self.inblock = self.inblock.saturating_add(other.inblock);
        self.oublock = self.oublock.saturating_add(other.oublock);
        self.msgsnd = self.msgsnd.saturating_add(other.msgsnd);
        self.msgrcv = self.msgrcv.saturating_add(other.msgrcv);
        self.nsignals = self.nsignals.saturating_add(other.nsignals);
        self.nvcsw = self.nvcsw.saturating_add(other.nvcsw);
        self.nivcsw = self.nivcsw.saturating_add(other.nivcsw);
    }
}

fn add_timeval(a: Timeval, b: Timeval) -> Timeval {
    let mut usec = a.usec.saturating_add(b.usec);
    let mut sec = a.sec.saturating_add(b.sec);
    if usec >= 1_000_000 {
        usec -= 1_000_000;
        sec = sec.saturating_add(1);
    }
    Timeval { sec, usec }
}

// ---------------------------------------------------------------------------
// Descriptor-table ownership notes
// ---------------------------------------------------------------------------

/// Who owns a process's file-descriptor table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdTableOwner {
    /// No VFS attached to the kernel; only the console descriptors exist.
    ConsoleOnly,
    /// The current [`Kernel`]'s single `Vfs` owns the descriptor table.
    KernelVfs,
    /// A supervisor worker owns a separate VFS/descriptor table for the
    /// spawned child (the kernel only holds metadata).
    SupervisorWorker,
}

/// Per-process descriptor-table ownership notes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdOwnership {
    pub owner: FdTableOwner,
    /// True when a VFS was attached on the parent when this record was made.
    pub vfs_attached: bool,
    pub cwd: String,
    pub root: String,
    /// `POSIX_SPAWN_CLOEXEC_DEFAULT`: supervisor closes every fd without an
    /// explicit `PSFA_INHERIT` action in the child before running the image.
    pub cloexec_default: bool,
    /// `POSIX_SPAWN_CLOFORK_DEFAULT` (extension bit accepted alongside the
    /// private HIGH_BITS_ASLR bit): supervisor closes FD_CLOFORK descriptors
    /// while cloning the table on fork.
    pub clofork_default: bool,
}

impl Default for FdOwnership {
    fn default() -> Self {
        Self {
            owner: FdTableOwner::ConsoleOnly,
            vfs_attached: false,
            cwd: "/".to_string(),
            root: "/".to_string(),
            cloexec_default: false,
            clofork_default: false,
        }
    }
}

/// Audit-token references carried by a process. The token itself is
/// `(auid, euid, egid, ruid, rgid, pid, asid, pidversion)`; these are the
/// parts that do not already come from the credential fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditRef {
    pub auid: u32,
    pub asid: u32,
    pub pidversion: u32,
}

impl Default for AuditRef {
    fn default() -> Self {
        Self {
            auid: crate::identity::AU_DEFAUDITID,
            asid: crate::identity::DEFAULT_AUDIT_SESSION_ID,
            pidversion: crate::identity::PID_VERSION,
        }
    }
}

// ---------------------------------------------------------------------------
// ProcessRecord
// ---------------------------------------------------------------------------

/// Complete kernel-side metadata for one process.
#[derive(Debug, Clone)]
pub struct ProcessRecord {
    pub pid: i32,
    pub ppid: i32,
    pub pgid: i32,
    pub sid: i32,

    // Credentials: real, effective, saved (uid/suid and gid/sgid).
    pub ruid: u32,
    pub euid: u32,
    pub suid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub sgid: u32,
    /// Supplementary groups (`setgroups`/`getgroups`).
    pub groups: Vec<u32>,
    /// `issetugid()`: set when credentials or groups change after exec.
    pub ugid_tainted: bool,

    pub limits: [Rlimit; RLIMIT_NLIMITS],
    pub umask: u32,

    // Filesystem / image identity.
    pub cwd: String,
    pub root: String,
    pub exec_path: String,
    pub process_name: String,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub controlling_tty: Option<String>,

    // Time / accounting.
    /// Nanoseconds since kernel start when the process was created.
    pub start_time_ns: u64,
    /// Nanoseconds since kernel start of the most recent exec.
    pub exec_time_ns: Option<u64>,
    pub rusage: Rusage,
    /// Accumulated rusage of reaped children (`RUSAGE_CHILDREN`).
    pub children_rusage: Rusage,

    // Lifecycle state.
    pub state: ProcessState,
    /// Exit status; `Some` exactly when the process has exited.
    pub exit: Option<ExitStatus>,
    /// Signal that stopped the process (`state == Stopped`).
    pub stop_signal: Option<u32>,
    /// `P_LWAITED`: a stop event has already been reported by wait4/waitid.
    pub stop_reported: bool,
    /// `P_CONTINUED`: process resumed since last wait reporting.
    pub continued: bool,

    // Relationships / ownership.
    pub children: BTreeSet<i32>,
    /// Thread ids owned by this process (the current thread table's active
    /// records for the running process; `{1}` for a fresh child).
    pub thread_ids: BTreeSet<u64>,

    // Security/shared-table references.
    pub audit: AuditRef,
    /// Code-signing identity snapshot (used by cross-process
    /// `csops_audittoken` queries and published through the supervisor
    /// broker).
    pub code_sign: crate::identity::CodeSignSnapshot,
    pub persona_id: u32,
    pub coalition_id: u64,
    /// Mach task port name in this task's own port namespace
    /// (`TASK_SELF_PORT`, 0x203).
    pub task_port: u32,
    /// Opaque worker handle returned by [`ProcessHost::spawn_child`].
    pub host_handle: Option<u64>,

    // Signal state (dispositions, masks, pending bits, altstack, ...).
    pub signals: SignalState,

    // Scheduling / spawn attributes.
    pub nice: i32,
    pub priority: i32,
    pub background: bool,
    pub qos_clamp: u64,
    pub darwin_role: i32,
    pub binprefs: [i32; 4],
    /// Last applied spawn attribute flags (0 for fork/execve).
    pub spawn_flags: u16,

    /// True for pid 1 (`launchd` / init).
    pub is_init: bool,

    /// Who owns the descriptor table (see module docs).
    pub fds: FdOwnership,
}

impl ProcessRecord {
    /// Creates a root-credential process record with default limits and
    /// empty argv/env. Callers normally use [`Kernel::configure_init_process`]
    /// or the fork/posix_spawn paths; tests/supervisors may use this to
    /// install synthetic records with [`Kernel::install_process`].
    pub fn new(pid: i32, ppid: i32, exec_path: impl Into<String>) -> Self {
        let path = exec_path.into();
        let name = basename_of(&path);
        let is_init = pid == 1;
        Self {
            pid,
            ppid,
            pgid: pid,
            sid: pid,
            ruid: 0,
            euid: 0,
            suid: 0,
            rgid: 0,
            egid: 0,
            sgid: 0,
            groups: Vec::new(),
            ugid_tainted: false,
            limits: default_limits(),
            umask: 0o022,
            cwd: "/".to_string(),
            root: "/".to_string(),
            argv: vec![name.clone()],
            env: Vec::new(),
            exec_path: path,
            process_name: name,
            controlling_tty: None,
            start_time_ns: 0,
            exec_time_ns: None,
            rusage: Rusage::default(),
            children_rusage: Rusage::default(),
            state: ProcessState::Runnable,
            exit: None,
            stop_signal: None,
            stop_reported: false,
            continued: false,
            children: BTreeSet::new(),
            thread_ids: BTreeSet::from([1]),
            audit: AuditRef::default(),
            code_sign: crate::identity::CodeSignSnapshot::default(),
            persona_id: crate::identity::DEFAULT_PERSONA_ID,
            coalition_id: crate::identity::DEFAULT_COALITION_ID,
            task_port: TASK_SELF_PORT,
            host_handle: None,
            signals: SignalState::default(),
            nice: 0,
            priority: 31,
            background: false,
            qos_clamp: 0,
            darwin_role: 0,
            binprefs: [0; 4],
            spawn_flags: 0,
            is_init,
            fds: FdOwnership::default(),
        }
    }

    /// True when the process has exited and is waiting to be reaped.
    pub fn is_zombie(&self) -> bool {
        self.state == ProcessState::Zombie
    }

    /// True when the process has not exited.
    pub fn is_alive(&self) -> bool {
        self.state.is_alive()
    }

    /// True when this process is the session leader (`sid == pid`).
    pub fn is_session_leader(&self) -> bool {
        self.sid == self.pid
    }

    /// True when this process is the leader of its process group.
    pub fn is_pgrp_leader(&self) -> bool {
        self.pgid == self.pid
    }

    /// Credentials for [`crate::signals::can_signal`].
    pub fn signal_cred(&self) -> SignalCred {
        SignalCred {
            pid: self.pid,
            uid: self.ruid,
            euid: self.euid,
            svuid: self.suid,
            sid: self.sid,
        }
    }

    /// Wait status word for this process (`0` if not exited).
    pub fn wait_status(&self) -> i32 {
        self.exit.map(ExitStatus::wait_status).unwrap_or(0)
    }

    /// Current effective uid (`geteuid`).
    pub fn uid(&self) -> u32 {
        self.euid
    }

    /// Real uid (`getuid`).
    pub fn real_uid(&self) -> u32 {
        self.ruid
    }

    /// Saved uid.
    pub fn saved_uid(&self) -> u32 {
        self.suid
    }

    /// Current effective gid (`getegid`).
    pub fn gid(&self) -> u32 {
        self.egid
    }

    /// Real gid (`getgid`).
    pub fn real_gid(&self) -> u32 {
        self.rgid
    }

    /// Saved gid.
    pub fn saved_gid(&self) -> u32 {
        self.sgid
    }

    /// Builds a fork child record from this one: same credentials, limits,
    /// umask, cwd/root, argv/env, path, nice, spawn attributes and signal
    /// dispositions; fresh pid/ppid, empty children/rusage, single thread.
    /// The caller substitutes the live parent signal state via
    /// [`SignalState::forked_child`].
    pub fn fork_child(&self, child_pid: i32, now_ns: u64) -> Self {
        let mut child = self.clone();
        child.pid = child_pid;
        child.ppid = self.pid;
        child.pgid = self.pgid;
        child.sid = self.sid;
        child.children.clear();
        child.thread_ids = BTreeSet::from([1]);
        child.task_port = TASK_SELF_PORT;
        child.host_handle = None;
        child.start_time_ns = now_ns;
        child.exec_time_ns = None;
        child.rusage = Rusage::default();
        child.children_rusage = Rusage::default();
        child.state = ProcessState::Runnable;
        child.exit = None;
        child.stop_signal = None;
        child.stop_reported = false;
        child.continued = false;
        child.ugid_tainted = self.ugid_tainted;
        child.signals = self.signals.forked_child();
        child.is_init = child_pid == 1;
        child.spawn_flags = 0;
        child.fds.owner = FdTableOwner::SupervisorWorker;
        child.fds.cloexec_default = false;
        child.fds.clofork_default = false;
        child
    }

    /// Refreshes the record fields that are mirrored from the legacy
    /// [`Kernel`] fields of the running process. Fields without a legacy
    /// counterpart are left untouched.
    pub(crate) fn overlay_from_kernel(&mut self, kernel: &Kernel) {
        self.pid = kernel.pid;
        self.ppid = kernel.ppid;
        self.pgid = kernel.pgid;
        self.sid = kernel.sid;
        self.ruid = kernel.uid;
        self.euid = kernel.euid;
        self.suid = kernel.svuid;
        self.rgid = kernel.gid;
        self.egid = kernel.egid;
        self.sgid = kernel.svgid;
        self.limits = kernel.limits;
        self.exec_path = kernel.exec_path.clone();
        self.process_name = kernel.process_name.clone();
        if self.process_name.is_empty() {
            self.process_name = basename_of(&self.exec_path);
        }
        if let Some(vfs) = &kernel.vfs {
            self.cwd = vfs.getcwd().to_string();
            self.fds.owner = FdTableOwner::KernelVfs;
            self.fds.vfs_attached = true;
        } else {
            self.fds.owner = FdTableOwner::ConsoleOnly;
            self.fds.vfs_attached = false;
        }
        self.fds.cwd = self.cwd.clone();
        self.fds.root = self.root.clone();
        self.signals = kernel.signals.clone();
        self.code_sign = kernel.code_sign_snapshot();
        self.thread_ids = kernel
            .threads
            .records()
            .filter(|t| t.is_active())
            .map(|t| t.tid)
            .collect();
        if self.thread_ids.is_empty() {
            self.thread_ids.insert(kernel.threads.current_tid());
        }
        if self.state != ProcessState::Zombie {
            self.state = if kernel.signals.stopped {
                ProcessState::Stopped
            } else if self.state == ProcessState::Suspended {
                ProcessState::Suspended
            } else {
                ProcessState::Runnable
            };
        }
        if self.audit == AuditRef::default() {
            self.audit = AuditRef {
                auid: kernel.identity.audit_auid,
                asid: kernel.identity.audit_asid,
                pidversion: crate::identity::PID_VERSION,
            };
        }
        if self.persona_id == 0 {
            self.persona_id = kernel.identity.current_persona;
        }
        if self.coalition_id == 0 {
            self.coalition_id = kernel.identity.current_coalition;
        }
        self.is_init = self.pid == 1;
    }

    /// Encodes `struct proc_bsdshortinfo` (64 bytes) for this record.
    pub fn encode_bsdshortinfo(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..4].copy_from_slice(&(self.pid as u32).to_le_bytes());
        out[4..8].copy_from_slice(&(self.ppid as u32).to_le_bytes());
        out[8..12].copy_from_slice(&(self.pgid as u32).to_le_bytes());
        out[12..16].copy_from_slice(&self.state.as_darwin_stat().to_le_bytes());
        let comm = self.process_name.as_bytes();
        let comm_len = comm.len().min(MAXCOMLEN - 1);
        out[16..16 + comm_len].copy_from_slice(&comm[..comm_len]);
        // Keep the historical short-info flags value (`PROC_FLAG_LP64`) for
        // single-process compatibility.
        out[32..36].copy_from_slice(&PROC_FLAG_LP64.to_le_bytes());
        out[36..40].copy_from_slice(&self.euid.to_le_bytes());
        out[40..44].copy_from_slice(&self.egid.to_le_bytes());
        out[44..48].copy_from_slice(&self.ruid.to_le_bytes());
        out[48..52].copy_from_slice(&self.rgid.to_le_bytes());
        out[52..56].copy_from_slice(&self.suid.to_le_bytes());
        out[56..60].copy_from_slice(&self.sgid.to_le_bytes());
        out
    }

    /// Encodes `struct proc_bsdinfo` (136 bytes) for this record.
    pub fn encode_bsdinfo(&self, boot_secs: u64, boot_usecs: u32) -> [u8; 136] {
        let mut out = [0u8; 136];
        let mut flags = PROC_FLAG_LP64;
        if self.is_init {
            flags |= PROC_FLAG_SYSTEM;
        }
        if self.sid == self.pid {
            flags |= 0x20; // PROC_FLAG_SLEADER
        }
        if self.ugid_tainted {
            flags |= 0x2000; // PROC_FLAG_PSUGID
        }
        if self.controlling_tty.is_some() {
            flags |= 0x80; // PROC_FLAG_CONTROLT
        }
        out[0..4].copy_from_slice(&flags.to_le_bytes());
        out[4..8].copy_from_slice(&self.state.as_darwin_stat().to_le_bytes());
        out[8..12].copy_from_slice(&(self.wait_status() as u32).to_le_bytes());
        out[12..16].copy_from_slice(&(self.pid as u32).to_le_bytes());
        out[16..20].copy_from_slice(&(self.ppid as u32).to_le_bytes());
        out[20..24].copy_from_slice(&self.euid.to_le_bytes());
        out[24..28].copy_from_slice(&self.egid.to_le_bytes());
        out[28..32].copy_from_slice(&self.ruid.to_le_bytes());
        out[32..36].copy_from_slice(&self.rgid.to_le_bytes());
        out[36..40].copy_from_slice(&self.suid.to_le_bytes());
        out[40..44].copy_from_slice(&self.sgid.to_le_bytes());
        let comm = self.process_name.as_bytes();
        let comm_len = comm.len().min(MAXCOMLEN - 1);
        out[48..48 + comm_len].copy_from_slice(&comm[..comm_len]);
        let name_len = comm.len().min(2 * MAXCOMLEN - 1);
        out[64..64 + name_len].copy_from_slice(&comm[..name_len]);
        out[96..100].copy_from_slice(&3u32.to_le_bytes()); // pbi_nfiles (console std fds)
        out[100..104].copy_from_slice(&(self.pgid as u32).to_le_bytes());
        out[104..108].copy_from_slice(&0u32.to_le_bytes()); // pbi_pjobc
        out[108..112].copy_from_slice(&u32::MAX.to_le_bytes()); // e_tdev: no tty
        out[112..116].copy_from_slice(&0u32.to_le_bytes()); // e_tpgid
        out[116..120].copy_from_slice(&self.nice.to_le_bytes());
        let start_ns = self.start_time_ns;
        let start_secs = boot_secs.saturating_add(start_ns / 1_000_000_000);
        let start_usecs = (boot_usecs as u64 + (start_ns % 1_000_000_000) / 1_000).min(999_999);
        out[120..128].copy_from_slice(&start_secs.to_le_bytes());
        out[128..136].copy_from_slice(&start_usecs.to_le_bytes());
        out
    }

    /// Encodes the audit token (`audit_token_t`, 8 u32s / 32 bytes).
    pub fn encode_audit_token(&self) -> [u8; 32] {
        let token = [
            self.audit.auid,
            self.euid,
            self.egid,
            self.ruid,
            self.rgid,
            self.pid as u32,
            self.audit.asid,
            self.audit.pidversion,
        ];
        let mut out = [0u8; 32];
        for (i, v) in token.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        out
    }
}

/// Final path component of a guest executable path (or `"guest"`).
pub fn basename_of(path: &str) -> String {
    path.rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("guest")
        .to_string()
}

// ---------------------------------------------------------------------------
// ProcessTable
// ---------------------------------------------------------------------------

/// Kernel process table keyed by pid.
#[derive(Debug, Clone)]
pub struct ProcessTable {
    records: BTreeMap<i32, ProcessRecord>,
    /// Next candidate pid handed out by [`Self::allocate_pid`].
    pub next_pid: i32,
    /// Highest pid that may be allocated.
    pub pid_max: i32,
    /// Maximum number of records (`kern.maxproc`-like capacity).
    pub max_processes: usize,
    /// Pid of the record mirroring the Kernel's live legacy fields. If the
    /// Kernel's `pid` field is changed directly, the stale mirror is dropped
    /// on the next sync so the table keeps one live current process.
    pub mirror_pid: i32,
}

impl Default for ProcessTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessTable {
    /// Creates an empty table. The default candidate pid starts at the
    /// legacy synthetic pid (1000); the first allocation skips used pids.
    pub fn new() -> Self {
        Self {
            records: BTreeMap::new(),
            next_pid: 1000,
            pid_max: PID_MAX,
            max_processes: DEFAULT_MAX_PROCESSES,
            mirror_pid: 0,
        }
    }

    /// Overrides the capacity and pid ceiling (used by tests and the
    /// supervisor when configuring a small process universe).
    pub fn set_limits(&mut self, max_processes: usize, pid_max: i32) {
        self.max_processes = max_processes;
        self.pid_max = pid_max.max(PID_MIN + 1);
        self.next_pid = self.next_pid.clamp(PID_MIN, self.pid_max);
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn contains(&self, pid: i32) -> bool {
        self.records.contains_key(&pid)
    }

    pub fn get(&self, pid: i32) -> Option<&ProcessRecord> {
        self.records.get(&pid)
    }

    pub fn get_mut(&mut self, pid: i32) -> Option<&mut ProcessRecord> {
        self.records.get_mut(&pid)
    }

    /// Records ordered by ascending pid.
    pub fn records(&self) -> impl Iterator<Item = &ProcessRecord> {
        self.records.values()
    }

    pub fn records_mut(&mut self) -> impl Iterator<Item = &mut ProcessRecord> {
        self.records.values_mut()
    }

    pub fn pids(&self) -> Vec<i32> {
        self.records.keys().copied().collect()
    }

    /// Allocates the next free pid sequentially, skipping pid 1 and existing
    /// records and wrapping from `pid_max` back to [`PID_MIN`]. Returns `None`
    /// when the table is full.
    pub fn allocate_pid(&mut self) -> Option<i32> {
        if self.records.len() >= self.max_processes || self.pid_max < PID_MIN {
            return None;
        }
        let max = self.pid_max.max(PID_MIN);
        let mut candidate = self.next_pid.clamp(PID_MIN, max);
        for _ in 0..(max - PID_MIN + 1) {
            if candidate != 1 && !self.records.contains_key(&candidate) {
                self.next_pid = if candidate >= max {
                    PID_MIN
                } else {
                    candidate + 1
                };
                return Some(candidate);
            }
            candidate = if candidate >= max {
                PID_MIN
            } else {
                candidate + 1
            };
        }
        None
    }

    /// Inserts a record without touching parent/child links. Returns the
    /// previous record at that pid, if any.
    pub fn insert_raw(&mut self, record: ProcessRecord) -> Option<ProcessRecord> {
        self.records.insert(record.pid, record)
    }

    /// Inserts a new record and links it into its parent's children set.
    /// Returns `false` if a record with the same pid already exists.
    pub fn insert_record(&mut self, record: ProcessRecord) -> bool {
        let pid = record.pid;
        let ppid = record.ppid;
        if self.records.contains_key(&pid) {
            return false;
        }
        self.records.insert(pid, record);
        if ppid != pid
            && let Some(parent) = self.records.get_mut(&ppid)
        {
            parent.children.insert(pid);
        }
        true
    }

    /// Removes a record and detaches it from its parent's children set.
    pub fn remove_record(&mut self, pid: i32) -> Option<ProcessRecord> {
        let record = self.records.remove(&pid)?;
        if let Some(parent) = self.records.get_mut(&record.ppid) {
            parent.children.remove(&pid);
        }
        Some(record)
    }

    /// Links every existing record whose `ppid == parent` into `parent`'s
    /// children set (used when a placeholder init record is created lazily).
    pub fn relink_children(&mut self, parent: i32) {
        let children: Vec<i32> = self
            .records
            .values()
            .filter(|r| r.ppid == parent && r.pid != parent)
            .map(|r| r.pid)
            .collect();
        if let Some(record) = self.records.get_mut(&parent) {
            for child in children {
                record.children.insert(child);
            }
        }
    }

    /// Reparents all children of `parent` to `new_parent` (pid 1 for
    /// orphans) and links them into the new parent's children set.
    pub fn reparent_children(&mut self, parent: i32, new_parent: i32) -> Vec<i32> {
        let children: Vec<i32> = match self.records.get(&parent) {
            Some(record) => record.children.iter().copied().collect(),
            None => self
                .records
                .values()
                .filter(|r| r.ppid == parent)
                .map(|r| r.pid)
                .collect(),
        };
        for child_pid in &children {
            if let Some(child) = self.records.get_mut(child_pid) {
                if child.ppid == parent {
                    child.ppid = new_parent;
                }
                if *child_pid == new_parent {
                    child.ppid = 0;
                }
            }
        }
        if let Some(record) = self.records.get_mut(&parent) {
            record.children.clear();
        }
        let link_children: Vec<i32> = children
            .iter()
            .copied()
            .filter(|c| *c != new_parent && self.records.contains_key(c))
            .collect();
        if let Some(new_rec) = self.records.get_mut(&new_parent) {
            for child_pid in link_children {
                new_rec.children.insert(child_pid);
            }
        }
        children
    }

    /// Iterates over records in no particular order (BTreeMap order by pid).
    pub fn iter(&self) -> impl Iterator<Item = (i32, &ProcessRecord)> {
        self.records.iter().map(|(pid, rec)| (*pid, rec))
    }
}

// ---------------------------------------------------------------------------
// posix_spawn attributes / file actions / host contract
// ---------------------------------------------------------------------------

// `bsd/sys/spawn.h` flag values.
pub const POSIX_SPAWN_RESETIDS: u16 = 0x0001;
pub const POSIX_SPAWN_SETPGROUP: u16 = 0x0002;
pub const POSIX_SPAWN_SETSIGDEF: u16 = 0x0004;
pub const POSIX_SPAWN_SETSIGMASK: u16 = 0x0008;
pub const POSIX_SPAWN_SETEXEC: u16 = 0x0040;
pub const POSIX_SPAWN_START_SUSPENDED: u16 = 0x0080;
pub const POSIX_SPAWN_SETSID: u16 = 0x0400;
pub const POSIX_SPAWN_CLOEXEC_DEFAULT: u16 = 0x4000;
/// Extension accepted as "close-on-fork by default". Shares the bit XNU
/// uses for its private HIGH_BITS_ASLR flag; the sandbox does not randomize
/// address-space layout so recording it here is harmless.
pub const POSIX_SPAWN_CLOFORK_DEFAULT: u16 = 0x8000;

// `bsd/sys/spawn.h` / `spawn_internal.h` sizes.
/// `sizeof(struct _posix_spawnattr)` up to `psa_ports` (the kernel copies
/// this prefix; everything after the pointer fields is optional).
pub const SPAWN_ATTR_PREFIX_SIZE: usize = 192;
/// `sizeof(struct _posix_spawn_args_desc)` (18 pointers/size_t words).
pub const SPAWN_ARGS_DESC_SIZE: usize = 144;
/// `sizeof(struct _posix_spawn_file_actions)` header.
pub const SPAWN_FILE_ACTIONS_HEADER_SIZE: usize = 8;
/// `sizeof(_psfa_action_t)` (`type`+fd + `oflag`+mode+path[PATH_MAX]).
pub const SPAWN_FILE_ACTION_SIZE: usize = 1040;
/// `sizeof(struct _posix_spawn_port_actions)` header.
pub const SPAWN_PORT_ACTIONS_HEADER_SIZE: usize = 8;
/// `sizeof(_ps_port_action_t)`.
pub const SPAWN_PORT_ACTION_SIZE: usize = 24;
/// `sizeof(struct _posix_spawn_persona_info)`.
pub const SPAWN_PERSONA_INFO_SIZE: usize = 88;
/// `sizeof(struct _posix_spawn_posix_cred_info)`.
pub const SPAWN_POSIX_CRED_INFO_SIZE: usize = 344;
/// `NCARGS`/`ARG_MAX`: total bytes for argv + envp strings.
pub const SPAWN_ARG_MAX: usize = 1024 * 1024;

/// `_posix_spawn_persona_info` (88 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaCred {
    pub id: u32,
    pub flags: u32,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub gmuid: u32,
}

/// `_posix_spawn_posix_cred_info` (344 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PosixCred {
    pub flags: u32,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub gmuid: u32,
    pub login: String,
}

pub const POSIX_SPAWN_POSIX_CRED_UID: u32 = 0x0001_0000;
pub const POSIX_SPAWN_POSIX_CRED_GID: u32 = 0x0002_0000;
pub const POSIX_SPAWN_POSIX_CRED_GROUPS: u32 = 0x0004_0000;
pub const POSIX_SPAWN_POSIX_CRED_LOGIN: u32 = 0x0008_0000;

/// Parsed spawn attributes from `struct _posix_spawnattr`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpawnAttributes {
    pub flags: u16,
    pub sigdefault: u32,
    pub sigmask: u32,
    pub pgroup: i32,
    pub binprefs: [i32; 4],
    pub pcontrol: i32,
    pub apptype: i32,
    pub qos_clamp: u64,
    pub darwin_role: i32,
    pub thread_limit: i32,
    pub priority: i32,
    pub memlimit_active: i32,
    pub memlimit_inactive: i32,
    pub port_soft_limit: u32,
    pub port_hard_limit: u32,
    pub filedesc_soft_limit: u32,
    pub filedesc_hard_limit: u32,
    pub options: u32,
    pub persona: Option<PersonaCred>,
    pub posix_cred: Option<PosixCred>,
    pub subsystem_root_path: Option<String>,
    pub port_actions: Vec<SpawnPortAction>,
}

impl SpawnAttributes {
    pub fn has(&self, flag: u16) -> bool {
        self.flags & flag != 0
    }

    /// First non-zero CPU type preference (`psa_binprefs`), or `None`.
    pub fn preferred_cputype(&self) -> Option<i32> {
        self.binprefs.into_iter().find(|c| *c != 0)
    }
}

/// One validated `_psfa_action_t` from `posix_spawn` file actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpawnFileAction {
    Open {
        fd: i32,
        oflag: i32,
        mode: u16,
        path: String,
    },
    Close {
        fd: i32,
    },
    Dup2 {
        fd: i32,
        new_fd: i32,
    },
    Inherit {
        fd: i32,
    },
    FileportDup2 {
        port: u32,
        new_fd: i32,
    },
    Chdir {
        path: String,
    },
    Fchdir {
        fd: i32,
    },
}

/// One validated port action from `posix_spawn` (`_ps_port_action_t`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnPortAction {
    /// `PSPA_SPECIAL` (0), `PSPA_EXCEPTION` (1), `PSPA_AU_SESSION` (2),
    /// `PSPA_IMP_WATCHPORTS` (3), `PSPA_REGISTERED_PORTS` (4), or
    /// `PSPA_PTRAUTH_TASK_PORT` (5).
    pub kind: i32,
    pub mask: u32,
    pub new_port: u32,
    pub behavior: i32,
    pub flavor: i32,
    pub which: i32,
}

/// A request to load/replace a process image. Queued on the kernel for the
/// runtime (`take_pending_exec`) and passed to [`ProcessHost::spawn_child`]
/// / [`ProcessHost::exec_current`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRequest {
    /// Process whose image is being replaced.
    pub pid: i32,
    pub path: String,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub attrs: SpawnAttributes,
    pub file_actions: Vec<SpawnFileAction>,
    /// True for `posix_spawn(... POSIX_SPAWN_SETEXEC)` (spawn replaces the
    /// calling process instead of creating a child).
    pub replace_current: bool,
}

/// Kind of child creation requested through [`ProcessHost`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnKind {
    Fork,
    VFork,
    PosixSpawn,
}

/// Notes describing fork/exec resource inheritance for the supervisor.
/// The actual COW address space and VFS descriptor table are cloned by the
/// host (they live outside the kernel's plain metadata).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkNotes {
    /// Child address space is copy-on-write from the parent.
    pub vm_cow: bool,
    /// Child inherits the parent's VFS root/cwd and open file descriptions;
    /// the worker owns its own descriptor table.
    pub vfs_inherit: bool,
    /// On exec (for `PosixSpawn`) close descriptors flagged `FD_CLOEXEC`
    /// unless the supervisor applies different file actions.
    pub close_cloexec_on_exec: bool,
    /// `POSIX_SPAWN_CLOEXEC_DEFAULT`: close every fd not explicitly
    /// inherited/installed by a file action before starting the image.
    pub cloexec_default: bool,
    /// `POSIX_SPAWN_CLOFORK_DEFAULT` / O_CLOFORK semantics.
    pub clofork_default: bool,
    /// Child starts with exactly one main thread; other threads and
    /// per-process workqueue helper state are not inherited.
    pub threads_reset_to_one: bool,
    /// Child workqueue engine state is fresh (`Workqueue::new()`).
    pub workqueue_reset: bool,
    /// Locks owned by other threads at fork time are gone; only the calling
    /// thread's state (and the kernel's userspace sync objects) survive.
    pub other_thread_locks_gone: bool,
    /// Caught signal dispositions reset to default and pending signals
    /// cleared by the exec/`PosixSpawn` step; ignored dispositions survive.
    pub caught_signals_reset_on_exec: bool,
}

impl Default for ForkNotes {
    fn default() -> Self {
        Self {
            vm_cow: true,
            vfs_inherit: true,
            close_cloexec_on_exec: true,
            cloexec_default: false,
            clofork_default: false,
            threads_reset_to_one: true,
            workqueue_reset: true,
            other_thread_locks_gone: true,
            caught_signals_reset_on_exec: true,
        }
    }
}

/// Snapshot handed to [`ProcessHost::spawn_child`] to create a worker.
#[derive(Debug, Clone)]
pub struct SpawnRequest {
    pub kind: SpawnKind,
    pub child_pid: i32,
    /// Child record (already inserted in the process table when the host is
    /// called; rolled back if the host returns an error).
    pub child: ProcessRecord,
    /// Child thread table snapshot: exactly one main thread (`tid = 1`)
    /// carrying the parent's pthread registration, reset workqueue state.
    pub threads: ThreadTable,
    /// Validated `posix_spawn` file actions (empty for fork/vfork).
    pub file_actions: Vec<SpawnFileAction>,
    /// Image to load for `PosixSpawn`; `None` for fork/vfork (the child
    /// continues the parent image).
    pub exec: Option<ExecRequest>,
    /// Post-fork guest CPU state with the child's fork return value (x0 = 0)
    /// for `Fork`/`VFork`; `None` for `PosixSpawn`.
    pub fork_state: Option<GuestState>,
    /// Calling thread's TSD base (`TPIDRRO_EL0`) at fork time.
    pub fork_cthread_self: u64,
    pub notes: ForkNotes,
}

/// Outcome of [`ProcessHost::spawn_child`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpawnResult {
    /// Opaque supervisor handle stored on the child record.
    pub handle: Option<u64>,
    /// Host requests the child start suspended (in addition to the
    /// `POSIX_SPAWN_START_SUSPENDED` attribute).
    pub suspended: bool,
}

/// Runtime/supervisor hook for forking/spawning real guest workers.
///
/// The kernel calls `spawn_child` after it has validated arguments, created
/// the child record in the process table, and built the snapshot. The host
/// receives `&mut Kernel` (with the host temporarily removed from the
/// kernel, so it may call back into kernel APIs) to copy VM/VFS state and
/// start the child worker. Returning `Err(errno)` makes the calling syscall
/// fail with that errno and rolls the child record back.
pub trait ProcessHost {
    /// Allocates a guest PID for a new child process. Hosts that share a
    /// broker can return process-wide unique PIDs; `None` falls back to the
    /// kernel's local process table.
    fn allocate_pid(&mut self, _kernel: &mut Kernel) -> Option<i32> {
        None
    }

    fn spawn_child(
        &mut self,
        kernel: &mut Kernel,
        request: SpawnRequest,
    ) -> Result<SpawnResult, u64>;

    /// Called after the current process's image metadata has been replaced
    /// by `execve` or `posix_spawn(SETEXEC)`; the runtime should load the
    /// image described by `request` (also available via
    /// [`Kernel::take_pending_exec`]).
    fn exec_current(&mut self, _kernel: &mut Kernel, _request: &ExecRequest) {}

    /// Called when the kernel changes a process state without an explicit
    /// host report (for example a signal delivered to a non-running child,
    /// or the current process exiting). Default: ignore.
    fn on_child_event(&mut self, _kernel: &mut Kernel, _pid: i32, _event: ChildEvent) {}

    /// Called for a non-current process target of `kill(2)` /
    /// `proc_terminate` with the guest signal number. The supervisor can
    /// forward the signal to the child worker. Default: ignore.
    fn signal_child(
        &mut self,
        _kernel: &mut Kernel,
        _pid: i32,
        _signal: u32,
        _sender_pid: i32,
        _sender_uid: u32,
    ) {
    }

    /// Polls the host for child/control events. The runtime calls this at
    /// syscall boundaries (and [`Kernel::poll_process_host`] is public so a
    /// supervisor can pump it explicitly). Default: no-op.
    fn poll(&mut self, _kernel: &mut Kernel) {}

    /// Process records published by other workers through the supervisor
    /// broker, used to merge cross-process visibility into `proc_info` /
    /// `sysctl kern.proc.*` queries. Default: none.
    fn published_processes(&self) -> Vec<ProcessRecord> {
        Vec::new()
    }

    /// True when the host has active workers or a control channel that should
    /// be pumped periodically even while every guest thread is blocked.
    fn needs_poll(&self) -> bool {
        false
    }

    /// Propagates a parent's `setpgid(child, pgid)` to a child worker so its
    /// own kernel and tty job-control checks see the new process group.
    /// Default: no-op (single-process/mock hosts).
    fn set_child_pgid(&mut self, _kernel: &mut Kernel, _pid: i32, _pgid: i32) {}

    /// Routes a signal to a process owned by another host worker through the
    /// supervisor/broker. `privileged` marks kernel-generated tty signals that
    /// bypass the receiver's `can_signal` check. Default: `ENOSYS`.
    fn send_remote_signal(
        &mut self,
        _kernel: &mut Kernel,
        _target_pid: i32,
        _signal: u32,
        _sender: SignalCred,
        _privileged: bool,
    ) -> Result<(), u64> {
        Err(ENOSYS)
    }

    /// Called after the kernel removes a child record (reap or `SA_NOCLDWAIT`)
    /// so the supervisor can remove its published process record. Default:
    /// no-op.
    fn on_child_reaped(&mut self, _kernel: &mut Kernel, _pid: i32) {}
}

/// Signal summary used for `kill`-style reporting: `SigInfo::user`.
pub fn kill_sig_info(sig: u32, sender_pid: i32, sender_uid: u32) -> SigInfo {
    SigInfo::user(sig, sender_pid, sender_uid)
}

/// Fresh per-child thread table for a fork/spawn: one main thread with tid 1
/// and a copy of the parent's pthread registration offsets.
pub fn forked_thread_table(parent: &ThreadTable, child_pid: i32) -> ThreadTable {
    let mut threads = ThreadTable::new(child_pid);
    threads.registration = parent.registration.clone();
    threads
}

/// Fresh workqueue state for a child (helper threads are not inherited).
pub fn forked_workqueue() -> Workqueue {
    Workqueue::new()
}

// ---------------------------------------------------------------------------
// Kernel integration
// ---------------------------------------------------------------------------

impl Kernel {
    /// Builds the current process record from the legacy kernel fields and
    /// the stored record extras, without mutating the table. Useful for
    /// read-only sysctl/proc paths.
    pub fn current_process_snapshot(&self) -> ProcessRecord {
        let mut rec = self
            .processes
            .get(self.pid)
            .cloned()
            .unwrap_or_else(|| ProcessRecord::new(self.pid, self.ppid, self.exec_path.clone()));
        rec.overlay_from_kernel(self);
        rec
    }

    /// All process records with the current pid's record overlaid from the
    /// live legacy fields, ordered by pid. Read-only (no table mutation).
    /// Merges process records published by other workers through the
    /// supervisor broker; local records win on pid conflicts.
    pub fn process_snapshots_sorted(&self) -> Vec<ProcessRecord> {
        let stale_mirror = self.processes.mirror_pid;
        let mut map: std::collections::BTreeMap<i32, ProcessRecord> = self
            .processes
            .records()
            .filter(|r| !(stale_mirror != 0 && stale_mirror != self.pid && r.pid == stale_mirror))
            .map(|r| (r.pid, r.clone()))
            .collect();
        map.insert(self.pid, self.current_process_snapshot());
        if let Some(host) = &self.process_host {
            for rec in host.published_processes() {
                map.entry(rec.pid).or_insert(rec);
            }
        }
        map.into_values().collect()
    }

    /// Looks up a process record by pid, checking the local process table
    /// first and then records published by other workers via the supervisor.
    pub fn snapshot_for_pid(&mut self, pid: i32) -> Option<ProcessRecord> {
        self.sync_current_process();
        if let Some(rec) = self.processes.get(pid) {
            return Some(rec.clone());
        }
        if let Some(host) = &self.process_host {
            return host.published_processes().into_iter().find(|r| r.pid == pid);
        }
        None
    }

    /// Synchronizes the table record for `self.pid` from the legacy kernel
    /// fields (creating the record if needed). Extras without a legacy
    /// counterpart (umask, argv/env, groups, children, rusage, ...) survive.
    pub fn sync_current_process(&mut self) {
        if self.processes.mirror_pid != 0 && self.processes.mirror_pid != self.pid {
            self.processes.remove_record(self.processes.mirror_pid);
        }
        let snap = self.current_process_snapshot();
        self.processes.mirror_pid = self.pid;
        self.processes.insert_raw(snap);
    }

    /// Synced current process record.
    pub fn current_process(&mut self) -> &ProcessRecord {
        self.sync_current_process();
        self.processes
            .get(self.pid)
            .expect("current process record must exist after sync")
    }

    /// Mutable synced current process record. Changes to mirrored fields
    /// (pid/ppid/credentials/limits/...) must also be applied to the legacy
    /// fields to survive the next sync; prefer the syscalls.
    pub fn current_process_mut(&mut self) -> &mut ProcessRecord {
        self.sync_current_process();
        self.processes
            .get_mut(self.pid)
            .expect("current process record must exist after sync")
    }

    /// Synced record for any pid in the table.
    pub fn process_record(&mut self, pid: i32) -> Option<&ProcessRecord> {
        self.sync_current_process();
        self.processes.get(pid)
    }

    /// Inserts a non-current process record (test/supervisor helper). Fails
    /// if the pid is the current process or already exists.
    pub fn install_process(&mut self, record: ProcessRecord) -> bool {
        if record.pid == self.pid {
            return false;
        }
        let pid = record.pid;
        if !self.processes.insert_record(record) {
            return false;
        }
        self.processes.relink_children(pid);
        true
    }

    /// Configures this kernel to represent an adopted child/supervisor
    /// record as its single current process (used by a supervisor when it
    /// builds a fresh `Kernel` for a spawned child).
    pub fn configure_from_record(&mut self, record: ProcessRecord) {
        self.pid = record.pid;
        self.ppid = record.ppid;
        self.pgid = record.pgid;
        self.sid = record.sid;
        self.uid = record.ruid;
        self.euid = record.euid;
        self.svuid = record.suid;
        self.gid = record.rgid;
        self.egid = record.egid;
        self.svgid = record.sgid;
        self.limits = record.limits;
        self.exec_path = record.exec_path.clone();
        self.process_name = record.process_name.clone();
        self.signals = record.signals.clone();
        self.threads = ThreadTable::new(record.pid);
        self.thread = crate::thread::ThreadState::default();
        self.workqueue = Workqueue::new();
        self.pending_exec = None;
        self.processes = ProcessTable::new();
        self.processes.mirror_pid = record.pid;
        self.processes.insert_raw(record);
    }

    /// Configures the current process as root init (pid 1, `/sbin/launchd`):
    /// ppid 0, pgid/sid 1, uid/euid/suid and gid/egid/sgid 0, empty
    /// supplementary groups, umask 022, cwd/root "/", argv `[path]`, empty
    /// env, and the init record marked as system/init. `kern.initproc_spawned`
    /// remains governed by the existing sysctl write path.
    pub fn configure_init_process(&mut self, path: impl Into<String>) {
        let path = path.into();
        let old_pid = self.pid;
        if old_pid != 1 {
            self.processes.remove_record(old_pid);
        }
        self.pid = 1;
        self.ppid = 0;
        self.pgid = 1;
        self.sid = 1;
        self.uid = 0;
        self.euid = 0;
        self.svuid = 0;
        self.gid = 0;
        self.egid = 0;
        self.svgid = 0;
        if let Some(vfs) = &mut self.vfs {
            let _ = vfs.chdir("/");
        }
        self.threads.update_task_pid(1);
        self.exec_path = path.clone();
        self.process_name = basename_of(&path);
        self.sync_current_process();
        let mut rec = self
            .processes
            .get(1)
            .cloned()
            .unwrap_or_else(|| ProcessRecord::new(1, 0, path.clone()));
        let kept_children = rec.children.clone();
        rec.pid = 1;
        rec.ppid = 0;
        rec.pgid = 1;
        rec.sid = 1;
        rec.ruid = 0;
        rec.euid = 0;
        rec.suid = 0;
        rec.rgid = 0;
        rec.egid = 0;
        rec.sgid = 0;
        rec.groups.clear();
        rec.ugid_tainted = false;
        rec.umask = 0o022;
        rec.exec_path = path.clone();
        rec.process_name = basename_of(&path);
        rec.argv = vec![path];
        rec.env.clear();
        rec.cwd = "/".to_string();
        rec.root = "/".to_string();
        rec.controlling_tty = None;
        rec.is_init = true;
        rec.state = ProcessState::Runnable;
        rec.exit = None;
        rec.stop_signal = None;
        rec.stop_reported = false;
        rec.continued = false;
        rec.nice = 0;
        rec.priority = 31;
        rec.background = false;
        rec.qos_clamp = 0;
        rec.darwin_role = 0;
        rec.spawn_flags = 0;
        rec.children = kept_children;
        rec.audit = AuditRef {
            auid: self.identity.audit_auid,
            asid: self.identity.audit_asid,
            pidversion: crate::identity::PID_VERSION,
        };
        rec.persona_id = self.identity.current_persona;
        rec.coalition_id = self.identity.current_coalition;
        self.processes.insert_raw(rec);
        self.sync_current_process();
    }

    /// Refreshes the current record after a credential/group change and
    /// marks `issetugid()` taint when anything actually changed.
    pub(crate) fn after_credential_change(&mut self, changed: bool) {
        self.sync_current_process();
        if changed {
            let pid = self.pid;
            if let Some(rec) = self.processes.get_mut(pid) {
                rec.ugid_tainted = true;
            }
        }
    }

    /// Ensures a pid 1 record exists (lazily created as a root init
    /// placeholder when an orphan needs a parent) and returns it.
    pub fn ensure_init_record(&mut self) -> &mut ProcessRecord {
        if !self.processes.contains(1) {
            let mut rec = ProcessRecord::new(1, 0, "/sbin/launchd");
            rec.argv = vec!["/sbin/launchd".to_string()];
            rec.is_init = true;
            rec.audit = AuditRef {
                auid: self.identity.audit_auid,
                asid: self.identity.audit_asid,
                pidversion: crate::identity::PID_VERSION,
            };
            rec.persona_id = self.identity.current_persona;
            rec.coalition_id = self.identity.current_coalition;
            self.processes.insert_raw(rec);
            self.processes.relink_children(1);
        }
        self.processes
            .get_mut(1)
            .expect("pid 1 record was just ensured")
    }

    /// Installs the supervisor/runtime spawn hook.
    pub fn set_process_host(&mut self, host: Box<dyn ProcessHost>) {
        self.process_host = Some(host);
    }

    /// Removes and returns the installed spawn hook.
    pub fn take_process_host(&mut self) -> Option<Box<dyn ProcessHost>> {
        self.process_host.take()
    }

    pub fn has_process_host(&self) -> bool {
        self.process_host.is_some()
    }

    /// Pumps the installed [`ProcessHost`] (child exit messages, upstream
    /// signal/control commands). Never re-enters itself: the host is taken
    /// out of the kernel while `poll` runs.
    pub fn poll_process_host(&mut self) {
        self.poll_mach_bridge();
        if self.process_host.is_none() {
            return;
        }
        let mut host = self.process_host.take();
        if let Some(h) = host.as_mut() {
            h.poll(self);
        }
        self.process_host = host;
        self.kqueue_activate_ready_workloops();
    }

    /// Current process exit status once its record is a zombie (used by the
    /// runtime to stop executing after a supervisor/upstream kill).
    pub fn current_exit_status(&mut self) -> Option<ExitStatus> {
        self.sync_current_process();
        let rec = self.processes.get(self.pid)?;
        if rec.state == ProcessState::Zombie {
            rec.exit
        } else {
            None
        }
    }

    /// Console redirect backing descriptors (`dup2(fd >= 3, 0..=2)`), used by
    /// a supervisor cloning the descriptor table into a child worker.
    pub fn stdio_redirect_backings(&self) -> [Option<i32>; 3] {
        self.stdio_redirect
    }

    /// Installs a hidden VFS backing descriptor for console slot `slot`
    /// (`0..=2`) after a supervisor cloned the descriptor table. Returns false
    /// when the slot is invalid or the backing descriptor is not open.
    pub fn restore_stdio_redirect(&mut self, slot: usize, backing: i32) -> bool {
        if slot >= 3 || !self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(backing)) {
            return false;
        }
        if let Some(old) = self.stdio_redirect[slot].replace(backing) {
            if let Some(vfs) = self.vfs.as_mut() {
                let _ = vfs.close(old);
            }
            self.signals.forget_fd(old);
        }
        true
    }

    /// Image replacement requested by the most recent successful
    /// `execve`/`posix_spawn(SETEXEC)`. The runtime should consume this
    /// after the syscall returns `Continue` and load the new image.
    pub fn pending_exec(&self) -> Option<&ExecRequest> {
        self.pending_exec.as_ref()
    }

    pub fn take_pending_exec(&mut self) -> Option<ExecRequest> {
        self.pending_exec.take()
    }

    /// Reports an exec performed by another worker for a process in this
    /// kernel's table: updates the mirrored image metadata and posts
    /// `NOTE_EXEC` to any `EVFILT_PROC` watchers (for example launchd's
    /// xpcproxy exec source).
    pub fn report_proc_exec(&mut self, pid: i32, exec_path: &str) {
        if let Some(rec) = self.processes.get_mut(pid) {
            rec.exec_path = exec_path.to_string();
            rec.process_name = basename_of(exec_path);
        }
        self.kqueue_notify_proc_event(pid, NOTE_EXEC, 0);
    }

    /// Records that the current process exited normally or by signal and
    /// transitions it to a zombie (unless its parent requested auto-reap),
    /// reparenting any children to init and notifying the parent with
    /// `SIGCHLD`. The runtime calls this indirectly through `_exit` or
    /// signal delivery; it is public for supervisors that terminate a worker.
    pub fn finish_current_process(&mut self, exit: ExitStatus) {
        self.mark_current_exit(exit);
        let event = match exit {
            ExitStatus::Exited(code) => ChildEvent::Exited(code),
            ExitStatus::Signaled { signal, core } => ChildEvent::Signaled { signal, core },
        };
        let pid = self.pid;
        self.notify_host_child_event(pid, event);
    }

    fn mark_current_exit(&mut self, exit: ExitStatus) {
        self.sync_current_process();
        let pid = self.pid;
        // A session leader's exit hangs up its controlling terminal: detach
        // the session and deliver SIGHUP/SIGCONT to the foreground group.
        if pid != 1 && self.sid == pid {
            self.tty_hangup_session(pid);
        }
        let exit_code = exit.shell_code();
        self.kqueue_notify_proc_event(pid, NOTE_EXIT, exit_code);
        let status_arg = match exit {
            ExitStatus::Exited(code) => code,
            ExitStatus::Signaled { signal, .. } => crate::signals::signal_exit_code(signal),
        };
        let tids: Vec<u64> = self
            .threads
            .records()
            .filter(|t| t.is_active())
            .map(|t| t.tid)
            .collect();
        for tid in tids {
            if let Some(record) = self.threads.record_mut(tid) {
                record.terminate(status_arg);
            }
        }
        self.wake_all_waits(crate::wait::WaitWake::Terminated);
        let children: Vec<i32> = self
            .processes
            .get(pid)
            .map(|r| r.children.iter().copied().collect())
            .unwrap_or_default();
        let ppid = self.ppid;
        let child_uid = self.uid;
        let elapsed = crate::process::Timeval::from_duration(self.elapsed_since_start());
        let maxrss = self.memory.total_mapped_bytes() as i64;
        {
            let rec = self
                .processes
                .get_mut(pid)
                .expect("current record must exist after sync");
            rec.rusage.utime = elapsed;
            rec.rusage.maxrss = maxrss;
            rec.exit = Some(exit);
            rec.state = ProcessState::Zombie;
            rec.stop_signal = None;
            rec.stop_reported = false;
            rec.continued = false;
            rec.signals = self.signals.clone();
            rec.thread_ids.clear();
            rec.fds.owner = FdTableOwner::ConsoleOnly;
        }
        if pid != 1 && !children.is_empty() {
            self.ensure_init_record();
            self.processes.reparent_children(pid, 1);
        }
        let event = match exit {
            ExitStatus::Exited(code) => ChildEvent::Exited(code),
            ExitStatus::Signaled { signal, core } => ChildEvent::Signaled { signal, core },
        };
        self.post_sigchld_from_child(pid, ppid, child_uid, event, true);
    }

    /// Applies a child state change reported by the supervisor (or produced
    /// by a signal delivered to a non-running child). Posts `SIGCHLD` to the
    /// parent and wakes kqueue `EVFILT_PROC` watchers on exit. Returns
    /// `NoSuchProcess` when `pid` is not in the table.
    pub fn report_child_status(&mut self, pid: i32, event: ChildEvent) -> Result<(), ProcessError> {
        let result = self.apply_child_event(pid, event, false);
        if result.is_ok() {
            self.poll_waits_now();
        }
        result
    }

    pub(crate) fn apply_child_event(
        &mut self,
        pid: i32,
        event: ChildEvent,
        notify_host: bool,
    ) -> Result<(), ProcessError> {
        self.sync_current_process();
        if pid == self.pid {
            match event {
                ChildEvent::Exited(code) => self.mark_current_exit(ExitStatus::Exited(code)),
                ChildEvent::Signaled { signal, core } => {
                    self.mark_current_exit(ExitStatus::Signaled { signal, core })
                }
                ChildEvent::Stopped(sig) => {
                    self.signals.stopped = true;
                    self.signals.stop_signal = Some(sig);
                    let _ = self.signals.consume_pending(sig);
                    if let Some(rec) = self.processes.get_mut(pid) {
                        rec.state = ProcessState::Stopped;
                        rec.stop_signal = Some(sig);
                        rec.stop_reported = false;
                        rec.continued = false;
                    }
                }
                ChildEvent::Continued => {
                    self.signals.resume_from_stop();
                    if let Some(rec) = self.processes.get_mut(pid) {
                        rec.state = ProcessState::Runnable;
                        rec.stop_signal = None;
                        rec.stop_reported = false;
                        rec.continued = true;
                    }
                }
            }
            if notify_host {
                self.notify_host_child_event(pid, event);
            }
            return Ok(());
        }
        let (state_before, ppid, child_uid, children, exit_duplicate) = {
            match self.processes.get(pid) {
                Some(rec) => (
                    rec.state,
                    rec.ppid,
                    rec.ruid,
                    rec.children.clone(),
                    rec.state == ProcessState::Zombie && event.exit_status().is_some(),
                ),
                None => return Err(ProcessError::NoSuchProcess),
            }
        };
        if exit_duplicate {
            return Ok(());
        }
        match event {
            ChildEvent::Exited(_) | ChildEvent::Signaled { .. } => {
                if pid != 1 && !children.is_empty() {
                    self.ensure_init_record();
                    self.processes.reparent_children(pid, 1);
                }
                if let Some(rec) = self.processes.get_mut(pid) {
                    rec.exit = event.exit_status();
                    rec.state = ProcessState::Zombie;
                    rec.stop_signal = None;
                    rec.stop_reported = false;
                    rec.continued = false;
                    rec.thread_ids.clear();
                }
            }
            ChildEvent::Stopped(sig) => {
                if state_before == ProcessState::Zombie {
                    return Ok(());
                }
                if let Some(rec) = self.processes.get_mut(pid) {
                    rec.state = ProcessState::Stopped;
                    rec.stop_signal = Some(sig);
                    rec.stop_reported = false;
                    rec.continued = false;
                }
            }
            ChildEvent::Continued => {
                if state_before == ProcessState::Zombie {
                    return Ok(());
                }
                if let Some(rec) = self.processes.get_mut(pid) {
                    rec.state = ProcessState::Runnable;
                    rec.stop_signal = None;
                    rec.stop_reported = false;
                    rec.continued = true;
                }
            }
        }
        self.post_sigchld_from_child(pid, ppid, child_uid, event, true);
        if notify_host {
            self.notify_host_child_event(pid, event);
        }
        Ok(())
    }

    fn post_sigchld_from_child(
        &mut self,
        child_pid: i32,
        parent_pid: i32,
        child_uid: u32,
        event: ChildEvent,
        child_exited: bool,
    ) {
        if parent_pid <= 0 || parent_pid == child_pid {
            return;
        }
        let is_exit = child_exited && event.exit_status().is_some();
        let parent_state = if parent_pid == self.pid {
            let action = self.signals.action(SIGCHLD);
            Some((action.is_ignore() || action.nocldwait(), true))
        } else {
            self.processes.get(parent_pid).map(|p| {
                let action = p.signals.action(SIGCHLD);
                (action.is_ignore() || action.nocldwait(), false)
            })
        };
        let Some((auto_reap_action, parent_is_current)) = parent_state else {
            return;
        };
        let (code, status) = event.sigchld_code_status();
        if parent_is_current {
            self.signals
                .post_child_status(child_pid, child_uid, code, status);
        } else if let Some(parent) = self.processes.get_mut(parent_pid) {
            parent
                .signals
                .post_child_status(child_pid, child_uid, code, status);
        }
        if is_exit {
            if let Some(child) = self.processes.get(child_pid).cloned() {
                if let Some(parent) = self.processes.get_mut(parent_pid) {
                    parent.children_rusage.add(&child.rusage);
                }
                if auto_reap_action {
                    self.processes.remove_record(child_pid);
                    self.notify_host_child_reaped(child_pid);
                }
            }
            if parent_is_current {
                // Refresh the live parent's record from self.signals and keep
                // the inventory consistent even when the child was reaped.
                self.sync_current_process();
            }
            let exit_data = event.wait_status();
            self.kqueue_notify_proc_event(child_pid, NOTE_EXIT, exit_data);
        }
    }

    pub(crate) fn notify_host_child_event(&mut self, pid: i32, event: ChildEvent) {
        if self.process_host.is_none() {
            return;
        }
        let mut host = self.process_host.take();
        if let Some(h) = host.as_mut() {
            h.on_child_event(self, pid, event);
        }
        self.process_host = host;
    }

    pub(crate) fn notify_host_signal(
        &mut self,
        pid: i32,
        signal: u32,
        sender_pid: i32,
        sender_uid: u32,
    ) {
        if self.process_host.is_none() {
            return;
        }
        let mut host = self.process_host.take();
        if let Some(h) = host.as_mut() {
            h.signal_child(self, pid, signal, sender_pid, sender_uid);
        }
        self.process_host = host;
    }

    pub(crate) fn notify_host_set_child_pgid(&mut self, pid: i32, pgid: i32) {
        if self.process_host.is_none() {
            return;
        }
        let mut host = self.process_host.take();
        if let Some(h) = host.as_mut() {
            h.set_child_pgid(self, pid, pgid);
        }
        self.process_host = host;
    }

    pub(crate) fn notify_host_remote_signal(
        &mut self,
        target_pid: i32,
        signal: u32,
        sender: SignalCred,
        privileged: bool,
    ) -> Result<(), u64> {
        if self.process_host.is_none() {
            return Err(ESRCH);
        }
        let mut host = self.process_host.take();
        let result = match host.as_mut() {
            Some(h) => h.send_remote_signal(self, target_pid, signal, sender, privileged),
            None => Err(ESRCH),
        };
        self.process_host = host;
        result
    }

    pub(crate) fn notify_host_child_reaped(&mut self, pid: i32) {
        if self.process_host.is_none() {
            return;
        }
        let mut host = self.process_host.take();
        if let Some(h) = host.as_mut() {
            h.on_child_reaped(self, pid);
        }
        self.process_host = host;
    }

    /// Refreshes job-control fields of a local child record from the record
    /// the child itself published (`setpgid`/`setsid`/controlling tty).
    /// Lifecycle state and exit status stay owned by the local supervisor.
    pub fn refresh_remote_process_fields(&mut self, published: &ProcessRecord) {
        if published.pid == self.pid {
            return;
        }
        if let Some(rec) = self.processes.get_mut(published.pid)
            && rec.state != ProcessState::Zombie
        {
            rec.pgid = published.pgid;
            rec.sid = published.sid;
            rec.controlling_tty = published.controlling_tty.clone();
            rec.code_sign = published.code_sign.clone();
        }
    }

    /// Parent worker/supervisor disappeared: reparent to PID1 (guest view).
    /// An orphaned process group containing a stopped member gets the POSIX
    /// SIGHUP + SIGCONT wakeup.
    pub fn on_parent_gone(&mut self) {
        if self.pid == 1 || self.ppid == 0 || self.ppid == 1 {
            return;
        }
        self.ppid = 1;
        self.sync_current_process();
        if let Some(rec) = self.processes.get_mut(self.pid) {
            rec.ppid = 1;
        }
        let pgid = self.pgid;
        let any_stopped = self
            .processes
            .records()
            .any(|r| r.pgid == pgid && r.state == ProcessState::Stopped);
        if any_stopped {
            self.deliver_signal_to_pgrp_all(pgid, SIGHUP, 0, 0, true);
            self.deliver_signal_to_pgrp_all(pgid, SIGCONT, 0, 0, true);
        }
    }

    /// Supervisor instruction: adopt a new process group for the current
    /// (child) process, mirroring the parent's `setpgid` record update.
    pub fn apply_supervisor_pgid(&mut self, pgid: i32) {
        if pgid <= 0 {
            return;
        }
        self.pgid = pgid;
        self.sync_current_process();
        if let Some(rec) = self.processes.get_mut(self.pid) {
            rec.pgid = pgid;
        }
    }

    /// Replaces the current process's image metadata (`execve` /
    /// `posix_spawn(SETEXEC)`): keeps pid/ppid/pgid/sid/credentials/limits/
    /// children, replaces path/name/argv/env, resets caught signals and
    /// pending signals, applies spawn attributes, resets the thread table to
    /// one main thread and the workqueue engine, and queues an [`ExecRequest`]
    /// for the runtime.
    pub(crate) fn exec_current_process(&mut self, request: ExecRequest) -> Result<(), u64> {
        self.sync_current_process();
        let pid = self.pid;
        let now_ns = self.elapsed_since_start().as_nanos().min(u64::MAX as u128) as u64;
        let attrs = request.attrs.clone();

        // Apply posix_spawn file/port actions before resetting the image. For
        // plain execve both lists are empty; the descriptor cleanup below
        // still closes FD_CLOEXEC descriptors as required by XNU.
        if let Err(e) = self.apply_spawn_file_actions(&request.file_actions) {
            if std::env::var_os("MACSANDBOX_PROBE").is_some() {
                eprintln!(
                    "[spawn-probe] exec_current_process pid={pid} apply_spawn_file_actions actions={:?} -> errno={e}",
                    request.file_actions
                );
            }
            return Err(e);
        }
        self.apply_spawn_port_actions(&attrs.port_actions);
        self.finish_spawn_fd_table(
            &request.file_actions,
            attrs.has(POSIX_SPAWN_CLOEXEC_DEFAULT),
        );

        // Signals: exec reset, then posix_spawn attributes.
        self.signals.on_exec();
        if attrs.has(POSIX_SPAWN_SETSIGDEF) {
            for sig in 1..NSIG as u32 {
                if attrs.sigdefault & sigmask(sig) != 0 {
                    self.signals.reset_action(sig);
                    self.signals.clear_pending(sig);
                }
            }
        }
        if attrs.has(POSIX_SPAWN_SETSIGMASK) {
            let mask = attrs.sigmask & !SIG_CANTMASK;
            self.signals.mask = mask;
            self.signals.process_mask = mask;
        }

        // Credentials: POSIX_SPAWN_RESETIDS / persona / posix_cred.
        if attrs.has(POSIX_SPAWN_RESETIDS) {
            self.euid = self.uid;
            self.egid = self.gid;
        }
        self.apply_spawn_credentials(&attrs);

        self.exec_path = request.path.clone();
        self.process_name = basename_of(&request.path);
        // XNU's exec path calls proc_resetregister(), clearing P_LREGISTER and
        // the dispatchqueue/TLS offsets; the new image's libsystem registers
        // again with its own pthread entry points.
        self.threads = ThreadTable::new(pid);
        self.thread = crate::thread::ThreadState::default();
        self.workqueue = Workqueue::new();

        let mut rec = self
            .processes
            .get(pid)
            .cloned()
            .expect("current record must exist after sync");
        let euid = self.euid;
        let egid = self.egid;
        rec.overlay_from_kernel(self);
        rec.euid = euid;
        rec.egid = egid;
        rec.exec_path = request.path.clone();
        rec.process_name = basename_of(&request.path);
        rec.argv = request.argv.clone();
        rec.env = request.env.clone();
        rec.signals = self.signals.clone();
        rec.thread_ids = self
            .threads
            .records()
            .filter(|t| t.is_active())
            .map(|t| t.tid)
            .collect();
        if rec.thread_ids.is_empty() {
            rec.thread_ids.insert(1);
        }
        rec.state = ProcessState::Runnable;
        rec.exit = None;
        rec.stop_signal = None;
        rec.stop_reported = false;
        rec.continued = false;
        rec.exec_time_ns = Some(now_ns);
        rec.ugid_tainted = false;
        if let Some(persona) = &attrs.persona {
            rec.persona_id = persona.id;
            if persona.flags & POSIX_SPAWN_POSIX_CRED_GROUPS != 0 {
                rec.groups = persona.groups.clone();
            }
        }
        if let Some(cred) = &attrs.posix_cred
            && cred.flags & POSIX_SPAWN_POSIX_CRED_GROUPS != 0
        {
            rec.groups = cred.groups.clone();
        }
        rec.spawn_flags = attrs.flags;
        rec.qos_clamp = attrs.qos_clamp;
        rec.darwin_role = attrs.darwin_role;
        rec.binprefs = attrs.binprefs;
        rec.fds.owner = if self.vfs.is_some() {
            FdTableOwner::KernelVfs
        } else {
            FdTableOwner::ConsoleOnly
        };
        rec.fds.vfs_attached = self.vfs.is_some();
        rec.fds.cloexec_default = attrs.has(POSIX_SPAWN_CLOEXEC_DEFAULT);
        rec.fds.clofork_default = attrs.has(POSIX_SPAWN_CLOFORK_DEFAULT);

        // Apply SETSID / SETPGROUP (validated before this call by spawn).
        if attrs.has(POSIX_SPAWN_SETSID) {
            rec.sid = pid;
            rec.pgid = pid;
            rec.controlling_tty = None;
            self.sid = pid;
            self.pgid = pid;
        } else if attrs.has(POSIX_SPAWN_SETPGROUP) {
            let new_pgid = if attrs.pgroup == 0 { pid } else { attrs.pgroup };
            rec.pgid = new_pgid;
            self.pgid = new_pgid;
        }
        self.processes.insert_raw(rec);
        // XNU posts NOTE_EXEC on EVFILT_PROC watchers (launchd watches
        // xpcproxy's SETEXEC this way to transition the job out of the
        // xpcproxy state).
        self.kqueue_notify_proc_event(pid, NOTE_EXEC, 0);
        if std::env::var_os("MACSANDBOX_PROBE").is_some() {
            eprintln!(
                "[spawn-probe] exec_current_process pid={pid} path={:?} flags={:#06x} pgroup={} -> ok",
                request.path, attrs.flags, attrs.pgroup
            );
        }
        self.pending_exec = Some(request.clone());

        if self.process_host.is_some() {
            let mut host = self.process_host.take();
            if let Some(h) = host.as_mut() {
                h.exec_current(self, &request);
            }
            self.process_host = host;
        }
        Ok(())
    }

    fn apply_spawn_port_actions(&mut self, actions: &[SpawnPortAction]) {
        for action in actions {
            if action.kind == 0 {
                let which = action.which;
                if which < 0 {
                    continue;
                }
                if action.new_port == 0 {
                    self.special_ports.remove(&(which as u32));
                } else if self.ports.is_valid(action.new_port) {
                    self.special_ports.insert(which as u32, action.new_port);
                }
            }
        }
    }

    fn apply_spawn_credentials(&mut self, attrs: &SpawnAttributes) {
        if let Some(persona) = &attrs.persona {
            if persona.flags & POSIX_SPAWN_POSIX_CRED_UID != 0 {
                self.uid = persona.uid;
                self.euid = persona.uid;
                self.svuid = persona.uid;
            }
            if persona.flags & POSIX_SPAWN_POSIX_CRED_GID != 0 {
                self.gid = persona.gid;
                self.egid = persona.gid;
                self.svgid = persona.gid;
            }
        }
        if let Some(cred) = &attrs.posix_cred {
            if cred.flags & POSIX_SPAWN_POSIX_CRED_UID != 0 {
                self.uid = cred.uid;
                self.euid = cred.uid;
                self.svuid = cred.uid;
            }
            if cred.flags & POSIX_SPAWN_POSIX_CRED_GID != 0 {
                self.gid = cred.gid;
                self.egid = cred.gid;
                self.svgid = cred.gid;
            }
        }
    }

    /// Validates an executable guest path when a VFS is attached. Returns
    /// `Ok(())` without a VFS (preserving the metadata-only kernel tests).
    pub fn validate_exec_path(&self, path: &str) -> Result<(), u64> {
        let Some(vfs) = &self.vfs else {
            if std::env::var_os("MACSANDBOX_PROBE").is_some() {
                eprintln!("[spawn-probe] validate_exec_path path={path:?} no_vfs -> ok");
            }
            return Ok(());
        };
        let stat = match vfs.stat(path) {
            Ok(stat) => stat,
            Err(e) => {
                if std::env::var_os("MACSANDBOX_PROBE").is_some() {
                    eprintln!(
                        "[spawn-probe] validate_exec_path path={path:?} stat -> errno={}",
                        e.errno()
                    );
                }
                return Err(e.errno());
            }
        };
        if stat.st_mode & macsandbox_vfs::abi::S_IFMT != macsandbox_vfs::abi::S_IFREG {
            if std::env::var_os("MACSANDBOX_PROBE").is_some() {
                eprintln!(
                    "[spawn-probe] validate_exec_path path={path:?} mode={:#o} not regular -> EACCES",
                    stat.st_mode
                );
            }
            return Err(EACCES);
        }
        if std::env::var_os("MACSANDBOX_PROBE").is_some() {
            eprintln!(
                "[spawn-probe] validate_exec_path path={path:?} mode={:#o} -> ok",
                stat.st_mode
            );
        }
        Ok(())
    }

    /// Maps a console slot to its hidden VFS backing descriptor, if any.
    fn raw_fd_source(&self, fd: i32) -> i32 {
        if (0..3).contains(&fd)
            && let Some(backing) = self.stdio_redirect[fd as usize]
        {
            return backing;
        }
        fd
    }

    /// Closes a descriptor on behalf of the supervisor (file actions).
    pub fn close_fd_raw(&mut self, fd: i32) {
        if fd < 0 {
            return;
        }
        if fd < 3 {
            if let Some(backing) = self.stdio_redirect[fd as usize].take() {
                if let Some(vfs) = self.vfs.as_mut() {
                    let _ = vfs.close(backing);
                }
                self.signals.forget_fd(backing);
            }
            return;
        }
        if let Some(vfs) = self.vfs.as_mut() {
            let _ = vfs.close(fd);
        }
        self.signals.forget_fd(fd);
    }

    /// `dup2` used by supervisor file actions, supporting console targets
    /// (`0..=2`) by installing a hidden VFS backing duplicate.
    pub fn dup2_fd_raw(&mut self, from: i32, to: i32) -> Result<(), u64> {
        if from < 0 || to < 0 {
            return Err(EBADF);
        }
        if from == to {
            if from < 3 {
                return Ok(());
            }
            if self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(from)) {
                return Ok(());
            }
            return Err(EBADF);
        }
        let source = self.raw_fd_source(from);
        if to < 3 {
            if source < 3 {
                return Err(EBADF);
            }
            let vfs = self.vfs.as_mut().ok_or(EBADF)?;
            if !vfs.is_open(source) {
                return Err(EBADF);
            }
            let backing = vfs.dup(source).map_err(|e| e.errno())?;
            if let Some(old) = self.stdio_redirect[to as usize].replace(backing) {
                if let Some(vfs) = self.vfs.as_mut() {
                    let _ = vfs.close(old);
                }
                self.signals.forget_fd(old);
            }
            self.signals.copy_fd_flags(from, to);
            return Ok(());
        }
        if source < 3 {
            return Err(EBADF);
        }
        let vfs = self.vfs.as_mut().ok_or(EBADF)?;
        vfs.dup2(source, to).map_err(|e| e.errno())?;
        self.signals.copy_fd_flags(from, to);
        Ok(())
    }

    /// Applies validated `posix_spawn` file actions to the current process's
    /// VFS/stdio table (called by a supervisor worker before it starts the
    /// child image).
    pub fn apply_spawn_file_actions(
        &mut self,
        actions: &[SpawnFileAction],
    ) -> Result<(), u64> {
        for action in actions {
            match action {
                SpawnFileAction::Open {
                    fd, oflag, path, ..
                } => {
                    let opened = {
                        let vfs = self.vfs.as_mut().ok_or(ENOENT)?;
                        vfs.open(path, *oflag).map_err(|e| e.errno())?
                    };
                    let result = self.dup2_fd_raw(opened, *fd);
                    if opened != *fd {
                        self.close_fd_raw(opened);
                    }
                    result?;
                }
                SpawnFileAction::Close { fd } => self.close_fd_raw(*fd),
                SpawnFileAction::Dup2 { fd, new_fd } => {
                    self.dup2_fd_raw(*fd, *new_fd)?;
                }
                SpawnFileAction::Inherit { .. } => {}
                SpawnFileAction::FileportDup2 { .. } => return Err(ENOTSUP),
                SpawnFileAction::Chdir { path } => {
                    let vfs = self.vfs.as_mut().ok_or(ENOENT)?;
                    vfs.chdir(path).map_err(|e| e.errno())?;
                }
                SpawnFileAction::Fchdir { fd } => {
                    let source = self.raw_fd_source(*fd);
                    if source < 3 {
                        return Err(ENOTDIR);
                    }
                    let vfs = self.vfs.as_mut().ok_or(EBADF)?;
                    vfs.fchdir(source).map_err(|e| e.errno())?;
                }
            }
        }
        Ok(())
    }

    /// Applies the descriptor closing part of an exec/spawn after file
    /// actions: `POSIX_SPAWN_CLOEXEC_DEFAULT` closes every fd except explicit
    /// `Inherit`/`Open`/`Dup2` targets (and their sources while actions run);
    /// otherwise `FD_CLOEXEC` descriptors not kept are closed.
    pub fn finish_spawn_fd_table(&mut self, actions: &[SpawnFileAction], cloexec_default: bool) {
        let mut keep = BTreeSet::new();
        for backing in self.stdio_redirect.into_iter().flatten() {
            keep.insert(backing);
        }
        for action in actions {
            match action {
                SpawnFileAction::Inherit { fd } => {
                    keep.insert(*fd);
                }
                SpawnFileAction::Open { fd, .. } => {
                    keep.insert(*fd);
                }
                SpawnFileAction::Dup2 { new_fd, .. } => {
                    keep.insert(*new_fd);
                }
                SpawnFileAction::Close { fd } => {
                    keep.remove(fd);
                }
                _ => {}
            }
        }
        if let Some(vfs) = self.vfs.as_mut() {
            if cloexec_default {
                vfs.close_all_except(&keep);
            } else {
                vfs.close_cloexec_except(&keep);
            }
        }
    }
}
