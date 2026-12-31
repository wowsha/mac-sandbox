//! Darwin kernel layer for the macsandbox arm64 user-mode guest.
//!
//! The kernel answers BSD syscalls and Mach traps directly in Rust; guest
//! memory is backed one-to-one at guest VA == host VA by [`GuestMemory`].
//!
//! # ABI summary
//!
//! * `svc #0x80` with the call number in the low 32 bits of `x16`
//!   ([`abi::SVC_TRAP_NO`]).
//! * Positive `x16` (16-bit) selects the BSD table; `x16 == 0` is the
//!   indirect syscall with the number in `x0` and arguments from `x1`.
//! * Negative `x16` selects a Mach trap `-x16`; `-3`/`-4` are the special
//!   `mach_absolute_time`/`mach_continuous_time` probes (timebase ticks in `x0`).
//! * `x16 == 0x80000000` is the platform trap (cthread get/set in `x3`).
//! * BSD errors set the carry flag and return a positive errno in `x0`
//!   (`x1 = 0`); success clears carry. Mach traps never use the carry flag and
//!   return `kern_return_t` in `x0`.
//!
//! # Layout
//!
//! * [`abi`] – constants (syscall/trap numbers, errno, flags, MIBs, ...)
//! * [`syscalls`] – dispatch, tracing, and handler families:
//!   `bsd`, `mach`, `fs`, `proc`, `signal`, `thread`, `time`, `vm`
//! * [`memory`] – guest mappings
//! * [`signals`], [`thread`], [`ports`], [`limits`] – per-process kernel state
//!
//! Unknown or not-yet-implemented calls never panic: they follow the Darwin
//! error convention (`ENOSYS` for BSD, `KERN_INVALID_ARGUMENT`/`KERN_FAILURE`
//! for Mach traps) and are counted in [`Kernel::unimplemented_syscalls`].
//!
//! # Time base
//!
//! The kernel has one monotonic clock in Apple Silicon timebase ticks (24 MHz,
//! one tick = `125 / 3` ns; see [`timebase`]). `mach_timebase_info_trap` (-89)
//! reports `{ numer = 125, denom = 3 }`, and the absolute/continuous time
//! probes, `thread_selfusage`, `gettimeofday`'s Mach out-parameter and
//! `mach_wait_until` deadlines all use those ticks.

pub mod abi;
pub mod bootstrap;
pub mod cfprefs;
pub mod configd;
mod diagnostics;
pub mod dirhelper;
pub mod directory;
pub mod identity;
pub mod limits;
pub mod mach_bridge;
mod iogpu;
mod iokit_notify;
pub mod memory;
mod names;
pub mod net;
pub mod notify;
mod ports;
pub mod process;
mod rng;
pub mod security_server;
pub mod window_services;
pub mod signals;
pub mod sharedmem;
pub mod sync;
pub mod syslog;
pub mod wait;
pub mod xpc_wire;
mod xpc_service;
pub mod syscalls;
#[cfg(test)]
mod signal_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_launchd_sysctls;
#[cfg(test)]
mod tests_ipc;
#[cfg(test)]
mod tests_unixsock;
#[cfg(test)]
mod tests_net;
#[cfg(test)]
mod tests_net_tools;
#[cfg(test)]
mod tests_memory_security;
#[cfg(test)]
mod tests_memory_threads;
#[cfg(test)]
mod tests_mach_bridge;
#[cfg(test)]
mod tests_iogpu;
#[cfg(test)]
mod tests_iokit_bridge;
#[cfg(test)]
mod tests_cfprefsd;
#[cfg(test)]
mod tests_iokit_events;
#[cfg(test)]
mod tests_mach_xpc;
#[cfg(test)]
mod tests_process;
#[cfg(test)]
mod tests_process_host;
#[cfg(test)]
mod tests_sysctlcs;
#[cfg(test)]
mod tests_codesignsec;
#[cfg(test)]
mod tests_thread_runtime;
#[cfg(test)]
mod tests_threads;
#[cfg(test)]
mod tests_ipcbridge;
#[cfg(test)]
mod tests_diagnostics;
#[cfg(test)]
mod tests_fsgaps;
#[cfg(test)]
mod tests_toolmatrix;
#[cfg(test)]
mod tests_launchdpolish;
#[cfg(test)]
mod tests_launchdprobe;
#[cfg(test)]
mod tests_waits;
#[cfg(test)]
mod tests_wait_sched;
#[cfg(test)]
mod tests_workloop;
#[cfg(test)]
mod tests_launchdxpc;
#[cfg(test)]
mod tests_foundationfix;
#[cfg(test)]
mod tests_launchd_stubs;
#[cfg(test)]
mod tests_launchdnext;
#[cfg(test)]
mod tests_datafs;
#[cfg(test)]
mod tests_vfs_tools;
#[cfg(test)]
mod tests_diskdevs;
#[cfg(test)]
mod tests_pid1;
#[cfg(test)]
mod tests_appcompat;
#[cfg(test)]
mod tests_daemonprobe;
#[cfg(test)]
mod tests_perfexec;
#[cfg(test)]
mod tests_servicestack;
mod itimer;
#[cfg(test)]
mod tests_launchdboot;
#[cfg(test)]
mod tests_daemonfix;
mod thread;
pub mod timebase;
mod thread_mig;
mod thread_syscalls;
mod threads;
pub mod tty;
#[cfg(test)]
mod tests_tty;
#[cfg(test)]
mod tests_notify;
#[cfg(test)]
mod tests_syslog;
#[cfg(test)]
mod tests_pty;
#[cfg(test)]
mod tests_jobctrl;
#[cfg(test)]
mod tests_securitystack;
#[cfg(test)]
mod tests_shared_memory;
mod workqueue;

use std::collections::BTreeMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use macsandbox_loader::MachO;
use macsandbox_policy::{DenialLog, Policy};

pub use crate::abi::{
    EACCES, EBADF, EFAULT, EFBIG, EINVAL, EIO, ENAMETOOLONG, ENOENT, ENOMEM, ENOSPC, ENOSYS,
    ENOTSUP, EPERM, EPIPE, ERANGE, EROFS, ESRCH, ETIMEDOUT, SYS_EXIT, SYS_MMAP, SYS_MPROTECT,
    SYS_MUNMAP, SYS_READ, SYS_WRITE,
};
pub use crate::bootstrap::BootstrapRegistry;
pub use crate::identity::IdentityState;
pub use crate::limits::Rlimit;
pub use crate::memory::{
    Access, ForkMemoryAlloc, ForkMemoryRun, ForkMemorySnapshot, GuestMemory, MemoryError,
    PAGE_EXEC, PAGE_READ, PAGE_WRITE, release_guest_memory_guarded, validate_guest_memory,
    validate_guest_memory_guarded,
};
pub use crate::ports::{HOST_SELF_PORT, PortTable, TASK_SELF_PORT, THREAD_SELF_PORT};
pub use crate::process::{
    ChildEvent, ExecRequest, ExitStatus, FdOwnership, FdTableOwner, ForkNotes, ProcessError,
    ProcessHost, ProcessRecord, ProcessState, ProcessTable, Rusage, SpawnAttributes,
    SpawnFileAction, SpawnKind, SpawnRequest, SpawnResult, Timeval,
};
pub use crate::signals::{
    ExceptionPort, ExceptionPorts, InterruptDecision, NeonState, SigAction, SigAltStack, SigInfo,
    SignalDeliveryInfo, SignalOutcome, SignalState, SignalTarget,
};
pub use crate::syscalls::{TrapKind, UnimplementedCall};
pub use crate::thread::{PthreadRegistration, ThreadState};
pub use crate::wait::{KqueueKey, WaitInfo, WaitKind, WaitWake};
pub use crate::threads::{
    ArmThreadState64, PthreadRegistrationInfo, ThreadEvent, ThreadOrigin, ThreadRecord,
    ThreadRunState, ThreadTable,
};
pub use crate::workqueue::{
    KEVENT_QOS_S_SIZE, WQ_KEVENT_LIST_BYTES, WorkqKeventReturn, WorkqRequest, WorkqReturnOutcome,
    WorkqWorker, WorkqWorkerKind, WorkqWorkerState, Workqueue, kevent_upcall_addresses,
};
pub use macsandbox_vfs::{Vfs, VfsError};

pub(crate) use timebase::TIME_BASE_OFFSET_NS;

/// Result of handling one syscall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyscallOutcome {
    /// Return to userland at `state.pc`.
    Continue,
    /// Terminate the process with this exit status. Fatal crashes use the
    /// shell convention `128 + signal` (134 for `abort_with_payload`, 139 for
    /// `os_fault_with_payload`).
    Exit(i32),
    /// The syscall cannot complete yet and has recorded a kernel-side wait
    /// for the current thread. The runtime scheduler should park this thread
    /// and later call [`Kernel::resume_blocked_thread`] after
    /// [`Kernel::poll_waits_now`]/[`Kernel::poll_waits_at`] marks it ready.
    Blocked(WaitInfo),
}

/// Monotonic clock plus the host wall clock captured at kernel creation.
struct ClockState {
    start: Instant,
    wall_base: Duration,
    /// Virtual clock advance in nanoseconds used by tests/schedulers that
    /// drive time explicitly (`Kernel::advance_time_ns` / `poll_waits_at`).
    offset_ns: u64,
}

impl ClockState {
    fn new() -> Self {
        let wall_base = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        Self {
            start: Instant::now(),
            wall_base,
            offset_ns: 0,
        }
    }

    fn elapsed(&self) -> Duration {
        self.start
            .elapsed()
            .saturating_add(Duration::from_nanos(self.offset_ns))
    }
}

/// The kernel layer: guest memory, synthetic process state, and syscall
/// handling.
///
/// Fields that the runtime shares with the kernel (process identity, stack
/// top, thread registration, signal state, ports, limits) are public so the
/// M2 runtime can configure them; call [`Kernel::set_process`] before running
/// userland to record the executable path.
pub struct Kernel {
    /// Guest address-space mappings and host backing.
    pub memory: GuestMemory,
    /// Print each syscall (name, number, arguments, result) to stderr.
    pub trace: bool,

    // -- synthetic process identity (read by getpid/proc_info/sysctl/csops) --
    pub pid: i32,
    pub ppid: i32,
    pub pgid: i32,
    pub sid: i32,
    pub uid: u32,
    pub euid: u32,
    pub svuid: u32,
    pub gid: u32,
    pub egid: u32,
    pub svgid: u32,
    /// Full path of the main executable (`proc_info(PROC_PIDPATHINFO)`, ...).
    pub exec_path: String,
    /// Short process name (up to 15 chars used in `proc_bsdshortinfo.pbsi_comm`).
    pub process_name: String,
    /// Main-thread stack top reported by `sysctl kern.usrstack64`. The runtime
    /// overrides this when laying out the guest stack.
    pub usrstack: u64,
    /// Code-signing flags returned by `csops(CS_OPS_STATUS)`.
    pub cs_flags: u32,
    /// Shared security/identity tables: audit sessions/tokens, personas,
    /// coalitions, entitlements and task-for-pid policy.
    pub identity: IdentityState,

    // -- shared per-process state (future runtime threads/signals/VFS) --
    /// Current thread state: TSD base, thread id, pthread registration.
    pub thread: ThreadState,
    /// All thread records (main, pthreads, Mach threads, workqueue workers).
    pub threads: ThreadTable,
    /// Per-task workqueue engine state (libdispatch).
    pub workqueue: Workqueue,
    /// Per-process/thread I/O policies set via `iopolicysys(322)`.
    pub(crate) iopolicy: crate::syscalls::iopolicy::IoPolicyState,
    /// Signal actions, blocked mask, pending bits, alternate stack.
    pub signals: SignalState,
    /// POSIX interval timers (`setitimer`/`getitimer`).
    pub itimers: crate::itimer::ItimerState,
    /// Synthetic Mach port names handed out to the guest.
    pub ports: PortTable,
    /// Mach bootstrap name-service registry (bootstrap_register/look_up/
    /// check_in and MIG dispatch shapes, per user/session scope).
    pub bootstrap: BootstrapRegistry,
    /// Optional host transport for cross-worker Mach IPC and bootstrap calls.
    mach_bridge: Option<Box<dyn mach_bridge::MachBridge>>,
    /// Cross-process node identity (0 when no bridge is installed).
    pub mach_node_id: u64,
    /// IOKit registry and MIG service (IOKit user clients and registry calls).
    pub iokit: macsandbox_iokit::Iokit,
    /// Kernel process table. The record for `pid` mirrors the legacy fields
    /// below; see [`process`] for synchronization and the supervisor hook.
    pub processes: ProcessTable,
    /// Supervisor/runtime hook used by fork/vfork/posix_spawn.
    process_host: Option<Box<dyn ProcessHost>>,
    /// Image replacement requested by `execve` / `posix_spawn(SETEXEC)`.
    pending_exec: Option<ExecRequest>,
    /// Per-process resource limits (`getrlimit`/`setrlimit`).
    pub limits: [Rlimit; limits::RLIMIT_NLIMITS],
    /// Blocking wait table for the runtime scheduler (empty unless
    /// blocking waits are enabled and a syscall blocked).
    pub(crate) waits: wait::WaitTable,
    /// True once the runtime asks for real blocking semantics instead of
    /// the historical non-blocking synthetic statuses.
    pub(crate) blocking_enabled: bool,
    /// Set by a handler that recorded a blocking wait; consumed by the
    /// public syscall dispatcher to return [`SyscallOutcome::Blocked`].
    pub(crate) pending_block: Option<wait::WaitInfo>,
    /// Cached synthetic IOMain send right (`host_get_io_main`, id 205).
    pub(crate) io_main_port: Option<u32>,
    /// Synthetic XPC connection reply ports registered in connection check-in
    /// messages: `(service_node, request_port_name) -> reply_port_name`.
    pub(crate) synthetic_xpc_reply_ports: BTreeMap<(u32, u32), u32>,
    /// Synthetic XPC event replies scheduled for future delivery:
    /// `(deadline_ns, reply_port_name, reply_message_bytes)`.
    pub(crate) deferred_synthetic_replies: Vec<(u64, u32, Vec<u8>)>,
    /// Last `host_set_atm_diagnostic_flag` (id 225) value.
    pub(crate) atm_diagnostic_flag: u32,
    /// Kernel-local fallback log ring (used when no Mach broker is attached).
    /// With a broker installed, captures live in the broker's shared store.
    pub log_store: crate::syslog::LogStore,
    /// Guest firehose buffers registered through synthetic memory entries.
    pub(crate) firehose: crate::syslog::FirehoseBuffers,
    /// Synchronisation primitive and kqueue state (ulock, psynch, Mach
    /// semaphores, eventlinks, timers, kqueues).
    pub(crate) sync: sync::SyncState,
    /// User-mode loopback IP stack (`AF_INET`/basic `AF_INET6`).
    pub(crate) net: net::NetStack,
    /// Optional host-backed read-only VFS. Descriptors 0/1/2 stay console;
    /// VFS descriptors are numbered from 3. `None` keeps file syscalls in
    /// their pre-VFS (no file system) behavior.
    pub vfs: Option<Vfs>,
    /// Stdio redirection installed by `dup2(fd >= 3, 0..=2)`. Each slot holds
    /// a hidden VFS descriptor (a duplicate of the source) that backs reads,
    /// writes, stat and control operations on the corresponding console slot.
    pub(crate) stdio_redirect: [Option<i32>; 3],
    /// Kernel tty subsystem (line discipline + host console backend). `None`
    /// keeps the pre-tty synthetic console behavior (host stdin/stdout,
    /// `isatty` false).
    pub tty: Option<tty::Tty>,
    /// Pseudo-terminal pairs keyed by pty id (`/dev/ptmx` clones and
    /// `/dev/pts/<id>` slaves). Each pair owns an independent slave [`tty::Tty`].
    pub(crate) ptys: BTreeMap<u32, tty::Pty>,
    /// Kernel tty descriptors opened at fd >= 3 (`/dev/console`, `/dev/tty`,
    /// `/dev/stdin`, `/dev/stdout`, `/dev/stderr`, `/dev/ptmx`, `/dev/pts/N`).
    pub(crate) tty_fds: BTreeMap<i32, tty::TtyFd>,
    /// `dup2` of a tty descriptor onto stdin/stdout/stderr overrides the
    /// default console-stream tty access for that slot.
    pub(crate) stdio_tty: [Option<tty::TtyFd>; 3],
    /// `O_NONBLOCK` status for the console tty slots 0/1/2.
    pub(crate) stdio_nonblock: [bool; 3],
    /// Session login name set by `setlogin(50)` (normally `"root"` for
    /// launchd); `None` until set.
    pub(crate) login_name: Option<String>,
    /// Sandbox capability rules. Network-capable syscalls are refused with
    /// `EPERM` while `policy.network` is false; the attached VFS mounts
    /// `policy.shared_folders` read-only at `/Volumes/Shared/<name>`.
    pub policy: Policy,
    /// Bounded audit log of actions refused by the sandbox policy.
    denials: DenialLog,
    /// Base of the pre-mapped dyld shared cache region reported by
    /// `shared_region_check_np` (294), or `None` when no shared region is
    /// attached.
    pub shared_region_base: Option<u64>,
    /// Size of the pre-mapped shared region in bytes, when attached.
    pub shared_region_size: Option<u64>,
    /// Special task ports installed by `task_set_special_port` / returned by
    /// `task_get_special_port`.
    special_ports: BTreeMap<u32, u32>,
    /// Three task port rights stashed by `mach_ports_register` (3403) and
    /// returned by `mach_ports_lookup` (3404), e.g. xpcproxy's inherited
    /// bootstrap/host port set.
    registered_ports: [u32; 3],
    /// Address of the task's deferred-reclamation ring buffer, if allocated.
    deferred_reclamation_buffer: Option<u64>,
    /// Local shared-memory regions exported through memory-entry ports in
    /// legacy bridge-less fallback mode.
    shmem_exports: BTreeMap<u64, (u64, u64)>,
    /// Legacy remote memory-entry mappings: `(gid, guest address, size)`.
    shmem_mappings: Vec<(u64, u64, u64)>,
    /// Captured shared-memory bytes waiting for the next outgoing message
    /// (legacy bridge-less fallback only).
    shmem_pending_writes: Vec<crate::mach_bridge::ShmemWrite>,
    /// Whether the installed Mach bridge provides the broker-hosted
    /// shared-memory object registry (true shared mappings; no writeback).
    shared_memory_enabled: bool,
    /// Shared-memory entries resolvable without a broker (local fallback
    /// objects such as synthetic IOSurface memory-entry ports in unit tests).
    local_memory_entries: BTreeMap<u64, crate::mach_bridge::SharedMemoryEntry>,
    /// Canonical section handles owned by this kernel for local fallback
    /// objects (kept alive while the kernel lives).
    local_shared_objects: BTreeMap<u64, crate::sharedmem::SharedSection>,
    /// Kernel-to-runtime thread lifecycle notifications (create/exit).
    pending_thread_events: Vec<crate::threads::ThreadEvent>,

    // -- time --
    clock: ClockState,

    // -- accounting / observability --
    /// Number of BSD syscalls dispatched.
    pub bsd_syscall_count: u64,
    /// Number of Mach traps dispatched (excluding special -3/-4 probes).
    pub mach_trap_count: u64,
    /// Number of platform traps (`x16 = 0x80000000`).
    pub platform_trap_count: u64,
    /// Monotonic source for `mach_generate_activity_id` (-43).
    pub(crate) next_activity_id: u64,
    unimplemented: BTreeMap<String, u64>,
    last_unimplemented: Option<UnimplementedCall>,
}

impl Default for Kernel {
    fn default() -> Self {
        Self::new()
    }
}

impl Kernel {
    /// Creates a kernel with a default synthetic process: pid 1000, parent 1,
    /// uid/euid 501, gid/egid 20, path `/guest`, macOS 27.3 identities.
    pub fn new() -> Self {
        let mut kernel = Self {
            memory: GuestMemory::new(),
            trace: false,
            pid: 1000,
            ppid: 1,
            pgid: 1000,
            sid: 1000,
            uid: 501,
            euid: 501,
            svuid: 501,
            gid: 20,
            egid: 20,
            svgid: 20,
            exec_path: "/guest".to_string(),
            process_name: "guest".to_string(),
            usrstack: abi::DEFAULT_USRSTACK,
            cs_flags: abi::DEFAULT_CS_FLAGS,
            identity: IdentityState::new(),
            thread: ThreadState::default(),
            threads: ThreadTable::new(1000),
            workqueue: Workqueue::new(),
            iopolicy: crate::syscalls::iopolicy::IoPolicyState::default(),
            signals: SignalState::default(),
            itimers: crate::itimer::ItimerState::default(),
            ports: PortTable::new(),
            bootstrap: BootstrapRegistry::new(),
            mach_bridge: None,
            mach_node_id: 0,
            iokit: macsandbox_iokit::Iokit::new(),
            processes: ProcessTable::new(),
            process_host: None,
            pending_exec: None,
            limits: limits::default_limits(),
            waits: wait::WaitTable::new(),
            blocking_enabled: false,
            pending_block: None,
            io_main_port: None,
            synthetic_xpc_reply_ports: BTreeMap::new(),
            deferred_synthetic_replies: Vec::new(),
            atm_diagnostic_flag: 0,
            log_store: crate::syslog::LogStore::new(),
            firehose: crate::syslog::FirehoseBuffers::default(),
            sync: sync::SyncState::new(),
            net: net::NetStack::new(),
            vfs: None,
            stdio_redirect: [None; 3],
            tty: None,
            ptys: BTreeMap::new(),
            tty_fds: BTreeMap::new(),
            stdio_tty: [None, None, None],
            stdio_nonblock: [false; 3],
            login_name: None,
            policy: Policy::standard(),
            denials: DenialLog::default(),
            shared_region_base: None,
            shared_region_size: None,
            special_ports: BTreeMap::new(),
            registered_ports: [0; 3],
            deferred_reclamation_buffer: None,
            shmem_exports: BTreeMap::new(),
            shmem_mappings: Vec::new(),
            shmem_pending_writes: Vec::new(),
            shared_memory_enabled: false,
            local_memory_entries: BTreeMap::new(),
            local_shared_objects: BTreeMap::new(),
            pending_thread_events: Vec::new(),
            clock: ClockState::new(),
            bsd_syscall_count: 0,
            mach_trap_count: 0,
            platform_trap_count: 0,
            next_activity_id: 1,
            unimplemented: BTreeMap::new(),
            last_unimplemented: None,
        };
        kernel.sync_current_process();
        kernel
    }

    /// Sets the synthetic process identity and executable path. The process
    /// name is derived from the final path component.
    pub fn set_process(&mut self, pid: i32, ppid: i32, exec_path: impl Into<String>) {
        let old_pid = self.pid;
        if old_pid != pid {
            self.processes.remove_record(old_pid);
        }
        self.pid = pid;
        self.ppid = ppid;
        self.pgid = pid;
        self.sid = if pid == 1 { 1 } else { pid };
        self.threads.update_task_pid(pid);
        let path = exec_path.into();
        self.process_name = path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("guest")
            .to_string();
        self.exec_path = path;
        self.sync_current_process();
    }

    /// Updates the current process's real/effective/saved uid and/or gid
    /// (each class only when `Some`) and refreshes its process-table record.
    pub fn set_process_credentials(&mut self, uid: Option<u32>, gid: Option<u32>) {
        if let Some(uid) = uid {
            self.uid = uid;
            self.euid = uid;
            self.svuid = uid;
        }
        if let Some(gid) = gid {
            self.gid = gid;
            self.egid = gid;
            self.svgid = gid;
        }
        self.sync_current_process();
    }

    /// Attaches a host-backed read-only VFS; file syscalls then serve guest
    /// paths from it via descriptors 3 and up. Any shared folders already in
    /// [`Self::policy`] are mounted into the VFS at `/Volumes/Shared/<name>`.
    pub fn attach_vfs(&mut self, mut vfs: Vfs) {
        vfs.mount_policy_shares(&self.policy);
        self.vfs = Some(vfs);
        self.stdio_redirect = [None; 3];
    }

    /// Creates a kernel with `vfs` already attached.
    pub fn with_vfs(vfs: Vfs) -> Self {
        let mut kernel = Self::new();
        kernel.attach_vfs(vfs);
        kernel
    }

    /// Replaces the sandbox policy and remounts shared folders if a VFS is
    /// already attached.
    pub fn set_policy(&mut self, policy: Policy) {
        self.policy = policy;
        if let Some(vfs) = &mut self.vfs {
            vfs.mount_policy_shares(&self.policy);
        }
    }

    /// Creates a kernel with `policy` already installed.
    pub fn with_policy(policy: Policy) -> Self {
        let mut kernel = Self::new();
        kernel.set_policy(policy);
        kernel
    }

    /// Creates a kernel with `vfs` attached and `policy` installed (shared
    /// folders in the policy are mounted into the VFS).
    pub fn with_vfs_and_policy(vfs: Vfs, policy: Policy) -> Self {
        let mut kernel = Self::new();
        kernel.set_policy(policy);
        kernel.attach_vfs(vfs);
        kernel
    }

    /// Audit log of refusals recorded by the policy gate (newest first).
    pub fn denials(&self) -> &DenialLog {
        &self.denials
    }

    /// Records a policy refusal in the audit log (used by the network gate
    /// here and available to future VFS/host integrations).
    pub(crate) fn record_denial(
        &mut self,
        capability: Option<macsandbox_policy::Capability>,
        reason: impl Into<String>,
    ) {
        self.denials.record(capability, reason);
    }

    /// Current guest working directory in the attached VFS, if any.
    pub fn getcwd(&self) -> Option<&str> {
        self.vfs.as_ref().map(|vfs| vfs.getcwd())
    }

    /// Bootstrap namespace scope for the synthetic process (current uid,
    /// session 0 until sessions are modelled).
    pub fn bootstrap_scope(&self) -> bootstrap::BootstrapScope {
        bootstrap::BootstrapScope::new(self.uid, 0)
    }

    /// Maps every segment of a Mach-O image into guest memory.
    ///
    /// All non-`__PAGEZERO` segments are covered by one contiguous mapping
    /// rounded out to Windows' 64 KiB allocation granularity (the image's
    /// 16 KiB-aligned segments cannot each be placed independently with
    /// `VirtualAlloc`/`MapViewOfFileEx`). The mapping starts writable while
    /// segment bytes are copied in, then each segment gets its `initprot`
    /// permissions in the guest page table. The guest runs code through
    /// Dynarmic callbacks rather than by executing host pages directly, so
    /// host page execute bits are only a convenience.
    pub fn map_image(&mut self, image: &MachO) -> Result<(), KernelError> {
        let mut low: Option<u64> = None;
        let mut high: Option<u64> = None;
        for seg in &image.segments {
            if seg.vmsize == 0 || seg.name == "__PAGEZERO" {
                continue;
            }
            let end = seg
                .vmaddr
                .checked_add(seg.vmsize)
                .ok_or_else(|| KernelError::ImageSegmentTooLarge(seg.name.clone()))?;
            low = Some(low.map_or(seg.vmaddr, |v| v.min(seg.vmaddr)));
            high = Some(high.map_or(end, |v| v.max(end)));
        }
        let (Some(low), Some(high)) = (low, high) else {
            return Ok(());
        };
        const HOST_GRANULARITY: u64 = 0x1_0000;
        let base = low & !(HOST_GRANULARITY - 1);
        let end = high
            .checked_add(HOST_GRANULARITY - 1)
            .map(|v| v & !(HOST_GRANULARITY - 1))
            .ok_or_else(|| KernelError::ImageSegmentTooLarge("__TEXT".to_string()))?;
        let total = usize::try_from(end - base)
            .map_err(|_| KernelError::ImageSegmentTooLarge("__TEXT".to_string()))?;
        self.memory
            .map_fixed(base, total, &[], true)
            .map_err(KernelError::Memory)?;
        for seg in &image.segments {
            if seg.vmsize == 0 || seg.name == "__PAGEZERO" {
                continue;
            }
            let data = image.segment_bytes(seg);
            if !data.is_empty() && !self.memory.write_bytes(seg.vmaddr, data) {
                return Err(KernelError::ImageSegmentTooLarge(seg.name.clone()));
            }
        }
        // Apply each segment's initial VM protection (R/W/X) to the guest page
        // table. Later guest mprotect calls can change these pages normally.
        const HOST_PAGE: u64 = 0x1000;
        for seg in &image.segments {
            if seg.vmsize == 0 || seg.name == "__PAGEZERO" {
                continue;
            }
            let seg_end = seg
                .vmaddr
                .checked_add(seg.vmsize)
                .ok_or_else(|| KernelError::ImageSegmentTooLarge(seg.name.clone()))?;
            let protect_start = (seg.vmaddr & !(HOST_PAGE - 1)).max(base);
            let protect_end = seg_end
                .checked_add(HOST_PAGE - 1)
                .map(|v| v & !(HOST_PAGE - 1))
                .ok_or_else(|| KernelError::ImageSegmentTooLarge(seg.name.clone()))?
                .min(end);
            if protect_start < protect_end {
                let len = usize::try_from(protect_end - protect_start)
                    .map_err(|_| KernelError::ImageSegmentTooLarge(seg.name.clone()))?;
                self.memory
                    .protect(protect_start, len, seg.initprot & 7)
                    .map_err(KernelError::Memory)?;
            }
        }
        Ok(())
    }

    // -- clock --------------------------------------------------------------

    /// Raw timebase ticks elapsed since kernel creation (equivalent to
    /// `CNTPCT_EL0`/`CNTVCT_EL0` before the synthetic boot offset).
    pub fn elapsed_timebase_ticks(&self) -> u64 {
        timebase::duration_to_ticks(self.clock.elapsed())
    }

    /// Advances the kernel's virtual monotonic clock by `delta_ns`
    /// nanoseconds. Intended for a scheduler/test harness that advances time
    /// explicitly; the real clock keeps running and the offset is additive.
    pub fn advance_time_ns(&mut self, delta_ns: u64) {
        self.clock.offset_ns = self.clock.offset_ns.saturating_add(delta_ns);
    }

    /// `mach_absolute_time`: monotonic 24 MHz timebase ticks (synthetic 1 s
    /// base + elapsed ticks).
    pub fn absolute_time_ticks(&self) -> u64 {
        timebase::TIME_BASE_OFFSET_TICKS.saturating_add(self.elapsed_timebase_ticks())
    }

    /// `mach_continuous_time`: identical to [`Self::absolute_time_ticks`]
    /// because the sandbox has no suspend state.
    pub fn continuous_time_ticks(&self) -> u64 {
        self.absolute_time_ticks()
    }

    /// Nanosecond equivalent of `mach_absolute_time` (via
    /// [`timebase::ticks_to_ns`], truncated toward zero). Prefer
    /// [`Self::absolute_time_ticks`] for Mach-facing values.
    pub fn absolute_time_ns(&self) -> u64 {
        // With no virtual offset this is exactly ticks_to_ns(ticks). With a
        // virtual clock advance, keep the nanosecond value exact (so a
        // deadline of `now + 1` can be distinguished from `now`) while the
        // tick view advances by the rounded tick equivalent.
        if self.clock.offset_ns == 0 {
            return timebase::ticks_to_ns(self.absolute_time_ticks());
        }
        let host_ticks = timebase::TIME_BASE_OFFSET_TICKS
            .saturating_add(timebase::duration_to_ticks(self.clock.start.elapsed()));
        timebase::ticks_to_ns(host_ticks).saturating_add(self.clock.offset_ns)
    }

    /// `mach_continuous_time` in nanoseconds: identical to
    /// [`Self::absolute_time_ns`] because the sandbox has no suspend state.
    pub fn continuous_time_ns(&self) -> u64 {
        self.absolute_time_ns()
    }

    /// Monotonic time elapsed since the kernel was created (including any
    /// virtual clock advance).
    pub fn elapsed_since_start(&self) -> Duration {
        self.clock.elapsed()
    }

    /// Host wall-clock time as a duration since the Unix epoch.
    pub fn wall_time(&self) -> Duration {
        self.clock
            .wall_base
            .saturating_add(self.clock.elapsed())
    }

    /// Synthetic boot time as a duration since the Unix epoch.
    ///
    /// Wall time and Mach absolute time share the same elapsed-time origin, so
    /// `kern.boottime` must remain constant: wall time now minus synthetic
    /// uptime (`TIME_BASE_OFFSET_NS`).
    pub fn boot_time(&self) -> Duration {
        self.clock
            .wall_base
            .saturating_sub(Duration::from_nanos(TIME_BASE_OFFSET_NS))
    }

    /// One consistent snapshot for `gettimeofday`: `(unix_secs, unix_usecs,
    /// mach_absolute_time ticks)`.
    pub(crate) fn clock_snapshot(&self) -> (u64, u32, u64) {
        let elapsed = self.clock.elapsed();
        let mach_ticks =
            timebase::TIME_BASE_OFFSET_TICKS.saturating_add(timebase::duration_to_ticks(elapsed));
        let wall = self.clock.wall_base.saturating_add(elapsed);
        (wall.as_secs(), wall.subsec_micros(), mach_ticks)
    }

    // -- observability ------------------------------------------------------

    /// Counter map of calls the kernel could not implement (or only stubbed),
    /// keyed by canonical syscall name (`"open"`, `"mach_msg2_trap"`), unknown
    /// numbers (`"bsd#999"`, `"mach#-127"`), or unsupported sub-operation
    /// (`"csops(ops=8)"`, `"sysctl(mib=1.42)"`).
    pub fn unimplemented_syscalls(&self) -> &BTreeMap<String, u64> {
        &self.unimplemented
    }

    /// Total number of unimplemented/stubbed calls since creation.
    pub fn unimplemented_total(&self) -> u64 {
        self.unimplemented.values().sum()
    }

    /// The most recent unimplemented/stubbed call, including its argument
    /// registers and any decoded detail (for example a `mach_msg` header).
    pub fn last_unimplemented(&self) -> Option<&UnimplementedCall> {
        self.last_unimplemented.as_ref()
    }

    /// Sorted `name: count` lines, one per missing call (empty if none).
    pub fn format_unimplemented_report(&self) -> String {
        let mut out = String::new();
        for (name, count) in &self.unimplemented {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(&count.to_string());
            out.push('\n');
        }
        out
    }

    /// Prints the missing-call summary to stderr (nothing when empty).
    pub fn print_unimplemented_report(&self) {
        let report = self.format_unimplemented_report();
        if !report.is_empty() {
            eprint!("[kernel] unimplemented calls:\n{report}");
        }
    }
}

/// Errors while setting up the kernel layer.
#[derive(Debug)]
pub enum KernelError {
    Memory(MemoryError),
    ImageSegmentTooLarge(String),
}

impl std::fmt::Display for KernelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KernelError::Memory(e) => write!(f, "{e}"),
            KernelError::ImageSegmentTooLarge(name) => {
                write!(f, "Mach-O segment {name} is too large to map")
            }
        }
    }
}

impl std::error::Error for KernelError {}

impl From<MemoryError> for KernelError {
    fn from(e: MemoryError) -> Self {
        KernelError::Memory(e)
    }
}
