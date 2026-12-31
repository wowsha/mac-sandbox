//! Process lifecycle, credentials-beyond-identity, wait, spawn and
//! `proc_info` extensions (spec §3 and §6).
//!
//! This module owns the syscall front ends that use [`crate::process`]:
//! `fork`/`vfork`, `execve`/`__mac_execve`, `posix_spawn`, `exit`, `wait4`,
//! `waitid`, process-group/session calls, supplementary groups, `umask`,
//! `issetugid`, priorities and the process-table-aware `proc_info` /
//! `proc_info_extended_id` implementations.
//!
//! # Single-execution non-blocking convention
//!
//! The runtime executes one guest thread in one guest process. `fork`,
//! `vfork` and `posix_spawn` therefore require a [`crate::process::ProcessHost`]
//! supervisor hook:
//!
//! * With a host installed, the kernel validates arguments, inserts the child
//!   record, builds a [`crate::process::SpawnRequest`] snapshot and calls
//!   [`crate::process::ProcessHost::spawn_child`]. On success the syscall
//!   returns the child pid to the parent (the host runs the child worker).
//! * Without a host, `fork`/`vfork`/`posix_spawn` return `ENOSYS` (recorded
//!   under the canonical syscall name, matching pre-process-model behavior)
//!   and do not modify the current process.
//!
//! With blocking waits disabled, `wait4`/`waitid` never sleep: if no child is
//! ready they return `0` (the `WNOHANG` result) when matching children exist,
//! or `ECHILD` when the caller has no matching children. With blocking waits
//! enabled, a wait without `WNOHANG` parks until a matching child event or
//! signal arrives; [`Kernel::report_child_status`] wakes it.
//!
//! # Exec and exit
//!
//! `execve` and `posix_spawn(SETEXEC)` replace the current record's image
//! metadata, reset caught signals/threads/workqueue, queue an
//! [`crate::process::ExecRequest`] (drained by the runtime with
//! [`Kernel::take_pending_exec`]) and return `0`. The runtime is responsible
//! for loading the new Mach-O image; the kernel deliberately does not read
//! the VFS here so a supervisor can return its own load errors from
//! `spawn_child`.
//!
//! `exit`/`_exit` transitions the current record to `Zombie`, posts `SIGCHLD`
//! to its parent record (when present) and still returns
//! [`crate::SyscallOutcome::Exit`] with the raw code so the existing runtime
//! loop is unchanged.

use macsandbox_arch::GuestState;

use super::{TrapKind, return_error, return_value, trace_detail};
use crate::abi::*;
use crate::process::*;
use crate::signals::SINFO_SIZE;
use crate::signals::frame::encode_siginfo;
use crate::signals::{DefaultAction, SIGKILL, SIGTERM, SigInfo, default_action};
use crate::threads::ThreadRunState;
use crate::{Kernel, SyscallOutcome};

const MAX_EXEC_ARGS: usize = 16 * 1024;
const MAX_ACTION_BLOB: usize = 16 * 1024 * 1024;

fn spawn_probe_enabled() -> bool {
    std::env::var_os("MACSANDBOX_PROBE").is_some()
}

fn spawn_probe(message: std::fmt::Arguments<'_>) {
    if spawn_probe_enabled() {
        eprintln!("[spawn-probe] {message}");
    }
}

// ---------------------------------------------------------------------------
// Guest memory helpers
// ---------------------------------------------------------------------------

/// Reads a NUL-terminated guest string of at most `max` bytes (excluding the
/// NUL). Unmapped bytes are `EFAULT`; a missing terminator is
/// `ENAMETOOLONG`.
fn read_guest_c_string(kernel: &Kernel, addr: u64, max: usize) -> Result<String, u64> {
    if addr == 0 {
        return Err(EFAULT);
    }
    let mut bytes = Vec::new();
    for i in 0..=max {
        let Some(a) = addr.checked_add(i as u64) else {
            return Err(EFAULT);
        };
        let Some(b) = kernel.memory.read_bytes(a, 1) else {
            return Err(EFAULT);
        };
        if b[0] == 0 {
            return Ok(String::from_utf8_lossy(&bytes).into_owned());
        }
        if bytes.len() >= max {
            return Err(ENAMETOOLONG);
        }
        bytes.push(b[0]);
    }
    Err(ENAMETOOLONG)
}

/// Reads a guest pointer vector (`char *const argv[]` / `envp[]`). A null
/// vector is treated as empty, like XNU's `exec_extract_strings`. Total
/// string bytes are limited to `ARG_MAX` (`E2BIG`).
fn read_guest_string_vector(kernel: &Kernel, ptr: u64) -> Result<Vec<String>, u64> {
    if ptr == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut total = 0usize;
    for i in 0..MAX_EXEC_ARGS {
        let slot = ptr.checked_add((i as u64) * 8).ok_or(EFAULT)?;
        let entry = kernel.memory.read_u64(slot).ok_or(EFAULT)?;
        if entry == 0 {
            return Ok(out);
        }
        let string = read_guest_c_string(kernel, entry, SPAWN_ARG_MAX)?;
        total = total.saturating_add(string.len() + 1);
        if total > SPAWN_ARG_MAX {
            return Err(E2BIG);
        }
        out.push(string);
    }
    Err(E2BIG)
}

fn read_guest_bytes(kernel: &Kernel, addr: u64, len: usize) -> Result<Vec<u8>, u64> {
    if len == 0 {
        return Ok(Vec::new());
    }
    kernel
        .memory
        .read_bytes(addr, len)
        .map(|b| b.to_vec())
        .ok_or(EFAULT)
}

fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().expect("4 bytes"))
}

fn get_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(buf[off..off + 4].try_into().expect("4 bytes"))
}

fn get_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().expect("8 bytes"))
}

fn c_string_in_slice(slice: &[u8]) -> Option<String> {
    let end = slice.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

// ---------------------------------------------------------------------------
// exit / fork / execve
// ---------------------------------------------------------------------------

impl Kernel {
    /// Allocates a child PID, preferring the host/broker-wide allocator when
    /// available and skipping PIDs already present in the local table.
    fn allocate_child_pid(&mut self) -> Option<i32> {
        for _ in 0..64 {
            let mut host = self.process_host.take();
            let candidate = host.as_mut().and_then(|h| h.allocate_pid(self));
            self.process_host = host;
            let Some(pid) = candidate else {
                break;
            };
            if pid > 1 && pid != self.pid && !self.processes.contains(pid) {
                return Some(pid);
            }
        }
        self.processes.allocate_pid()
    }

    /// `exit(1)` / `_exit(1)`: records the exit status, posts `SIGCHLD` to
    /// the parent record if present, and returns the runtime's exit outcome.
    pub(crate) fn sys_exit(&mut self, state: &mut GuestState) -> SyscallOutcome {
        let code = state.x[0] as i32;
        self.flush_firehose();
        self.finish_current_process(ExitStatus::Exited(code));
        SyscallOutcome::Exit(code)
    }

    /// `fork(2)` / `vfork(66)`. `vfork` is a minimal alias for `fork`: the
    /// kernel returns the child pid and the supervisor is told the request
    /// kind is `VFork` (the host may optimize/clone differently); the parent
    /// is not parked because this is a non-blocking single-execution model.
    pub(crate) fn sys_fork(&mut self, state: &mut GuestState, kind: SpawnKind) {
        if self.process_host.is_none() {
            let number = if kind == SpawnKind::VFork {
                SYS_VFORK
            } else {
                SYS_FORK
            };
            self.unimplemented_bsd(number, state);
            return;
        }
        match self.spawn_fork_like(kind, state) {
            Ok(pid) => return_value(state, pid as u64),
            Err(errno) => return_error(state, errno),
        }
    }

    fn spawn_fork_like(&mut self, kind: SpawnKind, state: &GuestState) -> Result<i32, u64> {
        self.sync_current_process();
        let parent = self.current_process_snapshot();
        let mut child_state = state.clone();
        let fork_cthread_self = self
            .threads
            .record(self.threads.current_tid())
            .map(|rec| rec.cthread_self)
            .unwrap_or(self.thread.cthread_self);
        let Some(child_pid) = self.allocate_child_pid() else {
            return Err(EAGAIN);
        };
        // XNU arm64 fork ABI (thread_set_child): the child resumes after the
        // svc with x0 = child pid and x1 = 1. libsystem_kernel's __fork wrapper
        // uses x1 to detect the child, resets its cached getpid(), and returns
        // 0 to the caller. The parent gets x1 = 0 and x0 = child pid.
        child_state.x[0] = child_pid as u64;
        child_state.x[1] = 1;
        child_state.set_carry(false);
        let now_ns = self.elapsed_since_start().as_nanos().min(u64::MAX as u128) as u64;
        let mut child = parent.fork_child(child_pid, now_ns);
        child.signals = self.signals.forked_child();
        child.fds.owner = FdTableOwner::SupervisorWorker;
        child.fds.cloexec_default = false;
        child.fds.clofork_default = false;
        if !self.processes.insert_record(child.clone()) {
            return Err(EAGAIN);
        }
        let threads = forked_thread_table(&self.threads, child_pid);
        let request = SpawnRequest {
            kind,
            child_pid,
            child: child.clone(),
            threads,
            file_actions: Vec::new(),
            exec: None,
            fork_state: Some(child_state),
            fork_cthread_self,
            notes: ForkNotes::default(),
        };
        self.run_spawn_request(request, child_pid)
    }

    fn run_spawn_request(&mut self, request: SpawnRequest, child_pid: i32) -> Result<i32, u64> {
        let mut host = self.process_host.take();
        let result = match host.as_mut() {
            Some(h) => h.spawn_child(self, request),
            None => Err(ENOSYS),
        };
        self.process_host = host;
        match result {
            Ok(res) => {
                if let Some(rec) = self.processes.get_mut(child_pid) {
                    rec.host_handle = res.handle;
                    if res.suspended {
                        rec.state = ProcessState::Suspended;
                    }
                }
                Ok(child_pid)
            }
            Err(errno) => {
                self.processes.remove_record(child_pid);
                Err(if errno == 0 { ENOSYS } else { errno })
            }
        }
    }

    /// `execve(59)` / `__mac_execve(380)`.
    pub(crate) fn sys_execve(&mut self, state: &mut GuestState) {
        let path = match read_guest_c_string(self, state.x[0], MAXPATHLEN) {
            Ok(p) if p.is_empty() => {
                return_error(state, ENOENT);
                return;
            }
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        spawn_probe(format_args!(
            "execve pid={} euid={} uid={} pgid={} sid={} path={path:?}",
            self.pid, self.euid, self.uid, self.pgid, self.sid
        ));
        if let Err(e) = self.validate_exec_path(&path) {
            spawn_probe(format_args!(
                "execve validate_exec_path path={path:?} -> errno={e}"
            ));
            return_error(state, e);
            return;
        }
        let argv = match read_guest_string_vector(self, state.x[1]) {
            Ok(v) => v,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let env = match read_guest_string_vector(self, state.x[2]) {
            Ok(v) => v,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if super::trace_detail_enabled() {
            super::trace_detail(format_args!(
                "execve path={path} argv={argv:?} env={env:?}"
            ));
        }
        self.sync_current_process();
        let request = ExecRequest {
            pid: self.pid,
            path,
            argv,
            env,
            attrs: SpawnAttributes::default(),
            file_actions: Vec::new(),
            replace_current: true,
        };
        if let Err(e) = self.exec_current_process(request) {
            spawn_probe(format_args!("execve exec_current_process -> errno={e}"));
            return_error(state, e);
            return;
        }
        return_value(state, 0);
    }

    // -----------------------------------------------------------------------
    // posix_spawn(244)
    // -----------------------------------------------------------------------

    /// `posix_spawn(244)`: `(pid_t *pid, const char *path, const struct
    /// _posix_spawn_args_desc *adesc, char **argv, char **envp)`.
    pub(crate) fn sys_posix_spawn(&mut self, state: &mut GuestState) {
        let pid_out = state.x[0];
        let path_ptr = state.x[1];
        let adesc_ptr = state.x[2];
        let argv_ptr = state.x[3];
        let envp_ptr = state.x[4];
        spawn_probe(format_args!(
            "posix_spawn enter pid={} euid={} uid={} pgid={} sid={} path_ptr={path_ptr:#x} adesc_ptr={adesc_ptr:#x} pid_out={pid_out:#x}",
            self.pid, self.euid, self.uid, self.pgid, self.sid
        ));

        if pid_out != 0 && !self.memory.is_mapped(pid_out, 4) {
            return_error(state, EFAULT);
            return;
        }
        let path = match read_guest_c_string(self, path_ptr, MAXPATHLEN) {
            Ok(p) if p.is_empty() => {
                return_error(state, ENOENT);
                return;
            }
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let (attrs, file_actions) = match self.parse_spawn_desc(adesc_ptr) {
            Ok(v) => v,
            Err(e) => {
                spawn_probe(format_args!(
                    "posix_spawn parse_spawn_desc path={path:?} adesc={adesc_ptr:#x} -> errno={e}"
                ));
                return_error(state, e);
                return;
            }
        };
        spawn_probe(format_args!(
            "posix_spawn parsed path={path:?} flags={:#06x} pgroup={} sigdefault={:#x} sigmask={:#x} qos={:#x} role={} persona={:?} posix_cred={:?} port_actions={:?} actions={file_actions:?}",
            attrs.flags,
            attrs.pgroup,
            attrs.sigdefault,
            attrs.sigmask,
            attrs.qos_clamp,
            attrs.darwin_role,
            attrs.persona,
            attrs.posix_cred,
            attrs.port_actions
        ));
        let argv = match read_guest_string_vector(self, argv_ptr) {
            Ok(v) => v,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let env = match read_guest_string_vector(self, envp_ptr) {
            Ok(v) => v,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        trace_detail(format_args!(
            "posix_spawn path={path} argv={argv:?} attrs={attrs:?} actions={file_actions:?}"
        ));

        if attrs.has(POSIX_SPAWN_SETPGROUP) && attrs.pgroup < 0 {
            spawn_probe(format_args!(
                "posix_spawn check SETPGROUP pgroup={} < 0 -> EINVAL",
                attrs.pgroup
            ));
            return_error(state, EINVAL);
            return;
        }
        if attrs.has(POSIX_SPAWN_SETEXEC) {
            if let Err(e) = self.validate_exec_path(&path) {
                spawn_probe(format_args!(
                    "posix_spawn SETEXEC validate_exec_path path={path:?} -> errno={e}"
                ));
                return_error(state, e);
                return;
            }
            // SETEXEC replaces the calling image; validate session/group
            // rules that would fail after image activation.
            if attrs.has(POSIX_SPAWN_SETSID) && self.pgid == self.pid {
                spawn_probe(format_args!(
                    "posix_spawn SETEXEC SETSID check pid={} pgid={} -> EPERM",
                    self.pid, self.pgid
                ));
                return_error(state, EPERM);
                return;
            }
            if attrs.has(POSIX_SPAWN_SETPGROUP)
                && self.pgid == self.pid
                && attrs.pgroup != 0
                && attrs.pgroup != self.pid
            {
                spawn_probe(format_args!(
                    "posix_spawn SETEXEC SETPGROUP check pid={} pgid={} pgroup={} -> EPERM",
                    self.pid, self.pgid, attrs.pgroup
                ));
                return_error(state, EPERM);
                return;
            }
            spawn_probe(format_args!(
                "posix_spawn SETEXEC validated path={path:?}, replacing pid={}",
                self.pid
            ));
            self.sync_current_process();
            let request = ExecRequest {
                pid: self.pid,
                path,
                argv,
                env,
                attrs,
                file_actions,
                replace_current: true,
            };
            if let Err(e) = self.exec_current_process(request) {
                spawn_probe(format_args!(
                    "posix_spawn SETEXEC exec_current_process -> errno={e}"
                ));
                return_error(state, e);
                return;
            }
            return_value(state, 0);
            return;
        }

        if self.process_host.is_none() {
            self.unimplemented_bsd(SYS_POSIX_SPAWN, state);
            return;
        }
        match self.spawn_posix_child(path, argv, env, attrs, file_actions) {
            Ok(pid) => {
                spawn_probe(format_args!("posix_spawn spawn_posix_child -> child={pid}"));
                if pid_out != 0 && !self.memory.write_bytes(pid_out, &pid.to_le_bytes()) {
                    self.processes.remove_record(pid);
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            Err(errno) => {
                spawn_probe(format_args!("posix_spawn spawn_posix_child -> errno={errno}"));
                return_error(state, errno)
            }
        }
    }

    fn spawn_posix_child(
        &mut self,
        path: String,
        argv: Vec<String>,
        env: Vec<String>,
        attrs: SpawnAttributes,
        file_actions: Vec<SpawnFileAction>,
    ) -> Result<i32, u64> {
        self.sync_current_process();
        let parent = self.current_process_snapshot();
        let Some(child_pid) = self.allocate_child_pid() else {
            return Err(EAGAIN);
        };
        let now_ns = self.elapsed_since_start().as_nanos().min(u64::MAX as u128) as u64;
        let mut child = parent.fork_child(child_pid, now_ns);
        // Spawn performs fork + exec: start from the live fork signal state,
        // then apply exec resets and the spawn attributes.
        child.signals = self.signals.forked_child();
        child.signals.on_exec();
        if attrs.has(POSIX_SPAWN_SETSIGDEF) {
            for sig in 1..NSIG as u32 {
                if attrs.sigdefault & sigmask(sig) != 0 {
                    child.signals.reset_action(sig);
                    child.signals.clear_pending(sig);
                }
            }
        }
        if attrs.has(POSIX_SPAWN_SETSIGMASK) {
            let mask = attrs.sigmask & !SIG_CANTMASK;
            child.signals.mask = mask;
            child.signals.process_mask = mask;
        }
        child.exec_path = path.clone();
        child.process_name = basename_of(&path);
        child.argv = argv;
        child.env = env;
        child.exec_time_ns = Some(now_ns);
        child.state = if attrs.has(POSIX_SPAWN_START_SUSPENDED) {
            ProcessState::Suspended
        } else {
            ProcessState::Runnable
        };
        child.ugid_tainted = false;
        child.spawn_flags = attrs.flags;
        child.qos_clamp = attrs.qos_clamp;
        child.darwin_role = attrs.darwin_role;
        child.binprefs = attrs.binprefs;
        child.fds.owner = FdTableOwner::SupervisorWorker;
        child.fds.vfs_attached = self.vfs.is_some();
        child.fds.cloexec_default = attrs.has(POSIX_SPAWN_CLOEXEC_DEFAULT);
        child.fds.clofork_default = attrs.has(POSIX_SPAWN_CLOFORK_DEFAULT);

        if attrs.has(POSIX_SPAWN_RESETIDS) {
            child.euid = child.ruid;
            child.egid = child.rgid;
        }
        if let Some(persona) = &attrs.persona {
            child.persona_id = persona.id;
            if persona.flags & POSIX_SPAWN_POSIX_CRED_UID != 0 {
                child.ruid = persona.uid;
                child.euid = persona.uid;
                child.suid = persona.uid;
            }
            if persona.flags & POSIX_SPAWN_POSIX_CRED_GID != 0 {
                child.rgid = persona.gid;
                child.egid = persona.gid;
                child.sgid = persona.gid;
            }
            if persona.flags & POSIX_SPAWN_POSIX_CRED_GROUPS != 0 {
                child.groups = persona.groups.clone();
            }
        }
        if let Some(cred) = &attrs.posix_cred {
            if cred.flags & POSIX_SPAWN_POSIX_CRED_UID != 0 {
                child.ruid = cred.uid;
                child.euid = cred.uid;
                child.suid = cred.uid;
            }
            if cred.flags & POSIX_SPAWN_POSIX_CRED_GID != 0 {
                child.rgid = cred.gid;
                child.egid = cred.gid;
                child.sgid = cred.gid;
            }
            if cred.flags & POSIX_SPAWN_POSIX_CRED_GROUPS != 0 {
                child.groups = cred.groups.clone();
            }
        }

        // Process group / session attributes.
        if attrs.has(POSIX_SPAWN_SETPGROUP) && !attrs.has(POSIX_SPAWN_SETSID) {
            let new_pgid = if attrs.pgroup == 0 {
                child_pid
            } else {
                attrs.pgroup
            };
            if new_pgid != child_pid && !self.pgid_exists_in_session(new_pgid, parent.sid) {
                spawn_probe(format_args!(
                    "spawn_posix_child SETPGROUP check child={child_pid} new_pgid={new_pgid} parent_sid={} -> EPERM",
                    parent.sid
                ));
                return Err(EPERM);
            }
            child.pgid = new_pgid;
        }
        if attrs.has(POSIX_SPAWN_SETSID) {
            child.sid = child_pid;
            child.pgid = child_pid;
            child.controlling_tty = None;
        }

        if !self.processes.insert_record(child.clone()) {
            return Err(EAGAIN);
        }
        let mut threads = forked_thread_table(&self.threads, child_pid);
        if attrs.has(POSIX_SPAWN_START_SUSPENDED)
            && let Some(main) = threads.record_mut(1)
        {
            main.suspend_count = 1;
            main.run_state = ThreadRunState::Stopped;
        }
        let exec = ExecRequest {
            pid: child_pid,
            path,
            argv: child.argv.clone(),
            env: child.env.clone(),
            attrs: attrs.clone(),
            file_actions: file_actions.clone(),
            replace_current: false,
        };
        let notes = ForkNotes {
            cloexec_default: attrs.has(POSIX_SPAWN_CLOEXEC_DEFAULT),
            clofork_default: attrs.has(POSIX_SPAWN_CLOFORK_DEFAULT),
            ..ForkNotes::default()
        };
        let request = SpawnRequest {
            kind: SpawnKind::PosixSpawn,
            child_pid,
            child: child.clone(),
            threads,
            file_actions,
            exec: Some(exec),
            fork_state: None,
            fork_cthread_self: 0,
            notes,
        };
        self.run_spawn_request(request, child_pid)
    }

    /// Parses and validates `struct _posix_spawn_args_desc` and its pointed-to
    /// attribute/file-action/port-action blobs.
    fn parse_spawn_desc(
        &mut self,
        adesc_ptr: u64,
    ) -> Result<(SpawnAttributes, Vec<SpawnFileAction>), u64> {
        let mut attrs = SpawnAttributes::default();
        let mut file_actions = Vec::new();
        if adesc_ptr == 0 {
            return Ok((attrs, file_actions));
        }
        let desc = read_guest_bytes(self, adesc_ptr, SPAWN_ARGS_DESC_SIZE)?;
        let attr_size = get_u64(&desc, 0) as usize;
        let attrp = get_u64(&desc, 8);
        let fa_size = get_u64(&desc, 16) as usize;
        let fa_ptr = get_u64(&desc, 24);
        let pa_size = get_u64(&desc, 32) as usize;
        let pa_ptr = get_u64(&desc, 40);
        let persona_size = get_u64(&desc, 80) as usize;
        let persona_ptr = get_u64(&desc, 88);
        let pcred_size = get_u64(&desc, 96) as usize;
        let pcred_ptr = get_u64(&desc, 104);
        let root_size = get_u64(&desc, 112) as usize;
        let root_ptr = get_u64(&desc, 120);
        let conclave_size = get_u64(&desc, 128) as usize;
        let conclave_ptr = get_u64(&desc, 136);

        if attr_size != 0 {
            if attrp == 0 || attr_size < SPAWN_ATTR_PREFIX_SIZE {
                return Err(EINVAL);
            }
            let raw = read_guest_bytes(self, attrp, SPAWN_ATTR_PREFIX_SIZE)?;
            attrs.flags = u16::from_le_bytes([raw[0], raw[1]]);
            attrs.sigdefault = get_u32(&raw, 4);
            attrs.sigmask = get_u32(&raw, 8);
            attrs.pgroup = get_i32(&raw, 12);
            for (i, slot) in attrs.binprefs.iter_mut().enumerate() {
                *slot = get_i32(&raw, 16 + i * 4);
            }
            attrs.pcontrol = get_i32(&raw, 32);
            attrs.apptype = get_i32(&raw, 36);
            attrs.priority = get_i32(&raw, 68);
            attrs.memlimit_active = get_i32(&raw, 72);
            attrs.memlimit_inactive = get_i32(&raw, 76);
            attrs.qos_clamp = get_u64(&raw, 80);
            attrs.darwin_role = get_i32(&raw, 88);
            attrs.thread_limit = get_i32(&raw, 92);
            attrs.options = get_u32(&raw, 128);
            attrs.port_soft_limit = get_u32(&raw, 132);
            attrs.port_hard_limit = get_u32(&raw, 136);
            attrs.filedesc_soft_limit = get_u32(&raw, 140);
            attrs.filedesc_hard_limit = get_u32(&raw, 144);

            if attrs.has(POSIX_SPAWN_SETEXEC) && conclave_size > 0 && conclave_ptr != 0 {
                return Err(EINVAL);
            }
        }

        if fa_size != 0 {
            let nofile = self.limits[crate::limits::RLIMIT_NOFILE].cur;
            let max_actions = usize::try_from(nofile).unwrap_or(usize::MAX);
            let max_size = SPAWN_FILE_ACTIONS_HEADER_SIZE
                .saturating_add(max_actions.saturating_mul(SPAWN_FILE_ACTION_SIZE))
                .min(MAX_ACTION_BLOB);
            if fa_size < SPAWN_FILE_ACTIONS_HEADER_SIZE + SPAWN_FILE_ACTION_SIZE
                || fa_size > max_size
            {
                return Err(EINVAL);
            }
            if fa_ptr == 0 {
                return Err(EFAULT);
            }
            let blob = read_guest_bytes(self, fa_ptr, fa_size)?;
            let _alloc = get_i32(&blob, 0);
            let count = get_i32(&blob, 4);
            if count < 0 {
                return Err(EINVAL);
            }
            let expected = SPAWN_FILE_ACTIONS_HEADER_SIZE
                .checked_add((count as usize).saturating_mul(SPAWN_FILE_ACTION_SIZE))
                .ok_or(EINVAL)?;
            if expected != fa_size {
                return Err(EINVAL);
            }
            for i in 0..count as usize {
                let base = SPAWN_FILE_ACTIONS_HEADER_SIZE + i * SPAWN_FILE_ACTION_SIZE;
                let act = &blob[base..base + SPAWN_FILE_ACTION_SIZE];
                let typ = get_i32(act, 0);
                let arg = get_i32(act, 4);
                let action = match typ {
                    0 => {
                        let oflag = get_i32(act, 8);
                        let mode = u16::from_le_bytes([act[12], act[13]]);
                        // `_psfa_action_t.psfaa_openargs`: oflag at 8, mode at
                        // 12, then the path at 14 (char array, 2-byte aligned).
                        let path = c_string_in_slice(&act[14..14 + MAXPATHLEN]).ok_or(EINVAL)?;
                        if arg < 0 {
                            return Err(EINVAL);
                        }
                        SpawnFileAction::Open {
                            fd: arg,
                            oflag,
                            mode,
                            path,
                        }
                    }
                    1 => {
                        if arg < 0 {
                            return Err(EINVAL);
                        }
                        SpawnFileAction::Close { fd: arg }
                    }
                    2 => {
                        let new_fd = get_i32(act, 8);
                        if arg < 0 || new_fd < 0 {
                            return Err(EINVAL);
                        }
                        SpawnFileAction::Dup2 { fd: arg, new_fd }
                    }
                    3 => {
                        if arg < 0 {
                            return Err(EINVAL);
                        }
                        SpawnFileAction::Inherit { fd: arg }
                    }
                    4 => {
                        let new_fd = get_i32(act, 8);
                        if new_fd < 0 {
                            return Err(EINVAL);
                        }
                        SpawnFileAction::FileportDup2 {
                            port: arg as u32,
                            new_fd,
                        }
                    }
                    5 => {
                        let path = c_string_in_slice(&act[8..8 + MAXPATHLEN]).ok_or(EINVAL)?;
                        SpawnFileAction::Chdir { path }
                    }
                    6 => {
                        if arg < 0 {
                            return Err(EINVAL);
                        }
                        SpawnFileAction::Fchdir { fd: arg }
                    }
                    _ => return Err(EINVAL),
                };
                file_actions.push(action);
            }
        }

        if pa_size != 0 {
            if pa_size < SPAWN_PORT_ACTIONS_HEADER_SIZE + SPAWN_PORT_ACTION_SIZE
                || pa_size > GUEST_PAGE_SIZE as usize
            {
                return Err(EINVAL);
            }
            if pa_ptr == 0 {
                return Err(EFAULT);
            }
            let blob = read_guest_bytes(self, pa_ptr, pa_size)?;
            let count = get_i32(&blob, 4);
            if count < 0 {
                return Err(EINVAL);
            }
            let expected = SPAWN_PORT_ACTIONS_HEADER_SIZE
                .checked_add((count as usize).saturating_mul(SPAWN_PORT_ACTION_SIZE))
                .ok_or(EINVAL)?;
            if expected != pa_size {
                return Err(EINVAL);
            }
            for i in 0..count as usize {
                let base = SPAWN_PORT_ACTIONS_HEADER_SIZE + i * SPAWN_PORT_ACTION_SIZE;
                let typ = get_i32(&blob, base);
                if !(0..=5).contains(&typ) {
                    return Err(EINVAL);
                }
                attrs.port_actions.push(crate::process::SpawnPortAction {
                    kind: typ,
                    mask: get_u32(&blob, base + 4),
                    new_port: get_u32(&blob, base + 8),
                    behavior: get_i32(&blob, base + 12),
                    flavor: get_i32(&blob, base + 16),
                    which: get_i32(&blob, base + 20),
                });
            }
        }

        if persona_size != 0 && persona_ptr != 0 {
            if persona_size != SPAWN_PERSONA_INFO_SIZE {
                return Err(ERANGE);
            }
            let raw = read_guest_bytes(self, persona_ptr, persona_size)?;
            let id = get_u32(&raw, 0);
            let flags = get_u32(&raw, 4);
            let uid = get_u32(&raw, 8);
            let gid = get_u32(&raw, 12);
            let ngroups = get_u32(&raw, 16) as usize;
            let gmuid = get_u32(&raw, 84);
            if ngroups > NGROUPS_MAX {
                return Err(EINVAL);
            }
            if flags & POSIX_SPAWN_POSIX_CRED_GROUPS != 0 && ngroups > NGROUPS_MAX {
                return Err(EINVAL);
            }
            if !self.identity.personas.contains_key(&id) {
                return Err(ESRCH);
            }
            if self.euid != 0 && (uid == 0 || gid == 0) {
                spawn_probe(format_args!(
                    "parse_spawn_desc persona check euid={} persona_uid={} persona_gid={} -> EPERM",
                    self.euid, uid, gid
                ));
                return Err(EPERM);
            }
            let mut groups = Vec::with_capacity(ngroups);
            for i in 0..ngroups {
                groups.push(get_u32(&raw, 20 + i * 4));
            }
            attrs.persona = Some(PersonaCred {
                id,
                flags,
                uid,
                gid,
                groups,
                gmuid,
            });
        }

        if pcred_size != 0 && pcred_ptr != 0 {
            if pcred_size != SPAWN_POSIX_CRED_INFO_SIZE {
                return Err(ERANGE);
            }
            if self.euid != 0 {
                spawn_probe(format_args!(
                    "parse_spawn_desc posix_cred check euid={} -> EPERM",
                    self.euid
                ));
                return Err(EPERM);
            }
            let raw = read_guest_bytes(self, pcred_ptr, pcred_size)?;
            let flags = get_u32(&raw, 0);
            let uid = get_u32(&raw, 4);
            let gid = get_u32(&raw, 8);
            let ngroups = get_u32(&raw, 12) as usize;
            let gmuid = get_u32(&raw, 80);
            if ngroups > NGROUPS_MAX {
                return Err(EINVAL);
            }
            let mut groups = Vec::with_capacity(ngroups);
            for i in 0..ngroups {
                groups.push(get_u32(&raw, 16 + i * 4));
            }
            let login = c_string_in_slice(&raw[84..]).unwrap_or_default();
            attrs.posix_cred = Some(PosixCred {
                flags,
                uid,
                gid,
                groups,
                gmuid,
                login,
            });
        }

        if root_size > 0 && root_size <= MAXPATHLEN && root_ptr != 0 {
            attrs.subsystem_root_path = read_guest_c_string(self, root_ptr, MAXPATHLEN).ok();
        }
        let _ = (conclave_size, conclave_ptr);

        Ok((attrs, file_actions))
    }

    fn pgid_exists_in_session(&self, pgid: i32, sid: i32) -> bool {
        if self
            .processes
            .records()
            .any(|r| r.pgid == pgid && r.sid == sid && r.state.is_alive())
        {
            return true;
        }
        self.process_host
            .as_ref()
            .is_some_and(|host| {
                host.published_processes()
                    .into_iter()
                    .any(|r| r.pgid == pgid && r.sid == sid && r.state.is_alive())
            })
    }

    // -----------------------------------------------------------------------
    // Process groups / sessions
    // -----------------------------------------------------------------------

    pub(crate) fn sys_setpgid(&mut self, state: &mut GuestState) {
        let pid = state.x[0] as i32;
        let pgid = state.x[1] as i32;
        self.sync_current_process();
        let self_pid = self.pid;
        let target_pid = if pid == 0 || pid == self_pid {
            self_pid
        } else {
            let Some(target) = self.processes.get(pid) else {
                return_error(state, ESRCH);
                return;
            };
            if target.ppid != self_pid {
                return_error(state, ESRCH);
                return;
            }
            pid
        };
        let (target_sid, target_pgid) = {
            let rec = self.processes.get(target_pid).expect("target exists");
            (rec.sid, rec.pgid)
        };
        if target_pid != self_pid && target_sid != self.sid {
            return_error(state, EPERM);
            return;
        }
        if target_sid == target_pid {
            return_error(state, EPERM);
            return;
        }
        if pgid < 0 {
            return_error(state, EINVAL);
            return;
        }
        let new_pgid = if pgid == 0 { target_pid } else { pgid };
        if new_pgid != target_pid {
            let Some(group) = self
                .processes
                .records()
                .find(|r| r.pgid == new_pgid && r.state.is_alive())
            else {
                return_error(state, EPERM);
                return;
            };
            if group.sid != target_sid {
                return_error(state, EPERM);
                return;
            }
        }
        let _ = target_pgid;
        if target_pid == self_pid {
            self.pgid = new_pgid;
            self.sync_current_process();
            if let Some(rec) = self.processes.get_mut(self_pid) {
                rec.pgid = new_pgid;
            }
        } else {
            if let Some(rec) = self.processes.get_mut(target_pid) {
                rec.pgid = new_pgid;
            }
            self.notify_host_set_child_pgid(target_pid, new_pgid);
        }
        return_value(state, 0);
    }

    pub(crate) fn sys_setsid(&mut self, state: &mut GuestState) {
        self.sync_current_process();
        // A process-group leader cannot call setsid (EPERM), except that
        // launchd (pid 1) calls setsid during early boot and treats any error
        // as fatal; allow the init process to establish its own session.
        if self.pgid == self.pid && self.pid != 1 {
            spawn_probe(format_args!(
                "setsid check pid={} pgid={} -> EPERM",
                self.pid, self.pgid
            ));
            return_error(state, EPERM);
            return;
        }
        let pid = self.pid;
        let old_sid = self.sid;
        self.tty_detach_session(old_sid);
        self.sid = pid;
        self.pgid = pid;
        self.sync_current_process();
        if let Some(rec) = self.processes.get_mut(pid) {
            rec.sid = pid;
            rec.pgid = pid;
            rec.controlling_tty = None;
        }
        return_value(state, pid as u64);
    }

    pub(crate) fn sys_getpgid(&mut self, state: &mut GuestState) {
        let pid = state.x[0] as i32;
        self.sync_current_process();
        if pid == 0 || pid == self.pid {
            return_value(state, self.pgid as u64);
            return;
        }
        match self.snapshot_for_pid(pid) {
            Some(rec) => return_value(state, rec.pgid as u64),
            None => return_error(state, ESRCH),
        }
    }

    pub(crate) fn sys_getsid(&mut self, state: &mut GuestState) {
        let pid = state.x[0] as i32;
        self.sync_current_process();
        if pid == 0 || pid == self.pid {
            return_value(state, self.sid as u64);
            return;
        }
        match self.snapshot_for_pid(pid) {
            Some(rec) => return_value(state, rec.sid as u64),
            None => return_error(state, ESRCH),
        }
    }

    // -----------------------------------------------------------------------
    // Groups / umask / issetugid
    // -----------------------------------------------------------------------

    pub(crate) fn sys_getgroups(&mut self, state: &mut GuestState) {
        let size = state.x[0] as u32 as usize;
        let ptr = state.x[1];
        self.sync_current_process();
        let groups = self
            .processes
            .get(self.pid)
            .map(|r| r.groups.clone())
            .unwrap_or_default();
        if size == 0 {
            return_value(state, groups.len() as u64);
            return;
        }
        if ptr == 0 {
            return_error(state, EFAULT);
            return;
        }
        if size < groups.len() {
            return_error(state, EINVAL);
            return;
        }
        let mut bytes = Vec::with_capacity(groups.len() * 4);
        for g in &groups {
            bytes.extend_from_slice(&g.to_le_bytes());
        }
        if !bytes.is_empty() && !self.memory.write_bytes(ptr, &bytes) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, groups.len() as u64);
    }

    pub(crate) fn sys_setgroups(&mut self, state: &mut GuestState) {
        let size = state.x[0] as u32 as usize;
        let ptr = state.x[1];
        self.sync_current_process();
        if self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        if size > NGROUPS_MAX {
            return_error(state, EINVAL);
            return;
        }
        let mut groups = Vec::with_capacity(size);
        if size > 0 {
            if ptr == 0 {
                return_error(state, EFAULT);
                return;
            }
            let Some(bytes) = self.memory.read_bytes(ptr, size * 4) else {
                return_error(state, EFAULT);
                return;
            };
            for i in 0..size {
                groups.push(get_u32(bytes, i * 4));
            }
        }
        self.set_current_groups(groups);
        return_value(state, 0);
    }

    pub(crate) fn sys_initgroups(&mut self, state: &mut GuestState) {
        if self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        self.sys_setgroups(state);
    }

    fn set_current_groups(&mut self, groups: Vec<u32>) {
        let pid = self.pid;
        let changed = self
            .processes
            .get(pid)
            .map(|r| r.groups != groups)
            .unwrap_or(true);
        if let Some(rec) = self.processes.get_mut(pid) {
            rec.groups = groups;
            if changed {
                rec.ugid_tainted = true;
            }
        }
    }

    pub(crate) fn sys_umask(&mut self, state: &mut GuestState) {
        self.sync_current_process();
        let new_mask = (state.x[0] as u32) & 0o777;
        let pid = self.pid;
        let rec = self.processes.get_mut(pid).expect("current record");
        let old = rec.umask & 0o777;
        rec.umask = new_mask;
        return_value(state, old as u64);
    }

    pub(crate) fn sys_issetugid(&mut self, state: &mut GuestState) {
        self.sync_current_process();
        let tainted = self
            .processes
            .get(self.pid)
            .map(|r| r.ugid_tainted)
            .unwrap_or(false);
        return_value(state, u64::from(tainted));
    }

    // -----------------------------------------------------------------------
    // Priorities
    // -----------------------------------------------------------------------

    pub(crate) fn sys_getpriority(&mut self, state: &mut GuestState) {
        let which = state.x[0] as i32;
        let who_raw = state.x[1] as u32;
        let who = who_raw as i32;
        if who_raw > 0x7fff_ffff {
            return_error(state, EINVAL);
            return;
        }
        self.sync_current_process();
        let low = match which {
            PRIO_PROCESS => {
                let target = if who == 0 { self.pid } else { who };
                match self.processes.get(target) {
                    Some(rec) => rec.nice,
                    None => {
                        return_error(state, ESRCH);
                        return;
                    }
                }
            }
            PRIO_PGRP => {
                let pgid = if who == 0 { self.pgid } else { who };
                let mut low: Option<i32> = None;
                let any = self.processes.records().any(|r| r.pgid == pgid);
                if !any {
                    return_error(state, ESRCH);
                    return;
                }
                for rec in self.processes.records().filter(|r| r.pgid == pgid) {
                    low = Some(low.map_or(rec.nice, |v| v.min(rec.nice)));
                }
                low.unwrap_or(0)
            }
            PRIO_USER => {
                let uid = if who == 0 { self.uid } else { who as u32 };
                let mut low: Option<i32> = None;
                for rec in self.processes.records().filter(|r| r.euid == uid) {
                    low = Some(low.map_or(rec.nice, |v| v.min(rec.nice)));
                }
                match low {
                    Some(v) => v,
                    None => {
                        return_error(state, ESRCH);
                        return;
                    }
                }
            }
            PRIO_DARWIN_THREAD => {
                if who != 0 {
                    return_error(state, EINVAL);
                    return;
                }
                0
            }
            PRIO_DARWIN_PROCESS => {
                let target = if who == 0 { self.pid } else { who };
                match self.processes.get(target) {
                    Some(rec) => {
                        if rec.background {
                            PRIO_DARWIN_BG
                        } else {
                            0
                        }
                    }
                    None => {
                        return_error(state, ESRCH);
                        return;
                    }
                }
            }
            PRIO_DARWIN_ROLE => {
                let target = if who == 0 { self.pid } else { who };
                match self.processes.get(target) {
                    Some(rec) => rec.darwin_role,
                    None => {
                        return_error(state, ESRCH);
                        return;
                    }
                }
            }
            _ => {
                return_error(state, EINVAL);
                return;
            }
        };
        return_value(state, low as i64 as u64);
    }

    pub(crate) fn sys_setpriority(&mut self, state: &mut GuestState) {
        let which = state.x[0] as i32;
        let who_raw = state.x[1] as u32;
        let who = who_raw as i32;
        let prio = state.x[2] as i32;
        if who_raw > 0x7fff_ffff {
            return_error(state, EINVAL);
            return;
        }
        self.sync_current_process();
        let self_pid = self.pid;
        let mut targets: Vec<i32> = Vec::new();
        match which {
            PRIO_PROCESS => {
                let target = if who == 0 { self_pid } else { who };
                if self.processes.contains(target) {
                    targets.push(target);
                } else {
                    return_error(state, ESRCH);
                    return;
                }
            }
            PRIO_PGRP => {
                let pgid = if who == 0 { self.pgid } else { who };
                for rec in self.processes.records() {
                    if rec.pgid == pgid {
                        targets.push(rec.pid);
                    }
                }
                if targets.is_empty() {
                    return_error(state, ESRCH);
                    return;
                }
            }
            PRIO_USER => {
                let uid = if who == 0 { self.uid } else { who as u32 };
                for rec in self.processes.records() {
                    if rec.euid == uid {
                        targets.push(rec.pid);
                    }
                }
                if targets.is_empty() {
                    return_error(state, ESRCH);
                    return;
                }
            }
            PRIO_DARWIN_THREAD => {
                if who != 0 {
                    return_error(state, EINVAL);
                    return;
                }
                if prio != 0 && prio != PRIO_DARWIN_BG {
                    return_error(state, EINVAL);
                    return;
                }
                return_value(state, 0);
                return;
            }
            PRIO_DARWIN_PROCESS => {
                let target = if who == 0 { self_pid } else { who };
                let Some(rec) = self.processes.get_mut(target) else {
                    return_error(state, ESRCH);
                    return;
                };
                if prio != 0 && prio != PRIO_DARWIN_BG {
                    return_error(state, EINVAL);
                    return;
                }
                rec.background = prio == PRIO_DARWIN_BG;
                return_value(state, 0);
                return;
            }
            PRIO_DARWIN_ROLE => {
                let target = if who == 0 { self_pid } else { who };
                if !(0..=6).contains(&prio) {
                    return_error(state, EINVAL);
                    return;
                }
                let Some(rec) = self.processes.get_mut(target) else {
                    return_error(state, ESRCH);
                    return;
                };
                rec.darwin_role = prio;
                return_value(state, 0);
                return;
            }
            _ => {
                return_error(state, EINVAL);
                return;
            }
        }
        // Apply nice semantics: root may raise priority (lower nice); other
        // processes may only lower it; peers with same effective uid allowed.
        let clamped = prio.clamp(PRIO_MIN, PRIO_MAX);
        let mut first_err: Option<u64> = None;
        for pid in targets {
            let (target_euid, target_nice) = match self.processes.get(pid) {
                Some(r) => (r.euid, r.nice),
                None => continue,
            };
            let is_root = self.euid == 0;
            if !is_root && self.euid != target_euid && self.uid != target_euid {
                first_err.get_or_insert(EPERM);
                continue;
            }
            if clamped < target_nice && !is_root {
                first_err.get_or_insert(EACCES);
                continue;
            }
            if let Some(rec) = self.processes.get_mut(pid) {
                rec.nice = clamped;
            }
        }
        if let Some(err) = first_err {
            return_error(state, err);
            return;
        }
        self.sync_current_process();
        return_value(state, 0);
    }

    // -----------------------------------------------------------------------
    // wait4 / waitid
    // -----------------------------------------------------------------------

    fn child_event_of(rec: &ProcessRecord) -> Option<ChildEvent> {
        if rec.state == ProcessState::Zombie
            && let Some(exit) = rec.exit
        {
            return Some(match exit {
                ExitStatus::Exited(code) => ChildEvent::Exited(code),
                ExitStatus::Signaled { signal, core } => ChildEvent::Signaled { signal, core },
            });
        }
        None
    }

    fn current_children(&mut self) -> Vec<ProcessRecord> {
        self.sync_current_process();
        let parent_pid = self.pid;
        let pids: Vec<i32> = self
            .processes
            .get(parent_pid)
            .map(|r| r.children.iter().copied().collect())
            .unwrap_or_default();
        pids.into_iter()
            .filter_map(|pid| self.processes.get(pid).cloned())
            .filter(|r| r.ppid == parent_pid)
            .collect()
    }

    fn wait4_matches(rec: &ProcessRecord, parent_pid: i32, parent_pgid: i32, pid_arg: i32) -> bool {
        if rec.ppid != parent_pid {
            return false;
        }
        if pid_arg > 0 {
            rec.pid == pid_arg
        } else if pid_arg == 0 {
            rec.pgid == parent_pgid
        } else if pid_arg == -1 {
            true
        } else {
            rec.pgid == pid_arg.unsigned_abs() as i32
        }
    }

    fn wait4_event(rec: &ProcessRecord, options: i32) -> Option<ChildEvent> {
        if let Some(ev) = Self::child_event_of(rec) {
            Some(ev)
        } else if rec.state == ProcessState::Stopped
            && rec.stop_signal.is_some()
            && !rec.stop_reported
            && options & WUNTRACED != 0
        {
            Some(ChildEvent::Stopped(rec.stop_signal.unwrap_or(0)))
        } else if rec.continued && options & WCONTINUED != 0 {
            Some(ChildEvent::Continued)
        } else {
            None
        }
    }

    fn scan_wait4(
        &mut self,
        pid_arg: i32,
        options: i32,
    ) -> (usize, Option<(ProcessRecord, ChildEvent)>) {
        let parent_pid = self.pid;
        let parent_pgid = self.pgid;
        let children = self.current_children();
        let mut nfound = 0usize;
        let mut ready: Option<(ProcessRecord, ChildEvent)> = None;
        for rec in children {
            if !Self::wait4_matches(&rec, parent_pid, parent_pgid, pid_arg) {
                continue;
            }
            nfound += 1;
            if ready.is_some() {
                continue;
            }
            if let Some(event) = Self::wait4_event(&rec, options) {
                ready = Some((rec, event));
            }
        }
        (nfound, ready)
    }

    fn waitid_matches(idtype: i32, id: i32, rec: &ProcessRecord) -> bool {
        match idtype {
            P_ALL => true,
            P_PID => rec.pid == id,
            P_PGID => rec.pgid == id,
            _ => false,
        }
    }

    fn waitid_event(rec: &ProcessRecord, options: i32) -> Option<ChildEvent> {
        if rec.state == ProcessState::Zombie && rec.exit.is_some() {
            if options & WEXITED != 0 {
                Self::child_event_of(rec)
            } else {
                None
            }
        } else if rec.state == ProcessState::Stopped
            && options & WSTOPPED != 0
            && !rec.stop_reported
        {
            Some(ChildEvent::Stopped(rec.stop_signal.unwrap_or(0)))
        } else if rec.continued && options & WCONTINUED != 0 {
            Some(ChildEvent::Continued)
        } else {
            None
        }
    }

    fn scan_waitid(
        &mut self,
        idtype: i32,
        id: i32,
        options: i32,
    ) -> (usize, Option<(ProcessRecord, ChildEvent)>) {
        let parent_pid = self.pid;
        let children = self.current_children();
        let mut nfound = 0usize;
        let mut ready: Option<(ProcessRecord, ChildEvent)> = None;
        for rec in children {
            if rec.ppid != parent_pid || !Self::waitid_matches(idtype, id, &rec) {
                continue;
            }
            nfound += 1;
            if ready.is_some() {
                continue;
            }
            if let Some(event) = Self::waitid_event(&rec, options) {
                ready = Some((rec, event));
            }
        }
        (nfound, ready)
    }

    /// Readiness check used by `eval_wait` for a blocked wait4/waitid.
    pub(crate) fn child_wait_condition_ready(
        &mut self,
        ctx: &crate::wait::ChildExitWaitCtx,
    ) -> bool {
        use crate::wait::ChildWaitKind;
        let (nfound, ready) = match ctx.kind {
            ChildWaitKind::Wait4 {
                pid_arg, options, ..
            } => self.scan_wait4(pid_arg, options),
            ChildWaitKind::WaitId {
                idtype, id, options, ..
            } => self.scan_waitid(idtype, id, options),
        };
        nfound == 0 || ready.is_some()
    }

    fn deliver_wait4_result(
        &mut self,
        child: ProcessRecord,
        event: ChildEvent,
        status_ptr: u64,
        rusage_ptr: u64,
        state: &mut GuestState,
    ) {
        // Validate output pointers before consuming the event.
        if status_ptr != 0 && !self.memory.is_mapped(status_ptr, 4) {
            return_error(state, EFAULT);
            return;
        }
        let rusage_bytes = if rusage_ptr != 0 {
            if !self.memory.is_mapped(rusage_ptr, Rusage::SIZE) {
                return_error(state, EFAULT);
                return;
            }
            Some(child.rusage.encode())
        } else {
            None
        };
        if status_ptr != 0 {
            let status = event.wait_status();
            if !self.memory.write_bytes(status_ptr, &status.to_le_bytes()) {
                return_error(state, EFAULT);
                return;
            }
        }
        if let Some(bytes) = rusage_bytes
            && !self.memory.write_bytes(rusage_ptr, &bytes)
        {
            return_error(state, EFAULT);
            return;
        }
        let child_pid = child.pid;
        match event {
            ChildEvent::Exited(_) | ChildEvent::Signaled { .. } => {
                self.reap_child(child_pid);
            }
            ChildEvent::Stopped(_) => {
                if let Some(rec) = self.processes.get_mut(child_pid) {
                    rec.stop_reported = true;
                }
            }
            ChildEvent::Continued => {
                if let Some(rec) = self.processes.get_mut(child_pid) {
                    rec.continued = false;
                }
            }
        }
        return_value(state, child_pid as u64);
    }

    fn deliver_waitid_result(
        &mut self,
        child: ProcessRecord,
        event: ChildEvent,
        infop: u64,
        options: i32,
        state: &mut GuestState,
    ) {
        let (code, status) = event.sigchld_code_status();
        let info = SigInfo {
            signo: crate::signals::SIGCHLD,
            errno: 0,
            code,
            pid: child.pid,
            uid: child.ruid,
            status,
            addr: 0,
            value: 0,
            band: 0,
            pad0: 0,
        };
        let bytes = encode_siginfo(&info);
        if infop == 0 || !self.memory.is_mapped(infop, SINFO_SIZE) {
            return_error(state, EFAULT);
            return;
        }
        if !self.memory.write_bytes(infop, &bytes) {
            return_error(state, EFAULT);
            return;
        }
        if options & WNOWAIT == 0 {
            match event {
                ChildEvent::Exited(_) | ChildEvent::Signaled { .. } => {
                    self.reap_child(child.pid);
                }
                ChildEvent::Stopped(_) => {
                    if let Some(rec) = self.processes.get_mut(child.pid) {
                        rec.stop_reported = true;
                    }
                }
                ChildEvent::Continued => {
                    if let Some(rec) = self.processes.get_mut(child.pid) {
                        rec.continued = false;
                    }
                }
            }
        }
        return_value(state, 0);
    }

    /// Resumes a blocked wait4/waitid after the scheduler wakes this thread.
    pub(crate) fn resume_child_wait(
        &mut self,
        ctx: &crate::wait::ChildExitWaitCtx,
        wake: crate::wait::WaitWake,
        state: &mut GuestState,
    ) {
        use crate::wait::{ChildWaitKind, WaitWake};
        if wake != WaitWake::Woken {
            return_error(state, EINTR);
            return;
        }
        match ctx.kind {
            ChildWaitKind::Wait4 {
                pid_arg,
                options,
                status_ptr,
                rusage_ptr,
            } => {
                let (nfound, ready) = self.scan_wait4(pid_arg, options);
                if nfound == 0 {
                    return_error(state, ECHILD);
                    return;
                }
                let Some((child, event)) = ready else {
                    return_error(state, EINTR);
                    return;
                };
                self.deliver_wait4_result(child, event, status_ptr, rusage_ptr, state);
            }
            ChildWaitKind::WaitId {
                idtype,
                id,
                infop,
                options,
            } => {
                let (nfound, ready) = self.scan_waitid(idtype, id, options);
                if nfound == 0 {
                    return_error(state, ECHILD);
                    return;
                }
                let Some((child, event)) = ready else {
                    return_error(state, EINTR);
                    return;
                };
                self.deliver_waitid_result(child, event, infop, options, state);
            }
        }
    }

    /// `wait4(7)` / `wait4_nocancel(400)`: `(pid, int *status, int options,
    /// struct rusage *rusage)`. Blocks until a matching child changes state
    /// when blocking waits are enabled and `WNOHANG` is not set; otherwise the
    /// historical non-blocking convention returns `0` when matching children
    /// exist but none is ready and `ECHILD` when none match.
    pub(crate) fn sys_wait4(&mut self, state: &mut GuestState) {
        let pid_arg = state.x[0] as i32;
        let status_ptr = state.x[1];
        let options = state.x[2] as i32;
        let rusage_ptr = state.x[3];
        if pid_arg == i32::MIN {
            return_error(state, EINVAL);
            return;
        }
        let (nfound, ready) = self.scan_wait4(pid_arg, options);
        if nfound == 0 {
            return_error(state, ECHILD);
            return;
        }
        if let Some((child, event)) = ready {
            self.deliver_wait4_result(child, event, status_ptr, rusage_ptr, state);
            return;
        }
        if options & WNOHANG != 0 || !self.blocking_enabled {
            return_value(state, 0);
            return;
        }
        if status_ptr != 0 && !self.memory.is_mapped(status_ptr, 4) {
            return_error(state, EFAULT);
            return;
        }
        if rusage_ptr != 0 && !self.memory.is_mapped(rusage_ptr, Rusage::SIZE) {
            return_error(state, EFAULT);
            return;
        }
        let ctx = crate::wait::ChildExitWaitCtx {
            kind: crate::wait::ChildWaitKind::Wait4 {
                pid_arg,
                options,
                status_ptr,
                rusage_ptr,
            },
        };
        if self.request_block(
            crate::wait::WaitKind::ChildExit { pid_arg },
            None,
            crate::wait::WaitContext::ChildExit(ctx),
        ) {
            return_value(state, 0);
            return;
        }
        return_value(state, 0);
    }

    fn reap_child(&mut self, child_pid: i32) {
        let parent_pid = self.pid;
        let child = self.processes.remove_record(child_pid);
        if let Some(child) = child
            && let Some(parent) = self.processes.get_mut(parent_pid)
        {
            parent.children_rusage.add(&child.rusage);
        }
        self.notify_host_child_reaped(child_pid);
        self.sync_current_process();
        // XNU conformance: when a blocked SIGCHLD is pending and no children
        // remain, clear the pending SIGCHLD bit.
        if self.signals.mask & sigmask(crate::signals::SIGCHLD) != 0 {
            let no_children = self
                .processes
                .get(parent_pid)
                .map(|r| r.children.is_empty())
                .unwrap_or(true);
            if no_children {
                self.signals.clear_pending(crate::signals::SIGCHLD);
                self.sync_current_process();
            }
        }
    }

    /// `waitid(173)` / `waitid_nocancel(416)`: `(idtype_t idtype, id_t id,
    /// siginfo_t *infop, int options)`. Blocks until a matching child changes
    /// state when blocking waits are enabled and `WNOHANG` is not set.
    pub(crate) fn sys_waitid(&mut self, state: &mut GuestState) {
        let idtype = state.x[0] as i32;
        let id = state.x[1] as u32 as i32;
        let infop = state.x[2];
        let options = state.x[3] as i32;
        if options == 0 || options & !(WNOHANG | WNOWAIT | WCONTINUED | WSTOPPED | WEXITED) != 0 {
            return_error(state, EINVAL);
            return;
        }
        match idtype {
            P_ALL => {}
            P_PID | P_PGID => {
                if id < 0 {
                    return_error(state, EINVAL);
                    return;
                }
            }
            _ => {
                return_error(state, EINVAL);
                return;
            }
        }
        let (nfound, ready) = self.scan_waitid(idtype, id, options);
        if nfound == 0 {
            return_error(state, ECHILD);
            return;
        }
        if let Some((child, event)) = ready {
            self.deliver_waitid_result(child, event, infop, options, state);
            return;
        }
        if options & WNOHANG != 0 || !self.blocking_enabled {
            return_value(state, 0);
            return;
        }
        if infop == 0 || !self.memory.is_mapped(infop, SINFO_SIZE) {
            return_error(state, EFAULT);
            return;
        }
        let ctx = crate::wait::ChildExitWaitCtx {
            kind: crate::wait::ChildWaitKind::WaitId {
                idtype,
                id,
                infop,
                options,
            },
        };
        if self.request_block(
            crate::wait::WaitKind::ChildExit { pid_arg: id },
            None,
            crate::wait::WaitContext::ChildExit(ctx),
        ) {
            return_value(state, 0);
            return;
        }
        return_value(state, 0);
    }

    // -----------------------------------------------------------------------
    // proc_info / proc_info_extended_id
    // -----------------------------------------------------------------------

    fn taskinfo_bytes(&self, rec: &ProcessRecord, is_current: bool) -> [u8; 96] {
        let mut out = [0u8; 96];
        let virt = if is_current {
            self.memory.total_mapped_bytes()
        } else {
            rec.rusage.maxrss.max(0) as u64
        };
        out[0..8].copy_from_slice(&virt.to_le_bytes());
        out[8..16].copy_from_slice(&virt.to_le_bytes());
        let elapsed_ns = if is_current {
            self.elapsed_since_start().as_nanos() as u64
        } else {
            rec.rusage
                .utime
                .sec
                .saturating_mul(1_000_000_000)
                .saturating_add(rec.rusage.utime.usec as i64 * 1_000) as u64
        };
        out[16..24].copy_from_slice(&elapsed_ns.to_le_bytes());
        out[32..40].copy_from_slice(&elapsed_ns.to_le_bytes());
        let clamp_i32 = |v: u64| v.min(i32::MAX as u64) as i32;
        if is_current {
            out[72..76].copy_from_slice(&clamp_i32(self.mach_trap_count).to_le_bytes());
            out[76..80].copy_from_slice(&clamp_i32(self.bsd_syscall_count).to_le_bytes());
        }
        let threads = if rec.state == ProcessState::Zombie {
            0
        } else {
            rec.thread_ids.len().max(1) as i32
        };
        let running = if rec.state == ProcessState::Runnable {
            threads
        } else {
            0
        };
        out[84..88].copy_from_slice(&threads.to_le_bytes());
        out[88..92].copy_from_slice(&running.to_le_bytes());
        out[92..96].copy_from_slice(&31i32.to_le_bytes());
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn proc_info_impl(
        &mut self,
        callnum: i32,
        pid: i32,
        flavor: u32,
        arg: u64,
        buffer: u64,
        buffersize_raw: i32,
        flags: u32,
        ext_id: u64,
        state: &mut GuestState,
    ) {
        let _ = arg;
        if (flags & (PIF_COMPARE_IDVERSION | PIF_COMPARE_UNIQUEID))
            == (PIF_COMPARE_IDVERSION | PIF_COMPARE_UNIQUEID)
        {
            return_error(state, EINVAL);
            return;
        }
        self.sync_current_process();

        if callnum == PROC_INFO_CALL_LISTPIDS {
            let list_type = pid;
            let typeinfo = flavor as i32;
            let supported = matches!(
                list_type,
                PROC_ALL_PIDS
                    | PROC_PGRP_ONLY
                    | PROC_TTY_ONLY
                    | PROC_UID_ONLY
                    | PROC_RUID_ONLY
                    | PROC_PPID_ONLY
            );
            if !supported {
                // Keep the historical unimplemented-call counter shape for
                // unsupported list types (including type 0).
                let key = format!("proc_info(callnum={callnum})");
                self.note_unimplemented(TrapKind::Bsd, SYS_PROC_INFO as i64, key, state, None);
                return_error(state, ENOTSUP);
                return;
            }
            let pids: Vec<i32> = self
                .process_snapshots_sorted()
                .into_iter()
                .filter(|r| match list_type {
                    PROC_ALL_PIDS => true,
                    PROC_PGRP_ONLY => r.pgid == typeinfo,
                    PROC_TTY_ONLY => r.controlling_tty.is_some(),
                    PROC_UID_ONLY => r.euid == typeinfo as u32,
                    PROC_RUID_ONLY => r.ruid == typeinfo as u32,
                    PROC_PPID_ONLY => r.ppid == typeinfo,
                    _ => false,
                })
                .map(|r| r.pid)
                .collect();
            if buffer == 0 {
                return_value(state, ((pids.len() + 20) * 4) as u64);
                return;
            }
            if buffersize_raw < 0 || (buffersize_raw as usize) < 4 {
                return_error(state, ENOMEM);
                return;
            }
            let want = (buffersize_raw as usize) / 4;
            let n = pids.len().min(want);
            let mut out = Vec::with_capacity(n * 4);
            for p in pids.iter().take(n) {
                out.extend_from_slice(&p.to_le_bytes());
            }
            if !out.is_empty() && !self.memory.write_bytes(buffer, &out) {
                return_error(state, EFAULT);
                return;
            }
            return_value(state, (n * 4) as u64);
            return;
        }

        if callnum == PROC_INFO_CALL_TERMINATE {
            if pid <= 0 {
                return_error(state, EINVAL);
                return;
            }
            let Some(target) = self.processes.get(pid).cloned() else {
                return_error(state, ESRCH);
                return;
            };
            if pid == self.pid {
                return_error(state, EPERM);
                return;
            }
            let sender = crate::signals::SignalCred {
                pid: self.pid,
                uid: self.uid,
                euid: self.euid,
                svuid: self.svuid,
                sid: self.sid,
            };
            if !crate::signals::can_signal(&sender, &target.signal_cred(), SIGKILL) {
                return_error(state, EPERM);
                return;
            }
            if target.state != ProcessState::Zombie {
                self.kernel_deliver_signal(pid, SIGTERM, self.pid, self.uid);
            }
            return_value(state, SIGTERM as u64);
            return;
        }

        if callnum == PROC_INFO_CALL_SETCONTROL {
            if pid != self.pid {
                return_error(state, EINVAL);
                return;
            }
            if buffersize_raw < 0 {
                return_error(state, EINVAL);
                return;
            }
            match flavor {
                PROC_SELFSET_PCONTROL => {
                    if (arg as u32) > P_PCMAX {
                        return_error(state, EINVAL);
                        return;
                    }
                }
                PROC_SELFSET_THREADNAME => {
                    let len = buffersize_raw as usize;
                    if len > MAXTHREADNAMESIZE - 1 {
                        return_error(state, ENAMETOOLONG);
                        return;
                    }
                    if len > 0 && self.memory.read_bytes(buffer, len).is_none() {
                        return_error(state, EFAULT);
                        return;
                    }
                }
                PROC_SELFSET_VMRSRCOWNER => {
                    if self.euid != 0 {
                        return_error(state, EPERM);
                        return;
                    }
                }
                PROC_SELFSET_DELAYIDLESLEEP => {}
                _ => {
                    return_error(state, ENOTSUP);
                    return;
                }
            }
            return_value(state, 0);
            return;
        }

        if callnum == PROC_INFO_CALL_DIRTYCONTROL {
            let target = if pid == 0 { self.pid } else { pid };
            if self.snapshot_for_pid(target).is_none() {
                return_error(state, ESRCH);
                return;
            }
            match flavor {
                PROC_DIRTYCONTROL_TRACK
                | PROC_DIRTYCONTROL_SET
                | PROC_DIRTYCONTROL_CLEAR => return_value(state, 0),
                PROC_DIRTYCONTROL_GET => return_value(state, 0),
                _ => return_error(state, EINVAL),
            }
            return;
        }

        if callnum == PROC_INFO_CALL_PIDRUSAGE {
            let target = if pid == 0 { self.pid } else { pid };
            if self.snapshot_for_pid(target).is_none() {
                return_error(state, ESRCH);
                return;
            }
            let size = match flavor {
                0 => 96usize,
                1 => 144,
                2 => 160,
                3 => 232,
                4 => 296,
                5 => 304,
                6 => RUSAGE_INFO_V6_SIZE,
                _ => {
                    return_error(state, EINVAL);
                    return;
                }
            };
            if buffer == 0 || !self.memory.is_mapped(buffer, size) {
                return_error(state, EFAULT);
                return;
            }
            let out = vec![0u8; size];
            if !self.memory.write_bytes(buffer, &out) {
                return_error(state, EFAULT);
                return;
            }
            return_value(state, 0);
            return;
        }

        if callnum == PROC_INFO_CALL_PIDORIGINATORINFO {
            if pid != 0 && self.snapshot_for_pid(pid).is_none() {
                return_error(state, EINVAL);
                return;
            }
            if buffersize_raw < 0 {
                return_error(state, EINVAL);
                return;
            }
            let buffersize = buffersize_raw as u32 as usize;
            let size = match flavor {
                1 => 16usize,
                2 => 4usize,
                3 => 48usize,
                _ => {
                    return_error(state, EINVAL);
                    return;
                }
            };
            if buffersize < size {
                return_error(state, ENOMEM);
                return;
            }
            if buffer == 0 {
                return_error(state, EFAULT);
                return;
            }
            let target_pid = if pid == 0 { self.pid } else { pid };
            let rec = if target_pid == self.pid {
                self.current_process_snapshot()
            } else {
                self.snapshot_for_pid(target_pid).expect("checked")
            };
            let uuid = self.synthetic_uuid_for(rec.pid, &rec.exec_path);
            let responsible = self.identity.responsible_for(self.pid);
            let mut out = vec![0u8; size];
            match flavor {
                1 => out[..16].copy_from_slice(&uuid),
                2 => out[..4].copy_from_slice(&0u32.to_le_bytes()),
                3 => {
                    out[..16].copy_from_slice(&uuid);
                    out[16..20].copy_from_slice(&(responsible as u32).to_le_bytes());
                }
                _ => {}
            }
            if !self.memory.write_bytes(buffer, &out) {
                return_error(state, EFAULT);
                return;
            }
            return_value(state, size as u64);
            return;
        }

        if callnum != PROC_INFO_CALL_PIDINFO {
            let key = format!("proc_info(callnum={callnum})");
            self.note_unimplemented(TrapKind::Bsd, SYS_PROC_INFO as i64, key, state, None);
            return_error(state, ENOTSUP);
            return;
        }

        let target_pid = if pid == 0 { self.pid } else { pid };
        let is_current = target_pid == self.pid;
        let Some(rec) = (if is_current {
            Some(self.current_process_snapshot())
        } else {
            self.snapshot_for_pid(target_pid)
        }) else {
            return_error(state, ESRCH);
            return;
        };
        if buffersize_raw < 0 {
            return_error(state, EINVAL);
            return;
        }
        let buffersize = buffersize_raw as u32 as usize;
        if flags & PIF_COMPARE_IDVERSION != 0 && ext_id != rec.audit.pidversion as u64 {
            return_error(state, ESRCH);
            return;
        }
        if flags & PIF_COMPARE_UNIQUEID != 0 && ext_id != rec.pid as u64 {
            return_error(state, ESRCH);
            return;
        }

        match flavor {
            PROC_PIDLISTFDS => {
                let nfds = 3usize;
                if buffer == 0 {
                    return_value(state, ((nfds + 20) * PROC_FDINFO_SIZE) as u64);
                    return;
                }
                if buffersize < PROC_FDINFO_SIZE {
                    return_value(state, 0);
                    return;
                }
                let n = nfds.min(buffersize / PROC_FDINFO_SIZE);
                let mut out = Vec::with_capacity(n * PROC_FDINFO_SIZE);
                for fd in 0..n as i32 {
                    out.extend_from_slice(&fd.to_le_bytes());
                    out.extend_from_slice(&1u32.to_le_bytes()); // PROX_FDTYPE_VNODE
                }
                if !self.memory.write_bytes(buffer, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, (n * PROC_FDINFO_SIZE) as u64);
            }
            PROC_PIDT_SHORTBSDINFO => {
                if buffersize < 64 {
                    return_error(state, ENOMEM);
                    return;
                }
                if buffer == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                let out = rec.encode_bsdshortinfo();
                if !self.memory.write_bytes(buffer, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, out.len() as u64);
            }
            PROC_PIDTBSDINFO => {
                if buffersize < PROC_BSDINFO_SIZE {
                    return_error(state, ENOMEM);
                    return;
                }
                if buffer == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                let boot = self.boot_time();
                let out = rec.encode_bsdinfo(boot.as_secs(), boot.subsec_micros());
                if !self.memory.write_bytes(buffer, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            PROC_PIDTASKALLINFO => {
                if buffersize < PROC_TASKALLINFO_SIZE {
                    return_error(state, ENOMEM);
                    return;
                }
                if buffer == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                let boot = self.boot_time();
                let bsd = rec.encode_bsdinfo(boot.as_secs(), boot.subsec_micros());
                let task = self.taskinfo_bytes(&rec, is_current);
                let mut out = Vec::with_capacity(PROC_TASKALLINFO_SIZE);
                out.extend_from_slice(&bsd);
                out.extend_from_slice(&task);
                if !self.memory.write_bytes(buffer, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            PROC_PIDTASKINFO => {
                if buffersize < 96 {
                    return_error(state, ENOMEM);
                    return;
                }
                if buffer == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                let out = self.taskinfo_bytes(&rec, is_current);
                if !self.memory.write_bytes(buffer, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, out.len() as u64);
            }
            PROC_PIDLISTTHREADS => {
                if buffer == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                if buffersize < 8 {
                    return_value(state, 0);
                    return;
                }
                let want = buffersize / 8;
                let n = rec.thread_ids.len().min(want);
                let mut out = Vec::with_capacity(n * 8);
                for tid in rec.thread_ids.iter().take(n) {
                    out.extend_from_slice(&tid.to_le_bytes());
                }
                if !out.is_empty() && !self.memory.write_bytes(buffer, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, (n * 8) as u64);
            }
            PROC_PIDPATHINFO => {
                if buffersize < MAXPATHLEN {
                    return_error(state, ENOMEM);
                    return;
                }
                if buffersize > PROC_PIDPATHINFO_MAXSIZE {
                    return_error(state, EOVERFLOW);
                    return;
                }
                if buffer == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                let mut out = vec![0u8; buffersize];
                let path = rec.exec_path.as_bytes();
                let copy_len = path.len().min(buffersize - 1);
                out[..copy_len].copy_from_slice(&path[..copy_len]);
                if !self.memory.write_bytes(buffer, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                // Like XNU, report the copied path length including the NUL.
                return_value(state, (copy_len + 1) as u64);
            }
            PROC_PIDUNIQIDENTIFIERINFO => {
                if buffersize < 56 {
                    return_error(state, ENOMEM);
                    return;
                }
                if buffer == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                let mut out = [0u8; 56];
                let uuid = self.synthetic_uuid_for(rec.pid, &rec.exec_path);
                out[0..16].copy_from_slice(&uuid);
                out[16..24].copy_from_slice(&(rec.pid as u64).to_le_bytes());
                out[24..32].copy_from_slice(&(rec.ppid as u64).to_le_bytes());
                out[32..36].copy_from_slice(&1i32.to_le_bytes());
                out[36..40].copy_from_slice(&1i32.to_le_bytes());
                if !self.memory.write_bytes(buffer, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, out.len() as u64);
            }
            PROC_PIDT_BSDINFOWITHUNIQID => {
                let uniq_size = 56usize;
                if buffersize < PROC_BSDINFO_SIZE + uniq_size {
                    return_error(state, ENOMEM);
                    return;
                }
                if buffer == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                let boot = self.boot_time();
                let mut out = Vec::with_capacity(PROC_BSDINFO_SIZE + uniq_size);
                out.extend_from_slice(&rec.encode_bsdinfo(boot.as_secs(), boot.subsec_micros()));
                let uuid = self.synthetic_uuid_for(rec.pid, &rec.exec_path);
                let mut uniq = [0u8; 56];
                uniq[0..16].copy_from_slice(&uuid);
                uniq[16..24].copy_from_slice(&(rec.pid as u64).to_le_bytes());
                uniq[24..32].copy_from_slice(&(rec.ppid as u64).to_le_bytes());
                uniq[32..36].copy_from_slice(&1i32.to_le_bytes());
                uniq[36..40].copy_from_slice(&1i32.to_le_bytes());
                out.extend_from_slice(&uniq);
                if !self.memory.write_bytes(buffer, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, out.len() as u64);
            }
            PROC_PIDEXITREASONBASICINFO => {
                if buffersize < PROC_EXITREASONBASICINFO_SIZE {
                    return_error(state, ENOMEM);
                    return;
                }
                if buffer == 0
                    || !self
                        .memory
                        .is_mapped(buffer, PROC_EXITREASONBASICINFO_SIZE)
                {
                    return_error(state, EFAULT);
                    return;
                }
                let out = [0u8; PROC_EXITREASONBASICINFO_SIZE];
                if !self.memory.write_bytes(buffer, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, PROC_EXITREASONBASICINFO_SIZE as u64);
            }
            _ => {
                let key = format!("proc_info(flavor={flavor})");
                self.note_unimplemented(TrapKind::Bsd, SYS_PROC_INFO as i64, key, state, None);
                return_error(state, EINVAL);
            }
        }
    }

    /// `proc_info_extended_id(545)`: `(callnum, pid, flavor, flags, ext_id,
    /// arg, buffer, buffersize)`.
    pub(crate) fn sys_proc_info_extended_id(&mut self, state: &mut GuestState) {
        let callnum = state.x[0] as i32;
        let pid = state.x[1] as i32;
        let flavor = state.x[2] as u32;
        let flags = state.x[3] as u32;
        let ext_id = state.x[4];
        let arg = state.x[5];
        let buffer = state.x[6];
        let buffersize = state.x[7] as i32;
        self.proc_info_impl(
            callnum, pid, flavor, arg, buffer, buffersize, flags, ext_id, state,
        );
    }

    /// `record_system_event(552)`: `(type, subsystem, event, payload)`.
    ///
    /// XNU gates this on `com.apple.private.record_system_event`; the sandbox
    /// models the entitlement as root/init (launchd records boot milestones).
    /// The strings are validated like `copyinstr` up to the kernel event log
    /// limits and then accepted without emitting a host event stream.
    pub(crate) fn sys_record_system_event(&mut self, state: &mut GuestState) {
        if self.euid != 0 && self.pid != 1 {
            return_error(state, EPERM);
            return;
        }
        let event_ptr = state.x[2];
        let payload_ptr = state.x[3];
        if let Err(e) = read_guest_c_string(self, event_ptr, SYSTEM_EVENT_EVENT_MAX) {
            return_error(state, e);
            return;
        }
        if let Err(e) = read_guest_c_string(self, payload_ptr, SYSTEM_EVENT_PAYLOAD_MAX) {
            return_error(state, e);
            return;
        }
        return_value(state, 0);
    }

    // -----------------------------------------------------------------------
    // Signal delivery to table processes (used by kill/proc_terminate)
    // -----------------------------------------------------------------------

    /// Delivers `sig` to process `target_pid` (self or a non-running table
    /// record). For a non-current target default actions are applied
    /// immediately (terminate/stop/continue) so `wait4`/`waitid` and the
    /// supervisor can observe the resulting state; caught signals are queued
    /// in the target record's signal state. The caller has already checked
    /// permissions with [`crate::signals::can_signal`].
    pub(crate) fn kernel_deliver_signal(
        &mut self,
        target_pid: i32,
        sig: u32,
        sender_pid: i32,
        sender_uid: u32,
    ) {
        if sig == 0 {
            return;
        }
        if target_pid == self.pid {
            self.signals
                .post_process(sig, SigInfo::user(sig, sender_pid, sender_uid));
            self.kqueue_notify_signal(sig);
            return;
        }
        let (action, state) = match self.processes.get(target_pid) {
            Some(rec) => (rec.signals.action(sig), rec.state),
            None => return,
        };
        if state == ProcessState::Zombie {
            return;
        }
        self.notify_host_signal(target_pid, sig, sender_pid, sender_uid);
        if sig == SIGKILL {
            let _ = self.apply_child_event(
                target_pid,
                ChildEvent::Signaled {
                    signal: SIGKILL,
                    core: false,
                },
                true,
            );
            return;
        }
        let default = default_action(sig);
        let ignored = sig != crate::signals::SIGCONT
            && (action.handler == SIG_IGN
                || (action.handler == SIG_DFL && default == DefaultAction::Ignore));
        if ignored {
            return;
        }
        if sig == crate::signals::SIGCONT {
            if let Some(rec) = self.processes.get_mut(target_pid) {
                let _ = rec
                    .signals
                    .post_process(sig, SigInfo::user(sig, sender_pid, sender_uid));
            }
            if state == ProcessState::Stopped || action.handler == SIG_DFL {
                let _ = self.apply_child_event(target_pid, ChildEvent::Continued, true);
            }
            return;
        }
        if action.is_caught() {
            if let Some(rec) = self.processes.get_mut(target_pid) {
                rec.signals
                    .post_process(sig, SigInfo::user(sig, sender_pid, sender_uid));
            }
            return;
        }
        // Default disposition.
        match default {
            DefaultAction::Terminate => {
                let _ = self.apply_child_event(
                    target_pid,
                    ChildEvent::Signaled {
                        signal: sig,
                        core: false,
                    },
                    true,
                );
            }
            DefaultAction::CoreDump => {
                let _ = self.apply_child_event(
                    target_pid,
                    ChildEvent::Signaled {
                        signal: sig,
                        core: true,
                    },
                    true,
                );
            }
            DefaultAction::Stop => {
                let _ = self.apply_child_event(target_pid, ChildEvent::Stopped(sig), true);
            }
            DefaultAction::Continue => {
                let _ = self.apply_child_event(target_pid, ChildEvent::Continued, true);
            }
            DefaultAction::Ignore => {}
        }
    }

    /// Re-delivers a pending signal default for the current process (used by
    /// the signal delivery path when a fatal default action fires).
    pub(crate) fn apply_current_signal_default(&mut self, sig: u32, core: bool) {
        self.finish_current_process(ExitStatus::Signaled { signal: sig, core });
    }
}
