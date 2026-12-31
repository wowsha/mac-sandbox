//! Process-model tests: process table, credentials/groups, fork/exec/
//! posix_spawn via a mock `ProcessHost`, wait4/waitid, signals across
//! processes, PID 1/init helpers, proc_info and procargs extensions.

use std::sync::{Arc, Mutex};

use macsandbox_arch::GuestState;
use macsandbox_vfs::Vfs;

use crate::abi::*;
use crate::ports::PortKind;
use crate::process::*;
use crate::signals::{
    CLD_CONTINUED, CLD_DUMPED, CLD_EXITED, CLD_KILLED, CLD_STOPPED, SIGABRT, SIGCHLD, SIGCONT,
    SIGINT, SIGKILL, SIGSEGV, SIGSTOP, SIGTERM, SIGUSR1, SIGUSR2,
};
use crate::*;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(!state.carry(), "expected carry clear, got {:?}", state);
    assert_eq!(state.x[0], expected_x0, "unexpected x0: {:?}", state);
    assert_eq!(state.x[1], 0, "x1 must be zero on success: {:?}", state);
}

fn assert_err(state: &GuestState, expected_errno: u64) {
    assert!(
        state.carry(),
        "expected carry set for errno {expected_errno}, got {:?}",
        state
    );
    assert_eq!(state.x[0], expected_errno);
    assert_eq!(state.x[1], 0);
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_u32_guest(kernel: &Kernel, addr: u64) -> u32 {
    kernel.memory.read_u32(addr).expect("mapped u32")
}

fn read_i32_guest(kernel: &Kernel, addr: u64) -> i32 {
    read_u32_guest(kernel, addr) as i32
}

fn read_u64_guest(kernel: &Kernel, addr: u64) -> u64 {
    kernel.memory.read_u64(addr).expect("mapped u64")
}

fn read_bytes_guest(kernel: &Kernel, addr: u64, len: usize) -> Vec<u8> {
    kernel
        .memory
        .read_bytes(addr, len)
        .expect("mapped bytes")
        .to_vec()
}

fn alloc_bytes(kernel: &mut Kernel, data: &[u8]) -> u64 {
    let addr = map_scratch(kernel, 0x4000);
    if !data.is_empty() {
        write_guest(kernel, addr, data);
    }
    addr
}

fn alloc_cstr(kernel: &mut Kernel, s: &str) -> u64 {
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    alloc_bytes(kernel, &bytes)
}

fn alloc_string_vec(kernel: &mut Kernel, items: &[&str]) -> u64 {
    let mut addrs = Vec::new();
    for item in items {
        addrs.push(alloc_cstr(kernel, item));
    }
    let mut bytes = Vec::new();
    for a in addrs {
        bytes.extend_from_slice(&a.to_le_bytes());
    }
    bytes.extend_from_slice(&0u64.to_le_bytes());
    alloc_bytes(kernel, &bytes)
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_i32(buf: &mut [u8], off: usize, v: i32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

// -- mock supervisor host ---------------------------------------------------

#[derive(Default)]
struct HostLog {
    spawns: Vec<SpawnRequest>,
    execs: Vec<ExecRequest>,
    events: Vec<(i32, ChildEvent)>,
    fail: Option<u64>,
    suspend: bool,
}

struct MockHost {
    log: Arc<Mutex<HostLog>>,
    next_handle: u64,
}

impl MockHost {
    fn install(kernel: &mut Kernel) -> Arc<Mutex<HostLog>> {
        let log = Arc::new(Mutex::new(HostLog::default()));
        kernel.set_process_host(Box::new(MockHost {
            log: log.clone(),
            next_handle: 1,
        }));
        log
    }
}

impl ProcessHost for MockHost {
    fn spawn_child(
        &mut self,
        _kernel: &mut Kernel,
        request: SpawnRequest,
    ) -> Result<SpawnResult, u64> {
        let mut log = self.log.lock().unwrap();
        log.spawns.push(request.clone());
        if let Some(errno) = log.fail {
            return Err(errno);
        }
        let handle = self.next_handle;
        self.next_handle += 1;
        Ok(SpawnResult {
            handle: Some(handle),
            suspended: log.suspend,
        })
    }

    fn exec_current(&mut self, _kernel: &mut Kernel, request: &ExecRequest) {
        self.log.lock().unwrap().execs.push(request.clone());
    }

    fn on_child_event(&mut self, _kernel: &mut Kernel, pid: i32, event: ChildEvent) {
        self.log.lock().unwrap().events.push((pid, event));
    }
}

// -- guest structure builders ----------------------------------------------

fn build_attr(kernel: &mut Kernel, flags: u16, sigdefault: u32, sigmask: u32, pgroup: i32) -> u64 {
    build_attr_full(kernel, flags, sigdefault, sigmask, pgroup, [0; 4], 0, 0)
}

#[allow(clippy::too_many_arguments)]
fn build_attr_full(
    kernel: &mut Kernel,
    flags: u16,
    sigdefault: u32,
    sigmask: u32,
    pgroup: i32,
    binprefs: [i32; 4],
    qos_clamp: u64,
    darwin_role: i32,
) -> u64 {
    let mut raw = [0u8; SPAWN_ATTR_PREFIX_SIZE];
    raw[0..2].copy_from_slice(&flags.to_le_bytes());
    put_u32(&mut raw, 4, sigdefault);
    put_u32(&mut raw, 8, sigmask);
    put_i32(&mut raw, 12, pgroup);
    for (i, pref) in binprefs.iter().enumerate() {
        put_i32(&mut raw, 16 + i * 4, *pref);
    }
    put_u64(&mut raw, 80, qos_clamp);
    put_i32(&mut raw, 88, darwin_role);
    alloc_bytes(kernel, &raw)
}

fn build_desc(
    kernel: &mut Kernel,
    attr_size: u64,
    attrp: u64,
    fa_size: u64,
    fa_ptr: u64,
    pa_size: u64,
    pa_ptr: u64,
) -> u64 {
    build_desc_full(
        kernel, attr_size, attrp, fa_size, fa_ptr, pa_size, pa_ptr, 0, 0, 0, 0,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_desc_full(
    kernel: &mut Kernel,
    attr_size: u64,
    attrp: u64,
    fa_size: u64,
    fa_ptr: u64,
    pa_size: u64,
    pa_ptr: u64,
    persona_size: u64,
    persona_ptr: u64,
    pcred_size: u64,
    pcred_ptr: u64,
) -> u64 {
    let mut raw = [0u8; SPAWN_ARGS_DESC_SIZE];
    put_u64(&mut raw, 0, attr_size);
    put_u64(&mut raw, 8, attrp);
    put_u64(&mut raw, 16, fa_size);
    put_u64(&mut raw, 24, fa_ptr);
    put_u64(&mut raw, 32, pa_size);
    put_u64(&mut raw, 40, pa_ptr);
    put_u64(&mut raw, 80, persona_size);
    put_u64(&mut raw, 88, persona_ptr);
    put_u64(&mut raw, 96, pcred_size);
    put_u64(&mut raw, 104, pcred_ptr);
    alloc_bytes(kernel, &raw)
}

fn action_blob(typ: i32, fd: i32, payload: &[u8]) -> Vec<u8> {
    let mut act = vec![0u8; SPAWN_FILE_ACTION_SIZE];
    put_i32(&mut act, 0, typ);
    put_i32(&mut act, 4, fd);
    act[8..8 + payload.len()].copy_from_slice(payload);
    act
}

fn fa_open(fd: i32, oflag: i32, mode: u16, path: &str) -> Vec<u8> {
    let mut payload = vec![0u8; SPAWN_FILE_ACTION_SIZE - 8];
    put_i32(&mut payload, 0, oflag);
    payload[4..6].copy_from_slice(&mode.to_le_bytes());
    payload[6..6 + path.len()].copy_from_slice(path.as_bytes());
    action_blob(0, fd, &payload)
}

fn fa_close(fd: i32) -> Vec<u8> {
    action_blob(1, fd, &[])
}

fn fa_dup2(fd: i32, new_fd: i32) -> Vec<u8> {
    action_blob(2, fd, &new_fd.to_le_bytes())
}

fn fa_chdir(path: &str) -> Vec<u8> {
    action_blob(5, 0, path.as_bytes())
}

fn build_file_actions(
    kernel: &mut Kernel,
    count_declared: i32,
    actions: &[Vec<u8>],
) -> (u64, usize) {
    let size = SPAWN_FILE_ACTIONS_HEADER_SIZE + actions.len() * SPAWN_FILE_ACTION_SIZE;
    let mut blob = vec![0u8; size];
    put_i32(&mut blob, 0, actions.len() as i32);
    put_i32(&mut blob, 4, count_declared);
    for (i, act) in actions.iter().enumerate() {
        let off = SPAWN_FILE_ACTIONS_HEADER_SIZE + i * SPAWN_FILE_ACTION_SIZE;
        blob[off..off + SPAWN_FILE_ACTION_SIZE].copy_from_slice(act);
    }
    let addr = alloc_bytes(kernel, &blob);
    (addr, size)
}

fn build_port_actions(
    kernel: &mut Kernel,
    count_declared: i32,
    count: usize,
    typ: i32,
) -> (u64, usize) {
    let size = SPAWN_PORT_ACTIONS_HEADER_SIZE + count * SPAWN_PORT_ACTION_SIZE;
    let mut blob = vec![0u8; size];
    put_i32(&mut blob, 0, count as i32);
    put_i32(&mut blob, 4, count_declared);
    for i in 0..count {
        let off = SPAWN_PORT_ACTIONS_HEADER_SIZE + i * SPAWN_PORT_ACTION_SIZE;
        put_i32(&mut blob, off, typ);
    }
    let addr = alloc_bytes(kernel, &blob);
    (addr, size)
}

fn build_persona(
    kernel: &mut Kernel,
    id: u32,
    flags: u32,
    uid: u32,
    gid: u32,
    groups: &[u32],
) -> u64 {
    let mut raw = [0u8; SPAWN_PERSONA_INFO_SIZE];
    put_u32(&mut raw, 0, id);
    put_u32(&mut raw, 4, flags);
    put_u32(&mut raw, 8, uid);
    put_u32(&mut raw, 12, gid);
    put_u32(&mut raw, 16, groups.len() as u32);
    for (i, g) in groups.iter().enumerate() {
        put_u32(&mut raw, 20 + i * 4, *g);
    }
    put_u32(&mut raw, 84, 0);
    alloc_bytes(kernel, &raw)
}

fn build_posix_cred(
    kernel: &mut Kernel,
    flags: u32,
    uid: u32,
    gid: u32,
    groups: &[u32],
    login: &str,
) -> u64 {
    let mut raw = [0u8; SPAWN_POSIX_CRED_INFO_SIZE];
    put_u32(&mut raw, 0, flags);
    put_u32(&mut raw, 4, uid);
    put_u32(&mut raw, 8, gid);
    put_u32(&mut raw, 12, groups.len() as u32);
    for (i, g) in groups.iter().enumerate() {
        put_u32(&mut raw, 16 + i * 4, *g);
    }
    put_u32(&mut raw, 80, 0);
    raw[84..84 + login.len()].copy_from_slice(login.as_bytes());
    alloc_bytes(kernel, &raw)
}

fn spawn_call(
    kernel: &mut Kernel,
    pid_out: u64,
    path: u64,
    adesc: u64,
    argv: u64,
    envp: u64,
) -> (SyscallOutcome, GuestState) {
    call_bsd(kernel, SYS_POSIX_SPAWN, &[pid_out, path, adesc, argv, envp])
}

fn set_caught_sig(kernel: &mut Kernel, sig: u32, handler: u64, flags: u32) {
    kernel
        .signals
        .set_action(sig, SigAction::sanitized(handler, 0, 0, flags))
        .expect("valid caught signal");
}

fn signal_ignored(kernel: &mut Kernel, sig: u32) {
    kernel
        .signals
        .set_action(sig, SigAction::sanitized(SIG_IGN, 0, 0, 0))
        .expect("valid ignored signal");
}

// ---------------------------------------------------------------------------
// Process table allocation / wrap / linking
// ---------------------------------------------------------------------------

#[test]
fn process_table_allocates_sequential_pids_skips_one_and_wraps() {
    let mut table = ProcessTable::new();
    table.set_limits(5, 6);
    table.next_pid = 2;
    table.insert_record(ProcessRecord::new(3, 1, "/bin/a"));
    for expected in [2, 4, 5, 6] {
        let pid = table.allocate_pid().expect("slot available");
        assert_eq!(pid, expected);
        table.insert_record(ProcessRecord::new(pid, 1, "/bin/a"));
    }
    // Table capacity (5) reached: allocation fails until something frees.
    assert_eq!(table.allocate_pid(), None);
    table.remove_record(4);
    assert_eq!(table.allocate_pid(), Some(4));

    // pid 1 is never allocated even after wrap.
    let mut small = ProcessTable::new();
    small.set_limits(10, 4);
    small.next_pid = 2;
    small.insert_record(ProcessRecord::new(2, 1, "/bin/a"));
    small.insert_record(ProcessRecord::new(3, 1, "/bin/b"));
    let pid = small.allocate_pid().unwrap();
    assert_eq!(pid, 4);
    small.insert_record(ProcessRecord::new(pid, 1, "/bin/c"));
    // after 4 wraps to 2 (used), 3 (used), 4 (used) -> none
    assert_eq!(small.allocate_pid(), None);
    small.remove_record(2);
    assert_eq!(small.allocate_pid(), Some(2));
}

#[test]
fn process_table_links_children_and_reparents_to_new_parent() {
    let mut table = ProcessTable::new();
    table.insert_record(ProcessRecord::new(10, 1, "/bin/parent"));
    table.insert_record(ProcessRecord::new(11, 10, "/bin/child"));
    table.insert_record(ProcessRecord::new(12, 10, "/bin/child2"));
    table.insert_record(ProcessRecord::new(1, 0, "/sbin/launchd"));
    assert_eq!(
        table
            .get(10)
            .unwrap()
            .children
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![11, 12]
    );
    let moved = table.reparent_children(10, 1);
    assert_eq!(moved, vec![11, 12]);
    assert_eq!(table.get(11).unwrap().ppid, 1);
    assert_eq!(table.get(12).unwrap().ppid, 1);
    assert!(table.get(10).unwrap().children.is_empty());
    assert_eq!(
        table
            .get(1)
            .unwrap()
            .children
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![11, 12]
    );
    let removed = table.remove_record(11).unwrap();
    assert_eq!(removed.pid, 11);
    assert!(!table.get(1).unwrap().children.contains(&11));
    assert!(table.remove_record(999).is_none());
}

#[test]
fn kernel_current_record_mirrors_legacy_fields_and_survives_direct_pid_change() {
    let mut kernel = Kernel::new();
    let rec = kernel.current_process().clone();
    assert_eq!(rec.pid, 1000);
    assert_eq!(rec.ppid, 1);
    assert_eq!(rec.pgid, 1000);
    assert_eq!(rec.sid, 1000);
    assert_eq!((rec.ruid, rec.euid, rec.suid), (501, 501, 501));
    assert_eq!((rec.rgid, rec.egid, rec.sgid), (20, 20, 20));
    assert_eq!(rec.exec_path, "/guest");
    assert_eq!(rec.process_name, "guest");
    assert_eq!(rec.argv, vec!["guest".to_string()]);
    assert_eq!(rec.state, ProcessState::Runnable);
    assert_eq!(rec.task_port, TASK_SELF_PORT);
    assert_eq!(rec.fds.owner, FdTableOwner::ConsoleOnly);
    assert_eq!(rec.thread_ids.iter().copied().collect::<Vec<_>>(), vec![1]);

    // Direct legacy mutations are picked up by the next process syscall.
    kernel.uid = 600;
    kernel.euid = 601;
    kernel.exec_path = "/bin/direct".to_string();
    kernel.process_name = "direct".to_string();
    let rec = kernel.current_process().clone();
    assert_eq!(rec.ruid, 600);
    assert_eq!(rec.euid, 601);
    assert_eq!(rec.exec_path, "/bin/direct");
    assert_eq!(rec.process_name, "direct");

    // Direct pid change relocates the mirrored record instead of leaving a
    // stale synthetic process behind.
    kernel.pid = 2000;
    kernel.pgid = 2000;
    kernel.sid = 2000;
    kernel.sync_current_process();
    let pids = kernel.processes.pids();
    assert_eq!(pids, vec![2000]);
    assert_eq!(kernel.processes.get(2000).unwrap().euid, 601);

    kernel.set_process(3000, 2, "/bin/other");
    assert_eq!(kernel.processes.pids(), vec![3000]);
    let rec = kernel.processes.get(3000).unwrap();
    assert_eq!(rec.ppid, 2);
    assert_eq!(rec.pgid, 3000);
    assert_eq!(rec.sid, 3000);
    assert_eq!(rec.process_name, "other");
}

// ---------------------------------------------------------------------------
// fork / vfork and host contract
// ---------------------------------------------------------------------------

#[test]
fn fork_with_host_builds_snapshot_and_child_record() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/parent");
    {
        let rec = kernel.current_process_mut();
        rec.argv = vec!["/bin/parent".to_string(), "--flag".to_string()];
        rec.env = vec!["A=B".to_string()];
        rec.umask = 0o027;
    }
    kernel.limits[crate::limits::RLIMIT_NOFILE] = crate::limits::Rlimit::new(64, 128);
    kernel.signals.mark_pending(SIGUSR1);
    set_caught_sig(&mut kernel, SIGUSR2, 0x1234_4000, 0);
    kernel.signals.mask = sigmask(SIGINT);
    kernel
        .threads
        .insert(ThreadRecord::new_pthread(1000, 0, 0, 0, 0, 0, 0, 0, false));
    let host_log = MockHost::install(&mut kernel);

    let (outcome, state) = call_bsd(&mut kernel, SYS_FORK, &[]);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_ok(&state, 1001);

    {
        let log = host_log.lock().unwrap();
        assert_eq!(log.spawns.len(), 1);
        let req = &log.spawns[0];
        assert_eq!(req.kind, SpawnKind::Fork);
        assert_eq!(req.child_pid, 1001);
        assert_eq!(req.child.pid, 1001);
        assert_eq!(req.child.ppid, 1000);
        assert_eq!(req.child.pgid, 1000);
        assert_eq!(req.child.sid, 1000);
        assert_eq!(
            (req.child.ruid, req.child.euid, req.child.suid),
            (501, 501, 501)
        );
        assert_eq!(
            (req.child.rgid, req.child.egid, req.child.sgid),
            (20, 20, 20)
        );
        assert_eq!(req.child.limits[crate::limits::RLIMIT_NOFILE].cur, 64);
        assert_eq!(req.child.limits[crate::limits::RLIMIT_NOFILE].max, 128);
        assert_eq!(req.child.umask, 0o027);
        assert_eq!(req.child.argv, vec!["/bin/parent", "--flag"]);
        assert_eq!(req.child.env, vec!["A=B"]);
        assert_eq!(req.child.state, ProcessState::Runnable);
        assert_eq!(req.child.fds.owner, FdTableOwner::SupervisorWorker);
        // Signals: dispositions/mask inherited, pending cleared.
        assert_eq!(req.child.signals.pending, 0);
        assert_eq!(req.child.signals.process_pending, 0);
        assert_eq!(req.child.signals.mask, sigmask(SIGINT));
        assert_eq!(req.child.signals.action(SIGUSR2).handler, 0x1234_4000);
        // Threads/workqueue reset: child has exactly one main thread.
        assert_eq!(req.threads.len(), 1);
        assert_eq!(req.threads.current_tid(), 1);
        assert!(req.notes.threads_reset_to_one);
        assert!(req.notes.workqueue_reset);
        assert!(req.notes.other_thread_locks_gone);
        assert!(req.notes.vm_cow);
        assert!(req.exec.is_none());
    }

    // Table state: child record linked to parent, host handle stored.
    let child = kernel.process_record(1001).unwrap().clone();
    assert_eq!(child.host_handle, Some(1));
    assert_eq!(child.state, ProcessState::Runnable);
    assert_eq!(
        kernel
            .processes
            .get(1000)
            .unwrap()
            .children
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![1001]
    );
    // Parent unchanged: still current, pending signal remains pending.
    assert_eq!(kernel.pid, 1000);
    assert!(kernel.signals.is_pending(SIGUSR1));
    assert_eq!(kernel.threads.len(), 2);

    // vfork is a fork alias with a distinct request kind; host can also ask
    // for the child to start suspended.
    host_log.lock().unwrap().suspend = true;
    let (_, state) = call_bsd(&mut kernel, SYS_VFORK, &[]);
    assert_ok(&state, 1002);
    {
        let log = host_log.lock().unwrap();
        let req = log.spawns.last().unwrap();
        assert_eq!(req.kind, SpawnKind::VFork);
        assert_eq!(req.child_pid, 1002);
    }
    assert_eq!(
        kernel.process_record(1002).unwrap().state,
        ProcessState::Suspended
    );

    // Host failure rolls the child record back and returns its errno.
    host_log.lock().unwrap().fail = Some(ENOMEM);
    let (_, state) = call_bsd(&mut kernel, SYS_FORK, &[]);
    assert_err(&state, ENOMEM);
    assert!(!kernel.processes.contains(1003));
    assert_eq!(
        kernel
            .processes
            .get(1000)
            .unwrap()
            .children
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![1001, 1002]
    );
    // A later fork succeeds again (pid counter advanced past the rolled-back pid).
    host_log.lock().unwrap().fail = None;
    host_log.lock().unwrap().suspend = false;
    let (_, state) = call_bsd(&mut kernel, SYS_FORK, &[]);
    assert_ok(&state, 1004);
    assert_eq!(kernel.process_record(1004).unwrap().host_handle, Some(3));
}

#[test]
fn fork_without_host_is_enosys_and_counted() {
    let mut kernel = Kernel::new();
    for (number, name, expected) in [(SYS_FORK, "fork", 1001u64), (SYS_VFORK, "vfork", 1001u64)] {
        let (_, state) = call_bsd(&mut kernel, number, &[]);
        assert_err(&state, ENOSYS);
        assert_eq!(kernel.unimplemented_syscalls().get(name), Some(&1));
        assert_eq!(kernel.pid, 1000);
        let _ = expected;
    }
    assert_eq!(kernel.processes.len(), 1);
    assert_eq!(kernel.processes.get(1000).unwrap().children.len(), 0);
}

fn fork_child(kernel: &mut Kernel) -> i32 {
    let (_, state) = call_bsd(kernel, SYS_FORK, &[]);
    assert!(!state.carry());
    state.x[0] as i32
}

#[test]
fn wait4_reaps_zombies_reports_status_rusage_and_never_blocks() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/parent");
    set_caught_sig(&mut kernel, SIGCHLD, 0x5000, 0);
    let _log = MockHost::install(&mut kernel);
    let child = fork_child(&mut kernel);
    assert_eq!(child, 1001);
    let buf = map_scratch(&mut kernel, 0x4000);
    let status_addr = buf;
    let rusage_addr = buf + 0x100;

    // No ready child: WNOHANG and non-WNOHANG both return 0 (non-blocking).
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAIT4,
        &[child as u64, status_addr, WNOHANG as u64, 0],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_WAIT4, &[child as u64, status_addr, 0, 0]);
    assert_ok(&state, 0);
    // Selecting a non-child pid gives ECHILD even with WNOHANG.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAIT4,
        &[4242, status_addr, WNOHANG as u64, 0],
    );
    assert_err(&state, ECHILD);
    // INT_MIN pid is EINVAL.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAIT4,
        &[i32::MIN as i64 as u64, status_addr, 0, 0],
    );
    assert_err(&state, EINVAL);

    // Child exit posts SIGCHLD with CLD_EXITED.
    kernel
        .report_child_status(child, ChildEvent::Exited(7))
        .unwrap();
    assert!(kernel.signals.is_pending(SIGCHLD));
    let info = kernel.signals.pending_info[SIGCHLD as usize];
    assert_eq!(info.code, CLD_EXITED);
    assert_eq!(info.pid, child);
    assert_eq!(info.status, 7);
    assert_eq!(
        kernel.process_record(child).unwrap().state,
        ProcessState::Zombie
    );
    assert_eq!(kernel.process_record(child).unwrap().wait_status(), 7 << 8);

    // Unmapped status pointer is EFAULT and must not reap the zombie.
    let (_, state) = call_bsd(&mut kernel, SYS_WAIT4, &[child as u64, 0x10, 0, 0]);
    assert_err(&state, EFAULT);
    assert!(kernel.processes.contains(child));
    let (_, state) = call_bsd(&mut kernel, SYS_WAIT4, &[child as u64, buf, 0, 0x10]);
    assert_err(&state, EFAULT);
    assert!(kernel.processes.contains(child));

    // Reap with status and rusage.
    write_guest(&mut kernel, status_addr, &[0xaa; 4]);
    kernel.processes.get_mut(child).unwrap().rusage.maxrss = 4321;
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAIT4,
        &[child as u64, status_addr, 0, rusage_addr],
    );
    assert_ok(&state, child as u64);
    assert_eq!(read_i32_guest(&kernel, status_addr), 7 << 8);
    assert_eq!(read_u64_guest(&kernel, rusage_addr + 32), 4321);
    assert!(!kernel.processes.contains(child));
    assert!(kernel.processes.get(1000).unwrap().children.is_empty());
    // RUSAGE_CHILDREN now reports the reaped child's rusage.
    let (_, state) = call_bsd(&mut kernel, SYS_GETRUSAGE, &[(-1i64) as u64, rusage_addr]);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, rusage_addr + 32), 4321);
    // Second wait is ECHILD.
    let (_, state) = call_bsd(&mut kernel, SYS_WAIT4, &[child as u64, status_addr, 0, 0]);
    assert_err(&state, ECHILD);
    let (_, state) = call_bsd(&mut kernel, SYS_WAIT4, &[(-1i64) as u64, 0, 0, 0]);
    assert_err(&state, ECHILD);
}

#[test]
fn wait4_blocks_for_child_exit_when_blocking_enabled() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    kernel.set_process(1000, 1, "/bin/parent");
    let _log = MockHost::install(&mut kernel);
    let child = fork_child(&mut kernel);
    let buf = map_scratch(&mut kernel, 0x1000);

    // A wait4 with a live child blocks instead of returning 0.
    let (outcome, mut state) = call_bsd(
        &mut kernel,
        SYS_WAIT4,
        &[child as u64, buf, 0, 0],
    );
    let info = match outcome {
        SyscallOutcome::Blocked(info) => info,
        other => panic!("expected Blocked, got {other:?}"),
    };
    assert_eq!(info.tid, 1);
    assert_eq!(info.kind, WaitKind::ChildExit { pid_arg: child });
    assert!(kernel.is_thread_blocked(1));
    assert!(!kernel.has_ready_wait(1));
    assert_eq!(kernel.wait_wake_reason(1), None);

    // No child event yet: polling keeps the waiter parked.
    kernel.poll_waits_now();
    assert!(!kernel.has_ready_wait(1));

    // Child exit wakes the waiter and the resumed wait reports/reaps it.
    kernel
        .report_child_status(child, ChildEvent::Exited(7))
        .unwrap();
    assert!(kernel.has_ready_wait(1));
    assert_eq!(kernel.wait_wake_reason(1), Some(WaitWake::Woken));
    let resumed = kernel.resume_blocked_thread(1, &mut state);
    assert_eq!(resumed, Some(SyscallOutcome::Continue));
    assert!(!state.carry());
    assert_eq!(state.x[0], child as u64);
    let status = read_i32_guest(&kernel, buf);
    assert!(wait_status::exited(status));
    assert_eq!(wait_status::exit_status(status), 7);
    assert!(!kernel.processes.contains(child));
    assert!(!kernel.is_thread_blocked(1));
}

#[test]
fn waitid_blocks_for_child_exit_and_fills_siginfo_on_resume() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    kernel.set_process(1000, 1, "/bin/parent");
    let _log = MockHost::install(&mut kernel);
    let child = fork_child(&mut kernel);
    let info_buf = map_scratch(&mut kernel, 0x1000);

    let (outcome, mut state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_PID as u64, child as u64, info_buf, WEXITED as u64],
    );
    let info = match outcome {
        SyscallOutcome::Blocked(info) => info,
        other => panic!("expected Blocked, got {other:?}"),
    };
    assert_eq!(info.kind, WaitKind::ChildExit { pid_arg: child });
    assert!(kernel.is_thread_blocked(1));

    kernel
        .report_child_status(child, ChildEvent::Exited(9))
        .unwrap();
    assert!(kernel.has_ready_wait(1));
    assert_eq!(kernel.wait_wake_reason(1), Some(WaitWake::Woken));
    let resumed = kernel.resume_blocked_thread(1, &mut state);
    assert_eq!(resumed, Some(SyscallOutcome::Continue));
    assert!(!state.carry());
    assert_eq!(state.x[0], 0);
    assert_eq!(read_u32_guest(&kernel, info_buf), SIGCHLD);
    assert_eq!(read_i32_guest(&kernel, info_buf + 8), CLD_EXITED);
    assert_eq!(read_i32_guest(&kernel, info_buf + 12), child);
    assert_eq!(read_i32_guest(&kernel, info_buf + 20), 9);
    assert!(!kernel.processes.contains(child));
}

#[test]
fn wait4_stopped_continued_and_signal_exit_status() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/parent");
    let _log = MockHost::install(&mut kernel);
    let child = fork_child(&mut kernel);
    let buf = map_scratch(&mut kernel, 0x4000);
    let status_addr = buf;

    // SIGSTOP -> stopped record, WUNTRACED reports W_STOPCODE(SIGSTOP).
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[child as u64, SIGSTOP as u64, 0]);
    assert_ok(&state, 0);
    let rec = kernel.process_record(child).unwrap().clone();
    assert_eq!(rec.state, ProcessState::Stopped);
    assert_eq!(rec.stop_signal, Some(SIGSTOP));
    // Without WUNTRACED nothing is ready.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAIT4,
        &[child as u64, status_addr, WNOHANG as u64, 0],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAIT4,
        &[child as u64, status_addr, WUNTRACED as u64, 0],
    );
    assert_ok(&state, child as u64);
    let status = read_i32_guest(&kernel, status_addr);
    assert_eq!(status, wait_status::stop_code(SIGSTOP));
    assert!(wait_status::stopped(status));
    assert_eq!(wait_status::stop_sig(status), SIGSTOP);
    // Already reported: repeated WUNTRACED returns 0.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAIT4,
        &[child as u64, status_addr, WUNTRACED as u64, 0],
    );
    assert_ok(&state, 0);

    // SIGCONT resumes and WCONTINUED reports stopcode(SIGCONT).
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[child as u64, SIGCONT as u64, 0]);
    assert_ok(&state, 0);
    let rec = kernel.process_record(child).unwrap().clone();
    assert_eq!(rec.state, ProcessState::Runnable);
    assert_eq!(rec.stop_signal, None);
    assert!(rec.continued);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAIT4,
        &[child as u64, status_addr, WCONTINUED as u64, 0],
    );
    assert_ok(&state, child as u64);
    let status = read_i32_guest(&kernel, status_addr);
    assert!(wait_status::continued(status));
    assert_eq!(wait_status::stop_sig(status), SIGCONT);
    // Continued flag consumed.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAIT4,
        &[child as u64, status_addr, WCONTINUED as u64, 0],
    );
    assert_ok(&state, 0);

    // Default SIGTERM action terminates the non-running child.
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[child as u64, SIGTERM as u64, 0]);
    assert_ok(&state, 0);
    let rec = kernel.process_record(child).unwrap().clone();
    assert_eq!(rec.state, ProcessState::Zombie);
    assert_eq!(
        rec.exit,
        Some(ExitStatus::Signaled {
            signal: SIGTERM,
            core: false
        })
    );
    let (_, state) = call_bsd(&mut kernel, SYS_WAIT4, &[child as u64, status_addr, 0, 0]);
    assert_ok(&state, child as u64);
    let status = read_i32_guest(&kernel, status_addr);
    assert!(wait_status::signaled(status));
    assert_eq!(wait_status::term_sig(status), SIGTERM);
    assert!(!wait_status::core_dumped(status));

    // SIGKILL -> signaled exit; core flag reported via report_child_status.
    let child2 = fork_child(&mut kernel);
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[child2 as u64, SIGKILL as u64, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_WAIT4, &[child2 as u64, status_addr, 0, 0]);
    assert_ok(&state, child2 as u64);
    assert_eq!(
        wait_status::term_sig(read_i32_guest(&kernel, status_addr)),
        SIGKILL
    );

    let child3 = fork_child(&mut kernel);
    kernel
        .report_child_status(
            child3,
            ChildEvent::Signaled {
                signal: SIGSEGV,
                core: true,
            },
        )
        .unwrap();
    let (_, state) = call_bsd(&mut kernel, SYS_WAIT4, &[child3 as u64, status_addr, 0, 0]);
    assert_ok(&state, child3 as u64);
    let status = read_i32_guest(&kernel, status_addr);
    assert!(wait_status::signaled(status));
    assert_eq!(wait_status::term_sig(status), SIGSEGV);
    assert!(wait_status::core_dumped(status));
    // Exit status truncates to 8 bits.
    let child4 = fork_child(&mut kernel);
    kernel
        .report_child_status(child4, ChildEvent::Exited(0x1234))
        .unwrap();
    let (_, state) = call_bsd(&mut kernel, SYS_WAIT4, &[child4 as u64, status_addr, 0, 0]);
    assert_ok(&state, child4 as u64);
    let status = read_i32_guest(&kernel, status_addr);
    assert!(wait_status::exited(status));
    assert_eq!(wait_status::exit_status(status), 0x34);
}

#[test]
fn waitid_validation_wnowait_and_siginfo_payloads() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/parent");
    let _log = MockHost::install(&mut kernel);
    let child = fork_child(&mut kernel);
    let buf = map_scratch(&mut kernel, 0x4000);
    let info = buf;

    // Validation: options/idtype/pointer.
    let (_, state) = call_bsd(&mut kernel, SYS_WAITID, &[P_ALL as u64, 0, info, 0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_WAITID, &[P_ALL as u64, 0, info, 0x400]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_WAITID, &[9, 0, info, WEXITED as u64]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_PID as u64, (-3i64) as u64, info, WEXITED as u64],
    );
    assert_err(&state, EINVAL);
    // With no ready child the non-blocking convention returns 0 even for a
    // null siginfo pointer (XNU only touches infop on delivery).
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_ALL as u64, 0, 0, WEXITED as u64],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_ALL as u64, 0, 0x10, WEXITED as u64],
    );
    assert_ok(&state, 0);

    // WNOHANG with no exit leaves the siginfo buffer untouched and returns 0.
    write_guest(&mut kernel, info, &[0xaa; 104]);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_PID as u64, child as u64, info, (WEXITED | WNOHANG) as u64],
    );
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, info, 4), vec![0xaa; 4]);
    // Selecting a child that does not exist is ECHILD.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_PID as u64, 4242, info, (WEXITED | WNOHANG) as u64],
    );
    assert_err(&state, ECHILD);

    // Child exits 5: WNOWAIT writes siginfo but leaves the zombie.
    kernel
        .report_child_status(child, ChildEvent::Exited(5))
        .unwrap();
    // Bad siginfo pointers are EFAULT and must not consume the zombie.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_PID as u64, child as u64, 0, (WEXITED | WNOWAIT) as u64],
    );
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_PID as u64, child as u64, 0x10, (WEXITED | WNOWAIT) as u64],
    );
    assert_err(&state, EFAULT);
    assert!(kernel.processes.contains(child));
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_PID as u64, child as u64, info, (WEXITED | WNOWAIT) as u64],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, info), SIGCHLD);
    assert_eq!(read_i32_guest(&kernel, info + 8), CLD_EXITED);
    assert_eq!(read_i32_guest(&kernel, info + 12), child);
    assert_eq!(read_u32_guest(&kernel, info + 16), 501);
    assert_eq!(read_i32_guest(&kernel, info + 20), 5);
    assert!(kernel.processes.contains(child));
    // Without WEXITED, the zombie is not reported.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_ALL as u64, 0, info, (WSTOPPED | WNOHANG) as u64],
    );
    assert_ok(&state, 0);
    // WEXITED reaps it.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_ALL as u64, 0, info, WEXITED as u64],
    );
    assert_ok(&state, 0);
    assert_eq!(read_i32_guest(&kernel, info + 12), child);
    assert!(!kernel.processes.contains(child));
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_ALL as u64, 0, info, WEXITED as u64],
    );
    assert_err(&state, ECHILD);

    // Stopped / continued / killed siginfo codes.
    let child2 = fork_child(&mut kernel);
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[child2 as u64, SIGSTOP as u64, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[
            P_PID as u64,
            child2 as u64,
            info,
            (WSTOPPED | WNOWAIT) as u64,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(read_i32_guest(&kernel, info + 8), CLD_STOPPED);
    assert_eq!(read_i32_guest(&kernel, info + 20), SIGSTOP as i32);
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[child2 as u64, SIGCONT as u64, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_PID as u64, child2 as u64, info, WCONTINUED as u64],
    );
    assert_ok(&state, 0);
    assert_eq!(read_i32_guest(&kernel, info + 8), CLD_CONTINUED);
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[child2 as u64, SIGTERM as u64, 0]);
    assert_ok(&state, 0);
    let parent_pgid = kernel.pgid as u64;
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_PGID as u64, parent_pgid, info, (WEXITED | WNOWAIT) as u64],
    );
    assert_ok(&state, 0);
    assert_eq!(read_i32_guest(&kernel, info + 8), CLD_KILLED);
    assert_eq!(read_i32_guest(&kernel, info + 20), SIGTERM as i32);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_PID as u64, child2 as u64, info, WEXITED as u64],
    );
    assert_ok(&state, 0);
    assert!(!kernel.processes.contains(child2));
    // Core-dumped code.
    let child3 = fork_child(&mut kernel);
    kernel
        .report_child_status(
            child3,
            ChildEvent::Signaled {
                signal: SIGABRT,
                core: true,
            },
        )
        .unwrap();
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_PID as u64, child3 as u64, info, WEXITED as u64],
    );
    assert_ok(&state, 0);
    assert_eq!(read_i32_guest(&kernel, info + 8), CLD_DUMPED);
    assert_eq!(read_i32_guest(&kernel, info + 20), SIGABRT as i32);
    assert_eq!(CLD_KILLED, 2);
}

// ---------------------------------------------------------------------------
// posix_spawn
// ---------------------------------------------------------------------------

#[test]
fn posix_spawn_attributes_file_actions_and_child_snapshot() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/sbin/parent");
    set_caught_sig(&mut kernel, SIGUSR1, 0x7777_0000, 0);
    signal_ignored(&mut kernel, SIGUSR2);
    kernel.signals.mask = 0;
    let host_log = MockHost::install(&mut kernel);

    let path = alloc_cstr(&mut kernel, "/bin/echo");
    let argv = alloc_string_vec(&mut kernel, &["/bin/echo", "hello"]);
    let env = alloc_string_vec(&mut kernel, &["A=1", "B=2"]);
    let flags = POSIX_SPAWN_SETPGROUP
        | POSIX_SPAWN_SETSIGDEF
        | POSIX_SPAWN_SETSIGMASK
        | POSIX_SPAWN_START_SUSPENDED
        | POSIX_SPAWN_CLOEXEC_DEFAULT
        | POSIX_SPAWN_CLOFORK_DEFAULT;
    let sigdefault = sigmask(SIGUSR1) | sigmask(SIGUSR2);
    let sigmask_val = sigmask(SIGINT);
    let attr = build_attr_full(
        &mut kernel,
        flags,
        sigdefault,
        sigmask_val,
        0,
        [CPU_TYPE_ARM64, 0x0100_0007, 0, 0],
        0x1234_5678_9abc_def0,
        2,
    );
    let actions = vec![
        fa_open(3, 0x602, 0o644, "/tmp/out"),
        fa_dup2(3, 4),
        fa_close(5),
        fa_chdir("/tmp"),
    ];
    let (fa_ptr, fa_size) = build_file_actions(&mut kernel, actions.len() as i32, &actions);
    let (pa_ptr, pa_size) = build_port_actions(&mut kernel, 1, 1, 1);
    let desc = build_desc_full(
        &mut kernel,
        SPAWN_ATTR_PREFIX_SIZE as u64,
        attr,
        fa_size as u64,
        fa_ptr,
        pa_size as u64,
        pa_ptr,
        0,
        0,
        0,
        0,
    );
    let pid_out = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, pid_out, &[0xff; 4]);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, desc, argv, env);
    assert_ok(&state, 0);
    let child_pid = read_i32_guest(&kernel, pid_out);
    assert_eq!(child_pid, 1001);

    {
        let log = host_log.lock().unwrap();
        assert_eq!(log.spawns.len(), 1);
        let req = &log.spawns[0];
        assert_eq!(req.kind, SpawnKind::PosixSpawn);
        assert_eq!(req.child_pid, child_pid);
        let child = &req.child;
        assert_eq!(child.pid, child_pid);
        assert_eq!(child.ppid, 1000);
        assert_eq!(child.pgid, child_pid); // SETPGROUP pgroup=0 => child's pid
        assert_eq!(child.sid, 1000);
        assert_eq!(child.exec_path, "/bin/echo");
        assert_eq!(child.process_name, "echo");
        assert_eq!(child.argv, vec!["/bin/echo", "hello"]);
        assert_eq!(child.env, vec!["A=1", "B=2"]);
        assert_eq!(child.state, ProcessState::Suspended);
        assert_eq!(child.spawn_flags & flags, flags);
        assert_eq!(child.qos_clamp, 0x1234_5678_9abc_def0);
        assert_eq!(child.darwin_role, 2);
        assert_eq!(child.binprefs[0], CPU_TYPE_ARM64);
        assert_eq!(child.binprefs[1], 0x0100_0007);
        assert_eq!(child.fds.owner, FdTableOwner::SupervisorWorker);
        assert!(child.fds.cloexec_default);
        assert!(child.fds.clofork_default);
        assert!(child.exec_time_ns.is_some());
        assert_eq!(child.exit, None);
        // Exec reset caught dispositions; SETSIGDEF defaulted ignored ones too.
        assert!(child.signals.action(SIGUSR1).is_default());
        assert!(child.signals.action(SIGUSR2).is_default());
        assert_eq!(child.signals.mask, sigmask(SIGINT));
        assert_eq!(child.signals.pending, 0);
        // File actions were parsed and passed to the supervisor.
        assert_eq!(req.file_actions.len(), 4);
        assert_eq!(
            req.file_actions[0],
            SpawnFileAction::Open {
                fd: 3,
                oflag: 0x602,
                mode: 0o644,
                path: "/tmp/out".to_string()
            }
        );
        assert_eq!(
            req.file_actions[1],
            SpawnFileAction::Dup2 { fd: 3, new_fd: 4 }
        );
        assert_eq!(req.file_actions[2], SpawnFileAction::Close { fd: 5 });
        assert_eq!(
            req.file_actions[3],
            SpawnFileAction::Chdir {
                path: "/tmp".to_string()
            }
        );
        assert!(req.notes.cloexec_default);
        assert!(req.notes.clofork_default);
        assert_eq!(req.threads.len(), 1);
        assert_eq!(req.threads.record(1).unwrap().suspend_count, 1);
        let exec = req.exec.as_ref().expect("spawn carries exec request");
        assert_eq!(exec.pid, child_pid);
        assert_eq!(exec.path, "/bin/echo");
        assert!(!exec.replace_current);
        assert_eq!(exec.file_actions.len(), 4);
    }
    let rec = kernel.process_record(child_pid).unwrap().clone();
    assert_eq!(rec.host_handle, Some(1));
    assert_eq!(rec.state, ProcessState::Suspended);
    assert!(
        kernel
            .processes
            .get(1000)
            .unwrap()
            .children
            .contains(&child_pid)
    );

    // Default attrs (adesc == NULL) spawn a runnable child with empty actions.
    let path2 = alloc_cstr(&mut kernel, "/bin/true");
    let argv2 = alloc_string_vec(&mut kernel, &["/bin/true"]);
    let env2 = alloc_string_vec(&mut kernel, &[]);
    let pid_out2 = map_scratch(&mut kernel, 0x1000);
    let (_, state) = spawn_call(&mut kernel, pid_out2, path2, 0, argv2, env2);
    assert_ok(&state, 0);
    let child2 = read_i32_guest(&kernel, pid_out2);
    assert_eq!(child2, 1002);
    let rec2 = kernel.process_record(child2).unwrap().clone();
    assert_eq!(rec2.state, ProcessState::Runnable);
    assert_eq!(rec2.argv, vec!["/bin/true"]);
    {
        let log = host_log.lock().unwrap();
        let req = log.spawns.last().unwrap();
        assert!(req.file_actions.is_empty());
        assert!(req.exec.as_ref().unwrap().file_actions.is_empty());
        assert_eq!(req.child.pgid, 1000); // inherited parent pgid
    }
}

#[test]
fn posix_spawn_validates_arguments_attributes_and_blobs() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/parent");
    let _log = MockHost::install(&mut kernel);
    let path = alloc_cstr(&mut kernel, "/bin/ok");
    let argv = alloc_string_vec(&mut kernel, &["/bin/ok"]);
    let env = alloc_string_vec(&mut kernel, &[]);
    let pid_out = map_scratch(&mut kernel, 0x1000);

    // Basic pointer/string validation.
    let (_, state) = spawn_call(&mut kernel, 0x10, path, 0, argv, env);
    assert_err(&state, EFAULT);
    let (_, state) = spawn_call(&mut kernel, pid_out, 0, 0, argv, env);
    assert_err(&state, EFAULT);
    let (_, state) = spawn_call(&mut kernel, pid_out, 0x10, 0, argv, env);
    assert_err(&state, EFAULT);
    let empty = alloc_cstr(&mut kernel, "");
    let (_, state) = spawn_call(&mut kernel, pid_out, empty, 0, argv, env);
    assert_err(&state, ENOENT);
    let long_path = alloc_cstr(&mut kernel, &"a".repeat(1100));
    let (_, state) = spawn_call(&mut kernel, pid_out, long_path, 0, argv, env);
    assert_err(&state, ENAMETOOLONG);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, 0, 0x10, env);
    assert_err(&state, EFAULT);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, 0, argv, 0x10);
    assert_err(&state, EFAULT);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, 0x10, argv, env);
    assert_err(&state, EFAULT);

    // Attribute descriptor size / pointer validation.
    let attr = build_attr(&mut kernel, 0, 0, 0, 0);
    let d = build_desc(&mut kernel, 8, attr, 0, 0, 0, 0);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EINVAL);
    let d = build_desc(&mut kernel, SPAWN_ATTR_PREFIX_SIZE as u64, 0, 0, 0, 0, 0);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EINVAL);
    let d = build_desc(&mut kernel, SPAWN_ATTR_PREFIX_SIZE as u64, 0x10, 0, 0, 0, 0);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EFAULT);

    // File action validation: bad sizes, counts, types, paths.
    let good_action = fa_open(3, 0, 0o644, "/tmp/a");
    let (fa, fa_size) = build_file_actions(&mut kernel, 2, std::slice::from_ref(&good_action));
    let d = build_desc(&mut kernel, 0, 0, fa_size as u64, fa, 0, 0);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EINVAL);
    let small_fa = alloc_bytes(&mut kernel, &[0u8; 8]);
    let d = build_desc(&mut kernel, 0, 0, 8, small_fa, 0, 0);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EINVAL);
    let d = build_desc(
        &mut kernel,
        0,
        0,
        SPAWN_FILE_ACTION_SIZE as u64 + 8,
        0,
        0,
        0,
    );
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EFAULT);
    let bad_type = vec![action_blob(99, 0, &[])];
    let (fa, fa_size) = build_file_actions(&mut kernel, 1, &bad_type);
    let d = build_desc(&mut kernel, 0, 0, fa_size as u64, fa, 0, 0);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EINVAL);
    let bad_fd = vec![action_blob(1, -1, &[])];
    let (fa, fa_size) = build_file_actions(&mut kernel, 1, &bad_fd);
    let d = build_desc(&mut kernel, 0, 0, fa_size as u64, fa, 0, 0);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EINVAL);
    let mut no_nul_open = vec![0u8; SPAWN_FILE_ACTION_SIZE];
    put_i32(&mut no_nul_open, 0, 0);
    put_i32(&mut no_nul_open, 4, 3);
    for b in &mut no_nul_open[14..14 + MAXPATHLEN] {
        *b = b'a';
    }
    let (fa, fa_size) = build_file_actions(&mut kernel, 1, &[no_nul_open]);
    let d = build_desc(&mut kernel, 0, 0, fa_size as u64, fa, 0, 0);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EINVAL);

    // Port action validation.
    let (pa, pa_size) = build_port_actions(&mut kernel, 2, 1, 0);
    let d = build_desc(&mut kernel, 0, 0, 0, 0, pa_size as u64, pa);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EINVAL);
    let (pa, pa_size) = build_port_actions(&mut kernel, 1, 1, 9);
    let d = build_desc(&mut kernel, 0, 0, 0, 0, pa_size as u64, pa);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EINVAL);
    let d = build_desc(&mut kernel, 0, 0, 0, 0, 8, 0);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EINVAL);
    let small_pa = alloc_bytes(&mut kernel, &[0u8; 8]);
    let d = build_desc(&mut kernel, 0, 0, 0, 0, 8, small_pa);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EINVAL);

    // Persona info validation + valid persona override.
    let persona_bad_size = build_persona(&mut kernel, 501, 0, 0, 0, &[]);
    let d = build_desc_full(&mut kernel, 0, 0, 0, 0, 0, 0, 4, persona_bad_size, 0, 0);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, ERANGE);
    let persona_unknown = build_persona(&mut kernel, 9999, 0, 0, 0, &[]);
    let d = build_desc_full(
        &mut kernel,
        0,
        0,
        0,
        0,
        0,
        0,
        SPAWN_PERSONA_INFO_SIZE as u64,
        persona_unknown,
        0,
        0,
    );
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, ESRCH);
    let persona = build_persona(
        &mut kernel,
        501,
        POSIX_SPAWN_POSIX_CRED_UID | POSIX_SPAWN_POSIX_CRED_GID | POSIX_SPAWN_POSIX_CRED_GROUPS,
        700,
        701,
        &[10, 11],
    );
    let d = build_desc_full(
        &mut kernel,
        0,
        0,
        0,
        0,
        0,
        0,
        SPAWN_PERSONA_INFO_SIZE as u64,
        persona,
        0,
        0,
    );
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_ok(&state, 0);
    let persona_child = read_i32_guest(&kernel, pid_out);
    let rec = kernel.process_record(persona_child).unwrap().clone();
    assert_eq!(rec.persona_id, 501);
    assert_eq!((rec.ruid, rec.euid, rec.suid), (700, 700, 700));
    assert_eq!((rec.rgid, rec.egid, rec.sgid), (701, 701, 701));
    assert_eq!(rec.groups, vec![10, 11]);

    // posix_cred_info: non-root denied, root validates size and applies.
    let pcred = build_posix_cred(
        &mut kernel,
        POSIX_SPAWN_POSIX_CRED_UID | POSIX_SPAWN_POSIX_CRED_GID | POSIX_SPAWN_POSIX_CRED_GROUPS,
        800,
        801,
        &[20, 21],
        "bob",
    );
    let d = build_desc_full(
        &mut kernel,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        SPAWN_POSIX_CRED_INFO_SIZE as u64,
        pcred,
    );
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EPERM);
    kernel.euid = 0;
    let d = build_desc_full(&mut kernel, 0, 0, 0, 0, 0, 0, 0, 0, 4, pcred);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, ERANGE);
    let d = build_desc_full(
        &mut kernel,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        SPAWN_POSIX_CRED_INFO_SIZE as u64,
        pcred,
    );
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_ok(&state, 0);
    let cred_child = read_i32_guest(&kernel, pid_out);
    let rec = kernel.process_record(cred_child).unwrap().clone();
    assert_eq!((rec.ruid, rec.euid, rec.suid), (800, 800, 800));
    assert_eq!((rec.rgid, rec.egid, rec.sgid), (801, 801, 801));
    assert_eq!(rec.groups, vec![20, 21]);

    // SETSID creates a new session/process group.
    let attr = build_attr(&mut kernel, POSIX_SPAWN_SETSID, 0, 0, 0);
    let d = build_desc(&mut kernel, SPAWN_ATTR_PREFIX_SIZE as u64, attr, 0, 0, 0, 0);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_ok(&state, 0);
    let sid_child = read_i32_guest(&kernel, pid_out);
    let rec = kernel.process_record(sid_child).unwrap().clone();
    assert_eq!(rec.sid, sid_child);
    assert_eq!(rec.pgid, sid_child);

    // Forced host failure rolls back.
    kernel.set_process_host(Box::new(MockFailHost));
    let (_, state) = spawn_call(&mut kernel, pid_out, path, 0, argv, env);
    assert_err(&state, ENOMEM);
}

struct MockFailHost;
impl ProcessHost for MockFailHost {
    fn spawn_child(
        &mut self,
        _kernel: &mut Kernel,
        _request: SpawnRequest,
    ) -> Result<SpawnResult, u64> {
        Err(ENOMEM)
    }
}

#[test]
fn posix_spawn_setexec_replaces_current_process() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/old");
    set_caught_sig(&mut kernel, SIGUSR1, 0x7777_0000, 0);
    signal_ignored(&mut kernel, SIGUSR2);
    kernel.signals.mask = 0;
    let host_log = MockHost::install(&mut kernel);

    let path = alloc_cstr(&mut kernel, "/bin/newexe");
    let argv = alloc_string_vec(&mut kernel, &["/bin/newexe", "arg"]);
    let env = alloc_string_vec(&mut kernel, &["V=1"]);
    let pid_out = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, pid_out, &[0xaa; 4]);

    // SETSID on a process-group leader fails EPERM.
    let attr = build_attr(
        &mut kernel,
        POSIX_SPAWN_SETEXEC | POSIX_SPAWN_SETSID,
        0,
        0,
        0,
    );
    let d = build_desc(&mut kernel, SPAWN_ATTR_PREFIX_SIZE as u64, attr, 0, 0, 0, 0);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EPERM);
    assert!(kernel.pending_exec().is_none());
    assert_eq!(kernel.processes.len(), 1);

    // Negative pgroup is EINVAL.
    let attr = build_attr(&mut kernel, POSIX_SPAWN_SETPGROUP, 0, 0, -1);
    let d = build_desc(&mut kernel, SPAWN_ATTR_PREFIX_SIZE as u64, attr, 0, 0, 0, 0);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_err(&state, EINVAL);

    // Valid SETEXEC: replaces current image, resets signals, applies attrs,
    // queues a pending exec request and calls the host hook.
    let flags = POSIX_SPAWN_SETEXEC
        | POSIX_SPAWN_SETSIGDEF
        | POSIX_SPAWN_SETSIGMASK
        | POSIX_SPAWN_CLOEXEC_DEFAULT;
    let attr = build_attr_full(
        &mut kernel,
        flags,
        sigmask(SIGUSR1) | sigmask(SIGUSR2),
        sigmask(SIGINT),
        0,
        [CPU_TYPE_ARM64, 0, 0, 0],
        0x42,
        1,
    );
    let d = build_desc(&mut kernel, SPAWN_ATTR_PREFIX_SIZE as u64, attr, 0, 0, 0, 0);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, d, argv, env);
    assert_ok(&state, 0);
    assert_eq!(read_i32_guest(&kernel, pid_out), 0xaaaa_aaaa_u32 as i32);
    assert_eq!(kernel.processes.len(), 1);
    assert_eq!(kernel.pid, 1000);
    assert_eq!(kernel.ppid, 1);
    let rec = kernel.current_process().clone();
    assert_eq!(rec.exec_path, "/bin/newexe");
    assert_eq!(rec.process_name, "newexe");
    assert_eq!(rec.argv, vec!["/bin/newexe", "arg"]);
    assert_eq!(rec.env, vec!["V=1"]);
    assert_eq!(rec.state, ProcessState::Runnable);
    assert_eq!(rec.thread_ids.iter().copied().collect::<Vec<_>>(), vec![1]);
    assert_eq!(rec.qos_clamp, 0x42);
    assert_eq!(rec.darwin_role, 1);
    assert!(rec.fds.cloexec_default);
    assert!(rec.signals.action(SIGUSR1).is_default());
    assert!(rec.signals.action(SIGUSR2).is_default());
    assert_eq!(rec.signals.mask, sigmask(SIGINT));
    assert_eq!(rec.signals.pending, 0);
    assert_eq!(kernel.threads.len(), 1);
    let pending = kernel.pending_exec().cloned().expect("pending exec queued");
    assert_eq!(pending.pid, 1000);
    assert_eq!(pending.path, "/bin/newexe");
    assert!(pending.replace_current);
    {
        let log = host_log.lock().unwrap();
        assert_eq!(log.execs.len(), 1);
        assert_eq!(log.execs[0].path, "/bin/newexe");
        assert!(log.spawns.is_empty());
    }
    let taken = kernel.take_pending_exec().expect("take pending exec");
    assert_eq!(taken.path, "/bin/newexe");
    assert!(kernel.take_pending_exec().is_none());
}

#[test]
fn exec_and_setexec_notify_evfilt_proc_note_exec() {
    use crate::sync::kqueue::KeventQos;

    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/old");
    let _log = MockHost::install(&mut kernel);

    let (_, kq_state) = call_bsd(&mut kernel, SYS_KQUEUE, &[]);
    assert!(!kq_state.carry());
    let kq = kq_state.x[0];
    let change = map_scratch(&mut kernel, 0x1000);
    let event = map_scratch(&mut kernel, 0x1000);
    let kev = KeventQos {
        ident: 1000,
        filter: EVFILT_PROC,
        flags: EV_ADD,
        fflags: NOTE_EXEC,
        ..Default::default()
    };
    write_guest(&mut kernel, change, &kev.encode_kevent());
    let (_, state) = call_bsd(&mut kernel, SYS_KEVENT, &[kq, change, 1, 0, 0, 0]);
    assert_ok(&state, 0);

    // execve emits NOTE_EXEC for EVFILT_PROC watchers (launchd's xpcproxy
    // exec source).
    let path = alloc_cstr(&mut kernel, "/bin/newexe");
    let argv = alloc_string_vec(&mut kernel, &["/bin/newexe"]);
    let env = alloc_string_vec(&mut kernel, &[]);
    let (_, state) = call_bsd(&mut kernel, SYS_EXECVE, &[path, argv, env]);
    assert_ok(&state, 0);
    let _ = kernel.take_pending_exec();
    let (_, state) = call_bsd(&mut kernel, SYS_KEVENT, &[kq, 0, 0, event, 1, 0]);
    assert_ok(&state, 1);
    let out = KeventQos::decode_kevent(kernel.memory.read_bytes(event, 32).unwrap()).unwrap();
    assert_eq!(out.ident, 1000);
    assert_eq!(out.filter, EVFILT_PROC);
    assert_ne!(out.fflags & NOTE_EXEC, 0);

    // posix_spawn(SETEXEC) follows the same exec path and must notify too.
    let spawn_path = alloc_cstr(&mut kernel, "/bin/final");
    let spawn_argv = alloc_string_vec(&mut kernel, &["/bin/final"]);
    let spawn_env = alloc_string_vec(&mut kernel, &[]);
    let attr = build_attr(&mut kernel, POSIX_SPAWN_SETEXEC, 0, 0, 0);
    let desc = build_desc(&mut kernel, SPAWN_ATTR_PREFIX_SIZE as u64, attr, 0, 0, 0, 0);
    let (_, state) = spawn_call(
        &mut kernel,
        0,
        spawn_path,
        desc,
        spawn_argv,
        spawn_env,
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_KEVENT, &[kq, 0, 0, event, 1, 0]);
    assert_ok(&state, 1);
    let out = KeventQos::decode_kevent(kernel.memory.read_bytes(event, 32).unwrap()).unwrap();
    assert_eq!(out.ident, 1000);
    assert_eq!(out.filter, EVFILT_PROC);
    assert_ne!(out.fflags & NOTE_EXEC, 0);

    // Cross-worker supervisor path: an EXEC report for a child in this
    // kernel updates the mirrored record and posts NOTE_EXEC locally.
    kernel
        .processes
        .insert_record(ProcessRecord::new(1001, 1000, "/bin/child"));
    let child_kev = KeventQos {
        ident: 1001,
        filter: EVFILT_PROC,
        flags: EV_ADD,
        fflags: NOTE_EXEC,
        ..Default::default()
    };
    write_guest(&mut kernel, change, &child_kev.encode_kevent());
    let (_, state) = call_bsd(&mut kernel, SYS_KEVENT, &[kq, change, 1, 0, 0, 0]);
    assert_ok(&state, 0);
    kernel.report_proc_exec(1001, "/bin/final");
    assert_eq!(kernel.process_record(1001).unwrap().exec_path, "/bin/final");
    assert_eq!(kernel.process_record(1001).unwrap().process_name, "final");
    let (_, state) = call_bsd(&mut kernel, SYS_KEVENT, &[kq, 0, 0, event, 1, 0]);
    assert_ok(&state, 1);
    let out = KeventQos::decode_kevent(kernel.memory.read_bytes(event, 32).unwrap()).unwrap();
    assert_eq!(out.ident, 1001);
    assert_ne!(out.fflags & NOTE_EXEC, 0);
}

#[test]
fn posix_spawn_without_host_is_enosys_and_counted() {
    let mut kernel = Kernel::new();
    let path = alloc_cstr(&mut kernel, "/bin/ok");
    let argv = alloc_string_vec(&mut kernel, &["/bin/ok"]);
    let env = alloc_string_vec(&mut kernel, &[]);
    let pid_out = map_scratch(&mut kernel, 0x1000);
    let (_, state) = spawn_call(&mut kernel, pid_out, path, 0, argv, env);
    assert_err(&state, ENOSYS);
    assert_eq!(kernel.unimplemented_syscalls().get("posix_spawn"), Some(&1));
    assert_eq!(kernel.processes.len(), 1);
    // SETEXEC does not need a host: it only updates the current record.
    let attr = build_attr(&mut kernel, POSIX_SPAWN_SETEXEC, 0, 0, 0);
    let d = build_desc(&mut kernel, SPAWN_ATTR_PREFIX_SIZE as u64, attr, 0, 0, 0, 0);
    let (_, state) = spawn_call(&mut kernel, 0, path, d, argv, env);
    assert_ok(&state, 0);
    assert_eq!(kernel.exec_path, "/bin/ok");
}

// ---------------------------------------------------------------------------
// execve
// ---------------------------------------------------------------------------

#[test]
fn execve_validates_and_replaces_current_image() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/parent");
    set_caught_sig(&mut kernel, SIGUSR1, 0x7777_0000, 0);
    signal_ignored(&mut kernel, SIGUSR2);
    kernel.signals.mask = sigmask(SIGINT);
    kernel.signals.mark_pending(SIGUSR1);
    kernel.threads.insert(ThreadRecord::new_mach(1000, 0x999));
    let _log = MockHost::install(&mut kernel);
    let child = fork_child(&mut kernel);
    assert_eq!(child, 1001);

    // Error validation.
    let (_, state) = call_bsd(&mut kernel, SYS_EXECVE, &[0, 0, 0]);
    assert_err(&state, EFAULT);
    let empty = alloc_cstr(&mut kernel, "");
    let (_, state) = call_bsd(&mut kernel, SYS_EXECVE, &[empty, 0, 0]);
    assert_err(&state, ENOENT);
    let (_, state) = call_bsd(&mut kernel, SYS_EXECVE, &[0x10, 0, 0]);
    assert_err(&state, EFAULT);
    let long_path = alloc_cstr(&mut kernel, &"a".repeat(1100));
    let (_, state) = call_bsd(&mut kernel, SYS_EXECVE, &[long_path, 0, 0]);
    assert_err(&state, ENAMETOOLONG);
    let ok_path = alloc_cstr(&mut kernel, "/bin/newexe");
    let (_, state) = call_bsd(&mut kernel, SYS_EXECVE, &[ok_path, 0x10, 0]);
    assert_err(&state, EFAULT);
    let bad_argv_array = alloc_bytes(&mut kernel, &0x10u64.to_le_bytes());
    let (_, state) = call_bsd(&mut kernel, SYS_EXECVE, &[ok_path, bad_argv_array, 0]);
    assert_err(&state, EFAULT);
    // Total argument+env size above ARG_MAX -> E2BIG.
    let big_string = {
        let addr = map_scratch(&mut kernel, 0x100000);
        let big = vec![b'a'; 600_000];
        write_guest(&mut kernel, addr, &big);
        write_guest(&mut kernel, addr + 600_000, &[0u8]);
        addr
    };
    let big_vec = alloc_bytes(
        &mut kernel,
        &[
            big_string.to_le_bytes(),
            big_string.to_le_bytes(),
            0u64.to_le_bytes(),
        ]
        .concat(),
    );
    let (_, state) = call_bsd(&mut kernel, SYS_EXECVE, &[ok_path, big_vec, 0]);
    assert_err(&state, E2BIG);
    assert_eq!(kernel.exec_path, "/bin/parent");

    // Successful execve of the parent keeps pid/ppid/children/creds.
    let argv = alloc_string_vec(&mut kernel, &["/bin/newexe", "hello"]);
    let env = alloc_string_vec(&mut kernel, &["X=1"]);
    let (_, state) = call_bsd(&mut kernel, SYS_EXECVE, &[ok_path, argv, env]);
    assert_ok(&state, 0);
    assert_eq!(kernel.pid, 1000);
    assert_eq!(kernel.ppid, 1);
    let rec = kernel.current_process().clone();
    assert_eq!(rec.exec_path, "/bin/newexe");
    assert_eq!(rec.process_name, "newexe");
    assert_eq!(rec.argv, vec!["/bin/newexe", "hello"]);
    assert_eq!(rec.env, vec!["X=1"]);
    assert_eq!(rec.pid, 1000);
    assert_eq!(rec.ppid, 1);
    assert_eq!((rec.ruid, rec.euid), (501, 501));
    assert_eq!(kernel.limits[crate::limits::RLIMIT_NOFILE].cur, 256);
    // Children survive exec.
    assert_eq!(
        rec.children.iter().copied().collect::<Vec<_>>(),
        vec![child]
    );
    assert!(kernel.processes.contains(child));
    // Signals: caught reset, ignored preserved, mask preserved, pending cleared.
    assert!(rec.signals.action(SIGUSR1).is_default());
    assert!(rec.signals.action(SIGUSR2).is_ignore());
    assert_eq!(rec.signals.mask, sigmask(SIGINT));
    assert_eq!(rec.signals.pending, 0);
    assert_eq!(rec.signals.process_pending, 0);
    // Threads reset to one main thread; extra Mach thread gone.
    assert_eq!(kernel.threads.len(), 1);
    assert_eq!(kernel.threads.current_tid(), 1);
    assert_eq!(rec.thread_ids.iter().copied().collect::<Vec<_>>(), vec![1]);
    assert!(rec.exec_time_ns.is_some());
    let pending = kernel.take_pending_exec().expect("pending exec");
    assert_eq!(pending.path, "/bin/newexe");
    assert_eq!(pending.argv, vec!["/bin/newexe", "hello"]);
    assert!(pending.replace_current);

    // __mac_execve (380) shares the validation/exec path.
    let mac_path = alloc_cstr(&mut kernel, "/bin/macexe");
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_EXECVE, &[mac_path, 0, 0, 0]);
    assert_ok(&state, 0);
    assert_eq!(kernel.exec_path, "/bin/macexe");
    assert_eq!(kernel.process_name, "macexe");
    assert!(kernel.pending_exec().is_some());
}

// ---------------------------------------------------------------------------
// exit / init / PID 1 / orphan reparenting
// ---------------------------------------------------------------------------

#[test]
fn configure_init_process_sets_pid1_root_state_and_proc_views() {
    let mut kernel = Kernel::new();
    kernel.configure_init_process("/sbin/launchd");
    assert_eq!(kernel.pid, 1);
    assert_eq!(kernel.ppid, 0);
    assert_eq!(kernel.pgid, 1);
    assert_eq!(kernel.sid, 1);
    assert_eq!((kernel.uid, kernel.euid, kernel.svuid), (0, 0, 0));
    assert_eq!((kernel.gid, kernel.egid, kernel.svgid), (0, 0, 0));

    let rec = kernel.current_process().clone();
    assert_eq!(rec.pid, 1);
    assert_eq!(rec.ppid, 0);
    assert_eq!(rec.pgid, 1);
    assert_eq!(rec.sid, 1);
    assert_eq!((rec.ruid, rec.euid, rec.suid), (0, 0, 0));
    assert_eq!((rec.rgid, rec.egid, rec.sgid), (0, 0, 0));
    assert!(rec.groups.is_empty());
    assert_eq!(rec.umask, 0o022);
    assert_eq!(rec.cwd, "/");
    assert_eq!(rec.root, "/");
    assert_eq!(rec.exec_path, "/sbin/launchd");
    assert_eq!(rec.process_name, "launchd");
    assert_eq!(rec.argv, vec!["/sbin/launchd"]);
    assert!(rec.env.is_empty());
    assert!(rec.is_init);
    assert_eq!(rec.state, ProcessState::Runnable);
    assert_eq!(rec.thread_ids.iter().copied().collect::<Vec<_>>(), vec![1]);

    for (number, expected) in [
        (SYS_GETPID, 1u64),
        (SYS_GETPPID, 0),
        (SYS_GETPGRP, 1),
        (SYS_GETUID, 0),
        (SYS_GETEUID, 0),
        (SYS_GETGID, 0),
        (SYS_GETEGID, 0),
        (SYS_ISSETUGID, 0),
    ] {
        let (_, state) = call_bsd(&mut kernel, number, &[]);
        assert!(!state.carry(), "syscall {number} errored: {:?}", state);
        assert_eq!(state.x[0], expected, "syscall {number}");
    }

    // proc_info short bsdinfo for pid 1.
    let buf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            0,
            PROC_PIDT_SHORTBSDINFO as u64,
            0,
            buf,
            64,
        ],
    );
    assert_ok(&state, 64);
    assert_eq!(read_i32_guest(&kernel, buf), 1);
    assert_eq!(read_i32_guest(&kernel, buf + 4), 0);
    assert_eq!(read_i32_guest(&kernel, buf + 8), 1);
    assert_eq!(read_u32_guest(&kernel, buf + 12), SRUN);
    assert_eq!(&read_bytes_guest(&kernel, buf + 16, 8), b"launchd\0");
    assert_eq!(read_u32_guest(&kernel, buf + 32), PROC_FLAG_LP64);
    assert_eq!(read_u32_guest(&kernel, buf + 36), 0);
    assert_eq!(read_u32_guest(&kernel, buf + 52), 0);

    // kern.proc.all includes pid 1 with the right pid/ppid/name.
    let name = alloc_cstr(&mut kernel, "kern.proc.all");
    let len_cell = map_scratch(&mut kernel, 0x1000);
    kernel.memory.write_u64(len_cell, 0x4000);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SYSCTLBYNAME,
        &[name, 13, buf, len_cell, 0, 0],
    );
    assert!(!state.carry(), "sysctl kern.proc.all failed: {:?}", state);
    assert_eq!(read_u64_guest(&kernel, len_cell), 648);
    assert_eq!(read_i32_guest(&kernel, buf + 40), 1);
    assert_eq!(read_i32_guest(&kernel, buf + 560), 0);
    assert_eq!(&read_bytes_guest(&kernel, buf + 243, 8), b"launchd\0");

    // kern.initproc_spawned is writable from pid 1.
    let init_name = alloc_cstr(&mut kernel, "kern.initproc_spawned");
    let val = alloc_bytes(&mut kernel, &1i32.to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SYSCTLBYNAME,
        &[init_name, 21, 0, 0, val, 4],
    );
    assert!(
        !state.carry(),
        "initproc_spawned write from pid1 failed: {:?}",
        state
    );
    assert_eq!(kernel.identity.sysctl.initproc_spawned, 1);

    // PID 1 may signal itself but other processes cannot signal it (below).
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[1, SIGUSR1 as u64, 0]);
    assert_ok(&state, 0);
    assert!(kernel.signals.is_pending(SIGUSR1));
}

#[test]
fn exit_marks_current_zombie_notifies_parent_and_reparents_orphans() {
    // Current process exits with a parent record present.
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/child");
    let mut parent = ProcessRecord::new(1, 0, "/sbin/launchd");
    parent
        .signals
        .set_action(SIGCHLD, SigAction::sanitized(0x6000, 0, 0, 0))
        .unwrap();
    assert!(kernel.install_process(parent));
    let (outcome, _state) = call_bsd(&mut kernel, SYS_EXIT, &[42]);
    assert_eq!(outcome, SyscallOutcome::Exit(42));
    let rec = kernel.processes.get(1000).unwrap().clone();
    assert_eq!(rec.state, ProcessState::Zombie);
    assert_eq!(rec.exit, Some(ExitStatus::Exited(42)));
    assert_eq!(rec.wait_status(), 42 << 8);
    assert!(rec.thread_ids.is_empty());
    let parent = kernel.processes.get(1).unwrap().clone();
    assert!(parent.children.contains(&1000));
    assert!(parent.signals.is_pending(SIGCHLD));
    let info = parent.signals.pending_info[SIGCHLD as usize];
    assert_eq!(info.code, CLD_EXITED);
    assert_eq!(info.pid, 1000);
    assert_eq!(info.status, 42);

    // Init forks a child; child exits; init reaps it with wait4.
    let mut init = Kernel::new();
    init.configure_init_process("/sbin/launchd");
    let _log = MockHost::install(&mut init);
    let child = fork_child(&mut init);
    init.report_child_status(child, ChildEvent::Exited(0))
        .unwrap();
    let buf = map_scratch(&mut init, 0x1000);
    let (_, state) = call_bsd(&mut init, SYS_WAIT4, &[(-1i64) as u64, buf, 0, 0]);
    assert_ok(&state, child as u64);
    assert_eq!(read_i32_guest(&init, buf), 0);

    // Orphan reparenting: grandchild (1002, ppid 1001) is adopted by pid 1
    // when child 1001 dies; a placeholder init record is created lazily.
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/parent");
    let _log = MockHost::install(&mut kernel);
    let child = fork_child(&mut kernel); // 1001
    assert_eq!(child, 1001);
    let mut grand = ProcessRecord::new(1002, 1001, "/bin/grandchild");
    grand.ruid = 501;
    grand.euid = 501;
    grand.suid = 501;
    grand.rgid = 20;
    grand.egid = 20;
    grand.sgid = 20;
    assert!(kernel.install_process(grand));
    assert!(kernel.processes.get(1001).unwrap().children.contains(&1002));
    kernel
        .report_child_status(
            child,
            ChildEvent::Signaled {
                signal: SIGKILL,
                core: false,
            },
        )
        .unwrap();
    let grand = kernel.processes.get(1002).unwrap().clone();
    assert_eq!(grand.ppid, 1);
    let init = kernel.processes.get(1).unwrap().clone();
    assert!(init.is_init);
    assert_eq!(init.exec_path, "/sbin/launchd");
    assert!(init.children.contains(&1002));
    assert_eq!(
        kernel.processes.get(1001).unwrap().state,
        ProcessState::Zombie
    );
    assert_eq!(
        kernel
            .processes
            .get(1000)
            .unwrap()
            .children
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![1001]
    );
    // Reap the dead child; adopted grandchild and init placeholder remain.
    let buf = map_scratch(&mut kernel, 0x1000);
    let (_, state) = call_bsd(&mut kernel, SYS_WAIT4, &[child as u64, buf, 0, 0]);
    assert_ok(&state, child as u64);
    assert!(!kernel.processes.contains(1001));
    assert!(kernel.processes.contains(1002));
    assert!(kernel.processes.contains(1));

    // PID 1 cannot be signalled from another process, even as root.
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/attacker");
    assert!(kernel.install_process(ProcessRecord::new(1, 0, "/sbin/launchd")));
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[1, SIGTERM as u64, 0]);
    assert_err(&state, EPERM);
    kernel.uid = 0;
    kernel.euid = 0;
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[1, SIGTERM as u64, 0]);
    assert_err(&state, EPERM);
    let init = kernel.processes.get(1).unwrap().clone();
    assert_eq!(init.state, ProcessState::Runnable);
    assert_eq!(init.signals.pending, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[4242, SIGTERM as u64, 0]);
    assert_err(&state, ESRCH);
}

// ---------------------------------------------------------------------------
// Credentials, groups, umask, issetugid, priorities
// ---------------------------------------------------------------------------

#[test]
fn setgroups_getgroups_initgroups_and_umask() {
    let mut kernel = Kernel::new(); // uid/euid 501
    let buf = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, buf, &20u32.to_le_bytes());
    let (_, state) = call_bsd(&mut kernel, SYS_SETGROUPS, &[1, buf]);
    assert_err(&state, EPERM);

    let mut root = Kernel::new();
    root.configure_init_process("/sbin/launchd");
    let buf = map_scratch(&mut root, 0x4000);
    let groups = [20u32, 30u32];
    let mut bytes = Vec::new();
    for g in groups {
        bytes.extend_from_slice(&g.to_le_bytes());
    }
    write_guest(&mut root, buf, &bytes);
    let (_, state) = call_bsd(&mut root, SYS_SETGROUPS, &[2, buf]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut root, SYS_GETGROUPS, &[0, 0]);
    assert!(!state.carry());
    assert_eq!(state.x[0], 2);
    let (_, state) = call_bsd(&mut root, SYS_GETGROUPS, &[1, buf]);
    assert_err(&state, EINVAL);
    write_guest(&mut root, buf, &[0xaa; 16]);
    let (_, state) = call_bsd(&mut root, SYS_GETGROUPS, &[2, buf]);
    assert!(!state.carry());
    assert_eq!(state.x[0], 2);
    assert_eq!(read_u32_guest(&root, buf), 20);
    assert_eq!(read_u32_guest(&root, buf + 4), 30);
    let (_, state) = call_bsd(&mut root, SYS_GETGROUPS, &[2, 0]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut root, SYS_SETGROUPS, &[0, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut root, SYS_GETGROUPS, &[0, 0]);
    assert_eq!(state.x[0], 0);
    let many = map_scratch(&mut root, 0x4000);
    write_guest(&mut root, many, &[0u8; 17 * 4]);
    let (_, state) = call_bsd(&mut root, SYS_SETGROUPS, &[17, many]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut root, SYS_SETGROUPS, &[1, 0x10]);
    assert_err(&state, EFAULT);

    // initgroups(243) has the same group-setting behavior.
    write_guest(&mut root, buf, &10u32.to_le_bytes());
    let (_, state) = call_bsd(&mut root, SYS_INITGROUPS, &[1, buf, 0]);
    assert_ok(&state, 0);
    let rec = root.current_process().clone();
    assert_eq!(rec.groups, vec![10]);

    // umask(60) returns the previous mask; only 0777 bits are kept.
    let mut k = Kernel::new();
    let (_, state) = call_bsd(&mut k, SYS_UMASK, &[0o077]);
    assert_ok(&state, 0o022);
    assert_eq!(k.current_process().clone().umask, 0o077);
    let (_, state) = call_bsd(&mut k, SYS_UMASK, &[0o1777]);
    assert_ok(&state, 0o077);
    assert_eq!(k.current_process().clone().umask, 0o777);
    let (_, state) = call_bsd(&mut k, SYS_UMASK, &[0]);
    assert_ok(&state, 0o777);
}

#[test]
fn setuid_family_root_rules_and_issetugid() {
    let mut kernel = Kernel::new(); // 501
    let (_, state) = call_bsd(&mut kernel, SYS_SETUID, &[0]);
    assert_err(&state, EPERM);
    let (_, state) = call_bsd(&mut kernel, SYS_ISSETUGID, &[]);
    assert_eq!(state.x[0], 0);

    // Root may set all three uid values; taints issetugid; then loses root.
    let mut root = Kernel::new();
    root.configure_init_process("/sbin/launchd");
    let (_, state) = call_bsd(&mut root, SYS_SETUID, &[501]);
    assert_ok(&state, 0);
    let rec = root.current_process().clone();
    assert_eq!((rec.ruid, rec.euid, rec.suid), (501, 501, 501));
    assert!(rec.ugid_tainted);
    let (_, state) = call_bsd(&mut root, SYS_ISSETUGID, &[]);
    assert_eq!(state.x[0], 1);
    let (_, state) = call_bsd(&mut root, SYS_SETUID, &[0]);
    assert_err(&state, EPERM);

    // seteuid: root can switch to any id and back via saved uid.
    let mut k = Kernel::new();
    k.configure_init_process("/sbin/launchd");
    let (_, state) = call_bsd(&mut k, SYS_SETEUID, &[501]);
    assert_ok(&state, 0);
    assert_eq!((k.uid, k.euid, k.svuid), (0, 501, 0));
    assert_eq!(k.current_process().clone().suid, 0);
    assert!(k.current_process().clone().ugid_tainted);
    let (_, state) = call_bsd(&mut k, SYS_SETEUID, &[0]);
    assert_ok(&state, 0);
    assert_eq!(k.euid, 0);

    // setgid / setegid / setregid record sync and taint.
    let mut k = Kernel::new();
    k.configure_init_process("/sbin/launchd");
    let (_, state) = call_bsd(&mut k, SYS_SETGID, &[20]);
    assert_ok(&state, 0);
    let rec = k.current_process().clone();
    assert_eq!((rec.rgid, rec.egid, rec.sgid), (20, 20, 20));
    assert!(rec.ugid_tainted);
    let (_, state) = call_bsd(&mut k, SYS_SETEUID, &[501]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut k, SYS_SETEGID, &[21]);
    assert_err(&state, EPERM);
    let mut k = Kernel::new();
    k.configure_init_process("/sbin/launchd");
    let (_, state) = call_bsd(&mut k, SYS_SETEGID, &[21]);
    assert_ok(&state, 0);
    assert_eq!((k.gid, k.egid, k.svgid), (0, 21, 0));
    let (_, state) = call_bsd(&mut k, SYS_SETREGID, &[u32::MAX as u64, 0]);
    assert_ok(&state, 0);
    assert_eq!(k.egid, 0);

    // setreuid preserves/updates saved uid as XNU does.
    let mut k = Kernel::new();
    k.configure_init_process("/sbin/launchd");
    let (_, state) = call_bsd(&mut k, SYS_SETREUID, &[1234, 5678]);
    assert_ok(&state, 0);
    let rec = k.current_process().clone();
    assert_eq!((rec.ruid, rec.euid, rec.suid), (1234, 5678, 5678));
    let (_, state) = call_bsd(&mut k, SYS_GETUID, &[]);
    assert_eq!(state.x[0], 1234);
    let (_, state) = call_bsd(&mut k, SYS_GETEUID, &[]);
    assert_eq!(state.x[0], 5678);
}

#[test]
fn getpriority_setpriority_nice_and_darwin_classes() {
    let mut kernel = Kernel::new(); // 501, nice 0
    let (_, state) = call_bsd(&mut kernel, SYS_GETPRIORITY, &[PRIO_PROCESS as u64, 0]);
    assert!(!state.carry());
    assert_eq!(state.x[0] as i32, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_SETPRIORITY, &[PRIO_PROCESS as u64, 0, 5]);
    assert_ok(&state, 0);
    assert_eq!(kernel.current_process().clone().nice, 5);
    let (_, state) = call_bsd(&mut kernel, SYS_GETPRIORITY, &[PRIO_PROCESS as u64, 0]);
    assert_eq!(state.x[0] as i32, 5);
    // Non-root cannot raise priority (lower nice value).
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SETPRIORITY,
        &[PRIO_PROCESS as u64, 0, (-5i64) as u64],
    );
    assert_err(&state, EACCES);
    assert_eq!(kernel.current_process().clone().nice, 5);
    // Clamping to PRIO_MAX.
    let (_, state) = call_bsd(&mut kernel, SYS_SETPRIORITY, &[PRIO_PROCESS as u64, 0, 99]);
    assert_ok(&state, 0);
    assert_eq!(kernel.current_process().clone().nice, PRIO_MAX);

    // Root can raise priority and negative values round-trip.
    let mut root = Kernel::new();
    root.configure_init_process("/sbin/launchd");
    let (_, state) = call_bsd(
        &mut root,
        SYS_SETPRIORITY,
        &[PRIO_PROCESS as u64, 0, (-7i64) as u64],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut root, SYS_GETPRIORITY, &[PRIO_PROCESS as u64, 0]);
    assert_eq!(state.x[0] as i64 as i32, -7);

    // Validation.
    let (_, state) = call_bsd(&mut root, SYS_SETPRIORITY, &[99, 0, 0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut root, SYS_GETPRIORITY, &[99, 0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut root, SYS_SETPRIORITY, &[PRIO_PROCESS as u64, 4242, 0]);
    assert_err(&state, ESRCH);
    let (_, state) = call_bsd(&mut root, SYS_GETPRIORITY, &[PRIO_PROCESS as u64, 4242]);
    assert_err(&state, ESRCH);
    let (_, state) = call_bsd(
        &mut root,
        SYS_SETPRIORITY,
        &[PRIO_PROCESS as u64, 0x8000_0000, 0],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut root, SYS_GETPRIORITY, &[PRIO_USER as u64, 9999]);
    assert_err(&state, ESRCH);

    // PRIO_PGRP and PRIO_USER affect matching records.
    let (_, state) = call_bsd(&mut root, SYS_SETPRIORITY, &[PRIO_PGRP as u64, 0, 4]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut root, SYS_GETPRIORITY, &[PRIO_PGRP as u64, 0]);
    assert_eq!(state.x[0] as i32, 4);
    let (_, state) = call_bsd(&mut root, SYS_SETPRIORITY, &[PRIO_USER as u64, 0, 3]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut root, SYS_GETPRIORITY, &[PRIO_USER as u64, 0]);
    assert_eq!(state.x[0] as i32, 3);

    // Darwin extension classes.
    let (_, state) = call_bsd(
        &mut root,
        SYS_SETPRIORITY,
        &[PRIO_DARWIN_PROCESS as u64, 0, PRIO_DARWIN_BG as u64],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut root, SYS_GETPRIORITY, &[PRIO_DARWIN_PROCESS as u64, 0]);
    assert_eq!(state.x[0] as i32, PRIO_DARWIN_BG);
    let (_, state) = call_bsd(
        &mut root,
        SYS_SETPRIORITY,
        &[PRIO_DARWIN_PROCESS as u64, 0, 5],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut root, SYS_SETPRIORITY, &[PRIO_DARWIN_ROLE as u64, 0, 3]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut root, SYS_GETPRIORITY, &[PRIO_DARWIN_ROLE as u64, 0]);
    assert_eq!(state.x[0] as i32, 3);
    let (_, state) = call_bsd(&mut root, SYS_SETPRIORITY, &[PRIO_DARWIN_ROLE as u64, 0, 9]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut root,
        SYS_SETPRIORITY,
        &[PRIO_DARWIN_THREAD as u64, 0, 0],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut root,
        SYS_SETPRIORITY,
        &[PRIO_DARWIN_THREAD as u64, 1, 0],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut root,
        SYS_SETPRIORITY,
        &[PRIO_DARWIN_THREAD as u64, 0, 5],
    );
    assert_err(&state, EINVAL);
}

// ---------------------------------------------------------------------------
// proc_info / procargs / sysctl table views / proc_terminate
// ---------------------------------------------------------------------------

fn sysctl_mib_call(
    kernel: &mut Kernel,
    mib: &[i32],
    buf: u64,
    len_cell: u64,
) -> (SyscallOutcome, GuestState) {
    let mib_addr = map_scratch(kernel, 0x4000);
    let mut bytes = Vec::new();
    for v in mib {
        bytes.extend_from_slice(&v.to_le_bytes());
    }
    write_guest(kernel, mib_addr, &bytes);
    call_bsd(
        kernel,
        SYS_SYSCTL,
        &[mib_addr, mib.len() as u64, buf, len_cell, 0, 0],
    )
}

fn sysctl_name_call(
    kernel: &mut Kernel,
    name: &str,
    buf: u64,
    len_cell: u64,
) -> (SyscallOutcome, GuestState) {
    let name_addr = alloc_cstr(kernel, name);
    call_bsd(
        kernel,
        SYS_SYSCTLBYNAME,
        &[name_addr, name.len() as u64, buf, len_cell, 0, 0],
    )
}

#[test]
fn proc_info_table_flavors_listpids_threads_fds_and_extended_id() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/parent");
    let _log = MockHost::install(&mut kernel);
    let child = fork_child(&mut kernel);
    assert_eq!(child, 1001);
    {
        let rec = kernel.processes.get_mut(child).unwrap();
        rec.exec_path = "/bin/child".to_string();
        rec.process_name = "child".to_string();
        rec.argv = vec!["/bin/child".to_string(), "x".to_string(), "y".to_string()];
        rec.env = vec!["K=V".to_string()];
        rec.ruid = 700;
        rec.euid = 701;
        rec.suid = 702;
        rec.rgid = 710;
        rec.egid = 711;
        rec.sgid = 712;
    }
    let buf = map_scratch(&mut kernel, 0x4000);

    // PROC_PIDT_SHORTBSDINFO (13) for the child.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            child as u64,
            PROC_PIDT_SHORTBSDINFO as u64,
            0,
            buf,
            64,
        ],
    );
    assert_ok(&state, 64);
    assert_eq!(read_i32_guest(&kernel, buf), child);
    assert_eq!(read_i32_guest(&kernel, buf + 4), 1000);
    assert_eq!(read_i32_guest(&kernel, buf + 8), 1000); // inherited parent pgid
    assert_eq!(read_u32_guest(&kernel, buf + 12), SRUN);
    assert_eq!(&read_bytes_guest(&kernel, buf + 16, 6), b"child\0");
    assert_eq!(read_u32_guest(&kernel, buf + 32), PROC_FLAG_LP64);
    assert_eq!(read_u32_guest(&kernel, buf + 36), 701);
    assert_eq!(read_u32_guest(&kernel, buf + 40), 711);
    assert_eq!(read_u32_guest(&kernel, buf + 44), 700);
    assert_eq!(read_u32_guest(&kernel, buf + 48), 710);
    assert_eq!(read_u32_guest(&kernel, buf + 52), 702);
    assert_eq!(read_u32_guest(&kernel, buf + 56), 712);

    // PROC_PIDTBSDINFO (3), 136 bytes.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            child as u64,
            PROC_PIDTBSDINFO as u64,
            0,
            buf,
            136,
        ],
    );
    assert_ok(&state, 0);
    let flags = read_u32_guest(&kernel, buf);
    assert_ne!(flags & PROC_FLAG_LP64, 0);
    assert_eq!(read_u32_guest(&kernel, buf + 4), SRUN);
    assert_eq!(read_i32_guest(&kernel, buf + 12), child);
    assert_eq!(read_i32_guest(&kernel, buf + 16), 1000);
    assert_eq!(read_u32_guest(&kernel, buf + 20), 701);
    assert_eq!(read_u32_guest(&kernel, buf + 24), 711);
    assert_eq!(read_u32_guest(&kernel, buf + 28), 700);
    assert_eq!(read_u32_guest(&kernel, buf + 32), 710);
    assert_eq!(read_u32_guest(&kernel, buf + 36), 702);
    assert_eq!(read_u32_guest(&kernel, buf + 40), 712);
    assert_eq!(&read_bytes_guest(&kernel, buf + 48, 6), b"child\0");
    assert_eq!(&read_bytes_guest(&kernel, buf + 64, 6), b"child\0");
    assert_eq!(read_u32_guest(&kernel, buf + 96), 3);
    assert_eq!(read_i32_guest(&kernel, buf + 100), 1000); // inherited pgid
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            child as u64,
            PROC_PIDTBSDINFO as u64,
            0,
            buf,
            135,
        ],
    );
    assert_err(&state, ENOMEM);

    // PROC_PIDTASKALLINFO (2) = bsdinfo(136) + taskinfo(96), 232 bytes.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            child as u64,
            PROC_PIDTASKALLINFO as u64,
            0,
            buf,
            232,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(read_i32_guest(&kernel, buf + 12), child);
    assert_eq!(read_i32_guest(&kernel, buf + 136 + 84), 1); // threadnum
    assert_eq!(read_i32_guest(&kernel, buf + 136 + 88), 1); // numrunning
    assert_eq!(read_i32_guest(&kernel, buf + 136 + 92), 31); // priority
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            child as u64,
            PROC_PIDTASKALLINFO as u64,
            0,
            buf,
            231,
        ],
    );
    assert_err(&state, ENOMEM);

    // PROC_PIDTASKINFO (4) for the child.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            child as u64,
            PROC_PIDTASKINFO as u64,
            0,
            buf,
            96,
        ],
    );
    assert_ok(&state, 96);
    assert_eq!(read_i32_guest(&kernel, buf + 84), 1);
    assert_eq!(read_i32_guest(&kernel, buf + 88), 1);

    // PROC_PIDUNIQIDENTIFIERINFO (17), 56 bytes.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            child as u64,
            PROC_PIDUNIQIDENTIFIERINFO as u64,
            0,
            buf,
            56,
        ],
    );
    assert_ok(&state, 56);
    assert!(read_bytes_guest(&kernel, buf, 16).iter().any(|&b| b != 0));
    assert_eq!(read_u64_guest(&kernel, buf + 16), child as u64);
    assert_eq!(read_u64_guest(&kernel, buf + 24), 1000);
    assert_eq!(read_i32_guest(&kernel, buf + 32), 1);
    assert_eq!(read_i32_guest(&kernel, buf + 36), 1);

    // PROC_PIDPATHINFO (11) for the child.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            child as u64,
            PROC_PIDPATHINFO as u64,
            0,
            buf,
            1024,
        ],
    );
    assert_ok(&state, 11);
    assert_eq!(&read_bytes_guest(&kernel, buf, 11), b"/bin/child\0");

    // PROC_PIDLISTTHREADS (6): u64 tids, returns bytes written.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            child as u64,
            PROC_PIDLISTTHREADS as u64,
            0,
            buf,
            64,
        ],
    );
    assert_ok(&state, 8);
    assert_eq!(read_u64_guest(&kernel, buf), 1);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            child as u64,
            PROC_PIDLISTTHREADS as u64,
            0,
            0,
            64,
        ],
    );
    assert_err(&state, EFAULT);

    // PROC_PIDLISTFDS (1): proc_fdinfo { i32 fd, u32 type } for std fds.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            child as u64,
            PROC_PIDLISTFDS as u64,
            0,
            buf,
            64,
        ],
    );
    assert_ok(&state, 24);
    assert_eq!(read_i32_guest(&kernel, buf), 0);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 1);
    assert_eq!(read_i32_guest(&kernel, buf + 8), 1);
    assert_eq!(read_i32_guest(&kernel, buf + 16), 2);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            child as u64,
            PROC_PIDLISTFDS as u64,
            0,
            0,
            0,
        ],
    );
    assert_ok(&state, (3 + 20) * 8);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            child as u64,
            PROC_PIDLISTFDS as u64,
            0,
            buf,
            16,
        ],
    );
    assert_ok(&state, 16);

    // Missing pid ESRCH; unknown flavor EINVAL and counted.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            999,
            PROC_PIDT_SHORTBSDINFO as u64,
            0,
            buf,
            64,
        ],
    );
    assert_err(&state, ESRCH);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[PROC_INFO_CALL_PIDINFO as u64, child as u64, 7, 0, buf, 64],
    );
    assert_err(&state, EINVAL);
    assert_eq!(
        kernel.unimplemented_syscalls().get("proc_info(flavor=7)"),
        Some(&1)
    );

    // PROC_INFO_CALL_LISTPIDS (1): type in pid arg, typeinfo in flavor.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_LISTPIDS as u64,
            PROC_ALL_PIDS as u64,
            0,
            0,
            buf,
            64,
        ],
    );
    assert_ok(&state, 8);
    assert_eq!(read_i32_guest(&kernel, buf), 1000);
    assert_eq!(read_i32_guest(&kernel, buf + 4), child);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_LISTPIDS as u64,
            PROC_ALL_PIDS as u64,
            0,
            0,
            0,
            0,
        ],
    );
    assert_ok(&state, (2 + 20) * 4);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_LISTPIDS as u64,
            PROC_PPID_ONLY as u64,
            1000,
            0,
            buf,
            64,
        ],
    );
    assert_ok(&state, 4);
    assert_eq!(read_i32_guest(&kernel, buf), child);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_LISTPIDS as u64,
            PROC_UID_ONLY as u64,
            701,
            0,
            buf,
            64,
        ],
    );
    assert_ok(&state, 4);
    assert_eq!(read_i32_guest(&kernel, buf), child);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_LISTPIDS as u64,
            PROC_RUID_ONLY as u64,
            700,
            0,
            buf,
            64,
        ],
    );
    assert_ok(&state, 4);
    assert_eq!(read_i32_guest(&kernel, buf), child);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_LISTPIDS as u64,
            PROC_PGRP_ONLY as u64,
            1000,
            0,
            buf,
            64,
        ],
    );
    assert_ok(&state, 8);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_LISTPIDS as u64,
            PROC_PPID_ONLY as u64,
            1000,
            0,
            buf,
            2,
        ],
    );
    assert_err(&state, ENOMEM);
    // Type 0 stays unsupported and keeps the historical counter name.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[PROC_INFO_CALL_LISTPIDS as u64, 0, 0, 0, buf, 64],
    );
    assert_err(&state, ENOTSUP);
    assert_eq!(
        kernel.unimplemented_syscalls().get("proc_info(callnum=1)"),
        Some(&1)
    );

    // proc_info_extended_id (545).
    let call_ext = |kernel: &mut Kernel, flavor: u64, flags: u64, ext_id: u64| {
        call_bsd(
            kernel,
            SYS_PROC_INFO_EXTENDED_ID,
            &[
                PROC_INFO_CALL_PIDINFO as u64,
                child as u64,
                flavor,
                flags,
                ext_id,
                0,
                buf,
                64,
            ],
        )
    };
    let (_, state) = call_ext(
        &mut kernel,
        PROC_PIDT_SHORTBSDINFO as u64,
        PIF_COMPARE_IDVERSION as u64,
        1,
    );
    assert_ok(&state, 64);
    assert_eq!(read_i32_guest(&kernel, buf), child);
    let (_, state) = call_ext(
        &mut kernel,
        PROC_PIDT_SHORTBSDINFO as u64,
        PIF_COMPARE_IDVERSION as u64,
        2,
    );
    assert_err(&state, ESRCH);
    let (_, state) = call_ext(
        &mut kernel,
        PROC_PIDT_SHORTBSDINFO as u64,
        (PIF_COMPARE_IDVERSION | PIF_COMPARE_UNIQUEID) as u64,
        1,
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_ext(
        &mut kernel,
        PROC_PIDT_SHORTBSDINFO as u64,
        PIF_COMPARE_UNIQUEID as u64,
        child as u64,
    );
    assert_ok(&state, 64);
    let (_, state) = call_ext(
        &mut kernel,
        PROC_PIDT_SHORTBSDINFO as u64,
        PIF_COMPARE_UNIQUEID as u64,
        999,
    );
    assert_err(&state, ESRCH);
}

#[test]
fn sysctl_kern_proc_all_pid_uid_and_procargs2_use_process_table() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/parent");
    let _log = MockHost::install(&mut kernel);
    let child = fork_child(&mut kernel);
    {
        let rec = kernel.processes.get_mut(child).unwrap();
        rec.exec_path = "/bin/child".to_string();
        rec.process_name = "child".to_string();
        rec.argv = vec!["/bin/child".to_string(), "x".to_string(), "y".to_string()];
        rec.env = vec!["K=V".to_string()];
        rec.ruid = 700;
        rec.euid = 701;
    }
    let buf = map_scratch(&mut kernel, 0x4000);
    let len_cell = map_scratch(&mut kernel, 0x1000);

    // kern.proc.all: two kinfo_proc records sorted by pid.
    kernel.memory.write_u64(len_cell, 0x4000);
    let (_, state) = sysctl_name_call(&mut kernel, "kern.proc.all", buf, len_cell);
    assert!(!state.carry(), "kern.proc.all failed: {:?}", state);
    assert_eq!(read_u64_guest(&kernel, len_cell), 2 * 648);
    assert_eq!(read_i32_guest(&kernel, buf + 40), 1000);
    assert_eq!(read_i32_guest(&kernel, buf + 648 + 40), child);
    assert_eq!(read_i32_guest(&kernel, buf + 648 + 560), 1000);
    assert_eq!(read_i32_guest(&kernel, buf + 648 + 564), 1000); // inherited pgid
    assert_eq!(&read_bytes_guest(&kernel, buf + 648 + 243, 6), b"child\0");
    assert_eq!(read_u32_guest(&kernel, buf + 648 + 392), 700); // p_ruid
    assert_eq!(read_u32_guest(&kernel, buf + 648 + 420), 701); // cr_uid (euid)

    // kern.proc.pid.<child>.
    kernel.memory.write_u64(len_cell, 0x4000);
    let (_, state) = sysctl_name_call(
        &mut kernel,
        &format!("kern.proc.pid.{child}"),
        buf,
        len_cell,
    );
    assert!(!state.carry(), "kern.proc.pid failed: {:?}", state);
    assert_eq!(read_u64_guest(&kernel, len_cell), 648);
    assert_eq!(read_i32_guest(&kernel, buf + 40), child);
    assert_eq!(read_i32_guest(&kernel, buf + 560), 1000);
    kernel.memory.write_u64(len_cell, 0x4000);
    let (_, state) = sysctl_name_call(&mut kernel, "kern.proc.pid.999", buf, len_cell);
    assert_err(&state, ENOENT);

    // kern.proc.uid / kern.proc.ruid filters.
    kernel.memory.write_u64(len_cell, 0x4000);
    let (_, state) = sysctl_name_call(&mut kernel, "kern.proc.uid.701", buf, len_cell);
    assert!(!state.carry());
    assert_eq!(read_u64_guest(&kernel, len_cell), 648);
    assert_eq!(read_i32_guest(&kernel, buf + 40), child);
    kernel.memory.write_u64(len_cell, 0x4000);
    let (_, state) = sysctl_name_call(&mut kernel, "kern.proc.ruid.700", buf, len_cell);
    assert!(!state.carry());
    assert_eq!(read_u64_guest(&kernel, len_cell), 648);
    assert_eq!(read_i32_guest(&kernel, buf + 40), child);
    kernel.memory.write_u64(len_cell, 0x4000);
    let (_, state) = sysctl_name_call(&mut kernel, "kern.proc.uid.999", buf, len_cell);
    assert!(!state.carry());
    assert_eq!(read_u64_guest(&kernel, len_cell), 0);

    // kern.proc.pathname.<pid>.
    kernel.memory.write_u64(len_cell, 0x4000);
    let (_, state) = sysctl_name_call(
        &mut kernel,
        &format!("kern.proc.pathname.{child}"),
        buf,
        len_cell,
    );
    assert!(!state.carry());
    assert_eq!(&read_bytes_guest(&kernel, buf, 11), b"/bin/child\0");

    // kern.procargs2 for an explicit pid uses that record's argv/env.
    kernel.memory.write_u64(len_cell, 0x4000);
    let (_, state) = sysctl_mib_call(&mut kernel, &[CTL_KERN, 49, child], buf, len_cell);
    assert!(!state.carry(), "kern.procargs2 failed: {:?}", state);
    let len = read_u64_guest(&kernel, len_cell) as usize;
    let payload = read_bytes_guest(&kernel, buf, len);
    assert_eq!(i32::from_le_bytes(payload[0..4].try_into().unwrap()), 3);
    let rest = &payload[4..];
    let path_end = rest.iter().position(|&b| b == 0).unwrap();
    assert_eq!(&rest[..path_end], b"/bin/child");
    // argv strings and env strings appear in order after alignment padding.
    let tail = &rest[path_end + 1..];
    let needle = b"/bin/child\0x\0y\0K=V\0";
    assert!(
        tail.windows(needle.len()).any(|w| w == needle),
        "missing argv/env in {tail:?}"
    );
    assert_eq!(*payload.last().unwrap(), 0);
    // Foreign pid is ENOENT.
    kernel.memory.write_u64(len_cell, 0x4000);
    let (_, state) = sysctl_mib_call(&mut kernel, &[CTL_KERN, 49, 999], buf, len_cell);
    assert_err(&state, ENOENT);
}

#[test]
fn proc_terminate_sends_sigterm_to_child_and_validates() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/parent");
    set_caught_sig(&mut kernel, SIGCHLD, 0x6000, 0);
    let _log = MockHost::install(&mut kernel);
    let child = fork_child(&mut kernel);

    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[PROC_INFO_CALL_TERMINATE as u64, child as u64, 0, 0, 0, 0],
    );
    assert_ok(&state, SIGTERM as u64);
    let rec = kernel.process_record(child).unwrap().clone();
    assert_eq!(rec.state, ProcessState::Zombie);
    assert_eq!(
        rec.exit,
        Some(ExitStatus::Signaled {
            signal: SIGTERM,
            core: false
        })
    );
    // Parent got SIGCHLD CLD_KILLED.
    assert!(kernel.signals.is_pending(SIGCHLD));
    let info = kernel.signals.pending_info[SIGCHLD as usize];
    assert_eq!(info.code, CLD_KILLED);
    assert_eq!(info.status, SIGTERM as i32);
    // Wait reaps it.
    let buf = map_scratch(&mut kernel, 0x1000);
    let (_, state) = call_bsd(&mut kernel, SYS_WAIT4, &[child as u64, buf, 0, 0]);
    assert_ok(&state, child as u64);
    assert_eq!(wait_status::term_sig(read_i32_guest(&kernel, buf)), SIGTERM);

    // Validation: self EPERM, non-positive EINVAL, missing ESRCH.
    let self_pid = kernel.pid as u64;
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[PROC_INFO_CALL_TERMINATE as u64, self_pid, 0, 0, 0, 0],
    );
    assert_err(&state, EPERM);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[PROC_INFO_CALL_TERMINATE as u64, 0, 0, 0, 0, 0],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[PROC_INFO_CALL_TERMINATE as u64, 4242, 0, 0, 0, 0],
    );
    assert_err(&state, ESRCH);
}

#[test]
fn posix_spawn_setexec_applies_port_and_file_actions() {
    let root = std::env::temp_dir().join(format!(
        "macsandbox-setexec-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::write(root.join("bin/echo"), b"").unwrap();
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/sbin/parent");
    kernel.ports.set_node_id(1000);
    kernel.attach_vfs(Vfs::new(root.clone()));
    let log = MockHost::install(&mut kernel);
    let extra_fd = kernel
        .vfs
        .as_mut()
        .unwrap()
        .open("/dev/null", 0)
        .expect("open /dev/null");
    assert_eq!(extra_fd, 3);
    let port = kernel.ports.allocate_send_right(PortKind::Generic);
    let gid = kernel.ports.object_gid(port).unwrap();

    let path = alloc_cstr(&mut kernel, "/bin/echo");
    let argv = alloc_string_vec(&mut kernel, &["/bin/echo"]);
    let env = alloc_string_vec(&mut kernel, &[]);
    let attr = build_attr_full(
        &mut kernel,
        POSIX_SPAWN_SETEXEC,
        0,
        0,
        0,
        [0; 4],
        0,
        0,
    );

    // File action: close the extra descriptor.
    let close_action = action_blob(1, extra_fd, &[]);
    let (fa_ptr, fa_size) = build_file_actions(&mut kernel, 1, &[close_action]);

    // Port action: PSPA_SPECIAL sets special port 4 (bootstrap) to `port`.
    let mut pa = vec![0u8; SPAWN_PORT_ACTIONS_HEADER_SIZE + SPAWN_PORT_ACTION_SIZE];
    put_i32(&mut pa, 0, 1);
    put_i32(&mut pa, 4, 1);
    let act = SPAWN_PORT_ACTIONS_HEADER_SIZE;
    put_i32(&mut pa, act, 0); // PSPA_SPECIAL
    put_u32(&mut pa, act + 8, port);
    put_i32(&mut pa, act + 20, 4); // TASK_BOOTSTRAP_PORT
    let pa_ptr = alloc_bytes(&mut kernel, &pa);

    let desc = build_desc_full(
        &mut kernel,
        SPAWN_ATTR_PREFIX_SIZE as u64,
        attr,
        fa_size as u64,
        fa_ptr,
        pa.len() as u64,
        pa_ptr,
        0,
        0,
        0,
        0,
    );
    let (outcome, state) = spawn_call(&mut kernel, 0, path, desc, argv, env);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_ok(&state, 0);

    {
        let log = log.lock().unwrap();
        assert!(log.spawns.is_empty(), "SETEXEC must not spawn a child");
        assert_eq!(log.execs.len(), 1);
        assert!(log.execs[0].replace_current);
    }
    assert!(kernel.pending_exec().is_some());
    assert_eq!(kernel.task_bootstrap_gid(), Some(gid));
    assert!(!kernel.vfs.as_ref().unwrap().is_open(extra_fd));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn effective_uid_zero_grants_setgid_privilege() {
    // STUB(windowserver): WindowServer drops euid/egid to its service uid,
    // restores euid 0 (saved uid), then switches egid. Group credential
    // changes must be authorized by effective uid 0, not effective gid.
    let mut k = Kernel::new();
    k.configure_init_process("/sbin/launchd");
    let (_, state) = call_bsd(&mut k, SYS_SETEGID, &[88]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut k, SYS_SETEUID, &[88]);
    assert_ok(&state, 0);
    assert_eq!((k.uid, k.euid, k.svuid), (0, 88, 0));
    assert_eq!((k.gid, k.egid, k.svgid), (0, 88, 0));
    let (_, state) = call_bsd(&mut k, SYS_SETEUID, &[0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut k, SYS_SETEGID, &[80]);
    assert_ok(&state, 0);
    assert_eq!(k.egid, 80);
    // setregid(127) with a fresh real gid also needs effective uid 0.
    let (_, state) = call_bsd(&mut k, SYS_SETREGID, &[20, 21]);
    assert_ok(&state, 0);
    assert_eq!((k.gid, k.egid, k.svgid), (20, 21, 21));
    // Once euid is non-root again, an unrelated gid is denied.
    let (_, state) = call_bsd(&mut k, SYS_SETEUID, &[88]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut k, SYS_SETEGID, &[1234]);
    assert_err(&state, EPERM);
}
