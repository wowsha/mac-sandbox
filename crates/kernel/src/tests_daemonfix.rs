//! Regression tests for daemon startup fixes: `EVFILT_PROC` pid resolution,
//! fork child ABI, file-backed `MAP_SHARED`, the `mach_port_get_attributes`
//! kobject MIG call, and modern bootstrap XPC routines.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::Vfs;
use macsandbox_vfs::abi as vabi;

use crate::abi::*;
use crate::bootstrap::{BOOTSTRAP_SUCCESS, BOOTSTRAP_UNKNOWN_SERVICE};
use crate::configd::{
    CONFIGD_MIG_CREATE_SESSION, CONFIGD_SESSION_SYNTHETIC_GID, CONFIGD_SYNTHETIC_GID,
};
use crate::mach_bridge::{
    BootstrapOp, BootstrapRequest, BootstrapResponse, BridgeEvent, MachBridge, OutgoingMessage,
    PortGid,
};
use crate::ports::{PortKind, TASK_SELF_PORT};
use crate::process::*;
use crate::sync::kqueue::KeventQos;
use crate::xpc_wire::{
    self, XPC_REPLY_MSGH_ID, XPC_ROUTINE_BOOTSTRAP_CHECKIN, XPC_ROUTINE_DOMAIN_LOOKUP,
    XPC_ROUTINE_EVENT_STREAM, XPC_ROUTINE_EVENT_STREAM_SUBSCRIBE, XpcValue,
};
use crate::*;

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
    assert!(!state.carry(), "expected carry clear, got {state:?}");
    assert_eq!(state.x[0], expected_x0, "unexpected x0: {state:?}");
    assert_eq!(state.x[1], 0, "x1 must be zero on success: {state:?}");
}

fn assert_err(state: &GuestState, expected_errno: u64) {
    assert!(
        state.carry(),
        "expected carry set for errno {expected_errno}: {state:?}"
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

fn write_u32_guest(kernel: &mut Kernel, addr: u64, value: u32) {
    write_guest(kernel, addr, &value.to_le_bytes());
}

fn read_u32_guest(kernel: &Kernel, addr: u64) -> u32 {
    kernel.memory.read_u32(addr).expect("mapped u32")
}

fn read_bytes_guest(kernel: &Kernel, addr: u64, len: usize) -> Vec<u8> {
    kernel
        .memory
        .read_bytes(addr, len)
        .expect("mapped bytes")
        .to_vec()
}

// ---------------------------------------------------------------------------
// EVFILT_PROC (diskarbitrationd's libdispatch parent-process kevent)
// ---------------------------------------------------------------------------

#[test]
fn evfilt_proc_accepts_self_parent_and_known_process_pid() {
    let mut kernel = Kernel::new();
    // Parent pid 4242 is synthetic: not materialized in the process table.
    kernel.set_process(1000, 4242, "/usr/libexec/daemonfix-testd");
    assert!(!kernel.processes.contains(4242));
    kernel
        .processes
        .insert_record(ProcessRecord::new(2000, 1, "/bin/other"));

    let (_, kq_state) = call_bsd(&mut kernel, SYS_KQUEUE, &[]);
    assert!(!kq_state.carry(), "kqueue failed: {:?}", kq_state.x[0]);
    let kq = kq_state.x[0];
    let change = map_scratch(&mut kernel, 0x1000);

    let add_proc = |kernel: &mut Kernel, ident: u64| -> GuestState {
        let kev = KeventQos {
            ident,
            filter: EVFILT_PROC,
            flags: EV_ADD,
            fflags: NOTE_EXIT,
            ..Default::default()
        };
        write_guest(kernel, change, &kev.encode_kevent());
        call_bsd(kernel, SYS_KEVENT, &[kq, change, 1, 0, 0, 0]).1
    };

    assert_ok(&add_proc(&mut kernel, 1000), 0); // self
    assert_ok(&add_proc(&mut kernel, 4242), 0); // synthetic ppid
    assert_ok(&add_proc(&mut kernel, 2000), 0); // known process-table record
    assert_err(&add_proc(&mut kernel, 9999), ESRCH); // unknown pid
}

// ---------------------------------------------------------------------------
// fork child ABI (libsystem_kernel __fork wrapper / getpid cache)
// ---------------------------------------------------------------------------

struct RecordingHost {
    spawns: Arc<Mutex<Vec<SpawnRequest>>>,
}

impl ProcessHost for RecordingHost {
    fn spawn_child(
        &mut self,
        _kernel: &mut Kernel,
        request: SpawnRequest,
    ) -> Result<SpawnResult, u64> {
        self.spawns.lock().unwrap().push(request);
        Ok(SpawnResult {
            handle: Some(1),
            suspended: false,
        })
    }

    fn published_processes(&self) -> Vec<ProcessRecord> {
        Vec::new()
    }
}

#[test]
fn fork_child_resumes_with_pid_in_x0_and_flag_in_x1() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/parent");
    let spawns = Arc::new(Mutex::new(Vec::new()));
    kernel.set_process_host(Box::new(RecordingHost {
        spawns: Arc::clone(&spawns),
    }));

    let mut state = GuestState {
        pc: 0x1_0000_1234,
        sp: 0x0001_6fdf_f000,
        ..Default::default()
    };
    state.x[16] = SYS_FORK as u64;
    let outcome = kernel.handle_syscall(&mut state);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(!state.carry());
    assert_eq!(state.x[0], 1001, "parent observes child pid");

    let spawns = spawns.lock().unwrap();
    assert_eq!(spawns.len(), 1);
    let child = spawns[0]
        .fork_state
        .as_ref()
        .expect("fork captures child CPU state");
    assert_eq!(child.x[0], 1001, "child x0 carries its pid");
    assert_eq!(child.x[1], 1, "child x1 marks the child path");
    assert_eq!(child.pc, 0x1_0000_1234);
    assert!(!child.carry());
}

// ---------------------------------------------------------------------------
// File-backed MAP_SHARED snapshot mapping (notifyd shm cache)
// ---------------------------------------------------------------------------

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempVfs(PathBuf);

impl TempVfs {
    fn new() -> Self {
        let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-daemonfix-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create temp root");
        Self(root)
    }
}

impl Drop for TempVfs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn file_backed_map_shared_returns_snapshot_mapping() {
    let tree = TempVfs::new();
    let mut kernel = Kernel::with_vfs(Vfs::new(tree.0.clone()));
    let name = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, name, b"/daemonfix-shm\0");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SHM_OPEN,
        &[name, (vabi::O_RDWR | vabi::O_CREAT) as u64, 0o600],
    );
    assert_ok(&state, 3);
    let fd = 3u64;
    let (_, state) = call_bsd(&mut kernel, SYS_FTRUNCATE, &[fd, 0x4000]);
    assert_ok(&state, 0);

    let pattern: Vec<u8> = (0..0x4000u32).map(|i| (i % 251) as u8).collect();
    let src = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, src, &pattern);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[fd, src, 0x4000]);
    assert_ok(&state, 0x4000);

    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0x4000, 3, MAP_SHARED, fd, 0],
    );
    assert!(!state.carry(), "MAP_SHARED failed: {}", state.x[0]);
    let mapping = state.x[0];
    assert_eq!(
        read_bytes_guest(&kernel, mapping, 0x4000),
        pattern,
        "snapshot mapping must contain the backing bytes"
    );
    // The mapping is writable like a private snapshot (no writeback required).
    write_guest(&mut kernel, mapping, b"daemonfix");
    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[mapping, 0x4000]);
    assert_ok(&state, 0);
}

// ---------------------------------------------------------------------------
// Kobject MIG: mach_port_get_attributes (3218) (WatchdogClient activate)
// ---------------------------------------------------------------------------

fn call_mach(kernel: &mut Kernel, trap: u32, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = (-(trap as i64)) as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    assert_eq!(kernel.handle_syscall(&mut state), SyscallOutcome::Continue);
    state
}

fn send_kobject(
    kernel: &mut Kernel,
    buf: u64,
    remote: u32,
    msg_id: i32,
    send_size: u32,
    rcv_size: u64,
) -> GuestState {
    let bits = MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8);
    let x2 = ((send_size as u64) << 32) | u64::from(bits);
    let x3 = u64::from(remote);
    let x4 = (msg_id as u32 as u64) << 32;
    call_mach(
        kernel,
        MACH_MSG2_TRAP,
        &[
            buf,
            MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL,
            x2,
            x3,
            x4,
            0,
            rcv_size,
            0,
        ],
    )
}

#[test]
fn mach_port_get_attributes_reports_receive_qlimit() {
    let mut kernel = Kernel::new();
    let port = kernel.ports.allocate_receive(PortKind::Generic);
    assert!(kernel.ports.set_qlimit(port, 7));
    let buf = map_scratch(&mut kernel, 0x1000);
    let info = buf;
    let count = buf + 8;

    write_u32_guest(&mut kernel, count, 1);
    let state = call_mach(
        &mut kernel,
        MACH_PORT_GET_ATTRIBUTES,
        &[TASK_SELF_PORT as u64, u64::from(port), 1, info, count],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, info), 7);
    assert_eq!(read_u32_guest(&kernel, count), 1);

    // `MACH_PORT_LIMITS_INFO` requires at least one output word.
    write_u32_guest(&mut kernel, count, 0);
    let state = call_mach(
        &mut kernel,
        MACH_PORT_GET_ATTRIBUTES,
        &[TASK_SELF_PORT as u64, u64::from(port), 1, info, count],
    );
    assert_eq!(state.x[0], KERN_FAILURE);

    // Unsupported flavors are rejected.
    write_u32_guest(&mut kernel, count, 1);
    let state = call_mach(
        &mut kernel,
        MACH_PORT_GET_ATTRIBUTES,
        &[TASK_SELF_PORT as u64, u64::from(port), 99, info, count],
    );
    assert_eq!(state.x[0], KERN_INVALID_ARGUMENT);

    // Null/dead names succeed with a zero output count, matching XNU.
    write_u32_guest(&mut kernel, count, 1);
    let state = call_mach(
        &mut kernel,
        MACH_PORT_GET_ATTRIBUTES,
        &[TASK_SELF_PORT as u64, u64::from(MACH_PORT_NULL), 1, info, count],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, count), 0);

    // A send-only right has no receive queue limit.
    let send_port = kernel.ports.allocate_send_right(PortKind::Generic);
    write_u32_guest(&mut kernel, count, 1);
    let state = call_mach(
        &mut kernel,
        MACH_PORT_GET_ATTRIBUTES,
        &[TASK_SELF_PORT as u64, u64::from(send_port), 1, info, count],
    );
    assert_eq!(state.x[0], KERN_INVALID_RIGHT);
    assert_eq!(kernel.unimplemented_total(), 0);
}

#[test]
fn mach_port_set_attributes_accepts_limits_for_receive_right() {
    let mut kernel = Kernel::new();
    let port = kernel.ports.allocate_receive(PortKind::Generic);
    let buf = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, buf, &[0u8; 64]);
    // Request body after the 24-byte header: NDR(8), name(4), flavor(4),
    // count(4), inline info array(4).
    write_guest(&mut kernel, buf + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
    write_u32_guest(&mut kernel, buf + 32, port);
    write_u32_guest(&mut kernel, buf + 36, 1); // MACH_PORT_LIMITS_INFO
    write_u32_guest(&mut kernel, buf + 40, 1);
    write_u32_guest(&mut kernel, buf + 44, 1); // mpl_qlimit
    let state = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3218, 48, 44);
    assert_eq!(state.x[0], KERN_SUCCESS);

    // `mach_port_set_attributes` has no out args: a simple 36-byte reply.
    assert_eq!(read_u32_guest(&kernel, buf), 0x12);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 36);
    assert_eq!(read_u32_guest(&kernel, buf + 20), 3318);
    assert_eq!(&read_bytes_guest(&kernel, buf + 24, 8), &[0, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(read_u32_guest(&kernel, buf + 32), 0, "RetCode");
    assert_eq!(kernel.unimplemented_total(), 0);

    // Unsupported flavor returns RetCode KERN_INVALID_ARGUMENT.
    write_guest(&mut kernel, buf, &[0u8; 64]);
    write_guest(&mut kernel, buf + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
    write_u32_guest(&mut kernel, buf + 32, port);
    write_u32_guest(&mut kernel, buf + 36, 99);
    write_u32_guest(&mut kernel, buf + 40, 1);
    let state = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3218, 48, 44);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 36);
    assert_eq!(read_u32_guest(&kernel, buf + 32), KERN_INVALID_ARGUMENT as u32);
}


#[test]
fn mach_port_get_context_mig_3228_returns_receive_context_and_validates_rights() {
    let mut kernel = Kernel::new();
    kernel.ports.set_node_id(1000);
    let buf = map_scratch(&mut kernel, 0x400);
    let context = 0x1122_3344_5566_7788u64;
    let port = kernel.ports.construct_port(0, 0, context);
    write_guest(&mut kernel, buf, &[0u8; 64]);
    write_guest(&mut kernel, buf + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
    write_u32_guest(&mut kernel, buf + 32, port);
    let state = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3228, 36, 44);
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, buf), 0x12);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 44);
    assert_eq!(read_u32_guest(&kernel, buf + 20), 3328);
    assert_eq!(read_u32_guest(&kernel, buf + 32), KERN_SUCCESS as u32);
    let got = u64::from_le_bytes(read_bytes_guest(&kernel, buf + 36, 8).try_into().unwrap());
    assert_eq!(got, context);

    // A non-strict guard stores the guard as the readable context; a
    // strictly guarded port reports an empty context (XNU semantics).
    let guarded = kernel.ports.construct_port(
        crate::abi::MPO_CONTEXT_AS_GUARD,
        0,
        0xdead_beef_cafe_babe,
    );
    write_guest(&mut kernel, buf, &[0u8; 64]);
    write_guest(&mut kernel, buf + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
    write_u32_guest(&mut kernel, buf + 32, guarded);
    let state = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3228, 36, 44);
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, buf + 32), KERN_SUCCESS as u32);
    assert_eq!(
        u64::from_le_bytes(read_bytes_guest(&kernel, buf + 36, 8).try_into().unwrap()),
        0xdead_beef_cafe_babe
    );
    let strict = kernel.ports.construct_port(
        crate::abi::MPO_CONTEXT_AS_GUARD | crate::abi::MPO_STRICT,
        0,
        0xfeed_face_1234_5678,
    );
    write_guest(&mut kernel, buf, &[0u8; 64]);
    write_guest(&mut kernel, buf + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
    write_u32_guest(&mut kernel, buf + 32, strict);
    let state = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3228, 36, 44);
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, buf + 32), KERN_SUCCESS as u32);
    assert_eq!(read_bytes_guest(&kernel, buf + 36, 8), [0u8; 8]);

    // A receive right with default context reports zero.
    let plain = kernel.ports.allocate_receive(PortKind::Generic);
    write_guest(&mut kernel, buf, &[0u8; 64]);
    write_guest(&mut kernel, buf + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
    write_u32_guest(&mut kernel, buf + 32, plain);
    let state = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3228, 36, 44);
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 44);
    assert_eq!(read_u32_guest(&kernel, buf + 32), KERN_SUCCESS as u32);
    assert_eq!(read_bytes_guest(&kernel, buf + 36, 8), [0u8; 8]);

    // Null/dead names and send-only rights are invalid rights.
    for bad in [MACH_PORT_NULL, MACH_PORT_DEAD, kernel.ports.allocate_send_right(PortKind::Generic)] {
        write_guest(&mut kernel, buf, &[0u8; 64]);
        write_guest(&mut kernel, buf + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
        write_u32_guest(&mut kernel, buf + 32, bad);
        let state = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3228, 36, 44);
        assert_eq!(state.x[0], MACH_MSG_SUCCESS);
        assert_eq!(read_u32_guest(&kernel, buf + 4), 36);
        assert_eq!(read_u32_guest(&kernel, buf + 20), 3328);
        assert_eq!(read_u32_guest(&kernel, buf + 32), KERN_INVALID_RIGHT as u32);
    }

    // Unknown names are KERN_INVALID_NAME.
    write_guest(&mut kernel, buf, &[0u8; 64]);
    write_guest(&mut kernel, buf + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
    write_u32_guest(&mut kernel, buf + 32, 0x00ff_00ff);
    let state = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3228, 36, 44);
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 36);
    assert_eq!(read_u32_guest(&kernel, buf + 32), KERN_INVALID_NAME as u32);

    // The remote port must name the caller's task space.
    write_guest(&mut kernel, buf, &[0u8; 64]);
    write_guest(&mut kernel, buf + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
    write_u32_guest(&mut kernel, buf + 32, port);
    let state = send_kobject(&mut kernel, buf, HOST_SELF_PORT, 3228, 36, 44);
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 36);
    assert_eq!(read_u32_guest(&kernel, buf + 32), KERN_INVALID_ARGUMENT as u32);
    assert_eq!(kernel.unimplemented_total(), 0);
}

#[test]
fn kobject_mach_port_context_get_and_set_replies() {
    let mut kernel = Kernel::new();
    let port = kernel.ports.allocate_receive(PortKind::Generic);
    let buf = map_scratch(&mut kernel, 0x1000);

    // mach_port_get_context (3228): header (24), NDR (8), name (4).
    write_guest(&mut kernel, buf, &[0u8; 64]);
    write_guest(&mut kernel, buf + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
    write_u32_guest(&mut kernel, buf + 32, port);
    let state = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3228, 36, 52);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, buf), 0x12);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 44);
    assert_eq!(read_u32_guest(&kernel, buf + 20), 3328);
    assert_eq!(
        &read_bytes_guest(&kernel, buf + 24, 8),
        &[0, 0, 0, 0, 1, 0, 0, 0]
    );
    assert_eq!(read_u32_guest(&kernel, buf + 32), 0, "RetCode");
    assert_eq!(
        &read_bytes_guest(&kernel, buf + 36, 8),
        &[0u8; 8],
        "synthetic port context"
    );
    assert_eq!(kernel.unimplemented_total(), 0);

    // Unknown/zero port names fail cleanly with KERN_INVALID_NAME.
    write_guest(&mut kernel, buf, &[0u8; 64]);
    write_guest(&mut kernel, buf + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
    write_u32_guest(&mut kernel, buf + 32, 0xdead);
    let state = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3228, 36, 52);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(
        read_u32_guest(&kernel, buf + 32),
        KERN_INVALID_NAME as u32
    );

    // mach_port_set_context (3229): header(24), NDR(8), name(4), context(8).
    write_guest(&mut kernel, buf, &[0u8; 64]);
    write_guest(&mut kernel, buf + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
    write_u32_guest(&mut kernel, buf + 32, port);
    write_guest(&mut kernel, buf + 36, &0x1234_5678u64.to_le_bytes());
    let state = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3229, 44, 52);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 36);
    assert_eq!(read_u32_guest(&kernel, buf + 20), 3329);
    assert_eq!(read_u32_guest(&kernel, buf + 32), 0);
    assert_eq!(
        kernel.ports.receive_context(port),
        Ok(0x1234_5678u64),
        "set_context must persist the receive right's context"
    );
}

// ---------------------------------------------------------------------------
// fork port namespace snapshot (cached Mach port names survive fork)
// ---------------------------------------------------------------------------

#[test]
fn fork_port_snapshot_preserves_names_gids_special_and_stash_ports() {
    let mut parent = Kernel::new();
    parent.ports.set_node_id(7);
    parent.mach_node_id = 7;
    let bootstrap = parent.install_standalone_bootstrap_ports();
    let bootstrap_gid = parent.ports.object_gid(bootstrap).expect("bootstrap gid");
    let receive = parent.ports.allocate_receive(PortKind::Generic);
    let receive_gid = parent.ports.object_gid(receive).expect("receive gid");
    let send = parent.ports.allocate_send_right(PortKind::Generic);
    let send_gid = parent.ports.object_gid(send).expect("send gid");
    let set = parent.ports.allocate_port_set();
    let set_gid = parent.ports.object_gid(set).expect("port set gid");
    let state = parent.export_fork_port_state();
    assert!(!state.is_empty());

    let mut child = Kernel::new();
    assert!(child.import_fork_port_state(&state));
    // The worker attaches its own bridge after restoring the snapshot.
    child.ports.set_node_id(8);
    child.mach_node_id = 8;
    assert_eq!(child.registered_ports[0], bootstrap);
    assert_eq!(child.special_ports.get(&4), Some(&bootstrap));
    assert_eq!(child.task_bootstrap_gid(), Some(bootstrap_gid));
    assert_eq!(child.ports.object_gid(receive), Some(receive_gid));
    assert_eq!(child.ports.object_gid(send), Some(send_gid));
    assert_eq!(child.ports.object_gid(set), Some(set_gid));
    assert_eq!(
        child.ports.port_type(send),
        Ok(MACH_PORT_TYPE_SEND),
        "send-right counts survive the snapshot"
    );
    // Rights decremented in the child must remain valid under the preserved
    // local names (libxpc's atfork handlers release cached ports this way).
    assert_eq!(
        child.ports.mod_refs(send, MACH_PORT_RIGHT_SEND, 1),
        KERN_SUCCESS
    );

    // New child-owned objects use the child node id while inherited objects
    // retain the parent gids used for cross-worker routing.
    let child_port = child.ports.allocate_receive(PortKind::Generic);
    let child_gid = child.ports.object_gid(child_port).expect("child gid");
    assert_eq!(child_gid >> 32, 8);
    assert_eq!(bootstrap_gid >> 32, 7);

    // Malformed snapshots are rejected without disturbing the child table.
    let before = child.ports.object_gid(child_port);
    assert!(!child.import_fork_port_state(b"junk"));
    assert_eq!(child.ports.object_gid(child_port), before);
}

// ---------------------------------------------------------------------------
// Bootstrap XPC routines: check-in, domain lookup, event stream
// ---------------------------------------------------------------------------

fn set_header(buf: &mut [u8], bits: u32, size: u32, remote: u32, local: u32, id: i32) {
    buf[0..4].copy_from_slice(&bits.to_le_bytes());
    buf[4..8].copy_from_slice(&size.to_le_bytes());
    buf[8..12].copy_from_slice(&remote.to_le_bytes());
    buf[12..16].copy_from_slice(&local.to_le_bytes());
    buf[16..20].copy_from_slice(&0u32.to_le_bytes());
    buf[20..24].copy_from_slice(&id.to_le_bytes());
}

fn trailer_options(elements: u32) -> u64 {
    (u64::from(elements) & 0xf) << 24
}

fn dict(entries: Vec<(&str, XpcValue)>) -> XpcValue {
    XpcValue::Dictionary(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

struct SentReply {
    ports: Vec<xpc_wire::XpcInlinePort>,
    value: XpcValue,
}

struct LocalBridge {
    node: u64,
    services: Arc<Mutex<HashMap<String, (u64, i32)>>>,
}

impl MachBridge for LocalBridge {
    fn node_id(&self) -> u64 {
        self.node
    }

    fn send_message(&mut self, _message: OutgoingMessage) -> Result<(), u64> {
        Ok(())
    }

    fn bootstrap_call(&mut self, request: BootstrapRequest) -> BootstrapResponse {
        let mut services = self.services.lock().unwrap();
        match request.op {
            BootstrapOp::Register | BootstrapOp::CheckIn | BootstrapOp::CheckIn2 => {
                services.insert(request.name, (request.gid, request.caller_pid));
                BootstrapResponse {
                    status: BOOTSTRAP_SUCCESS,
                    gid: request.gid,
                    pid: request.caller_pid,
                }
            }
            BootstrapOp::Unregister => BootstrapResponse {
                status: if services.remove(&request.name).is_some() {
                    BOOTSTRAP_SUCCESS
                } else {
                    BOOTSTRAP_UNKNOWN_SERVICE
                },
                ..Default::default()
            },
            BootstrapOp::LookUp | BootstrapOp::LookUp2 | BootstrapOp::GetPpid => {
                match services.get(&request.name).copied() {
                    Some((gid, pid)) => BootstrapResponse {
                        status: BOOTSTRAP_SUCCESS,
                        gid,
                        pid,
                    },
                    None => BootstrapResponse {
                        status: BOOTSTRAP_UNKNOWN_SERVICE,
                        ..Default::default()
                    },
                }
            }
        }
    }

    fn poll_events(&mut self) -> Vec<BridgeEvent> {
        Vec::new()
    }

    fn port_died(&mut self, _gid: PortGid) {}
}

fn local_bootstrap_kernel() -> Kernel {
    let mut kernel = Kernel::new();
    kernel.set_process(1234, 1, "/usr/sbin/testd");
    kernel.set_mach_bridge(Box::new(LocalBridge {
        node: 1,
        services: Arc::new(Mutex::new(HashMap::new())),
    }));
    let bootstrap = kernel.install_standalone_bootstrap_ports();
    let _ = kernel
        .ports
        .insert_right(bootstrap, bootstrap, MACH_MSG_TYPE_MAKE_SEND);
    kernel
}

fn send_bootstrap_xpc_oneway(kernel: &mut Kernel, msg_id: i32, request: &XpcValue) -> u64 {
    let bootstrap = kernel.registered_ports[0];
    let reply_port = kernel.ports.allocate_receive(PortKind::Generic);
    let (payload, out_ports) = xpc_wire::encode_message_body(request).expect("encode request");
    assert!(out_ports.is_empty());
    let send_size = 24 + payload.len();
    let bits = MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8);
    let send_buf = map_scratch(kernel, 8192);
    let mut outgoing = vec![0u8; send_size];
    set_header(
        &mut outgoing,
        bits,
        send_size as u32,
        bootstrap,
        reply_port,
        msg_id,
    );
    outgoing[24..].copy_from_slice(&payload);
    write_guest(kernel, send_buf, &outgoing);
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[send_buf, MACH_SEND_MSG, send_size as u64, 0, 0, 0, 0],
    );
    let _ = kernel.ports.deallocate(reply_port);
    st.x[0]
}

fn send_bootstrap_xpc(kernel: &mut Kernel, msg_id: i32, request: &XpcValue) -> SentReply {
    let bootstrap = kernel.registered_ports[0];
    let reply_port = kernel.ports.allocate_receive(PortKind::Generic);
    let (payload, out_ports) = xpc_wire::encode_message_body(request).expect("encode request");
    let desc_bytes = if out_ports.is_empty() {
        0usize
    } else {
        4 + out_ports.len() * 12
    };
    let send_size = 24 + desc_bytes + payload.len();
    let bits = MACH_MSG_TYPE_COPY_SEND
        | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8)
        | if out_ports.is_empty() {
            0
        } else {
            MACH_MSGH_BITS_COMPLEX
        };
    let send_buf = map_scratch(kernel, 8192);
    let mut outgoing = vec![0u8; send_size];
    set_header(
        &mut outgoing,
        bits,
        send_size as u32,
        bootstrap,
        reply_port,
        msg_id,
    );
    if !out_ports.is_empty() {
        outgoing[24..28].copy_from_slice(&(out_ports.len() as u32).to_le_bytes());
        for (index, port) in out_ports.iter().enumerate() {
            let off = 28 + index * 12;
            outgoing[off..off + 4].copy_from_slice(&port.name.to_le_bytes());
            outgoing[off + 10] = port.disposition as u8;
        }
    }
    let body_start = 24 + desc_bytes;
    outgoing[body_start..].copy_from_slice(&payload);
    write_guest(kernel, send_buf, &outgoing);
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[send_buf, MACH_SEND_MSG, send_size as u64, 0, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS, "send to bootstrap port");

    let rcv_buf = map_scratch(kernel, 8192);
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[
            rcv_buf,
            MACH_RCV_MSG | trailer_options(MACH_RCV_TRAILER_AUDIT),
            0,
            4096,
            reply_port as u64,
            0,
            0,
        ],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS, "receive XPC reply");
    let size = read_u32_guest(kernel, rcv_buf + 4) as usize;
    assert!((24..=4096).contains(&size));
    let raw = kernel
        .memory
        .read_bytes(rcv_buf, size)
        .expect("reply bytes");
    assert_eq!(
        i32::from_le_bytes(raw[20..24].try_into().unwrap()),
        XPC_REPLY_MSGH_ID
    );
    let complex = u32::from_le_bytes(raw[0..4].try_into().unwrap()) & MACH_MSGH_BITS_COMPLEX != 0;
    let (body, ports) = xpc_wire::locate_message_body(raw, complex).expect("reply body");
    let value = xpc_wire::decode_message_body_with_ports(body, &ports).expect("decode XPC reply");
    let _ = kernel.ports.deallocate(reply_port);
    SentReply { ports, value }
}

#[test]
fn xpc_bootstrap_checkin_domain_lookup_and_event_stream() {
    let mut kernel = local_bootstrap_kernel();

    // Event-stream registration (`0x193`) acknowledges with a `subs` array.
    let event_body = dict(vec![(
        "stream",
        XpcValue::String("com.apple.system.notification_center".to_string()),
    )]);
    let event_reply = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_EVENT_STREAM,
        &event_body,
    );
    match event_reply.value.get("subs") {
        Some(XpcValue::Array(subs)) => assert!(subs.is_empty()),
        other => panic!("event stream reply missing empty subs array: {other:?}"),
    }
    match event_reply.value.get("events") {
        Some(XpcValue::Array(events)) => assert!(events.is_empty()),
        other => panic!("event stream reply missing empty events array: {other:?}"),
    }
    assert_eq!(
        event_reply.value.get("initial-load-completed"),
        Some(&XpcValue::Bool(true))
    );
    assert_eq!(kernel.unimplemented_total(), 0);

    // Async event-publisher registration (`0x10000196`, one-way base) must be
    // accepted without a reply; notifyd treats send failure as fatal.
    let subscribe_body = dict(vec![(
        "stream",
        XpcValue::String("com.apple.notifyd.matching".to_string()),
    )]);
    let subscribe_reply = send_bootstrap_xpc_oneway(
        &mut kernel,
        0x1000_0000 | XPC_ROUTINE_EVENT_STREAM_SUBSCRIBE,
        &subscribe_body,
    );
    assert_eq!(subscribe_reply, MACH_MSG_SUCCESS);

    // Check-in (`0xce`) allocates and returns a receive right and instance.
    let name = "com.example.daemonfix.svc";
    let checkin_request = dict(vec![
        ("handle", XpcValue::Uint64(0)),
        ("flags", XpcValue::Uint64(0)),
        ("name", XpcValue::String(name.to_string())),
        ("type", XpcValue::Uint64(7)),
    ]);
    let checkin = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_CHECKIN,
        &checkin_request,
    );
    assert_eq!(checkin.ports.len(), 1, "check-in returns one port");
    let service_port = checkin.ports[0].name;
    assert_eq!(
        checkin.ports[0].disposition,
        u32::from(MACH_MSG_TYPE_MOVE_RECEIVE as u8)
    );
    assert!(kernel.ports.has_receive(service_port));
    let service_gid = kernel
        .ports
        .object_gid(service_port)
        .expect("service gid");
    assert!(matches!(
        checkin.value.get("instance"),
        Some(XpcValue::Uuid(_))
    ));

    // Domain lookup (`0x324`) reaches the checked-in service.
    let lookup_request = dict(vec![
        ("name", XpcValue::String(name.to_string())),
        ("flags", XpcValue::Uint64(0)),
        ("handle", XpcValue::Uint64(0)),
        ("type", XpcValue::Uint64(7)),
    ]);
    let lookup = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_DOMAIN_LOOKUP,
        &lookup_request,
    );
    assert_eq!(lookup.ports.len(), 1, "lookup returns a send right");
    let send_port = lookup.ports[0].name;
    assert_eq!(
        lookup.ports[0].disposition,
        u32::from(MACH_MSG_TYPE_MOVE_SEND as u8)
    );
    assert!(kernel.ports.has_send(send_port));
    assert_eq!(kernel.ports.object_gid(send_port), Some(service_gid));

    // A failed lookup returns an empty dictionary without wedging the pipe:
    // a following check-in must still allocate a live receive right.
    let missing = dict(vec![
        ("name", XpcValue::String("com.example.daemonfix.missing".to_string())),
        ("flags", XpcValue::Uint64(0)),
    ]);
    let failed = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_DOMAIN_LOOKUP,
        &missing,
    );
    assert!(failed.value.get("port").is_none());
    assert!(failed.ports.is_empty());

    let after_request = dict(vec![
        ("name", XpcValue::String("com.example.daemonfix.after".to_string())),
        ("flags", XpcValue::Uint64(0)),
    ]);
    let after = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_CHECKIN,
        &after_request,
    );
    assert_eq!(after.ports.len(), 1);
    let after_port = after.ports[0].name;
    assert!(kernel.ports.has_receive(after_port));
    assert_eq!(kernel.unimplemented_total(), 0);
}

// ---------------------------------------------------------------------------
// Configd synthetic dynamic-store MIG replies
// ---------------------------------------------------------------------------

fn send_configd_request(kernel: &mut Kernel, remote: u32, id: i32) -> Vec<u8> {
    let reply_port = call_mach(kernel, MACH_REPLY_PORT, &[]).x[0] as u32;
    let req_buf = map_scratch(kernel, 0x100);
    let mut req = vec![0u8; 32];
    let bits = MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8);
    set_header(&mut req, bits, 32, remote, reply_port, id);
    write_guest(kernel, req_buf, &req);
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[req_buf, MACH_SEND_MSG, 32, 0, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS, "send configd request");

    let rcv_buf = map_scratch(kernel, 0x200);
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[rcv_buf, MACH_RCV_MSG, 0, 0x200, reply_port as u64, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS, "receive configd reply");
    let size = read_u32_guest(kernel, rcv_buf + 4) as usize;
    read_bytes_guest(kernel, rcv_buf, size)
}

#[test]
fn configd_create_session_and_notification_update_replies() {
    let mut kernel = local_bootstrap_kernel();
    kernel.set_process(1234, 1, "/usr/libexec/diskarbitrationd");
    let configd = kernel
        .ports
        .allocate_send_right_for_gid(CONFIGD_SYNTHETIC_GID)
        .expect("configd service right");

    // Create-session (`0x4e20`) returns a 52-byte complex reply carrying a
    // MOVE_SEND port descriptor for the per-store session server and RetCode
    // 0 at offset 48.
    let reply = send_configd_request(&mut kernel, configd, CONFIGD_MIG_CREATE_SESSION);
    assert_eq!(reply.len(), 52);
    assert_eq!(
        u32::from_le_bytes(reply[0..4].try_into().unwrap()) & 0x8000_0000,
        0x8000_0000
    );
    assert_eq!(
        i32::from_le_bytes(reply[20..24].try_into().unwrap()),
        CONFIGD_MIG_CREATE_SESSION + 100
    );
    assert_eq!(u32::from_le_bytes(reply[24..28].try_into().unwrap()), 1);
    let session_port = u32::from_le_bytes(reply[28..32].try_into().unwrap());
    assert_eq!(
        u32::from_le_bytes(reply[36..40].try_into().unwrap()),
        0x11 << 16
    );
    assert_eq!(&reply[40..48], &[0, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(u32::from_le_bytes(reply[48..52].try_into().unwrap()), 0);
    assert!(kernel.ports.has_send(session_port));
    assert_eq!(
        kernel.ports.object_gid(session_port),
        Some(CONFIGD_SESSION_SYNTHETIC_GID)
    );

    // Notification-key update (`0x4e39`) on the session port receives a simple
    // 40-byte MIG reply (NDR + RetCode, then the out status word).
    let reply = send_configd_request(&mut kernel, session_port, 0x4e39);
    assert_eq!(reply.len(), 40);
    // Receive swaps the port dispositions (0x12 remote -> 0x12 local).
    assert_eq!(
        u32::from_le_bytes(reply[0..4].try_into().unwrap()),
        0x1200
    );
    assert_eq!(
        i32::from_le_bytes(reply[20..24].try_into().unwrap()),
        0x4e39 + 100
    );
    assert_eq!(&reply[24..32], &[0, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(u32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
    assert_eq!(kernel.unimplemented_total(), 0);
}

// ---------------------------------------------------------------------------
// Blocking wait4 / waitid (configd parent waiting for forked child)
// ---------------------------------------------------------------------------

fn attach_child_host(kernel: &mut Kernel) -> i32 {
    let spawns = Arc::new(Mutex::new(Vec::new()));
    kernel.set_process_host(Box::new(RecordingHost { spawns }));
    let (_, state) = call_bsd(kernel, SYS_FORK, &[]);
    assert!(!state.carry(), "fork failed: {}", state.x[0]);
    state.x[0] as i32
}

fn read_i32_guest(kernel: &Kernel, addr: u64) -> i32 {
    read_u32_guest(kernel, addr) as i32
}

#[test]
fn blocking_wait4_and_waitid_resume_on_child_exit() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/usr/libexec/configd");
    kernel.enable_blocking_waits();
    let child = attach_child_host(&mut kernel);
    let buf = map_scratch(&mut kernel, 0x200);
    let status = buf;
    let info = buf + 0x80;
    write_guest(&mut kernel, status, &[0xaa; 4]);

    // No child event yet: wait4 without WNOHANG parks instead of returning 0.
    let (outcome, state) = call_bsd(&mut kernel, SYS_WAIT4, &[child as u64, status, 0, 0]);
    let SyscallOutcome::Blocked(wait_info) = outcome else {
        panic!("wait4 did not block");
    };
    assert_eq!(wait_info.kind, crate::wait::WaitKind::ChildExit { pid_arg: child });
    assert!(kernel.has_blocked_waits());
    assert_eq!(read_u32_guest(&kernel, status), 0xaaaa_aaaa);

    kernel
        .report_child_status(child, ChildEvent::Exited(7))
        .expect("report child exit");
    assert!(kernel.has_ready_wait(1));
    let mut resumed = state;
    assert!(kernel.resume_blocked_thread(1, &mut resumed).is_some());
    assert!(!resumed.carry());
    assert_eq!(resumed.x[0], child as u64);
    assert_eq!(read_u32_guest(&kernel, status), 7 << 8);
    assert!(!kernel.processes.contains(child));

    // waitid without WNOHANG parks similarly and delivers siginfo on resume.
    let child2 = attach_child_host(&mut kernel);
    let (outcome, state) = call_bsd(
        &mut kernel,
        SYS_WAITID,
        &[P_ALL as u64, 0, info, WEXITED as u64],
    );
    let SyscallOutcome::Blocked(wait_info) = outcome else {
        panic!("waitid did not block");
    };
    assert_eq!(wait_info.kind, crate::wait::WaitKind::ChildExit { pid_arg: 0 });
    kernel
        .report_child_status(child2, ChildEvent::Exited(9))
        .expect("report second child exit");
    let mut resumed = state;
    assert!(kernel.resume_blocked_thread(1, &mut resumed).is_some());
    assert!(!resumed.carry());
    assert_eq!(resumed.x[0], 0);
    assert_eq!(
        read_u32_guest(&kernel, info),
        crate::signals::SIGCHLD
    );
    assert_eq!(read_i32_guest(&kernel, info + 12), child2);
    assert_eq!(read_i32_guest(&kernel, info + 20), 9);
    assert!(!kernel.processes.contains(child2));
}
