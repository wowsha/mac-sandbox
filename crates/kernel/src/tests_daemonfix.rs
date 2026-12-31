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
fn kobject_semaphore_destroy_consumes_send_right() {
    let mut kernel = Kernel::new();
    let sem = kernel.ports.allocate_send_right(PortKind::Semaphore);
    kernel.sync.semaphores.create(sem, 0);
    let buf = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, buf, &[0u8; 64]);
    // Complex request body after the 24-byte header: one port descriptor
    // carrying the semaphore right (MOVE_SEND, PORT).
    write_u32_guest(&mut kernel, buf + 24, 1);
    write_u32_guest(&mut kernel, buf + 28, sem);
    write_u32_guest(&mut kernel, buf + 32, 0);
    write_u32_guest(&mut kernel, buf + 36, 0x0011_0000);

    let bits = MACH_MSG_TYPE_COPY_SEND
        | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8)
        | MACH_MSGH_BITS_COMPLEX;
    let state = call_mach(
        &mut kernel,
        MACH_MSG2_TRAP,
        &[
            buf,
            MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL,
            (40u64 << 32) | u64::from(bits),
            u64::from(TASK_SELF_PORT),
            3419u64 << 32,
            1,
            36,
            0,
        ],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, buf), 0x12);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 36);
    assert_eq!(read_u32_guest(&kernel, buf + 20), 3519);
    assert_eq!(read_u32_guest(&kernel, buf + 32), KERN_SUCCESS as u32);
    assert!(kernel.sync.semaphores.get(sem).is_none());
    assert!(!kernel.ports.is_valid(sem));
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

fn send_xpc_request_no_wait(
    kernel: &mut Kernel,
    port: u32,
    msg_id: i32,
    request: &XpcValue,
) -> (u64, u32) {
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
        port,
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
    (st.x[0], reply_port)
}

fn send_xpc_to_port(
    kernel: &mut Kernel,
    port: u32,
    msg_id: i32,
    request: &XpcValue,
) -> SentReply {
    let (status, reply_port) = send_xpc_request_no_wait(kernel, port, msg_id, request);
    assert_eq!(status, MACH_MSG_SUCCESS, "send to synthetic service");

    let rcv_buf = map_scratch(kernel, 8192);
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[rcv_buf, MACH_RCV_MSG, 0, 4096, reply_port as u64, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS, "receive service reply");
    let size = read_u32_guest(kernel, rcv_buf + 4) as usize;
    let raw = kernel
        .memory
        .read_bytes(rcv_buf, size)
        .expect("service reply bytes");
    assert_eq!(
        i32::from_le_bytes(raw[20..24].try_into().unwrap()),
        XPC_REPLY_MSGH_ID
    );
    let complex = u32::from_le_bytes(raw[0..4].try_into().unwrap()) & MACH_MSGH_BITS_COMPLEX != 0;
    let (body, ports) = xpc_wire::locate_message_body(raw, complex).expect("reply body");
    let value = xpc_wire::decode_message_body_with_ports(body, &ports).expect("decode reply");
    let _ = kernel.ports.deallocate(reply_port);
    SentReply { ports, value }
}

/// Builds a synthetic non-CPX BSXPC peer fixture mirroring the observed
/// complex-descriptor + OOL-memory shape without embedding Apple payloads.
fn synthetic_bsxpc_peer_message(
    remote: u32,
    reply_port: u32,
    reply_expected: bool,
    ool_addr: u64,
    ool_size: u32,
) -> Vec<u8> {
    let mut descriptors = Vec::new();
    // Port descriptor (12 bytes): name, pad, disposition, kind=PORT.
    for name in [0x203u32, 0x114f] {
        if !descriptors.is_empty() {
            // Insert the OOL descriptors between the two port descriptors.
            descriptors.extend_from_slice(&ool_addr.to_le_bytes());
            descriptors.push(0); // deallocate
            descriptors.push(1); // copy
            descriptors.push(0); // disposition (unused)
            descriptors.push(1); // MACH_MSG_DESC_OOL
            descriptors.extend_from_slice(&ool_size.to_le_bytes());
            // Empty OOL memory slot.
            descriptors.extend_from_slice(&0u64.to_le_bytes());
            descriptors.push(0);
            descriptors.push(1);
            descriptors.push(0);
            descriptors.push(1);
            descriptors.extend_from_slice(&0u32.to_le_bytes());
        }
        descriptors.extend_from_slice(&name.to_le_bytes());
        descriptors.extend_from_slice(&[0u8; 6]);
        descriptors.push(MACH_MSG_TYPE_COPY_SEND as u8);
        descriptors.push(0);
    }
    let mut body = Vec::with_capacity(20);
    for value in [0u32, 1, 7, ool_size, 0] {
        body.extend_from_slice(&value.to_le_bytes());
    }
    let total = 28 + descriptors.len() + body.len();
    let bits = MACH_MSGH_BITS_COMPLEX
        | MACH_MSG_TYPE_COPY_SEND
        | if reply_expected {
            MACH_MSG_TYPE_MAKE_SEND_ONCE << 8
        } else {
            0
        };
    let mut message = vec![0u8; total];
    set_header(
        &mut message,
        bits,
        total as u32,
        remote,
        if reply_expected { reply_port } else { 0 },
        crate::window_services::BSXPC_PEER_REQUEST_MSGH_ID,
    );
    message[24..28].copy_from_slice(&4u32.to_le_bytes());
    message[28..28 + descriptors.len()].copy_from_slice(&descriptors);
    message[28 + descriptors.len()..].copy_from_slice(&body);
    message
}

#[test]
fn window_service_bsservice_routing_and_bsxpc_peer_ack() {
    use crate::window_services::{
        BACKBOARD_HID_SERVICE_NAME, BACKBOARD_HID_SYNTHETIC_GID,
        WINDOWSERVER_REMOTE_VIEW_EVENTS_SERVICE_NAME,
    };
    let mut kernel = local_bootstrap_kernel();

    // BSService domain service names route to the BackBoard synthetic
    // endpoint through the bootstrap lookup path.
    let mut service_port = 0u32;
    for (index, name) in [
        WINDOWSERVER_REMOTE_VIEW_EVENTS_SERVICE_NAME,
        BACKBOARD_HID_SERVICE_NAME,
    ]
    .into_iter()
    .enumerate()
    {
        let lookup_request = dict(vec![
            ("name", XpcValue::String(name.to_string())),
            ("flags", XpcValue::Uint64(0)),
            ("handle", XpcValue::Uint64(0)),
            ("type", XpcValue::Uint64(7)),
        ]);
        let lookup = send_bootstrap_xpc(
            &mut kernel,
            0x4000_0000 | xpc_wire::XPC_ROUTINE_DOMAIN_LOOKUP,
            &lookup_request,
        );
        assert_eq!(lookup.ports.len(), 1, "lookup {name}");
        let port = lookup.ports[0].name;
        assert_eq!(
            kernel.ports.object_gid(port),
            Some(BACKBOARD_HID_SYNTHETIC_GID),
            "gid for {name}"
        );
        if index == 0 {
            service_port = port;
        }
    }

    // Two-way non-CPX BSXPC peer request: gets a minimal XPC-family reply,
    // not a MIG-shifted simple reply.
    let ool_buf = map_scratch(&mut kernel, 128);
    write_guest(&mut kernel, ool_buf, b"bplist00-synthetic-peer");
    let reply_port = kernel.ports.allocate_receive(PortKind::Generic);
    let two_way = synthetic_bsxpc_peer_message(service_port, reply_port, true, ool_buf, 24);
    assert!(matches!(
        crate::window_services::classify_window_service_message(&two_way),
        crate::window_services::WindowServiceMessage::BsxpcPeer(peer)
            if peer.reply_expected && peer.has_ool_payload
    ));
    let send_buf = map_scratch(&mut kernel, 512);
    write_guest(&mut kernel, send_buf, &two_way);
    let st = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[send_buf, MACH_SEND_MSG, two_way.len() as u64, 0, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS, "send two-way BSXPC fixture");
    let rcv_buf = map_scratch(&mut kernel, 512);
    let st = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[
            rcv_buf,
            MACH_RCV_MSG,
            0,
            512,
            reply_port as u64,
            0,
            0,
        ],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS, "receive BSXPC reply");
    let size = read_u32_guest(&kernel, rcv_buf + 4) as usize;
    let raw = read_bytes_guest(&kernel, rcv_buf, size);
    assert_eq!(
        i32::from_le_bytes(raw[20..24].try_into().unwrap()),
        XPC_REPLY_MSGH_ID,
        "BSXPC reply must use the XPC reply id, not request_id+100"
    );
    let complex = u32::from_le_bytes(raw[0..4].try_into().unwrap()) & MACH_MSGH_BITS_COMPLEX != 0;
    let (body, ports) = xpc_wire::locate_message_body(&raw, complex).expect("BSXPC reply body");
    let value =
        xpc_wire::decode_message_body_with_ports(body, &ports).expect("decode BSXPC reply");
    assert!(matches!(&value, XpcValue::Dictionary(entries) if entries.is_empty()));

    // One-way non-CPX BSXPC peer request: accepted with no reply.
    let one_way = synthetic_bsxpc_peer_message(service_port, 0, false, ool_buf, 24);
    assert!(matches!(
        crate::window_services::classify_window_service_message(&one_way),
        crate::window_services::WindowServiceMessage::BsxpcPeer(peer)
            if !peer.reply_expected
    ));
    write_guest(&mut kernel, send_buf, &one_way);
    let st = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[
            send_buf,
            MACH_SEND_MSG,
            one_way.len() as u64,
            0,
            0,
            0,
            0,
        ],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS, "send one-way BSXPC fixture");
    assert_eq!(
        kernel.ports.queued_messages_for(reply_port),
        0,
        "one-way BSXPC must not enqueue a reply"
    );
    assert_eq!(kernel.unimplemented_total(), 0);
}

#[test]
fn window_service_lookup_and_service_specific_replies() {
    use crate::window_services::{
        HIDPREFS_SERVICE_NAME, HIDPREFS_SYNTHETIC_GID, TIMESYNC_SERVICE_NAME,
        TIMESYNC_SYNTHETIC_GID, service_xpc_reply,
    };
    let mut kernel = local_bootstrap_kernel();

    let lookup_request = dict(vec![
        ("name", XpcValue::String(TIMESYNC_SERVICE_NAME.to_string())),
        ("flags", XpcValue::Uint64(0)),
        ("handle", XpcValue::Uint64(0)),
        ("type", XpcValue::Uint64(7)),
    ]);
    let lookup = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | xpc_wire::XPC_ROUTINE_DOMAIN_LOOKUP,
        &lookup_request,
    );
    assert_eq!(lookup.ports.len(), 1);
    let timesync_port = lookup.ports[0].name;
    assert_eq!(
        kernel.ports.object_gid(timesync_port),
        Some(TIMESYNC_SYNTHETIC_GID)
    );

    let timesync_request = dict(vec![
        ("f", XpcValue::Uint64(0x21)),
        ("proxynum", XpcValue::Uint64(1)),
        ("root", XpcValue::Data(vec![0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x31, 0x37])),
    ]);
    let reply = send_xpc_to_port(&mut kernel, timesync_port, 0x4000_0000, &timesync_request);
    assert_eq!(reply.value.get("f").and_then(XpcValue::as_u64), Some(0));
    assert_eq!(reply.value.get("proxynum").and_then(XpcValue::as_u64), Some(1));

    let hid_request = dict(vec![
        ("Type", XpcValue::Uint64(6)),
        ("Domain", XpcValue::String("com.apple.iohid".into())),
        ("Key", XpcValue::String("allocator".into())),
    ]);
    let hid_lookup_request = dict(vec![
        ("name", XpcValue::String(HIDPREFS_SERVICE_NAME.to_string())),
        ("flags", XpcValue::Uint64(0)),
        ("handle", XpcValue::Uint64(0)),
        ("type", XpcValue::Uint64(7)),
    ]);
    let hid_lookup = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | xpc_wire::XPC_ROUTINE_DOMAIN_LOOKUP,
        &hid_lookup_request,
    );
    let hid_port = hid_lookup.ports[0].name;
    assert_eq!(
        kernel.ports.object_gid(hid_port),
        Some(HIDPREFS_SYNTHETIC_GID)
    );
    let reply = send_xpc_to_port(&mut kernel, hid_port, 0x4000_0000, &hid_request);
    assert_eq!(reply.value.get("Type").and_then(XpcValue::as_u64), Some(6));
    assert_eq!(reply.value.get("Key").and_then(XpcValue::as_str), Some("allocator"));
    assert_eq!(reply.value.get("Result").and_then(XpcValue::as_i64), Some(0));
    assert_eq!(reply.value.get("Value"), Some(&XpcValue::Null));

    // Direct helper check for the HID event/backboard endpoint shape.
    let mut encoded = vec![0u8; 24];
    let (payload, _) = xpc_wire::encode_message_body(&hid_request).unwrap();
    encoded.extend_from_slice(&payload);
    let events_reply = service_xpc_reply(
        crate::window_services::IOHID_EVENTS_SYNTHETIC_NODE,
        &encoded,
    )
    .expect("events reply");
    let bits = u32::from_le_bytes(events_reply[0..4].try_into().unwrap());
    let complex = bits & MACH_MSGH_BITS_COMPLEX != 0;
    let (body, ports) = xpc_wire::locate_message_body(&events_reply, complex).unwrap();
    let value = xpc_wire::decode_message_body_with_ports(body, &ports).unwrap();
    assert!(matches!(value.get("events"), Some(XpcValue::Array(items)) if items.is_empty()));
    assert_eq!(kernel.unimplemented_total(), 0);
}

#[test]
fn window_service_runningboard_void_async_and_handshake_replies() {
    use crate::window_services::{RUNNINGBOARD_SERVICE_NAME, RUNNINGBOARD_SYNTHETIC_GID};
    let mut kernel = local_bootstrap_kernel();

    let lookup_request = dict(vec![
        ("name", XpcValue::String(RUNNINGBOARD_SERVICE_NAME.to_string())),
        ("flags", XpcValue::Uint64(0)),
        ("handle", XpcValue::Uint64(0)),
        ("type", XpcValue::Uint64(7)),
    ]);
    let lookup = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | xpc_wire::XPC_ROUTINE_DOMAIN_LOOKUP,
        &lookup_request,
    );
    assert_eq!(lookup.ports.len(), 1);
    let rbs_port = lookup.ports[0].name;
    assert_eq!(
        kernel.ports.object_gid(rbs_port),
        Some(RUNNINGBOARD_SYNTHETIC_GID)
    );

    // handshakeWithRequest: still returns the expected RBSHandshakeResponse.
    let handshake_request = dict(vec![(
        "rbs_selector",
        XpcValue::String("handshakeWithRequest:".to_string()),
    )]);
    let handshake = send_xpc_to_port(&mut kernel, rbs_port, 0x4000_0000, &handshake_request);
    let response = handshake.value.get("return-value").expect("return-value");
    assert_eq!(
        response.get("bsx_class").and_then(XpcValue::as_str),
        Some("RBSHandshakeResponse")
    );
    let handle = response.get("_handle").expect("handle");
    assert_eq!(
        handle.get("bsx_class").and_then(XpcValue::as_str),
        Some("RBSProcessHandle")
    );
    assert_eq!(handle.get("_pid").and_then(XpcValue::as_u64), Some(1234));
    let identity = handle.get("_identity").expect("identity");
    assert_eq!(
        identity.get("bsx_class").and_then(XpcValue::as_str),
        Some("RBSOpaqueProcessIdentity")
    );
    assert_eq!(identity.get("_pid").and_then(XpcValue::as_i64), Some(1234));
    assert_eq!(
        identity.get("_description").and_then(XpcValue::as_str),
        Some("WindowServer")
    );
    for key in ["success-keys", "success-values", "fail-keys", "fail-values"] {
        assert!(matches!(response.get(key), Some(XpcValue::Array(a)) if a.is_empty()));
    }
    assert!(matches!(
        response.get("_managedEndpointByLaunchIdentifier"),
        Some(XpcValue::Dictionary(d)) if d.is_empty()
    ));

    // void_* synchronous call: empty-dictionary XPC reply on the reply port.
    let void_request = dict(vec![(
        "rbs_selector",
        XpcValue::String(
            "void_subscribeToProcessStateChangesWithConfiguration:error:".to_string(),
        ),
    )]);
    let void_reply = send_xpc_to_port(&mut kernel, rbs_port, 0x4000_0000, &void_request);
    assert!(void_reply.ports.is_empty());
    assert!(
        matches!(&void_reply.value, XpcValue::Dictionary(entries) if entries.is_empty()),
        "expected empty dictionary reply, got {:?}",
        void_reply.value
    );

    // async_* one-way call: no reply even when the sender passed a reply port.
    let async_request = dict(vec![(
        "rbs_selector",
        XpcValue::String("async_invalidate".to_string()),
    )]);
    let (status, async_reply_port) =
        send_xpc_request_no_wait(&mut kernel, rbs_port, 0x4000_0000, &async_request);
    assert_eq!(status, MACH_MSG_SUCCESS);
    assert_eq!(
        kernel.ports.queued_messages_for(async_reply_port),
        0,
        "async_* request must not enqueue a reply"
    );
    let _ = kernel.ports.deallocate(async_reply_port);

    // Unknown selector: conservative legacy fallback reply, no crash.
    let unknown_request = dict(vec![(
        "rbs_selector",
        XpcValue::String("unknown_selector".to_string()),
    )]);
    let (status, unknown_reply_port) =
        send_xpc_request_no_wait(&mut kernel, rbs_port, 0x4000_0000, &unknown_request);
    assert_eq!(status, MACH_MSG_SUCCESS);
    assert_eq!(
        kernel.ports.queued_messages_for(unknown_reply_port),
        1,
        "unknown selector keeps the legacy fallback reply"
    );
    let rcv_buf = map_scratch(&mut kernel, 256);
    let st = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[
            rcv_buf,
            MACH_RCV_MSG,
            0,
            256,
            unknown_reply_port as u64,
            0,
            0,
        ],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let size = read_u32_guest(&kernel, rcv_buf + 4) as usize;
    assert_eq!(size, 36);
    let raw = kernel
        .memory
        .read_bytes(rcv_buf, size)
        .expect("unknown selector reply bytes");
    assert_eq!(
        i32::from_le_bytes(raw[20..24].try_into().unwrap()),
        0x4000_0000 + 100
    );
    let _ = kernel.ports.deallocate(unknown_reply_port);

    assert_eq!(kernel.unimplemented_total(), 0);
}

#[test]
fn mach_msg2_vector_send_uses_packed_header_and_vector_sizes() {
    let mut kernel = Kernel::new();
    let recv = kernel.ports.allocate_send_receive(PortKind::Generic);
    let data = map_scratch(&mut kernel, 0x100);
    let mut message = vec![0u8; 32];
    set_header(
        &mut message,
        MACH_MSG_TYPE_COPY_SEND,
        0, // mach_msg2 vector calls take msgh_size from the vector
        recv,
        0,
        0x1234,
    );
    message[24..28].copy_from_slice(&0xCAFE_BABEu32.to_le_bytes());
    write_guest(&mut kernel, data, &message);

    let vector = map_scratch(&mut kernel, 0x100);
    let mut vec_bytes = vec![0u8; 24];
    vec_bytes[0..8].copy_from_slice(&data.to_le_bytes());
    vec_bytes[16..20].copy_from_slice(&32u32.to_le_bytes());
    write_guest(&mut kernel, vector, &vec_bytes);

    let options = MACH_SEND_MSG | MACH64_MSG_VECTOR | MACH64_SEND_MQ_CALL;
    let bits = MACH_MSG_TYPE_COPY_SEND;
    let x2 = (1u64 << 32) | u64::from(bits);
    let x3 = u64::from(recv);
    let x4 = 0x1234u64 << 32;
    let st = call_mach(
        &mut kernel,
        MACH_MSG2_TRAP,
        &[vector, options, x2, x3, x4, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);

    let rcv = map_scratch(&mut kernel, 0x100);
    let st = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 64, recv as u64, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, rcv + 4), 32);
    assert_eq!(read_u32_guest(&kernel, rcv + 24), 0xCAFE_BABE);
}

#[test]
fn mach_msg2_vector_send_accepts_aux_vector_and_zero_memory_msgh_size() {
    let mut kernel = Kernel::new();
    let recv = kernel.ports.allocate_send_receive(PortKind::Generic);
    let data = map_scratch(&mut kernel, 0x100);
    let mut message = vec![0u8; 36];
    set_header(
        &mut message,
        MACH_MSG_TYPE_COPY_SEND,
        0,
        recv,
        0,
        0x2D52,
    );
    message[24..28].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    write_guest(&mut kernel, data, &message);
    let aux = map_scratch(&mut kernel, 0x40);
    write_guest(&mut kernel, aux, &[0xA5u8; 16]);

    let vectors = map_scratch(&mut kernel, 0x40);
    let mut vector_bytes = vec![0u8; 48];
    vector_bytes[0..8].copy_from_slice(&data.to_le_bytes());
    vector_bytes[16..20].copy_from_slice(&36u32.to_le_bytes());
    vector_bytes[24..32].copy_from_slice(&aux.to_le_bytes());
    vector_bytes[40..44].copy_from_slice(&16u32.to_le_bytes());
    vector_bytes[44..48].copy_from_slice(&16u32.to_le_bytes());
    write_guest(&mut kernel, vectors, &vector_bytes);

    let options = MACH_SEND_MSG | MACH64_MSG_VECTOR | MACH64_SEND_MQ_CALL;
    let bits = MACH_MSG_TYPE_COPY_SEND;
    let x2 = (2u64 << 32) | u64::from(bits);
    let x3 = u64::from(recv);
    let x4 = 0x2D52u64 << 32;
    let st = call_mach(
        &mut kernel,
        MACH_MSG2_TRAP,
        &[vectors, options, x2, x3, x4, 0, 2, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);

    let rcv = map_scratch(&mut kernel, 0x100);
    let st = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 64, recv as u64, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, rcv + 4), 36);
    assert_eq!(read_u32_guest(&kernel, rcv + 20), 0x2D52);
    assert_eq!(read_u32_guest(&kernel, rcv + 24), 0x1122_3344);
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
