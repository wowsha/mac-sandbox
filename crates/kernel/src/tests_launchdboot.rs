//! Tests for launchd boot bring-up fixes:
//! * XNU-style odd Mach port names (required by libplatform's
//!   `os_unfair_lock_assert_owner` thread-port owner encoding).
//! * `posix_spawn` file-action `Open` path offset (14, not 16).
//! * `proc_info` call numbers 5 (SETCONTROL), 8 (DIRTYCONTROL), 9
//!   (PIDRUSAGE), and PIDINFO flavor 25 (EXITREASONBASICINFO).
//! * `record_system_event(552)`.
//! * `host_set_exception_ports` MIG 414 and `macx_triggers` (-51).

use std::sync::{Arc, Mutex};

use macsandbox_arch::GuestState;
use macsandbox_vfs::{Vfs, abi as vabi};

use crate::abi::*;
use crate::ports::{PortKind, THREAD_SELF_PORT};
use crate::process::{
    ExecRequest, ProcessHost, SPAWN_ARGS_DESC_SIZE, SPAWN_FILE_ACTIONS_HEADER_SIZE,
    SPAWN_FILE_ACTION_SIZE, SpawnFileAction, SpawnRequest, SpawnResult,
};
use crate::*;

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn put(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn alloc_bytes(kernel: &mut Kernel, bytes: &[u8]) -> u64 {
    let addr = map_scratch(kernel, bytes.len().max(0x1000));
    put(kernel, addr, bytes);
    addr
}

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    assert_eq!(outcome, SyscallOutcome::Continue);
    state
}

fn call_mach(kernel: &mut Kernel, trap: u32, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = (-(trap as i64)) as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    assert_eq!(outcome, SyscallOutcome::Continue);
    state
}

fn assert_ok(state: &GuestState, expected: u64) {
    assert!(!state.carry(), "expected success, got error {}", state.x[0]);
    assert_eq!(state.x[0], expected);
}

fn assert_err(state: &GuestState, expected: u64) {
    assert!(state.carry(), "expected error {expected}, got {}", state.x[0]);
    assert_eq!(state.x[0], expected);
}

struct SpawnCapture {
    log: Arc<Mutex<Vec<SpawnRequest>>>,
    next_handle: u64,
}

impl ProcessHost for SpawnCapture {
    fn spawn_child(
        &mut self,
        _kernel: &mut Kernel,
        request: SpawnRequest,
    ) -> Result<SpawnResult, u64> {
        self.log.lock().unwrap().push(request);
        let handle = self.next_handle;
        self.next_handle += 1;
        Ok(SpawnResult {
            handle: Some(handle),
            suspended: false,
        })
    }

    fn exec_current(&mut self, _kernel: &mut Kernel, _request: &ExecRequest) {}
}


#[allow(clippy::too_many_arguments)]
fn kobject_call(
    kernel: &mut Kernel,
    buf: u64,
    send_size: u32,
    rcv_size: u32,
    remote: u32,
    id: i32,
    complex: bool,
    desc_count: u32,
) -> GuestState {
    let bits = if complex {
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND
    } else {
        MACH_MSG_TYPE_COPY_SEND
    };
    let x2 = (u64::from(send_size) << 32) | u64::from(bits);
    let x3 = u64::from(remote);
    let x4 = u64::from(id as u32) << 32;
    let x5 = u64::from(desc_count);
    let x6 = u64::from(rcv_size);
    let options = MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL;
    call_mach(
        kernel,
        MACH_MSG2_TRAP,
        &[buf, options, x2, x3, x4, x5, x6, 0],
    )
}

fn read_u32_guest(kernel: &Kernel, addr: u64) -> u32 {
    kernel.memory.read_u32(addr).expect("mapped u32")
}

fn read_i32_guest(kernel: &Kernel, addr: u64) -> i32 {
    read_u32_guest(kernel, addr) as i32
}

#[test]
fn dynamic_port_names_have_xnu_generation_bits() {
    let mut kernel = Kernel::new();
    assert_eq!(THREAD_SELF_PORT & 1, 1);
    let mut names = Vec::new();
    for _ in 0..64 {
        let name = kernel.ports.allocate();
        assert_eq!(name & 0b11, 0b11, "XNU port name {name:#x} must be odd");
        assert!(kernel.ports.is_valid(name));
        names.push(name);
    }
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 64);

    // The Mach thread port published in pthread TSD is used as the owner word
    // by os_unfair_lock: libplatform asserts (owner | 1) == thread_port.
    let thread_port = kernel.ports.allocate_send_right(PortKind::Thread);
    assert_eq!(thread_port & 1, 1);
    assert_eq!((thread_port | 1), thread_port);
}

#[test]
fn posix_spawn_open_action_parses_xnu_offset_14_path() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/sbin/parent");
    let log = Arc::new(Mutex::new(Vec::new()));
    kernel.set_process_host(Box::new(SpawnCapture {
        log: Arc::clone(&log),
        next_handle: 1,
    }));

    let path = alloc_bytes(&mut kernel, b"/bin/echo\0");
    let argv_cells = alloc_bytes(&mut kernel, &[0u8; 16]);
    put(&mut kernel, argv_cells, &path.to_le_bytes());
    let envp_cells = alloc_bytes(&mut kernel, &[0u8; 8]);

    // _psfa_action_t: type(4), fd/port(4), oflag(4), mode(2), path(1024) at 14.
    let mut action = vec![0u8; SPAWN_FILE_ACTION_SIZE];
    action[0..4].copy_from_slice(&0i32.to_le_bytes());
    action[4..8].copy_from_slice(&3i32.to_le_bytes());
    action[8..12].copy_from_slice(&0x20001i32.to_le_bytes());
    action[12..14].copy_from_slice(&0o644u16.to_le_bytes());
    action[14..14 + 13].copy_from_slice(b"/dev/console\0");
    let mut blob = vec![0u8; SPAWN_FILE_ACTIONS_HEADER_SIZE + SPAWN_FILE_ACTION_SIZE];
    blob[0..4].copy_from_slice(&1i32.to_le_bytes());
    blob[4..8].copy_from_slice(&1i32.to_le_bytes());
    blob[SPAWN_FILE_ACTIONS_HEADER_SIZE..].copy_from_slice(&action);
    let fa_ptr = alloc_bytes(&mut kernel, &blob);
    let fa_size = blob.len();

    let mut desc = vec![0u8; SPAWN_ARGS_DESC_SIZE];
    desc[16..24].copy_from_slice(&(fa_size as u64).to_le_bytes());
    desc[24..32].copy_from_slice(&fa_ptr.to_le_bytes());
    let desc_ptr = alloc_bytes(&mut kernel, &desc);
    let pid_out = map_scratch(&mut kernel, 0x1000);

    let state = call_bsd(
        &mut kernel,
        SYS_POSIX_SPAWN,
        &[pid_out, path, desc_ptr, argv_cells, envp_cells],
    );
    assert_ok(&state, 0);
    let captured = log.lock().unwrap();
    assert_eq!(captured.len(), 1);
    assert_eq!(
        captured[0].file_actions,
        vec![SpawnFileAction::Open {
            fd: 3,
            oflag: 0x20001,
            mode: 0o644,
            path: "/dev/console".to_string(),
        }]
    );
}

#[test]
fn proc_info_setcontrol_dirtycontrol_rusage_and_exit_reason() {
    let mut kernel = Kernel::new();
    kernel.configure_init_process("/sbin/launchd");
    kernel
        .processes
        .insert_record(crate::process::ProcessRecord::new(1001, 1, "/bin/child"));
    let buf = map_scratch(&mut kernel, 0x4000);

    // SETCONTROL flavor 2: thread name copy (buffer length <= 63).
    put(&mut kernel, buf, b"launchd\0");
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[5, 1, 2, 0, buf, 8]);
    assert_ok(&state, 0);
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[5, 1, 2, 0, buf, 64]);
    assert_err(&state, ENAMETOOLONG);
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[5, 1001, 2, 0, buf, 8]);
    assert_err(&state, EINVAL);
    // SETCONTROL flavor 1: pcontrol is bounded by P_PCMAX (3).
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[5, 1, 1, 3, 0, 0]);
    assert_ok(&state, 0);
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[5, 1, 1, 4, 0, 0]);
    assert_err(&state, EINVAL);
    // SETCONTROL flavor 3 requires root; flavor 4 is accepted.
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[5, 1, 3, 0, 0, 0]);
    assert_ok(&state, 0);
    kernel.euid = 501;
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[5, 1, 3, 0, 0, 0]);
    assert_err(&state, EPERM);
    kernel.euid = 0;
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[5, 1, 4, 1, 0, 0]);
    assert_ok(&state, 0);
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[5, 1, 99, 0, 0, 0]);
    assert_err(&state, ENOTSUP);

    // DIRTYCONTROL call number 8, GET flavor 3 returns the dirty state.
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[8, 1001, 3, 0, 0, 0]);
    assert_ok(&state, 0);
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[8, 1001, 1, 0x3, 0, 0]);
    assert_ok(&state, 0);
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[8, 1001, 99, 0, 0, 0]);
    assert_err(&state, EINVAL);
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[8, 5555, 3, 0, 0, 0]);
    assert_err(&state, ESRCH);

    // PIDRUSAGE call number 9 ignores buffersize and fills flavor-sized state.
    put(&mut kernel, buf, &[0xaa; 464]);
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[9, 1001, 6, 0, buf, 0]);
    assert_ok(&state, 0);
    assert_eq!(
        kernel.memory.read_bytes(buf, RUSAGE_INFO_V6_SIZE).unwrap(),
        vec![0u8; RUSAGE_INFO_V6_SIZE]
    );
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[9, 1001, 99, 0, buf, 0]);
    assert_err(&state, EINVAL);
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[9, 1001, 6, 0, 0, 0]);
    assert_err(&state, EFAULT);
    let state = call_bsd(&mut kernel, SYS_PROC_INFO, &[9, 5555, 6, 0, buf, 0]);
    assert_err(&state, ESRCH);

    // PIDINFO flavor 25 (PROC_PIDEXITREASONBASICINFO) writes 24 bytes.
    put(&mut kernel, buf, &[0xff; 24]);
    let state = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[2, 1001, PROC_PIDEXITREASONBASICINFO as u64, 0, buf, 24],
    );
    assert_ok(&state, 24);
    assert_eq!(kernel.memory.read_bytes(buf, 24).unwrap(), vec![0u8; 24]);
    let state = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[2, 1001, PROC_PIDEXITREASONBASICINFO as u64, 0, buf, 23],
    );
    assert_err(&state, ENOMEM);
}

#[test]
fn record_system_event_validates_entitlement_and_strings() {
    let mut kernel = Kernel::new();
    kernel.set_process(1, 0, "/sbin/launchd");
    kernel.euid = 0;
    let event = alloc_bytes(&mut kernel, b"Doing boot task\0");
    let payload = alloc_bytes(&mut kernel, b"exclaves-boot\0");
    let state = call_bsd(
        &mut kernel,
        SYS_RECORD_SYSTEM_EVENT,
        &[1, 1, event, payload],
    );
    assert_ok(&state, 0);

    let mut plain = Kernel::new(); // pid 1000, uid 501
    assert_err(
        &call_bsd(&mut plain, SYS_RECORD_SYSTEM_EVENT, &[1, 1, event, payload]),
        EPERM,
    );
    kernel.euid = 501;
    kernel.pid = 1000;
    assert_err(
        &call_bsd(&mut kernel, SYS_RECORD_SYSTEM_EVENT, &[1, 1, event, payload]),
        EPERM,
    );

    kernel.euid = 0;
    kernel.pid = 1;
    assert_err(
        &call_bsd(&mut kernel, SYS_RECORD_SYSTEM_EVENT, &[1, 1, 0, payload]),
        EFAULT,
    );
    let too_long = alloc_bytes(&mut kernel, &[b'a'; 80]);
    assert_err(
        &call_bsd(
            &mut kernel,
            SYS_RECORD_SYSTEM_EVENT,
            &[1, 1, too_long, payload],
        ),
        ENAMETOOLONG,
    );
}

#[test]
fn mount_and_unmount_validate_root_and_paths() {
    let mut kernel = Kernel::new();
    let type_ptr = alloc_bytes(&mut kernel, b"apfs\0");
    let dir_ptr = alloc_bytes(&mut kernel, b"/\0");
    // Unprivileged process is rejected.
    assert_err(
        &call_bsd(&mut kernel, SYS_MOUNT, &[type_ptr, dir_ptr, 0, 0]),
        EPERM,
    );
    assert_err(
        &call_bsd(&mut kernel, SYS_UNMOUNT, &[dir_ptr, 0]),
        EPERM,
    );
    kernel.configure_init_process("/sbin/launchd");
    assert_err(
        &call_bsd(&mut kernel, SYS_MOUNT, &[type_ptr, 0, 0, 0]),
        EFAULT,
    );
    assert_err(
        &call_bsd(&mut kernel, SYS_MOUNT, &[0, 0, 0, 0]),
        EFAULT,
    );
    assert_ok(
        &call_bsd(&mut kernel, SYS_MOUNT, &[type_ptr, dir_ptr, 0, 0]),
        0,
    );
    assert_ok(&call_bsd(&mut kernel, SYS_UNMOUNT, &[dir_ptr, 0]), 0);
}

#[test]
fn host_set_exception_ports_mig_414_and_macx_triggers() {
    let mut kernel = Kernel::new();
    kernel.set_process(1, 0, "/sbin/launchd");
    kernel.euid = 0;
    let buf = map_scratch(&mut kernel, 0x200);
    put(&mut kernel, buf, &[0u8; 128]);
    let bits = u64::from(MACH_MSG_TYPE_COPY_SEND);
    let x2 = (60u64 << 32) | bits;
    let x3 = u64::from(crate::ports::HOST_SELF_PORT);
    let x4 = 414u64 << 32;
    let options = MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL;
    let state = call_mach(
        &mut kernel,
        MACH_MSG2_TRAP,
        &[buf, options, x2, x3, x4, 0, 44, 0],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(kernel.memory.read_u32(buf).unwrap(), 0x12);
    assert_eq!(kernel.memory.read_u32(buf + 20).unwrap() as i32, 514);
    assert_eq!(kernel.memory.read_u32(buf + 32).unwrap() as i32, 0);
    assert!(!kernel.unimplemented_syscalls().contains_key("kobject_mig#414"));

    // macx_triggers(-51): SWAP_COMPACT_ENABLE(0x20) succeeds for root.
    let state = call_mach(
        &mut kernel,
        MACH_MACX_TRIGGERS,
        &[0, 0, 0x20, 0],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert!(!kernel.unimplemented_syscalls().contains_key("macx_triggers"));
    let state = call_mach(
        &mut kernel,
        MACH_MACX_TRIGGERS,
        &[0, 0, 0, 0],
    );
    assert_eq!(state.x[0], KERN_FAILURE);
    kernel.euid = 501;
    let state = call_mach(
        &mut kernel,
        MACH_MACX_TRIGGERS,
        &[0, 0, 0x10, 0],
    );
    assert_eq!(state.x[0], KERN_FAILURE);
}

#[test]
fn mach_vm_map_honors_alignment_mask_like_xnu() {
    let mut kernel = Kernel::new();
    let cell = map_scratch(&mut kernel, 0x100);
    let task = crate::ports::TASK_SELF_PORT as u64;
    // libsystem_malloc asks for a 4 MiB-aligned region for its medium zone
    // and derives page metadata from pointer bits; a misaligned mapping
    // corrupts the zone and later crashes in free().
    for mask in [0x3f_ffffu64, 0x7_ffffu64] {
        assert!(kernel.memory.write_u64(cell, 0));
        let state = call_mach(
            &mut kernel,
            MACH_VM_MAP,
            &[
                task,
                cell,
                0x290000,
                mask,
                VM_FLAGS_ANYWHERE | 0x0300_0000,
                u64::from(VM_PROT_READ | VM_PROT_WRITE),
            ],
        );
        assert_eq!(state.x[0], KERN_SUCCESS);
        let addr = kernel.memory.read_u64(cell).unwrap();
        assert_eq!(addr & mask, 0, "{addr:#x} must satisfy mask {mask:#x}");
        assert!(addr.is_multiple_of(GUEST_PAGE_SIZE));
        assert!(kernel.memory.is_mapped(addr, 0x290000));
    }
    // An invalid alignment mask is rejected like XNU.
    assert!(kernel.memory.write_u64(cell, 0));
    let state = call_mach(
        &mut kernel,
        MACH_VM_MAP,
        &[
            task,
            cell,
            0x4000,
            0x1234,
            VM_FLAGS_ANYWHERE,
            u64::from(VM_PROT_READ | VM_PROT_WRITE),
        ],
    );
    assert_eq!(state.x[0], KERN_INVALID_ARGUMENT);
}

#[test]
fn mach_port_extract_right_set_seqno_and_task_policy_set_mig() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/sbin/parent");
    kernel.ports.set_node_id(1000);
    let buf = map_scratch(&mut kernel, 0x400);
    let port = kernel.ports.allocate_send_receive(PortKind::Generic);
    let gid = kernel.ports.object_gid(port).unwrap();
    put(&mut kernel, buf, &[0u8; 0x100]);

    // mach_port_extract_right (3215): MOVE_SEND yields a fresh local name
    // with a MOVE_SEND descriptor and consumes the source send right.
    put(&mut kernel, buf + 32, &port.to_le_bytes());
    put(
        &mut kernel,
        buf + 36,
        &MACH_MSG_TYPE_MOVE_SEND.to_le_bytes(),
    );
    let state = kobject_call(
        &mut kernel,
        buf,
        40,
        40,
        crate::ports::TASK_SELF_PORT,
        3215,
        false,
        0,
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, buf), 0x8000_0012);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 40);
    assert_eq!(read_i32_guest(&kernel, buf + 20), 3315);
    assert_eq!(read_u32_guest(&kernel, buf + 24), 1);
    let extracted = read_u32_guest(&kernel, buf + 28);
    assert!(kernel.ports.is_valid(extracted));
    assert_eq!(kernel.ports.object_gid(extracted), Some(gid));
    assert_eq!(read_u32_guest(&kernel, buf + 36) >> 16, 17);
    assert!(!kernel.ports.has_send(port));
    assert!(kernel.ports.is_valid(port));

    // mach_port_set_seqno (3216) updates the port object and returns success.
    put(&mut kernel, buf + 32, &extracted.to_le_bytes());
    put(&mut kernel, buf + 36, &77u32.to_le_bytes());
    let state = kobject_call(
        &mut kernel,
        buf,
        40,
        36,
        crate::ports::TASK_SELF_PORT,
        3216,
        false,
        0,
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 36);
    assert_eq!(read_i32_guest(&kernel, buf + 20), 3316);
    assert_eq!(read_i32_guest(&kernel, buf + 32), 0);

    // task_policy_set (3420) with an empty policy_info array.
    put(&mut kernel, buf + 32, &0u32.to_le_bytes()); // flavor
    put(&mut kernel, buf + 36, &0u32.to_le_bytes()); // count
    let state = kobject_call(
        &mut kernel,
        buf,
        40,
        36,
        crate::ports::TASK_SELF_PORT,
        3420,
        false,
        0,
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 36);
    assert_eq!(read_i32_guest(&kernel, buf + 20), 3520);
    assert_eq!(read_i32_guest(&kernel, buf + 32), 0);
}

#[test]
fn fcntl_dupfd_on_console_slot_allocates_stdio_descriptor() {
    let mut kernel = Kernel::new();
    kernel.attach_vfs(Vfs::new(std::env::temp_dir()));
    let state = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[1, u64::from(vabi::F_DUPFD as u32), 10],
    );
    assert_ok(&state, 10);
    assert!(kernel.vfs.as_ref().unwrap().is_open(10));
    let state = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[1, u64::from(vabi::F_DUPFD_CLOEXEC as u32), 0],
    );
    assert_ok(&state, 3);
    assert!(kernel.vfs.as_ref().unwrap().is_open(3));
}

#[test]
fn mach_port_get_attributes_trap_and_set_attributes_mig_3218() {
    // libdispatch/QuartzCore query port limits via the direct kernelrpc trap
    // (-40); kobject MIG routine 3218 is mach_port_set_attributes (mach_port.defs).
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/sbin/parent");
    kernel.ports.set_node_id(1000);
    let buf = map_scratch(&mut kernel, 0x400);
    let port = kernel.ports.allocate_send_receive(PortKind::Generic);
    assert!(kernel.ports.set_qlimit(port, 256));
    let info = buf + 0x100;
    let count = buf + 0x120;
    put(&mut kernel, info, &[0u8; 4]);
    put(&mut kernel, count, &1u32.to_le_bytes());

    let state = call_mach(
        &mut kernel,
        MACH_PORT_GET_ATTRIBUTES,
        &[
            u64::from(crate::ports::TASK_SELF_PORT),
            u64::from(port),
            1,
            info,
            count,
        ],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, info), 256);
    assert_eq!(read_u32_guest(&kernel, count), 1);

    put(&mut kernel, buf, &[0u8; 0x100]);
    put(&mut kernel, buf + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
    put(&mut kernel, buf + 32, &port.to_le_bytes());
    put(&mut kernel, buf + 36, &1u32.to_le_bytes());
    put(&mut kernel, buf + 40, &1u32.to_le_bytes());
    put(&mut kernel, buf + 44, &3u32.to_le_bytes());
    let state = kobject_call(
        &mut kernel,
        buf,
        48,
        44,
        crate::ports::TASK_SELF_PORT,
        3218,
        false,
        0,
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 36);
    assert_eq!(read_i32_guest(&kernel, buf + 20), 3318);
    assert_eq!(read_i32_guest(&kernel, buf + 32), 0);
    assert_eq!(kernel.ports.qlimit(port), Some(3));
}

#[test]
fn mach_port_get_context_mig_3228_returns_stored_context() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/sbin/parent");
    kernel.ports.set_node_id(1000);
    let buf = map_scratch(&mut kernel, 0x400);
    let port = kernel.ports.construct_port(
        crate::abi::MPO_CONTEXT_AS_GUARD | crate::abi::MPO_QLIMIT,
        0x40,
        0x1234_5678_9abc_def0,
    );
    assert!(port != 0);

    put(&mut kernel, buf, &[0u8; 0x100]);
    put(&mut kernel, buf + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
    put(&mut kernel, buf + 32, &port.to_le_bytes());
    let state = kobject_call(
        &mut kernel,
        buf,
        36,
        52,
        crate::ports::TASK_SELF_PORT,
        3228,
        false,
        0,
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 44);
    assert_eq!(read_i32_guest(&kernel, buf + 20), 3328);
    assert_eq!(read_i32_guest(&kernel, buf + 32), 0);
    assert_eq!(
        u64::from_le_bytes(kernel.memory.read_bytes(buf + 36, 8).unwrap()[..].try_into().unwrap()),
        0x1234_5678_9abc_def0
    );

    // An unknown port name reports KERN_INVALID_NAME in the MIG reply.
    put(&mut kernel, buf + 32, &0xdead_beefu32.to_le_bytes());
    let state = kobject_call(
        &mut kernel,
        buf,
        36,
        52,
        crate::ports::TASK_SELF_PORT,
        3228,
        false,
        0,
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32_guest(&kernel, buf + 32), crate::abi::KERN_INVALID_NAME as i32);
    assert!(!kernel.unimplemented_syscalls().contains_key("kobject_mig#3228"));
}

#[test]
fn mach_port_guard_updates_get_context_reply() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/sbin/parent");
    kernel.ports.set_node_id(1000);
    let buf = map_scratch(&mut kernel, 0x400);
    let port = kernel.ports.allocate();
    assert_eq!(
        kernel.ports.guard_port(port, 0xDEAD_BEEF_CAFE_BABE, false),
        KERN_SUCCESS
    );

    put(&mut kernel, buf, &[0u8; 0x100]);
    put(&mut kernel, buf + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
    put(&mut kernel, buf + 32, &port.to_le_bytes());
    let state = kobject_call(
        &mut kernel,
        buf,
        36,
        52,
        crate::ports::TASK_SELF_PORT,
        3228,
        false,
        0,
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32_guest(&kernel, buf + 32), 0);
    assert_eq!(
        u64::from_le_bytes(kernel.memory.read_bytes(buf + 36, 8).unwrap()[..].try_into().unwrap()),
        0xDEAD_BEEF_CAFE_BABE
    );

    assert_eq!(
        kernel.ports.unguard_port(port, 0xDEAD_BEEF_CAFE_BABE),
        KERN_SUCCESS
    );
    assert_eq!(kernel.ports.object_context(port), Some(0));
}
