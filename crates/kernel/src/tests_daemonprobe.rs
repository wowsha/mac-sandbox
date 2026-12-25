//! Tests for the standalone daemon bootstrap harness: installing a process
//! bootstrap port and publishing it through the `mach_ports_lookup3` stash so
//! libxpc/xpcproxy/early daemons can reach the synthetic bootstrap service.

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::ports::TASK_SELF_PORT;
use crate::*;

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_u32(kernel: &Kernel, addr: u64) -> u32 {
    kernel.memory.read_u32(addr).expect("mapped u32")
}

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
fn standalone_bootstrap_ports_expose_bootstrap_port_and_stash() {
    let mut kernel = Kernel::new();
    // The CLI attaches a Mach bridge/node id before installing the standalone
    // bootstrap port; gids only exist once a node id is assigned.
    kernel.ports.set_node_id(1);
    assert!(kernel.task_bootstrap_gid().is_none());
    assert_eq!(kernel.registered_ports, [0, 0, 0]);

    let port = kernel.install_standalone_bootstrap_ports();
    assert_ne!(port, MACH_PORT_NULL);
    assert_eq!(kernel.registered_ports[0], port);
    assert_eq!(kernel.registered_ports[1], 0);
    assert_eq!(kernel.registered_ports[2], 0);
    let gid = kernel.task_bootstrap_gid().expect("bootstrap gid");
    assert_ne!(gid, 0);

    // A second call is idempotent and does not allocate a new port.
    assert_eq!(kernel.install_standalone_bootstrap_ports(), port);
    assert_eq!(kernel.registered_ports[0], port);

    let buf = map_scratch(&mut kernel, 0x1000);

    // _kernelrpc_mach_ports_lookup3 (3404): xpcproxy expects slot 0 to be a
    // non-null bootstrap port right.
    write(&mut kernel, buf, &[0u8; 256]);
    let st = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3404, 24, 128);
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert_eq!(read_u32(&kernel, buf), 0x8000_0012);
    assert_eq!(read_u32(&kernel, buf + 24), 3);
    assert_eq!(read_u32(&kernel, buf + 28), port);
    assert_eq!(read_u32(&kernel, buf + 36) >> 16, 17);

    // task_get_special_port(TASK_BOOTSTRAP_PORT == 4) (3409) returns a
    // materialized send right to the same bootstrap object.
    write(&mut kernel, buf, &[0u8; 256]);
    write(&mut kernel, buf + 28, &1u8.to_le_bytes());
    write(&mut kernel, buf + 32, &4u32.to_le_bytes());
    let st = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3409, 36, 128);
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert_eq!(read_u32(&kernel, buf), 0x8000_0012);
    assert_eq!(read_u32(&kernel, buf + 24), 1);
    let special = read_u32(&kernel, buf + 28);
    assert_ne!(special, MACH_PORT_NULL);
    assert_eq!(read_u32(&kernel, buf + 36) >> 16, 17);
    assert_eq!(
        kernel.ports.object_gid(special),
        Some(gid),
        "special port reply refers to the bootstrap object"
    );

    // The installed bootstrap object is usable by the synthetic service
    // registry even in a standalone kernel without a process bridge.
    let (status, service_port) = kernel.bootstrap_check_in_alloc("com.example.standalone");
    assert_eq!(status, 0);
    assert_ne!(service_port, MACH_PORT_NULL);
    let looked_up = kernel
        .bootstrap_look_up("com.example.standalone")
        .expect("lookup checked-in service");
    assert!(kernel.ports.is_valid(looked_up));
    assert_eq!(kernel.unimplemented_total(), 0);
}
