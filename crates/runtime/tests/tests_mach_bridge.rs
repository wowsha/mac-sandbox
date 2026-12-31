//! Cross-worker Mach IPC + bootstrap integration tests using the real
//! loopback broker and two independent worker kernels.

use std::time::{Duration, Instant};

use macsandbox_arch::GuestState;
use macsandbox_kernel::abi::*;
use macsandbox_kernel::{Kernel, SyscallOutcome, TASK_SELF_PORT};
use macsandbox_loader::MachO;
use macsandbox_runtime::{MachBridgeClient, MachBroker, Sandbox};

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

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_bytes(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_bytes(kernel: &Kernel, addr: u64, len: usize) -> Vec<u8> {
    kernel
        .memory
        .read_bytes(addr, len)
        .expect("guest read")
        .to_vec()
}

fn read_u32(kernel: &Kernel, addr: u64) -> u32 {
    u32::from_le_bytes(read_bytes(kernel, addr, 4).try_into().unwrap())
}

fn read_i32(kernel: &Kernel, addr: u64) -> i32 {
    i32::from_le_bytes(read_bytes(kernel, addr, 4).try_into().unwrap())
}

fn write_header(
    kernel: &mut Kernel,
    addr: u64,
    bits: u32,
    size: u32,
    remote: u32,
    local: u32,
    id: i32,
) {
    let mut h = [0u8; 24];
    h[0..4].copy_from_slice(&bits.to_le_bytes());
    h[4..8].copy_from_slice(&size.to_le_bytes());
    h[8..12].copy_from_slice(&remote.to_le_bytes());
    h[12..16].copy_from_slice(&local.to_le_bytes());
    h[20..24].copy_from_slice(&id.to_le_bytes());
    write_bytes(kernel, addr, &h);
}

fn new_worker(broker: &MachBroker, node: u32, pid: i32) -> Kernel {
    let mut kernel = Kernel::new();
    kernel.set_process(pid, 1, "/bin/test");
    let client = MachBridgeClient::connect(&broker.endpoint(), node, pid).expect("connect");
    kernel.set_mach_bridge(Box::new(client));
    kernel
}

fn alloc_receive(kernel: &mut Kernel) -> u32 {
    let cell = map_scratch(kernel, 0x100);
    let st = call_mach(
        kernel,
        MACH_PORT_ALLOCATE,
        &[TASK_SELF_PORT as u64, MACH_PORT_RIGHT_RECEIVE as u64, cell],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);
    read_u32(kernel, cell)
}

fn send_message(kernel: &mut Kernel, buf: u64, size: u32) -> u64 {
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[buf, MACH_SEND_MSG, size as u64, 0, 0, 0, 0],
    );
    st.x[0]
}

fn recv_message_wait(kernel: &mut Kernel, rcv_name: u32, rcv: u64, size: u32) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        kernel.poll_mach_bridge();
        let st = call_mach(
            kernel,
            MACH_MSG_TRAP,
            &[rcv, MACH_RCV_MSG, 0, size as u64, rcv_name as u64, 0, 0],
        );
        if st.x[0] == MACH_MSG_SUCCESS {
            return MACH_MSG_SUCCESS;
        }
        if Instant::now() >= deadline {
            panic!("receive timed out on {rcv_name} (last {:#x})", st.x[0]);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn cross_process_message_reply_port_and_dead_name() {
    let broker = MachBroker::start().expect("broker");
    let mut a = new_worker(&broker, 1, 101);
    let mut b = new_worker(&broker, 2, 102);

    // A owns a service port; B gets a send right to its global id.
    let port_a = alloc_receive(&mut a);
    let gid_a = a.ports.object_gid(port_a).expect("a gid");
    let send_a = b
        .ports
        .materialize_right_for_gid(gid_a, MACH_MSG_TYPE_COPY_SEND)
        .expect("b send right");
    // B creates a reply port (receive only, like mach_reply_port).
    let st = call_mach(&mut b, MACH_REPLY_PORT, &[]);
    let reply_b = st.x[0] as u32;

    let msg_b = map_scratch(&mut b, 0x4000);
    let size = 32u32;
    let bits = MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8);
    write_header(&mut b, msg_b, bits, size, send_a, reply_b, 777);
    write_bytes(&mut b, msg_b + 24, b"pingpong");
    assert_eq!(send_message(&mut b, msg_b, size), MACH_MSG_SUCCESS);

    // A receives the message; the remote field is a send-once name for B's
    // reply port (a right transferred across workers).
    let rcv_a = map_scratch(&mut a, 0x4000);
    recv_message_wait(&mut a, port_a, rcv_a, size + 8);
    let recv_bits = read_u32(&a, rcv_a);
    // The receiver owns the transferred reply right, so MAKE_SEND_ONCE is
    // reported as MOVE_SEND_ONCE on copyout.
    assert_eq!(
        recv_bits & MACH_MSGH_BITS_REMOTE_MASK,
        MACH_MSG_TYPE_MOVE_SEND_ONCE
    );
    assert_eq!((recv_bits & MACH_MSGH_BITS_LOCAL_MASK) >> 8, MACH_MSG_TYPE_MOVE_SEND);
    let reply_name_a = read_u32(&a, rcv_a + 8);
    assert_ne!(reply_name_a, 0);
    assert_eq!(read_u32(&a, rcv_a + 12), port_a);
    assert_eq!(read_i32(&a, rcv_a + 20), 777);
    assert_eq!(read_bytes(&a, rcv_a + 24, 8), b"pingpong");

    // A replies on the transferred send-once right; B receives on reply_b.
    let reply_buf = map_scratch(&mut a, 0x4000);
    write_header(
        &mut a,
        reply_buf,
        MACH_MSG_TYPE_MOVE_SEND_ONCE,
        32,
        reply_name_a,
        0,
        778,
    );
    write_bytes(&mut a, reply_buf + 24, b"pongpong");
    assert_eq!(send_message(&mut a, reply_buf, 32), MACH_MSG_SUCCESS);
    let rcv_b = map_scratch(&mut b, 0x4000);
    recv_message_wait(&mut b, reply_b, rcv_b, 40);
    assert_eq!(read_i32(&b, rcv_b + 20), 778);
    assert_eq!(read_bytes(&b, rcv_b + 24, 8), b"pongpong");
    // The send-once right was consumed by the reply destination.
    assert!(!a.ports.has_send_once(reply_name_a));

    // Dead-name semantics: A holds a send right to a port owned by B. When B
    // exits, the broker broadcasts NODE_DIED and A's right becomes a dead name
    // and fires the registered dead-name notification.
    let svc_b = alloc_receive(&mut b);
    let gid_b = b.ports.object_gid(svc_b).expect("b gid");
    let remote_send = a
        .ports
        .materialize_right_for_gid(gid_b, MACH_MSG_TYPE_COPY_SEND)
        .expect("a send right to b");
    let notify_a = alloc_receive(&mut a);
    let prev_cell = map_scratch(&mut a, 0x100);
    let st = call_mach(
        &mut a,
        MACH_PORT_REQUEST_NOTIFICATION,
        &[
            TASK_SELF_PORT as u64,
            remote_send as u64,
            MACH_NOTIFY_DEAD_NAME as u64,
            0,
            notify_a as u64,
            MACH_MSG_TYPE_MAKE_SEND_ONCE as u64,
            prev_cell,
        ],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);
    drop(b);
    broker.node_exited(2);
    // Poll via a harmless syscall after the broker broadcast lands.
    let deadline = Instant::now() + Duration::from_secs(3);
    let type_cell = map_scratch(&mut a, 0x100);
    loop {
        let st = call_mach(
            &mut a,
            MACH_PORT_TYPE,
            &[TASK_SELF_PORT as u64, remote_send as u64, type_cell],
        );
        if st.x[0] == KERN_SUCCESS && read_u32(&a, type_cell) == MACH_PORT_TYPE_DEAD_NAME {
            break;
        }
        assert!(Instant::now() < deadline, "right did not become a dead name");
        std::thread::sleep(Duration::from_millis(5));
    }
    let notify_buf = map_scratch(&mut a, 0x4000);
    recv_message_wait(&mut a, notify_a, notify_buf, 64);
    assert_eq!(read_i32(&a, notify_buf + 20), MACH_NOTIFY_DEAD_NAME);
    assert_eq!(read_u32(&a, notify_buf + 32), remote_send);
}

#[test]
fn in_place_exec_keeps_bootstrap_port_and_bridge() {
    let bytes = macsandbox_fixture::hello_macho("hi").expect("fixture macho");
    let macho = MachO::parse(bytes).expect("parse fixture");
    let mut sandbox = Sandbox::from_macho(&macho).expect("sandbox");
    sandbox
        .kernel
        .set_process(1000, 1, "/bin/test");
    let broker = MachBroker::start().expect("broker");
    let client = MachBridgeClient::connect(&broker.endpoint(), 7, 1000).expect("connect");
    sandbox.kernel.set_mach_bridge(Box::new(client));
    let bootstrap_gid = sandbox.kernel.ensure_task_bootstrap_port();
    let (status, svc_port) = sandbox.kernel.bootstrap_check_in_alloc("com.example.exec");
    assert_eq!(status, 0);
    assert_ne!(bootstrap_gid, 0);
    let svc_gid = sandbox.kernel.ports.object_gid(svc_port).expect("svc gid");
    let bootstrap_name = sandbox
        .kernel
        .set_task_bootstrap_gid(bootstrap_gid);
    assert_ne!(bootstrap_name, 0);

    // In-place exec resets guest memory but must keep the kernel port table,
    // bridge node identity, bootstrap special port and bootstrapped services.
    sandbox.reset_for_exec();
    assert!(sandbox.kernel.has_mach_bridge());
    assert_eq!(sandbox.kernel.mach_node_id, 7);
    assert_eq!(sandbox.kernel.task_bootstrap_gid(), Some(bootstrap_gid));
    assert!(sandbox.kernel.ports.is_valid(svc_port));
    assert_eq!(sandbox.kernel.ports.object_gid(svc_port), Some(svc_gid));
    // Another worker can still resolve the checked-in service after the exec.
    let mut other = new_worker(&broker, 8, 1008);
    let looked_up = other
        .bootstrap_look_up("com.example.exec")
        .expect("lookup after exec");
    assert_eq!(other.ports.object_gid(looked_up), Some(svc_gid));
}

#[test]
fn cross_process_root_bootstrap_gid_publish_and_client_reachability() {
    let broker = MachBroker::start().expect("broker");
    let mut launchd = new_worker(&broker, 1, 1);
    let root = alloc_receive(&mut launchd);
    let root_gid = launchd.ports.object_gid(root).expect("root gid");

    // launchd publishes its root bootstrap port with task_set_special_port(4)
    // (task MIG 3410); the shared broker stores the gid.
    let req = map_scratch(&mut launchd, 0x200);
    write_bytes(&mut launchd, req + 28, &root.to_le_bytes());
    write_bytes(&mut launchd, req + 48, &4u32.to_le_bytes());
    let options = MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL;
    let bits = MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND;
    let st = call_mach(
        &mut launchd,
        MACH_MSG2_TRAP,
        &[
            req,
            options,
            (52u64 << 32) | u64::from(bits),
            u64::from(TASK_SELF_PORT),
            u64::from(3410u32) << 32,
            1,
            64,
            0,
        ],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);

    // An independent top-level client binds its TASK_BOOTSTRAP_PORT to the
    // published gid and can send to launchd's root port through the broker.
    let mut client = new_worker(&broker, 2, 1000);
    assert_eq!(client.ensure_task_bootstrap_port(), root_gid);
    let client_boot = client
        .ports
        .materialize_right_for_gid(root_gid, MACH_MSG_TYPE_COPY_SEND)
        .expect("client bootstrap send right");
    let msg = map_scratch(&mut client, 0x400);
    write_header(
        &mut client,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        32,
        client_boot,
        0,
        4242,
    );
    write_bytes(&mut client, msg + 24, b"boot");
    assert_eq!(send_message(&mut client, msg, 32), MACH_MSG_SUCCESS);
    let rcv = map_scratch(&mut launchd, 0x400);
    recv_message_wait(&mut launchd, root, rcv, 40);
    assert_eq!(read_i32(&launchd, rcv + 20), 4242);
    assert_eq!(read_bytes(&launchd, rcv + 24, 4), b"boot");
}

#[test]
fn cross_process_port_destroy_broadcasts_dead_name() {
    let broker = MachBroker::start().expect("broker");
    let mut a = new_worker(&broker, 1, 301);
    let mut b = new_worker(&broker, 2, 302);

    let svc_b = alloc_receive(&mut b);
    let gid_b = b.ports.object_gid(svc_b).expect("gid");
    let send_a = a
        .ports
        .materialize_right_for_gid(gid_b, MACH_MSG_TYPE_COPY_SEND)
        .expect("a send right");
    assert!(a.ports.has_send(send_a));

    // Destroy the receive right on B; the kernel reports PORT_DIED to the
    // broker, which broadcasts it to A.
    assert_eq!(b.ports.mod_refs(svc_b, MACH_PORT_RIGHT_RECEIVE, -1), KERN_SUCCESS);
    b.poll_mach_bridge();
    let cell = map_scratch(&mut a, 0x100);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let st = call_mach(
            &mut a,
            MACH_PORT_TYPE,
            &[TASK_SELF_PORT as u64, send_a as u64, cell],
        );
        if st.x[0] == KERN_SUCCESS && read_u32(&a, cell) == MACH_PORT_TYPE_DEAD_NAME {
            break;
        }
        assert!(Instant::now() < deadline, "remote right did not die");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn cross_process_port_descriptors_transfer_rights_and_port_sets() {
    let broker = MachBroker::start().expect("broker");
    let mut a = new_worker(&broker, 1, 201);
    let mut b = new_worker(&broker, 2, 202);

    let inbox_a = alloc_receive(&mut a);
    let inbox_gid = a.ports.object_gid(inbox_a).expect("inbox gid");
    let send_inbox = b
        .ports
        .materialize_right_for_gid(inbox_gid, MACH_MSG_TYPE_COPY_SEND)
        .expect("b send right to inbox a");
    let svc_b = alloc_receive(&mut b);
    let gid_svc = b.ports.object_gid(svc_b).expect("svc gid");
    let send_svc_b = b
        .ports
        .materialize_right_for_gid(gid_svc, MACH_MSG_TYPE_COPY_SEND)
        .expect("separate send right");

    // B sends a complex message with a MOVE_SEND port descriptor naming its
    // service right; A receives a rewritten local send right.
    let msg_b = map_scratch(&mut b, 0x4000);
    let size = 48u32;
    let bits = MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND;
    write_header(&mut b, msg_b, bits, size, send_inbox, 0, 900);
    write_bytes(&mut b, msg_b + 24, &1u32.to_le_bytes()); // desc count
    let mut desc = [0u8; 12];
    desc[0..4].copy_from_slice(&send_svc_b.to_le_bytes());
    desc[8..12].copy_from_slice(&(MACH_MSG_TYPE_MOVE_SEND << 16).to_le_bytes());
    write_bytes(&mut b, msg_b + 28, &desc);
    write_bytes(&mut b, msg_b + 40, b"xfer");
    assert_eq!(send_message(&mut b, msg_b, size), MACH_MSG_SUCCESS);
    // MOVE_SEND consumed the send right; B's receive right remains.
    assert!(!b.ports.has_send(send_svc_b));
    assert!(b.ports.has_receive(svc_b));

    let rcv_a = map_scratch(&mut a, 0x4000);
    recv_message_wait(&mut a, inbox_a, rcv_a, size + 8);
    assert_eq!(read_i32(&a, rcv_a + 20), 900);
    let transferred = read_u32(&a, rcv_a + 28);
    assert_ne!(transferred, 0);
    assert!(a.ports.has_send(transferred));
    // A can now send to the transferred right; B receives on its receive port.
    let a_msg = map_scratch(&mut a, 0x4000);
    write_header(
        &mut a,
        a_msg,
        MACH_MSG_TYPE_COPY_SEND,
        32,
        transferred,
        0,
        901,
    );
    write_bytes(&mut a, a_msg + 24, b"hello");
    assert_eq!(send_message(&mut a, a_msg, 32), MACH_MSG_SUCCESS);
    let rcv_b = map_scratch(&mut b, 0x4000);
    recv_message_wait(&mut b, svc_b, rcv_b, 40);
    assert_eq!(read_i32(&b, rcv_b + 20), 901);
    assert_eq!(read_bytes(&b, rcv_b + 24, 5), b"hello");

    // MOVE_RECEIVE descriptor: B transfers a receive right to A, while B
    // keeps a preexisting send right. The broker owner override routes B's
    // later send to A's newly received port.
    let moved_b = alloc_receive(&mut b);
    let gid_moved = b.ports.object_gid(moved_b).expect("moved gid");
    let keep_send_b = b
        .ports
        .materialize_right_for_gid(gid_moved, MACH_MSG_TYPE_COPY_SEND)
        .expect("keep send");
    let msg2 = map_scratch(&mut b, 0x4000);
    write_header(&mut b, msg2, bits, size, send_inbox, 0, 902);
    write_bytes(&mut b, msg2 + 24, &1u32.to_le_bytes());
    let mut desc2 = [0u8; 12];
    desc2[0..4].copy_from_slice(&moved_b.to_le_bytes());
    desc2[8..12].copy_from_slice(&(MACH_MSG_TYPE_MOVE_RECEIVE << 16).to_le_bytes());
    write_bytes(&mut b, msg2 + 28, &desc2);
    write_bytes(&mut b, msg2 + 40, b"move");
    assert_eq!(send_message(&mut b, msg2, size), MACH_MSG_SUCCESS);
    assert!(!b.ports.has_receive(moved_b));
    let rcv2_a = map_scratch(&mut a, 0x4000);
    recv_message_wait(&mut a, inbox_a, rcv2_a, size + 8);
    let moved_name_a = read_u32(&a, rcv2_a + 28);
    assert!(a.ports.has_receive(moved_name_a));
    // B sends through its kept send right; broker owner override routes to A.
    let b_send = map_scratch(&mut b, 0x4000);
    write_header(
        &mut b,
        b_send,
        MACH_MSG_TYPE_COPY_SEND,
        32,
        keep_send_b,
        0,
        903,
    );
    write_bytes(&mut b, b_send + 24, b"moved!");
    assert_eq!(send_message(&mut b, b_send, 32), MACH_MSG_SUCCESS);
    let moved_rcv = map_scratch(&mut a, 0x4000);
    recv_message_wait(&mut a, moved_name_a, moved_rcv, 40);
    assert_eq!(read_i32(&a, moved_rcv + 20), 903);
    assert_eq!(read_bytes(&a, moved_rcv + 24, 6), b"moved!");

    // Port set receive: A inserts the moved receive right into a local port
    // set, then B sends another message; receive on the port-set name finds it.
    let cell = map_scratch(&mut a, 0x100);
    let st = call_mach(
        &mut a,
        MACH_PORT_ALLOCATE,
        &[TASK_SELF_PORT as u64, MACH_PORT_RIGHT_PORT_SET as u64, cell],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);
    let pset_a = read_u32(&a, cell);
    let st = call_mach(
        &mut a,
        MACH_PORT_INSERT_MEMBER,
        &[TASK_SELF_PORT as u64, moved_name_a as u64, pset_a as u64],
    );
    assert_eq!(st.x[0], KERN_SUCCESS, "insert member failed");
    write_header(&mut b, b_send, MACH_MSG_TYPE_COPY_SEND, 32, keep_send_b, 0, 904);
    write_bytes(&mut b, b_send + 24, b"setmsg");
    assert_eq!(send_message(&mut b, b_send, 32), MACH_MSG_SUCCESS);
    let set_rcv = map_scratch(&mut a, 0x4000);
    recv_message_wait(&mut a, pset_a, set_rcv, 40);
    assert_eq!(read_i32(&a, set_rcv + 20), 904);
    assert_eq!(read_bytes(&a, set_rcv + 24, 6), b"setmsg");
}

#[test]
fn cross_process_bootstrap_registry_and_inherited_bootstrap_port() {
    let broker = MachBroker::start().expect("broker");
    let mut launchd = new_worker(&broker, 1, 1);
    launchd.uid = 0;
    launchd.euid = 0;
    let mut child = new_worker(&broker, 2, 55);
    assert_eq!(child.uid, 501);

    // launchd owns the bootstrap port; child inherits its gid as TASK_BOOTSTRAP_PORT.
    let bootstrap_gid = launchd.ensure_task_bootstrap_port();
    assert_ne!(bootstrap_gid, 0);
    child.inherit_task_bootstrap_gid(bootstrap_gid);
    assert_eq!(child.task_bootstrap_gid(), Some(bootstrap_gid));
    let child_bootstrap_name = child
        .ports
        .materialize_right_for_gid(bootstrap_gid, MACH_MSG_TYPE_COPY_SEND)
        .expect("bootstrap send right");
    assert!(child.ports.has_send(child_bootstrap_name));

    // Service checks in on launchd/worker A, client B looks it up globally.
    let (status, svc_a) = launchd.bootstrap_check_in_alloc("com.example.xpc.svc");
    assert_eq!(status, 0);
    assert_ne!(svc_a, 0);
    let looked_up = child
        .bootstrap_look_up("com.example.xpc.svc")
        .expect("global lookup");
    assert!(child.ports.has_send(looked_up));

    // A message sent to the looked-up right crosses to the service owner.
    let msg = map_scratch(&mut child, 0x4000);
    write_header(&mut child, msg, MACH_MSG_TYPE_COPY_SEND, 32, looked_up, 0, 4242);
    write_bytes(&mut child, msg + 24, b"xpc!");
    assert_eq!(send_message(&mut child, msg, 32), MACH_MSG_SUCCESS);
    let rcv = map_scratch(&mut launchd, 0x4000);
    recv_message_wait(&mut launchd, svc_a, rcv, 40);
    assert_eq!(read_i32(&launchd, rcv + 20), 4242);

    // Duplicate check-in is rejected, unknown lookups fail.
    let dup = launchd.bootstrap_check_in("com.example.xpc.svc", svc_a);
    assert_eq!(dup, 1103); // BOOTSTRAP_SERVICE_ACTIVE
    assert_eq!(
        child.bootstrap_look_up("com.example.missing"),
        Err(1102) // BOOTSTRAP_UNKNOWN_SERVICE
    );

    // The bootstrap special port survives an in-place exec (runtime only
    // resets memory; kernel port/special-port tables are untouched).
    let saved = child.task_bootstrap_gid();
    assert_eq!(saved, Some(bootstrap_gid));
    let type_cell = map_scratch(&mut child, 0x100);
    let st = call_mach(
        &mut child,
        MACH_PORT_TYPE,
        &[TASK_SELF_PORT as u64, child_bootstrap_name as u64, type_cell],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);

    // Synthetic bootstrap MIG look_up: child sends a MIG request to the
    // inherited bootstrap port and receives a reply descriptor with a usable
    // send right for the service.
    let req = map_scratch(&mut child, 0x4000);
    let reply_port = call_mach(&mut child, MACH_REPLY_PORT, &[]).x[0] as u32;
    let size = 160u32;
    let bits = MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8);
    write_header(&mut child, req, bits, size, child_bootstrap_name, reply_port, 105);
    write_bytes(&mut child, req + 24, &[0, 0, 0, 0, 1, 0, 0, 0]);
    let mut name_buf = [0u8; 128];
    name_buf[.."com.example.xpc.svc".len()].copy_from_slice(b"com.example.xpc.svc");
    write_bytes(&mut child, req + 32, &name_buf);
    assert_eq!(send_message(&mut child, req, size), MACH_MSG_SUCCESS);
    let reply_buf = map_scratch(&mut child, 0x4000);
    recv_message_wait(&mut child, reply_port, reply_buf, 64);
    // Copyout swaps the reply's MOVE_SEND_ONCE destination into the local
    // port bits (0x12 << 8).
    assert_eq!(read_u32(&child, reply_buf), 0x8000_1200);
    assert_eq!(read_u32(&child, reply_buf + 12), reply_port);
    assert_eq!(read_u32(&child, reply_buf + 24), 1); // descriptor count
    let reply_port_name = read_u32(&child, reply_buf + 28);
    assert!(child.ports.has_send(reply_port_name));
}

#[test]
fn bootstrap_checkin_receive_release_keeps_real_window_service_provider() {
    let broker = MachBroker::start().expect("broker");
    let mut provider = new_worker(&broker, 3, 1000);
    provider.uid = 0;
    provider.euid = 0;
    let mut client = new_worker(&broker, 4, 1001);
    client.uid = 0;
    client.euid = 0;

    // Before check-in, the broker resolves the standalone WindowServer helper
    // to its reserved synthetic fallback.
    let fallback = client
        .bootstrap_look_up("com.apple.iohideventsystem")
        .expect("synthetic fallback before check-in");
    assert_eq!(
        client.ports.object_gid(fallback),
        Some(macsandbox_kernel::window_services::IOHID_EVENTS_SYNTHETIC_GID)
    );

    let (status, service_port) = provider.bootstrap_check_in_alloc("com.apple.iohideventsystem");
    assert_eq!(status, 0);
    assert_ne!(service_port, 0);
    let service_gid = provider
        .ports
        .object_gid(service_port)
        .expect("provider service gid");

    // IOHIDEventSystemCreate releases the returned receive right immediately
    // after bootstrap_check_in3; the pinned service stays registered instead
    // of sending PORT_DIED and falling back to the synthetic endpoint.
    assert_eq!(
        provider
            .ports
            .mod_refs(service_port, MACH_PORT_RIGHT_RECEIVE, -1),
        KERN_SUCCESS
    );
    assert!(provider.ports.has_receive(service_port));
    provider.poll_mach_bridge();

    let looked_up = client
        .bootstrap_look_up("com.apple.iohideventsystem")
        .expect("real provider lookup after check-in receive release");
    assert_eq!(client.ports.object_gid(looked_up), Some(service_gid));

    // The pinned receive right still accepts messages from the client.
    let msg = map_scratch(&mut client, 0x1000);
    write_header(
        &mut client,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        32,
        looked_up,
        0,
        0x5151,
    );
    write_bytes(&mut client, msg + 24, b"pinned!!");
    assert_eq!(send_message(&mut client, msg, 32), MACH_MSG_SUCCESS);
    let rcv = map_scratch(&mut provider, 0x1000);
    recv_message_wait(&mut provider, service_port, rcv, 40);
    assert_eq!(read_i32(&provider, rcv + 20), 0x5151);
    assert_eq!(read_bytes(&provider, rcv + 24, 8), b"pinned!!");
}
