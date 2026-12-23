//! Cross-worker integration tests for the synthetic notification center:
//! broker-hosted shared state, bootstrap resolution, register/check/post/set/
//! get and Mach-port notification delivery across two worker kernels.

use std::time::{Duration, Instant};

use macsandbox_arch::GuestState;
use macsandbox_kernel::abi::*;
use macsandbox_kernel::notify::{
    self, ClientId, NOTIFY_SERVICE_NAME, NOTIFY_STATUS_OK, NOTIFY_SYNTHETIC_GID, msg,
};
use macsandbox_kernel::{Kernel, SyscallOutcome, TASK_SELF_PORT};
use macsandbox_runtime::{MachBridgeClient, MachBroker};

const NDR: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];

fn call_mach(kernel: &mut Kernel, trap: u32, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = (-(trap as i64)) as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    assert_eq!(kernel.handle_syscall(&mut state), SyscallOutcome::Continue);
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

fn new_worker(broker: &MachBroker, node: u32, pid: i32) -> Kernel {
    let mut kernel = Kernel::new();
    kernel.set_process(pid, 1, "/bin/notify-test");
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

fn reply_port(kernel: &mut Kernel) -> u32 {
    call_mach(kernel, MACH_REPLY_PORT, &[]).x[0] as u32
}

fn string_args(name: &str, tail: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&((name.len() + 1) as u32).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(tail);
    out
}

fn write_request(
    kernel: &mut Kernel,
    buf: u64,
    bits: u32,
    remote: u32,
    local: u32,
    id: i32,
    body: &[u8],
) -> usize {
    let size = 24 + body.len();
    let mut bytes = vec![0u8; size];
    bytes[0..4].copy_from_slice(&bits.to_le_bytes());
    bytes[4..8].copy_from_slice(&(size as u32).to_le_bytes());
    bytes[8..12].copy_from_slice(&remote.to_le_bytes());
    bytes[12..16].copy_from_slice(&local.to_le_bytes());
    bytes[20..24].copy_from_slice(&id.to_le_bytes());
    bytes[24..].copy_from_slice(body);
    write_bytes(kernel, buf, &bytes);
    size
}

fn send_raw(kernel: &mut Kernel, buf: u64, size: usize) -> u64 {
    call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[buf, MACH_SEND_MSG, size as u64, 0, 0, 0, 0],
    )
    .x[0]
}

fn recv_raw(kernel: &mut Kernel, rcv_name: u32, buf: u64, size: u32) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        kernel.poll_mach_bridge();
        let st = call_mach(
            kernel,
            MACH_MSG_TRAP,
            &[buf, MACH_RCV_MSG, 0, size as u64, rcv_name as u64, 0, 0],
        );
        if st.x[0] == MACH_MSG_SUCCESS {
            return st.x[0];
        }
        assert!(
            Instant::now() < deadline,
            "receive timed out on {rcv_name:#x} (last {:#x})",
            st.x[0]
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn notify_service_port(kernel: &mut Kernel) -> u32 {
    let port = kernel
        .bootstrap_look_up(NOTIFY_SERVICE_NAME)
        .expect("notification center lookup");
    assert_eq!(kernel.ports.object_gid(port), Some(NOTIFY_SYNTHETIC_GID));
    port
}

fn two_way_request(
    kernel: &mut Kernel,
    service: u32,
    id: i32,
    body: &[u8],
    rcv_size: u32,
) -> Vec<u8> {
    let rp = reply_port(kernel);
    let req_buf = map_scratch(kernel, 0x800);
    let size = write_request(
        kernel,
        req_buf,
        MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8),
        service,
        rp,
        id,
        body,
    );
    assert_eq!(send_raw(kernel, req_buf, size), MACH_MSG_SUCCESS);
    let rcv_buf = map_scratch(kernel, 0x800);
    recv_raw(kernel, rp, rcv_buf, rcv_size);
    read_bytes(kernel, rcv_buf, rcv_size as usize)
}

fn one_way_request(kernel: &mut Kernel, service: u32, id: i32, body: &[u8]) {
    let req_buf = map_scratch(kernel, 0x800);
    let size = write_request(
        kernel,
        req_buf,
        MACH_MSG_TYPE_COPY_SEND,
        service,
        0,
        id,
        body,
    );
    assert_eq!(send_raw(kernel, req_buf, size), MACH_MSG_SUCCESS);
}

fn simple_body(name: &str, tail: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&NDR);
    body.extend_from_slice(&string_args(name, tail));
    body
}

fn complex_body(port: u32, disposition: u32, name: &str, tail: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&port.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&((disposition << 16) & 0xffff_0000).to_le_bytes());
    body.extend_from_slice(&NDR);
    body.extend_from_slice(&string_args(name, tail));
    body
}

fn reply_id(reply: &[u8]) -> i32 {
    read_i32_bytes(reply, 20)
}

fn read_u32_bytes(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}

fn read_i32_bytes(bytes: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}

fn read_u64_bytes(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
}

#[test]
fn cross_worker_notify_state_check_and_mach_port_delivery() {
    let broker = MachBroker::start().expect("broker");
    let mut a = new_worker(&broker, 1000, 500);
    let mut b = new_worker(&broker, 1001, 501);

    // The synthetic notification center resolves through the shared broker
    // bootstrap registry and is reachable by both workers.
    let svc_a = notify_service_port(&mut a);
    let svc_b = notify_service_port(&mut b);

    // A registers a check token (1012) and gets the -1 shm fallback reply.
    let reg_check = two_way_request(
        &mut a,
        svc_a,
        msg::REGISTER_CHECK,
        &simple_body("com.example.shared", &11u32.to_le_bytes()),
        0x80,
    );
    assert_eq!(reply_id(&reg_check), msg::REGISTER_CHECK + 100);
    assert_eq!(read_u32_bytes(&reg_check, 32), 0);
    assert_eq!(read_u32_bytes(&reg_check, 36), u32::MAX);
    assert_eq!(read_u32_bytes(&reg_check, 52), NOTIFY_STATUS_OK);

    // B registers its own token for the same name (also check mode), gets a
    // server-issued name id, and sets state (1020).
    let reg_check_b = two_way_request(
        &mut b,
        svc_b,
        msg::REGISTER_CHECK,
        &simple_body("com.example.shared", &22u32.to_le_bytes()),
        0x80,
    );
    assert_eq!(reply_id(&reg_check_b), msg::REGISTER_CHECK + 100);
    let name_id = read_u64_bytes(&reg_check_b, 44);
    assert_ne!(name_id, 0);
    let mut set_tail = Vec::new();
    set_tail.extend_from_slice(&22u32.to_le_bytes());
    set_tail.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
    set_tail.extend_from_slice(&0u32.to_le_bytes());
    let set_reply = two_way_request(
        &mut b,
        svc_b,
        msg::SET_STATE,
        &simple_body_tail_only(&set_tail),
        0x80,
    );
    assert_eq!(reply_id(&set_reply), msg::SET_STATE + 100);
    assert_eq!(read_u32_bytes(&set_reply, 32), 0);
    assert_eq!(read_u64_bytes(&set_reply, 36), 0x0102_0304_0506_0708);
    assert_eq!(read_u32_bytes(&set_reply, 44), NOTIFY_STATUS_OK);

    // B posts through the cached name-id path (1009); A sees changed=1 on
    // its check token and state via get_state.
    let mut post_alt = Vec::new();
    post_alt.extend_from_slice(&NDR);
    post_alt.extend_from_slice(&name_id.to_le_bytes());
    post_alt.extend_from_slice(&0u32.to_le_bytes());
    one_way_request(&mut b, svc_b, msg::POST_ALT, &post_alt);
    let check_reply = two_way_request(
        &mut a,
        svc_a,
        msg::CHECK,
        &simple_body_tail_only(&11u32.to_le_bytes()),
        0x80,
    );
    assert_eq!(reply_id(&check_reply), msg::CHECK + 100);
    assert_eq!(read_u32_bytes(&check_reply, 32), 0);
    assert_eq!(read_u32_bytes(&check_reply, 36), 1);
    assert_eq!(read_u32_bytes(&check_reply, 40), NOTIFY_STATUS_OK);
    let get_reply = two_way_request(
        &mut a,
        svc_a,
        msg::GET_STATE,
        &simple_body_tail_only(&11u32.to_le_bytes()),
        0x80,
    );
    assert_eq!(reply_id(&get_reply), msg::GET_STATE + 100);
    assert_eq!(read_u64_bytes(&get_reply, 36), 0x0102_0304_0506_0708);
    assert_eq!(read_u32_bytes(&get_reply, 52), NOTIFY_STATUS_OK);

    // A registers a client-owned receive port (1015). B posts; the broker
    // routes a notification Mach message to A's port with msgh_id = token.
    let inbox = alloc_receive(&mut a);
    let inbox_gid = a.ports.object_gid(inbox).expect("inbox gid");
    let reg_port = complex_body(
        inbox,
        20, // MAKE_SEND
        "com.example.mach",
        &33u32.to_le_bytes(),
    );
    let req_buf = map_scratch(&mut a, 0x800);
    let size = write_request(
        &mut a,
        req_buf,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        svc_a,
        0,
        msg::REGISTER_MACH_PORT,
        &reg_port,
    );
    assert_eq!(send_raw(&mut a, req_buf, size), MACH_MSG_SUCCESS);
    one_way_request(
        &mut b,
        svc_b,
        msg::POST_SIMPLE,
        &simple_body("com.example.mach", &0u32.to_le_bytes()),
    );
    let rcv_buf = map_scratch(&mut a, 0x400);
    recv_raw(&mut a, inbox, rcv_buf, 64);
    assert_eq!(read_i32(&a, rcv_buf + 20), 33);
    assert_eq!(read_u32(&a, rcv_buf + 4), 24);
    // Delivered message's local port is A's inbox name.
    assert_eq!(read_u32(&a, rcv_buf + 12), inbox);
    let _ = inbox_gid;

    // A asks the server to allocate a dispatch receive port (1027), then B
    // posts and A receives the token on the allocated port.
    let dispatch_reply = two_way_request(
        &mut a,
        svc_a,
        msg::REGISTER_MACH_PORT_DISPATCH,
        &simple_body("com.example.dispatch2", &44u32.to_le_bytes()),
        0x80,
    );
    assert_eq!(
        reply_id(&dispatch_reply),
        msg::REGISTER_MACH_PORT_DISPATCH + 100
    );
    assert_eq!(read_u32_bytes(&dispatch_reply, 24), 1);
    assert_eq!(read_u32_bytes(&dispatch_reply, 36), 16 << 16);
    assert_eq!(read_u32_bytes(&dispatch_reply, 48), NOTIFY_STATUS_OK);
    let dispatch_port = read_u32_bytes(&dispatch_reply, 28);
    assert!(a.ports.has_receive(dispatch_port));
    one_way_request(
        &mut b,
        svc_b,
        msg::POST_SIMPLE,
        &simple_body("com.example.dispatch2", &0u32.to_le_bytes()),
    );
    recv_raw(&mut a, dispatch_port, rcv_buf, 64);
    assert_eq!(read_i32(&a, rcv_buf + 20), 44);

    // Multiplex port allocation (1025) returns another usable receive right;
    // it can be registered with 1015 and receives notifications for each token.
    let alloc_reply = two_way_request(&mut a, svc_a, msg::ALLOC_PORT, &[], 0x80);
    assert_eq!(reply_id(&alloc_reply), msg::ALLOC_PORT + 100);
    let mux_port = read_u32_bytes(&alloc_reply, 28);
    assert!(a.ports.has_receive(mux_port));
    let mux_reg = complex_body(mux_port, 20, "com.example.mux", &55u32.to_le_bytes());
    let mux_req_buf = map_scratch(&mut a, 0x800);
    let mux_size = write_request(
        &mut a,
        mux_req_buf,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        svc_a,
        0,
        msg::REGISTER_MACH_PORT,
        &mux_reg,
    );
    assert_eq!(send_raw(&mut a, mux_req_buf, mux_size), MACH_MSG_SUCCESS);
    one_way_request(
        &mut b,
        svc_b,
        msg::POST_SIMPLE,
        &simple_body("com.example.mux", &0u32.to_le_bytes()),
    );
    let mux_rcv_buf = map_scratch(&mut a, 0x400);
    recv_raw(&mut a, mux_port, mux_rcv_buf, 64);
    assert_eq!(read_i32(&a, mux_rcv_buf + 20), 55);

    // Suspending A's token (1004) suppresses delivery until resume (1005).
    let suspend_reply = two_way_request(
        &mut a,
        svc_a,
        msg::SUSPEND,
        &simple_body_tail_only(&33u32.to_le_bytes()),
        0x80,
    );
    assert_eq!(reply_id(&suspend_reply), msg::SUSPEND + 100);
    assert_eq!(read_u32_bytes(&suspend_reply, 36), NOTIFY_STATUS_OK);
    one_way_request(
        &mut b,
        svc_b,
        msg::POST_SIMPLE,
        &simple_body("com.example.mach", &0u32.to_le_bytes()),
    );
    let rcv_buf2 = map_scratch(&mut a, 0x400);
    let empty = call_mach(
        &mut a,
        MACH_MSG_TRAP,
        &[
            rcv_buf2,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            64,
            inbox as u64,
            0,
            0,
        ],
    );
    assert_ne!(
        empty.x[0], MACH_MSG_SUCCESS,
        "suspended token must not deliver"
    );
    let resume_reply = two_way_request(
        &mut a,
        svc_a,
        msg::RESUME,
        &simple_body_tail_only(&33u32.to_le_bytes()),
        0x80,
    );
    assert_eq!(reply_id(&resume_reply), msg::RESUME + 100);
    assert_eq!(read_u32_bytes(&resume_reply, 36), NOTIFY_STATUS_OK);
    recv_raw(&mut a, inbox, rcv_buf, 64);
    assert_eq!(read_i32(&a, rcv_buf + 20), 33);

    // Cancel removes the token: a further post does not deliver.
    one_way_request(
        &mut a,
        svc_a,
        msg::CANCEL,
        &simple_body_tail_only(&33u32.to_le_bytes()),
    );
    one_way_request(
        &mut b,
        svc_b,
        msg::POST_SIMPLE,
        &simple_body("com.example.mach", &0u32.to_le_bytes()),
    );
    let empty = call_mach(
        &mut a,
        MACH_MSG_TRAP,
        &[
            rcv_buf2,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            64,
            inbox as u64,
            0,
            0,
        ],
    );
    assert_ne!(
        empty.x[0], MACH_MSG_SUCCESS,
        "cancelled token must not deliver"
    );

    // Dropping worker B cleans up its registrations without disturbing A.
    let b_pid = b.pid;
    drop(b);
    broker.node_exited(1001);
    let _ = b_pid;
    std::thread::sleep(Duration::from_millis(20));
    let reply = two_way_request(
        &mut a,
        svc_a,
        msg::GET_STATE,
        &simple_body_tail_only(&11u32.to_le_bytes()),
        0x80,
    );
    assert_eq!(read_u64_bytes(&reply, 36), 0x0102_0304_0506_0708);
}

fn simple_body_tail_only(tail: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&NDR);
    body.extend_from_slice(tail);
    body
}

#[test]
fn synthetic_notify_identity_and_service_name_constants() {
    assert_eq!(NOTIFY_SERVICE_NAME, "com.apple.system.notification_center");
    assert_eq!(notify::NOTIFY_SYNTHETIC_NODE, 0xffff_fffe);
    assert_eq!(NOTIFY_SYNTHETIC_GID & 0xffff_ffff, 1);
    let _ = ClientId::new(1, 1);
}

#[test]
fn libxpc_direct_bootstrap_lookup_439_resolves_notification_center_with_audit() {
    let broker = MachBroker::start().expect("broker");
    let mut k = new_worker(&broker, 1002, 502);
    let bootstrap_gid = k.ensure_task_bootstrap_port();
    let bootstrap_port = k
        .ports
        .materialize_right_for_gid(bootstrap_gid, MACH_MSG_TYPE_COPY_SEND)
        .expect("bootstrap send right");
    let rp = reply_port(&mut k);
    let req_buf = map_scratch(&mut k, 0x800);
    let mut body = vec![0u8; 8];
    body.copy_from_slice(&NDR);
    let mut name = vec![0u8; 128];
    name[..NOTIFY_SERVICE_NAME.len()].copy_from_slice(NOTIFY_SERVICE_NAME.as_bytes());
    body.extend_from_slice(&name);
    let size = write_request(
        &mut k,
        req_buf,
        MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8),
        bootstrap_port,
        rp,
        439,
        &body,
    );
    assert_eq!(send_raw(&mut k, req_buf, size), MACH_MSG_SUCCESS);

    let rcv_buf = map_scratch(&mut k, 0x800);
    // Request a 52-byte audit trailer (MACH_RCV_TRAILER_ELEMENTS == 3).
    let options = MACH_RCV_MSG | (3u64 << 24);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let st = call_mach(
            &mut k,
            MACH_MSG_TRAP,
            &[rcv_buf, options, 0, 128, rp as u64, 0, 0],
        );
        if st.x[0] == MACH_MSG_SUCCESS {
            break;
        }
        assert!(Instant::now() < deadline, "bootstrap 439 reply timeout");
        std::thread::sleep(Duration::from_millis(2));
    }
    let reply = read_bytes(&k, rcv_buf, 56 + 52);
    assert_eq!(reply_id(&reply), 539);
    assert_eq!(read_u32_bytes(&reply, 0) & 0x8000_0000, 0x8000_0000);
    assert_eq!(read_u32_bytes(&reply, 4), 56);
    assert_eq!(read_u32_bytes(&reply, 24), 1);
    let port = read_u32_bytes(&reply, 28);
    assert_ne!(port, 0);
    assert_eq!(k.ports.object_gid(port), Some(NOTIFY_SYNTHETIC_GID));
    assert_eq!(read_u32_bytes(&reply, 36), 17 << 16);
    assert_eq!(&reply[40..48], &NDR);
    assert_eq!(read_u32_bytes(&reply, 48), 502);
    assert_eq!(read_u32_bytes(&reply, 52), 1);
    // Synthetic launchd/root audit token: [0,0,0,0,0,1,0,1].
    let audit = &reply[56 + 20..56 + 52];
    let audit: Vec<u32> = audit
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    assert_eq!(audit, [0, 0, 0, 0, 0, 1, 0, 1]);
}
