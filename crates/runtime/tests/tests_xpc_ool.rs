//! Cross-worker XPC-compatible Mach IPC tests: out-of-line memory, out-of-line
//! port arrays, audit trailers, replies carrying OOL payloads and broker
//! liveness across port death events.

use std::time::{Duration, Instant};

use macsandbox_arch::GuestState;
use macsandbox_kernel::abi::*;
use macsandbox_kernel::{Kernel, SyscallOutcome, TASK_SELF_PORT};
use macsandbox_runtime::{MachBridgeClient, MachBroker};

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

fn new_worker(broker: &MachBroker, node: u32, pid: i32, uid: u32, gid: u32) -> Kernel {
    let mut kernel = Kernel::new();
    kernel.set_process(pid, 1, "/bin/test");
    kernel.set_process_credentials(Some(uid), Some(gid));
    let client = MachBridgeClient::connect(&broker.endpoint(), node, pid).expect("connect");
    kernel.set_mach_bridge(Box::new(client));
    kernel
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_bytes(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_u32(kernel: &Kernel, addr: u64) -> u32 {
    kernel.memory.read_u32(addr).expect("mapped u32")
}

fn read_i32(kernel: &Kernel, addr: u64) -> i32 {
    read_u32(kernel, addr) as i32
}

fn read_bytes(kernel: &Kernel, addr: u64, len: usize) -> Vec<u8> {
    kernel
        .memory
        .read_bytes(addr, len)
        .expect("mapped bytes")
        .to_vec()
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

fn alloc_receive_with_send(kernel: &mut Kernel) -> u32 {
    let port = alloc_receive(kernel);
    let st = call_mach(
        kernel,
        MACH_PORT_INSERT_RIGHT,
        &[
            TASK_SELF_PORT as u64,
            port as u64,
            port as u64,
            MACH_MSG_TYPE_MAKE_SEND as u64,
        ],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);
    port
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

fn write_ool_memory_descriptor(
    kernel: &mut Kernel,
    off: u64,
    address: u64,
    size: u32,
    deallocate: bool,
    copy: u32,
) {
    let mut d = [0u8; 16];
    d[0..8].copy_from_slice(&address.to_le_bytes());
    d[8] = u8::from(deallocate);
    d[9] = copy as u8;
    d[10] = 0;
    d[11] = 1; // MACH_MSG_OOL_DESCRIPTOR
    d[12..16].copy_from_slice(&size.to_le_bytes());
    write_bytes(kernel, off, &d);
}

fn write_ool_ports_descriptor(
    kernel: &mut Kernel,
    off: u64,
    address: u64,
    count: u32,
    deallocate: bool,
    disposition: u32,
) {
    let mut d = [0u8; 16];
    d[0..8].copy_from_slice(&address.to_le_bytes());
    d[8] = u8::from(deallocate);
    d[9] = MACH_MSG_VIRTUAL_COPY as u8;
    d[10] = disposition as u8;
    d[11] = 2; // MACH_MSG_OOL_PORTS_DESCRIPTOR
    d[12..16].copy_from_slice(&count.to_le_bytes());
    write_bytes(kernel, off, &d);
}

fn write_port_descriptor(kernel: &mut Kernel, off: u64, name: u32, disposition: u32) {
    let mut d = [0u8; 12];
    d[0..4].copy_from_slice(&name.to_le_bytes());
    d[8..12].copy_from_slice(&(disposition << 16).to_le_bytes());
    write_bytes(kernel, off, &d);
}

fn send_message(kernel: &mut Kernel, buf: u64, size: u32) -> u64 {
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[buf, MACH_SEND_MSG, size as u64, 0, 0, 0, 0],
    );
    st.x[0]
}

fn recv_once(kernel: &mut Kernel, name: u32, buf: u64, size: u32, options: u64) -> u64 {
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[
            buf,
            options | MACH_RCV_MSG,
            0,
            size as u64,
            name as u64,
            0,
            0,
        ],
    );
    st.x[0]
}

fn recv_wait(kernel: &mut Kernel, name: u32, buf: u64, size: u32, options: u64) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        kernel.poll_mach_bridge();
        let kr = recv_once(kernel, name, buf, size, options);
        if kr == MACH_MSG_SUCCESS {
            return kr;
        }
        if Instant::now() >= deadline {
            panic!("receive timed out on {name} (last {kr:#x})");
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn audit_words(kernel: &mut Kernel) -> [u32; 8] {
    let bytes = kernel.current_process().encode_audit_token();
    let mut words = [0u32; 8];
    for (i, w) in words.iter_mut().enumerate() {
        *w = u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
    }
    words
}

fn audit_options() -> u64 {
    ((MACH_RCV_TRAILER_AUDIT as u64) & 0xf) << 24
}

fn assert_trailer(
    kernel: &Kernel,
    rcv: u64,
    msg_size: u32,
    requested_size: u32,
    seqno: u32,
    audit: &[u32; 8],
) {
    let t = rcv + u64::from(msg_size);
    assert_eq!(read_u32(kernel, t), MACH_MSG_TRAILER_FORMAT_0);
    assert_eq!(read_u32(kernel, t + 4), requested_size);
    assert_eq!(read_u32(kernel, t + 8), seqno);
    assert_eq!(read_u32(kernel, t + 12), 0);
    assert_eq!(read_u32(kernel, t + 16), 1);
    for (i, expected) in audit.iter().enumerate() {
        assert_eq!(
            read_u32(kernel, t + 20 + i as u64 * 4),
            *expected,
            "audit token word {i}"
        );
    }
}

#[test]
fn cross_worker_ool_memory_audit_trailer_and_reply() {
    let broker = MachBroker::start().expect("broker");
    let mut a = new_worker(&broker, 1, 301, 701, 801);
    let mut b = new_worker(&broker, 2, 302, 702, 802);
    let audit_a = audit_words(&mut a);
    let audit_b = audit_words(&mut b);
    assert_eq!(audit_a[5], 301);
    assert_eq!(audit_b[5], 302);
    assert_eq!(audit_b[1], 702);
    assert_eq!(audit_b[2], 802);

    let inbox_a = alloc_receive(&mut a);
    let context = 0x1234_5678_9abc_def0u64;
    assert!(a.ports.set_object_context(inbox_a, context));
    let inbox_gid = a.ports.object_gid(inbox_a).expect("inbox gid");
    let send_inbox_b = b
        .ports
        .materialize_right_for_gid(inbox_gid, MACH_MSG_TYPE_COPY_SEND)
        .expect("send right");
    let reply_b = call_mach(&mut b, MACH_REPLY_PORT, &[]).x[0] as u32;

    let payload: Vec<u8> = (0..0x2345u32).map(|i| (i * 13 + 7) as u8).collect();
    let source = map_scratch(&mut b, 0x4000);
    write_bytes(&mut b, source, &payload);

    let msg = map_scratch(&mut b, 0x4000);
    let size = 44u32;
    let bits =
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8);
    write_header(&mut b, msg, bits, size, send_inbox_b, reply_b, 0x4000_00cf);
    write_bytes(&mut b, msg + 24, &1u32.to_le_bytes());
    write_ool_memory_descriptor(
        &mut b,
        msg + 28,
        source,
        payload.len() as u32,
        false,
        MACH_MSG_VIRTUAL_COPY,
    );
    assert_eq!(send_message(&mut b, msg, size), MACH_MSG_SUCCESS);
    assert!(b.memory.is_mapped(source, payload.len()));

    let rcv_a = map_scratch(&mut a, 0x4000);
    recv_wait(&mut a, inbox_a, rcv_a, size + 52, audit_options());
    assert_eq!(read_i32(&a, rcv_a + 20), 0x4000_00cf);
    let desc = rcv_a + 28;
    let ool_addr = a.memory.read_u64(desc).unwrap();
    assert_ne!(ool_addr, source);
    assert_ne!(ool_addr, 0);
    assert_eq!(read_u32(&a, desc + 12), payload.len() as u32);
    assert_eq!(read_bytes(&a, desc + 8, 1), vec![1]); // deallocate
    assert_eq!(read_bytes(&a, desc + 9, 1), vec![1]); // virtual copy
    assert_eq!(read_bytes(&a, desc + 11, 1), vec![1]); // OOL memory
    assert_eq!(read_bytes(&a, ool_addr, payload.len()), payload);
    assert_trailer(&a, rcv_a, size, 52, 1, &audit_b);

    // Reply to B's reply port with OOL data; A deallocates its source.
    let reply_name_a = read_u32(&a, rcv_a + 8);
    assert_ne!(reply_name_a, 0);
    let reply_payload: Vec<u8> = (0..0x1800u32).map(|i| (i * 5 + 3) as u8).collect();
    let reply_src_a = map_scratch(&mut a, 0x4000);
    write_bytes(&mut a, reply_src_a, &reply_payload);
    let reply_msg = map_scratch(&mut a, 0x4000);
    write_header(
        &mut a,
        reply_msg,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_MOVE_SEND_ONCE,
        size,
        reply_name_a,
        0,
        0x4000_0324,
    );
    write_bytes(&mut a, reply_msg + 24, &1u32.to_le_bytes());
    write_ool_memory_descriptor(
        &mut a,
        reply_msg + 28,
        reply_src_a,
        reply_payload.len() as u32,
        true,
        MACH_MSG_VIRTUAL_COPY,
    );
    assert_eq!(send_message(&mut a, reply_msg, size), MACH_MSG_SUCCESS);
    assert!(!a.memory.is_mapped(reply_src_a, 1));

    let rcv_b = map_scratch(&mut b, 0x4000);
    recv_wait(&mut b, reply_b, rcv_b, size + 52, audit_options());
    assert_eq!(read_i32(&b, rcv_b + 20), 0x4000_0324);
    let reply_addr = b.memory.read_u64(rcv_b + 28).unwrap();
    assert_ne!(reply_addr, 0);
    assert_eq!(
        read_bytes(&b, reply_addr, reply_payload.len()),
        reply_payload
    );
    assert_trailer(&b, rcv_b, size, 52, 1, &audit_a);
    assert_eq!(read_bytes(&b, rcv_b + 28 + 8, 1), vec![1]);
}

#[test]
fn cross_worker_ool_ports_copy_move_and_reply_rights() {
    let broker = MachBroker::start().expect("broker");
    let mut a = new_worker(&broker, 1, 311, 711, 811);
    let mut b = new_worker(&broker, 2, 312, 712, 812);

    let inbox_a = alloc_receive(&mut a);
    let inbox_gid = a.ports.object_gid(inbox_a).expect("inbox gid");
    let send_inbox_b = b
        .ports
        .materialize_right_for_gid(inbox_gid, MACH_MSG_TYPE_COPY_SEND)
        .expect("send right");

    let svc1 = alloc_receive_with_send(&mut b);
    let svc2 = alloc_receive_with_send(&mut b);
    let names = map_scratch(&mut b, 0x4000);
    let mut raw = Vec::new();
    raw.extend_from_slice(&svc1.to_le_bytes());
    raw.extend_from_slice(&svc2.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.extend_from_slice(&MACH_PORT_DEAD.to_le_bytes());
    write_bytes(&mut b, names, &raw);

    let msg = map_scratch(&mut b, 0x4000);
    let rcv_a = map_scratch(&mut a, 0x4000);
    let size = 44u32;
    write_header(
        &mut b,
        msg,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        size,
        send_inbox_b,
        0,
        0x4000_0324,
    );
    write_bytes(&mut b, msg + 24, &1u32.to_le_bytes());
    write_ool_ports_descriptor(&mut b, msg + 28, names, 4, false, MACH_MSG_TYPE_COPY_SEND);
    assert_eq!(send_message(&mut b, msg, size), MACH_MSG_SUCCESS);

    recv_wait(&mut a, inbox_a, rcv_a, size + 8, 0);
    let desc = rcv_a + 28;
    let arr = a.memory.read_u64(desc).unwrap();
    assert_ne!(arr, names);
    assert_eq!(read_u32(&a, desc + 12), 4);
    assert_eq!(read_bytes(&a, desc + 8, 1), vec![1]);
    assert_eq!(read_bytes(&a, desc + 9, 1), vec![1]);
    assert_eq!(
        read_bytes(&a, desc + 10, 1),
        vec![MACH_MSG_TYPE_MOVE_SEND as u8]
    );
    assert_eq!(read_bytes(&a, desc + 11, 1), vec![2]);
    let n1 = read_u32(&a, arr);
    let n2 = read_u32(&a, arr + 4);
    assert_eq!(read_u32(&a, arr + 8), 0);
    assert_eq!(read_u32(&a, arr + 12), MACH_PORT_DEAD);
    assert_ne!(n1, 0);
    assert_ne!(n2, 0);
    assert_ne!(n1, MACH_PORT_DEAD);
    assert!(a.ports.has_send(n1));
    assert!(a.ports.has_send(n2));

    // Sending through the transferred right reaches B's service port.
    let tx = map_scratch(&mut a, 0x4000);
    write_header(&mut a, tx, MACH_MSG_TYPE_COPY_SEND, 32, n1, 0, 123);
    write_bytes(&mut a, tx + 24, b"xpc!");
    assert_eq!(send_message(&mut a, tx, 32), MACH_MSG_SUCCESS);
    let rcv_b = map_scratch(&mut b, 0x4000);
    recv_wait(&mut b, svc1, rcv_b, 40, 0);
    assert_eq!(read_i32(&b, rcv_b + 20), 123);
    assert_eq!(read_bytes(&b, rcv_b + 24, 4), b"xpc!");

    // MOVE_RECEIVE in an OOL port array: B moves a receive right to A.
    let moved = alloc_receive(&mut b);
    let moved_gid = b.ports.object_gid(moved).expect("moved gid");
    let keep_send = b
        .ports
        .materialize_right_for_gid(moved_gid, MACH_MSG_TYPE_COPY_SEND)
        .expect("kept send");
    let move_names = map_scratch(&mut b, 0x4000);
    write_bytes(&mut b, move_names, &moved.to_le_bytes());
    write_ool_ports_descriptor(
        &mut b,
        msg + 28,
        move_names,
        1,
        false,
        MACH_MSG_TYPE_MOVE_RECEIVE,
    );
    assert_eq!(send_message(&mut b, msg, size), MACH_MSG_SUCCESS);
    // The receive right has been moved; B's send right (which may share the
    // same coalesced name) remains valid.
    assert!(!b.ports.has_receive(moved));
    assert!(b.ports.has_send(keep_send));
    assert!(b.ports.is_valid(keep_send));

    recv_wait(&mut a, inbox_a, rcv_a, size + 8, 0);
    let arr_move = a.memory.read_u64(rcv_a + 28).unwrap();
    let moved_recv = read_u32(&a, arr_move);
    assert!(a.ports.has_receive(moved_recv));
    assert_eq!(
        read_bytes(&a, rcv_a + 28 + 10, 1),
        vec![MACH_MSG_TYPE_MOVE_RECEIVE as u8]
    );

    // B's kept send right now routes to A's received port.
    let b_send = map_scratch(&mut b, 0x4000);
    write_header(
        &mut b,
        b_send,
        MACH_MSG_TYPE_COPY_SEND,
        32,
        keep_send,
        0,
        124,
    );
    write_bytes(&mut b, b_send + 24, b"moved");
    assert_eq!(send_message(&mut b, b_send, 32), MACH_MSG_SUCCESS);
    let moved_rcv = map_scratch(&mut a, 0x4000);
    recv_wait(&mut a, moved_recv, moved_rcv, 40, 0);
    assert_eq!(read_i32(&a, moved_rcv + 20), 124);
    assert_eq!(read_bytes(&a, moved_rcv + 24, 5), b"moved");

    // Invalid right in the OOL ports array fails cleanly without killing the
    // broker connection.
    let bad_names = map_scratch(&mut b, 0x4000);
    write_bytes(&mut b, bad_names, &0x7777u32.to_le_bytes());
    write_ool_ports_descriptor(
        &mut b,
        msg + 28,
        bad_names,
        1,
        false,
        MACH_MSG_TYPE_COPY_SEND,
    );
    assert_eq!(send_message(&mut b, msg, size), MACH_SEND_INVALID_RIGHT);

    // Port death notification to the broker does not disconnect B.
    let temp = alloc_receive(&mut b);
    assert_eq!(
        b.ports.mod_refs(temp, MACH_PORT_RIGHT_RECEIVE, -1),
        KERN_SUCCESS
    );
    b.poll_mach_bridge();
    let plain = map_scratch(&mut b, 0x4000);
    write_header(
        &mut b,
        plain,
        MACH_MSG_TYPE_COPY_SEND,
        32,
        send_inbox_b,
        0,
        125,
    );
    write_bytes(&mut b, plain + 24, b"alive");
    assert_eq!(send_message(&mut b, plain, 32), MACH_MSG_SUCCESS);
    recv_wait(&mut a, inbox_a, rcv_a, 40, 0);
    assert_eq!(read_i32(&a, rcv_a + 20), 125);
    assert_eq!(read_bytes(&a, rcv_a + 24, 5), b"alive");
}

#[test]
fn cross_worker_mixed_descriptors_and_too_large_requeue() {
    let broker = MachBroker::start().expect("broker");
    let mut a = new_worker(&broker, 1, 321, 721, 821);
    let mut b = new_worker(&broker, 2, 322, 722, 822);
    let audit_b = audit_words(&mut b);

    let inbox_a = alloc_receive(&mut a);
    let inbox_gid = a.ports.object_gid(inbox_a).expect("inbox gid");
    let send_inbox_b = b
        .ports
        .materialize_right_for_gid(inbox_gid, MACH_MSG_TYPE_COPY_SEND)
        .expect("send right");
    let svc_b = alloc_receive_with_send(&mut b);

    let payload1 = vec![0x11u8; 0x1500];
    let payload2 = vec![0x22u8; 0x40];
    let src1 = map_scratch(&mut b, 0x4000);
    let src2 = map_scratch(&mut b, 0x4000);
    write_bytes(&mut b, src1, &payload1);
    write_bytes(&mut b, src2, &payload2);
    let msg = map_scratch(&mut b, 0x4000);

    // header(24) + count(4) + ool mem(16) + port(12) + ool mem(16) = 72
    let size = 72u32;
    write_header(
        &mut b,
        msg,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        size,
        send_inbox_b,
        0,
        0x4000_032f,
    );
    write_bytes(&mut b, msg + 24, &3u32.to_le_bytes());
    write_ool_memory_descriptor(
        &mut b,
        msg + 28,
        src1,
        payload1.len() as u32,
        false,
        MACH_MSG_VIRTUAL_COPY,
    );
    write_port_descriptor(&mut b, msg + 44, svc_b, MACH_MSG_TYPE_COPY_SEND);
    write_ool_memory_descriptor(
        &mut b,
        msg + 56,
        src2,
        payload2.len() as u32,
        false,
        MACH_MSG_VIRTUAL_COPY,
    );
    assert_eq!(send_message(&mut b, msg, size), MACH_MSG_SUCCESS);

    let rcv_a = map_scratch(&mut a, 0x4000);
    recv_wait(&mut a, inbox_a, rcv_a, size + 52, audit_options());
    assert_eq!(read_i32(&a, rcv_a + 20), 0x4000_032f);
    let addr1 = a.memory.read_u64(rcv_a + 28).unwrap();
    let addr2 = a.memory.read_u64(rcv_a + 56).unwrap();
    assert_ne!(addr1, 0);
    assert_ne!(addr2, 0);
    assert_ne!(addr1, addr2);
    assert_eq!(read_bytes(&a, addr1, payload1.len()), payload1);
    assert_eq!(read_bytes(&a, addr2, payload2.len()), payload2);
    let port_name = read_u32(&a, rcv_a + 44);
    assert_ne!(port_name, 0);
    assert!(a.ports.has_send(port_name));
    assert_eq!(
        read_bytes(&a, rcv_a + 44 + 10, 1),
        vec![MACH_MSG_TYPE_MOVE_SEND as u8]
    );
    assert_trailer(&a, rcv_a, size, 52, 1, &audit_b);

    // Too-small receive with RCV_LARGE reports the required size and keeps
    // the OOL blobs intact for a retry.
    write_header(
        &mut b,
        msg,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        44,
        send_inbox_b,
        0,
        0x4000_0330,
    );
    write_bytes(&mut b, msg + 24, &1u32.to_le_bytes());
    write_ool_memory_descriptor(
        &mut b,
        msg + 28,
        src1,
        payload1.len() as u32,
        false,
        MACH_MSG_VIRTUAL_COPY,
    );
    assert_eq!(send_message(&mut b, msg, 44), MACH_MSG_SUCCESS);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        a.poll_mach_bridge();
        let kr = recv_once(&mut a, inbox_a, rcv_a, 16, MACH_RCV_LARGE);
        if kr == MACH_RCV_TOO_LARGE {
            break;
        }
        if kr == MACH_RCV_TIMED_OUT {
            assert!(Instant::now() < deadline, "message never arrived");
            std::thread::sleep(Duration::from_millis(2));
            continue;
        }
        panic!("unexpected receive result {kr:#x}");
    }
    assert_eq!(read_u32(&a, rcv_a + 4), 44);
    recv_wait(&mut a, inbox_a, rcv_a, 44 + 8, 0);
    let addr3 = a.memory.read_u64(rcv_a + 28).unwrap();
    assert_ne!(addr3, 0);
    assert_eq!(read_bytes(&a, addr3, payload1.len()), payload1);
    assert_eq!(read_i32(&a, rcv_a + 20), 0x4000_0330);
}
