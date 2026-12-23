//! Mach trailers, audit tokens, out-of-line memory and out-of-line port
//! array tests for the single-process kernel path.

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::mach_bridge::{
    AuditToken, MACH_MSG_DESC_OOL, MACH_MSG_DESC_OOL_PORTS, MACH_MSG_DESC_OOL_VOLATILE,
};
use crate::ports::PortKind;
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

fn read_u32_at(kernel: &Kernel, addr: u64, off: usize) -> u32 {
    read_u32(kernel, addr + off as u64)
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

fn alloc_receive(kernel: &mut Kernel, kind: PortKind) -> u32 {
    kernel.ports.allocate_receive(kind)
}

fn alloc_receive_with_send(kernel: &mut Kernel, kind: PortKind) -> u32 {
    let port = kernel.ports.allocate_receive(kind);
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
    write(kernel, addr, &h);
}

fn send_msg(kernel: &mut Kernel, buf: u64, size: u32, options: u64) -> u64 {
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[buf, options | MACH_SEND_MSG, size as u64, 0, 0, 0, 0],
    );
    st.x[0]
}

fn recv_msg(kernel: &mut Kernel, name: u32, buf: u64, size: u32, options: u64) -> u64 {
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

fn write_ool_memory_descriptor(
    kernel: &mut Kernel,
    off: u64,
    address: u64,
    size: u32,
    deallocate: bool,
    copy: u32,
    kind: u32,
) {
    let mut d = [0u8; 16];
    d[0..8].copy_from_slice(&address.to_le_bytes());
    d[8] = u8::from(deallocate);
    d[9] = copy as u8;
    d[10] = 0;
    d[11] = kind as u8;
    d[12..16].copy_from_slice(&size.to_le_bytes());
    write(kernel, off, &d);
}

fn write_ool_ports_descriptor(
    kernel: &mut Kernel,
    off: u64,
    address: u64,
    count: u32,
    deallocate: bool,
    copy: u32,
    disposition: u32,
) {
    let mut d = [0u8; 16];
    d[0..8].copy_from_slice(&address.to_le_bytes());
    d[8] = u8::from(deallocate);
    d[9] = copy as u8;
    d[10] = disposition as u8;
    d[11] = MACH_MSG_DESC_OOL_PORTS as u8;
    d[12..16].copy_from_slice(&count.to_le_bytes());
    write(kernel, off, &d);
}

fn write_port_descriptor(kernel: &mut Kernel, off: u64, name: u32, disposition: u32) {
    let mut d = [0u8; 12];
    d[0..4].copy_from_slice(&name.to_le_bytes());
    d[8..12].copy_from_slice(&(disposition << 16).to_le_bytes());
    write(kernel, off, &d);
}

fn expected_audit_token(kernel: &mut Kernel) -> AuditToken {
    let bytes = kernel.current_process().encode_audit_token();
    let mut words = [0u32; 8];
    for (i, w) in words.iter_mut().enumerate() {
        *w = u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
    }
    words
}

fn trailer_options(elements: u32) -> u64 {
    (u64::from(elements) & 0xf) << 24
}

#[test]
fn local_trailers_include_seqno_security_audit_and_context() {
    let mut kernel = Kernel::new();
    kernel.set_process(4242, 1, "/bin/sender");
    kernel.set_process_credentials(Some(777), Some(888));
    let audit = expected_audit_token(&mut kernel);
    assert_eq!(audit[1], 777);
    assert_eq!(audit[2], 888);
    assert_eq!(audit[5], 4242);
    assert_eq!(audit[7], 1);

    let port = alloc_receive_with_send(&mut kernel, PortKind::Generic);
    let context = 0x1122_3344_5566_7788u64;
    assert!(kernel.ports.set_object_context(port, context));

    let msg = map_scratch(&mut kernel, 0x4000);
    let rcv = map_scratch(&mut kernel, 0x4000);
    let size = 32u32;
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        size,
        port,
        0,
        0x4000_00cf,
    );
    write(&mut kernel, msg + 24, b"xpc-body");
    assert_eq!(send_msg(&mut kernel, msg, size, 0), MACH_MSG_SUCCESS);

    // Audit trailer (elements = 3): 52 bytes.
    let opts = trailer_options(MACH_RCV_TRAILER_AUDIT);
    assert_eq!(
        recv_msg(&mut kernel, port, rcv, size + 52, opts),
        MACH_MSG_SUCCESS
    );
    assert_eq!(read_u32(&kernel, rcv + 20), 0x4000_00cf);
    let t = rcv + u64::from(size);
    assert_eq!(read_u32(&kernel, t), MACH_MSG_TRAILER_FORMAT_0);
    assert_eq!(read_u32(&kernel, t + 4), 52);
    assert_eq!(read_u32(&kernel, t + 8), 1); // seqno
    assert_eq!(read_u32(&kernel, t + 12), 0); // security token {0, 1}
    assert_eq!(read_u32(&kernel, t + 16), 1);
    for (i, expected) in audit.iter().enumerate() {
        assert_eq!(
            read_u32(&kernel, t + 20 + i as u64 * 4),
            *expected,
            "audit token word {i}"
        );
    }
    assert_eq!(read_u32(&kernel, t + 20 + 5 * 4) as i32, 4242);

    // Context + MAC trailer (elements = 7): 68 bytes, seqno 2.
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        size,
        port,
        0,
        0x4000_0324,
    );
    assert_eq!(send_msg(&mut kernel, msg, size, 0), MACH_MSG_SUCCESS);
    let opts = trailer_options(MACH_RCV_TRAILER_AV);
    assert_eq!(
        recv_msg(&mut kernel, port, rcv, size + 68, opts),
        MACH_MSG_SUCCESS
    );
    let t = rcv + u64::from(size);
    assert_eq!(read_u32(&kernel, t + 4), 68);
    assert_eq!(read_u32(&kernel, t + 8), 2);
    assert_eq!(kernel.memory.read_u64(t + 52).unwrap(), context);
    assert_eq!(read_u32(&kernel, t + 60), 0);
    assert_eq!(read_u32(&kernel, t + 64), 0);

    // Sender credentials are captured at send time, not receive time.
    kernel.set_process_credentials(Some(999), Some(1000));
    let send_audit = expected_audit_token(&mut kernel);
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        size,
        port,
        0,
        0x4000_032f,
    );
    assert_eq!(send_msg(&mut kernel, msg, size, 0), MACH_MSG_SUCCESS);
    kernel.set_process_credentials(Some(1), Some(1));
    let opts = trailer_options(MACH_RCV_TRAILER_AUDIT);
    assert_eq!(
        recv_msg(&mut kernel, port, rcv, size + 52, opts),
        MACH_MSG_SUCCESS
    );
    let t = rcv + u64::from(size);
    assert_eq!(read_u32(&kernel, t + 8), 3);
    for (i, expected) in send_audit.iter().enumerate() {
        assert_eq!(read_u32(&kernel, t + 20 + i as u64 * 4), *expected);
    }
    assert_eq!(read_u32(&kernel, t + 20 + 4), 999);

    // Truncated trailer: only 8 bytes of the requested 52 fit, and the
    // trailer header still reports the requested size.
    write_header(&mut kernel, msg, MACH_MSG_TYPE_COPY_SEND, size, port, 0, 7);
    assert_eq!(send_msg(&mut kernel, msg, size, 0), MACH_MSG_SUCCESS);
    assert_eq!(
        recv_msg(&mut kernel, port, rcv, size + 8, opts),
        MACH_MSG_SUCCESS
    );
    let t = rcv + u64::from(size);
    assert_eq!(read_u32(&kernel, t), 0);
    assert_eq!(read_u32(&kernel, t + 4), 52);
}

#[test]
fn trailer_reports_through_mach_msg2_and_overwrite_traps() {
    let mut kernel = Kernel::new();
    kernel.set_process(5150, 1, "/bin/recv");
    let audit = expected_audit_token(&mut kernel);
    let port = alloc_receive_with_send(&mut kernel, PortKind::Generic);
    let msg = map_scratch(&mut kernel, 0x4000);
    let rcv = map_scratch(&mut kernel, 0x4000);
    let overwrite = map_scratch(&mut kernel, 0x4000);
    let size = 32u32;

    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        size,
        port,
        0,
        0x4000_032f,
    );
    write(&mut kernel, msg + 24, b"xpc2trap");
    assert_eq!(send_msg(&mut kernel, msg, size, 0), MACH_MSG_SUCCESS);

    let opts = trailer_options(MACH_RCV_TRAILER_AUDIT);
    let st = call_mach(
        &mut kernel,
        MACH_MSG2_TRAP,
        &[
            rcv,
            MACH_RCV_MSG | opts,
            0,
            0,
            0,
            u64::from(port) << 32,
            u64::from(size + 52),
            0,
        ],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let t = rcv + u64::from(size);
    assert_eq!(read_u32(&kernel, t), 0);
    assert_eq!(read_u32(&kernel, t + 4), 52);
    assert_eq!(read_u32(&kernel, t + 8), 1);
    for (i, expected) in audit.iter().enumerate() {
        assert_eq!(read_u32(&kernel, t + 20 + i as u64 * 4), *expected);
    }

    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        size,
        port,
        0,
        0x4000_032f,
    );
    assert_eq!(send_msg(&mut kernel, msg, size, 0), MACH_MSG_SUCCESS);
    let st = call_mach(
        &mut kernel,
        MACH_MSG_OVERWRITE_TRAP,
        &[
            msg,
            MACH_RCV_MSG | opts,
            0,
            u64::from(size + 52),
            u64::from(port),
            0,
            0,
            overwrite,
        ],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let t = overwrite + u64::from(size);
    assert_eq!(read_u32(&kernel, t + 4), 52);
    assert_eq!(read_u32(&kernel, t + 8), 2);
    assert_eq!(read_u32_at(&kernel, overwrite, 20), 0x4000_032f);
}

#[test]
fn local_ool_memory_copied_rewritten_and_receiver_deallocates() {
    let mut kernel = Kernel::new();
    let port = alloc_receive_with_send(&mut kernel, PortKind::Generic);
    let msg = map_scratch(&mut kernel, 0x4000);
    let rcv = map_scratch(&mut kernel, 0x4000);

    let payload: Vec<u8> = (0..0x1234u32).map(|i| (i * 37 + 11) as u8).collect();
    let src = map_scratch(&mut kernel, 0x4000);
    write(&mut kernel, src, &payload);

    let size = 44u32; // header(24) + count(4) + OOL descriptor(16)
    write_header(
        &mut kernel,
        msg,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        size,
        port,
        0,
        555,
    );
    write(&mut kernel, msg + 24, &1u32.to_le_bytes());
    write_ool_memory_descriptor(
        &mut kernel,
        msg + 28,
        src,
        payload.len() as u32,
        false,
        MACH_MSG_VIRTUAL_COPY,
        MACH_MSG_DESC_OOL,
    );
    assert_eq!(send_msg(&mut kernel, msg, size, 0), MACH_MSG_SUCCESS);
    // Sender memory is only read.
    assert_eq!(
        kernel.memory.read_bytes(src, payload.len()).unwrap(),
        &payload[..]
    );

    assert_eq!(
        recv_msg(
            &mut kernel,
            port,
            rcv,
            size + 68,
            trailer_options(MACH_RCV_TRAILER_AV)
        ),
        MACH_MSG_SUCCESS
    );
    assert_eq!(read_u32_at(&kernel, rcv, 20), 555);
    let desc = rcv + 28;
    let recv_addr = kernel.memory.read_u64(desc).unwrap();
    assert_ne!(recv_addr, src);
    assert_ne!(recv_addr, 0);
    assert_eq!(read_u32(&kernel, desc + 12), payload.len() as u32);
    assert_eq!(kernel.memory.read_bytes(desc + 8, 1).unwrap(), &[1]); // deallocate
    assert_eq!(kernel.memory.read_bytes(desc + 9, 1).unwrap(), &[1]); // virtual copy
    assert_eq!(kernel.memory.read_bytes(desc + 11, 1).unwrap(), &[1]); // OOL
    assert_eq!(
        kernel.memory.read_bytes(recv_addr, payload.len()).unwrap(),
        &payload[..]
    );
    // Sender's source remains mapped and intact.
    assert!(kernel.memory.is_mapped(src, payload.len()));

    // Receiver disposes its OOL mapping with mach_vm_deallocate.
    let st = call_mach(
        &mut kernel,
        MACH_VM_DEALLOCATE,
        &[TASK_SELF_PORT as u64, recv_addr, payload.len() as u64],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert!(!kernel.memory.is_mapped(recv_addr, payload.len()));
    assert!(kernel.memory.is_mapped(src, payload.len()));

    // Physical copy without sender deallocate -> receiver deallocate flag 0.
    let src2 = map_scratch(&mut kernel, 0x4000);
    let payload2 = b"physical-copy-payload".to_vec();
    write(&mut kernel, src2, &payload2);
    write_ool_memory_descriptor(
        &mut kernel,
        msg + 28,
        src2,
        payload2.len() as u32,
        false,
        MACH_MSG_PHYSICAL_COPY,
        MACH_MSG_DESC_OOL_VOLATILE,
    );
    assert_eq!(send_msg(&mut kernel, msg, size, 0), MACH_MSG_SUCCESS);
    assert_eq!(
        recv_msg(&mut kernel, port, rcv, size + 8, 0),
        MACH_MSG_SUCCESS
    );
    let recv_addr2 = kernel.memory.read_u64(rcv + 28).unwrap();
    assert_ne!(recv_addr2, 0);
    assert_eq!(
        kernel
            .memory
            .read_bytes(recv_addr2, payload2.len())
            .unwrap(),
        &payload2[..]
    );
    assert_eq!(kernel.memory.read_bytes(rcv + 28 + 8, 1).unwrap(), &[0]);
    assert_eq!(kernel.memory.read_bytes(rcv + 28 + 9, 1).unwrap(), &[0]);
    assert_eq!(kernel.memory.read_bytes(rcv + 28 + 11, 1).unwrap(), &[3]);
    assert!(kernel.memory.is_mapped(src2, payload2.len()));

    // Sender deallocate + physical copy unmaps the sender source.
    let src3 = map_scratch(&mut kernel, 0x4000);
    let payload3 = b"sender-deallocates-me".to_vec();
    write(&mut kernel, src3, &payload3);
    write_ool_memory_descriptor(
        &mut kernel,
        msg + 28,
        src3,
        payload3.len() as u32,
        true,
        MACH_MSG_PHYSICAL_COPY,
        MACH_MSG_DESC_OOL,
    );
    assert_eq!(send_msg(&mut kernel, msg, size, 0), MACH_MSG_SUCCESS);
    assert!(!kernel.memory.is_mapped(src3, 1));
    assert_eq!(
        recv_msg(&mut kernel, port, rcv, size + 8, 0),
        MACH_MSG_SUCCESS
    );
    let recv_addr3 = kernel.memory.read_u64(rcv + 28).unwrap();
    assert_eq!(
        kernel
            .memory
            .read_bytes(recv_addr3, payload3.len())
            .unwrap(),
        &payload3[..]
    );
    assert_eq!(kernel.memory.read_bytes(rcv + 28 + 8, 1).unwrap(), &[0]);
}

#[test]
fn local_ool_memory_multiple_descriptors_and_errors() {
    let mut kernel = Kernel::new();
    let port = alloc_receive_with_send(&mut kernel, PortKind::Generic);
    let msg = map_scratch(&mut kernel, 0x4000);
    let rcv = map_scratch(&mut kernel, 0x4000);

    let src_a = map_scratch(&mut kernel, 0x4000);
    let src_b = map_scratch(&mut kernel, 0x4000);
    let data_a = vec![0xAAu8; 0x2001];
    let data_b = vec![0x55u8; 0x30];
    write(&mut kernel, src_a, &data_a);
    write(&mut kernel, src_b, &data_b);

    let size = 60u32; // 28 + 2*16
    write_header(
        &mut kernel,
        msg,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        size,
        port,
        0,
        808,
    );
    write(&mut kernel, msg + 24, &2u32.to_le_bytes());
    write_ool_memory_descriptor(
        &mut kernel,
        msg + 28,
        src_a,
        data_a.len() as u32,
        false,
        MACH_MSG_VIRTUAL_COPY,
        MACH_MSG_DESC_OOL,
    );
    write_ool_memory_descriptor(
        &mut kernel,
        msg + 44,
        src_b,
        data_b.len() as u32,
        false,
        MACH_MSG_VIRTUAL_COPY,
        MACH_MSG_DESC_OOL,
    );
    assert_eq!(send_msg(&mut kernel, msg, size, 0), MACH_MSG_SUCCESS);

    // Too-small receive with RCV_LARGE requeues the whole message, preserving
    // the OOL blobs for the next receive.
    assert_eq!(
        recv_msg(&mut kernel, port, rcv, 16, MACH_RCV_LARGE,),
        MACH_RCV_TOO_LARGE
    );
    assert_eq!(read_u32(&kernel, rcv + 4), size);
    assert_eq!(kernel.ports.queued_messages(port), 1);

    assert_eq!(
        recv_msg(&mut kernel, port, rcv, size + 8, 0),
        MACH_MSG_SUCCESS
    );
    let addr_a = kernel.memory.read_u64(rcv + 28).unwrap();
    let addr_b = kernel.memory.read_u64(rcv + 44).unwrap();
    assert_ne!(addr_a, src_a);
    assert_ne!(addr_b, src_b);
    assert_ne!(addr_a, addr_b);
    assert_eq!(
        kernel.memory.read_bytes(addr_a, data_a.len()).unwrap(),
        &data_a[..]
    );
    assert_eq!(
        kernel.memory.read_bytes(addr_b, data_b.len()).unwrap(),
        &data_b[..]
    );
    assert_eq!(read_u32_at(&kernel, rcv, 20), 808);
    assert_eq!(kernel.ports.queued_messages(port), 0);

    // Invalid OOL source address -> MACH_SEND_INVALID_MEMORY.
    write_ool_memory_descriptor(
        &mut kernel,
        msg + 28,
        src_a,
        0x100,
        false,
        MACH_MSG_VIRTUAL_COPY,
        MACH_MSG_DESC_OOL,
    );
    write_header(
        &mut kernel,
        msg,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        44,
        port,
        0,
        809,
    );
    write(&mut kernel, msg + 24, &1u32.to_le_bytes());
    let bad = 0x0000_7000_0000_0000u64;
    write_ool_memory_descriptor(
        &mut kernel,
        msg + 28,
        bad,
        16,
        false,
        MACH_MSG_VIRTUAL_COPY,
        MACH_MSG_DESC_OOL,
    );
    assert_eq!(send_msg(&mut kernel, msg, 44, 0), MACH_SEND_INVALID_MEMORY);
    assert_eq!(kernel.ports.queued_messages(port), 0);

    // Invalid copy option -> MACH_SEND_INVALID_TYPE.
    write(&mut kernel, msg + 28, &1u32.to_le_bytes());
    write_ool_memory_descriptor(
        &mut kernel,
        msg + 28,
        src_a,
        16,
        false,
        2,
        MACH_MSG_DESC_OOL,
    );
    assert_eq!(send_msg(&mut kernel, msg, 44, 0), MACH_SEND_INVALID_TYPE);
    assert_eq!(kernel.ports.queued_messages(port), 0);
}

#[test]
fn local_ool_ports_arrays_transfer_copy_move_and_invalid_rights() {
    let mut kernel = Kernel::new();
    let inbox = alloc_receive_with_send(&mut kernel, PortKind::Generic);
    let svc1 = alloc_receive(&mut kernel, PortKind::Generic);
    let svc2 = alloc_receive(&mut kernel, PortKind::Generic);
    let svc1_gid = kernel.ports.object_gid(svc1).unwrap_or(0);
    let svc2_gid = kernel.ports.object_gid(svc2).unwrap_or(0);
    // Add send rights under their own names.
    for port in [svc1, svc2] {
        let st = call_mach(
            &mut kernel,
            MACH_PORT_INSERT_RIGHT,
            &[
                TASK_SELF_PORT as u64,
                port as u64,
                port as u64,
                MACH_MSG_TYPE_MAKE_SEND as u64,
            ],
        );
        assert_eq!(st.x[0], KERN_SUCCESS);
    }

    let msg = map_scratch(&mut kernel, 0x4000);
    let rcv = map_scratch(&mut kernel, 0x4000);
    let names = map_scratch(&mut kernel, 0x4000);
    let mut raw = Vec::new();
    raw.extend_from_slice(&svc1.to_le_bytes());
    raw.extend_from_slice(&svc2.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.extend_from_slice(&MACH_PORT_DEAD.to_le_bytes());
    write(&mut kernel, names, &raw);

    let size = 44u32;
    write_header(
        &mut kernel,
        msg,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        size,
        inbox,
        0,
        901,
    );
    write(&mut kernel, msg + 24, &1u32.to_le_bytes());
    write_ool_ports_descriptor(
        &mut kernel,
        msg + 28,
        names,
        4,
        false,
        MACH_MSG_VIRTUAL_COPY,
        MACH_MSG_TYPE_COPY_SEND,
    );
    assert_eq!(send_msg(&mut kernel, msg, size, 0), MACH_MSG_SUCCESS);
    assert!(kernel.ports.is_valid(svc1));
    assert!(kernel.ports.is_valid(svc2));

    assert_eq!(
        recv_msg(&mut kernel, inbox, rcv, size + 8, 0),
        MACH_MSG_SUCCESS
    );
    let desc = rcv + 28;
    let arr_addr = kernel.memory.read_u64(desc).unwrap();
    assert_ne!(arr_addr, names);
    assert_eq!(read_u32(&kernel, desc + 12), 4); // count
    assert_eq!(kernel.memory.read_bytes(desc + 8, 1).unwrap(), &[1]);
    assert_eq!(kernel.memory.read_bytes(desc + 9, 1).unwrap(), &[1]);
    assert_eq!(
        kernel.memory.read_bytes(desc + 10, 1).unwrap(),
        &[MACH_MSG_TYPE_MOVE_SEND as u8]
    );
    assert_eq!(kernel.memory.read_bytes(desc + 11, 1).unwrap(), &[2]);
    let n1 = read_u32(&kernel, arr_addr);
    let n2 = read_u32(&kernel, arr_addr + 4);
    let n3 = read_u32(&kernel, arr_addr + 8);
    let n4 = read_u32(&kernel, arr_addr + 12);
    assert_eq!(n3, 0);
    assert_eq!(n4, MACH_PORT_DEAD);
    assert!(kernel.ports.has_send(n1));
    assert!(kernel.ports.has_send(n2));
    assert!(kernel.ports.is_valid(svc1));
    assert!(kernel.ports.is_valid(svc2));
    let _ = (svc1_gid, svc2_gid);

    // The transferred send rights can be used to reach the original ports.
    let tx = map_scratch(&mut kernel, 0x4000);
    write_header(&mut kernel, tx, MACH_MSG_TYPE_COPY_SEND, 32, n1, 0, 902);
    write(&mut kernel, tx + 24, b"rights");
    assert_eq!(send_msg(&mut kernel, tx, 32, 0), MACH_MSG_SUCCESS);
    assert_eq!(recv_msg(&mut kernel, svc1, rcv, 40, 0), MACH_MSG_SUCCESS);
    assert_eq!(read_u32_at(&kernel, rcv, 20), 902);

    // Sender deallocate removes the names array mapping after send.
    let names2 = map_scratch(&mut kernel, 0x4000);
    write(&mut kernel, names2, &svc1.to_le_bytes());
    write_ool_ports_descriptor(
        &mut kernel,
        msg + 28,
        names2,
        1,
        true,
        MACH_MSG_VIRTUAL_COPY,
        MACH_MSG_TYPE_COPY_SEND,
    );
    assert_eq!(send_msg(&mut kernel, msg, size, 0), MACH_MSG_SUCCESS);
    assert!(!kernel.memory.is_mapped(names2, 4));
    assert_eq!(
        recv_msg(&mut kernel, inbox, rcv, size + 8, 0),
        MACH_MSG_SUCCESS
    );
    let arr2 = kernel.memory.read_u64(rcv + 28).unwrap();
    assert!(kernel.ports.has_send(read_u32(&kernel, arr2)));

    // Invalid right in the array is rejected and leaves valid rights intact.
    let bad_names = map_scratch(&mut kernel, 0x4000);
    let mut bad_raw = Vec::new();
    bad_raw.extend_from_slice(&svc1.to_le_bytes());
    bad_raw.extend_from_slice(&0x7777u32.to_le_bytes());
    write(&mut kernel, bad_names, &bad_raw);
    write_ool_ports_descriptor(
        &mut kernel,
        msg + 28,
        bad_names,
        2,
        false,
        MACH_MSG_VIRTUAL_COPY,
        MACH_MSG_TYPE_COPY_SEND,
    );
    assert_eq!(send_msg(&mut kernel, msg, size, 0), MACH_SEND_INVALID_RIGHT);
    assert_eq!(kernel.ports.queued_messages(inbox), 0);
    assert!(kernel.ports.is_valid(svc1));

    // MOVE_RECEIVE in an OOL port array moves the receive right.
    let moved = alloc_receive(&mut kernel, PortKind::Generic);
    let move_names = map_scratch(&mut kernel, 0x4000);
    write(&mut kernel, move_names, &moved.to_le_bytes());
    write_ool_ports_descriptor(
        &mut kernel,
        msg + 28,
        move_names,
        1,
        false,
        MACH_MSG_VIRTUAL_COPY,
        MACH_MSG_TYPE_MOVE_RECEIVE,
    );
    assert_eq!(send_msg(&mut kernel, msg, size, 0), MACH_MSG_SUCCESS);
    assert!(!kernel.ports.is_valid(moved));
    assert_eq!(
        recv_msg(&mut kernel, inbox, rcv, size + 8, 0),
        MACH_MSG_SUCCESS
    );
    let arr_move = kernel.memory.read_u64(rcv + 28).unwrap();
    let moved_recv = read_u32(&kernel, arr_move);
    assert!(kernel.ports.has_receive(moved_recv));
    assert_eq!(
        kernel.memory.read_bytes(rcv + 28 + 10, 1).unwrap(),
        &[MACH_MSG_TYPE_MOVE_RECEIVE as u8]
    );
}

#[test]
fn local_inline_port_descriptor_transfers_and_rewrites_disposition() {
    let mut kernel = Kernel::new();
    let inbox = alloc_receive_with_send(&mut kernel, PortKind::Generic);
    let svc = alloc_receive(&mut kernel, PortKind::Generic);
    let st = call_mach(
        &mut kernel,
        MACH_PORT_INSERT_RIGHT,
        &[
            TASK_SELF_PORT as u64,
            svc as u64,
            svc as u64,
            MACH_MSG_TYPE_MAKE_SEND as u64,
        ],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);

    let msg = map_scratch(&mut kernel, 0x4000);
    let rcv = map_scratch(&mut kernel, 0x4000);
    let size = 40u32; // header + count + port descriptor(12)
    write_header(
        &mut kernel,
        msg,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        size,
        inbox,
        0,
        903,
    );
    write(&mut kernel, msg + 24, &1u32.to_le_bytes());
    write_port_descriptor(&mut kernel, msg + 28, svc, MACH_MSG_TYPE_MOVE_SEND);
    assert_eq!(send_msg(&mut kernel, msg, size, 0), MACH_MSG_SUCCESS);
    // MOVE_SEND consumed one send right from svc (leaving receive).
    assert!(kernel.ports.has_receive(svc));
    assert!(!kernel.ports.has_send(svc));

    assert_eq!(
        recv_msg(&mut kernel, inbox, rcv, size + 8, 0),
        MACH_MSG_SUCCESS
    );
    let delivered = read_u32(&kernel, rcv + 28);
    assert_ne!(delivered, 0);
    assert_ne!(delivered, svc);
    assert!(kernel.ports.has_send(delivered));
    assert_eq!(
        kernel.memory.read_bytes(rcv + 28 + 10, 1).unwrap(),
        &[MACH_MSG_TYPE_MOVE_SEND as u8]
    );
}
