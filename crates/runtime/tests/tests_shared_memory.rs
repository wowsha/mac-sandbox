//! Cross-worker shared-memory integration tests against the real loopback
//! Mach broker and broker-hosted IOKit service.
//!
//! These tests use two independent worker kernels (each with its own guest
//! address space and host Mach bridge connection) and prove that shared
//! memory-entry mappings, zero-copy OOL message memory and IOSurface backings
//! map the same physical host section pages across workers.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use macsandbox_arch::GuestState;
use macsandbox_iokit::{Value, plist};
use macsandbox_kernel::abi::*;
use macsandbox_kernel::sharedmem::SharedSection;
use macsandbox_kernel::{Kernel, SyscallOutcome, TASK_SELF_PORT};
use macsandbox_runtime::{MachBridgeClient, MachBroker};

fn call_mach(kernel: &mut Kernel, trap: u32, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = (-(trap as i64)) as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    assert_eq!(outcome, SyscallOutcome::Continue, "mach trap {trap}");
    state
}

fn new_worker(broker: &MachBroker, node: u32, pid: i32) -> Kernel {
    let mut kernel = Kernel::new();
    kernel.set_process(pid, 1, "/bin/test");
    let client = MachBridgeClient::connect(&broker.endpoint(), node, pid).expect("connect");
    kernel.set_mach_bridge(Box::new(client));
    assert!(kernel.shared_memory_enabled());
    kernel
}

fn scratch(kernel: &mut Kernel, size: usize) -> u64 {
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

fn read_u64(kernel: &Kernel, addr: u64) -> u64 {
    u64::from_le_bytes(read_bytes(kernel, addr, 8).try_into().unwrap())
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

fn alloc_receive(kernel: &mut Kernel) -> u32 {
    let cell = scratch(kernel, 0x100);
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
        assert!(
            Instant::now() < deadline,
            "receive timed out on {rcv_name} (last {:#x})",
            st.x[0]
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[allow(clippy::too_many_arguments)]
fn mach2_call(
    kernel: &mut Kernel,
    buf: u64,
    send_size: u32,
    rcv_size: u32,
    bits: u32,
    remote: u32,
    id: i32,
    desc_count: u32,
) -> GuestState {
    let options = MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL;
    call_mach(
        kernel,
        MACH_MSG2_TRAP,
        &[
            buf,
            options,
            (u64::from(send_size) << 32) | u64::from(bits),
            u64::from(remote),
            u64::from(id as u32) << 32,
            u64::from(desc_count),
            u64::from(rcv_size),
            0,
        ],
    )
}

fn make_memory_entry(
    kernel: &mut Kernel,
    address: u64,
    size: u64,
    permission: u32,
) -> Result<(u32, u64), u32> {
    let mut request = [0u8; 68];
    request[40..48].copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    request[48..56].copy_from_slice(&size.to_le_bytes());
    request[56..64].copy_from_slice(&address.to_le_bytes());
    request[64..68].copy_from_slice(&permission.to_le_bytes());
    let req_addr = scratch(kernel, 0x400);
    write_bytes(kernel, req_addr, &request);
    let st = mach2_call(
        kernel,
        req_addr,
        68,
        64,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        TASK_SELF_PORT,
        4817,
        1,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let reply_len = read_u32(kernel, req_addr + 4);
    if reply_len == 56 {
        let port = read_u32(kernel, req_addr + 28);
        let out_size = read_u64(kernel, req_addr + 48);
        Ok((port, out_size))
    } else {
        Err(read_u32(kernel, req_addr + 32))
    }
}

#[allow(clippy::too_many_arguments)]
fn map_memory_entry(
    kernel: &mut Kernel,
    object_name: u32,
    size: u64,
    object_offset: u64,
    flags: u64,
    cur_prot: u32,
    max_prot: u32,
) -> Result<u64, u32> {
    let mut map_req = [0u8; 100];
    map_req[24..28].copy_from_slice(&1u32.to_le_bytes());
    map_req[28..32].copy_from_slice(&object_name.to_le_bytes());
    map_req[36..40].copy_from_slice(&(MACH_MSG_TYPE_COPY_SEND << 16).to_le_bytes());
    map_req[40..48].copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    map_req[56..64].copy_from_slice(&size.to_le_bytes());
    map_req[72..76].copy_from_slice(&(flags as u32).to_le_bytes());
    map_req[76..84].copy_from_slice(&object_offset.to_le_bytes());
    map_req[88..92].copy_from_slice(&cur_prot.to_le_bytes());
    map_req[92..96].copy_from_slice(&max_prot.to_le_bytes());
    let map_addr = scratch(kernel, 0x400);
    write_bytes(kernel, map_addr, &map_req);
    let st = mach2_call(
        kernel,
        map_addr,
        100,
        64,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        TASK_SELF_PORT,
        4811,
        1,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let reply_len = read_u32(kernel, map_addr + 4);
    if reply_len == 44 {
        Ok(read_u64(kernel, map_addr + 36))
    } else {
        Err(read_u32(kernel, map_addr + 32))
    }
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

fn write_port_descriptor(kernel: &mut Kernel, off: u64, name: u32, disposition: u32) {
    let mut d = [0u8; 12];
    d[0..4].copy_from_slice(&name.to_le_bytes());
    d[8..12].copy_from_slice(&(disposition << 16).to_le_bytes());
    write_bytes(kernel, off, &d);
}

#[test]
fn memory_entry_maps_real_shared_pages_across_workers() {
    let broker = MachBroker::start().expect("broker");
    let mut a = new_worker(&broker, 1, 101);
    let mut b = new_worker(&broker, 2, 102);

    let size = 0x20000u64;
    let src = scratch(&mut a, size as usize);
    let initial: Vec<u8> = (0..0x200usize).map(|i| (i * 7 + 3) as u8).collect();
    write_bytes(&mut a, src, &initial);
    write_bytes(&mut a, src + 0x10000, b"offset-one");

    // Export the range as a memory entry; the source range is remapped onto
    // a real shared host section in place.
    let (entry_port, out_size) = make_memory_entry(
        &mut a,
        src,
        size,
        VM_PROT_READ | VM_PROT_WRITE,
    )
    .expect("memory entry");
    assert_eq!(out_size, size);
    let entry_gid = a.ports.object_gid(entry_port).expect("entry gid");
    let backing = a
        .memory
        .shared_backing(src, size as usize)
        .expect("source range promoted to shared backing");
    assert_eq!(backing.offset, 0);

    // Transfer the memory-entry port to worker B in a Mach message.
    let inbox_b = alloc_receive(&mut b);
    let inbox_gid = b.ports.object_gid(inbox_b).expect("inbox gid");
    let send_inbox_a = a
        .ports
        .materialize_right_for_gid(inbox_gid, MACH_MSG_TYPE_COPY_SEND)
        .expect("send right");
    let msg = scratch(&mut a, 0x200);
    let msg_size = 40u32; // header 24 + count 4 + port descriptor 12
    write_header(
        &mut a,
        msg,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        msg_size,
        send_inbox_a,
        0,
        0x5151,
    );
    write_bytes(&mut a, msg + 24, &1u32.to_le_bytes());
    write_port_descriptor(&mut a, msg + 28, entry_port, MACH_MSG_TYPE_COPY_SEND);
    assert_eq!(send_message(&mut a, msg, msg_size), MACH_MSG_SUCCESS);

    let rcv_b = scratch(&mut b, 0x200);
    recv_message_wait(&mut b, inbox_b, rcv_b, 64);
    assert_eq!(read_i32(&b, rcv_b + 20), 0x5151);
    let received_port = read_u32(&b, rcv_b + 28);
    assert_ne!(received_port, 0);
    assert_eq!(b.ports.object_gid(received_port), Some(entry_gid));

    // Map the entry at offset 0x10000 in B; read existing data through the
    // mapping and write through it.
    let mapped = map_memory_entry(
        &mut b,
        received_port,
        0x10000,
        0x10000,
        VM_FLAGS_ANYWHERE,
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
    )
    .expect("map entry offset");
    assert_eq!(read_bytes(&b, mapped, 10), b"offset-one");
    write_bytes(&mut b, mapped + 0x20, b"from-B!!");
    assert_eq!(read_bytes(&a, src + 0x10000 + 0x20, 8), b"from-B!!");
    write_bytes(&mut a, src + 0x10000 + 0x30, b"from-A!!");
    assert_eq!(read_bytes(&b, mapped + 0x30, 8), b"from-A!!");

    // Mapping at offset 0 gives the same physical bytes as well.
    let mapped0 = map_memory_entry(
        &mut b,
        received_port,
        0x1000,
        0,
        VM_FLAGS_ANYWHERE,
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
    )
    .expect("map entry start");
    assert_eq!(read_bytes(&b, mapped0, initial.len()), initial);

    // Read-only entry: writable mapping is rejected, read-only succeeds.
    let (ro_port, _) = make_memory_entry(&mut a, src, 0x4000, VM_PROT_READ).expect("ro entry");
    let ro_gid = a.ports.object_gid(ro_port).expect("ro gid");
    let ro_remote = b
        .ports
        .materialize_right_for_gid(ro_gid, MACH_MSG_TYPE_COPY_SEND)
        .expect("ro remote");
    let err = map_memory_entry(
        &mut b,
        ro_remote,
        0x4000,
        0,
        VM_FLAGS_ANYWHERE,
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
    )
    .expect_err("writable map of read-only entry must fail");
    assert_eq!(err as u64, KERN_PROTECTION_FAILURE);
    let ro_mapped = map_memory_entry(
        &mut b,
        ro_remote,
        0x4000,
        0,
        VM_FLAGS_ANYWHERE,
        VM_PROT_READ,
        VM_PROT_READ,
    )
    .expect("read-only map");
    assert_eq!(read_bytes(&b, ro_mapped, initial.len()), initial);

    // Out-of-bounds entry mapping and object_offset are rejected.
    let bad = map_memory_entry(
        &mut b,
        received_port,
        0x2000,
        0x1f000,
        VM_FLAGS_ANYWHERE,
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
    )
    .expect_err("entry bounds must be enforced");
    assert_eq!(bad as u64, KERN_INVALID_ARGUMENT);

    // Unmap the offset-0 mapping; keep the offset and read-only mappings
    // alive across worker A's exit.
    let mut state = GuestState::default();
    state.x[16] = u64::from(SYS_MUNMAP);
    state.x[0] = mapped0;
    state.x[1] = 0x1000;
    let outcome = b.handle_syscall(&mut state);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_eq!(state.x[0], 0);
    assert!(!b.memory.is_mapped(mapped0, 0x1000));

    drop(a);
    broker.node_exited(1);
    // A's duplicated handle is gone, but B's mappings still own section view
    // handles and remain readable/writable.
    assert_eq!(read_bytes(&b, ro_mapped, initial.len()), initial);
    assert_eq!(read_bytes(&b, mapped + 0x20, 8), b"from-B!!");
    write_bytes(&mut b, mapped + 0x40, b"still-ok");
    assert_eq!(read_bytes(&b, mapped + 0x40, 8), b"still-ok");

    // Unmap the last B views: the broker released A's canonical object on
    // node death, so the named section is now destroyed.
    for (addr, len) in [(ro_mapped, 0x4000u64), (mapped, 0x10000u64)] {
        let mut state = GuestState::default();
        state.x[16] = u64::from(SYS_MUNMAP);
        state.x[0] = addr;
        state.x[1] = len;
        let outcome = b.handle_syscall(&mut state);
        assert_eq!(outcome, SyscallOutcome::Continue);
        assert_eq!(state.x[0], 0);
    }
    assert_eq!(broker.shared_entry_count(), 0);
    assert!(!SharedSection::exists(backing.object_id));
}

#[test]
fn shared_ool_memory_is_zero_copy_and_uncapped() {
    let broker = MachBroker::start().expect("broker");
    let mut a = new_worker(&broker, 1, 111);
    let mut b = new_worker(&broker, 2, 112);

    // 17 MiB exceeds the historical 16 MiB eager OOL copy cap.
    let size = 17 * 1024 * 1024usize;
    let size64 = size as u64;
    let src = scratch(&mut a, size);
    write_bytes(&mut a, src, b"start-marker");
    write_bytes(&mut a, src + size64 - 12, b"end-marker!!");
    let (_, out_size) = make_memory_entry(
        &mut a,
        src,
        size64,
        VM_PROT_READ | VM_PROT_WRITE,
    )
    .expect("memory entry for large shared range");
    assert_eq!(out_size as usize, size);

    let inbox_b = alloc_receive(&mut b);
    let inbox_gid = b.ports.object_gid(inbox_b).expect("inbox gid");
    let send_inbox_a = a
        .ports
        .materialize_right_for_gid(inbox_gid, MACH_MSG_TYPE_COPY_SEND)
        .expect("send right");

    let msg = scratch(&mut a, 0x400);
    let msg_size = 44u32; // header 24 + count 4 + OOL memory descriptor 16
    write_header(
        &mut a,
        msg,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        msg_size,
        send_inbox_a,
        0,
        0x6161,
    );
    write_bytes(&mut a, msg + 24, &1u32.to_le_bytes());
    write_ool_memory_descriptor(
        &mut a,
        msg + 28,
        src,
        size as u32,
        false,
        MACH_MSG_VIRTUAL_COPY,
    );
    assert_eq!(send_message(&mut a, msg, msg_size), MACH_MSG_SUCCESS);

    let rcv_b = scratch(&mut b, 0x400);
    recv_message_wait(&mut b, inbox_b, rcv_b, 64);
    assert_eq!(read_i32(&b, rcv_b + 20), 0x6161);
    let mapped_b = read_u64(&b, rcv_b + 28);
    let desc_size = read_u32(&b, rcv_b + 40) as usize;
    assert_ne!(mapped_b, 0);
    assert_eq!(desc_size, size);
    assert!(
        b.memory.shared_backing(mapped_b, size).is_some(),
        "receiver OOL mapping must be backed by the shared section"
    );
    assert_eq!(read_bytes(&b, mapped_b, 12), b"start-marker");
    assert_eq!(
        read_bytes(&b, mapped_b + size64 - 12, 12),
        b"end-marker!!"
    );

    // Direct coherence through the zero-copy OOL mapping.
    write_bytes(&mut b, mapped_b + 0x1000000, b"ool-write");
    assert_eq!(read_bytes(&a, src + 0x1000000, 9), b"ool-write");
    write_bytes(&mut a, src + 0x800000, b"src-write");
    assert_eq!(read_bytes(&b, mapped_b + 0x800000, 9), b"src-write");

    // Eager (non-shared-backed) OOL memory still obeys the 16 MiB safety cap
    // without needing to map the oversized payload.
    let plain = scratch(&mut a, 0x4000);
    let msg2 = scratch(&mut a, 0x200);
    write_header(
        &mut a,
        msg2,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        44,
        send_inbox_a,
        0,
        0x6162,
    );
    write_bytes(&mut a, msg2 + 24, &1u32.to_le_bytes());
    write_ool_memory_descriptor(
        &mut a,
        msg2 + 28,
        plain,
        (16 * 1024 * 1024 + 1) as u32,
        false,
        MACH_MSG_VIRTUAL_COPY,
    );
    assert_eq!(send_message(&mut a, msg2, 44), MACH_SEND_TOO_LARGE);
}

// ---------------------------------------------------------------------------
// IOSurface tests
// ---------------------------------------------------------------------------

fn padded(mut bytes: Vec<u8>) -> Vec<u8> {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
    bytes
}

fn header(bits: u32, size: u32, remote: u32, local: u32, id: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&bits.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&remote.to_le_bytes());
    out.extend_from_slice(&local.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(id as u32).to_le_bytes());
    out
}

fn simple_request(id: i32, remote: u32, local: u32, body: &[u8]) -> Vec<u8> {
    let size = 32 + body.len();
    let mut out = header(0x1513, size as u32, remote, local, id);
    out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    out.extend_from_slice(body);
    out
}

fn port_desc(name: u32, disposition: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&name.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(disposition << 16).to_le_bytes());
    out
}

fn ool_desc(address: u64, size: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&address.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 1]);
    out.extend_from_slice(&size.to_le_bytes());
    out
}

fn complex_request(id: i32, remote: u32, local: u32, descs: &[Vec<u8>], body: &[u8]) -> Vec<u8> {
    let desc_len: usize = descs.iter().map(Vec::len).sum();
    let size = 28 + desc_len + 8 + body.len();
    let mut out = header(
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8),
        size as u32,
        remote,
        local,
        id,
    );
    out.extend_from_slice(&(descs.len() as u32).to_le_bytes());
    for desc in descs {
        out.extend_from_slice(desc);
    }
    out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    out.extend_from_slice(body);
    out
}

fn call_iokit(
    kernel: &mut Kernel,
    scratch_addr: u64,
    request: &[u8],
    rcv_size: u32,
) -> (u32, Vec<u8>) {
    write_bytes(kernel, scratch_addr, request);
    let bits = u32::from_le_bytes(request[0..4].try_into().unwrap());
    let remote = u32::from_le_bytes(request[8..12].try_into().unwrap());
    let local = u32::from_le_bytes(request[12..16].try_into().unwrap());
    let id = i32::from_le_bytes(request[20..24].try_into().unwrap());
    let desc_count = if bits & MACH_MSGH_BITS_COMPLEX != 0 {
        u32::from_le_bytes(request[24..28].try_into().unwrap())
    } else {
        0
    };
    let send_size = request.len() as u32;
    let x2 = (u64::from(send_size) << 32) | u64::from(bits);
    let x3 = (u64::from(local) << 32) | u64::from(remote);
    let x4 = u64::from(id as u32) << 32;
    let x5 = (u64::from(local) << 32) | u64::from(desc_count);
    let options = MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL;
    let st = call_mach(
        kernel,
        MACH_MSG2_TRAP,
        &[
            scratch_addr,
            options,
            x2,
            x3,
            x4,
            x5,
            u64::from(rcv_size),
            0,
        ],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let reply_len = read_u32(kernel, scratch_addr + 4) as usize;
    let reply = read_bytes(kernel, scratch_addr, reply_len.max(36).min(rcv_size as usize));
    (st.x[0] as u32, reply)
}

fn reply_port(reply: &[u8]) -> u32 {
    assert_ne!(
        u32::from_le_bytes(reply[0..4].try_into().unwrap()) & MACH_MSGH_BITS_COMPLEX,
        0
    );
    assert_eq!(u32::from_le_bytes(reply[24..28].try_into().unwrap()), 1);
    u32::from_le_bytes(reply[28..32].try_into().unwrap())
}

fn reply_retcode(reply: &[u8]) -> u32 {
    u32::from_le_bytes(reply[32..36].try_into().unwrap())
}

fn reply_scalar(reply: &[u8]) -> u64 {
    assert_eq!(reply_retcode(reply), 0);
    assert_eq!(u32::from_le_bytes(reply[40..44].try_into().unwrap()), 1);
    u64::from_le_bytes(reply[44..52].try_into().unwrap())
}

fn open_iosurface_client(kernel: &mut Kernel) -> (u32, u64) {
    let buf = scratch(kernel, 0x2000);
    let mut dict = BTreeMap::new();
    dict.insert(
        "IOProviderClass".to_string(),
        Value::String("IOSurfaceRoot".to_string()),
    );
    let blob = plist::to_binary(&Value::Dictionary(dict));
    let mut body = Vec::new();
    body.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    body.extend_from_slice(&padded(blob));
    let reply_port_a = alloc_receive(kernel);
    let req = simple_request(2880, 0x103, reply_port_a, &body);
    let (_, reply) = call_iokit(kernel, buf, &req, 64);
    let service = reply_port(&reply);

    let reply_port_b = alloc_receive(kernel);
    let mut open_body = Vec::new();
    open_body.extend_from_slice(&0u32.to_le_bytes());
    open_body.extend_from_slice(&[0u8; 8]);
    open_body.extend_from_slice(&0u32.to_le_bytes());
    let req = complex_request(
        2862,
        service,
        reply_port_b,
        &[
            port_desc(TASK_SELF_PORT, MACH_MSG_TYPE_COPY_SEND),
            ool_desc(0, 0),
        ],
        &open_body,
    );
    let (_, reply) = call_iokit(kernel, buf, &req, 64);
    let connection = reply_port(&reply);
    (connection, buf)
}

fn iosurface_connect_call(
    kernel: &mut Kernel,
    buf: u64,
    connection: u32,
    selector: u32,
    scalars: &[u64],
    scalar_out: u32,
    rcv_size: u32,
) -> Vec<u8> {
    let reply_port = alloc_receive(kernel);
    let mut body = Vec::new();
    body.extend_from_slice(&selector.to_le_bytes());
    body.extend_from_slice(&(scalars.len() as u32).to_le_bytes());
    for value in scalars {
        body.extend_from_slice(&value.to_le_bytes());
    }
    body.extend_from_slice(&0u32.to_le_bytes()); // inband input count
    body.extend_from_slice(&0u64.to_le_bytes()); // ool input
    body.extend_from_slice(&0u64.to_le_bytes()); // ool input size
    body.extend_from_slice(&0u32.to_le_bytes()); // inband output capacity
    body.extend_from_slice(&scalar_out.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes()); // ool output
    body.extend_from_slice(&0u64.to_le_bytes()); // ool output size
    let req = simple_request(2865, connection, reply_port, &body);
    let (_, reply) = call_iokit(kernel, buf, &req, rcv_size);
    reply
}

#[test]
fn iosurface_backing_is_shared_between_workers() {
    let broker = MachBroker::start().expect("broker");
    let mut a = new_worker(&broker, 1, 201);
    let mut b = new_worker(&broker, 2, 202);
    let (conn_a, _buf_a) = open_iosurface_client(&mut a);
    let (conn_b, _buf_b) = open_iosurface_client(&mut b);
    let buf_a = scratch(&mut a, 0x2000);
    let buf_b = scratch(&mut b, 0x2000);

    // Worker A creates a 64x32 RGBA surface; width/height/bpr determine the
    // backing object size (256 * 32 = 8 KiB, rounded to the surface page).
    let reply = iosurface_connect_call(
        &mut a,
        buf_a,
        conn_a,
        0,
        &[64, 32, 256, 0x4247_5241, 4, 0],
        1,
        64,
    );
    let surface_id = reply_scalar(&reply);
    assert_eq!(surface_id, 1);

    // Worker B looks up the same shared surface by id.
    let reply = iosurface_connect_call(&mut b, buf_b, conn_b, 1, &[surface_id], 1, 64);
    assert_eq!(reply_scalar(&reply), surface_id);

    // Both workers obtain a memory-entry port for the same surface backing.
    let reply = iosurface_connect_call(
        &mut a,
        buf_a,
        conn_a,
        macsandbox_iokit::mig::iosurface::GET_MEMORY_ENTRY,
        &[surface_id],
        0,
        128,
    );
    let entry_port_a = reply_port(&reply);
    let reply = iosurface_connect_call(
        &mut b,
        buf_b,
        conn_b,
        macsandbox_iokit::mig::iosurface::GET_MEMORY_ENTRY,
        &[surface_id],
        0,
        128,
    );
    let entry_port_b = reply_port(&reply);
    assert_ne!(entry_port_a, entry_port_b);

    let mapped_a = map_memory_entry(
        &mut a,
        entry_port_a,
        0x4000,
        0,
        VM_FLAGS_ANYWHERE,
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
    )
    .expect("map surface backing A");
    let mapped_b = map_memory_entry(
        &mut b,
        entry_port_b,
        0x4000,
        0,
        VM_FLAGS_ANYWHERE,
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
    )
    .expect("map surface backing B");

    // Pixel writes through worker A's mapping are immediately visible through
    // worker B's mapping (same physical section pages).
    let pixels: Vec<u8> = (0..256u32).map(|i| (i * 11 + 5) as u8).collect();
    write_bytes(&mut a, mapped_a + 0x40, &pixels);
    assert_eq!(read_bytes(&b, mapped_b + 0x40, pixels.len()), pixels);
    write_bytes(&mut b, mapped_b + 0x200, b"surface-from-B");
    assert_eq!(read_bytes(&a, mapped_a + 0x200, 14), b"surface-from-B");
}


fn map_remote_entry(
    owner: &Kernel,
    target: &mut Kernel,
    entry_port: u32,
    size: u64,
    cur_prot: u32,
    max_prot: u32,
) -> Result<u64, u32> {
    let gid = owner.ports.object_gid(entry_port).expect("entry gid");
    let remote = target
        .ports
        .materialize_right_for_gid(gid, MACH_MSG_TYPE_COPY_SEND)
        .expect("remote send right");
    map_memory_entry(
        target,
        remote,
        size,
        0,
        VM_FLAGS_ANYWHERE,
        cur_prot,
        max_prot,
    )
}

#[test]
fn memory_entry_flags_follow_xnu_semantics() {
    let broker = MachBroker::start().expect("broker");
    let mut a = new_worker(&broker, 21, 201);
    let mut b = new_worker(&broker, 22, 202);
    let size = 0x4000u64;

    // Unknown MAP_MEM bits are rejected (KERN_INVALID_VALUE), not masked.
    let src = scratch(&mut a, size as usize);
    write_bytes(&mut a, src, b"flag-source-data");
    let err = make_memory_entry(&mut a, src, size, VM_PROT_READ | 0x0000_0100)
        .expect_err("unknown flag must fail");
    assert_eq!(err as u64, KERN_INVALID_VALUE);
    let err = make_memory_entry(&mut a, src, size, VM_PROT_READ | MAP_MEM_ONLY)
        .expect_err("MAP_MEM_ONLY requires parent entry");
    assert_eq!(err as u64, KERN_INVALID_ARGUMENT);
    let err = make_memory_entry(
        &mut a,
        src,
        size,
        VM_PROT_READ | MAP_MEM_PURGABLE_KERNEL_ONLY,
    )
    .expect_err("kernel-only purgable requires purgable");
    assert_eq!(err as u64, KERN_INVALID_ARGUMENT);

    // MAP_MEM_VM_SHARE shares the live source pages across workers.
    let (share_port, out_size) = make_memory_entry(
        &mut a,
        src,
        size,
        VM_PROT_READ | VM_PROT_WRITE | MAP_MEM_VM_SHARE,
    )
    .expect("VM_SHARE entry");
    assert_eq!(out_size, size);
    assert!(a.memory.shared_backing(src, size as usize).is_some());
    let mapped = map_remote_entry(
        &a,
        &mut b,
        share_port,
        size,
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
    )
    .expect("map VM_SHARE");
    write_bytes(&mut a, src + 0x10, b"shared-A");
    assert_eq!(read_bytes(&b, mapped + 0x10, 8), b"shared-A");
    write_bytes(&mut b, mapped + 0x20, b"shared-B");
    assert_eq!(read_bytes(&a, src + 0x20, 8), b"shared-B");

    // VM_PROT_IS_MASK keeps only the requested protection bits; the mask bit
    // itself is not stored as a permission, and mapping checks still apply.
    let (mask_port, _) = make_memory_entry(
        &mut a,
        src,
        size,
        VM_PROT_READ | VM_PROT_IS_MASK | MAP_MEM_VM_SHARE,
    )
    .expect("IS_MASK entry");
    let err = map_remote_entry(
        &a,
        &mut b,
        mask_port,
        size,
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
    )
    .expect_err("masked entry must be read-only");
    assert_eq!(err as u64, KERN_PROTECTION_FAILURE);
    let mask_mapped = map_remote_entry(
        &a,
        &mut b,
        mask_port,
        size,
        VM_PROT_READ,
        VM_PROT_READ,
    )
    .expect("read-only mapping of masked entry");
    assert_eq!(read_bytes(&b, mask_mapped + 0x10, 8), b"shared-A");

    // MAP_MEM_VM_COPY snapshots the source into a NEW independent object and
    // leaves the source private (not promoted to shared memory).
    let copy_src = scratch(&mut a, size as usize);
    write_bytes(&mut a, copy_src, b"copy-original");
    let (copy_port, _) = make_memory_entry(
        &mut a,
        copy_src,
        size,
        VM_PROT_READ | VM_PROT_WRITE | MAP_MEM_VM_COPY,
    )
    .expect("VM_COPY entry");
    assert!(
        a.memory.shared_backing(copy_src, size as usize).is_none(),
        "VM_COPY must not promote/alias the source"
    );
    let copy_mapped = map_remote_entry(
        &a,
        &mut b,
        copy_port,
        size,
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
    )
    .expect("map VM_COPY");
    assert_eq!(read_bytes(&b, copy_mapped, 13), b"copy-original");
    write_bytes(&mut b, copy_mapped, b"copy-changed!");
    assert_eq!(read_bytes(&a, copy_src, 13), b"copy-original");
    write_bytes(&mut a, copy_src, b"source-changed");
    assert_eq!(read_bytes(&b, copy_mapped, 13), b"copy-changed!");

    // MAP_MEM_NAMED_CREATE creates a fresh zero-filled object; source data is
    // not copied and the source stays private.
    let named_src = scratch(&mut a, size as usize);
    write_bytes(&mut a, named_src, b"named-source");
    let (named_port, _) = make_memory_entry(
        &mut a,
        named_src,
        size,
        VM_PROT_READ | VM_PROT_WRITE | MAP_MEM_NAMED_CREATE,
    )
    .expect("NAMED_CREATE entry");
    assert!(a.memory.shared_backing(named_src, size as usize).is_none());
    let named_mapped = map_remote_entry(
        &a,
        &mut b,
        named_port,
        size,
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
    )
    .expect("map NAMED_CREATE");
    assert_eq!(read_bytes(&b, named_mapped, 13), vec![0u8; 13]);
    write_bytes(&mut b, named_mapped, b"named-output");
    assert_eq!(read_bytes(&a, named_src, 12), b"named-source");

    // Purgable is only valid with NAMED_CREATE and write permission.
    let err = make_memory_entry(
        &mut a,
        named_src,
        size,
        VM_PROT_READ | MAP_MEM_NAMED_CREATE | MAP_MEM_PURGABLE,
    )
    .expect_err("read-only purgable named create must fail");
    assert_eq!(err as u64, KERN_INVALID_ARGUMENT);
    let (purgable_port, _) = make_memory_entry(
        &mut a,
        named_src,
        size,
        VM_PROT_READ
            | VM_PROT_WRITE
            | MAP_MEM_NAMED_CREATE
            | MAP_MEM_PURGABLE
            | MAP_MEM_PURGABLE_KERNEL_ONLY
            | MAP_MEM_LEDGER_TAGGED
            | MAP_MEM_GRAB_SECLUDED,
    )
    .expect("purgable named create");
    let purgable_mapped = map_remote_entry(
        &a,
        &mut b,
        purgable_port,
        size,
        VM_PROT_READ,
        VM_PROT_READ,
    )
    .expect("map purgable named create");
    assert_eq!(read_bytes(&b, purgable_mapped, 8), vec![0u8; 8]);

    // MAP_MEM_NAMED_REUSE without a parent falls through to the share path.
    let reuse_src = scratch(&mut a, size as usize);
    write_bytes(&mut a, reuse_src, b"reuse-data");
    let (reuse_port, _) = make_memory_entry(
        &mut a,
        reuse_src,
        size,
        VM_PROT_READ | MAP_MEM_NAMED_REUSE,
    )
    .expect("NAMED_REUSE without parent");
    assert!(a.memory.shared_backing(reuse_src, size as usize).is_some());
    let reuse_mapped = map_remote_entry(
        &a,
        &mut b,
        reuse_port,
        size,
        VM_PROT_READ,
        VM_PROT_READ,
    )
    .expect("map NAMED_REUSE");
    assert_eq!(read_bytes(&b, reuse_mapped, 10), b"reuse-data");

    // DATA_ADDR flags are accepted for page-aligned data offsets, and rejected
    // for unaligned offsets in this backend (no partial data offset storage).
    let (data_port, _) = make_memory_entry(
        &mut a,
        src,
        size,
        VM_PROT_READ | MAP_MEM_USE_DATA_ADDR | MAP_MEM_VM_SHARE,
    )
    .expect("aligned USE_DATA_ADDR");
    let data_mapped = map_remote_entry(
        &a,
        &mut b,
        data_port,
        size,
        VM_PROT_READ,
        VM_PROT_READ,
    )
    .expect("map aligned USE_DATA_ADDR");
    assert_eq!(read_bytes(&b, data_mapped + 0x10, 8), b"shared-A");
    let err = make_memory_entry(
        &mut a,
        src + 0x100,
        size - 0x100,
        VM_PROT_READ | MAP_MEM_USE_DATA_ADDR | MAP_MEM_VM_SHARE,
    )
    .expect_err("unaligned USE_DATA_ADDR must fail");
    assert_eq!(err as u64, KERN_INVALID_ARGUMENT);
    let err = make_memory_entry(
        &mut a,
        src + 0x100,
        size - 0x100,
        VM_PROT_READ | MAP_MEM_4K_DATA_ADDR | MAP_MEM_VM_SHARE,
    )
    .expect_err("unaligned 4K_DATA_ADDR must fail");
    assert_eq!(err as u64, KERN_INVALID_ARGUMENT);
}

#[test]
fn iosurface_real_client_state_maps_pixels_metadata_and_traps() {
    let broker = MachBroker::start().expect("broker");
    let mut a = new_worker(&broker, 31, 301);
    let (conn, _) = open_iosurface_client(&mut a);
    let buf = scratch(&mut a, 0x3000);
    let mut dict = BTreeMap::new();
    dict.insert("IOSurfaceWidth".to_string(), Value::Integer(4));
    dict.insert("IOSurfaceHeight".to_string(), Value::Integer(3));
    dict.insert("IOSurfaceBytesPerRow".to_string(), Value::Integer(16));
    dict.insert(
        "IOSurfacePixelFormat".to_string(),
        Value::Integer(0x4247_5241),
    );
    let blob = plist::to_binary(&Value::Dictionary(dict));
    let mut body = Vec::new();
    body.extend_from_slice(&0u32.to_le_bytes()); // selector CREATEClient
    body.extend_from_slice(&1u32.to_le_bytes()); // scalar count
    body.extend_from_slice(&0u64.to_le_bytes()); // parent id
    body.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    body.extend_from_slice(&padded(blob));
    body.extend_from_slice(&0u64.to_le_bytes()); // ool input
    body.extend_from_slice(&0u64.to_le_bytes()); // ool input size
    body.extend_from_slice(&0xc68u32.to_le_bytes()); // inband output cap
    body.extend_from_slice(&0u32.to_le_bytes()); // scalar output cap
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    let rp = alloc_receive(&mut a);
    let req = simple_request(2865, conn, rp, &body);
    let (_, reply) = call_iokit(&mut a, buf, &req, 0x1000);
    assert_eq!(reply_retcode(&reply), 0);
    let inband_len = u32::from_le_bytes(reply[36..40].try_into().unwrap()) as usize;
    assert_eq!(inband_len, 0xc68);
    let state = &reply[40..40 + inband_len];
    let base_va = read_u64_from(state, 0);
    let meta_va = read_u64_from(state, 8);
    assert_ne!(base_va, 0);
    assert_ne!(meta_va, 0);
    assert_eq!(
        u32::from_le_bytes(state[0x18..0x1c].try_into().unwrap()),
        1
    );
    // Pixel mapping is live in the guest; metadata page carries seed/in-use.
    write_bytes(&mut a, base_va + 8, b"pixels!!");
    assert_eq!(read_bytes(&a, base_va + 8, 8), b"pixels!!");
    assert_ne!(read_u32(&a, meta_va + 0x0c), 0);
    assert_ne!(read_u32(&a, meta_va + 0x18), 0);

    // Fast trap lock writes the surface seed through the guest pointer.
    let seed_ptr = scratch(&mut a, 0x40);
    let st = call_mach(
        &mut a,
        MACH_IOKIT_USER_CLIENT,
        &[u64::from(conn), 2, 1, 0, seed_ptr],
    );
    assert_eq!(st.x[0], 0);
    assert_ne!(read_u32(&a, seed_ptr), 0);
    let st = call_mach(
        &mut a,
        MACH_IOKIT_USER_CLIENT,
        &[u64::from(conn), 0, 1, 0, 0],
    );
    assert_eq!(st.x[0], 0);
}

fn read_u64_from(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
}
