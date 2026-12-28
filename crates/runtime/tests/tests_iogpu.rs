// SPDX-License-Identifier: MIT
//! Cross-worker synthetic IOGPU tests (STUB(metal/iogpu)): broker-backed
//! shared resource backing, fixed guest mappings, stamp page sharing and the
//! submission stub through the real loopback Mach broker.

use macsandbox_arch::GuestState;
use macsandbox_iokit::iogpu::{self, selector};
use macsandbox_iokit::plist::{self, Value};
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
    assert_eq!(outcome, SyscallOutcome::Continue, "mach trap {trap}");
    state
}

fn new_worker(broker: &MachBroker, node: u32, pid: i32) -> Kernel {
    let mut kernel = Kernel::new();
    kernel.set_process(pid, 1, "/bin/iogpu-test");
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

fn alloc_receive(kernel: &mut Kernel) -> u32 {
    let cell = scratch(kernel, 0x100);
    let st = call_mach(
        kernel,
        MACH_PORT_ALLOCATE,
        &[TASK_SELF_PORT as u64, MACH_PORT_RIGHT_RECEIVE as u64, cell],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);
    u32::from_le_bytes(read_bytes(kernel, cell, 4).try_into().unwrap())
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

fn call_iokit(kernel: &mut Kernel, buf: u64, request: &[u8], rcv_size: u32) -> Vec<u8> {
    write_bytes(kernel, buf, request);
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
        &[buf, options, x2, x3, x4, x5, u64::from(rcv_size), 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let reply_len = u32::from_le_bytes(
        kernel
            .memory
            .read_bytes(buf + 4, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    read_bytes(kernel, buf, reply_len.max(36).min(rcv_size as usize))
}

fn reply_port(reply: &[u8]) -> u32 {
    assert_ne!(
        u32::from_le_bytes(reply[0..4].try_into().unwrap()) & 0x8000_0000,
        0
    );
    u32::from_le_bytes(reply[28..32].try_into().unwrap())
}

fn reply_retcode(reply: &[u8]) -> u32 {
    u32::from_le_bytes(reply[32..36].try_into().unwrap())
}

fn decode_method_reply(reply: &[u8]) -> (Vec<u8>, Vec<u64>) {
    assert_eq!(reply_retcode(reply), 0);
    let ret = &reply[36..];
    let inband_cnt = u32::from_le_bytes(ret[0..4].try_into().unwrap()) as usize;
    let inband = ret[4..4 + inband_cnt].to_vec();
    let mut pos = 4 + ((inband_cnt + 3) & !3);
    let scalar_cnt = u32::from_le_bytes(ret[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let mut scalars = Vec::new();
    for _ in 0..scalar_cnt {
        scalars.push(u64::from_le_bytes(ret[pos..pos + 8].try_into().unwrap()));
        pos += 8;
    }
    (inband, scalars)
}

fn open_accelerator(kernel: &mut Kernel, buf: u64) -> u32 {
    let mut dict = std::collections::BTreeMap::new();
    dict.insert(
        "IOProviderClass".to_string(),
        Value::String("IOAccelerator".to_string()),
    );
    let blob = plist::to_binary(&Value::Dictionary(dict));
    let mut body = Vec::new();
    body.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    body.extend_from_slice(&blob);
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    let reply = alloc_receive(kernel);
    let request = simple_request(2880, 0x101, reply, &body);
    let reply = call_iokit(kernel, buf, &request, 64);
    let service = reply_port(&reply);

    let reply = alloc_receive(kernel);
    let mut open_body = Vec::new();
    open_body.extend_from_slice(&iogpu::DEVICE_USER_CLIENT_TYPE.to_le_bytes());
    open_body.extend_from_slice(&[0u8; 8]);
    open_body.extend_from_slice(&0u32.to_le_bytes());
    let request = complex_request(
        2862,
        service,
        reply,
        &[port_desc(0x0203, 19), ool_desc(0, 0)],
        &open_body,
    );
    let reply = call_iokit(kernel, buf, &request, 64);
    assert_eq!(reply_retcode(&reply), 0);
    reply_port(&reply)
}

#[allow(clippy::too_many_arguments)]
fn device_call(
    kernel: &mut Kernel,
    buf: u64,
    conn: u32,
    selector: u32,
    scalars: &[u64],
    inband: &[u8],
    inband_out: u32,
    scalar_out: u32,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&selector.to_le_bytes());
    body.extend_from_slice(&(scalars.len() as u32).to_le_bytes());
    for value in scalars {
        body.extend_from_slice(&value.to_le_bytes());
    }
    body.extend_from_slice(&(inband.len() as u32).to_le_bytes());
    body.extend_from_slice(inband);
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&inband_out.to_le_bytes());
    body.extend_from_slice(&scalar_out.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    let reply = alloc_receive(kernel);
    let request = simple_request(2865, conn, reply, &body);
    call_iokit(kernel, buf, &request, 1024)
}

#[test]
fn broker_backed_iogpu_resources_and_stamps_are_shared_across_workers() {
    let broker = MachBroker::start().expect("broker");
    let mut a = new_worker(&broker, 1, 701);
    let mut b = new_worker(&broker, 2, 702);
    let buf_a = scratch(&mut a, 0x4000);
    let buf_b = scratch(&mut b, 0x4000);
    let conn_a = open_accelerator(&mut a, buf_a);
    let conn_b = open_accelerator(&mut b, buf_b);

    // Worker A creates a resource; the broker allocates its shared section
    // and the kernel maps it into A at the returned fixed address.
    let mut args = vec![0u8; 0x68];
    args[0x18..0x20].copy_from_slice(&0x8000u64.to_le_bytes());
    let reply = device_call(
        &mut a,
        buf_a,
        conn_a,
        selector::NEW_RESOURCE,
        &[],
        &args,
        0x50,
        0,
    );
    let (return_data, _) = decode_method_reply(&reply);
    let resource_id = i32::from_le_bytes(return_data[28..32].try_into().unwrap());
    assert_eq!(resource_id, 1);
    let addr_a = u64::from_le_bytes(return_data[8..16].try_into().unwrap());

    // Worker B maps the same resource id into its own task via
    // IOConnectMapMemory64 (MIG 2863).
    let mut map_body = Vec::new();
    map_body.extend_from_slice(&(resource_id as u32).to_le_bytes());
    map_body.extend_from_slice(&0u64.to_le_bytes());
    map_body.extend_from_slice(&0u64.to_le_bytes());
    map_body.extend_from_slice(&0u32.to_le_bytes());
    let reply_port = alloc_receive(&mut b);
    let request = simple_request(2863, conn_b, reply_port, &map_body);
    let reply = call_iokit(&mut b, buf_b, &request, 64);
    assert_eq!(reply_retcode(&reply), 0);
    let addr_b = u64::from_le_bytes(reply[36..44].try_into().unwrap());
    assert_ne!(addr_a, addr_b);

    write_bytes(&mut a, addr_a, b"from-worker-a");
    assert_eq!(read_bytes(&b, addr_b, 13), b"from-worker-a");
    write_bytes(&mut b, addr_b + 64, b"from-worker-b");
    assert_eq!(read_bytes(&a, addr_a + 64, 13), b"from-worker-b");
    let backing_a = a
        .memory
        .shared_backing(addr_a, 0x8000)
        .expect("A shared resource backing");
    let backing_b = b
        .memory
        .shared_backing(addr_b, 0x8000)
        .expect("B shared resource backing");
    assert_eq!(backing_a.object_id, backing_b.object_id);

    // The stamp page is a shared section too: both workers see the same
    // object id after requesting the event machine.
    let reply_a = device_call(
        &mut a,
        buf_a,
        conn_a,
        selector::GET_EVENT_MACHINE,
        &[],
        &[],
        0x218,
        0,
    );
    let (event_a, _) = decode_method_reply(&reply_a);
    let stamp_a = u64::from_le_bytes(event_a[0..8].try_into().unwrap());
    let reply_b = device_call(
        &mut b,
        buf_b,
        conn_b,
        selector::GET_EVENT_MACHINE,
        &[],
        &[],
        0x218,
        0,
    );
    let (event_b, _) = decode_method_reply(&reply_b);
    let stamp_b = u64::from_le_bytes(event_b[0..8].try_into().unwrap());
    assert_ne!(stamp_a, stamp_b);
    let stamp_backing_a = a
        .memory
        .shared_backing(stamp_a, 4)
        .expect("A stamp backing");
    let stamp_backing_b = b
        .memory
        .shared_backing(stamp_b, 4)
        .expect("B stamp backing");
    assert_eq!(stamp_backing_a.object_id, stamp_backing_b.object_id);
    assert_eq!(stamp_backing_a.perms & macsandbox_kernel::memory::PAGE_WRITE, 0);

    // Queue creation and submission work through the shared broker state.
    let reply = device_call(
        &mut a,
        buf_a,
        conn_a,
        selector::NEW_COMMAND_QUEUE,
        &[],
        &[0u8; 0x410],
        4,
        0,
    );
    let (queue_id, _) = decode_method_reply(&reply);
    assert_eq!(u32::from_le_bytes(queue_id.try_into().unwrap()), 1);
    let reply = device_call(
        &mut b,
        buf_b,
        conn_b,
        selector::SUBMIT_COMMAND_BUFFERS,
        &[1],
        b"cross-worker submission",
        0,
        1,
    );
    let (_, scalars) = decode_method_reply(&reply);
    assert_eq!(scalars, vec![0]);
    let _ = iogpu::STAMP_STEP;
}
