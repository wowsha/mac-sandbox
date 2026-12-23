//! Runtime-level cross-worker IOKit test against the real loopback Mach
//! broker: two independent kernels (workers) share the broker-hosted IOKit
//! registry, transfer a synthetic IOKit service port through a Mach message,
//! and drive interest notifications plus IOConnect methods across workers.

use macsandbox_arch::GuestState;
use macsandbox_iokit::{Value, plist};
use macsandbox_kernel::Kernel;
use macsandbox_kernel::SyscallOutcome;
use macsandbox_kernel::abi::*;
use macsandbox_runtime::{MachBridgeClient, MachBroker};

const TASK_SELF_PORT: u32 = 0x0203;

fn scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch")
}

fn put(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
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

fn reply_port(reply: &[u8]) -> u32 {
    assert_ne!(
        u32::from_le_bytes(reply[0..4].try_into().unwrap()) & MACH_MSGH_BITS_COMPLEX,
        0
    );
    assert_eq!(u32::from_le_bytes(reply[24..28].try_into().unwrap()), 1);
    u32::from_le_bytes(reply[28..32].try_into().unwrap())
}

fn match_bytes(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut dict = std::collections::BTreeMap::new();
    for (k, v) in pairs {
        dict.insert((*k).to_string(), Value::String((*v).to_string()));
    }
    plist::to_binary(&Value::Dictionary(dict))
}

fn kobject_call(kernel: &mut Kernel, buf: u64, request: &[u8], rcv_size: u32) -> (u32, Vec<u8>) {
    put(kernel, buf, request);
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
            .expect("reply size")
            .try_into()
            .unwrap(),
    ) as usize;
    let reply = kernel
        .memory
        .read_bytes(buf, reply_len.max(36).min(rcv_size as usize))
        .unwrap()
        .to_vec();
    (st.x[0] as u32, reply)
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

fn padded(mut bytes: Vec<u8>) -> Vec<u8> {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
    bytes
}

fn push_cstring(out: &mut Vec<u8>, text: &str) {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&padded(bytes));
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

fn alloc_receive_port(kernel: &mut Kernel) -> u32 {
    let cell = scratch(kernel, 0x100);
    put(kernel, cell, &0u32.to_le_bytes());
    let st = call_mach(
        kernel,
        MACH_PORT_ALLOCATE,
        &[
            u64::from(TASK_SELF_PORT),
            u64::from(MACH_PORT_RIGHT_RECEIVE),
            cell,
        ],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);
    kernel.memory.read_u32(cell).unwrap()
}

#[test]
fn worker_kernels_share_broker_iokit_and_transfer_service_ports() {
    let broker = MachBroker::start().expect("broker");
    let endpoint = broker.endpoint();

    let mut worker_a = Kernel::new();
    worker_a.set_process(5001, 1, "/bin/iokit-a");
    worker_a.set_mach_bridge(Box::new(
        MachBridgeClient::connect(&endpoint, 5001, 5001).expect("bridge a"),
    ));
    let mut worker_b = Kernel::new();
    worker_b.set_process(5002, 1, "/bin/iokit-b");
    worker_b.set_mach_bridge(Box::new(
        MachBridgeClient::connect(&endpoint, 5002, 5002).expect("bridge b"),
    ));

    let buf_a = scratch(&mut worker_a, 0x400);
    let buf_b = scratch(&mut worker_b, 0x400);

    // Worker A matches AppleSMC through the broker-hosted registry.
    let reply_a = alloc_receive_port(&mut worker_a);
    let matching = match_bytes(&[("IOProviderClass", "AppleSMC")]);
    let mut body = Vec::new();
    body.extend_from_slice(&(matching.len() as u32).to_le_bytes());
    body.extend_from_slice(&padded(matching));
    let req = simple_request(2880, 0x103, reply_a, &body);
    let (_, reply) = kobject_call(&mut worker_a, buf_a, &req, 64);
    let service = reply_port(&reply);
    assert!(service >= 0x4100_0000);

    // Worker B checks in a receive port via the shared bootstrap name
    // registry; worker A looks it up and sends the IOKit service port right.
    let (status, dest_b) = worker_b.bootstrap_check_in_alloc("com.example.iokit.transfer");
    assert_eq!(status, macsandbox_kernel::bootstrap::BOOTSTRAP_SUCCESS);
    let remote = worker_a
        .bootstrap_look_up("com.example.iokit.transfer")
        .expect("lookup worker B port");

    let msg = scratch(&mut worker_a, 0x100);
    let send_size = 40u32;
    let bits = MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND;
    let mut request = header(bits, send_size, remote, 0, 0);
    request.extend_from_slice(&1u32.to_le_bytes());
    request.extend_from_slice(&port_desc(service, MACH_MSG_TYPE_MOVE_SEND));
    put(&mut worker_a, msg, &request);
    let st = call_mach(
        &mut worker_a,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG, u64::from(send_size), 0, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);

    worker_b.poll_mach_bridge();
    let rcv = scratch(&mut worker_b, 0x100);
    let st = call_mach(
        &mut worker_b,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 0x80, u64::from(dest_b), 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let transferred = u32::from_le_bytes(
        worker_b
            .memory
            .read_bytes(rcv + 28, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(transferred, service);

    // Worker B queries the transferred service class from the shared broker.
    let reply_b = alloc_receive_port(&mut worker_b);
    let req = simple_request(2800, transferred, reply_b, &[]);
    let (_, reply) = kobject_call(&mut worker_b, buf_b, &req, 128);
    let count = u32::from_le_bytes(reply[40..44].try_into().unwrap()) as usize;
    let class = String::from_utf8_lossy(&reply[44..44 + count])
        .trim_end_matches('\0')
        .to_string();
    assert_eq!(class, "AppleSMC");

    // Worker B registers an interest notification with a wake port and checks
    // the returned IONotifier class from worker A.
    let wake = alloc_receive_port(&mut worker_b);
    let mut body = Vec::new();
    push_cstring(&mut body, "IOGeneralInterest");
    body.extend_from_slice(&0u32.to_le_bytes());
    let req = complex_request(
        2869,
        transferred,
        reply_b,
        &[port_desc(wake, MACH_MSG_TYPE_COPY_SEND)],
        &body,
    );
    let (_, reply) = kobject_call(&mut worker_b, buf_b, &req, 64);
    let notifier = reply_port(&reply);
    assert!(notifier >= 0x4100_0000);
    let req = simple_request(2800, notifier, reply_a, &[]);
    let (_, reply) = kobject_call(&mut worker_a, buf_a, &req, 128);
    let count = u32::from_le_bytes(reply[40..44].try_into().unwrap()) as usize;
    assert_eq!(
        String::from_utf8_lossy(&reply[44..44 + count]).trim_end_matches('\0'),
        "IONotifier"
    );

    // Open a user client from B; A uses the same connection to call OPEN.
    let mut open_body = Vec::new();
    open_body.extend_from_slice(&0u32.to_le_bytes());
    open_body.extend_from_slice(&[0u8; 8]);
    open_body.extend_from_slice(&0u32.to_le_bytes());
    let req = complex_request(
        2862,
        transferred,
        reply_b,
        &[
            port_desc(TASK_SELF_PORT, MACH_MSG_TYPE_COPY_SEND),
            ool_desc(0, 0),
        ],
        &open_body,
    );
    let (_, reply) = kobject_call(&mut worker_b, buf_b, &req, 64);
    let connection = reply_port(&reply);

    let mut call_body = Vec::new();
    call_body.extend_from_slice(&0u32.to_le_bytes()); // selector OPEN
    call_body.extend_from_slice(&0u32.to_le_bytes()); // scalar input count
    call_body.extend_from_slice(&0u32.to_le_bytes()); // inband input count
    call_body.extend_from_slice(&0u64.to_le_bytes());
    call_body.extend_from_slice(&0u64.to_le_bytes());
    call_body.extend_from_slice(&16u32.to_le_bytes());
    call_body.extend_from_slice(&4u32.to_le_bytes());
    call_body.extend_from_slice(&0u64.to_le_bytes());
    call_body.extend_from_slice(&0u64.to_le_bytes());
    let req = simple_request(2865, connection, reply_a, &call_body);
    let (_, reply) = kobject_call(&mut worker_a, buf_a, &req, 64);
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 2965);
    assert_eq!(u32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(reply[40..44].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(reply[44..52].try_into().unwrap()), 1);

    // Property lookup from B returns an OOL OSSerialize blob mapped into B's
    // guest memory (profile-independent property on the service).
    let mut prop_body = Vec::new();
    push_cstring(&mut prop_body, "");
    push_cstring(&mut prop_body, "IOUserClientClass");
    prop_body.extend_from_slice(&0u32.to_le_bytes());
    let req = simple_request(2879, transferred, reply_b, &prop_body);
    let (_, reply) = kobject_call(&mut worker_b, buf_b, &req, 256);
    let ool_addr = u64::from_le_bytes(reply[28..36].try_into().unwrap());
    let ool_size = u32::from_le_bytes(reply[40..44].try_into().unwrap()) as usize;
    let blob = worker_b.memory.read_bytes(ool_addr, ool_size).unwrap();
    assert_eq!(
        plist::parse(blob).unwrap().as_str(),
        Some("AppleSMCUserClient")
    );

    // Closing the connection from B invalidates A's handle.
    let req = simple_request(2816, connection, reply_b, &[]);
    let (_, reply) = kobject_call(&mut worker_b, buf_b, &req, 40);
    assert_eq!(u32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
    let req = simple_request(2817, connection, reply_a, &[]);
    let (_, reply) = kobject_call(&mut worker_a, buf_a, &req, 40);
    assert_ne!(u32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
}
