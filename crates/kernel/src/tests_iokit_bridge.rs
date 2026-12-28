//! Cross-worker IOKit tests: shared broker-hosted registry, synthetic IOKit
//! service/connection ports transferred through Mach messages between worker
//! nodes, interest notifications, and IOConnect method dispatch.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use macsandbox_arch::GuestState;
use macsandbox_iokit::{Iokit, Value, plist};

use crate::abi::*;
use crate::mach_bridge::{
    BootstrapRequest, BootstrapResponse, BridgeEvent, IncomingMessage, IokitMigReply,
    IokitMigRequest, MachBridge, OutgoingMessage, PortGid,
};
use crate::ports::{IOKIT_PORT_BASE, PortKind, gid_node};
use crate::*;

#[derive(Default)]
struct SharedBridge {
    iokit: Iokit,
    inboxes: HashMap<u32, Vec<BridgeEvent>>,
    wake_bindings: Vec<usize>,
    port_died: Vec<u64>,
}

struct MockIokitBridge {
    node: u64,
    shared: Arc<Mutex<SharedBridge>>,
}

impl MachBridge for MockIokitBridge {
    fn node_id(&self) -> u64 {
        self.node
    }

    fn send_message(&mut self, message: OutgoingMessage) -> Result<(), u64> {
        let dest_node = gid_node(message.dest_gid);
        let incoming = IncomingMessage {
            dest_gid: message.dest_gid,
            dest_disposition: message.dest_disposition,
            reply_gid: message.reply_gid,
            reply_disposition: message.reply_disposition,
            voucher_gid: message.voucher_gid,
            header_bits: message.header_bits,
            header_id: message.header_id,
            bytes: message.bytes,
            descriptors: message.descriptors,
            ool_memory: message.ool_memory,
            ool_ports: message.ool_ports,
            shmem_writes: message.shmem_writes,
            source_pid: message.source_pid,
            source_uid: message.source_uid,
            source_euid: message.source_euid,
            source_audit_token: message.source_audit_token,
            source_security_token: message.source_security_token,
        };
        let mut shared = self.shared.lock().unwrap();
        shared
            .inboxes
            .entry(dest_node)
            .or_default()
            .push(BridgeEvent::Message(Box::new(incoming)));
        Ok(())
    }

    fn bootstrap_call(&mut self, _request: BootstrapRequest) -> BootstrapResponse {
        BootstrapResponse::default()
    }

    fn iokit_call(&mut self, request: IokitMigRequest) -> Option<IokitMigReply> {
        let mut shared = self.shared.lock().unwrap();
        shared.wake_bindings.push(request.port_bindings.len());
        let reply = shared.iokit.handle_mig(&request.request);
        let ool_blobs = shared.iokit.take_ool_blobs();
        Some(IokitMigReply {
            reply,
            ool_blobs,
            ..Default::default()
        })
    }

    fn poll_events(&mut self) -> Vec<BridgeEvent> {
        let mut shared = self.shared.lock().unwrap();
        shared
            .inboxes
            .get_mut(&(self.node as u32))
            .map(std::mem::take)
            .unwrap_or_default()
    }

    fn port_died(&mut self, gid: PortGid) {
        self.shared.lock().unwrap().port_died.push(gid);
    }
}

fn new_kernel(node: u64, shared: &Arc<Mutex<SharedBridge>>) -> Kernel {
    let mut kernel = Kernel::new();
    kernel.set_process(1000 + node as i32, 1, "/bin/iokit-worker");
    kernel.set_mach_bridge(Box::new(MockIokitBridge {
        node,
        shared: Arc::clone(shared),
    }));
    kernel
}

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

#[allow(clippy::too_many_arguments)]
fn kobject_call(
    kernel: &mut Kernel,
    buf: u64,
    send_size: u32,
    rcv_size: u32,
    remote: u32,
    local: u32,
    id: i32,
    bits: u32,
    desc_count: u32,
) -> GuestState {
    let x2 = (u64::from(send_size) << 32) | u64::from(bits);
    let x3 = (u64::from(local) << 32) | u64::from(remote);
    let x4 = u64::from(id as u32) << 32;
    let x5 = (u64::from(local) << 32) | u64::from(desc_count);
    let x6 = u64::from(rcv_size);
    let options = MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL;
    call_mach(
        kernel,
        MACH_MSG2_TRAP,
        &[buf, options, x2, x3, x4, x5, x6, 0],
    )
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

fn call_iokit(kernel: &mut Kernel, buf: u64, request: &[u8], rcv_size: u32) -> (u32, Vec<u8>) {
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
    let st = kobject_call(
        kernel,
        buf,
        request.len() as u32,
        rcv_size,
        remote,
        local,
        id,
        bits,
        desc_count,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS, "kobject MIG call failed");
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
        .unwrap_or_default()
        .to_vec();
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

fn cstring_reply(reply: &[u8]) -> String {
    assert_eq!(reply_retcode(reply), 0);
    let count = u32::from_le_bytes(reply[40..44].try_into().unwrap()) as usize;
    let bytes = &reply[44..44 + count];
    String::from_utf8_lossy(bytes)
        .trim_end_matches('\0')
        .to_string()
}

fn matching_service(kernel: &mut Kernel, buf: u64, class: &str) -> u32 {
    let mut dict = std::collections::BTreeMap::new();
    dict.insert(
        "IOProviderClass".to_string(),
        Value::String(class.to_string()),
    );
    let blob = plist::to_binary(&Value::Dictionary(dict));
    let mut body = Vec::new();
    body.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    body.extend_from_slice(&padded(blob));
    let reply = kernel.ports.allocate_receive(PortKind::ReplyPort);
    let request = simple_request(2880, kernel.io_main_port.unwrap_or(0x103), reply, &body);
    let (_, reply_bytes) = call_iokit(kernel, buf, &request, 64);
    let service = reply_port(&reply_bytes);
    assert!(service >= IOKIT_PORT_BASE);
    assert!(kernel.ports.is_iokit_service(service));
    service
}

#[test]
fn iokit_service_port_transfers_between_workers_and_dispatches_methods() {
    let shared = Arc::new(Mutex::new(SharedBridge::default()));
    let mut worker_a = new_kernel(11, &shared);
    let mut worker_b = new_kernel(22, &shared);

    let buf_a = scratch(&mut worker_a, 0x400);
    let buf_b = scratch(&mut worker_b, 0x400);
    let service = matching_service(&mut worker_a, buf_a, "AppleSMC");

    // Worker A sends the service port (MOVE_SEND) to a receive right owned by
    // worker B through the cross-worker Mach bridge.
    let dest_b = worker_b.ports.allocate_receive(PortKind::Generic);
    let dest_gid = worker_b.ports.object_gid(dest_b).expect("dest gid");
    let remote = worker_a
        .ports
        .materialize_right_for_gid(dest_gid, MACH_MSG_TYPE_COPY_SEND)
        .expect("remote send right");

    let msg = scratch(&mut worker_a, 0x100);
    let local = worker_a.ports.allocate_receive(PortKind::ReplyPort);
    let send_size = 40u32;
    let bits =
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_MOVE_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8);
    let mut request = header(bits, send_size, remote, local, 0);
    request.extend_from_slice(&1u32.to_le_bytes());
    request.extend_from_slice(&port_desc(service, MACH_MSG_TYPE_MOVE_SEND));
    put(&mut worker_a, msg, &request);
    let st = call_mach(
        &mut worker_a,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG, u64::from(send_size), 0, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert!(!worker_a.ports.has_send(service));

    // Worker B drains the broker event and receives the transferred right.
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
    assert!(worker_b.ports.is_iokit_service(transferred));

    // B queries the shared IOKit object class.
    let reply_port_b = worker_b.ports.allocate_receive(PortKind::ReplyPort);
    let req = simple_request(2800, transferred, reply_port_b, &[]);
    let (_, reply) = call_iokit(&mut worker_b, buf_b, &req, 128);
    assert_eq!(cstring_reply(&reply), "AppleSMC");

    // B registers an interest notification with a local wake port. The kernel
    // forwards the wake port gid binding to the broker-hosted IOKit service.
    let wake_port = worker_b.ports.allocate_receive(PortKind::Generic);
    let mut body = Vec::new();
    push_cstring(&mut body, "IOGeneralInterest");
    body.extend_from_slice(&0u32.to_le_bytes());
    let req = complex_request(
        2869,
        transferred,
        reply_port_b,
        &[port_desc(wake_port, MACH_MSG_TYPE_COPY_SEND)],
        &body,
    );
    let (_, reply) = call_iokit(&mut worker_b, buf_b, &req, 64);
    let notifier = reply_port(&reply);
    assert_ne!(notifier, 0);
    assert!(worker_b.ports.is_iokit_service(notifier));
    assert!(
        shared.lock().unwrap().wake_bindings.iter().any(|n| *n > 0),
        "wake port descriptor binding should be forwarded to the broker"
    );
    let req = simple_request(2800, notifier, reply_port_b, &[]);
    let (_, reply) = call_iokit(&mut worker_b, buf_b, &req, 128);
    assert_eq!(cstring_reply(&reply), "IONotifier");

    // Open a user client on the service and invoke AppleSMC OPEN from worker A,
    // then use the same connection from worker B (all state lives in broker).
    let mut open_body = Vec::new();
    open_body.extend_from_slice(&0u32.to_le_bytes()); // connect_type
    open_body.extend_from_slice(&[0u8; 8]); // ndr padding
    open_body.extend_from_slice(&0u32.to_le_bytes()); // propertiesCnt
    let req = complex_request(
        2862,
        transferred,
        reply_port_b,
        &[
            port_desc(TASK_SELF_PORT, MACH_MSG_TYPE_COPY_SEND),
            ool_desc(0, 0),
        ],
        &open_body,
    );
    let (_, reply) = call_iokit(&mut worker_b, buf_b, &req, 64);
    let connection = reply_port(&reply);
    assert!(worker_b.ports.is_iokit_service(connection));

    // io_connect_get_service from worker A using B's connection port name.
    let reply_port_a = worker_a.ports.allocate_receive(PortKind::ReplyPort);
    let req = simple_request(2817, connection, reply_port_a, &[]);
    let (_, reply) = call_iokit(&mut worker_a, buf_a, &req, 64);
    assert_eq!(reply_port(&reply), service);

    // io_connect_method(OPEN) through worker A's client.
    let mut call_body = Vec::new();
    call_body.extend_from_slice(&0u32.to_le_bytes()); // selector OPEN
    call_body.extend_from_slice(&0u32.to_le_bytes()); // scalar_input count
    call_body.extend_from_slice(&0u32.to_le_bytes()); // inband_input count
    call_body.extend_from_slice(&0u64.to_le_bytes()); // ool_input
    call_body.extend_from_slice(&0u64.to_le_bytes()); // ool_input_size
    call_body.extend_from_slice(&16u32.to_le_bytes()); // inband output capacity
    call_body.extend_from_slice(&4u32.to_le_bytes()); // scalar output capacity
    call_body.extend_from_slice(&0u64.to_le_bytes()); // ool_output
    call_body.extend_from_slice(&0u64.to_le_bytes()); // ool_output_size
    let req = simple_request(2865, connection, reply_port_a, &call_body);
    let (_, reply) = call_iokit(&mut worker_a, buf_a, &req, 64);
    assert_eq!(reply_retcode(&reply), 0);
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 2965);
    let scalar_count = u32::from_le_bytes(reply[40..44].try_into().unwrap());
    assert_eq!(scalar_count, 1);
    assert_eq!(u64::from_le_bytes(reply[44..52].try_into().unwrap()), 1);

    // Closing the connection from worker B invalidates it for worker A.
    let req = simple_request(2816, connection, reply_port_b, &[]);
    let (_, reply) = call_iokit(&mut worker_b, buf_b, &req, 40);
    assert_eq!(reply_retcode(&reply), 0);
    let req = simple_request(2817, connection, reply_port_a, &[]);
    let (_, reply) = call_iokit(&mut worker_a, buf_a, &req, 40);
    assert_ne!(reply_retcode(&reply), 0);
}

#[test]
fn platform_registry_exposes_expanded_services_and_power_properties() {
    let shared = Arc::new(Mutex::new(SharedBridge::default()));
    let mut worker = new_kernel(33, &shared);
    let buf = scratch(&mut worker, 0x400);

    // Device tree root exposes profile-derived platform identity.
    let dt_reply_port = worker.ports.allocate_receive(PortKind::ReplyPort);
    let mut body = Vec::new();
    push_cstring(&mut body, "IODeviceTree:/");
    let req = simple_request(2809, 0x101, dt_reply_port, &body);
    let (_, reply) = call_iokit(&mut worker, buf, &req, 64);
    let dt = reply_port(&reply);

    let mut body = Vec::new();
    push_cstring(&mut body, "");
    push_cstring(&mut body, "board-id");
    body.extend_from_slice(&0u32.to_le_bytes());
    let req = simple_request(2879, dt, dt_reply_port, &body);
    let (_, reply) = call_iokit(&mut worker, buf, &req, 256);
    assert_ne!(
        u32::from_le_bytes(reply[0..4].try_into().unwrap()) & MACH_MSGH_BITS_COMPLEX,
        0
    );
    let ool_addr = u64::from_le_bytes(reply[28..36].try_into().unwrap());
    let size = u32::from_le_bytes(reply[40..44].try_into().unwrap());
    let blob = worker
        .memory
        .read_bytes(ool_addr, size as usize)
        .expect("ool blob");
    assert_eq!(
        plist::parse(blob).unwrap().as_str(),
        Some("Mac-0000000000000001")
    );

    // PMGR device-tree node is reachable by path and has matching properties.
    let mut body = Vec::new();
    push_cstring(&mut body, "IODeviceTree:/arm-io/pmgr");
    let req = simple_request(2809, 0x101, dt_reply_port, &body);
    let (_, reply) = call_iokit(&mut worker, buf, &req, 64);
    let pmgr = reply_port(&reply);
    let req = simple_request(2800, pmgr, dt_reply_port, &[]);
    let (_, reply) = call_iokit(&mut worker, buf, &req, 128);
    assert_eq!(cstring_reply(&reply), "ApplePMGR");

    // IOPMrootDomain exposes power state and user-client class.
    let pm_root = matching_service(&mut worker, buf, "IOPMrootDomain");
    let mut body = Vec::new();
    push_cstring(&mut body, "");
    push_cstring(&mut body, "SystemSleepType");
    body.extend_from_slice(&0u32.to_le_bytes());
    let req = simple_request(2879, pm_root, dt_reply_port, &body);
    let (_, reply) = call_iokit(&mut worker, buf, &req, 256);
    assert_ne!(
        u32::from_le_bytes(reply[0..4].try_into().unwrap()) & MACH_MSGH_BITS_COMPLEX,
        0
    );
    let ool_addr = u64::from_le_bytes(reply[28..36].try_into().unwrap());
    let size = u32::from_le_bytes(reply[40..44].try_into().unwrap());
    let blob = worker
        .memory
        .read_bytes(ool_addr, size as usize)
        .expect("pm root property blob");
    assert_eq!(plist::parse(blob).unwrap().as_str(), Some("Normal"));
}
