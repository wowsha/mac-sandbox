//! Tests for the synthetic OpenDirectory/libinfo and SecurityServer service
//! stack: bootstrap lookup ports, XPC connection check-in ownership transfer,
//! request routing to the broker bridge, and generic reply plumbing.

use std::sync::{Arc, Mutex};

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::cfprefs::wire::{self as cpx, Value as WireValue};
use crate::cfprefs::{
    XPC_MSG_ID_CONNECTION_CHECKIN, XPC_MSG_ID_RESPONSE, XPC_MSG_ID_REQUEST,
    XPC_ROUTINE_LOOKUP_HANDLE,
};
use crate::directory::{
    OPENDIRECTORY_SERVICE_NAMES, OPENDIRECTORY_SYNTHETIC_GID, OPENDIRECTORY_SYNTHETIC_NODE,
    is_opendirectory_service,
};
use crate::mach_bridge::{
    BootstrapRequest, BootstrapResponse, BridgeEvent, MachBridge, OpenDirectoryRpcRequest,
    OpenDirectoryRpcResponse, OutgoingMessage, PortGid, SecurityServiceRpcRequest,
    SecurityServiceRpcResponse,
};
use crate::ports::PortKind;
use crate::security_server::{
    SECURITY_SERVICE_NAMES, SECURITY_SYNTHETIC_GID, SECURITY_SYNTHETIC_NODE,
    is_security_service,
};
use crate::xpc_wire::{self, XpcValue};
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

fn add_send_right(kernel: &mut Kernel, port: u32) {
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

fn write_port_descriptor(kernel: &mut Kernel, off: u64, name: u32, disposition: u32) {
    let mut d = [0u8; 12];
    d[0..4].copy_from_slice(&name.to_le_bytes());
    d[8..12].copy_from_slice(&(disposition << 16).to_le_bytes());
    write(kernel, off, &d);
}

fn send_msg(kernel: &mut Kernel, buf: u64, size: u32) -> u64 {
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[buf, MACH_SEND_MSG, size as u64, 0, 0, 0, 0],
    );
    st.x[0]
}

fn recv_msg(kernel: &mut Kernel, name: u32, buf: u64, size: u32) -> u64 {
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[
            buf,
            MACH_RCV_MSG,
            0,
            size as u64,
            name as u64,
            0,
            0,
        ],
    );
    st.x[0]
}

fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}

#[derive(Default)]
struct MockState {
    od_requests: Vec<OpenDirectoryRpcRequest>,
    security_requests: Vec<SecurityServiceRpcRequest>,
    bootstrap_calls: Vec<BootstrapRequest>,
}

struct MockBridge {
    node: u64,
    state: Arc<Mutex<MockState>>,
}

impl MachBridge for MockBridge {
    fn node_id(&self) -> u64 {
        self.node
    }

    fn send_message(&mut self, _message: OutgoingMessage) -> Result<(), u64> {
        Ok(())
    }

    fn bootstrap_call(&mut self, request: BootstrapRequest) -> BootstrapResponse {
        self.state.lock().unwrap().bootstrap_calls.push(request);
        BootstrapResponse::default()
    }

    fn opendirectory_call(
        &mut self,
        request: OpenDirectoryRpcRequest,
    ) -> Option<OpenDirectoryRpcResponse> {
        self.state.lock().unwrap().od_requests.push(request);
        let payload = cpx::encode_dictionary(&[(
            "ok".to_string(),
            WireValue::UInt64(42),
        )]);
        Some(OpenDirectoryRpcResponse {
            reply: Some(cpx::build_mach_reply(XPC_MSG_ID_RESPONSE, &payload)),
            follow_ups: Vec::new(),
            status: 0,
        })
    }

    fn security_service_call(
        &mut self,
        request: SecurityServiceRpcRequest,
    ) -> Option<SecurityServiceRpcResponse> {
        let header_id = request.header_id;
        self.state.lock().unwrap().security_requests.push(request);
        Some(SecurityServiceRpcResponse {
            reply: Some(crate::notify::build_simple_reply(
                header_id,
                &7u32.to_le_bytes(),
            )),
            status: 0,
        })
    }

    fn poll_events(&mut self) -> Vec<BridgeEvent> {
        Vec::new()
    }

    fn port_died(&mut self, _gid: PortGid) {}
}

fn new_kernel(node: u64) -> (Kernel, Arc<Mutex<MockState>>) {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/usr/bin/id");
    kernel.set_process_credentials(Some(0), Some(0));
    let state = Arc::new(Mutex::new(MockState::default()));
    kernel.set_mach_bridge(Box::new(MockBridge {
        node,
        state: Arc::clone(&state),
    }));
    (kernel, state)
}

#[test]
fn service_name_tables_resolve_and_reserved_ids_are_distinct() {
    assert_eq!(OPENDIRECTORY_SERVICE_NAMES.len(), 12);
    assert_eq!(SECURITY_SERVICE_NAMES.len(), 5);
    for name in OPENDIRECTORY_SERVICE_NAMES {
        assert!(is_opendirectory_service(name), "{name}");
        assert!(!is_security_service(name), "{name}");
    }
    for name in SECURITY_SERVICE_NAMES {
        assert!(is_security_service(name), "{name}");
        assert!(!is_opendirectory_service(name), "{name}");
    }
    assert!(!is_opendirectory_service("com.apple.system.notification_center"));
    assert!(!is_security_service("com.example.security"));
    assert_ne!(OPENDIRECTORY_SYNTHETIC_NODE, SECURITY_SYNTHETIC_NODE);
    assert_ne!(OPENDIRECTORY_SYNTHETIC_GID, SECURITY_SYNTHETIC_GID);
    assert_eq!(OPENDIRECTORY_SYNTHETIC_GID >> 32, u64::from(OPENDIRECTORY_SYNTHETIC_NODE));
    assert_eq!(SECURITY_SYNTHETIC_GID >> 32, u64::from(SECURITY_SYNTHETIC_NODE));
}

#[test]
fn xpc_lookup_handle_returns_opendirectory_and_security_ports() {
    let (mut kernel, state) = new_kernel(7);
    let bootstrap_port = kernel.install_standalone_bootstrap_ports();
    assert_ne!(bootstrap_port, MACH_PORT_NULL);
    add_send_right(&mut kernel, bootstrap_port);
    let reply = alloc_receive_with_send(&mut kernel, PortKind::Generic);
    let msg = map_scratch(&mut kernel, 0x1000);
    let rcv = map_scratch(&mut kernel, 0x1000);

    for (name, expected_gid) in [
        (
            "com.apple.system.opendirectoryd.libinfo",
            OPENDIRECTORY_SYNTHETIC_GID,
        ),
        (
            "com.apple.system.opendirectoryd.membership",
            OPENDIRECTORY_SYNTHETIC_GID,
        ),
        (
            "com.apple.system.opendirectoryd.api",
            OPENDIRECTORY_SYNTHETIC_GID,
        ),
        ("com.apple.SecurityServer", SECURITY_SYNTHETIC_GID),
    ] {
        let payload = cpx::encode_dictionary(&[
            ("name".to_string(), WireValue::String(name.to_string())),
            ("handle".to_string(), WireValue::UInt64(0)),
            ("flags".to_string(), WireValue::UInt64(0)),
        ]);
        let size = 24 + payload.len() as u32;
        write_header(
            &mut kernel,
            msg,
            MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_COPY_SEND << 8),
            size,
            bootstrap_port,
            reply,
            (XPC_MSG_ID_REQUEST | XPC_ROUTINE_LOOKUP_HANDLE) as i32,
        );
        write(&mut kernel, msg + 24, &payload);
        assert_eq!(send_msg(&mut kernel, msg, size), MACH_MSG_SUCCESS);
        assert_eq!(
            recv_msg(&mut kernel, reply, rcv, 0x1000),
            MACH_MSG_SUCCESS
        );
        let reply_size = read_u32(&kernel, rcv + 4) as usize;
        let bytes = kernel.memory.read_bytes(rcv, reply_size).expect("reply");
        assert_eq!(read_u32_le(bytes, 20), XPC_MSG_ID_RESPONSE);
        let port_name = read_u32_le(bytes, 28);
        assert_ne!(port_name, 0, "lookup port for {name}");
        assert_eq!(
            kernel.ports.object_gid(port_name),
            Some(expected_gid),
            "lookup gid for {name}"
        );
        let decoded = cpx::decode_payload(cpx::message_payload(bytes).expect("payload"))
            .expect("decode lookup reply");
        assert!(matches!(decoded.get("port"), Some(WireValue::Port(0))));
    }
    assert!(state.lock().unwrap().bootstrap_calls.is_empty());
}

#[test]
fn opendirectory_checkin_transfers_request_port_and_routes_xpc_rpc() {
    let (mut kernel, state) = new_kernel(11);
    let service = kernel
        .ports
        .allocate_send_right_for_gid(OPENDIRECTORY_SYNTHETIC_GID)
        .expect("od send right");
    let request_port = alloc_receive_with_send(&mut kernel, PortKind::Generic);
    let reply_port = alloc_receive_with_send(&mut kernel, PortKind::Generic);
    let msg = map_scratch(&mut kernel, 0x2000);
    let rcv = map_scratch(&mut kernel, 0x2000);

    let checkin_size = 40u32;
    write_header(
        &mut kernel,
        msg,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        checkin_size,
        service,
        0,
        XPC_MSG_ID_CONNECTION_CHECKIN as i32,
    );
    write(&mut kernel, msg + 24, &1u32.to_le_bytes());
    write_port_descriptor(
        &mut kernel,
        msg + 28,
        request_port,
        MACH_MSG_TYPE_MOVE_RECEIVE,
    );
    assert_eq!(send_msg(&mut kernel, msg, checkin_size), MACH_MSG_SUCCESS);
    assert!(!kernel.ports.has_receive(request_port));
    assert!(kernel.ports.has_send(request_port));
    assert_eq!(
        kernel.ports.name_owner_node(request_port),
        Some(OPENDIRECTORY_SYNTHETIC_NODE)
    );

    let request_payload = cpx::encode_dictionary(&[
        ("rpc_version".to_string(), WireValue::Int64(2)),
        (
            "rpc_name".to_string(),
            WireValue::String("getpwuid".to_string()),
        ),
        ("uid".to_string(), WireValue::Int64(0)),
    ]);
    let request_size = 24 + request_payload.len() as u32;
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_COPY_SEND << 8),
        request_size,
        request_port,
        reply_port,
        XPC_MSG_ID_REQUEST as i32,
    );
    write(&mut kernel, msg + 24, &request_payload);
    assert_eq!(send_msg(&mut kernel, msg, request_size), MACH_MSG_SUCCESS);
    {
        let state = state.lock().unwrap();
        assert_eq!(state.od_requests.len(), 1);
        let request = &state.od_requests[0];
        assert_eq!(request.node, 11);
        assert_eq!(request.pid, 1000);
        assert_eq!(request.header_id, XPC_MSG_ID_REQUEST as i32);
        assert_eq!(request.bytes[24..], request_payload[..]);
    }
    assert_eq!(recv_msg(&mut kernel, reply_port, rcv, 0x2000), MACH_MSG_SUCCESS);
    let reply_size = read_u32(&kernel, rcv + 4) as usize;
    let bytes = kernel.memory.read_bytes(rcv, reply_size).expect("reply");
    assert_eq!(read_u32_le(bytes, 20), XPC_MSG_ID_RESPONSE);
    let decoded = cpx::decode_payload(cpx::message_payload(bytes).expect("payload"))
        .expect("decode od reply");
    assert_eq!(decoded.get("ok").and_then(WireValue::as_u64), Some(42));
}

#[test]
fn security_service_checkin_and_mig_reply_routing() {
    let (mut kernel, state) = new_kernel(13);
    let service = kernel
        .ports
        .allocate_send_right_for_gid(SECURITY_SYNTHETIC_GID)
        .expect("security send right");
    let request_port = alloc_receive_with_send(&mut kernel, PortKind::Generic);
    let reply_port = alloc_receive_with_send(&mut kernel, PortKind::Generic);
    let msg = map_scratch(&mut kernel, 0x2000);
    let rcv = map_scratch(&mut kernel, 0x2000);

    let checkin_size = 40u32;
    write_header(
        &mut kernel,
        msg,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        checkin_size,
        service,
        0,
        XPC_MSG_ID_CONNECTION_CHECKIN as i32,
    );
    write(&mut kernel, msg + 24, &1u32.to_le_bytes());
    write_port_descriptor(
        &mut kernel,
        msg + 28,
        request_port,
        MACH_MSG_TYPE_MOVE_RECEIVE,
    );
    assert_eq!(send_msg(&mut kernel, msg, checkin_size), MACH_MSG_SUCCESS);
    assert_eq!(
        kernel.ports.name_owner_node(request_port),
        Some(SECURITY_SYNTHETIC_NODE)
    );

    // A plain MIG request to the checked-in port is forwarded to the
    // synthetic SecurityServer and its generic reply queued on reply_port.
    let mig_size = 24u32;
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_COPY_SEND << 8),
        mig_size,
        request_port,
        reply_port,
        0x1234,
    );
    assert_eq!(send_msg(&mut kernel, msg, mig_size), MACH_MSG_SUCCESS);
    {
        let state = state.lock().unwrap();
        assert_eq!(state.security_requests.len(), 1);
        assert_eq!(state.security_requests[0].header_id, 0x1234);
        assert_eq!(state.security_requests[0].node, 13);
    }
    assert_eq!(recv_msg(&mut kernel, reply_port, rcv, 0x2000), MACH_MSG_SUCCESS);
    let reply_size = read_u32(&kernel, rcv + 4) as usize;
    let bytes = kernel.memory.read_bytes(rcv, reply_size).expect("reply");
    assert_eq!(read_u32_le(bytes, 20), 0x1234 + 100);
    assert_eq!(read_u32_le(bytes, 32), 7);
}

#[test]
fn xpc_arbitrary_root_reply_helper_roundtrips_array() {
    let root = XpcValue::Array(vec![
        XpcValue::Int64(5),
        XpcValue::String("value".to_string()),
    ]);
    let message = xpc_wire::build_reply_message_with_id(&root, 0x2000_0000)
        .expect("build array reply");
    assert_eq!(read_u32_le(&message, 20), 0x2000_0000);
    let (body, ports) = xpc_wire::locate_message_body(&message, false).expect("body");
    let decoded = xpc_wire::decode_object_stream(body, &ports).expect("decode array");
    assert_eq!(decoded, root);
}

#[test]
fn deferred_synthetic_replies_wait_for_deadline_and_wake_scheduler() {
    let mut kernel = Kernel::new();
    let port = kernel.ports.allocate_receive(PortKind::Generic);
    let now = kernel.absolute_time_ns();
    let deadline = now + 1_000_000_000;
    kernel
        .deferred_synthetic_replies
        .push((deadline, port, vec![0u8; 32]));
    assert_eq!(kernel.next_wakeup_ns(), Some(deadline));
    kernel.poll_waits_at(deadline - 1_000_000);
    assert_eq!(kernel.ports.queued_messages_for(port), 0);
    kernel.poll_waits_at(deadline + 1_000_000);
    assert_eq!(kernel.ports.queued_messages_for(port), 1);
    assert_eq!(kernel.next_wakeup_ns(), None);
}
