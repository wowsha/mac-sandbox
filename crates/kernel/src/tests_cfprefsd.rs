//! Synthetic `cfprefsd` protocol, wire codec and Mach routing tests.

use std::sync::{Arc, Mutex};

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::cfprefs::wire::{self, Value as WireValue};
use crate::cfprefs::{
    CFPREFS_SYNTHETIC_GID, CFPREFS_SYNTHETIC_NODE, XPC_MSG_ID_CONNECTION_CHECKIN,
    XPC_MSG_ID_RESPONSE, XPC_ROUTINE_LOOKUP_HANDLE, is_cfprefs_service,
};
use crate::mach_bridge::{
    BootstrapRequest, BootstrapResponse, BridgeEvent, CfPrefsRpcRequest, CfPrefsRpcResponse,
    MachBridge, OutgoingMessage, PortGid,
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

#[derive(Default)]
struct MockCfState {
    requests: Vec<CfPrefsRpcRequest>,
    bootstrap_calls: Vec<BootstrapRequest>,
}

struct MockCfBridge {
    node: u64,
    state: Arc<Mutex<MockCfState>>,
}

impl MachBridge for MockCfBridge {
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

    fn cfprefs_call(&mut self, request: CfPrefsRpcRequest) -> Option<CfPrefsRpcResponse> {
        self.state.lock().unwrap().requests.push(request);
        let payload = wire::encode_dictionary(&[(
            "ack".to_string(),
            WireValue::UInt64(7),
        )]);
        Some(CfPrefsRpcResponse {
            reply: Some(wire::build_mach_reply(XPC_MSG_ID_RESPONSE, &payload)),
            status: 0,
        })
    }

    fn poll_events(&mut self) -> Vec<BridgeEvent> {
        Vec::new()
    }

    fn port_died(&mut self, _gid: PortGid) {}
}

fn new_kernel(node: u64) -> (Kernel, Arc<Mutex<MockCfState>>) {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/defaults");
    kernel.set_process_credentials(Some(0), Some(0));
    let state = Arc::new(Mutex::new(MockCfState::default()));
    kernel.set_mach_bridge(Box::new(MockCfBridge {
        node,
        state: Arc::clone(&state),
    }));
    (kernel, state)
}

#[test]
fn wire_codec_round_trips_all_property_list_value_types() {
    let entries = vec![
        ("null".to_string(), WireValue::Null),
        ("bool".to_string(), WireValue::Bool(true)),
        ("int".to_string(), WireValue::Int64(-42)),
        ("uint".to_string(), WireValue::UInt64(0xDEAD_BEEF_CAFE_BABE)),
        ("double".to_string(), WireValue::Double(1.5)),
        ("date".to_string(), WireValue::Date(789_015_845.0)),
        ("data".to_string(), WireValue::Data(vec![1, 2, 3, 255])),
        ("string".to_string(), WireValue::String("hello".to_string())),
        (
            "uuid".to_string(),
            WireValue::Uuid([
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ]),
        ),
        (
            "array".to_string(),
            WireValue::Array(vec![
                WireValue::String("a".to_string()),
                WireValue::Int64(2),
                WireValue::Bool(false),
            ]),
        ),
        (
            "dict".to_string(),
            WireValue::Dictionary(vec![
                ("nested".to_string(), WireValue::String("value".to_string())),
                ("port".to_string(), WireValue::Port(3)),
            ]),
        ),
    ];
    let encoded = wire::encode_dictionary(&entries);
    let decoded = wire::decode_payload(&encoded).expect("decode");
    assert_eq!(decoded, WireValue::Dictionary(entries));
    assert_eq!(
        wire::dictionary_string(&decoded, "string"),
        Some("hello")
    );
    let dict = decoded.as_dict().expect("dict");
    let array = dict
        .iter()
        .find(|(key, _)| key == "array")
        .and_then(|(_, value)| value.as_array())
        .expect("array");
    assert_eq!(array.len(), 3);
    let data = dict
        .iter()
        .find(|(key, _)| key == "data")
        .and_then(|(_, value)| value.as_data())
        .expect("data");
    assert_eq!(data, &[1, 2, 3, 255]);
}

#[test]
fn wire_message_payload_handles_simple_and_complex_mach_messages() {
    let payload = wire::encode_dictionary(&[(
        "flag".to_string(),
        WireValue::Bool(true),
    )]);

    let mut simple = vec![0u8; 24 + payload.len()];
    simple[0..4].copy_from_slice(&0x13u32.to_le_bytes());
    simple[4..8].copy_from_slice(&((24 + payload.len()) as u32).to_le_bytes());
    simple[24..].copy_from_slice(&payload);
    assert_eq!(wire::message_payload(&simple), Some(payload.as_slice()));

    let mut complex = vec![0u8; 40 + payload.len()];
    complex[0..4].copy_from_slice(&0x8000_0013u32.to_le_bytes());
    complex[4..8].copy_from_slice(&((40 + payload.len()) as u32).to_le_bytes());
    complex[24..28].copy_from_slice(&1u32.to_le_bytes());
    complex[40..].copy_from_slice(&payload);
    assert_eq!(wire::message_payload(&complex), Some(payload.as_slice()));

    // A descriptor table that does not fit must not panic.
    assert_eq!(wire::message_payload(&complex[..30]), None);
}

#[test]
fn synthetic_port_reply_carries_move_send_descriptor_for_cpx_port_value() {
    let payload = wire::encode_dictionary(&[(
        "port".to_string(),
        WireValue::Port(0),
    )]);
    let reply = wire::build_mach_reply_with_port(XPC_MSG_ID_RESPONSE, 0x1234, &payload);
    assert_eq!(reply.len(), 40 + payload.len());
    assert_eq!(read_u32_le(&reply, 0) & 0x8000_0000, 0x8000_0000);
    assert_eq!(read_u32_le(&reply, 20), XPC_MSG_ID_RESPONSE);
    assert_eq!(read_u32_le(&reply, 24), 1);
    assert_eq!(read_u32_le(&reply, 28), 0x1234);
    assert_eq!(reply[38], MACH_MSG_TYPE_MOVE_SEND as u8);
    assert_eq!(wire::message_payload(&reply), Some(payload.as_slice()));
}

fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}

#[test]
fn cfprefs_service_aliases_resolve_to_synthetic_identity() {
    for name in [
        "com.apple.cfprefsd.agent",
        "com.apple.cfprefsd.daemon",
        "com.apple.cfprefsd.xpc.agent",
        "com.apple.cfprefsd.xpc.daemon",
        "com.apple.cfprefsd.system",
        "com.apple.cfprefsd.user",
    ] {
        assert!(is_cfprefs_service(name), "{name}");
    }
    assert!(!is_cfprefs_service("com.apple.system.notification_center"));
    assert_eq!(CFPREFS_SYNTHETIC_NODE, 0xFFFF_FFFD);
    assert_eq!(CFPREFS_SYNTHETIC_GID >> 32, u64::from(CFPREFS_SYNTHETIC_NODE));
}

#[test]
fn xpc_lookup_handle_reply_reports_requester_identity_and_service_port() {
    let (mut kernel, state) = new_kernel(7);
    let bootstrap_port = kernel.install_standalone_bootstrap_ports();
    assert_ne!(bootstrap_port, MACH_PORT_NULL);
    add_send_right(&mut kernel, bootstrap_port);
    let reply = alloc_receive_with_send(&mut kernel, PortKind::Generic);

    let payload = wire::encode_dictionary(&[
        (
            "name".to_string(),
            WireValue::String("com.apple.cfprefsd.agent".to_string()),
        ),
        ("handle".to_string(), WireValue::UInt64(0)),
        ("flags".to_string(), WireValue::UInt64(0)),
    ]);
    let msg = map_scratch(&mut kernel, 0x1000);
    let rcv = map_scratch(&mut kernel, 0x1000);
    let size = 24 + payload.len() as u32;
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_COPY_SEND << 8),
        size,
        bootstrap_port,
        reply,
        (0x4000_0000u32 | XPC_ROUTINE_LOOKUP_HANDLE) as i32,
    );
    write(&mut kernel, msg + 24, &payload);
    assert_eq!(send_msg(&mut kernel, msg, size), MACH_MSG_SUCCESS);
    assert!(state.lock().unwrap().bootstrap_calls.is_empty());

    assert_eq!(recv_msg(&mut kernel, reply, rcv, 0x1000), MACH_MSG_SUCCESS);
    let reply_size = read_u32(&kernel, rcv + 4) as usize;
    assert!(reply_size <= 0x1000);
    let bytes = kernel.memory.read_bytes(rcv, reply_size).expect("reply bytes");
    assert_eq!(read_u32_le(bytes, 20), XPC_MSG_ID_RESPONSE);
    assert_eq!(read_u32_le(bytes, 24), 1);
    let port_name = read_u32_le(bytes, 28);
    assert_ne!(port_name, 0);
    assert_eq!(bytes[38], MACH_MSG_TYPE_MOVE_SEND as u8);
    assert_eq!(
        kernel.ports.object_gid(port_name),
        Some(CFPREFS_SYNTHETIC_GID)
    );
    let decoded = wire::decode_payload(wire::message_payload(bytes).expect("payload"))
        .expect("decode lookup reply");
    assert_eq!(
        decoded.get("req_pid").and_then(WireValue::as_u64),
        Some(1000)
    );
    assert_eq!(
        decoded.get("rec_execcnt").and_then(WireValue::as_u64),
        Some(1)
    );
    assert!(matches!(
        decoded.get("port"),
        Some(WireValue::Port(0))
    ));
}

#[test]
fn unknown_xpc_lookup_handle_returns_bootstrap_error_without_port() {
    let (mut kernel, _state) = new_kernel(7);
    let bootstrap_port = kernel.install_standalone_bootstrap_ports();
    add_send_right(&mut kernel, bootstrap_port);
    let reply = alloc_receive_with_send(&mut kernel, PortKind::Generic);
    let payload = wire::encode_dictionary(&[
        (
            "name".to_string(),
            WireValue::String("com.example.missing".to_string()),
        ),
        ("handle".to_string(), WireValue::UInt64(0)),
    ]);
    let msg = map_scratch(&mut kernel, 0x1000);
    let rcv = map_scratch(&mut kernel, 0x1000);
    let size = 24 + payload.len() as u32;
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_COPY_SEND << 8),
        size,
        bootstrap_port,
        reply,
        (0x4000_0000u32 | XPC_ROUTINE_LOOKUP_HANDLE) as i32,
    );
    write(&mut kernel, msg + 24, &payload);
    assert_eq!(send_msg(&mut kernel, msg, size), MACH_MSG_SUCCESS);
    assert_eq!(recv_msg(&mut kernel, reply, rcv, 0x1000), MACH_MSG_SUCCESS);
    let reply_size = read_u32(&kernel, rcv + 4) as usize;
    let bytes = kernel.memory.read_bytes(rcv, reply_size).expect("reply bytes");
    let decoded = wire::decode_payload(wire::message_payload(bytes).expect("payload"))
        .expect("decode miss reply");
    assert!(decoded.get("port").is_none());
    assert_eq!(
        decoded.get("error").and_then(WireValue::as_u64),
        Some(crate::bootstrap::BOOTSTRAP_UNKNOWN_SERVICE)
    );
}

#[test]
fn xpc_checkin_moves_request_port_to_synthetic_cfprefsd_and_replies() {
    let (mut kernel, state) = new_kernel(11);
    let service = kernel
        .ports
        .allocate_send_right_for_gid(CFPREFS_SYNTHETIC_GID)
        .expect("synthetic service send right");
    let request_port = alloc_receive_with_send(&mut kernel, PortKind::Generic);
    let reply_port = alloc_receive_with_send(&mut kernel, PortKind::Generic);
    let msg = map_scratch(&mut kernel, 0x2000);
    let rcv = map_scratch(&mut kernel, 0x2000);

    // XPC connection check-in: id 0x77303074 with a MOVE_RECEIVE descriptor
    // for the client's request port.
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
    assert_eq!(
        send_msg(&mut kernel, msg, checkin_size),
        MACH_MSG_SUCCESS
    );
    assert!(!kernel.ports.has_receive(request_port));
    assert!(kernel.ports.has_send(request_port));

    // A subsequent XPC request addressed to the checked-in port is routed to
    // the synthetic service by port ownership.
    let req_payload = wire::encode_dictionary(&[
        (
            "CFPreferencesDomain".to_string(),
            WireValue::String("com.example.test".to_string()),
        ),
        ("CFPreferencesOperation".to_string(), WireValue::Int64(1)),
    ]);
    let req_size = 24 + req_payload.len() as u32;
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_COPY_SEND << 8),
        req_size,
        request_port,
        reply_port,
        XPC_MSG_ID_REQUEST_ID as i32,
    );
    write(&mut kernel, msg + 24, &req_payload);
    assert_eq!(send_msg(&mut kernel, msg, req_size), MACH_MSG_SUCCESS);
    {
        let state = state.lock().unwrap();
        assert_eq!(state.requests.len(), 1);
        let request = &state.requests[0];
        assert_eq!(request.node, 11);
        assert_eq!(request.pid, 1000);
        assert_eq!(request.header_id, XPC_MSG_ID_REQUEST_ID as i32);
        assert_eq!(request.bytes.len(), req_size as usize);
        assert_eq!(request.bytes[24..], req_payload[..]);
    }
    assert_eq!(recv_msg(&mut kernel, reply_port, rcv, 0x2000), MACH_MSG_SUCCESS);
    let reply_size = read_u32(&kernel, rcv + 4) as usize;
    let bytes = kernel.memory.read_bytes(rcv, reply_size).expect("reply bytes");
    assert_eq!(read_u32_le(bytes, 20), XPC_MSG_ID_RESPONSE);
    let decoded = wire::decode_payload(wire::message_payload(bytes).expect("payload"))
        .expect("decode ack");
    assert_eq!(decoded.get("ack").and_then(WireValue::as_u64), Some(7));
}

const XPC_MSG_ID_REQUEST_ID: u32 = 0x4000_0000;
