//! Tests for the XPC wire codec and synthetic bootstrap XPC service stack.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::bootstrap::{
    BOOTSTRAP_BAD_SERVICE, BOOTSTRAP_NAME_IN_USE, BOOTSTRAP_NOT_SUPPORTED,
    BOOTSTRAP_SERVICE_ACTIVE, BOOTSTRAP_SUCCESS, BOOTSTRAP_UNKNOWN_SERVICE,
};
use crate::mach_bridge::{
    BootstrapOp, BootstrapRequest, BootstrapResponse, BridgeEvent, IncomingMessage, MachBridge,
    OutgoingMessage, PortGid,
};
use crate::ports::PortKind;
use crate::xpc_wire::{
    self, XPC_REPLY_MSGH_ID, XPC_ROUTINE_BOOTSTRAP_CHECKIN, XPC_ROUTINE_BOOTSTRAP_CREATE_SERVICE,
    XPC_ROUTINE_BOOTSTRAP_LOOKUP, XPC_ROUTINE_BOOTSTRAP_REGISTER2, XPC_ROUTINE_DOMAIN_LOOKUP_FDS,
    XPC_ROUTINE_LAUNCH_MSG_CHECKIN, XPC_ROUTINE_VPROCMGR_DETACH, XpcValue, XpcWireError,
};
use crate::*;

// Captured `launch_msg("CheckIn")` payload (offset 24..108 of the real
// syslogd request): CPX@ v5 root dictionary {handle: 0, request: "CheckIn",
// type: 7}.
const CHECKIN_BODY_HEX: &str = concat!(
    "435058400500000000f000004400000003000000",
    "68616e646c650000004000000000000000000000",
    "72657175657374000090000008000000436865636b496e00747970650000000000",
    "4000000700000000000000"
);

fn hex_bytes(hex: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).expect("hex hi");
        let lo = (pair[1] as char).to_digit(16).expect("hex lo");
        out.push(((hi << 4) | lo) as u8);
    }
    out.to_vec()
}

fn dict(entries: Vec<(&str, XpcValue)>) -> XpcValue {
    XpcValue::Dictionary(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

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

fn trailer_options(elements: u32) -> u64 {
    (u64::from(elements) & 0xf) << 24
}

#[test]
fn xpc_checkin_fixture_decodes_and_reencodes_exactly() {
    let fixture = hex_bytes(CHECKIN_BODY_HEX);
    let value = xpc_wire::decode_message_body(&fixture).expect("decode checkin fixture");
    let entries = value.as_dictionary().expect("dictionary root");
    assert_eq!(entries.len(), 3);
    assert_eq!(value.get("handle").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(
        value.get("request").and_then(|v| v.as_str()),
        Some("CheckIn")
    );
    assert_eq!(value.get("type").and_then(|v| v.as_u64()), Some(7));

    let rebuilt = dict(vec![
        ("handle", XpcValue::Uint64(0)),
        ("request", XpcValue::String("CheckIn".to_string())),
        ("type", XpcValue::Uint64(7)),
    ]);
    let (encoded, ports) = xpc_wire::encode_message_body(&rebuilt).expect("encode checkin");
    assert!(ports.is_empty());
    assert_eq!(encoded, fixture, "encoder reproduces libxpc CheckIn layout");
}

#[test]
fn xpc_codec_roundtrips_supported_object_types() {
    let uuid = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x01,
    ];
    let root = dict(vec![
        ("null", XpcValue::Null),
        ("bool_true", XpcValue::Bool(true)),
        ("bool_false", XpcValue::Bool(false)),
        ("int", XpcValue::Int64(-42)),
        ("uint", XpcValue::Uint64(u64::MAX)),
        ("double", XpcValue::Double(-12.5)),
        ("pointer", XpcValue::Pointer(0x1234_5678_9abc_def0)),
        ("date", XpcValue::Date(1_700_000_000_000_000_000)),
        ("data", XpcValue::Data(vec![1, 2, 3, 4, 5])),
        ("text", XpcValue::String("hello XPC".to_string())),
        ("uuid", XpcValue::Uuid(uuid)),
        (
            "array",
            XpcValue::Array(vec![
                XpcValue::Uint64(1),
                XpcValue::String("two".to_string()),
                XpcValue::Dictionary(vec![("nested".to_string(), XpcValue::Bool(true))]),
            ]),
        ),
        ("empty", XpcValue::Dictionary(Vec::new())),
    ]);
    let (encoded, ports) = xpc_wire::encode_message_body(&root).expect("encode types");
    assert!(ports.is_empty());
    let decoded = xpc_wire::decode_message_body(&encoded).expect("decode types");
    assert_eq!(decoded, root);

    let (archive, ports) = xpc_wire::encode_serialized(&XpcValue::Array(vec![XpcValue::Uint64(3)]))
        .expect("encode archive");
    assert!(ports.is_empty());
    assert_eq!(
        &archive[..4],
        &xpc_wire::XPC_SERIALIZATION_MAGIC.to_le_bytes()
    );
    assert_eq!(
        xpc_wire::decode_serialized(&archive).expect("decode archive"),
        XpcValue::Array(vec![XpcValue::Uint64(3)])
    );
}

#[test]
fn xpc_complex_body_locates_descriptors_and_resolves_port_values() {
    // Build a synthetic complex request shaped like notifyd's check-in3
    // message: header, desc_count=1, port descriptor, CPX payload.
    let body = dict(vec![
        ("handle", XpcValue::Uint64(0)),
        ("flags", XpcValue::Uint64(0)),
        (
            "name",
            XpcValue::String("com.apple.system.notification_center".to_string()),
        ),
        ("type", XpcValue::Uint64(7)),
        ("domain-port", XpcValue::MachSend(Some(0x1007))),
    ]);
    let (payload, ports) = xpc_wire::encode_message_body(&body).expect("encode complex body");
    assert_eq!(ports.len(), 1);
    assert_eq!(ports[0].name, 0x1007);
    assert_eq!(ports[0].disposition, MACH_MSG_TYPE_MOVE_SEND);

    let mut raw = vec![0u8; 24 + 4 + 12];
    let total = 24 + 4 + 12 + payload.len();
    raw[0..4].copy_from_slice(&(MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND).to_le_bytes());
    raw[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    raw[20..24].copy_from_slice(&0x4000_00ceu32.to_le_bytes());
    raw[24..28].copy_from_slice(&1u32.to_le_bytes());
    raw[28..32].copy_from_slice(&0x1007u32.to_le_bytes());
    raw[38] = MACH_MSG_TYPE_COPY_SEND as u8; // sender-side descriptor disposition
    raw[39] = 0; // port descriptor
    raw.extend_from_slice(&payload);

    let (found_body, inline) =
        xpc_wire::locate_message_body(&raw, true).expect("locate complex body");
    assert_eq!(inline.len(), 1);
    assert_eq!(inline[0].name, 0x1007);
    assert_eq!(inline[0].disposition, MACH_MSG_TYPE_COPY_SEND);
    assert_eq!(inline[0].descriptor_kind, 0);
    let decoded =
        xpc_wire::decode_message_body_with_ports(found_body, &inline).expect("decode complex");
    assert_eq!(decoded, body);

    // Non-complex payload starts immediately at offset 24.
    let mut simple = vec![0u8; 24];
    simple[0..4].copy_from_slice(&MACH_MSG_TYPE_COPY_SEND.to_le_bytes());
    simple.extend_from_slice(&payload);
    let (found, inline) = xpc_wire::locate_message_body(&simple, false).expect("simple body");
    assert!(inline.is_empty());
    assert_eq!(found, &payload[..]);
}

#[test]
fn xpc_reply_framing_contract_matches_libxpc_receive_checks() {
    let reply = dict(vec![
        ("response", XpcValue::dictionary()),
        ("port", XpcValue::MachSend(Some(0x2000))),
    ]);
    let message = xpc_wire::build_reply_message(&reply).expect("reply message");
    assert_eq!(
        u32::from_le_bytes(message[0..4].try_into().unwrap()),
        MACH_MSGH_BITS_COMPLEX | 0x12
    );
    assert_eq!(
        u32::from_le_bytes(message[4..8].try_into().unwrap()) as usize,
        message.len()
    );
    // Received replies must present msgh_remote_port == 0.
    assert_eq!(u32::from_le_bytes(message[8..12].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(message[12..16].try_into().unwrap()), 0);
    assert_eq!(
        i32::from_le_bytes(message[20..24].try_into().unwrap()),
        XPC_REPLY_MSGH_ID
    );
    assert_eq!(u32::from_le_bytes(message[24..28].try_into().unwrap()), 1);
    assert_eq!(
        u32::from_le_bytes(message[28..32].try_into().unwrap()),
        0x2000
    );
    assert_eq!(message[38], MACH_MSG_TYPE_MOVE_SEND as u8);
    assert_eq!(message[39], 0);
    let (body, inline) = xpc_wire::locate_message_body(&message, true).expect("locate reply");
    assert_eq!(inline.len(), 1);
    let decoded = xpc_wire::decode_message_body_with_ports(body, &inline).expect("decode reply");
    assert_eq!(decoded, reply);

    // A reply without port values stays non-complex and starts its body at 24.
    let simple = xpc_wire::build_reply_message(&dict(vec![("ok", XpcValue::Bool(true))]))
        .expect("simple reply");
    assert_eq!(u32::from_le_bytes(simple[0..4].try_into().unwrap()), 0x12);
    assert_eq!(simple.len(), 24 + 8 + 24);
    let decoded = xpc_wire::decode_message_body(&simple[24..]).expect("decode simple reply");
    assert_eq!(decoded.get("ok").and_then(|v| v.as_bool()), Some(true));
}

#[test]
fn xpc_codec_rejects_malformed_and_truncated_inputs() {
    let valid = hex_bytes(CHECKIN_BODY_HEX);
    assert!(xpc_wire::decode_message_body(&[]).is_err());
    assert!(matches!(
        xpc_wire::decode_message_body(&valid[..7]),
        Err(XpcWireError::Truncated)
    ));
    assert!(matches!(
        xpc_wire::decode_message_body(&valid[..20]),
        Err(XpcWireError::Truncated)
    ));

    let mut bad_magic = valid.clone();
    bad_magic[0] = 0;
    assert!(matches!(
        xpc_wire::decode_message_body(&bad_magic),
        Err(XpcWireError::BadMagic(_))
    ));

    let mut bad_version = valid.clone();
    bad_version[4] = 4;
    assert!(matches!(
        xpc_wire::decode_message_body(&bad_version),
        Err(XpcWireError::BadVersion(4))
    ));

    let mut non_dict = valid.clone();
    non_dict[8..12].copy_from_slice(&0x4000u32.to_le_bytes());
    assert!(matches!(
        xpc_wire::decode_message_body(&non_dict),
        Err(XpcWireError::NonDictionaryRoot(0x4000))
    ));

    let bad_root = dict(vec![("x", XpcValue::Uint64(1))]);
    let (mut encoded, _) = xpc_wire::encode_serialized(&bad_root).unwrap();
    encoded[8..12].copy_from_slice(&0x20000u32.to_le_bytes());
    assert!(matches!(
        xpc_wire::decode_serialized(&encoded),
        Err(XpcWireError::UnsupportedWireId(0x20000))
    ));

    // Truncating at every prefix must fail without panicking.
    for len in 0..valid.len() {
        assert!(xpc_wire::decode_message_body(&valid[..len]).is_err());
    }
    // Single-byte mutations never panic; they either decode or report a
    // structured error.
    for index in 0..valid.len() {
        let mut mutated = valid.clone();
        mutated[index] ^= 0x5a;
        let _ = xpc_wire::decode_message_body(&mutated);
    }

    // Bad bool value (not 0/1).
    let (mut bool_body, _) = xpc_wire::encode_serialized(&XpcValue::Bool(true)).unwrap();
    bool_body[12..16].copy_from_slice(&2u32.to_le_bytes());
    assert!(matches!(
        xpc_wire::decode_serialized(&bool_body),
        Err(XpcWireError::InvalidBool(2))
    ));

    // Huge collection count is rejected before allocation.
    let mut huge = vec![0u8; 36];
    huge[0..4].copy_from_slice(&xpc_wire::XPC_MESSAGE_MAGIC.to_le_bytes());
    huge[4..8].copy_from_slice(&xpc_wire::XPC_WIRE_VERSION.to_le_bytes());
    huge[8..12].copy_from_slice(&xpc_wire::XPC_WIRE_DICTIONARY.to_le_bytes());
    huge[12..16].copy_from_slice(&16u32.to_le_bytes()); // size
    huge[16..20].copy_from_slice(&0xffff_ffffu32.to_le_bytes()); // count
    assert!(matches!(
        xpc_wire::decode_message_body(&huge),
        Err(XpcWireError::Truncated)
            | Err(XpcWireError::InvalidLength)
            | Err(XpcWireError::InvalidCount)
    ));

    // Missing port descriptor for a mach-send wire value.
    let port_dict = dict(vec![("p", XpcValue::MachSend(Some(0x1007)))]);
    let (port_body, _ports) = xpc_wire::encode_message_body(&port_dict).unwrap();
    assert!(matches!(
        xpc_wire::decode_message_body(&port_body),
        Err(XpcWireError::MissingPortDescriptor)
    ));

    // Trailing bytes are rejected by the codec.
    let mut trailing = valid.clone();
    trailing.push(0);
    assert!(matches!(
        xpc_wire::decode_message_body(&trailing),
        Err(XpcWireError::TrailingBytes)
    ));

    // Excessive nesting both fails encoding at the limit and decoding of
    // wire-crafted nesting.
    let mut deep = XpcValue::Null;
    for _ in 0..(xpc_wire::XPC_MAX_DEPTH + 2) {
        deep = XpcValue::Array(vec![deep]);
    }
    assert!(matches!(
        xpc_wire::encode_serialized(&deep),
        Err(XpcWireError::DepthLimit)
    ));

    // Craft 40 nested empty arrays: wire header + repeated [0xe000][size=8][count=1].
    let mut crafted = Vec::new();
    crafted.extend_from_slice(&xpc_wire::XPC_MESSAGE_MAGIC.to_le_bytes());
    crafted.extend_from_slice(&xpc_wire::XPC_WIRE_VERSION.to_le_bytes());
    for _ in 0..40 {
        crafted.extend_from_slice(&xpc_wire::XPC_WIRE_ARRAY.to_le_bytes());
        crafted.extend_from_slice(&8u32.to_le_bytes());
        crafted.extend_from_slice(&1u32.to_le_bytes());
    }
    crafted.extend_from_slice(&xpc_wire::XPC_WIRE_NULL.to_le_bytes());
    assert!(matches!(
        xpc_wire::decode_object_stream(&crafted, &[]),
        Err(XpcWireError::DepthLimit)
    ));
}

#[derive(Default)]
struct TestRegistry {
    services: HashMap<String, (u64, i32)>,
    events: BTreeMap<u32, Vec<BridgeEvent>>,
    port_died: Vec<u64>,
}

impl TestRegistry {
    fn register(&mut self, name: &str, gid: u64, pid: i32, checkin: bool) -> u64 {
        if let Some((_, existing_pid)) = self.services.get(name)
            && checkin
        {
            // Mirror the broker: a live checked-in registration wins.
            if *existing_pid == pid {
                return BOOTSTRAP_SERVICE_ACTIVE;
            }
        }
        if self.services.contains_key(name) && !checkin {
            return BOOTSTRAP_NAME_IN_USE;
        }
        self.services.insert(name.to_string(), (gid, pid));
        BOOTSTRAP_SUCCESS
    }
}

struct TestBridge {
    node: u64,
    registry: Arc<Mutex<TestRegistry>>,
    root_bootstrap_gid: Option<u64>,
}

impl MachBridge for TestBridge {
    fn node_id(&self) -> u64 {
        self.node
    }

    fn send_message(&mut self, message: OutgoingMessage) -> Result<(), u64> {
        let dest_node = (message.dest_gid >> 32) as u32;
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
        self.registry
            .lock()
            .unwrap()
            .events
            .entry(dest_node)
            .or_default()
            .push(BridgeEvent::Message(Box::new(incoming)));
        Ok(())
    }

    fn bootstrap_call(&mut self, request: BootstrapRequest) -> BootstrapResponse {
        let mut registry = self.registry.lock().unwrap();
        match request.op {
            BootstrapOp::Register => {
                let status =
                    registry.register(&request.name, request.gid, request.caller_pid, false);
                BootstrapResponse {
                    status,
                    gid: request.gid,
                    pid: request.caller_pid,
                }
            }
            BootstrapOp::CheckIn | BootstrapOp::CheckIn2 => {
                let status =
                    registry.register(&request.name, request.gid, request.caller_pid, true);
                BootstrapResponse {
                    status,
                    gid: request.gid,
                    pid: request.caller_pid,
                }
            }
            BootstrapOp::Unregister => {
                let status = match registry.services.remove(&request.name) {
                    Some(_) => BOOTSTRAP_SUCCESS,
                    None => BOOTSTRAP_UNKNOWN_SERVICE,
                };
                BootstrapResponse {
                    status,
                    ..Default::default()
                }
            }
            BootstrapOp::LookUp | BootstrapOp::LookUp2 | BootstrapOp::GetPpid => {
                match registry.services.get(&request.name).copied() {
                    Some((gid, pid)) => BootstrapResponse {
                        status: BOOTSTRAP_SUCCESS,
                        gid,
                        pid,
                    },
                    None => BootstrapResponse {
                        status: BOOTSTRAP_UNKNOWN_SERVICE,
                        ..Default::default()
                    },
                }
            }
        }
    }

    fn poll_events(&mut self) -> Vec<BridgeEvent> {
        self.registry
            .lock()
            .unwrap()
            .events
            .remove(&(self.node as u32))
            .unwrap_or_default()
    }

    fn port_died(&mut self, gid: PortGid) {
        let mut registry = self.registry.lock().unwrap();
        registry.port_died.push(gid);
        registry
            .services
            .retain(|_, (service_gid, _)| *service_gid != gid);
    }

    fn root_bootstrap_gid(&mut self) -> Option<u64> {
        self.root_bootstrap_gid
    }
}

fn new_test_kernel(node: u64, pid: i32) -> (Kernel, Arc<Mutex<TestRegistry>>) {
    new_test_kernel_with_registry(node, pid, Arc::new(Mutex::new(TestRegistry::default())))
}

fn new_test_kernel_with_registry(
    node: u64,
    pid: i32,
    registry: Arc<Mutex<TestRegistry>>,
) -> (Kernel, Arc<Mutex<TestRegistry>>) {
    let mut kernel = Kernel::new();
    kernel.set_process(pid, 1, "/usr/sbin/testd");
    kernel.set_mach_bridge(Box::new(TestBridge {
        node,
        registry: Arc::clone(&registry),
        root_bootstrap_gid: None,
    }));
    kernel.install_standalone_bootstrap_ports();
    let bootstrap = kernel.registered_ports[0];
    // A receive right doubles as the local send-right target in synthetic
    // standalone runs; add a send right so COPY_SEND requests validate.
    let _ = kernel
        .ports
        .insert_right(bootstrap, bootstrap, MACH_MSG_TYPE_MAKE_SEND);
    (kernel, registry)
}

fn new_test_kernel_with_root_bootstrap(node: u64, pid: i32) -> Kernel {
    let registry = Arc::new(Mutex::new(TestRegistry::default()));
    let mut kernel = Kernel::new();
    kernel.set_process(pid, 1, "/usr/libexec/xpcproxy");
    kernel.set_mach_bridge(Box::new(TestBridge {
        node,
        registry,
        root_bootstrap_gid: Some((node << 32) | 0x1234),
    }));
    kernel.install_standalone_bootstrap_ports();
    let bootstrap = kernel.registered_ports[0];
    let _ = kernel
        .ports
        .insert_right(bootstrap, bootstrap, MACH_MSG_TYPE_MAKE_SEND);
    kernel
}

fn set_header(buf: &mut [u8], bits: u32, size: u32, remote: u32, local: u32, id: i32) {
    buf[0..4].copy_from_slice(&bits.to_le_bytes());
    buf[4..8].copy_from_slice(&size.to_le_bytes());
    buf[8..12].copy_from_slice(&remote.to_le_bytes());
    buf[12..16].copy_from_slice(&local.to_le_bytes());
    buf[16..20].copy_from_slice(&0u32.to_le_bytes());
    buf[20..24].copy_from_slice(&id.to_le_bytes());
}

struct SentReply {
    raw: Vec<u8>,
    ports: Vec<xpc_wire::XpcInlinePort>,
    value: XpcValue,
}

fn send_bootstrap_xpc(kernel: &mut Kernel, msg_id: i32, request: &XpcValue) -> SentReply {
    let bootstrap = kernel.registered_ports[0];
    let reply_port = kernel.ports.allocate_receive(PortKind::Generic);
    let (payload, out_ports) = xpc_wire::encode_message_body(request).expect("encode request");
    let desc_bytes = if out_ports.is_empty() {
        0usize
    } else {
        4 + out_ports.len() * 12
    };
    let send_size = 24 + desc_bytes + payload.len();
    let bits = MACH_MSG_TYPE_COPY_SEND
        | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8)
        | if out_ports.is_empty() {
            0
        } else {
            MACH_MSGH_BITS_COMPLEX
        };
    let send_buf = map_scratch(kernel, 8192);
    let mut outgoing = vec![0u8; send_size];
    set_header(
        &mut outgoing,
        bits,
        send_size as u32,
        bootstrap,
        reply_port,
        msg_id,
    );
    if !out_ports.is_empty() {
        outgoing[24..28].copy_from_slice(&(out_ports.len() as u32).to_le_bytes());
        for (index, port) in out_ports.iter().enumerate() {
            let off = 28 + index * 12;
            outgoing[off..off + 4].copy_from_slice(&port.name.to_le_bytes());
            outgoing[off + 10] = port.disposition as u8;
        }
    }
    let body_start = 24 + desc_bytes;
    outgoing[body_start..].copy_from_slice(&payload);
    write(kernel, send_buf, &outgoing);
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[send_buf, MACH_SEND_MSG, send_size as u64, 0, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS, "send to bootstrap port");

    let rcv_buf = map_scratch(kernel, 8192);
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[
            rcv_buf,
            MACH_RCV_MSG | trailer_options(MACH_RCV_TRAILER_AUDIT),
            0,
            4096,
            reply_port as u64,
            0,
            0,
        ],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS, "receive XPC reply");
    let size = read_u32(kernel, rcv_buf + 4) as usize;
    assert!((24..=4096).contains(&size));
    let raw = kernel
        .memory
        .read_bytes(rcv_buf, size)
        .expect("reply bytes");
    assert_eq!(
        i32::from_le_bytes(raw[20..24].try_into().unwrap()),
        XPC_REPLY_MSGH_ID
    );
    let complex = u32::from_le_bytes(raw[0..4].try_into().unwrap()) & MACH_MSGH_BITS_COMPLEX != 0;
    let (body, ports) = xpc_wire::locate_message_body(raw, complex).expect("reply body");
    let value = xpc_wire::decode_message_body_with_ports(body, &ports).expect("decode XPC reply");
    let _ = kernel.ports.deallocate(reply_port);
    SentReply {
        raw: raw.to_vec(),
        ports,
        value,
    }
}

#[test]
fn xpc_checkin_returns_small_response_dictionary() {
    let (mut kernel, _registry) = new_test_kernel(7, 1000);
    let request = dict(vec![
        ("handle", XpcValue::Uint64(0)),
        ("request", XpcValue::String("CheckIn".to_string())),
        ("type", XpcValue::Uint64(7)),
    ]);
    let reply = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_LAUNCH_MSG_CHECKIN,
        &request,
    );
    assert_eq!(
        i32::from_le_bytes(reply.raw[20..24].try_into().unwrap()),
        XPC_REPLY_MSGH_ID
    );
    // Real syslogd passes a 108-byte receive buffer; keep the reply within it.
    assert!(reply.raw.len() <= 108);
    assert!(reply.ports.is_empty());
    let response = reply
        .value
        .get("response")
        .and_then(|v| v.as_dictionary())
        .expect("response dictionary");
    assert!(response.is_empty());
}

#[test]
fn xpc_vprocmgr_detach_returns_empty_success_dictionary() {
    let (mut kernel, _registry) = new_test_kernel(7, 1000);
    let request = dict(vec![
        ("type", XpcValue::Uint64(7)),
        ("handle", XpcValue::Uint64(0)),
        ("session", XpcValue::String("Background".to_string())),
    ]);
    let reply = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_VPROCMGR_DETACH,
        &request,
    );
    assert_eq!(
        i32::from_le_bytes(reply.raw[20..24].try_into().unwrap()),
        XPC_REPLY_MSGH_ID
    );
    assert!(reply.ports.is_empty());
    let response = reply
        .value
        .as_dictionary()
        .expect("detach reply dictionary");
    // An absent optional "exc-port" is success for nohup's detach helper.
    assert!(response.is_empty());
}

#[test]
fn xpc_checkin_is_forwarded_to_published_root_bootstrap() {
    let request = dict(vec![
        ("handle", XpcValue::Uint64(0)),
        ("request", XpcValue::String("CheckIn".to_string())),
        ("type", XpcValue::Uint64(7)),
    ]);
    let (payload, out_ports) = xpc_wire::encode_message_body(&request).expect("encode CheckIn");
    assert!(out_ports.is_empty());
    let msg_id = 0x4000_0000i32 | XPC_ROUTINE_LAUNCH_MSG_CHECKIN;
    let bits = MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8);

    // With a published launchd root bootstrap, legacy launch_msg("CheckIn")
    // must fall through to the cross-worker forwarder instead of receiving
    // the synthetic standalone acknowledgment.
    let mut kernel = new_test_kernel_with_root_bootstrap(7, 1000);
    let bootstrap = kernel.registered_ports[0];
    let reply_port = kernel.ports.allocate_receive(PortKind::Generic);
    let mut msg = vec![0u8; 24 + payload.len()];
    let msg_len = msg.len() as u32;
    set_header(&mut msg, bits, msg_len, bootstrap, reply_port, msg_id);
    msg[24..].copy_from_slice(&payload);
    let result = crate::xpc_service::try_synthetic_bootstrap_xpc_message(
        &mut kernel,
        msg_id,
        bits,
        bootstrap,
        reply_port,
        &msg,
        MACH_MSG_TYPE_COPY_SEND,
        MACH_MSG_TYPE_MAKE_SEND_ONCE,
    );
    assert!(
        result.is_none(),
        "CheckIn with real launchd root bootstrap must not be synthesized"
    );
    let rcv_buf = map_scratch(&mut kernel, 256);
    assert_eq!(
        kernel.receive_message(
            reply_port,
            rcv_buf,
            256,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            false,
            false,
        ),
        MACH_RCV_TIMED_OUT
    );

    // Without a published launchd root bootstrap the standalone synthetic
    // acknowledgment is unchanged.
    let (mut standalone, _registry) = new_test_kernel(7, 1000);
    let bootstrap = standalone.registered_ports[0];
    let reply_port = standalone.ports.allocate_receive(PortKind::Generic);
    let mut msg = vec![0u8; 24 + payload.len()];
    let msg_len = msg.len() as u32;
    set_header(&mut msg, bits, msg_len, bootstrap, reply_port, msg_id);
    msg[24..].copy_from_slice(&payload);
    let result = crate::xpc_service::try_synthetic_bootstrap_xpc_message(
        &mut standalone,
        msg_id,
        bits,
        bootstrap,
        reply_port,
        &msg,
        MACH_MSG_TYPE_COPY_SEND,
        MACH_MSG_TYPE_MAKE_SEND_ONCE,
    );
    assert_eq!(result, Some(KERN_SUCCESS));
    let rcv_buf = map_scratch(&mut standalone, 256);
    assert_eq!(
        standalone.receive_message(reply_port, rcv_buf, 256, MACH_RCV_MSG, 0, false, false),
        MACH_MSG_SUCCESS
    );
}

#[test]
fn xpc_listener_checkin_is_forwarded_to_published_root_bootstrap() {
    // XPC listener check-in from `xpc_connection_create_mach_service(...,
    // XPC_CONNECTION_MACH_SERVICE_LISTENER)` as sent by runningboardd for
    // its com.apple.runningboard* listeners.
    let request = dict(vec![
        ("handle", XpcValue::Uint64(0)),
        ("flags", XpcValue::Uint64(0)),
        (
            "name",
            XpcValue::String("com.apple.runningboard".to_string()),
        ),
        ("type", XpcValue::Uint64(6)),
    ]);
    let (payload, out_ports) =
        xpc_wire::encode_message_body(&request).expect("encode listener check-in");
    assert!(out_ports.is_empty());
    let msg_id = 0x4000_0000i32 | XPC_ROUTINE_DOMAIN_LOOKUP_FDS;
    let bits = MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8);

    // With a published launchd root bootstrap, listener check-in must reach
    // launchd instead of getting the standalone synthetic error reply.
    let mut kernel = new_test_kernel_with_root_bootstrap(7, 1000);
    let bootstrap = kernel.registered_ports[0];
    let reply_port = kernel.ports.allocate_receive(PortKind::Generic);
    let mut msg = vec![0u8; 24 + payload.len()];
    let msg_len = msg.len() as u32;
    set_header(&mut msg, bits, msg_len, bootstrap, reply_port, msg_id);
    msg[24..].copy_from_slice(&payload);
    let result = crate::xpc_service::try_synthetic_bootstrap_xpc_message(
        &mut kernel,
        msg_id,
        bits,
        bootstrap,
        reply_port,
        &msg,
        MACH_MSG_TYPE_COPY_SEND,
        MACH_MSG_TYPE_MAKE_SEND_ONCE,
    );
    assert!(
        result.is_none(),
        "listener check-in with real launchd root bootstrap must not be synthesized"
    );
    let rcv_buf = map_scratch(&mut kernel, 256);
    assert_eq!(
        kernel.receive_message(
            reply_port,
            rcv_buf,
            256,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            false,
            false,
        ),
        MACH_RCV_TIMED_OUT
    );

    // Standalone runs without launchd keep the synthetic unknown-service
    // error reply (the listener port cannot be registered).
    let (mut standalone, _registry) = new_test_kernel(7, 1000);
    let bootstrap = standalone.registered_ports[0];
    let reply_port = standalone.ports.allocate_receive(PortKind::Generic);
    let mut msg = vec![0u8; 24 + payload.len()];
    let msg_len = msg.len() as u32;
    set_header(&mut msg, bits, msg_len, bootstrap, reply_port, msg_id);
    msg[24..].copy_from_slice(&payload);
    let result = crate::xpc_service::try_synthetic_bootstrap_xpc_message(
        &mut standalone,
        msg_id,
        bits,
        bootstrap,
        reply_port,
        &msg,
        MACH_MSG_TYPE_COPY_SEND,
        MACH_MSG_TYPE_MAKE_SEND_ONCE,
    );
    assert_eq!(result, Some(KERN_SUCCESS));
    let rcv_buf = map_scratch(&mut standalone, 256);
    assert_eq!(
        standalone.receive_message(reply_port, rcv_buf, 256, MACH_RCV_MSG, 0, false, false),
        MACH_MSG_SUCCESS
    );
    let size = read_u32(&standalone, rcv_buf + 4) as usize;
    let raw = standalone
        .memory
        .read_bytes(rcv_buf, size)
        .expect("reply bytes");
    let (body, ports) =
        xpc_wire::locate_message_body(raw, false).expect("locate standalone reply body");
    let reply = xpc_wire::decode_message_body_with_ports(body, &ports).expect("decode reply");
    assert_eq!(
        reply.get("error").and_then(|v| v.as_i64()),
        Some(BOOTSTRAP_UNKNOWN_SERVICE as i64)
    );
}

#[test]
fn xpc_checkin3_registers_service_and_lookup3_reaches_it_across_workers() {
    let (mut kernel_a, registry) = new_test_kernel(7, 1000);
    kernel_a.set_process_credentials(Some(0), Some(0));
    let checkin_request = dict(vec![
        ("handle", XpcValue::Uint64(0)),
        ("flags", XpcValue::Uint64(0)),
        ("name", XpcValue::String("com.example.xpcsvc".to_string())),
        ("type", XpcValue::Uint64(7)),
    ]);
    let reply = send_bootstrap_xpc(
        &mut kernel_a,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_CHECKIN,
        &checkin_request,
    );
    assert_eq!(reply.ports.len(), 1);
    let service_port = reply.ports[0].name;
    assert_eq!(
        reply.ports[0].disposition,
        u32::from(MACH_MSG_TYPE_MOVE_RECEIVE as u8)
    );
    assert!(kernel_a.ports.has_receive(service_port));
    let service_gid = kernel_a
        .ports
        .object_gid(service_port)
        .expect("service gid");
    assert_eq!(service_gid >> 32, 7);
    let port_value = reply
        .value
        .get("port")
        .and_then(|v| match v {
            XpcValue::MachRecv(name) => *name,
            _ => None,
        })
        .expect("mach receive port in reply");
    assert_eq!(port_value, service_port);
    assert!(matches!(
        reply.value.get("instance"),
        Some(XpcValue::Uuid(_))
    ));
    {
        let reg = registry.lock().unwrap();
        assert_eq!(
            reg.services.get("com.example.xpcsvc"),
            Some(&(service_gid, 1000))
        );
    }

    // Second worker looks the service up via the XPC bootstrap pipe and
    // receives a send right for the same global port.
    let (mut kernel_b, _) = new_test_kernel_with_registry(9, 2000, Arc::clone(&registry));
    let lookup_request = dict(vec![
        ("name", XpcValue::String("com.example.xpcsvc".to_string())),
        ("flags", XpcValue::Uint64(0)),
    ]);
    let lookup_reply = send_bootstrap_xpc(
        &mut kernel_b,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_LOOKUP,
        &lookup_request,
    );
    assert_eq!(
        lookup_reply.ports.len(),
        1,
        "lookup value={:?} raw={:x?}",
        lookup_reply.value,
        lookup_reply.raw
    );
    let send_name = lookup_reply.ports[0].name;
    assert_eq!(
        lookup_reply.ports[0].disposition,
        u32::from(MACH_MSG_TYPE_MOVE_SEND as u8)
    );
    assert!(kernel_b.ports.has_send(send_name));
    assert_eq!(kernel_b.ports.object_gid(send_name), Some(service_gid));
    let looked = lookup_reply
        .value
        .get("port")
        .and_then(|v| match v {
            XpcValue::MachSend(name) => *name,
            _ => None,
        })
        .expect("mach send port in reply");
    assert_eq!(looked, send_name);

    // A message sent by worker B to the looked-up send right is routed
    // through the bridge to worker A's registered receive port.
    let msg_buf = map_scratch(&mut kernel_b, 4096);
    let mut raw = vec![0u8; 32];
    set_header(&mut raw, MACH_MSG_TYPE_COPY_SEND, 32, send_name, 0, 0x777);
    raw[24..32].copy_from_slice(b"delivery");
    write(&mut kernel_b, msg_buf, &raw);
    let st = call_mach(
        &mut kernel_b,
        MACH_MSG_TRAP,
        &[msg_buf, MACH_SEND_MSG, 32, 0, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    kernel_a.poll_mach_bridge();
    let rcv = map_scratch(&mut kernel_a, 4096);
    let st = call_mach(
        &mut kernel_a,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 64, service_port as u64, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32(&kernel_a, rcv + 20) as i32, 0x777);
    assert_eq!(
        kernel_a.memory.read_bytes(rcv + 24, 8).unwrap(),
        b"delivery"
    );

    // Direct-MIG 439 lookup stays consistent with the XPC-registered service.
    let mig_reply = send_mig_439(&mut kernel_b, "com.example.xpcsvc");
    assert_eq!(mig_reply.len(), 56);
    let looked_via_mig = u32::from_le_bytes(mig_reply[28..32].try_into().unwrap());
    assert_ne!(looked_via_mig, MACH_PORT_NULL);
    assert_eq!(kernel_b.ports.object_gid(looked_via_mig), Some(service_gid));

    // Checked-in bootstrap service receive rights are pinned across the
    // holder's explicit receive-right release until process death/unregister.
    let _ = kernel_a
        .ports
        .mod_refs(service_port, MACH_PORT_RIGHT_RECEIVE, -1);
    assert!(kernel_a.ports.has_receive(service_port));
    kernel_a.poll_mach_bridge();
    {
        let reg = registry.lock().unwrap();
        assert!(!reg.port_died.contains(&service_gid));
        assert_eq!(
            reg.services.get("com.example.xpcsvc"),
            Some(&(service_gid, 1000))
        );
    }
    let still = send_bootstrap_xpc(
        &mut kernel_b,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_LOOKUP,
        &lookup_request,
    );
    assert_eq!(still.ports.len(), 1);
    assert_eq!(
        kernel_b.ports.object_gid(still.ports[0].name),
        Some(service_gid)
    );
}

#[test]
fn xpc_checkin3_is_safe_for_duplicate_and_invalid_requests() {
    let (mut kernel, registry) = new_test_kernel(3, 1000);
    let request = dict(vec![
        ("name", XpcValue::String("com.example.dup".to_string())),
        ("flags", XpcValue::Uint64(0)),
    ]);
    let first = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_CHECKIN,
        &request,
    );
    assert_eq!(first.ports.len(), 1);
    let duplicate = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_CHECKIN,
        &request,
    );
    assert!(duplicate.value.get("port").is_none());
    assert!(duplicate.ports.is_empty());
    assert_eq!(
        duplicate.value.get("error"),
        Some(&XpcValue::Int64(BOOTSTRAP_SERVICE_ACTIVE as i64))
    );
    // The duplicate check-in did not leak a receive port on the failed path.
    let bad = dict(vec![("name", XpcValue::String(String::new()))]);
    let reply = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_CHECKIN,
        &bad,
    );
    assert!(reply.value.get("port").is_none());
    assert_eq!(
        reply.value.get("error"),
        Some(&XpcValue::Int64(BOOTSTRAP_BAD_SERVICE as i64))
    );
    assert_eq!(registry.lock().unwrap().services.len(), 1);
}

#[test]
fn xpc_create_service_returns_port_instance_and_rejects_active_duplicate() {
    let (mut kernel, registry) = new_test_kernel(7, 1000);
    kernel.set_process_credentials(Some(0), Some(0));
    let name = "com.example.created";
    let request = dict(vec![("name", XpcValue::String(name.to_string()))]);
    let reply = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_CREATE_SERVICE,
        &request,
    );
    assert_eq!(reply.ports.len(), 1, "create_service returns one port");
    let service_port = reply.ports[0].name;
    assert_eq!(
        reply.ports[0].disposition,
        u32::from(MACH_MSG_TYPE_MOVE_RECEIVE as u8)
    );
    assert!(kernel.ports.has_receive(service_port));
    let service_gid = kernel.ports.object_gid(service_port).expect("service gid");
    assert_eq!(service_gid >> 32, 7);
    assert!(matches!(
        reply.value.get("port"),
        Some(XpcValue::MachRecv(Some(port))) if *port == service_port
    ));
    assert!(matches!(
        reply.value.get("instance"),
        Some(XpcValue::Uuid(_))
    ));
    assert!(reply.value.get("error").is_none());
    assert_eq!(
        registry.lock().unwrap().services.get(name),
        Some(&(service_gid, 1000))
    );

    // A duplicate active service is reported as an error and does not
    // replace or tear down the existing receive port.
    let duplicate = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_CREATE_SERVICE,
        &request,
    );
    assert!(duplicate.ports.is_empty());
    assert!(duplicate.value.get("port").is_none());
    assert_eq!(
        duplicate.value.get("error"),
        Some(&XpcValue::Int64(BOOTSTRAP_SERVICE_ACTIVE as i64))
    );
    assert!(kernel.ports.has_receive(service_port));
    assert_eq!(
        registry.lock().unwrap().services.get(name),
        Some(&(service_gid, 1000))
    );

    let invalid = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_CREATE_SERVICE,
        &dict(vec![("name", XpcValue::String(String::new()))]),
    );
    assert!(invalid.ports.is_empty());
    assert_eq!(
        invalid.value.get("error"),
        Some(&XpcValue::Int64(BOOTSTRAP_BAD_SERVICE as i64))
    );
    assert_eq!(registry.lock().unwrap().services.len(), 1);
}

#[test]
fn xpc_create_service_accepts_explicit_port_and_parent_lookup_schema() {
    let (mut kernel, registry) = new_test_kernel(7, 1000);
    kernel.set_process_credentials(Some(0), Some(0));
    let name = "com.example.explicit";
    let service_port = kernel.ports.allocate();
    let _ = kernel
        .ports
        .insert_right(service_port, service_port, MACH_MSG_TYPE_MAKE_SEND);
    let service_gid = kernel.ports.object_gid(service_port).expect("service gid");
    let request = dict(vec![
        ("name", XpcValue::String(name.to_string())),
        ("port", XpcValue::MachSend(Some(service_port))),
    ]);
    let reply = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_CREATE_SERVICE,
        &request,
    );
    assert_eq!(reply.ports.len(), 1);
    assert!(kernel.ports.has_receive(service_port));
    assert!(matches!(
        reply.value.get("port"),
        Some(XpcValue::MachRecv(Some(port))) if *port == service_port
    ));
    assert!(matches!(
        reply.value.get("instance"),
        Some(XpcValue::Uuid(_))
    ));
    assert_eq!(
        registry.lock().unwrap().services.get(name),
        Some(&(service_gid, 1000))
    );

    // Real libxpc clients also send routine 0xcb as a parent-domain lookup:
    // request {"port": <mach send>} -> reply {"parent": <mach send>}.
    let bootstrap = kernel.registered_ports[0];
    let parent_request = dict(vec![("port", XpcValue::MachSend(Some(bootstrap)))]);
    let parent_reply = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_CREATE_SERVICE,
        &parent_request,
    );
    assert_eq!(parent_reply.ports.len(), 1);
    assert_eq!(
        parent_reply.ports[0].disposition,
        u32::from(MACH_MSG_TYPE_MOVE_SEND as u8)
    );
    let parent_port = parent_reply.ports[0].name;
    assert!(matches!(
        parent_reply.value.get("parent"),
        Some(XpcValue::MachSend(Some(port))) if *port == parent_port
    ));
    assert!(kernel.ports.has_send(parent_port));
    assert!(parent_reply.value.get("error").is_none());
}

#[test]
fn xpc_register2_publishes_port_and_rejects_duplicate_or_invalid_requests() {
    let (mut kernel_a, registry) = new_test_kernel(7, 1000);
    kernel_a.set_process_credentials(Some(0), Some(0));
    let name = "com.example.register2";
    let service_port = kernel_a.ports.allocate();
    let _ = kernel_a
        .ports
        .insert_right(service_port, service_port, MACH_MSG_TYPE_MAKE_SEND);
    let service_gid = kernel_a
        .ports
        .object_gid(service_port)
        .expect("service gid");
    let request = dict(vec![
        ("name", XpcValue::String(name.to_string())),
        ("port", XpcValue::MachSend(Some(service_port))),
        ("flags", XpcValue::Uint64(0)),
    ]);
    let reply = send_bootstrap_xpc(
        &mut kernel_a,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_REGISTER2,
        &request,
    );
    assert!(reply.ports.is_empty());
    assert!(reply.value.get("error").is_none());
    assert!(kernel_a.ports.has_receive(service_port));
    assert_eq!(
        registry.lock().unwrap().services.get(name),
        Some(&(service_gid, 1000))
    );

    // Another worker looks the registered service up and receives the same
    // global port id.
    let (mut kernel_b, _) = new_test_kernel_with_registry(9, 2000, Arc::clone(&registry));
    let lookup = send_bootstrap_xpc(
        &mut kernel_b,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_LOOKUP,
        &dict(vec![("name", XpcValue::String(name.to_string()))]),
    );
    assert_eq!(lookup.ports.len(), 1);
    assert_eq!(
        kernel_b.ports.object_gid(lookup.ports[0].name),
        Some(service_gid)
    );

    // Duplicate register2 must not replace the existing registration or
    // destroy the caller's port.
    let duplicate_port = kernel_a.ports.allocate();
    let _ = kernel_a
        .ports
        .insert_right(duplicate_port, duplicate_port, MACH_MSG_TYPE_MAKE_SEND);
    let duplicate = send_bootstrap_xpc(
        &mut kernel_a,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_REGISTER2,
        &dict(vec![
            ("name", XpcValue::String(name.to_string())),
            ("port", XpcValue::MachSend(Some(duplicate_port))),
        ]),
    );
    assert!(duplicate.ports.is_empty());
    assert_eq!(
        duplicate.value.get("error"),
        Some(&XpcValue::Int64(BOOTSTRAP_NAME_IN_USE as i64))
    );
    assert!(kernel_a.ports.has_receive(duplicate_port));
    assert_eq!(
        registry.lock().unwrap().services.get(name),
        Some(&(service_gid, 1000))
    );

    let missing_port = send_bootstrap_xpc(
        &mut kernel_a,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_REGISTER2,
        &dict(vec![(
            "name",
            XpcValue::String("com.example.noport".to_string()),
        )]),
    );
    assert_eq!(
        missing_port.value.get("error"),
        Some(&XpcValue::Int64(BOOTSTRAP_BAD_SERVICE as i64))
    );
    let missing_name = send_bootstrap_xpc(
        &mut kernel_a,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_REGISTER2,
        &dict(vec![("port", XpcValue::MachSend(Some(duplicate_port)))]),
    );
    assert_eq!(
        missing_name.value.get("error"),
        Some(&XpcValue::Int64(BOOTSTRAP_BAD_SERVICE as i64))
    );
    assert_eq!(registry.lock().unwrap().services.len(), 1);
}

#[test]
fn xpc_checkin_receive_release_keeps_provider_service_alive() {
    // Regression coverage for the WindowServer self-provided MachService
    // check-in lifetime: IOKit's IOHIDEventSystemCreate calls
    // mach_port_mod_refs(port, MACH_PORT_RIGHT_RECEIVE, -1) right after a
    // successful bootstrap_check_in3. The checked-in receive right is pinned,
    // so that release must not destroy the port or drop the registration;
    // later lookups keep resolving to the real provider instead of synthetic
    // fallback.
    let (mut kernel, registry) = new_test_kernel(7, 1000);
    kernel.set_process_credentials(Some(0), Some(0));
    let name = "com.apple.iohideventsystem";
    let request = dict(vec![
        ("handle", XpcValue::Uint64(0)),
        ("flags", XpcValue::Uint64(8)),
        ("name", XpcValue::String(name.to_string())),
        ("type", XpcValue::Uint64(7)),
    ]);
    let reply = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_CHECKIN,
        &request,
    );
    assert_eq!(reply.ports.len(), 1);
    let service_port = reply.ports[0].name;
    let service_gid = kernel.ports.object_gid(service_port).expect("service gid");
    assert_eq!(
        registry.lock().unwrap().services.get(name),
        Some(&(service_gid, 1000))
    );

    assert_eq!(
        kernel
            .ports
            .mod_refs(service_port, MACH_PORT_RIGHT_RECEIVE, -1),
        KERN_SUCCESS
    );
    assert!(kernel.ports.has_receive(service_port));
    kernel.poll_mach_bridge();
    {
        let reg = registry.lock().unwrap();
        assert!(!reg.port_died.contains(&service_gid));
        assert_eq!(reg.services.get(name), Some(&(service_gid, 1000)));
    }

    // The next lookup still resolves to the real checked-in provider.
    let (mut peer, _) = new_test_kernel_with_registry(9, 2000, Arc::clone(&registry));
    let lookup = send_bootstrap_xpc(
        &mut peer,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_LOOKUP,
        &dict(vec![("name", XpcValue::String(name.to_string()))]),
    );
    assert_eq!(lookup.ports.len(), 1);
    let send_name = lookup.ports[0].name;
    assert_eq!(peer.ports.object_gid(send_name), Some(service_gid));

    // Messages sent to the looked-up right still reach the pinned receive port.
    let msg_buf = map_scratch(&mut peer, 4096);
    let mut raw = vec![0u8; 32];
    set_header(&mut raw, MACH_MSG_TYPE_COPY_SEND, 32, send_name, 0, 0x777);
    raw[24..32].copy_from_slice(b"delivery");
    write(&mut peer, msg_buf, &raw);
    let st = call_mach(
        &mut peer,
        MACH_MSG_TRAP,
        &[msg_buf, MACH_SEND_MSG, 32, 0, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    kernel.poll_mach_bridge();
    let rcv = map_scratch(&mut kernel, 4096);
    let st = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 64, service_port as u64, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32(&kernel, rcv + 20) as i32, 0x777);
    assert_eq!(
        kernel.memory.read_bytes(rcv + 24, 8).unwrap(),
        b"delivery"
    );
}

#[test]
fn xpc_unhandled_bootstrap_combined_send_receive_returns_error_reply() {
    let (mut kernel, _registry) = new_test_kernel(7, 1000);
    kernel.set_process_credentials(Some(0), Some(0));
    let bootstrap = kernel.registered_ports[0];
    let reply_port = kernel.ports.allocate_receive(PortKind::Generic);
    let request = dict(vec![
        ("handle", XpcValue::Uint64(0)),
        ("type", XpcValue::Uint64(2)),
    ]);
    let (payload, out_ports) = xpc_wire::encode_message_body(&request).expect("encode request");
    assert!(out_ports.is_empty());
    let send_size = 24 + payload.len();
    let bits = MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8);
    let msg_id = 0x4000_0000i32 | 0x777;
    let buf = map_scratch(&mut kernel, 8192);
    let mut outgoing = vec![0u8; send_size];
    set_header(
        &mut outgoing,
        bits,
        send_size as u32,
        bootstrap,
        reply_port,
        msg_id,
    );
    outgoing[24..].copy_from_slice(&payload);
    write(&mut kernel, buf, &outgoing);

    // libxpc's `_xpc_pipe_try_receive` issues a combined send+receive
    // mach_msg for two-way XPC pipe routines; the kernel must copy the
    // synthetic error reply into the same buffer before returning success.
    let st = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[
            buf,
            MACH_SEND_MSG | MACH_RCV_MSG,
            send_size as u64,
            4096,
            reply_port as u64,
            0,
            0,
        ],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(
        i32::from_le_bytes(kernel.memory.read_bytes(buf + 20, 4).unwrap().try_into().unwrap()),
        XPC_REPLY_MSGH_ID
    );
    let size = read_u32(&kernel, buf + 4) as usize;
    assert!((24..=4096).contains(&size));
    let raw = kernel.memory.read_bytes(buf, size).expect("reply bytes");
    let (body, inline) =
        xpc_wire::locate_message_body(raw, false).expect("locate error reply body");
    let reply = xpc_wire::decode_message_body_with_ports(body, &inline).expect("decode reply");
    assert_eq!(
        reply.get("error").and_then(|v| v.as_i64()),
        Some(BOOTSTRAP_NOT_SUPPORTED as i64)
    );
}

#[test]
fn xpc_unhandled_bootstrap_routine_replies_error_and_keeps_pipe_usable() {
    let (mut kernel, _registry) = new_test_kernel(7, 1000);
    kernel.set_process_credentials(Some(0), Some(0));
    // An unimplemented two-way XPC bootstrap routine must not fail the send
    // with MACH_SEND_INVALID_DEST: libxpc treats that as a dead shared pipe
    // and fails all later bootstrap calls with 0x20.
    let unsupported = 0x4000_0000 | 0x777;
    let reply = send_bootstrap_xpc(
        &mut kernel,
        unsupported,
        &dict(vec![("name", XpcValue::String("com.example.unknown".into()))]),
    );
    assert_eq!(
        reply.value.get("error"),
        Some(&XpcValue::Int64(BOOTSTRAP_NOT_SUPPORTED as i64))
    );
    assert!(reply.ports.is_empty());

    // A following routine on the same bootstrap port still receives its
    // normal synthetic reply (as WatchdogClient's check-in requires).
    let checkin = send_bootstrap_xpc(
        &mut kernel,
        0x4000_0000 | XPC_ROUTINE_BOOTSTRAP_CHECKIN,
        &dict(vec![
            ("name", XpcValue::String("com.example.after.unknown".into())),
            ("flags", XpcValue::Uint64(0)),
        ]),
    );
    assert_eq!(checkin.ports.len(), 1);
    assert!(checkin.value.get("error").is_none());
    assert!(matches!(
        checkin.value.get("instance"),
        Some(XpcValue::Uuid(_))
    ));
}

fn send_mig_439(kernel: &mut Kernel, name: &str) -> Vec<u8> {
    let bootstrap = kernel.registered_ports[0];
    let reply_port = kernel.ports.allocate_receive(PortKind::Generic);
    let send_buf = map_scratch(kernel, 4096);
    let rcv_buf = map_scratch(kernel, 4096);
    let mut raw = vec![0u8; 32 + 128];
    let total = raw.len() as u32;
    set_header(
        &mut raw,
        0x13 | (0x15 << 8),
        total,
        bootstrap,
        reply_port,
        439,
    );
    raw[24..32].copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    raw[32..32 + name.len()].copy_from_slice(name.as_bytes());
    write(kernel, send_buf, &raw);
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[send_buf, MACH_SEND_MSG, total as u64, 0, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[rcv_buf, MACH_RCV_MSG, 0, 256, reply_port as u64, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let size = read_u32(kernel, rcv_buf + 4) as usize;
    let out = kernel.memory.read_bytes(rcv_buf, size).expect("mig reply");
    let _ = kernel.ports.deallocate(reply_port);
    out.to_vec()
}
