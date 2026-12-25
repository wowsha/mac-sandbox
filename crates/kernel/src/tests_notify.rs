//! Tests for the synthetic notification-center protocol (`notify(3)` /
//! `com.apple.system.notification_center`) and the kernel's synthetic notify
//! MIG path.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::mach_bridge::{
    BootstrapRequest, BootstrapResponse, BridgeEvent, IncomingMessage, MachBridge,
    NotifyRpcRequest, NotifyRpcResponse,
};
use crate::notify::{
    ClientId, NOTIFY_SERVICE_NAME, NOTIFY_STATUS_INVALID_NAME, NOTIFY_STATUS_INVALID_TOKEN,
    NOTIFY_STATUS_OK, NOTIFY_SYNTHETIC_GID, NotifyCenter, RegisterKind, build_simple_reply, msg,
    notification_message_header, parse_inline_string,
};
use crate::ports::PortKind;
use crate::{Kernel, SyscallOutcome};

const NDR: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];

fn u32_at(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
}

fn simple_request(id: i32, tail: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 24];
    bytes[20..24].copy_from_slice(&id.to_le_bytes());
    bytes.extend_from_slice(&NDR);
    bytes.extend_from_slice(tail);
    bytes
}

fn string_args(name: &str, tail: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved
    out.extend_from_slice(&((name.len() + 1) as u32).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(tail);
    out
}

fn string_request(id: i32, name: &str, tail: &[u8]) -> Vec<u8> {
    simple_request(id, &string_args(name, tail))
}

fn complex_string_request(
    id: i32,
    port_name: u32,
    disposition: u32,
    name: &str,
    tail: &[u8],
) -> Vec<u8> {
    let mut bytes = vec![0u8; 40];
    bytes[20..24].copy_from_slice(&id.to_le_bytes());
    bytes[24..28].copy_from_slice(&1u32.to_le_bytes()); // descriptor count
    bytes[28..32].copy_from_slice(&port_name.to_le_bytes());
    bytes[32..36].copy_from_slice(&0u32.to_le_bytes());
    bytes[36..40].copy_from_slice(&((disposition << 16) & 0xffff_0000).to_le_bytes());
    bytes.extend_from_slice(&NDR);
    bytes.extend_from_slice(&string_args(name, tail));
    bytes
}

fn reply_id(reply: &[u8]) -> i32 {
    i32::from_le_bytes(reply[20..24].try_into().unwrap())
}

#[test]
fn simple_state_flow_is_per_client_and_cleanup_works() {
    let mut nc = NotifyCenter::new();
    let c1 = ClientId::new(1, 101);
    let c2 = ClientId::new(2, 202);

    let rp = string_request(
        msg::REGISTER_PLAIN,
        "com.example.alpha",
        &7u32.to_le_bytes(),
    );
    assert!(nc.handle_mig(c1, &rp, None).reply.is_none());
    let rb = string_request(msg::REGISTER_PLAIN, "com.example.beta", &7u32.to_le_bytes());
    assert!(nc.handle_mig(c2, &rb, None).reply.is_none());
    assert_eq!(nc.registration_count(), 2);
    assert_eq!(nc.name_count(), 2);

    // set_state (1020) uses token @32 and state u64 @36.
    let mut tail = Vec::new();
    tail.extend_from_slice(&7u32.to_le_bytes());
    tail.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    tail.extend_from_slice(&0u32.to_le_bytes());
    let set = simple_request(msg::SET_STATE, &tail);
    let reply = nc
        .handle_mig(c1, &set, None)
        .reply
        .expect("set_state reply");
    assert_eq!(reply_id(&reply), msg::SET_STATE + 100);
    assert_eq!(reply.len(), 48);
    assert_eq!(u32_at(&reply, 32), 0);
    assert_eq!(u64_at(&reply, 36), 0x1122_3344_5566_7788);
    assert_eq!(u32_at(&reply, 44), NOTIFY_STATUS_OK);

    // get_state (1018) requires the registration; c1 sees the state and c2
    // has its own token namespace pointing at a different name.
    let get = simple_request(msg::GET_STATE, &7u32.to_le_bytes());
    let reply = nc
        .handle_mig(c1, &get, None)
        .reply
        .expect("get_state reply");
    assert_eq!(reply_id(&reply), msg::GET_STATE + 100);
    assert_eq!(reply.len(), 56);
    assert_eq!(u32_at(&reply, 32), 0);
    assert_eq!(u64_at(&reply, 36), 0x1122_3344_5566_7788);
    assert_eq!(u32_at(&reply, 52), NOTIFY_STATUS_OK);

    let reply2 = nc
        .handle_mig(c2, &get, None)
        .reply
        .expect("get_state reply c2");
    assert_eq!(u64_at(&reply2, 36), 0);
    assert_eq!(u32_at(&reply2, 52), NOTIFY_STATUS_OK);

    // Invalid token reports NOTIFY_STATUS_INVALID_TOKEN.
    let bad = simple_request(msg::GET_STATE, &99u32.to_le_bytes());
    let reply = nc.handle_mig(c1, &bad, None).reply.expect("bad get_state");
    assert_eq!(u32_at(&reply, 52), NOTIFY_STATUS_INVALID_TOKEN);

    // cancel removes only the client's token.
    let cancel = simple_request(msg::CANCEL, &7u32.to_le_bytes());
    assert!(nc.handle_mig(c1, &cancel, None).reply.is_none());
    assert!(nc.registration(c1, 7).is_none());
    assert!(nc.registration(c2, 7).is_some());
    let reply = nc
        .handle_mig(c1, &get, None)
        .reply
        .expect("get after cancel");
    assert_eq!(u32_at(&reply, 52), NOTIFY_STATUS_INVALID_TOKEN);

    nc.release_node(2);
    assert_eq!(nc.registration_count(), 0);
}

#[test]
fn check_tracks_generation_and_suspend_resume() {
    let mut nc = NotifyCenter::new();
    let client = ClientId::new(4, 404);
    let reg = string_request(
        msg::REGISTER_CHECK,
        "com.example.check",
        &1u32.to_le_bytes(),
    );
    let reply = nc
        .handle_mig(client, &reg, None)
        .reply
        .expect("register_check reply");
    assert_eq!(reply_id(&reply), msg::REGISTER_CHECK + 100);
    assert_eq!(reply.len(), 56);
    assert_eq!(u32_at(&reply, 32), 0); // RetCode
    assert_eq!(u32_at(&reply, 36), u32::MAX); // shm_size = -1 fallback
    assert_eq!(u32_at(&reply, 40), u32::MAX);
    let name_id = u64_at(&reply, 44);
    assert_ne!(name_id, 0);
    assert_eq!(u32_at(&reply, 52), NOTIFY_STATUS_OK);

    let check = simple_request(msg::CHECK, &1u32.to_le_bytes());
    let reply = nc
        .handle_mig(client, &check, None)
        .reply
        .expect("check reply");
    assert_eq!(reply_id(&reply), msg::CHECK + 100);
    assert_eq!(reply.len(), 44);
    assert_eq!(u32_at(&reply, 32), 0);
    assert_eq!(u32_at(&reply, 36), 0); // baseline at registration
    assert_eq!(u32_at(&reply, 40), NOTIFY_STATUS_OK);

    // The cached post path (1009) posts using the server-issued name id.
    let mut post_alt_tail = Vec::new();
    post_alt_tail.extend_from_slice(&name_id.to_le_bytes());
    post_alt_tail.extend_from_slice(&0u32.to_le_bytes());
    let post_alt = simple_request(msg::POST_ALT, &post_alt_tail);
    let outcome = nc.handle_mig(client, &post_alt, None);
    assert!(outcome.reply.is_none());
    assert_eq!(nc.name_state("com.example.check"), Some(0));
    let reply = nc
        .handle_mig(client, &check, None)
        .reply
        .expect("check reply");
    assert_eq!(u32_at(&reply, 36), 1);
    let reply = nc
        .handle_mig(client, &check, None)
        .reply
        .expect("check reply");
    assert_eq!(u32_at(&reply, 36), 0);

    // Suspend suppresses check updates and coalesces deliveries.
    let suspend = simple_request(msg::SUSPEND, &1u32.to_le_bytes());
    let reply = nc
        .handle_mig(client, &suspend, None)
        .reply
        .expect("suspend reply");
    assert_eq!(reply_id(&reply), msg::SUSPEND + 100);
    assert_eq!(reply.len(), 40);
    assert_eq!(u32_at(&reply, 36), NOTIFY_STATUS_OK);
    assert!(nc.registration(client, 1).unwrap().suspended);

    nc.post("com.example.check");
    let reply = nc
        .handle_mig(client, &check, None)
        .reply
        .expect("check suspended");
    assert_eq!(u32_at(&reply, 36), 0);
    assert_eq!(u32_at(&reply, 40), NOTIFY_STATUS_OK);

    let resume = simple_request(msg::RESUME, &1u32.to_le_bytes());
    let outcome = nc.handle_mig(client, &resume, None);
    assert_eq!(reply_id(&outcome.reply.unwrap()), msg::RESUME + 100);
    assert!(!nc.registration(client, 1).unwrap().suspended);
    let reply = nc
        .handle_mig(client, &check, None)
        .reply
        .expect("check resumed");
    assert_eq!(u32_at(&reply, 36), 1);
    let reply = nc
        .handle_mig(client, &check, None)
        .reply
        .expect("check resumed 2");
    assert_eq!(u32_at(&reply, 36), 0);

    // Invalid token responses.
    let bad = simple_request(msg::SUSPEND, &9u32.to_le_bytes());
    let reply = nc
        .handle_mig(client, &bad, None)
        .reply
        .expect("bad suspend");
    assert_eq!(u32_at(&reply, 36), NOTIFY_STATUS_INVALID_TOKEN);
}

#[test]
fn mach_port_registration_delivers_and_honors_suspend() {
    let mut nc = NotifyCenter::new();
    let a = ClientId::new(3, 33);
    let b = ClientId::new(5, 55);
    let port_a = (3u64 << 32) | 0x21;
    let port_b = (5u64 << 32) | 0x22;

    let reg_a = complex_string_request(
        msg::REGISTER_MACH_PORT,
        port_a as u32,
        20, // MACH_MSG_TYPE_MAKE_SEND
        "com.example.port",
        &7u32.to_le_bytes(),
    );
    assert!(nc.handle_mig(a, &reg_a, Some(port_a)).reply.is_none());
    let reg_b = complex_string_request(
        msg::REGISTER_MACH_PORT,
        port_b as u32,
        20,
        "com.example.port",
        &8u32.to_le_bytes(),
    );
    assert!(nc.handle_mig(b, &reg_b, Some(port_b)).reply.is_none());
    assert_eq!(nc.registration(a, 7).unwrap().kind, RegisterKind::MachPort);
    assert_eq!(nc.registration(a, 7).unwrap().port_gid, Some(port_a));
    assert_eq!(nc.registration(b, 8).unwrap().port_gid, Some(port_b));

    let post = string_request(msg::POST_SIMPLE, "com.example.port", &0u32.to_le_bytes());
    let outcome = nc.handle_mig(a, &post, None);
    assert!(outcome.reply.is_none());
    assert_eq!(outcome.deliveries.len(), 2);
    assert_eq!(outcome.deliveries[0].token, 7);
    assert_eq!(outcome.deliveries[0].node, 3);
    assert_eq!(outcome.deliveries[0].port_gid, port_a);
    assert_eq!(outcome.deliveries[1].token, 8);
    assert_eq!(outcome.deliveries[1].port_gid, port_b);

    // Suspended token coalesces to one delivery on resume.
    let suspend = simple_request(msg::SUSPEND, &7u32.to_le_bytes());
    let _ = nc.handle_mig(a, &suspend, None);
    let outcome = nc.handle_mig(a, &post, None);
    assert_eq!(outcome.deliveries.len(), 1);
    assert_eq!(outcome.deliveries[0].token, 8);
    let outcome = nc.handle_mig(a, &post, None);
    assert_eq!(outcome.deliveries.len(), 1);
    assert!(nc.registration(a, 7).unwrap().pending_delivery);
    let resume = simple_request(msg::RESUME, &7u32.to_le_bytes());
    let outcome = nc.handle_mig(a, &resume, None);
    assert_eq!(outcome.deliveries.len(), 1);
    assert_eq!(outcome.deliveries[0].token, 7);
    assert!(!nc.registration(a, 7).unwrap().pending_delivery);

    // Suspending a whole pid suppresses and later resumes pending delivery.
    let suspend_pid = simple_request(msg::SUSPEND_PID, &33u32.to_le_bytes());
    assert!(nc.handle_mig(a, &suspend_pid, None).reply.is_none());
    assert!(nc.is_pid_suspended(33));
    let outcome = nc.handle_mig(a, &post, None);
    assert_eq!(outcome.deliveries.len(), 1); // only client b (pid 55)
    assert_eq!(outcome.deliveries[0].token, 8);
    let resume_pid = simple_request(msg::RESUME_PID, &33u32.to_le_bytes());
    let outcome = nc.handle_mig(a, &resume_pid, None);
    assert_eq!(outcome.deliveries.len(), 1);
    assert_eq!(outcome.deliveries[0].token, 7);
    assert!(!nc.is_pid_suspended(33));

    // Release node drops every registration for both workers.
    nc.release_node(3);
    assert!(nc.registration(a, 7).is_none());
    assert!(nc.registration(b, 8).is_some());
}

#[test]
fn dispatch_alloc_port_and_handshake_reply_layouts() {
    let mut nc = NotifyCenter::new();
    let client = ClientId::new(10, 1000);
    let port_gid = (10u64 << 32) | 0x30;

    // 1027: register dispatch token and return a MOVE_RECEIVE port.
    let reg = string_request(
        msg::REGISTER_MACH_PORT_DISPATCH,
        "com.example.dispatch",
        &2u32.to_le_bytes(),
    );
    let reply = nc
        .handle_mig(client, &reg, Some(port_gid))
        .reply
        .expect("dispatch reply");
    assert_eq!(reply_id(&reply), msg::REGISTER_MACH_PORT_DISPATCH + 100);
    assert_eq!(reply.len(), 52);
    assert_eq!(u32_at(&reply, 0) & 0x8000_0000, 0x8000_0000);
    assert_eq!(u32_at(&reply, 24), 1); // desc count
    assert_eq!(u32_at(&reply, 28), 0); // kernel patches port name
    assert_eq!(u32_at(&reply, 36), 16 << 16); // MOVE_RECEIVE
    assert_eq!(&reply[40..48], &NDR);
    assert_eq!(u32_at(&reply, 48), NOTIFY_STATUS_OK);
    assert_eq!(nc.registration(client, 2).unwrap().port_gid, Some(port_gid));

    // 1025: allocate a shared multiplex port without adding a registration.
    let alloc = simple_request(msg::ALLOC_PORT, &[]);
    let reply = nc
        .handle_mig(client, &alloc, Some(port_gid))
        .reply
        .expect("alloc reply");
    assert_eq!(reply_id(&reply), msg::ALLOC_PORT + 100);
    assert_eq!(reply.len(), 52);
    assert_eq!(u32_at(&reply, 24), 1);
    assert_eq!(u32_at(&reply, 36), 16 << 16);
    assert_eq!(u32_at(&reply, 48), NOTIFY_STATUS_OK);
    assert_eq!(nc.registration_count(), 1);

    // 1023 handshake.
    let hs = simple_request(msg::HANDSHAKE_LOGGING, &[]);
    let reply = nc
        .handle_mig(client, &hs, None)
        .reply
        .expect("handshake reply");
    assert_eq!(reply_id(&reply), msg::HANDSHAKE_LOGGING + 100);
    assert_eq!(reply.len(), 48);
    assert_eq!(u32_at(&reply, 32), 0);
    assert_eq!(u32_at(&reply, 36), 3);

    // 1028 extended handshake reply has RetCode + three out words.
    let hs2 = simple_request(msg::HANDSHAKE_INFO, &[]);
    let reply = nc
        .handle_mig(client, &hs2, None)
        .reply
        .expect("handshake info reply");
    assert_eq!(reply_id(&reply), msg::HANDSHAKE_INFO + 100);
    assert_eq!(reply.len(), 48);
    assert_eq!(u32_at(&reply, 32), 0);
    assert_eq!(u32_at(&reply, 36), 3);
    assert_eq!(u32_at(&reply, 40), 1);
    assert_eq!(u32_at(&reply, 44), 0);
}

#[test]
fn get_state64_set_state_simple_signal_file_and_post_reply() {
    let mut nc = NotifyCenter::new();
    let client = ClientId::new(7, 77);

    // 1019 one-way set_state (token @32, state u64 @40, flags @48).
    let reg = string_request(msg::REGISTER_PLAIN, "com.example.v2", &1u32.to_le_bytes());
    assert!(nc.handle_mig(client, &reg, None).reply.is_none());
    let mut tail = Vec::new();
    tail.extend_from_slice(&1u32.to_le_bytes());
    tail.extend_from_slice(&0u32.to_le_bytes());
    tail.extend_from_slice(&0xdead_beef_cafe_babeu64.to_le_bytes());
    tail.extend_from_slice(&0u32.to_le_bytes());
    let set = simple_request(msg::SET_STATE_SIMPLE, &tail);
    assert!(nc.handle_mig(client, &set, None).reply.is_none());
    assert_eq!(nc.name_state("com.example.v2"), Some(0xdead_beef_cafe_babe));

    // 1017 get_state64: RetCode @32, u64 state @36, status @44; reply 48.
    let get = simple_request(msg::GET_STATE64, &1u32.to_le_bytes());
    let reply = nc
        .handle_mig(client, &get, None)
        .reply
        .expect("get_state64 reply");
    assert_eq!(reply_id(&reply), msg::GET_STATE64 + 100);
    assert_eq!(reply.len(), 48);
    assert_eq!(u32_at(&reply, 32), 0);
    assert_eq!(u64_at(&reply, 36), 0xdead_beef_cafe_babe);
    assert_eq!(u32_at(&reply, 44), NOTIFY_STATUS_OK);

    // 1013 signal registration stores token + signal.
    let mut sig_tail = Vec::new();
    sig_tail.extend_from_slice(&3u32.to_le_bytes());
    sig_tail.extend_from_slice(&9u32.to_le_bytes());
    let sig = string_request(msg::REGISTER_SIGNAL, "com.example.sig", &sig_tail);
    assert!(nc.handle_mig(client, &sig, None).reply.is_none());
    let reg = nc.registration(client, 3).unwrap();
    assert_eq!(reg.kind, RegisterKind::Signal);
    assert_eq!(reg.signal, 9);

    // 1014 file descriptor registration carries a port descriptor and token
    // after a complex-header string.
    let file_gid = (7u64 << 32) | 0x55;
    let file = complex_string_request(
        msg::REGISTER_FILE,
        file_gid as u32,
        17, // MOVE_SEND
        "com.example.file",
        &4u32.to_le_bytes(),
    );
    assert!(nc.handle_mig(client, &file, Some(file_gid)).reply.is_none());
    let reg = nc.registration(client, 4).unwrap();
    assert_eq!(reg.kind, RegisterKind::FileDescriptor);
    assert_eq!(reg.port_gid, Some(file_gid));

    // 1008 post with acknowledgement; reply is 48 bytes with RetCode+u64+status.
    let post = string_request(msg::POST, "com.example.v2", &0u32.to_le_bytes());
    let reply = nc
        .handle_mig(client, &post, None)
        .reply
        .expect("post reply");
    assert_eq!(reply_id(&reply), msg::POST + 100);
    assert_eq!(reply.len(), 48);
    assert_eq!(u32_at(&reply, 32), 0);
    assert_eq!(u32_at(&reply, 44), NOTIFY_STATUS_OK);

    // 1012 invalid name reports INVALID_NAME through register_check.
    let bad = string_request(msg::REGISTER_CHECK, "", &5u32.to_le_bytes());
    let reply = nc
        .handle_mig(client, &bad, None)
        .reply
        .expect("bad register_check");
    assert_eq!(u32_at(&reply, 52), NOTIFY_STATUS_INVALID_NAME);
}

#[test]
fn inline_string_parsing_handles_padding_and_rejects_bad_lengths() {
    for name in ["a", "ab", "abc", "abcd", "com.example.test"] {
        let mut bytes = vec![0u8; 32];
        let args = string_args(name, &7u32.to_le_bytes());
        bytes.extend_from_slice(&args);
        let (parsed, rest) = parse_inline_string(&bytes, 40).expect("parse");
        assert_eq!(parsed, name);
        assert_eq!(rest, &7u32.to_le_bytes());
    }
    let mut bad = vec![0u8; 40];
    bad[36..40].copy_from_slice(&1025u32.to_le_bytes());
    assert!(parse_inline_string(&bad, 40).is_none());
    let mut zero = vec![0u8; 40];
    zero[36..40].copy_from_slice(&0u32.to_le_bytes());
    assert!(parse_inline_string(&zero, 40).is_none());
}

// -- Kernel-side synthetic notify MIG tests ---------------------------------

#[derive(Default)]
struct NotifyMockState {
    center: NotifyCenter,
    calls: Vec<NotifyRpcRequest>,
    events: Vec<BridgeEvent>,
}

struct NotifyMockBridge {
    node: u64,
    state: Arc<Mutex<NotifyMockState>>,
}

impl MachBridge for NotifyMockBridge {
    fn node_id(&self) -> u64 {
        self.node
    }

    fn send_message(&mut self, _message: crate::mach_bridge::OutgoingMessage) -> Result<(), u64> {
        Ok(())
    }

    fn bootstrap_call(&mut self, _request: BootstrapRequest) -> BootstrapResponse {
        BootstrapResponse::default()
    }

    fn notify_call(&mut self, request: NotifyRpcRequest) -> NotifyRpcResponse {
        let mut state = self.state.lock().unwrap();
        state.calls.push(request.clone());
        let outcome = state.center.handle_mig(
            ClientId::new(request.node, request.pid),
            &request.bytes,
            request.port_gid,
        );
        for delivery in outcome.deliveries {
            state.events.push(BridgeEvent::Message(Box::new(IncomingMessage {
                dest_gid: delivery.port_gid,
                dest_disposition: 0,
                reply_gid: None,
                reply_disposition: 0,
                voucher_gid: None,
                header_bits: 0,
                header_id: delivery.token as i32,
                bytes: notification_message_header(delivery.token),
                descriptors: Vec::new(),
                ool_memory: Vec::new(),
                ool_ports: Vec::new(),
                shmem_writes: Vec::new(),
                source_pid: 0,
                source_uid: 0,
                source_euid: 0,
                source_audit_token: [0u32; 8],
                source_security_token: [0, 1],
            })));
        }
        NotifyRpcResponse {
            reply: outcome.reply,
            status: 0,
        }
    }

    fn poll_events(&mut self) -> Vec<BridgeEvent> {
        let mut state = self.state.lock().unwrap();
        std::mem::take(&mut state.events)
    }

    fn port_died(&mut self, _gid: u64) {}
}

fn kernel_with_notify() -> (Kernel, Arc<Mutex<NotifyMockState>>) {
    let mut kernel = Kernel::new();
    kernel.set_process(1001, 1, "/bin/notify-test");
    let state = Arc::new(Mutex::new(NotifyMockState::default()));
    kernel.set_mach_bridge(Box::new(NotifyMockBridge {
        node: 7,
        state: Arc::clone(&state),
    }));
    (kernel, state)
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

fn write_req(
    kernel: &mut Kernel,
    buf: u64,
    bits: u32,
    remote: u32,
    local: u32,
    id: i32,
    body: &[u8],
) {
    let size = 24 + body.len();
    let mut bytes = vec![0u8; size];
    bytes[0..4].copy_from_slice(&bits.to_le_bytes());
    bytes[4..8].copy_from_slice(&(size as u32).to_le_bytes());
    bytes[8..12].copy_from_slice(&remote.to_le_bytes());
    bytes[12..16].copy_from_slice(&local.to_le_bytes());
    bytes[20..24].copy_from_slice(&id.to_le_bytes());
    bytes[24..].copy_from_slice(body);
    assert!(kernel.memory.write_bytes(buf, &bytes));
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
            "receive timed out on {rcv_name:#x}"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn kernel_reply_port(kernel: &mut Kernel) -> u32 {
    call_mach(kernel, MACH_REPLY_PORT, &[]).x[0] as u32
}

fn notify_service_port(kernel: &mut Kernel) -> u32 {
    kernel
        .ports
        .allocate_send_right_for_gid(NOTIFY_SYNTHETIC_GID)
        .expect("notify service right")
}

fn body_with_ndr_and_string(name: &str, tail: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&NDR);
    body.extend_from_slice(&string_args(name, tail));
    body
}

fn body_with_desc_and_string(port: u32, disposition: u32, name: &str, tail: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&port.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&((disposition << 16) & 0xffff_0000).to_le_bytes());
    body.extend_from_slice(&NDR);
    body.extend_from_slice(&string_args(name, tail));
    body
}

fn scoped_buf(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch")
}

#[test]
fn kernel_register_check_and_post_reply_route_through_broker_mock() {
    let (mut kernel, state) = kernel_with_notify();
    let service = notify_service_port(&mut kernel);
    let reply_port = kernel_reply_port(&mut kernel);
    let req_buf = scoped_buf(&mut kernel, 0x400);
    let body = body_with_ndr_and_string("com.example.kernel", &1u32.to_le_bytes());
    write_req(
        &mut kernel,
        req_buf,
        MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8),
        service,
        reply_port,
        msg::REGISTER_CHECK,
        &body,
    );
    let size = 24 + body.len();
    assert_eq!(send_raw(&mut kernel, req_buf, size), MACH_MSG_SUCCESS);

    let rcv_buf = scoped_buf(&mut kernel, 0x400);
    recv_raw(&mut kernel, reply_port, rcv_buf, 0x80);
    let reply = kernel.memory.read_bytes(rcv_buf, 56).unwrap();
    assert_eq!(reply_id(reply), msg::REGISTER_CHECK + 100);
    assert_eq!(u32_at(reply, 32), 0);
    assert_eq!(u32_at(reply, 36), u32::MAX);
    assert_eq!(u32_at(reply, 52), NOTIFY_STATUS_OK);
    {
        let st = state.lock().unwrap();
        let reg = st
            .center
            .registration(ClientId::new(7, 1001), 1)
            .expect("registration");
        assert_eq!(reg.name, "com.example.kernel");
        assert_eq!(reg.kind, RegisterKind::Check);
    }

    // One-way simple post with acknowledgement-free layout (1010).
    let post_body = body_with_ndr_and_string("com.example.kernel", &0u32.to_le_bytes());
    write_req(
        &mut kernel,
        req_buf,
        MACH_MSG_TYPE_COPY_SEND,
        service,
        0,
        msg::POST_SIMPLE,
        &post_body,
    );
    assert_eq!(
        send_raw(&mut kernel, req_buf, 24 + post_body.len()),
        MACH_MSG_SUCCESS
    );
    {
        let st = state.lock().unwrap();
        assert_eq!(st.center.name_state("com.example.kernel"), Some(0));
    }
}

#[test]
fn kernel_dispatch_registration_allocates_port_and_delivers_post() {
    let (mut kernel, state) = kernel_with_notify();
    let service = notify_service_port(&mut kernel);
    let reply_port = kernel_reply_port(&mut kernel);
    let req_buf = scoped_buf(&mut kernel, 0x400);

    let body = body_with_ndr_and_string("com.example.dispatch", &2u32.to_le_bytes());
    write_req(
        &mut kernel,
        req_buf,
        MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8),
        service,
        reply_port,
        msg::REGISTER_MACH_PORT_DISPATCH,
        &body,
    );
    assert_eq!(
        send_raw(&mut kernel, req_buf, 24 + body.len()),
        MACH_MSG_SUCCESS
    );
    let rcv_buf = scoped_buf(&mut kernel, 0x400);
    recv_raw(&mut kernel, reply_port, rcv_buf, 0x80);
    let reply = kernel.memory.read_bytes(rcv_buf, 52).unwrap();
    assert_eq!(reply_id(reply), msg::REGISTER_MACH_PORT_DISPATCH + 100);
    assert_eq!(u32_at(reply, 24), 1);
    assert_eq!(u32_at(reply, 36), 16 << 16);
    assert_eq!(u32_at(reply, 48), NOTIFY_STATUS_OK);
    let dispatch_port = u32_at(reply, 28);
    assert_ne!(dispatch_port, 0);
    assert!(kernel.ports.has_receive(dispatch_port));
    let dispatch_gid = kernel.ports.object_gid(dispatch_port).expect("port gid");
    {
        let st = state.lock().unwrap();
        let reg = st
            .center
            .registration(ClientId::new(7, 1001), 2)
            .expect("dispatch registration");
        assert_eq!(reg.port_gid, Some(dispatch_gid));
    }

    // Post from the same worker; the mock bridge turns the delivery into an
    // incoming event which the kernel materializes on the allocated port.
    let post_body = body_with_ndr_and_string("com.example.dispatch", &0u32.to_le_bytes());
    write_req(
        &mut kernel,
        req_buf,
        MACH_MSG_TYPE_COPY_SEND,
        service,
        0,
        msg::POST_SIMPLE,
        &post_body,
    );
    assert_eq!(
        send_raw(&mut kernel, req_buf, 24 + post_body.len()),
        MACH_MSG_SUCCESS
    );
    let msg_buf = scoped_buf(&mut kernel, 0x100);
    recv_raw(&mut kernel, dispatch_port, msg_buf, 64);
    assert_eq!(
        kernel.memory.read_u32(msg_buf + 20).map(|v| v as i32),
        Some(2)
    );
    assert_eq!(kernel.memory.read_u32(msg_buf + 4), Some(24));

    // 1025 alloc-port also returns a usable receive right.
    let alloc = simple_request_bytes(msg::ALLOC_PORT, &[]);
    write_req(
        &mut kernel,
        req_buf,
        MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8),
        service,
        reply_port,
        msg::ALLOC_PORT,
        &alloc,
    );
    assert_eq!(
        send_raw(&mut kernel, req_buf, 24 + alloc.len()),
        MACH_MSG_SUCCESS
    );
    recv_raw(&mut kernel, reply_port, rcv_buf, 0x80);
    let reply = kernel.memory.read_bytes(rcv_buf, 52).unwrap();
    assert_eq!(reply_id(reply), msg::ALLOC_PORT + 100);
    let mux_port = u32_at(reply, 28);
    assert!(kernel.ports.has_receive(mux_port));
}

fn simple_request_bytes(id: i32, tail: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 24];
    bytes[20..24].copy_from_slice(&id.to_le_bytes());
    bytes.extend_from_slice(&NDR);
    bytes.extend_from_slice(tail);
    bytes
}

#[test]
fn kernel_register_mach_port_extracts_client_port_and_delivers() {
    let (mut kernel, state) = kernel_with_notify();
    let service = notify_service_port(&mut kernel);
    let client_port = kernel.ports.allocate_receive(PortKind::Generic);
    let req_buf = scoped_buf(&mut kernel, 0x400);

    let body = body_with_desc_and_string(
        client_port,
        20, // MAKE_SEND
        "com.example.mach",
        &9u32.to_le_bytes(),
    );
    write_req(
        &mut kernel,
        req_buf,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        service,
        0,
        msg::REGISTER_MACH_PORT,
        &body,
    );
    assert_eq!(
        send_raw(&mut kernel, req_buf, 24 + body.len()),
        MACH_MSG_SUCCESS
    );
    let client_gid = kernel.ports.object_gid(client_port).expect("client gid");
    {
        let st = state.lock().unwrap();
        let reg = st
            .center
            .registration(ClientId::new(7, 1001), 9)
            .expect("mach-port registration");
        assert_eq!(reg.kind, RegisterKind::MachPort);
        assert_eq!(reg.port_gid, Some(client_gid));
    }

    let post_body = body_with_ndr_and_string("com.example.mach", &0u32.to_le_bytes());
    write_req(
        &mut kernel,
        req_buf,
        MACH_MSG_TYPE_COPY_SEND,
        service,
        0,
        msg::POST_SIMPLE,
        &post_body,
    );
    assert_eq!(
        send_raw(&mut kernel, req_buf, 24 + post_body.len()),
        MACH_MSG_SUCCESS
    );
    let msg_buf = scoped_buf(&mut kernel, 0x100);
    recv_raw(&mut kernel, client_port, msg_buf, 64);
    assert_eq!(
        kernel.memory.read_u32(msg_buf + 20).map(|v| v as i32),
        Some(9)
    );
}

#[test]
fn synthetic_notify_service_name_and_reply_builder_are_well_formed() {
    assert_eq!(NOTIFY_SERVICE_NAME, "com.apple.system.notification_center");
    assert_eq!(reply_id(&build_simple_reply(42, &[1, 2, 3, 4])), 42 + 100);
    // Ensure the synthetic gid has the reserved node and a nonzero object.
    assert_eq!(crate::ports::gid_node(NOTIFY_SYNTHETIC_GID), 0xffff_fffe);
    assert_eq!(NOTIFY_SYNTHETIC_GID as u32, 1);
}
