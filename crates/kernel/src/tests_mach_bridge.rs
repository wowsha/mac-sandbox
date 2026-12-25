//! Kernel-side cross-process Mach bridge tests: global port ids, local path
//! preservation, bridge-backed bootstrap calls, incoming delivery rewriting
//! and node-death dead-name semantics.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::bootstrap::{BOOTSTRAP_NAME_IN_USE, BOOTSTRAP_SUCCESS, BOOTSTRAP_UNKNOWN_SERVICE};
use crate::mach_bridge::{
    BootstrapOp, BootstrapRequest, BootstrapResponse, BridgeDescriptor, BridgeEvent,
    IncomingMessage, MachBridge, OutgoingMessage, PortGid, parse_port_descriptors,
};
use crate::*;

#[derive(Default)]
struct MockState {
    requests: Vec<BootstrapRequest>,
    sent: Vec<OutgoingMessage>,
    events: Vec<BridgeEvent>,
    services: HashMap<String, u64>,
    port_died: Vec<u64>,
}

struct MockBridge {
    node: u64,
    state: Arc<Mutex<MockState>>,
}

impl MachBridge for MockBridge {
    fn node_id(&self) -> u64 {
        self.node
    }

    fn send_message(&mut self, message: OutgoingMessage) -> Result<(), u64> {
        self.state.lock().unwrap().sent.push(message);
        Ok(())
    }

    fn bootstrap_call(&mut self, request: BootstrapRequest) -> BootstrapResponse {
        let mut state = self.state.lock().unwrap();
        state.requests.push(request.clone());
        match request.op {
            BootstrapOp::Register | BootstrapOp::CheckIn | BootstrapOp::CheckIn2 => {
                if state.services.contains_key(&request.name) && request.op == BootstrapOp::Register
                {
                    return BootstrapResponse {
                        status: BOOTSTRAP_NAME_IN_USE,
                        ..Default::default()
                    };
                }
                state.services.insert(request.name.clone(), request.gid);
                BootstrapResponse {
                    status: BOOTSTRAP_SUCCESS,
                    gid: request.gid,
                    pid: request.caller_pid,
                }
            }
            BootstrapOp::Unregister => {
                state.services.remove(&request.name);
                BootstrapResponse {
                    status: BOOTSTRAP_SUCCESS,
                    ..Default::default()
                }
            }
            BootstrapOp::LookUp | BootstrapOp::LookUp2 | BootstrapOp::GetPpid => {
                match state.services.get(&request.name).copied() {
                    Some(gid) => BootstrapResponse {
                        status: BOOTSTRAP_SUCCESS,
                        gid,
                        pid: 42,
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
        std::mem::take(&mut self.state.lock().unwrap().events)
    }

    fn port_died(&mut self, gid: PortGid) {
        self.state.lock().unwrap().port_died.push(gid);
    }
}

fn scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch")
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

fn new_kernel(node: u64) -> (Kernel, Arc<Mutex<MockState>>) {
    let mut kernel = Kernel::new();
    kernel.set_process(1000 + node as i32, 1, "/bin/test");
    let state = Arc::new(Mutex::new(MockState::default()));
    kernel.set_mach_bridge(Box::new(MockBridge {
        node,
        state: Arc::clone(&state),
    }));
    (kernel, state)
}

#[test]
fn bridge_assigns_global_ids_and_routes_local_messages_unchanged() {
    let (mut kernel, state) = new_kernel(7);
    assert_eq!(kernel.mach_node_id, 7);
    assert_eq!(kernel.ports.node_id(), 7);

    let cell = scratch(&mut kernel, 0x100);
    let st = call_mach(
        &mut kernel,
        MACH_PORT_ALLOCATE,
        &[TASK_SELF_PORT as u64, MACH_PORT_RIGHT_RECEIVE as u64, cell],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);
    let port = u32::from_le_bytes(kernel.memory.read_bytes(cell, 4).unwrap().try_into().unwrap());
    let gid = kernel.ports.object_gid(port).expect("gid");
    assert_eq!(gid >> 32, 7);
    assert_ne!(gid, 0);

    // Add a send right and perform a local round trip.
    assert_eq!(
        kernel
            .ports
            .insert_right(port, port, MACH_MSG_TYPE_MAKE_SEND),
        KERN_SUCCESS
    );
    let msg = scratch(&mut kernel, 0x400);
    let rcv = scratch(&mut kernel, 0x400);
    let mut h = [0u8; 24];
    h[0..4].copy_from_slice(&MACH_MSG_TYPE_COPY_SEND.to_le_bytes());
    h[4..8].copy_from_slice(&24u32.to_le_bytes());
    h[8..12].copy_from_slice(&port.to_le_bytes());
    h[20..24].copy_from_slice(&77i32.to_le_bytes());
    kernel.memory.write_bytes(msg, &h);
    let st = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG, 24, 0, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let st = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 48, port as u64, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(
        i32::from_le_bytes(kernel.memory.read_bytes(rcv + 20, 4).unwrap().try_into().unwrap()),
        77
    );
    // Local delivery must not have gone through the bridge.
    assert!(state.lock().unwrap().sent.is_empty());
}

#[test]
fn bridge_backed_bootstrap_register_lookup_and_check_in() {
    let (mut kernel, state) = new_kernel(3);
    let (status, svc_port) = kernel.bootstrap_check_in_alloc("com.example.bridge");
    assert_eq!(status, BOOTSTRAP_SUCCESS);
    let svc_gid = kernel.ports.object_gid(svc_port).expect("service gid");
    {
        let st = state.lock().unwrap();
        assert_eq!(st.requests.len(), 1);
        assert_eq!(st.requests[0].op, BootstrapOp::CheckIn);
        assert_eq!(st.requests[0].name, "com.example.bridge");
        assert_eq!(st.requests[0].gid, svc_gid);
    }
    let looked_up = kernel.bootstrap_look_up("com.example.bridge").expect("lookup");
    assert!(kernel.ports.has_send(looked_up));
    assert_eq!(kernel.ports.object_gid(looked_up), Some(svc_gid));
    // Duplicate register of an existing name reports NAME_IN_USE.
    let probe = scratch(&mut kernel, 0x100);
    let st = call_mach(
        &mut kernel,
        MACH_PORT_ALLOCATE,
        &[TASK_SELF_PORT as u64, MACH_PORT_RIGHT_RECEIVE as u64, probe],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);
    let name = kernel.bootstrap_register("com.example.bridge", looked_up);
    assert_eq!(name, BOOTSTRAP_NAME_IN_USE);
    assert_eq!(
        kernel.bootstrap_look_up("com.example.none"),
        Err(BOOTSTRAP_UNKNOWN_SERVICE)
    );
}

#[test]
fn bridge_incoming_message_rewrites_ports_descriptors_and_rights() {
    let (mut kernel, state) = new_kernel(5);
    let dest = kernel.ports.allocate();
    let dest_gid = kernel.ports.object_gid(dest).unwrap();

    // Incoming message from node 9 carrying a reply port in node 9 and a body
    // port descriptor pointing at node 9's service port.
    let reply_gid = 9u64 << 32 | 0x10;
    let svc_gid = 9u64 << 32 | 0x11;
    let mut bytes = vec![0u8; 48];
    bytes[0..4].copy_from_slice(&(MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND).to_le_bytes());
    bytes[4..8].copy_from_slice(&48u32.to_le_bytes());
    bytes[20..24].copy_from_slice(&123i32.to_le_bytes());
    bytes[24..28].copy_from_slice(&1u32.to_le_bytes());
    bytes[28..32].copy_from_slice(&0xdead_beefu32.to_le_bytes()); // placeholder name
    bytes[36..40].copy_from_slice(&(MACH_MSG_TYPE_COPY_SEND << 16).to_le_bytes());
    bytes[40..44].copy_from_slice(b"okay");
    state.lock().unwrap().events.push(BridgeEvent::Message(Box::new(IncomingMessage {
        dest_gid,
        dest_disposition: MACH_MSG_TYPE_COPY_SEND,
        reply_gid: Some(reply_gid),
        reply_disposition: MACH_MSG_TYPE_MAKE_SEND_ONCE,
        voucher_gid: None,
        header_bits: MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        header_id: 123,
        bytes,
        descriptors: vec![BridgeDescriptor {
            offset: 28,
            gid: svc_gid,
            disposition: MACH_MSG_TYPE_COPY_SEND,
            kind: 0,
        }],
        ool_memory: Vec::new(),
        ool_ports: Vec::new(),
        shmem_writes: Vec::new(),
        source_pid: 900,
        source_uid: 0,
        source_euid: 0,
        source_audit_token: [0; 8],
        source_security_token: [0, 1],
    })));
    kernel.poll_mach_bridge();
    assert_eq!(kernel.ports.queued_messages(dest), 1);
    let rcv = scratch(&mut kernel, 0x400);
    let st = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 80, dest as u64, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let reply_name = u32::from_le_bytes(kernel.memory.read_bytes(rcv + 8, 4).unwrap().try_into().unwrap());
    let desc_name = u32::from_le_bytes(kernel.memory.read_bytes(rcv + 28, 4).unwrap().try_into().unwrap());
    assert_ne!(reply_name, 0);
    assert_ne!(desc_name, 0xdead_beef);
    assert!(kernel.ports.has_send_once(reply_name) || kernel.ports.has_send(reply_name));
    assert!(kernel.ports.has_send(desc_name));
    assert_eq!(kernel.ports.object_gid(reply_name), Some(reply_gid));
    assert_eq!(kernel.ports.object_gid(desc_name), Some(svc_gid));
    assert_eq!(kernel.memory.read_bytes(rcv + 40, 4).unwrap(), b"okay");
    // Reply header port is the local destination name.
    assert_eq!(
        u32::from_le_bytes(kernel.memory.read_bytes(rcv + 12, 4).unwrap().try_into().unwrap()),
        dest
    );
}

#[test]
fn bridge_node_death_dead_names_and_port_death_notifications() {
    let (mut kernel, state) = new_kernel(1);
    let notify = kernel.ports.allocate();
    let remote = kernel
        .ports
        .materialize_right_for_gid(8u64 << 32 | 0x22, MACH_MSG_TYPE_COPY_SEND)
        .expect("remote send");
    assert_eq!(
        kernel
            .ports
            .request_dead_name_notification(remote, MACH_NOTIFY_DEAD_NAME, notify, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        Ok(0)
    );
    state.lock().unwrap().events.push(BridgeEvent::NodeDied(8));
    kernel.poll_mach_bridge();
    assert_eq!(kernel.ports.port_type(remote), Ok(MACH_PORT_TYPE_DEAD_NAME));
    assert_eq!(kernel.ports.queued_messages(notify), 1);
    // Sending to the dead name fails.
    assert_eq!(
        kernel.ports.send_destination(remote, MACH_MSG_TYPE_COPY_SEND),
        Err(MACH_SEND_INVALID_DEST)
    );
}

#[test]
fn bridge_send_descriptor_validation_and_local_receive_destroy_notifies() {
    let (mut kernel, state) = new_kernel(2);
    let port = kernel.ports.allocate();
    let gid = kernel.ports.object_gid(port).unwrap();
    // Parsing mixed inline descriptors: port (12), OOL (16), port (12).
    let mut bytes = vec![0u8; 80];
    bytes[24..28].copy_from_slice(&3u32.to_le_bytes());
    bytes[28..32].copy_from_slice(&port.to_le_bytes());
    bytes[36..40].copy_from_slice(&(MACH_MSG_TYPE_COPY_SEND << 16).to_le_bytes());
    // OOL descriptor at 40 (type 1 in byte 51).
    bytes[48..52].copy_from_slice(&(1u32 << 24).to_le_bytes());
    // Port descriptor at 56.
    bytes[56..60].copy_from_slice(&port.to_le_bytes());
    bytes[64..68].copy_from_slice(&(MACH_MSG_TYPE_MAKE_SEND << 16).to_le_bytes());
    let parsed = parse_port_descriptors(&bytes, 3).expect("parse mixed");
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].offset, 28);
    assert_eq!(parsed[1].offset, 56);

    // Destroying the local receive right reports the global id so remote
    // send rights can become dead names.
    kernel.ports.mod_refs(port, MACH_PORT_RIGHT_RECEIVE, -1);
    kernel.poll_mach_bridge();
    assert!(state.lock().unwrap().port_died.contains(&gid));
    assert!(kernel.ports.drain_pending_dead_gids().is_empty());
}
