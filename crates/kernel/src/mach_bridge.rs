//! Cross-process Mach transport abstraction (`MachBridge`).
//!
//! The kernel crate stays free of host sockets: the runtime installs a
//! [`MachBridge`] implementation (a loopback client talking to the supervisor
//! Mach broker) which routes messages and bootstrap name-service calls between
//! host worker processes. Without a bridge the kernel keeps its historical
//! single-process port namespace (`gid == 0`).

use crate::abi::*;
use crate::ports::PortTable;

/// Global port id (`(node_id << 32) | object_id`).
pub type PortGid = u64;

/// A port descriptor embedded in a message body. `offset` is the byte offset
/// of the descriptor's `name` field inside the message bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeDescriptor {
    pub offset: u32,
    pub gid: u64,
    pub disposition: u32,
    pub kind: u32,
}

/// One message handed to the bridge for delivery to another worker.
#[derive(Debug, Clone)]
pub struct OutgoingMessage {
    pub dest_gid: u64,
    pub dest_disposition: u32,
    pub reply_gid: Option<u64>,
    pub reply_disposition: u32,
    pub voucher_gid: Option<u64>,
    pub header_bits: u32,
    pub header_id: i32,
    /// Raw message bytes as laid out in the sender's buffer (header + body).
    /// The receiver rewrites the header port names and inline port descriptor
    /// names using the gids carried here.
    pub bytes: Vec<u8>,
    pub descriptors: Vec<BridgeDescriptor>,
    /// Gids whose receive right moves to the destination worker.
    pub move_receive_gids: Vec<u64>,
    pub source_pid: i32,
    pub source_uid: u32,
    pub source_euid: u32,
}

/// One message pushed by the broker to its destination worker.
#[derive(Debug, Clone)]
pub struct IncomingMessage {
    pub dest_gid: u64,
    pub dest_disposition: u32,
    pub reply_gid: Option<u64>,
    pub reply_disposition: u32,
    pub voucher_gid: Option<u64>,
    pub header_bits: u32,
    pub header_id: i32,
    pub bytes: Vec<u8>,
    pub descriptors: Vec<BridgeDescriptor>,
    pub source_pid: i32,
    pub source_uid: u32,
    pub source_euid: u32,
}

/// Event delivered asynchronously by the bridge to the local kernel.
#[derive(Debug, Clone)]
pub enum BridgeEvent {
    Message(IncomingMessage),
    /// A worker node disconnected/exited; its ports become dead names.
    NodeDied(u32),
    /// A single port's receive right was destroyed.
    PortDied(PortGid),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapOp {
    Register,
    Unregister,
    LookUp,
    LookUp2,
    CheckIn,
    CheckIn2,
    GetPpid,
}

#[derive(Debug, Clone)]
pub struct BootstrapRequest {
    pub op: BootstrapOp,
    pub scope_uid: u32,
    pub session_id: u32,
    pub name: String,
    /// Service port gid for Register/CheckIn.
    pub gid: u64,
    pub caller_pid: i32,
    pub target_pid: i32,
    pub flags: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct BootstrapResponse {
    pub status: u64,
    pub gid: u64,
    pub pid: i32,
}

/// One request port descriptor whose sender-side local name should be
/// rewritten to a shared wake target by the broker's IOKit service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IokitPortBinding {
    /// Byte offset of the descriptor's `name` field in the request message.
    pub offset: u32,
    /// Global port gid of the wake/notification port.
    pub gid: u64,
}

/// IOKit MIG request forwarded to the broker-hosted registry.
#[derive(Debug, Clone)]
pub struct IokitMigRequest {
    pub request: Vec<u8>,
    pub port_bindings: Vec<IokitPortBinding>,
    /// Contents of OOL input descriptors, in descriptor order.
    pub ool_inputs: Vec<Vec<u8>>,
}

/// IOKit MIG reply plus the out-of-line blobs referenced by pseudo addresses
/// in the reply's OOL descriptors.
#[derive(Debug, Clone, Default)]
pub struct IokitMigReply {
    pub reply: Vec<u8>,
    pub ool_blobs: Vec<(u64, Vec<u8>)>,
}

/// Host transport installed on a [`crate::Kernel`].
pub trait MachBridge {
    /// Node identity of this worker (nonzero, unique among live workers).
    fn node_id(&self) -> u64;

    /// Fire-and-forget delivery to another node. Returns a Mach send error
    /// (`MACH_SEND_INVALID_DEST`, ...) or `KERN_SUCCESS`.
    fn send_message(&mut self, message: OutgoingMessage) -> Result<(), u64>;

    /// Synchronous bootstrap name-service operation.
    fn bootstrap_call(&mut self, request: BootstrapRequest) -> BootstrapResponse;

    /// Synchronous IOKit MIG call against the shared broker-hosted registry.
    /// Returning `None` falls back to this worker's local IOKit instance.
    fn iokit_call(&mut self, request: IokitMigRequest) -> Option<IokitMigReply> {
        let _ = request;
        None
    }

    /// Non-blocking drain of incoming events.
    fn poll_events(&mut self) -> Vec<BridgeEvent>;

    /// Tell the broker this worker's receive right for `gid` is gone.
    fn port_died(&mut self, gid: PortGid);

    /// Best-effort disconnect on process exit.
    fn close(&mut self) {}
}

/// A parsed inline port descriptor from a Mach message body.
#[derive(Debug, Clone, Copy)]
pub struct ParsedDescriptor {
    pub offset: usize,
    pub name: u32,
    pub disposition: u32,
    pub kind: u32,
    pub guarded_context: Option<u64>,
}

/// Decodes the descriptor array of a complex Mach message. Only the port
/// name/disposition/type fields are interpreted; out-of-line descriptors are
/// walked (to locate following descriptors) but not copied.
pub fn parse_port_descriptors(
    bytes: &[u8],
    desc_count: u32,
) -> Result<Vec<ParsedDescriptor>, u64> {
    let mut out = Vec::new();
    let mut off = 28usize;
    for _ in 0..desc_count {
        if off + 12 > bytes.len() {
            return Err(MACH_SEND_MSG_TOO_SMALL);
        }
        let word = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap());
        let disposition = (word >> 16) & 0xff;
        let kind = (word >> 24) & 0xff;
        match kind {
            MACH_MSG_DESC_PORT => {
                let name = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
                out.push(ParsedDescriptor {
                    offset: off,
                    name,
                    disposition,
                    kind,
                    guarded_context: None,
                });
                off += 12;
            }
            MACH_MSG_DESC_GUARDED_PORT => {
                if off + 16 > bytes.len() {
                    return Err(MACH_SEND_MSG_TOO_SMALL);
                }
                let context = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
                let name = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap());
                out.push(ParsedDescriptor {
                    offset: off + 12,
                    name,
                    disposition,
                    kind,
                    guarded_context: Some(context),
                });
                off += 16;
            }
            MACH_MSG_DESC_OOL
            | MACH_MSG_DESC_OOL_PORTS
            | MACH_MSG_DESC_OOL_VOLATILE => {
                if off + 16 > bytes.len() {
                    return Err(MACH_SEND_MSG_TOO_SMALL);
                }
                off += 16;
            }
            _ => return Err(MACH_SEND_INVALID_HEADER),
        }
    }
    Ok(out)
}

/// `mach_msg_descriptor_type_t` constants.
pub const MACH_MSG_DESC_PORT: u32 = 0;
pub const MACH_MSG_DESC_OOL: u32 = 1;
pub const MACH_MSG_DESC_OOL_PORTS: u32 = 2;
pub const MACH_MSG_DESC_OOL_VOLATILE: u32 = 3;
pub const MACH_MSG_DESC_GUARDED_PORT: u32 = 4;

/// Decoded bootstrap MIG request ids. The synthetic bootstrap server accepts
/// both the legacy 100-series routine ids used by `BootstrapRegistry` and the
/// launchd `job` subsystem (base 400) ids. Replies always use id + 100.
pub fn bootstrap_op_from_mig_id(id: i32) -> Option<(BootstrapOp, u64)> {
    let reply_id = u64::from(id as u32) + 100;
    match id {
        100 => Some((BootstrapOp::Register, reply_id)),
        101 => Some((BootstrapOp::Unregister, reply_id)),
        102 | 105 | 108 => Some((BootstrapOp::LookUp2, reply_id)),
        103 | 106 => Some((BootstrapOp::CheckIn, reply_id)),
        104 | 107 => Some((BootstrapOp::GetPpid, reply_id)),
        // launchd job subsystem 400 routine slots: check_in2=2, register2=3,
        // look_up2=4 (see open-source job.defs).
        402 => Some((BootstrapOp::CheckIn2, 502)),
        403 => Some((BootstrapOp::Register, 503)),
        404 => Some((BootstrapOp::LookUp2, 504)),
        _ => None,
    }
}

impl crate::Kernel {
    /// Installs the cross-process Mach bridge. All object gids created from
    /// now on encode `bridge.node_id()`.
    pub fn set_mach_bridge(&mut self, bridge: Box<dyn MachBridge>) {
        let node = bridge.node_id();
        self.mach_node_id = node;
        self.ports.set_node_id(node);
        self.mach_bridge = Some(bridge);
    }

    pub fn has_mach_bridge(&self) -> bool {
        self.mach_bridge.is_some()
    }

    /// Drains bridge events (messages, node/port deaths) and applies them to
    /// the local port namespace.
    pub fn poll_mach_bridge(&mut self) {
        let Some(bridge) = self.mach_bridge.as_mut() else {
            return;
        };
        let events = bridge.poll_events();
        for event in events {
            match event {
                BridgeEvent::Message(message) => self.deliver_incoming_message(message),
                BridgeEvent::NodeDied(node) => {
                    self.ports.mark_node_dead(node);
                }
                BridgeEvent::PortDied(gid) => {
                    self.ports.mark_gid_dead(gid);
                }
            }
        }
        let dead = self.ports.drain_pending_dead_gids();
        if !dead.is_empty()
            && let Some(bridge) = self.mach_bridge.as_mut()
        {
            for gid in dead {
                bridge.port_died(gid);
            }
        }
    }

    pub(crate) fn bridge_send(&mut self, message: OutgoingMessage) -> Result<(), u64> {
        match self.mach_bridge.as_mut() {
            Some(bridge) => bridge.send_message(message),
            None => Err(MACH_SEND_INVALID_DEST),
        }
    }

    pub(crate) fn bridge_bootstrap(
        &mut self,
        request: BootstrapRequest,
    ) -> Option<BootstrapResponse> {
        self.mach_bridge
            .as_mut()
            .map(|bridge| bridge.bootstrap_call(request))
    }

    pub(crate) fn bridge_iokit_call(
        &mut self,
        request: IokitMigRequest,
    ) -> Option<IokitMigReply> {
        self.mach_bridge
            .as_mut()
            .and_then(|bridge| bridge.iokit_call(request))
    }

    /// Materializes one cross-process message into the local port namespace.
    fn deliver_incoming_message(&mut self, message: IncomingMessage) {
        let object_id = match self.ports.ensure_object_for_gid(message.dest_gid) {
            Some(id) => id,
            None => return,
        };
        let dest_name = self
            .ports
            .receive_name_for_gid(message.dest_gid)
            .unwrap_or(0);
        // Reply port / descriptor rights are materialized before the header is
        // rebuilt so dead ports become dead names visible in the received
        // message.
        let reply_name = match message.reply_gid {
            Some(gid) => match self
                .ports
                .materialize_right_for_gid(gid, message.reply_disposition)
            {
                Ok(name) => name,
                Err(_) => MACH_PORT_DEAD,
            },
            None => 0,
        };
        let mut bytes = message.bytes;
        let mut descriptors = message.descriptors;
        descriptors.sort_by_key(|d| d.offset);
        for desc in &descriptors {
            let off = desc.offset as usize;
            if off + 4 > bytes.len() {
                continue;
            }
            let name = match self
                .ports
                .materialize_right_for_gid(desc.gid, desc.disposition)
            {
                Ok(name) => name,
                Err(_) => MACH_PORT_DEAD,
            };
            bytes[off..off + 4].copy_from_slice(&name.to_le_bytes());
        }
        if bytes.len() < 24 {
            return;
        }
        let voucher_bits = message.header_bits & MACH_MSGH_BITS_VOUCHER_MASK;
        let bits = if message.voucher_gid.is_some() {
            message.header_bits
        } else {
            message.header_bits & !voucher_bits
        };
        // Store the message in sender-oriented form; receive_message swaps
        // msgh_remote_port/msgh_local_port and dispositions on copyout.
        bytes[0..4].copy_from_slice(&bits.to_le_bytes());
        let msg_len = bytes.len() as u32;
        bytes[4..8].copy_from_slice(&msg_len.to_le_bytes());
        let remote_field = if dest_name != 0 { dest_name } else { 0 };
        bytes[8..12].copy_from_slice(&remote_field.to_le_bytes());
        bytes[12..16].copy_from_slice(&reply_name.to_le_bytes());
        bytes[16..20].copy_from_slice(&0u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&message.header_id.to_le_bytes());
        let _ = self.ports.enqueue_object_message(object_id, bytes);
    }
}

/// Look up the sender-side gid for a local port name, validating the right
/// required to transfer it with `disposition`.
pub fn validate_local_transfer(
    ports: &PortTable,
    name: u32,
    disposition: u32,
) -> Result<u64, u64> {
    ports.validate_transfer(name, disposition)
}
