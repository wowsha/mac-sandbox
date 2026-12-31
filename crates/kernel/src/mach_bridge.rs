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

/// Sender audit token (`audit_token_t.val[8]`): `(auid, euid, egid, ruid,
/// rgid, pid, asid, pidversion)`.
pub type AuditToken = [u32; 8];

/// Synthetic task security token (`security_token_t`); matches XNU's
/// `KERNEL_SECURITY_TOKEN_VALUE` (`{ {0, 1} }`).
pub const KERNEL_SECURITY_TOKEN: [u32; 2] = [0, 1];

/// Target of a port reference carried in a message descriptor.
///
/// Locally queued messages reference their port object directly (`Local`),
/// while messages crossing workers carry the globally unique port id (`Gid`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OolPortRef {
    Null,
    Dead,
    Local(u64),
    Gid(u64),
}

/// Sentinel `BridgeDescriptor.gid` values for special port names.
pub const BRIDGE_GID_NULL: u64 = 0;
pub const BRIDGE_GID_DEAD: u64 = u64::MAX;

/// Copied out-of-line memory carried with a message until receive copyout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OolMemoryBlob {
    /// Byte offset of the descriptor in the message.
    pub offset: u32,
    /// Sender copy option (`MACH_MSG_PHYSICAL_COPY` / `VIRTUAL_COPY`).
    pub copy: u8,
    /// Descriptor type (1 = OOL, 3 = OOL volatile).
    pub kind: u8,
    /// Eagerly copied bytes for non-shared sources. Empty when `shared` is set.
    pub bytes: Vec<u8>,
    /// Zero-copy mapping reference when the descriptor source lies in a
    /// shared-memory-backed guest range. Receivers map the same host section
    /// instead of allocating/copying a private buffer.
    pub shared: Option<SharedMemoryEntry>,
}

/// Resolved out-of-line port array carried with a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OolPortsArray {
    /// Byte offset of the descriptor in the message.
    pub offset: u32,
    /// Sender transfer disposition (MOVE_RECEIVE, COPY_SEND, ...).
    pub disposition: u32,
    /// Sender copy option.
    pub copy: u8,
    /// Descriptor type (2 = OOL ports).
    pub kind: u8,
    pub entries: Vec<OolPortRef>,
}

/// Shared-memory bytes captured when a mapped memory-entry range is unmapped
/// and delivered back to the owning worker.
///
/// Legacy fallback only: workers whose bridge advertises shared-memory service
/// map the same host section pages directly and never emit writeback blobs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShmemWrite {
    pub gid: u64,
    pub bytes: Vec<u8>,
}

/// Metadata describing one mapping range of a cross-process shared-memory
/// object (memory entry or IOSurface backing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SharedMemoryEntry {
    /// Broker-assigned shared object id.
    pub object_id: u64,
    /// Byte offset of this entry inside the object.
    pub offset: u64,
    /// Logical length of the entry in bytes.
    pub size: u64,
    /// Total backing section size allocated for the object.
    pub backing_size: u64,
    /// Allowed guest VM protection bits (VM_PROT_READ/WRITE/EXECUTE).
    pub permission: u32,
}

/// Shared-memory broker operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedMemoryOp {
    /// Allocates a new unique object of `size` logical bytes.
    Allocate { size: u64 },
    /// Validates/open-checks an existing object id.
    Open { object_id: u64 },
    /// Associates a memory-entry port gid with object metadata.
    RegisterEntry { gid: u64, entry: SharedMemoryEntry },
    /// Resolves a memory-entry port gid (local or transferred).
    LookupEntry { gid: u64 },
}

/// Request to the broker-hosted shared-memory object registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedMemoryRequest {
    pub op: SharedMemoryOp,
}

/// Reply from the broker-hosted shared-memory object registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SharedMemoryResponse {
    /// `KERN_SUCCESS` or a Mach error code.
    pub status: u64,
    /// Allocated/validated object id.
    pub object_id: u64,
    /// Backing section size for `object_id`.
    pub backing_size: u64,
    /// Resolved entry metadata for `LookupEntry`.
    pub entry: Option<SharedMemoryEntry>,
}

impl SharedMemoryRequest {
    pub fn allocate(size: u64) -> Self {
        Self {
            op: SharedMemoryOp::Allocate { size },
        }
    }

    pub fn open(object_id: u64) -> Self {
        Self {
            op: SharedMemoryOp::Open { object_id },
        }
    }

    pub fn register_entry(gid: u64, entry: SharedMemoryEntry) -> Self {
        Self {
            op: SharedMemoryOp::RegisterEntry { gid, entry },
        }
    }

    pub fn lookup_entry(gid: u64) -> Self {
        Self {
            op: SharedMemoryOp::LookupEntry { gid },
        }
    }
}

/// Resolved inline port descriptor (port or guarded port).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedDescriptor {
    /// Byte offset of the descriptor's `name` field.
    pub offset: u32,
    /// Byte offset of the start of the descriptor.
    pub descriptor_offset: u32,
    pub target: OolPortRef,
    pub disposition: u32,
    pub kind: u32,
}

/// Sender metadata and resolved descriptors stored with a queued message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageMetadata {
    pub audit_token: AuditToken,
    pub security_token: [u32; 2],
    /// Reply port right transferred into the message.
    pub reply: Option<(OolPortRef, u32)>,
    /// Voucher port right carried in `msgh_voucher_port`.
    pub voucher: Option<OolPortRef>,
    pub descriptors: Vec<QueuedDescriptor>,
    pub ool_memory: Vec<OolMemoryBlob>,
    pub ool_ports: Vec<OolPortsArray>,
}

impl Default for MessageMetadata {
    fn default() -> Self {
        Self {
            audit_token: [0; 8],
            security_token: KERNEL_SECURITY_TOKEN,
            reply: None,
            voucher: None,
            descriptors: Vec::new(),
            ool_memory: Vec::new(),
            ool_ports: Vec::new(),
        }
    }
}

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
    /// Out-of-line memory copied from the sender's address space.
    pub ool_memory: Vec<OolMemoryBlob>,
    /// Out-of-line port arrays resolved to global port ids.
    pub ool_ports: Vec<OolPortsArray>,
    /// Gids whose receive right moves to the destination worker.
    pub move_receive_gids: Vec<u64>,
    /// Shared-memory updates written by mapping receivers back to owners.
    pub shmem_writes: Vec<ShmemWrite>,
    pub source_pid: i32,
    pub source_uid: u32,
    pub source_euid: u32,
    pub source_audit_token: AuditToken,
    pub source_security_token: [u32; 2],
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
    pub ool_memory: Vec<OolMemoryBlob>,
    pub ool_ports: Vec<OolPortsArray>,
    pub shmem_writes: Vec<ShmemWrite>,
    pub source_pid: i32,
    pub source_uid: u32,
    pub source_euid: u32,
    pub source_audit_token: AuditToken,
    pub source_security_token: [u32; 2],
}

/// Event delivered asynchronously by the bridge to the local kernel.
#[derive(Debug, Clone)]
pub enum BridgeEvent {
    Message(Box<IncomingMessage>),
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
/// in the reply's OOL descriptors and any shared mappings the kernel worker
/// should install for the caller (STUB(metal/iogpu)).
#[derive(Debug, Clone, Default)]
pub struct IokitMigReply {
    pub reply: Vec<u8>,
    pub ool_blobs: Vec<(u64, Vec<u8>)>,
    pub mappings: Vec<macsandbox_iokit::IoGpuMapping>,
}

/// One `iokit_user_client_trap` fast-path request forwarded to the
/// broker-hosted IOKit state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IokitTrapRequest {
    pub connection_port: u32,
    pub trap_index: u32,
    pub surface_id: u64,
    pub arg: u64,
}

/// Reply to an IOKit fast-path trap. `status` is KERN_SUCCESS or an error;
/// `seed` carries the IOSurface seed for lock/unlock traps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IokitTrapReply {
    pub status: u32,
    pub seed: u32,
}

/// One notification-center RPC sent from a worker kernel to the shared
/// synthetic `notifyd` hosted by the broker. `bytes` is the raw MIG request
/// as received from the guest; `port_gid` carries the registered Mach port
/// for port-carrying registrations (or the freshly allocated receive port for
/// dispatch registrations).
#[derive(Debug, Clone)]
pub struct NotifyRpcRequest {
    pub node: u32,
    pub pid: i32,
    pub uid: u32,
    pub euid: u32,
    pub bytes: Vec<u8>,
    pub port_gid: Option<u64>,
}

/// Reply to a notification-center RPC. `reply` is `None` for one-way
/// routines; `status` is a `notify_status_t`/MIG status for diagnostics.
#[derive(Debug, Clone, Default)]
pub struct NotifyRpcResponse {
    pub reply: Option<Vec<u8>>,
    pub status: u32,
}

/// One log datagram or Mach/MIG request forwarded to the broker-hosted
/// synthetic system logger. `kind` is [`crate::syslog::LOG_KIND_DATAGRAM`] or
/// [`crate::syslog::LOG_KIND_MACH`].
#[derive(Debug, Clone)]
pub struct LogRpcRequest {
    pub pid: i32,
    pub uid: u32,
    pub euid: u32,
    pub kind: u8,
    pub bytes: Vec<u8>,
}

/// Reply to a log RPC (`status` 0 = recorded/accepted).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogRpcResponse {
    pub status: u32,
}

/// One synthetic `cfprefsd` client message forwarded from a worker kernel to
/// the broker-hosted preference service. `bytes` are the raw Mach message
/// bytes as received from the guest (header + body + descriptors); the
/// broker-side XPC/protocol layer decodes the payload.
#[derive(Debug, Clone)]
pub struct CfPrefsRpcRequest {
    pub node: u32,
    pub pid: i32,
    pub uid: u32,
    pub euid: u32,
    pub header_id: i32,
    pub bytes: Vec<u8>,
    /// Global ids of inline port descriptors, in descriptor order.
    pub port_gids: Vec<Option<u64>>,
    /// Out-of-line memory blobs referenced by the request.
    pub ool_memory: Vec<Vec<u8>>,
}

/// Reply to a synthetic `cfprefsd` RPC. `reply` holds the raw Mach bytes to
/// enqueue on the client's reply port; `None` means no reply/one-way. `status`
/// is diagnostic (`0` = handled, nonzero = rejected/unsupported).
#[derive(Debug, Clone, Default)]
pub struct CfPrefsRpcResponse {
    pub reply: Option<Vec<u8>>,
    pub status: u32,
}

/// One synthetic OpenDirectory/libinfo client message forwarded from a
/// worker kernel to the broker-hosted directory service. `bytes` are the raw
/// Mach message bytes as received from the guest.
#[derive(Debug, Clone)]
pub struct OpenDirectoryRpcRequest {
    pub node: u32,
    pub pid: i32,
    pub uid: u32,
    pub euid: u32,
    pub header_id: i32,
    pub bytes: Vec<u8>,
    /// Global ids of inline port descriptors, in descriptor order.
    pub port_gids: Vec<Option<u64>>,
    /// Out-of-line memory blobs referenced by the request.
    pub ool_memory: Vec<Vec<u8>>,
}

/// Reply to a synthetic OpenDirectory RPC. `reply` holds the raw Mach bytes
/// to enqueue on the client's reply port; `status` is diagnostic (`0` =
/// handled, nonzero = rejected/unsupported).
#[derive(Debug, Clone, Default)]
pub struct OpenDirectoryRpcResponse {
    pub reply: Option<Vec<u8>>,
    /// Additional XPC connection event messages associated with the same
    /// request (for example streaming `ODQueryResponse` result records after
    /// the initial `ODQueryCreateWithNode` acknowledgement).
    pub follow_ups: Vec<Vec<u8>>,
    pub status: u32,
}

/// One synthetic SecurityServer/securityd client message forwarded from a
/// worker kernel to the broker-hosted synthetic security service.
#[derive(Debug, Clone)]
pub struct SecurityServiceRpcRequest {
    pub node: u32,
    pub pid: i32,
    pub uid: u32,
    pub euid: u32,
    pub header_id: i32,
    pub bytes: Vec<u8>,
    /// Global ids of inline port descriptors, in descriptor order.
    pub port_gids: Vec<Option<u64>>,
    /// Out-of-line memory blobs referenced by the request.
    pub ool_memory: Vec<Vec<u8>>,
}

/// Reply to a synthetic SecurityServer RPC. `reply` holds the raw Mach bytes
/// to enqueue on the client's reply port.
#[derive(Debug, Clone, Default)]
pub struct SecurityServiceRpcResponse {
    pub reply: Option<Vec<u8>>,
    pub status: u32,
}

/// Host transport installed on a [`crate::Kernel`].
pub trait MachBridge {
    /// Node identity of this worker (nonzero, unique among live workers).
    fn node_id(&self) -> u64;

    /// Fire-and-forget delivery to another node. Returns a Mach send error
    /// (`MACH_SEND_INVALID_DEST`, ...) or `KERN_SUCCESS`.
    fn send_message(&mut self, message: OutgoingMessage) -> Result<(), u64>;

    /// Whether the bridge implements the broker-hosted shared-memory registry
    /// ([`MachBridge::shared_memory_call`]). Bridges without it keep the
    /// legacy copy/writeback memory-entry behavior for compatibility.
    fn supports_shared_memory(&self) -> bool {
        false
    }

    /// Synchronous shared-memory object registry RPC.
    fn shared_memory_call(&mut self, request: SharedMemoryRequest) -> SharedMemoryResponse {
        let _ = request;
        SharedMemoryResponse {
            status: 1,
            object_id: 0,
            backing_size: 0,
            entry: None,
        }
    }

    /// Synchronous bootstrap name-service operation.
    fn bootstrap_call(&mut self, request: BootstrapRequest) -> BootstrapResponse;

    /// Synchronous IOKit MIG call against the shared broker-hosted registry.
    /// Returning `None` falls back to this worker's local IOKit instance.
    fn iokit_call(&mut self, request: IokitMigRequest) -> Option<IokitMigReply> {
        let _ = request;
        None
    }

    /// Synchronous IOKit user-client fast-path trap against shared state.
    fn iokit_trap(&mut self, request: IokitTrapRequest) -> Option<IokitTrapReply> {
        let _ = request;
        None
    }

    /// Synchronous notification-center RPC. Implementations without a
    /// broker return an empty response (unknown routine).
    fn notify_call(&mut self, request: NotifyRpcRequest) -> NotifyRpcResponse {
        let _ = request;
        NotifyRpcResponse::default()
    }

    /// Synchronous log capture RPC. Implementations without a broker return
    /// a non-zero status; the kernel then keeps the record in its local ring.
    fn log_call(&mut self, request: LogRpcRequest) -> LogRpcResponse {
        let _ = request;
        LogRpcResponse { status: 1 }
    }

    /// Synchronous RPC to the broker-hosted synthetic `cfprefsd`. Returning
    /// `None` means the service is unavailable (the kernel turns that into a
    /// Mach send error so clients fail/fall back instead of blocking).
    fn cfprefs_call(&mut self, request: CfPrefsRpcRequest) -> Option<CfPrefsRpcResponse> {
        let _ = request;
        None
    }

    /// Synchronous RPC to the broker-hosted synthetic OpenDirectory/libinfo
    /// service. Returning `None` means the service is unavailable.
    fn opendirectory_call(
        &mut self,
        request: OpenDirectoryRpcRequest,
    ) -> Option<OpenDirectoryRpcResponse> {
        let _ = request;
        None
    }

    /// Synchronous RPC to the broker-hosted synthetic SecurityServer service.
    fn security_service_call(
        &mut self,
        request: SecurityServiceRpcRequest,
    ) -> Option<SecurityServiceRpcResponse> {
        let _ = request;
        None
    }

    /// Non-blocking drain of incoming events.
    fn poll_events(&mut self) -> Vec<BridgeEvent>;

    /// Tell the broker this worker's receive right for `gid` is gone.
    fn port_died(&mut self, gid: PortGid);

    /// Publish the launchd (pid 1) bootstrap XPC root port gid so that
    /// independently launched top-level clients (for example a separate
    /// `launchctl` sharing the Data root) can bind their task bootstrap port
    /// to the same receive right.
    fn set_root_bootstrap_gid(&mut self, gid: u64) {
        let _ = gid;
    }

    /// Fetch the published launchd bootstrap root port gid, if any.
    fn root_bootstrap_gid(&mut self) -> Option<u64> {
        None
    }

    /// Best-effort disconnect on process exit.
    fn close(&mut self) {}
}

/// A parsed Mach message descriptor. `offset` points to the descriptor's
/// `name` field for port/guarded descriptors and to the descriptor start for
/// out-of-line descriptors.
#[derive(Debug, Clone, Copy)]
pub struct ParsedDescriptor {
    pub offset: usize,
    pub descriptor_offset: usize,
    pub name: u32,
    pub disposition: u32,
    pub kind: u32,
    pub guarded_context: Option<u64>,
    pub guard_flags: u32,
    pub address: u64,
    pub size: u32,
    pub count: u32,
    pub deallocate: bool,
    pub copy: u32,
}

/// Decodes every descriptor of a complex Mach message (inline ports, guarded
/// ports and out-of-line memory/port descriptors).
pub fn parse_descriptors(bytes: &[u8], desc_count: u32) -> Result<Vec<ParsedDescriptor>, u64> {
    let mut out = Vec::new();
    let mut off = 28usize;
    for _ in 0..desc_count {
        if off + 12 > bytes.len() {
            return Err(MACH_SEND_MSG_TOO_SMALL);
        }
        let type_byte = bytes[off + 11];
        match u32::from(type_byte) {
            MACH_MSG_DESC_PORT => {
                let name = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
                let disposition = u32::from(bytes[off + 10]);
                out.push(ParsedDescriptor {
                    offset: off,
                    descriptor_offset: off,
                    name,
                    disposition,
                    kind: MACH_MSG_DESC_PORT,
                    guarded_context: None,
                    guard_flags: 0,
                    address: 0,
                    size: 0,
                    count: 0,
                    deallocate: false,
                    copy: 0,
                });
                off += 12;
            }
            MACH_MSG_DESC_GUARDED_PORT => {
                if off + 16 > bytes.len() {
                    return Err(MACH_SEND_MSG_TOO_SMALL);
                }
                let context = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
                let flags =
                    u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap()) & 0xffff;
                let disposition = u32::from(bytes[off + 10]);
                let name = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap());
                out.push(ParsedDescriptor {
                    offset: off + 12,
                    descriptor_offset: off,
                    name,
                    disposition,
                    kind: MACH_MSG_DESC_GUARDED_PORT,
                    guarded_context: Some(context),
                    guard_flags: flags,
                    address: 0,
                    size: 0,
                    count: 0,
                    deallocate: false,
                    copy: 0,
                });
                off += 16;
            }
            MACH_MSG_DESC_OOL | MACH_MSG_DESC_OOL_VOLATILE => {
                if off + 16 > bytes.len() {
                    return Err(MACH_SEND_MSG_TOO_SMALL);
                }
                let address = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
                let deallocate = bytes[off + 8] != 0;
                let copy = u32::from(bytes[off + 9]);
                let size = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap());
                out.push(ParsedDescriptor {
                    offset: off,
                    descriptor_offset: off,
                    name: 0,
                    disposition: 0,
                    kind: u32::from(type_byte),
                    guarded_context: None,
                    guard_flags: 0,
                    address,
                    size,
                    count: 0,
                    deallocate,
                    copy,
                });
                off += 16;
            }
            MACH_MSG_DESC_OOL_PORTS => {
                if off + 16 > bytes.len() {
                    return Err(MACH_SEND_MSG_TOO_SMALL);
                }
                let address = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
                let deallocate = bytes[off + 8] != 0;
                let copy = u32::from(bytes[off + 9]);
                let disposition = u32::from(bytes[off + 10]);
                let count = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap());
                out.push(ParsedDescriptor {
                    offset: off,
                    descriptor_offset: off,
                    name: 0,
                    disposition,
                    kind: MACH_MSG_DESC_OOL_PORTS,
                    guarded_context: None,
                    guard_flags: 0,
                    address,
                    size: 0,
                    count,
                    deallocate,
                    copy,
                });
                off += 16;
            }
            _ => return Err(MACH_SEND_INVALID_HEADER),
        }
    }
    Ok(out)
}

/// Decodes only the inline port/guarded-port descriptors of a complex Mach
/// message (out-of-line descriptors are skipped while locating following
/// descriptors).
pub fn parse_port_descriptors(bytes: &[u8], desc_count: u32) -> Result<Vec<ParsedDescriptor>, u64> {
    Ok(parse_descriptors(bytes, desc_count)?
        .into_iter()
        .filter(|d| matches!(d.kind, MACH_MSG_DESC_PORT | MACH_MSG_DESC_GUARDED_PORT))
        .collect())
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
        self.shared_memory_enabled = bridge.supports_shared_memory();
        self.ports.set_node_id(node);
        self.mach_bridge = Some(bridge);
    }

    /// True when the installed bridge serves the shared-memory registry and
    /// memory-entry ports map real cross-process section pages.
    pub fn shared_memory_enabled(&self) -> bool {
        self.shared_memory_enabled
    }

    /// Number of local-fallback shared objects owned by this kernel.
    pub fn local_shared_object_count(&self) -> usize {
        self.local_shared_objects.len()
    }

    pub fn has_mach_bridge(&self) -> bool {
        self.mach_bridge.is_some()
    }

    /// Drains bridge events (messages, node/port deaths) and applies them to
    /// the local port namespace.
    pub fn poll_mach_bridge(&mut self) {
        self.poll_local_iokit_events();
        let Some(bridge) = self.mach_bridge.as_mut() else {
            return;
        };
        let events = bridge.poll_events();
        for event in events {
            match event {
                BridgeEvent::Message(message) => self.deliver_incoming_message(*message),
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

    /// Records the root launchd bootstrap port gid in the shared broker.
    pub(crate) fn bridge_set_root_bootstrap_gid(&mut self, gid: u64) {
        if gid == 0 {
            return;
        }
        if let Some(bridge) = self.mach_bridge.as_mut() {
            bridge.set_root_bootstrap_gid(gid);
        }
    }

    /// Asks the shared broker for launchd's bootstrap root port gid.
    pub(crate) fn bridge_root_bootstrap_gid(&mut self) -> Option<u64> {
        self.mach_bridge
            .as_mut()
            .and_then(|bridge| bridge.root_bootstrap_gid())
            .filter(|gid| *gid != 0)
    }

    pub(crate) fn bridge_iokit_call(
        &mut self,
        request: IokitMigRequest,
    ) -> Option<IokitMigReply> {
        self.mach_bridge
            .as_mut()
            .and_then(|bridge| bridge.iokit_call(request))
    }

    pub(crate) fn bridge_iokit_trap(
        &mut self,
        request: IokitTrapRequest,
    ) -> Option<IokitTrapReply> {
        self.mach_bridge
            .as_mut()
            .and_then(|bridge| bridge.iokit_trap(request))
    }

    pub(crate) fn bridge_notify(
        &mut self,
        request: crate::mach_bridge::NotifyRpcRequest,
    ) -> Option<crate::mach_bridge::NotifyRpcResponse> {
        self.mach_bridge
            .as_mut()
            .map(|bridge| bridge.notify_call(request))
    }

    pub(crate) fn bridge_log(
        &mut self,
        request: crate::mach_bridge::LogRpcRequest,
    ) -> Option<crate::mach_bridge::LogRpcResponse> {
        self.mach_bridge
            .as_mut()
            .map(|bridge| bridge.log_call(request))
    }

    pub(crate) fn bridge_cfprefs(
        &mut self,
        request: crate::mach_bridge::CfPrefsRpcRequest,
    ) -> Option<crate::mach_bridge::CfPrefsRpcResponse> {
        self.mach_bridge
            .as_mut()
            .and_then(|bridge| bridge.cfprefs_call(request))
    }

    pub(crate) fn bridge_opendirectory(
        &mut self,
        request: crate::mach_bridge::OpenDirectoryRpcRequest,
    ) -> Option<crate::mach_bridge::OpenDirectoryRpcResponse> {
        self.mach_bridge
            .as_mut()
            .and_then(|bridge| bridge.opendirectory_call(request))
    }

    pub(crate) fn bridge_security_service(
        &mut self,
        request: crate::mach_bridge::SecurityServiceRpcRequest,
    ) -> Option<crate::mach_bridge::SecurityServiceRpcResponse> {
        self.mach_bridge
            .as_mut()
            .and_then(|bridge| bridge.security_service_call(request))
    }

    /// Sends one shared-memory registry RPC to the bridge.
    pub(crate) fn bridge_shared_memory(
        &mut self,
        request: SharedMemoryRequest,
    ) -> Option<SharedMemoryResponse> {
        self.mach_bridge
            .as_mut()
            .map(|bridge| bridge.shared_memory_call(request))
    }

    /// Allocates a shared backing object of `size` logical bytes and returns
    /// `(object_id, backing_size)`. Broker-managed objects are owned by the
    /// broker's canonical section handle; local fallback objects keep their
    /// canonical handle in this kernel.
    pub(crate) fn allocate_shared_object(&mut self, size: u64) -> Result<(u64, u64), u64> {
        let backing_size = crate::sharedmem::section_size(size)
            .filter(|v| *v <= crate::sharedmem::MAX_SHARED_OBJECT_SIZE)
            .ok_or(KERN_INVALID_ARGUMENT)?;
        if self.shared_memory_enabled {
            let response = self
                .bridge_shared_memory(SharedMemoryRequest::allocate(size))
                .ok_or(KERN_FAILURE)?;
            if response.status != KERN_SUCCESS || response.object_id == 0 {
                return Err(if response.status != 0 {
                    response.status
                } else {
                    KERN_RESOURCE_SHORTAGE
                });
            }
            return Ok((response.object_id, response.backing_size));
        }
        let id = crate::sharedmem::allocate_local_id();
        let section = crate::sharedmem::SharedSection::create(id, backing_size)
            .map_err(|_| KERN_RESOURCE_SHORTAGE)?;
        self.local_shared_objects.insert(id, section);
        Ok((id, backing_size))
    }

    /// Opens (a duplicate handle to) an existing shared backing object.
    pub(crate) fn open_shared_object(
        &mut self,
        object_id: u64,
        expected_backing: u64,
    ) -> Result<crate::sharedmem::SharedSection, u64> {
        if self.shared_memory_enabled {
            let response = self
                .bridge_shared_memory(SharedMemoryRequest::open(object_id))
                .unwrap_or_default();
            if response.status != KERN_SUCCESS {
                return Err(KERN_INVALID_CAPABILITY);
            }
            if expected_backing != 0 && response.backing_size != expected_backing {
                return Err(KERN_INVALID_ARGUMENT);
            }
        } else if !self.local_shared_objects.contains_key(&object_id) {
            return Err(KERN_INVALID_CAPABILITY);
        }
        crate::sharedmem::SharedSection::open(object_id).map_err(|_| KERN_INVALID_CAPABILITY)
    }

    /// Resolves shared-memory entry metadata for a memory-entry port gid.
    pub(crate) fn resolve_memory_entry(&mut self, gid: u64) -> Option<SharedMemoryEntry> {
        if let Some(entry) = self.local_memory_entries.get(&gid).copied() {
            return Some(entry);
        }
        if self.shared_memory_enabled {
            let response = self
                .bridge_shared_memory(SharedMemoryRequest::lookup_entry(gid))
                .unwrap_or_default();
            if response.status == KERN_SUCCESS {
                return response.entry;
            }
        }
        None
    }

    /// Registers memory-entry metadata for a port gid locally and (when
    /// enabled) with the shared broker.
    pub(crate) fn register_memory_entry(&mut self, gid: u64, entry: SharedMemoryEntry) -> bool {
        if self.shared_memory_enabled {
            let response = self
                .bridge_shared_memory(SharedMemoryRequest::register_entry(gid, entry))
                .unwrap_or_default();
            if response.status != KERN_SUCCESS {
                return false;
            }
        }
        self.local_memory_entries.insert(gid, entry);
        true
    }

    /// Allocates shared backing for surfaces created in the kernel-local IOKit
    /// instance (no broker IOKit forwarding) and registers synthetic surface
    /// memory-entry ports locally.
    pub(crate) fn ensure_local_iokit_surface_backings(&mut self) {
        let missing = self.iokit.surfaces_needing_backing();
        for (surface_id, logical) in missing {
            let logical = logical.max(1);
            let alloc = logical.saturating_add(macsandbox_iokit::mig::iosurface::SURFACE_BACKING_PADDING);
            let Ok((object_id, backing_size)) = self.allocate_shared_object(alloc) else {
                continue;
            };
            let _ = self
                .iokit
                .set_surface_backing(surface_id, object_id, logical, backing_size);
            if let Some(surface) = self.iokit.surfaces().get(&surface_id)
                && let Ok(mut view) =
                    crate::sharedmem::MappedSection::open_read_write(object_id, backing_size as usize)
            {
                let off = surface.metadata_offset() as usize;
                let bytes = surface.metadata_bytes();
                if off + bytes.len() <= view.len() {
                    view.as_slice_mut()[off..off + bytes.len()].copy_from_slice(&bytes);
                }
            }
        }
        let entries = self.iokit.take_surface_memory_entries();
        for entry in entries {
            let gid = crate::ports::iokit_gid(entry.port);
            let _ = self.register_memory_entry(
                gid,
                SharedMemoryEntry {
                    object_id: entry.object_id,
                    offset: entry.offset,
                    size: entry.size,
                    backing_size: entry.backing_size,
                    permission: entry.permission,
                },
            );
        }
        self.ensure_local_iogpu_backings();
    }

    /// Applies shared-memory writeback bytes to local exported regions.
    pub(crate) fn apply_shmem_writes(&mut self, writes: &[ShmemWrite]) {
        for write in writes {
            let Some(&(addr, size)) = self.shmem_exports.get(&write.gid) else {
                continue;
            };
            let len = usize::try_from(size)
                .unwrap_or(usize::MAX)
                .min(write.bytes.len());
            if len > 0 {
                let _ = self.memory.write_bytes(addr, &write.bytes[..len]);
            }
        }
    }

    /// Snapshots a mapped shared-memory range before it is unmapped and
    /// queues the non-empty bytes for writeback to the owning worker.
    pub(crate) fn capture_shmem_mapping(&mut self, addr: u64, size: usize) {
        let req_end = addr.saturating_add(size as u64);
        let mut captured = Vec::new();
        self.shmem_mappings.retain(|&(gid, map_addr, map_size)| {
            let map_end = map_addr.saturating_add(map_size);
            let overlaps = map_addr < req_end && addr < map_end;
            if !overlaps {
                return true;
            }
            let len = usize::try_from(map_size).unwrap_or(0);
            if let Some(bytes) = self.memory.read_bytes(map_addr, len) {
                let used = bytes
                    .iter()
                    .rposition(|&b| b != 0)
                    .map(|pos| pos + 1)
                    .unwrap_or(0);
                if used > 0 {
                    captured.push(ShmemWrite {
                        gid,
                        bytes: bytes[..used].to_vec(),
                    });
                }
            }
            false
        });
        self.shmem_pending_writes.extend(captured);
    }

    /// Takes captured shared-memory bytes to attach to the next outgoing
    /// message.
    pub(crate) fn collect_shmem_writes(&mut self) -> Vec<ShmemWrite> {
        std::mem::take(&mut self.shmem_pending_writes)
    }

    /// Materializes one cross-process message into the local port namespace.
    fn deliver_incoming_message(&mut self, mut message: IncomingMessage) {
        let shmem_writes = std::mem::take(&mut message.shmem_writes);
        self.apply_shmem_writes(&shmem_writes);
        let object_id = match self.ports.ensure_object_for_gid(message.dest_gid) {
            Some(id) => id,
            None => return,
        };
        let dest_name = self
            .ports
            .receive_name_for_gid(message.dest_gid)
            .unwrap_or(0);
        if message.bytes.len() < 24 {
            return;
        }
        let mut bytes = message.bytes;
        let metadata = MessageMetadata {
            audit_token: message.source_audit_token,
            security_token: message.source_security_token,
            reply: message
                .reply_gid
                .map(|gid| (OolPortRef::Gid(gid), message.reply_disposition)),
            voucher: message.voucher_gid.map(OolPortRef::Gid),
            descriptors: message
                .descriptors
                .iter()
                .map(|d| QueuedDescriptor {
                    offset: d.offset,
                    descriptor_offset: if d.kind == MACH_MSG_DESC_GUARDED_PORT {
                        d.offset.saturating_sub(12)
                    } else {
                        d.offset
                    },
                    target: match d.gid {
                        BRIDGE_GID_NULL => OolPortRef::Null,
                        BRIDGE_GID_DEAD => OolPortRef::Dead,
                        gid => OolPortRef::Gid(gid),
                    },
                    disposition: d.disposition,
                    kind: d.kind,
                })
                .collect(),
            ool_memory: message.ool_memory,
            ool_ports: message
                .ool_ports
                .into_iter()
                .map(|mut arr| {
                    // Peers identify ports by gid; never honor a sender's
                    // local object id in the receiver's namespace.
                    for entry in &mut arr.entries {
                        if let OolPortRef::Local(_) = entry {
                            *entry = OolPortRef::Dead;
                        }
                    }
                    arr
                })
                .collect(),
        };
        let voucher_bits = message.header_bits & MACH_MSGH_BITS_VOUCHER_MASK;
        let bits = if message.voucher_gid.is_some() {
            message.header_bits
        } else {
            message.header_bits & !voucher_bits
        };
        // Store the message in sender-oriented form; receive_message swaps
        // msgh_remote_port/msgh_local_port and dispositions on copyout, and
        // materializes reply/descriptor rights and OOL payloads then.
        bytes[0..4].copy_from_slice(&bits.to_le_bytes());
        let msg_len = bytes.len() as u32;
        bytes[4..8].copy_from_slice(&msg_len.to_le_bytes());
        let remote_field = if dest_name != 0 { dest_name } else { 0 };
        bytes[8..12].copy_from_slice(&remote_field.to_le_bytes());
        bytes[16..20].copy_from_slice(&0u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&message.header_id.to_le_bytes());
        let _ = self
            .ports
            .enqueue_object_message_with_metadata(object_id, bytes, metadata);
    }
}

/// Look up the sender-side gid for a local port name, validating the right
/// required to transfer it with `disposition`.
pub fn validate_local_transfer(ports: &PortTable, name: u32, disposition: u32) -> Result<u64, u64> {
    ports.validate_transfer(name, disposition)
}
