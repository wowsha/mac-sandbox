//! Synthetic WindowServer/desktop-side service identities.
//!
//! WindowServer and QuartzCore query a few desktop services that are normally
//! provided by launchd-spawned daemons: display timing
//! (`com.apple.timesync.expositor`), HID preferences
//! (`com.apple.hidpreferenceshelper`), telemetry/system status
//! (`com.apple.analyticsd`, `com.apple.systemstatus`) and process management
//! (`com.apple.runningboard`). In the standalone/probe environment no real
//! helper binaries run, so bootstrap lookups for these names resolve to
//! broker-hosted synthetic endpoints that accept connection check-ins and
//! return schema-shaped default replies instead of leaving WindowServer blocked
//! on an unknown service.
//!
//! `com.apple.iohideventsystem` and `com.apple.backboard.hid-services.xpc`
//! are normally provided by WindowServer itself. In standalone probes that
//! listener is not registered before WindowServer looks it up, so these names
//! also fall back to reserved synthetic endpoints; a real checked-in provider
//! still takes precedence in the broker.
//!
//! These are compatibility stubs, not real service implementations.

/// Synthetic display timing / vsync conduit.
pub const TIMESYNC_SERVICE_NAME: &str = "com.apple.timesync.expositor";
/// Synthetic HID preference helper.
pub const HIDPREFS_SERVICE_NAME: &str = "com.apple.hidpreferenceshelper";
/// Synthetic HID event system service.
pub const IOHID_EVENTS_SERVICE_NAME: &str = "com.apple.iohideventsystem";
/// Synthetic BackBoard HID services XPC endpoint.
pub const BACKBOARD_HID_SERVICE_NAME: &str = "com.apple.backboard.hid-services.xpc";
/// Optional analytics telemetry daemon.
pub const ANALYTICS_SERVICE_NAME: &str = "com.apple.analyticsd";
/// Optional system-status reporting daemon.
pub const SYSTEMSTATUS_SERVICE_NAME: &str = "com.apple.systemstatus";
/// Optional process-management daemon queried during WindowServer startup.
pub const RUNNINGBOARD_SERVICE_NAME: &str = "com.apple.runningboard";

/// Launchd `BSServiceDomains` domain name for BackBoard HID services.
pub const BKSHIDSERVICES_DOMAIN_NAME: &str = "BKSHIDServices";
/// BSService advertised as `com.apple.windowserver.remote-view-events` in the
/// `BKSHIDServices` domain.
pub const WINDOWSERVER_REMOTE_VIEW_EVENTS_SERVICE_NAME: &str =
    "com.apple.windowserver.remote-view-events";
/// Services declared by WindowServer under the `BKSHIDServices` domain.
pub const BKSHIDSERVICES_SERVICES: &[&str] = &[
    "BKTouchStream",
    "BKHIDEventDeliveryManager",
    "BKHIDEventDeliveryObserver",
    "BKTouchDeliveryObservation",
    "BKTouchEvents",
    WINDOWSERVER_REMOTE_VIEW_EVENTS_SERVICE_NAME,
];

/// One BackBoardServices/XPC service domain declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BsserviceDomain {
    /// Domain name from the `BSServiceDomains` dictionary.
    pub name: &'static str,
    /// Mach service name clients look up for the domain endpoint.
    pub mach_name: &'static str,
    /// Service names multiplexed over the domain's Mach service.
    pub services: &'static [&'static str],
}

/// BackBoard HID services domain advertised by WindowServer.
pub const BKSHIDSERVICES_DOMAIN: BsserviceDomain = BsserviceDomain {
    name: BKSHIDSERVICES_DOMAIN_NAME,
    mach_name: BACKBOARD_HID_SERVICE_NAME,
    services: BKSHIDSERVICES_SERVICES,
};

/// All BSService domains known to the synthetic WindowServer environment.
pub const BSSERVICE_DOMAINS: &[BsserviceDomain] = &[BKSHIDSERVICES_DOMAIN];

/// Finds a BSService domain by its declaration name (for example
/// `BKSHIDServices`).
pub fn bsservice_domain_by_name(name: &str) -> Option<&'static BsserviceDomain> {
    BSSERVICE_DOMAINS.iter().find(|domain| domain.name == name)
}

/// Finds a BSService domain by its Mach bootstrap lookup name.
pub fn bsservice_domain_for_mach_name(mach_name: &str) -> Option<&'static BsserviceDomain> {
    BSSERVICE_DOMAINS
        .iter()
        .find(|domain| domain.mach_name == mach_name)
}

/// Finds the BSService domain that advertises a service name.
pub fn bsservice_domain_for_service_name(service_name: &str) -> Option<&'static BsserviceDomain> {
    BSSERVICE_DOMAINS
        .iter()
        .find(|domain| domain.services.contains(&service_name))
}

/// True when `name` is a BSService domain Mach name.
pub fn is_bsservice_mach_name(name: &str) -> bool {
    bsservice_domain_for_mach_name(name).is_some()
}

/// True when `name` is one of the advertised BSService service names.
pub fn is_bsservice_service_name(name: &str) -> bool {
    bsservice_domain_for_service_name(name).is_some()
}

/// Reserved nodes for the synthetic WindowServer helper endpoints.
pub const TIMESYNC_SYNTHETIC_NODE: u32 = 0xFFFF_FFF7;
pub const HIDPREFS_SYNTHETIC_NODE: u32 = 0xFFFF_FFF6;
pub const IOHID_EVENTS_SYNTHETIC_NODE: u32 = 0xFFFF_FFF5;
pub const BACKBOARD_HID_SYNTHETIC_NODE: u32 = 0xFFFF_FFF4;
pub const ANALYTICS_SYNTHETIC_NODE: u32 = 0xFFFF_FFF3;
pub const SYSTEMSTATUS_SYNTHETIC_NODE: u32 = 0xFFFF_FFF2;
pub const RUNNINGBOARD_SYNTHETIC_NODE: u32 = 0xFFFF_FFF1;

/// Global port ids handed out by bootstrap lookup for each helper.
pub const TIMESYNC_SYNTHETIC_GID: u64 = ((TIMESYNC_SYNTHETIC_NODE as u64) << 32) | 1;
pub const HIDPREFS_SYNTHETIC_GID: u64 = ((HIDPREFS_SYNTHETIC_NODE as u64) << 32) | 1;
pub const IOHID_EVENTS_SYNTHETIC_GID: u64 = ((IOHID_EVENTS_SYNTHETIC_NODE as u64) << 32) | 1;
pub const BACKBOARD_HID_SYNTHETIC_GID: u64 = ((BACKBOARD_HID_SYNTHETIC_NODE as u64) << 32) | 1;
pub const ANALYTICS_SYNTHETIC_GID: u64 = ((ANALYTICS_SYNTHETIC_NODE as u64) << 32) | 1;
pub const SYSTEMSTATUS_SYNTHETIC_GID: u64 = ((SYSTEMSTATUS_SYNTHETIC_NODE as u64) << 32) | 1;
pub const RUNNINGBOARD_SYNTHETIC_GID: u64 = ((RUNNINGBOARD_SYNTHETIC_NODE as u64) << 32) | 1;

/// All bootstrap names served by the synthetic WindowServer helper group.
///
/// `com.apple.iohideventsystem` and `com.apple.backboard.hid-services.xpc`
/// are MachServices provided by the in-sandbox WindowServer itself (they are
/// listed in its LaunchDaemon plist), so they must resolve through the real
/// guest check-in rather than a synthetic endpoint.
pub const WINDOW_SERVICE_NAMES: &[&str] = &[
    TIMESYNC_SERVICE_NAME,
    HIDPREFS_SERVICE_NAME,
    IOHID_EVENTS_SERVICE_NAME,
    BACKBOARD_HID_SERVICE_NAME,
    ANALYTICS_SERVICE_NAME,
    SYSTEMSTATUS_SERVICE_NAME,
    RUNNINGBOARD_SERVICE_NAME,
];

/// Resolves a bootstrap name to its synthetic service global id.
pub fn service_gid_for_name(name: &str) -> Option<u64> {
    match name {
        TIMESYNC_SERVICE_NAME => Some(TIMESYNC_SYNTHETIC_GID),
        HIDPREFS_SERVICE_NAME => Some(HIDPREFS_SYNTHETIC_GID),
        IOHID_EVENTS_SERVICE_NAME => Some(IOHID_EVENTS_SYNTHETIC_GID),
        BACKBOARD_HID_SERVICE_NAME => Some(BACKBOARD_HID_SYNTHETIC_GID),
        ANALYTICS_SERVICE_NAME => Some(ANALYTICS_SYNTHETIC_GID),
        SYSTEMSTATUS_SERVICE_NAME => Some(SYSTEMSTATUS_SYNTHETIC_GID),
        RUNNINGBOARD_SERVICE_NAME => Some(RUNNINGBOARD_SYNTHETIC_GID),
        _ if is_bsservice_service_name(name) || is_bsservice_mach_name(name) => {
            Some(BACKBOARD_HID_SYNTHETIC_GID)
        }
        _ => None,
    }
}

/// True when a bootstrap lookup name belongs to the synthetic WindowServer
/// helper group.
pub fn is_window_service(name: &str) -> bool {
    service_gid_for_name(name).is_some()
}

/// Synthetic service node id for a global id (None for unrelated ports).
pub fn service_node_for_gid(gid: u64) -> Option<u32> {
    let node = (gid >> 32) as u32;
    is_window_service_node(node).then_some(node)
}

/// True when `node` is one of the reserved synthetic helper nodes.
pub fn is_window_service_node(node: u32) -> bool {
    matches!(
        node,
        TIMESYNC_SYNTHETIC_NODE
            | HIDPREFS_SYNTHETIC_NODE
            | IOHID_EVENTS_SYNTHETIC_NODE
            | BACKBOARD_HID_SYNTHETIC_NODE
            | ANALYTICS_SYNTHETIC_NODE
            | SYSTEMSTATUS_SYNTHETIC_NODE
            | RUNNINGBOARD_SYNTHETIC_NODE
    )
}

/// Human-readable service name for diagnostics/traces.
pub fn service_name_for_node(node: u32) -> Option<&'static str> {
    match node {
        TIMESYNC_SYNTHETIC_NODE => Some(TIMESYNC_SERVICE_NAME),
        HIDPREFS_SYNTHETIC_NODE => Some(HIDPREFS_SERVICE_NAME),
        IOHID_EVENTS_SYNTHETIC_NODE => Some(IOHID_EVENTS_SERVICE_NAME),
        BACKBOARD_HID_SYNTHETIC_NODE => Some(BACKBOARD_HID_SERVICE_NAME),
        ANALYTICS_SYNTHETIC_NODE => Some(ANALYTICS_SERVICE_NAME),
        SYSTEMSTATUS_SYNTHETIC_NODE => Some(SYSTEMSTATUS_SERVICE_NAME),
        RUNNINGBOARD_SYNTHETIC_NODE => Some(RUNNINGBOARD_SERVICE_NAME),
        _ => None,
    }
}

/// Observed non-CPX BSService/BackBoard peer request `msgh_id`.
pub const BSXPC_PEER_REQUEST_MSGH_ID: i32 = 0x0001_1170;

/// A non-CPX BSService/BackBoard peer message: a complex Mach message with
/// out-of-line payload descriptors and no CPX@ inline dictionary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BsxpcPeerMessage {
    pub msgh_id: i32,
    /// True when the sender supplied a live local reply port and local
    /// disposition. One-way peer messages are accepted without a reply.
    pub reply_expected: bool,
    /// True when an out-of-line memory descriptor with non-zero size is
    /// present (for example the bplist00 peer payload observed on HID).
    pub has_ool_payload: bool,
}

/// Classification of a Mach request arriving at a synthetic WindowServer
/// helper endpoint.
#[derive(Debug, Clone, PartialEq)]
pub enum WindowServiceMessage {
    /// Modern CPX@ XPC dictionary payload.
    Cpx(crate::xpc_wire::XpcValue),
    /// Non-CPX BSService/BackBoard peer message.
    BsxpcPeer(BsxpcPeerMessage),
    /// Legacy MIG or otherwise unrecognized request.
    Legacy,
}

#[derive(Debug, Clone, Copy)]
struct PeerMessageHeader {
    bits: u32,
    local: u32,
    msgh_id: i32,
}

fn parse_peer_message_header(bytes: &[u8]) -> Option<PeerMessageHeader> {
    if bytes.len() < 24 {
        return None;
    }
    Some(PeerMessageHeader {
        bits: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
        local: u32::from_le_bytes(bytes[12..16].try_into().ok()?),
        msgh_id: i32::from_le_bytes(bytes[20..24].try_into().ok()?),
    })
}

/// Classifies a request as CPX@ XPC, non-CPX BSXPC peer, or legacy/unknown.
///
/// BSXPC peer messages are identified by the observed `0x11170` id, or by a
/// complex message above the legacy MIG id range carrying out-of-line memory
/// and a non-CPX@ inline payload.
pub fn classify_window_service_message(bytes: &[u8]) -> WindowServiceMessage {
    if let Some(request) = decode_xpc_request(bytes) {
        return WindowServiceMessage::Cpx(request);
    }
    if let Some(peer) = classify_bsxpc_peer_message(bytes) {
        return WindowServiceMessage::BsxpcPeer(peer);
    }
    WindowServiceMessage::Legacy
}

/// Returns peer-message metadata when `bytes` is a non-CPX BSXPC message.
pub fn classify_bsxpc_peer_message(bytes: &[u8]) -> Option<BsxpcPeerMessage> {
    let header = parse_peer_message_header(bytes)?;
    if header.bits & crate::abi::MACH_MSGH_BITS_COMPLEX == 0 {
        return None;
    }
    let layout = crate::xpc_wire::inspect_message_layout(bytes, true).ok()?;
    if layout.has_cpx_magic {
        return None;
    }
    let known_peer_id = header.msgh_id == BSXPC_PEER_REQUEST_MSGH_ID;
    let peer_shape = header.msgh_id > 0xffff
        && layout.ool_memory_descriptors > 0
        && layout.ool_memory_bytes > 0;
    if !known_peer_id && !peer_shape {
        return None;
    }
    let local_disp = header.bits & crate::abi::MACH_MSGH_BITS_LOCAL_MASK;
    let reply_expected = header.local != 0
        && header.local != crate::abi::MACH_PORT_DEAD
        && local_disp != 0;
    Some(BsxpcPeerMessage {
        msgh_id: header.msgh_id,
        reply_expected,
        has_ool_payload: layout.ool_memory_bytes > 0,
    })
}

fn decode_xpc_request(bytes: &[u8]) -> Option<crate::xpc_wire::XpcValue> {
    if bytes.len() < 24 {
        return None;
    }
    let bits = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    let is_complex = bits & 0x8000_0000 != 0;
    let (body, ports) = crate::xpc_wire::locate_message_body(bytes, is_complex).ok()?;
    crate::xpc_wire::decode_message_body_with_ports(body, &ports).ok()
}

fn minimal_bsxpc_peer_reply() -> WindowServiceXpcReply {
    // No exact BSXPC reply body fields are modeled. Acknowledge with the
    // minimal valid XPC reply dictionary envelope instead of a MIG-shifted
    // simple reply.
    match crate::xpc_wire::build_reply_message(&crate::xpc_wire::XpcValue::dictionary()) {
        Ok(reply) => WindowServiceXpcReply::Reply(reply),
        Err(_) => WindowServiceXpcReply::Unsupported,
    }
}

/// Builds a safe default XPC dictionary reply for a peer message sent to a
/// synthetic WindowServer helper. Returns `None` when the bytes are not a
/// decodable XPC payload (for example a legacy MIG request).
pub fn default_xpc_reply(bytes: &[u8]) -> Option<Vec<u8>> {
    let _decoded = decode_xpc_request(bytes)?;
    let mut reply = crate::xpc_wire::XpcValue::dictionary();
    reply.insert("status", crate::xpc_wire::XpcValue::Int64(0));
    crate::xpc_wire::build_reply_message(&reply).ok()
}

/// Builds a service-appropriately shaped safe XPC reply for the synthetic
/// WindowServer helpers. This is still a stub: it acknowledges requests with
/// schema-compatible empty/default values so WindowServer's preference,
/// display-timing and HID probes can continue instead of blocking on missing
/// launchd-provided helpers.
pub fn service_xpc_reply(service_node: u32, bytes: &[u8]) -> Option<Vec<u8>> {
    service_xpc_reply_for_pid(service_node, 1, bytes)
}

/// Outcome of resolving a synthetic WindowServer-helper XPC request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowServiceXpcReply {
    /// Complete XPC reply Mach message to enqueue on the request's reply port.
    Reply(Vec<u8>),
    /// One-way (`async_*`) request that must be accepted without a reply.
    NoReply,
    /// Unrecognized or malformed request; the caller may apply its legacy
    /// conservative fallback.
    Unsupported,
}

pub fn service_xpc_reply_for_pid(
    service_node: u32,
    pid: i32,
    bytes: &[u8],
) -> Option<Vec<u8>> {
    match service_xpc_reply_action_for_pid(service_node, pid, bytes) {
        WindowServiceXpcReply::Reply(reply) => Some(reply),
        WindowServiceXpcReply::NoReply | WindowServiceXpcReply::Unsupported => None,
    }
}

/// Resolves the reply action for a synthetic WindowServer-helper XPC request.
pub fn service_xpc_reply_action_for_pid(
    service_node: u32,
    pid: i32,
    bytes: &[u8],
) -> WindowServiceXpcReply {
    let request = match classify_window_service_message(bytes) {
        WindowServiceMessage::Cpx(request) => request,
        WindowServiceMessage::BsxpcPeer(peer) => {
            if peer.reply_expected {
                return minimal_bsxpc_peer_reply();
            }
            return WindowServiceXpcReply::NoReply;
        }
        WindowServiceMessage::Legacy => return WindowServiceXpcReply::Unsupported,
    };
    let mut reply = crate::xpc_wire::XpcValue::dictionary();
    if service_node != RUNNINGBOARD_SYNTHETIC_NODE {
        reply.insert("status", crate::xpc_wire::XpcValue::Int64(0));
    }
    match service_node {
        RUNNINGBOARD_SYNTHETIC_NODE => {
            let selector = request
                .get("rbs_selector")
                .and_then(crate::xpc_wire::XpcValue::as_str)
                .unwrap_or("");
            if selector.starts_with("async_") {
                // RunningBoard async_* methods are one-way XPC sends: accept
                // the request without enqueueing any reply.
                return WindowServiceXpcReply::NoReply;
            }
            if selector.starts_with("void_") {
                // RunningBoard void_* methods are synchronous XPC calls whose
                // callers expect a reply but ignore its return value; they
                // only fail on an XPC error. Acknowledge with an empty
                // dictionary using the normal XPC reply envelope.
                return match crate::xpc_wire::build_reply_message(
                    &crate::xpc_wire::XpcValue::dictionary(),
                ) {
                    Ok(reply) => WindowServiceXpcReply::Reply(reply),
                    Err(_) => WindowServiceXpcReply::Unsupported,
                };
            }
            // RBSXPCMessage handshakeWithRequest: reply with an
            // RBSHandshakeResponse whose RBSProcessHandle has a non-nil
            // process identity (RunningBoardServices throws "No process
            // identity was resolved!" when the handle's identity is missing).
            if selector != "handshakeWithRequest:" {
                return WindowServiceXpcReply::Unsupported;
            }
            {
                let process_pid = u64::from(pid.max(0) as u32);
                let mut identity = crate::xpc_wire::XpcValue::dictionary();
                identity.insert(
                    "bsx_class",
                    crate::xpc_wire::XpcValue::String("RBSOpaqueProcessIdentity".to_string()),
                );
                identity.insert("_pid", crate::xpc_wire::XpcValue::Int64(process_pid as i64));
                identity.insert(
                    "_description",
                    crate::xpc_wire::XpcValue::String("WindowServer".to_string()),
                );
                let mut handle = crate::xpc_wire::XpcValue::dictionary();
                handle.insert(
                    "bsx_class",
                    crate::xpc_wire::XpcValue::String("RBSProcessHandle".to_string()),
                );
                handle.insert("_identity", identity);
                handle.insert("_pid", crate::xpc_wire::XpcValue::Uint64(process_pid));
                let mut encoded = crate::xpc_wire::XpcValue::dictionary();
                encoded.insert(
                    "bsx_class",
                    crate::xpc_wire::XpcValue::String("RBSHandshakeResponse".to_string()),
                );
                encoded.insert("_handle", handle);
                encoded.insert("success-keys", crate::xpc_wire::XpcValue::Array(Vec::new()));
                encoded.insert(
                    "success-values",
                    crate::xpc_wire::XpcValue::Array(Vec::new()),
                );
                encoded.insert("fail-keys", crate::xpc_wire::XpcValue::Array(Vec::new()));
                encoded.insert("fail-values", crate::xpc_wire::XpcValue::Array(Vec::new()));
                encoded.insert(
                    "_managedEndpointByLaunchIdentifier",
                    crate::xpc_wire::XpcValue::dictionary(),
                );
                reply.insert("return-value", encoded);
            }
        }
        TIMESYNC_SYNTHETIC_NODE => {
            // NSXPC invocation envelopes carry "f", "proxynum", "root" and
            // optionally "sequence". `getSyncEntityManagerWithReply:` is
            // configured as a proxy-object reply (NSXPCInterface
            // setInterface:...ofReply:YES), so a non-nil result must be a
            // live NSXPC endpoint/proxy reference (an out-of-line XPC object
            // referenced by a bplist17 `$class`/`$xpc` object), not a plain
            // dictionary or array. No synthetic endpoint exists, so reply with
            // a valid NSXPC bplist17 invocation whose single object argument is
            // nil: Foundation's NSXPCDecoder otherwise raises "encoded data has
            // been corrupted, there is no payload" and invalidates the
            // connection. Fabricating a non-nil placeholder would also fail
            // decoding or yield a dead proxy.
            for key in ["proxynum", "sequence"] {
                if let Some(value) = request.get(key) {
                    reply.insert(key, value.clone());
                }
            }
            reply.insert("f", crate::xpc_wire::XpcValue::Uint64(0));
            let signature = request
                .get("replysig")
                .and_then(crate::xpc_wire::XpcValue::as_str)
                .unwrap_or("v16@?0@\"<TSDSyncEntityManagerProtocol>\"8");
            reply.insert(
                "root",
                crate::xpc_wire::XpcValue::Data(nsxpc_nil_reply_root(signature)),
            );
        }
        HIDPREFS_SYNTHETIC_NODE => {
            // HIDPreferences requests carry {Type, Domain, Key, ...}; a missing
            // preference is represented by a null value and a success result.
            for key in ["Type", "Domain", "Key"] {
                if let Some(value) = request.get(key) {
                    reply.insert(key, value.clone());
                }
            }
            reply.insert("Value", crate::xpc_wire::XpcValue::Null);
            reply.insert("Result", crate::xpc_wire::XpcValue::Int64(0));
        }
        IOHID_EVENTS_SYNTHETIC_NODE | BACKBOARD_HID_SYNTHETIC_NODE => {
            reply.insert("result", crate::xpc_wire::XpcValue::Int64(0));
            reply.insert("events", crate::xpc_wire::XpcValue::Array(Vec::new()));
            reply.insert("services", crate::xpc_wire::XpcValue::Array(Vec::new()));
        }
        _ => {}
    }
    match crate::xpc_wire::build_reply_message(&reply) {
        Ok(reply) => WindowServiceXpcReply::Reply(reply),
        Err(_) => WindowServiceXpcReply::Unsupported,
    }
}

/// Encodes an NSXPC bplist17 reply invocation with a nil result object:
/// `[null, reply-signature, [null]]`.
fn nsxpc_nil_reply_root(signature: &str) -> Vec<u8> {
    fn push_int(out: &mut Vec<u8>, value: u64) {
        let len = if value < (1 << 8) {
            1
        } else if value < (1 << 16) {
            2
        } else if value < (1 << 32) {
            4
        } else {
            8
        };
        out.push(0x10 | len as u8);
        out.extend_from_slice(&value.to_le_bytes()[..len]);
    }
    fn push_ascii(out: &mut Vec<u8>, text: &str) {
        let len = text.len() + 1;
        if len < 0x0f {
            out.push(0x70 | len as u8);
        } else {
            out.push(0x7f);
            push_int(out, len as u64);
        }
        out.extend_from_slice(text.as_bytes());
        out.push(0);
    }
    fn begin_container(out: &mut Vec<u8>, marker: u8) -> usize {
        out.push(marker);
        let pos = out.len();
        out.extend_from_slice(&[0u8; 8]);
        pos
    }
    fn end_container(out: &mut [u8], pos: usize) {
        let end = (out.len() - 1) as u64;
        out[pos..pos + 8].copy_from_slice(&end.to_le_bytes());
    }

    let mut out = Vec::new();
    out.extend_from_slice(b"bplist17");
    let root = begin_container(&mut out, 0xa0);
    out.push(0xe0); // nil selector marks a reply invocation
    push_ascii(&mut out, signature);
    let args = begin_container(&mut out, 0xa0);
    out.push(0xe0); // nil returned object
    end_container(&mut out, args);
    end_container(&mut out, root);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xpc_wire::{self, XpcValue};

    #[test]
    fn window_service_names_map_to_distinct_synthetic_nodes_and_gids() {
        let mut nodes = std::collections::BTreeSet::new();
        for name in WINDOW_SERVICE_NAMES {
            let gid = service_gid_for_name(name).expect("mapped");
            let node = service_node_for_gid(gid).expect("node");
            assert!(nodes.insert(node), "duplicate synthetic node for {name}");
            assert_eq!(service_name_for_node(node), Some(*name));
            assert!(is_window_service(name));
        }
        assert_eq!(service_gid_for_name("com.example.missing"), None);
        assert!(!is_window_service_node(0xFFFF_FFFE));
    }

    fn xpc_message(request: &XpcValue) -> Vec<u8> {
        let (payload, _) = xpc_wire::encode_message_body(request).expect("encode request");
        let mut message = vec![0u8; 24];
        message.extend_from_slice(&payload);
        message
    }

    fn decode_reply(reply: &[u8]) -> XpcValue {
        assert_eq!(
            i32::from_le_bytes(reply[20..24].try_into().unwrap()),
            xpc_wire::XPC_REPLY_MSGH_ID
        );
        let bits = u32::from_le_bytes(reply[0..4].try_into().unwrap());
        let complex = bits & 0x8000_0000 != 0;
        let (body, ports) = xpc_wire::locate_message_body(reply, complex).expect("body");
        xpc_wire::decode_message_body_with_ports(body, &ports).expect("decode reply")
    }

    #[test]
    fn default_xpc_reply_decodes_request_and_returns_safe_dictionary() {
        let request = XpcValue::dictionary();
        let message = xpc_message(&request);
        let reply = default_xpc_reply(&message).expect("reply");
        let value = decode_reply(&reply);
        assert_eq!(value.get("status").and_then(XpcValue::as_i64), Some(0));
        assert!(default_xpc_reply(&[0u8; 8]).is_none());
    }

    #[test]
    fn service_xpc_reply_shapes_timesync_hidprefs_and_hid_responses() {
        let mut timesync = XpcValue::dictionary();
        timesync.insert("f", XpcValue::Uint64(0x21));
        timesync.insert("proxynum", XpcValue::Uint64(7));
        let reply = service_xpc_reply(TIMESYNC_SYNTHETIC_NODE, &xpc_message(&timesync))
            .expect("timesync reply");
        let value = decode_reply(&reply);
        assert_eq!(value.get("f").and_then(XpcValue::as_u64), Some(0));
        assert_eq!(value.get("proxynum").and_then(XpcValue::as_u64), Some(7));
        let Some(XpcValue::Data(default_root)) = value.get("root") else {
            panic!("timesync reply root must be bplist17 data");
        };
        assert!(default_root.starts_with(b"bplist17"));
        assert!(
            default_root
                .windows(b"v16@?0@\"<TSDSyncEntityManagerProtocol>\"8\0".len())
                .any(|w| w == b"v16@?0@\"<TSDSyncEntityManagerProtocol>\"8\0"),
            "default reply signature must match the observed reply block type"
        );

        let mut hid = XpcValue::dictionary();
        hid.insert("Type", XpcValue::Uint64(6));
        hid.insert("Domain", XpcValue::String("com.apple.iohid".into()));
        hid.insert("Key", XpcValue::String("allocator".into()));
        let reply = service_xpc_reply(HIDPREFS_SYNTHETIC_NODE, &xpc_message(&hid))
            .expect("hidprefs reply");
        let value = decode_reply(&reply);
        assert_eq!(value.get("Value"), Some(&XpcValue::Null));
        assert_eq!(value.get("Result").and_then(XpcValue::as_i64), Some(0));
        assert_eq!(value.get("Key").and_then(XpcValue::as_str), Some("allocator"));

        let mut hid_event = XpcValue::dictionary();
        hid_event.insert("type", XpcValue::Uint64(1));
        let reply = service_xpc_reply(IOHID_EVENTS_SYNTHETIC_NODE, &xpc_message(&hid_event))
            .expect("hid events reply");
        let value = decode_reply(&reply);
        assert!(matches!(value.get("events"), Some(XpcValue::Array(items)) if items.is_empty()));
        assert!(matches!(value.get("services"), Some(XpcValue::Array(items)) if items.is_empty()));

        let reply = service_xpc_reply(BACKBOARD_HID_SYNTHETIC_NODE, &xpc_message(&hid_event))
            .expect("backboard reply");
        let value = decode_reply(&reply);
        assert_eq!(value.get("result").and_then(XpcValue::as_i64), Some(0));
        assert!(service_xpc_reply(TIMESYNC_SYNTHETIC_NODE, &[0u8; 4]).is_none());
    }

    #[test]
    fn service_xpc_reply_timesync_entity_manager_reply_is_schema_valid_nil() {
        let replysig = "v16@?0@\"<TSDSyncEntityManagerProtocol>\"8";
        let mut request = XpcValue::dictionary();
        request.insert("f", XpcValue::Uint64(0x21));
        request.insert("proxynum", XpcValue::Uint64(3));
        request.insert("replysig", XpcValue::String(replysig.to_string()));
        request.insert("sequence", XpcValue::Uint64(9));
        // Placeholder bplist17 invocation root: the timesync reply path uses
        // the correlation fields and replysig, not the request root bytes.
        request.insert("root", XpcValue::Data(b"bplist17".to_vec()));
        let reply = service_xpc_reply(TIMESYNC_SYNTHETIC_NODE, &xpc_message(&request))
            .expect("timesync reply");
        let value = decode_reply(&reply);
        assert_eq!(value.get("f").and_then(XpcValue::as_u64), Some(0));
        assert_eq!(value.get("proxynum").and_then(XpcValue::as_u64), Some(3));
        assert_eq!(value.get("sequence").and_then(XpcValue::as_u64), Some(9));

        let root = value
            .get("root")
            .and_then(XpcValue::as_data)
            .expect("timesync reply root data");
        assert_eq!(&root[..8], b"bplist17");
        assert_eq!(root[8], 0xa0, "root is an invocation array");
        let root_end = u64::from_le_bytes(root[9..17].try_into().unwrap());
        assert_eq!(root_end, (root.len() - 1) as u64);
        assert_eq!(root[17], 0xe0, "reply selector slot is nil");

        // Long ASCII signature: 0x7f, 0x11, length, bytes including NUL.
        assert_eq!(root[18], 0x7f);
        assert_eq!(root[19], 0x11);
        let sig_len = root[20] as usize;
        assert_eq!(sig_len, replysig.len() + 1);
        assert_eq!(&root[21..21 + sig_len], format!("{replysig}\0").as_bytes());

        let args = 21 + sig_len;
        assert_eq!(root[args], 0xa0, "arguments array marker");
        let args_end = u64::from_le_bytes(root[args + 1..args + 9].try_into().unwrap());
        assert_eq!(args_end, (root.len() - 1) as u64);
        assert_eq!(root[args + 9], 0xe0, "single returned object argument is nil");
        assert_eq!(args + 10, root.len());
    }

    #[test]
    fn service_xpc_reply_handles_runningboard_void_and_async_selectors() {
        let mut void_request = XpcValue::dictionary();
        void_request.insert(
            "rbs_selector",
            XpcValue::String(
                "void_subscribeToProcessStateChangesWithConfiguration:error:".into(),
            ),
        );
        let reply = service_xpc_reply_for_pid(
            RUNNINGBOARD_SYNTHETIC_NODE,
            1000,
            &xpc_message(&void_request),
        )
        .expect("void runningboard reply");
        let value = decode_reply(&reply);
        assert!(
            matches!(&value, XpcValue::Dictionary(entries) if entries.is_empty()),
            "void_ runningboard reply must be an empty dictionary, got {value:?}"
        );

        let mut async_request = XpcValue::dictionary();
        async_request.insert("rbs_selector", XpcValue::String("async_invalidate".into()));
        assert_eq!(
            service_xpc_reply_action_for_pid(
                RUNNINGBOARD_SYNTHETIC_NODE,
                1000,
                &xpc_message(&async_request),
            ),
            WindowServiceXpcReply::NoReply
        );
        assert!(
            service_xpc_reply_for_pid(
                RUNNINGBOARD_SYNTHETIC_NODE,
                1000,
                &xpc_message(&async_request),
            )
            .is_none()
        );

        let mut unknown_request = XpcValue::dictionary();
        unknown_request.insert("rbs_selector", XpcValue::String("unknown_selector".into()));
        assert_eq!(
            service_xpc_reply_action_for_pid(
                RUNNINGBOARD_SYNTHETIC_NODE,
                1000,
                &xpc_message(&unknown_request),
            ),
            WindowServiceXpcReply::Unsupported
        );
    }

    #[test]
    fn service_xpc_reply_returns_runningboard_handshake_identity() {
        let mut request = XpcValue::dictionary();
        request.insert("rbs_selector", XpcValue::String("handshakeWithRequest:".into()));
        let reply = service_xpc_reply_for_pid(
            RUNNINGBOARD_SYNTHETIC_NODE,
            1000,
            &xpc_message(&request),
        )
        .expect("runningboard reply");
        assert_eq!(reply.len(), 480, "handshake reply keeps 480-byte shape");
        let value = decode_reply(&reply);
        let response = value.get("return-value").expect("return-value");
        assert_eq!(
            response.get("bsx_class").and_then(XpcValue::as_str),
            Some("RBSHandshakeResponse")
        );
        let handle = response.get("_handle").expect("handle");
        assert_eq!(
            handle.get("bsx_class").and_then(XpcValue::as_str),
            Some("RBSProcessHandle")
        );
        assert_eq!(handle.get("_pid").and_then(XpcValue::as_u64), Some(1000));
        let identity = handle.get("_identity").expect("identity");
        assert_eq!(
            identity.get("bsx_class").and_then(XpcValue::as_str),
            Some("RBSOpaqueProcessIdentity")
        );
        assert_eq!(identity.get("_pid").and_then(XpcValue::as_i64), Some(1000));
        assert_eq!(
            identity.get("_description").and_then(XpcValue::as_str),
            Some("WindowServer")
        );
        for key in [
            "success-keys",
            "success-values",
            "fail-keys",
            "fail-values",
        ] {
            assert!(matches!(response.get(key), Some(XpcValue::Array(a)) if a.is_empty()));
        }
        assert!(matches!(
            response.get("_managedEndpointByLaunchIdentifier"),
            Some(XpcValue::Dictionary(d)) if d.is_empty()
        ));
    }

    #[test]
    fn bsservice_domain_table_routes_backboard_and_windowserver_services() {
        let domain = bsservice_domain_by_name(BKSHIDSERVICES_DOMAIN_NAME)
            .expect("BKSHIDServices domain");
        assert_eq!(domain.mach_name, BACKBOARD_HID_SERVICE_NAME);
        assert_eq!(domain.services, BKSHIDSERVICES_SERVICES);
        assert_eq!(domain.services.len(), 6);
        assert!(domain
            .services
            .contains(&WINDOWSERVER_REMOTE_VIEW_EVENTS_SERVICE_NAME));
        assert_eq!(
            bsservice_domain_for_mach_name(BACKBOARD_HID_SERVICE_NAME),
            Some(&BKSHIDSERVICES_DOMAIN)
        );
        assert!(is_bsservice_mach_name(BACKBOARD_HID_SERVICE_NAME));
        assert!(!is_bsservice_service_name(BACKBOARD_HID_SERVICE_NAME));
        for service in domain.services {
            let owner = bsservice_domain_for_service_name(service).expect("service domain");
            assert_eq!(owner.name, BKSHIDSERVICES_DOMAIN_NAME);
            assert!(is_bsservice_service_name(service));
            assert_eq!(
                service_gid_for_name(service),
                Some(BACKBOARD_HID_SYNTHETIC_GID),
                "service {service} routes to the BackBoard endpoint"
            );
            assert!(is_window_service(service));
        }
        assert_eq!(
            service_gid_for_name(BACKBOARD_HID_SERVICE_NAME),
            Some(BACKBOARD_HID_SYNTHETIC_GID)
        );
        assert_eq!(service_gid_for_name("com.example.missing"), None);
        assert!(bsservice_domain_by_name("com.example.missing").is_none());
    }

    fn push_bsxpc_port_descriptor(out: &mut Vec<u8>, name: u32, disposition: u32) {
        out.extend_from_slice(&name.to_le_bytes());
        out.extend_from_slice(&[0u8; 6]);
        out.push(disposition as u8);
        out.push(0); // MACH_MSG_DESC_PORT
    }

    fn push_bsxpc_ool_descriptor(out: &mut Vec<u8>, address: u64, size: u32) {
        out.extend_from_slice(&address.to_le_bytes());
        out.push(0); // deallocate
        out.push(1); // copy
        out.push(0); // disposition (unused for OOL memory)
        out.push(1); // MACH_MSG_DESC_OOL
        out.extend_from_slice(&size.to_le_bytes());
    }

    /// Synthetic non-CPX BSXPC peer fixture: complex descriptors (two port
    /// descriptors and two OOL memory descriptors, one non-empty) followed by
    /// a neutral 20-byte inline preamble. No Apple payload bytes are embedded.
    fn synthetic_bsxpc_message(reply_expected: bool, ool_size: u32) -> Vec<u8> {
        let mut descriptors = Vec::new();
        push_bsxpc_port_descriptor(
            &mut descriptors,
            0x203,
            crate::abi::MACH_MSG_TYPE_COPY_SEND,
        );
        push_bsxpc_ool_descriptor(&mut descriptors, 0x2000_0000, ool_size);
        push_bsxpc_ool_descriptor(&mut descriptors, 0, 0);
        push_bsxpc_port_descriptor(
            &mut descriptors,
            0x114f,
            crate::abi::MACH_MSG_TYPE_COPY_SEND,
        );
        let mut body = Vec::with_capacity(20);
        for value in [0u32, 1, 7, ool_size, 0] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        let total = 28 + descriptors.len() + body.len();
        let bits = crate::abi::MACH_MSGH_BITS_COMPLEX
            | crate::abi::MACH_MSG_TYPE_COPY_SEND
            | if reply_expected {
                crate::abi::MACH_MSG_TYPE_MAKE_SEND_ONCE << 8
            } else {
                0
            };
        let mut message = vec![0u8; 24];
        message[0..4].copy_from_slice(&bits.to_le_bytes());
        message[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        message[8..12].copy_from_slice(&0x1153u32.to_le_bytes());
        message[12..16].copy_from_slice(
            &(if reply_expected { 0x1023u32 } else { 0 }).to_le_bytes(),
        );
        message[20..24].copy_from_slice(&BSXPC_PEER_REQUEST_MSGH_ID.to_le_bytes());
        message.extend_from_slice(&4u32.to_le_bytes());
        message.extend_from_slice(&descriptors);
        message.extend_from_slice(&body);
        assert_eq!(message.len(), total);
        message
    }

    #[test]
    fn non_cpx_bsxpc_peer_messages_classify_and_ack_without_mig_shift() {
        let two_way = synthetic_bsxpc_message(true, 96);
        assert_eq!(
            classify_window_service_message(&two_way),
            WindowServiceMessage::BsxpcPeer(BsxpcPeerMessage {
                msgh_id: BSXPC_PEER_REQUEST_MSGH_ID,
                reply_expected: true,
                has_ool_payload: true,
            })
        );
        for node in [IOHID_EVENTS_SYNTHETIC_NODE, BACKBOARD_HID_SYNTHETIC_NODE] {
            let action = service_xpc_reply_action_for_pid(node, 1000, &two_way);
            let WindowServiceXpcReply::Reply(reply) = action else {
                panic!("two-way BSXPC request should receive a minimal reply");
            };
            assert_eq!(
                i32::from_le_bytes(reply[20..24].try_into().unwrap()),
                xpc_wire::XPC_REPLY_MSGH_ID,
                "peer reply must not be MIG-shifted"
            );
            let value = decode_reply(&reply);
            assert!(matches!(&value, XpcValue::Dictionary(entries) if entries.is_empty()));
        }

        let one_way = synthetic_bsxpc_message(false, 96);
        assert_eq!(
            classify_window_service_message(&one_way),
            WindowServiceMessage::BsxpcPeer(BsxpcPeerMessage {
                msgh_id: BSXPC_PEER_REQUEST_MSGH_ID,
                reply_expected: false,
                has_ool_payload: true,
            })
        );
        assert_eq!(
            service_xpc_reply_action_for_pid(IOHID_EVENTS_SYNTHETIC_NODE, 1000, &one_way),
            WindowServiceXpcReply::NoReply
        );
        assert!(service_xpc_reply_for_pid(IOHID_EVENTS_SYNTHETIC_NODE, 1000, &one_way).is_none());

        // The shape fallback also recognizes other non-CPX peer ids above the
        // legacy MIG range when OOL memory is present.
        let mut shaped = two_way.clone();
        shaped[20..24].copy_from_slice(&0x1_2345i32.to_le_bytes());
        assert!(matches!(
            classify_window_service_message(&shaped),
            WindowServiceMessage::BsxpcPeer(peer)
                if peer.msgh_id == 0x1_2345 && peer.reply_expected
        ));

        // CPX@ XPC requests still take the existing dictionary-reply path.
        let cpx = xpc_message(&XpcValue::dictionary());
        assert!(matches!(
            classify_window_service_message(&cpx),
            WindowServiceMessage::Cpx(_)
        ));

        // Unknown legacy MIG-shaped requests stay on the conservative path.
        let mut legacy = vec![0u8; 36];
        legacy[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        legacy[4..8].copy_from_slice(&36u32.to_le_bytes());
        legacy[8..12].copy_from_slice(&0x1153u32.to_le_bytes());
        legacy[20..24].copy_from_slice(&0x2d53i32.to_le_bytes());
        legacy[24..32].copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(
            classify_window_service_message(&legacy),
            WindowServiceMessage::Legacy
        );
        assert_eq!(
            service_xpc_reply_action_for_pid(IOHID_EVENTS_SYNTHETIC_NODE, 1000, &legacy),
            WindowServiceXpcReply::Unsupported
        );
    }
}
