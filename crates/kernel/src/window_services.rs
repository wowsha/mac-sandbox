//! Synthetic WindowServer/desktop-side service identities.
//!
//! WindowServer and QuartzCore enumerate a small set of Mach services that are
//! normally provided by launchd-spawned helpers: display timing
//! (`com.apple.timesync.expositor`), HID preferences
//! (`com.apple.hidpreferenceshelper`), the HID event system
//! (`com.apple.iohideventsystem`) and BackBoard's HID service endpoint. In the
//! standalone/probe environment no real helper binaries run, so bootstrap
//! lookups for these names resolve to broker-hosted synthetic endpoints that
//! accept connection check-ins and return safe default dictionaries instead of
//! leaving WindowServer blocked on an unknown service.
//!
//! These are compatibility stubs, not a real timing/HID implementation.

/// Synthetic display timing / vsync conduit.
pub const TIMESYNC_SERVICE_NAME: &str = "com.apple.timesync.expositor";
/// Synthetic HID preference helper.
pub const HIDPREFS_SERVICE_NAME: &str = "com.apple.hidpreferenceshelper";
/// Synthetic HID event system service.
pub const IOHID_EVENTS_SERVICE_NAME: &str = "com.apple.iohideventsystem";
/// Synthetic BackBoard HID services XPC endpoint.
pub const BACKBOARD_HID_SERVICE_NAME: &str = "com.apple.backboard.hid-services.xpc";

/// Reserved nodes for the synthetic WindowServer helper endpoints.
pub const TIMESYNC_SYNTHETIC_NODE: u32 = 0xFFFF_FFF7;
pub const HIDPREFS_SYNTHETIC_NODE: u32 = 0xFFFF_FFF6;
pub const IOHID_EVENTS_SYNTHETIC_NODE: u32 = 0xFFFF_FFF5;
pub const BACKBOARD_HID_SYNTHETIC_NODE: u32 = 0xFFFF_FFF4;

/// Global port ids handed out by bootstrap lookup for each helper.
pub const TIMESYNC_SYNTHETIC_GID: u64 = ((TIMESYNC_SYNTHETIC_NODE as u64) << 32) | 1;
pub const HIDPREFS_SYNTHETIC_GID: u64 = ((HIDPREFS_SYNTHETIC_NODE as u64) << 32) | 1;
pub const IOHID_EVENTS_SYNTHETIC_GID: u64 = ((IOHID_EVENTS_SYNTHETIC_NODE as u64) << 32) | 1;
pub const BACKBOARD_HID_SYNTHETIC_GID: u64 = ((BACKBOARD_HID_SYNTHETIC_NODE as u64) << 32) | 1;

/// All bootstrap names served by the synthetic WindowServer helper group.
pub const WINDOW_SERVICE_NAMES: &[&str] = &[
    TIMESYNC_SERVICE_NAME,
    HIDPREFS_SERVICE_NAME,
    IOHID_EVENTS_SERVICE_NAME,
    BACKBOARD_HID_SERVICE_NAME,
];

/// Resolves a bootstrap name to its synthetic service global id.
pub fn service_gid_for_name(name: &str) -> Option<u64> {
    match name {
        TIMESYNC_SERVICE_NAME => Some(TIMESYNC_SYNTHETIC_GID),
        HIDPREFS_SERVICE_NAME => Some(HIDPREFS_SYNTHETIC_GID),
        IOHID_EVENTS_SERVICE_NAME => Some(IOHID_EVENTS_SYNTHETIC_GID),
        BACKBOARD_HID_SERVICE_NAME => Some(BACKBOARD_HID_SYNTHETIC_GID),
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
    )
}

/// Human-readable service name for diagnostics/traces.
pub fn service_name_for_node(node: u32) -> Option<&'static str> {
    match node {
        TIMESYNC_SYNTHETIC_NODE => Some(TIMESYNC_SERVICE_NAME),
        HIDPREFS_SYNTHETIC_NODE => Some(HIDPREFS_SERVICE_NAME),
        IOHID_EVENTS_SYNTHETIC_NODE => Some(IOHID_EVENTS_SERVICE_NAME),
        BACKBOARD_HID_SYNTHETIC_NODE => Some(BACKBOARD_HID_SERVICE_NAME),
        _ => None,
    }
}

/// Builds a safe default XPC dictionary reply for a peer message sent to a
/// synthetic WindowServer helper. Returns `None` when the bytes are not a
/// decodable XPC payload (for example a legacy MIG request).
pub fn default_xpc_reply(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < 24 {
        return None;
    }
    let bits = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    let is_complex = bits & 0x8000_0000 != 0;
    let (body, ports) = crate::xpc_wire::locate_message_body(bytes, is_complex).ok()?;
    let _decoded =
        crate::xpc_wire::decode_message_body_with_ports(body, &ports).ok()?;
    let mut reply = crate::xpc_wire::XpcValue::dictionary();
    reply.insert("status", crate::xpc_wire::XpcValue::Int64(0));
    crate::xpc_wire::build_reply_message(&reply).ok()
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

    #[test]
    fn default_xpc_reply_decodes_request_and_returns_safe_dictionary() {
        let request = XpcValue::dictionary();
        let (payload, _) = xpc_wire::encode_message_body(&request).expect("encode request");
        let mut message = vec![0u8; 24];
        message.extend_from_slice(&payload);
        let reply = default_xpc_reply(&message).expect("reply");
        assert_eq!(
            i32::from_le_bytes(reply[20..24].try_into().unwrap()),
            xpc_wire::XPC_REPLY_MSGH_ID
        );
        let bits = u32::from_le_bytes(reply[0..4].try_into().unwrap());
        let complex = bits & 0x8000_0000 != 0;
        let (body, ports) = xpc_wire::locate_message_body(&reply, complex).expect("body");
        let value =
            xpc_wire::decode_message_body_with_ports(body, &ports).expect("decode reply");
        assert_eq!(value.get("status").and_then(XpcValue::as_i64), Some(0));
        assert!(default_xpc_reply(&[0u8; 8]).is_none());
    }
}
