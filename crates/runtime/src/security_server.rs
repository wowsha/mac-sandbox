//! Broker-hosted synthetic SecurityServer/securityd compatibility service.
//!
//! macOS Security.framework clients resolve `com.apple.SecurityServer` (and a
//! few keychain helper services) on the bootstrap port. This module provides
//! safe synthetic status/compatibility replies without implementing real
//! keychain storage or authorization policy. Unknown requests are answered
//! with a safe failure/empty reply instead of blocking the caller.

use std::collections::BTreeMap;

use macsandbox_kernel::mach_bridge::{SecurityServiceRpcRequest, SecurityServiceRpcResponse};
use macsandbox_kernel::xpc_wire::{self, XpcValue};

/// Broker-hosted synthetic SecurityServer state.
#[derive(Debug, Clone, Default)]
pub struct SecurityService {
    nodes: BTreeMap<u32, u64>,
    requests: u64,
    unknown_requests: u64,
    xpc_requests: u64,
    mig_requests: u64,
}

impl SecurityService {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn tracked_nodes(&self) -> usize {
        self.nodes.len()
    }

    pub fn request_count_for_node(&self, node: u32) -> u64 {
        self.nodes.get(&node).copied().unwrap_or(0)
    }

    pub fn request_count(&self) -> u64 {
        self.requests
    }

    pub fn unknown_request_count(&self) -> u64 {
        self.unknown_requests
    }

    pub fn xpc_request_count(&self) -> u64 {
        self.xpc_requests
    }

    pub fn mig_request_count(&self) -> u64 {
        self.mig_requests
    }

    pub fn release_node(&mut self, node: u32) {
        self.nodes.remove(&node);
    }

    pub fn handle_rpc(
        &mut self,
        request: SecurityServiceRpcRequest,
    ) -> Option<SecurityServiceRpcResponse> {
        self.nodes
            .entry(request.node)
            .and_modify(|count| *count = count.saturating_add(1))
            .or_insert(1);
        self.requests = self.requests.saturating_add(1);
        if std::env::var_os("MACSANDBOX_TRACE_SYNTHETIC").is_some() {
            let n = request.bytes.len().min(256);
            let hex: String = request.bytes[..n]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            eprintln!(
                "[security] node={} pid={} uid={} id={:#x} size={} bytes={hex}",
                request.node,
                request.pid,
                request.uid,
                request.header_id,
                request.bytes.len()
            );
        }
        // XPC dictionary traffic (if a client chooses the XPC transport):
        // return a safe empty dictionary rather than blocking or claiming
        // success for a real keychain/authorization operation.
        if let Some(reply) = self.try_xpc_reply(&request) {
            self.xpc_requests = self.xpc_requests.saturating_add(1);
            return Some(SecurityServiceRpcResponse {
                reply: Some(reply),
                status: 0,
            });
        }
        // SecurityServer MIG traffic: answer with a generic MIG failure
        // status (KERN_FAILURE) and the standard reply id so callers fail
        // fast instead of hanging on an unanswerable request.
        self.mig_requests = self.mig_requests.saturating_add(1);
        self.unknown_requests = self.unknown_requests.saturating_add(1);
        let status = macsandbox_kernel::abi::KERN_FAILURE as u32;
        let reply = macsandbox_kernel::notify::build_simple_reply(
            request.header_id,
            &status.to_le_bytes(),
        );
        Some(SecurityServiceRpcResponse {
            reply: Some(reply),
            status: 0,
        })
    }

    fn try_xpc_reply(&self, request: &SecurityServiceRpcRequest) -> Option<Vec<u8>> {
        if request.bytes.len() < 24 {
            return None;
        }
        let bits = u32::from_le_bytes(request.bytes[0..4].try_into().ok()?);
        let is_complex = bits & 0x8000_0000 != 0;
        let (body, ports) = xpc_wire::locate_message_body(&request.bytes, is_complex).ok()?;
        let decoded = xpc_wire::decode_message_body_with_ports(body, &ports).ok()?;
        let _ = decoded;
        let mut reply = XpcValue::dictionary();
        reply.insert("status", XpcValue::Int64(0));
        reply.insert("authorized", XpcValue::Bool(false));
        reply.insert("allowed", XpcValue::Bool(false));
        xpc_wire::build_reply_message(&reply).ok()
    }
}
