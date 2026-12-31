//! Synthetic bootstrap XPC pipe service stack.
//!
//! Modern libxpc sends `CPX@` XPC dictionaries directly to the bootstrap port
//! after resolving it through the direct-MIG bootstrap lookup (439).  This
//! module decodes those dictionaries, answers check-in/check-out and service
//! look-up routines, and keeps service registrations in the shared Mach
//! broker bootstrap registry so other workers can look them up.
//!
//! The routines handled here mirror the modern libxpc bootstrap pipe:
//!
//! * `0x64` (`launch_msg("CheckIn")`): acknowledges job check-in with a
//!   `{"response": {...}}` dictionary.
//! * `0xcb` (`bootstrap_create_service` style request, plus the newer
//!   `bootstrap_parent` shape carrying a `"port"` descriptor): creates and
//!   checks in a fresh service, returning `{"port": <mach receive right>,
//!   "instance": <uuid>}`, or answers a parent lookup with
//!   `{"parent": <mach send right>}`.
//! * `0xcc` (`bootstrap_register2`): registers a caller-provided service port
//!   under `"name"`, replying with an empty dictionary or
//!   `{"error": <bootstrap_status>}`.
//! * `0xce` (`bootstrap_check_in3`): allocates a receive right in the caller's
//!   namespace, registers `name -> gid` in the broker, and returns
//!   `{"port": <mach receive right>, "instance": <uuid>}`.
//! * `0xcf` / `0xd1` (`bootstrap_look_up3` / per-user look-up): looks up the
//!   service in the broker and returns `{"port": <mach send right>}`.
//!
//! Unknown XPC bootstrap routines are left to the caller's existing fallback
//! so launchd control-plane work (`0x320`/`0x324`/...) is not pre-empted.

use crate::abi::*;
use crate::bootstrap::{
    BOOTSTRAP_BAD_SERVICE, BOOTSTRAP_NO_MEMORY, BOOTSTRAP_NOT_SUPPORTED, BOOTSTRAP_SUCCESS,
    BootstrapScope,
};
use crate::mach_bridge::{BootstrapOp, BootstrapRequest};
use crate::xpc_wire::{
    self, XPC_ROUTINE_BOOTSTRAP_CHECKIN, XPC_ROUTINE_BOOTSTRAP_CREATE_SERVICE,
    XPC_ROUTINE_BOOTSTRAP_LOOKUP, XPC_ROUTINE_BOOTSTRAP_LOOKUP_PER_USER,
    XPC_ROUTINE_BOOTSTRAP_REGISTER2, XPC_ROUTINE_DOMAIN_LOOKUP_FDS, XPC_ROUTINE_EVENT_STREAM,
    XPC_ROUTINE_EVENT_STREAM_SUBSCRIBE, XPC_ROUTINE_LAUNCH_MSG_CHECKIN,
    XPC_ROUTINE_VPROCMGR_DETACH, XpcValue,
};

fn deterministic_uuid(seed: &[u8]) -> [u8; 16] {
    // Two independent FNV-1a 64-bit lanes give a stable non-zero UUID without
    // needing a random source in the kernel.
    let mut a: u64 = 0xcbf2_9ce4_8422_2325;
    let mut b: u64 = 0x8422_2325_cbf2_9ce4;
    for (index, byte) in seed.iter().enumerate() {
        a ^= u64::from(*byte);
        a = a.wrapping_mul(0x0000_0100_0000_01b3);
        b ^= u64::from(*byte).wrapping_add(index as u64);
        b = b.wrapping_mul(0x0000_0100_0000_01b3) ^ (b >> 29);
    }
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&a.to_le_bytes());
    out[8..].copy_from_slice(&b.to_le_bytes());
    out[6] = (out[6] & 0x0f) | 0x40;
    out[8] = (out[8] & 0x3f) | 0x80;
    out
}

fn request_name(request: &XpcValue) -> Option<String> {
    let name = request.get("name")?.as_str()?;
    if name.is_empty() || name.len() >= crate::bootstrap::BOOTSTRAP_MAX_NAME_LEN {
        return None;
    }
    if name.as_bytes().contains(&0) {
        return None;
    }
    Some(name.to_string())
}

fn request_scope_uid(kernel: &crate::Kernel, request: &XpcValue) -> u32 {
    if let Some(uid) = request.get("uid").and_then(|v| v.as_u64()) {
        return uid as u32;
    }
    if request.get("type").and_then(|v| v.as_u64()) == Some(2)
        && let Some(uid) = request.get("handle").and_then(|v| v.as_u64())
    {
        return uid as u32;
    }
    kernel.bootstrap_scope().uid
}

fn reply_empty() -> XpcValue {
    XpcValue::dictionary()
}

fn reply_error(status: u64) -> XpcValue {
    // libxpc's domain/bootstrap pipe reads `error` back as a strict int64
    // bootstrap status (see `_xpc_domain_routine`).
    let mut reply = XpcValue::dictionary();
    reply.insert("error", XpcValue::Int64(status as i64));
    reply
}

fn request_port_name(request: &XpcValue, key: &str) -> Option<u32> {
    match request.get(key)? {
        XpcValue::MachSend(Some(name))
        | XpcValue::MachRecv(Some(name))
        | XpcValue::MachSendOnce(Some(name)) => {
            if *name == MACH_PORT_NULL || *name == MACH_PORT_DEAD {
                None
            } else {
                Some(*name)
            }
        }
        _ => None,
    }
}

fn service_instance_uuid(kernel: &crate::Kernel, name: &str, gid: u64) -> [u8; 16] {
    let mut seed = Vec::new();
    seed.extend_from_slice(name.as_bytes());
    seed.extend_from_slice(&gid.to_le_bytes());
    seed.extend_from_slice(&(kernel.pid as u32).to_le_bytes());
    deterministic_uuid(&seed)
}

/// Answers an otherwise unhandled XPC bootstrap pipe routine on a task-local
/// synthetic bootstrap port.  libxpc's pipe interface treats
/// `MACH_SEND_INVALID_DEST` from its shared bootstrap pipe as fatal and poisons
/// the pipe state, making every later bootstrap call fail with error `0x20`.
/// Replying with a normal XPC error dictionary keeps the pipe usable while the
/// caller still observes an unsuccessful operation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reply_unsupported_bootstrap_xpc_routine(
    kernel: &mut crate::Kernel,
    msg_id: i32,
    bits: u32,
    remote: u32,
    local: u32,
    bytes: &[u8],
    remote_disp: u32,
    local_disp: u32,
) -> Option<u64> {
    if !xpc_wire::is_xpc_pipe_message_id(msg_id) {
        return None;
    }
    if xpc_wire::is_async_xpc_pipe_message_id(msg_id) {
        // One-way pipe routine: accept it silently and consume transferred
        // rights, just like a real launchd that has no handler for it.
        if let Ok((_, inline_ports)) =
            xpc_wire::locate_message_body(bytes, bits & MACH_MSGH_BITS_COMPLEX != 0)
        {
            consume_request_rights(
                kernel,
                remote,
                local,
                remote_disp,
                local_disp,
                &inline_ports,
            );
        }
        return Some(KERN_SUCCESS);
    }
    if local == 0 || local == MACH_PORT_DEAD {
        return Some(MACH_SEND_INVALID_REPLY);
    }
    let is_complex = bits & MACH_MSGH_BITS_COMPLEX != 0;
    let Ok((_, inline_ports)) = xpc_wire::locate_message_body(bytes, is_complex) else {
        return Some(MACH_SEND_INVALID_HEADER);
    };
    let reply = reply_error(BOOTSTRAP_NOT_SUPPORTED);
    let status = build_and_enqueue_reply(kernel, local, &reply);
    if status != KERN_SUCCESS {
        return Some(status);
    }
    consume_request_rights(
        kernel,
        remote,
        local,
        remote_disp,
        local_disp,
        &inline_ports,
    );
    Some(KERN_SUCCESS)
}

/// Handles a bootstrap-port XPC pipe message.  Returns `None` when the message
/// id is not one of the XPC bootstrap routines owned by this module (so the
/// existing MIG/fallback paths can handle or reject it).
#[allow(clippy::too_many_arguments)]
pub(crate) fn try_synthetic_bootstrap_xpc_message(
    kernel: &mut crate::Kernel,
    msg_id: i32,
    bits: u32,
    remote: u32,
    local: u32,
    bytes: &[u8],
    remote_disp: u32,
    local_disp: u32,
) -> Option<u64> {
    if !xpc_wire::is_xpc_pipe_message_id(msg_id) {
        return None;
    }
    let routine = xpc_wire::xpc_pipe_routine(msg_id)?;
    // When a real launchd owns the root bootstrap port, forward the legacy
    // `launch_msg("CheckIn")` request to it: launchd knows which job the
    // caller (xpcproxy pid / audit token) belongs to and answers with the
    // job-export dictionary (program, argv, environment, identity, ...).
    // The synthetic acknowledgment below is only for standalone daemons
    // with no launchd behind their bootstrap port.
    //
    // XPC listener check-in (routine 0x325 from
    // `xpc_connection_create_mach_service(..., XPC_CONNECTION_MACH_SERVICE_LISTENER)`)
    // must also reach launchd: only launchd knows the job's MachServices and
    // owns the listener port/registration. Synthesizing an unknown-service
    // reply here makes launchd jobs (e.g. runningboardd) fail listener setup.
    if matches!(
        routine,
        XPC_ROUTINE_LAUNCH_MSG_CHECKIN | XPC_ROUTINE_DOMAIN_LOOKUP_FDS
    ) && kernel.has_mach_bridge()
        && kernel.bridge_root_bootstrap_gid().is_some()
    {
        return None;
    }
    let handled = matches!(
        routine,
        XPC_ROUTINE_LAUNCH_MSG_CHECKIN
            | XPC_ROUTINE_BOOTSTRAP_CREATE_SERVICE
            | XPC_ROUTINE_BOOTSTRAP_REGISTER2
            | XPC_ROUTINE_BOOTSTRAP_CHECKIN
            | XPC_ROUTINE_BOOTSTRAP_LOOKUP
            | XPC_ROUTINE_BOOTSTRAP_LOOKUP_PER_USER
            | XPC_ROUTINE_VPROCMGR_DETACH
            | XPC_ROUTINE_EVENT_STREAM
            | XPC_ROUTINE_EVENT_STREAM_SUBSCRIBE
            | XPC_ROUTINE_DOMAIN_LOOKUP_FDS
    );
    if !handled {
        return None;
    }
    if local == 0 || local == MACH_PORT_DEAD {
        return Some(MACH_SEND_INVALID_REPLY);
    }
    let is_complex = bits & MACH_MSGH_BITS_COMPLEX != 0;
    let (body, inline_ports) = match xpc_wire::locate_message_body(bytes, is_complex) {
        Ok(value) => value,
        Err(_) => {
            // Well-formed XPC requests come from libxpc; reject malformed
            // envelopes without blocking the sender.
            return Some(MACH_SEND_INVALID_HEADER);
        }
    };
    let request = match xpc_wire::decode_message_body_with_ports(body, &inline_ports) {
        Ok(value) => value,
        Err(_) => {
            let reply = build_and_enqueue_reply(kernel, local, &reply_empty());
            if reply != KERN_SUCCESS {
                return Some(reply);
            }
            consume_request_rights(
                kernel,
                remote,
                local,
                remote_disp,
                local_disp,
                &inline_ports,
            );
            return Some(KERN_SUCCESS);
        }
    };

    let reply = match routine {
        XPC_ROUTINE_LAUNCH_MSG_CHECKIN => {
            // launch_msg("CheckIn") expects reply["response"] to be the job
            // export dictionary.  The caller's receive buffer is small (108
            // bytes for the CheckIn request), so keep the response minimal;
            // callers that need job keys treat missing entries as defaults.
            let mut reply = XpcValue::dictionary();
            reply.insert("response", XpcValue::dictionary());
            reply
        }
        XPC_ROUTINE_BOOTSTRAP_CREATE_SERVICE => handle_create_service(kernel, &request),
        XPC_ROUTINE_BOOTSTRAP_REGISTER2 => handle_register2(kernel, &request),
        XPC_ROUTINE_BOOTSTRAP_CHECKIN => handle_check_in(kernel, &request),
        XPC_ROUTINE_BOOTSTRAP_LOOKUP | XPC_ROUTINE_BOOTSTRAP_LOOKUP_PER_USER => {
            handle_lookup(kernel, &request)
        }
        XPC_ROUTINE_EVENT_STREAM => {
            // Event-stream registration reply expected by libxpc's event
            // publisher: the pending `events` array and completion flag.
            // Keep the legacy `subs` array too for libnotify callers.
            let mut reply = XpcValue::dictionary();
            reply.insert("events", XpcValue::Array(Vec::new()));
            reply.insert("initial-load-completed", XpcValue::Bool(true));
            reply.insert("subs", XpcValue::Array(Vec::new()));
            reply
        }
        XPC_ROUTINE_EVENT_STREAM_SUBSCRIBE => {
            // One-way publisher registration (`0x10000196` on the async base):
            // no reply is expected; accept the subscription dictionary.
            reply_empty()
        }
        XPC_ROUTINE_DOMAIN_LOOKUP_FDS => {
            let flags = request.get("flags").and_then(|v| v.as_u64()).unwrap_or(0);
            if flags & 0x20 != 0 {
                // Socket-activation lookup expects `port` to be an array of
                // file descriptors; no launchd sockets exist in the sandbox.
                let mut reply = XpcValue::dictionary();
                reply.insert("port", XpcValue::Array(Vec::new()));
                reply
            } else if let Some(_name) = request_name(&request) {
                // Experimental non-launching services are not offered; report
                // the same bootstrap status launchd returns for an unknown
                // service so libxpc takes its ordinary failed-lookup path.
                let mut reply = XpcValue::dictionary();
                reply.insert(
                    "error",
                    XpcValue::Int64(crate::bootstrap::BOOTSTRAP_UNKNOWN_SERVICE as i64),
                );
                reply
            } else {
                reply_empty()
            }
        }
        XPC_ROUTINE_VPROCMGR_DETACH => {
            // A successful launchd detach reply is an ordinary dictionary; an
            // absent optional "exc-port" means the caller is already detached
            // from the console and `__vprocmgr_detach_from_console` returns
            // success.  (The request's session string is informational here.)
            reply_empty()
        }
        _ => reply_empty(),
    };

    if xpc_wire::is_async_xpc_pipe_message_id(msg_id) {
        // One-way XPC pipe routine: consume transferred rights without
        // enqueueing a reply the sender is not waiting for.
        consume_request_rights(
            kernel,
            remote,
            local,
            remote_disp,
            local_disp,
            &inline_ports,
        );
        return Some(KERN_SUCCESS);
    }
    let status = build_and_enqueue_reply(kernel, local, &reply);
    if status != KERN_SUCCESS {
        return Some(status);
    }
    consume_request_rights(
        kernel,
        remote,
        local,
        remote_disp,
        local_disp,
        &inline_ports,
    );
    Some(KERN_SUCCESS)
}

fn build_and_enqueue_reply(kernel: &mut crate::Kernel, reply_port: u32, reply: &XpcValue) -> u64 {
    let Ok(message) = xpc_wire::build_reply_message(reply) else {
        return KERN_FAILURE;
    };
    kernel.enqueue_synthetic_system_reply(reply_port, message);
    KERN_SUCCESS
}

fn consume_request_rights(
    kernel: &mut crate::Kernel,
    remote: u32,
    local: u32,
    remote_disp: u32,
    local_disp: u32,
    inline_ports: &[xpc_wire::XpcInlinePort],
) {
    // Consume inline port descriptors carried by a complex request (e.g. the
    // bootstrap domain-port send right).
    for port in inline_ports {
        if port.name != MACH_PORT_NULL && port.name != MACH_PORT_DEAD {
            let _ = kernel
                .ports
                .consume_transfer(port.name, port.disposition, None);
        }
    }
    if matches!(
        remote_disp,
        MACH_MSG_TYPE_MOVE_SEND | MACH_MSG_TYPE_MOVE_SEND_ONCE
    ) {
        let _ = kernel.ports.consume_transfer(remote, remote_disp, None);
    }
    if local_disp != MACH_MSG_TYPE_MAKE_SEND_ONCE && local_disp != 0 {
        let _ = kernel.ports.consume_transfer(local, local_disp, None);
    }
}

fn handle_check_in(kernel: &mut crate::Kernel, request: &XpcValue) -> XpcValue {
    let Some(name) = request_name(request) else {
        return reply_error(BOOTSTRAP_BAD_SERVICE);
    };
    let port = kernel.ports.allocate();
    if port == MACH_PORT_NULL {
        return reply_error(BOOTSTRAP_NO_MEMORY);
    }
    let status = kernel.bootstrap_check_in(&name, port);
    if status != BOOTSTRAP_SUCCESS {
        // Duplicate check-in: drop the freshly allocated receive right.  The
        // existing registration stays active.
        let _ = kernel.ports.deallocate(port);
        return reply_error(status);
    }
    let gid = kernel.ports.object_gid(port).unwrap_or(0);
    let uuid = service_instance_uuid(kernel, &name, gid);
    let mut reply = XpcValue::dictionary();
    reply.insert("port", XpcValue::MachRecv(Some(port)));
    reply.insert("instance", XpcValue::Uuid(uuid));
    reply
}

fn handle_create_service(kernel: &mut crate::Kernel, request: &XpcValue) -> XpcValue {
    if let Some(name) = request_name(request) {
        // A caller may supply the service port explicitly; otherwise allocate
        // and register a fresh receive right just like bootstrap_check_in3.
        if let Some(port) = request_port_name(request, "port") {
            if !kernel.ports.is_valid(port)
                || (kernel.has_mach_bridge() && kernel.ports.object_gid(port).is_none())
            {
                return reply_error(BOOTSTRAP_BAD_SERVICE);
            }
            let has_receive = kernel.ports.has_receive(port);
            let status = if has_receive {
                kernel.bootstrap_check_in(&name, port)
            } else {
                kernel.bootstrap_register(&name, port)
            };
            if status != BOOTSTRAP_SUCCESS {
                return reply_error(status);
            }
            let gid = kernel.ports.object_gid(port).unwrap_or(0);
            let mut reply = XpcValue::dictionary();
            reply.insert(
                "port",
                if has_receive {
                    XpcValue::MachRecv(Some(port))
                } else {
                    XpcValue::MachSend(Some(port))
                },
            );
            reply.insert(
                "instance",
                XpcValue::Uuid(service_instance_uuid(kernel, &name, gid)),
            );
            return reply;
        }
        let port = kernel.ports.allocate();
        if port == MACH_PORT_NULL {
            return reply_error(BOOTSTRAP_NO_MEMORY);
        }
        let status = kernel.bootstrap_check_in(&name, port);
        if status != BOOTSTRAP_SUCCESS {
            let _ = kernel.ports.deallocate(port);
            return reply_error(status);
        }
        let gid = kernel.ports.object_gid(port).unwrap_or(0);
        let mut reply = XpcValue::dictionary();
        reply.insert("port", XpcValue::MachRecv(Some(port)));
        reply.insert(
            "instance",
            XpcValue::Uuid(service_instance_uuid(kernel, &name, gid)),
        );
        return reply;
    }
    if let Some(port) = request_port_name(request, "port") {
        // Modern libxpc also uses routine 0xcb for `bootstrap_parent`: the
        // request carries `"port"` (a send right for a domain/service port)
        // and the reply carries `"parent"` as a send right.
        let Some(gid) = kernel
            .ports
            .is_valid(port)
            .then(|| kernel.ports.object_gid(port))
            .flatten()
        else {
            return reply_error(BOOTSTRAP_BAD_SERVICE);
        };
        let parent_gid = kernel
            .task_bootstrap_gid()
            .filter(|gid| *gid != 0)
            .unwrap_or(gid);
        let Ok(parent) = kernel.ports.allocate_send_right_for_gid(parent_gid) else {
            return reply_error(BOOTSTRAP_NO_MEMORY);
        };
        let mut reply = XpcValue::dictionary();
        reply.insert("parent", XpcValue::MachSend(Some(parent)));
        return reply;
    }
    reply_error(BOOTSTRAP_BAD_SERVICE)
}

fn handle_register2(kernel: &mut crate::Kernel, request: &XpcValue) -> XpcValue {
    let Some(name) = request_name(request) else {
        return reply_error(BOOTSTRAP_BAD_SERVICE);
    };
    let Some(port) = request_port_name(request, "port") else {
        return reply_error(BOOTSTRAP_BAD_SERVICE);
    };
    if !kernel.ports.is_valid(port)
        || (kernel.has_mach_bridge() && kernel.ports.object_gid(port).is_none())
    {
        return reply_error(BOOTSTRAP_BAD_SERVICE);
    }
    let status = kernel.bootstrap_register(&name, port);
    if status != BOOTSTRAP_SUCCESS {
        // Do not disturb an existing registration (including an active
        // checked-in service); report the bootstrap status instead.
        return reply_error(status);
    }
    reply_empty()
}

fn handle_lookup(kernel: &mut crate::Kernel, request: &XpcValue) -> XpcValue {
    let Some(name) = request_name(request) else {
        return reply_empty();
    };
    let scope_uid = request_scope_uid(kernel, request);
    let flags = request.get("flags").and_then(|v| v.as_u64()).unwrap_or(0);
    let target_pid = request
        .get("targetpid")
        .and_then(|v| v.as_i64())
        .unwrap_or(0) as i32;
    let port = if kernel.has_mach_bridge() {
        let request = BootstrapRequest {
            op: BootstrapOp::LookUp,
            scope_uid,
            session_id: 0,
            name,
            gid: 0,
            caller_pid: kernel.pid,
            target_pid,
            flags,
        };
        let response = kernel.bridge_bootstrap(request).unwrap_or_default();
        if response.status != BOOTSTRAP_SUCCESS || response.gid == 0 {
            return reply_empty();
        }
        match kernel.ports.allocate_send_right_for_gid(response.gid) {
            Ok(port) => port,
            Err(_) => return reply_empty(),
        }
    } else {
        let scope = BootstrapScope::new(scope_uid, 0);
        match kernel.bootstrap.look_up(scope, &name, &mut kernel.ports) {
            Ok(port) => port,
            Err(_) => return reply_empty(),
        }
    };
    let mut reply = XpcValue::dictionary();
    reply.insert("port", XpcValue::MachSend(Some(port)));
    reply
}
