//! Synthetic `notifyd` / notification-center protocol and state machine.
//!
//! Real Darwin clients (libsystem_notify / `notify(3)` and libdispatch) talk
//! to the Mach service `com.apple.system.notification_center` using MIG
//! routines whose request ids live in the 1000-range. There is no real
//! `notifyd` in the extracted userland, so the runtime broker hosts this
//! state machine and the kernel intercepts sends addressed to
//! [`NOTIFY_SYNTHETIC_GID`].
//!
//! The wire layouts below follow the generated MIG client stubs found in
//! libsystem_notify:
//!
//! * request header (24) + NDR (8)
//! * inline `string_t` argument at offset 40: `u32 reserved`, `u32 length`,
//!   `name[512]` padded to 4 bytes, followed by the routine's inline args.
//! * complex requests (those carrying a Mach port descriptor) insert the
//!   4-byte descriptor count and 12-byte descriptor at offset 24, shifting
//!   the string header to offset 48 and the name to offset 56.
//! * replies are header (24) + NDR (8) + `RetCode` (u32) + out args.
//!
//! The client supports a non-shared-memory fallback: `notify_register_check`
//! replies with `shm_size = -1`, after which state checks go through the Mach
//! `notify_check` / `notify_get_state` / `notify_set_state` routines.

use std::collections::{BTreeMap, BTreeSet};

/// Mach service name registered by notifyd.
pub const NOTIFY_SERVICE_NAME: &str = "com.apple.system.notification_center";

/// Reserved bridge node id for the synthetic notification center port.
pub const NOTIFY_SYNTHETIC_NODE: u32 = 0xFFFF_FFFE;
/// Global port id handed out by bootstrap lookup for the notification center.
pub const NOTIFY_SYNTHETIC_GID: u64 = (NOTIFY_SYNTHETIC_NODE as u64) << 32 | 1;

/// MIG reply routine id offset (`req_id + 100`).
pub const MIG_REPLY_OFFSET: i32 = 100;

/// Notification status values (`notify_status_t`).
pub const NOTIFY_STATUS_OK: u32 = 0;
pub const NOTIFY_STATUS_INVALID_NAME: u32 = 1;
pub const NOTIFY_STATUS_INVALID_TOKEN: u32 = 2;
pub const NOTIFY_STATUS_INVALID_PORT: u32 = 3;
pub const NOTIFY_STATUS_INVALID_FILE: u32 = 4;
pub const NOTIFY_STATUS_INVALID_SIGNAL: u32 = 5;
pub const NOTIFY_STATUS_INVALID_REQUEST: u32 = 6;
pub const NOTIFY_STATUS_NOT_AUTHORIZED: u32 = 7;
pub const NOTIFY_STATUS_INVALID_OPTIONS: u32 = 8;
pub const NOTIFY_STATUS_FAILED: u32 = 9;
pub const NOTIFY_STATUS_SUSPENDED: u32 = 10;
pub const NOTIFY_STATUS_NOT_SUPPORTED: u32 = 11;
pub const NOTIFY_STATUS_DUPLICATE: u32 = 12;

/// MIG request ids used by libsystem_notify.
///
/// These follow the literal pools and immediate values in the generated
/// client stubs of `libsystem_notify.dylib` (Libnotify-368.40.2).
pub mod msg {
    pub const CHECK: i32 = 1002;
    pub const SUSPEND: i32 = 1004;
    pub const RESUME: i32 = 1005;
    pub const SUSPEND_PID: i32 = 1006;
    pub const RESUME_PID: i32 = 1007;
    /// `notify_post` variant that waits for a daemon acknowledgement.
    pub const POST: i32 = 1008;
    /// One-way post using a cached server-issued 64-bit name id plus flags.
    pub const POST_ALT: i32 = 1009;
    /// One-way `notify_post` (inline name + flags).
    pub const POST_SIMPLE: i32 = 1010;
    pub const REGISTER_PLAIN: i32 = 1011;
    pub const REGISTER_CHECK: i32 = 1012;
    pub const REGISTER_SIGNAL: i32 = 1013;
    pub const REGISTER_FILE: i32 = 1014;
    pub const REGISTER_MACH_PORT: i32 = 1015;
    pub const CANCEL: i32 = 1016;
    pub const GET_STATE64: i32 = 1017;
    pub const GET_STATE: i32 = 1018;
    pub const SET_STATE_SIMPLE: i32 = 1019;
    pub const SET_STATE: i32 = 1020;
    pub const CHECK_V2: i32 = 1021;
    /// Connection/version handshake (bodyless, returns daemon attributes).
    pub const HANDSHAKE_LOGGING: i32 = 1023;
    /// Allocates a shared notification receive port (used by `notifyutil -M`).
    pub const ALLOC_PORT: i32 = 1025;
    /// Request/reply variant that returns a newly allocated receive right for
    /// dispatch-based Mach-port notifications.
    pub const REGISTER_MACH_PORT_DISPATCH: i32 = 1027;
    /// Extended handshake/feature query.
    pub const HANDSHAKE_INFO: i32 = 1028;
}

/// Identity of a notification client as seen by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId {
    pub node: u32,
    pub pid: i32,
}

impl ClientId {
    pub const fn new(node: u32, pid: i32) -> Self {
        Self { node, pid }
    }
}

/// How a registration wants to observe notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterKind {
    /// `notify_register_check`: token checked with `notify_check`.
    Check,
    /// `notify_register_plain`: token checked with `notify_check`.
    Plain,
    /// `notify_register_signal`: delivery by POSIX signal (tracked only).
    Signal,
    /// `notify_register_mach_port` / `notify_register_dispatch`: delivery by
    /// a Mach message whose `msgh_id` is the client token.
    MachPort,
    /// `notify_register_file_descriptor`: tracked only.
    FileDescriptor,
}

/// Per-token registration.
#[derive(Debug, Clone)]
pub struct Registration {
    pub name: String,
    pub kind: RegisterKind,
    pub suspended: bool,
    /// Generation last observed by `notify_check` (baseline is the name's
    /// generation at registration time).
    pub seen_generation: u64,
    /// Mach port global id for [`RegisterKind::MachPort`].
    pub port_gid: Option<u64>,
    /// Signal number for [`RegisterKind::Signal`].
    pub signal: i32,
    /// A post arrived while delivery was suspended and should be delivered
    /// after resume.
    pub pending_delivery: bool,
}

/// Per-notification-name state.
#[derive(Debug, Clone, Copy, Default)]
pub struct NameState {
    pub state: u64,
    /// Monotonic post generation (bumped by every `notify_post`).
    pub generation: u64,
}

/// A Mach notification to deliver to a registered client port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyDelivery {
    /// Target worker node extracted from the port's global id.
    pub node: u32,
    /// Global id of the destination receive right.
    pub port_gid: u64,
    /// Mach message id (the registered client token).
    pub token: u32,
}

/// Result of processing one MIG request.
#[derive(Debug, Clone, Default)]
pub struct NotifyOutcome {
    /// Raw MIG reply bytes, or `None` for one-way routines.
    pub reply: Option<Vec<u8>>,
    /// Mach-port notifications to deliver as a side effect.
    pub deliveries: Vec<NotifyDelivery>,
}

/// In-memory notification center state machine (shared by broker and tests).
#[derive(Debug, Clone, Default)]
pub struct NotifyCenter {
    names: BTreeMap<String, NameState>,
    /// Server-issued 64-bit name identifiers returned by
    /// `notify_register_check` and used by clients for the alternate
    /// token-based `notify_post` routine (1009).
    name_ids: BTreeMap<String, u64>,
    token_names: BTreeMap<u64, String>,
    next_name_id: u64,
    clients: BTreeMap<ClientId, BTreeMap<u32, Registration>>,
    suspended_pids: BTreeSet<i32>,
}

impl NotifyCenter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn name_count(&self) -> usize {
        self.names.len()
    }

    pub fn registration_count(&self) -> usize {
        self.clients.values().map(BTreeMap::len).sum()
    }

    pub fn name_state(&self, name: &str) -> Option<u64> {
        self.names.get(name).map(|s| s.state)
    }

    pub fn registration(&self, client: ClientId, token: u32) -> Option<&Registration> {
        self.clients.get(&client).and_then(|m| m.get(&token))
    }

    pub fn is_pid_suspended(&self, pid: i32) -> bool {
        self.suspended_pids.contains(&pid)
    }

    /// Releases all registrations belonging to a client/worker.
    pub fn release_client(&mut self, client: ClientId) {
        self.clients.remove(&client);
    }

    /// Releases all registrations belonging to a worker node.
    pub fn release_node(&mut self, node: u32) {
        self.clients.retain(|client, _| client.node != node);
    }

    /// Ensures a name exists and returns its stable server-issued 64-bit id.
    fn ensure_name(&mut self, name: &str) -> u64 {
        if let Some(id) = self.name_ids.get(name) {
            return *id;
        }
        self.names.entry(name.to_string()).or_default();
        self.next_name_id = self.next_name_id.wrapping_add(1).max(1);
        let id = self.next_name_id;
        self.name_ids.insert(name.to_string(), id);
        self.token_names.insert(id, name.to_string());
        id
    }

    fn register(
        &mut self,
        client: ClientId,
        token: u32,
        name: &str,
        kind: RegisterKind,
        port_gid: Option<u64>,
        signal: i32,
    ) -> u32 {
        if name.is_empty() || name.len() >= 1024 || name.as_bytes().contains(&0) {
            return NOTIFY_STATUS_INVALID_NAME;
        }
        let _id = self.ensure_name(name);
        let seen_generation = self
            .names
            .get(name)
            .map(|entry| entry.generation)
            .unwrap_or(0);
        self.clients.entry(client).or_default().insert(
            token,
            Registration {
                name: name.to_string(),
                kind,
                suspended: false,
                seen_generation,
                port_gid,
                signal,
                pending_delivery: false,
            },
        );
        NOTIFY_STATUS_OK
    }

    /// Processes one MIG request. `port_gid` is set for complex port-carrying
    /// registration requests (or the freshly allocated port for dispatch
    /// registrations).
    pub fn handle_mig(
        &mut self,
        client: ClientId,
        request: &[u8],
        port_gid: Option<u64>,
    ) -> NotifyOutcome {
        if request.len() < 24 {
            return NotifyOutcome::default();
        }
        let msg_id = i32::from_le_bytes([request[20], request[21], request[22], request[23]]);
        match msg_id {
            msg::CHECK | msg::CHECK_V2 => self.handle_check(client, request),
            msg::SUSPEND => self.handle_suspend_resume(client, request, true),
            msg::RESUME => self.handle_suspend_resume(client, request, false),
            msg::SUSPEND_PID | msg::RESUME_PID => {
                self.handle_suspend_resume_pid(client, request, msg_id == msg::SUSPEND_PID)
            }
            msg::POST => {
                let (name, _rest) = parse_inline_string(request, 40).unwrap_or_default();
                let mut outcome = self.post(&name);
                let mut body = Vec::with_capacity(16);
                body.extend_from_slice(&0u32.to_le_bytes()); // RetCode
                body.extend_from_slice(&0u64.to_le_bytes()); // request id/timestamp
                body.extend_from_slice(&NOTIFY_STATUS_OK.to_le_bytes());
                outcome.reply = Some(build_simple_reply(msg_id, &body));
                outcome
            }
            msg::POST_ALT => {
                // Libnotify's cached post path sends the server-issued 64-bit
                // name id (from `notify_register_check`) plus a flags word
                // instead of repeating the name string.
                let name_id = read_u64(request, 32).unwrap_or(0);
                if name_id != 0
                    && let Some(name) = self.token_names.get(&name_id).cloned()
                {
                    return self.post(&name);
                }
                NotifyOutcome::default()
            }
            msg::POST_SIMPLE => {
                let (name, _rest) = parse_inline_string(request, 40).unwrap_or_default();
                self.post(&name)
            }
            msg::REGISTER_PLAIN => {
                let (name, rest) = parse_inline_string(request, 40).unwrap_or_default();
                let token = read_u32(rest, 0).unwrap_or(0);
                self.register(client, token, &name, RegisterKind::Plain, None, 0);
                NotifyOutcome::default()
            }
            msg::REGISTER_CHECK => {
                let (name, rest) = parse_inline_string(request, 40).unwrap_or_default();
                let token = read_u32(rest, 0).unwrap_or(0);
                let status = self.register(client, token, &name, RegisterKind::Check, None, 0);
                let name_id = self.name_ids.get(&name).copied().unwrap_or(0);
                let mut body = Vec::with_capacity(24);
                body.extend_from_slice(&0u32.to_le_bytes()); // RetCode
                body.extend_from_slice(&(-1i32 as u32).to_le_bytes()); // no shm fallback
                body.extend_from_slice(&(-1i32 as u32).to_le_bytes());
                body.extend_from_slice(&name_id.to_le_bytes());
                body.extend_from_slice(&status.to_le_bytes());
                NotifyOutcome {
                    reply: Some(build_simple_reply(msg_id, &body)),
                    deliveries: Vec::new(),
                }
            }
            msg::REGISTER_SIGNAL => {
                let (name, rest) = parse_inline_string(request, 40).unwrap_or_default();
                let token = read_u32(rest, 0).unwrap_or(0);
                let sig = read_u32(rest, 4).map(|v| v as i32).unwrap_or(0);
                self.register(client, token, &name, RegisterKind::Signal, None, sig);
                NotifyOutcome::default()
            }
            msg::REGISTER_FILE => {
                let (name, rest) = parse_inline_string(request, 56).unwrap_or_default();
                let token = read_u32(rest, 0).unwrap_or(0);
                self.register(
                    client,
                    token,
                    &name,
                    RegisterKind::FileDescriptor,
                    port_gid,
                    0,
                );
                NotifyOutcome::default()
            }
            msg::REGISTER_MACH_PORT => {
                let (name, rest) = parse_inline_string(request, 56).unwrap_or_default();
                let token = read_u32(rest, 0).unwrap_or(0);
                self.register(client, token, &name, RegisterKind::MachPort, port_gid, 0);
                NotifyOutcome::default()
            }
            msg::REGISTER_MACH_PORT_DISPATCH => {
                let (name, rest) = parse_inline_string(request, 40).unwrap_or_default();
                let token = read_u32(rest, 0).unwrap_or(0);
                let status =
                    self.register(client, token, &name, RegisterKind::MachPort, port_gid, 0);
                let reply = build_complex_port_reply(msg_id, 0, status);
                // The kernel patches the descriptor name with the local
                // receive-right name it allocated for the caller.
                NotifyOutcome {
                    reply: Some(reply),
                    deliveries: Vec::new(),
                }
            }
            msg::ALLOC_PORT => {
                let reply = build_complex_port_reply(msg_id, 0, NOTIFY_STATUS_OK);
                NotifyOutcome {
                    reply: Some(reply),
                    deliveries: Vec::new(),
                }
            }
            msg::CANCEL => {
                let token = read_u32(request, 32).unwrap_or(0);
                if let Some(map) = self.clients.get_mut(&client) {
                    map.remove(&token);
                    if map.is_empty() {
                        self.clients.remove(&client);
                    }
                }
                NotifyOutcome::default()
            }
            msg::GET_STATE64 => self.handle_get_state(client, request, false),
            msg::GET_STATE => self.handle_get_state(client, request, true),
            msg::SET_STATE | msg::SET_STATE_SIMPLE => {
                self.handle_set_state(client, request, msg_id == msg::SET_STATE)
            }
            msg::HANDSHAKE_LOGGING => {
                let mut body = Vec::with_capacity(16);
                body.extend_from_slice(&0u32.to_le_bytes()); // RetCode
                body.extend_from_slice(&3u32.to_le_bytes()); // protocol version
                body.extend_from_slice(&1u32.to_le_bytes()); // client id
                body.extend_from_slice(&0u32.to_le_bytes()); // status
                NotifyOutcome {
                    reply: Some(build_simple_reply(msg_id, &body)),
                    deliveries: Vec::new(),
                }
            }
            msg::HANDSHAKE_INFO => {
                let mut body = Vec::with_capacity(16);
                body.extend_from_slice(&0u32.to_le_bytes()); // RetCode
                body.extend_from_slice(&3u32.to_le_bytes()); // protocol version
                body.extend_from_slice(&1u32.to_le_bytes()); // daemon feature/id
                body.extend_from_slice(&0u32.to_le_bytes()); // status
                NotifyOutcome {
                    reply: Some(build_simple_reply(msg_id, &body)),
                    deliveries: Vec::new(),
                }
            }
            _ => NotifyOutcome::default(),
        }
    }

    fn handle_check(&mut self, client: ClientId, request: &[u8]) -> NotifyOutcome {
        let token = read_u32(request, 32).unwrap_or(0);
        let msg_id = i32::from_le_bytes([request[20], request[21], request[22], request[23]]);
        let mut check = 0u32;
        let mut status = NOTIFY_STATUS_INVALID_TOKEN;
        if let Some(regs) = self.clients.get_mut(&client)
            && let Some(reg) = regs.get_mut(&token)
        {
            status = NOTIFY_STATUS_OK;
            if !reg.suspended {
                let generation = self.names.get(&reg.name).map(|s| s.generation).unwrap_or(0);
                check = u32::from(generation != reg.seen_generation);
                reg.seen_generation = generation;
            }
        }
        let mut body = Vec::with_capacity(12);
        body.extend_from_slice(&0u32.to_le_bytes()); // RetCode
        body.extend_from_slice(&check.to_le_bytes());
        body.extend_from_slice(&status.to_le_bytes());
        NotifyOutcome {
            reply: Some(build_simple_reply(msg_id, &body)),
            deliveries: Vec::new(),
        }
    }

    fn handle_get_state(
        &mut self,
        client: ClientId,
        request: &[u8],
        legacy: bool,
    ) -> NotifyOutcome {
        let msg_id = i32::from_le_bytes([request[20], request[21], request[22], request[23]]);
        let token = read_u32(request, 32).unwrap_or(0);
        let (state, status) = match self.clients.get(&client).and_then(|m| m.get(&token)) {
            Some(reg) => (
                self.names.get(&reg.name).map(|s| s.state).unwrap_or(0),
                NOTIFY_STATUS_OK,
            ),
            None => (0, NOTIFY_STATUS_INVALID_TOKEN),
        };
        let mut body = Vec::with_capacity(if legacy { 24 } else { 16 });
        body.extend_from_slice(&0u32.to_le_bytes()); // RetCode
        body.extend_from_slice(&state.to_le_bytes());
        if legacy {
            body.extend_from_slice(&0u64.to_le_bytes());
            body.extend_from_slice(&status.to_le_bytes());
        } else {
            body.extend_from_slice(&status.to_le_bytes());
        }
        NotifyOutcome {
            reply: Some(build_simple_reply(msg_id, &body)),
            deliveries: Vec::new(),
        }
    }

    fn handle_set_state(
        &mut self,
        client: ClientId,
        request: &[u8],
        with_reply: bool,
    ) -> NotifyOutcome {
        let msg_id = i32::from_le_bytes([request[20], request[21], request[22], request[23]]);
        let token = read_u32(request, 32).unwrap_or(0);
        let state_off = if msg_id == msg::SET_STATE_SIMPLE {
            40
        } else {
            36
        };
        let state = read_u64(request, state_off).unwrap_or(0);
        let mut status = NOTIFY_STATUS_INVALID_TOKEN;
        if let Some(reg) = self.clients.get(&client).and_then(|m| m.get(&token)) {
            let name = reg.name.clone();
            if let Some(entry) = self.names.get_mut(&name) {
                entry.state = state;
                status = NOTIFY_STATUS_OK;
            }
        }
        if !with_reply {
            return NotifyOutcome::default();
        }
        let mut body = Vec::with_capacity(16);
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&state.to_le_bytes());
        body.extend_from_slice(&status.to_le_bytes());
        NotifyOutcome {
            reply: Some(build_simple_reply(msg_id, &body)),
            deliveries: Vec::new(),
        }
    }

    fn handle_suspend_resume(
        &mut self,
        client: ClientId,
        request: &[u8],
        suspend: bool,
    ) -> NotifyOutcome {
        let msg_id = i32::from_le_bytes([request[20], request[21], request[22], request[23]]);
        let token = read_u32(request, 32).unwrap_or(0);
        let mut status = NOTIFY_STATUS_INVALID_TOKEN;
        let mut deliveries = Vec::new();
        let pid = client.pid;
        let suspended_by_pid = self.suspended_pids.contains(&pid);
        if let Some(reg) = self
            .clients
            .get_mut(&client)
            .and_then(|m| m.get_mut(&token))
        {
            status = NOTIFY_STATUS_OK;
            reg.suspended = suspend;
            if !suspend {
                let deliver_now = reg.pending_delivery && !suspended_by_pid;
                reg.pending_delivery = false;
                if deliver_now
                    && reg.kind == RegisterKind::MachPort
                    && let Some(port_gid) = reg.port_gid
                {
                    deliveries.push(delivery_for(port_gid, token));
                }
            }
        }
        let mut body = Vec::with_capacity(8);
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&status.to_le_bytes());
        NotifyOutcome {
            reply: Some(build_simple_reply(msg_id, &body)),
            deliveries,
        }
    }

    fn handle_suspend_resume_pid(
        &mut self,
        client: ClientId,
        request: &[u8],
        suspend: bool,
    ) -> NotifyOutcome {
        let msg_id = i32::from_le_bytes([request[20], request[21], request[22], request[23]]);
        let pid = read_u32(request, 32).unwrap_or(0) as i32;
        let mut deliveries = Vec::new();
        if suspend {
            self.suspended_pids.insert(pid);
        } else if self.suspended_pids.remove(&pid) {
            for (cid, regs) in self.clients.iter_mut() {
                if cid.pid != pid {
                    continue;
                }
                for (token, reg) in regs.iter_mut() {
                    if reg.suspended {
                        continue;
                    }
                    let deliver_now = reg.pending_delivery;
                    reg.pending_delivery = false;
                    if deliver_now
                        && reg.kind == RegisterKind::MachPort
                        && let Some(port_gid) = reg.port_gid
                    {
                        deliveries.push(delivery_for(port_gid, *token));
                    }
                }
            }
        }
        let _ = (client, msg_id);
        NotifyOutcome {
            reply: None,
            deliveries,
        }
    }

    /// Marks `name` changed and queues deliveries for Mach-port registrations.
    pub fn post(&mut self, name: &str) -> NotifyOutcome {
        self.ensure_name(name);
        {
            let entry = self.names.entry(name.to_string()).or_default();
            entry.generation = entry.generation.wrapping_add(1);
            if entry.generation == 0 {
                entry.generation = 1;
            }
        }
        let mut deliveries = Vec::new();
        let suspended_pids = &self.suspended_pids;
        for (client, regs) in self.clients.iter_mut() {
            let pid_suspended = suspended_pids.contains(&client.pid);
            for (token, reg) in regs.iter_mut() {
                if reg.name != name {
                    continue;
                }
                if reg.suspended || pid_suspended {
                    reg.pending_delivery = true;
                    continue;
                }
                if reg.kind == RegisterKind::MachPort
                    && let Some(port_gid) = reg.port_gid
                {
                    deliveries.push(delivery_for(port_gid, *token));
                }
            }
        }
        NotifyOutcome {
            reply: None,
            deliveries,
        }
    }
}

fn delivery_for(port_gid: u64, token: u32) -> NotifyDelivery {
    NotifyDelivery {
        node: crate::ports::gid_node(port_gid),
        port_gid,
        token,
    }
}

fn read_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let b = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(bytes: &[u8], off: usize) -> Option<u64> {
    let b = bytes.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Parses the inline MIG string at `name_off - 8` (`u32 reserved`,
/// `u32 length`, name bytes). Returns the name and the 4-byte-aligned offset
/// of the first inline argument after the name.
pub fn parse_inline_string(request: &[u8], name_off: usize) -> Option<(String, &[u8])> {
    let header_off = name_off.checked_sub(8)?;
    let len = read_u32(request, header_off + 4)? as usize;
    if len == 0 || len > 1024 {
        return None;
    }
    let raw = request.get(name_off..name_off.checked_add(len)?)?;
    let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let name = String::from_utf8_lossy(&raw[..nul]).into_owned();
    let padded = len.checked_add(3)? & !3;
    let rest_off = name_off.checked_add(padded)?;
    Some((name, request.get(rest_off..).unwrap_or(&[])))
}

/// Builds a simple MIG reply (`msgh_bits=0x12`, header + NDR + body). The
/// kernel's copyout swaps remote/local and supplies the receive-name in
/// `msgh_local_port`; setting both on-wire fields to zero makes the client
/// observe `msgh_remote_port == 0` as MIG stubs expect.
pub fn build_simple_reply(request_id: i32, body: &[u8]) -> Vec<u8> {
    let size = 32 + body.len();
    let mut reply = vec![0u8; size];
    reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
    reply[4..8].copy_from_slice(&(size as u32).to_le_bytes());
    reply[20..24].copy_from_slice(&(request_id + MIG_REPLY_OFFSET).to_le_bytes());
    reply[24..32].copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    reply[32..].copy_from_slice(body);
    reply
}

/// Builds a complex MIG reply carrying one MOVE_RECEIVE port descriptor.
/// Layout: header(24), desc_count(4), descriptor(12), NDR(8), RetCode(4).
pub fn build_complex_port_reply(request_id: i32, port_name: u32, status: u32) -> Vec<u8> {
    let mut reply = vec![0u8; 52];
    reply[0..4].copy_from_slice(&0x8000_0012u32.to_le_bytes());
    reply[4..8].copy_from_slice(&52u32.to_le_bytes());
    reply[20..24].copy_from_slice(&(request_id + MIG_REPLY_OFFSET).to_le_bytes());
    reply[24..28].copy_from_slice(&1u32.to_le_bytes());
    reply[28..32].copy_from_slice(&port_name.to_le_bytes());
    // Descriptor disposition MOVE_RECEIVE (16), kind port descriptor (0).
    reply[36..40].copy_from_slice(&(16u32 << 16).to_le_bytes());
    reply[40..48].copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    reply[48..52].copy_from_slice(&status.to_le_bytes());
    reply
}

/// Builds the Mach notification message bytes delivered to a registered
/// client port. Libnotify matches the received `msgh_id` against the token.
pub fn notification_message_header(token: u32) -> Vec<u8> {
    let mut bytes = vec![0u8; 24];
    bytes[4..8].copy_from_slice(&24u32.to_le_bytes());
    bytes[20..24].copy_from_slice(&(token as i32).to_le_bytes());
    bytes
}
