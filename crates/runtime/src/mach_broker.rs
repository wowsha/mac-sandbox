//! Loopback Mach broker and worker bridge client.
//!
//! The broker lives in the top-level supervisor process and routes Mach
//! messages and global bootstrap registrations between host workers. Each
//! worker kernel installs a [`MachBridgeClient`] as its
//! [`macsandbox_kernel::mach_bridge::MachBridge`].
//!
//! Wire framing: little-endian `u32 length` followed by one tagged frame.
//! Client -> broker tags: `1` hello, `2` send, `3` bootstrap RPC, `4` port
//! died, `5` IOKit MIG, `6` notify, `7` log, `8` cfprefs, `9` root bootstrap,
//! `10` OpenDirectory, `11` SecurityServer, `12` shared memory registry.
//! Broker -> client tags: `0x80` RPC reply, `0x81` message delivery, `0x82`
//! node died, `0x83` port died.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use macsandbox_kernel::abi::{
    KERN_INVALID_ARGUMENT, KERN_SUCCESS, MACH_SEND_INVALID_DEST,
};
use macsandbox_kernel::bootstrap::{
    BOOTSTRAP_BAD_SERVICE, BOOTSTRAP_NAME_IN_USE, BOOTSTRAP_SERVICE_ACTIVE, BOOTSTRAP_SUCCESS,
    BOOTSTRAP_UNKNOWN_SERVICE,
};
use macsandbox_kernel::configd::{CONFIGD_SERVICE_NAME, CONFIGD_SYNTHETIC_GID, CONFIGD_SYNTHETIC_NODE};
use macsandbox_kernel::mach_bridge::{
    BootstrapOp, BootstrapRequest, BootstrapResponse, BridgeDescriptor, BridgeEvent,
    CfPrefsRpcRequest, CfPrefsRpcResponse, IncomingMessage, IokitMigReply, IokitMigRequest,
    IokitTrapReply, IokitTrapRequest, LogRpcRequest, LogRpcResponse, MachBridge, NotifyRpcRequest,
    NotifyRpcResponse,
    OolMemoryBlob, OolPortRef, OolPortsArray, OpenDirectoryRpcRequest, OpenDirectoryRpcResponse,
    OutgoingMessage, PortGid, SecurityServiceRpcRequest, SecurityServiceRpcResponse,
    SharedMemoryEntry, SharedMemoryOp, SharedMemoryRequest, SharedMemoryResponse, ShmemWrite,
};
use macsandbox_kernel::sharedmem::{
    MAX_SHARED_OBJECT_SIZE, MappedSection, SharedMemError, SharedSection, section_size,
};
use macsandbox_kernel::notify::{
    self, ClientId, NOTIFY_SERVICE_NAME, NOTIFY_SYNTHETIC_GID, NOTIFY_SYNTHETIC_NODE,
    NotifyCenter,
};
use macsandbox_kernel::syslog::{
    self, LOG_KIND_MACH, LogRecord, LogStore, SYSLOG_SYNTHETIC_GID, SYSLOG_SYNTHETIC_NODE,
};

use crate::display_sidecar::{
    CursorImage, CursorState, DEFAULT_DISPLAY_MODE, DisplaySidecar, FrameOutput, Mode,
    PresentResult, RefreshOutcome, Scanout, SidecarError,
};

/// Environment variable naming a host file that receives one line per
/// captured syslog/os_log record (append mode; read by the broker root).
pub const LOG_FILE_ENV: &str = "MACSANDBOX_LOG_FILE";
/// Environment variable (`1`/`true`) mirroring captured log lines to stderr.
pub const LOG_STDERR_ENV: &str = "MACSANDBOX_LOG_STDERR";
/// How long a worker waits for the broker to accept one log record before
/// dropping it (logging must never block the guest; an absent/disconnected
/// broker fails immediately, this bounds only a wedged broker).
const LOG_RPC_TIMEOUT: Duration = Duration::from_secs(2);

/// Environment variable carrying the supervisor broker endpoint address.
pub const MACH_BROKER_ADDR_ENV: &str = "MACSANDBOX_MACH_BROKER_ADDR";
/// Environment variable carrying the broker authentication token.
pub const MACH_BROKER_TOKEN_ENV: &str = "MACSANDBOX_MACH_BROKER_TOKEN";

const TAG_HELLO: u8 = 1;
const TAG_SEND: u8 = 2;
const TAG_BOOTSTRAP: u8 = 3;
const TAG_PORT_DIED_REQ: u8 = 4;
const TAG_IOKIT: u8 = 5;
const TAG_NOTIFY: u8 = 6;
const TAG_LOG: u8 = 7;
const TAG_CFPREFS: u8 = 8;
const TAG_ROOT_BOOTSTRAP: u8 = 9;
const TAG_OPENDIRECTORY: u8 = 10;
const TAG_SECURITYSERVICE: u8 = 11;
const TAG_SHMEM: u8 = 12;
const TAG_IOKIT_TRAP: u8 = 13;

const TAG_RESP: u8 = 0x80;
const TAG_DELIVER: u8 = 0x81;
const TAG_NODE_DIED: u8 = 0x82;
const TAG_PORT_DIED_EV: u8 = 0x83;

const MAX_FRAME: usize = 64 * 1024 * 1024;
const IOKIT_WAKE_HANDLE_BASE: u32 = 0x5200_0000;
/// Cross-worker synthetic IOKit object gid node marker (mirrors
/// `macsandbox_kernel::ports::IOKIT_GID_NODE`).
const IOKIT_GID_NODE: u64 = 0x494f_4b49;

fn iokit_gid(port: u32) -> u64 {
    (IOKIT_GID_NODE << 32) | u64::from(port)
}

fn gid_node(gid: u64) -> u32 {
    (gid >> 32) as u32
}

/// Connection coordinates for the broker (passed to child workers).
#[derive(Debug, Clone)]
pub struct MachBrokerEndpoint {
    pub addr: String,
    pub token: String,
}

impl MachBrokerEndpoint {
    pub fn from_env() -> Option<Self> {
        let addr = std::env::var(MACH_BROKER_ADDR_ENV).ok()?;
        let token = std::env::var(MACH_BROKER_TOKEN_ENV).ok()?;
        Some(Self { addr, token })
    }
}

// ---------------------------------------------------------------------------
// Wire encoding helpers
// ---------------------------------------------------------------------------

struct WireOut(Vec<u8>);

impl WireOut {
    fn new() -> Self {
        Self(Vec::new())
    }
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn i32(&mut self, v: i32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, v: &[u8]) {
        self.u32(v.len() as u32);
        self.0.extend_from_slice(v);
    }
    fn string(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
}

struct WireIn<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireIn<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.data.len() {
            return None;
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Some(out)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn i32(&mut self) -> Option<i32> {
        Some(i32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn bytes(&mut self) -> Option<Vec<u8>> {
        let len = self.u32()? as usize;
        Some(self.take(len)?.to_vec())
    }
    fn string(&mut self) -> Option<String> {
        let bytes = self.bytes()?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn encode_descriptors(out: &mut WireOut, descriptors: &[BridgeDescriptor]) {
    out.u32(descriptors.len() as u32);
    for d in descriptors {
        out.u32(d.offset);
        out.u64(d.gid);
        out.u32(d.disposition);
        out.u32(d.kind);
    }
}

fn decode_descriptors(inp: &mut WireIn) -> Option<Vec<BridgeDescriptor>> {
    let count = inp.u32()? as usize;
    if count > 100_000 {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(BridgeDescriptor {
            offset: inp.u32()?,
            gid: inp.u64()?,
            disposition: inp.u32()?,
            kind: inp.u32()?,
        });
    }
    Some(out)
}

fn encode_ool_memory(out: &mut WireOut, blobs: &[OolMemoryBlob]) {
    out.u32(blobs.len() as u32);
    for blob in blobs {
        out.u32(blob.offset);
        out.u8(blob.copy);
        out.u8(blob.kind);
        match blob.shared {
            None => {
                out.u8(0);
                out.bytes(&blob.bytes);
            }
            Some(shared) => {
                out.u8(1);
                out.u64(shared.object_id);
                out.u64(shared.offset);
                out.u64(shared.size);
                out.u64(shared.backing_size);
                out.u32(shared.permission);
            }
        }
    }
}

fn decode_ool_memory(inp: &mut WireIn) -> Option<Vec<OolMemoryBlob>> {
    let count = inp.u32()? as usize;
    if count > 100_000 {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = inp.u32()?;
        let copy = inp.u8()?;
        let kind = inp.u8()?;
        let shared = match inp.u8()? {
            0 => None,
            1 => Some(SharedMemoryEntry {
                object_id: inp.u64()?,
                offset: inp.u64()?,
                size: inp.u64()?,
                backing_size: inp.u64()?,
                permission: inp.u32()?,
            }),
            _ => return None,
        };
        let bytes = if shared.is_some() { Vec::new() } else { inp.bytes()? };
        out.push(OolMemoryBlob {
            offset,
            copy,
            kind,
            bytes,
            shared,
        });
    }
    Some(out)
}

fn encode_shared_memory_request(req: &SharedMemoryRequest) -> Vec<u8> {
    let mut out = WireOut::new();
    match req.op {
        SharedMemoryOp::Allocate { size } => {
            out.u8(0);
            out.u64(size);
        }
        SharedMemoryOp::Open { object_id } => {
            out.u8(1);
            out.u64(object_id);
        }
        SharedMemoryOp::RegisterEntry { gid, entry } => {
            out.u8(2);
            out.u64(gid);
            out.u64(entry.object_id);
            out.u64(entry.offset);
            out.u64(entry.size);
            out.u64(entry.backing_size);
            out.u32(entry.permission);
        }
        SharedMemoryOp::LookupEntry { gid } => {
            out.u8(3);
            out.u64(gid);
        }
    }
    out.0
}

fn decode_shared_memory_request(data: &[u8]) -> Option<SharedMemoryRequest> {
    let mut inp = WireIn::new(data);
    let op = match inp.u8()? {
        0 => SharedMemoryOp::Allocate {
            size: inp.u64()?,
        },
        1 => SharedMemoryOp::Open {
            object_id: inp.u64()?,
        },
        2 => SharedMemoryOp::RegisterEntry {
            gid: inp.u64()?,
            entry: SharedMemoryEntry {
                object_id: inp.u64()?,
                offset: inp.u64()?,
                size: inp.u64()?,
                backing_size: inp.u64()?,
                permission: inp.u32()?,
            },
        },
        3 => SharedMemoryOp::LookupEntry {
            gid: inp.u64()?,
        },
        _ => return None,
    };
    Some(SharedMemoryRequest { op })
}

fn encode_shared_memory_response(resp: &SharedMemoryResponse) -> Vec<u8> {
    let mut out = WireOut::new();
    out.u64(resp.status);
    out.u64(resp.object_id);
    out.u64(resp.backing_size);
    match resp.entry {
        None => out.u8(0),
        Some(entry) => {
            out.u8(1);
            out.u64(entry.object_id);
            out.u64(entry.offset);
            out.u64(entry.size);
            out.u64(entry.backing_size);
            out.u32(entry.permission);
        }
    }
    out.0
}

fn decode_shared_memory_response(data: &[u8]) -> Option<SharedMemoryResponse> {
    let mut inp = WireIn::new(data);
    let status = inp.u64()?;
    let object_id = inp.u64()?;
    let backing_size = inp.u64()?;
    let entry = match inp.u8()? {
        0 => None,
        1 => Some(SharedMemoryEntry {
            object_id: inp.u64()?,
            offset: inp.u64()?,
            size: inp.u64()?,
            backing_size: inp.u64()?,
            permission: inp.u32()?,
        }),
        _ => return None,
    };
    Some(SharedMemoryResponse {
        status,
        object_id,
        backing_size,
        entry,
    })
}

fn encode_ool_ports(out: &mut WireOut, arrays: &[OolPortsArray]) {
    out.u32(arrays.len() as u32);
    for arr in arrays {
        out.u32(arr.offset);
        out.u32(arr.disposition);
        out.u8(arr.copy);
        out.u8(arr.kind);
        out.u32(arr.entries.len() as u32);
        for entry in &arr.entries {
            match entry {
                OolPortRef::Null => out.u8(0),
                OolPortRef::Dead => out.u8(1),
                OolPortRef::Gid(gid) => {
                    out.u8(2);
                    out.u64(*gid);
                }
                OolPortRef::Local(id) => {
                    out.u8(3);
                    out.u64(*id);
                }
            }
        }
    }
}

fn decode_ool_ports(inp: &mut WireIn) -> Option<Vec<OolPortsArray>> {
    let count = inp.u32()? as usize;
    if count > 100_000 {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = inp.u32()?;
        let disposition = inp.u32()?;
        let copy = inp.u8()?;
        let kind = inp.u8()?;
        let entries_len = inp.u32()? as usize;
        if entries_len > 1_000_000 {
            return None;
        }
        let mut entries = Vec::with_capacity(entries_len);
        for _ in 0..entries_len {
            match inp.u8()? {
                0 => entries.push(OolPortRef::Null),
                1 => entries.push(OolPortRef::Dead),
                2 => entries.push(OolPortRef::Gid(inp.u64()?)),
                3 => entries.push(OolPortRef::Local(inp.u64()?)),
                _ => return None,
            }
        }
        out.push(OolPortsArray {
            offset,
            disposition,
            copy,
            kind,
            entries,
        });
    }
    Some(out)
}

fn encode_shmem_writes(out: &mut WireOut, writes: &[ShmemWrite]) {
    out.u32(writes.len() as u32);
    for write in writes {
        out.u64(write.gid);
        out.bytes(&write.bytes);
    }
}

fn decode_shmem_writes(inp: &mut WireIn) -> Option<Vec<ShmemWrite>> {
    let count = inp.u32()? as usize;
    if count > 100_000 {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(ShmemWrite {
            gid: inp.u64()?,
            bytes: inp.bytes()?,
        });
    }
    Some(out)
}

fn encode_outgoing(msg: &OutgoingMessage) -> Vec<u8> {
    let mut out = WireOut::new();
    out.u64(msg.dest_gid);
    out.u32(msg.dest_disposition);
    match msg.reply_gid {
        Some(gid) => {
            out.u8(1);
            out.u64(gid);
        }
        None => {
            out.u8(0);
            out.u64(0);
        }
    }
    out.u32(msg.reply_disposition);
    match msg.voucher_gid {
        Some(gid) => {
            out.u8(1);
            out.u64(gid);
        }
        None => {
            out.u8(0);
            out.u64(0);
        }
    }
    out.u32(msg.header_bits);
    out.i32(msg.header_id);
    out.bytes(&msg.bytes);
    encode_descriptors(&mut out, &msg.descriptors);
    out.u32(msg.move_receive_gids.len() as u32);
    for gid in &msg.move_receive_gids {
        out.u64(*gid);
    }
    out.i32(msg.source_pid);
    out.u32(msg.source_uid);
    out.u32(msg.source_euid);
    for value in &msg.source_audit_token {
        out.u32(*value);
    }
    out.u32(msg.source_security_token[0]);
    out.u32(msg.source_security_token[1]);
    encode_ool_memory(&mut out, &msg.ool_memory);
    encode_ool_ports(&mut out, &msg.ool_ports);
    encode_shmem_writes(&mut out, &msg.shmem_writes);
    out.0
}

fn decode_outgoing(data: &[u8]) -> Option<OutgoingMessage> {
    let mut inp = WireIn::new(data);
    let dest_gid = inp.u64()?;
    let dest_disposition = inp.u32()?;
    let _has_reply = inp.u8()?;
    let reply_gid = inp.u64()?;
    let reply_disposition = inp.u32()?;
    let _has_voucher = inp.u8()?;
    let voucher_gid = inp.u64()?;
    let header_bits = inp.u32()?;
    let header_id = inp.i32()?;
    let bytes = inp.bytes()?;
    let descriptors = decode_descriptors(&mut inp)?;
    let moves = inp.u32()? as usize;
    if moves > 100_000 {
        return None;
    }
    let mut move_receive_gids = Vec::with_capacity(moves);
    for _ in 0..moves {
        move_receive_gids.push(inp.u64()?);
    }
    let source_pid = inp.i32()?;
    let source_uid = inp.u32()?;
    let source_euid = inp.u32()?;
    let mut source_audit_token = [0u32; 8];
    for slot in &mut source_audit_token {
        *slot = inp.u32()?;
    }
    let source_security_token = [inp.u32()?, inp.u32()?];
    let ool_memory = decode_ool_memory(&mut inp)?;
    let ool_ports = decode_ool_ports(&mut inp)?;
    let shmem_writes = decode_shmem_writes(&mut inp)?;
    Some(OutgoingMessage {
        dest_gid,
        dest_disposition,
        reply_gid: (_has_reply != 0).then_some(reply_gid),
        reply_disposition,
        voucher_gid: (_has_voucher != 0).then_some(voucher_gid),
        header_bits,
        header_id,
        bytes,
        descriptors,
        ool_memory,
        ool_ports,
        move_receive_gids,
        shmem_writes,
        source_pid,
        source_uid,
        source_euid,
        source_audit_token,
        source_security_token,
    })
}

fn encode_incoming(msg: &IncomingMessage) -> Vec<u8> {
    let mut out = WireOut::new();
    out.u64(msg.dest_gid);
    out.u32(msg.dest_disposition);
    match msg.reply_gid {
        Some(gid) => {
            out.u8(1);
            out.u64(gid);
        }
        None => {
            out.u8(0);
            out.u64(0);
        }
    }
    out.u32(msg.reply_disposition);
    match msg.voucher_gid {
        Some(gid) => {
            out.u8(1);
            out.u64(gid);
        }
        None => {
            out.u8(0);
            out.u64(0);
        }
    }
    out.u32(msg.header_bits);
    out.i32(msg.header_id);
    out.bytes(&msg.bytes);
    encode_descriptors(&mut out, &msg.descriptors);
    out.i32(msg.source_pid);
    out.u32(msg.source_uid);
    out.u32(msg.source_euid);
    for value in &msg.source_audit_token {
        out.u32(*value);
    }
    out.u32(msg.source_security_token[0]);
    out.u32(msg.source_security_token[1]);
    encode_ool_memory(&mut out, &msg.ool_memory);
    encode_ool_ports(&mut out, &msg.ool_ports);
    encode_shmem_writes(&mut out, &msg.shmem_writes);
    out.0
}

fn decode_incoming(data: &[u8]) -> Option<IncomingMessage> {
    let mut inp = WireIn::new(data);
    let dest_gid = inp.u64()?;
    let dest_disposition = inp.u32()?;
    let has_reply = inp.u8()?;
    let reply_gid = inp.u64()?;
    let reply_disposition = inp.u32()?;
    let has_voucher = inp.u8()?;
    let voucher_gid = inp.u64()?;
    let header_bits = inp.u32()?;
    let header_id = inp.i32()?;
    let bytes = inp.bytes()?;
    let descriptors = decode_descriptors(&mut inp)?;
    let source_pid = inp.i32()?;
    let source_uid = inp.u32()?;
    let source_euid = inp.u32()?;
    let mut source_audit_token = [0u32; 8];
    for slot in &mut source_audit_token {
        *slot = inp.u32()?;
    }
    let source_security_token = [inp.u32()?, inp.u32()?];
    let ool_memory = decode_ool_memory(&mut inp)?;
    let ool_ports = decode_ool_ports(&mut inp)?;
    let shmem_writes = decode_shmem_writes(&mut inp)?;
    Some(IncomingMessage {
        dest_gid,
        dest_disposition,
        reply_gid: (has_reply != 0).then_some(reply_gid),
        reply_disposition,
        voucher_gid: (has_voucher != 0).then_some(voucher_gid),
        header_bits,
        header_id,
        bytes,
        descriptors,
        ool_memory,
        ool_ports,
        shmem_writes,
        source_pid,
        source_uid,
        source_euid,
        source_audit_token,
        source_security_token,
    })
}

fn encode_bootstrap_request(req: &BootstrapRequest) -> Vec<u8> {
    let mut out = WireOut::new();
    let op = match req.op {
        BootstrapOp::Register => 0u8,
        BootstrapOp::Unregister => 1,
        BootstrapOp::LookUp => 2,
        BootstrapOp::LookUp2 => 3,
        BootstrapOp::CheckIn => 4,
        BootstrapOp::CheckIn2 => 5,
        BootstrapOp::GetPpid => 6,
    };
    out.u8(op);
    out.u32(req.scope_uid);
    out.u32(req.session_id);
    out.string(&req.name);
    out.u64(req.gid);
    out.i32(req.caller_pid);
    out.i32(req.target_pid);
    out.u64(req.flags);
    out.0
}

fn decode_bootstrap_request(data: &[u8]) -> Option<BootstrapRequest> {
    let mut inp = WireIn::new(data);
    let op = match inp.u8()? {
        0 => BootstrapOp::Register,
        1 => BootstrapOp::Unregister,
        2 => BootstrapOp::LookUp,
        3 => BootstrapOp::LookUp2,
        4 => BootstrapOp::CheckIn,
        5 => BootstrapOp::CheckIn2,
        6 => BootstrapOp::GetPpid,
        _ => return None,
    };
    let scope_uid = inp.u32()?;
    let session_id = inp.u32()?;
    let name = inp.string()?;
    let gid = inp.u64()?;
    let caller_pid = inp.i32()?;
    let target_pid = inp.i32()?;
    let flags = inp.u64()?;
    Some(BootstrapRequest {
        op,
        scope_uid,
        session_id,
        name,
        gid,
        caller_pid,
        target_pid,
        flags,
    })
}

fn encode_bootstrap_response(resp: &BootstrapResponse) -> Vec<u8> {
    let mut out = WireOut::new();
    out.u64(resp.status);
    out.u64(resp.gid);
    out.i32(resp.pid);
    out.0
}

fn decode_bootstrap_response(data: &[u8]) -> Option<BootstrapResponse> {
    let mut inp = WireIn::new(data);
    Some(BootstrapResponse {
        status: inp.u64()?,
        gid: inp.u64()?,
        pid: inp.i32()?,
    })
}

fn encode_iokit_request(req: &IokitMigRequest) -> Vec<u8> {
    let mut out = WireOut::new();
    out.bytes(&req.request);
    out.u32(req.port_bindings.len() as u32);
    for binding in &req.port_bindings {
        out.u32(binding.offset);
        out.u64(binding.gid);
    }
    out.u32(req.ool_inputs.len() as u32);
    for blob in &req.ool_inputs {
        out.bytes(blob);
    }
    out.0
}

fn decode_iokit_request(data: &[u8]) -> Option<IokitMigRequest> {
    let mut inp = WireIn::new(data);
    let request = inp.bytes()?;
    let count = inp.u32()? as usize;
    if count > 256 {
        return None;
    }
    let mut port_bindings = Vec::with_capacity(count);
    for _ in 0..count {
        port_bindings.push(macsandbox_kernel::mach_bridge::IokitPortBinding {
            offset: inp.u32()?,
            gid: inp.u64()?,
        });
    }
    let ool_count = inp.u32()? as usize;
    if ool_count > 1024 {
        return None;
    }
    let mut ool_inputs = Vec::with_capacity(ool_count);
    for _ in 0..ool_count {
        ool_inputs.push(inp.bytes()?);
    }
    Some(IokitMigRequest {
        request,
        port_bindings,
        ool_inputs,
    })
}

fn encode_iokit_reply(reply: &IokitMigReply) -> Vec<u8> {
    let mut out = WireOut::new();
    out.bytes(&reply.reply);
    out.u32(reply.ool_blobs.len() as u32);
    for (address, blob) in &reply.ool_blobs {
        out.u64(*address);
        out.bytes(blob);
    }
    out.u32(reply.mappings.len() as u32);
    for mapping in &reply.mappings {
        out.u64(mapping.address);
        out.u64(mapping.size);
        out.u64(mapping.backing_size);
        out.u64(mapping.object_id);
        out.u64(mapping.offset);
        out.u32(mapping.permission);
    }
    out.0
}

fn decode_iokit_reply(data: &[u8]) -> Option<IokitMigReply> {
    let mut inp = WireIn::new(data);
    let reply = inp.bytes()?;
    let count = inp.u32()? as usize;
    if count > 1024 {
        return None;
    }
    let mut ool_blobs = Vec::with_capacity(count);
    for _ in 0..count {
        let address = inp.u64()?;
        let blob = inp.bytes()?;
        ool_blobs.push((address, blob));
    }
    let mapping_count = inp.u32()? as usize;
    if mapping_count > 4096 {
        return None;
    }
    let mut mappings = Vec::with_capacity(mapping_count);
    for _ in 0..mapping_count {
        mappings.push(macsandbox_iokit::IoGpuMapping {
            address: inp.u64()?,
            size: inp.u64()?,
            backing_size: inp.u64()?,
            object_id: inp.u64()?,
            offset: inp.u64()?,
            permission: inp.u32()?,
        });
    }
    Some(IokitMigReply {
        reply,
        ool_blobs,
        mappings,
    })
}

fn encode_iokit_trap_request(req: &IokitTrapRequest) -> Vec<u8> {
    let mut out = WireOut::new();
    out.u32(req.connection_port);
    out.u32(req.trap_index);
    out.u64(req.surface_id);
    out.u64(req.arg);
    out.0
}

fn decode_iokit_trap_request(data: &[u8]) -> Option<IokitTrapRequest> {
    let mut inp = WireIn::new(data);
    Some(IokitTrapRequest {
        connection_port: inp.u32()?,
        trap_index: inp.u32()?,
        surface_id: inp.u64()?,
        arg: inp.u64()?,
    })
}

fn encode_iokit_trap_reply(reply: &IokitTrapReply) -> Vec<u8> {
    let mut out = WireOut::new();
    out.u32(reply.status);
    out.u32(reply.seed);
    out.0
}

fn decode_iokit_trap_reply(data: &[u8]) -> Option<IokitTrapReply> {
    let mut inp = WireIn::new(data);
    Some(IokitTrapReply {
        status: inp.u32()?,
        seed: inp.u32()?,
    })
}

fn encode_notify_request(req: &NotifyRpcRequest) -> Vec<u8> {
    let mut out = WireOut::new();
    out.i32(req.pid);
    out.u32(req.uid);
    out.u32(req.euid);
    match req.port_gid {
        Some(gid) => {
            out.u8(1);
            out.u64(gid);
        }
        None => {
            out.u8(0);
            out.u64(0);
        }
    }
    out.bytes(&req.bytes);
    out.0
}

fn decode_notify_request(data: &[u8]) -> Option<NotifyRpcRequest> {
    let mut inp = WireIn::new(data);
    let pid = inp.i32()?;
    let uid = inp.u32()?;
    let euid = inp.u32()?;
    let has_port = inp.u8()? != 0;
    let port_gid = inp.u64()?;
    let bytes = inp.bytes()?;
    Some(NotifyRpcRequest {
        node: 0,
        pid,
        uid,
        euid,
        bytes,
        port_gid: has_port.then_some(port_gid),
    })
}

fn decode_notify_response(data: &[u8]) -> Option<NotifyRpcResponse> {
    let mut inp = WireIn::new(data);
    let status = inp.u32()?;
    let reply = inp.bytes()?;
    Some(NotifyRpcResponse {
        status,
        reply: (!reply.is_empty()).then_some(reply),
    })
}

fn encode_log_request(req: &LogRpcRequest) -> Vec<u8> {
    let mut out = WireOut::new();
    out.i32(req.pid);
    out.u32(req.uid);
    out.u32(req.euid);
    out.u8(req.kind);
    out.bytes(&req.bytes);
    out.0
}

fn decode_log_request(data: &[u8]) -> Option<LogRpcRequest> {
    let mut inp = WireIn::new(data);
    let pid = inp.i32()?;
    let uid = inp.u32()?;
    let euid = inp.u32()?;
    let kind = inp.u8()?;
    let bytes = inp.bytes()?;
    Some(LogRpcRequest {
        pid,
        uid,
        euid,
        kind,
        bytes,
    })
}

fn encode_log_response(resp: &LogRpcResponse) -> Vec<u8> {
    let mut out = WireOut::new();
    out.u32(resp.status);
    out.0
}

fn decode_log_response(data: &[u8]) -> Option<LogRpcResponse> {
    let mut inp = WireIn::new(data);
    Some(LogRpcResponse {
        status: inp.u32()?,
    })
}

/// Records one log RPC in the shared ring and mirrors it to the optional
/// host file/stderr sinks. Returns the RPC status (0 = accepted).
fn apply_log(state: &mut BrokerState, sender_node: u32, req: &LogRpcRequest) -> u32 {
    let record = if req.kind == LOG_KIND_MACH {
        state.log.record_mach(
            sender_node,
            req.pid,
            req.uid,
            req.euid,
            &req.bytes,
        )
    } else {
        state.log.record_datagram(
            sender_node,
            req.pid,
            req.uid,
            req.euid,
            &req.bytes,
        )
    };
    if state.log_file.is_some() || state.log_stderr {
        let line = LogStore::format_record(&record);
        if let Some(path) = &state.log_file
            && let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
        {
            let _ = writeln!(file, "{line}");
        }
        if state.log_stderr {
            eprintln!("[syslog] {line}");
        }
    }
    0
}

fn encode_cfprefs_request(req: &CfPrefsRpcRequest) -> Vec<u8> {
    let mut out = WireOut::new();
    out.i32(req.pid);
    out.u32(req.uid);
    out.u32(req.euid);
    out.i32(req.header_id);
    out.bytes(&req.bytes);
    out.u32(req.port_gids.len() as u32);
    for gid in &req.port_gids {
        match gid {
            Some(gid) => {
                out.u8(1);
                out.u64(*gid);
            }
            None => {
                out.u8(0);
                out.u64(0);
            }
        }
    }
    out.u32(req.ool_memory.len() as u32);
    for blob in &req.ool_memory {
        out.bytes(blob);
    }
    out.0
}

fn decode_cfprefs_request(node: u32, data: &[u8]) -> Option<CfPrefsRpcRequest> {
    let mut inp = WireIn::new(data);
    let pid = inp.i32()?;
    let uid = inp.u32()?;
    let euid = inp.u32()?;
    let header_id = inp.i32()?;
    let bytes = inp.bytes()?;
    let gid_count = inp.u32()? as usize;
    if gid_count > 1024 {
        return None;
    }
    let mut port_gids = Vec::with_capacity(gid_count);
    for _ in 0..gid_count {
        let present = inp.u8()? != 0;
        let gid = inp.u64()?;
        port_gids.push(present.then_some(gid));
    }
    let ool_count = inp.u32()? as usize;
    if ool_count > 1024 {
        return None;
    }
    let mut ool_memory = Vec::with_capacity(ool_count);
    for _ in 0..ool_count {
        ool_memory.push(inp.bytes()?);
    }
    Some(CfPrefsRpcRequest {
        node,
        pid,
        uid,
        euid,
        header_id,
        bytes,
        port_gids,
        ool_memory,
    })
}

fn encode_cfprefs_response(resp: &CfPrefsRpcResponse) -> Vec<u8> {
    let mut out = WireOut::new();
    out.u32(resp.status);
    match &resp.reply {
        Some(reply) => {
            out.u8(1);
            out.bytes(reply);
        }
        None => {
            out.u8(0);
            out.bytes(&[]);
        }
    }
    out.0
}

fn decode_cfprefs_response(data: &[u8]) -> Option<CfPrefsRpcResponse> {
    let mut inp = WireIn::new(data);
    let status = inp.u32()?;
    let has_reply = inp.u8()? != 0;
    let reply = inp.bytes()?;
    Some(CfPrefsRpcResponse {
        status,
        reply: has_reply.then_some(reply),
    })
}

#[allow(clippy::too_many_arguments)]
fn encode_rpc_envelope(
    pid: i32,
    uid: u32,
    euid: u32,
    header_id: i32,
    bytes: &[u8],
    port_gids: &[Option<u64>],
    ool_memory: &[Vec<u8>],
) -> Vec<u8> {
    let mut out = WireOut::new();
    out.i32(pid);
    out.u32(uid);
    out.u32(euid);
    out.i32(header_id);
    out.bytes(bytes);
    out.u32(port_gids.len() as u32);
    for gid in port_gids {
        match gid {
            Some(gid) => {
                out.u8(1);
                out.u64(*gid);
            }
            None => {
                out.u8(0);
                out.u64(0);
            }
        }
    }
    out.u32(ool_memory.len() as u32);
    for blob in ool_memory {
        out.bytes(blob);
    }
    out.0
}

struct RpcEnvelope {
    pid: i32,
    uid: u32,
    euid: u32,
    header_id: i32,
    bytes: Vec<u8>,
    port_gids: Vec<Option<u64>>,
    ool_memory: Vec<Vec<u8>>,
}

fn decode_rpc_envelope(data: &[u8]) -> Option<RpcEnvelope> {
    let mut inp = WireIn::new(data);
    let pid = inp.i32()?;
    let uid = inp.u32()?;
    let euid = inp.u32()?;
    let header_id = inp.i32()?;
    let bytes = inp.bytes()?;
    let gid_count = inp.u32()? as usize;
    if gid_count > 1024 {
        return None;
    }
    let mut port_gids = Vec::with_capacity(gid_count);
    for _ in 0..gid_count {
        let present = inp.u8()? != 0;
        let gid = inp.u64()?;
        port_gids.push(present.then_some(gid));
    }
    let ool_count = inp.u32()? as usize;
    if ool_count > 1024 {
        return None;
    }
    let mut ool_memory = Vec::with_capacity(ool_count);
    for _ in 0..ool_count {
        ool_memory.push(inp.bytes()?);
    }
    Some(RpcEnvelope {
        pid,
        uid,
        euid,
        header_id,
        bytes,
        port_gids,
        ool_memory,
    })
}

fn encode_rpc_response(
    status: u32,
    reply: Option<&[u8]>,
    follow_ups: &[Vec<u8>],
) -> Vec<u8> {
    let mut out = WireOut::new();
    out.u32(status);
    match reply {
        Some(reply) => {
            out.u8(1);
            out.bytes(reply);
        }
        None => {
            out.u8(0);
            out.bytes(&[]);
        }
    }
    out.u32(follow_ups.len() as u32);
    for follow_up in follow_ups {
        out.bytes(follow_up);
    }
    out.0
}

type DecodedRpcResponse = (u32, Option<Vec<u8>>, Vec<Vec<u8>>);

fn decode_rpc_response(data: &[u8]) -> Option<DecodedRpcResponse> {
    let mut inp = WireIn::new(data);
    let status = inp.u32()?;
    let has_reply = inp.u8()? != 0;
    let reply = inp.bytes()?;
    let follow_up_count = inp.u32()? as usize;
    if follow_up_count > 1024 {
        return None;
    }
    let mut follow_ups = Vec::with_capacity(follow_up_count);
    for _ in 0..follow_up_count {
        follow_ups.push(inp.bytes()?);
    }
    Some((status, has_reply.then_some(reply), follow_ups))
}

fn write_frame(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
    let len = payload.len() as u32;
    stream.write_all(&len.to_le_bytes())?;
    stream.write_all(payload)?;
    stream.flush()
}

fn read_frame(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes).ok()?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len == 0 || len > MAX_FRAME {
        return None;
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).ok()?;
    Some(buf)
}

// ---------------------------------------------------------------------------
// Broker
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ServiceKey {
    uid: u32,
    session_id: u32,
    name: String,
}

#[derive(Debug, Clone)]
struct ServiceEntry {
    gid: u64,
    owner_node: u32,
    pid: i32,
    checked_in: bool,
}

#[derive(Debug)]
struct SharedObjectRecord {
    /// Canonical host handle kept by the broker so the named section lives as
    /// long as the object is registered (even if a worker unmaps its source).
    _section: SharedSection,
    size: u64,
    owner_node: u32,
}

#[derive(Debug, Clone, Copy)]
struct SharedEntryRecord {
    entry: SharedMemoryEntry,
    owner_node: u32,
}

/// Broker-hosted shared-memory object/entry registry. Object ids are unique
/// 64-bit session tokens; each maps to a Windows named section (or the host
/// backend's equivalent) whose name derives from the id.
struct SharedMemoryBroker {
    next_id: u64,
    objects: BTreeMap<u64, SharedObjectRecord>,
    entries: BTreeMap<u64, SharedEntryRecord>,
}

impl SharedMemoryBroker {
    fn new() -> Self {
        static BROKER_SEQ: AtomicU64 = AtomicU64::new(1);
        let pid = u64::from(std::process::id());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let sequence = BROKER_SEQ.fetch_add(1, Ordering::Relaxed);
        let seed = (pid.rotate_left(32)
            ^ nanos.wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ sequence.wrapping_mul(0x517c_c1b7_2722_0a95)
            ^ 0x7368_6d2d_6272_6b72)
            | 1;
        Self {
            next_id: seed.max(1),
            objects: BTreeMap::new(),
            entries: BTreeMap::new(),
        }
    }

    fn allocate(&mut self, size: u64, owner_node: u32) -> Result<(u64, u64), u64> {
        let backing_size = section_size(size)
            .filter(|v| *v <= MAX_SHARED_OBJECT_SIZE)
            .ok_or(KERN_INVALID_ARGUMENT)?;
        for _ in 0..4096 {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(2).max(1);
            if id == 0 || self.objects.contains_key(&id) {
                continue;
            }
            match SharedSection::create(id, backing_size) {
                Ok(section) => {
                    self.objects.insert(
                        id,
                        SharedObjectRecord {
                            _section: section,
                            size: backing_size,
                            owner_node,
                        },
                    );
                    return Ok((id, backing_size));
                }
                Err(SharedMemError::AlreadyExists(_)) => continue,
                Err(_) => return Err(KERN_INVALID_ARGUMENT),
            }
        }
        Err(KERN_INVALID_ARGUMENT)
    }

    fn open(&self, object_id: u64) -> Option<u64> {
        self.objects.get(&object_id).map(|record| record.size)
    }

    fn register_entry(&mut self, gid: u64, entry: SharedMemoryEntry, owner_node: u32) -> bool {
        let Some(object) = self.objects.get(&entry.object_id) else {
            return false;
        };
        let Some(end) = entry.offset.checked_add(entry.size) else {
            return false;
        };
        if entry.object_id == 0
            || entry.size == 0
            || entry.backing_size != object.size
            || end > object.size
        {
            return false;
        }
        self.entries.insert(
            gid,
            SharedEntryRecord {
                entry,
                owner_node,
            },
        );
        true
    }

    fn lookup_entry(&self, gid: u64) -> Option<SharedMemoryEntry> {
        self.entries.get(&gid).map(|record| record.entry)
    }

    fn handle(&mut self, sender_node: u32, request: SharedMemoryRequest) -> SharedMemoryResponse {
        match request.op {
            SharedMemoryOp::Allocate { size } => match self.allocate(size, sender_node) {
                Ok((object_id, backing_size)) => SharedMemoryResponse {
                    status: KERN_SUCCESS,
                    object_id,
                    backing_size,
                    entry: None,
                },
                Err(status) => SharedMemoryResponse {
                    status,
                    ..Default::default()
                },
            },
            SharedMemoryOp::Open { object_id } => match self.open(object_id) {
                Some(backing_size) => SharedMemoryResponse {
                    status: KERN_SUCCESS,
                    object_id,
                    backing_size,
                    entry: None,
                },
                None => SharedMemoryResponse {
                    status: KERN_INVALID_ARGUMENT,
                    ..Default::default()
                },
            },
            SharedMemoryOp::RegisterEntry { gid, entry } => {
                let status = if self.register_entry(gid, entry, sender_node) {
                    KERN_SUCCESS
                } else {
                    KERN_INVALID_ARGUMENT
                };
                SharedMemoryResponse {
                    status,
                    ..Default::default()
                }
            }
            SharedMemoryOp::LookupEntry { gid } => {
                let entry = self.lookup_entry(gid);
                SharedMemoryResponse {
                    status: if entry.is_some() {
                        KERN_SUCCESS
                    } else {
                        KERN_INVALID_ARGUMENT
                    },
                    entry,
                    ..Default::default()
                }
            }
        }
    }

    /// Removes a dead worker's entry metadata and any object it owned that is
    /// no longer referenced by another entry or a live IOSurface.
    fn release_node(&mut self, node: u32, surface_uses: impl Fn(u64) -> bool) {
        self.entries.retain(|_, record| record.owner_node != node);
        let mut remove = Vec::new();
        for (id, record) in &self.objects {
            if record.owner_node != node {
                continue;
            }
            let referenced_by_entry = self
                .entries
                .values()
                .any(|entry| entry.entry.object_id == *id);
            if !referenced_by_entry && !surface_uses(*id) {
                remove.push(*id);
            }
        }
        for id in remove {
            self.objects.remove(&id);
        }
    }

    fn object_count(&self) -> usize {
        self.objects.len()
    }

    fn entry_count(&self) -> usize {
        self.entries.len()
    }
}

struct BrokerConn {
    writer: Arc<Mutex<TcpStream>>,
}

struct BrokerState {
    token: String,
    conns: BTreeMap<u32, BrokerConn>,
    owner_overrides: HashMap<u64, u32>,
    services: HashMap<ServiceKey, ServiceEntry>,
    generation: u64,
    /// Shared IOKit registry/MIG service used by every worker.
    iokit: macsandbox_iokit::Iokit,
    /// Broker-allocated handles replacing worker-local wake ports in IOKit
    /// requests, plus the reverse mapping used when delivering notifications.
    wake_handles: HashMap<u32, u64>,
    wake_gid_handles: HashMap<u64, u32>,
    next_wake_handle: u32,
    /// Shared synthetic notification center state.
    notify: NotifyCenter,
    /// Shared synthetic system log ring (`/var/run/syslog` + system.logger).
    log: LogStore,
    log_file: Option<PathBuf>,
    log_stderr: bool,
    /// Shared synthetic cfprefsd preference store/protocol handler.
    cfprefs: crate::cfprefs::CfPrefsService,
    /// launchd's root bootstrap/XPC port gid, published by the pid-1 worker
    /// so independent top-level clients can reach the system bootstrap port.
    root_bootstrap_gid: u64,
    /// Shared synthetic OpenDirectory/libinfo service.
    opendirectory: crate::opendirectory::OpenDirectoryService,
    /// Shared synthetic SecurityServer/securityd service.
    security: crate::security_server::SecurityService,
    /// Broker-hosted cross-process shared memory objects and entry metadata.
    shared_memory: SharedMemoryBroker,
    /// STUB(display-sidecar): host display consumer/presenter state.
    /// IOMobileFramebuffer user-client methods are mirrored into this sidecar
    /// through [`Self::sync_framebuffer_events`].
    display: DisplaySidecar,
    /// Sidecar display-pipe transaction opened by the mirrored IOMFB
    /// `SwapBegin` and completed by `SwapEnd`.
    framebuffer_transaction: Option<u32>,
}

impl BrokerState {
    fn owner_of(&self, gid: u64) -> u32 {
        self.owner_overrides
            .get(&gid)
            .copied()
            .unwrap_or_else(|| gid_node(gid))
    }

    fn wake_handle_for_gid(&mut self, gid: u64) -> u32 {
        if let Some(&handle) = self.wake_gid_handles.get(&gid) {
            return handle;
        }
        let handle = self.next_wake_handle;
        self.next_wake_handle = self.next_wake_handle.wrapping_add(1);
        if self.next_wake_handle < IOKIT_WAKE_HANDLE_BASE {
            self.next_wake_handle = IOKIT_WAKE_HANDLE_BASE;
        }
        self.wake_handles.insert(handle, gid);
        self.wake_gid_handles.insert(gid, handle);
        handle
    }

    fn rewrite_iokit_request(&mut self, request: &IokitMigRequest) -> Vec<u8> {
        let mut bytes = request.request.clone();
        for binding in &request.port_bindings {
            let off = binding.offset as usize;
            if off + 4 > bytes.len() {
                continue;
            }
            let handle = self.wake_handle_for_gid(binding.gid);
            bytes[off..off + 4].copy_from_slice(&handle.to_le_bytes());
        }
        bytes
    }

    fn drop_wake_handles_for_node(&mut self, node: u32) {
        let handles: Vec<u32> = self
            .wake_handles
            .iter()
            .filter(|(_, gid)| self.owner_of(**gid) == node)
            .map(|(handle, _)| *handle)
            .collect();
        if handles.is_empty() {
            return;
        }
        for handle in &handles {
            if let Some(gid) = self.wake_handles.remove(handle) {
                self.wake_gid_handles.remove(&gid);
            }
        }
        self.iokit.release_wake_ports(&handles);
    }

    fn forget_wake_port(&mut self, gid: u64) {
        if let Some(handle) = self.wake_gid_handles.remove(&gid) {
            self.wake_handles.remove(&handle);
            self.iokit.release_wake_port(handle);
        }
    }

    /// Allocates host backing for surfaces and synthetic IOGPU resources
    /// created by the shared IOKit state, registers any surface memory-entry
    /// ports, and returns the IOGPU mappings the requesting worker should
    /// install into its guest address space.
    fn ensure_iokit_shared_state(
        &mut self,
        owner_node: u32,
    ) -> Vec<macsandbox_iokit::IoGpuMapping> {
        let missing = self.iokit.surfaces_needing_backing();
        for (surface_id, logical_size) in missing {
            let logical_size = logical_size.max(1);
            let alloc = logical_size
                .saturating_add(macsandbox_iokit::mig::iosurface::SURFACE_BACKING_PADDING);
            let Ok((object_id, backing_size)) = self.shared_memory.allocate(alloc, owner_node)
            else {
                continue;
            };
            let _ = self.iokit.set_surface_backing(
                surface_id,
                object_id,
                logical_size,
                backing_size,
            );
            if let Some(surface) = self.iokit.surfaces().get(&surface_id)
                && let Ok(mut view) =
                    MappedSection::open_read_write(object_id, backing_size as usize)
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
            let gid = iokit_gid(entry.port);
            let _ = self.shared_memory.register_entry(
                gid,
                SharedMemoryEntry {
                    object_id: entry.object_id,
                    offset: entry.offset,
                    size: entry.size,
                    backing_size: entry.backing_size,
                    permission: entry.permission,
                },
                // Surface objects/entries are shared IOKit namespace objects;
                // they outlive an individual creator worker while the surface
                // itself remains in the shared registry.
                0,
            );
        }
        // STUB(metal/iogpu): shared backing for accelerator resources and the
        // event/stamp page, allocated from the same broker section store.
        let missing_resources = self.iokit.iogpu_resources_needing_backing();
        for (resource_id, logical_size) in missing_resources {
            let logical_size = logical_size.max(1);
            let Ok((object_id, backing_size)) = self.shared_memory.allocate(logical_size, owner_node)
            else {
                continue;
            };
            let _ = self.iokit.set_iogpu_resource_backing(
                resource_id,
                object_id,
                backing_size,
            );
        }
        if let Some(logical_size) = self.iokit.iogpu_stamps_needing_backing() {
            let logical_size = logical_size.max(1);
            if let Ok((object_id, backing_size)) = self.shared_memory.allocate(logical_size, owner_node) {
                let _ = self.iokit.set_iogpu_stamps_backing(object_id, backing_size);
            }
        }
        let mut mappings = self.iokit.surface_mappings();
        mappings.extend(self.iokit.take_iogpu_mappings());
        mappings
    }

    /// STUB(display-sidecar): feeds the live IOSurface metadata and
    /// broker-allocated shared-section ids into the host display sidecar.
    fn sync_display_surfaces(&mut self) -> usize {
        let surfaces: Vec<macsandbox_iokit::Surface> =
            self.iokit.surfaces().values().cloned().collect();
        self.display.replace_surfaces(surfaces)
    }

    /// Mirrors synthetic IOMobileFramebuffer user-client state changes into
    /// the host display sidecar so mode, cursor, panel power, swap
    /// transactions and refresh capture follow real guest calls.
    fn sync_framebuffer_events(&mut self) {
        use macsandbox_iokit::iomfb::FramebufferEvent;
        let events = self.iokit.take_framebuffer_events();
        for event in events {
            match event {
                FramebufferEvent::Mode(mode) => self.display.set_mode(mode),
                FramebufferEvent::PanelPower(on) => self.display.set_panel_power(on),
                FramebufferEvent::Scanout(scanout) => self.display.set_scanout(scanout),
                FramebufferEvent::CursorImage(image) => {
                    let _ = self.display.set_cursor_image(image);
                }
                FramebufferEvent::CursorMove { x, y, visible } => {
                    self.display.move_cursor(x, y, visible);
                }
                FramebufferEvent::BeginTransaction => {
                    self.framebuffer_transaction = Some(self.display.begin_transaction());
                }
                FramebufferEvent::SubmitTransaction { surface, cookie } => {
                    let token = match self.framebuffer_transaction.take() {
                        Some(token) => token,
                        None => self.display.begin_transaction(),
                    };
                    let _ = self.display.submit_transaction(token, surface, cookie);
                }
                FramebufferEvent::Refresh => {
                    self.sync_display_surfaces();
                    let _ = self.display.refresh(None);
                }
            }
        }
    }

    /// Releases shared-memory metadata owned by a dead worker.
    fn release_shared_for_node(&mut self, node: u32) {
        let surface_ids: Vec<u64> = self
            .iokit
            .surfaces()
            .values()
            .filter(|surface| surface.shm_id != 0)
            .map(|surface| surface.shm_id)
            .collect();
        self.shared_memory
            .release_node(node, |id| surface_ids.contains(&id));
    }

    /// Pushes every notification queued by the shared IOKit service to the
    /// owning worker connection as a synthetic Mach message.
    fn deliver_iokit_notifications(&mut self) {
        let pending = self.iokit.take_notifications();
        if pending.is_empty() {
            return;
        }
        let mut frames: Vec<(u32, Vec<u8>)> = Vec::new();
        for note in pending {
            let Some(&gid) = self.wake_handles.get(&note.wake_port) else {
                continue;
            };
            let target_node = self.owner_of(gid);
            if !self.conns.contains_key(&target_node) {
                continue;
            }
            let header_bits = u32::from_le_bytes(
                note.bytes
                    .get(0..4)
                    .and_then(|b| b.try_into().ok())
                    .unwrap_or([0; 4]),
            );
            let header_id = i32::from_le_bytes(
                note.bytes
                    .get(20..24)
                    .and_then(|b| b.try_into().ok())
                    .unwrap_or([0; 4]),
            );
            let descriptors = note
                .provider_port
                .map(|port| {
                    vec![BridgeDescriptor {
                        offset: 28,
                        gid: iokit_gid(port),
                        disposition: macsandbox_kernel::abi::MACH_MSG_TYPE_MOVE_SEND,
                        kind: 0,
                    }]
                })
                .unwrap_or_default();
            let incoming = IncomingMessage {
                dest_gid: gid,
                dest_disposition: 0,
                reply_gid: None,
                reply_disposition: 0,
                voucher_gid: None,
                header_bits,
                header_id,
                bytes: note.bytes,
                descriptors,
                ool_memory: Vec::new(),
                ool_ports: Vec::new(),
                shmem_writes: Vec::new(),
                source_pid: 0,
                source_uid: 0,
                source_euid: 0,
                source_audit_token: [0; 8],
                source_security_token: [0, 1],
            };
            let mut out = WireOut::new();
            out.u8(TAG_DELIVER);
            out.0.extend_from_slice(&encode_incoming(&incoming));
            frames.push((target_node, out.0));
        }
        for (target_node, frame) in frames {
            if let Some(conn) = self.conns.get(&target_node)
                && let Ok(mut writer) = conn.writer.lock()
            {
                let _ = write_frame(&mut writer, &frame);
            }
        }
    }
}

/// Supervisor-hosted Mach broker.
pub struct MachBroker {
    endpoint: MachBrokerEndpoint,
    state: Arc<Mutex<BrokerState>>,
}

impl MachBroker {
    /// Binds a loopback listener and spawns its accept/service threads.
    pub fn start() -> Result<Self, u64> {
        Self::start_with_data_root(None)
    }

    /// Like [`Self::start`], but configures the broker-hosted preference
    /// store to persist plists under the given Data-volume root.
    pub fn start_with_data_root(data_root: Option<std::path::PathBuf>) -> Result<Self, u64> {
        Self::start_with_display_capture(data_root, None)
    }

    /// Like [`Self::start_with_data_root`], and optionally enables opt-in
    /// host frame capture on the broker-hosted display sidecar.
    pub fn start_with_display_capture(
        data_root: Option<std::path::PathBuf>,
        display_capture: Option<FrameOutput>,
    ) -> Result<Self, u64> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| macsandbox_kernel::EIO)?;
        let addr = listener
            .local_addr()
            .map_err(|_| macsandbox_kernel::EIO)?
            .to_string();
        let token = format!(
            "{:x}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let log_file = std::env::var_os(LOG_FILE_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let log_stderr = std::env::var(LOG_STDERR_ENV)
            .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes" | "on"))
            .unwrap_or(false);
        let mut display = DisplaySidecar::new(DEFAULT_DISPLAY_MODE);
        if let Some(capture) = display_capture {
            display.set_output(Some(capture));
        }
        let state = Arc::new(Mutex::new(BrokerState {
            token: token.clone(),
            conns: BTreeMap::new(),
            owner_overrides: HashMap::new(),
            services: HashMap::new(),
            generation: 1,
            iokit: macsandbox_iokit::Iokit::new(),
            wake_handles: HashMap::new(),
            wake_gid_handles: HashMap::new(),
            next_wake_handle: IOKIT_WAKE_HANDLE_BASE,
            notify: NotifyCenter::new(),
            log: LogStore::new(),
            log_file,
            log_stderr,
            cfprefs: crate::cfprefs::CfPrefsService::new(data_root),
            root_bootstrap_gid: 0,
            opendirectory: crate::opendirectory::OpenDirectoryService::new(),
            security: crate::security_server::SecurityService::new(),
            shared_memory: SharedMemoryBroker::new(),
            display,
            framebuffer_transaction: None,
        }));
        let accept_state = Arc::clone(&state);
        std::thread::Builder::new()
            .name("mach-broker-accept".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { break };
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_read_timeout(None);
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let state = Arc::clone(&accept_state);
                    std::thread::spawn(move || {
                        broker_connection(stream, state);
                    });
                }
            })
            .map_err(|_| macsandbox_kernel::EIO)?;
        let tick_state = Arc::downgrade(&state);
        let started = Instant::now();
        let _ = std::thread::Builder::new()
            .name("mach-broker-iokit-tick".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_millis(100));
                    let Some(state) = tick_state.upgrade() else {
                        break;
                    };
                    let now_ns = started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
                    let Ok(mut guard) = state.lock() else {
                        break;
                    };
                    if guard.iokit.tick(now_ns) > 0 {
                        guard.deliver_iokit_notifications();
                    }
                }
            });
        Ok(Self {
            endpoint: MachBrokerEndpoint { addr, token },
            state,
        })
    }

    pub fn endpoint(&self) -> MachBrokerEndpoint {
        self.endpoint.clone()
    }

    /// Number of live IOKit notification registrations in the shared broker.
    pub fn iokit_notification_count(&self) -> usize {
        self.state
            .lock()
            .map(|state| state.iokit.notification_count())
            .unwrap_or(0)
    }

    /// Snapshot of every captured log record currently in the shared ring.
    pub fn log_records(&self) -> Vec<LogRecord> {
        self.state
            .lock()
            .map(|state| state.log.records())
            .unwrap_or_default()
    }

    /// Captured log records with sequence number greater than `after_seq`.
    pub fn log_records_since(&self, after_seq: u64) -> Vec<LogRecord> {
        self.state
            .lock()
            .map(|state| state.log.records_since(after_seq))
            .unwrap_or_default()
    }

    /// Number of records currently retained in the ring buffer.
    pub fn log_len(&self) -> usize {
        self.state
            .lock()
            .map(|state| state.log.len())
            .unwrap_or(0)
    }

    /// Total records accepted since the broker started (including evicted).
    pub fn log_total(&self) -> u64 {
        self.state
            .lock()
            .map(|state| state.log.total_recorded())
            .unwrap_or(0)
    }

    /// Sequence number of the most recently captured record.
    pub fn log_last_seq(&self) -> u64 {
        self.state
            .lock()
            .map(|state| state.log.last_seq())
            .unwrap_or(0)
    }

    /// Number of shared-memory objects currently registered in the broker.
    pub fn shared_object_count(&self) -> usize {
        self.state
            .lock()
            .map(|state| state.shared_memory.object_count())
            .unwrap_or(0)
    }

    /// Number of memory-entry port mappings registered in the broker.
    pub fn shared_entry_count(&self) -> usize {
        self.state
            .lock()
            .map(|state| state.shared_memory.entry_count())
            .unwrap_or(0)
    }

    /// Snapshot of every broker-hosted synthetic `IOSurface`'s metadata,
    /// including its backing `shm_id`/size once the broker has allocated it.
    pub fn iokit_surfaces(&self) -> Vec<macsandbox_iokit::Surface> {
        self.state
            .lock()
            .map(|state| state.iokit.surfaces().values().cloned().collect())
            .unwrap_or_default()
    }

    /// Metadata for one broker-hosted synthetic `IOSurface`.
    pub fn iokit_surface(&self, id: u64) -> Option<macsandbox_iokit::Surface> {
        self.state
            .lock()
            .ok()?
            .iokit
            .surfaces()
            .get(&id)
            .cloned()
    }

    /// Refreshes the broker-hosted display sidecar's IOSurface metadata and
    /// shared-section ids from the live `IOSurfaceRoot` state. Returns the
    /// number of surfaces known to the sidecar afterwards.
    pub fn display_sync_surfaces(&self) -> usize {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        state.sync_display_surfaces()
    }

    /// Sets the broker-hosted display sidecar's mode.
    pub fn display_set_mode(&self, mode: Mode) -> Result<(), SidecarError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| SidecarError::Unavailable)?;
        state.display.set_mode(mode);
        Ok(())
    }

    /// Current broker-hosted display mode.
    pub fn display_mode(&self) -> Result<Mode, SidecarError> {
        let state = self
            .state
            .lock()
            .map_err(|_| SidecarError::Unavailable)?;
        Ok(state.display.mode())
    }

    /// Sets broker-hosted display panel power.
    pub fn display_set_panel_power(&self, on: bool) -> Result<(), SidecarError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| SidecarError::Unavailable)?;
        state.display.set_panel_power(on);
        Ok(())
    }

    /// Whether the broker-hosted display panel is powered on.
    pub fn display_panel_on(&self) -> Result<bool, SidecarError> {
        let state = self
            .state
            .lock()
            .map_err(|_| SidecarError::Unavailable)?;
        Ok(state.display.panel_on())
    }

    /// Sets or clears the broker-hosted display's guest scanout.
    pub fn display_set_scanout(&self, scanout: Option<Scanout>) -> Result<(), SidecarError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| SidecarError::Unavailable)?;
        state.display.set_scanout(scanout);
        Ok(())
    }

    /// Sets or removes the broker-hosted display cursor image.
    pub fn display_set_cursor_image(
        &self,
        image: Option<CursorImage>,
    ) -> Result<(), SidecarError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| SidecarError::Unavailable)?;
        state.display.set_cursor_image(image)
    }

    /// Installs a premultiplied BGRA cursor image on the broker-hosted display.
    pub fn display_set_cursor_bgra(
        &self,
        width: u32,
        height: u32,
        hot_spot: (u32, u32),
        bgra_premultiplied: &[u8],
    ) -> Result<(), SidecarError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| SidecarError::Unavailable)?;
        state
            .display
            .set_cursor_bgra(width, height, hot_spot, bgra_premultiplied)
    }

    /// Moves the broker-hosted display cursor and updates its visibility.
    pub fn display_move_cursor(
        &self,
        x: i32,
        y: i32,
        visible: bool,
    ) -> Result<(), SidecarError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| SidecarError::Unavailable)?;
        state.display.move_cursor(x, y, visible);
        Ok(())
    }

    /// Current broker-hosted display cursor state, if visible with an image.
    pub fn display_cursor(&self) -> Result<Option<CursorState>, SidecarError> {
        let state = self
            .state
            .lock()
            .map_err(|_| SidecarError::Unavailable)?;
        Ok(state.display.cursor())
    }

    /// Begins a display-pipe transaction on the broker-hosted sidecar and
    /// returns its id.
    pub fn display_begin_transaction(&self) -> Result<u32, SidecarError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| SidecarError::Unavailable)?;
        Ok(state.display.begin_transaction())
    }

    /// Submits a broker-hosted display-pipe transaction.
    pub fn display_submit_transaction(
        &self,
        id: u32,
        surface: Option<u64>,
        cookie: u64,
    ) -> Result<(), SidecarError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| SidecarError::Unavailable)?;
        state.display.submit_transaction(id, surface, cookie)
    }

    /// Advances one broker-hosted display refresh: completes transactions,
    /// composes the presented surface and feeds the frame ring/capture output.
    pub fn display_refresh(
        &self,
        output: Option<(u32, u32)>,
    ) -> Result<RefreshOutcome, SidecarError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| SidecarError::Unavailable)?;
        state.sync_display_surfaces();
        state.display.refresh(output)
    }

    /// Composes/presents the broker-hosted sidecar's current frame without
    /// completing display-pipe transactions.
    pub fn display_present(
        &self,
        output: Option<(u32, u32)>,
    ) -> Result<PresentResult, SidecarError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| SidecarError::Unavailable)?;
        state.sync_display_surfaces();
        state.display.present(output)
    }

    /// Sequence number of the most recent broker-hosted display frame.
    pub fn display_frame_sequence(&self) -> Result<u64, SidecarError> {
        let state = self
            .state
            .lock()
            .map_err(|_| SidecarError::Unavailable)?;
        Ok(state.display.frame_sequence())
    }

    /// Snapshot of the broker-hosted bounded host frame ring.
    pub fn display_frame_ring(&self) -> Result<macsandbox_gpu::FrameRing, SidecarError> {
        let state = self
            .state
            .lock()
            .map_err(|_| SidecarError::Unavailable)?;
        Ok(state.display.frame_ring().clone())
    }

    /// Number of worker nodes still tracked as log contributors.
    pub fn log_tracked_nodes(&self) -> usize {
        self.state
            .lock()
            .map(|state| state.log.tracked_nodes())
            .unwrap_or(0)
    }

    /// Empties the retained log ring (sequence numbers keep increasing).
    pub fn clear_logs(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.log.clear();
        }
    }

    /// Looks up a synthetic user by name in the broker-hosted directory.
    pub fn opendirectory_lookup_user(&self, name: &str) -> Option<crate::opendirectory::UserRecord> {
        self.state
            .lock()
            .ok()?
            .opendirectory
            .user_by_name(name)
            .cloned()
    }

    /// Looks up a synthetic user by numeric uid in the broker-hosted directory.
    pub fn opendirectory_lookup_uid(&self, uid: i32) -> Option<crate::opendirectory::UserRecord> {
        self.state
            .lock()
            .ok()?
            .opendirectory
            .user_by_uid(uid)
            .cloned()
    }

    /// Looks up a synthetic group by name in the broker-hosted directory.
    pub fn opendirectory_lookup_group(
        &self,
        name: &str,
    ) -> Option<crate::opendirectory::GroupRecord> {
        self.state
            .lock()
            .ok()?
            .opendirectory
            .group_by_name(name)
            .cloned()
    }

    /// Group database entries naming `user` as a member.
    pub fn opendirectory_groups_for_user(
        &self,
        user: &str,
    ) -> Vec<crate::opendirectory::GroupRecord> {
        self.state
            .lock()
            .map(|state| {
                state
                    .opendirectory
                    .groups_for_user(user)
                    .into_iter()
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Host records matching `name` (primary name or alias).
    pub fn opendirectory_lookup_host(&self, name: &str) -> Vec<crate::opendirectory::HostRecord> {
        self.state
            .lock()
            .map(|state| {
                state
                    .opendirectory
                    .hosts_by_name(name)
                    .into_iter()
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Number of nodes with recorded synthetic OpenDirectory requests.
    pub fn opendirectory_tracked_nodes(&self) -> usize {
        self.state
            .lock()
            .map(|state| state.opendirectory.tracked_nodes())
            .unwrap_or(0)
    }

    pub fn opendirectory_query_count(&self) -> u64 {
        self.state
            .lock()
            .map(|state| state.opendirectory.query_count())
            .unwrap_or(0)
    }

    /// Number of nodes with recorded synthetic SecurityServer requests.
    pub fn security_tracked_nodes(&self) -> usize {
        self.state
            .lock()
            .map(|state| state.security.tracked_nodes())
            .unwrap_or(0)
    }

    pub fn security_request_count(&self) -> u64 {
        self.state
            .lock()
            .map(|state| state.security.request_count())
            .unwrap_or(0)
    }

    /// Posts a synthetic IOPMrootDomain power/sleep/wake event to every
    /// registered client across workers.
    pub fn iokit_post_power_event(&self, event: macsandbox_iokit::PowerEvent) -> usize {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        let queued = state.iokit.post_power_event(event);
        state.deliver_iokit_notifications();
        queued
    }

    /// Updates the synthetic clamshell/lid state and notifies clients.
    pub fn iokit_set_clamshell(&self, closed: bool) -> usize {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        let queued = state.iokit.set_clamshell_state(closed);
        state.deliver_iokit_notifications();
        queued
    }

    /// Updates synthetic AC adapter connectivity and notifies battery clients.
    pub fn iokit_set_ac_online(&self, online: bool) -> usize {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        let queued = state.iokit.set_ac_online(online);
        state.deliver_iokit_notifications();
        queued
    }

    /// Updates synthetic battery capacity/charging state and notifies clients.
    pub fn iokit_set_battery_state(&self, current: i64, charging: bool, external: bool) -> usize {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        let queued = state.iokit.set_battery_state(current, charging, external);
        state.deliver_iokit_notifications();
        queued
    }

    /// Updates synthetic SMC temperature sensors and notifies AppleSMC clients.
    pub fn iokit_set_thermal_level(&self, celsius: i64) -> usize {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        let queued = state.iokit.set_thermal_level(celsius);
        state.deliver_iokit_notifications();
        queued
    }

    /// Updates synthetic CPU load properties and notifies CPU clients.
    pub fn iokit_set_cpu_load(&self, permille: u32) -> usize {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        let queued = state.iokit.set_cpu_load(permille);
        state.deliver_iokit_notifications();
        queued
    }

    /// Advances the synthetic IOKit timer clock (test hook) and delivers any
    /// periodic notification messages.
    pub fn iokit_tick(&self, now_ns: u64) -> usize {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        let queued = state.iokit.tick(now_ns);
        state.deliver_iokit_notifications();
        queued
    }

    /// Notifies the broker that a supervised worker node exited so its ports
    /// become dead names immediately.
    pub fn node_exited(&self, node: u32) {
        if let Ok(mut state) = self.state.lock() {
            if let Some(conn) = state.conns.remove(&node) {
                let _ = conn
                    .writer
                    .lock()
                    .map(|w| w.shutdown(std::net::Shutdown::Both));
            }
            state.drop_wake_handles_for_node(node);
            state.owner_overrides.retain(|_, owner| *owner != node);
            state.services.retain(|_, entry| entry.owner_node != node);
            state.notify.release_node(node);
            state.log.release_node(node);
            state.cfprefs.release_node(node);
            if gid_node(state.root_bootstrap_gid) == node {
                state.root_bootstrap_gid = 0;
            }
            state.opendirectory.release_node(node);
            state.security.release_node(node);
            state.release_shared_for_node(node);
            let frame = {
                let mut out = WireOut::new();
                out.u8(TAG_NODE_DIED);
                out.u32(node);
                out.0
            };
            let writers: Vec<Arc<Mutex<TcpStream>>> = state
                .conns
                .values()
                .map(|c| Arc::clone(&c.writer))
                .collect();
            drop(state);
            for writer in writers {
                if let Ok(mut w) = writer.lock() {
                    let _ = write_frame(&mut w, &frame);
                }
            }
        }
    }
}

fn send_resp(writer: &Arc<Mutex<TcpStream>>, req_id: u32, status: i64, payload: &[u8]) {
    let mut out = WireOut::new();
    out.u8(TAG_RESP);
    out.u32(req_id);
    out.u64(status as u64);
    out.bytes(payload);
    if let Ok(mut w) = writer.lock() {
        let _ = write_frame(&mut w, &out.0);
    }
}

fn broker_connection(stream: TcpStream, state: Arc<Mutex<BrokerState>>) {
    let Ok(write_stream) = stream.try_clone() else {
        return;
    };
    let writer = Arc::new(Mutex::new(write_stream));
    let mut reader = stream;
    let mut node: Option<u32> = None;
    while let Some(frame) = read_frame(&mut reader) {
        if frame.is_empty() {
            break;
        }
        match frame[0] {
            TAG_HELLO => {
                let mut inp = WireIn::new(&frame[1..]);
                let Some(token) = inp.string() else { break };
                let Some(node_id) = inp.u32() else { break };
                let Some(pid) = inp.i32() else { break };
                let mut state = match state.lock() {
                    Ok(s) => s,
                    Err(_) => break,
                };
                if token != state.token || node_id == 0 {
                    break;
                }
                if let Some(old) = state.conns.remove(&node_id) {
                    let _ = old
                        .writer
                        .lock()
                        .map(|w| w.shutdown(std::net::Shutdown::Both));
                }
                state.conns.insert(
                    node_id,
                    BrokerConn {
                        writer: Arc::clone(&writer),
                    },
                );
                let _ = pid;
                node = Some(node_id);
            }
            TAG_SEND => {
                let Some(sender_node) = node else { break };
                let mut inp = WireIn::new(&frame[1..]);
                let Some(req_id) = inp.u32() else { break };
                let Some(payload) = inp.take(inp.data.len().saturating_sub(inp.pos)) else {
                    break;
                };
                let Some(msg) = decode_outgoing(payload) else {
                    send_resp(&writer, req_id, MACH_SEND_INVALID_DEST as i64, &[]);
                    continue;
                };
                let recipient_node = {
                    let state = match state.lock() {
                        Ok(s) => s,
                        Err(_) => break,
                    };
                    state.owner_of(msg.dest_gid)
                };
                let write_ok = {
                    let state = match state.lock() {
                        Ok(s) => s,
                        Err(_) => break,
                    };
                    match state.conns.get(&recipient_node) {
                        Some(conn) => {
                            let incoming = IncomingMessage {
                                dest_gid: msg.dest_gid,
                                dest_disposition: msg.dest_disposition,
                                reply_gid: msg.reply_gid,
                                reply_disposition: msg.reply_disposition,
                                voucher_gid: msg.voucher_gid,
                                header_bits: msg.header_bits,
                                header_id: msg.header_id,
                                bytes: msg.bytes.clone(),
                                descriptors: msg.descriptors.clone(),
                                ool_memory: msg.ool_memory.clone(),
                                ool_ports: msg.ool_ports.clone(),
                                shmem_writes: msg.shmem_writes.clone(),
                                source_pid: msg.source_pid,
                                source_uid: msg.source_uid,
                                source_euid: msg.source_euid,
                                source_audit_token: msg.source_audit_token,
                                source_security_token: msg.source_security_token,
                            };
                            let mut out = WireOut::new();
                            out.u8(TAG_DELIVER);
                            out.0.extend_from_slice(&encode_incoming(&incoming));
                            conn.writer
                                .lock()
                                .ok()
                                .and_then(|mut w| write_frame(&mut w, &out.0).ok())
                                .is_some()
                        }
                        None => false,
                    }
                };
                if write_ok {
                    if let Ok(mut state) = state.lock() {
                        for gid in &msg.move_receive_gids {
                            state.owner_overrides.insert(*gid, recipient_node);
                        }
                        let _ = sender_node;
                    }
                    send_resp(&writer, req_id, KERN_SUCCESS as i64, &[]);
                } else {
                    send_resp(&writer, req_id, MACH_SEND_INVALID_DEST as i64, &[]);
                }
            }
            TAG_BOOTSTRAP => {
                let Some(_sender_node) = node else { break };
                let mut inp = WireIn::new(&frame[1..]);
                let Some(req_id) = inp.u32() else { break };
                let payload = &inp.data[inp.pos..];
                let Some(request) = decode_bootstrap_request(payload) else {
                    send_resp(&writer, req_id, 0, &[]);
                    continue;
                };
                let response = handle_bootstrap(&state, &request);
                let encoded = encode_bootstrap_response(&response);
                send_resp(&writer, req_id, 0, &encoded);
            }
            TAG_IOKIT => {
                let Some(sender_node) = node else { break };
                let mut inp = WireIn::new(&frame[1..]);
                let Some(req_id) = inp.u32() else { break };
                let payload = &inp.data[inp.pos..];
                let Some(request) = decode_iokit_request(payload) else {
                    send_resp(&writer, req_id, 1, &[]);
                    continue;
                };
                let (reply, ool_blobs, mappings) = {
                    let mut state = match state.lock() {
                        Ok(s) => s,
                        Err(_) => break,
                    };
                    let rewritten = state.rewrite_iokit_request(&request);
                    let reply = state
                        .iokit
                        .handle_mig_with_ool(&rewritten, &request.ool_inputs);
                    let ool_blobs = state.iokit.take_ool_blobs();
                    let mappings = state.ensure_iokit_shared_state(sender_node);
                    state.sync_framebuffer_events();
                    state.deliver_iokit_notifications();
                    (reply, ool_blobs, mappings)
                };
                let encoded = encode_iokit_reply(&IokitMigReply {
                    reply,
                    ool_blobs,
                    mappings,
                });
                send_resp(&writer, req_id, 0, &encoded);
            }
            TAG_IOKIT_TRAP => {
                let Some(_sender_node) = node else { break };
                let mut inp = WireIn::new(&frame[1..]);
                let Some(req_id) = inp.u32() else { break };
                let payload = &inp.data[inp.pos..];
                let Some(request) = decode_iokit_trap_request(payload) else {
                    send_resp(&writer, req_id, 1, &[]);
                    continue;
                };
                let reply = {
                    let mut state = match state.lock() {
                        Ok(s) => s,
                        Err(_) => break,
                    };
                    match state.iokit.handle_user_client_trap(
                        request.connection_port,
                        request.trap_index,
                        request.surface_id,
                        request.arg,
                    ) {
                        Ok(seed) => IokitTrapReply {
                            status: KERN_SUCCESS as u32,
                            seed,
                        },
                        Err(status) => IokitTrapReply { status, seed: 0 },
                    }
                };
                let encoded = encode_iokit_trap_reply(&reply);
                send_resp(&writer, req_id, 0, &encoded);
            }
            TAG_NOTIFY => {
                let Some(sender_node) = node else { break };
                let mut inp = WireIn::new(&frame[1..]);
                let Some(req_id) = inp.u32() else { break };
                let payload = &inp.data[inp.pos..];
                let Some(req) = decode_notify_request(payload) else {
                    send_resp(&writer, req_id, 0, &[0, 0, 0, 0]);
                    continue;
                };
                let pid = req.pid;
                let port_gid = req.port_gid;
                let raw = req.bytes;
                let client = ClientId {
                    node: sender_node,
                    pid,
                };
                let outcome = {
                    let mut state = match state.lock() {
                        Ok(s) => s,
                        Err(_) => break,
                    };
                    let outcome = state.notify.handle_mig(client, &raw, port_gid);
                    for delivery in &outcome.deliveries {
                        let target_node = delivery.node;
                        if let Some(conn) = state.conns.get(&target_node) {
                            let incoming = IncomingMessage {
                                dest_gid: delivery.port_gid,
                                dest_disposition: 0,
                                reply_gid: None,
                                reply_disposition: 0,
                                voucher_gid: None,
                                header_bits: 0,
                                header_id: delivery.token as i32,
                                bytes: notify::notification_message_header(delivery.token),
                                descriptors: Vec::new(),
                                ool_memory: Vec::new(),
                                ool_ports: Vec::new(),
                                shmem_writes: Vec::new(),
                                source_pid: 0,
                                source_uid: 0,
                                source_euid: 0,
                                source_audit_token: [0u32; 8],
                                source_security_token: [0, 1],
                            };
                            let mut out = WireOut::new();
                            out.u8(TAG_DELIVER);
                            out.0.extend_from_slice(&encode_incoming(&incoming));
                            if let Ok(mut w) = conn.writer.lock() {
                                let _ = write_frame(&mut w, &out.0);
                            }
                        }
                    }
                    outcome
                };
                let mut payload = WireOut::new();
                payload.u32(0);
                match &outcome.reply {
                    Some(reply) => payload.bytes(reply),
                    None => payload.bytes(&[]),
                }
                send_resp(&writer, req_id, 0, &payload.0);
            }
            TAG_LOG => {
                let Some(sender_node) = node else { break };
                let mut inp = WireIn::new(&frame[1..]);
                let Some(req_id) = inp.u32() else { break };
                let payload = &inp.data[inp.pos..];
                let status = match decode_log_request(payload) {
                    Some(request) => match state.lock() {
                        Ok(mut guard) => apply_log(&mut guard, sender_node, &request),
                        Err(_) => break,
                    },
                    None => 1,
                };
                let encoded = encode_log_response(&LogRpcResponse { status });
                send_resp(&writer, req_id, 0, &encoded);
            }
            TAG_CFPREFS => {
                let Some(sender_node) = node else { break };
                let mut inp = WireIn::new(&frame[1..]);
                let Some(req_id) = inp.u32() else { break };
                let payload = &inp.data[inp.pos..];
                let Some(request) = decode_cfprefs_request(sender_node, payload) else {
                    send_resp(&writer, req_id, 1, &[]);
                    continue;
                };
                let response = {
                    let mut state = match state.lock() {
                        Ok(s) => s,
                        Err(_) => break,
                    };
                    state.cfprefs.handle_rpc(request)
                };
                match response {
                    Some(response) => {
                        let encoded = encode_cfprefs_response(&response);
                        send_resp(&writer, req_id, 0, &encoded);
                    }
                    None => send_resp(&writer, req_id, 1, &[]),
                }
            }
            TAG_ROOT_BOOTSTRAP => {
                if node.is_none() {
                    break;
                }
                let mut inp = WireIn::new(&frame[1..]);
                let Some(req_id) = inp.u32() else { break };
                let Some(op) = inp.u8() else { break };
                let mut state = match state.lock() {
                    Ok(s) => s,
                    Err(_) => break,
                };
                match op {
                    0 => {
                        let Some(gid) = inp.u64() else { break };
                        state.root_bootstrap_gid = gid;
                        drop(state);
                        send_resp(&writer, req_id, 0, &[]);
                    }
                    1 => {
                        let gid = state.root_bootstrap_gid;
                        drop(state);
                        send_resp(&writer, req_id, 0, &gid.to_le_bytes());
                    }
                    _ => {
                        drop(state);
                        send_resp(&writer, req_id, 1, &[]);
                    }
                }
            }
            TAG_OPENDIRECTORY => {
                let Some(sender_node) = node else { break };
                let mut inp = WireIn::new(&frame[1..]);
                let Some(req_id) = inp.u32() else { break };
                let payload = &inp.data[inp.pos..];
                let Some(env) = decode_rpc_envelope(payload) else {
                    send_resp(&writer, req_id, 1, &[]);
                    continue;
                };
                let request = OpenDirectoryRpcRequest {
                    node: sender_node,
                    pid: env.pid,
                    uid: env.uid,
                    euid: env.euid,
                    header_id: env.header_id,
                    bytes: env.bytes,
                    port_gids: env.port_gids,
                    ool_memory: env.ool_memory,
                };
                let response = {
                    let mut state = match state.lock() {
                        Ok(s) => s,
                        Err(_) => break,
                    };
                    state.opendirectory.handle_rpc(request)
                };
                match response {
                    Some(response) => {
                        let encoded = encode_rpc_response(
                            response.status,
                            response.reply.as_deref(),
                            &response.follow_ups,
                        );
                        send_resp(&writer, req_id, 0, &encoded);
                    }
                    None => send_resp(&writer, req_id, 1, &[]),
                }
            }
            TAG_SECURITYSERVICE => {
                let Some(sender_node) = node else { break };
                let mut inp = WireIn::new(&frame[1..]);
                let Some(req_id) = inp.u32() else { break };
                let payload = &inp.data[inp.pos..];
                let Some(env) = decode_rpc_envelope(payload) else {
                    send_resp(&writer, req_id, 1, &[]);
                    continue;
                };
                let request = SecurityServiceRpcRequest {
                    node: sender_node,
                    pid: env.pid,
                    uid: env.uid,
                    euid: env.euid,
                    header_id: env.header_id,
                    bytes: env.bytes,
                    port_gids: env.port_gids,
                    ool_memory: env.ool_memory,
                };
                let response = {
                    let mut state = match state.lock() {
                        Ok(s) => s,
                        Err(_) => break,
                    };
                    state.security.handle_rpc(request)
                };
                match response {
                    Some(response) => {
                        let encoded = encode_rpc_response(
                            response.status,
                            response.reply.as_deref(),
                            &[],
                        );
                        send_resp(&writer, req_id, 0, &encoded);
                    }
                    None => send_resp(&writer, req_id, 1, &[]),
                }
            }
            TAG_SHMEM => {
                let Some(sender_node) = node else { break };
                let mut inp = WireIn::new(&frame[1..]);
                let Some(req_id) = inp.u32() else { break };
                let payload = &inp.data[inp.pos..];
                let Some(request) = decode_shared_memory_request(payload) else {
                    send_resp(&writer, req_id, 1, &[]);
                    continue;
                };
                let response = {
                    let mut state = match state.lock() {
                        Ok(s) => s,
                        Err(_) => break,
                    };
                    state.shared_memory.handle(sender_node, request)
                };
                let encoded = encode_shared_memory_response(&response);
                send_resp(&writer, req_id, 0, &encoded);
            }
            TAG_PORT_DIED_REQ => {
                let Some(sender_node) = node else { break };
                let mut inp = WireIn::new(&frame[1..]);
                let Some(gid) = inp.u64() else { break };
                let mut state = match state.lock() {
                    Ok(s) => s,
                    Err(_) => break,
                };
                state.owner_overrides.remove(&gid);
                state.services.retain(|_, entry| entry.gid != gid);
                state.forget_wake_port(gid);
                if state.root_bootstrap_gid == gid {
                    state.root_bootstrap_gid = 0;
                }
                let mut out = WireOut::new();
                out.u8(TAG_PORT_DIED_EV);
                out.u64(gid);
                for (conn_node, conn) in &state.conns {
                    if *conn_node == sender_node {
                        continue;
                    }
                    if let Ok(mut w) = conn.writer.lock() {
                        let _ = write_frame(&mut w, &out.0);
                    }
                }
            }
            _ => break,
        }
    }
    if let Some(node) = node {
        let mut state = match state.lock() {
            Ok(s) => s,
            Err(_) => return,
        };
        if state
            .conns
            .get(&node)
            .is_some_and(|c| Arc::ptr_eq(&c.writer, &writer))
        {
            state.conns.remove(&node);
            state.drop_wake_handles_for_node(node);
            state.owner_overrides.retain(|_, owner| *owner != node);
            state.services.retain(|_, entry| entry.owner_node != node);
            state.notify.release_node(node);
            state.log.release_node(node);
            state.cfprefs.release_node(node);
            if gid_node(state.root_bootstrap_gid) == node {
                state.root_bootstrap_gid = 0;
            }
            state.opendirectory.release_node(node);
            state.security.release_node(node);
            state.release_shared_for_node(node);
            let mut out = WireOut::new();
            out.u8(TAG_NODE_DIED);
            out.u32(node);
            let writers: Vec<Arc<Mutex<TcpStream>>> = state
                .conns
                .values()
                .map(|c| Arc::clone(&c.writer))
                .collect();
            drop(state);
            for writer in writers {
                if let Ok(mut w) = writer.lock() {
                    let _ = write_frame(&mut w, &out.0);
                }
            }
        }
    }
}

fn handle_bootstrap(
    state: &Arc<Mutex<BrokerState>>,
    request: &BootstrapRequest,
) -> BootstrapResponse {
    handle_bootstrap_inner(state, request)
}

fn handle_bootstrap_inner(
    state: &Arc<Mutex<BrokerState>>,
    request: &BootstrapRequest,
) -> BootstrapResponse {
    let mut state = match state.lock() {
        Ok(s) => s,
        Err(_) => return BootstrapResponse::default(),
    };
    let key = ServiceKey {
        uid: request.scope_uid,
        session_id: request.session_id,
        name: request.name.clone(),
    };
    let name_valid = !request.name.is_empty()
        && request.name.len() < macsandbox_kernel::bootstrap::BOOTSTRAP_MAX_NAME_LEN
        && !request.name.as_bytes().contains(&0);
    if !name_valid {
        return BootstrapResponse {
            status: BOOTSTRAP_BAD_SERVICE,
            ..Default::default()
        };
    }
    let lookup = |state: &BrokerState| {
        // The notification center is a broker-hosted synthetic service: it
        // always resolves to the shared notifyd state machine even when
        // launchd registered a placeholder MachServices entry for notifyd.
        if request.name == NOTIFY_SERVICE_NAME {
            return Some(ServiceEntry {
                gid: NOTIFY_SYNTHETIC_GID,
                owner_node: NOTIFY_SYNTHETIC_NODE,
                pid: 1,
                checked_in: true,
            });
        }
        // The synthetic system logger likewise overrides any launchd
        // placeholder registration so ASL clients always reach the shared
        // log ring.
        if syslog::is_service_name(&request.name) {
            return Some(ServiceEntry {
                gid: SYSLOG_SYNTHETIC_GID,
                owner_node: SYSLOG_SYNTHETIC_NODE,
                pid: 1,
                checked_in: true,
            });
        }
        // cfprefsd is likewise broker-hosted: CoreFoundation preference
        // clients resolve these names to the shared synthetic pref store.
        if macsandbox_kernel::cfprefs::is_cfprefs_service(&request.name) {
            return Some(ServiceEntry {
                gid: macsandbox_kernel::cfprefs::CFPREFS_SYNTHETIC_GID,
                owner_node: macsandbox_kernel::cfprefs::CFPREFS_SYNTHETIC_NODE,
                pid: 1,
                checked_in: true,
            });
        }
        // OpenDirectory/libinfo clients (id, groups, dscl, libsystem_info)
        // resolve these names to the shared synthetic directory database.
        if macsandbox_kernel::directory::is_opendirectory_service(&request.name) {
            return Some(ServiceEntry {
                gid: macsandbox_kernel::directory::OPENDIRECTORY_SYNTHETIC_GID,
                owner_node: macsandbox_kernel::directory::OPENDIRECTORY_SYNTHETIC_NODE,
                pid: 1,
                checked_in: true,
            });
        }
        // SecurityServer/securityd clients resolve to the synthetic security
        // compatibility service.
        if macsandbox_kernel::security_server::is_security_service(&request.name) {
            return Some(ServiceEntry {
                gid: macsandbox_kernel::security_server::SECURITY_SYNTHETIC_GID,
                owner_node: macsandbox_kernel::security_server::SECURITY_SYNTHETIC_NODE,
                pid: 1,
                checked_in: true,
            });
        }
        // STUB(windowserver): `com.apple.bsd.dirhelper` resolves to the
        // kernel-answered synthetic temporary-directory helper.
        if macsandbox_kernel::dirhelper::is_dirhelper_service(&request.name) {
            return Some(ServiceEntry {
                gid: macsandbox_kernel::dirhelper::DIRHELPER_SYNTHETIC_GID,
                owner_node: macsandbox_kernel::dirhelper::DIRHELPER_SYNTHETIC_NODE,
                pid: 1,
                checked_in: true,
            });
        }
        // STUB(windowserver): display timing/HID helper services resolve to
        // synthetic endpoints that answer connection setup and return safe
        // default dictionaries instead of launchd unknown-service errors.
        // A real in-sandbox provider that checked in a service under one of
        // these names (WindowServer itself checks in
        // `com.apple.iohideventsystem` as an XPC listener) takes precedence so
        // self-connections reach that listener.
        if let Some(gid) = macsandbox_kernel::window_services::service_gid_for_name(&request.name) {
            let system = ServiceKey {
                uid: 0,
                session_id: 0,
                name: request.name.clone(),
            };
            let real = state
                .services
                .get(&key)
                .or_else(|| state.services.get(&system))
                .filter(|entry| {
                    entry.checked_in
                        && macsandbox_kernel::window_services::service_node_for_gid(entry.gid)
                            .is_none()
                })
                .cloned()
                .or_else(|| {
                    // A provider can check in under a differing audit scope
                    // (for example after a temporary euid switch). The
                    // well-known WindowServer MachService name is global, so
                    // still prefer any real checked-in listener.
                    state
                        .services
                        .iter()
                        .find(|(key, entry)| {
                            key.name == request.name
                                && entry.checked_in
                                && macsandbox_kernel::window_services::service_node_for_gid(
                                    entry.gid,
                                )
                                .is_none()
                        })
                        .map(|(_, entry)| entry.clone())
                });
            if let Some(entry) = real {
                return Some(entry);
            }
            let node = macsandbox_kernel::window_services::service_node_for_gid(gid)
                .unwrap_or(macsandbox_kernel::window_services::TIMESYNC_SYNTHETIC_NODE);
            return Some(ServiceEntry {
                gid,
                owner_node: node,
                pid: 1,
                checked_in: true,
            });
        }
        if request.name == CONFIGD_SERVICE_NAME {
            return Some(ServiceEntry {
                gid: CONFIGD_SYNTHETIC_GID,
                owner_node: CONFIGD_SYNTHETIC_NODE,
                pid: 1,
                checked_in: true,
            });
        }
        let system = ServiceKey {
            uid: 0,
            session_id: 0,
            name: request.name.clone(),
        };
        state
            .services
            .get(&key)
            .or_else(|| state.services.get(&system))
            .cloned()
    };
    match request.op {
        BootstrapOp::Register | BootstrapOp::CheckIn | BootstrapOp::CheckIn2 => {
            if request.gid == 0 {
                return BootstrapResponse {
                    status: BOOTSTRAP_BAD_SERVICE,
                    ..Default::default()
                };
            }
            let owner_node = gid_node(request.gid);
            if let Some(existing) = state.services.get(&key) {
                if request.op != BootstrapOp::Register && existing.checked_in {
                    return BootstrapResponse {
                        status: BOOTSTRAP_SERVICE_ACTIVE,
                        ..Default::default()
                    };
                }
                if request.op == BootstrapOp::Register && existing.owner_node != owner_node {
                    return BootstrapResponse {
                        status: BOOTSTRAP_NAME_IN_USE,
                        ..Default::default()
                    };
                }
            }
            state.generation = state.generation.saturating_add(1);
            let entry = ServiceEntry {
                gid: request.gid,
                owner_node,
                pid: request.caller_pid,
                checked_in: matches!(request.op, BootstrapOp::CheckIn | BootstrapOp::CheckIn2),
            };
            state.services.insert(key, entry.clone());
            // The registered service port is now routable under its gid.
            state.owner_overrides.remove(&request.gid);
            BootstrapResponse {
                status: BOOTSTRAP_SUCCESS,
                gid: entry.gid,
                pid: entry.pid,
            }
        }
        BootstrapOp::Unregister => match state.services.remove(&key) {
            Some(_) => BootstrapResponse {
                status: BOOTSTRAP_SUCCESS,
                ..Default::default()
            },
            None => BootstrapResponse {
                status: BOOTSTRAP_UNKNOWN_SERVICE,
                ..Default::default()
            },
        },
        BootstrapOp::LookUp | BootstrapOp::LookUp2 => match lookup(&state) {
            Some(entry) => BootstrapResponse {
                status: BOOTSTRAP_SUCCESS,
                gid: entry.gid,
                pid: entry.pid,
            },
            None => BootstrapResponse {
                status: BOOTSTRAP_UNKNOWN_SERVICE,
                ..Default::default()
            },
        },
        BootstrapOp::GetPpid => match lookup(&state) {
            Some(entry) => BootstrapResponse {
                status: BOOTSTRAP_SUCCESS,
                gid: entry.gid,
                pid: entry.pid,
            },
            None => BootstrapResponse {
                status: BOOTSTRAP_UNKNOWN_SERVICE,
                ..Default::default()
            },
        },
    }
}

// ---------------------------------------------------------------------------
// Client (implements kernel MachBridge)
// ---------------------------------------------------------------------------

struct PendingState {
    responses: HashMap<u32, (i64, Vec<u8>)>,
    disconnected: bool,
}

struct ClientShared {
    writer: Mutex<TcpStream>,
    pending: Mutex<PendingState>,
    condvar: Condvar,
    incoming: Mutex<Vec<BridgeEvent>>,
    node_id: u32,
    next_req: AtomicU32,
    closed: AtomicBool,
}

/// Worker-side loopback bridge client.
pub struct MachBridgeClient {
    shared: Arc<ClientShared>,
}

impl MachBridgeClient {
    /// Connects to the supervisor broker and announces `node_id`.
    pub fn connect(endpoint: &MachBrokerEndpoint, node_id: u32, pid: i32) -> Result<Self, u64> {
        let deadline = Instant::now() + Duration::from_secs(20);
        let stream = loop {
            match TcpStream::connect(&endpoint.addr) {
                Ok(s) => break s,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return Err(macsandbox_kernel::EIO),
            }
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let mut writer = stream;
        let reader = writer.try_clone().map_err(|_| macsandbox_kernel::EIO)?;
        let mut hello = WireOut::new();
        hello.u8(TAG_HELLO);
        hello.string(&endpoint.token);
        hello.u32(node_id);
        hello.i32(pid);
        write_frame(&mut writer, &hello.0).map_err(|_| macsandbox_kernel::EIO)?;
        let shared = Arc::new(ClientShared {
            writer: Mutex::new(writer),
            pending: Mutex::new(PendingState {
                responses: HashMap::new(),
                disconnected: false,
            }),
            condvar: Condvar::new(),
            incoming: Mutex::new(Vec::new()),
            node_id,
            next_req: AtomicU32::new(1),
            closed: AtomicBool::new(false),
        });
        let reader_shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name(format!("mach-bridge-{node_id}"))
            .spawn(move || client_reader(reader, reader_shared))
            .map_err(|_| macsandbox_kernel::EIO)?;
        Ok(Self { shared })
    }

    fn request(&self, tag: u8, body: &[u8]) -> Option<(i64, Vec<u8>)> {
        self.request_timeout(tag, body, Duration::from_secs(10))
    }

    fn request_timeout(
        &self,
        tag: u8,
        body: &[u8],
        timeout: Duration,
    ) -> Option<(i64, Vec<u8>)> {
        let req_id = self.shared.next_req.fetch_add(1, Ordering::Relaxed);
        let mut frame = WireOut::new();
        frame.u8(tag);
        frame.u32(req_id);
        frame.0.extend_from_slice(body);
        if let Ok(mut w) = self.shared.writer.lock() {
            write_frame(&mut w, &frame.0).ok()?;
        } else {
            return None;
        }
        let deadline = Instant::now() + timeout;
        let mut pending = self.shared.pending.lock().ok()?;
        loop {
            if let Some(resp) = pending.responses.remove(&req_id) {
                return Some(resp);
            }
            if pending.disconnected {
                return None;
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (guard, _) = self
                .shared
                .condvar
                .wait_timeout(pending, deadline - now)
                .ok()?;
            pending = guard;
        }
    }

    fn async_frame(&self, payload: &[u8]) -> bool {
        if let Ok(mut w) = self.shared.writer.lock() {
            write_frame(&mut w, payload).is_ok()
        } else {
            false
        }
    }

    pub fn node_id_u32(&self) -> u32 {
        self.shared.node_id
    }
}

fn client_reader(mut reader: TcpStream, shared: Arc<ClientShared>) {
    while let Some(frame) = read_frame(&mut reader) {
        if frame.is_empty() {
            break;
        }
        match frame[0] {
            TAG_RESP => {
                let mut inp = WireIn::new(&frame[1..]);
                let Some(req_id) = inp.u32() else { break };
                let Some(status) = inp.u64() else { break };
                let Some(payload) = inp.bytes() else { break };
                if let Ok(mut pending) = shared.pending.lock() {
                    pending.responses.insert(req_id, (status as i64, payload));
                    shared.condvar.notify_all();
                }
            }
            TAG_DELIVER => {
                if let Some(msg) = decode_incoming(&frame[1..])
                    && let Ok(mut incoming) = shared.incoming.lock()
                {
                    incoming.push(BridgeEvent::Message(Box::new(msg)));
                }
            }
            TAG_NODE_DIED => {
                let mut inp = WireIn::new(&frame[1..]);
                if let Some(node) = inp.u32()
                    && let Ok(mut incoming) = shared.incoming.lock()
                {
                    incoming.push(BridgeEvent::NodeDied(node));
                }
            }
            TAG_PORT_DIED_EV => {
                let mut inp = WireIn::new(&frame[1..]);
                if let Some(gid) = inp.u64()
                    && let Ok(mut incoming) = shared.incoming.lock()
                {
                    incoming.push(BridgeEvent::PortDied(gid));
                }
            }
            _ => break,
        }
    }
    shared.closed.store(true, Ordering::SeqCst);
    if let Ok(mut pending) = shared.pending.lock() {
        pending.disconnected = true;
        shared.condvar.notify_all();
    }
}

impl MachBridge for MachBridgeClient {
    fn node_id(&self) -> u64 {
        u64::from(self.shared.node_id)
    }

    fn send_message(&mut self, message: OutgoingMessage) -> Result<(), u64> {
        let body = encode_outgoing(&message);
        let Some((status, _)) = self.request(TAG_SEND, &body) else {
            return Err(MACH_SEND_INVALID_DEST);
        };
        if status == KERN_SUCCESS as i64 {
            Ok(())
        } else {
            Err(status as u64)
        }
    }

    fn bootstrap_call(&mut self, request: BootstrapRequest) -> BootstrapResponse {
        let body = encode_bootstrap_request(&request);
        match self.request(TAG_BOOTSTRAP, &body) {
            Some((_, body)) => decode_bootstrap_response(&body).unwrap_or_default(),
            None => BootstrapResponse::default(),
        }
    }

    fn supports_shared_memory(&self) -> bool {
        true
    }

    fn shared_memory_call(&mut self, request: SharedMemoryRequest) -> SharedMemoryResponse {
        let body = encode_shared_memory_request(&request);
        match self.request(TAG_SHMEM, &body) {
            Some((0, payload)) => {
                decode_shared_memory_response(&payload).unwrap_or(SharedMemoryResponse {
                    status: 1,
                    ..Default::default()
                })
            }
            _ => SharedMemoryResponse {
                status: 1,
                ..Default::default()
            },
        }
    }

    fn iokit_call(&mut self, request: IokitMigRequest) -> Option<IokitMigReply> {
        let body = encode_iokit_request(&request);
        let (status, payload) = self.request(TAG_IOKIT, &body)?;
        if status != 0 {
            return None;
        }
        decode_iokit_reply(&payload)
    }

    fn iokit_trap(&mut self, request: IokitTrapRequest) -> Option<IokitTrapReply> {
        let body = encode_iokit_trap_request(&request);
        let (status, payload) = self.request(TAG_IOKIT_TRAP, &body)?;
        if status != 0 {
            return None;
        }
        decode_iokit_trap_reply(&payload)
    }

    fn notify_call(&mut self, request: NotifyRpcRequest) -> NotifyRpcResponse {
        let body = encode_notify_request(&request);
        match self.request(TAG_NOTIFY, &body) {
            Some((_, body)) => decode_notify_response(&body).unwrap_or_default(),
            None => NotifyRpcResponse::default(),
        }
    }

    fn log_call(&mut self, request: LogRpcRequest) -> LogRpcResponse {
        let body = encode_log_request(&request);
        match self.request_timeout(TAG_LOG, &body, LOG_RPC_TIMEOUT) {
            Some((_, body)) => {
                decode_log_response(&body).unwrap_or(LogRpcResponse { status: 1 })
            }
            None => LogRpcResponse { status: 1 },
        }
    }

    fn cfprefs_call(&mut self, request: CfPrefsRpcRequest) -> Option<CfPrefsRpcResponse> {
        let body = encode_cfprefs_request(&request);
        let (status, body) = self.request(TAG_CFPREFS, &body)?;
        if status != 0 {
            return None;
        }
        decode_cfprefs_response(&body)
    }

    fn opendirectory_call(
        &mut self,
        request: OpenDirectoryRpcRequest,
    ) -> Option<OpenDirectoryRpcResponse> {
        let body = encode_rpc_envelope(
            request.pid,
            request.uid,
            request.euid,
            request.header_id,
            &request.bytes,
            &request.port_gids,
            &request.ool_memory,
        );
        let (status, body) = self.request(TAG_OPENDIRECTORY, &body)?;
        if status != 0 {
            return None;
        }
        let (status, reply, follow_ups) = decode_rpc_response(&body)?;
        Some(OpenDirectoryRpcResponse {
            reply,
            follow_ups,
            status,
        })
    }

    fn security_service_call(
        &mut self,
        request: SecurityServiceRpcRequest,
    ) -> Option<SecurityServiceRpcResponse> {
        let body = encode_rpc_envelope(
            request.pid,
            request.uid,
            request.euid,
            request.header_id,
            &request.bytes,
            &request.port_gids,
            &request.ool_memory,
        );
        let (status, body) = self.request(TAG_SECURITYSERVICE, &body)?;
        if status != 0 {
            return None;
        }
        let (status, reply, _) = decode_rpc_response(&body)?;
        Some(SecurityServiceRpcResponse { reply, status })
    }

    fn poll_events(&mut self) -> Vec<BridgeEvent> {
        self.shared
            .incoming
            .lock()
            .map(|mut q| std::mem::take(&mut *q))
            .unwrap_or_default()
    }

    fn port_died(&mut self, gid: PortGid) {
        let mut out = WireOut::new();
        out.u8(TAG_PORT_DIED_REQ);
        out.u64(gid);
        let _ = self.async_frame(&out.0);
    }

    fn set_root_bootstrap_gid(&mut self, gid: u64) {
        let mut body = WireOut::new();
        body.u8(0);
        body.u64(gid);
        let _ = self.request(TAG_ROOT_BOOTSTRAP, &body.0);
    }

    fn root_bootstrap_gid(&mut self) -> Option<u64> {
        let mut body = WireOut::new();
        body.u8(1);
        let (_, payload) = self.request(TAG_ROOT_BOOTSTRAP, &body.0)?;
        if payload.len() < 8 {
            return None;
        }
        let gid = u64::from_le_bytes(payload[..8].try_into().ok()?);
        (gid != 0).then_some(gid)
    }

    fn close(&mut self) {
        if !self.shared.closed.swap(true, Ordering::SeqCst)
            && let Ok(w) = self.shared.writer.lock()
        {
            let _ = w.shutdown(std::net::Shutdown::Both);
        }
    }
}

impl Drop for MachBridgeClient {
    fn drop(&mut self) {
        self.close();
    }
}
