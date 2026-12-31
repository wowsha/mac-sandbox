//! Clean-room codec for the modern libxpc wire protocol.
//!
//! The layouts below were derived from observing the messages real macOS 27.3
//! daemons (`syslogd`, `notifyd`, ...) send to the bootstrap port and from
//! inspecting the on-disk libxpc serializer/deserializer.  No Apple source is
//! reproduced.
//!
//! ## Envelope
//!
//! A serialized XPC payload is a little-endian stream:
//!
//! ```text
//! u32 magic            // 0x40585043 "CPX@" for Mach messages
//! u32 version          // 5
//! object root          // full wire object; messages require a dictionary
//! ```
//!
//! `0x42133742` is the standalone `xpc_make_serialization` magic (same version
//! byte and object encoding).  Other magic values (`?cpx`, `!CPX`) exist in
//! libxpc but are not used by the bootstrap server.
//!
//! A Mach message with `MACH_MSGH_BITS_COMPLEX` stores a descriptor count and
//! Mach descriptors between the 24-byte Mach header and the XPC payload; the
//! payload always starts with the magic above after the descriptor area.
//!
//! ## Objects
//!
//! Every object begins with a `u32` wire id (type index shifted left by 12):
//!
//! | wire id | type | payload |
//! | --- | --- | --- |
//! | `0x1000` | null | none |
//! | `0x2000` | bool | `u32` 0/1 |
//! | `0x3000` | int64 | `i64` |
//! | `0x4000` | uint64 | `u64` |
//! | `0x5000` | double | IEEE-754 `f64` bits |
//! | `0x6000` | pointer | `u64` |
//! | `0x7000` | date | `i64` |
//! | `0x8000` | data | `u32` length, bytes, padded to 4 |
//! | `0x9000` | string | `u32` length including NUL, bytes + NUL, padded to 4 |
//! | `0xa000` | uuid | 16 raw bytes |
//! | `0xd000` | mach send right | none in stream; consumes next port desc |
//! | `0xe000` | array | `u32` body size, `u32` count, items |
//! | `0xf000` | dictionary | `u32` body size, `u32` count, entries |
//! | `0x15000` | mach receive right | none; consumes next port desc |
//! | `0x1b000` | mach send-once right | none; consumes next port desc |
//!
//! Dictionary entries are a NUL-terminated key string (including the NUL)
//! padded to a 4-byte boundary, followed by a full value object.  The body
//! size excludes its own 4-byte field (i.e. it covers the count and entries).
//! Mach port objects consume inline port descriptors in encounter order; the
//! descriptor carries the actual port name and disposition.

/// `"CPX@"` in little-endian: XPC Mach message payload magic.
pub const XPC_MESSAGE_MAGIC: u32 = 0x4058_5043;
/// `xpc_make_serialization` standalone archive magic.
pub const XPC_SERIALIZATION_MAGIC: u32 = 0x4213_3742;
/// Serialization format version understood by macOS 27.3 libxpc.
pub const XPC_WIRE_VERSION: u32 = 5;
/// Base added to XPC pipe routine ids on the wire.
pub const XPC_MSGH_ID_BASE: u32 = 0x4000_0000;
/// Base for one-way (no-reply) XPC pipe routines.
pub const XPC_MSGH_ID_ASYNC_BASE: u32 = 0x1000_0000;
/// XPC pipe replies use the fixed reply message id `0x20000000`.
pub const XPC_REPLY_MSGH_ID: i32 = 0x2000_0000;
/// Legacy MIG reply offset (`request_msgh_id + 100`) kept for diagnostics.
pub const XPC_REPLY_OFFSET: i32 = 100;

/// `launch_msg("CheckIn")` (launchd legacy check-in over the bootstrap pipe).
pub const XPC_ROUTINE_LAUNCH_MSG_CHECKIN: i32 = 0x64;
/// `bootstrap_create_service` style request.
pub const XPC_ROUTINE_BOOTSTRAP_CREATE_SERVICE: i32 = 0xcb;
/// `bootstrap_register2`.
pub const XPC_ROUTINE_BOOTSTRAP_REGISTER2: i32 = 0xcc;
/// `bootstrap_check_in3` / `bootstrap_check_in2`.
pub const XPC_ROUTINE_BOOTSTRAP_CHECKIN: i32 = 0xce;
/// `bootstrap_look_up3` (and the XPC look-up request pipe).
pub const XPC_ROUTINE_BOOTSTRAP_LOOKUP: i32 = 0xcf;
/// Per-user bootstrap look-up fallback routine.
pub const XPC_ROUTINE_BOOTSTRAP_LOOKUP_PER_USER: i32 = 0xd1;
/// `__vprocmgr_detach_from_console` (launchd session adoption request:
/// `type`, `domain-port`, `handle`, `session` -> ordinary reply dictionary).
pub const XPC_ROUTINE_VPROCMGR_DETACH: i32 = 0x338;

/// XPC event-stream registration (`xpc_set_event_stream_handler`), carrying a
/// `{"stream": "<name>"}` dictionary to the bootstrap pipe.
pub const XPC_ROUTINE_EVENT_STREAM: i32 = 0x193;
/// Async XPC event publisher registration (`xpc_pipe_routine_async`), sent on
/// the one-way message-id base with the same `{"stream": "<name>"}` payload.
pub const XPC_ROUTINE_EVENT_STREAM_SUBSCRIBE: i32 = 0x196;
/// Modern libxpc domain/bootstrap service lookup (`launchd` control plane);
/// carries a dictionary with `name` (plus handle/flags/type/lookup-handle).
pub const XPC_ROUTINE_DOMAIN_LOOKUP: i32 = 0x324;
/// XPC listener domain lookup (`xpc_connection_create_mach_service` listener);
/// carries the same lookup dictionary and receives a `port` array of
/// launchd-passed file descriptors.
pub const XPC_ROUTINE_DOMAIN_LOOKUP_FDS: i32 = 0x325;

pub const XPC_WIRE_NULL: u32 = 0x1000;
pub const XPC_WIRE_BOOL: u32 = 0x2000;
pub const XPC_WIRE_INT64: u32 = 0x3000;
pub const XPC_WIRE_UINT64: u32 = 0x4000;
pub const XPC_WIRE_DOUBLE: u32 = 0x5000;
pub const XPC_WIRE_POINTER: u32 = 0x6000;
pub const XPC_WIRE_DATE: u32 = 0x7000;
pub const XPC_WIRE_DATA: u32 = 0x8000;
pub const XPC_WIRE_STRING: u32 = 0x9000;
pub const XPC_WIRE_UUID: u32 = 0xa000;
pub const XPC_WIRE_FD: u32 = 0xb000;
pub const XPC_WIRE_SHMEM: u32 = 0xc000;
pub const XPC_WIRE_MACH_SEND: u32 = 0xd000;
pub const XPC_WIRE_ARRAY: u32 = 0xe000;
pub const XPC_WIRE_DICTIONARY: u32 = 0xf000;
pub const XPC_WIRE_ERROR: u32 = 0x1_0000;
pub const XPC_WIRE_MACH_RECV: u32 = 0x1_5000;
pub const XPC_WIRE_MACH_SEND_ONCE: u32 = 0x1_b000;

pub const XPC_MAX_DEPTH: usize = 32;
pub const XPC_MAX_COLLECTION_ITEMS: usize = 65_536;
pub const XPC_MAX_KEY_LEN: usize = 4096;

/// Inline Mach port descriptor found before an XPC payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XpcInlinePort {
    pub name: u32,
    pub disposition: u32,
    /// `MACH_MSG_DESC_PORT` (0), `MACH_MSG_DESC_GUARDED_PORT` (4), etc.
    pub descriptor_kind: u32,
}

/// A port entry emitted while encoding a reply.  The value's wire id denotes
/// the right kind; `name` is the receiver-visible port name to put in the
/// descriptor table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XpcOutPort {
    pub name: u32,
    pub kind: XpcOutPortKind,
    /// Receiver-side descriptor disposition (`MACH_MSG_TYPE_MOVE_*`).
    pub disposition: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XpcOutPortKind {
    MachSend,
    MachRecv,
    MachSendOnce,
}

/// Decoded XPC object tree.
#[derive(Debug, Clone, PartialEq)]
pub enum XpcValue {
    Null,
    Bool(bool),
    Int64(i64),
    Uint64(u64),
    Double(f64),
    Pointer(u64),
    Date(i64),
    Data(Vec<u8>),
    String(String),
    Uuid([u8; 16]),
    Array(Vec<XpcValue>),
    Dictionary(Vec<(String, XpcValue)>),
    MachSend(Option<u32>),
    MachRecv(Option<u32>),
    MachSendOnce(Option<u32>),
}

impl XpcValue {
    pub fn dictionary() -> Self {
        Self::Dictionary(Vec::new())
    }

    pub fn as_dictionary(&self) -> Option<&[(String, XpcValue)]> {
        match self {
            Self::Dictionary(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_dictionary_mut(&mut self) -> Option<&mut Vec<(String, XpcValue)>> {
        match self {
            Self::Dictionary(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&XpcValue> {
        self.as_dictionary()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut XpcValue> {
        self.as_dictionary_mut()?
            .iter_mut()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn insert(&mut self, key: impl Into<String>, value: XpcValue) -> bool {
        let Some(entries) = self.as_dictionary_mut() else {
            return false;
        };
        let key = key.into();
        if let Some((_, slot)) = entries.iter_mut().find(|(k, _)| *k == key) {
            *slot = value;
        } else {
            entries.push((key, value));
        }
        true
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint64(v) => Some(*v),
            Self::Int64(v) => u64::try_from(*v).ok(),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int64(v) => Some(*v),
            Self::Uint64(v) => i64::try_from(*v).ok(),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[XpcValue]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_data(&self) -> Option<&[u8]> {
        match self {
            Self::Data(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub fn as_uuid(&self) -> Option<[u8; 16]> {
        match self {
            Self::Uuid(uuid) => Some(*uuid),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XpcWireError {
    Truncated,
    BadMagic(u32),
    BadVersion(u32),
    NonDictionaryRoot(u32),
    UnsupportedWireId(u32),
    InvalidBool(u32),
    InvalidLength,
    InvalidCount,
    InvalidPadding,
    DepthLimit,
    MissingPortDescriptor,
    MissingPortName,
    TrailingBytes,
    SizeOverflow,
}

impl std::fmt::Display for XpcWireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => write!(f, "truncated XPC payload"),
            Self::BadMagic(v) => write!(f, "bad XPC magic {v:#x}"),
            Self::BadVersion(v) => write!(f, "unsupported XPC version {v}"),
            Self::NonDictionaryRoot(v) => {
                write!(f, "XPC message root is not a dictionary ({v:#x})")
            }
            Self::UnsupportedWireId(v) => write!(f, "unsupported XPC wire id {v:#x}"),
            Self::InvalidBool(v) => write!(f, "invalid XPC bool value {v}"),
            Self::InvalidLength => write!(f, "invalid XPC length field"),
            Self::InvalidCount => write!(f, "invalid XPC collection count"),
            Self::InvalidPadding => write!(f, "invalid XPC alignment padding"),
            Self::DepthLimit => write!(f, "XPC object nesting too deep"),
            Self::MissingPortDescriptor => write!(f, "XPC port object without descriptor"),
            Self::MissingPortName => write!(f, "XPC reply port object without a name"),
            Self::TrailingBytes => write!(f, "trailing bytes after XPC payload"),
            Self::SizeOverflow => write!(f, "XPC encoding size overflow"),
        }
    }
}

impl std::error::Error for XpcWireError {}

fn align4(value: usize) -> Option<usize> {
    value.checked_add(3).map(|v| v & !3)
}

fn read_u32(data: &[u8], pos: &mut usize) -> Result<u32, XpcWireError> {
    let end = pos.checked_add(4).ok_or(XpcWireError::InvalidLength)?;
    if end > data.len() {
        return Err(XpcWireError::Truncated);
    }
    let value = u32::from_le_bytes(data[*pos..end].try_into().unwrap());
    *pos = end;
    Ok(value)
}

fn read_u64(data: &[u8], pos: &mut usize) -> Result<u64, XpcWireError> {
    let end = pos.checked_add(8).ok_or(XpcWireError::InvalidLength)?;
    if end > data.len() {
        return Err(XpcWireError::Truncated);
    }
    let value = u64::from_le_bytes(data[*pos..end].try_into().unwrap());
    *pos = end;
    Ok(value)
}

fn take_padded<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], XpcWireError> {
    let padded = align4(len).ok_or(XpcWireError::InvalidLength)?;
    let end = pos.checked_add(padded).ok_or(XpcWireError::InvalidLength)?;
    if end > data.len() {
        return Err(XpcWireError::Truncated);
    }
    let start = *pos;
    *pos = end;
    Ok(&data[start..start + len])
}

struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
    ports: &'a [XpcInlinePort],
    next_port: usize,
}

impl<'a> Decoder<'a> {
    fn new(data: &'a [u8], ports: &'a [XpcInlinePort]) -> Self {
        Self {
            data,
            pos: 0,
            ports,
            next_port: 0,
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], XpcWireError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(XpcWireError::InvalidLength)?;
        if end > self.data.len() {
            return Err(XpcWireError::Truncated);
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn next_port(&mut self) -> Result<XpcInlinePort, XpcWireError> {
        let port = self
            .ports
            .get(self.next_port)
            .copied()
            .ok_or(XpcWireError::MissingPortDescriptor)?;
        self.next_port += 1;
        Ok(port)
    }

    fn read_key(&mut self) -> Result<String, XpcWireError> {
        let start = self.pos;
        let cap = start
            .checked_add(XPC_MAX_KEY_LEN)
            .ok_or(XpcWireError::InvalidLength)?
            .min(self.data.len());
        let rel = self.data[start..cap]
            .iter()
            .position(|b| *b == 0)
            .ok_or(XpcWireError::InvalidLength)?;
        let key_len = rel + 1;
        let key = String::from_utf8_lossy(&self.data[start..start + rel]).into_owned();
        let padded = align4(key_len).ok_or(XpcWireError::InvalidLength)?;
        let end = start
            .checked_add(padded)
            .ok_or(XpcWireError::InvalidLength)?;
        if end > self.data.len() {
            return Err(XpcWireError::Truncated);
        }
        for byte in &self.data[start + key_len..end] {
            if *byte != 0 {
                return Err(XpcWireError::InvalidPadding);
            }
        }
        self.pos = end;
        Ok(key)
    }

    fn read_object(&mut self, depth: usize) -> Result<XpcValue, XpcWireError> {
        if depth > XPC_MAX_DEPTH {
            return Err(XpcWireError::DepthLimit);
        }
        let wire_id = read_u32(self.data, &mut self.pos)?;
        self.read_object_body(wire_id, depth)
    }

    fn read_object_body(&mut self, wire_id: u32, depth: usize) -> Result<XpcValue, XpcWireError> {
        if wire_id == 0 || wire_id & 0xfff != 0 {
            return Err(XpcWireError::UnsupportedWireId(wire_id));
        }
        match wire_id {
            XPC_WIRE_NULL => Ok(XpcValue::Null),
            XPC_WIRE_BOOL => match read_u32(self.data, &mut self.pos)? {
                0 => Ok(XpcValue::Bool(false)),
                1 => Ok(XpcValue::Bool(true)),
                other => Err(XpcWireError::InvalidBool(other)),
            },
            XPC_WIRE_INT64 => Ok(XpcValue::Int64(read_u64(self.data, &mut self.pos)? as i64)),
            XPC_WIRE_UINT64 => Ok(XpcValue::Uint64(read_u64(self.data, &mut self.pos)?)),
            XPC_WIRE_DOUBLE => Ok(XpcValue::Double(f64::from_bits(read_u64(
                self.data,
                &mut self.pos,
            )?))),
            XPC_WIRE_POINTER => Ok(XpcValue::Pointer(read_u64(self.data, &mut self.pos)?)),
            XPC_WIRE_DATE => Ok(XpcValue::Date(read_u64(self.data, &mut self.pos)? as i64)),
            XPC_WIRE_DATA => {
                let len = read_u32(self.data, &mut self.pos)? as usize;
                let bytes = take_padded(self.data, &mut self.pos, len)?.to_vec();
                Ok(XpcValue::Data(bytes))
            }
            XPC_WIRE_STRING => {
                let len = read_u32(self.data, &mut self.pos)? as usize;
                if len == 0 {
                    return Err(XpcWireError::InvalidLength);
                }
                let raw = take_padded(self.data, &mut self.pos, len)?;
                if raw[len - 1] != 0 {
                    return Err(XpcWireError::InvalidLength);
                }
                let body = &raw[..len - 1];
                Ok(XpcValue::String(String::from_utf8_lossy(body).into_owned()))
            }
            XPC_WIRE_UUID => {
                let mut uuid = [0u8; 16];
                uuid.copy_from_slice(self.take(16)?);
                Ok(XpcValue::Uuid(uuid))
            }
            XPC_WIRE_MACH_SEND => Ok(XpcValue::MachSend(Some(self.next_port()?.name))),
            XPC_WIRE_MACH_RECV => Ok(XpcValue::MachRecv(Some(self.next_port()?.name))),
            XPC_WIRE_MACH_SEND_ONCE => Ok(XpcValue::MachSendOnce(Some(self.next_port()?.name))),
            XPC_WIRE_ARRAY => {
                let size = read_u32(self.data, &mut self.pos)? as usize;
                if size < 4 {
                    return Err(XpcWireError::InvalidLength);
                }
                let object_start = self.pos;
                let count = read_u32(self.data, &mut self.pos)? as usize;
                if count > XPC_MAX_COLLECTION_ITEMS {
                    return Err(XpcWireError::InvalidCount);
                }
                let obj_end = object_start
                    .checked_add(size)
                    .ok_or(XpcWireError::InvalidLength)?;
                if obj_end > self.data.len() {
                    return Err(XpcWireError::Truncated);
                }
                let mut items = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    if self.pos >= obj_end {
                        return Err(XpcWireError::Truncated);
                    }
                    items.push(self.read_object(depth + 1)?);
                }
                if self.pos != obj_end {
                    return Err(XpcWireError::InvalidLength);
                }
                Ok(XpcValue::Array(items))
            }
            XPC_WIRE_DICTIONARY | XPC_WIRE_ERROR => {
                let size = read_u32(self.data, &mut self.pos)? as usize;
                if size < 4 {
                    return Err(XpcWireError::InvalidLength);
                }
                let object_start = self.pos;
                let count = read_u32(self.data, &mut self.pos)? as usize;
                if count > XPC_MAX_COLLECTION_ITEMS {
                    return Err(XpcWireError::InvalidCount);
                }
                let obj_end = object_start
                    .checked_add(size)
                    .ok_or(XpcWireError::InvalidLength)?;
                if obj_end > self.data.len() {
                    return Err(XpcWireError::Truncated);
                }
                let mut entries: Vec<(String, XpcValue)> = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    if self.pos >= obj_end {
                        return Err(XpcWireError::Truncated);
                    }
                    let key = self.read_key()?;
                    if self.pos >= obj_end {
                        return Err(XpcWireError::Truncated);
                    }
                    let value = self.read_object(depth + 1)?;
                    entries.push((key, value));
                }
                if self.pos != obj_end {
                    return Err(XpcWireError::InvalidLength);
                }
                Ok(XpcValue::Dictionary(entries))
            }
            other => Err(XpcWireError::UnsupportedWireId(other)),
        }
    }
}

/// Summary of a Mach message's descriptor area and inline payload header.
///
/// This is used to distinguish CPX@ XPC dictionaries from non-CPX
/// BSService/BSXPC peer messages that carry out-of-line data descriptors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XpcMessageLayout {
    /// Offset of the inline payload after the 24-byte header and descriptors.
    pub payload_offset: usize,
    /// Inline port/guarded-port descriptors in encounter order.
    pub ports: Vec<XpcInlinePort>,
    /// Number of inline port descriptors (including guarded ports).
    pub port_descriptors: usize,
    /// Number of out-of-line memory descriptors (`OOL`/`OOL_VOLATILE`).
    pub ool_memory_descriptors: usize,
    /// Sum of declared out-of-line memory payload sizes.
    pub ool_memory_bytes: u64,
    /// True when the inline payload starts with the CPX@ message magic.
    pub has_cpx_magic: bool,
}

struct DescriptorArea {
    payload_offset: usize,
    ports: Vec<XpcInlinePort>,
    ool_memory_descriptors: usize,
    ool_memory_bytes: u64,
}

fn parse_descriptor_area(raw: &[u8], is_complex: bool) -> Result<DescriptorArea, XpcWireError> {
    if raw.len() < 24 {
        return Err(XpcWireError::Truncated);
    }
    if !is_complex {
        return Ok(DescriptorArea {
            payload_offset: 24,
            ports: Vec::new(),
            ool_memory_descriptors: 0,
            ool_memory_bytes: 0,
        });
    }
    if raw.len() < 28 {
        return Err(XpcWireError::Truncated);
    }
    let desc_count = u32::from_le_bytes(raw[24..28].try_into().unwrap()) as usize;
    let mut off = 28usize;
    let mut ports = Vec::new();
    let mut ool_memory_descriptors = 0usize;
    let mut ool_memory_bytes = 0u64;
    for _ in 0..desc_count {
        if off.checked_add(12).is_none_or(|end| end > raw.len()) {
            return Err(XpcWireError::Truncated);
        }
        let type_byte = raw[off + 11];
        match type_byte {
            0 => {
                let disposition = u32::from(raw[off + 10]);
                let name = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
                ports.push(XpcInlinePort {
                    name,
                    disposition,
                    descriptor_kind: 0,
                });
                off += 12;
            }
            1..=3 => {
                if off.checked_add(16).is_none_or(|end| end > raw.len()) {
                    return Err(XpcWireError::Truncated);
                }
                if matches!(type_byte, 1 | 3) {
                    let size = u32::from_le_bytes(raw[off + 12..off + 16].try_into().unwrap());
                    ool_memory_descriptors += 1;
                    ool_memory_bytes = ool_memory_bytes.saturating_add(u64::from(size));
                }
                off += 16;
            }
            4 => {
                if off.checked_add(16).is_none_or(|end| end > raw.len()) {
                    return Err(XpcWireError::Truncated);
                }
                let disposition = u32::from(raw[off + 10]);
                let name = u32::from_le_bytes(raw[off + 12..off + 16].try_into().unwrap());
                ports.push(XpcInlinePort {
                    name,
                    disposition,
                    descriptor_kind: 4,
                });
                off += 16;
            }
            _ => return Err(XpcWireError::InvalidLength),
        }
    }
    if off > raw.len() {
        return Err(XpcWireError::Truncated);
    }
    Ok(DescriptorArea {
        payload_offset: off,
        ports,
        ool_memory_descriptors,
        ool_memory_bytes,
    })
}

/// Locates and parses the descriptor table preceding an XPC payload in a raw
/// Mach message (header included at offset 0).  Returns the XPC payload slice
/// and the inline port descriptors in encounter order.
pub fn locate_message_body(
    raw: &[u8],
    is_complex: bool,
) -> Result<(&[u8], Vec<XpcInlinePort>), XpcWireError> {
    let area = parse_descriptor_area(raw, is_complex)?;
    Ok((&raw[area.payload_offset..], area.ports))
}

/// Inspects the Mach descriptor table and inline payload header without
/// requiring the payload to be a CPX@ XPC dictionary.
pub fn inspect_message_layout(
    raw: &[u8],
    is_complex: bool,
) -> Result<XpcMessageLayout, XpcWireError> {
    let area = parse_descriptor_area(raw, is_complex)?;
    let payload = &raw[area.payload_offset..];
    let has_cpx_magic = payload.len() >= 4
        && u32::from_le_bytes(payload[0..4].try_into().unwrap()) == XPC_MESSAGE_MAGIC;
    let port_descriptors = area.ports.len();
    Ok(XpcMessageLayout {
        payload_offset: area.payload_offset,
        ports: area.ports,
        port_descriptors,
        ool_memory_descriptors: area.ool_memory_descriptors,
        ool_memory_bytes: area.ool_memory_bytes,
        has_cpx_magic,
    })
}

fn decode_with_magic(
    payload: &[u8],
    magic: u32,
    ports: &[XpcInlinePort],
    require_dictionary_root: bool,
) -> Result<XpcValue, XpcWireError> {
    let mut pos = 0usize;
    let found = read_u32(payload, &mut pos)?;
    if found != magic {
        return Err(XpcWireError::BadMagic(found));
    }
    let version = read_u32(payload, &mut pos)?;
    if version != XPC_WIRE_VERSION {
        return Err(XpcWireError::BadVersion(version));
    }
    let mut decoder = Decoder {
        data: payload,
        pos,
        ports,
        next_port: 0,
    };
    let root_id = read_u32(payload, &mut decoder.pos)?;
    if require_dictionary_root && root_id != XPC_WIRE_DICTIONARY && root_id != XPC_WIRE_ERROR {
        return Err(XpcWireError::NonDictionaryRoot(root_id));
    }
    let value = decoder.read_object_body(root_id, 0)?;
    if decoder.pos != payload.len() {
        return Err(XpcWireError::TrailingBytes);
    }
    Ok(value)
}

/// Decodes a Mach-message XPC payload (`CPX@` header + root dictionary).
pub fn decode_message_body(payload: &[u8]) -> Result<XpcValue, XpcWireError> {
    decode_message_body_with_ports(payload, &[])
}

/// Decodes a Mach-message XPC payload while resolving mach-port wire objects
/// against `ports` in encounter order.
pub fn decode_message_body_with_ports(
    payload: &[u8],
    ports: &[XpcInlinePort],
) -> Result<XpcValue, XpcWireError> {
    decode_with_magic(payload, XPC_MESSAGE_MAGIC, ports, true)
}

/// Decodes `xpc_make_serialization` output (any root object type).
pub fn decode_serialized(payload: &[u8]) -> Result<XpcValue, XpcWireError> {
    decode_with_magic(payload, XPC_SERIALIZATION_MAGIC, &[], false)
}

/// Decodes a `CPX@` payload without requiring a dictionary root (useful for
/// inspecting captured sub-objects in tests).
pub fn decode_object_stream(
    payload: &[u8],
    ports: &[XpcInlinePort],
) -> Result<XpcValue, XpcWireError> {
    let mut pos = 0usize;
    let found = read_u32(payload, &mut pos)?;
    if found != XPC_MESSAGE_MAGIC {
        return Err(XpcWireError::BadMagic(found));
    }
    let version = read_u32(payload, &mut pos)?;
    if version != XPC_WIRE_VERSION {
        return Err(XpcWireError::BadVersion(version));
    }
    let mut decoder = Decoder::new(payload, ports);
    decoder.pos = pos;
    let value = decoder.read_object(0)?;
    if decoder.pos != payload.len() {
        return Err(XpcWireError::TrailingBytes);
    }
    Ok(value)
}

struct Encoder {
    out: Vec<u8>,
    ports: Vec<XpcOutPort>,
}

impl Encoder {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            ports: Vec::new(),
        }
    }

    fn u32(&mut self, value: u32) {
        self.out.extend_from_slice(&value.to_le_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.out.extend_from_slice(&value.to_le_bytes());
    }

    fn write_key(&mut self, key: &str) -> Result<(), XpcWireError> {
        if key.len() + 1 > XPC_MAX_KEY_LEN || key.as_bytes().contains(&0) {
            return Err(XpcWireError::InvalidLength);
        }
        let start = self.out.len();
        self.out.extend_from_slice(key.as_bytes());
        self.out.push(0);
        let padded = align4(self.out.len() - start).ok_or(XpcWireError::SizeOverflow)?;
        let target = start
            .checked_add(padded)
            .ok_or(XpcWireError::SizeOverflow)?;
        if target > self.out.len() {
            self.out.resize(target, 0);
        }
        Ok(())
    }

    fn write_padded(&mut self, bytes: &[u8]) -> Result<(), XpcWireError> {
        let padded = align4(bytes.len()).ok_or(XpcWireError::SizeOverflow)?;
        self.out.extend_from_slice(bytes);
        let target = self
            .out
            .len()
            .checked_add(padded - bytes.len())
            .ok_or(XpcWireError::SizeOverflow)?;
        if target > self.out.len() {
            self.out.resize(target, 0);
        }
        Ok(())
    }

    fn write_object(&mut self, value: &XpcValue, depth: usize) -> Result<(), XpcWireError> {
        if depth > XPC_MAX_DEPTH {
            return Err(XpcWireError::DepthLimit);
        }
        match value {
            XpcValue::Null => self.u32(XPC_WIRE_NULL),
            XpcValue::Bool(v) => {
                self.u32(XPC_WIRE_BOOL);
                self.u32(u32::from(*v));
            }
            XpcValue::Int64(v) => {
                self.u32(XPC_WIRE_INT64);
                self.u64(*v as u64);
            }
            XpcValue::Uint64(v) => {
                self.u32(XPC_WIRE_UINT64);
                self.u64(*v);
            }
            XpcValue::Double(v) => {
                self.u32(XPC_WIRE_DOUBLE);
                self.u64(v.to_bits());
            }
            XpcValue::Pointer(v) => {
                self.u32(XPC_WIRE_POINTER);
                self.u64(*v);
            }
            XpcValue::Date(v) => {
                self.u32(XPC_WIRE_DATE);
                self.u64(*v as u64);
            }
            XpcValue::Data(bytes) => {
                self.u32(XPC_WIRE_DATA);
                let len = u32::try_from(bytes.len()).map_err(|_| XpcWireError::InvalidLength)?;
                self.u32(len);
                self.write_padded(bytes)?;
            }
            XpcValue::String(s) => {
                self.u32(XPC_WIRE_STRING);
                let len = s
                    .len()
                    .checked_add(1)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or(XpcWireError::InvalidLength)?;
                self.u32(len);
                let mut raw = Vec::with_capacity(s.len() + 1);
                if s.as_bytes().contains(&0) {
                    return Err(XpcWireError::InvalidLength);
                }
                raw.extend_from_slice(s.as_bytes());
                raw.push(0);
                self.write_padded(&raw)?;
            }
            XpcValue::Uuid(uuid) => {
                self.u32(XPC_WIRE_UUID);
                self.out.extend_from_slice(uuid);
            }
            XpcValue::Array(items) => {
                if items.len() > XPC_MAX_COLLECTION_ITEMS {
                    return Err(XpcWireError::InvalidCount);
                }
                self.u32(XPC_WIRE_ARRAY);
                let size_pos = self.out.len();
                self.u32(0);
                let body_start = self.out.len();
                let count = u32::try_from(items.len()).map_err(|_| XpcWireError::InvalidCount)?;
                self.u32(count);
                for item in items {
                    self.write_object(item, depth + 1)?;
                }
                let size = self
                    .out
                    .len()
                    .checked_sub(body_start)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or(XpcWireError::SizeOverflow)?;
                self.out[size_pos..size_pos + 4].copy_from_slice(&size.to_le_bytes());
            }
            XpcValue::Dictionary(entries) => {
                if entries.len() > XPC_MAX_COLLECTION_ITEMS {
                    return Err(XpcWireError::InvalidCount);
                }
                self.u32(XPC_WIRE_DICTIONARY);
                let size_pos = self.out.len();
                self.u32(0);
                let body_start = self.out.len();
                let count = u32::try_from(entries.len()).map_err(|_| XpcWireError::InvalidCount)?;
                self.u32(count);
                for (key, val) in entries {
                    self.write_key(key)?;
                    self.write_object(val, depth + 1)?;
                }
                let size = self
                    .out
                    .len()
                    .checked_sub(body_start)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or(XpcWireError::SizeOverflow)?;
                self.out[size_pos..size_pos + 4].copy_from_slice(&size.to_le_bytes());
            }
            XpcValue::MachSend(name) => {
                self.u32(XPC_WIRE_MACH_SEND);
                let name = name.ok_or(XpcWireError::MissingPortName)?;
                self.ports.push(XpcOutPort {
                    name,
                    kind: XpcOutPortKind::MachSend,
                    disposition: crate::abi::MACH_MSG_TYPE_MOVE_SEND,
                });
            }
            XpcValue::MachRecv(name) => {
                self.u32(XPC_WIRE_MACH_RECV);
                let name = name.ok_or(XpcWireError::MissingPortName)?;
                self.ports.push(XpcOutPort {
                    name,
                    kind: XpcOutPortKind::MachRecv,
                    disposition: crate::abi::MACH_MSG_TYPE_MOVE_RECEIVE,
                });
            }
            XpcValue::MachSendOnce(name) => {
                self.u32(XPC_WIRE_MACH_SEND_ONCE);
                let name = name.ok_or(XpcWireError::MissingPortName)?;
                self.ports.push(XpcOutPort {
                    name,
                    kind: XpcOutPortKind::MachSendOnce,
                    disposition: crate::abi::MACH_MSG_TYPE_MOVE_SEND_ONCE,
                });
            }
        }
        Ok(())
    }
}

fn encode_with_magic(
    magic: u32,
    root: &XpcValue,
) -> Result<(Vec<u8>, Vec<XpcOutPort>), XpcWireError> {
    let mut encoder = Encoder::new();
    encoder.u32(magic);
    encoder.u32(XPC_WIRE_VERSION);
    encoder.write_object(root, 0)?;
    Ok((encoder.out, encoder.ports))
}

/// Encodes a dictionary root as a Mach-message XPC payload.  Port values are
/// returned separately in encounter order for the Mach descriptor table.
pub fn encode_message_body(root: &XpcValue) -> Result<(Vec<u8>, Vec<XpcOutPort>), XpcWireError> {
    if !matches!(root, XpcValue::Dictionary(_)) {
        return Err(XpcWireError::NonDictionaryRoot(0));
    }
    encode_with_magic(XPC_MESSAGE_MAGIC, root)
}

/// Encodes any object as standalone `xpc_make_serialization` bytes.
pub fn encode_serialized(root: &XpcValue) -> Result<(Vec<u8>, Vec<XpcOutPort>), XpcWireError> {
    encode_with_magic(XPC_SERIALIZATION_MAGIC, root)
}

/// Builds a complete synthetic Mach reply message for an XPC pipe request.
///
/// Header layout matches the existing synthetic bootstrap replies; complex
/// replies carry `desc_count` and 12-byte port descriptors before the XPC
/// payload.  Descriptor dispositions are receiver-side (`MOVE_SEND` for send
/// rights, `MOVE_RECEIVE` for receive rights, `MOVE_SEND_ONCE` for send-once
/// rights).  XPC pipe replies always use the fixed msgh_id `0x20000000`
/// (`XPC_REPLY_MSGH_ID`); the reply port itself correlates the request.
fn build_reply_from_encoded(
    body: Vec<u8>,
    ports: Vec<XpcOutPort>,
    msg_id: i32,
) -> Result<Vec<u8>, XpcWireError> {
    let desc_bytes = if ports.is_empty() {
        0usize
    } else {
        4usize
            .checked_add(
                ports
                    .len()
                    .checked_mul(12)
                    .ok_or(XpcWireError::SizeOverflow)?,
            )
            .ok_or(XpcWireError::SizeOverflow)?
    };
    let total = 24usize
        .checked_add(desc_bytes)
        .and_then(|v| v.checked_add(body.len()))
        .ok_or(XpcWireError::SizeOverflow)?;
    let total_u32 = u32::try_from(total).map_err(|_| XpcWireError::SizeOverflow)?;
    let mut msg = vec![0u8; total];
    let bits = if ports.is_empty() {
        0x12u32
    } else {
        crate::abi::MACH_MSGH_BITS_COMPLEX | 0x12u32
    };
    msg[0..4].copy_from_slice(&bits.to_le_bytes());
    msg[4..8].copy_from_slice(&total_u32.to_le_bytes());
    msg[8..12].copy_from_slice(&0u32.to_le_bytes());
    // Queued synthetic replies follow the local receive path: leaving
    // msgh_local_port zero makes receive copyout present msgh_remote_port == 0
    // (the XPC reply-port sanity check in libxpc requires that).
    msg[12..16].copy_from_slice(&0u32.to_le_bytes());
    msg[16..20].copy_from_slice(&0u32.to_le_bytes());
    msg[20..24].copy_from_slice(&msg_id.to_le_bytes());
    let body_start = 24 + desc_bytes;
    if !ports.is_empty() {
        msg[24..28].copy_from_slice(&(ports.len() as u32).to_le_bytes());
        for (index, port) in ports.iter().enumerate() {
            let off = 28 + index * 12;
            msg[off..off + 4].copy_from_slice(&port.name.to_le_bytes());
            // bytes 4..10 stay zero (pad/flags)
            msg[off + 10] = port.disposition as u8;
            msg[off + 11] = 0; // MACH_MSG_DESC_PORT
        }
    }
    msg[body_start..].copy_from_slice(&body);
    Ok(msg)
}

pub fn build_reply_message(root: &XpcValue) -> Result<Vec<u8>, XpcWireError> {
    let (body, ports) = encode_message_body(root)?;
    build_reply_from_encoded(body, ports, XPC_REPLY_MSGH_ID)
}

/// Encodes any XPC object (dictionary, array, ...) as a `CPX@` Mach message
/// payload. Used by synthetic services whose replies are not dictionaries.
pub fn encode_message_object(
    root: &XpcValue,
) -> Result<(Vec<u8>, Vec<XpcOutPort>), XpcWireError> {
    encode_with_magic(XPC_MESSAGE_MAGIC, root)
}

/// Builds a complete synthetic Mach reply carrying an arbitrary XPC root
/// object and an explicit `msgh_id`.
pub fn build_reply_message_with_id(
    root: &XpcValue,
    msg_id: i32,
) -> Result<Vec<u8>, XpcWireError> {
    let (body, ports) = encode_message_object(root)?;
    build_reply_from_encoded(body, ports, msg_id)
}

/// Returns true when `msg_id` is an XPC pipe message id (either the two-way
/// `0x40000000` base or the one-way `0x10000000` base).
pub fn is_xpc_pipe_message_id(msg_id: i32) -> bool {
    let base = (msg_id as u32) & 0xff00_0000;
    base == XPC_MSGH_ID_BASE || base == XPC_MSGH_ID_ASYNC_BASE
}

/// Returns true when `msg_id` uses the one-way (no-reply) XPC message base.
pub fn is_async_xpc_pipe_message_id(msg_id: i32) -> bool {
    (msg_id as u32) & 0xff00_0000 == XPC_MSGH_ID_ASYNC_BASE
}

/// Extracts the routine index from an XPC pipe message id, if any.
pub fn xpc_pipe_routine(msg_id: i32) -> Option<i32> {
    if is_xpc_pipe_message_id(msg_id) {
        Some((msg_id as u32 & 0x00ff_ffff) as i32)
    } else {
        None
    }
}
