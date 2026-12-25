//! Synthetic `cfprefsd` service identity and client protocol helpers.
//!
//! CoreFoundation/Foundation preference clients talk to the bootstrapped Mach
//! services `com.apple.cfprefsd.agent` (per-user preferences) and
//! `com.apple.cfprefsd.daemon` (system/root preferences), plus the launchd job
//! labels `com.apple.cfprefsd.xpc.agent` / `com.apple.cfprefsd.xpc.daemon`.
//! No real `cfprefsd` runs inside the sandbox; instead bootstrap lookups for
//! these names resolve to one broker-hosted synthetic service shared by every
//! worker. Messages addressed to [`CFPREFS_SYNTHETIC_GID`] are forwarded to
//! the broker's preference store by the kernel Mach layer, like the synthetic
//! `notifyd` and IOKit services.
//!
//! The wire payload carried by the Mach messages is libxpc's serialized XPC
//! dictionary ("CPX" wire format) containing the keys in
//! `CFPreferencesMessages`; see [`crate::cfprefs::xpc`] helpers for the
//! decoder/encoder used by the broker-side implementation. This module holds
//! the shared constants and small classification helpers used by both the
//! kernel and runtime crates.

/// Reserved bridge node id for the synthetic cfprefsd port.
pub const CFPREFS_SYNTHETIC_NODE: u32 = 0xFFFF_FFFD;
/// Global port id handed out by bootstrap lookup for cfprefsd.
pub const CFPREFS_SYNTHETIC_GID: u64 = ((CFPREFS_SYNTHETIC_NODE as u64) << 32) | 1;

/// Primary per-user agent service.
pub const CFPREFS_SERVICE_AGENT: &str = "com.apple.cfprefsd.agent";
/// Root/system daemon service.
pub const CFPREFS_SERVICE_DAEMON: &str = "com.apple.cfprefsd.daemon";
/// Launchd job label / alias for the agent.
pub const CFPREFS_XPC_AGENT: &str = "com.apple.cfprefsd.xpc.agent";
/// Launchd job label / alias for the daemon.
pub const CFPREFS_XPC_DAEMON: &str = "com.apple.cfprefsd.xpc.daemon";
/// Alternate bootstrap domain name used by a few legacy clients.
pub const CFPREFS_SERVICE_SYSTEM: &str = "com.apple.cfprefsd.system";
/// Alternate user-domain name.
pub const CFPREFS_SERVICE_USER: &str = "com.apple.cfprefsd.user";

/// All bootstrap names served by the synthetic cfprefsd.
pub const CFPREFS_SERVICE_NAMES: &[&str] = &[
    CFPREFS_SERVICE_AGENT,
    CFPREFS_SERVICE_DAEMON,
    CFPREFS_XPC_AGENT,
    CFPREFS_XPC_DAEMON,
    CFPREFS_SERVICE_SYSTEM,
    CFPREFS_SERVICE_USER,
];

/// True when a bootstrap lookup name belongs to cfprefsd.
pub fn is_cfprefs_service(name: &str) -> bool {
    CFPREFS_SERVICE_NAMES.contains(&name)
}

/// Mach message id used by libxpc's `xpc_pipe_routine` bootstrap lookup-handle
/// request (`XPC_MSG_ID_BASE | 0x324`).
pub const XPC_MSG_ID_REQUEST: u32 = 0x4000_0000;
/// Mach message id prefix used for `xpc_pipe_routine` replies.
pub const XPC_MSG_ID_RESPONSE: u32 = 0x2000_0000;
/// `xpc_pipe_routine` request id used by `bootstrap_look_up3`-style XPC
/// bootstrap lookup-handle discovery.
pub const XPC_ROUTINE_LOOKUP_HANDLE: u32 = 0x324;
/// `xpc_pipe_routine` request id used by libxpc's XPC bootstrap domain-port
/// state query.
pub const XPC_ROUTINE_DOMAIN_PORT: u32 = 0x12d;

/// XPC peer connection check-in message id ("t00w" on the wire) sent before
/// the first message on a new libxpc connection. It carries the request port
/// (MOVE_RECEIVE) and the peer event/notify send right (MAKE_SEND).
pub const XPC_MSG_ID_CONNECTION_CHECKIN: u32 = 0x7730_3074;
/// Alternate check-in id used when re-checking in a peer connection.
pub const XPC_MSG_ID_CONNECTION_RECHECKIN: u32 = 0x7749_4e74;

/// Minimal libxpc "CPX" serialized object model used by the bootstrap
/// lookup-handle protocol and the CFPreferences daemon messages.
pub mod wire {
    pub const MAGIC: &[u8; 4] = b"CPX@";
    pub const VERSION: u32 = 5;
    /// Root dictionary object header marker observed in CPX v5 messages.
    pub const HEADER_DICTIONARY: u32 = 0x0000_f000;
    /// Wire object type ids (header = `type_id << 12`).
    pub const TYPE_NULL: u32 = 0x1;
    pub const TYPE_BOOL: u32 = 0x2;
    pub const TYPE_INT64: u32 = 0x3;
    pub const TYPE_UINT64: u32 = 0x4;
    pub const TYPE_DOUBLE: u32 = 0x5;
    pub const TYPE_DATE: u32 = 0x7;
    pub const TYPE_DATA: u32 = 0x8;
    pub const TYPE_STRING: u32 = 0x9;
    pub const TYPE_UUID: u32 = 0xa;
    pub const TYPE_ARRAY: u32 = 0xe;
    pub const TYPE_MACH_PORT: u32 = 0xd;
    pub const TYPE_DICTIONARY: u32 = 0xf;

    /// A decoded XPC wire value.
    #[derive(Debug, Clone, PartialEq)]
    pub enum Value {
        Null,
        Bool(bool),
        Int64(i64),
        UInt64(u64),
        Double(f64),
        /// Seconds since 2001-01-01 UTC (XPC date encoding).
        Date(f64),
        Data(Vec<u8>),
        String(String),
        Uuid([u8; 16]),
        Array(Vec<Value>),
        /// Reference to an entry in the Mach message descriptor table.
        Port(u32),
        Dictionary(Vec<(String, Value)>),
        /// Unrecognized/unsupported wire object preserved as raw bytes.
        Raw { type_id: u32, bytes: Vec<u8> },
    }

    impl Value {
        pub fn as_bool(&self) -> Option<bool> {
            match self {
                Value::Bool(v) => Some(*v),
                _ => None,
            }
        }

        pub fn as_i64(&self) -> Option<i64> {
            match self {
                Value::Int64(v) => Some(*v),
                Value::UInt64(v) => i64::try_from(*v).ok(),
                _ => None,
            }
        }

        pub fn as_u64(&self) -> Option<u64> {
            match self {
                Value::UInt64(v) => Some(*v),
                Value::Int64(v) if *v >= 0 => Some(*v as u64),
                _ => None,
            }
        }

        pub fn as_str(&self) -> Option<&str> {
            match self {
                Value::String(v) => Some(v),
                _ => None,
            }
        }

        pub fn as_data(&self) -> Option<&[u8]> {
            match self {
                Value::Data(bytes) => Some(bytes),
                _ => None,
            }
        }

        pub fn as_array(&self) -> Option<&[Value]> {
            match self {
                Value::Array(values) => Some(values),
                _ => None,
            }
        }

        pub fn as_dict(&self) -> Option<&[(String, Value)]> {
            match self {
                Value::Dictionary(entries) => Some(entries),
                _ => None,
            }
        }

        pub fn get(&self, key: &str) -> Option<&Value> {
            self.as_dict()?
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
        }
    }

    fn round4(n: usize) -> usize {
        (n + 3) & !3
    }

    fn read_u32(bytes: &[u8], off: usize) -> Option<u32> {
        Some(u32::from_le_bytes(
            bytes.get(off..off + 4)?.try_into().ok()?,
        ))
    }

    fn read_u64(bytes: &[u8], off: usize) -> Option<u64> {
        Some(u64::from_le_bytes(
            bytes.get(off..off + 8)?.try_into().ok()?,
        ))
    }

    fn write_u32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u64(out: &mut Vec<u8>, v: u64) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn write_padded_cstr(out: &mut Vec<u8>, s: &str) {
        let start = out.len();
        out.extend_from_slice(s.as_bytes());
        out.push(0);
        let total = out.len() - start;
        out.resize(start + round4(total), 0);
    }

    /// Decodes a CPX payload (the bytes following the Mach message header and
    /// any descriptor table).
    pub fn decode_payload(payload: &[u8]) -> Option<Value> {
        if payload.get(0..4)? != MAGIC {
            return None;
        }
        if read_u32(payload, 4)? != VERSION {
            return None;
        }
        let header = read_u32(payload, 8)?;
        let len = read_u32(payload, 12)? as usize;
        let body = payload.get(16..16 + len)?;
        decode_value_with_header(header, body)
    }

    fn decode_value_at(bytes: &[u8], off: usize) -> Option<(Value, usize)> {
        let header = read_u32(bytes, off)?;
        let type_id = header >> 12;
        match type_id {
            TYPE_NULL => Some((Value::Null, off + 4)),
            TYPE_BOOL => {
                let v = read_u32(bytes, off + 4)? != 0;
                Some((Value::Bool(v), off + 8))
            }
            TYPE_INT64 => {
                let v = read_u64(bytes, off + 4)? as i64;
                Some((Value::Int64(v), off + 12))
            }
            TYPE_UINT64 => {
                let v = read_u64(bytes, off + 4)?;
                Some((Value::UInt64(v), off + 12))
            }
            TYPE_DOUBLE => {
                let bits = read_u64(bytes, off + 4)?;
                Some((Value::Double(f64::from_bits(bits)), off + 12))
            }
            TYPE_DATE => {
                let bits = read_u64(bytes, off + 4)?;
                Some((Value::Date(f64::from_bits(bits)), off + 12))
            }
            TYPE_DATA => {
                let len = read_u32(bytes, off + 4)? as usize;
                let data = bytes.get(off + 8..off + 8 + len)?.to_vec();
                let end = off + round4(8 + len);
                Some((Value::Data(data), end.min(bytes.len())))
            }
            TYPE_STRING => {
                let len = read_u32(bytes, off + 4)? as usize;
                let data = bytes.get(off + 8..off + 8 + len)?;
                let nul = data.iter().position(|&b| b == 0).unwrap_or(data.len());
                let s = String::from_utf8_lossy(&data[..nul]).into_owned();
                let end = off + round4(8 + len);
                Some((Value::String(s), end.min(bytes.len())))
            }
            TYPE_UUID => {
                let raw: [u8; 16] = bytes.get(off + 4..off + 20)?.try_into().ok()?;
                Some((Value::Uuid(raw), off + 20))
            }
            TYPE_ARRAY => {
                let len = read_u32(bytes, off + 4)? as usize;
                let body = bytes.get(off + 8..off + 8 + len)?;
                let value = decode_array_body(body)?;
                Some((value, off + 8 + len))
            }
            TYPE_DICTIONARY => {
                let len = read_u32(bytes, off + 4)? as usize;
                let body = bytes.get(off + 8..off + 8 + len)?;
                let value = decode_dictionary_body(body)?;
                Some((value, off + 8 + len))
            }
            TYPE_MACH_PORT => Some((Value::Port(header & 0xfff), off + 4)),
            _ => {
                // Unknown object: preserve remaining bytes so the caller can
                // reject the message cleanly instead of mis-parsing it.
                Some((
                    Value::Raw {
                        type_id,
                        bytes: bytes.get(off..).unwrap_or_default().to_vec(),
                    },
                    bytes.len(),
                ))
            }
        }
    }

    fn decode_dictionary_body(body: &[u8]) -> Option<Value> {
        let count = read_u32(body, 0)? as usize;
        if count > 4096 {
            return None;
        }
        let mut pos = 4usize;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let start = pos;
            let nul = body.get(start..)?.iter().position(|&b| b == 0)?;
            let key = String::from_utf8_lossy(body.get(start..start + nul)?).into_owned();
            pos = start + round4(nul + 1);
            let (value, next) = decode_value_at(body, pos)?;
            if next <= pos {
                return None;
            }
            pos = next;
            entries.push((key, value));
        }
        Some(Value::Dictionary(entries))
    }

    fn decode_array_body(body: &[u8]) -> Option<Value> {
        let count = read_u32(body, 0)? as usize;
        if count > 4096 {
            return None;
        }
        let mut pos = 4usize;
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            let (value, next) = decode_value_at(body, pos)?;
            if next <= pos {
                return None;
            }
            pos = next;
            values.push(value);
        }
        Some(Value::Array(values))
    }

    fn decode_value_with_header(header: u32, body: &[u8]) -> Option<Value> {
        let type_id = header >> 12;
        match type_id {
            TYPE_NULL => Some(Value::Null),
            TYPE_DICTIONARY => decode_dictionary_body(body),
            TYPE_ARRAY => decode_array_body(body),
            TYPE_STRING => {
                let nul = body.iter().position(|&b| b == 0).unwrap_or(body.len());
                Some(Value::String(
                    String::from_utf8_lossy(&body[..nul]).into_owned(),
                ))
            }
            TYPE_UUID => Some(Value::Uuid(body.get(0..16)?.try_into().ok()?)),
            TYPE_BOOL => Some(Value::Bool(read_u32(body, 0)? != 0)),
            TYPE_INT64 => Some(Value::Int64(read_u64(body, 0)? as i64)),
            TYPE_UINT64 => Some(Value::UInt64(read_u64(body, 0)?)),
            TYPE_DOUBLE => Some(Value::Double(f64::from_bits(read_u64(body, 0)?))),
            TYPE_DATE => Some(Value::Date(f64::from_bits(read_u64(body, 0)?))),
            TYPE_DATA => Some(Value::Data(body.to_vec())),
            _ => Some(Value::Raw {
                type_id,
                bytes: body.to_vec(),
            }),
        }
    }

    fn encode_value(out: &mut Vec<u8>, value: &Value) {
        match value {
            Value::Null => {
                write_u32(out, TYPE_NULL << 12);
            }
            Value::Bool(v) => {
                write_u32(out, TYPE_BOOL << 12);
                write_u32(out, u32::from(*v));
            }
            Value::Int64(v) => {
                write_u32(out, TYPE_INT64 << 12);
                write_u64(out, *v as u64);
            }
            Value::UInt64(v) => {
                write_u32(out, TYPE_UINT64 << 12);
                write_u64(out, *v);
            }
            Value::Double(v) => {
                write_u32(out, TYPE_DOUBLE << 12);
                write_u64(out, v.to_bits());
            }
            Value::Date(v) => {
                write_u32(out, TYPE_DATE << 12);
                write_u64(out, v.to_bits());
            }
            Value::Data(bytes) => {
                write_u32(out, TYPE_DATA << 12);
                write_u32(out, bytes.len() as u32);
                out.extend_from_slice(bytes);
                let pad = round4(bytes.len()) - bytes.len();
                out.resize(out.len() + pad, 0);
            }
            Value::String(s) => {
                write_u32(out, TYPE_STRING << 12);
                let len = s.len() + 1;
                write_u32(out, len as u32);
                out.extend_from_slice(s.as_bytes());
                out.push(0);
                let pad = round4(len) - len;
                out.resize(out.len() + pad, 0);
            }
            Value::Uuid(raw) => {
                write_u32(out, TYPE_UUID << 12);
                out.extend_from_slice(raw);
            }
            Value::Array(values) => {
                let mut body = Vec::new();
                write_u32(&mut body, values.len() as u32);
                for value in values {
                    encode_value(&mut body, value);
                }
                write_u32(out, TYPE_ARRAY << 12);
                write_u32(out, body.len() as u32);
                out.extend_from_slice(&body);
            }
            Value::Port(index) => {
                write_u32(out, (TYPE_MACH_PORT << 12) | *index);
            }
            Value::Dictionary(entries) => {
                let mut body = Vec::new();
                write_u32(&mut body, entries.len() as u32);
                for (key, value) in entries {
                    write_padded_cstr(&mut body, key);
                    encode_value(&mut body, value);
                }
                write_u32(out, TYPE_DICTIONARY << 12);
                write_u32(out, body.len() as u32);
                out.extend_from_slice(&body);
            }
            Value::Raw { .. } => {
                // Not re-encoded; callers should avoid placing Raw in replies.
            }
        }
    }

    /// Encodes a CPX payload whose root object is a dictionary.
    pub fn encode_dictionary(entries: &[(String, Value)]) -> Vec<u8> {
        let mut body = Vec::new();
        write_u32(&mut body, entries.len() as u32);
        for (key, value) in entries {
            write_padded_cstr(&mut body, key);
            encode_value(&mut body, value);
        }
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        write_u32(&mut out, VERSION);
        write_u32(&mut out, HEADER_DICTIONARY);
        write_u32(&mut out, body.len() as u32);
        out.extend_from_slice(&body);
        out
    }

    /// Looks up a string value in a decoded dictionary.
    pub fn dictionary_string<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
        value.get(key)?.as_str()
    }

    /// Builds a synthetic Mach reply carrying a CPX payload with the given
    /// `msgh_id` (normally [`super::XPC_MSG_ID_RESPONSE`]).
    pub fn build_mach_reply(msg_id: u32, payload: &[u8]) -> Vec<u8> {
        let size = 24 + payload.len();
        let mut out = vec![0u8; size];
        out[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        out[4..8].copy_from_slice(&(size as u32).to_le_bytes());
        out[20..24].copy_from_slice(&msg_id.to_le_bytes());
        out[24..].copy_from_slice(payload);
        out
    }

    /// Builds a complex Mach reply carrying one inline `MOVE_SEND` port
    /// descriptor (`port_name`) referenced as descriptor index 0 from the CPX
    /// payload.
    pub fn build_mach_reply_with_port(msg_id: u32, port_name: u32, payload: &[u8]) -> Vec<u8> {
        // header(24) + descriptor count(4) + one 12-byte port descriptor + payload
        let size = 40 + payload.len();
        let mut out = vec![0u8; size];
        // COMPLEX flag plus the same reply bits used by other synthetic replies.
        out[0..4].copy_from_slice(&(0x8000_0000u32 | 0x12).to_le_bytes());
        out[4..8].copy_from_slice(&(size as u32).to_le_bytes());
        out[20..24].copy_from_slice(&msg_id.to_le_bytes());
        out[24..28].copy_from_slice(&1u32.to_le_bytes());
        out[28..32].copy_from_slice(&port_name.to_le_bytes());
        // descriptor pad2 at 36..38, disposition at 38 (MOVE_SEND=17; this is
        // the receiver-visible form: the kernel rewrites sender COPY_SEND
        // descriptors to MOVE_SEND during delivery and libxpc's deserializer
        // requires 0x10..0x12 here), kind 0.
        out[38] = 17;
        out[40..].copy_from_slice(payload);
        out
    }

    /// Extracts the CPX payload from a raw Mach message (skipping the header
    /// and the inline descriptor table for complex messages).
    pub fn message_payload(bytes: &[u8]) -> Option<&[u8]> {
        if bytes.len() < 24 {
            return None;
        }
        let bits = read_u32(bytes, 0)?;
        let mut off = 24usize;
        if bits & 0x8000_0000 != 0 {
            let count = read_u32(bytes, 24)? as usize;
            off = 24 + 4 + count.checked_mul(12)?;
        }
        bytes.get(off..)
    }
}
