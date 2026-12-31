//! Synthetic system logging (`syslog(3)`, `os_log`, `com.apple.system.logger`).
//!
//! macOS 27.3 userland logging has several wire paths, all of which are
//! synthesized here without requiring a real `syslogd`/`logd`:
//!
//! * `syslog(3)` / `asl_log` / `__simple_asl_log` and the launchd fast path
//!   (`__os_log_simple_send`) ultimately send datagrams to the AF_UNIX
//!   datagram socket `/var/run/syslog`. The kernel redirects connects/sends
//!   targeting that path into an in-memory sink descriptor, so senders never
//!   block or fail with `ENOENT` when no daemon owns the socket.
//! * ASL clients address the Mach bootstrap service
//!   `com.apple.system.logger`. The broker resolves that name to a synthetic
//!   port and the kernel forwards the raw Mach/MIG request to the broker.
//! * libsystem_trace/libdispatch `os_log` (which also carries the legacy
//!   `syslog(3)` shim on macOS 27.3) resolves `com.apple.logd`, allocates a
//!   256 KiB firehose ring through `mach_make_memory_entry_64` (MIG 4817), and
//!   registers the buffer with one Mach message carrying port descriptors
//!   (id 11600). The kernel synthesizes the memory-entry right and scans the
//!   firehose slots for text records, forwarding them as os_log packets.
//! * Binary `__os_log_simple_send` payloads have a fixed 104-byte header
//!   (`u16 message_len`, `u16 subsystem_len`, `u8 os_log_type`, metadata)
//!   followed by two NUL-terminated strings. Text syslog datagrams are parsed
//!   as standard `<PRI>message` records (stripping the `[PID ...]` metadata
//!   suffix that `__simple_asl_send` appends).
//!
//! [`LogStore`] is the broker-shared ring buffer. Records keep their sequence
//! number after node/process exit (logs are history, not per-client state);
//! [`LogStore::release_node`] drops the node bookkeeping entry.

use std::collections::{BTreeSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

/// Mach bootstrap service name used by ASL/syslog clients.
pub const LOG_SERVICE_NAME: &str = "com.apple.system.logger";
/// MIG routine id libdispatch uses for firehose registration with logd.
pub const FIREHOSE_REGISTER_MIG_ID: i32 = 11600;
/// Firehose synchronous push (`push_and_wait`).
pub const FIREHOSE_PUSH_AND_WAIT_MIG_ID: i32 = 11601;
/// Firehose one-way push (`push_async`).
pub const FIREHOSE_PUSH_ASYNC_MIG_ID: i32 = 11602;
/// Firehose logging-preferences query (`get_logging_prefs`).
pub const FIREHOSE_GET_LOGGING_PREFS_MIG_ID: i32 = 11603;
/// Firehose string requirement query (`should_send_strings`).
pub const FIREHOSE_SHOULD_SEND_STRINGS_MIG_ID: i32 = 11604;
/// Additional ASL/bootstrap aliases resolved to the synthetic log service.
pub const LOG_SERVICE_ALIASES: &[&str] = &[
    LOG_SERVICE_NAME,
    "com.apple.system.syslog",
    "com.apple.system.syslog.master",
    // libsystem_trace's os_log path resolves the log daemon directly.
    "com.apple.logd",
    "com.apple.logd.events",
    "com.apple.logd.realtime",
];

/// Reserved bridge node id for the synthetic logger service port.
pub const SYSLOG_SYNTHETIC_NODE: u32 = 0xFFFF_FFFC;
/// Global port id handed out by bootstrap lookup for `com.apple.system.logger`.
pub const SYSLOG_SYNTHETIC_GID: u64 = (SYSLOG_SYNTHETIC_NODE as u64) << 32 | 1;

/// Maximum raw log packet forwarded to the broker (bytes).
pub const MAX_LOG_PACKET: usize = 64 * 1024;
/// Maximum decoded message length stored in a [`LogRecord`].
pub const MAX_LOG_MESSAGE: usize = 8 * 1024;
/// Default number of records retained in the shared ring buffer.
pub const DEFAULT_LOG_CAPACITY: usize = 2048;

/// [`LogRpcRequest::kind`] for a `/var/run/syslog` datagram.
pub const LOG_KIND_DATAGRAM: u8 = 0;
/// [`LogRpcRequest::kind`] for a raw Mach/MIG request to `system.logger`.
pub const LOG_KIND_MACH: u8 = 1;

/// Which userland logging path produced a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogChannel {
    /// Text datagram from `/var/run/syslog` (`syslog`, simple ASL).
    Syslog,
    /// Binary `__os_log_simple_send` datagram (`os_log_simple`).
    OsLog,
    /// Mach/MIG message addressed to `com.apple.system.logger`.
    Asl,
}

impl LogChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Syslog => "syslog",
            Self::OsLog => "os_log",
            Self::Asl => "asl",
        }
    }
}

/// Parsed fields extracted from one raw log payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLog {
    pub channel: LogChannel,
    /// Syslog severity (0 = emergency .. 7 = debug) when known.
    pub level: Option<u8>,
    /// Syslog facility (0 = kern .. 23 = local7) when known.
    pub facility: Option<u8>,
    pub subsystem: Option<String>,
    pub category: Option<String>,
    pub message: String,
}

/// One captured log entry in the shared ring buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRecord {
    pub seq: u64,
    /// Host wall-clock receive timestamp (Unix nanoseconds).
    pub timestamp_ns: u64,
    /// Worker node that delivered the record (0 if recorded directly).
    pub node: u32,
    pub pid: i32,
    pub uid: u32,
    pub euid: u32,
    pub channel: LogChannel,
    pub level: Option<u8>,
    pub facility: Option<u8>,
    pub subsystem: Option<String>,
    pub category: Option<String>,
    pub message: String,
}

/// True for Unix socket paths that synthetic logging intercepts.
pub fn is_socket_path(path: &str) -> bool {
    matches!(
        path,
        "/var/run/syslog"
            | "/private/var/run/syslog"
            | "/var/run/log"
            | "/private/var/run/log"
            | "/dev/log"
    )
}

/// True for Mach bootstrap names routed to the synthetic logger service.
///
/// libsystem_asl derives a per-user/per-process service name rather than
/// always using `com.apple.system.logger`: root clients use
/// `com.apple.system.syslog.<pid>`, other users use
/// `user.uid.<uid>.syslog.<pid>`. All of those, plus the explicit aliases,
/// resolve to the same shared synthetic log port.
pub fn is_service_name(name: &str) -> bool {
    if LOG_SERVICE_ALIASES.contains(&name) {
        return true;
    }
    if let Some(rest) = name.strip_prefix("com.apple.system.syslog.") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(rest) = name.strip_prefix("user.uid.") {
        // user.uid.<uid>.syslog.<pid|gid>
        if let Some((uid, tail)) = rest.split_once(".syslog.")
            && !uid.is_empty()
            && uid.bytes().all(|b| b.is_ascii_digit())
            && !tail.is_empty()
            && tail.bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn truncate_message(mut message: String) -> String {
    if message.len() <= MAX_LOG_MESSAGE {
        return message;
    }
    let mut end = MAX_LOG_MESSAGE;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message.truncate(end);
    message.push_str("...(truncated)");
    message
}

fn cstr_lossy(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn looks_like_subsystem(s: &str) -> bool {
    s.contains('.') && !s.chars().any(char::is_whitespace)
}

fn os_log_type_to_severity(kind: u8) -> Option<u8> {
    match kind {
        0 => Some(5),  // OS_LOG_TYPE_DEFAULT -> notice
        1 => Some(6),  // OS_LOG_TYPE_INFO -> info
        2 => Some(7),  // OS_LOG_TYPE_DEBUG -> debug
        16 => Some(3), // OS_LOG_TYPE_ERROR -> err
        17 => Some(2), // OS_LOG_TYPE_FAULT -> crit
        _ => None,
    }
}

/// Parses the 104-byte-header `__os_log_simple_send` datagram layout.
fn parse_os_log_simple(bytes: &[u8]) -> Option<ParsedLog> {
    if bytes.len() < 108 {
        return None;
    }
    let first_len = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
    let second_len = usize::from(u16::from_le_bytes([bytes[2], bytes[3]]));
    let kind = bytes[4];
    if first_len == 0 || first_len > MAX_LOG_PACKET || second_len > MAX_LOG_PACKET {
        return None;
    }
    if 104usize.checked_add(first_len)?.checked_add(second_len)? != bytes.len() {
        return None;
    }
    if kind > 0x20 || !matches!(kind, 0 | 1 | 2 | 16 | 17) {
        return None;
    }
    let message = truncate_message(cstr_lossy(&bytes[104..104 + first_len]));
    let mut subsystem = None;
    let mut category = None;
    if second_len > 0 {
        let second = cstr_lossy(&bytes[104 + first_len..104 + first_len + second_len]);
        if !second.is_empty() {
            if looks_like_subsystem(&second) {
                subsystem = Some(second);
            } else {
                category = Some(second);
            }
        }
    }
    Some(ParsedLog {
        channel: LogChannel::OsLog,
        level: os_log_type_to_severity(kind),
        facility: None,
        subsystem,
        category,
        message,
    })
}

/// Parses a classic/simple text syslog datagram.
fn parse_text_datagram(bytes: &[u8]) -> ParsedLog {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let raw = String::from_utf8_lossy(&bytes[..end]);
    let mut text = raw.trim_end_matches(['\r', '\n', ' ', '\0']).to_string();
    let mut level = None;
    let mut facility = None;
    if let Some(after) = text.strip_prefix('<')
        && let Some(end) = after.find('>')
        && (1..=3).contains(&end)
        && after[..end].bytes().all(|b| b.is_ascii_digit())
        && let Ok(pri) = after[..end].parse::<u32>()
    {
        facility = Some(((pri >> 3) & 0xff) as u8);
        level = Some((pri & 7) as u8);
        text = after[end + 1..].to_string();
    }
    // `__simple_asl_send` appends ` [PID n] [UID n] [GID n] [Time ...]`.
    let message = if let Some(idx) = text.find(" [PID ") {
        text[..idx].trim_end().to_string()
    } else {
        text.trim().to_string()
    };
    ParsedLog {
        channel: LogChannel::Syslog,
        level,
        facility,
        subsystem: None,
        category: None,
        message: truncate_message(message),
    }
}

/// Decodes one `/var/run/syslog` datagram (binary os_log_simple or text).
pub fn parse_datagram(bytes: &[u8]) -> ParsedLog {
    parse_os_log_simple(bytes).unwrap_or_else(|| parse_text_datagram(bytes))
}

fn printable_runs(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if (0x20..0x7f).contains(&b) {
            start.get_or_insert(idx);
        } else if let Some(s) = start.take()
            && idx - s >= 3
        {
            out.push(String::from_utf8_lossy(&bytes[s..idx]).into_owned());
        }
    }
    if let Some(s) = start
        && bytes.len() - s >= 3
    {
        out.push(String::from_utf8_lossy(&bytes[s..]).into_owned());
    }
    out
}

/// Best-effort extraction of log text from a raw Mach/MIG request to
/// `com.apple.system.logger`. ASL stores its attributes as NUL-terminated
/// printable strings in the message body, so joining the printable runs keeps
/// the subsystem/category/message info visible in the ring buffer.
pub fn parse_mach_request(bytes: &[u8]) -> ParsedLog {
    let body = if bytes.len() > 24 { &bytes[24..] } else { bytes };
    let mut strings: Vec<String> = printable_runs(body)
        .into_iter()
        .filter(|s| !s.starts_with("com.apple."))
        .collect();
    strings.dedup();
    let mut subsystem = None;
    let mut category = None;
    let mut rest = Vec::new();
    for s in strings {
        if subsystem.is_none() && looks_like_subsystem(&s) {
            subsystem = Some(s);
        } else if category.is_none() && s.len() <= 48 && !s.contains(' ') {
            category = Some(s);
        } else {
            rest.push(s);
        }
    }
    let message = if rest.is_empty() {
        if let Some(cat) = category.take() {
            cat
        } else {
            format!("<{} byte mach log request>", bytes.len())
        }
    } else {
        rest.join(" ")
    };
    ParsedLog {
        channel: LogChannel::Asl,
        level: None,
        facility: None,
        subsystem,
        category,
        message: truncate_message(message),
    }
}

/// In-memory ring buffer of captured log records.
#[derive(Debug, Clone)]
pub struct LogStore {
    capacity: usize,
    records: VecDeque<LogRecord>,
    next_seq: u64,
    total: u64,
    active_nodes: BTreeSet<u32>,
}

impl Default for LogStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LogStore {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_LOG_CAPACITY)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            records: VecDeque::new(),
            next_seq: 0,
            total: 0,
            active_nodes: BTreeSet::new(),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Total records ever accepted (including evicted ones).
    pub fn total_recorded(&self) -> u64 {
        self.total
    }

    /// Sequence number of the most recently recorded entry.
    pub fn last_seq(&self) -> u64 {
        self.next_seq
    }

    /// Number of worker nodes that have contributed records and not exited.
    pub fn tracked_nodes(&self) -> usize {
        self.active_nodes.len()
    }

    pub fn clear(&mut self) {
        self.records.clear();
    }

    /// Drops per-node client bookkeeping when a worker exits. Captured log
    /// history remains available for post-mortem inspection.
    pub fn release_node(&mut self, node: u32) {
        self.active_nodes.remove(&node);
    }

    pub fn records(&self) -> Vec<LogRecord> {
        self.records.iter().cloned().collect()
    }

    /// Records with `seq > after_seq`.
    pub fn records_since(&self, after_seq: u64) -> Vec<LogRecord> {
        self.records
            .iter()
            .filter(|r| r.seq > after_seq)
            .cloned()
            .collect()
    }

    pub fn last(&self) -> Option<&LogRecord> {
        self.records.back()
    }

    #[allow(clippy::too_many_arguments)]
    fn push(&mut self, node: u32, pid: i32, uid: u32, euid: u32, parsed: ParsedLog) -> LogRecord {
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        self.total = self.total.saturating_add(1);
        self.active_nodes.insert(node);
        let timestamp_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let record = LogRecord {
            seq: self.next_seq,
            timestamp_ns,
            node,
            pid,
            uid,
            euid,
            channel: parsed.channel,
            level: parsed.level,
            facility: parsed.facility,
            subsystem: parsed.subsystem,
            category: parsed.category,
            message: parsed.message,
        };
        self.records.push_back(record.clone());
        while self.records.len() > self.capacity {
            self.records.pop_front();
        }
        record
    }

    /// Parses and records one `/var/run/syslog` datagram.
    pub fn record_datagram(
        &mut self,
        node: u32,
        pid: i32,
        uid: u32,
        euid: u32,
        bytes: &[u8],
    ) -> LogRecord {
        self.push(node, pid, uid, euid, parse_datagram(bytes))
    }

    /// Parses and records one raw Mach/MIG request to `system.logger`.
    pub fn record_mach(
        &mut self,
        node: u32,
        pid: i32,
        uid: u32,
        euid: u32,
        bytes: &[u8],
    ) -> LogRecord {
        self.push(node, pid, uid, euid, parse_mach_request(bytes))
    }

    /// Records an already-parsed entry (used by tests and synthetic tooling).
    pub fn record_parsed(
        &mut self,
        node: u32,
        pid: i32,
        uid: u32,
        euid: u32,
        parsed: ParsedLog,
    ) -> LogRecord {
        self.push(node, pid, uid, euid, parsed)
    }

    /// Formats one record as a single human-readable line.
    pub fn format_record(record: &LogRecord) -> String {
        let secs = record.timestamp_ns / 1_000_000_000;
        let nanos = record.timestamp_ns % 1_000_000_000;
        let mut line = format!(
            "[{secs}.{nanos:09}] [pid={} uid={} euid={}] [{}]",
            record.pid,
            record.uid,
            record.euid,
            record.channel.as_str()
        );
        if let Some(level) = record.level {
            line.push_str(&format!(" [level={level}]"));
        }
        if let Some(subsystem) = &record.subsystem {
            line.push_str(&format!(" [{subsystem}]"));
        }
        if let Some(category) = &record.category {
            line.push_str(&format!(" [{category}]"));
        }
        line.push(' ');
        line.push_str(&record.message);
        line
    }
}

#[derive(Debug, Clone, Copy)]
struct FirehoseEntry {
    port: u32,
    address: u64,
    size: u64,
}

#[derive(Debug, Default)]
struct ActiveFirehose {
    address: u64,
    size: u64,
    seen: BTreeSet<(usize, u64)>,
}

/// Tracks guest firehose buffers created via `mach_make_memory_entry_64`.
/// libdispatch's firehose client writes os_log/syslog-shim records into these
/// shared-memory rings; the kernel scans them opportunistically and feeds the
/// extracted messages into the shared broker log ring.
#[derive(Debug, Default)]
pub struct FirehoseBuffers {
    entries: Vec<FirehoseEntry>,
    active: Vec<ActiveFirehose>,
}

/// Size of one firehose log slot (the ring starts at offset `0x1000`).
const FIREHOSE_SLOT_SIZE: usize = 0x1000;
/// Offset of the first firehose log slot in the 256 KiB buffer.
const FIREHOSE_RING_START: usize = 0x1000;
/// Offsets of the firehose ring producer-head counters in the buffer header.
const FIREHOSE_RING_MEM_HEAD_OFFSET: usize = 0x140;
const FIREHOSE_RING_IO_HEAD_OFFSET: usize = 0x180;
const FIREHOSE_BANK_MEM_FLUSHED_OFFSET: usize = 0x1d0;
const FIREHOSE_BANK_IO_FLUSHED_OFFSET: usize = 0x1e8;
/// Header dwords at the start of each slot.
const FIREHOSE_SLOT_HEADER_MIN: usize = 0x20;
const FIREHOSE_SLOT_HEADER_MAX: usize = 0x400;

impl FirehoseBuffers {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn activate(&mut self, address: u64, size: u64) {
        if address == 0 || size < (FIREHOSE_SLOT_SIZE * 2) as u64 {
            return;
        }
        if self.active.iter().any(|a| a.address == address) {
            return;
        }
        self.active.push(ActiveFirehose {
            address,
            size,
            seen: BTreeSet::new(),
        });
    }
}

fn hash_slot(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

fn slot_strings(slot: &[u8], start: usize) -> Option<String> {
    let mut out = Vec::new();
    let mut off = start;
    while off < slot.len() {
        let end = slot[off..].iter().position(|&b| b == 0)? + off;
        if end == off {
            // A single NUL terminates the string area.
            break;
        }
        let text = &slot[off..end];
        if !text
            .iter()
            .all(|&b| b == b'\t' || b == b'\n' || (b >= 0x20 && b != 0x7f))
        {
            return None;
        }
        out.push(String::from_utf8_lossy(text).into_owned());
        off = end + 1;
        if out.len() >= 16 {
            break;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(truncate_message(out.join(" ")))
    }
}

/// Parses complete firehose slots and returns `(slot_index, hash, message)`
/// for slots that look like log records.
fn extract_firehose_slots(buffer: &[u8]) -> Vec<(usize, u64, String)> {
    let mut found = Vec::new();
    let mut off = FIREHOSE_RING_START;
    while off + FIREHOSE_SLOT_SIZE <= buffer.len() {
        let slot = &buffer[off..off + FIREHOSE_SLOT_SIZE];
        let header_size = usize::from(u16::from_le_bytes([slot[0], slot[1]]));
        let strings_off = usize::from(u16::from_le_bytes([slot[2], slot[3]]));
        if (FIREHOSE_SLOT_HEADER_MIN..=FIREHOSE_SLOT_HEADER_MAX).contains(&header_size)
            && strings_off >= header_size
            && strings_off < FIREHOSE_SLOT_SIZE
            && let Some(message) = slot_strings(slot, strings_off)
        {
            let hash = hash_slot(slot);
            found.push((off, hash, message));
        }
        off += FIREHOSE_SLOT_SIZE;
    }
    found
}

/// Builds an `__os_log_simple_send`-shaped datagram so the broker can record
/// a message extracted from a firehose buffer through the normal parser.
pub(crate) fn encode_os_log_packet(message: &str, subsystem: &str, kind: u8) -> Vec<u8> {
    let mut first = message.as_bytes().to_vec();
    first.truncate(MAX_LOG_PACKET.saturating_sub(128));
    first.push(0);
    let mut second = subsystem.as_bytes().to_vec();
    second.truncate(1024);
    if !second.is_empty() {
        second.push(0);
    }
    let mut packet = vec![0u8; 104];
    packet[0..2].copy_from_slice(&(first.len() as u16).to_le_bytes());
    packet[2..4].copy_from_slice(&(second.len() as u16).to_le_bytes());
    packet[4] = kind;
    packet.extend_from_slice(&first);
    packet.extend_from_slice(&second);
    packet
}

impl crate::Kernel {
    /// Records a synthetic memory-entry port that backs a firehose buffer.
    pub(crate) fn note_firehose_memory_entry(&mut self, port: u32, address: u64, size: u64) {
        if address != 0 && size != 0 {
            self.firehose.entries.push(FirehoseEntry {
                port,
                address,
                size,
            });
        }
    }

    /// Inspects a Mach registration request for descriptors naming tracked
    /// memory-entry ports and activates the corresponding firehose buffers.
    pub(crate) fn note_firehose_registration(&mut self, bytes: &[u8]) {
        if bytes.len() < 28 {
            return;
        }
        let bits = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        if bits & 0x8000_0000 == 0 {
            return;
        }
        let count = u32::from_le_bytes(bytes[24..28].try_into().unwrap());
        let Ok(descriptors) = crate::mach_bridge::parse_descriptors(bytes, count) else {
            return;
        };
        let mut addresses = Vec::new();
        for desc in descriptors {
            for entry in &self.firehose.entries {
                if desc.name == entry.port {
                    addresses.push((entry.address, entry.size));
                }
            }
        }
        for (address, size) in addresses {
            self.firehose.activate(address, size);
        }
    }

    /// Reads the current producer tail positions from the client firehose
    /// ring so a synchronous push reply can acknowledge all enqueued chunks.
    pub(crate) fn firehose_flushed_positions(&mut self) -> (u64, u64) {
        self.flush_firehose();
        let Some(address) = self.firehose.active.first().map(|a| a.address) else {
            return (0, 0);
        };
        let load_u16 = |offset: usize| {
            self.memory
                .read_bytes(address + offset as u64, 2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
        };
        let load_u64 = |offset: usize| {
            self.memory
                .read_bytes(address + offset as u64, 8)
                .map(|b| u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8])))
        };
        let (Some(mem_head), Some(io_head), Some(old_mem), Some(old_io)) = (
            load_u16(FIREHOSE_RING_MEM_HEAD_OFFSET),
            load_u16(FIREHOSE_RING_IO_HEAD_OFFSET),
            load_u64(FIREHOSE_BANK_MEM_FLUSHED_OFFSET),
            load_u64(FIREHOSE_BANK_IO_FLUSHED_OFFSET),
        ) else {
            return (0, 0);
        };
        // The producer heads are 16-bit ring positions while the bank's
        // acknowledged counters are monotonic 64-bit positions.
        let mem_delta = mem_head.wrapping_sub(old_mem as u16);
        let io_delta = io_head.wrapping_sub(old_io as u16);
        let mem_flushed = old_mem.wrapping_add(u64::from(mem_delta));
        let io_flushed = old_io.wrapping_add(u64::from(io_delta));
        (mem_flushed, io_flushed)
    }

    /// Scans active firehose buffers for newly written slots and forwards each
    /// decoded message to the shared broker log ring.
    pub(crate) fn flush_firehose(&mut self) {
        if self.firehose.active.is_empty() {
            return;
        }
        let mut packets = Vec::new();
        for active in &mut self.firehose.active {
            let Some(buffer) = self.memory.read_bytes(active.address, active.size as usize) else {
                continue;
            };
            for (offset, hash, message) in extract_firehose_slots(buffer) {
                if active.seen.insert((offset, hash)) {
                    packets.push(encode_os_log_packet(&message, "", 0));
                }
            }
        }
        for packet in packets {
            self.forward_log(LOG_KIND_DATAGRAM, &packet);
        }
    }

    /// Periodic flush hook (bounded: scans at most every 128 guest syscalls).
    pub(crate) fn maybe_flush_firehose(&mut self) {
        if self.firehose.active.is_empty() {
            return;
        }
        let ticks = self
            .bsd_syscall_count
            .saturating_add(self.mach_trap_count);
        if ticks.is_multiple_of(128) {
            self.flush_firehose();
        }
    }

    fn forward_log(&mut self, kind: u8, bytes: &[u8]) {
        let capped = &bytes[..bytes.len().min(MAX_LOG_PACKET)];
        let request = crate::mach_bridge::LogRpcRequest {
            pid: self.pid,
            uid: self.uid,
            euid: self.euid,
            kind,
            bytes: capped.to_vec(),
        };
        let bridged = if self.has_mach_bridge() {
            self.bridge_log(request)
                .is_some_and(|response| response.status == 0)
        } else {
            false
        };
        if !bridged {
            let node = self.mach_node_id as u32;
            if kind == LOG_KIND_MACH {
                self.log_store
                    .record_mach(node, self.pid, self.uid, self.euid, capped);
            } else {
                self.log_store
                    .record_datagram(node, self.pid, self.uid, self.euid, capped);
            }
        }
    }

    /// Routes one `/var/run/syslog` datagram to the shared broker log ring
    /// (or the kernel-local ring when no Mach bridge is installed).
    pub(crate) fn capture_log_datagram(&mut self, bytes: &[u8]) {
        self.forward_log(LOG_KIND_DATAGRAM, bytes);
    }

    /// Routes one raw Mach request addressed to `com.apple.system.logger`.
    pub(crate) fn capture_log_mach(&mut self, bytes: &[u8]) {
        self.forward_log(LOG_KIND_MACH, bytes);
    }

    /// Local fallback log records (used when no Mach broker is installed).
    pub fn local_log_records(&self) -> Vec<LogRecord> {
        self.log_store.records()
    }
}
