//! Cross-process VFS IPC broker.
//!
//! Guest processes spawn as independent host worker processes, so in-process
//! `Rc`/`RefCell` objects (pipes, socket pairs, bound AF_UNIX sockets, POSIX
//! shared memory) cannot be shared between a parent and its children. The
//! supervisor starts one [`BrokerServer`] on a loopback TCP port; every worker
//! connects a [`BrokerClient`] session and the VFS routes broker-backed
//! descriptors through it. When no broker is attached the VFS keeps using the
//! original in-process implementations (keeping unit tests and single-process
//! runs unchanged).
//!
//! The broker owns:
//! * the AF_UNIX path namespace (`bind`/`listen`/`connect`/`accept`, stream,
//!   seqpacket and datagram sockets, `unlink`);
//! * bounded pipe buffers and endpoint reference counts;
//! * connected stream buffers and datagram queues, including `SCM_RIGHTS`
//!   descriptor transfer (broker-backed descriptors only);
//! * named POSIX shared-memory objects (`shm_open`/`shm_unlink`/`ftruncate`);
//! * the handle table that process spawn/fork descriptors reference.
//!
//! Readiness is queried synchronously (`poll`), matching the nonblocking
//! sandbox contract (`EAGAIN` instead of blocking).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::abi::*;
use crate::ipc::{SOCKET_CAPACITY, SOCKET_DGRAM_MAX_QUEUE, SocketType, SHM_MAX_SIZE};
use crate::net::{NetAddr, NetPoll, NetSocketOps};
use crate::net_stack::{NetCore, NetSocket};
use crate::VfsError;

const MAX_FRAME: usize = 512 * 1024 * 1024;
const MAX_DGRAM_BYTES: usize = SOCKET_CAPACITY;
const PIPE_CAPACITY: usize = crate::ipc::PIPE_CAPACITY;

fn err(errno: u64) -> VfsError {
    VfsError::new(errno)
}

/// Loopback endpoint + authentication token shared by the supervisor and its
/// workers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerEndpoint {
    pub addr: String,
    pub token: String,
}

/// Result of a broker socket receive with optional claimed descriptors.
type BrokerRecv = Result<(Vec<u8>, Option<String>, Vec<ClaimedHandle>), VfsError>;
/// Listener lookup fields: object id, path, type, listening, closed, backlog,
/// queued connections.
type ListenerLookup = (u64, String, SocketType, bool, bool, usize, usize);

/// Readiness snapshot returned by the broker.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BrokerPoll {
    pub readable: bool,
    pub writable: bool,
    pub hup: bool,
    pub err: bool,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub read_eof: bool,
    pub write_eof: bool,
}

/// Cross-worker signal request queued by the broker for a target pid.
///
/// The sender resolves the target through published process records and asks
/// the broker to enqueue this request. The target runtime drains it during its
/// process-host poll and validates `can_signal` unless `privileged` is set
/// (kernel-generated tty signals).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSignal {
    pub target_pid: i32,
    pub signal: u32,
    pub sender_pid: i32,
    pub sender_uid: u32,
    pub sender_euid: u32,
    pub sender_suid: u32,
    pub sender_sid: i32,
    pub privileged: bool,
}

/// Metadata for a broker handle claimed into a worker session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimedKind {
    Pipe {
        writer: bool,
        capacity: usize,
    },
    Stream {
        sock_type: i32,
        local: Option<String>,
        peer: Option<String>,
    },
    Listener {
        sock_type: i32,
        path: String,
        listening: bool,
    },
    Datagram {
        local: Option<String>,
        peer: Option<String>,
    },
    Shm {
        name: String,
        mode: u16,
        ino: u64,
    },
    /// AF_INET/AF_INET6 loopback socket served by the shared network broker.
    Net {
        domain: i32,
        sock_type: i32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedHandle {
    pub handle: u64,
    pub kind: ClaimedKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HandleEntry {
    obj: u64,
    kind: HKind,
    owner: Option<u64>,
    creator: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HKind {
    PipeRead,
    PipeWrite,
    StreamSide(usize),
    Listener,
    Dgram,
    Shm,
    Net,
}

struct Message {
    data: Vec<u8>,
    /// Unowned broker handle ids representing SCM_RIGHTS payloads.
    fds: Vec<u64>,
}

struct StreamState {
    sock_type: SocketType,
    queues: [VecDeque<Message>; 2],
    bytes: [usize; 2],
    refs: [usize; 2],
    shutdown_rd: [bool; 2],
    shutdown_wr: [bool; 2],
    local: [Option<String>; 2],
    peer: [Option<String>; 2],
}

impl StreamState {
    fn new(
        sock_type: SocketType,
        local0: Option<String>,
        peer0: Option<String>,
        local1: Option<String>,
        peer1: Option<String>,
    ) -> Self {
        Self {
            sock_type,
            queues: [VecDeque::new(), VecDeque::new()],
            bytes: [0, 0],
            refs: [0, 0],
            shutdown_rd: [false, false],
            shutdown_wr: [false, false],
            local: [local0, local1],
            peer: [peer0, peer1],
        }
    }

    fn eof(&self, side: usize) -> bool {
        let peer = side ^ 1;
        self.shutdown_rd[side] || self.shutdown_wr[peer] || self.refs[peer] == 0
    }

    fn write_blocked(&self, side: usize) -> Option<u64> {
        let peer = side ^ 1;
        if self.shutdown_wr[side] || self.shutdown_rd[peer] || self.refs[peer] == 0 {
            return Some(EPIPE);
        }
        None
    }

    fn poll(&self, side: usize) -> BrokerPoll {
        let peer = side ^ 1;
        let peer_gone = self.refs[peer] == 0;
        let readable = !self.queues[side].is_empty()
            || self.shutdown_rd[side]
            || self.shutdown_wr[peer]
            || peer_gone;
        let writable = !self.shutdown_wr[side]
            && !self.shutdown_rd[peer]
            && !peer_gone
            && self.bytes[peer] < SOCKET_CAPACITY
            && (self.sock_type == SocketType::Stream
                || self.queues[peer].len() < SOCKET_DGRAM_MAX_QUEUE);
        let read_eof = self.queues[side].is_empty() && self.eof(side);
        let write_eof =
            self.shutdown_wr[side] || self.shutdown_rd[peer] || peer_gone;
        BrokerPoll {
            readable,
            writable,
            hup: peer_gone || self.shutdown_wr[peer],
            err: peer_gone || self.shutdown_rd[peer],
            read_bytes: if self.sock_type == SocketType::Stream {
                self.bytes[side] as u64
            } else {
                self.queues[side].len() as u64
            },
            write_bytes: if writable {
                (SOCKET_CAPACITY.saturating_sub(self.bytes[peer])) as u64
            } else {
                0
            },
            read_eof,
            write_eof,
        }
    }
}

struct PipeState {
    buf: VecDeque<u8>,
    capacity: usize,
    readers: usize,
    writers: usize,
}

impl PipeState {
    fn new() -> Self {
        Self {
            buf: VecDeque::with_capacity(PIPE_CAPACITY),
            capacity: PIPE_CAPACITY,
            readers: 0,
            writers: 0,
        }
    }

    fn poll_read(&self) -> BrokerPoll {
        let has = !self.buf.is_empty();
        BrokerPoll {
            readable: has || self.writers == 0,
            writable: false,
            hup: self.writers == 0,
            err: false,
            read_bytes: self.buf.len() as u64,
            write_bytes: 0,
            read_eof: self.buf.is_empty() && self.writers == 0,
            write_eof: false,
        }
    }

    fn poll_write(&self) -> BrokerPoll {
        let used = self.buf.len();
        let space = self.capacity.saturating_sub(used);
        BrokerPoll {
            readable: false,
            writable: self.readers > 0 && space > 0,
            hup: false,
            err: self.readers == 0,
            read_bytes: 0,
            write_bytes: if self.readers > 0 { space as u64 } else { 0 },
            read_eof: false,
            write_eof: self.readers == 0,
        }
    }
}

struct ListenerState {
    path: String,
    sock_type: SocketType,
    listening: bool,
    closed: bool,
    backlog: usize,
    /// Stream object ids whose side 0 is pending accept (each owns one side-0
    /// reference).
    queue: VecDeque<u64>,
    refs: usize,
    bound: bool,
}

struct DgramMsg {
    data: Vec<u8>,
    from: Option<String>,
    fds: Vec<u64>,
}

struct DgramState {
    local: Option<String>,
    peer: Option<String>,
    queue: VecDeque<DgramMsg>,
    bytes: usize,
    shutdown_rd: bool,
    shutdown_wr: bool,
    refs: usize,
    closed: bool,
    bound: bool,
}

impl DgramState {
    fn poll(&self, peer_broken: bool) -> BrokerPoll {
        let readable = self.shutdown_rd || !self.queue.is_empty();
        let broken = self.shutdown_wr || peer_broken;
        BrokerPoll {
            readable,
            writable: !broken,
            hup: false,
            err: broken,
            read_bytes: self.bytes as u64,
            write_bytes: if broken {
                0
            } else {
                (SOCKET_CAPACITY.saturating_sub(self.bytes)) as u64
            },
            read_eof: self.shutdown_rd,
            write_eof: self.shutdown_wr,
        }
    }
}

struct ShmState {
    name: String,
    mode: u16,
    ino: u64,
    data: Vec<u8>,
    refs: usize,
    unlinked: bool,
}

/// Shared AF_INET/AF_INET6 loopback namespace. All access is serialized by
/// the enclosing `BrokerState` mutex; the `Send` wrapper lets the broker
/// state live behind the server threads' `Arc<Mutex<...>>` even though the
/// in-memory socket state uses `Rc`/`RefCell` internally.
struct NetNamespace {
    core: Rc<RefCell<NetCore>>,
}

// SAFETY: every access to the wrapped `Rc` state happens while holding the
// `BrokerState` mutex, so no two broker threads touch it concurrently.
unsafe impl Send for NetNamespace {}

impl NetNamespace {
    fn new() -> Self {
        Self {
            core: Rc::new(RefCell::new(NetCore::new())),
        }
    }
}

struct NetObject(Rc<RefCell<dyn NetSocketOps>>);

// SAFETY: see `NetNamespace`; all access is serialized by `BrokerState`.
unsafe impl Send for NetObject {}

struct NetState {
    sock: NetObject,
    refs: usize,
}

enum Object {
    Pipe(PipeState),
    Stream(StreamState),
    Listener(ListenerState),
    Dgram(DgramState),
    Shm(ShmState),
    Net(NetState),
}

#[derive(Default)]
struct Session {
    handles: BTreeSet<u64>,
    /// Exported-but-unclaimed spawn tokens created by this session.
    exports: BTreeSet<u64>,
}

struct BrokerState {
    objects: BTreeMap<u64, Object>,
    handles: BTreeMap<u64, HandleEntry>,
    sessions: BTreeMap<u64, Session>,
    /// AF_UNIX guest path -> object id (listener or datagram).
    namespace: BTreeMap<String, u64>,
    /// POSIX shm name -> object id.
    shm_names: BTreeMap<String, u64>,
    /// Shared loopback IPv4/IPv6 namespace for all broker sessions.
    net: NetNamespace,
    /// Latest published process-record blobs (encoded by the runtime),
    /// keyed by pid, for cross-worker `proc_info`/`sysctl` enumeration.
    processes: BTreeMap<i32, Vec<u8>>,
    /// Broker session that most recently published each process record, used
    /// to drop records when a worker session closes.
    process_publishers: BTreeMap<i32, u64>,
    /// Pending cross-worker signal requests keyed by target pid.
    pending_signals: BTreeMap<i32, VecDeque<ProcessSignal>>,
    /// Next guest PID candidate handed out by the broker-wide allocator so
    /// children forked by different workers cannot reuse the same PID.
    next_process_pid: i32,
    next_id: u64,
    next_shm_ino: u64,
}

impl BrokerState {
    fn new() -> Self {
        Self {
            objects: BTreeMap::new(),
            handles: BTreeMap::new(),
            sessions: BTreeMap::new(),
            namespace: BTreeMap::new(),
            shm_names: BTreeMap::new(),
            net: NetNamespace::new(),
            processes: BTreeMap::new(),
            process_publishers: BTreeMap::new(),
            pending_signals: BTreeMap::new(),
            next_process_pid: 1000,
            next_id: 1,
            next_shm_ino: 0x5348_4d00_0000_0000,
        }
    }

    /// Allocates the next guest PID from the broker-wide sequence, skipping
    /// PID 1 and currently published process PIDs. The sequence advances on
    /// every allocation so concurrent workers cannot receive the same value
    /// before either publishes a record.
    fn allocate_process_pid(&mut self) -> i32 {
        const PID_MIN: i32 = 2;
        const PID_MAX: i32 = 99_998;
        let mut candidate = self.next_process_pid.clamp(PID_MIN, PID_MAX);
        for _ in 0..(PID_MAX - PID_MIN + 1) {
            let free = !self.processes.contains_key(&candidate);
            self.next_process_pid = if candidate >= PID_MAX {
                PID_MIN
            } else {
                candidate + 1
            };
            if free {
                return candidate;
            }
            candidate = self.next_process_pid;
        }
        // Table is saturated; the caller's kernel process table will reject
        // the duplicate if it is still in use.
        candidate
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    fn create_session(&mut self) -> u64 {
        let id = self.alloc_id();
        self.sessions.insert(id, Session::default());
        id
    }

    fn insert_handle(
        &mut self,
        owner: Option<u64>,
        creator: Option<u64>,
        obj: u64,
        kind: HKind,
    ) -> u64 {
        let id = self.alloc_id();
        self.handles.insert(
            id,
            HandleEntry {
                obj,
                kind,
                owner,
                creator,
            },
        );
        if let Some(session) = owner
            && let Some(s) = self.sessions.get_mut(&session)
        {
            s.handles.insert(id);
        }
        id
    }

    fn owned_handle(&self, session: u64, id: u64) -> Result<HandleEntry, VfsError> {
        self.handles
            .get(&id)
            .copied()
            .filter(|h| h.owner == Some(session))
            .ok_or_else(|| err(EBADF))
    }

    fn acquire_ref(&mut self, obj: u64, kind: HKind) -> bool {
        let Some(object) = self.objects.get_mut(&obj) else {
            return false;
        };
        match (object, kind) {
            (Object::Pipe(p), HKind::PipeRead) => p.readers += 1,
            (Object::Pipe(p), HKind::PipeWrite) => p.writers += 1,
            (Object::Stream(s), HKind::StreamSide(side)) => {
                s.refs[side & 1] += 1;
            }
            (Object::Listener(l), HKind::Listener) => l.refs += 1,
            (Object::Dgram(d), HKind::Dgram) => d.refs += 1,
            (Object::Shm(s), HKind::Shm) => s.refs += 1,
            (Object::Net(n), HKind::Net) => n.refs += 1,
            _ => return false,
        }
        true
    }

    fn release_ref(&mut self, obj: u64, kind: HKind) {
        let mut remove = false;
        let mut pending_fds: Vec<u64> = Vec::new();
        let mut pending_streams: Vec<u64> = Vec::new();
        match self.objects.get_mut(&obj) {
            Some(Object::Pipe(p)) => {
                match kind {
                    HKind::PipeRead => p.readers = p.readers.saturating_sub(1),
                    HKind::PipeWrite => p.writers = p.writers.saturating_sub(1),
                    _ => {}
                }
                if p.readers == 0 && p.writers == 0 {
                    remove = true;
                }
            }
            Some(Object::Stream(s)) => {
                if let HKind::StreamSide(side) = kind {
                    let side = side & 1;
                    s.refs[side] = s.refs[side].saturating_sub(1);
                }
                if s.refs[0] == 0 && s.refs[1] == 0 {
                    remove = true;
                    for q in &mut s.queues {
                        while let Some(msg) = q.pop_front() {
                            pending_fds.extend(msg.fds);
                        }
                    }
                }
            }
            Some(Object::Listener(l)) => {
                l.refs = l.refs.saturating_sub(1);
                if l.refs == 0 {
                    l.closed = true;
                    if !l.bound {
                        remove = true;
                    }
                }
            }
            Some(Object::Dgram(d)) => {
                d.refs = d.refs.saturating_sub(1);
                if d.refs == 0 {
                    d.closed = true;
                    if !d.bound {
                        remove = true;
                    }
                }
            }
            Some(Object::Shm(s)) => {
                s.refs = s.refs.saturating_sub(1);
                if s.refs == 0 && s.unlinked {
                    remove = true;
                }
            }
            Some(Object::Net(n)) => {
                n.refs = n.refs.saturating_sub(1);
                if n.refs == 0 {
                    remove = true;
                }
            }
            None => {}
        }
        if remove {
            if let Some(Object::Listener(l)) = self.objects.remove(&obj) {
                pending_streams.extend(l.queue);
            } else if let Some(Object::Dgram(mut d)) = self.objects.remove(&obj) {
                while let Some(msg) = d.queue.pop_front() {
                    pending_fds.extend(msg.fds);
                }
            } else if let Some(Object::Net(n)) = self.objects.remove(&obj)
                && let Ok(mut sock) = n.sock.0.try_borrow_mut()
            {
                sock.close();
            }
        }
        for fd in pending_fds {
            self.close_handle_internal(fd);
        }
        for stream_obj in pending_streams {
            self.release_ref(stream_obj, HKind::StreamSide(0));
        }
    }

    fn close_handle_internal(&mut self, id: u64) {
        let Some(h) = self.handles.remove(&id) else {
            return;
        };
        if let Some(owner) = h.owner
            && let Some(s) = self.sessions.get_mut(&owner)
        {
            s.handles.remove(&id);
        }
        if let Some(creator) = h.creator
            && let Some(s) = self.sessions.get_mut(&creator)
        {
            s.exports.remove(&id);
        }
        self.release_ref(h.obj, h.kind);
    }

    fn close_session(&mut self, session: u64) {
        let Some(s) = self.sessions.remove(&session) else {
            return;
        };
        for id in s.handles {
            self.close_handle_internal(id);
        }
        for id in s.exports {
            self.close_handle_internal(id);
        }
        let owned: Vec<i32> = self
            .process_publishers
            .iter()
            .filter(|(_, publisher)| **publisher == session)
            .map(|(pid, _)| *pid)
            .collect();
        for pid in owned {
            self.processes.remove(&pid);
            self.process_publishers.remove(&pid);
            self.pending_signals.remove(&pid);
        }
    }

    fn publish_process(&mut self, session: u64, pid: i32, blob: &[u8]) {
        self.processes.insert(pid, blob.to_vec());
        self.process_publishers.insert(pid, session);
    }

    fn unpublish_process(&mut self, pid: i32) {
        self.processes.remove(&pid);
        self.process_publishers.remove(&pid);
        self.pending_signals.remove(&pid);
    }

    fn send_process_signal(&mut self, req: ProcessSignal) -> Result<(), VfsError> {
        if req.signal >= 32 {
            return Err(err(EINVAL));
        }
        if !self.processes.contains_key(&req.target_pid) {
            return Err(err(ESRCH));
        }
        let queue = self.pending_signals.entry(req.target_pid).or_default();
        if queue.len() >= 4096 {
            return Err(err(EAGAIN));
        }
        queue.push_back(req);
        Ok(())
    }

    fn take_process_signals(&mut self, pid: i32) -> Vec<ProcessSignal> {
        self.pending_signals
            .remove(&pid)
            .map(|q| q.into_iter().collect())
            .unwrap_or_default()
    }

    fn claim_token(&mut self, session: u64, token: u64) -> Result<ClaimedHandle, VfsError> {
        let entry = *self.handles.get(&token).ok_or_else(|| err(EINVAL))?;
        if entry.owner.is_some() {
            return Err(err(EINVAL));
        }
        if let Some(creator) = entry.creator
            && let Some(s) = self.sessions.get_mut(&creator)
        {
            s.exports.remove(&token);
        }
        if let Some(h) = self.handles.get_mut(&token) {
            h.owner = Some(session);
            h.creator = None;
        }
        if let Some(s) = self.sessions.get_mut(&session) {
            s.handles.insert(token);
        }
        let kind = self.describe_handle(entry.obj, entry.kind)?;
        Ok(ClaimedHandle {
            handle: token,
            kind,
        })
    }

    fn describe_handle(&self, obj: u64, kind: HKind) -> Result<ClaimedKind, VfsError> {
        let object = self.objects.get(&obj).ok_or_else(|| err(EBADF))?;
        Ok(match (object, kind) {
            (Object::Pipe(p), HKind::PipeRead) => ClaimedKind::Pipe {
                writer: false,
                capacity: p.capacity,
            },
            (Object::Pipe(p), HKind::PipeWrite) => ClaimedKind::Pipe {
                writer: true,
                capacity: p.capacity,
            },
            (Object::Stream(s), HKind::StreamSide(side)) => {
                let side = side & 1;
                ClaimedKind::Stream {
                    sock_type: s.sock_type.wire(),
                    local: s.local[side].clone(),
                    peer: s.peer[side].clone(),
                }
            }
            (Object::Listener(l), HKind::Listener) => ClaimedKind::Listener {
                sock_type: l.sock_type.wire(),
                path: l.path.clone(),
                listening: l.listening,
            },
            (Object::Dgram(d), HKind::Dgram) => ClaimedKind::Datagram {
                local: d.local.clone(),
                peer: d.peer.clone(),
            },
            (Object::Shm(s), HKind::Shm) => ClaimedKind::Shm {
                name: s.name.clone(),
                mode: s.mode,
                ino: s.ino,
            },
            (Object::Net(n), HKind::Net) => {
                let sock = n.sock.0.borrow();
                ClaimedKind::Net {
                    domain: sock.domain(),
                    sock_type: sock.socket_type(),
                }
            }
            _ => return Err(err(EINVAL)),
        })
    }

    // -- pipes --------------------------------------------------------------

    fn pipe_create(&mut self, session: u64) -> (u64, u64, usize) {
        let obj = self.alloc_id();
        self.objects
            .insert(obj, Object::Pipe(PipeState::new()));
        self.acquire_ref(obj, HKind::PipeRead);
        self.acquire_ref(obj, HKind::PipeWrite);
        let r = self.insert_handle(Some(session), None, obj, HKind::PipeRead);
        let w = self.insert_handle(Some(session), None, obj, HKind::PipeWrite);
        (r, w, PIPE_CAPACITY)
    }

    fn pipe_read(&mut self, session: u64, handle: u64, max: usize) -> Result<Vec<u8>, VfsError> {
        let h = self.owned_handle(session, handle)?;
        if h.kind != HKind::PipeRead {
            return Err(err(EBADF));
        }
        let Some(Object::Pipe(p)) = self.objects.get_mut(&h.obj) else {
            return Err(err(EBADF));
        };
        if max == 0 {
            return Ok(Vec::new());
        }
        if p.buf.is_empty() {
            return if p.writers == 0 {
                Ok(Vec::new())
            } else {
                Err(err(EAGAIN))
            };
        }
        let n = max.min(p.buf.len());
        let out: Vec<u8> = p.buf.drain(..n).collect();
        Ok(out)
    }

    fn pipe_write(&mut self, session: u64, handle: u64, data: &[u8]) -> Result<usize, VfsError> {
        let h = self.owned_handle(session, handle)?;
        if h.kind != HKind::PipeWrite {
            return Err(err(EBADF));
        }
        let Some(Object::Pipe(p)) = self.objects.get_mut(&h.obj) else {
            return Err(err(EBADF));
        };
        if p.readers == 0 {
            return Err(err(EPIPE));
        }
        if data.is_empty() {
            return Ok(0);
        }
        let space = p.capacity.saturating_sub(p.buf.len());
        if space == 0 {
            return Err(err(EAGAIN));
        }
        let n = data.len().min(space);
        p.buf.extend(data[..n].iter().copied());
        Ok(n)
    }

    // -- sockets ------------------------------------------------------------

    fn stream_bind(&mut self, session: u64, path: &str, sock_type: SocketType) -> Result<u64, VfsError> {
        if self.namespace.contains_key(path) {
            return Err(err(EADDRINUSE));
        }
        let obj = self.alloc_id();
        self.objects.insert(
            obj,
            Object::Listener(ListenerState {
                path: path.to_string(),
                sock_type,
                listening: false,
                closed: false,
                backlog: 0,
                queue: VecDeque::new(),
                refs: 0,
                bound: true,
            }),
        );
        self.acquire_ref(obj, HKind::Listener);
        self.namespace.insert(path.to_string(), obj);
        Ok(self.insert_handle(Some(session), None, obj, HKind::Listener))
    }

    fn stream_listen(&mut self, session: u64, handle: u64, backlog: i32) -> Result<(), VfsError> {
        let h = self.owned_handle(session, handle)?;
        if h.kind != HKind::Listener {
            return Err(err(EINVAL));
        }
        let Some(Object::Listener(l)) = self.objects.get_mut(&h.obj) else {
            return Err(err(EINVAL));
        };
        if l.closed {
            return Err(err(EINVAL));
        }
        let cap = if backlog <= 0 {
            SOMAXCONN
        } else {
            (backlog as usize).min(SOMAXCONN)
        };
        l.backlog = cap.max(1);
        l.listening = true;
        Ok(())
    }

    fn lookup_listener(&self, path: &str) -> Result<ListenerLookup, VfsError> {
        let Some(&obj) = self.namespace.get(path) else {
            return Err(err(ECONNREFUSED));
        };
        let Some(Object::Listener(l)) = self.objects.get(&obj) else {
            return Err(err(ECONNREFUSED));
        };
        Ok((
            obj,
            l.path.clone(),
            l.sock_type,
            l.listening,
            l.closed,
            l.backlog.max(1),
            l.queue.len(),
        ))
    }

    fn stream_connect(
        &mut self,
        session: u64,
        path: &str,
        sock_type: SocketType,
        local: Option<&str>,
    ) -> Result<(u64, Option<String>, Option<String>), VfsError> {
        let (_listener_obj, target_path, target_type, listening, closed, backlog, queued) =
            self.lookup_listener(path)?;
        if target_type != sock_type {
            return Err(err(EPROTOTYPE));
        }
        if closed || !listening {
            return Err(err(ECONNREFUSED));
        }
        if queued >= backlog {
            return Err(err(EAGAIN));
        }
        let client_local = local.map(str::to_string);
        let peer_local = client_local.clone();
        let obj = self.alloc_id();
        self.objects.insert(
            obj,
            Object::Stream(StreamState::new(
                sock_type,
                Some(target_path.clone()),
                peer_local.clone(),
                client_local.clone(),
                Some(target_path.clone()),
            )),
        );
        // Pending server side (side 0) owns one reference.
        self.acquire_ref(obj, HKind::StreamSide(0));
        if let Some(Object::Listener(l)) = self.objects.get_mut(&_listener_obj) {
            l.queue.push_back(obj);
        }
        // Client side (side 1).
        self.acquire_ref(obj, HKind::StreamSide(1));
        let handle = self.insert_handle(Some(session), None, obj, HKind::StreamSide(1));
        Ok((handle, client_local, Some(target_path)))
    }

    fn stream_accept(&mut self, session: u64, handle: u64) -> Result<(u64, Option<String>, String), VfsError> {
        let h = self.owned_handle(session, handle)?;
        if h.kind != HKind::Listener {
            return Err(err(EINVAL));
        }
        let (server_path, pending) = {
            let Some(Object::Listener(l)) = self.objects.get_mut(&h.obj) else {
                return Err(err(EINVAL));
            };
            if l.closed || !l.listening {
                return Err(err(EINVAL));
            }
            let pending = l.queue.pop_front().ok_or_else(|| err(EAGAIN))?;
            (l.path.clone(), pending)
        };
        // Pending side-0 reference is transferred to the new handle.
        let (peer, local) = match self.objects.get(&pending) {
            Some(Object::Stream(s)) => (s.peer[0].clone(), s.local[0].clone()),
            _ => return Err(err(EINVAL)),
        };
        let new_handle = self.insert_handle(Some(session), None, pending, HKind::StreamSide(0));
        Ok((new_handle, peer, local.unwrap_or(server_path)))
    }

    fn socketpair(&mut self, session: u64, sock_type: SocketType) -> (u64, u64) {
        let obj = self.alloc_id();
        self.objects
            .insert(obj, Object::Stream(StreamState::new(sock_type, None, None, None, None)));
        self.acquire_ref(obj, HKind::StreamSide(0));
        self.acquire_ref(obj, HKind::StreamSide(1));
        let h0 = self.insert_handle(Some(session), None, obj, HKind::StreamSide(0));
        let h1 = self.insert_handle(Some(session), None, obj, HKind::StreamSide(1));
        (h0, h1)
    }

    fn make_fd_transfers(&mut self, session: u64, fds: &[u64]) -> Result<Vec<u64>, VfsError> {
        let mut created = Vec::with_capacity(fds.len());
        for &id in fds {
            let h = match self.owned_handle(session, id) {
                Ok(h) => h,
                Err(e) => {
                    for t in created {
                        self.close_handle_internal(t);
                    }
                    return Err(e);
                }
            };
            if !self.acquire_ref(h.obj, h.kind) {
                for t in created {
                    self.close_handle_internal(t);
                }
                return Err(err(EBADF));
            }
            let token = self.insert_handle(None, Some(session), h.obj, h.kind);
            // Message fds are in-flight transfer handles, not session exports;
            // clear creator so session teardown does not close queued fds.
            if let Some(entry) = self.handles.get_mut(&token) {
                entry.creator = None;
            }
            created.push(token);
        }
        Ok(created)
    }

    fn drop_transfers(&mut self, tokens: Vec<u64>) {
        for t in tokens {
            self.close_handle_internal(t);
        }
    }

    fn stream_send(
        &mut self,
        session: u64,
        handle: u64,
        data: &[u8],
        fds: &[u64],
    ) -> Result<usize, VfsError> {
        let h = self.owned_handle(session, handle)?;
        let HKind::StreamSide(side) = h.kind else {
            return Err(err(ENOTCONN));
        };
        let side = side & 1;
        if data.is_empty() && fds.is_empty() {
            return Ok(0);
        }
        let transfers = self.make_fd_transfers(session, fds)?;
        let Some(Object::Stream(s)) = self.objects.get_mut(&h.obj) else {
            self.drop_transfers(transfers);
            return Err(err(EBADF));
        };
        if let Some(errno) = s.write_blocked(side) {
            self.drop_transfers(transfers);
            return Err(err(errno));
        }
        let peer = side ^ 1;
        match s.sock_type {
            SocketType::Stream => {
                let space = SOCKET_CAPACITY.saturating_sub(s.bytes[peer]);
                if space == 0 {
                    self.drop_transfers(transfers);
                    return Err(err(EAGAIN));
                }
                let n = data.len().min(space);
                if n > 0 || !transfers.is_empty() {
                    s.queues[peer].push_back(Message {
                        data: data[..n].to_vec(),
                        fds: transfers.clone(),
                    });
                    s.bytes[peer] += n;
                }
                Ok(n)
            }
            SocketType::Datagram | SocketType::SeqPacket => {
                if data.len() > SOCKET_CAPACITY {
                    self.drop_transfers(transfers);
                    return Err(err(EMSGSIZE));
                }
                if s.queues[peer].len() >= SOCKET_DGRAM_MAX_QUEUE
                    || s.bytes[peer].saturating_add(data.len()) > SOCKET_CAPACITY
                {
                    self.drop_transfers(transfers);
                    return Err(err(EAGAIN));
                }
                s.queues[peer].push_back(Message {
                    data: data.to_vec(),
                    fds: transfers.clone(),
                });
                s.bytes[peer] += data.len();
                Ok(data.len())
            }
        }
    }

    fn claim_transfer(&mut self, session: u64, token: u64) -> Option<ClaimedHandle> {
        let entry = *self.handles.get(&token)?;
        if entry.owner.is_some() {
            return None;
        }
        if let Some(h) = self.handles.get_mut(&token) {
            h.owner = Some(session);
            h.creator = None;
        }
        if let Some(s) = self.sessions.get_mut(&session) {
            s.handles.insert(token);
        }
        let kind = self.describe_handle(entry.obj, entry.kind).ok()?;
        Some(ClaimedHandle { handle: token, kind })
    }

    fn take_transfers(
        &mut self,
        session: u64,
        tokens: Vec<u64>,
        take_fds: bool,
    ) -> Vec<ClaimedHandle> {
        let mut out = Vec::new();
        for t in tokens {
            if take_fds {
                if let Some(claimed) = self.claim_transfer(session, t) {
                    out.push(claimed);
                } else {
                    self.close_handle_internal(t);
                }
            } else {
                self.close_handle_internal(t);
            }
        }
        out
    }

    fn stream_recv(
        &mut self,
        session: u64,
        handle: u64,
        max: usize,
        flags: i32,
        take_fds: bool,
    ) -> BrokerRecv {
        let h = self.owned_handle(session, handle)?;
        let HKind::StreamSide(side) = h.kind else {
            return Err(err(ENOTCONN));
        };
        let side = side & 1;
        let peek = flags & MSG_PEEK != 0;
        if max == 0 {
            return Ok((Vec::new(), None, Vec::new()));
        }
        let mut tokens: Vec<u64> = Vec::new();
        let (data, source) = {
            let Some(Object::Stream(s)) = self.objects.get_mut(&h.obj) else {
                return Err(err(EBADF));
            };
            if s.shutdown_rd[side] {
                return Ok((Vec::new(), None, Vec::new()));
            }
            let eof = s.eof(side);
            if s.queues[side].is_empty() {
                if eof {
                    return Ok((Vec::new(), None, Vec::new()));
                }
                return Err(err(EAGAIN));
            }
            let mut data: Vec<u8> = Vec::new();
            if peek {
                let mut remaining = max;
                for msg in &s.queues[side] {
                    if remaining == 0 {
                        break;
                    }
                    let take = remaining.min(msg.data.len());
                    data.extend_from_slice(&msg.data[..take]);
                    remaining -= take;
                    if take < msg.data.len() {
                        break;
                    }
                }
            } else {
                match s.sock_type {
                    SocketType::Stream => {
                        let mut remaining = max;
                        while remaining > 0 {
                            let Some(front) = s.queues[side].front() else {
                                break;
                            };
                            let take = remaining.min(front.data.len());
                            if take == 0 {
                                // Message carrying only ancillary descriptors.
                                if let Some(msg) = s.queues[side].pop_front() {
                                    tokens.extend(msg.fds);
                                }
                                continue;
                            }
                            data.extend_from_slice(&front.data[..take]);
                            remaining -= take;
                            let first = data.len() == take;
                            let done = take == front.data.len();
                            if first
                                && let Some(front) = s.queues[side].front_mut()
                                && !front.fds.is_empty()
                            {
                                let fds = std::mem::take(&mut front.fds);
                                tokens.extend(fds);
                            }
                            s.bytes[side] = s.bytes[side].saturating_sub(take);
                            if done {
                                s.queues[side].pop_front();
                            } else if let Some(front) = s.queues[side].front_mut() {
                                front.data.drain(..take);
                            }
                        }
                    }
                    SocketType::Datagram | SocketType::SeqPacket => {
                        let msg_len = s.queues[side].front().unwrap().data.len();
                        let n = max.min(msg_len);
                        let msg = s.queues[side].pop_front().unwrap();
                        data.extend_from_slice(&msg.data[..n]);
                        s.bytes[side] = s.bytes[side].saturating_sub(msg_len);
                        tokens.extend(msg.fds);
                    }
                }
            }
            (data, s.peer[side].clone())
        };
        let fds = if peek {
            Vec::new()
        } else {
            self.take_transfers(session, tokens, take_fds)
        };
        Ok((data, source, fds))
    }

    fn socket_shutdown(&mut self, session: u64, handle: u64, how: i32) -> Result<(), VfsError> {
        let h = self.owned_handle(session, handle)?;
        let Some(object) = self.objects.get_mut(&h.obj) else {
            return Err(err(EBADF));
        };
        match (object, h.kind) {
            (Object::Stream(s), HKind::StreamSide(side)) => {
                let side = side & 1;
                match how {
                    SHUT_RD => s.shutdown_rd[side] = true,
                    SHUT_WR => s.shutdown_wr[side] = true,
                    SHUT_RDWR => {
                        s.shutdown_rd[side] = true;
                        s.shutdown_wr[side] = true;
                    }
                    _ => return Err(err(EINVAL)),
                }
                Ok(())
            }
            (Object::Dgram(d), HKind::Dgram) => {
                if d.local.is_none() && d.peer.is_none() {
                    return Err(err(ENOTCONN));
                }
                match how {
                    SHUT_RD => d.shutdown_rd = true,
                    SHUT_WR => {
                        d.shutdown_wr = true;
                        d.peer = None;
                    }
                    SHUT_RDWR => {
                        d.shutdown_rd = true;
                        d.shutdown_wr = true;
                        d.peer = None;
                    }
                    _ => return Err(err(EINVAL)),
                }
                Ok(())
            }
            _ => Err(err(ENOTCONN)),
        }
    }

    // -- datagrams ----------------------------------------------------------

    fn dgram_create(&mut self, session: u64) -> u64 {
        let obj = self.alloc_id();
        self.objects.insert(
            obj,
            Object::Dgram(DgramState {
                local: None,
                peer: None,
                queue: VecDeque::new(),
                bytes: 0,
                shutdown_rd: false,
                shutdown_wr: false,
                refs: 0,
                closed: false,
                bound: false,
            }),
        );
        self.acquire_ref(obj, HKind::Dgram);
        self.insert_handle(Some(session), None, obj, HKind::Dgram)
    }

    fn dgram_bind(&mut self, session: u64, handle: u64, path: &str) -> Result<(), VfsError> {
        let h = self.owned_handle(session, handle)?;
        if h.kind != HKind::Dgram {
            return Err(err(EINVAL));
        }
        if self.namespace.contains_key(path) {
            return Err(err(EADDRINUSE));
        }
        let Some(Object::Dgram(d)) = self.objects.get_mut(&h.obj) else {
            return Err(err(EBADF));
        };
        if d.local.is_some() {
            return Err(err(EINVAL));
        }
        d.local = Some(path.to_string());
        d.bound = true;
        self.namespace.insert(path.to_string(), h.obj);
        Ok(())
    }

    fn dgram_connect(&mut self, session: u64, handle: u64, path: &str) -> Result<(), VfsError> {
        let target = self
            .namespace
            .get(path)
            .copied()
            .ok_or_else(|| err(ECONNREFUSED))?;
        let target_path = match self.objects.get(&target) {
            Some(Object::Dgram(d)) if !d.closed => d.local.clone().unwrap_or_else(|| path.to_string()),
            Some(Object::Dgram(_)) => return Err(err(ECONNREFUSED)),
            _ => return Err(err(EPROTOTYPE)),
        };
        let h = self.owned_handle(session, handle)?;
        if h.kind != HKind::Dgram {
            return Err(err(ENOTSOCK));
        }
        let Some(Object::Dgram(d)) = self.objects.get_mut(&h.obj) else {
            return Err(err(EBADF));
        };
        d.peer = Some(target_path);
        Ok(())
    }

    fn dgram_send(
        &mut self,
        session: u64,
        handle: u64,
        data: &[u8],
        dest: Option<&str>,
        fds: &[u64],
    ) -> Result<usize, VfsError> {
        let h = self.owned_handle(session, handle)?;
        if h.kind != HKind::Dgram {
            return Err(err(ENOTSOCK));
        }
        let (dest_path, from) = {
            let Some(Object::Dgram(d)) = self.objects.get(&h.obj) else {
                return Err(err(EBADF));
            };
            if d.shutdown_wr {
                return Err(err(EPIPE));
            }
            let dest = match dest {
                Some(p) => p.to_string(),
                None => d.peer.clone().ok_or_else(|| err(EDESTADDRREQ))?,
            };
            (dest, d.local.clone())
        };
        let target_id = *self
            .namespace
            .get(&dest_path)
            .ok_or_else(|| err(ECONNREFUSED))?;
        if data.len() > SOCKET_CAPACITY {
            return Err(err(EMSGSIZE));
        }
        let transfers = self.make_fd_transfers(session, fds)?;
        let rejected = match self.objects.get_mut(&target_id) {
            Some(Object::Dgram(target)) => {
                if target.closed || target.shutdown_rd {
                    Some(if target.closed { ECONNREFUSED } else { EPIPE })
                } else if target.queue.len() >= SOCKET_DGRAM_MAX_QUEUE
                    || target.bytes.saturating_add(data.len()) > MAX_DGRAM_BYTES
                {
                    Some(EAGAIN)
                } else {
                    target.bytes += data.len();
                    target.queue.push_back(DgramMsg {
                        data: data.to_vec(),
                        from,
                        fds: transfers.clone(),
                    });
                    None
                }
            }
            _ => Some(ECONNREFUSED),
        };
        if let Some(errno) = rejected {
            self.drop_transfers(transfers);
            return Err(err(errno));
        }
        Ok(data.len())
    }

    fn dgram_recv(
        &mut self,
        session: u64,
        handle: u64,
        max: usize,
        flags: i32,
        take_fds: bool,
    ) -> BrokerRecv {
        let h = self.owned_handle(session, handle)?;
        if h.kind != HKind::Dgram {
            return Err(err(ENOTSOCK));
        }
        let peek = flags & MSG_PEEK != 0;
        let mut tokens = Vec::new();
        let (data, from) = {
            let Some(Object::Dgram(d)) = self.objects.get_mut(&h.obj) else {
                return Err(err(EBADF));
            };
            if d.shutdown_rd {
                return Ok((Vec::new(), None, Vec::new()));
            }
            let Some(front) = d.queue.front() else {
                if d.peer.is_none() && d.local.is_none() {
                    return Err(err(ENOTCONN));
                }
                return Err(err(EAGAIN));
            };
            let n = max.min(front.data.len());
            let data = front.data[..n].to_vec();
            let from = front.from.clone();
            if !peek {
                let msg = d.queue.pop_front().unwrap();
                d.bytes = d.bytes.saturating_sub(msg.data.len());
                tokens.extend(msg.fds);
            }
            (data, from)
        };
        let fds = if peek {
            Vec::new()
        } else {
            self.take_transfers(session, tokens, take_fds)
        };
        Ok((data, from, fds))
    }

    fn unlink_path(&mut self, path: &str) -> bool {
        let Some(obj) = self.namespace.remove(path) else {
            return false;
        };
        let mut remove = false;
        let mut pending_streams = Vec::new();
        let mut pending_fds = Vec::new();
        match self.objects.get_mut(&obj) {
            Some(Object::Listener(l)) => {
                l.bound = false;
                if l.refs == 0 {
                    remove = true;
                }
            }
            Some(Object::Dgram(d)) => {
                d.bound = false;
                if d.refs == 0 {
                    remove = true;
                }
            }
            _ => {}
        }
        if remove {
            if let Some(Object::Listener(l)) = self.objects.remove(&obj) {
                pending_streams.extend(l.queue);
            } else if let Some(Object::Dgram(mut d)) = self.objects.remove(&obj) {
                while let Some(msg) = d.queue.pop_front() {
                    pending_fds.extend(msg.fds);
                }
            }
        }
        for fd in pending_fds {
            self.close_handle_internal(fd);
        }
        for stream_obj in pending_streams {
            self.release_ref(stream_obj, HKind::StreamSide(0));
        }
        true
    }

    // -- shared memory ------------------------------------------------------

    fn shm_open(
        &mut self,
        session: u64,
        name: &str,
        oflag: i32,
        mode: i32,
    ) -> Result<(u64, u16, u64, usize), VfsError> {
        if name.is_empty() {
            return Err(err(EINVAL));
        }
        if name.len() > crate::ipc::SHM_NAME_MAX {
            return Err(err(ENAMETOOLONG));
        }
        if oflag & O_ACCMODE == O_ACCMODE {
            return Err(err(EINVAL));
        }
        let existing = self.shm_names.get(name).copied();
        if existing.is_some() && oflag & O_CREAT != 0 && oflag & O_EXCL != 0 {
            return Err(err(EEXIST));
        }
        if existing.is_none() && oflag & O_CREAT == 0 {
            return Err(err(ENOENT));
        }
        let obj = match existing {
            Some(obj) => {
                if oflag & O_TRUNC != 0
                    && let Some(Object::Shm(s)) = self.objects.get_mut(&obj)
                {
                    s.data.clear();
                }
                obj
            }
            None => {
                self.next_shm_ino = self.next_shm_ino.wrapping_add(1);
                let obj = self.alloc_id();
                self.objects.insert(
                    obj,
                    Object::Shm(ShmState {
                        name: name.to_string(),
                        mode: (mode & 0o7777) as u16,
                        ino: self.next_shm_ino,
                        data: Vec::new(),
                        refs: 0,
                        unlinked: false,
                    }),
                );
                self.shm_names.insert(name.to_string(), obj);
                obj
            }
        };
        self.acquire_ref(obj, HKind::Shm);
        let handle = self.insert_handle(Some(session), None, obj, HKind::Shm);
        let Some(Object::Shm(s)) = self.objects.get(&obj) else {
            return Err(err(EBADF));
        };
        Ok((handle, s.mode, s.ino, s.data.len()))
    }

    fn shm_unlink(&mut self, name: &str) -> Result<(), VfsError> {
        if name.is_empty() || name.len() > crate::ipc::SHM_NAME_MAX {
            return Err(err(EINVAL));
        }
        let Some(obj) = self.shm_names.remove(name) else {
            return Err(err(ENOENT));
        };
        let mut remove = false;
        if let Some(Object::Shm(s)) = self.objects.get_mut(&obj) {
            s.unlinked = true;
            if s.refs == 0 {
                remove = true;
            }
        }
        if remove {
            self.objects.remove(&obj);
        }
        Ok(())
    }

    fn shm_truncate(&mut self, session: u64, handle: u64, len: i64) -> Result<usize, VfsError> {
        if len < 0 {
            return Err(err(EINVAL));
        }
        let len = usize::try_from(len).map_err(|_| err(EFBIG))?;
        if len > SHM_MAX_SIZE {
            return Err(err(EFBIG));
        }
        let h = self.owned_handle(session, handle)?;
        if h.kind != HKind::Shm {
            return Err(err(EBADF));
        }
        let Some(Object::Shm(s)) = self.objects.get_mut(&h.obj) else {
            return Err(err(EBADF));
        };
        s.data.resize(len, 0);
        Ok(len)
    }

    fn shm_read(
        &self,
        session: u64,
        handle: u64,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, VfsError> {
        let h = self.owned_handle(session, handle)?;
        if h.kind != HKind::Shm {
            return Err(err(EBADF));
        }
        let Some(Object::Shm(s)) = self.objects.get(&h.obj) else {
            return Err(err(EBADF));
        };
        let Ok(offset) = usize::try_from(offset) else {
            return Ok(Vec::new());
        };
        if offset >= s.data.len() || len == 0 {
            return Ok(Vec::new());
        }
        let n = len.min(s.data.len() - offset);
        Ok(s.data[offset..offset + n].to_vec())
    }

    fn shm_write(
        &mut self,
        session: u64,
        handle: u64,
        offset: u64,
        data: &[u8],
        append: bool,
    ) -> Result<(usize, usize), VfsError> {
        if data.is_empty() {
            return Ok((0, self.shm_size(session, handle)?));
        }
        let h = self.owned_handle(session, handle)?;
        if h.kind != HKind::Shm {
            return Err(err(EBADF));
        }
        let Some(Object::Shm(s)) = self.objects.get_mut(&h.obj) else {
            return Err(err(EBADF));
        };
        let offset = if append {
            s.data.len() as u64
        } else {
            offset
        };
        let Ok(offset_usize) = usize::try_from(offset) else {
            return Err(err(EFBIG));
        };
        let end = offset_usize.checked_add(data.len()).ok_or_else(|| err(EFBIG))?;
        if end > SHM_MAX_SIZE {
            return Err(err(EFBIG));
        }
        if end > s.data.len() {
            s.data.resize(end, 0);
        }
        s.data[offset_usize..end].copy_from_slice(data);
        Ok((data.len(), s.data.len()))
    }

    fn shm_size(&self, session: u64, handle: u64) -> Result<usize, VfsError> {
        let h = self.owned_handle(session, handle)?;
        if h.kind != HKind::Shm {
            return Err(err(EBADF));
        }
        let Some(Object::Shm(s)) = self.objects.get(&h.obj) else {
            return Err(err(EBADF));
        };
        Ok(s.data.len())
    }

    // -- AF_INET/AF_INET6 loopback sockets ---------------------------------

    fn net_create(
        &mut self,
        session: u64,
        domain: i32,
        sock_type: i32,
        proto: i32,
    ) -> Result<u64, VfsError> {
        if domain != AF_INET && domain != AF_INET6 {
            return Err(err(EAFNOSUPPORT));
        }
        if !matches!(sock_type, SOCK_STREAM | SOCK_DGRAM | SOCK_RAW) {
            return Err(err(EPROTOTYPE));
        }
        match (domain, sock_type, proto) {
            (_, SOCK_STREAM, 0) | (_, SOCK_STREAM, IPPROTO_TCP) => {}
            (_, SOCK_DGRAM, 0) | (_, SOCK_DGRAM, IPPROTO_UDP) => {}
            (AF_INET, SOCK_DGRAM, IPPROTO_ICMP) | (AF_INET, SOCK_RAW, IPPROTO_ICMP) => {}
            (AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6) | (AF_INET6, SOCK_RAW, IPPROTO_ICMPV6) => {}
            (_, SOCK_RAW, _) => {}
            _ => return Err(err(EPROTONOSUPPORT)),
        }
        let ops = NetSocket::create(Rc::clone(&self.net.core), domain, sock_type, proto);
        let obj = self.alloc_id();
        self.objects.insert(
            obj,
            Object::Net(NetState {
                sock: NetObject(ops),
                refs: 0,
            }),
        );
        self.acquire_ref(obj, HKind::Net);
        Ok(self.insert_handle(Some(session), None, obj, HKind::Net))
    }

    fn net_ops_for(
        &self,
        session: u64,
        handle: u64,
    ) -> Result<Rc<RefCell<dyn NetSocketOps>>, VfsError> {
        let h = self.owned_handle(session, handle)?;
        if h.kind != HKind::Net {
            return Err(err(EBADF));
        }
        match self.objects.get(&h.obj) {
            Some(Object::Net(n)) => Ok(n.sock.0.clone()),
            _ => Err(err(EBADF)),
        }
    }

    fn net_bind(&mut self, session: u64, handle: u64, addr: NetAddr) -> Result<(), VfsError> {
        let ops = self.net_ops_for(session, handle)?;
        ops.borrow_mut().bind(addr)
    }

    fn net_connect(&mut self, session: u64, handle: u64, addr: NetAddr) -> Result<(), VfsError> {
        let ops = self.net_ops_for(session, handle)?;
        ops.borrow_mut().connect(addr)
    }

    fn net_listen(&mut self, session: u64, handle: u64, backlog: i32) -> Result<(), VfsError> {
        let ops = self.net_ops_for(session, handle)?;
        ops.borrow_mut().listen(backlog)
    }

    fn net_accept(
        &mut self,
        session: u64,
        handle: u64,
    ) -> Result<(u64, NetAddr), VfsError> {
        let ops = self.net_ops_for(session, handle)?;
        let (new_ops, peer) = ops.borrow_mut().accept()?;
        let obj = self.alloc_id();
        self.objects.insert(
            obj,
            Object::Net(NetState {
                sock: NetObject(new_ops),
                refs: 0,
            }),
        );
        self.acquire_ref(obj, HKind::Net);
        let new_handle = self.insert_handle(Some(session), None, obj, HKind::Net);
        Ok((new_handle, peer))
    }

    fn net_sendto(
        &mut self,
        session: u64,
        handle: u64,
        data: &[u8],
        flags: i32,
        dest: Option<NetAddr>,
    ) -> Result<usize, VfsError> {
        let ops = self.net_ops_for(session, handle)?;
        ops.borrow_mut().sendto(data, flags, dest)
    }

    fn net_recvfrom(
        &mut self,
        session: u64,
        handle: u64,
        max: usize,
        flags: i32,
    ) -> Result<(usize, Vec<u8>, Option<NetAddr>), VfsError> {
        let ops = self.net_ops_for(session, handle)?;
        let mut buf = vec![0u8; max.min(16 * 1024 * 1024)];
        let (n, source) = ops.borrow_mut().recvfrom(&mut buf, flags)?;
        // `n` may exceed `buf.len()` for MSG_TRUNC; keep the copied prefix
        // and report the real datagram length separately.
        if buf.len() > n {
            buf.truncate(n);
        }
        Ok((n, buf, source))
    }

    fn net_write(
        &mut self,
        session: u64,
        handle: u64,
        data: &[u8],
    ) -> Result<usize, VfsError> {
        let ops = self.net_ops_for(session, handle)?;
        ops.borrow_mut().write(data)
    }

    fn net_shutdown(
        &mut self,
        session: u64,
        handle: u64,
        how: i32,
    ) -> Result<(), VfsError> {
        let ops = self.net_ops_for(session, handle)?;
        ops.borrow_mut().shutdown(how)
    }

    fn net_getsockname(&mut self, session: u64, handle: u64) -> Result<NetAddr, VfsError> {
        let ops = self.net_ops_for(session, handle)?;
        ops.borrow().getsockname()
    }

    fn net_getpeername(&mut self, session: u64, handle: u64) -> Result<NetAddr, VfsError> {
        let ops = self.net_ops_for(session, handle)?;
        ops.borrow().getpeername()
    }

    fn net_setsockopt(
        &mut self,
        session: u64,
        handle: u64,
        level: i32,
        name: i32,
        value: &[u8],
    ) -> Result<(), VfsError> {
        let ops = self.net_ops_for(session, handle)?;
        ops.borrow_mut().setsockopt(level, name, value)
    }

    fn net_getsockopt(
        &mut self,
        session: u64,
        handle: u64,
        level: i32,
        name: i32,
        valsize: usize,
    ) -> Result<Vec<u8>, VfsError> {
        let ops = self.net_ops_for(session, handle)?;
        ops.borrow_mut().getsockopt(level, name, valsize)
    }

    // -- readiness ----------------------------------------------------------

    fn poll(&self, session: u64, handle: u64) -> Result<BrokerPoll, VfsError> {
        let h = self.owned_handle(session, handle)?;
        let Some(object) = self.objects.get(&h.obj) else {
            return Err(err(EBADF));
        };
        Ok(match (object, h.kind) {
            (Object::Pipe(p), HKind::PipeRead) => p.poll_read(),
            (Object::Pipe(p), HKind::PipeWrite) => p.poll_write(),
            (Object::Stream(s), HKind::StreamSide(side)) => s.poll(side & 1),
            (Object::Listener(l), HKind::Listener) => BrokerPoll {
                readable: !l.queue.is_empty(),
                writable: false,
                hup: false,
                err: l.closed,
                read_bytes: l.queue.len() as u64,
                write_bytes: 0,
                read_eof: false,
                write_eof: false,
            },
            (Object::Dgram(d), HKind::Dgram) => {
                let broken = match &d.peer {
                    Some(peer) => match self.namespace.get(peer) {
                        Some(&obj) => match self.objects.get(&obj) {
                            Some(Object::Dgram(t)) => t.closed,
                            _ => true,
                        },
                        None => true,
                    },
                    None => false,
                };
                d.poll(broken)
            }
            (Object::Shm(s), HKind::Shm) => BrokerPoll {
                readable: true,
                writable: true,
                hup: false,
                err: false,
                read_bytes: s.data.len() as u64,
                write_bytes: 1,
                read_eof: false,
                write_eof: false,
            },
            (Object::Net(n), HKind::Net) => {
                let p: NetPoll = n.sock.0.borrow().poll();
                BrokerPoll {
                    readable: p.readable,
                    writable: p.writable,
                    hup: p.hup,
                    err: p.err,
                    read_bytes: p.read_bytes as u64,
                    write_bytes: p.write_bytes as u64,
                    read_eof: p.read_eof,
                    write_eof: p.write_eof,
                }
            }
            _ => return Err(err(EINVAL)),
        })
    }

    // -- spawn/fork handle transfer ----------------------------------------

    fn export_handle(&mut self, session: u64, handle: u64) -> Result<u64, VfsError> {
        let h = self.owned_handle(session, handle)?;
        if !self.acquire_ref(h.obj, h.kind) {
            return Err(err(EBADF));
        }
        let token = self.insert_handle(None, Some(session), h.obj, h.kind);
        if let Some(s) = self.sessions.get_mut(&session) {
            s.exports.insert(token);
        }
        Ok(token)
    }
}

// ---------------------------------------------------------------------------
// Wire framing and encoding helpers
// ---------------------------------------------------------------------------

fn write_frame(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
    stream.write_all(&(payload.len() as u32).to_le_bytes())?;
    stream.write_all(payload)?;
    stream.flush()
}

fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes)?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::new(ErrorKind::InvalidData, "frame too large"));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

fn put_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}
fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_i32(out: &mut Vec<u8>, v: i32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_bytes(out: &mut Vec<u8>, data: &[u8]) {
    put_u32(out, data.len() as u32);
    out.extend_from_slice(data);
}
fn put_str(out: &mut Vec<u8>, s: &str) {
    put_bytes(out, s.as_bytes());
}
fn put_opt_str(out: &mut Vec<u8>, s: &Option<String>) {
    match s {
        Some(v) => {
            put_u8(out, 1);
            put_str(out, v);
        }
        None => put_u8(out, 0),
    }
}

struct Rd<'a> {
    data: &'a [u8],
    pos: usize,
}
impl<'a> Rd<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.data.len() {
            return None;
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn bool(&mut self) -> Option<bool> {
        Some(self.u8()? != 0)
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
    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn bytes(&mut self) -> Option<Vec<u8>> {
        let n = self.u32()? as usize;
        Some(self.take(n)?.to_vec())
    }
    fn string(&mut self) -> Option<String> {
        Some(String::from_utf8_lossy(&self.bytes()?).into_owned())
    }
    fn opt_string(&mut self) -> Option<Option<String>> {
        if self.bool()? {
            Some(Some(self.string()?))
        } else {
            Some(None)
        }
    }
    fn handles(&mut self) -> Option<Vec<u64>> {
        let n = self.u32()? as usize;
        if n > 100_000 {
            return None;
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.u64()?);
        }
        Some(out)
    }
}

fn put_poll(out: &mut Vec<u8>, p: BrokerPoll) {
    put_u8(out, u8::from(p.readable));
    put_u8(out, u8::from(p.writable));
    put_u8(out, u8::from(p.hup));
    put_u8(out, u8::from(p.err));
    put_u64(out, p.read_bytes);
    put_u64(out, p.write_bytes);
    put_u8(out, u8::from(p.read_eof));
    put_u8(out, u8::from(p.write_eof));
}

fn encode_claimed(out: &mut Vec<u8>, c: &ClaimedHandle) {
    put_u64(out, c.handle);
    match &c.kind {
        ClaimedKind::Pipe { writer, capacity } => {
            put_u8(out, 0);
            put_u8(out, u8::from(*writer));
            put_u32(out, *capacity as u32);
        }
        ClaimedKind::Stream { sock_type, local, peer } => {
            put_u8(out, 1);
            put_i32(out, *sock_type);
            put_opt_str(out, local);
            put_opt_str(out, peer);
        }
        ClaimedKind::Listener { sock_type, path, listening } => {
            put_u8(out, 2);
            put_i32(out, *sock_type);
            put_str(out, path);
            put_u8(out, u8::from(*listening));
        }
        ClaimedKind::Datagram { local, peer } => {
            put_u8(out, 3);
            put_opt_str(out, local);
            put_opt_str(out, peer);
        }
        ClaimedKind::Shm { name, mode, ino } => {
            put_u8(out, 4);
            put_str(out, name);
            put_u32(out, *mode as u32);
            put_u64(out, *ino);
        }
        ClaimedKind::Net { domain, sock_type } => {
            put_u8(out, 5);
            put_i32(out, *domain);
            put_i32(out, *sock_type);
        }
    }
}

fn decode_claimed(rd: &mut Rd<'_>) -> Option<ClaimedHandle> {
    let handle = rd.u64()?;
    let kind = match rd.u8()? {
        0 => ClaimedKind::Pipe {
            writer: rd.bool()?,
            capacity: rd.u32()? as usize,
        },
        1 => ClaimedKind::Stream {
            sock_type: rd.i32()?,
            local: rd.opt_string()?,
            peer: rd.opt_string()?,
        },
        2 => ClaimedKind::Listener {
            sock_type: rd.i32()?,
            path: rd.string()?,
            listening: rd.bool()?,
        },
        3 => ClaimedKind::Datagram {
            local: rd.opt_string()?,
            peer: rd.opt_string()?,
        },
        4 => ClaimedKind::Shm {
            name: rd.string()?,
            mode: rd.u32()? as u16,
            ino: rd.u64()?,
        },
        5 => ClaimedKind::Net {
            domain: rd.i32()?,
            sock_type: rd.i32()?,
        },
        _ => return None,
    };
    Some(ClaimedHandle { handle, kind })
}

fn put_net_addr(out: &mut Vec<u8>, addr: NetAddr) {
    match addr {
        NetAddr::V4 { addr, port } => {
            put_u8(out, 4);
            out.extend_from_slice(&addr);
            out.extend_from_slice(&port.to_le_bytes());
        }
        NetAddr::V6 {
            addr,
            port,
            scope_id,
        } => {
            put_u8(out, 6);
            out.extend_from_slice(&addr);
            out.extend_from_slice(&port.to_le_bytes());
            put_u32(out, scope_id);
        }
    }
}

fn put_opt_net_addr(out: &mut Vec<u8>, addr: Option<NetAddr>) {
    match addr {
        Some(a) => {
            put_u8(out, 1);
            put_net_addr(out, a);
        }
        None => put_u8(out, 0),
    }
}

fn decode_net_addr(rd: &mut Rd<'_>) -> Option<NetAddr> {
    match rd.u8()? {
        4 => {
            let addr: [u8; 4] = rd.take(4)?.try_into().ok()?;
            let port = u16::from_le_bytes(rd.take(2)?.try_into().ok()?);
            Some(NetAddr::V4 { addr, port })
        }
        6 => {
            let addr: [u8; 16] = rd.take(16)?.try_into().ok()?;
            let port = u16::from_le_bytes(rd.take(2)?.try_into().ok()?);
            let scope_id = rd.u32()?;
            Some(NetAddr::V6 {
                addr,
                port,
                scope_id,
            })
        }
        _ => None,
    }
}

fn decode_opt_net_addr(rd: &mut Rd<'_>) -> Option<Option<NetAddr>> {
    if rd.bool()? {
        Some(Some(decode_net_addr(rd)?))
    } else {
        Some(None)
    }
}

fn sock_type_from_wire(v: i32) -> Option<SocketType> {
    SocketType::from_wire(v)
}

// Request opcodes.
const OP_POLL: u32 = 1;
const OP_PIPE_CREATE: u32 = 2;
const OP_PIPE_READ: u32 = 3;
const OP_PIPE_WRITE: u32 = 4;
const OP_CLOSE: u32 = 5;
const OP_STREAM_BIND: u32 = 6;
const OP_STREAM_LISTEN: u32 = 7;
const OP_STREAM_CONNECT: u32 = 8;
const OP_STREAM_ACCEPT: u32 = 9;
const OP_STREAM_SEND: u32 = 10;
const OP_STREAM_RECV: u32 = 11;
const OP_SOCKETPAIR: u32 = 12;
const OP_SHUTDOWN: u32 = 13;
const OP_DGRAM_CREATE: u32 = 14;
const OP_DGRAM_BIND: u32 = 15;
const OP_DGRAM_CONNECT: u32 = 16;
const OP_DGRAM_SEND: u32 = 17;
const OP_DGRAM_RECV: u32 = 18;
const OP_UNLINK: u32 = 19;
const OP_SHM_OPEN: u32 = 20;
const OP_SHM_UNLINK: u32 = 21;
const OP_SHM_TRUNCATE: u32 = 22;
const OP_SHM_READ: u32 = 23;
const OP_SHM_WRITE: u32 = 24;
const OP_SHM_SIZE: u32 = 25;
const OP_EXPORT_HANDLE: u32 = 26;
const OP_CLAIM_HANDLE: u32 = 27;
const OP_CANCEL_TOKEN: u32 = 28;
const OP_PUBLISH_PROCESS: u32 = 29;
const OP_LIST_PROCESSES: u32 = 30;
const OP_NET_CREATE: u32 = 31;
const OP_NET_BIND: u32 = 32;
const OP_NET_CONNECT: u32 = 33;
const OP_NET_LISTEN: u32 = 34;
const OP_NET_ACCEPT: u32 = 35;
const OP_NET_SENDTO: u32 = 36;
const OP_NET_RECVFROM: u32 = 37;
const OP_NET_WRITE: u32 = 38;
const OP_NET_SHUTDOWN: u32 = 39;
const OP_NET_GETSOCKNAME: u32 = 40;
const OP_NET_GETPEERNAME: u32 = 41;
const OP_NET_SETSOCKOPT: u32 = 42;
const OP_NET_GETSOCKOPT: u32 = 43;
const OP_UNPUBLISH_PROCESS: u32 = 44;
const OP_SEND_PROCESS_SIGNAL: u32 = 45;
const OP_TAKE_PROCESS_SIGNALS: u32 = 46;
const OP_ALLOCATE_PROCESS_PID: u32 = 47;

fn handle_request(state: &mut BrokerState, session: u64, req: &[u8]) -> Vec<u8> {
    let mut rd = Rd::new(req);
    let Some(op) = rd.u32() else {
        let mut out = Vec::new();
        put_u32(&mut out, EINVAL as u32);
        return out;
    };
    let mut out = Vec::new();
    let result: Result<(), VfsError> = (|| {
        match op {
            OP_POLL => {
                let handle = rd.u64().ok_or_else(|| err(EINVAL))?;
                let p = state.poll(session, handle)?;
                put_u32(&mut out, 0);
                put_poll(&mut out, p);
            }
            OP_PIPE_CREATE => {
                let (r, w, cap) = state.pipe_create(session);
                put_u32(&mut out, 0);
                put_u64(&mut out, r);
                put_u64(&mut out, w);
                put_u32(&mut out, cap as u32);
            }
            OP_PIPE_READ => {
                let handle = rd.u64().unwrap_or(0);
                let max = rd.u32().unwrap_or(0) as usize;
                let data = state.pipe_read(session, handle, max)?;
                put_u32(&mut out, 0);
                put_bytes(&mut out, &data);
            }
            OP_PIPE_WRITE => {
                let handle = rd.u64().unwrap_or(0);
                let data = rd.bytes().unwrap_or_default();
                let n = state.pipe_write(session, handle, &data)?;
                put_u32(&mut out, 0);
                put_u32(&mut out, n as u32);
            }
            OP_CLOSE => {
                let handle = rd.u64().unwrap_or(0);
                let _ = state.owned_handle(session, handle)?;
                state.close_handle_internal(handle);
                put_u32(&mut out, 0);
            }
            OP_STREAM_BIND => {
                let path = rd.string().ok_or_else(|| err(EINVAL))?;
                let st = sock_type_from_wire(rd.i32().unwrap_or(0)).ok_or_else(|| err(EPROTOTYPE))?;
                let handle = state.stream_bind(session, &path, st)?;
                put_u32(&mut out, 0);
                put_u64(&mut out, handle);
            }
            OP_STREAM_LISTEN => {
                let handle = rd.u64().unwrap_or(0);
                let backlog = rd.i32().unwrap_or(0);
                state.stream_listen(session, handle, backlog)?;
                put_u32(&mut out, 0);
            }
            OP_STREAM_CONNECT => {
                let path = rd.string().ok_or_else(|| err(EINVAL))?;
                let st = sock_type_from_wire(rd.i32().unwrap_or(0)).ok_or_else(|| err(EPROTOTYPE))?;
                let local = rd.opt_string().ok_or_else(|| err(EINVAL))?;
                let (handle, l, p) = state.stream_connect(session, &path, st, local.as_deref())?;
                put_u32(&mut out, 0);
                put_u64(&mut out, handle);
                put_opt_str(&mut out, &l);
                put_opt_str(&mut out, &p);
            }
            OP_STREAM_ACCEPT => {
                let handle = rd.u64().unwrap_or(0);
                let (h, peer, local) = state.stream_accept(session, handle)?;
                put_u32(&mut out, 0);
                put_u64(&mut out, h);
                put_opt_str(&mut out, &peer);
                put_str(&mut out, &local);
            }
            OP_STREAM_SEND => {
                let handle = rd.u64().unwrap_or(0);
                let data = rd.bytes().unwrap_or_default();
                let fds = rd.handles().unwrap_or_default();
                let n = state.stream_send(session, handle, &data, &fds)?;
                put_u32(&mut out, 0);
                put_u32(&mut out, n as u32);
            }
            OP_STREAM_RECV => {
                let handle = rd.u64().unwrap_or(0);
                let max = rd.u32().unwrap_or(0) as usize;
                let flags = rd.i32().unwrap_or(0);
                let take_fds = rd.bool().unwrap_or(false);
                let (data, source, fds) = state.stream_recv(session, handle, max, flags, take_fds)?;
                put_u32(&mut out, 0);
                put_bytes(&mut out, &data);
                put_opt_str(&mut out, &source);
                put_u32(&mut out, fds.len() as u32);
                for fd in &fds {
                    encode_claimed(&mut out, fd);
                }
            }
            OP_SOCKETPAIR => {
                let st = sock_type_from_wire(rd.i32().unwrap_or(0)).ok_or_else(|| err(EPROTOTYPE))?;
                let (a, b) = state.socketpair(session, st);
                put_u32(&mut out, 0);
                put_u64(&mut out, a);
                put_u64(&mut out, b);
            }
            OP_SHUTDOWN => {
                let handle = rd.u64().unwrap_or(0);
                let how = rd.i32().unwrap_or(0);
                state.socket_shutdown(session, handle, how)?;
                put_u32(&mut out, 0);
            }
            OP_DGRAM_CREATE => {
                let h = state.dgram_create(session);
                put_u32(&mut out, 0);
                put_u64(&mut out, h);
            }
            OP_DGRAM_BIND => {
                let handle = rd.u64().unwrap_or(0);
                let path = rd.string().ok_or_else(|| err(EINVAL))?;
                state.dgram_bind(session, handle, &path)?;
                put_u32(&mut out, 0);
            }
            OP_DGRAM_CONNECT => {
                let handle = rd.u64().unwrap_or(0);
                let path = rd.string().ok_or_else(|| err(EINVAL))?;
                state.dgram_connect(session, handle, &path)?;
                put_u32(&mut out, 0);
            }
            OP_DGRAM_SEND => {
                let handle = rd.u64().unwrap_or(0);
                let data = rd.bytes().unwrap_or_default();
                let dest = rd.opt_string().unwrap_or(None);
                let fds = rd.handles().unwrap_or_default();
                let n = state.dgram_send(session, handle, &data, dest.as_deref(), &fds)?;
                put_u32(&mut out, 0);
                put_u32(&mut out, n as u32);
            }
            OP_DGRAM_RECV => {
                let handle = rd.u64().unwrap_or(0);
                let max = rd.u32().unwrap_or(0) as usize;
                let flags = rd.i32().unwrap_or(0);
                let take_fds = rd.bool().unwrap_or(false);
                let (data, from, fds) = state.dgram_recv(session, handle, max, flags, take_fds)?;
                put_u32(&mut out, 0);
                put_bytes(&mut out, &data);
                put_opt_str(&mut out, &from);
                put_u32(&mut out, fds.len() as u32);
                for fd in &fds {
                    encode_claimed(&mut out, fd);
                }
            }
            OP_UNLINK => {
                let path = rd.string().ok_or_else(|| err(EINVAL))?;
                let found = state.unlink_path(&path);
                put_u32(&mut out, 0);
                put_u8(&mut out, u8::from(found));
            }
            OP_SHM_OPEN => {
                let name = rd.string().ok_or_else(|| err(EINVAL))?;
                let oflag = rd.i32().unwrap_or(0);
                let mode = rd.i32().unwrap_or(0);
                let (handle, mode, ino, size) = state.shm_open(session, &name, oflag, mode)?;
                put_u32(&mut out, 0);
                put_u64(&mut out, handle);
                put_u32(&mut out, mode as u32);
                put_u64(&mut out, ino);
                put_u64(&mut out, size as u64);
            }
            OP_SHM_UNLINK => {
                let name = rd.string().ok_or_else(|| err(EINVAL))?;
                state.shm_unlink(&name)?;
                put_u32(&mut out, 0);
            }
            OP_SHM_TRUNCATE => {
                let handle = rd.u64().unwrap_or(0);
                let len = rd.i64().unwrap_or(-1);
                let size = state.shm_truncate(session, handle, len)?;
                put_u32(&mut out, 0);
                put_u64(&mut out, size as u64);
            }
            OP_SHM_READ => {
                let handle = rd.u64().unwrap_or(0);
                let offset = rd.u64().unwrap_or(0);
                let len = rd.u32().unwrap_or(0) as usize;
                let data = state.shm_read(session, handle, offset, len)?;
                put_u32(&mut out, 0);
                put_bytes(&mut out, &data);
            }
            OP_SHM_WRITE => {
                let handle = rd.u64().unwrap_or(0);
                let offset = rd.u64().unwrap_or(0);
                let append = rd.bool().unwrap_or(false);
                let data = rd.bytes().unwrap_or_default();
                let (n, size) = state.shm_write(session, handle, offset, &data, append)?;
                put_u32(&mut out, 0);
                put_u32(&mut out, n as u32);
                put_u64(&mut out, size as u64);
            }
            OP_SHM_SIZE => {
                let handle = rd.u64().unwrap_or(0);
                let size = state.shm_size(session, handle)?;
                put_u32(&mut out, 0);
                put_u64(&mut out, size as u64);
            }
            OP_EXPORT_HANDLE => {
                let handle = rd.u64().unwrap_or(0);
                let token = state.export_handle(session, handle)?;
                put_u32(&mut out, 0);
                put_u64(&mut out, token);
            }
            OP_CLAIM_HANDLE => {
                let token = rd.u64().unwrap_or(0);
                let claimed = state.claim_token(session, token)?;
                put_u32(&mut out, 0);
                encode_claimed(&mut out, &claimed);
            }
            OP_CANCEL_TOKEN => {
                let token = rd.u64().unwrap_or(0);
                if let Some(h) = state.handles.get(&token).copied()
                    && h.owner.is_none()
                {
                    state.close_handle_internal(token);
                }
                put_u32(&mut out, 0);
            }
            OP_PUBLISH_PROCESS => {
                let pid = rd.i32().ok_or_else(|| err(EINVAL))?;
                let blob = rd.bytes().ok_or_else(|| err(EINVAL))?;
                state.publish_process(session, pid, &blob);
                put_u32(&mut out, 0);
            }
            OP_LIST_PROCESSES => {
                put_u32(&mut out, 0);
                put_u32(&mut out, state.processes.len() as u32);
                for blob in state.processes.values() {
                    put_bytes(&mut out, blob);
                }
            }
            OP_UNPUBLISH_PROCESS => {
                let pid = rd.i32().ok_or_else(|| err(EINVAL))?;
                state.unpublish_process(pid);
                put_u32(&mut out, 0);
            }
            OP_SEND_PROCESS_SIGNAL => {
                let req = ProcessSignal {
                    target_pid: rd.i32().ok_or_else(|| err(EINVAL))?,
                    signal: rd.u32().ok_or_else(|| err(EINVAL))?,
                    sender_pid: rd.i32().ok_or_else(|| err(EINVAL))?,
                    sender_uid: rd.u32().ok_or_else(|| err(EINVAL))?,
                    sender_euid: rd.u32().ok_or_else(|| err(EINVAL))?,
                    sender_suid: rd.u32().ok_or_else(|| err(EINVAL))?,
                    sender_sid: rd.i32().ok_or_else(|| err(EINVAL))?,
                    privileged: rd.bool().ok_or_else(|| err(EINVAL))?,
                };
                state.send_process_signal(req)?;
                put_u32(&mut out, 0);
            }
            OP_ALLOCATE_PROCESS_PID => {
                let pid = state.allocate_process_pid();
                put_u32(&mut out, 0);
                put_i32(&mut out, pid);
            }
            OP_TAKE_PROCESS_SIGNALS => {
                let pid = rd.i32().ok_or_else(|| err(EINVAL))?;
                let signals = state.take_process_signals(pid);
                put_u32(&mut out, 0);
                put_u32(&mut out, signals.len() as u32);
                for sig in signals {
                    put_i32(&mut out, sig.target_pid);
                    put_u32(&mut out, sig.signal);
                    put_i32(&mut out, sig.sender_pid);
                    put_u32(&mut out, sig.sender_uid);
                    put_u32(&mut out, sig.sender_euid);
                    put_u32(&mut out, sig.sender_suid);
                    put_i32(&mut out, sig.sender_sid);
                    put_u8(&mut out, u8::from(sig.privileged));
                }
            }
            OP_NET_CREATE => {
                let domain = rd.i32().ok_or_else(|| err(EINVAL))?;
                let sock_type = rd.i32().ok_or_else(|| err(EINVAL))?;
                let proto = rd.i32().ok_or_else(|| err(EINVAL))?;
                let handle = state.net_create(session, domain, sock_type, proto)?;
                put_u32(&mut out, 0);
                put_u64(&mut out, handle);
            }
            OP_NET_BIND => {
                let handle = rd.u64().ok_or_else(|| err(EINVAL))?;
                let addr = decode_net_addr(&mut rd).ok_or_else(|| err(EINVAL))?;
                state.net_bind(session, handle, addr)?;
                put_u32(&mut out, 0);
            }
            OP_NET_CONNECT => {
                let handle = rd.u64().ok_or_else(|| err(EINVAL))?;
                let addr = decode_net_addr(&mut rd).ok_or_else(|| err(EINVAL))?;
                state.net_connect(session, handle, addr)?;
                put_u32(&mut out, 0);
            }
            OP_NET_LISTEN => {
                let handle = rd.u64().ok_or_else(|| err(EINVAL))?;
                let backlog = rd.i32().ok_or_else(|| err(EINVAL))?;
                state.net_listen(session, handle, backlog)?;
                put_u32(&mut out, 0);
            }
            OP_NET_ACCEPT => {
                let handle = rd.u64().ok_or_else(|| err(EINVAL))?;
                let (new_handle, peer) = state.net_accept(session, handle)?;
                put_u32(&mut out, 0);
                put_u64(&mut out, new_handle);
                put_net_addr(&mut out, peer);
            }
            OP_NET_SENDTO => {
                let handle = rd.u64().ok_or_else(|| err(EINVAL))?;
                let flags = rd.i32().ok_or_else(|| err(EINVAL))?;
                let data = rd.bytes().ok_or_else(|| err(EINVAL))?;
                let dest = decode_opt_net_addr(&mut rd).ok_or_else(|| err(EINVAL))?;
                let n = state.net_sendto(session, handle, &data, flags, dest)?;
                put_u32(&mut out, 0);
                put_u32(&mut out, n as u32);
            }
            OP_NET_RECVFROM => {
                let handle = rd.u64().ok_or_else(|| err(EINVAL))?;
                let max = rd.u32().ok_or_else(|| err(EINVAL))? as usize;
                let flags = rd.i32().ok_or_else(|| err(EINVAL))?;
                let (n, data, source) = state.net_recvfrom(session, handle, max, flags)?;
                put_u32(&mut out, 0);
                put_u32(&mut out, n as u32);
                put_bytes(&mut out, &data);
                put_opt_net_addr(&mut out, source);
            }
            OP_NET_WRITE => {
                let handle = rd.u64().ok_or_else(|| err(EINVAL))?;
                let data = rd.bytes().ok_or_else(|| err(EINVAL))?;
                let n = state.net_write(session, handle, &data)?;
                put_u32(&mut out, 0);
                put_u32(&mut out, n as u32);
            }
            OP_NET_SHUTDOWN => {
                let handle = rd.u64().ok_or_else(|| err(EINVAL))?;
                let how = rd.i32().ok_or_else(|| err(EINVAL))?;
                state.net_shutdown(session, handle, how)?;
                put_u32(&mut out, 0);
            }
            OP_NET_GETSOCKNAME => {
                let handle = rd.u64().ok_or_else(|| err(EINVAL))?;
                let addr = state.net_getsockname(session, handle)?;
                put_u32(&mut out, 0);
                put_net_addr(&mut out, addr);
            }
            OP_NET_GETPEERNAME => {
                let handle = rd.u64().ok_or_else(|| err(EINVAL))?;
                let addr = state.net_getpeername(session, handle)?;
                put_u32(&mut out, 0);
                put_net_addr(&mut out, addr);
            }
            OP_NET_SETSOCKOPT => {
                let handle = rd.u64().ok_or_else(|| err(EINVAL))?;
                let level = rd.i32().ok_or_else(|| err(EINVAL))?;
                let name = rd.i32().ok_or_else(|| err(EINVAL))?;
                let value = rd.bytes().ok_or_else(|| err(EINVAL))?;
                state.net_setsockopt(session, handle, level, name, &value)?;
                put_u32(&mut out, 0);
            }
            OP_NET_GETSOCKOPT => {
                let handle = rd.u64().ok_or_else(|| err(EINVAL))?;
                let level = rd.i32().ok_or_else(|| err(EINVAL))?;
                let name = rd.i32().ok_or_else(|| err(EINVAL))?;
                let valsize = rd.u32().ok_or_else(|| err(EINVAL))? as usize;
                let value = state.net_getsockopt(session, handle, level, name, valsize)?;
                put_u32(&mut out, 0);
                put_bytes(&mut out, &value);
            }
            _ => return Err(err(ENOSYS)),
        }
        Ok(())
    })();
    if let Err(e) = result {
        out.clear();
        put_u32(&mut out, e.errno() as u32);
    }
    out
}

/// One supervisor-owned broker server. Dropping the handle stops accepting new
/// connections (existing worker connections remain until they close).
pub struct BrokerServer {
    endpoint: BrokerEndpoint,
    shutdown: Arc<AtomicBool>,
    state: Arc<Mutex<BrokerState>>,
    join: Option<JoinHandle<()>>,
}

impl BrokerServer {
    /// Starts a broker on an ephemeral loopback port with a fresh token.
    pub fn start() -> Result<Arc<Self>, VfsError> {
        static NEXT_TOKEN: AtomicU64 = AtomicU64::new(0x5a17);
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| err(EIO))?;
        listener.set_nonblocking(true).map_err(|_| err(EIO))?;
        let addr = listener.local_addr().map_err(|_| err(EIO))?;
        let token = format!(
            "{:x}-{:x}-{:x}",
            std::process::id(),
            NEXT_TOKEN.fetch_add(1, Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let endpoint = BrokerEndpoint {
            addr: addr.to_string(),
            token: token.clone(),
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(BrokerState::new()));
        let state_for_thread = Arc::clone(&state);
        let shutdown_for_thread = Arc::clone(&shutdown);
        let join = thread::Builder::new()
            .name("vfs-broker".into())
            .spawn(move || {
                while !shutdown_for_thread.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _peer)) => {
                            let state = Arc::clone(&state_for_thread);
                            let token = token.clone();
                            let _ = thread::Builder::new()
                                .name("vfs-broker-conn".into())
                                .spawn(move || serve_connection(stream, token, state));
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|_| err(EIO))?;
        Ok(Arc::new(Self {
            endpoint,
            shutdown,
            state,
            join: Some(join),
        }))
    }

    pub fn endpoint(&self) -> &BrokerEndpoint {
        &self.endpoint
    }

    /// Connects a new client session to this broker.
    pub fn client(&self) -> Result<BrokerClient, VfsError> {
        BrokerClient::connect(&self.endpoint)
    }

    /// Test/diagnostic view: number of live objects and handles.
    pub fn object_counts(&self) -> (usize, usize) {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (state.objects.len(), state.handles.len())
    }
}

impl Drop for BrokerServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn serve_connection(mut stream: TcpStream, expected_token: String, state: Arc<Mutex<BrokerState>>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    // Handshake: token line then OK\n.
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => return,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                line.push(byte[0]);
                if line.len() > 512 {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let token = String::from_utf8_lossy(&line);
    if token != expected_token {
        let _ = stream.write_all(b"ERR\n");
        return;
    }
    if stream.write_all(b"OK\n").is_err() {
        return;
    }
    let session = {
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        st.create_session()
    };
    let _ = stream.set_read_timeout(None);
    while let Ok(req) = read_frame(&mut stream) {
        let resp = {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            handle_request(&mut st, session, &req)
        };
        if write_frame(&mut stream, &resp).is_err() {
            break;
        }
    }
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    st.close_session(session);
}

/// Worker-side synchronous client for the broker.
#[derive(Clone)]
pub struct BrokerClient {
    stream: Arc<Mutex<TcpStream>>,
}

impl BrokerClient {
    pub fn connect(endpoint: &BrokerEndpoint) -> Result<Self, VfsError> {
        let addr: SocketAddr = endpoint.addr.parse().map_err(|_| err(EINVAL))?;
        let mut stream = TcpStream::connect(addr).map_err(|_| err(ECONNREFUSED))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
        let mut hello = endpoint.token.as_bytes().to_vec();
        hello.push(b'\n');
        stream.write_all(&hello).map_err(|_| err(EIO))?;
        stream.flush().map_err(|_| err(EIO))?;
        let mut ack = [0u8; 3];
        stream.read_exact(&mut ack).map_err(|_| err(EIO))?;
        if &ack != b"OK\n" {
            return Err(err(EACCES));
        }
        Ok(Self {
            stream: Arc::new(Mutex::new(stream)),
        })
    }

    fn call(&self, payload: &[u8]) -> Result<Vec<u8>, VfsError> {
        let mut guard = self.stream.lock().map_err(|_| err(EIO))?;
        write_frame(&mut guard, payload).map_err(|_| err(EIO))?;
        let resp = read_frame(&mut guard).map_err(|_| err(EIO))?;
        if resp.len() < 4 {
            return Err(err(EIO));
        }
        let status = u32::from_le_bytes([resp[0], resp[1], resp[2], resp[3]]) as u64;
        if status != 0 {
            return Err(err(status));
        }
        Ok(resp[4..].to_vec())
    }

    pub fn poll(&self, handle: u64) -> Result<BrokerPoll, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_POLL);
        put_u64(&mut req, handle);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        Some(()).and_then(|_| -> Option<BrokerPoll> {
            Some(BrokerPoll {
                readable: rd.bool()?,
                writable: rd.bool()?,
                hup: rd.bool()?,
                err: rd.bool()?,
                read_bytes: rd.u64()?,
                write_bytes: rd.u64()?,
                read_eof: rd.bool()?,
                write_eof: rd.bool()?,
            })
        })
        .ok_or_else(|| err(EIO))
    }

    pub fn pipe_create(&self) -> Result<(u64, u64, usize), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_PIPE_CREATE);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        Some(())
            .and_then(|_| Some((rd.u64()?, rd.u64()?, rd.u32()? as usize)))
            .ok_or_else(|| err(EIO))
    }

    pub fn pipe_read(&self, handle: u64, max: usize) -> Result<Vec<u8>, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_PIPE_READ);
        put_u64(&mut req, handle);
        put_u32(&mut req, max.min(u32::MAX as usize) as u32);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        rd.bytes().ok_or_else(|| err(EIO))
    }

    pub fn pipe_write(&self, handle: u64, data: &[u8]) -> Result<usize, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_PIPE_WRITE);
        put_u64(&mut req, handle);
        put_bytes(&mut req, data);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        rd.u32().map(|v| v as usize).ok_or_else(|| err(EIO))
    }

    pub fn close_handle(&self, handle: u64) {
        let mut req = Vec::new();
        put_u32(&mut req, OP_CLOSE);
        put_u64(&mut req, handle);
        let _ = self.call(&req);
    }

    pub fn stream_bind(&self, path: &str, sock_type: i32) -> Result<u64, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_STREAM_BIND);
        put_str(&mut req, path);
        put_i32(&mut req, sock_type);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        rd.u64().ok_or_else(|| err(EIO))
    }

    pub fn stream_listen(&self, handle: u64, backlog: i32) -> Result<(), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_STREAM_LISTEN);
        put_u64(&mut req, handle);
        put_i32(&mut req, backlog);
        self.call(&req).map(|_| ())
    }

    pub fn stream_connect(
        &self,
        path: &str,
        sock_type: i32,
        local: Option<&str>,
    ) -> Result<(u64, Option<String>, Option<String>), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_STREAM_CONNECT);
        put_str(&mut req, path);
        put_i32(&mut req, sock_type);
        put_opt_str(&mut req, &local.map(str::to_string));
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        Some(())
            .and_then(|_| Some((rd.u64()?, rd.opt_string()?, rd.opt_string()?)))
            .ok_or_else(|| err(EIO))
    }

    pub fn stream_accept(&self, handle: u64) -> Result<(u64, Option<String>, String), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_STREAM_ACCEPT);
        put_u64(&mut req, handle);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        Some(())
            .and_then(|_| Some((rd.u64()?, rd.opt_string()?, rd.string()?)))
            .ok_or_else(|| err(EIO))
    }

    pub fn stream_send(&self, handle: u64, data: &[u8], fds: &[u64]) -> Result<usize, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_STREAM_SEND);
        put_u64(&mut req, handle);
        put_bytes(&mut req, data);
        put_u32(&mut req, fds.len() as u32);
        for fd in fds {
            put_u64(&mut req, *fd);
        }
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        rd.u32().map(|v| v as usize).ok_or_else(|| err(EIO))
    }

    pub fn stream_recv(
        &self,
        handle: u64,
        max: usize,
        flags: i32,
        take_fds: bool,
    ) -> BrokerRecv {
        let mut req = Vec::new();
        put_u32(&mut req, OP_STREAM_RECV);
        put_u64(&mut req, handle);
        put_u32(&mut req, max.min(u32::MAX as usize) as u32);
        put_i32(&mut req, flags);
        put_u8(&mut req, u8::from(take_fds));
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        let data = rd.bytes().ok_or_else(|| err(EIO))?;
        let source = rd.opt_string().ok_or_else(|| err(EIO))?;
        let count = rd.u32().ok_or_else(|| err(EIO))? as usize;
        let mut fds = Vec::with_capacity(count);
        for _ in 0..count {
            fds.push(decode_claimed(&mut rd).ok_or_else(|| err(EIO))?);
        }
        Ok((data, source, fds))
    }

    pub fn socketpair(&self, sock_type: i32) -> Result<(u64, u64), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_SOCKETPAIR);
        put_i32(&mut req, sock_type);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        Some(())
            .and_then(|_| Some((rd.u64()?, rd.u64()?)))
            .ok_or_else(|| err(EIO))
    }

    pub fn shutdown(&self, handle: u64, how: i32) -> Result<(), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_SHUTDOWN);
        put_u64(&mut req, handle);
        put_i32(&mut req, how);
        self.call(&req).map(|_| ())
    }

    pub fn dgram_create(&self) -> Result<u64, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_DGRAM_CREATE);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        rd.u64().ok_or_else(|| err(EIO))
    }

    pub fn dgram_bind(&self, handle: u64, path: &str) -> Result<(), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_DGRAM_BIND);
        put_u64(&mut req, handle);
        put_str(&mut req, path);
        self.call(&req).map(|_| ())
    }

    pub fn dgram_connect(&self, handle: u64, path: &str) -> Result<(), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_DGRAM_CONNECT);
        put_u64(&mut req, handle);
        put_str(&mut req, path);
        self.call(&req).map(|_| ())
    }

    pub fn dgram_send(
        &self,
        handle: u64,
        data: &[u8],
        dest: Option<&str>,
        fds: &[u64],
    ) -> Result<usize, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_DGRAM_SEND);
        put_u64(&mut req, handle);
        put_bytes(&mut req, data);
        put_opt_str(&mut req, &dest.map(str::to_string));
        put_u32(&mut req, fds.len() as u32);
        for fd in fds {
            put_u64(&mut req, *fd);
        }
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        rd.u32().map(|v| v as usize).ok_or_else(|| err(EIO))
    }

    pub fn dgram_recv(
        &self,
        handle: u64,
        max: usize,
        flags: i32,
        take_fds: bool,
    ) -> BrokerRecv {
        let mut req = Vec::new();
        put_u32(&mut req, OP_DGRAM_RECV);
        put_u64(&mut req, handle);
        put_u32(&mut req, max.min(u32::MAX as usize) as u32);
        put_i32(&mut req, flags);
        put_u8(&mut req, u8::from(take_fds));
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        let data = rd.bytes().ok_or_else(|| err(EIO))?;
        let from = rd.opt_string().ok_or_else(|| err(EIO))?;
        let count = rd.u32().ok_or_else(|| err(EIO))? as usize;
        let mut fds = Vec::with_capacity(count);
        for _ in 0..count {
            fds.push(decode_claimed(&mut rd).ok_or_else(|| err(EIO))?);
        }
        Ok((data, from, fds))
    }

    pub fn unlink(&self, path: &str) -> Result<bool, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_UNLINK);
        put_str(&mut req, path);
        let resp = self.call(&req)?;
        Ok(resp.first().is_some_and(|b| *b != 0))
    }

    pub fn shm_open(
        &self,
        name: &str,
        oflag: i32,
        mode: i32,
    ) -> Result<(u64, u16, u64, usize), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_SHM_OPEN);
        put_str(&mut req, name);
        put_i32(&mut req, oflag);
        put_i32(&mut req, mode);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        Some(())
            .and_then(|_| Some((rd.u64()?, rd.u32()? as u16, rd.u64()?, rd.u64()? as usize)))
            .ok_or_else(|| err(EIO))
    }

    pub fn shm_unlink(&self, name: &str) -> Result<(), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_SHM_UNLINK);
        put_str(&mut req, name);
        self.call(&req).map(|_| ())
    }

    pub fn shm_truncate(&self, handle: u64, len: i64) -> Result<usize, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_SHM_TRUNCATE);
        put_u64(&mut req, handle);
        put_u64(&mut req, len as u64);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        rd.u64().map(|v| v as usize).ok_or_else(|| err(EIO))
    }

    pub fn shm_read(&self, handle: u64, offset: u64, len: usize) -> Result<Vec<u8>, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_SHM_READ);
        put_u64(&mut req, handle);
        put_u64(&mut req, offset);
        put_u32(&mut req, len.min(u32::MAX as usize) as u32);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        rd.bytes().ok_or_else(|| err(EIO))
    }

    pub fn shm_write(
        &self,
        handle: u64,
        offset: u64,
        data: &[u8],
        append: bool,
    ) -> Result<(usize, usize), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_SHM_WRITE);
        put_u64(&mut req, handle);
        put_u64(&mut req, offset);
        put_u8(&mut req, u8::from(append));
        put_bytes(&mut req, data);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        Some(())
            .and_then(|_| Some((rd.u32()? as usize, rd.u64()? as usize)))
            .ok_or_else(|| err(EIO))
    }

    pub fn shm_size(&self, handle: u64) -> Result<usize, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_SHM_SIZE);
        put_u64(&mut req, handle);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        rd.u64().map(|v| v as usize).ok_or_else(|| err(EIO))
    }

    pub fn export_handle(&self, handle: u64) -> Result<u64, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_EXPORT_HANDLE);
        put_u64(&mut req, handle);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        rd.u64().ok_or_else(|| err(EIO))
    }

    pub fn claim_handle(&self, token: u64) -> Result<ClaimedHandle, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_CLAIM_HANDLE);
        put_u64(&mut req, token);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        decode_claimed(&mut rd).ok_or_else(|| err(EIO))
    }

    pub fn cancel_token(&self, token: u64) {
        let mut req = Vec::new();
        put_u32(&mut req, OP_CANCEL_TOKEN);
        put_u64(&mut req, token);
        let _ = self.call(&req);
    }

    pub fn net_create(&self, domain: i32, sock_type: i32, proto: i32) -> Result<u64, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_NET_CREATE);
        put_i32(&mut req, domain);
        put_i32(&mut req, sock_type);
        put_i32(&mut req, proto);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        rd.u64().ok_or_else(|| err(EIO))
    }

    pub fn net_bind(&self, handle: u64, addr: NetAddr) -> Result<(), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_NET_BIND);
        put_u64(&mut req, handle);
        put_net_addr(&mut req, addr);
        self.call(&req).map(|_| ())
    }

    pub fn net_connect(&self, handle: u64, addr: NetAddr) -> Result<(), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_NET_CONNECT);
        put_u64(&mut req, handle);
        put_net_addr(&mut req, addr);
        self.call(&req).map(|_| ())
    }

    pub fn net_listen(&self, handle: u64, backlog: i32) -> Result<(), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_NET_LISTEN);
        put_u64(&mut req, handle);
        put_i32(&mut req, backlog);
        self.call(&req).map(|_| ())
    }

    pub fn net_accept(&self, handle: u64) -> Result<(u64, NetAddr), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_NET_ACCEPT);
        put_u64(&mut req, handle);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        let new_handle = rd.u64().ok_or_else(|| err(EIO))?;
        let peer = decode_net_addr(&mut rd).ok_or_else(|| err(EIO))?;
        Ok((new_handle, peer))
    }

    pub fn net_sendto(
        &self,
        handle: u64,
        data: &[u8],
        flags: i32,
        dest: Option<NetAddr>,
    ) -> Result<usize, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_NET_SENDTO);
        put_u64(&mut req, handle);
        put_i32(&mut req, flags);
        put_bytes(&mut req, data);
        put_opt_net_addr(&mut req, dest);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        rd.u32().map(|v| v as usize).ok_or_else(|| err(EIO))
    }

    pub fn net_recvfrom(
        &self,
        handle: u64,
        max: usize,
        flags: i32,
    ) -> Result<(Vec<u8>, Option<NetAddr>), VfsError> {
        let (_, data, source) = self.net_recvfrom_n(handle, max, flags)?;
        Ok((data, source))
    }

    /// Like [`Self::net_recvfrom`], also returning the logical byte count
    /// reported by the endpoint (`MSG_TRUNC` can exceed the copied prefix).
    pub fn net_recvfrom_n(
        &self,
        handle: u64,
        max: usize,
        flags: i32,
    ) -> Result<(usize, Vec<u8>, Option<NetAddr>), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_NET_RECVFROM);
        put_u64(&mut req, handle);
        put_u32(&mut req, max.min(u32::MAX as usize) as u32);
        put_i32(&mut req, flags);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        let n = rd.u32().ok_or_else(|| err(EIO))? as usize;
        let data = rd.bytes().ok_or_else(|| err(EIO))?;
        let source = decode_opt_net_addr(&mut rd).ok_or_else(|| err(EIO))?;
        Ok((n, data, source))
    }

    pub fn net_write(&self, handle: u64, data: &[u8]) -> Result<usize, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_NET_WRITE);
        put_u64(&mut req, handle);
        put_bytes(&mut req, data);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        rd.u32().map(|v| v as usize).ok_or_else(|| err(EIO))
    }

    pub fn net_shutdown(&self, handle: u64, how: i32) -> Result<(), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_NET_SHUTDOWN);
        put_u64(&mut req, handle);
        put_i32(&mut req, how);
        self.call(&req).map(|_| ())
    }

    pub fn net_getsockname(&self, handle: u64) -> Result<NetAddr, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_NET_GETSOCKNAME);
        put_u64(&mut req, handle);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        decode_net_addr(&mut rd).ok_or_else(|| err(EIO))
    }

    pub fn net_getpeername(&self, handle: u64) -> Result<NetAddr, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_NET_GETPEERNAME);
        put_u64(&mut req, handle);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        decode_net_addr(&mut rd).ok_or_else(|| err(EIO))
    }

    pub fn net_setsockopt(
        &self,
        handle: u64,
        level: i32,
        name: i32,
        value: &[u8],
    ) -> Result<(), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_NET_SETSOCKOPT);
        put_u64(&mut req, handle);
        put_i32(&mut req, level);
        put_i32(&mut req, name);
        put_bytes(&mut req, value);
        self.call(&req).map(|_| ())
    }

    pub fn net_getsockopt(
        &self,
        handle: u64,
        level: i32,
        name: i32,
        valsize: usize,
    ) -> Result<Vec<u8>, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_NET_GETSOCKOPT);
        put_u64(&mut req, handle);
        put_i32(&mut req, level);
        put_i32(&mut req, name);
        put_u32(&mut req, valsize.min(u32::MAX as usize) as u32);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        rd.bytes().ok_or_else(|| err(EIO))
    }

    /// Publishes the latest encoded process record for `pid`.
    pub fn publish_process(&self, pid: i32, blob: &[u8]) -> Result<(), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_PUBLISH_PROCESS);
        put_i32(&mut req, pid);
        put_bytes(&mut req, blob);
        self.call(&req).map(|_| ())
    }

    /// Returns all published process-record blobs (latest per pid).
    pub fn list_processes(&self) -> Result<Vec<Vec<u8>>, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_LIST_PROCESSES);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        let count = rd.u32().ok_or_else(|| err(EIO))? as usize;
        if count > 100_000 {
            return Err(err(EIO));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(rd.bytes().ok_or_else(|| err(EIO))?);
        }
        Ok(out)
    }

    /// Removes a previously published process record (reaped or exited).
    pub fn unpublish_process(&self, pid: i32) -> Result<(), VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_UNPUBLISH_PROCESS);
        put_i32(&mut req, pid);
        self.call(&req).map(|_| ())
    }

    /// Enqueues a cross-worker signal request for `req.target_pid`.
    pub fn send_process_signal(&self, req: &ProcessSignal) -> Result<(), VfsError> {
        let mut payload = Vec::new();
        put_u32(&mut payload, OP_SEND_PROCESS_SIGNAL);
        put_i32(&mut payload, req.target_pid);
        put_u32(&mut payload, req.signal);
        put_i32(&mut payload, req.sender_pid);
        put_u32(&mut payload, req.sender_uid);
        put_u32(&mut payload, req.sender_euid);
        put_u32(&mut payload, req.sender_suid);
        put_i32(&mut payload, req.sender_sid);
        put_u8(&mut payload, u8::from(req.privileged));
        self.call(&payload).map(|_| ())
    }

    /// Allocates the next broker-wide guest PID for a child process.
    pub fn allocate_process_pid(&self) -> Result<i32, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_ALLOCATE_PROCESS_PID);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        rd.i32().ok_or_else(|| err(EIO))
    }

    /// Drains cross-worker signal requests queued for `pid`.
    pub fn take_process_signals(&self, pid: i32) -> Result<Vec<ProcessSignal>, VfsError> {
        let mut req = Vec::new();
        put_u32(&mut req, OP_TAKE_PROCESS_SIGNALS);
        put_i32(&mut req, pid);
        let resp = self.call(&req)?;
        let mut rd = Rd::new(&resp);
        let count = rd.u32().ok_or_else(|| err(EIO))? as usize;
        if count > 4096 {
            return Err(err(EIO));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(ProcessSignal {
                target_pid: rd.i32().ok_or_else(|| err(EIO))?,
                signal: rd.u32().ok_or_else(|| err(EIO))?,
                sender_pid: rd.i32().ok_or_else(|| err(EIO))?,
                sender_uid: rd.u32().ok_or_else(|| err(EIO))?,
                sender_euid: rd.u32().ok_or_else(|| err(EIO))?,
                sender_suid: rd.u32().ok_or_else(|| err(EIO))?,
                sender_sid: rd.i32().ok_or_else(|| err(EIO))?,
                privileged: rd.bool().ok_or_else(|| err(EIO))?,
            });
        }
        Ok(out)
    }
}
