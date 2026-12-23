//! In-memory IPC objects backing pipes, `AF_UNIX` socket pairs and POSIX
//! shared memory (`shm_open`) descriptors.
//!
//! All of these live in the VFS descriptor table (numbers from [`FIRST_FD`]
//! upward) so they share fd allocation, `dup`/`dup2`, `fcntl`, `fstat`,
//! `close` and the multiplexing (`poll`/`select`) readiness path with
//! host-backed files.
//!
//! Single-threaded sandbox semantics: no operation ever blocks. A read that
//! would block returns `EAGAIN`; a write that would block either writes what
//! fits (stream/pipe) or returns `EAGAIN` (datagram). `EPIPE` is returned
//! when there is no reader/peer; SIGPIPE is not delivered yet.
//!
//! [`FIRST_FD`]: crate::FIRST_FD

use std::collections::VecDeque;

use crate::abi::*;
use crate::VfsError;

/// Pipe capacity in bytes (Darwin `PIPE_SIZE`, 16 KiB; the 64 KiB
/// `BIG_PIPE_SIZE` is only enabled on request through fcntl/ioctl on macOS
/// and is not needed here).
pub const PIPE_CAPACITY: usize = 16 * 1024;
/// Per-direction socket pair buffer capacity for `SOCK_STREAM` and total
/// queued bytes for `SOCK_DGRAM`.
pub const SOCKET_CAPACITY: usize = 16 * 1024;
/// Maximum number of queued datagrams per direction.
pub const SOCKET_DGRAM_MAX_QUEUE: usize = 64;
/// Largest shared-memory object we will allocate (bounds guest-driven host
/// allocation through `ftruncate`/`write`).
pub const SHM_MAX_SIZE: usize = 256 * 1024 * 1024;
/// `PSHMNAMLEN` on Darwin: the name buffer holds at most 31 characters.
pub const SHM_NAME_MAX: usize = 31;

fn err(errno: u64) -> VfsError {
    VfsError::new(errno)
}

/// Shared state of a pipe: one bounded byte buffer drained by read endpoints
/// and filled by write endpoints.
pub struct PipeState {
    buf: VecDeque<u8>,
    capacity: usize,
    /// Number of open read-endpoint descriptions.
    pub readers: usize,
    /// Number of open write-endpoint descriptions.
    pub writers: usize,
}

impl PipeState {
    pub fn new() -> Self {
        Self {
            buf: VecDeque::with_capacity(PIPE_CAPACITY),
            capacity: PIPE_CAPACITY,
            readers: 0,
            writers: 0,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn bytes_available(&self) -> usize {
        self.buf.len()
    }

    /// Reads from the read endpoint: buffered bytes first, `0` at EOF (all
    /// write ends closed), `EAGAIN` when empty with writers still open.
    pub fn read(&mut self, out: &mut [u8]) -> Result<usize, VfsError> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.buf.is_empty() {
            return if self.writers == 0 {
                Ok(0)
            } else {
                Err(err(EAGAIN))
            };
        }
        let mut n = 0usize;
        while n < out.len() {
            match self.buf.pop_front() {
                Some(byte) => {
                    out[n] = byte;
                    n += 1;
                }
                None => break,
            }
        }
        Ok(n)
    }

    /// Writes to the write endpoint: `EPIPE` with no readers (even for an
    /// empty write, matching Darwin), partial write when the buffer only has
    /// room for part of the data, `EAGAIN` when full.
    pub fn write(&mut self, data: &[u8]) -> Result<usize, VfsError> {
        if self.readers == 0 {
            return Err(err(EPIPE));
        }
        if data.is_empty() {
            return Ok(0);
        }
        let space = self.capacity.saturating_sub(self.buf.len());
        if space == 0 {
            return Err(err(EAGAIN));
        }
        let n = data.len().min(space);
        self.buf.extend(data[..n].iter().copied());
        Ok(n)
    }

    /// `FIONREAD`: bytes available on the read end.
    pub fn readable_bytes(&self) -> usize {
        self.buf.len()
    }
}

impl Default for PipeState {
    fn default() -> Self {
        Self::new()
    }
}

/// Socket type for the local sockets (socket pairs, bound/listening sockets
/// and datagram endpoints).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketType {
    Stream,
    Datagram,
    SeqPacket,
}

impl SocketType {
    pub fn from_wire(value: i32) -> Option<Self> {
        match value & 0xff {
            SOCK_STREAM => Some(Self::Stream),
            SOCK_DGRAM => Some(Self::Datagram),
            SOCK_SEQPACKET => Some(Self::SeqPacket),
            _ => None,
        }
    }

    pub fn wire(self) -> i32 {
        match self {
            Self::Stream => SOCK_STREAM,
            Self::Datagram => SOCK_DGRAM,
            Self::SeqPacket => SOCK_SEQPACKET,
        }
    }
}

/// Readiness snapshot used by `poll`/`select`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FdPoll {
    pub readable: bool,
    pub writable: bool,
    pub hup: bool,
    pub err: bool,
}

/// Shared state of an `AF_UNIX` socket pair. Endpoint `i` reads from
/// `queues[i]` and writes to `queues[1 - i]`.
pub struct SocketPairState {
    sock_type: SocketType,
    queues: [VecDeque<Vec<u8>>; 2],
    bytes: [usize; 2],
    /// Number of open endpoint descriptions per side.
    pub open: [usize; 2],
    shutdown_rd: [bool; 2],
    shutdown_wr: [bool; 2],
    capacity: usize,
    local: [Option<String>; 2],
    peer: [Option<String>; 2],
}

impl SocketPairState {
    pub fn new(sock_type: SocketType) -> Self {
        Self {
            sock_type,
            queues: [VecDeque::new(), VecDeque::new()],
            bytes: [0, 0],
            open: [0, 0],
            shutdown_rd: [false, false],
            shutdown_wr: [false, false],
            capacity: SOCKET_CAPACITY,
            local: [None, None],
            peer: [None, None],
        }
    }

    /// Sets the bound peer/local addresses reported by getsockname and
    /// getpeername for side `index`.
    pub fn set_names(
        &mut self,
        index: usize,
        local: Option<String>,
        peer: Option<String>,
    ) {
        let index = index & 1;
        self.local[index] = local;
        self.peer[index] = peer;
    }

    pub fn local_name(&self, index: usize) -> Option<String> {
        self.local[index & 1].clone()
    }

    pub fn peer_name(&self, index: usize) -> Option<String> {
        self.peer[index & 1].clone()
    }

    pub fn sock_type(&self) -> SocketType {
        self.sock_type
    }

    pub fn shutdown(&mut self, index: usize, how: i32) -> Result<(), VfsError> {
        let index = index & 1;
        match how {
            SHUT_RD => self.shutdown_rd[index] = true,
            SHUT_WR => self.shutdown_wr[index] = true,
            SHUT_RDWR => {
                self.shutdown_rd[index] = true;
                self.shutdown_wr[index] = true;
            }
            _ => return Err(err(EINVAL)),
        }
        Ok(())
    }

    fn peer(index: usize) -> usize {
        index ^ 1
    }

    fn eof(&self, index: usize) -> bool {
        let peer = Self::peer(index);
        self.shutdown_rd[index] || self.shutdown_wr[peer] || self.open[peer] == 0
    }

    fn read_stream(
        &mut self,
        index: usize,
        out: &mut [u8],
        eof: bool,
        peek: bool,
    ) -> Result<usize, VfsError> {
        let mut n = 0usize;
        let count = self.queues[index].len();
        for qi in 0..count {
            if n >= out.len() {
                break;
            }
            let take;
            if peek {
                let front = &self.queues[index][qi];
                take = (out.len() - n).min(front.len());
                out[n..n + take].copy_from_slice(&front[..take]);
                n += take;
                if take < front.len() {
                    break;
                }
            } else {
                let empty;
                {
                    let front = &mut self.queues[index][qi];
                    take = (out.len() - n).min(front.len());
                    out[n..n + take].copy_from_slice(&front[..take]);
                    front.drain(..take);
                    empty = front.is_empty();
                }
                n += take;
                self.bytes[index] = self.bytes[index].saturating_sub(take);
                if !empty {
                    break;
                }
            }
        }
        if !peek {
            let mut removed = 0usize;
            for q in self.queues[index].iter() {
                if q.is_empty() {
                    removed += 1;
                } else {
                    break;
                }
            }
            for _ in 0..removed {
                self.queues[index].pop_front();
            }
        }
        if n == 0 && eof {
            return Ok(0);
        }
        Ok(n)
    }

    pub fn read(&mut self, index: usize, out: &mut [u8]) -> Result<usize, VfsError> {
        self.read_flags(index, out, false)
    }

    /// Reads from side `index`. With `peek` the queued data is left in place
    /// (used by `MSG_PEEK`).
    pub fn read_flags(
        &mut self,
        index: usize,
        out: &mut [u8],
        peek: bool,
    ) -> Result<usize, VfsError> {
        let index = index & 1;
        if out.is_empty() {
            return Ok(0);
        }
        if self.shutdown_rd[index] {
            return Ok(0);
        }
        let eof = self.eof(index);
        match self.sock_type {
            SocketType::Stream => {
                if self.queues[index].is_empty() {
                    return if eof { Ok(0) } else { Err(err(EAGAIN)) };
                }
                self.read_stream(index, out, eof, peek)
            }
            SocketType::Datagram | SocketType::SeqPacket => {
                let Some(dgram) = self.queues[index].front() else {
                    return if eof { Ok(0) } else { Err(err(EAGAIN)) };
                };
                let msg_len = dgram.len();
                let n = out.len().min(msg_len);
                out[..n].copy_from_slice(&dgram[..n]);
                if !peek {
                    self.queues[index].pop_front();
                    self.bytes[index] = self.bytes[index].saturating_sub(msg_len);
                }
                Ok(n)
            }
        }
    }

    pub fn write(&mut self, index: usize, data: &[u8]) -> Result<usize, VfsError> {
        let index = index & 1;
        let peer = Self::peer(index);
        if data.is_empty() {
            return Ok(0);
        }
        if self.shutdown_wr[index]
            || self.shutdown_rd[peer]
            || self.open[peer] == 0
        {
            return Err(err(EPIPE));
        }
        match self.sock_type {
            SocketType::Stream => {
                let space = self.capacity.saturating_sub(self.bytes[peer]);
                if space == 0 {
                    return Err(err(EAGAIN));
                }
                let n = data.len().min(space);
                self.queues[peer].push_back(data[..n].to_vec());
                self.bytes[peer] += n;
                Ok(n)
            }
            SocketType::Datagram | SocketType::SeqPacket => {
                if data.len() > self.capacity {
                    return Err(err(EMSGSIZE));
                }
                if self.queues[peer].len() >= SOCKET_DGRAM_MAX_QUEUE
                    || self.bytes[peer].saturating_add(data.len()) > self.capacity
                {
                    return Err(err(EAGAIN));
                }
                self.queues[peer].push_back(data.to_vec());
                self.bytes[peer] += data.len();
                Ok(data.len())
            }
        }
    }

    pub fn readable_bytes(&self, index: usize) -> usize {
        let index = index & 1;
        self.bytes[index]
    }

    /// Bytes writable to peer side before a stream write would partially
    /// fill or a message write would block.
    pub fn writable_bytes(&self, index: usize) -> usize {
        let index = index & 1;
        let peer = Self::peer(index);
        if self.shutdown_wr[index] || self.shutdown_rd[peer] || self.open[peer] == 0 {
            return 0;
        }
        match self.sock_type {
            SocketType::Stream => self.capacity.saturating_sub(self.bytes[peer]),
            SocketType::Datagram | SocketType::SeqPacket => {
                if self.queues[peer].len() >= SOCKET_DGRAM_MAX_QUEUE {
                    0
                } else {
                    self.capacity.saturating_sub(self.bytes[peer])
                }
            }
        }
    }

    pub fn read_eof(&self, index: usize) -> bool {
        self.eof(index & 1)
    }

    pub fn write_eof(&self, index: usize) -> bool {
        let index = index & 1;
        let peer = Self::peer(index);
        self.shutdown_wr[index] || self.shutdown_rd[peer] || self.open[peer] == 0
    }

    pub fn poll(&self, index: usize) -> FdPoll {
        let index = index & 1;
        let peer = Self::peer(index);
        let peer_gone = self.open[peer] == 0;
        let readable = !self.queues[index].is_empty()
            || self.shutdown_rd[index]
            || self.shutdown_wr[peer]
            || peer_gone;
        let writable = !self.shutdown_wr[index]
            && !self.shutdown_rd[peer]
            && !peer_gone
            && self.bytes[peer] < self.capacity
            && (self.sock_type == SocketType::Stream
                || self.queues[peer].len() < SOCKET_DGRAM_MAX_QUEUE);
        let hup = peer_gone || self.shutdown_wr[peer];
        let err = peer_gone || self.shutdown_rd[peer];
        FdPoll {
            readable,
            writable,
            hup,
            err,
        }
    }
}

/// A named POSIX shared-memory object.
pub struct ShmObject {
    pub name: String,
    pub mode: u16,
    pub ino: u64,
    pub data: Vec<u8>,
}

impl ShmObject {
    pub fn read_at(&self, offset: u64, out: &mut [u8]) -> usize {
        if out.is_empty() {
            return 0;
        }
        let Ok(offset) = usize::try_from(offset) else {
            return 0;
        };
        if offset >= self.data.len() {
            return 0;
        }
        let n = out.len().min(self.data.len() - offset);
        out[..n].copy_from_slice(&self.data[offset..offset + n]);
        n
    }

    pub fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize, VfsError> {
        if data.is_empty() {
            return Ok(0);
        }
        let Ok(offset) = usize::try_from(offset) else {
            return Err(err(EFBIG));
        };
        let Some(end) = offset.checked_add(data.len()) else {
            return Err(err(EFBIG));
        };
        if end > SHM_MAX_SIZE {
            return Err(err(EFBIG));
        }
        if end > self.data.len() {
            self.data.resize(end, 0);
        }
        self.data[offset..end].copy_from_slice(data);
        Ok(data.len())
    }

    pub fn truncate(&mut self, len: i64) -> Result<(), VfsError> {
        if len < 0 {
            return Err(err(EINVAL));
        }
        let Ok(len) = usize::try_from(len) else {
            return Err(err(EFBIG));
        };
        if len > SHM_MAX_SIZE {
            return Err(err(EFBIG));
        }
        self.data.resize(len, 0);
        Ok(())
    }
}
