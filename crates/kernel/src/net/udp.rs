//! In-process UDP endpoint state for the user-mode loopback stack.

use std::collections::VecDeque;

use macsandbox_vfs::{NetAddr, NetPoll, VfsError};

use crate::abi::*;

use super::{DEFAULT_UDP_RCVBUF, UDP_MAX_QUEUE};

fn err(errno: u64) -> VfsError {
    VfsError::new(errno)
}

pub(crate) struct Datagram {
    pub(crate) data: Vec<u8>,
    pub(crate) from: Option<NetAddr>,
}

pub(crate) struct UdpEndpoint {
    pub(crate) local: Option<NetAddr>,
    pub(crate) peer: Option<NetAddr>,
    pub(crate) queue: VecDeque<Datagram>,
    pub(crate) bytes: usize,
    pub(crate) rcv_cap: usize,
    pub(crate) shutdown_rd: bool,
    pub(crate) shutdown_wr: bool,
    pub(crate) pending_error: i32,
    pub(crate) closed: bool,
    pub(crate) reuseaddr: bool,
    pub(crate) reuseport: bool,
}

impl UdpEndpoint {
    pub(crate) fn new() -> Self {
        Self {
            local: None,
            peer: None,
            queue: VecDeque::new(),
            bytes: 0,
            rcv_cap: DEFAULT_UDP_RCVBUF,
            shutdown_rd: false,
            shutdown_wr: false,
            pending_error: 0,
            closed: false,
            reuseaddr: false,
            reuseport: false,
        }
    }

    pub(crate) fn enqueue(&mut self, data: &[u8], from: Option<NetAddr>) -> Result<(), VfsError> {
        if self.closed {
            return Err(err(ECONNREFUSED));
        }
        if self.shutdown_rd {
            return Err(err(EPIPE));
        }
        if data.len() > self.rcv_cap.max(super::DEFAULT_UDP_RCVBUF) {
            return Err(err(EMSGSIZE));
        }
        if self.queue.len() >= UDP_MAX_QUEUE || self.bytes.saturating_add(data.len()) > self.rcv_cap
        {
            return Err(err(EAGAIN));
        }
        self.bytes += data.len();
        self.queue.push_back(Datagram {
            data: data.to_vec(),
            from,
        });
        Ok(())
    }

    pub(crate) fn recv(
        &mut self,
        buf: &mut [u8],
        flags: i32,
    ) -> Result<(usize, Option<NetAddr>), VfsError> {
        if self.shutdown_rd {
            return Ok((0, None));
        }
        if self.pending_error != 0 {
            let e = self.pending_error;
            self.pending_error = 0;
            return Err(err(e as u64));
        }
        let Some(front) = self.queue.front() else {
            return Err(err(EAGAIN));
        };
        let msg_len = front.data.len();
        let n = buf.len().min(msg_len);
        buf[..n].copy_from_slice(&front.data[..n]);
        let from = front.from;
        if flags & MSG_PEEK == 0 {
            self.queue.pop_front();
            self.bytes = self.bytes.saturating_sub(msg_len);
        } else if flags & MSG_TRUNC != 0 {
            // Truncated peek still reports the full datagram size.
            return Ok((msg_len, from));
        }
        Ok((n, from))
    }

    pub(crate) fn poll(&self) -> NetPoll {
        let pending = self.pending_error != 0;
        let readable = self.shutdown_rd || !self.queue.is_empty() || pending;
        let writable = !self.shutdown_wr && !self.closed && !pending;
        NetPoll {
            readable,
            writable,
            hup: false,
            err: pending,
            read_bytes: self.bytes,
            write_bytes: if writable { self.rcv_cap } else { 0 },
            read_eof: self.shutdown_rd,
            write_eof: self.shutdown_wr,
        }
    }

    pub(crate) fn readable_bytes(&self) -> usize {
        self.bytes
    }
}
