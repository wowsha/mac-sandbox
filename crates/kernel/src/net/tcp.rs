//! Simplified in-process TCP state for the user-mode loopback stack.
//!
//! Connections are established synchronously on loopback: `connect` looks up
//! a matching listening endpoint, creates a connected [`TcpConn`] shared by
//! the two sides, queues the server side on the listener backlog, and returns
//! success. Data moves through two bounded byte queues with proper half-close
//! (FIN/EOF), shutdown, reset (RST) and flow-control semantics. Sequence
//! numbers/retransmission are intentionally not modeled because transport is
//! an in-memory copy between sockets of the same kernel.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use macsandbox_vfs::{NetAddr, NetPoll, VfsError};

use crate::abi::*;

use super::DEFAULT_TCP_BUF;

fn err(errno: u64) -> VfsError {
    VfsError::new(errno)
}

/// Listener/bound state shared through the per-kernel registry.
pub(crate) struct TcpBind {
    pub(crate) local: NetAddr,
    pub(crate) domain: i32,
    pub(crate) listening: bool,
    pub(crate) backlog: usize,
    pub(crate) pending: VecDeque<Rc<RefCell<TcpConn>>>,
    pub(crate) reuseaddr: bool,
    pub(crate) reuseport: bool,
    pub(crate) sndbuf: usize,
    pub(crate) rcvbuf: usize,
}

impl TcpBind {
    pub(crate) fn new(local: NetAddr, domain: i32, reuseaddr: bool, reuseport: bool) -> Self {
        Self {
            local,
            domain,
            listening: false,
            backlog: 0,
            pending: VecDeque::new(),
            reuseaddr,
            reuseport,
            sndbuf: DEFAULT_TCP_BUF,
            rcvbuf: DEFAULT_TCP_BUF,
        }
    }
}

/// One established loopback TCP connection. Side `0` is the client endpoint,
/// side `1` the server (accepted) endpoint.
pub(crate) struct TcpConn {
    pub(crate) local: [NetAddr; 2],
    pub(crate) peer: [NetAddr; 2],
    /// `queues[i]` holds bytes waiting to be read by endpoint `i`.
    pub(crate) queues: [VecDeque<u8>; 2],
    pub(crate) bytes: [usize; 2],
    pub(crate) rcv_cap: [usize; 2],
    pub(crate) snd_cap: [usize; 2],
    pub(crate) fin_sent: [bool; 2],
    pub(crate) closed: [bool; 2],
    pub(crate) read_shutdown: [bool; 2],
    pub(crate) write_shutdown: [bool; 2],
    pub(crate) reset: [bool; 2],
    pub(crate) pending_error: [i32; 2],
    /// Minimal send/receive counters exposed through `TCP_CONNECTION_INFO`.
    pub(crate) tx_packets: [u64; 2],
    pub(crate) rx_packets: [u64; 2],
    pub(crate) tx_bytes: [u64; 2],
    pub(crate) rx_bytes: [u64; 2],
}

impl TcpConn {
    pub(crate) fn new(
        client_local: NetAddr,
        server_local: NetAddr,
        client_rcv: usize,
        client_snd: usize,
        server_rcv: usize,
        server_snd: usize,
    ) -> Self {
        Self {
            local: [client_local, server_local],
            peer: [server_local, client_local],
            queues: [VecDeque::new(), VecDeque::new()],
            bytes: [0, 0],
            rcv_cap: [client_rcv.max(1), server_rcv.max(1)],
            snd_cap: [
                client_snd.max(1),
                if server_snd == 0 {
                    DEFAULT_TCP_BUF
                } else {
                    server_snd
                },
            ],
            fin_sent: [false, false],
            closed: [false, false],
            read_shutdown: [false, false],
            write_shutdown: [false, false],
            reset: [false, false],
            pending_error: [0, 0],
            tx_packets: [0, 0],
            rx_packets: [0, 0],
            tx_bytes: [0, 0],
            rx_bytes: [0, 0],
        }
    }

    /// Bytes endpoint `side` may still write before its peer's receive window
    /// or its own send buffer fills.
    pub(crate) fn space(&self, side: usize) -> usize {
        let peer = side ^ 1;
        let cap = self.snd_cap[side].min(self.rcv_cap[peer]);
        cap.saturating_sub(self.bytes[peer])
    }

    pub(crate) fn readable_bytes(&self, side: usize) -> usize {
        self.bytes[side]
    }

    pub(crate) fn has_unread(&self, side: usize) -> bool {
        self.bytes[side] > 0
    }

    pub(crate) fn read(
        &mut self,
        side: usize,
        buf: &mut [u8],
        flags: i32,
    ) -> Result<(usize, Option<NetAddr>), VfsError> {
        if self.pending_error[side] != 0 {
            let e = self.pending_error[side];
            self.pending_error[side] = 0;
            return Err(err(e as u64));
        }
        if self.reset[side] {
            return Ok((0, Some(self.peer[side])));
        }
        if buf.is_empty() {
            return Ok((0, Some(self.peer[side])));
        }
        if self.read_shutdown[side] {
            return Ok((0, Some(self.peer[side])));
        }
        if self.queues[side].is_empty() {
            if self.fin_sent[side ^ 1] || self.write_shutdown[side ^ 1] || self.closed[side ^ 1] {
                return Ok((0, Some(self.peer[side])));
            }
            return Err(err(EAGAIN));
        }
        let peek = flags & MSG_PEEK != 0;
        let n = buf.len().min(self.queues[side].len());
        for (dst, byte) in buf[..n].iter_mut().zip(self.queues[side].iter()) {
            *dst = *byte;
        }
        if !peek {
            for _ in 0..n {
                self.queues[side].pop_front();
            }
            self.bytes[side] = self.bytes[side].saturating_sub(n);
        }
        Ok((n, Some(self.peer[side])))
    }

    pub(crate) fn write(&mut self, side: usize, data: &[u8]) -> Result<usize, VfsError> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.pending_error[side] != 0 {
            let e = self.pending_error[side];
            self.pending_error[side] = 0;
            return Err(err(e as u64));
        }
        if self.reset[side] {
            return Err(err(ECONNRESET));
        }
        if self.write_shutdown[side] || self.fin_sent[side] {
            return Err(err(EPIPE));
        }
        if self.closed[side ^ 1] {
            return Err(err(ECONNRESET));
        }
        let space = self.space(side);
        if space == 0 {
            return Err(err(EAGAIN));
        }
        let n = data.len().min(space);
        let peer = side ^ 1;
        self.queues[peer].extend(data[..n].iter().copied());
        self.bytes[peer] += n;
        self.tx_packets[side] = self.tx_packets[side].saturating_add(1);
        self.tx_bytes[side] = self.tx_bytes[side].saturating_add(n as u64);
        self.rx_packets[peer] = self.rx_packets[peer].saturating_add(1);
        self.rx_bytes[peer] = self.rx_bytes[peer].saturating_add(n as u64);
        Ok(n)
    }

    pub(crate) fn shutdown(&mut self, side: usize, how: i32) -> Result<(), VfsError> {
        match how {
            SHUT_RD => self.read_shutdown[side] = true,
            SHUT_WR => {
                self.write_shutdown[side] = true;
                self.fin_sent[side] = true;
            }
            SHUT_RDWR => {
                self.read_shutdown[side] = true;
                self.write_shutdown[side] = true;
                self.fin_sent[side] = true;
            }
            _ => return Err(err(EINVAL)),
        }
        Ok(())
    }

    /// Marks endpoint `side` reset by its peer (RST received/peer aborted).
    pub(crate) fn reset_side(&mut self, side: usize) {
        self.reset[side] = true;
        self.pending_error[side] = ECONNRESET as i32;
        self.queues[side].clear();
        self.bytes[side] = 0;
    }

    /// Closes endpoint `side`. `rst` sends a reset to the peer (SO_LINGER 0 or
    /// unread received data); otherwise a FIN is delivered gracefully.
    pub(crate) fn close_side(&mut self, side: usize, rst: bool) {
        if self.closed[side] {
            return;
        }
        self.closed[side] = true;
        self.fin_sent[side] = true;
        if rst {
            self.reset_side(side ^ 1);
        }
    }

    pub(crate) fn poll(&self, side: usize) -> NetPoll {
        let peer = side ^ 1;
        let pending = self.pending_error[side] != 0;
        let eof = self.bytes[side] == 0
            && (self.fin_sent[peer] || self.write_shutdown[peer] || self.closed[peer]);
        let reset = self.reset[side] || pending;
        let readable = !self.queues[side].is_empty() || self.read_shutdown[side] || reset || eof;
        let write_closed = self.write_shutdown[side]
            || self.fin_sent[side]
            || self.reset[side]
            || self.closed[peer];
        let writable = !write_closed && !pending && !self.reset[side] && self.space(side) > 0;
        let hup = reset || self.closed[peer] || eof;
        let err_flag = reset;
        NetPoll {
            readable,
            writable,
            hup,
            err: err_flag,
            read_bytes: self.bytes[side],
            write_bytes: if writable { self.space(side) } else { 0 },
            read_eof: eof || self.reset[side] && !pending,
            write_eof: write_closed,
        }
    }

    pub(crate) fn state_code(&self, side: usize) -> u8 {
        if self.reset[side] {
            0 // TCPS_CLOSED
        } else if self.fin_sent[side] && self.fin_sent[side ^ 1] {
            10 // TCPS_TIME_WAIT
        } else if self.fin_sent[side ^ 1] {
            5 // TCPS_CLOSE_WAIT
        } else if self.fin_sent[side] {
            9 // TCPS_FIN_WAIT_2
        } else {
            4 // TCPS_ESTABLISHED
        }
    }
}
