//! Synthetic loopback ICMP/ICMPv6 and raw-IP datagram sockets.
//!
//! The sandbox has no external network, so ping/ping6 sockets (`SOCK_DGRAM`
//! with `IPPROTO_ICMP` / `IPPROTO_ICMPV6`) and raw ICMP sockets answer echo
//! requests locally: a request sent to a loopback address is converted into an
//! echo reply from that address, with a freshly computed Internet checksum
//! (including the IPv6 pseudo-header), and queued on the same endpoint. Raw
//! sockets receive the synthetic IPv4/IPv6 header prepended, matching the BSD
//! raw-socket receive format. Other raw protocols loop a packet back to the
//! sender only (no external delivery).

use std::collections::VecDeque;

use crate::{NetAddr, NetPoll, VfsError};

use crate::abi::*;

use super::udp::Datagram;
use super::{DEFAULT_UDP_RCVBUF, UDP_MAX_QUEUE, loopback};

fn err(errno: u64) -> VfsError {
    VfsError::new(errno)
}

pub(crate) struct IcmpEndpoint {
    pub(crate) domain: i32,
    pub(crate) sock_type: i32,
    pub(crate) proto: i32,
    pub(crate) local: Option<NetAddr>,
    pub(crate) peer: Option<NetAddr>,
    queue: VecDeque<Datagram>,
    bytes: usize,
    rcv_cap: usize,
    shutdown_rd: bool,
    shutdown_wr: bool,
    pending_error: i32,
    pub(crate) closed: bool,
    pub(crate) reuseaddr: bool,
    pub(crate) reuseport: bool,
    /// `struct icmp6_filter`: bit set = pass, default all pass.
    icmp6_filter: [u32; 8],
    /// `IPV6_CHECKSUM` option value for raw IPv6 sockets.
    pub(crate) ipv6_checksum: i32,
}

impl IcmpEndpoint {
    pub(crate) fn new(domain: i32, sock_type: i32, proto: i32) -> Self {
        Self {
            domain,
            sock_type,
            proto,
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
            icmp6_filter: [u32::MAX; 8],
            ipv6_checksum: 0,
        }
    }

    pub(crate) fn set_rcvbuf(&mut self, n: usize) {
        self.rcv_cap = n.max(1);
    }

    pub(crate) fn set_filter(&mut self, value: &[u8]) -> Result<(), VfsError> {
        if value.len() < 32 {
            return Err(err(EINVAL));
        }
        for (i, word) in self.icmp6_filter.iter_mut().enumerate() {
            let off = i * 4;
            *word = u32::from_le_bytes([
                value[off],
                value[off + 1],
                value[off + 2],
                value[off + 3],
            ]);
        }
        Ok(())
    }

    pub(crate) fn filter_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        for word in self.icmp6_filter {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out
    }

    fn filter_allows(&self, ty: u8) -> bool {
        let idx = (ty as usize) >> 5;
        let bit = 1u32 << ((ty as usize) & 31);
        self.icmp6_filter[idx] & bit != 0
    }

    fn enqueue(&mut self, data: Vec<u8>, from: Option<NetAddr>) {
        if self.closed || self.shutdown_rd {
            return;
        }
        let cap = self.rcv_cap.max(DEFAULT_UDP_RCVBUF);
        if self.queue.len() >= UDP_MAX_QUEUE || self.bytes.saturating_add(data.len()) > cap {
            return;
        }
        self.bytes += data.len();
        self.queue.push_back(Datagram { data, from });
    }

    fn sender_addr(&self) -> NetAddr {
        match self.local {
            Some(l) if !l.is_unspecified() => l,
            _ => loopback(self.domain),
        }
    }

    pub(crate) fn send(
        &mut self,
        data: &[u8],
        dest: Option<NetAddr>,
        ip_ttl: i32,
        ip_tos: i32,
        ip_hdr_incl: bool,
    ) -> Result<usize, VfsError> {
        if self.closed {
            return Err(err(EBADF));
        }
        if self.shutdown_wr {
            return Err(err(EPIPE));
        }
        if self.pending_error != 0 {
            let e = self.pending_error;
            self.pending_error = 0;
            return Err(err(e as u64));
        }
        let target = match dest.or(self.peer) {
            Some(a) => a,
            None => return Err(err(EDESTADDRREQ)),
        };
        if target.family() != self.domain {
            return Err(err(EAFNOSUPPORT));
        }
        if !target.is_loopback() {
            return Err(err(ENETUNREACH));
        }
        let sender = self.sender_addr();
        let ipv4 = self.domain == AF_INET;
        let ttl = ip_ttl.clamp(1, 255) as u8;

        let icmp_proto = if ipv4 {
            IPPROTO_ICMP
        } else {
            IPPROTO_ICMPV6
        };
        let is_icmp = self.proto == icmp_proto;

        let wire = if is_icmp {
            // Isolate the ICMP message (raw sockets may carry an IP header).
            let mut icmp = data;
            if self.sock_type == SOCK_RAW {
                if ipv4
                    && data.len() >= 20
                    && (data[0] >> 4) == 4
                    && data[9] == IPPROTO_ICMP as u8
                {
                    let ihl = ((data[0] & 0x0f) as usize) * 4;
                    if ihl >= 20 && data.len() >= ihl + 8 {
                        icmp = &data[ihl..];
                    }
                } else if !ipv4
                    && data.len() >= 40
                    && (data[0] >> 4) == 6
                    && data[6] == IPPROTO_ICMPV6 as u8
                    && data.len() >= 48
                {
                    icmp = &data[40..];
                }
            }
            if icmp.len() < 8 {
                return Err(err(EINVAL));
            }
            let (is_request, reply_ty) = if ipv4 {
                (
                    icmp[0] == ICMPV4_ECHO_REQUEST,
                    ICMPV4_ECHO_REPLY,
                )
            } else {
                (
                    icmp[0] == ICMPV6_ECHO_REQUEST,
                    ICMPV6_ECHO_REPLY,
                )
            };
            if !is_request {
                // Only echo requests have a synthetic responder.
                return Ok(data.len());
            }
            let mut reply = icmp.to_vec();
            reply[0] = reply_ty;
            reply[1] = 0;
            reply[2] = 0;
            reply[3] = 0;
            let sum = if ipv4 {
                internet_checksum(&reply)
            } else {
                icmpv6_checksum(sender, target, &reply)
            };
            reply[2..4].copy_from_slice(&sum.to_be_bytes());
            if !ipv4 && !self.filter_allows(reply_ty) {
                return Ok(data.len());
            }
            if self.sock_type == SOCK_RAW {
                if ipv4 {
                    let mut w = ipv4_header(
                        IPPROTO_ICMP as u8,
                        ttl,
                        ip_tos as u8,
                        target,
                        sender,
                        reply.len(),
                    );
                    w.extend_from_slice(&reply);
                    w
                } else {
                    let mut w = ipv6_header(
                        IPPROTO_ICMPV6 as u8,
                        64,
                        target,
                        sender,
                        reply.len(),
                    );
                    w.extend_from_slice(&reply);
                    w
                }
            } else {
                reply
            }
        } else if self.sock_type == SOCK_RAW {
            // Raw non-ICMP protocol: loop the packet straight back to self.
            if ipv4 {
                let preformatted = ip_hdr_incl
                    && data.len() >= 20
                    && (data[0] >> 4) == 4;
                if preformatted {
                    data.to_vec()
                } else {
                    let mut w = ipv4_header(
                        self.proto as u8,
                        ttl,
                        ip_tos as u8,
                        target,
                        sender,
                        data.len(),
                    );
                    w.extend_from_slice(data);
                    w
                }
            } else if ip_hdr_incl && data.len() >= 40 && (data[0] >> 4) == 6 {
                data.to_vec()
            } else {
                let mut w = ipv6_header(
                    self.proto as u8,
                    64,
                    target,
                    sender,
                    data.len(),
                );
                w.extend_from_slice(data);
                w
            }
        } else {
            // Datagram socket with a non-ICMP protocol has no synthetic peer.
            return Err(err(EOPNOTSUPP));
        };

        self.enqueue(wire, Some(target));
        Ok(data.len())
    }

    pub(crate) fn recv(
        &mut self,
        buf: &mut [u8],
        flags: i32,
    ) -> Result<(usize, Option<NetAddr>), VfsError> {
        if self.closed {
            return Err(err(EBADF));
        }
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
        }
        if flags & MSG_TRUNC != 0 {
            return Ok((msg_len, from));
        }
        Ok((n, from))
    }

    pub(crate) fn shutdown(&mut self, how: i32) -> Result<(), VfsError> {
        if !(0..=2).contains(&how) {
            return Err(err(EINVAL));
        }
        if self.local.is_none() && self.peer.is_none() {
            return Err(err(ENOTCONN));
        }
        if how == SHUT_RD || how == SHUT_RDWR {
            self.shutdown_rd = true;
        }
        if how == SHUT_WR || how == SHUT_RDWR {
            self.shutdown_wr = true;
            self.peer = None;
        }
        Ok(())
    }

    pub(crate) fn close(&mut self) {
        self.closed = true;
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

    pub(crate) fn queue_len(&self) -> usize {
        self.queue.len()
    }

    pub(crate) fn pending_socket_error(&mut self, clear: bool) -> i32 {
        let e = self.pending_error;
        if clear {
            self.pending_error = 0;
        }
        e
    }
}

fn addr4(addr: NetAddr) -> [u8; 4] {
    match addr {
        NetAddr::V4 { addr, .. } => addr,
        NetAddr::V6 { .. } => [127, 0, 0, 1],
    }
}

fn addr6(addr: NetAddr) -> [u8; 16] {
    match addr {
        NetAddr::V6 { addr, .. } => addr,
        NetAddr::V4 { .. } => {
            let mut out = [0u8; 16];
            out[15] = 1;
            out
        }
    }
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn icmpv6_checksum(src: NetAddr, dst: NetAddr, message: &[u8]) -> u16 {
    let src = addr6(src);
    let dst = addr6(dst);
    let mut sum = 0u32;
    let mut add = |data: &[u8]| {
        let mut i = 0usize;
        while i + 1 < data.len() {
            sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
    };
    add(&src);
    add(&dst);
    let len = message.len() as u32;
    add(&len.to_be_bytes());
    add(&[0, 0, 0, IPPROTO_ICMPV6 as u8]);
    // Caller has already zeroed the checksum field in `message`.
    add(message);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4_header(
    proto: u8,
    ttl: u8,
    tos: u8,
    src: NetAddr,
    dst: NetAddr,
    payload_len: usize,
) -> Vec<u8> {
    let mut h = vec![0u8; 20];
    let total = 20 + payload_len;
    h[0] = 0x45;
    h[1] = tos;
    h[2..4].copy_from_slice(&(total.min(u16::MAX as usize) as u16).to_be_bytes());
    h[8] = ttl;
    h[9] = proto;
    h[12..16].copy_from_slice(&addr4(src));
    h[16..20].copy_from_slice(&addr4(dst));
    let sum = internet_checksum(&h);
    h[10..12].copy_from_slice(&sum.to_be_bytes());
    h
}

fn ipv6_header(
    next_header: u8,
    hlim: u8,
    src: NetAddr,
    dst: NetAddr,
    payload_len: usize,
) -> Vec<u8> {
    let mut h = vec![0u8; 40];
    h[0] = 0x60;
    h[4..6].copy_from_slice(&(payload_len.min(u16::MAX as usize) as u16).to_be_bytes());
    h[6] = next_header;
    h[7] = hlim;
    h[8..24].copy_from_slice(&addr6(src));
    h[24..40].copy_from_slice(&addr6(dst));
    h
}
