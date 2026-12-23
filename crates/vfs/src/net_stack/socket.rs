//! Socket endpoint object implementing the VFS `NetSocketOps` hook.

use std::cell::RefCell;
use std::rc::Rc;

use crate::{NetAddr, NetPoll, NetSocketOps, VfsError};

use crate::abi::*;

use super::icmp::IcmpEndpoint;
use super::tcp::{TcpBind, TcpConn};
use super::udp::UdpEndpoint;
use super::{
    DEFAULT_TCP_BUF, DEFAULT_UDP_RCVBUF, NetCore, addresses_overlap, loopback, same_family,
    unspecified,
};

fn err(errno: u64) -> VfsError {
    VfsError::new(errno)
}

#[derive(Debug, Clone)]
pub(crate) struct SocketOptions {
    pub(crate) reuseaddr: bool,
    pub(crate) reuseport: bool,
    pub(crate) keepalive: bool,
    pub(crate) broadcast: bool,
    pub(crate) oobinline: bool,
    pub(crate) nosigpipe: bool,
    pub(crate) dontroute: bool,
    pub(crate) debug: bool,
    pub(crate) useloopback: bool,
    pub(crate) sndbuf: usize,
    pub(crate) rcvbuf: usize,
    pub(crate) linger_on: bool,
    pub(crate) linger_secs: i32,
    pub(crate) rcv_timeo: (i64, i32),
    pub(crate) snd_timeo: (i64, i32),
    pub(crate) ip_ttl: i32,
    pub(crate) ip_tos: i32,
    pub(crate) ip_recvtos: bool,
    pub(crate) ip_recvttl: bool,
    pub(crate) ip_recvdstaddr: bool,
    pub(crate) ip_recvif: bool,
    pub(crate) ip_multicast_ttl: i32,
    pub(crate) ip_multicast_loop: bool,
    pub(crate) ip_hdr_incl: bool,
    pub(crate) ipv6_checksum: i32,
    pub(crate) ipv6_recvtclass: bool,
    pub(crate) ipv6_portrange: i32,
    pub(crate) so_timestamp: bool,
    pub(crate) so_timestamp_monotonic: bool,
    pub(crate) so_donttrunc: bool,
    pub(crate) so_wantmore: bool,
    pub(crate) so_wantoobflag: bool,
    pub(crate) so_sndlowat: i32,
    pub(crate) so_rcvlowat: i32,
    pub(crate) so_net_service_type: i32,
    pub(crate) so_bindtodevice: Option<String>,
    pub(crate) tcp_nodelay: bool,
    pub(crate) tcp_maxseg: i32,
    pub(crate) tcp_nopush: bool,
    pub(crate) tcp_noopt: bool,
    pub(crate) tcp_keepidle: i32,
    pub(crate) tcp_keepintvl: i32,
    pub(crate) tcp_keepcnt: i32,
    pub(crate) tcp_connection_timeout: i32,
    pub(crate) tcp_rxt_conndroptime: i32,
    pub(crate) tcp_rxt_findrop: i32,
    pub(crate) tcp_sendmoreacks: i32,
    pub(crate) tcp_enable_ecn: i32,
    pub(crate) tcp_fastopen: i32,
    pub(crate) tcp_notsent_lowat: i32,
    pub(crate) ipv6_v6only: bool,
    pub(crate) ipv6_unicast_hops: i32,
    pub(crate) ipv6_tclass: i32,
    pub(crate) ipv6_multicast_hops: i32,
    pub(crate) ipv6_multicast_loop: bool,
    pub(crate) ipv6_recvhoplimit: bool,
    pub(crate) ipv6_recvpktinfo: bool,
}

impl Default for SocketOptions {
    fn default() -> Self {
        Self {
            reuseaddr: false,
            reuseport: false,
            keepalive: false,
            broadcast: false,
            oobinline: false,
            nosigpipe: false,
            dontroute: false,
            debug: false,
            useloopback: false,
            sndbuf: DEFAULT_TCP_BUF,
            rcvbuf: DEFAULT_UDP_RCVBUF,
            linger_on: false,
            linger_secs: 0,
            rcv_timeo: (0, 0),
            snd_timeo: (0, 0),
            ip_ttl: 64,
            ip_tos: 0,
            ip_recvtos: false,
            ip_recvttl: false,
            ip_recvdstaddr: false,
            ip_recvif: false,
            ip_multicast_ttl: 1,
            ip_multicast_loop: true,
            ip_hdr_incl: false,
            ipv6_checksum: 0,
            ipv6_recvtclass: false,
            ipv6_portrange: 0,
            so_timestamp: false,
            so_timestamp_monotonic: false,
            so_donttrunc: false,
            so_wantmore: false,
            so_wantoobflag: false,
            so_sndlowat: 2048,
            so_rcvlowat: 1,
            so_net_service_type: 0,
            so_bindtodevice: None,
            tcp_nodelay: false,
            tcp_maxseg: 16344,
            tcp_nopush: false,
            tcp_noopt: false,
            tcp_keepidle: 7200,
            tcp_keepintvl: 75,
            tcp_keepcnt: 8,
            tcp_connection_timeout: 0,
            tcp_rxt_conndroptime: 0,
            tcp_rxt_findrop: 0,
            tcp_sendmoreacks: 0,
            tcp_enable_ecn: 0,
            tcp_fastopen: 0,
            tcp_notsent_lowat: 0,
            ipv6_v6only: true,
            ipv6_unicast_hops: 64,
            ipv6_tclass: 0,
            ipv6_multicast_hops: 1,
            ipv6_multicast_loop: true,
            ipv6_recvhoplimit: false,
            ipv6_recvpktinfo: false,
        }
    }
}

pub(crate) struct TcpState {
    pub(crate) bind: Option<Rc<RefCell<TcpBind>>>,
    pub(crate) conn: Option<(Rc<RefCell<TcpConn>>, usize)>,
    pub(crate) closed: bool,
}

pub(crate) enum Transport {
    Tcp(TcpState),
    Udp(Rc<RefCell<UdpEndpoint>>),
    Icmp(IcmpEndpoint),
}

pub struct NetSocket {
    core: Rc<RefCell<NetCore>>,
    domain: i32,
    sock_type: i32,
    proto: i32,
    opts: SocketOptions,
    transport: Transport,
}

fn int_arg(value: &[u8]) -> Result<i32, VfsError> {
    if value.len() < 4 {
        return Err(err(EINVAL));
    }
    Ok(i32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

fn int_opt(value: i32, valsize: usize) -> Result<Vec<u8>, VfsError> {
    if valsize < 4 {
        return Err(err(EINVAL));
    }
    Ok(value.to_le_bytes().to_vec())
}

fn same_ip(a: NetAddr, b: NetAddr) -> bool {
    match (a, b) {
        (NetAddr::V4 { addr: a, .. }, NetAddr::V4 { addr: b, .. }) => a == b,
        (NetAddr::V6 { addr: a, .. }, NetAddr::V6 { addr: b, .. }) => a == b,
        _ => false,
    }
}

fn with_port(mut addr: NetAddr, port: u16) -> NetAddr {
    match &mut addr {
        NetAddr::V4 { port: p, .. } | NetAddr::V6 { port: p, .. } => *p = port,
    }
    addr
}

impl NetSocket {
    pub fn create(
        core: Rc<RefCell<NetCore>>,
        domain: i32,
        sock_type: i32,
        proto: i32,
    ) -> Rc<RefCell<dyn NetSocketOps>> {
        let transport = if sock_type == SOCK_STREAM && proto == IPPROTO_TCP {
            Transport::Tcp(TcpState {
                bind: None,
                conn: None,
                closed: false,
            })
        } else if sock_type == SOCK_DGRAM && proto == IPPROTO_UDP {
            Transport::Udp(Rc::new(RefCell::new(UdpEndpoint::new())))
        } else {
            Transport::Icmp(IcmpEndpoint::new(domain, sock_type, proto))
        };
        let sock = NetSocket {
            core,
            domain,
            sock_type,
            proto,
            opts: SocketOptions::default(),
            transport,
        };
        Rc::new(RefCell::new(sock))
    }

    fn is_tcp(&self) -> bool {
        self.sock_type == SOCK_STREAM
    }

    fn is_listening(&self) -> bool {
        match &self.transport {
            Transport::Tcp(t) => t.bind.as_ref().is_some_and(|b| b.borrow().listening),
            Transport::Udp(_) | Transport::Icmp(_) => false,
        }
    }

    fn is_icmp(&self) -> bool {
        matches!(&self.transport, Transport::Icmp(_))
    }

    fn recv_queue_len(&self) -> usize {
        match &self.transport {
            Transport::Tcp(t) => t
                .conn
                .as_ref()
                .map(|(c, side)| c.borrow().readable_bytes(*side))
                .unwrap_or(0),
            Transport::Udp(ep) => ep.borrow().queue.len(),
            Transport::Icmp(ep) => ep.queue_len(),
        }
    }

    fn validate_family(&self, addr: NetAddr) -> Result<(), VfsError> {
        if addr.family() != self.domain {
            return Err(err(EAFNOSUPPORT));
        }
        Ok(())
    }

    fn validate_bind_address(&self, addr: NetAddr) -> Result<(), VfsError> {
        self.validate_family(addr)?;
        let allowed = match addr {
            NetAddr::V4 { addr, .. } => addr == [0, 0, 0, 0] || addr[0] == 127,
            NetAddr::V6 { addr, .. } => {
                addr == [0u8; 16] || (addr[..15] == [0u8; 15] && addr[15] == 1)
            }
        };
        if !allowed {
            return Err(err(EADDRNOTAVAIL));
        }
        Ok(())
    }

    fn tcp_bind_conflict(&self, local: NetAddr) -> bool {
        let core = self.core.borrow_mut();
        let mut binds = core.tcp_binds.clone();
        binds.retain(|w| w.strong_count() > 0);
        for weak in binds {
            let Some(rc) = weak.upgrade() else {
                continue;
            };
            let b = rc.borrow();
            if b.domain != self.domain
                || b.local.port() != local.port()
                || !addresses_overlap(b.local, local)
            {
                continue;
            }
            let compatible =
                (b.reuseaddr && self.opts.reuseaddr) || (b.reuseport && self.opts.reuseport);
            if !compatible {
                return true;
            }
        }
        false
    }

    fn udp_bind_conflict(&self, local: NetAddr) -> bool {
        let core = self.core.borrow_mut();
        let mut binds = core.udp_binds.clone();
        binds.retain(|w| w.strong_count() > 0);
        for weak in binds {
            let Some(rc) = weak.upgrade() else {
                continue;
            };
            let e = rc.borrow();
            let Some(el) = e.local else { continue };
            if !same_family(el, local) || el.port() != local.port() || !addresses_overlap(el, local)
            {
                continue;
            }
            let compatible =
                (e.reuseaddr && self.opts.reuseaddr) || (e.reuseport && self.opts.reuseport);
            if !compatible {
                return true;
            }
        }
        false
    }

    fn bind_inner(&mut self, addr: NetAddr) -> Result<(), VfsError> {
        self.validate_bind_address(addr)?;
        if self.is_listening() {
            return Err(err(EINVAL));
        }
        match &self.transport {
            Transport::Tcp(t) => {
                if t.conn.is_some() || t.bind.is_some() {
                    return Err(err(EINVAL));
                }
            }
            Transport::Udp(e) => {
                let ep = e.borrow();
                if ep.local.is_some() || ep.peer.is_some() {
                    return Err(err(EINVAL));
                }
            }
            Transport::Icmp(ep) => {
                if ep.local.is_some() || ep.peer.is_some() {
                    return Err(err(EINVAL));
                }
            }
        }
        let mut local = addr;
        if local.port() == 0 && !self.is_icmp() {
            let port = self
                .core
                .borrow_mut()
                .alloc_ephemeral(self.domain, self.is_tcp());
            local = with_port(local, port);
        }
        if self.is_tcp() {
            if self.tcp_bind_conflict(local) {
                return Err(err(EADDRINUSE));
            }
            let bind = Rc::new(RefCell::new(TcpBind::new(
                local,
                self.domain,
                self.opts.reuseaddr,
                self.opts.reuseport,
            )));
            {
                let mut b = bind.borrow_mut();
                b.sndbuf = self.opts.sndbuf;
                b.rcvbuf = self.opts.rcvbuf;
            }
            {
                let mut core = self.core.borrow_mut();
                core.tcp_binds.retain(|w| w.strong_count() > 0);
                core.tcp_binds.push(Rc::downgrade(&bind));
            }
            if let Transport::Tcp(t) = &mut self.transport {
                t.bind = Some(bind);
            }
            Ok(())
        } else if matches!(&self.transport, Transport::Icmp(_)) {
            // ICMP/raw sockets have no port namespace; binding only records
            // the local address (the ping socket may bind loopback).
            if let Transport::Icmp(ep) = &mut self.transport {
                ep.local = Some(local);
                ep.reuseaddr = self.opts.reuseaddr;
                ep.reuseport = self.opts.reuseport;
                ep.ipv6_checksum = self.opts.ipv6_checksum;
            }
            Ok(())
        } else {
            if self.udp_bind_conflict(local) {
                return Err(err(EADDRINUSE));
            }
            let ep = match &self.transport {
                Transport::Udp(e) => Rc::clone(e),
                Transport::Tcp(_) | Transport::Icmp(_) => return Err(err(EOPNOTSUPP)),
            };
            {
                let mut e = ep.borrow_mut();
                e.local = Some(local);
                e.rcv_cap = self.opts.rcvbuf.max(1);
                e.reuseaddr = self.opts.reuseaddr;
                e.reuseport = self.opts.reuseport;
            }
            let mut core = self.core.borrow_mut();
            core.udp_binds.retain(|w| w.strong_count() > 0);
            core.udp_binds.push(Rc::downgrade(&ep));
            Ok(())
        }
    }

    fn ensure_udp_bound(&mut self) -> Result<NetAddr, VfsError> {
        let ep = match &self.transport {
            Transport::Udp(e) => Rc::clone(e),
            Transport::Tcp(_) | Transport::Icmp(_) => return Err(err(EOPNOTSUPP)),
        };
        let existing = ep.borrow().local;
        if let Some(local) = existing {
            return Ok(local);
        }
        let port = self.core.borrow_mut().alloc_ephemeral(self.domain, false);
        let local = with_port(loopback(self.domain), port);
        if self.udp_bind_conflict(local) {
            return Err(err(EADDRINUSE));
        }
        {
            let mut e = ep.borrow_mut();
            e.local = Some(local);
            e.rcv_cap = self.opts.rcvbuf.max(1);
        }
        let mut core = self.core.borrow_mut();
        core.udp_binds.retain(|w| w.strong_count() > 0);
        core.udp_binds.push(Rc::downgrade(&ep));
        Ok(local)
    }

    fn connect_inner(&mut self, addr: NetAddr) -> Result<(), VfsError> {
        self.validate_family(addr)?;
        if self.is_icmp() {
            if !addr.is_loopback() {
                return Err(err(ENETUNREACH));
            }
            if let Transport::Icmp(ep) = &mut self.transport {
                if ep.closed {
                    return Err(err(EBADF));
                }
                ep.peer = Some(addr);
            }
            return Ok(());
        }
        if addr.port() == 0 {
            return Err(err(ECONNREFUSED));
        }
        if !addr.is_loopback() {
            return Err(err(ENETUNREACH));
        }
        if self.is_tcp() {
            self.connect_tcp(addr)
        } else {
            let _ = self.ensure_udp_bound()?;
            let ep = match &self.transport {
                Transport::Udp(e) => Rc::clone(e),
                Transport::Tcp(_) | Transport::Icmp(_) => return Err(err(EOPNOTSUPP)),
            };
            ep.borrow_mut().peer = Some(addr);
            Ok(())
        }
    }

    fn connect_tcp(&mut self, addr: NetAddr) -> Result<(), VfsError> {
        let bound = match &self.transport {
            Transport::Tcp(t) => {
                if t.closed {
                    return Err(err(EBADF));
                }
                if t.conn.is_some() {
                    return Err(err(EISCONN));
                }
                if t.bind.as_ref().is_some_and(|b| b.borrow().listening) {
                    return Err(err(EOPNOTSUPP));
                }
                t.bind.as_ref().map(|b| b.borrow().local)
            }
            Transport::Udp(_) | Transport::Icmp(_) => return Err(err(EOPNOTSUPP)),
        };
        let client_local = match bound {
            Some(l) => {
                let ip_is_unspecified = l.is_unspecified();
                let mut local = l;
                if ip_is_unspecified {
                    local = with_port(loopback(self.domain), l.port());
                }
                local
            }
            None => {
                let port = self.core.borrow_mut().alloc_ephemeral(self.domain, true);
                with_port(loopback(self.domain), port)
            }
        };
        let listener = {
            let core = self.core.borrow_mut();
            let mut chosen = None;
            for weak in &core.tcp_binds {
                let Some(rc) = weak.upgrade() else {
                    continue;
                };
                let b = rc.borrow();
                if !b.listening || !same_family(b.local, addr) || b.local.port() != addr.port() {
                    continue;
                }
                if !b.local.is_unspecified() && !same_ip(b.local, addr) {
                    continue;
                }
                if b.pending.len() >= b.backlog.max(1) {
                    continue;
                }
                chosen = Some(Rc::clone(&rc));
                break;
            }
            chosen
        };
        let Some(listener) = listener else {
            return Err(err(ECONNREFUSED));
        };
        let (server_rcv, server_snd) = {
            let b = listener.borrow();
            (b.rcvbuf, b.sndbuf)
        };
        let conn = Rc::new(RefCell::new(TcpConn::new(
            client_local,
            addr,
            self.opts.rcvbuf,
            self.opts.sndbuf,
            server_rcv,
            server_snd,
        )));
        listener.borrow_mut().pending.push_back(Rc::clone(&conn));
        if let Transport::Tcp(t) = &mut self.transport {
            t.bind = None;
            t.conn = Some((conn, 0));
        }
        Ok(())
    }

    fn listen_inner(&mut self, backlog: i32) -> Result<(), VfsError> {
        if !self.is_tcp() {
            return Err(err(EOPNOTSUPP));
        }
        let needs_bind = match &self.transport {
            Transport::Tcp(t) => {
                if t.closed {
                    return Err(err(EBADF));
                }
                if t.conn.is_some() {
                    return Err(err(EINVAL));
                }
                t.bind.is_none()
            }
            Transport::Udp(_) | Transport::Icmp(_) => return Err(err(EOPNOTSUPP)),
        };
        if needs_bind {
            let local = with_port(unspecified(self.domain), 0);
            self.bind_inner(local)?;
        }
        let bind = match &self.transport {
            Transport::Tcp(t) => t.bind.clone(),
            Transport::Udp(_) | Transport::Icmp(_) => return Err(err(EOPNOTSUPP)),
        };
        let Some(bind) = bind else {
            return Err(err(EINVAL));
        };
        let cap = if backlog <= 0 {
            SOMAXCONN
        } else {
            (backlog as usize).min(SOMAXCONN)
        };
        let mut b = bind.borrow_mut();
        b.backlog = cap.max(1);
        b.listening = true;
        Ok(())
    }

    fn accept_inner(&mut self) -> Result<(Rc<RefCell<dyn NetSocketOps>>, NetAddr), VfsError> {
        if !self.is_tcp() {
            return Err(err(EOPNOTSUPP));
        }
        let bind = match &self.transport {
            Transport::Tcp(t) => t.bind.clone(),
            Transport::Udp(_) | Transport::Icmp(_) => return Err(err(EOPNOTSUPP)),
        };
        let Some(bind) = bind else {
            return Err(err(EINVAL));
        };
        let (pending, rcvbuf, sndbuf) = {
            let mut b = bind.borrow_mut();
            if !b.listening {
                return Err(err(EINVAL));
            }
            (b.pending.pop_front(), b.rcvbuf, b.sndbuf)
        };
        let Some(conn) = pending else {
            return Err(err(EAGAIN));
        };
        let peer = conn.borrow().peer[1];
        let opts = SocketOptions {
            rcvbuf,
            sndbuf,
            ..Default::default()
        };
        let sock = NetSocket {
            core: Rc::clone(&self.core),
            domain: self.domain,
            sock_type: SOCK_STREAM,
            proto: self.proto,
            opts,
            transport: Transport::Tcp(TcpState {
                bind: None,
                conn: Some((conn, 1)),
                closed: false,
            }),
        };
        let ops: Rc<RefCell<dyn NetSocketOps>> = Rc::new(RefCell::new(sock));
        Ok((ops, peer))
    }

    fn connected_tcp(&self) -> Result<(Rc<RefCell<TcpConn>>, usize), VfsError> {
        match &self.transport {
            Transport::Tcp(t) => t
                .conn
                .as_ref()
                .map(|(c, s)| (Rc::clone(c), *s))
                .ok_or_else(|| err(ENOTCONN)),
            Transport::Udp(_) | Transport::Icmp(_) => Err(err(ENOTCONN)),
        }
    }

    fn sendto_inner(
        &mut self,
        data: &[u8],
        flags: i32,
        dest: Option<NetAddr>,
    ) -> Result<usize, VfsError> {
        if self.is_tcp() {
            if dest.is_some() {
                return Err(err(EISCONN));
            }
            let (conn, side) = self.connected_tcp()?;
            let mut c = conn.borrow_mut();
            let n = c.write(side, data)?;
            let _ = flags;
            Ok(n)
        } else if self.is_icmp() {
            let ttl = self.opts.ip_ttl;
            let tos = self.opts.ip_tos;
            let hdr = self.opts.ip_hdr_incl;
            match &mut self.transport {
                Transport::Icmp(ep) => ep.send(data, dest, ttl, tos, hdr),
                _ => Err(err(EOPNOTSUPP)),
            }
        } else {
            let ep = match &self.transport {
                Transport::Udp(e) => Rc::clone(e),
                Transport::Tcp(_) | Transport::Icmp(_) => return Err(err(EOPNOTSUPP)),
            };
            {
                let e = ep.borrow();
                if e.shutdown_wr || e.closed {
                    return Err(err(EPIPE));
                }
            }
            let target = match dest {
                Some(d) => d,
                None => ep.borrow().peer.ok_or_else(|| err(EDESTADDRREQ))?,
            };
            self.validate_family(target)?;
            if target.port() == 0 {
                return Err(err(EINVAL));
            }
            if !target.is_loopback() {
                return Err(err(ENETUNREACH));
            }
            if data.len() > DEFAULT_UDP_RCVBUF {
                return Err(err(EMSGSIZE));
            }
            let bound = self.ensure_udp_bound()?;
            let source = if bound.is_unspecified() {
                with_port(loopback(self.domain), bound.port())
            } else {
                bound
            };
            let target_ep = {
                let core = self.core.borrow();
                let mut exact = None;
                let mut wildcard = None;
                for weak in &core.udp_binds {
                    let Some(rc) = weak.upgrade() else {
                        continue;
                    };
                    if Rc::ptr_eq(&rc, &ep) {
                        // Sending to self is allowed; matching below uses address.
                    }
                    let e = rc.borrow();
                    let Some(local) = e.local else { continue };
                    if !same_family(local, target) || local.port() != target.port() {
                        continue;
                    }
                    if same_ip(local, target) {
                        exact = Some(Rc::clone(&rc));
                        break;
                    }
                    if local.is_unspecified() && wildcard.is_none() {
                        wildcard = Some(Rc::clone(&rc));
                    }
                }
                exact.or(wildcard)
            };
            let Some(target_ep) = target_ep else {
                if ep.borrow().peer.is_some() && dest.is_none() {
                    ep.borrow_mut().pending_error = ECONNREFUSED as i32;
                }
                return Ok(data.len());
            };
            if Rc::ptr_eq(&target_ep, &ep) {
                // Self-send: enqueue directly; avoid two mutable borrows.
                let mut e = ep.borrow_mut();
                if e.shutdown_rd || e.closed {
                    return Ok(data.len());
                }
                e.enqueue(data, Some(source))?;
                return Ok(data.len());
            }
            let result = target_ep.borrow_mut().enqueue(data, Some(source));
            match result {
                Ok(()) => {
                    let _ = flags;
                    Ok(data.len())
                }
                Err(e) if e.errno() == EPIPE || e.errno() == ECONNREFUSED => {
                    if ep.borrow().peer.is_some() && dest.is_none() {
                        ep.borrow_mut().pending_error = ECONNREFUSED as i32;
                    }
                    Ok(data.len())
                }
                Err(e) => Err(e),
            }
        }
    }

    fn recvfrom_inner(
        &mut self,
        buf: &mut [u8],
        flags: i32,
    ) -> Result<(usize, Option<NetAddr>), VfsError> {
        if self.is_tcp() {
            let (conn, side) = self.connected_tcp()?;
            let mut c = conn.borrow_mut();
            c.read(side, buf, flags)
        } else if self.is_icmp() {
            match &mut self.transport {
                Transport::Icmp(ep) => ep.recv(buf, flags),
                _ => Err(err(EOPNOTSUPP)),
            }
        } else {
            let ep = match &self.transport {
                Transport::Udp(e) => Rc::clone(e),
                Transport::Tcp(_) | Transport::Icmp(_) => return Err(err(EOPNOTSUPP)),
            };
            let mut e = ep.borrow_mut();
            if e.closed {
                return Err(err(EBADF));
            }
            e.recv(buf, flags)
        }
    }

    fn write_inner(&mut self, data: &[u8]) -> Result<usize, VfsError> {
        if self.is_tcp() {
            let (conn, side) = self.connected_tcp()?;
            let mut c = conn.borrow_mut();
            c.write(side, data)
        } else {
            self.sendto_inner(data, 0, None)
        }
    }

    fn shutdown_inner(&mut self, how: i32) -> Result<(), VfsError> {
        if !(0..=2).contains(&how) {
            return Err(err(EINVAL));
        }
        if self.is_tcp() {
            let (conn, side) = self.connected_tcp()?;
            let mut c = conn.borrow_mut();
            c.shutdown(side, how)
        } else if self.is_icmp() {
            match &mut self.transport {
                Transport::Icmp(ep) => ep.shutdown(how),
                _ => Err(err(EOPNOTSUPP)),
            }
        } else {
            let ep = match &self.transport {
                Transport::Udp(e) => Rc::clone(e),
                Transport::Tcp(_) | Transport::Icmp(_) => return Err(err(EOPNOTSUPP)),
            };
            let mut e = ep.borrow_mut();
            if e.local.is_none() && e.peer.is_none() {
                return Err(err(ENOTCONN));
            }
            if how == SHUT_RD || how == SHUT_RDWR {
                e.shutdown_rd = true;
            }
            if how == SHUT_WR || how == SHUT_RDWR {
                e.shutdown_wr = true;
                e.peer = None;
            }
            Ok(())
        }
    }

    fn close_inner(&mut self) {
        match &mut self.transport {
            Transport::Tcp(t) => {
                if t.closed {
                    return;
                }
                t.closed = true;
                if let Some((conn, side)) = &t.conn {
                    let rst = (self.opts.linger_on && self.opts.linger_secs == 0)
                        || conn.borrow().has_unread(*side);
                    conn.borrow_mut().close_side(*side, rst);
                }
                if let Some(bind) = t.bind.take() {
                    let mut b = bind.borrow_mut();
                    b.listening = false;
                    for pending in b.pending.drain(..) {
                        pending.borrow_mut().reset_side(0);
                    }
                }
            }
            Transport::Udp(ep) => {
                let mut e = ep.borrow_mut();
                e.closed = true;
            }
            Transport::Icmp(ep) => {
                ep.close();
            }
        }
    }

    fn pending_socket_error(&mut self, clear: bool) -> i32 {
        match &mut self.transport {
            Transport::Tcp(t) => {
                let Some((conn, side)) = &t.conn else {
                    return 0;
                };
                let mut c = conn.borrow_mut();
                let e = c.pending_error[*side];
                if clear {
                    c.pending_error[*side] = 0;
                }
                e
            }
            Transport::Udp(ep) => {
                let mut e = ep.borrow_mut();
                let err = e.pending_error;
                if clear {
                    e.pending_error = 0;
                }
                err
            }
            Transport::Icmp(ep) => ep.pending_socket_error(clear),
        }
    }

    fn setsockopt_inner(&mut self, level: i32, name: i32, value: &[u8]) -> Result<(), VfsError> {
        match level {
            SOL_SOCKET => match name {
                SO_REUSEADDR => {
                    self.opts.reuseaddr = int_arg(value)? != 0;
                    match &mut self.transport {
                        Transport::Tcp(t) => {
                            if let Some(b) = &t.bind {
                                b.borrow_mut().reuseaddr = self.opts.reuseaddr;
                            }
                        }
                        Transport::Udp(ep) => {
                            ep.borrow_mut().reuseaddr = self.opts.reuseaddr;
                        }
                        Transport::Icmp(ep) => {
                            ep.reuseaddr = self.opts.reuseaddr;
                        }
                    }
                    Ok(())
                }
                SO_REUSEPORT => {
                    self.opts.reuseport = int_arg(value)? != 0;
                    match &mut self.transport {
                        Transport::Tcp(t) => {
                            if let Some(b) = &t.bind {
                                b.borrow_mut().reuseport = self.opts.reuseport;
                            }
                        }
                        Transport::Udp(ep) => {
                            ep.borrow_mut().reuseport = self.opts.reuseport;
                        }
                        Transport::Icmp(ep) => {
                            ep.reuseport = self.opts.reuseport;
                        }
                    }
                    Ok(())
                }
                SO_KEEPALIVE => {
                    self.opts.keepalive = int_arg(value)? != 0;
                    Ok(())
                }
                SO_BROADCAST => {
                    self.opts.broadcast = int_arg(value)? != 0;
                    Ok(())
                }
                SO_OOBINLINE => {
                    self.opts.oobinline = int_arg(value)? != 0;
                    Ok(())
                }
                SO_NOSIGPIPE => {
                    self.opts.nosigpipe = int_arg(value)? != 0;
                    Ok(())
                }
                SO_DONTROUTE => {
                    self.opts.dontroute = int_arg(value)? != 0;
                    Ok(())
                }
                SO_DEBUG => {
                    self.opts.debug = int_arg(value)? != 0;
                    Ok(())
                }
                SO_USELOOPBACK => {
                    self.opts.useloopback = int_arg(value)? != 0;
                    Ok(())
                }
                SO_SNDBUF => {
                    let v = int_arg(value)?;
                    if v < 0 {
                        return Err(err(EINVAL));
                    }
                    self.opts.sndbuf = (v as usize).max(1);
                    match &mut self.transport {
                        Transport::Tcp(t) => {
                            if let Some(b) = &t.bind {
                                b.borrow_mut().sndbuf = self.opts.sndbuf;
                            }
                            if let Some((conn, side)) = &t.conn {
                                conn.borrow_mut().snd_cap[*side] = self.opts.sndbuf;
                            }
                        }
                        Transport::Udp(_) => {}
                        Transport::Icmp(_) => {}
                    }
                    Ok(())
                }
                SO_RCVBUF => {
                    let v = int_arg(value)?;
                    if v < 0 {
                        return Err(err(EINVAL));
                    }
                    self.opts.rcvbuf = (v as usize).max(1);
                    match &mut self.transport {
                        Transport::Tcp(t) => {
                            if let Some(b) = &t.bind {
                                b.borrow_mut().rcvbuf = self.opts.rcvbuf;
                            }
                            if let Some((conn, side)) = &t.conn {
                                conn.borrow_mut().rcv_cap[*side] = self.opts.rcvbuf;
                            }
                        }
                        Transport::Udp(ep) => {
                            ep.borrow_mut().rcv_cap = self.opts.rcvbuf;
                        }
                        Transport::Icmp(ep) => {
                            ep.set_rcvbuf(self.opts.rcvbuf);
                        }
                    }
                    Ok(())
                }
                SO_LINGER | SO_LINGER_SEC => {
                    if value.len() < 8 {
                        return Err(err(EINVAL));
                    }
                    let onoff = i32::from_le_bytes([value[0], value[1], value[2], value[3]]);
                    let linger = i32::from_le_bytes([value[4], value[5], value[6], value[7]]);
                    self.opts.linger_on = onoff != 0;
                    self.opts.linger_secs = linger.max(0);
                    Ok(())
                }
                SO_RCVTIMEO => {
                    self.opts.rcv_timeo = parse_timeval(value)?;
                    Ok(())
                }
                SO_SNDTIMEO => {
                    self.opts.snd_timeo = parse_timeval(value)?;
                    Ok(())
                }
                SO_TIMESTAMP => {
                    self.opts.so_timestamp = int_arg(value)? != 0;
                    Ok(())
                }
                SO_TIMESTAMP_MONOTONIC => {
                    self.opts.so_timestamp_monotonic = int_arg(value)? != 0;
                    Ok(())
                }
                SO_DONTTRUNC => {
                    self.opts.so_donttrunc = int_arg(value)? != 0;
                    Ok(())
                }
                SO_WANTMORE => {
                    self.opts.so_wantmore = int_arg(value)? != 0;
                    Ok(())
                }
                SO_WANTOOBFLAG => {
                    self.opts.so_wantoobflag = int_arg(value)? != 0;
                    Ok(())
                }
                SO_SNDLOWAT | SO_RCVLOWAT => {
                    let v = int_arg(value)?;
                    if v < 0 {
                        return Err(err(EINVAL));
                    }
                    if name == SO_SNDLOWAT {
                        self.opts.so_sndlowat = v;
                    } else {
                        self.opts.so_rcvlowat = v;
                    }
                    Ok(())
                }
                SO_RANDOMPORT | SO_NP_EXTENSIONS => {
                    let _ = int_arg(value)?;
                    Ok(())
                }
                SO_NET_SERVICE_TYPE => {
                    self.opts.so_net_service_type = int_arg(value)?;
                    Ok(())
                }
                SO_BINDTODEVICE => {
                    let end = value.iter().position(|&b| b == 0).unwrap_or(value.len());
                    let name = std::str::from_utf8(&value[..end]).map_err(|_| err(EINVAL))?;
                    if name.is_empty() {
                        self.opts.so_bindtodevice = None;
                        Ok(())
                    } else if name == "lo0" || name == "en0" {
                        self.opts.so_bindtodevice = Some(name.to_string());
                        Ok(())
                    } else {
                        Err(err(ENODEV))
                    }
                }
                SO_LABEL | SO_PEERLABEL => Ok(()),
                _ => Err(err(ENOPROTOOPT)),
            },
            IPPROTO_IP => match name {
                IP_TTL => {
                    let v = int_arg(value)?;
                    if v < 0 {
                        return Err(err(EINVAL));
                    }
                    self.opts.ip_ttl = v;
                    Ok(())
                }
                IP_TOS => {
                    self.opts.ip_tos = int_arg(value)?;
                    Ok(())
                }
                IP_RECVTOS => {
                    self.opts.ip_recvtos = int_arg(value)? != 0;
                    Ok(())
                }
                IP_RECVTTL => {
                    self.opts.ip_recvttl = int_arg(value)? != 0;
                    Ok(())
                }
                IP_RECVDSTADDR => {
                    self.opts.ip_recvdstaddr = int_arg(value)? != 0;
                    Ok(())
                }
                IP_RECVIF => {
                    self.opts.ip_recvif = int_arg(value)? != 0;
                    Ok(())
                }
                IP_MULTICAST_TTL => {
                    self.opts.ip_multicast_ttl = int_arg(value)?;
                    Ok(())
                }
                IP_MULTICAST_LOOP => {
                    self.opts.ip_multicast_loop = int_arg(value)? != 0;
                    Ok(())
                }
                IP_HDRINCL => {
                    self.opts.ip_hdr_incl = int_arg(value)? != 0;
                    Ok(())
                }
                IP_OPTIONS => {
                    if value.len() > 40 {
                        return Err(err(EINVAL));
                    }
                    Ok(())
                }
                IP_ADD_MEMBERSHIP | IP_DROP_MEMBERSHIP | IP_RECVOPTS | IP_RECVRETOPTS => {
                    let _ = int_arg(value)?;
                    Ok(())
                }
                _ => Err(err(ENOPROTOOPT)),
            },
            IPPROTO_TCP => {
                if !self.is_tcp() {
                    return Err(err(ENOPROTOOPT));
                }
                match name {
                    TCP_NODELAY => {
                        self.opts.tcp_nodelay = int_arg(value)? != 0;
                        Ok(())
                    }
                    TCP_MAXSEG => {
                        let v = int_arg(value)?;
                        if v < 0 {
                            return Err(err(EINVAL));
                        }
                        self.opts.tcp_maxseg = v;
                        Ok(())
                    }
                    TCP_NOPUSH => {
                        self.opts.tcp_nopush = int_arg(value)? != 0;
                        Ok(())
                    }
                    TCP_NOOPT => {
                        self.opts.tcp_noopt = int_arg(value)? != 0;
                        Ok(())
                    }
                    TCP_KEEPALIVE => {
                        self.opts.tcp_keepidle = int_arg(value)?;
                        Ok(())
                    }
                    TCP_KEEPINTVL => {
                        self.opts.tcp_keepintvl = int_arg(value)?;
                        Ok(())
                    }
                    TCP_KEEPCNT => {
                        self.opts.tcp_keepcnt = int_arg(value)?;
                        Ok(())
                    }
                    TCP_CONNECTIONTIMEOUT => {
                        self.opts.tcp_connection_timeout = int_arg(value)?;
                        Ok(())
                    }
                    TCP_RXT_CONNDROPTIME => {
                        self.opts.tcp_rxt_conndroptime = int_arg(value)?;
                        Ok(())
                    }
                    TCP_RXT_FINDROP => {
                        self.opts.tcp_rxt_findrop = int_arg(value)?;
                        Ok(())
                    }
                    TCP_SENDMOREACKS => {
                        self.opts.tcp_sendmoreacks = int_arg(value)?;
                        Ok(())
                    }
                    TCP_ENABLE_ECN => {
                        self.opts.tcp_enable_ecn = int_arg(value)?;
                        Ok(())
                    }
                    TCP_FASTOPEN => {
                        self.opts.tcp_fastopen = int_arg(value)?;
                        Ok(())
                    }
                    TCP_NOTSENT_LOWAT => {
                        self.opts.tcp_notsent_lowat = int_arg(value)?;
                        Ok(())
                    }
                    _ => Err(err(ENOPROTOOPT)),
                }
            }
            IPPROTO_IPV6 => match name {
                IPV6_V6ONLY => {
                    self.opts.ipv6_v6only = int_arg(value)? != 0;
                    Ok(())
                }
                IPV6_UNICAST_HOPS => {
                    self.opts.ipv6_unicast_hops = int_arg(value)?;
                    Ok(())
                }
                IPV6_TCLASS => {
                    self.opts.ipv6_tclass = int_arg(value)?;
                    Ok(())
                }
                IPV6_MULTICAST_HOPS => {
                    self.opts.ipv6_multicast_hops = int_arg(value)?;
                    Ok(())
                }
                IPV6_MULTICAST_LOOP => {
                    self.opts.ipv6_multicast_loop = int_arg(value)? != 0;
                    Ok(())
                }
                IPV6_RECVHOPLIMIT => {
                    self.opts.ipv6_recvhoplimit = int_arg(value)? != 0;
                    Ok(())
                }
                IPV6_RECVPKTINFO => {
                    self.opts.ipv6_recvpktinfo = int_arg(value)? != 0;
                    Ok(())
                }
                IPV6_RECVTCLASS => {
                    self.opts.ipv6_recvtclass = int_arg(value)? != 0;
                    Ok(())
                }
                IPV6_PORTRANGE => {
                    self.opts.ipv6_portrange = int_arg(value)?;
                    Ok(())
                }
                IPV6_CHECKSUM => {
                    let v = int_arg(value)?;
                    if v < 0 && v != -1 {
                        return Err(err(EINVAL));
                    }
                    self.opts.ipv6_checksum = v;
                    if let Transport::Icmp(ep) = &mut self.transport {
                        ep.ipv6_checksum = v;
                    }
                    Ok(())
                }
                ICMP6_FILTER => match &mut self.transport {
                    Transport::Icmp(ep) => ep.set_filter(value),
                    _ => Err(err(ENOPROTOOPT)),
                },
                IPV6_MULTICAST_IF | IPV6_JOIN_GROUP | IPV6_LEAVE_GROUP => {
                    Err(err(ENOPROTOOPT))
                }
                _ => Err(err(ENOPROTOOPT)),
            },
            IPPROTO_ICMP | IPPROTO_ICMPV6 => match name {
                ICMP6_FILTER => match &mut self.transport {
                    Transport::Icmp(ep) => ep.set_filter(value),
                    _ => Err(err(ENOPROTOOPT)),
                },
                _ => Err(err(ENOPROTOOPT)),
            },
            _ => Err(err(ENOPROTOOPT)),
        }
    }

    fn getsockopt_inner(
        &mut self,
        level: i32,
        name: i32,
        valsize: usize,
    ) -> Result<Vec<u8>, VfsError> {
        match level {
            SOL_SOCKET => match name {
                SO_TYPE => int_opt(self.sock_type, valsize),
                SO_ERROR => {
                    let e = self.pending_socket_error(true);
                    int_opt(e, valsize)
                }
                SO_ACCEPTCONN => int_opt(i32::from(self.is_listening()), valsize),
                SO_REUSEADDR => int_opt(i32::from(self.opts.reuseaddr), valsize),
                SO_REUSEPORT => int_opt(i32::from(self.opts.reuseport), valsize),
                SO_KEEPALIVE => int_opt(i32::from(self.opts.keepalive), valsize),
                SO_BROADCAST => int_opt(i32::from(self.opts.broadcast), valsize),
                SO_OOBINLINE => int_opt(i32::from(self.opts.oobinline), valsize),
                SO_NOSIGPIPE => int_opt(i32::from(self.opts.nosigpipe), valsize),
                SO_DONTROUTE => int_opt(i32::from(self.opts.dontroute), valsize),
                SO_DEBUG => int_opt(i32::from(self.opts.debug), valsize),
                SO_USELOOPBACK => int_opt(i32::from(self.opts.useloopback), valsize),
                SO_SNDBUF => int_opt(self.opts.sndbuf.min(i32::MAX as usize) as i32, valsize),
                SO_RCVBUF => int_opt(self.opts.rcvbuf.min(i32::MAX as usize) as i32, valsize),
                SO_SNDTIMEO => encode_timeval(self.opts.snd_timeo, valsize),
                SO_RCVTIMEO => encode_timeval(self.opts.rcv_timeo, valsize),
                SO_LINGER | SO_LINGER_SEC => {
                    if valsize < 8 {
                        return Err(err(EINVAL));
                    }
                    let mut out = vec![0u8; 8];
                    out[0..4].copy_from_slice(&i32::from(self.opts.linger_on).to_le_bytes());
                    out[4..8].copy_from_slice(&self.opts.linger_secs.to_le_bytes());
                    Ok(out)
                }
                SO_NREAD => {
                    let n = self.fionread().min(i32::MAX as usize) as i32;
                    int_opt(n, valsize)
                }
                SO_NWRITE => int_opt(0, valsize),
                SO_TIMESTAMP => int_opt(i32::from(self.opts.so_timestamp), valsize),
                SO_TIMESTAMP_MONOTONIC => {
                    int_opt(i32::from(self.opts.so_timestamp_monotonic), valsize)
                }
                SO_DONTTRUNC => int_opt(i32::from(self.opts.so_donttrunc), valsize),
                SO_WANTMORE => int_opt(i32::from(self.opts.so_wantmore), valsize),
                SO_WANTOOBFLAG => int_opt(i32::from(self.opts.so_wantoobflag), valsize),
                SO_SNDLOWAT => int_opt(self.opts.so_sndlowat, valsize),
                SO_RCVLOWAT => int_opt(self.opts.so_rcvlowat, valsize),
                SO_NUMRCVPKT => {
                    let n = self.recv_queue_len().min(i32::MAX as usize) as i32;
                    int_opt(n, valsize)
                }
                SO_NET_SERVICE_TYPE => int_opt(self.opts.so_net_service_type, valsize),
                SO_NETSVC_MARKING_LEVEL => int_opt(0, valsize),
                SO_BINDTODEVICE => {
                    let mut out = self
                        .opts
                        .so_bindtodevice
                        .clone()
                        .unwrap_or_default()
                        .into_bytes();
                    out.push(0);
                    Ok(out)
                }
                _ => Err(err(ENOPROTOOPT)),
            },
            IPPROTO_IP => match name {
                IP_TTL => int_opt(self.opts.ip_ttl, valsize),
                IP_TOS => int_opt(self.opts.ip_tos, valsize),
                IP_RECVTOS => int_opt(i32::from(self.opts.ip_recvtos), valsize),
                IP_RECVTTL => int_opt(i32::from(self.opts.ip_recvttl), valsize),
                IP_RECVDSTADDR => int_opt(i32::from(self.opts.ip_recvdstaddr), valsize),
                IP_RECVIF => int_opt(i32::from(self.opts.ip_recvif), valsize),
                IP_MULTICAST_TTL => int_opt(self.opts.ip_multicast_ttl, valsize),
                IP_MULTICAST_LOOP => int_opt(i32::from(self.opts.ip_multicast_loop), valsize),
                IP_HDRINCL => int_opt(i32::from(self.opts.ip_hdr_incl), valsize),
                IP_RECVOPTS | IP_RECVRETOPTS => int_opt(0, valsize),
                IP_OPTIONS => Ok(Vec::new()),
                _ => Err(err(ENOPROTOOPT)),
            },
            IPPROTO_TCP => {
                if !self.is_tcp() {
                    return Err(err(ENOPROTOOPT));
                }
                match name {
                    TCP_NODELAY => int_opt(i32::from(self.opts.tcp_nodelay), valsize),
                    TCP_MAXSEG => int_opt(self.opts.tcp_maxseg, valsize),
                    TCP_NOPUSH => int_opt(i32::from(self.opts.tcp_nopush), valsize),
                    TCP_NOOPT => int_opt(i32::from(self.opts.tcp_noopt), valsize),
                    TCP_KEEPALIVE => int_opt(self.opts.tcp_keepidle, valsize),
                    TCP_KEEPINTVL => int_opt(self.opts.tcp_keepintvl, valsize),
                    TCP_KEEPCNT => int_opt(self.opts.tcp_keepcnt, valsize),
                    TCP_CONNECTIONTIMEOUT => int_opt(self.opts.tcp_connection_timeout, valsize),
                    TCP_RXT_CONNDROPTIME => int_opt(self.opts.tcp_rxt_conndroptime, valsize),
                    TCP_RXT_FINDROP => int_opt(self.opts.tcp_rxt_findrop, valsize),
                    TCP_SENDMOREACKS => int_opt(self.opts.tcp_sendmoreacks, valsize),
                    TCP_ENABLE_ECN => int_opt(self.opts.tcp_enable_ecn, valsize),
                    TCP_FASTOPEN => int_opt(self.opts.tcp_fastopen, valsize),
                    TCP_NOTSENT_LOWAT => int_opt(self.opts.tcp_notsent_lowat, valsize),
                    TCP_CONNECTION_INFO => self.tcp_connection_info(valsize),
                    _ => Err(err(ENOPROTOOPT)),
                }
            }
            IPPROTO_IPV6 => match name {
                IPV6_V6ONLY => int_opt(i32::from(self.opts.ipv6_v6only), valsize),
                IPV6_UNICAST_HOPS => int_opt(self.opts.ipv6_unicast_hops, valsize),
                IPV6_TCLASS => int_opt(self.opts.ipv6_tclass, valsize),
                IPV6_MULTICAST_HOPS => int_opt(self.opts.ipv6_multicast_hops, valsize),
                IPV6_MULTICAST_LOOP => int_opt(i32::from(self.opts.ipv6_multicast_loop), valsize),
                IPV6_RECVHOPLIMIT => int_opt(i32::from(self.opts.ipv6_recvhoplimit), valsize),
                IPV6_RECVPKTINFO => int_opt(i32::from(self.opts.ipv6_recvpktinfo), valsize),
                IPV6_RECVTCLASS => int_opt(i32::from(self.opts.ipv6_recvtclass), valsize),
                IPV6_PORTRANGE => int_opt(self.opts.ipv6_portrange, valsize),
                IPV6_CHECKSUM => int_opt(self.opts.ipv6_checksum, valsize),
                ICMP6_FILTER => match &self.transport {
                    Transport::Icmp(ep) => Ok(ep.filter_bytes()),
                    _ => Err(err(ENOPROTOOPT)),
                },
                IPV6_MULTICAST_IF => int_opt(0, valsize),
                _ => Err(err(ENOPROTOOPT)),
            },
            IPPROTO_ICMP | IPPROTO_ICMPV6 => match name {
                ICMP6_FILTER => match &self.transport {
                    Transport::Icmp(ep) => Ok(ep.filter_bytes()),
                    _ => Err(err(ENOPROTOOPT)),
                },
                _ => Err(err(ENOPROTOOPT)),
            },
            _ => Err(err(ENOPROTOOPT)),
        }
    }

    fn tcp_connection_info(&self, valsize: usize) -> Result<Vec<u8>, VfsError> {
        const SIZE: usize = 112;
        if valsize < SIZE {
            return Err(err(EINVAL));
        }
        let mut out = vec![0u8; SIZE];
        if let Transport::Tcp(t) = &self.transport
            && let Some((conn, side)) = &t.conn
        {
            let c = conn.borrow();
            out[0] = c.state_code(*side);
            let maxseg = self.opts.tcp_maxseg.max(1) as u32;
            out[16..20].copy_from_slice(&maxseg.to_le_bytes()); // tcpi_maxseg
            let space = c.space(*side).min(u32::MAX as usize) as u32;
            out[24..28].copy_from_slice(&space.to_le_bytes()); // snd_cwnd
            out[28..32].copy_from_slice(&space.to_le_bytes()); // snd_wnd
            let sbbytes = c.bytes[*side ^ 1].min(u32::MAX as usize) as u32;
            out[32..36].copy_from_slice(&sbbytes.to_le_bytes()); // snd_sbbytes
            let rcv_wnd = c.rcv_cap[*side].min(u32::MAX as usize) as u32;
            out[36..40].copy_from_slice(&rcv_wnd.to_le_bytes()); // rcv_wnd
            out[56..64].copy_from_slice(&c.tx_packets[*side].to_le_bytes());
            out[64..72].copy_from_slice(&c.tx_bytes[*side].to_le_bytes());
            out[72..80].copy_from_slice(&c.tx_bytes[*side].to_le_bytes());
            out[80..88].copy_from_slice(&c.rx_packets[*side].to_le_bytes());
            out[88..96].copy_from_slice(&c.rx_bytes[*side].to_le_bytes());
        }
        Ok(out)
    }
}

fn parse_timeval(value: &[u8]) -> Result<(i64, i32), VfsError> {
    if value.len() < 16 {
        return Err(err(EINVAL));
    }
    let sec = i64::from_le_bytes(value[0..8].try_into().unwrap());
    let usec = i32::from_le_bytes(value[8..12].try_into().unwrap());
    if sec < 0 || !(0..1_000_000).contains(&usec) {
        return Err(err(EINVAL));
    }
    Ok((sec, usec))
}

fn encode_timeval(tv: (i64, i32), valsize: usize) -> Result<Vec<u8>, VfsError> {
    if valsize < 16 {
        return Err(err(EINVAL));
    }
    let mut out = vec![0u8; 16];
    out[0..8].copy_from_slice(&tv.0.to_le_bytes());
    out[8..12].copy_from_slice(&tv.1.to_le_bytes());
    Ok(out)
}

impl NetSocketOps for NetSocket {
    fn domain(&self) -> i32 {
        self.domain
    }

    fn socket_type(&self) -> i32 {
        self.sock_type
    }

    fn poll(&self) -> NetPoll {
        if self.is_tcp() {
            match &self.transport {
                Transport::Tcp(t) => {
                    if let Some((conn, side)) = &t.conn {
                        conn.borrow().poll(*side)
                    } else if let Some(bind) = &t.bind {
                        let b = bind.borrow();
                        if b.listening {
                            NetPoll {
                                readable: !b.pending.is_empty(),
                                writable: false,
                                hup: false,
                                err: false,
                                read_bytes: b.pending.len(),
                                write_bytes: 0,
                                read_eof: false,
                                write_eof: false,
                            }
                        } else {
                            NetPoll {
                                read_bytes: 0,
                                write_bytes: self.opts.sndbuf,
                                ..NetPoll::default()
                            }
                        }
                    } else {
                        NetPoll::default()
                    }
                }
                Transport::Udp(_) | Transport::Icmp(_) => NetPoll::default(),
            }
        } else {
            match &self.transport {
                Transport::Udp(e) => e.borrow().poll(),
                Transport::Icmp(e) => e.poll(),
                Transport::Tcp(_) => NetPoll::default(),
            }
        }
    }

    fn fionread(&self) -> usize {
        if self.is_tcp() {
            match &self.transport {
                Transport::Tcp(t) => {
                    if let Some((conn, side)) = &t.conn {
                        conn.borrow().readable_bytes(*side)
                    } else if let Some(bind) = &t.bind {
                        let b = bind.borrow();
                        if b.listening { b.pending.len() } else { 0 }
                    } else {
                        0
                    }
                }
                Transport::Udp(_) | Transport::Icmp(_) => 0,
            }
        } else {
            match &self.transport {
                Transport::Udp(e) => e.borrow().readable_bytes(),
                Transport::Icmp(e) => e.readable_bytes(),
                Transport::Tcp(_) => 0,
            }
        }
    }

    fn bind(&mut self, addr: NetAddr) -> Result<(), VfsError> {
        self.bind_inner(addr)
    }

    fn connect(&mut self, addr: NetAddr) -> Result<(), VfsError> {
        self.connect_inner(addr)
    }

    fn listen(&mut self, backlog: i32) -> Result<(), VfsError> {
        self.listen_inner(backlog)
    }

    fn accept(&mut self) -> Result<(Rc<RefCell<dyn NetSocketOps>>, NetAddr), VfsError> {
        self.accept_inner()
    }

    fn sendto(
        &mut self,
        data: &[u8],
        flags: i32,
        dest: Option<NetAddr>,
    ) -> Result<usize, VfsError> {
        self.sendto_inner(data, flags, dest)
    }

    fn recvfrom(
        &mut self,
        buf: &mut [u8],
        flags: i32,
    ) -> Result<(usize, Option<NetAddr>), VfsError> {
        self.recvfrom_inner(buf, flags)
    }

    fn read(&mut self, buf: &mut [u8], flags: i32) -> Result<(usize, Option<NetAddr>), VfsError> {
        self.recvfrom_inner(buf, flags)
    }

    fn write(&mut self, data: &[u8]) -> Result<usize, VfsError> {
        self.write_inner(data)
    }

    fn getsockname(&self) -> Result<NetAddr, VfsError> {
        if self.is_tcp() {
            match &self.transport {
                Transport::Tcp(t) => {
                    if let Some((conn, side)) = &t.conn {
                        Ok(conn.borrow().local[*side])
                    } else if let Some(bind) = &t.bind {
                        Ok(bind.borrow().local)
                    } else {
                        Ok(unspecified(self.domain))
                    }
                }
                Transport::Udp(_) | Transport::Icmp(_) => Ok(unspecified(self.domain)),
            }
        } else {
            match &self.transport {
                Transport::Udp(e) => {
                    Ok(e.borrow().local.unwrap_or_else(|| unspecified(self.domain)))
                }
                Transport::Icmp(e) => Ok(e.local.unwrap_or_else(|| unspecified(self.domain))),
                Transport::Tcp(_) => Ok(unspecified(self.domain)),
            }
        }
    }

    fn getpeername(&self) -> Result<NetAddr, VfsError> {
        if self.is_tcp() {
            match &self.transport {
                Transport::Tcp(t) => t
                    .conn
                    .as_ref()
                    .map(|(conn, side)| conn.borrow().peer[*side])
                    .ok_or_else(|| err(ENOTCONN)),
                Transport::Udp(_) | Transport::Icmp(_) => Err(err(ENOTCONN)),
            }
        } else {
            match &self.transport {
                Transport::Udp(e) => e.borrow().peer.ok_or_else(|| err(ENOTCONN)),
                Transport::Icmp(e) => e.peer.ok_or_else(|| err(ENOTCONN)),
                Transport::Tcp(_) => Err(err(ENOTCONN)),
            }
        }
    }

    fn shutdown(&mut self, how: i32) -> Result<(), VfsError> {
        self.shutdown_inner(how)
    }

    fn setsockopt(&mut self, level: i32, name: i32, value: &[u8]) -> Result<(), VfsError> {
        self.setsockopt_inner(level, name, value)
    }

    fn getsockopt(&mut self, level: i32, name: i32, valsize: usize) -> Result<Vec<u8>, VfsError> {
        self.getsockopt_inner(level, name, valsize)
    }

    fn close(&mut self) {
        self.close_inner();
    }
}

impl Drop for NetSocket {
    fn drop(&mut self) {
        self.close_inner();
    }
}
