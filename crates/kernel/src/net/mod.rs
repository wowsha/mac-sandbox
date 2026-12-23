//! User-mode loopback IP stack (`AF_INET` / basic `AF_INET6`).
//!
//! This module implements an in-process networking stack for the sandbox:
//! IPv4 loopback `127.0.0.0/8` and IPv6 loopback `::1`, TCP stream sockets
//! with a synchronous loopback handshake and byte-stream flow control, UDP
//! datagram sockets, BSD socket option handling, interface configuration
//! ioctls/sysctls (`lo0`, synthetic `en0` link stub) and blocking-wait hooks.
//! No host sockets or external network interfaces are used; connections only
//! cross sockets belonging to the same [`Kernel`](crate::Kernel).
//!
//! Limitations of this phase:
//! - external (non-loopback) addresses return `ENETUNREACH`/`EADDRNOTAVAIL`;
//! - TCP sequence numbers, retransmission and TIME_WAIT are intentionally
//!   simplified because transport is an in-memory byte stream;
//! - connections cannot cross guest process/host-worker boundaries yet (a
//!   future IPC bridge can share the same listener registry).

pub(crate) mod config;
pub(crate) mod socket;
pub(crate) mod syscalls;
pub(crate) mod tcp;
pub(crate) mod udp;

use std::cell::RefCell;
use std::rc::Rc;

use macsandbox_vfs::NetAddr;

use crate::abi::*;

pub(crate) use syscalls::NetWaitCtx;

/// Default send/receive buffer capacities for TCP stream sockets.
pub(crate) const DEFAULT_TCP_BUF: usize = 64 * 1024;
/// Default receive buffer for UDP datagram sockets.
pub(crate) const DEFAULT_UDP_RCVBUF: usize = 64 * 1024;
/// Maximum queued datagrams per UDP endpoint.
pub(crate) const UDP_MAX_QUEUE: usize = 128;
/// Ephemeral port range (Darwin's `net.inet.ip.portrange.first/last` range is
/// 49152..65535).
pub(crate) const EPHEMERAL_FIRST: u16 = 49152;
pub(crate) const EPHEMERAL_LAST: u16 = 65535;

/// Shared per-kernel network state: listener/binding registries, ephemeral
/// port allocator and minimal protocol configuration.
pub(crate) struct NetCore {
    pub(crate) udp_binds: Vec<std::rc::Weak<RefCell<udp::UdpEndpoint>>>,
    pub(crate) tcp_binds: Vec<std::rc::Weak<RefCell<tcp::TcpBind>>>,
    next_ephemeral: u16,
    pub(crate) ip_forwarding: i32,
    pub(crate) ip6_forwarding: i32,
    pub(crate) ip_ttl: i32,
    pub(crate) ip6_hlim: i32,
    pub(crate) tcp_mssdflt: i32,
    pub(crate) tcp_v6mssdflt: i32,
    pub(crate) tcp_sendspace: i32,
    pub(crate) tcp_recvspace: i32,
    pub(crate) tcp_do_rfc1323: i32,
    pub(crate) tcp_keepidle: i32,
    pub(crate) tcp_keepintvl: i32,
    pub(crate) tcp_delack: i32,
    pub(crate) tcp_rfc1644: i32,
    pub(crate) tcp_rttdflt: i32,
    pub(crate) tcp_keepinit: i32,
    pub(crate) lo_flags: u16,
    pub(crate) lo_mtu: u32,
    pub(crate) lo_rx_packets: u64,
    pub(crate) lo_tx_packets: u64,
    pub(crate) lo_rx_bytes: u64,
    pub(crate) lo_tx_bytes: u64,
}

impl NetCore {
    pub(crate) fn new() -> Self {
        Self {
            udp_binds: Vec::new(),
            tcp_binds: Vec::new(),
            next_ephemeral: EPHEMERAL_FIRST,
            ip_forwarding: 0,
            ip6_forwarding: 0,
            ip_ttl: 64,
            ip6_hlim: 64,
            tcp_mssdflt: 16344,
            tcp_v6mssdflt: 16344,
            tcp_sendspace: DEFAULT_TCP_BUF as i32,
            tcp_recvspace: DEFAULT_TCP_BUF as i32,
            tcp_do_rfc1323: 1,
            tcp_keepidle: 7200,
            tcp_keepintvl: 75,
            tcp_delack: 1,
            tcp_rfc1644: 0,
            tcp_rttdflt: 500,
            tcp_keepinit: 75,
            lo_flags: IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_MULTICAST,
            lo_mtu: 16384,
            lo_rx_packets: 0,
            lo_tx_packets: 0,
            lo_rx_bytes: 0,
            lo_tx_bytes: 0,
        }
    }

    fn port_bound(&mut self, port: u16, family: i32, tcp: bool) -> bool {
        if tcp {
            self.tcp_binds.retain(|w| w.strong_count() > 0);
            self.tcp_binds.iter().any(|w| {
                w.upgrade().is_some_and(|b| {
                    let b = b.borrow();
                    b.domain == family && b.local.port() == port
                })
            })
        } else {
            self.udp_binds.retain(|w| w.strong_count() > 0);
            self.udp_binds.iter().any(|w| {
                w.upgrade().is_some_and(|e| {
                    let e = e.borrow();
                    e.local
                        .is_some_and(|l| l.family() == family && l.port() == port)
                })
            })
        }
    }

    /// Allocates a free ephemeral port for the given transport and family.
    pub(crate) fn alloc_ephemeral(&mut self, family: i32, tcp: bool) -> u16 {
        let range_len = (EPHEMERAL_LAST - EPHEMERAL_FIRST) as u32 + 1;
        for _ in 0..range_len {
            let port = self.next_ephemeral;
            self.next_ephemeral = if port == EPHEMERAL_LAST {
                EPHEMERAL_FIRST
            } else {
                port + 1
            };
            if !self.port_bound(port, family, tcp) {
                return port;
            }
        }
        EPHEMERAL_FIRST
    }
}

/// Kernel-owned handle to the network stack state.
pub struct NetStack {
    core: Rc<RefCell<NetCore>>,
}

impl Default for NetStack {
    fn default() -> Self {
        Self::new()
    }
}

impl NetStack {
    pub fn new() -> Self {
        Self {
            core: Rc::new(RefCell::new(NetCore::new())),
        }
    }

    pub(crate) fn core(&self) -> Rc<RefCell<NetCore>> {
        Rc::clone(&self.core)
    }
}

/// Constructs an unspecified address for the given family.
pub(crate) fn unspecified(family: i32) -> NetAddr {
    if family == AF_INET6 {
        NetAddr::V6 {
            addr: [0u8; 16],
            port: 0,
            scope_id: 0,
        }
    } else {
        NetAddr::V4 {
            addr: [0u8; 4],
            port: 0,
        }
    }
}

/// Loopback address for the given family.
pub(crate) fn loopback(family: i32) -> NetAddr {
    if family == AF_INET6 {
        let mut addr = [0u8; 16];
        addr[15] = 1;
        NetAddr::V6 {
            addr,
            port: 0,
            scope_id: 0,
        }
    } else {
        NetAddr::V4 {
            addr: [127, 0, 0, 1],
            port: 0,
        }
    }
}

/// True when both addresses belong to the same address family.
pub(crate) fn same_family(a: NetAddr, b: NetAddr) -> bool {
    a.family() == b.family()
}

/// True when `a` and `b` overlap for bind conflict detection (same address or
/// either wildcard).
pub(crate) fn addresses_overlap(a: NetAddr, b: NetAddr) -> bool {
    if !same_family(a, b) {
        return false;
    }
    match (a, b) {
        (NetAddr::V4 { addr: a, .. }, NetAddr::V4 { addr: b, .. }) => {
            a == b || a == [0, 0, 0, 0] || b == [0, 0, 0, 0]
        }
        (NetAddr::V6 { addr: a, .. }, NetAddr::V6 { addr: b, .. }) => {
            a == b || a == [0u8; 16] || b == [0u8; 16]
        }
        _ => false,
    }
}
