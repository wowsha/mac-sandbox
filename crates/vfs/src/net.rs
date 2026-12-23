//! Network-domain socket endpoint hook used by the kernel IP stack.
//!
//! The VFS descriptor table owns socket descriptors (numbering, `dup`,
//! `fcntl`, `fstat`, `poll`/`kqueue` readiness and close), while the kernel's
//! `net` module owns the IPv4/IPv6 protocol state. `NetSocketOps` is the
//! narrow object-safe interface the VFS uses for a non-local (`AF_INET` /
//! `AF_INET6`) socket endpoint. When a cross-process broker is attached the
//! kernel creates a [`BrokerNetSocket`] which proxies every operation to the
//! shared loopback namespace hosted by the supervisor's VFS broker.

use std::cell::RefCell;
use std::rc::Rc;

use crate::VfsError;
use crate::broker::{BrokerClient, BrokerPoll};

/// Protocol-independent socket address used by the kernel network stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetAddr {
    V4 {
        addr: [u8; 4],
        port: u16,
    },
    V6 {
        addr: [u8; 16],
        port: u16,
        scope_id: u32,
    },
}

impl NetAddr {
    pub fn port(self) -> u16 {
        match self {
            NetAddr::V4 { port, .. } | NetAddr::V6 { port, .. } => port,
        }
    }

    pub fn family(self) -> i32 {
        match self {
            NetAddr::V4 { .. } => 2,
            NetAddr::V6 { .. } => 30,
        }
    }

    pub fn is_unspecified(self) -> bool {
        match self {
            NetAddr::V4 { addr, .. } => addr == [0, 0, 0, 0],
            NetAddr::V6 { addr, .. } => addr == [0u8; 16],
        }
    }

    pub fn is_loopback(self) -> bool {
        match self {
            NetAddr::V4 { addr, .. } => addr[0] == 127,
            NetAddr::V6 { addr, .. } => addr[..15] == [0u8; 15] && addr[15] == 1,
        }
    }
}

/// Readiness/backlog snapshot for a network socket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetPoll {
    pub readable: bool,
    pub writable: bool,
    pub hup: bool,
    pub err: bool,
    pub read_bytes: usize,
    pub write_bytes: usize,
    pub read_eof: bool,
    pub write_eof: bool,
}

/// Object-safe operations implemented by the kernel network stack for one
/// socket endpoint. All methods are non-blocking: `EAGAIN`/`EWOULDBLOCK` is
/// returned when an operation would block.
pub trait NetSocketOps: 'static {
    fn domain(&self) -> i32;
    fn socket_type(&self) -> i32;
    fn poll(&self) -> NetPoll;
    fn fionread(&self) -> usize;

    fn bind(&mut self, addr: NetAddr) -> Result<(), VfsError>;
    fn connect(&mut self, addr: NetAddr) -> Result<(), VfsError>;
    fn listen(&mut self, backlog: i32) -> Result<(), VfsError>;
    fn accept(&mut self) -> Result<(Rc<RefCell<dyn NetSocketOps>>, NetAddr), VfsError>;

    fn sendto(
        &mut self,
        data: &[u8],
        flags: i32,
        dest: Option<NetAddr>,
    ) -> Result<usize, VfsError>;
    fn recvfrom(
        &mut self,
        buf: &mut [u8],
        flags: i32,
    ) -> Result<(usize, Option<NetAddr>), VfsError>;
    fn read(&mut self, buf: &mut [u8], flags: i32)
    -> Result<(usize, Option<NetAddr>), VfsError>;
    fn write(&mut self, data: &[u8]) -> Result<usize, VfsError>;

    fn getsockname(&self) -> Result<NetAddr, VfsError>;
    fn getpeername(&self) -> Result<NetAddr, VfsError>;
    fn shutdown(&mut self, how: i32) -> Result<(), VfsError>;
    fn setsockopt(&mut self, level: i32, name: i32, value: &[u8]) -> Result<(), VfsError>;
    fn getsockopt(&mut self, level: i32, name: i32, valsize: usize) -> Result<Vec<u8>, VfsError>;

    /// Called when the last descriptor referencing this socket is closed.
    fn close(&mut self);

    /// Broker client + handle backing this endpoint, when it is served by the
    /// cross-process loopback broker (used for spawn/fork fd handoff).
    fn broker_binding(&self) -> Option<(BrokerClient, u64)> {
        None
    }
}

fn broker_poll_to_net(p: BrokerPoll) -> NetPoll {
    NetPoll {
        readable: p.readable,
        writable: p.writable,
        hup: p.hup,
        err: p.err,
        read_bytes: p.read_bytes as usize,
        write_bytes: p.write_bytes as usize,
        read_eof: p.read_eof,
        write_eof: p.write_eof,
    }
}

/// Client-side endpoint proxy for a socket owned by the shared loopback
/// network broker.
pub struct BrokerNetSocket {
    client: BrokerClient,
    handle: u64,
    domain: i32,
    sock_type: i32,
    closed: bool,
}

impl BrokerNetSocket {
    pub fn new(client: BrokerClient, handle: u64, domain: i32, sock_type: i32) -> Self {
        Self {
            client,
            handle,
            domain,
            sock_type,
            closed: false,
        }
    }

    pub fn handle(&self) -> u64 {
        self.handle
    }

    fn map_accept(&self, new_handle: u64) -> Rc<RefCell<dyn NetSocketOps>> {
        Rc::new(RefCell::new(BrokerNetSocket {
            client: self.client.clone(),
            handle: new_handle,
            domain: self.domain,
            sock_type: self.sock_type,
            closed: false,
        }))
    }
}

impl NetSocketOps for BrokerNetSocket {
    fn domain(&self) -> i32 {
        self.domain
    }

    fn socket_type(&self) -> i32 {
        self.sock_type
    }

    fn poll(&self) -> NetPoll {
        match self.client.poll(self.handle) {
            Ok(p) => broker_poll_to_net(p),
            Err(_) => NetPoll {
                readable: true,
                writable: false,
                hup: true,
                err: true,
                ..NetPoll::default()
            },
        }
    }

    fn fionread(&self) -> usize {
        self.poll().read_bytes
    }

    fn bind(&mut self, addr: NetAddr) -> Result<(), VfsError> {
        self.client.net_bind(self.handle, addr)
    }

    fn connect(&mut self, addr: NetAddr) -> Result<(), VfsError> {
        self.client.net_connect(self.handle, addr)
    }

    fn listen(&mut self, backlog: i32) -> Result<(), VfsError> {
        self.client.net_listen(self.handle, backlog)
    }

    fn accept(&mut self) -> Result<(Rc<RefCell<dyn NetSocketOps>>, NetAddr), VfsError> {
        let (new_handle, peer) = self.client.net_accept(self.handle)?;
        Ok((self.map_accept(new_handle), peer))
    }

    fn sendto(
        &mut self,
        data: &[u8],
        flags: i32,
        dest: Option<NetAddr>,
    ) -> Result<usize, VfsError> {
        self.client.net_sendto(self.handle, data, flags, dest)
    }

    fn recvfrom(
        &mut self,
        buf: &mut [u8],
        flags: i32,
    ) -> Result<(usize, Option<NetAddr>), VfsError> {
        let (n, data, source) =
            self.client.net_recvfrom_n(self.handle, buf.len(), flags)?;
        let copy = data.len().min(buf.len()).min(n);
        if copy > 0 {
            buf[..copy].copy_from_slice(&data[..copy]);
        }
        Ok((n, source))
    }

    fn read(
        &mut self,
        buf: &mut [u8],
        flags: i32,
    ) -> Result<(usize, Option<NetAddr>), VfsError> {
        self.recvfrom(buf, flags)
    }

    fn write(&mut self, data: &[u8]) -> Result<usize, VfsError> {
        self.client.net_write(self.handle, data)
    }

    fn getsockname(&self) -> Result<NetAddr, VfsError> {
        self.client.net_getsockname(self.handle)
    }

    fn getpeername(&self) -> Result<NetAddr, VfsError> {
        self.client.net_getpeername(self.handle)
    }

    fn shutdown(&mut self, how: i32) -> Result<(), VfsError> {
        self.client.net_shutdown(self.handle, how)
    }

    fn setsockopt(&mut self, level: i32, name: i32, value: &[u8]) -> Result<(), VfsError> {
        self.client.net_setsockopt(self.handle, level, name, value)
    }

    fn getsockopt(&mut self, level: i32, name: i32, valsize: usize) -> Result<Vec<u8>, VfsError> {
        self.client
            .net_getsockopt(self.handle, level, name, valsize)
    }

    fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.client.close_handle(self.handle);
    }

    fn broker_binding(&self) -> Option<(BrokerClient, u64)> {
        Some((self.client.clone(), self.handle))
    }
}

impl Drop for BrokerNetSocket {
    fn drop(&mut self) {
        self.close();
    }
}
