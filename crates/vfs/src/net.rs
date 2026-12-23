//! Network-domain socket endpoint hook used by the kernel IP stack.
//!
//! The VFS descriptor table owns socket descriptors (numbering, `dup`,
//! `fcntl`, `fstat`, `poll`/`kqueue` readiness and close), while the kernel's
//! `net` module owns the IPv4/IPv6 protocol state. `NetSocketOps` is the
//! narrow object-safe interface the VFS uses for a non-local (`AF_INET` /
//! `AF_INET6`) socket endpoint. It keeps the local `AF_UNIX` namespace
//! untouched and lives entirely in-process.

use std::cell::RefCell;
use std::rc::Rc;

use crate::VfsError;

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

    fn sendto(&mut self, data: &[u8], flags: i32, dest: Option<NetAddr>)
    -> Result<usize, VfsError>;
    fn recvfrom(
        &mut self,
        buf: &mut [u8],
        flags: i32,
    ) -> Result<(usize, Option<NetAddr>), VfsError>;
    fn read(&mut self, buf: &mut [u8], flags: i32) -> Result<(usize, Option<NetAddr>), VfsError>;
    fn write(&mut self, data: &[u8]) -> Result<usize, VfsError>;

    fn getsockname(&self) -> Result<NetAddr, VfsError>;
    fn getpeername(&self) -> Result<NetAddr, VfsError>;
    fn shutdown(&mut self, how: i32) -> Result<(), VfsError>;
    fn setsockopt(&mut self, level: i32, name: i32, value: &[u8]) -> Result<(), VfsError>;
    fn getsockopt(&mut self, level: i32, name: i32, valsize: usize) -> Result<Vec<u8>, VfsError>;

    /// Called when the last descriptor referencing this socket is closed.
    fn close(&mut self);
}
