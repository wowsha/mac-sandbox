//! BSD socket syscalls routed to the kernel IP stack, plus blocking-wait
//! integration and the loopback interface ioctl/sysctl surface.

use std::cell::RefCell;
use std::rc::Rc;

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi as vfsabi;
use macsandbox_vfs::net::BrokerNetSocket;
use macsandbox_vfs::{NetAddr, NetSocketOps, VfsError};

use super::{NetSocket, config, unspecified};
use crate::Kernel;
use crate::abi::*;
use crate::syscalls::{return_error, return_value};
use crate::wait::{WaitContext, WaitKind, WaitWake};

const MSGHDR_SIZE: usize = 48;
const IOV_SIZE: usize = 16;
const IOV_MAX: i32 = 1024;
const MAX_MSG_IO_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NetWaitOp {
    Accept {
        addr_ptr: u64,
        len_ptr: u64,
    },
    RecvFrom {
        buf: u64,
        len: u64,
        flags: i32,
        from: u64,
        fromlen: u64,
    },
    RecvMsg {
        msg: u64,
        flags: i32,
    },
    Write {
        buf: u64,
        len: u64,
    },
    SendTo {
        buf: u64,
        len: u64,
        flags: i32,
        dest: Option<NetAddr>,
    },
    SendMsg {
        msg: u64,
        flags: i32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetWaitCtx {
    pub fd: i32,
    pub op: NetWaitOp,
}

fn verr(e: VfsError) -> u64 {
    e.errno()
}

fn le_u32(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

fn le_i32(bytes: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

fn le_u64(bytes: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&bytes[off..off + 8]);
    u64::from_le_bytes(b)
}

struct MsgHdr {
    name: u64,
    namelen: u32,
    iov: u64,
    iovlen: i32,
    control: u64,
    controllen: u32,
    flags: i32,
}

fn read_msghdr(kernel: &Kernel, ptr: u64) -> Result<MsgHdr, u64> {
    if ptr == 0 {
        return Err(EFAULT);
    }
    let bytes = kernel.memory.read_bytes(ptr, MSGHDR_SIZE).ok_or(EFAULT)?;
    Ok(MsgHdr {
        name: le_u64(bytes, 0),
        namelen: le_u32(bytes, 8),
        iov: le_u64(bytes, 16),
        iovlen: le_u32(bytes, 24) as i32,
        control: le_u64(bytes, 32),
        controllen: le_u32(bytes, 40),
        flags: le_u32(bytes, 44) as i32,
    })
}

fn read_iovs(kernel: &Kernel, ptr: u64, iovlen: i32) -> Result<Vec<(u64, usize)>, u64> {
    if !(0..=IOV_MAX).contains(&iovlen) {
        return Err(EINVAL);
    }
    let count = iovlen as usize;
    if count == 0 {
        return Ok(Vec::new());
    }
    if ptr == 0 {
        return Err(EFAULT);
    }
    let bytes = kernel
        .memory
        .read_bytes(ptr, count * IOV_SIZE)
        .ok_or(EFAULT)?;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = i * IOV_SIZE;
        let base = le_u64(bytes, off);
        let len_u64 = le_u64(bytes, off + 8);
        let len = usize::try_from(len_u64).map_err(|_| EFAULT)?;
        if len > 0 && base == 0 {
            return Err(EFAULT);
        }
        out.push((base, len));
    }
    Ok(out)
}

fn gather_iovs(kernel: &Kernel, iovs: &[(u64, usize)]) -> Result<Vec<u8>, u64> {
    let mut total = 0usize;
    for (_, len) in iovs {
        total = total.checked_add(*len).ok_or(EINVAL)?;
        if total > MAX_MSG_IO_BYTES {
            return Err(ENOMEM);
        }
    }
    let mut out = Vec::with_capacity(total);
    for (base, len) in iovs {
        if *len == 0 {
            continue;
        }
        let bytes = kernel.memory.read_bytes(*base, *len).ok_or(EFAULT)?;
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

fn check_control_message(kernel: &Kernel, ptr: u64, len: u32) -> Result<(), u64> {
    let len = len as usize;
    if len == 0 {
        return Ok(());
    }
    if ptr == 0 {
        return Err(EFAULT);
    }
    let bytes = kernel.memory.read_bytes(ptr, len).ok_or(EFAULT)?;
    if len < 12 {
        return Err(EINVAL);
    }
    let mut off = 0usize;
    while off + 12 <= len {
        let cmsg_len = le_u32(bytes, off) as usize;
        let cmsg_level = le_i32(bytes, off + 4);
        let cmsg_type = le_i32(bytes, off + 8);
        if cmsg_len < 12 || off + cmsg_len > len {
            return Err(EINVAL);
        }
        if cmsg_level == SOL_SOCKET && cmsg_type == SCM_RIGHTS {
            return Err(EOPNOTSUPP);
        }
        let step = (cmsg_len + 3) & !3;
        if step == 0 {
            break;
        }
        off = off.saturating_add(step);
    }
    Ok(())
}

fn read_sockaddr(kernel: &Kernel, addr_ptr: u64, namelen: u32) -> Result<NetAddr, u64> {
    let len = namelen as usize;
    if len < 2 {
        return Err(EINVAL);
    }
    if len > SOCK_MAXADDRLEN {
        return Err(ENAMETOOLONG);
    }
    if addr_ptr == 0 {
        return Err(EFAULT);
    }
    let bytes = kernel.memory.read_bytes(addr_ptr, len).ok_or(EFAULT)?;
    let family = i32::from(bytes[1]);
    match family {
        AF_INET => {
            if len < 8 {
                return Err(EINVAL);
            }
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            Ok(NetAddr::V4 {
                addr: [bytes[4], bytes[5], bytes[6], bytes[7]],
                port,
            })
        }
        AF_INET6 => {
            if len < 24 {
                return Err(EINVAL);
            }
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&bytes[8..24]);
            let scope_id = if len >= 28 { le_u32(bytes, 24) } else { 0 };
            Ok(NetAddr::V6 {
                addr,
                port,
                scope_id,
            })
        }
        _ => Err(EAFNOSUPPORT),
    }
}

fn write_sockaddr_result(
    kernel: &mut Kernel,
    addr_ptr: u64,
    len_ptr: u64,
    addr: NetAddr,
) -> Result<(), u64> {
    if len_ptr == 0 {
        if addr_ptr == 0 {
            return Ok(());
        }
        return Err(EFAULT);
    }
    let capacity = kernel.memory.read_u32(len_ptr).ok_or(EFAULT)? as usize;
    let bytes = config::encode_net_addr(addr);
    if addr_ptr != 0 && capacity > 0 {
        let n = capacity.min(bytes.len());
        if !kernel.memory.write_bytes(addr_ptr, &bytes[..n]) {
            return Err(EFAULT);
        }
    }
    if !kernel.memory.write_u32(len_ptr, bytes.len() as u32) {
        return Err(EFAULT);
    }
    Ok(())
}

fn write_sockaddr_value(
    kernel: &mut Kernel,
    addr_ptr: u64,
    capacity: u32,
    addr: NetAddr,
) -> Result<u32, u64> {
    let bytes = config::encode_net_addr(addr);
    if addr_ptr != 0 && capacity > 0 {
        let n = (capacity as usize).min(bytes.len());
        if !kernel.memory.write_bytes(addr_ptr, &bytes[..n]) {
            return Err(EFAULT);
        }
    }
    Ok(bytes.len() as u32)
}

impl Kernel {
    // -- helpers -----------------------------------------------------------

    fn fd_nonblock(&self, fd: i32) -> bool {
        self.vfs
            .as_ref()
            .and_then(|vfs| vfs.fd_status_flags(fd).ok())
            .is_some_and(|flags| flags & vfsabi::O_NONBLOCK != 0)
    }

    fn want_block(&self, fd: i32, flags: i32) -> bool {
        self.blocking_enabled && flags & MSG_DONTWAIT == 0 && !self.fd_nonblock(fd)
    }

    fn block_net(&mut self, state: &mut GuestState, fd: i32, flags: i32, op: NetWaitOp) -> bool {
        if !self.want_block(fd, flags) {
            return false;
        }
        if self.request_block(WaitKind::Net, None, WaitContext::Net(NetWaitCtx { fd, op })) {
            return_value(state, 0);
            return true;
        }
        false
    }

    fn ensure_net_ops(&self, fd: i32) -> Result<Rc<RefCell<dyn NetSocketOps>>, u64> {
        if fd < 0 {
            return Err(EBADF);
        }
        let Some(vfs) = self.vfs.as_ref() else {
            return Err(EBADF);
        };
        if !vfs.is_open(fd) {
            return Err(EBADF);
        }
        vfs.net_ops(fd).map_err(verr)?.ok_or(ENOTSOCK)
    }

    // -- socket creation ---------------------------------------------------

    pub(crate) fn net_sys_socket(&mut self, state: &mut GuestState, number: u16) {
        if self.vfs.is_none() {
            let _ = self.unimplemented_bsd(number, state);
            return;
        }
        let domain = state.x[0] as i32;
        let sock_type = state.x[1] as i32;
        let protocol = state.x[2] as i32;
        let result: Result<i32, u64> = (|| {
            if domain != AF_INET && domain != AF_INET6 {
                return Err(EAFNOSUPPORT);
            }
            if !matches!(sock_type, SOCK_STREAM | SOCK_DGRAM | SOCK_RAW) {
                return Err(EPROTOTYPE);
            }
            let proto = match (domain, sock_type, protocol) {
                (_, SOCK_STREAM, 0) | (_, SOCK_STREAM, IPPROTO_TCP) => IPPROTO_TCP,
                (_, SOCK_DGRAM, 0) | (_, SOCK_DGRAM, IPPROTO_UDP) => IPPROTO_UDP,
                (AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
                | (AF_INET, SOCK_RAW, IPPROTO_ICMP) => IPPROTO_ICMP,
                (AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)
                | (AF_INET6, SOCK_RAW, IPPROTO_ICMPV6) => IPPROTO_ICMPV6,
                // Raw sockets for any other protocol are accepted; they only
                // loop packets back locally (no external interface exists).
                (_, SOCK_RAW, p) => p,
                _ => return Err(EPROTONOSUPPORT),
            };
            let ops: Rc<RefCell<dyn NetSocketOps>> = match self.vfs.as_ref().and_then(|v| v.broker())
            {
                Some(client) => {
                    let handle = client
                        .net_create(domain, sock_type, proto)
                        .map_err(verr)?;
                    Rc::new(RefCell::new(BrokerNetSocket::new(
                        client, handle, domain, sock_type,
                    )))
                }
                None => NetSocket::create(self.net.core(), domain, sock_type, proto),
            };
            let vfs = self.vfs.as_mut().ok_or(EBADF)?;
            vfs.install_net_socket(ops).map_err(verr)
        })();
        match result {
            Ok(fd) => return_value(state, fd as u64),
            Err(e) => return_error(state, e),
        }
    }

    // -- bind / connect / listen / accept ----------------------------------

    pub(crate) fn net_sys_bind(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let addr_ptr = state.x[1];
        let namelen = state.x[2] as u32;
        let result: Result<(), u64> = (|| {
            let ops = self.ensure_net_ops(fd)?;
            let addr = read_sockaddr(self, addr_ptr, namelen)?;
            ops.borrow_mut().bind(addr).map_err(verr)
        })();
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    pub(crate) fn net_sys_connect(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let addr_ptr = state.x[1];
        let namelen = state.x[2] as u32;
        let result: Result<(), u64> = (|| {
            let ops = self.ensure_net_ops(fd)?;
            let addr = read_sockaddr(self, addr_ptr, namelen)?;
            ops.borrow_mut().connect(addr).map_err(verr)
        })();
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    /// `connectx(447)`: `(fd, const sa_endpoints_t *, associd, flags, iov,
    /// iovcnt, size_t *len, sae_connid_t *connid)`. Loopback subset: source
    /// address (if given) is bound before connecting, optional TFO iovec data
    /// is sent after the connection is established, and `len`/`connid` are
    /// written back.
    pub(crate) fn net_sys_connectx(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let ep_ptr = state.x[1];
        let associd = state.x[2] as u32;
        let flags = state.x[3] as u32;
        let iov_ptr = state.x[4];
        let iovcnt = state.x[5] as i32;
        let len_ptr = state.x[6];
        let connid_ptr = state.x[7];
        let result: Result<(), u64> = (|| {
            let ops = self.ensure_net_ops(fd)?;
            if ep_ptr == 0 {
                return Err(EINVAL);
            }
            if associd != 0 {
                return Err(EINVAL);
            }
            let ep = self.memory.read_bytes(ep_ptr, 40).ok_or(EFAULT)?;
            let srcaddr = le_u64(ep, 8);
            let srclen = le_u32(ep, 16);
            let dstaddr = le_u64(ep, 24);
            let dstlen = le_u32(ep, 32);
            if dstaddr == 0 || dstlen == 0 {
                return Err(EINVAL);
            }
            let dest = read_sockaddr(self, dstaddr, dstlen)?;
            if srcaddr != 0 && srclen > 0 {
                let src = read_sockaddr(self, srcaddr, srclen)?;
                let bound = ops
                    .borrow()
                    .getsockname()
                    .map(|a| !a.is_unspecified() || a.port() != 0)
                    .unwrap_or(false);
                if !bound {
                    ops.borrow_mut().bind(src).map_err(verr)?;
                }
            }
            let data = if iov_ptr != 0 {
                if !(1..=IOV_MAX).contains(&iovcnt) || len_ptr == 0 {
                    return Err(EINVAL);
                }
                let iovs = read_iovs(self, iov_ptr, iovcnt)?;
                gather_iovs(self, &iovs)?
            } else {
                Vec::new()
            };
            ops.borrow_mut().connect(dest).map_err(verr)?;
            let mut written = 0usize;
            if !data.is_empty() {
                written = ops.borrow_mut().sendto(&data, 0, None).map_err(verr)?;
            }
            if len_ptr != 0 && !self.memory.write_u64(len_ptr, written as u64) {
                return Err(EFAULT);
            }
            if connid_ptr != 0 && !self.memory.write_u32(connid_ptr, 0) {
                return Err(EFAULT);
            }
            let _ = flags;
            Ok(())
        })();
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    pub(crate) fn net_sys_disconnectx(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let result: Result<(), u64> = (|| {
            let _ = self.ensure_net_ops(fd)?;
            Ok(())
        })();
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    pub(crate) fn net_sys_listen(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let backlog = state.x[1] as i32;
        let result: Result<(), u64> = (|| {
            let ops = self.ensure_net_ops(fd)?;
            ops.borrow_mut().listen(backlog).map_err(verr)
        })();
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    fn net_accept_once(&mut self, fd: i32, addr_ptr: u64, len_ptr: u64) -> Result<i32, u64> {
        let ops = self.ensure_net_ops(fd)?;
        let (new_ops, peer) = ops.borrow_mut().accept().map_err(verr)?;
        let newfd = match self.vfs.as_mut() {
            Some(vfs) => vfs.install_net_socket(new_ops).map_err(verr)?,
            None => return Err(EBADF),
        };
        if (addr_ptr != 0 || len_ptr != 0)
            && let Err(e) = write_sockaddr_result(self, addr_ptr, len_ptr, peer)
        {
            if let Some(vfs) = self.vfs.as_mut() {
                let _ = vfs.close(newfd);
            }
            return Err(e);
        }
        Ok(newfd)
    }

    pub(crate) fn net_sys_accept(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let addr_ptr = state.x[1];
        let len_ptr = state.x[2];
        match self.net_accept_once(fd, addr_ptr, len_ptr) {
            Ok(newfd) => return_value(state, newfd as u64),
            Err(e) if e == EAGAIN => {
                if self.block_net(state, fd, 0, NetWaitOp::Accept { addr_ptr, len_ptr }) {
                    return;
                }
                return_error(state, EAGAIN);
            }
            Err(e) => return_error(state, e),
        }
    }

    // -- names --------------------------------------------------------------

    pub(crate) fn net_sys_getsockname(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let addr_ptr = state.x[1];
        let len_ptr = state.x[2];
        let result: Result<NetAddr, u64> = (|| {
            let ops = self.ensure_net_ops(fd)?;
            let addr = ops.borrow().getsockname().map_err(verr)?;
            Ok(addr)
        })();
        let addr = match result {
            Ok(a) => a,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        match write_sockaddr_result(self, addr_ptr, len_ptr, addr) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    pub(crate) fn net_sys_getpeername(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let addr_ptr = state.x[1];
        let len_ptr = state.x[2];
        let result: Result<NetAddr, u64> = (|| {
            let ops = self.ensure_net_ops(fd)?;
            let addr = ops.borrow().getpeername().map_err(verr)?;
            Ok(addr)
        })();
        let addr = match result {
            Ok(a) => a,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        match write_sockaddr_result(self, addr_ptr, len_ptr, addr) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    // -- shutdown / options -------------------------------------------------

    pub(crate) fn net_sys_shutdown(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let how = state.x[1] as i32;
        let result: Result<(), u64> = (|| {
            let ops = self.ensure_net_ops(fd)?;
            ops.borrow_mut().shutdown(how).map_err(verr)
        })();
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    pub(crate) fn net_sys_setsockopt(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let level = state.x[1] as i32;
        let name = state.x[2] as i32;
        let val_ptr = state.x[3];
        let valsize = state.x[4] as u32 as usize;
        let result: Result<(), u64> = (|| {
            let ops = self.ensure_net_ops(fd)?;
            if valsize > 4096 {
                return Err(EINVAL);
            }
            let value = if valsize == 0 {
                Vec::new()
            } else {
                if val_ptr == 0 {
                    return Err(EFAULT);
                }
                self.memory
                    .read_bytes(val_ptr, valsize)
                    .ok_or(EFAULT)?
                    .to_vec()
            };
            ops.borrow_mut()
                .setsockopt(level, name, &value)
                .map_err(verr)?;
            if level == SOL_SOCKET && name == SO_NOSIGPIPE && value.len() >= 4 {
                let on = le_i32(&value, 0) != 0;
                self.signals.set_nosigpipe(fd, on);
                if let Some(vfs) = self.vfs.as_mut() {
                    let _ = vfs.set_nosigpipe(fd, on);
                }
            }
            Ok(())
        })();
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    pub(crate) fn net_sys_getsockopt(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let level = state.x[1] as i32;
        let name = state.x[2] as i32;
        let val_ptr = state.x[3];
        let valsize_ptr = state.x[4];
        let result: Result<Vec<u8>, u64> = (|| {
            let ops = self.ensure_net_ops(fd)?;
            let valsize = self.memory.read_u32(valsize_ptr).ok_or(EFAULT)? as usize;
            let val = ops
                .borrow_mut()
                .getsockopt(level, name, valsize)
                .map_err(verr)?;
            let copy = val.len().min(valsize);
            if copy > 0 && (val_ptr == 0 || !self.memory.write_bytes(val_ptr, &val[..copy])) {
                return Err(EFAULT);
            }
            if !self.memory.write_u32(valsize_ptr, val.len() as u32) {
                return Err(EFAULT);
            }
            Ok(val)
        })();
        match result {
            Ok(_) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    // -- read / write / sendto / recvfrom ----------------------------------

    fn net_read_once(
        &mut self,
        fd: i32,
        buf_ptr: u64,
        len_raw: u64,
        flags: i32,
        from_ptr: u64,
        fromlen_ptr: u64,
    ) -> Result<usize, u64> {
        let ops = self.ensure_net_ops(fd)?;
        let domain = ops.borrow().domain();
        let len = usize::try_from(len_raw).map_err(|_| EFAULT)?;
        if len == 0 {
            return Ok(0);
        }
        if !self.memory.is_mapped(buf_ptr, len) {
            return Err(EFAULT);
        }
        let want = len.min(MAX_MSG_IO_BYTES);
        let mut tmp = vec![0u8; want];
        let (n, source) = ops.borrow_mut().recvfrom(&mut tmp, flags).map_err(verr)?;
        let copy = n.min(tmp.len());
        if copy > 0 && !self.memory.write_bytes(buf_ptr, &tmp[..copy]) {
            return Err(EFAULT);
        }
        if from_ptr != 0 || fromlen_ptr != 0 {
            let source = source.unwrap_or_else(|| unspecified(domain));
            write_sockaddr_result(self, from_ptr, fromlen_ptr, source)?;
        }
        Ok(n)
    }

    pub(crate) fn net_sys_read(
        &mut self,
        state: &mut GuestState,
        fd: i32,
        buf_ptr: u64,
        len_raw: u64,
    ) {
        match self.net_read_once(fd, buf_ptr, len_raw, 0, 0, 0) {
            Ok(n) => return_value(state, n as u64),
            Err(e) if e == EAGAIN => {
                if self.block_net(
                    state,
                    fd,
                    0,
                    NetWaitOp::RecvFrom {
                        buf: buf_ptr,
                        len: len_raw,
                        flags: 0,
                        from: 0,
                        fromlen: 0,
                    },
                ) {
                    return;
                }
                return_error(state, EAGAIN);
            }
            Err(e) => return_error(state, e),
        }
    }

    fn net_write_once(&mut self, fd: i32, buf_ptr: u64, len_raw: u64) -> Result<usize, u64> {
        let ops = self.ensure_net_ops(fd)?;
        let len = usize::try_from(len_raw).map_err(|_| EFAULT)?;
        if len == 0 {
            return Ok(0);
        }
        if len > MAX_MSG_IO_BYTES {
            return Err(ENOMEM);
        }
        let data = if buf_ptr == 0 {
            return Err(EFAULT);
        } else {
            self.memory.read_bytes(buf_ptr, len).ok_or(EFAULT)?
        };
        ops.borrow_mut().write(data).map_err(verr)
    }

    pub(crate) fn net_sys_write(
        &mut self,
        state: &mut GuestState,
        fd: i32,
        buf_ptr: u64,
        len_raw: u64,
    ) {
        match self.net_write_once(fd, buf_ptr, len_raw) {
            Ok(n) => return_value(state, n as u64),
            Err(e) if e == EAGAIN => {
                if self.block_net(
                    state,
                    fd,
                    0,
                    NetWaitOp::Write {
                        buf: buf_ptr,
                        len: len_raw,
                    },
                ) {
                    return;
                }
                return_error(state, EAGAIN);
            }
            Err(e) if e == EPIPE => {
                let e = self.note_write_error(fd, e);
                return_error(state, e);
            }
            Err(e) => return_error(state, e),
        }
    }

    fn net_sendto_once(
        &mut self,
        fd: i32,
        buf_ptr: u64,
        len_raw: u64,
        flags: i32,
        dest: Option<NetAddr>,
    ) -> Result<usize, u64> {
        let ops = self.ensure_net_ops(fd)?;
        let len = usize::try_from(len_raw).map_err(|_| EFAULT)?;
        if len > MAX_MSG_IO_BYTES {
            return Err(ENOMEM);
        }
        let data = if len == 0 {
            Vec::new()
        } else {
            if buf_ptr == 0 {
                return Err(EFAULT);
            }
            self.memory.read_bytes(buf_ptr, len).ok_or(EFAULT)?.to_vec()
        };
        ops.borrow_mut().sendto(&data, flags, dest).map_err(verr)
    }

    pub(crate) fn net_sys_sendto(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let buf_ptr = state.x[1];
        let len_raw = state.x[2];
        let flags = state.x[3] as i32;
        let to_ptr = state.x[4];
        let to_len = state.x[5] as u32;
        let result: Result<usize, u64> = (|| {
            let _ = self.ensure_net_ops(fd)?;
            let dest = if to_ptr != 0 && to_len != 0 {
                Some(read_sockaddr(self, to_ptr, to_len)?)
            } else {
                None
            };
            self.net_sendto_once(fd, buf_ptr, len_raw, flags, dest)
        })();
        match result {
            Ok(n) => return_value(state, n as u64),
            Err(e) if e == EAGAIN => {
                // Reparse destination only for the blocking resume context.
                let dest = if to_ptr != 0 && to_len != 0 {
                    read_sockaddr(self, to_ptr, to_len).ok()
                } else {
                    None
                };
                if self.block_net(
                    state,
                    fd,
                    flags,
                    NetWaitOp::SendTo {
                        buf: buf_ptr,
                        len: len_raw,
                        flags,
                        dest,
                    },
                ) {
                    return;
                }
                return_error(state, EAGAIN);
            }
            Err(e) if e == EPIPE => {
                let e = if flags & MSG_NOSIGNAL == 0 {
                    self.note_write_error(fd, e)
                } else {
                    e
                };
                return_error(state, e);
            }
            Err(e) => return_error(state, e),
        }
    }

    pub(crate) fn net_sys_recvfrom(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let buf_ptr = state.x[1];
        let len_raw = state.x[2];
        let flags = state.x[3] as i32;
        let from_ptr = state.x[4];
        let fromlen_ptr = state.x[5];
        match self.net_read_once(fd, buf_ptr, len_raw, flags, from_ptr, fromlen_ptr) {
            Ok(n) => return_value(state, n as u64),
            Err(e) if e == EAGAIN => {
                if self.block_net(
                    state,
                    fd,
                    flags,
                    NetWaitOp::RecvFrom {
                        buf: buf_ptr,
                        len: len_raw,
                        flags,
                        from: from_ptr,
                        fromlen: fromlen_ptr,
                    },
                ) {
                    return;
                }
                return_error(state, EAGAIN);
            }
            Err(e) => return_error(state, e),
        }
    }

    // -- sendmsg / recvmsg --------------------------------------------------

    fn net_sendmsg_once(&mut self, fd: i32, msg_ptr: u64, flags: i32) -> Result<usize, u64> {
        let _ = self.ensure_net_ops(fd)?;
        let msg = read_msghdr(self, msg_ptr)?;
        check_control_message(self, msg.control, msg.controllen)?;
        let iovs = read_iovs(self, msg.iov, msg.iovlen)?;
        let data = gather_iovs(self, &iovs)?;
        let dest = if msg.name != 0 && msg.namelen != 0 {
            Some(read_sockaddr(self, msg.name, msg.namelen)?)
        } else {
            None
        };
        let ops = self.ensure_net_ops(fd)?;
        ops.borrow_mut().sendto(&data, flags, dest).map_err(verr)
    }

    pub(crate) fn net_sys_sendmsg(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let msg_ptr = state.x[1];
        let flags = state.x[2] as i32;
        match self.net_sendmsg_once(fd, msg_ptr, flags) {
            Ok(n) => return_value(state, n as u64),
            Err(e) if e == EAGAIN => {
                if self.block_net(
                    state,
                    fd,
                    flags,
                    NetWaitOp::SendMsg {
                        msg: msg_ptr,
                        flags,
                    },
                ) {
                    return;
                }
                return_error(state, EAGAIN);
            }
            Err(e) if e == EPIPE => {
                let e = if flags & MSG_NOSIGNAL == 0 {
                    self.note_write_error(fd, e)
                } else {
                    e
                };
                return_error(state, e);
            }
            Err(e) => return_error(state, e),
        }
    }

    fn net_recvmsg_once(&mut self, fd: i32, msg_ptr: u64, flags: i32) -> Result<usize, u64> {
        let ops = self.ensure_net_ops(fd)?;
        let msg = read_msghdr(self, msg_ptr)?;
        let iovs = read_iovs(self, msg.iov, msg.iovlen)?;
        let total = iovs
            .iter()
            .fold(0usize, |acc, (_, len)| acc.saturating_add(*len));
        if total > MAX_MSG_IO_BYTES {
            return Err(ENOMEM);
        }
        let mut tmp = vec![0u8; total];
        let (n, source) = ops
            .borrow_mut()
            .recvfrom(&mut tmp, flags | msg.flags)
            .map_err(verr)?;
        let mut remaining = n.min(tmp.len());
        let mut out_off = 0usize;
        for (base, len) in &iovs {
            if remaining == 0 {
                break;
            }
            let take = remaining.min(*len);
            if take > 0
                && (*base == 0
                    || !self
                        .memory
                        .write_bytes(*base, &tmp[out_off..out_off + take]))
            {
                return Err(EFAULT);
            }
            out_off += take;
            remaining -= take;
        }
        let mut namelen = msg.namelen;
        if msg.name != 0 {
            let source = source.unwrap_or_else(|| unspecified(ops.borrow().domain()));
            namelen = write_sockaddr_value(self, msg.name, msg.namelen, source)?;
        }
        if msg.control != 0 && msg.controllen > 0 && !self.memory.write_u32(msg_ptr + 40, 0) {
            return Err(EFAULT);
        }
        if msg.name != 0 && !self.memory.write_u32(msg_ptr + 8, namelen) {
            return Err(EFAULT);
        }
        let msg_flags: i32 = if n > total { MSG_TRUNC } else { 0 };
        if !self.memory.write_u32(msg_ptr + 44, msg_flags as u32) {
            return Err(EFAULT);
        }
        Ok(n)
    }

    pub(crate) fn net_sys_recvmsg(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let msg_ptr = state.x[1];
        let flags = state.x[2] as i32;
        match self.net_recvmsg_once(fd, msg_ptr, flags) {
            Ok(n) => return_value(state, n as u64),
            Err(e) if e == EAGAIN => {
                if self.block_net(
                    state,
                    fd,
                    flags,
                    NetWaitOp::RecvMsg {
                        msg: msg_ptr,
                        flags,
                    },
                ) {
                    return;
                }
                return_error(state, EAGAIN);
            }
            Err(e) => return_error(state, e),
        }
    }

    // -- blocking wait integration -----------------------------------------

    pub(crate) fn net_wait_ready(&mut self, ctx: &NetWaitCtx) -> bool {
        let Some(vfs) = self.vfs.as_ref() else {
            return true;
        };
        if !vfs.is_open(ctx.fd) {
            return true;
        }
        let Ok(Some(ops)) = vfs.net_ops(ctx.fd) else {
            return true;
        };
        let poll = ops.borrow().poll();
        match &ctx.op {
            NetWaitOp::Accept { .. } | NetWaitOp::RecvFrom { .. } | NetWaitOp::RecvMsg { .. } => {
                poll.readable || poll.err
            }
            NetWaitOp::Write { .. } | NetWaitOp::SendTo { .. } | NetWaitOp::SendMsg { .. } => {
                poll.writable || poll.err || poll.hup
            }
        }
    }

    pub(crate) fn resume_net_wait(
        &mut self,
        ctx: &NetWaitCtx,
        wake: WaitWake,
        state: &mut GuestState,
    ) {
        if matches!(wake, WaitWake::Interrupted | WaitWake::Terminated) {
            return_error(state, EINTR);
            return;
        }
        if wake == WaitWake::Timeout {
            return_error(state, EAGAIN);
            return;
        }
        let result = match &ctx.op {
            NetWaitOp::Accept { addr_ptr, len_ptr } => self
                .net_accept_once(ctx.fd, *addr_ptr, *len_ptr)
                .map(|n| n as u64),
            NetWaitOp::RecvFrom {
                buf,
                len,
                flags,
                from,
                fromlen,
            } => self
                .net_read_once(ctx.fd, *buf, *len, *flags, *from, *fromlen)
                .map(|n| n as u64),
            NetWaitOp::RecvMsg { msg, flags } => self
                .net_recvmsg_once(ctx.fd, *msg, *flags)
                .map(|n| n as u64),
            NetWaitOp::Write { buf, len } => {
                self.net_write_once(ctx.fd, *buf, *len).map(|n| n as u64)
            }
            NetWaitOp::SendTo {
                buf,
                len,
                flags,
                dest,
            } => self
                .net_sendto_once(ctx.fd, *buf, *len, *flags, *dest)
                .map(|n| n as u64),
            NetWaitOp::SendMsg { msg, flags } => self
                .net_sendmsg_once(ctx.fd, *msg, *flags)
                .map(|n| n as u64),
        };
        match result {
            Ok(n) => return_value(state, n),
            Err(e) if e == EPIPE => {
                let sigpipe = match &ctx.op {
                    NetWaitOp::SendTo { flags, .. } | NetWaitOp::SendMsg { flags, .. } => {
                        *flags & MSG_NOSIGNAL == 0
                    }
                    _ => true,
                };
                let e = if sigpipe {
                    self.note_write_error(ctx.fd, e)
                } else {
                    e
                };
                return_error(state, e);
            }
            Err(e) => return_error(state, e),
        }
    }

    pub(crate) fn net_sync_nosigpipe(&mut self, fd: i32, on: bool) {
        let ops = self
            .vfs
            .as_ref()
            .and_then(|vfs| vfs.net_ops(fd).ok())
            .flatten();
        if let Some(ops) = ops {
            let value = i32::from(on).to_le_bytes();
            let _ = ops
                .borrow_mut()
                .setsockopt(SOL_SOCKET, SO_NOSIGPIPE, &value);
        }
    }

    // -- interface ioctls ---------------------------------------------------

    fn read_ifreq_name(kernel: &Kernel, arg: u64) -> Result<([u8; 16], String, u64), u64> {
        if arg == 0 {
            return Err(EFAULT);
        }
        let bytes = kernel.memory.read_bytes(arg, 32).ok_or(EFAULT)?;
        let mut name_buf = [0u8; 16];
        name_buf.copy_from_slice(&bytes[..16]);
        let end = name_buf.iter().position(|&b| b == 0).unwrap_or(16);
        let name = String::from_utf8_lossy(&name_buf[..end]).into_owned();
        Ok((name_buf, name, arg))
    }

    fn write_ifreq(
        kernel: &mut Kernel,
        arg: u64,
        name_buf: &[u8; 16],
        payload: &[u8],
    ) -> Result<(), u64> {
        let mut out = vec![0u8; 32];
        out[..16].copy_from_slice(name_buf);
        let n = payload.len().min(16);
        out[16..16 + n].copy_from_slice(&payload[..n]);
        if kernel.memory.write_bytes(arg, &out) {
            Ok(())
        } else {
            Err(EFAULT)
        }
    }

    pub(crate) fn net_ioctl(&mut self, req: u64, arg: u64, state: &mut GuestState) -> bool {
        let known = matches!(
            req,
            SIOCGIFCONF
                | SIOCGIFFLAGS
                | SIOCSIFFLAGS
                | SIOCGIFADDR
                | SIOCGIFDSTADDR
                | SIOCGIFBRDADDR
                | SIOCGIFNETMASK
                | SIOCGIFMTU
                | SIOCGIFLLADDR
                | SIOCGIFHWADDR
                | SIOCGIFINDEX
                | SIOCGIFMEDIA
                | SIOCGIFXMEDIA
                | SIOCGIFPHYS
                | SIOCGIFMETRIC
                | SIOCGIFCAP
                | SIOCGIFDEVMTU
                | SIOCGIFWAKEFLAGS
                | SIOCGIFSTATUS
        );
        if !known {
            return false;
        }
        let result: Result<(), u64> = (|| match req {
            SIOCGIFCONF => {
                let ifconf = if arg == 0 {
                    return Err(EFAULT);
                } else {
                    self.memory.read_bytes(arg, 16).ok_or(EFAULT)?.to_vec()
                };
                let ifc_len = le_i32(&ifconf, 0);
                let buf_ptr = le_u64(&ifconf, 8);
                if ifc_len < 0 {
                    return Err(EINVAL);
                }
                let mut entries = Vec::new();
                if let Some(lo) = config::find_iface(&self.net.core.borrow(), "lo0")
                    && let Some((addr, _mask, _brd)) = lo.v4
                {
                    let mut entry = vec![0u8; 32];
                    entry[..4].copy_from_slice(b"lo0\0");
                    entry[16..32].copy_from_slice(&config::encode_v4(addr, 0));
                    entries.extend_from_slice(&entry);
                }
                let total = entries.len();
                if buf_ptr == 0 {
                    if !self.memory.write_u32(arg, total as u32) {
                        return Err(EFAULT);
                    }
                    return Ok(());
                }
                let cap = (ifc_len as usize) / 32 * 32;
                let n = cap.min(total);
                if n > 0 && !self.memory.write_bytes(buf_ptr, &entries[..n]) {
                    return Err(EFAULT);
                }
                if !self.memory.write_u32(arg, n as u32) {
                    return Err(EFAULT);
                }
                Ok(())
            }
            SIOCGIFFLAGS => {
                let (name_buf, name, _) = Self::read_ifreq_name(self, arg)?;
                let core = self.net.core.borrow();
                let iface = config::find_iface(&core, &name).ok_or(ENXIO)?;
                drop(core);
                Self::write_ifreq(self, arg, &name_buf, &iface.flags.to_le_bytes())
            }
            SIOCSIFFLAGS => {
                let (_, name, _) = Self::read_ifreq_name(self, arg)?;
                let bytes = self.memory.read_bytes(arg, 32).ok_or(EFAULT)?;
                let flags = u16::from_le_bytes([bytes[16], bytes[17]]);
                let mut core = self.net.core.borrow_mut();
                let iface = config::find_iface(&core, &name).ok_or(ENXIO)?;
                drop(core);
                if name == "lo0" {
                    core = self.net.core.borrow_mut();
                    core.lo_flags = flags | IFF_LOOPBACK;
                    Ok(())
                } else if iface.index == 2 {
                    Ok(())
                } else {
                    Err(ENXIO)
                }
            }
            SIOCGIFADDR | SIOCGIFDSTADDR | SIOCGIFBRDADDR | SIOCGIFNETMASK => {
                let (name_buf, name, _) = Self::read_ifreq_name(self, arg)?;
                let core = self.net.core.borrow();
                let iface = config::find_iface(&core, &name).ok_or(ENXIO)?;
                let Some((addr, mask, brd)) = iface.v4 else {
                    return Err(EADDRNOTAVAIL);
                };
                let chosen = match req {
                    SIOCGIFADDR | SIOCGIFDSTADDR => addr,
                    SIOCGIFNETMASK => mask,
                    _ => brd,
                };
                drop(core);
                let sa = config::encode_v4(chosen, 0);
                Self::write_ifreq(self, arg, &name_buf, &sa)
            }
            SIOCGIFMTU => {
                let (name_buf, name, _) = Self::read_ifreq_name(self, arg)?;
                let core = self.net.core.borrow();
                let iface = config::find_iface(&core, &name).ok_or(ENXIO)?;
                drop(core);
                Self::write_ifreq(self, arg, &name_buf, &iface.mtu.to_le_bytes())
            }
            SIOCGIFLLADDR => {
                let (name_buf, name, _) = Self::read_ifreq_name(self, arg)?;
                let core = self.net.core.borrow();
                let iface = config::find_iface(&core, &name).ok_or(ENXIO)?;
                drop(core);
                let Some(mac) = iface.mac else {
                    return Err(EADDRNOTAVAIL);
                };
                let mut sa = vec![0u8; 16];
                sa[0] = 6;
                sa[1] = AF_LINK as u8;
                sa[2..8].copy_from_slice(&mac);
                Self::write_ifreq(self, arg, &name_buf, &sa)
            }
            SIOCGIFHWADDR => {
                let (name_buf, name, _) = Self::read_ifreq_name(self, arg)?;
                let core = self.net.core.borrow();
                let iface = config::find_iface(&core, &name).ok_or(ENXIO)?;
                drop(core);
                let mac = iface.mac.unwrap_or([0u8; 6]);
                let mut sa = vec![0u8; 16];
                sa[0] = 6;
                sa[1] = AF_LINK as u8;
                sa[2..8].copy_from_slice(&mac);
                Self::write_ifreq(self, arg, &name_buf, &sa)
            }
            SIOCGIFINDEX => {
                let (name_buf, name, _) = Self::read_ifreq_name(self, arg)?;
                let core = self.net.core.borrow();
                let iface = config::find_iface(&core, &name).ok_or(ENXIO)?;
                drop(core);
                Self::write_ifreq(self, arg, &name_buf, &u32::from(iface.index).to_le_bytes())
            }
            SIOCGIFMEDIA | SIOCGIFXMEDIA => {
                let (name_buf, name, _) = Self::read_ifreq_name(self, arg)?;
                let core = self.net.core.borrow();
                let iface = config::find_iface(&core, &name).ok_or(ENXIO)?;
                drop(core);
                // struct ifmediareq (pack(4)): name[16], current, mask,
                // status, active, count, pointer -> 44 bytes.
                let current: i32 = if iface.index == 2 { 0x20 } else { 0 }; // IFM_ETHER
                let mut out = vec![0u8; 44];
                out[..16].copy_from_slice(&name_buf);
                out[16..20].copy_from_slice(&current.to_le_bytes());
                out[20..24].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
                out[24..28].copy_from_slice(&3u32.to_le_bytes()); // AVALID|ACTIVE
                out[28..32].copy_from_slice(&current.to_le_bytes());
                out[32..36].copy_from_slice(&0u32.to_le_bytes());
                // ifm_ulist pointer at offset 36 (pack(4)) left NULL.
                if self.memory.write_bytes(arg, &out) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            SIOCGIFPHYS => {
                let (name_buf, name, _) = Self::read_ifreq_name(self, arg)?;
                let core = self.net.core.borrow();
                let iface = config::find_iface(&core, &name).ok_or(ENXIO)?;
                drop(core);
                let phys: i32 = if iface.index == 2 { 0x20 } else { 0 };
                Self::write_ifreq(self, arg, &name_buf, &phys.to_le_bytes())
            }
            SIOCGIFMETRIC => {
                let (name_buf, name, _) = Self::read_ifreq_name(self, arg)?;
                let core = self.net.core.borrow();
                let iface = config::find_iface(&core, &name).ok_or(ENXIO)?;
                drop(core);
                let metric: i32 = if iface.index == 1 { 0 } else { 1 };
                Self::write_ifreq(self, arg, &name_buf, &metric.to_le_bytes())
            }
            SIOCGIFCAP => {
                let (name_buf, name, _) = Self::read_ifreq_name(self, arg)?;
                let core = self.net.core.borrow();
                let _iface = config::find_iface(&core, &name).ok_or(ENXIO)?;
                drop(core);
                Self::write_ifreq(self, arg, &name_buf, &[0u8; 8])
            }
            SIOCGIFDEVMTU => {
                let (name_buf, name, _) = Self::read_ifreq_name(self, arg)?;
                let core = self.net.core.borrow();
                let iface = config::find_iface(&core, &name).ok_or(ENXIO)?;
                drop(core);
                let mut payload = [0u8; 12];
                let min_mtu = if iface.index == 1 { iface.mtu } else { 1280 };
                payload[0..4].copy_from_slice(&iface.mtu.to_le_bytes());
                payload[4..8].copy_from_slice(&min_mtu.to_le_bytes());
                payload[8..12].copy_from_slice(&iface.mtu.to_le_bytes());
                Self::write_ifreq(self, arg, &name_buf, &payload)
            }
            SIOCGIFWAKEFLAGS => {
                let (name_buf, name, _) = Self::read_ifreq_name(self, arg)?;
                let core = self.net.core.borrow();
                let _iface = config::find_iface(&core, &name).ok_or(ENXIO)?;
                drop(core);
                Self::write_ifreq(self, arg, &name_buf, &0u32.to_le_bytes())
            }
            SIOCGIFSTATUS => {
                let (name_buf, name, _) = Self::read_ifreq_name(self, arg)?;
                let core = self.net.core.borrow();
                let _iface = config::find_iface(&core, &name).ok_or(ENXIO)?;
                drop(core);
                // struct ifstat { char ifs_name[16]; char ascii[801]; } = 817.
                let mut out = vec![0u8; 817];
                out[..16].copy_from_slice(&name_buf);
                if self.memory.write_bytes(arg, &out) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            _ => Err(ENOTTY),
        })();
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
        true
    }

    // -- sysctl surface -----------------------------------------------------

    pub(crate) fn net_sysctl_lookup(&self, mib: &[i32]) -> Option<Vec<u8>> {
        let i32v = |v: i32| v.to_le_bytes().to_vec();
        match mib {
            [4, 17, 0, af, op, ..] => {
                let arg = mib.get(5).copied().unwrap_or(0);
                let core = self.net.core.borrow();
                match *op {
                    NET_RT_IFLIST2 => Some(config::iflist2(&core, *af, arg)),
                    NET_RT_IFLIST => Some(config::iflist(&core, *af, arg)),
                    NET_RT_DUMP => Some(config::route_dump(*af)),
                    _ => None,
                }
            }
            // net.inet.*
            [4, 2, 0, 1] => Some(i32v(self.net.core.borrow().ip_forwarding)),
            [4, 2, 0, 2] => Some(i32v(0)), // sendredirects
            [4, 2, 0, 3] => Some(i32v(self.net.core.borrow().ip_ttl)),
            [4, 2, 0, 4] => Some(i32v(16384)), // default MTU
            [4, 2, 0, 14] => Some(i32v(0)),    // fastforwarding
            // net.inet.ip.portrange.* (synthetic OID ids)
            [4, 2, 0, 40] | [4, 2, 0, 42] | [4, 2, 0, 44] => Some(i32v(49152)),
            [4, 2, 0, 41] | [4, 2, 0, 43] | [4, 2, 0, 45] => Some(i32v(65535)),
            [4, 2, 0, 46] => Some(i32v(0)),
            [4, 2, 6, 1] => Some(i32v(self.net.core.borrow().tcp_do_rfc1323)),
            [4, 2, 6, 2] => Some(i32v(self.net.core.borrow().tcp_rfc1644)),
            [4, 2, 6, 3] => Some(i32v(self.net.core.borrow().tcp_mssdflt)),
            [4, 2, 6, 5] => Some(i32v(self.net.core.borrow().tcp_rttdflt)),
            [4, 2, 6, 6] => Some(i32v(self.net.core.borrow().tcp_keepidle)),
            [4, 2, 6, 7] => Some(i32v(self.net.core.borrow().tcp_keepintvl)),
            [4, 2, 6, 8] => Some(i32v(self.net.core.borrow().tcp_sendspace)),
            [4, 2, 6, 9] => Some(i32v(self.net.core.borrow().tcp_recvspace)),
            [4, 2, 6, 10] => Some(i32v(self.net.core.borrow().tcp_keepinit)),
            [4, 2, 6, 12] => Some(i32v(self.net.core.borrow().tcp_delack)),
            [4, 2, 6, 13] => Some(i32v(self.net.core.borrow().tcp_v6mssdflt)),
            // Loopback PCB snapshots (empty but well-formed xinpgen header).
            [4, 2, 6, 11] | [4, 2, 6, 100] | [4, 2, 6, 101] | [4, 30, 6, 100] => {
                Some(config::pcblist_n())
            }
            [4, 2, 17, 2] => Some(i32v(1)),           // udp checksum
            [4, 2, 17, 3] => Some(i32v(9216)),        // udp maxdgram
            [4, 2, 17, 4] => Some(i32v(196724)),      // udp recvspace
            [4, 2, 17, 5] | [4, 2, 17, 100] | [4, 2, 17, 101] | [4, 30, 17, 100] => {
                Some(config::pcblist_n())
            }
            // net.inet6.*
            [4, 30, 41, 1] => Some(i32v(self.net.core.borrow().ip6_forwarding)),
            [4, 30, 41, 3] => Some(i32v(self.net.core.borrow().ip6_hlim)),
            [4, 30, 41, 24] => Some(i32v(1)), // v6only
            _ => None,
        }
    }

    pub(crate) fn net_sysctl_write(
        &mut self,
        mib: &[i32],
        data: &[u8],
        launchd_allowed: bool,
    ) -> Option<Result<(), u64>> {
        match mib {
            [4, 2, 0, 1] | [4, 30, 41, 1] => {
                if !launchd_allowed {
                    return Some(Err(EPERM));
                }
                if data.len() < 4 {
                    return Some(Err(EINVAL));
                }
                let v = i32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                if v != 0 && v != 1 {
                    return Some(Err(EINVAL));
                }
                let mut core = self.net.core.borrow_mut();
                if mib[1] == 2 {
                    core.ip_forwarding = v;
                } else {
                    core.ip6_forwarding = v;
                }
                Some(Ok(()))
            }
            _ => None,
        }
    }
}
