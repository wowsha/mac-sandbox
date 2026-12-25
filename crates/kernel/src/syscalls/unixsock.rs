//! `AF_UNIX` socket syscalls: `bind`, `connect`, `listen`, `accept`,
//! `getsockname`/`getpeername`, `sendto`/`recvfrom`, and `sendmsg`/`recvmsg`.
//!
//! The VFS owns the socket namespace, bounded stream/datagram buffers and
//! readiness state; this module translates guest memory layouts (`sockaddr_un`,
//! `msghdr`, `iovec`) and syscall arguments. `SCM_RIGHTS` descriptor passing
//! is parsed and reported as unsupported (`EOPNOTSUPP`) rather than silently
//! dropped; data-path control messages currently carry no fd array.

use macsandbox_arch::GuestState;

use super::{return_error, return_value};
use crate::abi::*;
use crate::Kernel;
use macsandbox_vfs::VfsError;

const SOCKADDR_UN_SIZE: usize = 106;
const MSGHDR_SIZE: usize = 48;
const IOV_SIZE: usize = 16;
const IOV_MAX: i32 = 1024;
const MAX_MSG_IO_BYTES: usize = 16 * 1024 * 1024;

fn err(e: VfsError) -> u64 {
    e.errno()
}

fn check_socket_fd(kernel: &Kernel, fd: i32) -> Result<(), u64> {
    if fd < 0 {
        return Err(EBADF);
    }
    if fd < 3 {
        return Err(ENOTSOCK);
    }
    match kernel.vfs.as_ref() {
        Some(vfs) if vfs.is_open(fd) => Ok(()),
        _ => Err(EBADF),
    }
}

/// Parses a guest `struct sockaddr_un`. `namelen` is the syscall length; XNU
/// forces `sa_len` to this value, so the `sun_len` byte is ignored.
fn read_sockaddr_un(kernel: &Kernel, addr: u64, namelen: u32) -> Result<String, u64> {
    let len = namelen as usize;
    if len < 2 {
        return Err(EINVAL);
    }
    if len > SOCK_MAXADDRLEN {
        return Err(ENAMETOOLONG);
    }
    if addr == 0 {
        return Err(EFAULT);
    }
    let bytes = kernel.memory.read_bytes(addr, len).ok_or(EFAULT)?;
    let family = bytes[1] as i32;
    if family != AF_UNIX {
        return Err(EAFNOSUPPORT);
    }
    let end = len.min(SOCKADDR_UN_SIZE);
    if end <= 2 {
        return Err(EINVAL);
    }
    let path_bytes = &bytes[2..end];
    let path_end = path_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(path_bytes.len());
    if path_end == 0 {
        return Err(EINVAL);
    }
    if path_end > 103 {
        return Err(ENAMETOOLONG);
    }
    String::from_utf8(path_bytes[..path_end].to_vec()).map_err(|_| EINVAL)
}

fn encode_sockaddr_un(name: Option<&str>) -> Vec<u8> {
    match name {
        Some(path) => {
            let pb = path.as_bytes();
            let plen = pb.len().min(103);
            let total = (2 + plen + 1).min(SOCKADDR_UN_SIZE);
            let mut out = vec![0u8; total];
            out[0] = total as u8;
            out[1] = AF_UNIX as u8;
            out[2..2 + plen].copy_from_slice(&pb[..plen]);
            out
        }
        None => {
            let mut out = vec![0u8; 16];
            out[0] = 16;
            out[1] = AF_UNIX as u8;
            out
        }
    }
}

fn write_sockaddr_result(
    kernel: &mut Kernel,
    addr_ptr: u64,
    len_ptr: u64,
    name: Option<&str>,
) -> Result<(), u64> {
    if len_ptr == 0 {
        if addr_ptr == 0 {
            return Ok(());
        }
        return Err(EFAULT);
    }
    let capacity = kernel.memory.read_u32(len_ptr).ok_or(EFAULT)? as usize;
    let bytes = encode_sockaddr_un(name);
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
    name: Option<&str>,
) -> Result<u32, u64> {
    let bytes = encode_sockaddr_un(name);
    if addr_ptr != 0 && capacity > 0 {
        let n = (capacity as usize).min(bytes.len());
        if !kernel.memory.write_bytes(addr_ptr, &bytes[..n]) {
            return Err(EFAULT);
        }
    }
    Ok(bytes.len() as u32)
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
    let u64_at = |off: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&bytes[off..off + 8]);
        u64::from_le_bytes(b)
    };
    let u32_at = |off: usize| {
        let mut b = [0u8; 4];
        b.copy_from_slice(&bytes[off..off + 4]);
        u32::from_le_bytes(b)
    };
    Ok(MsgHdr {
        name: u64_at(0),
        namelen: u32_at(8),
        iov: u64_at(16),
        iovlen: u32_at(24) as i32,
        control: u64_at(32),
        controllen: u32_at(40),
        flags: u32_at(44) as i32,
    })
}

fn read_iovs(kernel: &Kernel, ptr: u64, iovlen: i32) -> Result<Vec<(u64, usize)>, u64> {
    if iovlen < 0 {
        return Err(EINVAL);
    }
    if iovlen > IOV_MAX {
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
        let mut b = [0u8; 8];
        b.copy_from_slice(&bytes[off..off + 8]);
        let base = u64::from_le_bytes(b);
        b.copy_from_slice(&bytes[off + 8..off + 16]);
        let len_u64 = u64::from_le_bytes(b);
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
    for &(_, len) in iovs {
        total = total.checked_add(len).ok_or(EINVAL)?;
        if total > MAX_MSG_IO_BYTES {
            return Err(ENOMEM);
        }
    }
    let mut out = Vec::with_capacity(total);
    for &(base, len) in iovs {
        if len == 0 {
            continue;
        }
        let bytes = kernel.memory.read_bytes(base, len).ok_or(EFAULT)?;
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

fn parse_control_fds(kernel: &Kernel, ptr: u64, len: u32) -> Result<Vec<i32>, u64> {
    let len = len as usize;
    if len == 0 {
        return Ok(Vec::new());
    }
    if ptr == 0 {
        return Err(EFAULT);
    }
    let bytes = kernel.memory.read_bytes(ptr, len).ok_or(EFAULT)?;
    if len < 12 {
        return Err(EINVAL);
    }
    let mut fds = Vec::new();
    let mut off = 0usize;
    while off + 12 <= len {
        let cmsg_len =
            u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
                as usize;
        let cmsg_level = i32::from_le_bytes([
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
        let cmsg_type = i32::from_le_bytes([
            bytes[off + 8],
            bytes[off + 9],
            bytes[off + 10],
            bytes[off + 11],
        ]);
        if cmsg_len < 12 || off + cmsg_len > len {
            return Err(EINVAL);
        }
        if cmsg_level == SOL_SOCKET && cmsg_type == SCM_RIGHTS {
            let payload = &bytes[off + 12..off + cmsg_len];
            if payload.len() % 4 != 0 {
                return Err(EINVAL);
            }
            for chunk in payload.as_chunks::<4>().0 {
                fds.push(i32::from_le_bytes(*chunk));
            }
        }
        let step = (cmsg_len + 3) & !3;
        if step == 0 {
            break;
        }
        off = off.saturating_add(step);
    }
    Ok(fds)
}

impl Kernel {
    /// `bind(104)`: `(fd, const struct sockaddr *addr, socklen_t len)`.
    pub(crate) fn sys_bind(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let addr_ptr = state.x[1];
        let namelen = state.x[2] as u32;
        if self.vfs.as_ref().is_some_and(|vfs| vfs.is_net_socket(fd)) {
            self.net_sys_bind(state);
            return;
        }
        let result: Result<(), u64> = (|| {
            check_socket_fd(self, fd)?;
            let path = read_sockaddr_un(self, addr_ptr, namelen)?;
            let vfs = self.vfs.as_mut().ok_or(EBADF)?;
            if crate::syslog::is_socket_path(&path) && vfs.is_datagram_socket(fd) {
                // Synthetic syslogd socket: keep VFS bookkeeping best-effort
                // (the path may be read-only/absent) and mark the descriptor
                // as a log sink so writes/sends are captured.
                let _ = vfs.bind(fd, &path);
                vfs.mark_log_sink(fd, &path).map_err(err)?;
                return Ok(());
            }
            vfs.bind(fd, &path).map_err(err)
        })();
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    /// `connect(98)`: `(fd, const struct sockaddr *addr, socklen_t len)`.
    pub(crate) fn sys_connect(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let addr_ptr = state.x[1];
        let namelen = state.x[2] as u32;
        if self.vfs.as_ref().is_some_and(|vfs| vfs.is_net_socket(fd)) {
            self.net_sys_connect(state);
            return;
        }
        let result: Result<(), u64> = (|| {
            check_socket_fd(self, fd)?;
            let path = read_sockaddr_un(self, addr_ptr, namelen)?;
            let vfs = self.vfs.as_mut().ok_or(EBADF)?;
            if crate::syslog::is_socket_path(&path) && vfs.is_datagram_socket(fd) {
                // Connecting to /var/run/syslog succeeds even when no real
                // syslogd/logd owns the socket; sends are routed to the
                // synthetic shared log ring instead.
                vfs.mark_log_sink(fd, &path).map_err(err)?;
                return Ok(());
            }
            vfs.connect(fd, &path).map_err(err)
        })();
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    /// `listen(106)`: `(fd, int backlog)`.
    pub(crate) fn sys_listen(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let backlog = state.x[1] as i32;
        if self.vfs.as_ref().is_some_and(|vfs| vfs.is_net_socket(fd)) {
            self.net_sys_listen(state);
            return;
        }
        let result: Result<(), u64> = (|| {
            check_socket_fd(self, fd)?;
            self.vfs
                .as_mut()
                .ok_or(EBADF)?
                .listen(fd, backlog)
                .map_err(err)
        })();
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    /// `accept(30)` / `accept_nocancel(404)`: `(fd, addr, addrlen)`.
    pub(crate) fn sys_accept(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let addr_ptr = state.x[1];
        let len_ptr = state.x[2];
        if self.vfs.as_ref().is_some_and(|vfs| vfs.is_net_socket(fd)) {
            self.net_sys_accept(state);
            return;
        }
        let accepted = (|| -> Result<(i32, Option<String>), u64> {
            check_socket_fd(self, fd)?;
            self.vfs
                .as_mut()
                .ok_or(EBADF)?
                .accept(fd)
                .map_err(err)
        })();
        let (newfd, peer) = match accepted {
            Ok(v) => v,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if (addr_ptr != 0 || len_ptr != 0)
            && let Err(e) = write_sockaddr_result(self, addr_ptr, len_ptr, peer.as_deref())
        {
            if let Some(vfs) = self.vfs.as_mut() {
                let _ = vfs.close(newfd);
            }
            return_error(state, e);
            return;
        }
        return_value(state, newfd as u64);
    }

    /// `getsockname(32)`: `(fd, addr, addrlen)`.
    pub(crate) fn sys_getsockname(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let addr_ptr = state.x[1];
        let len_ptr = state.x[2];
        if self.vfs.as_ref().is_some_and(|vfs| vfs.is_net_socket(fd)) {
            self.net_sys_getsockname(state);
            return;
        }
        let result: Result<Option<String>, u64> = (|| {
            check_socket_fd(self, fd)?;
            self.vfs
                .as_ref()
                .ok_or(EBADF)?
                .getsockname(fd)
                .map_err(err)
        })();
        let name = match result {
            Ok(name) => name,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        match write_sockaddr_result(self, addr_ptr, len_ptr, name.as_deref()) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    /// `getpeername(31)`: `(fd, addr, addrlen)`.
    pub(crate) fn sys_getpeername(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let addr_ptr = state.x[1];
        let len_ptr = state.x[2];
        if self.vfs.as_ref().is_some_and(|vfs| vfs.is_net_socket(fd)) {
            self.net_sys_getpeername(state);
            return;
        }
        let result: Result<Option<String>, u64> = (|| {
            check_socket_fd(self, fd)?;
            self.vfs
                .as_ref()
                .ok_or(EBADF)?
                .getpeername(fd)
                .map_err(err)
        })();
        let name = match result {
            Ok(name) => name,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        match write_sockaddr_result(self, addr_ptr, len_ptr, name.as_deref()) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    /// `sendto(133)` / `sendto_nocancel(413)`:
    /// `(fd, buf, len, flags, to, tolen)`.
    pub(crate) fn sys_sendto(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let buf_ptr = state.x[1];
        let len_raw = state.x[2];
        let flags = state.x[3] as i32;
        let to_ptr = state.x[4];
        let to_len = state.x[5] as u32;
        if self.vfs.as_ref().is_some_and(|vfs| vfs.is_net_socket(fd)) {
            self.net_sys_sendto(state);
            return;
        }
        let result: Result<usize, u64> = (|| {
            check_socket_fd(self, fd)?;
            let len = usize::try_from(len_raw).map_err(|_| EFAULT)?;
            if len > MAX_MSG_IO_BYTES {
                return Err(ENOMEM);
            }
            let data = if len == 0 {
                Vec::new()
            } else {
                self.memory.read_bytes(buf_ptr, len).ok_or(EFAULT)?.to_vec()
            };
            let dest = if to_ptr != 0 && to_len != 0 {
                Some(read_sockaddr_un(self, to_ptr, to_len)?)
            } else {
                None
            };
            let vfs = self.vfs.as_mut().ok_or(EBADF)?;
            let sink_fd = vfs.is_log_sink(fd);
            let dest_log = dest
                .as_deref()
                .is_some_and(crate::syslog::is_socket_path);
            if (sink_fd || dest_log) && (sink_fd || vfs.is_datagram_socket(fd)) {
                self.capture_log_datagram(&data);
                return Ok(len);
            }
            vfs.send(fd, &data, flags, dest.as_deref()).map_err(err)
        })();
        match result {
            Ok(n) => return_value(state, n as u64),
            Err(e) => {
                let e = if e == EPIPE && flags & MSG_NOSIGNAL == 0 {
                    self.note_write_error(fd, e)
                } else {
                    e
                };
                return_error(state, e);
            }
        }
    }

    /// `recvfrom(29)` / `recvfrom_nocancel(403)`:
    /// `(fd, buf, len, flags, from, fromlen)`.
    pub(crate) fn sys_recvfrom(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let buf_ptr = state.x[1];
        let len_raw = state.x[2];
        let flags = state.x[3] as i32;
        let from_ptr = state.x[4];
        let fromlen_ptr = state.x[5];
        if self.vfs.as_ref().is_some_and(|vfs| vfs.is_net_socket(fd)) {
            self.net_sys_recvfrom(state);
            return;
        }
        let result: Result<usize, u64> = (|| {
            check_socket_fd(self, fd)?;
            let len = usize::try_from(len_raw).map_err(|_| EFAULT)?;
            if len > 0 && !self.memory.is_mapped(buf_ptr, len) {
                return Err(EFAULT);
            }
            let want = len.min(MAX_MSG_IO_BYTES);
            let mut tmp = vec![0u8; want];
            let (n, source) = self
                .vfs
                .as_mut()
                .ok_or(EBADF)?
                .recv(fd, &mut tmp, flags)
                .map_err(err)?;
            if n > 0 && !self.memory.write_bytes(buf_ptr, &tmp[..n]) {
                return Err(EFAULT);
            }
            if from_ptr != 0 || fromlen_ptr != 0 {
                write_sockaddr_result(self, from_ptr, fromlen_ptr, source.as_deref())?;
            }
            Ok(n)
        })();
        match result {
            Ok(n) => return_value(state, n as u64),
            Err(e) => return_error(state, e),
        }
    }

    /// `sendmsg(28)` / `sendmsg_nocancel(402)`: `(fd, const struct msghdr *, flags)`.
    pub(crate) fn sys_sendmsg(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let msg_ptr = state.x[1];
        let flags = state.x[2] as i32;
        if self.vfs.as_ref().is_some_and(|vfs| vfs.is_net_socket(fd)) {
            self.net_sys_sendmsg(state);
            return;
        }
        let result: Result<usize, u64> = (|| {
            check_socket_fd(self, fd)?;
            let msg = read_msghdr(self, msg_ptr)?;
            let ctrl_fds = parse_control_fds(self, msg.control, msg.controllen)?;
            let iovs = read_iovs(self, msg.iov, msg.iovlen)?;
            let data = gather_iovs(self, &iovs)?;
            let dest = if msg.name != 0 && msg.namelen != 0 {
                Some(read_sockaddr_un(self, msg.name, msg.namelen)?)
            } else {
                None
            };
            let sink_fd = self.vfs.as_ref().is_some_and(|vfs| vfs.is_log_sink(fd));
            let dest_log = dest
                .as_deref()
                .is_some_and(crate::syslog::is_socket_path);
            if (sink_fd || dest_log)
                && (sink_fd
                    || self
                        .vfs
                        .as_ref()
                        .is_some_and(|vfs| vfs.is_datagram_socket(fd)))
            {
                if let Some(vfs) = self.vfs.as_mut() {
                    for ctrl_fd in &ctrl_fds {
                        let _ = vfs.close(*ctrl_fd);
                    }
                }
                self.capture_log_datagram(&data);
                return Ok(data.len());
            }
            self.vfs
                .as_mut()
                .ok_or(EBADF)?
                .send_with_fds(fd, &data, flags, dest.as_deref(), &ctrl_fds)
                .map_err(err)
        })();
        match result {
            Ok(n) => return_value(state, n as u64),
            Err(e) => {
                let e = if e == EPIPE && flags & MSG_NOSIGNAL == 0 {
                    self.note_write_error(fd, e)
                } else {
                    e
                };
                return_error(state, e);
            }
        }
    }

    /// `recvmsg(27)` / `recvmsg_nocancel(401)`: `(fd, struct msghdr *, flags)`.
    pub(crate) fn sys_recvmsg(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let msg_ptr = state.x[1];
        let flags = state.x[2] as i32;
        if self.vfs.as_ref().is_some_and(|vfs| vfs.is_net_socket(fd)) {
            self.net_sys_recvmsg(state);
            return;
        }
        let result: Result<usize, u64> = (|| {
            check_socket_fd(self, fd)?;
            let msg = read_msghdr(self, msg_ptr)?;
            let iovs = read_iovs(self, msg.iov, msg.iovlen)?;
            let total = iovs
                .iter()
                .fold(0usize, |acc, &(_, len)| acc.saturating_add(len));
            if total > MAX_MSG_IO_BYTES {
                return Err(ENOMEM);
            }
            let mut tmp = vec![0u8; total];
            let want_fds = msg.control != 0 && msg.controllen > 0;
            let (n, source, fds) = self
                .vfs
                .as_mut()
                .ok_or(EBADF)?
                .recv_with_fds(fd, &mut tmp, flags | msg.flags, want_fds)
                .map_err(err)?;
            let mut remaining = n;
            let mut out_off = 0usize;
            for &(base, len) in &iovs {
                if remaining == 0 {
                    break;
                }
                let take = remaining.min(len);
                if take > 0
                    && !self
                        .memory
                        .write_bytes(base, &tmp[out_off..out_off + take])
                {
                    return Err(EFAULT);
                }
                out_off += take;
                remaining -= take;
            }
            let mut namelen = msg.namelen;
            if msg.name != 0 {
                namelen = write_sockaddr_value(self, msg.name, msg.namelen, source.as_deref())?;
            }
            if msg.control != 0 && msg.controllen > 0 {
                if fds.is_empty() {
                    if !self.memory.write_u32(msg_ptr + 40, 0) {
                        return Err(EFAULT);
                    }
                } else {
                    let cmsg_len = 12 + 4 * fds.len();
                    let needed = (cmsg_len + 3) & !3;
                    if msg.control == 0 || (msg.controllen as usize) < needed {
                        if let Some(vfs) = self.vfs.as_mut() {
                            for fd in &fds {
                                let _ = vfs.close(*fd);
                            }
                        }
                        let _ = self.memory.write_u32(msg_ptr + 44, (msg.flags as u32) | (MSG_CTRUNC as u32));
                        let _ = self.memory.write_u32(msg_ptr + 40, 0);
                    } else {
                        let mut ctrl = vec![0u8; needed];
                        ctrl[0..4].copy_from_slice(&(cmsg_len as u32).to_le_bytes());
                        ctrl[4..8].copy_from_slice(&(SOL_SOCKET as u32).to_le_bytes());
                        ctrl[8..12].copy_from_slice(&(SCM_RIGHTS as u32).to_le_bytes());
                        for (i, fd) in fds.iter().enumerate() {
                            ctrl[12 + i * 4..16 + i * 4].copy_from_slice(&fd.to_le_bytes());
                        }
                        if !self.memory.write_bytes(msg.control, &ctrl) {
                            if let Some(vfs) = self.vfs.as_mut() {
                                for fd in &fds {
                                    let _ = vfs.close(*fd);
                                }
                            }
                            return Err(EFAULT);
                        }
                        if !self.memory.write_u32(msg_ptr + 40, needed as u32) {
                            return Err(EFAULT);
                        }
                    }
                }
            } else if !fds.is_empty()
                && let Some(vfs) = self.vfs.as_mut()
            {
                for fd in &fds {
                    let _ = vfs.close(*fd);
                }
            }
            if msg.name != 0 && !self.memory.write_u32(msg_ptr + 8, namelen) {
                return Err(EFAULT);
            }
            Ok(n)
        })();
        match result {
            Ok(n) => return_value(state, n as u64),
            Err(e) => return_error(state, e),
        }
    }
}
