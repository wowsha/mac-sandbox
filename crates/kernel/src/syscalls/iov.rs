//! Vectored I/O: `readv`/`writev` and `preadv` (including `_nocancel`).

use macsandbox_arch::GuestState;

use super::{return_error, return_value};
use crate::Kernel;
use crate::abi::*;

const IOV_MAX: usize = 1024;

impl Kernel {
    fn read_iovecs(&self, iov: u64, iovcnt: u64) -> Result<Vec<(u64, u64)>, u64> {
        if iovcnt > IOV_MAX as u64 {
            return Err(EINVAL);
        }
        if iovcnt == 0 {
            return Ok(Vec::new());
        }
        let count = iovcnt as usize;
        let bytes = self
            .memory
            .read_bytes(iov, count * 16)
            .ok_or(EFAULT)?;
        let mut out = Vec::with_capacity(count);
        for chunk in bytes.as_chunks::<16>().0 {
            let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
            let len = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            out.push((base, len));
        }
        Ok(out)
    }

    fn sys_readv_family(&mut self, state: &mut GuestState, pread: bool) {
        let fd = state.x[0];
        let iov = state.x[1];
        let iovcnt = state.x[2];
        let mut offset = state.x[3] as i64;
        let iovecs = match self.read_iovecs(iov, iovcnt) {
            Ok(v) => v,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let mut total: u64 = 0;
        for (base, len) in iovecs {
            if len == 0 {
                continue;
            }
            let mut call = GuestState::default();
            call.x[0] = fd;
            call.x[1] = base;
            call.x[2] = len;
            if pread {
                call.x[3] = offset as u64;
            }
            if pread {
                self.sys_pread(&mut call);
            } else {
                self.sys_read(&mut call);
            }
            if call.carry() {
                if total > 0 {
                    return_value(state, total);
                } else {
                    return_error(state, call.x[0]);
                }
                return;
            }
            let n = call.x[0];
            total = total.saturating_add(n);
            if pread {
                offset = offset.saturating_add(n as i64);
            }
            if n < len {
                break;
            }
        }
        return_value(state, total);
    }

    fn sys_writev_family(&mut self, state: &mut GuestState) {
        let fd = state.x[0];
        let iov = state.x[1];
        let iovcnt = state.x[2];
        let iovecs = match self.read_iovecs(iov, iovcnt) {
            Ok(v) => v,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if fd >= 3 && self.vfs.as_ref().is_some_and(|vfs| vfs.is_log_sink(fd as i32)) {
            let mut total: u64 = 0;
            let mut combined = Vec::new();
            for (base, len) in &iovecs {
                total = total.saturating_add(*len);
                let remaining = crate::syslog::MAX_LOG_PACKET.saturating_sub(combined.len());
                let take = (*len as usize).min(remaining);
                if take > 0 {
                    let Some(bytes) = self.memory.read_bytes(*base, take) else {
                        return_error(state, EFAULT);
                        return;
                    };
                    combined.extend_from_slice(bytes);
                }
            }
            if !combined.is_empty() {
                self.capture_log_datagram(&combined);
            }
            return_value(state, total);
            return;
        }
        let mut total: u64 = 0;
        for (base, len) in iovecs {
            if len == 0 {
                continue;
            }
            let mut call = GuestState::default();
            call.x[0] = fd;
            call.x[1] = base;
            call.x[2] = len;
            self.sys_write(&mut call);
            if call.carry() {
                if total > 0 {
                    return_value(state, total);
                } else {
                    return_error(state, call.x[0]);
                }
                return;
            }
            let n = call.x[0];
            total = total.saturating_add(n);
            if n < len {
                break;
            }
        }
        return_value(state, total);
    }

    pub(crate) fn sys_readv(&mut self, state: &mut GuestState) {
        self.sys_readv_family(state, false);
    }

    pub(crate) fn sys_writev(&mut self, state: &mut GuestState) {
        self.sys_writev_family(state);
    }

    pub(crate) fn sys_preadv(&mut self, state: &mut GuestState) {
        self.sys_readv_family(state, true);
    }
}
