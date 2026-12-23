//! Small guest-memory codec helpers shared by the filesystem syscall modules.

use crate::Kernel;

pub(crate) fn read_bytes(kernel: &Kernel, addr: u64, len: usize) -> Result<Vec<u8>, u64> {
    if addr == 0 {
        return Err(crate::abi::EFAULT);
    }
    kernel
        .memory
        .read_bytes(addr, len)
        .map(|s| s.to_vec())
        .ok_or(crate::abi::EFAULT)
}

pub(crate) fn write_bytes(kernel: &mut Kernel, addr: u64, data: &[u8]) -> Result<(), u64> {
    if addr == 0 || (!data.is_empty() && !kernel.memory.is_mapped(addr, data.len())) {
        return Err(crate::abi::EFAULT);
    }
    if kernel.memory.write_bytes(addr, data) {
        Ok(())
    } else {
        Err(crate::abi::EFAULT)
    }
}

pub(crate) fn get_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

pub(crate) fn get_i16(buf: &[u8], off: usize) -> i16 {
    i16::from_le_bytes([buf[off], buf[off + 1]])
}

pub(crate) fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

pub(crate) fn get_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

pub(crate) fn get_u64(buf: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(b)
}

pub(crate) fn get_i64(buf: &[u8], off: usize) -> i64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    i64::from_le_bytes(b)
}

pub(crate) fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn put_i32(buf: &mut [u8], off: usize, v: i32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn put_i64(buf: &mut [u8], off: usize, v: i64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Reads an 8-byte scalar guest pointer argument.
pub(crate) fn read_u64_guest(kernel: &Kernel, addr: u64) -> Result<u64, u64> {
    Ok(get_u64(&read_bytes(kernel, addr, 8)?, 0))
}
