//! Small bounds-checked readers shared by the Mach-O parsers.

pub(crate) fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let bytes = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

pub(crate) fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let bytes = data.get(off..off.checked_add(4)?)?;
    let mut b = [0u8; 4];
    b.copy_from_slice(bytes);
    Some(u32::from_le_bytes(b))
}

pub(crate) fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let bytes = data.get(off..off.checked_add(4)?)?;
    let mut b = [0u8; 4];
    b.copy_from_slice(bytes);
    Some(u32::from_be_bytes(b))
}

pub(crate) fn read_u64(data: &[u8], off: usize) -> Option<u64> {
    let bytes = data.get(off..off.checked_add(8)?)?;
    let mut b = [0u8; 8];
    b.copy_from_slice(bytes);
    Some(u64::from_le_bytes(b))
}

pub(crate) fn read_u64_be(data: &[u8], off: usize) -> Option<u64> {
    let bytes = data.get(off..off.checked_add(8)?)?;
    let mut b = [0u8; 8];
    b.copy_from_slice(bytes);
    Some(u64::from_be_bytes(b))
}

/// Reads an unsigned LEB128 value starting at `*pos` and advances `*pos`.
///
/// Returns `None` on truncation or if the encoding does not fit in a `u64`.
pub(crate) fn read_uleb128(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *data.get(*pos)?;
        *pos += 1;
        let low = u64::from(byte & 0x7f);
        if shift >= 64 || (shift == 63 && low > 1) {
            return None;
        }
        result |= low << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
    }
}

/// Reads a NUL-terminated string starting at `start`.
///
/// Returns the lossily decoded text and the number of bytes consumed including
/// the terminating NUL, or `None` if there is no NUL before the end of `data`.
pub(crate) fn read_cstr(data: &[u8], start: usize) -> Option<(String, usize)> {
    let tail = data.get(start..)?;
    let len = tail.iter().position(|&b| b == 0)?;
    Some((String::from_utf8_lossy(&tail[..len]).into_owned(), len + 1))
}

/// Decodes a fixed-size, NUL-padded name field such as `segname[16]`.
pub(crate) fn fixed_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}
