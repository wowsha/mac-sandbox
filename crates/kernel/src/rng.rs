//! Host CSPRNG used to satisfy `getentropy(500)`.
//!
//! On Windows this uses `BCryptGenRandom` with the system-preferred RNG; on
//! Unix hosts it reads `/dev/urandom`. Both are OS CSPRNGs. Failures are
//! reported to the caller (never a panic and never silent zeros).

/// Fills `buf` with cryptographically strong random bytes.
pub fn fill(buf: &mut [u8]) -> Result<(), String> {
    if buf.is_empty() {
        return Ok(());
    }
    imp::fill(buf)
}

#[cfg(windows)]
mod imp {
    use core::ffi::c_void;

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }

    /// `BCRYPT_USE_SYSTEM_PREFERRED_RNG`: let the OS pick the RNG algorithm.
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    pub(super) fn fill(buf: &mut [u8]) -> Result<(), String> {
        // `cbBuffer` is a ULONG; feed large requests in bounded chunks.
        for chunk in buf.chunks_mut(256) {
            // SAFETY: `chunk` is a valid writable buffer of `chunk.len()` bytes,
            // and a null algorithm handle is allowed with the system RNG flag.
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status != 0 {
                return Err(format!("BCryptGenRandom failed with status {status:#x}"));
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
mod imp {
    use std::io::Read;

    pub(super) fn fill(buf: &mut [u8]) -> Result<(), String> {
        let mut file =
            std::fs::File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
        file.read_exact(buf)
            .map_err(|e| format!("read /dev/urandom: {e}"))
    }
}
