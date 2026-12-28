//! Emulation of arm64 fallback instructions that the Eden Dynarmic frontend
//! leaves undecoded: ARMv8.1 LSE atomic memory operations, the arm64e
//! pointer-authentication and pointer-auth load/store instructions, ARMv8.4
//! flag evaluation (`SETF8`/`SETF16`), the `SB` speculation barrier, the
//! ARMv8.4 LRCPC2 unprivileged ordered load/store instructions, and the
//! `DC CVADP` cache-clean alias (`FEAT_DPB2`).
//!
//! Dynarmic's decoder tables comment out these encodings (the LSE atomics,
//! PAuth, SETF8/SETF16, SB, LRCPC2 and DPB2), so reaching any of them produces
//! an interpreter fallback.
//!
//! LSE atomics are executed through [`crate::lse_atomics`], which applies host
//! atomics directly to guest memory (x86-64 `LOCK` operations for 1–8 bytes
//! and `cmpxchg16b` for 16-byte `CASP`), so they are atomic with respect to
//! plain guest stores, `LDXR`/`STXR` and other processes sharing the memory.
//! All accesses are validated for permissions and FEAT_LSE2 placement (an
//! unaligned access must stay within one 16-byte aligned block) against
//! [`GuestMemory`] and fault instead of touching unmapped host memory.
//!
//! For PAuth, our model treats pointer signatures as opaque bits that are
//! never checked:
//!
//! * Sign instructions (`PACIA`/`PACDA`/`PAC*` hint forms and `PACGA`) are
//!   no-ops on pointer registers: a plain address stays plain.
//! * Authenticate and strip instructions (`AUT*`, `XPAC*`) clear only the
//!   signature field. On arm64e with user VA bits 46:0, code-pointer
//!   signatures occupy bits 63:56 and 54:47 (bit 55 is preserved), while data
//!   pointers use TBI so the top byte (63:56) is preserved as a tag and only
//!   bits 54:47 hold the signature. Preserving the top byte matters in
//!   particular for ObjC's `FAST_IS_RW_POINTER` bit 63, which survives
//!   `ptrauth_auth_data` + re-signing on real hardware.
//! * Branch/return forms (`BRAA`/`BLRAA`/`RETAA`) mask the target register and
//!   branch there.
//! * `LDRAA`/`LDRAB` authenticate the base register (strip signature bits),
//!   add the signed scaled immediate, and load the 64-bit value.
//! * `BTI` is a NOP.
//!
//! The remaining fallback instructions are integer-only:
//!
//! * `SETF8`/`SETF16` set N and Z from the low 8/16 bits of Rn, set
//!   `V = Rn<size> XOR Rn<size-1>` (bits 8/16 participate) and leave C
//!   unchanged.
//! * `SB` and `DC CVADP` are no-ops: speculation barriers have no
//!   architectural effect and cache-clean hints are unnecessary in a single
//!   coherent host address space. (`DC CVAP` is already decoded by Dynarmic.)
//! * `LDAPUR*`/`STLUR*` perform ordered (acquire/release) loads/stores with a
//!   signed 9-bit unscaled offset. Aligned accesses use host atomics through
//!   [`lse_atomics`]; unaligned accesses are permitted and byte-composed, and
//!   all accesses are range/alignment validated against [`GuestMemory`].
//!
//! This is the behavior described in `docs/research/m2-abi-notes.md` §7.4,
//! chosen so the JIT never raises a PAC failure and never needs Apple's
//! per-process keys.

use macsandbox_arch::GuestState;
use macsandbox_arch::state::{NZCV_C, NZCV_N, NZCV_V, NZCV_Z};
use macsandbox_kernel::{GuestMemory, PAGE_READ, PAGE_WRITE};

use crate::lse_atomics;

/// Canonicalization mask for a code/instruction pointer: preserve bit 55 and
/// the 47-bit user address (bits 46:0), clear the signature field (bits 63:56
/// and 54:47).
const CODE_PTR_MASK: u64 = 0x0080_7FFF_FFFF_FFFF;

/// Canonicalization mask for a data pointer: user data pointers use TBI, so a
/// PAC sign/auth preserves the top byte (bits 63:56) and bit 55, while the
/// signature occupies bits 54:47. Keeping the top byte preserves ObjC's
/// `FAST_IS_RW_POINTER` marker (bit 63) and pointer tags across re-signing.
const DATA_PTR_MASK: u64 = 0xFF80_7FFF_FFFF_FFFF;

/// Mask for translating a guest data address to the underlying mapping:
/// hardware TBI0 ignores bits 63:56 on user data accesses (TCR_EL1.B37=1,
/// TBID0: data-only), so tagged ObjC/libdispatch pointers must still resolve.
const DATA_ADDR_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF;

#[inline]
fn data_addr(addr: u64) -> u64 {
    addr & DATA_ADDR_MASK
}

/// Result of emulating one fallback instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EmulateOutcome {
    Emulated,
    MemoryFault(u64),
    Unsupported,
}

const fn pattern_mask(pattern: &str) -> u32 {
    // Pattern is written most-significant bit first (bit 31 .. bit 0).
    let bytes = pattern.as_bytes();
    let mut mask = 0u32;
    let mut index = 0;
    while index < 32 {
        let bit = 31 - index;
        let c = bytes[index];
        if c == b'0' || c == b'1' {
            mask |= 1u32 << bit;
        }
        index += 1;
    }
    mask
}

const fn pattern_value(pattern: &str) -> u32 {
    let bytes = pattern.as_bytes();
    let mut value = 0u32;
    let mut index = 0;
    while index < 32 {
        let bit = 31 - index;
        if bytes[index] == b'1' {
            value |= 1u32 << bit;
        }
        index += 1;
    }
    value
}

const fn matches(word: u32, pattern: &str) -> bool {
    (word & pattern_mask(pattern)) == pattern_value(pattern)
}

fn rd(word: u32) -> u8 {
    (word & 0x1f) as u8
}

fn rn(word: u32) -> u8 {
    ((word >> 5) & 0x1f) as u8
}

fn rm(word: u32) -> u8 {
    ((word >> 16) & 0x1f) as u8
}

fn branch(state: &mut GuestState, target: u64) {
    state.pc = target & CODE_PTR_MASK;
}

/// Executes one fallback instruction from `state` (whose PC is the address of
/// `word`).
pub(crate) fn emulate(
    state: &mut GuestState,
    memory: &mut GuestMemory,
    word: u32,
) -> EmulateOutcome {
    match emulate_inner(state, memory, word) {
        Ok(_) => EmulateOutcome::Emulated,
        Err(outcome) => outcome,
    }
}

#[cfg(test)]
fn read_sized(memory: &GuestMemory, addr: u64, size: u32) -> Result<u64, EmulateOutcome> {
    let bytes = 1usize << size;
    let addr = data_addr(addr);
    let slice = memory
        .read_bytes(addr, bytes)
        .ok_or(EmulateOutcome::MemoryFault(addr))?;
    let mut value = 0u64;
    for (i, &byte) in slice.iter().enumerate() {
        value |= u64::from(byte) << (8 * i);
    }
    Ok(value)
}

#[cfg(test)]
fn write_sized(
    memory: &mut GuestMemory,
    addr: u64,
    size: u32,
    value: u64,
) -> Result<(), EmulateOutcome> {
    let bytes = 1usize << size;
    let addr = data_addr(addr);
    let dst = memory
        .read_bytes_mut(addr, bytes)
        .ok_or(EmulateOutcome::MemoryFault(addr))?;
    let encoded = value.to_le_bytes();
    dst.copy_from_slice(&encoded[..bytes]);
    Ok(())
}

/// Validates an LSE memory access: permissions must include `required`
/// (`READ` for LDAPR, `READ|WRITE` for CAS/RMW/CASP) and a naturally
/// unaligned access must stay inside one 16-byte aligned block (FEAT_LSE2).
fn check_lse_range(
    memory: &GuestMemory,
    addr: u64,
    bytes: usize,
    required: u8,
) -> Result<(), EmulateOutcome> {
    debug_assert!(bytes.is_power_of_two());
    let addr = data_addr(addr);
    if addr & (bytes as u64 - 1) != 0 {
        let block_start = addr & !15;
        let block_end = block_start
            .checked_add(16)
            .ok_or(EmulateOutcome::MemoryFault(addr))?;
        let end = addr
            .checked_add(bytes as u64)
            .ok_or(EmulateOutcome::MemoryFault(addr))?;
        if end > block_end {
            return Err(EmulateOutcome::MemoryFault(addr));
        }
    }
    if !memory.validate_bits(addr, bytes as u64, required) {
        return Err(EmulateOutcome::MemoryFault(addr));
    }
    Ok(())
}

/// Validates read+write guest memory and returns a raw pointer for the atomic
/// helpers. Unaligned accesses must fit inside one 16-byte block.
fn checked_ptr_rw(
    memory: &mut GuestMemory,
    addr: u64,
    bytes: usize,
) -> Result<*mut u8, EmulateOutcome> {
    let addr = data_addr(addr);
    check_lse_range(memory, addr, bytes, PAGE_READ | PAGE_WRITE)?;
    let slice = memory
        .read_bytes_mut(addr, bytes)
        .ok_or(EmulateOutcome::MemoryFault(addr))?;
    Ok(slice.as_mut_ptr())
}

/// Validates readable guest memory and returns a raw pointer for LDAPR.
fn checked_ptr_ro(
    memory: &GuestMemory,
    addr: u64,
    bytes: usize,
) -> Result<*const u8, EmulateOutcome> {
    let addr = data_addr(addr);
    check_lse_range(memory, addr, bytes, PAGE_READ)?;
    let slice = memory
        .read_bytes(addr, bytes)
        .ok_or(EmulateOutcome::MemoryFault(addr))?;
    Ok(slice.as_ptr())
}

fn mask_for(size: u32) -> u64 {
    match size {
        0 => 0xff,
        1 => 0xffff,
        2 => 0xffff_ffff,
        _ => u64::MAX,
    }
}

/// Apple arm64e data pointers ignore the top byte for memory accesses (TBI).
const TBI_ADDR_MASK: u64 = 0x00ff_ffff_ffff_ffff;

fn base_addr(state: &GuestState, n: u8) -> u64 {
    let raw = if n == 31 { state.sp } else { state.reg(n) };
    raw & TBI_ADDR_MASK
}

/// Sign-extends the low `bits` of `value`.
fn sign_extend(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// Ordered guest load for LRCPC2 (`LDAPUR*`). Aligned accesses use an acquire
/// load through [`lse_atomics`]; unaligned ones are composed from validated
/// guest bytes (matching the unaligned tolerance of unprivileged loads).
fn lrcpc_load(memory: &mut GuestMemory, addr: u64, size: u32) -> Result<u64, EmulateOutcome> {
    let bytes = 1usize << size;
    let addr = data_addr(addr);
    if addr & (bytes as u64 - 1) == 0 {
        let ptr = checked_ptr_ro(memory, addr, bytes)?;
        Ok(unsafe { lse_atomics::ldapr(ptr, size) })
    } else {
        let slice = memory
            .read_bytes(addr, bytes)
            .ok_or(EmulateOutcome::MemoryFault(addr))?;
        let mut value = 0u64;
        for (index, &byte) in slice.iter().enumerate() {
            value |= u64::from(byte) << (8 * index);
        }
        Ok(value)
    }
}

/// Ordered guest store for LRCPC2 (`STLUR*`). Aligned accesses use a release
/// store through [`lse_atomics`]; unaligned ones write validated guest bytes.
fn lrcpc_store(
    memory: &mut GuestMemory,
    addr: u64,
    size: u32,
    value: u64,
) -> Result<(), EmulateOutcome> {
    let bytes = 1usize << size;
    let addr = data_addr(addr);
    let value = value & mask_for(size);
    if addr & (bytes as u64 - 1) == 0 {
        check_lse_range(memory, addr, bytes, PAGE_WRITE)?;
        let slice = memory
            .read_bytes_mut(addr, bytes)
            .ok_or(EmulateOutcome::MemoryFault(addr))?;
        let ptr = slice.as_mut_ptr();
        unsafe { lse_atomics::stlr(ptr, size, value) };
        Ok(())
    } else {
        let encoded = value.to_le_bytes();
        let dst = memory
            .read_bytes_mut(addr, bytes)
            .ok_or(EmulateOutcome::MemoryFault(addr))?;
        dst.copy_from_slice(&encoded[..bytes]);
        Ok(())
    }
}

fn emulate_inner(
    state: &mut GuestState,
    memory: &mut GuestMemory,
    word: u32,
) -> Result<&'static str, EmulateOutcome> {
    // --- ARMv8.1 LSE atomic memory operations ------------------------------
    // Encodings (A = acquire in bit 22, R = release in bit 15; both are
    // no-ops with a single guest thread but must decode):
    //   CAS/CASP: size | 001000 | 1 | A | 1 | Rs | R | 11111 | Rn | Rt
    //             size=00/01 are CASB/CASH (bit 31=0), 10/11 are CAS W/X,
    //             and bit 23 distinguishes CAS (1) from CASP (0).
    //   LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN/SWP/LDAPR:
    //             size | 111000 | A | R | 1 | Rs | opc | 0 | 0 | Rn | Rt
    //             opc = 0..7 RMW operations, 8 = SWP, 12 = LDAPR.

    // CASB/CASH/CAS W/CAS X (bit 23 set, bits 29:24 = 001000).
    let cas_size = if (word & 0xbfa0_7c00) == 0x88a0_7c00 {
        // CAS W (z=0) / CAS X (z=1): bit 30 selects W/X with bit 31 fixed.
        Some(2 + ((word >> 30) & 1))
    } else if (word & 0xbfa0_7c00) == 0x08a0_7c00 {
        // CASB (bit 30=0) / CASH (bit 30=1).
        Some((word >> 30) & 1)
    } else {
        None
    };
    if let Some(size) = cas_size {
        let rs = ((word >> 16) & 31) as u8;
        let rn = ((word >> 5) & 31) as u8;
        let t = (word & 31) as u8;
        let addr = base_addr(state, rn);
        let mask = mask_for(size);
        let compare = state.reg(rs) & mask;
        let new_value = state.reg(t) & mask;
        let ptr = checked_ptr_rw(memory, addr, 1usize << size)?;
        let old = unsafe { lse_atomics::cas(ptr, size, compare, new_value) };
        state.set_reg(rs, old);
        state.pc = state.pc.wrapping_add(4);
        return Ok("CAS");
    }

    // CASP (bit 23 clear): compare/store a pair of registers. z=0 uses a pair
    // of 32-bit W registers and a 64-bit memory pair; z=1 uses two 64-bit
    // register pairs and 128-bit memory. Rs and Rt must be even.
    if (word & 0xbfa0_7c00) == 0x0820_7c00 {
        let pair64 = (word >> 30) & 1 != 0;
        let size = if pair64 { 3 } else { 2 };
        let rs = ((word >> 16) & 31) as u8;
        let rn = ((word >> 5) & 31) as u8;
        let t = (word & 31) as u8;
        if rs & 1 != 0 || t & 1 != 0 {
            return Err(EmulateOutcome::Unsupported);
        }
        let pair_bytes = if pair64 { 16usize } else { 8usize };
        let mask = mask_for(size);
        let addr = base_addr(state, rn);
        // CASP is one host atomic over the whole pair: 16-byte aligned for
        // X (16-byte pair), 8-byte aligned for W (8-byte pair).
        if addr & (pair_bytes as u64 - 1) != 0 {
            return Err(EmulateOutcome::MemoryFault(addr));
        }
        let cmp_lo = state.reg(rs) & mask;
        let cmp_hi = state.reg(rs + 1) & mask;
        let new_lo = state.reg(t) & mask;
        let new_hi = state.reg(t + 1) & mask;
        let ptr = checked_ptr_rw(memory, addr, pair_bytes)?;
        let (old_lo, old_hi) =
            unsafe { lse_atomics::casp(ptr, pair64, cmp_lo, cmp_hi, new_lo, new_hi) };
        state.set_reg(rs, old_lo);
        state.set_reg(rs + 1, old_hi);
        state.pc = state.pc.wrapping_add(4);
        return Ok(if pair64 { "CASP" } else { "CASP (W)" });
    }

    // Atomic RMW operations, SWP, and LDAPR.
    if (word & 0x3f20_0c00) == 0x3820_0000 {
        let size = (word >> 30) & 3;
        let rs = ((word >> 16) & 31) as u8;
        let opc = (word >> 12) & 0xf;
        let n = ((word >> 5) & 31) as u8;
        let t = (word & 31) as u8;
        let addr = base_addr(state, n);

        if opc == 0xc {
            // LDAPR{<B/H>}: ordered load; requires Rs field = 11111.
            if (word & 0x3fff_fc00) != 0x38bf_c000 {
                return Err(EmulateOutcome::Unsupported);
            }
            let ptr = checked_ptr_ro(memory, addr, 1usize << size)?;
            let value = unsafe { lse_atomics::ldapr(ptr, size) };
            state.set_reg(t, value);
            state.pc = state.pc.wrapping_add(4);
            return Ok("LDAPR");
        }
        if !(0x0..=0x8).contains(&opc) {
            return Err(EmulateOutcome::Unsupported);
        }

        let ptr = checked_ptr_rw(memory, addr, 1usize << size)?;
        let old = unsafe { lse_atomics::rmw(ptr, size, opc, state.reg(rs)) };
        state.set_reg(t, old);
        state.pc = state.pc.wrapping_add(4);
        return Ok(if opc == 0x8 { "SWP" } else { "atomic RMW" });
    }

    // --- LDRAA / LDRAB -----------------------------------------------------
    if matches(word, "11111000MS1iiiiiiiiiW1nnnnnttttt") {
        let m = (word >> 23) & 1 != 0;
        let s = (word >> 22) & 1 != 0;
        let imm9 = (word >> 12) & 0x1ff;
        let wback = (word >> 11) & 1 != 0;
        let n = rn(word);
        let t = rd(word);
        let s10 = ((s as i64) << 9) | imm9 as i64;
        let signed = if s10 & 0x200 != 0 { s10 - 0x400 } else { s10 };
        let offset = (signed << 3) as u64;
        let base = if n == 31 { state.sp } else { state.reg(n) };
        // LDRAA/LDRAB authenticate the base data pointer, then load the
        // addressed word unchanged.
        let authed = base & DATA_PTR_MASK;
        let addr = authed.wrapping_add(offset);
        let load_addr = data_addr(addr);
        let value = memory
            .read_u64(load_addr)
            .ok_or(EmulateOutcome::MemoryFault(load_addr))?;
        state.set_reg(t, value);
        if wback {
            if n == 31 {
                state.sp = addr;
            } else {
                state.set_reg(n, addr);
            }
        }
        state.pc = state.pc.wrapping_add(4);
        return Ok(if m { "LDRAB" } else { "LDRAA" });
    }

    // --- hint-space PAC/AUT/BTI instructions -------------------------------
    if matches(word, "1101010100000011001000-100-11111") {
        state.pc = state.pc.wrapping_add(4);
        return Ok("PACIA (hint)");
    }
    if matches(word, "1101010100000011001000-101-11111") {
        state.pc = state.pc.wrapping_add(4);
        return Ok("PACIB (hint)");
    }
    if matches(word, "1101010100000011001000-110-11111") {
        // AUTIA1716 uses X17; AUTIASP/AUTIAZ variants operate on X30.
        let dst = if word == 0xd503_219f { 17 } else { 30 };
        let value = state.reg(dst);
        state.set_reg(dst, value & CODE_PTR_MASK);
        state.pc = state.pc.wrapping_add(4);
        return Ok("AUTIA (hint)");
    }
    if matches(word, "1101010100000011001000-111-11111") {
        // AUTIB1716 uses X17; AUTIBSP/AUTIBZ variants operate on X30.
        let dst = if word == 0xd503_21df { 17 } else { 30 };
        let value = state.reg(dst);
        state.set_reg(dst, value & CODE_PTR_MASK);
        state.pc = state.pc.wrapping_add(4);
        return Ok("AUTIB (hint)");
    }
    if matches(word, "110101010000001100100100ii011111") {
        state.pc = state.pc.wrapping_add(4);
        return Ok("BTI");
    }

    // --- general register PAC forms (signatures are no-ops) ----------------
    if matches(word, "110110101100000100Z000nnnnnddddd")
        || matches(word, "110110101100000100Z001nnnnnddddd")
        || matches(word, "110110101100000100Z010nnnnnddddd")
        || matches(word, "110110101100000100Z011nnnnnddddd")
    {
        state.pc = state.pc.wrapping_add(4);
        return Ok("PAC (general)");
    }
    if matches(word, "110110101100000100Z100nnnnnddddd")
        || matches(word, "110110101100000100Z101nnnnnddddd")
        || matches(word, "110110101100000100Z110nnnnnddddd")
        || matches(word, "110110101100000100Z111nnnnnddddd")
    {
        let d = rd(word);
        let value = state.reg(d);
        // op 4/5 are AUTIA/AUTIB (instruction keys); op 6/7 are AUTDA/AUTDB
        // (data keys, which preserve the TBI top byte).
        let op = (word >> 10) & 7;
        let mask = if op >= 6 {
            DATA_PTR_MASK
        } else {
            CODE_PTR_MASK
        };
        state.set_reg(d, value & mask);
        state.pc = state.pc.wrapping_add(4);
        return Ok(if op >= 6 { "AUTDA/B" } else { "AUTIA/B" });
    }
    if matches(word, "110110101100000101000D11111ddddd") {
        let d = rd(word);
        let value = state.reg(d);
        let mask = if word & (1 << 10) != 0 {
            DATA_PTR_MASK
        } else {
            CODE_PTR_MASK
        };
        state.set_reg(d, value & mask);
        state.pc = state.pc.wrapping_add(4);
        return Ok(if word & (1 << 10) != 0 {
            "XPACD"
        } else {
            "XPACI"
        });
    }
    if word == 0xd503_20ff {
        let value = state.reg(30);
        state.set_reg(30, value & CODE_PTR_MASK);
        state.pc = state.pc.wrapping_add(4);
        return Ok("XPACLRI");
    }
    if matches(word, "10011010110mmmmm001100nnnnnddddd") {
        let d = rd(word);
        let mixed = state.reg(rn(word)).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ state.reg(rm(word));
        state.set_reg(d, mixed);
        state.pc = state.pc.wrapping_add(4);
        return Ok("PACGA");
    }

    // --- authenticated branches and returns --------------------------------
    if matches(word, "110101100101111100001M1111111111") {
        let target = state.reg(30);
        branch(state, target);
        return Ok("RETAA/RETAB");
    }
    if matches(word, "1101011Z0001111100001Mnnnnnmmmmm") {
        let target = state.reg(rn(word));
        branch(state, target);
        return Ok("BRAA/BRAB");
    }
    if matches(word, "1101011Z0011111100001Mnnnnnmmmmm") {
        let target = state.reg(rn(word));
        let link = state.pc.wrapping_add(4);
        state.set_reg(30, link);
        branch(state, target);
        return Ok("BLRAA/BLRAB");
    }

    // --- ARMv8.4 flag evaluation (SETF8/SETF16) -----------------------------
    if matches(word, "0011101000000000000010nnnnn01101")
        || matches(word, "0011101000000000010010nnnnn01101")
    {
        let is16 = matches(word, "0011101000000000010010nnnnn01101");
        let msb = if is16 { 15 } else { 7 };
        let reg = state.reg(rn(word)) as u32;
        let low_mask = if is16 { 0xffff } else { 0xff };
        let mut flags = state.nzcv & NZCV_C;
        if (reg >> msb) & 1 != 0 {
            flags |= NZCV_N;
        }
        if reg & low_mask == 0 {
            flags |= NZCV_Z;
        }
        if ((reg >> (msb + 1)) ^ (reg >> msb)) & 1 != 0 {
            flags |= NZCV_V;
        }
        state.nzcv = flags;
        state.pc = state.pc.wrapping_add(4);
        return Ok(if is16 { "SETF16" } else { "SETF8" });
    }

    // --- FEAT_SB speculation barrier ----------------------------------------
    if matches(word, "11010101000000110011000011111111") {
        state.pc = state.pc.wrapping_add(4);
        return Ok("SB");
    }

    // --- ARMv8.4 LRCPC2 unprivileged ordered loads/stores -------------------
    // size | 011001 | oo | 0 | imm9 | 00 | Rn | Rt, with oo=00 STLUR,
    // oo=01 LDAPUR (zero-extended), oo=10 LDAPURSB/SH/SW (sign-extend to X),
    // oo=11 LDAPURSB/SH (sign-extend to W). Signed size=3 and oo=11 size>=2
    // are unallocated.
    if matches(word, "zz011001oo0iiiiiiiii00nnnnnttttt") {
        let size = (word >> 30) & 3;
        let opc = (word >> 22) & 3;
        let imm9 = sign_extend(((word >> 12) & 0x1ff) as u64, 9);
        let n = ((word >> 5) & 31) as u8;
        let t = (word & 31) as u8;
        let addr = base_addr(state, n).wrapping_add(imm9 as u64);
        if opc == 0 {
            lrcpc_store(memory, addr, size, state.reg(t))?;
            state.pc = state.pc.wrapping_add(4);
            return Ok("STLUR");
        }
        let value = match opc {
            1 => lrcpc_load(memory, addr, size)?,
            2 => {
                if size == 3 {
                    return Err(EmulateOutcome::Unsupported);
                }
                sign_extend(lrcpc_load(memory, addr, size)?, 8 << size) as u64
            }
            _ => {
                if size > 1 {
                    return Err(EmulateOutcome::Unsupported);
                }
                let extended = sign_extend(lrcpc_load(memory, addr, size)?, 8 << size) as i32;
                u64::from(extended as u32)
            }
        };
        state.set_reg(t, value);
        state.pc = state.pc.wrapping_add(4);
        return Ok(match opc {
            1 => "LDAPUR",
            2 => "LDAPUR (signed X)",
            _ => "LDAPUR (signed W)",
        });
    }

    // --- FEAT_DPB2: DC CVADP (op0=01, op1=011, CRn=0111, CRm=1101, op2=001) -
    if (word & 0xffff_ffe0) == 0xd50b_7d20 {
        state.pc = state.pc.wrapping_add(4);
        return Ok("DC CVADP");
    }

    Err(EmulateOutcome::Unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use macsandbox_arch::GuestState;
    use macsandbox_kernel::GuestMemory;

    const PC: u64 = 0x1_0000_0000;

    fn test_memory() -> (GuestMemory, u64) {
        let mut memory = GuestMemory::new();
        let base = memory.map_anon(0x4000, 0).expect("map test page");
        (memory, base)
    }

    fn enc_rmw(size: u32, opc: u32, acquire: bool, release: bool, rs: u8, rn: u8, rt: u8) -> u32 {
        (size << 30)
            | (0b111000 << 24)
            | ((acquire as u32) << 23)
            | ((release as u32) << 22)
            | (1 << 21)
            | ((rs as u32) << 16)
            | ((opc & 0xf) << 12)
            | ((rn as u32) << 5)
            | (rt as u32)
    }

    fn enc_cas(size: u32, acquire: bool, release: bool, rs: u8, rn: u8, rt: u8) -> u32 {
        (size << 30)
            | (0b001000 << 24)
            | (1 << 23)
            | ((acquire as u32) << 22)
            | (1 << 21)
            | ((rs as u32) << 16)
            | ((release as u32) << 15)
            | (0b11111 << 10)
            | ((rn as u32) << 5)
            | (rt as u32)
    }

    fn enc_casp(pair64: bool, acquire: bool, release: bool, rs: u8, rn: u8, rt: u8) -> u32 {
        ((pair64 as u32) << 30)
            | (0b001000 << 24)
            | ((acquire as u32) << 22)
            | (1 << 21)
            | ((rs as u32) << 16)
            | ((release as u32) << 15)
            | (0b11111 << 10)
            | ((rn as u32) << 5)
            | (rt as u32)
    }

    fn enc_ldapr(size: u32, rn: u8, rt: u8) -> u32 {
        (size << 30)
            | (0b111000 << 24)
            | (1 << 23)
            | (1 << 21)
            | (0b11111 << 16)
            | (0b1100 << 12)
            | ((rn as u32) << 5)
            | (rt as u32)
    }

    fn enc_ldapur(size: u32, opc: u32, imm9: i32, rn: u8, rt: u8) -> u32 {
        (size << 30)
            | (0b011001 << 24)
            | ((opc & 3) << 22)
            | (((imm9 as u32) & 0x1ff) << 12)
            | ((rn as u32) << 5)
            | (rt as u32)
    }

    fn enc_setf(is16: bool, rn: u8) -> u32 {
        let base = if is16 { 0x3a00_480d } else { 0x3a00_080d };
        base | ((u32::from(rn) & 31) << 5)
    }

    fn enc_ldraa(m: bool, s: bool, imm9: u32, wback: bool, rn: u8, rt: u8) -> u32 {
        (0b11111000 << 24)
            | (u32::from(m) << 23)
            | (u32::from(s) << 22)
            | (1 << 21)
            | ((imm9 & 0x1ff) << 12)
            | (u32::from(wback) << 11)
            | (1 << 10)
            | ((u32::from(rn) & 31) << 5)
            | (u32::from(rt) & 31)
    }

    fn ref_rmw(opc: u32, old: u64, operand: u64, size: u32) -> u64 {
        let mask = mask_for(size);
        let old = old & mask;
        let operand = operand & mask;
        let bits = 8u32 << size;
        let sext = |value: u64| -> i64 {
            if bits == 64 {
                value as i64
            } else if value & (1u64 << (bits - 1)) != 0 {
                (value | !mask) as i64
            } else {
                value as i64
            }
        };
        let result = match opc {
            0x0 => old.wrapping_add(operand),
            0x1 => old & !operand,
            0x2 => old ^ operand,
            0x3 => old | operand,
            0x4 => {
                if sext(old) >= sext(operand) {
                    old
                } else {
                    operand
                }
            }
            0x5 => {
                if sext(old) <= sext(operand) {
                    old
                } else {
                    operand
                }
            }
            0x6 => old.max(operand),
            0x7 => old.min(operand),
            0x8 => operand,
            _ => panic!("bad ref opc"),
        };
        result & mask
    }

    #[test]
    fn cas_all_sizes_and_orders() {
        let (mut memory, base) = test_memory();
        let addr = base + 0x100;
        let target = 0x0123_4567_89ab_cdefu64;
        let other = 0xfedc_ba98_7654_3210u64;
        let replacement = 0xa5a5_5a5a_dead_beefu64;

        for size in 0..=3 {
            let mask = mask_for(size);
            let old = target & mask;
            let new = replacement & mask;
            let other = other & mask;

            for &acquire in &[false, true] {
                for &release in &[false, true] {
                    let word = enc_cas(size, acquire, release, 3, 5, 4);

                    // Match: store Rt, return old memory in Rs (zero-extended).
                    write_sized(&mut memory, addr, size, old).unwrap();
                    let mut state = GuestState {
                        pc: PC,
                        ..Default::default()
                    };
                    state.set_reg(5, addr);
                    state.set_reg(3, old | !mask);
                    state.set_reg(4, new | !mask);
                    assert_eq!(
                        emulate(&mut state, &mut memory, word),
                        EmulateOutcome::Emulated,
                        "size={size} acquire={acquire} release={release}"
                    );
                    assert_eq!(read_sized(&memory, addr, size).unwrap(), new);
                    assert_eq!(state.reg(3), old, "size={size}: old zero-extended into Rs");
                    assert_eq!(state.reg(4), new | !mask, "Rt must not be written");
                    assert_eq!(state.pc, PC + 4);

                    // Mismatch: memory unchanged, old memory still returned in Rs.
                    write_sized(&mut memory, addr, size, other).unwrap();
                    let mut state = GuestState {
                        pc: PC,
                        ..Default::default()
                    };
                    state.set_reg(5, addr);
                    state.set_reg(3, old | !mask);
                    state.set_reg(4, new | !mask);
                    assert_eq!(
                        emulate(&mut state, &mut memory, word),
                        EmulateOutcome::Emulated
                    );
                    assert_eq!(read_sized(&memory, addr, size).unwrap(), other);
                    assert_eq!(
                        state.reg(3),
                        other,
                        "size={size}: failure returns old zero-extended"
                    );
                    assert_eq!(state.reg(4), new | !mask);
                    assert_eq!(state.pc, PC + 4);
                }
            }
        }
    }

    #[test]
    fn cas_sp_and_register_31_aliases() {
        let (mut memory, base) = test_memory();
        let addr = base + 0x100;

        // Rn=31 reads SP as the base address.
        write_sized(&mut memory, addr, 2, 0x1111_2222).unwrap();
        let mut state = GuestState {
            pc: PC,
            sp: addr,
            ..Default::default()
        };
        state.set_reg(3, 0x1111_2222);
        state.set_reg(4, 0x3333_4444);
        let word = enc_cas(2, false, false, 3, 31, 4);
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::Emulated
        );
        assert_eq!(read_sized(&memory, addr, 2).unwrap(), 0x3333_4444);
        assert_eq!(state.reg(3), 0x1111_2222);
        assert_eq!(state.sp, addr);

        // Rt=31 stores zero (and still returns old in Rs).
        write_sized(&mut memory, addr, 3, 0x0102_0304_0506_0708).unwrap();
        let mut state = GuestState {
            pc: PC,
            ..Default::default()
        };
        state.set_reg(5, addr);
        state.set_reg(3, 0x0102_0304_0506_0708);
        let word = enc_cas(3, true, true, 3, 5, 31);
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::Emulated
        );
        assert_eq!(read_sized(&memory, addr, 3).unwrap(), 0);
        assert_eq!(state.reg(3), 0x0102_0304_0506_0708);

        // Rs=31 compares against zero and discards the old value.
        write_sized(&mut memory, addr, 2, 0).unwrap();
        let mut state = GuestState {
            pc: PC,
            ..Default::default()
        };
        state.set_reg(5, addr);
        state.set_reg(4, 0xdead_beef);
        let word = enc_cas(2, false, false, 31, 5, 4);
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::Emulated
        );
        assert_eq!(read_sized(&memory, addr, 2).unwrap(), 0xdead_beef);
        assert_eq!(state.pc, PC + 4);

        // Rs=31 mismatch leaves memory untouched.
        write_sized(&mut memory, addr, 2, 0x1234_5678).unwrap();
        let mut state = GuestState {
            pc: PC,
            ..Default::default()
        };
        state.set_reg(5, addr);
        state.set_reg(4, 0xdead_beef);
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::Emulated
        );
        assert_eq!(read_sized(&memory, addr, 2).unwrap(), 0x1234_5678);
    }

    #[test]
    fn casp_w_and_x_pairs_all_orders() {
        let (mut memory, base) = test_memory();
        let addr = base + 0x100;

        for &pair64 in &[false, true] {
            let (size, width) = if pair64 { (3, 8u64) } else { (2, 4u64) };
            let mask = mask_for(size);
            let old_lo = 0x0123_4567_89ab_cdef & mask;
            let old_hi = 0xfedc_ba98_7654_3210 & mask;
            let new_lo = 0x1111_2222_3333_4444 & mask;
            let new_hi = 0xaaaa_bbbb_cccc_dddd & mask;

            for &acquire in &[false, true] {
                for &release in &[false, true] {
                    let word = enc_casp(pair64, acquire, release, 6, 9, 2);

                    // Equal pair: store Rt pair, return old pair in Rs pair.
                    write_sized(&mut memory, addr, size, old_lo).unwrap();
                    write_sized(&mut memory, addr + width, size, old_hi).unwrap();
                    let mut state = GuestState {
                        pc: PC,
                        ..Default::default()
                    };
                    state.set_reg(9, addr);
                    state.set_reg(6, old_lo | !mask);
                    state.set_reg(7, old_hi | !mask);
                    state.set_reg(2, new_lo | !mask);
                    state.set_reg(3, new_hi | !mask);
                    assert_eq!(
                        emulate(&mut state, &mut memory, word),
                        EmulateOutcome::Emulated,
                        "pair64={pair64} acquire={acquire} release={release}"
                    );
                    assert_eq!(read_sized(&memory, addr, size).unwrap(), new_lo);
                    assert_eq!(read_sized(&memory, addr + width, size).unwrap(), new_hi);
                    assert_eq!(
                        state.reg(6),
                        old_lo,
                        "pair64={pair64}: old low zero-extended"
                    );
                    assert_eq!(
                        state.reg(7),
                        old_hi,
                        "pair64={pair64}: old high zero-extended"
                    );
                    assert_eq!(state.reg(2), new_lo | !mask);
                    assert_eq!(state.reg(3), new_hi | !mask);
                    assert_eq!(state.pc, PC + 4);

                    // Differing high word: no store, old pair returned in Rs pair.
                    let other_hi = old_hi ^ 1;
                    write_sized(&mut memory, addr, size, old_lo).unwrap();
                    write_sized(&mut memory, addr + width, size, other_hi).unwrap();
                    let mut state = GuestState {
                        pc: PC,
                        ..Default::default()
                    };
                    state.set_reg(9, addr);
                    state.set_reg(6, old_lo | !mask);
                    state.set_reg(7, old_hi | !mask);
                    state.set_reg(2, new_lo | !mask);
                    state.set_reg(3, new_hi | !mask);
                    assert_eq!(
                        emulate(&mut state, &mut memory, word),
                        EmulateOutcome::Emulated
                    );
                    assert_eq!(read_sized(&memory, addr, size).unwrap(), old_lo);
                    assert_eq!(read_sized(&memory, addr + width, size).unwrap(), other_hi);
                    assert_eq!(state.reg(6), old_lo);
                    assert_eq!(state.reg(7), other_hi);
                    assert_eq!(state.reg(2), new_lo | !mask);
                    assert_eq!(state.reg(3), new_hi | !mask);
                    assert_eq!(state.pc, PC + 4);
                }
            }
        }
    }

    #[test]
    fn casp_odd_registers_are_unsupported() {
        let (mut memory, base) = test_memory();
        let addr = base + 0x100;
        write_sized(&mut memory, addr, 3, 0).unwrap();
        write_sized(&mut memory, addr + 8, 3, 0).unwrap();

        let mut state = GuestState {
            pc: PC,
            ..Default::default()
        };
        state.set_reg(9, addr);
        for word in [
            enc_casp(true, false, false, 3, 9, 2),
            enc_casp(true, false, false, 2, 9, 3),
            enc_casp(false, false, false, 7, 9, 4),
            enc_casp(false, false, false, 4, 9, 7),
        ] {
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Unsupported
            );
            assert_eq!(state.pc, PC);
        }
    }

    #[test]
    fn real_libsystem_casp_encoding_decodes() {
        // 0x48387ec0 is CASP X24, X25, X0, X1, [X22].
        let (mut memory, base) = test_memory();
        let addr = base + 0x100;
        let old_lo = 0x1111_2222_3333_4444u64;
        let old_hi = 0x5555_6666_7777_8888u64;
        let new_lo = 0x9999_aaaa_bbbb_ccccu64;
        let new_hi = 0xdddd_eeee_ffff_0000u64;

        write_sized(&mut memory, addr, 3, old_lo).unwrap();
        write_sized(&mut memory, addr + 8, 3, old_hi).unwrap();
        let mut state = GuestState {
            pc: PC,
            ..Default::default()
        };
        state.set_reg(22, addr);
        state.set_reg(24, old_lo);
        state.set_reg(25, old_hi);
        state.set_reg(0, new_lo);
        state.set_reg(1, new_hi);
        assert_eq!(
            emulate(&mut state, &mut memory, 0x4838_7ec0),
            EmulateOutcome::Emulated
        );
        assert_eq!(read_sized(&memory, addr, 3).unwrap(), new_lo);
        assert_eq!(read_sized(&memory, addr + 8, 3).unwrap(), new_hi);
        assert_eq!(state.reg(24), old_lo);
        assert_eq!(state.reg(25), old_hi);
        assert_eq!(state.pc, PC + 4);
    }

    #[test]
    fn rmw_all_ops_sizes_and_orders() {
        let (mut memory, base) = test_memory();
        let addr = base + 0x100;

        for size in 0..=3 {
            let mask = mask_for(size);
            let bits = 8u32 << size;
            let sign_bit = 1u64 << (bits - 1);
            let vectors = [
                (mask, 1),
                (1, mask),
                (sign_bit, 0),
                (sign_bit, sign_bit - 1),
                (0xa5a5_a5a5_a5a5_a5a5 & mask, 0x5a5a_5a5a_5a5a_5a5a & mask),
            ];

            for opc in 0..=7 {
                for order in 0..4 {
                    let acquire = order & 1 != 0;
                    let release = order & 2 != 0;
                    let word = enc_rmw(size, opc, acquire, release, 11, 13, 14);
                    for (old_full, operand_full) in vectors {
                        let old = old_full & mask;
                        let operand = operand_full & mask;
                        write_sized(&mut memory, addr, size, old).unwrap();
                        let mut state = GuestState {
                            pc: PC,
                            ..Default::default()
                        };
                        state.set_reg(13, addr);
                        state.set_reg(11, operand_full);
                        assert_eq!(
                            emulate(&mut state, &mut memory, word),
                            EmulateOutcome::Emulated,
                            "size={size} opc={opc} order={order}"
                        );
                        let expected = ref_rmw(opc, old, operand, size);
                        assert_eq!(
                            read_sized(&memory, addr, size).unwrap(),
                            expected,
                            "size={size} opc={opc} old={old:#x} operand={operand:#x}"
                        );
                        assert_eq!(
                            state.reg(14),
                            old,
                            "size={size} opc={opc}: Rt gets zero-extended old"
                        );
                        assert_eq!(state.pc, PC + 4);
                    }
                }
            }
        }
    }

    #[test]
    fn swp_all_sizes_and_orders() {
        let (mut memory, base) = test_memory();
        let addr = base + 0x100;

        for size in 0..=3 {
            let mask = mask_for(size);
            let old = 0x0123_4567_89ab_cdef & mask;
            let new = 0xfedc_ba98_7654_3210 & mask;
            for order in 0..4 {
                let acquire = order & 1 != 0;
                let release = order & 2 != 0;
                let word = enc_rmw(size, 0x8, acquire, release, 5, 6, 7);
                write_sized(&mut memory, addr, size, old).unwrap();
                let mut state = GuestState {
                    pc: PC,
                    ..Default::default()
                };
                state.set_reg(6, addr);
                state.set_reg(5, new | !mask);
                assert_eq!(
                    emulate(&mut state, &mut memory, word),
                    EmulateOutcome::Emulated,
                    "size={size} order={order}"
                );
                assert_eq!(read_sized(&memory, addr, size).unwrap(), new);
                assert_eq!(state.reg(7), old, "size={size}: old zero-extended");
                assert_eq!(state.reg(5), new | !mask);
                assert_eq!(state.pc, PC + 4);

                // Rt=31 discards the old value and still performs the store.
                write_sized(&mut memory, addr, size, old).unwrap();
                let word = enc_rmw(size, 0x8, acquire, release, 5, 6, 31);
                let mut state = GuestState {
                    pc: PC,
                    ..Default::default()
                };
                state.set_reg(6, addr);
                state.set_reg(5, new | !mask);
                assert_eq!(
                    emulate(&mut state, &mut memory, word),
                    EmulateOutcome::Emulated
                );
                assert_eq!(read_sized(&memory, addr, size).unwrap(), new);
                assert_eq!(state.pc, PC + 4);
            }
        }
    }

    #[test]
    fn rmw_sp_and_register_31_aliases() {
        let (mut memory, base) = test_memory();
        let addr = base + 0x100;

        // Rn=31 uses SP; Rs=31 supplies zero; Rt=31 discards old (STADD).
        write_sized(&mut memory, addr, 2, 0xffff_fff0).unwrap();
        let mut state = GuestState {
            pc: PC,
            sp: addr,
            ..Default::default()
        };
        let word = enc_rmw(2, 0x0, false, false, 31, 31, 31);
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::Emulated
        );
        assert_eq!(read_sized(&memory, addr, 2).unwrap(), 0xffff_fff0);
        assert_eq!(state.pc, PC + 4);

        // SWP with Rs=31 stores zero.
        write_sized(&mut memory, addr, 3, 0x0102_0304_0506_0708).unwrap();
        let mut state = GuestState {
            pc: PC,
            ..Default::default()
        };
        state.set_reg(5, addr);
        state.set_reg(7, 0xdead_beef_cafe_babe);
        let word = enc_rmw(3, 0x8, false, false, 31, 5, 7);
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::Emulated
        );
        assert_eq!(read_sized(&memory, addr, 3).unwrap(), 0);
        assert_eq!(state.reg(7), 0x0102_0304_0506_0708);
    }

    #[test]
    fn rmw_rt31_aliases_all_ops_and_sizes() {
        let (mut memory, base) = test_memory();
        let addr = base + 0x100;
        for size in 0..=3 {
            let mask = mask_for(size);
            let old = 0x1357_9bdf_2468_ace0 & mask;
            let operand = 0x0f0f_0f0f_f0f0_f0f0 & mask;
            for opc in 0..=8 {
                write_sized(&mut memory, addr, size, old).unwrap();
                let mut state = GuestState {
                    pc: PC,
                    ..Default::default()
                };
                state.set_reg(6, addr);
                state.set_reg(5, operand);
                let word = enc_rmw(size, opc, false, false, 5, 6, 31);
                assert_eq!(
                    emulate(&mut state, &mut memory, word),
                    EmulateOutcome::Emulated,
                    "size={size} opc={opc}"
                );
                assert_eq!(
                    read_sized(&memory, addr, size).unwrap(),
                    ref_rmw(opc, old, operand, size)
                );
                assert_eq!(state.pc, PC + 4);
            }
        }
    }

    #[test]
    fn ldapr_all_sizes() {
        let (mut memory, base) = test_memory();
        let addr = base + 0x100;
        let value = 0x0123_4567_89ab_cdefu64;

        for size in 0..=3 {
            let mask = mask_for(size);
            let expected = value & mask;
            // Put 0xff sentinels after the addressed value to catch over-reads.
            assert!(
                memory.write_bytes(addr, &[0xffu8; 16]),
                "seed sentinel bytes"
            );
            write_sized(&mut memory, addr, size, expected).unwrap();

            let word = enc_ldapr(size, 5, 4);
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(5, addr);
            state.set_reg(4, 0xdead_beef_dead_beef);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated,
                "LDAPR size={size}"
            );
            assert_eq!(state.reg(4), expected, "size={size}: zero-extended load");
            assert_eq!(state.pc, PC + 4);

            // Rt=31 discards the loaded value.
            let word = enc_ldapr(size, 5, 31);
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(5, addr);
            state.set_reg(4, 0x1234_5678_9abc_def0);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.reg(4), 0x1234_5678_9abc_def0);
            assert_eq!(state.pc, PC + 4);

            // Rn=31 uses SP.
            let word = enc_ldapr(size, 31, 4);
            let mut state = GuestState {
                pc: PC,
                sp: addr,
                ..Default::default()
            };
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.reg(4), expected);
        }
    }

    #[test]
    fn malformed_lse_reserved_opcodes_are_unsupported() {
        let (mut memory, base) = test_memory();
        let addr = base + 0x100;
        let mut state = GuestState {
            pc: PC,
            ..Default::default()
        };
        state.set_reg(5, addr);

        // LDAPR-shaped opcode with Rs != 11111 is unallocated.
        for size in 0..=3 {
            let word = enc_rmw(size, 0xc, false, false, 0, 5, 4);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Unsupported
            );
            assert_eq!(state.pc, PC);
        }
        // Reserved opcode values in the atomic RMW space.
        for opc in [0x9, 0xa, 0xb, 0xd, 0xe, 0xf] {
            let word = enc_rmw(2, opc, false, false, 1, 5, 2);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Unsupported
            );
            assert_eq!(state.pc, PC);
        }
    }

    #[test]
    fn lse_memory_faults_are_reported_without_panicking() {
        let mut memory = GuestMemory::new(); // Nothing mapped at address 0.
        let addr = 0x40u64;

        let mut state = GuestState {
            pc: PC,
            ..Default::default()
        };
        state.set_reg(5, addr);

        // CAS
        let word = enc_cas(2, false, false, 3, 5, 4);
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::MemoryFault(addr)
        );
        assert_eq!(state.pc, PC);

        // Atomic RMW
        let word = enc_rmw(3, 0x0, false, false, 1, 5, 2);
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::MemoryFault(addr)
        );
        assert_eq!(state.pc, PC);

        // LDAPR
        let word = enc_ldapr(2, 5, 4);
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::MemoryFault(addr)
        );
        assert_eq!(state.pc, PC);

        // CASP: first access faults.
        let word = enc_casp(true, false, false, 2, 5, 4);
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::MemoryFault(addr)
        );

        // CASP alignment: a misaligned pair at the end of the mapping faults
        // on alignment at the pair address (16-aligned X pairs cannot
        // straddle a page-aligned mapping end, and an 8-aligned W pair fits
        // exactly in the last 8 bytes).
        let (mut memory, base) = test_memory();
        for &(pair64, width) in &[(false, 4u64), (true, 8u64)] {
            let cross = base + 0x4000 - width;
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(9, cross);
            let word = enc_casp(pair64, false, false, 2, 9, 4);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::MemoryFault(cross),
                "misaligned CASP at mapping edge pair64={pair64}"
            );
            assert_eq!(state.pc, PC);
        }
        let edge = base + 0x4000 - 8;
        write_sized(&mut memory, edge, 3, 0).unwrap();
        let mut state = GuestState {
            pc: PC,
            ..Default::default()
        };
        state.set_reg(9, edge);
        state.set_reg(6, 0);
        state.set_reg(7, 0);
        state.set_reg(2, 0x1111_2222);
        state.set_reg(3, 0x3333_4444);
        let word = enc_casp(false, false, false, 6, 9, 2);
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::Emulated
        );
        assert_eq!(read_sized(&memory, edge, 3).unwrap(), 0x3333_4444_1111_2222);
        assert_eq!((state.reg(6), state.reg(7)), (0, 0));
        assert_eq!(state.pc, PC + 4);

        // Address arithmetic wrapping past the top of the address space does
        // not panic; TBI masks the tag byte and the resulting address is
        // simply unmapped.
        let mut state = GuestState {
            pc: PC,
            ..Default::default()
        };
        state.set_reg(9, u64::MAX - 3);
        let word = enc_casp(false, false, false, 2, 9, 4);
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::MemoryFault((u64::MAX - 3) & TBI_ADDR_MASK)
        );
    }

    #[test]
    fn lse_atomics_crossing_block_and_casp_alignment_fault() {
        let (mut memory, base) = test_memory();
        let addr = base + 0x100;
        // Seed a recognizable pattern so we can prove nothing was written.
        for i in 0..4u64 {
            write_sized(&mut memory, addr + i * 8, 3, 0x1111_2222_3333_4444).unwrap();
        }
        // CAS X / H crossing a 16-byte block boundary: fault, no store.
        for (size, off) in [(3u32, 12u64), (1, 15)] {
            let mut st = GuestState {
                pc: PC,
                ..Default::default()
            };
            st.set_reg(5, addr + off);
            st.set_reg(3, 0x1111_2222_3333_4444);
            st.set_reg(4, 0xdead_beef);
            let word = enc_cas(size, false, false, 3, 5, 4);
            assert_eq!(
                emulate(&mut st, &mut memory, word),
                EmulateOutcome::MemoryFault(addr + off),
                "CAS size={size} off={off}"
            );
            assert_eq!(st.pc, PC);
        }

        // Atomic RMW H/X crossing a 16-byte block boundary.
        for (size, off) in [(1u32, 15u64), (3, 12)] {
            let mut st = GuestState {
                pc: PC,
                ..Default::default()
            };
            st.set_reg(5, addr + off);
            let word = enc_rmw(size, 0, false, false, 1, 5, 2);
            assert_eq!(
                emulate(&mut st, &mut memory, word),
                EmulateOutcome::MemoryFault(addr + off),
                "RMW size={size} off={off}"
            );
            assert_eq!(st.pc, PC);
        }

        // LDAPR X crossing a 16-byte block boundary.
        {
            let mut st = GuestState {
                pc: PC,
                ..Default::default()
            };
            st.set_reg(5, addr + 12);
            let word = enc_ldapr(3, 5, 4);
            assert_eq!(
                emulate(&mut st, &mut memory, word),
                EmulateOutcome::MemoryFault(addr + 12)
            );
        }

        // CASP W requires 8-byte alignment (an address aligned only to 4 is
        // a fault); CASP X requires 16-byte alignment.
        for (pair64, off) in [(false, 4u64), (true, 8u64)] {
            let mut st = GuestState {
                pc: PC,
                ..Default::default()
            };
            st.set_reg(9, addr + off);
            st.set_reg(2, 0x2222_3333_4444_5555);
            st.set_reg(3, 0x2222_3333_4444_5555);
            let word = enc_casp(pair64, false, false, 2, 9, 4);
            assert_eq!(
                emulate(&mut st, &mut memory, word),
                EmulateOutcome::MemoryFault(addr + off),
                "CASP pair64={pair64} off={off}"
            );
            assert_eq!(st.pc, PC);
        }

        // The aligned bytes were never modified by the faulting operations.
        for i in 0..4u64 {
            assert_eq!(
                read_sized(&memory, addr + i * 8, 3).unwrap(),
                0x1111_2222_3333_4444,
                "faulting atomics must not store at offset {i}"
            );
        }

        // Aligned accesses narrower than 8 bytes at odd offsets are fine:
        // CAS H at addr + 2 and RMW B at addr + 1.
        let mut st = GuestState {
            pc: PC,
            ..Default::default()
        };
        st.set_reg(5, addr + 2);
        st.set_reg(3, 0x2222);
        st.set_reg(4, 0x7777);
        let word = enc_cas(1, false, false, 3, 5, 4);
        // Memory at addr+2 is 0x3333, so the CAS mismatches and returns it.
        assert_eq!(
            emulate(&mut st, &mut memory, word),
            EmulateOutcome::Emulated
        );
        assert_eq!(st.reg(3), 0x3333);
        assert_eq!(read_sized(&memory, addr + 2, 1).unwrap(), 0x3333);
        // Now match and store.
        st.set_reg(3, 0x3333);
        let word = enc_cas(1, false, false, 3, 5, 4);
        st.pc = PC;
        assert_eq!(
            emulate(&mut st, &mut memory, word),
            EmulateOutcome::Emulated
        );
        assert_eq!(read_sized(&memory, addr + 2, 1).unwrap(), 0x7777);
    }

    #[test]
    fn non_lse_words_are_unchanged_unsupported() {
        let (mut memory, _) = test_memory();
        let mut state = GuestState {
            pc: PC,
            ..Default::default()
        };
        assert_eq!(
            emulate(&mut state, &mut memory, 0x0000_0000),
            EmulateOutcome::Unsupported
        );
        assert_eq!(state.pc, PC);
    }

    // -----------------------------------------------------------------------
    // PAuth / BTI fallback
    // -----------------------------------------------------------------------

    const TAGGED: u64 = 0xABFF_8001_2345_6789;

    #[test]
    fn pac_hint_forms_authenticate_and_bti() {
        let (mut memory, _) = test_memory();

        // Sign hints are no-ops on both X17 and X30 (and X30/SP untouched).
        for word in [
            0xd503_211f, // pacia1716
            0xd503_215f, // pacib1716
            0xd503_231f, // paciaz
            0xd503_235f, // pacibz
            0xd503_233f, // paciasp
            0xd503_237f, // pacibsp
        ] {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(17, TAGGED);
            state.set_reg(30, TAGGED ^ 0x0f0f);
            let before = state.clone();
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated,
                "word={word:#010x}"
            );
            assert_eq!(state.pc, PC + 4);
            assert_eq!(state.reg(17), before.reg(17));
            assert_eq!(state.reg(30), before.reg(30));
        }

        // AUTIA1716/AUTIB1716 strip only X17.
        for word in [0xd503_219f, 0xd503_21df] {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(17, TAGGED);
            state.set_reg(30, TAGGED ^ 0x00ff);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.reg(17), TAGGED & CODE_PTR_MASK);
            assert_eq!(state.reg(30), TAGGED ^ 0x00ff);
            assert_eq!(state.pc, PC + 4);
        }

        // AUTIASP/AUTIAZ/AUTIBSP/AUTIBZ strip X30 only.
        for word in [0xd503_239f, 0xd503_23bf, 0xd503_23df, 0xd503_23ff] {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(17, TAGGED);
            state.set_reg(30, TAGGED ^ 0x000f_0000);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.reg(17), TAGGED);
            assert_eq!(state.reg(30), (TAGGED ^ 0x000f_0000) & CODE_PTR_MASK);
            assert_eq!(state.pc, PC + 4);
        }

        // All four BTI landing-pad hints are NOPs.
        for ii in 0..4u32 {
            let word = 0xd503_241f | (ii << 6);
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            let before = state.clone();
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.pc, PC + 4);
            assert_eq!(state.x, before.x);
        }
    }

    #[test]
    fn pac_general_register_forms_and_xpac() {
        let (mut memory, _) = test_memory();

        // Signing forms (PACIA/PACIB/PACDA/PACDB and *Z aliases) are no-ops:
        // the signed pointer stays plain, and modifier registers are untouched.
        for word in [
            0xdac1_0110, // pacia x16, x8
            0xdac1_0510, // pacib x16, x8
            0xdac1_0a30, // pacda x16, x17
            0xdac1_0e11, // pacdb x17, x16
            0xdac1_23f0, // paciza x16
            0xdac1_27f0, // pacizb x16
            0xdac1_2bf0, // pacdza x16
            0xdac1_2ff0, // pacdzb x16
        ] {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(16, TAGGED);
            state.set_reg(17, TAGGED ^ 0x1111);
            state.set_reg(8, TAGGED ^ 0x2222);
            let before = state.clone();
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated,
                "word={word:#010x}"
            );
            assert_eq!(state.pc, PC + 4);
            assert_eq!(state.x, before.x);
        }

        // AUTIA/AUTIB/AUTIZ* strip the code-pointer signature field only.
        for (word, target) in [
            (0xdac1_1230u32, 16u8), // autia x16, x17
            (0xdac1_161e, 30),      // autib x30, x16
            (0xdac1_33f0, 16),      // autiza x16
            (0xdac1_37f0, 16),      // autizb x16
        ] {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(16, TAGGED);
            state.set_reg(17, TAGGED ^ 0x5555);
            state.set_reg(30, TAGGED ^ 0xaaaa);
            let original = state.clone();
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated,
                "word={word:#010x}"
            );
            assert_eq!(state.reg(target), original.reg(target) & CODE_PTR_MASK);
            for reg in [16u8, 17, 30] {
                if reg != target {
                    assert_eq!(state.reg(reg), original.reg(reg));
                }
            }
            assert_eq!(state.pc, PC + 4);
        }

        // AUTDA/AUTDB/AUTDZ* preserve the TBI top byte and bit 55.
        for (word, target) in [
            (0xdac1_1a30u32, 16u8), // autda x16, x17
            (0xdac1_1e30, 16),      // autdb x16, x17
            (0xdac1_3bf0, 16),      // autdza x16
            (0xdac1_3ff0, 16),      // autdzb x16
        ] {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(16, TAGGED);
            state.set_reg(17, TAGGED ^ 0x7777);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated,
                "word={word:#010x}"
            );
            assert_eq!(state.reg(target), TAGGED & DATA_PTR_MASK);
            assert_eq!(state.reg(17), TAGGED ^ 0x7777);
            assert_eq!(state.pc, PC + 4);
        }

        // XPACI/XPACD strip in place; XPACLRI strips X30 only.
        for (word, mask) in [
            (0xdac1_43e5u32, CODE_PTR_MASK), // xpaci x5
            (0xdac1_47e5, DATA_PTR_MASK),    // xpacd x5
        ] {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(5, TAGGED);
            state.set_reg(6, TAGGED ^ 0x0101);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.reg(5), TAGGED & mask);
            assert_eq!(state.reg(6), TAGGED ^ 0x0101);
            assert_eq!(state.pc, PC + 4);
        }
        {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(17, TAGGED);
            state.set_reg(30, TAGGED ^ 0x0202);
            assert_eq!(
                emulate(&mut state, &mut memory, 0xd503_20ff),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.reg(30), (TAGGED ^ 0x0202) & CODE_PTR_MASK);
            assert_eq!(state.reg(17), TAGGED);
            assert_eq!(state.pc, PC + 4);
        }

        // PACGA mixes Xn and Xm into Xd and leaves the inputs untouched.
        {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(0, 0xdead_beef);
            state.set_reg(1, 0x0123_4567_89ab_cdef);
            state.set_reg(2, 0xfedc_ba98_7654_3210);
            assert_eq!(
                emulate(&mut state, &mut memory, 0x9ac2_3020),
                EmulateOutcome::Emulated
            );
            assert_eq!(
                state.reg(0),
                0x0123_4567_89ab_cdefu64.wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    ^ 0xfedc_ba98_7654_3210
            );
            assert_eq!(state.reg(1), 0x0123_4567_89ab_cdef);
            assert_eq!(state.reg(2), 0xfedc_ba98_7654_3210);
            assert_eq!(state.pc, PC + 4);
        }
        // PACGA with Rd = XZR discards the result.
        {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(1, 1);
            state.set_reg(2, 2);
            let word = (0x9ac2_3020 & !31) | 31;
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.x[0], 0);
            assert_eq!(state.pc, PC + 4);
        }
    }

    #[test]
    fn pac_authenticated_branches_returns_and_ldraa() {
        let (mut memory, base) = test_memory();
        let signed_target = TAGGED;
        let plain = TAGGED & CODE_PTR_MASK;

        // RETAA/RETAB branch to the masked LR without modifying X30.
        for word in [0xd65f_0bff, 0xd65f_0fff] {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(30, signed_target);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.pc, plain);
            assert_eq!(state.reg(30), signed_target);
        }

        // BRAA/BRAB and their Z aliases branch to the masked target register.
        for word in [
            0xd71f_0870, // braa x3, x16
            0xd71f_0c70, // brab x3, x16
            0xd61f_083f, // braaz x1
        ] {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(3, signed_target);
            state.set_reg(1, signed_target);
            state.set_reg(16, 0x1234);
            state.set_reg(30, 0xcafe);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated,
                "word={word:#010x}"
            );
            assert_eq!(state.pc, plain);
            assert_eq!(state.reg(30), 0xcafe, "branch must not link");
        }

        // BLRAA/BLRAB and BLRAAZ link the unmasked return address into X30.
        for (word, rn) in [
            (0xd73f_0a11u32, 16u8), // blraa x16, x17
            (0xd73f_0e11, 16),      // blrab x16, x17
            (0xd63f_091f, 8),       // blraaz x8
        ] {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(16, signed_target);
            state.set_reg(8, signed_target);
            state.set_reg(17, 0x1234);
            state.set_reg(30, 0xcafe);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated,
                "word={word:#010x}"
            );
            assert_eq!(state.pc, plain);
            assert_eq!(state.reg(30), PC + 4);
            assert_eq!(state.reg(rn), signed_target);
        }
        // BLRAA with Rn = X30 targets the old masked X30 and then links X30.
        {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            let word = (0xd73f_0a11 & !(0x1f << 5)) | (30 << 5);
            state.set_reg(30, signed_target);
            state.set_reg(17, 0x1234);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.pc, plain);
            assert_eq!(state.reg(30), PC + 4);
        }

        // LDRAA: authenticate base (clearing signature bits), add scaled
        // signed offset, load Xt, optionally write back.
        let data_addr = base + 0x100;
        let stored = 0x1122_3344_5566_7788u64;
        assert!(memory.write_u64(data_addr + 8, stored));
        let polluted_base = data_addr | (0x7fu64 << 47);
        {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(1, polluted_base);
            state.set_reg(2, 0);
            let word = enc_ldraa(false, false, 1, false, 1, 2);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.reg(2), stored);
            assert_eq!(state.reg(1), polluted_base);
            assert_eq!(state.pc, PC + 4);
        }
        // LDRAB with negative scaled offset and writeback.
        {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            let base2 = data_addr + 0x10;
            state.set_reg(2, base2 | (0x55u64 << 48));
            state.set_reg(3, 0);
            // signed 10-bit -1 (S=1, imm9=0x1ff) scaled by 8 == -8.
            let word = enc_ldraa(true, true, 0x1ff, true, 2, 3);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.reg(3), stored);
            assert_eq!(state.reg(2), data_addr + 8);
            assert_eq!(state.pc, PC + 4);
        }
        // Rn = SP is the base and writeback updates SP.
        {
            let mut state = GuestState {
                pc: PC,
                sp: polluted_base,
                ..Default::default()
            };
            state.set_reg(4, 0);
            let word = enc_ldraa(false, false, 1, true, 31, 4);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.reg(4), stored);
            assert_eq!(state.sp, data_addr + 8);
            assert_eq!(state.pc, PC + 4);
        }
        // Faulting load reports the authenticated address and does not write
        // the destination or perform writeback.
        {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            let bad = base + 0x5000;
            state.set_reg(1, bad | (0x7fu64 << 47));
            state.set_reg(2, 0xdead);
            let word = enc_ldraa(false, false, 0, true, 1, 2);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::MemoryFault(bad)
            );
            assert_eq!(state.reg(2), 0xdead);
            assert_eq!(state.reg(1), bad | (0x7fu64 << 47));
            assert_eq!(state.pc, PC);
        }
    }

    // -----------------------------------------------------------------------
    // LRCPC2: LDAPUR* / STLUR*
    // -----------------------------------------------------------------------

    #[test]
    fn lrcpc2_ldapur_stlur_all_forms() {
        let (mut memory, base) = test_memory();
        let addr = base + 0x100;

        // Store forms: STLUR{B,H,W,X}, positive/negative unscaled offsets.
        for size in 0..=3u32 {
            let mask = mask_for(size);
            let value = 0x0123_4567_89ab_cdef & mask;
            let stored = value | !mask; // upper bits must be ignored
            for imm in [0i32, 1, -1, 0xff, -0x100] {
                let target = addr.wrapping_add(imm as i64 as u64);
                write_sized(&mut memory, target, size, !mask).unwrap();
                let mut state = GuestState {
                    pc: PC,
                    ..Default::default()
                };
                state.set_reg(5, addr);
                state.set_reg(7, stored);
                let word = enc_ldapur(size, 0, imm, 5, 7);
                assert_eq!(
                    emulate(&mut state, &mut memory, word),
                    EmulateOutcome::Emulated,
                    "size={size} imm={imm}"
                );
                assert_eq!(read_sized(&memory, target, size).unwrap(), value);
                assert_eq!(state.reg(5), addr);
                assert_eq!(state.reg(7), stored);
                assert_eq!(state.pc, PC + 4);
            }
        }
        // STLUR with Rt = XZR stores zero; Rn = SP is the base.
        {
            let target = addr + 8;
            write_sized(&mut memory, target, 3, u64::MAX).unwrap();
            let mut state = GuestState {
                pc: PC,
                sp: addr,
                ..Default::default()
            };
            let word = enc_ldapur(3, 0, 8, 31, 31);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(read_sized(&memory, target, 3).unwrap(), 0);
            assert_eq!(state.sp, addr);
            assert_eq!(state.pc, PC + 4);
        }

        // Unsigned load forms: LDAPUR{B,H,W,X}, zero-extended.
        for size in 0..=3u32 {
            let mask = mask_for(size);
            let value = 0xfedc_ba98_7654_3210 & mask;
            let target = addr - 1;
            write_sized(&mut memory, target, size, value).unwrap();
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(5, addr);
            state.set_reg(8, u64::MAX);
            let word = enc_ldapur(size, 1, -1, 5, 8);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated,
                "size={size}"
            );
            assert_eq!(state.reg(8), value, "size={size}");
            assert_eq!(state.pc, PC + 4);
        }
        // Rt = XZR discards the loaded value; Rn = SP is the base.
        {
            write_sized(&mut memory, addr, 3, 0x1234).unwrap();
            let mut state = GuestState {
                pc: PC,
                sp: addr,
                ..Default::default()
            };
            state.set_reg(8, 0xdead);
            let word = enc_ldapur(3, 1, 0, 31, 31);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.reg(8), 0xdead);
            assert_eq!(state.pc, PC + 4);
        }

        // Signed load to X: LDAPURSB/SH/SW.
        for (size, raw, expected) in [
            (0u32, 0x80u64, (-128i64) as u64),
            (0, 0x7f, 0x7f),
            (1, 0x8000, (-0x8000i64) as u64),
            (1, 0x7fff, 0x7fff),
            (2, 0x8000_0000, 0xffff_ffff_8000_0000u64),
            (2, 0x7fff_ffff, 0x7fff_ffff),
        ] {
            write_sized(&mut memory, addr, size, raw).unwrap();
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(5, addr);
            let word = enc_ldapur(size, 2, 0, 5, 9);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.reg(9), expected, "size={size} raw={raw:#x}");
            assert_eq!(state.pc, PC + 4);
        }
        // Signed load to W (zero-extended into the 64-bit register view).
        for (size, raw, expected) in [
            (0u32, 0x80u64, 0x0000_0000_ffff_ff80u64),
            (0, 0x7f, 0x7f),
            (1, 0x8000, 0x0000_0000_ffff_8000),
            (1, 0x7fff, 0x7fff),
        ] {
            write_sized(&mut memory, addr, size, raw).unwrap();
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(5, addr);
            state.set_reg(9, 0xdead_beef);
            let word = enc_ldapur(size, 3, 0, 5, 9);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.reg(9), expected, "size={size} raw={raw:#x}");
            assert_eq!(state.pc, PC + 4);
        }

        // Unaligned accesses are allowed for both loads and stores.
        assert!(memory.write_bytes(addr + 1, &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]));
        {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(5, addr + 1);
            let word = enc_ldapur(3, 1, 0, 5, 1);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(state.reg(1), 0x8877_6655_4433_2211);
        }
        {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(5, addr + 3);
            state.set_reg(2, 0xbeef);
            let word = enc_ldapur(1, 0, 0, 5, 2);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated
            );
            assert_eq!(read_sized(&memory, addr + 3, 1).unwrap(), 0xbeef);
        }
    }

    #[test]
    fn lrcpc2_reserved_and_faulting_forms() {
        let (mut memory, base) = test_memory();

        // Reserved opc/size combinations return Unsupported before touching
        // memory (base register 0 would otherwise fault).
        let mut state = GuestState {
            pc: PC,
            ..Default::default()
        };
        for word in [
            enc_ldapur(3, 2, 0, 5, 1),             // signed X with size 3
            enc_ldapur(3, 3, 0, 5, 1),             // signed W with size 3
            enc_ldapur(2, 3, 0, 5, 1),             // signed W with size 2
            enc_ldapur(2, 1, 0, 5, 1) | (1 << 10), // bits 11:10 != 00
            enc_ldapur(2, 1, 0, 5, 1) | (1 << 11),
            enc_ldapur(2, 1, 0, 5, 1) | (1 << 21),
        ] {
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Unsupported,
                "word={word:#010x}"
            );
            assert_eq!(state.pc, PC);
        }

        // Unmapped load/store faults without modifying registers or PC.
        let bad = base + 0x5000;
        for (opc, size) in [(0u32, 3u32), (1, 3)] {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            state.set_reg(5, bad);
            state.set_reg(7, 0x55aa);
            let word = enc_ldapur(size, opc, 4, 5, 7);
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::MemoryFault(bad + 4)
            );
            assert_eq!(state.pc, PC);
            assert_eq!(state.reg(5), bad);
            assert_eq!(state.reg(7), 0x55aa);
        }

        // Access crossing the end of the mapping faults at the starting
        // address, with no partial store and no PC advance.
        let edge = base + 0x4000 - 1;
        assert!(memory.write_bytes(base + 0x4000 - 1, &[0xaa]));
        let mut state = GuestState {
            pc: PC,
            ..Default::default()
        };
        state.set_reg(5, edge);
        state.set_reg(7, 0x1122);
        let word = enc_ldapur(1, 0, 0, 5, 7); // STLURH crosses mapping end
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::MemoryFault(edge)
        );
        assert_eq!(state.pc, PC);
        assert_eq!(memory.read_bytes(edge, 1), Some(&[0xaa][..]));

        // Wrapping base + negative offset faults on the wrapped address; TBI
        // ignores the top byte, so the effective fault address is 56-bit.
        let mut state = GuestState {
            pc: PC,
            ..Default::default()
        };
        state.set_reg(5, 0);
        let word = enc_ldapur(2, 1, -1, 5, 1);
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::MemoryFault(0x00ff_ffff_ffff_ffff)
        );
        assert_eq!(state.pc, PC);

        // Aligned access right up to the mapping edge succeeds.
        let last = base + 0x4000 - 8;
        assert!(memory.write_u64(last, 0x0123_4567_89ab_cdef));
        let mut state = GuestState {
            pc: PC,
            ..Default::default()
        };
        state.set_reg(5, last);
        let word = enc_ldapur(3, 1, 0, 5, 6);
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::Emulated
        );
        assert_eq!(state.reg(6), 0x0123_4567_89ab_cdef);
        assert_eq!(state.pc, PC + 4);
    }

    // -----------------------------------------------------------------------
    // FlagM SETF8/SETF16, SB, DPB2 DC CVADP
    // -----------------------------------------------------------------------

    #[test]
    fn setf8_setf16_evaluate_nzv_and_preserve_c() {
        let (mut memory, _) = test_memory();

        let cases8: [(u64, u32, u32, u32); 7] = [
            (0x0000_0000, 0, 1, 0), // N, Z, V
            (0x0000_0001, 0, 0, 0),
            (0x0000_0080, 1, 0, 1), // bit8=0 ^ bit7=1
            (0x0000_0180, 1, 0, 0),
            (0x0000_0100, 0, 1, 1), // low byte zero, bit8=1 ^ bit7=0
            (0xabcd_ef7f, 0, 0, 1), // high bits ignored for N/Z
            (0xffff_ffff_ffff_ff00, 0, 1, 1),
        ];
        let cases16: [(u64, u32, u32, u32); 7] = [
            (0x0000_0000, 0, 1, 0),
            (0x0000_7fff, 0, 0, 0),
            (0x0000_8000, 1, 0, 1), // bit16=0 ^ bit15=1
            (0x0001_8000, 1, 0, 0),
            (0x0001_0000, 0, 1, 1), // low half zero, bit16=1 ^ bit15=0
            (0xffff_0000_ffff_0000, 0, 1, 1),
            (0xffff_ffff_ffff_ff7f, 1, 0, 0),
        ];
        for (is16, cases) in [(false, &cases8[..]), (true, &cases16[..])] {
            for &(reg, n, z, v) in cases {
                for carry_in in [false, true] {
                    let mut state = GuestState {
                        pc: PC,
                        ..Default::default()
                    };
                    state.set_reg(5, reg);
                    let mut initial = NZCV_N | NZCV_Z | NZCV_V;
                    if carry_in {
                        initial |= NZCV_C;
                    }
                    state.nzcv = initial;
                    let word = enc_setf(is16, 5);
                    assert_eq!(
                        emulate(&mut state, &mut memory, word),
                        EmulateOutcome::Emulated
                    );
                    let mut expected = 0;
                    if n != 0 {
                        expected |= NZCV_N;
                    }
                    if z != 0 {
                        expected |= NZCV_Z;
                    }
                    if v != 0 {
                        expected |= NZCV_V;
                    }
                    if carry_in {
                        expected |= NZCV_C;
                    }
                    assert_eq!(state.nzcv, expected, "is16={is16} reg={reg:#x}");
                    assert_eq!(state.pc, PC + 4);
                }
            }
        }

        // WZR source: low value is zero, so N=0, Z=1, V=0 (C preserved).
        let mut state = GuestState {
            pc: PC,
            nzcv: NZCV_C | NZCV_N,
            ..Default::default()
        };
        let word = enc_setf(false, 31);
        assert_eq!(
            emulate(&mut state, &mut memory, word),
            EmulateOutcome::Emulated
        );
        assert_eq!(state.nzcv, NZCV_C | NZCV_Z);
        assert_eq!(state.pc, PC + 4);
    }

    #[test]
    fn sb_and_dc_cvadp_are_noops_and_near_misses_unsupported() {
        let (mut memory, _) = test_memory();
        for word in [
            0xd503_30ff, // sb
            0xd50b_7d20, // dc cvadp, x0
            0xd50b_7d27, // dc cvadp, x7
        ] {
            let mut state = GuestState {
                pc: PC,
                nzcv: 0xa,
                ..Default::default()
            };
            state.set_reg(0, 0x1234);
            state.set_reg(7, 0x5678);
            let before = state.clone();
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Emulated,
                "word={word:#010x}"
            );
            assert_eq!(state.pc, PC + 4);
            let mut expected = before;
            expected.pc = PC + 4;
            assert_eq!(state, expected);
        }

        // Similar-looking words that are not SB / DC CVADP fall through.
        for word in [
            0xd503_30bf, // dmb ish (decoded by JIT, not pac.rs)
            0xd50b_7c20, // dc cvap (decoded by Dynarmic sys_dc)
            0xd50b_7d40, // reserved bit6 variant
        ] {
            let mut state = GuestState {
                pc: PC,
                ..Default::default()
            };
            assert_eq!(
                emulate(&mut state, &mut memory, word),
                EmulateOutcome::Unsupported,
                "word={word:#010x}"
            );
            assert_eq!(state.pc, PC);
        }
    }
    #[test]
    fn lse2_unaligned_atomics_within_16_byte_block() {
        let (mut memory, base) = test_memory();
        let block = base + 0x100;
        assert_eq!(block % 16, 0);
        let seed = [0xA5u8; 16];

        for size in 0..=3u32 {
            let bytes = 1usize << size;
            let mask = mask_for(size);
            let mut offsets: Vec<u64> = (0..16u64)
                .filter(|off| off % bytes as u64 != 0 && off + bytes as u64 <= 16)
                .collect();
            if offsets.is_empty() {
                // 1-byte accesses are always naturally aligned; still exercise
                // one near the end of the block.
                offsets.push(5);
            }
            for off in offsets {
                let target = block + off;
                let old_val = 0x1122_3344_5566_7788u64 & mask;
                let new_val = 0x99AA_BBCC_DDEE_FF00u64 & mask;
                let other = 0x0F1E_2D3C_4B5A_6978u64 & mask;

                // --- CAS match + mismatch ---
                assert!(memory.write_bytes(block, &seed));
                write_sized(&mut memory, target, size, old_val).unwrap();
                let mut st = GuestState {
                    pc: PC,
                    ..Default::default()
                };
                st.set_reg(5, target);
                st.set_reg(3, old_val);
                st.set_reg(4, new_val);
                let word = enc_cas(size, false, false, 3, 5, 4);
                assert_eq!(
                    emulate(&mut st, &mut memory, word),
                    EmulateOutcome::Emulated,
                    "CAS size={size} off={off}"
                );
                assert_eq!(st.reg(3), old_val);
                assert_eq!(st.pc, PC + 4);
                let mut expected = seed;
                expected[off as usize..off as usize + bytes]
                    .copy_from_slice(&new_val.to_le_bytes()[..bytes]);
                assert_eq!(
                    memory.read_bytes(block, 16).unwrap(),
                    &expected[..],
                    "CAS must update only the addressed bytes (size={size} off={off})"
                );

                // Mismatch returns the current value and leaves memory alone.
                assert!(memory.write_bytes(block, &seed));
                write_sized(&mut memory, target, size, old_val).unwrap();
                let mut st = GuestState {
                    pc: PC,
                    ..Default::default()
                };
                st.set_reg(5, target);
                st.set_reg(3, other);
                st.set_reg(4, new_val);
                assert_eq!(
                    emulate(&mut st, &mut memory, word),
                    EmulateOutcome::Emulated,
                    "CAS mismatch size={size} off={off}"
                );
                assert_eq!(st.reg(3), old_val);
                let mut expected = seed;
                expected[off as usize..off as usize + bytes]
                    .copy_from_slice(&old_val.to_le_bytes()[..bytes]);
                assert_eq!(memory.read_bytes(block, 16).unwrap(), &expected[..]);

                // --- RMW: LDADD, LDSET, SWP ---
                for (opc, operand) in [
                    (0x0u32, 0x0102_0304_0506_0708u64 & mask), // LDADD
                    (0x3u32, 0x0F0F_0F0F_F0F0_F0F0u64 & mask), // LDSET
                    (0x8u32, new_val),                         // SWP
                ] {
                    assert!(memory.write_bytes(block, &seed));
                    write_sized(&mut memory, target, size, old_val).unwrap();
                    let mut st = GuestState {
                        pc: PC,
                        ..Default::default()
                    };
                    st.set_reg(6, target);
                    st.set_reg(5, operand);
                    let word = enc_rmw(size, opc, false, false, 5, 6, 4);
                    assert_eq!(
                        emulate(&mut st, &mut memory, word),
                        EmulateOutcome::Emulated,
                        "RMW opc={opc} size={size} off={off}"
                    );
                    assert_eq!(st.reg(4), old_val, "RMW must return old value");
                    let result = match opc {
                        0x0 => old_val.wrapping_add(operand) & mask,
                        0x3 => (old_val | operand) & mask,
                        _ => operand & mask,
                    };
                    let mut expected = seed;
                    expected[off as usize..off as usize + bytes]
                        .copy_from_slice(&result.to_le_bytes()[..bytes]);
                    assert_eq!(
                        memory.read_bytes(block, 16).unwrap(),
                        &expected[..],
                        "RMW opc={opc} must preserve neighbouring bytes"
                    );
                }

                // --- LDAPR ---
                assert!(memory.write_bytes(block, &seed));
                write_sized(&mut memory, target, size, old_val).unwrap();
                let mut st = GuestState {
                    pc: PC,
                    ..Default::default()
                };
                st.set_reg(5, target);
                st.set_reg(4, 0);
                let word = enc_ldapr(size, 5, 4);
                assert_eq!(
                    emulate(&mut st, &mut memory, word),
                    EmulateOutcome::Emulated,
                    "LDAPR size={size} off={off}"
                );
                assert_eq!(st.reg(4), old_val);
                let mut expected = seed;
                expected[off as usize..off as usize + bytes]
                    .copy_from_slice(&old_val.to_le_bytes()[..bytes]);
                assert_eq!(memory.read_bytes(block, 16).unwrap(), &expected[..]);
            }
        }
    }

    #[test]
    fn lse2_unaligned_accesses_crossing_16_byte_block_fault() {
        let (mut memory, base) = test_memory();
        let block = base + 0x100;
        let pattern: Vec<u8> = (0..32u8)
            .map(|i| i.wrapping_mul(7).wrapping_add(3))
            .collect();

        for size in 1..=3u32 {
            let bytes = 1usize << size;
            let mut tested = false;
            for off in 0..16u64 {
                if off % bytes as u64 == 0 || off + bytes as u64 <= 16 {
                    continue;
                }
                tested = true;
                let target = block + off;
                assert!(memory.write_bytes(block, &pattern));
                let before = memory.read_bytes(block, 32).unwrap().to_vec();

                let mut st = GuestState {
                    pc: PC,
                    ..Default::default()
                };
                st.set_reg(5, target);
                st.set_reg(3, 0x1234);
                st.set_reg(4, 0x5678);
                let word = enc_cas(size, false, false, 3, 5, 4);
                assert_eq!(
                    emulate(&mut st, &mut memory, word),
                    EmulateOutcome::MemoryFault(target),
                    "CAS crossing 16-byte block size={size} off={off}"
                );
                assert_eq!(st.pc, PC);

                let mut st = GuestState {
                    pc: PC,
                    ..Default::default()
                };
                st.set_reg(5, target);
                st.set_reg(1, 7);
                let word = enc_rmw(size, 0, false, false, 1, 5, 2);
                assert_eq!(
                    emulate(&mut st, &mut memory, word),
                    EmulateOutcome::MemoryFault(target),
                    "RMW crossing 16-byte block size={size} off={off}"
                );
                assert_eq!(st.pc, PC);

                let mut st = GuestState {
                    pc: PC,
                    ..Default::default()
                };
                st.set_reg(5, target);
                let word = enc_ldapr(size, 5, 4);
                assert_eq!(
                    emulate(&mut st, &mut memory, word),
                    EmulateOutcome::MemoryFault(target),
                    "LDAPR crossing 16-byte block size={size} off={off}"
                );
                assert_eq!(st.pc, PC);

                assert_eq!(
                    memory.read_bytes(block, 32).unwrap(),
                    &before[..],
                    "crossing access must not modify memory"
                );
            }
            assert!(tested, "no crossing offsets for size={size}");
        }
    }

    #[test]
    fn lse2_unaligned_stress_with_aligned_neighbours() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let (mut memory, base) = test_memory();
        let block = base + 0x100;
        assert_eq!(block % 16, 0);
        assert!(memory.write_bytes(block, &[0u8; 16]));

        // 4-byte unaligned target at block+1 (bytes 1..5) and an independent
        // aligned 8-byte neighbour at block+8 (bytes 8..16).
        let target = block + 1;
        let neighbour = block + 8;
        let target_ptr = target as usize;
        let neighbour_ptr = neighbour as usize;
        let target_iters = 10_000usize;
        let writer_iters = 10_000usize;
        let neighbour_iters = 10_000usize;

        let writer = std::thread::spawn(move || {
            for _ in 0..writer_iters {
                unsafe {
                    crate::lse_atomics::rmw(target_ptr as *mut u8, 2, 0, 1);
                }
            }
            for _ in 0..neighbour_iters {
                unsafe {
                    crate::lse_atomics::rmw(neighbour_ptr as *mut u8, 3, 0, 1);
                }
            }
        });

        let stop = Arc::new(AtomicBool::new(false));
        let stop_reader = Arc::clone(&stop);
        let reader = std::thread::spawn(move || {
            let mut last = 0u64;
            while !stop_reader.load(Ordering::Relaxed) {
                let value = unsafe { crate::lse_atomics::ldapr(target_ptr as *const u8, 2) };
                assert!(
                    value >= last,
                    "unaligned LDAPR went backwards: {last} -> {value}"
                );
                assert!(value <= (target_iters + writer_iters) as u64);
                last = value;
            }
        });

        let mut done = 0usize;
        let mut fault = None;
        while done < target_iters {
            let old = read_sized(&memory, target, 2).unwrap();
            let new = (old + 1) & 0xffff_ffff;
            let mut st = GuestState {
                pc: PC,
                ..Default::default()
            };
            st.set_reg(5, target);
            st.set_reg(3, old);
            st.set_reg(4, new);
            let word = enc_cas(2, false, false, 3, 5, 4);
            match emulate(&mut st, &mut memory, word) {
                EmulateOutcome::Emulated => {
                    if st.reg(3) == old {
                        done += 1;
                    }
                }
                other => {
                    fault = Some(other);
                    break;
                }
            }
        }
        writer.join().unwrap();
        stop.store(true, Ordering::Relaxed);
        reader.join().unwrap();
        if let Some(fault) = fault {
            panic!("unaligned CAS faulted during stress: {fault:?}");
        }

        assert_eq!(
            read_sized(&memory, target, 2).unwrap(),
            (target_iters + writer_iters) as u64
        );
        assert_eq!(
            read_sized(&memory, neighbour, 3).unwrap(),
            neighbour_iters as u64
        );
        let bytes = memory.read_bytes(block, 16).unwrap();
        for &idx in &[0usize, 5, 6, 7] {
            assert_eq!(bytes[idx], 0, "neighbouring byte {idx} was clobbered");
        }
    }

    #[test]
    fn lse_and_pac_fault_on_nonwritable_and_noaccess_pages() {
        let (mut memory, base) = test_memory();
        let addr = base + 0x100;
        assert!(memory.write_bytes(addr, &[0x11u8; 32]));

        memory.protect(base, 0x4000, 1).expect("protect R");
        assert!(
            memory.read_bytes_mut(addr, 8).is_none(),
            "precondition: read-only page must reject mutable slices"
        );

        // CAS/RMW need read+write, so a read-only page faults without writing.
        for size in 0..=3u32 {
            let mut st = GuestState {
                pc: PC,
                ..Default::default()
            };
            st.set_reg(5, addr);
            st.set_reg(3, 0x1111_1111_1111_1111 & mask_for(size));
            st.set_reg(4, 0x2222_2222_2222_2222 & mask_for(size));
            let word = enc_cas(size, false, false, 3, 5, 4);
            assert_eq!(
                emulate(&mut st, &mut memory, word),
                EmulateOutcome::MemoryFault(addr),
                "CAS on read-only page size={size}"
            );
            assert_eq!(st.pc, PC);

            let mut st = GuestState {
                pc: PC,
                ..Default::default()
            };
            st.set_reg(5, addr);
            st.set_reg(1, 1);
            let word = enc_rmw(size, 0, false, false, 1, 5, 2);
            assert_eq!(
                emulate(&mut st, &mut memory, word),
                EmulateOutcome::MemoryFault(addr),
                "RMW on read-only page size={size}"
            );
            assert_eq!(st.pc, PC);
        }

        // LDAPR and LDRAA only need read permission.
        let mut st = GuestState {
            pc: PC,
            ..Default::default()
        };
        st.set_reg(5, addr);
        let word = enc_ldapr(2, 5, 4);
        assert_eq!(
            emulate(&mut st, &mut memory, word),
            EmulateOutcome::Emulated
        );
        assert_eq!(st.reg(4), 0x1111_1111);

        // LDRAA x4, [x5] (imm=0, no writeback) from a readable page.
        let ldraa = 0xF820_04A4u32;
        let mut st = GuestState {
            pc: PC,
            ..Default::default()
        };
        st.set_reg(5, addr);
        assert_eq!(
            emulate(&mut st, &mut memory, ldraa),
            EmulateOutcome::Emulated
        );
        assert_eq!(st.reg(4), 0x1111_1111_1111_1111);
        assert_eq!(
            memory.read_bytes(addr, 8).unwrap(),
            &[0x11u8; 8],
            "faulting atomics must not modify the read-only page"
        );

        // PROT_NONE: all reads and atomics fault.
        memory.protect(base, 0x4000, 0).expect("protect none");
        assert!(memory.read_bytes(addr, 1).is_none());
        let mut st = GuestState {
            pc: PC,
            ..Default::default()
        };
        st.set_reg(5, addr);
        let word = enc_ldapr(2, 5, 4);
        assert_eq!(
            emulate(&mut st, &mut memory, word),
            EmulateOutcome::MemoryFault(addr)
        );
        let mut st = GuestState {
            pc: PC,
            ..Default::default()
        };
        st.set_reg(5, addr);
        st.set_reg(3, 0);
        st.set_reg(4, 0x55);
        let word = enc_cas(2, false, false, 3, 5, 4);
        assert_eq!(
            emulate(&mut st, &mut memory, word),
            EmulateOutcome::MemoryFault(addr)
        );
        let mut st = GuestState {
            pc: PC,
            ..Default::default()
        };
        st.set_reg(5, addr);
        assert_eq!(
            emulate(&mut st, &mut memory, ldraa),
            EmulateOutcome::MemoryFault(addr)
        );
        assert_eq!(st.pc, PC);
    }

}
