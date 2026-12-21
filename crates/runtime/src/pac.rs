//! Emulation of the arm64e pointer-authentication and pointer-auth load/store
//! instructions that the Eden Dynarmic frontend leaves undecoded (its decoder
//! tables comment out the ARMv8.3 PAuth extension, so reaching one produces an
//! interpreter fallback).
//!
//! Our model treats pointer signatures as opaque bits that are never checked:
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
//! This is the behavior described in `docs/research/m2-abi-notes.md` §7.4,
//! chosen so the JIT never raises a PAC failure and never needs Apple's
//! per-process keys.

use macsandbox_arch::GuestState;
use macsandbox_kernel::GuestMemory;

/// Canonicalization mask for a code/instruction pointer: preserve bit 55 and
/// the 47-bit user address (bits 46:0), clear the signature field (bits 63:56
/// and 54:47).
const CODE_PTR_MASK: u64 = 0x0080_7FFF_FFFF_FFFF;

/// Canonicalization mask for a data pointer: user data pointers use TBI, so a
/// PAC sign/auth preserves the top byte (bits 63:56) and bit 55, while the
/// signature occupies bits 54:47. Keeping the top byte preserves ObjC's
/// `FAST_IS_RW_POINTER` marker (bit 63) and pointer tags across re-signing.
const DATA_PTR_MASK: u64 = 0xFF80_7FFF_FFFF_FFFF;

/// Result of emulating one fallback instruction.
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

fn read_sized(memory: &GuestMemory, addr: u64, size: u32) -> Result<u64, EmulateOutcome> {
    let bytes = 1usize << size;
    let slice = memory
        .read_bytes(addr, bytes)
        .ok_or(EmulateOutcome::MemoryFault(addr))?;
    let mut value = 0u64;
    for (i, &byte) in slice.iter().enumerate() {
        value |= u64::from(byte) << (8 * i);
    }
    Ok(value)
}

fn write_sized(
    memory: &mut GuestMemory,
    addr: u64,
    size: u32,
    value: u64,
) -> Result<(), EmulateOutcome> {
    let bytes = 1usize << size;
    let dst = memory
        .read_bytes_mut(addr, bytes)
        .ok_or(EmulateOutcome::MemoryFault(addr))?;
    let encoded = value.to_le_bytes();
    dst.copy_from_slice(&encoded[..bytes]);
    Ok(())
}

fn mask_for(size: u32) -> u64 {
    match size {
        0 => 0xff,
        1 => 0xffff,
        2 => 0xffff_ffff,
        _ => u64::MAX,
    }
}

fn sign_extend(value: u64, size: u32) -> i64 {
    let bits = 8u32 << size;
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

fn emulate_inner(
    state: &mut GuestState,
    memory: &mut GuestMemory,
    word: u32,
) -> Result<&'static str, EmulateOutcome> {
    // --- LSE atomic memory operations (LDADD/LDCLR/.../SWP/LDAPR) ----------
    // Encoding: size | 111000 | A | R | 1 | Rs | opc[4] | 0 | 0 | Rn | Rt.
    // LDAPR shares the space with opc = 1100 (bits 15..12).  Bits 11..10 are
    // zero for both RMW and LDAPR, which distinguishes them from LDRAA (whose
    // bit 10 is fixed to 1).
    if (word & 0x3f20_0c00) == 0x3820_0000 {
        let size = (word >> 30) & 3;
        let rs = (word >> 16) & 31;
        let opc = (word >> 12) & 0xf;
        let n = (word >> 5) & 31;
        let t = word & 31;
        let addr = if n == 31 {
            state.sp
        } else {
            state.reg(n as u8)
        };
        if opc == 0xc {
            // LDAPR (and byte/halfword forms)
            let value = read_sized(memory, addr, size)?;
            if t != 31 {
                state.set_reg(t as u8, value);
            }
            state.pc = state.pc.wrapping_add(4);
            return Ok("LDAPR");
        }
        let mask = mask_for(size);
        let operand = state.reg(rs as u8) & mask;
        let old = read_sized(memory, addr, size)? & mask;
        let new_value = match opc {
            0x0 => old.wrapping_add(operand),
            0x1 => old & !operand,
            0x2 => old ^ operand,
            0x3 => old | operand,
            0x4 => {
                if sign_extend(old, size) >= sign_extend(operand, size) {
                    old
                } else {
                    operand
                }
            }
            0x5 => {
                if sign_extend(old, size) <= sign_extend(operand, size) {
                    old
                } else {
                    operand
                }
            }
            0x6 => old.max(operand),
            0x7 => old.min(operand),
            0x8 => operand,
            _ => return Err(EmulateOutcome::Unsupported),
        } & mask;
        write_sized(memory, addr, size, new_value)?;
        if t != 31 {
            state.set_reg(t as u8, old);
        }
        state.pc = state.pc.wrapping_add(4);
        return Ok("atomic RMW");
    }

    // --- LSE compare-and-swap (CAS/CASB/CASH) ------------------------------
    let cas_size = if matches(word, "1z0010001L1sssssp11111nnnnnttttt") {
        Some(if (word >> 30) & 1 == 0 { 2 } else { 3 })
    } else if matches(word, "000010001L1sssssp11111nnnnnttttt") {
        Some(0)
    } else if matches(word, "010010001L1sssssp11111nnnnnttttt") {
        Some(1)
    } else {
        None
    };
    if let Some(size) = cas_size {
        let rs = (word >> 16) & 31;
        let n = (word >> 5) & 31;
        let t = word & 31;
        let addr = if n == 31 {
            state.sp
        } else {
            state.reg(n as u8)
        };
        let mask = mask_for(size);
        let compare = state.reg(rs as u8) & mask;
        let new_value = state.reg(t as u8) & mask;
        let old = read_sized(memory, addr, size)? & mask;
        if old == compare {
            write_sized(memory, addr, size, new_value)?;
        }
        if rs != 31 {
            state.set_reg(rs as u8, old);
        }
        state.pc = state.pc.wrapping_add(4);
        return Ok("CAS");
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
        let value = memory
            .read_u64(addr)
            .ok_or(EmulateOutcome::MemoryFault(addr))?;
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

    Err(EmulateOutcome::Unsupported)
}
