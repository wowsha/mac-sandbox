//! A64 instruction decoder.
//!
//! The decoder recognises the integer subset the baseline JIT supports. Any
//! other instruction becomes [`Insn::Unsupported`] so the runtime can report
//! the exact address and encoding instead of silently doing the wrong thing.

/// A decoded A64 instruction. Branch targets and ADR/ADRP results are absolute
/// guest virtual addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insn {
    MovWide {
        sf: bool,
        opc: u8,
        hw: u8,
        imm16: u32,
        rd: u8,
    },
    Adr {
        rd: u8,
        value: u64,
    },
    Adrp {
        rd: u8,
        value: u64,
    },
    Svc {
        imm: u16,
    },
    B {
        target: u64,
    },
    Bl {
        target: u64,
    },
    Ret {
        rn: u8,
    },
    Br {
        rn: u8,
    },
    Blr {
        rn: u8,
    },
    BCond {
        cond: u8,
        target: u64,
    },
    Cbz {
        sf: bool,
        is_nz: bool,
        rt: u8,
        target: u64,
    },
    AddSubImm {
        sf: bool,
        sub: bool,
        set_flags: bool,
        shift12: bool,
        imm12: u32,
        rn: u8,
        rd: u8,
    },
    AddSubShifted {
        sf: bool,
        sub: bool,
        set_flags: bool,
        shift: u8,
        amount: u8,
        rm: u8,
        rn: u8,
        rd: u8,
    },
    LogicalShifted {
        sf: bool,
        opc: u8,
        shift: u8,
        invert: bool,
        amount: u8,
        rm: u8,
        rn: u8,
        rd: u8,
    },
    LdrStrImm {
        size: u8,
        opc: u8,
        imm12: u32,
        rn: u8,
        rt: u8,
    },
    LdrLiteral {
        opc: u8,
        target: u64,
        rt: u8,
    },
    LdpStp {
        sf: bool,
        load: bool,
        /// 1 = post-index, 2 = signed offset (or non-temporal), 3 = pre-index.
        mode: u8,
        imm7: u8,
        rt: u8,
        rt2: u8,
        rn: u8,
    },
    Nop,
    Unsupported(u32),
}

fn sign_extend(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// Decodes one instruction word located at `pc`.
pub fn decode(word: u32, pc: u64) -> Insn {
    if word == 0xD503_201F {
        return Insn::Nop;
    }

    // Move wide (immediate): sf opc 100101 hw imm16 Rd
    if word & 0x1F80_0000 == 0x1280_0000 {
        return Insn::MovWide {
            sf: word >> 31 != 0,
            opc: ((word >> 29) & 0x3) as u8,
            hw: ((word >> 21) & 0x3) as u8,
            imm16: (word >> 5) & 0xFFFF,
            rd: (word & 0x1F) as u8,
        };
    }

    // ADR / ADRP: op immlo 10000 immhi Rd
    if word & 0x1F00_0000 == 0x1000_0000 {
        let immlo = (word >> 29) & 0x3;
        let immhi = (word >> 5) & 0x7FFFF;
        let imm = sign_extend(((immhi << 2) | immlo) as u64, 21);
        let rd = (word & 0x1F) as u8;
        if word >> 31 != 0 {
            let base = (pc & !0xFFF) as i64;
            return Insn::Adrp {
                rd,
                value: base.wrapping_add(imm << 12) as u64,
            };
        }
        return Insn::Adr {
            rd,
            value: pc.wrapping_add(imm as u64),
        };
    }

    // SVC #imm16
    if word & 0xFFE0_001F == 0xD400_0001 {
        return Insn::Svc {
            imm: ((word >> 5) & 0xFFFF) as u16,
        };
    }

    // B / BL
    if word & 0x7C00_0000 == 0x1400_0000 {
        let imm = sign_extend((word & 0x03FF_FFFF) as u64, 26) << 2;
        let target = pc.wrapping_add(imm as u64);
        return if word >> 31 != 0 {
            Insn::Bl { target }
        } else {
            Insn::B { target }
        };
    }

    // BR / BLR / RET
    if word & 0xFFFF_FC1F == 0xD61F_0000 {
        return Insn::Br {
            rn: ((word >> 5) & 0x1F) as u8,
        };
    }
    if word & 0xFFFF_FC1F == 0xD63F_0000 {
        return Insn::Blr {
            rn: ((word >> 5) & 0x1F) as u8,
        };
    }
    if word & 0xFFFF_FC1F == 0xD65F_0000 {
        return Insn::Ret {
            rn: ((word >> 5) & 0x1F) as u8,
        };
    }

    // B.cond
    if word & 0xFF00_0010 == 0x5400_0000 {
        let imm = sign_extend(((word >> 5) & 0x7FFFF) as u64, 19) << 2;
        return Insn::BCond {
            cond: (word & 0xF) as u8,
            target: pc.wrapping_add(imm as u64),
        };
    }

    // CBZ / CBNZ
    if word & 0x7E00_0000 == 0x3400_0000 {
        let imm = sign_extend(((word >> 5) & 0x7FFFF) as u64, 19) << 2;
        return Insn::Cbz {
            sf: word >> 31 != 0,
            is_nz: (word >> 24) & 1 != 0,
            rt: (word & 0x1F) as u8,
            target: pc.wrapping_add(imm as u64),
        };
    }

    // Add/subtract (immediate)
    if word & 0x1F80_0000 == 0x1100_0000 {
        return Insn::AddSubImm {
            sf: word >> 31 != 0,
            sub: (word >> 30) & 1 != 0,
            set_flags: (word >> 29) & 1 != 0,
            shift12: (word >> 22) & 1 != 0,
            imm12: (word >> 10) & 0xFFF,
            rn: ((word >> 5) & 0x1F) as u8,
            rd: (word & 0x1F) as u8,
        };
    }

    // Add/subtract (shifted register)
    if word & 0x1F20_0000 == 0x0B00_0000 {
        return Insn::AddSubShifted {
            sf: word >> 31 != 0,
            sub: (word >> 30) & 1 != 0,
            set_flags: (word >> 29) & 1 != 0,
            shift: ((word >> 22) & 0x3) as u8,
            rm: ((word >> 16) & 0x1F) as u8,
            amount: ((word >> 10) & 0x3F) as u8,
            rn: ((word >> 5) & 0x1F) as u8,
            rd: (word & 0x1F) as u8,
        };
    }

    // Logical (shifted register)
    if word & 0x1F00_0000 == 0x0A00_0000 {
        return Insn::LogicalShifted {
            sf: word >> 31 != 0,
            opc: ((word >> 29) & 0x3) as u8,
            shift: ((word >> 22) & 0x3) as u8,
            invert: (word >> 21) & 1 != 0,
            rm: ((word >> 16) & 0x1F) as u8,
            amount: ((word >> 10) & 0x3F) as u8,
            rn: ((word >> 5) & 0x1F) as u8,
            rd: (word & 0x1F) as u8,
        };
    }

    // Load/store register pair (immediate, integer): opc 101 0 0 mode L imm7 Rt2 Rn Rt
    if word & 0x3E00_0000 == 0x2800_0000 {
        let opc = (word >> 30) & 0x3;
        if opc == 0 || opc == 2 {
            return Insn::LdpStp {
                sf: opc == 2,
                load: (word >> 22) & 1 != 0,
                mode: ((word >> 23) & 0x3) as u8,
                imm7: ((word >> 15) & 0x7F) as u8,
                rt2: ((word >> 10) & 0x1F) as u8,
                rn: ((word >> 5) & 0x1F) as u8,
                rt: (word & 0x1F) as u8,
            };
        }
        // FP/SIMD load/store pairs are not supported yet.
        return Insn::Unsupported(word);
    }

    // Load/store register (unsigned immediate): size 111 0 01 opc imm12 Rn Rt
    if word & 0x3F00_0000 == 0x3900_0000 {
        return Insn::LdrStrImm {
            size: ((word >> 30) & 0x3) as u8,
            opc: ((word >> 22) & 0x3) as u8,
            imm12: (word >> 10) & 0xFFF,
            rn: ((word >> 5) & 0x1F) as u8,
            rt: (word & 0x1F) as u8,
        };
    }

    // Load register (literal): opc 011 0 00 imm19 Rt
    if word & 0x3F00_0000 == 0x1800_0000 {
        let imm = sign_extend(((word >> 5) & 0x7FFFF) as u64, 19) << 2;
        return Insn::LdrLiteral {
            opc: ((word >> 30) & 0x3) as u8,
            target: pc.wrapping_add(imm as u64),
            rt: (word & 0x1F) as u8,
        };
    }

    Insn::Unsupported(word)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_movz_x0_1() {
        assert_eq!(
            decode(0xD280_0020, 0x1000),
            Insn::MovWide {
                sf: true,
                opc: 2,
                hw: 0,
                imm16: 1,
                rd: 0
            }
        );
    }

    #[test]
    fn decodes_svc() {
        assert_eq!(decode(0xD400_1001, 0x1000), Insn::Svc { imm: 0x80 });
    }

    #[test]
    fn decodes_adr() {
        // adr x1, .+32 at pc 0x1000_0000
        let word = 0x1000_0101;
        assert_eq!(
            decode(word, 0x1_0000_0000),
            Insn::Adr {
                rd: 1,
                value: 0x1_0000_0020
            }
        );
    }

    #[test]
    fn decodes_branches() {
        assert_eq!(decode(0x1400_0002, 0x1000), Insn::B { target: 0x1008 });
        assert_eq!(decode(0x9400_0002, 0x1000), Insn::Bl { target: 0x1008 });
        assert_eq!(decode(0x17FF_FFFE, 0x1000), Insn::B { target: 0x0FF8 });
    }

    #[test]
    fn decodes_ret_and_nop() {
        assert_eq!(decode(0xD65F_03C0, 0), Insn::Ret { rn: 30 });
        assert_eq!(decode(0xD503_201F, 0), Insn::Nop);
    }

    #[test]
    fn decodes_load_store_pair() {
        // stp x29, x30, [sp, #-16]!
        assert_eq!(
            decode(0xA9BF_7BFD, 0),
            Insn::LdpStp {
                sf: true,
                load: false,
                mode: 3,
                imm7: 0x7E,
                rt: 29,
                rt2: 30,
                rn: 31,
            }
        );
        // ldp x29, x30, [sp], #16
        assert_eq!(
            decode(0xA8C1_7BFD, 0),
            Insn::LdpStp {
                sf: true,
                load: true,
                mode: 1,
                imm7: 2,
                rt: 29,
                rt2: 30,
                rn: 31,
            }
        );
    }

    #[test]
    fn unknown_instruction_is_reported() {
        assert_eq!(decode(0x0000_0000, 0), Insn::Unsupported(0));
    }
}
