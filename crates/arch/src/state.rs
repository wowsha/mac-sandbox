//! Guest CPU state shared by the JIT and the kernel layer.

/// Negative flag in NZCV.
pub const NZCV_N: u32 = 1 << 3;
/// Zero flag in NZCV.
pub const NZCV_Z: u32 = 1 << 2;
/// Carry flag in NZCV.
pub const NZCV_C: u32 = 1 << 1;
/// Overflow flag in NZCV.
pub const NZCV_V: u32 = 1 << 0;

/// Architectural state of one arm64 thread.
///
/// The layout is `#[repr(C)]` because the JIT reads and writes fields at
/// compile-time-known offsets.
#[repr(C)]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GuestState {
    /// x0 through x30. x31 is not stored: it is ZR or SP depending on context.
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub nzcv: u32,
    pub _reserved: u32,
}

impl GuestState {
    /// Reads a general register; 31 reads as zero.
    #[inline]
    pub fn reg(&self, r: u8) -> u64 {
        if r >= 31 { 0 } else { self.x[r as usize] }
    }

    /// Writes a general register; writes to 31 are discarded.
    #[inline]
    pub fn set_reg(&mut self, r: u8, value: u64) {
        if r < 31 {
            self.x[r as usize] = value;
        }
    }

    #[inline]
    pub fn set_carry(&mut self, carry: bool) {
        if carry {
            self.nzcv |= NZCV_C;
        } else {
            self.nzcv &= !NZCV_C;
        }
    }

    #[inline]
    pub fn carry(&self) -> bool {
        self.nzcv & NZCV_C != 0
    }

    /// Evaluates an A64 condition code against the current NZCV flags.
    pub fn cond_holds(&self, cond: u8) -> bool {
        let n = self.nzcv & NZCV_N != 0;
        let z = self.nzcv & NZCV_Z != 0;
        let c = self.nzcv & NZCV_C != 0;
        let v = self.nzcv & NZCV_V != 0;
        match cond & 0xF {
            0x0 => z,            // EQ
            0x1 => !z,           // NE
            0x2 => c,            // CS/HS
            0x3 => !c,           // CC/LO
            0x4 => n,            // MI
            0x5 => !n,           // PL
            0x6 => v,            // VS
            0x7 => !v,           // VC
            0x8 => c && !z,      // HI
            0x9 => !c || z,      // LS
            0xA => n == v,       // GE
            0xB => n != v,       // LT
            0xC => !z && n == v, // GT
            0xD => z || n != v,  // LE
            0xE => true,         // AL
            _ => false,          // NV
        }
    }
}
