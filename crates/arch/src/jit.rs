//! Baseline A64-to-x86-64 JIT.
//!
//! Each guest basic block is compiled into one host function:
//!
//! ```text
//! extern "C" fn(state: *mut GuestState) -> u64
//! ```
//!
//! Return value `1` means the block stopped at an `svc` and the runtime must
//! handle a syscall; `0` means the block ended at a branch and the next guest
//! PC is in `state.pc`.
//!
//! The generated code keeps the state pointer in RBX (saved in the prologue)
//! and uses only volatile host registers as scratch. For now every guest
//! instruction loads its operands from `GuestState` and stores its result
//! back; that keeps the first version easy to audit. Register caching inside
//! a block is a later optimization.

use std::fmt;
use std::mem::offset_of;

use crate::a64::{Insn, decode};
use crate::exec_mem::ExecutableMemory;
use crate::state::GuestState;

/// Maximum number of guest instructions in one compiled block.
const MAX_BLOCK_INSNS: usize = 128;

// Host registers used by generated code.
const RAX: u8 = 0;
const RCX: u8 = 1;
const RDX: u8 = 2;
const RBX: u8 = 3;
const R8: u8 = 8;
const R9: u8 = 9;
const R10: u8 = 10;
const R11: u8 = 11;

// GuestState field offsets.
const SP_OFF: u32 = offset_of!(GuestState, sp) as u32;
const PC_OFF: u32 = offset_of!(GuestState, pc) as u32;
const NZCV_OFF: u32 = offset_of!(GuestState, nzcv) as u32;

fn x_off(r: u8) -> u32 {
    (offset_of!(GuestState, x) + (r as usize & 31) * 8) as u32
}

/// A compiled basic block.
pub struct CompiledBlock {
    pub guest_pc: u64,
    pub instruction_count: usize,
    mem: ExecutableMemory,
}

impl CompiledBlock {
    /// Executes the block on `state`.
    ///
    /// Returns 1 if an `svc` was reached, 0 if the block ended at a branch.
    pub fn call(&self, state: &mut GuestState) -> u64 {
        // SAFETY: the compiled block has the signature below and the memory
        // stays executable for the lifetime of `self`.
        let f: unsafe extern "C" fn(*mut GuestState) -> u64 =
            unsafe { std::mem::transmute(self.mem.as_ptr()) };
        unsafe { f(state as *mut GuestState) }
    }
}

/// Why a block could not be compiled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    Unsupported { pc: u64, word: u32 },
    Truncated { pc: u64 },
    Emit(String),
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompileError::Unsupported { pc, word } => {
                write!(f, "unsupported A64 instruction {word:#010x} at {pc:#x}")
            }
            CompileError::Truncated { pc } => write!(f, "cannot read instruction at {pc:#x}"),
            CompileError::Emit(msg) => write!(f, "JIT emit error: {msg}"),
        }
    }
}

impl std::error::Error for CompileError {}

/// Compiles the basic block starting at `entry`.
///
/// `read` fetches a 32-bit guest instruction word from a guest address.
pub fn compile_block<F>(entry: u64, read: F) -> Result<CompiledBlock, CompileError>
where
    F: Fn(u64) -> Option<u32>,
{
    let mut cg = Codegen::new();
    cg.prologue();

    let mut pc = entry;
    let mut count = 0usize;
    let mut ended = false;
    while count < MAX_BLOCK_INSNS {
        let word = read(pc).ok_or(CompileError::Truncated { pc })?;
        let insn = decode(word, pc);
        count += 1;
        match cg.emit_insn(pc, word, insn)? {
            Flow::Next => pc = pc.wrapping_add(4),
            Flow::Ended => {
                ended = true;
                break;
            }
        }
    }
    if !ended {
        // No terminator within the limit: end the block at the next PC.
        cg.emit_exit(pc, 0);
    }

    let mem = ExecutableMemory::from_code(&cg.buf).map_err(CompileError::Emit)?;
    Ok(CompiledBlock {
        guest_pc: entry,
        instruction_count: count,
        mem,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Next,
    Ended,
}

struct Codegen {
    buf: Vec<u8>,
}

impl Codegen {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(512),
        }
    }

    // ----- low-level x86-64 encoders -------------------------------------

    fn emit(&mut self, byte: u8) {
        self.buf.push(byte);
    }

    fn emit_u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn emit_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn rex(&mut self, w: bool, r: u8, x: u8, b: u8) {
        let mut v = 0x40u8;
        if w {
            v |= 0x08;
        }
        if r >= 8 {
            v |= 0x04;
        }
        if x >= 8 {
            v |= 0x02;
        }
        if b >= 8 {
            v |= 0x01;
        }
        if v != 0x40 {
            self.emit(v);
        }
    }

    fn modrm(&mut self, m: u8, reg: u8, rm: u8) {
        self.emit((m << 6) | ((reg & 7) << 3) | (rm & 7));
    }

    fn push(&mut self, reg: u8) {
        if reg >= 8 {
            self.emit(0x41);
        }
        self.emit(0x50 + (reg & 7));
    }

    fn pop(&mut self, reg: u8) {
        if reg >= 8 {
            self.emit(0x41);
        }
        self.emit(0x58 + (reg & 7));
    }

    fn ret(&mut self) {
        self.emit(0xC3);
    }

    /// `mov dst, src` (64-bit or 32-bit).
    fn mov_rr(&mut self, dst: u8, src: u8, w: bool) {
        self.rex(w, src, 0, dst);
        self.emit(0x89);
        self.modrm(3, src, dst);
    }

    /// `mov dst, imm64`.
    fn mov_ri64(&mut self, dst: u8, imm: u64) {
        self.rex(true, 0, 0, dst);
        self.emit(0xB8 + (dst & 7));
        self.emit_u64(imm);
    }

    /// `mov dst32, imm32` (zero-extends into the 64-bit register).
    fn mov_ri32(&mut self, dst: u8, imm: u32) {
        self.rex(false, 0, 0, dst);
        self.emit(0xB8 + (dst & 7));
        self.emit_u32(imm);
    }

    /// `mov dst, [base + disp32]`.
    fn mov_rm(&mut self, dst: u8, base: u8, disp: u32, w: bool) {
        self.rex(w, dst, 0, base);
        self.emit(0x8B);
        self.modrm(2, dst, base);
        self.emit_u32(disp);
    }

    /// `mov [base + disp32], src`.
    fn mov_mr(&mut self, base: u8, disp: u32, src: u8, w: bool) {
        self.rex(w, src, 0, base);
        self.emit(0x89);
        self.modrm(2, src, base);
        self.emit_u32(disp);
    }

    /// Generic ALU op `dst op= src` where `opcode` is the `r/m op r` form.
    fn alu_rr(&mut self, opcode: u8, dst: u8, src: u8, w: bool) {
        self.rex(w, src, 0, dst);
        self.emit(opcode);
        self.modrm(3, src, dst);
    }

    /// `alu dst, imm32` with an 0x81 group extension:
    /// 0 ADD, 1 OR, 4 AND, 5 SUB, 6 XOR, 7 CMP.
    fn alu_ri32(&mut self, ext: u8, dst: u8, imm: u32, w: bool) {
        self.rex(w, 0, 0, dst);
        self.emit(0x81);
        self.modrm(3, ext, dst);
        self.emit_u32(imm);
    }

    /// Shift by immediate: 1 ROR, 4 SHL, 5 SHR, 7 SAR.
    fn shift_ri(&mut self, ext: u8, reg: u8, amount: u8, w: bool) {
        self.rex(w, 0, 0, reg);
        self.emit(0xC1);
        self.modrm(3, ext, reg);
        self.emit(amount);
    }

    fn not_r(&mut self, reg: u8, w: bool) {
        self.rex(w, 0, 0, reg);
        self.emit(0xF7);
        self.modrm(3, 2, reg);
    }

    /// `setcc rm8`.
    fn setcc(&mut self, cc: u8, rm: u8) {
        self.rex(false, 0, 0, rm);
        self.emit(0x0F);
        self.emit(0x90 + cc);
        self.modrm(3, 0, rm);
    }

    /// `movzx dst32, src8`.
    fn movzx_r32_r8(&mut self, dst: u8, src: u8) {
        self.rex(false, dst, 0, src);
        self.emit(0x0F);
        self.emit(0xB6);
        self.modrm(3, dst, src);
    }

    /// `cmovcc dst64, src64`.
    fn cmov_rr(&mut self, cc: u8, dst: u8, src: u8) {
        self.rex(true, dst, 0, src);
        self.emit(0x0F);
        self.emit(0x40 + cc);
        self.modrm(3, dst, src);
    }

    // ----- memory operands (address in RAX) ------------------------------

    /// Loads from `[RAX]` into `dst`.
    fn load_mem(&mut self, dst: u8, size: u8, sign_extend: bool) {
        match (size, sign_extend) {
            (0, false) => {
                self.rex(false, dst, 0, RAX);
                self.emit(0x0F);
                self.emit(0xB6);
                self.modrm(0, dst, RAX);
            }
            (0, true) => {
                self.rex(true, dst, 0, RAX);
                self.emit(0x0F);
                self.emit(0xBE);
                self.modrm(0, dst, RAX);
            }
            (1, false) => {
                self.rex(false, dst, 0, RAX);
                self.emit(0x0F);
                self.emit(0xB7);
                self.modrm(0, dst, RAX);
            }
            (1, true) => {
                self.rex(true, dst, 0, RAX);
                self.emit(0x0F);
                self.emit(0xBF);
                self.modrm(0, dst, RAX);
            }
            (2, false) => {
                self.rex(false, dst, 0, RAX);
                self.emit(0x8B);
                self.modrm(0, dst, RAX);
            }
            (2, true) => {
                // movsxd dst64, dword [RAX]
                self.rex(true, dst, 0, RAX);
                self.emit(0x63);
                self.modrm(0, dst, RAX);
            }
            (3, _) => {
                self.rex(true, dst, 0, RAX);
                self.emit(0x8B);
                self.modrm(0, dst, RAX);
            }
            _ => unreachable!("invalid access size"),
        }
    }

    /// Sign-extends a byte/halfword into a 32-bit register (zero-extending the
    /// upper 32 bits), for the `LDRSB Wt` / `LDRSH Wt` forms.
    fn load_mem_signed32(&mut self, dst: u8, size: u8) {
        match size {
            0 => {
                self.rex(false, dst, 0, RAX);
                self.emit(0x0F);
                self.emit(0xBE);
                self.modrm(0, dst, RAX);
            }
            1 => {
                self.rex(false, dst, 0, RAX);
                self.emit(0x0F);
                self.emit(0xBF);
                self.modrm(0, dst, RAX);
            }
            2 => {
                self.rex(false, dst, 0, RAX);
                self.emit(0x8B);
                self.modrm(0, dst, RAX);
            }
            _ => unreachable!("invalid access size"),
        }
    }

    /// Stores `src` (low bytes) to `[RAX]`.
    fn store_mem(&mut self, src: u8, size: u8) {
        match size {
            0 => {
                self.rex(false, src, 0, RAX);
                self.emit(0x88);
                self.modrm(0, src, RAX);
            }
            1 => {
                self.emit(0x66);
                self.rex(false, src, 0, RAX);
                self.emit(0x89);
                self.modrm(0, src, RAX);
            }
            2 => {
                self.rex(false, src, 0, RAX);
                self.emit(0x89);
                self.modrm(0, src, RAX);
            }
            3 => {
                self.rex(true, src, 0, RAX);
                self.emit(0x89);
                self.modrm(0, src, RAX);
            }
            _ => unreachable!("invalid access size"),
        }
    }

    // ----- guest state helpers -------------------------------------------

    fn load_gpr(&mut self, host: u8, r: u8, sp_ok: bool) {
        if r == 31 {
            if sp_ok {
                self.mov_rm(host, RBX, SP_OFF, true);
            } else {
                self.alu_rr(0x31, host, host, false); // xor host32, host32
            }
        } else {
            self.mov_rm(host, RBX, x_off(r), true);
        }
    }

    fn store_gpr(&mut self, host: u8, r: u8, sp_ok: bool) {
        if r == 31 {
            if sp_ok {
                self.mov_mr(RBX, SP_OFF, host, true);
            }
        } else {
            self.mov_mr(RBX, x_off(r), host, true);
        }
    }

    fn store_x30(&mut self, value: u64) {
        self.mov_ri64(RAX, value);
        self.mov_mr(RBX, x_off(30), RAX, true);
    }

    /// Captures host arithmetic flags into guest NZCV.
    fn capture_nzcv(&mut self) {
        // Set all condition bytes before any instruction that clobbers flags.
        self.setcc(0x8, R8); // S -> N
        self.setcc(0x4, R9); // Z -> Z
        self.setcc(0x2, R10); // B/C -> C
        self.setcc(0x0, R11); // O -> V
        self.movzx_r32_r8(R8, R8);
        self.movzx_r32_r8(R9, R9);
        self.movzx_r32_r8(R10, R10);
        self.movzx_r32_r8(R11, R11);
        self.shift_ri(4, R8, 3, false);
        self.shift_ri(4, R9, 2, false);
        self.shift_ri(4, R10, 1, false);
        self.alu_rr(0x09, R8, R9, false);
        self.alu_rr(0x09, R8, R10, false);
        self.alu_rr(0x09, R8, R11, false);
        self.mov_mr(RBX, NZCV_OFF, R8, false);
    }

    /// Evaluates an A64 condition into AL (0 or 1). Clobbers RAX, R8, R9.
    fn eval_cond(&mut self, cond: u8) {
        self.mov_rm(R8, RBX, NZCV_OFF, false);
        match cond & 0xF {
            0x0 | 0x1 => {
                // EQ / NE: Z
                self.mov_rr(RAX, R8, false);
                self.shift_ri(5, RAX, 2, false);
                self.alu_ri32(4, RAX, 1, false);
                if cond & 1 != 0 {
                    self.alu_ri32(6, RAX, 1, false);
                }
            }
            0x2 | 0x3 => {
                // CS / CC: C
                self.mov_rr(RAX, R8, false);
                self.shift_ri(5, RAX, 1, false);
                self.alu_ri32(4, RAX, 1, false);
                if cond & 1 != 0 {
                    self.alu_ri32(6, RAX, 1, false);
                }
            }
            0x4 | 0x5 => {
                // MI / PL: N
                self.mov_rr(RAX, R8, false);
                self.shift_ri(5, RAX, 3, false);
                self.alu_ri32(4, RAX, 1, false);
                if cond & 1 != 0 {
                    self.alu_ri32(6, RAX, 1, false);
                }
            }
            0x6 | 0x7 => {
                // VS / VC: V
                self.mov_rr(RAX, R8, false);
                self.alu_ri32(4, RAX, 1, false);
                if cond & 1 != 0 {
                    self.alu_ri32(6, RAX, 1, false);
                }
            }
            0x8 => {
                // HI: C && !Z
                self.mov_rr(RAX, R8, false);
                self.shift_ri(5, RAX, 1, false);
                self.alu_ri32(4, RAX, 1, false);
                self.mov_rr(R9, R8, false);
                self.shift_ri(5, R9, 2, false);
                self.alu_ri32(4, R9, 1, false);
                self.alu_ri32(6, R9, 1, false);
                self.alu_rr(0x21, RAX, R9, false);
            }
            0x9 => {
                // LS: !C || Z
                self.mov_rr(RAX, R8, false);
                self.shift_ri(5, RAX, 1, false);
                self.alu_ri32(4, RAX, 1, false);
                self.alu_ri32(6, RAX, 1, false);
                self.mov_rr(R9, R8, false);
                self.shift_ri(5, R9, 2, false);
                self.alu_ri32(4, R9, 1, false);
                self.alu_rr(0x09, RAX, R9, false);
            }
            0xA | 0xB => {
                // GE / LT: N == V  <=>  ((nzcv >> 3) ^ nzcv) & 1 == 0
                self.mov_rr(RAX, R8, false);
                self.shift_ri(5, RAX, 3, false);
                self.alu_rr(0x31, RAX, R8, false);
                self.alu_ri32(4, RAX, 1, false);
                if cond & 1 == 0 {
                    self.alu_ri32(6, RAX, 1, false);
                }
            }
            0xC | 0xD => {
                // GT: !Z && N == V; LE: Z || N != V
                self.mov_rr(RAX, R8, false);
                self.shift_ri(5, RAX, 3, false);
                self.alu_rr(0x31, RAX, R8, false);
                self.alu_ri32(4, RAX, 1, false); // d = N ^ V
                self.mov_rr(R9, R8, false);
                self.shift_ri(5, R9, 2, false);
                self.alu_ri32(4, R9, 1, false); // Z
                self.alu_rr(0x09, RAX, R9, false);
                if cond & 1 == 0 {
                    self.alu_ri32(6, RAX, 1, false);
                }
            }
            0xE => {
                self.mov_ri32(RAX, 1);
            }
            _ => {
                self.alu_rr(0x31, RAX, RAX, false);
            }
        }
    }

    // ----- block framing --------------------------------------------------

    fn prologue(&mut self) {
        self.push(RBX);
        #[cfg(windows)]
        self.mov_rr(RBX, RCX, true);
        #[cfg(not(windows))]
        self.mov_rr(RBX, RDI, true);
    }

    /// Stores `pc` into `state.pc`, sets return code and returns.
    fn emit_exit_from_rax(&mut self, ret: u32) {
        self.mov_mr(RBX, PC_OFF, RAX, true);
        self.mov_ri32(RAX, ret);
        self.pop(RBX);
        self.ret();
    }

    fn emit_exit(&mut self, pc: u64, ret: u32) {
        self.mov_ri64(RAX, pc);
        self.emit_exit_from_rax(ret);
    }

    // ----- guest instruction lowering ------------------------------------

    fn apply_shift(&mut self, reg: u8, shift: u8, amount: u8, w: bool) {
        let ext = match shift {
            0 => 4, // LSL
            1 => 5, // LSR
            2 => 7, // ASR
            _ => 1, // ROR
        };
        self.shift_ri(ext, reg, amount, w);
    }

    fn emit_insn(&mut self, pc: u64, word: u32, insn: Insn) -> Result<Flow, CompileError> {
        match insn {
            Insn::Nop => Ok(Flow::Next),

            Insn::Unsupported(word) => Err(CompileError::Unsupported { pc, word }),

            Insn::MovWide {
                sf,
                opc,
                hw,
                imm16,
                rd,
            } => {
                // opc=1 is unallocated, and 32-bit moves only have hw 0..=1.
                if opc == 1 || (!sf && hw > 1) {
                    return Err(CompileError::Unsupported { pc, word });
                }
                let shift = (hw as u32) * 16;
                let value = (imm16 as u64) << shift;
                match opc {
                    0 => {
                        // MOVN
                        let mut v = !value;
                        if !sf {
                            v &= 0xFFFF_FFFF;
                        }
                        self.mov_ri64(RAX, v);
                        self.store_gpr(RAX, rd, false);
                    }
                    2 => {
                        // MOVZ
                        let mut v = value;
                        if !sf {
                            v &= 0xFFFF_FFFF;
                        }
                        self.mov_ri64(RAX, v);
                        self.store_gpr(RAX, rd, false);
                    }
                    3 => {
                        // MOVK
                        if rd != 31 {
                            self.load_gpr(RAX, rd, false);
                            let mask = if sf {
                                !(0xFFFFu64 << shift)
                            } else {
                                (!(0xFFFFu64 << shift)) & 0xFFFF_FFFF
                            };
                            self.mov_ri64(RCX, mask);
                            self.alu_rr(0x21, RAX, RCX, true);
                            self.mov_ri64(RCX, value);
                            self.alu_rr(0x09, RAX, RCX, true);
                            if !sf {
                                // Zero the upper 32 bits.
                                self.mov_rr(RAX, RAX, false);
                            }
                            self.store_gpr(RAX, rd, false);
                        }
                    }
                    _ => {
                        return Err(CompileError::Unsupported { pc, word });
                    }
                }
                Ok(Flow::Next)
            }

            Insn::Adr { rd, value } | Insn::Adrp { rd, value } => {
                self.mov_ri64(RAX, value);
                self.store_gpr(RAX, rd, false);
                Ok(Flow::Next)
            }

            Insn::Svc { .. } => {
                self.emit_exit(pc.wrapping_add(4), 1);
                Ok(Flow::Ended)
            }

            Insn::B { target } => {
                self.emit_exit(target, 0);
                Ok(Flow::Ended)
            }

            Insn::Bl { target } => {
                self.store_x30(pc.wrapping_add(4));
                self.emit_exit(target, 0);
                Ok(Flow::Ended)
            }

            Insn::Ret { rn } => {
                self.load_gpr(RAX, rn, false);
                self.emit_exit_from_rax(0);
                Ok(Flow::Ended)
            }

            Insn::Br { rn } => {
                self.load_gpr(RAX, rn, false);
                self.emit_exit_from_rax(0);
                Ok(Flow::Ended)
            }

            Insn::Blr { rn } => {
                self.load_gpr(RCX, rn, false);
                self.store_x30(pc.wrapping_add(4));
                self.mov_rr(RAX, RCX, true);
                self.emit_exit_from_rax(0);
                Ok(Flow::Ended)
            }

            Insn::BCond { cond, target } => {
                self.eval_cond(cond);
                self.mov_rr(R10, RAX, false); // save condition in r10d
                self.mov_ri64(RAX, target);
                self.mov_ri64(RCX, pc.wrapping_add(4));
                self.alu_rr(0x85, R10, R10, false); // test r10d, r10d
                self.cmov_rr(0x4, RAX, RCX); // cmovz: not taken -> fallthrough
                self.emit_exit_from_rax(0);
                Ok(Flow::Ended)
            }

            Insn::Cbz {
                sf,
                is_nz,
                rt,
                target,
            } => {
                self.load_gpr(RAX, rt, false);
                self.mov_ri64(RCX, target);
                self.mov_ri64(RDX, pc.wrapping_add(4));
                self.alu_rr(0x85, RAX, RAX, sf); // test
                if is_nz {
                    // CBNZ: zero -> fallthrough, non-zero -> target.
                    self.cmov_rr(0x4, RCX, RDX); // cmovz
                } else {
                    // CBZ: non-zero -> fallthrough, zero -> target.
                    self.cmov_rr(0x5, RCX, RDX); // cmovnz
                }
                self.mov_rr(RAX, RCX, true);
                self.emit_exit_from_rax(0);
                Ok(Flow::Ended)
            }

            Insn::AddSubImm {
                sf,
                sub,
                set_flags,
                shift12,
                imm12,
                rn,
                rd,
            } => {
                self.load_gpr(RAX, rn, true);
                let imm = if shift12 { imm12 << 12 } else { imm12 };
                self.alu_ri32(if sub { 5 } else { 0 }, RAX, imm, sf);
                if set_flags {
                    self.capture_nzcv();
                }
                // With S=1, Rd=31 is ZR (flags only); with S=0, Rd=31 is SP.
                self.store_gpr(RAX, rd, !set_flags);
                Ok(Flow::Next)
            }

            Insn::AddSubShifted {
                sf,
                sub,
                set_flags,
                shift,
                amount,
                rm,
                rn,
                rd,
            } => {
                // ROR is not an add/sub shift, and 32-bit forms use amounts 0..=31.
                if shift == 3 || (!sf && amount > 31) {
                    return Err(CompileError::Unsupported { pc, word });
                }
                self.load_gpr(RCX, rm, false);
                if amount != 0 {
                    self.apply_shift(RCX, shift, amount, sf);
                }
                self.load_gpr(RAX, rn, false);
                self.alu_rr(if sub { 0x29 } else { 0x01 }, RAX, RCX, sf);
                if set_flags {
                    self.capture_nzcv();
                }
                self.store_gpr(RAX, rd, false);
                Ok(Flow::Next)
            }

            Insn::LogicalShifted {
                sf,
                opc,
                shift,
                invert,
                amount,
                rm,
                rn,
                rd,
            } => {
                if !sf && amount > 31 {
                    return Err(CompileError::Unsupported { pc, word });
                }
                self.load_gpr(RCX, rm, false);
                if amount != 0 {
                    self.apply_shift(RCX, shift, amount, sf);
                }
                if invert {
                    self.not_r(RCX, sf);
                }
                self.load_gpr(RAX, rn, false);
                match opc {
                    0 => self.alu_rr(0x21, RAX, RCX, sf), // AND
                    1 => self.alu_rr(0x09, RAX, RCX, sf), // ORR
                    2 => self.alu_rr(0x31, RAX, RCX, sf), // EOR
                    3 => {
                        self.alu_rr(0x21, RAX, RCX, sf); // ANDS
                        self.capture_nzcv();
                    }
                    _ => unreachable!(),
                }
                self.store_gpr(RAX, rd, false);
                Ok(Flow::Next)
            }

            Insn::LdrStrImm {
                size,
                opc,
                imm12,
                rn,
                rt,
            } => {
                if size > 3 {
                    return Err(CompileError::Unsupported { pc, word });
                }
                if size == 3 && (opc == 2 || opc == 3) {
                    // PRFM (opc=2) or reserved (opc=3): no architectural effect here.
                    return Ok(Flow::Next);
                }
                if size == 2 && opc == 3 {
                    // No 32-bit sign-extending word load exists.
                    return Err(CompileError::Unsupported { pc, word });
                }
                let offset = imm12 << size;
                self.load_gpr(RAX, rn, true);
                if offset != 0 {
                    self.alu_ri32(0, RAX, offset, true);
                }
                match opc {
                    0 => {
                        // Store.
                        self.load_gpr(RCX, rt, false);
                        self.store_mem(RCX, size);
                    }
                    1 => {
                        // Load, zero-extending.
                        self.load_mem(RCX, size, false);
                        self.store_gpr(RCX, rt, false);
                    }
                    2 => {
                        // Load, sign-extending to 64 bits (LDRSB/LDRSH/LDRSW Xt).
                        self.load_mem(RCX, size, true);
                        self.store_gpr(RCX, rt, false);
                    }
                    3 => {
                        // Load, sign-extending to 32 bits (LDRSB/LDRSH Wt).
                        self.load_mem_signed32(RCX, size);
                        self.store_gpr(RCX, rt, false);
                    }
                    _ => unreachable!(),
                }
                Ok(Flow::Next)
            }

            Insn::LdpStp {
                sf,
                load,
                mode,
                imm7,
                rt,
                rt2,
                rn,
            } => {
                let scale: i64 = if sf { 8 } else { 4 };
                let imm = ((imm7 as i32) << 25) >> 25; // sign-extend 7 bits
                let offset = (imm as i64 * scale) as i32;

                self.load_gpr(RAX, rn, true);
                // Post-index uses the base as the access address; pre-index and
                // offset forms add the displacement first.
                if mode != 1 && offset != 0 {
                    self.alu_ri32(0, RAX, offset as u32, true);
                }

                let size: u8 = if sf { 3 } else { 2 };
                if load {
                    self.load_mem(RCX, size, false);
                    self.alu_ri32(0, RAX, scale as u32, true);
                    self.load_mem(RDX, size, false);
                    self.alu_ri32(5, RAX, scale as u32, true);
                    self.store_gpr(RCX, rt, false);
                    self.store_gpr(RDX, rt2, false);
                } else {
                    self.load_gpr(RCX, rt, false);
                    self.load_gpr(RDX, rt2, false);
                    self.store_mem(RCX, size);
                    self.alu_ri32(0, RAX, scale as u32, true);
                    self.store_mem(RDX, size);
                    self.alu_ri32(5, RAX, scale as u32, true);
                }

                if mode == 3 {
                    // Pre-index: write back the access address.
                    self.store_gpr(RAX, rn, true);
                } else if mode == 1 {
                    // Post-index: write back base + offset.
                    if offset != 0 {
                        self.alu_ri32(0, RAX, offset as u32, true);
                    }
                    self.store_gpr(RAX, rn, true);
                }
                Ok(Flow::Next)
            }

            Insn::LdrLiteral { opc, target, rt } => {
                match opc {
                    0 => {
                        // LDR Wt, literal
                        self.mov_ri64(RAX, target);
                        self.load_mem(RCX, 2, false);
                        self.store_gpr(RCX, rt, false);
                    }
                    1 => {
                        // LDR Xt, literal
                        self.mov_ri64(RAX, target);
                        self.load_mem(RCX, 3, false);
                        self.store_gpr(RCX, rt, false);
                    }
                    2 => {
                        // LDRSW Xt, literal
                        self.mov_ri64(RAX, target);
                        self.load_mem(RCX, 2, true);
                        self.store_gpr(RCX, rt, false);
                    }
                    _ => {} // PRFM: no effect
                }
                Ok(Flow::Next)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{NZCV_N, NZCV_V, NZCV_Z};

    const BASE: u64 = 0x1000;

    fn movz(rd: u32, imm16: u16) -> u32 {
        0xD280_0000 | ((imm16 as u32) << 5) | rd
    }

    fn movk(rd: u32, imm16: u16, shift: u32) -> u32 {
        0xF280_0000 | ((shift / 16) << 21) | ((imm16 as u32) << 5) | rd
    }

    fn add_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
        0x1100_0000 | ((imm12 & 0xFFF) << 10) | (rn << 5) | rd
    }

    fn adds_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
        0x1100_0000 | (1 << 29) | ((imm12 & 0xFFF) << 10) | (rn << 5) | rd
    }

    fn subs_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
        0x1100_0000 | (1 << 30) | (1 << 29) | ((imm12 & 0xFFF) << 10) | (rn << 5) | rd
    }

    fn logical_shifted(
        rd: u32,
        rn: u32,
        rm: u32,
        opc: u32,
        shift: u32,
        amount: u32,
        invert: bool,
    ) -> u32 {
        0x0A00_0000
            | (1 << 31)
            | (opc << 29)
            | (shift << 22)
            | ((invert as u32) << 21)
            | (rm << 16)
            | (amount << 10)
            | (rn << 5)
            | rd
    }

    fn add_shifted(rd: u32, rn: u32, rm: u32, shift: u32, amount: u32, sub: bool) -> u32 {
        0x0B00_0000
            | (1 << 31)
            | ((sub as u32) << 30)
            | (shift << 22)
            | (rm << 16)
            | (amount << 10)
            | (rn << 5)
            | rd
    }

    fn ldr_str(rt: u32, rn: u32, imm12: u32, size: u32, opc: u32) -> u32 {
        0x3900_0000 | (size << 30) | (opc << 22) | ((imm12 & 0xFFF) << 10) | (rn << 5) | rt
    }

    fn b_cond(cond: u32, offset: i32) -> u32 {
        0x5400_0000 | ((((offset >> 2) as u32) & 0x7FFFF) << 5) | (cond & 0xF)
    }

    fn cbz(rt: u32, offset: i32, is_nz: bool, sf: bool) -> u32 {
        0x3400_0000
            | ((sf as u32) << 31)
            | ((is_nz as u32) << 24)
            | ((((offset >> 2) as u32) & 0x7FFFF) << 5)
            | rt
    }

    fn b(offset: i32) -> u32 {
        0x1400_0000 | (((offset >> 2) as u32) & 0x03FF_FFFF)
    }

    fn bl(offset: i32) -> u32 {
        0x9400_0000 | (((offset >> 2) as u32) & 0x03FF_FFFF)
    }

    fn ret(rn: u32) -> u32 {
        0xD65F_0000 | (rn << 5)
    }

    fn ldp_stp(rt: u32, rt2: u32, rn: u32, imm7: i32, mode: u32, load: bool, sf: bool) -> u32 {
        let opc = if sf { 2u32 } else { 0 };
        (opc << 30)
            | (0x5 << 27)
            | (mode << 23)
            | ((load as u32) << 22)
            | (((imm7 as u32) & 0x7F) << 15)
            | (rt2 << 10)
            | (rn << 5)
            | rt
    }

    fn svc(imm16: u16) -> u32 {
        0xD400_0001 | ((imm16 as u32) << 5)
    }

    fn run_at(base: u64, words: &[u32], entry: u64, state: &mut GuestState) -> u64 {
        let block = compile_block(entry, |addr| {
            if addr >= base && addr < base + (words.len() as u64) * 4 {
                Some(words[((addr - base) / 4) as usize])
            } else {
                None
            }
        })
        .expect("block should compile");
        block.call(state)
    }

    fn run(words: &[u32], state: &mut GuestState) -> u64 {
        run_at(BASE, words, BASE, state)
    }

    #[test]
    fn arithmetic_and_flags() {
        let words = [
            movz(0, 5),
            add_imm(1, 0, 3),
            subs_imm(2, 1, 8),
            adds_imm(3, 2, 0),
            b(0),
        ];
        let mut state = GuestState::default();
        assert_eq!(run(&words, &mut state), 0);
        assert_eq!(state.x[1], 8);
        assert_eq!(state.x[2], 0);
        assert_eq!(state.x[3], 0);
        assert_eq!(state.pc, BASE + 16);
        // 0 + 0: Z set, N/C/V clear.
        assert_eq!(state.nzcv, NZCV_Z);
    }

    #[test]
    fn logical_shifted_and_mov_register() {
        let words = [
            movz(0, 0x1234),
            logical_shifted(1, 31, 0, 1, 0, 0, false), // mov x1, x0
            logical_shifted(2, 1, 0, 1, 0, 4, false),  // orr x2, x1, x0, lsl #4
            logical_shifted(3, 2, 1, 2, 0, 0, false),  // eor x3, x2, x1
            b(0),
        ];
        let mut state = GuestState::default();
        assert_eq!(run(&words, &mut state), 0);
        assert_eq!(state.x[1], 0x1234);
        assert_eq!(state.x[2], 0x13374);
        assert_eq!(state.x[3], 0x12140);
    }

    #[test]
    fn add_shifted_register() {
        let words = [
            movz(0, 3),
            add_shifted(1, 0, 0, 0, 2, false), // add x1, x0, x0, lsl #2
            b(0),
        ];
        let mut state = GuestState::default();
        assert_eq!(run(&words, &mut state), 0);
        assert_eq!(state.x[1], 15);
    }

    #[test]
    fn loads_and_stores() {
        let mut buf = Box::new([0u64; 4]);
        let addr = buf.as_mut_ptr() as u64;
        let words = [
            movz(1, 0x1234),
            movk(1, 0xABCD, 16),
            ldr_str(1, 0, 1, 3, 0), // str x1, [x0, #8]
            ldr_str(2, 0, 1, 3, 1), // ldr x2, [x0, #8]
            ldr_str(3, 0, 2, 2, 1), // ldr w3, [x0, #8]
            b(0),
        ];
        let mut state = GuestState::default();
        state.x[0] = addr;
        assert_eq!(run(&words, &mut state), 0);
        assert_eq!(buf[1], 0xABCD_1234);
        assert_eq!(state.x[1], 0xABCD_1234);
        assert_eq!(state.x[2], 0xABCD_1234);
        assert_eq!(state.x[3], 0xABCD_1234);
    }

    #[test]
    fn signed_and_unsigned_byte_loads() {
        let mut buf = Box::new([0u64; 2]);
        buf[0] = 0x80;
        let addr = buf.as_mut_ptr() as u64;
        let words = [
            ldr_str(5, 0, 0, 0, 1), // ldrb w5, [x0]
            ldr_str(6, 0, 0, 0, 2), // ldrsb x6, [x0]
            ldr_str(7, 0, 0, 0, 3), // ldrsb w7, [x0]
            b(0),
        ];
        let mut state = GuestState::default();
        state.x[0] = addr;
        assert_eq!(run(&words, &mut state), 0);
        assert_eq!(state.x[5], 0x80);
        assert_eq!(state.x[6], 0xFFFF_FFFF_FFFF_FF80);
        assert_eq!(state.x[7], 0xFFFF_FF80);
    }

    #[test]
    fn conditional_branches() {
        let words = [b_cond(0, 8)]; // b.eq +8

        let mut state = GuestState {
            nzcv: NZCV_Z,
            ..Default::default()
        };
        assert_eq!(run(&words, &mut state), 0);
        assert_eq!(state.pc, BASE + 8);

        let mut state = GuestState::default();
        assert_eq!(run(&words, &mut state), 0);
        assert_eq!(state.pc, BASE + 4);

        // GT is false when Z=1, true when Z=0 and N==V.
        let gt = [b_cond(0xC, 8)];
        let mut state = GuestState {
            nzcv: NZCV_Z,
            ..Default::default()
        };
        assert_eq!(run(&gt, &mut state), 0);
        assert_eq!(state.pc, BASE + 4);
        let mut state = GuestState::default();
        assert_eq!(run(&gt, &mut state), 0);
        assert_eq!(state.pc, BASE + 8);

        // LT is false when N==V, true when N!=V.
        let lt = [b_cond(0xB, 8)];
        let mut state = GuestState {
            nzcv: NZCV_N | NZCV_V,
            ..Default::default()
        };
        assert_eq!(run(&lt, &mut state), 0);
        assert_eq!(state.pc, BASE + 4);
        let mut state = GuestState {
            nzcv: NZCV_N,
            ..Default::default()
        };
        assert_eq!(run(&lt, &mut state), 0);
        assert_eq!(state.pc, BASE + 8);
    }

    #[test]
    fn cbz_and_cbnz() {
        let cbz_words = [cbz(0, 8, false, true)];
        let mut state = GuestState::default();
        assert_eq!(run(&cbz_words, &mut state), 0);
        assert_eq!(state.pc, BASE + 8);
        let mut state = GuestState::default();
        state.x[0] = 1;
        assert_eq!(run(&cbz_words, &mut state), 0);
        assert_eq!(state.pc, BASE + 4);

        let cbnz_words = [cbz(0, 8, true, true)];
        let mut state = GuestState::default();
        assert_eq!(run(&cbnz_words, &mut state), 0);
        assert_eq!(state.pc, BASE + 4);
        let mut state = GuestState::default();
        state.x[0] = 1;
        assert_eq!(run(&cbnz_words, &mut state), 0);
        assert_eq!(state.pc, BASE + 8);
    }

    #[test]
    fn bl_sets_link_register_and_ret_uses_it() {
        let words = [bl(8), b(0), movz(0, 42), ret(30)];
        let mut state = GuestState::default();
        assert_eq!(run_at(BASE, &words, BASE, &mut state), 0);
        assert_eq!(state.pc, BASE + 8);
        assert_eq!(state.x[30], BASE + 4);
        assert_eq!(run_at(BASE, &words, BASE + 8, &mut state), 0);
        assert_eq!(state.x[0], 42);
        assert_eq!(state.pc, BASE + 4);
    }

    #[test]
    fn load_store_pair_offset() {
        let mut buf = Box::new([0u64; 4]);
        let addr = buf.as_mut_ptr() as u64;
        let words = [
            movz(1, 0x1111),
            movz(2, 0x2222),
            ldp_stp(1, 2, 0, 2, 2, false, true), // stp x1, x2, [x0, #16]
            ldp_stp(3, 4, 0, 2, 2, true, true),  // ldp x3, x4, [x0, #16]
            b(0),
        ];
        let mut state = GuestState::default();
        state.x[0] = addr;
        assert_eq!(run(&words, &mut state), 0);
        assert_eq!(buf[2], 0x1111);
        assert_eq!(buf[3], 0x2222);
        assert_eq!(state.x[3], 0x1111);
        assert_eq!(state.x[4], 0x2222);
        assert_eq!(state.x[0], addr);
    }

    #[test]
    fn load_store_pair_pre_and_post_index() {
        let mut buf = Box::new([0u64; 4]);
        let addr = buf.as_mut_ptr() as u64;
        let words = [
            movz(1, 0x33),
            movz(2, 0x44),
            ldp_stp(1, 2, 0, -2, 3, false, true), // stp x1, x2, [x0, #-16]!
            ldp_stp(3, 4, 0, 2, 1, true, true),   // ldp x3, x4, [x0], #16
            b(0),
        ];
        let mut state = GuestState::default();
        state.x[0] = addr + 16;
        assert_eq!(run(&words, &mut state), 0);
        assert_eq!(buf[0], 0x33);
        assert_eq!(buf[1], 0x44);
        assert_eq!(state.x[3], 0x33);
        assert_eq!(state.x[4], 0x44);
        assert_eq!(state.x[0], addr + 16);
    }

    #[test]
    fn svc_stops_block_with_status_one() {
        let words = [movz(16, 4), svc(0x80)];
        let mut state = GuestState::default();
        assert_eq!(run(&words, &mut state), 1);
        assert_eq!(state.pc, BASE + 8);
        assert_eq!(state.x[16], 4);
    }
}
