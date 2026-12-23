//! Darwin arm64 signal frame layout and (de)serialization (spec §5).
//!
//! A caught signal runs on a frame laid out exactly like XNU's
//! `struct user_sigframe64`:
//!
//! ```text
//! offset  size  field
//!   0     104   siginfo_t            (user64_siginfo)
//! 104      56   ucontext_t           (user_ucontext64)
//! 160     816   mcontext64_t         (arm_exception_state64 + arm_thread_state64
//!                                      + arm_neon_state64)
//! ------  ----
//! 976 total
//! ```
//!
//! The frame is placed at `(base_sp - 976 - 128) & !15`, reserving the arm64
//! 128-byte red zone below the interrupted SP (XNU `C_64_REDZONE_LEN`).
//!
//! `ucontext.uc_mcsize` is `UC_FLAVOR_SIZE64 = 816` (204 32-bit words) and
//! `uc_mcontext64` points at the `mcontext64_t` inside the frame.
//!
//! On entry XNU's `sendsig` sets, for the trampoline path:
//! `x0 = handler`, `x1 = infostyle` (`UC_FLAVOR = 30` with `SA_SIGINFO`, else
//! `UC_TRAD = 1`), `x2 = signal`, `x3 = &siginfo`, `x4 = &ucontext`,
//! `x5 = token`, `pc = sa_tramp`, `sp = frame_sp`, `cpsr = PSR64_USER64_DEFAULT`
//! (NZCV cleared). `siginfo.si_addr` carries the interrupted PC and
//! `siginfo.pad[0]` the interrupted SP (fault signals carry the fault address
//! in `si_addr` instead).
//!
//! `sigreturn` (184) copies the `ucontext` back, validates `uc_mcsize == 816`,
//! reads the `mcontext`, restores the mask from `uc_sigmask` (stripping
//! `SIGKILL`/`SIGSTOP`), restores `SS_ONSTACK` from `uc_onstack & 1`, and
//! writes x0-x30/SP/PC/CPSR NZCV (FP/SIMD is returned to the runtime through
//! `SignalState::neon_restore`).
//!
//! All writes are little-endian, matching arm64.

use macsandbox_arch::GuestState;

use crate::abi::{EFAULT, EINVAL, NSIG, SIG_CANTMASK, SS_ONSTACK, sigmask};
use crate::memory::GuestMemory;

use super::{SigAction, SigAltStack, SigInfo};

// ---------------------------------------------------------------------------
// Layout constants
// ---------------------------------------------------------------------------

/// `sizeof(user64_siginfo_t)`.
pub const SINFO_SIZE: usize = 104;
/// `sizeof(user_ucontext64)`.
pub const UCONTEXT_SIZE: usize = 56;
/// `UC_FLAVOR_SIZE64`: 816 bytes (thread + exception + neon state).
pub const MCONTEXT_SIZE: usize = 816;
/// `sizeof(struct user_sigframe64)` = 104 + 56 + 816.
pub const SIGFRAME_SIZE: usize = SINFO_SIZE + UCONTEXT_SIZE + MCONTEXT_SIZE;
/// arm64 red zone reserved below the interrupted SP.
pub const REDZONE_LEN: u64 = 128;
/// How far the stack is lowered for a frame: frame size + red zone.
pub const SIGFRAME_STACK_ADJUST: u64 = SIGFRAME_SIZE as u64 + REDZONE_LEN;

/// Offset of `ucontext` inside the frame.
pub const UCONTEXT_OFFSET: usize = SINFO_SIZE;
/// Offset of `mcontext64_t` inside the frame.
pub const MCONTEXT_OFFSET: usize = SINFO_SIZE + UCONTEXT_SIZE;

/// `infostyle` values for `sa_tramp` x1 and `sigreturn` x1.
pub const UC_TRAD: u32 = 1;
pub const UC_FLAVOR: u32 = 30;
/// `sigreturn(uctx, infostyle, token)` controls that do not read `uctx`.
pub const UC_SET_ALT_STACK: u32 = 0x4000_0000;
pub const UC_RESET_ALT_STACK: u32 = 0x8000_0000;

// ucontext offsets (relative to ucontext start).
const UC_ONSTACK: usize = 0;
const UC_SIGMASK: usize = 4;
const UC_STACK_SP: usize = 8;
const UC_STACK_SIZE: usize = 16;
const UC_STACK_FLAGS: usize = 24;
const UC_LINK: usize = 32;
const UC_MCSIZE: usize = 40;
const UC_MCONTEXT64: usize = 48;

// mcontext offsets (relative to mcontext start).
const MC_ES_FAR: usize = 0;
const MC_ES_ESR: usize = 8;
const MC_ES_EXCEPTION: usize = 12;
const MC_SS: usize = 16;
const MC_SS_X: usize = MC_SS;
const MC_SS_FP: usize = MC_SS + 29 * 8;
const MC_SS_LR: usize = MC_SS + 30 * 8;
const MC_SS_SP: usize = MC_SS + 31 * 8;
const MC_SS_PC: usize = MC_SS + 32 * 8;
const MC_SS_CPSR: usize = MC_SS + 33 * 8;
const MC_SS_FLAGS: usize = MC_SS + 33 * 8 + 4;
const MC_NS: usize = MC_SS + 272;
const MC_NEON_Q: usize = MC_NS;

/// Simple little-endian writers.
fn put_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_i32(buf: &mut [u8], off: usize, value: i32) {
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, value: u64) {
    buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_i64(buf: &mut [u8], off: usize, value: i64) {
    buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().expect("4 bytes"))
}

fn get_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(buf[off..off + 4].try_into().expect("4 bytes"))
}

fn get_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().expect("8 bytes"))
}

fn get_i64(buf: &[u8], off: usize) -> i64 {
    i64::from_le_bytes(buf[off..off + 8].try_into().expect("8 bytes"))
}

// ---------------------------------------------------------------------------
// NEON state
// ---------------------------------------------------------------------------

/// arm64 FP/SIMD register state saved in `mcontext.__ns`.
///
/// The kernel's [`GuestState`] does not carry FP registers (the JIT owns
/// them), so the runtime passes this snapshot when delivering a signal and
/// applies [`SigReturnContext::neon`] back to the JIT after `sigreturn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NeonState {
    /// `q0`..`q31` (32 x 16 bytes).
    pub q: [u128; 32],
    pub fpsr: u32,
    pub fpcr: u32,
}

impl NeonState {
    fn encode_into(&self, out: &mut [u8]) {
        for (i, value) in self.q.iter().enumerate() {
            out[i * 16..i * 16 + 16].copy_from_slice(&value.to_le_bytes());
        }
        put_u32(out, 512, self.fpsr);
        put_u32(out, 516, self.fpcr);
    }

    fn decode(bytes: &[u8]) -> Self {
        let mut q = [0u128; 32];
        for (i, slot) in q.iter_mut().enumerate() {
            *slot = u128::from_le_bytes(bytes[i * 16..i * 16 + 16].try_into().expect("16 bytes"));
        }
        Self {
            q,
            fpsr: get_u32(bytes, 512),
            fpcr: get_u32(bytes, 516),
        }
    }
}

// ---------------------------------------------------------------------------
// siginfo encode/decode
// ---------------------------------------------------------------------------

/// Encodes `info` as the 104-byte arm64 `siginfo_t`.
pub fn encode_siginfo(info: &SigInfo) -> [u8; SINFO_SIZE] {
    let mut out = [0u8; SINFO_SIZE];
    put_u32(&mut out, 0, info.signo);
    put_i32(&mut out, 4, info.errno);
    put_i32(&mut out, 8, info.code);
    put_i32(&mut out, 12, info.pid);
    put_u32(&mut out, 16, info.uid);
    put_i32(&mut out, 20, info.status);
    put_u64(&mut out, 24, info.addr);
    put_u64(&mut out, 32, info.value);
    put_i64(&mut out, 40, info.band);
    put_u64(&mut out, 48, info.pad0);
    out
}

/// Decodes a 104-byte arm64 `siginfo_t`.
pub fn decode_siginfo(bytes: &[u8]) -> SigInfo {
    SigInfo {
        signo: get_u32(bytes, 0),
        errno: get_i32(bytes, 4),
        code: get_i32(bytes, 8),
        pid: get_i32(bytes, 12),
        uid: get_u32(bytes, 16),
        status: get_i32(bytes, 20),
        addr: get_u64(bytes, 24),
        value: get_u64(bytes, 32),
        band: get_i64(bytes, 40),
        pad0: get_u64(bytes, 48),
    }
}

// ---------------------------------------------------------------------------
// Saved thread state
// ---------------------------------------------------------------------------

/// The arm64 GPR subset of `mcontext64_t` (`arm_thread_state64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SavedThreadState {
    /// x0..x28.
    pub x: [u64; 29],
    /// x29 (frame pointer).
    pub fp: u64,
    /// x30 (link register).
    pub lr: u64,
    pub sp: u64,
    pub pc: u64,
    /// PSTATE/CPSR as stored in `arm_thread_state64.cpsr`.
    pub cpsr: u32,
    pub flags: u32,
}

impl SavedThreadState {
    /// Captures a `GuestState` into the Darwin `arm_thread_state64` layout.
    pub fn from_state(state: &GuestState) -> Self {
        let mut x = [0u64; 29];
        x.copy_from_slice(&state.x[..29]);
        Self {
            x,
            fp: state.x[29],
            lr: state.x[30],
            sp: state.sp,
            pc: state.pc,
            // GuestState.nzcv holds N/Z/C/V in bits 3..0; arm64 PSTATE keeps
            // them in bits 31..28 (PSR64_USER64_DEFAULT is 0).
            cpsr: Self::cpsr_from_nzcv(state.nzcv),
            flags: 0,
        }
    }

    /// Converts the kernel's compact NZCV bits to an arm64 CPSR value.
    pub fn cpsr_from_nzcv(nzcv: u32) -> u32 {
        (nzcv & 0xF) << 28
    }

    /// Converts an arm64 CPSR value to the kernel's compact NZCV bits.
    pub fn nzcv_from_cpsr(cpsr: u32) -> u32 {
        (cpsr >> 28) & 0xF
    }

    /// Writes this saved state back to `state` (GPRs, SP, PC, NZCV).
    pub fn apply(&self, state: &mut GuestState) {
        state.x[..29].copy_from_slice(&self.x);
        state.x[29] = self.fp;
        state.x[30] = self.lr;
        state.sp = self.sp;
        state.pc = self.pc;
        state.nzcv = Self::nzcv_from_cpsr(self.cpsr);
    }

    fn encode_into(&self, out: &mut [u8]) {
        for (i, value) in self.x.iter().enumerate() {
            put_u64(out, MC_SS_X + i * 8, *value);
        }
        put_u64(out, MC_SS_FP, self.fp);
        put_u64(out, MC_SS_LR, self.lr);
        put_u64(out, MC_SS_SP, self.sp);
        put_u64(out, MC_SS_PC, self.pc);
        put_u32(out, MC_SS_CPSR, self.cpsr);
        put_u32(out, MC_SS_FLAGS, self.flags);
    }

    fn decode(bytes: &[u8]) -> Self {
        let mut x = [0u64; 29];
        for (i, slot) in x.iter_mut().enumerate() {
            *slot = get_u64(bytes, MC_SS_X + i * 8);
        }
        Self {
            x,
            fp: get_u64(bytes, MC_SS_FP),
            lr: get_u64(bytes, MC_SS_LR),
            sp: get_u64(bytes, MC_SS_SP),
            pc: get_u64(bytes, MC_SS_PC),
            cpsr: get_u32(bytes, MC_SS_CPSR),
            flags: get_u32(bytes, MC_SS_FLAGS),
        }
    }
}

// ---------------------------------------------------------------------------
// Frame build
// ---------------------------------------------------------------------------

/// Where the kernel placed a signal frame in guest memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalFrameLayout {
    /// New stack pointer (lowest address of the frame).
    pub frame_sp: u64,
    /// Interrupted stack pointer (saved in the mcontext).
    pub orig_sp: u64,
    /// Interrupted PC (saved in the mcontext).
    pub orig_pc: u64,
    pub siginfo: u64,
    pub ucontext: u64,
    pub mcontext: u64,
    /// Size of the alternate stack (`0` when the thread stack was used).
    pub stack_size: u64,
    /// True when the thread was already on the alternate stack.
    pub was_on_altstack: bool,
    /// True when this frame was placed on the alternate stack.
    pub used_altstack: bool,
    /// Value passed to the trampoline in x5 (`ucontext ^ secret`).
    pub token: u64,
}

/// Why a signal frame could not be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The stack pointer / alternate stack is too small or would underflow.
    StackOverflow,
    /// The computed frame range is not mapped in guest memory.
    Unmapped,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::StackOverflow => write!(f, "signal stack overflow"),
            FrameError::Unmapped => write!(f, "signal frame address is unmapped"),
        }
    }
}

/// Builds the 976-byte Darwin arm64 signal frame on the thread stack or, when
/// `altstack` is `Some((base, size))`, on the alternate stack.
///
/// `return_mask` is stored in `ucontext.uc_sigmask` and restored by
/// `sigreturn`; the caller has already computed the mask to install while the
/// handler runs. `info.addr` should already hold the final `si_addr` (fault
/// address or interrupted PC) and `info.pad0` the interrupted SP.
#[allow(clippy::too_many_arguments)]
pub fn build_signal_frame(
    memory: &mut GuestMemory,
    state: &GuestState,
    neon: &NeonState,
    sig: u32,
    info: &SigInfo,
    return_mask: u32,
    altstack: Option<(u64, u64)>,
    was_on_altstack: bool,
    secret: u64,
) -> Result<SignalFrameLayout, FrameError> {
    let (base, alt_size, used_altstack, alt_base) = match altstack {
        Some((sp, size)) => {
            let base = sp.checked_add(size).ok_or(FrameError::StackOverflow)?;
            (base, size, true, Some(sp))
        }
        None => (state.sp, 0, false, None),
    };
    if base < SIGFRAME_STACK_ADJUST {
        return Err(FrameError::StackOverflow);
    }
    let frame_sp = (base - SIGFRAME_STACK_ADJUST) & !0xF;
    if let Some(sp) = alt_base
        && frame_sp < sp
    {
        return Err(FrameError::StackOverflow);
    }

    let mut frame = [0u8; SIGFRAME_SIZE];

    // -- siginfo ------------------------------------------------------------
    let mut sinfo = *info;
    if sinfo.signo == 0 {
        sinfo.signo = sig;
    }
    frame[0..SINFO_SIZE].copy_from_slice(&encode_siginfo(&sinfo));

    // -- ucontext -----------------------------------------------------------
    let uc = UCONTEXT_OFFSET;
    put_i32(&mut frame, uc + UC_ONSTACK, i32::from(was_on_altstack));
    put_u32(&mut frame, uc + UC_SIGMASK, return_mask & !SIG_CANTMASK);
    put_u64(&mut frame, uc + UC_STACK_SP, frame_sp);
    put_u64(&mut frame, uc + UC_STACK_SIZE, alt_size);
    put_i32(
        &mut frame,
        uc + UC_STACK_FLAGS,
        if was_on_altstack { SS_ONSTACK } else { 0 },
    );
    put_u64(&mut frame, uc + UC_LINK, 0);
    put_u64(&mut frame, uc + UC_MCSIZE, MCONTEXT_SIZE as u64);
    let mcontext_addr = frame_sp + MCONTEXT_OFFSET as u64;
    put_u64(&mut frame, uc + UC_MCONTEXT64, mcontext_addr);

    // -- mcontext -----------------------------------------------------------
    let mc = MCONTEXT_OFFSET;
    put_u64(&mut frame, mc + MC_ES_FAR, info.addr);
    put_u32(&mut frame, mc + MC_ES_ESR, 0);
    put_u32(&mut frame, mc + MC_ES_EXCEPTION, 0);
    SavedThreadState::from_state(state).encode_into(&mut frame[mc..mc + MCONTEXT_SIZE]);
    neon.encode_into(&mut frame[mc + MC_NEON_Q..mc + MCONTEXT_SIZE]);

    if !memory.write_bytes(frame_sp, &frame) {
        return Err(FrameError::Unmapped);
    }

    let ucontext = frame_sp + UCONTEXT_OFFSET as u64;
    Ok(SignalFrameLayout {
        frame_sp,
        orig_sp: state.sp,
        orig_pc: state.pc,
        siginfo: frame_sp,
        ucontext,
        mcontext: mcontext_addr,
        stack_size: alt_size,
        was_on_altstack,
        used_altstack,
        token: ucontext ^ secret,
    })
}

// ---------------------------------------------------------------------------
// sigreturn context
// ---------------------------------------------------------------------------

/// Everything recovered from a `ucontext` + `mcontext64` by `sigreturn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigReturnContext {
    /// Saved GPRs/SP/PC/CPSR.
    pub saved: SavedThreadState,
    /// Saved FP/SIMD registers.
    pub neon: NeonState,
    /// `uc_sigmask & !SIG_CANTMASK`, installed as the thread mask.
    pub mask: u32,
    /// `uc_onstack & 1` (`SS_ONSTACK`).
    pub on_altstack: bool,
    /// Raw `uc_stack` snapshot from the context (diagnostics).
    pub uc_stack: SigAltStack,
    /// Raw `uc_link` value (unused by Darwin `sigreturn`).
    pub uc_link: u64,
}

/// Reads and validates a `ucontext` and its `mcontext64` from guest memory.
///
/// Errors are Darwin errnos: `EFAULT` for null/unmapped pointers, `EINVAL`
/// when `uc_mcsize` is not `UC_FLAVOR_SIZE64` (816).
pub fn read_sigreturn_context(
    memory: &GuestMemory,
    uctx_addr: u64,
) -> Result<SigReturnContext, u64> {
    if uctx_addr == 0 {
        return Err(EFAULT);
    }
    let Some(uc_raw) = memory.read_bytes(uctx_addr, UCONTEXT_SIZE) else {
        return Err(EFAULT);
    };
    let uc = uc_raw.to_vec();
    let uc_onstack = get_i32(&uc, UC_ONSTACK);
    let uc_sigmask = get_u32(&uc, UC_SIGMASK);
    let uc_stack = SigAltStack {
        ss_sp: get_u64(&uc, UC_STACK_SP),
        ss_size: get_u64(&uc, UC_STACK_SIZE),
        ss_flags: get_i32(&uc, UC_STACK_FLAGS),
    };
    let uc_link = get_u64(&uc, UC_LINK);
    let uc_mcsize = get_u64(&uc, UC_MCSIZE);
    let uc_mcontext = get_u64(&uc, UC_MCONTEXT64);

    if uc_mcsize != MCONTEXT_SIZE as u64 {
        return Err(EINVAL);
    }
    if uc_mcontext == 0 {
        return Err(EFAULT);
    }
    let Some(mc_raw) = memory.read_bytes(uc_mcontext, MCONTEXT_SIZE) else {
        return Err(EFAULT);
    };
    let mc = mc_raw.to_vec();
    let saved = SavedThreadState::decode(&mc);
    let neon = NeonState::decode(&mc[MC_NEON_Q..MC_NEON_Q + 520]);
    Ok(SigReturnContext {
        saved,
        neon,
        mask: uc_sigmask & !SIG_CANTMASK,
        on_altstack: uc_onstack & 1 != 0,
        uc_stack,
        uc_link,
    })
}

/// Builds a `sa_tramp` entry register image for a caught signal.
///
/// Returns `(pc, x0..x5, trampoline)`; when `action.tramp` is zero the
/// fallback enters the handler directly (`x0 = sig`, and for `SA_SIGINFO`
/// `x1 = &siginfo`, `x2 = &ucontext`) since there is no restorer trampoline.
pub fn entry_registers(
    action: &SigAction,
    sig: u32,
    layout: &SignalFrameLayout,
) -> (u64, [u64; 6], bool) {
    if action.tramp != 0 {
        let infostyle = if action.is_siginfo() {
            UC_FLAVOR
        } else {
            UC_TRAD
        } as u64;
        (
            action.tramp,
            [
                action.handler,
                infostyle,
                u64::from(sig),
                layout.siginfo,
                layout.ucontext,
                layout.token,
            ],
            true,
        )
    } else {
        let mut regs = [0u64; 6];
        regs[0] = u64::from(sig);
        if action.is_siginfo() {
            regs[1] = layout.siginfo;
            regs[2] = layout.ucontext;
        }
        (action.handler, regs, false)
    }
}

/// Size sanity helper for tests and diagnostics.
pub fn frame_offsets() -> (usize, usize, usize) {
    (SINFO_SIZE, UCONTEXT_OFFSET, MCONTEXT_OFFSET)
}

/// Signals whose `siginfo.si_addr` should remain the fault address rather
/// than the interrupted PC.
pub fn signal_carries_fault_addr(sig: u32) -> bool {
    matches!(sig, super::SIGBUS | super::SIGSEGV)
}

/// Convenience: whether `sig` is a valid Darwin signal number.
pub fn valid_signal(sig: u32) -> bool {
    (1..NSIG as u32).contains(&sig)
}

/// `sigmask(sig)` wrapper for frame code/tests.
pub fn bit_for(sig: u32) -> u32 {
    sigmask(sig)
}
