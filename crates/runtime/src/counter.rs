//! Fallback emulation for direct guest reads of `CNTVCT_EL0`.
//!
//! Dynarmic's A64 frontend decodes `MRS` for `CNTFRQ_EL0` and `CNTPCT_EL0`
//! (served through the shim's 24 MHz counter) but not `CNTVCT_EL0`, so a read
//! of the virtual counter produces an interpreter fallback. Apple Silicon
//! makes `CNTVCT_EL0` available to EL0 (and libraries may read it directly),
//! so emulate `MRS Xt, CNTVCT_EL0` here from the same monotonic tick source as
//! `CNTPCT_EL0` and the kernel's `mach_absolute_time`.
//!
//! Encoding: `MRS Xt, CNTVCT_EL0` is `0xD53B_E040 | Rt` (the system register
//! fields are op0=3, op1=3, CRn=14, CRm=0, op2=2). `Rt = 31` is `XZR`: the
//! read is discarded.

use macsandbox_arch::GuestState;

/// `MRS Xt, CNTVCT_EL0` with `Rt` masked off.
pub(crate) const MRS_CNTVCT_EL0_MASKED: u32 = 0xD53B_E040;
const XZR: usize = 31;

/// True when `word` is an `MRS Xt, CNTVCT_EL0` instruction.
pub(crate) fn is_cntvct_read(word: u32) -> bool {
    word & 0xFFFF_FFE0 == MRS_CNTVCT_EL0_MASKED
}

/// Emulates an `MRS Xt, CNTVCT_EL0` instruction with the supplied counter
/// value (raw 24 MHz ticks). Returns `true` and advances `state.pc` by 4 when
/// `word` matches; returns `false` without touching `state` otherwise.
pub(crate) fn emulate_cntvct_read(state: &mut GuestState, word: u32, ticks: u64) -> bool {
    if !is_cntvct_read(word) {
        return false;
    }
    let rt = (word & 0x1f) as usize;
    if rt != XZR && rt < state.x.len() {
        state.x[rt] = ticks;
    }
    state.pc = state.pc.wrapping_add(4);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use macsandbox_arch::{Executor, Halt};
    use macsandbox_kernel::{GuestMemory, PAGE_EXEC, PAGE_READ};

    const SVC_80: u32 = 0xD400_1001; // svc #0x80

    #[test]
    fn recognizes_only_mrs_cntvct_el0_reads() {
        // mrs x0, cntvct_el0; mrs x17, cntvct_el0; mrs xzr, cntvct_el0
        assert!(is_cntvct_read(0xD53B_E040));
        assert!(is_cntvct_read(0xD53B_E040 | 17));
        assert!(is_cntvct_read(0xD53B_E040 | 31));

        // Neighbouring generic timer registers are different encodings.
        assert!(!is_cntvct_read(0xD53B_E000)); // CNTFRQ_EL0
        assert!(!is_cntvct_read(0xD53B_E020)); // CNTPCT_EL0
        assert!(!is_cntvct_read(0xD53B_D040)); // TPIDR_EL0
        assert!(!is_cntvct_read(0xD503_201F)); // NOP
        assert!(!is_cntvct_read(0));
    }

    #[test]
    fn writes_counter_ticks_and_advances_pc() {
        let mut state = GuestState {
            pc: 0x1_0000_0000,
            ..Default::default()
        };
        state.x[0] = 0xdead;
        assert!(emulate_cntvct_read(
            &mut state,
            0xD53B_E040, // mrs x0, cntvct_el0
            12_345_678
        ));
        assert_eq!(state.x[0], 12_345_678);
        assert_eq!(state.pc, 0x1_0000_0004);

        let mut state = GuestState {
            pc: 0x1_0000_0100,
            ..Default::default()
        };
        state.x[17] = 0xaa;
        assert!(emulate_cntvct_read(
            &mut state,
            0xD53B_E040 | 17,
            24_000_001
        ));
        assert_eq!(state.x[17], 24_000_001);
        assert_eq!(state.pc, 0x1_0000_0104);

        // Rt = 31 is XZR: no architecturally visible register is written.
        let mut state = GuestState {
            pc: 0x1_0000_0200,
            ..Default::default()
        };
        assert!(emulate_cntvct_read(&mut state, 0xD53B_E040 | 31, 99));
        assert_eq!(state.x[30], 0);
        assert_eq!(state.pc, 0x1_0000_0204);
    }

    #[test]
    fn non_matching_instruction_leaves_state_untouched() {
        let mut state = GuestState {
            pc: 0x1_0000_0000,
            ..Default::default()
        };
        state.x[0] = 0x1234;
        assert!(!emulate_cntvct_read(&mut state, 0xD53B_E020, 55));
        assert_eq!(state.x[0], 0x1234);
        assert_eq!(state.pc, 0x1_0000_0000);
    }

    #[test]
    fn dynarmic_falls_back_on_cntvct_and_emulation_resumes_at_svc() {
        // Execute `mrs x0, cntvct_el0; svc #0x80` through the real JIT:
        // Dynarmic leaves CNTVCT undecoded, so the executor stops with
        // Halt::Fallback at the MRS; after emulating it, resuming runs the SVC.
        let mut memory = GuestMemory::new();
        let code = 0x1_0000_0000u64;
        memory
            .map_fixed(code, 0x1000, &[], true)
            .expect("map guest code page");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xD53B_E040u32.to_le_bytes());
        bytes.extend_from_slice(&SVC_80.to_le_bytes());
        assert!(memory.write_bytes(code, &bytes));
        memory
            .protect(code, 0x1000, u32::from(PAGE_READ | PAGE_EXEC))
            .expect("code page RX");

        let mut executor = Executor::new().expect("create JIT");
        unsafe {
            executor.set_memory_validator(
                &memory as *const GuestMemory as *mut std::ffi::c_void,
                Some(macsandbox_kernel::validate_guest_memory as macsandbox_arch::MemoryValidator),
            );
        }
        let mut state = GuestState {
            pc: code,
            ..Default::default()
        };
        assert_eq!(executor.run(&mut state), Halt::Fallback { pc: code });

        let word = memory.read_u32(state.pc).expect("read fallback word");
        assert!(emulate_cntvct_read(&mut state, word, 24_000_123));
        assert_eq!(state.x[0], 24_000_123);
        assert_eq!(state.pc, code + 4);

        assert_eq!(
            executor.run(&mut state),
            Halt::Svc { imm: 0x80 },
            "resume must execute the following svc"
        );
        assert_eq!(state.x[0], 24_000_123);
    }
}
