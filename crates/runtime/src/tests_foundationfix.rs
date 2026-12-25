//! Runtime regression tests for arm64e TBI handling in fallback emulation.

use macsandbox_arch::GuestState;
use macsandbox_kernel::GuestMemory;

use crate::pac::{EmulateOutcome, emulate};

const PC: u64 = 0x1_0000_0000;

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

#[test]
fn tbi_top_byte_is_ignored_for_fallback_data_accesses() {
    let mut memory = GuestMemory::new();
    let base = memory.map_anon(0x4000, 0).expect("map test page");
    let addr = base + 0x200;
    let tagged = addr | 0xAB00_0000_0000_0000u64;
    let value = 0x1122_3344_5566_7788u64;
    assert!(memory.write_bytes(addr, &value.to_le_bytes()));

    // LDRAA authenticate+load must ignore the tag byte on the data base.
    let mut state = GuestState {
        pc: PC,
        ..Default::default()
    };
    state.set_reg(5, tagged);
    let word = enc_ldraa(false, false, 0, false, 5, 4);
    assert_eq!(
        emulate(&mut state, &mut memory, word),
        EmulateOutcome::Emulated
    );
    assert_eq!(state.reg(4), value);
    assert_eq!(state.pc, PC + 4);

    // LSE atomics route through base_addr(), which must strip the tag too.
    let new = 0x0102_0304_0506_0708u64;
    let mut state = GuestState {
        pc: PC,
        ..Default::default()
    };
    state.set_reg(5, tagged);
    state.set_reg(3, value);
    state.set_reg(4, new);
    let word = enc_cas(3, false, false, 3, 5, 4);
    assert_eq!(
        emulate(&mut state, &mut memory, word),
        EmulateOutcome::Emulated
    );
    assert_eq!(
        memory.read_bytes(addr, 8).expect("read back CAS result"),
        &new.to_le_bytes()
    );
    assert_eq!(state.reg(3), value);
}
