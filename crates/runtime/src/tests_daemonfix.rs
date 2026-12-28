//! Regression tests for arm64e TBI data-address masking and emulated LSE /
//! pointer-auth fallback reads/writes.

use std::ffi::c_void;

use macsandbox_arch::{Executor, GuestState, Halt};
use macsandbox_kernel::GuestMemory;

use crate::pac::{emulate, EmulateOutcome};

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
fn jit_data_accesses_mask_tbi_top_byte_but_code_fetch_does_not() {
    const BASE: u64 = 0x3_0400_0000;
    const CODE_PAGE: usize = 0x4000;
    const DATA_OFFSET: u64 = 0x4000;
    const DEST_OFFSET: u64 = 0x5000;
    const PAGE_RX: u32 = 1 | 4;

    let mut memory = GuestMemory::new();
    memory
        .map_fixed(BASE, 0x8000, &[], true)
        .expect("map identity guest memory");
    let code_addr = BASE;
    let data_addr = BASE + DATA_OFFSET;
    let dest_addr = BASE + DEST_OFFSET;

    // ldr x1, [x0]; str x1, [x2]; svc #0
    let code: [u32; 3] = [0xf940_0001, 0xf900_0041, 0xd400_0001];
    for (i, word) in code.iter().enumerate() {
        assert!(memory.write_bytes(code_addr + 4 * i as u64, &word.to_le_bytes()));
    }
    let value = 0x1122_3344_5566_7788u64;
    assert!(memory.write_bytes(data_addr, &value.to_le_bytes()));
    assert!(memory.write_bytes(dest_addr, &[0u8; 8]));
    memory
        .protect(BASE, CODE_PAGE, PAGE_RX)
        .expect("protect code page RX");

    let mut executor = Executor::new().expect("create JIT");
    let memory_ctx = &memory as *const GuestMemory as *mut c_void;
    let validate =
        Some(macsandbox_kernel::validate_guest_memory as macsandbox_arch::MemoryValidator);
    unsafe {
        executor.set_memory_validator(memory_ctx, validate);
    }

    // Both the load and store bases carry high pointer-tag bytes (0x80/0xff)
    // that the arm64e data-only TBI must ignore.
    let mut state = GuestState {
        pc: code_addr,
        ..Default::default()
    };
    state.set_reg(0, data_addr | 0x8000_0000_0000_0000);
    state.set_reg(2, dest_addr | 0xff00_0000_0000_0000);
    match executor.run(&mut state) {
        Halt::Svc { imm: 0 } => {}
        other => panic!("guest data access halted unexpectedly: {other:?}"),
    }
    assert_eq!(state.reg(1), value, "tagged LDR must read untagged data");
    assert_eq!(
        memory.read_u64(dest_addr),
        Some(value),
        "tagged STR must write untagged memory"
    );

    // Instruction fetch does not ignore the top byte (TBID0): the same PC
    // with a tag must fault rather than execute the untagged code page.
    let tagged_pc = code_addr | 0x8000_0000_0000_0000;
    let mut fault_state = GuestState {
        pc: tagged_pc,
        ..Default::default()
    };
    match executor.run(&mut fault_state) {
        Halt::MemoryFault { .. } => {}
        other => panic!("tagged instruction fetch must fault, got {other:?}"),
    }
    memory
        .protect(BASE, CODE_PAGE, 1 | 2)
        .expect("restore code page RW");
}

#[test]
fn exclusive_store_masks_tbi_top_byte() {
    use macsandbox_arch::test_exclusive_store;

    const BASE: u64 = 0x3_0500_0000;
    let mut memory = GuestMemory::new();
    memory
        .map_fixed(BASE, 0x4000, &[], true)
        .expect("map identity guest memory");
    let ctx = &memory as *const GuestMemory as *mut c_void;
    let validate =
        Some(macsandbox_kernel::validate_guest_memory as macsandbox_arch::MemoryValidator);

    let pack = |bytes: &[u8]| -> (u64, u64) {
        let mut lo = [0u8; 8];
        let mut hi = [0u8; 8];
        for (i, b) in bytes.iter().enumerate() {
            if i < 8 {
                lo[i] = *b;
            } else {
                hi[i - 8] = *b;
            }
        }
        (u64::from_le_bytes(lo), u64::from_le_bytes(hi))
    };

    for size in [1u32, 2, 4, 8, 16] {
        let len = size as usize;
        let old: Vec<u8> = (0..len).map(|i| 0x20 + i as u8).collect();
        let new: Vec<u8> = old.iter().map(|b| b.wrapping_add(1)).collect();
        assert!(memory.write_bytes(BASE, &old));
        let (olo, ohi) = pack(&old);
        let (nlo, nhi) = pack(&new);
        let tagged = BASE | 0xcd00_0000_0000_0000;
        assert!(
            unsafe { test_exclusive_store(ctx, validate, tagged, size, nlo, nhi, olo, ohi) },
            "size={size}: tagged exclusive store must validate and complete"
        );
        assert_eq!(
            memory.read_bytes(BASE, len).expect("mapped bytes"),
            &new[..],
            "size={size}: tagged exclusive store must write untagged memory"
        );
    }
}

#[test]
fn pac_fallback_masks_tbi_top_byte_for_cas_ldapr_and_ldraa() {
    let mut memory = GuestMemory::new();
    let base = memory.map_anon(0x4000, 0).expect("map test page");
    let addr = base + 0x100;
    let old = 0x1122_3344_5566_7788u64;
    let new = 0x8877_6655_4433_2211u64;
    let tagged = addr | 0xff00_0000_0000_0000;

    // LSE CAS fallback: tagged base register address.
    assert!(memory.write_bytes(addr, &old.to_le_bytes()));
    let mut state = GuestState {
        pc: PC,
        ..Default::default()
    };
    state.set_reg(5, tagged);
    state.set_reg(3, old);
    state.set_reg(4, new);
    let cas = enc_cas(3, false, false, 3, 5, 4);
    assert_eq!(
        emulate(&mut state, &mut memory, cas),
        EmulateOutcome::Emulated
    );
    assert_eq!(memory.read_u64(addr), Some(new));
    assert_eq!(state.reg(3), old);
    assert_eq!(state.pc, PC + 4);

    // LDRCP LDAPR fallback: tagged base address must resolve.
    assert!(memory.write_bytes(addr, &old.to_le_bytes()));
    let mut state = GuestState {
        pc: PC,
        ..Default::default()
    };
    state.set_reg(5, tagged);
    let ldapr = enc_ldapr(3, 5, 1);
    assert_eq!(
        emulate(&mut state, &mut memory, ldapr),
        EmulateOutcome::Emulated
    );
    assert_eq!(state.reg(1), old);
    assert_eq!(state.pc, PC + 4);

    // LDRAA fallback: authenticated data pointer load ignores the top byte.
    assert!(memory.write_bytes(addr, &old.to_le_bytes()));
    let mut state = GuestState {
        pc: PC,
        ..Default::default()
    };
    state.set_reg(5, tagged);
    let ldraa = enc_ldraa(false, false, 0, false, 5, 1);
    assert_eq!(
        emulate(&mut state, &mut memory, ldraa),
        EmulateOutcome::Emulated
    );
    assert_eq!(state.reg(1), old);
    assert_eq!(state.pc, PC + 4);
}
