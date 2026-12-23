//! Regression tests for guest memory isolation (JIT and page permissions).
//!
//! These tests deliberately place host data at addresses above the shim's
//! historical `MIN_GUEST_ADDR` (4 GiB) threshold so the old shim's range
//! check would have let guest code read/write/execute it.

use macsandbox_arch::{Executor, GuestState, Halt};
use macsandbox_kernel::GuestMemory;

const SVCS: u32 = 0xD400_0001; // svc #0
const LDR_X1_X0: u32 = 0xF940_0001; // ldr x1, [x0]
const STR_X1_X0: u32 = 0xF900_0001; // str x1, [x0]

#[repr(C, align(16))]
struct HostVar([u8; 64]);

fn write_code(memory: &mut GuestMemory, addr: u64, words: &[u32]) {
    for (i, word) in words.iter().enumerate() {
        assert!(
            memory.write_u32(addr + 4 * i as u64, *word),
            "write guest code at {:#x}",
            addr + 4 * i as u64
        );
    }
}

fn host_var() -> (Box<HostVar>, u64) {
    let var = Box::new(HostVar([0u8; 64]));
    let addr = var.0.as_ptr() as u64;
    assert!(
        addr >= 0x1_0000_0000,
        "test host variable at {addr:#x} must be above 4 GiB to exercise the old escape path"
    );
    (var, addr)
}

fn install_validator(executor: &mut Executor, memory: &GuestMemory) {
    let context = memory as *const GuestMemory as *mut std::ffi::c_void;
    let validate = macsandbox_kernel::validate_guest_memory as macsandbox_arch::MemoryValidator;
    unsafe { executor.set_memory_validator(context, Some(validate)) };
}

#[test]
fn jit_cannot_read_write_or_execute_host_memory() {
    let mut memory = GuestMemory::new();
    let base = 0x3_2000_0000u64;
    memory
        .map_fixed(base, 0x4000, &[], true)
        .expect("map identity guest memory");
    let read_code = base;
    let write_code_addr = base + 0x100;
    let excl_code_addr = base + 0x200;

    write_code(&mut memory, read_code, &[LDR_X1_X0, SVCS]);
    write_code(&mut memory, write_code_addr, &[STR_X1_X0, SVCS]);
    write_code(
        &mut memory,
        excl_code_addr,
        &[
            0xC85F_7C01, // ldxr x1, [x0]
            0x9100_0421, // add x1, x1, #1
            0xC802_7C01, // stxr w2, x1, [x0]
            0x35FF_FFA2, // cbnz w2, -12 (retry)
            SVCS,
        ],
    );
    // Guest code must live on an executable guest page.
    memory
        .protect(base, 0x4000, 1 | 4)
        .expect("protect code RX");

    let (mut host, host_addr) = host_var();
    let mut failures: Vec<String> = Vec::new();
    let mut executor = Executor::new().expect("create JIT");
    install_validator(&mut executor, &memory);

    // 1. Guest load from a host variable must fault before touching host memory.
    host.0[0..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    let mut state = GuestState {
        pc: read_code,
        ..Default::default()
    };
    state.set_reg(0, host_addr);
    state.set_reg(1, 0);
    match executor.run(&mut state) {
        Halt::MemoryFault { addr, .. } => {
            if addr != host_addr {
                failures.push(format!(
                    "ldr host: fault addr {addr:#x}, expected {host_addr:#x}"
                ));
            }
            if state.x[1] != 0 {
                failures.push(format!(
                    "ldr host: faulting load still returned host data {:#x}",
                    state.x[1]
                ));
            }
        }
        other => failures.push(format!(
            "ldr host: expected MemoryFault, got {other:?} (x1={:#x}, host[0..8]={:016x})",
            state.x[1],
            u64::from_le_bytes(host.0[0..8].try_into().unwrap())
        )),
    }

    // 2. Guest store to a host variable must fault and leave the host bytes alone.
    host.0[0..8].copy_from_slice(&0xAAAA_BBBB_CCCC_DDDDu64.to_le_bytes());
    let mut state = GuestState {
        pc: write_code_addr,
        ..Default::default()
    };
    state.set_reg(0, host_addr);
    state.set_reg(1, 0xDEAD_BEEF_CAFE_F00D);
    match executor.run(&mut state) {
        Halt::MemoryFault { addr, .. } => {
            if addr != host_addr {
                failures.push(format!(
                    "str host: fault addr {addr:#x}, expected {host_addr:#x}"
                ));
            }
        }
        other => failures.push(format!("str host: expected MemoryFault, got {other:?}")),
    }
    let after = u64::from_le_bytes(host.0[0..8].try_into().unwrap());
    if after != 0xAAAA_BBBB_CCCC_DDDD {
        failures.push(format!(
            "str host: host variable was modified to {after:#016x}"
        ));
    }

    // 3. Exclusive guest load/store on a host variable must fault at the load
    //    and must not modify the host word.
    host.0[0..8].copy_from_slice(&0x41u64.to_le_bytes());
    let mut state = GuestState {
        pc: excl_code_addr,
        ..Default::default()
    };
    state.set_reg(0, host_addr);
    state.set_reg(3, 0);
    match executor.run(&mut state) {
        Halt::MemoryFault { addr, .. } => {
            if addr != host_addr {
                failures.push(format!(
                    "exclusive host: fault addr {addr:#x}, expected {host_addr:#x}"
                ));
            }
        }
        other => failures.push(format!(
            "exclusive host: expected MemoryFault, got {other:?}"
        )),
    }
    let after = u64::from_le_bytes(host.0[0..8].try_into().unwrap());
    if after != 0x41 {
        failures.push(format!(
            "exclusive host: host variable was modified to {after:#x}"
        ));
    }

    // 4. Fetching instructions from a host variable must fault instead of
    //    executing host bytes as guest code.
    host.0[0..4].copy_from_slice(&0xD282_4680u32.to_le_bytes()); // movz x0, #0x1234
    host.0[4..8].copy_from_slice(&SVCS.to_le_bytes());
    let mut state = GuestState {
        pc: host_addr,
        ..Default::default()
    };
    match executor.run(&mut state) {
        Halt::MemoryFault { addr, .. } => {
            if addr != host_addr {
                failures.push(format!(
                    "exec host: fault addr {addr:#x}, expected {host_addr:#x}"
                ));
            }
        }
        other => failures.push(format!(
            "exec host: expected MemoryFault, got {other:?} (x0={:#x})",
            state.x[0]
        )),
    }

    assert!(
        failures.is_empty(),
        "guest memory escapes detected:\n  {}",
        failures.join("\n  ")
    );
}

#[test]
fn jit_enforces_guest_page_read_write_execute_permissions() {
    let mut memory = GuestMemory::new();
    let base = 0x3_2100_0000u64;
    const PAGE: u64 = 0x4000;
    memory
        .map_fixed(base, 2 * PAGE as usize, &[], true)
        .expect("map code and data pages");
    let code_page = base;
    let data_page = base + PAGE;
    let data_addr = data_page + 0x100;

    // Snippets live in the code page; all are written before it becomes RX.
    let svc_snip = code_page;
    let load_snip = code_page + 0x100;
    let store_snip = code_page + 0x200;
    let excl_snip = code_page + 0x300;
    write_code(&mut memory, svc_snip, &[SVCS]);
    write_code(&mut memory, load_snip, &[LDR_X1_X0, SVCS]);
    write_code(&mut memory, store_snip, &[STR_X1_X0, SVCS]);
    write_code(
        &mut memory,
        excl_snip,
        &[
            0xC85F_7C01, // ldxr x1, [x0]
            0x9100_0421, // add x1, x1, #1
            0xC802_7C01, // stxr w2, x1, [x0]
            0x35FF_FFA2, // cbnz w2, -12 (retry)
            SVCS,
        ],
    );
    let mut executor = Executor::new().expect("create JIT");
    install_validator(&mut executor, &memory);

    // 1. Fetch from a non-executable (RW) page must fault.
    let mut state = GuestState {
        pc: svc_snip,
        ..Default::default()
    };
    match executor.run(&mut state) {
        Halt::MemoryFault { addr, .. } => assert_eq!(addr, svc_snip),
        other => panic!("fetch from non-executable page: expected MemoryFault, got {other:?}"),
    }

    // 2. Execute permission makes the page fetchable.
    memory.protect(code_page, PAGE as usize, 1 | 4).unwrap();
    executor.clear_cache();
    let mut state = GuestState {
        pc: svc_snip,
        ..Default::default()
    };
    match executor.run(&mut state) {
        Halt::Svc { imm: 0 } => {}
        other => panic!("fetch from RX page: expected Svc, got {other:?}"),
    }

    // 3. Store to a writable page succeeds.
    let mut state = GuestState {
        pc: store_snip,
        ..Default::default()
    };
    state.set_reg(0, data_addr);
    state.set_reg(1, 0x0123_4567_89AB_CDEF);
    match executor.run(&mut state) {
        Halt::Svc { imm: 0 } => {}
        other => panic!("store to writable page: expected Svc, got {other:?}"),
    }
    assert_eq!(memory.read_u64(data_addr), Some(0x0123_4567_89AB_CDEF));

    // 4. Store to a read-only page must fault without touching host/guest bytes.
    memory.protect(data_page, PAGE as usize, 1).unwrap();
    let mut state = GuestState {
        pc: store_snip,
        ..Default::default()
    };
    state.set_reg(0, data_addr);
    state.set_reg(1, 0xDEAD_BEEF_DEAD_BEEF);
    match executor.run(&mut state) {
        Halt::MemoryFault { addr, .. } => assert_eq!(addr, data_addr),
        other => panic!("store to read-only page: expected MemoryFault, got {other:?}"),
    }
    assert_eq!(memory.read_u64(data_addr), Some(0x0123_4567_89AB_CDEF));

    // 5. Load from a PROT_NONE page must fault.
    memory.protect(data_page, PAGE as usize, 0).unwrap();
    let mut state = GuestState {
        pc: load_snip,
        ..Default::default()
    };
    state.set_reg(0, data_addr);
    state.set_reg(1, 0x55AA);
    match executor.run(&mut state) {
        Halt::MemoryFault { addr, .. } => assert_eq!(addr, data_addr),
        other => panic!("load from PROT_NONE page: expected MemoryFault, got {other:?}"),
    }

    // 6. Load from a read-only page succeeds; data reads only need R.
    memory.protect(data_page, PAGE as usize, 1).unwrap();
    let mut state = GuestState {
        pc: load_snip,
        ..Default::default()
    };
    state.set_reg(0, data_addr);
    state.set_reg(1, 0);
    match executor.run(&mut state) {
        Halt::Svc { imm: 0 } => {}
        other => panic!("load from read-only page: expected Svc, got {other:?}"),
    }
    assert_eq!(state.x[1], 0x0123_4567_89AB_CDEF);

    // 7. Exclusive load/store on a read-only page must fault at the store
    //    (the load succeeds, the exclusive store needs read+write).
    let mut state = GuestState {
        pc: excl_snip,
        ..Default::default()
    };
    state.set_reg(0, data_addr);
    state.set_reg(3, 0);
    match executor.run(&mut state) {
        Halt::MemoryFault { addr, .. } => assert_eq!(addr, data_addr),
        other => panic!("exclusive store to read-only page: expected MemoryFault, got {other:?}"),
    }
    assert_eq!(memory.read_u64(data_addr), Some(0x0123_4567_89AB_CDEF));

    // 8. Executing an unmapped high guest address must fault, not touch host.
    let unmapped = 0x3_2200_0000u64;
    let mut state = GuestState {
        pc: unmapped,
        ..Default::default()
    };
    match executor.run(&mut state) {
        Halt::MemoryFault { addr, .. } => assert_eq!(addr, unmapped),
        other => panic!("exec unmapped address: expected MemoryFault, got {other:?}"),
    }
}
