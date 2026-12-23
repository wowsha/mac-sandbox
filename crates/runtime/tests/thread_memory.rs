//! Concurrent JIT execution vs guest page-table permission/unmap changes.

use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use macsandbox_arch::{
    Executor, GuestState, Halt, MemoryValidator, MemoryValidatorRelease, SharedMonitor,
};
use macsandbox_kernel::{
    GuestMemory, PAGE_EXEC, PAGE_READ, release_guest_memory_guarded, validate_guest_memory_guarded,
};

static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

const CODE_BASE: u64 = 0x5_1000_0000;
const DATA_BASE: u64 = 0x5_2000_0000;
const REGION: usize = 0x1_0000;

const LDR_X1_X0: u32 = 0xF940_0001; // ldr x1, [x0]
const STR_X1_X0: u32 = 0xF900_0001; // str x1, [x0]
const SVC_80: u32 = 0xD400_1001;

fn map_guest() -> GuestMemory {
    let mut memory = GuestMemory::new();
    memory
        .map_fixed(CODE_BASE, REGION, &[], true)
        .expect("map code");
    memory
        .map_fixed(DATA_BASE, REGION, &[], true)
        .expect("map data");
    memory
}

fn write_code(memory: &mut GuestMemory, addr: u64, words: &[u32]) {
    for (i, word) in words.iter().enumerate() {
        assert!(memory.write_u32(addr + i as u64 * 4, *word));
    }
}

fn protect_code(memory: &mut GuestMemory) {
    memory
        .protect(CODE_BASE, 0x4000, u32::from(PAGE_READ | PAGE_EXEC))
        .expect("protect code RX");
}

fn make_executor(memory: &GuestMemory, processor_id: usize) -> Executor {
    let monitor = Arc::new(SharedMonitor::new(4).expect("monitor"));
    let mut executor =
        Executor::new_shared(monitor, processor_id, 8 * 1024 * 1024).expect("create JIT");
    unsafe {
        executor.set_memory_validator_with_release(
            memory.validator_context(),
            Some(validate_guest_memory_guarded as MemoryValidator),
            Some(release_guest_memory_guarded as MemoryValidatorRelease),
        );
    }
    executor
}

fn b(byte_offset: i32) -> u32 {
    0x1400_0000 | (((byte_offset >> 2) as u32) & 0x03FF_FFFF)
}

#[test]
fn jit_store_faults_when_permission_revoked_while_running() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut memory = map_guest();
    // loop: ldr x1,[x0]; str x1,[x0]; b loop
    write_code(&mut memory, CODE_BASE, &[LDR_X1_X0, STR_X1_X0, b(-8)]);
    protect_code(&mut memory);
    let data_addr = DATA_BASE + 0x100;
    assert!(memory.write_u64(data_addr, 0x1234));

    let executor = make_executor(&memory, 0);
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut executor = executor;
        let mut state = GuestState {
            pc: CODE_BASE,
            ..Default::default()
        };
        state.x[0] = data_addr;
        let halt = executor.run(&mut state);
        let _ = tx.send(halt);
    });

    thread::sleep(Duration::from_millis(20));
    // Revoke write permission while the guest load/store loop is executing.
    memory
        .protect(DATA_BASE, REGION, u32::from(PAGE_READ))
        .expect("protect data read-only");
    let halt = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("guest must fault on the store after mprotect");
    handle.join().expect("join guest thread");
    match halt {
        Halt::MemoryFault { addr, .. } => assert_eq!(addr, data_addr),
        other => panic!("expected MemoryFault on revoked write, got {other:?}"),
    }
    assert_eq!(
        memory.read_u64(data_addr),
        Some(0x1234),
        "faulting store must not modify the read-only page"
    );
}

#[test]
fn jit_load_faults_when_page_unmapped_while_running() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut memory = map_guest();
    // loop: ldr x1,[x0]; b loop
    write_code(&mut memory, CODE_BASE, &[LDR_X1_X0, b(-4)]);
    write_code(&mut memory, CODE_BASE + 0x100, &[LDR_X1_X0, SVC_80]);
    protect_code(&mut memory);
    let data_addr = DATA_BASE + 0x200;
    assert!(memory.write_u64(data_addr, 0xABCD));

    let executor = make_executor(&memory, 0);
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut executor = executor;
        let mut state = GuestState {
            pc: CODE_BASE,
            ..Default::default()
        };
        state.x[0] = data_addr;
        let halt = executor.run(&mut state);
        let _ = tx.send(halt);
    });

    thread::sleep(Duration::from_millis(20));
    memory.unmap(DATA_BASE, REGION).expect("unmap data page");
    let halt = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("guest must fault after unmap");
    handle.join().expect("join guest thread");
    match halt {
        Halt::MemoryFault { addr, .. } => assert_eq!(addr, data_addr),
        other => panic!("expected MemoryFault after unmap, got {other:?}"),
    }
    assert!(!memory.is_mapped(DATA_BASE, REGION));

    // The same address can be mapped again and executed.
    memory
        .map_fixed(DATA_BASE, REGION, &[], true)
        .expect("remap data");
    assert!(memory.write_u64(data_addr, 0x55AA));
    let mut executor = make_executor(&memory, 1);
    let mut state = GuestState {
        pc: CODE_BASE + 0x100,
        ..Default::default()
    };
    state.x[0] = data_addr;
    match executor.run(&mut state) {
        Halt::Svc { imm } => {
            assert_eq!(imm, 0x80);
            assert_eq!(state.x[1], 0x55AA);
        }
        other => panic!("expected Svc after remap, got {other:?}"),
    }
}
