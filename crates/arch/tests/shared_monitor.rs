//! Shared-exclusive-monitor and cross-thread executor control tests.
//!
//! These use identity-mapped host arrays as synthetic guest memory with a
//! permissive validator: no kernel page table is involved. Small test buffers
//! are leaked so their addresses stay valid for guest threads.

use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use macsandbox_arch::{Executor, GuestState, Halt, SharedMonitor};

const SVC: u32 = 0xD400_0001; // svc #0
const LDXR_X1_X0: u32 = 0xC85F_7C01; // ldxr x1, [x0]
const STXR_W2_X3_X0: u32 = 0xC802_7C03; // stxr w2, x3, [x0]
const MOVZ_X6_1: u32 = 0xD280_0026; // movz x6, #1
const STR_X6_X4: u32 = 0xF900_0086; // str x6, [x4]
const LDR_X7_X5: u32 = 0xF940_00A7; // ldr x7, [x5]
const CBZ_X7_BACK: u32 = 0xB4FF_FFE7; // cbz x7, .-4
const STR_W2_X8: u32 = 0xB900_0102; // str w2, [x8]
const B_SELF: u32 = 0x1400_0000; // b .

#[repr(C, align(16))]
struct Code([u32; 8]);

unsafe extern "C" fn always_valid(
    _context: *mut std::ffi::c_void,
    _addr: u64,
    _size: u64,
    _access: u8,
) -> u8 {
    1
}

fn install_validator(executor: &mut Executor) {
    unsafe {
        executor.set_memory_validator(
            std::ptr::null_mut(),
            Some(always_valid as macsandbox_arch::MemoryValidator),
        );
    }
}

fn make_executor(monitor: Option<&Arc<SharedMonitor>>, processor_id: usize) -> Executor {
    let mut executor = match monitor {
        Some(monitor) => Executor::new_shared(Arc::clone(monitor), processor_id, 8 * 1024 * 1024)
            .expect("create shared JIT"),
        None => Executor::new().expect("create standalone JIT"),
    };
    install_validator(&mut executor);
    executor
}

fn leaked_u64() -> u64 {
    let data: &'static mut [u64; 1] = Box::leak(Box::new([0u64; 1]));
    data.as_mut_ptr() as u64
}

#[test]
fn shared_monitor_clears_other_processor_reservation_on_store() {
    let monitor = Arc::new(SharedMonitor::new(2).expect("monitor"));
    let code = Box::leak(Box::new(Code([
        LDXR_X1_X0,
        MOVZ_X6_1,
        STR_X6_X4,
        LDR_X7_X5,
        CBZ_X7_BACK,
        STXR_W2_X3_X0,
        STR_W2_X8,
        SVC,
    ])));
    let code_addr = code.0.as_ptr() as u64;
    let data: &'static mut [u64; 8] = Box::leak(Box::new([0u64; 8]));
    let data_addr = data.as_mut_ptr() as u64;
    let go_addr = leaked_u64();
    let ready1_addr = leaked_u64();
    let ready2_addr = leaked_u64();
    let status1_addr = leaked_u64();
    let status2_addr = leaked_u64();

    let run_guest = |processor_id: usize, ready_addr: u64, status_addr: u64| {
        let executor = make_executor(Some(&monitor), processor_id);
        thread::spawn(move || {
            let mut executor = executor;
            let mut state = GuestState {
                pc: code_addr,
                ..Default::default()
            };
            state.x[0] = data_addr;
            state.x[3] = 0; // store the same value the reservation observed
            state.x[4] = ready_addr;
            state.x[5] = go_addr;
            state.x[8] = status_addr;
            executor.run(&mut state)
        })
    };
    let h1 = run_guest(0, ready1_addr, status1_addr);
    let h2 = run_guest(1, ready2_addr, status2_addr);

    // Wait until both guests have executed LDXR and stored their ready flag,
    // then release both STXR attempts.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let r1 = unsafe { std::ptr::read_volatile(ready1_addr as *const u64) };
        let r2 = unsafe { std::ptr::read_volatile(ready2_addr as *const u64) };
        if r1 == 1 && r2 == 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "guests did not reserve in time (ready {r1}, {r2})"
        );
        thread::yield_now();
    }
    unsafe { std::ptr::write_volatile(go_addr as *mut u64, 1) };

    assert!(matches!(h1.join().expect("guest 1"), Halt::Svc { imm: 0 }));
    assert!(matches!(h2.join().expect("guest 2"), Halt::Svc { imm: 0 }));
    let s1 = unsafe { std::ptr::read_volatile(status1_addr as *const u32) };
    let s2 = unsafe { std::ptr::read_volatile(status2_addr as *const u32) };
    assert_eq!(
        s1 + s2,
        1,
        "exactly one STXR may succeed with a shared monitor, got {s1} and {s2}"
    );
}

#[test]
fn clear_exclusive_state_invalidates_local_reservation() {
    // LDAPR is a runtime-fallback instruction that halts before the STXR
    // without clearing the local exclusive reservation (unlike SVC/ERET).
    const LDAPR_FALLBACK: u32 = 0xF8BF_C115;
    let code = Box::leak(Box::new(Code([
        LDXR_X1_X0,
        LDAPR_FALLBACK,
        STXR_W2_X3_X0,
        SVC,
        0,
        0,
        0,
        0,
    ])));
    let code_addr = code.0.as_ptr() as u64;
    let run_case = |clear: bool| -> u64 {
        let mut executor = make_executor(None, 0);
        let data: &'static mut [u64; 8] = Box::leak(Box::new([0u64; 8]));
        let data_addr = data.as_mut_ptr() as u64;
        let mut state = GuestState {
            pc: code_addr,
            ..Default::default()
        };
        state.x[0] = data_addr;
        state.x[3] = 7;
        let first = executor.run(&mut state);
        assert!(
            matches!(first, Halt::Fallback { .. }),
            "expected fallback, got {first:?}"
        );
        if clear {
            executor.clear_exclusive_state();
        }
        state.pc = code_addr + 8; // skip LDXR + fallback to the STXR
        assert!(matches!(executor.run(&mut state), Halt::Svc { imm: 0 }));
        state.x[2]
    };
    assert_eq!(
        run_case(false),
        0,
        "reservation should survive fallback halt"
    );
    assert_eq!(
        run_case(true),
        1,
        "clear_exclusive_state must drop reservation"
    );
}

#[test]
fn request_halt_stops_a_running_executor_from_another_thread() {
    let mut executor = make_executor(None, 0);
    let control = executor.control();
    let code = Box::leak(Box::new(Code([B_SELF, B_SELF, B_SELF, B_SELF, 0, 0, 0, 0])));
    let code_addr = code.0.as_ptr() as u64;
    let handle = thread::spawn(move || {
        let mut state = GuestState {
            pc: code_addr,
            ..Default::default()
        };
        executor.run(&mut state)
    });
    thread::sleep(Duration::from_millis(20));
    control.request_halt();
    let halt = handle.join().expect("guest runner thread");
    assert_eq!(halt, Halt::Stop);
}
