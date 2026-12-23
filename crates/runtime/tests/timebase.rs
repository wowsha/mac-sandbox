//! Guest counter-register tests: CNTFRQ_EL0 = 24 MHz and CNTPCT_EL0
//! advancing from the same 24 MHz host counter the kernel uses for ticks.

use std::thread;
use std::time::Duration;

use macsandbox_arch::{Executor, GuestState, Halt};
use macsandbox_kernel::{GuestMemory, Kernel, PAGE_EXEC, PAGE_READ};

const CODE_BASE: u64 = 0x1_0000_0000;
const SVC_80: u32 = 0xD400_1001; // svc #0x80

fn mrs(reg: u32, rt: u32) -> u32 {
    reg | (rt & 31)
}

const MRS_CNTFRQ_EL0: u32 = 0xD53B_E000;
const MRS_CNTPCT_EL0: u32 = 0xD53B_E020;

struct Harness {
    memory: GuestMemory,
    executor: Executor,
}

impl Harness {
    fn new(base: u64, words: &[u32]) -> Self {
        let mut memory = GuestMemory::new();
        memory
            .map_fixed(base, 0x1000, &[], true)
            .expect("map guest code page");
        let mut bytes = Vec::new();
        for word in words {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        assert!(memory.write_bytes(base, &bytes));
        memory
            .protect(base, 0x1000, u32::from(PAGE_READ | PAGE_EXEC))
            .expect("code page RX");
        let executor = Executor::new().expect("create JIT");
        Self { memory, executor }
    }

    fn run(&mut self, base: u64) -> GuestState {
        let mut state = GuestState {
            pc: base,
            ..Default::default()
        };
        unsafe {
            self.executor.set_memory_validator(
                &self.memory as *const GuestMemory as *mut std::ffi::c_void,
                Some(macsandbox_kernel::validate_guest_memory as macsandbox_arch::MemoryValidator),
            );
        }
        let halt = self.executor.run(&mut state);
        assert!(
            matches!(halt, Halt::Svc { imm: 0x80 }),
            "expected svc #0x80 halt, got {halt:?}"
        );
        // Keep the guest mapping alive for the executor's code reads.
        let _ = &self.memory;
        state
    }
}

#[test]
fn cntfrq_el0_reads_24mhz_and_cntpct_advances() {
    let base = CODE_BASE;
    let mut harness = Harness::new(
        base,
        &[
            mrs(MRS_CNTFRQ_EL0, 0),
            mrs(MRS_CNTPCT_EL0, 1),
            mrs(MRS_CNTPCT_EL0, 2),
            SVC_80,
        ],
    );
    let first = harness.run(base);
    assert_eq!(first.x[0], 24_000_000, "CNTFRQ_EL0 must report 24 MHz");
    assert!(first.x[1] > 0, "CNTPCT_EL0 must not be stuck at zero");
    assert!(first.x[2] >= first.x[1], "CNTPCT_EL0 must be monotonic");

    // A later read advances at 24 MHz: 10 ms is 240_000 ticks.
    thread::sleep(Duration::from_millis(10));
    let second = harness.run(base);
    assert_eq!(second.x[0], 24_000_000);
    let delta = second.x[1].saturating_sub(first.x[1]);
    assert!(
        delta >= 200_000,
        "10 ms sleep should advance roughly 240k ticks, got {delta}"
    );
    assert!(
        delta < 2_000_000,
        "counter advanced implausibly fast: {delta}"
    );
}

#[test]
fn cntpct_el0_tracks_kernel_raw_ticks_and_mach_absolute_time_offset() {
    let kernel = Kernel::new();
    let base = CODE_BASE + 0x1_0000;
    let mut harness = Harness::new(base, &[mrs(MRS_CNTPCT_EL0, 0), SVC_80]);
    harness
        .executor
        .set_timebase_ticks(kernel.elapsed_timebase_ticks());

    let first = harness.run(base);
    let raw_after = kernel.elapsed_timebase_ticks();
    assert!(
        first.x[0] <= raw_after,
        "JIT counter {} ran ahead of kernel raw ticks {}",
        first.x[0],
        raw_after
    );
    assert!(
        raw_after - first.x[0] < 24_000_000 / 20,
        "JIT counter and kernel clock diverged: {} vs {}",
        first.x[0],
        raw_after
    );

    thread::sleep(Duration::from_millis(10));
    let second = harness.run(base);
    let abs_after = kernel.absolute_time_ticks();
    let expected_abs = second.x[0] + macsandbox_kernel::timebase::TIME_BASE_OFFSET_TICKS;
    assert!(
        abs_after >= expected_abs && abs_after - expected_abs < 24_000_000 / 20,
        "mach_absolute_time must be CNTPCT + 24_000_000 ticks \
         (abs={abs_after}, expected={expected_abs})"
    );

    let delta = second.x[0].saturating_sub(first.x[0]);
    assert!(
        delta >= 200_000,
        "10 ms sleep should advance roughly 240k counter ticks, got {delta}"
    );
}
