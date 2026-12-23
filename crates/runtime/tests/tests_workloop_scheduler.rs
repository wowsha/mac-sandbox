//! Runtime scheduler test for a real workqueue worker that returns from
//! `workq_kernreturn`: the kernel must park it (blocked, not returning to the
//! guest) so it cannot execute the post-syscall crash path.

use std::sync::Mutex;

use macsandbox_fixture::hello_macho;
use macsandbox_kernel::abi::{
    MACH_WAIT_UNTIL, SYS_BSDTHREAD_REGISTER, SYS_EXIT, SYS_WORKQ_KERNRETURN, SYS_WORKQ_OPEN,
    WQOPS_QUEUE_REQTHREADS, WQOPS_THREAD_RETURN,
};
use macsandbox_loader::MachO;
use macsandbox_runtime::Sandbox;

static SERIAL: Mutex<()> = Mutex::new(());

const CODE_BASE: u64 = 0x5_0000_0000;
const DATA_BASE: u64 = 0x5_0004_0000;
const STACK_BASE: u64 = 0x5_0008_0000;
const REGION: usize = 0x2_0000;
const STACK_REGION: usize = 0x4_0000;
const MAIN_STACK_TOP: u64 = STACK_BASE + 0x2_0000;
const WORKER_OFF: u64 = 0x1000;
const OFF_COUNTER: u64 = 0x0100;
const SVC_80: u32 = 0xD400_1001;

fn movz(rd: u32, imm16: u16, shift: u32) -> u32 {
    0xD280_0000 | (((shift / 16) & 3) << 21) | ((u32::from(imm16)) << 5) | (rd & 31)
}
fn movk(rd: u32, imm16: u16, shift: u32) -> u32 {
    0xF280_0000 | (((shift / 16) & 3) << 21) | ((u32::from(imm16)) << 5) | (rd & 31)
}
fn emit_mov_imm(words: &mut Vec<u32>, reg: u32, value: u64) {
    let mut emitted = false;
    for shift in [0u32, 16, 32, 48] {
        let part = ((value >> shift) & 0xFFFF) as u16;
        if part != 0 || !emitted {
            if !emitted {
                words.push(movz(reg, part, shift));
                emitted = true;
            } else {
                words.push(movk(reg, part, shift));
            }
        }
    }
}
fn add_imm_x(rd: u32, rn: u32, imm12: u32) -> u32 {
    0x9100_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31)
}
fn ldr_x(rt: u32, rn: u32, byte_off: u32) -> u32 {
    assert_eq!(byte_off % 8, 0);
    0xF940_0000 | ((byte_off / 8) << 10) | ((rn & 31) << 5) | (rt & 31)
}
fn str_x(rt: u32, rn: u32, byte_off: u32) -> u32 {
    assert_eq!(byte_off % 8, 0);
    0xF900_0000 | ((byte_off / 8) << 10) | ((rn & 31) << 5) | (rt & 31)
}
fn subs_reg_x(rd: u32, rn: u32, rm: u32) -> u32 {
    0xEB00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)
}
fn b_cond(cond: u32, byte_offset: i32) -> u32 {
    assert_eq!(byte_offset % 4, 0);
    let imm19 = ((byte_offset >> 2) as u32) & 0x7_FFFF;
    0x5400_0000 | (imm19 << 5) | (cond & 0xF)
}
fn b(byte_offset: i32) -> u32 {
    assert_eq!(byte_offset % 4, 0);
    0x1400_0000 | (((byte_offset >> 2) as u32) & 0x03FF_FFFF)
}

struct Asm {
    words: Vec<u32>,
}
impl Asm {
    fn new() -> Self {
        Self { words: Vec::new() }
    }
    fn raw(&mut self, word: u32) {
        self.words.push(word);
    }
    fn mov_imm(&mut self, reg: u32, value: u64) {
        emit_mov_imm(&mut self.words, reg, value);
    }
    fn svc(&mut self) {
        self.words.push(SVC_80);
    }
    fn finish(self) -> Vec<u32> {
        self.words
    }
}

fn emit_sleep_ms(a: &mut Asm, ms: u64) {
    a.mov_imm(16, (-3i64) as u64);
    a.svc();
    a.mov_imm(1, ms * 24_000);
    a.mov_imm(9, 0);
    a.raw(add_imm_x(0, 0, 0));
    // add x0, x0, x1
    a.raw(0x8B01_0000);
    a.mov_imm(16, (-(MACH_WAIT_UNTIL as i64)) as u64);
    a.svc();
}

#[test]
fn workqueue_worker_return_parks_in_scheduler_instead_of_returning() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let image = hello_macho("").expect("hello fixture");
    let macho = MachO::parse(image).expect("parse fixture");
    let mut sandbox = Sandbox::from_macho(&macho).expect("create sandbox");
    sandbox
        .kernel
        .memory
        .map_fixed(CODE_BASE, REGION, &[], true)
        .expect("map code");
    sandbox
        .kernel
        .memory
        .map_fixed(DATA_BASE, REGION, &[], true)
        .expect("map data");
    sandbox
        .kernel
        .memory
        .map_fixed(STACK_BASE, STACK_REGION, &[], true)
        .expect("map stack");

    let worker_addr = CODE_BASE + WORKER_OFF;
    let mut worker = Vec::new();
    emit_mov_imm(&mut worker, 0, 1);
    emit_mov_imm(&mut worker, 1, DATA_BASE + OFF_COUNTER);
    worker.push(str_x(0, 1, 0));
    emit_mov_imm(&mut worker, 0, u64::from(WQOPS_THREAD_RETURN));
    emit_mov_imm(&mut worker, 1, 0);
    emit_mov_imm(&mut worker, 2, 0);
    emit_mov_imm(&mut worker, 3, 0);
    emit_mov_imm(&mut worker, 16, u64::from(SYS_WORKQ_KERNRETURN));
    worker.push(SVC_80);
    // Reaching here means workq_kernreturn returned to userspace instead of
    // parking the worker.
    emit_mov_imm(&mut worker, 0, 77);
    emit_mov_imm(&mut worker, 16, 1);
    worker.push(SVC_80);
    worker.push(b(0));

    let mut main = Vec::new();
    emit_mov_imm(&mut main, 9, MAIN_STACK_TOP);
    main.push(add_imm_x(31, 9, 0)); // mov sp, x9
    // bsdthread_register(legacy): threadstart=wqthread=worker, flags=0x5,
    // tsd_offset=0x100.
    emit_mov_imm(&mut main, 0, worker_addr);
    emit_mov_imm(&mut main, 1, worker_addr);
    emit_mov_imm(&mut main, 2, 0x5);
    emit_mov_imm(&mut main, 3, 0);
    emit_mov_imm(&mut main, 4, 0);
    emit_mov_imm(&mut main, 5, 0);
    emit_mov_imm(&mut main, 6, 0x100);
    emit_mov_imm(&mut main, 16, u64::from(SYS_BSDTHREAD_REGISTER));
    main.push(SVC_80);
    emit_mov_imm(&mut main, 16, u64::from(SYS_WORKQ_OPEN));
    main.push(SVC_80);
    emit_mov_imm(&mut main, 0, u64::from(WQOPS_QUEUE_REQTHREADS));
    emit_mov_imm(&mut main, 1, 0);
    emit_mov_imm(&mut main, 2, 1);
    emit_mov_imm(&mut main, 3, 0x4ff);
    emit_mov_imm(&mut main, 16, u64::from(SYS_WORKQ_KERNRETURN));
    main.push(SVC_80);
    // Wait for the worker to set the counter, then give it time to enter
    // workq_kernreturn. If it returns instead of parking, it exits with 77.
    emit_mov_imm(&mut main, 0, DATA_BASE + OFF_COUNTER);
    emit_mov_imm(&mut main, 6, 1);
    main.push(ldr_x(2, 0, 0));
    main.push(subs_reg_x(31, 2, 6));
    main.push(b_cond(0xB, -8));
    let mut a = Asm::new();
    a.words = main;
    emit_sleep_ms(&mut a, 100);
    a.mov_imm(0, 0);
    a.mov_imm(16, u64::from(SYS_EXIT));
    a.svc();
    a.raw(b(0));
    let main_words = a.finish();

    for (i, word) in main_words.iter().enumerate() {
        assert!(sandbox.kernel.memory.write_u32(CODE_BASE + i as u64 * 4, *word));
    }
    for (i, word) in worker.iter().enumerate() {
        assert!(
            sandbox
                .kernel
                .memory
                .write_u32(worker_addr + i as u64 * 4, *word)
        );
    }
    sandbox
        .kernel
        .memory
        .protect(CODE_BASE, 0x4000, u32::from(
            macsandbox_kernel::PAGE_READ | macsandbox_kernel::PAGE_EXEC,
        ))
        .expect("protect code");
    sandbox.trace = std::env::var_os("MACSANDBOX_TEST_TRACE").is_some();
    sandbox.kernel.trace = sandbox.trace;
    let code = sandbox.run(CODE_BASE).expect("run workqueue guest");
    assert_eq!(code, 0, "worker must be parked by workq_kernreturn");
    assert_eq!(
        sandbox.kernel.memory.read_u64(DATA_BASE + OFF_COUNTER),
        Some(1)
    );
}
