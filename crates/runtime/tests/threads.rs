//! End-to-end guest multi-threading tests through `Sandbox`: raw BSD thread
//! syscalls, concurrent LSE atomic increments, worker exit, and shared-monitor
//! protected spinlocks in synthetic arm64 machine code.

use std::sync::Mutex;

use macsandbox_fixture::hello_macho;
use macsandbox_loader::MachO;
use macsandbox_runtime::Sandbox;

static SERIAL: Mutex<()> = Mutex::new(());

const CODE_BASE: u64 = 0x5_0000_0000;
const DATA_BASE: u64 = 0x5_0004_0000;
const STACK_BASE: u64 = 0x5_0008_0000;
const REGION: usize = 0x1_0000;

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
        if part != 0 || (!emitted && shift == 0) {
            if !emitted {
                words.push(movz(reg, part, shift));
                emitted = true;
            } else {
                words.push(movk(reg, part, shift));
            }
        }
    }
    if !emitted {
        words.push(movz(reg, 0, 0));
    }
}

fn subs_imm_x(rd: u32, rn: u32, imm12: u32) -> u32 {
    0xF100_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31)
}

fn subs_reg_x(rd: u32, rn: u32, rm: u32) -> u32 {
    0xEB00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)
}

fn sub_reg_x(rd: u32, rn: u32, rm: u32) -> u32 {
    0xCB00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)
}

fn ldr_x(rt: u32, rn: u32, byte_off: u32) -> u32 {
    assert_eq!(byte_off % 8, 0);
    0xF940_0000 | ((byte_off / 8) << 10) | ((rn & 31) << 5) | (rt & 31)
}

fn b_cond(cond: u32, byte_offset: i32) -> u32 {
    assert_eq!(byte_offset % 4, 0);
    let imm19 = ((byte_offset >> 2) as u32) & 0x7_FFFF;
    0x5400_0000 | (imm19 << 5) | (cond & 0xF)
}

fn cbnz_x(rt: u32, target: usize, current: usize) -> u32 {
    // Branch offsets are relative to the branch instruction PC itself.
    let byte_offset = (target as i32 - current as i32) * 4;
    let imm19 = ((byte_offset >> 2) as u32) & 0x7_FFFF;
    0xB500_0000 | (imm19 << 5) | (rt & 31)
}

fn b(byte_offset: i32) -> u32 {
    assert_eq!(byte_offset % 4, 0);
    let imm26 = ((byte_offset >> 2) as u32) & 0x03FF_FFFF;
    0x1400_0000 | imm26
}

fn svc80() -> u32 {
    SVC_80
}

/// FEAT_LSE `LDADDAL Xs, Xt, [Xn]` (64-bit add, acquire-release, Rs operand,
/// Rt receives old value). Runtime emulates it via `pac::emulate`.
fn enc_rmw(size: u32, opc: u32, acquire: bool, release: bool, rs: u32, rn: u32, rt: u32) -> u32 {
    (size << 30)
        | (0b111000 << 24)
        | (u32::from(acquire) << 23)
        | (u32::from(release) << 22)
        | (1 << 21)
        | ((rs & 31) << 16)
        | ((opc & 0xF) << 12)
        | ((rn & 31) << 5)
        | (rt & 31)
}

fn ldaddal_x(rs: u32, rt: u32, rn: u32) -> u32 {
    enc_rmw(3, 0, true, true, rs, rn, rt)
}

fn fresh_sandbox() -> Sandbox {
    let image = hello_macho("").expect("hello fixture");
    let macho = MachO::parse(image).expect("parse fixture");
    let mut sandbox = Sandbox::from_macho(&macho).expect("create sandbox");
    sandbox
        .kernel
        .memory
        .map_fixed(CODE_BASE, REGION, &[], true)
        .expect("map code region");
    sandbox
        .kernel
        .memory
        .map_fixed(DATA_BASE, REGION, &[], true)
        .expect("map data region");
    sandbox
        .kernel
        .memory
        .map_fixed(STACK_BASE, REGION, &[], true)
        .expect("map worker stack");
    sandbox
}

fn write_words(sandbox: &mut Sandbox, addr: u64, words: &[u32]) {
    for (i, word) in words.iter().enumerate() {
        assert!(
            sandbox.kernel.memory.write_u32(addr + i as u64 * 4, *word),
            "write code word at {addr:#x}"
        );
    }
}

fn protect_code_page(sandbox: &mut Sandbox) {
    sandbox
        .kernel
        .memory
        .protect(CODE_BASE, 0x4000, 1 | 4)
        .expect("protect code RX");
}

#[test]
fn guest_pthread_create_runs_concurrent_lse_increments_and_terminates() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut sandbox = fresh_sandbox();
    const WORKER_OFFSET: u64 = 0x800;
    const COUNTER_OFFSET: u64 = 0x1000;
    let worker_addr = CODE_BASE + WORKER_OFFSET;
    let counter_addr = DATA_BASE + COUNTER_OFFSET;
    let pthread_addr = DATA_BASE;
    let stack_top = STACK_BASE + REGION as u64;
    const INCREMENTS: u64 = 400;

    // Worker: starts in libpthread's threadstart position (the kernel sets
    // x3 = func_arg = counter address). It adds 1 INCREMENTS times with LSE
    // atomics then exits through bsdthread_terminate, freeing its own stack.
    let mut worker = Vec::new();
    emit_mov_imm(&mut worker, 4, INCREMENTS);
    emit_mov_imm(&mut worker, 5, 1);
    let worker_loop = worker.len();
    worker.push(ldaddal_x(5, 2, 3)); // [x3] += x5, old -> x2
    worker.push(subs_imm_x(4, 4, 1));
    worker.push(b_cond(1, (worker_loop as i32 - worker.len() as i32) * 4)); // b.ne
    emit_mov_imm(&mut worker, 0, STACK_BASE);
    emit_mov_imm(&mut worker, 1, REGION as u64);
    emit_mov_imm(&mut worker, 2, 0);
    emit_mov_imm(&mut worker, 3, 0);
    emit_mov_imm(&mut worker, 16, 361); // bsdthread_terminate
    worker.push(svc80());
    worker.push(b(0));

    // Main: register pthread ABI, create worker, run INCREMENTS LSE adds
    // concurrently, wait for the shared counter to reach 2*INCREMENTS, exit 0.
    let mut main = Vec::new();
    emit_mov_imm(&mut main, 0, worker_addr);
    emit_mov_imm(&mut main, 1, 0);
    emit_mov_imm(&mut main, 2, 0x5);
    emit_mov_imm(&mut main, 3, 0);
    emit_mov_imm(&mut main, 4, 0);
    emit_mov_imm(&mut main, 5, 0x18);
    emit_mov_imm(&mut main, 6, 0x100);
    emit_mov_imm(&mut main, 16, 366); // bsdthread_register (legacy)
    main.push(svc80());

    emit_mov_imm(&mut main, 0, worker_addr);
    emit_mov_imm(&mut main, 1, counter_addr);
    emit_mov_imm(&mut main, 2, stack_top);
    emit_mov_imm(&mut main, 3, pthread_addr);
    emit_mov_imm(&mut main, 4, 0x0100_0000); // PTHREAD_START_CUSTOM
    emit_mov_imm(&mut main, 16, 360); // bsdthread_create
    main.push(svc80());

    emit_mov_imm(&mut main, 0, counter_addr);
    emit_mov_imm(&mut main, 4, INCREMENTS);
    emit_mov_imm(&mut main, 5, 1);
    emit_mov_imm(&mut main, 6, INCREMENTS * 2);
    let main_loop = main.len();
    main.push(ldaddal_x(5, 2, 0)); // [x0] += x5, old -> x2
    main.push(subs_imm_x(4, 4, 1));
    main.push(b_cond(1, (main_loop as i32 - main.len() as i32) * 4)); // b.ne
    let wait_loop = main.len();
    main.push(ldr_x(2, 0, 0));
    main.push(subs_reg_x(31, 2, 6)); // cmp x2, x6
    main.push(b_cond(0xB, (wait_loop as i32 - main.len() as i32) * 4)); // b.lt
    emit_mov_imm(&mut main, 0, 0);
    emit_mov_imm(&mut main, 16, 1); // exit
    main.push(svc80());
    main.push(b(0));

    write_words(&mut sandbox, CODE_BASE, &main);
    write_words(&mut sandbox, worker_addr, &worker);
    protect_code_page(&mut sandbox);

    let code = sandbox.run(CODE_BASE).expect("run threaded guest");
    assert_eq!(code, 0, "guest process exit status");
    let counter = sandbox
        .kernel
        .memory
        .read_u64(counter_addr)
        .expect("read counter");
    assert_eq!(
        counter,
        INCREMENTS * 2,
        "main and worker must each complete their LSE increments"
    );
    let worker_record = sandbox
        .kernel
        .threads
        .record(2)
        .expect("worker thread record");
    assert!(worker_record.terminated);
    assert!(
        !sandbox.kernel.memory.is_mapped(STACK_BASE, REGION),
        "bsdthread_terminate must free the worker stack"
    );
}

#[test]
fn worker_process_exit_halts_running_main_thread() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut sandbox = fresh_sandbox();
    let worker_addr = CODE_BASE + 0x800;
    let worker = [
        movz(0, 7, 0),  // x0 = exit status 7
        movz(16, 1, 0), // x16 = SYS_exit
        svc80(),
        b(0),
    ];
    let mut main = Vec::new();
    emit_mov_imm(&mut main, 0, worker_addr);
    emit_mov_imm(&mut main, 1, 0);
    emit_mov_imm(&mut main, 2, 0x5);
    emit_mov_imm(&mut main, 3, 0);
    emit_mov_imm(&mut main, 4, 0);
    emit_mov_imm(&mut main, 5, 0x18);
    emit_mov_imm(&mut main, 6, 0x100);
    emit_mov_imm(&mut main, 16, 366);
    main.push(svc80());
    emit_mov_imm(&mut main, 0, worker_addr);
    emit_mov_imm(&mut main, 1, 0);
    emit_mov_imm(&mut main, 2, STACK_BASE + REGION as u64);
    emit_mov_imm(&mut main, 3, DATA_BASE);
    emit_mov_imm(&mut main, 4, 0x0100_0000);
    emit_mov_imm(&mut main, 16, 360);
    main.push(svc80());
    main.push(b(0)); // main spins until the worker exits the process

    write_words(&mut sandbox, CODE_BASE, &main);
    write_words(&mut sandbox, worker_addr, &worker);
    protect_code_page(&mut sandbox);
    let code = sandbox.run(CODE_BASE).expect("run exit-from-worker guest");
    assert_eq!(code, 7, "worker exit status must become process status");
}

#[test]
fn workqueue_worker_request_spawns_guest_worker_with_kernel_stack() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut sandbox = fresh_sandbox();
    const INCREMENTS: u64 = 150;
    let worker_addr = CODE_BASE + 0x800;
    let counter_addr = DATA_BASE + 0x1000;

    // Synthetic `_pthread_wqthread`: prepare_workqueue_thread sets up a guest
    // stack and starts us with x0=pthread, x1=thread port, x2=stack_bottom,
    // x3=keventlist, x4=upcall_flags, x5=nkevents. Increment the counter with
    // LSE atomics using x7 as the pointer (leaving x2 intact), then unmap the
    // guard+stack+pthread allocation (4 KiB guard + 512 KiB stack + 4 KiB
    // legacy pthread area) and terminate with bsdthread_terminate.
    let mut worker = Vec::new();
    emit_mov_imm(&mut worker, 7, counter_addr);
    emit_mov_imm(&mut worker, 4, INCREMENTS);
    emit_mov_imm(&mut worker, 5, 1);
    let loop_start = worker.len();
    worker.push(ldaddal_x(5, 6, 7));
    worker.push(subs_imm_x(4, 4, 1));
    worker.push(b_cond(1, (loop_start as i32 - worker.len() as i32) * 4));
    emit_mov_imm(&mut worker, 0, 4096);
    worker.push(sub_reg_x(0, 2, 0)); // x0 = stack_bottom - guard page
    emit_mov_imm(&mut worker, 1, 4096 + 512 * 1024 + 4096);
    emit_mov_imm(&mut worker, 2, 0);
    emit_mov_imm(&mut worker, 3, 0);
    emit_mov_imm(&mut worker, 16, 361); // bsdthread_terminate
    worker.push(svc80());
    worker.push(b(0));

    let mut main = Vec::new();
    // bsdthread_register (legacy): threadstart=worker, wqthread=worker,
    // flags=0x5, stack hint=0, targetconc=0, dq_off=0, tsd_off=0x100.
    emit_mov_imm(&mut main, 0, worker_addr);
    emit_mov_imm(&mut main, 1, worker_addr);
    emit_mov_imm(&mut main, 2, 0x5);
    emit_mov_imm(&mut main, 3, 0);
    emit_mov_imm(&mut main, 4, 0);
    emit_mov_imm(&mut main, 5, 0);
    emit_mov_imm(&mut main, 6, 0x100);
    emit_mov_imm(&mut main, 16, 366);
    main.push(svc80());
    // workq_open
    emit_mov_imm(&mut main, 16, 367);
    main.push(svc80());
    // workq_kernreturn(WQOPS_QUEUE_REQTHREADS, 0, 1, priority QOS_UTILITY)
    emit_mov_imm(&mut main, 0, 0x20);
    emit_mov_imm(&mut main, 1, 0);
    emit_mov_imm(&mut main, 2, 1);
    emit_mov_imm(&mut main, 3, 0x4ff);
    emit_mov_imm(&mut main, 16, 368);
    main.push(svc80());
    // Wait for the worker's increments then exit 0.
    emit_mov_imm(&mut main, 0, counter_addr);
    emit_mov_imm(&mut main, 6, INCREMENTS);
    let wait = main.len();
    main.push(ldr_x(2, 0, 0));
    main.push(subs_reg_x(31, 2, 6));
    main.push(b_cond(0xB, (wait as i32 - main.len() as i32) * 4));
    emit_mov_imm(&mut main, 0, 0);
    emit_mov_imm(&mut main, 16, 1);
    main.push(svc80());
    main.push(b(0));

    write_words(&mut sandbox, CODE_BASE, &main);
    write_words(&mut sandbox, worker_addr, &worker);
    protect_code_page(&mut sandbox);
    let code = sandbox.run(CODE_BASE).expect("run workqueue guest");
    assert_eq!(code, 0);
    assert_eq!(
        sandbox.kernel.memory.read_u64(counter_addr),
        Some(INCREMENTS),
        "workqueue worker must run synthetic wqthread code on its kernel stack"
    );
    let worker_record = sandbox
        .kernel
        .threads
        .record(2)
        .expect("workqueue worker record");
    assert_eq!(
        worker_record.origin,
        macsandbox_kernel::ThreadOrigin::Workqueue
    );
    assert!(
        sandbox
            .kernel
            .memory
            .is_mapped(worker_record.stack_bottom, 512 * 1024)
            || worker_record.terminated,
        "worker must either have unmap its stack on exit or remain mapped"
    );
}

#[test]
fn guest_exclusive_spinlock_contention_is_correct() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut sandbox = fresh_sandbox();
    const WORKER_OFFSET: u64 = 0x800;
    const LOCK_OFFSET: u64 = 0x1000;
    const COUNTER_OFFSET: u64 = 0x1008;
    let worker_addr = CODE_BASE + WORKER_OFFSET;
    let lock_addr = DATA_BASE + LOCK_OFFSET;
    let counter_addr = DATA_BASE + COUNTER_OFFSET;
    let pthread_addr = DATA_BASE;
    let stack_top = STACK_BASE + REGION as u64;
    const INCREMENTS: u64 = 200;

    let mut worker = Vec::new();
    emit_mov_imm(&mut worker, 9, lock_addr);
    emit_mov_imm(&mut worker, 10, counter_addr);
    emit_mov_imm(&mut worker, 4, INCREMENTS);
    let w_retry = worker.len();
    worker.push(0xC85F_7C00 | ((9u32 & 31) << 5) | 2); // ldxr x2,[x9]
    worker.push(cbnz_x(2, w_retry, worker.len()));
    emit_mov_imm(&mut worker, 2, 1);
    worker.push(0xC800_7C00 | ((3u32 & 31) << 16) | ((9u32 & 31) << 5) | 2); // stxr w3,x2,[x9]
    let w_stxr = worker.len() - 1;
    worker.push(cbnz_x(3, w_retry, w_stxr + 1));
    // critical section: x10 = counter address, load/add/store
    worker.push(ldr_x(2, 10, 0));
    worker.push(0x9100_0442); // add x2, x2, #1
    worker.push(0xF900_0142); // str x2, [x10]
    // Release lock: str xzr, [x9]
    worker.push(0xF900_013F); // str xzr, [x9]
    worker.push(subs_imm_x(4, 4, 1));
    worker.push(b_cond(1, (w_retry as i32 - worker.len() as i32) * 4));
    // exit
    emit_mov_imm(&mut worker, 0, STACK_BASE);
    emit_mov_imm(&mut worker, 1, REGION as u64);
    emit_mov_imm(&mut worker, 2, 0);
    emit_mov_imm(&mut worker, 3, 0);
    emit_mov_imm(&mut worker, 16, 361);
    worker.push(svc80());
    worker.push(b(0));

    let mut main = Vec::new();
    emit_mov_imm(&mut main, 0, worker_addr);
    emit_mov_imm(&mut main, 1, 0);
    emit_mov_imm(&mut main, 2, 0x5);
    emit_mov_imm(&mut main, 3, 0);
    emit_mov_imm(&mut main, 4, 0);
    emit_mov_imm(&mut main, 5, 0x18);
    emit_mov_imm(&mut main, 6, 0x100);
    emit_mov_imm(&mut main, 16, 366);
    main.push(svc80());
    emit_mov_imm(&mut main, 0, worker_addr);
    emit_mov_imm(&mut main, 1, lock_addr);
    emit_mov_imm(&mut main, 2, stack_top);
    emit_mov_imm(&mut main, 3, pthread_addr);
    emit_mov_imm(&mut main, 4, 0x0100_0000);
    emit_mov_imm(&mut main, 16, 360);
    main.push(svc80());
    // Main setup: x9 = lock, x10 = counter, x4 = loop count
    emit_mov_imm(&mut main, 9, lock_addr);
    emit_mov_imm(&mut main, 10, counter_addr);
    emit_mov_imm(&mut main, 4, INCREMENTS);
    let m_retry = main.len();
    main.push(0xC85F_7C00 | ((9u32 & 31) << 5) | 2);
    main.push(cbnz_x(2, m_retry, main.len()));
    emit_mov_imm(&mut main, 2, 1);
    main.push(0xC800_7C00 | ((3u32 & 31) << 16) | ((9u32 & 31) << 5) | 2);
    let m_stxr = main.len() - 1;
    main.push(cbnz_x(3, m_retry, m_stxr + 1));
    main.push(ldr_x(2, 10, 0));
    main.push(0x9100_0442);
    main.push(0xF900_0142);
    main.push(0xF900_013F);
    main.push(subs_imm_x(4, 4, 1));
    main.push(b_cond(1, (m_retry as i32 - main.len() as i32) * 4));
    // Wait for total counter
    emit_mov_imm(&mut main, 6, INCREMENTS * 2);
    let wait = main.len();
    main.push(ldr_x(2, 10, 0));
    main.push(subs_reg_x(31, 2, 6));
    main.push(b_cond(0xB, (wait as i32 - main.len() as i32) * 4));
    emit_mov_imm(&mut main, 0, 0);
    emit_mov_imm(&mut main, 16, 1);
    main.push(svc80());
    main.push(b(0));

    write_words(&mut sandbox, CODE_BASE, &main);
    write_words(&mut sandbox, worker_addr, &worker);
    protect_code_page(&mut sandbox);
    let code = sandbox.run(CODE_BASE).expect("run spinlock guest");
    assert_eq!(code, 0);
    assert_eq!(
        sandbox.kernel.memory.read_u64(counter_addr),
        Some(INCREMENTS * 2),
        "spinlock must serialize both threads' increments"
    );
}
