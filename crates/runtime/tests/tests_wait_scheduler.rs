//! End-to-end scheduler tests for real blocking waits in synthetic arm64
//! guest threads: kevent timers, Mach semaphores, Mach messages, sigwait /
//! sigsuspend, plus a CPU-time check that a timed wait sleeps instead of
//! spinning.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use macsandbox_fixture::hello_macho;
use macsandbox_kernel::abi::{
    EVFILT_TIMER, EV_ADD, EV_ENABLE, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TRAP, MACH_MSG2_TRAP,
    MACH_PORT_CONSTRUCT, MACH_RCV_MSG, MACH_RCV_TIMED_OUT, MACH_RCV_TIMEOUT,
    MACH_SEMAPHORE_SIGNAL, MACH_SEND_MSG, MACH_WAIT_UNTIL, MACH64_SEND_KOBJECT_CALL,
    MPO_INSERT_SEND_RIGHT, NOTE_NSECONDS, SIG_BLOCK, SYS_BSDTHREAD_CREATE,
    SYS_BSDTHREAD_REGISTER, SYS_BSDTHREAD_TERMINATE, SYS_EXIT, SYS_KEVENT_QOS, SYS_KILL,
    SYS_KQUEUE, SYS_PTHREAD_SIGMASK, SYS_SIGACTION, SYS_SEMWAIT_SIGNAL,
};
use macsandbox_kernel::signals::{SYS_SIGSUSPEND, SYS_SIGWAIT};
use macsandbox_kernel::{PAGE_EXEC, PAGE_READ, TASK_SELF_PORT};
use macsandbox_loader::MachO;
use macsandbox_runtime::Sandbox;

fn kevent_qos_timer(ident: u64, data_ns: i64) -> [u8; 72] {
    let mut out = [0u8; 72];
    out[0..8].copy_from_slice(&ident.to_le_bytes());
    out[8..10].copy_from_slice(&EVFILT_TIMER.to_le_bytes());
    out[10..12].copy_from_slice(&(EV_ADD | EV_ENABLE).to_le_bytes());
    out[24..28].copy_from_slice(&NOTE_NSECONDS.to_le_bytes());
    out[32..40].copy_from_slice(&data_ns.to_le_bytes());
    out
}

static SERIAL: Mutex<()> = Mutex::new(());

const CODE_BASE: u64 = 0x5_0000_0000;
const DATA_BASE: u64 = 0x5_0004_0000;
const STACK_BASE: u64 = 0x5_0008_0000;
const STACK_REGION: usize = 0x4_0000;
const REGION: usize = 0x2_0000;
const MAIN_STACK_TOP: u64 = STACK_BASE + 0x2_0000;
const WORKER_STACK_TOP: u64 = STACK_BASE + STACK_REGION as u64;

const WORKER_OFF: u64 = 0x1000;
const HANDLER_OFF: u64 = 0x1800;

const OFF_PTHREAD: u64 = 0x0000;
const OFF_COUNTER: u64 = 0x0100;
const OFF_SEMA_BUF: u64 = 0x0200;
const OFF_MSG: u64 = 0x0400;
const OFF_RCV: u64 = 0x0500;
const OFF_SIGACTION: u64 = 0x0600;
const OFF_SIGSET: u64 = 0x0640;
const OFF_SIGCELL: u64 = 0x0650;
const OFF_KEV_CHANGE: u64 = 0x0700;
const OFF_KEV_EVENT: u64 = 0x0780;
const OFF_POST_COUNTER: u64 = 0x0800;
const OFF_FLAG: u64 = 0x0808;

const SVC_80: u32 = 0xD400_1001;
const PTHREAD_START_CUSTOM: u64 = 0x0100_0000;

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

fn add_reg_x(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8B00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)
}

fn add_imm_x(rd: u32, rn: u32, imm12: u32) -> u32 {
    0x9100_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31)
}

fn ldr_x(rt: u32, rn: u32, byte_off: u32) -> u32 {
    assert_eq!(byte_off % 8, 0);
    0xF940_0000 | ((byte_off / 8) << 10) | ((rn & 31) << 5) | (rt & 31)
}

fn ldr_w(rt: u32, rn: u32, byte_off: u32) -> u32 {
    assert_eq!(byte_off % 4, 0);
    0xB940_0000 | ((byte_off / 4) << 10) | ((rn & 31) << 5) | (rt & 31)
}

fn str_x(rt: u32, rn: u32, byte_off: u32) -> u32 {
    assert_eq!(byte_off % 8, 0);
    0xF900_0000 | ((byte_off / 8) << 10) | ((rn & 31) << 5) | (rt & 31)
}

fn str_w(rt: u32, rn: u32, byte_off: u32) -> u32 {
    assert_eq!(byte_off % 4, 0);
    0xB900_0000 | ((byte_off / 4) << 10) | ((rn & 31) << 5) | (rt & 31)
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
    labels: HashMap<&'static str, usize>,
    fixups: Vec<(usize, &'static str, u32)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            words: Vec::new(),
            labels: HashMap::new(),
            fixups: Vec::new(),
        }
    }

    fn raw(&mut self, word: u32) {
        self.words.push(word);
    }

    fn mov_imm(&mut self, reg: u32, value: u64) {
        emit_mov_imm(&mut self.words, reg, value);
    }

    fn mov_reg(&mut self, rd: u32, rm: u32) {
        self.words.push(add_imm_x(rd, rm, 0));
    }

    fn svc(&mut self) {
        self.words.push(SVC_80);
    }

    fn label(&mut self, name: &'static str) {
        self.labels.insert(name, self.words.len());
    }

    fn b_cond_label(&mut self, cond: u32, label: &'static str) {
        let at = self.words.len();
        self.words.push(0);
        self.fixups.push((at, label, cond));
    }

    fn call(&mut self, number: u64, args: &[(u32, u64)]) {
        for &(reg, value) in args {
            self.mov_imm(reg, value);
        }
        self.mov_imm(16, number);
        self.svc();
    }

    fn check_eq(&mut self, reg: u32, expected: u64) {
        self.mov_imm(9, expected);
        self.raw(subs_reg_x(31, reg, 9));
        self.b_cond_label(1, "fail");
    }

    fn exit(&mut self, code: u64) {
        self.mov_imm(0, code);
        self.mov_imm(16, SYS_EXIT as u64);
        self.svc();
        self.raw(b(0));
    }

    fn fail_tail(&mut self) {
        self.label("fail");
        self.exit(1);
    }

    fn finish(mut self) -> Vec<u32> {
        for (at, label, cond) in self.fixups {
            let target = self.labels.get(label).copied().expect("label defined");
            let offset = (target as i32 - at as i32) * 4;
            self.words[at] = b_cond(cond, offset);
        }
        self.words
    }
}

fn emit_main_stack(a: &mut Asm) {
    a.mov_imm(9, MAIN_STACK_TOP);
    a.raw(add_imm_x(31, 9, 0)); // mov sp, x9
}

fn emit_register_pthread(a: &mut Asm, worker_addr: u64) {
    a.mov_imm(0, worker_addr);
    a.mov_imm(1, 0);
    a.mov_imm(2, 0x5);
    a.mov_imm(3, 0);
    a.mov_imm(4, 0);
    a.mov_imm(5, 0x18);
    a.mov_imm(6, 0x100);
    a.mov_imm(16, SYS_BSDTHREAD_REGISTER as u64);
    a.svc();
}

fn emit_create_worker(a: &mut Asm, worker_addr: u64, arg_reg: Option<u32>, arg_imm: u64) {
    a.mov_imm(0, worker_addr);
    match arg_reg {
        Some(reg) => a.mov_reg(1, reg),
        None => a.mov_imm(1, arg_imm),
    }
    a.mov_imm(2, WORKER_STACK_TOP);
    a.mov_imm(3, DATA_BASE + OFF_PTHREAD);
    a.mov_imm(4, PTHREAD_START_CUSTOM);
    a.mov_imm(16, SYS_BSDTHREAD_CREATE as u64);
    a.svc();
}

fn emit_worker_terminate(a: &mut Asm) {
    a.mov_imm(0, 0);
    a.mov_imm(1, 0);
    a.mov_imm(2, 0);
    a.mov_imm(3, 0);
    a.mov_imm(16, SYS_BSDTHREAD_TERMINATE as u64);
    a.svc();
    a.raw(b(0));
}

fn emit_sleep_ms(a: &mut Asm, ms: u64) {
    // mach_absolute_time probe (-3) returns 24 MHz ticks.
    a.mov_imm(16, (-3i64) as u64);
    a.svc();
    a.mov_imm(1, ms * 24_000);
    a.raw(add_reg_x(0, 0, 1));
    a.mov_imm(16, (-(MACH_WAIT_UNTIL as i64)) as u64);
    a.svc();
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
        .map_fixed(STACK_BASE, STACK_REGION, &[], true)
        .expect("map stack region");
    if std::env::var_os("MACSANDBOX_TEST_TRACE").is_some() {
        sandbox.trace = true;
        sandbox.kernel.trace = true;
    }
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

fn write_bytes(sandbox: &mut Sandbox, addr: u64, bytes: &[u8]) {
    assert!(sandbox.kernel.memory.write_bytes(addr, bytes));
}

fn protect_code(sandbox: &mut Sandbox) {
    sandbox
        .kernel
        .memory
        .protect(CODE_BASE, 0x4000, u32::from(PAGE_READ | PAGE_EXEC))
        .expect("protect code RX");
}

fn run_guest(sandbox: &mut Sandbox, main: Vec<u32>, worker: Option<Vec<u32>>) -> i32 {
    write_words(sandbox, CODE_BASE, &main);
    if let Some(worker) = worker {
        write_words(sandbox, CODE_BASE + WORKER_OFF, &worker);
    }
    protect_code(sandbox);
    sandbox.run(CODE_BASE).expect("run guest")
}

#[cfg(windows)]
fn process_cpu_time() -> Option<Duration> {
    use std::ffi::c_void;
    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn GetProcessTimes(
            process: *mut c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
    }
    let mut creation = FileTime::default();
    let mut exit = FileTime::default();
    let mut kernel = FileTime::default();
    let mut user = FileTime::default();
    // SAFETY: all out-pointers are valid local structs.
    let ok = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        return None;
    }
    let ticks = |ft: &FileTime| (u64::from(ft.high) << 32) | u64::from(ft.low);
    Some(Duration::from_nanos(
        (ticks(&kernel) + ticks(&user)).saturating_mul(100),
    ))
}

#[cfg(not(windows))]
fn process_cpu_time() -> Option<Duration> {
    None
}

#[test]
fn kevent_timer_wait_sleeps_without_busy_spin() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut sandbox = fresh_sandbox();
    write_bytes(
        &mut sandbox,
        DATA_BASE + OFF_KEV_CHANGE,
        &kevent_qos_timer(1, 250_000_000),
    );

    let mut a = Asm::new();
    emit_main_stack(&mut a);
    a.call(SYS_KQUEUE as u64, &[]);
    a.mov_reg(19, 0);
    a.mov_reg(0, 19);
    a.mov_imm(1, DATA_BASE + OFF_KEV_CHANGE);
    a.mov_imm(2, 1);
    a.mov_imm(3, DATA_BASE + OFF_KEV_EVENT);
    a.mov_imm(4, 1);
    a.mov_imm(5, 0);
    a.mov_imm(6, 0);
    a.mov_imm(7, 0);
    a.mov_imm(16, SYS_KEVENT_QOS as u64);
    a.svc();
    a.check_eq(0, 1);
    a.exit(0);
    a.fail_tail();

    let cpu_before = process_cpu_time();
    let start = Instant::now();
    let code = run_guest(&mut sandbox, a.finish(), None);
    let wall = start.elapsed();
    let cpu_after = process_cpu_time();
    assert_eq!(code, 0, "kevent timer guest exit code");
    assert!(
        wall >= Duration::from_millis(200),
        "kevent timer returned too early: {wall:?}"
    );
    if let (Some(before), Some(after)) = (cpu_before, cpu_after) {
        let cpu = after.saturating_sub(before);
        assert!(
            cpu < wall / 2,
            "timed wait burned {cpu:?} CPU over {wall:?} wall (busy polling?)"
        );
    }
}

#[test]
fn guest_semaphore_timedwait_blocks_while_worker_runs() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut sandbox = fresh_sandbox();
    let worker_addr = CODE_BASE + WORKER_OFF;

    let mut a = Asm::new();
    emit_main_stack(&mut a);
    emit_register_pthread(&mut a, worker_addr);
    // semaphore_create(value=0) kobject MIG call; reply port name is at +28.
    let sema_buf = DATA_BASE + OFF_SEMA_BUF;
    a.mov_imm(0, sema_buf);
    a.mov_imm(1, MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL);
    a.mov_imm(2, (40u64 << 32) | u64::from(MACH_MSG_TYPE_COPY_SEND));
    a.mov_imm(3, TASK_SELF_PORT as u64);
    a.mov_imm(4, 3418u64 << 32);
    a.mov_imm(5, 0);
    a.mov_imm(6, 40);
    a.mov_imm(7, 0);
    a.mov_imm(16, (-(MACH_MSG2_TRAP as i64)) as u64);
    a.svc();
    a.mov_imm(9, sema_buf);
    a.raw(ldr_w(20, 9, 28));
    emit_create_worker(&mut a, worker_addr, Some(20), 0);
    // __semwait_signal(sema, mutex=0, timeout=1, relative=1, sec=0,
    // nsec=500ms), the libdispatch-style BSD wait wrapper.
    a.mov_reg(0, 20);
    a.mov_imm(1, 0);
    a.mov_imm(2, 1);
    a.mov_imm(3, 1);
    a.mov_imm(4, 0);
    a.mov_imm(5, 500_000_000);
    a.mov_imm(16, SYS_SEMWAIT_SIGNAL as u64);
    a.svc();
    a.check_eq(0, 0);
    a.mov_imm(9, DATA_BASE + OFF_COUNTER);
    a.raw(ldr_x(1, 9, 0));
    a.check_eq(1, 500);
    a.exit(0);
    a.fail_tail();

    let mut w = Asm::new();
    w.mov_reg(19, 3); // semaphore port argument
    emit_sleep_ms(&mut w, 20);
    w.mov_imm(6, DATA_BASE + OFF_COUNTER);
    w.mov_imm(4, 500);
    w.mov_imm(5, 1);
    w.label("loop");
    w.raw(ldr_x(7, 6, 0));
    w.raw(add_reg_x(7, 7, 5));
    w.raw(str_x(7, 6, 0));
    w.raw(subs_imm_x(4, 4, 1));
    w.b_cond_label(1, "loop");
    w.mov_reg(0, 19);
    w.mov_imm(16, (-(MACH_SEMAPHORE_SIGNAL as i64)) as u64);
    w.svc();
    emit_worker_terminate(&mut w);

    let code = run_guest(&mut sandbox, a.finish(), Some(w.finish()));
    assert_eq!(code, 0, "semaphore guest exit code");
    let counter = sandbox
        .kernel
        .memory
        .read_u64(DATA_BASE + OFF_COUNTER)
        .expect("counter");
    assert_eq!(counter, 500, "worker ran while main was blocked");
}

#[test]
fn guest_mach_msg_receive_wakes_from_other_thread_and_times_out() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut sandbox = fresh_sandbox();
    let worker_addr = CODE_BASE + WORKER_OFF;

    // Pre-initialize a 32-byte message header; the worker fills in the port.
    let mut header = [0u8; 32];
    header[0..4].copy_from_slice(&MACH_MSG_TYPE_COPY_SEND.to_le_bytes());
    header[4..8].copy_from_slice(&32u32.to_le_bytes());
    header[20..24].copy_from_slice(&1234i32.to_le_bytes());
    write_bytes(&mut sandbox, DATA_BASE + OFF_MSG, &header);

    let mut a = Asm::new();
    emit_main_stack(&mut a);
    emit_register_pthread(&mut a, worker_addr);
    // Construct a receive+send port with MPO_INSERT_SEND_RIGHT: options
    // {flags=0x10, mpl_qlimit=0} at +0x200, port name written to +0x210.
    let opts = DATA_BASE + OFF_SEMA_BUF;
    let port_out = DATA_BASE + OFF_SEMA_BUF + 0x10;
    let mut raw_opts = [0u8; 8];
    raw_opts[0..4].copy_from_slice(&MPO_INSERT_SEND_RIGHT.to_le_bytes());
    write_bytes(&mut sandbox, opts, &raw_opts);
    a.mov_imm(0, TASK_SELF_PORT as u64);
    a.mov_imm(1, opts);
    a.mov_imm(2, 0);
    a.mov_imm(3, port_out);
    a.mov_imm(16, (-(MACH_PORT_CONSTRUCT as i64)) as u64);
    a.svc();
    a.check_eq(0, 0);
    a.mov_imm(9, port_out);
    a.raw(ldr_w(20, 9, 0));
    emit_create_worker(&mut a, worker_addr, Some(20), 0);
    // mach_msg receive with 1000 ms timeout.
    a.mov_imm(0, DATA_BASE + OFF_RCV);
    a.mov_imm(1, MACH_RCV_MSG | MACH_RCV_TIMEOUT);
    a.mov_imm(2, 0);
    a.mov_imm(3, 64);
    a.mov_reg(4, 20);
    a.mov_imm(5, 1000);
    a.mov_imm(6, 0);
    a.mov_imm(16, (-(MACH_MSG_TRAP as i64)) as u64);
    a.svc();
    a.check_eq(0, 0); // MACH_MSG_SUCCESS
    a.mov_imm(9, DATA_BASE + OFF_RCV);
    a.raw(ldr_w(1, 9, 20));
    a.check_eq(1, 1234);
    // A second receive on the empty port times out after 20 ms.
    a.mov_imm(0, DATA_BASE + OFF_RCV);
    a.mov_imm(1, MACH_RCV_MSG | MACH_RCV_TIMEOUT);
    a.mov_imm(2, 0);
    a.mov_imm(3, 64);
    a.mov_reg(4, 20);
    a.mov_imm(5, 20);
    a.mov_imm(6, 0);
    a.mov_imm(16, (-(MACH_MSG_TRAP as i64)) as u64);
    a.svc();
    a.check_eq(0, MACH_RCV_TIMED_OUT);
    a.exit(0);
    a.fail_tail();

    let mut w = Asm::new();
    w.mov_reg(19, 3); // receive port from func_arg
    emit_sleep_ms(&mut w, 10);
    w.mov_imm(9, DATA_BASE + OFF_MSG);
    w.raw(str_w(19, 9, 8)); // msgh_remote_port
    w.mov_imm(0, DATA_BASE + OFF_MSG);
    w.mov_imm(1, MACH_SEND_MSG);
    w.mov_imm(2, 32);
    w.mov_imm(3, 0);
    w.mov_imm(4, 0);
    w.mov_imm(5, 0);
    w.mov_imm(6, 0);
    w.mov_imm(16, (-(MACH_MSG_TRAP as i64)) as u64);
    w.svc();
    emit_worker_terminate(&mut w);

    let code = run_guest(&mut sandbox, a.finish(), Some(w.finish()));
    assert_eq!(code, 0, "mach_msg guest exit code");
}

#[test]
fn guest_sigwait_blocks_until_worker_signals() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut sandbox = fresh_sandbox();
    let worker_addr = CODE_BASE + WORKER_OFF;
    write_bytes(
        &mut sandbox,
        DATA_BASE + OFF_SIGSET,
        &(1u32 << (30 - 1)).to_le_bytes(),
    );

    let mut a = Asm::new();
    emit_main_stack(&mut a);
    emit_register_pthread(&mut a, worker_addr);
    // Block SIGUSR1 before creating the worker.
    a.call(
        SYS_PTHREAD_SIGMASK as u64,
        &[
            (0, SIG_BLOCK),
            (1, DATA_BASE + OFF_SIGSET),
            (2, 0),
        ],
    );
    a.check_eq(0, 0);
    emit_create_worker(&mut a, worker_addr, None, 0);
    // __sigwait(set, sig_cell) blocks until the signal arrives.
    a.mov_imm(0, DATA_BASE + OFF_SIGSET);
    a.mov_imm(1, DATA_BASE + OFF_SIGCELL);
    a.mov_imm(16, SYS_SIGWAIT as u64);
    a.svc();
    a.check_eq(0, 0);
    a.mov_imm(9, DATA_BASE + OFF_SIGCELL);
    a.raw(ldr_w(1, 9, 0));
    a.check_eq(1, 30);
    a.exit(0);
    a.fail_tail();

    let mut w = Asm::new();
    // Keep SIGUSR1 blocked on the worker too so the process-directed signal
    // stays pending for the main thread's __sigwait.
    w.call(
        SYS_PTHREAD_SIGMASK as u64,
        &[(0, SIG_BLOCK), (1, DATA_BASE + OFF_SIGSET), (2, 0)],
    );
    emit_sleep_ms(&mut w, 10);
    w.mov_imm(0, 0); // own process group
    w.mov_imm(1, 30); // SIGUSR1
    w.mov_imm(2, 0);
    w.mov_imm(16, SYS_KILL as u64);
    w.svc();
    emit_worker_terminate(&mut w);

    let code = run_guest(&mut sandbox, a.finish(), Some(w.finish()));
    assert_eq!(code, 0, "sigwait guest exit code");
    assert_eq!(
        sandbox.kernel.memory.read_u32(DATA_BASE + OFF_SIGCELL),
        Some(30)
    );
}

#[test]
fn guest_sigsuspend_wakes_and_delivers_signal_handler() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut sandbox = fresh_sandbox();
    let worker_addr = CODE_BASE + WORKER_OFF;
    let handler_addr = CODE_BASE + HANDLER_OFF;
    let magic: u64 = 0x55aa_1234_dead_beef;

    let mut action = [0u8; 24];
    action[0..8].copy_from_slice(&handler_addr.to_le_bytes());
    action[8..16].copy_from_slice(&0u64.to_le_bytes());
    action[16..20].copy_from_slice(&0u32.to_le_bytes());
    action[20..24].copy_from_slice(&0u32.to_le_bytes());
    write_bytes(&mut sandbox, DATA_BASE + OFF_SIGACTION, &action);
    write_bytes(
        &mut sandbox,
        DATA_BASE + OFF_SIGSET,
        &(1u32 << (30 - 1)).to_le_bytes(),
    );

    let mut a = Asm::new();
    emit_main_stack(&mut a);
    emit_register_pthread(&mut a, worker_addr);
    // sigaction(SIGUSR1, &action, NULL)
    a.call(
        SYS_SIGACTION as u64,
        &[
            (0, 30),
            (1, DATA_BASE + OFF_SIGACTION),
            (2, 0),
        ],
    );
    a.check_eq(0, 0);
    emit_create_worker(&mut a, worker_addr, None, 0);
    // sigsuspend(empty mask) blocks; the handler runs instead of the
    // post-syscall increment when the signal arrives.
    a.call(SYS_SIGSUSPEND as u64, &[(0, 0)]);
    // If sigsuspend returned without a pending signal, record that and exit.
    a.mov_imm(9, DATA_BASE + OFF_POST_COUNTER);
    a.raw(ldr_x(1, 9, 0));
    a.mov_imm(2, 1);
    a.raw(add_reg_x(1, 1, 2));
    a.raw(str_x(1, 9, 0));
    a.exit(55);
    a.fail_tail();

    let mut w = Asm::new();
    // Block SIGUSR1 in the worker so the process-directed signal stays
    // pending for the main thread's sigsuspend/handler delivery.
    w.call(
        SYS_PTHREAD_SIGMASK as u64,
        &[(0, SIG_BLOCK), (1, DATA_BASE + OFF_SIGSET), (2, 0)],
    );
    emit_sleep_ms(&mut w, 10);
    w.mov_imm(0, 0);
    w.mov_imm(1, 30);
    w.mov_imm(2, 0);
    w.mov_imm(16, SYS_KILL as u64);
    w.svc();
    emit_worker_terminate(&mut w);

    let main = a.finish();
    let worker = w.finish();
    write_words(&mut sandbox, CODE_BASE, &main);
    write_words(&mut sandbox, CODE_BASE + WORKER_OFF, &worker);

    let mut h = Asm::new();
    h.mov_imm(9, DATA_BASE + OFF_FLAG);
    h.mov_imm(10, magic);
    h.raw(str_x(10, 9, 0));
    h.exit(0);
    write_words(&mut sandbox, handler_addr, &h.finish());
    protect_code(&mut sandbox);

    let code = sandbox.run(CODE_BASE).expect("run sigsuspend guest");
    assert_eq!(code, 0, "handler should exit the process cleanly");
    assert_eq!(
        sandbox.kernel.memory.read_u64(DATA_BASE + OFF_FLAG),
        Some(magic),
        "signal handler ran"
    );
    assert_eq!(
        sandbox.kernel.memory.read_u64(DATA_BASE + OFF_POST_COUNTER),
        Some(0),
        "signal frame must be delivered before the instruction after sigsuspend"
    );
}
