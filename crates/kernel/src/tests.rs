//! Unit tests for the M2 syscall surface: ABI conventions, time, identity,
//! entropy, signals, resource limits, sysctl/proc_info/csops, VM traps, port
//! bookkeeping, crash exits, and unimplemented-call observability.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::limits::{RLIMIT_NLIMITS, RLIMIT_NOFILE, RLIMIT_STACK};
use crate::ports::{HOST_SELF_PORT, TASK_SELF_PORT, THREAD_SELF_PORT};
use crate::*;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn call_mach(kernel: &mut Kernel, trap: u32, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = (-(trap as i64)) as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn call_special(kernel: &mut Kernel, number: i64) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    assert_eq!(kernel.handle_syscall(&mut state), SyscallOutcome::Continue);
    state
}

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(!state.carry(), "expected carry clear, got {:?}", state);
    assert_eq!(state.x[0], expected_x0, "unexpected x0: {:?}", state);
    assert_eq!(state.x[1], 0, "x1 must be zero on success: {:?}", state);
}

fn assert_err(state: &GuestState, expected_errno: u64) {
    assert!(
        state.carry(),
        "expected carry set for errno {expected_errno}"
    );
    assert_eq!(state.x[0], expected_errno);
    assert_eq!(state.x[1], 0);
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn write_u64_guest(kernel: &mut Kernel, addr: u64, value: u64) {
    write_guest(kernel, addr, &value.to_le_bytes());
}

fn read_u32_guest(kernel: &Kernel, addr: u64) -> u32 {
    kernel.memory.read_u32(addr).expect("mapped u32")
}

fn read_i32_guest(kernel: &Kernel, addr: u64) -> i32 {
    read_u32_guest(kernel, addr) as i32
}

fn read_u64_guest(kernel: &Kernel, addr: u64) -> u64 {
    kernel.memory.read_u64(addr).expect("mapped u64")
}

fn read_bytes_guest(kernel: &Kernel, addr: u64, len: usize) -> Vec<u8> {
    kernel
        .memory
        .read_bytes(addr, len)
        .expect("mapped bytes")
        .to_vec()
}

fn sysctl_call(
    kernel: &mut Kernel,
    mib: &[i32],
    oldp: u64,
    oldlenp: u64,
    newp: u64,
    newlen: u64,
) -> (SyscallOutcome, GuestState) {
    let mib_addr = map_scratch(kernel, 0x4000);
    let mut bytes = Vec::new();
    for v in mib {
        bytes.extend_from_slice(&v.to_le_bytes());
    }
    write_guest(kernel, mib_addr, &bytes);
    let result = call_bsd(
        kernel,
        SYS_SYSCTL,
        &[mib_addr, mib.len() as u64, oldp, oldlenp, newp, newlen],
    );
    kernel.memory.unmap(mib_addr, 0x4000).expect("unmap mib");
    result
}

fn sysctl_by_name(
    kernel: &mut Kernel,
    name: &str,
    oldp: u64,
    oldlenp: u64,
    newp: u64,
    newlen: u64,
) -> (SyscallOutcome, GuestState) {
    let name_addr = map_scratch(kernel, 0x4000);
    write_guest(kernel, name_addr, name.as_bytes());
    let result = call_bsd(
        kernel,
        SYS_SYSCTLBYNAME,
        &[name_addr, name.len() as u64, oldp, oldlenp, newp, newlen],
    );
    kernel.memory.unmap(name_addr, 0x4000).expect("unmap name");
    result
}

// ---------------------------------------------------------------------------
// ABI conventions and dispatch
// ---------------------------------------------------------------------------

#[test]
fn bsd_success_and_error_conventions() {
    let mut kernel = Kernel::new();
    let (_, state) = call_bsd(&mut kernel, SYS_GETPID, &[]);
    assert_ok(&state, kernel.pid as u64);

    let (_, state) = call_bsd(&mut kernel, 999, &[]);
    assert_err(&state, ENOSYS);
    assert_eq!(kernel.unimplemented_syscalls().get("bsd#999"), Some(&1));

    let (_, state) = call_bsd(&mut kernel, 5, &[]);
    assert_err(&state, ENOSYS);
    assert_eq!(kernel.unimplemented_syscalls().get("open"), Some(&1));

    let (outcome, _) = call_bsd(&mut kernel, SYS_EXIT, &[7]);
    assert_eq!(outcome, SyscallOutcome::Exit(7));
}

#[test]
fn unknown_mach_trap_returns_kern_error_and_clears_carry() {
    let mut kernel = Kernel::new();
    let mut state = GuestState::default();
    state.x[16] = (-127i64) as u64;
    state.x[0] = 0xdead;
    let outcome = kernel.handle_syscall(&mut state);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(!state.carry());
    assert_eq!(state.x[0], KERN_INVALID_ARGUMENT);
    assert_eq!(kernel.unimplemented_syscalls().get("mach#-127"), Some(&1));
    assert_eq!(
        kernel.last_unimplemented().map(|c| c.name.as_str()),
        Some("mach#-127")
    );
}

#[test]
fn indirect_syscall_shifts_arguments() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x4000);

    // x16 == 0: number in x0, args start at x1 (getpid).
    let mut state = GuestState::default();
    state.x[0] = SYS_GETPID as u64;
    state.x[16] = 0;
    kernel.handle_syscall(&mut state);
    assert_ok(&state, kernel.pid as u64);

    // Indirect getentropy: x0=number, x1=buffer, x2=size.
    let mut state = GuestState::default();
    state.x[0] = SYS_GETENTROPY as u64;
    state.x[1] = buf;
    state.x[2] = 16;
    state.x[16] = 0;
    assert_eq!(kernel.handle_syscall(&mut state), SyscallOutcome::Continue);
    assert_ok(&state, 0);
    let bytes = read_bytes_guest(&kernel, buf, 16);
    assert!(bytes.iter().any(|&b| b != 0));

    // Indirect syscall number 0 is not a real call.
    let mut state = GuestState::default();
    state.x[0] = 0;
    state.x[16] = 0;
    kernel.handle_syscall(&mut state);
    assert_err(&state, ENOSYS);
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

#[test]
fn absolute_and_continuous_time_are_monotonic_24mhz_ticks() {
    let mut kernel = Kernel::new();
    let first = call_special(&mut kernel, MACH_ARM_TRAP_ABSTIME as i64);
    assert!(!first.carry());
    assert!(
        first.x[0] >= timebase::TIME_BASE_OFFSET_TICKS,
        "synthetic one-second base must be set in ticks"
    );

    std::thread::sleep(std::time::Duration::from_millis(2));
    let second = call_special(&mut kernel, MACH_ARM_TRAP_ABSTIME as i64);
    assert!(second.x[0] > first.x[0], "clock must be monotonic");
    assert!(
        second.x[0] - first.x[0] >= timebase::ns_to_ticks(1_000_000),
        "2 ms sleep must advance at least 1 ms of 24 MHz ticks"
    );

    let cont = call_special(&mut kernel, MACH_ARM_TRAP_CONTTIME as i64);
    assert!(cont.x[0] >= second.x[0]);
    assert!(cont.x[0] <= kernel.absolute_time_ticks());
    assert_eq!(first.x[1], 0);

    // The traps return the same 24 MHz tick count as the kernel helper.
    let before_ns = kernel.elapsed_since_start().as_nanos() as u64;
    let now_ticks = kernel.absolute_time_ticks();
    let after_ns = kernel.elapsed_since_start().as_nanos() as u64;
    let raw_ticks = now_ticks - timebase::TIME_BASE_OFFSET_TICKS;
    assert!(
        raw_ticks >= timebase::ns_to_ticks(before_ns)
            && raw_ticks <= timebase::ns_to_ticks(after_ns),
        "absolute time must be synthetic base plus elapsed ns * 3 / 125"
    );
    let ns_equivalent = kernel.absolute_time_ns();
    assert!(
        ns_equivalent >= 1_000_000_000,
        "absolute_time_ns is the ns equivalent of the tick clock"
    );
}

#[test]
fn timebase_info_reports_125_over_3_and_validates_pointer() {
    let mut kernel = Kernel::new();
    let cell = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_mach(&mut kernel, MACH_TIMEBASE_INFO, &[cell]);
    assert!(!state.carry());
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, cell), 125);
    assert_eq!(read_u32_guest(&kernel, cell + 4), 3);

    let (_, state) = call_mach(&mut kernel, MACH_TIMEBASE_INFO, &[0x1234]);
    assert_eq!(state.x[0], KERN_INVALID_ADDRESS);
    assert!(!state.carry());
}

#[test]
fn gettimeofday_fills_timeval_timezone_and_mach_time() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x4000);
    let tp = buf;
    let tzp = buf + 0x20;
    let mat = buf + 0x40;

    let before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (_, state) = call_bsd(&mut kernel, SYS_GETTIMEOFDAY, &[tp, tzp, mat]);
    assert_ok(&state, 0);

    let tv_sec = read_u64_guest(&kernel, tp);
    let tv_usec = read_u32_guest(&kernel, tp + 8);
    let after = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!((before.saturating_sub(1)..=after + 1).contains(&tv_sec));
    assert!(tv_usec < 1_000_000);
    assert_eq!(read_u32_guest(&kernel, tp + 12), 0, "timeval padding");
    assert_eq!(read_bytes_guest(&kernel, tzp, 8), vec![0u8; 8]);
    let mach_ticks = read_u64_guest(&kernel, mat);
    let now_ticks = kernel.absolute_time_ticks();
    assert!(mach_ticks <= now_ticks);
    assert!(
        now_ticks - mach_ticks < timebase::ns_to_ticks(200_000_000),
        "mach time out-parameter must be 24 MHz ticks matching the trap"
    );
    assert!(
        mach_ticks >= timebase::TIME_BASE_OFFSET_TICKS,
        "mach time out-parameter includes the synthetic base"
    );

    let (_, state) = call_bsd(&mut kernel, SYS_GETTIMEOFDAY, &[0x10, 0, 0]);
    assert_err(&state, EFAULT);
}

#[test]
fn mach_wait_until_sleeps_for_near_deadline_and_accepts_past_deadlines() {
    let mut kernel = Kernel::new();
    let start = Instant::now();
    let deadline = kernel.absolute_time_ticks() + timebase::ns_to_ticks(3_000_000);
    let (_, state) = call_mach(&mut kernel, MACH_WAIT_UNTIL, &[deadline]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert!(!state.carry());
    assert!(start.elapsed() >= std::time::Duration::from_millis(2));

    let start = Instant::now();
    let (_, state) = call_mach(&mut kernel, MACH_WAIT_UNTIL, &[1]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert!(start.elapsed() < std::time::Duration::from_millis(50));

    // Deadline in ticks: +100 ms of ticks (2_400_000) is capped at MAX_MACH_WAIT
    // (100 ms) by the single-threaded wait stub; just verify it returns success
    // without treating the tick value as nanoseconds.
    let start = Instant::now();
    let deadline = kernel.absolute_time_ticks() + timebase::ns_to_ticks(200_000_000);
    let (_, state) = call_mach(&mut kernel, MACH_WAIT_UNTIL, &[deadline]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    let elapsed = start.elapsed();
    assert!(elapsed >= std::time::Duration::from_millis(80));
    assert!(elapsed < std::time::Duration::from_millis(500));
}

// ---------------------------------------------------------------------------
// Process identity and credentials
// ---------------------------------------------------------------------------

#[test]
fn process_identity_and_credentials() {
    let mut kernel = Kernel::new();
    assert_eq!(call_bsd(&mut kernel, SYS_GETPID, &[]).1.x[0], 1000);
    assert_eq!(call_bsd(&mut kernel, SYS_GETPPID, &[]).1.x[0], 1);
    assert_eq!(call_bsd(&mut kernel, SYS_GETUID, &[]).1.x[0], 501);
    assert_eq!(call_bsd(&mut kernel, SYS_GETEUID, &[]).1.x[0], 501);
    assert_eq!(call_bsd(&mut kernel, SYS_GETGID, &[]).1.x[0], 20);
    assert_eq!(call_bsd(&mut kernel, SYS_GETEGID, &[]).1.x[0], 20);
    assert_ok(&call_bsd(&mut kernel, SYS_ISSETUGID, &[]).1, 0);

    kernel.set_process(4321, 99, "/bin/ls");
    assert_eq!(kernel.process_name, "ls");
    assert_eq!(kernel.pid, 4321);
    assert_eq!(kernel.ppid, 99);
    assert_eq!(call_bsd(&mut kernel, SYS_GETPID, &[]).1.x[0], 4321);
    assert_eq!(call_bsd(&mut kernel, SYS_GETPPID, &[]).1.x[0], 99);
}

#[test]
fn credential_set_variants() {
    let mut kernel = Kernel::new();

    // Same-id changes succeed; changing to a foreign id as non-root fails.
    let (_, state) = call_bsd(&mut kernel, SYS_SETUID, &[501]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_SETUID, &[1234]);
    assert_err(&state, EPERM);
    assert_eq!(kernel.euid, 501);

    let (_, state) = call_bsd(&mut kernel, SYS_SETEUID, &[501]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_SETEUID, &[1234]);
    assert_err(&state, EPERM);

    let (_, state) = call_bsd(&mut kernel, SYS_SETREUID, &[u32::MAX as u64, 501]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_SETREUID, &[1234, u32::MAX as u64]);
    assert_err(&state, EPERM);

    let (_, state) = call_bsd(&mut kernel, SYS_SETGID, &[20]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_SETGID, &[99]);
    assert_err(&state, EPERM);
    let (_, state) = call_bsd(&mut kernel, SYS_SETEGID, &[20]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_SETREGID, &[u32::MAX as u64, 20]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_SETREGID, &[99, u32::MAX as u64]);
    assert_err(&state, EPERM);
}

// ---------------------------------------------------------------------------
// Entropy
// ---------------------------------------------------------------------------

#[test]
fn getentropy_fills_buffers_and_validates_arguments() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x4000);

    let (_, state) = call_bsd(&mut kernel, SYS_GETENTROPY, &[buf, 32]);
    assert_ok(&state, 0);
    let first = read_bytes_guest(&kernel, buf, 32);
    assert!(first.iter().any(|&b| b != 0));

    let (_, state) = call_bsd(&mut kernel, SYS_GETENTROPY, &[buf, 32]);
    assert_ok(&state, 0);
    let second = read_bytes_guest(&kernel, buf, 32);
    assert_ne!(first, second, "two 32-byte draws should not collide");

    let (_, state) = call_bsd(&mut kernel, SYS_GETENTROPY, &[buf, 256]);
    assert_ok(&state, 0);

    let (_, state) = call_bsd(&mut kernel, SYS_GETENTROPY, &[buf, 257]);
    assert_err(&state, EINVAL);

    let (_, state) = call_bsd(&mut kernel, SYS_GETENTROPY, &[0, 0]);
    assert_ok(&state, 0);

    let (_, state) = call_bsd(&mut kernel, SYS_GETENTROPY, &[buf, 0]);
    assert_ok(&state, 0);

    let (_, state) = call_bsd(&mut kernel, SYS_GETENTROPY, &[0x10, 16]);
    assert_err(&state, EFAULT);
}

// ---------------------------------------------------------------------------
// Resource limits and getrusage
// ---------------------------------------------------------------------------

#[test]
fn getrlimit_setrlimit_round_trip() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x4000);

    let (_, state) = call_bsd(&mut kernel, SYS_GETRLIMIT, &[RLIMIT_NOFILE as u64, buf]);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, buf), 256);
    assert_eq!(read_u64_guest(&kernel, buf + 8), 10240);

    let (_, state) = call_bsd(&mut kernel, SYS_GETRLIMIT, &[RLIMIT_STACK as u64, buf]);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, buf), 8 * 1024 * 1024);
    assert_eq!(read_u64_guest(&kernel, buf + 8), 64 * 1024 * 1024);

    let (_, state) = call_bsd(&mut kernel, SYS_GETRLIMIT, &[RLIMIT_NLIMITS as u64, buf]);
    assert_err(&state, EINVAL);

    // Lower the soft NOFILE limit, then verify.
    let entry = buf + 0x100;
    write_guest(&mut kernel, entry, &128u64.to_le_bytes());
    write_guest(&mut kernel, entry + 8, &10240u64.to_le_bytes());
    let (_, state) = call_bsd(&mut kernel, SYS_SETRLIMIT, &[RLIMIT_NOFILE as u64, entry]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_GETRLIMIT, &[RLIMIT_NOFILE as u64, buf]);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, buf), 128);

    // cur > max is EINVAL.
    write_guest(&mut kernel, entry, &200u64.to_le_bytes());
    write_guest(&mut kernel, entry + 8, &100u64.to_le_bytes());
    let (_, state) = call_bsd(&mut kernel, SYS_SETRLIMIT, &[RLIMIT_NOFILE as u64, entry]);
    assert_err(&state, EINVAL);

    // Raising the hard limit as non-root is EPERM.
    write_guest(&mut kernel, entry, &256u64.to_le_bytes());
    write_guest(&mut kernel, entry + 8, &20_000u64.to_le_bytes());
    let (_, state) = call_bsd(&mut kernel, SYS_SETRLIMIT, &[RLIMIT_NOFILE as u64, entry]);
    assert_err(&state, EPERM);

    // Bad pointer is EFAULT.
    let (_, state) = call_bsd(&mut kernel, SYS_GETRLIMIT, &[RLIMIT_NOFILE as u64, 0x10]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_SETRLIMIT, &[RLIMIT_NOFILE as u64, 0x10]);
    assert_err(&state, EFAULT);
}

#[test]
fn getrusage_returns_synthetic_record() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, SYS_GETRUSAGE, &[0, buf]);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf, 144).len(), 144);
    assert_eq!(
        read_u64_guest(&kernel, buf + 32),
        kernel.memory.total_mapped_bytes()
    );
    let (_, state) = call_bsd(&mut kernel, SYS_GETRUSAGE, &[5, buf]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_GETRUSAGE, &[0, 0x10]);
    assert_err(&state, EFAULT);
}

// ---------------------------------------------------------------------------
// Signals
// ---------------------------------------------------------------------------

fn write_sigaction(
    kernel: &mut Kernel,
    addr: u64,
    handler: u64,
    tramp: u64,
    mask: u32,
    flags: u32,
) {
    let mut bytes = [0u8; 24];
    bytes[0..8].copy_from_slice(&handler.to_le_bytes());
    bytes[8..16].copy_from_slice(&tramp.to_le_bytes());
    bytes[16..20].copy_from_slice(&mask.to_le_bytes());
    bytes[20..24].copy_from_slice(&flags.to_le_bytes());
    write_guest(kernel, addr, &bytes);
}

fn read_sigaction(kernel: &Kernel, addr: u64) -> (u64, u32, u32) {
    let bytes = read_bytes_guest(kernel, addr, 16);
    let handler = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let mask = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let flags = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    (handler, mask, flags)
}

#[test]
fn sigaction_stores_and_retrieves_handler_flags_and_mask() {
    let mut kernel = Kernel::new();
    let nsa = map_scratch(&mut kernel, 0x4000);
    let osa = nsa + 0x100;

    // Default action query.
    let (_, state) = call_bsd(&mut kernel, SYS_SIGACTION, &[2, 0, osa]);
    assert_ok(&state, 0);
    assert_eq!(read_sigaction(&kernel, osa), (SIG_DFL, 0, 0));

    // Install: mask includes un-blockable SIGKILL/SIGSTOP bits and bogus high
    // flag bits; both must be sanitized.
    let mask = 0xffff_ffff;
    let flags = SA_SIGINFO | SA_RESTART | 0x8000_0000;
    write_sigaction(&mut kernel, nsa, 0x1234_5678, 0x9abc_def0, mask, flags);
    let (_, state) = call_bsd(&mut kernel, SYS_SIGACTION, &[2, nsa, osa]);
    assert_ok(&state, 0);
    assert_eq!(read_sigaction(&kernel, osa), (SIG_DFL, 0, 0));

    let stored = kernel.signals.actions[2];
    assert_eq!(stored.handler, 0x1234_5678);
    assert_eq!(stored.tramp, 0x9abc_def0);
    assert_eq!(stored.mask, mask & !SIG_CANTMASK);
    assert_eq!(stored.flags, SA_SIGINFO | SA_RESTART);

    let (_, state) = call_bsd(&mut kernel, SYS_SIGACTION, &[2, 0, osa]);
    assert_ok(&state, 0);
    assert_eq!(
        read_sigaction(&kernel, osa),
        (0x1234_5678, mask & !SIG_CANTMASK, SA_SIGINFO | SA_RESTART)
    );

    // SIG_IGN with no flags.
    write_sigaction(&mut kernel, nsa, SIG_IGN, 0, 0, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_SIGACTION, &[15, nsa, 0]);
    assert_ok(&state, 0);
    assert_eq!(kernel.signals.actions[15].handler, SIG_IGN);
    assert!(kernel.signals.actions[15].is_default_or_ignore());

    // Invalid signal selections.
    for sig in [0u64, 32, SIGKILL as u64, SIGSTOP as u64] {
        let (_, state) = call_bsd(&mut kernel, SYS_SIGACTION, &[sig, 0, osa]);
        assert_err(&state, EINVAL);
    }

    // A failing old-action copyout must not install the new action.
    write_sigaction(&mut kernel, nsa, 0xaaaa, 0, 0, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_SIGACTION, &[2, nsa, 0x10]);
    assert_err(&state, EFAULT);
    assert_eq!(kernel.signals.actions[2].handler, 0x1234_5678);

    let (_, state) = call_bsd(&mut kernel, SYS_SIGACTION, &[2, 0x10, 0]);
    assert_err(&state, EFAULT);
}

#[test]
fn sigprocmask_pthread_sigmask_and_sigpending() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x4000);
    let mask_in = buf;
    let mask_out = buf + 0x100;

    // Block SIGINT (2) while trying to block SIGKILL (9): cantmask stripped.
    let block = sigmask(2) | sigmask(SIGKILL);
    write_guest(&mut kernel, mask_in, &block.to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SIGPROCMASK,
        &[SIG_BLOCK, mask_in, mask_out],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.signals.mask, sigmask(2));
    assert_eq!(read_u32_guest(&kernel, mask_out), 0);

    // __pthread_sigmask with SETMASK: old mask returned, SIGSTOP stripped.
    let set = sigmask(15) | sigmask(SIGSTOP);
    write_guest(&mut kernel, mask_in, &set.to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PTHREAD_SIGMASK,
        &[SIG_SETMASK, mask_in, mask_out],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.signals.mask, sigmask(15));
    assert_eq!(read_u32_guest(&kernel, mask_out), sigmask(2));

    // UNBLOCK clears the bit.
    write_guest(&mut kernel, mask_in, &sigmask(15).to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SIGPROCMASK,
        &[SIG_UNBLOCK, mask_in, mask_out],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.signals.mask, 0);
    assert_eq!(read_u32_guest(&kernel, mask_out), sigmask(15));

    // set == NULL only reports the old mask, without validating `how`.
    let (_, state) = call_bsd(&mut kernel, SYS_SIGPROCMASK, &[99, 0, mask_out]);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, mask_out), 0);

    // Invalid `how` with a set is EINVAL and leaves the mask unchanged.
    let (_, state) = call_bsd(&mut kernel, SYS_SIGPROCMASK, &[99, mask_in, mask_out]);
    assert_err(&state, EINVAL);
    assert_eq!(kernel.signals.mask, 0);

    // Bad pointer is EFAULT.
    let (_, state) = call_bsd(&mut kernel, SYS_SIGPROCMASK, &[SIG_BLOCK, 0x10, 0]);
    assert_err(&state, EFAULT);

    // sigpending reflects pending bits.
    kernel.signals.mark_pending(3);
    let pending = buf + 0x200;
    let (_, state) = call_bsd(&mut kernel, SYS_SIGPENDING, &[pending]);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, pending), sigmask(3));
}

#[test]
fn sigaltstack_stores_validates_and_reports_state() {
    let mut kernel = Kernel::new();
    let nss = map_scratch(&mut kernel, 0x4000);
    let oss = nss + 0x100;

    // Initially disabled.
    let (_, state) = call_bsd(&mut kernel, SYS_SIGALTSTACK, &[0, oss]);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, oss), 0);
    assert_eq!(read_u64_guest(&kernel, oss + 8), 0);
    assert_eq!(read_i32_guest(&kernel, oss + 16), SS_DISABLE);

    // Enable a 16 KiB stack.
    write_guest(&mut kernel, nss, &0x5000_0000u64.to_le_bytes());
    write_guest(&mut kernel, nss + 8, &0x4000u64.to_le_bytes());
    write_guest(&mut kernel, nss + 16, &0u32.to_le_bytes());
    let (_, state) = call_bsd(&mut kernel, SYS_SIGALTSTACK, &[nss, oss]);
    assert_ok(&state, 0);
    // `oss` reports the previous (disabled) state.
    assert_eq!(read_i32_guest(&kernel, oss + 16), SS_DISABLE);

    let (_, state) = call_bsd(&mut kernel, SYS_SIGALTSTACK, &[0, oss]);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, oss), 0x5000_0000);
    assert_eq!(read_u64_guest(&kernel, oss + 8), 0x4000);
    assert_eq!(read_i32_guest(&kernel, oss + 16), 0);

    // Too small is ENOMEM (XNU minimum is 8 KiB).
    write_guest(&mut kernel, nss + 8, &4096u64.to_le_bytes());
    let (_, state) = call_bsd(&mut kernel, SYS_SIGALTSTACK, &[nss, 0]);
    assert_err(&state, ENOMEM);

    // SS_ONSTACK is not accepted from user space.
    write_guest(&mut kernel, nss + 8, &0x4000u64.to_le_bytes());
    write_guest(&mut kernel, nss + 16, &(SS_ONSTACK as u32).to_le_bytes());
    let (_, state) = call_bsd(&mut kernel, SYS_SIGALTSTACK, &[nss, 0]);
    assert_err(&state, EINVAL);

    // Disable.
    write_guest(&mut kernel, nss + 16, &(SS_DISABLE as u32).to_le_bytes());
    let (_, state) = call_bsd(&mut kernel, SYS_SIGALTSTACK, &[nss, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_SIGALTSTACK, &[0, oss]);
    assert_ok(&state, 0);
    assert_eq!(read_i32_guest(&kernel, oss + 16), SS_DISABLE);
}

#[test]
fn pthread_kill_and_kill_mark_pending() {
    let mut kernel = Kernel::new();
    let (_, state) = call_mach(&mut kernel, MACH_THREAD_SELF, &[]);
    let thread_port = state.x[0];

    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PTHREAD_KILL,
        &[thread_port, 30], // SIGUSR1
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.signals.pending, sigmask(30));

    let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_KILL, &[thread_port, 40]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_KILL, &[0xdead, 15]);
    assert_err(&state, ESRCH);

    let pid = kernel.pid as u64;
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[pid, 15, 0]);
    assert_ok(&state, 0);
    assert_eq!(kernel.signals.pending, sigmask(30) | sigmask(15));

    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[424242, 15, 0]);
    assert_err(&state, ESRCH);
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[pid, 0, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[pid, 40, 0]);
    assert_err(&state, EINVAL);

    // sigreturn is implemented now: a null ucontext is EFAULT.
    let (_, state) = call_bsd(&mut kernel, SYS_SIGRETURN, &[0, 0, 0]);
    assert_err(&state, EFAULT);
}

// ---------------------------------------------------------------------------
// Thread state, platform trap
// ---------------------------------------------------------------------------

#[test]
fn bsdthread_register_ctl_and_thread_ids() {
    let mut kernel = Kernel::new();
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_BSDTHREAD_REGISTER,
        &[
            0x1000_2000,
            0x1000_3000,
            0x5,
            0x7000_0000,
            0x8000_0000,
            0x18,
            0x2f0,
        ],
    );
    assert_ok(&state, 0);
    assert!(kernel.thread.pthread_registered);
    let reg = kernel.thread.pthread;
    assert_eq!(reg.threadstart, 0x1000_2000);
    assert_eq!(reg.wqthread, 0x1000_3000);
    assert_eq!(reg.flags, 5);
    assert_eq!(reg.stack_addr_hint, 0x7000_0000);
    assert_eq!(reg.targetconc_ptr, 0x8000_0000);
    assert_eq!(reg.dispatchqueue_offset, 0x18);
    assert_eq!(reg.tsd_offset, 0x2f0);

    let (_, state) = call_bsd(&mut kernel, SYS_BSDTHREAD_CTL, &[0x40, 1, 2, 3]);
    assert_ok(&state, 0);

    let (_, state) = call_bsd(&mut kernel, SYS_THREAD_SELFID, &[]);
    assert_ok(&state, kernel.thread.thread_id);
    let before = kernel.elapsed_since_start().as_nanos() as u64;
    let (_, state) = call_bsd(&mut kernel, SYS_THREAD_SELFUSAGE, &[]);
    let after = kernel.elapsed_since_start().as_nanos() as u64;
    assert!(!state.carry());
    assert!(state.x[0] > 0, "thread_selfusage must never return 0");
    // thread_selfusage is synthetic CPU time in 24 MHz timebase ticks.
    let used_ticks = state.x[0] - timebase::TIME_BASE_OFFSET_TICKS;
    assert!(
        used_ticks >= timebase::ns_to_ticks(before) && used_ticks <= timebase::ns_to_ticks(after),
        "thread_selfusage must be elapsed ns * 3 / 125 (used={used_ticks})"
    );
    assert!(timebase::ticks_to_ns(state.x[0]) >= 1_000_000_000);
}

#[test]
fn platform_trap_sets_and_gets_cthread() {
    let mut kernel = Kernel::new();

    // Set cthread: x16 = 0x80000000, code 2 in x3, base in x0.
    let mut state = GuestState::default();
    state.x[16] = PLATFORM_SYSCALL_TRAP_NO as u64;
    state.x[3] = PLATFORM_SYSCALL_SET_CTHREAD;
    state.x[0] = 0x0000_0001_2345_0000;
    assert_eq!(kernel.handle_syscall(&mut state), SyscallOutcome::Continue);
    assert_eq!(kernel.thread.cthread_self, 0x0000_0001_2345_0000);
    assert_eq!(kernel.platform_trap_count, 1);

    // Get cthread; also test the sign-extended register form.
    let mut state = GuestState::default();
    state.x[16] = 0xffff_ffff_8000_0000;
    state.x[3] = PLATFORM_SYSCALL_GET_CTHREAD;
    assert_eq!(kernel.handle_syscall(&mut state), SyscallOutcome::Continue);
    assert_eq!(state.x[0], 0x0000_0001_2345_0000);

    // Unknown code is a no-op.
    let mut state = GuestState::default();
    state.x[16] = PLATFORM_SYSCALL_TRAP_NO as u64;
    state.x[3] = 7;
    state.x[0] = 0x55;
    assert_eq!(kernel.handle_syscall(&mut state), SyscallOutcome::Continue);
    assert_eq!(state.x[0], 0x55);
    assert_eq!(kernel.thread.cthread_self, 0x0000_0001_2345_0000);
}

// ---------------------------------------------------------------------------
// Mach ports
// ---------------------------------------------------------------------------

#[test]
fn mach_self_ports_and_reply_ports() {
    let mut kernel = Kernel::new();

    let (_, state) = call_mach(&mut kernel, MACH_HOST_SELF, &[]);
    assert_eq!(state.x[0], HOST_SELF_PORT as u64);
    let (_, state) = call_mach(&mut kernel, MACH_TASK_SELF, &[]);
    assert_eq!(state.x[0], TASK_SELF_PORT as u64);
    let (_, state) = call_mach(&mut kernel, MACH_THREAD_SELF, &[]);
    assert_eq!(state.x[0], THREAD_SELF_PORT as u64);
    assert!(!state.carry());

    let (_, r1) = call_mach(&mut kernel, MACH_REPLY_PORT, &[]);
    let (_, r2) = call_mach(&mut kernel, MACH_REPLY_PORT, &[]);
    let (_, special) = call_mach(&mut kernel, MACH_THREAD_GET_SPECIAL_REPLY_PORT, &[]);
    assert_ne!(r1.x[0], 0);
    assert_ne!(r1.x[0], r2.x[0]);
    assert_ne!(special.x[0], r1.x[0]);
    assert_ne!(special.x[0], r2.x[0]);
    assert!(kernel.ports.is_valid(r1.x[0] as u32));
    assert!(!kernel.ports.is_valid(0x0000_9999));
}

#[test]
fn mach_port_bookkeeping_traps() {
    let mut kernel = Kernel::new();
    let cell = map_scratch(&mut kernel, 0x4000);
    let task = TASK_SELF_PORT as u64;

    // allocate(RECEIVE)
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_ALLOCATE,
        &[task, MACH_PORT_RIGHT_RECEIVE as u64, cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let port = read_u32_guest(&kernel, cell);
    assert!(kernel.ports.is_valid(port));
    assert_ne!(port, 0);

    // mod_refs: valid name/right succeeds; bad right/name fail.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_MOD_REFS,
        &[task, port as u64, MACH_PORT_RIGHT_SEND as u64, 1],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let (_, state) = call_mach(&mut kernel, MACH_PORT_MOD_REFS, &[task, port as u64, 99, 1]);
    assert_eq!(state.x[0], KERN_INVALID_RIGHT);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_MOD_REFS,
        &[task, 0x7777, MACH_PORT_RIGHT_SEND as u64, 1],
    );
    assert_eq!(state.x[0], KERN_INVALID_NAME);

    // insert_right on a valid name; unknown name fails.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_INSERT_RIGHT,
        &[
            task,
            port as u64,
            port as u64,
            MACH_MSG_TYPE_MAKE_SEND as u64,
        ],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let (_, state) = call_mach(&mut kernel, MACH_PORT_INSERT_RIGHT, &[task, 0x7777, 0, 0]);
    assert_eq!(state.x[0], KERN_INVALID_NAME);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_INSERT_RIGHT,
        &[task, port as u64, port as u64, 99],
    );
    assert_eq!(state.x[0], KERN_INVALID_VALUE);

    // port_type reports SEND|RECEIVE for known names.
    let (_, state) = call_mach(&mut kernel, MACH_PORT_TYPE, &[task, port as u64, cell]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, cell), MACH_PORT_TYPE_SEND_RECEIVE);

    // construct: options, context, name*
    let (_, state) = call_mach(&mut kernel, MACH_PORT_CONSTRUCT, &[task, 0, 0xfeed, cell]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    let constructed = read_u32_guest(&kernel, cell);
    assert!(kernel.ports.is_valid(constructed));
    assert_ne!(constructed, port);

    // insert/extract/move member between two valid names.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_INSERT_MEMBER,
        &[task, constructed as u64, port as u64],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_MOVE_MEMBER,
        &[task, constructed as u64, port as u64],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_EXTRACT_MEMBER,
        &[task, constructed as u64, port as u64],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);

    // destruct removes the constructed name.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_DESTRUCT,
        &[task, constructed as u64, 0, 0],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert!(!kernel.ports.is_valid(constructed));
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_DESTRUCT,
        &[task, constructed as u64, 0, 0],
    );
    assert_eq!(state.x[0], KERN_INVALID_NAME);

    // deallocate releases one send ref; the receive right remains. Destroying
    // the receive right removes the name. Unknown names are reported.
    let (_, state) = call_mach(&mut kernel, MACH_PORT_DEALLOCATE, &[task, port as u64]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert!(kernel.ports.is_valid(port));
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_MOD_REFS,
        &[
            task,
            port as u64,
            MACH_PORT_RIGHT_SEND as u64,
            (-1i64) as u64,
        ],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let (_, state) = call_mach(&mut kernel, MACH_PORT_TYPE, &[task, port as u64, cell]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, cell), MACH_PORT_TYPE_RECEIVE);
    let (_, state) = call_mach(&mut kernel, MACH_PORT_DESTRUCT, &[task, port as u64, 0, 0]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert!(!kernel.ports.is_valid(port));
    let (_, state) = call_mach(&mut kernel, MACH_PORT_DEALLOCATE, &[task, port as u64]);
    assert_eq!(state.x[0], KERN_INVALID_NAME);

    // Wrong task port is rejected.
    let (_, state) = call_mach(&mut kernel, MACH_PORT_ALLOCATE, &[0x999, 1, cell]);
    assert_eq!(state.x[0], KERN_INVALID_TASK);
    let (_, state) = call_mach(&mut kernel, MACH_PORT_ALLOCATE, &[task, 99, cell]);
    assert_eq!(state.x[0], KERN_INVALID_VALUE);
}

#[test]
fn mach_port_destruct_preserves_send_ref_as_dead_name() {
    let mut kernel = Kernel::new();
    let cell = map_scratch(&mut kernel, 0x4000);
    let task = TASK_SELF_PORT as u64;
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_ALLOCATE,
        &[task, MACH_PORT_RIGHT_RECEIVE as u64, cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let port = read_u32_guest(&kernel, cell);

    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_INSERT_RIGHT,
        &[
            task,
            port as u64,
            port as u64,
            MACH_MSG_TYPE_MAKE_SEND as u64,
        ],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);

    // Destroying the receive right while a send ref shares the name leaves a
    // dead name that libxpc can still deallocate (as it does on real XNU).
    let (_, state) = call_mach(&mut kernel, MACH_PORT_DESTRUCT, &[task, port as u64, 0, 0]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert!(kernel.ports.is_valid(port));
    let (_, state) = call_mach(&mut kernel, MACH_PORT_DEALLOCATE, &[task, port as u64]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert!(!kernel.ports.is_valid(port));
}

#[test]
fn activity_id_pid_for_task_and_timers() {
    let mut kernel = Kernel::new();
    kernel.set_process(2345, 1, "/bin/ls");
    let cell = map_scratch(&mut kernel, 0x4000);
    let task = TASK_SELF_PORT as u64;

    // mach_generate_activity_id (-43): (target, count, activity_id*).
    let (_, state) = call_mach(&mut kernel, MACH_GENERATE_ACTIVITY_ID, &[task, 2, cell]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    let id1 = read_u64_guest(&kernel, cell);
    assert_eq!(id1, 1);
    let (_, state) = call_mach(&mut kernel, MACH_GENERATE_ACTIVITY_ID, &[task, 3, cell]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u64_guest(&kernel, cell), 3);
    let (_, state) = call_mach(&mut kernel, MACH_GENERATE_ACTIVITY_ID, &[task, 0, cell]);
    assert_eq!(state.x[0], KERN_INVALID_ARGUMENT);

    // pid_for_task (-46)
    let (_, state) = call_mach(&mut kernel, MACH_PID_FOR_TASK, &[task, cell]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, cell), 2345);

    // mk_timer: create returns a port; destroy/arm/cancel/arm_leeway are
    // accepted as no-op successes.
    let (_, state) = call_mach(&mut kernel, MACH_MK_TIMER_CREATE, &[]);
    let timer = state.x[0];
    assert!(timer >= 0x1000);
    assert!(kernel.ports.is_valid(timer as u32));
    let (_, state) = call_mach(&mut kernel, MACH_MK_TIMER_ARM, &[timer, 1_000_000]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    let (_, state) = call_mach(&mut kernel, MACH_MK_TIMER_CANCEL, &[timer, cell]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    let (_, state) = call_mach(&mut kernel, MACH_MK_TIMER_ARM_LEEWAY, &[timer, 1, 2, 3]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    let (_, state) = call_mach(&mut kernel, MACH_MK_TIMER_DESTROY, &[timer]);
    assert_eq!(state.x[0], KERN_SUCCESS);

    // yield traps and pfz_exit
    for trap in [
        MACH_SWTCH_PRI,
        MACH_SWTCH,
        MACH_THREAD_SWITCH,
        MACH_PFZ_EXIT,
    ] {
        let args: &[u64] = if trap == MACH_THREAD_SWITCH {
            &[0, 1, 0]
        } else {
            &[]
        };
        let (_, state) = call_mach(&mut kernel, trap, args);
        assert_eq!(state.x[0], KERN_SUCCESS);
        assert!(!state.carry());
    }
}

// ---------------------------------------------------------------------------
// Virtual memory
// ---------------------------------------------------------------------------

#[test]
fn mach_vm_allocate_deallocate_protect_and_purgable() {
    let mut kernel = Kernel::new();
    let cell = map_scratch(&mut kernel, 0x4000);
    let task = TASK_SELF_PORT as u64;
    assert_eq!(kernel.memory.total_mapped_bytes(), 0x4000);

    // Anywhere allocation of 0x4000 bytes.
    write_guest(&mut kernel, cell, &0u64.to_le_bytes());
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VM_ALLOCATE,
        &[task, cell, 0x4000, VM_FLAGS_ANYWHERE],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert!(!state.carry());
    let addr = read_u64_guest(&kernel, cell);
    assert_ne!(addr, 0);
    assert!(addr.is_multiple_of(GUEST_PAGE_SIZE));
    assert!(kernel.memory.is_mapped(addr, 0x4000));
    assert_eq!(read_bytes_guest(&kernel, addr, 0x4000), vec![0u8; 0x4000]);

    // Non-page-multiple sizes round up to the 16 KiB guest page.
    write_guest(&mut kernel, cell, &0u64.to_le_bytes());
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VM_ALLOCATE,
        &[task, cell, 0x100, VM_FLAGS_ANYWHERE],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let small = read_u64_guest(&kernel, cell);
    assert!(small.is_multiple_of(GUEST_PAGE_SIZE));
    assert!(kernel.memory.is_mapped(small, 0x4000));

    // protect subrange to read-only, invalid protection rejected.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VM_PROTECT,
        &[task, addr + 0x4000 - 0x1000, 0x1000, 0, VM_PROT_READ as u64],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let (_, state) = call_mach(&mut kernel, MACH_VM_PROTECT, &[task, addr, 0x4000, 0, 0x40]);
    assert_eq!(state.x[0], KERN_INVALID_ARGUMENT);

    // purgable control reads/writes a 32-bit `int state` and reports
    // nonvolatile.
    let state_cell = cell + 0x100;
    write_guest(&mut kernel, state_cell, &1u32.to_le_bytes());
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VM_PURGABLE_CONTROL,
        &[task, addr, VM_PURGABLE_GET_STATE, state_cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(
        read_u32_guest(&kernel, state_cell),
        VM_PURGABLE_NONVOLATILE as u32
    );
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VM_PURGABLE_CONTROL,
        &[task, addr, 99, state_cell],
    );
    assert_eq!(state.x[0], KERN_INVALID_ARGUMENT);
    assert_eq!(
        kernel.unimplemented_syscalls().get("vm_purgable_control"),
        Some(&1)
    );

    // purge all is accepted (the state pointer is still an in/out int).
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VM_PURGABLE_CONTROL,
        &[task, 0, VM_PURGABLE_PURGE_ALL, state_cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    // A null state pointer fails cleanly.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VM_PURGABLE_CONTROL,
        &[task, addr, VM_PURGABLE_GET_STATE, 0],
    );
    assert_eq!(state.x[0], KERN_INVALID_ADDRESS);

    // deallocate frees the region; repeating is idempotent.
    let (_, state) = call_mach(&mut kernel, MACH_VM_DEALLOCATE, &[task, addr, 0x4000]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert!(!kernel.memory.is_mapped(addr, 1));
    let (_, state) = call_mach(&mut kernel, MACH_VM_DEALLOCATE, &[task, addr, 0x4000]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    let (_, state) = call_mach(&mut kernel, MACH_VM_DEALLOCATE, &[task, small, 0x4000]);
    assert_eq!(state.x[0], KERN_SUCCESS);

    // Wrong task port.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VM_ALLOCATE,
        &[0x999, cell, 0x4000, VM_FLAGS_ANYWHERE],
    );
    assert_eq!(state.x[0], KERN_INVALID_TASK);
}

#[test]
fn mach_vm_allocate_fixed_and_overwrite() {
    let mut kernel = Kernel::new();
    let cell = map_scratch(&mut kernel, 0x4000);
    let task = TASK_SELF_PORT as u64;
    // 64 KiB aligned so fixed mapping works on every supported host
    // (Windows reserves at 64 KiB allocation granularity).
    const FIXED: u64 = 0x4000_0000;

    write_guest(&mut kernel, cell, &FIXED.to_le_bytes());
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VM_ALLOCATE,
        &[task, cell, 0x4000, VM_FLAGS_FIXED],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u64_guest(&kernel, cell), FIXED);
    assert!(kernel.memory.is_mapped(FIXED, 0x4000));

    // A second fixed allocation at the same address fails unless OVERWRITE.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VM_ALLOCATE,
        &[task, cell, 0x4000, VM_FLAGS_FIXED],
    );
    assert_eq!(state.x[0], KERN_NO_SPACE);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VM_ALLOCATE,
        &[task, cell, 0x4000, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_bytes_guest(&kernel, FIXED, 0x4000), vec![0u8; 0x4000]);

    // Unaligned fixed address is rejected.
    write_guest(&mut kernel, cell, &(FIXED + 0x100).to_le_bytes());
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VM_ALLOCATE,
        &[task, cell, 0x4000, VM_FLAGS_FIXED],
    );
    assert_eq!(state.x[0], KERN_INVALID_ADDRESS);

    let (_, state) = call_mach(&mut kernel, MACH_VM_DEALLOCATE, &[task, FIXED, 0x4000]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert!(!kernel.memory.is_mapped(FIXED, 1));
}

#[test]
fn mach_vm_map_anywhere_and_fixed() {
    let mut kernel = Kernel::new();
    let cell = map_scratch(&mut kernel, 0x4000);
    let task = TASK_SELF_PORT as u64;

    write_guest(&mut kernel, cell, &0u64.to_le_bytes());
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VM_MAP,
        &[
            task,
            cell,
            0x8000,
            0,
            VM_FLAGS_ANYWHERE,
            VM_PROT_READ as u64,
        ],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let addr = read_u64_guest(&kernel, cell);
    assert_ne!(addr, 0);
    assert!(addr.is_multiple_of(GUEST_PAGE_SIZE));
    assert!(kernel.memory.is_mapped(addr, 0x8000));
    let (_, state) = call_mach(&mut kernel, MACH_VM_DEALLOCATE, &[task, addr, 0x8000]);
    assert_eq!(state.x[0], KERN_SUCCESS);

    const FIXED: u64 = 0x4001_0000;
    write_guest(&mut kernel, cell, &FIXED.to_le_bytes());
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VM_MAP,
        &[
            task,
            cell,
            0x4000,
            0,
            VM_FLAGS_FIXED,
            VM_PROT_READ as u64 | VM_PROT_WRITE as u64,
        ],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u64_guest(&kernel, cell), FIXED);
    assert!(kernel.memory.is_mapped(FIXED, 0x4000));
    let (_, state) = call_mach(&mut kernel, MACH_VM_DEALLOCATE, &[task, FIXED, 0x4000]);
    assert_eq!(state.x[0], KERN_SUCCESS);
}

#[test]
fn bsd_mmap_anon_map_jit_fixed_protect_munmap_madvise() {
    let mut kernel = Kernel::new();

    // Anonymous MAP_JIT mapping.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0x3000, 3, MAP_ANON | MAP_PRIVATE | MAP_JIT, u64::MAX, 0],
    );
    assert_ok(&state, state.x[0]);
    let addr = state.x[0];
    assert_ne!(addr, 0);
    assert!(addr.is_multiple_of(GUEST_PAGE_SIZE));
    assert!(kernel.memory.is_mapped(addr, 0x4000));
    assert_eq!(read_bytes_guest(&kernel, addr, 0x4000), vec![0u8; 0x4000]);

    // mprotect a subrange read-only.
    let (_, state) = call_bsd(&mut kernel, SYS_MPROTECT, &[addr, 0x2000, 1]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MPROTECT, &[addr, 0x2000, 0x40]);
    assert_err(&state, EINVAL);

    // madvise is a no-op success.
    let (_, state) = call_bsd(&mut kernel, SYS_MADVISE, &[addr, 0x4000, 4]);
    assert_ok(&state, 0);

    // munmap releases the whole region.
    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[addr, 0x3000]);
    assert_ok(&state, 0);
    assert!(!kernel.memory.is_mapped(addr, 1));

    // len == 0 is invalid.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0, 3, MAP_ANON | MAP_PRIVATE, u64::MAX, 0],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[addr, 0]);
    assert_err(&state, EINVAL);

    // MAP_FIXED replaces an existing anonymous mapping.
    const FIXED: u64 = 0x4002_0000;
    for _ in 0..2 {
        let (_, state) = call_bsd(
            &mut kernel,
            SYS_MMAP,
            &[
                FIXED,
                0x4000,
                3,
                MAP_ANON | MAP_PRIVATE | MAP_FIXED,
                u64::MAX,
                0,
            ],
        );
        assert_ok(&state, FIXED);
        assert!(kernel.memory.is_mapped(FIXED, 0x4000));
    }
    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[FIXED, 0x4000]);
    assert_ok(&state, 0);

    // MAP_FIXED at a non-page-aligned address is invalid.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[FIXED + 0x10, 0x4000, 3, MAP_ANON | MAP_FIXED, u64::MAX, 0],
    );
    assert_err(&state, EINVAL);

    // File-backed mmap without a VFS has no open file descriptor.
    let (_, state) = call_bsd(&mut kernel, SYS_MMAP, &[0, 0x4000, 3, MAP_PRIVATE, 3, 0]);
    assert_err(&state, EBADF);
    assert!(
        !kernel
            .unimplemented_syscalls()
            .contains_key("mmap(file-backed)")
    );
}

#[test]
fn bsd_madvise_zero_zeroes_pages() {
    let mut kernel = Kernel::new();
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0x8000, 3, MAP_ANON | MAP_PRIVATE, u64::MAX, 0],
    );
    assert_ok(&state, state.x[0]);
    let addr = state.x[0];
    let pattern = vec![0xA5u8; 0x8000];

    // Non-zero advice remains a no-op.
    write_guest(&mut kernel, addr, &pattern);
    for advice in [0u64, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10] {
        let (_, state) = call_bsd(&mut kernel, SYS_MADVISE, &[addr, 0x4000, advice]);
        assert_ok(&state, 0);
        assert_eq!(
            read_bytes_guest(&kernel, addr, 0x4000),
            pattern[..0x4000].to_vec(),
            "advice {advice} should preserve contents"
        );
    }

    // MADV_ZERO (11) zeroes the requested range only; the xzone allocator
    // uses it to clear recycled chunks before handing them to calloc.
    write_guest(&mut kernel, addr, &pattern);
    let (_, state) = call_bsd(&mut kernel, SYS_MADVISE, &[addr, 0x4000, 11]);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, addr, 0x4000), vec![0u8; 0x4000]);
    assert_eq!(
        read_bytes_guest(&kernel, addr + 0x4000, 0x4000),
        pattern[0x4000..].to_vec(),
        "MADV_ZERO should only affect the requested range"
    );

    // Unwritable ranges report ENOTSUP so callers fall back to their own
    // zeroing; overflowing ranges report EINVAL.
    let (_, state) = call_bsd(&mut kernel, SYS_MPROTECT, &[addr, 0x4000, 1]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MADVISE, &[addr, 0x4000, 11]);
    assert_err(&state, ENOTSUP);
    let (_, state) = call_bsd(&mut kernel, SYS_MPROTECT, &[addr, 0x4000, 3]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MADVISE,
        &[u64::MAX - 0x10, 0x4000, 11],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[addr, 0x8000]);
    assert_ok(&state, 0);
}

// ---------------------------------------------------------------------------
// sysctl
// ---------------------------------------------------------------------------

#[test]
fn sysctl_reports_os_and_hardware_identity() {
    let mut kernel = Kernel::new();
    kernel.set_process(1234, 1, "/bin/ls");
    let out = map_scratch(&mut kernel, 0x4000);
    let len_cell = map_scratch(&mut kernel, 0x4000);

    // Size query for kern.ostype: oldp == NULL writes the required length.
    write_guest(&mut kernel, len_cell, &0u64.to_le_bytes());
    let (_, state) = sysctl_call(&mut kernel, &[CTL_KERN, KERN_OSTYPE], 0, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, len_cell), 7); // "Darwin\0"

    // Real read.
    write_guest(&mut kernel, len_cell, &64u64.to_le_bytes());
    let (_, state) = sysctl_call(&mut kernel, &[CTL_KERN, KERN_OSTYPE], out, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, len_cell), 7);
    assert_eq!(read_bytes_guest(&kernel, out, 7), b"Darwin\0");

    // Too-small buffer: prefix copied, ENOMEM, required length reported.
    write_guest(&mut kernel, len_cell, &3u64.to_le_bytes());
    let (_, state) = sysctl_call(&mut kernel, &[CTL_KERN, KERN_OSTYPE], out, len_cell, 0, 0);
    assert_err(&state, ENOMEM);
    assert_eq!(read_u64_guest(&kernel, len_cell), 7);
    assert_eq!(read_bytes_guest(&kernel, out, 3), b"Dar");

    // hw.pagesize = 0x4000, hw.memsize = 8 GiB, hw.ncpu = 1, hw.memsize quad.
    write_guest(&mut kernel, len_cell, &8u64.to_le_bytes());
    let (_, state) = sysctl_call(&mut kernel, &[CTL_HW, HW_PAGESIZE], out, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, out), 0x4000);
    assert_eq!(read_u64_guest(&kernel, len_cell), 4);

    write_guest(&mut kernel, len_cell, &8u64.to_le_bytes());
    let (_, state) = sysctl_call(&mut kernel, &[CTL_HW, HW_MEMSIZE], out, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, out), 8 * 1024 * 1024 * 1024);
    assert_eq!(read_u64_guest(&kernel, len_cell), 8);

    write_guest(&mut kernel, len_cell, &8u64.to_le_bytes());
    let (_, state) = sysctl_call(&mut kernel, &[CTL_HW, HW_NCPU], out, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, out), 1);

    // kern.osversion = "26C62\0" (macOS 27.3 build) and kern.usrstack64.
    write_guest(&mut kernel, len_cell, &64u64.to_le_bytes());
    let (_, state) = sysctl_call(
        &mut kernel,
        &[CTL_KERN, KERN_OSVERSION],
        out,
        len_cell,
        0,
        0,
    );
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, out, 6), b"26C62\0");

    kernel.usrstack = 0x0000_0001_2345_0000;
    write_guest(&mut kernel, len_cell, &8u64.to_le_bytes());
    let (_, state) = sysctl_call(
        &mut kernel,
        &[CTL_KERN, KERN_USRSTACK64],
        out,
        len_cell,
        0,
        0,
    );
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, out), 0x0000_0001_2345_0000);

    // Read-only sysctls reject writes with EPERM.
    let (_, state) = sysctl_call(&mut kernel, &[CTL_KERN, KERN_OSTYPE], out, len_cell, out, 4);
    assert_err(&state, EPERM);

    // Unknown MIB returns ENOENT.
    let (_, state) = sysctl_call(&mut kernel, &[CTL_KERN, 9999], out, len_cell, 0, 0);
    assert_err(&state, ENOENT);

    // Bad namelen and bad pointers.
    let (_, state) = call_bsd(&mut kernel, SYS_SYSCTL, &[out, 1, 0, 0, 0, 0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_SYSCTL, &[0x10, 2, 0, 0, 0, 0]);
    assert_err(&state, EFAULT);
}

#[test]
fn sysctl_by_name_and_name2oid() {
    let mut kernel = Kernel::new();
    let out = map_scratch(&mut kernel, 0x4000);
    let len_cell = map_scratch(&mut kernel, 0x4000);

    // hw.machine -> "arm64\0"; hw.cputype/cpusubtype/cpufamily via 274.
    write_guest(&mut kernel, len_cell, &64u64.to_le_bytes());
    let (_, state) = sysctl_by_name(&mut kernel, "hw.machine", out, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, out, 6), b"arm64\0");

    write_guest(&mut kernel, len_cell, &4u64.to_le_bytes());
    let (_, state) = sysctl_by_name(&mut kernel, "hw.cputype", out, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, out) as i32, CPU_TYPE_ARM64);

    let (_, state) = sysctl_by_name(&mut kernel, "hw.cpusubtype", out, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, out) as i32, CPU_SUBTYPE_ARM64E);

    let (_, state) = sysctl_by_name(&mut kernel, "hw.cpufamily", out, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, out) as i32, CPUFAMILY_ARM_COLL);

    write_guest(&mut kernel, len_cell, &8u64.to_le_bytes());
    let (_, state) = sysctl_by_name(&mut kernel, "hw.tbfrequency", out, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(
        read_u32_guest(&kernel, out),
        timebase::TIMEBASE_FREQUENCY_HZ as u32
    );
    assert_eq!(read_u32_guest(&kernel, out), 24_000_000);

    // kern.osproductversion "27.3\0" and kern.dyld_flags = 0x80 (u64).
    write_guest(&mut kernel, len_cell, &64u64.to_le_bytes());
    let (_, state) = sysctl_by_name(&mut kernel, "kern.osproductversion", out, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, out, 5), b"27.3\0");

    write_guest(&mut kernel, len_cell, &8u64.to_le_bytes());
    let (_, state) = sysctl_by_name(&mut kernel, "kern.dyld_flags", out, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(
        read_u64_guest(&kernel, out),
        DYLD_FLAGS_DISABLE_PAGE_IN_LINKING
    );

    // Unknown name returns ENOENT.
    let (_, state) = sysctl_by_name(&mut kernel, "kern.no_such_sysctl", out, len_cell, 0, 0);
    assert_err(&state, ENOENT);

    // XNU's internal name2oid MIB [0, 3] translates names to numeric MIBs.
    let mib_buf = map_scratch(&mut kernel, 0x4000);
    let name_buf = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, name_buf, b"hw.memsize");
    write_u64_guest(&mut kernel, len_cell, CTL_MAXNAME as u64 * 4);
    let (_, state) = sysctl_call(
        &mut kernel,
        &[0, 3],
        mib_buf,
        len_cell,
        name_buf,
        b"hw.memsize".len() as u64,
    );
    assert_ok(&state, 0);
    let oid_len = read_u64_guest(&kernel, len_cell) / 4;
    assert_eq!(oid_len, 2);
    let oid0 = read_i32_guest(&kernel, mib_buf);
    let oid1 = read_i32_guest(&kernel, mib_buf + 4);
    assert_eq!((oid0, oid1), (CTL_HW, HW_MEMSIZE));

    // The returned MIB is directly usable with sysctl.
    write_guest(&mut kernel, len_cell, &8u64.to_le_bytes());
    let (_, state) = sysctl_call(&mut kernel, &[oid0, oid1], out, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, out), 8 * 1024 * 1024 * 1024);

    // Synthetic OID_AUTO names also round-trip through name2oid.
    write_guest(&mut kernel, name_buf, b"hw.cputype");
    write_u64_guest(&mut kernel, len_cell, CTL_MAXNAME as u64 * 4);
    let (_, state) = sysctl_call(
        &mut kernel,
        &[0, 3],
        mib_buf,
        len_cell,
        name_buf,
        b"hw.cputype".len() as u64,
    );
    assert_ok(&state, 0);
    let oid0 = read_i32_guest(&kernel, mib_buf);
    let oid1 = read_i32_guest(&kernel, mib_buf + 4);
    write_guest(&mut kernel, len_cell, &4u64.to_le_bytes());
    let (_, state) = sysctl_call(&mut kernel, &[oid0, oid1], out, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, out) as i32, CPU_TYPE_ARM64);

    // Unknown name through name2oid is ENOENT.
    write_guest(&mut kernel, name_buf, b"kern.bogus");
    write_u64_guest(&mut kernel, len_cell, CTL_MAXNAME as u64 * 4);
    let (_, state) = sysctl_call(
        &mut kernel,
        &[0, 3],
        mib_buf,
        len_cell,
        name_buf,
        b"kern.bogus".len() as u64,
    );
    assert_err(&state, ENOENT);
}

// ---------------------------------------------------------------------------
// proc_info and csops
// ---------------------------------------------------------------------------

#[test]
fn proc_info_shortbsdinfo_pathinfo_and_taskinfo() {
    let mut kernel = Kernel::new();
    kernel.set_process(4321, 77, "/bin/ls");
    let buf = map_scratch(&mut kernel, 0x4000);

    // PROC_PIDT_SHORTBSDINFO (flavor 13), 64 bytes.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            0,
            PROC_PIDT_SHORTBSDINFO as u64,
            0,
            buf,
            64,
        ],
    );
    assert_ok(&state, 64);
    assert_eq!(read_u32_guest(&kernel, buf), 4321);
    assert_eq!(read_u32_guest(&kernel, buf + 4), 77);
    assert_eq!(read_u32_guest(&kernel, buf + 8), 4321);
    assert_eq!(read_u32_guest(&kernel, buf + 12), SRUN);
    assert_eq!(read_bytes_guest(&kernel, buf + 16, 3), b"ls\0");
    assert_eq!(read_u32_guest(&kernel, buf + 32), PROC_FLAG_LP64);
    assert_eq!(read_u32_guest(&kernel, buf + 36), 501);
    assert_eq!(read_u32_guest(&kernel, buf + 40), 20);
    assert_eq!(read_u32_guest(&kernel, buf + 44), 501);
    assert_eq!(read_u32_guest(&kernel, buf + 48), 20);
    assert_eq!(read_u32_guest(&kernel, buf + 52), 501);
    assert_eq!(read_u32_guest(&kernel, buf + 56), 20);
    assert_eq!(read_u32_guest(&kernel, buf + 60), 0);

    // Explicit pid equal to self works; foreign pid is ESRCH.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            4321,
            PROC_PIDT_SHORTBSDINFO as u64,
            0,
            buf,
            64,
        ],
    );
    assert_ok(&state, 64);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            999,
            PROC_PIDT_SHORTBSDINFO as u64,
            0,
            buf,
            64,
        ],
    );
    assert_err(&state, ESRCH);

    // Buffer size checks.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            0,
            PROC_PIDT_SHORTBSDINFO as u64,
            0,
            buf,
            32,
        ],
    );
    assert_err(&state, ENOMEM);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            0,
            PROC_PIDT_SHORTBSDINFO as u64,
            0,
            0x10,
            64,
        ],
    );
    assert_err(&state, EFAULT);

    // PROC_PIDPATHINFO (flavor 11): 1024..=4096 accepted, zero padded.
    // The return value is the copied path length including the NUL.
    let path_buf = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, path_buf, &[0xaa; 4096]);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            0,
            PROC_PIDPATHINFO as u64,
            0,
            path_buf,
            4096,
        ],
    );
    assert_ok(&state, 8);
    assert_eq!(read_bytes_guest(&kernel, path_buf, 8), b"/bin/ls\0");
    assert!(
        read_bytes_guest(&kernel, path_buf + 8, 64)
            .iter()
            .all(|&b| b == 0)
    );

    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            0,
            PROC_PIDPATHINFO as u64,
            0,
            path_buf,
            1024,
        ],
    );
    assert_ok(&state, 8);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            0,
            PROC_PIDPATHINFO as u64,
            0,
            path_buf,
            512,
        ],
    );
    assert_err(&state, ENOMEM);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            0,
            PROC_PIDPATHINFO as u64,
            0,
            path_buf,
            4097,
        ],
    );
    assert_err(&state, EOVERFLOW);

    // PROC_PIDTASKINFO (flavor 4), 96 bytes.
    let before = kernel.bsd_syscall_count;
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            0,
            PROC_PIDTASKINFO as u64,
            0,
            buf,
            96,
        ],
    );
    assert_ok(&state, 96);
    let virt = read_u64_guest(&kernel, buf);
    assert!(virt >= 0x8000);
    assert_eq!(read_u64_guest(&kernel, buf + 8), virt);
    assert_eq!(read_i32_guest(&kernel, buf + 84), 1); // threadnum
    assert_eq!(read_i32_guest(&kernel, buf + 88), 1); // numrunning
    assert!(read_i32_guest(&kernel, buf + 76) >= before as i32 - 8);

    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[
            PROC_INFO_CALL_PIDINFO as u64,
            0,
            PROC_PIDTASKINFO as u64,
            0,
            buf,
            64,
        ],
    );
    assert_err(&state, ENOMEM);

    // Unknown flavor is EINVAL and counted.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[PROC_INFO_CALL_PIDINFO as u64, 0, 7, 0, buf, 4096],
    );
    assert_err(&state, EINVAL);
    assert_eq!(
        kernel.unimplemented_syscalls().get("proc_info(flavor=7)"),
        Some(&1)
    );

    // Unknown call number is ENOTSUP and counted.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[1, 0, PROC_PIDT_SHORTBSDINFO as u64, 0, buf, 64],
    );
    assert_err(&state, ENOTSUP);
    assert_eq!(
        kernel.unimplemented_syscalls().get("proc_info(callnum=1)"),
        Some(&1)
    );
}

#[test]
fn csops_status_pidoffset_and_cdhash() {
    let mut kernel = Kernel::new();
    kernel.set_process(1234, 1, "/bin/ls");
    let buf = map_scratch(&mut kernel, 0x4000);

    // CS_OPS_STATUS returns CS_VALID | CS_PLATFORM_BINARY by default.
    let (_, state) = call_bsd(&mut kernel, SYS_CSOPS, &[0, CS_OPS_STATUS as u64, buf, 4]);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), CS_VALID | CS_PLATFORM_BINARY);

    // CS_OPS_STATUS with NULL buffer is a query that succeeds without writing.
    let (_, state) = call_bsd(&mut kernel, SYS_CSOPS, &[0, CS_OPS_STATUS as u64, 0, 0]);
    assert_ok(&state, 0);

    // CS_OPS_PIDOFFSET returns 0 (single-slice image).
    write_guest(&mut kernel, buf, &0xffff_ffff_ffff_ffffu64.to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS,
        &[0, CS_OPS_PIDOFFSET as u64, buf, 8],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, buf), 0);

    // CS_OPS_CDHASH writes 20 deterministic bytes; requires usersize 20.
    let hash_a = buf + 0x100;
    let hash_b = buf + 0x200;
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS,
        &[1234, CS_OPS_CDHASH as u64, hash_a, 20],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS,
        &[0, CS_OPS_CDHASH as u64, hash_b, 20],
    );
    assert_ok(&state, 0);
    let a = read_bytes_guest(&kernel, hash_a, 20);
    let b = read_bytes_guest(&kernel, hash_b, 20);
    assert_eq!(a.len(), 20);
    assert_eq!(a, b);
    assert!(a.iter().any(|&x| x != 0));

    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS,
        &[0, CS_OPS_CDHASH as u64, hash_a, 16],
    );
    assert_err(&state, EINVAL);

    // Foreign pid is ESRCH; unsupported op is ENOTSUP and counted.
    let (_, state) = call_bsd(&mut kernel, SYS_CSOPS, &[999, CS_OPS_STATUS as u64, buf, 4]);
    assert_err(&state, ESRCH);
    let (_, state) = call_bsd(&mut kernel, SYS_CSOPS, &[0, 99, buf, 4]);
    assert_err(&state, ENOTSUP);
    assert_eq!(
        kernel.unimplemented_syscalls().get("csops(ops=99)"),
        Some(&1)
    );

    // Bad output pointer is EFAULT.
    let (_, state) = call_bsd(&mut kernel, SYS_CSOPS, &[0, CS_OPS_STATUS as u64, 0x10, 4]);
    assert_err(&state, EFAULT);
}

// ---------------------------------------------------------------------------
// Telemetry no-ops, bridge time, shared region, crash exits
// ---------------------------------------------------------------------------

#[test]
fn telemetry_noops_bridge_time_and_shared_region_probe() {
    let mut kernel = Kernel::new();

    for number in [
        SYS_KDEBUG_TRACE_STRING,
        SYS_KDEBUG_TRACE64,
        SYS_KDEBUG_TRACE,
        SYS_LOG_DATA,
    ] {
        let (_, state) = call_bsd(&mut kernel, number, &[1, 2, 3, 4, 5]);
        assert_ok(&state, 0);
    }

    let (_, state) = call_bsd(&mut kernel, SYS_MEMORYSTATUS_AVAILABLE_MEMORY, &[]);
    assert_ok(&state, AVAILABLE_MEMORY);

    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MACH_BRIDGE_REMOTE_TIME,
        &[0x1234_5678_9abc],
    );
    assert_ok(&state, 0x1234_5678_9abc);

    let (_, state) = call_bsd(&mut kernel, SYS_SHARED_REGION_CHECK_NP, &[0]);
    assert_err(&state, ENOENT);

    // objc_bp_assist_cfg_np is deliberately ENOSYS and counted.
    let (_, state) = call_bsd(&mut kernel, SYS_OBJC_BP_ASSIST_CFG_NP, &[1, 2]);
    assert_err(&state, ENOSYS);
    assert_eq!(
        kernel.unimplemented_syscalls().get("objc_bp_assist_cfg_np"),
        Some(&1)
    );

    // terminate_with_payload needs launchd: EPERM and counted.
    let (_, state) = call_bsd(&mut kernel, SYS_TERMINATE_WITH_PAYLOAD, &[1, 2, 3, 0, 0, 0]);
    assert_err(&state, EPERM);
    assert_eq!(
        kernel
            .unimplemented_syscalls()
            .get("terminate_with_payload"),
        Some(&1)
    );
}

#[test]
fn abort_with_payload_terminates_with_sigabrt_status() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x4000);
    let reason = buf + 0x100;
    write_guest(&mut kernel, reason, b"objc fatal test\0");
    write_guest(&mut kernel, buf, &[0xde, 0xad, 0xbe, 0xef]);

    let (outcome, _) = call_bsd(
        &mut kernel,
        SYS_ABORT_WITH_PAYLOAD,
        &[3, 0x1234, buf, 4, reason, 0],
    );
    assert_eq!(outcome, SyscallOutcome::Exit(EXIT_SIGABRT));
    assert_eq!(EXIT_SIGABRT, 134);

    // Null reason and payload must also terminate cleanly.
    let (outcome, _) = call_bsd(&mut kernel, SYS_ABORT_WITH_PAYLOAD, &[0, 0, 0, 0, 0, 0]);
    assert_eq!(outcome, SyscallOutcome::Exit(134));
}

#[test]
fn os_fault_with_payload_terminates_with_sigsegv_status() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, buf, b"fault reason\0");
    let (outcome, _) = call_bsd(
        &mut kernel,
        SYS_OS_FAULT_WITH_PAYLOAD,
        &[1, 0x2a, buf, 0, buf, 0],
    );
    assert_eq!(outcome, SyscallOutcome::Exit(EXIT_SIGSEGV));
    assert_eq!(EXIT_SIGSEGV, 139);
}

// ---------------------------------------------------------------------------
// Mach IPC: messages, rights, vouchers
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn write_header(
    kernel: &mut Kernel,
    addr: u64,
    bits: u32,
    size: u32,
    remote: u32,
    local: u32,
    voucher: u32,
    id: i32,
) {
    let mut header = [0u8; 24];
    header[0..4].copy_from_slice(&bits.to_le_bytes());
    header[4..8].copy_from_slice(&size.to_le_bytes());
    header[8..12].copy_from_slice(&remote.to_le_bytes());
    header[12..16].copy_from_slice(&local.to_le_bytes());
    header[16..20].copy_from_slice(&voucher.to_le_bytes());
    header[20..24].copy_from_slice(&id.to_le_bytes());
    write_guest(kernel, addr, &header);
}

#[test]
fn mach_msg_send_receive_roundtrip_and_errors() {
    let mut kernel = Kernel::new();
    let task = TASK_SELF_PORT as u64;
    let cell = map_scratch(&mut kernel, 0x4000);

    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_ALLOCATE,
        &[task, MACH_PORT_RIGHT_RECEIVE as u64, cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let port = read_u32_guest(&kernel, cell);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_INSERT_RIGHT,
        &[
            task,
            port as u64,
            port as u64,
            MACH_MSG_TYPE_MAKE_SEND as u64,
        ],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let (_, state) = call_mach(&mut kernel, MACH_PORT_TYPE, &[task, port as u64, cell]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, cell), MACH_PORT_TYPE_SEND_RECEIVE);

    let msg = map_scratch(&mut kernel, 0x4000);
    let rcv = map_scratch(&mut kernel, 0x4000);
    let size = 40u32;
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        size,
        port,
        0,
        0,
        4242,
    );
    write_guest(&mut kernel, msg + 24, b"body1234");

    // Simple send.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG, size as u64, 0, 0, 0, 0],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert!(!state.carry());

    // Receive: header ports are swapped on copyout and a trailing format-0
    // trailer is written when the buffer has room.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, (size + 8) as u64, port as u64, 0, 0],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    let rbits = read_u32_guest(&kernel, rcv);
    assert_eq!(rbits & MACH_MSGH_BITS_REMOTE_MASK, 0);
    assert_eq!(
        (rbits & MACH_MSGH_BITS_LOCAL_MASK) >> 8,
        MACH_MSG_TYPE_MOVE_SEND
    );
    assert_eq!(read_u32_guest(&kernel, rcv + 4), size);
    assert_eq!(read_u32_guest(&kernel, rcv + 8), 0); // original local port
    assert_eq!(read_u32_guest(&kernel, rcv + 12), port);
    assert_eq!(read_i32_guest(&kernel, rcv + 20), 4242);
    assert_eq!(read_bytes_guest(&kernel, rcv + 24, 8), b"body1234");
    // mach_msg_trailer_t { type = 0, size = 8 }.
    assert_eq!(read_u32_guest(&kernel, rcv + 40), 0);
    assert_eq!(read_u32_guest(&kernel, rcv + 44), 8);

    // Invalid destination / memory / size.
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        size,
        0x7777,
        0,
        0,
        1,
    );
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG, size as u64, 0, 0, 0, 0],
    );
    assert_eq!(state.x[0], MACH_SEND_INVALID_DEST);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[0, MACH_SEND_MSG, size as u64, 0, 0, 0, 0],
    );
    assert_eq!(state.x[0], MACH_SEND_INVALID_MEMORY);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG, 16, 0, 0, 0, 0],
    );
    assert_eq!(state.x[0], MACH_SEND_MSG_TOO_SMALL);

    // Empty receive and invalid receive name.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 128, port as u64, 0, 0],
    );
    assert_eq!(state.x[0], MACH_RCV_TIMED_OUT);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 128, 0x7777, 0, 0],
    );
    assert_eq!(state.x[0], MACH_RCV_INVALID_NAME);

    // RCV_LARGE leaves a too-large message queued; without it the message is
    // dropped.
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        size,
        port,
        0,
        0,
        77,
    );
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG, size as u64, 0, 0, 0, 0],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG | MACH_RCV_LARGE, 0, 16, port as u64, 0, 0],
    );
    assert_eq!(state.x[0], MACH_RCV_TOO_LARGE);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, (size + 8) as u64, port as u64, 0, 0],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32_guest(&kernel, rcv + 20), 77);

    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        size,
        port,
        0,
        0,
        78,
    );
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG, size as u64, 0, 0, 0, 0],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 16, port as u64, 0, 0],
    );
    assert_eq!(state.x[0], MACH_RCV_TOO_LARGE);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, (size + 8) as u64, port as u64, 0, 0],
    );
    assert_eq!(state.x[0], MACH_RCV_TIMED_OUT);

    // mach_msg_overwrite writes the received message into a separate buffer.
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        size,
        port,
        0,
        0,
        99,
    );
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG, size as u64, 0, 0, 0, 0],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    let overwrite = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_OVERWRITE_TRAP,
        &[
            msg,
            MACH_RCV_MSG,
            0,
            (size + 8) as u64,
            port as u64,
            0,
            0,
            overwrite,
        ],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32_guest(&kernel, overwrite + 20), 99);
}

#[test]
fn mach_reply_ports_send_and_receive_roundtrip() {
    let mut kernel = Kernel::new();
    let task = TASK_SELF_PORT as u64;
    let cell = map_scratch(&mut kernel, 0x4000);

    // mach_reply_port returns a receive-only port; special reply port returns
    // receive+send.
    let (_, state) = call_mach(&mut kernel, MACH_REPLY_PORT, &[]);
    let reply = state.x[0] as u32;
    assert!(kernel.ports.is_valid(reply));
    let (_, state) = call_mach(&mut kernel, MACH_PORT_TYPE, &[task, reply as u64, cell]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, cell), MACH_PORT_TYPE_RECEIVE);

    let (_, state) = call_mach(&mut kernel, MACH_THREAD_GET_SPECIAL_REPLY_PORT, &[]);
    let special = state.x[0] as u32;
    assert!(kernel.ports.is_valid(special));
    let (_, state) = call_mach(&mut kernel, MACH_PORT_TYPE, &[task, special as u64, cell]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, cell), MACH_PORT_TYPE_SEND_RECEIVE);

    // A destination port with receive+send.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_ALLOCATE,
        &[task, MACH_PORT_RIGHT_RECEIVE as u64, cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let dest = read_u32_guest(&kernel, cell);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_INSERT_RIGHT,
        &[
            task,
            dest as u64,
            dest as u64,
            MACH_MSG_TYPE_MAKE_SEND as u64,
        ],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);

    let msg = map_scratch(&mut kernel, 0x4000);
    let rcv = map_scratch(&mut kernel, 0x4000);
    let size = 32u32;
    let bits = MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8);
    write_header(&mut kernel, msg, bits, size, dest, reply, 0, 501);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG, size as u64, 0, 0, 0, 0],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    // Receive on dest; the reply port appears in msgh_remote_port.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, (size + 8) as u64, dest as u64, 0, 0],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    let recv_reply = read_u32_guest(&kernel, rcv + 8);
    assert_ne!(recv_reply, reply, "reply right is materialized fresh");
    assert!(kernel.ports.has_send_once(recv_reply));
    assert_eq!(
        read_u32_guest(&kernel, rcv) & MACH_MSGH_BITS_REMOTE_MASK,
        MACH_MSG_TYPE_MOVE_SEND_ONCE
    );

    // Send a reply to the reply port (the kernel-created send-once right).
    let reply_buf = map_scratch(&mut kernel, 0x4000);
    write_header(
        &mut kernel,
        reply_buf,
        MACH_MSG_TYPE_MOVE_SEND_ONCE,
        32,
        recv_reply,
        0,
        0,
        502,
    );
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[reply_buf, MACH_SEND_MSG, 32, 0, 0, 0, 0],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 40, reply as u64, 0, 0],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32_guest(&kernel, rcv + 20), 502);
}

#[test]
fn mach_construct_vouchers_and_mach_msg2() {
    let mut kernel = Kernel::new();
    let task = TASK_SELF_PORT as u64;
    let cell = map_scratch(&mut kernel, 0x4000);

    // construct with MPO_INSERT_SEND_RIGHT + MPO_QLIMIT.
    let opts = map_scratch(&mut kernel, 0x4000);
    write_guest(
        &mut kernel,
        opts,
        &(MPO_INSERT_SEND_RIGHT | MPO_QLIMIT).to_le_bytes(),
    );
    write_guest(&mut kernel, opts + 4, &2u32.to_le_bytes());
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_CONSTRUCT,
        &[task, opts, 0xfeed, cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let constructed = read_u32_guest(&kernel, cell);
    assert!(kernel.ports.is_valid(constructed));
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_TYPE,
        &[task, constructed as u64, cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, cell), MACH_PORT_TYPE_SEND_RECEIVE);

    // Port set membership.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_ALLOCATE,
        &[task, MACH_PORT_RIGHT_PORT_SET as u64, cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let pset = read_u32_guest(&kernel, cell);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_INSERT_MEMBER,
        &[task, constructed as u64, pset as u64],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_MOVE_MEMBER,
        &[task, constructed as u64, 0],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);

    // host_create_mach_voucher_trap (-70).
    let recipes = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, recipes, &[0u8; 16]);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_HOST_CREATE_VOUCHER,
        &[HOST_SELF_PORT as u64, recipes, 16, cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let voucher = read_u32_guest(&kernel, cell);
    assert!(kernel.ports.is_valid(voucher));
    assert!(kernel.ports.is_voucher(voucher));
    let (_, state) = call_mach(&mut kernel, MACH_PORT_TYPE, &[task, voucher as u64, cell]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, cell), MACH_PORT_TYPE_SEND);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_MOD_REFS,
        &[task, voucher as u64, MACH_PORT_RIGHT_SEND as u64, 1],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);

    // Voucher trap validation.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_HOST_CREATE_VOUCHER,
        &[0x7777, recipes, 16, cell],
    );
    assert_eq!(state.x[0], MACH_SEND_INVALID_DEST);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_HOST_CREATE_VOUCHER,
        &[HOST_SELF_PORT as u64, recipes, (-1i64) as u64, cell],
    );
    assert_eq!(state.x[0], KERN_INVALID_ARGUMENT);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_HOST_CREATE_VOUCHER,
        &[HOST_SELF_PORT as u64, recipes, 6000, cell],
    );
    assert_eq!(state.x[0] as i32, MIG_ARRAY_TOO_LARGE);

    // mach_voucher_extract_attr_recipe (-72): synthetic voucher has size 0.
    let size_cell = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, size_cell, &64u32.to_le_bytes());
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VOUCHER_EXTRACT_ATTR_RECIPE,
        &[voucher as u64, 7, recipes, size_cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, size_cell), 0);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_VOUCHER_EXTRACT_ATTR_RECIPE,
        &[0x7777, 7, recipes, size_cell],
    );
    assert_eq!(state.x[0], MACH_SEND_INVALID_DEST);

    // mach_msg2_trap normal send using packed header fields.
    let msg = map_scratch(&mut kernel, 0x4000);
    let rcv = map_scratch(&mut kernel, 0x4000);
    let size = 32u32;
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        size,
        constructed,
        0,
        0,
        601,
    );
    let x2 = ((size as u64) << 32) | u64::from(MACH_MSG_TYPE_COPY_SEND);
    let x3 = constructed as u64;
    let x4 = 601u64 << 32;
    let x5 = (constructed as u64) << 32; // rcv_name = constructed, desc_count 0
    let x6 = 0u64; // rcv_size
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG2_TRAP,
        &[
            msg,
            MACH_SEND_MSG | MACH64_SEND_MQ_CALL,
            x2,
            x3,
            x4,
            x5,
            x6,
            0,
        ],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[
            rcv,
            MACH_RCV_MSG,
            0,
            (size + 8) as u64,
            constructed as u64,
            0,
            0,
        ],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32_guest(&kernel, rcv + 20), 601);

    // mach_msg2 kobject call id 412 (host_get_special_port) returns a port
    // descriptor for HOST_PORT.
    let kbuf = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, kbuf, &[0u8; 0x100]);
    write_guest(&mut kernel, kbuf + 28, &1u8.to_le_bytes()); // NDR int_rep
    write_guest(&mut kernel, kbuf + 32, &(-1i32).to_le_bytes()); // node
    write_guest(&mut kernel, kbuf + 36, &1u32.to_le_bytes()); // HOST_PORT
    let bits = MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8);
    let x2 = (40u64 << 32) | u64::from(bits);
    let x3 = u64::from(HOST_SELF_PORT);
    let x4 = 412u64 << 32;
    let x6 = 48u64;
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG2_TRAP,
        &[
            kbuf,
            MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL,
            x2,
            x3,
            x4,
            0,
            x6,
            0,
        ],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, kbuf), 0x8000_0012);
    assert_eq!(read_u32_guest(&kernel, kbuf + 4), 40);
    assert_eq!(read_i32_guest(&kernel, kbuf + 20), 512);
    assert_eq!(read_u32_guest(&kernel, kbuf + 24), 1);
    assert_eq!(read_u32_guest(&kernel, kbuf + 28), HOST_SELF_PORT);
    assert_eq!(read_u32_guest(&kernel, kbuf + 36), 17u32 << 16);

    // mach_msg2 kobject call id 222 (host_create_mach_voucher).
    write_guest(&mut kernel, kbuf, &[0u8; 0x100]);
    let x4 = 222u64 << 32;
    let x2 = (40u64 << 32) | u64::from(bits);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG2_TRAP,
        &[
            kbuf,
            MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL,
            x2,
            x3,
            x4,
            0,
            x6,
            0,
        ],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32_guest(&kernel, kbuf + 20), 322);
    let voucher2 = read_u32_guest(&kernel, kbuf + 28);
    assert!(kernel.ports.is_voucher(voucher2));
    assert_eq!(kernel.unimplemented_total(), 0);
}

#[test]
fn unimplemented_calls_are_counted_with_stable_names() {
    let mut kernel = Kernel::new();

    let (_, state) = call_bsd(&mut kernel, 999, &[]);
    assert_err(&state, ENOSYS);
    let (_, state) = call_bsd(&mut kernel, 999, &[]);
    assert_err(&state, ENOSYS);
    assert_eq!(kernel.unimplemented_syscalls().get("bsd#999"), Some(&2));

    // Known-but-unimplemented BSD names use the canonical syscall name.
    for (num, name) in [
        (5u16, "open"),
        (6, "close"),
        (54, "ioctl"),
        (51, "acct"),
    ] {
        let (_, state) = call_bsd(&mut kernel, num, &[]);
        assert_err(&state, ENOSYS);
        assert_eq!(
            kernel.unimplemented_syscalls().get(name),
            Some(&1),
            "missing counter for {name}"
        );
        assert_eq!(
            kernel.last_unimplemented().map(|c| c.name.as_str()),
            Some(name)
        );
    }

    // Known-but-unimplemented Mach traps use canonical trap names.
    for (trap, name) in [
        (
            MACH_CLOCK_SLEEP_TRAP,
            "clock_sleep_trap",
        ),
        (MACH_IOKIT_USER_CLIENT, "iokit_user_client_trap"),
    ] {
        let (_, state) = call_mach(&mut kernel, trap, &[0; 8]);
        assert_eq!(state.x[0], KERN_INVALID_ARGUMENT);
        assert!(!state.carry());
        assert_eq!(kernel.unimplemented_syscalls().get(name), Some(&1));
    }

    // map_with_linking_np now fails cleanly with EINVAL (no ENOSYS count).
    let (_, state) = call_bsd(&mut kernel, SYS_MAP_WITH_LINKING_NP, &[]);
    assert_err(&state, EINVAL);
    assert!(!kernel.unimplemented_syscalls().contains_key("map_with_linking_np"));

    let report = kernel.format_unimplemented_report();
    assert!(report.contains("open: 1\n"));
    assert!(report.contains("bsd#999: 2\n"));
    assert!(kernel.unimplemented_total() >= 7);
}

// ---------------------------------------------------------------------------
// Console read/write and exit (M1 behavior preserved)
// ---------------------------------------------------------------------------

#[test]
fn console_io_errors_and_exit_outcome() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, buf, b"hello");

    // fd 1/2 are stdout/stderr; other fds are EBADF (VFS not present yet).
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[7, buf, 5]);
    assert_err(&state, EBADF);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[3, buf, 5]);
    assert_err(&state, EBADF);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[0, 0x10, 5]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[1, 0, 0]);
    assert_ok(&state, 0);

    let (outcome, _) = call_bsd(&mut kernel, SYS_EXIT, &[42]);
    assert_eq!(outcome, SyscallOutcome::Exit(42));
}

// ---------------------------------------------------------------------------
// VFS-backed file syscalls (M2)
// ---------------------------------------------------------------------------

use macsandbox_vfs::abi as vabi;

static VFS_TEST_NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct VfsTree {
    root: std::path::PathBuf,
}

impl VfsTree {
    fn new() -> Self {
        let id = VFS_TEST_NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-kernel-vfs-test-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create temp root");
        Self { root }
    }

    fn write(&self, rel: &str, data: &[u8]) {
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(p, data).expect("write temp file");
    }

    fn mkdir(&self, rel: &str) {
        std::fs::create_dir_all(self.root.join(rel)).expect("create temp dir");
    }

    fn kernel(&self) -> Kernel {
        Kernel::with_vfs(Vfs::new(self.root.clone()))
    }
}

impl Drop for VfsTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn put_cstr(kernel: &mut Kernel, bytes: &[u8]) -> u64 {
    let addr = map_scratch(kernel, 0x4000);
    let mut data = bytes.to_vec();
    data.push(0);
    write_guest(kernel, addr, &data);
    addr
}

fn read_stat64_guest(kernel: &Kernel, addr: u64) -> vabi::Stat64 {
    let bytes = read_bytes_guest(kernel, addr, vabi::STAT64_SIZE);
    vabi::Stat64::decode(&bytes).expect("decode stat64")
}

/// Parses packed LP64 Darwin `struct dirent` records, validating each
/// record's length/termination.
fn parse_dirents_simple(bytes: &[u8]) -> Vec<(u64, u64, u8, String)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let rec = &bytes[off..];
        assert!(rec.len() >= 24, "dirent header");
        let ino = u64::from_le_bytes(rec[0..8].try_into().unwrap());
        let seekoff = u64::from_le_bytes(rec[8..16].try_into().unwrap());
        let reclen = u16::from_le_bytes([rec[16], rec[17]]) as usize;
        let namlen = u16::from_le_bytes([rec[18], rec[19]]) as usize;
        let dtype = rec[20];
        assert_eq!(reclen, vabi::dirent64_reclen(namlen));
        assert!(reclen <= rec.len());
        assert_eq!(rec[21 + namlen], 0);
        let name = String::from_utf8(rec[21..21 + namlen].to_vec()).unwrap();
        out.push((ino, seekoff, dtype, name));
        off += reclen;
    }
    assert_eq!(off, bytes.len());
    out
}

#[test]
fn vfs_open_read_pread_lseek_stat_fcntl_dup_close() {
    let tree = VfsTree::new();
    tree.write("hello.txt", b"hello vfs!");
    tree.mkdir("sub");
    tree.write("sub/inner.txt", b"inner-data");
    let mut kernel = tree.kernel();

    // open(5) with O_CLOEXEC.
    let path = put_cstr(&mut kernel, b"/hello.txt");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[path, (vabi::O_RDONLY | vabi::O_CLOEXEC) as u64, 0],
    );
    assert_ok(&state, 3);
    kernel.memory.unmap(path, 0x4000).unwrap();

    // read(3) then pread(153): pread leaves the offset untouched.
    let buf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[3, buf, 5]);
    assert_ok(&state, 5);
    assert_eq!(read_bytes_guest(&kernel, buf, 5), b"hello");

    let (_, state) = call_bsd(&mut kernel, SYS_PREAD, &[3, buf, 4, 6]);
    assert_ok(&state, 4);
    assert_eq!(read_bytes_guest(&kernel, buf, 4), b"vfs!");
    let (_, state) = call_bsd(&mut kernel, SYS_READ_NOCANCEL, &[3, buf, 100]);
    assert_ok(&state, 5);
    assert_eq!(read_bytes_guest(&kernel, buf, 5), b" vfs!");
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[3, buf, 10]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_PREAD, &[3, buf, 4, (-1i64) as u64]);
    assert_err(&state, EINVAL);

    // lseek(199).
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[3, 0, vabi::SEEK_SET as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[3, 6, vabi::SEEK_CUR as u64]);
    assert_ok(&state, 6);
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[3, 0, vabi::SEEK_END as u64]);
    assert_ok(&state, 10);
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[3, 0, 99]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[3, (-100i64) as u64, 0]);
    assert_err(&state, EINVAL);

    // fstat(189), fstat64(339), stat(188), stat64(338), lstat(190/340).
    let statbuf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT64, &[3, statbuf]);
    assert_ok(&state, 0);
    let fst = read_stat64_guest(&kernel, statbuf);
    assert_eq!(fst.st_mode & vabi::S_IFMT, vabi::S_IFREG);
    assert_eq!(fst.st_size, 10);
    assert_eq!(fst.st_blocks, 1);
    assert_eq!(fst.st_blksize, 4096);
    assert_eq!(fst.st_ino, macsandbox_vfs::inode_of("/hello.txt"));
    assert_eq!(fst.st_uid, 0);

    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT, &[3, statbuf]);
    assert_ok(&state, 0);
    assert_eq!(read_stat64_guest(&kernel, statbuf).st_ino, fst.st_ino);

    let path = put_cstr(&mut kernel, b"/hello.txt");
    for number in [SYS_STAT, SYS_STAT64, SYS_LSTAT, SYS_LSTAT64] {
        write_guest(&mut kernel, statbuf, &[0xAAu8; vabi::STAT64_SIZE]);
        let (_, state) = call_bsd(&mut kernel, number, &[path, statbuf]);
        assert_ok(&state, 0);
        let st = read_stat64_guest(&kernel, statbuf);
        assert_eq!(st.st_ino, fst.st_ino, "syscall {number}");
        assert_eq!(st.st_mode, fst.st_mode, "syscall {number}");
        assert_eq!(st.st_size, 10, "syscall {number}");
    }
    kernel.memory.unmap(path, 0x4000).unwrap();

    // stat on a missing file / unmapped path or stat buffer.
    let path = put_cstr(&mut kernel, b"/missing");
    let (_, state) = call_bsd(&mut kernel, SYS_STAT64, &[path, statbuf]);
    assert_err(&state, ENOENT);
    let (_, state) = call_bsd(&mut kernel, SYS_STAT64, &[0x10, statbuf]);
    assert_err(&state, EFAULT);
    let good = put_cstr(&mut kernel, b"/hello.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_STAT64, &[good, 0x10]);
    assert_err(&state, EFAULT);
    kernel.memory.unmap(good, 0x4000).unwrap();
    kernel.memory.unmap(path, 0x4000).unwrap();

    // fstatat(469) / fstatat64(470) relative to AT_FDCWD and a dirfd.
    let sub_path = put_cstr(&mut kernel, b"/sub");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[sub_path, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    );
    assert_ok(&state, 4);
    kernel.memory.unmap(sub_path, 0x4000).unwrap();
    let rel = put_cstr(&mut kernel, b"inner.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_FSTATAT64, &[4, rel, statbuf, 0]);
    assert_ok(&state, 0);
    let inner = read_stat64_guest(&kernel, statbuf);
    assert_eq!(inner.st_ino, macsandbox_vfs::inode_of("/sub/inner.txt"));
    assert_eq!(inner.st_size, 10);
    kernel.memory.unmap(rel, 0x4000).unwrap();
    // AT_FDCWD resolves against the cwd ("/"), where hello.txt lives.
    let hello_rel = put_cstr(&mut kernel, b"hello.txt");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FSTATAT,
        &[(-2i64) as u64, hello_rel, statbuf, 0],
    );
    assert_ok(&state, 0);
    assert_eq!(read_stat64_guest(&kernel, statbuf).st_ino, fst.st_ino);
    kernel.memory.unmap(hello_rel, 0x4000).unwrap();
    let abs = put_cstr(&mut kernel, b"/hello.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_FSTATAT64, &[4, abs, statbuf, 0]);
    assert_ok(&state, 0);
    assert_eq!(read_stat64_guest(&kernel, statbuf).st_ino, fst.st_ino);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FSTATAT64,
        &[4, abs, statbuf, vabi::AT_FDONLY as u64],
    );
    assert_ok(&state, 0);
    assert_eq!(
        read_stat64_guest(&kernel, statbuf).st_ino,
        macsandbox_vfs::inode_of("/sub")
    );
    kernel.memory.unmap(abs, 0x4000).unwrap();
    let (_, state) = call_bsd(&mut kernel, SYS_FSTATAT64, &[99, 0x10, 0x10, 0]);
    assert_err(&state, EFAULT);
    let some_rel = put_cstr(&mut kernel, b"hello.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_FSTATAT64, &[99, some_rel, statbuf, 0]);
    assert_err(&state, EBADF);
    kernel.memory.unmap(some_rel, 0x4000).unwrap();

    // fcntl(92): F_GETFD / F_SETFD / F_GETFL / F_SETFL.
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[3, vabi::F_GETFD as u64, 0]);
    assert_ok(&state, vabi::FD_CLOEXEC as u64);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[3, vabi::F_SETFD as u64, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[3, vabi::F_GETFD as u64, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[3, vabi::F_GETFL as u64, 0]);
    assert_ok(&state, vabi::O_RDONLY as u64);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[3, vabi::F_SETFL as u64, vabi::O_NONBLOCK as u64],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[3, vabi::F_GETFL as u64, 0]);
    assert_ok(&state, vabi::O_NONBLOCK as u64);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[3, vabi::F_SETFL as u64, 0]);
    assert_ok(&state, 0);

    // Advisory locking succeeds; F_GETLK reports F_UNLCK.
    let mut lock_req = [0u8; 24];
    lock_req[20..22].copy_from_slice(&1i16.to_le_bytes()); // l_type = F_RDLCK
    write_guest(&mut kernel, statbuf, &lock_req);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[3, vabi::F_SETLK as u64, statbuf]);
    assert_ok(&state, 0);
    write_guest(&mut kernel, statbuf, &lock_req);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[3, vabi::F_GETLK as u64, statbuf]);
    assert_ok(&state, 0);
    let lock = read_bytes_guest(&kernel, statbuf, 24);
    assert_eq!(&lock[20..22], &2i16.to_le_bytes()); // l_type = F_UNLCK
    assert!(lock[..20].iter().all(|&b| b == 0));
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[3, vabi::F_GETLK as u64, 0x10]);
    assert_err(&state, EFAULT);

    // F_GETPATH writes the NUL-terminated resolved path.
    let pathbuf = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, pathbuf, &[0xAAu8; 32]);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[3, vabi::F_GETPATH as u64, pathbuf],
    );
    assert_ok(&state, 0);
    let got = read_bytes_guest(&kernel, pathbuf, 11);
    assert_eq!(&got, b"/hello.txt\0");
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[3, vabi::F_GETPATH as u64, 0x10]);
    assert_err(&state, EFAULT);
    kernel.memory.unmap(pathbuf, 0x4000).unwrap();

    // Bad fcntl arguments / descriptors.
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[3, 9999, 0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[3, vabi::F_DUPFD as u64, (-1i64) as u64],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[99, vabi::F_GETFD as u64, 0]);
    assert_err(&state, EBADF);

    // F_DUPFD / F_DUPFD_CLOEXEC, dup(41), dup2(90) share the offset.
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[3, vabi::F_DUPFD as u64, 10]);
    assert_ok(&state, 10);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL_NOCANCEL,
        &[3, vabi::F_DUPFD_CLOEXEC as u64, 11],
    );
    assert_ok(&state, 11);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[11, vabi::F_GETFD as u64, 0]);
    assert_ok(&state, vabi::FD_CLOEXEC as u64);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[10, vabi::F_GETFD as u64, 0]);
    assert_ok(&state, 0);

    let (_, state) = call_bsd(&mut kernel, SYS_DUP, &[3]);
    assert_ok(&state, 5); // 3 and 4 are in use; lowest free is 5
    let (_, state) = call_bsd(&mut kernel, SYS_DUP2, &[5, 20]);
    assert_ok(&state, 20);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[5, vabi::F_GETFD as u64, 0]);
    assert_ok(&state, 0);

    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[3, 0, vabi::SEEK_SET as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[3, buf, 1]);
    assert_ok(&state, 1);
    assert_eq!(read_bytes_guest(&kernel, buf, 1), b"h");
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[5, buf, 1]);
    assert_ok(&state, 1);
    assert_eq!(read_bytes_guest(&kernel, buf, 1), b"e");
    let (_, state) = call_bsd(&mut kernel, SYS_PREAD, &[20, buf, 1, 0]);
    assert_ok(&state, 1);
    assert_eq!(read_bytes_guest(&kernel, buf, 1), b"h");
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[20, buf, 1]);
    assert_ok(&state, 1);
    assert_eq!(read_bytes_guest(&kernel, buf, 1), b"l");

    // fsync(95) / fsync_nocancel(408) succeed on open read-only descriptors.
    let (_, state) = call_bsd(&mut kernel, SYS_FSYNC, &[3]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_FSYNC_NOCANCEL, &[20]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_FSYNC, &[99]);
    assert_err(&state, EBADF);

    // close(6) / close_nocancel(399); dup shares the description, so the
    // file stays open until the last descriptor closes.
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[3]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[3]);
    assert_err(&state, EBADF);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[3, buf, 4]);
    assert_err(&state, EBADF);
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT, &[3, statbuf]);
    assert_err(&state, EBADF);
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT, &[20, statbuf]);
    assert_ok(&state, 0);
    assert_eq!(read_stat64_guest(&kernel, statbuf).st_size, 10);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE_NOCANCEL, &[20]);
    assert_ok(&state, 0);

    // Read-only tree: writes fail cleanly; zero-length read/write still
    // validates the descriptor.
    let path = put_cstr(&mut kernel, b"/hello.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[path, vabi::O_WRONLY as u64, 0]);
    assert_err(&state, EROFS);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[path, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    );
    assert_err(&state, ENOTDIR);
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[path, vabi::O_RDONLY as u64, 0]);
    assert_ok(&state, 3);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[3, buf, 4]);
    assert_err(&state, EBADF);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[3, 0x10, 4]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[3, buf, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[3]);
    assert_ok(&state, 0);

    // Overlong guest path string -> ENAMETOOLONG; NULL path -> EFAULT.
    let long = put_cstr(&mut kernel, &vec![b'a'; 1100]);
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[long, 0, 0]);
    assert_err(&state, ENAMETOOLONG);
    kernel.memory.unmap(long, 0x4000).unwrap();
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[0, 0, 0]);
    assert_err(&state, EFAULT);
    kernel.memory.unmap(path, 0x4000).unwrap();
    kernel.memory.unmap(buf, 0x4000).unwrap();
    kernel.memory.unmap(statbuf, 0x4000).unwrap();
}

#[test]
fn vfs_directories_openat_chdir_links_access_devices() {
    let tree = VfsTree::new();
    tree.write("hello.txt", b"hello vfs!");
    tree.mkdir("sub");
    tree.write("sub/inner.txt", b"inner-data");
    tree.write("sub/second.txt", b"second");
    tree.write("softdir", b"/sub"); // flattened-symlink fallback
    let mut kernel = tree.kernel();

    let dir_path = put_cstr(&mut kernel, b"/sub");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[dir_path, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    );
    assert_ok(&state, 3);
    kernel.memory.unmap(dir_path, 0x4000).unwrap();

    // getdirentries64(344) with an extended (>= 1024) buffer.
    let dirbuf = map_scratch(&mut kernel, 0x4000);
    let pos_ptr = dirbuf + 0x2000;
    let bufsize = 2048usize;
    write_guest(&mut kernel, dirbuf, &vec![0xAAu8; bufsize]);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETDIRENTRIES64,
        &[3, dirbuf, bufsize as u64, pos_ptr],
    );
    let bytesread = state.x[0] as usize;
    assert!(!state.carry());
    assert!(bytesread > 0 && bytesread < bufsize - 4);
    assert_eq!(read_u64_guest(&kernel, pos_ptr), 0);
    let entries = parse_dirents_simple(&read_bytes_guest(&kernel, dirbuf, bytesread));
    let names: Vec<&str> = entries.iter().map(|e| e.3.as_str()).collect();
    assert_eq!(names, vec![".", "..", "inner.txt", "second.txt"]);
    assert_eq!(entries[0].0, macsandbox_vfs::inode_of("/sub"));
    assert_eq!(entries[1].0, macsandbox_vfs::inode_of("/"));
    assert_eq!(entries[2].0, macsandbox_vfs::inode_of("/sub/inner.txt"));
    assert_eq!(entries[2].1, 3);
    assert_eq!(entries[2].2, vabi::DT_REG);
    // Extended trailing flags: EOF set on the final call.
    assert_eq!(
        read_u32_guest(&kernel, dirbuf + (bufsize - 4) as u64),
        vabi::GETDIRENTRIES64_EOF
    );

    // Second call at EOF: 0 bytes, EOF flag still set, position = 4.
    write_guest(&mut kernel, dirbuf, &vec![0xAAu8; bufsize]);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETDIRENTRIES64,
        &[3, dirbuf, bufsize as u64, pos_ptr],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, pos_ptr), 4);
    assert_eq!(
        read_u32_guest(&kernel, dirbuf + (bufsize - 4) as u64),
        vabi::GETDIRENTRIES64_EOF
    );

    // lseek(199) rewinds the directory cookie stream.
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[3, 0, vabi::SEEK_SET as u64]);
    assert_ok(&state, 0);

    // Legacy getdirentries(196): same dirent records, basep gets the start
    // cookie, and the trailing 4 bytes are not touched.
    let basep = dirbuf + 0x2400;
    write_guest(&mut kernel, dirbuf, &vec![0xAAu8; bufsize]);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETDIRENTRIES,
        &[3, dirbuf, bufsize as u64, basep],
    );
    let legacy_len = state.x[0] as usize;
    assert!(!state.carry());
    assert_eq!(legacy_len, bytesread);
    assert_eq!(read_u64_guest(&kernel, basep), 0);
    let legacy_entries = parse_dirents_simple(&read_bytes_guest(&kernel, dirbuf, legacy_len));
    assert_eq!(legacy_entries.len(), 4);
    assert_eq!(
        read_bytes_guest(&kernel, dirbuf + (bufsize - 4) as u64, 4),
        [0xAAu8; 4]
    );

    // Small buffer: only whole records; invalid position pointer -> EFAULT.
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[3, 0, vabi::SEEK_SET as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_GETDIRENTRIES64, &[3, dirbuf, 64, pos_ptr]);
    let partial = state.x[0] as usize;
    assert!(!state.carry());
    assert!(partial > 0 && partial <= 64 && partial.is_multiple_of(8));
    assert!(!parse_dirents_simple(&read_bytes_guest(&kernel, dirbuf, partial)).is_empty());
    let (_, state) = call_bsd(&mut kernel, SYS_GETDIRENTRIES64, &[3, 0x10, 64, pos_ptr]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_GETDIRENTRIES64, &[3, dirbuf, 64, 0x10]);
    assert_err(&state, EFAULT);

    // Non-directory fd: EINVAL; bad fd: EBADF.
    let hello = put_cstr(&mut kernel, b"/hello.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[hello, vabi::O_RDONLY as u64, 0]);
    assert_ok(&state, 4);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETDIRENTRIES64,
        &[4, dirbuf, 2048, pos_ptr],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETDIRENTRIES64,
        &[99, dirbuf, 2048, pos_ptr],
    );
    assert_err(&state, EBADF);
    kernel.memory.unmap(hello, 0x4000).unwrap();

    // openat(463) / openat_nocancel(464) relative to a dirfd and AT_FDCWD.
    let rel = put_cstr(&mut kernel, b"inner.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_OPENAT, &[3, rel, vabi::O_RDONLY as u64, 0]);
    assert_ok(&state, 5);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[5, dirbuf, 32]);
    let n = state.x[0] as usize;
    assert!(!state.carry());
    assert_eq!(&read_bytes_guest(&kernel, dirbuf, n), b"inner-data");
    let rel_sub = put_cstr(&mut kernel, b"sub/inner.txt");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPENAT_NOCANCEL,
        &[(-2i64) as u64, rel_sub, vabi::O_RDONLY as u64, 0],
    );
    assert_ok(&state, 6);
    kernel.memory.unmap(rel_sub, 0x4000).unwrap();
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPENAT,
        &[4, 0x10, vabi::O_RDONLY as u64, 0],
    );
    assert_err(&state, EFAULT);
    // openat relative to a non-directory fd -> ENOTDIR; bad dirfd -> EBADF.
    let rel2 = put_cstr(&mut kernel, b"second.txt");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPENAT,
        &[4, rel2, vabi::O_RDONLY as u64, 0],
    );
    assert_err(&state, ENOTDIR);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPENAT,
        &[77, rel2, vabi::O_RDONLY as u64, 0],
    );
    assert_err(&state, EBADF);
    kernel.memory.unmap(rel2, 0x4000).unwrap();
    kernel.memory.unmap(rel, 0x4000).unwrap();

    // chdir(12) / fchdir(13) / __pthread_chdir(348) / __pthread_fchdir(349).
    let subp = put_cstr(&mut kernel, b"/sub");
    let (_, state) = call_bsd(&mut kernel, SYS_CHDIR, &[subp]);
    assert_ok(&state, 0);
    assert_eq!(kernel.getcwd(), Some("/sub"));
    let inner_rel = put_cstr(&mut kernel, b"inner.txt");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[inner_rel, vabi::O_RDONLY as u64, 0],
    );
    assert_ok(&state, 7);
    kernel.memory.unmap(inner_rel, 0x4000).unwrap();

    let rootp = put_cstr(&mut kernel, b"/");
    let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_CHDIR, &[rootp]);
    assert_ok(&state, 0);
    assert_eq!(kernel.getcwd(), Some("/"));
    let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_FCHDIR, &[3]);
    assert_ok(&state, 0);
    assert_eq!(kernel.getcwd(), Some("/sub"));
    let (_, state) = call_bsd(&mut kernel, SYS_FCHDIR, &[4]);
    assert_err(&state, ENOTDIR);
    let (_, state) = call_bsd(&mut kernel, SYS_FCHDIR, &[99]);
    assert_err(&state, EBADF);
    let missing = put_cstr(&mut kernel, b"/nope");
    let (_, state) = call_bsd(&mut kernel, SYS_CHDIR, &[missing]);
    assert_err(&state, ENOENT);
    let (_, state) = call_bsd(&mut kernel, SYS_CHDIR, &[subp]);
    assert_ok(&state, 0);
    let inner_file = put_cstr(&mut kernel, b"inner.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_CHDIR, &[inner_file]);
    assert_err(&state, ENOTDIR);
    let (_, state) = call_bsd(&mut kernel, SYS_CHDIR, &[rootp]);
    assert_ok(&state, 0);
    assert_eq!(kernel.getcwd(), Some("/"));
    kernel.memory.unmap(inner_file, 0x4000).unwrap();
    kernel.memory.unmap(rootp, 0x4000).unwrap();
    kernel.memory.unmap(subp, 0x4000).unwrap();
    kernel.memory.unmap(missing, 0x4000).unwrap();

    // readlink(58) / readlinkat(473) on the flattened symlink.
    let soft = put_cstr(&mut kernel, b"/softdir");
    let linkbuf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, SYS_READLINK, &[soft, linkbuf, 16]);
    assert_ok(&state, 4);
    assert_eq!(read_bytes_guest(&kernel, linkbuf, 4), b"/sub");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_READLINKAT,
        &[(-2i64) as u64, soft, linkbuf, 16],
    );
    assert_ok(&state, 4);
    let (_, state) = call_bsd(&mut kernel, SYS_READLINK, &[soft, 0x10, 16]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_READLINK, &[soft, linkbuf, 0]);
    assert_err(&state, EINVAL);
    let hellop = put_cstr(&mut kernel, b"/hello.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_READLINK, &[hellop, linkbuf, 16]);
    assert_err(&state, EINVAL);
    // Following the flattened symlink as an intermediate component works.
    let via_soft = put_cstr(&mut kernel, b"/softdir/second.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[via_soft, vabi::O_RDONLY as u64, 0]);
    assert_ok(&state, 8);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[8, linkbuf, 32]);
    let n = state.x[0] as usize;
    assert!(!state.carry());
    assert_eq!(&read_bytes_guest(&kernel, linkbuf, n), b"second");
    kernel.memory.unmap(via_soft, 0x4000).unwrap();
    kernel.memory.unmap(soft, 0x4000).unwrap();

    // access(33) / faccessat(466).
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_ACCESS,
        &[hellop, (vabi::R_OK | vabi::F_OK) as u64],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_ACCESS, &[hellop, vabi::W_OK as u64]);
    assert_err(&state, EACCES);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FACCESSAT,
        &[(-2i64) as u64, hellop, vabi::R_OK as u64, 0],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_ACCESS, &[0x10, vabi::R_OK as u64]);
    assert_err(&state, EFAULT);
    kernel.memory.unmap(hellop, 0x4000).unwrap();

    // Synthetic /dev: null/zero/urandom with character-device metadata.
    let nullp = put_cstr(&mut kernel, b"/dev/null");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[nullp, (vabi::O_RDWR | vabi::O_CLOEXEC) as u64, 0],
    );
    assert_ok(&state, 9);
    kernel.memory.unmap(nullp, 0x4000).unwrap();
    let iobuf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[9, iobuf, 8]);
    assert_ok(&state, 0);
    write_guest(&mut kernel, iobuf, b"discard");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[9, iobuf, 7]);
    assert_ok(&state, 7);
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[9, 0, vabi::SEEK_SET as u64]);
    assert_ok(&state, 0);
    let statbuf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT64, &[9, statbuf]);
    assert_ok(&state, 0);
    let dev_st = read_stat64_guest(&kernel, statbuf);
    assert_eq!(dev_st.st_mode & vabi::S_IFMT, vabi::S_IFCHR);
    assert_eq!(dev_st.st_size, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[9, vabi::F_GETPATH as u64, iobuf]);
    assert_ok(&state, 0);
    assert_eq!(&read_bytes_guest(&kernel, iobuf, 10), b"/dev/null\0");
    let (_, state) = call_bsd(&mut kernel, SYS_IOCTL, &[9, 0x4008_7468, 0]);
    assert_err(&state, ENOTTY);
    let (_, state) = call_bsd(&mut kernel, SYS_IOCTL, &[99, 0x4008_7468, 0]);
    assert_err(&state, EBADF);
    let (_, state) = call_bsd(&mut kernel, SYS_IOCTL, &[1, 0x4008_7468, 0]);
    assert_err(&state, ENOTTY);

    let zerop = put_cstr(&mut kernel, b"/dev/zero");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN_NOCANCEL,
        &[zerop, vabi::O_RDONLY as u64, 0],
    );
    assert_ok(&state, 10);
    kernel.memory.unmap(zerop, 0x4000).unwrap();
    write_guest(&mut kernel, iobuf, &[0xAAu8; 16]);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[10, iobuf, 16]);
    assert_ok(&state, 16);
    assert_eq!(read_bytes_guest(&kernel, iobuf, 16), [0u8; 16]);

    // fstat on console fds reports a character device even with a VFS.
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT64, &[1, statbuf]);
    assert_ok(&state, 0);
    let con_st = read_stat64_guest(&kernel, statbuf);
    assert_eq!(con_st.st_mode & vabi::S_IFMT, vabi::S_IFCHR);
    // Console fcntl basics.
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[0, vabi::F_GETFD as u64, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[1, vabi::F_GETFL as u64, 0]);
    assert_ok(&state, vabi::O_WRONLY as u64);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[1, vabi::F_GETPATH as u64, iobuf]);
    assert_ok(&state, 0);
    assert_eq!(&read_bytes_guest(&kernel, iobuf, 13), b"/dev/console\0");

    kernel.memory.unmap(iobuf, 0x4000).unwrap();
    kernel.memory.unmap(statbuf, 0x4000).unwrap();
    kernel.memory.unmap(dirbuf, 0x4000).unwrap();
    kernel.memory.unmap(linkbuf, 0x4000).unwrap();
}

#[test]
fn file_syscalls_without_vfs_fail_cleanly() {
    let mut kernel = Kernel::new();
    assert!(kernel.vfs.is_none());
    assert_eq!(kernel.getcwd(), None);
    let buf = map_scratch(&mut kernel, 0x4000);
    let statbuf = map_scratch(&mut kernel, 0x4000);

    // Descriptor operations on a missing VFS.
    for (number, args) in [
        (SYS_PREAD, vec![3u64, buf, 4, 0]),
        (SYS_PREAD_NOCANCEL, vec![3, buf, 4, 0]),
        (SYS_LSEEK, vec![3, 0, 0]),
        (SYS_FCNTL, vec![3, vabi::F_GETFD as u64, 0]),
        (SYS_FSTAT, vec![3, statbuf]),
        (SYS_FSTAT64, vec![3, statbuf]),
        (SYS_DUP, vec![3]),
        (SYS_DUP2, vec![3, 5]),
        (SYS_FSYNC, vec![3]),
        (SYS_FCHDIR, vec![3]),
        (SYS_GETDIRENTRIES64, vec![3, buf, 2048, buf + 0x1000]),
        (SYS_GETDIRENTRIES, vec![3, buf, 2048, buf + 0x1000]),
    ] {
        let (_, state) = call_bsd(&mut kernel, number, &args);
        assert_err(&state, EBADF);
    }
    // close(6) without a VFS keeps the pre-VFS ENOSYS + unimplemented counter.
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[3]);
    assert_err(&state, ENOSYS);
    assert_eq!(kernel.unimplemented_syscalls().get("close"), Some(&1));

    // Path operations have no namespace.
    for (number, args) in [
        (SYS_STAT, vec![0x10u64, statbuf]),
        (SYS_STAT64, vec![0x10, statbuf]),
        (SYS_LSTAT, vec![0x10, statbuf]),
        (SYS_LSTAT64, vec![0x10, statbuf]),
        (SYS_FSTATAT, vec![(-2i64) as u64, 0x10, statbuf, 0]),
        (SYS_FSTATAT64, vec![(-2i64) as u64, 0x10, statbuf, 0]),
        (SYS_ACCESS, vec![0x10, vabi::R_OK as u64]),
        (
            SYS_FACCESSAT,
            vec![(-2i64) as u64, 0x10, vabi::R_OK as u64, 0],
        ),
        (SYS_READLINK, vec![0x10, buf, 16]),
        (SYS_READLINKAT, vec![(-2i64) as u64, 0x10, buf, 16]),
        (SYS_CHDIR, vec![0x10]),
        (SYS_PTHREAD_CHDIR, vec![0x10]),
    ] {
        let (_, state) = call_bsd(&mut kernel, number, &args);
        assert_err(&state, ENOENT);
    }

    // Console behavior is preserved without a VFS.
    let (_, state) = call_bsd(&mut kernel, SYS_PREAD, &[0, buf, 4, 0]);
    assert_err(&state, ESPIPE);
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[0, 0, 0]);
    assert_err(&state, ESPIPE);
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT64, &[0, statbuf]);
    assert_ok(&state, 0);
    let st = read_stat64_guest(&kernel, statbuf);
    assert_eq!(st.st_mode & vabi::S_IFMT, vabi::S_IFCHR);
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT, &[1, statbuf]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT, &[2, statbuf]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT, &[(-1i64) as u64, statbuf]);
    assert_err(&state, EBADF);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[0, vabi::F_GETFD as u64, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[1, vabi::F_GETFL as u64, 0]);
    assert_ok(&state, vabi::O_WRONLY as u64);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[0, vabi::F_GETPATH as u64, buf]);
    assert_ok(&state, 0);
    assert_eq!(&read_bytes_guest(&kernel, buf, 13), b"/dev/console\0");
    let (_, state) = call_bsd(&mut kernel, SYS_DUP2, &[1, 2]);
    assert_err(&state, EBADF);
    let (_, state) = call_bsd(&mut kernel, SYS_DUP2, &[2, 2]);
    assert_ok(&state, 2);
    let (_, state) = call_bsd(&mut kernel, SYS_FSYNC, &[1]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_IOCTL, &[99, 0, 0]);
    assert_err(&state, ENOSYS);
    assert_eq!(kernel.unimplemented_syscalls().get("ioctl"), Some(&1));

    // getdtablesize(89) reports the soft RLIMIT_NOFILE.
    let (_, state) = call_bsd(&mut kernel, SYS_GETDTABLESIZE, &[]);
    assert_ok(&state, 256);
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[0x10, 0, 0]);
    assert_err(&state, ENOSYS);
    assert_eq!(kernel.unimplemented_syscalls().get("open"), Some(&1));

    kernel.memory.unmap(buf, 0x4000).unwrap();
    kernel.memory.unmap(statbuf, 0x4000).unwrap();
}

// ---------------------------------------------------------------------------
// getattrlist / getattrlistbulk / fsgetpath / csops_audittoken / proc_info 17
// ---------------------------------------------------------------------------

use crate::syscalls::attrlist::*;
use macsandbox_vfs::ROOT_DEV;

fn write_attrlist(
    kernel: &mut Kernel,
    addr: u64,
    common: u32,
    vol: u32,
    dir: u32,
    file: u32,
    fork: u32,
) {
    let mut bytes = [0u8; 24];
    bytes[0..2].copy_from_slice(&5u16.to_le_bytes());
    bytes[4..8].copy_from_slice(&common.to_le_bytes());
    bytes[8..12].copy_from_slice(&vol.to_le_bytes());
    bytes[12..16].copy_from_slice(&dir.to_le_bytes());
    bytes[16..20].copy_from_slice(&file.to_le_bytes());
    bytes[20..24].copy_from_slice(&fork.to_le_bytes());
    write_guest(kernel, addr, &bytes);
}

fn read_attrref(kernel: &Kernel, field_addr: u64) -> (String, u32, i32) {
    let off = read_u32_guest(kernel, field_addr) as i32;
    let len = read_u32_guest(kernel, field_addr + 4);
    let data_addr = (field_addr as i64 + off as i64) as u64;
    let bytes = if len == 0 {
        Vec::new()
    } else {
        read_bytes_guest(kernel, data_addr, len as usize)
    };
    let text = String::from_utf8_lossy(&bytes[..bytes.len().saturating_sub(1)]).into_owned();
    (text, len, off)
}

#[test]
fn getattrlist_packs_common_attributes_and_volume_attributes() {
    let tree = VfsTree::new();
    tree.write("hello.txt", b"hello");
    tree.mkdir("sub");
    let mut kernel = tree.kernel();

    let path = put_cstr(&mut kernel, b"/hello.txt");
    let alist = map_scratch(&mut kernel, 0x4000);
    let buf = map_scratch(&mut kernel, 0x4000);
    let common = ATTR_CMN_RETURNED_ATTRS
        | ATTR_CMN_ERROR
        | ATTR_CMN_NAME
        | ATTR_CMN_DEVID
        | ATTR_CMN_FSID
        | ATTR_CMN_OBJTYPE
        | ATTR_CMN_OBJTAG
        | ATTR_CMN_OBJID
        | ATTR_CMN_FILEID
        | ATTR_CMN_PARENTID
        | ATTR_CMN_OWNERID
        | ATTR_CMN_GRPID
        | ATTR_CMN_ACCESSMASK
        | ATTR_CMN_FLAGS
        | ATTR_CMN_CRTIME
        | ATTR_CMN_MODTIME
        | ATTR_CMN_CHGTIME
        | ATTR_CMN_ACCTIME
        | ATTR_CMN_FNDRINFO
        | ATTR_CMN_USERACCESS;
    write_attrlist(&mut kernel, alist, common, 0, 0, 0, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_GETATTRLIST, &[path, alist, buf, 1024, 0]);
    assert_ok(&state, 0);

    let stat = kernel.vfs.as_ref().unwrap().stat("/hello.txt").unwrap();
    let total = read_u32_guest(&kernel, buf) as usize;
    assert!((24..=1024).contains(&total));
    // Returned attribute set immediately follows the length word.
    let returned_common = read_u32_guest(&kernel, buf + 4);
    assert_ne!(returned_common & ATTR_CMN_RETURNED_ATTRS, 0);
    assert_ne!(returned_common & ATTR_CMN_NAME, 0);
    assert_ne!(returned_common & ATTR_CMN_OBJTYPE, 0);
    assert_ne!(returned_common & ATTR_CMN_FILEID, 0);

    let body = buf + 24;
    let mut p = body;
    assert_eq!(read_u32_guest(&kernel, p), 0); // ERROR
    p += 4;
    let (name, name_len, name_off) = read_attrref(&kernel, p);
    assert_eq!(name, "hello.txt");
    assert_eq!(name_len, 10);
    assert!(name_off > 0);
    p += 8;
    assert_eq!(read_u32_guest(&kernel, p), ROOT_DEV as u32);
    p += 4;
    let fsid = read_bytes_guest(&kernel, p, 8);
    assert_eq!(&fsid[0..4], &ROOT_DEV.to_le_bytes());
    assert_eq!(&fsid[4..8], &[0, 0, 0, 0]);
    p += 8;
    assert_eq!(read_u32_guest(&kernel, p), 1); // VREG
    p += 4;
    assert_eq!(read_u32_guest(&kernel, p), 25); // VT_APFS
    p += 4;
    assert_eq!(read_u64_guest(&kernel, p), stat.st_ino); // OBJID
    p += 8;
    // CRTIME, MODTIME, CHGTIME, ACCTIME: 16-byte timespecs.
    p += 64;
    // FNDRINFO 32 zero bytes.
    assert!(read_bytes_guest(&kernel, p, 32).iter().all(|&b| b == 0));
    p += 32;
    assert_eq!(read_u32_guest(&kernel, p), 0); // OWNERID
    p += 4;
    assert_eq!(read_u32_guest(&kernel, p), 0); // GRPID
    p += 4;
    assert_eq!(read_u32_guest(&kernel, p), stat.st_mode as u32); // ACCESSMASK
    p += 4;
    assert_eq!(read_u32_guest(&kernel, p), stat.st_flags);
    p += 4;
    // USERACCESS: regular file with read permission.
    let ua = read_u32_guest(&kernel, p);
    assert_ne!(ua & 4, 0);
    p += 4;
    assert_eq!(read_u64_guest(&kernel, p), stat.st_ino); // FILEID
    p += 8;
    assert_eq!(read_u64_guest(&kernel, p), macsandbox_vfs::inode_of("/")); // PARENTID

    // fgetattrlist on the open descriptor.
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[path, 0, 0]);
    assert_ok(&state, 3);
    write_attrlist(
        &mut kernel,
        alist,
        ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_OBJTYPE,
        0,
        0,
        0,
        0,
    );
    let (_, state) = call_bsd(&mut kernel, SYS_FGETATTRLIST, &[3, alist, buf, 1024, 0]);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf + 24), 1); // OBJTYPE VREG
    let (_, state) = call_bsd(&mut kernel, SYS_FGETATTRLIST, &[99, alist, buf, 1024, 0]);
    assert_err(&state, EBADF);

    // Invalid bitmapcount, missing RETURNED_ATTRS for PACK_INVAL_ATTRS, and
    // unknown volume bits are rejected.
    write_guest(&mut kernel, alist, &[0u8; 24]);
    let (_, state) = call_bsd(&mut kernel, SYS_GETATTRLIST, &[path, alist, buf, 1024, 0]);
    assert_err(&state, EINVAL);
    write_attrlist(&mut kernel, alist, ATTR_CMN_NAME, 0, 0, 0, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETATTRLIST,
        &[path, alist, buf, 1024, FSOPT_PACK_INVAL_ATTRS],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_GETATTRLIST, &[path, alist, buf, 3, 0]);
    assert_err(&state, ERANGE);

    // Volume attributes on "/".
    let root = put_cstr(&mut kernel, b"/");
    let vol = ATTR_VOL_FSTYPENAME
        | ATTR_VOL_FSTYPE
        | ATTR_VOL_NAME
        | ATTR_VOL_MOUNTPOINT
        | ATTR_VOL_MOUNTFLAGS
        | ATTR_VOL_SIZE
        | ATTR_VOL_SPACEFREE
        | ATTR_VOL_SPACEAVAIL
        | ATTR_VOL_IOBLOCKSIZE
        | ATTR_VOL_FSTYPE;
    write_attrlist(&mut kernel, alist, ATTR_CMN_RETURNED_ATTRS, vol, 0, 0, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_GETATTRLIST, &[root, alist, buf, 1024, 0]);
    assert_ok(&state, 0);
    let total = read_u32_guest(&kernel, buf) as usize;
    let out = read_bytes_guest(&kernel, buf, total);
    assert!(out.windows(4).any(|w| w == b"apfs"));
    assert!(out.windows(1).any(|w| w == b"/"));
    let returned_vol = read_u32_guest(&kernel, buf + 8);
    assert_ne!(returned_vol & ATTR_VOL_FSTYPENAME, 0);
    assert_ne!(returned_vol & ATTR_VOL_MOUNTFLAGS, 0);

    // getattrlistat relative to a directory fd.
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[path, 0, 0]);
    assert_ok(&state, 4);
    let sub = put_cstr(&mut kernel, b"/sub");
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[sub, vabi::O_DIRECTORY as u64, 0]);
    assert_ok(&state, 5);
    let rel = put_cstr(&mut kernel, b"../hello.txt");
    write_attrlist(
        &mut kernel,
        alist,
        ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME,
        0,
        0,
        0,
        0,
    );
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETATTRLISTAT,
        &[5, rel, alist, buf, 1024, 0],
    );
    assert_ok(&state, 0);
    let (got_name, _, _) = read_attrref(&kernel, buf + 24);
    assert_eq!(got_name, "hello.txt");
}

#[test]
fn getattrlistbulk_enumerates_entries_with_alignment_and_cookies() {
    let tree = VfsTree::new();
    tree.write("alpha", b"12345");
    tree.mkdir("sub");
    tree.write("sub/inner", b"x");
    let mut kernel = tree.kernel();

    let dir_path = put_cstr(&mut kernel, b"/");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[dir_path, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    );
    assert_ok(&state, 3);

    let alist = map_scratch(&mut kernel, 0x4000);
    let buf = map_scratch(&mut kernel, 0x4000);
    let common = ATTR_CMN_RETURNED_ATTRS
        | ATTR_CMN_ERROR
        | ATTR_CMN_NAME
        | ATTR_CMN_OBJTYPE
        | ATTR_CMN_OBJTAG
        | ATTR_CMN_OBJID
        | ATTR_CMN_FILEID
        | ATTR_CMN_OWNERID
        | ATTR_CMN_ACCESSMASK
        | ATTR_CMN_FLAGS;
    write_attrlist(
        &mut kernel,
        alist,
        common,
        0,
        0,
        ATTR_FILE_LINKCOUNT | ATTR_FILE_TOTALSIZE,
        0,
    );
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETATTRLISTBULK,
        &[3, alist, buf, 512, FSOPT_PACK_INVAL_ATTRS],
    );
    assert_ok(&state, 4); // synthetic Volumes + alpha + synthetic dev + sub
    let mut off = 0u64;
    let mut names = Vec::new();
    for (expected_type, expected_tag) in [(2u32, 25u32), (1, 25), (2, 18), (2, 25)] {
        let len = read_u32_guest(&kernel, buf + off) as usize;
        assert!(
            len.is_multiple_of(8),
            "bulk record length {len} must be 8-byte aligned"
        );
        let returned = read_u32_guest(&kernel, buf + off + 4);
        assert_ne!(returned & ATTR_CMN_RETURNED_ATTRS, 0);
        assert_ne!(returned & ATTR_CMN_NAME, 0);
        assert_ne!(returned & ATTR_CMN_OBJTYPE, 0);
        let rec = buf + off;
        assert_eq!(read_u32_guest(&kernel, rec + 24), 0); // ERROR
        let (name, name_len, name_off) = read_attrref(&kernel, rec + 28);
        assert_eq!(name_len as usize, name.len() + 1);
        assert!(name_off > 0);
        names.push(name);
        // OBJTYPE at +36, OBJTAG at +40, OBJID at +44.
        assert_eq!(read_u32_guest(&kernel, rec + 36), expected_type);
        assert_eq!(read_u32_guest(&kernel, rec + 40), expected_tag);
        let expected_ino = if expected_type == 2 && expected_tag == 18 {
            macsandbox_vfs::inode_of("/dev")
        } else {
            0
        };
        if expected_ino != 0 {
            assert_eq!(read_u64_guest(&kernel, rec + 44), expected_ino);
        }
        off += len as u64;
    }
    assert_eq!(
        names,
        vec![
            "Volumes".to_string(),
            "alpha".to_string(),
            "dev".to_string(),
            "sub".to_string()
        ]
    );

    // At EOF the next call returns 0.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETATTRLISTBULK,
        &[3, alist, buf, 512, FSOPT_PACK_INVAL_ATTRS],
    );
    assert_ok(&state, 0);

    // Missing mandatory NAME/RETURNED_ATTRS fails EINVAL; tiny buffer ERANGE.
    write_attrlist(&mut kernel, alist, ATTR_CMN_NAME, 0, 0, 0, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETATTRLISTBULK,
        &[3, alist, buf, 512, FSOPT_PACK_INVAL_ATTRS],
    );
    assert_err(&state, EINVAL);
    write_attrlist(
        &mut kernel,
        alist,
        ATTR_CMN_NAME | ATTR_CMN_RETURNED_ATTRS,
        0,
        0,
        0,
        0,
    );
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[3, 0, vabi::SEEK_SET as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETATTRLISTBULK,
        &[3, alist, buf, 32, FSOPT_PACK_INVAL_ATTRS],
    );
    assert_err(&state, ERANGE);
}

#[test]
fn fsgetpath_maps_vfs_identity_and_reports_unknown_ids() {
    let tree = VfsTree::new();
    tree.write("dir/file.txt", b"x");
    tree.mkdir("empty");
    let mut kernel = tree.kernel();
    let st = kernel.vfs.as_ref().unwrap().lstat("/dir/file.txt").unwrap();
    let st_empty = kernel.vfs.as_ref().unwrap().lstat("/empty").unwrap();

    let buf = map_scratch(&mut kernel, 0x4000);
    let fsid = map_scratch(&mut kernel, 0x4000);
    let mut fsid_bytes = [0u8; 8];
    fsid_bytes[0..4].copy_from_slice(&macsandbox_vfs::ROOT_DEV.to_le_bytes());
    write_guest(&mut kernel, fsid, &fsid_bytes);
    let (_, state) = call_bsd(&mut kernel, SYS_FSGETPATH, &[buf, 1024, fsid, st.st_ino]);
    assert_ok(&state, "/dir/file.txt".len() as u64 + 1);
    let got = read_bytes_guest(&kernel, buf, "/dir/file.txt".len() + 1);
    assert_eq!(got, b"/dir/file.txt\0");

    let (_, state) = call_bsd(&mut kernel, SYS_FSGETPATH, &[buf, 4, fsid, st_empty.st_ino]);
    assert_err(&state, ENOSPC);

    let (_, state) = call_bsd(&mut kernel, SYS_FSGETPATH, &[buf, 1024, fsid, 0xdeadbeef]);
    assert_err(&state, ENOENT);
    let bad_fsid = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, bad_fsid, &[1u8, 0, 0, 0, 0, 0, 0, 0]);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FSGETPATH,
        &[buf, 1024, bad_fsid, st.st_ino],
    );
    assert_err(&state, ENOENT);
    let (_, state) = call_bsd(&mut kernel, SYS_FSGETPATH, &[buf, 1024, 0, st.st_ino]);
    assert_err(&state, EFAULT);
}

#[test]
fn csops_audittoken_blobs_and_proc_info_uniqid() {
    let mut kernel = Kernel::new();
    kernel.set_process(1234, 1, "/bin/ls");
    let buf = map_scratch(&mut kernel, 0x4000);
    let token = map_scratch(&mut kernel, 0x4000);

    // Audit token: 8 u32; val[5] = pid, val[7] = idversion (1).
    let mut tbytes = [0u8; 32];
    tbytes[20..24].copy_from_slice(&1234u32.to_le_bytes());
    tbytes[28..32].copy_from_slice(&1u32.to_le_bytes());
    write_guest(&mut kernel, token, &tbytes);

    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS_AUDITTOKEN,
        &[1234, CS_OPS_STATUS as u64, buf, 4, token],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), CS_VALID | CS_PLATFORM_BINARY);

    // Null token is EINVAL; bad pointer is EFAULT; mismatched token ESRCH.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS_AUDITTOKEN,
        &[1234, CS_OPS_STATUS as u64, buf, 4, 0],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS_AUDITTOKEN,
        &[1234, CS_OPS_STATUS as u64, buf, 4, 0x10],
    );
    assert_err(&state, EFAULT);
    let bad_token = map_scratch(&mut kernel, 0x4000);
    let mut bad = tbytes;
    bad[20..24].copy_from_slice(&999u32.to_le_bytes());
    write_guest(&mut kernel, bad_token, &bad);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS_AUDITTOKEN,
        &[1234, CS_OPS_STATUS as u64, buf, 4, bad_token],
    );
    assert_err(&state, ESRCH);

    // DER entitlements: no blob is attached, so csops returns the 8-byte
    // zero generic-blob header (advertising a DER blob without bootstrap/XPC
    // support sends macOS 27 startup into a dyld introspection loop).
    write_guest(&mut kernel, buf, &[0xAA; 64]);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS,
        &[0, CS_OPS_DER_ENTITLEMENTS_BLOB as u64, buf, 64],
    );
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf, 8), [0u8; 8]);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS,
        &[0, CS_OPS_DER_ENTITLEMENTS_BLOB as u64, buf, 4],
    );
    assert_err(&state, ERANGE);
    // Entitlements blob: small buffer yields the length header + ERANGE; a
    // 64-byte buffer yields the CSMAGIC_EMBEDDED_ENTITLEMENTS plist blob.
    write_guest(&mut kernel, buf, &[0xAA; 64]);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS,
        &[0, CS_OPS_ENTITLEMENTS_BLOB as u64, buf, 8],
    );
    assert_err(&state, ERANGE);
    let header = read_bytes_guest(&kernel, buf, 8);
    // Short-buffer header follows XNU's fakeheader: zero magic placeholder and
    // the big-endian total blob length.
    assert_eq!(&header[0..4], &[0, 0, 0, 0]);
    let blob_len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    assert!(blob_len > 8);
    let ent_blob_len = blob_len;
    let ent_out = map_scratch(&mut kernel, 1024);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS,
        &[0, CS_OPS_ENTITLEMENTS_BLOB as u64, ent_out, 1024],
    );
    assert_ok(&state, 0);
    let blob = read_bytes_guest(&kernel, ent_out, ent_blob_len);
    assert_eq!(&blob[0..4], &[0xfa, 0xde, 0x71, 0x71]);
    assert!(blob.windows(6).any(|w| w == b"<plist"));
    // Validation category is PLATFORM (1).
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS,
        &[0, CS_OPS_VALIDATION_CATEGORY as u64, buf, 4],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), 1);

    // proc_info flavor 17: proc_uniqidentifierinfo (56 bytes).
    let alist = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[2, 1234, PROC_PIDUNIQIDENTIFIERINFO as u64, 0, buf, 56],
    );
    assert_ok(&state, 56);
    let first = read_bytes_guest(&kernel, buf, 56);
    let uuid = &first[0..16];
    assert!(uuid.iter().any(|&b| b != 0));
    assert_eq!(&first[16..24], &1234u64.to_le_bytes());
    assert_eq!(&first[24..32], &1u64.to_le_bytes());
    assert_eq!(&first[32..36], &1i32.to_le_bytes());
    assert_eq!(&first[36..40], &1i32.to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[2, 0, PROC_PIDUNIQIDENTIFIERINFO as u64, 0, buf, 56],
    );
    assert_ok(&state, 56);
    assert_eq!(read_bytes_guest(&kernel, buf, 56), first);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[2, 1234, PROC_PIDUNIQIDENTIFIERINFO as u64, 0, buf, 55],
    );
    assert_err(&state, ENOMEM);
    let _ = alist;
}

#[test]
fn policy_sysctl_shm_crossarch_and_readonly_mutations() {
    let tree = VfsTree::new();
    tree.write("file.txt", b"data");
    let mut kernel = tree.kernel();
    let buf = map_scratch(&mut kernel, 0x4000);
    let lenp = map_scratch(&mut kernel, 0x4000);

    // __mac_syscall: Sandbox check-style calls are permissive (0);
    // Quarantine calls 80..=83 are permissive; known AMFI operations are
    // implemented in policy.rs; unknown AMFI calls and other policies
    // report ENOPOLICY.
    let sandbox = put_cstr(&mut kernel, b"Sandbox");
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[sandbox, 2, buf]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[sandbox, 99, buf]);
    assert_ok(&state, 0);
    let quarantine = put_cstr(&mut kernel, b"Quarantine");
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[quarantine, 80, buf]);
    assert_ok(&state, 0);
    let amfi = put_cstr(&mut kernel, b"AMFI");
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 92, buf]);
    assert_err(&state, ENOPOLICY);
    let unknown = put_cstr(&mut kernel, b"Quarantine");
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[unknown, 80, buf]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[0, 0, 0]);
    assert_err(&state, EFAULT);

    // crossarch_trap: Rosetta namespace mapped to ENOTSUP; invalid EINVAL.
    let (_, state) = call_bsd(&mut kernel, SYS_CROSSARCH_TRAP, &[0]);
    assert_err(&state, ENOTSUP);
    let (_, state) = call_bsd(&mut kernel, SYS_CROSSARCH_TRAP, &[1]);
    assert_err(&state, EINVAL);

    // New sysctl names.
    write_guest(&mut kernel, lenp, &64u64.to_le_bytes());
    let (_, state) = sysctl_by_name(&mut kernel, "kern.iossupportversion", buf, lenp, 0, 0);
    assert_ok(&state, 0);
    let n = read_u64_guest(&kernel, lenp) as usize;
    assert_eq!(read_bytes_guest(&kernel, buf, n), b"27.3\0");
    write_guest(&mut kernel, lenp, &64u64.to_le_bytes());
    let (_, state) = sysctl_by_name(&mut kernel, "kern.osvariant_status", buf, lenp, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, buf), 0);
    write_guest(&mut kernel, lenp, &64u64.to_le_bytes());
    let (_, state) = sysctl_by_name(&mut kernel, "hw.ephemeral_storage", buf, lenp, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), 0);

    // shm_open / shm_unlink: POSIX shared memory is in-memory; creating a
    // new object succeeds with a descriptor, a missing name is ENOENT.
    let shm = put_cstr(&mut kernel, b"com.apple.test");
    let (_, state) = call_bsd(&mut kernel, SYS_SHM_OPEN, &[shm, 0, 0]);
    assert_err(&state, ENOENT);
    let (_, state) = call_bsd(&mut kernel, SYS_SHM_OPEN, &[shm, vabi::O_CREAT as u64, 0o600]);
    assert!(!state.carry(), "shm_open failed: {state:?}");
    let shm_fd = state.x[0];
    assert!(shm_fd >= 3);
    let (_, state) = call_bsd(&mut kernel, SYS_SHM_UNLINK, &[shm]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[shm_fd]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_SHM_UNLINK, &[shm]);
    assert_err(&state, ENOENT);
    let empty = put_cstr(&mut kernel, b"");
    let (_, state) = call_bsd(&mut kernel, SYS_SHM_OPEN, &[empty, 0, 0]);
    assert_err(&state, EINVAL);
    let long = put_cstr(&mut kernel, &[b'a'; 40]);
    let (_, state) = call_bsd(&mut kernel, SYS_SHM_OPEN, &[long, 0, 0]);
    assert_err(&state, ENAMETOOLONG);

    // Read-only VFS mutations.
    let newdir = put_cstr(&mut kernel, b"/newdir");
    let (_, state) = call_bsd(&mut kernel, SYS_MKDIR, &[newdir, 0o755]);
    assert_err(&state, EROFS);
    let file = put_cstr(&mut kernel, b"/file.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_UNLINK, &[file]);
    assert_err(&state, EROFS);
    let (_, state) = call_bsd(&mut kernel, SYS_RMDIR, &[file]);
    assert_err(&state, ENOTDIR);
    let other = put_cstr(&mut kernel, b"/renamed");
    let (_, state) = call_bsd(&mut kernel, SYS_RENAME, &[file, other]);
    assert_err(&state, EROFS);
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[file, 0, 0]);
    assert_ok(&state, 3);
    let (_, state) = call_bsd(&mut kernel, SYS_FCHMOD, &[3, 0o644]);
    assert_err(&state, EROFS);
    let (_, state) = call_bsd(&mut kernel, SYS_TRUNCATE, &[file, 0]);
    assert_err(&state, EROFS);

    // xattr list/get are empty; lstat64_extended writes zero xsecurity_size.
    let (_, state) = call_bsd(&mut kernel, SYS_LISTXATTR, &[file, 0, 0, 1]);
    assert_ok(&state, 0);
    let attrname = put_cstr(&mut kernel, b"com.apple.test");
    let (_, state) = call_bsd(&mut kernel, SYS_GETXATTR, &[file, attrname, buf, 16, 0, 0]);
    assert_err(&state, ENOATTR);
    let statbuf = map_scratch(&mut kernel, 0x4000);
    let size_ptr = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, size_ptr, &[0xFFu8; 8]);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_LSTAT64_EXTENDED,
        &[file, statbuf, buf, size_ptr],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, size_ptr), 0);
    let st = read_stat64_guest(&kernel, statbuf);
    assert_eq!(st.st_ino, macsandbox_vfs::inode_of("/file.txt"));
}

#[test]
fn pipe_round_trip_and_eof() {
    let tree = VfsTree::new();
    let mut kernel = tree.kernel();
    let _fds = map_scratch(&mut kernel, 0x4000);
    let buf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, SYS_PIPE, &[]);
    assert!(!state.carry(), "pipe failed: {state:?}");
    let read_fd = state.x[0];
    let write_fd = state.x[1];
    assert!(read_fd >= 3 && write_fd >= 3);
    assert_ne!(read_fd, write_fd);

    write_guest(&mut kernel, buf, b"pipe-data");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[write_fd, buf, 9]);
    assert_ok(&state, 9);
    let dst = buf + 0x100;
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[read_fd, dst, 16]);
    assert_ok(&state, 9);
    assert_eq!(read_bytes_guest(&kernel, dst, 9), b"pipe-data");

    // Closing the write end yields EOF on the read end.
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[write_fd]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[read_fd, dst, 16]);
    assert_ok(&state, 0);
    // lseek on a pipe is ESPIPE.
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[read_fd, 0, 0]);
    assert_err(&state, ESPIPE);
}

#[test]
fn mach_msg_roundtrips_do_not_leak_port_names_rights_or_objects() {
    let mut kernel = Kernel::new();
    let task = TASK_SELF_PORT as u64;
    let cell = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_ALLOCATE,
        &[task, MACH_PORT_RIGHT_RECEIVE as u64, cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let port = read_u32_guest(&kernel, cell);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_INSERT_RIGHT,
        &[
            task,
            port as u64,
            port as u64,
            MACH_MSG_TYPE_MAKE_SEND as u64,
        ],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);

    let base_names = kernel.ports.dynamic_count();
    let base_names_total = kernel.ports.name_count();
    let base_rights = kernel.ports.total_rights();
    let base_objects = kernel.ports.object_count();
    assert_eq!(base_names, 1);
    assert_eq!(base_names_total, 4);
    assert_eq!(base_rights, 5);
    assert_eq!(base_objects, 4);

    let msg = map_scratch(&mut kernel, 0x4000);
    let rcv = map_scratch(&mut kernel, 0x4000);
    let size = 32u32;
    for i in 0..2500i32 {
        let id = 9000 + i;
        write_header(
            &mut kernel,
            msg,
            MACH_MSG_TYPE_COPY_SEND,
            size,
            port,
            0,
            0,
            id,
        );
        write_guest(&mut kernel, msg + 24, &(i as u64).to_le_bytes());
        let out = if i % 2 == 0 {
            let (_, state) = call_mach(
                &mut kernel,
                MACH_MSG_TRAP,
                &[msg, MACH_SEND_MSG, size as u64, 0, 0, 0, 0],
            );
            assert_eq!(state.x[0], MACH_MSG_SUCCESS, "send iter {i}");
            let (_, state) = call_mach(
                &mut kernel,
                MACH_MSG_TRAP,
                &[rcv, MACH_RCV_MSG, 0, 40, port as u64, 0, 0],
            );
            assert_eq!(state.x[0], MACH_MSG_SUCCESS, "recv iter {i}");
            rcv
        } else {
            // mach_msg2_trap combined send+receive in the same buffer.
            let x2 = ((size as u64) << 32) | u64::from(MACH_MSG_TYPE_COPY_SEND);
            let x3 = u64::from(port);
            let x4 = (id as u32 as u64) << 32;
            let x5 = u64::from(port) << 32; // rcv_name high, desc_count 0
            let x6 = 40u64; // rcv_size in low half
            let (_, state) = call_mach(
                &mut kernel,
                MACH_MSG2_TRAP,
                &[msg, MACH_SEND_MSG | MACH_RCV_MSG, x2, x3, x4, x5, x6, 0],
            );
            assert_eq!(state.x[0], MACH_MSG_SUCCESS, "msg2 iter {i}");
            msg
        };
        assert_eq!(read_u32_guest(&kernel, out + 4), size);
        assert_eq!(read_i32_guest(&kernel, out + 20), id);
        assert_eq!(read_u64_guest(&kernel, out + 24), i as u64);
        if i % 250 == 0 {
            assert_eq!(kernel.ports.dynamic_count(), base_names);
            assert_eq!(kernel.ports.total_rights(), base_rights);
            assert_eq!(kernel.ports.object_count(), base_objects);
            assert_eq!(kernel.ports.queued_messages(port), 0);
        }
    }
    assert_eq!(kernel.ports.dynamic_count(), base_names);
    assert_eq!(kernel.ports.name_count(), base_names_total);
    assert_eq!(kernel.ports.total_rights(), base_rights);
    assert_eq!(kernel.ports.object_count(), base_objects);
    assert_eq!(kernel.ports.queued_messages(port), 0);

    // Dropping the send right then the receive right leaves only the three
    // pinned self ports.
    let (_, state) = call_mach(&mut kernel, MACH_PORT_DEALLOCATE, &[task, port as u64]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    let (_, state) = call_mach(&mut kernel, MACH_PORT_DEALLOCATE, &[task, port as u64]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(kernel.ports.dynamic_count(), 0);
    assert_eq!(kernel.ports.name_count(), 3);
    assert_eq!(kernel.ports.total_rights(), 3);
    assert_eq!(kernel.ports.object_count(), 3);
}

#[test]
fn mach_port_death_converts_send_rights_and_notifies_dead_name_once() {
    let mut kernel = Kernel::new();
    let task = TASK_SELF_PORT as u64;
    let cell = map_scratch(&mut kernel, 0x4000);
    let prev_cell = map_scratch(&mut kernel, 0x4000);

    // Receive+send port R.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_ALLOCATE,
        &[task, MACH_PORT_RIGHT_RECEIVE as u64, cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let rport = read_u32_guest(&kernel, cell);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_INSERT_RIGHT,
        &[
            task,
            rport as u64,
            rport as u64,
            MACH_MSG_TYPE_MAKE_SEND as u64,
        ],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    // Bump the send right count to three.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_MOD_REFS,
        &[task, rport as u64, MACH_PORT_RIGHT_SEND as u64, 2],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);

    // Notify port N (receive right only).
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_ALLOCATE,
        &[task, MACH_PORT_RIGHT_RECEIVE as u64, cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let notify = read_u32_guest(&kernel, cell);

    write_guest(&mut kernel, prev_cell, &0xAAAA_AAAAu32.to_le_bytes());
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_REQUEST_NOTIFICATION,
        &[
            task,
            rport as u64,
            MACH_NOTIFY_DEAD_NAME as u64,
            0,
            notify as u64,
            MACH_MSG_TYPE_MAKE_SEND_ONCE as u64,
            prev_cell,
        ],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, prev_cell), 0);
    // The DNREQUEST type bit is visible while the request is armed.
    let (_, state) = call_mach(&mut kernel, MACH_PORT_TYPE, &[task, rport as u64, cell]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(
        read_u32_guest(&kernel, cell),
        MACH_PORT_TYPE_SEND_RECEIVE | MACH_PORT_TYPE_DNREQUEST
    );

    // Destroying the receive right turns the three send refs into a dead name.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_MOD_REFS,
        &[task, rport as u64, MACH_PORT_RIGHT_RECEIVE as u64, !0u64],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let (_, state) = call_mach(&mut kernel, MACH_PORT_TYPE, &[task, rport as u64, cell]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, cell), MACH_PORT_TYPE_DEAD_NAME);

    // Sending to the dead name fails with MACH_SEND_INVALID_DEST.
    let msg = map_scratch(&mut kernel, 0x4000);
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        24,
        rport,
        0,
        0,
        1,
    );
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG, 24, 0, 0, 0, 0],
    );
    assert_eq!(state.x[0], MACH_SEND_INVALID_DEST);
    // Receiving from the dead name is invalid.
    let rcv = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 64, rport as u64, 0, 0],
    );
    assert_eq!(state.x[0], MACH_RCV_INVALID_NAME);

    // Exactly one dead-name notification arrived on N.
    assert_eq!(kernel.ports.queued_messages(notify), 1);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 64, notify as u64, 0, 0],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, rcv + 4), 36);
    assert_eq!(read_i32_guest(&kernel, rcv + 20), MACH_NOTIFY_DEAD_NAME);
    assert_eq!(read_u32_guest(&kernel, rcv + 12), notify);
    assert_eq!(read_u32_guest(&kernel, rcv + 32), rport);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 64, notify as u64, 0, 0],
    );
    assert_eq!(state.x[0], MACH_RCV_TIMED_OUT);
    assert_eq!(kernel.ports.queued_messages(notify), 0);

    // The dead name carries all three send refs.
    for _ in 0..2 {
        let (_, state) = call_mach(&mut kernel, MACH_PORT_DEALLOCATE, &[task, rport as u64]);
        assert_eq!(state.x[0], KERN_SUCCESS);
        let (_, state) = call_mach(&mut kernel, MACH_PORT_TYPE, &[task, rport as u64, cell]);
        assert_eq!(state.x[0], KERN_SUCCESS);
        assert_eq!(read_u32_guest(&kernel, cell), MACH_PORT_TYPE_DEAD_NAME);
    }
    let (_, state) = call_mach(&mut kernel, MACH_PORT_DEALLOCATE, &[task, rport as u64]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    let (_, state) = call_mach(&mut kernel, MACH_PORT_TYPE, &[task, rport as u64, cell]);
    assert_eq!(state.x[0], KERN_INVALID_NAME);
    let (_, state) = call_mach(&mut kernel, MACH_PORT_DEALLOCATE, &[task, rport as u64]);
    assert_eq!(state.x[0], KERN_INVALID_NAME);
    // Clean up the notify port.
    let (_, state) = call_mach(&mut kernel, MACH_PORT_DEALLOCATE, &[task, notify as u64]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(kernel.ports.dynamic_count(), 0);
    assert_eq!(kernel.ports.total_rights(), 3);
    assert_eq!(kernel.ports.object_count(), 3);
}

#[test]
fn mach_msg_rcv_large_requeues_and_reports_required_size() {
    let mut kernel = Kernel::new();
    let task = TASK_SELF_PORT as u64;
    let cell = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_ALLOCATE,
        &[task, MACH_PORT_RIGHT_RECEIVE as u64, cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let port = read_u32_guest(&kernel, cell);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_INSERT_RIGHT,
        &[
            task,
            port as u64,
            port as u64,
            MACH_MSG_TYPE_MAKE_SEND as u64,
        ],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);

    let msg = map_scratch(&mut kernel, 0x4000);
    let rcv = map_scratch(&mut kernel, 0x4000);
    let size = 48u32; // 24-byte header + 24-byte body
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        size,
        port,
        0,
        0,
        4242,
    );
    let body: Vec<u8> = (0..24u8).collect();
    write_guest(&mut kernel, msg + 24, &body);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG, size as u64, 0, 0, 0, 0],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(kernel.ports.queued_messages(port), 1);

    // Too-small buffer with MACH_RCV_LARGE: reports required size and keeps
    // the message queued.
    write_guest(&mut kernel, rcv, &[0xAAu8; 32]);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG | MACH_RCV_LARGE, 0, 16, port as u64, 0, 0],
    );
    assert_eq!(state.x[0], MACH_RCV_TOO_LARGE);
    assert_eq!(read_u32_guest(&kernel, rcv + 4), size);
    assert_eq!(read_u32_guest(&kernel, rcv), 0xAAAA_AAAA);
    assert_eq!(kernel.ports.queued_messages(port), 1);

    // With MACH_RCV_LARGE_IDENTITY the receiver name is patched into
    // msgh_local_port as well.
    write_guest(&mut kernel, rcv, &[0xAAu8; 32]);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[
            rcv,
            MACH_RCV_MSG | MACH_RCV_LARGE | MACH_RCV_LARGE_IDENTITY,
            0,
            16,
            port as u64,
            0,
            0,
        ],
    );
    assert_eq!(state.x[0], MACH_RCV_TOO_LARGE);
    assert_eq!(read_u32_guest(&kernel, rcv + 4), size);
    assert_eq!(read_u32_guest(&kernel, rcv + 12), port);
    assert_eq!(kernel.ports.queued_messages(port), 1);

    // Big-enough second receive succeeds with the queued message intact.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 56, port as u64, 0, 0],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32_guest(&kernel, rcv + 20), 4242);
    assert_eq!(read_bytes_guest(&kernel, rcv + 24, 24), body);
    assert_eq!(kernel.ports.queued_messages(port), 0);
}

#[test]
fn mach_msg_timeouts_and_pending_signal_interrupts() {
    let mut kernel = Kernel::new();
    let task = TASK_SELF_PORT as u64;
    let cell = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_ALLOCATE,
        &[task, MACH_PORT_RIGHT_RECEIVE as u64, cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let port = read_u32_guest(&kernel, cell);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_INSERT_RIGHT,
        &[
            task,
            port as u64,
            port as u64,
            MACH_MSG_TYPE_MAKE_SEND as u64,
        ],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    // Separate always-empty receive port for timeout/interrupt receive tests.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_PORT_ALLOCATE,
        &[task, MACH_PORT_RIGHT_RECEIVE as u64, cell],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);
    let empty = read_u32_guest(&kernel, cell);

    let msg = map_scratch(&mut kernel, 0x4000);
    let rcv = map_scratch(&mut kernel, 0x4000);

    // Empty receive: explicit zero timeout and a tiny 1 ms timeout both
    // expire immediately with MACH_RCV_TIMED_OUT (never hang).
    let start = Instant::now();
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[
            rcv,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            32,
            empty as u64,
            0,
            0,
        ],
    );
    assert_eq!(state.x[0], MACH_RCV_TIMED_OUT);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[
            rcv,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            32,
            empty as u64,
            1,
            0,
        ],
    );
    assert_eq!(state.x[0], MACH_RCV_TIMED_OUT);
    assert!(start.elapsed() < std::time::Duration::from_secs(2));

    // Fill the default 5-message queue.
    for id in 1..=5i32 {
        write_header(
            &mut kernel,
            msg,
            MACH_MSG_TYPE_COPY_SEND,
            24,
            port,
            0,
            0,
            id,
        );
        let (_, state) = call_mach(
            &mut kernel,
            MACH_MSG_TRAP,
            &[msg, MACH_SEND_MSG, 24, 0, 0, 0, 0],
        );
        assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    }
    // Full queue: timeout=0 and timeout=1ms report MACH_SEND_TIMED_OUT;
    // without the timeout option the non-blocking model reports NO_BUFFER.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG | MACH_SEND_TIMEOUT, 24, 0, 0, 0, 0],
    );
    assert_eq!(state.x[0], MACH_SEND_TIMED_OUT);
    let start = Instant::now();
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG | MACH_SEND_TIMEOUT, 24, 0, 0, 0, 1],
    );
    assert_eq!(state.x[0], MACH_SEND_TIMED_OUT);
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG, 24, 0, 0, 0, 0],
    );
    assert_eq!(state.x[0], MACH_SEND_NO_BUFFER);

    // Mark SIGUSR1 (30) pending: an unmasked pending signal interrupts a
    // non-zero timeout wait, a masked one does not, and timeout==0 wins.
    let pid = kernel.pid as u64;
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[pid, 30, 0]);
    assert_ok(&state, 0);
    assert_ne!(kernel.signals.pending, 0);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[
            rcv,
            MACH_RCV_MSG | MACH_RCV_INTERRUPT | MACH_RCV_TIMEOUT,
            0,
            32,
            empty as u64,
            1,
            0,
        ],
    );
    assert_eq!(state.x[0], MACH_RCV_INTERRUPTED);
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[
            rcv,
            MACH_RCV_MSG | MACH_RCV_INTERRUPT | MACH_RCV_TIMEOUT,
            0,
            32,
            empty as u64,
            0,
            0,
        ],
    );
    assert_eq!(state.x[0], MACH_RCV_TIMED_OUT);
    kernel.signals.mask |= 1 << 29;
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[
            rcv,
            MACH_RCV_MSG | MACH_RCV_INTERRUPT | MACH_RCV_TIMEOUT,
            0,
            32,
            empty as u64,
            1,
            0,
        ],
    );
    assert_eq!(state.x[0], MACH_RCV_TIMED_OUT);
    kernel.signals.mask = 0;
    // Full queue + pending signal + MACH_SEND_INTERRUPT -> INTERRUPTED.
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG | MACH_SEND_INTERRUPT, 24, 0, 0, 0, 0],
    );
    assert_eq!(state.x[0], MACH_SEND_INTERRUPTED);
    // The signal remains pending (delivery is a later milestone).
    assert_ne!(kernel.signals.pending, 0);
}

#[test]
fn pipe_eof_epipe_dup_dup2_and_capacity_semantics() {
    let tree = VfsTree::new();
    let mut kernel = tree.kernel();
    let _fds = map_scratch(&mut kernel, 0x4000);
    let buf = map_scratch(&mut kernel, 0x8000);
    let dst = buf + 0x4000;

    // Basic round trip + EOF after last writer closes.
    let (_, state) = call_bsd(&mut kernel, SYS_PIPE, &[]);
    assert!(!state.carry(), "pipe failed: {state:?}");
    let r1 = state.x[0];
    let w1 = state.x[1];
    write_guest(&mut kernel, buf, b"abc");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[w1, buf, 3]);
    assert_ok(&state, 3);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[w1]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[r1, dst, 8]);
    assert_ok(&state, 3);
    assert_eq!(read_bytes_guest(&kernel, dst, 3), b"abc");
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[r1, dst, 8]);
    assert_ok(&state, 0);

    // Write with no readers -> EPIPE.
    let (_, state) = call_bsd(&mut kernel, SYS_PIPE, &[]);
    assert!(!state.carry(), "pipe failed: {state:?}");
    let r2 = state.x[0];
    let w2 = state.x[1];
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[r2]);
    assert_ok(&state, 0);
    write_guest(&mut kernel, buf, b"x");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[w2, buf, 1]);
    assert_err(&state, EPIPE);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[w2]);
    assert_ok(&state, 0);

    // dup() shares the pipe end: closing one descriptor keeps the pipe alive
    // until the last descriptor for that open file description closes.
    let (_, state) = call_bsd(&mut kernel, SYS_PIPE, &[]);
    assert!(!state.carry(), "pipe failed: {state:?}");
    let r3 = state.x[0];
    let w3 = state.x[1];
    let (_, state) = call_bsd(&mut kernel, SYS_DUP, &[w3]);
    assert!(!state.carry());
    assert!(state.x[0] >= 3);
    let w4 = state.x[0];
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[w3]);
    assert_ok(&state, 0);
    write_guest(&mut kernel, buf, b"dup ok");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[w4, buf, 6]);
    assert_ok(&state, 6);
    let (_, state) = call_bsd(&mut kernel, SYS_DUP, &[r3]);
    assert!(!state.carry());
    assert!(state.x[0] >= 3);
    let r4 = state.x[0];
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[r3]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[r4, dst, 16]);
    assert_ok(&state, 6);
    assert_eq!(read_bytes_guest(&kernel, dst, 6), b"dup ok");
    // Closing the last read descriptor makes writes fail with EPIPE.
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[r4]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[w4, buf, 1]);
    assert_err(&state, EPIPE);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[w4]);
    assert_ok(&state, 0);

    // dup2() to an explicit descriptor also shares the open file description.
    let (_, state) = call_bsd(&mut kernel, SYS_PIPE, &[]);
    assert!(!state.carry(), "pipe failed: {state:?}");
    let r5 = state.x[0];
    let w5 = state.x[1];
    let (_, state) = call_bsd(&mut kernel, SYS_DUP2, &[w5, 50]);
    assert_ok(&state, 50);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[w5]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_DUP2, &[r5, 51]);
    assert_ok(&state, 51);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[r5]);
    assert_ok(&state, 0);
    write_guest(&mut kernel, buf, b"dup2");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[50, buf, 4]);
    assert_ok(&state, 4);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[51, dst, 16]);
    assert_ok(&state, 4);
    assert_eq!(read_bytes_guest(&kernel, dst, 4), b"dup2");
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[51]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[50, buf, 1]);
    assert_err(&state, EPIPE);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[50]);
    assert_ok(&state, 0);

    // 16 KiB pipe capacity: full writes get EAGAIN; a write that partially
    // fits returns the accepted prefix; blocking waits cannot happen in the
    // single-threaded kernel and also surface as EAGAIN.
    let (_, state) = call_bsd(&mut kernel, SYS_PIPE, &[]);
    assert!(!state.carry(), "pipe failed: {state:?}");
    let r6 = state.x[0];
    let w6 = state.x[1];
    write_guest(&mut kernel, buf, &[0x5Au8; 16384]);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[w6, buf, 16384]);
    assert_ok(&state, 16384);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[w6, buf, 1]);
    assert_err(&state, EAGAIN);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[r6, dst, 100]);
    assert_ok(&state, 100);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[w6, buf, 150]);
    assert_ok(&state, 100);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[w6, buf, 1]);
    assert_err(&state, EAGAIN);

    // Empty pipe with a live writer returns EAGAIN (non-blocking model);
    // after the writer closes it returns 0 (EOF).
    let (_, state) = call_bsd(&mut kernel, SYS_PIPE, &[]);
    assert!(!state.carry(), "pipe failed: {state:?}");
    let r7 = state.x[0];
    let w7 = state.x[1];
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[r7, dst, 8]);
    assert_err(&state, EAGAIN);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[w7]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[r7, dst, 8]);
    assert_ok(&state, 0);
}

#[test]
fn executable_file_ids_match_stat_and_fsgetpath_roundtrip() {
    let tree = VfsTree::new();
    tree.mkdir("bin");
    tree.write("bin/ls", b"fake macho");
    let mut kernel = tree.kernel();

    // The launcher emits executable_file=0x{ROOT_DEV:x},0x{inode_of(path):x};
    // stat64 must report the same (st_dev, st_ino) and fsgetpath must map
    // that identity back to the canonical path.
    let st = kernel.vfs.as_ref().unwrap().stat("/bin/ls").unwrap();
    assert_eq!(st.st_dev, macsandbox_vfs::ROOT_DEV);
    assert_eq!(st.st_ino, macsandbox_vfs::inode_of("/bin/ls"));

    let path = put_cstr(&mut kernel, b"/bin/ls");
    let statbuf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, SYS_STAT64, &[path, statbuf]);
    assert_ok(&state, 0);
    let gst = read_stat64_guest(&kernel, statbuf);
    let objid = macsandbox_vfs::inode_of("/bin/ls");
    assert_eq!(gst.st_dev, macsandbox_vfs::ROOT_DEV);
    assert_eq!(gst.st_ino, objid);

    let buf = map_scratch(&mut kernel, 0x4000);
    let fsid_buf = map_scratch(&mut kernel, 0x4000);
    let mut fsid_bytes = [0u8; 8];
    fsid_bytes[0..4].copy_from_slice(&macsandbox_vfs::ROOT_DEV.to_le_bytes());
    write_guest(&mut kernel, fsid_buf, &fsid_bytes);
    let (_, state) = call_bsd(&mut kernel, SYS_FSGETPATH, &[buf, 128, fsid_buf, objid]);
    assert_ok(&state, 8);
    assert_eq!(read_bytes_guest(&kernel, buf, 8), b"/bin/ls\0");
}

#[test]
fn writable_tmp_overlay_basics_while_system_tree_is_erofs() {
    let tree = VfsTree::new();
    tree.mkdir("bin");
    tree.write("bin/tool", b"run");
    let mut kernel = tree.kernel();
    let buf = map_scratch(&mut kernel, 0x4000);
    let statbuf = map_scratch(&mut kernel, 0x4000);

    // Create, write, stat and read /tmp/new.txt.
    let p_new = put_cstr(&mut kernel, b"/tmp/new.txt");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[
            p_new,
            (vabi::O_WRONLY | vabi::O_CREAT | vabi::O_TRUNC) as u64,
            0o644,
        ],
    );
    assert_ok(&state, 3);
    write_guest(&mut kernel, buf, b"hello tmp");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[3, buf, 9]);
    assert_ok(&state, 9);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[3]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_STAT64, &[p_new, statbuf]);
    assert_ok(&state, 0);
    let st = read_stat64_guest(&kernel, statbuf);
    assert_eq!(st.st_mode & vabi::S_IFMT, vabi::S_IFREG);
    assert_eq!(st.st_size, 9);
    assert_eq!(st.st_dev, macsandbox_vfs::DATA_DEV);
    assert_eq!(st.st_ino, macsandbox_vfs::inode_of("/private/tmp/new.txt"));

    // /private/tmp is the same overlay file.
    let p_private = put_cstr(&mut kernel, b"/private/tmp/new.txt");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[p_private, vabi::O_RDONLY as u64, 0],
    );
    assert_ok(&state, 3);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[3, buf, 32]);
    assert_ok(&state, 9);
    assert_eq!(read_bytes_guest(&kernel, buf, 9), b"hello tmp");
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[3]);
    assert_ok(&state, 0);

    // rename from /tmp to /private/tmp crosses the alias to the same root.
    let p_old = put_cstr(&mut kernel, b"/tmp/new.txt");
    let p_new2 = put_cstr(&mut kernel, b"/private/tmp/moved.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_RENAME, &[p_old, p_new2]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_STAT64, &[p_old, statbuf]);
    assert_err(&state, ENOENT);
    let p_moved = put_cstr(&mut kernel, b"/tmp/moved.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_STAT64, &[p_moved, statbuf]);
    assert_ok(&state, 0);
    assert_eq!(read_stat64_guest(&kernel, statbuf).st_size, 9);
    // fsgetpath maps the overlay inode back to the canonical path.
    let fsid_buf = map_scratch(&mut kernel, 0x4000);
    let mut fsid_bytes = [0u8; 8];
    fsid_bytes[0..4].copy_from_slice(&macsandbox_vfs::ROOT_DEV.to_le_bytes());
    write_guest(&mut kernel, fsid_buf, &fsid_bytes);
    let objid = macsandbox_vfs::inode_of("/private/tmp/moved.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_FSGETPATH, &[buf, 128, fsid_buf, objid]);
    assert_ok(&state, "/private/tmp/moved.txt".len() as u64 + 1);
    assert_eq!(
        read_bytes_guest(&kernel, buf, "/private/tmp/moved.txt".len() + 1),
        b"/private/tmp/moved.txt\0"
    );

    // mkdir, create inside it, fstat updates after write, lseek/read,
    // O_APPEND, O_TRUNC and directory enumeration.
    let p_sub = put_cstr(&mut kernel, b"/tmp/sub");
    let (_, state) = call_bsd(&mut kernel, SYS_MKDIR, &[p_sub, 0o755]);
    assert_ok(&state, 0);
    let p_a = put_cstr(&mut kernel, b"/tmp/sub/a.txt");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[
            p_a,
            (vabi::O_RDWR | vabi::O_CREAT | vabi::O_TRUNC) as u64,
            0o644,
        ],
    );
    assert_ok(&state, 3);
    write_guest(&mut kernel, buf, b"abc");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[3, buf, 3]);
    assert_ok(&state, 3);
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT64, &[3, statbuf]);
    assert_ok(&state, 0);
    assert_eq!(read_stat64_guest(&kernel, statbuf).st_size, 3);
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[3, 0, vabi::SEEK_SET as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[3, buf, 8]);
    assert_ok(&state, 3);
    assert_eq!(read_bytes_guest(&kernel, buf, 3), b"abc");
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[3]);
    assert_ok(&state, 0);

    let p_dir = put_cstr(&mut kernel, b"/tmp/sub");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[p_dir, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    );
    assert_ok(&state, 3);
    let dirbuf = map_scratch(&mut kernel, 0x4000);
    let pos = dirbuf + 0x2000;
    let (_, state) = call_bsd(&mut kernel, SYS_GETDIRENTRIES64, &[3, dirbuf, 2048, pos]);
    let bytes = state.x[0] as usize;
    assert!(!state.carry());
    let entries = parse_dirents_simple(&read_bytes_guest(&kernel, dirbuf, bytes));
    let names: Vec<&str> = entries.iter().map(|e| e.3.as_str()).collect();
    assert_eq!(names, vec![".", "..", "a.txt"]);
    assert_eq!(entries[2].0, macsandbox_vfs::inode_of("/private/tmp/sub/a.txt"));
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[3]);
    assert_ok(&state, 0);

    // O_APPEND and O_TRUNC on the overlay file.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[p_a, (vabi::O_WRONLY | vabi::O_APPEND) as u64, 0],
    );
    assert_ok(&state, 3);
    write_guest(&mut kernel, buf, b"Z");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[3, buf, 1]);
    assert_ok(&state, 1);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[3]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[p_a, vabi::O_RDONLY as u64, 0]);
    assert_ok(&state, 3);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[3, buf, 8]);
    assert_ok(&state, 4);
    assert_eq!(read_bytes_guest(&kernel, buf, 4), b"abcZ");
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[3]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[p_a, (vabi::O_WRONLY | vabi::O_TRUNC) as u64, 0],
    );
    assert_ok(&state, 3);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[3]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[p_a, vabi::O_RDONLY as u64, 0]);
    assert_ok(&state, 3);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[3, buf, 8]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[3]);
    assert_ok(&state, 0);

    // /private/var/tmp (and /var/tmp alias) work too.
    let p_var = put_cstr(&mut kernel, b"/private/var/tmp/v");
    let (_, state) = call_bsd(&mut kernel, SYS_MKDIR, &[p_var, 0o755]);
    assert_ok(&state, 0);
    let p_vx = put_cstr(&mut kernel, b"/var/tmp/v/x");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[p_vx, (vabi::O_WRONLY | vabi::O_CREAT) as u64, 0o644],
    );
    assert_ok(&state, 3);
    write_guest(&mut kernel, buf, b"ok");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[3, buf, 2]);
    assert_ok(&state, 2);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[3]);
    assert_ok(&state, 0);
    let p_canon = put_cstr(&mut kernel, b"/private/var/tmp/v/x");
    let (_, state) = call_bsd(&mut kernel, SYS_STAT64, &[p_canon, statbuf]);
    assert_ok(&state, 0);
    assert_eq!(
        read_stat64_guest(&kernel, statbuf).st_ino,
        macsandbox_vfs::inode_of("/private/var/tmp/v/x")
    );

    // unlink/rmdir semantics inside the overlay.
    let p_dir_path = put_cstr(&mut kernel, b"/tmp/sub");
    let (_, state) = call_bsd(&mut kernel, SYS_UNLINK, &[p_dir_path]);
    assert_err(&state, EPERM);
    let p_rmdir = put_cstr(&mut kernel, b"/tmp/sub");
    let (_, state) = call_bsd(&mut kernel, SYS_RMDIR, &[p_rmdir]);
    assert_err(&state, ENOTEMPTY);
    let p_a_path = put_cstr(&mut kernel, b"/tmp/sub/a.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_UNLINK, &[p_a_path]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_UNLINK, &[p_a_path]);
    assert_err(&state, ENOENT);
    let (_, state) = call_bsd(&mut kernel, SYS_RMDIR, &[p_rmdir]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_RMDIR, &[p_rmdir]);
    assert_err(&state, ENOENT);

    // access(W_OK) succeeds for /tmp and fails for the system tree.
    let p_tmp = put_cstr(&mut kernel, b"/tmp");
    let (_, state) = call_bsd(&mut kernel, SYS_ACCESS, &[p_tmp, vabi::W_OK as u64]);
    assert_ok(&state, 0);
    let p_bin = put_cstr(&mut kernel, b"/bin");
    let (_, state) = call_bsd(&mut kernel, SYS_ACCESS, &[p_bin, vabi::W_OK as u64]);
    assert_err(&state, EACCES);

    // The system tree remains read-only: create/mkdir/unlink/rename EROFS.
    let p_bin_new = put_cstr(&mut kernel, b"/bin/new");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[p_bin_new, (vabi::O_WRONLY | vabi::O_CREAT) as u64, 0o644],
    );
    assert_err(&state, EROFS);
    let p_usr_x = put_cstr(&mut kernel, b"/bin/newdir");
    let (_, state) = call_bsd(&mut kernel, SYS_MKDIR, &[p_usr_x, 0o755]);
    assert_err(&state, EROFS);
    let p_tool = put_cstr(&mut kernel, b"/bin/tool");
    let (_, state) = call_bsd(&mut kernel, SYS_UNLINK, &[p_tool]);
    assert_err(&state, EROFS);
    let p_hijack = put_cstr(&mut kernel, b"/bin/hijack");
    let (_, state) = call_bsd(&mut kernel, SYS_RENAME, &[p_moved, p_hijack]);
    assert_err(&state, EROFS);
    let (_, state) = call_bsd(&mut kernel, SYS_STAT64, &[p_moved, statbuf]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_UNLINK, &[p_moved]);
    assert_ok(&state, 0);

    // Opt-out constructor keeps /tmp read-only as well.
    tree.mkdir("tmp");
    let mut read_only = Kernel::with_vfs(Vfs::without_tmp(tree.root.clone()));
    let p_ro = put_cstr(&mut read_only, b"/tmp/ro.txt");
    let (_, state) = call_bsd(
        &mut read_only,
        SYS_OPEN,
        &[p_ro, (vabi::O_WRONLY | vabi::O_CREAT) as u64, 0o644],
    );
    assert_err(&state, EROFS);
    let p_ro_dir = put_cstr(&mut read_only, b"/tmp/rodir");
    let (_, state) = call_bsd(&mut read_only, SYS_MKDIR, &[p_ro_dir, 0o755]);
    assert_err(&state, EROFS);
}

#[test]
fn iokit_mig_hook_routes_matching_service() {
    let mut kernel = Kernel::new();
    let msg = map_scratch(&mut kernel, 0x4000);
    let reply_port = kernel
        .ports
        .allocate_receive(crate::ports::PortKind::ReplyPort);

    let mut dict = std::collections::BTreeMap::new();
    dict.insert(
        "IOProviderClass".to_string(),
        macsandbox_iokit::Value::String("AppleSMC".into()),
    );
    let matching = macsandbox_iokit::plist::to_binary(&macsandbox_iokit::Value::Dictionary(dict));
    let mut request = Vec::new();
    request.extend_from_slice(&0x1513u32.to_le_bytes());
    let send_size = 36 + matching.len().div_ceil(4) * 4;
    request.extend_from_slice(&(send_size as u32).to_le_bytes());
    request.extend_from_slice(&0x101u32.to_le_bytes());
    request.extend_from_slice(&reply_port.to_le_bytes());
    request.extend_from_slice(&0u32.to_le_bytes());
    request.extend_from_slice(&2880u32.to_le_bytes());
    request.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    request.extend_from_slice(&(matching.len() as u32).to_le_bytes());
    request.extend_from_slice(&matching);
    while request.len() < send_size {
        request.push(0);
    }
    write_guest(&mut kernel, msg, &request);

    let bits_and_size = 0x1513u64 | ((send_size as u64) << 32);
    let remote_and_local = 0x101u64 | (u64::from(reply_port) << 32);
    let voucher_and_id = 2880u64 << 32;
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG2_TRAP,
        &[
            msg,
            0x2_0000_0003,
            bits_and_size,
            remote_and_local,
            voucher_and_id,
            0,
            0x400,
            0,
        ],
    );
    assert_eq!(state.x[0], KERN_SUCCESS);

    let reply = kernel.memory.read_bytes(msg, 40).expect("reply bytes");
    let bits = u32::from_le_bytes(reply[0..4].try_into().unwrap());
    let size = u32::from_le_bytes(reply[4..8].try_into().unwrap());
    let id = u32::from_le_bytes(reply[20..24].try_into().unwrap());
    let count = u32::from_le_bytes(reply[24..28].try_into().unwrap());
    let port = u32::from_le_bytes(reply[28..32].try_into().unwrap());
    assert_eq!(bits & 0x8000_0000, 0x8000_0000);
    assert_eq!(size, 40);
    assert_eq!(id, 2980);
    assert_eq!(count, 1);
    let entry_id = kernel.iokit.entry_for_port(port).expect("service port");
    assert_eq!(
        kernel.iokit.registry.entry(entry_id).unwrap().name,
        "AppleSMC"
    );
}

// ---------------------------------------------------------------------------
// Sandbox policy enforcement (network gate + shared-folder mounts)
// ---------------------------------------------------------------------------

use macsandbox_policy::Policy;

struct ShareScratch {
    dir: std::path::PathBuf,
}

impl ShareScratch {
    fn new() -> Self {
        static NEXT_SHARE: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join("test-tmp");
        std::fs::create_dir_all(&base).expect("create share base");
        let base = std::fs::canonicalize(&base).unwrap_or(base);
        let dir = base.join(format!(
            "kernel-share-{}-{}",
            std::process::id(),
            NEXT_SHARE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create share dir");
        Self { dir }
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let p = self.dir.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("parent");
        }
        std::fs::write(p, bytes).expect("write share file");
    }
}

impl Drop for ShareScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn network_syscalls_are_gated_by_policy() {
    // Default policy allows network: the socket layer is still unimplemented,
    // so socket() reaches the ENOSYS path and is counted.
    let mut kernel = Kernel::new();
    assert!(kernel.policy.network);
    let (outcome, state) = call_bsd(&mut kernel, SYS_SOCKET, &[2, 1, 0]);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_err(&state, ENOSYS);
    assert_eq!(kernel.unimplemented_syscalls().get("socket"), Some(&1));
    assert!(kernel.denials().is_empty());

    // Turning network off refuses socket-like calls with EPERM and records the
    // denial instead of counting them as unimplemented.
    kernel.set_policy(Policy::deny_all());
    for (number, name) in [
        (SYS_SOCKET, "socket"),
        (SYS_CONNECT, "connect"),
        (SYS_SENDTO, "sendto"),
        (SYS_RECVFROM, "recvfrom"),
        (SYS_SOCKETPAIR, "socketpair"),
        (SYS_BIND, "bind"),
        (SYS_LISTEN, "listen"),
        (SYS_ACCEPT, "accept"),
    ] {
        let (_, state) = call_bsd(&mut kernel, number, &[0, 0, 0]);
        assert_err(&state, EPERM);
        assert_eq!(
            kernel.unimplemented_syscalls().get(name),
            if name == "socket" { Some(&1) } else { None },
            "{name} must not be counted as unimplemented while denied"
        );
    }
    assert_eq!(kernel.denials().len(), 8);
    let last = kernel.denials().last().expect("denial entry");
    assert_eq!(last.capability, Some(macsandbox_policy::Capability::Network));
    assert!(last.reason.contains("accept"), "{}", last.reason);
    assert!(last.reason.contains("denied"), "{}", last.reason);

    // Re-enabling network returns to the allowed (ENOSYS) path.
    kernel.set_policy(Policy::standard());
    let (_, state) = call_bsd(&mut kernel, SYS_SOCKET, &[2, 1, 0]);
    assert_err(&state, ENOSYS);
    assert_eq!(kernel.unimplemented_syscalls().get("socket"), Some(&2));
    assert_eq!(kernel.denials().len(), 8);

    // Kernel::with_policy installs the policy up front.
    let mut denied = Kernel::with_policy(Policy::deny_all());
    assert!(!denied.policy.network);
    let (_, state) = call_bsd(&mut denied, SYS_SOCKET, &[2, 1, 0]);
    assert_err(&state, EPERM);
    assert_eq!(denied.denials().len(), 1);
}

#[test]
fn policy_shared_folders_are_read_only_through_syscalls() {
    let tree = VfsTree::new();
    tree.write("etc/hosts", b"guest-os");
    let shares = ShareScratch::new();
    let docs = shares.dir.join("docs");
    std::fs::create_dir_all(&docs).expect("docs dir");
    shares.write("docs/readme.txt", b"shared-data");
    shares.write("outside.txt", b"host-secret");

    let mut policy = Policy::standard();
    policy
        .add_shared_folder(&docs, "docs")
        .expect("valid shared folder");
    let mut kernel = Kernel::with_vfs_and_policy(Vfs::new(tree.root.clone()), policy);
    assert_eq!(
        kernel
            .vfs
            .as_ref()
            .map(|vfs| vfs.shares().len())
            .unwrap_or(0),
        1
    );

    // Read from the share through open/read.
    let path = put_cstr(&mut kernel, b"/Volumes/Shared/docs/readme.txt");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[path, vabi::O_RDONLY as u64, 0],
    );
    assert_ok(&state, 3);
    kernel.memory.unmap(path, 0x4000).unwrap();
    let buf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[3, buf, 64]);
    assert_ok(&state, 11);
    assert_eq!(read_bytes_guest(&kernel, buf, 11), b"shared-data");

    // Writes to the share fail with EROFS.
    let path = put_cstr(&mut kernel, b"/Volumes/Shared/docs/readme.txt");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[path, vabi::O_WRONLY as u64, 0],
    );
    assert_err(&state, EROFS);
    kernel.memory.unmap(path, 0x4000).unwrap();

    // Traversal out of the share does not reach the guest's /etc/hosts or the
    // host file next to the share.
    let path = put_cstr(&mut kernel, b"/Volumes/Shared/docs/../../etc/hosts");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[path, vabi::O_RDONLY as u64, 0],
    );
    assert_err(&state, ENOENT);
    kernel.memory.unmap(path, 0x4000).unwrap();
    let path = put_cstr(&mut kernel, b"/Volumes/Shared/docs/../../../outside.txt");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[path, vabi::O_RDONLY as u64, 0],
    );
    assert_err(&state, ENOENT);
    kernel.memory.unmap(path, 0x4000).unwrap();

    // The guest OS tree is still reachable separately.
    let path = put_cstr(&mut kernel, b"/etc/hosts");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[path, vabi::O_RDONLY as u64, 0],
    );
    assert_ok(&state, 4);
    kernel.memory.unmap(path, 0x4000).unwrap();
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[4, buf, 64]);
    assert_ok(&state, 8);
    assert_eq!(read_bytes_guest(&kernel, buf, 8), b"guest-os");

    // set_policy after attach_vfs remounts shares (none here).
    let mut kernel2 = Kernel::new();
    kernel2.attach_vfs(Vfs::new(tree.root.clone()));
    let mut policy2 = Policy::deny_all();
    policy2
        .add_shared_folder(&docs, "docs")
        .expect("valid shared folder");
    kernel2.set_policy(policy2);
    assert_eq!(
        kernel2
            .vfs
            .as_ref()
            .map(|vfs| vfs.shares().len())
            .unwrap_or(0),
        1
    );
}
