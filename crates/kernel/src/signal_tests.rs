//! Signal, delivery-frame, SIGPIPE, and exception-port tests (spec §5).
//!
//! These live in their own module so `tests.rs` only needed the one-line
//! `sigreturn` update from the old ENOSYS scaffold.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;

use crate::abi::{
    EAGAIN, EFAULT, EINTR, EINVAL, ENOMEM, EPERM, EPIPE, ESRCH, KERN_INVALID_ARGUMENT,
    KERN_INVALID_RIGHT, KERN_SUCCESS, MACH_MSG_SUCCESS, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, MACH_MSG2_TRAP, MACH_RCV_MSG, MACH_SEND_MSG, MACH_THREAD_SELF,
    MACH64_SEND_KOBJECT_CALL, NSIG, SA_NOCLDSTOP, SA_NOCLDWAIT, SA_NODEFER, SA_ONSTACK,
    SA_RESETHAND, SA_RESTART, SA_SIGINFO, SA_USERSPACE_MASK, SIG_BLOCK, SIG_CANTMASK, SIG_DFL,
    SIG_IGN, SIG_SETMASK, SIG_UNBLOCK, SIGALTSTACK_MIN_SIZE, SS_DISABLE, SS_ONSTACK, SYS_CLOSE,
    SYS_FCNTL, SYS_GETPID, SYS_KILL, SYS_PIPE, SYS_PTHREAD_KILL, SYS_PTHREAD_SIGMASK,
    SYS_SIGACTION, SYS_SIGALTSTACK, SYS_SIGPENDING, SYS_SIGPROCMASK, SYS_SIGRETURN, SYS_WRITE,
    sigmask,
};
use crate::signals::frame::{self, FrameError, NeonState, SIGFRAME_STACK_ADJUST, SavedThreadState};
use crate::signals::*;
use crate::{Kernel, SyscallOutcome, TASK_SELF_PORT, THREAD_SELF_PORT, Vfs};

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

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(!state.carry(), "expected carry clear, got {state:?}");
    assert_eq!(state.x[0], expected_x0, "unexpected x0: {state:?}");
    assert_eq!(state.x[1], 0, "x1 must be zero on success: {state:?}");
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

fn write_u32_guest(kernel: &mut Kernel, addr: u64, value: u32) {
    write_guest(kernel, addr, &value.to_le_bytes());
}

fn write_i32_guest(kernel: &mut Kernel, addr: u64, value: i32) {
    write_guest(kernel, addr, &value.to_le_bytes());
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

fn write_sigaction_raw(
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

fn read_sigaction_raw(kernel: &Kernel, addr: u64) -> (u64, u32, u32) {
    let bytes = read_bytes_guest(kernel, addr, 16);
    let handler = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let mask = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let flags = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    (handler, mask, flags)
}

fn install_action(
    kernel: &mut Kernel,
    scratch: u64,
    sig: u32,
    handler: u64,
    tramp: u64,
    mask: u32,
    flags: u32,
) -> GuestState {
    write_sigaction_raw(kernel, scratch, handler, tramp, mask, flags);
    call_bsd(kernel, SYS_SIGACTION, &[sig as u64, scratch, 0]).1
}

fn set_altstack(kernel: &mut Kernel, scratch: u64, sp: u64, size: u64, flags: i32) -> GuestState {
    write_u64_guest(kernel, scratch, sp);
    write_u64_guest(kernel, scratch + 8, size);
    write_i32_guest(kernel, scratch + 16, flags);
    call_bsd(kernel, SYS_SIGALTSTACK, &[scratch, 0]).1
}

/// A mapped main stack plus a `GuestState` whose registers have recognizable
/// values and NZCV = 0b1010 (N and C set).
fn mapped_stack(kernel: &mut Kernel) -> (u64, GuestState) {
    let base = map_scratch(kernel, 0x4000);
    let sp = (base + 0x3000) & !0xF;
    let mut state = GuestState {
        sp,
        pc: 0x1_0000_1234,
        nzcv: 0xA,
        ..GuestState::default()
    };
    for (i, reg) in state.x.iter_mut().enumerate() {
        *reg = 0x1000_0000 + i as u64;
    }
    (base, state)
}

fn post_user(kernel: &mut Kernel, sig: u32) -> bool {
    let pid = kernel.pid;
    let uid = kernel.uid;
    kernel.post_signal_process(sig, SigInfo::user(sig, pid, uid))
}

// -- temp VFS root for pipe tests -------------------------------------------

static NEXT_VFS_ID: AtomicU64 = AtomicU64::new(0);

struct TempVfs {
    root: PathBuf,
}

impl TempVfs {
    fn new() -> Self {
        let id = NEXT_VFS_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-signal-vfs-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create temp root");
        Self { root }
    }

    fn kernel(&self) -> Kernel {
        Kernel::with_vfs(Vfs::new(self.root.clone()))
    }
}

impl Drop for TempVfs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

// ---------------------------------------------------------------------------
// Default actions and signal numbers
// ---------------------------------------------------------------------------

#[test]
fn default_action_table_matches_xnu_sigprop() {
    // (signal, expected default action, expected extra prop bits)
    let expected: [(u32, DefaultAction, u8); 31] = [
        (SIGHUP, DefaultAction::Terminate, 0),
        (SIGINT, DefaultAction::Terminate, 0),
        (SIGQUIT, DefaultAction::CoreDump, 0),
        (SIGILL, DefaultAction::CoreDump, 0),
        (SIGTRAP, DefaultAction::CoreDump, 0),
        (SIGABRT, DefaultAction::CoreDump, 0),
        (SIGEMT, DefaultAction::CoreDump, 0),
        (SIGFPE, DefaultAction::CoreDump, 0),
        (SIGKILL, DefaultAction::Terminate, SIGPROP_CANTMASK),
        (SIGBUS, DefaultAction::CoreDump, 0),
        (SIGSEGV, DefaultAction::CoreDump, 0),
        (SIGSYS, DefaultAction::CoreDump, 0),
        (SIGPIPE, DefaultAction::Terminate, 0),
        (SIGALRM, DefaultAction::Terminate, 0),
        (SIGTERM, DefaultAction::Terminate, 0),
        (SIGURG, DefaultAction::Ignore, 0),
        (SIGSTOP, DefaultAction::Stop, SIGPROP_CANTMASK),
        (SIGTSTP, DefaultAction::Stop, SIGPROP_TTYSTOP),
        (SIGCONT, DefaultAction::Continue, 0),
        (SIGCHLD, DefaultAction::Ignore, 0),
        (SIGTTIN, DefaultAction::Stop, SIGPROP_TTYSTOP),
        (SIGTTOU, DefaultAction::Stop, SIGPROP_TTYSTOP),
        (SIGIO, DefaultAction::Ignore, 0),
        (SIGXCPU, DefaultAction::Terminate, 0),
        (SIGXFSZ, DefaultAction::Terminate, 0),
        (SIGVTALRM, DefaultAction::Terminate, 0),
        (SIGPROF, DefaultAction::Terminate, 0),
        (SIGWINCH, DefaultAction::Ignore, 0),
        (SIGINFO, DefaultAction::Ignore, 0),
        (SIGUSR1, DefaultAction::Terminate, 0),
        (SIGUSR2, DefaultAction::Terminate, 0),
    ];
    assert_eq!(expected.len(), NSIG - 1);
    for (sig, action, extra) in expected {
        assert_eq!(
            default_action(sig),
            action,
            "default action for {} ({sig})",
            signal_name(sig)
        );
        let prop = sigprop(sig);
        assert!(!signal_name(sig).eq("SIG?"), "missing name for {sig}");
        if action == DefaultAction::Terminate {
            assert_eq!(prop & SIGPROP_KILL | prop & SIGPROP_CORE, SIGPROP_KILL);
        } else if action == DefaultAction::CoreDump {
            assert_eq!(
                prop & (SIGPROP_KILL | SIGPROP_CORE),
                SIGPROP_KILL | SIGPROP_CORE
            );
        } else if action == DefaultAction::Stop {
            assert_eq!(prop & SIGPROP_STOP, SIGPROP_STOP);
        } else {
            assert_eq!(prop & SIGPROP_IGNORE, SIGPROP_IGNORE);
        }
        if action == DefaultAction::Continue {
            assert_eq!(prop & SIGPROP_CONT, SIGPROP_CONT);
        }
        assert_eq!(prop & extra, extra, "extra prop bits for {sig}");
    }
    assert_eq!(default_action(0), DefaultAction::Ignore);
    assert_eq!(default_action(32), DefaultAction::Ignore);
    assert_eq!(signal_name(0), "SIG?");
    assert!(is_unmaskable(SIGKILL));
    assert!(is_unmaskable(SIGSTOP));
    assert!(!is_unmaskable(SIGTERM));
    assert_eq!(signal_exit_code(SIGTERM), 143);
    assert_eq!(signal_exit_code(SIGKILL), 137);
    assert_eq!(SIGPROP_TABLE[0], 0);
}

// ---------------------------------------------------------------------------
// sigaction / dispositions
// ---------------------------------------------------------------------------

#[test]
fn sigaction_dispositions_flags_sanitizing_and_errors() {
    let mut kernel = Kernel::new();
    let scratch = map_scratch(&mut kernel, 0x4000);
    let osa = scratch + 0x100;

    // Default query.
    let (_, state) = call_bsd(&mut kernel, SYS_SIGACTION, &[SIGUSR1 as u64, 0, osa]);
    assert_ok(&state, 0);
    assert_eq!(read_sigaction_raw(&kernel, osa), (SIG_DFL, 0, 0));

    // Install with every user flag plus kernel-only/deprecated bits and a
    // mask that includes SIGKILL/SIGSTOP: only user flags and mask bits
    // survive, and `sa_tramp` is preserved for delivery.
    let all_flags = SA_ONSTACK
        | SA_RESTART
        | SA_RESETHAND
        | SA_NOCLDSTOP
        | SA_NODEFER
        | SA_NOCLDWAIT
        | SA_SIGINFO
        | SA_USERTRAMP
        | SA_64REGSET
        | 0x8000_0000;
    let stamp = install_action(
        &mut kernel,
        scratch,
        SIGUSR1,
        0x1111_2222_3333_4444,
        0x5555_6666_7777_8888,
        0xffff_ffff,
        all_flags,
    );
    assert_ok(&stamp, 0);
    let stored = kernel.signals.actions[SIGUSR1 as usize];
    assert_eq!(stored.handler, 0x1111_2222_3333_4444);
    assert_eq!(stored.tramp, 0x5555_6666_7777_8888);
    assert_eq!(stored.mask, !SIG_CANTMASK);
    assert_eq!(stored.flags, SA_USERSPACE_MASK);
    assert_eq!(stored.flags & (SA_USERTRAMP | SA_64REGSET), 0);
    assert!(stored.is_caught());
    assert!(stored.is_siginfo());
    assert!(stored.uses_altstack());
    assert!(stored.restarts_syscalls());
    assert!(stored.resets_on_delivery());
    assert!(stored.nodefer());
    assert!(stored.nocldstop());
    assert!(stored.nocldwait());

    // Querying returns the previous action.
    let (_, state) = call_bsd(&mut kernel, SYS_SIGACTION, &[SIGUSR1 as u64, 0, osa]);
    assert_ok(&state, 0);
    assert_eq!(
        read_sigaction_raw(&kernel, osa),
        (0x1111_2222_3333_4444, !SIG_CANTMASK, SA_USERSPACE_MASK)
    );

    // SIG_IGN clears pending bits immediately, even for blocked signals.
    kernel.signals.mask = 0;
    assert!(post_user(&mut kernel, SIGUSR1));
    assert!(kernel.signals.is_pending(SIGUSR1));
    assert_ok(
        &install_action(&mut kernel, scratch, SIGUSR1, SIG_IGN, 0, 0, 0),
        0,
    );
    assert!(!kernel.signals.is_pending(SIGUSR1));
    assert!(kernel.signals.is_ignored(SIGUSR1));
    assert!(!post_user(&mut kernel, SIGUSR1));

    // Back to SIG_DFL restores default termination.
    assert_ok(
        &install_action(&mut kernel, scratch, SIGUSR1, SIG_DFL, 0, 0, 0),
        0,
    );
    assert!(post_user(&mut kernel, SIGUSR1));

    // Invalid signals: 0, NSIG, negative, SIGKILL, SIGSTOP.
    for sig in [0u64, NSIG as u64, u64::MAX, SIGKILL as u64, SIGSTOP as u64] {
        let (_, state) = call_bsd(&mut kernel, SYS_SIGACTION, &[sig, 0, osa]);
        assert_err(&state, EINVAL);
    }

    // Copyin/copyout failures do not install the new action.
    write_sigaction_raw(&mut kernel, scratch, 0xaaaa, 0, 0, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_SIGACTION, &[SIGUSR1 as u64, scratch, 0x10]);
    assert_err(&state, EFAULT);
    assert_eq!(kernel.signals.actions[SIGUSR1 as usize].handler, SIG_DFL);
    let (_, state) = call_bsd(&mut kernel, SYS_SIGACTION, &[SIGUSR1 as u64, 0x10, 0]);
    assert_err(&state, EFAULT);

    // SIG_HOLD (5) is not a valid disposition on Darwin; stored verbatim as
    // a handler value but never treated as SIG_DFL/SIG_IGN.
    assert_ok(
        &install_action(&mut kernel, scratch, SIGUSR1, SIG_HOLD, 0, 0, 0),
        0,
    );
    assert!(kernel.signals.actions[SIGUSR1 as usize].is_caught());
}

// ---------------------------------------------------------------------------
// Masks: SIGKILL/SIGSTOP are unmaskable
// ---------------------------------------------------------------------------

#[test]
fn masking_sigprocmask_pthread_sigmask_and_cantmask() {
    let mut kernel = Kernel::new();
    let scratch = map_scratch(&mut kernel, 0x4000);
    let mask_in = scratch;
    let mask_out = scratch + 0x100;

    // Start with every bit set including SIGKILL/SIGSTOP: only the maskable
    // bits may be blocked.
    write_u32_guest(&mut kernel, mask_in, 0xffff_ffff);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SIGPROCMASK,
        &[SIG_SETMASK, mask_in, mask_out],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.signals.mask, !SIG_CANTMASK);
    assert_eq!(kernel.signals.process_mask, !SIG_CANTMASK);
    assert_eq!(read_u32_guest(&kernel, mask_out), 0);
    assert!(!kernel.signals.is_blocked(SIGKILL));
    assert!(!kernel.signals.is_blocked(SIGSTOP));
    assert!(kernel.signals.is_blocked(SIGINT));
    assert!(kernel.signals.is_blocked(SIGUSR2));

    // `is_blocked` also refuses forged masks containing the cantmask bits.
    let mut forged = kernel.signals.clone();
    forged.mask |= SIG_CANTMASK;
    assert!(!forged.is_blocked(SIGKILL));
    assert!(!forged.is_blocked(SIGSTOP));

    // UNBLOCK clears bits; old mask is reported.
    write_u32_guest(
        &mut kernel,
        mask_in,
        sigmask(SIGINT) | sigmask(SIGUSR2) | sigmask(SIGKILL),
    );
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SIGPROCMASK,
        &[SIG_UNBLOCK, mask_in, mask_out],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, mask_out), !SIG_CANTMASK);
    assert!(!kernel.signals.is_blocked(SIGINT));
    assert!(!kernel.signals.is_blocked(SIGUSR2));
    assert!(kernel.signals.is_blocked(SIGTERM));

    // __pthread_sigmask changes the thread mask only (process_mask unchanged)
    // and also strips cantmask bits.
    let before_process_mask = kernel.signals.process_mask;
    write_u32_guest(&mut kernel, mask_in, sigmask(SIGTERM) | sigmask(SIGKILL));
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PTHREAD_SIGMASK,
        &[SIG_SETMASK, mask_in, mask_out],
    );
    assert_ok(&state, 0);
    let expected_old = !SIG_CANTMASK & !(sigmask(SIGINT) | sigmask(SIGUSR2));
    assert_eq!(read_u32_guest(&kernel, mask_out), expected_old);
    assert_eq!(kernel.signals.mask, sigmask(SIGTERM));
    assert_eq!(kernel.signals.process_mask, before_process_mask);

    // BLOCK sets; set == NULL reports old mask without validating how.
    write_u32_guest(&mut kernel, mask_in, sigmask(SIGINT));
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SIGPROCMASK,
        &[SIG_BLOCK, mask_in, mask_out],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.signals.mask, sigmask(SIGTERM) | sigmask(SIGINT));
    let (_, state) = call_bsd(&mut kernel, SYS_SIGPROCMASK, &[99, 0, mask_out]);
    assert_ok(&state, 0);
    assert_eq!(
        read_u32_guest(&kernel, mask_out),
        sigmask(SIGTERM) | sigmask(SIGINT)
    );

    // Invalid how with a non-null set is EINVAL and leaves the mask alone.
    let (_, state) = call_bsd(&mut kernel, SYS_SIGPROCMASK, &[99, mask_in, mask_out]);
    assert_err(&state, EINVAL);
    assert_eq!(kernel.signals.mask, sigmask(SIGTERM) | sigmask(SIGINT));

    // Bad set/old-set pointers are EFAULT.
    let (_, state) = call_bsd(&mut kernel, SYS_SIGPROCMASK, &[SIG_BLOCK, 0x10, 0]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_SIGPROCMASK, &[SIG_BLOCK, 0, 0x10]);
    assert_err(&state, EFAULT);
}

// ---------------------------------------------------------------------------
// Pending sets and posting
// ---------------------------------------------------------------------------

#[test]
fn pending_posting_consume_and_sigpending() {
    let mut kernel = Kernel::new();
    let mut sigset = crate::signals::SignalState {
        mask: sigmask(SIGUSR1),
        ..crate::signals::SignalState::default()
    };
    assert!(sigset.post_process(SIGUSR1, SigInfo::user(SIGUSR1, 7, 501)));
    assert!(sigset.post_thread(SIGUSR2, SigInfo::user(SIGUSR2, 7, 501)));
    assert!(sigset.is_pending(SIGUSR1));
    assert!(sigset.is_pending(SIGUSR2));
    assert_eq!(sigset.process_pending, sigmask(SIGUSR1));
    assert_eq!(sigset.pending, sigmask(SIGUSR1) | sigmask(SIGUSR2));
    assert_eq!(
        sigset.effective_pending(),
        sigmask(SIGUSR1) | sigmask(SIGUSR2)
    );

    // SIGUSR1 is blocked, SIGUSR2 is deliverable and has the lower number
    // among deliverable signals.
    assert_eq!(sigset.next_deliverable(), Some(SIGUSR2));
    let taken = sigset.consume_pending(SIGUSR2).expect("pending info");
    assert_eq!(taken.signo, SIGUSR2);
    assert_eq!(taken.code, SI_USER);
    assert_eq!(taken.pid, 7);
    assert_eq!(taken.uid, 501);
    assert!(!sigset.is_pending(SIGUSR2));
    assert_eq!(sigset.next_deliverable(), None);

    // Unblocking makes SIGUSR1 deliverable.
    sigset
        .apply_sigmask(SIG_UNBLOCK, sigmask(SIGUSR1), true)
        .unwrap();
    assert_eq!(sigset.next_deliverable(), Some(SIGUSR1));
    // Consuming clears both the thread and process bit.
    let taken = sigset.consume_pending(SIGUSR1).expect("pending info");
    assert_eq!(taken.signo, SIGUSR1);
    assert_eq!(sigset.pending, 0);
    assert_eq!(sigset.process_pending, 0);
    assert!(sigset.consume_pending(SIGUSR1).is_none());

    // Default-ignore signals are dropped at post time; SIGCONT is never
    // dropped even though its default is Ignore|Continue.
    for sig in [SIGCHLD, SIGURG, SIGWINCH, SIGINFO, SIGIO] {
        assert!(!sigset.post_process(sig, SigInfo::for_signal(sig)), "{sig}");
        assert!(!sigset.is_pending(sig));
    }
    assert!(!sigset.post_process(0, SigInfo::default()));
    assert!(!sigset.post_process(NSIG as u32, SigInfo::default()));
    assert!(sigset.post_process(SIGCONT, SigInfo::for_signal(SIGCONT)));
    assert_eq!(sigset.next_deliverable(), Some(SIGCONT));

    // SIGKILL / SIGSTOP are deliverable even when every mask bit is set.
    let mut blocked = crate::signals::SignalState {
        mask: !0,
        ..crate::signals::SignalState::default()
    };
    assert!(blocked.post_process(SIGKILL, SigInfo::user(SIGKILL, 7, 501)));
    assert!(blocked.post_process(SIGSTOP, SigInfo::user(SIGSTOP, 7, 501)));
    assert_eq!(blocked.next_deliverable(), Some(SIGKILL));
    blocked.consume_pending(SIGKILL);
    assert_eq!(blocked.next_deliverable(), Some(SIGSTOP));
    blocked.consume_pending(SIGSTOP);
    assert_eq!(blocked.next_deliverable(), None);

    // sigpending reports the union; writing a bad pointer is EFAULT.
    let _ = &mut kernel;
    let out = map_scratch(&mut kernel, 0x4000);
    assert!(
        kernel
            .signals
            .post_process(SIGUSR1, SigInfo::user(SIGUSR1, 1, 501))
    );
    kernel.signals.mark_pending(SIGUSR2);
    let (_, state) = call_bsd(&mut kernel, SYS_SIGPENDING, &[out]);
    assert_ok(&state, 0);
    assert_eq!(
        read_u32_guest(&kernel, out),
        sigmask(SIGUSR1) | sigmask(SIGUSR2)
    );
    let (_, state) = call_bsd(&mut kernel, SYS_SIGPENDING, &[0x10]);
    assert_err(&state, EFAULT);
    // NULL is accepted as a no-op (XNU checks `if (uap->osv)`).
    let (_, state) = call_bsd(&mut kernel, SYS_SIGPENDING, &[0]);
    assert_ok(&state, 0);
}

// ---------------------------------------------------------------------------
// kill / pthread_kill / __disable_threadsignal
// ---------------------------------------------------------------------------

#[test]
fn kill_self_process_group_and_errors() {
    let mut kernel = Kernel::new();
    let pid = kernel.pid as u64;
    let pgid = kernel.pgid as u64;

    // pid > 0 targeting self.
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[pid, SIGUSR1 as u64, 0]);
    assert_ok(&state, 0);
    assert!(kernel.signals.is_pending(SIGUSR1));
    assert_eq!(kernel.signals.process_pending, sigmask(SIGUSR1));

    // sig 0 is an existence check only.
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[pid, 0, 0]);
    assert_ok(&state, 0);
    assert_eq!(kernel.signals.process_pending, sigmask(SIGUSR1));

    // Unknown positive pid.
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[424242, SIGTERM as u64, 0]);
    assert_err(&state, ESRCH);

    // pid 0: own process group (self).
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[0, SIGUSR2 as u64, 0]);
    assert_ok(&state, 0);
    assert!(kernel.signals.is_pending(SIGUSR1));

    // pid -1: broadcast (self, not init).
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[-1i64 as u64, SIGUSR2 as u64, 0]);
    assert_ok(&state, 0);

    // pid = -pgid: own process group.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_KILL,
        &[(-(pgid as i64)) as u64, SIGUSR2 as u64, 0],
    );
    assert_ok(&state, 0);

    // Missing process group.
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[-999i64 as u64, SIGTERM as u64, 0]);
    assert_err(&state, ESRCH);

    // Invalid signal numbers: negative, NSIG, huge.
    for sig in [(-1i64) as u64, NSIG as u64, 1000] {
        let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[pid, sig, 0]);
        assert_err(&state, EINVAL);
    }

    // `posix` only affects group/broadcast not-found errno, not single-pid.
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[424242, SIGTERM as u64, 1]);
    assert_err(&state, ESRCH);
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[-999i64 as u64, SIGTERM as u64, 1]);
    assert_err(&state, ESRCH);

    // Init (pid 1): self-signalling is allowed, but group/broadcast excludes
    // init, yielding EPERM with posix=1 and ESRCH with posix=0.
    let mut init = Kernel::new();
    init.pid = 1;
    init.pgid = 1;
    let (_, state) = call_bsd(&mut init, SYS_KILL, &[1, SIGUSR1 as u64, 0]);
    assert_ok(&state, 0);
    assert_eq!(init.signals.process_pending, sigmask(SIGUSR1));
    for posix in [0u64, 1] {
        let expected = if posix == 1 { EPERM } else { ESRCH };
        for target in [0u64, (-1i64) as u64, (-1i64) as u64] {
            let (_, state) = call_bsd(&mut init, SYS_KILL, &[target, SIGUSR2 as u64, posix]);
            assert_err(&state, expected);
        }
        let (_, state) = call_bsd(
            &mut init,
            SYS_KILL,
            &[(-1i64) as u64, SIGUSR2 as u64, posix],
        );
        assert_err(&state, expected);
    }
    // Single positive pid other than self is ESRCH regardless of posix.
    let (_, state) = call_bsd(&mut init, SYS_KILL, &[2, SIGTERM as u64, 0]);
    assert_err(&state, ESRCH);

    // `raise` is libSystem's kill(getpid(), sig): same as pid == self.
    let (_, state) = call_bsd(&mut kernel, SYS_KILL, &[pid, SIGTERM as u64, 0]);
    assert_ok(&state, 0);
}

#[test]
fn can_signal_rules() {
    let root = SignalCred {
        pid: 100,
        uid: 0,
        euid: 0,
        svuid: 0,
        sid: 1,
    };
    let alice = SignalCred {
        pid: 200,
        uid: 501,
        euid: 501,
        svuid: 501,
        sid: 1,
    };
    let bob = SignalCred {
        pid: 300,
        uid: 502,
        euid: 502,
        svuid: 502,
        sid: 2,
    };
    let init = SignalCred {
        pid: 1,
        uid: 0,
        euid: 0,
        svuid: 0,
        sid: 1,
    };
    let saved_alice = SignalCred {
        pid: 400,
        uid: 502,
        euid: 502,
        svuid: 501,
        sid: 2,
    };

    // Everyone can signal themselves, even pid 1.
    assert!(can_signal(&alice, &alice, SIGKILL));
    assert!(can_signal(&init, &init, SIGKILL));
    // Nobody else may signal init even as root.
    assert!(!can_signal(&root, &init, SIGTERM));
    assert!(!can_signal(&alice, &init, SIGCONT));
    // Root may signal anything else.
    assert!(can_signal(&root, &alice, SIGKILL));
    assert!(can_signal(&root, &bob, SIGTERM));
    // Real or effective uid matching real or saved uid.
    assert!(can_signal(&alice, &alice, SIGTERM));
    let mut other_euid = alice;
    other_euid.euid = 0;
    assert!(can_signal(&other_euid, &alice, SIGTERM)); // root euid
    let mut other_same_uid = bob;
    other_same_uid.uid = 501;
    assert!(can_signal(&other_same_uid, &alice, SIGTERM));
    let mut other_saved = bob;
    other_saved.euid = 501;
    assert!(can_signal(&other_saved, &alice, SIGTERM));
    // Saved uid of target matches sender's real/effective uid.
    let mut sender_matches_saved = bob;
    sender_matches_saved.uid = 501;
    sender_matches_saved.euid = 501;
    assert!(can_signal(&sender_matches_saved, &saved_alice, SIGTERM));
    // Different uid/session: denied, except SIGCONT within a session.
    assert!(!can_signal(&alice, &bob, SIGTERM));
    assert!(!can_signal(&alice, &bob, SIGCONT));
    let mut same_session = bob;
    same_session.sid = alice.sid;
    same_session.uid = 777;
    same_session.euid = 777;
    let alice_target = SignalCred {
        uid: 501,
        euid: 501,
        svuid: 501,
        ..same_session
    };
    let alice_target = SignalCred {
        pid: 999,
        ..alice_target
    };
    assert!(!can_signal(&same_session, &alice_target, SIGTERM));
    // SIGCONT works even without uid match when sessions are equal.
    let target = SignalCred {
        pid: 500,
        uid: 1,
        euid: 1,
        svuid: 1,
        sid: 9,
    };
    let sender = SignalCred {
        pid: 501,
        uid: 2,
        euid: 2,
        svuid: 2,
        sid: 9,
    };
    assert!(can_signal(&sender, &target, SIGCONT));
    assert!(!can_signal(&sender, &target, SIGTERM));
}

#[test]
fn pthread_kill_thread_validation_and_disable_threadsignal() {
    let mut kernel = Kernel::new();
    let (_, state) = call_mach(&mut kernel, MACH_THREAD_SELF, &[]);
    let thread_port = state.x[0];
    assert_eq!(thread_port, THREAD_SELF_PORT as u64);

    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PTHREAD_KILL,
        &[thread_port, SIGUSR1 as u64],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.signals.pending, sigmask(SIGUSR1));
    assert_eq!(kernel.signals.pending_info[SIGUSR1 as usize].code, SI_USER);

    // sig 0 only validates the port.
    let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_KILL, &[thread_port, 0]);
    assert_ok(&state, 0);
    assert_eq!(kernel.signals.pending, sigmask(SIGUSR1));

    // Invalid signal numbers, including negative and NSIG.
    for sig in [(-1i64) as u64, NSIG as u64, 1000] {
        let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_KILL, &[thread_port, sig]);
        assert_err(&state, EINVAL);
    }
    // Bad ports: null, unmapped name, and a non-thread (task) port.
    let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_KILL, &[0, SIGUSR1 as u64]);
    assert_err(&state, ESRCH);
    let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_KILL, &[0xdead, SIGUSR1 as u64]);
    assert_err(&state, ESRCH);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PTHREAD_KILL,
        &[TASK_SELF_PORT as u64, SIGUSR1 as u64],
    );
    assert_err(&state, ESRCH);

    // __disable_threadsignal: further pthread_kill is ESRCH and delivery is
    // suppressed while pending bits remain recorded.
    let (_, state) = call_bsd(&mut kernel, SYS_DISABLE_THREADSIGNAL, &[0]);
    assert_ok(&state, 0);
    assert!(kernel.signals.no_sigmask);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PTHREAD_KILL,
        &[thread_port, SIGUSR2 as u64],
    );
    assert_err(&state, ESRCH);
    let (_base, mut stack) = mapped_stack(&mut kernel);
    assert_eq!(
        kernel.deliver_pending_signal(&mut stack),
        SignalOutcome::None
    );
    assert!(kernel.signals.is_pending(SIGUSR1));
    // Re-enable (not a Darwin syscall; direct state reset) and deliver.
    kernel.signals.no_sigmask = false;
    assert!(matches!(
        kernel.deliver_pending_signal(&mut stack),
        SignalOutcome::Terminate { .. }
    ));
}

// ---------------------------------------------------------------------------
// sigsuspend / __sigwait
// ---------------------------------------------------------------------------

#[test]
fn sigsuspend_returns_eintr_and_restores_mask() {
    let mut kernel = Kernel::new();
    let scratch = map_scratch(&mut kernel, 0x4000);

    // No pending signal: EINTR immediately and the original mask is restored
    // (non-blocking policy).
    let (_, state) = call_bsd(&mut kernel, SYS_SIGSUSPEND, &[sigmask(SIGINT) as u64]);
    assert_err(&state, EINTR);
    assert_eq!(kernel.signals.mask, 0);
    assert_eq!(kernel.signals.sigsuspend_old_mask, None);
    assert_eq!(
        kernel.deliver_pending_signal(&mut GuestState::default()),
        SignalOutcome::None
    );

    // SIGKILL/SIGSTOP bits in the argument are stripped.
    let (_, state) = call_bsd(
        &mut kernel,
        crate::signals::SYS_SIGSUSPEND_NOCANCEL,
        &[SIG_CANTMASK as u64],
    );
    assert_err(&state, EINTR);
    assert_eq!(kernel.signals.mask, 0);

    // Install a handler for SIGUSR1, block it, and make it pending.
    assert_ok(
        &install_action(
            &mut kernel,
            scratch,
            SIGUSR1,
            0x1111_2222,
            0x3333_4444,
            sigmask(SIGINT),
            SA_SIGINFO,
        ),
        0,
    );
    kernel.signals.mask = sigmask(SIGUSR1);
    assert!(post_user(&mut kernel, SIGUSR1));

    // sigsuspend with an empty mask unblocks SIGUSR1 temporarily.
    let (_, state) = call_bsd(&mut kernel, SYS_SIGSUSPEND, &[0]);
    assert_err(&state, EINTR);
    assert_eq!(kernel.signals.mask, 0);
    assert_eq!(kernel.signals.sigsuspend_old_mask, Some(sigmask(SIGUSR1)));

    // Delivery uses the pre-suspend mask as ucontext.uc_sigmask; the active
    // mask during the handler is the temporary mask plus catchmask + signal.
    let (_base, mut stack) = mapped_stack(&mut kernel);
    let outcome = kernel.deliver_pending_signal(&mut stack);
    let SignalOutcome::Handler(info) = outcome else {
        panic!("expected handler, got {outcome:?}");
    };
    assert_eq!(info.return_mask, sigmask(SIGUSR1));
    assert_eq!(info.mask_before, 0);
    assert_eq!(info.mask_after, sigmask(SIGINT) | sigmask(SIGUSR1));
    assert_eq!(
        read_u32_guest(&kernel, info.ucontext_addr + 4),
        sigmask(SIGUSR1)
    );
    assert_eq!(kernel.signals.sigsuspend_old_mask, None);

    // sigreturn restores the pre-suspend mask.
    let (_, restored) = call_bsd(&mut kernel, SYS_SIGRETURN, &[info.ucontext_addr, 0, 0]);
    assert!(restored.carry()); // NZCV 0xA from the saved CPSR
    assert_eq!(kernel.signals.mask, sigmask(SIGUSR1));
}

#[test]
fn sigwait_consumes_pending_without_running_handler() {
    let mut kernel = Kernel::new();
    let scratch = map_scratch(&mut kernel, 0x4000);
    let set_ptr = scratch;
    let sig_ptr = scratch + 0x100;

    // Install handlers for both signals so pending bits are visible as
    // handlers rather than default termination.
    assert_ok(
        &install_action(
            &mut kernel,
            scratch + 0x200,
            SIGUSR1,
            0x1111_2222,
            0x3333_4444,
            0,
            SA_SIGINFO,
        ),
        0,
    );
    assert_ok(
        &install_action(
            &mut kernel,
            scratch + 0x200,
            SIGUSR2,
            0x2222_3333,
            0x4444_5555,
            0,
            SA_SIGINFO,
        ),
        0,
    );

    // Validation: NULL set, unreadable set, empty/cantmask-only set.
    let (_, state) = call_bsd(&mut kernel, crate::signals::SYS_SIGWAIT, &[0, sig_ptr]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, crate::signals::SYS_SIGWAIT, &[0x10, sig_ptr]);
    assert_err(&state, EFAULT);
    write_u32_guest(&mut kernel, set_ptr, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        crate::signals::SYS_SIGWAIT,
        &[set_ptr, sig_ptr],
    );
    assert_err(&state, EINVAL);
    write_u32_guest(&mut kernel, set_ptr, SIG_CANTMASK);
    let (_, state) = call_bsd(
        &mut kernel,
        crate::signals::SYS_SIGWAIT,
        &[set_ptr, sig_ptr],
    );
    assert_err(&state, EINVAL);

    // Nothing pending in the set: non-blocking EAGAIN.
    write_u32_guest(&mut kernel, set_ptr, sigmask(SIGUSR1) | sigmask(SIGUSR2));
    let (_, state) = call_bsd(
        &mut kernel,
        crate::signals::SYS_SIGWAIT,
        &[set_ptr, sig_ptr],
    );
    assert_err(&state, EAGAIN);

    // Post two signals in the set: the lowest number is returned and consumed.
    assert!(post_user(&mut kernel, SIGUSR2));
    assert!(post_user(&mut kernel, SIGUSR1));
    let (_, state) = call_bsd(
        &mut kernel,
        crate::signals::SYS_SIGWAIT,
        &[set_ptr, sig_ptr],
    );
    assert_ok(&state, 0);
    assert_eq!(read_i32_guest(&kernel, sig_ptr), SIGUSR1 as i32);
    assert!(!kernel.signals.is_pending(SIGUSR1));
    assert!(kernel.signals.is_pending(SIGUSR2));

    // Handler does not run for the consumed signal; next delivery is SIGUSR2.
    let (_base, mut stack) = mapped_stack(&mut kernel);
    let outcome = kernel.deliver_pending_signal(&mut stack);
    let SignalOutcome::Handler(info) = outcome else {
        panic!("expected SIGUSR2 handler, got {outcome:?}");
    };
    assert_eq!(info.signal, SIGUSR2);

    // nocancel variant; a null sig out-pointer is accepted.
    let mut kernel2 = Kernel::new();
    let scratch2 = map_scratch(&mut kernel2, 0x4000);
    write_u32_guest(&mut kernel2, scratch2, sigmask(SIGTERM));
    assert!(post_user(&mut kernel2, SIGTERM));
    let (_, state) = call_bsd(
        &mut kernel2,
        crate::signals::SYS_SIGWAIT_NOCANCEL,
        &[scratch2, 0],
    );
    assert_ok(&state, 0);
    assert!(!kernel2.signals.is_pending(SIGTERM));

    // Bad sig out-pointer: EFAULT after the signal was consumed (XNU order).
    assert!(post_user(&mut kernel2, SIGTERM));
    let (_, state) = call_bsd(&mut kernel2, crate::signals::SYS_SIGWAIT, &[scratch2, 0x10]);
    assert_err(&state, EFAULT);
    assert!(!kernel2.signals.is_pending(SIGTERM));
}

// ---------------------------------------------------------------------------
// Delivery: frame layout, trampoline registers, sigreturn
// ---------------------------------------------------------------------------

#[test]
fn signal_delivery_builds_darwin_frame_and_sigreturn_restores_state() {
    let mut kernel = Kernel::new();
    let scratch = map_scratch(&mut kernel, 0x4000);
    let handler = 0x1111_2222_3333_4444u64;
    let tramp = 0x5555_6666_7777_8888u64;
    assert_ok(
        &install_action(
            &mut kernel,
            scratch,
            SIGUSR1,
            handler,
            tramp,
            sigmask(SIGINT),
            SA_SIGINFO | SA_RESTART,
        ),
        0,
    );

    let (_base, mut state) = mapped_stack(&mut kernel);
    let orig_sp = state.sp;
    let orig_pc = state.pc;
    let orig_nzcv = state.nzcv;
    let orig_x = state.x;
    let pid = kernel.pid;
    let uid = kernel.uid;

    assert!(post_user(&mut kernel, SIGUSR1));
    let outcome = kernel.deliver_pending_signal(&mut state);
    let SignalOutcome::Handler(info) = outcome else {
        panic!("expected handler, got {outcome:?}");
    };

    assert_eq!(info.signal, SIGUSR1);
    assert_eq!(info.handler, handler);
    assert!(info.tramp);
    assert!(!info.used_altstack);
    assert_eq!(info.mask_before, 0);
    assert_eq!(info.mask_after, sigmask(SIGINT) | sigmask(SIGUSR1));
    assert_eq!(info.return_mask, 0);
    assert_eq!(info.frame_sp, (orig_sp - SIGFRAME_STACK_ADJUST) & !0xF);
    assert_eq!(info.siginfo_addr, info.frame_sp);
    assert_eq!(info.ucontext_addr, info.frame_sp + 104);
    assert_eq!(info.mcontext_addr, info.frame_sp + 160);
    assert_eq!(info.frame_sp % 16, 0);

    // Entry registers follow XNU's arm64 trampoline convention.
    assert_eq!(state.pc, tramp);
    assert_eq!(state.sp, info.frame_sp);
    assert_eq!(state.nzcv, 0);
    assert_eq!(state.x[0], handler);
    assert_eq!(state.x[1], UC_FLAVOR as u64);
    assert_eq!(state.x[2], SIGUSR1 as u64);
    assert_eq!(state.x[3], info.siginfo_addr);
    assert_eq!(state.x[4], info.ucontext_addr);
    assert_eq!(
        state.x[5],
        info.ucontext_addr ^ kernel.signals.sigreturn_secret
    );
    // Other GPRs stay as they were in the interrupted context.
    for (i, expected) in orig_x.iter().enumerate().take(29).skip(6) {
        assert_eq!(state.x[i], *expected, "x{i}");
    }
    assert_eq!(state.x[29], orig_x[29]);
    assert_eq!(state.x[30], orig_x[30]);

    // Kernel state during the handler.
    assert_eq!(kernel.signals.mask, sigmask(SIGINT) | sigmask(SIGUSR1));
    assert!(!kernel.signals.on_altstack);
    assert!(!kernel.signals.is_pending(SIGUSR1));
    assert_eq!(kernel.signals.pending, 0);

    // ---- frame bytes ------------------------------------------------------
    let f = info.frame_sp;
    // siginfo_t @0..104
    assert_eq!(read_u32_guest(&kernel, f), SIGUSR1);
    assert_eq!(read_i32_guest(&kernel, f + 4), 0);
    assert_eq!(read_i32_guest(&kernel, f + 8), SI_USER);
    assert_eq!(read_i32_guest(&kernel, f + 12), pid);
    assert_eq!(read_u32_guest(&kernel, f + 16), uid);
    assert_eq!(read_i32_guest(&kernel, f + 20), 0);
    assert_eq!(read_u64_guest(&kernel, f + 24), orig_pc); // si_addr = interrupted PC
    assert_eq!(read_u64_guest(&kernel, f + 32), 0); // si_value
    assert_eq!(read_u64_guest(&kernel, f + 48), orig_sp); // pad[0] = interrupted SP

    // ucontext_t @104..160
    assert_eq!(read_i32_guest(&kernel, f + 104), 0); // uc_onstack
    assert_eq!(read_u32_guest(&kernel, f + 108), 0); // uc_sigmask (return mask)
    assert_eq!(read_u64_guest(&kernel, f + 112), f); // uc_stack.ss_sp = frame sp
    assert_eq!(read_u64_guest(&kernel, f + 120), 0); // uc_stack.ss_size (main stack)
    assert_eq!(read_i32_guest(&kernel, f + 128), 0); // uc_stack.ss_flags
    assert_eq!(read_u64_guest(&kernel, f + 136), 0); // uc_link
    assert_eq!(read_u64_guest(&kernel, f + 144), MCONTEXT_SIZE as u64);
    assert_eq!(read_u64_guest(&kernel, f + 152), f + 160);

    // mcontext64_t @160..976
    assert_eq!(read_u64_guest(&kernel, f + 160), orig_pc); // es.far
    assert_eq!(read_u32_guest(&kernel, f + 168), 0); // es.esr
    assert_eq!(read_u32_guest(&kernel, f + 172), 0); // es.exception
    for (i, expected) in orig_x.iter().enumerate().take(29) {
        assert_eq!(
            read_u64_guest(&kernel, f + 176 + i as u64 * 8),
            *expected,
            "saved x{i}"
        );
    }
    assert_eq!(read_u64_guest(&kernel, f + 408), orig_x[29]); // fp
    assert_eq!(read_u64_guest(&kernel, f + 416), orig_x[30]); // lr
    assert_eq!(read_u64_guest(&kernel, f + 424), orig_sp);
    assert_eq!(read_u64_guest(&kernel, f + 432), orig_pc);
    assert_eq!(read_u32_guest(&kernel, f + 440), (orig_nzcv & 0xF) << 28); // cpsr
    assert_eq!(read_u32_guest(&kernel, f + 444), 0); // flags
    // NEON state is zero with the default snapshot.
    for i in 0..32u64 {
        assert_eq!(read_u64_guest(&kernel, f + 448 + i * 16), 0);
        assert_eq!(read_u64_guest(&kernel, f + 448 + i * 16 + 8), 0);
    }
    assert_eq!(read_u32_guest(&kernel, f + 960), 0); // fpsr
    assert_eq!(read_u32_guest(&kernel, f + 964), 0); // fpcr

    // ---- sigreturn restores everything -----------------------------------
    let (_, restored) = call_bsd(&mut kernel, SYS_SIGRETURN, &[info.ucontext_addr, 0, 0]);
    for (i, expected) in orig_x.iter().enumerate() {
        assert_eq!(restored.x[i], *expected, "restored x{i}");
    }
    assert_eq!(restored.sp, orig_sp);
    assert_eq!(restored.pc, orig_pc);
    assert_eq!(restored.nzcv, orig_nzcv);
    assert!(restored.carry()); // NZCV 0xA has C set
    assert_eq!(kernel.signals.mask, 0);
    assert!(!kernel.signals.on_altstack);
    assert_eq!(kernel.take_sigreturn_neon(), Some(NeonState::default()));
    assert_eq!(kernel.take_sigreturn_neon(), None);
}

#[test]
fn delivery_saves_and_restores_neon_state() {
    let mut kernel = Kernel::new();
    let scratch = map_scratch(&mut kernel, 0x4000);
    assert_ok(
        &install_action(
            &mut kernel,
            scratch,
            SIGUSR1,
            0x1111_2222,
            0x3333_4444,
            0,
            SA_SIGINFO,
        ),
        0,
    );
    let (_base, mut state) = mapped_stack(&mut kernel);
    let mut neon = NeonState::default();
    for (i, q) in neon.q.iter_mut().enumerate() {
        *q = ((i as u128 + 1) << 64) | (0xABCD_0000 + i as u128);
    }
    neon.fpsr = 0x1234_5678;
    neon.fpcr = 0x9ABC_DEF0;

    assert!(post_user(&mut kernel, SIGUSR1));
    let SignalOutcome::Handler(info) = kernel.deliver_pending_signal_with_fp(&mut state, neon)
    else {
        panic!("expected handler");
    };
    let f = info.frame_sp; // frame bytes: q0 at +448, fpsr +960, fpcr +964
    for (i, expected) in neon.q.iter().enumerate().take(4) {
        let addr = f + 448 + i as u64 * 16;
        let bytes = read_bytes_guest(&kernel, addr, 16);
        let got = u128::from_le_bytes(bytes[..].try_into().unwrap());
        assert_eq!(got, *expected);
    }
    assert_eq!(read_u32_guest(&kernel, f + 960), neon.fpsr);
    assert_eq!(read_u32_guest(&kernel, f + 964), neon.fpcr);

    let (_, _restored) = call_bsd(&mut kernel, SYS_SIGRETURN, &[info.ucontext_addr, 0, 0]);
    assert_eq!(kernel.take_sigreturn_neon(), Some(neon));
}

#[test]
fn delivery_without_trampoline_uses_direct_handler_entry() {
    let mut kernel = Kernel::new();
    let scratch = map_scratch(&mut kernel, 0x4000);
    assert_ok(
        &install_action(&mut kernel, scratch, SIGUSR1, 0x1111_2222, 0, 0, SA_SIGINFO),
        0,
    );
    let (_base, mut state) = mapped_stack(&mut kernel);
    assert!(post_user(&mut kernel, SIGUSR1));
    let SignalOutcome::Handler(info) = kernel.deliver_pending_signal(&mut state) else {
        panic!("expected handler");
    };
    assert!(!info.tramp);
    assert_eq!(state.pc, 0x1111_2222);
    assert_eq!(state.x[0], SIGUSR1 as u64);
    assert_eq!(state.x[1], info.siginfo_addr);
    assert_eq!(state.x[2], info.ucontext_addr);

    // Classic (non-SA_SIGINFO) direct entry passes only x0 = signal.
    assert_ok(
        &install_action(&mut kernel, scratch, SIGUSR2, 0x2222_3333, 0, 0, 0),
        0,
    );
    let mut kernel2 = Kernel::new();
    let scratch2 = map_scratch(&mut kernel2, 0x4000);
    assert_ok(
        &install_action(&mut kernel2, scratch2, SIGUSR2, 0x2222_3333, 0, 0, 0),
        0,
    );
    let (_base2, mut state2) = mapped_stack(&mut kernel2);
    assert!(post_user(&mut kernel2, SIGUSR2));
    let SignalOutcome::Handler(info2) = kernel2.deliver_pending_signal(&mut state2) else {
        panic!("expected handler");
    };
    assert!(!info2.tramp);
    assert_eq!(state2.pc, 0x2222_3333);
    assert_eq!(state2.x[0], SIGUSR2 as u64);

    // With a trampoline, SA_SIGINFO clear uses UC_TRAD (1).
    let mut kernel3 = Kernel::new();
    let scratch3 = map_scratch(&mut kernel3, 0x4000);
    assert_ok(
        &install_action(
            &mut kernel3,
            scratch3,
            SIGUSR2,
            0x2222_3333,
            0x4444_5555,
            0,
            0,
        ),
        0,
    );
    let (_base3, mut state3) = mapped_stack(&mut kernel3);
    assert!(post_user(&mut kernel3, SIGUSR2));
    let SignalOutcome::Handler(info3) = kernel3.deliver_pending_signal(&mut state3) else {
        panic!("expected handler");
    };
    assert!(info3.tramp);
    assert_eq!(state3.pc, 0x4444_5555);
    assert_eq!(state3.x[1], UC_TRAD as u64);
}

#[test]
fn sa_nodefer_sa_resethand_and_handler_masks() {
    let mut kernel = Kernel::new();
    let scratch = map_scratch(&mut kernel, 0x4000);

    // SA_NODEFER + action mask: the signal itself is not added to the mask.
    assert_ok(
        &install_action(
            &mut kernel,
            scratch,
            SIGUSR1,
            0x1111_2222,
            0x3333_4444,
            sigmask(SIGINT),
            SA_NODEFER | SA_RESETHAND,
        ),
        0,
    );
    let (_base, mut state) = mapped_stack(&mut kernel);
    assert!(post_user(&mut kernel, SIGUSR1));
    let SignalOutcome::Handler(info) = kernel.deliver_pending_signal(&mut state) else {
        panic!("expected handler");
    };
    assert_eq!(info.mask_before, 0);
    assert_eq!(info.mask_after, sigmask(SIGINT));
    // SA_RESETHAND restored SIG_DFL.
    assert_eq!(
        kernel.signals.actions[SIGUSR1 as usize],
        SigAction::default()
    );
    assert!(kernel.signals.action(SIGUSR1).is_default());

    // Without SA_NODEFER the signal is blocked while its handler runs, and a
    // second pending copy stays pending until sigreturn restores the mask.
    let mut kernel2 = Kernel::new();
    let scratch2 = map_scratch(&mut kernel2, 0x4000);
    assert_ok(
        &install_action(
            &mut kernel2,
            scratch2,
            SIGUSR1,
            0x1111_2222,
            0x3333_4444,
            0,
            SA_SIGINFO,
        ),
        0,
    );
    let (_base2, mut state2) = mapped_stack(&mut kernel2);
    assert!(post_user(&mut kernel2, SIGUSR1));
    let SignalOutcome::Handler(info2) = kernel2.deliver_pending_signal(&mut state2) else {
        panic!("expected handler");
    };
    assert_eq!(info2.mask_after, sigmask(SIGUSR1));
    // Queue another SIGUSR1 while blocked: stays pending.
    assert!(post_user(&mut kernel2, SIGUSR1));
    assert_eq!(
        kernel2.deliver_pending_signal(&mut state2),
        SignalOutcome::None
    );
    // Resetting the mask to the pre-handler value via sigreturn makes it
    // deliverable again.
    let (_, restored) = call_bsd(&mut kernel2, SYS_SIGRETURN, &[info2.ucontext_addr, 0, 0]);
    assert!(restored.carry()); // NZCV 0xA from the saved CPSR
    assert_eq!(kernel2.signals.mask, 0);
    let mut stack2b = restored;
    assert!(matches!(
        kernel2.deliver_pending_signal(&mut stack2b),
        SignalOutcome::Handler(_)
    ));
}

// ---------------------------------------------------------------------------
// Alternate signal stack
// ---------------------------------------------------------------------------

#[test]
fn sigaltstack_validation_and_delivery_on_altstack() {
    let mut kernel = Kernel::new();
    let scratch = map_scratch(&mut kernel, 0x4000);
    let oss = scratch + 0x100;
    let alt_base = map_scratch(&mut kernel, 0x4000);
    let alt_size = 0x4000u64;

    // Too small (one byte under 8 KiB) -> ENOMEM.
    assert_err(
        &set_altstack(&mut kernel, scratch, alt_base, SIGALTSTACK_MIN_SIZE - 1, 0),
        ENOMEM,
    );
    // SS_ONSTACK or any other bit in ss_flags is EINVAL.
    for flags in [SS_ONSTACK, SS_DISABLE | SS_ONSTACK, 0x40] {
        assert_err(
            &set_altstack(&mut kernel, scratch, alt_base, alt_size, flags),
            EINVAL,
        );
    }
    // Install a valid stack.
    assert_ok(
        &set_altstack(&mut kernel, scratch, alt_base, alt_size, 0),
        0,
    );
    let (_, state) = call_bsd(&mut kernel, SYS_SIGALTSTACK, &[0, oss]);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, oss), alt_base);
    assert_eq!(read_u64_guest(&kernel, oss + 8), alt_size);
    assert_eq!(read_i32_guest(&kernel, oss + 16), 0);

    // While on the alternate stack: query reports SS_ONSTACK, disable is
    // EINVAL, installing a new stack is EPERM.
    kernel.signals.on_altstack = true;
    let (_, state) = call_bsd(&mut kernel, SYS_SIGALTSTACK, &[0, oss]);
    assert_ok(&state, 0);
    assert_eq!(read_i32_guest(&kernel, oss + 16), SS_ONSTACK);
    assert_err(
        &set_altstack(&mut kernel, scratch, alt_base, alt_size, SS_DISABLE),
        EINVAL,
    );
    assert_err(
        &set_altstack(&mut kernel, scratch, alt_base, alt_size, 0),
        EPERM,
    );
    kernel.signals.on_altstack = false;

    // SA_ONSTACK delivery: frame sits on the alt stack, uc_onstack records
    // the previous state (0), uc_stack describes the alt stack.
    assert_ok(
        &install_action(
            &mut kernel,
            scratch + 0x200,
            SIGUSR1,
            0x1111_2222,
            0x3333_4444,
            0,
            SA_ONSTACK | SA_SIGINFO | SA_NODEFER,
        ),
        0,
    );
    let (main_base, mut state) = mapped_stack(&mut kernel);
    let _ = main_base;
    let orig_sp = state.sp;
    assert!(post_user(&mut kernel, SIGUSR1));
    let SignalOutcome::Handler(info) = kernel.deliver_pending_signal(&mut state) else {
        panic!("expected handler");
    };
    assert!(info.used_altstack);
    let expected_frame = (alt_base + alt_size - SIGFRAME_STACK_ADJUST) & !0xF;
    assert_eq!(info.frame_sp, expected_frame);
    assert_eq!(state.sp, expected_frame);
    assert!(kernel.signals.on_altstack);
    let f = info.frame_sp;
    assert_eq!(read_i32_guest(&kernel, f + 104), 0); // was not on alt stack
    assert_eq!(read_u32_guest(&kernel, f + 108), 0);
    assert_eq!(read_u64_guest(&kernel, f + 112), f);
    assert_eq!(read_u64_guest(&kernel, f + 120), alt_size);
    assert_eq!(read_i32_guest(&kernel, f + 128), 0);
    assert_eq!(read_u64_guest(&kernel, f + 424), orig_sp); // saved original SP

    // While the handler runs on the alt stack, query/delivery behaviour:
    let handler_sp = state.sp;
    let (_, query_state) = call_bsd(&mut kernel, SYS_SIGALTSTACK, &[0, oss]);
    assert_ok(&query_state, 0);
    assert_eq!(read_i32_guest(&kernel, oss + 16), SS_ONSTACK);

    // A nested SA_ONSTACK signal while already on the alt stack does not use
    // the alt-stack base again: frame is below the current (alt) SP and the
    // new ucontext records uc_onstack/SS_ONSTACK.
    let (_secondary_base, mut nested_state) = mapped_stack(&mut kernel);
    // Simulate the handler's live state: SP is at the frame on the alt stack.
    nested_state.sp = handler_sp;
    assert!(post_user(&mut kernel, SIGUSR1));
    let SignalOutcome::Handler(info2) = kernel.deliver_pending_signal(&mut nested_state) else {
        panic!("expected nested handler");
    };
    assert!(!info2.used_altstack);
    assert_eq!(info2.frame_sp, (handler_sp - SIGFRAME_STACK_ADJUST) & !0xF);
    assert_eq!(read_i32_guest(&kernel, info2.frame_sp + 104), 1); // uc_onstack
    assert_eq!(read_i32_guest(&kernel, info2.frame_sp + 128), SS_ONSTACK);
    assert!(kernel.signals.on_altstack);

    // sigreturn from a non-alt context clears SS_ONSTACK.
    let (_, restored) = call_bsd(&mut kernel, SYS_SIGRETURN, &[info.ucontext_addr, 0, 0]);
    assert!(restored.carry()); // NZCV 0xA from the saved CPSR
    assert!(!kernel.signals.on_altstack);
    assert_eq!(kernel.signals.mask, 0);

    // Disabling keeps sp/size but sets SS_DISABLE.
    assert_ok(
        &set_altstack(&mut kernel, scratch, alt_base, alt_size, SS_DISABLE),
        0,
    );
    let (_, state) = call_bsd(&mut kernel, SYS_SIGALTSTACK, &[0, oss]);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, oss), alt_base);
    assert_eq!(read_u64_guest(&kernel, oss + 8), alt_size);
    assert_eq!(read_i32_guest(&kernel, oss + 16), SS_DISABLE);
    assert!(!kernel.signals.altstack.enabled());
}

// ---------------------------------------------------------------------------
// Default-action delivery
// ---------------------------------------------------------------------------

#[test]
fn default_actions_terminate_core_stop_continue_and_kill_override() {
    // Terminate (no core).
    let mut kernel = Kernel::new();
    let (_base, mut state) = mapped_stack(&mut kernel);
    assert!(post_user(&mut kernel, SIGTERM));
    assert_eq!(
        kernel.deliver_pending_signal(&mut state),
        SignalOutcome::Terminate {
            signal: SIGTERM,
            exit_code: 143,
            core: false
        }
    );
    assert_eq!(kernel.signals.pending, 0);

    // Core-dump default.
    let mut kernel = Kernel::new();
    let (_base, mut state) = mapped_stack(&mut kernel);
    assert!(post_user(&mut kernel, SIGSEGV));
    assert_eq!(
        kernel.deliver_pending_signal(&mut state),
        SignalOutcome::Terminate {
            signal: SIGSEGV,
            exit_code: 139,
            core: true
        }
    );

    // SIGPIPE fatal (128 + 13).
    let mut kernel = Kernel::new();
    let (_base, mut state) = mapped_stack(&mut kernel);
    assert!(post_user(&mut kernel, SIGPIPE));
    assert_eq!(
        kernel.deliver_pending_signal(&mut state),
        SignalOutcome::Terminate {
            signal: SIGPIPE,
            exit_code: 141,
            core: false
        }
    );

    // Blocked signals stay pending; SIGKILL cuts through any mask.
    let mut kernel = Kernel::new();
    let (_base, mut state) = mapped_stack(&mut kernel);
    kernel.signals.mask = !0;
    assert!(post_user(&mut kernel, SIGTERM));
    assert_eq!(
        kernel.deliver_pending_signal(&mut state),
        SignalOutcome::None
    );
    assert!(kernel.signals.is_pending(SIGTERM));
    assert!(post_user(&mut kernel, SIGKILL));
    assert_eq!(
        kernel.deliver_pending_signal(&mut state),
        SignalOutcome::Terminate {
            signal: SIGKILL,
            exit_code: 137,
            core: false
        }
    );
    // SIGTERM is still pending (SIGKILL wins by number too).
    assert!(kernel.signals.is_pending(SIGTERM));

    // SIGSTOP stops even with a full mask; while stopped only SIGKILL/CONT
    // are deliverable; SIGCONT clears the stop state and pending stop signals.
    let mut kernel = Kernel::new();
    let (_base, mut state) = mapped_stack(&mut kernel);
    kernel.signals.mask = !0;
    assert!(post_user(&mut kernel, SIGSTOP));
    assert_eq!(
        kernel.deliver_pending_signal(&mut state),
        SignalOutcome::Stop { signal: SIGSTOP }
    );
    assert!(kernel.signals.stopped);
    assert_eq!(kernel.signals.stop_signal, Some(SIGSTOP));
    assert!(post_user(&mut kernel, SIGTERM));
    assert!(post_user(&mut kernel, SIGTSTP));
    assert_eq!(
        kernel.deliver_pending_signal(&mut state),
        SignalOutcome::None
    );
    assert!(post_user(&mut kernel, SIGCONT));
    assert_eq!(
        kernel.deliver_pending_signal(&mut state),
        SignalOutcome::Continue { signal: SIGCONT }
    );
    assert!(!kernel.signals.stopped);
    assert!(!kernel.signals.is_pending(SIGTSTP));
    assert!(kernel.signals.is_pending(SIGTERM));
    kernel.signals.mask = 0;
    assert_eq!(
        kernel.deliver_pending_signal(&mut state),
        SignalOutcome::Terminate {
            signal: SIGTERM,
            exit_code: 143,
            core: false
        }
    );

    // SIGKILL still terminates a stopped process.
    let mut kernel = Kernel::new();
    let (_base, mut state) = mapped_stack(&mut kernel);
    kernel.signals.stopped = true;
    assert!(post_user(&mut kernel, SIGKILL));
    assert_eq!(
        kernel.deliver_pending_signal(&mut state),
        SignalOutcome::Terminate {
            signal: SIGKILL,
            exit_code: 137,
            core: false
        }
    );

    // Default-ignore signals posted while caught and then reset are dropped
    // on delivery without blocking the loop.
    let mut kernel = Kernel::new();
    let scratch = map_scratch(&mut kernel, 0x4000);
    assert_ok(
        &install_action(&mut kernel, scratch, SIGURG, 0x1234, 0, 0, 0),
        0,
    );
    assert!(post_user(&mut kernel, SIGURG));
    kernel.signals.actions[SIGURG as usize] = SigAction::default();
    let (_base, mut state) = mapped_stack(&mut kernel);
    assert_eq!(
        kernel.deliver_pending_signal(&mut state),
        SignalOutcome::None
    );
    assert!(!kernel.signals.is_pending(SIGURG));

    // A caught SIGCONT runs its handler after resuming.
    let mut kernel = Kernel::new();
    let scratch = map_scratch(&mut kernel, 0x4000);
    assert_ok(
        &install_action(
            &mut kernel,
            scratch,
            SIGCONT,
            0x7777_8888,
            0x9999_aaaa,
            0,
            SA_SIGINFO,
        ),
        0,
    );
    let (_base, mut state) = mapped_stack(&mut kernel);
    kernel.signals.stopped = true;
    kernel.signals.pending |= sigmask(SIGTSTP);
    assert!(post_user(&mut kernel, SIGCONT));
    let SignalOutcome::Handler(info) = kernel.deliver_pending_signal(&mut state) else {
        panic!("expected SIGCONT handler");
    };
    assert_eq!(info.signal, SIGCONT);
    assert!(!kernel.signals.stopped);
    assert!(!kernel.signals.is_pending(SIGTSTP));
}

#[test]
fn delivery_failure_on_unmapped_stack_is_fatal_sigill() {
    let mut kernel = Kernel::new();
    let scratch = map_scratch(&mut kernel, 0x4000);
    assert_ok(
        &install_action(
            &mut kernel,
            scratch,
            SIGUSR1,
            0x1111_2222,
            0x3333_4444,
            0,
            SA_SIGINFO,
        ),
        0,
    );
    let mut state = GuestState {
        sp: 0x1000, // unmapped stack
        pc: 0x2000,
        ..GuestState::default()
    };
    assert!(post_user(&mut kernel, SIGUSR1));
    assert_eq!(
        kernel.deliver_pending_signal(&mut state),
        SignalOutcome::Terminate {
            signal: SIGILL,
            exit_code: 132,
            core: true
        }
    );
}

// ---------------------------------------------------------------------------
// Frame module layout and builder
// ---------------------------------------------------------------------------

#[test]
fn frame_layout_constants_and_builder_errors() {
    assert_eq!(SINFO_SIZE, 104);
    assert_eq!(UCONTEXT_SIZE, 56);
    assert_eq!(MCONTEXT_SIZE, 816);
    assert_eq!(SIGFRAME_SIZE, 976);
    assert_eq!(REDZONE_LEN, 128);
    assert_eq!(SIGFRAME_STACK_ADJUST, 1104);
    assert_eq!(frame::SINFO_SIZE, 104);
    assert_eq!(frame::UCONTEXT_OFFSET, 104);
    assert_eq!(frame::MCONTEXT_OFFSET, 160);
    assert_eq!(frame::frame_offsets(), (104, 104, 160));
    assert_eq!(UC_TRAD, 1);
    assert_eq!(UC_FLAVOR, 30);
    assert_eq!(UC_SET_ALT_STACK, 0x4000_0000);
    assert_eq!(UC_RESET_ALT_STACK, 0x8000_0000);
    assert_eq!(SavedThreadState::cpsr_from_nzcv(0xA), 0xA000_0000);
    assert_eq!(SavedThreadState::nzcv_from_cpsr(0xA000_0000), 0xA);

    // siginfo round-trip.
    let info = SigInfo {
        signo: SIGBUS,
        errno: 0,
        code: BUS_ADRERR,
        pid: 42,
        uid: 501,
        status: 9,
        addr: 0xdead_beef,
        value: 0x1234_5678,
        band: -1,
        pad0: 0x7000_0000,
    };
    let encoded = frame::encode_siginfo(&info);
    assert_eq!(encoded.len(), 104);
    assert_eq!(frame::decode_siginfo(&encoded), info);

    // Alternate stack too small for the frame + red zone -> StackOverflow.
    let mut kernel = Kernel::new();
    let _scratch = map_scratch(&mut kernel, 0x4000);
    let state = GuestState {
        sp: 0x1000,
        pc: 0x4000,
        ..GuestState::default()
    };
    let err = frame::build_signal_frame(
        &mut kernel.memory,
        &state,
        &NeonState::default(),
        SIGUSR1,
        &SigInfo::for_signal(SIGUSR1),
        0,
        None,
        false,
        0,
    )
    .unwrap_err();
    assert_eq!(err, FrameError::Unmapped);

    // SP below the frame size underflows.
    let tiny = GuestState {
        sp: 100,
        pc: 0x4000,
        ..GuestState::default()
    };
    assert_eq!(
        frame::build_signal_frame(
            &mut kernel.memory,
            &tiny,
            &NeonState::default(),
            SIGUSR1,
            &SigInfo::for_signal(SIGUSR1),
            0,
            None,
            false,
            0,
        )
        .unwrap_err(),
        FrameError::StackOverflow
    );

    // Alternate stack whose span is smaller than the frame.
    let alt = GuestState {
        sp: 0x7000,
        pc: 0x4000,
        ..GuestState::default()
    };
    let (base, _) = mapped_stack(&mut kernel);
    assert_eq!(
        frame::build_signal_frame(
            &mut kernel.memory,
            &alt,
            &NeonState::default(),
            SIGUSR1,
            &SigInfo::for_signal(SIGUSR1),
            0,
            Some((base, 0x400)),
            false,
            0,
        )
        .unwrap_err(),
        FrameError::StackOverflow
    );

    // Fault signals keep their si_addr in the frame's exception state.
    let (_, state) = mapped_stack(&mut kernel);
    let mut fault = SigInfo::fault(SIGBUS, BUS_ADRERR, 0xdead_0000);
    fault.pad0 = state.sp;
    let layout = frame::build_signal_frame(
        &mut kernel.memory,
        &state,
        &NeonState::default(),
        SIGBUS,
        &fault,
        sigmask(SIGINT),
        None,
        false,
        0x55,
    )
    .expect("frame");
    let f = layout.frame_sp;
    assert_eq!(read_i32_guest(&kernel, f + 8), BUS_ADRERR);
    assert_eq!(read_u64_guest(&kernel, f + 24), 0xdead_0000);
    assert_eq!(read_u64_guest(&kernel, f + 48), state.sp);
    assert_eq!(read_u64_guest(&kernel, f + 160), 0xdead_0000);
    assert_eq!(read_u32_guest(&kernel, f + 108), sigmask(SIGINT));
    assert_eq!(layout.token, layout.ucontext ^ 0x55);
    assert_eq!(layout.stack_size, 0);
    assert!(!layout.used_altstack);
    assert_eq!(layout.siginfo, f);
    assert_eq!(layout.ucontext, f + 104);
    assert_eq!(layout.mcontext, f + 160);
}

#[test]
fn sigreturn_validation_altstack_controls_and_errors() {
    let mut kernel = Kernel::new();
    let scratch = map_scratch(&mut kernel, 0x4000);

    // Null / unmapped ucontext.
    let (_, state) = call_bsd(&mut kernel, SYS_SIGRETURN, &[0, 0, 0]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_SIGRETURN, &[0x10, 0, 0]);
    assert_err(&state, EFAULT);

    // uc_mcsize must be 816.
    write_guest(&mut kernel, scratch, &[0u8; frame::UCONTEXT_SIZE]);
    let (_, state) = call_bsd(&mut kernel, SYS_SIGRETURN, &[scratch, 0, 0]);
    assert_err(&state, EINVAL);
    write_u64_guest(&mut kernel, scratch + 40, 512);
    let (_, state) = call_bsd(&mut kernel, SYS_SIGRETURN, &[scratch, 0, 0]);
    assert_err(&state, EINVAL);
    write_u64_guest(&mut kernel, scratch + 40, MCONTEXT_SIZE as u64);
    // Null or unmapped uc_mcontext64.
    write_u64_guest(&mut kernel, scratch + 48, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_SIGRETURN, &[scratch, 0, 0]);
    assert_err(&state, EFAULT);
    write_u64_guest(&mut kernel, scratch + 48, 0x10);
    let (_, state) = call_bsd(&mut kernel, SYS_SIGRETURN, &[scratch, 0, 0]);
    assert_err(&state, EFAULT);

    // UC_SET_ALT_STACK / UC_RESET_ALT_STACK only toggle the flag; uctx and
    // token are ignored.
    let (_, state) = call_bsd(&mut kernel, SYS_SIGRETURN, &[0, UC_SET_ALT_STACK as u64, 0]);
    assert_ok(&state, 0);
    assert!(kernel.signals.on_altstack);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SIGRETURN,
        &[0, UC_RESET_ALT_STACK as u64, 0],
    );
    assert_ok(&state, 0);
    assert!(!kernel.signals.on_altstack);

    // A context whose uc_sigmask includes SIGKILL/SIGSTOP strips them.
    let (_, mut orig) = mapped_stack(&mut kernel);
    orig.x[0] = 0xfeed_face;
    orig.x[30] = 0x1234_5678;
    orig.nzcv = 0x5;
    let mut info = SigInfo::user(SIGUSR1, 1, 501);
    info.signo = SIGUSR1;
    let layout = frame::build_signal_frame(
        &mut kernel.memory,
        &orig,
        &NeonState::default(),
        SIGUSR1,
        &info,
        sigmask(SIGINT) | SIG_CANTMASK,
        None,
        false,
        0,
    )
    .expect("frame");
    // Patch uc_onstack = 1 to simulate returning while on the alt stack.
    write_i32_guest(&mut kernel, layout.ucontext, 1);
    let (_, restored) = call_bsd(&mut kernel, SYS_SIGRETURN, &[layout.ucontext, 0, 0]);
    assert!(!restored.carry()); // NZCV 0x5 has C clear
    assert_eq!(restored.x[0], 0xfeed_face);
    assert_eq!(restored.x[30], 0x1234_5678);
    assert_eq!(restored.nzcv, 0x5);
    assert_eq!(kernel.signals.mask, sigmask(SIGINT));
    assert!(kernel.signals.on_altstack);
}

// ---------------------------------------------------------------------------
// SIGPIPE / EPIPE interplay
// ---------------------------------------------------------------------------

#[test]
fn sigpipe_on_broken_pipe_and_nosigpipe() {
    let vfs = TempVfs::new();
    let mut kernel = vfs.kernel();
    let scratch = map_scratch(&mut kernel, 0x4000);
    let data = scratch + 0x100;
    write_guest(&mut kernel, data, b"hello");

    let (_, state) = call_bsd(&mut kernel, SYS_PIPE, &[]);
    assert!(!state.carry(), "pipe failed: {state:?}");
    let read_fd = state.x[0];
    let write_fd = state.x[1];
    assert!(read_fd >= 3 && write_fd >= 3);

    // Close the read end: the next write gets EPIPE plus pending SIGPIPE.
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[read_fd]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[write_fd, data, 5]);
    assert_err(&state, EPIPE);
    assert!(kernel.signals.is_pending(SIGPIPE));
    assert_eq!(kernel.signals.pending_info[SIGPIPE as usize].code, SI_USER);
    // Default action: terminate with 128 + 13.
    let (_base, mut stack) = mapped_stack(&mut kernel);
    assert_eq!(
        kernel.deliver_pending_signal(&mut stack),
        SignalOutcome::Terminate {
            signal: SIGPIPE,
            exit_code: 141,
            core: false
        }
    );

    // Zero-length write to a broken pipe also reports EPIPE/SIGPIPE.
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[write_fd, data, 0]);
    assert_err(&state, EPIPE);
    assert!(kernel.signals.is_pending(SIGPIPE));
    kernel.signals.consume_pending(SIGPIPE);

    // Installing SIG_IGN suppresses the pending signal; write still EPIPEs.
    write_sigaction_raw(&mut kernel, scratch + 0x200, SIG_IGN, 0, 0, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SIGACTION,
        &[SIGPIPE as u64, scratch + 0x200, 0],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[write_fd, data, 5]);
    assert_err(&state, EPIPE);
    assert!(!kernel.signals.is_pending(SIGPIPE));

    // A caught SIGPIPE queues normally and can be delivered to its handler.
    write_sigaction_raw(
        &mut kernel,
        scratch + 0x200,
        0x1111_2222,
        0x3333_4444,
        0,
        SA_SIGINFO,
    );
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SIGACTION,
        &[SIGPIPE as u64, scratch + 0x200, 0],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[write_fd, data, 5]);
    assert_err(&state, EPIPE);
    assert!(kernel.signals.is_pending(SIGPIPE));
    let (_base, mut stack) = mapped_stack(&mut kernel);
    let SignalOutcome::Handler(info) = kernel.deliver_pending_signal(&mut stack) else {
        panic!("expected SIGPIPE handler");
    };
    assert_eq!(info.signal, SIGPIPE);

    // F_SETNOSIGPIPE suppresses SIGPIPE and is visible through
    // F_GETNOSIGPIPE.
    let f_set = macsandbox_vfs::abi::F_SETNOSIGPIPE as u64;
    let f_get = macsandbox_vfs::abi::F_GETNOSIGPIPE as u64;
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[write_fd, f_get, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[write_fd, f_set, 1]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[write_fd, f_get, 0]);
    assert_ok(&state, 1);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[write_fd, data, 5]);
    assert_err(&state, EPIPE);
    assert!(!kernel.signals.is_pending(SIGPIPE));
    // Clearing the flag brings SIGPIPE back.
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[write_fd, f_set, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[write_fd, f_get, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[write_fd, data, 5]);
    assert_err(&state, EPIPE);
    assert!(kernel.signals.is_pending(SIGPIPE));

    // Closing a descriptor forgets its nosigpipe flag.
    kernel.signals.set_nosigpipe(77, true);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[write_fd]);
    assert_ok(&state, 0);
    assert!(!kernel.signals.nosigpipe(write_fd as i32));
}

// ---------------------------------------------------------------------------
// SIGCHLD / SIGXFSZ hooks
// ---------------------------------------------------------------------------

#[test]
fn sigchld_and_sigxfsz_hooks() {
    let mut kernel = Kernel::new();

    // Default SIGCHLD is ignored: no pending bit, no delivery.
    assert!(!kernel.note_child_status(1234, 501, CLD_EXITED, 7));
    assert!(!kernel.signals.is_pending(SIGCHLD));
    let (_base, mut stack) = mapped_stack(&mut kernel);
    assert_eq!(
        kernel.deliver_pending_signal(&mut stack),
        SignalOutcome::None
    );

    // Caught SIGCHLD queues with siginfo (pid/uid/code/status).
    let scratch = map_scratch(&mut kernel, 0x4000);
    assert_ok(
        &install_action(
            &mut kernel,
            scratch,
            SIGCHLD,
            0x1111_2222,
            0x3333_4444,
            0,
            SA_SIGINFO,
        ),
        0,
    );
    assert!(kernel.note_child_status(1234, 501, CLD_EXITED, 7));
    assert!(kernel.signals.is_pending(SIGCHLD));
    let SignalOutcome::Handler(info) = kernel.deliver_pending_signal(&mut stack) else {
        panic!("expected SIGCHLD handler");
    };
    assert_eq!(info.signal, SIGCHLD);
    let f = info.siginfo_addr;
    assert_eq!(read_u32_guest(&kernel, f), SIGCHLD);
    assert_eq!(read_i32_guest(&kernel, f + 8), CLD_EXITED);
    assert_eq!(read_i32_guest(&kernel, f + 12), 1234);
    assert_eq!(read_u32_guest(&kernel, f + 16), 501);
    assert_eq!(read_i32_guest(&kernel, f + 20), 7);

    // SA_NOCLDSTOP filters CLD_STOPPED / CLD_CONTINUED but not exits.
    let mut kernel = Kernel::new();
    let scratch = map_scratch(&mut kernel, 0x4000);
    assert_ok(
        &install_action(
            &mut kernel,
            scratch,
            SIGCHLD,
            0x1111_2222,
            0x3333_4444,
            0,
            SA_SIGINFO | SA_NOCLDSTOP,
        ),
        0,
    );
    assert!(!kernel.note_child_status(99, 501, CLD_STOPPED, SIGSTOP as i32));
    assert!(!kernel.signals.is_pending(SIGCHLD));
    assert!(!kernel.note_child_status(99, 501, CLD_CONTINUED, SIGCONT as i32));
    assert!(kernel.note_child_status(99, 501, CLD_KILLED, SIGKILL as i32));
    assert!(kernel.signals.is_pending(SIGCHLD));

    // SIGXFSZ helper: default terminate (128 + 25 = 153).
    let mut kernel = Kernel::new();
    let (_base, mut stack) = mapped_stack(&mut kernel);
    assert!(kernel.note_sigxfsz());
    assert!(kernel.signals.is_pending(SIGXFSZ));
    assert_eq!(
        kernel.deliver_pending_signal(&mut stack),
        SignalOutcome::Terminate {
            signal: SIGXFSZ,
            exit_code: 153,
            core: false
        }
    );
}

// ---------------------------------------------------------------------------
// EINTR / SA_RESTART
// ---------------------------------------------------------------------------

#[test]
fn eintr_vs_sa_restart_helpers() {
    let mut state = SignalState::default();
    // Default dispositions.
    assert_eq!(
        state.interrupt_decision(SIGTERM, true),
        InterruptDecision::Terminate { core: false }
    );
    assert_eq!(
        state.interrupt_decision(SIGQUIT, true),
        InterruptDecision::Terminate { core: true }
    );
    assert_eq!(
        state.interrupt_decision(SIGSTOP, true),
        InterruptDecision::Stop
    );
    assert_eq!(
        state.interrupt_decision(SIGCHLD, true),
        InterruptDecision::NoEffect
    );
    assert_eq!(
        state.interrupt_decision(SIGCONT, true),
        InterruptDecision::NoEffect
    );
    assert_eq!(
        state.interrupt_decision(0, true),
        InterruptDecision::NoEffect
    );
    assert_eq!(
        state.interrupt_decision(99, true),
        InterruptDecision::NoEffect
    );

    // SIG_IGN does not interrupt.
    state.actions[SIGUSR1 as usize] = SigAction::sanitized(SIG_IGN, 0, 0, 0);
    assert_eq!(
        state.interrupt_decision(SIGUSR1, true),
        InterruptDecision::NoEffect
    );

    // Caught with SA_RESTART: restart if the syscall is restartable, else EINTR.
    state.actions[SIGUSR1 as usize] = SigAction::sanitized(0x1111, 0x2222, 0, SA_RESTART);
    assert_eq!(
        state.interrupt_decision(SIGUSR1, true),
        InterruptDecision::Restart
    );
    assert_eq!(
        state.interrupt_decision(SIGUSR1, false),
        InterruptDecision::Interrupt
    );

    // Caught without SA_RESTART always interrupts.
    state.actions[SIGUSR1 as usize] = SigAction::sanitized(0x1111, 0x2222, 0, 0);
    assert_eq!(
        state.interrupt_decision(SIGUSR1, true),
        InterruptDecision::Interrupt
    );
    assert_eq!(
        state.interrupt_decision(SIGUSR1, false),
        InterruptDecision::Interrupt
    );

    // Darwin restart-on-EINTR syscall set from spec §2.
    for number in [
        3u16, 4, 153, 154, 414, 415, 120, 121, 411, 412, 61, 400, 173, 416, 30, 404, 29, 403, 27,
        401, 133, 413, 28, 402, 131,
    ] {
        assert!(is_restartable_syscall(number), "syscall {number}");
    }
    assert_eq!(RESTARTABLE_SYSCALL_NUMBERS.len(), 25);
    for number in [
        0u16, 1, 5, 46, 48, 52, 53, 111, 184, 202, 328, 329, 330, 331,
    ] {
        assert!(!is_restartable_syscall(number), "syscall {number}");
    }
}

// ---------------------------------------------------------------------------
// exec / fork reset semantics
// ---------------------------------------------------------------------------

#[test]
fn exec_and_fork_signal_state() {
    let mut state = SignalState::default();
    state.actions[SIGUSR1 as usize] = SigAction::sanitized(0x1111, 0x2222, 0, SA_SIGINFO);
    state.actions[SIGPIPE as usize] = SigAction::sanitized(SIG_IGN, 0, 0, 0);
    state.actions[SIGURG as usize] = SigAction::default();
    state.mask = sigmask(SIGINT);
    state.process_mask = sigmask(SIGINT);
    state.pending = sigmask(SIGUSR1) | sigmask(SIGPIPE);
    state.process_pending = sigmask(SIGUSR1);
    state.altstack = SigAltStack {
        ss_sp: 0x5000_0000,
        ss_size: 0x4000,
        ss_flags: 0,
    };
    state.on_altstack = true;
    state.stopped = true;
    state.stop_signal = Some(SIGSTOP);
    state.sigsuspend_old_mask = Some(sigmask(SIGTERM));
    state
        .thread_exception_ports
        .set(EXC_MASK_BAD_ACCESS, 0x10, EXCEPTION_DEFAULT, 6)
        .unwrap();

    // fork child: handlers/mask inherited; pending, altstack, stop and
    // per-thread exception ports are not.
    let child = state.forked_child();
    assert_eq!(
        child.actions[SIGUSR1 as usize],
        state.actions[SIGUSR1 as usize]
    );
    assert_eq!(
        child.actions[SIGPIPE as usize],
        state.actions[SIGPIPE as usize]
    );
    assert_eq!(child.mask, sigmask(SIGINT));
    assert_eq!(child.pending, 0);
    assert_eq!(child.process_pending, 0);
    assert_eq!(child.altstack, SigAltStack::default());
    assert!(!child.on_altstack);
    assert!(!child.stopped);
    assert_eq!(child.stop_signal, None);
    assert_eq!(child.sigsuspend_old_mask, None);
    assert!(child.thread_exception_ports.active_mask() == 0);
    assert_eq!(child.task_exception_ports, state.task_exception_ports);

    // exec: caught handlers reset to SIG_DFL, SIG_IGN survives, mask survives,
    // pending/altstack/stopped cleared.
    state.on_exec();
    assert_eq!(state.actions[SIGUSR1 as usize], SigAction::default());
    assert_eq!(state.actions[SIGPIPE as usize].handler, SIG_IGN);
    assert_eq!(state.actions[SIGURG as usize], SigAction::default());
    assert_eq!(state.mask, sigmask(SIGINT));
    assert_eq!(state.pending, 0);
    assert_eq!(state.process_pending, 0);
    assert_eq!(state.altstack, SigAltStack::default());
    assert!(!state.on_altstack);
    assert!(!state.stopped);
    assert_eq!(state.stop_signal, None);
    assert_eq!(state.sigsuspend_old_mask, None);
}

// ---------------------------------------------------------------------------
// Mach exception ports (minimal)
// ---------------------------------------------------------------------------

#[test]
fn exception_ports_storage_and_exception_signal_mapping() {
    let mut kernel = Kernel::new();

    // Invalid mask / behavior / port.
    assert_eq!(
        kernel.set_thread_exception_ports(1 << 30, THREAD_SELF_PORT, EXCEPTION_DEFAULT, 6),
        KERN_INVALID_ARGUMENT
    );
    assert_eq!(
        kernel.set_thread_exception_ports(EXC_MASK_BAD_ACCESS, THREAD_SELF_PORT, 99, 6),
        KERN_INVALID_ARGUMENT
    );
    assert_eq!(
        kernel.set_thread_exception_ports(EXC_MASK_BAD_ACCESS, 0xdead, EXCEPTION_DEFAULT, 6),
        KERN_INVALID_RIGHT
    );
    assert_eq!(
        kernel.set_thread_exception_ports(EXC_MASK_BAD_ACCESS, 0, EXCEPTION_DEFAULT, 6),
        KERN_SUCCESS
    );

    // A valid thread port is stored with behavior/flavor.
    let mask = EXC_MASK_BAD_ACCESS | EXC_MASK_BREAKPOINT;
    assert_eq!(
        kernel.set_thread_exception_ports(mask, THREAD_SELF_PORT, EXCEPTION_DEFAULT, 6),
        KERN_SUCCESS
    );
    let got = kernel.thread_exception_ports(mask);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].0, EXC_MASK_BAD_ACCESS);
    assert_eq!(
        got[0].1,
        ExceptionPort {
            port: THREAD_SELF_PORT,
            behavior: EXCEPTION_DEFAULT,
            flavor: 6
        }
    );
    assert_eq!(got[1].0, EXC_MASK_BREAKPOINT);
    assert_eq!(
        kernel.exception_port_for(EXC_BAD_ACCESS),
        Some(ExceptionPort {
            port: THREAD_SELF_PORT,
            behavior: EXCEPTION_DEFAULT,
            flavor: 6
        })
    );
    assert_eq!(kernel.exception_port_for(EXC_ARITHMETIC), None);

    // Task ports are separate; a thread port has precedence in lookup.
    assert_eq!(
        kernel.set_task_exception_ports(
            EXC_MASK_ARITHMETIC | EXC_MASK_BAD_ACCESS,
            TASK_SELF_PORT,
            EXCEPTION_STATE | MACH_EXCEPTION_CODES,
            7
        ),
        KERN_SUCCESS
    );
    assert_eq!(
        kernel.exception_port_for(EXC_ARITHMETIC),
        Some(ExceptionPort {
            port: TASK_SELF_PORT,
            behavior: EXCEPTION_STATE | MACH_EXCEPTION_CODES,
            flavor: 7
        })
    );
    assert_eq!(
        kernel.exception_port_for(EXC_BAD_ACCESS).map(|e| e.port),
        Some(THREAD_SELF_PORT)
    );
    assert_eq!(kernel.task_exception_ports(EXC_MASK_ALL).len(), 2);

    // Clearing with MACH_PORT_NULL only clears the selected bits.
    assert_eq!(
        kernel.set_thread_exception_ports(EXC_MASK_BAD_ACCESS, 0, 0, 0),
        KERN_SUCCESS
    );
    assert_eq!(
        kernel.exception_port_for(EXC_BAD_ACCESS).map(|e| e.port),
        Some(TASK_SELF_PORT)
    );
    assert!(kernel.exception_port_for(EXC_BREAKPOINT).is_some());

    // Exception -> Unix signal mapping (spec §5).
    assert_eq!(
        unix_signal_for_exception(EXC_BAD_ACCESS, KERN_INVALID_ARGUMENT as u32),
        SIGSEGV
    );
    assert_eq!(unix_signal_for_exception(EXC_BAD_ACCESS, 2), SIGBUS); // KERN_PROTECTION_FAILURE
    assert_eq!(unix_signal_for_exception(EXC_BAD_INSTRUCTION, 0), SIGILL);
    assert_eq!(unix_signal_for_exception(EXC_ARITHMETIC, 0), SIGFPE);
    assert_eq!(unix_signal_for_exception(EXC_BREAKPOINT, 0), SIGTRAP);
    assert_eq!(unix_signal_for_exception(EXC_SYSCALL, 0), SIGSYS);
    assert_eq!(unix_signal_for_exception(EXC_MACH_SYSCALL, 0), SIGSYS);

    // ExceptionPorts directly.
    let mut ports = ExceptionPorts::default();
    assert!(ports.get(EXC_MASK_ALL).is_empty());
    assert!(
        ports
            .set(EXC_MASK_BAD_ACCESS, 0x20, EXCEPTION_STATE, 6)
            .is_ok()
    );
    assert!(ports.set(EXC_MASK_BAD_ACCESS, 0, 99, 6).is_ok()); // null port just clears
    assert!(!ports.active_mask() & EXC_MASK_BAD_ACCESS != 0);
    assert_eq!(ports.port_for(EXC_BAD_ACCESS), None);
    assert!(ports.set(1 << 31, 0, EXCEPTION_DEFAULT, 6).is_err());
}

#[test]
fn exception_ports_mig_kobject_calls_store_ports() {
    let mut kernel = Kernel::new();
    let kbuf = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, kbuf, &[0u8; 0x100]);
    // NDR int_rep = little endian at offset 28.
    write_guest(&mut kernel, kbuf + 28, &1u8.to_le_bytes());
    // thread_set_exception_ports request: thread port, mask, new_port,
    // behavior, flavor at offsets 32..52.
    write_u32_guest(&mut kernel, kbuf + 32, THREAD_SELF_PORT);
    write_u32_guest(&mut kernel, kbuf + 36, EXC_MASK_BAD_ACCESS);
    write_u32_guest(&mut kernel, kbuf + 40, THREAD_SELF_PORT);
    write_u32_guest(&mut kernel, kbuf + 44, EXCEPTION_DEFAULT);
    write_u32_guest(&mut kernel, kbuf + 48, 6);
    let send_size = 52u64;
    let bits = MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8);
    let x2 = (send_size << 32) | u64::from(bits);
    let x4 = 3613u64 << 32;
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG2_TRAP,
        &[
            kbuf,
            MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL,
            x2,
            THREAD_SELF_PORT as u64,
            x4,
            0,
            36u64,
            0,
        ],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32_guest(&kernel, kbuf + 20), 3713); // 3613 + 100
    assert_eq!(read_u32_guest(&kernel, kbuf + 4), 36);
    assert_eq!(read_u32_guest(&kernel, kbuf + 32), 0); // KERN_SUCCESS
    assert_eq!(
        kernel.exception_port_for(EXC_BAD_ACCESS),
        Some(ExceptionPort {
            port: THREAD_SELF_PORT,
            behavior: EXCEPTION_DEFAULT,
            flavor: 6
        })
    );

    // task_set_exception_ports (3413): clear the bad-access port and set a
    // task port for arithmetic via a second MIG call.
    write_guest(&mut kernel, kbuf, &[0u8; 0x100]);
    write_guest(&mut kernel, kbuf + 28, &1u8.to_le_bytes());
    write_u32_guest(&mut kernel, kbuf + 32, TASK_SELF_PORT);
    write_u32_guest(&mut kernel, kbuf + 36, EXC_MASK_ARITHMETIC);
    write_u32_guest(&mut kernel, kbuf + 40, TASK_SELF_PORT);
    write_u32_guest(&mut kernel, kbuf + 44, EXCEPTION_STATE);
    write_u32_guest(&mut kernel, kbuf + 48, 6);
    let x4 = 3413u64 << 32;
    let (_, state) = call_mach(
        &mut kernel,
        MACH_MSG2_TRAP,
        &[
            kbuf,
            MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL,
            x2,
            TASK_SELF_PORT as u64,
            x4,
            0,
            36u64,
            0,
        ],
    );
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32_guest(&kernel, kbuf + 20), 3513);
    assert_eq!(read_u32_guest(&kernel, kbuf + 32), 0);
    assert_eq!(
        kernel.exception_port_for(EXC_ARITHMETIC).map(|e| e.port),
        Some(TASK_SELF_PORT)
    );
    assert_eq!(kernel.unimplemented_total(), 0);
}

// ---------------------------------------------------------------------------
// Misc: pid/getpid helper sanity used by tests above
// ---------------------------------------------------------------------------

#[test]
fn test_harness_pid_matches_kernel() {
    let mut kernel = Kernel::new();
    let (_, state) = call_bsd(&mut kernel, SYS_GETPID, &[]);
    assert_ok(&state, kernel.pid as u64);
    let _ = post_user(&mut kernel, SIGUSR1);
    assert!(kernel.signals.is_pending(SIGUSR1));
}
