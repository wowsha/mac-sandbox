//! Signal state, dispositions, default actions and delivery decisions (spec §5).
//!
//! This module owns everything the kernel needs to implement Darwin signal
//! semantics without a VM:
//!
//! * per-process dispositions ([`SigAction`]) and per-thread / per-process
//!   pending sets and masks ([`SignalState`]);
//! * the standard default-action table (`SIG_DFL` behaviour from XNU's
//!   `sigprop`), including `SIGKILL`/`SIGSTOP` being unmaskable;
//! * `siginfo` payloads ([`SigInfo`]);
//! * the kernel-side delivery decision ([`SignalOutcome`]) that the runtime
//!   applies after each syscall or guest fault;
//! * the EINTR / `SA_RESTART` helper ([`InterruptDecision`],
//!   [`is_restartable_syscall`]);
//! * minimal Mach exception port storage ([`ExceptionPorts`]).
//!
//! The arm64 signal frame (`siginfo` + `ucontext` + `mcontext64`) lives in
//! [`frame`]; the syscall front ends live in `crate::syscalls::signal`.
//!
//! # Single-threaded process model
//!
//! The M2 kernel runs one guest thread. A process-directed signal (`kill`) is
//! recorded both in the process-wide set ([`SignalState::process_pending`])
//! and routed to the only thread ([`SignalState::pending`]); a thread-directed
//! signal (`__pthread_kill`) only sets the thread set. `sigpending` reports
//! the union. When multiple threads are added, `post` should route
//! process-directed signals to an unblocked thread and leave them in
//! `process_pending` otherwise.
//!
//! Delivery is *pulled* by the runtime through
//! [`Kernel::deliver_pending_signal`](crate::Kernel::deliver_pending_signal)
//! after a syscall or fault; syscall handlers themselves never build frames.
//! This keeps every call non-blocking and lets the runtime decide what to do
//! with stop/terminate outcomes.

use std::collections::BTreeSet;

use crate::abi::{
    EINVAL, NSIG, SA_NOCLDSTOP, SA_NODEFER, SA_ONSTACK, SA_RESETHAND, SA_RESTART, SA_SIGINFO,
    SA_USERSPACE_MASK, SIG_BLOCK, SIG_DFL, SIG_IGN, SIG_SETMASK, SIG_UNBLOCK, SS_DISABLE, sigmask,
};

pub mod exception;
pub mod frame;

pub use exception::{
    EXC_ARITHMETIC, EXC_BAD_ACCESS, EXC_BAD_INSTRUCTION, EXC_BREAKPOINT, EXC_CORPSE_NOTIFY,
    EXC_CRASH, EXC_EMULATION, EXC_GUARD, EXC_MACH_SYSCALL, EXC_MASK_ALL, EXC_MASK_ARITHMETIC,
    EXC_MASK_BAD_ACCESS, EXC_MASK_BAD_INSTRUCTION, EXC_MASK_BREAKPOINT, EXC_MASK_CORPSE_NOTIFY,
    EXC_MASK_CRASH, EXC_MASK_EMULATION, EXC_MASK_GUARD, EXC_MASK_MACH_SYSCALL, EXC_MASK_RPC_ALERT,
    EXC_MASK_SOFTWARE, EXC_MASK_SYSCALL, EXC_MASK_VALID, EXC_RESOURCE, EXC_RPC_ALERT, EXC_SOFTWARE,
    EXC_SYSCALL, EXC_TYPES_COUNT, EXCEPTION_DEFAULT, EXCEPTION_PORT_NONE, EXCEPTION_STATE,
    EXCEPTION_STATE_IDENTITY, ExceptionPort, ExceptionPorts, MACH_EXCEPTION_CODES,
    unix_signal_for_exception,
};
pub use frame::{
    MCONTEXT_SIZE, NeonState, REDZONE_LEN, SIGFRAME_SIZE, SINFO_SIZE, UC_FLAVOR,
    UC_RESET_ALT_STACK, UC_SET_ALT_STACK, UC_TRAD, UCONTEXT_SIZE,
};

// ---------------------------------------------------------------------------
// Darwin signal numbers (bsd/sys/signal.h)
// ---------------------------------------------------------------------------

pub const SIGHUP: u32 = 1;
pub const SIGINT: u32 = 2;
pub const SIGQUIT: u32 = 3;
pub const SIGILL: u32 = 4;
pub const SIGTRAP: u32 = 5;
pub const SIGABRT: u32 = 6;
pub const SIGEMT: u32 = 7;
pub const SIGFPE: u32 = 8;
pub const SIGKILL: u32 = 9;
pub const SIGBUS: u32 = 10;
pub const SIGSEGV: u32 = 11;
pub const SIGSYS: u32 = 12;
pub const SIGPIPE: u32 = 13;
pub const SIGALRM: u32 = 14;
pub const SIGTERM: u32 = 15;
pub const SIGURG: u32 = 16;
pub const SIGSTOP: u32 = 17;
pub const SIGTSTP: u32 = 18;
pub const SIGCONT: u32 = 19;
pub const SIGCHLD: u32 = 20;
pub const SIGTTIN: u32 = 21;
pub const SIGTTOU: u32 = 22;
pub const SIGIO: u32 = 23;
pub const SIGXCPU: u32 = 24;
pub const SIGXFSZ: u32 = 25;
pub const SIGVTALRM: u32 = 26;
pub const SIGPROF: u32 = 27;
pub const SIGWINCH: u32 = 28;
pub const SIGINFO: u32 = 29;
pub const SIGUSR1: u32 = 30;
pub const SIGUSR2: u32 = 31;

/// `SIG_HOLD` (old BSD signal mask sentinel; not a valid action for Darwin
/// `sigaction`).
pub const SIG_HOLD: u64 = 5;

// ---------------------------------------------------------------------------
// Additional BSD syscall numbers (implemented in syscalls/signal.rs)
// ---------------------------------------------------------------------------

pub const SYS_SIGSUSPEND: u16 = 111;
pub const SYS_SIGSUSPEND_NOCANCEL: u16 = 410;
pub const SYS_SIGWAIT: u16 = 330;
pub const SYS_SIGWAIT_NOCANCEL: u16 = 422;
pub const SYS_DISABLE_THREADSIGNAL: u16 = 331;

// ---------------------------------------------------------------------------
// sigaction flags
// ---------------------------------------------------------------------------

/// `SA_USERTRAMP`: kernel-private, never accepted from user space.
pub const SA_USERTRAMP: u32 = 0x0100;
/// `SA_64REGSET`: kernel-private, never accepted from user space.
pub const SA_64REGSET: u32 = 0x0200;

/// Keep the SA flag names used by callers without colliding with
/// `crate::abi` glob imports elsewhere.
pub const SA_FLAG_ONSTACK: u32 = SA_ONSTACK;
pub const SA_FLAG_RESTART: u32 = SA_RESTART;
pub const SA_FLAG_RESETHAND: u32 = SA_RESETHAND;
pub const SA_FLAG_NODEFER: u32 = SA_NODEFER;
pub const SA_FLAG_SIGINFO: u32 = SA_SIGINFO;
pub const SA_FLAG_NOCLDSTOP: u32 = SA_NOCLDSTOP;
pub const SA_FLAG_NOCLDWAIT: u32 = crate::abi::SA_NOCLDWAIT;

// ---------------------------------------------------------------------------
// siginfo codes (bsd/sys/signal.h)
// ---------------------------------------------------------------------------

pub const SI_USER: i32 = 0x10001;
pub const SI_QUEUE: i32 = 0x10002;
pub const SI_TIMER: i32 = 0x10003;
pub const SI_ASYNCIO: i32 = 0x10004;
pub const SI_MESGQ: i32 = 0x10005;

pub const SEGV_MAPERR: i32 = 1;
pub const SEGV_ACCERR: i32 = 2;

pub const BUS_ADRALN: i32 = 1;
pub const BUS_ADRERR: i32 = 2;
pub const BUS_OBJERR: i32 = 3;

pub const ILL_ILLOPC: i32 = 1;
pub const ILL_ILLTRP: i32 = 2;
pub const ILL_PRVOPC: i32 = 3;
pub const ILL_BADSTK: i32 = 8;

pub const FPE_INTDIV: i32 = 7;
pub const FPE_INTOVF: i32 = 8;
pub const FPE_FLTDIV: i32 = 1;
pub const FPE_FLTINV: i32 = 5;

pub const TRAP_BRKPT: i32 = 1;
pub const TRAP_TRACE: i32 = 2;

pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;
pub const CLD_DUMPED: i32 = 3;
pub const CLD_STOPPED: i32 = 5;
pub const CLD_CONTINUED: i32 = 6;

// ---------------------------------------------------------------------------
// Default actions (XNU sigprop table, bsd/sys/signalvar.h)
// ---------------------------------------------------------------------------

pub const SIGPROP_KILL: u8 = 0x01;
pub const SIGPROP_CORE: u8 = 0x02;
pub const SIGPROP_STOP: u8 = 0x04;
pub const SIGPROP_TTYSTOP: u8 = 0x08;
pub const SIGPROP_IGNORE: u8 = 0x10;
pub const SIGPROP_CONT: u8 = 0x20;
pub const SIGPROP_CANTMASK: u8 = 0x40;

/// Per-signal default properties indexed by signal number (slot 0 unused).
pub const SIGPROP_TABLE: [u8; NSIG] = [
    0,
    SIGPROP_KILL,                    // 1 SIGHUP
    SIGPROP_KILL,                    // 2 SIGINT
    SIGPROP_KILL | SIGPROP_CORE,     // 3 SIGQUIT
    SIGPROP_KILL | SIGPROP_CORE,     // 4 SIGILL
    SIGPROP_KILL | SIGPROP_CORE,     // 5 SIGTRAP
    SIGPROP_KILL | SIGPROP_CORE,     // 6 SIGABRT
    SIGPROP_KILL | SIGPROP_CORE,     // 7 SIGEMT
    SIGPROP_KILL | SIGPROP_CORE,     // 8 SIGFPE
    SIGPROP_KILL | SIGPROP_CANTMASK, // 9 SIGKILL
    SIGPROP_KILL | SIGPROP_CORE,     // 10 SIGBUS
    SIGPROP_KILL | SIGPROP_CORE,     // 11 SIGSEGV
    SIGPROP_KILL | SIGPROP_CORE,     // 12 SIGSYS
    SIGPROP_KILL,                    // 13 SIGPIPE
    SIGPROP_KILL,                    // 14 SIGALRM
    SIGPROP_KILL,                    // 15 SIGTERM
    SIGPROP_IGNORE,                  // 16 SIGURG
    SIGPROP_STOP | SIGPROP_CANTMASK, // 17 SIGSTOP
    SIGPROP_STOP | SIGPROP_TTYSTOP,  // 18 SIGTSTP
    SIGPROP_IGNORE | SIGPROP_CONT,   // 19 SIGCONT
    SIGPROP_IGNORE,                  // 20 SIGCHLD
    SIGPROP_STOP | SIGPROP_TTYSTOP,  // 21 SIGTTIN
    SIGPROP_STOP | SIGPROP_TTYSTOP,  // 22 SIGTTOU
    SIGPROP_IGNORE,                  // 23 SIGIO
    SIGPROP_KILL,                    // 24 SIGXCPU
    SIGPROP_KILL,                    // 25 SIGXFSZ
    SIGPROP_KILL,                    // 26 SIGVTALRM
    SIGPROP_KILL,                    // 27 SIGPROF
    SIGPROP_IGNORE,                  // 28 SIGWINCH
    SIGPROP_IGNORE,                  // 29 SIGINFO
    SIGPROP_KILL,                    // 30 SIGUSR1
    SIGPROP_KILL,                    // 31 SIGUSR2
];

/// Default action of a signal when its disposition is `SIG_DFL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultAction {
    /// Ignore the signal (SIGCHLD, SIGURG, SIGWINCH, SIGINFO, SIGIO).
    Ignore,
    /// Terminate the process (`128 + signal` exit convention here).
    Terminate,
    /// Terminate and produce a core file (`128 + signal` here, `core = true`).
    CoreDump,
    /// Stop the process (job control).
    Stop,
    /// Resume a stopped process and discard pending stop signals (SIGCONT).
    Continue,
}

impl DefaultAction {
    pub fn label(self) -> &'static str {
        match self {
            DefaultAction::Ignore => "ignore",
            DefaultAction::Terminate => "terminate",
            DefaultAction::CoreDump => "core",
            DefaultAction::Stop => "stop",
            DefaultAction::Continue => "continue",
        }
    }
}

/// XNU `sigprop` bits for a signal number (0 for out-of-range values).
pub fn sigprop(sig: u32) -> u8 {
    SIGPROP_TABLE.get(sig as usize).copied().unwrap_or(0)
}

/// Default action of `sig` under `SIG_DFL`. Out-of-range values report
/// `Ignore` so callers never index out of bounds.
pub fn default_action(sig: u32) -> DefaultAction {
    let prop = sigprop(sig);
    if prop & SIGPROP_KILL != 0 {
        if prop & SIGPROP_CORE != 0 {
            DefaultAction::CoreDump
        } else {
            DefaultAction::Terminate
        }
    } else if prop & SIGPROP_STOP != 0 {
        DefaultAction::Stop
    } else if prop & SIGPROP_CONT != 0 {
        DefaultAction::Continue
    } else {
        DefaultAction::Ignore
    }
}

/// Signals that cannot be blocked or caught.
pub fn is_unmaskable(sig: u32) -> bool {
    sig == SIGKILL || sig == SIGSTOP
}

/// `128 + sig`, the shell convention the kernel already uses for fatal
/// crashes (`EXIT_SIGABRT`, `EXIT_SIGSEGV`).
pub fn signal_exit_code(sig: u32) -> i32 {
    128 + sig as i32
}

/// Canonical Darwin signal name for diagnostics and tests.
pub fn signal_name(sig: u32) -> &'static str {
    match sig {
        SIGHUP => "SIGHUP",
        SIGINT => "SIGINT",
        SIGQUIT => "SIGQUIT",
        SIGILL => "SIGILL",
        SIGTRAP => "SIGTRAP",
        SIGABRT => "SIGABRT",
        SIGEMT => "SIGEMT",
        SIGFPE => "SIGFPE",
        SIGKILL => "SIGKILL",
        SIGBUS => "SIGBUS",
        SIGSEGV => "SIGSEGV",
        SIGSYS => "SIGSYS",
        SIGPIPE => "SIGPIPE",
        SIGALRM => "SIGALRM",
        SIGTERM => "SIGTERM",
        SIGURG => "SIGURG",
        SIGSTOP => "SIGSTOP",
        SIGTSTP => "SIGTSTP",
        SIGCONT => "SIGCONT",
        SIGCHLD => "SIGCHLD",
        SIGTTIN => "SIGTTIN",
        SIGTTOU => "SIGTTOU",
        SIGIO => "SIGIO",
        SIGXCPU => "SIGXCPU",
        SIGXFSZ => "SIGXFSZ",
        SIGVTALRM => "SIGVTALRM",
        SIGPROF => "SIGPROF",
        SIGWINCH => "SIGWINCH",
        SIGINFO => "SIGINFO",
        SIGUSR1 => "SIGUSR1",
        SIGUSR2 => "SIGUSR2",
        _ => "SIG?",
    }
}

// ---------------------------------------------------------------------------
// SIGPIPE / SIGCHLD helpers
// ---------------------------------------------------------------------------

/// Process credentials used by the cross-signal permission check
/// (`cansignal` in XNU).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalCred {
    pub pid: i32,
    pub uid: u32,
    pub euid: u32,
    pub svuid: u32,
    pub sid: i32,
}

/// Darwin `cansignal` rules: a process may always signal itself, nobody may
/// signal pid 1 from another process, root (euid 0) may signal anything else,
/// processes in the same session may send SIGCONT, and otherwise the sender's
/// real or effective uid must match the target's real or saved uid.
pub fn can_signal(src: &SignalCred, dst: &SignalCred, signum: u32) -> bool {
    if src.pid == dst.pid {
        return true;
    }
    if dst.pid == 1 {
        return false;
    }
    if src.euid == 0 {
        return true;
    }
    if signum == SIGCONT && src.sid == dst.sid {
        return true;
    }
    src.uid == dst.uid || src.uid == dst.svuid || src.euid == dst.uid || src.euid == dst.svuid
}

// ---------------------------------------------------------------------------
// SigAction / SigAltStack / SigInfo
// ---------------------------------------------------------------------------

/// User-visible signal action, in the shape of the kernel's `struct
/// kern_sigaction`.
///
/// `sigaction` (BSD 46) sends `struct __sigaction` (handler, trampoline,
/// mask, flags) and reads back `struct sigaction` (handler, mask, flags).
/// We store the user-visible flags masked with `SA_USERSPACE_MASK`; the
/// default action is all zeros (`SIG_DFL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigAction {
    /// `sa_handler` / `sa_sigaction` (`SIG_DFL = 0`, `SIG_IGN = 1`).
    pub handler: u64,
    /// Restorer trampoline (`sa_tramp`), used when delivering a caught signal.
    pub tramp: u64,
    /// `sa_mask` to block while the handler runs (never contains SIGKILL/SIGSTOP).
    pub mask: u32,
    /// `sa_flags` (already masked to `SA_USERSPACE_MASK`).
    pub flags: u32,
}

impl Default for SigAction {
    fn default() -> Self {
        Self {
            handler: SIG_DFL,
            tramp: 0,
            mask: 0,
            flags: 0,
        }
    }
}

impl SigAction {
    /// Builds a sanitized action from raw user values.
    pub fn sanitized(handler: u64, tramp: u64, mask: u32, flags: u32) -> Self {
        Self {
            handler,
            tramp,
            mask: mask & !crate::abi::SIG_CANTMASK,
            flags: flags & SA_USERSPACE_MASK,
        }
    }

    /// True when the action is `SIG_DFL` or `SIG_IGN`.
    pub fn is_default_or_ignore(&self) -> bool {
        self.handler == SIG_DFL || self.handler == SIG_IGN
    }

    /// True for `SIG_DFL`.
    pub fn is_default(&self) -> bool {
        self.handler == SIG_DFL
    }

    /// True for `SIG_IGN`.
    pub fn is_ignore(&self) -> bool {
        self.handler == SIG_IGN
    }

    /// True when a user-space handler is installed (handler is neither
    /// `SIG_DFL` nor `SIG_IGN`).
    pub fn is_caught(&self) -> bool {
        !self.is_default_or_ignore()
    }

    /// True when this action has `SA_SIGINFO` semantics (`sa_sigaction`).
    pub fn is_siginfo(&self) -> bool {
        self.flags & SA_SIGINFO != 0
    }

    /// True when `SA_ONSTACK` requests the alternate signal stack.
    pub fn uses_altstack(&self) -> bool {
        self.flags & SA_ONSTACK != 0
    }

    /// True when `SA_RESTART` asks restartable syscalls to re-execute.
    pub fn restarts_syscalls(&self) -> bool {
        self.flags & SA_RESTART != 0
    }

    /// True when `SA_RESETHAND` resets the disposition to `SIG_DFL` on
    /// delivery.
    pub fn resets_on_delivery(&self) -> bool {
        self.flags & SA_RESETHAND != 0
    }

    /// True when `SA_NODEFER` leaves the delivered signal unblocked while its
    /// handler runs.
    pub fn nodefer(&self) -> bool {
        self.flags & SA_NODEFER != 0
    }

    /// True when `SA_NOCLDSTOP` suppresses SIGCHLD for stopped children.
    pub fn nocldstop(&self) -> bool {
        self.flags & SA_NOCLDSTOP != 0
    }

    /// True when `SA_NOCLDWAIT` asks `wait` not to keep zombies.
    pub fn nocldwait(&self) -> bool {
        self.flags & crate::abi::SA_NOCLDWAIT != 0
    }
}

/// Alternate signal stack (`struct sigaltstack` on arm64: 24 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigAltStack {
    pub ss_sp: u64,
    pub ss_size: u64,
    pub ss_flags: i32,
}

impl Default for SigAltStack {
    fn default() -> Self {
        Self {
            ss_sp: 0,
            ss_size: 0,
            ss_flags: SS_DISABLE,
        }
    }
}

impl SigAltStack {
    /// True when an alternate stack is usable (`SS_DISABLE` is clear and a
    /// non-zero base was recorded).
    pub fn enabled(&self) -> bool {
        self.ss_flags & SS_DISABLE == 0
    }
}

/// Signal information carried with a pending signal and copied into the
/// handler's `siginfo_t` frame (104 bytes on arm64).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SigInfo {
    pub signo: u32,
    pub errno: i32,
    pub code: i32,
    pub pid: i32,
    pub uid: u32,
    pub status: i32,
    /// `si_addr`: fault address for hardware faults, interrupted PC otherwise.
    pub addr: u64,
    /// `si_value` (8-byte union).
    pub value: u64,
    /// `si_band`.
    pub band: i64,
    /// `siginfo_t.pad[0]`; XNU records the interrupted stack pointer here.
    pub pad0: u64,
}

impl SigInfo {
    /// `kill`/`raise` style `SI_USER` information.
    pub fn user(signo: u32, pid: i32, uid: u32) -> Self {
        Self {
            signo,
            code: SI_USER,
            pid,
            uid,
            ..Self::default()
        }
    }

    /// Kernel-generated signal with a specific `si_code`.
    pub fn kernel(signo: u32, code: i32) -> Self {
        Self {
            signo,
            code,
            ..Self::default()
        }
    }

    /// Hardware fault information (`SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE`).
    pub fn fault(signo: u32, code: i32, addr: u64) -> Self {
        Self {
            signo,
            code,
            addr,
            ..Self::default()
        }
    }

    /// Minimum information stored for a bare pending bit (`mark_pending`).
    pub fn for_signal(signo: u32) -> Self {
        Self {
            signo,
            ..Self::default()
        }
    }

    /// SIGCHLD payload (`CLD_EXITED`/`CLD_KILLED`/`CLD_DUMPED`/`CLD_STOPPED`/
    /// `CLD_CONTINUED`).
    pub fn child(pid: i32, uid: u32, code: i32, status: i32) -> Self {
        Self {
            signo: SIGCHLD,
            code,
            pid,
            uid,
            status,
            ..Self::default()
        }
    }
}

// ---------------------------------------------------------------------------
// Delivery kinds
// ---------------------------------------------------------------------------

/// Which pending set a signal is posted to. With one guest thread both route
/// to its pending set; the distinction is kept so multi-threaded routing can
/// be added without changing syscall code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalTarget {
    Process,
    Thread,
}

/// Result of the runtime's "is there a signal to deliver?" check.
///
/// The kernel applies `Handler` immediately to the supplied `GuestState`
/// (PC/SP/x0-x5/NZCV point at the trampoline or handler and the frame is
/// already written to guest memory). `Terminate`/`Stop`/`Continue` are
/// informational: the runtime decides how to end or park the guest. Delivery
/// is non-blocking, so `Stop` does not wait for `SIGCONT`; the kernel records
/// the stopped state and skips further signals until `SIGCONT`/`SIGKILL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalOutcome {
    /// Nothing deliverable.
    None,
    /// A user handler was entered: `GuestState` was updated.
    Handler(SignalDeliveryInfo),
    /// Default action for a stop signal (`SIGSTOP`, `SIGTSTP`, ...).
    Stop { signal: u32 },
    /// Default action for `SIGCONT`: stopped state and pending stop signals
    /// were cleared.
    Continue { signal: u32 },
    /// Default action terminates the process (`exit_code = 128 + signal`).
    Terminate {
        signal: u32,
        exit_code: i32,
        core: bool,
    },
}

impl SignalOutcome {
    /// Exit code the runtime should return for a terminating outcome.
    pub fn exit_code(self) -> Option<i32> {
        match self {
            SignalOutcome::Terminate { exit_code, .. } => Some(exit_code),
            _ => None,
        }
    }

    /// Signal number associated with a non-`None` outcome.
    pub fn signal(self) -> Option<u32> {
        match self {
            SignalOutcome::None => None,
            SignalOutcome::Handler(info) => Some(info.signal),
            SignalOutcome::Stop { signal }
            | SignalOutcome::Continue { signal }
            | SignalOutcome::Terminate { signal, .. } => Some(signal),
        }
    }
}

/// Details of a handler entry built by the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalDeliveryInfo {
    pub signal: u32,
    /// User handler (`sa_handler` / `sa_sigaction`).
    pub handler: u64,
    /// True when execution entered `sa_tramp` with the XNU arm64 trampoline
    /// register convention; false for the direct-handler fallback when no
    /// trampoline was supplied.
    pub tramp: bool,
    /// Lowest address of the 976-byte signal frame (also the new SP).
    pub frame_sp: u64,
    pub siginfo_addr: u64,
    pub ucontext_addr: u64,
    pub mcontext_addr: u64,
    /// True when the frame was placed on the alternate signal stack.
    pub used_altstack: bool,
    /// Signal mask before entering the handler.
    pub mask_before: u32,
    /// Mask installed while the handler runs.
    pub mask_after: u32,
    /// Mask saved in `ucontext.uc_sigmask`; restored by `sigreturn`.
    pub return_mask: u32,
}

/// How a blocked syscall should react to a signal (spec §2/§5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterruptDecision {
    /// Ignored or default-ignore signal: the syscall is not interrupted.
    NoEffect,
    /// The process terminates (or dumps core) instead of returning EINTR.
    Terminate { core: bool },
    /// The process stops (job control).
    Stop,
    /// Handler has `SA_RESTART` and the syscall is restartable: re-execute it.
    Restart,
    /// Return `EINTR` to the guest; the handler runs first.
    Interrupt,
}

// ---------------------------------------------------------------------------
// SignalState
// ---------------------------------------------------------------------------

/// Per-process and per-thread signal state (single guest thread).
#[derive(Debug, Clone)]
pub struct SignalState {
    /// Indexed by signal number (1..NSIG); slot 0 is unused.
    pub actions: [SigAction; NSIG],
    /// Blocked signal mask of the current thread (`__pthread_sigmask` and,
    /// with one thread, `sigprocmask`).
    pub mask: u32,
    /// Process-wide mask updated by `sigprocmask` (48); mirrored from `mask`
    /// while there is one thread.
    pub process_mask: u32,
    /// Thread-directed pending set, including process-directed signals routed
    /// to the current thread. Reported by `sigpending`.
    pub pending: u32,
    /// Process-directed pending set (`kill`). Kept alongside `pending` so a
    /// future multi-threaded thread table can route from here.
    pub process_pending: u32,
    /// `siginfo` payload for each pending signal.
    pub pending_info: [SigInfo; NSIG],
    /// `siginfo` payload for process-directed pending bits (retained across
    /// thread switches so another thread can deliver them).
    pub process_pending_info: [SigInfo; NSIG],
    /// Alternate signal stack (`sigaltstack` 53).
    pub altstack: SigAltStack,
    /// True when the current handler is running on the alternate stack
    /// (`SS_ONSTACK`).
    pub on_altstack: bool,
    /// When `sigsuspend` leaves a temporary mask installed for the signal
    /// being delivered, the pre-suspend mask is restored by `sigreturn`.
    pub sigsuspend_old_mask: Option<u32>,
    /// Set by `__disable_threadsignal` (331): no signal delivery and
    /// `__pthread_kill` reports `ESRCH`.
    pub no_sigmask: bool,
    /// True when a default-stop signal parked the process.
    pub stopped: bool,
    /// Signal that stopped the process, if any.
    pub stop_signal: Option<u32>,
    /// Descriptors with `F_SETNOSIGPIPE` set (Darwin `FD_NOSIGPIPE`).
    pub nosigpipe_fds: BTreeSet<i32>,
    /// Thread exception ports (`thread_set_exception_ports`).
    pub thread_exception_ports: ExceptionPorts,
    /// Task exception ports (`task_set_exception_ports`).
    pub task_exception_ports: ExceptionPorts,
    /// Per-process key mixed into the `sigreturn` token passed in x5.
    pub sigreturn_secret: u64,
    /// FP/SIMD state restored by the most recent `sigreturn`; the runtime
    /// drains this with `Kernel::take_sigreturn_neon` and writes it back to
    /// the JIT.
    pub neon_restore: Option<NeonState>,
}

impl Default for SignalState {
    fn default() -> Self {
        Self {
            actions: [SigAction::default(); NSIG],
            mask: 0,
            process_mask: 0,
            pending: 0,
            process_pending: 0,
            pending_info: [SigInfo::default(); NSIG],
            process_pending_info: [SigInfo::default(); NSIG],
            altstack: SigAltStack::default(),
            on_altstack: false,
            sigsuspend_old_mask: None,
            no_sigmask: false,
            stopped: false,
            stop_signal: None,
            nosigpipe_fds: BTreeSet::new(),
            thread_exception_ports: ExceptionPorts::default(),
            task_exception_ports: ExceptionPorts::default(),
            sigreturn_secret: 0x9e37_79b9_7f4a_7c15,
            neon_restore: None,
        }
    }
}

impl SignalState {
    /// Action currently installed for `sig` (default for out-of-range).
    pub fn action(&self, sig: u32) -> SigAction {
        self.actions.get(sig as usize).copied().unwrap_or_default()
    }

    /// True when `sig` is a valid signal number that can be acted on.
    pub fn is_valid_signal(sig: u32) -> bool {
        (1..NSIG as u32).contains(&sig)
    }

    /// True when `sig` cannot be caught or blocked (`SIGKILL`, `SIGSTOP`).
    pub fn is_unmaskable(sig: u32) -> bool {
        is_unmaskable(sig)
    }

    /// Installs a disposition (sanitizing mask/flags) and drops pending bits
    /// for signals that become ignored. `SIGKILL`/`SIGSTOP` and out-of-range
    /// signals return `EINVAL` without changing state.
    pub fn set_action(&mut self, sig: u32, mut action: SigAction) -> Result<(), u64> {
        if !Self::is_valid_signal(sig) || is_unmaskable(sig) {
            return Err(EINVAL);
        }
        action.mask &= !crate::abi::SIG_CANTMASK;
        action.flags &= SA_USERSPACE_MASK;
        self.actions[sig as usize] = action;
        if Self::action_ignores(sig, &action) {
            let bit = sigmask(sig);
            self.pending &= !bit;
            self.process_pending &= !bit;
        }
        Ok(())
    }

    /// Resets a disposition to `SIG_DFL` (used by `SA_RESETHAND` and `exec`).
    pub fn reset_action(&mut self, sig: u32) {
        if (1..NSIG as u32).contains(&sig) {
            self.actions[sig as usize] = SigAction::default();
        }
    }

    fn action_ignores(sig: u32, action: &SigAction) -> bool {
        if sig == SIGCONT {
            // SIGCONT always has an effect (resume), even when ignored.
            return false;
        }
        action.handler == SIG_IGN
            || (action.handler == SIG_DFL && default_action(sig) == DefaultAction::Ignore)
    }

    /// True when `sig` is currently ignored (`SIG_IGN` or a default-ignore
    /// default action), and would therefore be discarded rather than queued.
    pub fn is_ignored(&self, sig: u32) -> bool {
        if !Self::is_valid_signal(sig) {
            return false;
        }
        Self::action_ignores(sig, &self.action(sig))
    }

    /// True when `sig` is currently blocked by the thread mask. `SIGKILL` and
    /// `SIGSTOP` are never blocked.
    pub fn is_blocked(&self, sig: u32) -> bool {
        if !(1..NSIG as u32).contains(&sig) || is_unmaskable(sig) {
            return false;
        }
        self.mask & sigmask(sig) != 0
    }

    /// Applies a mask operation (`SIG_BLOCK`/`SIG_UNBLOCK`/`SIG_SETMASK`)
    /// and returns the previous mask. `process_wide` mirrors the change into
    /// [`Self::process_mask`] (`sigprocmask` 48 vs `__pthread_sigmask` 329).
    pub fn apply_sigmask(&mut self, how: u64, set: u32, process_wide: bool) -> Result<u32, u64> {
        let old = self.mask;
        match how {
            SIG_BLOCK => self.mask |= set & !crate::abi::SIG_CANTMASK,
            SIG_UNBLOCK => self.mask &= !set,
            SIG_SETMASK => self.mask = set & !crate::abi::SIG_CANTMASK,
            _ => return Err(EINVAL),
        }
        self.mask &= !crate::abi::SIG_CANTMASK;
        if process_wide {
            self.process_mask = self.mask;
        }
        Ok(old)
    }

    /// Union of process- and thread-directed pending signals.
    pub fn effective_pending(&self) -> u32 {
        self.pending | self.process_pending
    }

    /// True when `sig` has a pending bit in either set.
    pub fn is_pending(&self, sig: u32) -> bool {
        if !Self::is_valid_signal(sig) {
            return false;
        }
        let bit = sigmask(sig);
        (self.pending | self.process_pending) & bit != 0
    }

    /// Marks `sig` pending on the current thread with a bare payload. Kept
    /// for compatibility with the original scaffold and tests.
    pub fn mark_pending(&mut self, sig: u32) {
        if Self::is_valid_signal(sig) {
            let bit = sigmask(sig);
            self.pending |= bit;
            if self.pending_info[sig as usize].signo == 0 {
                self.pending_info[sig as usize] = SigInfo::for_signal(sig);
            }
        }
    }

    /// Posts a thread-directed signal. Returns false when the signal is
    /// ignored or invalid (nothing queued).
    pub fn post_thread(&mut self, sig: u32, info: SigInfo) -> bool {
        self.post(SignalTarget::Thread, sig, info)
    }

    /// Posts a process-directed signal. With one thread it is routed
    /// immediately to that thread and also recorded in `process_pending`.
    pub fn post_process(&mut self, sig: u32, info: SigInfo) -> bool {
        self.post(SignalTarget::Process, sig, info)
    }

    /// Posts a signal to `target`. Ignored signals (other than `SIGCONT`) are
    /// discarded, matching XNU's `p_sigignore` check.
    pub fn post(&mut self, target: SignalTarget, sig: u32, info: SigInfo) -> bool {
        if !Self::is_valid_signal(sig) {
            return false;
        }
        let action = self.action(sig);
        if action.handler == SIG_IGN || action.handler == SIG_DFL {
            // SIG_IGN is explicit; SIG_DFL uses the default-action table.
            // SIGCONT is never dropped because it always resumes the process.
            let ignored = sig != SIGCONT
                && (action.handler == SIG_IGN || default_action(sig) == DefaultAction::Ignore);
            if ignored {
                return false;
            }
        }
        let bit = sigmask(sig);
        let mut info = info;
        if info.signo == 0 {
            info.signo = sig;
        }
        self.pending |= bit;
        self.pending_info[sig as usize] = info;
        if target == SignalTarget::Process {
            self.process_pending |= bit;
            self.process_pending_info[sig as usize] = info;
        }
        true
    }

    /// Removes the pending bit(s) for `sig` and returns its `siginfo`, if it
    /// was pending.
    pub fn consume_pending(&mut self, sig: u32) -> Option<SigInfo> {
        if !Self::is_valid_signal(sig) {
            return None;
        }
        let bit = sigmask(sig);
        let was_process = self.process_pending & bit != 0;
        let was_thread = self.pending & bit != 0;
        if !was_process && !was_thread {
            return None;
        }
        self.pending &= !bit;
        self.process_pending &= !bit;
        let info = if was_process && !was_thread {
            self.process_pending_info[sig as usize]
        } else {
            self.pending_info[sig as usize]
        };
        self.pending_info[sig as usize] = SigInfo::default();
        self.process_pending_info[sig as usize] = SigInfo::default();
        Some(info)
    }

    /// Clears `sig` from both pending sets without returning its payload.
    pub fn clear_pending(&mut self, sig: u32) {
        if Self::is_valid_signal(sig) {
            let bit = !sigmask(sig);
            self.pending &= bit;
            self.process_pending &= bit;
            self.pending_info[sig as usize] = SigInfo::default();
            self.process_pending_info[sig as usize] = SigInfo::default();
        }
    }

    /// Pending mask of signals that may be delivered to the current thread:
    /// unblocked signals plus the unmaskable `SIGKILL`/`SIGSTOP`. While
    /// stopped only `SIGKILL` and `SIGCONT` are considered, and `SIGCONT`
    /// resumes the process even when blocked (XNU processes the continue
    /// side of `SIGCONT` regardless of the mask).
    pub fn deliverable_mask(&self) -> u32 {
        if self.no_sigmask {
            return 0;
        }
        if self.stopped {
            return self.effective_pending() & (sigmask(SIGKILL) | sigmask(SIGCONT));
        }
        self.effective_pending() & (!self.mask | crate::abi::SIG_CANTMASK)
    }

    /// Lowest-numbered deliverable pending signal (Darwin delivers the lowest
    /// signal number first).
    pub fn next_deliverable(&self) -> Option<u32> {
        let mask = self.deliverable_mask();
        if mask == 0 {
            None
        } else {
            Some(mask.trailing_zeros() + 1)
        }
    }

    /// Clears stopped state and pending stop signals (SIGCONT semantics).
    pub fn resume_from_stop(&mut self) {
        let stop_bits = sigmask(SIGSTOP) | sigmask(SIGTSTP) | sigmask(SIGTTIN) | sigmask(SIGTTOU);
        self.pending &= !stop_bits;
        self.process_pending &= !stop_bits;
        self.stopped = false;
        self.stop_signal = None;
    }

    /// Posts `SIGCHLD` for a child state change. `SA_NOCLDSTOP` filters
    /// `CLD_STOPPED`/`CLD_CONTINUED`. Ignored/default-ignore SIGCHLD is
    /// discarded by [`Self::post_process`].
    pub fn post_child_status(&mut self, child_pid: i32, uid: u32, code: i32, status: i32) -> bool {
        let action = self.action(SIGCHLD);
        if (code == CLD_STOPPED || code == CLD_CONTINUED) && action.nocldstop() {
            return false;
        }
        let info = SigInfo::child(child_pid, uid, code, status);
        self.post_process(SIGCHLD, info)
    }

    /// True when `F_SETNOSIGPIPE` is active for `fd`.
    pub fn nosigpipe(&self, fd: i32) -> bool {
        self.nosigpipe_fds.contains(&fd)
    }

    /// Sets or clears `F_SETNOSIGPIPE` for `fd`.
    pub fn set_nosigpipe(&mut self, fd: i32, on: bool) {
        if on {
            self.nosigpipe_fds.insert(fd);
        } else {
            self.nosigpipe_fds.remove(&fd);
        }
    }

    /// Drops descriptor flags for a closed descriptor.
    pub fn forget_fd(&mut self, fd: i32) {
        self.nosigpipe_fds.remove(&fd);
    }

    /// Copies descriptor flags for `dup`/`dup2`.
    pub fn copy_fd_flags(&mut self, from: i32, to: i32) {
        if self.nosigpipe(from) {
            self.set_nosigpipe(to, true);
        } else {
            self.set_nosigpipe(to, false);
        }
    }

    /// How an interrupted blocking syscall should react to `sig`.
    /// `syscall_restartable` is true for the Darwin restart-on-EINTR set
    /// ([`is_restartable_syscall`]).
    pub fn interrupt_decision(&self, sig: u32, syscall_restartable: bool) -> InterruptDecision {
        if !Self::is_valid_signal(sig) {
            return InterruptDecision::NoEffect;
        }
        let action = self.action(sig);
        if action.handler == SIG_IGN {
            return InterruptDecision::NoEffect;
        }
        if action.handler == SIG_DFL {
            return match default_action(sig) {
                DefaultAction::Ignore | DefaultAction::Continue => InterruptDecision::NoEffect,
                DefaultAction::Stop => InterruptDecision::Stop,
                DefaultAction::Terminate => InterruptDecision::Terminate { core: false },
                DefaultAction::CoreDump => InterruptDecision::Terminate { core: true },
            };
        }
        if syscall_restartable && action.restarts_syscalls() {
            InterruptDecision::Restart
        } else {
            InterruptDecision::Interrupt
        }
    }

    /// `exec` signal reset (spec §3.7): caught dispositions revert to
    /// `SIG_DFL`, `SIG_IGN` dispositions and the signal mask survive, pending
    /// signals and the alternate stack are cleared.
    pub fn on_exec(&mut self) {
        for action in self.actions.iter_mut().skip(1) {
            if action.is_caught() {
                *action = SigAction::default();
            } else if action.is_ignore() {
                // Keep SIG_IGN, drop any flags (mirrors XNU keeping p_sigignore).
                *action = SigAction {
                    handler: SIG_IGN,
                    ..SigAction::default()
                };
            }
        }
        self.pending = 0;
        self.process_pending = 0;
        self.pending_info = [SigInfo::default(); NSIG];
        self.altstack = SigAltStack::default();
        self.on_altstack = false;
        self.sigsuspend_old_mask = None;
        self.stopped = false;
        self.stop_signal = None;
        self.no_sigmask = false;
        self.neon_restore = None;
    }

    /// Signal state for a `fork` child: handlers, mask and ignored
    /// dispositions are inherited; pending bits, alternate stack and
    /// stop/suspend state are not.
    pub fn forked_child(&self) -> SignalState {
        let mut child = self.clone();
        child.pending = 0;
        child.process_pending = 0;
        child.pending_info = [SigInfo::default(); NSIG];
        child.altstack = SigAltStack::default();
        child.on_altstack = false;
        child.sigsuspend_old_mask = None;
        child.stopped = false;
        child.stop_signal = None;
        child.no_sigmask = false;
        child.neon_restore = None;
        child.thread_exception_ports = ExceptionPorts::default();
        child
    }
}

// ---------------------------------------------------------------------------
// Restart-on-EINTR syscall set (spec §2, XNU restartable set)
// ---------------------------------------------------------------------------

/// BSD syscall numbers that are restarted when a handler with `SA_RESTART`
/// interrupts them.
pub const RESTARTABLE_SYSCALL_NUMBERS: &[u16] = &[
    3,   // read
    4,   // write
    153, // pread
    154, // pwrite
    414, // pread_nocancel
    415, // pwrite_nocancel
    120, // readv
    121, // writev
    411, // readv_nocancel
    412, // writev_nocancel
    61,  // wait4
    400, // wait4_nocancel
    173, // waitid
    416, // waitid_nocancel
    30,  // accept
    404, // accept_nocancel
    29,  // recvfrom
    403, // recvfrom_nocancel
    27,  // recvmsg
    401, // recvmsg_nocancel
    133, // sendto
    413, // sendto_nocancel
    28,  // sendmsg
    402, // sendmsg_nocancel
    131, // flock
];

/// True when `number` is in the restart-on-EINTR set.
pub fn is_restartable_syscall(number: u16) -> bool {
    RESTARTABLE_SYSCALL_NUMBERS.contains(&number)
}
