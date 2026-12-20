//! In-memory signal state for the single-threaded M2 kernel.
//!
//! Handlers, masks, pending bits and the alternate signal stack are stored so
//! libSystem/libdispatch/libpthread can install and query them. Actual signal
//! delivery (building the arm64 `ucontext` frame and `sigreturn` 184) is a
//! later milestone; until then `sigpending` reports installed pending bits and
//! faults/terminations are handled by the caller.

use crate::abi::{NSIG, SIG_DFL, SIG_IGN, SS_DISABLE, sigmask};

/// User-visible signal action, in the shape of the kernel's `struct
/// kern_sigaction`.
///
/// `sigaction` (BSD 46) sends `struct __sigaction` (handler, trampoline,
/// mask, flags) and reads back `struct sigaction` (handler, mask, flags).
/// We store the user-visible flags directly (masked with
/// `SA_USERSPACE_MASK`); the default action is all zeros (`SIG_DFL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigAction {
    /// `sa_handler` / `sa_sigaction` (`SIG_DFL = 0`, `SIG_IGN = 1`).
    pub handler: u64,
    /// Restorer trampoline (`sa_tramp`), stored for future delivery.
    pub tramp: u64,
    /// `sa_mask` to block while the handler runs.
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
    /// True when the action is `SIG_IGN` or `SIG_DFL`.
    pub fn is_default_or_ignore(&self) -> bool {
        self.handler == SIG_DFL || self.handler == SIG_IGN
    }

    /// True when this action has `SA_SIGINFO` semantics (`sa_sigaction`).
    pub fn is_siginfo(&self) -> bool {
        self.flags & crate::abi::SA_SIGINFO != 0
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

/// Per-process (and, for masks, per-thread) signal state.
#[derive(Debug, Clone)]
pub struct SignalState {
    /// Indexed by signal number (1..NSIG); slot 0 is unused.
    pub actions: [SigAction; NSIG],
    /// Blocked signal mask of the current thread (`sigprocmask` 48 applied to
    /// the process in XNU, `__pthread_sigmask` 329 per thread; identical while
    /// there is only one thread).
    pub mask: u32,
    /// Pending signals not yet delivered (no delivery engine yet).
    pub pending: u32,
    /// Alternate signal stack (`sigaltstack` 53).
    pub altstack: SigAltStack,
    /// True when handlers are running on the alternate stack (`SS_ONSTACK`).
    pub on_altstack: bool,
}

impl Default for SignalState {
    fn default() -> Self {
        Self {
            actions: [SigAction::default(); NSIG],
            mask: 0,
            pending: 0,
            altstack: SigAltStack::default(),
            on_altstack: false,
        }
    }
}

impl SignalState {
    /// Marks `sig` pending (1-based signal number).
    pub fn mark_pending(&mut self, sig: u32) {
        if (1..NSIG as u32).contains(&sig) {
            self.pending |= sigmask(sig);
        }
    }

    /// True when `sig` is currently blocked.
    pub fn is_blocked(&self, sig: u32) -> bool {
        (1..NSIG as u32).contains(&sig) && self.mask & sigmask(sig) != 0
    }
}
