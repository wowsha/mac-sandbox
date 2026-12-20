//! Per-thread kernel state.
//!
//! M2 runs a single thread, so this holds the main thread's identity, TSD
//! base, tablet registration data, and cancellation flag. Multi-threaded
//! support (`bsdthread_create` 360 / `bsdthread_terminate` 361) will turn this
//! into a per-thread table later.

/// Values stored by `bsdthread_register` (BSD 366), called by libpthread at
/// initialization. The runtime needs `threadstart` and the offsets to start
/// new pthreads later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PthreadRegistration {
    /// Entry point for new pthreads (`threadstart(pthread_ptr, ...)`).
    pub threadstart: u64,
    /// Entry point for workqueue worker threads.
    pub wqthread: u64,
    pub flags: u32,
    pub stack_addr_hint: u64,
    pub targetconc_ptr: u64,
    pub dispatchqueue_offset: u32,
    pub tsd_offset: u32,
}

/// State of the (single) guest thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadState {
    /// Value returned by `thread_selfid` (BSD 372) and used as the synthetic
    /// thread identity.
    pub thread_id: u64,
    /// TSD block base stored through the platform trap (`x16 = 0x80000000`,
    /// code 2/3). The JIT exposes it as `TPIDRRO_EL0`.
    pub cthread_self: u64,
    /// Set by `__pthread_markcancel` / cleared on thread start; delivery is
    /// not implemented yet.
    pub cancel_pending: bool,
    /// True once `bsdthread_register` has been called.
    pub pthread_registered: bool,
    /// Arguments from the most recent `bsdthread_register` call.
    pub pthread: PthreadRegistration,
}

impl Default for ThreadState {
    fn default() -> Self {
        Self {
            thread_id: 1,
            cthread_self: 0,
            cancel_pending: false,
            pthread_registered: false,
            pthread: PthreadRegistration::default(),
        }
    }
}
