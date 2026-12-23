//! ARM64 guest execution backed by the Eden Dynarmic A64 JIT (0BSD).
//!
//! `GuestState` is the canonical register state that the kernel layer reads
//! and writes. `Executor` wraps one Dynarmic `Jit` instance through the C ABI
//! shim in `cpp/` and synchronises `GuestState` around every run.

pub mod state;

mod dynarmic;

#[doc(hidden)]
pub use dynarmic::test_exclusive_store;
pub use dynarmic::{
    ExecError, Executor, ExecutorControl, Halt, MemoryValidator, MemoryValidatorRelease,
    SharedMonitor,
};
pub use state::GuestState;
