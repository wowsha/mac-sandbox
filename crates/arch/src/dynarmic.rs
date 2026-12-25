//! ARM64 guest execution backed by the Eden Dynarmic A64 JIT (0BSD).
//!
//! `GuestState` is the canonical register state the kernel layer reads and
//! writes. `Executor` wraps one Dynarmic `Jit` instance and synchronises
//! `GuestState` in and out around every run. The C++ shim lives in `cpp/`.

use std::ffi::c_void;
use std::fmt;

use crate::GuestState;

/// Guest memory validator installed into the JIT: returns non-zero when the
/// `size` bytes at `addr` are allowed for the `access` bitmask (1=read,
/// 2=write, 4=execute). With no validator installed every access faults.
pub type MemoryValidator = unsafe extern "C" fn(*mut c_void, u64, u64, u8) -> u8;
/// Releases a read lease acquired successfully by a [`MemoryValidator`].
pub type MemoryValidatorRelease = unsafe extern "C" fn(*mut c_void);

#[repr(C)]
struct DynShim {
    _private: [u8; 0],
}

#[repr(C)]
struct DynMonitor {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn dyn_monitor_create(processor_count: usize) -> *mut DynMonitor;
    fn dyn_monitor_destroy(monitor: *mut DynMonitor);
    fn dyn_shim_create() -> *mut DynShim;
    fn dyn_shim_create_with_monitor(
        monitor: *mut DynMonitor,
        processor_id: usize,
        code_cache_size: usize,
    ) -> *mut DynShim;
    fn dyn_shim_destroy(shim: *mut DynShim);
    fn dyn_shim_clear_exclusive_state(shim: *mut DynShim);
    fn dyn_shim_request_halt(shim: *mut DynShim);
    fn dyn_shim_clear_halt_request(shim: *mut DynShim);
    fn dyn_shim_set_clock_base(shim: *mut DynShim, ticks: u64);
    fn dyn_shim_set_memory_validator(
        shim: *mut DynShim,
        context: *mut c_void,
        validate: Option<MemoryValidator>,
    );
    fn dyn_shim_set_memory_validator_ex(
        shim: *mut DynShim,
        context: *mut c_void,
        validate: Option<MemoryValidator>,
        release: Option<MemoryValidatorRelease>,
    );

    fn dyn_shim_get_gprs(shim: *const DynShim, out: *mut u64);
    fn dyn_shim_set_gprs(shim: *mut DynShim, input: *const u64);
    fn dyn_shim_get_sp(shim: *const DynShim) -> u64;
    fn dyn_shim_set_sp(shim: *mut DynShim, value: u64);
    fn dyn_shim_get_pc(shim: *const DynShim) -> u64;
    fn dyn_shim_set_pc(shim: *mut DynShim, value: u64);
    fn dyn_shim_get_pstate(shim: *const DynShim) -> u32;
    fn dyn_shim_set_pstate(shim: *mut DynShim, value: u32);

    fn dyn_shim_get_vectors(shim: *const DynShim, out: *mut u64);
    fn dyn_shim_set_vectors(shim: *mut DynShim, input: *const u64);
    fn dyn_shim_get_fpcr(shim: *const DynShim) -> u32;
    fn dyn_shim_set_fpcr(shim: *mut DynShim, value: u32);
    fn dyn_shim_get_fpsr(shim: *const DynShim) -> u32;
    fn dyn_shim_set_fpsr(shim: *mut DynShim, value: u32);

    fn dyn_shim_get_tpidr_el0(shim: *const DynShim) -> u64;
    fn dyn_shim_set_tpidr_el0(shim: *mut DynShim, value: u64);
    fn dyn_shim_get_tpidrro_el0(shim: *const DynShim) -> u64;
    fn dyn_shim_set_tpidrro_el0(shim: *mut DynShim, value: u64);

    fn dyn_shim_run(shim: *mut DynShim) -> u32;

    fn dyn_shim_last_svc(shim: *const DynShim) -> u32;
    fn dyn_shim_last_exception_kind(shim: *const DynShim) -> i32;
    fn dyn_shim_last_exception_pc(shim: *const DynShim) -> u64;
    fn dyn_shim_last_fallback_pc(shim: *const DynShim) -> u64;
    fn dyn_shim_last_fault_addr(shim: *const DynShim) -> u64;
    fn dyn_shim_last_fault_pc(shim: *const DynShim) -> u64;

    fn dyn_shim_clear_cache(shim: *mut DynShim);
    fn dyn_shim_invalidate_cache_range(shim: *mut DynShim, start: u64, length: u64);

    fn dyn_shim_test_exclusive_store(
        context: *mut c_void,
        validate: Option<MemoryValidator>,
        vaddr: u64,
        size: u32,
        value_lo: u64,
        value_hi: u64,
        expected_lo: u64,
        expected_hi: u64,
    ) -> i32;
}

/// Test hook for the shim's exclusive-store callbacks (the path guest
/// `STXR`/`STXP` instructions take). Runs the callback for `size` bytes at the
/// identity-mapped guest address `vaddr`, using the supplied memory validator,
/// and returns whether the store completed. Not part of the sandbox's
/// run-time API.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
/// # Safety
/// `context` must be valid for the validator callback invoked for the
/// duration of this call.
pub unsafe fn test_exclusive_store(
    context: *mut c_void,
    validate: Option<MemoryValidator>,
    vaddr: u64,
    size: u32,
    value_lo: u64,
    value_hi: u64,
    expected_lo: u64,
    expected_hi: u64,
) -> bool {
    let result = unsafe {
        dyn_shim_test_exclusive_store(
            context,
            validate,
            vaddr,
            size,
            value_lo,
            value_hi,
            expected_lo,
            expected_hi,
        )
    };
    assert!(result >= 0, "test_exclusive_store: unsupported size {size}");
    result == 1
}

const HALT_SVC: u32 = 1;
const HALT_EXCEPTION: u32 = 2;
const HALT_FALLBACK: u32 = 4;
const HALT_MEMORY_FAULT: u32 = 16;
const HALT_STOP: u32 = 32;

/// Why the JIT stopped running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Halt {
    /// The guest executed an `svc`; `state.pc` is the next instruction.
    Svc { imm: u32 },
    /// The JIT reported an exception (unallocated encoding, breakpoint, ...).
    Exception { pc: u64, kind: i32 },
    /// The JIT asked for an interpreter fallback at `pc`.
    Fallback { pc: u64 },
    /// The guest accessed an address outside the mapped guest address space.
    MemoryFault { pc: u64, addr: u64 },
    /// Execution was asynchronously stopped (`ExecutorControl::request_halt`).
    Stop,
    /// Any other halt reason.
    Other(u32),
}

/// Errors from the executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecError {
    CreateFailed,
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExecError::CreateFailed => write!(f, "could not create the Dynarmic JIT instance"),
        }
    }
}

impl std::error::Error for ExecError {}

/// An exclusive monitor shared by several JIT instances. Each concurrently
/// running guest thread gets a unique processor id in `[0, processor_count)`.
pub struct SharedMonitor {
    raw: *mut DynMonitor,
    processor_count: usize,
}

// The Dynarmic ExclusiveMonitor uses an internal spinlock; it is safe to use
// from several JIT host threads through shared Shims.
unsafe impl Send for SharedMonitor {}
unsafe impl Sync for SharedMonitor {}

impl SharedMonitor {
    pub fn new(processor_count: usize) -> Result<Self, ExecError> {
        let raw = unsafe { dyn_monitor_create(processor_count) };
        if raw.is_null() {
            return Err(ExecError::CreateFailed);
        }
        Ok(Self {
            raw,
            processor_count,
        })
    }

    /// Number of processor slots this monitor supports.
    pub fn processor_count(&self) -> usize {
        // The C++ side validates processor ids against this count; expose it
        // from the constructor contract by probing a shim? Keep a stored copy.
        self.processor_count
    }
}

impl Drop for SharedMonitor {
    fn drop(&mut self) {
        unsafe { dyn_monitor_destroy(self.raw) };
    }
}

/// A copyable handle for cross-thread control of an executor's JIT instance.
/// It is only valid while the owning [`Executor`] is alive; the runtime keeps
/// its registry synchronized so handles never outlive the shim.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct ExecutorControl {
    shim: usize,
}

unsafe impl Send for ExecutorControl {}
unsafe impl Sync for ExecutorControl {}

impl ExecutorControl {
    /// Requests that a running `Executor::run` return [`Halt::Stop`].
    pub fn request_halt(self) {
        unsafe { dyn_shim_request_halt(self.shim as *mut DynShim) };
    }

    /// Discards all translated code in the JIT instance. Safe to call while
    /// another thread is executing in the JIT.
    pub fn clear_cache(self) {
        unsafe { dyn_shim_clear_cache(self.shim as *mut DynShim) };
    }
}

/// One Dynarmic JIT instance, owning its own register file and code cache.
pub struct Executor {
    shim: *mut DynShim,
    // Keep the shared monitor alive for at least as long as the shim.
    _monitor: Option<std::sync::Arc<SharedMonitor>>,
    processor_id: usize,
}

// The JIT instance is used by one host thread at a time; cross-thread cache
// invalidation/halt goes through ExecutorControl's thread-safe shim calls.
unsafe impl Send for Executor {}

impl Executor {
    /// Creates a new standalone JIT instance with its own monitor and 128 MiB
    /// code cache.
    pub fn new() -> Result<Self, ExecError> {
        let shim = unsafe { dyn_shim_create() };
        if shim.is_null() {
            return Err(ExecError::CreateFailed);
        }
        Ok(Self {
            shim,
            _monitor: None,
            processor_id: 0,
        })
    }

    /// Creates a JIT instance sharing `monitor` with other executors under
    /// the unique `processor_id`, using `code_cache_size` bytes of code cache.
    pub fn new_shared(
        monitor: std::sync::Arc<SharedMonitor>,
        processor_id: usize,
        code_cache_size: usize,
    ) -> Result<Self, ExecError> {
        let shim =
            unsafe { dyn_shim_create_with_monitor(monitor.raw, processor_id, code_cache_size) };
        if shim.is_null() {
            return Err(ExecError::CreateFailed);
        }
        Ok(Self {
            shim,
            _monitor: Some(monitor),
            processor_id,
        })
    }

    /// Fixed processor id in the shared exclusive monitor.
    pub fn processor_id(&self) -> usize {
        self.processor_id
    }

    /// Returns the cross-thread control handle for this executor.
    #[doc(hidden)]
    pub fn control(&self) -> ExecutorControl {
        ExecutorControl {
            shim: self.shim as usize,
        }
    }

    /// Clears this thread's exclusive reservation in the shared monitor and
    /// the JIT-local exclusive flag. Call when the thread stops running.
    pub fn clear_exclusive_state(&mut self) {
        unsafe { dyn_shim_clear_exclusive_state(self.shim) };
    }

    /// Clears a previously requested halt (for example the stop request that
    /// ends the old image on `execve`) so the executor can run a new image.
    pub fn clear_halt_request(&mut self) {
        unsafe { dyn_shim_clear_halt_request(self.shim) };
    }

    /// Sets the value that guest reads of `CNTPCT_EL0` (and the runtime's
    /// `CNTVCT_EL0` fallback) return at this instant. The counter is a host
    /// monotonic clock advancing at Apple Silicon's 24 MHz (`125/3` ns per
    /// tick); the runtime re-bases it to the kernel's elapsed raw ticks so
    /// that `CNTVCT_EL0 + TIME_BASE_OFFSET_TICKS` tracks `mach_absolute_time`.
    pub fn set_timebase_ticks(&mut self, ticks: u64) {
        unsafe { dyn_shim_set_clock_base(self.shim, ticks) };
    }

    /// Copies `state` into the JIT register file.
    fn load(&mut self, state: &GuestState) {
        unsafe {
            dyn_shim_set_gprs(self.shim, state.x.as_ptr());
            dyn_shim_set_sp(self.shim, state.sp);
            dyn_shim_set_pc(self.shim, state.pc);
            // Guest NZCV (bits 3..0) maps to PSTATE bits 31..28.
            dyn_shim_set_pstate(self.shim, (state.nzcv & 0xF) << 28);
        }
    }

    /// Copies the JIT register file back into `state`.
    fn save(&mut self, state: &mut GuestState) {
        unsafe {
            dyn_shim_get_gprs(self.shim, state.x.as_mut_ptr());
            state.sp = dyn_shim_get_sp(self.shim);
            state.pc = dyn_shim_get_pc(self.shim);
            state.nzcv = (dyn_shim_get_pstate(self.shim) >> 28) & 0xF;
        }
    }

    /// Runs guest code until an SVC, an exception, or a fallback request.
    ///
    /// `state` is synchronised into the JIT before running and updated from
    /// the JIT afterwards. FP/SIMD registers, FPCR/FPSR and TPIDR registers
    /// live inside the JIT instance across calls.
    pub fn run(&mut self, state: &mut GuestState) -> Halt {
        self.load(state);
        let flags = unsafe { dyn_shim_run(self.shim) };
        self.save(state);

        if flags & HALT_SVC != 0 {
            let imm = unsafe { dyn_shim_last_svc(self.shim) };
            return Halt::Svc { imm };
        }
        if flags & HALT_EXCEPTION != 0 {
            let pc = unsafe { dyn_shim_last_exception_pc(self.shim) };
            let kind = unsafe { dyn_shim_last_exception_kind(self.shim) };
            return Halt::Exception { pc, kind };
        }
        if flags & HALT_FALLBACK != 0 {
            let pc = unsafe { dyn_shim_last_fallback_pc(self.shim) };
            return Halt::Fallback { pc };
        }
        if flags & HALT_MEMORY_FAULT != 0 {
            let pc = unsafe { dyn_shim_last_fault_pc(self.shim) };
            let addr = unsafe { dyn_shim_last_fault_addr(self.shim) };
            return Halt::MemoryFault { pc, addr };
        }
        if flags & HALT_STOP != 0 {
            return Halt::Stop;
        }
        Halt::Other(flags)
    }

    /// Reads the 32 128-bit FP/SIMD registers (pairs of u64 each).
    pub fn vectors(&self) -> [u64; 64] {
        let mut out = [0u64; 64];
        unsafe { dyn_shim_get_vectors(self.shim, out.as_mut_ptr()) };
        out
    }

    /// Writes the 32 128-bit FP/SIMD registers.
    pub fn set_vectors(&mut self, vectors: &[u64; 64]) {
        unsafe { dyn_shim_set_vectors(self.shim, vectors.as_ptr()) };
    }

    pub fn fpcr(&self) -> u32 {
        unsafe { dyn_shim_get_fpcr(self.shim) }
    }

    pub fn set_fpcr(&mut self, value: u32) {
        unsafe { dyn_shim_set_fpcr(self.shim, value) };
    }

    pub fn fpsr(&self) -> u32 {
        unsafe { dyn_shim_get_fpsr(self.shim) }
    }

    pub fn set_fpsr(&mut self, value: u32) {
        unsafe { dyn_shim_set_fpsr(self.shim, value) };
    }

    pub fn tpidr_el0(&self) -> u64 {
        unsafe { dyn_shim_get_tpidr_el0(self.shim) }
    }

    pub fn set_tpidr_el0(&mut self, value: u64) {
        unsafe { dyn_shim_set_tpidr_el0(self.shim, value) };
    }

    pub fn tpidrro_el0(&self) -> u64 {
        unsafe { dyn_shim_get_tpidrro_el0(self.shim) }
    }

    pub fn set_tpidrro_el0(&mut self, value: u64) {
        unsafe { dyn_shim_set_tpidrro_el0(self.shim, value) };
    }

    /// Installs (or clears, with `validate = None`) the guest memory validator
    /// consulted before every JIT memory access. The JIT denies all accesses
    /// while no validator is set.
    ///
    /// # Safety
    /// `context` must remain valid (and the validator must be safe to call)
    /// for the duration of every `run` call made with it installed.
    pub unsafe fn set_memory_validator(
        &mut self,
        context: *mut c_void,
        validate: Option<MemoryValidator>,
    ) {
        unsafe { dyn_shim_set_memory_validator(self.shim, context, validate) };
    }

    /// Installs a memory validator whose successful checks acquire a lease
    /// that is released by `release(context)` after the guest memory access
    /// finishes. The runtime's shared page table uses this to synchronize
    /// mapping changes with in-flight JIT memory callbacks.
    ///
    /// # Safety
    /// Same contract as [`Self::set_memory_validator`]; `release` must be
    /// safe to call with `context` after every successful validation.
    pub unsafe fn set_memory_validator_with_release(
        &mut self,
        context: *mut c_void,
        validate: Option<MemoryValidator>,
        release: Option<MemoryValidatorRelease>,
    ) {
        unsafe {
            dyn_shim_set_memory_validator_ex(self.shim, context, validate, release);
        }
    }

    /// Removes the memory validator; subsequent guest memory accesses fault.
    pub fn clear_memory_validator(&mut self) {
        unsafe { dyn_shim_set_memory_validator_ex(self.shim, std::ptr::null_mut(), None, None) };
    }

    /// Discards all translated code.
    pub fn clear_cache(&mut self) {
        unsafe { dyn_shim_clear_cache(self.shim) };
    }

    /// Clears a previously requested asynchronous halt before reusing the
    /// executor for a new image after `execve`.
    pub fn clear_halt(&mut self) {
        unsafe { dyn_shim_clear_halt(self.shim) };
    }

    /// Discards translated code covering `[start, start + length)`.
    pub fn invalidate_cache_range(&mut self, start: u64, length: u64) {
        unsafe { dyn_shim_invalidate_cache_range(self.shim, start, length) };
    }
}

impl Drop for Executor {
    fn drop(&mut self) {
        unsafe { dyn_shim_destroy(self.shim) };
    }
}
