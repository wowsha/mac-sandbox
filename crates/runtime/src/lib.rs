//! Sandbox runtime: maps a Mach-O image, sets up the guest process startup
//! environment (commpage, main stack, `KernelArgs`), runs guest code on the
//! Dynarmic JIT, and dispatches `svc` exits to the kernel layer.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use macsandbox_arch::{ExecError, Executor, GuestState, SharedMonitor};
use macsandbox_kernel::{ExecRequest, Kernel, KernelError};
use macsandbox_loader::{LoaderError, MachO};

pub mod codesign;
pub mod cfprefs;
pub mod commpage;
mod counter;
pub mod display_sidecar;
pub mod exec;
pub mod lse_atomics;
pub mod mach_broker;
pub mod opendirectory;
mod pac;
pub mod process_host;
pub mod security_server;
pub mod shared_cache;
pub mod startup;
mod threads;

#[cfg(test)]
mod tests_pid1;
#[cfg(test)]
#[cfg(test)]
mod tests_cfprefs;

#[cfg(test)]
mod tests_servestack;
#[cfg(test)]
mod tests_securitystack;

#[cfg(test)]
mod tests_toolmatrix;

#[cfg(test)]
mod tests_foundationfix;

#[cfg(test)]
mod tests_daemonfix;
#[cfg(test)]
mod tests_codesign;

pub use codesign::*;
pub use commpage::*;
pub use display_sidecar::{
    DEFAULT_DISPLAY_MODE, DisplaySidecar, FrameOutput, PresentResult, RefreshOutcome, SidecarError,
    SurfaceSource, SurfaceTable,
};
pub use exec::*;
pub use mach_broker::*;
pub use process_host::*;
pub use shared_cache::*;
pub use startup::*;

/// Outcome of running the guest until it exits or requests an in-place
/// `execve` image replacement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOutcome {
    Exited(i32),
    Exec(Box<ExecRequest>),
}

/// Guest arm64 page size (16 KiB), used to validate main-stack geometry.
const GUEST_PAGE: u64 = 0x4000;

/// One running user-mode macOS sandbox.
pub struct Sandbox {
    pub kernel: Kernel,
    executor: Executor,
    /// Shared Dynarmic exclusive monitor used by the main executor and all
    /// guest worker executors.
    monitor: Arc<SharedMonitor>,
    /// Print syscalls to stderr (and enable kernel tracing).
    pub trace: bool,
    /// How the commpage was placed in guest memory (or that it is absent).
    commpage: CommPageMapping,
}

impl Sandbox {
    /// Creates a sandbox, maps the image's segments into guest memory, and
    /// installs the guest commpage.
    ///
    /// Commpage installation is best-effort: if the host refuses every
    /// commpage placement, a warning is printed and the sandbox still runs
    /// without one. On success the placement is available through
    /// [`Sandbox::commpage_mapping`].
    pub fn from_macho(macho: &MachO) -> Result<Self, RunError> {
        let mut kernel = Kernel::new();
        if let Err(e) = kernel.map_image(macho) {
            return Err(if kernel.memory.host_collision() {
                RunError::HostAddressCollision
            } else {
                RunError::Kernel(e)
            });
        }
        let monitor = Arc::new(SharedMonitor::new(threads::MAX_GUEST_THREADS)?);
        let mut executor =
            Executor::new_shared(Arc::clone(&monitor), 0, threads::MAIN_CODE_CACHE_SIZE)?;
        // Re-base the JIT's 24 MHz counter on the kernel's elapsed raw ticks so
        // CNTPCT_EL0/CNTVCT_EL0 + TIME_BASE_OFFSET track mach_absolute_time.
        executor.set_timebase_ticks(kernel.elapsed_timebase_ticks());
        let mut sandbox = Self {
            kernel,
            executor,
            monitor,
            trace: false,
            commpage: CommPageMapping::Unavailable,
        };
        let mapping = sandbox.install_commpage();
        if !mapping.is_mapped() {
            let addr = COMMPAGE_DATA_ADDR;
            eprintln!(
                "[runtime] warning: guest commpage could not be mapped at {addr:#x}; \
                 continuing without it"
            );
        }
        Ok(sandbox)
    }

    /// Creates a blank sandbox without mapping an executable image (used by
    /// fork child workers, which restore the parent's address-space snapshot
    /// instead of loading a fresh image).
    pub fn new_blank() -> Result<Self, RunError> {
        let kernel = Kernel::new();
        let monitor = Arc::new(SharedMonitor::new(threads::MAX_GUEST_THREADS)?);
        let mut executor =
            Executor::new_shared(Arc::clone(&monitor), 0, threads::MAIN_CODE_CACHE_SIZE)?;
        executor.set_timebase_ticks(kernel.elapsed_timebase_ticks());
        Ok(Self {
            kernel,
            executor,
            monitor,
            trace: false,
            commpage: CommPageMapping::Unavailable,
        })
    }

    /// Runs a forked child from a saved post-`fork` CPU state (x0 = 0) with
    /// the calling thread's TSD base restored in `TPIDRRO_EL0`.
    pub fn run_fork_state_outcome(
        &mut self,
        state: GuestState,
        cthread_self: u64,
    ) -> Result<RunOutcome, RunError> {
        self.executor.set_tpidrro_el0(cthread_self);
        self.run_state_outcome(state)
    }

    /// Maps the guest commpage (signature, capabilities, timebase mode, dyld
    /// flags, PFZ text stubs) into `kernel.memory` if it is not present yet.
    ///
    /// Returns how it was placed; [`CommPageMapping::Unavailable`] means the
    /// host rejected both the exact 4 KiB mappings and the 64 KiB-aligned
    /// window fallback. This never panics and is idempotent after success.
    pub fn install_commpage(&mut self) -> CommPageMapping {
        if self.commpage.is_mapped() {
            return self.commpage;
        }
        let mapping = commpage::map_commpage(&mut self.kernel.memory);
        self.commpage = mapping;
        mapping
    }

    /// How the commpage was placed in guest memory.
    pub fn commpage_mapping(&self) -> CommPageMapping {
        self.commpage
    }

    /// True if a fixed guest mapping failed because the host already had
    /// memory at that address range (for example a Windows host thread stack
    /// placed there by ASLR). The CLI retries the whole run in a fresh host
    /// address-space layout; a guest mapping request that merely probed an
    /// unavailable address keeps its normal guest-visible error instead.
    fn map_collision<T>(&self, result: Result<T, RunError>) -> Result<T, RunError> {
        match result {
            Err(_) if self.kernel.memory.host_collision() => Err(RunError::HostAddressCollision),
            other => other,
        }
    }

    /// Runs from `entry` until the guest exits.
    ///
    /// This is the M1 entry point: all general registers and SP start at zero.
    pub fn run(&mut self, entry: u64) -> Result<i32, RunError> {
        let state = GuestState {
            pc: entry,
            ..Default::default()
        };
        let result = self.run_state(state);
        self.map_collision(result)
    }

    /// Maps the main stack described by `spec` and lays out the initial
    /// `KernelArgs` stack frame on it, without running the guest.
    ///
    /// The usable stack `[stack_top - stack_size, stack_top)` is mapped
    /// read-write at a fixed guest address; the guard region below it is left
    /// unmapped so a guard-page touch faults (`is_mapped` is false there).
    /// On success `kernel.usrstack` is updated to the stack top so
    /// `sysctl kern.usrstack64` agrees with the mapped stack.
    ///
    /// Fails with [`StartupError::InvalidStackLayout`] if the geometry is not
    /// page-aligned or would underflow, [`StartupError::Memory`] if the host
    /// cannot map the stack at that address, and the
    /// [`build_initial_stack`] errors (`TooManyArgs`, `InteriorNul`,
    /// `ApplePathMismatch`, `OutOfBounds`) if the frame cannot be laid out; in
    /// that last case the freshly mapped stack is unmapped again.
    pub fn prepare_start(&mut self, spec: &LaunchSpec) -> Result<StartupInfo, StartupError> {
        let stack_top = spec.stack_top & !0xF;
        if spec.stack_size == 0 || !spec.stack_size.is_multiple_of(GUEST_PAGE) {
            let size = spec.stack_size;
            let page = GUEST_PAGE;
            return Err(StartupError::InvalidStackLayout(format!(
                "stack_size {size:#x} must be a non-zero multiple of the {page:#x}-byte guest page"
            )));
        }
        if !spec.guard_size.is_multiple_of(GUEST_PAGE) {
            let size = spec.guard_size;
            let page = GUEST_PAGE;
            return Err(StartupError::InvalidStackLayout(format!(
                "guard_size {size:#x} must be a multiple of the {page:#x}-byte guest page"
            )));
        }
        let Some(usable_base) = stack_top.checked_sub(spec.stack_size) else {
            let size = spec.stack_size;
            let top = spec.stack_top;
            return Err(StartupError::InvalidStackLayout(format!(
                "stack_size {size:#x} exceeds stack_top {top:#x}"
            )));
        };
        if usable_base.checked_sub(spec.guard_size).is_none() {
            let size = spec.guard_size;
            let base = usable_base;
            return Err(StartupError::InvalidStackLayout(format!(
                "guard_size {size:#x} underflows below the stack base {base:#x}"
            )));
        }
        if usable_base % GUEST_PAGE != 0 {
            let base = usable_base;
            let top = spec.stack_top;
            return Err(StartupError::InvalidStackLayout(format!(
                "stack base {base:#x} (stack_top {top:#x}) is not {GUEST_PAGE:#x}-byte page aligned"
            )));
        }

        let stack_size = usize::try_from(spec.stack_size).map_err(|_| {
            let size = spec.stack_size;
            StartupError::InvalidStackLayout(format!(
                "stack_size {size:#x} does not fit in host memory"
            ))
        })?;
        self.kernel
            .memory
            .map_fixed(usable_base, stack_size, &[], true)
            .map_err(StartupError::Memory)?;

        let startup = spec.startup_spec();
        match build_initial_stack(&mut self.kernel.memory, &startup) {
            Ok(info) => {
                self.kernel.usrstack = stack_top;
                Ok(info)
            }
            Err(err) => {
                let _ = self.kernel.memory.unmap(usable_base, stack_size);
                Err(err)
            }
        }
    }

    /// Maps the main stack and builds the initial `KernelArgs` stack frame for
    /// `spec`, then runs guest code from `entry` until the guest exits.
    ///
    /// Initial state matches `__dyld_start`: `SP = x0 = info.sp` (the
    /// `KernelArgs` pointer, pointing at the main executable's
    /// `mach_header*`), `x29 = x30 = 0`, `PC = entry`. All other registers
    /// start at zero.
    pub fn start(&mut self, entry: u64, spec: &LaunchSpec) -> Result<i32, RunError> {
        let info = match self.prepare_start(spec) {
            Ok(info) => info,
            Err(e) => return self.map_collision(Err(RunError::Startup(e))),
        };
        let mut state = GuestState {
            pc: entry,
            sp: info.sp,
            ..Default::default()
        };
        state.x[0] = info.sp;
        let result = self.run_state(state);
        self.map_collision(result)
    }

    /// Starts the cached dyld entry stub with the startup registers a real
    /// `restartWithDyldInCache` call would leave: `x0 = sp` (set by the stub
    /// itself), `x1 = prevDyldMH` (the on-disk dyld header; we pass the cached
    /// dyld header so the transition's unmap loop has a valid Mach-O to walk),
    /// `x2 = sharedCacheHeader`, `x3 = launchTimestamp = 0` so dyld fills it
    /// from `mach_continuous_time()`.
    pub fn start_dyld_in_cache(
        &mut self,
        entry: u64,
        spec: &LaunchSpec,
        prev_dyld_mh: u64,
        shared_cache_base: u64,
    ) -> Result<i32, RunError> {
        let result = self.start_dyld_in_cache_outcome(entry, spec, prev_dyld_mh, shared_cache_base);
        self.map_collision(match result {
            Ok(RunOutcome::Exited(code)) => Ok(code),
            Ok(RunOutcome::Exec(_)) => {
                Err(RunError::Executor("guest requested execve; use the outcome API".into()))
            }
            Err(e) => Err(e),
        })
    }

    /// Like [`Self::start_dyld_in_cache`] but returns [`RunOutcome::Exec`] when
    /// the guest replaced its image with `execve` or `posix_spawn(SETEXEC)`.
    /// The caller resets the sandbox memory with [`Self::reset_for_exec`],
    /// maps the new image, and calls this again.
    pub fn start_dyld_in_cache_outcome(
        &mut self,
        entry: u64,
        spec: &LaunchSpec,
        prev_dyld_mh: u64,
        shared_cache_base: u64,
    ) -> Result<RunOutcome, RunError> {
        let info = match self.prepare_start(spec) {
            Ok(info) => info,
            Err(e) => return Err(RunError::Startup(e)),
        };
        let mut state = GuestState {
            pc: entry,
            sp: info.sp,
            ..Default::default()
        };
        state.x[0] = info.sp;
        state.x[1] = prev_dyld_mh;
        state.x[2] = shared_cache_base;
        state.x[3] = 0;
        self.run_state_outcome(state)
    }

    /// Drops all non-sealed guest mappings for an in-place `execve` (image,
    /// stack, heap and commpage), keeps sealed shared-cache mappings, and
    /// re-installs the commpage. Shared copy-on-write cache views are reloaded
    /// from their section's pristine contents so the new image starts with a
    /// clean cache without copying or remapping multi-gigabyte cache bytes.
    /// The supervisor/kernel state (process record, VFS, credentials,
    /// descriptors, host hook) stays intact; the caller maps the new image.
    pub fn reset_for_exec(&mut self) {
        self.executor.clear_memory_validator();
        self.executor.clear_halt_request();
        self.executor.clear_exclusive_state();
        if let Err(err) = self.kernel.memory.refresh_shared_sealed_views() {
            eprintln!("[runtime] warning: could not refresh shared cache view: {err}");
            self.kernel.memory = macsandbox_kernel::GuestMemory::new();
        } else {
            self.kernel.memory.reset_preserving_sealed();
        }
        self.commpage = CommPageMapping::Unavailable;
        self.executor.clear_cache();
        let mapping = self.install_commpage();
        if !mapping.is_mapped() {
            eprintln!(
                "[runtime] warning: guest commpage could not be mapped after exec at {:#x}",
                COMMPAGE_DATA_ADDR
            );
        }
    }

    /// Drops every guest mapping (including the sealed shared cache) for an
    /// in-place `execve`. Used by callers whose cache backing cannot be
    /// refreshed in place; the caller remaps the shared cache afterwards.
    pub(crate) fn reset_for_exec_discarding_cache(&mut self) {
        self.executor.clear_halt_request();
        self.executor.clear_memory_validator();
        self.executor.clear_exclusive_state();
        self.kernel.memory = macsandbox_kernel::GuestMemory::new();
        self.commpage = CommPageMapping::Unavailable;
        self.executor.clear_cache();
        let mapping = self.install_commpage();
        if !mapping.is_mapped() {
            eprintln!(
                "[runtime] warning: guest commpage could not be mapped after exec at {:#x}",
                COMMPAGE_DATA_ADDR
            );
        }
    }


    fn run_state(&mut self, state: GuestState) -> Result<i32, RunError> {
        let result = self.run_state_outcome(state);
        self.map_collision(match result {
            Ok(RunOutcome::Exited(code)) => Ok(code),
            Ok(RunOutcome::Exec(_)) => {
                Err(RunError::Executor("guest requested execve; use the outcome API".into()))
            }
            Err(e) => Err(e),
        })
    }

    fn run_state_outcome(&mut self, state: GuestState) -> Result<RunOutcome, RunError> {
        let runtime = threads::RuntimeShared::new(&mut self.kernel, Arc::clone(&self.monitor));
        let main_stop = Arc::new(AtomicBool::new(false));
        runtime
            .run_main(1, state, &mut self.executor, main_stop)
            .map_err(RunError::from)
    }
}

/// Errors that end a sandbox run.
#[derive(Debug)]
pub enum RunError {
    Loader(LoaderError),
    Kernel(KernelError),
    Exec(ExecError),
    Startup(StartupError),
    /// A fixed guest mapping could not be created because the host already
    /// has memory mapped at that address. Retrying in a fresh process gives
    /// the host a new ASLR layout.
    HostAddressCollision,
    GuestException {
        pc: u64,
        kind: i32,
    },
    GuestMemoryFault {
        pc: u64,
        addr: u64,
    },
    UnsupportedInstruction {
        pc: u64,
    },
    Executor(String),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunError::Loader(e) => write!(f, "failed to load Mach-O image: {e}"),
            RunError::Kernel(e) => write!(f, "kernel setup failed: {e}"),
            RunError::Exec(e) => write!(f, "{e}"),
            RunError::Startup(e) => write!(f, "failed to prepare guest startup: {e}"),
            RunError::HostAddressCollision => write!(
                f,
                "host address space collides with a required guest mapping"
            ),
            RunError::GuestException { pc, kind } => {
                write!(f, "guest raised JIT exception kind {kind} at {pc:#x}")
            }
            RunError::GuestMemoryFault { pc, addr } => {
                write!(f, "guest memory fault at address {addr:#x} (pc {pc:#x})")
            }
            RunError::UnsupportedInstruction { pc } => {
                write!(
                    f,
                    "guest executed an instruction needing interpreter fallback at {pc:#x}"
                )
            }
            RunError::Executor(msg) => write!(f, "executor error: {msg}"),
        }
    }
}

impl std::error::Error for RunError {}

impl From<LoaderError> for RunError {
    fn from(e: LoaderError) -> Self {
        RunError::Loader(e)
    }
}

impl From<KernelError> for RunError {
    fn from(e: KernelError) -> Self {
        RunError::Kernel(e)
    }
}

impl From<ExecError> for RunError {
    fn from(e: ExecError) -> Self {
        RunError::Exec(e)
    }
}

impl From<StartupError> for RunError {
    fn from(e: StartupError) -> Self {
        RunError::Startup(e)
    }
}
