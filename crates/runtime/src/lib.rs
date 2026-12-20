//! Sandbox runtime: maps a Mach-O image, sets up the guest process startup
//! environment (commpage, main stack, `KernelArgs`), runs guest code on the
//! Dynarmic JIT, and dispatches `svc` exits to the kernel layer.

use std::fmt;

use macsandbox_arch::{ExecError, Executor, GuestState, Halt};
use macsandbox_kernel::{Kernel, KernelError, SyscallOutcome};
use macsandbox_loader::{LoaderError, MachO};

pub mod commpage;
pub mod startup;

pub use commpage::*;
pub use startup::*;

/// Guest arm64 page size (16 KiB), used to validate main-stack geometry.
const GUEST_PAGE: u64 = 0x4000;

/// One running user-mode macOS sandbox.
pub struct Sandbox {
    pub kernel: Kernel,
    executor: Executor,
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
        kernel.map_image(macho)?;
        let executor = Executor::new()?;
        let mut sandbox = Self {
            kernel,
            executor,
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

    /// Runs from `entry` until the guest exits.
    ///
    /// This is the M1 entry point: all general registers and SP start at zero.
    pub fn run(&mut self, entry: u64) -> Result<i32, RunError> {
        let state = GuestState {
            pc: entry,
            ..Default::default()
        };
        self.run_state(state)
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
        let info = self.prepare_start(spec)?;
        let mut state = GuestState {
            pc: entry,
            sp: info.sp,
            ..Default::default()
        };
        state.x[0] = info.sp;
        self.run_state(state)
    }

    fn run_state(&mut self, mut state: GuestState) -> Result<i32, RunError> {
        loop {
            match self.executor.run(&mut state) {
                Halt::Svc { .. } => match self.kernel.handle_syscall(&mut state) {
                    SyscallOutcome::Continue => {}
                    SyscallOutcome::Exit(code) => return Ok(code),
                },
                Halt::Exception { pc, kind } => {
                    return Err(RunError::GuestException { pc, kind });
                }
                Halt::Fallback { pc } => return Err(RunError::UnsupportedInstruction { pc }),
                Halt::Other(flags) => {
                    return Err(RunError::Executor(format!(
                        "unexpected Dynarmic halt flags {flags:#x}"
                    )));
                }
            }
        }
    }
}

/// Errors that end a sandbox run.
#[derive(Debug)]
pub enum RunError {
    Loader(LoaderError),
    Kernel(KernelError),
    Exec(ExecError),
    Startup(StartupError),
    GuestException { pc: u64, kind: i32 },
    UnsupportedInstruction { pc: u64 },
    Executor(String),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunError::Loader(e) => write!(f, "failed to load Mach-O image: {e}"),
            RunError::Kernel(e) => write!(f, "kernel setup failed: {e}"),
            RunError::Exec(e) => write!(f, "{e}"),
            RunError::Startup(e) => write!(f, "failed to prepare guest startup: {e}"),
            RunError::GuestException { pc, kind } => {
                write!(f, "guest raised JIT exception kind {kind} at {pc:#x}")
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
