//! Sandbox runtime: maps a Mach-O image, runs guest code on the Dynarmic JIT,
//! and dispatches `svc` exits to the kernel layer.

use std::fmt;

use macsandbox_arch::{ExecError, Executor, GuestState, Halt};
use macsandbox_kernel::{Kernel, KernelError, SyscallOutcome};
use macsandbox_loader::{LoaderError, MachO};

/// One running user-mode macOS sandbox.
pub struct Sandbox {
    pub kernel: Kernel,
    executor: Executor,
    /// Print syscalls to stderr (and enable kernel tracing).
    pub trace: bool,
}

impl Sandbox {
    /// Creates a sandbox and maps the image's segments into guest memory.
    pub fn from_macho(macho: &MachO) -> Result<Self, RunError> {
        let mut kernel = Kernel::new();
        kernel.map_image(macho)?;
        let executor = Executor::new()?;
        Ok(Self {
            kernel,
            executor,
            trace: false,
        })
    }

    /// Runs from `entry` until the guest exits.
    pub fn run(&mut self, entry: u64) -> Result<i32, RunError> {
        let mut state = GuestState {
            pc: entry,
            ..Default::default()
        };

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
