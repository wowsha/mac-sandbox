//! Sandbox runtime: maps a Mach-O image, compiles guest blocks with the JIT,
//! and dispatches `svc` exits to the kernel layer.

use std::collections::HashMap;
use std::fmt;

use macsandbox_arch::GuestState;
use macsandbox_arch::jit::{CompileError, CompiledBlock, compile_block};
use macsandbox_kernel::{Kernel, KernelError, SyscallOutcome};
use macsandbox_loader::{LoaderError, MachO};

/// One running user-mode macOS sandbox.
pub struct Sandbox {
    pub kernel: Kernel,
    blocks: HashMap<u64, CompiledBlock>,
    /// Print compiled blocks, branches and syscalls to stderr.
    pub trace: bool,
    /// Optional limit on executed blocks (useful for runaway-guest tests).
    pub max_blocks: Option<u64>,
}

impl Sandbox {
    /// Creates a sandbox and maps the image's segments into guest memory.
    pub fn from_macho(macho: &MachO) -> Result<Self, RunError> {
        let mut kernel = Kernel::new();
        kernel.map_image(macho)?;
        Ok(Self {
            kernel,
            blocks: HashMap::new(),
            trace: false,
            max_blocks: None,
        })
    }

    /// Runs from `entry` until the guest exits.
    pub fn run(&mut self, entry: u64) -> Result<i32, RunError> {
        let mut state = GuestState {
            pc: entry,
            ..Default::default()
        };
        let mut executed: u64 = 0;

        loop {
            if let Some(limit) = self.max_blocks
                && executed >= limit
            {
                return Err(RunError::BlockLimit(limit));
            }
            executed += 1;

            let pc = state.pc;
            if !self.blocks.contains_key(&pc) {
                let block = {
                    let memory = &self.kernel.memory;
                    compile_block(pc, |addr| memory.read_u32(addr))?
                };
                if self.trace {
                    eprintln!(
                        "[jit] compiled block at {pc:#x} ({} instructions)",
                        block.instruction_count
                    );
                }
                self.blocks.insert(pc, block);
            }

            let ret = self
                .blocks
                .get(&pc)
                .expect("block was inserted above")
                .call(&mut state);

            match ret {
                0 => {
                    if self.trace {
                        eprintln!("[jit] branch -> {:#x}", state.pc);
                    }
                }
                1 => match self.kernel.handle_syscall(&mut state) {
                    SyscallOutcome::Continue => {}
                    SyscallOutcome::Exit(code) => return Ok(code),
                },
                other => return Err(RunError::BadBlockReturn(other)),
            }
        }
    }

    /// Number of blocks compiled so far.
    pub fn compiled_blocks(&self) -> usize {
        self.blocks.len()
    }
}

/// Errors that end a sandbox run.
#[derive(Debug)]
pub enum RunError {
    Loader(LoaderError),
    Kernel(KernelError),
    Compile(CompileError),
    BadBlockReturn(u64),
    BlockLimit(u64),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunError::Loader(e) => write!(f, "failed to load Mach-O image: {e}"),
            RunError::Kernel(e) => write!(f, "kernel setup failed: {e}"),
            RunError::Compile(e) => write!(f, "JIT compilation failed: {e}"),
            RunError::BadBlockReturn(v) => write!(f, "JIT block returned unexpected status {v}"),
            RunError::BlockLimit(n) => write!(f, "guest exceeded the block limit of {n}"),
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

impl From<CompileError> for RunError {
    fn from(e: CompileError) -> Self {
        RunError::Compile(e)
    }
}
