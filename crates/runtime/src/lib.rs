//! Sandbox runtime: maps a Mach-O image, sets up the guest process startup
//! environment (commpage, main stack, `KernelArgs`), runs guest code on the
//! Dynarmic JIT, and dispatches `svc` exits to the kernel layer.

use std::fmt;

use macsandbox_arch::{ExecError, Executor, GuestState, Halt};
use macsandbox_kernel::{ExecRequest, Kernel, KernelError, SyscallOutcome};
use macsandbox_loader::{LoaderError, MachO};

pub mod commpage;
mod counter;
pub mod exec;
mod lse_atomics;
mod pac;
pub mod process_host;
pub mod shared_cache;
pub mod startup;

#[cfg(test)]
mod tests_pid1;

pub use commpage::*;
pub use exec::*;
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
        let mut executor = Executor::new()?;
        // Re-base the JIT's 24 MHz counter on the kernel's elapsed raw ticks so
        // CNTPCT_EL0/CNTVCT_EL0 + TIME_BASE_OFFSET track mach_absolute_time.
        executor.set_timebase_ticks(kernel.elapsed_timebase_ticks());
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

    /// Drops all guest mappings for an in-place `execve` (image, stack, heap
    /// and the mutable shared-cache image), creates a fresh guest address
    /// space, and re-installs the commpage. The supervisor/kernel state
    /// (process record, VFS, credentials, descriptors, host hook) stays
    /// intact; the caller remaps the shared cache and new image.
    pub fn reset_for_exec(&mut self) {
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

    fn run_state_outcome(&mut self, mut state: GuestState) -> Result<RunOutcome, RunError> {
        let mut last_generation = self.kernel.memory.generation();
        loop {
            self.kernel.poll_process_host();
            if let Some(exit) = self.kernel.current_exit_status() {
                return Ok(RunOutcome::Exited(exit.shell_code()));
            }
            // Guest mprotect/mmap/munmap syscalls can change execute
            // permissions; drop translated blocks so stale NoExecute blocks
            // from a previous permission state are not reused.
            let generation = self.kernel.memory.generation();
            if generation != last_generation {
                self.executor.clear_cache();
                last_generation = generation;
            }
            // The JIT may only touch pages present in the guest page table with
            // the required R/W/X permission. The pointer stays valid for the
            // duration of this run call; kernel syscalls mutate memory only
            // between runs.
            let memory_ptr = &self.kernel.memory as *const _ as *mut std::ffi::c_void;
            // SAFETY: `kernel.memory` is live for the duration of this run
            // call and is not mutated while the JIT executes.
            unsafe {
                self.executor.set_memory_validator(
                    memory_ptr,
                    Some(macsandbox_kernel::validate_guest_memory),
                );
            }
            let halt = self.executor.run(&mut state);
            self.executor.clear_memory_validator();
            match halt {
                Halt::Svc { .. } => {
                    let outcome = self.kernel.handle_syscall(&mut state);
                    if self.kernel.memory.host_collision() {
                        return Err(RunError::HostAddressCollision);
                    }
                    // Probe/cthread traps can update the thread's TSD base; the
                    // JIT owns TPIDRRO_EL0, so reflect the change there.
                    let tsd_base = self.kernel.thread.cthread_self;
                    if self.executor.tpidrro_el0() != tsd_base {
                        self.executor.set_tpidrro_el0(tsd_base);
                    }
                    self.kernel.poll_process_host();
                    if let Some(exit) = self.kernel.current_exit_status() {
                        return Ok(RunOutcome::Exited(exit.shell_code()));
                    }
                    if let Some(request) = self.kernel.take_pending_exec() {
                        return Ok(RunOutcome::Exec(Box::new(request)));
                    }
                    match outcome {
                        SyscallOutcome::Continue => {}
                        SyscallOutcome::Exit(code) => return Ok(RunOutcome::Exited(code)),
                        // Blocking waits are disabled (set_blocking_waits(false))
                        // in this single-threaded runtime; a scheduler that
                        // enables them must park the thread and call
                        // Kernel::resume_blocked_thread.
                        SyscallOutcome::Blocked(_) => {}
                    }
                }
                Halt::Exception { pc, kind } => {
                    eprintln!(
                        "[runtime] guest exception kind={kind} pc={pc:#x} state.pc={:#x} sp={:#x} x0={:#x} x1={:#x} x2={:#x} x8={:#x} x16={:#x} x19={:#x} x20={:#x} x21={:#x} x29={:#x} x30={:#x}",
                        state.pc,
                        state.sp,
                        state.x[0],
                        state.x[1],
                        state.x[2],
                        state.x[8],
                        state.x[16],
                        state.x[19],
                        state.x[20],
                        state.x[21],
                        state.x[29],
                        state.x[30],
                    );
                    let mut fp = state.x[29];
                    let mut frames = Vec::new();
                    for _ in 0..12 {
                        if fp == 0 {
                            break;
                        }
                        let Some(saved_fp) = self.kernel.memory.read_u64(fp) else {
                            break;
                        };
                        let Some(lr) = self.kernel.memory.read_u64(fp + 8) else {
                            break;
                        };
                        frames.push(format!("{lr:#x}"));
                        if saved_fp <= fp || saved_fp - fp > 0x10000 {
                            break;
                        }
                        fp = saved_fp;
                    }
                    if !frames.is_empty() {
                        eprintln!("[runtime] guest frames: {}", frames.join(" <- "));
                    }
                    return Err(RunError::GuestException { pc, kind });
                }
                Halt::MemoryFault { pc, addr } => {
                    eprintln!(
                        "[runtime] guest memory fault addr={addr:#x} state.pc={:#x} hint_pc={pc:#x} sp={:#x} x0={:#x} x1={:#x} x8={:#x} x16={:#x} x19={:#x} x20={:#x} x21={:#x} x22={:#x} x23={:#x} x24={:#x} x25={:#x} x26={:#x} x27={:#x} x28={:#x} x29={:#x} x30={:#x}",
                        state.pc,
                        state.sp,
                        state.x[0],
                        state.x[1],
                        state.x[8],
                        state.x[16],
                        state.x[19],
                        state.x[20],
                        state.x[21],
                        state.x[22],
                        state.x[23],
                        state.x[24],
                        state.x[25],
                        state.x[26],
                        state.x[27],
                        state.x[28],
                        state.x[29],
                        state.x[30],
                    );
                    let mut fp = state.x[29];
                    let mut frames = Vec::new();
                    for _ in 0..12 {
                        if fp == 0 {
                            break;
                        }
                        let Some(saved_fp) = self.kernel.memory.read_u64(fp) else {
                            break;
                        };
                        let Some(lr) = self.kernel.memory.read_u64(fp + 8) else {
                            break;
                        };
                        frames.push(format!("{lr:#x}"));
                        if saved_fp <= fp || saved_fp - fp > 0x10000 {
                            break;
                        }
                        fp = saved_fp;
                    }
                    if !frames.is_empty() {
                        eprintln!("[runtime] guest frames: {}", frames.join(" <- "));
                    }
                    if std::env::var_os("MACSANDBOX_DEBUG_CACHE").is_some() {
                        for &a in &[0x1ed921658u64, 0x1ed921678, 0x1e21308b0, 0x1e21308b8] {
                            eprintln!(
                                "[runtime-debug] mem[{a:#x}] = {:#x?}",
                                self.kernel.memory.read_u64(a)
                            );
                        }
                        eprintln!(
                            "[runtime-debug] fault region {:?}; x16 region {:?}; x23 region {:?}",
                            self.kernel.memory.region_containing(addr),
                            self.kernel.memory.region_containing(state.x[16] & !1),
                            self.kernel.memory.region_containing(state.x[23])
                        );
                        for &base in &[0x7480c00000u64, 0x7480c00880] {
                            let mut vals = Vec::new();
                            for off in (0..0x60).step_by(8) {
                                vals.push(format!(
                                    "{:016x}",
                                    self.kernel.memory.read_u64(base + off).unwrap_or(0)
                                ));
                            }
                            eprintln!("[runtime-debug] heap {base:#x}: {}", vals.join(" "));
                        }
                    }
                    return Err(RunError::GuestMemoryFault { pc, addr });
                }
                Halt::Fallback { pc } => {
                    let Some(word) = self.kernel.memory.read_code_u32(pc) else {
                        return Err(RunError::UnsupportedInstruction { pc });
                    };
                    if std::env::var_os("MACSANDBOX_DEBUG_PAC").is_some()
                        && (0x180409000..0x18040a000).contains(&pc)
                    {
                        eprintln!(
                            "[pac-debug] fallback pc={pc:#x} state.pc={:#x} word={word:#010x} x16={:#x} x17={:#x} x21={:#x} x23={:#x} x26={:#x}",
                            state.pc,
                            state.x[16],
                            state.x[17],
                            state.x[21],
                            state.x[23],
                            state.x[26],
                        );
                    }
                    if counter::emulate_cntvct_read(
                        &mut state,
                        word,
                        self.kernel.elapsed_timebase_ticks(),
                    ) {
                        continue;
                    }
                    match pac::emulate(&mut state, &mut self.kernel.memory, word) {
                        pac::EmulateOutcome::Emulated => continue,
                        pac::EmulateOutcome::MemoryFault(addr) => {
                            return Err(RunError::GuestMemoryFault { pc, addr });
                        }
                        pac::EmulateOutcome::Unsupported => {
                            eprintln!(
                                "[runtime] unsupported guest instruction {word:#010x} at {pc:#x}"
                            );
                            return Err(RunError::UnsupportedInstruction { pc });
                        }
                    }
                }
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
