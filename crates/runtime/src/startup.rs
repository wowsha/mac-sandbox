//! Process startup: main-stack mapping, the initial `KernelArgs` stack frame,
//! and the `apple[]` key/value vector.
//!
//! The layout follows `docs/research/m2-abi-notes.md` §2.1–2.3. At
//! `__dyld_start` entry the guest stack (from high to low) is:
//!
//! ```text
//! stack_top      -> 16-byte zero pad
//!                    alignment gap (0..15 zero bytes)
//!                    string area: apple[0] ("executable_path=<path>") first,
//!                                 then argv[], envp[], and apple[1..]
//!                    NULL terminating apple[]
//!                    apple[applec-1] ... apple[0] pointers
//!                    NULL terminating envp[]
//!                    envp[envc-1] ... envp[0] pointers
//!                    NULL terminating argv[]
//!                    argv[argc-1] ... argv[0] pointers
//!                    argc (8-byte slot)
//! initial sp     ->  mach_header* of the main executable
//! ```
//!
//! Reading ascending from `sp`, that is exactly dyld's `KernelArgs`:
//! `mainExecutable` at `sp`, `argc` at `sp + 8`, `argv[0]` at `sp + 16`, then
//! `envp[0]` after the argv NULL and `apple[0]` after the envp NULL.
//! The optional alignment gap between the string area and the trailing NULL
//! makes `sp` 16-byte aligned for every combination of argument lengths and
//! counts. `dyld`'s `__dyld_start` passes `x0 = sp` and re-aligns `sp`
//! defensively; x29/x30 are zero.

use std::fmt;

use macsandbox_kernel::{GuestMemory, MemoryError};
use macsandbox_loader::MachO;

use crate::commpage::{self, COMMPAGE_TEXT_ADDR};

/// Combined limit for `argc + envc + applec` (`MAX_KERNEL_ARGS` in dyld's
/// `KernelArgs`, `dyld/DyldProcessConfig.h`).
pub const MAX_KERNEL_ARGS: usize = 128;

/// Top (exclusive) of the default main-thread stack. Matches the kernel
/// layer's `kern.usrstack64` default and sits in the high user region used by
/// arm64 macOS main stacks: above the image area at `0x1_0000_0000` (4 GiB)
/// and below the shared-cache region and the commpage at `0x0FFFFFC000`.
pub const DEFAULT_STACK_TOP: u64 = 0x0000_0001_6FE0_0000;

/// Usable size of the default main-thread stack: 8 MiB (Darwin's default
/// `RLIMIT_STACK` soft limit).
pub const DEFAULT_STACK_SIZE: u64 = 0x0080_0000;

/// Size of the unmapped guard region below the default stack: one 16 KiB
/// arm64 guest page.
pub const DEFAULT_GUARD_SIZE: u64 = 0x0000_4000;

/// Lowest usable address of the default stack (the stack mapping starts here).
pub const DEFAULT_STACK_BASE: u64 = DEFAULT_STACK_TOP - DEFAULT_STACK_SIZE;

/// Address of the default guard region, one 16 KiB page below
/// [`DEFAULT_STACK_BASE`]. This range is never mapped.
pub const DEFAULT_STACK_GUARD_ADDR: u64 = DEFAULT_STACK_BASE - DEFAULT_GUARD_SIZE;

/// Synthetic Mach port name of the main thread, matching the kernel layer's
/// `THREAD_SELF_PORT` (`0x0303`), used in `th_port=`.
pub const DEFAULT_TH_PORT: u32 = 0x0303;

/// `dyld_flags` bit 7 (`disablePageInLinking`), matching the kernel's
/// `kern.dyld_flags` and the commpage `DYLD_FLAGS` word.
pub const DEFAULT_DYLD_FLAGS: u64 = commpage::DYLD_FLAGS_DISABLE_PAGE_IN_LINKING;

/// Default deterministic entropy seed for tests and reproducible launches
/// (ASCII `"macsandb"`). Real launches may pass a host-random seed in
/// [`LaunchSpec::entropy_seed`].
pub const DEFAULT_ENTROPY_SEED: u64 = 0x6D61_6373_616E_6462;

/// Plausible synthetic `(fsid, objid)` for `executable_file=`. dyld prefers
/// `executable_path=` and only falls back to the file ids + `fsgetpath`.
pub const DEFAULT_EXECUTABLE_FILE: (u64, u64) = (0x1, 0x2);

/// Parameters for generating the `apple[]` vector (`exec_add_apple_strings`).
///
/// Entropy values are derived deterministically from `entropy_seed` with a
/// SplitMix64 stream in the same order XNU fills them: `stack_guard`,
/// `malloc_entropy[0..2]`, `ptr_munge`. The guard value has its second byte
/// cleared (and therefore an embedded NUL in the parsed 64-bit value), as XNU
/// does so the canary also protects C string operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppleParams {
    /// Main executable path; emitted as `executable_path=<path>` (apple[0]).
    pub executable_path: String,
    /// `main_stack=` tuple: `[user_stack, user_stack_size, alloc_base,
    /// alloc_size]`. The guard region is included in `alloc_size` but not in
    /// `user_stack_size` (libpthread adds it back).
    pub main_stack: [u64; 4],
    /// Main thread Mach port name for `th_port=`.
    pub th_port: u32,
    /// `dyld_flags=0x...`; should agree with commpage `DYLD_FLAGS`.
    pub dyld_flags: u64,
    /// Emit `ptrauth_disabled=1` (arm64 main binary on an arm64e kernel).
    pub ptrauth_disabled: bool,
    /// Emit `MallocNanoZone=1` to engage libmalloc's nano zone.
    pub malloc_nano_zone: bool,
    /// PFZ text page address for `pfz=0x...`; `None` omits the entry.
    pub pfz: Option<u64>,
    /// `(fsid, objid)` for `executable_file=`; `None` omits the entry.
    pub executable_file: Option<(u64, u64)>,
    /// `(fsid, objid)` for `dyld_file=`; `None` omits the entry.
    pub dyld_file: Option<(u64, u64)>,
    /// Code directory hash for `executable_cdhash=<hex>`.
    pub executable_cdhash: Option<[u8; 20]>,
    /// Boot-session hash for `executable_boothash=<hex>`.
    pub executable_boothash: Option<[u8; 20]>,
    /// Seed for deterministic entropy derivation.
    pub entropy_seed: u64,
}

impl Default for AppleParams {
    fn default() -> Self {
        Self {
            executable_path: "/guest".to_string(),
            main_stack: [
                DEFAULT_STACK_TOP,
                DEFAULT_STACK_SIZE,
                DEFAULT_STACK_GUARD_ADDR,
                DEFAULT_STACK_SIZE + DEFAULT_GUARD_SIZE,
            ],
            th_port: DEFAULT_TH_PORT,
            dyld_flags: DEFAULT_DYLD_FLAGS,
            ptrauth_disabled: false,
            malloc_nano_zone: false,
            pfz: Some(COMMPAGE_TEXT_ADDR),
            executable_file: Some(DEFAULT_EXECUTABLE_FILE),
            dyld_file: None,
            executable_cdhash: None,
            executable_boothash: None,
            entropy_seed: DEFAULT_ENTROPY_SEED,
        }
    }
}

impl AppleParams {
    /// Creates parameters for `executable_path` and a `main_stack` tuple,
    /// keeping the other defaults (commpage PFZ address, `dyld_flags=0x80`,
    /// `th_port=0x303`, no `ptrauth_disabled`, no `MallocNanoZone`).
    pub fn new(executable_path: impl Into<String>, main_stack: [u64; 4]) -> Self {
        Self {
            executable_path: executable_path.into(),
            main_stack,
            ..Self::default()
        }
    }

    /// Sets the entropy seed used for `stack_guard`, `malloc_entropy`, and
    /// `ptr_munge`.
    pub fn with_entropy_seed(mut self, seed: u64) -> Self {
        self.entropy_seed = seed;
        self
    }

    /// Enables or disables `ptrauth_disabled=1`.
    pub fn with_ptrauth_disabled(mut self, disabled: bool) -> Self {
        self.ptrauth_disabled = disabled;
        self
    }

    /// Enables or disables `MallocNanoZone=1`.
    pub fn with_malloc_nano_zone(mut self, enable: bool) -> Self {
        self.malloc_nano_zone = enable;
        self
    }
}

/// SplitMix64: tiny deterministic 64-bit generator for `apple[]` entropy.
/// Not a CSPRNG; callers wanting unpredictable canaries pass a host-random
/// seed from `entropy_seed`.
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

fn hex_string(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a String is infallible.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Builds the `apple[]` key/value vector for the given parameters.
///
/// `executable_path=<path>` is always the first entry. Depending on the
/// parameters this emits `pfz=`, `MallocNanoZone=1`, `stack_guard=`,
/// `malloc_entropy=`, `ptr_munge=`, `main_stack=`, `executable_file=`,
/// `dyld_file=`, `executable_cdhash=`, `executable_boothash=`, `dyld_flags=`,
/// `ptrauth_disabled=1`, and `th_port=`, each as a NUL-terminated guest string
/// once laid out by [`build_initial_stack`].
///
/// The output is deterministic for a given `AppleParams`; changing only
/// `entropy_seed` changes the guard/entropy/munge values.
pub fn build_apple_strings(params: &AppleParams) -> Vec<String> {
    let mut rng = SplitMix64::new(params.entropy_seed);
    // XNU fills entropy in this order: guard, malloc (2 words), ptr munge.
    let stack_guard = rng.next() & !0x0000_0000_0000_FF00;
    let [malloc_0, malloc_1] = [rng.next(), rng.next()];
    let ptr_munge = rng.next();

    let mut apple = Vec::new();

    let path = &params.executable_path;
    apple.push(format!("executable_path={path}"));

    if let Some(pfz) = params.pfz {
        apple.push(format!("pfz=0x{pfz:x}"));
    }
    if params.malloc_nano_zone {
        apple.push("MallocNanoZone=1".to_string());
    }

    apple.push(format!("stack_guard=0x{stack_guard:x}"));
    apple.push(format!("malloc_entropy=0x{malloc_0:x},0x{malloc_1:x}"));
    apple.push(format!("ptr_munge=0x{ptr_munge:x}"));

    let [stack_top, stack_size, alloc_base, alloc_size] = params.main_stack;
    apple.push(format!(
        "main_stack=0x{stack_top:x},0x{stack_size:x},0x{alloc_base:x},0x{alloc_size:x}"
    ));

    if let Some((fsid, objid)) = params.executable_file {
        apple.push(format!("executable_file=0x{fsid:x},0x{objid:x}"));
    }
    if let Some((fsid, objid)) = params.dyld_file {
        apple.push(format!("dyld_file=0x{fsid:x},0x{objid:x}"));
    }
    if let Some(hash) = params.executable_cdhash {
        let hex = hex_string(&hash);
        apple.push(format!("executable_cdhash={hex}"));
    }
    if let Some(hash) = params.executable_boothash {
        let hex = hex_string(&hash);
        apple.push(format!("executable_boothash={hex}"));
    }

    let dyld_flags = params.dyld_flags;
    apple.push(format!("dyld_flags=0x{dyld_flags:x}"));

    if params.ptrauth_disabled {
        apple.push("ptrauth_disabled=1".to_string());
    }

    let th_port = params.th_port;
    apple.push(format!("th_port=0x{th_port:x}"));

    apple
}

/// One initial-stack request for [`build_initial_stack`].
///
/// `apple` is the complete apple[] vector as produced by
/// [`build_apple_strings`] (its first entry is `executable_path=<path>`).
/// For convenience, if `apple` does not start with an `executable_path=` entry
/// (including when it is empty), `executable_path=<executable_path>` is
/// prepended automatically. If it does start with one, it must match
/// `executable_path`; see [`StartupError::ApplePathMismatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupSpec {
    /// Path of the main executable, e.g. `/bin/ls`.
    pub executable_path: String,
    /// Argument strings (`argv[0]` is normally `executable_path`).
    pub argv: Vec<String>,
    /// Environment strings (`KEY=value`).
    pub envp: Vec<String>,
    /// Apple-private key/value strings; `executable_path=<path>` goes first.
    pub apple: Vec<String>,
    /// Address of the main executable's Mach-O header (`__TEXT` base) stored
    /// in the lowest `KernelArgs` slot.
    pub main_header_addr: u64,
    /// Top (exclusive) of the already-mapped stack. Rounded down to a
    /// 16-byte boundary before the layout is placed.
    pub stack_top: u64,
}

/// Result of laying out the initial stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupInfo {
    /// Initial guest `SP` (and `x0` at `__dyld_start`): points at the
    /// `mach_header*` word. Always 16-byte aligned.
    pub sp: u64,
    /// Number of argv entries.
    pub argc: u64,
    /// Address of `argv[0]` (the pointer array, not the string).
    pub argv_ptr: u64,
    /// Address of `envp[0]` (follows argv's NULL terminator).
    pub envp_ptr: u64,
    /// Address of `apple[0]` (follows envp's NULL terminator).
    pub apple_ptr: u64,
}

/// Why startup stack construction or stack mapping failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupError {
    /// The host refused to map the stack.
    Memory(MemoryError),
    /// A string contains an interior NUL byte.
    InteriorNul { field: &'static str, index: usize },
    /// `apple[0]` was an `executable_path=` entry for a different path.
    ApplePathMismatch { expected: String, found: String },
    /// `argc + envc + applec` exceeds [`MAX_KERNEL_ARGS`].
    TooManyArgs { count: usize, max: usize },
    /// The computed stack frame does not fit in mapped guest memory.
    OutOfBounds { addr: u64, len: usize },
    /// Stack size/top/guard geometry is invalid.
    InvalidStackLayout(String),
}

impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartupError::Memory(e) => write!(f, "could not map guest stack: {e}"),
            StartupError::InteriorNul { field, index } => {
                write!(f, "{field}[{index}] contains an interior NUL byte")
            }
            StartupError::ApplePathMismatch { expected, found } => write!(
                f,
                "apple[0] must be {expected:?} to match executable_path, found {found:?}"
            ),
            StartupError::TooManyArgs { count, max } => write!(
                f,
                "startup has {count} argv/envp/apple entries; the limit is {max}"
            ),
            StartupError::OutOfBounds { addr, len } => write!(
                f,
                "initial stack frame {addr:#x}+{len:#x} lies outside mapped guest memory"
            ),
            StartupError::InvalidStackLayout(detail) => {
                write!(f, "invalid main stack layout: {detail}")
            }
        }
    }
}

impl std::error::Error for StartupError {}

impl From<MemoryError> for StartupError {
    fn from(e: MemoryError) -> Self {
        StartupError::Memory(e)
    }
}

fn push_string(blob: &mut Vec<u8>, rel: &mut Vec<u64>, string: &str) {
    rel.push(blob.len() as u64);
    blob.extend_from_slice(string.as_bytes());
    blob.push(0);
}

fn check_no_nul(strings: &[String], field: &'static str) -> Result<(), StartupError> {
    for (index, string) in strings.iter().enumerate() {
        if string.as_bytes().contains(&0) {
            return Err(StartupError::InteriorNul { field, index });
        }
    }
    Ok(())
}

fn put_u64(memory: &mut GuestMemory, addr: u64, value: u64) -> Result<(), StartupError> {
    if memory.write_u64(addr, value) {
        Ok(())
    } else {
        Err(StartupError::OutOfBounds { addr, len: 8 })
    }
}

fn put_bytes(memory: &mut GuestMemory, addr: u64, data: &[u8]) -> Result<(), StartupError> {
    if memory.write_bytes(addr, data) {
        Ok(())
    } else {
        Err(StartupError::OutOfBounds {
            addr,
            len: data.len(),
        })
    }
}

/// Lays out the initial `KernelArgs` stack frame for dyld in `memory`.
///
/// The stack [`StartupSpec::stack_top`] (rounded down to 16 bytes) must
/// already be mapped in `memory`; the whole frame is bounds-checked before
/// anything is written. The function is deterministic and does not map memory
/// itself.
///
/// Layout details (see the module docs for the picture):
/// * a 16-byte zero pad sits just below the aligned `stack_top`;
/// * the string area contains `apple[0]` (`executable_path=<path>`) first,
///   then `argv[]`, `envp[]`, and `apple[1..]`, each NUL-terminated;
/// * 0..15 zero alignment bytes separate the string area from the pointer
///   arrays so that `sp` is 16-byte aligned;
/// * the pointer slots are, ascending from `sp`: `mach_header*`, `argc`
///   (64-bit slot), `argv[0..]`, NULL, `envp[0..]`, NULL, `apple[0..]`, NULL.
///
/// `argv_ptr`, `envp_ptr`, and `apple_ptr` in the result point at the first
/// pointer slot of each vector, matching dyld's `KernelArgs::findArgv()`,
/// `findEnvp()`, and `findApple()`.
pub fn build_initial_stack(
    memory: &mut GuestMemory,
    spec: &StartupSpec,
) -> Result<StartupInfo, StartupError> {
    // Resolve the apple[] vector: ensure `executable_path=<path>` is first.
    let executable_path = &spec.executable_path;
    let expected_first = format!("executable_path={executable_path}");
    let apple_owned: Vec<String>;
    let apple: &[String] = match spec.apple.first() {
        Some(first) if first.starts_with("executable_path=") => {
            if *first != expected_first {
                return Err(StartupError::ApplePathMismatch {
                    expected: expected_first,
                    found: first.clone(),
                });
            }
            &spec.apple
        }
        _ => {
            let mut owned = Vec::with_capacity(spec.apple.len() + 1);
            owned.push(expected_first);
            owned.extend(spec.apple.iter().cloned());
            apple_owned = owned;
            &apple_owned
        }
    };

    check_no_nul(&spec.argv, "argv")?;
    check_no_nul(&spec.envp, "envp")?;
    check_no_nul(apple, "apple")?;

    let argc = spec.argv.len();
    let envc = spec.envp.len();
    let applec = apple.len();
    let total_args = argc.saturating_add(envc).saturating_add(applec);
    if total_args > MAX_KERNEL_ARGS {
        return Err(StartupError::TooManyArgs {
            count: total_args,
            max: MAX_KERNEL_ARGS,
        });
    }

    // Build the string blob in memory order and remember each string's
    // offset from the start of the string area.
    // Order: apple[0], argv[0..], envp[0..], apple[1..].
    let mut blob: Vec<u8> = Vec::new();
    let mut rel: Vec<u64> = Vec::with_capacity(total_args);

    push_string(&mut blob, &mut rel, &apple[0]);
    let argv_rel_start = rel.len();
    for s in &spec.argv {
        push_string(&mut blob, &mut rel, s);
    }
    let envp_rel_start = rel.len();
    for s in &spec.envp {
        push_string(&mut blob, &mut rel, s);
    }
    let apple_rest_rel_start = rel.len();
    for s in &apple[1..] {
        push_string(&mut blob, &mut rel, s);
    }

    let strings_len = blob.len() as u64;
    // Slot count: mach_header*, argc, argv[argc], NULL, envp[envc], NULL,
    // apple[applec], NULL = argc + envc + applec + 5 slots.
    let ptr_slots = (total_args as u64)
        .checked_add(5)
        .ok_or_else(|| StartupError::InvalidStackLayout("argument count overflow".to_string()))?;
    let ptr_area_size = ptr_slots.checked_mul(8).ok_or_else(|| {
        StartupError::InvalidStackLayout("pointer area size overflow".to_string())
    })?;

    let alignment_gap = (16 - ((strings_len + ptr_area_size) % 16)) % 16;
    let footprint = 16u64
        .checked_add(strings_len)
        .and_then(|v| v.checked_add(alignment_gap))
        .and_then(|v| v.checked_add(ptr_area_size))
        .ok_or_else(|| StartupError::InvalidStackLayout("stack frame size overflow".to_string()))?;

    let stack_top = spec.stack_top & !0xF;
    let Some(sp) = stack_top.checked_sub(footprint) else {
        return Err(StartupError::OutOfBounds {
            addr: stack_top,
            len: usize::try_from(footprint).unwrap_or(usize::MAX),
        });
    };
    let footprint_usize = usize::try_from(footprint).map_err(|_| StartupError::OutOfBounds {
        addr: sp,
        len: usize::MAX,
    })?;
    if !memory.is_mapped(sp, footprint_usize) {
        return Err(StartupError::OutOfBounds {
            addr: sp,
            len: footprint_usize,
        });
    }

    let ptr_area_top = sp + ptr_area_size;
    let string_area_start = ptr_area_top + alignment_gap;
    debug_assert_eq!(string_area_start + strings_len + 16, stack_top);

    let argv_ptr = sp + 16;
    let envp_ptr = argv_ptr + (argc as u64 + 1) * 8;
    let apple_ptr = envp_ptr + (envc as u64 + 1) * 8;

    // High-end pad and the small alignment gap stay zero.
    put_bytes(memory, stack_top - 16, &[0u8; 16])?;
    if alignment_gap > 0 {
        put_bytes(memory, ptr_area_top, &[0u8; 15][..alignment_gap as usize])?;
    }

    // Lowest slots: KernelArgs header, argc, header pointer at sp.
    put_u64(memory, sp, spec.main_header_addr)?;
    put_u64(memory, sp + 8, argc as u64)?;

    for (i, offset) in rel[argv_rel_start..argv_rel_start + argc]
        .iter()
        .enumerate()
    {
        put_u64(memory, argv_ptr + i as u64 * 8, string_area_start + offset)?;
    }
    put_u64(memory, argv_ptr + argc as u64 * 8, 0)?;

    for (i, offset) in rel[envp_rel_start..envp_rel_start + envc]
        .iter()
        .enumerate()
    {
        put_u64(memory, envp_ptr + i as u64 * 8, string_area_start + offset)?;
    }
    put_u64(memory, envp_ptr + envc as u64 * 8, 0)?;

    put_u64(memory, apple_ptr, string_area_start + rel[0])?;
    for i in 1..applec {
        let offset = rel[apple_rest_rel_start + (i - 1)];
        put_u64(memory, apple_ptr + i as u64 * 8, string_area_start + offset)?;
    }
    put_u64(memory, apple_ptr + applec as u64 * 8, 0)?;

    put_bytes(memory, string_area_start, &blob)?;

    Ok(StartupInfo {
        sp,
        argc: argc as u64,
        argv_ptr,
        envp_ptr,
        apple_ptr,
    })
}

/// Complete description of a guest process launch on a fresh main stack.
///
/// Create with [`LaunchSpec::new`] or [`LaunchSpec::simple`], optionally
/// adjust fields or builder methods, then call [`crate::Sandbox::start`].
/// By default the stack uses [`DEFAULT_STACK_TOP`], 8 MiB of usable stack,
/// and a 16 KiB unmapped guard region beneath it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    /// Path of the main executable (e.g. `/bin/ls`).
    pub executable_path: String,
    /// Argument strings.
    pub argv: Vec<String>,
    /// Environment strings.
    pub envp: Vec<String>,
    /// Address of the main executable's Mach-O header.
    pub main_header_addr: u64,
    /// Top (exclusive) of the main stack mapping; rounded down to 16 bytes.
    pub stack_top: u64,
    /// Usable stack bytes mapped directly below `stack_top` (multiple of the
    /// 16 KiB guest page).
    pub stack_size: u64,
    /// Unmapped guard bytes directly below the usable stack (multiple of the
    /// 16 KiB guest page; may be 0 to disable the gap).
    pub guard_size: u64,
    /// Main thread Mach port name for `th_port=`.
    pub th_port: u32,
    /// Seed for deterministic `apple[]` entropy.
    pub entropy_seed: u64,
    /// Emit `ptrauth_disabled=1` (plain arm64 main binary on arm64e kernel).
    pub ptrauth_disabled: bool,
    /// Emit `MallocNanoZone=1`.
    pub malloc_nano_zone: bool,
    /// `executable_file=` ids, or `None` to omit the entry.
    pub executable_file: Option<(u64, u64)>,
    /// `dyld_file=` ids, or `None` to omit the entry.
    pub dyld_file: Option<(u64, u64)>,
    /// Code directory hash for `executable_cdhash=<40 hex>`; `None` derives a
    /// deterministic fallback from `executable_path` in
    /// [`LaunchSpec::startup_spec`].
    pub executable_cdhash: Option<[u8; 20]>,
    /// Boot-session hash for `executable_boothash=<40 hex>`; `None` derives it
    /// from the cdhash in [`LaunchSpec::startup_spec`].
    pub executable_boothash: Option<[u8; 20]>,
}

impl LaunchSpec {
    /// Creates a launch description with the default stack geometry
    /// ([`DEFAULT_STACK_TOP`], [`DEFAULT_STACK_SIZE`], [`DEFAULT_GUARD_SIZE`])
    /// and deterministic default apple[] entropy.
    pub fn new(
        executable_path: impl Into<String>,
        argv: Vec<String>,
        envp: Vec<String>,
        main_header_addr: u64,
    ) -> Self {
        Self {
            executable_path: executable_path.into(),
            argv,
            envp,
            main_header_addr,
            stack_top: DEFAULT_STACK_TOP,
            stack_size: DEFAULT_STACK_SIZE,
            guard_size: DEFAULT_GUARD_SIZE,
            th_port: DEFAULT_TH_PORT,
            entropy_seed: DEFAULT_ENTROPY_SEED,
            ptrauth_disabled: false,
            malloc_nano_zone: false,
            executable_file: Some(DEFAULT_EXECUTABLE_FILE),
            dyld_file: None,
            executable_cdhash: None,
            executable_boothash: None,
        }
    }

    /// Convenience constructor for `argv = [executable_path]`, empty `envp`.
    pub fn simple(executable_path: impl Into<String>, main_header_addr: u64) -> Self {
        let path = executable_path.into();
        Self::new(
            path.clone(),
            vec![path.clone()],
            Vec::new(),
            main_header_addr,
        )
    }

    /// Overrides the stack geometry: top (exclusive), usable size, and
    /// unmapped guard size below the usable stack.
    pub fn with_stack(mut self, stack_top: u64, stack_size: u64, guard_size: u64) -> Self {
        self.stack_top = stack_top;
        self.stack_size = stack_size;
        self.guard_size = guard_size;
        self
    }

    /// Sets the `apple[]` entropy seed.
    pub fn with_entropy_seed(mut self, seed: u64) -> Self {
        self.entropy_seed = seed;
        self
    }

    /// Enables or disables `ptrauth_disabled=1`.
    pub fn with_ptrauth_disabled(mut self, disabled: bool) -> Self {
        self.ptrauth_disabled = disabled;
        self
    }

    /// Enables or disables `MallocNanoZone=1`.
    pub fn with_malloc_nano_zone(mut self, enable: bool) -> Self {
        self.malloc_nano_zone = enable;
        self
    }

    /// Sets the `executable_cdhash=` and `executable_boothash=` 20-byte
    /// values directly (each emitted as 40 lowercase hex characters).
    pub fn with_executable_hashes(
        mut self,
        cdhash: [u8; 20],
        boothash: [u8; 20],
    ) -> Self {
        self.executable_cdhash = Some(cdhash);
        self.executable_boothash = Some(boothash);
        self
    }

    /// Derives and sets `executable_cdhash=` and `executable_boothash=` from
    /// the main Mach-O image (see [`MachO::executable_cdhash`] /
    /// [`MachO::executable_boothash`]).
    pub fn with_macho_hashes(mut self, macho: &MachO) -> Self {
        self.executable_cdhash = Some(macho.executable_cdhash());
        self.executable_boothash = Some(macho.executable_boothash());
        self
    }

    /// The `main_stack=` tuple for this layout:
    /// `[user_stack, user_stack_size, alloc_base, alloc_size]`.
    pub fn main_stack_tuple(&self) -> [u64; 4] {
        let stack_top = self.stack_top & !0xF;
        let usable_base = stack_top.saturating_sub(self.stack_size);
        let alloc_base = usable_base.saturating_sub(self.guard_size);
        [
            stack_top,
            self.stack_size,
            alloc_base,
            self.stack_size.saturating_add(self.guard_size),
        ]
    }

    /// Builds the [`StartupSpec`] (complete with generated `apple[]`) that
    /// [`build_initial_stack`] consumes for this launch.
    pub fn startup_spec(&self) -> StartupSpec {
        let cdhash = self.executable_cdhash.unwrap_or_else(|| {
            macsandbox_loader::codesign::fallback_cdhash(self.executable_path.as_bytes())
        });
        let boothash = self
            .executable_boothash
            .unwrap_or_else(|| macsandbox_loader::codesign::boothash_from_cdhash(&cdhash));
        let apple_params = AppleParams {
            executable_path: self.executable_path.clone(),
            main_stack: self.main_stack_tuple(),
            th_port: self.th_port,
            dyld_flags: DEFAULT_DYLD_FLAGS,
            ptrauth_disabled: self.ptrauth_disabled,
            malloc_nano_zone: self.malloc_nano_zone,
            pfz: Some(COMMPAGE_TEXT_ADDR),
            executable_file: self.executable_file,
            dyld_file: self.dyld_file,
            executable_cdhash: Some(cdhash),
            executable_boothash: Some(boothash),
            entropy_seed: self.entropy_seed,
        };
        StartupSpec {
            executable_path: self.executable_path.clone(),
            argv: self.argv.clone(),
            envp: self.envp.clone(),
            apple: build_apple_strings(&apple_params),
            main_header_addr: self.main_header_addr,
            stack_top: self.stack_top & !0xF,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use macsandbox_kernel::GuestMemory;

    const TEST_STACK_SIZE: u64 = 0x1_0000;
    /// Slot spacing keeps parallel unit tests in one process from mapping the
    /// same host address at the same time (guest VA == host VA).
    const TEST_SLOT_STRIDE: u64 = 0x20_0000;

    fn test_top(slot: u64, size: u64) -> u64 {
        0x2_0000_0000 + slot * TEST_SLOT_STRIDE + size
    }

    fn test_base(slot: u64) -> u64 {
        test_top(slot, TEST_STACK_SIZE) - TEST_STACK_SIZE
    }

    fn read_c_string(memory: &GuestMemory, addr: u64) -> String {
        let mut bytes = Vec::new();
        let mut cursor = addr;
        loop {
            let byte = memory
                .read_bytes(cursor, 1)
                .unwrap_or_else(|| panic!("unmapped string byte at {cursor:#x}"))[0];
            if byte == 0 {
                break;
            }
            bytes.push(byte);
            cursor = cursor.wrapping_add(1);
        }
        String::from_utf8(bytes).expect("utf-8 guest string")
    }

    fn strings(slice: &[&str]) -> Vec<String> {
        slice.iter().map(|s| (*s).to_string()).collect()
    }

    fn mapped_memory(top: u64, size: u64) -> GuestMemory {
        let mut memory = GuestMemory::new();
        memory
            .map_fixed(top - size, size as usize, &[], true)
            .expect("map test stack");
        memory
    }

    fn sample_spec(memory_top: u64) -> StartupSpec {
        let main_stack = [memory_top, 0x1_0000, memory_top - 0x1_4000, 0x1_4000];
        let apple = build_apple_strings(&AppleParams::new("/bin/ls", main_stack));
        StartupSpec {
            executable_path: "/bin/ls".to_string(),
            argv: strings(&["/bin/ls", "-la", "/tmp"]),
            envp: strings(&["PATH=/usr/bin:/bin", "HOME=/var/root"]),
            apple,
            main_header_addr: 0x1_0000_0000,
            stack_top: memory_top,
        }
    }

    fn find_apple<'a>(apple: &'a [String], key: &str) -> Option<&'a str> {
        let prefix = format!("{key}=");
        apple
            .iter()
            .find_map(|entry| entry.strip_prefix(&prefix))
            .or_else(|| apple.iter().find(|entry| *entry == key).map(|_| ""))
    }

    #[test]
    fn stack_layout_matches_abi_notes() {
        let top = test_top(1, TEST_STACK_SIZE);
        let mut memory = mapped_memory(top, TEST_STACK_SIZE);
        let spec = sample_spec(top);
        let info = build_initial_stack(&mut memory, &spec).expect("build stack");

        // SP is 16-byte aligned and points at the header word.
        assert_eq!(info.sp % 16, 0);
        assert!(info.sp >= test_base(1));
        assert_eq!(memory.read_u64(info.sp), Some(0x1_0000_0000));
        assert_eq!(memory.read_u64(info.sp + 8), Some(3), "argc slot");
        assert_eq!(info.argc, 3);
        assert_eq!(info.argv_ptr, info.sp + 16);

        // argv[] followed by NULL.
        for (i, expected) in spec.argv.iter().enumerate() {
            let ptr = memory.read_u64(info.argv_ptr + i as u64 * 8).unwrap();
            assert_eq!(read_c_string(&memory, ptr), *expected);
        }
        let argv_end = info.argv_ptr + 3 * 8;
        assert_eq!(memory.read_u64(argv_end), Some(0), "argv NULL");
        assert_eq!(info.envp_ptr, argv_end + 8);

        // envp[] followed by NULL.
        for (i, expected) in spec.envp.iter().enumerate() {
            let ptr = memory.read_u64(info.envp_ptr + i as u64 * 8).unwrap();
            assert_eq!(read_c_string(&memory, ptr), *expected);
        }
        let envp_end = info.envp_ptr + 2 * 8;
        assert_eq!(memory.read_u64(envp_end), Some(0), "envp NULL");
        assert_eq!(info.apple_ptr, envp_end + 8);

        // apple[] followed by NULL.
        for (i, expected) in spec.apple.iter().enumerate() {
            let ptr = memory.read_u64(info.apple_ptr + i as u64 * 8).unwrap();
            assert_eq!(read_c_string(&memory, ptr), *expected, "apple[{i}]");
        }
        let apple_end = info.apple_ptr + spec.apple.len() as u64 * 8;
        assert_eq!(memory.read_u64(apple_end), Some(0), "apple NULL");

        // The very first string in the string area is executable_path=<path>,
        // located just above the apple NULL terminator plus a 0..15-byte
        // alignment gap.
        let first_apple_ptr = memory.read_u64(info.apple_ptr).unwrap();
        assert_eq!(
            read_c_string(&memory, first_apple_ptr),
            "executable_path=/bin/ls"
        );
        assert!(first_apple_ptr >= apple_end + 8);
        assert!(first_apple_ptr <= apple_end + 8 + 15);
        let gap = memory
            .read_bytes(apple_end + 8, (first_apple_ptr - apple_end - 8) as usize)
            .unwrap();
        assert!(gap.iter().all(|byte| *byte == 0), "alignment gap is zero");

        // 16-byte pad directly below stack_top is zero.
        let pad = memory.read_bytes(top - 16, 16).unwrap();
        assert_eq!(pad, &[0u8; 16]);

        // Strings do not overlap the padding or the pointer array.
        assert!(first_apple_ptr < top - 16);
        assert!(apple_end < first_apple_ptr);
    }

    #[test]
    fn sp_is_16_byte_aligned_for_every_argument_shape() {
        for argc in 0..6usize {
            for envc in 0..4usize {
                for apple_extra in 0..4usize {
                    let top = test_top(2, TEST_STACK_SIZE);
                    let mut memory = mapped_memory(top, TEST_STACK_SIZE);
                    let argv: Vec<String> = (0..argc)
                        .map(|i| format!("arg-{i}-{}", "x".repeat(i)))
                        .collect();
                    let envp: Vec<String> = (0..envc)
                        .map(|i| format!("K{i}=V{}", "y".repeat(i * 3)))
                        .collect();
                    let apple: Vec<String> = (0..apple_extra)
                        .map(|i| format!("key{i}=value{}", "z".repeat(i + 1)))
                        .collect();
                    let spec = StartupSpec {
                        executable_path: "/bin/ls".to_string(),
                        argv,
                        envp,
                        apple,
                        main_header_addr: 0x1_0000_0000,
                        stack_top: top,
                    };
                    let info = build_initial_stack(&mut memory, &spec).expect("build stack");
                    assert_eq!(
                        info.sp % 16,
                        0,
                        "argc={argc} envc={envc} apple={apple_extra}"
                    );
                    assert_eq!(memory.read_u64(info.sp), Some(0x1_0000_0000));
                    assert_eq!(memory.read_u64(info.sp + 8), Some(argc as u64));
                    // argv NULL is readable and envp NULL/apple NULL too.
                    let argv_null = info.argv_ptr + argc as u64 * 8;
                    let envp_null = info.envp_ptr + envc as u64 * 8;
                    let apple_null = info.apple_ptr + (apple_extra + 1) as u64 * 8;
                    assert_eq!(memory.read_u64(argv_null), Some(0));
                    assert_eq!(memory.read_u64(envp_null), Some(0));
                    assert_eq!(memory.read_u64(apple_null), Some(0));
                    // First apple entry was auto-prepended and points at the
                    // first string in the string area (after the apple NULL
                    // slot plus a 0..15-byte alignment gap).
                    let first = memory.read_u64(info.apple_ptr).unwrap();
                    assert_eq!(read_c_string(&memory, first), "executable_path=/bin/ls");
                    assert!((apple_null + 8..=apple_null + 8 + 15).contains(&first));
                    // All strings remain readable.
                    for (i, arg) in spec.argv.iter().enumerate() {
                        let ptr = memory.read_u64(info.argv_ptr + i as u64 * 8).unwrap();
                        assert_eq!(read_c_string(&memory, ptr), *arg);
                    }
                    for (i, env) in spec.envp.iter().enumerate() {
                        let ptr = memory.read_u64(info.envp_ptr + i as u64 * 8).unwrap();
                        assert_eq!(read_c_string(&memory, ptr), *env);
                    }
                }
            }
        }
    }

    #[test]
    fn misaligned_stack_top_is_rounded_down() {
        let top = test_top(3, TEST_STACK_SIZE);
        let mut memory = mapped_memory(top, TEST_STACK_SIZE);
        let mut spec = sample_spec(top);
        spec.stack_top = top - 3;
        let info = build_initial_stack(&mut memory, &spec).expect("build");
        assert_eq!(info.sp % 16, 0);
        assert!(info.sp + 16 <= top);
        assert_eq!(memory.read_u64(info.sp), Some(0x1_0000_0000));
        // The aligned stack top is top - 16, so its 16-byte pad is zero.
        assert_eq!(memory.read_bytes(top - 32, 16).unwrap(), &[0u8; 16]);
    }

    #[test]
    fn stack_bounds_are_checked() {
        let top = test_top(4, TEST_STACK_SIZE);
        let mut memory = mapped_memory(top, TEST_STACK_SIZE);
        let mut spec = sample_spec(top);
        // Stack top one page above the mapped region.
        spec.stack_top = top + 0x4000;
        let err = build_initial_stack(&mut memory, &spec).unwrap_err();
        assert!(matches!(err, StartupError::OutOfBounds { .. }), "{err:?}");

        // Stack top far below any mapping (separate slot, separate mapping).
        let other_top = test_top(5, TEST_STACK_SIZE);
        let mut other_memory = mapped_memory(other_top, TEST_STACK_SIZE);
        let mut spec = sample_spec(other_top);
        spec.stack_top = 0x1000;
        let err = build_initial_stack(&mut other_memory, &spec).unwrap_err();
        assert!(matches!(err, StartupError::OutOfBounds { .. }), "{err:?}");
    }

    #[test]
    fn apple_tail_can_be_supplied_without_executable_path_entry() {
        let top = test_top(6, TEST_STACK_SIZE);
        let mut memory = mapped_memory(top, TEST_STACK_SIZE);
        let mut spec = sample_spec(top);
        spec.apple = strings(&["stack_guard=0x1234", "th_port=0x303"]);
        let info = build_initial_stack(&mut memory, &spec).expect("build");
        let p0 = memory.read_u64(info.apple_ptr).unwrap();
        assert_eq!(read_c_string(&memory, p0), "executable_path=/bin/ls");
        let p1 = memory.read_u64(info.apple_ptr + 8).unwrap();
        assert_eq!(read_c_string(&memory, p1), "stack_guard=0x1234");
        let p2 = memory.read_u64(info.apple_ptr + 16).unwrap();
        assert_eq!(read_c_string(&memory, p2), "th_port=0x303");
        assert_eq!(memory.read_u64(info.apple_ptr + 24), Some(0));
    }

    #[test]
    fn mismatched_executable_path_entry_is_rejected() {
        let top = test_top(7, TEST_STACK_SIZE);
        let mut memory = mapped_memory(top, TEST_STACK_SIZE);
        let mut spec = sample_spec(top);
        spec.apple = strings(&["executable_path=/bin/other", "th_port=0x303"]);
        let err = build_initial_stack(&mut memory, &spec).unwrap_err();
        assert_eq!(
            err,
            StartupError::ApplePathMismatch {
                expected: "executable_path=/bin/ls".to_string(),
                found: "executable_path=/bin/other".to_string(),
            }
        );
    }

    #[test]
    fn interior_nul_strings_are_rejected() {
        let top = test_top(8, TEST_STACK_SIZE);
        let mut memory = mapped_memory(top, TEST_STACK_SIZE);

        let mut spec = sample_spec(top);
        spec.argv[1] = "bad\0arg".to_string();
        assert_eq!(
            build_initial_stack(&mut memory, &spec).unwrap_err(),
            StartupError::InteriorNul {
                field: "argv",
                index: 1
            }
        );

        let mut spec = sample_spec(top);
        spec.envp[0] = "A=\0B".to_string();
        assert_eq!(
            build_initial_stack(&mut memory, &spec).unwrap_err(),
            StartupError::InteriorNul {
                field: "envp",
                index: 0
            }
        );

        let mut spec = sample_spec(top);
        spec.apple.push("x=y\0z".to_string());
        let index = spec.apple.len() - 1;
        assert_eq!(
            build_initial_stack(&mut memory, &spec).unwrap_err(),
            StartupError::InteriorNul {
                field: "apple",
                index
            }
        );
    }

    #[test]
    fn too_many_entries_are_rejected() {
        let top = test_top(9, 0x10_0000);
        let mut memory = mapped_memory(top, 0x10_0000);
        let mut spec = sample_spec(top);
        spec.argv = (0..MAX_KERNEL_ARGS).map(|i| format!("a{i}")).collect();
        // 128 argv + 2 envp + apple[] > 128.
        let err = build_initial_stack(&mut memory, &spec).unwrap_err();
        assert!(
            matches!(err, StartupError::TooManyArgs { max: 128, .. }),
            "{err:?}"
        );

        // Exactly 128 total entries is accepted.
        let applec = spec.apple.len();
        spec.envp.clear();
        spec.argv.truncate(MAX_KERNEL_ARGS - applec);
        let info = build_initial_stack(&mut memory, &spec).expect("128 entries fit");
        assert_eq!(info.argc as usize, MAX_KERNEL_ARGS - applec);
    }

    #[test]
    fn apple_strings_have_expected_keys_and_plausible_values() {
        let params = AppleParams::new("/bin/ls", [0x100, 0x200, 0x10, 0x220]);
        let apple = build_apple_strings(&params);

        assert_eq!(apple[0], "executable_path=/bin/ls");
        assert_eq!(find_apple(&apple, "pfz"), Some("0xfffff0000"));
        assert_eq!(find_apple(&apple, "executable_file"), Some("0x1,0x2"));
        assert_eq!(
            find_apple(&apple, "main_stack"),
            Some("0x100,0x200,0x10,0x220")
        );
        assert_eq!(find_apple(&apple, "th_port"), Some("0x303"));
        assert_eq!(find_apple(&apple, "dyld_flags"), Some("0x80"));
        assert_eq!(
            apple
                .iter()
                .filter(|s| s.starts_with("main_stack="))
                .count(),
            1
        );
        assert_eq!(
            apple.iter().filter(|s| s.starts_with("th_port=")).count(),
            1
        );
        assert_eq!(
            apple
                .iter()
                .filter(|s| s.starts_with("dyld_flags="))
                .count(),
            1
        );
        assert_eq!(apple.iter().filter(|s| s.starts_with("pfz=")).count(), 1);

        // Two malloc entropy words.
        let entropy = find_apple(&apple, "malloc_entropy").unwrap();
        let (e0, e1) = entropy.split_once(',').expect("two entropy words");
        let e0 = u64::from_str_radix(e0.strip_prefix("0x").unwrap(), 16).unwrap();
        let e1 = u64::from_str_radix(e1.strip_prefix("0x").unwrap(), 16).unwrap();
        assert_ne!(e0, 0);
        assert_ne!(e1, 0);
        assert_ne!(e0, e1);

        // stack guard has byte 1 cleared (embedded NUL protection).
        let guard = find_apple(&apple, "stack_guard").unwrap();
        let guard = u64::from_str_radix(guard.strip_prefix("0x").unwrap(), 16).unwrap();
        assert_eq!(guard & 0xFF00, 0);
        assert_ne!(guard, 0);

        let munge = find_apple(&apple, "ptr_munge").unwrap();
        assert_ne!(
            u64::from_str_radix(munge.strip_prefix("0x").unwrap(), 16).unwrap(),
            0
        );

        // Optional keys are absent by default.
        assert!(find_apple(&apple, "ptrauth_disabled").is_none());
        assert!(find_apple(&apple, "MallocNanoZone").is_none());
        assert!(find_apple(&apple, "dyld_file").is_none());
        assert!(find_apple(&apple, "executable_cdhash").is_none());
        assert!(find_apple(&apple, "executable_boothash").is_none());
    }

    #[test]
    fn apple_strings_are_deterministic_per_seed_and_options_work() {
        let params = AppleParams::new("/bin/ls", [1, 2, 3, 4]).with_entropy_seed(42);
        let first = build_apple_strings(&params);
        assert_eq!(first, build_apple_strings(&params));

        let other = build_apple_strings(&params.clone().with_entropy_seed(43));
        assert_ne!(first, other);
        // The non-entropy keys stay identical across seeds.
        assert_eq!(
            find_apple(&first, "main_stack"),
            find_apple(&other, "main_stack")
        );
        assert_ne!(
            find_apple(&first, "stack_guard"),
            find_apple(&other, "stack_guard")
        );

        // ptrauth_disabled=1 and MallocNanoZone=1 are opt-in.
        let mut opt_in = params
            .clone()
            .with_ptrauth_disabled(true)
            .with_malloc_nano_zone(true);
        opt_in.dyld_file = Some((0x10, 0x20));
        opt_in.executable_cdhash = Some([0xAB; 20]);
        opt_in.executable_boothash = Some([0x0F; 20]);
        let apple = build_apple_strings(&opt_in);
        assert_eq!(find_apple(&apple, "ptrauth_disabled"), Some("1"));
        assert_eq!(find_apple(&apple, "MallocNanoZone"), Some("1"));
        assert_eq!(find_apple(&apple, "dyld_file"), Some("0x10,0x20"));
        let cdhash = "ab".repeat(20);
        let boothash = "0f".repeat(20);
        assert_eq!(
            find_apple(&apple, "executable_cdhash"),
            Some(cdhash.as_str())
        );
        assert_eq!(
            find_apple(&apple, "executable_boothash"),
            Some(boothash.as_str())
        );
        // Deterministic entropy is independent of the optional flags.
        assert_eq!(
            find_apple(&apple, "stack_guard"),
            find_apple(&first, "stack_guard")
        );

        // Opt-out variants omit entries.
        let mut minimal = params.clone();
        minimal.pfz = None;
        minimal.executable_file = None;
        let minimal = build_apple_strings(&minimal);
        assert!(find_apple(&minimal, "pfz").is_none());
        assert!(find_apple(&minimal, "executable_file").is_none());
    }

    #[test]
    fn launch_spec_builds_consistent_apple_and_stack() {
        let spec = LaunchSpec::simple("/bin/hello", 0x1_0000_0000)
            .with_entropy_seed(7)
            .with_ptrauth_disabled(true);
        let tuple = spec.main_stack_tuple();
        assert_eq!(
            tuple,
            [
                DEFAULT_STACK_TOP,
                DEFAULT_STACK_SIZE,
                DEFAULT_STACK_GUARD_ADDR,
                DEFAULT_STACK_SIZE + DEFAULT_GUARD_SIZE
            ]
        );
        assert_eq!(DEFAULT_STACK_BASE, DEFAULT_STACK_TOP - DEFAULT_STACK_SIZE);
        assert_eq!(
            DEFAULT_STACK_GUARD_ADDR,
            DEFAULT_STACK_BASE - DEFAULT_GUARD_SIZE
        );
        assert_eq!(tuple[0] - tuple[3], tuple[2]);

        let startup = spec.startup_spec();
        assert_eq!(startup.stack_top, DEFAULT_STACK_TOP);
        assert_eq!(startup.argv, vec!["/bin/hello".to_string()]);
        assert_eq!(startup.apple[0], "executable_path=/bin/hello");
        let expected_main_stack = format!(
            "main_stack=0x{:x},0x{:x},0x{:x},0x{:x}",
            tuple[0], tuple[1], tuple[2], tuple[3]
        );
        assert!(startup.apple.contains(&expected_main_stack));
        assert!(startup.apple.contains(&"ptrauth_disabled=1".to_string()));

        // Custom stack geometry is reflected in main_stack=.
        let custom = LaunchSpec::simple("/bin/hello", 0x1_0000_0000).with_stack(
            0x2_0000_0000,
            0x2_0000,
            0x4000,
        );
        assert_eq!(
            custom.main_stack_tuple(),
            [0x2_0000_0000, 0x2_0000, 0x1_FFFD_C000, 0x2_4000]
        );
    }

    #[test]
    fn default_apple_constants_match_abi() {
        assert_eq!(DEFAULT_TH_PORT, 0x0303);
        assert_eq!(DEFAULT_DYLD_FLAGS, 0x80);
        assert_eq!(DEFAULT_STACK_SIZE, 8 * 1024 * 1024);
        assert_eq!(DEFAULT_GUARD_SIZE, 0x4000);
        assert_eq!(DEFAULT_STACK_TOP % 16, 0);
        // Default stack avoids the image area at 4 GiB and the commpage.
        const {
            assert!(DEFAULT_STACK_BASE > 0x1_0000_0000 + 0x1000_0000);
            assert!(DEFAULT_STACK_TOP < commpage::COMMPAGE_DATA_ADDR);
        }
    }
}
