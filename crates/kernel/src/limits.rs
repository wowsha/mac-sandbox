//! Per-process resource limits (`getrlimit` 194 / `setrlimit` 195).

/// `RLIMIT_*` indices (`bsd/sys/resource.h`).
pub const RLIMIT_CPU: usize = 0;
pub const RLIMIT_FSIZE: usize = 1;
pub const RLIMIT_DATA: usize = 2;
pub const RLIMIT_STACK: usize = 3;
pub const RLIMIT_CORE: usize = 4;
pub const RLIMIT_AS: usize = 5;
pub const RLIMIT_MEMLOCK: usize = 6;
pub const RLIMIT_NPROC: usize = 7;
pub const RLIMIT_NOFILE: usize = 8;
pub const RLIMIT_NLIMITS: usize = 9;

/// `RLIM_INFINITY` = `(1 << 63) - 1` on Darwin.
pub const RLIM_INFINITY: u64 = (1u64 << 63) - 1;

/// `struct rlimit { rlim_t rlim_cur; rlim_t rlim_max; }` (16 bytes on arm64).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rlimit {
    pub cur: u64,
    pub max: u64,
}

impl Rlimit {
    pub const fn new(cur: u64, max: u64) -> Self {
        Self { cur, max }
    }
}

/// Synthetic limits for the sandbox process.
///
/// The stack limit matches Darwin's usual 8 MiB soft / 64 MiB hard pair;
/// `RLIMIT_NOFILE` reports the classic Darwin soft limit of 256 with the
/// 10240 per-process hard cap; everything else is unlimited except core
/// dumps, which default to disabled (`0` soft).
pub fn default_limits() -> [Rlimit; RLIMIT_NLIMITS] {
    let mut limits = [Rlimit::new(RLIM_INFINITY, RLIM_INFINITY); RLIMIT_NLIMITS];
    limits[RLIMIT_STACK] = Rlimit::new(8 * 1024 * 1024, 64 * 1024 * 1024);
    limits[RLIMIT_CORE] = Rlimit::new(0, RLIM_INFINITY);
    limits[RLIMIT_NOFILE] = Rlimit::new(256, 10240);
    limits
}
