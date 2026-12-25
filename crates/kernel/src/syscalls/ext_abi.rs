//! Additional ABI numbers for the sysctl/code-signing/policy surface.
//!
//! Kept separate from `crate::abi` so feature branches add their own constants
//! without touching the shared ABI file. Numbers match XNU's
//! `bsd/kern/syscalls.master` and `osfmk/kern/syscall_sw.c`.

// BSD syscall numbers
pub const SYS_REBOOT: u16 = 55;
pub const SYS_KDEBUG_TYPEFILTER: u16 = 177;
pub const SYS_THREAD_SELFCOUNTS: u16 = 186;
pub const SYS_SETTID: u16 = 285;
pub const SYS_GETTID: u16 = 286;
pub const SYS_IDENTITYSVC: u16 = 293;
pub const SYS_SETTID_WITH_PID: u16 = 311;
pub const SYS_PROCESS_POLICY: u16 = 323;
pub const SYS_AUDIT: u16 = 350;
pub const SYS_AUDITON: u16 = 351;
pub const SYS_GETAUID: u16 = 353;
pub const SYS_SETAUID: u16 = 354;
/// Legacy `getaudit`/`setaudit` slots (modern XNU reports nosys; the sandbox
/// accepts the legacy 24-byte auditinfo shape for older clients).
pub const SYS_GETAUDIT: u16 = 355;
pub const SYS_SETAUDIT: u16 = 356;
pub const SYS_GETAUDIT_ADDR: u16 = 357;
pub const SYS_SETAUDIT_ADDR: u16 = 358;
pub const SYS_AUDITCTL: u16 = 359;
pub const SYS_LEDGER: u16 = 373;
pub const SYS_MAC_SYSCALL: u16 = 381;
pub const SYS_MAC_GET_FILE: u16 = 382;
pub const SYS_MAC_SET_FILE: u16 = 383;
pub const SYS_MAC_GET_LINK: u16 = 384;
pub const SYS_MAC_SET_LINK: u16 = 385;
pub const SYS_MAC_GET_PROC: u16 = 386;
pub const SYS_MAC_SET_PROC: u16 = 387;
pub const SYS_MAC_GET_FD: u16 = 388;
pub const SYS_MAC_SET_FD: u16 = 389;
pub const SYS_MAC_GET_PID: u16 = 390;
pub const SYS_MAC_MOUNT: u16 = 424;
pub const SYS_MAC_GET_MOUNT: u16 = 425;
pub const SYS_MAC_GETFSSTAT: u16 = 426;
pub const SYS_AUDIT_SESSION_SELF: u16 = 428;
pub const SYS_AUDIT_SESSION_JOIN: u16 = 429;
pub const SYS_AUDIT_SESSION_PORT: u16 = 432;
pub const SYS_PID_SUSPEND: u16 = 433;
pub const SYS_PID_RESUME: u16 = 434;
pub const SYS_PID_HIBERNATE: u16 = 435;
pub const SYS_PID_SHUTDOWN_SOCKETS: u16 = 436;
pub const SYS_KAS_INFO: u16 = 439;
pub const SYS_MEMORYSTATUS_CONTROL: u16 = 440;
pub const SYS_USRCTL: u16 = 445;
pub const SYS_PROC_RLIMIT_CONTROL: u16 = 446;
pub const SYS_TELEMETRY: u16 = 451;
pub const SYS_PROC_UUID_POLICY: u16 = 452;
pub const SYS_MEMORYSTATUS_GET_LEVEL: u16 = 453;
pub const SYS_SYSTEM_OVERRIDE: u16 = 454;
pub const SYS_COALITION: u16 = 458;
pub const SYS_COALITION_INFO: u16 = 459;
pub const SYS_PROC_TRACE_LOG: u16 = 477;
pub const SYS_PERSONA: u16 = 494;
pub const SYS_WORK_INTERVAL_CTL: u16 = 499;
pub const SYS_COALITION_LEDGER: u16 = 532;
pub const SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP: u16 = 536;
pub const SYS_TASK_INSPECT_FOR_PID: u16 = 538;
pub const SYS_TASK_READ_FOR_PID: u16 = 539;
pub const SYS_COALITION_POLICY_SET: u16 = 556;
pub const SYS_COALITION_POLICY_GET: u16 = 557;

// Mach trap numbers (guest passes x16 = -N)
pub const MACH_TASK_NAME_FOR_PID: u32 = 44;
pub const MACH_TASK_FOR_PID: u32 = 45;
pub const MACH_DEBUG_CONTROL_PORT_FOR_PID: u32 = 96;

// `csops` operations beyond those already in `crate::abi`
pub const CS_OPS_PIDPATH: u32 = 4;
/// Not present in the pinned XNU headers; accepted as a benign no-op flavour
/// so callers probing newer SDKs do not observe ENOTSUP.
pub const CS_OPS_SIGPUP: u32 = 19;

// `cs_flags` bits (osfmk/kern/cs_blobs.h)
pub const CS_ADHOC: u32 = 0x0000_0002;
pub const CS_GET_TASK_ALLOW: u32 = 0x0000_0004;
pub const CS_INSTALLER: u32 = 0x0000_0008;
pub const CS_FORCED_LV: u32 = 0x0000_0010;
pub const CS_HARD: u32 = 0x0000_0100;
pub const CS_KILL: u32 = 0x0000_0200;
pub const CS_CHECK_EXPIRATION: u32 = 0x0000_0400;
pub const CS_RESTRICT: u32 = 0x0000_0800;
pub const CS_ENFORCEMENT: u32 = 0x0000_1000;
pub const CS_REQUIRE_LV: u32 = 0x0000_2000;
pub const CS_ENTITLEMENTS_VALIDATED: u32 = 0x0000_4000;
pub const CS_NVRAM_UNRESTRICTED: u32 = 0x0000_8000;
pub const CS_LINKER_SIGNED: u32 = 0x0002_0000;
pub const CS_PLATFORM_PATH: u32 = 0x0800_0000;
pub const CS_DEBUGGED: u32 = 0x1000_0000;
pub const CS_KILLED: u32 = 0x0100_0000;

/// `csrctl` (483) operations and `csr_config_t` bits (`bsd/sys/csr.h`).
pub const CSR_SYSCALL_CHECK: u32 = 0;
pub const CSR_SYSCALL_GET_ACTIVE_CONFIG: u32 = 1;
pub const CSR_ALLOW_UNTRUSTED_KEXTS: u32 = 1 << 0;
pub const CSR_ALLOW_UNRESTRICTED_FS: u32 = 1 << 1;
pub const CSR_ALLOW_TASK_FOR_PID: u32 = 1 << 2;
pub const CSR_ALLOW_KERNEL_DEBUGGER: u32 = 1 << 3;
pub const CSR_ALLOW_APPLE_INTERNAL: u32 = 1 << 4;
pub const CSR_ALLOW_UNRESTRICTED_DTRACE: u32 = 1 << 5;
pub const CSR_ALLOW_UNRESTRICTED_NVRAM: u32 = 1 << 6;
pub const CSR_ALLOW_DEVICE_CONFIGURATION: u32 = 1 << 7;
pub const CSR_ALLOW_ANY_RECOVERY_OS: u32 = 1 << 8;
pub const CSR_ALLOW_UNAPPROVED_KEXTS: u32 = 1 << 9;
pub const CSR_ALLOW_EXECUTABLE_POLICY_OVERRIDE: u32 = 1 << 10;
pub const CSR_ALLOW_UNAUTHENTICATED_ROOT: u32 = 1 << 11;
pub const CSR_ALLOW_RESEARCH_GUESTS: u32 = 1 << 12;
pub const CSR_VALID_FLAGS: u32 = CSR_ALLOW_UNTRUSTED_KEXTS
    | CSR_ALLOW_UNRESTRICTED_FS
    | CSR_ALLOW_TASK_FOR_PID
    | CSR_ALLOW_KERNEL_DEBUGGER
    | CSR_ALLOW_APPLE_INTERNAL
    | CSR_ALLOW_UNRESTRICTED_DTRACE
    | CSR_ALLOW_UNRESTRICTED_NVRAM
    | CSR_ALLOW_DEVICE_CONFIGURATION
    | CSR_ALLOW_ANY_RECOVERY_OS
    | CSR_ALLOW_UNAPPROVED_KEXTS
    | CSR_ALLOW_EXECUTABLE_POLICY_OVERRIDE
    | CSR_ALLOW_UNAUTHENTICATED_ROOT
    | CSR_ALLOW_RESEARCH_GUESTS;

// `proc_rlimit_control` flavors / flags
pub const RLIMIT_WAKEUPS_MONITOR: u64 = 0x1;
pub const RLIMIT_CPU_USAGE_MONITOR: u64 = 0x2;
pub const RLIMIT_THREAD_CPULIMITS: u64 = 0x3;
pub const RLIMIT_FOOTPRINT_INTERVAL: u64 = 0x4;
pub const FOOTPRINT_INTERVAL_RESET: u64 = 0x1;

// `memorystatus_control` commands
pub const MEMORYSTATUS_CMD_GET_PRIORITY_LIST: u32 = 1;
pub const MEMORYSTATUS_CMD_GET_JETSAM_SNAPSHOT: u32 = 3;
pub const MEMORYSTATUS_CMD_GET_PRESSURE_STATUS: u32 = 4;
pub const MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT: u32 = 6;
pub const MEMORYSTATUS_CMD_SET_MEMLIMIT_PROPERTIES: u32 = 7;
pub const MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES: u32 = 8;
pub const MEMORYSTATUS_CMD_PRIVILEGED_LISTENER_ENABLE: u32 = 9;
pub const MEMORYSTATUS_CMD_PRIVILEGED_LISTENER_DISABLE: u32 = 10;
pub const MEMORYSTATUS_CMD_AGGRESSIVE_JETSAM_LENIENT_MODE_ENABLE: u32 = 11;
pub const MEMORYSTATUS_CMD_AGGRESSIVE_JETSAM_LENIENT_MODE_DISABLE: u32 = 12;
pub const MEMORYSTATUS_CMD_SET_PROCESS_IS_MANAGED: u32 = 16;
pub const MEMORYSTATUS_CMD_GET_PROCESS_IS_MANAGED: u32 = 17;
pub const MEMORYSTATUS_CMD_SET_PROCESS_IS_FREEZABLE: u32 = 18;
pub const MEMORYSTATUS_CMD_GET_PROCESS_IS_FREEZABLE: u32 = 19;
pub const MEMORYSTATUS_CMD_GET_AGGRESSIVE_JETSAM_LENIENT_MODE: u32 = 21;
pub const MEMORYSTATUS_CMD_GET_PROCESS_IS_FROZEN: u32 = 24;
pub const MEMORYSTATUS_CMD_MARK_PROCESS_COALITION_SWAPPABLE: u32 = 25;
pub const MEMORYSTATUS_CMD_GET_PROCESS_COALITION_IS_SWAPPABLE: u32 = 26;
pub const MEMORYSTATUS_CMD_CONVERT_MEMLIMIT_MB: u32 = 28;
pub const MEMORYSTATUS_CMD_GET_KILL_COUNTS: u32 = 37;
pub const MEMORYSTATUS_BUFFERSIZE_MAX: u64 = 65536;

// `thread_selfcounts` kinds
pub const THSC_CPI: u32 = 1;
pub const THSC_CPI_PER_PERF_LEVEL: u32 = 2;
pub const THSC_TIME_CPI: u32 = 3;
pub const THSC_TIME_CPI_PER_PERF_LEVEL: u32 = 4;
pub const THSC_TIME_ENERGY_CPI: u32 = 5;
pub const THSC_TIME_ENERGY_CPI_PER_PERF_LEVEL: u32 = 6;

// `audit` limits
pub const MAX_AUDIT_RECORD_SIZE: i32 = 1024 * 1024;

// `kauth` external lookup / identitysvc operations
pub const KAUTH_EXTLOOKUP_REGISTER: i32 = 0;
pub const KAUTH_GET_CACHE_SIZES: i32 = 1 << 3;
pub const KAUTH_SET_CACHE_SIZES: i32 = 1 << 4;
pub const KAUTH_CLEAR_CACHES: i32 = 1 << 5;

// `work_interval_ctl` operations
pub const WORK_INTERVAL_OPERATION_CREATE: u32 = 1;
pub const WORK_INTERVAL_OPERATION_CREATE2: u32 = 2;
pub const WORK_INTERVAL_OPERATION_SET_FLAGS: u32 = 3;
pub const WORK_INTERVAL_OPERATION_GET_FLAGS: u32 = 4;
pub const WORK_INTERVAL_OPERATION_SET_NAME: u32 = 5;
pub const WORK_INTERVAL_OPERATION_SET_WORKLOAD_ID: u32 = 6;
pub const WORK_INTERVAL_OPERATION_NOTIFY: u32 = 7;
