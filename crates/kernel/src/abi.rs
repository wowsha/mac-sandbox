//! Darwin arm64 ABI constants used by the kernel layer.
//!
//! Values are verified against the XNU reference tree pinned in
//! `docs/research/m2-abi-notes.md` (XNU `xnu-12377.121.6`): BSD syscall
//! numbers from `bsd/kern/syscalls.master`, Mach trap numbers from
//! `osfmk/kern/syscall_sw.c`, errno values from `bsd/sys/errno.h`, and
//! structure layouts from the matching headers. Only ABI facts live here.

// ---------------------------------------------------------------------------
// Syscall ABI
// ---------------------------------------------------------------------------

/// The trap instruction is `svc #0x80`; the number is read from the low 32
/// bits of `x16`.
pub const SVC_TRAP_NO: u32 = 0x80;

/// `x16 == 0x80000000` selects the platform trap (cthread get/set).
pub const PLATFORM_SYSCALL_TRAP_NO: u32 = 0x8000_0000;

/// Special negative "trap" numbers handled before the Mach trap table:
/// `x16 = -3` returns `mach_absolute_time()` in `x0`, `x16 = -4` returns
/// `mach_continuous_time()` in `x0`; neither uses the carry-flag convention.
pub const MACH_ARM_TRAP_ABSTIME: i32 = -3;
pub const MACH_ARM_TRAP_CONTTIME: i32 = -4;

/// Platform trap codes (in `x3`; payload in `x0` for code 2).
pub const PLATFORM_SYSCALL_SET_CTHREAD: u64 = 2;
pub const PLATFORM_SYSCALL_GET_CTHREAD: u64 = 3;

/// Guest arm64 page size (16 KiB): `vm_page_size` / `_COMM_PAGE_USER_PAGE_SHIFT_64 = 14`.
pub const GUEST_PAGE_SIZE: u64 = 0x4000;
pub const GUEST_PAGE_SHIFT: u32 = 14;

// ---------------------------------------------------------------------------
// BSD syscall numbers (subset implemented or referenced directly)
// ---------------------------------------------------------------------------

pub const SYS_EXIT: u16 = 1;
pub const SYS_FORK: u16 = 2;
pub const SYS_READ: u16 = 3;
pub const SYS_WRITE: u16 = 4;
pub const SYS_OPEN: u16 = 5;
pub const SYS_CLOSE: u16 = 6;
pub const SYS_CHDIR: u16 = 12;
pub const SYS_FCHDIR: u16 = 13;
pub const SYS_GETPID: u16 = 20;
pub const SYS_WAIT4: u16 = 7;
pub const SYS_EXECVE: u16 = 59;
pub const SYS_VFORK: u16 = 66;
pub const SYS_UMASK: u16 = 60;
pub const SYS_GETGROUPS: u16 = 79;
pub const SYS_SETGROUPS: u16 = 80;
pub const SYS_GETPGRP: u16 = 81;
pub const SYS_SETPGID: u16 = 82;
pub const SYS_SETPRIORITY: u16 = 96;
pub const SYS_GETPRIORITY: u16 = 100;
pub const SYS_SETSID: u16 = 147;
pub const SYS_GETPGID: u16 = 151;
pub const SYS_WAITID: u16 = 173;
pub const SYS_INITGROUPS: u16 = 243;
pub const SYS_POSIX_SPAWN: u16 = 244;
pub const SYS_GETSID: u16 = 310;
pub const SYS_MAC_EXECVE: u16 = 380;
pub const SYS_WAIT4_NOCANCEL: u16 = 400;
pub const SYS_WAITID_NOCANCEL: u16 = 416;
pub const SYS_SEMWAIT_SIGNAL: u16 = 334;
pub const SYS_SEMWAIT_SIGNAL_NOCANCEL: u16 = 423;
pub const SYS_UMASK_EXTENDED: u16 = 278;
pub const SYS_SETUID: u16 = 23;
pub const SYS_GETUID: u16 = 24;
pub const SYS_GETEUID: u16 = 25;
pub const SYS_ACCESS: u16 = 33;
pub const SYS_KILL: u16 = 37;
pub const SYS_GETPPID: u16 = 39;
pub const SYS_GETLOGIN: u16 = 49;
pub const SYS_SETLOGIN: u16 = 50;
pub const SYS_DUP: u16 = 41;
pub const SYS_PIPE: u16 = 42;
/// `__pipe2` (pipe-with-flags syscall used by recent libSystem/libcurl).
pub const SYS_PIPE2: u16 = 148;
pub const SYS_GETEGID: u16 = 43;
pub const SYS_SIGACTION: u16 = 46;
pub const SYS_GETGID: u16 = 47;
pub const SYS_SIGPROCMASK: u16 = 48;
pub const SYS_SIGPENDING: u16 = 52;
pub const SYS_SIGALTSTACK: u16 = 53;
pub const SYS_IOCTL: u16 = 54;
pub const SYS_READLINK: u16 = 58;
pub const SYS_MUNMAP: u16 = 73;
pub const SYS_MPROTECT: u16 = 74;
pub const SYS_MADVISE: u16 = 75;
pub const SYS_GETDTABLESIZE: u16 = 89;
pub const SYS_DUP2: u16 = 90;
pub const SYS_FCNTL: u16 = 92;
pub const SYS_SELECT: u16 = 93;
pub const SYS_FSYNC: u16 = 95;
pub const SYS_SOCKET: u16 = 97;
pub const SYS_SETSOCKOPT: u16 = 105;
pub const SYS_GETSOCKOPT: u16 = 118;
pub const SYS_SHUTDOWN: u16 = 134;
pub const SYS_SOCKETPAIR: u16 = 135;
pub const SYS_MSYNC: u16 = 65;
pub const SYS_MINCORE: u16 = 78;
pub const SYS_MSYNC_NOCANCEL: u16 = 405;
pub const SYS_SELECT_NOCANCEL: u16 = 407;
pub const SYS_POLL: u16 = 230;
pub const SYS_POLL_NOCANCEL: u16 = 417;
pub const SYS_PSELECT: u16 = 394;
pub const SYS_PSELECT_NOCANCEL: u16 = 395;
pub const SYS_FTRUNCATE: u16 = 201;
pub const SYS_SHM_OPEN: u16 = 266;
pub const SYS_SHM_UNLINK: u16 = 267;
pub const SYS_GETTIMEOFDAY: u16 = 116;
pub const SYS_GETRUSAGE: u16 = 117;
pub const SYS_SETREUID: u16 = 126;
pub const SYS_SETREGID: u16 = 127;
pub const SYS_PREAD: u16 = 153;
pub const SYS_CSOPS: u16 = 169;
pub const SYS_CSOPS_AUDITTOKEN: u16 = 170;
pub const SYS_CSRCTL: u16 = 483;
pub const SYS_KDEBUG_TRACE_STRING: u16 = 178;
pub const SYS_KDEBUG_TRACE64: u16 = 179;
pub const SYS_KDEBUG_TRACE: u16 = 180;
pub const SYS_SETGID: u16 = 181;
pub const SYS_SETEGID: u16 = 182;
pub const SYS_SETEUID: u16 = 183;
pub const SYS_SIGRETURN: u16 = 184;
pub const SYS_STAT: u16 = 188;
pub const SYS_FSTAT: u16 = 189;
pub const SYS_LSTAT: u16 = 190;
pub const SYS_GETRLIMIT: u16 = 194;
pub const SYS_SETRLIMIT: u16 = 195;
pub const SYS_GETDIRENTRIES: u16 = 196;
pub const SYS_MMAP: u16 = 197;
pub const SYS_LSEEK: u16 = 199;
pub const SYS_SYSCTL: u16 = 202;
pub const SYS_SYSCTLBYNAME: u16 = 274;
pub const SYS_SHARED_REGION_CHECK_NP: u16 = 294;
pub const SYS_ISSETUGID: u16 = 327;
pub const SYS_PTHREAD_KILL: u16 = 328;
pub const SYS_PTHREAD_SIGMASK: u16 = 329;
pub const SYS_PROC_INFO: u16 = 336;
pub const SYS_IOPOLICYSYS: u16 = 322;
pub const SYS_STAT64: u16 = 338;
pub const SYS_FSTAT64: u16 = 339;
pub const SYS_LSTAT64: u16 = 340;
pub const SYS_GETDIRENTRIES64: u16 = 344;
pub const SYS_PTHREAD_CHDIR: u16 = 348;
pub const SYS_PTHREAD_FCHDIR: u16 = 349;
pub const SYS_BSDTHREAD_REGISTER: u16 = 366;
pub const SYS_THREAD_SELFID: u16 = 372;
pub const SYS_READ_NOCANCEL: u16 = 396;
pub const SYS_WRITE_NOCANCEL: u16 = 397;
pub const SYS_OPEN_NOCANCEL: u16 = 398;
pub const SYS_CLOSE_NOCANCEL: u16 = 399;
pub const SYS_FCNTL_NOCANCEL: u16 = 406;
pub const SYS_FSYNC_NOCANCEL: u16 = 408;
pub const SYS_PREAD_NOCANCEL: u16 = 414;
pub const SYS_OPENAT: u16 = 463;
pub const SYS_OPENAT_NOCANCEL: u16 = 464;
pub const SYS_FACCESSAT: u16 = 466;
pub const SYS_FSTATAT: u16 = 469;
pub const SYS_FSTATAT64: u16 = 470;
pub const SYS_STAT_EXTENDED: u16 = 279;
pub const SYS_LSTAT_EXTENDED: u16 = 280;
pub const SYS_FSTAT_EXTENDED: u16 = 281;
pub const SYS_STAT64_EXTENDED: u16 = 341;
pub const SYS_LSTAT64_EXTENDED: u16 = 342;
pub const SYS_FSTAT64_EXTENDED: u16 = 343;
pub const SYS_GETXATTR: u16 = 234;
pub const SYS_FGETXATTR: u16 = 235;
pub const SYS_SETXATTR: u16 = 236;
pub const SYS_FSETXATTR: u16 = 237;
pub const SYS_REMOVEXATTR: u16 = 238;
pub const SYS_FREMOVEXATTR: u16 = 239;
pub const SYS_LISTXATTR: u16 = 240;
pub const SYS_FLISTXATTR: u16 = 241;
pub const SYS_READV: u16 = 120;
pub const SYS_WRITEV: u16 = 121;
pub const SYS_READV_NOCANCEL: u16 = 411;
pub const SYS_WRITEV_NOCANCEL: u16 = 412;
pub const SYS_PREADV: u16 = 540;
pub const SYS_PWRITEV: u16 = 541;
pub const SYS_PREADV_NOCANCEL: u16 = 542;
pub const SYS_PWRITEV_NOCANCEL: u16 = 543;
pub const SYS_READLINKAT: u16 = 473;
pub const SYS_BSDTHREAD_CTL: u16 = 478;
pub const SYS_THREAD_SELFUSAGE: u16 = 482;
pub const SYS_THREAD_SELFCOUNTS: u16 = 186;
pub const SYS_PTHREAD_MARKCANCEL: u16 = 332;
pub const SYS_PTHREAD_CANCELED: u16 = 333;
pub const SYS_BSDTHREAD_CREATE: u16 = 360;
pub const SYS_BSDTHREAD_TERMINATE: u16 = 361;
pub const SYS_WORKQ_OPEN: u16 = 367;
pub const SYS_WORKQ_KERNRETURN: u16 = 368;
pub const SYS_GETENTROPY: u16 = 500;
pub const SYS_TERMINATE_WITH_PAYLOAD: u16 = 520;
pub const SYS_ABORT_WITH_PAYLOAD: u16 = 521;
pub const SYS_OS_FAULT_WITH_PAYLOAD: u16 = 529;
pub const SYS_MACH_BRIDGE_REMOTE_TIME: u16 = 531;
pub const SYS_LOG_DATA: u16 = 533;
pub const SYS_MEMORYSTATUS_AVAILABLE_MEMORY: u16 = 534;
pub const SYS_OBJC_BP_ASSIST_CFG_NP: u16 = 535;
pub const SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP: u16 = 536;
pub const SYS_UNMOUNT: u16 = 159;
pub const SYS_MOUNT: u16 = 167;
pub const SYS_FSTATFS64: u16 = 346;
pub const SYS_GETATTRLISTBULK: u16 = 461;
pub const SYS_FSCTL: u16 = 242;
pub const SYS_FFSCTL: u16 = 245;
pub const SYS_MAP_WITH_LINKING_NP: u16 = 550;
pub const SYS_RECORD_SYSTEM_EVENT: u16 = 552;
/// `record_system_event(552)` string limits (`bsd/sys/event_log.h`).
pub const SYSTEM_EVENT_EVENT_MAX: usize = 64;
pub const SYSTEM_EVENT_PAYLOAD_MAX: usize = 96;

// -- network-capable BSD syscalls (Darwin numbers). The socket layer is not
//    implemented yet; while `Policy::network` is false these are refused with
//    EPERM, otherwise they fall through to the unimplemented (ENOSYS) path.
pub const SYS_RECVMSG: u16 = 27;
pub const SYS_SENDMSG: u16 = 28;
pub const SYS_RECVFROM: u16 = 29;
pub const SYS_ACCEPT: u16 = 30;
pub const SYS_GETPEERNAME: u16 = 31;
pub const SYS_GETSOCKNAME: u16 = 32;
pub const SYS_CONNECT: u16 = 98;
pub const SYS_BIND: u16 = 104;
pub const SYS_LISTEN: u16 = 106;
pub const SYS_SENDTO: u16 = 133;
pub const SYS_SENDMSG_NOCANCEL: u16 = 402;
pub const SYS_RECVMSG_NOCANCEL: u16 = 401;
pub const SYS_RECVFROM_NOCANCEL: u16 = 403;
pub const SYS_ACCEPT_NOCANCEL: u16 = 404;
pub const SYS_CONNECT_NOCANCEL: u16 = 409;
pub const SYS_SENDTO_NOCANCEL: u16 = 413;
pub const SYS_PID_SHUTDOWN_SOCKETS: u16 = 436;
pub const SYS_CONNECTX: u16 = 447;
pub const SYS_DISCONNECTX: u16 = 448;
pub const SYS_PEELOFF: u16 = 449;
pub const SYS_SOCKET_DELEGATE: u16 = 450;
pub const SYS_RECVMSG_X: u16 = 480;
pub const SYS_SENDMSG_X: u16 = 481;

/// Every BSD syscall that requires `Capability::Network`.
pub const NETWORK_SYSCALLS: &[u16] = &[
    SYS_RECVMSG,
    SYS_SENDMSG,
    SYS_RECVFROM,
    SYS_ACCEPT,
    SYS_GETPEERNAME,
    SYS_GETSOCKNAME,
    SYS_SOCKET,
    SYS_CONNECT,
    SYS_BIND,
    SYS_SETSOCKOPT,
    SYS_LISTEN,
    SYS_GETSOCKOPT,
    SYS_SENDTO,
    SYS_SHUTDOWN,
    SYS_SOCKETPAIR,
    SYS_RECVMSG_NOCANCEL,
    SYS_SENDMSG_NOCANCEL,
    SYS_RECVFROM_NOCANCEL,
    SYS_ACCEPT_NOCANCEL,
    SYS_CONNECT_NOCANCEL,
    SYS_SENDTO_NOCANCEL,
    SYS_PID_SHUTDOWN_SOCKETS,
    SYS_CONNECTX,
    SYS_DISCONNECTX,
    SYS_PEELOFF,
    SYS_SOCKET_DELEGATE,
    SYS_RECVMSG_X,
    SYS_SENDMSG_X,
];

/// True when `number` is a network-capable BSD syscall.
pub fn is_network_syscall(number: u16) -> bool {
    NETWORK_SYSCALLS.contains(&number)
}

// Additional BSD syscall numbers used by the fs / process-info families.
pub const SYS_CROSSARCH_TRAP: u16 = 38;
pub const SYS_UNLINK: u16 = 10;
pub const SYS_LINK: u16 = 9;
pub const SYS_SYMLINK: u16 = 57;
pub const SYS_CHMOD: u16 = 15;
pub const SYS_CHOWN: u16 = 16;
pub const SYS_MKNOD: u16 = 14;
pub const SYS_CHFLAGS: u16 = 34;
pub const SYS_FCHFLAGS: u16 = 35;
/// `fchflagsat(int fd, const char *path, uint32_t flags, int atflags)`
/// (newer Darwin userland syscall number; previously reserved nosys).
pub const SYS_FCHFLAGSAT: u16 = 214;
pub const SYS_RENAME: u16 = 128;
pub const SYS_MKFIFO: u16 = 132;
pub const SYS_MKDIR: u16 = 136;
pub const SYS_RMDIR: u16 = 137;
pub const SYS_UTIMES: u16 = 138;
pub const SYS_FUTIMES: u16 = 139;
pub const SYS_SETITIMER: u16 = 83;
pub const SYS_GETITIMER: u16 = 86;
pub const SYS_FCHMOD: u16 = 124;
pub const SYS_FCHOWN: u16 = 123;
pub const SYS_TRUNCATE: u16 = 200;
pub const SYS_GETATTRLIST: u16 = 220;
pub const SYS_SETATTRLIST: u16 = 221;
pub const SYS_FGETATTRLIST: u16 = 228;
pub const SYS_FSETATTRLIST: u16 = 229;
pub const SYS_LCHOWN: u16 = 364;
pub const SYS_FSGETPATH: u16 = 427;
pub const SYS_RENAMEAT: u16 = 465;
pub const SYS_FCHMODAT: u16 = 467;
pub const SYS_FCHOWNAT: u16 = 468;
pub const SYS_LINKAT: u16 = 471;
pub const SYS_UNLINKAT: u16 = 472;
pub const SYS_SYMLINKAT: u16 = 474;
pub const SYS_MKDIRAT: u16 = 475;
pub const SYS_GETATTRLISTAT: u16 = 476;
pub const SYS_RENAMEATX_NP: u16 = 488;
pub const SYS_SETATTRLISTAT: u16 = 524;
pub const SYS_MKFIFOAT: u16 = 553;
pub const SYS_MKNODAT: u16 = 554;
pub const SYS_MAC_SYSCALL: u16 = 381;
pub const SYS_PROC_INFO_EXTENDED_ID: u16 = 545;
pub const SYS_GETFSSTAT: u16 = 18;
pub const SYS_SYNC: u16 = 36;
pub const SYS_REVOKE: u16 = 56;
pub const SYS_FLOCK: u16 = 131;
pub const SYS_STATFS: u16 = 157;
pub const SYS_FSTATFS: u16 = 158;
pub const SYS_FUNMOUNT: u16 = 164;
pub const SYS_GETFH: u16 = 161;
pub const SYS_FDATASYNC: u16 = 187;
pub const SYS_PATHCONF: u16 = 191;
pub const SYS_FPATHCONF: u16 = 192;
pub const SYS_UNDELETE: u16 = 205;
pub const SYS_EXCHANGEDATA: u16 = 223;
pub const SYS_SEARCHFS: u16 = 225;
pub const SYS_COPYFILE: u16 = 227;
pub const SYS_GETDIRENTRIESATTR: u16 = 222;
pub const SYS_FHOPEN: u16 = 248;
pub const SYS_SENDFILE: u16 = 337;
pub const SYS_STATFS64: u16 = 345;
pub const SYS_GETFSSTAT64: u16 = 347;
pub const SYS_CLONEFILEAT: u16 = 462;
pub const SYS_OPENBYID_NP: u16 = 479;
pub const SYS_FCLONEFILEAT: u16 = 517;
pub const SYS_FREADLINK: u16 = 551;

// ---------------------------------------------------------------------------
// Mach trap numbers (positive N; guest passes x16 = -N)
// ---------------------------------------------------------------------------

pub const MACH_VM_ALLOCATE: u32 = 10;
pub const MACH_VM_PURGABLE_CONTROL: u32 = 11;
pub const MACH_VM_DEALLOCATE: u32 = 12;
pub const MACH_VM_PROTECT: u32 = 14;
pub const MACH_VM_MAP: u32 = 15;
pub const MACH_PORT_ALLOCATE: u32 = 16;
pub const MACH_PORT_DEALLOCATE: u32 = 18;
pub const MACH_PORT_MOD_REFS: u32 = 19;
pub const MACH_PORT_MOVE_MEMBER: u32 = 20;
pub const MACH_PORT_INSERT_RIGHT: u32 = 21;
pub const MACH_PORT_INSERT_MEMBER: u32 = 22;
pub const MACH_PORT_EXTRACT_MEMBER: u32 = 23;
pub const MACH_PORT_CONSTRUCT: u32 = 24;
pub const MACH_PORT_DESTRUCT: u32 = 25;
pub const MACH_REPLY_PORT: u32 = 26;
pub const MACH_THREAD_SELF: u32 = 27;
pub const MACH_TASK_SELF: u32 = 28;
pub const MACH_HOST_SELF: u32 = 29;
pub const MACH_MSG_TRAP: u32 = 31;
pub const MACH_MSG_OVERWRITE_TRAP: u32 = 32;
pub const MACH_SEMAPHORE_SIGNAL: u32 = 33;
pub const MACH_SEMAPHORE_SIGNAL_ALL: u32 = 34;
pub const MACH_SEMAPHORE_SIGNAL_THREAD: u32 = 35;
pub const MACH_SEMAPHORE_WAIT: u32 = 36;
pub const MACH_SEMAPHORE_WAIT_SIGNAL: u32 = 37;
pub const MACH_SEMAPHORE_TIMEDWAIT: u32 = 38;
pub const MACH_SEMAPHORE_TIMEDWAIT_SIGNAL: u32 = 39;
pub const MACH_PORT_GET_ATTRIBUTES: u32 = 40;
pub const MACH_PORT_GUARD: u32 = 41;
pub const MACH_PORT_UNGUARD: u32 = 42;
pub const MACH_GENERATE_ACTIVITY_ID: u32 = 43;
pub const MACH_TASK_NAME_FOR_PID: u32 = 44;
pub const MACH_TASK_FOR_PID: u32 = 45;
pub const MACH_PID_FOR_TASK: u32 = 46;
pub const MACH_MSG2_TRAP: u32 = 47;
pub const MACH_THREAD_GET_SPECIAL_REPLY_PORT: u32 = 50;
/// `macx_triggers` (51): VM swap compaction triggers from launchd.
pub const MACH_MACX_TRIGGERS: u32 = 51;
pub const MACH_PFZ_EXIT: u32 = 58;
/// `macx_triggers` Mach trap (swap compaction enable/disable).
pub const MACH_SWTCH_PRI: u32 = 59;
pub const MACH_SWTCH: u32 = 60;
pub const MACH_THREAD_SWITCH: u32 = 61;
pub const MACH_CLOCK_SLEEP_TRAP: u32 = 62;
pub const MACH_HOST_CREATE_VOUCHER: u32 = 70;
pub const MACH_VOUCHER_EXTRACT_ATTR_RECIPE: u32 = 72;
pub const MACH_EXCLAVES_CTL: u32 = 88;
/// Notification message id for a dead send/send-once right.
pub const MACH_NOTIFY_PORT_DESTROYED: i32 = 0x45;
pub const MACH_NOTIFY_NO_SENDERS: i32 = 0x46;
pub const MACH_NOTIFY_SEND_ONCE: i32 = 0x47;
pub const MACH_NOTIFY_DEAD_NAME: i32 = 0x48;

pub const MACH_PORT_TYPE: u32 = 76;
pub const MACH_PORT_REQUEST_NOTIFICATION: u32 = 77;
pub const MACH_TIMEBASE_INFO: u32 = 89;
pub const MACH_EXCLAVES_CTL_TRAP: u32 = 88;
pub const MACH_WAIT_UNTIL: u32 = 90;
pub const MACH_MK_TIMER_CREATE: u32 = 91;
pub const MACH_MK_TIMER_DESTROY: u32 = 92;
pub const MACH_MK_TIMER_ARM: u32 = 93;
pub const MACH_MK_TIMER_CANCEL: u32 = 94;
pub const MACH_MK_TIMER_ARM_LEEWAY: u32 = 95;
pub const MACH_IOKIT_USER_CLIENT: u32 = 100;

// ---------------------------------------------------------------------------
// errno values (bsd/sys/errno.h)
// ---------------------------------------------------------------------------

pub const EPERM: u64 = 1;
pub const ENOENT: u64 = 2;
pub const ESRCH: u64 = 3;
pub const EINTR: u64 = 4;
pub const EIO: u64 = 5;
pub const ENXIO: u64 = 6;
pub const E2BIG: u64 = 7;
pub const EBADF: u64 = 9;
pub const ECHILD: u64 = 10;
pub const EDEADLK: u64 = 11;
pub const ENOMEM: u64 = 12;
pub const EACCES: u64 = 13;
pub const EFAULT: u64 = 14;
pub const EBUSY: u64 = 16;
pub const EEXIST: u64 = 17;
pub const EXDEV: u64 = 18;
pub const ENODEV: u64 = 19;
pub const ENOTDIR: u64 = 20;
pub const EISDIR: u64 = 21;
pub const EINVAL: u64 = 22;
pub const ENFILE: u64 = 23;
pub const EMFILE: u64 = 24;
pub const ENOTTY: u64 = 25;
pub const EFBIG: u64 = 27;
pub const ENOSPC: u64 = 28;
pub const ESPIPE: u64 = 29;
pub const EROFS: u64 = 30;
pub const EMLINK: u64 = 31;
pub const EPIPE: u64 = 32;
pub const ENOTSOCK: u64 = 38;
pub const EDESTADDRREQ: u64 = 39;
pub const ERANGE: u64 = 34;
pub const EAGAIN: u64 = 35;
pub const EINPROGRESS: u64 = 36;
pub const EALREADY: u64 = 37;
pub const EMSGSIZE: u64 = 40;
pub const EPROTOTYPE: u64 = 41;
pub const ENOPROTOOPT: u64 = 42;
pub const EPROTONOSUPPORT: u64 = 43;
pub const ESOCKTNOSUPPORT: u64 = 44;
pub const ENOTSUP: u64 = 45;
pub const EAFNOSUPPORT: u64 = 47;
pub const EADDRINUSE: u64 = 48;
pub const EADDRNOTAVAIL: u64 = 49;
pub const ENETUNREACH: u64 = 51;
pub const ECONNRESET: u64 = 54;
pub const ENOBUFS: u64 = 55;
pub const EISCONN: u64 = 56;
pub const ENOTCONN: u64 = 57;
pub const ESHUTDOWN: u64 = 58;
pub const ECONNREFUSED: u64 = 61;
pub const ETIMEDOUT: u64 = 60;
pub const ELOOP: u64 = 62;
pub const ENAMETOOLONG: u64 = 63;
pub const EHOSTUNREACH: u64 = 65;
pub const ENOTEMPTY: u64 = 66;
pub const ENOSYS: u64 = 78;
pub const EOVERFLOW: u64 = 84;
pub const ECANCELED: u64 = 89;
pub const ENOATTR: u64 = 93;
pub const EOPNOTSUPP: u64 = 102;
pub const ENOPOLICY: u64 = 103;

/// Human-readable name for an errno value (for tracing only).
pub fn errno_name(errno: u64) -> &'static str {
    match errno {
        EPERM => "EPERM",
        ENOENT => "ENOENT",
        ESRCH => "ESRCH",
        EINTR => "EINTR",
        EIO => "EIO",
        ENXIO => "ENXIO",
        E2BIG => "E2BIG",
        EBADF => "EBADF",
        ECHILD => "ECHILD",
        EDEADLK => "EDEADLK",
        ENOMEM => "ENOMEM",
        EACCES => "EACCES",
        EFAULT => "EFAULT",
        EBUSY => "EBUSY",
        EEXIST => "EEXIST",
        ENODEV => "ENODEV",
        EXDEV => "EXDEV",
        ENOTDIR => "ENOTDIR",
        EISDIR => "EISDIR",
        EINVAL => "EINVAL",
        ENFILE => "ENFILE",
        EMFILE => "EMFILE",
        ENOTTY => "ENOTTY",
        EFBIG => "EFBIG",
        ENOSPC => "ENOSPC",
        ESPIPE => "ESPIPE",
        EROFS => "EROFS",
        EMLINK => "EMLINK",
        EPIPE => "EPIPE",
        EDOM => "EDOM",
        ENOTSOCK => "ENOTSOCK",
        ERANGE => "ERANGE",
        EAGAIN => "EAGAIN",
        EINPROGRESS => "EINPROGRESS",
        EALREADY => "EALREADY",
        EMSGSIZE => "EMSGSIZE",
        EPROTOTYPE => "EPROTOTYPE",
        ENOPROTOOPT => "ENOPROTOOPT",
        EPROTONOSUPPORT => "EPROTONOSUPPORT",
        ESOCKTNOSUPPORT => "ESOCKTNOSUPPORT",
        ENOTSUP => "ENOTSUP",
        EAFNOSUPPORT => "EAFNOSUPPORT",
        EISCONN => "EISCONN",
        ENOTCONN => "ENOTCONN",
        ESHUTDOWN => "ESHUTDOWN",
        ECONNREFUSED => "ECONNREFUSED",
        ETIMEDOUT => "ETIMEDOUT",
        ELOOP => "ELOOP",
        ENAMETOOLONG => "ENAMETOOLONG",
        ENOTEMPTY => "ENOTEMPTY",
        ESTALE => "ESTALE",
        ENOSYS => "ENOSYS",
        EOVERFLOW => "EOVERFLOW",
        ECANCELED => "ECANCELED",
        ENOATTR => "ENOATTR",
        EOPNOTSUPP => "EOPNOTSUPP",
        ENOPOLICY => "ENOPOLICY",
        EOWNERDEAD => "EOWNERDEAD",
        _ => "?",
    }
}

// ---------------------------------------------------------------------------
// kern_return_t (osfmk/mach/kern_return.h)
// ---------------------------------------------------------------------------

pub const KERN_SUCCESS: u64 = 0;
pub const KERN_INVALID_ADDRESS: u64 = 1;
pub const KERN_PROTECTION_FAILURE: u64 = 2;
pub const KERN_NO_SPACE: u64 = 3;
pub const KERN_INVALID_ARGUMENT: u64 = 4;
pub const KERN_FAILURE: u64 = 5;
pub const KERN_RESOURCE_SHORTAGE: u64 = 6;
pub const KERN_ALREADY_IN_SET: u64 = 11;
pub const KERN_NOT_IN_SET: u64 = 12;
pub const KERN_NAME_EXISTS: u64 = 13;
pub const KERN_ABORTED: u64 = 14;
pub const KERN_INVALID_NAME: u64 = 15;
pub const KERN_INVALID_TASK: u64 = 16;
pub const KERN_INVALID_RIGHT: u64 = 17;
pub const KERN_INVALID_VALUE: u64 = 18;
pub const KERN_UREFS_OVERFLOW: u64 = 19;
pub const KERN_INVALID_CAPABILITY: u64 = 20;
pub const KERN_RIGHT_EXISTS: u64 = 21;
pub const KERN_INVALID_POLICY: u64 = 28;
pub const KERN_TERMINATED: u64 = 37;
pub const KERN_NOT_SUPPORTED: u64 = 46;
pub const KERN_DENIED: u64 = 53;

/// `thread_policy_set/get` flavor numbers (mach/thread_policy.h).
pub const THREAD_STANDARD_POLICY: u32 = 1;
pub const THREAD_EXTENDED_POLICY: u32 = 1;
pub const THREAD_TIME_CONSTRAINT_POLICY: u32 = 2;
pub const THREAD_PRECEDENCE_POLICY: u32 = 3;
pub const THREAD_AFFINITY_POLICY: u32 = 4;
pub const THREAD_BACKGROUND_POLICY: u32 = 5;
pub const THREAD_POLICY_STATE: u32 = 6;
pub const THREAD_LATENCY_QOS_POLICY: u32 = 7;
pub const THREAD_THROUGHPUT_QOS_POLICY: u32 = 8;
pub const THREAD_QOS_POLICY: u32 = 9;
pub const THREAD_TIME_CONSTRAINT_WITH_PRIORITY_POLICY: u32 = 10;
pub const THREAD_REQUESTED_STATE_POLICY: u32 = 11;

pub const POLICY_TIMESHARE: i32 = 1;
pub const POLICY_RR: i32 = 2;
pub const POLICY_FIFO: i32 = 4;

/// Thread QoS tiers (mach/thread_policy_private.h).
pub const THREAD_QOS_UNSPECIFIED: u8 = 0;
pub const THREAD_QOS_MAINTENANCE: u8 = 1;
pub const THREAD_QOS_BACKGROUND: u8 = 2;
pub const THREAD_QOS_UTILITY: u8 = 3;
pub const THREAD_QOS_LEGACY: u8 = 4;
pub const THREAD_QOS_USER_INITIATED: u8 = 5;
pub const THREAD_QOS_USER_INTERACTIVE: u8 = 6;
pub const THREAD_QOS_LAST: u8 = 7;
pub const THREAD_QOS_MIN_TIER_IMPORTANCE: i32 = -15;

/// `thread_info` flavors (mach/thread_info.h).
pub const THREAD_BASIC_INFO: u32 = 3;
pub const THREAD_IDENTIFIER_INFO: u32 = 4;
pub const THREAD_EXTENDED_INFO: u32 = 5;
pub const THREAD_DEBUG_INFO_INTERNAL: u32 = 6;
pub const THREAD_SCHED_TIMESHARE_INFO: u32 = 10;
pub const THREAD_SCHED_RR_INFO: u32 = 11;
pub const THREAD_SCHED_FIFO_INFO: u32 = 12;

/// ARM thread state flavors (mach/arm/thread_status.h).
pub const ARM_THREAD_STATE: u32 = 1;
pub const ARM_EXCEPTION_STATE: u32 = 3;
pub const ARM_THREAD_STATE64: u32 = 6;
pub const ARM_EXCEPTION_STATE64: u32 = 7;
pub const ARM_DEBUG_STATE64: u32 = 15;
pub const ARM_NEON_STATE64: u32 = 17;

/// `pthread_priority_t` encoding (bsd/pthread/priority_private.h).
pub const PTHREAD_PRIORITY_OVERCOMMIT_FLAG: u32 = 0x8000_0000;
pub const PTHREAD_PRIORITY_SCHED_PRI_FLAG: u32 = 0x2000_0000;
pub const PTHREAD_PRIORITY_COOPERATIVE_FLAG: u32 = 0x0800_0000;
pub const PTHREAD_PRIORITY_FALLBACK_FLAG: u32 = 0x0400_0000;
pub const PTHREAD_PRIORITY_EVENT_MANAGER_FLAG: u32 = 0x0200_0000;
pub const PTHREAD_PRIORITY_NEEDS_UNBIND_FLAG: u32 = 0x0100_0000;
pub const PTHREAD_PRIORITY_FLAGS_MASK: u32 = 0xff00_0000;
pub const PTHREAD_PRIORITY_SCHED_PRI_MASK: u32 = 0x0000_ffff;
pub const PTHREAD_PRIORITY_QOS_CLASS_MASK: u32 = 0x003f_ff00;
pub const PTHREAD_PRIORITY_VALID_QOS_CLASS_MASK: u32 = 0x0000_3f00;
pub const PTHREAD_PRIORITY_QOS_CLASS_SHIFT: u32 = 8;
pub const PTHREAD_PRIORITY_PRIORITY_MASK: u32 = 0x0000_00ff;

/// `bsdthread_create` start flags (bsd/sys/pthread_shims.h).
pub const PTHREAD_START_CUSTOM: u32 = 0x0100_0000;
pub const PTHREAD_START_SETSCHED: u32 = 0x0200_0000;
pub const PTHREAD_START_QOSCLASS: u32 = 0x0800_0000;
pub const PTHREAD_START_TSD_BASE_SET: u32 = 0x1000_0000;
pub const PTHREAD_START_SUSPENDED: u32 = 0x2000_0000;
pub const PTHREAD_START_QOSCLASS_MASK: u32 = 0x00ff_ffff;
pub const PTHREAD_START_POLICY_BITSHIFT: u32 = 16;
pub const PTHREAD_START_POLICY_MASK: u32 = 0xff;
pub const PTHREAD_START_IMPORTANCE_MASK: u32 = 0xffff;

/// Feature bits returned by `bsdthread_register`.
pub const PTHREAD_FEATURE_DISPATCHFUNC: u32 = 0x01;
pub const PTHREAD_FEATURE_FINEPRIO: u32 = 0x02;
pub const PTHREAD_FEATURE_BSDTHREADCTL: u32 = 0x04;
pub const PTHREAD_FEATURE_SETSELF: u32 = 0x08;
pub const PTHREAD_FEATURE_QOS_MAINTENANCE: u32 = 0x10;
pub const PTHREAD_FEATURE_KEVENT: u32 = 0x40;
pub const PTHREAD_FEATURE_WORKLOOP: u32 = 0x80;
pub const PTHREAD_FEATURE_COOPERATIVE_WORKQ: u32 = 0x100;
pub const PTHREAD_FEATURE_QOS_DEFAULT: u32 = 0x4000_0000;
pub const PTHREAD_FEATURE_SUPPORTED: u32 = PTHREAD_FEATURE_DISPATCHFUNC
    | PTHREAD_FEATURE_FINEPRIO
    | PTHREAD_FEATURE_BSDTHREADCTL
    | PTHREAD_FEATURE_SETSELF
    | PTHREAD_FEATURE_QOS_MAINTENANCE
    | PTHREAD_FEATURE_KEVENT
    | PTHREAD_FEATURE_WORKLOOP
    | PTHREAD_FEATURE_COOPERATIVE_WORKQ
    | PTHREAD_FEATURE_QOS_DEFAULT;

/// `workq_kernreturn` operations (bsd/pthread/workqueue_syscalls.h).
pub const WQOPS_THREAD_RETURN: u32 = 0x004;
pub const WQOPS_QUEUE_NEWSPISUPP: u32 = 0x010;
pub const WQOPS_QUEUE_REQTHREADS: u32 = 0x020;
pub const WQOPS_QUEUE_REQTHREADS2: u32 = 0x030;
pub const WQOPS_THREAD_KEVENT_RETURN: u32 = 0x040;
pub const WQOPS_SET_EVENT_MANAGER_PRIORITY: u32 = 0x080;
pub const WQOPS_THREAD_WORKLOOP_RETURN: u32 = 0x100;
pub const WQOPS_SHOULD_NARROW: u32 = 0x200;
pub const WQOPS_SETUP_DISPATCH: u32 = 0x400;

/// Worker upcall flags returned to `_pthread_wqthread`.
pub const WQ_FLAG_THREAD_PRIO_SCHED: u32 = 0x0000_8000;
pub const WQ_FLAG_THREAD_PRIO_QOS: u32 = 0x0000_4000;
pub const WQ_FLAG_THREAD_PRIO_MASK: u32 = 0x0000_0fff;
pub const WQ_FLAG_THREAD_OVERCOMMIT: u32 = 0x0001_0000;
pub const WQ_FLAG_THREAD_REUSE: u32 = 0x0002_0000;
pub const WQ_FLAG_THREAD_NEWSPI: u32 = 0x0004_0000;
pub const WQ_FLAG_THREAD_KEVENT: u32 = 0x0008_0000;
pub const WQ_FLAG_THREAD_EVENT_MANAGER: u32 = 0x0010_0000;
pub const WQ_FLAG_THREAD_TSD_BASE_SET: u32 = 0x0020_0000;
pub const WQ_FLAG_THREAD_WORKLOOP: u32 = 0x0040_0000;
pub const WQ_FLAG_THREAD_OUTSIDEQOS: u32 = 0x0080_0000;
pub const WQ_FLAG_THREAD_COOPERATIVE: u32 = 0x0100_0000;

/// Workqueue limits (bsd/pthread/workqueue_internal.h).
pub const WORKQUEUE_MAXTHREADS: u32 = 512;
pub const WORKQ_KEVENT_LIST_LEN: usize = 16;
pub const WORKQ_KEVENT_DATA_SIZE: usize = 32 * 1024;
pub const WORKQ_THREAD_QOS_MIN: u8 = THREAD_QOS_MAINTENANCE;
pub const WORKQ_THREAD_QOS_MAX: u8 = THREAD_QOS_LAST;
pub const WORKQ_THREAD_QOS_MANAGER: u8 = 8;
pub const WORKQ_NUM_QOS_BUCKETS: usize = 6;

/// Human-readable name for a `kern_return_t` value (for tracing only).
pub fn kern_return_name(kr: u64) -> &'static str {
    match kr {
        KERN_SUCCESS => "KERN_SUCCESS",
        KERN_INVALID_ADDRESS => "KERN_INVALID_ADDRESS",
        KERN_PROTECTION_FAILURE => "KERN_PROTECTION_FAILURE",
        KERN_NO_SPACE => "KERN_NO_SPACE",
        KERN_INVALID_ARGUMENT => "KERN_INVALID_ARGUMENT",
        KERN_FAILURE => "KERN_FAILURE",
        KERN_RESOURCE_SHORTAGE => "KERN_RESOURCE_SHORTAGE",
        KERN_ALREADY_IN_SET => "KERN_ALREADY_IN_SET",
        KERN_NOT_IN_SET => "KERN_NOT_IN_SET",
        KERN_NAME_EXISTS => "KERN_NAME_EXISTS",
        KERN_ABORTED => "KERN_ABORTED",
        KERN_INVALID_NAME => "KERN_INVALID_NAME",
        KERN_INVALID_TASK => "KERN_INVALID_TASK",
        KERN_INVALID_RIGHT => "KERN_INVALID_RIGHT",
        KERN_INVALID_VALUE => "KERN_INVALID_VALUE",
        KERN_UREFS_OVERFLOW => "KERN_UREFS_OVERFLOW",
        KERN_INVALID_CAPABILITY => "KERN_INVALID_CAPABILITY",
        KERN_RIGHT_EXISTS => "KERN_RIGHT_EXISTS",
        KERN_INVALID_POLICY => "KERN_INVALID_POLICY",
        KERN_TERMINATED => "KERN_TERMINATED",
        KERN_NOT_WAITING => "KERN_NOT_WAITING",
        KERN_OPERATION_TIMED_OUT => "KERN_OPERATION_TIMED_OUT",
        KERN_NOT_SUPPORTED => "KERN_NOT_SUPPORTED",
        KERN_DENIED => "KERN_DENIED",
        _ => "?",
    }
}

// ---------------------------------------------------------------------------
// Mach VM constants
// ---------------------------------------------------------------------------

pub const VM_PROT_NONE: u32 = 0;
pub const VM_PROT_READ: u32 = 1;
pub const VM_PROT_WRITE: u32 = 2;
pub const VM_PROT_EXECUTE: u32 = 4;
pub const VM_PROT_IS_MASK: u32 = 0x40;

/// `mach_make_memory_entry_64` permission-word flags (`mach/memory_object_types.h`).
pub const MAP_MEM_PROT_MASK: u32 = 0xFF;
pub const MAP_MEM_LEDGER_TAGGED: u32 = 0x002000;
pub const MAP_MEM_PURGABLE_KERNEL_ONLY: u32 = 0x004000;
pub const MAP_MEM_GRAB_SECLUDED: u32 = 0x008000;
pub const MAP_MEM_ONLY: u32 = 0x010000;
pub const MAP_MEM_NAMED_CREATE: u32 = 0x020000;
pub const MAP_MEM_PURGABLE: u32 = 0x040000;
pub const MAP_MEM_NAMED_REUSE: u32 = 0x080000;
pub const MAP_MEM_USE_DATA_ADDR: u32 = 0x100000;
pub const MAP_MEM_VM_COPY: u32 = 0x200000;
pub const MAP_MEM_VM_SHARE: u32 = 0x400000;
pub const MAP_MEM_4K_DATA_ADDR: u32 = 0x800000;
pub const MAP_MEM_FLAGS_MASK: u32 = 0x00FFFF00;
pub const MAP_MEM_FLAGS_USER: u32 = MAP_MEM_LEDGER_TAGGED
    | MAP_MEM_PURGABLE_KERNEL_ONLY
    | MAP_MEM_GRAB_SECLUDED
    | MAP_MEM_ONLY
    | MAP_MEM_NAMED_CREATE
    | MAP_MEM_PURGABLE
    | MAP_MEM_NAMED_REUSE
    | MAP_MEM_USE_DATA_ADDR
    | MAP_MEM_VM_COPY
    | MAP_MEM_VM_SHARE
    | MAP_MEM_4K_DATA_ADDR;

/// `VM_FLAGS_FIXED` is the absence of `VM_FLAGS_ANYWHERE`.
pub const VM_FLAGS_FIXED: u64 = 0;
pub const VM_FLAGS_ANYWHERE: u64 = 0x0000_0001;
pub const VM_FLAGS_RANDOM_ADDR: u64 = 0x0000_0008;
pub const VM_FLAGS_PURGABLE: u64 = 0x0000_0010;
pub const VM_FLAGS_OVERWRITE: u64 = 0x0000_4000;

pub const VM_PURGABLE_SET_STATE: u64 = 0;
pub const VM_PURGABLE_GET_STATE: u64 = 1;
pub const VM_PURGABLE_PURGE_ALL: u64 = 2;
pub const VM_PURGABLE_NONVOLATILE: u64 = 0;

/// Default synthetic physical memory size (8 GiB) reported by `hw.memsize`,
/// `memorystatus_available_memory`, and the commpage.
pub const DEFAULT_MEMORY_SIZE: u64 = 8 * 1024 * 1024 * 1024;
pub const AVAILABLE_MEMORY: u64 = 4 * 1024 * 1024 * 1024;

// ---------------------------------------------------------------------------
// BSD mmap / mprotect flags
// ---------------------------------------------------------------------------

pub const MAP_SHARED: u64 = 0x0001;
pub const MAP_PRIVATE: u64 = 0x0002;
pub const MAP_FIXED: u64 = 0x0010;
pub const MAP_JIT: u64 = 0x0800;
pub const MAP_ANON: u64 = 0x1000;
pub const MAP_ANONYMOUS: u64 = MAP_ANON;

/// `msync` flags (`bsd/sys/mman.h`).
pub const MS_ASYNC: u64 = 0x0001;
pub const MS_INVALIDATE: u64 = 0x0002;
pub const MS_SYNC: u64 = 0x0010;
pub const MS_KILLPAGES: u64 = 0x0004;
pub const MS_DEACTIVATE: u64 = 0x0008;

// ---------------------------------------------------------------------------
// ioctl / poll / select / socket ABI facts (Darwin arm64)
// ---------------------------------------------------------------------------

/// `_IOR('f', 127, int)`.
pub const FIONREAD: u64 = 0x4004_667f;
/// `_IOW('f', 126, int)`.
pub const FIONBIO: u64 = 0x8004_667e;
/// `_IO('f', 1)`.
pub const FIOCLEX: u64 = 0x2000_6601;
/// `_IO('f', 2)`.
pub const FIONCLEX: u64 = 0x2000_6602;

/// `FD_SETSIZE` on Darwin (1024); an `fd_set` is 32 `i32` words (128 bytes).
pub const FD_SETSIZE: usize = 1024;
pub const FD_SET_WORDS: usize = FD_SETSIZE / 32;

pub const POLLIN: i16 = 0x0001;
pub const POLLPRI: i16 = 0x0002;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;
pub const POLLRDNORM: i16 = 0x0040;
pub const POLLRDBAND: i16 = 0x0080;
pub const POLLWRBAND: i16 = 0x0100;

pub const AF_UNSPEC: i32 = 0;
pub const AF_UNIX: i32 = 1;
pub const AF_INET: i32 = 2;
pub const AF_LINK: i32 = 18;
pub const AF_INET6: i32 = 30;
pub const PF_INET: i32 = AF_INET;
pub const PF_INET6: i32 = AF_INET6;
pub const PF_ROUTE: i32 = 17;
pub const SOCK_RAW: i32 = 4;
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_SEQPACKET: i32 = 5;

pub const IPPROTO_IP: i32 = 0;
pub const IPPROTO_ICMP: i32 = 1;
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;
pub const IPPROTO_IPV6: i32 = 41;
pub const IPPROTO_ICMPV6: i32 = 58;
pub const IPPROTO_RAW: i32 = 255;

pub const ICMPV4_ECHO_REPLY: u8 = 0;
pub const ICMPV4_ECHO_REQUEST: u8 = 8;
pub const ICMPV6_ECHO_REQUEST: u8 = 128;
pub const ICMPV6_ECHO_REPLY: u8 = 129;

pub const SOL_SOCKET: i32 = 0xffff;
pub const SOL_LOCAL: i32 = 0;
pub const LOCAL_PEERCRED: i32 = 1;
pub const LOCAL_PEERPID: i32 = 2;
pub const LOCAL_PEEREPID: i32 = 3;
pub const SO_DEBUG: i32 = 0x0001;
pub const SO_ACCEPTCONN: i32 = 0x0002;
pub const SO_REUSEADDR: i32 = 0x0004;
pub const SO_KEEPALIVE: i32 = 0x0008;
/// Compatibility alias for `SO_PASSCRED` (not present in the Darwin SDK).
pub const SO_PASSCRED: i32 = 0x0010;
pub const SO_DONTROUTE: i32 = 0x0010;
pub const SO_BROADCAST: i32 = 0x0020;
pub const SO_USELOOPBACK: i32 = 0x0040;
pub const SO_LINGER: i32 = 0x0080;
pub const SO_LINGER_SEC: i32 = 0x1080;
pub const SO_OOBINLINE: i32 = 0x0100;
pub const SO_REUSEPORT: i32 = 0x0200;
pub const SO_TIMESTAMP: i32 = 0x0400;
pub const SO_TIMESTAMP_MONOTONIC: i32 = 0x0800;
pub const SO_DONTTRUNC: i32 = 0x2000;
pub const SO_WANTMORE: i32 = 0x4000;
pub const SO_WANTOOBFLAG: i32 = 0x8000;
pub const SO_SNDBUF: i32 = 0x1001;
pub const SO_RCVBUF: i32 = 0x1002;
pub const SO_SNDLOWAT: i32 = 0x1003;
pub const SO_RCVLOWAT: i32 = 0x1004;
pub const SO_SNDTIMEO: i32 = 0x1005;
pub const SO_RCVTIMEO: i32 = 0x1006;
pub const SO_ERROR: i32 = 0x1007;
pub const SO_TYPE: i32 = 0x1008;
pub const SO_LABEL: i32 = 0x1010;
pub const SO_PEERLABEL: i32 = 0x1011;
pub const SO_NREAD: i32 = 0x1020;
pub const SO_NOSIGPIPE: i32 = 0x1022;
pub const SO_NWRITE: i32 = 0x1024;
pub const SO_RANDOMPORT: i32 = 0x1082;
pub const SO_NP_EXTENSIONS: i32 = 0x1083;
pub const SO_NUMRCVPKT: i32 = 0x1112;
pub const SO_NET_SERVICE_TYPE: i32 = 0x1116;
pub const SO_NETSVC_MARKING_LEVEL: i32 = 0x1119;
pub const SO_BINDTODEVICE: i32 = 0x1134;

// TCP socket options (netinet/tcp.h).
pub const TCP_NODELAY: i32 = 0x01;
pub const TCP_MAXSEG: i32 = 0x02;
pub const TCP_NOPUSH: i32 = 0x04;
pub const TCP_NOOPT: i32 = 0x08;
pub const TCP_KEEPALIVE: i32 = 0x10;
pub const TCP_CONNECTIONTIMEOUT: i32 = 0x20;
pub const TCP_RXT_CONNDROPTIME: i32 = 0x80;
pub const TCP_RXT_FINDROP: i32 = 0x100;
pub const TCP_KEEPINTVL: i32 = 0x101;
pub const TCP_KEEPCNT: i32 = 0x102;
pub const TCP_SENDMOREACKS: i32 = 0x103;
pub const TCP_ENABLE_ECN: i32 = 0x104;
pub const TCP_FASTOPEN: i32 = 0x105;
pub const TCP_CONNECTION_INFO: i32 = 0x106;
pub const TCP_INFO: i32 = TCP_CONNECTION_INFO;
pub const TCP_NOTSENT_LOWAT: i32 = 0x201;

// IP/IPv6 socket options (netinet/in.h, netinet6/in6.h).
pub const IP_OPTIONS: i32 = 1;
pub const IP_HDRINCL: i32 = 2;
pub const IP_TOS: i32 = 3;
pub const IP_TTL: i32 = 4;
pub const IP_RECVOPTS: i32 = 5;
pub const IP_RECVRETOPTS: i32 = 6;
pub const IP_RECVDSTADDR: i32 = 7;
pub const IP_MULTICAST_IF: i32 = 9;
pub const IP_MULTICAST_TTL: i32 = 10;
pub const IP_MULTICAST_LOOP: i32 = 11;
pub const IP_ADD_MEMBERSHIP: i32 = 12;
pub const IP_DROP_MEMBERSHIP: i32 = 13;
pub const IP_RECVIF: i32 = 20;
pub const IP_RECVTTL: i32 = 24;
pub const IP_RECVTOS: i32 = 27;
pub const IPV6_UNICAST_HOPS: i32 = 4;
pub const IPV6_MULTICAST_IF: i32 = 9;
pub const IPV6_MULTICAST_HOPS: i32 = 10;
pub const IPV6_MULTICAST_LOOP: i32 = 11;
pub const IPV6_JOIN_GROUP: i32 = 12;
pub const IPV6_LEAVE_GROUP: i32 = 13;
pub const IPV6_PORTRANGE: i32 = 14;
pub const IPV6_CHECKSUM: i32 = 26;
pub const IPV6_V6ONLY: i32 = 27;
pub const IPV6_RECVTCLASS: i32 = 35;
pub const IPV6_TCLASS: i32 = 36;
pub const IPV6_RECVHOPLIMIT: i32 = 37;
pub const IPV6_RECVPKTINFO: i32 = 61;
pub const ICMP6_FILTER: i32 = 18;

// Interface ioctls (bsd/sys/sockio.h, Darwin ioctl encoding).
pub const SIOCGIFFLAGS: u64 = 0xc020_6911;
pub const SIOCSIFFLAGS: u64 = 0x8020_6910;
pub const SIOCGIFADDR: u64 = 0xc020_6921;
pub const SIOCGIFDSTADDR: u64 = 0xc020_6922;
pub const SIOCGIFBRDADDR: u64 = 0xc020_6923;
pub const SIOCGIFCONF: u64 = 0xc010_6924;
pub const SIOCGIFNETMASK: u64 = 0xc020_6925;
pub const SIOCGIFMTU: u64 = 0xc020_6933;
pub const SIOCGIFPHYS: u64 = 0xc020_6935;
pub const SIOCGIFMEDIA: u64 = 0xc02c_6938;
pub const SIOCGIFXMEDIA: u64 = 0xc02c_6948;
pub const SIOCGIFSTATUS: u64 = 0xc331_693d;
pub const SIOCGIFDEVMTU: u64 = 0xc020_6944;
pub const SIOCGIFCAP: u64 = 0xc020_695b;
pub const SIOCGIFWAKEFLAGS: u64 = 0xc020_6988;
pub const SIOCGIFMETRIC: u64 = 0xc020_6917;
pub const SIOCGIFLLADDR: u64 = 0xc020_699e;
/// Synthetic link-layer address request (also accepts the Linux
/// `SIOCGIFHWADDR` number; Darwin callers use `SIOCGIFLLADDR`).
pub const SIOCGIFHWADDR: u64 = 0x8927;
pub const SIOCGIFINDEX: u64 = 0x8933;
pub const SIOCGIFINDEX_LINUX: u64 = SIOCGIFINDEX;

pub const IFF_UP: u16 = 0x1;
pub const IFF_BROADCAST: u16 = 0x2;
pub const IFF_LOOPBACK: u16 = 0x8;
pub const IFF_RUNNING: u16 = 0x40;
pub const IFF_NOARP: u16 = 0x80;
pub const IFF_MULTICAST: u16 = 0x8000;

pub const NET_RT_DUMP: i32 = 1;
pub const NET_RT_IFLIST: i32 = 3;
pub const NET_RT_IFLIST2: i32 = 6;
pub const RTM_IFINFO: u8 = 0x0e;
pub const RTM_NEWADDR: u8 = 0x0c;
pub const RTM_IFINFO2: u8 = 0x12;
pub const RTM_VERSION: u8 = 5;
pub const RTF_UP: i32 = 0x1;
pub const RTF_HOST: i32 = 0x4;
pub const RTF_STATIC: i32 = 0x800;
pub const RTF_LOCAL: i32 = 0x20_0000;

pub const SHUT_RD: i32 = 0;
pub const SHUT_WR: i32 = 1;
pub const SHUT_RDWR: i32 = 2;

pub const SOMAXCONN: usize = 128;
pub const SOCK_MAXADDRLEN: usize = 255;

pub const MSG_OOB: i32 = 0x1;
pub const MSG_PEEK: i32 = 0x2;
pub const MSG_DONTROUTE: i32 = 0x4;
pub const MSG_EOR: i32 = 0x8;
pub const MSG_TRUNC: i32 = 0x10;
pub const MSG_CTRUNC: i32 = 0x20;
pub const MSG_WAITALL: i32 = 0x40;
pub const MSG_DONTWAIT: i32 = 0x80;
pub const MSG_NOSIGNAL: i32 = 0x80000;

pub const SCM_RIGHTS: i32 = 0x01;
pub const SCM_CREDS: i32 = 0x03;

// ---------------------------------------------------------------------------
// Mach ports / rights
// ---------------------------------------------------------------------------

pub const MACH_PORT_NULL: u32 = 0;
pub const MACH_PORT_DEAD: u32 = u32::MAX;

pub const MACH_PORT_RIGHT_SEND: u32 = 0;
pub const MACH_PORT_RIGHT_RECEIVE: u32 = 1;
pub const MACH_PORT_RIGHT_SEND_ONCE: u32 = 2;
pub const MACH_PORT_RIGHT_PORT_SET: u32 = 3;
pub const MACH_PORT_RIGHT_DEAD_NAME: u32 = 4;
pub const MACH_PORT_RIGHT_LABELH: u32 = 5;
pub const MACH_PORT_RIGHT_NUMBER: u32 = 6;

pub const MACH_PORT_TYPE_SEND: u32 = 1 << 16;
pub const MACH_PORT_TYPE_RECEIVE: u32 = 1 << 17;
pub const MACH_PORT_TYPE_SEND_ONCE: u32 = 1 << 18;
pub const MACH_PORT_TYPE_PORT_SET: u32 = 1 << 19;
pub const MACH_PORT_TYPE_DEAD_NAME: u32 = 1 << 20;
pub const MACH_PORT_TYPE_DNREQUEST: u32 = 0x8000_0000;
pub const MACH_PORT_TYPE_SEND_RECEIVE: u32 = MACH_PORT_TYPE_SEND | MACH_PORT_TYPE_RECEIVE;

pub const MACH_PORT_QLIMIT_ZERO: u32 = 0;
pub const MACH_PORT_QLIMIT_DEFAULT: u32 = 5;
pub const MACH_PORT_QLIMIT_MAX: u32 = 1024;

/// `mach_port_construct` option flags (osfmk/mach/port.h).
pub const MPO_CONTEXT_AS_GUARD: u32 = 0x01;
pub const MPO_QLIMIT: u32 = 0x02;
pub const MPO_TEMPOWNER: u32 = 0x04;
pub const MPO_IMPORTANCE_RECEIVER: u32 = 0x08;
pub const MPO_INSERT_SEND_RIGHT: u32 = 0x10;
pub const MPO_STRICT: u32 = 0x20;
pub const MPO_DENAP_RECEIVER: u32 = 0x40;
pub const MPO_IMMOVABLE_RECEIVE: u32 = 0x80;
pub const MPO_FILTER_MSG: u32 = 0x100;
pub const MPO_TG_BLOCK_TRACKING: u32 = 0x200;
pub const MPO_REPLY_PORT: u32 = 0x1000;
pub const MPO_PROVISIONAL_REPLY_PORT: u32 = 0x4000;
pub const MPO_ENFORCE_REPLY_PORT_SEMANTICS: u32 = 0x2000;

// ---------------------------------------------------------------------------
// Mach messages (osfmk/mach/message.h)
// ---------------------------------------------------------------------------

pub const MACH_MSG_TYPE_MOVE_RECEIVE: u32 = 16;
pub const MACH_MSG_TYPE_MOVE_SEND: u32 = 17;
pub const MACH_MSG_TYPE_MOVE_SEND_ONCE: u32 = 18;
pub const MACH_MSG_TYPE_COPY_SEND: u32 = 19;
pub const MACH_MSG_TYPE_MAKE_SEND: u32 = 20;
pub const MACH_MSG_TYPE_MAKE_SEND_ONCE: u32 = 21;

/// `mach_msg_copy_options_t` used by OOL memory descriptors.
pub const MACH_MSG_PHYSICAL_COPY: u32 = 0;
pub const MACH_MSG_VIRTUAL_COPY: u32 = 1;

/// `mach_msg_trailer_type_t` (only format 0 exists).
pub const MACH_MSG_TRAILER_FORMAT_0: u32 = 0;

/// `MACH_RCV_TRAILER_ELEMENTS(options)` values (shifted into bits 24..27).
pub const MACH_RCV_TRAILER_NULL: u32 = 0;
pub const MACH_RCV_TRAILER_SEQNO: u32 = 1;
pub const MACH_RCV_TRAILER_SENDER: u32 = 2;
pub const MACH_RCV_TRAILER_AUDIT: u32 = 3;
pub const MACH_RCV_TRAILER_CTX: u32 = 4;
pub const MACH_RCV_TRAILER_AV: u32 = 7;
pub const MACH_RCV_TRAILER_LABELS: u32 = 8;
pub const MACH_RCV_TRAILER_MASK: u64 = 0xf << 24;
pub const MACH_RCV_TRAILER_TYPE_MASK: u64 = 0xf << 28;

pub const MACH_MSGH_BITS_REMOTE_MASK: u32 = 0x0000_001f;
pub const MACH_MSGH_BITS_LOCAL_MASK: u32 = 0x0000_1f00;
pub const MACH_MSGH_BITS_VOUCHER_MASK: u32 = 0x001f_0000;
pub const MACH_MSGH_BITS_PORTS_MASK: u32 =
    MACH_MSGH_BITS_REMOTE_MASK | MACH_MSGH_BITS_LOCAL_MASK | MACH_MSGH_BITS_VOUCHER_MASK;
pub const MACH_MSGH_BITS_COMPLEX: u32 = 0x8000_0000;

pub const MACH_MSG_TIMEOUT_NONE: u32 = 0;

pub const MACH_MSG_OPTION_NONE: u64 = 0;
pub const MACH_SEND_MSG: u64 = 0x0000_0001;
pub const MACH_RCV_MSG: u64 = 0x0000_0002;
pub const MACH_RCV_LARGE: u64 = 0x0000_0004;
pub const MACH_RCV_LARGE_IDENTITY: u64 = 0x0000_0008;
pub const MACH_SEND_TIMEOUT: u64 = 0x0000_0010;
pub const MACH_SEND_OVERRIDE: u64 = 0x0000_0020;
pub const MACH_SEND_INTERRUPT: u64 = 0x0000_0040;
pub const MACH_SEND_NOTIFY: u64 = 0x0000_0080;
pub const MACH_SEND_ALWAYS: u64 = 0x0001_0000;
pub const MACH_SEND_TRAILER: u64 = 0x0002_0000;
pub const MACH_SEND_NOIMPORTANCE: u64 = 0x0004_0000;
pub const MACH_SEND_IMPORTANCE: u64 = 0x0008_0000;
pub const MACH_SEND_SYNC_OVERRIDE: u64 = 0x0010_0000;
pub const MACH_SEND_PROPAGATE_QOS: u64 = 0x0020_0000;
pub const MACH_SEND_KERNEL: u64 = 0x0040_0000;
pub const MACH_SEND_SYNC_BOOTSTRAP_CHECKIN: u64 = 0x0080_0000;
pub const MACH_RCV_TIMEOUT: u64 = 0x0000_0100;
pub const MACH_MSG_STRICT_REPLY: u64 = 0x0000_0200;
pub const MACH_RCV_INTERRUPT: u64 = 0x0000_0400;
pub const MACH_RCV_VOUCHER: u64 = 0x0000_0800;
pub const MACH_RCV_GUARDED_DESC: u64 = 0x0000_1000;
pub const MACH_RCV_SYNC_WAIT: u64 = 0x0000_4000;
pub const MACH_RCV_SYNC_PEEK: u64 = 0x0000_8000;
/// 64-bit-only option: message is a vector call.
pub const MACH64_MSG_VECTOR: u64 = 0x0000_0001_0000_0000;
/// 64-bit-only option: message targets a kernel object.
pub const MACH64_SEND_KOBJECT_CALL: u64 = 0x0000_0002_0000_0000;
/// 64-bit-only option: message queue call.
pub const MACH64_SEND_MQ_CALL: u64 = 0x0000_0004_0000_0000;
pub const MACH64_SEND_ANY: u64 = 0x0000_0008_0000_0000;

pub const MACH_MSG_SUCCESS: u64 = 0x0000_0000;
pub const MACH_SEND_IN_PROGRESS: u64 = 0x1000_0001;
pub const MACH_SEND_INVALID_DATA: u64 = 0x1000_0002;
pub const MACH_SEND_INVALID_DEST: u64 = 0x1000_0003;
pub const MACH_SEND_TIMED_OUT: u64 = 0x1000_0004;
pub const MACH_SEND_INVALID_VOUCHER: u64 = 0x1000_0005;
pub const MACH_SEND_INTERRUPTED: u64 = 0x1000_0007;
pub const MACH_SEND_MSG_TOO_SMALL: u64 = 0x1000_0008;
pub const MACH_SEND_INVALID_REPLY: u64 = 0x1000_0009;
pub const MACH_SEND_INVALID_RIGHT: u64 = 0x1000_000a;
pub const MACH_SEND_INVALID_NOTIFY: u64 = 0x1000_000b;
pub const MACH_SEND_INVALID_MEMORY: u64 = 0x1000_000c;
pub const MACH_SEND_NO_BUFFER: u64 = 0x1000_000d;
pub const MACH_SEND_TOO_LARGE: u64 = 0x1000_000e;
pub const MACH_SEND_INVALID_TYPE: u64 = 0x1000_000f;
pub const MACH_SEND_INVALID_HEADER: u64 = 0x1000_0010;
pub const MACH_SEND_INVALID_TRAILER: u64 = 0x1000_0011;
pub const MACH_SEND_INVALID_OPTIONS: u64 = 0x1000_0013;

pub const MACH_RCV_IN_PROGRESS: u64 = 0x1000_4001;
pub const MACH_RCV_INVALID_NAME: u64 = 0x1000_4002;
pub const MACH_RCV_TIMED_OUT: u64 = 0x1000_4003;
pub const MACH_RCV_TOO_LARGE: u64 = 0x1000_4004;
pub const MACH_RCV_INTERRUPTED: u64 = 0x1000_4005;
pub const MACH_RCV_PORT_CHANGED: u64 = 0x1000_4006;
pub const MACH_RCV_INVALID_NOTIFY: u64 = 0x1000_4007;
pub const MACH_RCV_INVALID_DATA: u64 = 0x1000_4008;
pub const MACH_RCV_PORT_DIED: u64 = 0x1000_4009;
pub const MACH_RCV_IN_SET: u64 = 0x1000_400a;
pub const MACH_RCV_HEADER_ERROR: u64 = 0x1000_400b;
pub const MACH_RCV_BODY_ERROR: u64 = 0x1000_400c;
pub const MACH_RCV_INVALID_TYPE: u64 = 0x1000_400d;
pub const MACH_RCV_SCATTER_SMALL: u64 = 0x1000_400e;
pub const MACH_RCV_INVALID_TRAILER: u64 = 0x1000_400f;
pub const MACH_RCV_INVALID_ARGUMENTS: u64 = 0x1000_4013;

/// MIG errors (negative `kern_return_t` values, osfmk/mach/mig_errors.h).
pub const MIG_TYPE_ERROR: i32 = -300;
pub const MIG_REPLY_MISMATCH: i32 = -301;
pub const MIG_REMOTE_ERROR: i32 = -302;
pub const MIG_BAD_ID: i32 = -303;
pub const MIG_BAD_ARGUMENTS: i32 = -304;
pub const MIG_NO_REPLY: i32 = -305;
pub const MIG_EXCEPTION: i32 = -306;
pub const MIG_ARRAY_TOO_LARGE: i32 = -307;
pub const MIG_SERVER_DIED: i32 = -308;
pub const MIG_TRAILER_ERROR: i32 = -309;

// ---------------------------------------------------------------------------
// Signals (bsd/sys/signal.h)
// ---------------------------------------------------------------------------

pub const NSIG: usize = 32;
pub const SIGKILL: u32 = 9;
pub const SIGSTOP: u32 = 17;
pub const SIGABRT: u32 = 6;
pub const SIGSEGV: u32 = 11;
pub const SIGXFSZ: u32 = 25;

pub const SIG_BLOCK: u64 = 1;
pub const SIG_UNBLOCK: u64 = 2;
pub const SIG_SETMASK: u64 = 3;

pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

pub const SA_ONSTACK: u32 = 0x0001;
pub const SA_RESTART: u32 = 0x0002;
pub const SA_RESETHAND: u32 = 0x0004;
pub const SA_NOCLDSTOP: u32 = 0x0008;
pub const SA_NODEFER: u32 = 0x0010;
pub const SA_NOCLDWAIT: u32 = 0x0020;
pub const SA_SIGINFO: u32 = 0x0040;
/// Flags the kernel accepts from user space (`SA_USERSPACE_MASK`).
pub const SA_USERSPACE_MASK: u32 =
    SA_ONSTACK | SA_RESTART | SA_RESETHAND | SA_NOCLDSTOP | SA_NODEFER | SA_NOCLDWAIT | SA_SIGINFO;

pub const SS_ONSTACK: i32 = 0x0001;
pub const SS_DISABLE: i32 = 0x0004;

/// Signals that can never be blocked: `sigmask(SIGKILL) | sigmask(SIGSTOP)`.
pub const SIG_CANTMASK: u32 = (1 << (SIGKILL - 1)) | (1 << (SIGSTOP - 1));

/// Smallest alternate signal stack accepted by XNU (`OLDMINSIGSTKSZ`).
pub const SIGALTSTACK_MIN_SIZE: u64 = 8 * 1024;

/// `sigmask(m)` for 1-based signal numbers.
pub const fn sigmask(sig: u32) -> u32 {
    1u32 << (sig - 1)
}

// ---------------------------------------------------------------------------
// Process / proc_info / sysctl / code signing
// ---------------------------------------------------------------------------

pub const PROC_INFO_CALL_PIDINFO: i32 = 0x2;

pub const PROC_PIDTASKINFO: u32 = 4;
pub const PROC_PIDPATHINFO: u32 = 11;
pub const PROC_PIDT_SHORTBSDINFO: u32 = 13;
pub const PROC_PIDUNIQIDENTIFIERINFO: u32 = 17;
/// `PROC_PIDT_BSDINFOWITHUNIQID`: `struct proc_bsdinfo` (136 bytes) followed
/// by `struct proc_uniqidentifierinfo` (56 bytes) = 192 bytes.
pub const PROC_PIDT_BSDINFOWITHUNIQID: u32 = 18;
/// `PROC_PIDEXITREASONBASICINFO`: packed `proc_exitreasonbasicinfo` (24 bytes).
pub const PROC_PIDEXITREASONBASICINFO: u32 = 25;
pub const PROC_EXITREASONBASICINFO_SIZE: usize = 24;
/// `rusage_info_v6` size (`proc_pid_rusage` flavor 6).
pub const RUSAGE_INFO_V6_SIZE: usize = 464;
/// `proc_dirtycontrol` flavors (`bsd/sys/proc_info.h`).
pub const PROC_DIRTYCONTROL_TRACK: u32 = 1;
pub const PROC_DIRTYCONTROL_SET: u32 = 2;
pub const PROC_DIRTYCONTROL_GET: u32 = 3;
pub const PROC_DIRTYCONTROL_CLEAR: u32 = 4;

pub const MAXCOMLEN: usize = 16;
pub const MAXPATHLEN: usize = 1024;
pub const PROC_PIDPATHINFO_MAXSIZE: usize = 4 * MAXPATHLEN;

/// `p_stat` value for a running process (`SRUN`).
pub const SRUN: u32 = 2;
/// `p_stat` value for a job-control stopped process (`SSTOP`).
pub const SSTOP: u32 = 4;
/// `p_stat` value for a zombie waiting for `wait` (`SZOMB`).
pub const SZOMB: u32 = 5;
/// `PROC_FLAG_LP64`: this is a 64-bit process.
pub const PROC_FLAG_LP64: u32 = 0x10;
/// `PROC_FLAG_SYSTEM`: system process (init).
pub const PROC_FLAG_SYSTEM: u32 = 1;
/// `PROC_FLAG_SLEADER`: session leader.
pub const PROC_FLAG_SLEADER: u32 = 0x20;
/// `PROC_FLAG_CTTY`: has a controlling terminal.
pub const PROC_FLAG_CTTY: u32 = 0x40;
/// `PROC_FLAG_CONTROLT`: controlling terminal flag.
pub const PROC_FLAG_CONTROLT: u32 = 0x80;
/// `PROC_FLAG_PSUGID`: changed credentials since last exec.
pub const PROC_FLAG_PSUGID: u32 = 0x2000;

// Additional proc_info flavors / call numbers (`bsd/sys/proc_info*.h`).
pub const PROC_INFO_CALL_LISTPIDS: i32 = 0x1;
pub const PROC_INFO_CALL_SETCONTROL: i32 = 0x5;
pub const PROC_INFO_CALL_DIRTYCONTROL: i32 = 0x8;
pub const PROC_INFO_CALL_TERMINATE: i32 = 0x7;
pub const PROC_INFO_CALL_PIDRUSAGE: i32 = 0x9;
pub const PROC_INFO_CALL_PIDORIGINATORINFO: i32 = 0xa;
pub const PROC_PIDLISTFDS: u32 = 1;
pub const PROC_PIDTASKALLINFO: u32 = 2;
pub const PROC_PIDTBSDINFO: u32 = 3;
pub const PROC_PIDLISTTHREADS: u32 = 6;
pub const PROC_FDINFO_SIZE: usize = 8;
pub const PROC_BSDINFO_SIZE: usize = 136;
pub const PROC_TASKALLINFO_SIZE: usize = 232;
/// `PROC_ALL_PIDS` etc (`proc_listpids` filter types).
pub const PROC_ALL_PIDS: i32 = 1;
pub const PROC_PGRP_ONLY: i32 = 2;
pub const PROC_TTY_ONLY: i32 = 3;
pub const PROC_UID_ONLY: i32 = 4;
pub const PROC_RUID_ONLY: i32 = 5;
pub const PROC_PPID_ONLY: i32 = 6;
/// `proc_info(PROC_INFO_CALL_SETCONTROL)` flavors (`bsd/sys/proc_info.h`).
pub const PROC_SELFSET_PCONTROL: u32 = 1;
pub const PROC_SELFSET_THREADNAME: u32 = 2;
pub const PROC_SELFSET_VMRSRCOWNER: u32 = 3;
pub const PROC_SELFSET_DELAYIDLESLEEP: u32 = 4;
pub const MAXTHREADNAMESIZE: usize = 64;
pub const P_PCMAX: u32 = 3;
/// `PIF_COMPARE_*` flags for `proc_info_extended_id`.
pub const PIF_COMPARE_IDVERSION: u32 = 1;
pub const PIF_COMPARE_UNIQUEID: u32 = 2;

// wait4/waitid flags and selectors (`bsd/sys/wait.h`).
pub const WNOHANG: i32 = 0x0000_0001;
pub const WUNTRACED: i32 = 0x0000_0002;
pub const WEXITED: i32 = 0x0000_0004;
pub const WSTOPPED: i32 = 0x0000_0008;
pub const WCONTINUED: i32 = 0x0000_0010;
pub const WNOWAIT: i32 = 0x0000_0020;
pub const WAIT_ANY: i32 = -1;
/// `idtype_t` for waitid.
pub const P_ALL: i32 = 0;
pub const P_PID: i32 = 1;
pub const P_PGID: i32 = 2;
// getpriority/setpriority `which` values (`bsd/sys/resource*.h`).
pub const PRIO_PROCESS: i32 = 0;
pub const PRIO_PGRP: i32 = 1;
pub const PRIO_USER: i32 = 2;
pub const PRIO_DARWIN_THREAD: i32 = 3;
pub const PRIO_DARWIN_PROCESS: i32 = 4;
pub const PRIO_DARWIN_GPU: i32 = 5;
pub const PRIO_DARWIN_ROLE: i32 = 6;
pub const PRIO_MIN: i32 = -20;
pub const PRIO_MAX: i32 = 20;
pub const PRIO_DARWIN_BG: i32 = 0x1000;
/// `NGROUPS_MAX` (`bsd/sys/param.h`).
pub const NGROUPS_MAX: usize = 16;

pub const CS_OPS_STATUS: u32 = 0;
pub const CS_OPS_MARKINVALID: u32 = 1;
pub const CS_OPS_MARKHARD: u32 = 2;
pub const CS_OPS_MARKKILL: u32 = 3;
pub const CS_OPS_CDHASH: u32 = 5;
pub const CS_OPS_PIDOFFSET: u32 = 6;
pub const CS_OPS_ENTITLEMENTS_BLOB: u32 = 7;
pub const CS_OPS_MARKRESTRICT: u32 = 8;
pub const CS_OPS_SET_STATUS: u32 = 9;
pub const CS_OPS_BLOB: u32 = 10;
pub const CS_OPS_IDENTITY: u32 = 11;
pub const CS_OPS_CLEARINSTALLER: u32 = 12;
pub const CS_OPS_CLEARPLATFORM: u32 = 13;
pub const CS_OPS_TEAMID: u32 = 14;
pub const CS_OPS_CLEAR_LV: u32 = 15;
pub const CS_OPS_DER_ENTITLEMENTS_BLOB: u32 = 16;
pub const CS_OPS_VALIDATION_CATEGORY: u32 = 17;
pub const CS_OPS_CDHASH_WITH_INFO: u32 = 18;
pub const CS_VALIDATION_CATEGORY_PLATFORM: u32 = 1;

pub const CS_VALID: u32 = 0x0000_0001;
pub const CS_RUNTIME: u32 = 0x0001_0000;
pub const CS_PLATFORM_BINARY: u32 = 0x0400_0000;
pub const CS_CDHASH_LEN: usize = 20;

/// Default synthetic code-signing flags: a valid platform binary. System
/// binaries (dyld shared cache, `/bin/ls`) are platform binaries; reporting
/// this avoids signature/entitlement lookups our VFS-less kernel cannot
/// satisfy yet. Runtime may override `Kernel::cs_flags`.
pub const DEFAULT_CS_FLAGS: u32 = CS_VALID | CS_PLATFORM_BINARY;

// Signal-like exit codes used when the kernel terminates a guest itself
// (`128 + signal`, the shell convention).
pub const EXIT_SIGABRT: i32 = 128 + SIGABRT as i32;
pub const EXIT_SIGSEGV: i32 = 128 + SIGSEGV as i32;

// ---------------------------------------------------------------------------
// sysctl MIBs (bsd/sys/sysctl.h)
// ---------------------------------------------------------------------------

pub const CTL_KERN: i32 = 1;
pub const CTL_HW: i32 = 6;
pub const CTL_MACHDEP: i32 = 7;
pub const CTL_MAXNAME: usize = 12;

pub const KERN_OSTYPE: i32 = 1;
pub const KERN_OSRELEASE: i32 = 2;
pub const KERN_OSREV: i32 = 3;
pub const KERN_VERSION: i32 = 4;
pub const KERN_MAXPROC: i32 = 6;
pub const KERN_MAXFILES: i32 = 7;
pub const KERN_ARGMAX: i32 = 8;
pub const KERN_SECURELVL: i32 = 9;
pub const KERN_HOSTNAME: i32 = 10;
pub const KERN_POSIX1: i32 = 17;
pub const KERN_BOOTTIME: i32 = 21;
pub const KERN_OSRELDATE: i32 = 26;
pub const KERN_MAXFILESPERPROC: i32 = 29;
pub const KERN_MAXPROCPERUID: i32 = 30;
pub const KERN_USRSTACK64: i32 = 59;
pub const KERN_NX_PROTECTION: i32 = 60;
pub const KERN_OSVERSION: i32 = 65;

pub const HW_MACHINE: i32 = 1;
pub const HW_MODEL: i32 = 2;
pub const HW_NCPU: i32 = 3;
pub const HW_BYTEORDER: i32 = 4;
pub const HW_PHYSMEM: i32 = 5;
pub const HW_USERMEM: i32 = 6;
pub const HW_PAGESIZE: i32 = 7;
pub const HW_EPOCH: i32 = 10;
pub const HW_FLOATINGPT: i32 = 11;
pub const HW_MACHINE_ARCH: i32 = 12;
pub const HW_VECTORUNIT: i32 = 13;
pub const HW_CACHELINE: i32 = 16;
pub const HW_L1ICACHESIZE: i32 = 17;
pub const HW_L1DCACHESIZE: i32 = 18;
pub const HW_L2CACHESIZE: i32 = 20;
pub const HW_TB_FREQ: i32 = 23;
pub const HW_MEMSIZE: i32 = 24;
pub const HW_AVAILCPU: i32 = 25;
pub const HW_TARGET: i32 = 26;
pub const HW_PRODUCT: i32 = 27;

/// Mach-o `CPU_TYPE_ARM64` (`CPU_TYPE_ARM | CPU_ARCH_ABI64`).
pub const CPU_TYPE_ARM64: i32 = 0x0100_000C;
/// `CPU_SUBTYPE_ARM64E`.
pub const CPU_SUBTYPE_ARM64E: i32 = 2;
/// `CPUFAMILY_ARM_COLL`: a known Apple Silicon family identifier.
pub const CPUFAMILY_ARM_COLL: i32 = 0x2876_f5b5_u32 as i32;

/// `kern.osproductversion` for the target userland (macOS 27.3, build 26C62).
pub const OS_PRODUCT_VERSION: &str = "27.3";
/// `kern.osversion` (build number) for the target userland.
pub const OS_BUILD_VERSION: &str = "26C62";
/// `kern.osrelease` (Darwin version paired with macOS 27.3).
pub const OS_RELEASE: &str = "26.3.0";
/// `kern.ostype`.
pub const OS_TYPE: &str = "Darwin";
/// `kern.version`.
pub const OS_VERSION_STRING: &str = "Darwin Kernel Version 26.3.0: macsandbox (M2)";
/// `kern.dyld_flags`: bit 7 (`disablePageInLinking`) is set until page-in
/// linking (syscall 550) is implemented.
pub const DYLD_FLAGS_DISABLE_PAGE_IN_LINKING: u64 = 0x0000_0080;
/// `kern.osrevision`: the classic BSD revision constant XNU reports.
pub const KERN_OSREVISION_VALUE: i32 = 199506;

/// Default main-thread stack top (`kern.usrstack64`). The M2 runtime overrides
/// `Kernel::usrstack` when it lays out the real main stack.
pub const DEFAULT_USRSTACK: u64 = 0x0000_0001_6FE0_0000;

// ---------------------------------------------------------------------------
// Synchronisation primitives (synchronisation / ulock / psynch ABI)
// ---------------------------------------------------------------------------

/// `EDOM` (ulock opcode mismatch).
pub const EDOM: u64 = 33;
/// `ESTALE` (workloop debounce mismatch).
pub const ESTALE: u64 = 70;
/// `EOWNERDEAD` (dead owner port).
pub const EOWNERDEAD: u64 = 105;

/// `KERN_NOT_WAITING` (semaphore wakeup found no waiter).
pub const KERN_NOT_WAITING: u64 = 48;
/// `KERN_OPERATION_TIMED_OUT` (timeout / non-blocking would-block status).
pub const KERN_OPERATION_TIMED_OUT: u64 = 49;

// BSD syscall numbers: psynch (bsd/kern/syscalls.master 297..312).
pub const SYS_PSYNCH_RW_LONGRDLOCK: u16 = 297;
pub const SYS_PSYNCH_RW_YIELDWRLOCK: u16 = 298;
pub const SYS_PSYNCH_RW_DOWNGRADE: u16 = 299;
pub const SYS_PSYNCH_RW_UPGRADE: u16 = 300;
pub const SYS_PSYNCH_MUTEXWAIT: u16 = 301;
pub const SYS_PSYNCH_MUTEXDROP: u16 = 302;
pub const SYS_PSYNCH_CVBROAD: u16 = 303;
pub const SYS_PSYNCH_CVSIGNAL: u16 = 304;
pub const SYS_PSYNCH_CVWAIT: u16 = 305;
pub const SYS_PSYNCH_RW_RDLOCK: u16 = 306;
pub const SYS_PSYNCH_RW_WRLOCK: u16 = 307;
pub const SYS_PSYNCH_RW_UNLOCK: u16 = 308;
pub const SYS_PSYNCH_RW_UNLOCK2: u16 = 309;
pub const SYS_PSYNCH_CVCLRPREPOST: u16 = 312;

// BSD syscall numbers: kqueue / kevent / ulock / eventlink.
pub const SYS_KQUEUE: u16 = 362;
pub const SYS_KEVENT: u16 = 363;
pub const SYS_KEVENT64: u16 = 369;
pub const SYS_KEVENT_QOS: u16 = 374;
pub const SYS_KEVENT_ID: u16 = 375;
pub const SYS_GUARDED_OPEN_NP: u16 = 441;
pub const SYS_GUARDED_CLOSE_NP: u16 = 442;
pub const SYS_GUARDED_KQUEUE_NP: u16 = 443;
pub const SYS_GUARDED_OPEN_DPROTECTED_NP: u16 = 484;
pub const SYS_MACH_EVENTLINK_SIGNAL: u16 = 496;
pub const SYS_MACH_EVENTLINK_WAIT_UNTIL: u16 = 497;
pub const SYS_MACH_EVENTLINK_SIGNAL_WAIT_UNTIL: u16 = 498;
pub const SYS_ULOCK_WAIT: u16 = 515;
pub const SYS_ULOCK_WAKE: u16 = 516;
pub const SYS_KQUEUE_WORKLOOP_CTL: u16 = 530;
pub const SYS_ULOCK_WAIT2: u16 = 544;

// ulock (bsd/sys/ulock.h)
pub const UL_COMPARE_AND_WAIT: u32 = 1;
pub const UL_UNFAIR_LOCK: u32 = 2;
pub const UL_COMPARE_AND_WAIT_SHARED: u32 = 3;
pub const UL_UNFAIR_LOCK64_SHARED: u32 = 4;
pub const UL_COMPARE_AND_WAIT64: u32 = 5;
pub const UL_COMPARE_AND_WAIT64_SHARED: u32 = 6;
pub const UL_OPCODE_MASK: u32 = 0x0000_00ff;
pub const UL_FLAGS_MASK: u32 = 0xffff_ff00;
pub const ULF_WAKE_ALL: u32 = 0x0000_0100;
pub const ULF_WAKE_THREAD: u32 = 0x0000_0200;
pub const ULF_WAKE_ALLOW_NON_OWNER: u32 = 0x0000_0400;
pub const ULF_WAIT_WORKQ_DATA_CONTENTION: u32 = 0x0001_0000;
pub const ULF_WAIT_CANCEL_POINT: u32 = 0x0002_0000;
pub const ULF_WAIT_ADAPTIVE_SPIN: u32 = 0x0004_0000;
pub const ULF_NO_ERRNO: u32 = 0x0100_0000;
pub const ULF_DEADLINE: u32 = 0x0200_0000;
pub const ULF_WAIT_MASK: u32 = ULF_NO_ERRNO
    | ULF_DEADLINE
    | ULF_WAIT_WORKQ_DATA_CONTENTION
    | ULF_WAIT_CANCEL_POINT
    | ULF_WAIT_ADAPTIVE_SPIN;
pub const ULF_WAKE_MASK: u32 =
    ULF_NO_ERRNO | ULF_WAKE_ALL | ULF_WAKE_THREAD | ULF_WAKE_ALLOW_NON_OWNER;

// kqueue filters (bsd/sys/event.h, bsd/sys/event_private.h)
pub const EVFILT_READ: i16 = -1;
pub const EVFILT_WRITE: i16 = -2;
pub const EVFILT_AIO: i16 = -3;
pub const EVFILT_VNODE: i16 = -4;
pub const EVFILT_PROC: i16 = -5;
pub const EVFILT_SIGNAL: i16 = -6;
pub const EVFILT_TIMER: i16 = -7;
pub const EVFILT_MACHPORT: i16 = -8;
pub const EVFILT_FS: i16 = -9;
pub const EVFILT_USER: i16 = -10;
pub const EVFILT_VM: i16 = -12;
pub const EVFILT_SOCK: i16 = -13;
pub const EVFILT_MEMORYSTATUS: i16 = -14;
pub const EVFILT_EXCEPT: i16 = -15;
pub const EVFILT_NW_CHANNEL: i16 = -16;
pub const EVFILT_WORKLOOP: i16 = -17;
pub const EVFILT_SYSCOUNT: i16 = 18;

// kevent flags
pub const EV_ADD: u16 = 0x0001;
pub const EV_DELETE: u16 = 0x0002;
pub const EV_ENABLE: u16 = 0x0004;
pub const EV_DISABLE: u16 = 0x0008;
pub const EV_ONESHOT: u16 = 0x0010;
pub const EV_CLEAR: u16 = 0x0020;
pub const EV_RECEIPT: u16 = 0x0040;
pub const EV_DISPATCH: u16 = 0x0080;
pub const EV_UDATA_SPECIFIC: u16 = 0x0100;
pub const EV_DISPATCH2: u16 = EV_DISPATCH | EV_UDATA_SPECIFIC;
pub const EV_VANISHED: u16 = 0x0200;
pub const EV_SYSFLAGS: u16 = 0xF000;
pub const EV_FLAG0: u16 = 0x1000;
pub const EV_FLAG1: u16 = 0x2000;
pub const EV_ERROR: u16 = 0x4000;
pub const EV_EOF: u16 = 0x8000;

// kevent syscall flags (bsd/sys/event.h / event_private.h)
pub const KEVENT_FLAG_NONE: u32 = 0x000000;
pub const KEVENT_FLAG_IMMEDIATE: u32 = 0x000001;
pub const KEVENT_FLAG_ERROR_EVENTS: u32 = 0x000002;
pub const KEVENT_FLAG_STACK_DATA: u32 = 0x000008;
pub const KEVENT_FLAG_WORKQ: u32 = 0x000020;
pub const KEVENT_FLAG_WORKLOOP: u32 = 0x000400;
pub const KEVENT_FLAG_PARKING: u32 = 0x000800;
pub const KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST: u32 = 0x020000;
pub const KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST: u32 = 0x040000;
pub const KEVENT_FLAG_USER: u32 = KEVENT_FLAG_IMMEDIATE
    | KEVENT_FLAG_ERROR_EVENTS
    | KEVENT_FLAG_STACK_DATA
    | KEVENT_FLAG_WORKQ
    | KEVENT_FLAG_WORKLOOP
    | KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST
    | KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST;
pub const KEVENT_ID_FLAG_USER: u32 = KEVENT_FLAG_WORKLOOP
    | KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST
    | KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST;

// filter-specific fflags
pub const NOTE_LOWAT: u32 = 0x0000_0001;
pub const NOTE_OOB: u32 = 0x0000_0002;
pub const NOTE_DELETE: u32 = 0x0000_0001;
pub const NOTE_WRITE: u32 = 0x0000_0002;
pub const NOTE_EXTEND: u32 = 0x0000_0004;
pub const NOTE_ATTRIB: u32 = 0x0000_0008;
pub const NOTE_LINK: u32 = 0x0000_0010;
pub const NOTE_RENAME: u32 = 0x0000_0020;
pub const NOTE_REVOKE: u32 = 0x0000_0040;
pub const NOTE_NONE: u32 = 0x0000_0080;
pub const NOTE_FUNLOCK: u32 = 0x0000_0100;
pub const NOTE_LEASE_DOWNGRADE: u32 = 0x0000_0200;
pub const NOTE_LEASE_RELEASE: u32 = 0x0000_0400;

pub const NOTE_SECONDS: u32 = 0x0000_0001;
pub const NOTE_USECONDS: u32 = 0x0000_0002;
pub const NOTE_NSECONDS: u32 = 0x0000_0004;
pub const NOTE_ABSOLUTE: u32 = 0x0000_0008;
pub const NOTE_LEEWAY: u32 = 0x0000_0010;
pub const NOTE_CRITICAL: u32 = 0x0000_0020;
pub const NOTE_BACKGROUND: u32 = 0x0000_0040;
pub const NOTE_MACH_CONTINUOUS_TIME: u32 = 0x0000_0080;
pub const NOTE_MACHTIME: u32 = 0x0000_0100;

pub const NOTE_TRIGGER: u32 = 0x0100_0000;
pub const NOTE_FFNOP: u32 = 0x0000_0000;
pub const NOTE_FFAND: u32 = 0x4000_0000;
pub const NOTE_FFOR: u32 = 0x8000_0000;
pub const NOTE_FFCOPY: u32 = 0xc000_0000;
pub const NOTE_FFCTRLMASK: u32 = 0xc000_0000;
pub const NOTE_FFLAGSMASK: u32 = 0x00ff_ffff;

pub const NOTE_EXIT: u32 = 0x8000_0000;
pub const NOTE_FORK: u32 = 0x4000_0000;
pub const NOTE_EXEC: u32 = 0x2000_0000;
pub const NOTE_SIGNAL: u32 = 0x0800_0000;
pub const NOTE_EXITSTATUS: u32 = 0x0400_0000;
pub const NOTE_EXIT_DETAIL: u32 = 0x0200_0000;
pub const NOTE_REAP: u32 = 0x1000_0000;
pub const NOTE_PDATAMASK: u32 = 0x000f_ffff;
pub const NOTE_PCTRLMASK: u32 = !NOTE_PDATAMASK;
pub const NOTE_TRACK: u32 = 0x0000_0001;
pub const NOTE_TRACKERR: u32 = 0x0000_0002;
pub const NOTE_CHILD: u32 = 0x0000_0004;

pub const NOTE_VM_PRESSURE: u32 = 0x8000_0000;
pub const NOTE_VM_PRESSURE_TERMINATE: u32 = 0x4000_0000;
pub const NOTE_VM_PRESSURE_SUDDEN_TERMINATE: u32 = 0x2000_0000;
pub const NOTE_VM_ERROR: u32 = 0x1000_0000;

pub const NOTE_MEMORYSTATUS_PRESSURE_NORMAL: u32 = 0x0000_0001;
pub const NOTE_MEMORYSTATUS_PRESSURE_WARN: u32 = 0x0000_0002;
pub const NOTE_MEMORYSTATUS_PRESSURE_CRITICAL: u32 = 0x0000_0004;
pub const NOTE_MEMORYSTATUS_LOW_SWAP: u32 = 0x0000_0008;
pub const NOTE_MEMORYSTATUS_PROC_LIMIT_WARN: u32 = 0x0000_0010;
pub const NOTE_MEMORYSTATUS_PROC_LIMIT_CRITICAL: u32 = 0x0000_0020;

// workloop filter (bsd/sys/event_private.h)
pub const KQ_WORKLOOP_CREATE: u32 = 0x01;
pub const KQ_WORKLOOP_DESTROY: u32 = 0x02;
pub const KQ_WORKLOOP_CREATE_SCHED_PRI: i32 = 0x01;
pub const KQ_WORKLOOP_CREATE_SCHED_POL: i32 = 0x02;
pub const KQ_WORKLOOP_CREATE_CPU_PERCENT: i32 = 0x04;
pub const KQ_WORKLOOP_CREATE_WORK_INTERVAL: i32 = 0x08;
pub const KQ_WORKLOOP_CREATE_WITH_BOUND_THREAD: i32 = 0x10;
pub const NOTE_WL_THREAD_REQUEST: u32 = 0x0000_0001;
pub const NOTE_WL_SYNC_WAIT: u32 = 0x0000_0004;
pub const NOTE_WL_SYNC_WAKE: u32 = 0x0000_0008;
pub const NOTE_WL_UPDATE_QOS: u32 = 0x0000_0010;
pub const NOTE_WL_END_OWNERSHIP: u32 = 0x0000_0020;
pub const NOTE_WL_DISCOVER_OWNER: u32 = 0x0000_0080;
pub const NOTE_WL_IGNORE_ESTALE: u32 = 0x0000_0100;
pub const NOTE_WL_SYNC_IPC: u32 = 0x8000_0000;
pub const NOTE_WL_COMMANDS_MASK: u32 = 0x8000_000f;
pub const NOTE_WL_UPDATES_MASK: u32 = 0x0000_01f0;
pub const EV_EXTIDX_WL_LANE: usize = 0;
pub const EV_EXTIDX_WL_ADDR: usize = 1;
pub const EV_EXTIDX_WL_MASK: usize = 2;
pub const EV_EXTIDX_WL_VALUE: usize = 3;

// Mach eventlink (osfmk/mach/mach_eventlink_types.h)
pub const EVENTLINK_SIGNAL_COUNT_MASK: u64 = 0x00ff_ffff_ffff_ffff;
pub const EVENTLINK_SIGNAL_ERROR_SHIFT: u32 = 56;
pub const MELC_OPTION_NONE: u32 = 0;
pub const MELA_OPTION_NONE: u32 = 0;
pub const MELSW_OPTION_NONE: u32 = 0;
pub const MELSW_OPTION_NO_WAIT: u32 = 0x1;
pub const KERN_CLOCK_MACH_ABSOLUTE_TIME: u32 = 1;
