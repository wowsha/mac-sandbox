//! Darwin arm64 ABI facts for the VFS: errno values, open/fcntl flags,
//! `struct stat64` (144 bytes on LP64), `struct dirent` (the LP64
//! `direntry`, 1048 bytes with an 8-byte aligned `d_reclen`), mode/file-type
//! bits, and directory-entry type codes.
//!
//! Values are ABI facts verified against the XNU reference headers
//! (`bsd/sys/errno.h`, `bsd/sys/fcntl.h`, `bsd/sys/stat.h`,
//! `bsd/sys/dirent.h`, `bsd/sys/_types/_s_ifmt.h`, `bsd/sys/unistd.h`);
//! nothing here is copied from XNU source.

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
pub const ENOEXEC: u64 = 8;
pub const EBADF: u64 = 9;
pub const ECHILD: u64 = 10;
pub const EDEADLK: u64 = 11;
pub const ENOMEM: u64 = 12;
pub const EACCES: u64 = 13;
pub const EFAULT: u64 = 14;
pub const ENOTBLK: u64 = 15;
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
pub const ETXTBSY: u64 = 26;
pub const EFBIG: u64 = 27;
pub const ENOSPC: u64 = 28;
pub const ESPIPE: u64 = 29;
pub const EROFS: u64 = 30;
pub const EMLINK: u64 = 31;
pub const EPIPE: u64 = 32;
pub const EDOM: u64 = 33;
pub const ERANGE: u64 = 34;
pub const EAGAIN: u64 = 35;
pub const EINPROGRESS: u64 = 36;
pub const EALREADY: u64 = 37;
pub const ENOTSOCK: u64 = 38;
pub const EDESTADDRREQ: u64 = 39;
pub const EMSGSIZE: u64 = 40;
pub const EPROTOTYPE: u64 = 41;
pub const ENOPROTOOPT: u64 = 42;
pub const EPROTONOSUPPORT: u64 = 43;
pub const ESOCKTNOSUPPORT: u64 = 44;
pub const ENOTSUP: u64 = 45;
pub const EPFNOSUPPORT: u64 = 46;
pub const EAFNOSUPPORT: u64 = 47;
pub const EADDRINUSE: u64 = 48;
pub const EADDRNOTAVAIL: u64 = 49;
pub const ENETDOWN: u64 = 50;
pub const ENETUNREACH: u64 = 51;
pub const ENETRESET: u64 = 52;
pub const ECONNABORTED: u64 = 53;
pub const ECONNRESET: u64 = 54;
pub const ENOBUFS: u64 = 55;
pub const EISCONN: u64 = 56;
pub const ENOTCONN: u64 = 57;
pub const ESHUTDOWN: u64 = 58;
pub const ETOOMANYREFS: u64 = 59;
pub const ETIMEDOUT: u64 = 60;
pub const ECONNREFUSED: u64 = 61;
pub const ELOOP: u64 = 62;
pub const ENAMETOOLONG: u64 = 63;
pub const EHOSTDOWN: u64 = 64;
pub const EHOSTUNREACH: u64 = 65;
pub const ENOTEMPTY: u64 = 66;
pub const EPROCLIM: u64 = 67;
pub const EUSERS: u64 = 68;
pub const EDQUOT: u64 = 69;
pub const ESTALE: u64 = 70;
pub const EREMOTE: u64 = 71;
pub const EBADRPC: u64 = 72;
pub const ERPCMISMATCH: u64 = 73;
pub const EPROGUNAVAIL: u64 = 74;
pub const EPROGMISMATCH: u64 = 75;
pub const EPROCUNAVAIL: u64 = 76;
pub const ENOLCK: u64 = 77;
pub const ENOSYS: u64 = 78;
pub const EFTYPE: u64 = 79;
pub const EAUTH: u64 = 80;
pub const ENEEDAUTH: u64 = 81;
pub const EPWROFF: u64 = 82;
pub const EDEVERR: u64 = 83;
pub const EOVERFLOW: u64 = 84;
pub const EBADEXEC: u64 = 85;
pub const EBADARCH: u64 = 86;
pub const ESHLIBVERS: u64 = 87;
pub const EBADMACHO: u64 = 88;
pub const ECANCELED: u64 = 89;
pub const EIDRM: u64 = 90;
pub const ENOMSG: u64 = 91;
pub const EILSEQ: u64 = 92;
pub const ENOATTR: u64 = 93;
pub const EBADMSG: u64 = 94;
pub const EMULTIHOP: u64 = 95;
pub const ENODATA: u64 = 96;
pub const ENOLINK: u64 = 97;
pub const ENOSR: u64 = 98;
pub const ENOSTR: u64 = 99;
pub const EPROTO: u64 = 100;
pub const ETIME: u64 = 101;
pub const EOPNOTSUPP: u64 = 102;
pub const ENOPOLICY: u64 = 103;
pub const ENOTRECOVERABLE: u64 = 104;
pub const EOWNERDEAD: u64 = 105;
pub const EQFULL: u64 = 106;
pub const ENOTCAPABLE: u64 = 107;

/// Human-readable name for a Darwin errno value (diagnostics/tests).
pub fn errno_name(errno: u64) -> &'static str {
    match errno {
        EPERM => "EPERM",
        ENOENT => "ENOENT",
        ESRCH => "ESRCH",
        EINTR => "EINTR",
        EIO => "EIO",
        ENXIO => "ENXIO",
        EBADF => "EBADF",
        EDEADLK => "EDEADLK",
        ENOMEM => "ENOMEM",
        EACCES => "EACCES",
        EFAULT => "EFAULT",
        EBUSY => "EBUSY",
        EEXIST => "EEXIST",
        EXDEV => "EXDEV",
        ENODEV => "ENODEV",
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
        EPIPE => "EPIPE",
        EDOM => "EDOM",
        ERANGE => "ERANGE",
        EAGAIN => "EAGAIN",
        ENOTSUP => "ENOTSUP",
        ETIMEDOUT => "ETIMEDOUT",
        ELOOP => "ELOOP",
        ENAMETOOLONG => "ENAMETOOLONG",
        ENOTEMPTY => "ENOTEMPTY",
        EDQUOT => "EDQUOT",
        ENOLCK => "ENOLCK",
        ENOSYS => "ENOSYS",
        EFTYPE => "EFTYPE",
        EOVERFLOW => "EOVERFLOW",
        ECANCELED => "ECANCELED",
        EILSEQ => "EILSEQ",
        ENOATTR => "ENOATTR",
        ENOTCAPABLE => "ENOTCAPABLE",
        _ => "?",
    }
}

// ---------------------------------------------------------------------------
// open(2) flags (bsd/sys/fcntl.h)
// ---------------------------------------------------------------------------

pub const O_RDONLY: i32 = 0x0000;
pub const O_WRONLY: i32 = 0x0001;
pub const O_RDWR: i32 = 0x0002;
pub const O_ACCMODE: i32 = 0x0003;
pub const O_NONBLOCK: i32 = 0x0000_0004;
pub const O_APPEND: i32 = 0x0000_0008;
pub const O_SHLOCK: i32 = 0x0000_0010;
pub const O_EXLOCK: i32 = 0x0000_0020;
pub const O_ASYNC: i32 = 0x0000_0040;
pub const O_SYNC: i32 = 0x0000_0080;
pub const O_NOFOLLOW: i32 = 0x0000_0100;
pub const O_CREAT: i32 = 0x0000_0200;
pub const O_TRUNC: i32 = 0x0000_0400;
pub const O_EXCL: i32 = 0x0000_0800;
pub const O_EVTONLY: i32 = 0x0000_8000;
pub const O_NOCTTY: i32 = 0x0002_0000;
pub const O_DIRECTORY: i32 = 0x0010_0000;
pub const O_SYMLINK: i32 = 0x0020_0000;
pub const O_DSYNC: i32 = 0x0040_0000;
pub const O_CLOEXEC: i32 = 0x0100_0000;
pub const O_CLOFORK: i32 = 0x0800_0000;
pub const O_NOFOLLOW_ANY: i32 = 0x2000_0000;
pub const O_EXEC: i32 = 0x4000_0000;
pub const O_SEARCH: i32 = O_EXEC | O_DIRECTORY;
pub const O_RESOLVE_BENEATH: i32 = 0x0000_1000;
pub const O_UNIQUE: i32 = 0x0000_2000;

// ---------------------------------------------------------------------------
// fcntl(2) (bsd/sys/fcntl.h)
// ---------------------------------------------------------------------------

pub const F_DUPFD: i32 = 0;
pub const F_GETFD: i32 = 1;
pub const F_SETFD: i32 = 2;
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const F_GETOWN: i32 = 5;
pub const F_SETOWN: i32 = 6;
pub const F_GETLK: i32 = 7;
pub const F_SETLK: i32 = 8;
pub const F_SETLKW: i32 = 9;
pub const F_SETLKWTIMEOUT: i32 = 10;
pub const F_FLUSH_DATA: i32 = 40;
pub const F_CHKCLEAN: i32 = 41;
pub const F_PREALLOCATE: i32 = 42;
pub const F_SETSIZE: i32 = 43;
pub const F_RDADVISE: i32 = 44;
pub const F_RDAHEAD: i32 = 45;
pub const F_NOCACHE: i32 = 48;
pub const F_LOG2PHYS: i32 = 49;
pub const F_GETPATH: i32 = 50;
pub const F_FULLFSYNC: i32 = 51;
pub const F_PATHPKG_CHECK: i32 = 52;
pub const F_FREEZE_FS: i32 = 53;
pub const F_THAW_FS: i32 = 54;
pub const F_GLOBAL_NOCACHE: i32 = 55;
pub const F_ADDSIGS: i32 = 59;
pub const F_ADDFILESIGS: i32 = 61;
pub const F_NODIRECT: i32 = 62;
pub const F_GETPROTECTIONCLASS: i32 = 63;
pub const F_SETPROTECTIONCLASS: i32 = 64;
pub const F_LOG2PHYS_EXT: i32 = 65;
pub const F_GETLKPID: i32 = 66;
pub const F_DUPFD_CLOEXEC: i32 = 67;
pub const F_SETBACKINGSTORE: i32 = 70;
pub const F_GETPATH_MTMINFO: i32 = 71;
pub const F_GETCODEDIR: i32 = 72;
pub const F_SETNOSIGPIPE: i32 = 73;
pub const F_GETNOSIGPIPE: i32 = 74;
pub const F_TRANSCODEKEY: i32 = 75;
pub const F_SINGLE_WRITER: i32 = 76;
pub const F_GETPROTECTIONLEVEL: i32 = 77;
pub const F_FINDSIGS: i32 = 78;
pub const F_GETDEFAULTPROTLEVEL: i32 = 79;
pub const F_ADDFILESIGS_FOR_DYLD_SIM: i32 = 83;
pub const F_BARRIERFSYNC: i32 = 85;
pub const F_OFD_SETLK: i32 = 90;
pub const F_OFD_SETLKW: i32 = 91;
pub const F_OFD_GETLK: i32 = 92;
pub const F_OFD_SETLKWTIMEOUT: i32 = 93;
pub const F_ADDFILESIGS_RETURN: i32 = 97;
pub const F_CHECK_LV: i32 = 98;
pub const F_PUNCHHOLE: i32 = 99;
pub const F_TRIM_ACTIVE_FILE: i32 = 100;
pub const F_SPECULATIVE_READ: i32 = 101;
pub const F_GETPATH_NOFIRMLINK: i32 = 102;
pub const F_ADDFILESIGS_INFO: i32 = 103;
pub const F_ADDFILESUPPL: i32 = 104;
pub const F_GETSIGSINFO: i32 = 105;
pub const F_SETLEASE: i32 = 106;
pub const F_GETLEASE: i32 = 107;
pub const F_TRANSFEREXTENTS: i32 = 110;
pub const F_ATTRIBUTION_TAG: i32 = 111;
pub const F_NOCACHE_EXT: i32 = 112;
pub const F_ADDSIGS_MAIN_BINARY: i32 = 113;
pub const F_OFD_GETLKPID: i32 = 94;

/// `F_RDLCK`/`F_WRLCK`/`F_UNLCK` record-lock types.
pub const F_RDLCK: i16 = 1;
pub const F_UNLCK: i16 = 2;
pub const F_WRLCK: i16 = 3;

/// `F_PREALLOCATE` flags and position modes.
pub const F_ALLOCATECONTIG: u32 = 0x2;
pub const F_ALLOCATEALL: u32 = 0x4;
pub const F_ALLOCATEPERSIST: u32 = 0x8;
pub const F_PEOFPOSMODE: i32 = 3;
pub const F_VOLPOSMODE: i32 = 4;

/// `flock(2)` operations.
pub const LOCK_SH: i32 = 0x01;
pub const LOCK_EX: i32 = 0x02;
pub const LOCK_NB: i32 = 0x04;
pub const LOCK_UN: i32 = 0x08;

/// `F_GETSIGSINFO` requests and `F_ATTRIBUTION_TAG` flags.
pub const GETSIGSINFO_PLATFORM_BINARY: i32 = 1;
pub const F_CREATE_TAG: u32 = 0x1;
pub const F_DELETE_TAG: u32 = 0x2;
pub const F_QUERY_TAG: u32 = 0x4;

/// `FD_CLOEXEC`: the only per-descriptor flag bit used on Darwin.
pub const FD_CLOEXEC: u32 = 1;
/// `FD_CLOFORK` (bsd/sys/fcntl_private.h).
pub const FD_CLOFORK: u32 = 2;

// ---------------------------------------------------------------------------
// openat/fstatat/access flags
// ---------------------------------------------------------------------------

pub const AT_FDCWD: i32 = -2;
pub const AT_EACCESS: i32 = 0x0010;
pub const AT_SYMLINK_NOFOLLOW: i32 = 0x0020;
pub const AT_SYMLINK_FOLLOW: i32 = 0x0040;
pub const AT_REMOVEDIR: i32 = 0x0080;
pub const AT_REALDEV: i32 = 0x0200;
pub const AT_FDONLY: i32 = 0x0400;
pub const AT_SYMLINK_NOFOLLOW_ANY: i32 = 0x0800;
pub const AT_RESOLVE_BENEATH: i32 = 0x2000;

/// `access(2)` amode bits (bsd/sys/unistd.h).
pub const F_OK: i32 = 0;
pub const X_OK: i32 = 1;
pub const W_OK: i32 = 2;
pub const R_OK: i32 = 4;

// ---------------------------------------------------------------------------
// lseek(2) whence (bsd/sys/unistd.h)
// ---------------------------------------------------------------------------

pub const SEEK_SET: i32 = 0;
pub const SEEK_CUR: i32 = 1;
pub const SEEK_END: i32 = 2;
pub const SEEK_HOLE: i32 = 3;
pub const SEEK_DATA: i32 = 4;

// ---------------------------------------------------------------------------
// File mode bits (bsd/sys/stat.h, bsd/sys/_types/_s_ifmt.h)
// ---------------------------------------------------------------------------

pub const S_IFMT: u16 = 0o170000;
pub const S_IFIFO: u16 = 0o010000;
pub const S_IFCHR: u16 = 0o020000;
pub const S_IFDIR: u16 = 0o040000;
pub const S_IFBLK: u16 = 0o060000;
pub const S_IFREG: u16 = 0o100000;
pub const S_IFLNK: u16 = 0o120000;
pub const S_IFSOCK: u16 = 0o140000;
pub const S_IFWHT: u16 = 0o160000;

pub const S_IRUSR: u16 = 0o400;
pub const S_IWUSR: u16 = 0o200;
pub const S_IXUSR: u16 = 0o100;
pub const S_IRGRP: u16 = 0o040;
pub const S_IWGRP: u16 = 0o020;
pub const S_IXGRP: u16 = 0o010;
pub const S_IROTH: u16 = 0o004;
pub const S_IWOTH: u16 = 0o002;
pub const S_IXOTH: u16 = 0o001;

/// `S_ISDIR(m)`-style type test on a raw `st_mode`.
pub const fn is_dir_mode(mode: u16) -> bool {
    mode & S_IFMT == S_IFDIR
}

// ---------------------------------------------------------------------------
// Directory entry types (bsd/sys/dirent.h)
// ---------------------------------------------------------------------------

pub const DT_UNKNOWN: u8 = 0;
pub const DT_FIFO: u8 = 1;
pub const DT_CHR: u8 = 2;
pub const DT_DIR: u8 = 4;
pub const DT_BLK: u8 = 6;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;
pub const DT_SOCK: u8 = 12;
pub const DT_WHT: u8 = 14;

/// `MAXPATHLEN` / `PATH_MAX` on Darwin.
pub const MAXPATHLEN: usize = 1024;
/// `NAME_MAX` on Darwin.
pub const NAME_MAX: usize = 255;

// ---------------------------------------------------------------------------
// struct stat64 / struct stat (LP64, `__DARWIN_64_BIT_INO_T`)
// ---------------------------------------------------------------------------
//
// Layout verified against bsd/sys/stat.h `__DARWIN_STRUCT_STAT64` on arm64:
//
//   0   dev_t      st_dev        i32
//   4   mode_t     st_mode       u16
//   6   nlink_t    st_nlink      u16
//   8   ino64_t    st_ino        u64
//   16  uid_t      st_uid        u32
//   20  gid_t      st_gid        u32
//   24  dev_t      st_rdev       i32
//       (4 bytes padding)
//   32  timespec   st_atimespec  { i64 sec, i64 nsec }
//   48  timespec   st_mtimespec
//   64  timespec   st_ctimespec
//   80  timespec   st_birthtimespec
//   96  off_t      st_size       i64
//   104 blkcnt_t   st_blocks     i64
//   112 blksize_t  st_blksize    i32
//   116 uint32     st_flags      u32
//   120 uint32     st_gen        u32
//   124 int32      st_lspare     i32
//   128 int64      st_qspare[2]  [i64; 2]
//   = 144 bytes

pub const STAT64_SIZE: usize = 144;

pub const STAT64_OFF_DEV: usize = 0;
pub const STAT64_OFF_MODE: usize = 4;
pub const STAT64_OFF_NLINK: usize = 6;
pub const STAT64_OFF_INO: usize = 8;
pub const STAT64_OFF_UID: usize = 16;
pub const STAT64_OFF_GID: usize = 20;
pub const STAT64_OFF_RDEV: usize = 24;
pub const STAT64_OFF_ATIME: usize = 32;
pub const STAT64_OFF_ATIME_NSEC: usize = 40;
pub const STAT64_OFF_MTIME: usize = 48;
pub const STAT64_OFF_MTIME_NSEC: usize = 56;
pub const STAT64_OFF_CTIME: usize = 64;
pub const STAT64_OFF_CTIME_NSEC: usize = 72;
pub const STAT64_OFF_BIRTHTIME: usize = 80;
pub const STAT64_OFF_BIRTHTIME_NSEC: usize = 88;
pub const STAT64_OFF_SIZE: usize = 96;
pub const STAT64_OFF_BLOCKS: usize = 104;
pub const STAT64_OFF_BLKSIZE: usize = 112;
pub const STAT64_OFF_FLAGS: usize = 116;
pub const STAT64_OFF_GEN: usize = 120;
pub const STAT64_OFF_LSPARE: usize = 124;
pub const STAT64_OFF_QSPARE: usize = 128;

/// Darwin arm64 `struct stat` / `struct stat64` (both are this 144-byte
/// 64-bit-inode layout; the kernel backs syscalls 188/189/190 and
/// 338/339/340 with it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stat64 {
    pub st_dev: i32,
    pub st_mode: u16,
    pub st_nlink: u16,
    pub st_ino: u64,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: i32,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    pub st_birthtime: i64,
    pub st_birthtime_nsec: i64,
    pub st_size: i64,
    pub st_blocks: i64,
    pub st_blksize: i32,
    pub st_flags: u32,
    pub st_gen: u32,
    pub st_lspare: i32,
    pub st_qspare: [i64; 2],
}

fn put_u16(out: &mut [u8], off: usize, v: u16) {
    out[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut [u8], off: usize, v: u64) {
    out[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn get_u16(src: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([src[off], src[off + 1]])
}

fn get_u32(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

fn get_u64(src: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&src[off..off + 8]);
    u64::from_le_bytes(b)
}

impl Stat64 {
    /// Serializes the record in little-endian Darwin arm64 layout.
    pub fn encode(&self) -> [u8; STAT64_SIZE] {
        let mut out = [0u8; STAT64_SIZE];
        put_u32(&mut out, STAT64_OFF_DEV, self.st_dev as u32);
        put_u16(&mut out, STAT64_OFF_MODE, self.st_mode);
        put_u16(&mut out, STAT64_OFF_NLINK, self.st_nlink);
        put_u64(&mut out, STAT64_OFF_INO, self.st_ino);
        put_u32(&mut out, STAT64_OFF_UID, self.st_uid);
        put_u32(&mut out, STAT64_OFF_GID, self.st_gid);
        put_u32(&mut out, STAT64_OFF_RDEV, self.st_rdev as u32);
        put_u64(&mut out, STAT64_OFF_ATIME, self.st_atime as u64);
        put_u64(&mut out, STAT64_OFF_ATIME_NSEC, self.st_atime_nsec as u64);
        put_u64(&mut out, STAT64_OFF_MTIME, self.st_mtime as u64);
        put_u64(&mut out, STAT64_OFF_MTIME_NSEC, self.st_mtime_nsec as u64);
        put_u64(&mut out, STAT64_OFF_CTIME, self.st_ctime as u64);
        put_u64(&mut out, STAT64_OFF_CTIME_NSEC, self.st_ctime_nsec as u64);
        put_u64(&mut out, STAT64_OFF_BIRTHTIME, self.st_birthtime as u64);
        put_u64(
            &mut out,
            STAT64_OFF_BIRTHTIME_NSEC,
            self.st_birthtime_nsec as u64,
        );
        put_u64(&mut out, STAT64_OFF_SIZE, self.st_size as u64);
        put_u64(&mut out, STAT64_OFF_BLOCKS, self.st_blocks as u64);
        put_u32(&mut out, STAT64_OFF_BLKSIZE, self.st_blksize as u32);
        put_u32(&mut out, STAT64_OFF_FLAGS, self.st_flags);
        put_u32(&mut out, STAT64_OFF_GEN, self.st_gen);
        put_u32(&mut out, STAT64_OFF_LSPARE, self.st_lspare as u32);
        put_u64(&mut out, STAT64_OFF_QSPARE, self.st_qspare[0] as u64);
        put_u64(&mut out, STAT64_OFF_QSPARE + 8, self.st_qspare[1] as u64);
        out
    }

    /// Parses a little-endian Darwin arm64 `struct stat64` record.
    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() < STAT64_SIZE {
            return None;
        }
        Some(Self {
            st_dev: get_u32(src, STAT64_OFF_DEV) as i32,
            st_mode: get_u16(src, STAT64_OFF_MODE),
            st_nlink: get_u16(src, STAT64_OFF_NLINK),
            st_ino: get_u64(src, STAT64_OFF_INO),
            st_uid: get_u32(src, STAT64_OFF_UID),
            st_gid: get_u32(src, STAT64_OFF_GID),
            st_rdev: get_u32(src, STAT64_OFF_RDEV) as i32,
            st_atime: get_u64(src, STAT64_OFF_ATIME) as i64,
            st_atime_nsec: get_u64(src, STAT64_OFF_ATIME_NSEC) as i64,
            st_mtime: get_u64(src, STAT64_OFF_MTIME) as i64,
            st_mtime_nsec: get_u64(src, STAT64_OFF_MTIME_NSEC) as i64,
            st_ctime: get_u64(src, STAT64_OFF_CTIME) as i64,
            st_ctime_nsec: get_u64(src, STAT64_OFF_CTIME_NSEC) as i64,
            st_birthtime: get_u64(src, STAT64_OFF_BIRTHTIME) as i64,
            st_birthtime_nsec: get_u64(src, STAT64_OFF_BIRTHTIME_NSEC) as i64,
            st_size: get_u64(src, STAT64_OFF_SIZE) as i64,
            st_blocks: get_u64(src, STAT64_OFF_BLOCKS) as i64,
            st_blksize: get_u32(src, STAT64_OFF_BLKSIZE) as i32,
            st_flags: get_u32(src, STAT64_OFF_FLAGS),
            st_gen: get_u32(src, STAT64_OFF_GEN),
            st_lspare: get_u32(src, STAT64_OFF_LSPARE) as i32,
            st_qspare: [
                get_u64(src, STAT64_OFF_QSPARE) as i64,
                get_u64(src, STAT64_OFF_QSPARE + 8) as i64,
            ],
        })
    }
}

// ---------------------------------------------------------------------------
// struct dirent (LP64: `__DARWIN_STRUCT_DIRENTRY` / `struct direntry`)
// ---------------------------------------------------------------------------
//
//   0   u64   d_ino
//   8   u64   d_seekoff
//   16  u16   d_reclen
//   18  u16   d_namlen
//   20  u8    d_type
//   21  char  d_name[1024]   (MAXPATHLEN bytes, NUL terminated)
//   sizeof = 1048 (8-byte aligned)
//
// Records in a getdirentries64 buffer are packed back-to-back with
// `d_reclen` padded to an 8-byte boundary, mirroring XNU's `DIRENT64_LEN`:
// `(sizeof(direntry) + namlen - (MAXPATHLEN - 1) + 7) & ~7`.

pub const DIRENT64_OFF_INO: usize = 0;
pub const DIRENT64_OFF_SEEKOFF: usize = 8;
pub const DIRENT64_OFF_RECLEN: usize = 16;
pub const DIRENT64_OFF_NAMELEN: usize = 18;
pub const DIRENT64_OFF_TYPE: usize = 20;
pub const DIRENT64_OFF_NAME: usize = 21;
/// `sizeof(struct direntry)` on LP64 Darwin.
pub const DIRENT64_SIZE: usize = 1048;
/// Capacity of `d_name` (including the terminating NUL).
pub const DIRENT64_NAME_CAPACITY: usize = MAXPATHLEN;

/// Length of a dirent record for a name of `namlen` bytes, padded to 8 bytes.
pub const fn dirent64_reclen(namlen: usize) -> usize {
    (DIRENT64_SIZE + namlen - (MAXPATHLEN - 1) + 7) & !7
}

/// Encodes one directory entry into `out` (which must be at least
/// [`dirent64_reclen`]`(name.len())` bytes) and returns the record length.
/// Names longer than 1023 bytes are truncated.
pub fn encode_dirent64(ino: u64, seekoff: u64, dtype: u8, name: &[u8], out: &mut [u8]) -> usize {
    let namlen = name.len().min(DIRENT64_NAME_CAPACITY - 1);
    let reclen = dirent64_reclen(namlen);
    debug_assert!(out.len() >= reclen);
    for b in &mut out[..reclen] {
        *b = 0;
    }
    put_u64(out, DIRENT64_OFF_INO, ino);
    put_u64(out, DIRENT64_OFF_SEEKOFF, seekoff);
    put_u16(out, DIRENT64_OFF_RECLEN, reclen as u16);
    put_u16(out, DIRENT64_OFF_NAMELEN, namlen as u16);
    out[DIRENT64_OFF_TYPE] = dtype;
    out[DIRENT64_OFF_NAME..DIRENT64_OFF_NAME + namlen].copy_from_slice(&name[..namlen]);
    // d_name[namlen] is already 0 from the zero fill above.
    reclen
}

/// `getdirentries64` treats buffers of at least this size as "extended":
/// the kernel reserves the last 4 bytes for a flags word.
pub const GETDIRENTRIES64_EXTENDED_BUFSIZE: usize = 1024;
/// Flag written into the trailing 4 bytes of an extended buffer at EOF.
pub const GETDIRENTRIES64_EOF: u32 = 1 << 0;

// ---------------------------------------------------------------------------
// Sockets (bsd/sys/socket.h) - local-domain subset only
// ---------------------------------------------------------------------------

pub const AF_UNIX: i32 = 1;
pub const AF_INET: i32 = 2;
pub const AF_ROUTE: i32 = 17;
pub const AF_LINK: i32 = 18;
pub const AF_INET6: i32 = 30;
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_RAW: i32 = 4;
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
pub const SO_ACCEPTCONN: i32 = 0x0002;
pub const SO_DEBUG: i32 = 0x0001;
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

pub const IFF_UP: u16 = 0x1;
pub const IFF_BROADCAST: u16 = 0x2;
pub const IFF_LOOPBACK: u16 = 0x8;
pub const IFF_RUNNING: u16 = 0x40;
pub const IFF_NOARP: u16 = 0x80;
pub const IFF_MULTICAST: u16 = 0x8000;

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
// Extended attributes (bsd/sys/xattr.h)
// ---------------------------------------------------------------------------

pub const XATTR_NOFOLLOW: i32 = 0x0001;
pub const XATTR_CREATE: i32 = 0x0002;
pub const XATTR_REPLACE: i32 = 0x0004;
pub const XATTR_NOSECURITY: i32 = 0x0008;
pub const XATTR_NODEFAULT: i32 = 0x0010;
pub const XATTR_SHOWCOMPRESSION: i32 = 0x0020;
pub const XATTR_NOFOLLOW_ANY: i32 = 0x0040;
pub const XATTR_RESOLVE_BENEATH: i32 = 0x0080;
pub const XATTR_MAXNAMELEN: usize = 127;
pub const XATTR_MAXSIZE: usize = i32::MAX as usize;

// ---------------------------------------------------------------------------
// renameatx_np / renamex_np flags (bsd/sys/stdio.h)
// ---------------------------------------------------------------------------

pub const RENAME_SECLUDE: u32 = 0x0000_0001;
pub const RENAME_SWAP: u32 = 0x0000_0002;
pub const RENAME_EXCL: u32 = 0x0000_0004;
pub const RENAME_NOFOLLOW_ANY: u32 = 0x0000_0010;
pub const RENAME_RESOLVE_BENEATH: u32 = 0x0000_0020;

// ---------------------------------------------------------------------------
// copyfile / clonefile ABI flags
// ---------------------------------------------------------------------------

pub const CPF_OVERWRITE: i32 = 0x0001;
pub const CPF_IGNORE_MODE: i32 = 0x0002;
pub const CPF_MASK: i32 = CPF_OVERWRITE | CPF_IGNORE_MODE;

pub const CLONE_NOFOLLOW: u32 = 0x0001;
pub const CLONE_NOOWNERCOPY: u32 = 0x0002;
pub const CLONE_ACL: u32 = 0x0004;
pub const CLONE_NOFOLLOW_ANY: u32 = 0x0008;
pub const CLONE_RESOLVE_BENEATH: u32 = 0x0010;

// ---------------------------------------------------------------------------
// statfs / mount flags (bsd/sys/mount.h)
// ---------------------------------------------------------------------------

pub const MNT_RDONLY: u32 = 0x0000_0001;
pub const MNT_SYNCHRONOUS: u32 = 0x0000_0002;
pub const MNT_NOEXEC: u32 = 0x0000_0004;
pub const MNT_NOSUID: u32 = 0x0000_0008;
pub const MNT_NODEV: u32 = 0x0000_0010;
pub const MNT_UNION: u32 = 0x0000_0020;
pub const MNT_ASYNC: u32 = 0x0000_0040;
pub const MNT_CPROTECT: u32 = 0x0000_0080;
pub const MNT_EXPORTED: u32 = 0x0000_0100;
pub const MNT_REMOVABLE: u32 = 0x0000_0200;
pub const MNT_QUARANTINE: u32 = 0x0000_0400;
pub const MNT_LOCAL: u32 = 0x0000_1000;
pub const MNT_QUOTA: u32 = 0x0000_2000;
pub const MNT_ROOTFS: u32 = 0x0000_4000;
pub const MNT_DOVOLFS: u32 = 0x0000_8000;
pub const MNT_UPDATE: u32 = 0x0001_0000;
pub const MNT_FORCE: u32 = 0x0008_0000;
pub const MNT_DONTBROWSE: u32 = 0x0010_0000;
pub const MNT_JOURNALED: u32 = 0x0080_0000;
pub const MNT_NOATIME: u32 = 0x1000_0000;

/// Flags reported for the synthetic read-only sealed APFS root volume.
pub const ROOT_MOUNT_FLAGS: u32 = MNT_RDONLY
    | MNT_NOSUID
    | MNT_NODEV
    | MNT_LOCAL
    | MNT_ROOTFS
    | MNT_DOVOLFS
    | MNT_JOURNALED;

/// Flags reported for the synthetic devfs mount at `/dev`.
pub const DEVFS_MOUNT_FLAGS: u32 =
    MNT_RDONLY | MNT_NODEV | MNT_LOCAL | MNT_DOVOLFS | MNT_DONTBROWSE;

/// Flags reported for the synthetic Data volume at `/System/Volumes/Data`.
pub const DATA_MOUNT_FLAGS: u32 = MNT_NOSUID
    | MNT_NODEV
    | MNT_LOCAL
    | MNT_DOVOLFS
    | MNT_DONTBROWSE
    | MNT_JOURNALED;

pub const STATFS64_SIZE: usize = 2168;

// ---------------------------------------------------------------------------
// Block-device ioctls (bsd/sys/disk.h + IOMediaBSDClient.h, Darwin encoding)
// ---------------------------------------------------------------------------

/// `_IO('d', 21)`: eject media (synthetic media is fixed: `EPERM`).
pub const DKIOCEJECT: u32 = 0x2000_6415;
/// `_IOW('d', 22, dk_synchronize_t)`: synchronize media cache.
pub const DKIOCSYNCHRONIZE: u32 = 0x8018_6416;
/// `_IO('d', 22)`: flush media cache.
pub const DKIOCSYNCHRONIZECACHE: u32 = 0x2000_6416;
/// `_IOR('d', 23, uint32_t)`: media formatted flag.
pub const DKIOCISFORMATTED: u32 = 0x4004_6417;
/// `_IOR('d', 24, uint32_t)`: logical block size.
pub const DKIOCGETBLOCKSIZE: u32 = 0x4004_6418;
/// `_IOW('d', 24, uint32_t)`: set logical block size.
pub const DKIOCSETBLOCKSIZE: u32 = 0x8004_6418;
/// `_IOR('d', 25, uint64_t)`: logical block count.
pub const DKIOCGETBLOCKCOUNT: u32 = 0x4008_6419;
/// `_IOWR('d', 26, dk_format_capacities_t)`: formattable capacities.
pub const DKIOCGETFORMATCAPACITIES: u32 = 0xc010_641a;
/// `_IOW('d', 26, dk_format_capacity_t)`: format media.
pub const DKIOCFORMAT: u32 = 0x8010_641a;
/// `_IOR('d', 27, uint32_t)`: BSD unit number.
pub const DKIOCGETBSDUNIT: u32 = 0x4004_641b;
/// `_IOR('d', 28, dk_firmware_path_t)`: firmware path (128 bytes).
pub const DKIOCGETFIRMWAREPATH: u32 = 0x4080_641c;
/// `_IOR('d', 29, uint32_t)`: media writable flag.
pub const DKIOCISWRITABLE: u32 = 0x4004_641d;
/// `_IO('d', 30)`: request idle.
pub const DKIOCREQUESTIDLE: u32 = 0x2000_641e;
/// `_IOW('d', 31, dk_unmap_t)`: unmap extents.
pub const DKIOCUNMAP: u32 = 0x8010_641f;
/// `_IOR('d', 33, uint64_t)`: physical device location.
pub const DKIOCGETLOCATION: u32 = 0x4008_6421;
/// `_IOR('d', 64, uint64_t)`: maximum read block count.
pub const DKIOCGETMAXBLOCKCOUNTREAD: u32 = 0x4008_6440;
/// `_IOR('d', 65, uint64_t)`: maximum write block count.
pub const DKIOCGETMAXBLOCKCOUNTWRITE: u32 = 0x4008_6441;
/// `_IOR('d', 66, uint64_t)`: maximum read segment count.
pub const DKIOCGETMAXSEGMENTCOUNTREAD: u32 = 0x4008_6442;
/// `_IOR('d', 67, uint64_t)`: maximum write segment count.
pub const DKIOCGETMAXSEGMENTCOUNTWRITE: u32 = 0x4008_6443;
/// `_IOR('d', 68, uint64_t)`: maximum read segment byte count.
pub const DKIOCGETMAXSEGMENTBYTECOUNTREAD: u32 = 0x4008_6444;
/// `_IOR('d', 69, uint64_t)`: maximum write segment byte count.
pub const DKIOCGETMAXSEGMENTBYTECOUNTWRITE: u32 = 0x4008_6445;
/// `_IOR('d', 70, uint64_t)`: maximum read byte count.
pub const DKIOCGETMAXBYTECOUNTREAD: u32 = 0x4008_6446;
/// `_IOR('d', 71, uint64_t)`: maximum write byte count.
pub const DKIOCGETMAXBYTECOUNTWRITE: u32 = 0x4008_6447;
/// `_IOR('d', 72, uint32_t)`: virtual device flag.
pub const DKIOCISVIRTUAL: u32 = 0x4004_6448;
/// `_IOR('d', 73, uint64_t)`: partition base offset.
pub const DKIOCGETBASE: u32 = 0x4008_6449;
/// `_IOR('d', 74, uint64_t)`: minimum segment alignment in bytes.
pub const DKIOCGETMINSEGMENTALIGNMENTBYTECOUNT: u32 = 0x4008_644a;
/// `_IOR('d', 75, uint64_t)`: maximum segment addressable bit count.
pub const DKIOCGETMAXSEGMENTADDRESSABLEBITCOUNT: u32 = 0x4008_644b;
/// `_IOR('d', 76, uint32_t)`: device feature set.
pub const DKIOCGETFEATURES: u32 = 0x4004_644c;
/// `_IOR('d', 77, uint32_t)`: physical block size.
pub const DKIOCGETPHYSICALBLOCKSIZE: u32 = 0x4004_644d;
/// `_IOR('d', 78, uint32_t)`: command queue depth.
pub const DKIOCGETCOMMANDPOOLSIZE: u32 = 0x4004_644e;
/// `_IOR('d', 79, uint32_t)`: solid-state media flag.
pub const DKIOCISSOLIDSTATE: u32 = 0x4004_644f;
/// `_IOWR('d', 79, dk_provision_status_t)`: provision status.
pub const DKIOCGETPROVISIONSTATUS: u32 = 0xc028_644f;
/// `_IOR('d', 80, dk_error_description_t)`: last error description.
pub const DKIOCGETERRORDESCRIPTION: u32 = 0x4020_6450;
/// `_IOR('d', 80, uint64_t)`: throttle mask.
pub const DKIOCGETTHROTTLEMASK: u32 = 0x4008_6450;
/// `_IOR('d', 86, uint32_t)`: encryption type.
pub const DKIOCGETENCRYPTIONTYPE: u32 = 0x4004_6456;
/// `_IOR('d', 87, uint32_t)`: low power mode flag.
pub const DKIOCISLOWPOWERMODE: u32 = 0x4004_6457;
/// `_IOR('d', 88, uint32_t)`: minimum I/O saturation byte count.
pub const DKIOCGETIOMINSATURATIONBYTECOUNT: u32 = 0x4004_6458;

/// Synthetic volume-name query (not an XNU `disk.h` ioctl): fills a
/// 128-byte NUL-terminated UTF-8 name.  `_IOR('d', 100, char[128])`.
pub const DKIOCGETVOLUMENAME: u32 = 0x4080_6464;

// ---------------------------------------------------------------------------
// chflags(2) flags (bsd/sys/stat.h)
// ---------------------------------------------------------------------------

pub const UF_SETTABLE: u32 = 0x0000_ffff;
pub const UF_NODUMP: u32 = 0x0000_0001;
pub const UF_IMMUTABLE: u32 = 0x0000_0002;
pub const UF_APPEND: u32 = 0x0000_0004;
pub const UF_OPAQUE: u32 = 0x0000_0008;
pub const UF_COMPRESSED: u32 = 0x0000_0020;
pub const UF_TRACKED: u32 = 0x0000_0040;
pub const UF_DATAVAULT: u32 = 0x0000_0080;
pub const UF_HIDDEN: u32 = 0x0000_8000;
pub const SF_SETTABLE: u32 = 0x3fff_0000;
pub const SF_ARCHIVED: u32 = 0x0001_0000;
pub const SF_IMMUTABLE: u32 = 0x0002_0000;
pub const SF_APPEND: u32 = 0x0004_0000;
pub const SF_RESTRICTED: u32 = 0x0008_0000;
pub const SF_NOUNLINK: u32 = 0x0010_0000;
pub const SF_FIRMLINK: u32 = 0x0080_0000;
pub const SF_DATALESS: u32 = 0x4000_0000;
/// Bits accepted as input to chflags/fchflags/setattrlist.
pub const CHFLAGS_MASK: u32 =
    UF_SETTABLE | SF_SETTABLE | SF_ARCHIVED | SF_IMMUTABLE | SF_APPEND | SF_RESTRICTED
        | SF_NOUNLINK | SF_FIRMLINK | SF_DATALESS;

// ---------------------------------------------------------------------------
// pathconf(2) selectors (bsd/sys/unistd.h)
// ---------------------------------------------------------------------------

pub const PC_LINK_MAX: i32 = 1;
pub const PC_MAX_CANON: i32 = 2;
pub const PC_MAX_INPUT: i32 = 3;
pub const PC_NAME_MAX: i32 = 4;
pub const PC_PATH_MAX: i32 = 5;
pub const PC_PIPE_BUF: i32 = 6;
pub const PC_CHOWN_RESTRICTED: i32 = 7;
pub const PC_NO_TRUNC: i32 = 8;
pub const PC_VDISABLE: i32 = 9;
pub const PC_NAME_CHARS_MAX: i32 = 10;
pub const PC_CASE_SENSITIVE: i32 = 11;
pub const PC_CASE_PRESERVING: i32 = 12;
pub const PC_EXTENDED_SECURITY_NP: i32 = 13;
pub const PC_AUTH_OPAQUE_NP: i32 = 14;
pub const PC_2_SYMLINKS: i32 = 15;
pub const PC_ALLOC_SIZE_MIN: i32 = 16;
pub const PC_ASYNC_IO: i32 = 17;
pub const PC_FILESIZEBITS: i32 = 18;
pub const PC_PRIO_IO: i32 = 19;
pub const PC_REC_INCR_XFER_SIZE: i32 = 20;
pub const PC_REC_MAX_XFER_SIZE: i32 = 21;
pub const PC_REC_MIN_XFER_SIZE: i32 = 22;
pub const PC_REC_XFER_ALIGN: i32 = 23;
pub const PC_SYMLINK_MAX: i32 = 24;
pub const PC_SYNC_IO: i32 = 25;
pub const PC_XATTR_SIZE_BITS: i32 = 26;
pub const PC_MIN_HOLE_SIZE: i32 = 27;

/// POSIX pipe buffer atomicity size on Darwin (PIPE_BUF).
pub const DARWIN_PIPE_BUF: i64 = 512;
