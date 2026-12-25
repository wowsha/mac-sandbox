//! Unit tests for the VFS and its Darwin ABI layout encoders.

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempTree {
    root: PathBuf,
}

impl TempTree {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-vfs-test-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temp root");
        Self { root }
    }

    fn write(&self, rel: &str, data: &[u8]) {
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(p, data).expect("write temp file");
    }

    fn mkdir(&self, rel: &str) {
        fs::create_dir_all(self.root.join(rel)).expect("create temp dir");
    }

    fn vfs(&self) -> Vfs {
        Vfs::new(self.root.clone())
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn fd_err(res: Result<i32, VfsError>) -> u64 {
    match res {
        Ok(fd) => panic!("expected error, got fd {fd}"),
        Err(e) => e.errno(),
    }
}

fn err_of<T: std::fmt::Debug>(res: Result<T, VfsError>) -> u64 {
    match res {
        Ok(v) => panic!("expected error, got {v:?}"),
        Err(e) => e.errno(),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedDirent {
    ino: u64,
    seekoff: u64,
    reclen: usize,
    namlen: usize,
    dtype: u8,
    name: String,
}

fn parse_dirents(buf: &[u8]) -> Vec<ParsedDirent> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < buf.len() {
        let rec = &buf[off..];
        assert!(rec.len() >= 24, "truncated dirent header");
        let ino = u64::from_le_bytes(rec[0..8].try_into().unwrap());
        let seekoff = u64::from_le_bytes(rec[8..16].try_into().unwrap());
        let reclen = u16::from_le_bytes(rec[16..18].try_into().unwrap()) as usize;
        let namlen = u16::from_le_bytes(rec[18..20].try_into().unwrap()) as usize;
        let dtype = rec[20];
        assert_eq!(reclen % 8, 0, "d_reclen must be 8-byte aligned");
        assert!(reclen > 21 + namlen, "d_reclen too small for name");
        assert!(reclen <= rec.len(), "d_reclen runs past buffer");
        let name_bytes = &rec[21..21 + namlen];
        assert_eq!(rec[21 + namlen], 0, "d_name must be NUL terminated");
        let name = String::from_utf8(name_bytes.to_vec()).unwrap();
        out.push(ParsedDirent {
            ino,
            seekoff,
            reclen,
            namlen,
            dtype,
            name,
        });
        off += reclen;
    }
    out
}

// ---------------------------------------------------------------------------
// ABI layout constants and encoders
// ---------------------------------------------------------------------------

#[test]
fn errno_values_match_darwin() {
    assert_eq!(EPERM, 1);
    assert_eq!(ENOENT, 2);
    assert_eq!(EIO, 5);
    assert_eq!(ENXIO, 6);
    assert_eq!(EBADF, 9);
    assert_eq!(ENOMEM, 12);
    assert_eq!(EACCES, 13);
    assert_eq!(EFAULT, 14);
    assert_eq!(EBUSY, 16);
    assert_eq!(EEXIST, 17);
    assert_eq!(ENOTDIR, 20);
    assert_eq!(EISDIR, 21);
    assert_eq!(EINVAL, 22);
    assert_eq!(EMFILE, 24);
    assert_eq!(ENOTTY, 25);
    assert_eq!(ENOSPC, 28);
    assert_eq!(ESPIPE, 29);
    assert_eq!(EROFS, 30);
    assert_eq!(EPIPE, 32);
    assert_eq!(EAGAIN, 35);
    assert_eq!(ENOTSUP, 45);
    assert_eq!(ETIMEDOUT, 60);
    assert_eq!(ELOOP, 62);
    assert_eq!(ENAMETOOLONG, 63);
    assert_eq!(ENOTEMPTY, 66);
    assert_eq!(ENOSYS, 78);
    assert_eq!(EOVERFLOW, 84);
    assert_eq!(ENOATTR, 93);
    assert_eq!(errno_name(ENOENT), "ENOENT");
    assert_eq!(errno_name(ELOOP), "ELOOP");
}

#[test]
fn open_fcntl_and_mode_constants_match_darwin() {
    assert_eq!(O_RDONLY, 0);
    assert_eq!(O_WRONLY, 1);
    assert_eq!(O_RDWR, 2);
    assert_eq!(O_ACCMODE, 3);
    assert_eq!(O_NONBLOCK, 0x4);
    assert_eq!(O_APPEND, 0x8);
    assert_eq!(O_NOFOLLOW, 0x100);
    assert_eq!(O_CREAT, 0x200);
    assert_eq!(O_TRUNC, 0x400);
    assert_eq!(O_EXCL, 0x800);
    assert_eq!(O_DIRECTORY, 0x10_0000);
    assert_eq!(O_SYMLINK, 0x20_0000);
    assert_eq!(O_CLOEXEC, 0x100_0000);
    assert_eq!(O_CLOFORK, 0x800_0000);
    assert_eq!(O_NOFOLLOW_ANY, 0x2000_0000);
    assert_eq!(O_EXEC, 0x4000_0000);
    assert_eq!(O_SEARCH, O_EXEC | O_DIRECTORY);

    assert_eq!(F_DUPFD, 0);
    assert_eq!(F_GETFD, 1);
    assert_eq!(F_SETFD, 2);
    assert_eq!(F_GETFL, 3);
    assert_eq!(F_SETFL, 4);
    assert_eq!(F_GETLK, 7);
    assert_eq!(F_SETLK, 8);
    assert_eq!(F_SETLKW, 9);
    assert_eq!(F_GETPATH, 50);
    assert_eq!(F_DUPFD_CLOEXEC, 67);
    assert_eq!(F_OFD_SETLK, 90);
    assert_eq!(FD_CLOEXEC, 1);
    assert_eq!(FD_CLOFORK, 2);

    assert_eq!(AT_FDCWD, -2);
    assert_eq!(AT_SYMLINK_NOFOLLOW, 0x20);
    assert_eq!(AT_SYMLINK_FOLLOW, 0x40);
    assert_eq!(AT_FDONLY, 0x400);
    assert_eq!(F_OK, 0);
    assert_eq!(X_OK, 1);
    assert_eq!(W_OK, 2);
    assert_eq!(R_OK, 4);
    assert_eq!(SEEK_SET, 0);
    assert_eq!(SEEK_CUR, 1);
    assert_eq!(SEEK_END, 2);
    assert_eq!(SEEK_HOLE, 3);
    assert_eq!(SEEK_DATA, 4);

    assert_eq!(S_IFMT, 0o170000);
    assert_eq!(S_IFIFO, 0o010000);
    assert_eq!(S_IFCHR, 0o020000);
    assert_eq!(S_IFDIR, 0o040000);
    assert_eq!(S_IFBLK, 0o060000);
    assert_eq!(S_IFREG, 0o100000);
    assert_eq!(S_IFLNK, 0o120000);
    assert_eq!(S_IFSOCK, 0o140000);
    assert_eq!(DT_DIR, 4);
    assert_eq!(DT_REG, 8);
    assert_eq!(DT_LNK, 10);
    assert_eq!(DT_CHR, 2);
    assert!(is_dir_mode(S_IFDIR | 0o755));
    assert!(!is_dir_mode(S_IFREG | 0o755));
}

#[test]
fn stat64_layout_is_144_bytes() {
    assert_eq!(STAT64_SIZE, 144);
    // Offsets follow the arm64 `__DARWIN_STRUCT_STAT64` fields.
    let offsets = [
        STAT64_OFF_DEV,
        STAT64_OFF_MODE,
        STAT64_OFF_NLINK,
        STAT64_OFF_INO,
        STAT64_OFF_UID,
        STAT64_OFF_GID,
        STAT64_OFF_RDEV,
        STAT64_OFF_ATIME,
        STAT64_OFF_ATIME_NSEC,
        STAT64_OFF_MTIME,
        STAT64_OFF_MTIME_NSEC,
        STAT64_OFF_CTIME,
        STAT64_OFF_CTIME_NSEC,
        STAT64_OFF_BIRTHTIME,
        STAT64_OFF_BIRTHTIME_NSEC,
        STAT64_OFF_SIZE,
        STAT64_OFF_BLOCKS,
        STAT64_OFF_BLKSIZE,
        STAT64_OFF_FLAGS,
        STAT64_OFF_GEN,
        STAT64_OFF_LSPARE,
        STAT64_OFF_QSPARE,
    ];
    let expected = [
        0usize, 4, 6, 8, 16, 20, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 116, 120, 124,
        128,
    ];
    assert_eq!(offsets, expected);
    // qspare[2] of i64 ends at 128 + 16 == 144.
    assert_eq!(STAT64_OFF_QSPARE + 16, STAT64_SIZE);

    let st = Stat64 {
        st_dev: 0x0100_0001,
        st_mode: S_IFREG | 0o644,
        st_nlink: 3,
        st_ino: 0x1122_3344_5566_7788,
        st_uid: 501,
        st_gid: 20,
        st_rdev: 0x0300_0002,
        st_atime: 1_700_000_001,
        st_atime_nsec: 111,
        st_mtime: 1_700_000_002,
        st_mtime_nsec: 222,
        st_ctime: 1_700_000_003,
        st_ctime_nsec: 333,
        st_birthtime: 1_700_000_004,
        st_birthtime_nsec: 444,
        st_size: 0x1_0000_0005,
        st_blocks: 8,
        st_blksize: 4096,
        st_flags: 0x40,
        st_gen: 7,
        st_lspare: -1,
        st_qspare: [0x0102_0304_0506_0708, -2],
    };
    let bytes = st.encode();
    assert_eq!(bytes.len(), 144);
    // Spot-check raw little-endian field placement.
    assert_eq!(
        u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
        0x0100_0001
    );
    assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]), S_IFREG | 0o644);
    assert_eq!(u16::from_le_bytes([bytes[6], bytes[7]]), 3);
    assert_eq!(
        u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
        0x1122_3344_5566_7788
    );
    assert_eq!(u32::from_le_bytes(bytes[16..20].try_into().unwrap()), 501);
    assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), 20);
    assert_eq!(
        u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
        1_700_000_001
    );
    assert_eq!(u64::from_le_bytes(bytes[40..48].try_into().unwrap()), 111);
    assert_eq!(
        u64::from_le_bytes(bytes[96..104].try_into().unwrap()),
        0x1_0000_0005
    );
    assert_eq!(
        u32::from_le_bytes(bytes[112..116].try_into().unwrap()),
        4096
    );
    assert_eq!(
        u32::from_le_bytes(bytes[116..120].try_into().unwrap()),
        0x40
    );
    assert_eq!(Stat64::decode(&bytes), Some(st));
    assert_eq!(Stat64::decode(&bytes[..143]), None);
}

#[test]
fn dirent64_layout_and_encoding() {
    assert_eq!(DIRENT64_OFF_INO, 0);
    assert_eq!(DIRENT64_OFF_SEEKOFF, 8);
    assert_eq!(DIRENT64_OFF_RECLEN, 16);
    assert_eq!(DIRENT64_OFF_NAMELEN, 18);
    assert_eq!(DIRENT64_OFF_TYPE, 20);
    assert_eq!(DIRENT64_OFF_NAME, 21);
    assert_eq!(DIRENT64_SIZE, 1048);
    assert_eq!(DIRENT64_NAME_CAPACITY, 1024);
    assert_eq!(GETDIRENTRIES64_EXTENDED_BUFSIZE, 1024);
    assert_eq!(GETDIRENTRIES64_EOF, 1);

    for namlen in 0..=1023usize {
        let reclen = dirent64_reclen(namlen);
        assert_eq!(reclen % 8, 0);
        assert!(reclen > 21 + namlen, "namlen {namlen}");
        assert!(reclen <= 1048, "namlen {namlen} -> {reclen}");
        assert!(reclen <= u16::MAX as usize);
    }

    let mut buf = [0xAAu8; 64];
    let n = encode_dirent64(0xdead_beef, 5, DT_REG, b"hello", &mut buf);
    assert_eq!(n, dirent64_reclen(5));
    assert_eq!(
        u64::from_le_bytes(buf[0..8].try_into().unwrap()),
        0xdead_beef
    );
    assert_eq!(u64::from_le_bytes(buf[8..16].try_into().unwrap()), 5);
    assert_eq!(u16::from_le_bytes([buf[16], buf[17]]), n as u16);
    assert_eq!(u16::from_le_bytes([buf[18], buf[19]]), 5);
    assert_eq!(buf[20], DT_REG);
    assert_eq!(&buf[21..27], b"hello\0");
    assert!(buf[27..n].iter().all(|&b| b == 0));
    // Name truncates to 1023 bytes + NUL and still fits the record.
    let mut big = [0u8; 1048];
    let name = vec![b'x'; 2000];
    let n = encode_dirent64(1, 2, DT_REG, &name, &mut big);
    assert_eq!(n, dirent64_reclen(1023));
    assert_eq!(u16::from_le_bytes([big[18], big[19]]), 1023);
    assert_eq!(big[21 + 1023], 0);
}

// ---------------------------------------------------------------------------
// VFS behavior
// ---------------------------------------------------------------------------

#[test]
fn open_read_pread_lseek_close() {
    let tree = TempTree::new();
    tree.write("hello.txt", b"hello, macos world!");
    let mut vfs = tree.vfs();

    // Bad descriptors before any open.
    assert_eq!(err_of(vfs.close(3)), EBADF);
    let mut scratch = [0u8; 4];
    assert_eq!(err_of(vfs.read(3, &mut scratch)), EBADF);
    assert_eq!(err_of(vfs.pread(3, &mut scratch, 0)), EBADF);
    assert_eq!(err_of(vfs.lseek(3, 0, SEEK_SET)), EBADF);
    assert_eq!(err_of(vfs.fstat(3)), EBADF);
    assert_eq!(err_of(vfs.write(3, b"x")), EBADF);
    assert_eq!(err_of(vfs.fsync(3)), EBADF);
    assert_eq!(vfs.fd_path(3), None);

    let fd = vfs.open("/hello.txt", O_RDONLY).expect("open");
    assert_eq!(fd, FIRST_FD);
    assert!(vfs.is_open(fd));
    assert_eq!(vfs.fd_path(fd).as_deref(), Some("/hello.txt"));

    let mut buf = [0u8; 32];
    assert_eq!(vfs.read(fd, &mut buf[..5]).unwrap(), 5);
    assert_eq!(&buf[..5], b"hello");
    let n = vfs.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b", macos world!");
    assert_eq!(vfs.read(fd, &mut buf).unwrap(), 0); // EOF

    // pread does not move the file offset.
    let mut p = [0u8; 5];
    assert_eq!(vfs.pread(fd, &mut p, 7).unwrap(), 5);
    assert_eq!(&p, b"macos");
    assert_eq!(vfs.pread(fd, &mut p, 1000).unwrap(), 0);
    assert_eq!(err_of(vfs.pread(fd, &mut p, -1)), EINVAL);
    assert_eq!(vfs.read(fd, &mut buf).unwrap(), 0);

    // lseek.
    assert_eq!(vfs.lseek(fd, 0, SEEK_SET).unwrap(), 0);
    assert_eq!(vfs.lseek(fd, 7, SEEK_CUR).unwrap(), 7);
    assert_eq!(vfs.read(fd, &mut buf[..5]).unwrap(), 5);
    assert_eq!(&buf[..5], b"macos");
    let len = 19i64;
    assert_eq!(vfs.lseek(fd, -1, SEEK_END).unwrap(), len - 1);
    assert_eq!(vfs.read(fd, &mut buf[..1]).unwrap(), 1);
    assert_eq!(buf[0], b'!');
    assert_eq!(vfs.lseek(fd, 0, SEEK_END).unwrap(), len);
    assert_eq!(vfs.lseek(fd, 0, SEEK_HOLE).unwrap(), len);
    assert_eq!(vfs.lseek(fd, 0, SEEK_DATA).unwrap(), 0);
    assert_eq!(err_of(vfs.lseek(fd, len, SEEK_DATA)), ENXIO);
    assert_eq!(err_of(vfs.lseek(fd, -5, SEEK_CUR)), EINVAL);
    assert_eq!(err_of(vfs.lseek(fd, -100, SEEK_SET)), EINVAL);
    assert_eq!(err_of(vfs.lseek(fd, 0, 12345)), EINVAL);
    // Seeking past EOF is allowed on regular files.
    assert_eq!(vfs.lseek(fd, 100, SEEK_SET).unwrap(), 100);
    assert_eq!(vfs.read(fd, &mut buf).unwrap(), 0);

    vfs.close(fd).unwrap();
    assert!(!vfs.is_open(fd));
    assert_eq!(err_of(vfs.read(fd, &mut buf)), EBADF);
    assert_eq!(err_of(vfs.close(fd)), EBADF);
}

#[test]
fn open_errors_and_read_only_tree() {
    let tree = TempTree::new();
    tree.write("file.txt", b"data");
    tree.mkdir("dir");
    tree.write("dir/inner.txt", b"inner");
    let mut vfs = tree.vfs();

    assert_eq!(fd_err(vfs.open("/missing", O_RDONLY)), ENOENT);
    assert_eq!(fd_err(vfs.open("", O_RDONLY)), ENOENT);
    // Write access to the read-only host tree.
    assert_eq!(fd_err(vfs.open("/file.txt", O_WRONLY)), EROFS);
    assert_eq!(fd_err(vfs.open("/file.txt", O_RDWR)), EROFS);
    assert_eq!(fd_err(vfs.open("/file.txt", O_RDONLY | O_TRUNC)), EROFS);
    assert_eq!(fd_err(vfs.open("/dir", O_WRONLY)), EISDIR);
    assert_eq!(fd_err(vfs.open("/dir", O_RDONLY | O_TRUNC)), EISDIR);
    assert_eq!(fd_err(vfs.open("/new.txt", O_RDONLY | O_CREAT)), EROFS);
    assert_eq!(fd_err(vfs.open("/new.txt", O_WRONLY | O_CREAT,)), EROFS);
    assert_eq!(
        fd_err(vfs.open("/file.txt", O_RDONLY | O_CREAT | O_EXCL)),
        EEXIST
    );
    // O_CREAT on an existing file opened read-only succeeds.
    let fd = vfs
        .open("/file.txt", O_RDONLY | O_CREAT)
        .expect("open existing");
    vfs.close(fd).unwrap();
    assert_eq!(fd_err(vfs.open("/file.txt", O_DIRECTORY)), ENOTDIR);
    let fd = vfs
        .open("/dir/", O_RDONLY | O_DIRECTORY)
        .expect("open dir with trailing slash");
    vfs.close(fd).unwrap();
    assert_eq!(fd_err(vfs.open("/a/../file.txt", O_RDONLY)), ENOENT);

    // Invalid access mode bits (3) are rejected.
    assert_eq!(fd_err(vfs.open("/file.txt", O_ACCMODE)), EINVAL);

    // Overlong paths and components.
    let long_path = format!("/{}", "a".repeat(1100));
    assert_eq!(fd_err(vfs.open(&long_path, O_RDONLY)), ENAMETOOLONG);
    let long_comp = format!("/{}", "b".repeat(256));
    assert_eq!(fd_err(vfs.open(&long_comp, O_RDONLY)), ENAMETOOLONG);

    // Directories and read-only descriptors.
    let dirfd = vfs.open("/dir", O_RDONLY | O_DIRECTORY).expect("open dir");
    let mut buf = [0u8; 16];
    assert_eq!(err_of(vfs.read(dirfd, &mut buf)), EISDIR);
    assert_eq!(err_of(vfs.pread(dirfd, &mut buf, 0)), EISDIR);
    vfs.close(dirfd).unwrap();

    let fd = vfs.open("/file.txt", O_RDONLY).unwrap();
    assert_eq!(err_of(vfs.write(fd, b"nope")), EBADF);
    assert_eq!(err_of(vfs.write(fd, &[])), EBADF);
    assert_eq!(vfs.fsync(fd).unwrap(), ());
    vfs.close(fd).unwrap();
}

#[test]
fn path_traversal_stays_inside_root() {
    let tree = TempTree::new();
    tree.write("inside.txt", b"inside");
    tree.mkdir("sub");
    tree.write("sub/nested.txt", b"nested");
    let mut vfs = tree.vfs();

    // `/..` clamps to the guest root, so `/../inside.txt` is `/inside.txt`.
    let fd = vfs
        .open("/../inside.txt", O_RDONLY)
        .expect("clamped dotdot");
    let mut clamped = [0u8; 16];
    let n = vfs.read(fd, &mut clamped).unwrap();
    assert_eq!(&clamped[..n], b"inside");
    vfs.close(fd).unwrap();
    // Clamped traversal must not escape the host root; `/etc/passwd` itself
    // may be the synthetic read-only fallback, so probe a guaranteed-absent
    // path to check the traversal result.
    assert_eq!(fd_err(vfs.open("/../../etc/macsandbox-absent", O_RDONLY)), ENOENT);
    // A directory is still listed as the root itself.
    let fd = vfs.open("/../../..", O_RDONLY | O_DIRECTORY).expect("root");
    let st = vfs.fstat(fd).unwrap();
    assert_eq!(st.st_ino, inode_of("/"));
    vfs.close(fd).unwrap();

    // `.` and internal `..` work normally.
    let fd = vfs
        .open("/./sub/../inside.txt", O_RDONLY)
        .expect("dot path");
    let mut buf = [0u8; 16];
    let n = vfs.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"inside");
    vfs.close(fd).unwrap();

    let fd = vfs.open("//sub//nested.txt", O_RDONLY).expect("slashes");
    let n = vfs.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"nested");
    vfs.close(fd).unwrap();

    // An outside file next to the temp root must never be reachable.
    let outside_name = format!(
        "macsandbox-vfs-outside-{}-{}.txt",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    );
    let outside = std::env::temp_dir().join(&outside_name);
    fs::write(&outside, b"secret").unwrap();
    let escape_path = format!("/../{outside_name}");
    assert_eq!(fd_err(vfs.open(&escape_path, O_RDONLY)), ENOENT);

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        // Absolute host symlink pointing at the outside file is re-rooted to
        // guest `/` and therefore cannot escape.
        symlink(&outside, tree.root.join("escape")).unwrap();
        assert_eq!(fd_err(vfs.open("/escape", O_RDONLY)), ENOENT);
        // Relative symlink climbing above the guest root is clamped too.
        symlink(
            format!("../../{outside_name}"),
            tree.root.join("rel_escape"),
        )
        .unwrap();
        assert_eq!(fd_err(vfs.open("/rel_escape", O_RDONLY)), ENOENT);
    }

    let _ = fs::remove_file(&outside);
}

#[test]
fn stat_fstat_fstatat_and_access() {
    let tree = TempTree::new();
    tree.write("a.txt", b"abc");
    tree.mkdir("sub");
    tree.write("sub/b.txt", b"bb");
    let mut vfs = tree.vfs();

    let st = vfs.stat("/a.txt").unwrap();
    assert_eq!(st.st_mode & S_IFMT, S_IFREG);
    assert_eq!(st.st_dev, ROOT_DEV);
    assert_eq!(st.st_size, 3);
    assert_eq!(st.st_blocks, 1);
    assert_eq!(st.st_blksize, 4096);
    assert_eq!(st.st_nlink, 1);
    assert_eq!(st.st_ino, inode_of("/a.txt"));
    assert_ne!(st.st_ino, 0);
    assert_eq!(st.st_uid, 0);
    assert_eq!(st.st_gid, 0);
    let bytes = st.encode();
    assert_eq!(Stat64::decode(&bytes), Some(st));

    let dst = vfs.stat("/sub").unwrap();
    assert_eq!(dst.st_mode & S_IFMT, S_IFDIR);
    assert_eq!(dst.st_nlink, 2);
    assert_eq!(dst.st_size, 64);
    assert_eq!(dst.st_ino, inode_of("/sub"));

    assert_eq!(err_of(vfs.stat("/missing")), ENOENT);
    assert_eq!(err_of(vfs.stat("/a.txt/child")), ENOTDIR);
    assert_eq!(err_of(vfs.stat("")), ENOENT);

    // fstat matches stat on the identity/size/type fields (ignoring host
    // atime updates).
    let fd = vfs.open("/a.txt", O_RDONLY).unwrap();
    let fst = vfs.fstat(fd).unwrap();
    assert_eq!(fst.st_ino, st.st_ino);
    assert_eq!(fst.st_mode, st.st_mode);
    assert_eq!(fst.st_size, st.st_size);
    assert_eq!(fst.st_dev, st.st_dev);
    assert_eq!(err_of(vfs.fstat(fd + 100)), EBADF);
    vfs.close(fd).unwrap();

    // fstatat absolute/relative with AT_FDCWD and a directory fd.
    let at1 = vfs.fstatat(AT_FDCWD, "/a.txt", 0).unwrap();
    assert_eq!(at1.st_ino, st.st_ino);
    assert_eq!(at1.st_mode, st.st_mode);
    assert_eq!(at1.st_size, st.st_size);
    let at2 = vfs.fstatat(AT_FDCWD, "a.txt", 0).unwrap();
    assert_eq!(at2.st_ino, st.st_ino);
    assert_eq!(at2.st_size, st.st_size);
    let subfd = vfs.open("/sub", O_RDONLY | O_DIRECTORY).unwrap();
    let bst = vfs.fstatat(subfd, "b.txt", 0).unwrap();
    assert_eq!(bst.st_ino, inode_of("/sub/b.txt"));
    assert_eq!(bst.st_size, 2);
    let abs_at = vfs.fstatat(subfd, "/a.txt", 0).unwrap();
    assert_eq!(abs_at.st_ino, st.st_ino);
    assert_eq!(abs_at.st_size, st.st_size);
    assert_eq!(
        vfs.fstatat(subfd, "missing", 0).unwrap_err().errno(),
        ENOENT
    );
    assert_eq!(
        vfs.fstatat(subfd + 50, "b.txt", 0).unwrap_err().errno(),
        EBADF
    );
    assert_eq!(
        vfs.fstatat(subfd, "b.txt", AT_FDONLY).unwrap().st_ino,
        inode_of("/sub")
    );
    assert_eq!(
        vfs.fstatat(subfd, "", AT_FDONLY).unwrap().st_ino,
        inode_of("/sub")
    );
    vfs.close(subfd).unwrap();
    // Relative resolution against a non-directory fd fails with ENOTDIR.
    let fd = vfs.open("/a.txt", O_RDONLY).unwrap();
    let err = vfs
        .fstatat(fd, "relative", 0)
        .expect_err("ENOTDIR expected");
    assert_eq!(err.errno(), ENOTDIR);
    vfs.close(fd).unwrap();

    // access.
    assert_eq!(vfs.access("/a.txt", F_OK).unwrap(), ());
    assert_eq!(vfs.access("/a.txt", R_OK).unwrap(), ());
    assert_eq!(err_of(vfs.access("/missing", F_OK)), ENOENT);
    assert_eq!(err_of(vfs.access("/a.txt", W_OK)), EACCES);
    assert_eq!(err_of(vfs.access("/a.txt", 8)), EINVAL);
    let dirfd = vfs.open("/sub", O_RDONLY | O_DIRECTORY).unwrap();
    assert_eq!(vfs.faccessat(dirfd, "b.txt", R_OK, 0).unwrap(), ());
    assert_eq!(err_of(vfs.faccessat(dirfd, "missing", R_OK, 0)), ENOENT);
    vfs.close(dirfd).unwrap();

    // Executable path: present in /bin (Windows default) and chmod 0755 on Unix.
    tree.write("bin/tool", b"#!/bin/sh\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            tree.root.join("bin/tool"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    assert_eq!(vfs.access("/bin/tool", R_OK | X_OK).unwrap(), ());
    let tool = vfs.stat("/bin/tool").unwrap();
    assert_ne!(tool.st_mode & 0o111, 0);
}

#[test]
fn symlinks_readlink_and_softlink_fallback() {
    let tree = TempTree::new();
    tree.write("target.txt", b"target-data");
    tree.mkdir("sub");
    tree.write("sub/inner.txt", b"inner-data");
    let mut vfs = tree.vfs();

    // Soft-link fallback (simulates Windows-extracted symlinks as text files).
    tree.write("linkdir", b"/sub");
    let fd = vfs
        .open("/linkdir/inner.txt", O_RDONLY)
        .expect("softlink dir");
    let mut buf = [0u8; 32];
    let n = vfs.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"inner-data");
    vfs.close(fd).unwrap();
    let mut linkbuf = [0u8; 32];
    let n = vfs.readlink("/linkdir", &mut linkbuf).unwrap();
    assert_eq!(&linkbuf[..n], b"/sub");
    // A regular file with ordinary content is not a symlink.
    assert_eq!(err_of(vfs.readlink("/target.txt", &mut linkbuf)), EINVAL);
    // Truncating readlink returns the truncated length without a NUL.
    tree.write("softlong", b"/sub/inner.txt");
    let mut tiny = [0u8; 4];
    assert_eq!(vfs.readlink("/softlong", &mut tiny).unwrap(), 4);
    assert_eq!(&tiny, b"/sub");
    assert_eq!(err_of(vfs.readlink("/softlong", &mut [])), EINVAL);
    assert_eq!(err_of(vfs.readlink("/missing", &mut linkbuf)), ENOENT);

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("target.txt", tree.root.join("link")).unwrap();
        symlink("/sub", tree.root.join("absdir")).unwrap();
        symlink("loop", tree.root.join("loop")).unwrap();

        // stat follows; lstat reports the link.
        let followed = vfs.stat("/link").unwrap();
        assert_eq!(followed.st_mode & S_IFMT, S_IFREG);
        assert_eq!(followed.st_ino, inode_of("/target.txt"));
        assert_eq!(followed.st_size, 11);
        let link_st = vfs.lstat("/link").unwrap();
        assert_eq!(link_st.st_mode & S_IFMT, S_IFLNK);
        assert_eq!(link_st.st_ino, inode_of("/link"));
        assert_eq!(
            vfs.fstatat(AT_FDCWD, "/link", AT_SYMLINK_NOFOLLOW).unwrap(),
            link_st
        );
        assert_eq!(vfs.fstatat(AT_FDCWD, "/link", 0).unwrap(), followed);

        // readlink returns the raw link target.
        let mut out = [0u8; 64];
        let n = vfs.readlink("/link", &mut out).unwrap();
        assert_eq!(&out[..n], b"target.txt");

        // Opening follows by default; O_NOFOLLOW reports ELOOP.
        let fd = vfs.open("/link", O_RDONLY).unwrap();
        let n = vfs.read(fd, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"target-data");
        vfs.close(fd).unwrap();
        assert_eq!(fd_err(vfs.open("/link", O_RDONLY | O_NOFOLLOW)), ELOOP);
        assert_eq!(fd_err(vfs.open("/link", O_RDONLY | O_NOFOLLOW_ANY)), ELOOP);

        // Symlink to a directory resolves through its target; absolute targets
        // are guest-absolute (re-rooted under the host base).
        let fd = vfs
            .open("/absdir/inner.txt", O_RDONLY)
            .expect("abs symlink");
        let n = vfs.read(fd, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"inner-data");
        vfs.close(fd).unwrap();
        assert_eq!(vfs.stat("/absdir").unwrap().st_ino, inode_of("/sub"));

        // Symlink loops return ELOOP.
        assert_eq!(err_of(vfs.stat("/loop")), ELOOP);
        assert_eq!(fd_err(vfs.open("/loop", O_RDONLY)), ELOOP);

        // O_DIRECTORY through a symlink to a file is ENOTDIR.
        assert_eq!(fd_err(vfs.open("/link", O_RDONLY | O_DIRECTORY)), ENOTDIR);
    }
}

#[test]
fn getdirentries64_cookies_and_extended_buffer() {
    let tree = TempTree::new();
    tree.mkdir("dir");
    tree.write("dir/a", b"1");
    tree.write("dir/bb", b"22");
    tree.write("dir/ccc", b"333");
    tree.mkdir("dir/d");
    tree.write("root.txt", b"root");
    let mut vfs = tree.vfs();

    let fd = vfs.open("/dir", O_RDONLY | O_DIRECTORY).expect("open dir");
    let mut buf = [0u8; 256];
    let mut names: Vec<String> = Vec::new();
    let mut expected_cookie = 0i64;
    let mut eof_seen = false;
    loop {
        let de = vfs.getdirentries64(fd, &mut buf).unwrap();
        assert_eq!(de.position, expected_cookie, "start cookie per call");
        if de.bytes == 0 {
            assert!(de.eof);
            break;
        }
        let entries = parse_dirents(&buf[..de.bytes]);
        assert!(!entries.is_empty());
        for ent in &entries {
            assert_eq!(ent.reclen, dirent64_reclen(ent.namlen));
            let expected_ino = match ent.name.as_str() {
                "." => inode_of("/dir"),
                ".." => inode_of("/"),
                other => inode_of(&format!("/dir/{other}")),
            };
            assert_eq!(ent.ino, expected_ino, "inode for {}", ent.name);
            assert_eq!(ent.seekoff, expected_cookie as u64 + 1);
            expected_cookie += 1;
            names.push(ent.name.clone());
        }
        if entries.iter().any(|e| e.name == ".") {
            assert_eq!(entries[0].name, ".");
            assert_eq!(entries[0].dtype, DT_DIR);
            assert_eq!(entries[1].name, "..");
            assert_eq!(entries[1].dtype, DT_DIR);
        }
        if de.eof {
            eof_seen = true;
            break;
        }
    }
    assert!(eof_seen);
    assert_eq!(names, vec![".", "..", "a", "bb", "ccc", "d"]);
    // ".", "..", "d" are directories; files are regular.
    assert_eq!(expected_cookie, 6);

    // Calling again at EOF yields 0 bytes and stays at EOF.
    let de = vfs.getdirentries64(fd, &mut buf).unwrap();
    assert_eq!(de.bytes, 0);
    assert!(de.eof);

    // Rewind via lseek and resume from a middle cookie.
    assert_eq!(vfs.lseek(fd, 1, SEEK_SET).unwrap(), 1);
    let de = vfs.getdirentries64(fd, &mut buf).unwrap();
    assert_eq!(de.position, 1);
    let entries = parse_dirents(&buf[..de.bytes]);
    assert_eq!(entries[0].name, "..");
    assert_eq!(entries[0].dtype, DT_DIR);

    // Full listing after rewind, verifying d_type per entry.
    vfs.lseek(fd, 0, SEEK_SET).unwrap();
    let de = vfs.getdirentries64(fd, &mut buf).unwrap();
    let entries = parse_dirents(&buf[..de.bytes]);
    let by_name: Vec<(&str, u8)> = entries.iter().map(|e| (e.name.as_str(), e.dtype)).collect();
    assert_eq!(
        by_name,
        vec![
            (".", DT_DIR),
            ("..", DT_DIR),
            ("a", DT_REG),
            ("bb", DT_REG),
            ("ccc", DT_REG),
            ("d", DT_DIR),
        ]
    );
    let dotdot = &entries[1];
    assert_eq!(dotdot.ino, inode_of("/"));

    // Small buffer: only whole records that fit are returned, never a partial one.
    vfs.lseek(fd, 0, SEEK_SET).unwrap();
    let mut small = [0u8; 48];
    let de = vfs.getdirentries64(fd, &mut small).unwrap();
    assert!(de.bytes > 0 && de.bytes <= 48);
    assert_eq!(de.bytes % 8, 0);
    let entries = parse_dirents(&small[..de.bytes]);
    assert_eq!(entries[0].name, ".");
    // A buffer too small for even one record writes nothing and advances nothing.
    vfs.lseek(fd, 0, SEEK_SET).unwrap();
    let de = vfs.getdirentries64(fd, &mut [0u8; 8]).unwrap();
    assert_eq!(de.bytes, 0);
    assert!(!de.eof);
    assert_eq!(de.position, 0);
    assert_eq!(vfs.lseek(fd, 0, SEEK_CUR).unwrap(), 0);

    // A buffer large enough for the whole directory reports EOF on the
    // first call; the VFS layer leaves the trailing 4 extended-flag bytes
    // untouched (the kernel syscall wrapper writes them).
    vfs.lseek(fd, 0, SEEK_SET).unwrap();
    let mut big = [0xAAu8; 2048];
    let effective = big.len() - 4;
    let de = vfs.getdirentries64(fd, &mut big[..effective]).unwrap();
    let parsed = parse_dirents(&big[..de.bytes]);
    assert_eq!(de.bytes, parsed.iter().map(|e| e.reclen).sum::<usize>());
    assert_eq!(parsed.len(), 6);
    assert!(de.eof);
    assert_eq!(&big[effective..], &[0xAAu8; 4]);
    vfs.close(fd).unwrap();

    // Non-directory and invalid descriptors.
    let file_fd = vfs.open("/root.txt", O_RDONLY).unwrap();
    assert_eq!(err_of(vfs.getdirentries64(file_fd, &mut buf)), EINVAL);
    vfs.close(file_fd).unwrap();
    assert_eq!(err_of(vfs.getdirentries64(file_fd, &mut buf)), EBADF);
}

#[test]
fn chdir_fchdir_getcwd_and_openat() {
    let tree = TempTree::new();
    tree.write("a.txt", b"aaa");
    tree.mkdir("sub");
    tree.write("sub/b.txt", b"bbb");
    let mut vfs = tree.vfs();

    assert_eq!(vfs.getcwd(), "/");
    vfs.chdir("/sub").unwrap();
    assert_eq!(vfs.getcwd(), "/sub");

    // Relative open, pread, and openat all resolve against the cwd.
    let fd = vfs.open("b.txt", O_RDONLY).expect("relative open");
    let mut buf = [0u8; 8];
    let n = vfs.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"bbb");
    vfs.close(fd).unwrap();
    let fd = vfs.open("../a.txt", O_RDONLY).expect("parent relative");
    let n = vfs.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"aaa");
    vfs.close(fd).unwrap();
    let fd = vfs
        .openat(AT_FDCWD, "b.txt", O_RDONLY)
        .expect("AT_FDCWD openat");
    vfs.close(fd).unwrap();
    assert_eq!(fd_err(vfs.openat(AT_FDCWD, "nope", O_RDONLY)), ENOENT);

    assert_eq!(vfs.stat("b.txt").unwrap().st_ino, inode_of("/sub/b.txt"));
    assert_eq!(vfs.access("../a.txt", R_OK).unwrap(), ());
    let mut out = [0u8; 16];
    assert_eq!(err_of(vfs.readlink("../a.txt", &mut out)), EINVAL);

    vfs.chdir("..").unwrap();
    assert_eq!(vfs.getcwd(), "/");
    assert_eq!(err_of(vfs.chdir("/missing")), ENOENT);
    assert_eq!(err_of(vfs.chdir("/a.txt")), ENOTDIR);

    // fchdir into a directory fd; fails on files.
    let subfd = vfs.open("/sub", O_RDONLY | O_DIRECTORY).unwrap();
    vfs.fchdir(subfd).unwrap();
    assert_eq!(vfs.getcwd(), "/sub");
    let filefd = vfs.open("/a.txt", O_RDONLY).unwrap();
    assert_eq!(err_of(vfs.fchdir(filefd)), ENOTDIR);
    assert_eq!(err_of(vfs.fchdir(999)), EBADF);
    vfs.close(filefd).unwrap();

    // openat relative to a directory fd; absolute path ignores the fd.
    let fd = vfs.openat(subfd, "b.txt", O_RDONLY).expect("openat dirfd");
    let n = vfs.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"bbb");
    vfs.close(fd).unwrap();
    let fd = vfs.openat(subfd, "../a.txt", O_RDONLY).expect("openat ..");
    vfs.close(fd).unwrap();
    let fd = vfs.openat(subfd, "/a.txt", O_RDONLY).expect("openat abs");
    vfs.close(fd).unwrap();
    assert_eq!(fd_err(vfs.openat(subfd, "missing", O_RDONLY)), ENOENT);
    let fd = vfs.open("/a.txt", O_RDONLY).unwrap();
    assert_eq!(fd_err(vfs.openat(fd, "child", O_RDONLY)), ENOTDIR);
    let fd = vfs.open("/a.txt", O_RDONLY).unwrap();
    let err = vfs
        .openat(fd, "/a.txt", O_RDONLY)
        .expect("abs ignores bad dirfd");
    vfs.close(err).unwrap();
    vfs.close(fd).unwrap();
    assert_eq!(fd_err(vfs.openat(777, "b.txt", O_RDONLY)), EBADF);

    // Virtual /dev is a directory that can be entered; relative device names resolve.
    vfs.chdir("/dev").unwrap();
    assert_eq!(vfs.getcwd(), "/dev");
    let fd = vfs.open("null", O_RDONLY).expect("dev null relative");
    assert_eq!(vfs.fd_path(fd).as_deref(), Some("/dev/null"));
    vfs.close(fd).unwrap();
    vfs.chdir("/").unwrap();
    assert_eq!(vfs.getcwd(), "/");
}

#[test]
fn dup_dup2_fcntl_and_fsync() {
    let tree = TempTree::new();
    tree.write("a.txt", b"abc");
    let mut vfs = tree.vfs();

    assert_eq!(fd_err(vfs.dup(3)), EBADF);
    assert_eq!(fd_err(vfs.dup2(3, 4)), EBADF);
    assert_eq!(err_of(vfs.fcntl(3, F_GETFD, 0)), EBADF);

    let fd = vfs.open("/a.txt", O_RDONLY | O_CLOEXEC).expect("open");
    assert_eq!(vfs.fcntl(fd, F_GETFD, 0).unwrap(), FD_CLOEXEC as i64);
    assert_eq!(vfs.fcntl(fd, F_SETFD, 0).unwrap(), 0);
    assert_eq!(vfs.fcntl(fd, F_GETFD, 0).unwrap(), 0);
    assert_eq!(vfs.fcntl(fd, F_SETFD, 1).unwrap(), 0);
    assert_eq!(vfs.fcntl(fd, F_GETFD, 0).unwrap(), FD_CLOEXEC as i64);
    assert_eq!(vfs.fcntl(fd, F_GETFL, 0).unwrap(), O_RDONLY as i64);
    assert_eq!(vfs.fcntl(fd, F_SETFL, O_NONBLOCK as i64).unwrap(), 0);
    assert_eq!(vfs.fcntl(fd, F_GETFL, 0).unwrap(), O_NONBLOCK as i64);
    assert_eq!(vfs.fcntl(fd, F_SETFL, 0).unwrap(), 0);
    assert_eq!(vfs.fcntl(fd, F_GETFL, 0).unwrap(), 0);
    assert_eq!(vfs.fcntl(fd, F_SETLK, 0).unwrap(), 0);
    assert_eq!(vfs.fcntl(fd, F_SETLKW, 0).unwrap(), 0);
    assert_eq!(vfs.fcntl(fd, F_OFD_SETLK, 0).unwrap(), 0);
    assert_eq!(vfs.fcntl(fd, F_NOCACHE, 1).unwrap(), 0);
    assert_eq!(vfs.fcntl(fd, F_GETNOSIGPIPE, 0).unwrap(), 0);
    assert_eq!(err_of(vfs.fcntl(fd, 9999, 0)), EINVAL);
    assert_eq!(err_of(vfs.fcntl(fd, F_DUPFD, -1)), EINVAL);
    assert_eq!(err_of(vfs.fcntl(fd, F_DUPFD, 1024)), EINVAL);

    // F_DUPFD / F_DUPFD_CLOEXEC allocate at or above arg.
    let d1 = vfs.fcntl(fd, F_DUPFD, 10).unwrap() as i32;
    assert_eq!(d1, 10);
    assert_eq!(vfs.fcntl(d1, F_GETFD, 0).unwrap(), 0);
    assert_eq!(vfs.fcntl(d1, F_GETFL, 0).unwrap(), O_RDONLY as i64);
    let d2 = vfs.fcntl(fd, F_DUPFD_CLOEXEC, 11).unwrap() as i32;
    assert_eq!(d2, 11);
    assert_eq!(vfs.fcntl(d2, F_GETFD, 0).unwrap(), FD_CLOEXEC as i64);

    // dup shares the file offset and clears FD_CLOEXEC. The lowest free
    // descriptor is 4 because 3 is the original.
    let d3 = vfs.dup(fd).unwrap();
    assert_eq!(d3, 4);
    assert_eq!(vfs.fcntl(d3, F_GETFD, 0).unwrap(), 0);
    let mut one = [0u8; 1];
    assert_eq!(vfs.read(fd, &mut one).unwrap(), 1);
    assert_eq!(one[0], b'a');
    assert_eq!(vfs.read(d3, &mut one).unwrap(), 1);
    assert_eq!(one[0], b'b');

    // dup2 onto an explicit descriptor.
    let d4 = vfs.dup2(fd, 20).unwrap();
    assert_eq!(d4, 20);
    assert_eq!(vfs.fcntl(d4, F_GETFD, 0).unwrap(), 0);
    assert_eq!(vfs.read(d4, &mut one).unwrap(), 1);
    assert_eq!(one[0], b'c');
    assert_eq!(vfs.read(fd, &mut one).unwrap(), 0);
    assert_eq!(vfs.fd_path(d4).as_deref(), Some("/a.txt"));

    // dup2 with from == to is a no-op returning `to`.
    assert_eq!(vfs.dup2(20, 20).unwrap(), 20);
    assert_eq!(err_of(vfs.dup2(20, 2)), EBADF);
    assert_eq!(err_of(vfs.dup2(999, 30)), EBADF);
    // dup2 closes a previous occupant.
    let d5 = vfs.dup2(fd, 20).unwrap();
    assert_eq!(d5, 20);

    // Closing the original leaves the duplicates usable.
    vfs.close(fd).unwrap();
    assert_eq!(vfs.fstat(20).unwrap().st_ino, inode_of("/a.txt"));
    assert_eq!(vfs.fsync(20).unwrap(), ());

    // Open mode bits are reflected by F_GETFL.
    let dev = vfs
        .open("/dev/null", O_WRONLY | O_APPEND)
        .expect("dev null rw");
    assert_eq!(
        vfs.fcntl(dev, F_GETFL, 0).unwrap() as i32,
        O_WRONLY | O_APPEND
    );
    vfs.close(dev).unwrap();
}

#[test]
fn synthetic_devices() {
    let tree = TempTree::new();
    let mut vfs = tree.vfs();

    let devdir = vfs.open("/dev", O_RDONLY | O_DIRECTORY).expect("open /dev");
    let mut buf = [0u8; 4096];
    let de = vfs.getdirentries64(devdir, &mut buf).unwrap();
    let entries = parse_dirents(&buf[..de.bytes]);
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            ".",
            "..",
            "console",
            "disk0",
            "disk0s1",
            "disk0s1s1",
            "disk3",
            "disk3s1",
            "disk3s1s1",
            "disk3s5",
            "fd",
            "full",
            "null",
            "ptmx",
            "pts",
            "random",
            "rdisk0",
            "rdisk0s1",
            "rdisk0s1s1",
            "rdisk3",
            "rdisk3s1",
            "rdisk3s1s1",
            "rdisk3s5",
            "stderr",
            "stdin",
            "stdout",
            "tty",
            "urandom",
            "zero"
        ]
    );
    for e in &entries {
        if e.name != "." && e.name != ".." {
            let expected_dtype = match e.name.as_str() {
                "fd" | "pts" => DT_DIR,
                "stdin" | "stdout" | "stderr" => DT_LNK,
                n if n.starts_with("disk") => DT_BLK,
                _ => DT_CHR,
            };
            assert_eq!(e.dtype, expected_dtype, "dtype for {}", e.name);
            assert_eq!(e.ino, inode_of(&format!("/dev/{}", e.name)));
        }
    }
    let disk = vfs.fstatat(AT_FDCWD, "/dev/disk3s1s1", 0).unwrap();
    assert_eq!(disk.st_mode & S_IFMT, S_IFBLK);
    let raw = vfs.fstatat(AT_FDCWD, "/dev/rdisk3s1s1", 0).unwrap();
    assert_eq!(raw.st_mode & S_IFMT, S_IFCHR);
    vfs.close(devdir).unwrap();

    // /dev/null: reads EOF, writes succeed, lseek succeeds.
    let fd = vfs.open("/dev/null", O_RDWR).expect("null rdwr");
    let mut out = [0xFFu8; 8];
    assert_eq!(vfs.read(fd, &mut out).unwrap(), 0);
    assert_eq!(out, [0xFFu8; 8]);
    assert_eq!(vfs.write(fd, b"discard me").unwrap(), 10);
    assert_eq!(vfs.lseek(fd, 5, SEEK_SET).unwrap(), 0);
    let st = vfs.fstat(fd).unwrap();
    assert_eq!(st.st_mode & S_IFMT, S_IFCHR);
    assert_eq!(st.st_rdev, DevKind::Null.rdev());
    assert_eq!(vfs.fd_path(fd).as_deref(), Some("/dev/null"));
    assert_eq!(vfs.fstatat(AT_FDCWD, "/dev/null", 0).unwrap(), st);
    assert_eq!(vfs.access("/dev/null", R_OK | W_OK).unwrap(), ());
    vfs.close(fd).unwrap();

    // Writing to a read-only /dev/null descriptor is EBADF.
    let fd = vfs.open("/dev/null", O_RDONLY).unwrap();
    assert_eq!(err_of(vfs.write(fd, b"x")), EBADF);
    vfs.close(fd).unwrap();

    // /dev/zero yields zeros.
    let fd = vfs.open("/dev/zero", O_RDONLY).expect("zero");
    let mut zeros = [0xAAu8; 16];
    assert_eq!(vfs.read(fd, &mut zeros).unwrap(), 16);
    assert!(zeros.iter().all(|&b| b == 0));
    vfs.close(fd).unwrap();

    // /dev/urandom fills with non-zero pseudo-random bytes.
    let fd = vfs.open("/dev/urandom", O_RDONLY).expect("urandom");
    let mut rnd = [0u8; 32];
    assert_eq!(vfs.read(fd, &mut rnd).unwrap(), 32);
    assert!(rnd.iter().any(|&b| b != 0));
    vfs.close(fd).unwrap();

    // Minimal device subtree does not expose arbitrary host /dev files.
    assert_eq!(fd_err(vfs.open("/dev/doesnotexist", O_RDONLY)), ENOENT);
    assert_eq!(fd_err(vfs.open("/dev/null/child", O_RDONLY)), ENOTDIR);
    assert_eq!(err_of(vfs.stat("/dev/null/child")), ENOTDIR);
    assert_eq!(err_of(vfs.readlink("/dev/null", &mut buf)), EINVAL);
}

#[test]
fn pipes_socketpairs_shm_and_poll_readiness() {
    let tree = TempTree::new();
    let mut vfs = tree.vfs();

    // Pipe: read/write, capacity, EOF/EPIPE, fstat and poll readiness.
    let (r, w) = vfs.pipe().expect("pipe");
    assert_eq!((r, w), (3, 4));
    assert_eq!(vfs.write(w, b"abc").unwrap(), 3);
    assert_eq!(vfs.fionread(r).unwrap(), 3);
    assert_eq!(vfs.fstat(r).unwrap().st_mode & S_IFMT, S_IFIFO);
    assert!(vfs.fd_path(r).is_none());
    let mut buf = [0u8; 8];
    assert_eq!(vfs.read(r, &mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"abc");
    assert_eq!(err_of(vfs.read(r, &mut buf)), EAGAIN);
    assert_eq!(err_of(vfs.write(r, b"x")), EBADF);
    assert_eq!(err_of(vfs.pread(r, &mut buf, 0)), ESPIPE);
    assert_eq!(err_of(vfs.lseek(r, 0, SEEK_SET)), ESPIPE);
    let rp = vfs.poll_fd(r).unwrap();
    assert!(!rp.readable && !rp.writable);
    let wp = vfs.poll_fd(w).unwrap();
    assert!(wp.writable);
    vfs.set_nonblock(r, true).unwrap();
    assert_ne!(vfs.fcntl(r, F_GETFL, 0).unwrap() as i32 & O_NONBLOCK, 0);
    vfs.set_nonblock(r, false).unwrap();
    assert_eq!(vfs.fcntl(r, F_SETNOSIGPIPE, 1).unwrap(), 0);
    assert_eq!(vfs.fcntl(r, F_GETNOSIGPIPE, 0).unwrap(), 1);
    let dup = vfs.dup(w).unwrap();
    vfs.close(w).unwrap();
    assert_eq!(err_of(vfs.read(r, &mut buf)), EAGAIN);
    assert_eq!(vfs.write(dup, b"xy").unwrap(), 2);
    assert_eq!(vfs.read(r, &mut buf).unwrap(), 2);
    vfs.close(dup).unwrap();
    assert_eq!(vfs.read(r, &mut buf).unwrap(), 0);
    let rp = vfs.poll_fd(r).unwrap();
    assert!(rp.readable && rp.hup);
    vfs.close(r).unwrap();
    let (r2, w2) = vfs.pipe().unwrap();
    vfs.close(r2).unwrap();
    assert_eq!(err_of(vfs.write(w2, b"x")), EPIPE);
    vfs.close(w2).unwrap();

    // Socket pair stream semantics and unconnected socket().
    let (s0, s1) = vfs.socketpair(AF_UNIX, SOCK_STREAM, 0).expect("pair");
    assert_eq!(vfs.socket_type(s0).unwrap().unwrap().wire(), SOCK_STREAM);
    assert_eq!(vfs.write(s0, b"hi").unwrap(), 2);
    assert_eq!(vfs.read(s1, &mut buf).unwrap(), 2);
    assert_eq!(err_of(vfs.read(s1, &mut buf)), EAGAIN);
    let sp = vfs.poll_fd(s0).unwrap();
    assert!(sp.writable && !sp.readable);
    vfs.shutdown(s1, SHUT_WR).unwrap();
    assert_eq!(vfs.read(s0, &mut buf).unwrap(), 0);
    assert_eq!(err_of(vfs.write(s1, b"x")), EPIPE);
    vfs.close(s0).unwrap();
    assert_eq!(err_of(vfs.write(s1, b"x")), EPIPE);
    vfs.close(s1).unwrap();

    let (d0, d1) = vfs.socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
    assert_eq!(vfs.write(d0, b"one").unwrap(), 3);
    assert_eq!(vfs.write(d0, b"two").unwrap(), 3);
    assert_eq!(vfs.read(d1, &mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"one");
    assert_eq!(vfs.read(d1, &mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"two");
    vfs.close(d0).unwrap();
    vfs.close(d1).unwrap();
    let (rfd, _wfd) = vfs.pipe().unwrap();
    vfs.close(rfd).unwrap();
    vfs.close(_wfd).unwrap();

    let sock = vfs.socket(AF_UNIX, SOCK_DGRAM, 0).expect("socket");
    assert_eq!(err_of(vfs.read(sock, &mut buf)), ENOTCONN);
    assert_eq!(
        vfs.getsockopt_i32(sock, SOL_SOCKET, SO_TYPE, 4).unwrap(),
        SOCK_DGRAM
    );
    assert_eq!(err_of(vfs.shutdown(sock, SHUT_RD)), ENOTCONN);
    assert_eq!(
        err_of(vfs.socket(2, SOCK_STREAM, 0)),
        EAFNOSUPPORT
    );
    assert_eq!(
        err_of(vfs.socketpair(AF_UNIX, 99, 0)),
        EPROTOTYPE
    );
    vfs.close(sock).unwrap();

    // Shared memory: create/open/excl/trunc/ftruncate/write/mmap_read/unlink.
    assert_eq!(err_of(vfs.shm_open("/x", O_RDONLY, 0)), ENOENT);
    let fd = vfs.shm_open("/x", O_RDWR | O_CREAT | O_CLOEXEC, 0o600).unwrap();
    assert_eq!(vfs.fcntl(fd, F_GETFD, 0).unwrap() as u32, FD_CLOEXEC);
    assert_eq!(fd_err(vfs.shm_open("/x", O_RDWR | O_CREAT | O_EXCL, 0o600)), EEXIST);
    let fd2 = vfs.shm_open("/x", O_RDWR, 0).unwrap();
    vfs.ftruncate(fd, 0x4000).unwrap();
    assert_eq!(vfs.write(fd, b"shared").unwrap(), 6);
    let mut six = [0u8; 6];
    assert_eq!(vfs.pread(fd2, &mut six, 0).unwrap(), 6);
    assert_eq!(&six, b"shared");
    let mut mapped = vec![0u8; 0x4000];
    assert_eq!(vfs.mmap_read(fd, 0, &mut mapped).unwrap(), 0x4000);
    assert_eq!(&mapped[..6], b"shared");
    assert_eq!(vfs.fstat(fd).unwrap().st_size, 0x4000);
    assert!(vfs.poll_fd(fd).unwrap().readable);
    let trunc = vfs.shm_open("/x", O_RDWR | O_TRUNC, 0).unwrap();
    assert_eq!(vfs.fstat(trunc).unwrap().st_size, 0);
    vfs.close(trunc).unwrap();
    vfs.shm_unlink("/x").unwrap();
    assert_eq!(err_of(vfs.shm_unlink("/x")), ENOENT);
    assert_eq!(err_of(vfs.shm_open("/x", O_RDONLY, 0)), ENOENT);
    assert_eq!(err_of(vfs.ftruncate(fd, -1)), EINVAL);
    assert_eq!(&six[..1], b"s");
    vfs.close(fd2).unwrap();
    vfs.close(fd).unwrap();
    assert_eq!(err_of(vfs.shm_open("", O_CREAT | O_RDWR, 0o600)), EINVAL);
    assert_eq!(
        err_of(vfs.shm_open(&"a".repeat(32), O_CREAT | O_RDWR, 0o600)),
        ENAMETOOLONG
    );
}

// ---------------------------------------------------------------------------
// Shared-folder mounts (/Volumes/Shared/<name>)
// ---------------------------------------------------------------------------

use macsandbox_policy::Policy;

/// Scratch host folder for a shared-folder test, created under the workspace
/// `target` directory so it is outside the user's profile/AppData and passes
/// the policy's high-risk path rules.
struct ShareScratch {
    dir: PathBuf,
}

impl ShareScratch {
    fn new() -> Self {
        static NEXT_SHARE: AtomicU64 = AtomicU64::new(0);
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join("test-tmp");
        fs::create_dir_all(&base).expect("create share base");
        let base = fs::canonicalize(&base).unwrap_or(base);
        let dir = base.join(format!(
            "vfs-share-{}-{}",
            std::process::id(),
            NEXT_SHARE.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create share dir");
        Self { dir }
    }

    fn mkdir(&self, rel: &str) -> PathBuf {
        let p = self.dir.join(rel);
        fs::create_dir_all(&p).expect("mkdir share");
        p
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let p = self.dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("parent");
        }
        fs::write(p, bytes).expect("write share file");
    }
}

impl Drop for ShareScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn dir_names(vfs: &mut Vfs, guest: &str) -> Vec<String> {
    let fd = vfs
        .open(guest, O_RDONLY | O_DIRECTORY)
        .unwrap_or_else(|e| panic!("open {guest}: {e}"));
    let mut buf = [0u8; 8192];
    let entries = vfs.getdirentries64(fd, &mut buf).expect("direntries");
    let names = parse_dirents(&buf[..entries.bytes])
        .into_iter()
        .map(|d| d.name)
        .filter(|n| n != "." && n != "..")
        .collect();
    vfs.close(fd).unwrap();
    names
}

#[test]
fn shared_folders_mount_read_only_under_volumes_shared() {
    let tree = TempTree::new();
    tree.mkdir("etc");
    tree.write("etc/hosts", b"guest-os-host");
    let shares = ShareScratch::new();
    let docs = shares.mkdir("docs");
    shares.write("docs/readme.txt", b"hello");
    shares.write("docs/sub/nested.txt", b"deep");
    shares.write("outside.txt", b"secret");

    let mut policy = Policy::standard();
    policy
        .add_shared_folder(&docs, "docs")
        .expect("valid share");

    let mut vfs = tree.vfs();
    assert_eq!(vfs.mount_policy_shares(&policy), 1);
    assert_eq!(vfs.shares().len(), 1);
    assert_eq!(vfs.shares()[0].name, "docs");

    // Listing sees the synthetic mount tree.
    assert_eq!(dir_names(&mut vfs, "/Volumes"), ["Shared"]);
    assert_eq!(dir_names(&mut vfs, "/Volumes/Shared"), ["docs"]);
    let root_names = dir_names(&mut vfs, "/");
    assert!(
        root_names.contains(&"Volumes".to_string()),
        "{root_names:?}"
    );
    assert!(root_names.contains(&"dev".to_string()), "{root_names:?}");
    assert_eq!(
        dir_names(&mut vfs, "/Volumes/Shared/docs"),
        ["readme.txt", "sub"]
    );

    // Metadata and contents come from the host share.
    let ps = vfs
        .stat_with_path("/Volumes/Shared/docs/readme.txt", true)
        .expect("stat shared file");
    assert_eq!(ps.guest_path, "/Volumes/Shared/docs/readme.txt");
    assert_eq!(ps.stat.st_size, 5);
    assert_eq!(ps.stat.st_mode & S_IFMT, S_IFREG);
    let dir_stat = vfs
        .stat_with_path("/Volumes/Shared/docs", true)
        .expect("stat share root");
    assert_eq!(dir_stat.guest_path, "/Volumes/Shared/docs");
    assert_eq!(dir_stat.stat.st_mode & S_IFMT, S_IFDIR);

    let fd = vfs
        .open("/Volumes/Shared/docs/readme.txt", O_RDONLY)
        .expect("open shared file");
    assert_eq!(vfs.read(fd, &mut [0u8; 16]), Ok(5));
    let mut buf = [0u8; 8];
    let n = vfs.pread(fd, &mut buf, 1).expect("pread");
    assert_eq!(&buf[..n], b"ello");
    vfs.close(fd).unwrap();

    // Shared folders are read-only: writes, truncation and creation fail EROFS.
    assert_eq!(
        fd_err(vfs.open("/Volumes/Shared/docs/readme.txt", O_WRONLY)),
        EROFS
    );
    assert_eq!(
        fd_err(vfs.open("/Volumes/Shared/docs/readme.txt", O_RDWR)),
        EROFS
    );
    assert_eq!(
        fd_err(vfs.open("/Volumes/Shared/docs/readme.txt", O_RDONLY | O_TRUNC)),
        EROFS
    );
    assert_eq!(
        fd_err(vfs.open("/Volumes/Shared/docs/new.txt", O_WRONLY | O_CREAT)),
        EROFS
    );
    assert_eq!(
        fd_err(vfs.open("/Volumes/Shared/docs/sub", O_WRONLY)),
        EISDIR
    );
    assert_eq!(
        err_of(vfs.access("/Volumes/Shared/docs/readme.txt", W_OK)),
        EACCES
    );
    assert_eq!(vfs.access("/Volumes/Shared/docs/readme.txt", R_OK), Ok(()));

    // Relative lookups from a share cwd work, and `..` is clamped at the share
    // root: it can never reach the guest base tree or the host parent.
    vfs.chdir("/Volumes/Shared/docs").expect("chdir share");
    let fd = vfs
        .open("../readme.txt", O_RDONLY)
        .expect("clamped at share root");
    vfs.close(fd).unwrap();
    let fd = vfs
        .open("sub/nested.txt", O_RDONLY)
        .expect("nested relative");
    let n = vfs.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"deep");
    vfs.close(fd).unwrap();
    // `../../etc/hosts` clamps at the share root, so it looks for docs/etc/hosts
    // and never reaches the guest's /etc/hosts.
    assert_eq!(fd_err(vfs.open("../../etc/hosts", O_RDONLY)), ENOENT);
    assert_eq!(
        fd_err(vfs.open("/Volumes/Shared/docs/../../etc/hosts", O_RDONLY)),
        ENOENT
    );
    assert_eq!(
        vfs.stat("/Volumes/Shared/docs/../readme.txt")
            .map(|s| s.st_size),
        Ok(5)
    );
    // Unknown shares and paths outside /Volumes/Shared do not resolve to host
    // folders.
    assert_eq!(
        fd_err(vfs.open("/Volumes/Shared/other/readme.txt", O_RDONLY)),
        ENOENT
    );
    assert_eq!(
        vfs.stat("/Volumes/Shared").map(|s| s.st_mode & S_IFMT),
        Ok(S_IFDIR)
    );
    vfs.chdir("/").expect("chdir root");

    // Without mounted shares the synthetic tree does not exist.
    let mut plain = tree.vfs();
    assert_eq!(plain.mount_policy_shares(&Policy::deny_all()), 0);
    assert_eq!(
        fd_err(plain.open("/Volumes/Shared/docs/readme.txt", O_RDONLY)),
        ENOENT
    );
    assert_eq!(fd_err(plain.open("/Volumes/Shared", O_RDONLY)), ENOENT);
}

#[test]
fn shared_folder_symlink_targets_stay_inside_the_share() {
    let tree = TempTree::new();
    let shares = ShareScratch::new();
    let docs = shares.mkdir("docs");
    shares.write("docs/readme.txt", b"hello");
    shares.write("docs/sub/inner.txt", b"inner");
    shares.write("outside.txt", b"secret");
    // Windows-extracted trees may contain flattened symlinks: small text files
    // that read as paths. Exercise the same containment for shares.
    shares.write("docs/rel_ok", b"./sub");
    shares.write("docs/rel_escape", b"../../outside.txt");
    shares.write("docs/abs_escape", b"/outside.txt");
    shares.write("docs/fs_escape", b"/etc/hosts");

    let mut policy = Policy::standard();
    policy
        .add_shared_folder(&docs, "docs")
        .expect("valid share");
    let mut vfs = tree.vfs();
    assert_eq!(vfs.mount_policy_shares(&policy), 1);

    // A relative flattened symlink inside the share resolves inside the share.
    let fd = vfs
        .open("/Volumes/Shared/docs/rel_ok/inner.txt", O_RDONLY)
        .expect("relative link inside share");
    let mut buf = [0u8; 16];
    let n = vfs.read(fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"inner");
    vfs.close(fd).unwrap();

    // Escaping links are clamped at the share root and find nothing there, so
    // they never reach the host parent directory or the guest base tree.
    for path in [
        "/Volumes/Shared/docs/rel_escape/outside.txt",
        "/Volumes/Shared/docs/abs_escape/outside.txt",
        "/Volumes/Shared/docs/fs_escape/hosts",
    ] {
        assert_eq!(fd_err(vfs.open(path, O_RDONLY)), ENOENT, "{path}");
    }
    // The secret outside file really exists next to the share; it is just not
    // reachable through the mounted view.
    assert_eq!(fs::read(shares.dir.join("outside.txt")).unwrap(), b"secret");
}

#[test]
fn invalid_shared_folders_are_not_mounted() {
    let tree = TempTree::new();
    let mut policy = Policy::standard();
    policy.shared_folders.push(macsandbox_policy::SharedFolder {
        host_path: PathBuf::from(r"C:\"),
        name: "drive".to_string(),
        read_only: true,
    });
    policy.shared_folders.push(macsandbox_policy::SharedFolder {
        host_path: PathBuf::from("relative"),
        name: "rel".to_string(),
        read_only: true,
    });
    let mut vfs = tree.vfs();
    assert_eq!(vfs.mount_policy_shares(&policy), 0);
    assert_eq!(fd_err(vfs.open("/Volumes/Shared/drive", O_RDONLY)), ENOENT);
    assert_eq!(fd_err(vfs.open("/Volumes/Shared/rel", O_RDONLY)), ENOENT);
}
