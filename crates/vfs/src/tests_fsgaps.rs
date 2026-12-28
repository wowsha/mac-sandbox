//! Tests for fcntl/lock state, statfs records, xattr target checks, and
//! read-only mutation validation added with the filesystem-gap work.

use super::*;
use crate::abi::*;
use crate::locks::{Flock, RecordLockOp};

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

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
            "macsandbox-vfs-fsgaps-{}-{}-{}",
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

#[test]
fn fcntl_state_is_shared_by_open_file_description() {
    let tree = TempTree::new();
    tree.write("a.txt", b"abc");
    let mut vfs = tree.vfs();
    let fd = vfs.open("/a.txt", O_RDONLY).unwrap();
    let dup = vfs.dup(fd).unwrap();

    assert!(!vfs.get_nosigpipe(fd).unwrap());
    vfs.set_nosigpipe(fd, true).unwrap();
    assert!(vfs.get_nosigpipe(dup).unwrap());
    vfs.set_nosigpipe(dup, false).unwrap();
    assert!(!vfs.get_nosigpipe(fd).unwrap());

    vfs.set_owner(fd, -123).unwrap();
    assert_eq!(vfs.get_owner(dup).unwrap(), -123);

    // Status flags are also shared; F_SETFL only changes status bits.
    assert_eq!(
        vfs.fcntl(fd, F_SETFL, (O_APPEND | O_NONBLOCK) as i64)
            .unwrap(),
        0
    );
    assert_eq!(
        vfs.fcntl(dup, F_GETFL, 0).unwrap() as i32,
        O_RDONLY | O_APPEND | O_NONBLOCK
    );
    assert_eq!(
        vfs.fcntl(fd, F_SETFL, (O_SYNC | O_DSYNC) as i64).unwrap(),
        0
    );
    assert_eq!(
        vfs.fcntl(fd, F_GETFL, 0).unwrap() as i32,
        O_RDONLY | O_SYNC | O_DSYNC
    );

    // Global nocache returns the previous state and tracks the inode.
    assert!(!vfs.set_global_nocache_fd(fd, true).unwrap());
    assert!(vfs.set_global_nocache_fd(dup, true).unwrap());
    assert!(vfs.set_global_nocache_fd(fd, false).unwrap());
    assert!(!vfs.set_global_nocache_fd(fd, false).unwrap());

    // Per-descriptor flags stay per descriptor.
    vfs.fcntl(fd, F_SETFD, FD_CLOEXEC as i64).unwrap();
    assert_eq!(vfs.fcntl(fd, F_GETFD, 0).unwrap(), FD_CLOEXEC as i64);
    assert_eq!(vfs.fcntl(dup, F_GETFD, 0).unwrap(), 0);

    vfs.close(fd).unwrap();
    assert!(!vfs.get_nosigpipe(dup).unwrap());
    assert_eq!(err_of(vfs.get_nosigpipe(fd)), EBADF);
}

#[test]
fn flock_and_open_locks_follow_ofd_semantics() {
    let tree = TempTree::new();
    tree.write("a.txt", b"abc");
    let mut vfs = tree.vfs();

    // O_SHLOCK lets two opens share the file; O_EXLOCK conflicts.
    let a = vfs.open("/a.txt", O_RDONLY | O_SHLOCK).unwrap();
    let b = vfs.open("/a.txt", O_RDONLY | O_SHLOCK).unwrap();
    assert_eq!(fd_err(vfs.open("/a.txt", O_RDONLY | O_EXLOCK)), EAGAIN);
    assert_eq!(vfs.flock(a, LOCK_EX | LOCK_NB).unwrap_err().errno(), EAGAIN);
    // Unlocking releases `a`'s flock lock (shared open lock included); b still
    // holds its shared lock so an exclusive open/upgrade still conflicts.
    vfs.flock(a, LOCK_UN).unwrap();
    assert_eq!(vfs.flock(a, LOCK_EX | LOCK_NB).unwrap_err().errno(), EAGAIN);
    assert_eq!(fd_err(vfs.open("/a.txt", O_RDONLY | O_EXLOCK)), EAGAIN);
    vfs.close(b).unwrap();
    // With b gone, a can take the exclusive flock.
    vfs.flock(a, LOCK_EX | LOCK_NB).unwrap();
    vfs.close(a).unwrap();
    assert_eq!(vfs.flock_lock_count(), 0);
    assert_eq!(err_of(vfs.flock(a, 0)), EBADF);

    let ex = vfs.open("/a.txt", O_RDONLY | O_EXLOCK).unwrap();
    assert_eq!(fd_err(vfs.open("/a.txt", O_RDONLY | O_SHLOCK)), EAGAIN);
    assert_eq!(fd_err(vfs.open("/a.txt", O_RDONLY | O_EXLOCK)), EAGAIN);
    // Locks last until the last descriptor referring to the OFD closes.
    let dup = vfs.dup(ex).unwrap();
    vfs.close(ex).unwrap();
    assert_eq!(fd_err(vfs.open("/a.txt", O_RDONLY | O_SHLOCK)), EAGAIN);
    vfs.close(dup).unwrap();
    let again = vfs.open("/a.txt", O_RDONLY | O_SHLOCK).unwrap();
    vfs.close(again).unwrap();

    // A second independent open can take an exclusive flock; dup shares it.
    let f1 = vfs.open("/a.txt", O_RDONLY).unwrap();
    let f2 = vfs.open("/a.txt", O_RDONLY).unwrap();
    vfs.flock(f1, LOCK_EX | LOCK_NB).unwrap();
    assert_eq!(
        vfs.flock(f2, LOCK_SH | LOCK_NB).unwrap_err().errno(),
        EAGAIN
    );
    assert_eq!(
        vfs.flock(f2, LOCK_EX | LOCK_NB).unwrap_err().errno(),
        EAGAIN
    );
    let f1dup = vfs.dup(f1).unwrap();
    vfs.flock(f1dup, LOCK_UN).unwrap();
    vfs.flock(f2, LOCK_EX | LOCK_NB).unwrap();
    vfs.close(f1).unwrap();
    vfs.close(f1dup).unwrap();
    vfs.close(f2).unwrap();
    assert_eq!(vfs.flock_lock_count(), 0);

    // Pipes have no flock support (fp_getfvp yields ENOTSUP).
    let (p, _q) = vfs.pipe().unwrap();
    assert_eq!(err_of(vfs.flock(p, LOCK_EX)), ENOTSUP);
}

#[test]
fn posix_and_ofd_record_lock_semantics() {
    let tree = TempTree::new();
    tree.write("f.txt", b"0123456789");
    let mut vfs = tree.vfs();
    let fd = vfs.open("/f.txt", O_RDONLY).unwrap();
    let fd2 = vfs.open("/f.txt", O_RDONLY).unwrap();

    let mut fl = Flock {
        l_start: 0,
        l_len: 0,
        l_pid: 0,
        l_type: F_RDLCK,
        l_whence: SEEK_SET as i16,
    };
    // Write locks require write access.
    fl.l_type = F_WRLCK;
    assert_eq!(
        err_of(vfs.record_lock(fd, RecordLockOp::Set { wait: false }, &mut fl, 100)),
        EBADF
    );
    // Read lock succeeds; multiple read locks do not conflict.
    fl.l_type = F_RDLCK;
    vfs.record_lock(fd, RecordLockOp::Set { wait: false }, &mut fl, 100)
        .unwrap();
    assert_eq!(vfs.byte_lock_count(), 1);
    // Same process (pid 100) GETLK ignores its own lock.
    let mut query = Flock {
        l_start: 0,
        l_len: 0,
        l_pid: 0,
        l_type: F_RDLCK,
        l_whence: SEEK_SET as i16,
    };
    vfs.record_lock(fd2, RecordLockOp::Get, &mut query, 100)
        .unwrap();
    assert_eq!(query.l_type, F_UNLCK);

    // Another pid sees the conflict.
    let mut other = Flock {
        l_start: 5,
        l_len: 2,
        l_pid: 0,
        l_type: F_WRLCK,
        l_whence: SEEK_SET as i16,
    };
    vfs.record_lock(fd2, RecordLockOp::Get, &mut other, 200)
        .unwrap();
    assert_eq!(other.l_type, F_RDLCK);
    assert_eq!(other.l_start, 0);
    assert_eq!(other.l_len, 0);
    assert_eq!(other.l_whence, SEEK_SET as i16);
    assert_eq!(other.l_pid, 100);
    // Write lock from pid 200 conflicts on SETLK (nonblocking -> EAGAIN).
    let mut set = Flock {
        l_start: 5,
        l_len: 2,
        l_pid: 0,
        l_type: F_WRLCK,
        l_whence: SEEK_SET as i16,
    };
    // A write lock on an O_RDONLY descriptor is EBADF before conflict checks.
    assert_eq!(
        err_of(vfs.record_lock(fd2, RecordLockOp::Set { wait: false }, &mut set, 200)),
        EBADF
    );
    // A write lock conflicts with the read lock when set with matching access.
    let dw = vfs.open("/dev/zero", O_RDWR).unwrap();
    let dr = vfs.open("/dev/zero", O_RDONLY).unwrap();
    let mut wl = Flock {
        l_start: 0,
        l_len: 0,
        l_pid: 0,
        l_type: F_WRLCK,
        l_whence: SEEK_SET as i16,
    };
    vfs.record_lock(dw, RecordLockOp::Set { wait: false }, &mut wl, 300)
        .unwrap();
    let mut rl = Flock {
        l_start: 0,
        l_len: 0,
        l_pid: 0,
        l_type: F_RDLCK,
        l_whence: SEEK_SET as i16,
    };
    assert_eq!(
        err_of(vfs.record_lock(dr, RecordLockOp::Set { wait: false }, &mut rl, 400)),
        EAGAIN
    );
    let mut gl = Flock {
        l_start: 0,
        l_len: 0,
        l_pid: 0,
        l_type: F_RDLCK,
        l_whence: SEEK_SET as i16,
    };
    vfs.record_lock(dr, RecordLockOp::Get, &mut gl, 400)
        .unwrap();
    assert_eq!(gl.l_type, F_WRLCK);
    assert_eq!(gl.l_pid, 300);
    vfs.close(dw).unwrap();
    vfs.close(dr).unwrap();

    // Closing *any* descriptor for the inode releases all POSIX locks.
    vfs.close(fd2).unwrap();
    assert_eq!(vfs.byte_lock_count(), 0);

    // Range splitting/merging and negative l_len.
    let mut r1 = Flock {
        l_start: 10,
        l_len: 0,
        l_pid: 0,
        l_type: F_RDLCK,
        l_whence: SEEK_SET as i16,
    };
    vfs.record_lock(fd, RecordLockOp::Set { wait: false }, &mut r1, 100)
        .unwrap();
    let mut unlock = Flock {
        l_start: 20,
        l_len: 5,
        l_pid: 0,
        l_type: F_UNLCK,
        l_whence: SEEK_SET as i16,
    };
    // Unlock [20,25) splits [10,EOF) into [10,20) and [25,EOF).
    vfs.record_lock(fd, RecordLockOp::Set { wait: false }, &mut unlock, 100)
        .unwrap();
    assert_eq!(vfs.byte_lock_count(), 2);
    let mut q = Flock {
        l_start: 22,
        l_len: 1,
        l_pid: 0,
        l_type: F_RDLCK,
        l_whence: SEEK_SET as i16,
    };
    vfs.record_lock(fd, RecordLockOp::Get, &mut q, 200).unwrap();
    assert_eq!(q.l_type, F_UNLCK);
    let mut q2 = Flock {
        l_start: 12,
        l_len: 1,
        l_pid: 0,
        l_type: F_WRLCK,
        l_whence: SEEK_SET as i16,
    };
    vfs.record_lock(fd, RecordLockOp::Get, &mut q2, 200)
        .unwrap();
    assert_eq!(q2.l_type, F_RDLCK);
    // Negative length locks [start+len, start).
    let mut neg = Flock {
        l_start: 3,
        l_len: -3,
        l_pid: 0,
        l_type: F_RDLCK,
        l_whence: SEEK_SET as i16,
    };
    vfs.record_lock(fd, RecordLockOp::Set { wait: false }, &mut neg, 100)
        .unwrap();
    let mut q3 = Flock {
        l_start: 0,
        l_len: 8,
        l_pid: 0,
        l_type: F_WRLCK,
        l_whence: SEEK_SET as i16,
    };
    vfs.record_lock(fd, RecordLockOp::Get, &mut q3, 200)
        .unwrap();
    assert_eq!(q3.l_type, F_RDLCK);
    assert_eq!(q3.l_start, 0);
    assert_eq!(q3.l_len, 3);
    // Invalid start/len/whence/type.
    let mut bad = Flock {
        l_start: 0,
        l_len: -1,
        l_pid: 0,
        l_type: F_RDLCK,
        l_whence: SEEK_SET as i16,
    };
    assert_eq!(
        err_of(vfs.record_lock(fd, RecordLockOp::Set { wait: false }, &mut bad, 100)),
        EINVAL
    );
    bad.l_start = 1;
    bad.l_len = -2;
    assert_eq!(
        err_of(vfs.record_lock(fd, RecordLockOp::Set { wait: false }, &mut bad, 100)),
        EINVAL
    );
    // A huge positive length overflows.
    bad.l_start = 1;
    bad.l_len = i64::MAX;
    assert_eq!(
        err_of(vfs.record_lock(fd, RecordLockOp::Set { wait: false }, &mut bad, 100)),
        EOVERFLOW
    );
    let mut neg_start = Flock {
        l_start: -1,
        l_len: 0,
        l_pid: 0,
        l_type: F_RDLCK,
        l_whence: SEEK_SET as i16,
    };
    assert_eq!(
        err_of(vfs.record_lock(fd, RecordLockOp::Set { wait: false }, &mut neg_start, 100)),
        EINVAL
    );
    let mut bad_whence = Flock {
        l_whence: 9,
        ..neg_start
    };
    bad_whence.l_start = 0;
    bad_whence.l_type = F_RDLCK;
    assert_eq!(
        err_of(vfs.record_lock(fd, RecordLockOp::Set { wait: false }, &mut bad_whence, 100)),
        EINVAL
    );
    let mut bad_type = Flock {
        l_type: 9,
        ..bad_whence
    };
    assert_eq!(
        err_of(vfs.record_lock(fd, RecordLockOp::Set { wait: false }, &mut bad_type, 100)),
        EINVAL
    );
    // SEEK_CUR adds the OFD offset.
    vfs.lseek(fd, 4, SEEK_SET).unwrap();
    let mut cur = Flock {
        l_start: 2,
        l_len: 1,
        l_pid: 0,
        l_type: F_RDLCK,
        l_whence: SEEK_CUR as i16,
    };
    vfs.record_lock(fd, RecordLockOp::Set { wait: false }, &mut cur, 100)
        .unwrap();

    // Release all POSIX locks by closing the last fd.
    vfs.close(fd).unwrap();
    assert_eq!(vfs.byte_lock_count(), 0);

    // OFD locks belong to the open file description.
    let ofd1 = vfs.open("/f.txt", O_RDONLY).unwrap();
    let ofd2 = vfs.open("/f.txt", O_RDONLY).unwrap();
    let mut ofd_lock = Flock {
        l_start: 0,
        l_len: 4,
        l_pid: 0,
        l_type: F_RDLCK,
        l_whence: SEEK_SET as i16,
    };
    vfs.record_lock(
        ofd1,
        RecordLockOp::OfdSet { wait: false },
        &mut ofd_lock,
        100,
    )
    .unwrap();
    let mut query = Flock {
        l_start: 1,
        l_len: 1,
        l_pid: 0,
        l_type: F_RDLCK,
        l_whence: SEEK_SET as i16,
    };
    // Another OFD sees the lock, with l_pid = -1 for OFD locks.
    vfs.record_lock(ofd2, RecordLockOp::OfdGet, &mut query, 100)
        .unwrap();
    assert_eq!(query.l_type, F_UNLCK);
    let mut query_write = Flock {
        l_start: 1,
        l_len: 1,
        l_pid: 0,
        l_type: F_WRLCK,
        l_whence: SEEK_SET as i16,
    };
    vfs.record_lock(ofd2, RecordLockOp::OfdGet, &mut query_write, 100)
        .unwrap();
    assert_eq!(query_write.l_type, F_RDLCK);
    assert_eq!(query_write.l_pid, -1);
    assert_eq!(query_write.l_start, 0);
    assert_eq!(query_write.l_len, 4);
    // A POSIX F_GETLK also reports the conflicting OFD lock.
    let mut query2 = Flock {
        l_start: 1,
        l_len: 1,
        l_pid: 0,
        l_type: F_WRLCK,
        l_whence: SEEK_SET as i16,
    };
    vfs.record_lock(ofd2, RecordLockOp::Get, &mut query2, 100)
        .unwrap();
    assert_eq!(query2.l_type, F_RDLCK);
    assert_eq!(query2.l_pid, -1);
    // Duplicating the descriptor keeps the OFD lock after closing one fd.
    let dup = vfs.dup(ofd1).unwrap();
    vfs.close(ofd1).unwrap();
    assert_eq!(vfs.byte_lock_count(), 1);
    vfs.close(dup).unwrap();
    assert_eq!(vfs.byte_lock_count(), 0);
    // The lock is gone for ofd2.
    let mut query3 = Flock {
        l_start: 1,
        l_len: 1,
        l_pid: 0,
        l_type: F_RDLCK,
        l_whence: SEEK_SET as i16,
    };
    vfs.record_lock(ofd2, RecordLockOp::OfdGet, &mut query3, 100)
        .unwrap();
    assert_eq!(query3.l_type, F_UNLCK);
    vfs.close(ofd2).unwrap();
}

#[test]
fn statfs_records_encode_decode_and_mounts() {
    let tree = TempTree::new();
    tree.write("a.txt", b"a");
    let mut vfs = tree.vfs();

    let root = vfs.statfs_for_path("/", 501).unwrap();
    assert_eq!(root.f_bsize, 4096);
    assert_eq!(root.f_iosize, 4096);
    assert_eq!(root.f_blocks, 16_000_000);
    assert_eq!(root.f_bfree, 8_000_000);
    assert_eq!(root.f_bavail, 8_000_000);
    assert_eq!(root.f_files, 1_000_000);
    assert_eq!(root.f_ffree, 500_000);
    assert_eq!(root.f_fsid, [ROOT_DEV as u32, 0]);
    assert_eq!(root.f_owner, 501);
    assert_eq!(root.f_type, 0x1a);
    assert_eq!(root.f_flags, ROOT_MOUNT_FLAGS);
    assert!(root.f_flags & MNT_RDONLY != 0);
    assert!(root.f_flags & MNT_LOCAL != 0);
    assert!(root.f_flags & MNT_ROOTFS != 0);
    let cstr = |buf: &[u8]| -> String {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8(buf[..end].to_vec()).unwrap()
    };
    assert_eq!(cstr(&root.f_fstypename), "apfs");
    assert_eq!(cstr(&root.f_mntonname), "/");
    assert_eq!(cstr(&root.f_mntfromname), "/dev/disk3s1s1");

    // Encoding is exactly 2168 bytes and round-trips.
    let bytes = root.encode();
    assert_eq!(bytes.len(), 2168);
    assert_eq!(&bytes[72..76], b"apfs");
    assert_eq!(statfs::Statfs64::decode(&bytes), Some(root));
    assert!(statfs::Statfs64::decode(&bytes[..100]).is_none());

    // /dev and /dev/null live on the synthetic devfs mount.
    for path in ["/dev", "/dev/null"] {
        let dev = vfs.statfs_for_path(path, 501).unwrap();
        assert_eq!(cstr(&dev.f_fstypename), "devfs");
        assert_eq!(cstr(&dev.f_mntonname), "/dev");
        assert_eq!(cstr(&dev.f_mntfromname), "devfs");
        assert_eq!(dev.f_fsid, [ROOT_DEV as u32 + 1, 0]);
        assert_eq!(dev.f_flags, DEVFS_MOUNT_FLAGS);
    }
    assert_eq!(err_of(vfs.statfs_for_path("/missing", 501)), ENOENT);

    let fd = vfs.open("/a.txt", O_RDONLY).unwrap();
    assert_eq!(vfs.statfs_for_fd(fd, 501).unwrap(), root);
    vfs.close(fd).unwrap();
    assert_eq!(err_of(vfs.statfs_for_fd(fd, 501)), EBADF);
    let devfd = vfs.open("/dev/zero", O_RDONLY).unwrap();
    assert_eq!(
        cstr(&vfs.statfs_for_fd(devfd, 501).unwrap().f_fstypename),
        "devfs"
    );
    let (p, q) = vfs.pipe().unwrap();
    assert_eq!(err_of(vfs.statfs_for_fd(p, 501)), EINVAL);
    vfs.close(devfd).unwrap();
    vfs.close(p).unwrap();
    vfs.close(q).unwrap();

    let mounts = vfs.mounts(501);
    assert_eq!(mounts.len(), 3);
    assert_eq!(mounts[0], root);
    assert_eq!(cstr(&mounts[1].f_fstypename), "apfs");
    assert_eq!(cstr(&mounts[1].f_mntonname), "/System/Volumes/Data");
    assert_eq!(cstr(&mounts[2].f_fstypename), "devfs");
}

#[test]
fn xattr_targets_and_names() {
    let tree = TempTree::new();
    tree.write("a.txt", b"a");
    tree.mkdir("dir");
    let mut vfs = tree.vfs();

    assert!(xattr::valid_xattr_name("com.apple.test"));
    assert!(!xattr::valid_xattr_name(""));
    assert!(!xattr::valid_xattr_name(&"a".repeat(128)));
    assert!(xattr::valid_xattr_name(&"a".repeat(127)));
    assert!(xattr::protected_xattr_name("com.apple.system.foo"));
    assert!(!xattr::protected_xattr_name("com.apple.foo"));

    assert_eq!(
        vfs.listxattr_path("/a.txt", true, false).unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(err_of(vfs.listxattr_path("/missing", true, false)), ENOENT);
    assert_eq!(err_of(vfs.listxattr_path("/dev/null", true, false)), EPERM);
    assert_eq!(
        vfs.listxattr_path("/dev", true, false).unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(
        err_of(vfs.getxattr_path("/a.txt", "com.apple.test", true, false)),
        ENOATTR
    );
    assert_eq!(err_of(vfs.getxattr_path("/a.txt", "", true, false)), EINVAL);

    let fd = vfs.open("/a.txt", O_RDONLY).unwrap();
    assert_eq!(vfs.listxattr_fd(fd).unwrap(), Vec::<String>::new());
    assert_eq!(err_of(vfs.getxattr_fd(fd, "com.apple.test")), ENOATTR);
    assert_eq!(err_of(vfs.getxattr_fd(fd, "")), EINVAL);
    let devfd = vfs.open("/dev/null", O_RDONLY).unwrap();
    assert_eq!(err_of(vfs.listxattr_fd(devfd)), EPERM);
    assert_eq!(err_of(vfs.getxattr_fd(devfd, "com.apple.test")), EPERM);
    let (p, q) = vfs.pipe().unwrap();
    assert_eq!(err_of(vfs.listxattr_fd(p)), EINVAL);
    assert_eq!(err_of(vfs.getxattr_fd(p, "com.apple.test")), EINVAL);
    assert_eq!(err_of(vfs.getxattr_fd(999, "com.apple.test")), EBADF);
    vfs.close(fd).unwrap();
    vfs.close(devfd).unwrap();
    vfs.close(p).unwrap();
    vfs.close(q).unwrap();
}

#[test]
fn meta_mutations_validate_paths_before_erofs() {
    let tree = TempTree::new();
    tree.write("file.txt", b"x");
    tree.mkdir("dir");
    tree.write("dir/nested.txt", b"y");
    tree.mkdir("empty");
    tree.mkdir("dir/sub");
    tree.mkdir("empty2");
    tree.write("dir2/nested.txt", b"y");
    tree.write("soft", b"/dir");
    let vfs = tree.vfs();

    // rename errno ordering.
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/missing", AT_FDCWD, "/x", 0)),
        ENOENT
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/file.txt", AT_FDCWD, "/missing/x", 0)),
        ENOENT
    );
    assert_eq!(
        vfs.meta_rename(AT_FDCWD, "/file.txt", AT_FDCWD, "/file.txt", 0)
            .unwrap(),
        ()
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/file.txt", AT_FDCWD, "/new", 0)),
        EROFS
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/file.txt", AT_FDCWD, "/dir", 0)),
        EISDIR
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/dir", AT_FDCWD, "/file.txt", 0)),
        ENOTDIR
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/dir", AT_FDCWD, "/dir2", 0)),
        ENOTEMPTY
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/empty", AT_FDCWD, "/empty2", 0)),
        EROFS
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/dir", AT_FDCWD, "/dir/sub/new", 0)),
        EINVAL
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/dir", AT_FDCWD, "/empty/new", 0)),
        EROFS
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/", AT_FDCWD, "/newroot", 0)),
        EBUSY
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/file.txt", AT_FDCWD, "/", 0)),
        EBUSY
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/dev/null", AT_FDCWD, "/x", 0)),
        EXDEV
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/file.txt", AT_FDCWD, "/dev/x", 0)),
        EXDEV
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/dev/null", AT_FDCWD, "/dev/x", 0)),
        EROFS
    );
    assert_eq!(
        vfs.meta_rename(AT_FDCWD, "/dev/null", AT_FDCWD, "/dev/null", 0)
            .unwrap(),
        ()
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/file.txt", AT_FDCWD, "/new", 0x80)),
        EINVAL
    );
    assert_eq!(
        err_of(vfs.meta_rename(
            AT_FDCWD,
            "/file.txt",
            AT_FDCWD,
            "/new",
            RENAME_SWAP | RENAME_EXCL
        )),
        EINVAL
    );
    assert_eq!(
        err_of(vfs.meta_rename(
            AT_FDCWD,
            "/file.txt",
            AT_FDCWD,
            "/dir/nested.txt",
            RENAME_EXCL
        )),
        EEXIST
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/file.txt", AT_FDCWD, "/new", RENAME_EXCL)),
        EROFS
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/file.txt", AT_FDCWD, "/new", RENAME_SWAP)),
        ENOENT
    );
    assert_eq!(
        err_of(vfs.meta_rename(
            AT_FDCWD,
            "/file.txt",
            AT_FDCWD,
            "/dir/nested.txt",
            RENAME_SWAP
        )),
        EROFS
    );
    assert_eq!(
        err_of(vfs.meta_rename(
            AT_FDCWD,
            "/soft/nested.txt",
            AT_FDCWD,
            "/x",
            RENAME_NOFOLLOW_ANY
        )),
        ELOOP
    );
    assert_eq!(
        err_of(vfs.meta_rename(AT_FDCWD, "/soft/nested.txt", AT_FDCWD, "/x", 0)),
        EROFS
    );

    // link / symlink / mkdir / mkfifo / mknod.
    assert_eq!(
        err_of(vfs.meta_link(AT_FDCWD, "/file.txt", AT_FDCWD, "/hard", true, false)),
        EROFS
    );
    assert_eq!(
        err_of(vfs.meta_link(AT_FDCWD, "/missing", AT_FDCWD, "/hard", true, false)),
        ENOENT
    );
    assert_eq!(
        err_of(vfs.meta_link(AT_FDCWD, "/dir", AT_FDCWD, "/hard", true, false)),
        EPERM
    );
    assert_eq!(
        err_of(vfs.meta_link(AT_FDCWD, "/file.txt", AT_FDCWD, "/empty", true, false)),
        EEXIST
    );
    assert_eq!(
        err_of(vfs.meta_link(AT_FDCWD, "/dev/null", AT_FDCWD, "/hard", true, false)),
        EXDEV
    );
    assert_eq!(
        err_of(vfs.meta_symlink("/file.txt", AT_FDCWD, "/sym")),
        EROFS
    );
    assert_eq!(
        err_of(vfs.meta_symlink("/file.txt", AT_FDCWD, "/file.txt")),
        EEXIST
    );
    assert_eq!(
        err_of(vfs.meta_symlink("/file.txt", AT_FDCWD, "/missing/sym")),
        ENOENT
    );
    assert_eq!(err_of(vfs.meta_symlink("", AT_FDCWD, "/sym")), ENOENT);
    assert_eq!(err_of(vfs.meta_mkdir(AT_FDCWD, "/newdir")), EROFS);
    assert_eq!(err_of(vfs.meta_mkdir(AT_FDCWD, "/file.txt")), EEXIST);
    assert_eq!(err_of(vfs.meta_mkdir(AT_FDCWD, "/missing/new")), ENOENT);
    assert_eq!(err_of(vfs.meta_mkdir(AT_FDCWD, "/file.txt/new")), ENOTDIR);
    assert_eq!(err_of(vfs.meta_mkfifo(AT_FDCWD, "/fifo")), EROFS);
    assert_eq!(err_of(vfs.meta_mkfifo(AT_FDCWD, "/fifo/")), ENOENT);
    assert_eq!(err_of(vfs.meta_mkfifo(AT_FDCWD, "/file.txt")), EEXIST);
    assert_eq!(
        err_of(vfs.meta_mknod(AT_FDCWD, "/node", S_IFCHR as i32 | 0o600)),
        EROFS
    );
    assert_eq!(
        err_of(vfs.meta_mknod(AT_FDCWD, "/node", S_IFREG as i32 | 0o600)),
        EINVAL
    );

    // unlink / rmdir.
    assert_eq!(err_of(vfs.meta_unlink(AT_FDCWD, "/file.txt", false)), EROFS);
    assert_eq!(err_of(vfs.meta_unlink(AT_FDCWD, "/missing", false)), ENOENT);
    assert_eq!(err_of(vfs.meta_unlink(AT_FDCWD, "/dir", false)), EPERM);
    assert_eq!(err_of(vfs.meta_unlink(AT_FDCWD, "/", false)), EBUSY);
    assert_eq!(err_of(vfs.meta_unlink(AT_FDCWD, "/dev/null", false)), EPERM);
    assert_eq!(
        err_of(vfs.meta_unlink(AT_FDCWD, "/file.txt/", false)),
        ENOTDIR
    );
    assert_eq!(err_of(vfs.meta_unlink(AT_FDCWD, ".", false)), EPERM);
    assert_eq!(err_of(vfs.meta_rmdir(AT_FDCWD, "/empty")), EROFS);
    assert_eq!(err_of(vfs.meta_rmdir(AT_FDCWD, "/dir")), ENOTEMPTY);
    assert_eq!(err_of(vfs.meta_rmdir(AT_FDCWD, "/file.txt")), ENOTDIR);
    assert_eq!(err_of(vfs.meta_rmdir(AT_FDCWD, "/missing")), ENOENT);
    assert_eq!(err_of(vfs.meta_rmdir(AT_FDCWD, "/")), EBUSY);
    assert_eq!(err_of(vfs.meta_rmdir(AT_FDCWD, "/dev")), EBUSY);
    assert_eq!(err_of(vfs.meta_rmdir(AT_FDCWD, ".")), EINVAL);

    // Truncate path.
    assert_eq!(err_of(vfs.meta_truncate_path("/file.txt", 0)), EROFS);
    assert_eq!(err_of(vfs.meta_truncate_path("/file.txt", -1)), EINVAL);
    assert_eq!(err_of(vfs.meta_truncate_path("/missing", 0)), ENOENT);
    assert_eq!(err_of(vfs.meta_truncate_path("/dir", 0)), EISDIR);
    assert_eq!(err_of(vfs.meta_truncate_path("/dev/null", 0)), EINVAL);
}
