//! Persistent Data-volume overlay tests: aliases, copy-up, persistence,
//! containment, metadata sidecar, devices, and mutation semantics.

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DATA_ID: AtomicU64 = AtomicU64::new(0);

struct DataFixture {
    base: PathBuf,
    data: PathBuf,
}

impl DataFixture {
    fn new() -> Self {
        let id = NEXT_DATA_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-vfs-data-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let base = root.join("base");
        let data = root.join("data");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&data).unwrap();
        Self { base, data }
    }

    fn write_base(&self, rel: &str, bytes: &[u8]) {
        let p = self.base.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, bytes).unwrap();
    }

    fn vfs(&self) -> Vfs {
        Vfs::new_with_data(self.base.clone(), self.data.clone())
    }
}

impl Drop for DataFixture {
    fn drop(&mut self) {
        if let Some(root) = self.base.parent() {
            let _ = fs::remove_dir_all(root);
        }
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

fn read_all(vfs: &mut Vfs, path: &str) -> Vec<u8> {
    let fd = vfs.open(path, O_RDONLY).expect("open for read");
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let n = vfs.read(fd, &mut buf).expect("read");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    vfs.close(fd).unwrap();
    out
}

#[test]
fn data_overlay_aliases_write_read_truncate_and_persistence() {
    let fx = DataFixture::new();
    fx.write_base("etc/hosts", b"guest-os-host");
    fx.write_base("bin/tool", b"run");
    {
        let mut vfs = fx.vfs();

        // /var and /private/var are the same data file; parent dirs are lazy.
        let fd = vfs
            .open(
                "/var/db/com.example/deep/state.txt",
                O_WRONLY | O_CREAT | O_TRUNC,
            )
            .expect("create nested");
        assert_eq!(vfs.write(fd, b"hello").unwrap(), 5);
        vfs.close(fd).unwrap();
        let fd = vfs
            .open(
                "/private/var/db/com.example/deep/state.txt",
                O_WRONLY | O_APPEND,
            )
            .unwrap();
        assert_eq!(vfs.write(fd, b" data").unwrap(), 5);
        vfs.close(fd).unwrap();
        assert_eq!(
            read_all(&mut vfs, "/var/db/com.example/deep/state.txt"),
            b"hello data"
        );
        let ps = vfs
            .stat_with_path("/var/db/com.example/deep/state.txt", true)
            .unwrap();
        assert_eq!(ps.guest_path, "/private/var/db/com.example/deep/state.txt");
        assert_eq!(ps.stat.st_size, 10);
        assert_eq!(
            ps.stat.st_ino,
            inode_of("/private/var/db/com.example/deep/state.txt")
        );

        // /System/Volumes/Data view maps to the same file.
        assert_eq!(
            read_all(
                &mut vfs,
                "/System/Volumes/Data/private/var/db/com.example/deep/state.txt"
            ),
            b"hello data"
        );

        // pread/lseek/ftruncate on overlay data.
        let fd = vfs
            .open("/var/db/com.example/deep/state.txt", O_RDWR)
            .unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(vfs.pread(fd, &mut buf[..5], 6).unwrap(), 4);
        assert_eq!(&buf[..4], b"data");
        assert_eq!(vfs.ftruncate(fd, 5).unwrap(), ());
        assert_eq!(vfs.fstat(fd).unwrap().st_size, 5);
        vfs.close(fd).unwrap();
        assert_eq!(
            read_all(&mut vfs, "/var/db/com.example/deep/state.txt"),
            b"hello"
        );

        // /etc initially reads through to the base tree read-only.
        assert_eq!(read_all(&mut vfs, "/etc/hosts"), b"guest-os-host");
        let eps = vfs.stat_with_path("/etc/hosts", true).unwrap();
        assert_eq!(eps.guest_path, "/private/etc/hosts");
        // Lists /etc with base entries merged in.
        let fd = vfs.open("/etc", O_RDONLY | O_DIRECTORY).unwrap();
        let mut big = [0u8; 1024];
        let de = vfs.getdirentries64(fd, &mut big).unwrap();
        let names: Vec<String> = parse_test_dirents(&big[..de.bytes])
            .into_iter()
            .map(|(_, name, _)| name)
            .collect();
        assert!(names.contains(&"hosts".to_string()), "{names:?}");
        vfs.close(fd).unwrap();

        // Writing /etc copies up into data/private/etc and shadows the base.
        let fd = vfs
            .open("/etc/hosts", O_WRONLY | O_CREAT | O_TRUNC)
            .expect("copy-up /etc/hosts");
        assert_eq!(vfs.write(fd, b"data-etc-host").unwrap(), 13);
        vfs.close(fd).unwrap();
        assert_eq!(read_all(&mut vfs, "/private/etc/hosts"), b"data-etc-host");
        assert_eq!(
            fs::read(fx.base.join("etc/hosts")).unwrap(),
            b"guest-os-host"
        );
        assert_eq!(
            fs::read(fx.data.join("private/etc/hosts")).unwrap(),
            b"data-etc-host"
        );

        // /tmp and /private/tmp share data/private/tmp; /var/tmp is canonical.
        let fd = vfs
            .open("/tmp/t.txt", O_WRONLY | O_CREAT | O_TRUNC)
            .unwrap();
        vfs.write(fd, b"tmpdata").unwrap();
        vfs.close(fd).unwrap();
        assert_eq!(read_all(&mut vfs, "/private/tmp/t.txt"), b"tmpdata");
        assert_eq!(
            vfs.stat_with_path("/tmp/t.txt", true).unwrap().guest_path,
            "/private/tmp/t.txt"
        );
        let fd = vfs.open("/var/tmp/v.txt", O_WRONLY | O_CREAT).unwrap();
        vfs.write(fd, b"vartmp").unwrap();
        vfs.close(fd).unwrap();
        assert_eq!(read_all(&mut vfs, "/private/var/tmp/v.txt"), b"vartmp");
        assert!(fx.data.join("private/tmp/t.txt").exists());
        assert!(fx.data.join("private/var/tmp/v.txt").exists());
        assert!(!fx.data.join("private/var/tmp/../tmp/t.txt").exists());

        // System tree stays strictly read-only.
        assert_eq!(fd_err(vfs.open("/bin/tool", O_WRONLY)), EROFS);
        assert_eq!(err_of(vfs.mkdir(AT_FDCWD, "/bin/newdir")), EROFS);
        assert_eq!(
            err_of(vfs.unlink(AT_FDCWD, "/hello-missing", false)),
            ENOENT
        );
        fx.write_base("hello.txt", b"ro");
        assert_eq!(err_of(vfs.unlink(AT_FDCWD, "/hello.txt", false)), EROFS);
        assert_eq!(
            err_of(vfs.meta_rename(AT_FDCWD, "/hello.txt", AT_FDCWD, "/var/moved.txt", 0)),
            EROFS
        );
    }

    // Drop and recreate the VFS over the same data root: all overlay files
    // and the /etc copy-up persist.
    let mut vfs = fx.vfs();
    assert_eq!(
        read_all(&mut vfs, "/var/db/com.example/deep/state.txt"),
        b"hello"
    );
    assert_eq!(read_all(&mut vfs, "/etc/hosts"), b"data-etc-host");
    assert_eq!(read_all(&mut vfs, "/tmp/t.txt"), b"tmpdata");
    assert_eq!(read_all(&mut vfs, "/private/var/tmp/v.txt"), b"vartmp");
    assert_eq!(
        vfs.stat("/var/db/com.example/deep/state.txt")
            .unwrap()
            .st_size,
        5
    );
}

fn parse_test_dirents(buf: &[u8]) -> Vec<(u64, String, u8)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < buf.len() {
        let rec = &buf[off..];
        let ino = u64::from_le_bytes(rec[0..8].try_into().unwrap());
        let reclen = u16::from_le_bytes(rec[16..18].try_into().unwrap()) as usize;
        let namlen = u16::from_le_bytes(rec[18..20].try_into().unwrap()) as usize;
        let dtype = rec[20];
        let name = String::from_utf8(rec[21..21 + namlen].to_vec()).unwrap();
        out.push((ino, name, dtype));
        off += reclen;
    }
    out
}

#[test]
fn data_overlay_mkdir_rename_unlink_and_swap() {
    let fx = DataFixture::new();
    fx.write_base("hello.txt", b"ro");
    let mut vfs = fx.vfs();

    // Lazy parent directory creation for mkdir.
    vfs.mkdir(AT_FDCWD, "/var/run/a/b").expect("mkdir -p style");
    assert_eq!(err_of(vfs.mkdir(AT_FDCWD, "/private/var/run/a/b")), EEXIST);
    assert_eq!(err_of(vfs.mkdir(AT_FDCWD, "/var/run/a/b")), EEXIST);
    assert_eq!(err_of(vfs.mkdir(AT_FDCWD, "/bin/x")), EROFS);

    let mk = |vfs: &mut Vfs, path: &str, data: &[u8]| {
        let fd = vfs
            .open(path, O_WRONLY | O_CREAT | O_TRUNC)
            .unwrap_or_else(|e| panic!("create {path}: {e}"));
        vfs.write(fd, data).unwrap();
        vfs.close(fd).unwrap();
    };
    mk(&mut vfs, "/tmp/a", b"AAA");
    mk(&mut vfs, "/tmp/b", b"BBB");
    mk(&mut vfs, "/tmp/c", b"CCC");

    // RENAME_EXCL refuses an existing destination.
    const RENAME_SWAP: i32 = 2;
    const RENAME_EXCL: i32 = 4;
    assert_eq!(
        err_of(vfs.rename(AT_FDCWD, "/tmp/a", AT_FDCWD, "/tmp/b", RENAME_EXCL)),
        EEXIST
    );
    vfs.rename(AT_FDCWD, "/tmp/a", AT_FDCWD, "/tmp/a2", RENAME_EXCL)
        .unwrap();
    assert_eq!(read_all(&mut vfs, "/tmp/a2"), b"AAA");
    assert_eq!(err_of(vfs.stat("/tmp/a")), ENOENT);

    // RENAME_SWAP swaps both contents in place.
    vfs.rename(AT_FDCWD, "/tmp/a2", AT_FDCWD, "/tmp/c", RENAME_SWAP)
        .unwrap();
    assert_eq!(read_all(&mut vfs, "/tmp/a2"), b"CCC");
    assert_eq!(read_all(&mut vfs, "/tmp/c"), b"AAA");

    // Rename across /tmp and /private/tmp aliases.
    vfs.rename(AT_FDCWD, "/tmp/b", AT_FDCWD, "/private/tmp/b2", 0)
        .unwrap();
    assert_eq!(read_all(&mut vfs, "/tmp/b2"), b"BBB");

    // unlink / rmdir semantics.
    assert_eq!(err_of(vfs.unlink(AT_FDCWD, "/tmp/a2", true)), ENOTDIR);
    assert_eq!(err_of(vfs.unlink(AT_FDCWD, "/tmp", false)), EPERM);
    vfs.unlink(AT_FDCWD, "/tmp/a2", false).unwrap();
    assert_eq!(err_of(vfs.stat("/tmp/a2")), ENOENT);
    assert_eq!(err_of(vfs.unlink(AT_FDCWD, "/tmp/a2", false)), ENOENT);
    mk(&mut vfs, "/var/run/a/b/keep", b"x");
    assert_eq!(
        err_of(vfs.unlink(AT_FDCWD, "/var/run/a/b", true)),
        ENOTEMPTY
    );
    vfs.unlink(AT_FDCWD, "/var/run/a/b/keep", false).unwrap();
    vfs.unlink(AT_FDCWD, "/var/run/a/b", true).unwrap();
    assert_eq!(err_of(vfs.stat("/var/run/a/b")), ENOENT);

    // Directory rename in overlay.
    vfs.mkdir(AT_FDCWD, "/var/run/dir1").unwrap();
    mk(&mut vfs, "/var/run/dir1/f", b"f");
    vfs.rename(AT_FDCWD, "/var/run/dir1", AT_FDCWD, "/var/run/dir2", 0)
        .unwrap();
    assert_eq!(read_all(&mut vfs, "/var/run/dir2/f"), b"f");
}

#[test]
fn data_overlay_symlinks_hardlinks_and_containment() {
    let fx = DataFixture::new();
    fx.write_base("etc/hosts", b"guest-host");
    let host_outside = fx.base.parent().unwrap().join("host-outside.txt");
    fs::write(&host_outside, b"host-secret").unwrap();
    let mut vfs = fx.vfs();

    let fd = vfs
        .open("/var/log/target", O_WRONLY | O_CREAT | O_TRUNC)
        .unwrap();
    vfs.write(fd, b"target-data").unwrap();
    vfs.close(fd).unwrap();

    // Absolute guest symlink inside overlay.
    vfs.symlink("/var/log/target", AT_FDCWD, "/var/run/abs")
        .unwrap();
    let l = vfs.lstat("/var/run/abs").unwrap();
    assert_eq!(l.st_mode & S_IFMT, S_IFLNK);
    let mut lb = [0u8; 64];
    let n = vfs.readlink("/var/run/abs", &mut lb).unwrap();
    assert_eq!(&lb[..n], b"/var/log/target");
    assert_eq!(read_all(&mut vfs, "/var/run/abs"), b"target-data");

    // Relative symlink resolves against its guest directory.
    vfs.symlink("../log/target", AT_FDCWD, "/var/tmp/rel")
        .unwrap();
    assert_eq!(read_all(&mut vfs, "/var/tmp/rel"), b"target-data");

    // Escaping symlink target is clamped to the guest root and re-rooted to
    // guest /etc (base fallback), never reaching a host file.
    vfs.symlink("../../../../etc/hosts", AT_FDCWD, "/var/tmp/escape")
        .unwrap();
    assert_eq!(read_all(&mut vfs, "/var/tmp/escape"), b"guest-host");
    assert_eq!(fs::read(&host_outside).unwrap(), b"host-secret");

    // `..` traversal cannot leave the guest root.
    assert_eq!(fd_err(vfs.open("/../host-outside.txt", O_RDONLY)), ENOENT);
    assert_eq!(
        fd_err(vfs.open("/var/../../../../host-outside.txt", O_RDONLY)),
        ENOENT
    );

    // Hard link inside overlay shares contents; write observed via other name.
    vfs.link(
        AT_FDCWD,
        "/var/log/target",
        AT_FDCWD,
        "/var/log/hard",
        true,
        false,
    )
    .unwrap();
    let fd = vfs.open("/var/log/hard", O_WRONLY | O_APPEND).unwrap();
    vfs.write(fd, b"+hl").unwrap();
    vfs.close(fd).unwrap();
    assert_eq!(read_all(&mut vfs, "/var/log/target"), b"target-data+hl");

    // Symlink chain/loop is ELOOP and O_NOFOLLOW does not follow.
    vfs.symlink("/var/run/loop", AT_FDCWD, "/var/run/loop")
        .unwrap();
    assert_eq!(err_of(vfs.stat("/var/run/loop")), ELOOP);
    assert_eq!(
        fd_err(vfs.open("/var/run/abs", O_RDONLY | O_NOFOLLOW)),
        ELOOP
    );
}

#[test]
fn data_overlay_metadata_xattr_statfs_and_devices() {
    let fx = DataFixture::new();
    let data = fx.data.clone();
    {
        let mut vfs = fx.vfs();
        let fd = vfs
            .open("/var/log/meta.txt", O_WRONLY | O_CREAT | O_TRUNC)
            .unwrap();
        vfs.write(fd, b"meta").unwrap();
        vfs.close(fd).unwrap();

        // chmod/chown/chflags/utimes persist through the sidecar.
        vfs.chmod(AT_FDCWD, "/var/log/meta.txt", 0o640, true, false)
            .unwrap();
        let st = vfs.stat("/var/log/meta.txt").unwrap();
        assert_eq!(st.st_mode & 0o7777, 0o640);
        vfs.chown(AT_FDCWD, "/var/log/meta.txt", 501, 20, true, false)
            .unwrap();
        vfs.chflags(AT_FDCWD, "/var/log/meta.txt", 0x40).unwrap();
        vfs.utimes(
            AT_FDCWD,
            "/var/log/meta.txt",
            Some(((1_700_000_001, 123), (1_700_000_002, 456))),
            true,
            false,
        )
        .unwrap();
        let st = vfs.stat("/var/log/meta.txt").unwrap();
        assert_eq!(st.st_uid, 501);
        assert_eq!(st.st_gid, 20);
        assert_eq!(st.st_flags, 0x40);
        assert_eq!(st.st_atime, 1_700_000_001);
        assert_eq!(st.st_atime_nsec, 123);
        assert_eq!(st.st_mtime, 1_700_000_002);
        assert_eq!(st.st_mtime_nsec, 456);

        // fd variants update both sidecar and the open descriptor snapshot.
        let fd = vfs.open("/var/log/meta.txt", O_RDWR).unwrap();
        vfs.fchmod(fd, 0o600).unwrap();
        vfs.fchown(fd, 1000, 1001).unwrap();
        vfs.fchflags(fd, 0x1).unwrap();
        vfs.futimes(fd, Some(((10, 1), (20, 2)))).unwrap();
        let fst = vfs.fstat(fd).unwrap();
        assert_eq!(fst.st_mode & 0o7777, 0o600);
        assert_eq!(fst.st_uid, 1000);
        assert_eq!(fst.st_gid, 1001);
        assert_eq!(fst.st_flags, 0x1);
        assert_eq!(fst.st_mtime, 20);

        // xattrs on overlay path and fd.
        assert_eq!(
            err_of(vfs.getxattr_path("/var/log/meta.txt", "com.apple.test", true, false)),
            ENOATTR
        );
        vfs.setxattr_path(
            "/var/log/meta.txt",
            "com.apple.test",
            b"value1",
            XATTR_CREATE,
            true,
            false,
        )
        .unwrap();
        assert_eq!(
            err_of(vfs.setxattr_path(
                "/var/log/meta.txt",
                "com.apple.test",
                b"v2",
                XATTR_CREATE,
                true,
                false
            )),
            EEXIST
        );
        assert_eq!(
            vfs.getxattr_path("/var/log/meta.txt", "com.apple.test", true, false)
                .unwrap(),
            b"value1"
        );
        assert_eq!(
            vfs.listxattr_path("/var/log/meta.txt", true, false)
                .unwrap(),
            vec!["com.apple.test".to_string()]
        );
        vfs.setxattr_fd(fd, "com.apple.other", b"fdval", XATTR_CREATE)
            .unwrap();
        assert_eq!(
            vfs.listxattr_fd(fd).unwrap(),
            vec!["com.apple.other".to_string(), "com.apple.test".to_string()]
        );
        assert_eq!(vfs.getxattr_fd(fd, "com.apple.other").unwrap(), b"fdval");
        vfs.removexattr_path("/var/log/meta.txt", "com.apple.other", true, false)
            .unwrap();
        assert_eq!(
            err_of(vfs.removexattr_path("/var/log/meta.txt", "com.apple.other", true, false)),
            ENOATTR
        );
        assert_eq!(
            vfs.listxattr_path("/var/log/meta.txt", true, false)
                .unwrap(),
            vec!["com.apple.test".to_string()]
        );
        vfs.close(fd).unwrap();

        // Host-tree xattr targets stay read-only/no attributes.
        assert_eq!(
            vfs.listxattr_path("/dev/null", true, false)
                .unwrap_err()
                .errno(),
            EPERM
        );
        assert_eq!(
            err_of(vfs.setxattr_path("/hello.txt", "com.apple.test", b"x", 0, true, false)),
            ENOENT
        );

        // statfs reports the synthetic APFS volume for overlay paths/fds.
        let sf = vfs.statfs_for_path("/var/log/meta.txt", 501).unwrap();
        assert_eq!(sf.f_blocks, 16_000_000);
        assert_eq!(&sf.f_fstypename[..4], b"apfs");
        let fd = vfs.open("/var/log/meta.txt", O_RDONLY).unwrap();
        assert_eq!(vfs.statfs_for_fd(fd, 501).unwrap(), sf);
        vfs.close(fd).unwrap();

        // access(W_OK) follows the overlay mode bits.
        assert_eq!(vfs.access("/var/log/meta.txt", R_OK).unwrap(), ());
        assert_eq!(vfs.access("/var/log/meta.txt", W_OK).unwrap(), ());
        vfs.chmod(AT_FDCWD, "/var/log/meta.txt", 0o400, true, false)
            .unwrap();
        assert_eq!(err_of(vfs.access("/var/log/meta.txt", W_OK)), EACCES);

        // Overlay locks work through fcntl/flock on overlay fds.
        let a = vfs.open("/var/log/meta.txt", O_RDONLY | O_EXLOCK).unwrap();
        assert_eq!(
            fd_err(vfs.open("/var/log/meta.txt", O_RDONLY | O_EXLOCK)),
            EAGAIN
        );
        vfs.close(a).unwrap();
        let b = vfs.open("/var/log/meta.txt", O_RDONLY | O_EXLOCK).unwrap();
        vfs.close(b).unwrap();

        // Devices: console/tty accept writes, reads report EAGAIN; full.
        let c = vfs.open("/dev/console", O_RDWR).expect("open console");
        assert_eq!(vfs.fd_path(c).as_deref(), Some("/dev/console"));
        assert_eq!(vfs.write(c, b"console line\n").unwrap(), 13);
        let mut rbuf = [0u8; 8];
        assert_eq!(err_of(vfs.read(c, &mut rbuf)), EAGAIN);
        vfs.close(c).unwrap();
        let t = vfs.open("/dev/tty", O_RDWR).expect("open tty");
        assert_eq!(vfs.write(t, b"tty").unwrap(), 3);
        assert_eq!(err_of(vfs.read(t, &mut rbuf)), EAGAIN);
        vfs.close(t).unwrap();
        let full = vfs.open("/dev/full", O_RDWR).expect("open full");
        assert_eq!(vfs.read(full, &mut rbuf).unwrap(), 8);
        assert!(rbuf.iter().all(|&b| b == 0));
        assert_eq!(err_of(vfs.write(full, b"x")), ENOSPC);
        vfs.close(full).unwrap();
    }

    // Recreate and verify metadata + xattrs persisted in the data root.
    let vfs = fx.vfs();
    let st = vfs.stat("/var/log/meta.txt").unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o400);
    assert_eq!(st.st_uid, 1000);
    assert_eq!(st.st_gid, 1001);
    assert_eq!(st.st_flags, 0x1);
    assert_eq!(st.st_mtime, 20);
    assert_eq!(
        vfs.getxattr_path("/var/log/meta.txt", "com.apple.test", true, false)
            .unwrap(),
        b"value1"
    );
    assert!(data.join(".macsandbox-vfs").exists());
}

#[test]
fn data_overlay_attach_and_detach_runtime() {
    let fx = DataFixture::new();
    let mut vfs = Vfs::without_tmp(fx.base.clone());
    assert_eq!(err_of(vfs.mkdir(AT_FDCWD, "/var/nope")), EROFS);
    vfs.set_data_root(Some(fx.data.clone()));
    vfs.mkdir(AT_FDCWD, "/var/attached").unwrap();
    assert!(fx.data.join("private/var/attached").is_dir());
    vfs.set_data_root(None);
    assert_eq!(err_of(vfs.mkdir(AT_FDCWD, "/var/detached")), EROFS);
    assert!(!fx.data.join("private/var/detached").exists());
}

#[test]
fn data_overlay_exposes_plugin_bundle_roots_without_touching_base() {
    let fx = DataFixture::new();
    fx.write_base("Library/BaseOnly.txt", b"base-library");
    fx.write_base("System/Library/Frameworks/Keep.framework/Keep", b"base");
    let lib_bundle = "Library/GPUBundles/Test.bundle/Contents/MacOS/Test";
    let ext_bundle = "System/Library/Extensions/Test.bundle/Contents/MacOS/Test";
    for rel in [lib_bundle, ext_bundle] {
        let path = fx.data.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, rel).unwrap();
    }
    let mut vfs = fx.vfs();

    // /Library/GPUBundles and /System/Library/Extensions resolve through the
    // writable Data overlay, including via the /System/Volumes/Data view.
    assert_eq!(read_all(&mut vfs, "/Library/GPUBundles/Test.bundle/Contents/MacOS/Test"), lib_bundle.as_bytes());
    assert_eq!(
        read_all(&mut vfs, "/System/Volumes/Data/Library/GPUBundles/Test.bundle/Contents/MacOS/Test"),
        lib_bundle.as_bytes()
    );
    assert_eq!(
        read_all(&mut vfs, "/System/Library/Extensions/Test.bundle/Contents/MacOS/Test"),
        ext_bundle.as_bytes()
    );
    let ps = vfs
        .stat_with_path("/Library/GPUBundles/Test.bundle/Contents/MacOS/Test", true)
        .unwrap();
    assert_eq!(ps.stat.st_size, lib_bundle.len() as i64);
    assert!(vfs.guest_path_writable(&ps.guest_path));
    assert!(vfs.guest_path_on_data_volume(&ps.guest_path));
    assert!(is_plugin_bundle_path(&ps.guest_path));
    assert!(is_plugin_bundle_path("/System/Library/Extensions/Test.bundle"));
    assert!(!is_plugin_bundle_path("/Library/Preferences/Test.plist"));
    assert!(!is_plugin_bundle_path("/System/Library/Frameworks/Keep.framework/Keep"));
    assert_eq!(
        vfs.statfs_for_path("/Library/GPUBundles/Test.bundle", 0)
            .unwrap()
            .f_mntonname[..20],
        *b"/System/Volumes/Data"
    );

    // Unrelated base /Library files stay readable and copy up on write;
    // the read-only base tree is never modified.
    assert_eq!(read_all(&mut vfs, "/Library/BaseOnly.txt"), b"base-library");
    let fd = vfs
        .open("/Library/BaseOnly.txt", O_WRONLY | O_CREAT | O_TRUNC)
        .unwrap();
    assert_eq!(vfs.write(fd, b"data-library").unwrap(), 12);
    vfs.close(fd).unwrap();
    assert_eq!(read_all(&mut vfs, "/Library/BaseOnly.txt"), b"data-library");
    assert_eq!(fs::read(fx.base.join("Library/BaseOnly.txt")).unwrap(), b"base-library");
    assert_eq!(
        fs::read(fx.data.join("Library/BaseOnly.txt")).unwrap(),
        b"data-library"
    );

    // Guest-created plugin files/directories land in the Data root, and
    // unrelated /System/Library/Frameworks paths stay read-only.
    let fd = vfs
        .open(
            "/Library/GPUBundles/New.bundle/Contents/Info.plist",
            O_WRONLY | O_CREAT | O_TRUNC,
        )
        .unwrap();
    assert_eq!(vfs.write(fd, b"<plist/>").unwrap(), 8);
    vfs.close(fd).unwrap();
    assert_eq!(
        fs::read(fx.data.join("Library/GPUBundles/New.bundle/Contents/Info.plist")).unwrap(),
        b"<plist/>"
    );
    vfs.mkdir(AT_FDCWD, "/Library/GPUBundles/Empty.bundle").unwrap();
    assert!(fx.data.join("Library/GPUBundles/Empty.bundle").is_dir());
    let fd = vfs
        .open(
            "/System/Library/Extensions/Test.bundle/Contents/Resources.txt",
            O_WRONLY | O_CREAT | O_TRUNC,
        )
        .unwrap();
    assert_eq!(vfs.write(fd, b"ext").unwrap(), 3);
    vfs.close(fd).unwrap();
    assert_eq!(
        fs::read(fx.data.join("System/Library/Extensions/Test.bundle/Contents/Resources.txt")).unwrap(),
        b"ext"
    );
    assert_eq!(
        read_all(&mut vfs, "/System/Library/Frameworks/Keep.framework/Keep"),
        b"base"
    );
    let fd = vfs
        .open("/System/Library/Frameworks/Keep.framework/Keep", O_WRONLY)
        .unwrap_err();
    assert_eq!(fd.errno(), EROFS);
}

#[test]
fn data_skeleton_has_windowserver_and_cfpreferences_directories() {
    let fx = DataFixture::new();
    let mut vfs = fx.vfs();

    // Standard per-user folder layout plus root/system preference directories
    // are materialized by the Data overlay skeleton.
    let folder = "/private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000";
    for sub in ["T", "C", "0"] {
        let path = format!("{folder}/{sub}");
        let st = vfs
            .stat(&path)
            .unwrap_or_else(|e| panic!("stat {path}: {e:?}"));
        assert_eq!(st.st_mode & S_IFMT, S_IFDIR, "{path}");
        assert!(
            fx.data
                .join("private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000")
                .join(sub)
                .is_dir()
        );
    }
    assert!(
        vfs.stat("/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/0")
            .is_ok()
    );

    for path in [
        "/Library/GPUBundles",
        "/Library/Preferences",
        "/Library/Preferences/ByHost",
        "/private/var/root/Library/Preferences",
        "/private/var/root/Library/Preferences/ByHost",
    ] {
        let st = vfs
            .stat(path)
            .unwrap_or_else(|e| panic!("stat {path}: {e:?}"));
        assert_eq!(st.st_mode & S_IFMT, S_IFDIR, "{path}");
        assert_eq!(vfs.access(path, W_OK).unwrap(), (), "{path}");
    }
    assert_eq!(
        vfs.stat("/var/root/Library/Preferences/ByHost")
            .unwrap()
            .st_ino,
        inode_of("/private/var/root/Library/Preferences/ByHost")
    );

    // Synthetic Data-volume directories remain writable when a Data overlay
    // can materialize children, including the dirhelper temp directory.
    for path in [
        "/private/var/tmp",
        "/private/var/tmp/windowserver",
        "/Library/Preferences/Logging",
    ] {
        let st = vfs
            .stat(path)
            .unwrap_or_else(|e| panic!("stat {path}: {e:?}"));
        assert_eq!(st.st_mode & S_IFMT, S_IFDIR, "{path}");
        assert_eq!(vfs.access(path, W_OK).unwrap(), (), "{path}");
        assert_eq!(vfs.access_cred(path, W_OK, 0, 0).unwrap(), (), "{path}");
    }
    assert_eq!(
        err_of(vfs.mkdir(AT_FDCWD, "/private/var/tmp/windowserver")),
        EEXIST
    );
    let fd = vfs
        .open(
            "/private/var/tmp/windowserver/state",
            O_WRONLY | O_CREAT | O_TRUNC,
        )
        .unwrap();
    assert_eq!(vfs.write(fd, b"ws").unwrap(), 2);
    vfs.close(fd).unwrap();
    assert_eq!(
        read_all(&mut vfs, "/private/var/tmp/windowserver/state"),
        b"ws"
    );
    assert!(fx.data.join("private/var/tmp/windowserver/state").is_file());

    // Virtual FeatureFlags files under /Library/Preferences stay visible
    // alongside the materialized preferences directory.
    let corefoundation = read_all(
        &mut vfs,
        "/Library/Preferences/FeatureFlags/Domain/CoreFoundation.plist",
    );
    assert!(
        String::from_utf8(corefoundation)
            .unwrap()
            .contains("<key>CFPreferencesWorkloops</key>")
    );
    let dir = vfs
        .open("/Library/Preferences", O_RDONLY | O_DIRECTORY)
        .unwrap();
    let mut buf = [0u8; 1024];
    let de = vfs.getdirentries64(dir, &mut buf).unwrap();
    let names: Vec<String> = parse_test_dirents(&buf[..de.bytes])
        .into_iter()
        .map(|(_, name, _)| name)
        .collect();
    vfs.close(dir).unwrap();
    for want in ["ByHost", "FeatureFlags", "Logging"] {
        assert!(
            names.contains(&want.to_string()),
            "missing {want} in {names:?}"
        );
    }
}

#[test]
fn synthetic_data_directories_stay_read_only_without_overlay() {
    let fx = DataFixture::new();
    let mut vfs = Vfs::without_tmp(fx.base.clone());

    // Synthetic directories still resolve from the static fallback tables,
    // but without a Data overlay they do not advertise write access.
    for path in [
        "/private/var/tmp/windowserver",
        "/Library/Preferences",
        "/Library/Preferences/Logging",
    ] {
        let st = vfs
            .stat(path)
            .unwrap_or_else(|e| panic!("stat {path}: {e:?}"));
        assert_eq!(st.st_mode & S_IFMT, S_IFDIR, "{path}");
        assert_eq!(err_of(vfs.access(path, W_OK)), EACCES, "{path}");
        assert_eq!(err_of(vfs.access_cred(path, W_OK, 0, 0)), EACCES, "{path}");
    }
    let corefoundation = read_all(
        &mut vfs,
        "/Library/Preferences/FeatureFlags/Domain/CoreFoundation.plist",
    );
    assert!(
        String::from_utf8(corefoundation)
            .unwrap()
            .contains("CFPreferencesWorkloops")
    );
    // No host data tree was created for the read-only mount.
    assert!(!fx.data.join("private/var/tmp/windowserver").exists());
}
