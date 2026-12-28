//! VFS tests for `/dev/fd` descriptor duplication, `/dev/std*` aliases and
//! synthetic read-only fallback files for launchd metadata.

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct Fixture {
    root: PathBuf,
    base: PathBuf,
    data: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-vfs-launchd-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let base = root.join("base");
        let data = root.join("data");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&data).unwrap();
        Self { root, base, data }
    }

    fn write_base(&self, rel: &str, bytes: &[u8]) {
        let path = self.base.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }

    fn write_data(&self, rel: &str, bytes: &[u8]) {
        let path = self.data.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }

    fn vfs(&self) -> Vfs {
        Vfs::new_with_data(self.base.clone(), self.data.clone())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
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
    let mut buf = [0u8; 64];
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
fn missing_apfs_helpers_fall_back_to_guest_true_only_when_absent() {
    let fx = Fixture::new();
    fx.write_base("usr/bin/true", b"true-binary");
    fx.write_base("sbin/keep", b"");
    let mut vfs = fx.vfs();

    // Missing fsck_apfs/mount_apfs resolve to the sandbox no-op true(1).
    assert_eq!(read_all(&mut vfs, "/sbin/fsck_apfs"), b"true-binary");
    assert_eq!(read_all(&mut vfs, "/sbin/mount_apfs"), b"true-binary");
    assert_eq!(err_of(vfs.open("/sbin/other_helper", O_RDONLY)), ENOENT);

    // A real helper in the userland tree shadows the synthetic fallback.
    fx.write_base("sbin/fsck_apfs", b"vendor-helper");
    assert_eq!(read_all(&mut vfs, "/sbin/fsck_apfs"), b"vendor-helper");
    assert_eq!(read_all(&mut vfs, "/sbin/mount_apfs"), b"true-binary");
}

fn entry_names(buf: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < buf.len() {
        let rec = &buf[off..];
        let reclen = u16::from_le_bytes(rec[16..18].try_into().unwrap()) as usize;
        let namlen = u16::from_le_bytes(rec[18..20].try_into().unwrap()) as usize;
        out.push(String::from_utf8(rec[21..21 + namlen].to_vec()).unwrap());
        off += reclen;
    }
    out
}

#[test]
fn dev_fd_duplicates_open_descriptor_and_shares_offset() {
    let fx = Fixture::new();
    fx.write_base("hello.txt", b"hello world");
    let mut vfs = fx.vfs();

    let fd = vfs.open("/hello.txt", O_RDONLY).unwrap();
    assert_eq!(fd, FIRST_FD);
    let mut buf = [0u8; 16];
    assert_eq!(vfs.read(fd, &mut buf[..5]).unwrap(), 5);
    assert_eq!(&buf[..5], b"hello");

    // Opening /dev/fd/3 duplicates the open file description (shared offset).
    let dup = vfs.open("/dev/fd/3", O_RDONLY).unwrap();
    assert_eq!(dup, FIRST_FD + 1);
    // The duplicate shares the original open file description, so its guest
    // path (F_GETPATH) is the source path rather than the /dev/fd alias.
    assert_eq!(vfs.fd_path(dup).as_deref(), Some("/hello.txt"));
    assert_eq!(vfs.read(dup, &mut buf).unwrap(), 6);
    assert_eq!(&buf[..6], b" world");
    assert_eq!(vfs.read(fd, &mut buf).unwrap(), 0);
    assert_eq!(vfs.fstat(dup).unwrap().st_ino, vfs.fstat(fd).unwrap().st_ino);

    // Leading zeros are decimal digits in XNU's fdesc lookup.
    let dup2 = vfs.open("/dev/fd/03", O_RDONLY).unwrap();
    assert_eq!(vfs.read(dup2, &mut buf).unwrap(), 0);
    vfs.close(dup2).unwrap();

    // Closing the source leaves the duplicate open and working.
    vfs.close(fd).unwrap();
    assert_eq!(vfs.lseek(dup, 0, SEEK_SET).unwrap(), 0);
    assert_eq!(vfs.read(dup, &mut buf[..5]).unwrap(), 5);
    assert_eq!(&buf[..5], b"hello");
    vfs.close(dup).unwrap();
}

#[test]
fn dev_fd_checks_access_subset_and_descriptor_errors() {
    let fx = Fixture::new();
    fx.write_base("file", b"data");
    fx.write_data("private/tmp/file", b"data");
    let mut vfs = fx.vfs();

    let ro = vfs.open("/file", O_RDONLY).unwrap();
    // Requesting more access than the source descriptor has is EACCES.
    assert_eq!(err_of(vfs.open("/dev/fd/3", O_WRONLY)), EACCES);
    assert_eq!(err_of(vfs.open("/dev/fd/3", O_RDWR)), EACCES);
    // Missing/unopened/non-numeric descriptors and non-directory traversal.
    assert_eq!(err_of(vfs.open("/dev/fd/99", O_RDONLY)), EBADF);
    // Trailing slash still names the /dev/fd directory itself (openable).
    let fd_dir = vfs.open("/dev/fd/", O_RDONLY | O_DIRECTORY).unwrap();
    vfs.close(fd_dir).unwrap();
    assert_eq!(err_of(vfs.open("/dev/fd/-1", O_RDONLY)), ENOENT);
    assert_eq!(err_of(vfs.open("/dev/fd/nope", O_RDONLY)), ENOENT);
    assert_eq!(
        err_of(vfs.open("/dev/fd/999999999999999999999999", O_RDONLY)),
        ENOENT
    );
    assert_eq!(err_of(vfs.open("/dev/fd/3/child", O_RDONLY)), ENOTDIR);
    vfs.close(ro).unwrap();

    // RDWR source allows every subset mode; FD flags propagate and O_CLOEXEC
    // on the new open is OR'd into the duplicate's descriptor flags.
    let rw = vfs.open("/tmp/file", O_RDWR).unwrap();
    assert_eq!(vfs.fcntl(rw, F_SETFD, i64::from(FD_CLOEXEC)).unwrap(), 0);
    let r = vfs.open("/dev/fd/3", O_RDONLY).unwrap();
    assert_ne!(vfs.fd_flags(r).unwrap() & FD_CLOEXEC, 0);
    let w = vfs.open("/dev/fd/3", O_WRONLY | O_CLOEXEC).unwrap();
    assert_ne!(vfs.fd_flags(w).unwrap() & FD_CLOEXEC, 0);
    // Write through the duplicate changes the shared file.
    assert_eq!(vfs.write(w, b"XY").unwrap(), 2);
    vfs.close(r).unwrap();
    vfs.close(w).unwrap();
    vfs.close(rw).unwrap();
    assert_eq!(read_all(&mut vfs, "/tmp/file"), b"XYta");

    // fstat through an fdesc path masks mode bits to the descriptor access.
    let ro = vfs.open("/file", O_RDONLY).unwrap();
    let st = vfs.stat("/dev/fd/3").unwrap();
    assert_eq!(st.st_mode & S_IFMT, S_IFREG);
    assert_eq!(st.st_mode & 0o222, 0);
    assert_eq!(st.st_size, 4);
    vfs.close(ro).unwrap();
}

#[test]
fn dev_aliases_directory_listing_and_devfs_containment() {
    let fx = Fixture::new();
    fx.write_base("real.txt", b"real");
    // A host tree /dev entry must never shadow or leak into synthetic /dev.
    fx.write_base("dev/null", b"host-must-not-be-visible");
    let mut vfs = fx.vfs();

    // /dev listing includes the standard devices, fd dir and std* aliases.
    let dir = vfs.open("/dev", O_RDONLY | O_DIRECTORY).unwrap();
    let mut big = [0u8; 4096];
    let de = vfs.getdirentries64(dir, &mut big).unwrap();
    let names = entry_names(&big[..de.bytes]);
    for want in [
        "null", "zero", "random", "urandom", "full", "console", "tty", "fd", "stdin", "stdout",
        "stderr",
    ] {
        assert!(names.contains(&want.to_string()), "missing /dev/{want}: {names:?}");
    }
    vfs.close(dir).unwrap();

    // /dev/std* are relative symlinks to fd/0..2 and resolve to the console.
    let cases = [("stdin", "fd/0", 0), ("stdout", "fd/1", 1), ("stderr", "fd/2", 2)];
    for (name, target, slot) in cases {
        let path = format!("/dev/{name}");
        let lst = vfs.lstat(&path).unwrap();
        assert_eq!(lst.st_mode & S_IFMT, S_IFLNK, "lstat {path}");
        let mut lb = [0u8; 16];
        let n = vfs.readlink(&path, &mut lb).unwrap();
        assert_eq!(&lb[..n], target.as_bytes());
        let st = vfs.stat(&path).unwrap();
        assert_eq!(st.st_mode & S_IFMT, S_IFCHR, "stat {path}");
        assert_eq!(vfs.dev_fd_target_at(AT_FDCWD, &path, true, false).unwrap(), Some(slot));
    }
    // Opening /dev/stdin read-only yields an independent console descriptor.
    let sin = vfs.open("/dev/stdin", O_RDONLY).unwrap();
    assert_eq!(vfs.fstat(sin).unwrap().st_mode & S_IFMT, S_IFCHR);
    assert_eq!(vfs.fstat(sin).unwrap().st_rdev, console_dev_stat("/dev/fd/0", 0).st_rdev);
    assert_eq!(err_of(vfs.open("/dev/stdin", O_WRONLY)), EACCES);
    assert_eq!(err_of(vfs.open("/dev/stdout", O_RDONLY)), EACCES);
    let sout = vfs.open("/dev/stdout", O_WRONLY).unwrap();
    let serr = vfs.open("/dev/stderr", O_WRONLY).unwrap();
    vfs.close(sout).unwrap();
    vfs.close(serr).unwrap();
    vfs.close(sin).unwrap();

    // /dev/fd directory lists console slots and currently open descriptors.
    let fd = vfs.open("/real.txt", O_RDONLY).unwrap();
    let fddir = vfs.open("/dev/fd", O_RDONLY | O_DIRECTORY).unwrap();
    let mut buf = [0u8; 4096];
    let de = vfs.getdirentries64(fddir, &mut buf).unwrap();
    let fds = entry_names(&buf[..de.bytes]);
    for want in ["0", "1", "2", "3"] {
        assert!(fds.contains(&want.to_string()), "missing /dev/fd/{want}: {fds:?}");
    }
    vfs.close(fddir).unwrap();
    vfs.close(fd).unwrap();
    // After close the descriptor is no longer listed or openable.
    let fddir = vfs.open("/dev/fd", O_RDONLY).unwrap();
    let de = vfs.getdirentries64(fddir, &mut buf).unwrap();
    let fds = entry_names(&buf[..de.bytes]);
    assert!(!fds.contains(&"3".to_string()), "closed fd leaked: {fds:?}");
    vfs.close(fddir).unwrap();
    assert_eq!(err_of(vfs.open("/dev/fd/3", O_RDONLY)), EBADF);

    // Host /dev/null content is ignored; writes still discard; reads are EOF.
    assert_eq!(read_all(&mut vfs, "/dev/null"), b"");
    assert_eq!(err_of(vfs.open("/dev/null/child", O_RDONLY)), ENOTDIR);
    assert_eq!(err_of(vfs.open("/dev/fd/3/child", O_RDONLY)), EBADF);
    assert_eq!(err_of(vfs.open("/dev/fd", O_WRONLY)), EISDIR);

    // Mutations on devfs are rejected and never touch the host tree.
    assert_eq!(err_of(vfs.mkdir(AT_FDCWD, "/dev/new")), EROFS);
    assert_eq!(err_of(vfs.unlink(AT_FDCWD, "/dev/null", false)), EPERM);
    assert_eq!(err_of(vfs.unlink(AT_FDCWD, "/dev/stdin", false)), EPERM);
    assert_eq!(err_of(vfs.chmod(AT_FDCWD, "/dev/null", 0o600, true, false)), EROFS);
    assert_eq!(fs::read(fx.base.join("dev/null")).unwrap(), b"host-must-not-be-visible");
    // `..` cannot escape /dev into a host path named like a device.
    assert_eq!(read_all(&mut vfs, "/dev/../real.txt"), b"real");
}

#[test]
fn virtual_launchd_files_are_fallbacks_only() {
    let fx = Fixture::new();
    let mut vfs = fx.vfs();

    let compat_path = "/System/Library/CoreServices/SystemVersionCompat.plist";
    let workload_path = "/System/Library/xpc/WorkloadProperties.plist";

    // Synthetic fallback files are readable, regular, stat-able and read-only.
    let compat = read_all(&mut vfs, compat_path);
    let text = String::from_utf8(compat.clone()).unwrap();
    assert!(text.contains("<key>ProductBuildVersion</key>"));
    assert!(text.contains("<key>ProductVersion</key>"));
    let st = vfs.stat(compat_path).unwrap();
    assert_eq!(st.st_mode & S_IFMT, S_IFREG);
    assert_eq!(st.st_size as usize, compat.len());
    assert_eq!(vfs.access(compat_path, R_OK).unwrap(), ());
    assert_eq!(err_of(vfs.access(compat_path, W_OK)), EACCES);

    let workload = read_all(&mut vfs, workload_path);
    let wtext = String::from_utf8(workload).unwrap();
    assert!(wtext.contains("<plist"));
    assert!(wtext.contains("<dict"));

    // Synthetic ancestor directories exist and list the fallback children.
    let st = vfs.stat("/System/Library/CoreServices").unwrap();
    assert_eq!(st.st_mode & S_IFMT, S_IFDIR);
    let dir = vfs.open("/System/Library/CoreServices", O_RDONLY | O_DIRECTORY).unwrap();
    let mut buf = [0u8; 1024];
    let de = vfs.getdirentries64(dir, &mut buf).unwrap();
    let names = entry_names(&buf[..de.bytes]);
    assert!(names.contains(&"SystemVersionCompat.plist".to_string()), "{names:?}");
    vfs.close(dir).unwrap();

    // /etc/sysctl.conf fallback is visible through both aliases and read-only.
    let conf = read_all(&mut vfs, "/etc/sysctl.conf");
    assert_eq!(conf, read_all(&mut vfs, "/private/etc/sysctl.conf"));
    assert!(!conf.is_empty());
    assert_eq!(err_of(vfs.open("/etc/sysctl.conf", O_WRONLY)), EROFS);

    // Real files in the base tree win over the fallback.
    let fx2 = Fixture::new();
    fx2.write_base("System/Library/CoreServices/SystemVersionCompat.plist", b"real-compat");
    fx2.write_base("System/Library/xpc/WorkloadProperties.plist", b"real-workload");
    fx2.write_base("etc/sysctl.conf", b"real-sysctl");
    fx2.write_data("private/etc/sysctl.conf", b"data-sysctl");
    let mut vfs2 = fx2.vfs();
    assert_eq!(read_all(&mut vfs2, compat_path), b"real-compat");
    assert_eq!(read_all(&mut vfs2, workload_path), b"real-workload");
    // Data overlay shadows the base /etc fallback, and synthetic never wins.
    assert_eq!(read_all(&mut vfs2, "/etc/sysctl.conf"), b"data-sysctl");

    // With only a base /etc/sysctl.conf, it wins over the synthetic fallback.
    let fx3 = Fixture::new();
    fx3.write_base("etc/sysctl.conf", b"base-sysctl");
    let mut vfs3 = fx3.vfs();
    assert_eq!(read_all(&mut vfs3, "/etc/sysctl.conf"), b"base-sysctl");
    // Synthetic files still never create host or data files.
    assert!(!fx3.data.join("private/etc/sysctl.conf").exists());
}
