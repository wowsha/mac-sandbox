//! Kernel syscall tests for the persistent Data-volume overlay.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi as vabi;
use macsandbox_vfs::abi::Stat64;
use macsandbox_vfs::{ROOT_DEV, Vfs, inode_of};

use crate::abi::*;
use crate::syscalls::attrlist as attr;
use crate::{Kernel, SyscallOutcome};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct DataKernelFixture {
    base: PathBuf,
    data: PathBuf,
}

impl DataKernelFixture {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-kernel-data-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let base = root.join("base");
        let data = root.join("data");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        Self { base, data }
    }

    fn write_base(&self, rel: &str, bytes: &[u8]) {
        let p = self.base.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, bytes).unwrap();
    }

    fn kernel(&self) -> Kernel {
        Kernel::with_vfs(Vfs::new_with_data(self.base.clone(), self.data.clone()))
    }
}

impl Drop for DataKernelFixture {
    fn drop(&mut self) {
        if let Some(root) = self.base.parent() {
            let _ = std::fs::remove_dir_all(root);
        }
    }
}

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(!state.carry(), "expected carry clear, got {:?}", state);
    assert_eq!(state.x[0], expected_x0, "unexpected x0: {:?}", state);
    assert_eq!(state.x[1], 0, "x1 must be zero on success: {:?}", state);
}

fn assert_err(state: &GuestState, expected_errno: u64) {
    assert!(
        state.carry(),
        "expected carry set for errno {expected_errno}: {:?}",
        state
    );
    assert_eq!(state.x[0], expected_errno);
    assert_eq!(state.x[1], 0);
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_bytes_guest(kernel: &Kernel, addr: u64, len: usize) -> Vec<u8> {
    kernel
        .memory
        .read_bytes(addr, len)
        .expect("mapped bytes")
        .to_vec()
}

fn put_cstr(kernel: &mut Kernel, bytes: &[u8]) -> u64 {
    let addr = map_scratch(kernel, 0x4000);
    let mut data = bytes.to_vec();
    data.push(0);
    write_guest(kernel, addr, &data);
    addr
}

fn stat_at(kernel: &Kernel, statbuf: u64) -> Stat64 {
    Stat64::decode(&read_bytes_guest(kernel, statbuf, 144)).expect("decode stat")
}

fn open_path(kernel: &mut Kernel, path: &[u8], flags: i32) -> GuestState {
    let p = put_cstr(kernel, path);
    call_bsd(kernel, SYS_OPEN, &[p, flags as u64, 0o644]).1
}

fn read_file(kernel: &mut Kernel, path: &[u8]) -> Vec<u8> {
    let st = open_path(kernel, path, vabi::O_RDONLY);
    assert_ok(&st, 3);
    let buf = map_scratch(kernel, 0x4000);
    let st = call_bsd(kernel, SYS_READ, &[3, buf, 256]).1;
    assert!(!st.carry(), "read failed: {st:?}");
    let data = read_bytes_guest(kernel, buf, st.x[0] as usize);
    let st = call_bsd(kernel, SYS_CLOSE, &[3]).1;
    assert_ok(&st, 0);
    data
}

fn write_file(kernel: &mut Kernel, path: &[u8], flags: i32) -> GuestState {
    let p = put_cstr(kernel, path);
    call_bsd(kernel, SYS_OPEN, &[p, flags as u64, 0o644]).1
}

fn write_attrlist(kernel: &mut Kernel, addr: u64, common: u32, vol: u32) {
    let mut bytes = [0u8; 24];
    bytes[0..2].copy_from_slice(&5u16.to_le_bytes());
    bytes[4..8].copy_from_slice(&common.to_le_bytes());
    bytes[8..12].copy_from_slice(&vol.to_le_bytes());
    write_guest(kernel, addr, &bytes);
}

#[test]
fn persistent_data_overlay_syscalls_and_console() {
    let fx = DataKernelFixture::new();
    fx.write_base("etc/hosts", b"guest-host");
    fx.write_base("bin/tool", b"run");

    {
        let mut kernel = fx.kernel();
        let buf = map_scratch(&mut kernel, 0x4000);
        let statbuf = map_scratch(&mut kernel, 0x4000);

        // Create/write through /var, append through /private/var.
        let st = write_file(
            &mut kernel,
            b"/var/log/launchd.log",
            vabi::O_WRONLY | vabi::O_CREAT | vabi::O_TRUNC,
        );
        assert_ok(&st, 3);
        write_guest(&mut kernel, buf, b"line1");
        let st = call_bsd(&mut kernel, SYS_WRITE, &[3, buf, 5]).1;
        assert_ok(&st, 5);
        assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);

        let st = write_file(
            &mut kernel,
            b"/private/var/log/launchd.log",
            vabi::O_WRONLY | vabi::O_APPEND,
        );
        assert_ok(&st, 3);
        write_guest(&mut kernel, buf, b" line2");
        let st = call_bsd(&mut kernel, SYS_WRITE, &[3, buf, 6]).1;
        assert_ok(&st, 6);
        assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);

        let p = put_cstr(&mut kernel, b"/var/log/launchd.log");
        let st = call_bsd(&mut kernel, SYS_STAT64, &[p, statbuf]).1;
        assert_ok(&st, 0);
        let stat = stat_at(&kernel, statbuf);
        assert_eq!(stat.st_ino, inode_of("/private/var/log/launchd.log"));
        assert_eq!(stat.st_size, 11);
        assert_eq!(stat.st_mode & vabi::S_IFMT, vabi::S_IFREG);

        // fsgetpath round-trips the canonical overlay path.
        let fsid = map_scratch(&mut kernel, 0x1000);
        write_guest(&mut kernel, fsid, &ROOT_DEV.to_le_bytes());
        let out = map_scratch(&mut kernel, 0x1000);
        let st = call_bsd(
            &mut kernel,
            SYS_FSGETPATH,
            &[out, 256, fsid, inode_of("/private/var/log/launchd.log")],
        )
        .1;
        assert_ok(&st, "/private/var/log/launchd.log".len() as u64 + 1);
        assert_eq!(
            read_bytes_guest(&kernel, out, "/private/var/log/launchd.log".len() + 1),
            b"/private/var/log/launchd.log\0"
        );

        // /etc reads through to the base tree and copy-up writes to data.
        assert_eq!(read_file(&mut kernel, b"/etc/hosts"), b"guest-host");
        let st = write_file(&mut kernel, b"/etc/hosts", vabi::O_WRONLY | vabi::O_TRUNC);
        assert_ok(&st, 3);
        write_guest(&mut kernel, buf, b"data-host");
        let st = call_bsd(&mut kernel, SYS_WRITE, &[3, buf, 9]).1;
        assert_ok(&st, 9);
        assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);
        assert_eq!(read_file(&mut kernel, b"/private/etc/hosts"), b"data-host");
        assert_eq!(
            std::fs::read(fx.base.join("etc/hosts")).unwrap(),
            b"guest-host"
        );

        // /tmp writes under data/private/tmp.
        let st = write_file(&mut kernel, b"/tmp/x", vabi::O_WRONLY | vabi::O_CREAT);
        assert_ok(&st, 3);
        write_guest(&mut kernel, buf, b"tmpdata");
        let st = call_bsd(&mut kernel, SYS_WRITE, &[3, buf, 7]).1;
        assert_ok(&st, 7);
        assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);
        assert_eq!(
            std::fs::read(fx.data.join("private/tmp/x")).unwrap(),
            b"tmpdata"
        );

        // System tree stays EROFS for writes/mutations.
        let st = write_file(&mut kernel, b"/bin/tool", vabi::O_WRONLY);
        assert_err(&st, EROFS);
        let p_bin = put_cstr(&mut kernel, b"/bin/new");
        let st = call_bsd(
            &mut kernel,
            SYS_OPEN,
            &[p_bin, (vabi::O_WRONLY | vabi::O_CREAT) as u64, 0o644],
        )
        .1;
        assert_err(&st, EROFS);
        let p_dir = put_cstr(&mut kernel, b"/bin/newdir");
        let st = call_bsd(&mut kernel, SYS_MKDIR, &[p_dir, 0o755]).1;
        assert_err(&st, EROFS);

        // /dev/console opens read/write, accepts writes, read reports EAGAIN.
        let st = open_path(&mut kernel, b"/dev/console", vabi::O_RDWR);
        assert_ok(&st, 3);
        write_guest(&mut kernel, buf, b"console");
        let st = call_bsd(&mut kernel, SYS_WRITE, &[3, buf, 7]).1;
        assert_ok(&st, 7);
        let st = call_bsd(&mut kernel, SYS_READ, &[3, buf, 8]).1;
        assert_err(&st, EAGAIN);
        let st = call_bsd(&mut kernel, SYS_FCNTL, &[3, vabi::F_GETPATH as u64, buf]).1;
        assert_ok(&st, 0);
        assert_eq!(read_bytes_guest(&kernel, buf, 13), b"/dev/console\0");
        assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);
    }

    // Recreate the kernel over the same data root and verify persistence.
    let mut kernel = fx.kernel();
    assert_eq!(
        read_file(&mut kernel, b"/var/log/launchd.log"),
        b"line1 line2"
    );
    assert_eq!(read_file(&mut kernel, b"/etc/hosts"), b"data-host");
    assert_eq!(read_file(&mut kernel, b"/private/tmp/x"), b"tmpdata");
}

#[test]
fn overlay_namespace_metadata_attrlist_xattr_and_locks_syscalls() {
    let fx = DataKernelFixture::new();
    fx.write_base("bin/tool", b"run");
    let mut kernel = fx.kernel();
    let buf = map_scratch(&mut kernel, 0x4000);
    let statbuf = map_scratch(&mut kernel, 0x4000);
    let alist = map_scratch(&mut kernel, 0x4000);
    let abuf = map_scratch(&mut kernel, 0x4000);

    // mkdir with lazy parents, create files, rename/unlink/rmdir.
    let p_dir = put_cstr(&mut kernel, b"/var/run/a/b");
    let st = call_bsd(&mut kernel, SYS_MKDIR, &[p_dir, 0o755]).1;
    assert_ok(&st, 0);
    let p_dir2 = put_cstr(&mut kernel, b"/private/var/run/a/b");
    let st = call_bsd(&mut kernel, SYS_MKDIR, &[p_dir2, 0o755]).1;
    assert_err(&st, EEXIST);

    for (name, data) in [
        (b"/var/run/a/f".as_slice(), b"one".as_slice()),
        (b"/var/run/a/g".as_slice(), b"two".as_slice()),
    ] {
        let st = write_file(
            &mut kernel,
            name,
            vabi::O_WRONLY | vabi::O_CREAT | vabi::O_TRUNC,
        );
        assert_ok(&st, 3);
        write_guest(&mut kernel, buf, data);
        let st = call_bsd(&mut kernel, SYS_WRITE, &[3, buf, data.len() as u64]).1;
        assert_ok(&st, data.len() as u64);
        assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);
    }

    // readdir on the overlay directory.
    let p_dir = put_cstr(&mut kernel, b"/private/var/run/a");
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[p_dir, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    )
    .1;
    assert_ok(&st, 3);
    let dirbuf = map_scratch(&mut kernel, 0x4000);
    let pos = map_scratch(&mut kernel, 0x1000);
    let st = call_bsd(&mut kernel, SYS_GETDIRENTRIES64, &[3, dirbuf, 2048, pos]).1;
    assert!(!st.carry());
    let bytes = read_bytes_guest(&kernel, dirbuf, st.x[0] as usize);
    assert!(bytes.windows(1).any(|w| w == b"f"));
    assert!(bytes.windows(1).any(|w| w == b"g"));
    assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);

    // renameatx_np EXCL refuses, SWAP exchanges contents.
    let p_f = put_cstr(&mut kernel, b"/var/run/a/f");
    let p_g = put_cstr(&mut kernel, b"/var/run/a/g");
    let neg2 = (-2i64) as u64;
    let st = call_bsd(
        &mut kernel,
        SYS_RENAMEATX_NP,
        &[neg2, p_f, neg2, p_g, vabi::RENAME_EXCL as u64],
    )
    .1;
    assert_err(&st, EEXIST);
    let st = call_bsd(
        &mut kernel,
        SYS_RENAMEATX_NP,
        &[neg2, p_f, neg2, p_g, vabi::RENAME_SWAP as u64],
    )
    .1;
    assert_ok(&st, 0);
    assert_eq!(read_file(&mut kernel, b"/var/run/a/f"), b"two");
    assert_eq!(read_file(&mut kernel, b"/var/run/a/g"), b"one");

    // chmod/chown/chflags/utimes on the overlay.
    let p_f = put_cstr(&mut kernel, b"/var/run/a/f");
    let st = call_bsd(&mut kernel, SYS_CHMOD, &[p_f, 0o600]).1;
    assert_ok(&st, 0);
    kernel.euid = 0;
    let st = call_bsd(&mut kernel, SYS_CHOWN, &[p_f, 501, 20]).1;
    assert_ok(&st, 0);
    kernel.euid = 501;
    let st = call_bsd(&mut kernel, SYS_CHFLAGS, &[p_f, vabi::UF_HIDDEN as u64]).1;
    assert_ok(&st, 0);
    let mut tv = [0u8; 32];
    tv[0..8].copy_from_slice(&1_700_000_100i64.to_le_bytes());
    tv[8..12].copy_from_slice(&5i32.to_le_bytes());
    tv[16..24].copy_from_slice(&1_700_000_200i64.to_le_bytes());
    tv[24..28].copy_from_slice(&7i32.to_le_bytes());
    write_guest(&mut kernel, abuf, &tv);
    let st = call_bsd(&mut kernel, SYS_UTIMES, &[p_f, abuf]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_STAT64, &[p_f, statbuf]).1;
    assert_ok(&st, 0);
    let stat = stat_at(&kernel, statbuf);
    assert_eq!(stat.st_mode & 0o7777, 0o600);
    assert_eq!(stat.st_uid, 501);
    assert_eq!(stat.st_gid, 20);
    assert_eq!(stat.st_flags, vabi::UF_HIDDEN);
    assert_eq!(stat.st_mtime, 1_700_000_200);
    assert_eq!(stat.st_mtime_nsec, 7_000);

    // xattrs through path and fd syscalls.
    let p_name = put_cstr(&mut kernel, b"com.apple.test");
    let p_val = put_cstr(&mut kernel, b"val");
    let st = call_bsd(&mut kernel, SYS_SETXATTR, &[p_f, p_name, p_val, 3, 0, 0]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_GETXATTR, &[p_f, p_name, abuf, 16, 0, 0]).1;
    assert_ok(&st, 3);
    assert_eq!(read_bytes_guest(&kernel, abuf, 3), b"val");
    let st = call_bsd(&mut kernel, SYS_LISTXATTR, &[p_f, abuf, 64, 0]).1;
    assert_ok(&st, 15);
    assert_eq!(read_bytes_guest(&kernel, abuf, 15), b"com.apple.test\0");
    let st = open_path(&mut kernel, b"/var/run/a/f", vabi::O_RDONLY);
    assert_ok(&st, 3);
    let p_name2 = put_cstr(&mut kernel, b"com.apple.fd");
    let p_val2 = put_cstr(&mut kernel, b"fdvalue");
    let st = call_bsd(&mut kernel, SYS_FSETXATTR, &[3, p_name2, p_val2, 7, 0, 0]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_FGETXATTR, &[3, p_name2, abuf, 16, 0, 0]).1;
    assert_ok(&st, 7);
    assert_eq!(read_bytes_guest(&kernel, abuf, 7), b"fdvalue");
    let st = call_bsd(&mut kernel, SYS_FREMOVEXATTR, &[3, p_name2]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_FGETXATTR, &[3, p_name2, abuf, 16, 0, 0]).1;
    assert_err(&st, ENOATTR);
    assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);

    // getattrlist FILEID / USERACCESS and getattrlistbulk enumerate overlay.
    write_attrlist(
        &mut kernel,
        alist,
        attr::ATTR_CMN_RETURNED_ATTRS
            | attr::ATTR_CMN_NAME
            | attr::ATTR_CMN_USERACCESS
            | attr::ATTR_CMN_FILEID,
        0,
    );
    let st = call_bsd(&mut kernel, SYS_GETATTRLIST, &[p_f, alist, abuf, 1024, 0]).1;
    assert_ok(&st, 0);
    let total = u32::from_le_bytes(read_bytes_guest(&kernel, abuf, 4).try_into().unwrap()) as usize;
    let body = read_bytes_guest(&kernel, abuf + 24, total - 24);
    let off = i32::from_le_bytes(body[0..4].try_into().unwrap());
    let nlen = u32::from_le_bytes(body[4..8].try_into().unwrap()) as usize;
    let name_start = i64::from(off) as usize;
    assert_eq!(&body[name_start..name_start + nlen - 1], b"f");
    let useraccess = u32::from_le_bytes(body[8..12].try_into().unwrap());
    assert_ne!(useraccess & 2, 0, "overlay file reports W_OK");
    let fileid = u64::from_le_bytes(body[12..20].try_into().unwrap());
    assert_eq!(fileid, inode_of("/private/var/run/a/f"));

    let p_dir = put_cstr(&mut kernel, b"/var/run/a");
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[p_dir, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    )
    .1;
    assert_ok(&st, 3);
    write_attrlist(
        &mut kernel,
        alist,
        attr::ATTR_CMN_NAME | attr::ATTR_CMN_RETURNED_ATTRS,
        0,
    );
    let st = call_bsd(&mut kernel, SYS_GETATTRLISTBULK, &[3, alist, abuf, 1024, 0]).1;
    assert!(!st.carry(), "bulk failed: {st:?}");
    assert!(st.x[0] >= 2, "expected f and g entries, got {}", st.x[0]);
    let bulk = read_bytes_guest(&kernel, abuf, 512);
    assert!(bulk.windows(1).any(|w| w == b"f"));
    assert!(bulk.windows(1).any(|w| w == b"g"));
    assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);

    // Open locks and duplicate shared state on overlay files.
    let st = open_path(
        &mut kernel,
        b"/var/run/a/f",
        vabi::O_RDONLY | vabi::O_EXLOCK,
    );
    assert_ok(&st, 3);
    let st = open_path(
        &mut kernel,
        b"/var/run/a/f",
        vabi::O_RDONLY | vabi::O_EXLOCK,
    );
    assert_err(&st, EAGAIN);
    assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);
    let st = open_path(
        &mut kernel,
        b"/var/run/a/f",
        vabi::O_RDONLY | vabi::O_SHLOCK,
    );
    assert_ok(&st, 3);
    let st = open_path(
        &mut kernel,
        b"/var/run/a/f",
        vabi::O_RDONLY | vabi::O_SHLOCK,
    );
    assert_ok(&st, 4);
    assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);
    assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[4]).1, 0);

    // access/faccessat and unlink/rmdir.
    let st = call_bsd(&mut kernel, SYS_ACCESS, &[p_f, vabi::R_OK as u64]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_ACCESS, &[p_f, vabi::W_OK as u64]).1;
    assert_ok(&st, 0);
    let p_bin = put_cstr(&mut kernel, b"/bin/tool");
    let st = call_bsd(&mut kernel, SYS_ACCESS, &[p_bin, vabi::W_OK as u64]).1;
    assert_err(&st, EACCES);
    let p_f = put_cstr(&mut kernel, b"/var/run/a/f");
    let st = call_bsd(&mut kernel, SYS_UNLINK, &[p_f]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_UNLINK, &[p_f]).1;
    assert_err(&st, ENOENT);
    let p_g = put_cstr(&mut kernel, b"/var/run/a/g");
    let st = call_bsd(&mut kernel, SYS_UNLINK, &[p_g]).1;
    assert_ok(&st, 0);
    let p_dir = put_cstr(&mut kernel, b"/var/run/a");
    let st = call_bsd(&mut kernel, SYS_RMDIR, &[p_dir]).1;
    assert_err(&st, ENOTEMPTY);
    let p_b = put_cstr(&mut kernel, b"/var/run/a/b");
    let st = call_bsd(&mut kernel, SYS_RMDIR, &[p_b]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_RMDIR, &[p_dir]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_RMDIR, &[p_dir]).1;
    assert_err(&st, ENOENT);
}
