//! Kernel-level tests for the filesystem gap work: full fcntl coverage,
//! statfs family, xattrs, renames, links, metadata mutation errno ordering,
//! pathconf/access/setattrlist, copyfile/clonefile, and large-directory
//! enumeration.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi as vabi;
use macsandbox_vfs::statfs::Statfs64;
use macsandbox_vfs::{ROOT_DEV, Vfs};

use crate::abi::*;
use crate::syscalls::attrlist as attr;
use crate::{Kernel, SyscallOutcome};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct VfsTree {
    root: PathBuf,
}

impl VfsTree {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-kernel-fsgaps-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create temp root");
        Self { root }
    }

    fn write(&self, rel: &str, data: &[u8]) {
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(p, data).expect("write temp file");
    }

    fn mkdir(&self, rel: &str) {
        std::fs::create_dir_all(self.root.join(rel)).expect("create temp dir");
    }

    fn kernel(&self) -> Kernel {
        Kernel::with_vfs(Vfs::new(self.root.clone()))
    }
}

impl Drop for VfsTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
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
        "expected carry set for errno {expected_errno}"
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

fn read_u64_guest(kernel: &Kernel, addr: u64) -> u64 {
    kernel.memory.read_u64(addr).expect("mapped u64")
}

fn read_i32_guest(kernel: &Kernel, addr: u64) -> i32 {
    kernel.memory.read_u32(addr).expect("mapped u32") as i32
}

fn put_cstr(kernel: &mut Kernel, bytes: &[u8]) -> u64 {
    let addr = map_scratch(kernel, 0x4000);
    let mut data = bytes.to_vec();
    data.push(0);
    write_guest(kernel, addr, &data);
    addr
}

fn write_flock(
    kernel: &mut Kernel,
    addr: u64,
    l_type: i16,
    l_whence: i16,
    l_start: i64,
    l_len: i64,
    l_pid: i32,
) {
    let mut b = [0u8; 24];
    b[0..8].copy_from_slice(&l_start.to_le_bytes());
    b[8..16].copy_from_slice(&l_len.to_le_bytes());
    b[16..20].copy_from_slice(&l_pid.to_le_bytes());
    b[20..22].copy_from_slice(&l_type.to_le_bytes());
    b[22..24].copy_from_slice(&l_whence.to_le_bytes());
    write_guest(kernel, addr, &b);
}

fn read_flock(kernel: &Kernel, addr: u64) -> (i64, i64, i32, i16, i16) {
    let b = read_bytes_guest(kernel, addr, 24);
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[0..8]);
    let l_start = i64::from_le_bytes(x);
    x.copy_from_slice(&b[8..16]);
    let l_len = i64::from_le_bytes(x);
    let l_pid = i32::from_le_bytes([b[16], b[17], b[18], b[19]]);
    let l_type = i16::from_le_bytes([b[20], b[21]]);
    let l_whence = i16::from_le_bytes([b[22], b[23]]);
    (l_start, l_len, l_pid, l_type, l_whence)
}

fn write_attrlist(
    kernel: &mut Kernel,
    addr: u64,
    common: u32,
    vol: u32,
    dir: u32,
    file: u32,
    fork: u32,
) {
    let mut bytes = [0u8; 24];
    bytes[0..2].copy_from_slice(&5u16.to_le_bytes());
    bytes[4..8].copy_from_slice(&common.to_le_bytes());
    bytes[8..12].copy_from_slice(&vol.to_le_bytes());
    bytes[12..16].copy_from_slice(&dir.to_le_bytes());
    bytes[16..20].copy_from_slice(&file.to_le_bytes());
    bytes[20..24].copy_from_slice(&fork.to_le_bytes());
    write_guest(kernel, addr, &bytes);
}

fn fcntl(kernel: &mut Kernel, fd: i32, cmd: i32, arg: u64) -> GuestState {
    call_bsd(kernel, SYS_FCNTL, &[fd as u64, cmd as u64, arg]).1
}

#[test]
fn pipe2_syscall_returns_pair_and_applies_fd_flags() {
    let tree = VfsTree::new();
    let mut kernel = tree.kernel();
    let fds_ptr = map_scratch(&mut kernel, 0x100);
    let flags = (vabi::O_CLOEXEC | vabi::O_NONBLOCK) as u64;
    let st = call_bsd(&mut kernel, SYS_PIPE2, &[fds_ptr, flags]).1;
    assert!(!st.carry(), "pipe2 failed with errno {}", st.x[0]);
    let rfd = st.x[0] as i32;
    let wfd = st.x[1] as i32;
    assert!(rfd >= 3 && wfd >= 3 && rfd != wfd);
    let vfs = kernel.vfs.as_ref().expect("vfs");
    for fd in [rfd, wfd] {
        assert_ne!(vfs.fd_flags(fd).unwrap() & vabi::FD_CLOEXEC, 0);
        assert_ne!(vfs.fd_status_flags(fd).unwrap() & vabi::O_NONBLOCK, 0);
    }
    // Unsupported flag bits are rejected before allocating descriptors.
    let st = call_bsd(&mut kernel, SYS_PIPE2, &[fds_ptr, 0x100]).1;
    assert_err(&st, EINVAL);
}

#[test]
fn fcntl_full_command_matrix() {
    let tree = VfsTree::new();
    tree.write("file.txt", b"hello vfs!");
    tree.mkdir("dir");
    let mut kernel = tree.kernel();
    let statbuf = map_scratch(&mut kernel, 0x4000);
    let fbuf = map_scratch(&mut kernel, 0x4000);
    let outbuf = map_scratch(&mut kernel, 0x4000);

    // Open regular file fd 3 and a writable device fd 4.
    let path = put_cstr(&mut kernel, b"/file.txt");
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[path, (vabi::O_RDONLY | vabi::O_CLOEXEC) as u64, 0],
    )
    .1;
    assert_ok(&st, 3);
    let dev = put_cstr(&mut kernel, b"/dev/null");
    let st = call_bsd(&mut kernel, SYS_OPEN, &[dev, vabi::O_WRONLY as u64, 0]).1;
    assert_ok(&st, 4);

    // Descriptor flags.
    let st = fcntl(&mut kernel, 3, vabi::F_GETFD, 0);
    assert_ok(&st, vabi::FD_CLOEXEC as u64);
    let st = fcntl(&mut kernel, 3, vabi::F_SETFD, 0);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_GETFD, 0);
    assert_ok(&st, 0);

    // Status flags: F_SETFL only changes the settable bits.
    let st = fcntl(&mut kernel, 3, vabi::F_GETFL, 0);
    assert_ok(&st, vabi::O_RDONLY as u64);
    let set = vabi::O_APPEND | vabi::O_NONBLOCK | vabi::O_ASYNC | vabi::O_SYNC | vabi::O_DSYNC;
    let st = fcntl(&mut kernel, 3, vabi::F_SETFL, set as u64);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_GETFL, 0);
    assert_ok(&st, set as u64);
    let st = fcntl(&mut kernel, 3, vabi::F_SETFL, 0);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_GETFL, 0);
    assert_ok(&st, 0);

    // F_DUPFD / F_DUPFD_CLOEXEC.
    let st = fcntl(&mut kernel, 3, vabi::F_DUPFD, 10);
    assert_ok(&st, 10);
    let st = fcntl(&mut kernel, 10, vabi::F_GETFD, 0);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_DUPFD_CLOEXEC, 11);
    assert_ok(&st, 11);
    let st = fcntl(&mut kernel, 11, vabi::F_GETFD, 0);
    assert_ok(&st, vabi::FD_CLOEXEC as u64);
    let st = fcntl(&mut kernel, 3, vabi::F_DUPFD, (-1i64) as u64);
    assert_err(&st, EINVAL);

    // NOSIGPIPE lives on the shared open file description.
    let st = fcntl(&mut kernel, 10, vabi::F_SETNOSIGPIPE, 1);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_GETNOSIGPIPE, 0);
    assert_ok(&st, 1);
    let st = fcntl(&mut kernel, 3, vabi::F_SETNOSIGPIPE, 0);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 11, vabi::F_GETNOSIGPIPE, 0);
    assert_ok(&st, 0);

    // Owner state.
    let st = fcntl(&mut kernel, 3, vabi::F_GETOWN, 0);
    assert_ok(&st, 0);
    let pid = kernel.pid as u64;
    let st = fcntl(&mut kernel, 3, vabi::F_SETOWN, pid);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_GETOWN, 0);
    assert_ok(&st, pid);
    let st = fcntl(&mut kernel, 3, vabi::F_SETOWN, (-123i64) as u64);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_GETOWN, 0);
    assert_ok(&st, (-123i64) as u64);
    let st = fcntl(&mut kernel, 3, vabi::F_SETOWN, 999_999);
    assert_err(&st, ESRCH);

    // Path retrieval variants.
    for cmd in [
        vabi::F_GETPATH,
        vabi::F_GETPATH_NOFIRMLINK,
        vabi::F_GETPATH_MTMINFO,
    ] {
        write_guest(&mut kernel, outbuf, &[0xAAu8; 32]);
        let st = fcntl(&mut kernel, 3, cmd, outbuf);
        assert_ok(&st, 0);
        assert_eq!(&read_bytes_guest(&kernel, outbuf, 10), b"/file.txt\0");
        let st = fcntl(&mut kernel, 3, cmd, 0x10);
        assert_err(&st, EFAULT);
    }
    let devpath_buf = outbuf;
    let st = fcntl(&mut kernel, 4, vabi::F_GETPATH, devpath_buf);
    assert_ok(&st, 0);
    assert_eq!(&read_bytes_guest(&kernel, devpath_buf, 10), b"/dev/null\0");

    // Hints / sync commands succeed after validation.
    for cmd in [
        vabi::F_FULLFSYNC,
        vabi::F_BARRIERFSYNC,
        vabi::F_FLUSH_DATA,
        vabi::F_CHKCLEAN,
        vabi::F_NOCACHE,
        vabi::F_RDAHEAD,
        vabi::F_NODIRECT,
        vabi::F_SINGLE_WRITER,
    ] {
        let st = fcntl(&mut kernel, 3, cmd, 1);
        assert_ok(&st, 0);
    }
    let st = fcntl(&mut kernel, 3, vabi::F_GLOBAL_NOCACHE, 1);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_GLOBAL_NOCACHE, 1);
    assert_ok(&st, 1);
    let st = fcntl(&mut kernel, 3, vabi::F_GLOBAL_NOCACHE, 0);
    assert_ok(&st, 1);
    let st = fcntl(&mut kernel, 3, vabi::F_GLOBAL_NOCACHE, 0);
    assert_ok(&st, 0);

    // Protection / code-signing commands.
    let st = fcntl(&mut kernel, 3, vabi::F_GETPROTECTIONCLASS, 0);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_GETPROTECTIONLEVEL, 0);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_GETDEFAULTPROTLEVEL, 0);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_SETPROTECTIONCLASS, 1);
    assert_err(&st, EBADF);
    let st = fcntl(&mut kernel, 4, vabi::F_SETPROTECTIONCLASS, 1);
    assert_err(&st, EROFS);
    let st = fcntl(&mut kernel, 3, vabi::F_TRANSCODEKEY, outbuf);
    assert_err(&st, ENOTSUP);
    let st = fcntl(&mut kernel, 3, vabi::F_GETCODEDIR, outbuf);
    assert_err(&st, ENOTSUP);
    let st = fcntl(&mut kernel, 3, vabi::F_FINDSIGS, outbuf);
    assert_err(&st, ENOTSUP);
    let st = fcntl(&mut kernel, 3, vabi::F_SETBACKINGSTORE, 1);
    assert_err(&st, EINVAL);

    // F_CHECK_LV: fchecklv_t is 24 bytes (start, size, pointer).
    let mut lv = [0u8; 24];
    lv[0..8].copy_from_slice(&0i64.to_le_bytes());
    write_guest(&mut kernel, fbuf, &lv);
    let st = fcntl(&mut kernel, 3, vabi::F_CHECK_LV, fbuf);
    assert_ok(&st, 0);
    lv[0..8].copy_from_slice(&(-1i64).to_le_bytes());
    write_guest(&mut kernel, fbuf, &lv);
    let st = fcntl(&mut kernel, 3, vabi::F_CHECK_LV, fbuf);
    assert_err(&st, EINVAL);
    let st = fcntl(&mut kernel, 3, vabi::F_CHECK_LV, 0x10);
    assert_err(&st, EFAULT);

    // F_ADDSIGS / F_ADDFILESIGS* / F_ADDFILESUPPL / F_GETSIGSINFO.
    let mut sig = [0u8; 56];
    sig[8..16].copy_from_slice(&outbuf.to_le_bytes()); // fs_blob_start (mapped)
    sig[16..24].copy_from_slice(&4u64.to_le_bytes()); // fs_blob_size
    write_guest(&mut kernel, fbuf, &sig);
    let st = fcntl(&mut kernel, 3, vabi::F_ADDSIGS, fbuf);
    assert_ok(&st, 0);
    sig[16..24].copy_from_slice(&(40u64 * 1024 * 1024 + 1).to_le_bytes());
    write_guest(&mut kernel, fbuf, &sig);
    let st = fcntl(&mut kernel, 3, vabi::F_ADDSIGS, fbuf);
    assert_err(&st, E2BIG);
    sig[16..24].copy_from_slice(&4u64.to_le_bytes());
    sig[8..16].copy_from_slice(&0x10u64.to_le_bytes());
    write_guest(&mut kernel, fbuf, &sig);
    let st = fcntl(&mut kernel, 3, vabi::F_ADDSIGS, fbuf);
    assert_err(&st, EFAULT);
    let st = fcntl(&mut kernel, 3, vabi::F_ADDSIGS, 0x10);
    assert_err(&st, EFAULT);

    // F_ADDFILESIGS_RETURN / INFO copy out the blob end offset.
    let mut sig = [0u8; 56];
    sig[8..16].copy_from_slice(&100u64.to_le_bytes());
    sig[16..24].copy_from_slice(&20u64.to_le_bytes());
    sig[24..32].copy_from_slice(&56u64.to_le_bytes());
    write_guest(&mut kernel, fbuf, &sig);
    let st = fcntl(&mut kernel, 3, vabi::F_ADDFILESIGS, fbuf);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_ADDFILESIGS_RETURN, fbuf);
    assert_ok(&st, 0);
    assert_eq!(read_u64_guest(&kernel, fbuf), 120);
    write_guest(&mut kernel, fbuf, &sig);
    let st = fcntl(&mut kernel, 3, vabi::F_ADDFILESIGS_FOR_DYLD_SIM, fbuf);
    assert_ok(&st, 0);
    assert_eq!(read_u64_guest(&kernel, fbuf), 120);
    write_guest(&mut kernel, fbuf, &sig);
    let st = fcntl(&mut kernel, 3, vabi::F_ADDFILESIGS_INFO, fbuf);
    assert_ok(&st, 0);
    assert_eq!(read_u64_guest(&kernel, fbuf), 120);
    assert!(
        read_bytes_guest(&kernel, fbuf + 32, 20)
            .iter()
            .all(|&b| b == 0)
    );
    assert_eq!(read_i32_guest(&kernel, fbuf + 52), 0);

    let mut suppl = [0u8; 32];
    suppl[16..24].copy_from_slice(&8u64.to_le_bytes());
    suppl[24..28].copy_from_slice(&3i32.to_le_bytes());
    write_guest(&mut kernel, fbuf, &suppl);
    let st = fcntl(&mut kernel, 3, vabi::F_ADDFILESUPPL, fbuf);
    assert_ok(&st, 0);
    suppl[24..28].copy_from_slice(&99i32.to_le_bytes());
    write_guest(&mut kernel, fbuf, &suppl);
    let st = fcntl(&mut kernel, 3, vabi::F_ADDFILESUPPL, fbuf);
    assert_err(&st, EBADF);
    suppl[16..24].copy_from_slice(&(40u64 * 1024 * 1024 + 1).to_le_bytes());
    write_guest(&mut kernel, fbuf, &suppl);
    let st = fcntl(&mut kernel, 3, vabi::F_ADDFILESUPPL, fbuf);
    assert_err(&st, E2BIG);

    let mut sigsinfo = [0u8; 16];
    sigsinfo[8..12].copy_from_slice(&1i32.to_le_bytes());
    write_guest(&mut kernel, fbuf, &sigsinfo);
    let st = fcntl(&mut kernel, 3, vabi::F_GETSIGSINFO, fbuf);
    assert_err(&st, ENOENT);
    sigsinfo[8..12].copy_from_slice(&2i32.to_le_bytes());
    write_guest(&mut kernel, fbuf, &sigsinfo);
    let st = fcntl(&mut kernel, 3, vabi::F_GETSIGSINFO, fbuf);
    assert_err(&st, ENOENT);
    sigsinfo[0..8].copy_from_slice(&(-2i64).to_le_bytes());
    write_guest(&mut kernel, fbuf, &sigsinfo);
    let st = fcntl(&mut kernel, 3, vabi::F_GETSIGSINFO, fbuf);
    assert_err(&st, ENOENT);

    // F_ATTRIBUTION_TAG (272 bytes).
    let mut tag = [0u8; 272];
    write_guest(&mut kernel, fbuf, &tag);
    let st = fcntl(&mut kernel, 3, vabi::F_ATTRIBUTION_TAG, fbuf);
    assert_err(&st, EINVAL);
    tag[0..4].copy_from_slice(&vabi::F_QUERY_TAG.to_le_bytes());
    write_guest(&mut kernel, fbuf, &tag);
    let st = fcntl(&mut kernel, 3, vabi::F_ATTRIBUTION_TAG, fbuf);
    assert_err(&st, ENOATTR);
    tag[0..4].copy_from_slice(&vabi::F_CREATE_TAG.to_le_bytes());
    write_guest(&mut kernel, fbuf, &tag);
    let st = fcntl(&mut kernel, 3, vabi::F_ATTRIBUTION_TAG, fbuf);
    assert_err(&st, EROFS);
    tag[0..4].copy_from_slice(&8u32.to_le_bytes());
    write_guest(&mut kernel, fbuf, &tag);
    let st = fcntl(&mut kernel, 3, vabi::F_ATTRIBUTION_TAG, fbuf);
    assert_err(&st, EINVAL);

    // F_SPECULATIVE_READ.
    let mut sr = [0u8; 24];
    sr[8..16].copy_from_slice(&100i64.to_le_bytes());
    sr[16..24].copy_from_slice(&10i64.to_le_bytes());
    write_guest(&mut kernel, fbuf, &sr);
    let st = fcntl(&mut kernel, 3, vabi::F_SPECULATIVE_READ, fbuf);
    assert_ok(&st, 0);
    sr[8..16].copy_from_slice(&(-1i64).to_le_bytes());
    write_guest(&mut kernel, fbuf, &sr);
    let st = fcntl(&mut kernel, 3, vabi::F_SPECULATIVE_READ, fbuf);
    assert_err(&st, EINVAL);
    sr[8..16].copy_from_slice(&i64::MAX.to_le_bytes());
    sr[16..24].copy_from_slice(&i64::MAX.to_le_bytes());
    write_guest(&mut kernel, fbuf, &sr);
    let st = fcntl(&mut kernel, 3, vabi::F_SPECULATIVE_READ, fbuf);
    assert_err(&st, EOVERFLOW);

    // F_RDADVISE (12 bytes: off_t offset, int count).
    let mut adv = [0u8; 12];
    adv[8..12].copy_from_slice(&4i32.to_le_bytes());
    write_guest(&mut kernel, fbuf, &adv);
    let st = fcntl(&mut kernel, 3, vabi::F_RDADVISE, fbuf);
    assert_ok(&st, 0);
    adv[0..8].copy_from_slice(&(-1i64).to_le_bytes());
    write_guest(&mut kernel, fbuf, &adv);
    let st = fcntl(&mut kernel, 3, vabi::F_RDADVISE, fbuf);
    assert_err(&st, EINVAL);
    adv[0..8].copy_from_slice(&0i64.to_le_bytes());
    adv[8..12].copy_from_slice(&(-1i32).to_le_bytes());
    write_guest(&mut kernel, fbuf, &adv);
    let st = fcntl(&mut kernel, 3, vabi::F_RDADVISE, fbuf);
    assert_err(&st, EINVAL);

    // F_PREALLOCATE / F_SETSIZE / F_PUNCHHOLE / F_TRIM_ACTIVE_FILE.
    let st = fcntl(&mut kernel, 3, vabi::F_PREALLOCATE, 0x10);
    assert_err(&st, EBADF); // O_RDONLY before dereferencing the struct
    let mut fstore = [0u8; 32];
    fstore[4..8].copy_from_slice(&vabi::F_PEOFPOSMODE.to_le_bytes());
    fstore[16..24].copy_from_slice(&4096i64.to_le_bytes());
    write_guest(&mut kernel, fbuf, &fstore);
    let st = fcntl(&mut kernel, 4, vabi::F_PREALLOCATE, fbuf);
    assert_err(&st, ENOTSUP);
    fstore[4..8].copy_from_slice(&9i32.to_le_bytes());
    write_guest(&mut kernel, fbuf, &fstore);
    let st = fcntl(&mut kernel, 4, vabi::F_PREALLOCATE, fbuf);
    assert_err(&st, EINVAL);
    fstore[4..8].copy_from_slice(&vabi::F_PEOFPOSMODE.to_le_bytes());
    fstore[8..16].copy_from_slice(&1i64.to_le_bytes());
    write_guest(&mut kernel, fbuf, &fstore);
    let st = fcntl(&mut kernel, 4, vabi::F_PREALLOCATE, fbuf);
    assert_err(&st, EINVAL);
    let st = fcntl(&mut kernel, 4, vabi::F_PREALLOCATE, 0x10);
    assert_err(&st, EFAULT);

    let st = fcntl(&mut kernel, 3, vabi::F_SETSIZE, fbuf);
    assert_err(&st, EBADF);
    write_guest(&mut kernel, fbuf, &0i64.to_le_bytes());
    let st = fcntl(&mut kernel, 4, vabi::F_SETSIZE, fbuf);
    assert_err(&st, EROFS);
    write_guest(&mut kernel, fbuf, &(-1i64).to_le_bytes());
    let st = fcntl(&mut kernel, 4, vabi::F_SETSIZE, fbuf);
    assert_err(&st, EINVAL);
    let st = fcntl(&mut kernel, 4, vabi::F_SETSIZE, 0x10);
    assert_err(&st, EFAULT);

    let mut ph = [0u8; 24];
    ph[8..16].copy_from_slice(&0i64.to_le_bytes());
    ph[16..24].copy_from_slice(&10i64.to_le_bytes());
    write_guest(&mut kernel, fbuf, &ph);
    let st = fcntl(&mut kernel, 3, vabi::F_PUNCHHOLE, fbuf);
    assert_err(&st, EPERM);
    let st = fcntl(&mut kernel, 4, vabi::F_PUNCHHOLE, fbuf);
    assert_err(&st, EROFS);
    ph[0..4].copy_from_slice(&1u32.to_le_bytes());
    write_guest(&mut kernel, fbuf, &ph);
    let st = fcntl(&mut kernel, 4, vabi::F_PUNCHHOLE, fbuf);
    assert_err(&st, EINVAL);
    let st = fcntl(&mut kernel, 4, vabi::F_PUNCHHOLE, 0x10);
    assert_err(&st, EFAULT);

    let st = fcntl(&mut kernel, 3, vabi::F_TRIM_ACTIVE_FILE, fbuf);
    assert_err(&st, EACCES);
    kernel.uid = 0;
    kernel.euid = 0;
    let st = fcntl(&mut kernel, 3, vabi::F_TRIM_ACTIVE_FILE, fbuf);
    assert_err(&st, EPERM);
    let mut trim = [0u8; 16];
    trim[0..8].copy_from_slice(&0i64.to_le_bytes());
    trim[8..16].copy_from_slice(&4i64.to_le_bytes());
    write_guest(&mut kernel, fbuf, &trim);
    let st = fcntl(&mut kernel, 4, vabi::F_TRIM_ACTIVE_FILE, fbuf);
    assert_err(&st, EROFS);
    let st = fcntl(&mut kernel, 4, vabi::F_TRIM_ACTIVE_FILE, 0x10);
    assert_err(&st, EFAULT);
    kernel.uid = 501;
    kernel.euid = 501;

    // F_LOG2PHYS / F_LOG2PHYS_EXT (packed 20-byte struct).
    let st = call_bsd(&mut kernel, SYS_LSEEK, &[3, 5, vabi::SEEK_SET as u64]).1;
    assert_ok(&st, 5);
    let st = fcntl(&mut kernel, 3, vabi::F_LOG2PHYS, fbuf);
    assert_ok(&st, 0);
    let out = read_bytes_guest(&kernel, fbuf, 20);
    assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), 0);
    assert_eq!(i64::from_le_bytes(out[12..20].try_into().unwrap()), 5);
    let mut l2p = [0u8; 20];
    l2p[4..12].copy_from_slice(&100i64.to_le_bytes());
    l2p[12..20].copy_from_slice(&2i64.to_le_bytes());
    write_guest(&mut kernel, fbuf, &l2p);
    let st = fcntl(&mut kernel, 3, vabi::F_LOG2PHYS_EXT, fbuf);
    assert_ok(&st, 0);
    let out = read_bytes_guest(&kernel, fbuf, 20);
    assert_eq!(i64::from_le_bytes(out[4..12].try_into().unwrap()), 8);
    assert_eq!(i64::from_le_bytes(out[12..20].try_into().unwrap()), 2);
    l2p[4..12].copy_from_slice(&(-1i64).to_le_bytes());
    write_guest(&mut kernel, fbuf, &l2p);
    let st = fcntl(&mut kernel, 3, vabi::F_LOG2PHYS_EXT, fbuf);
    assert_err(&st, EINVAL);
    let st = fcntl(&mut kernel, 3, vabi::F_LOG2PHYS, 0x10);
    assert_err(&st, EFAULT);

    // Record locking through the syscall layer.
    write_flock(
        &mut kernel,
        fbuf,
        vabi::F_RDLCK,
        vabi::SEEK_SET as i16,
        0,
        0,
        0,
    );
    let st = fcntl(&mut kernel, 3, vabi::F_SETLK, fbuf);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_SETLKW, fbuf);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_OFD_SETLK, fbuf);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_OFD_SETLKW, fbuf);
    assert_ok(&st, 0);
    write_flock(
        &mut kernel,
        fbuf,
        vabi::F_RDLCK,
        vabi::SEEK_SET as i16,
        0,
        0,
        0,
    );
    let st = fcntl(&mut kernel, 3, vabi::F_GETLK, fbuf);
    assert_ok(&st, 0);
    assert_eq!(read_flock(&kernel, fbuf).3, vabi::F_UNLCK);
    write_flock(
        &mut kernel,
        fbuf,
        vabi::F_RDLCK,
        vabi::SEEK_SET as i16,
        0,
        0,
        0,
    );
    let st = fcntl(&mut kernel, 3, vabi::F_GETLKPID, fbuf);
    assert_ok(&st, 0);
    assert_eq!(read_flock(&kernel, fbuf).3, vabi::F_UNLCK);
    write_flock(
        &mut kernel,
        fbuf,
        vabi::F_WRLCK,
        vabi::SEEK_SET as i16,
        0,
        0,
        0,
    );
    let st = fcntl(&mut kernel, 3, vabi::F_GETLK, fbuf);
    assert_ok(&st, 0);
    // F_GETLK (POSIX) sees the OFD lock taken above; OFD locks report l_pid=-1.
    let lock = read_flock(&kernel, fbuf);
    assert_eq!(lock.3, vabi::F_RDLCK);
    assert_eq!(lock.2, -1);
    write_flock(
        &mut kernel,
        fbuf,
        vabi::F_WRLCK,
        vabi::SEEK_SET as i16,
        0,
        0,
        0,
    );
    let st = fcntl(&mut kernel, 3, vabi::F_SETLK, fbuf);
    assert_err(&st, EBADF); // F_WRLCK on O_RDONLY
    write_flock(
        &mut kernel,
        fbuf,
        vabi::F_WRLCK,
        vabi::SEEK_SET as i16,
        0,
        0,
        0,
    );
    let st = fcntl(&mut kernel, 3, vabi::F_OFD_SETLK, fbuf);
    assert_err(&st, EBADF);
    write_flock(&mut kernel, fbuf, 9, vabi::SEEK_SET as i16, 0, 0, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_SETLK, fbuf);
    assert_err(&st, EINVAL);
    write_flock(&mut kernel, fbuf, vabi::F_RDLCK, 9, 0, 0, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_SETLK, fbuf);
    assert_err(&st, EINVAL);
    write_flock(&mut kernel, fbuf, vabi::F_RDLCK, 0, -1, 0, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_SETLK, fbuf);
    assert_err(&st, EINVAL);
    let st = fcntl(&mut kernel, 3, vabi::F_GETLK, 0x10);
    assert_err(&st, EFAULT);

    // flocktimeout variants (flock + timespec = 40 bytes).
    let mut flto = [0u8; 40];
    flto[20..22].copy_from_slice(&vabi::F_RDLCK.to_le_bytes());
    flto[24..32].copy_from_slice(&1i64.to_le_bytes());
    write_guest(&mut kernel, fbuf, &flto);
    let st = fcntl(&mut kernel, 3, vabi::F_SETLKWTIMEOUT, fbuf);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 3, vabi::F_OFD_SETLKWTIMEOUT, fbuf);
    assert_ok(&st, 0);
    flto[32..40].copy_from_slice(&1_000_000_000i64.to_le_bytes());
    write_guest(&mut kernel, fbuf, &flto);
    let st = fcntl(&mut kernel, 3, vabi::F_SETLKWTIMEOUT, fbuf);
    assert_err(&st, EINVAL);
    flto[32..40].copy_from_slice(&0i64.to_le_bytes());
    flto[24..32].copy_from_slice(&(-1i64).to_le_bytes());
    write_guest(&mut kernel, fbuf, &flto);
    let st = fcntl(&mut kernel, 3, vabi::F_OFD_SETLKWTIMEOUT, fbuf);
    assert_err(&st, EINVAL);

    // F_TRANSFEREXTENTS / leases.
    let st = fcntl(&mut kernel, 3, vabi::F_TRANSFEREXTENTS, (-1i64) as u64);
    assert_err(&st, EINVAL);
    let st = fcntl(&mut kernel, 3, vabi::F_TRANSFEREXTENTS, 10);
    assert_err(&st, EROFS);
    let st = fcntl(&mut kernel, 3, vabi::F_TRANSFEREXTENTS, 99);
    assert_err(&st, EBADF);
    let st = fcntl(&mut kernel, 3, vabi::F_SETLEASE, vabi::F_RDLCK as u64);
    assert_err(&st, EROFS);
    let st = fcntl(&mut kernel, 3, vabi::F_SETLEASE, 0);
    assert_err(&st, EINVAL);
    let st = fcntl(&mut kernel, 3, vabi::F_GETLEASE, 0);
    assert_ok(&st, 0);

    // Pipe descriptors: vnode-only commands report EBADF, per-OFD state works.
    let _pfds = map_scratch(&mut kernel, 0x4000);
    let st = call_bsd(&mut kernel, SYS_PIPE, &[]).1;
    assert!(!st.carry());
    let pread_fd = st.x[0] as i32;
    let pwrite_fd = st.x[1] as i32;
    for cmd in [
        vabi::F_GETPATH,
        vabi::F_GETPATH_NOFIRMLINK,
        vabi::F_GETLK,
        vabi::F_SETLK,
        vabi::F_OFD_GETLK,
        vabi::F_OFD_SETLK,
        vabi::F_NOCACHE,
        vabi::F_RDAHEAD,
        vabi::F_FULLFSYNC,
        vabi::F_BARRIERFSYNC,
        vabi::F_GETPROTECTIONCLASS,
        vabi::F_PREALLOCATE,
        vabi::F_SETSIZE,
        vabi::F_RDADVISE,
        vabi::F_LOG2PHYS,
        vabi::F_LOG2PHYS_EXT,
    ] {
        let st = fcntl(&mut kernel, pread_fd, cmd, fbuf);
        assert_err(&st, EBADF);
    }
    let st = fcntl(&mut kernel, pread_fd, vabi::F_GETNOSIGPIPE, 0);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, pread_fd, vabi::F_SETNOSIGPIPE, 1);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, pread_fd, vabi::F_GETNOSIGPIPE, 0);
    assert_ok(&st, 1);
    let st = fcntl(
        &mut kernel,
        pread_fd,
        vabi::F_SETFL,
        vabi::O_NONBLOCK as u64,
    );
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, pread_fd, vabi::F_GETFL, 0);
    assert_ok(&st, (vabi::O_RDONLY | vabi::O_NONBLOCK) as u64);
    let st = fcntl(&mut kernel, pread_fd, vabi::F_GETOWN, 0);
    assert_ok(&st, 0);

    // Console descriptors.
    let cbuf = map_scratch(&mut kernel, 0x4000);
    let st = fcntl(&mut kernel, 0, vabi::F_GETFD, 0);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 1, vabi::F_GETFL, 0);
    assert_ok(&st, vabi::O_WRONLY as u64);
    let st = fcntl(&mut kernel, 0, vabi::F_GETPATH, cbuf);
    assert_ok(&st, 0);
    assert_eq!(&read_bytes_guest(&kernel, cbuf, 13), b"/dev/console\0");
    let st = fcntl(&mut kernel, 0, vabi::F_GETNOSIGPIPE, 0);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 1, vabi::F_FULLFSYNC, 0);
    assert_ok(&st, 0);
    let st = fcntl(&mut kernel, 0, vabi::F_GETLK, fbuf);
    assert_ok(&st, 0);
    assert_eq!(read_flock(&kernel, fbuf).3, vabi::F_UNLCK);
    let st = fcntl(&mut kernel, 0, 9999, 0);
    assert_err(&st, EBADF);

    // Invalid fd / unknown command.
    let st = fcntl(&mut kernel, 99, vabi::F_GETFD, 0);
    assert_err(&st, EBADF);
    let st = fcntl(&mut kernel, 3, 9999, 0);
    assert_err(&st, EINVAL);
    let _ = (pwrite_fd, statbuf);
}

#[test]
fn flock_and_lock_lifetime_semantics() {
    let tree = VfsTree::new();
    tree.write("a.txt", b"data");
    let mut kernel = tree.kernel();

    // flock(131) conflict, dup/last-close lifetime, unlock and bad input.
    let p = put_cstr(&mut kernel, b"/a.txt");
    let st = call_bsd(&mut kernel, SYS_OPEN, &[p, vabi::O_RDONLY as u64, 0]).1;
    assert_ok(&st, 3);
    let fd_a = 3i32;
    let st = call_bsd(
        &mut kernel,
        SYS_FLOCK,
        &[fd_a as u64, (vabi::LOCK_EX | vabi::LOCK_NB) as u64],
    )
    .1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_OPEN, &[p, vabi::O_RDONLY as u64, 0]).1;
    assert_ok(&st, 4);
    let fd_b = 4i32;
    let st = call_bsd(
        &mut kernel,
        SYS_FLOCK,
        &[fd_b as u64, (vabi::LOCK_SH | vabi::LOCK_NB) as u64],
    )
    .1;
    assert_err(&st, EAGAIN);
    let st = call_bsd(
        &mut kernel,
        SYS_FLOCK,
        &[fd_b as u64, (vabi::LOCK_EX | vabi::LOCK_NB) as u64],
    )
    .1;
    assert_err(&st, EAGAIN);
    // Dup keeps the lock after closing the original descriptor.
    let st = call_bsd(&mut kernel, SYS_DUP, &[fd_a as u64]).1;
    assert_ok(&st, 5);
    let fd_dup = 5i32;
    let st = call_bsd(&mut kernel, SYS_CLOSE, &[fd_a as u64]).1;
    assert_ok(&st, 0);
    let st = call_bsd(
        &mut kernel,
        SYS_FLOCK,
        &[fd_b as u64, (vabi::LOCK_EX | vabi::LOCK_NB) as u64],
    )
    .1;
    assert_err(&st, EAGAIN);
    let st = call_bsd(&mut kernel, SYS_CLOSE, &[fd_dup as u64]).1;
    assert_ok(&st, 0);
    let st = call_bsd(
        &mut kernel,
        SYS_FLOCK,
        &[fd_b as u64, (vabi::LOCK_EX | vabi::LOCK_NB) as u64],
    )
    .1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_FLOCK, &[fd_b as u64, vabi::LOCK_UN as u64]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_FLOCK, &[fd_b as u64, 0]).1;
    assert_err(&st, EBADF);
    let st = call_bsd(&mut kernel, SYS_CLOSE, &[fd_b as u64]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_FLOCK, &[99, vabi::LOCK_EX as u64]).1;
    assert_err(&st, EBADF);
    let st = call_bsd(&mut kernel, SYS_FLOCK, &[0, vabi::LOCK_EX as u64]).1;
    assert_err(&st, ENOTSUP);

    // O_EXLOCK / O_SHLOCK open-time locks are also OFD-scoped.
    let ex = put_cstr(&mut kernel, b"/ex.txt");
    tree.write("ex.txt", b"x");
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[ex, (vabi::O_RDONLY | vabi::O_SHLOCK) as u64, 0],
    )
    .1;
    assert_ok(&st, 3);
    let sh1 = 3i32;
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[ex, (vabi::O_RDONLY | vabi::O_SHLOCK) as u64, 0],
    )
    .1;
    assert_ok(&st, 4);
    let sh2 = 4i32;
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[ex, (vabi::O_RDONLY | vabi::O_EXLOCK) as u64, 0],
    )
    .1;
    assert_err(&st, EAGAIN);
    let st = call_bsd(&mut kernel, SYS_CLOSE, &[sh1 as u64]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_CLOSE, &[sh2 as u64]).1;
    assert_ok(&st, 0);
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[ex, (vabi::O_RDONLY | vabi::O_EXLOCK) as u64, 0],
    )
    .1;
    assert_ok(&st, 3);
    let exfd = 3i32;
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[ex, (vabi::O_RDONLY | vabi::O_SHLOCK) as u64, 0],
    )
    .1;
    assert_err(&st, EAGAIN);
    let st = call_bsd(&mut kernel, SYS_CLOSE, &[exfd as u64]).1;
    assert_ok(&st, 0);

    // POSIX locks are released when *any* fd for the inode closes; OFD locks
    // are released only when the last descriptor of that OFD closes.
    let f1 = put_cstr(&mut kernel, b"/f1.txt");
    tree.write("f1.txt", b"0123456789");
    let st = call_bsd(&mut kernel, SYS_OPEN, &[f1, vabi::O_RDONLY as u64, 0]).1;
    assert_ok(&st, 3);
    let posix_fd = 3i32;
    let st = call_bsd(&mut kernel, SYS_OPEN, &[f1, vabi::O_RDONLY as u64, 0]).1;
    assert_ok(&st, 4);
    let other_fd = 4i32;
    let fbuf = map_scratch(&mut kernel, 0x4000);
    write_flock(
        &mut kernel,
        fbuf,
        vabi::F_RDLCK,
        vabi::SEEK_SET as i16,
        0,
        0,
        0,
    );
    let st = fcntl(&mut kernel, posix_fd, vabi::F_SETLK, fbuf);
    assert_ok(&st, 0);
    assert_eq!(kernel.vfs.as_ref().unwrap().byte_lock_count(), 1);
    let st = call_bsd(&mut kernel, SYS_CLOSE, &[other_fd as u64]).1;
    assert_ok(&st, 0);
    assert_eq!(kernel.vfs.as_ref().unwrap().byte_lock_count(), 0);

    write_flock(
        &mut kernel,
        fbuf,
        vabi::F_RDLCK,
        vabi::SEEK_SET as i16,
        0,
        0,
        0,
    );
    let st = fcntl(&mut kernel, posix_fd, vabi::F_OFD_SETLK, fbuf);
    assert_ok(&st, 0);
    assert_eq!(kernel.vfs.as_ref().unwrap().byte_lock_count(), 1);
    let st = call_bsd(&mut kernel, SYS_DUP, &[posix_fd as u64]).1;
    assert_ok(&st, 4);
    let ofd_dup = 4i32;
    let st = call_bsd(&mut kernel, SYS_CLOSE, &[posix_fd as u64]).1;
    assert_ok(&st, 0);
    assert_eq!(kernel.vfs.as_ref().unwrap().byte_lock_count(), 1);
    let st = call_bsd(&mut kernel, SYS_OPEN, &[f1, vabi::O_RDONLY as u64, 0]).1;
    assert_ok(&st, 3);
    let unrelated_fd = 3i32;
    let st = call_bsd(&mut kernel, SYS_CLOSE, &[unrelated_fd as u64]).1;
    assert_ok(&st, 0);
    // Closing an unrelated OFD does not release an OFD lock.
    assert_eq!(kernel.vfs.as_ref().unwrap().byte_lock_count(), 1);
    let st = call_bsd(&mut kernel, SYS_CLOSE, &[ofd_dup as u64]).1;
    assert_ok(&st, 0);
    assert_eq!(kernel.vfs.as_ref().unwrap().byte_lock_count(), 0);

    // flock on a pipe has no vnode.
    let _pfds = map_scratch(&mut kernel, 0x4000);
    let st = call_bsd(&mut kernel, SYS_PIPE, &[]).1;
    assert!(!st.carry());
    let pfd = st.x[0];
    let st = call_bsd(&mut kernel, SYS_FLOCK, &[pfd, vabi::LOCK_EX as u64]).1;
    assert_err(&st, ENOTSUP);
}

#[test]
fn statfs_family_kernel() {
    let tree = VfsTree::new();
    tree.write("a.txt", b"a");
    let mut kernel = tree.kernel();
    let buf = map_scratch(&mut kernel, 0x4000);

    // statfs64 / legacy statfs are identical on LP64.
    for number in [SYS_STATFS, SYS_STATFS64] {
        let path = put_cstr(&mut kernel, b"/");
        let st = call_bsd(&mut kernel, number, &[path, buf]).1;
        assert_ok(&st, 0);
        let s = Statfs64::decode(&read_bytes_guest(&kernel, buf, 2168)).unwrap();
        assert_eq!(s.f_bsize, 4096);
        assert_eq!(s.f_iosize, 4096);
        assert_eq!(s.f_blocks, 16_000_000);
        assert_eq!(s.f_bfree, 8_000_000);
        assert_eq!(s.f_bavail, 8_000_000);
        assert_eq!(s.f_files, 1_000_000);
        assert_eq!(s.f_ffree, 500_000);
        assert_eq!(s.f_fsid, [ROOT_DEV as u32, 0]);
        assert_eq!(s.f_flags, vabi::ROOT_MOUNT_FLAGS);
        assert!(s.f_flags & vabi::MNT_RDONLY != 0);
        assert!(s.f_flags & vabi::MNT_ROOTFS != 0);
        assert_eq!(&s.f_fstypename[..5], b"apfs\0");
        assert_eq!(&s.f_mntonname[..2], b"/\0");
        assert_eq!(&s.f_mntfromname[..15], b"/dev/disk3s1s1\0");
    }
    // Deterministic figures across calls.
    let path = put_cstr(&mut kernel, b"/");
    let st = call_bsd(&mut kernel, SYS_STATFS64, &[path, buf]).1;
    assert_ok(&st, 0);
    let first = read_bytes_guest(&kernel, buf, 2168);
    let st = call_bsd(&mut kernel, SYS_STATFS64, &[path, buf]).1;
    assert_ok(&st, 0);
    assert_eq!(first, read_bytes_guest(&kernel, buf, 2168));

    // /dev and /dev/null report devfs.
    for p in [b"/dev".as_slice(), b"/dev/null".as_slice()] {
        let path = put_cstr(&mut kernel, p);
        let st = call_bsd(&mut kernel, SYS_STATFS64, &[path, buf]).1;
        assert_ok(&st, 0);
        let s = Statfs64::decode(&read_bytes_guest(&kernel, buf, 2168)).unwrap();
        assert_eq!(&s.f_fstypename[..6], b"devfs\0");
        assert_eq!(&s.f_mntonname[..4], b"/dev");
        assert_eq!(&s.f_mntfromname[..6], b"devfs\0");
        assert_eq!(s.f_flags, vabi::DEVFS_MOUNT_FLAGS);
        assert_eq!(s.f_fsid, [ROOT_DEV as u32 + 1, 0]);
    }
    // Errors.
    let missing = put_cstr(&mut kernel, b"/missing");
    let st = call_bsd(&mut kernel, SYS_STATFS64, &[missing, buf]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_STATFS64, &[0x10, buf]).1;
    assert_err(&st, EFAULT);
    let rootp = put_cstr(&mut kernel, b"/");
    let st = call_bsd(&mut kernel, SYS_STATFS64, &[rootp, 0x10]).1;
    assert_err(&st, EFAULT);

    // fstatfs / fstatfs64.
    let file = put_cstr(&mut kernel, b"/a.txt");
    let st = call_bsd(&mut kernel, SYS_OPEN, &[file, vabi::O_RDONLY as u64, 0]).1;
    assert_ok(&st, 3);
    let dev = put_cstr(&mut kernel, b"/dev/zero");
    let st = call_bsd(&mut kernel, SYS_OPEN, &[dev, vabi::O_RDONLY as u64, 0]).1;
    assert_ok(&st, 4);
    for number in [SYS_FSTATFS, SYS_FSTATFS64] {
        let st = call_bsd(&mut kernel, number, &[3, buf]).1;
        assert_ok(&st, 0);
        let s = Statfs64::decode(&read_bytes_guest(&kernel, buf, 2168)).unwrap();
        assert_eq!(&s.f_fstypename[..5], b"apfs\0");
        let st = call_bsd(&mut kernel, number, &[4, buf]).1;
        assert_ok(&st, 0);
        let s = Statfs64::decode(&read_bytes_guest(&kernel, buf, 2168)).unwrap();
        assert_eq!(&s.f_fstypename[..6], b"devfs\0");
        let st = call_bsd(&mut kernel, number, &[0, buf]).1;
        assert_ok(&st, 0); // console vnode reports the root volume
        let st = call_bsd(&mut kernel, number, &[99, buf]).1;
        assert_err(&st, EBADF);
        let st = call_bsd(&mut kernel, number, &[3, 0x10]).1;
        assert_err(&st, EFAULT);
    }
    let _pfds = map_scratch(&mut kernel, 0x4000);
    let st = call_bsd(&mut kernel, SYS_PIPE, &[]).1;
    assert!(!st.carry());
    let pfd = st.x[0];
    let st = call_bsd(&mut kernel, SYS_FSTATFS64, &[pfd, buf]).1;
    assert_err(&st, EINVAL);

    // getfsstat(64): count semantics and buffer truncation.
    for number in [SYS_GETFSSTAT, SYS_GETFSSTAT64] {
        let st = call_bsd(&mut kernel, number, &[0, 0, 2u64]).1;
        assert_ok(&st, 3);
        let st = call_bsd(&mut kernel, number, &[buf, 0, 0]).1;
        assert_ok(&st, 0);
        let st = call_bsd(&mut kernel, number, &[buf, 2168, 0]).1;
        assert_ok(&st, 1);
        let s = Statfs64::decode(&read_bytes_guest(&kernel, buf, 2168)).unwrap();
        assert_eq!(&s.f_fstypename[..5], b"apfs\0");
        let st = call_bsd(&mut kernel, number, &[buf, (2168 * 2) as u64, 0]).1;
        assert_ok(&st, 2);
        let root = Statfs64::decode(&read_bytes_guest(&kernel, buf, 2168)).unwrap();
        let data = Statfs64::decode(&read_bytes_guest(&kernel, buf + 2168, 2168)).unwrap();
        assert_eq!(&root.f_fstypename[..5], b"apfs\0");
        assert_eq!(&root.f_mntfromname[..15], b"/dev/disk3s1s1\0");
        assert_eq!(&data.f_mntfromname[..13], b"/dev/disk3s5\0");
        let st = call_bsd(&mut kernel, number, &[buf, (2168 * 3) as u64, 0]).1;
        assert_ok(&st, 3);
        let devm = Statfs64::decode(&read_bytes_guest(&kernel, buf + 2168 * 2, 2168)).unwrap();
        assert_eq!(&devm.f_fstypename[..6], b"devfs\0");
        let st = call_bsd(&mut kernel, number, &[buf, (2168 * 4) as u64, 0]).1;
        assert_ok(&st, 3);
        let st = call_bsd(&mut kernel, number, &[buf, (-1i64) as u64, 0]).1;
        assert_err(&st, EINVAL);
        let st = call_bsd(&mut kernel, number, &[0x10, 2168, 0]).1;
        assert_err(&st, EFAULT);
    }
}

// ---------------------------------------------------------------------------
// xattrs
// ---------------------------------------------------------------------------

#[test]
fn xattr_syscall_semantics() {
    let tree = VfsTree::new();
    tree.write("a.txt", b"abc");
    tree.mkdir("dir");
    let mut kernel = tree.kernel();
    let file = put_cstr(&mut kernel, b"/a.txt");
    let missing = put_cstr(&mut kernel, b"/missing");
    let dirp = put_cstr(&mut kernel, b"/dir");
    let name = put_cstr(&mut kernel, b"com.apple.test");
    let empty_name = put_cstr(&mut kernel, b"");
    let long_name = put_cstr(&mut kernel, &[b'a'; 128]);
    let invalid_utf8 = put_cstr(&mut kernel, &[0xFF, 0xFE]);
    let protected_name = put_cstr(&mut kernel, b"com.apple.system.foo");
    let resfork = put_cstr(&mut kernel, b"com.apple.ResourceFork");
    let value = map_scratch(&mut kernel, 0x4000);
    let buf = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, value, b"value");

    // listxattr: empty list, flags validation, path errors.
    for opts in [0, vabi::XATTR_NOFOLLOW, vabi::XATTR_SHOWCOMPRESSION] {
        let st = call_bsd(&mut kernel, SYS_LISTXATTR, &[file, 0, 0, opts as u64]).1;
        assert_ok(&st, 0);
        let st = call_bsd(&mut kernel, SYS_LISTXATTR, &[file, buf, 64, opts as u64]).1;
        assert_ok(&st, 0);
    }
    let st = call_bsd(
        &mut kernel,
        SYS_LISTXATTR,
        &[file, 0, 0, vabi::XATTR_NOSECURITY as u64],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_LISTXATTR,
        &[file, 0, 0, vabi::XATTR_NODEFAULT as u64],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_LISTXATTR, &[file, 0, 0, 0x4000]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_LISTXATTR, &[missing, 0, 0, 0]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_LISTXATTR, &[0x10, 0, 0, 0]).1;
    assert_err(&st, EFAULT);
    let devnull = put_cstr(&mut kernel, b"/dev/null");
    let st = call_bsd(&mut kernel, SYS_LISTXATTR, &[devnull, 0, 0, 0]).1;
    assert_err(&st, EPERM);
    let st = call_bsd(&mut kernel, SYS_LISTXATTR, &[dirp, 0, 0, 0]).1;
    assert_ok(&st, 0);

    // getxattr (path).
    let st = call_bsd(&mut kernel, SYS_GETXATTR, &[file, name, buf, 16, 0, 0]).1;
    assert_err(&st, ENOATTR);
    let st = call_bsd(&mut kernel, SYS_GETXATTR, &[file, name, 0, 0, 0, 0]).1;
    assert_err(&st, ENOATTR);
    let st = call_bsd(&mut kernel, SYS_GETXATTR, &[file, resfork, buf, 16, 5, 0]).1;
    assert_err(&st, ENOATTR);
    let st = call_bsd(&mut kernel, SYS_GETXATTR, &[file, name, buf, 16, 3, 0]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_GETXATTR,
        &[file, empty_name, buf, 16, 0, 0],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_GETXATTR, &[file, long_name, buf, 16, 0, 0]).1;
    assert_err(&st, ENAMETOOLONG);
    let st = call_bsd(
        &mut kernel,
        SYS_GETXATTR,
        &[file, invalid_utf8, buf, 16, 0, 0],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_GETXATTR,
        &[file, protected_name, buf, 16, 0, 0],
    )
    .1;
    assert_err(&st, EPERM);
    let st = call_bsd(&mut kernel, SYS_GETXATTR, &[file, 0x10, buf, 16, 0, 0]).1;
    assert_err(&st, EFAULT);
    let st = call_bsd(&mut kernel, SYS_GETXATTR, &[missing, 0x10, buf, 16, 0, 0]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_GETXATTR, &[devnull, name, buf, 16, 0, 0]).1;
    assert_err(&st, EPERM);
    let st = call_bsd(
        &mut kernel,
        SYS_GETXATTR,
        &[file, name, buf, 16, 0, vabi::XATTR_NOSECURITY as u64],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_GETXATTR,
        &[file, name, buf, 16, 0, vabi::XATTR_NODEFAULT as u64],
    )
    .1;
    assert_err(&st, EINVAL);
    for opts in [
        vabi::XATTR_NOFOLLOW,
        vabi::XATTR_NOFOLLOW_ANY,
        vabi::XATTR_SHOWCOMPRESSION,
    ] {
        let st = call_bsd(
            &mut kernel,
            SYS_GETXATTR,
            &[file, name, buf, 16, 0, opts as u64],
        )
        .1;
        assert_err(&st, ENOATTR);
    }

    // fd variants.
    let st = call_bsd(&mut kernel, SYS_OPEN, &[file, vabi::O_RDONLY as u64, 0]).1;
    assert_ok(&st, 3);
    let st = call_bsd(&mut kernel, SYS_FLISTXATTR, &[3, 0, 0, 0]).1;
    assert_ok(&st, 0);
    let st = call_bsd(
        &mut kernel,
        SYS_FLISTXATTR,
        &[3, 0, 0, vabi::XATTR_SHOWCOMPRESSION as u64],
    )
    .1;
    assert_ok(&st, 0);
    let st = call_bsd(
        &mut kernel,
        SYS_FLISTXATTR,
        &[3, 0, 0, vabi::XATTR_NOFOLLOW as u64],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_FGETXATTR, &[3, name, buf, 16, 0, 0]).1;
    assert_err(&st, ENOATTR);
    let st = call_bsd(
        &mut kernel,
        SYS_FGETXATTR,
        &[3, protected_name, buf, 16, 0, 0],
    )
    .1;
    assert_err(&st, EPERM);
    let st = call_bsd(&mut kernel, SYS_FGETXATTR, &[3, empty_name, buf, 16, 0, 0]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_FGETXATTR, &[3, 0x10, buf, 16, 0, 0]).1;
    assert_err(&st, EFAULT);
    let st = call_bsd(
        &mut kernel,
        SYS_FGETXATTR,
        &[3, name, buf, 16, 0, vabi::XATTR_NOFOLLOW as u64],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_FGETXATTR, &[99, name, buf, 16, 0, 0]).1;
    assert_err(&st, EBADF);
    let devnullfd = put_cstr(&mut kernel, b"/dev/null");
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[devnullfd, vabi::O_RDONLY as u64, 0],
    )
    .1;
    assert_ok(&st, 4);
    let st = call_bsd(&mut kernel, SYS_FLISTXATTR, &[4, 0, 0, 0]).1;
    assert_err(&st, EPERM);
    let st = call_bsd(&mut kernel, SYS_FGETXATTR, &[4, name, buf, 16, 0, 0]).1;
    assert_err(&st, EPERM);
    let _pfds = map_scratch(&mut kernel, 0x4000);
    let st = call_bsd(&mut kernel, SYS_PIPE, &[]).1;
    assert!(!st.carry());
    let pfd = st.x[0];
    let st = call_bsd(&mut kernel, SYS_FLISTXATTR, &[pfd, 0, 0, 0]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_FGETXATTR,
        &[pfd, name, buf, 16, 0, 0],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_FGETXATTR, &[0, name, buf, 16, 0, 0]).1;
    assert_err(&st, EPERM);

    // setxattr / fsetxattr (read-only mutations).
    let st = call_bsd(&mut kernel, SYS_SETXATTR, &[file, name, value, 5, 0, 0]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_SETXATTR, &[file, name, 0, 0, 0, 0]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(
        &mut kernel,
        SYS_SETXATTR,
        &[file, name, value, 5, 0, vabi::XATTR_CREATE as u64],
    )
    .1;
    assert_err(&st, EROFS);
    let st = call_bsd(
        &mut kernel,
        SYS_SETXATTR,
        &[file, name, value, 5, 0, vabi::XATTR_REPLACE as u64],
    )
    .1;
    assert_err(&st, EROFS);
    let st = call_bsd(
        &mut kernel,
        SYS_SETXATTR,
        &[
            file,
            name,
            value,
            5,
            0,
            (vabi::XATTR_CREATE | vabi::XATTR_REPLACE) as u64,
        ],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_SETXATTR,
        &[file, name, value, 5, 0, vabi::XATTR_NOSECURITY as u64],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_SETXATTR,
        &[file, name, value, 5, 0, vabi::XATTR_NODEFAULT as u64],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_SETXATTR, &[file, name, 0, 5, 0, 0]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_SETXATTR,
        &[file, name, value, (i32::MAX as u64) + 1, 0, 0],
    )
    .1;
    assert_err(&st, E2BIG);
    let st = call_bsd(
        &mut kernel,
        SYS_SETXATTR,
        &[file, empty_name, value, 5, 0, 0],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_SETXATTR,
        &[file, protected_name, value, 5, 0, 0],
    )
    .1;
    assert_err(&st, EPERM);
    let st = call_bsd(&mut kernel, SYS_SETXATTR, &[missing, name, value, 5, 0, 0]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_SETXATTR, &[file, name, value, 5, 2, 0]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_SETXATTR, &[file, 0x10, value, 5, 0, 0]).1;
    assert_err(&st, EFAULT);
    let st = call_bsd(
        &mut kernel,
        SYS_SETXATTR,
        &[file, name, value, 5, 0, vabi::XATTR_NOFOLLOW as u64],
    )
    .1;
    assert_err(&st, EROFS);
    let st = call_bsd(
        &mut kernel,
        SYS_SETXATTR,
        &[file, name, value, 5, 0, vabi::XATTR_NOFOLLOW_ANY as u64],
    )
    .1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_FSETXATTR, &[3, name, value, 5, 0, 0]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(
        &mut kernel,
        SYS_FSETXATTR,
        &[3, name, value, 5, 0, vabi::XATTR_CREATE as u64],
    )
    .1;
    assert_err(&st, EROFS);
    let st = call_bsd(
        &mut kernel,
        SYS_FSETXATTR,
        &[3, name, value, 5, 0, vabi::XATTR_NOFOLLOW as u64],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_FSETXATTR, &[99, name, value, 5, 0, 0]).1;
    assert_err(&st, EBADF);
    let st = call_bsd(&mut kernel, SYS_FSETXATTR, &[4, name, value, 5, 0, 0]).1;
    assert_err(&st, EPERM);
    let st = call_bsd(
        &mut kernel,
        SYS_FSETXATTR,
        &[pfd, name, value, 5, 0, 0],
    )
    .1;
    assert_err(&st, EINVAL);

    // removexattr / fremovexattr.
    let st = call_bsd(&mut kernel, SYS_REMOVEXATTR, &[file, name, 0]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_REMOVEXATTR, &[missing, name, 0]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_REMOVEXATTR, &[file, protected_name, 0]).1;
    assert_err(&st, EPERM);
    let st = call_bsd(
        &mut kernel,
        SYS_REMOVEXATTR,
        &[file, name, vabi::XATTR_NOSECURITY as u64],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_REMOVEXATTR, &[file, empty_name, 0]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_REMOVEXATTR, &[file, 0x10, 0]).1;
    assert_err(&st, EFAULT);
    let st = call_bsd(&mut kernel, SYS_FREMOVEXATTR, &[3, name, 0]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(
        &mut kernel,
        SYS_FREMOVEXATTR,
        &[3, name, vabi::XATTR_NOFOLLOW as u64],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_FREMOVEXATTR, &[99, name, 0]).1;
    assert_err(&st, EBADF);
    let st = call_bsd(&mut kernel, SYS_FREMOVEXATTR, &[4, name, 0]).1;
    assert_err(&st, EPERM);
    let st = call_bsd(&mut kernel, SYS_FREMOVEXATTR, &[pfd, name, 0]).1;
    assert_err(&st, EINVAL);
    let _ = (invalid_utf8, resfork);
}

// ---------------------------------------------------------------------------
// renames and namespace operations
// ---------------------------------------------------------------------------

#[test]
fn rename_family_kernel_semantics() {
    let tree = VfsTree::new();
    tree.write("file.txt", b"x");
    tree.write("other.txt", b"y");
    tree.mkdir("dir");
    tree.write("dir/nested.txt", b"z");
    tree.mkdir("dir/sub");
    tree.mkdir("empty");
    tree.mkdir("empty2");
    tree.write("dir2/nested.txt", b"w");
    tree.write("soft", b"/dir");
    let mut kernel = tree.kernel();

    let from = put_cstr(&mut kernel, b"/file.txt");
    let to = put_cstr(&mut kernel, b"/renamed");
    let missing = put_cstr(&mut kernel, b"/missing");
    let other = put_cstr(&mut kernel, b"/other.txt");
    let dir = put_cstr(&mut kernel, b"/dir");
    let dir2 = put_cstr(&mut kernel, b"/dir2");
    let empty = put_cstr(&mut kernel, b"/empty");
    let empty2 = put_cstr(&mut kernel, b"/empty2");
    let rootp = put_cstr(&mut kernel, b"/");
    let dev = put_cstr(&mut kernel, b"/dev");
    let devnull = put_cstr(&mut kernel, b"/dev/null");
    let devx = put_cstr(&mut kernel, b"/dev/x");
    let devnull2 = put_cstr(&mut kernel, b"/dev/renamed");
    let soft = put_cstr(&mut kernel, b"/soft/nested.txt");
    let subnew = put_cstr(&mut kernel, b"/dir/sub/newdir");

    let st = call_bsd(&mut kernel, SYS_RENAME, &[missing, to]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[from, missing]).1;
    assert_err(&st, EROFS); // destination may be absent
    let nope = put_cstr(&mut kernel, b"/nope/child");
    let st = call_bsd(&mut kernel, SYS_RENAME, &[from, nope]).1;
    assert_err(&st, ENOENT); // destination parent missing
    let st = call_bsd(&mut kernel, SYS_RENAME, &[from, from]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[from, to]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[from, other]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[from, dir]).1;
    assert_err(&st, EISDIR);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[dir, from]).1;
    assert_err(&st, ENOTDIR);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[dir, dir2]).1;
    assert_err(&st, ENOTEMPTY);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[empty, empty2]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[dir, subnew]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[rootp, to]).1;
    assert_err(&st, EBUSY);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[from, rootp]).1;
    assert_err(&st, EBUSY);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[devnull, to]).1;
    assert_err(&st, EXDEV);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[from, devx]).1;
    assert_err(&st, EXDEV);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[devnull, devnull2]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[devnull, devnull]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[dev, to]).1;
    assert_err(&st, EXDEV);
    let devrel = put_cstr(&mut kernel, b"/dev/renamed");
    let st = call_bsd(&mut kernel, SYS_RENAME, &[dev, devrel]).1;
    assert_err(&st, EBUSY);
    let st = call_bsd(&mut kernel, SYS_RENAME, &[soft, to]).1;
    assert_err(&st, EROFS);

    // renameat with dirfds.
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[dir, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    )
    .1;
    assert_ok(&st, 3);
    let rel_nested = put_cstr(&mut kernel, b"nested.txt");
    let rel_new = put_cstr(&mut kernel, b"new.txt");
    let st = call_bsd(
        &mut kernel,
        SYS_RENAMEAT,
        &[3, rel_nested, (-2i64) as u64, rel_new],
    )
    .1;
    assert_err(&st, EROFS);
    let rel_missing = put_cstr(&mut kernel, b"nope.txt");
    let st = call_bsd(
        &mut kernel,
        SYS_RENAMEAT,
        &[3, rel_missing, (-2i64) as u64, rel_new],
    )
    .1;
    assert_err(&st, ENOENT);

    // renameatx_np flags.
    let st = call_bsd(
        &mut kernel,
        SYS_RENAMEATX_NP,
        &[(-2i64) as u64, from, (-2i64) as u64, to, 0x80],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_RENAMEATX_NP,
        &[
            (-2i64) as u64,
            from,
            (-2i64) as u64,
            to,
            (vabi::RENAME_EXCL | vabi::RENAME_SWAP) as u64,
        ],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_RENAMEATX_NP,
        &[
            (-2i64) as u64,
            from,
            (-2i64) as u64,
            other,
            vabi::RENAME_EXCL as u64,
        ],
    )
    .1;
    assert_err(&st, EEXIST);
    let st = call_bsd(
        &mut kernel,
        SYS_RENAMEATX_NP,
        &[
            (-2i64) as u64,
            from,
            (-2i64) as u64,
            to,
            vabi::RENAME_EXCL as u64,
        ],
    )
    .1;
    assert_err(&st, EROFS);
    let st = call_bsd(
        &mut kernel,
        SYS_RENAMEATX_NP,
        &[
            (-2i64) as u64,
            from,
            (-2i64) as u64,
            to,
            vabi::RENAME_SWAP as u64,
        ],
    )
    .1;
    assert_err(&st, ENOENT);
    let st = call_bsd(
        &mut kernel,
        SYS_RENAMEATX_NP,
        &[
            (-2i64) as u64,
            from,
            (-2i64) as u64,
            other,
            vabi::RENAME_SWAP as u64,
        ],
    )
    .1;
    assert_err(&st, EROFS);
    let st = call_bsd(
        &mut kernel,
        SYS_RENAMEATX_NP,
        &[
            (-2i64) as u64,
            soft,
            (-2i64) as u64,
            to,
            vabi::RENAME_NOFOLLOW_ANY as u64,
        ],
    )
    .1;
    assert_err(&st, ELOOP);
    let st = call_bsd(
        &mut kernel,
        SYS_RENAMEATX_NP,
        &[(-2i64) as u64, 0x10, (-2i64) as u64, 0x10, 0],
    )
    .1;
    assert_err(&st, EFAULT);
    let st = call_bsd(
        &mut kernel,
        SYS_RENAMEATX_NP,
        &[(-2i64) as u64, 0x10, (-2i64) as u64, 0x10, 0x80],
    )
    .1;
    assert_err(&st, EINVAL); // flags validated before path copyin
    let _ = (devnull2, dir2);
}

#[test]
fn link_symlink_mkdir_unlink_semantics() {
    let tree = VfsTree::new();
    tree.write("file.txt", b"x");
    tree.mkdir("dir");
    tree.write("dir/nested.txt", b"y");
    tree.mkdir("empty");
    let mut kernel = tree.kernel();

    let file = put_cstr(&mut kernel, b"/file.txt");
    let dir = put_cstr(&mut kernel, b"/dir");
    let empty = put_cstr(&mut kernel, b"/empty");
    let missing = put_cstr(&mut kernel, b"/missing");
    let hard = put_cstr(&mut kernel, b"/hard");
    let hard2 = put_cstr(&mut kernel, b"/hard2");
    let devnull = put_cstr(&mut kernel, b"/dev/null");
    let rootp = put_cstr(&mut kernel, b"/");
    let dev = put_cstr(&mut kernel, b"/dev");
    let sym = put_cstr(&mut kernel, b"/sym");
    let target = put_cstr(&mut kernel, b"/file.txt");
    let newdir = put_cstr(&mut kernel, b"/newdir");
    let missingnew = put_cstr(&mut kernel, b"/missing/newdir");
    let fileunder = put_cstr(&mut kernel, b"/file.txt/newdir");
    let newfile = put_cstr(&mut kernel, b"/newfile");
    let fifo = put_cstr(&mut kernel, b"/fifo");

    // link / linkat.
    let st = call_bsd(&mut kernel, SYS_LINK, &[file, hard]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_LINK, &[missing, hard]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_LINK, &[dir, hard]).1;
    assert_err(&st, EPERM);
    let st = call_bsd(&mut kernel, SYS_LINK, &[file, empty]).1;
    assert_err(&st, EEXIST);
    let st = call_bsd(&mut kernel, SYS_LINK, &[devnull, hard]).1;
    assert_err(&st, EXDEV);
    let st = call_bsd(
        &mut kernel,
        SYS_LINKAT,
        &[
            (-2i64) as u64,
            file,
            (-2i64) as u64,
            hard2,
            vabi::AT_SYMLINK_FOLLOW as u64,
        ],
    )
    .1;
    assert_err(&st, EROFS);
    let st = call_bsd(
        &mut kernel,
        SYS_LINKAT,
        &[
            (-2i64) as u64,
            file,
            (-2i64) as u64,
            hard2,
            vabi::AT_SYMLINK_NOFOLLOW as u64,
        ],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_LINKAT,
        &[
            (-2i64) as u64,
            file,
            (-2i64) as u64,
            hard2,
            vabi::AT_SYMLINK_NOFOLLOW_ANY as u64,
        ],
    )
    .1;
    assert_err(&st, EROFS);
    let st = call_bsd(
        &mut kernel,
        SYS_LINKAT,
        &[
            (-2i64) as u64,
            file,
            (-2i64) as u64,
            hard2,
            vabi::AT_RESOLVE_BENEATH as u64,
        ],
    )
    .1;
    assert_err(&st, ENOTSUP);

    // symlink / symlinkat.
    let st = call_bsd(&mut kernel, SYS_SYMLINK, &[target, sym]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_SYMLINK, &[target, file]).1;
    assert_err(&st, EEXIST);
    let st = call_bsd(&mut kernel, SYS_SYMLINK, &[target, hard]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_SYMLINK, &[target, missingnew]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_SYMLINK, &[0, sym]).1;
    assert_err(&st, EFAULT);
    let st = call_bsd(&mut kernel, SYS_SYMLINKAT, &[target, (-2i64) as u64, hard]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_SYMLINKAT, &[0, (-2i64) as u64, sym]).1;
    assert_err(&st, EFAULT);

    // mkdir / mkdirat.
    let st = call_bsd(&mut kernel, SYS_MKDIR, &[newdir, 0o755]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_MKDIR, &[missingnew, 0o755]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_MKDIR, &[file, 0o755]).1;
    assert_err(&st, EEXIST);
    let st = call_bsd(&mut kernel, SYS_MKDIR, &[fileunder, 0o755]).1;
    assert_err(&st, ENOTDIR);
    let st = call_bsd(&mut kernel, SYS_MKDIR, &[0x10, 0o755]).1;
    assert_err(&st, EFAULT);
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[dir, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    )
    .1;
    assert_ok(&st, 3);
    let relnew = put_cstr(&mut kernel, b"newsub");
    let st = call_bsd(&mut kernel, SYS_MKDIRAT, &[3, relnew, 0o755]).1;
    assert_err(&st, EROFS);
    let relnested = put_cstr(&mut kernel, b"nested.txt");
    let st = call_bsd(&mut kernel, SYS_MKDIRAT, &[3, relnested, 0o755]).1;
    assert_err(&st, EEXIST);

    // mkfifo / mknod.
    let st = call_bsd(&mut kernel, SYS_MKFIFO, &[fifo, 0o600]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_MKFIFO, &[file, 0o600]).1;
    assert_err(&st, EEXIST);
    let st = call_bsd(&mut kernel, SYS_MKFIFO, &[missingnew, 0o600]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_MKFIFOAT, &[3, relnew, 0o600]).1;
    assert_err(&st, EROFS);
    let fifo_mode = (vabi::S_IFIFO as u64) | 0o600;
    let fifo2 = put_cstr(&mut kernel, b"/fifo2");
    let st = call_bsd(&mut kernel, SYS_MKNOD, &[fifo2, fifo_mode, 0]).1;
    assert_err(&st, EROFS);
    let chr_mode = (vabi::S_IFCHR as u64) | 0o600;
    let node = put_cstr(&mut kernel, b"/node");
    let st = call_bsd(&mut kernel, SYS_MKNOD, &[node, chr_mode, 0]).1;
    assert_err(&st, EPERM); // non-root mknod of a device

    // rmdir / unlink.

    let st = call_bsd(&mut kernel, SYS_RMDIR, &[empty]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_RMDIR, &[dir]).1;
    assert_err(&st, ENOTEMPTY);
    let st = call_bsd(&mut kernel, SYS_RMDIR, &[file]).1;
    assert_err(&st, ENOTDIR);
    let st = call_bsd(&mut kernel, SYS_RMDIR, &[missing]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_RMDIR, &[rootp]).1;
    assert_err(&st, EBUSY);
    let st = call_bsd(&mut kernel, SYS_RMDIR, &[dev]).1;
    assert_err(&st, EBUSY);
    let st = call_bsd(&mut kernel, SYS_UNLINK, &[file]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_UNLINK, &[missing]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_UNLINK, &[dir]).1;
    assert_err(&st, EPERM);
    let st = call_bsd(&mut kernel, SYS_UNLINK, &[rootp]).1;
    assert_err(&st, EBUSY);
    let st = call_bsd(&mut kernel, SYS_UNLINK, &[devnull]).1;
    assert_err(&st, EPERM);
    let st = call_bsd(
        &mut kernel,
        SYS_UNLINKAT,
        &[(-2i64) as u64, empty, vabi::AT_REMOVEDIR as u64],
    )
    .1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_UNLINKAT, &[(-2i64) as u64, dir, 0]).1;
    assert_err(&st, EPERM);
    let st = call_bsd(&mut kernel, SYS_UNLINKAT, &[(-2i64) as u64, file, 0x4000]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_UNLINKAT,
        &[(-2i64) as u64, file, vabi::AT_REMOVEDIR as u64],
    )
    .1;
    assert_err(&st, ENOTDIR);
    let _ = newfile;
}

// ---------------------------------------------------------------------------
// metadata mutations: chmod/chown/chflags/utimes/truncate
// ---------------------------------------------------------------------------

#[test]
fn metadata_mutation_syscalls() {
    let tree = VfsTree::new();
    tree.write("file.txt", b"hello");
    tree.mkdir("dir");
    let mut kernel = tree.kernel();

    let file = put_cstr(&mut kernel, b"/file.txt");
    let missing = put_cstr(&mut kernel, b"/missing");
    let dir = put_cstr(&mut kernel, b"/dir");
    let st = call_bsd(&mut kernel, SYS_OPEN, &[file, vabi::O_RDONLY as u64, 0]).1;
    assert_ok(&st, 3);
    let _pfds = map_scratch(&mut kernel, 0x4000);
    let st = call_bsd(&mut kernel, SYS_PIPE, &[]).1;
    assert!(!st.carry());
    let pfd = st.x[0];
    let buf = map_scratch(&mut kernel, 0x4000);

    // chmod / fchmod / fchmodat.
    let st = call_bsd(&mut kernel, SYS_CHMOD, &[file, 0o644]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_CHMOD, &[missing, 0o644]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_FCHMOD, &[3, 0o644]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_FCHMOD, &[0, 0o644]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_FCHMOD, &[pfd, 0o644]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_FCHMOD, &[99, 0o644]).1;
    assert_err(&st, EBADF);
    let st = call_bsd(
        &mut kernel,
        SYS_FCHMODAT,
        &[
            (-2i64) as u64,
            file,
            0o644,
            vabi::AT_SYMLINK_NOFOLLOW as u64,
        ],
    )
    .1;
    assert_err(&st, EROFS);
    let st = call_bsd(
        &mut kernel,
        SYS_FCHMODAT,
        &[(-2i64) as u64, file, 0o644, 0x4000],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_FCHMODAT,
        &[(-2i64) as u64, missing, 0o644, 0],
    )
    .1;
    assert_err(&st, ENOENT);

    // chown family.
    let st = call_bsd(
        &mut kernel,
        SYS_CHOWN,
        &[file, u64::from(u32::MAX), u64::from(u32::MAX)],
    )
    .1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_CHOWN, &[file, 501, 20]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_CHOWN, &[file, 0, 0]).1;
    assert_err(&st, EPERM);
    let st = call_bsd(&mut kernel, SYS_CHOWN, &[missing, 0, 0]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_LCHOWN, &[file, 0, 0]).1;
    assert_err(&st, EPERM);
    let st = call_bsd(
        &mut kernel,
        SYS_FCHOWN,
        &[3, u64::from(u32::MAX), u64::from(u32::MAX)],
    )
    .1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_FCHOWN, &[3, 0, 0]).1;
    assert_err(&st, EPERM);
    let st = call_bsd(&mut kernel, SYS_FCHOWN, &[pfd, 501, 20]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_FCHOWN, &[99, 0, 0]).1;
    assert_err(&st, EBADF);
    let st = call_bsd(
        &mut kernel,
        SYS_FCHOWNAT,
        &[
            (-2i64) as u64,
            file,
            501,
            20,
            vabi::AT_SYMLINK_NOFOLLOW as u64,
        ],
    )
    .1;
    assert_err(&st, EROFS);
    let st = call_bsd(
        &mut kernel,
        SYS_FCHOWNAT,
        &[(-2i64) as u64, file, 501, 20, 0x4000],
    )
    .1;
    assert_err(&st, EINVAL);

    // chflags / fchflags.
    let st = call_bsd(&mut kernel, SYS_CHFLAGS, &[file, vabi::UF_HIDDEN as u64]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_CHFLAGS, &[file, 0x8000_0000]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_CHFLAGS, &[missing, vabi::UF_HIDDEN as u64]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_FCHFLAGS, &[3, vabi::UF_HIDDEN as u64]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_FCHFLAGS, &[3, 0x8000_0000]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_FCHFLAGS, &[pfd, 0]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_FCHFLAGS, &[99, 0]).1;
    assert_err(&st, EBADF);

    // utimes / futimes.
    let st = call_bsd(&mut kernel, SYS_UTIMES, &[file, 0]).1;
    assert_err(&st, EROFS);
    write_guest(&mut kernel, buf, &[0u8; 32]);
    let st = call_bsd(&mut kernel, SYS_UTIMES, &[file, buf]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_UTIMES, &[file, 0x10]).1;
    assert_err(&st, EFAULT);
    let st = call_bsd(&mut kernel, SYS_UTIMES, &[missing, 0x10]).1;
    assert_err(&st, ENOENT); // path lookup precedes timeval copyin
    let st = call_bsd(&mut kernel, SYS_FUTIMES, &[3, 0x10]).1;
    assert_err(&st, EFAULT); // timeval copyin precedes fd lookup
    let st = call_bsd(&mut kernel, SYS_FUTIMES, &[99, 0x10]).1;
    assert_err(&st, EFAULT);
    let st = call_bsd(&mut kernel, SYS_FUTIMES, &[3, 0]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_FUTIMES, &[3, buf]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_FUTIMES, &[99, 0]).1;
    assert_err(&st, EBADF);
    let st = call_bsd(&mut kernel, SYS_FUTIMES, &[pfd, 0]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_FUTIMES, &[0, 0]).1;
    assert_err(&st, EROFS);

    // truncate / ftruncate.
    let st = call_bsd(&mut kernel, SYS_TRUNCATE, &[file, (-1i64) as u64]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_TRUNCATE, &[file, 0]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_TRUNCATE, &[missing, 0]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_TRUNCATE, &[dir, 0]).1;
    assert_err(&st, EISDIR);
    let st = call_bsd(&mut kernel, SYS_TRUNCATE, &[0x10, 0]).1;
    assert_err(&st, EFAULT);
    let st = call_bsd(&mut kernel, SYS_FTRUNCATE, &[3, (-1i64) as u64]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_FTRUNCATE, &[3, 0]).1;
    assert_err(&st, EINVAL); // O_RDONLY descriptor
    let st = call_bsd(&mut kernel, SYS_FTRUNCATE, &[pfd, 0]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_FTRUNCATE, &[99, 0]).1;
    assert_err(&st, EBADF);
}

// ---------------------------------------------------------------------------
// access / faccessat / pathconf / fdatasync / setattrlist
// ---------------------------------------------------------------------------

#[test]
fn access_pathconf_fdatasync_and_setattrlist() {
    let tree = VfsTree::new();
    tree.write("file.txt", b"0123456789");
    tree.mkdir("dir");
    let mut kernel = tree.kernel();
    let file = put_cstr(&mut kernel, b"/file.txt");
    let missing = put_cstr(&mut kernel, b"/missing");
    let dir = put_cstr(&mut kernel, b"/dir");
    let st = call_bsd(&mut kernel, SYS_OPEN, &[file, vabi::O_RDONLY as u64, 0]).1;
    assert_ok(&st, 3);
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[dir, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    )
    .1;
    assert_ok(&st, 4);
    let _pfds = map_scratch(&mut kernel, 0x4000);
    let st = call_bsd(&mut kernel, SYS_PIPE, &[]).1;
    assert!(!st.carry());
    let pfd = st.x[0];

    // access / faccessat.
    let st = call_bsd(&mut kernel, SYS_ACCESS, &[file, vabi::R_OK as u64]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_ACCESS, &[file, vabi::X_OK as u64]).1;
    assert_err(&st, EACCES); // default file mode 0644 has no execute bit
    let st = call_bsd(&mut kernel, SYS_ACCESS, &[file, vabi::W_OK as u64]).1;
    assert_err(&st, EACCES);
    let st = call_bsd(&mut kernel, SYS_ACCESS, &[missing, vabi::F_OK as u64]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_ACCESS, &[file, 0x10]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_FACCESSAT,
        &[(-2i64) as u64, file, vabi::R_OK as u64, 0],
    )
    .1;
    assert_ok(&st, 0);
    let st = call_bsd(
        &mut kernel,
        SYS_FACCESSAT,
        &[
            (-2i64) as u64,
            file,
            vabi::R_OK as u64,
            vabi::AT_EACCESS as u64,
        ],
    )
    .1;
    assert_ok(&st, 0);
    let st = call_bsd(
        &mut kernel,
        SYS_FACCESSAT,
        &[
            (-2i64) as u64,
            file,
            vabi::R_OK as u64,
            vabi::AT_SYMLINK_NOFOLLOW as u64,
        ],
    )
    .1;
    assert_ok(&st, 0);
    let st = call_bsd(
        &mut kernel,
        SYS_FACCESSAT,
        &[(-2i64) as u64, file, vabi::R_OK as u64, 0x4000],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_FACCESSAT,
        &[
            (-2i64) as u64,
            file,
            vabi::R_OK as u64,
            vabi::AT_RESOLVE_BENEATH as u64,
        ],
    )
    .1;
    assert_err(&st, ENOTSUP);
    let relnested = put_cstr(&mut kernel, b"nested");
    let st = call_bsd(
        &mut kernel,
        SYS_FACCESSAT,
        &[4, relnested, vabi::F_OK as u64, 0],
    )
    .1;
    assert_err(&st, ENOENT);
    let relfile = put_cstr(&mut kernel, b"file.txt");
    let st = call_bsd(
        &mut kernel,
        SYS_FACCESSAT,
        &[4, relfile, vabi::R_OK as u64, 0],
    )
    .1;
    assert_err(&st, ENOENT); // dirfd is /dir, file.txt is not there
    let st = call_bsd(
        &mut kernel,
        SYS_FACCESSAT,
        &[(-2i64) as u64, missing, vabi::F_OK as u64, 0],
    )
    .1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_FACCESSAT, &[(-2i64) as u64, file, 0x40, 0]).1;
    assert_err(&st, EINVAL);

    // fstatat flag validation.
    let stbuf = map_scratch(&mut kernel, 0x4000);
    let st = call_bsd(
        &mut kernel,
        SYS_FSTATAT64,
        &[(-2i64) as u64, file, stbuf, 0x4000],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_FSTATAT64,
        &[
            (-2i64) as u64,
            file,
            stbuf,
            vabi::AT_SYMLINK_NOFOLLOW as u64,
        ],
    )
    .1;
    assert_ok(&st, 0);
    let st = call_bsd(
        &mut kernel,
        SYS_FSTATAT,
        &[3, 0x10, stbuf, vabi::AT_FDONLY as u64],
    )
    .1;
    assert_ok(&st, 0);

    // pathconf / fpathconf.
    let pc =
        |k: &mut Kernel, number: u16, a: u64, name: i32| call_bsd(k, number, &[a, name as u64]).1;
    let st = pc(&mut kernel, SYS_PATHCONF, file, vabi::PC_NAME_MAX);
    assert_ok(&st, 255);
    let st = pc(&mut kernel, SYS_PATHCONF, file, vabi::PC_PATH_MAX);
    assert_ok(&st, 1024);
    let st = pc(&mut kernel, SYS_PATHCONF, file, vabi::PC_PIPE_BUF);
    assert_ok(&st, 512);
    let st = pc(&mut kernel, SYS_PATHCONF, file, vabi::PC_CASE_SENSITIVE);
    assert_ok(&st, 1);
    let st = pc(&mut kernel, SYS_PATHCONF, file, vabi::PC_CASE_PRESERVING);
    assert_ok(&st, 1);
    let st = pc(&mut kernel, SYS_PATHCONF, file, vabi::PC_XATTR_SIZE_BITS);
    assert_ok(&st, 31);
    let st = pc(&mut kernel, SYS_PATHCONF, file, vabi::PC_MIN_HOLE_SIZE);
    assert_ok(&st, 4096);
    let st = pc(&mut kernel, SYS_PATHCONF, file, 99);
    assert_err(&st, EINVAL);
    let st = pc(&mut kernel, SYS_PATHCONF, missing, vabi::PC_NAME_MAX);
    assert_err(&st, ENOENT);
    let st = pc(&mut kernel, SYS_PATHCONF, 0x10, vabi::PC_NAME_MAX);
    assert_err(&st, EFAULT);

    let st = pc(&mut kernel, SYS_FPATHCONF, 3, vabi::PC_NAME_MAX);
    assert_ok(&st, 255);
    let st = pc(&mut kernel, SYS_FPATHCONF, 4, vabi::PC_PATH_MAX);
    assert_ok(&st, 1024);
    let st = pc(&mut kernel, SYS_FPATHCONF, pfd, vabi::PC_PIPE_BUF);
    assert_ok(&st, 512);
    let st = pc(&mut kernel, SYS_FPATHCONF, pfd, vabi::PC_NAME_MAX);
    assert_err(&st, EINVAL);
    let st = pc(&mut kernel, SYS_FPATHCONF, 99, vabi::PC_NAME_MAX);
    assert_err(&st, EBADF);
    let st = pc(&mut kernel, SYS_FPATHCONF, 0, vabi::PC_NAME_MAX);
    assert_ok(&st, 255);

    // fdatasync / sync.
    let st = call_bsd(&mut kernel, SYS_FDATASYNC, &[3]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_FDATASYNC, &[99]).1;
    assert_err(&st, EBADF);
    let st = call_bsd(&mut kernel, SYS_SYNC, &[]).1;
    assert_ok(&st, 0);

    // setattrlist / fsetattrlist / setattrlistat.
    let alist = map_scratch(&mut kernel, 0x4000);
    let abuf = map_scratch(&mut kernel, 0x4000);
    let alist_missing = put_cstr(&mut kernel, b"/missing");
    write_attrlist(&mut kernel, alist, 0, 0, 0, 0, 0);
    // Empty attrlist exits early with success even with a null buffer.
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[file, alist, 0, 0, 0]).1;
    assert_ok(&st, 0);
    let st = call_bsd(
        &mut kernel,
        SYS_SETATTRLIST,
        &[alist_missing, alist, 0, 0, 0],
    )
    .1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[file, 0x10, 0, 0, 0]).1;
    assert_err(&st, EFAULT);
    // Bad bitmapcount.
    let mut badal = [0u8; 24];
    badal[0..2].copy_from_slice(&4u16.to_le_bytes());
    write_guest(&mut kernel, alist, &badal);
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[file, alist, 0, 0, 0]).1;
    assert_err(&st, EINVAL);
    // Non-settable common bits.
    write_attrlist(&mut kernel, alist, attr::ATTR_CMN_NAME, 0, 0, 0, 0);
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[file, alist, abuf, 4, 0]).1;
    assert_err(&st, EINVAL);
    // Settable OWNERID requires a 4-byte buffer and then reports EROFS.
    write_attrlist(&mut kernel, alist, 0x0000_8000, 0, 0, 0, 0);
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[file, alist, abuf, 4, 0]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[file, alist, abuf, 2, 0]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[file, alist, abuf, 9000, 0]).1;
    assert_err(&st, ENOMEM);
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[file, alist, 0x10, 4, 0]).1;
    assert_err(&st, EFAULT);
    // Only CHGTIME is accepted and ignored (success).
    write_attrlist(&mut kernel, alist, 0x0000_0800, 0, 0, 0, 0);
    write_guest(&mut kernel, abuf, &[0u8; 16]);
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[file, alist, abuf, 16, 0]).1;
    assert_ok(&st, 0);
    // Finder info is stored separately but still read-only.
    write_attrlist(&mut kernel, alist, 0x0000_4000, 0, 0, 0, 0);
    write_guest(&mut kernel, abuf, &[0u8; 32]);
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[file, alist, abuf, 32, 0]).1;
    assert_err(&st, EROFS);
    // Volume attributes: VOL_INFO only succeeds, VOL_NAME writes EROFS.
    write_attrlist(&mut kernel, alist, 0, attr::ATTR_VOL_INFO, 0, 0, 0);
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[file, alist, 0, 0, 0]).1;
    assert_ok(&st, 0);
    write_attrlist(
        &mut kernel,
        alist,
        0,
        attr::ATTR_VOL_INFO | attr::ATTR_VOL_NAME,
        0,
        0,
        0,
    );
    let mut var = [0u8; 32];
    let off: i32 = 8;
    var[0..4].copy_from_slice(&off.to_le_bytes());
    var[4..8].copy_from_slice(&5u32.to_le_bytes());
    var[8..13].copy_from_slice(b"Vol12");
    write_guest(&mut kernel, abuf, &var);
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[file, alist, abuf, 32, 0]).1;
    assert_err(&st, EROFS);
    // File DEVTYPE is invalid; bad option is invalid.
    write_attrlist(&mut kernel, alist, 0, 0, 0, attr::ATTR_FILE_DEVTYPE, 0);
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[file, alist, abuf, 4, 0]).1;
    assert_err(&st, EINVAL);
    write_attrlist(&mut kernel, alist, 0, 0, 0, 0, 0);
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[file, alist, 0, 0, 0x2000]).1;
    assert_err(&st, EINVAL);
    // fsetattrlist.
    let st = call_bsd(&mut kernel, SYS_FSETATTRLIST, &[3, alist, 0, 0, 0]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_FSETATTRLIST, &[99, alist, 0, 0, 0]).1;
    assert_err(&st, EBADF);
    let st = call_bsd(&mut kernel, SYS_FSETATTRLIST, &[pfd, alist, 0, 0, 0]).1;
    assert_err(&st, EINVAL);
    write_attrlist(&mut kernel, alist, 0x0000_8000, 0, 0, 0, 0);
    let st = call_bsd(&mut kernel, SYS_FSETATTRLIST, &[3, alist, abuf, 4, 0]).1;
    assert_err(&st, EROFS);
    // setattrlistat with dirfd.
    write_attrlist(&mut kernel, alist, 0, 0, 0, 0, 0);
    let rel = put_cstr(&mut kernel, b".");
    let st = call_bsd(&mut kernel, SYS_SETATTRLISTAT, &[4, rel, alist, 0, 0, 0]).1;
    assert_ok(&st, 0);
    let relmissing = put_cstr(&mut kernel, b"missing");
    let st = call_bsd(
        &mut kernel,
        SYS_SETATTRLISTAT,
        &[4, relmissing, alist, 0, 0, 0],
    )
    .1;
    assert_err(&st, ENOENT);
}

// ---------------------------------------------------------------------------
// copyfile / clonefile / sendfile / openbyid / legacy FS calls
// ---------------------------------------------------------------------------

#[test]
fn copyfile_clonefile_sendfile_openbyid_and_legacy() {
    let tree = VfsTree::new();
    tree.write("file.txt", b"content");
    tree.write("other.txt", b"other");
    tree.mkdir("dir");
    tree.write("dir/inner.txt", b"inner");
    let mut kernel = tree.kernel();
    let file = put_cstr(&mut kernel, b"/file.txt");
    let other = put_cstr(&mut kernel, b"/other.txt");
    let missing = put_cstr(&mut kernel, b"/missing");
    let newp = put_cstr(&mut kernel, b"/new");
    let dirp = put_cstr(&mut kernel, b"/dir");
    let maybe_dir = put_cstr(&mut kernel, b"/maybe_dir");
    let buf = map_scratch(&mut kernel, 0x4000);
    let st = call_bsd(&mut kernel, SYS_OPEN, &[file, vabi::O_RDONLY as u64, 0]).1;
    assert_ok(&st, 3);
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[dirp, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    )
    .1;
    assert_ok(&st, 4);
    let _pfds = map_scratch(&mut kernel, 0x4000);
    let st = call_bsd(&mut kernel, SYS_PIPE, &[]).1;
    assert!(!st.carry());
    let pfd = st.x[0];

    // copyfile(227).
    let st = call_bsd(&mut kernel, SYS_COPYFILE, &[missing, newp, 0, 0]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_COPYFILE, &[file, newp, 0, 0x4]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_COPYFILE, &[file, other, 0, 0]).1;
    assert_err(&st, EEXIST);
    let st = call_bsd(&mut kernel, SYS_COPYFILE, &[file, newp, 0, 0]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(
        &mut kernel,
        SYS_COPYFILE,
        &[file, file, 0, vabi::CPF_OVERWRITE as u64],
    )
    .1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_COPYFILE, &[file, file, 0, 0]).1;
    assert_err(&st, EEXIST);
    let st = call_bsd(&mut kernel, SYS_COPYFILE, &[dirp, newp, 0, 0]).1;
    assert_err(&st, EISDIR);
    let st = call_bsd(&mut kernel, SYS_COPYFILE, &[dirp, maybe_dir, 0, 0]).1;
    assert_err(&st, EISDIR);

    // clonefileat(462) / fclonefileat(517).
    let st = call_bsd(
        &mut kernel,
        SYS_CLONEFILEAT,
        &[(-2i64) as u64, file, (-2i64) as u64, newp, 0x80],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_CLONEFILEAT,
        &[(-2i64) as u64, missing, (-2i64) as u64, newp, 0],
    )
    .1;
    assert_err(&st, ENOENT);
    let st = call_bsd(
        &mut kernel,
        SYS_CLONEFILEAT,
        &[(-2i64) as u64, file, (-2i64) as u64, other, 0],
    )
    .1;
    assert_err(&st, EEXIST);
    let st = call_bsd(
        &mut kernel,
        SYS_CLONEFILEAT,
        &[(-2i64) as u64, file, (-2i64) as u64, newp, 0],
    )
    .1;
    assert_err(&st, EROFS);
    let destdev = put_cstr(&mut kernel, b"/dev/clone");
    let st = call_bsd(
        &mut kernel,
        SYS_CLONEFILEAT,
        &[(-2i64) as u64, file, (-2i64) as u64, destdev, 0],
    )
    .1;
    assert_err(&st, EXDEV);
    let st = call_bsd(
        &mut kernel,
        SYS_CLONEFILEAT,
        &[(-2i64) as u64, dirp, (-2i64) as u64, newp, 0],
    )
    .1;
    assert_err(&st, EROFS);
    let devnull_src = put_cstr(&mut kernel, b"/dev/null");
    let st = call_bsd(
        &mut kernel,
        SYS_CLONEFILEAT,
        &[(-2i64) as u64, devnull_src, (-2i64) as u64, newp, 0],
    )
    .1;
    assert_err(&st, EINVAL);
    let rootsrc = put_cstr(&mut kernel, b"/");
    let st = call_bsd(
        &mut kernel,
        SYS_CLONEFILEAT,
        &[(-2i64) as u64, rootsrc, (-2i64) as u64, newp, 0],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_FCLONEFILEAT,
        &[99, (-2i64) as u64, newp, 0],
    )
    .1;
    assert_err(&st, EBADF);
    let st = call_bsd(
        &mut kernel,
        SYS_FCLONEFILEAT,
        &[3, (-2i64) as u64, newp, 0x80],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(
        &mut kernel,
        SYS_FCLONEFILEAT,
        &[3, (-2i64) as u64, other, 0],
    )
    .1;
    assert_err(&st, EEXIST);
    let st = call_bsd(&mut kernel, SYS_FCLONEFILEAT, &[3, (-2i64) as u64, newp, 0]).1;
    assert_err(&st, EROFS);
    let st = call_bsd(
        &mut kernel,
        SYS_FCLONEFILEAT,
        &[pfd, (-2i64) as u64, newp, 0],
    )
    .1;
    assert_err(&st, ENOTSUP);

    // sendfile(337): no sockets in the VFS, error ordering.
    let nbytes = map_scratch(&mut kernel, 0x4000);
    let st = call_bsd(&mut kernel, SYS_SENDFILE, &[99, 0, 0, nbytes, 0, 0]).1;
    assert_err(&st, EBADF);
    let st = call_bsd(&mut kernel, SYS_SENDFILE, &[pfd, 0, 0, nbytes, 0, 0]).1;
    assert_err(&st, ENOTSUP);
    let st = call_bsd(&mut kernel, SYS_SENDFILE, &[3, 99, 0, nbytes, 0, 0]).1;
    assert_err(&st, EBADF);
    let st = call_bsd(&mut kernel, SYS_SENDFILE, &[3, pfd, 0, nbytes, 0, 0]).1;
    assert_err(&st, ENOTSOCK);
    let st = call_bsd(&mut kernel, SYS_SENDFILE, &[3, 1, 0, nbytes, 0, 0]).1;
    assert_err(&st, ENOTSOCK);
    let st = call_bsd(&mut kernel, SYS_SENDFILE, &[4, pfd, 0, nbytes, 0, 0]).1;
    assert_err(&st, ENOTSUP); // directory source

    // openbyid_np(479).
    let stbuf = map_scratch(&mut kernel, 0x4000);
    let st = call_bsd(&mut kernel, SYS_STAT64, &[file, stbuf]).1;
    assert_ok(&st, 0);
    let ino = vabi::Stat64::decode(&read_bytes_guest(&kernel, stbuf, 144))
        .unwrap()
        .st_ino;
    let fsid = map_scratch(&mut kernel, 0x4000);
    let objid = map_scratch(&mut kernel, 0x4000);
    let mut fsid_bytes = [0u8; 8];
    fsid_bytes[0..4].copy_from_slice(&ROOT_DEV.to_le_bytes());
    write_guest(&mut kernel, fsid, &fsid_bytes);
    write_guest(&mut kernel, objid, &ino.to_le_bytes());
    let st = call_bsd(
        &mut kernel,
        SYS_OPENBYID_NP,
        &[fsid, objid, vabi::O_RDONLY as u64],
    )
    .1;
    assert_ok(&st, 7);
    write_guest(&mut kernel, objid, &(ino.wrapping_add(12345)).to_le_bytes());
    let st = call_bsd(
        &mut kernel,
        SYS_OPENBYID_NP,
        &[fsid, objid, vabi::O_RDONLY as u64],
    )
    .1;
    assert_err(&st, ENOENT);
    fsid_bytes[0..4].copy_from_slice(&7i32.to_le_bytes());
    write_guest(&mut kernel, fsid, &fsid_bytes);
    write_guest(&mut kernel, objid, &ino.to_le_bytes());
    let st = call_bsd(
        &mut kernel,
        SYS_OPENBYID_NP,
        &[fsid, objid, vabi::O_RDONLY as u64],
    )
    .1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_OPENBYID_NP, &[0x10, objid, 0]).1;
    assert_err(&st, EFAULT);
    let st = call_bsd(&mut kernel, SYS_OPENBYID_NP, &[fsid, 0x10, 0]).1;
    assert_err(&st, EFAULT);

    // freadlink(551): VFS cannot open symlinks, so regular fds report EINVAL.
    let st = call_bsd(&mut kernel, SYS_FREADLINK, &[3, buf, 32]).1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_FREADLINK, &[99, buf, 32]).1;
    assert_err(&st, EBADF);
    let st = call_bsd(&mut kernel, SYS_FREADLINK, &[3, buf, (i32::MAX as u64) + 1]).1;
    assert_err(&st, EINVAL);

    // Legacy/deprecated FS calls.
    let st = call_bsd(&mut kernel, SYS_EXCHANGEDATA, &[file, other, 0]).1;
    assert_err(&st, ENOTSUP);
    let st = call_bsd(&mut kernel, SYS_EXCHANGEDATA, &[file, missing, 0]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_SEARCHFS, &[file, 0, 0, 0, 0, 0]).1;
    assert_err(&st, ENOTSUP);
    let st = call_bsd(&mut kernel, SYS_SEARCHFS, &[missing, 0, 0, 0, 0, 0]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_UNDELETE, &[file]).1;
    assert_err(&st, ENOTSUP);
    let st = call_bsd(&mut kernel, SYS_REVOKE, &[file]).1;
    assert_err(&st, ENOTSUP);
    let st = call_bsd(&mut kernel, SYS_REVOKE, &[missing]).1;
    assert_err(&st, ENOENT);
    let st = call_bsd(&mut kernel, SYS_GETFH, &[file, buf]).1;
    assert_err(&st, ENOTSUP);
    let st = call_bsd(&mut kernel, SYS_GETFH, &[file, 0]).1;
    assert_err(&st, EFAULT);
    let st = call_bsd(&mut kernel, SYS_FHOPEN, &[buf, 0]).1;
    assert_err(&st, ENOTSUP);
    let st = call_bsd(&mut kernel, SYS_FHOPEN, &[0, 0]).1;
    assert_err(&st, EFAULT);
    let st = call_bsd(
        &mut kernel,
        SYS_GETDIRENTRIESATTR,
        &[4, buf, buf, 1024, 0, 0, 0, 0],
    )
    .1;
    assert_err(&st, ENOTSUP);
    let st = call_bsd(
        &mut kernel,
        SYS_GETDIRENTRIESATTR,
        &[99, buf, buf, 1024, 0, 0, 0, 0],
    )
    .1;
    assert_err(&st, EBADF);
}

#[test]
fn lseek_hole_and_data() {
    let tree = VfsTree::new();
    tree.write("f.txt", b"0123456789");
    let mut kernel = tree.kernel();
    let p = put_cstr(&mut kernel, b"/f.txt");
    let st = call_bsd(&mut kernel, SYS_OPEN, &[p, vabi::O_RDONLY as u64, 0]).1;
    assert_ok(&st, 3);

    let st = call_bsd(&mut kernel, SYS_LSEEK, &[3, 0, vabi::SEEK_DATA as u64]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_LSEEK, &[3, 4, vabi::SEEK_DATA as u64]).1;
    assert_ok(&st, 4);
    let st = call_bsd(&mut kernel, SYS_LSEEK, &[3, 10, vabi::SEEK_DATA as u64]).1;
    assert_err(&st, ENXIO);
    let st = call_bsd(
        &mut kernel,
        SYS_LSEEK,
        &[3, (-1i64) as u64, vabi::SEEK_DATA as u64],
    )
    .1;
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_LSEEK, &[3, 0, vabi::SEEK_HOLE as u64]).1;
    assert_ok(&st, 10);
    let st = call_bsd(&mut kernel, SYS_LSEEK, &[3, 4, vabi::SEEK_HOLE as u64]).1;
    assert_ok(&st, 10);
    let st = call_bsd(&mut kernel, SYS_LSEEK, &[3, 10, vabi::SEEK_HOLE as u64]).1;
    assert_err(&st, ENXIO);
}

// ---------------------------------------------------------------------------
// large directories
// ---------------------------------------------------------------------------

fn parse_bulk_names(buf: &[u8], count: usize) -> Vec<String> {
    let mut names = Vec::new();
    let mut off = 0usize;
    for _ in 0..count {
        assert!(off + 32 <= buf.len(), "record header present");
        let rec = &buf[off..];
        let len = u32::from_le_bytes(rec[0..4].try_into().unwrap()) as usize;
        assert!(len >= 32, "bulk record carries required attrs");
        assert!(off + len <= buf.len(), "bulk record fits buffer");
        let returned = AttributeSetView::from_bytes(&rec[4..24]);
        assert!(returned.common & attr::ATTR_CMN_NAME != 0);
        assert!(returned.common & attr::ATTR_CMN_RETURNED_ATTRS != 0);
        // ATTR_CMN_NAME is the first variable-length field after the header
        // (no other requested common attributes).
        let data_offset = i32::from_le_bytes(rec[24..28].try_into().unwrap());
        let data_len = u32::from_le_bytes(rec[28..32].try_into().unwrap()) as usize;
        let field_abs = 24i64;
        let data_abs = field_abs + data_offset as i64;
        assert!(data_abs >= 32 && data_abs as usize + data_len <= len);
        let name_bytes = &rec[data_abs as usize..data_abs as usize + data_len];
        assert_eq!(*name_bytes.last().unwrap(), 0);
        let name = String::from_utf8(name_bytes[..data_len - 1].to_vec()).unwrap();
        names.push(name);
        off += len;
    }
    assert!(off <= buf.len());
    names
}

struct AttributeSetView {
    common: u32,
}

impl AttributeSetView {
    fn from_bytes(b: &[u8]) -> Self {
        Self {
            common: u32::from_le_bytes(b[0..4].try_into().unwrap()),
        }
    }
}

#[test]
fn large_directory_enumeration() {
    let tree = VfsTree::new();
    tree.mkdir("big");
    let total = 1043usize;
    let mut expected: Vec<String> = Vec::new();
    for i in 0..total {
        // Vary name lengths to exercise padding and record splitting.
        let pad = "x".repeat(i % 37);
        let name = format!("entry_{i:04}_{pad}");
        tree.write(&format!("big/{name}"), b"d");
        expected.push(name);
    }
    let mut kernel = tree.kernel();
    let big = put_cstr(&mut kernel, b"/big");
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[big, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    )
    .1;
    assert_ok(&st, 3);

    // getdirentries64 with a 4096-byte extended buffer across many calls.
    let buf = map_scratch(&mut kernel, 0x4000);
    let pos = map_scratch(&mut kernel, 0x4000);
    let mut names = Vec::new();
    let mut calls = 0u32;
    let mut last_position = 0u64;
    loop {
        calls += 1;
        assert!(calls < 500, "guard against loop");
        write_guest(&mut kernel, buf, &vec![0xAAu8; 4096]);
        let st = call_bsd(&mut kernel, SYS_GETDIRENTRIES64, &[3, buf, 4096, pos]).1;
        if st.carry() {
            panic!("getdirentries64 failed: {:?}", st);
        }
        let n = st.x[0] as usize;
        assert_eq!(read_u64_guest(&kernel, pos), last_position);
        let eof = read_u32_guest_k(&kernel, buf + 4092);
        if n == 0 {
            assert_eq!(eof, vabi::GETDIRENTRIES64_EOF);
            break;
        }
        let bytes = read_bytes_guest(&kernel, buf, n);
        let entries = parse_dirents(&bytes);
        assert!(!entries.is_empty());
        let mut prev_cookie = last_position;
        for (ino, cookie, dtype, name) in &entries {
            assert!(*cookie > prev_cookie, "cookies increase");
            prev_cookie = *cookie;
            assert!(*ino != 0);
            if name == "." || name == ".." {
                assert_eq!(*dtype, vabi::DT_DIR);
            } else {
                assert_eq!(*dtype, vabi::DT_REG);
                names.push(name.clone());
            }
        }
        last_position = prev_cookie;
        assert_eq!(last_position, (names.len() + 2) as u64);
        if eof & vabi::GETDIRENTRIES64_EOF != 0 {
            break;
        }
    }
    assert_eq!(names.len(), total);
    names.sort();
    let mut want = expected.clone();
    want.sort();
    assert_eq!(names, want);

    // Rewind and re-enumerate: identical set.
    let st = call_bsd(&mut kernel, SYS_LSEEK, &[3, 0, vabi::SEEK_SET as u64]).1;
    assert_ok(&st, 0);
    let mut names2 = Vec::new();
    for _ in 0..500 {
        write_guest(&mut kernel, buf, &vec![0u8; 4096]);
        let st = call_bsd(&mut kernel, SYS_GETDIRENTRIES64, &[3, buf, 4096, pos]).1;
        assert!(!st.carry());
        let n = st.x[0] as usize;
        if n == 0 {
            break;
        }
        for (_, _, _, name) in parse_dirents(&read_bytes_guest(&kernel, buf, n)) {
            if name != "." && name != ".." {
                names2.push(name);
            }
        }
    }
    assert_eq!(names2.len(), total);

    // getattrlistbulk(461) across many calls with a modest buffer.
    let st = call_bsd(&mut kernel, SYS_LSEEK, &[3, 0, vabi::SEEK_SET as u64]).1;
    assert_ok(&st, 0);
    let alist = map_scratch(&mut kernel, 0x4000);
    let out = map_scratch(&mut kernel, 0x4000);
    let common = attr::ATTR_CMN_NAME | attr::ATTR_CMN_RETURNED_ATTRS;
    write_attrlist(&mut kernel, alist, common, 0, 0, 0, 0);
    let mut bulk_names = Vec::new();
    let mut calls = 0u32;
    loop {
        calls += 1;
        assert!(calls < 1000, "guard against bulk loop");
        write_guest(&mut kernel, out, &vec![0xCCu8; 4096]);
        let st = call_bsd(&mut kernel, SYS_GETATTRLISTBULK, &[3, alist, out, 4096, 0]).1;
        if st.carry() {
            panic!("getattrlistbulk failed: {:?}", st);
        }
        let count = st.x[0] as usize;
        if count == 0 {
            break;
        }
        let bytes = read_bytes_guest(&kernel, out, 4096);
        let fetched = parse_bulk_names(&bytes, count);
        bulk_names.extend(fetched);
        // Cookie/offset advances by the number of raw entries consumed
        // (including "." and "..").
        let offset = call_bsd(&mut kernel, SYS_LSEEK, &[3, 0, vabi::SEEK_CUR as u64])
            .1
            .x[0];
        assert!(offset <= (total + 2) as u64);
    }
    assert_eq!(bulk_names.len(), total);
    bulk_names.sort();
    assert_eq!(bulk_names, want);

    // EOF stays EOF; rewinding restarts the stream.
    let st = call_bsd(&mut kernel, SYS_GETATTRLISTBULK, &[3, alist, out, 4096, 0]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_LSEEK, &[3, 0, vabi::SEEK_SET as u64]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_GETATTRLISTBULK, &[3, alist, out, 4096, 0]).1;
    assert!(!st.carry() && st.x[0] > 0);

    // A tiny buffer that cannot hold one record yields ERANGE.
    let st = call_bsd(&mut kernel, SYS_LSEEK, &[3, 0, vabi::SEEK_SET as u64]).1;
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_GETATTRLISTBULK, &[3, alist, out, 32, 0]).1;
    assert_err(&st, ERANGE);
    // Invalid attrlist (missing required attrs) is EINVAL.
    write_attrlist(&mut kernel, alist, attr::ATTR_CMN_NAME, 0, 0, 0, 0);
    let st = call_bsd(&mut kernel, SYS_GETATTRLISTBULK, &[3, alist, out, 4096, 0]).1;
    assert_err(&st, EINVAL);
}

fn read_u32_guest_k(kernel: &Kernel, addr: u64) -> u32 {
    kernel.memory.read_u32(addr).expect("mapped u32")
}

fn parse_dirents(bytes: &[u8]) -> Vec<(u64, u64, u8, String)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let rec = &bytes[off..];
        assert!(rec.len() >= 24);
        let ino = u64::from_le_bytes(rec[0..8].try_into().unwrap());
        let seekoff = u64::from_le_bytes(rec[8..16].try_into().unwrap());
        let reclen = u16::from_le_bytes([rec[16], rec[17]]) as usize;
        let namlen = u16::from_le_bytes([rec[18], rec[19]]) as usize;
        let dtype = rec[20];
        assert_eq!(reclen % 8, 0);
        assert!(reclen > 21 + namlen);
        assert!(reclen <= rec.len());
        assert_eq!(rec[21 + namlen], 0);
        let name = String::from_utf8(rec[21..21 + namlen].to_vec()).unwrap();
        out.push((ino, seekoff, dtype, name));
        off += reclen;
    }
    assert_eq!(off, bytes.len());
    out
}
