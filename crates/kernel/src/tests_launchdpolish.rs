//! Tests for launchd/launchctl polish: `/dev/fd` and stdio aliases,
//! synthetic virtual system files, `iopolicysys`, exclaves/map-with-linking
//! error shapes, `getlogin`, and a few launchd-probed sysctls.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::Vfs;
use macsandbox_vfs::abi as vabi;
use macsandbox_vfs::abi::{O_CLOEXEC, Stat64};

use crate::abi::*;
use crate::syscalls::iopolicy::*;
use crate::*;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct Scratch {
    root: PathBuf,
}

impl Scratch {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-kernel-launchdpolish-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create scratch root");
        Self { root }
    }

    fn write(&self, rel: &str, data: &[u8]) {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(&path, data).expect("write scratch file");
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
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

fn call_mach(kernel: &mut Kernel, trap: u32, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = (-(trap as i64)) as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    assert_eq!(kernel.handle_syscall(&mut state), SyscallOutcome::Continue);
    state
}

fn assert_ok(state: &GuestState, expected: u64) {
    assert!(!state.carry(), "expected success, got errno {}", state.x[0]);
    assert_eq!(state.x[0], expected);
    assert_eq!(state.x[1], 0);
}

fn assert_err(state: &GuestState, expected: u64) {
    assert!(
        state.carry(),
        "expected error {expected}, got success {}",
        state.x[0]
    );
    assert_eq!(state.x[0], expected);
    assert_eq!(state.x[1], 0);
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn put(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn put_cstr(kernel: &mut Kernel, s: &str) -> u64 {
    let addr = map_scratch(kernel, 0x1000);
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    put(kernel, addr, &bytes);
    addr
}

fn read_stat(kernel: &Kernel, addr: u64) -> Stat64 {
    let bytes = kernel
        .memory
        .read_bytes(addr, vabi::STAT64_SIZE)
        .expect("stat bytes");
    Stat64::decode(bytes).expect("decode stat64")
}

fn read_fd_all(kernel: &mut Kernel, fd: i32, cap: usize) -> Vec<u8> {
    let buf = map_scratch(kernel, cap);
    let mut out = Vec::new();
    let mut remaining = cap;
    while remaining > 0 {
        let want = remaining.min(256);
        let (_, state) = call_bsd(kernel, SYS_READ, &[fd as u64, buf, want as u64]);
        if state.carry() {
            panic!("read failed: errno {}", state.x[0]);
        }
        let n = state.x[0] as usize;
        if n == 0 {
            break;
        }
        out.extend_from_slice(kernel.memory.read_bytes(buf, n).expect("read bytes"));
        remaining -= n;
    }
    out
}

fn read_file(kernel: &mut Kernel, path: &str, cap: usize) -> Vec<u8> {
    let p = put_cstr(kernel, path);
    let (_, state) = call_bsd(kernel, SYS_OPEN, &[p, vabi::O_RDONLY as u64, 0]);
    assert!(!state.carry(), "open {path} failed: errno {}", state.x[0]);
    let fd = state.x[0] as i32;
    let data = read_fd_all(kernel, fd, cap);
    let (_, state) = call_bsd(kernel, SYS_CLOSE, &[fd as u64]);
    assert_ok(&state, 0);
    data
}

#[test]
fn synthetic_file_magic_and_terminfo_databases_are_readable() {
    let scratch = Scratch::new();
    let mut kernel = Kernel::with_vfs(Vfs::new(scratch.root.clone()));
    let magic = read_file(&mut kernel, "/usr/share/file/magic", 4096);
    assert!(magic.starts_with(b"# Clean-room"));
    let mgc = read_file(&mut kernel, "/usr/share/file/magic.mgc", 4096);
    assert!(mgc.starts_with(&[0x1c, 0x04, 0x1e]));
    let xterm = read_file(&mut kernel, "/usr/share/terminfo/78/xterm", 4096);
    assert_eq!(&xterm[..2], &[0x1a, 0x01]);
    let p = put_cstr(&mut kernel, "/usr/share/terminfo/64/dumb");
    let stbuf = map_scratch(&mut kernel, vabi::STAT64_SIZE);
    let (_, state) = call_bsd(&mut kernel, SYS_STAT64, &[p, stbuf]);
    assert_ok(&state, 0);
}

#[test]
fn dev_fd_duplicates_and_redirected_stdout_paths_work_through_kernel() {
    let scratch = Scratch::new();
    scratch.write("data.txt", b"hello world");
    let mut kernel = Kernel::with_vfs(Vfs::new(scratch.root.clone()));

    let data_path = put_cstr(&mut kernel, "/data.txt");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[data_path, (vabi::O_RDONLY | O_CLOEXEC) as u64, 0],
    );
    assert_ok(&state, 3);
    let src = 3;

    let fd_path = put_cstr(&mut kernel, "/dev/fd/3");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[fd_path, vabi::O_RDONLY as u64, 0],
    );
    assert_ok(&state, 4);
    let dup = 4;

    let buf = map_scratch(&mut kernel, 0x100);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[dup as u64, buf, 5]);
    assert_ok(&state, 5);
    assert_eq!(
        kernel.memory.read_bytes(buf, 5).unwrap().to_vec(),
        b"hello".to_vec()
    );
    // Shared file offset: fd 3 continues where the /dev/fd/4 read stopped.
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[src as u64, buf, 1]);
    assert_ok(&state, 1);
    assert_eq!(kernel.memory.read_bytes(buf, 1).unwrap().to_vec(), b" ".to_vec());

    let fd_flags = put_cstr(&mut kernel, "/dev/fd/3");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[fd_flags, vabi::O_WRONLY as u64, 0],
    );
    assert_err(&state, EACCES);
    let missing = put_cstr(&mut kernel, "/dev/fd/99");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[missing, vabi::O_RDONLY as u64, 0],
    );
    assert_err(&state, EBADF);

    // Path stat follows /dev/fd/3 and masks access bits from the backing OFD.
    let statbuf = map_scratch(&mut kernel, 0x200);
    let (_, state) = call_bsd(&mut kernel, SYS_STAT, &[fd_path, statbuf]);
    assert_ok(&state, 0);
    let st = read_stat(&kernel, statbuf);
    assert_eq!(st.st_mode & vabi::S_IFMT, vabi::S_IFREG);
    assert_eq!(st.st_mode & 0o222, 0);
    assert_eq!(st.st_mode & 0o111, 0);
    assert_eq!(st.st_size, 11);
    let (_, state) = call_bsd(&mut kernel, SYS_ACCESS, &[fd_path, vabi::R_OK as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_ACCESS, &[fd_path, vabi::W_OK as u64]);
    assert_err(&state, EACCES);

    // /dev/stdout after dup2(file, 1) resolves to the hidden backing OFD.
    let out_path = put_cstr(&mut kernel, "/tmp/out.txt");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[
            out_path,
            (vabi::O_WRONLY | vabi::O_CREAT | vabi::O_TRUNC) as u64,
            0o644,
        ],
    );
    assert!(!state.carry(), "create /tmp/out.txt: errno {}", state.x[0]);
    let out_fd = state.x[0] as i32;
    let (_, state) = call_bsd(&mut kernel, SYS_DUP2, &[out_fd as u64, 1]);
    assert_ok(&state, 1);

    let stdout_path = put_cstr(&mut kernel, "/dev/stdout");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[stdout_path, vabi::O_WRONLY as u64, 0],
    );
    assert!(!state.carry(), "open /dev/stdout: errno {}", state.x[0]);
    let stdout_fd = state.x[0] as i32;
    assert!(stdout_fd >= 3);
    let payload = map_scratch(&mut kernel, 0x100);
    put(&mut kernel, payload, b"redirected");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WRITE,
        &[stdout_fd as u64, payload, 10],
    );
    assert_ok(&state, 10);

    // Path stat on redirected /dev/stdout sees the backing overlay file.
    let (_, state) = call_bsd(&mut kernel, SYS_STAT, &[stdout_path, statbuf]);
    assert_ok(&state, 0);
    let st = read_stat(&kernel, statbuf);
    assert_eq!(st.st_mode & vabi::S_IFMT, vabi::S_IFREG);
    assert_eq!(st.st_size, 10);
    assert_eq!(st.st_mode & 0o444, 0);
    assert!(st.st_mode & 0o222 != 0);
    let (_, state) = call_bsd(&mut kernel, SYS_ACCESS, &[stdout_path, vabi::W_OK as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_ACCESS, &[stdout_path, vabi::R_OK as u64]);
    assert_err(&state, EACCES);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[stdout_path, vabi::O_RDONLY as u64, 0],
    );
    assert_err(&state, EACCES);

    // lstat/readlink still expose the alias symlink even with a redirection.
    let (_, state) = call_bsd(&mut kernel, SYS_LSTAT, &[stdout_path, statbuf]);
    assert_ok(&state, 0);
    assert_eq!(read_stat(&kernel, statbuf).st_mode & vabi::S_IFMT, vabi::S_IFLNK);
    let linkbuf = map_scratch(&mut kernel, 0x100);
    let (_, state) = call_bsd(&mut kernel, SYS_READLINK, &[stdout_path, linkbuf, 32]);
    assert_ok(&state, 4);
    assert_eq!(kernel.memory.read_bytes(linkbuf, 4).unwrap().to_vec(), b"fd/1".to_vec());

    // /dev/fd/1 is the same redirected console slot.
    let fd1_path = put_cstr(&mut kernel, "/dev/fd/1");
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[fd1_path, vabi::O_WRONLY as u64, 0]);
    assert!(!state.carry(), "open /dev/fd/1: errno {}", state.x[0]);
    let fd1_dup = state.x[0] as i32;
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[fd1_dup as u64, payload, 10]);
    assert_ok(&state, 10);

    // The overlay file received the redirected writes from offset 0..20.
    let content = read_file(&mut kernel, "/tmp/out.txt", 64);
    assert_eq!(content, b"redirectedredirected");

    // Unredirected console aliases create Stdio descriptors.
    let stdin_path = put_cstr(&mut kernel, "/dev/stdin");
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[stdin_path, vabi::O_RDONLY as u64, 0]);
    assert!(!state.carry(), "open /dev/stdin: errno {}", state.x[0]);
    let stdin_fd = state.x[0] as i32;
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT64, &[stdin_fd as u64, statbuf]);
    assert_ok(&state, 0);
    assert_eq!(read_stat(&kernel, statbuf).st_mode & vabi::S_IFMT, vabi::S_IFCHR);

    // /dev/fd directory listing includes the open descriptors.
    let devfd = put_cstr(&mut kernel, "/dev/fd");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[devfd, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    );
    assert!(!state.carry(), "open /dev/fd: errno {}", state.x[0]);
    let d = state.x[0] as i32;
    let dbuf = map_scratch(&mut kernel, 0x1000);
    let pos = map_scratch(&mut kernel, 8);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETDIRENTRIES64,
        &[d as u64, dbuf, 0x1000, pos],
    );
    assert!(!state.carry(), "getdirentries64: errno {}", state.x[0]);
    let bytes = kernel.memory.read_bytes(dbuf, state.x[0] as usize).unwrap();
    let text = String::from_utf8_lossy(bytes);
    for fd in [0, 1, 2, src, dup, out_fd, stdout_fd, fd1_dup, stdin_fd] {
        assert!(text.contains(&format!("{fd}\0")), "missing fd {fd}");
    }
}

#[test]
fn virtual_system_files_open_read_and_refuse_writes() {
    let scratch = Scratch::new();
    let mut kernel = Kernel::with_vfs(Vfs::without_tmp(scratch.root.clone()));

    let compat = "/System/Library/CoreServices/SystemVersionCompat.plist";
    let data = read_file(&mut kernel, compat, 4096);
    let text = String::from_utf8(data.clone()).unwrap();
    assert!(text.contains("<key>ProductVersion</key>"));
    assert!(text.contains("<string>10.16</string>"));
    let parsed = macsandbox_iokit::plist::parse(&data).expect("compat XML plist parses");
    let dict = parsed.as_dict().expect("compat root dictionary");
    assert_eq!(
        dict.get("ProductVersion").and_then(|v| v.as_str()),
        Some("10.16")
    );
    assert_eq!(
        dict.get("ProductName").and_then(|v| v.as_str()),
        Some("Mac OS X")
    );
    assert!(dict.get("ProductBuildVersion").is_some());
    let p = put_cstr(&mut kernel, compat);
    let statbuf = map_scratch(&mut kernel, 0x200);
    let (_, state) = call_bsd(&mut kernel, SYS_STAT64, &[p, statbuf]);
    assert_ok(&state, 0);
    let st = read_stat(&kernel, statbuf);
    assert_eq!(st.st_mode & vabi::S_IFMT, vabi::S_IFREG);
    assert_eq!(st.st_size as usize, data.len());
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[p, vabi::O_WRONLY as u64, 0]);
    assert_err(&state, EROFS);
    let (_, state) = call_bsd(&mut kernel, SYS_ACCESS, &[p, vabi::R_OK as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_ACCESS, &[p, vabi::W_OK as u64]);
    assert_err(&state, EACCES);

    let workload = "/System/Library/xpc/WorkloadProperties.plist";
    let workload_data = read_file(&mut kernel, workload, 4096);
    let text = String::from_utf8(workload_data.clone()).unwrap();
    assert!(text.contains("<plist version=\"1.0\">"));
    assert!(text.contains("</dict>"));
    let parsed = macsandbox_iokit::plist::parse(&workload_data).expect("workload XML plist parses");
    assert!(parsed.as_dict().is_some(), "workload root must be a dictionary");

    let sysctl = "/etc/sysctl.conf";
    let text = String::from_utf8(read_file(&mut kernel, sysctl, 1024)).unwrap();
    assert!(text.starts_with('#'));
    let p = put_cstr(&mut kernel, sysctl);
    let (_, state) = call_bsd(&mut kernel, SYS_STAT64, &[p, statbuf]);
    assert_ok(&state, 0);
    assert_eq!(read_stat(&kernel, statbuf).st_mode & vabi::S_IFMT, vabi::S_IFREG);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[p, (vabi::O_WRONLY | vabi::O_TRUNC) as u64, 0],
    );
    assert_err(&state, EROFS);
}

fn iopol_call(
    kernel: &mut Kernel,
    cmd: i32,
    scope: i32,
    iotype: i32,
    policy: i32,
) -> (GuestState, i32) {
    let buf = map_scratch(kernel, 0x100);
    let mut bytes = [0u8; 12];
    bytes[0..4].copy_from_slice(&scope.to_le_bytes());
    bytes[4..8].copy_from_slice(&iotype.to_le_bytes());
    bytes[8..12].copy_from_slice(&policy.to_le_bytes());
    put(kernel, buf, &bytes);
    let (_, state) = call_bsd(kernel, SYS_IOPOLICYSYS, &[cmd as u64, buf]);
    let out = kernel.memory.read_bytes(buf, 12).unwrap();
    let got = i32::from_le_bytes([out[8], out[9], out[10], out[11]]);
    (state, got)
}

#[test]
fn iopolicysys_validates_and_stores_process_and_thread_policies() {
    let mut kernel = Kernel::new();
    assert_eq!(kernel.euid, 501);

    let (state, got) = iopol_call(&mut kernel, IOPOL_CMD_GET, IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, 0);
    assert_ok(&state, 0);
    assert_eq!(got, 0);

    // XNU defaults: process dataless materialize is OFF (1); a thread with no
    // override reports DEFAULT (0, inherit process behavior).
    let (state, got) = iopol_call(
        &mut kernel,
        IOPOL_CMD_GET,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
        0,
    );
    assert_ok(&state, 0);
    assert_eq!(got, IOPOL_MATERIALIZE_DATALESS_FILES_OFF);
    let (state, got) = iopol_call(
        &mut kernel,
        IOPOL_CMD_GET,
        IOPOL_SCOPE_THREAD,
        IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
        0,
    );
    assert_ok(&state, 0);
    assert_eq!(got, IOPOL_MATERIALIZE_DATALESS_FILES_DEFAULT);
    let (state, _) = iopol_call(
        &mut kernel,
        IOPOL_CMD_SET,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
        IOPOL_MATERIALIZE_DATALESS_FILES_DEFAULT,
    );
    assert_ok(&state, 0);
    let (state, got) = iopol_call(
        &mut kernel,
        IOPOL_CMD_GET,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
        0,
    );
    assert_ok(&state, 0);
    assert_eq!(got, IOPOL_MATERIALIZE_DATALESS_FILES_OFF);

    let (state, _) = iopol_call(
        &mut kernel,
        IOPOL_CMD_SET,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_DISK,
        IOPOL_IMPORTANT,
    );
    assert_ok(&state, 0);
    let (state, got) = iopol_call(&mut kernel, IOPOL_CMD_GET, IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, 0);
    assert_ok(&state, 0);
    assert_eq!(got, IOPOL_IMPORTANT);

    // IOPOL_DEFAULT maps to IMPORTANT for process/thread scope.
    let (state, _) = iopol_call(
        &mut kernel,
        IOPOL_CMD_SET,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_DISK,
        IOPOL_DEFAULT,
    );
    assert_ok(&state, 0);
    let (_, got) = iopol_call(&mut kernel, IOPOL_CMD_GET, IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, 0);
    assert_eq!(got, IOPOL_IMPORTANT);

    let (state, _) = iopol_call(
        &mut kernel,
        IOPOL_CMD_SET,
        IOPOL_SCOPE_THREAD,
        IOPOL_TYPE_DISK,
        IOPOL_THROTTLE,
    );
    assert_ok(&state, 0);
    let (_, got) = iopol_call(&mut kernel, IOPOL_CMD_GET, IOPOL_SCOPE_THREAD, IOPOL_TYPE_DISK, 0);
    assert_eq!(got, IOPOL_THROTTLE);
    // Process policy is independent from the thread policy.
    let (_, got) = iopol_call(&mut kernel, IOPOL_CMD_GET, IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, 0);
    assert_eq!(got, IOPOL_IMPORTANT);

    let (state, _) = iopol_call(
        &mut kernel,
        IOPOL_CMD_SET,
        IOPOL_SCOPE_DARWIN_BG,
        IOPOL_TYPE_DISK,
        IOPOL_DEFAULT,
    );
    assert_ok(&state, 0);
    let (_, got) = iopol_call(&mut kernel, IOPOL_CMD_GET, IOPOL_SCOPE_DARWIN_BG, IOPOL_TYPE_DISK, 0);
    assert_eq!(got, IOPOL_UTILITY);
    let (state, _) = iopol_call(
        &mut kernel,
        IOPOL_CMD_SET,
        IOPOL_SCOPE_DARWIN_BG,
        IOPOL_TYPE_DISK,
        IOPOL_IMPORTANT,
    );
    assert_err(&state, EINVAL);

    // Validation errors.
    let (state, _) = iopol_call(&mut kernel, IOPOL_CMD_GET, 9, IOPOL_TYPE_DISK, 0);
    assert_err(&state, EINVAL);
    let (state, _) = iopol_call(&mut kernel, IOPOL_CMD_GET, IOPOL_SCOPE_PROCESS, 99, 0);
    assert_err(&state, EINVAL);
    let (state, _) = iopol_call(&mut kernel, 99, IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, 0);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_IOPOLICYSYS, &[IOPOL_CMD_GET as u64, 0]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_IOPOLICYSYS, &[IOPOL_CMD_GET as u64, 0x10]);
    assert_err(&state, EFAULT);

    // Non-root unprivileged types are readable, SET is EPERM.
    let (state, got) = iopol_call(
        &mut kernel,
        IOPOL_CMD_GET,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_HFS_CASE_SENSITIVITY,
        0,
    );
    assert_ok(&state, 0);
    assert_eq!(got, 0);
    let (state, _) = iopol_call(
        &mut kernel,
        IOPOL_CMD_SET,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_HFS_CASE_SENSITIVITY,
        1,
    );
    assert_err(&state, EPERM);

    // Unprivileged VFS policies work for ordinary users.
    let (state, _) = iopol_call(
        &mut kernel,
        IOPOL_CMD_SET,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_ATIME_UPDATES,
        1,
    );
    assert_ok(&state, 0);
    let (_, got) = iopol_call(
        &mut kernel,
        IOPOL_CMD_GET,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_ATIME_UPDATES,
        0,
    );
    assert_eq!(got, 1);
    let (state, _) = iopol_call(
        &mut kernel,
        IOPOL_CMD_SET,
        IOPOL_SCOPE_THREAD,
        IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
        2,
    );
    assert_ok(&state, 0);
    let (_, got) = iopol_call(
        &mut kernel,
        IOPOL_CMD_GET,
        IOPOL_SCOPE_THREAD,
        IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
        0,
    );
    assert_eq!(got, 2);
    let (state, _) = iopol_call(
        &mut kernel,
        IOPOL_CMD_SET,
        IOPOL_SCOPE_THREAD,
        IOPOL_TYPE_VFS_ATIME_UPDATES,
        9,
    );
    assert_err(&state, EINVAL);

    // Root/init may set privileged policies.
    kernel.euid = 0;
    let (state, _) = iopol_call(
        &mut kernel,
        IOPOL_CMD_SET,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_HFS_CASE_SENSITIVITY,
        1,
    );
    assert_ok(&state, 0);
    let (_, got) = iopol_call(
        &mut kernel,
        IOPOL_CMD_GET,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_HFS_CASE_SENSITIVITY,
        0,
    );
    assert_eq!(got, 1);
    let (state, _) = iopol_call(
        &mut kernel,
        IOPOL_CMD_SET,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_HFS_CASE_SENSITIVITY,
        9,
    );
    assert_err(&state, EINVAL);
    let (state, _) = iopol_call(
        &mut kernel,
        IOPOL_CMD_SET,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY,
        1,
    );
    assert_ok(&state, 0);
    let (_, got) = iopol_call(
        &mut kernel,
        IOPOL_CMD_GET,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY,
        0,
    );
    assert_eq!(got, 1);
    let (state, _) = iopol_call(
        &mut kernel,
        IOPOL_CMD_SET,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY,
        0,
    );
    assert_err(&state, EINVAL);
}

#[test]
fn map_with_linking_and_exclaves_return_clean_non_enosys_errors() {
    let mut kernel = Kernel::new();
    let regions = map_scratch(&mut kernel, 0x100);
    let blob = map_scratch(&mut kernel, 0x400);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MAP_WITH_LINKING_NP,
        &[regions, 1, blob, 0x200],
    );
    assert_err(&state, EINVAL);
    assert_eq!(kernel.unimplemented_total(), 0);
    assert!(
        !kernel
            .unimplemented_syscalls()
            .contains_key("map_with_linking_np")
    );

    // objc_bp_assist_cfg_np remains deliberately ENOSYS for libobjc fallback.
    let (_, state) = call_bsd(&mut kernel, SYS_OBJC_BP_ASSIST_CFG_NP, &[1, 2]);
    assert_err(&state, ENOSYS);
    assert_eq!(
        kernel.unimplemented_syscalls().get("objc_bp_assist_cfg_np"),
        Some(&1)
    );

    // Exclaves trap reports KERN_NOT_SUPPORTED without unimplemented noise.
    let mut k2 = Kernel::new();
    let state = call_mach(&mut k2, MACH_EXCLAVES_CTL, &[0, 0x0500_0000, 0, 0, 0, 0, 0, 0]);
    assert!(!state.carry());
    assert_eq!(state.x[0], KERN_NOT_SUPPORTED);
    assert_eq!(k2.unimplemented_total(), 0);
    assert!(!k2.unimplemented_syscalls().contains_key("_exclaves_ctl_trap"));
}

#[test]
fn getlogin_copies_zero_padded_session_name() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x1000);
    put(&mut kernel, buf, &[0xAA; 512]);
    // Unset login name yields zero bytes, not an error.
    let (_, state) = call_bsd(&mut kernel, SYS_GETLOGIN, &[buf, 8]);
    assert_ok(&state, 0);
    assert_eq!(kernel.memory.read_bytes(buf, 8).unwrap().to_vec(), vec![0u8; 8]);

    // Root may set the session login name (as launchd does).
    kernel.euid = 0;
    let name = put_cstr(&mut kernel, "root");
    let (_, state) = call_bsd(&mut kernel, SYS_SETLOGIN, &[name]);
    assert_ok(&state, 0);

    put(&mut kernel, buf, &[0xAA; 512]);
    let (_, state) = call_bsd(&mut kernel, SYS_GETLOGIN, &[buf, 8]);
    assert_ok(&state, 0);
    let bytes = kernel.memory.read_bytes(buf, 8).unwrap();
    assert_eq!(bytes.to_vec(), b"root\0\0\0\0".to_vec());

    // Shorter buffer truncates without requiring a NUL.
    let (_, state) = call_bsd(&mut kernel, SYS_GETLOGIN, &[buf, 2]);
    assert_ok(&state, 0);
    assert_eq!(kernel.memory.read_bytes(buf, 2).unwrap().to_vec(), b"ro".to_vec());

    // Length is clamped to MAXLOGNAME (256) and zero-padded.
    put(&mut kernel, buf, &[0xAA; 512]);
    let (_, state) = call_bsd(&mut kernel, SYS_GETLOGIN, &[buf, 1000]);
    assert_ok(&state, 0);
    let bytes = kernel.memory.read_bytes(buf, 300).unwrap();
    assert_eq!(&bytes[..4], b"root");
    assert!(bytes[4..256].iter().all(|&b| b == 0));
    assert!(bytes[256..300].iter().all(|&b| b == 0xAA));

    let (_, state) = call_bsd(&mut kernel, SYS_GETLOGIN, &[0, 8]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_GETLOGIN, &[buf, 0]);
    assert_ok(&state, 0);
}

fn sysctl_read(kernel: &mut Kernel, name: &str) -> Vec<u8> {
    let name_addr = map_scratch(kernel, 0x100);
    let mut nb = name.as_bytes().to_vec();
    nb.push(0);
    put(kernel, name_addr, &nb);
    let oldp = map_scratch(kernel, 0x1000);
    let oldlenp = map_scratch(kernel, 8);
    put(kernel, oldlenp, &0x1000u64.to_le_bytes());
    let (_, state) = call_bsd(
        kernel,
        SYS_SYSCTLBYNAME,
        &[name_addr, nb.len() as u64, oldp, oldlenp, 0, 0],
    );
    assert!(!state.carry(), "sysctl read {name}: errno {}", state.x[0]);
    let len = kernel.memory.read_u64(oldlenp).unwrap() as usize;
    kernel.memory.read_bytes(oldp, len).unwrap().to_vec()
}

#[test]
fn launchd_probed_sysctls_report_non_supporting_values() {
    let mut kernel = Kernel::new();
    assert_eq!(
        sysctl_read(&mut kernel, "hw.jetsam_properties_product_type"),
        b"VirtualMac2,1\0".to_vec()
    );
    assert_eq!(
        sysctl_read(&mut kernel, "kern.singleuser"),
        0i32.to_le_bytes()
    );
    assert_eq!(
        sysctl_read(&mut kernel, "kern.exclaves_status"),
        0xFFi32.to_le_bytes()
    );
    assert_eq!(
        sysctl_read(&mut kernel, "kern.exclaves_boot_stage"),
        (-1i32).to_le_bytes()
    );
    assert_eq!(
        sysctl_read(&mut kernel, "kern.exclaves_relaxed_requirements"),
        0u64.to_le_bytes()
    );
}
