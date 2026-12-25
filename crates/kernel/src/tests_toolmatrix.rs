//! Tool-compatibility regression tests: console `dup`/`dup2`/`fcntl(F_DUPFD*)`
//! and shell redirection save/restore, plus `mkdir -p` EEXIST semantics on the
//! Data-volume root directories.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::Vfs;
use macsandbox_vfs::abi as vabi;

use crate::abi::*;
use crate::signals::{SIGALRM, SYS_SIGSUSPEND};
use crate::{Kernel, SyscallOutcome};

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
            "macsandbox-kernel-toolmatrix-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let base = root.join("base");
        let data = root.join("data");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        Self { root, base, data }
    }

    fn kernel(&self) -> Kernel {
        Kernel::with_vfs(Vfs::new_with_data(self.base.clone(), self.data.clone()))
    }
}

impl Drop for Fixture {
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

fn call(kernel: &mut Kernel, number: u16, args: &[u64]) -> GuestState {
    let (outcome, state) = call_bsd(kernel, number, args);
    assert_eq!(outcome, SyscallOutcome::Continue);
    state
}

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(
        !state.carry(),
        "expected success, got errno {} ({})",
        state.x[0],
        vabi::errno_name(state.x[0])
    );
    assert_eq!(state.x[0], expected_x0);
}

fn assert_err(state: &GuestState, expected_errno: u64) {
    assert!(
        state.carry(),
        "expected errno {expected_errno}, got success ({:#x})",
        state.x[0]
    );
    assert_eq!(state.x[0], expected_errno);
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn put_cstr(kernel: &mut Kernel, bytes: &[u8]) -> u64 {
    let addr = map_scratch(kernel, 0x4000);
    let mut data = bytes.to_vec();
    data.push(0);
    write_guest(kernel, addr, &data);
    addr
}

fn fcntl(kernel: &mut Kernel, fd: i32, cmd: i32, arg: u64) -> GuestState {
    call(kernel, SYS_FCNTL, &[fd as u64, cmd as u64, arg])
}

fn getpath(kernel: &mut Kernel, fd: i32) -> String {
    let buf = map_scratch(kernel, 0x400);
    write_guest(kernel, buf, &[0u8; 0x400]);
    let st = fcntl(kernel, fd, vabi::F_GETPATH, buf);
    assert_ok(&st, 0);
    let bytes = kernel.memory.read_bytes(buf, 0x400).expect("mapped path");
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..len]).into_owned()
}

#[test]
fn console_fcntl_dupfd_allocates_console_duplicates() {
    let fx = Fixture::new();
    let mut kernel = fx.kernel();

    // Bash saves stdout with fcntl(1, F_DUPFD_CLOEXEC, 10) before redirection.
    let st = fcntl(&mut kernel, 1, vabi::F_DUPFD_CLOEXEC, 10);
    assert_ok(&st, 10);
    let st = fcntl(&mut kernel, 10, vabi::F_GETFD, 0);
    assert_ok(&st, vabi::FD_CLOEXEC as u64);
    let st = fcntl(&mut kernel, 10, vabi::F_GETFL, 0);
    assert_ok(&st, vabi::O_WRONLY as u64);
    assert_eq!(getpath(&mut kernel, 10), "/dev/fd/1");

    // Plain F_DUPFD honors the requested minimum and clears FD_CLOEXEC.
    let st = fcntl(&mut kernel, 1, vabi::F_DUPFD, 5);
    assert_ok(&st, 5);
    let st = fcntl(&mut kernel, 5, vabi::F_GETFD, 0);
    assert_ok(&st, 0);
    assert_eq!(getpath(&mut kernel, 5), "/dev/fd/1");

    // stdin duplicates report the read-only console stream.
    let st = fcntl(&mut kernel, 0, vabi::F_DUPFD, 3);
    assert_ok(&st, 3);
    let st = fcntl(&mut kernel, 3, vabi::F_GETFL, 0);
    assert_ok(&st, vabi::O_RDONLY as u64);
    assert_eq!(getpath(&mut kernel, 3), "/dev/fd/0");

    for fd in [3i32, 5, 10] {
        let st = call(&mut kernel, SYS_CLOSE, &[fd as u64]);
        assert_ok(&st, 0);
    }

    // Invalid minimums and missing descriptors surface the expected errnos.
    let st = fcntl(&mut kernel, 1, vabi::F_DUPFD, u64::MAX);
    assert_err(&st, EINVAL);
    let st = fcntl(&mut kernel, 1, vabi::F_DUPFD, 2000);
    assert_err(&st, EINVAL);
    let st = fcntl(&mut kernel, 99, vabi::F_DUPFD, 10);
    assert_err(&st, EBADF);
}

#[test]
fn console_dup_and_dup2_duplicate_onto_vfs_descriptors() {
    let fx = Fixture::new();
    let mut kernel = fx.kernel();

    // dup() of a console slot allocates the lowest VFS descriptor.
    let st = call(&mut kernel, SYS_DUP, &[0]);
    assert_ok(&st, 3);
    assert_eq!(getpath(&mut kernel, 3), "/dev/fd/0");
    let st = fcntl(&mut kernel, 3, vabi::F_GETFL, 0);
    assert_ok(&st, vabi::O_RDONLY as u64);
    let st = call(&mut kernel, SYS_CLOSE, &[3]);
    assert_ok(&st, 0);

    // dup2(console_slot, target >= 3) installs a console duplicate at target.
    let st = call(&mut kernel, SYS_DUP2, &[1, 20]);
    assert_ok(&st, 20);
    assert_eq!(getpath(&mut kernel, 20), "/dev/fd/1");
    let st = fcntl(&mut kernel, 20, vabi::F_GETFL, 0);
    assert_ok(&st, vabi::O_WRONLY as u64);
    let st = call(&mut kernel, SYS_CLOSE, &[20]);
    assert_ok(&st, 0);

    // dup2 between two unredirected console slots installs a hidden backing
    // for the target slot and returns the target descriptor.
    let st = call(&mut kernel, SYS_DUP2, &[1, 2]);
    assert_ok(&st, 2);
    assert!(kernel.stdio_redirect_backings()[2].is_some());
}

#[test]
fn shell_redirection_save_redirect_and_restore_round_trip() {
    let fx = Fixture::new();
    let mut kernel = fx.kernel();

    // Save stdout the way bash does for `echo hi > /tmp/redir.txt`.
    let saved = {
        let st = fcntl(&mut kernel, 1, vabi::F_DUPFD_CLOEXEC, 10);
        assert_ok(&st, 10);
        10i32
    };

    let path = put_cstr(&mut kernel, b"/tmp/redir.txt");
    let st = call(
        &mut kernel,
        SYS_OPEN,
        &[
            path,
            (vabi::O_WRONLY | vabi::O_CREAT | vabi::O_TRUNC) as u64,
            0o644,
        ],
    );
    assert_ok(&st, 3);
    let file_fd = 3i32;

    // Redirect stdout to the file and write through slot 1.
    let st = call(&mut kernel, SYS_DUP2, &[file_fd as u64, 1]);
    assert_ok(&st, 1);
    // `/tmp` is the canonical `/private/tmp` Data-overlay path internally.
    assert_eq!(getpath(&mut kernel, 1), "/private/tmp/redir.txt");
    let st = fcntl(&mut kernel, 1, vabi::F_GETFL, 0);
    assert_ok(&st, vabi::O_WRONLY as u64);

    let msg = map_scratch(&mut kernel, 0x100);
    write_guest(&mut kernel, msg, b"redirected\n");
    let st = call(&mut kernel, SYS_WRITE, &[1, msg, 11]);
    assert_ok(&st, 11);

    // While stdout is redirected, F_DUPFD duplicates the redirected object,
    // not the original console slot.
    let st = fcntl(&mut kernel, 1, vabi::F_DUPFD, 30);
    assert_ok(&st, 30);
    assert_eq!(getpath(&mut kernel, 30), "/private/tmp/redir.txt");
    let st = call(&mut kernel, SYS_CLOSE, &[30]);
    assert_ok(&st, 0);

    // Close the original open file, restore saved stdout, then drop the save.
    let st = call(&mut kernel, SYS_CLOSE, &[file_fd as u64]);
    assert_ok(&st, 0);
    let st = call(&mut kernel, SYS_DUP2, &[saved as u64, 1]);
    assert_ok(&st, 1);
    assert_eq!(getpath(&mut kernel, 1), "/dev/fd/1");
    let st = fcntl(&mut kernel, 1, vabi::F_GETFL, 0);
    assert_ok(&st, vabi::O_WRONLY as u64);
    let st = call(&mut kernel, SYS_CLOSE, &[saved as u64]);
    assert_ok(&st, 0);

    let vfs = kernel.vfs.as_mut().expect("vfs attached");
    let rd = vfs
        .open("/tmp/redir.txt", vabi::O_RDONLY)
        .expect("open redir");
    let mut buf = [0u8; 32];
    let n = vfs.read(rd, &mut buf).expect("read redir");
    vfs.close(rd).unwrap();
    assert_eq!(&buf[..n], b"redirected\n");
}

#[test]
fn mkdir_on_existing_tmp_and_private_dirs_returns_eexist() {
    let fx = Fixture::new();
    let mut kernel = fx.kernel();

    // `mkdir -p /tmp/...` starts by calling mkdir("/tmp"), which must report
    // EEXIST (not EROFS) because the Data volume already provides /private/tmp.
    for path in ["/tmp", "/private/tmp", "/var", "/private", "/"] {
        let p = put_cstr(&mut kernel, path.as_bytes());
        let st = call(&mut kernel, SYS_MKDIR, &[p, 0o777]);
        assert!(
            st.carry() && st.x[0] == EEXIST,
            "mkdir({path}) expected EEXIST (17), got carry={} x0={}",
            st.carry(),
            st.x[0]
        );
    }

    let p = put_cstr(&mut kernel, b"/tmp/toolmatrix_dir");
    let st = call(&mut kernel, SYS_MKDIR, &[p, 0o777]);
    assert_ok(&st, 0);
    // Repeating the mkdir reports EEXIST.
    let st = call(&mut kernel, SYS_MKDIR, &[p, 0o777]);
    assert_err(&st, EEXIST);
    assert!(fx.data.join("private/tmp/toolmatrix_dir").is_dir());

    let p = put_cstr(&mut kernel, b"/tmp/toolmatrix_dir/sub");
    let st = call(&mut kernel, SYS_MKDIR, &[p, 0o777]);
    assert_ok(&st, 0);
    assert!(fx.data.join("private/tmp/toolmatrix_dir/sub").is_dir());

    // Non-Data top-level paths remain read-only.
    let p = put_cstr(&mut kernel, b"/newtop");
    let st = call(&mut kernel, SYS_MKDIR, &[p, 0o777]);
    assert_err(&st, EROFS);
}

fn put_itimerval(kernel: &mut Kernel, interval_us: u64, value_us: u64) -> u64 {
    let addr = map_scratch(kernel, 0x100);
    let mut bytes = [0u8; 32];
    encode_tv(&mut bytes[0..16], interval_us);
    encode_tv(&mut bytes[16..32], value_us);
    write_guest(kernel, addr, &bytes);
    addr
}

fn encode_tv(out: &mut [u8], usec_total: u64) {
    let sec = (usec_total / 1_000_000) as i64;
    let usec = (usec_total % 1_000_000) as i32;
    out[0..8].copy_from_slice(&sec.to_le_bytes());
    out[8..12].copy_from_slice(&usec.to_le_bytes());
    out[12..16].fill(0);
}

fn read_itimerval(kernel: &Kernel, addr: u64) -> (i64, i32, i64, i32) {
    let b = kernel.memory.read_bytes(addr, 32).unwrap();
    let isec = i64::from_le_bytes(b[0..8].try_into().unwrap());
    let iusec = i32::from_le_bytes(b[8..12].try_into().unwrap());
    let vsec = i64::from_le_bytes(b[16..24].try_into().unwrap());
    let vusec = i32::from_le_bytes(b[24..28].try_into().unwrap());
    (isec, iusec, vsec, vusec)
}

#[test]
fn setitimer_and_getitimer_real_timer_lifecycle() {
    let mut kernel = Kernel::new();
    let cur = map_scratch(&mut kernel, 0x100);
    let old = map_scratch(&mut kernel, 0x100);

    // Arm a 200 ms one-shot ITIMER_REAL.
    let set = put_itimerval(&mut kernel, 0, 200_000);
    let st = call(&mut kernel, SYS_SETITIMER, &[0, set, old]);
    assert_ok(&st, 0);
    let (isec, iusec, vsec, vusec) = read_itimerval(&kernel, old);
    assert_eq!((isec, iusec, vsec, vusec), (0, 0, 0, 0));

    let st = call(&mut kernel, SYS_GETITIMER, &[0, cur]);
    assert_ok(&st, 0);
    let (isec, iusec, vsec, vusec) = read_itimerval(&kernel, cur);
    assert_eq!((isec, iusec), (0, 0));
    assert_eq!(vsec, 0);
    assert!((1..=200_000).contains(&vusec), "remaining usec {vusec}");

    // Advancing past the deadline posts SIGALRM and disarms the one-shot.
    kernel.advance_time_ns(250_000_000);
    let st = call(&mut kernel, SYS_GETITIMER, &[0, cur]);
    assert_ok(&st, 0);
    let (_, _, vsec, vusec) = read_itimerval(&kernel, cur);
    assert_eq!((vsec, vusec), (0, 0));
    assert!(kernel.signals.is_pending(SIGALRM));

    // Re-arming with a 100 ms interval keeps it periodic.
    let set = put_itimerval(&mut kernel, 100_000, 100_000);
    let st = call(&mut kernel, SYS_SETITIMER, &[0, set, 0]);
    assert_ok(&st, 0);
    kernel.advance_time_ns(350_000_000);
    let st = call(&mut kernel, SYS_GETITIMER, &[0, cur]);
    assert_ok(&st, 0);
    let (isec, iusec, vsec, vusec) = read_itimerval(&kernel, cur);
    assert_eq!((isec, iusec), (0, 100_000));
    assert_eq!(vsec, 0);
    assert!((1..=100_000).contains(&vusec), "remaining usec {vusec}");

    // Setting a zero value disarms the timer.
    let zero = put_itimerval(&mut kernel, 0, 0);
    let st = call(&mut kernel, SYS_SETITIMER, &[0, zero, 0]);
    assert_ok(&st, 0);
    let st = call(&mut kernel, SYS_GETITIMER, &[0, cur]);
    assert_ok(&st, 0);
    assert_eq!(read_itimerval(&kernel, cur), (0, 0, 0, 0));

    // Argument validation.
    let st = call(&mut kernel, SYS_SETITIMER, &[3, set, 0]);
    assert_err(&st, EINVAL);
    let st = call(&mut kernel, SYS_GETITIMER, &[3, cur]);
    assert_err(&st, EINVAL);
    let st = call(&mut kernel, SYS_SETITIMER, &[0, 0, 0]);
    assert_err(&st, EFAULT);
    let st = call(&mut kernel, SYS_GETITIMER, &[0, 0]);
    assert_err(&st, EFAULT);
    let bad = map_scratch(&mut kernel, 0x100);
    let mut bad_bytes = [0u8; 32];
    encode_tv(&mut bad_bytes[0..16], 0);
    bad_bytes[16..24].copy_from_slice(&0i64.to_le_bytes());
    bad_bytes[24..28].copy_from_slice(&1_000_000i32.to_le_bytes());
    write_guest(&mut kernel, bad, &bad_bytes);
    let st = call(&mut kernel, SYS_SETITIMER, &[0, bad, 0]);
    assert_err(&st, EINVAL);
}

#[test]
fn real_timer_wakes_blocked_sigsuspend_with_eintr() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let set = put_itimerval(&mut kernel, 0, 100_000);
    let st = call(&mut kernel, SYS_SETITIMER, &[0, set, 0]);
    assert_ok(&st, 0);

    let mut state = GuestState::default();
    state.x[16] = SYS_SIGSUSPEND as u64;
    state.x[0] = 0;
    let outcome = kernel.handle_syscall(&mut state);
    let SyscallOutcome::Blocked(info) = outcome else {
        panic!("sigsuspend should block: {outcome:?}");
    };
    let deadline = info
        .deadline_ns
        .expect("blocked wait must inherit the timer deadline");

    kernel.poll_waits_at(deadline);
    assert!(kernel.has_ready_wait(1));
    assert!(kernel.resume_blocked_thread(1, &mut state).is_some());
    assert!(state.carry());
    assert_eq!(state.x[0], EINTR);
    assert!(kernel.signals.is_pending(SIGALRM));
    assert_eq!(kernel.signals.sigsuspend_old_mask, Some(0));
}

#[test]
fn exec_resets_pthread_registration_for_new_image() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/sh");
    kernel.threads.registration.registered = true;
    kernel.threads.registration.dispatchqueue_offset = 0x40;
    kernel.thread.pthread_registered = true;
    kernel
        .exec_current_process(crate::ExecRequest {
            pid: 1000,
            path: "/bin/ls".to_string(),
            argv: vec!["/bin/ls".to_string()],
            env: Vec::new(),
            attrs: crate::SpawnAttributes::default(),
            file_actions: Vec::new(),
            replace_current: true,
        })
        .expect("exec reset");
    assert!(!kernel.threads.registration.registered);
    assert_eq!(kernel.threads.registration.dispatchqueue_offset, 0);
    assert!(!kernel.thread.pthread_registered);
    let mut state = GuestState::default();
    state.x[16] = SYS_BSDTHREAD_REGISTER as u64;
    state.x[0] = 0x1000_1000;
    state.x[1] = 0x1000_2000;
    let outcome = kernel.handle_syscall(&mut state);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(!state.carry());
    assert_eq!(state.x[0], 0);
    assert!(kernel.threads.registration.registered);
}
