//! Tests for launchd/launchctl bring-up fixes:
//! * `proc_info` PIDINFO flavors return the copied byte count (libdispatch's
//!   `PROC_PIDUNIQIDENTIFIERINFO` probe requires 56).
//! * `kevent_qos` with `KEVENT_FLAG_WORKQ` uses the shared default workqueue
//!   kqueue even when the descriptor argument is `-1`.
//! * `fsctl`/`ffsctl` validate their arguments and report `ENOTTY` for
//!   unsupported filesystem control requests (dyld's root-device probe).

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::sync::kqueue::KeventQos;
use crate::*;

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn put(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    assert_eq!(outcome, SyscallOutcome::Continue);
    state
}

fn assert_ok(state: &GuestState, expected: u64) {
    assert!(!state.carry(), "expected success, got error {}", state.x[0]);
    assert_eq!(state.x[0], expected);
}

fn assert_err(state: &GuestState, expected: u64) {
    assert!(
        state.carry(),
        "expected error {expected}, got {}",
        state.x[0]
    );
    assert_eq!(state.x[0], expected);
}

#[test]
fn proc_info_pidinfo_returns_copied_lengths() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/sbin/launchctl");
    let buf = map_scratch(&mut kernel, 0x4000);

    let state = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[2, 1000, PROC_PIDUNIQIDENTIFIERINFO as u64, 0, buf, 56],
    );
    assert_ok(&state, 56);
    let uniq = kernel.memory.read_bytes(buf, 56).unwrap();
    assert_eq!(&uniq[16..24], &1000u64.to_le_bytes());
    assert_eq!(&uniq[24..32], &1u64.to_le_bytes());
    assert_eq!(&uniq[32..36], &1i32.to_le_bytes());
    assert_eq!(&uniq[36..40], &1i32.to_le_bytes());

    let state = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[2, 0, PROC_PIDT_SHORTBSDINFO as u64, 0, buf, 64],
    );
    assert_ok(&state, 64);

    let state = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[2, 0, PROC_PIDTASKINFO as u64, 0, buf, 96],
    );
    assert_ok(&state, 96);

    // PROC_PIDT_BSDINFOWITHUNIQID (flavor 18), 192 bytes = 136 + 56.
    let state = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[2, 0, PROC_PIDT_BSDINFOWITHUNIQID as u64, 1, buf, 192],
    );
    assert_ok(&state, 192);
    assert_eq!(kernel.memory.read_u32(buf + 12).unwrap(), 1000);
    assert_eq!(kernel.memory.read_u32(buf + 100).unwrap(), 1000);
    let uuid = kernel.memory.read_bytes(buf + 136, 16).unwrap();
    assert!(uuid.iter().any(|&b| b != 0));
    assert_eq!(kernel.memory.read_u64(buf + 152).unwrap(), 1000);
    let state = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[2, 0, PROC_PIDT_BSDINFOWITHUNIQID as u64, 0, buf, 191],
    );
    assert_err(&state, ENOMEM);

    // PROC_PIDPATHINFO returns the copied path length including the NUL.
    let path_buf = map_scratch(&mut kernel, 0x4000);
    let state = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[2, 0, PROC_PIDPATHINFO as u64, 0, path_buf, 4096],
    );
    assert_ok(&state, "/sbin/launchctl".len() as u64 + 1);
    assert_eq!(
        kernel.memory.read_bytes(path_buf, 16).unwrap(),
        b"/sbin/launchctl\0"
    );

    // Short buffers keep their error behavior (and the returned length is
    // only exposed on success).
    let state = call_bsd(
        &mut kernel,
        SYS_PROC_INFO,
        &[2, 0, PROC_PIDUNIQIDENTIFIERINFO as u64, 0, buf, 55],
    );
    assert_err(&state, ENOMEM);
}

#[test]
fn kevent_qos_workq_with_minus_one_fd_succeeds() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/sbin/launchd");

    let kev = KeventQos {
        ident: 1,
        filter: EVFILT_USER,
        flags: EV_ADD | EV_CLEAR,
        data: -8,
        ..Default::default()
    };
    let change = map_scratch(&mut kernel, 0x4000);
    put(&mut kernel, change, &kev.encode_qos());

    // libdispatch's workqueue kevent setup: kevent_qos(-1, ..., WORKQ|IMMEDIATE).
    let state = call_bsd(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[
            0xffff_ffff,
            change,
            1,
            0,
            0,
            0,
            0,
            (KEVENT_FLAG_WORKQ | KEVENT_FLAG_IMMEDIATE) as u64,
        ],
    );
    assert_ok(&state, 0);

    // The shared workqueue kqueue now holds the user knote; a second
    // registration updates it rather than creating a separate queue.
    let state = call_bsd(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[
            0xffff_ffff,
            change,
            1,
            0,
            0,
            0,
            0,
            (KEVENT_FLAG_WORKQ | KEVENT_FLAG_IMMEDIATE | KEVENT_FLAG_ERROR_EVENTS) as u64,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(
        kernel
            .sync
            .kqueues
            .workq
            .as_ref()
            .unwrap()
            .borrow()
            .knotes
            .len(),
        1
    );
}

#[test]
fn setsid_and_pgroup_semantics() {
    let mut kernel = Kernel::new();
    kernel.set_process(1, 0, "/sbin/launchd");
    // launchd as pid 1 calls setsid at boot and exits on failure.
    let state = call_bsd(&mut kernel, SYS_SETSID, &[]);
    assert_ok(&state, 1);
    assert_eq!(kernel.pgid, 1);
    let state = call_bsd(&mut kernel, SYS_GETPGRP, &[]);
    assert_ok(&state, 1);
    let state = call_bsd(&mut kernel, SYS_GETPGID, &[0]);
    assert_ok(&state, 1);
    let state = call_bsd(&mut kernel, SYS_GETSID, &[0]);
    assert_ok(&state, 1);

    // setlogin requires root and records the session login name.
    kernel.euid = 501;
    let login = map_scratch(&mut kernel, 0x100);
    put(&mut kernel, login, b"root\0");
    let state = call_bsd(&mut kernel, SYS_SETLOGIN, &[login]);
    assert_err(&state, EPERM);
    kernel.euid = 0;
    let state = call_bsd(&mut kernel, SYS_SETLOGIN, &[login]);
    assert_ok(&state, 0);
    assert_eq!(kernel.login_name.as_deref(), Some("root"));

    // A non-init process-group leader gets the POSIX EPERM.
    let mut kernel = Kernel::new();
    let state = call_bsd(&mut kernel, SYS_SETSID, &[]);
    assert_err(&state, EPERM);

    // A process that is not a group leader gets a new session/group.
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/test");
    kernel.pgid = 1;
    let state = call_bsd(&mut kernel, SYS_SETSID, &[]);
    assert_ok(&state, 1000);
    assert_eq!(kernel.pgid, 1000);
    let state = call_bsd(&mut kernel, SYS_SETPGID, &[0, 0]);
    // A session leader cannot change its process group.
    assert_err(&state, EPERM);
    let state = call_bsd(&mut kernel, SYS_GETPGID, &[999]);
    assert_err(&state, ESRCH);
}

#[test]
fn dup2_redirects_and_restores_console_slots() {
    let mut kernel = Kernel::new();
    let vfs = macsandbox_vfs::Vfs::new(std::env::temp_dir());
    kernel.attach_vfs(vfs);
    let path = map_scratch(&mut kernel, 0x1000);
    put(&mut kernel, path, b"/dev/null\0");
    let stat = map_scratch(&mut kernel, 0x1000);

    // open("/dev/null") gets the first VFS descriptor (3).
    let state = call_bsd(&mut kernel, SYS_OPEN, &[path, 2, 0]);
    assert_ok(&state, 3);

    // dup2 a VFS descriptor onto stdout, then use stdout as a VFS fd.
    let state = call_bsd(&mut kernel, SYS_DUP2, &[3, 1]);
    assert_ok(&state, 1);
    let state = call_bsd(&mut kernel, SYS_FSTAT64, &[1, stat]);
    assert_ok(&state, 0);
    let st_bytes = kernel
        .memory
        .read_bytes(stat, macsandbox_vfs::abi::STAT64_SIZE)
        .unwrap();
    let st = macsandbox_vfs::abi::Stat64::decode(st_bytes).unwrap();
    assert_eq!(
        st.st_mode & macsandbox_vfs::abi::S_IFMT,
        macsandbox_vfs::abi::S_IFCHR
    );
    let data = map_scratch(&mut kernel, 0x100);
    put(&mut kernel, data, b"discarded");
    let state = call_bsd(&mut kernel, SYS_WRITE, &[1, data, 9]);
    assert_ok(&state, 9);

    // dup2 also works when duplicating a redirected console slot.
    let state = call_bsd(&mut kernel, SYS_DUP2, &[1, 2]);
    assert_ok(&state, 2);
    let state = call_bsd(&mut kernel, SYS_FSTAT64, &[2, stat]);
    assert_ok(&state, 0);

    // Closing a redirected slot releases the hidden VFS duplicate.
    let state = call_bsd(&mut kernel, SYS_CLOSE, &[1]);
    assert_ok(&state, 0);
    // Console -> console dup2 succeeds (shells use e.g. `2>&1`), installing
    // a hidden console-stream backing for the target slot.
    let state = call_bsd(&mut kernel, SYS_DUP2, &[0, 2]);
    assert_ok(&state, 2);
    assert!(kernel.stdio_redirect_backings()[2].is_some());
}

#[test]
fn fsctl_and_ffsctl_report_enotty_after_validation() {
    let mut kernel = Kernel::new();
    let path = map_scratch(&mut kernel, 0x1000);
    put(&mut kernel, path, b"/\0");
    let data = map_scratch(&mut kernel, 0x100);

    // dyld's root-device status probe passes a zero flags word; ENOTTY is an
    // accepted "status unavailable" result.
    let state = call_bsd(&mut kernel, SYS_FSCTL, &[path, 0x4008_4a6a, data, 0]);
    assert_err(&state, ENOTTY);

    // Null or unmapped paths still fail with EFAULT.
    let state = call_bsd(&mut kernel, SYS_FSCTL, &[0, 0x4008_4a6a, data, 0]);
    assert_err(&state, EFAULT);
    let state = call_bsd(&mut kernel, SYS_FSCTL, &[0x10, 0x4008_4a6a, data, 0]);
    assert_err(&state, EFAULT);

    // ffsctl checks fd validity before reporting ENOTTY.
    let state = call_bsd(&mut kernel, SYS_FFSCTL, &[1, 0x4008_4a6a, data, 0]);
    assert_err(&state, ENOTTY);
    let state = call_bsd(&mut kernel, SYS_FFSCTL, &[99, 0x4008_4a6a, data, 0]);
    assert_err(&state, EBADF);
}
