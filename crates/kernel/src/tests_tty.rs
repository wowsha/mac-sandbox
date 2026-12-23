//! Kernel TTY subsystem tests: termios ioctls, canonical/raw line discipline,
//! echo, signal characters, winsize, controlling terminal/job-control data,
//! poll/select/kevent readiness and non-blocking reads.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::Vfs;
use macsandbox_vfs::abi as vabi;

use crate::abi::*;
use crate::signals::{SIGINT, SIGQUIT, SIGTSTP, SIGWINCH};
use crate::sync::kqueue::KeventQos;
use crate::tty::*;
use crate::{Kernel, SyscallOutcome};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

/// Shared in-memory backend adapter: the test keeps a handle to feed input
/// and read output while the kernel owns the `Tty`.
struct SharedBackendAdapter(Rc<RefCell<MemoryTtyBackend>>);

impl TtyBackend for SharedBackendAdapter {
    fn is_console(&self) -> bool {
        self.0.borrow().is_console()
    }
    fn poll_input(&mut self) -> bool {
        self.0.borrow_mut().poll_input()
    }
    fn read_input(&mut self, block: bool) -> TtyInput {
        self.0.borrow_mut().read_input(block)
    }
    fn wait_input(&mut self, _timeout: Option<std::time::Duration>) -> bool {
        self.0.borrow_mut().poll_input()
    }
    fn write_output(&mut self, data: &[u8], is_stderr: bool) -> Result<(), u64> {
        self.0.borrow_mut().write_output(data, is_stderr)
    }
    fn window_size(&mut self) -> Winsize {
        self.0.borrow_mut().window_size()
    }
}

struct TtyFixture {
    kernel: Kernel,
    backend: Rc<RefCell<MemoryTtyBackend>>,
    root: PathBuf,
}

impl TtyFixture {
    fn new() -> Self {
        Self::with_window(24, 80)
    }

    fn with_window(rows: u16, cols: u16) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-kernel-tty-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let mut kernel = Kernel::with_vfs(Vfs::new(root.clone()));
        let backend = Rc::new(RefCell::new(
            MemoryTtyBackend::new()
                .with_console(true)
                .with_window(rows, cols),
        ));
        assert!(kernel.attach_tty_backend(Box::new(SharedBackendAdapter(backend.clone()))));
        Self {
            kernel,
            backend,
            root,
        }
    }

    fn push(&self, bytes: &[u8]) {
        self.backend.borrow_mut().push_input(bytes);
    }

    fn output(&self) -> Vec<u8> {
        self.backend.borrow().output().to_vec()
    }

    fn clear_output(&self) {
        self.backend.borrow_mut().clear_output();
    }

    fn raw_termios(&self) -> Termios {
        let mut t = Termios::default_tty();
        t.c_iflag &= !(ICRNL | IXON);
        t.c_oflag &= !OPOST;
        t.c_lflag &= !(ICANON | ECHO | ISIG | IEXTEN);
        t.c_cc[VMIN] = 1;
        t.c_cc[VTIME] = 0;
        t
    }

    fn set_termios(&mut self, termios: Termios) {
        let buf = map_scratch(&mut self.kernel, 0x200);
        write_guest(&mut self.kernel, buf, &termios.encode());
        let st = call_bsd(&mut self.kernel, SYS_IOCTL, &[0, TIOCSETA, buf]);
        assert_ok(&st, 0);
    }
}

impl Drop for TtyFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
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
    assert!(
        !state.carry(),
        "expected success {expected}, got errno {}",
        state.x[0]
    );
    assert_eq!(state.x[0], expected);
}

fn assert_err(state: &GuestState, expected: u64) {
    assert!(
        state.carry(),
        "expected errno {expected}, got success {}",
        state.x[0]
    );
    assert_eq!(state.x[0], expected);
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

fn open_path(kernel: &mut Kernel, path: &[u8], flags: i32) -> GuestState {
    let p = put_cstr(kernel, path);
    let st = call_bsd(kernel, SYS_OPEN, &[p, flags as u64, 0]);
    kernel.memory.unmap(p, 0x4000).unwrap();
    st
}

#[test]
fn termios_get_set_winsize_and_isatty() {
    let mut fx = TtyFixture::with_window(40, 120);
    let tbuf = map_scratch(&mut fx.kernel, 0x200);
    let wbuf = map_scratch(&mut fx.kernel, 0x100);

    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, TIOCGETA, tbuf]);
    assert_ok(&st, 0);
    let t = Termios::decode(&read_bytes_guest(&fx.kernel, tbuf, 72)).unwrap();
    assert_eq!(t, Termios::default_tty());
    assert_ne!(t.c_lflag & ICANON, 0);
    assert_ne!(t.c_lflag & ECHO, 0);
    assert_ne!(t.c_lflag & ISIG, 0);
    assert_eq!(t.c_cc[VINTR], 0x03);
    assert_eq!(t.c_cc[VERASE], 0x7f);
    assert_eq!(t.c_cc[VMIN], 1);

    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, TIOCGWINSZ, wbuf]);
    assert_ok(&st, 0);
    let ws = Winsize::decode(&read_bytes_guest(&fx.kernel, wbuf, 8)).unwrap();
    assert_eq!((ws.ws_row, ws.ws_col), (40, 120));

    // TIOCSETA round-trip with modified flags.
    let mut new = Termios::default_tty();
    new.c_lflag &= !ECHO;
    new.c_iflag &= !ICRNL;
    new.c_cc[VERASE] = 0x08;
    write_guest(&mut fx.kernel, tbuf, &new.encode());
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, TIOCSETA, tbuf]);
    assert_ok(&st, 0);
    write_guest(&mut fx.kernel, tbuf, &[0u8; 72]);
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, TIOCGETA, tbuf]);
    assert_ok(&st, 0);
    let got = Termios::decode(&read_bytes_guest(&fx.kernel, tbuf, 72)).unwrap();
    assert_eq!(got.c_lflag & ECHO, 0);
    assert_eq!(got.c_iflag & ICRNL, 0);
    assert_eq!(got.c_cc[VERASE], 0x08);

    // TIOCSETD rejects non-TTYDISC, TIOCGETD reports 0.
    write_guest(&mut fx.kernel, tbuf, &0i32.to_le_bytes());
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, TIOCGETD, tbuf]);
    assert_ok(&st, 0);
    write_guest(&mut fx.kernel, tbuf, &1i32.to_le_bytes());
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, TIOCSETD, tbuf]);
    assert_err(&st, ENXIO);

    // Without an attached tty, isatty/TIOCGETA stays ENOTTY (CI behavior).
    let mut plain = Kernel::with_vfs(Vfs::new(fx.root.clone()));
    let pbuf = map_scratch(&mut plain, 0x200);
    let st = call_bsd(&mut plain, SYS_IOCTL, &[0, TIOCGETA, pbuf]);
    assert_err(&st, ENOTTY);
    let st = call_bsd(&mut plain, SYS_IOCTL, &[1, TIOCGWINSZ, pbuf]);
    assert_err(&st, ENOTTY);
}

#[test]
fn canonical_line_editing_echo_eof_and_nonblocking() {
    let mut fx = TtyFixture::new();
    let buf = map_scratch(&mut fx.kernel, 0x200);

    // Type "abx", backspace (VERASE=0x7f) to erase 'x', then "c\r".
    // CR maps to NL via ICRNL. Echo shows the erased char and the line.
    fx.push(b"abx\x7fc\r");
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_ok(&st, 4);
    assert_eq!(read_bytes_guest(&fx.kernel, buf, 4), b"abc\n");
    assert_eq!(fx.output(), b"abx\x08 \x08c\r\n");

    // VKILL (^U) clears the whole partial line; ECHOE/ECHOKE rubs it out.
    fx.clear_output();
    fx.push(b"junk\x15ok\r");
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_ok(&st, 3);
    assert_eq!(read_bytes_guest(&fx.kernel, buf, 3), b"ok\n");
    let out = fx.output();
    assert!(out.ends_with(b"ok\r\n"));
    assert!(out.windows(2).any(|w| w == b"ju"));

    // VWERASE (^W) removes the last word.
    fx.clear_output();
    fx.push(b"foo bar\x17\r");
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_ok(&st, 5);
    assert_eq!(read_bytes_guest(&fx.kernel, buf, 5), b"foo \n");

    // Partial line is not readable; O_NONBLOCK returns EAGAIN.
    fx.clear_output();
    fx.push(b"par");
    let one = map_scratch(&mut fx.kernel, 0x100);
    write_guest(&mut fx.kernel, one, &1i32.to_le_bytes());
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, FIONBIO, one]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut fx.kernel, SYS_FCNTL, &[0, vabi::F_GETFL as u64, 0]);
    assert_ok(&st, (vabi::O_RDONLY | vabi::O_NONBLOCK) as u64);
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_err(&st, EAGAIN);
    fx.push(b"\n");
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_ok(&st, 4);
    assert_eq!(read_bytes_guest(&fx.kernel, buf, 4), b"par\n");
    write_guest(&mut fx.kernel, one, &0i32.to_le_bytes());
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, FIONBIO, one]);
    assert_ok(&st, 0);

    // Ctrl-D on an empty line returns 0 once, then nonblocking read EAGAIN.
    fx.push(b"\x04");
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_ok(&st, 0);
    write_guest(&mut fx.kernel, one, &1i32.to_le_bytes());
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, FIONBIO, one]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_err(&st, EAGAIN);
    write_guest(&mut fx.kernel, one, &0i32.to_le_bytes());
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, FIONBIO, one]);
    assert_ok(&st, 0);

    // Ctrl-D after partial text makes the partial line readable without NL.
    fx.push(b"abc\x04");
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_ok(&st, 3);
    assert_eq!(read_bytes_guest(&fx.kernel, buf, 3), b"abc");

    // Ctrl-D is echoed as ^D with the cursor moved back (XNU ttyecho).
    fx.clear_output();
    fx.push(b"\x04");
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_ok(&st, 0);
    assert!(fx.output().starts_with(b"^D\x08\x08"));
}

#[test]
fn raw_mode_passthrough_escapes_and_output_processing() {
    let mut fx = TtyFixture::new();
    let buf = map_scratch(&mut fx.kernel, 0x200);
    fx.set_termios(fx.raw_termios());

    // ANSI escape sequence, ^C (literal in raw mode), UTF-8 bytes pass
    // through unchanged with no echo and no signal.
    fx.push(b"\x1b[A\x03\xc3\xa9");
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_ok(&st, 6);
    assert_eq!(read_bytes_guest(&fx.kernel, buf, 6), b"\x1b[A\x03\xc3\xa9");
    assert!(fx.output().is_empty());
    assert!(!fx.kernel.signals.is_pending(SIGINT));

    // OPOST cleared by raw mode: newlines are not expanded to CRLF.
    let msg = map_scratch(&mut fx.kernel, 0x100);
    write_guest(&mut fx.kernel, msg, b"a\nb");
    let st = call_bsd(&mut fx.kernel, SYS_WRITE, &[1, msg, 3]);
    assert_ok(&st, 3);
    assert_eq!(fx.output(), b"a\nb");

    // Restore default termios: OPOST|ONLCR maps NL -> CRNL on output.
    fx.set_termios(Termios::default_tty());
    fx.clear_output();
    let st = call_bsd(&mut fx.kernel, SYS_WRITE, &[1, msg, 3]);
    assert_ok(&st, 3);
    assert_eq!(fx.output(), b"a\r\nb");

    // stderr goes to the stderr stream of the backend.
    let st = call_bsd(&mut fx.kernel, SYS_WRITE, &[2, msg, 3]);
    assert_ok(&st, 3);
    assert_eq!(fx.backend.borrow().stderr_output(), b"a\r\nb");

    // Write to fd0 (read-only tty in our synthetic console) is EBADF.
    let st = call_bsd(&mut fx.kernel, SYS_WRITE, &[0, msg, 1]);
    assert_err(&st, EBADF);
}

#[test]
fn signal_chars_post_to_foreground_pgrp_and_flush() {
    let mut fx = TtyFixture::new();
    let buf = map_scratch(&mut fx.kernel, 0x200);

    // Ctrl-C in canonical mode flushes "abc", echoes ^C, and interrupts with
    // SIGINT pending for the current (foreground) process group.
    fx.push(b"abc\x03");
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_err(&st, EINTR);
    assert!(fx.kernel.signals.is_pending(SIGINT));
    // Flush: no "abc" line remains readable.
    let one = map_scratch(&mut fx.kernel, 0x100);
    write_guest(&mut fx.kernel, one, &1i32.to_le_bytes());
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, FIONBIO, one]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_err(&st, EAGAIN);
    write_guest(&mut fx.kernel, one, &0i32.to_le_bytes());
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, FIONBIO, one]);
    assert_ok(&st, 0);
    assert!(fx.output().windows(2).any(|w| w == b"^C"));

    // Consume SIGINT and check SIGQUIT / SIGTSTP.
    fx.kernel.signals.consume_pending(SIGINT);
    fx.push(b"\x1c");
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_err(&st, EINTR);
    assert!(fx.kernel.signals.is_pending(SIGQUIT));
    fx.kernel.signals.consume_pending(SIGQUIT);
    fx.push(b"\x1a");
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_err(&st, EINTR);
    assert!(fx.kernel.signals.is_pending(SIGTSTP));
    fx.kernel.signals.consume_pending(SIGTSTP);

    // Background pgrp read posts SIGTTIN and fails with EINTR.
    fx.kernel.tty.as_mut().unwrap().fg_pgid = 4242;
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_err(&st, EINTR);
    assert!(fx.kernel.signals.is_pending(crate::signals::SIGTTIN));
    fx.kernel.signals.consume_pending(crate::signals::SIGTTIN);

    // With TOSTOP, background writes post SIGTTOU and fail with EINTR.
    fx.kernel.tty.as_mut().unwrap().termios.c_lflag |= TOSTOP;
    let msg = map_scratch(&mut fx.kernel, 0x100);
    write_guest(&mut fx.kernel, msg, b"x");
    let st = call_bsd(&mut fx.kernel, SYS_WRITE, &[1, msg, 1]);
    assert_err(&st, EINTR);
    assert!(fx.kernel.signals.is_pending(crate::signals::SIGTTOU));
}

#[test]
fn winsize_pgrp_controlling_tty_and_dev_tty() {
    let mut fx = TtyFixture::with_window(30, 100);
    let wbuf = map_scratch(&mut fx.kernel, 0x100);
    let ibuf = map_scratch(&mut fx.kernel, 0x100);
    let out = map_scratch(&mut fx.kernel, 0x100);

    // TIOCSWINSZ updates the size and sends SIGWINCH to the foreground pgrp.
    // SIGWINCH is default-ignored, so install a caught handler to observe it.
    fx.kernel
        .signals
        .set_action(
            SIGWINCH,
            crate::signals::SigAction::sanitized(0x1234_5678, 0, 0, 0),
        )
        .unwrap();
    let ws = Winsize {
        ws_row: 50,
        ws_col: 132,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    write_guest(&mut fx.kernel, wbuf, &ws.encode());
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, TIOCSWINSZ, wbuf]);
    assert_ok(&st, 0);
    assert!(fx.kernel.signals.is_pending(SIGWINCH));
    fx.kernel.signals.consume_pending(SIGWINCH);
    write_guest(&mut fx.kernel, wbuf, &[0u8; 8]);
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, TIOCGWINSZ, wbuf]);
    assert_ok(&st, 0);
    let got = Winsize::decode(&read_bytes_guest(&fx.kernel, wbuf, 8)).unwrap();
    assert_eq!((got.ws_row, got.ws_col), (50, 132));

    // TIOCGPGRP / TIOCSPGRP on the controlling tty.
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, TIOCGPGRP, ibuf]);
    assert_ok(&st, 0);
    assert_eq!(kernel_i32(&fx.kernel, ibuf), 1000);
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, TIOCSPGRP, ibuf]);
    assert_ok(&st, 0);
    write_guest(&mut fx.kernel, ibuf, &7777i32.to_le_bytes());
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, TIOCSPGRP, ibuf]);
    assert_err(&st, EINVAL);

    // /dev/tty opens the controlling terminal (fd 3) and behaves as a tty.
    let st = open_path(&mut fx.kernel, b"/dev/tty", vabi::O_RDWR);
    assert_ok(&st, 3);
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[3, TIOCGWINSZ, wbuf]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut fx.kernel, SYS_WRITE, &[3, out, 0]);
    assert_ok(&st, 0);
    write_guest(&mut fx.kernel, out, b"hi");
    let st = call_bsd(&mut fx.kernel, SYS_WRITE, &[3, out, 2]);
    assert_ok(&st, 2);
    assert_eq!(fx.output(), b"hi");

    // fcntl on the tty fd: F_GETPATH, F_DUPFD, F_GETFD and fstat char device.
    let pbuf = map_scratch(&mut fx.kernel, 0x200);
    let st = call_bsd(
        &mut fx.kernel,
        SYS_FCNTL,
        &[3, vabi::F_GETPATH as u64, pbuf],
    );
    assert_ok(&st, 0);
    assert_eq!(&read_bytes_guest(&fx.kernel, pbuf, 9), b"/dev/tty\0");
    let st = call_bsd(
        &mut fx.kernel,
        SYS_FCNTL,
        &[3, vabi::F_DUPFD_CLOEXEC as u64, 10],
    );
    assert_ok(&st, 10);
    let st = call_bsd(&mut fx.kernel, SYS_FCNTL, &[10, vabi::F_GETFD as u64, 0]);
    assert_ok(&st, vabi::FD_CLOEXEC as u64);
    let st = call_bsd(&mut fx.kernel, SYS_CLOSE, &[10]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut fx.kernel, SYS_FSTAT64, &[3, pbuf]);
    assert_ok(&st, 0);
    let stat_bytes = read_bytes_guest(&fx.kernel, pbuf, 144);
    let st64 = vabi::Stat64::decode(&stat_bytes).unwrap();
    assert_eq!(st64.st_mode & vabi::S_IFMT, vabi::S_IFCHR);

    // TIOCNOTTY detaches the controlling tty; /dev/tty then ENXIO, and
    // TIOCSCTTY reacquires it for the session leader.
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, TIOCNOTTY, 0]);
    assert_ok(&st, 0);
    assert!(!fx.kernel.tty_controlling_current());
    let st = open_path(&mut fx.kernel, b"/dev/tty", vabi::O_RDWR);
    assert_err(&st, ENXIO);
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, TIOCGPGRP, ibuf]);
    assert_err(&st, ENOTTY);
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, TIOCSCTTY, 0]);
    assert_ok(&st, 0);
    assert!(fx.kernel.tty_controlling_current());
    let st = open_path(&mut fx.kernel, b"/dev/tty", vabi::O_RDWR);
    assert!(!st.carry() && st.x[0] >= 4, "unexpected {st:?}");
}

fn kernel_i32(kernel: &Kernel, addr: u64) -> i32 {
    let b = read_bytes_guest(kernel, addr, 4);
    i32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[test]
fn setsid_detaches_controlling_tty_and_console_slot_dup() {
    // Move the session away from the pid so setsid is permitted (a process
    // group leader gets EPERM).
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "macsandbox-kernel-tty-setsid-{}-{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let backend = Rc::new(RefCell::new(
        MemoryTtyBackend::new()
            .with_console(true)
            .with_window(24, 80),
    ));
    let mut kernel = Kernel::with_vfs(Vfs::new(root.clone()));
    kernel.sid = 500;
    kernel.pgid = 1;
    kernel.sync_current_process();
    assert!(kernel.attach_tty_backend(Box::new(SharedBackendAdapter(backend.clone()))));
    let mut fx = TtyFixture {
        kernel,
        backend,
        root,
    };
    assert!(fx.kernel.tty_controlling_current());

    let st = call_bsd(&mut fx.kernel, SYS_SETSID, &[]);
    assert_ok(&st, 1000);
    assert_eq!(fx.kernel.sid, 1000);
    assert!(!fx.kernel.tty_controlling_current());
    let st = open_path(&mut fx.kernel, b"/dev/tty", vabi::O_RDWR);
    assert_err(&st, ENXIO);
    // The session leader can acquire the now-free tty with TIOCSCTTY.
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, TIOCSCTTY, 0]);
    assert_ok(&st, 0);
    assert!(fx.kernel.tty_controlling_current());
    let st = open_path(&mut fx.kernel, b"/dev/tty", vabi::O_RDWR);
    assert_ok(&st, 3);

    // dup2 a tty fd onto stdin/stdout and read/write through the slot.
    let st = call_bsd(&mut fx.kernel, SYS_DUP2, &[3, 0]);
    assert_ok(&st, 0);
    let pathbuf = map_scratch(&mut fx.kernel, 0x100);
    let st = call_bsd(
        &mut fx.kernel,
        SYS_FCNTL,
        &[0, vabi::F_GETPATH as u64, pathbuf],
    );
    assert_ok(&st, 0);
    fx.push(b"via-dup\r");
    let buf = map_scratch(&mut fx.kernel, 0x100);
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 32]);
    assert_ok(&st, 8);
    assert_eq!(read_bytes_guest(&fx.kernel, buf, 8), b"via-dup\n");

    let msg = map_scratch(&mut fx.kernel, 0x100);
    write_guest(&mut fx.kernel, msg, b"out");
    let st = call_bsd(&mut fx.kernel, SYS_WRITE, &[1, msg, 3]);
    assert_ok(&st, 3);
}

#[test]
fn poll_select_kevent_readiness() {
    let mut fx = TtyFixture::new();
    let buf = map_scratch(&mut fx.kernel, 0x200);
    let pfd = map_scratch(&mut fx.kernel, 0x100);
    let evbuf = map_scratch(&mut fx.kernel, 0x200);

    // poll(fd0, POLLIN, 0): not ready before a complete canonical line.
    let mut raw = vec![0u8; 8];
    raw[0..4].copy_from_slice(&0i32.to_le_bytes());
    raw[4..6].copy_from_slice(&POLLIN.to_le_bytes());
    write_guest(&mut fx.kernel, pfd, &raw);
    let st = call_bsd(&mut fx.kernel, SYS_POLL, &[pfd, 1, 0]);
    assert_ok(&st, 0);
    fx.push(b"abc");
    let st = call_bsd(&mut fx.kernel, SYS_POLL, &[pfd, 1, 0]);
    assert_ok(&st, 0);
    fx.push(b"\n");
    let st = call_bsd(&mut fx.kernel, SYS_POLL, &[pfd, 1, 0]);
    assert_ok(&st, 1);
    let rev = read_bytes_guest(&fx.kernel, pfd + 6, 2);
    assert_eq!(i16::from_le_bytes([rev[0], rev[1]]) & POLLIN, POLLIN);
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_ok(&st, 4);
    assert_eq!(read_bytes_guest(&fx.kernel, buf, 4), b"abc\n");

    // select(fd0, read, timeout 0) becomes readable once a line is queued.
    let rset = map_scratch(&mut fx.kernel, 0x100);
    let nullset = map_scratch(&mut fx.kernel, 0x100);
    let tv = map_scratch(&mut fx.kernel, 0x100);
    write_guest(&mut fx.kernel, rset, &1u32.to_le_bytes());
    write_guest(&mut fx.kernel, nullset, &[0u8; 16]);
    write_guest(&mut fx.kernel, tv, &[0u8; 16]);
    let st = call_bsd(&mut fx.kernel, SYS_SELECT, &[1, rset, 0, 0, tv]);
    assert_ok(&st, 0);
    fx.push(b"q\n");
    write_guest(&mut fx.kernel, rset, &1u32.to_le_bytes());
    let st = call_bsd(&mut fx.kernel, SYS_SELECT, &[1, rset, 0, 0, tv]);
    assert_ok(&st, 1);
    assert_eq!(&read_bytes_guest(&fx.kernel, rset, 4), &1u32.to_le_bytes());
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_ok(&st, 2);

    // kevent EVFILT_READ on fd0: inactive until input is available.
    let st = call_bsd(&mut fx.kernel, SYS_KQUEUE, &[]);
    assert!(!st.carry());
    let kq = st.x[0] as i32;
    let kev = KeventQos {
        ident: 0,
        filter: EVFILT_READ,
        flags: EV_ADD,
        ..Default::default()
    };
    write_guest(&mut fx.kernel, evbuf, &kev.encode_kevent());
    let st = call_bsd(&mut fx.kernel, SYS_KEVENT, &[kq as u64, evbuf, 1, 0, 0, 0]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut fx.kernel, SYS_KEVENT, &[kq as u64, 0, 0, evbuf, 1, 0]);
    assert_ok(&st, 0);
    fx.push(b"k\n");
    let st = call_bsd(&mut fx.kernel, SYS_KEVENT, &[kq as u64, 0, 0, evbuf, 1, 0]);
    assert_ok(&st, 1);
    let ev = KeventQos::decode_kevent(&read_bytes_guest(&fx.kernel, evbuf, 32)).unwrap();
    assert_eq!(ev.ident, 0);
    assert_eq!(ev.filter, EVFILT_READ);
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_ok(&st, 2);
    let st = call_bsd(&mut fx.kernel, SYS_CLOSE, &[kq as u64]);
    assert_ok(&st, 0);

    // Raw mode: a single byte is immediately readable without a newline.
    fx.set_termios(fx.raw_termios());
    fx.push(b"x");
    write_guest(&mut fx.kernel, pfd, &raw);
    let st = call_bsd(&mut fx.kernel, SYS_POLL, &[pfd, 1, 0]);
    assert_ok(&st, 1);
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_ok(&st, 1);
    assert_eq!(read_bytes_guest(&fx.kernel, buf, 1), b"x");

    // Nonblocking read on an empty raw tty returns EAGAIN.
    let one = map_scratch(&mut fx.kernel, 0x100);
    write_guest(&mut fx.kernel, one, &1i32.to_le_bytes());
    let st = call_bsd(&mut fx.kernel, SYS_IOCTL, &[0, FIONBIO, one]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert_err(&st, EAGAIN);
}

#[test]
fn dev_console_and_std_streams_route_to_tty() {
    let mut fx = TtyFixture::new();
    let buf = map_scratch(&mut fx.kernel, 0x200);

    let st = open_path(&mut fx.kernel, b"/dev/console", vabi::O_RDWR);
    assert_ok(&st, 3);
    let st = open_path(&mut fx.kernel, b"/dev/stdin", vabi::O_RDONLY);
    assert_ok(&st, 4);
    let st = open_path(&mut fx.kernel, b"/dev/stdout", vabi::O_WRONLY);
    assert_ok(&st, 5);
    let st = open_path(&mut fx.kernel, b"/dev/stderr", vabi::O_WRONLY);
    assert_ok(&st, 6);

    fx.push(b"line\r");
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[4, buf, 32]);
    assert_ok(&st, 5);
    assert_eq!(read_bytes_guest(&fx.kernel, buf, 5), b"line\n");
    assert_eq!(fx.output(), b"line\r\n");
    fx.clear_output();

    write_guest(&mut fx.kernel, buf, b"c");
    let st = call_bsd(&mut fx.kernel, SYS_WRITE, &[3, buf, 1]);
    assert_ok(&st, 1);
    let st = call_bsd(&mut fx.kernel, SYS_WRITE, &[5, buf, 1]);
    assert_ok(&st, 1);
    assert_eq!(fx.output(), b"cc");
    let st = call_bsd(&mut fx.kernel, SYS_WRITE, &[6, buf, 1]);
    assert_ok(&st, 1);
    assert_eq!(fx.backend.borrow().stderr_output(), b"c");

    for fd in [3u64, 4, 5, 6] {
        let st = call_bsd(&mut fx.kernel, SYS_CLOSE, &[fd]);
        assert_ok(&st, 0);
    }
    // Closed tty fds are EBADF and do not fall through to VFS.
    let st = call_bsd(&mut fx.kernel, SYS_READ, &[4, buf, 1]);
    assert_err(&st, EBADF);
    let st = call_bsd(&mut fx.kernel, SYS_WRITE, &[5, buf, 1]);
    assert_err(&st, EBADF);

    // Without a tty backend, /dev/console keeps the VFS placeholder behavior
    // (reads EAGAIN) while /dev/tty reports ENXIO.
    let mut plain = Kernel::with_vfs(Vfs::new(fx.root.clone()));
    let pbuf = map_scratch(&mut plain, 0x4000);
    let st = open_path(&mut plain, b"/dev/console", vabi::O_RDWR);
    assert_ok(&st, 3);
    write_guest(&mut plain, pbuf, b"x");
    let st = call_bsd(&mut plain, SYS_WRITE, &[3, pbuf, 1]);
    assert_ok(&st, 1);
    let st = call_bsd(&mut plain, SYS_READ, &[3, pbuf, 1]);
    assert_err(&st, EAGAIN);
    let st = open_path(&mut plain, b"/dev/tty", vabi::O_RDWR);
    assert_err(&st, ENXIO);
}
