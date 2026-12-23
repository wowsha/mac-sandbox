//! Kernel BSD pseudo-terminal tests: `/dev/ptmx` allocation, grant/unlock and
//! ptsname ioctls, independent master/slave I/O and line disciplines,
//! controlling terminals, hangup/EOF, readiness and descriptor lifecycle.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::Vfs;
use macsandbox_vfs::abi as vabi;

use crate::abi::*;
use crate::signals::{SIGCONT, SIGHUP, SIGINT, SIGQUIT, SIGTSTP, SIGWINCH};
use crate::sync::kqueue::KeventQos;
use crate::tty::*;
use crate::{Kernel, SyscallOutcome};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct PtyFixture {
    kernel: Kernel,
    root: PathBuf,
}

impl PtyFixture {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-kernel-pty-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let kernel = Kernel::with_vfs(Vfs::new(root.clone()));
        Self { kernel, root }
    }
}

impl Drop for PtyFixture {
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
    call_bsd(kernel, SYS_OPEN, &[p, flags as u64, 0])
}

fn unlock_pty(kernel: &mut Kernel, master: i32) {
    let st = call_bsd(kernel, SYS_IOCTL, &[master as u64, TIOCPTYGRANT, 0]);
    assert_ok(&st, 0);
    let st = call_bsd(kernel, SYS_IOCTL, &[master as u64, TIOCPTYUNLK, 0]);
    assert_ok(&st, 0);
}

fn open_pair(f: &mut PtyFixture, master_flags: i32, slave_flags: i32) -> (i32, i32, u32) {
    let st = open_path(&mut f.kernel, b"/dev/ptmx", vabi::O_RDWR | master_flags);
    assert!(!st.carry(), "open /dev/ptmx failed: {:?}", st);
    let master = st.x[0] as i32;
    let nbuf = map_scratch(&mut f.kernel, 0x100);
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[master as u64, TIOCGPTN, nbuf]);
    assert_ok(&st, 0);
    let id = u32::from_le_bytes(read_bytes_guest(&f.kernel, nbuf, 4).try_into().unwrap());
    unlock_pty(&mut f.kernel, master);
    let path = format!("/dev/pts/{id}");
    let st = open_path(&mut f.kernel, path.as_bytes(), vabi::O_RDWR | slave_flags);
    assert!(!st.carry(), "open {path} failed: {:?}", st);
    let slave = st.x[0] as i32;
    (master, slave, id)
}

fn set_termios(kernel: &mut Kernel, fd: i32, termios: &Termios) {
    let buf = map_scratch(kernel, 0x200);
    write_guest(kernel, buf, &termios.encode());
    let st = call_bsd(kernel, SYS_IOCTL, &[fd as u64, TIOCSETA, buf]);
    assert_ok(&st, 0);
}

fn get_termios(kernel: &mut Kernel, fd: i32) -> Termios {
    let buf = map_scratch(kernel, 0x200);
    let st = call_bsd(kernel, SYS_IOCTL, &[fd as u64, TIOCGETA, buf]);
    assert_ok(&st, 0);
    Termios::decode(&read_bytes_guest(kernel, buf, 72)).unwrap()
}

fn raw_termios() -> Termios {
    let mut t = Termios::default_tty();
    t.c_iflag &= !(ICRNL | IXON);
    t.c_oflag &= !OPOST;
    t.c_lflag &= !(ICANON | ECHO | ISIG | IEXTEN);
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    t
}

fn read_fd(kernel: &mut Kernel, fd: i32, len: usize) -> (GuestState, Vec<u8>) {
    let buf = map_scratch(kernel, 0x1000);
    let st = call_bsd(kernel, SYS_READ, &[fd as u64, buf, len as u64]);
    let data = if !st.carry() {
        read_bytes_guest(kernel, buf, st.x[0] as usize)
    } else {
        Vec::new()
    };
    (st, data)
}

fn write_fd(kernel: &mut Kernel, fd: i32, data: &[u8]) -> GuestState {
    let buf = map_scratch(kernel, 0x1000);
    write_guest(kernel, buf, data);
    call_bsd(kernel, SYS_WRITE, &[fd as u64, buf, data.len() as u64])
}

fn poll_fd(kernel: &mut Kernel, fd: i32, events: i16) -> (GuestState, i16) {
    let pfd = map_scratch(kernel, 0x100);
    let mut raw = [0u8; 8];
    raw[0..4].copy_from_slice(&fd.to_le_bytes());
    raw[4..6].copy_from_slice(&events.to_le_bytes());
    write_guest(kernel, pfd, &raw);
    let st = call_bsd(kernel, SYS_POLL, &[pfd, 1, 0]);
    let rev = read_bytes_guest(kernel, pfd + 6, 2);
    (st, i16::from_le_bytes([rev[0], rev[1]]))
}

fn get_winsize(kernel: &mut Kernel, fd: i32) -> Winsize {
    let buf = map_scratch(kernel, 0x100);
    let st = call_bsd(kernel, SYS_IOCTL, &[fd as u64, TIOCGWINSZ, buf]);
    assert_ok(&st, 0);
    Winsize::decode(&read_bytes_guest(kernel, buf, 8)).unwrap()
}

#[test]
fn openpt_grant_unlock_ptsname_names_and_stat() {
    let mut f = PtyFixture::new();
    let st = open_path(
        &mut f.kernel,
        b"/dev/ptmx",
        vabi::O_RDWR | vabi::O_NOCTTY | vabi::O_CLOEXEC,
    );
    assert_ok(&st, 3);
    let master = 3i32;

    // O_CLOEXEC and F_GETPATH report /dev/ptmx.
    let st = call_bsd(
        &mut f.kernel,
        SYS_FCNTL,
        &[master as u64, vabi::F_GETFD as u64, 0],
    );
    assert_ok(&st, vabi::FD_CLOEXEC as u64);
    let pbuf = map_scratch(&mut f.kernel, 0x100);
    let st = call_bsd(
        &mut f.kernel,
        SYS_FCNTL,
        &[master as u64, vabi::F_GETPATH as u64, pbuf],
    );
    assert_ok(&st, 0);
    assert_eq!(&read_bytes_guest(&f.kernel, pbuf, 10), b"/dev/ptmx\0");

    // TIOCGPTN reports 0; TIOCPTYGNAME fills a 128-byte buffer.
    let ibuf = map_scratch(&mut f.kernel, 0x200);
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[master as u64, TIOCGPTN, ibuf]);
    assert_ok(&st, 0);
    assert_eq!(
        u32::from_le_bytes(read_bytes_guest(&f.kernel, ibuf, 4).try_into().unwrap()),
        0
    );
    write_guest(&mut f.kernel, ibuf, &[0xaa; 128]);
    let st = call_bsd(
        &mut f.kernel,
        SYS_IOCTL,
        &[master as u64, TIOCPTYGNAME, ibuf],
    );
    assert_ok(&st, 0);
    let name = read_bytes_guest(&f.kernel, ibuf, 128);
    let end = name.iter().position(|&b| b == 0).unwrap();
    assert_eq!(&name[..end], b"/dev/pts/0");

    // Before unlockpt the slave open fails (EIO).
    let st = open_path(&mut f.kernel, b"/dev/pts/0", vabi::O_RDWR | vabi::O_NOCTTY);
    assert_err(&st, EIO);

    // grantpt + unlockpt succeed and the slave opens.
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[master as u64, TIOCPTYGRANT, 0]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[master as u64, TIOCPTYUNLK, 0]);
    assert_ok(&st, 0);
    let st = open_path(&mut f.kernel, b"/dev/pts/0", vabi::O_RDWR | vabi::O_NOCTTY);
    assert_ok(&st, 4);
    let slave = 4i32;

    // Both /dev/ptmx and /dev/pts/0 (plus the /dev/ttys000 alias) stat as
    // character devices; /dev/pts is a directory.
    for (path, is_dir) in [
        (b"/dev/ptmx".as_slice(), false),
        (b"/dev/pts".as_slice(), true),
        (b"/dev/pts/0".as_slice(), false),
        (b"/dev/ttys000".as_slice(), false),
    ] {
        let p = put_cstr(&mut f.kernel, path);
        let st = call_bsd(&mut f.kernel, SYS_STAT64, &[p, ibuf]);
        assert_ok(&st, 0);
        let st64 = vabi::Stat64::decode(&read_bytes_guest(&f.kernel, ibuf, 144)).unwrap();
        if is_dir {
            assert_eq!(st64.st_mode & vabi::S_IFMT, vabi::S_IFDIR);
        } else {
            assert_eq!(st64.st_mode & vabi::S_IFMT, vabi::S_IFCHR);
        }
    }
    let p = put_cstr(&mut f.kernel, b"/dev/pts/0");
    let st = call_bsd(
        &mut f.kernel,
        SYS_ACCESS,
        &[p, vabi::R_OK as u64 | vabi::W_OK as u64],
    );
    assert_ok(&st, 0);
    let st = open_path(&mut f.kernel, b"/dev/pts/0", vabi::O_RDWR | vabi::O_NOCTTY);
    assert_ok(&st, 5);
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[5]);
    assert_ok(&st, 0);

    // fstat reports character devices with distinct master/slave rdevs.
    let st = call_bsd(&mut f.kernel, SYS_FSTAT64, &[master as u64, ibuf]);
    assert_ok(&st, 0);
    let mst = vabi::Stat64::decode(&read_bytes_guest(&f.kernel, ibuf, 144)).unwrap();
    assert_eq!(mst.st_mode & vabi::S_IFMT, vabi::S_IFCHR);
    let st = call_bsd(&mut f.kernel, SYS_FSTAT64, &[slave as u64, ibuf]);
    assert_ok(&st, 0);
    let sst = vabi::Stat64::decode(&read_bytes_guest(&f.kernel, ibuf, 144)).unwrap();
    assert_eq!(sst.st_mode & vabi::S_IFMT, vabi::S_IFCHR);
    assert_ne!(mst.st_rdev, sst.st_rdev);

    // Opening a nonexistent slave id fails.
    let st = open_path(&mut f.kernel, b"/dev/pts/99", vabi::O_RDWR | vabi::O_NOCTTY);
    assert_err(&st, ENOENT);

    // TIOCSPTLCK relocks/unlocks the slave.
    write_guest(&mut f.kernel, ibuf, &1i32.to_le_bytes());
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[master as u64, TIOCSPTLCK, ibuf]);
    assert_ok(&st, 0);
    let st = open_path(&mut f.kernel, b"/dev/pts/0", vabi::O_RDWR | vabi::O_NOCTTY);
    assert_err(&st, EIO);
    write_guest(&mut f.kernel, ibuf, &0i32.to_le_bytes());
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[master as u64, TIOCSPTLCK, ibuf]);
    assert_ok(&st, 0);
    let st = open_path(&mut f.kernel, b"/dev/pts/0", vabi::O_RDWR | vabi::O_NOCTTY);
    assert_ok(&st, 5);
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[5]);
    assert_ok(&st, 0);
}

#[test]
fn canonical_echo_editing_and_raw_passthrough() {
    let mut f = PtyFixture::new();
    let (master, slave, _) = open_pair(&mut f, vabi::O_NOCTTY, vabi::O_NOCTTY);

    // Master -> slave canonical input with echo/editing observed on master.
    let st = write_fd(&mut f.kernel, master, b"abx\x7fc\r");
    assert_ok(&st, 6);
    let (st, data) = read_fd(&mut f.kernel, slave, 64);
    assert_ok(&st, 4);
    assert_eq!(data, b"abc\n");
    let (st, echo) = read_fd(&mut f.kernel, master, 64);
    assert_ok(&st, 9);
    assert_eq!(echo, b"abx\x08 \x08c\r\n");

    // Partial line is not readable until newline.
    let st = write_fd(&mut f.kernel, master, b"par");
    assert_ok(&st, 3);
    let p = map_scratch(&mut f.kernel, 0x100);
    write_guest(&mut f.kernel, p, &1i32.to_le_bytes());
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[slave as u64, FIONBIO, p]);
    assert_ok(&st, 0);
    let (st, _) = read_fd(&mut f.kernel, slave, 64);
    assert_err(&st, EAGAIN);
    // Drain echo produced by the three partial characters.
    let (st, echo) = read_fd(&mut f.kernel, master, 64);
    assert_ok(&st, 3);
    assert_eq!(echo, b"par");
    let st = write_fd(&mut f.kernel, master, b"\n");
    assert_ok(&st, 1);
    let (st, data) = read_fd(&mut f.kernel, slave, 64);
    assert_ok(&st, 4);
    assert_eq!(data, b"par\n");
    // Drain the echo of the newline.
    let (st, echo) = read_fd(&mut f.kernel, master, 64);
    assert_ok(&st, 2);
    assert_eq!(echo, b"\r\n");

    // Raw mode set through the master applies to the slave's line discipline.
    set_termios(&mut f.kernel, master, &raw_termios());
    let raw = get_termios(&mut f.kernel, slave);
    assert_eq!(raw.c_lflag & (ICANON | ECHO | ISIG), 0);
    let payload = b"\x1b[A\x03\xc3\xa9";
    let st = write_fd(&mut f.kernel, master, payload);
    assert_ok(&st, payload.len() as u64);
    let (st, data) = read_fd(&mut f.kernel, slave, 64);
    assert_ok(&st, payload.len() as u64);
    assert_eq!(data, payload);
    assert!(!f.kernel.signals.is_pending(SIGINT));
    // No echo in raw/no-ECHO mode.
    let (st, _echo) = read_fd(&mut f.kernel, master, 64);
    assert_err(&st, EAGAIN);

    // Slave -> master raw passthrough with OPOST off, then processed output.
    let st = write_fd(&mut f.kernel, slave, b"a\nb");
    assert_ok(&st, 3);
    let (st, data) = read_fd(&mut f.kernel, master, 64);
    assert_ok(&st, 3);
    assert_eq!(data, b"a\nb");
    set_termios(&mut f.kernel, slave, &Termios::default_tty());
    let st = write_fd(&mut f.kernel, slave, b"a\nb");
    assert_ok(&st, 3);
    let (st, data) = read_fd(&mut f.kernel, master, 64);
    assert_ok(&st, 4);
    assert_eq!(data, b"a\r\nb");
}

#[test]
fn signal_chars_winsize_pgrp_and_dev_tty() {
    let mut f = PtyFixture::new();
    let (master, slave, id) = open_pair(&mut f, vabi::O_NOCTTY, 0);

    // Opening the slave without O_NOCTTY acquired the controlling terminal.
    assert_eq!(
        f.kernel.tty_controlling_endpoint(),
        Some(TtyEndpoint::PtySlave(id))
    );
    let st = open_path(&mut f.kernel, b"/dev/tty", vabi::O_RDWR);
    assert_ok(&st, 5);
    let ctty = 5i32;
    let ibuf = map_scratch(&mut f.kernel, 0x200);
    let st = call_bsd(
        &mut f.kernel,
        SYS_FCNTL,
        &[ctty as u64, vabi::F_GETPATH as u64, ibuf],
    );
    assert_ok(&st, 0);
    assert_eq!(&read_bytes_guest(&f.kernel, ibuf, 12)[..9], b"/dev/tty\0");
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[ctty as u64, TIOCGPGRP, ibuf]);
    assert_ok(&st, 0);
    assert_eq!(
        i32::from_le_bytes(read_bytes_guest(&f.kernel, ibuf, 4).try_into().unwrap()),
        1000
    );
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[ctty as u64, TIOCSPGRP, ibuf]);
    assert_ok(&st, 0);
    write_guest(&mut f.kernel, ibuf, &7777i32.to_le_bytes());
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[slave as u64, TIOCSPGRP, ibuf]);
    assert_err(&st, EINVAL);

    // Winsize is shared by master and slave; changing it sends SIGWINCH.
    f.kernel
        .signals
        .set_action(
            SIGWINCH,
            crate::signals::SigAction::sanitized(0x1234_5678, 0, 0, 0),
        )
        .unwrap();
    let default_ws = get_winsize(&mut f.kernel, slave);
    assert_eq!((default_ws.ws_row, default_ws.ws_col), (24, 80));
    let ws = Winsize {
        ws_row: 45,
        ws_col: 132,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    write_guest(&mut f.kernel, ibuf, &ws.encode());
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[master as u64, TIOCSWINSZ, ibuf]);
    assert_ok(&st, 0);
    assert!(f.kernel.signals.is_pending(SIGWINCH));
    f.kernel.signals.consume_pending(SIGWINCH);
    let got = get_winsize(&mut f.kernel, master);
    assert_eq!((got.ws_row, got.ws_col), (45, 132));
    let got = get_winsize(&mut f.kernel, slave);
    assert_eq!((got.ws_row, got.ws_col), (45, 132));

    // Signal characters typed on the master interrupt the slave reader and
    // post to the foreground pgrp.
    let st = write_fd(&mut f.kernel, master, b"abc\x03");
    assert_ok(&st, 4);
    let (st, _) = read_fd(&mut f.kernel, slave, 64);
    assert_err(&st, EINTR);
    assert!(f.kernel.signals.is_pending(SIGINT));
    f.kernel.signals.consume_pending(SIGINT);
    let st = write_fd(&mut f.kernel, master, b"\x1c");
    assert_ok(&st, 1);
    let (st, _) = read_fd(&mut f.kernel, slave, 64);
    assert_err(&st, EINTR);
    assert!(f.kernel.signals.is_pending(SIGQUIT));
    f.kernel.signals.consume_pending(SIGQUIT);
    let st = write_fd(&mut f.kernel, master, b"\x1a");
    assert_ok(&st, 1);
    let (st, _) = read_fd(&mut f.kernel, slave, 64);
    assert_err(&st, EINTR);
    assert!(f.kernel.signals.is_pending(SIGTSTP));
    f.kernel.signals.consume_pending(SIGTSTP);

    // Master-side TIOCGPGRP reports the slave foreground pgrp.
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[master as u64, TIOCGPGRP, ibuf]);
    assert_ok(&st, 0);
    assert_eq!(
        i32::from_le_bytes(read_bytes_guest(&f.kernel, ibuf, 4).try_into().unwrap()),
        1000
    );

    // Termios is per-slave and readable through the master.
    set_termios(&mut f.kernel, slave, &raw_termios());
    let mt = get_termios(&mut f.kernel, master);
    assert_eq!(mt.c_lflag & ICANON, 0);
}

#[test]
fn controlling_tty_acquisition_tiocsctty_notty_and_setsid() {
    let mut f = PtyFixture::new();
    let (master, slave, id) = open_pair(&mut f, vabi::O_NOCTTY, vabi::O_NOCTTY);
    assert!(f.kernel.tty_controlling_endpoint().is_none());
    let st = open_path(&mut f.kernel, b"/dev/tty", vabi::O_RDWR);
    assert_err(&st, ENXIO);
    let ibuf = map_scratch(&mut f.kernel, 0x200);
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[slave as u64, TIOCGPGRP, ibuf]);
    assert_err(&st, ENOTTY);

    // Session leader acquires the slave with TIOCSCTTY.
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[slave as u64, TIOCSCTTY, 0]);
    assert_ok(&st, 0);
    assert_eq!(
        f.kernel.tty_controlling_endpoint(),
        Some(TtyEndpoint::PtySlave(id))
    );
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[slave as u64, TIOCGPGRP, ibuf]);
    assert_ok(&st, 0);
    assert_eq!(
        i32::from_le_bytes(read_bytes_guest(&f.kernel, ibuf, 4).try_into().unwrap()),
        1000
    );
    let st = open_path(&mut f.kernel, b"/dev/tty", vabi::O_RDWR);
    assert_ok(&st, 5);
    // /dev/tty resolves to the pty slave terminal state.
    set_termios(&mut f.kernel, 5, &raw_termios());
    assert_eq!(get_termios(&mut f.kernel, slave).c_lflag & ICANON, 0);

    // TIOCNOTTY detaches; reacquire works for the session leader.
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[slave as u64, TIOCNOTTY, 0]);
    assert_ok(&st, 0);
    assert!(f.kernel.tty_controlling_endpoint().is_none());
    let st = open_path(&mut f.kernel, b"/dev/tty", vabi::O_RDWR);
    assert_err(&st, ENXIO);
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[slave as u64, TIOCSCTTY, 0]);
    assert_ok(&st, 0);
    assert!(f.kernel.tty_controlling_endpoint().is_some());

    // setsid detaches the controlling pty. Simulate a non-leader in an old
    // session so setsid is permitted.
    {
        let pty = f.kernel.ptys.get_mut(&id).unwrap();
        pty.slave.controlling_sessions.clear();
        pty.slave.controlling_sessions.insert(500);
        pty.slave.fg_pgid = 1;
    }
    f.kernel.sid = 500;
    f.kernel.pgid = 1;
    f.kernel.sync_current_process();
    assert!(f.kernel.tty_controlling_current());
    let st = call_bsd(&mut f.kernel, SYS_SETSID, &[]);
    assert_ok(&st, 1000);
    assert_eq!(f.kernel.sid, 1000);
    assert!(!f.kernel.tty_controlling_current());
    let st = open_path(&mut f.kernel, b"/dev/tty", vabi::O_RDWR);
    assert_err(&st, ENXIO);
    // New session leader can acquire the now-free slave.
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[slave as u64, TIOCSCTTY, 0]);
    assert_ok(&st, 0);
    assert_eq!(
        f.kernel.tty_controlling_endpoint(),
        Some(TtyEndpoint::PtySlave(id))
    );
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[master as u64]);
    assert_ok(&st, 0);
}

#[test]
fn master_close_sighup_eof_hangup_and_reuse() {
    let mut f = PtyFixture::new();
    let (master, slave, id) = open_pair(&mut f, vabi::O_NOCTTY, 0);
    assert_eq!(
        f.kernel.tty_controlling_endpoint(),
        Some(TtyEndpoint::PtySlave(id))
    );

    // Queue a partial line, then close the master: it is flushed and the
    // foreground pgrp gets SIGHUP/SIGCONT.
    let st = write_fd(&mut f.kernel, master, b"partial");
    assert_ok(&st, 7);
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[master as u64]);
    assert_ok(&st, 0);
    assert!(f.kernel.signals.is_pending(SIGHUP));
    assert!(f.kernel.signals.is_pending(SIGCONT));
    f.kernel.signals.consume_pending(SIGHUP);
    f.kernel.signals.consume_pending(SIGCONT);

    let (st, data) = read_fd(&mut f.kernel, slave, 64);
    assert_ok(&st, 0);
    assert!(data.is_empty());
    let st = write_fd(&mut f.kernel, slave, b"x");
    assert_err(&st, EIO);

    // poll/kevent on the slave report hangup/EOF.
    let (st, revents) = poll_fd(&mut f.kernel, slave, POLLIN);
    assert_ok(&st, 1);
    assert_ne!(revents & POLLHUP, 0);
    let kq_st = call_bsd(&mut f.kernel, SYS_KQUEUE, &[]);
    assert!(!kq_st.carry());
    let kq = kq_st.x[0] as i32;
    let evbuf = map_scratch(&mut f.kernel, 0x200);
    let kev = KeventQos {
        ident: slave as u64,
        filter: EVFILT_READ,
        flags: EV_ADD,
        ..Default::default()
    };
    write_guest(&mut f.kernel, evbuf, &kev.encode_kevent());
    let st = call_bsd(&mut f.kernel, SYS_KEVENT, &[kq as u64, evbuf, 1, 0, 0, 0]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut f.kernel, SYS_KEVENT, &[kq as u64, 0, 0, evbuf, 1, 0]);
    assert_ok(&st, 1);
    let ev = KeventQos::decode_kevent(&read_bytes_guest(&f.kernel, evbuf, 32)).unwrap();
    assert_eq!(ev.ident, slave as u64);
    assert_ne!(ev.flags & EV_EOF, 0);
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[kq as u64]);
    assert_ok(&st, 0);

    // Closing the slave frees the pair and its id is reusable.
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[slave as u64]);
    assert_ok(&st, 0);
    assert!(f.kernel.ptys.is_empty());
    let st = open_path(&mut f.kernel, b"/dev/ptmx", vabi::O_RDWR | vabi::O_NOCTTY);
    assert_ok(&st, 3);
    let ibuf = map_scratch(&mut f.kernel, 0x100);
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[3, TIOCGPTN, ibuf]);
    assert_ok(&st, 0);
    assert_eq!(
        u32::from_le_bytes(read_bytes_guest(&f.kernel, ibuf, 4).try_into().unwrap()),
        0
    );
    assert_eq!(f.kernel.ptys.len(), 1);
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[3]);
    assert_ok(&st, 0);
}

#[test]
fn slave_close_master_eof_eio_and_kevent_hup() {
    let mut f = PtyFixture::new();
    let (master, slave, _) = open_pair(&mut f, vabi::O_NOCTTY, vabi::O_NOCTTY);

    // Queue slave output, close the slave, and drain what remained on master.
    let st = write_fd(&mut f.kernel, slave, b"bye\n");
    assert_ok(&st, 4);
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[slave as u64]);
    assert_ok(&st, 0);
    let st = write_fd(&mut f.kernel, master, b"z");
    assert_err(&st, EIO);
    let (st, data) = read_fd(&mut f.kernel, master, 64);
    assert_ok(&st, 5);
    assert_eq!(data, b"bye\r\n");
    let (st, data) = read_fd(&mut f.kernel, master, 64);
    assert_ok(&st, 0);
    assert!(data.is_empty());

    let (st, revents) = poll_fd(&mut f.kernel, master, POLLIN);
    assert_ok(&st, 1);
    assert_ne!(revents & POLLHUP, 0);
    let kq_st = call_bsd(&mut f.kernel, SYS_KQUEUE, &[]);
    let kq = kq_st.x[0] as i32;
    let evbuf = map_scratch(&mut f.kernel, 0x200);
    let kev = KeventQos {
        ident: master as u64,
        filter: EVFILT_READ,
        flags: EV_ADD,
        ..Default::default()
    };
    write_guest(&mut f.kernel, evbuf, &kev.encode_kevent());
    let st = call_bsd(&mut f.kernel, SYS_KEVENT, &[kq as u64, evbuf, 1, 0, 0, 0]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut f.kernel, SYS_KEVENT, &[kq as u64, 0, 0, evbuf, 1, 0]);
    assert_ok(&st, 1);
    let ev = KeventQos::decode_kevent(&read_bytes_guest(&f.kernel, evbuf, 32)).unwrap();
    assert_ne!(ev.flags & EV_EOF, 0);
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[kq as u64]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[master as u64]);
    assert_ok(&st, 0);
    assert!(f.kernel.ptys.is_empty());
}

#[test]
fn poll_select_kevent_readiness_and_nonblocking() {
    let mut f = PtyFixture::new();
    let (master, slave, _) = open_pair(
        &mut f,
        vabi::O_NOCTTY | vabi::O_NONBLOCK,
        vabi::O_NOCTTY | vabi::O_NONBLOCK,
    );

    // Empty non-blocking reads return EAGAIN on both ends.
    let (st, _) = read_fd(&mut f.kernel, master, 64);
    assert_err(&st, EAGAIN);
    let (st, _) = read_fd(&mut f.kernel, slave, 64);
    assert_err(&st, EAGAIN);
    let (st, revents) = poll_fd(&mut f.kernel, master, POLLIN);
    assert_ok(&st, 0);
    assert_eq!(revents, 0);
    let (st, revents) = poll_fd(&mut f.kernel, slave, POLLIN);
    assert_ok(&st, 0);
    assert_eq!(revents, 0);

    // Master write completes a canonical line; slave becomes readable, and
    // the echo becomes readable on the master.
    let st = write_fd(&mut f.kernel, master, b"abc\n");
    assert_ok(&st, 4);
    let (st, revents) = poll_fd(&mut f.kernel, slave, POLLIN);
    assert_ok(&st, 1);
    assert_ne!(revents & POLLIN, 0);
    let (st, data) = read_fd(&mut f.kernel, slave, 64);
    assert_ok(&st, 4);
    assert_eq!(data, b"abc\n");
    let ibuf = map_scratch(&mut f.kernel, 0x100);
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[master as u64, FIONREAD, ibuf]);
    assert_ok(&st, 0);
    assert_eq!(
        i32::from_le_bytes(read_bytes_guest(&f.kernel, ibuf, 4).try_into().unwrap()),
        5
    );
    let (st, echo) = read_fd(&mut f.kernel, master, 64);
    assert_ok(&st, 5);
    assert_eq!(echo, b"abc\r\n");

    // Slave output becomes readable on the master.
    let st = write_fd(&mut f.kernel, slave, b"out\n");
    assert_ok(&st, 4);
    let (st, revents) = poll_fd(&mut f.kernel, master, POLLIN);
    assert_ok(&st, 1);
    assert_ne!(revents & POLLIN, 0);
    let (st, data) = read_fd(&mut f.kernel, master, 64);
    assert_ok(&st, 5);
    assert_eq!(data, b"out\r\n");
    let (st, revents) = poll_fd(&mut f.kernel, master, POLLIN);
    assert_ok(&st, 0);
    assert_eq!(revents, 0);

    // select() on the slave read set and master read set.
    let rset = map_scratch(&mut f.kernel, 0x100);
    let nullset = map_scratch(&mut f.kernel, 0x100);
    let tv = map_scratch(&mut f.kernel, 0x100);
    write_guest(&mut f.kernel, nullset, &[0u8; 16]);
    write_guest(&mut f.kernel, tv, &[0u8; 16]);
    let bits = 1u32 << (slave as u32);
    write_guest(&mut f.kernel, rset, &bits.to_le_bytes());
    let st = call_bsd(&mut f.kernel, SYS_SELECT, &[32, rset, 0, 0, tv]);
    assert_ok(&st, 0);
    let st = write_fd(&mut f.kernel, master, b"x\n");
    assert_ok(&st, 2);
    write_guest(&mut f.kernel, rset, &bits.to_le_bytes());
    let st = call_bsd(&mut f.kernel, SYS_SELECT, &[32, rset, 0, 0, tv]);
    assert_ok(&st, 1);
    let (st, data) = read_fd(&mut f.kernel, slave, 64);
    assert_ok(&st, 2);
    assert_eq!(data, b"x\n");
    // Drain the echo queued on the master before the kevent check.
    let (st, _echo) = read_fd(&mut f.kernel, master, 64);
    assert_ok(&st, 3);

    // kevent EVFILT_READ on a master becomes active on slave output.
    let kq_st = call_bsd(&mut f.kernel, SYS_KQUEUE, &[]);
    let kq = kq_st.x[0] as i32;
    let evbuf = map_scratch(&mut f.kernel, 0x200);
    let kev = KeventQos {
        ident: master as u64,
        filter: EVFILT_READ,
        flags: EV_ADD,
        ..Default::default()
    };
    write_guest(&mut f.kernel, evbuf, &kev.encode_kevent());
    let st = call_bsd(&mut f.kernel, SYS_KEVENT, &[kq as u64, evbuf, 1, 0, 0, 0]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut f.kernel, SYS_KEVENT, &[kq as u64, 0, 0, evbuf, 1, 0]);
    assert_ok(&st, 0);
    let st = write_fd(&mut f.kernel, slave, b"\n");
    assert_ok(&st, 1);
    let st = call_bsd(&mut f.kernel, SYS_KEVENT, &[kq as u64, 0, 0, evbuf, 1, 0]);
    assert_ok(&st, 1);
    let ev = KeventQos::decode_kevent(&read_bytes_guest(&f.kernel, evbuf, 32)).unwrap();
    assert_eq!(ev.ident, master as u64);
    assert_eq!(ev.filter, EVFILT_READ);
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[kq as u64]);
    assert_ok(&st, 0);
}

#[test]
fn packet_mode_basic() {
    let mut f = PtyFixture::new();
    let (master, slave, _) = open_pair(&mut f, vabi::O_NOCTTY, vabi::O_NOCTTY);
    let ibuf = map_scratch(&mut f.kernel, 0x100);
    write_guest(&mut f.kernel, ibuf, &1i32.to_le_bytes());
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[master as u64, TIOCPKT, ibuf]);
    assert_ok(&st, 0);
    let st = write_fd(&mut f.kernel, slave, b"hi\n");
    assert_ok(&st, 3);
    let (st, data) = read_fd(&mut f.kernel, master, 64);
    assert_ok(&st, 5);
    assert_eq!(data[0], TIOCPKT_DATA);
    assert_eq!(&data[1..], b"hi\r\n");
    // Disable packet mode and confirm normal reads again.
    write_guest(&mut f.kernel, ibuf, &0i32.to_le_bytes());
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[master as u64, TIOCPKT, ibuf]);
    assert_ok(&st, 0);
    let st = write_fd(&mut f.kernel, slave, b"x");
    assert_ok(&st, 1);
    let (st, data) = read_fd(&mut f.kernel, master, 64);
    assert_ok(&st, 1);
    assert_eq!(data, b"x");
}

#[test]
fn multiple_pairs_independent_state() {
    let mut f = PtyFixture::new();
    let (m0, s0, id0) = open_pair(&mut f, vabi::O_NOCTTY, vabi::O_NOCTTY);
    let (m1, s1, id1) = open_pair(&mut f, vabi::O_NOCTTY, vabi::O_NOCTTY);
    assert_ne!(id0, id1);
    assert_eq!((id0, id1), (0, 1));

    // Pair 0: raw passthrough (no signals, no echo, OPOST off).
    set_termios(&mut f.kernel, s0, &raw_termios());
    // Pair 1 stays default canonical+echo+ISIG.
    let t1 = get_termios(&mut f.kernel, s1);
    assert_ne!(t1.c_lflag & ICANON, 0);
    assert_ne!(t1.c_lflag & ISIG, 0);

    // Winsize is independent per pair.
    let ibuf = map_scratch(&mut f.kernel, 0x100);
    let ws0 = Winsize {
        ws_row: 10,
        ws_col: 20,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    write_guest(&mut f.kernel, ibuf, &ws0.encode());
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[m0 as u64, TIOCSWINSZ, ibuf]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[m1 as u64, TIOCSWINSZ, ibuf]);
    assert_ok(&st, 0);
    let ws1 = Winsize {
        ws_row: 50,
        ws_col: 100,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    write_guest(&mut f.kernel, ibuf, &ws1.encode());
    let st = call_bsd(&mut f.kernel, SYS_IOCTL, &[m1 as u64, TIOCSWINSZ, ibuf]);
    assert_ok(&st, 0);
    assert_eq!(get_winsize(&mut f.kernel, s0).ws_col, 20);
    assert_eq!(get_winsize(&mut f.kernel, s1).ws_col, 100);

    // Ctrl-C on pair 0 is literal raw input; on pair 1 it raises SIGINT.
    let st = write_fd(&mut f.kernel, m0, b"a\x03b");
    assert_ok(&st, 3);
    let (st, data) = read_fd(&mut f.kernel, s0, 64);
    assert_ok(&st, 3);
    assert_eq!(data, b"a\x03b");
    assert!(!f.kernel.signals.is_pending(SIGINT));
    let st = write_fd(&mut f.kernel, m1, b"\x03");
    assert_ok(&st, 1);
    let (st, _) = read_fd(&mut f.kernel, s1, 64);
    assert_err(&st, EINTR);
    assert!(f.kernel.signals.is_pending(SIGINT));
    f.kernel.signals.consume_pending(SIGINT);

    // Closing pair 1's master does not disturb pair 0.
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[m1 as u64]);
    assert_ok(&st, 0);
    let (st, data) = read_fd(&mut f.kernel, s1, 64);
    assert_ok(&st, 0);
    assert!(data.is_empty());
    let st = write_fd(&mut f.kernel, s0, b"still");
    assert_ok(&st, 5);
    let (st, data) = read_fd(&mut f.kernel, m0, 64);
    assert_ok(&st, 5);
    assert_eq!(data, b"still");
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[s1 as u64]);
    assert_ok(&st, 0);
    assert_eq!(f.kernel.ptys.len(), 1);
    assert!(f.kernel.ptys.contains_key(&0));
}

#[test]
fn fd_dup_dup2_fcntl_and_stdio_slot_semantics() {
    let mut f = PtyFixture::new();
    let (master, slave, id) = open_pair(&mut f, vabi::O_NOCTTY, vabi::O_NOCTTY);

    // dup the master: closing the original keeps the pty alive.
    let st = call_bsd(&mut f.kernel, SYS_DUP, &[master as u64]);
    assert_ok(&st, 5);
    let dup_master = 5i32;
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[master as u64]);
    assert_ok(&st, 0);
    assert!(f.kernel.ptys.contains_key(&id));
    let st = write_fd(&mut f.kernel, dup_master, b"hey\n");
    assert_ok(&st, 4);
    let (st, data) = read_fd(&mut f.kernel, slave, 64);
    assert_ok(&st, 4);
    assert_eq!(data, b"hey\n");
    // Drain the canonical echo queued for the master.
    let (st, echo) = read_fd(&mut f.kernel, dup_master, 64);
    assert_ok(&st, 5);
    assert_eq!(echo, b"hey\r\n");

    // fcntl(F_DUPFD_CLOEXEC) makes another independent descriptor.
    let st = call_bsd(
        &mut f.kernel,
        SYS_FCNTL,
        &[dup_master as u64, vabi::F_DUPFD_CLOEXEC as u64, 12],
    );
    assert_ok(&st, 12);
    let st = call_bsd(&mut f.kernel, SYS_FCNTL, &[12, vabi::F_GETFD as u64, 0]);
    assert_ok(&st, vabi::FD_CLOEXEC as u64);
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[12]);
    assert_ok(&st, 0);

    // dup2 the slave onto stdout (fd 1): writes go to the master, fstat
    // reports the pty slave, and close(1) closes only that slot reference.
    let st = call_bsd(&mut f.kernel, SYS_DUP2, &[slave as u64, 1]);
    assert_ok(&st, 1);
    let st = write_fd(&mut f.kernel, 1, b"via1\n");
    assert_ok(&st, 5);
    let (st, data) = read_fd(&mut f.kernel, dup_master, 64);
    assert_ok(&st, 6);
    assert_eq!(data, b"via1\r\n");
    let ibuf = map_scratch(&mut f.kernel, 0x200);
    let st = call_bsd(&mut f.kernel, SYS_FSTAT64, &[1, ibuf]);
    assert_ok(&st, 0);
    let st64 = vabi::Stat64::decode(&read_bytes_guest(&f.kernel, ibuf, 144)).unwrap();
    assert_eq!(st64.st_mode & vabi::S_IFMT, vabi::S_IFCHR);
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[1]);
    assert_ok(&st, 0);
    // Original slave fd still keeps the slave end open.
    let st = write_fd(&mut f.kernel, slave, b"ok");
    assert_ok(&st, 2);
    let (st, data) = read_fd(&mut f.kernel, dup_master, 64);
    assert_ok(&st, 2);
    assert_eq!(data, b"ok");

    // Closing the last slave and master descriptors frees the pair.
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[slave as u64]);
    assert_ok(&st, 0);
    let (st, _) = read_fd(&mut f.kernel, dup_master, 64);
    assert_ok(&st, 0);
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[dup_master as u64]);
    assert_ok(&st, 0);
    assert!(f.kernel.ptys.is_empty());
}

#[test]
fn libc_posix_rlimit_flag_and_slave_reopen() {
    // libc openpty/sysconf queries RLIMIT_NOFILE with _RLIMIT_POSIX_FLAG
    // (0x1000) set; XNU masks it rather than returning EINVAL.
    let mut f = PtyFixture::new();
    let rbuf = map_scratch(&mut f.kernel, 0x100);
    let st = call_bsd(
        &mut f.kernel,
        SYS_GETRLIMIT,
        &[0x1008, rbuf],
    );
    assert_ok(&st, 0);
    let cur = u64::from_le_bytes(read_bytes_guest(&f.kernel, rbuf, 8).try_into().unwrap());
    assert_eq!(cur, 256);

    // Closing and reopening the slave while the master stays open keeps the
    // controlling-terminal association intact.
    let (master, slave, id) = open_pair(&mut f, vabi::O_NOCTTY, 0);
    assert_eq!(
        f.kernel.tty_controlling_endpoint(),
        Some(TtyEndpoint::PtySlave(id))
    );
    let st = call_bsd(&mut f.kernel, SYS_CLOSE, &[slave as u64]);
    assert_ok(&st, 0);
    let st = open_path(&mut f.kernel, b"/dev/pts/0", vabi::O_RDWR);
    assert_ok(&st, slave as u64);
    assert_eq!(
        f.kernel.tty_controlling_endpoint(),
        Some(TtyEndpoint::PtySlave(id))
    );
    let st = open_path(&mut f.kernel, b"/dev/tty", vabi::O_RDWR);
    assert_ok(&st, 5);
    let st = write_fd(&mut f.kernel, slave, b"ok");
    assert_ok(&st, 2);
    let (st, data) = read_fd(&mut f.kernel, master, 64);
    assert_ok(&st, 2);
    assert_eq!(data, b"ok");
}
