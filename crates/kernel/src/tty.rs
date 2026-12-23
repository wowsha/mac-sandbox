//! Kernel TTY subsystem: termios state, line discipline, controlling-terminal
//! bookkeeping, the host console backend and BSD pseudo-terminals.
//!
//! A [`Tty`] is the kernel-side terminal object. The console tty is attached to
//! the guest's synthetic console streams (fds 0/1/2) and to `/dev/console`,
//! `/dev/tty`, `/dev/stdin`, `/dev/stdout` and `/dev/stderr`; each
//! [`Pty`] slave is a separate [`Tty`] instance behind `/dev/pts/N`. Each tty
//! owns:
//!
//! * Darwin `struct termios` state (`c_iflag`/`c_oflag`/`c_cflag`/`c_lflag`,
//!   the 20-byte `c_cc` control-character array and the speed fields) plus the
//!   window size reported by `TIOCGWINSZ`;
//! * the line discipline: canonical line buffering and editing
//!   (`VERASE`/`VKILL`/`VWERASE`/`VREPRINT`/`VEOF`), raw-mode passthrough,
//!   echo with `ECHOCTL`, input translation (`ICRNL`/`INLCR`/`IGNCR`/`ISTRIP`)
//!   and `IXON` flow control;
//! * signal characters (`VINTR`/`VQUIT`/`VSUSP`) queued as pending signals for
//!   the foreground process group to deliver;
//! * the foreground process group (`TIOCGPGRP`/`TIOCSPGRP`) and the set of
//!   sessions for which this terminal is the controlling terminal.
//!
//! Host I/O goes through the [`TtyBackend`] trait so unit tests use an
//! in-memory backend ([`MemoryTtyBackend`]) and the CLI attaches the Windows
//! console ([`WindowsConsoleBackend`]) only when stdin and stdout are both real
//! consoles. When no tty is attached the kernel keeps its previous synthetic
//! console behavior (host stdin/stdout reads/writes, `isatty` false).
//!
//! This module models multiple independent terminal objects (the console tty
//! plus any number of pty slave ttys). Scheduler integration for stopped jobs
//! (`SIGTTIN`/`SIGTTOU` parking) is left to the runtime thread/job-control
//! work.

use std::cell::RefCell;
use std::collections::{BTreeSet, VecDeque};
use std::rc::Rc;
use std::time::Duration;

use crate::signals::{SIGINT, SIGQUIT, SIGTSTP};

// ---------------------------------------------------------------------------
// Darwin termios flags, control-character indices and ioctl requests
// ---------------------------------------------------------------------------

// c_cc indices (`<sys/termios.h>`).
pub const VEOF: usize = 0;
pub const VEOL: usize = 1;
pub const VEOL2: usize = 2;
pub const VERASE: usize = 3;
pub const VWERASE: usize = 4;
pub const VKILL: usize = 5;
pub const VREPRINT: usize = 6;
pub const VINTR: usize = 8;
pub const VQUIT: usize = 9;
pub const VSUSP: usize = 10;
pub const VDSUSP: usize = 11;
pub const VSTART: usize = 12;
pub const VSTOP: usize = 13;
pub const VLNEXT: usize = 14;
pub const VDISCARD: usize = 15;
pub const VMIN: usize = 16;
pub const VTIME: usize = 17;
pub const VSTATUS: usize = 18;
pub const NCCS: usize = 20;
pub const _POSIX_VDISABLE: u8 = 0xff;

// Input flags.
pub const IGNBRK: u64 = 0x0000_0001;
pub const BRKINT: u64 = 0x0000_0002;
pub const IGNPAR: u64 = 0x0000_0004;
pub const PARMRK: u64 = 0x0000_0008;
pub const INPCK: u64 = 0x0000_0010;
pub const ISTRIP: u64 = 0x0000_0020;
pub const INLCR: u64 = 0x0000_0040;
pub const IGNCR: u64 = 0x0000_0080;
pub const ICRNL: u64 = 0x0000_0100;
pub const IXON: u64 = 0x0000_0200;
pub const IXOFF: u64 = 0x0000_0400;
pub const IXANY: u64 = 0x0000_0800;
pub const IMAXBEL: u64 = 0x0000_2000;
pub const IUTF8: u64 = 0x0000_4000;

// Output flags.
pub const OPOST: u64 = 0x0000_0001;
pub const ONLCR: u64 = 0x0000_0002;
pub const OXTABS: u64 = 0x0000_0004;
pub const ONOEOT: u64 = 0x0000_0008;

// Control flags.
pub const CIGNORE: u64 = 0x0000_0001;
pub const CSIZE: u64 = 0x0000_0300;
pub const CS5: u64 = 0x0000_0000;
pub const CS6: u64 = 0x0000_0100;
pub const CS7: u64 = 0x0000_0200;
pub const CS8: u64 = 0x0000_0300;
pub const CSTOPB: u64 = 0x0000_0400;
pub const CREAD: u64 = 0x0000_0800;
pub const PARENB: u64 = 0x0000_1000;
pub const PARODD: u64 = 0x0000_2000;
pub const HUPCL: u64 = 0x0000_4000;
pub const CLOCAL: u64 = 0x0000_8000;

// Local flags.
pub const ECHOKE: u64 = 0x0000_0001;
pub const ECHOE: u64 = 0x0000_0002;
pub const ECHOK: u64 = 0x0000_0004;
pub const ECHO: u64 = 0x0000_0008;
pub const ECHONL: u64 = 0x0000_0010;
pub const ECHOPRT: u64 = 0x0000_0020;
pub const ECHOCTL: u64 = 0x0000_0040;
pub const ISIG: u64 = 0x0000_0080;
pub const ICANON: u64 = 0x0000_0100;
pub const ALTWERASE: u64 = 0x0000_0200;
pub const IEXTEN: u64 = 0x0000_0400;
pub const EXTPROC: u64 = 0x0000_0800;
pub const TOSTOP: u64 = 0x0040_0000;
pub const FLUSHO: u64 = 0x0080_0000;
pub const NOKERNINFO: u64 = 0x0200_0000;
pub const PENDIN: u64 = 0x2000_0000;
pub const NOFLSH: u64 = 0x8000_0000;

// Termios ioctls (`<sys/ttycom.h>`, `_IOC` encoding for LP64 `user_termios`,
// which is 72 bytes). These numeric values are the Darwin arm64 ABI.
pub const TIOCGETA: u64 = 0x4048_7413;
pub const TIOCSETA: u64 = 0x8048_7414;
pub const TIOCSETAW: u64 = 0x8048_7415;
pub const TIOCSETAF: u64 = 0x8048_7416;
pub const TIOCGETD: u64 = 0x4004_741a;
pub const TIOCSETD: u64 = 0x8004_741b;
pub const TIOCSCTTY: u64 = 0x2000_7461;
pub const TIOCNOTTY: u64 = 0x2000_7471;
pub const TIOCGPGRP: u64 = 0x4004_7477;
pub const TIOCSPGRP: u64 = 0x8004_7476;
pub const TIOCGWINSZ: u64 = 0x4008_7468;
pub const TIOCSWINSZ: u64 = 0x8008_7467;
pub const TIOCFLUSH: u64 = 0x8004_7410;
pub const TIOCEXCL: u64 = 0x2000_740d;
pub const TIOCNXCL: u64 = 0x2000_740e;
pub const TIOCDRAIN: u64 = 0x2000_745e;
pub const TIOCOUTQ: u64 = 0x4004_7473;
pub const TIOCSTI: u64 = 0x8001_7472;
pub const TIOCSTART: u64 = 0x2000_746e;
pub const TIOCSTOP: u64 = 0x2000_746f;
pub const TIOCIXON: u64 = 0x2000_7481;
pub const TIOCIXOFF: u64 = 0x2000_7480;
pub const TIOCSTAT: u64 = 0x2000_7465;
pub const TIOCMGET: u64 = 0x4004_746a;
pub const TIOCMSET: u64 = 0x8004_746d;
pub const TIOCMBIS: u64 = 0x8004_746c;
pub const TIOCMBIC: u64 = 0x8004_746b;
pub const FIOASYNC: u64 = 0x8004_667d;
pub const TIOCSDRAINWAIT: u64 = 0x8004_7457;
pub const TIOCGDRAINWAIT: u64 = 0x4004_7456;
// BSD pty ioctls (`<sys/ttycom.h>` on Darwin arm64).
pub const TIOCPTYGRANT: u64 = 0x2000_7454;
pub const TIOCPTYGNAME: u64 = 0x4080_7453;
pub const TIOCPTYUNLK: u64 = 0x2000_7452;
pub const TIOCPKT: u64 = 0x8004_7470;
pub const TIOCSIG: u64 = 0x2000_745f;
pub const TIOCGPTN: u64 = 0x4004_7430;
pub const TIOCSPTLCK: u64 = 0x8004_7431;
/// `TIOCPKT` status-byte flags.
pub const TIOCPKT_DATA: u8 = 0x00;
pub const TIOCPKT_FLUSHREAD: u8 = 0x01;
pub const TIOCPKT_FLUSHWRITE: u8 = 0x02;
pub const TIOCPKT_STOP: u8 = 0x04;
pub const TIOCPKT_START: u8 = 0x08;
pub const TIOCPKT_NOSTOP: u8 = 0x10;
pub const TIOCPKT_DOSTOP: u8 = 0x20;
pub const TIOCPKT_IOCTL: u8 = 0x40;

/// Standard `B*` speed constants (`c_ispeed`/`c_ospeed` hold the numeric baud).
pub const B9600: u64 = 9600;

/// `struct termios` on LP64 Darwin (`user_termios`, 72 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Termios {
    pub c_iflag: u64,
    pub c_oflag: u64,
    pub c_cflag: u64,
    pub c_lflag: u64,
    pub c_cc: [u8; NCCS],
    pub c_ispeed: u64,
    pub c_ospeed: u64,
}

impl Termios {
    /// Darwin's `TTYDEF` values (`<sys/ttydefaults.h>`): canonical mode with
    /// echo, signals and extended editing, `ICRNL`/`IXON`, `OPOST|ONLCR`.
    pub fn default_tty() -> Self {
        let mut cc = [_POSIX_VDISABLE; NCCS];
        cc[VEOF] = 0x04; // ^D
        cc[VEOL] = 0xff;
        cc[VEOL2] = 0xff;
        cc[VERASE] = 0x7f;
        cc[VWERASE] = 0x17; // ^W
        cc[VKILL] = 0x15; // ^U
        cc[VREPRINT] = 0x12; // ^R
        cc[VINTR] = 0x03; // ^C
        cc[VQUIT] = 0x1c; // ^\
        cc[VSUSP] = 0x1a; // ^Z
        cc[VDSUSP] = 0x19; // ^Y
        cc[VSTART] = 0x11; // ^Q
        cc[VSTOP] = 0x13; // ^S
        cc[VLNEXT] = 0x16; // ^V
        cc[VDISCARD] = 0x0f; // ^O
        cc[VMIN] = 1;
        cc[VTIME] = 0;
        cc[VSTATUS] = 0x14; // ^T
        Self {
            c_iflag: BRKINT | ICRNL | IMAXBEL | IXON | IXANY,
            c_oflag: OPOST | ONLCR,
            c_cflag: CREAD | CS8 | HUPCL,
            c_lflag: ECHO | ICANON | ISIG | IEXTEN | ECHOE | ECHOKE | ECHOCTL,
            c_cc: cc,
            c_ispeed: B9600,
            c_ospeed: B9600,
        }
    }

    /// Encodes the 72-byte LP64 `struct termios` (`user_termios`).
    pub fn encode(&self) -> [u8; 72] {
        let mut out = [0u8; 72];
        out[0..8].copy_from_slice(&self.c_iflag.to_le_bytes());
        out[8..16].copy_from_slice(&self.c_oflag.to_le_bytes());
        out[16..24].copy_from_slice(&self.c_cflag.to_le_bytes());
        out[24..32].copy_from_slice(&self.c_lflag.to_le_bytes());
        out[32..32 + NCCS].copy_from_slice(&self.c_cc);
        // c_cc spans 32..52; 4 bytes padding align c_ispeed to offset 56.
        out[56..64].copy_from_slice(&self.c_ispeed.to_le_bytes());
        out[64..72].copy_from_slice(&self.c_ospeed.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 72 {
            return None;
        }
        let u64_at = |off: usize| -> u64 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[off..off + 8]);
            u64::from_le_bytes(b)
        };
        let mut cc = [_POSIX_VDISABLE; NCCS];
        cc.copy_from_slice(&bytes[32..32 + NCCS]);
        let mut t = Self {
            c_iflag: u64_at(0),
            c_oflag: u64_at(8),
            c_cflag: u64_at(16),
            c_lflag: u64_at(24),
            c_cc: cc,
            c_ispeed: u64_at(56),
            c_ospeed: u64_at(64),
        };
        if t.c_ispeed == 0 {
            t.c_ispeed = t.c_ospeed;
        }
        Some(t)
    }

    pub fn is_canonical(&self) -> bool {
        self.c_lflag & ICANON != 0
    }

    pub fn echo_enabled(&self) -> bool {
        self.c_lflag & ECHO != 0
    }
}

/// Darwin `struct winsize` (8 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Winsize {
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
}

impl Default for Winsize {
    fn default() -> Self {
        Self {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }
}

impl Winsize {
    pub fn encode(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&self.ws_row.to_le_bytes());
        out[2..4].copy_from_slice(&self.ws_col.to_le_bytes());
        out[4..6].copy_from_slice(&self.ws_xpixel.to_le_bytes());
        out[6..8].copy_from_slice(&self.ws_ypixel.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 8 {
            return None;
        }
        Some(Self {
            ws_row: u16::from_le_bytes([bytes[0], bytes[1]]),
            ws_col: u16::from_le_bytes([bytes[2], bytes[3]]),
            ws_xpixel: u16::from_le_bytes([bytes[4], bytes[5]]),
            ws_ypixel: u16::from_le_bytes([bytes[6], bytes[7]]),
        })
    }
}

// ---------------------------------------------------------------------------
// Host backend abstraction
// ---------------------------------------------------------------------------

/// Result of one backend input read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TtyInput {
    /// Bytes produced by the host terminal (UTF-8 / ANSI escape sequences as
    /// appropriate for the host keyboard).
    Bytes(Vec<u8>),
    /// Non-blocking read found nothing available.
    WouldBlock,
    /// The host stream reached end-of-file (closed console/pipe).
    Eof,
    /// Host I/O error, carrying the Darwin errno to report.
    Error(u64),
}

/// Host console / input-output backend behind a [`Tty`].
pub trait TtyBackend {
    /// True for a real host console (as opposed to test/fake backends).
    fn is_console(&self) -> bool {
        false
    }
    /// Non-blocking check for available host input. Must not lose bytes.
    fn poll_input(&mut self) -> bool;
    /// Read host input. `block` asks to wait until at least one byte/event is
    /// available; non-blocking returns [`TtyInput::WouldBlock`] when empty.
    fn read_input(&mut self, block: bool) -> TtyInput;
    /// Wait up to `timeout` (or forever for `None`) for input readiness.
    /// Default returns false (no wait support).
    fn wait_input(&mut self, _timeout: Option<Duration>) -> bool {
        false
    }
    /// Write bytes to the host terminal (UTF-8 / ANSI output).
    fn write_output(&mut self, data: &[u8], is_stderr: bool) -> Result<(), u64>;
    /// Current window size (rows/cols; zero values mean "use fallback").
    fn window_size(&mut self) -> Winsize {
        Winsize::default()
    }
    /// Called when the tty is attached (e.g. switch host console to raw mode).
    fn enter_tty(&mut self) {}
    /// Called when the tty is detached/destroyed (restore host console mode).
    fn leave_tty(&mut self) {}
}

/// In-memory backend for kernel unit tests and non-console harnesses.
#[derive(Debug, Default)]
pub struct MemoryTtyBackend {
    input: VecDeque<u8>,
    output: Vec<u8>,
    stderr_output: Vec<u8>,
    rows: u16,
    cols: u16,
    console: bool,
    eof: bool,
}

impl MemoryTtyBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_console(mut self, console: bool) -> Self {
        self.console = console;
        self
    }

    pub fn with_window(mut self, rows: u16, cols: u16) -> Self {
        self.rows = rows;
        self.cols = cols;
        self
    }

    /// Queues bytes as if typed on the host keyboard.
    pub fn push_input(&mut self, bytes: &[u8]) {
        self.input.extend(bytes.iter().copied());
    }

    pub fn set_eof(&mut self) {
        self.eof = true;
    }

    pub fn output(&self) -> &[u8] {
        &self.output
    }

    pub fn stderr_output(&self) -> &[u8] {
        &self.stderr_output
    }

    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    pub fn clear_output(&mut self) {
        self.output.clear();
        self.stderr_output.clear();
    }
}

impl TtyBackend for MemoryTtyBackend {
    fn is_console(&self) -> bool {
        self.console
    }

    fn poll_input(&mut self) -> bool {
        !self.input.is_empty()
    }

    fn read_input(&mut self, _block: bool) -> TtyInput {
        if self.input.is_empty() {
            if self.eof {
                return TtyInput::Eof;
            }
            return TtyInput::WouldBlock;
        }
        let n = self.input.len().min(64);
        TtyInput::Bytes(self.input.drain(..n).collect())
    }

    fn write_output(&mut self, data: &[u8], is_stderr: bool) -> Result<(), u64> {
        if is_stderr {
            self.stderr_output.extend_from_slice(data);
        } else {
            self.output.extend_from_slice(data);
        }
        Ok(())
    }

    fn window_size(&mut self) -> Winsize {
        if self.rows == 0 || self.cols == 0 {
            Winsize::default()
        } else {
            Winsize {
                ws_row: self.rows,
                ws_col: self.cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Windows console backend
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod windows_console {
    use super::{TtyBackend, TtyInput, Winsize};
    use std::collections::VecDeque;
    use std::ffi::c_void;
    use std::time::{Duration, Instant};

    type Handle = *mut c_void;
    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const INVALID_HANDLE_VALUE: isize = -1;

    const ENABLE_PROCESSED_INPUT: u32 = 0x0001;
    const ENABLE_LINE_INPUT: u32 = 0x0002;
    const ENABLE_ECHO_INPUT: u32 = 0x0004;
    const ENABLE_WINDOW_INPUT: u32 = 0x0008;
    const ENABLE_MOUSE_INPUT: u32 = 0x0010;
    const ENABLE_QUICK_EDIT_MODE: u32 = 0x0040;
    const ENABLE_EXTENDED_FLAGS: u32 = 0x0080;
    const ENABLE_VIRTUAL_TERMINAL_INPUT: u32 = 0x0200;

    const ENABLE_PROCESSED_OUTPUT: u32 = 0x0001;
    const ENABLE_WRAP_AT_EOL_OUTPUT: u32 = 0x0002;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;

    const WAIT_OBJECT_0: u32 = 0;
    const INFINITE: u32 = 0xFFFF_FFFF;

    const KEY_EVENT: u16 = 1;
    const WINDOW_BUFFER_SIZE_EVENT: u16 = 4;

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct Coord {
        x: i16,
        y: i16,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct SmallRect {
        left: i16,
        top: i16,
        right: i16,
        bottom: i16,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct ConsoleScreenBufferInfo {
        size: Coord,
        cursor_position: Coord,
        attributes: u16,
        window: SmallRect,
        maximum_window_size: Coord,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> Handle;
        fn GetConsoleMode(h_console_handle: Handle, lp_mode: *mut u32) -> i32;
        fn SetConsoleMode(h_console_handle: Handle, dw_mode: u32) -> i32;
        fn GetConsoleScreenBufferInfo(
            h_console_output: Handle,
            lp_info: *mut ConsoleScreenBufferInfo,
        ) -> i32;
        fn PeekConsoleInputW(
            h_console_input: Handle,
            lp_buffer: *mut c_void,
            n_length: u32,
            lp_number_read: *mut u32,
        ) -> i32;
        fn ReadConsoleInputW(
            h_console_input: Handle,
            lp_buffer: *mut c_void,
            n_length: u32,
            lp_number_read: *mut u32,
        ) -> i32;
        fn WriteFile(
            h_file: Handle,
            lp_buffer: *const c_void,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
        fn SetConsoleOutputCP(w_code_page_id: u32) -> i32;
        fn GetConsoleOutputCP() -> u32;
    }

    const CP_UTF8: u32 = 65001;
    // INPUT_RECORD is 20 bytes on Windows (2-byte event type + 2 padding +
    // 16-byte union). KEY_EVENT_RECORD starts at offset 4.
    const INPUT_RECORD_SIZE: usize = 20;

    /// Windows console backend backed by `ReadConsoleInputW`/`WriteFile`.
    pub struct WindowsConsoleBackend {
        stdin: Handle,
        stdout: Handle,
        stderr: Handle,
        saved_in: u32,
        saved_out: u32,
        saved_err: u32,
        saved_cp: u32,
        pending: VecDeque<u8>,
        high_surrogate: Option<u16>,
        rows: u16,
        cols: u16,
        active: bool,
    }

    impl WindowsConsoleBackend {
        /// Returns a backend only when both stdin and stdout are real Windows
        /// consoles (redirected/piped streams keep the synthetic console).
        pub fn detect() -> Option<Self> {
            // SAFETY: plain Win32 handle/mode queries with valid out pointers.
            unsafe {
                let stdin = GetStdHandle(STD_INPUT_HANDLE);
                let stdout = GetStdHandle(STD_OUTPUT_HANDLE);
                let stderr = GetStdHandle(STD_ERROR_HANDLE);
                if stdin.is_null()
                    || stdout.is_null()
                    || stdin as isize == INVALID_HANDLE_VALUE
                    || stdout as isize == INVALID_HANDLE_VALUE
                {
                    return None;
                }
                let mut in_mode = 0u32;
                let mut out_mode = 0u32;
                let mut err_mode = 0u32;
                if GetConsoleMode(stdin, &mut in_mode) == 0
                    || GetConsoleMode(stdout, &mut out_mode) == 0
                {
                    return None;
                }
                let _has_err = GetConsoleMode(stderr, &mut err_mode) != 0;
                let saved_cp = GetConsoleOutputCP();
                Some(Self {
                    stdin,
                    stdout,
                    stderr,
                    saved_in: in_mode,
                    saved_out: out_mode,
                    saved_err: err_mode,
                    saved_cp,
                    pending: VecDeque::new(),
                    high_surrogate: None,
                    rows: 24,
                    cols: 80,
                    active: false,
                })
            }
        }

        fn update_window_size(&mut self) {
            let mut info = ConsoleScreenBufferInfo::default();
            // SAFETY: valid handle and out pointer.
            let ok = unsafe { GetConsoleScreenBufferInfo(self.stdout, &mut info) };
            if ok != 0 {
                let cols = info.window.right - info.window.left + 1;
                let rows = info.window.bottom - info.window.top + 1;
                if cols > 0 && rows > 0 {
                    self.cols = cols as u16;
                    self.rows = rows as u16;
                } else if info.size.x > 0 && info.size.y > 0 {
                    self.cols = info.size.x as u16;
                    self.rows = info.size.y as u16;
                }
            }
        }

        /// Peeks one input record without consuming it.
        fn peek_record(&self) -> Option<[u8; INPUT_RECORD_SIZE]> {
            let mut rec = [0u8; INPUT_RECORD_SIZE];
            let mut read = 0u32;
            // SAFETY: buffer is 20 bytes and writable; read out pointer valid.
            let ok = unsafe {
                PeekConsoleInputW(self.stdin, rec.as_mut_ptr() as *mut c_void, 1, &mut read)
            };
            if ok == 0 || read == 0 {
                None
            } else {
                Some(rec)
            }
        }

        fn read_record(&self) -> Option<[u8; INPUT_RECORD_SIZE]> {
            let mut rec = [0u8; INPUT_RECORD_SIZE];
            let mut read = 0u32;
            // SAFETY: buffer is 20 bytes and writable; read out pointer valid.
            let ok = unsafe {
                ReadConsoleInputW(self.stdin, rec.as_mut_ptr() as *mut c_void, 1, &mut read)
            };
            if ok == 0 || read == 0 {
                None
            } else {
                Some(rec)
            }
        }

        fn record_event_type(rec: &[u8; INPUT_RECORD_SIZE]) -> u16 {
            u16::from_le_bytes([rec[0], rec[1]])
        }

        fn key_is_down(rec: &[u8; INPUT_RECORD_SIZE]) -> bool {
            i32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]) != 0
        }

        fn translate_key(&mut self, rec: &[u8; INPUT_RECORD_SIZE]) -> Vec<u8> {
            let repeat = u16::from_le_bytes([rec[8], rec[9]]).clamp(1, 32);
            let vk = u16::from_le_bytes([rec[10], rec[11]]);
            let uc = u16::from_le_bytes([rec[14], rec[15]]);
            let state = u32::from_le_bytes([rec[16], rec[17], rec[18], rec[19]]);
            let alt = state & 0x0001 != 0 || state & 0x0002 != 0; // RIGHT_ALT | LEFT_ALT
            let ctrl = state & 0x0004 != 0 || state & 0x0008 != 0; // RIGHT_CTRL | LEFT_CTRL
            let shift = state & 0x0010 != 0;

            let mut bytes = Vec::new();
            if alt {
                // Meta/Alt prefix: ESC. AltGr sends Alt+Ctrl; skip the ESC
                // prefix for that combination.
                if !ctrl {
                    bytes.push(0x1b);
                }
            }
            match vk {
                0x26 => bytes.extend_from_slice(b"\x1b[A"), // Up
                0x28 => bytes.extend_from_slice(b"\x1b[B"), // Down
                0x27 => bytes.extend_from_slice(b"\x1b[C"), // Right
                0x25 => bytes.extend_from_slice(b"\x1b[D"), // Left
                0x24 => bytes.extend_from_slice(if ctrl { b"\x1b[1;5H" } else { b"\x1b[H" }),
                0x23 => bytes.extend_from_slice(if ctrl { b"\x1b[1;5F" } else { b"\x1b[F" }),
                0x21 => bytes.extend_from_slice(if shift { b"\x1b[5;2~" } else { b"\x1b[5~" }),
                0x22 => bytes.extend_from_slice(if shift { b"\x1b[6;2~" } else { b"\x1b[6~" }),
                0x2d => bytes.extend_from_slice(b"\x1b[2~"),
                0x2e => bytes.extend_from_slice(b"\x1b[3~"),
                0x08 => bytes.push(0x7f), // Backspace -> DEL (Unix VERASE)
                0x09 => bytes.push(b'\t'),
                0x0d => bytes.push(b'\r'),
                0x1b => bytes.push(0x1b),
                0x70 => bytes.extend_from_slice(b"\x1bOP"),
                0x71 => bytes.extend_from_slice(b"\x1bOQ"),
                0x72 => bytes.extend_from_slice(b"\x1bOR"),
                0x73 => bytes.extend_from_slice(b"\x1bOS"),
                0x74 => bytes.extend_from_slice(b"\x1b[15~"),
                0x75 => bytes.extend_from_slice(b"\x1b[17~"),
                0x76 => bytes.extend_from_slice(b"\x1b[18~"),
                0x77 => bytes.extend_from_slice(b"\x1b[19~"),
                0x78 => bytes.extend_from_slice(b"\x1b[20~"),
                0x79 => bytes.extend_from_slice(b"\x1b[21~"),
                0x7a => bytes.extend_from_slice(b"\x1b[23~"),
                0x7b => bytes.extend_from_slice(b"\x1b[24~"),
                _ => {}
            }
            let produced_special = !bytes.is_empty();
            if !produced_special {
                let code = if uc != 0 {
                    Some(uc)
                } else if vk == 0x20 {
                    Some(b' ' as u16)
                } else {
                    None
                };
                if let Some(mut code) = code {
                    let ctrl = ctrl && !alt;
                    if ctrl {
                        let lower = if (b'A' as u16..=b'Z' as u16).contains(&code) {
                            code + 32
                        } else {
                            code
                        };
                        if (b'a' as u16..=b'z' as u16).contains(&lower) {
                            bytes.push((lower as u8) & 0x1f);
                            code = 0;
                        } else if code < 0x20 {
                            bytes.push(code as u8);
                            code = 0;
                        } else if code == 0x3f || code == 0x7f {
                            bytes.push(0x7f);
                            code = 0;
                        } else if code == 0x20 {
                            bytes.push(0);
                            code = 0;
                        }
                    }
                    if code != 0 {
                        if (0xD800..=0xDBFF).contains(&code) {
                            self.high_surrogate = Some(code);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            if let Some(high) = self.high_surrogate.take() {
                                let cp = 0x10000
                                    + (((high as u32) - 0xD800) << 10)
                                    + ((code as u32) - 0xDC00);
                                if let Some(ch) = char::from_u32(cp) {
                                    let mut buf = [0u8; 4];
                                    bytes.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                                }
                            }
                        } else {
                            self.high_surrogate = None;
                            if let Some(ch) = char::from_u32(code as u32) {
                                let mut buf = [0u8; 4];
                                bytes.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            }
                        }
                    }
                }
            }
            if bytes.is_empty() {
                return Vec::new();
            }
            let mut repeated = Vec::with_capacity(bytes.len() * repeat as usize);
            for _ in 0..repeat {
                repeated.extend_from_slice(&bytes);
            }
            repeated
        }

        /// Drains non-key events and reports whether a key-down event is ready.
        fn fill_pending_nonblocking(&mut self) -> bool {
            if !self.pending.is_empty() {
                return true;
            }
            loop {
                let Some(rec) = self.peek_record() else {
                    return false;
                };
                let typ = Self::record_event_type(&rec);
                if typ == KEY_EVENT {
                    if !Self::key_is_down(&rec) {
                        let _ = self.read_record();
                        continue;
                    }
                    // Only consume when the key translates to bytes; keys
                    // with no translation (e.g. modifier-only) are dropped.
                    let bytes = self.translate_key(&rec);
                    if bytes.is_empty() {
                        let _ = self.read_record();
                        continue;
                    }
                    // Leave the key in the console queue for read_input; but
                    // translation is deterministic, so consume now and stash.
                    let _ = self.read_record();
                    self.pending.extend(bytes);
                    return true;
                }
                // Window-size/mouse/focus events: consume (refresh window).
                let _ = self.read_record();
                if typ == WINDOW_BUFFER_SIZE_EVENT {
                    self.update_window_size();
                }
            }
        }
    }

    impl TtyBackend for WindowsConsoleBackend {
        fn is_console(&self) -> bool {
            true
        }

        fn poll_input(&mut self) -> bool {
            self.fill_pending_nonblocking()
        }

        fn read_input(&mut self, block: bool) -> TtyInput {
            if self.pending.is_empty() && !self.fill_pending_nonblocking() {
                if !block {
                    return TtyInput::WouldBlock;
                }
                loop {
                    if self.fill_pending_nonblocking() {
                        break;
                    }
                    let Some(rec) = self.read_record() else {
                        return TtyInput::Error(crate::abi::EIO);
                    };
                    let typ = Self::record_event_type(&rec);
                    if typ == KEY_EVENT && Self::key_is_down(&rec) {
                        let bytes = self.translate_key(&rec);
                        if !bytes.is_empty() {
                            self.pending.extend(bytes);
                            break;
                        }
                    } else if typ == WINDOW_BUFFER_SIZE_EVENT {
                        self.update_window_size();
                    }
                }
            }
            let n = self.pending.len().min(64);
            if n == 0 {
                return TtyInput::WouldBlock;
            }
            TtyInput::Bytes(self.pending.drain(..n).collect())
        }

        fn wait_input(&mut self, timeout: Option<Duration>) -> bool {
            if self.fill_pending_nonblocking() {
                return true;
            }
            let deadline = timeout.map(|d| Instant::now() + d);
            loop {
                let wait_ms = match deadline {
                    None => INFINITE,
                    Some(deadline) => {
                        let now = Instant::now();
                        if now >= deadline {
                            return false;
                        }
                        let remain = deadline.duration_since(now);
                        let ms = remain.as_millis();
                        if ms == 0 {
                            // Sub-millisecond remainder: poll once more and
                            // report timeout if still not ready.
                            return self.fill_pending_nonblocking();
                        }
                        ms.min(INFINITE as u128 - 1) as u32
                    }
                };
                // SAFETY: valid console input handle.
                let wait = unsafe { WaitForSingleObject(self.stdin, wait_ms) };
                if wait == WAIT_OBJECT_0 {
                    if self.fill_pending_nonblocking() {
                        return true;
                    }
                    // Woke for a non-key record that was consumed; loop.
                    if deadline.is_none() {
                        continue;
                    }
                } else {
                    // WAIT_TIMEOUT or a wait failure: no input became ready.
                    return false;
                }
            }
        }

        fn write_output(&mut self, data: &[u8], is_stderr: bool) -> Result<(), u64> {
            let handle = if is_stderr && !self.stderr.is_null() {
                self.stderr
            } else {
                self.stdout
            };
            let mut offset = 0usize;
            while offset < data.len() {
                let chunk = (data.len() - offset).min(u32::MAX as usize);
                let mut written = 0u32;
                // SAFETY: valid handle, buffer pointer, and out pointer.
                let ok = unsafe {
                    WriteFile(
                        handle,
                        data[offset..].as_ptr() as *const c_void,
                        chunk as u32,
                        &mut written,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 || written == 0 {
                    return Err(crate::abi::EIO);
                }
                offset += written as usize;
            }
            Ok(())
        }

        fn window_size(&mut self) -> Winsize {
            self.update_window_size();
            Winsize {
                ws_row: self.rows.max(1),
                ws_col: self.cols.max(1),
                ws_xpixel: 0,
                ws_ypixel: 0,
            }
        }

        fn enter_tty(&mut self) {
            if self.active {
                return;
            }
            self.active = true;
            // SAFETY: handles and modes validated in detect().
            unsafe {
                let in_mode = (self.saved_in
                    & !(ENABLE_PROCESSED_INPUT
                        | ENABLE_LINE_INPUT
                        | ENABLE_ECHO_INPUT
                        | ENABLE_MOUSE_INPUT
                        | ENABLE_QUICK_EDIT_MODE
                        | ENABLE_VIRTUAL_TERMINAL_INPUT))
                    | ENABLE_WINDOW_INPUT
                    | ENABLE_EXTENDED_FLAGS;
                let _ = SetConsoleMode(self.stdin, in_mode);
                let mut out_mode = self.saved_out
                    | ENABLE_PROCESSED_OUTPUT
                    | ENABLE_WRAP_AT_EOL_OUTPUT
                    | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
                if SetConsoleMode(self.stdout, out_mode) == 0 {
                    // Older host consoles may reject the VT flag; keep the
                    // processed-output bits that do work.
                    out_mode &= !ENABLE_VIRTUAL_TERMINAL_PROCESSING;
                    let _ = SetConsoleMode(self.stdout, out_mode);
                }
                if !self.stderr.is_null() && self.stderr as isize != INVALID_HANDLE_VALUE {
                    let _ = SetConsoleMode(self.stderr, out_mode);
                }
                let _ = SetConsoleOutputCP(CP_UTF8);
            }
            self.update_window_size();
        }

        fn leave_tty(&mut self) {
            if !self.active {
                return;
            }
            self.active = false;
            // SAFETY: handles validated in detect(); restore original modes.
            unsafe {
                let _ = SetConsoleMode(self.stdin, self.saved_in);
                let _ = SetConsoleMode(self.stdout, self.saved_out);
                if !self.stderr.is_null() && self.stderr as isize != INVALID_HANDLE_VALUE {
                    let _ = SetConsoleMode(self.stderr, self.saved_err);
                }
                if self.saved_cp != 0 {
                    let _ = SetConsoleOutputCP(self.saved_cp);
                }
            }
        }
    }

    impl Drop for WindowsConsoleBackend {
        fn drop(&mut self) {
            self.leave_tty();
        }
    }
}

#[cfg(windows)]
pub use windows_console::WindowsConsoleBackend;

/// Attach the Windows host console when stdin and stdout are both consoles.
/// Returns `None` when running redirected/piped or on other hosts.
pub fn detect_host_console() -> Option<Box<dyn TtyBackend>> {
    #[cfg(windows)]
    {
        WindowsConsoleBackend::detect().map(|b| Box::new(b) as Box<dyn TtyBackend>)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

// ---------------------------------------------------------------------------
// Line discipline / Tty
// ---------------------------------------------------------------------------

/// Outcome of a prepared line-discipline read step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtyRead {
    /// Number of bytes copied into the caller's buffer.
    Bytes(usize),
    /// Canonical EOF (Ctrl-D on an empty line / hangup).
    Eof,
    /// Non-blocking and no data ready.
    WouldBlock,
    /// A signal character was generated (the caller should deliver pending
    /// signals and let the read return `EINTR`).
    Interrupted,
    /// Host backend I/O error (Darwin errno).
    Error(u64),
}

/// Which terminal end a kernel tty descriptor refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TtyEndpoint {
    /// The host console / synthetic stdio terminal.
    #[default]
    Console,
    /// The master (mux) side of pseudo-terminal `id`.
    PtyMaster(u32),
    /// The slave (replica) side of pseudo-terminal `id`.
    PtySlave(u32),
}

/// One kernel tty descriptor opened through `/dev/console`, `/dev/tty`,
/// `/dev/stdin`, `/dev/stdout`, `/dev/stderr`, `/dev/ptmx` or `/dev/pts/N`
/// (fds >= 3). The VFS reserves the descriptor number so it shares the guest
/// fd table with files/pipes.
#[derive(Debug, Clone)]
pub struct TtyFd {
    pub path: String,
    pub readable: bool,
    pub writable: bool,
    pub nonblock: bool,
    pub cloexec: bool,
    pub stderr: bool,
    pub endpoint: TtyEndpoint,
}

impl TtyFd {
    pub fn from_open_flags(path: &str, flags: i32) -> Self {
        use macsandbox_vfs::abi::{O_ACCMODE, O_CLOEXEC, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY};
        let acc = flags & O_ACCMODE;
        Self {
            path: path.to_string(),
            readable: acc == O_RDONLY || acc == O_RDWR,
            writable: acc == O_WRONLY || acc == O_RDWR,
            nonblock: flags & O_NONBLOCK != 0,
            cloexec: flags & O_CLOEXEC != 0,
            stderr: path == "/dev/stderr",
            endpoint: TtyEndpoint::Console,
        }
    }

    pub fn with_endpoint(mut self, endpoint: TtyEndpoint) -> Self {
        self.endpoint = endpoint;
        self
    }
}

/// Kernel tty object: termios, line discipline, window size and host backend.
pub struct Tty {
    pub termios: Termios,
    pub winsize: Winsize,
    /// Last window size reported by the backend, used to distinguish a real
    /// host resize from a size overridden with `TIOCSWINSZ`.
    backend_winsize: Winsize,
    /// Foreground process group of this terminal (0 when unset).
    pub fg_pgid: i32,
    /// Sessions for which this tty is the controlling terminal.
    pub controlling_sessions: BTreeSet<i32>,
    pub exclusive: bool,
    backend: Box<dyn TtyBackend>,
    /// Bytes ready to be returned by `read` (completed canonical lines or raw
    /// input).
    pending: VecDeque<u8>,
    /// Current canonical input line being edited.
    line: Vec<u8>,
    /// Pending signal characters to deliver to the foreground process group.
    pending_signals: VecDeque<u32>,
    /// Canonical EOF was requested by Ctrl-D on an empty line.
    eof_pending: bool,
    /// Backend signaled EOF/hangup.
    backend_eof: bool,
    /// Next character is literal (VLNEXT).
    lnext: bool,
    /// Output is stopped by ^S (XOFF).
    output_stopped: bool,
    /// Last input was a CR for ECHONL / echo handling.
    activated: bool,
}

impl Tty {
    pub fn new(mut backend: Box<dyn TtyBackend>) -> Self {
        let mut winsize = backend.window_size();
        if winsize.ws_row == 0 || winsize.ws_col == 0 {
            winsize = Winsize::default();
        }
        Self {
            termios: Termios::default_tty(),
            winsize,
            backend_winsize: winsize,
            fg_pgid: 0,
            controlling_sessions: BTreeSet::new(),
            exclusive: false,
            backend,
            pending: VecDeque::new(),
            line: Vec::new(),
            pending_signals: VecDeque::new(),
            eof_pending: false,
            backend_eof: false,
            lnext: false,
            output_stopped: false,
            activated: false,
        }
    }

    /// Activates the backend (switches a real console into raw input mode).
    pub fn activate(&mut self) {
        if !self.activated {
            self.backend.enter_tty();
            self.activated = true;
            let ws = self.backend.window_size();
            if ws.ws_row != 0 && ws.ws_col != 0 {
                self.winsize = ws;
            }
        }
    }

    /// Detaches the backend (restores a real console).
    pub fn deactivate(&mut self) {
        if self.activated {
            self.backend.leave_tty();
            self.activated = false;
        }
    }

    pub fn backend_is_console(&self) -> bool {
        self.backend.is_console()
    }

    /// Refreshes and returns the window size, adopting the backend's size
    /// only when the host window actually changed since the last refresh (so
    /// a guest `TIOCSWINSZ` override is preserved).
    pub fn refresh_winsize(&mut self) -> Winsize {
        let ws = self.backend.window_size();
        if ws.ws_row != 0 && ws.ws_col != 0 && ws != self.backend_winsize {
            self.backend_winsize = ws;
            self.winsize = ws;
        }
        self.winsize
    }

    pub fn set_winsize(&mut self, ws: Winsize) -> bool {
        if self.winsize != ws {
            self.winsize = ws;
            true
        } else {
            false
        }
    }

    pub fn take_signals(&mut self) -> Vec<u32> {
        self.pending_signals.drain(..).collect()
    }

    pub fn has_pending_signals(&self) -> bool {
        !self.pending_signals.is_empty()
    }

    /// Snapshot of queued line-discipline signals (without consuming them),
    /// used by the pty master path to deliver signals to the current
    /// foreground pgrp immediately while keeping the slave's next read
    /// interruptible with EINTR.
    pub fn pending_signal_list(&self) -> Vec<u32> {
        self.pending_signals.iter().copied().collect()
    }

    /// Number of bytes immediately readable (`FIONREAD`): completed lines or
    /// raw queued bytes.
    pub fn readable_bytes(&self) -> usize {
        self.pending.len()
    }

    /// True when a non-blocking attempt to read from the tty would return
    /// data, EOF, or an interruption rather than would-block.
    pub fn read_ready(&mut self) -> bool {
        if self.pending_signals.is_empty() {
            self.poll_backend_once();
        }
        if !self.pending_signals.is_empty() {
            return true;
        }
        let canonical = self.termios.c_lflag & ICANON != 0;
        if canonical {
            !self.pending.is_empty() || self.eof_pending || self.backend_eof
        } else if self.pending.is_empty() {
            self.eof_pending
                || self.backend_eof
                || (self.termios.c_cc[VMIN] == 0 && self.termios.c_cc[VTIME] == 0)
        } else {
            self.raw_min_ready() || self.termios.c_cc[VMIN] == 0
        }
    }

    /// Readiness for `poll`/`select`/`kevent`: polls the host backend
    /// non-blockingly and reports whether guest `read` would return data/EOF.
    pub fn poll_readable(&mut self) -> bool {
        if self.pending.is_empty() && !self.eof_pending && !self.backend_eof {
            self.poll_backend_once();
        }
        !self.pending.is_empty()
            || self.eof_pending
            || !self.pending_signals.is_empty()
            || (self.backend_eof && self.pending.is_empty())
    }

    /// Waits for host input readiness (used by select/poll waiting on a tty).
    pub fn wait_input(&mut self, timeout: Option<Duration>) -> bool {
        if self.poll_readable() {
            return true;
        }
        if self.backend.wait_input(timeout) {
            self.poll_backend_once();
            true
        } else {
            self.poll_readable()
        }
    }

    /// Flushes input state. `FREAD` clears queued/line input; `FWRITE` is a
    /// no-op (output is written synchronously).
    pub fn flush_input(&mut self) {
        self.pending.clear();
        self.line.clear();
        self.eof_pending = false;
        self.lnext = false;
    }

    pub fn start_output(&mut self) {
        self.output_stopped = false;
    }

    pub fn stop_output(&mut self) {
        self.output_stopped = true;
    }

    pub fn output_stopped(&self) -> bool {
        self.output_stopped
    }

    /// Puts one byte into the line discipline (used by `TIOCSTI`).
    pub fn inject_byte(&mut self, byte: u8) {
        self.feed_byte(byte);
    }

    /// Feeds bytes arriving from a pty master into this terminal's line
    /// discipline (canonical editing, echo, signal characters, ...).
    pub fn receive_input(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.feed_byte(byte);
        }
    }

    /// Marks the terminal as hung up (pty master closed): queued input is
    /// flushed, reads report EOF and subsequent slave writes fail with EIO.
    pub fn hangup(&mut self) {
        self.pending.clear();
        self.line.clear();
        self.pending_signals.clear();
        self.eof_pending = false;
        self.lnext = false;
        self.output_stopped = false;
        self.backend_eof = true;
    }

    // -- output -------------------------------------------------------------

    fn process_output(&self, data: &[u8]) -> Vec<u8> {
        let oflag = self.termios.c_oflag;
        if oflag & OPOST == 0 {
            return data.to_vec();
        }
        let mut out = Vec::with_capacity(data.len() + 8);
        for &byte in data {
            if byte == b'\n' && oflag & ONLCR != 0 {
                out.push(b'\r');
                out.push(b'\n');
            } else if byte == 0x04 && oflag & ONOEOT != 0 {
                // discard EOT
            } else if byte == b'\t' && oflag & OXTABS != 0 {
                out.extend_from_slice(b"        ");
            } else {
                out.push(byte);
            }
        }
        out
    }

    fn emit(&mut self, data: &[u8], is_stderr: bool) -> Result<(), u64> {
        if self.output_stopped {
            return Ok(());
        }
        if data.is_empty() {
            return Ok(());
        }
        let processed = self.process_output(data);
        self.backend.write_output(&processed, is_stderr)
    }

    fn emit_echo(&mut self, data: &[u8]) {
        let _ = self.emit(data, false);
    }

    /// Echo one character honoring ECHO/ECHOCTL/ECHONL.
    fn echo_char(&mut self, c: u8) {
        if self.termios.c_lflag & ECHO == 0 {
            if c == b'\n' && self.termios.c_lflag & ECHONL != 0 {
                self.emit_echo(b"\n");
            }
            return;
        }
        if self.termios.c_lflag & ECHOCTL != 0
            && ((c <= 0x1f && c != b'\t' && c != b'\n') || c == 0x7f)
        {
            let mut buf = [b'^', 0u8];
            buf[1] = if c == 0x7f { b'?' } else { c + b'A' - 1 };
            self.emit_echo(&buf);
        } else {
            self.emit_echo(&[c]);
        }
    }

    /// Erases visually with `ECHOE` (`\b \b` repeated).
    fn echo_rub(&mut self, count: usize) {
        if self.termios.c_lflag & (ECHO | ECHOE) != (ECHO | ECHOE) {
            return;
        }
        for _ in 0..count {
            self.emit_echo(b"\x08 \x08");
        }
    }

    /// Writes data to the terminal with output processing (`OPOST`/`ONLCR`).
    pub fn write(&mut self, data: &[u8], is_stderr: bool) -> Result<usize, u64> {
        self.emit(data, is_stderr)?;
        Ok(data.len())
    }

    // -- input line discipline ---------------------------------------------

    fn poll_backend_once(&mut self) {
        if self.pending_signals.is_empty() {
            // Drain whatever the non-blocking backend has queued.
            loop {
                match self.backend.read_input(false) {
                    TtyInput::Bytes(bytes) if !bytes.is_empty() => {
                        for b in bytes {
                            self.feed_byte(b);
                        }
                        // Stop draining once a complete canonical line/signal
                        // is available; leave the rest for the next poll.
                        if !self.pending.is_empty() || self.eof_pending {
                            break;
                        }
                    }
                    TtyInput::Bytes(_) => continue,
                    TtyInput::WouldBlock => break,
                    TtyInput::Eof => {
                        self.backend_eof = true;
                        if !self.line.is_empty() {
                            let line = std::mem::take(&mut self.line);
                            self.pending.extend(line);
                        } else {
                            self.eof_pending = true;
                        }
                        break;
                    }
                    TtyInput::Error(_) => break,
                }
            }
        }
    }

    fn feed_byte(&mut self, mut c: u8) {
        let iflag = self.termios.c_iflag;
        let lflag = self.termios.c_lflag;
        let cc = self.termios.c_cc;

        if self.lnext {
            self.lnext = false;
            self.quoted_input(c);
            return;
        }
        if lflag & IEXTEN != 0 && cc[VLNEXT] != _POSIX_VDISABLE && c == cc[VLNEXT] {
            self.lnext = true;
            if lflag & ECHO != 0 {
                self.echo_char(b'^');
                self.echo_char(b'\'');
            }
            return;
        }
        if lflag & ISIG != 0 {
            if cc[VINTR] != _POSIX_VDISABLE && c == cc[VINTR] {
                if lflag & NOFLSH == 0 {
                    self.flush_input();
                }
                self.echo_char(c);
                self.echo_char(b'\n');
                self.pending_signals.push_back(SIGINT);
                return;
            }
            if cc[VQUIT] != _POSIX_VDISABLE && c == cc[VQUIT] {
                if lflag & NOFLSH == 0 {
                    self.flush_input();
                }
                self.echo_char(c);
                self.echo_char(b'\n');
                self.pending_signals.push_back(SIGQUIT);
                return;
            }
            if cc[VSUSP] != _POSIX_VDISABLE && c == cc[VSUSP] {
                if lflag & NOFLSH == 0 {
                    self.flush_input();
                }
                self.echo_char(c);
                self.echo_char(b'\n');
                self.pending_signals.push_back(SIGTSTP);
                return;
            }
        }
        if iflag & IXON != 0 {
            let vstop = cc[VSTOP];
            let vstart = cc[VSTART];
            if vstop != _POSIX_VDISABLE && c == vstop && !(vstop == vstart && self.output_stopped) {
                self.output_stopped = true;
                return;
            }
            if vstart != _POSIX_VDISABLE && c == vstart {
                self.output_stopped = false;
                return;
            }
            if self.output_stopped {
                if iflag & IXANY != 0 {
                    self.output_stopped = false;
                } else {
                    return;
                }
            }
        }
        if iflag & ISTRIP != 0 {
            c &= 0x7f;
        }
        if c == b'\r' {
            if iflag & IGNCR != 0 {
                return;
            }
            if iflag & ICRNL != 0 {
                c = b'\n';
            }
        } else if c == b'\n' && iflag & INLCR != 0 {
            c = b'\r';
        }

        if lflag & ICANON == 0 {
            self.pending.push_back(c);
            self.echo_char(c);
            return;
        }

        // Canonical editing.
        if cc[VERASE] != _POSIX_VDISABLE && c == cc[VERASE] {
            if !self.line.is_empty() {
                let removed = if iflag & IUTF8 != 0 {
                    self.pop_utf8_char()
                } else {
                    self.line.pop();
                    1
                };
                self.echo_rub(removed);
            }
            return;
        }
        if cc[VKILL] != _POSIX_VDISABLE && c == cc[VKILL] {
            if !self.line.is_empty() {
                if lflag & ECHOKE != 0 && lflag & ECHOE != 0 && self.line.len() <= 64 {
                    let count = self.line.len();
                    self.echo_rub(count);
                } else {
                    self.echo_char(c);
                    if lflag & (ECHOK | ECHOKE) != 0 {
                        self.echo_char(b'\n');
                    }
                }
                self.line.clear();
            }
            return;
        }
        if lflag & IEXTEN != 0 && cc[VWERASE] != _POSIX_VDISABLE && c == cc[VWERASE] {
            let mut count = 0usize;
            while let Some(&last) = self.line.last() {
                if last == b' ' || last == b'\t' {
                    self.line.pop();
                    count += 1;
                } else {
                    break;
                }
            }
            while let Some(&last) = self.line.last() {
                if last == b' ' || last == b'\t' {
                    break;
                }
                self.line.pop();
                count += 1;
            }
            self.echo_rub(count);
            return;
        }
        if lflag & IEXTEN != 0 && cc[VREPRINT] != _POSIX_VDISABLE && c == cc[VREPRINT] {
            self.echo_char(c);
            self.echo_char(b'\n');
            let line = self.line.clone();
            self.emit_echo(&line);
            return;
        }
        if cc[VEOF] != _POSIX_VDISABLE && c == cc[VEOF] {
            // Echo ^D and move the cursor back over it (XNU ttyecho).
            if lflag & ECHO != 0 {
                self.echo_char(c);
                if lflag & ECHOCTL != 0 {
                    self.emit_echo(b"\x08\x08");
                }
            }
            if self.line.is_empty() {
                self.eof_pending = true;
            } else {
                let line = std::mem::take(&mut self.line);
                self.pending.extend(line);
            }
            return;
        }
        if lflag & IEXTEN != 0 && cc[VDISCARD] != _POSIX_VDISABLE && c == cc[VDISCARD] {
            return;
        }
        if c == b'\n' || (cc[VEOL] != _POSIX_VDISABLE && c == cc[VEOL]) {
            self.line.push(c);
            self.echo_char(c);
            let line = std::mem::take(&mut self.line);
            self.pending.extend(line);
            return;
        }
        self.line.push(c);
        self.echo_char(c);
    }

    fn quoted_input(&mut self, c: u8) {
        // A quoted character bypasses special-character handling but still
        // participates in canonical buffering/echo.
        if self.termios.c_lflag & ICANON != 0 {
            self.line.push(c);
        } else {
            self.pending.push_back(c);
        }
        self.echo_char(c);
    }

    /// Removes the last UTF-8 character from `line`, returning its byte width.
    fn pop_utf8_char(&mut self) -> usize {
        let mut removed = 0usize;
        // Strip any continuation bytes then the lead byte.
        while let Some(&last) = self.line.last() {
            self.line.pop();
            removed += 1;
            if last & 0xc0 != 0x80 {
                break;
            }
        }
        removed.max(1)
    }

    fn copy_pending(&mut self, out: &mut [u8]) -> usize {
        // In canonical mode whole completed lines are returned; in raw mode
        // all queued bytes up to the caller's capacity are returned. Either
        // way copying from `pending` is correct.
        let n = out.len().min(self.pending.len());
        for slot in out.iter_mut().take(n) {
            if let Some(b) = self.pending.pop_front() {
                *slot = b;
            }
        }
        n
    }

    fn raw_min_ready(&self) -> bool {
        let canonical = self.termios.c_lflag & ICANON != 0;
        if canonical {
            return !self.pending.is_empty() || self.eof_pending;
        }
        let vmin = self.termios.c_cc[VMIN] as usize;
        if vmin == 0 {
            return !self.pending.is_empty();
        }
        self.pending.len() >= vmin
    }

    /// Reads from the tty. `nonblock` maps to O_NONBLOCK/FIONBIO.
    ///
    /// The caller must drain [`Self::take_signals`] afterwards and deliver
    /// them to the foreground process group.
    pub fn read(&mut self, out: &mut [u8], nonblock: bool) -> TtyRead {
        if out.is_empty() {
            return TtyRead::Bytes(0);
        }
        // If pending signals are already queued (e.g. from a previous poll),
        // report interruption.
        if !self.pending_signals.is_empty() {
            return TtyRead::Interrupted;
        }
        let canonical = self.termios.c_lflag & ICANON != 0;
        // Canonical completed lines (or raw bytes once VMIN is satisfied) can
        // be returned immediately.
        if canonical {
            if !self.pending.is_empty() {
                let n = self.copy_pending(out);
                return TtyRead::Bytes(n);
            }
            if self.eof_pending {
                self.eof_pending = false;
                if self.backend_eof && !self.line.is_empty() {
                    let line = std::mem::take(&mut self.line);
                    self.pending.extend(line);
                    let n = self.copy_pending(out);
                    return TtyRead::Bytes(n);
                }
                return TtyRead::Eof;
            }
        } else {
            if self.pending.is_empty() {
                if self.eof_pending || self.backend_eof {
                    return TtyRead::Eof;
                }
            } else if self.raw_min_ready() || self.termios.c_cc[VMIN] == 0 {
                let n = self.copy_pending(out);
                return TtyRead::Bytes(n);
            }
            if self.termios.c_cc[VMIN] == 0 && self.termios.c_cc[VTIME] == 0 {
                return TtyRead::Bytes(0);
            }
        }
        if nonblock {
            self.poll_backend_once();
            if !self.pending_signals.is_empty() {
                return TtyRead::Interrupted;
            }
            if !self.pending.is_empty() {
                if !canonical && !self.raw_min_ready() && self.termios.c_cc[VMIN] != 0 {
                    return TtyRead::WouldBlock;
                }
                let n = self.copy_pending(out);
                return TtyRead::Bytes(n);
            }
            if self.eof_pending {
                self.eof_pending = false;
                if !canonical && self.backend_eof {
                    return TtyRead::Eof;
                }
                return TtyRead::Eof;
            }
            if self.backend_eof {
                return TtyRead::Eof;
            }
            return TtyRead::WouldBlock;
        }
        // Blocking read: pull from the backend until enough input arrives or
        // a signal character interrupts.
        loop {
            if !self.pending_signals.is_empty() {
                return TtyRead::Interrupted;
            }
            if !self.pending.is_empty()
                && (canonical || self.raw_min_ready() || self.termios.c_cc[VMIN] == 0)
            {
                let n = self.copy_pending(out);
                return TtyRead::Bytes(n);
            }
            if self.eof_pending && self.pending.is_empty() {
                self.eof_pending = false;
                if !self.line.is_empty() {
                    let line = std::mem::take(&mut self.line);
                    self.pending.extend(line);
                    let n = self.copy_pending(out);
                    return TtyRead::Bytes(n);
                }
                return TtyRead::Eof;
            }
            if self.backend_eof && self.pending.is_empty() && self.line.is_empty() {
                return TtyRead::Eof;
            }
            match self.backend.read_input(true) {
                TtyInput::Bytes(bytes) => {
                    for b in bytes {
                        self.feed_byte(b);
                    }
                    if !self.pending_signals.is_empty() {
                        return TtyRead::Interrupted;
                    }
                }
                TtyInput::WouldBlock => {
                    // Backend cannot block (e.g. test backend with no input);
                    // behave like a non-blocking read rather than spinning.
                    return TtyRead::WouldBlock;
                }
                TtyInput::Eof => {
                    self.backend_eof = true;
                    if !self.line.is_empty() {
                        let line = std::mem::take(&mut self.line);
                        self.pending.extend(line);
                    } else if canonical {
                        self.eof_pending = true;
                    }
                }
                TtyInput::Error(errno) => return TtyRead::Error(errno),
            }
        }
    }

    /// Sets termios state, optionally flushing queued input (`TCSAFLUSH` /
    /// `TIOCSETAF`). Returns true if the canonical-mode bit changed.
    pub fn set_termios(&mut self, termios: Termios, flush: bool) {
        let old_canon = self.termios.is_canonical();
        let new_canon = termios.is_canonical();
        if flush {
            self.flush_input();
        }
        if old_canon && !new_canon {
            // Leaving canonical mode: make the partially typed line available
            // as raw input (matches XNU's raw/canonical queue move).
            let line = std::mem::take(&mut self.line);
            for b in line {
                self.pending.push_back(b);
            }
            self.eof_pending = false;
        } else if !old_canon && new_canon {
            // Entering canonical mode: start with an empty edit line.
            self.line.clear();
        }
        // EXTPROC is read-only in XNU; preserve its current value.
        let mut t = termios;
        if self.termios.c_lflag & EXTPROC != 0 {
            t.c_lflag |= EXTPROC;
        } else {
            t.c_lflag &= !EXTPROC;
        }
        self.termios = t;
    }
}

impl Drop for Tty {
    fn drop(&mut self) {
        self.deactivate();
    }
}

// ---------------------------------------------------------------------------
// BSD pseudo-terminals (master/slave pairs)
// ---------------------------------------------------------------------------

/// Maximum number of concurrently allocated pty pairs (matches the 3-digit
/// `/dev/ttysNNN` / practical `/dev/pts/N` space).
pub const PTY_MAX: u32 = 1024;

/// Canonical slave node path reported by `TIOCPTYGNAME` / `ptsname`.
pub fn pty_slave_path(id: u32) -> String {
    format!("/dev/pts/{id}")
}

/// Legacy Darwin-style alias (`/dev/ttysNNN`) accepted on open/stat.
pub fn pty_legacy_path(id: u32) -> String {
    format!("/dev/ttys{id:03}")
}

/// Shared queues between the master side and the slave tty's backend.
#[derive(Debug, Default)]
pub struct PtyQueues {
    /// Bytes emitted by the slave (after output processing and echo), ready
    /// to be read from the master.
    pub output: VecDeque<u8>,
    /// Status bytes queued for `TIOCPKT` packet-mode reads.
    pub packet_events: VecDeque<u8>,
    /// The last master descriptor was closed: slave hangup state.
    pub master_closed: bool,
    /// The last slave descriptor was closed: master sees EOF/EIO.
    pub slave_closed: bool,
}

/// Backend attached to a pty slave [`Tty`].
struct PtyBackend {
    queues: Rc<RefCell<PtyQueues>>,
}

impl TtyBackend for PtyBackend {
    fn poll_input(&mut self) -> bool {
        false
    }

    fn read_input(&mut self, _block: bool) -> TtyInput {
        TtyInput::WouldBlock
    }

    fn write_output(&mut self, data: &[u8], _is_stderr: bool) -> Result<(), u64> {
        let mut q = self.queues.borrow_mut();
        if q.master_closed {
            return Err(crate::abi::EIO);
        }
        q.output.extend(data.iter().copied());
        Ok(())
    }

    fn window_size(&mut self) -> Winsize {
        Winsize::default()
    }
}

/// One pseudo-terminal pair: slave terminal state plus master-side queues.
pub struct Pty {
    pub id: u32,
    /// `grantpt`/`TIOCPTYGRANT` has been called.
    pub granted: bool,
    /// `unlockpt`/`TIOCPTYUNLK` has cleared the slave-open lock.
    pub unlocked: bool,
    /// Number of open descriptors referencing the master endpoint.
    pub master_fds: usize,
    /// Number of open descriptors referencing the slave endpoint.
    pub slave_fds: usize,
    pub master_open: bool,
    pub slave_open: bool,
    pub master_closed: bool,
    pub slave_closed: bool,
    pub slave_ever_opened: bool,
    /// Packet mode (`TIOCPKT`) enabled on the master.
    pub packet_mode: bool,
    pub queues: Rc<RefCell<PtyQueues>>,
    /// Slave terminal object (line discipline, termios, winsize, job control).
    pub slave: Tty,
}

impl Pty {
    pub fn new(id: u32) -> Self {
        let queues = Rc::new(RefCell::new(PtyQueues::default()));
        let slave = Self::make_slave(&queues);
        Self {
            id,
            granted: false,
            unlocked: false,
            master_fds: 0,
            slave_fds: 0,
            master_open: false,
            slave_open: false,
            master_closed: false,
            slave_closed: false,
            slave_ever_opened: false,
            packet_mode: false,
            queues,
            slave,
        }
    }

    fn make_slave(queues: &Rc<RefCell<PtyQueues>>) -> Tty {
        Tty::new(Box::new(PtyBackend {
            queues: Rc::clone(queues),
        }))
    }

    /// Resets the slave terminal for a fresh open after the previous slave
    /// end was closed while the master stayed open, preserving any
    /// controlling-terminal/session association.
    pub fn reset_slave(&mut self) {
        let sessions = std::mem::take(&mut self.slave.controlling_sessions);
        let fg_pgid = self.slave.fg_pgid;
        let mut slave = Self::make_slave(&self.queues);
        if !sessions.is_empty() {
            slave.controlling_sessions = sessions;
            slave.fg_pgid = fg_pgid;
        }
        self.slave = slave;
    }

    /// Master-side write: feeds the slave line discipline. Returns EIO once
    /// the slave end was opened and then closed; before the first slave open
    /// bytes are queued so a subsequent slave open can read them.
    pub fn master_write(&mut self, data: &[u8]) -> Result<usize, u64> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.slave_closed && !self.slave_open {
            return Err(crate::abi::EIO);
        }
        if self.master_closed {
            return Err(crate::abi::EIO);
        }
        self.slave.receive_input(data);
        Ok(data.len())
    }

    /// Master-side read: drains the slave's output queue. In packet mode
    /// each data read starts with a `TIOCPKT_DATA` status byte and pending
    /// status events are returned as single-byte packets.
    pub fn master_read(&mut self, out: &mut [u8], _nonblock: bool) -> TtyRead {
        if out.is_empty() {
            return TtyRead::Bytes(0);
        }
        let mut q = self.queues.borrow_mut();
        if self.packet_mode {
            if let Some(ev) = q.packet_events.pop_front() {
                out[0] = ev;
                return TtyRead::Bytes(1);
            }
            if !q.output.is_empty() {
                out[0] = TIOCPKT_DATA;
                if out.len() == 1 {
                    return TtyRead::Bytes(1);
                }
                let n = (out.len() - 1).min(q.output.len());
                for slot in out[1..1 + n].iter_mut() {
                    *slot = q.output.pop_front().unwrap_or(0);
                }
                return TtyRead::Bytes(n + 1);
            }
        } else if !q.output.is_empty() {
            let n = out.len().min(q.output.len());
            for slot in out[..n].iter_mut() {
                *slot = q.output.pop_front().unwrap_or(0);
            }
            return TtyRead::Bytes(n);
        }
        if q.slave_closed || self.slave_closed {
            TtyRead::Eof
        } else {
            TtyRead::WouldBlock
        }
    }

    pub fn master_readable(&mut self) -> bool {
        let q = self.queues.borrow();
        !q.output.is_empty()
            || (self.packet_mode && !q.packet_events.is_empty())
            || q.slave_closed
            || self.slave_closed
    }

    pub fn master_writable(&self) -> bool {
        self.slave_open && !self.slave_closed
    }

    pub fn master_hup(&self) -> bool {
        self.slave_closed || self.queues.borrow().slave_closed
    }

    pub fn master_queued(&self) -> usize {
        let q = self.queues.borrow();
        q.output.len()
            + if self.packet_mode {
                q.packet_events.len()
            } else {
                0
            }
    }

    /// Notifies the master side that the last master descriptor closed:
    /// subsequent slave writes fail with EIO and slave reads see EOF.
    pub fn hangup_slave(&mut self) {
        self.master_closed = true;
        self.queues.borrow_mut().master_closed = true;
        self.slave.hangup();
    }
}
