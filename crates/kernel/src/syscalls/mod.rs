//! Syscall dispatch, tracing, and shared return conventions.
//!
//! Table selection follows XNU's arm64 `handle_svc` (`osfmk/arm64/sleh.c`):
//!
//! * `x16 == 0x80000000` -> platform trap (cthread get/set).
//! * `x16 == -3` / `-4` -> `mach_absolute_time` / `mach_continuous_time`,
//!   returning nanoseconds in `x0` with no carry-flag convention.
//! * negative `x16` (low 32 bits) -> Mach trap `-x16`; result is `kern_return_t`
//!   in `x0` only, carry is not set.
//! * non-negative `x16` -> BSD syscall. `x16 == 0` is the indirect syscall:
//!   the real number is in `x0` and arguments start at `x1` (8th in `x9`).
//!   Success clears carry (result in `x0`/`x1`); errors set carry and put the
//!   positive errno in `x0` with `x1 = 0`.
//!
//! Each handler family lives in its own submodule:
//!
//! * [`bsd`]    – the BSD syscall number table (calls into the modules below)
//! * [`mach`]   – the Mach trap table (ports, vm, time, yield, IPC stubs)
//! * [`fs`]     – console `read`/`write` today; VFS file syscalls later
//! * [`proc`]   – identity, limits, `sysctl`, `proc_info`, `csops`, crash exits
//! * [`signal`] – signal actions/masks/altstack state
//! * [`thread`] – `thread_selfid`, `bsdthread_*`, platform trap, yield
//! * [`time`]   – `gettimeofday`, timebase info, `mach_wait_until`
//! * [`vm`]     – `mmap`/`munmap`/`mprotect`/`madvise` and Mach VM traps

pub mod appcompat;
pub mod attrlist;
pub mod bsd;
pub mod codesign;
pub mod disk;
pub mod ext_abi;
pub mod fcntl;
pub mod fs;
pub mod fsctl;
pub mod fsmeta;
pub mod fsutil;
pub mod iov;
pub mod ipc;
pub mod iopolicy;
pub mod pgroup;
pub mod mach;
pub mod policy;
pub mod proc;
pub mod process;
pub mod security;
pub mod signal;
pub mod statfs;
pub mod sysctl;
pub mod thread;
pub mod time;
pub mod tty;
pub mod unixsock;
pub mod vm;
pub mod xattr;

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::names::{BSD_SYSCALL_NAMES, MACH_TRAP_NAMES};
use crate::{Kernel, SyscallOutcome};

/// Which trap table a call came from (for tracing and unimplemented records).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapKind {
    Bsd,
    Mach,
    Platform,
    /// Special time probes `x16 = -3` / `-4` (not in the Mach trap table).
    Time,
}

impl TrapKind {
    pub fn label(self) -> &'static str {
        match self {
            TrapKind::Bsd => "bsd",
            TrapKind::Mach => "mach",
            TrapKind::Platform => "platform",
            TrapKind::Time => "time",
        }
    }
}

/// Record of the most recent call the kernel could not implement (or only
/// stubbed). The runtime can inspect this after a run to see what userland
/// asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnimplementedCall {
    pub kind: TrapKind,
    /// BSD number, or positive Mach trap number (`N` for `x16 = -N`).
    pub number: i64,
    /// Counter key, e.g. `"open"`, `"mach_msg2_trap"`, `"bsd#999"`, `"mach#-127"`.
    pub name: String,
    /// Guest argument registers `x0..x7` at entry (after indirect shifting).
    pub args: [u64; 8],
    /// Optional human-readable detail (decoded operation, message header, ...).
    pub detail: Option<String>,
}

/// Looks up the BSD syscall name for a number.
pub fn bsd_syscall_name(number: u16) -> Option<&'static str> {
    BSD_SYSCALL_NAMES
        .binary_search_by_key(&number, |(n, _)| *n)
        .ok()
        .map(|i| BSD_SYSCALL_NAMES[i].1)
}

/// Looks up the Mach trap name for a positive trap number (`x16 = -N`).
pub fn mach_trap_name(trap: u32) -> Option<&'static str> {
    let trap = u16::try_from(trap).ok()?;
    MACH_TRAP_NAMES
        .binary_search_by_key(&trap, |(n, _)| *n)
        .ok()
        .map(|i| MACH_TRAP_NAMES[i].1)
}

// ---------------------------------------------------------------------------
// Return conventions
// ---------------------------------------------------------------------------

/// BSD success with a 32-bit (or two-word) result: `x0 = value`, `x1 = 0`,
/// carry clear.
#[inline]
pub(crate) fn return_value(state: &mut GuestState, value: u64) {
    state.x[0] = value;
    state.x[1] = 0;
    state.set_carry(false);
}

/// BSD success returning two integer words (`_SYSCALL_RET_INT_T`), as used by
/// Darwin's `pipe` (42) whose syscall ABI returns `{read_fd, write_fd}` in
/// `x0`/`x1` with no pointer argument.
#[inline]
pub(crate) fn return_value2(state: &mut GuestState, first: u64, second: u64) {
    state.x[0] = first;
    state.x[1] = second;
    state.set_carry(false);
}

/// BSD error: carry set, positive errno in `x0`, `x1 = 0`.
#[inline]
pub(crate) fn return_error(state: &mut GuestState, errno: u64) {
    state.x[0] = errno;
    state.x[1] = 0;
    state.set_carry(true);
}

/// Mach trap result: `kern_return_t` (or port name) in `x0` only. Mach traps
/// do not use the BSD carry-flag error convention; we clear carry and leave
/// `x1` untouched.
#[inline]
pub(crate) fn return_mach(state: &mut GuestState, value: u64) {
    state.x[0] = value;
    state.set_carry(false);
}

// ---------------------------------------------------------------------------
// Guest memory helpers shared by handlers
// ---------------------------------------------------------------------------

pub(crate) fn write_bytes(kernel: &mut Kernel, addr: u64, data: &[u8]) -> bool {
    kernel.memory.write_bytes(addr, data)
}

pub(crate) fn write_u32(kernel: &mut Kernel, addr: u64, value: u32) -> bool {
    kernel.memory.write_u32(addr, value)
}

pub(crate) fn write_u64(kernel: &mut Kernel, addr: u64, value: u64) -> bool {
    kernel.memory.write_u64(addr, value)
}

/// Reads a NUL-terminated guest string for diagnostics, stopping at NUL, an
/// unmapped byte, or `max` bytes. Invalid UTF-8 is replaced lossily.
pub(crate) fn read_c_string_lossy(kernel: &Kernel, addr: u64, max: usize) -> String {
    if addr == 0 {
        return String::new();
    }
    let mut bytes = Vec::new();
    for i in 0..max {
        let Some(byte_addr) = addr.checked_add(i as u64) else {
            break;
        };
        let Some(&b) = kernel.memory.read_bytes(byte_addr, 1).map(|s| &s[0]) else {
            break;
        };
        if b == 0 {
            break;
        }
        bytes.push(b);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Returns true when `MACSANDBOX_TRACE_DETAIL` was set at process start. This
/// enables extra `[detail]` lines next to the normal `--trace` stream (resolved
/// sysctl names, guest paths, ...) without changing the default trace format.
pub(crate) fn trace_detail_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("MACSANDBOX_TRACE_DETAIL").is_some())
}

/// Emits a `[detail]` diagnostic line when `MACSANDBOX_TRACE_DETAIL` is set.
pub(crate) fn trace_detail(args: std::fmt::Arguments<'_>) {
    if trace_detail_enabled() {
        eprintln!("[detail] {args}");
        let _ = std::io::Write::flush(&mut std::io::stderr());
    }
}

// ---------------------------------------------------------------------------
// Tracing
// ---------------------------------------------------------------------------

impl Kernel {
    fn trace_entry(&self, kind: TrapKind, name: &str, number: i64, state: &GuestState) {
        eprintln!(
            "[syscall] {} {name}({number}) args=[{:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}] pc={:#x} lr={:#x}",
            kind.label(),
            state.x[0],
            state.x[1],
            state.x[2],
            state.x[3],
            state.x[4],
            state.x[5],
            state.x[6],
            state.x[7],
            state.pc,
            state.x[30]
        );
        if std::env::var_os("MACSANDBOX_TRACE_FRAMES").is_some() {
            let mut fp = state.x[29];
            let mut frames = Vec::new();
            for _ in 0..24 {
                if fp == 0 {
                    break;
                }
                let Some(saved_fp) = self.memory.read_u64(fp) else {
                    break;
                };
                let Some(lr) = self.memory.read_u64(fp + 8) else {
                    break;
                };
                frames.push(format!("{lr:#x}"));
                if saved_fp <= fp || saved_fp - fp > 0x10000 {
                    break;
                }
                fp = saved_fp;
            }
            if !frames.is_empty() {
                eprintln!("[frames] {}", frames.join(" <- "));
            }
        }
        let _ = std::io::Write::flush(&mut std::io::stderr());
        static TRACE_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let count = TRACE_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if let Some(max) = std::env::var("MACSANDBOX_TRACE_MAX")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            && max > 0
            && count >= max
        {
            std::process::exit(99);
        }
    }

    /// Records a call we could not implement (or only stubbed), increments its
    /// counter, and prints a line when tracing is enabled.
    pub(crate) fn note_unimplemented(
        &mut self,
        kind: TrapKind,
        number: i64,
        key: impl Into<String>,
        state: &GuestState,
        detail: Option<String>,
    ) {
        let name = key.into();
        let mut args = [0u64; 8];
        args.copy_from_slice(&state.x[..8]);
        let call = UnimplementedCall {
            kind,
            number,
            name: name.clone(),
            args,
            detail,
        };
        *self.unimplemented.entry(name).or_insert(0) += 1;
        if self.trace {
            match &call.detail {
                Some(detail) => eprintln!(
                    "[syscall] UNIMPLEMENTED {} {}: {detail} (x0={:#x} x1={:#x} x2={:#x} x3={:#x})",
                    kind.label(),
                    call.name,
                    call.args[0],
                    call.args[1],
                    call.args[2],
                    call.args[3]
                ),
                None => eprintln!(
                    "[syscall] UNIMPLEMENTED {} {} (x0={:#x} x1={:#x} x2={:#x} x3={:#x})",
                    kind.label(),
                    call.name,
                    call.args[0],
                    call.args[1],
                    call.args[2],
                    call.args[3]
                ),
            }
        }
        self.last_unimplemented = Some(call);
    }

    /// Handles the syscall described by `state.x[16]` and returns what to do
    /// next. Never panics: invalid or unimplemented calls return the Darwin
    /// error convention and are counted in [`Kernel::unimplemented_syscalls`].
    pub fn handle_syscall(&mut self, state: &mut GuestState) -> SyscallOutcome {
        self.poll_mach_bridge();
        self.check_itimers();
        self.pending_block = None;
        // XNU only uses the low 32 bits of x16 to classify the trap.
        let raw = state.x[16] as u32;

        if raw == PLATFORM_SYSCALL_TRAP_NO {
            return self.handle_platform_trap(state);
        }

        let signed = raw as i32;
        if signed == MACH_ARM_TRAP_ABSTIME || signed == MACH_ARM_TRAP_CONTTIME {
            return self.handle_special_time(state, signed == MACH_ARM_TRAP_ABSTIME);
        }

        if signed < 0 {
            let trap = signed.unsigned_abs();
            self.mach_trap_count = self.mach_trap_count.saturating_add(1);
            let name = mach_trap_name(trap).unwrap_or("unknown");
            if self.trace {
                self.trace_entry(TrapKind::Mach, name, -(trap as i64), state);
            }
            let outcome = self.dispatch_mach(trap, state);
            let outcome = self.finish_syscall_outcome(outcome);
            if self.trace {
                let result = match &outcome {
                    SyscallOutcome::Exit(code) => format!("exit({code})"),
                    SyscallOutcome::Continue => {
                        let kr = state.x[0];
                        if kr <= KERN_INVALID_VALUE {
                            format!("{kr:#x} ({})", kern_return_name(kr))
                        } else {
                            format!("{kr:#x}")
                        }
                    }
                    SyscallOutcome::Blocked(info) => {
                        format!("blocked(tid={} kind={:?})", info.tid, info.kind)
                    }
                };
                eprintln!("[syscall] mach {name}(-{trap}) -> {result}");
            }
            return outcome;
        }

        // BSD table. The number is truncated to 16 bits like XNU's
        // `arm_get_syscall_number`; x16 == 0 is the indirect syscall.
        let indirect = raw == 0;
        let raw16 = (raw & 0xFFFF) as u16;
        let number = if indirect {
            let real = (state.x[0] & 0xFFFF) as u16;
            // Arguments for the indirect form start at x1; the 8th is in x9.
            let shifted = [
                state.x[1], state.x[2], state.x[3], state.x[4], state.x[5], state.x[6], state.x[7],
                state.x[9],
            ];
            state.x[..8].copy_from_slice(&shifted);
            real
        } else {
            raw16
        };

        // On BSD syscall entry XNU clears CF on the saved state.
        state.set_carry(false);
        self.bsd_syscall_count = self.bsd_syscall_count.saturating_add(1);
        let name = bsd_syscall_name(number).unwrap_or("unknown");
        if self.trace {
            self.trace_entry(TrapKind::Bsd, name, number as i64, state);
        }

        let outcome = if number == 0 {
            // syscall(0, ...) / x16 with only high bits set: not a real call.
            self.note_unimplemented(
                TrapKind::Bsd,
                0,
                "bsd#0",
                state,
                Some("invalid BSD syscall number 0".to_string()),
            );
            return_error(state, ENOSYS);
            SyscallOutcome::Continue
        } else {
            self.dispatch_bsd(number, state)
        };
        let outcome = self.finish_syscall_outcome(outcome);

        if self.trace {
            let result = match &outcome {
                SyscallOutcome::Exit(code) => format!("exit({code})"),
                SyscallOutcome::Continue => {
                    if state.carry() {
                        let errno = state.x[0];
                        format!("error {errno} ({})", errno_name(errno))
                    } else {
                        format!("{:#x}", state.x[0])
                    }
                }
                SyscallOutcome::Blocked(info) => {
                    format!("blocked(tid={} kind={:?})", info.tid, info.kind)
                }
            };
            eprintln!("[syscall] bsd {name}({number}) -> {result}");
        }
        outcome
    }

    /// Converts a handler's pending blocking request into
    /// [`SyscallOutcome::Blocked`] and advances the wait/timer scan so events
    /// produced by this call wake other blocked threads immediately.
    fn finish_syscall_outcome(&mut self, outcome: SyscallOutcome) -> SyscallOutcome {
        let now = self.absolute_time_ns();
        self.scan_waits_at(now);
        self.maybe_flush_firehose();
        if let Some(info) = self.pending_block.take() {
            return SyscallOutcome::Blocked(info);
        }
        outcome
    }
}
