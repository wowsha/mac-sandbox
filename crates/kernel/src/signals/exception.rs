//! Minimal Mach exception-port state and exception → Unix-signal mapping.
//!
//! XNU's Mach exception triage sends an exception message to the thread port,
//! then the task port, then the host port before falling back to a Unix
//! signal. The sandbox does not yet dispatch MIG exception messages, so this
//! module stores exception ports set through `thread_set_exception_ports`
//! (3600 + 13) / `task_set_exception_ports` (3400 + 13) and exposes hooks the
//! runtime can query when deciding whether a fault should become a signal or
//! be reported to a registered handler.
//!
//! Storage is per-thread (`thread_exception_ports`) and per-task
//! (`task_exception_ports`) in [`SignalState`](super::SignalState). The
//! `thread_set_exception_ports` / `task_set_exception_ports` MIG kobject
//! calls are answered in `syscalls/mach.rs`; the matching `*_get_*` routines
//! (complex array replies) and `mach_exception_raise` message delivery are
//! deferred until crash reporting needs them.

use super::{SIGBUS, SIGFPE, SIGILL, SIGSEGV, SIGSYS, SIGTRAP};

pub use crate::abi::{KERN_INVALID_ARGUMENT, KERN_INVALID_RIGHT, KERN_SUCCESS};

/// Standard Mach exception types (`osfmk/mach/exception_types.h`).
pub const EXC_BAD_ACCESS: u32 = 1;
pub const EXC_BAD_INSTRUCTION: u32 = 2;
pub const EXC_ARITHMETIC: u32 = 3;
pub const EXC_EMULATION: u32 = 4;
pub const EXC_SOFTWARE: u32 = 5;
pub const EXC_BREAKPOINT: u32 = 6;
pub const EXC_SYSCALL: u32 = 7;
pub const EXC_MACH_SYSCALL: u32 = 8;
pub const EXC_RPC_ALERT: u32 = 9;
pub const EXC_CRASH: u32 = 10;
pub const EXC_RESOURCE: u32 = 11;
pub const EXC_GUARD: u32 = 12;
pub const EXC_CORPSE_NOTIFY: u32 = 13;

/// Number of exception-type slots (0..=13; slot 0 is unused).
pub const EXC_TYPES_COUNT: usize = 14;
/// Highest valid exception type mask bit (`EXC_MASK_MACHINE` is 0x8000_0000
/// in XNU; only the low 14 standard types are stored here).
const EXC_MASK_STORED: u32 = (1 << EXC_TYPES_COUNT) - 2;

pub const EXC_MASK_BAD_ACCESS: u32 = 1 << EXC_BAD_ACCESS;
pub const EXC_MASK_BAD_INSTRUCTION: u32 = 1 << EXC_BAD_INSTRUCTION;
pub const EXC_MASK_ARITHMETIC: u32 = 1 << EXC_ARITHMETIC;
pub const EXC_MASK_EMULATION: u32 = 1 << EXC_EMULATION;
pub const EXC_MASK_SOFTWARE: u32 = 1 << EXC_SOFTWARE;
pub const EXC_MASK_BREAKPOINT: u32 = 1 << EXC_BREAKPOINT;
pub const EXC_MASK_SYSCALL: u32 = 1 << EXC_SYSCALL;
pub const EXC_MASK_MACH_SYSCALL: u32 = 1 << EXC_MACH_SYSCALL;
pub const EXC_MASK_RPC_ALERT: u32 = 1 << EXC_RPC_ALERT;
pub const EXC_MASK_CRASH: u32 = 1 << EXC_CRASH;
pub const EXC_MASK_RESOURCE: u32 = 1 << EXC_RESOURCE;
pub const EXC_MASK_GUARD: u32 = 1 << EXC_GUARD;
pub const EXC_MASK_CORPSE_NOTIFY: u32 = 1 << EXC_CORPSE_NOTIFY;
/// All standard exception types stored by the kernel.
pub const EXC_MASK_ALL: u32 = EXC_MASK_BAD_ACCESS
    | EXC_MASK_BAD_INSTRUCTION
    | EXC_MASK_ARITHMETIC
    | EXC_MASK_EMULATION
    | EXC_MASK_SOFTWARE
    | EXC_MASK_BREAKPOINT
    | EXC_MASK_SYSCALL
    | EXC_MASK_MACH_SYSCALL
    | EXC_MASK_RPC_ALERT
    | EXC_MASK_RESOURCE
    | EXC_MASK_GUARD;
/// Every mask bit accepted by `set_*_exception_ports`.
pub const EXC_MASK_VALID: u32 = EXC_MASK_STORED;

/// Exception behaviors (`osfmk/mach/exception_types.h`).
pub const EXCEPTION_DEFAULT: u32 = 1;
pub const EXCEPTION_STATE: u32 = 2;
pub const EXCEPTION_STATE_IDENTITY: u32 = 3;
pub const EXCEPTION_STATE_IDENTITY_PROTECTED: u32 = 5;
/// High bit set by `mach_exception_raise` (64-bit codes) users.
pub const MACH_EXCEPTION_CODES: u32 = 0x8000_0000;

/// `MACH_PORT_NULL`: clears the selected exception ports.
pub const EXCEPTION_PORT_NONE: u32 = 0;

/// One registered exception port and its behavior/flavor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExceptionPort {
    pub port: u32,
    pub behavior: u32,
    pub flavor: u32,
}

/// Exception port slots indexed by exception type (1..=13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExceptionPorts {
    slots: [Option<ExceptionPort>; EXC_TYPES_COUNT],
}

impl Default for ExceptionPorts {
    fn default() -> Self {
        Self {
            slots: [None; EXC_TYPES_COUNT],
        }
    }
}

/// True when `behavior` is a Darwin exception behavior (optionally ORed with
/// `MACH_EXCEPTION_CODES`).
pub fn valid_exception_behavior(behavior: u32) -> bool {
    let base = behavior & !MACH_EXCEPTION_CODES;
    matches!(
        base,
        EXCEPTION_DEFAULT
            | EXCEPTION_STATE
            | EXCEPTION_STATE_IDENTITY
            | EXCEPTION_STATE_IDENTITY_PROTECTED
    )
}

impl ExceptionPorts {
    /// Installs (`port != 0`) or clears (`port == 0`) the ports selected by
    /// `mask`. Returns a `kern_return_t`: `KERN_INVALID_ARGUMENT` for an
    /// unknown mask bit or behavior, `KERN_INVALID_RIGHT` for an invalid port
    /// name (checked by [`Kernel`](crate::Kernel)).
    pub fn set(&mut self, mask: u32, port: u32, behavior: u32, flavor: u32) -> Result<(), u64> {
        if mask & !EXC_MASK_VALID != 0 {
            return Err(KERN_INVALID_ARGUMENT);
        }
        if port != EXCEPTION_PORT_NONE && !valid_exception_behavior(behavior) {
            return Err(KERN_INVALID_ARGUMENT);
        }
        for (exc_type, slot) in self.slots.iter_mut().enumerate().skip(1) {
            let bit = 1u32 << exc_type;
            if mask & bit == 0 {
                continue;
            }
            *slot = if port == EXCEPTION_PORT_NONE {
                None
            } else {
                Some(ExceptionPort {
                    port,
                    behavior,
                    flavor,
                })
            };
        }
        Ok(())
    }

    /// Registered ports for the exception types selected by `mask`, in
    /// ascending exception-type order. Types without a port are omitted.
    pub fn get(&self, mask: u32) -> Vec<(u32, ExceptionPort)> {
        let mut out = Vec::new();
        for (exc_type, entry) in self.slots.iter().enumerate().skip(1) {
            let bit = 1u32 << exc_type;
            if mask & bit == 0 {
                continue;
            }
            if let Some(entry) = entry {
                out.push((bit, *entry));
            }
        }
        out
    }

    /// Port registered for a single exception type.
    pub fn port_for(&self, exc_type: u32) -> Option<ExceptionPort> {
        self.slots.get(exc_type as usize).copied().flatten()
    }

    /// Bitmask of exception types with a registered port.
    pub fn active_mask(&self) -> u32 {
        let mut mask = 0;
        for (exc_type, slot) in self.slots.iter().enumerate().skip(1) {
            if slot.is_some() {
                mask |= 1u32 << exc_type;
            }
        }
        mask
    }

    /// Drops every registered port.
    pub fn clear(&mut self) {
        self.slots = [None; EXC_TYPES_COUNT];
    }
}

/// Maps a Mach exception type + code to the Unix signal XNU would raise if
/// no exception port handles it (spec §5 fault mapping):
///
/// * `EXC_BAD_ACCESS`: `KERN_PROTECTION_FAILURE` (2) → `SIGBUS`,
///   otherwise `SIGSEGV` (an unmapped address);
/// * `EXC_BAD_INSTRUCTION` → `SIGILL`; `EXC_ARITHMETIC` → `SIGFPE`;
///   `EXC_BREAKPOINT` → `SIGTRAP`; syscall exceptions → `SIGSYS`.
///
/// Unknown hardware types fall back to `SIGILL` so the process still
/// terminates with a diagnostic signal rather than looping.
pub fn unix_signal_for_exception(exc_type: u32, code: u32) -> u32 {
    match exc_type {
        EXC_BAD_ACCESS => {
            if code == crate::abi::KERN_PROTECTION_FAILURE as u32 {
                SIGBUS
            } else {
                SIGSEGV
            }
        }
        EXC_BAD_INSTRUCTION => SIGILL,
        EXC_ARITHMETIC => SIGFPE,
        EXC_BREAKPOINT => SIGTRAP,
        EXC_SYSCALL | EXC_MACH_SYSCALL => SIGSYS,
        EXC_SOFTWARE => SIGSYS,
        _ => SIGILL,
    }
}

impl crate::Kernel {
    /// `thread_set_exception_ports` (MIG id 3613): stores the port for the
    /// selected exception types. `new_port == 0` clears them. Returns a
    /// `kern_return_t` (`KERN_SUCCESS`, `KERN_INVALID_ARGUMENT`,
    /// `KERN_INVALID_RIGHT`).
    pub fn set_thread_exception_ports(
        &mut self,
        mask: u32,
        new_port: u32,
        behavior: u32,
        new_flavor: u32,
    ) -> u64 {
        if mask & !EXC_MASK_VALID != 0 {
            return KERN_INVALID_ARGUMENT;
        }
        if new_port != EXCEPTION_PORT_NONE
            && (new_port == crate::abi::MACH_PORT_DEAD
                || !self.ports.is_valid(new_port)
                || !self.ports.has_send(new_port))
        {
            return KERN_INVALID_RIGHT;
        }
        match self
            .signals
            .thread_exception_ports
            .set(mask, new_port, behavior, new_flavor)
        {
            Ok(()) => KERN_SUCCESS,
            Err(kr) => kr,
        }
    }

    /// `task_set_exception_ports` (MIG id 3413): task-wide exception ports,
    /// consulted by the runtime after thread ports.
    pub fn set_task_exception_ports(
        &mut self,
        mask: u32,
        new_port: u32,
        behavior: u32,
        new_flavor: u32,
    ) -> u64 {
        if mask & !EXC_MASK_VALID != 0 {
            return KERN_INVALID_ARGUMENT;
        }
        if new_port != EXCEPTION_PORT_NONE
            && (new_port == crate::abi::MACH_PORT_DEAD
                || !self.ports.is_valid(new_port)
                || !self.ports.has_send(new_port))
        {
            return KERN_INVALID_RIGHT;
        }
        match self
            .signals
            .task_exception_ports
            .set(mask, new_port, behavior, new_flavor)
        {
            Ok(()) => KERN_SUCCESS,
            Err(kr) => kr,
        }
    }

    /// Returns the thread exception ports registered for `mask`.
    pub fn thread_exception_ports(&self, mask: u32) -> Vec<(u32, ExceptionPort)> {
        self.signals.thread_exception_ports.get(mask)
    }

    /// Returns the task exception ports registered for `mask`.
    pub fn task_exception_ports(&self, mask: u32) -> Vec<(u32, ExceptionPort)> {
        self.signals.task_exception_ports.get(mask)
    }

    /// First registered exception port for `exc_type`: thread port, else
    /// task port. The runtime uses this to decide whether a Mach exception
    /// takes precedence over the Unix signal.
    pub fn exception_port_for(&self, exc_type: u32) -> Option<ExceptionPort> {
        self.signals
            .thread_exception_ports
            .port_for(exc_type)
            .or_else(|| self.signals.task_exception_ports.port_for(exc_type))
    }
}

/// Parses a `thread_set_exception_ports` / `task_set_exception_ports`
/// request body and returns `(mask, port, behavior, flavor)`.
///
/// MIG request layout after the 24-byte Mach header and 8-byte NDR:
/// `thread/task port` (4), `exception_mask` (4), `new_port` (4),
/// `behavior` (4), `new_flavor` (4) — offsets 32..52.
pub fn parse_exception_ports_request(body: &[u8]) -> Option<(u32, u32, u32, u32)> {
    if body.len() < 52 {
        return None;
    }
    let word = |off: usize| u32::from_le_bytes(body[off..off + 4].try_into().expect("4 bytes"));
    let _target_port = word(32);
    let mask = word(36);
    let new_port = word(40);
    let behavior = word(44);
    let flavor = word(48);
    Some((mask, new_port, behavior, flavor))
}
