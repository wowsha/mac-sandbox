//! Builds small arm64 Mach-O test images without needing clang or Xcode.
//!
//! The hello image is a real static Mach-O executable: one `__TEXT` segment,
//! an `__text` section, and `LC_MAIN`. Its code writes a message with the
//! Darwin `write` syscall and exits with status 0.

use std::fmt;
use std::fs;
use std::path::Path;

pub const GUEST_BASE: u64 = 0x1_0000_0000;
const PAGE_SIZE: u64 = 0x4000; // arm64 macOS uses 16 KiB pages

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const CPU_TYPE_ARM64: u32 = 0x0100_000C;
const MH_EXECUTE: u32 = 2;
const MH_NOUNDEFS: u32 = 1;

const LC_SEGMENT_64: u32 = 0x19;
const LC_MAIN: u32 = 0x8000_0028;

const SEGMENT_COMMAND_SIZE: usize = 72;
const SECTION_SIZE: usize = 80;
const LC_MAIN_SIZE: usize = 24;
const HEADER_SIZE: usize = 32;

const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

/// `MOVZ Xd, #imm16, LSL #shift` (shift must be 0, 16, 32 or 48).
pub fn movz(rd: u32, imm16: u16, shift: u32) -> u32 {
    debug_assert!(rd < 32);
    debug_assert!(shift.is_multiple_of(16) && shift <= 48);
    let hw = shift / 16;
    0xD280_0000 | ((hw & 3) << 21) | ((imm16 as u32) << 5) | (rd & 31)
}

/// `MOVK Xd, #imm16, LSL #shift`.
pub fn movk(rd: u32, imm16: u16, shift: u32) -> u32 {
    debug_assert!(rd < 32);
    debug_assert!(shift.is_multiple_of(16) && shift <= 48);
    let hw = shift / 16;
    0xF280_0000 | ((hw & 3) << 21) | ((imm16 as u32) << 5) | (rd & 31)
}

/// `ADR Xd, .+offset` (byte offset relative to the instruction).
pub fn adr(rd: u32, offset: i32) -> u32 {
    debug_assert!(rd < 32);
    let u = offset as u32;
    let immlo = u & 0x3;
    let immhi = (u >> 2) & 0x7_FFFF;
    0x1000_0000 | (immlo << 29) | (immhi << 5) | (rd & 31)
}

/// `SVC #imm16`. Darwin userland uses `svc #0x80`.
pub fn svc(imm16: u16) -> u32 {
    0xD400_0001 | ((imm16 as u32) << 5)
}

/// `B .+offset` (byte offset relative to the instruction).
pub fn b(offset: i32) -> u32 {
    debug_assert!(offset % 4 == 0);
    let imm26 = ((offset >> 2) as u32) & 0x03FF_FFFF;
    0x1400_0000 | imm26
}

/// `NOP`.
pub fn nop() -> u32 {
    0xD503_201F
}

/// Why a fixture could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixtureError {
    MessageTooLong(usize),
    /// A plugin export symbol is empty or too long for the fixture builder.
    InvalidSymbol(usize),
    /// A code-signing identifier is empty or too long for the fixture builder.
    IdentifierTooLong(usize),
    /// A plugin bundle name cannot be used as a single non-empty path component.
    InvalidBundleName,
}

impl fmt::Display for FixtureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FixtureError::MessageTooLong(len) => {
                write!(
                    f,
                    "hello message is {len} bytes; the fixture supports at most 65535"
                )
            }
            FixtureError::InvalidSymbol(len) => {
                write!(
                    f,
                    "plugin symbol is {len} bytes; the fixture supports 1..=255 bytes"
                )
            }
            FixtureError::IdentifierTooLong(len) => {
                write!(
                    f,
                    "signing identifier is {len} bytes; the fixture supports 1..=255 bytes"
                )
            }
            FixtureError::InvalidBundleName => {
                write!(
                    f,
                    "plugin bundle name must be a single non-empty path component (1..=255 bytes)"
                )
            }
        }
    }
}

impl std::error::Error for FixtureError {}

/// Builds the arm64 Mach-O hello executable.
///
/// The program calls `write(1, message, len)` and then `exit(0)` through the
/// Darwin syscall ABI (number in x16, `svc #0x80`).
pub fn hello_macho(message: &str) -> Result<Vec<u8>, FixtureError> {
    let msg = message.as_bytes();
    let msg_len = u16::try_from(msg.len()).map_err(|_| FixtureError::MessageTooLong(msg.len()))?;

    let cmds_size = SEGMENT_COMMAND_SIZE + SECTION_SIZE + LC_MAIN_SIZE;
    let code_off = align_up(HEADER_SIZE + cmds_size, 8);
    // 9 instructions, 36 bytes.
    let code_len = 9 * 4usize;
    let msg_off = code_off + code_len;
    let file_size = msg_off + msg.len();
    let vmsize = align_up_u64(file_size as u64, PAGE_SIZE);

    let mut out = Vec::with_capacity(file_size);
    out.resize(HEADER_SIZE + cmds_size, 0);

    // --- mach_header_64 ---------------------------------------------------
    put_u32(&mut out, 0, MH_MAGIC_64);
    put_u32(&mut out, 4, CPU_TYPE_ARM64);
    put_u32(&mut out, 8, 0); // CPU_SUBTYPE_ARM64_ALL
    put_u32(&mut out, 12, MH_EXECUTE);
    put_u32(&mut out, 16, 2); // ncmds
    put_u32(&mut out, 20, cmds_size as u32);
    put_u32(&mut out, 24, MH_NOUNDEFS);
    put_u32(&mut out, 28, 0); // reserved

    // --- LC_SEGMENT_64 __TEXT (with __text section) -----------------------
    let seg = HEADER_SIZE;
    put_u32(&mut out, seg, LC_SEGMENT_64);
    put_u32(
        &mut out,
        seg + 4,
        (SEGMENT_COMMAND_SIZE + SECTION_SIZE) as u32,
    );
    put_name(&mut out, seg + 8, "__TEXT");
    put_u64(&mut out, seg + 24, GUEST_BASE);
    put_u64(&mut out, seg + 32, vmsize);
    put_u64(&mut out, seg + 40, 0); // fileoff
    put_u64(&mut out, seg + 48, file_size as u64);
    put_u32(&mut out, seg + 56, 7); // maxprot: rwx
    put_u32(&mut out, seg + 60, 5); // initprot: r-x
    put_u32(&mut out, seg + 64, 1); // nsects
    put_u32(&mut out, seg + 68, 0); // flags

    let sect = seg + SEGMENT_COMMAND_SIZE;
    put_name(&mut out, sect, "__text");
    put_name(&mut out, sect + 16, "__TEXT");
    put_u64(&mut out, sect + 32, GUEST_BASE + code_off as u64);
    put_u64(&mut out, sect + 40, code_len as u64);
    put_u32(&mut out, sect + 48, code_off as u32); // offset
    put_u32(&mut out, sect + 52, 2); // align 2^2 = 4
    put_u32(&mut out, sect + 56, 0); // reloff
    put_u32(&mut out, sect + 60, 0); // nreloc
    put_u32(
        &mut out,
        sect + 64,
        S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
    );
    put_u32(&mut out, sect + 68, 0); // reserved1
    put_u32(&mut out, sect + 72, 0); // reserved2
    put_u32(&mut out, sect + 76, 0); // reserved3

    // --- LC_MAIN ----------------------------------------------------------
    let main = sect + SECTION_SIZE;
    put_u32(&mut out, main, LC_MAIN);
    put_u32(&mut out, main + 4, LC_MAIN_SIZE as u32);
    put_u64(&mut out, main + 8, code_off as u64); // entryoff
    put_u64(&mut out, main + 16, 0); // stacksize

    // --- __text -----------------------------------------------------------
    out.resize(code_off, 0);
    let code = [
        movz(0, 1, 0),                             // x0 = 1 (stdout)
        adr(1, (msg_off - (code_off + 4)) as i32), // x1 = message
        movz(2, msg_len, 0),                       // x2 = length
        movz(16, 4, 0),                            // x16 = SYS_write
        svc(0x80),                                 // syscall
        movz(0, 0, 0),                             // x0 = 0
        movz(16, 1, 0),                            // x16 = SYS_exit
        svc(0x80),                                 // syscall
        b(0),                                      // unreachable: b .
    ];
    for word in code {
        out.extend_from_slice(&word.to_le_bytes());
    }

    // --- message ----------------------------------------------------------
    out.extend_from_slice(msg);
    debug_assert_eq!(out.len(), file_size);
    Ok(out)
}

/// Builds a tiny arm64 Mach-O that calls `fork()`. The child verifies it
/// returned 0, overwrites a stack marker with `0x22`, and exits with status
/// `child_status`; the parent verifies its own copy of the marker is still
/// `0x11` (memory isolation), reaps the child with `wait4`, and exits with
/// the child's wait status byte (or 99 on a marker mismatch / failed wait).
pub fn fork_exit_macho(child_status: u8) -> Result<Vec<u8>, FixtureError> {
    build_fork_macho(ForkMode::Exit(child_status))
}

/// Builds a tiny arm64 Mach-O that calls `fork()` and in the child calls
/// `execve(path, [path, arg], [NULL])`; the parent waits for the child and
/// exits with the child's wait status byte. Used to exercise fork+exec
/// hand-off into a fresh dyld image inside the child worker.
pub fn fork_exec_macho(path: &str, arg: &str) -> Result<Vec<u8>, FixtureError> {
    build_fork_macho(ForkMode::Exec { path, arg })
}

enum ForkMode<'a> {
    Exit(u8),
    Exec { path: &'a str, arg: &'a str },
}

#[derive(Clone, Copy)]
enum ForkFix {
    Bcond { idx: usize, cond: u32, label: &'static str },
    Cbz { idx: usize, rt: u32, label: &'static str },
    B { idx: usize, label: &'static str },
    Adr { idx: usize, rt: u32, target: &'static str },
}

fn build_fork_macho(mode: ForkMode<'_>) -> Result<Vec<u8>, FixtureError> {
    use std::collections::HashMap;
    const DATA_PATH: &str = "path";
    const DATA_ARG: &str = "arg";

    let mut code: Vec<u32> = Vec::new();
    let mut labels: HashMap<&'static str, usize> = HashMap::new();
    let mut fixes: Vec<ForkFix> = Vec::new();

    let label = |labels: &mut HashMap<&'static str, usize>, name: &'static str, idx: usize| {
        labels.insert(name, idx);
    };
    let push = |code: &mut Vec<u32>, w: u32| {
        code.push(w);
        code.len() - 1
    };
    let bcond = |code: &mut Vec<u32>, fixes: &mut Vec<ForkFix>, cond: u32, target: &'static str| {
        code.push(0x5400_0000 | cond);
        fixes.push(ForkFix::Bcond {
            idx: code.len() - 1,
            cond,
            label: target,
        });
    };
    let cbz = |code: &mut Vec<u32>, fixes: &mut Vec<ForkFix>, rt: u32, target: &'static str| {
        code.push(0xB400_0000 | rt);
        fixes.push(ForkFix::Cbz {
            idx: code.len() - 1,
            rt,
            label: target,
        });
    };
    let branch = |code: &mut Vec<u32>, fixes: &mut Vec<ForkFix>, target: &'static str| {
        code.push(b(0));
        fixes.push(ForkFix::B {
            idx: code.len() - 1,
            label: target,
        });
    };
    let adr_data = |code: &mut Vec<u32>, fixes: &mut Vec<ForkFix>, rt: u32, target: &'static str| {
        code.push(adr(rt, 0));
        fixes.push(ForkFix::Adr {
            idx: code.len() - 1,
            rt,
            target,
        });
    };

    // Prologue: 64-byte frame, [sp+0]=wait status, [sp+8]=stack marker.
    push(&mut code, 0xD101_03FF); // sub sp, sp, #64
    push(&mut code, 0xF900_03FF); // str xzr, [sp]
    push(&mut code, movz(9, 0x11, 0));
    push(&mut code, 0xF900_07E9); // str x9, [sp, #8]
    push(&mut code, movz(16, 2, 0)); // SYS_fork
    push(&mut code, svc(0x80));
    bcond(&mut code, &mut fixes, 2, "fork_error"); // b.cs
    // XNU arm64 fork ABI: both processes resume with x0 = child pid; the
    // parent has x1 = 0 and the child has x1 = 1.
    cbz(&mut code, &mut fixes, 1, "parent");
    branch(&mut code, &mut fixes, "child");
    // Parent: wait4(0, sp, 0, NULL) until a child status arrives.
    label(&mut labels, "parent", code.len());
    label(&mut labels, "wait", code.len());
    push(&mut code, movz(0, 0, 0));
    push(&mut code, 0x9100_03E1); // mov x1, sp
    push(&mut code, movz(2, 0, 0));
    push(&mut code, movz(3, 0, 0));
    push(&mut code, movz(16, 7, 0)); // SYS_wait4
    push(&mut code, svc(0x80));
    bcond(&mut code, &mut fixes, 2, "wait_error"); // b.cs
    cbz(&mut code, &mut fixes, 0, "wait");
    push(&mut code, 0xB940_03E0); // ldr w0, [sp]
    push(&mut code, 0x5308_7C00); // lsr w0, w0, #8
    push(&mut code, 0xF940_07E9); // ldr x9, [sp, #8]
    push(&mut code, movz(10, 0x11, 0));
    push(&mut code, 0x6B0A_013F); // subs wzr, w9, w10
    bcond(&mut code, &mut fixes, 1, "bad"); // b.ne
    push(&mut code, movz(16, 1, 0)); // SYS_exit
    push(&mut code, svc(0x80));
    branch(&mut code, &mut fixes, "bad");

    // Child block.
    label(&mut labels, "child", code.len());
    match mode {
        ForkMode::Exit(status) => {
            push(&mut code, movz(9, 0x22, 0));
            push(&mut code, 0xF900_07E9); // str x9, [sp, #8]
            push(&mut code, movz(0, status as u16, 0));
            push(&mut code, movz(16, 1, 0));
            push(&mut code, svc(0x80));
            branch(&mut code, &mut fixes, "bad");
        }
        ForkMode::Exec { .. } => {
            // argv = [path, arg, NULL] at [sp+16..32], envp = [NULL] at [sp+40].
            adr_data(&mut code, &mut fixes, 9, DATA_PATH);
            push(&mut code, 0xF900_0BE9); // str x9, [sp, #16]
            adr_data(&mut code, &mut fixes, 9, DATA_ARG);
            push(&mut code, 0xF900_0FE9); // str x9, [sp, #24]
            push(&mut code, 0xF900_13FF); // str xzr, [sp, #32]
            push(&mut code, 0xF900_17FF); // str xzr, [sp, #40]
            push(&mut code, 0x9100_43E1); // add x1, sp, #16
            push(&mut code, 0x9100_A3E2); // add x2, sp, #40
            adr_data(&mut code, &mut fixes, 0, DATA_PATH);
            push(&mut code, movz(16, 59, 0)); // SYS_execve
            push(&mut code, svc(0x80));
            push(&mut code, movz(0, 99, 0));
            push(&mut code, movz(16, 1, 0));
            push(&mut code, svc(0x80));
            branch(&mut code, &mut fixes, "bad");
        }
    }

    // Error exits.
    label(&mut labels, "fork_error", code.len());
    push(&mut code, movz(0, 98, 0));
    push(&mut code, movz(16, 1, 0));
    push(&mut code, svc(0x80));
    branch(&mut code, &mut fixes, "bad");
    label(&mut labels, "wait_error", code.len());
    push(&mut code, movz(0, 98, 0));
    push(&mut code, movz(16, 1, 0));
    push(&mut code, svc(0x80));
    branch(&mut code, &mut fixes, "bad");
    label(&mut labels, "bad", code.len());
    push(&mut code, movz(0, 99, 0));
    push(&mut code, movz(16, 1, 0));
    push(&mut code, svc(0x80));
    branch(&mut code, &mut fixes, "bad");

    let cmds_size = SEGMENT_COMMAND_SIZE + SECTION_SIZE + LC_MAIN_SIZE;
    let code_off = align_up(HEADER_SIZE + cmds_size, 8);
    let code_len = code.len() * 4;
    let data_off = code_off + code_len;
    let (path_bytes, arg_bytes) = match &mode {
        ForkMode::Exit(_) => (Vec::new(), Vec::new()),
        ForkMode::Exec { path, arg } => (path.as_bytes().to_vec(), arg.as_bytes().to_vec()),
    };
    let (path_off, arg_off, file_size) = match &mode {
        ForkMode::Exit(_) => (0usize, 0usize, data_off),
        ForkMode::Exec { .. } => {
            let p = data_off;
            let a = p + path_bytes.len() + 1;
            (p, a, a + arg_bytes.len() + 1)
        }
    };
    let vmsize = align_up_u64(file_size as u64, PAGE_SIZE);

    for fix in &fixes {
        match *fix {
            ForkFix::Bcond { idx, cond, label } => {
                let target = *labels.get(label).expect("label");
                let rel = (target as i32 - idx as i32) * 4;
                code[idx] = 0x5400_0000 | ((((rel >> 2) as u32) & 0x7FFFF) << 5) | (cond & 0xF);
            }
            ForkFix::Cbz { idx, rt, label } => {
                let target = *labels.get(label).expect("label");
                let rel = (target as i32 - idx as i32) * 4;
                code[idx] = 0xB400_0000 | ((((rel >> 2) as u32) & 0x7FFFF) << 5) | (rt & 31);
            }
            ForkFix::B { idx, label } => {
                let target = *labels.get(label).expect("label");
                let rel = (target as i32 - idx as i32) * 4;
                code[idx] = b(rel);
            }
            ForkFix::Adr { idx, rt, target } => {
                let dest = match target {
                    DATA_PATH => path_off,
                    DATA_ARG => arg_off,
                    _ => data_off,
                };
                let rel = (dest as i64 - (code_off as i64 + idx as i64 * 4)) as i32;
                code[idx] = adr(rt, rel);
            }
        }
    }

    let mut out = Vec::with_capacity(file_size);
    out.resize(HEADER_SIZE + cmds_size, 0);
    put_u32(&mut out, 0, MH_MAGIC_64);
    put_u32(&mut out, 4, CPU_TYPE_ARM64);
    put_u32(&mut out, 8, 0);
    put_u32(&mut out, 12, MH_EXECUTE);
    put_u32(&mut out, 16, 2);
    put_u32(&mut out, 20, cmds_size as u32);
    put_u32(&mut out, 24, MH_NOUNDEFS);
    let seg = HEADER_SIZE;
    put_u32(&mut out, seg, LC_SEGMENT_64);
    put_u32(
        &mut out,
        seg + 4,
        (SEGMENT_COMMAND_SIZE + SECTION_SIZE) as u32,
    );
    put_name(&mut out, seg + 8, "__TEXT");
    put_u64(&mut out, seg + 24, GUEST_BASE);
    put_u64(&mut out, seg + 32, vmsize);
    put_u64(&mut out, seg + 40, 0);
    put_u64(&mut out, seg + 48, file_size as u64);
    put_u32(&mut out, seg + 56, 7);
    put_u32(&mut out, seg + 60, 5);
    put_u32(&mut out, seg + 64, 1);
    put_u32(&mut out, seg + 68, 0);
    let sect = seg + SEGMENT_COMMAND_SIZE;
    put_name(&mut out, sect, "__text");
    put_name(&mut out, sect + 16, "__TEXT");
    put_u64(&mut out, sect + 32, GUEST_BASE + code_off as u64);
    put_u64(&mut out, sect + 40, code_len as u64);
    put_u32(&mut out, sect + 48, code_off as u32);
    put_u32(&mut out, sect + 52, 2);
    put_u32(&mut out, sect + 56, 0);
    put_u32(&mut out, sect + 60, 0);
    put_u32(
        &mut out,
        sect + 64,
        S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
    );
    put_u32(&mut out, sect + 68, 0);
    put_u32(&mut out, sect + 72, 0);
    put_u32(&mut out, sect + 76, 0);
    let main = sect + SECTION_SIZE;
    put_u32(&mut out, main, LC_MAIN);
    put_u32(&mut out, main + 4, LC_MAIN_SIZE as u32);
    put_u64(&mut out, main + 8, code_off as u64);
    put_u64(&mut out, main + 16, 0);

    out.resize(code_off, 0);
    for word in code {
        out.extend_from_slice(&word.to_le_bytes());
    }
    if let ForkMode::Exec { .. } = mode {
        out.extend_from_slice(&path_bytes);
        out.push(0);
        out.extend_from_slice(&arg_bytes);
        out.push(0);
    }
    debug_assert_eq!(out.len(), file_size);
        Ok(out)
}


/// Cross-worker IPC fork fixture modes.
pub fn fork_pipe_macho() -> Result<Vec<u8>, FixtureError> {
    build_ipc_fork_macho(IpcForkMode::Pipe)
}

pub fn fork_socketpair_macho() -> Result<Vec<u8>, FixtureError> {
    build_ipc_fork_macho(IpcForkMode::SocketPair)
}

pub fn fork_unix_server_macho(path: &str) -> Result<Vec<u8>, FixtureError> {
    build_ipc_fork_macho(IpcForkMode::UnixServer(path))
}

enum IpcForkMode<'a> {
    Pipe,
    SocketPair,
    UnixServer(&'a str),
}

fn build_ipc_fork_macho(mode: IpcForkMode<'_>) -> Result<Vec<u8>, FixtureError> {
    use std::collections::HashMap;
    const DATA_MSG: &str = "msg";
    const DATA_SOCK: &str = "sock";
    const MSG: &[u8] = b"ping";
    let sock_bytes: Vec<u8> = match &mode {
        IpcForkMode::UnixServer(path) => {
            let pb = path.as_bytes();
            let total = (2 + pb.len() + 1).min(106);
            let mut out = vec![0u8; total];
            out[0] = total as u8;
            out[1] = 1; // AF_UNIX
            out[2..2 + pb.len()].copy_from_slice(pb);
            out
        }
        _ => Vec::new(),
    };

    let mut code: Vec<u32> = Vec::new();
    let mut labels: HashMap<&'static str, usize> = HashMap::new();
    let mut fixes: Vec<ForkFix> = Vec::new();
    let label = |labels: &mut HashMap<&'static str, usize>, name: &'static str, idx: usize| {
        labels.insert(name, idx);
    };
    let push = |code: &mut Vec<u32>, w: u32| {
        code.push(w);
        code.len() - 1
    };
    let bcond = |code: &mut Vec<u32>, fixes: &mut Vec<ForkFix>, cond: u32, target: &'static str| {
        code.push(0x5400_0000 | cond);
        fixes.push(ForkFix::Bcond {
            idx: code.len() - 1,
            cond,
            label: target,
        });
    };
    let cbz = |code: &mut Vec<u32>, fixes: &mut Vec<ForkFix>, rt: u32, target: &'static str| {
        code.push(0xB400_0000 | rt);
        fixes.push(ForkFix::Cbz {
            idx: code.len() - 1,
            rt,
            label: target,
        });
    };
    let branch = |code: &mut Vec<u32>, fixes: &mut Vec<ForkFix>, target: &'static str| {
        code.push(b(0));
        fixes.push(ForkFix::B {
            idx: code.len() - 1,
            label: target,
        });
    };
    let adr_data = |code: &mut Vec<u32>, fixes: &mut Vec<ForkFix>, rt: u32, target: &'static str| {
        code.push(adr(rt, 0));
        fixes.push(ForkFix::Adr {
            idx: code.len() - 1,
            rt,
            target,
        });
    };

    // Frame: [sp+0] wait status, [sp+8] read buffer, [sp+16] fd0,
    // [sp+24] fd1.
    push(&mut code, 0xD101_83FF); // sub sp, sp, #96
    push(&mut code, 0xF900_03FF); // str xzr, [sp]
    match &mode {
        IpcForkMode::Pipe => {
            push(&mut code, movz(16, 42, 0)); // SYS_pipe
            push(&mut code, svc(0x80));
            push(&mut code, 0xF900_0BE0); // str x0, [sp, #16]
            push(&mut code, 0xF900_0FE1); // str x1, [sp, #24]
        }
        IpcForkMode::SocketPair => {
            push(&mut code, movz(0, 1, 0));
            push(&mut code, movz(1, 1, 0));
            push(&mut code, movz(2, 0, 0));
            push(&mut code, 0x9100_43E3); // add x3, sp, #16
            push(&mut code, movz(16, 135, 0)); // SYS_socketpair
            push(&mut code, svc(0x80));
            // Normalize the kernel's packed u32 sv[2] at [sp+16] into
            // qword slots [sp+16]/[sp+24] used by the shared code below.
            push(&mut code, 0xB940_13E9); // ldr w9, [sp, #16]
            push(&mut code, 0xB940_17EA); // ldr w10, [sp, #20]
            push(&mut code, 0xF900_0BE9); // str x9, [sp, #16]
            push(&mut code, 0xF900_0FEA); // str x10, [sp, #24]
        }
        IpcForkMode::UnixServer(_) => {
            // socket(AF_UNIX, SOCK_STREAM, 0)
            push(&mut code, movz(0, 1, 0));
            push(&mut code, movz(1, 1, 0));
            push(&mut code, movz(2, 0, 0));
            push(&mut code, movz(16, 97, 0));
            push(&mut code, svc(0x80));
            push(&mut code, 0xF900_0BE0); // str x0, [sp, #16]
            // bind(fd, sockaddr, len)
            push(&mut code, 0xF940_0BE0); // ldr x0, [sp, #16]
            adr_data(&mut code, &mut fixes, 1, DATA_SOCK);
            push(&mut code, movz(2, sock_bytes.len() as u16, 0));
            push(&mut code, movz(16, 104, 0));
            push(&mut code, svc(0x80));
            bcond(&mut code, &mut fixes, 2, "error");
            // listen(fd, 1)
            push(&mut code, 0xF940_0BE0);
            push(&mut code, movz(1, 1, 0));
            push(&mut code, movz(16, 106, 0));
            push(&mut code, svc(0x80));
            bcond(&mut code, &mut fixes, 2, "error");
        }
    }

    // fork()
    push(&mut code, movz(16, 2, 0));
    push(&mut code, svc(0x80));
    bcond(&mut code, &mut fixes, 2, "error");
    // XNU arm64 fork ABI: parent has x1 = 0, child has x1 = 1.
    cbz(&mut code, &mut fixes, 1, "parent");
    branch(&mut code, &mut fixes, "child");

    // Parent.
    label(&mut labels, "parent", code.len());
    if let IpcForkMode::UnixServer(_) = mode {
        // accept(listen_fd, NULL, NULL); retry on EAGAIN until the child
        // connects.
        label(&mut labels, "accept", code.len());
        push(&mut code, 0xB940_13E0); // ldr w0, [sp, #16]
        push(&mut code, movz(1, 0, 0));
        push(&mut code, movz(2, 0, 0));
        push(&mut code, movz(16, 30, 0));
        push(&mut code, svc(0x80));
        bcond(&mut code, &mut fixes, 2, "accept");
        push(&mut code, 0xF900_0BE0); // str x0, [sp, #16]
    }
    // read loop from [sp+16] into [sp+8], four bytes, retry on EAGAIN/EOF.
    label(&mut labels, "read", code.len());
    push(&mut code, 0xB940_13E0); // ldr w0, [sp, #16]
    push(&mut code, 0x9100_23E1); // add x1, sp, #8
    push(&mut code, movz(2, 4, 0));
    push(&mut code, movz(16, 3, 0)); // SYS_read
    push(&mut code, svc(0x80));
    bcond(&mut code, &mut fixes, 2, "read");
    cbz(&mut code, &mut fixes, 0, "bad");
    push(&mut code, 0xB940_0BE9); // ldr w9, [sp, #8]  (base B9400000 + 2<<10=800 +3E0 +9 = B9400BE9)
    push(&mut code, movz(10, 0x6970, 0)); // 'pi'
    push(&mut code, movk(10, 0x676e, 16)); // 'ng'
    push(&mut code, 0x6B0A_013F); // subs wzr, w9, w10
    bcond(&mut code, &mut fixes, 1, "bad");

    // wait4 loop; exit with child wait status byte.
    label(&mut labels, "wait", code.len());
    push(&mut code, movz(0, 0, 0));
    push(&mut code, 0x9100_03E1); // mov x1, sp
    push(&mut code, movz(2, 0, 0));
    push(&mut code, movz(3, 0, 0));
    push(&mut code, movz(16, 7, 0));
    push(&mut code, svc(0x80));
    bcond(&mut code, &mut fixes, 2, "wait_error");
    cbz(&mut code, &mut fixes, 0, "wait");
    push(&mut code, 0xB940_03E0); // ldr w0, [sp]
    push(&mut code, 0x5308_7C00); // lsr w0, w0, #8
    push(&mut code, movz(16, 1, 0));
    push(&mut code, svc(0x80));
    branch(&mut code, &mut fixes, "bad");

    // Child.
    label(&mut labels, "child", code.len());
    match &mode {
        IpcForkMode::UnixServer(_) => {
            push(&mut code, movz(0, 1, 0));
            push(&mut code, movz(1, 1, 0));
            push(&mut code, movz(2, 0, 0));
            push(&mut code, movz(16, 97, 0));
            push(&mut code, svc(0x80));
            push(&mut code, 0xF900_0BE0); // str fd, [sp, #16]
            push(&mut code, 0xF940_0BE0);
            adr_data(&mut code, &mut fixes, 1, DATA_SOCK);
            push(&mut code, movz(2, sock_bytes.len() as u16, 0));
            push(&mut code, movz(16, 98, 0)); // SYS_connect
            push(&mut code, svc(0x80));
            bcond(&mut code, &mut fixes, 2, "bad");
        }
        IpcForkMode::Pipe | IpcForkMode::SocketPair => {
            // Child's write end is fd1 at [sp+24]; copy it to [sp+16] for the
            // shared write sequence.
            push(&mut code, 0xF940_0FE0); // ldr x0, [sp, #24]
            push(&mut code, 0xF900_0BE0); // str x0, [sp, #16]
        }
    }
    push(&mut code, 0xF940_0BE0); // ldr x0, [sp, #16]
    adr_data(&mut code, &mut fixes, 1, DATA_MSG);
    push(&mut code, movz(2, 4, 0));
    push(&mut code, movz(16, 4, 0)); // SYS_write
    push(&mut code, svc(0x80));
    bcond(&mut code, &mut fixes, 2, "bad");
    push(&mut code, movz(0, 0, 0));
    push(&mut code, movz(16, 1, 0));
    push(&mut code, svc(0x80));
    branch(&mut code, &mut fixes, "bad");

    label(&mut labels, "error", code.len());
    push(&mut code, movz(0, 98, 0));
    push(&mut code, movz(16, 1, 0));
    push(&mut code, svc(0x80));
    branch(&mut code, &mut fixes, "bad");
    label(&mut labels, "wait_error", code.len());
    push(&mut code, movz(0, 98, 0));
    push(&mut code, movz(16, 1, 0));
    push(&mut code, svc(0x80));
    branch(&mut code, &mut fixes, "bad");
    label(&mut labels, "bad", code.len());
    push(&mut code, movz(0, 99, 0));
    push(&mut code, movz(16, 1, 0));
    push(&mut code, svc(0x80));
    branch(&mut code, &mut fixes, "bad");

    let cmds_size = SEGMENT_COMMAND_SIZE + SECTION_SIZE + LC_MAIN_SIZE;
    let code_off = align_up(HEADER_SIZE + cmds_size, 8);
    let code_len = code.len() * 4;
    let data_off = code_off + code_len;
    let msg_off = data_off;
    let sock_off = data_off + MSG.len();
    let file_size = data_off + MSG.len() + sock_bytes.len();
    let vmsize = align_up_u64(file_size as u64, PAGE_SIZE);

    for fix in &fixes {
        match *fix {
            ForkFix::Bcond { idx, cond, label } => {
                let target = *labels.get(label).expect("label");
                let rel = (target as i32 - idx as i32) * 4;
                code[idx] = 0x5400_0000 | ((((rel >> 2) as u32) & 0x7FFFF) << 5) | (cond & 0xF);
            }
            ForkFix::Cbz { idx, rt, label } => {
                let target = *labels.get(label).expect("label");
                let rel = (target as i32 - idx as i32) * 4;
                code[idx] = 0xB400_0000 | ((((rel >> 2) as u32) & 0x7FFFF) << 5) | (rt & 31);
            }
            ForkFix::B { idx, label } => {
                let target = *labels.get(label).expect("label");
                let rel = (target as i32 - idx as i32) * 4;
                code[idx] = b(rel);
            }
            ForkFix::Adr { idx, rt, target } => {
                let dest = match target {
                    DATA_MSG => msg_off,
                    DATA_SOCK => sock_off,
                    _ => data_off,
                };
                let rel = (dest as i64 - (code_off as i64 + idx as i64 * 4)) as i32;
                code[idx] = adr(rt, rel);
            }
        }
    }

    let mut out = Vec::with_capacity(file_size);
    out.resize(HEADER_SIZE + cmds_size, 0);
    put_u32(&mut out, 0, MH_MAGIC_64);
    put_u32(&mut out, 4, CPU_TYPE_ARM64);
    put_u32(&mut out, 8, 0);
    put_u32(&mut out, 12, MH_EXECUTE);
    put_u32(&mut out, 16, 2);
    put_u32(&mut out, 20, cmds_size as u32);
    put_u32(&mut out, 24, MH_NOUNDEFS);
    let seg = HEADER_SIZE;
    put_u32(&mut out, seg, LC_SEGMENT_64);
    put_u32(
        &mut out,
        seg + 4,
        (SEGMENT_COMMAND_SIZE + SECTION_SIZE) as u32,
    );
    put_name(&mut out, seg + 8, "__TEXT");
    put_u64(&mut out, seg + 24, GUEST_BASE);
    put_u64(&mut out, seg + 32, vmsize);
    put_u64(&mut out, seg + 40, 0);
    put_u64(&mut out, seg + 48, file_size as u64);
    put_u32(&mut out, seg + 56, 7);
    put_u32(&mut out, seg + 60, 5);
    put_u32(&mut out, seg + 64, 1);
    put_u32(&mut out, seg + 68, 0);
    let sect = seg + SEGMENT_COMMAND_SIZE;
    put_name(&mut out, sect, "__text");
    put_name(&mut out, sect + 16, "__TEXT");
    put_u64(&mut out, sect + 32, GUEST_BASE + code_off as u64);
    put_u64(&mut out, sect + 40, code_len as u64);
    put_u32(&mut out, sect + 48, code_off as u32);
    put_u32(&mut out, sect + 52, 2);
    put_u32(&mut out, sect + 56, 0);
    put_u32(&mut out, sect + 60, 0);
    put_u32(
        &mut out,
        sect + 64,
        S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
    );
    put_u32(&mut out, sect + 68, 0);
    put_u32(&mut out, sect + 72, 0);
    put_u32(&mut out, sect + 76, 0);
    let main = sect + SECTION_SIZE;
    put_u32(&mut out, main, LC_MAIN);
    put_u32(&mut out, main + 4, LC_MAIN_SIZE as u32);
    put_u64(&mut out, main + 8, code_off as u64);
    put_u64(&mut out, main + 16, 0);

    out.resize(code_off, 0);
    for word in code {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.extend_from_slice(MSG);
    out.extend_from_slice(&sock_bytes);
    debug_assert_eq!(out.len(), file_size);
    Ok(out)
}

/// Builds a tiny arm64 Mach-O that calls `posix_spawn(0, path, NULL, argv,
/// envp)` with `argv = [path, arg]` and then loops on `wait4(0, &status, 0,
/// NULL)` until a child is reaped, exiting with the child's wait status (or
/// 99 if spawn/wait errored). Used to exercise the runtime worker supervisor.
pub fn spawn_macho(path: &str, arg: &str) -> Result<Vec<u8>, FixtureError> {
    const N_INS: usize = 23;
    let cmds_size = SEGMENT_COMMAND_SIZE + SECTION_SIZE + LC_MAIN_SIZE;
    let code_off = align_up(HEADER_SIZE + cmds_size, 8);
    let code_len = N_INS * 4;
    let data_off = code_off + code_len;
    let path_off = data_off;
    let arg_off = path_off + path.len() + 1;
    let argv_off = align_up(arg_off + arg.len() + 1, 8);
    let envp_off = argv_off + 24;
    let file_size = envp_off + 8;
    let vmsize = align_up_u64(file_size as u64, PAGE_SIZE);

    let mut out = Vec::with_capacity(file_size);
    out.resize(HEADER_SIZE + cmds_size, 0);
    put_u32(&mut out, 0, MH_MAGIC_64);
    put_u32(&mut out, 4, CPU_TYPE_ARM64);
    put_u32(&mut out, 8, 0);
    put_u32(&mut out, 12, MH_EXECUTE);
    put_u32(&mut out, 16, 2);
    put_u32(&mut out, 20, cmds_size as u32);
    put_u32(&mut out, 24, MH_NOUNDEFS);
    let seg = HEADER_SIZE;
    put_u32(&mut out, seg, LC_SEGMENT_64);
    put_u32(
        &mut out,
        seg + 4,
        (SEGMENT_COMMAND_SIZE + SECTION_SIZE) as u32,
    );
    put_name(&mut out, seg + 8, "__TEXT");
    put_u64(&mut out, seg + 24, GUEST_BASE);
    put_u64(&mut out, seg + 32, vmsize);
    put_u64(&mut out, seg + 40, 0);
    put_u64(&mut out, seg + 48, file_size as u64);
    put_u32(&mut out, seg + 56, 7);
    put_u32(&mut out, seg + 60, 5);
    put_u32(&mut out, seg + 64, 1);
    put_u32(&mut out, seg + 68, 0);
    let sect = seg + SEGMENT_COMMAND_SIZE;
    put_name(&mut out, sect, "__text");
    put_name(&mut out, sect + 16, "__TEXT");
    put_u64(&mut out, sect + 32, GUEST_BASE + code_off as u64);
    put_u64(&mut out, sect + 40, code_len as u64);
    put_u32(&mut out, sect + 48, code_off as u32);
    put_u32(&mut out, sect + 52, 2);
    put_u32(&mut out, sect + 56, 0);
    put_u32(&mut out, sect + 60, 0);
    put_u32(
        &mut out,
        sect + 64,
        S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
    );
    put_u32(&mut out, sect + 68, 0);
    put_u32(&mut out, sect + 72, 0);
    put_u32(&mut out, sect + 76, 0);
    let main = sect + SECTION_SIZE;
    put_u32(&mut out, main, LC_MAIN);
    put_u32(&mut out, main + 4, LC_MAIN_SIZE as u32);
    put_u64(&mut out, main + 8, code_off as u64);
    put_u64(&mut out, main + 16, 0);

    out.resize(code_off, 0);
    let mut code = vec![nop(); N_INS];
    let addr_of = |idx: usize| code_off as i64 + (idx as i64) * 4;
    code[0] = 0xD100_43FF; // sub sp, sp, #16
    code[1] = 0xF900_03FF; // str xzr, [sp] (status = 0)
    code[3] = movz(2, 0, 0); // x2 = NULL adesc
    code[6] = movz(16, 244, 0); // SYS_posix_spawn
    code[7] = svc(0x80);
    // wait loop (indices 8..=13)
    code[8] = movz(0, 0, 0); // pid 0 = same process group
    code[9] = 0x9100_03E1; // mov x1, sp
    code[10] = movz(2, 0, 0);
    code[11] = movz(3, 0, 0);
    code[12] = movz(16, 7, 0); // SYS_wait4
    code[13] = svc(0x80);
    // b.cs error (idx 20): offset 24 -> imm19 6
    code[14] = 0x5400_00C2;
    // cbz x0, wait (idx 8): offset -28 -> imm19 -7
    code[15] = 0x3400_0000 | (((-7i32 as u32) & 0x7ffff) << 5);
    code[16] = 0xB940_03E0; // ldr w0, [sp]
    code[17] = 0x9100_43FF; // add sp, sp, #16
    code[18] = movz(16, 1, 0); // SYS_exit
    code[19] = svc(0x80);
    code[20] = movz(0, 99, 0);
    code[21] = movz(16, 1, 0);
    code[22] = svc(0x80);
    // Patch ADR instructions now that the full code vector is final (the
    // helper computes from instruction 0; adjust each individually).
    for (idx, target) in [(2usize, path_off), (4, argv_off), (5, envp_off)] {
        let rel = (target as i64 - addr_of(idx)) as i32;
        let rd = match idx {
            2 => 1,
            4 => 3,
            _ => 4,
        };
        code[idx] = adr(rd, rel);
    }
    for word in code {
        out.extend_from_slice(&word.to_le_bytes());
    }
    let mut data = vec![0u8; file_size - data_off];
    data[..path.len()].copy_from_slice(path.as_bytes());
    data[path.len()] = 0;
    let arg_rel = arg_off - data_off;
    data[arg_rel..arg_rel + arg.len()].copy_from_slice(arg.as_bytes());
    data[arg_rel + arg.len()] = 0;
    let argv_rel = argv_off - data_off;
    data[argv_rel..argv_rel + 8]
        .copy_from_slice(&(GUEST_BASE + path_off as u64).to_le_bytes());
    data[argv_rel + 8..argv_rel + 16]
        .copy_from_slice(&(GUEST_BASE + arg_off as u64).to_le_bytes());
    let envp_rel = envp_off - data_off;
    data[envp_rel..envp_rel + 8].copy_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&data);
    debug_assert_eq!(out.len(), file_size);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Dynamic plugin fixtures (MH_BUNDLE + dyld dlopen/dlsym loader)
// ---------------------------------------------------------------------------

const MH_DYLIB: u32 = 6;
const MH_BUNDLE: u32 = 8;
/// `CPU_SUBTYPE_ARM64E | CPU_SUBTYPE_PTRAUTH_ABI`.
pub const CPU_SUBTYPE_ARM64E_PTRAUTH: u32 = 0x8000_0002;
const LC_SYMTAB: u32 = 2;
const LC_LOAD_DYLIB: u32 = 0xC;
const LC_CODE_SIGNATURE: u32 = 0x1D;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
const LC_BUILD_VERSION: u32 = 0x32;

fn arm64e_subtype(arm64e: bool) -> u32 {
    if arm64e {
        CPU_SUBTYPE_ARM64E_PTRAUTH
    } else {
        0
    }
}

fn macho_symbol(symbol: &str) -> String {
    if symbol.starts_with('_') {
        symbol.to_string()
    } else {
        format!("_{symbol}")
    }
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_fixed16(out: &mut Vec<u8>, text: &str) {
    let mut bytes = [0u8; 16];
    let src = text.as_bytes();
    let n = src.len().min(16);
    bytes[..n].copy_from_slice(&src[..n]);
    out.extend_from_slice(&bytes);
}

fn movz_w(rd: u32, imm16: u16) -> u32 {
    0x5280_0000 | ((imm16 as u32) << 5) | (rd & 31)
}

fn orr_mov(rd: u32, rm: u32) -> u32 {
    0xAA00_03E0 | ((rm & 31) << 16) | (rd & 31)
}

fn cmp_w_imm(rn: u32, imm16: u16) -> u32 {
    0x7100_001F | ((imm16 as u32) << 10) | ((rn & 31) << 5)
}

fn ldr_x(rt: u32, rn: u32, offset: u32) -> u32 {
    0xF940_0000 | (((offset / 8) & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31)
}

fn adrp_at(rd: u32, pc: u64, target: u64) -> u32 {
    let imm = ((target >> 12) as i64 - (pc >> 12) as i64) as i32;
    let u = imm as u32;
    0x9000_0000 | ((u & 3) << 29) | (((u >> 2) & 0x7FFFF) << 5) | (rd & 31)
}

fn b_cond(cond: u32, insn_offset: i32) -> u32 {
    0x5400_0000 | (((insn_offset as u32) & 0x7FFFF) << 5) | (cond & 0xF)
}

fn cbz_x(rt: u32, insn_offset: i32) -> u32 {
    0xB400_0000 | (((insn_offset as u32) & 0x7FFFF) << 5) | (rt & 31)
}

fn b_uncond(insn_offset: i32) -> u32 {
    0x1400_0000 | ((insn_offset as u32) & 0x03FF_FFFF)
}

fn blr(rn: u32) -> u32 {
    0xD63F_0000 | ((rn & 31) << 5)
}

fn push_uleb(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn padded_uleb(value: u32) -> [u8; 4] {
    [
        ((value & 0x7F) | 0x80) as u8,
        (((value >> 7) & 0x7F) | 0x80) as u8,
        (((value >> 14) & 0x7F) | 0x80) as u8,
        ((value >> 21) & 0x0F) as u8,
    ]
}

/// Minimal export trie with a single regular symbol at offset `vm_offset`
/// from the image base.
fn single_export_trie(name: &str, vm_offset: u64) -> Vec<u8> {
    let mut root = vec![0u8, 1];
    root.extend_from_slice(name.as_bytes());
    root.push(0);
    let child_offset = root.len() + 4;
    root.extend_from_slice(&padded_uleb(child_offset as u32));
    let mut payload = Vec::new();
    push_uleb(0, &mut payload);
    push_uleb(vm_offset, &mut payload);
    push_uleb(payload.len() as u64, &mut root);
    root.extend_from_slice(&payload);
    root.push(0);
    root
}

#[allow(clippy::too_many_arguments)]
fn segment_command(
    name: &str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: u32,
    initprot: u32,
    sections: &[(&str, u64, u64, u32, u32)],
) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, LC_SEGMENT_64);
    push_u32(&mut out, (SEGMENT_COMMAND_SIZE + sections.len() * SECTION_SIZE) as u32);
    push_fixed16(&mut out, name);
    push_u64(&mut out, vmaddr);
    push_u64(&mut out, vmsize);
    push_u64(&mut out, fileoff);
    push_u64(&mut out, filesize);
    push_u32(&mut out, maxprot);
    push_u32(&mut out, initprot);
    push_u32(&mut out, sections.len() as u32);
    push_u32(&mut out, 0);
    for (sectname, addr, size, offset, flags) in sections {
        push_fixed16(&mut out, sectname);
        push_fixed16(&mut out, name);
        push_u64(&mut out, *addr);
        push_u64(&mut out, *size);
        push_u32(&mut out, *offset);
        push_u32(&mut out, 2); // align 2^2 = 4 bytes
        push_u32(&mut out, 0); // reloff
        push_u32(&mut out, 0); // nreloc
        push_u32(&mut out, *flags);
        push_u32(&mut out, 0);
        push_u32(&mut out, 0);
        push_u32(&mut out, 0);
    }
    out
}

fn dylib_command(cmd: u32, path: &str) -> Vec<u8> {
    let mut name = path.as_bytes().to_vec();
    name.push(0);
    let cmdsize = align_up(24 + name.len(), 8);
    let mut out = Vec::new();
    push_u32(&mut out, cmd);
    push_u32(&mut out, cmdsize as u32);
    push_u32(&mut out, 24);
    push_u32(&mut out, 0); // timestamp
    push_u32(&mut out, 0x0001_0000);
    push_u32(&mut out, 0x0001_0000);
    out.extend_from_slice(&name);
    out.resize(cmdsize, 0);
    out
}

fn build_version_command() -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, LC_BUILD_VERSION);
    push_u32(&mut out, 24);
    push_u32(&mut out, 1); // macOS
    push_u32(&mut out, 0x000B_0000); // 11.0
    push_u32(&mut out, 0x000B_0000);
    push_u32(&mut out, 0);
    out
}

fn linkedit_data_command(cmd: u32, dataoff: u32, datasize: u32) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, cmd);
    push_u32(&mut out, 16);
    push_u32(&mut out, dataoff);
    push_u32(&mut out, datasize);
    out
}

fn symtab_command(symoff: u32, nsyms: u32, stroff: u32, strsize: u32) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, LC_SYMTAB);
    push_u32(&mut out, 24);
    push_u32(&mut out, symoff);
    push_u32(&mut out, nsyms);
    push_u32(&mut out, stroff);
    push_u32(&mut out, strsize);
    out
}

fn main_command(entry_offset: u64) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, LC_MAIN);
    push_u32(&mut out, 24);
    push_u64(&mut out, entry_offset);
    push_u64(&mut out, 0);
    out
}

/// No-fixup chained fixups table for an image with `seg_count` segments.
fn empty_chained_fixups(seg_count: u32) -> Vec<u8> {
    let starts_offset = 28u32;
    let imports_offset = starts_offset + 4 + 4 * seg_count;
    let mut out = Vec::new();
    for value in [
        0u32,
        starts_offset,
        imports_offset,
        imports_offset,
        0,
        1, // DYLD_CHAINED_IMPORT
        0,
        seg_count,
    ] {
        push_u32(&mut out, value);
    }
    for _ in 0..seg_count {
        push_u32(&mut out, 0);
    }
    out
}

fn encode_chained_import(lib_ordinal: u32, name_offset: u32) -> u32 {
    (lib_ordinal & 0xFF) | ((name_offset & 0x7F_FFFF) << 9)
}

/// One segment's chained starts table (one 16 KiB page with a chain at 0).
fn chained_starts_one_page(pointer_format: u16, segment_offset: u64) -> Vec<u8> {
    let mut blob = Vec::new();
    push_u32(&mut blob, 24); // size = 22 header + 2 page_start
    blob.extend_from_slice(&0x4000u16.to_le_bytes()); // page_size
    blob.extend_from_slice(&pointer_format.to_le_bytes());
    push_u64(&mut blob, segment_offset);
    push_u32(&mut blob, 0); // max_valid_pointer
    blob.extend_from_slice(&1u16.to_le_bytes()); // page_count
    blob.extend_from_slice(&0u16.to_le_bytes()); // page_start[0] = 0
    blob
}

/// Chained fixups for a DATA segment (index 1) binding one pointer slot at
/// offset 0 to import 0.
fn bind_chained_fixups(
    pointer_format: u16,
    lib_ordinal: u32,
    symbol: &str,
    segment_offset: u64,
) -> Vec<u8> {
    let seg_count = 3u32;
    let starts_offset = 28u32;
    let blob = chained_starts_one_page(pointer_format, segment_offset);
    let starts_len = 4 + 4 * seg_count + blob.len() as u32;
    let imports_offset = starts_offset + starts_len;
    let import = encode_chained_import(lib_ordinal, 0);
    let symbols_offset = imports_offset + 4;
    let mut out = Vec::new();
    for value in [
        0u32,
        starts_offset,
        imports_offset,
        symbols_offset,
        1, // imports_count
        1, // DYLD_CHAINED_IMPORT
        0,
    ] {
        push_u32(&mut out, value);
    }
    push_u32(&mut out, seg_count);
    push_u32(&mut out, 0);
    push_u32(&mut out, 4 + 4 * seg_count);
    push_u32(&mut out, 0);
    out.extend_from_slice(&blob);
    assert_eq!(out.len() as u32, imports_offset);
    push_u32(&mut out, import);
    out.extend_from_slice(symbol.as_bytes());
    out.push(0);
    out
}

fn arm64e_bind24(ordinal: u32, addend: i64, next: u16) -> u64 {
    (u64::from(ordinal) & 0x00FF_FFFF)
        | (((addend as u64) & 0x7FFFF) << 32)
        | (u64::from(next & 0x7FF) << 51)
        | (1u64 << 62)
}

fn ptr64_bind(ordinal: u32, addend: u8, next: u16) -> u64 {
    u64::from(ordinal & 0x00FF_FFFF)
        | (u64::from(addend) << 24)
        | (u64::from(next & 0xFFF) << 51)
        | (1u64 << 63)
}

/// Minimal streaming SHA-256 for fixture code signatures.
fn fixture_sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1,
        0x923f_82a4, 0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
        0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786,
        0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147,
        0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
        0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
        0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a,
        0x5b9c_ca4f, 0x682e_6ff3, 0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
        0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c,
        0x1f83_d9ab, 0x5be0_cd19,
    ];
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in w[..16].iter_mut().enumerate() {
            *word = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().expect("4 bytes"));
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut out = [0u8; 32];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Builds an ad-hoc SHA-256 CodeDirectory superblob covering
/// `image[..code_limit]` in 4 KiB pages.
fn adhoc_code_signature(
    image_prefix: &[u8],
    code_limit: usize,
    identifier: &str,
) -> Result<Vec<u8>, FixtureError> {
    if identifier.is_empty() || identifier.len() > 255 {
        return Err(FixtureError::IdentifierTooLong(identifier.len()));
    }
    const CD_HEADER: usize = 88;
    let ident_off = CD_HEADER;
    let hash_off = align_up(ident_off + identifier.len() + 1, 4);
    let n_slots = code_limit.div_ceil(0x1000);
    let cd_len = hash_off + n_slots * 32;
    let mut cd = vec![0u8; cd_len];
    cd[0..4].copy_from_slice(&0xfade_0c02u32.to_be_bytes());
    cd[4..8].copy_from_slice(&(cd_len as u32).to_be_bytes());
    cd[8..12].copy_from_slice(&0x0002_0400u32.to_be_bytes());
    cd[12..16].copy_from_slice(&0x2u32.to_be_bytes()); // CS_ADHOC
    cd[16..20].copy_from_slice(&(hash_off as u32).to_be_bytes());
    cd[20..24].copy_from_slice(&(ident_off as u32).to_be_bytes());
    cd[28..32].copy_from_slice(&(n_slots as u32).to_be_bytes());
    cd[32..36].copy_from_slice(&(code_limit as u32).to_be_bytes());
    cd[36] = 32; // SHA-256 hashSize
    cd[37] = 2; // SHA-256 hashType
    cd[39] = 12; // 4 KiB signature pages
    cd[ident_off..ident_off + identifier.len()].copy_from_slice(identifier.as_bytes());
    for slot in 0..n_slots {
        let start = slot * 0x1000;
        let end = ((slot + 1) * 0x1000).min(code_limit).min(image_prefix.len());
        let digest = fixture_sha256(&image_prefix[start..end]);
        cd[hash_off + slot * 32..hash_off + slot * 32 + 32].copy_from_slice(&digest);
    }
    let mut sig = Vec::new();
    sig.extend_from_slice(&0xfade_0cc0u32.to_be_bytes()); // CSMAGIC_EMBEDDED_SIGNATURE
    sig.extend_from_slice(&((20 + cd.len()) as u32).to_be_bytes());
    sig.extend_from_slice(&1u32.to_be_bytes());
    sig.extend_from_slice(&0u32.to_be_bytes());
    sig.extend_from_slice(&20u32.to_be_bytes());
    sig.extend_from_slice(&cd);
    Ok(sig)
}

/// Builds an arm64 or arm64e `MH_BUNDLE` exporting C symbol `symbol` (Mach-O
/// `_<symbol>`, returning 42). The bundle has no imports and no embedded
/// signature.
pub fn plugin_bundle(symbol: &str, arm64e: bool) -> Result<Vec<u8>, FixtureError> {
    if symbol.is_empty() || symbol.len() > 254 {
        return Err(FixtureError::InvalidSymbol(symbol.len()));
    }
    let export = macho_symbol(symbol);
    let code: [u32; 2] = [movz_w(0, 42), 0xD65F_03C0]; // mov w0,#42; ret
    let code_off = 0x600usize;
    let trie = single_export_trie(&export, code_off as u64);
    let fixups = empty_chained_fixups(2);
    let mut strtab = vec![0u8];
    strtab.extend_from_slice(export.as_bytes());
    strtab.push(0);
    let mut symtab = Vec::new();
    push_u32(&mut symtab, 1);
    symtab.push(0x0F);
    symtab.push(1);
    symtab.extend_from_slice(&0u16.to_le_bytes());
    push_u64(&mut symtab, code_off as u64);
    let link_off = PAGE_SIZE as usize;
    let mut payload = Vec::new();
    payload.extend_from_slice(&trie);
    while payload.len() % 8 != 0 {
        payload.push(0);
    }
    let fixups_off = link_off + payload.len();
    payload.extend_from_slice(&fixups);
    let symoff = link_off + payload.len();
    payload.extend_from_slice(&symtab);
    let stroff = link_off + payload.len();
    payload.extend_from_slice(&strtab);
    let payload_len = payload.len();
    let linkedit_vmsize = align_up_u64(payload_len as u64, PAGE_SIZE);
    let cmds = vec![
        segment_command(
            "__TEXT",
            0,
            PAGE_SIZE,
            0,
            PAGE_SIZE,
            7,
            5,
            &[("__text", code_off as u64, (code.len() * 4) as u64, code_off as u32, 0x8000_0400)],
        ),
        segment_command(
            "__LINKEDIT",
            PAGE_SIZE,
            linkedit_vmsize,
            link_off as u64,
            payload_len as u64,
            1,
            1,
            &[],
        ),
        build_version_command(),
        linkedit_data_command(LC_DYLD_EXPORTS_TRIE, link_off as u32, trie.len() as u32),
        linkedit_data_command(LC_DYLD_CHAINED_FIXUPS, fixups_off as u32, fixups.len() as u32),
        symtab_command(symoff as u32, 1, stroff as u32, strtab.len() as u32),
    ];
    let sizeofcmds: usize = cmds.iter().map(Vec::len).sum();
    let mut out = Vec::new();
    push_u32(&mut out, MH_MAGIC_64);
    push_u32(&mut out, CPU_TYPE_ARM64);
    push_u32(&mut out, arm64e_subtype(arm64e));
    push_u32(&mut out, MH_BUNDLE);
    push_u32(&mut out, cmds.len() as u32);
    push_u32(&mut out, sizeofcmds as u32);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    for cmd in &cmds {
        out.extend_from_slice(cmd);
    }
    assert!(out.len() <= code_off);
    out.resize(code_off, 0);
    for word in code {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.resize(link_off, 0);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Builds an ad-hoc signed arm64/arm64e `MH_BUNDLE` exporting C symbol
/// `symbol` (Mach-O `_<symbol>`). The plug-in imports `_getpid` from
/// `/usr/lib/libSystem.B.dylib` through a chained fixup
/// (`DYLD_CHAINED_PTR_ARM64E_USERLAND24` for arm64e), calls it, and returns 42
/// when the syscall succeeds.
pub fn signed_plugin_bundle(
    symbol: &str,
    arm64e: bool,
    identifier: &str,
) -> Result<Vec<u8>, FixtureError> {
    build_signed_plugin(MH_BUNDLE, symbol, arm64e, identifier)
}

/// Same as [`signed_plugin_bundle`] but emits an `MH_DYLIB` with an
/// `LC_ID_DYLIB` install name so `dlopen` can load it directly as a dylib.
pub fn signed_plugin_dylib(
    symbol: &str,
    arm64e: bool,
    identifier: &str,
) -> Result<Vec<u8>, FixtureError> {
    build_signed_plugin(MH_DYLIB, symbol, arm64e, identifier)
}

fn build_signed_plugin(
    filetype: u32,
    symbol: &str,
    arm64e: bool,
    identifier: &str,
) -> Result<Vec<u8>, FixtureError> {
    if symbol.is_empty() || symbol.len() > 254 {
        return Err(FixtureError::InvalidSymbol(symbol.len()));
    }
    if identifier.is_empty() || identifier.len() > 255 {
        return Err(FixtureError::IdentifierTooLong(identifier.len()));
    }
    let export = macho_symbol(symbol);
    let code_off = 0x600usize;
    let data_vm: u64 = PAGE_SIZE;
    let link_vm: u64 = PAGE_SIZE * 2;
    let link_off = PAGE_SIZE as usize * 2;
    let pc = code_off as u64;
    let code: [u32; 11] = [
        adrp_at(9, pc, data_vm),
        ldr_x(9, 9, 0),
        orr_mov(19, 30),
        blr(9),
        orr_mov(30, 19),
        cmp_w_imm(0, 0),
        b_cond(13, 3), // b.le fail
        movz_w(0, 42),
        0xD65F_03C0,
        movz_w(0, 7),
        0xD65F_03C0,
    ];
    let code_len = code.len() * 4;
    let trie = single_export_trie(&export, code_off as u64);
    let pointer_format = if arm64e { 12 } else { 6 };
    let fixups = bind_chained_fixups(pointer_format, 1, "_getpid", data_vm);
    let mut strtab = vec![0u8];
    strtab.extend_from_slice(export.as_bytes());
    strtab.push(0);
    let mut symtab = Vec::new();
    push_u32(&mut symtab, 1);
    symtab.push(0x0F);
    symtab.push(1);
    symtab.extend_from_slice(&0u16.to_le_bytes());
    push_u64(&mut symtab, code_off as u64);
    let mut payload = Vec::new();
    payload.extend_from_slice(&trie);
    while payload.len() % 8 != 0 {
        payload.push(0);
    }
    let fixups_off = link_off + payload.len();
    payload.extend_from_slice(&fixups);
    while payload.len() % 8 != 0 {
        payload.push(0);
    }
    let symoff = link_off + payload.len();
    payload.extend_from_slice(&symtab);
    let stroff = link_off + payload.len();
    payload.extend_from_slice(&strtab);
    let code_sig_off = align_up(link_off + payload.len(), 16);
    let header_len = 88usize;
    let hash_off = align_up(header_len + identifier.len() + 1, 4);
    let n_slots = code_sig_off.div_ceil(0x1000);
    let sig_len = 20 + hash_off + n_slots * 32;
    let linkedit_size = (code_sig_off - link_off) + sig_len;
    let linkedit_vmsize = align_up_u64(linkedit_size as u64, PAGE_SIZE);
    let total = code_sig_off + sig_len;
    let mut cmds = vec![
        segment_command(
            "__TEXT",
            0,
            PAGE_SIZE,
            0,
            PAGE_SIZE,
            7,
            5,
            &[("__text", code_off as u64, code_len as u64, code_off as u32, 0x8000_0400)],
        ),
        segment_command("__DATA", data_vm, PAGE_SIZE, PAGE_SIZE, PAGE_SIZE, 3, 3, &[]),
        segment_command(
            "__LINKEDIT",
            link_vm,
            linkedit_vmsize,
            link_off as u64,
            linkedit_size as u64,
            1,
            1,
            &[],
        ),
        build_version_command(),
    ];
    if filetype == MH_DYLIB {
        cmds.push(dylib_command(0xD, "/usr/local/lib/libmacsandboxplugin.dylib"));
    }
    cmds.extend([
        dylib_command(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib"),
        linkedit_data_command(LC_DYLD_EXPORTS_TRIE, link_off as u32, trie.len() as u32),
        linkedit_data_command(LC_DYLD_CHAINED_FIXUPS, fixups_off as u32, fixups.len() as u32),
        symtab_command(symoff as u32, 1, stroff as u32, strtab.len() as u32),
        linkedit_data_command(LC_CODE_SIGNATURE, code_sig_off as u32, sig_len as u32),
    ]);
    let sizeofcmds: usize = cmds.iter().map(Vec::len).sum();
    let mut out = Vec::new();
    push_u32(&mut out, MH_MAGIC_64);
    push_u32(&mut out, CPU_TYPE_ARM64);
    push_u32(&mut out, arm64e_subtype(arm64e));
    push_u32(&mut out, filetype);
    push_u32(&mut out, cmds.len() as u32);
    push_u32(&mut out, sizeofcmds as u32);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    for cmd in &cmds {
        out.extend_from_slice(cmd);
    }
    assert!(out.len() <= code_off);
    out.resize(code_off, 0);
    for word in code {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.resize(PAGE_SIZE as usize, 0);
    let mut data = vec![0u8; PAGE_SIZE as usize];
    let slot = if arm64e {
        arm64e_bind24(0, 0, 0)
    } else {
        ptr64_bind(0, 0, 0)
    };
    data[0..8].copy_from_slice(&slot.to_le_bytes());
    out.extend_from_slice(&data);
    assert_eq!(out.len(), link_off);
    out.extend_from_slice(&payload);
    out.resize(code_sig_off, 0);
    let sig = adhoc_code_signature(&out[..code_sig_off], code_sig_off, identifier)?;
    assert_eq!(sig.len(), sig_len);
    out.extend_from_slice(&sig);
    assert_eq!(out.len(), total);
    Ok(out)
}

/// Data-root-relative files for a minimal clean-room plug-in bundle.
///
/// The layout contains a signed arm64/arm64e `MH_BUNDLE` under
/// `Contents/MacOS/<bundle_name>` and a neutral XML `Contents/Info.plist`.
/// It exercises bundle layout, Data-root path resolution and the runtime's
/// plugin trust scan; it is not an Objective-C Metal driver plug-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginBundleLayout {
    /// Bundle directory relative to a Data root
    /// (`Library/GPUBundles/<bundle_name>.bundle`).
    pub bundle_rel_dir: String,
    /// Mach-O executable path relative to a Data root.
    pub executable_rel: String,
    /// Property-list path relative to a Data root.
    pub info_plist_rel: String,
    /// Ad-hoc signed arm64/arm64e `MH_BUNDLE` bytes.
    pub executable: Vec<u8>,
    /// Minimal clean-room XML `Info.plist`.
    pub info_plist: String,
}

impl PluginBundleLayout {
    /// Writes the executable and `Info.plist` below `data_root`, creating
    /// parent directories as needed.
    pub fn write_to_data_root(&self, data_root: &Path) -> std::io::Result<()> {
        for (rel, bytes) in [
            (&self.executable_rel, self.executable.as_slice()),
            (&self.info_plist_rel, self.info_plist.as_bytes()),
        ] {
            let path = data_root.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&path, bytes)?;
        }
        Ok(())
    }

    /// Guest path of the executable (`/Library/GPUBundles/...`).
    pub fn guest_executable_path(&self) -> String {
        format!("/{}", self.executable_rel)
    }

    /// Guest path of `Info.plist` (`/Library/GPUBundles/...`).
    pub fn guest_info_plist_path(&self) -> String {
        format!("/{}", self.info_plist_rel)
    }
}

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Builds a minimal XML `Info.plist` with neutral bundle keys for a clean-room
/// plug-in fixture. `principal_class` is written as `NSPrincipalClass` when
/// present; the fixture does not implement an Objective-C class by that name.
pub fn plugin_info_plist(
    bundle_identifier: &str,
    executable: &str,
    principal_class: Option<&str>,
) -> String {
    let mut xml = String::from(concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" ",
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
        "<plist version=\"1.0\">\n",
        "<dict>\n",
    ));
    let entries = [
        ("CFBundleExecutable", Some(executable)),
        ("CFBundleIdentifier", Some(bundle_identifier)),
        ("CFBundlePackageType", Some("BNDL")),
        ("NSPrincipalClass", principal_class),
    ];
    for (key, value) in entries {
        let Some(value) = value else {
            continue;
        };
        xml.push_str(&format!(
            "\t<key>{key}</key>\n\t<string>{}</string>\n",
            xml_escape(value)
        ));
    }
    xml.push_str("</dict>\n</plist>\n");
    xml
}

/// Builds the Data-root layout for a minimal arm64/arm64e plug-in bundle.
///
/// The bundle lives at `Library/GPUBundles/<bundle_name>.bundle`, with the
/// Mach-O at `Contents/MacOS/<bundle_name>` and `Contents/Info.plist`. The
/// executable is a signed C-symbol `MH_BUNDLE` fixture (see
/// [`signed_plugin_bundle`]), not an Objective-C/Metal implementation.
pub fn plugin_bundle_layout(
    bundle_name: &str,
    symbol: &str,
    arm64e: bool,
    identifier: &str,
    principal_class: Option<&str>,
) -> Result<PluginBundleLayout, FixtureError> {
    if bundle_name.is_empty()
        || bundle_name.len() > 255
        || bundle_name == "."
        || bundle_name == ".."
        || bundle_name.contains(['/', '\\', '\0'])
    {
        return Err(FixtureError::InvalidBundleName);
    }
    let executable = signed_plugin_bundle(symbol, arm64e, identifier)?;
    let bundle_rel_dir = format!("Library/GPUBundles/{bundle_name}.bundle");
    let executable_rel = format!("{bundle_rel_dir}/Contents/MacOS/{bundle_name}");
    let info_plist_rel = format!("{bundle_rel_dir}/Contents/Info.plist");
    let info_plist = plugin_info_plist(identifier, bundle_name, principal_class);
    Ok(PluginBundleLayout {
        bundle_rel_dir,
        executable_rel,
        info_plist_rel,
        executable,
        info_plist,
    })
}

/// Minimal clean-room Metal plugin bundle fixture.
///
/// Builds an ad-hoc signed arm64e `MH_BUNDLE` whose initializer creates an
/// Objective-C class `MacSandboxMTLDevice` at runtime as a subclass of
/// `IOGPUMetalDevice` (from IOGPU.framework), with `-featureProfile` returning
/// the same profile value as a real GPU family (10) and `-conformsToProtocol:`
/// returning true. The class is created via the Objective-C runtime's public
/// API in a `__mod_init_func` initializer; no Apple binary content is used.
pub fn metal_plugin_bundle() -> Result<Vec<u8>, FixtureError> {
    const IDENTIFIER: &str = "org.macsandbox.plugin.MacSandboxMetal";
    let text_off = 0x800usize;
    let feature_off = text_off + 0x100;
    let conforms_off = text_off + 0x110;
    let class_name_off = 0xa00usize;
    let feature_sel_off = 0xa40usize;
    let conforms_sel_off = 0xa60usize;
    let types_q_off = 0xaa0usize;
    let types_c_off = 0xac0usize;
    let data_vm = PAGE_SIZE;
    let link_vm = PAGE_SIZE * 2;
    let link_off = PAGE_SIZE as usize * 2;
    let pc = |idx: usize| text_off as i64 + (idx as i64) * 4;

    enum Fix {
        Adrp { idx: usize, rd: u32, target: u64 },
        Adr { idx: usize, rd: u32, target: u64 },
        Cbz { idx: usize, rt: u32, label: &'static str },
    }
    let mut code: Vec<u32> = Vec::new();
    let mut fixes: Vec<Fix> = Vec::new();
    let mut labels: std::collections::HashMap<&'static str, usize> =
        std::collections::HashMap::new();
    let push = |word: u32, code: &mut Vec<u32>| {
        code.push(word);
        code.len() - 1
    };
    let push_fix = |fix: Fix, code: &mut Vec<u32>, fixes: &mut Vec<Fix>| {
        code.push(0);
        fixes.push(fix);
    };
    let load_slot = |slot: u32, code: &mut Vec<u32>, fixes: &mut Vec<Fix>| {
        let idx = code.len();
        push_fix(
            Fix::Adrp {
                idx,
                rd: 9,
                target: data_vm,
            },
            code,
            fixes,
        );
        push(ldr_x(9, 9, slot * 8), code);
    };
    let push_adr = |rd: u32, target: u64, code: &mut Vec<u32>, fixes: &mut Vec<Fix>| {
        let idx = code.len();
        push_fix(Fix::Adr { idx, rd, target }, code, fixes);
    };

    // Preserve callee-saved x19 and the link register over runtime calls.
    push(0xD100_03FF | (0x20 << 10), &mut code); // sub sp, sp, #0x20
    push(0xF900_03FE, &mut code); // str x30, [sp]
    push(0xF900_07F3, &mut code); // str x19, [sp, #8]
    // x0 = _OBJC_CLASS_$_IOGPUMetalDevice (data slot 0)
    load_slot(0, &mut code, &mut fixes);
    push(orr_mov(0, 9), &mut code);
    push_adr(1, class_name_off as u64, &mut code, &mut fixes);
    push(movz_w(2, 0), &mut code);
    load_slot(1, &mut code, &mut fixes);
    push(blr(9), &mut code);
    let idx = code.len();
    push_fix(
        Fix::Cbz {
            idx,
            rt: 0,
            label: "done",
        },
        &mut code,
        &mut fixes,
    );
    push(orr_mov(19, 0), &mut code); // x19 = new class
    // SEL featureProfile; class_addMethod(cls, sel, imp_feature, "Q16@0:8")
    push_adr(0, feature_sel_off as u64, &mut code, &mut fixes);
    load_slot(2, &mut code, &mut fixes);
    push(blr(9), &mut code);
    push(orr_mov(1, 0), &mut code);
    push(orr_mov(0, 19), &mut code);
    push_adr(2, feature_off as u64, &mut code, &mut fixes);
    push_adr(3, types_q_off as u64, &mut code, &mut fixes);
    load_slot(3, &mut code, &mut fixes);
    push(blr(9), &mut code);
    // SEL conformsToProtocol:; class_addMethod(cls, sel, imp_conforms, "c@:@")
    push_adr(0, conforms_sel_off as u64, &mut code, &mut fixes);
    load_slot(2, &mut code, &mut fixes);
    push(blr(9), &mut code);
    push(orr_mov(1, 0), &mut code);
    push(orr_mov(0, 19), &mut code);
    push_adr(2, conforms_off as u64, &mut code, &mut fixes);
    push_adr(3, types_c_off as u64, &mut code, &mut fixes);
    load_slot(3, &mut code, &mut fixes);
    push(blr(9), &mut code);
    // objc_registerClassPair(cls)
    push(orr_mov(0, 19), &mut code);
    load_slot(4, &mut code, &mut fixes);
    push(blr(9), &mut code);
    labels.insert("done", code.len());
    push(ldr_x(19, 31, 8), &mut code);
    push(ldr_x(30, 31, 0), &mut code);
    push(0x9100_03FF | (0x20 << 10), &mut code); // add sp, sp, #0x20
    push(0xD65F_03C0, &mut code); // ret
    let init_code_len = code.len() * 4;
    assert!(text_off + init_code_len <= feature_off);
    for fix in &fixes {
        match *fix {
            Fix::Adrp { idx, rd, target } => code[idx] = adrp_at(rd, pc(idx) as u64, target),
            Fix::Adr { idx, rd, target } => {
                let rel = (target as i64 - pc(idx)) as i32;
                code[idx] = adr(rd, rel);
            }
            Fix::Cbz { idx, rt, label } => {
                let target = labels[label] as i32;
                code[idx] = cbz_x(rt, target - idx as i32);
            }
        }
    }

    // Fixed-symbol chained imports: IOGPU class pointer plus libobjc APIs.
    let imports: [(&str, u8); 5] = [
        ("_OBJC_CLASS_$_IOGPUMetalDevice", 2),
        ("_objc_allocateClassPair", 1),
        ("_sel_registerName", 1),
        ("_class_addMethod", 1),
        ("_objc_registerClassPair", 1),
    ];
    let mut symbols = Vec::new();
    let mut name_offsets = Vec::new();
    for (name, _) in &imports {
        name_offsets.push(symbols.len() as u32);
        symbols.extend_from_slice(name.as_bytes());
        symbols.push(0);
    }
    let pointer_format = 12u16;
    let seg_count = 3u32;
    let starts_offset = 28u32;
    let blob = chained_starts_one_page(pointer_format, PAGE_SIZE);
    let starts_len = 4 + 4 * seg_count + blob.len() as u32;
    let imports_offset = starts_offset + starts_len;
    let symbols_offset = imports_offset + imports.len() as u32 * 4;
    let mut fixups = Vec::new();
    for value in [
        0u32,
        starts_offset,
        imports_offset,
        symbols_offset,
        imports.len() as u32,
        1, // DYLD_CHAINED_IMPORT
        0,
    ] {
        push_u32(&mut fixups, value);
    }
    push_u32(&mut fixups, seg_count);
    push_u32(&mut fixups, 0);
    push_u32(&mut fixups, 4 + 4 * seg_count);
    push_u32(&mut fixups, 0);
    fixups.extend_from_slice(&blob);
    for (i, (_, lib_ordinal)) in imports.iter().enumerate() {
        push_u32(
            &mut fixups,
            encode_chained_import(u32::from(*lib_ordinal), name_offsets[i]),
        );
    }
    fixups.extend_from_slice(&symbols);

    let mut text = vec![0u8; PAGE_SIZE as usize];
    let mut code_bytes = Vec::new();
    for word in &code {
        code_bytes.extend_from_slice(&word.to_le_bytes());
    }
    text[text_off..text_off + code_bytes.len()].copy_from_slice(&code_bytes);
    let feature_words = [movz_w(0, 10), 0xD65F_03C0];
    let conforms_words = [movz_w(0, 1), 0xD65F_03C0];
    for (off, words) in [
        (feature_off, &feature_words),
        (conforms_off, &conforms_words),
    ] {
        let mut bytes = Vec::new();
        for word in words {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        text[off..off + bytes.len()].copy_from_slice(&bytes);
    }
    for (off, bytes) in [
        (class_name_off, b"MacSandboxMTLDevice\0".as_slice()),
        (feature_sel_off, b"featureProfile\0".as_slice()),
        (conforms_sel_off, b"conformsToProtocol:\0".as_slice()),
        (types_q_off, b"Q16@0:8\0".as_slice()),
        (types_c_off, b"c24@0:8@16\0".as_slice()),
    ] {
        assert!(off + bytes.len() <= PAGE_SIZE as usize);
        text[off..off + bytes.len()].copy_from_slice(bytes);
    }

    let mut data = vec![0u8; PAGE_SIZE as usize];
    for i in 0..5usize {
        let slot = arm64e_bind24(i as u32, 0, 1);
        data[i * 8..i * 8 + 8].copy_from_slice(&slot.to_le_bytes());
    }
    // Slot 5 (data offset 0x28) is the __mod_init_func pointer, a rebase to
    // the initializer in __TEXT (format 12 stores image-relative targets).
    let init_slot = text_off as u64;
    data[5 * 8..5 * 8 + 8].copy_from_slice(&init_slot.to_le_bytes());

    let payload = fixups;
    let fixups_off = link_off;
    let code_sig_off = align_up(link_off + payload.len(), 16);
    let header_len = 88usize;
    let hash_off = align_up(header_len + IDENTIFIER.len() + 1, 4);
    let n_slots = code_sig_off.div_ceil(0x1000);
    let sig_len = 20 + hash_off + n_slots * 32;
    let linkedit_size = (code_sig_off - link_off) + sig_len;
    let linkedit_vmsize = align_up_u64(linkedit_size as u64, PAGE_SIZE);
    let total = code_sig_off + sig_len;
    let code_text_size = (conforms_off + 8 - text_off) as u64;
    let cmds = vec![
        segment_command(
            "__TEXT",
            0,
            PAGE_SIZE,
            0,
            PAGE_SIZE,
            7,
            5,
            &[
                (
                    "__text",
                    text_off as u64,
                    code_text_size,
                    text_off as u32,
                    0x8000_0400,
                ),
                (
                    "__cstring",
                    class_name_off as u64,
                    (types_c_off + 0x20 - class_name_off) as u64,
                    class_name_off as u32,
                    0x2,
                ),
            ],
        ),
        segment_command(
            "__DATA",
            data_vm,
            PAGE_SIZE,
            PAGE_SIZE,
            PAGE_SIZE,
            3,
            3,
            &[(
                "__mod_init_func",
                data_vm + 5 * 8,
                8,
                (PAGE_SIZE + 5 * 8) as u32,
                0x9,
            )],
        ),
        segment_command(
            "__LINKEDIT",
            link_vm,
            linkedit_vmsize,
            link_off as u64,
            linkedit_size as u64,
            1,
            1,
            &[],
        ),
        build_version_command(),
        dylib_command(LC_LOAD_DYLIB, "/usr/lib/libobjc.A.dylib"),
        dylib_command(
            LC_LOAD_DYLIB,
            "/System/Library/PrivateFrameworks/IOGPU.framework/Versions/A/IOGPU",
        ),
        linkedit_data_command(
            LC_DYLD_CHAINED_FIXUPS,
            fixups_off as u32,
            payload.len() as u32,
        ),
        linkedit_data_command(LC_CODE_SIGNATURE, code_sig_off as u32, sig_len as u32),
    ];
    let sizeofcmds: usize = cmds.iter().map(Vec::len).sum();
    let mut out = Vec::new();
    push_u32(&mut out, MH_MAGIC_64);
    push_u32(&mut out, CPU_TYPE_ARM64);
    push_u32(&mut out, CPU_SUBTYPE_ARM64E_PTRAUTH);
    push_u32(&mut out, MH_BUNDLE);
    push_u32(&mut out, cmds.len() as u32);
    push_u32(&mut out, sizeofcmds as u32);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    for cmd in &cmds {
        out.extend_from_slice(cmd);
    }
    assert!(out.len() <= text_off);
    out.resize(PAGE_SIZE as usize, 0);
    out[text_off..].copy_from_slice(&text[text_off..]);
    assert_eq!(out.len(), PAGE_SIZE as usize);
    out.extend_from_slice(&data);
    assert_eq!(out.len(), link_off);
    out.extend_from_slice(&payload);
    out.resize(code_sig_off, 0);
    let sig = adhoc_code_signature(&out[..code_sig_off], code_sig_off, IDENTIFIER)?;
    assert_eq!(sig.len(), sig_len);
    out.extend_from_slice(&sig);
    assert_eq!(out.len(), total);
    Ok(out)
}

/// Builds the clean-room arm64e `MacSandboxMetal.bundle` fixture layout
/// matching the synthetic accelerator's `MetalPluginName`/`MetalPluginClassName`
/// contract (`MacSandboxMetal` / `MacSandboxMTLDevice`).
///
/// The bundle contains an arm64e `MH_BUNDLE` whose initializer registers a
/// minimal Objective-C `MacSandboxMTLDevice` subclass of `IOGPUMetalDevice`.
pub fn metal_plugin_bundle_layout() -> Result<PluginBundleLayout, FixtureError> {
    let bundle_name = "MacSandboxMetal";
    let executable = metal_plugin_bundle()?;
    let bundle_rel_dir = format!("Library/GPUBundles/{bundle_name}.bundle");
    let executable_rel = format!("{bundle_rel_dir}/Contents/MacOS/{bundle_name}");
    let info_plist_rel = format!("{bundle_rel_dir}/Contents/Info.plist");
    let info_plist = plugin_info_plist(
        "org.macsandbox.plugin.MacSandboxMetal",
        bundle_name,
        Some("MacSandboxMTLDevice"),
    );
    Ok(PluginBundleLayout {
        bundle_rel_dir,
        executable_rel,
        info_plist_rel,
        executable,
        info_plist,
    })
}

/// Builds an arm64e executable that `dlopen`s `argv[1]`, looks up
/// `MacSandboxMTLDevice` and `IOGPUMetalDevice` through the Objective-C
/// runtime, verifies the superclass link and the two selector responses, and
/// exits 0 on success. Exit codes: 2 dlopen failed, 3 class missing,
/// 4 superclass mismatch, 5 selector missing, 6 bad arguments.
pub fn metal_plugin_loader() -> Result<Vec<u8>, FixtureError> {
    let base = GUEST_BASE;
    let text_off = 0x800usize;
    let data_vm = base + PAGE_SIZE;
    let link_vm = base + PAGE_SIZE * 2;
    let link_off = PAGE_SIZE as usize * 2;
    let class_off = 0xa00usize;
    let super_off = 0xa40usize;
    let feature_off = 0xa80usize;
    let conforms_off = 0xac0usize;
    let pc = |idx: usize| base + text_off as u64 + idx as u64 * 4;
    enum Fix {
        Adrp { idx: usize, rd: u32, target: u64 },
        Adr { idx: usize, rd: u32, target: u64 },
        Cbz { idx: usize, rt: u32, label: &'static str },
        Cond(usize),
        B { idx: usize, label: &'static str },
    }
    let mut code: Vec<u32> = Vec::new();
    let mut fixes: Vec<Fix> = Vec::new();
    let mut labels: std::collections::HashMap<&'static str, usize> =
        std::collections::HashMap::new();
    let push = |word: u32, code: &mut Vec<u32>| {
        code.push(word);
        code.len() - 1
    };
    let push_fix = |fix: Fix, code: &mut Vec<u32>, fixes: &mut Vec<Fix>| {
        code.push(0);
        fixes.push(fix);
    };
    let load_slot = |slot: u32, code: &mut Vec<u32>, fixes: &mut Vec<Fix>| {
        let idx = code.len();
        push_fix(
            Fix::Adrp {
                idx,
                rd: 9,
                target: data_vm,
            },
            code,
            fixes,
        );
        push(ldr_x(9, 9, slot * 8), code);
    };
    let push_adr = |rd: u32, target: u64, code: &mut Vec<u32>, fixes: &mut Vec<Fix>| {
        let idx = code.len();
        push_fix(Fix::Adr { idx, rd, target }, code, fixes);
    };
    push(cmp_w_imm(0, 2), &mut code);
    let idx = code.len();
    push_fix(
        Fix::Cbz { idx, rt: 0, label: "usage" },
        &mut code,
        &mut fixes,
    );
    push(ldr_x(19, 1, 8), &mut code); // x19 = argv[1]
    push(0xD100_03FF | (0x30 << 10), &mut code); // sub sp, sp, #0x30
    push(0xF900_03FE, &mut code); // str x30, [sp]
    push(0xF900_07F3, &mut code); // str x19, [sp, #8]
    push(0xF900_0BF4, &mut code); // str x20, [sp, #16]
    push(0xF900_0FF5, &mut code); // str x21, [sp, #24]
    // dlopen(argv[1], RTLD_NOW)
    push(orr_mov(0, 19), &mut code);
    push(movz_w(1, 2), &mut code);
    load_slot(0, &mut code, &mut fixes);
    push(blr(9), &mut code);
    let idx = code.len();
    push_fix(
        Fix::Cbz { idx, rt: 0, label: "dlopen_failed" },
        &mut code,
        &mut fixes,
    );
    // objc_getClass("MacSandboxMTLDevice")
    push_adr(0, base + class_off as u64, &mut code, &mut fixes);
    load_slot(1, &mut code, &mut fixes);
    push(blr(9), &mut code);
    let idx = code.len();
    push_fix(
        Fix::Cbz { idx, rt: 0, label: "class_missing" },
        &mut code,
        &mut fixes,
    );
    push(orr_mov(20, 0), &mut code);
    // objc_getClass("IOGPUMetalDevice")
    push_adr(0, base + super_off as u64, &mut code, &mut fixes);
    load_slot(1, &mut code, &mut fixes);
    push(blr(9), &mut code);
    let idx = code.len();
    push_fix(
        Fix::Cbz { idx, rt: 0, label: "class_missing" },
        &mut code,
        &mut fixes,
    );
    push(orr_mov(21, 0), &mut code);
    // [class_getSuperclass(cls) isEqual: super]
    push(orr_mov(0, 20), &mut code);
    load_slot(2, &mut code, &mut fixes);
    push(blr(9), &mut code);
    push(0xEB15_001F, &mut code); // cmp x0, x21
    let idx = code.len();
    push_fix(Fix::Cond(idx), &mut code, &mut fixes);
    // featureProfile
    push_adr(0, base + feature_off as u64, &mut code, &mut fixes);
    load_slot(3, &mut code, &mut fixes);
    push(blr(9), &mut code);
    push(orr_mov(1, 0), &mut code);
    push(orr_mov(0, 20), &mut code);
    load_slot(4, &mut code, &mut fixes);
    push(blr(9), &mut code);
    let idx = code.len();
    push_fix(
        Fix::Cbz { idx, rt: 0, label: "selector_missing" },
        &mut code,
        &mut fixes,
    );
    // conformsToProtocol:
    push_adr(0, base + conforms_off as u64, &mut code, &mut fixes);
    load_slot(3, &mut code, &mut fixes);
    push(blr(9), &mut code);
    push(orr_mov(1, 0), &mut code);
    push(orr_mov(0, 20), &mut code);
    load_slot(4, &mut code, &mut fixes);
    push(blr(9), &mut code);
    let idx = code.len();
    push_fix(
        Fix::Cbz { idx, rt: 0, label: "selector_missing" },
        &mut code,
        &mut fixes,
    );
    push(movz_w(0, 0), &mut code);
    let idx = code.len();
    push_fix(Fix::B { idx, label: "exit" }, &mut code, &mut fixes);
    let mut add_exit = |label: &'static str, value: u16, code: &mut Vec<u32>, fixes: &mut Vec<Fix>| {
        labels.insert(label, code.len());
        code.push(movz_w(0, value));
        let idx = code.len();
        code.push(0);
        fixes.push(Fix::B { idx, label: "exit" });
    };
    add_exit("usage", 6, &mut code, &mut fixes);
    add_exit("dlopen_failed", 2, &mut code, &mut fixes);
    add_exit("class_missing", 3, &mut code, &mut fixes);
    add_exit("selector_missing", 5, &mut code, &mut fixes);
    labels.insert("superclass_mismatch", code.len());
    code.push(movz_w(0, 4));
    let idx = code.len();
    code.push(0);
    fixes.push(Fix::B { idx, label: "exit" });
    labels.insert("exit", code.len());
    code.push(movz(16, 1, 0));
    code.push(svc(0x80));
    // Fix the superclass compare branch placeholder: replace with explicit
    // b.ne superclass_mismatch (condition 1) retroactively.
    for fix in &mut fixes {
        if let Fix::Cond(idx) = *fix {
            let target = labels["superclass_mismatch"] as i32;
            code[idx] = b_cond(1, target - idx as i32);
        }
    }
    for fix in &fixes {
        match *fix {
            Fix::Adrp { idx, rd, target } => code[idx] = adrp_at(rd, pc(idx), target),
            Fix::Adr { idx, rd, target } => {
                let rel = (target as i64 - pc(idx) as i64) as i32;
                code[idx] = adr(rd, rel);
            }
            Fix::Cbz { idx, rt, label } => {
                let target = labels[label] as i32;
                code[idx] = cbz_x(rt, target - idx as i32);
            }
            Fix::Cond(_) => {}
            Fix::B { idx, label } => {
                let target = labels[label] as i32;
                code[idx] = b_uncond(target - idx as i32);
            }
        }
    }
    let code_len = code.len() * 4;
    assert!(text_off + code_len <= class_off);
    let imports = [
        ("_dlopen", 1u8),
        ("_objc_getClass", 2),
        ("_class_getSuperclass", 2),
        ("_sel_registerName", 2),
        ("_class_respondsToSelector", 2),
    ];
    let mut symbols = Vec::new();
    let mut name_offsets = Vec::new();
    for (name, _) in &imports {
        name_offsets.push(symbols.len() as u32);
        symbols.extend_from_slice(name.as_bytes());
        symbols.push(0);
    }
    let seg_count = 3u32;
    let starts_offset = 28u32;
    let blob = chained_starts_one_page(12, PAGE_SIZE);
    let starts_len = 4 + 4 * seg_count + blob.len() as u32;
    let imports_offset = starts_offset + starts_len;
    let symbols_offset = imports_offset + imports.len() as u32 * 4;
    let mut fixups = Vec::new();
    for value in [
        0u32,
        starts_offset,
        imports_offset,
        symbols_offset,
        imports.len() as u32,
        1,
        0,
    ] {
        push_u32(&mut fixups, value);
    }
    push_u32(&mut fixups, seg_count);
    push_u32(&mut fixups, 0);
    push_u32(&mut fixups, 4 + 4 * seg_count);
    push_u32(&mut fixups, 0);
    fixups.extend_from_slice(&blob);
    for (i, (_, lib_ordinal)) in imports.iter().enumerate() {
        push_u32(
            &mut fixups,
            encode_chained_import(u32::from(*lib_ordinal), name_offsets[i]),
        );
    }
    fixups.extend_from_slice(&symbols);
    let mut strtab = vec![0u8];
    strtab.extend_from_slice(b"_main\0");
    let mut symtab = Vec::new();
    push_u32(&mut symtab, 1);
    symtab.push(0x0F);
    symtab.push(1);
    symtab.extend_from_slice(&0u16.to_le_bytes());
    push_u64(&mut symtab, base + text_off as u64);
    let trie = single_export_trie("_main", text_off as u64);
    let mut payload = Vec::new();
    payload.extend_from_slice(&trie);
    while payload.len() % 8 != 0 {
        payload.push(0);
    }
    let fixups_off = link_off + payload.len();
    payload.extend_from_slice(&fixups);
    while payload.len() % 8 != 0 {
        payload.push(0);
    }
    let symoff = link_off + payload.len();
    payload.extend_from_slice(&symtab);
    let stroff = link_off + payload.len();
    payload.extend_from_slice(&strtab);
    let payload_len = payload.len();
    let linkedit_vmsize = align_up_u64(payload_len as u64, PAGE_SIZE);
    let total = link_off + payload_len;
    let cmds = vec![
        segment_command(
            "__TEXT",
            base,
            PAGE_SIZE,
            0,
            PAGE_SIZE,
            7,
            5,
            &[
                (
                    "__text",
                    base + text_off as u64,
                    code_len as u64,
                    text_off as u32,
                    0x8000_0400,
                ),
                (
                    "__cstring",
                    base + class_off as u64,
                    0x100,
                    class_off as u32,
                    0x2,
                ),
            ],
        ),
        segment_command(
            "__DATA",
            data_vm,
            PAGE_SIZE,
            PAGE_SIZE,
            PAGE_SIZE,
            3,
            3,
            &[],
        ),
        segment_command(
            "__LINKEDIT",
            link_vm,
            linkedit_vmsize,
            link_off as u64,
            payload_len as u64,
            1,
            1,
            &[],
        ),
        main_command(text_off as u64),
        build_version_command(),
        dylib_command(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib"),
        dylib_command(LC_LOAD_DYLIB, "/usr/lib/libobjc.A.dylib"),
        linkedit_data_command(LC_DYLD_EXPORTS_TRIE, link_off as u32, trie.len() as u32),
        linkedit_data_command(LC_DYLD_CHAINED_FIXUPS, fixups_off as u32, fixups.len() as u32),
        symtab_command(symoff as u32, 1, stroff as u32, strtab.len() as u32),
    ];
    let sizeofcmds: usize = cmds.iter().map(Vec::len).sum();
    let mut out = Vec::new();
    push_u32(&mut out, MH_MAGIC_64);
    push_u32(&mut out, CPU_TYPE_ARM64);
    push_u32(&mut out, arm64e_subtype(true));
    push_u32(&mut out, MH_EXECUTE);
    push_u32(&mut out, cmds.len() as u32);
    push_u32(&mut out, sizeofcmds as u32);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    for cmd in &cmds {
        out.extend_from_slice(cmd);
    }
    assert!(out.len() <= text_off);
    out.resize(text_off, 0);
    for word in &code {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.resize(PAGE_SIZE as usize, 0);
    out[class_off..class_off + b"MacSandboxMTLDevice\0".len()]
        .copy_from_slice(b"MacSandboxMTLDevice\0");
    out[super_off..super_off + b"IOGPUMetalDevice\0".len()]
        .copy_from_slice(b"IOGPUMetalDevice\0");
    out[feature_off..feature_off + b"featureProfile\0".len()]
        .copy_from_slice(b"featureProfile\0");
    out[conforms_off..conforms_off + b"conformsToProtocol:\0".len()]
        .copy_from_slice(b"conformsToProtocol:\0");
    let mut data = vec![0u8; PAGE_SIZE as usize];
    for i in 0..imports.len() {
        let next = if i + 1 < imports.len() { 1 } else { 0 };
        let slot = arm64e_bind24(i as u32, 0, next);
        data[i * 8..i * 8 + 8].copy_from_slice(&slot.to_le_bytes());
    }
    out.extend_from_slice(&data);
    assert_eq!(out.len(), link_off);
    out.extend_from_slice(&payload);
    assert_eq!(out.len(), total);
    Ok(out)
}

/// Builds an arm64/arm64e dynamic executable that calls
/// `dlopen(argv[1], RTLD_NOW)`, resolves `plugin_answer` with `dlsym`, calls
/// it, and exits 0 only when the plug-in returns 42. Exit codes: 2 dlopen
/// failed, 3 dlsym failed, 4 wrong value, 6 bad arguments.
pub fn dlopen_loader(arm64e: bool) -> Result<Vec<u8>, FixtureError> {
    let base: u64 = GUEST_BASE;
    let text_off = 0x800usize;
    let data_vm = base + PAGE_SIZE;
    let link_vm = base + PAGE_SIZE * 2;
    let link_off = PAGE_SIZE as usize * 2;
    let sym_off = text_off + 0x200;
    let sym_vm = base + sym_off as u64;
    let pc = |idx: usize| base + text_off as u64 + idx as u64 * 4;
    enum Fix {
        Adrp { idx: usize, rd: u32, target: u64 },
        Adr { idx: usize, rd: u32, target: u64 },
        Cbz { idx: usize, rt: u32, label: &'static str },
        Bc { idx: usize, cond: u32, label: &'static str },
        B { idx: usize, label: &'static str },
    }
    let mut code: Vec<u32> = Vec::new();
    let mut fixes: Vec<Fix> = Vec::new();
    let mut labels: std::collections::HashMap<&'static str, usize> =
        std::collections::HashMap::new();
    let push = |word: u32, code: &mut Vec<u32>| {
        code.push(word);
        code.len() - 1
    };
    let push_fix = |fix: Fix, code: &mut Vec<u32>, fixes: &mut Vec<Fix>| {
        code.push(0);
        fixes.push(fix);
    };

    // argc >= 2?
    push(cmp_w_imm(0, 2), &mut code);
    let idx = code.len();
    push_fix(
        Fix::Bc {
            idx,
            cond: 11, // lt
            label: "usage",
        },
        &mut code,
        &mut fixes,
    );
    // x2 = argv[1]; x19 = x2
    push(ldr_x(2, 1, 8), &mut code);
    push(orr_mov(19, 2), &mut code);
    let idx = code.len();
    push_fix(
        Fix::Adrp {
            idx,
            rd: 9,
            target: data_vm,
        },
        &mut code,
        &mut fixes,
    );
    push(ldr_x(9, 9, 0), &mut code);
    push(orr_mov(0, 19), &mut code);
    push(movz_w(1, 2), &mut code);
    push(blr(9), &mut code);
    let idx = code.len();
    push_fix(
        Fix::Cbz {
            idx,
            rt: 0,
            label: "dlopen_failed",
        },
        &mut code,
        &mut fixes,
    );
    push(orr_mov(19, 0), &mut code);
    let idx = code.len();
    push_fix(
        Fix::Adrp {
            idx,
            rd: 9,
            target: data_vm + 8,
        },
        &mut code,
        &mut fixes,
    );
    push(ldr_x(9, 9, 8), &mut code);
    push(orr_mov(0, 19), &mut code);
    let idx = code.len();
    push_fix(
        Fix::Adr {
            idx,
            rd: 1,
            target: sym_vm,
        },
        &mut code,
        &mut fixes,
    );
    push(blr(9), &mut code);
    let idx = code.len();
    push_fix(
        Fix::Cbz {
            idx,
            rt: 0,
            label: "dlsym_failed",
        },
        &mut code,
        &mut fixes,
    );
    push(blr(0), &mut code);
    push(cmp_w_imm(0, 42), &mut code);
    let idx = code.len();
    push_fix(
        Fix::Bc {
            idx,
            cond: 1, // ne
            label: "wrong_value",
        },
        &mut code,
        &mut fixes,
    );
    push(movz_w(0, 0), &mut code);
    let idx = code.len();
    push_fix(
        Fix::B {
            idx,
            label: "exit",
        },
        &mut code,
        &mut fixes,
    );
    let mut add_exit = |label: &'static str,
                        value: u16,
                        code: &mut Vec<u32>,
                        fixes: &mut Vec<Fix>| {
        labels.insert(label, code.len());
        code.push(movz_w(0, value));
        let idx = code.len();
        code.push(0);
        fixes.push(Fix::B {
            idx,
            label: "exit",
        });
    };
    add_exit("usage", 6, &mut code, &mut fixes);
    add_exit("dlopen_failed", 2, &mut code, &mut fixes);
    add_exit("dlsym_failed", 3, &mut code, &mut fixes);
    add_exit("wrong_value", 4, &mut code, &mut fixes);
    labels.insert("exit", code.len());
    code.push(movz(16, 1, 0)); // SYS_exit
    code.push(svc(0x80));
    let code_len = code.len() * 4;
    for fix in &fixes {
        match *fix {
            Fix::Adrp { idx, rd, target } => code[idx] = adrp_at(rd, pc(idx), target),
            Fix::Adr { idx, rd, target } => {
                let rel = (target as i64 - pc(idx) as i64) as i32;
                code[idx] = adr(rd, rel);
            }
            Fix::Cbz { idx, rt, label } => {
                let target = labels[label] as i32;
                code[idx] = cbz_x(rt, target - idx as i32);
            }
            Fix::Bc { idx, cond, label } => {
                let target = labels[label] as i32;
                code[idx] = b_cond(cond, target - idx as i32);
            }
            Fix::B { idx, label } => {
                let target = labels[label] as i32;
                code[idx] = b_uncond(target - idx as i32);
            }
        }
    }
    assert!(code_len <= 0x200);
    let trie = single_export_trie("_main", text_off as u64);
    let pointer_format = if arm64e { 1 } else { 6 };
    let mut fixups = Vec::new();
    {
        // Two imports (_dlopen, _dlsym) from libSystem ordinal 1, with one
        // chained bind pointer in __DATA followed by the second pointer.
        let seg_count = 3u32;
        let starts_offset = 28u32;
        let blob = chained_starts_one_page(pointer_format, PAGE_SIZE);
        let imports_offset = starts_offset + 4 + 4 * seg_count + blob.len() as u32;
        let symbols_offset = imports_offset + 8;
        for value in [
            0u32,
            starts_offset,
            imports_offset,
            symbols_offset,
            2,
            1,
            0,
        ] {
            push_u32(&mut fixups, value);
        }
        push_u32(&mut fixups, seg_count);
        push_u32(&mut fixups, 0);
        push_u32(&mut fixups, 4 + 4 * seg_count);
        push_u32(&mut fixups, 0);
        fixups.extend_from_slice(&blob);
        push_u32(&mut fixups, encode_chained_import(1, 0));
        push_u32(&mut fixups, encode_chained_import(1, 8));
        fixups.extend_from_slice(b"_dlopen\0_dlsym\0");
    }
    let mut strtab = vec![0u8];
    strtab.extend_from_slice(b"_main\0");
    let mut symtab = Vec::new();
    push_u32(&mut symtab, 1);
    symtab.push(0x0F);
    symtab.push(1);
    symtab.extend_from_slice(&0u16.to_le_bytes());
    push_u64(&mut symtab, base + text_off as u64);
    let mut payload = Vec::new();
    payload.extend_from_slice(&trie);
    while payload.len() % 8 != 0 {
        payload.push(0);
    }
    let fixups_off = link_off + payload.len();
    payload.extend_from_slice(&fixups);
    while payload.len() % 8 != 0 {
        payload.push(0);
    }
    let symoff = link_off + payload.len();
    payload.extend_from_slice(&symtab);
    let stroff = link_off + payload.len();
    payload.extend_from_slice(&strtab);
    let payload_len = payload.len();
    let linkedit_vmsize = align_up_u64(payload_len as u64, PAGE_SIZE);
    let total = link_off + payload_len;
    let cmds = vec![
        segment_command(
            "__TEXT",
            base,
            PAGE_SIZE,
            0,
            PAGE_SIZE,
            7,
            5,
            &[(
                "__text",
                base + text_off as u64,
                code_len as u64,
                text_off as u32,
                0x8000_0400,
            )],
        ),
        segment_command(
            "__DATA",
            data_vm,
            PAGE_SIZE,
            PAGE_SIZE,
            PAGE_SIZE,
            3,
            3,
            &[],
        ),
        segment_command(
            "__LINKEDIT",
            link_vm,
            linkedit_vmsize,
            link_off as u64,
            payload_len as u64,
            1,
            1,
            &[],
        ),
        main_command(text_off as u64),
        build_version_command(),
        dylib_command(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib"),
        linkedit_data_command(LC_DYLD_EXPORTS_TRIE, link_off as u32, trie.len() as u32),
        linkedit_data_command(LC_DYLD_CHAINED_FIXUPS, fixups_off as u32, fixups.len() as u32),
        symtab_command(symoff as u32, 1, stroff as u32, strtab.len() as u32),
    ];
    let sizeofcmds: usize = cmds.iter().map(Vec::len).sum();
    let mut out = Vec::new();
    push_u32(&mut out, MH_MAGIC_64);
    push_u32(&mut out, CPU_TYPE_ARM64);
    push_u32(&mut out, arm64e_subtype(arm64e));
    push_u32(&mut out, MH_EXECUTE);
    push_u32(&mut out, cmds.len() as u32);
    push_u32(&mut out, sizeofcmds as u32);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0);
    for cmd in &cmds {
        out.extend_from_slice(cmd);
    }
    assert!(out.len() <= text_off);
    out.resize(text_off, 0);
    for word in code {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.resize(sym_off, 0);
    out.extend_from_slice(b"plugin_answer\0");
    out.resize(PAGE_SIZE as usize, 0);
    let mut data = vec![0u8; PAGE_SIZE as usize];
    let slot0 = if arm64e {
        arm64e_bind24(0, 0, 1)
    } else {
        ptr64_bind(0, 0, 2)
    };
    // The second slot binds _dlsym (ordinal 1) and ends the chain.
    let slot1 = if arm64e {
        arm64e_bind24(1, 0, 0)
    } else {
        ptr64_bind(1, 0, 0)
    };
    data[0..8].copy_from_slice(&slot0.to_le_bytes());
    data[8..16].copy_from_slice(&slot1.to_le_bytes());
    out.extend_from_slice(&data);
    assert_eq!(out.len(), link_off);
    out.extend_from_slice(&payload);
    assert_eq!(out.len(), total);
    Ok(out)
}

fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

fn align_up_u64(v: u64, align: u64) -> u64 {
    (v + align - 1) & !(align - 1)
}

fn put_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, value: u64) {
    buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_name(buf: &mut [u8], off: usize, name: &str) {
    let bytes = name.as_bytes();
    assert!(bytes.len() <= 16);
    buf[off..off + bytes.len()].copy_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_expected_layout() {
        let image = hello_macho("hello").unwrap();
        assert_eq!(
            u32::from_le_bytes(image[0..4].try_into().unwrap()),
            MH_MAGIC_64
        );
        assert_eq!(
            u32::from_le_bytes(image[4..8].try_into().unwrap()),
            CPU_TYPE_ARM64
        );
        assert_eq!(u32::from_le_bytes(image[16..20].try_into().unwrap()), 2);
        // Entry offset is stored in LC_MAIN at header(32) + segment(152) + 8.
        let entry_off = u64::from_le_bytes(image[32 + 152 + 8..32 + 152 + 16].try_into().unwrap());
        assert_eq!(entry_off, 208);
        let entry = u32::from_le_bytes(image[208..212].try_into().unwrap());
        assert_eq!(entry, movz(0, 1, 0));
        assert_eq!(image.len(), 208 + 36 + 5);
    }

    #[test]
    fn encodes_hello_instructions() {
        assert_eq!(movz(0, 1, 0), 0xD280_0020);
        assert_eq!(movz(16, 4, 0), 0xD280_0090);
        assert_eq!(svc(0x80), 0xD400_1001);
        assert_eq!(adr(1, 32), 0x1000_0101);
        assert_eq!(b(0), 0x1400_0000);
    }

    #[test]
    fn rejects_long_messages() {
        let long = "x".repeat(65536);
        assert_eq!(
            hello_macho(&long).unwrap_err(),
            FixtureError::MessageTooLong(65536)
        );
    }

    #[test]
    fn builds_plugin_and_loader_fixtures() {
        let bundle = plugin_bundle("plugin_answer", true).unwrap();
        assert_eq!(u32::from_le_bytes(bundle[0..4].try_into().unwrap()), MH_MAGIC_64);
        assert_eq!(u32::from_le_bytes(bundle[12..16].try_into().unwrap()), MH_BUNDLE);
        assert_eq!(
            u32::from_le_bytes(bundle[8..12].try_into().unwrap()),
            CPU_SUBTYPE_ARM64E_PTRAUTH
        );
        let dylib = signed_plugin_dylib("plugin_answer", true, "com.macsandbox.test").unwrap();
        assert_eq!(u32::from_le_bytes(dylib[12..16].try_into().unwrap()), MH_DYLIB);
        assert!(dylib.windows(4).any(|window| window == [0xfa, 0xde, 0x0c, 0xc0]));
        let signed = signed_plugin_bundle("plugin_answer", false, "com.macsandbox.test").unwrap();
        assert_eq!(u32::from_le_bytes(signed[12..16].try_into().unwrap()), MH_BUNDLE);
        assert_eq!(u32::from_le_bytes(signed[8..12].try_into().unwrap()), 0);
        assert!(signed.windows(4).any(|window| window == [0xfa, 0xde, 0x0c, 0xc0]));
        let loader = dlopen_loader(true).unwrap();
        assert_eq!(u32::from_le_bytes(loader[12..16].try_into().unwrap()), MH_EXECUTE);
        assert_eq!(
            u32::from_le_bytes(loader[8..12].try_into().unwrap()),
            CPU_SUBTYPE_ARM64E_PTRAUTH
        );
        assert_eq!(
            plugin_bundle("", false).unwrap_err(),
            FixtureError::InvalidSymbol(0)
        );
        assert_eq!(
            signed_plugin_bundle("plugin_answer", false, "").unwrap_err(),
            FixtureError::IdentifierTooLong(0)
        );
    }

    #[test]
    fn builds_metal_plugin_bundle_layout() {
        let layout = metal_plugin_bundle_layout().unwrap();
        assert_eq!(
            layout.bundle_rel_dir,
            "Library/GPUBundles/MacSandboxMetal.bundle"
        );
        assert_eq!(
            layout.executable_rel,
            "Library/GPUBundles/MacSandboxMetal.bundle/Contents/MacOS/MacSandboxMetal"
        );
        assert_eq!(
            layout.info_plist_rel,
            "Library/GPUBundles/MacSandboxMetal.bundle/Contents/Info.plist"
        );
        assert_eq!(
            layout.guest_executable_path(),
            "/Library/GPUBundles/MacSandboxMetal.bundle/Contents/MacOS/MacSandboxMetal"
        );
        assert_eq!(
            layout.guest_info_plist_path(),
            "/Library/GPUBundles/MacSandboxMetal.bundle/Contents/Info.plist"
        );
        let exe = &layout.executable;
        assert_eq!(u32::from_le_bytes(exe[0..4].try_into().unwrap()), MH_MAGIC_64);
        assert_eq!(
            u32::from_le_bytes(exe[8..12].try_into().unwrap()),
            CPU_SUBTYPE_ARM64E_PTRAUTH
        );
        assert_eq!(u32::from_le_bytes(exe[12..16].try_into().unwrap()), MH_BUNDLE);
        assert!(
            exe.windows(4)
                .any(|window| window == [0xfa, 0xde, 0x0c, 0xc0])
        );
        assert_eq!(
            layout.info_plist,
            plugin_info_plist(
                "org.macsandbox.plugin.MacSandboxMetal",
                "MacSandboxMetal",
                Some("MacSandboxMTLDevice")
            )
        );
        assert!(layout.info_plist.contains("<key>CFBundleExecutable</key>"));
        assert!(layout.info_plist.contains("<key>NSPrincipalClass</key>"));
        assert!(layout.info_plist.contains("<string>MacSandboxMTLDevice</string>"));

        assert_eq!(
            plugin_bundle_layout("bad/name", "plugin_answer", true, "com.macsandbox.test", None)
                .unwrap_err(),
            FixtureError::InvalidBundleName
        );
        let escaped = plugin_info_plist("a&b", "x<y>", Some("Cls\"'"));
        assert!(escaped.contains("a&amp;b"));
        assert!(escaped.contains("x&lt;y&gt;"));
        assert!(escaped.contains("Cls&quot;&apos;"));
    }
}
