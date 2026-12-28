//! Builds small arm64 Mach-O test images without needing clang or Xcode.
//!
//! The hello image is a real static Mach-O executable: one `__TEXT` segment,
//! an `__text` section, and `LC_MAIN`. Its code writes a message with the
//! Darwin `write` syscall and exits with status 0.

use std::fmt;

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
}
