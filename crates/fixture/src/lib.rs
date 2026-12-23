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
