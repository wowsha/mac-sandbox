//! Guest arm64 commpage generation and mapping.
//!
//! The commpage is the read-only page (plus PFZ text page) that Darwin
//! userland reads directly instead of issuing syscalls: CPU capabilities, page
//! size, memory size, timebase mode, and dyld flags. This module builds the
//! page contents with pure functions and maps them into [`GuestMemory`] at the
//! addresses documented in `docs/research/m2-abi-notes.md` §5:
//!
//! | Mapping | Address | Guest protection |
//! |---|---|---|
//! | PFZ text page (`pfz=` in apple[]) | `0x0FFFFF0000` | read + execute |
//! | Read-only alias | `0x0FFFFF4000` | read |
//! | Data page | `0x0FFFFFC000` | read |
//!
//! All three pages lie in the single 64 KiB-aligned window
//! `[0x0FFFFF0000, 0x1000000000)`. That is exactly what the notes leave open
//! for the kernel-chosen PFZ text page, and it also lets the runtime map the
//! commpage on Windows hosts, whose `VirtualAlloc` granularity is 64 KiB and
//! which therefore cannot place a 4 KiB fixed mapping at `0x0FFFFFC000`.
//!
//! Only ABI facts (field offsets, capability bits, signature and version
//! strings) come from the XNU headers cited in the notes; the code here is
//! original.

use macsandbox_kernel::GuestMemory;

/// Size of one commpage page (4 KiB, not the 16 KiB arm64 guest page).
pub const COMMPAGE_PAGE_SIZE: usize = 0x1000;

/// `_COMM_PAGE64_BASE_ADDRESS`: user data page.
pub const COMMPAGE_DATA_ADDR: u64 = 0x0000_000F_FFFF_C000;

/// `_COMM_PAGE64_RO_ADDRESS`: read-only alias page used for layout-1 fields.
pub const COMMPAGE_RO_ADDR: u64 = 0x0000_000F_FFFF_4000;

/// Address of our PFZ text page. XNU allocates this page at boot and passes
/// its address to userland in apple[] `pfz=0x...`; we pick the first page of
/// the 64 KiB commpage window so a single aligned reservation covers the text,
/// RO alias, and data pages.
pub const COMMPAGE_TEXT_ADDR: u64 = 0x0000_000F_FFFF_0000;

/// Base of the 64 KiB-aligned window containing every commpage page.
pub const COMMPAGE_WINDOW_BASE: u64 = 0x0000_000F_FFFF_0000;
/// Size of the window (`0x0FFFFF0000..0x1000000000`).
pub const COMMPAGE_WINDOW_SIZE: usize = 0x1_0000;

/// `_COMM_PAGE64_SIGNATURE_STRING` plus its terminating NUL (16 bytes).
const SIGNATURE: &[u8; 16] = b"commpage 64-bit\0";
/// `_COMM_PAGE_THIS_VERSION` (`_COMM_PAGE_VERSION` at `+0x01E`).
pub const COMMPAGE_VERSION: u16 = 3;

/// `_COMM_PAGE_LAYOUT_VERSION` is 1 on current arm64 kernels: page-shift and
/// `DEV_FIRM` fields are read from the RO alias. We also fill the legacy data
/// page offsets with the same values.
pub const COMMPAGE_LAYOUT_VERSION: u32 = 1;

/// `USER_TIMEBASE_NONE`: `mach_absolute_time()` falls back to trap `x16 = -3`,
/// which returns 24 MHz timebase ticks. Direct guest `CNTPCT_EL0` reads come
/// from the shim's 24 MHz host counter, and `CNTVCT_EL0` reads are emulated
/// from the same tick source in the runtime fallback handler.
pub const USER_TIMEBASE_NONE: u8 = 0;

/// `kCache128` (0x40): Apple Silicon cache line is 128 bytes.
const CAP_CACHE128: u64 = 0x0000_0000_0000_0040;
/// `kFastThreadLocalStorage` (0x80): TLS pointer is in `TPIDRRO_EL0`.
const CAP_FAST_TLS: u64 = 0x0000_0000_0000_0080;
/// `kHasVfp` (0x400): scalar FP is present.
const CAP_VFP: u64 = 0x0000_0000_0000_0400;
/// `kHasEvent` (0x1000): WFE/SEV event mechanism.
const CAP_EVENT: u64 = 0x0000_0000_0000_1000;
/// `kHasFMA` (0x2000): scalar fused multiply-add.
const CAP_FMA: u64 = 0x0000_0000_0000_2000;
/// `kUP` (0x8000): set when `kNumCPUs == 1`.
const CAP_UP: u64 = 0x0000_0000_0000_8000;
/// `kNumCPUsShift`: CPU count field in the capability words.
const CAP_NUM_CPUS_SHIFT: u32 = 16;
const CAP_NUM_CPUS_MASK: u64 = 0x0000_0000_00FF_0000;

// Capability bits deliberately **not** set: `kHasAdvSIMD`/`kHasNeon`
// (0x100), `kHasAdvSIMD_HPFPCvt` (0x200), `kHasARMv8Crypto` (0x0100_0000),
// `kHasFeatLSE` (0x0200_0000), and `kHasARMv8Crc32` (0x0400_0000). Clearing
// them makes libSystem's ifunc resolvers pick scalar/LL-SC routines, which
// is the conservative choice recommended by the notes while the JIT
// instruction coverage is still being brought up.

/// CPU capability word for the default single-CPU configuration:
/// `kCache128 | kFastThreadLocalStorage | kHasVfp | kHasEvent | kHasFMA |
/// kUP | (1 << kNumCPUsShift)`.
pub const DEFAULT_CPU_CAPABILITIES: u64 = CAP_CACHE128
    | CAP_FAST_TLS
    | CAP_VFP
    | CAP_EVENT
    | CAP_FMA
    | CAP_UP
    | (1u64 << CAP_NUM_CPUS_SHIFT);

/// `CPUFAMILY_ARM_COLL` (`osfmk/mach/machine.h`), a known Apple Silicon
/// family identifier (also what the kernel layer reports for `hw.cpufamily`).
pub const CPUFAMILY_ARM_COLL: u32 = 0x2876_F5B5;

/// Default synthetic physical memory size (8 GiB), matching the kernel's
/// `hw.memsize` and `memorystatus_available_memory`.
pub const DEFAULT_MEMORY_SIZE: u64 = 8 * 1024 * 1024 * 1024;

/// Cache line size on Apple Silicon (128 bytes).
pub const COMMPAGE_CACHE_LINE_SIZE: u16 = 128;

/// `_COMM_PAGE_USER_PAGE_SHIFT_64` / `_COMM_PAGE_KERNEL_PAGE_SHIFT`: 14
/// (16 KiB) on arm64 macOS. Guest binaries expect 16 KiB pages.
pub const COMMPAGE_PAGE_SHIFT: u8 = 14;

/// `dyld_flags` bit 7: disable page-in linking (`DyldDelegates.h`). The
/// kernel layer reports the same value for `sysctl kern.dyld_flags`, and the
/// runtime puts it in apple[] `dyld_flags=0x80` so both channels agree.
pub const DYLD_FLAGS_DISABLE_PAGE_IN_LINKING: u64 = 0x0000_0080;

/// Field offsets from `_COMM_PAGE_START_ADDRESS` (`osfmk/arm/cpu_capabilities.h`).
mod off {
    pub const SIGNATURE: usize = 0x000;
    pub const CPU_CAPABILITIES64: usize = 0x010;
    pub const VERSION: usize = 0x01E;
    pub const CPU_CAPABILITIES: usize = 0x020;
    pub const NCPUS: usize = 0x022;
    pub const USER_PAGE_SHIFT_32_LEGACY: usize = 0x024;
    pub const USER_PAGE_SHIFT_64_LEGACY: usize = 0x025;
    pub const CACHE_LINESIZE: usize = 0x026;
    pub const CPU_CLUSTERS: usize = 0x02F;
    pub const MEMORY_PRESSURE: usize = 0x030;
    pub const ACTIVE_CPUS: usize = 0x034;
    pub const PHYSICAL_CPUS: usize = 0x035;
    pub const LOGICAL_CPUS: usize = 0x036;
    pub const KERNEL_PAGE_SHIFT_LEGACY: usize = 0x037;
    pub const MEMORY_SIZE: usize = 0x038;
    // 0x040 TIMEOFDAY_DATA (40 bytes) stays zero.
    pub const CPUFAMILY: usize = 0x080;
    pub const DEV_FIRM_LEGACY: usize = 0x084;
    pub const TIMEBASE_OFFSET: usize = 0x088;
    pub const USER_TIMEBASE: usize = 0x090;
    pub const CONT_HWCLOCK: usize = 0x091;
    pub const DTRACE_DOF_ENABLED: usize = 0x092;
    pub const CONT_TIMEBASE: usize = 0x098;
    pub const BOOTTIME_USEC: usize = 0x0A0;
    pub const CONT_HW_TIMEBASE: usize = 0x0A8;
    pub const APPROX_TIME: usize = 0x0C0;
    pub const APPROX_TIME_SUPPORTED: usize = 0x0C8;
    pub const KDEBUG_ENABLE: usize = 0x100;
    pub const ATM_DIAGNOSTIC_CONFIG: usize = 0x104;
    pub const MULTIUSER_CONFIG: usize = 0x108;
    // 0x120 NEWTIMEOFDAY_DATA (40 bytes) and 0x148 REMOTETIME_PARAMS (24
    // bytes) stay zero.
    pub const DYLD_FLAGS: usize = 0x160;
    // 0x180 CPU_QUIESCENT_COUNTER (128 bytes) and 0x200 CPU_TO_CLUSTER (256
    // bytes) stay zero.
    pub const ASB_TARGET_VALUE: usize = 0x320;
    pub const ASB_TARGET_ADDRESS: usize = 0x328;
    pub const ASB_TARGET_KERN_VALUE: usize = 0x330;
    pub const ASB_TARGET_KERN_ADDRESS: usize = 0x338;
    pub const APT_MSG_POLICY: usize = 0x340;
    pub const APT_ACTIVE: usize = 0x341;
    pub const APT_ERM_ACTIVE: usize = 0x342;
}

/// Fixed `AArch64` `RET` (`RET X30`) encoding: `ret` at offset 0 returns to
/// the caller immediately, which makes every PFZ entry point a harmless stub.
const AARCH64_RET: u32 = 0xD65F_03C0;

/// Parameters for building the commpage pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommPageParams {
    /// Configured/logical/active CPU count (`>= 1`; values are written as-is).
    pub ncpus: u8,
    /// `_COMM_PAGE_CPUFAMILY` value.
    pub cpufamily: u32,
    /// `_COMM_PAGE_MEMORY_SIZE` (bytes).
    pub memory_size: u64,
    /// `_COMM_PAGE_DYLD_FLAGS` (export of `kern.dyld_flags`).
    pub dyld_flags: u64,
    /// `_COMM_PAGE_BOOTTIME_USEC` (microseconds).
    pub boottime_usec: u64,
    /// Apple Security Bounty decoy values at `+0x320..+0x340`. Any values are
    /// acceptable; they are never dereferenced by the sandbox.
    pub asb_random: [u64; 4],
}

impl Default for CommPageParams {
    fn default() -> Self {
        Self {
            ncpus: 1,
            cpufamily: CPUFAMILY_ARM_COLL,
            memory_size: DEFAULT_MEMORY_SIZE,
            dyld_flags: DYLD_FLAGS_DISABLE_PAGE_IN_LINKING,
            // The sandbox does not expose a hardware boot clock; continuous
            // time is serviced by the kernel's -4 trap and equals absolute time.
            boottime_usec: 0,
            // Arbitrary, deterministic non-zero decoys (notes: "any value").
            asb_random: [
                0x9E37_79B9_7F4A_7C15,
                0xD1B5_4A32_D192_ED03,
                0x94D0_49BB_1331_11EB,
                0xBF58_476D_1CE4_E5B9,
            ],
        }
    }
}

/// The capability bitmap for `ncpus` CPUs with the conservative feature set.
pub fn cpu_capabilities(ncpus: u8) -> u64 {
    let fixed = CAP_CACHE128
        | CAP_FAST_TLS
        | CAP_VFP
        | CAP_EVENT
        | CAP_FMA
        | if ncpus == 1 { CAP_UP } else { 0 };
    let count = (u64::from(ncpus) << CAP_NUM_CPUS_SHIFT) & CAP_NUM_CPUS_MASK;
    fixed | count
}

fn put_u16(page: &mut [u8], offset: usize, value: u16) {
    page[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(page: &mut [u8], offset: usize, value: u32) {
    page[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(page: &mut [u8], offset: usize, value: u64) {
    page[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

/// Builds the 4 KiB commpage data page (`_COMMPAGE_START_ADDRESS`).
///
/// The page is zero-initialized first, so all reserved/unused bytes are zero.
/// The layout-1 RO fields are also populated at their legacy data-page
/// offsets (`+0x024`, `+0x025`, `+0x037`, `+0x084`) while [`build_commpage_ro`]
/// mirrors the same content at the RO alias.
///
/// Deliberately conservative values (see the notes §5):
/// * `USER_TIMEBASE = 0` (`NONE`): the guest uses the `x16 = -3` trap for
///   `mach_absolute_time()`, and `CONT_HWCLOCK = 0`, `CONT_TIMEBASE = 0`.
///   The timebase fields are expressed in 24 MHz ticks: `TIMEBASE_OFFSET`
///   and `CONT_HW_TIMEBASE` carry the synthetic one-second uptime base
///   (`24_000_000` ticks), matching the kernel's `mach_absolute_time`
///   offset relative to `CNTVCT_EL0`/`CNTPCT_EL0`.
/// * Time-of-day fast paths are left zeroed (`TimeStamp_tick == 0`), which
///   makes libSystem's commpage `gettimeofday` helper return 1 and fall back
///   to syscall 116, where the kernel returns the host wall clock.
/// * `APPROX_TIME_SUPPORTED = 0`, `KDEBUG_ENABLE = 0`.
/// * NEON/LSE/crypto/CRC capability bits stay clear (scalar ifunc paths).
pub fn build_commpage_data(params: &CommPageParams) -> Vec<u8> {
    let mut page = vec![0u8; COMMPAGE_PAGE_SIZE];

    page[off::SIGNATURE..off::SIGNATURE + SIGNATURE.len()].copy_from_slice(SIGNATURE);

    let caps = cpu_capabilities(params.ncpus);
    put_u64(&mut page, off::CPU_CAPABILITIES64, caps);
    put_u16(&mut page, off::VERSION, COMMPAGE_VERSION);
    put_u32(&mut page, off::CPU_CAPABILITIES, caps as u32);

    page[off::NCPUS] = params.ncpus;
    page[off::USER_PAGE_SHIFT_32_LEGACY] = COMMPAGE_PAGE_SHIFT;
    page[off::USER_PAGE_SHIFT_64_LEGACY] = COMMPAGE_PAGE_SHIFT;
    put_u16(&mut page, off::CACHE_LINESIZE, COMMPAGE_CACHE_LINE_SIZE);
    page[off::CPU_CLUSTERS] = 1;
    put_u32(&mut page, off::MEMORY_PRESSURE, 0); // VM_PRESSURE_NORMAL
    page[off::ACTIVE_CPUS] = params.ncpus;
    page[off::PHYSICAL_CPUS] = params.ncpus;
    page[off::LOGICAL_CPUS] = params.ncpus;
    page[off::KERNEL_PAGE_SHIFT_LEGACY] = COMMPAGE_PAGE_SHIFT;
    put_u64(&mut page, off::MEMORY_SIZE, params.memory_size);

    // 0x040 TIMEOFDAY_DATA: zeroed -> gettimeofday fast path falls back to 116.

    put_u32(&mut page, off::CPUFAMILY, params.cpufamily);
    put_u32(&mut page, off::DEV_FIRM_LEGACY, 0);
    // 24 MHz timebase offsets, in ticks: CNTVCT + TIMEBASE_OFFSET constructs
    // mach_absolute_time; no sleep means CONT_TIMEBASE = 0 and the hardware
    // continuous timebase shares the same synthetic one-second base.
    let timebase_offset_ticks = macsandbox_kernel::timebase::TIME_BASE_OFFSET_TICKS;
    put_u64(&mut page, off::TIMEBASE_OFFSET, timebase_offset_ticks);
    page[off::USER_TIMEBASE] = USER_TIMEBASE_NONE;
    page[off::CONT_HWCLOCK] = 0;
    page[off::DTRACE_DOF_ENABLED] = 0;
    put_u64(&mut page, off::CONT_TIMEBASE, 0);
    put_u64(&mut page, off::BOOTTIME_USEC, params.boottime_usec);
    put_u64(&mut page, off::CONT_HW_TIMEBASE, timebase_offset_ticks);
    put_u64(&mut page, off::APPROX_TIME, 0);
    page[off::APPROX_TIME_SUPPORTED] = 0;

    put_u32(&mut page, off::KDEBUG_ENABLE, 0);
    put_u32(&mut page, off::ATM_DIAGNOSTIC_CONFIG, 0);
    put_u32(&mut page, off::MULTIUSER_CONFIG, 0);

    // 0x120 NEWTIMEOFDAY_DATA: zeroed (TimeStamp_tick == 0 -> syscall 116).
    // 0x148 REMOTETIME_PARAMS: zeroed (mach_bridge_remote_time identity).

    put_u64(&mut page, off::DYLD_FLAGS, params.dyld_flags);

    // 0x180 CPU_QUIESCENT_COUNTER (128 bytes), 0x200 CPU_TO_CLUSTER (256
    // bytes), and the APT/ERM bytes remain zero.

    let [asb_value, asb_addr, asb_kern_value, asb_kern_addr] = params.asb_random;
    put_u64(&mut page, off::ASB_TARGET_VALUE, asb_value);
    put_u64(&mut page, off::ASB_TARGET_ADDRESS, asb_addr);
    put_u64(&mut page, off::ASB_TARGET_KERN_VALUE, asb_kern_value);
    put_u64(&mut page, off::ASB_TARGET_KERN_ADDRESS, asb_kern_addr);
    put_u32(&mut page, off::APT_MSG_POLICY, 0);
    page[off::APT_ACTIVE] = 0;
    page[off::APT_ERM_ACTIVE] = 0;

    page
}

/// Builds the 4 KiB read-only alias page (`_COMM_PAGE_RO_ADDRESS`).
///
/// The alias mirrors the data page, so every field addressed through the RO
/// base (`+0x024` user page shift, `+0x025` user page shift, `+0x037` kernel
/// page shift, `+0x084` dev firm) reads the same value as the documented RO
/// table in the notes.
pub fn build_commpage_ro(params: &CommPageParams) -> Vec<u8> {
    build_commpage_data(params)
}

/// Builds the 4 KiB PFZ text page. Every 4-byte slot is `RET`, making the
/// `ATOMIC_ENQUEUE` (`+0x0`), `ATOMIC_DEQUEUE` (`+0x4`), and any other PFZ
/// entry point a fault-free no-op stub if libplatform ever calls it.
pub fn build_commpage_text() -> Vec<u8> {
    let mut page = Vec::with_capacity(COMMPAGE_PAGE_SIZE);
    for _ in 0..COMMPAGE_PAGE_SIZE / 4 {
        page.extend_from_slice(&AARCH64_RET.to_le_bytes());
    }
    page
}

/// How the runtime placed the commpage in guest memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CommPageMapping {
    /// Not mapped; the guest runs without a commpage.
    #[default]
    Unavailable,
    /// Text, RO alias, and data pages mapped individually at their exact
    /// addresses (possible on hosts with 4 KiB allocation granularity).
    Exact,
    /// The host could not place 4 KiB pages at those exact addresses (for
    /// example Windows `VirtualAlloc` rounds to 64 KiB), so the containing
    /// 64 KiB-aligned window starting at `base` was mapped and per-page
    /// protections were applied. The commpage is still readable at the
    /// documented addresses.
    AlignedWindow { base: u64 },
}

impl CommPageMapping {
    /// True when the commpage is present at its documented addresses.
    pub fn is_mapped(self) -> bool {
        !matches!(self, CommPageMapping::Unavailable)
    }
}

const PROT_NONE: u32 = 0;
const PROT_READ: u32 = 1;
const PROT_READ_EXEC: u32 = 1 | 4;

fn try_map_exact(memory: &mut GuestMemory, text: &[u8], ro: &[u8], data: &[u8]) -> bool {
    if memory
        .map_fixed(COMMPAGE_TEXT_ADDR, COMMPAGE_PAGE_SIZE, text, true)
        .is_err()
    {
        return false;
    }
    if memory
        .map_fixed(COMMPAGE_RO_ADDR, COMMPAGE_PAGE_SIZE, ro, true)
        .is_err()
    {
        let _ = memory.unmap(COMMPAGE_TEXT_ADDR, COMMPAGE_PAGE_SIZE);
        return false;
    }
    if memory
        .map_fixed(COMMPAGE_DATA_ADDR, COMMPAGE_PAGE_SIZE, data, true)
        .is_err()
    {
        let _ = memory.unmap(COMMPAGE_RO_ADDR, COMMPAGE_PAGE_SIZE);
        let _ = memory.unmap(COMMPAGE_TEXT_ADDR, COMMPAGE_PAGE_SIZE);
        return false;
    }

    let protected = memory
        .protect(COMMPAGE_TEXT_ADDR, COMMPAGE_PAGE_SIZE, PROT_READ_EXEC)
        .is_ok()
        && memory
            .protect(COMMPAGE_RO_ADDR, COMMPAGE_PAGE_SIZE, PROT_READ)
            .is_ok()
        && memory
            .protect(COMMPAGE_DATA_ADDR, COMMPAGE_PAGE_SIZE, PROT_READ)
            .is_ok();
    if !protected {
        let _ = memory.unmap(COMMPAGE_DATA_ADDR, COMMPAGE_PAGE_SIZE);
        let _ = memory.unmap(COMMPAGE_RO_ADDR, COMMPAGE_PAGE_SIZE);
        let _ = memory.unmap(COMMPAGE_TEXT_ADDR, COMMPAGE_PAGE_SIZE);
    }
    protected
}

fn try_map_window(memory: &mut GuestMemory, text: &[u8], ro: &[u8], data: &[u8]) -> bool {
    let base = COMMPAGE_WINDOW_BASE;
    let Some(text_off) = usize::try_from(COMMPAGE_TEXT_ADDR - base).ok() else {
        return false;
    };
    let Some(ro_off) = usize::try_from(COMMPAGE_RO_ADDR - base).ok() else {
        return false;
    };
    let Some(data_off) = usize::try_from(COMMPAGE_DATA_ADDR - base).ok() else {
        return false;
    };
    if text_off + COMMPAGE_PAGE_SIZE > COMMPAGE_WINDOW_SIZE
        || ro_off + COMMPAGE_PAGE_SIZE > COMMPAGE_WINDOW_SIZE
        || data_off + COMMPAGE_PAGE_SIZE > COMMPAGE_WINDOW_SIZE
    {
        return false;
    }

    let mut window = vec![0u8; COMMPAGE_WINDOW_SIZE];
    window[text_off..text_off + COMMPAGE_PAGE_SIZE].copy_from_slice(text);
    window[ro_off..ro_off + COMMPAGE_PAGE_SIZE].copy_from_slice(ro);
    window[data_off..data_off + COMMPAGE_PAGE_SIZE].copy_from_slice(data);

    if memory
        .map_fixed(base, COMMPAGE_WINDOW_SIZE, &window, true)
        .is_err()
    {
        return false;
    }

    let mut ok = true;
    // `GuestMemory::protect` works on host pages (4 KiB). Give the three
    // commpage pages their guest protections and make the rest of the window
    // inaccessible so the PFZ page and RO alias sit in a sparse window.
    for offset in (0..COMMPAGE_WINDOW_SIZE).step_by(0x1000) {
        let prot = if offset == text_off {
            PROT_READ_EXEC
        } else if offset == ro_off || offset == data_off {
            PROT_READ
        } else {
            PROT_NONE
        };
        if memory.protect(base + offset as u64, 0x1000, prot).is_err() {
            ok = false;
            break;
        }
    }
    if !ok {
        let _ = memory.unmap(base, COMMPAGE_WINDOW_SIZE);
    }
    ok
}

/// Maps the commpage into `memory` at the documented addresses.
///
/// Tries three separate 4 KiB fixed mappings first. If the host refuses that
/// (Windows `VirtualAlloc` allocates at 64 KiB granularity and returns a base
/// below `0x0FFFFFC000`), falls back to one 64 KiB mapping of
/// [`COMMPAGE_WINDOW_BASE`] with per-page protections, which still exposes the
/// data page at `0x0FFFFFC000` and the RO alias at `0x0FFFFF4000`. Never
/// panics; returns [`CommPageMapping::Unavailable`] if both placements fail.
pub fn map_commpage(memory: &mut GuestMemory) -> CommPageMapping {
    let params = CommPageParams::default();
    let text = build_commpage_text();
    let ro = build_commpage_ro(&params);
    let data = build_commpage_data(&params);

    if try_map_exact(memory, &text, &ro, &data) {
        return CommPageMapping::Exact;
    }
    if try_map_window(memory, &text, &ro, &data) {
        return CommPageMapping::AlignedWindow {
            base: COMMPAGE_WINDOW_BASE,
        };
    }
    CommPageMapping::Unavailable
}

#[cfg(test)]
mod tests {
    use super::*;
    use macsandbox_kernel::GuestMemory;

    fn read_u16(page: &[u8], offset: usize) -> u16 {
        u16::from_le_bytes(page[offset..offset + 2].try_into().unwrap())
    }

    fn read_u32(page: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(page[offset..offset + 4].try_into().unwrap())
    }

    fn read_u64(page: &[u8], offset: usize) -> u64 {
        u64::from_le_bytes(page[offset..offset + 8].try_into().unwrap())
    }

    #[test]
    fn page_sizes_and_addresses_match_notes() {
        assert_eq!(COMMPAGE_DATA_ADDR, 0x0000_000F_FFFF_C000);
        assert_eq!(COMMPAGE_RO_ADDR, 0x0000_000F_FFFF_4000);
        assert_eq!(COMMPAGE_PAGE_SIZE, 4096);
        assert_eq!(build_commpage_data(&CommPageParams::default()).len(), 4096);
        assert_eq!(build_commpage_ro(&CommPageParams::default()).len(), 4096);
        assert_eq!(build_commpage_text().len(), 4096);
        // All three pages live in the 64 KiB alignment window.
        assert!(
            (COMMPAGE_WINDOW_BASE..COMMPAGE_WINDOW_BASE + COMMPAGE_WINDOW_SIZE as u64)
                .contains(&COMMPAGE_DATA_ADDR)
        );
        assert!(
            (COMMPAGE_WINDOW_BASE..COMMPAGE_WINDOW_BASE + COMMPAGE_WINDOW_SIZE as u64)
                .contains(&COMMPAGE_RO_ADDR)
        );
        assert!(
            (COMMPAGE_WINDOW_BASE..COMMPAGE_WINDOW_BASE + COMMPAGE_WINDOW_SIZE as u64)
                .contains(&COMMPAGE_TEXT_ADDR)
        );
        assert_eq!(COMMPAGE_WINDOW_BASE % 0x1_0000, 0);
    }

    #[test]
    fn signature_version_and_capabilities_at_documented_offsets() {
        let page = build_commpage_data(&CommPageParams::default());

        assert_eq!(&page[0x000..0x010], b"commpage 64-bit\0");
        assert_eq!(read_u16(&page, 0x01E), 3);

        let caps64 = read_u64(&page, 0x010);
        let caps32 = read_u32(&page, 0x020);
        assert_eq!(caps64, DEFAULT_CPU_CAPABILITIES);
        assert_eq!(caps32 as u64, caps64);
        assert_eq!(caps64 & 0x00FF_0000, 1 << 16, "kNumCPUs == 1");
        assert_eq!(page[0x022], 1, "NCPUS");

        // Safe scalar feature bits present.
        assert_eq!(caps64 & 0x40, 0x40, "kCache128");
        assert_eq!(caps64 & 0x80, 0x80, "kFastThreadLocalStorage");
        assert_eq!(caps64 & 0x400, 0x400, "kHasVfp");
        assert_eq!(caps64 & 0x1000, 0x1000, "kHasEvent");
        assert_eq!(caps64 & 0x2000, 0x2000, "kHasFMA");
        assert_eq!(caps64 & 0x8000, 0x8000, "kUP");
        // Conservative choices: no AdvSIMD/NEON, crypto, LSE, or CRC32.
        assert_eq!(caps64 & 0x100, 0, "kHasAdvSIMD must stay clear");
        assert_eq!(caps64 & 0x200, 0, "kHasAdvSIMD_HPFPCvt must stay clear");
        assert_eq!(caps64 & 0x0100_0000, 0, "kHasARMv8Crypto must stay clear");
        assert_eq!(caps64 & 0x0200_0000, 0, "kHasFeatLSE must stay clear");
        assert_eq!(caps64 & 0x0400_0000, 0, "kHasARMv8Crc32 must stay clear");
        assert_eq!(caps64 >> 32, 0);

        // CPU count helper still sets kUP only for a single CPU.
        let two = cpu_capabilities(2);
        assert_eq!(two & 0x00FF_0000, 2 << 16);
        assert_eq!(two & 0x8000, 0);
    }

    #[test]
    fn cpu_and_memory_fields_at_documented_offsets() {
        let page = build_commpage_data(&CommPageParams::default());
        // Both the legacy data-page offsets and the layout-1 RO alias fields
        // carry the 16 KiB guest page shift.
        assert_eq!(page[0x024], 14);
        assert_eq!(page[0x025], 14);
        assert_eq!(page[0x037], 14);
        assert_eq!(read_u16(&page, 0x026), 128, "CACHE_LINESIZE");
        assert_eq!(page[0x02F], 1, "CPU_CLUSTERS");
        assert_eq!(read_u32(&page, 0x030), 0, "MEMORY_PRESSURE");
        assert_eq!(page[0x034], 1, "ACTIVE_CPUS");
        assert_eq!(page[0x035], 1, "PHYSICAL_CPUS");
        assert_eq!(page[0x036], 1, "LOGICAL_CPUS");
        assert_eq!(read_u64(&page, 0x038), 8 * 1024 * 1024 * 1024);
        assert_eq!(read_u32(&page, 0x080), CPUFAMILY_ARM_COLL);
        assert_eq!(read_u32(&page, 0x084), 0, "DEV_FIRM");
    }

    #[test]
    fn time_fields_force_kernel_trap_and_syscall_paths() {
        let page = build_commpage_data(&CommPageParams::default());
        // Timebase offsets are in 24 MHz ticks ({125,3} ns/tick), carrying the
        // synthetic one-second base matching the kernel (+24_000_000 ticks).
        let base_ticks = macsandbox_kernel::timebase::TIME_BASE_OFFSET_TICKS;
        assert_eq!(base_ticks, 24_000_000);
        assert_eq!(
            read_u64(&page, 0x088),
            base_ticks,
            "TIMEBASE_OFFSET (CNTVCT -> mach_absolute_time)"
        );
        assert_eq!(page[0x090], 0, "USER_TIMEBASE = NONE");
        assert_eq!(page[0x091], 0, "CONT_HWCLOCK");
        assert_eq!(page[0x092], 0, "DTRACE_DOF_ENABLED");
        assert_eq!(read_u64(&page, 0x098), 0, "CONT_TIMEBASE (no sleep)");
        assert_eq!(read_u64(&page, 0x0A0), 0, "BOOTTIME_USEC default");
        assert_eq!(
            read_u64(&page, 0x0A8),
            base_ticks,
            "CONT_HW_TIMEBASE (CNTVCT -> mach_continuous_time)"
        );
        assert_eq!(read_u64(&page, 0x0C0), 0, "APPROX_TIME");
        assert_eq!(page[0x0C8], 0, "APPROX_TIME_SUPPORTED");

        // Old and new timeofday blocks are zero, so TimeStamp_tick == 0 and
        // libSystem's fast path returns 1 (fall back to gettimeofday(116)).
        assert!(page[0x040..0x040 + 40].iter().all(|byte| *byte == 0));
        assert!(page[0x120..0x120 + 40].iter().all(|byte| *byte == 0));
        assert_eq!(read_u64(&page, 0x120), 0, "TimeStamp_tick");
        assert!(page[0x148..0x148 + 24].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn dyld_flags_and_misc_fields_at_documented_offsets() {
        let params = CommPageParams {
            boottime_usec: 0x1234_5678,
            dyld_flags: 0x80,
            asb_random: [1, 2, 3, 0xDEAD_BEEF],
            ..CommPageParams::default()
        };
        let page = build_commpage_data(&params);

        assert_eq!(read_u32(&page, 0x100), 0, "KDEBUG_ENABLE");
        assert_eq!(read_u32(&page, 0x104), 0, "ATM_DIAGNOSTIC_CONFIG");
        assert_eq!(read_u32(&page, 0x108), 0, "MULTIUSER_CONFIG");
        assert_eq!(read_u64(&page, 0x160), 0x80, "DYLD_FLAGS");
        assert_eq!(
            read_u64(&page, 0x160) & DYLD_FLAGS_DISABLE_PAGE_IN_LINKING,
            DYLD_FLAGS_DISABLE_PAGE_IN_LINKING
        );
        assert_eq!(read_u64(&page, 0x0A0), 0x1234_5678, "BOOTTIME_USEC");
        assert!(page[0x180..0x300].iter().all(|byte| *byte == 0));
        assert_eq!(read_u64(&page, 0x320), 1);
        assert_eq!(read_u64(&page, 0x328), 2);
        assert_eq!(read_u64(&page, 0x330), 3);
        assert_eq!(read_u64(&page, 0x338), 0xDEAD_BEEF);
        assert_eq!(page[0x340], 0, "APT_MSG_POLICY");
        assert_eq!(page[0x341], 0, "APT_ACTIVE");
        assert_eq!(page[0x342], 0, "RESERVED_0");
    }

    #[test]
    fn ro_alias_mirrors_layout_fields() {
        let params = CommPageParams::default();
        let ro = build_commpage_ro(&params);
        assert_eq!(ro.len(), 4096);
        assert_eq!(ro[0x025], 14, "RO + 0x025 USER_PAGE_SHIFT_64");
        assert_eq!(ro[0x024], 14, "RO + 0x024 USER_PAGE_SHIFT_32");
        assert_eq!(ro[0x037], 14, "RO + 0x037 KERNEL_PAGE_SHIFT");
        assert_eq!(read_u32(&ro, 0x084), 0, "RO + 0x084 DEV_FIRM");
        assert_eq!(ro, build_commpage_data(&params));
    }

    #[test]
    fn text_page_contains_only_ret_stubs() {
        let text = build_commpage_text();
        for offset in (0..text.len()).step_by(4) {
            let insn = read_u32(&text, offset);
            assert_eq!(insn, 0xD65F_03C0, "RET at text +{offset:#x}");
        }
    }

    #[test]
    fn map_commpage_places_pages_at_documented_addresses() {
        let mut memory = GuestMemory::new();
        let mapping = map_commpage(&mut memory);
        assert!(
            mapping.is_mapped(),
            "commpage mapping failed on this host: {mapping:?}"
        );
        assert!(memory.is_mapped(COMMPAGE_DATA_ADDR, COMMPAGE_PAGE_SIZE));
        assert!(memory.is_mapped(COMMPAGE_RO_ADDR, COMMPAGE_PAGE_SIZE));
        assert!(memory.is_mapped(COMMPAGE_TEXT_ADDR, COMMPAGE_PAGE_SIZE));

        let data = memory
            .read_bytes(COMMPAGE_DATA_ADDR, COMMPAGE_PAGE_SIZE)
            .expect("read data page");
        let expected = build_commpage_data(&CommPageParams::default());
        assert_eq!(data, &expected[..]);
        assert_eq!(&data[0x000..0x010], b"commpage 64-bit\0");
        assert_eq!(read_u16(data, 0x01E), 3);
        assert_eq!(read_u64(data, 0x160), 0x80);

        let ro = memory
            .read_bytes(COMMPAGE_RO_ADDR, 0x040)
            .expect("read RO alias");
        assert_eq!(ro[0x025], 14);
        assert_eq!(ro[0x037], 14);
        assert_eq!(ro[0x024], 14);

        let text = memory
            .read_bytes(COMMPAGE_TEXT_ADDR, COMMPAGE_PAGE_SIZE)
            .expect("read text page");
        assert_eq!(read_u32(text, 0x0), 0xD65F_03C0);
        assert_eq!(read_u32(text, 0x4), 0xD65F_03C0);
    }
}
