//! Guest memory isolation regression tests: page permissions for kernel
//! copies and syscalls, and guest mmap/mprotect/munmap never touching host
//! memory outside `GuestMemory` ownership.

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::{EFAULT, EINVAL, GuestMemory, Kernel, SyscallOutcome};

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn assert_err(state: &GuestState, expected: u64) {
    assert!(
        state.carry(),
        "expected carry set for errno {expected}, got state {state:?}"
    );
    assert_eq!(state.x[0], expected, "unexpected errno (state {state:?})");
}

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(
        !state.carry(),
        "expected success, got errno {} (state {state:?})",
        state.x[0]
    );
    assert_eq!(state.x[0], expected_x0);
}

#[test]
fn guest_memory_enforces_page_permissions_for_all_copies() {
    let mut memory = GuestMemory::new();
    let addr = memory.map_anon(0x8000, 0).expect("map test pages");
    assert!(memory.write_u32(addr, 0x1122_3344));
    assert!(memory.write_u32(addr + 0x4000, 0x5566_7788));
    assert_eq!(memory.read_u32(addr), Some(0x1122_3344));

    // Read-only page: reads succeed, every write path must reject.
    memory.protect(addr, 0x4000, 1).expect("protect R");
    assert_eq!(memory.read_u32(addr), Some(0x1122_3344));
    assert!(
        memory.read_bytes_mut(addr, 4).is_none(),
        "read_bytes_mut must not hand out a mutable slice for a read-only page"
    );
    assert!(!memory.write_bytes(addr, &[0xAA; 4]));
    assert!(!memory.write_u32(addr, 0));
    assert!(!memory.write_u64(addr, 0));
    assert_eq!(memory.read_u32(addr), Some(0x1122_3344));

    // A write spanning a writable page and a read-only page must be rejected
    // in full (no partial write to the writable first page).
    memory.protect(addr + 0x4000, 0x4000, 1).expect("protect R");
    assert!(!memory.write_bytes(addr + 0x3FFE, &[0x77; 4]));
    assert_eq!(memory.read_u32(addr + 0x3FFC), Some(0));

    // PROT_NONE page: no reads and no writes.
    memory
        .protect(addr + 0x4000, 0x4000, 0)
        .expect("protect none");
    assert!(
        memory.read_bytes(addr + 0x4000, 1).is_none(),
        "read_bytes must reject a PROT_NONE page"
    );
    assert!(memory.read_u32(addr + 0x4000).is_none());
    assert!(memory.read_u64(addr + 0x4000).is_none());
    assert!(memory.read_bytes_mut(addr + 0x4000, 4).is_none());
    assert!(!memory.write_bytes(addr + 0x4000, &[1, 2, 3, 4]));
    assert!(!memory.write_u32(addr + 0x4000, 0));

    // Restoring write access makes the page usable again, and the previously
    // rejected writes did not modify it.
    memory.protect(addr, 0x4000, 3).expect("protect RW");
    assert_eq!(memory.read_u32(addr), Some(0x1122_3344));
    assert!(memory.write_u32(addr, 0xAABB_CCDD));
    assert_eq!(memory.read_u32(addr), Some(0xAABB_CCDD));
}

#[test]
fn syscall_copyout_to_readonly_page_returns_efault() {
    let mut kernel = Kernel::new();
    let page = kernel.memory.map_anon(0x4000, 0).expect("map page");
    assert!(kernel.memory.write_bytes(page, &[0xAB; 32]));
    kernel.memory.protect(page, 0x4000, 1).expect("protect R");

    // getentropy(500) copies random bytes out to guest memory.
    let (outcome, state) = call_bsd(&mut kernel, SYS_GETENTROPY, &[page, 16]);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_err(&state, EFAULT);
    assert_eq!(
        kernel.memory.read_bytes(page, 16).unwrap(),
        &[0xAB; 16],
        "failed copyout must not modify the read-only guest page"
    );
}

#[test]
fn syscall_copyin_from_prot_none_page_returns_efault() {
    let mut kernel = Kernel::new();
    let page = kernel.memory.map_anon(0x4000, 0).expect("map page");
    assert!(kernel.memory.write_bytes(page, b"secret host bytes"));
    kernel
        .memory
        .protect(page, 0x4000, 0)
        .expect("protect none");

    // write(4) copies from guest memory to stdout; a PROT_NONE source must
    // fail with EFAULT before anything is printed or read from host memory.
    let (outcome, state) = call_bsd(&mut kernel, SYS_WRITE, &[1, page, 17]);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_err(&state, EFAULT);
}

#[test]
fn mmap_mprotect_munmap_cannot_touch_host_memory() {
    #[repr(C, align(0x4000))]
    struct HostPage([u8; 0x4000]);
    let mut host = Box::new(HostPage([0x5A; 0x4000]));
    let host_addr = host.0.as_ptr() as u64;
    assert_eq!(
        host_addr % 0x4000,
        0,
        "host page must be 16 KiB aligned for guest syscall arguments"
    );
    const HOST_WORD: u64 = 0x5A5A_5A5A_5A5A_5A5A;
    host.0[0..8].copy_from_slice(&HOST_WORD.to_le_bytes());
    let host_word =
        |host: &HostPage| -> u64 { u64::from_le_bytes(host.0[0..8].try_into().expect("8 bytes")) };

    let mut kernel = Kernel::new();

    // mprotect(host_addr, ...): must fail without touching host memory.
    let (_, state) = call_bsd(&mut kernel, SYS_MPROTECT, &[host_addr, 0x4000, 0]);
    assert!(state.carry(), "mprotect of host memory must fail");
    assert_eq!(host_word(&host), HOST_WORD);
    assert!(host.0.iter().all(|&b| b == 0x5A));

    // munmap(host_addr, ...): must fail without freeing host memory.
    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[host_addr, 0x4000]);
    assert!(state.carry(), "munmap of host memory must fail");
    assert_eq!(host_word(&host), HOST_WORD);
    assert!(host.0.iter().all(|&b| b == 0x5A));

    // mmap(MAP_FIXED, host_addr, ...): must fail and leave host memory intact.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[
            host_addr,
            0x4000,
            3,
            MAP_ANON | MAP_PRIVATE | MAP_FIXED,
            u64::MAX,
            0,
        ],
    );
    assert!(state.carry(), "MAP_FIXED over host memory must fail");
    assert_eq!(host_word(&host), HOST_WORD);
    assert!(host.0.iter().all(|&b| b == 0x5A));

    // The host page remains live and writable for the host process.
    host.0[0] ^= 0xFF;
    assert_ne!(host_word(&host), HOST_WORD);
    host.0[0] ^= 0xFF;
    assert_eq!(host_word(&host), HOST_WORD);
}

#[test]
fn guest_mmap_fixed_replaces_only_guest_pages_and_partial_unmap_works() {
    let mut kernel = Kernel::new();
    const FIXED: u64 = 0x4003_0000; // 64 KiB aligned

    // Map a guest page and populate it through a guest-visible write.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[
            FIXED,
            0x4000,
            3,
            MAP_ANON | MAP_PRIVATE | MAP_FIXED,
            u64::MAX,
            0,
        ],
    );
    assert_ok(&state, FIXED);
    assert!(kernel.memory.write_u64(FIXED, 0x1234_5678_9ABC_DEF0));

    // MAP_FIXED over the existing guest mapping, now read-only.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[
            FIXED,
            0x4000,
            1,
            MAP_ANON | MAP_PRIVATE | MAP_FIXED,
            u64::MAX,
            0,
        ],
    );
    assert_ok(&state, FIXED);
    assert_eq!(kernel.memory.read_u64(FIXED), Some(0));
    assert!(
        kernel.memory.read_bytes_mut(FIXED, 8).is_none(),
        "MAP_FIXED with PROT_READ must produce a read-only guest page"
    );
    assert!(!kernel.memory.write_u64(FIXED, 1));

    // mprotect to writable and munmap remove only the guest mapping.
    let (_, state) = call_bsd(&mut kernel, SYS_MPROTECT, &[FIXED, 0x4000, 3]);
    assert_ok(&state, 0);
    assert!(kernel.memory.write_u64(FIXED, 0xCAFE));
    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[FIXED, 0x4000]);
    assert_ok(&state, 0);
    assert!(!kernel.memory.is_mapped(FIXED, 1));

    // Partial munmap of a larger anonymous mapping keeps the rest intact.
    const TWO_PAGES: u64 = 0x4004_0000;
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[
            TWO_PAGES,
            0x8000,
            3,
            MAP_ANON | MAP_PRIVATE | MAP_FIXED,
            u64::MAX,
            0,
        ],
    );
    assert_ok(&state, TWO_PAGES);
    assert!(kernel.memory.write_u32(TWO_PAGES, 0x1111_1111));
    assert!(kernel.memory.write_u32(TWO_PAGES + 0x4000, 0x2222_2222));
    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[TWO_PAGES, 0x4000]);
    assert_ok(&state, 0);
    assert!(
        !kernel.memory.is_mapped(TWO_PAGES, 0x4000),
        "first guest page must be unmapped"
    );
    assert_eq!(
        kernel.memory.read_u32(TWO_PAGES + 0x4000),
        Some(0x2222_2222),
        "second guest page must survive a partial munmap"
    );
    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[TWO_PAGES + 0x4000, 0x4000]);
    assert_ok(&state, 0);
    assert!(!kernel.memory.is_mapped(TWO_PAGES + 0x4000, 1));

    // munmap of an unaligned/unmapped range fails cleanly.
    let (_, state) = call_bsd(&mut kernel, SYS_MPROTECT, &[FIXED, 0x4000, 3]);
    assert_err(&state, EINVAL);
}
