//! Tests for launchd polish syscall stubs: `iopolicysys(322)`, the exclaves
//! control trap, `map_with_linking_np(550)` fallback, and the launchd-queried
//! `hw.jetsam_properties_product_type` sysctl.

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::syscalls::iopolicy::*;
use crate::*;

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn call_mach(kernel: &mut Kernel, trap: u32, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = (-(trap as i64)) as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn assert_ok(state: &GuestState, expected: u64) {
    assert!(
        !state.carry(),
        "expected success, got error {} ({})",
        state.x[0],
        errno_name(state.x[0])
    );
    assert_eq!(state.x[0], expected);
}

fn assert_err(state: &GuestState, expected: u64) {
    assert!(
        state.carry(),
        "expected error {}, got success {:#x}",
        expected,
        state.x[0]
    );
    assert_eq!(state.x[0], expected, "unexpected errno");
}

fn param_bytes(scope: i32, iotype: i32, policy: i32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&scope.to_le_bytes());
    out[4..8].copy_from_slice(&iotype.to_le_bytes());
    out[8..12].copy_from_slice(&policy.to_le_bytes());
    out
}

fn decode_param(kernel: &Kernel, addr: u64) -> (i32, i32, i32) {
    let bytes = kernel.memory.read_bytes(addr, 12).expect("mapped param");
    (
        i32::from_le_bytes(bytes[0..4].try_into().unwrap()),
        i32::from_le_bytes(bytes[4..8].try_into().unwrap()),
        i32::from_le_bytes(bytes[8..12].try_into().unwrap()),
    )
}

fn iopol_get(kernel: &mut Kernel, buf: u64, scope: i32, iotype: i32) -> GuestState {
    write_guest(kernel, buf, &param_bytes(scope, iotype, 0));
    call_bsd(kernel, SYS_IOPOLICYSYS, &[IOPOL_CMD_GET as u64, buf]).1
}

fn iopol_set(
    kernel: &mut Kernel,
    buf: u64,
    scope: i32,
    iotype: i32,
    policy: i32,
) -> GuestState {
    write_guest(kernel, buf, &param_bytes(scope, iotype, policy));
    call_bsd(kernel, SYS_IOPOLICYSYS, &[IOPOL_CMD_SET as u64, buf]).1
}

#[test]
fn iopolicysys_disk_and_vfs_policies_roundtrip() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x100);

    // Fresh process: all policies read back as DEFAULT (0).
    let st = iopol_get(&mut kernel, buf, IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK);
    assert_ok(&st, 0);
    assert_eq!(
        decode_param(&kernel, buf),
        (IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, IOPOL_DEFAULT)
    );

    // SET DEFAULT maps to IMPORTANT for process/thread policy.
    let st = iopol_set(
        &mut kernel,
        buf,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_DISK,
        IOPOL_DEFAULT,
    );
    assert_ok(&st, 0);
    let st = iopol_get(&mut kernel, buf, IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK);
    assert_ok(&st, 0);
    assert_eq!(
        decode_param(&kernel, buf),
        (IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, IOPOL_IMPORTANT)
    );

    // Thread-scoped policy is independent from the process policy.
    let st = iopol_set(
        &mut kernel,
        buf,
        IOPOL_SCOPE_THREAD,
        IOPOL_TYPE_DISK,
        IOPOL_THROTTLE,
    );
    assert_ok(&st, 0);
    let st = iopol_get(&mut kernel, buf, IOPOL_SCOPE_THREAD, IOPOL_TYPE_DISK);
    assert_ok(&st, 0);
    assert_eq!(decode_param(&kernel, buf).2, IOPOL_THROTTLE);
    let st = iopol_get(&mut kernel, buf, IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK);
    assert_ok(&st, 0);
    assert_eq!(decode_param(&kernel, buf).2, IOPOL_IMPORTANT);

    // Darwin-background policy: DEFAULT maps to UTILITY; THROTTLE allowed;
    // IMPORTANT/STANDARD/PASSIVE rejected for the BG scope.
    let st = iopol_set(
        &mut kernel,
        buf,
        IOPOL_SCOPE_DARWIN_BG,
        IOPOL_TYPE_DISK,
        IOPOL_DEFAULT,
    );
    assert_ok(&st, 0);
    let st = iopol_get(&mut kernel, buf, IOPOL_SCOPE_DARWIN_BG, IOPOL_TYPE_DISK);
    assert_ok(&st, 0);
    assert_eq!(decode_param(&kernel, buf).2, IOPOL_UTILITY);
    let st = iopol_set(
        &mut kernel,
        buf,
        IOPOL_SCOPE_DARWIN_BG,
        IOPOL_TYPE_DISK,
        IOPOL_THROTTLE,
    );
    assert_ok(&st, 0);
    for bad in [IOPOL_IMPORTANT, IOPOL_PASSIVE, IOPOL_STANDARD] {
        let st = iopol_set(
            &mut kernel,
            buf,
            IOPOL_SCOPE_DARWIN_BG,
            IOPOL_TYPE_DISK,
            bad,
        );
        assert_err(&st, EINVAL);
    }

    // VFS policies that need no entitlement work for any caller.
    let st = iopol_set(
        &mut kernel,
        buf,
        IOPOL_SCOPE_THREAD,
        IOPOL_TYPE_VFS_ATIME_UPDATES,
        1,
    );
    assert_ok(&st, 0);
    let st = iopol_get(&mut kernel, buf, IOPOL_SCOPE_THREAD, IOPOL_TYPE_VFS_ATIME_UPDATES);
    assert_ok(&st, 0);
    assert_eq!(decode_param(&kernel, buf).2, 1);

    let st = iopol_set(
        &mut kernel,
        buf,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
        2,
    );
    assert_ok(&st, 0);
    let st = iopol_get(
        &mut kernel,
        buf,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
    );
    assert_ok(&st, 0);
    assert_eq!(decode_param(&kernel, buf).2, 2);
    let st = iopol_set(
        &mut kernel,
        buf,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
        3,
    );
    assert_err(&st, EINVAL);

    // Entitlement-gated policy: unprivileged caller gets EPERM, root can set.
    kernel.euid = 501;
    kernel.pid = 1000;
    let st = iopol_set(
        &mut kernel,
        buf,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_HFS_CASE_SENSITIVITY,
        1,
    );
    assert_err(&st, EPERM);
    kernel.euid = 0;
    let st = iopol_set(
        &mut kernel,
        buf,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_HFS_CASE_SENSITIVITY,
        1,
    );
    assert_ok(&st, 0);
    let st = iopol_get(
        &mut kernel,
        buf,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_HFS_CASE_SENSITIVITY,
    );
    assert_ok(&st, 0);
    assert_eq!(decode_param(&kernel, buf).2, 1);

    // Deny-once policies accept only ON and cannot be cleared.
    let st = iopol_set(
        &mut kernel,
        buf,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY,
        0,
    );
    assert_err(&st, EINVAL);
    let st = iopol_set(
        &mut kernel,
        buf,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY,
        1,
    );
    assert_ok(&st, 0);
    let st = iopol_set(
        &mut kernel,
        buf,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY,
        0,
    );
    assert_err(&st, EINVAL);
    let st = iopol_set(
        &mut kernel,
        buf,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_ALTLINK,
        0,
    );
    assert_err(&st, EINVAL);
    let st = iopol_set(
        &mut kernel,
        buf,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_VFS_ALTLINK,
        1,
    );
    assert_ok(&st, 0);
    let st = iopol_get(&mut kernel, buf, IOPOL_SCOPE_PROCESS, IOPOL_TYPE_VFS_ALTLINK);
    assert_ok(&st, 0);
    assert_eq!(decode_param(&kernel, buf).2, 1);

    // Invalid command, scope, type, policy and argument pointers.
    write_guest(&mut kernel, buf, &param_bytes(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, 0));
    let (_, st) = call_bsd(&mut kernel, SYS_IOPOLICYSYS, &[7, buf]);
    assert_err(&st, EINVAL);
    let st = iopol_get(&mut kernel, buf, 9, IOPOL_TYPE_DISK);
    assert_err(&st, EINVAL);
    let st = iopol_get(&mut kernel, buf, IOPOL_SCOPE_PROCESS, 15);
    assert_err(&st, EINVAL);
    let st = iopol_get(&mut kernel, buf, IOPOL_SCOPE_PROCESS, -1);
    assert_err(&st, EINVAL);
    let st = iopol_set(
        &mut kernel,
        buf,
        IOPOL_SCOPE_PROCESS,
        IOPOL_TYPE_DISK,
        99,
    );
    assert_err(&st, EINVAL);
    let (_, st) = call_bsd(&mut kernel, SYS_IOPOLICYSYS, &[IOPOL_CMD_GET as u64, 0]);
    assert_err(&st, EFAULT);
    let (_, st) = call_bsd(&mut kernel, SYS_IOPOLICYSYS, &[IOPOL_CMD_GET as u64, 0x10]);
    assert_err(&st, EFAULT);

    // Implemented syscall: never counted as unimplemented.
    assert_eq!(kernel.unimplemented_total(), 0);
}

#[test]
fn exclaves_ctl_trap_reports_not_supported_without_unimplemented_count() {
    let mut kernel = Kernel::new();
    let (_, state) = call_mach(&mut kernel, 88, &[0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(state.x[0], KERN_NOT_SUPPORTED);
    assert!(!state.carry());
    assert_eq!(kernel.unimplemented_total(), 0);

    // Arguments are ignored on the no-CONFIG_EXCLAVES path (flags != 0 still
    // reports KERN_NOT_SUPPORTED, as XNU's #else branch returns immediately).
    let (_, state) = call_mach(
        &mut kernel,
        88,
        &[0, 0xffff_ffff, u64::MAX, 1, 2, 3, 4, 5],
    );
    assert_eq!(state.x[0], KERN_NOT_SUPPORTED);
    assert_eq!(kernel.mach_trap_count, 2);
    assert_eq!(kernel.unimplemented_total(), 0);
}

#[test]
fn map_with_linking_np_fails_cleanly_without_unimplemented_count() {
    let mut kernel = Kernel::new();
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MAP_WITH_LINKING_NP,
        &[0x1000, 1, 0x2000, 0x400],
    );
    assert_err(&state, EINVAL);
    // dyld treats any nonzero result as "kernel pager unavailable" and uses
    // its in-process linking fallback; this is not an unimplemented call.
    assert_eq!(kernel.unimplemented_total(), 0);
}

#[test]
fn jetsam_product_type_sysctl_is_queryable() {
    let mut kernel = Kernel::new();
    let name = map_scratch(&mut kernel, 0x100);
    write_guest(
        &mut kernel,
        name,
        b"hw.jetsam_properties_product_type\0",
    );
    let oldp = map_scratch(&mut kernel, 0x100);
    let oldlenp = map_scratch(&mut kernel, 0x100);
    write_guest(&mut kernel, oldlenp, &0x100u64.to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SYSCTLBYNAME,
        &[name, 34, oldp, oldlenp, 0, 0],
    );
    assert_ok(&state, 0);
    let out_len = kernel.memory.read_u64(oldlenp).unwrap() as usize;
    assert!(out_len > 1, "expected non-empty cstring value");
    let bytes = kernel.memory.read_bytes(oldp, out_len).unwrap();
    assert_eq!(*bytes.last().unwrap(), 0);
    // Matches the synthetic hardware identity (hw.target / hw.product).
    assert_eq!(&bytes[..out_len - 1], b"VirtualMac2,1");

    // Read-only: writes are refused.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SYSCTLBYNAME,
        &[name, 34, 0, 0, oldp, 1],
    );
    assert_err(&state, EPERM);
}
