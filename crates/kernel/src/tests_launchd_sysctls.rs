//! Tests for launchd/init-relevant dynamic sysctls (spec §12 + launchd's
//! startup queries): SystemVersion strings, kernel boot state, userspace
//! reboot gates, jetsam mempath, and permissive pid-1 writes with read-back.

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::*;

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn put(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn cstr(kernel: &mut Kernel, s: &str) -> u64 {
    let addr = map_scratch(kernel, 0x1000);
    put(kernel, addr, s.as_bytes());
    put(kernel, addr + s.len() as u64, &[0]);
    addr
}

/// Calls `sysctlbyname(name, oldp, oldlenp, newp, newlen)`.
/// Returns `(errno /*0 on success*/, copied_out_bytes, *oldlenp)`.
fn byname_raw(
    kernel: &mut Kernel,
    name: &str,
    old_len: usize,
    new: Option<&[u8]>,
    pass_oldp: bool,
) -> (u64, Vec<u8>) {
    let name_addr = cstr(kernel, name);
    let buf = map_scratch(kernel, 0x1000);
    if pass_oldp {
        put(kernel, buf, &vec![0xaa; old_len.min(0x1000)]);
    }
    let lenp = map_scratch(kernel, 0x1000);
    put(kernel, lenp, &(old_len as u64).to_le_bytes());
    let (newp, newlen) = match new {
        Some(data) => {
            let addr = map_scratch(kernel, 0x1000);
            put(kernel, addr, data);
            (addr, data.len() as u64)
        }
        None => (0, 0),
    };
    let mut state = GuestState::default();
    state.x[16] = SYS_SYSCTLBYNAME as u64;
    state.x[0] = name_addr;
    state.x[1] = name.len() as u64 + 1;
    state.x[2] = if pass_oldp { buf } else { 0 };
    state.x[3] = lenp;
    state.x[4] = newp;
    state.x[5] = newlen;
    kernel.handle_syscall(&mut state);
    let err = if state.carry() {
        state.x[0]
    } else {
        assert_eq!(state.x[0], 0, "successful sysctl must return 0");
        0
    };
    let full_len = kernel.memory.read_u64(lenp).unwrap_or(u64::MAX);
    let copied = if pass_oldp && err == 0 {
        kernel
            .memory
            .read_bytes(buf, full_len.min(old_len as u64) as usize)
            .expect("read copied sysctl value")
            .to_vec()
    } else {
        Vec::new()
    };
    (err, copied)
}

fn read_ok(kernel: &mut Kernel, name: &str) -> Vec<u8> {
    let (err, bytes) = byname_raw(kernel, name, 0x1000, None, true);
    assert_eq!(err, 0, "reading {name} must succeed");
    bytes
}

fn write_ok(kernel: &mut Kernel, name: &str, data: &[u8]) {
    let (err, _) = byname_raw(kernel, name, 0, Some(data), false);
    assert_eq!(err, 0, "writing {name} must succeed");
}

fn write_err(kernel: &mut Kernel, name: &str, data: &[u8], expected: u64) {
    let (err, _) = byname_raw(kernel, name, 0, Some(data), false);
    assert_eq!(err, expected, "writing {name}");
}

fn read_i32(kernel: &mut Kernel, name: &str) -> i32 {
    let bytes = read_ok(kernel, name);
    i32::from_le_bytes(bytes.try_into().expect("4-byte int"))
}

fn read_u64(kernel: &mut Kernel, name: &str) -> u64 {
    let bytes = read_ok(kernel, name);
    u64::from_le_bytes(bytes.try_into().expect("8-byte quad"))
}

fn expect_cstr(kernel: &mut Kernel, name: &str, expected: &str) {
    let mut want = expected.as_bytes().to_vec();
    want.push(0);
    assert_eq!(read_ok(kernel, name), want, "value of {name}");
}

#[test]
fn launchd_sysctls_have_sane_defaults() {
    let mut kernel = Kernel::new();

    expect_cstr(&mut kernel, "kern.osproductversion", "27.3");
    expect_cstr(&mut kernel, "kern.osproductversioncompat", "");
    expect_cstr(&mut kernel, "kern.osreleasetype", "RELEASE");
    expect_cstr(&mut kernel, "kern.iossupportversion", "27.3");
    expect_cstr(&mut kernel, "kern.workload_config", "");
    expect_cstr(
        &mut kernel,
        "kern.bootobjectspath",
        "/System/Volumes/Preboot",
    );
    expect_cstr(&mut kernel, "hw.osenvironment", "");

    // UUID strings are 36 chars + NUL and parse as canonical uppercase UUIDs.
    for name in ["kern.apfsprebootuuid", "kern.bootuuid"] {
        let bytes = read_ok(&mut kernel, name);
        assert_eq!(bytes.len(), 37, "{name} length");
        assert_eq!(*bytes.last().unwrap(), 0, "{name} NUL terminator");
        let s = std::str::from_utf8(&bytes[..36]).unwrap();
        let parts: Vec<&str> = s.split('-').collect();
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            vec![8, 4, 4, 4, 12],
            "{name} UUID shape ({s})"
        );
        assert!(s.chars().all(|c| c.is_ascii_hexdigit() || c == '-'));
    }

    assert_eq!(read_i32(&mut kernel, "kern.initproc_spawned"), 0);
    assert_eq!(read_u64(&mut kernel, "kern.roots_installed"), 0);
    assert_eq!(read_i32(&mut kernel, "kern.userspacerebootpurpose"), 0);
    assert_eq!(read_u64(&mut kernel, "kern.userspacereboottime"), 0);
    assert_eq!(read_i32(&mut kernel, "kern.willshutdown"), 0);
    assert_eq!(read_i32(&mut kernel, "kern.willuserspacereboot"), 0);
    assert_eq!(read_i32(&mut kernel, "kern.netboot"), 0);
    assert_eq!(read_i32(&mut kernel, "kern.minimalboot"), 0);
    assert_eq!(read_i32(&mut kernel, "kern.serverperfmode"), 0);
    assert_eq!(read_i32(&mut kernel, "security.mac.asp.willshutdown"), 0);
    assert_eq!(
        read_i32(&mut kernel, "security.mac.amfi.allow_only_platform_code"),
        0
    );
    assert_eq!(
        read_i32(&mut kernel, "security.mac.sandbox.sandcastle.enabled"),
        0
    );
    assert_eq!(read_i32(&mut kernel, "vm.shared_region_pivot"), 0);
    assert_eq!(
        read_ok(&mut kernel, "kern.syscall_rejection_masks").len(),
        128
    );

    // hw.mempath is unset until launchd publishes it (XNU returns EIO).
    let (err, _) = byname_raw(&mut kernel, "hw.mempath", 0x100, None, true);
    assert_eq!(err, EIO);

    // Short-buffer semantics still apply to the new entries.
    let (err, _) = byname_raw(&mut kernel, "kern.osproductversion", 2, None, true);
    assert_eq!(err, ENOMEM);
}

#[test]
fn launchd_pid1_can_populate_and_read_back_sysctls() {
    let mut kernel = Kernel::new();
    kernel.pid = 1;
    kernel.euid = 0;
    kernel.uid = 0;

    write_ok(&mut kernel, "kern.osproductversion", b"15.2\0");
    expect_cstr(&mut kernel, "kern.osproductversion", "15.2");
    write_ok(&mut kernel, "kern.osproductversioncompat", b"14.0");
    expect_cstr(&mut kernel, "kern.osproductversioncompat", "14.0");
    write_ok(&mut kernel, "kern.osreleasetype", b"DEVELOPMENT");
    expect_cstr(&mut kernel, "kern.osreleasetype", "DEVELOPMENT");
    write_ok(&mut kernel, "kern.iossupportversion", b"15.2");
    expect_cstr(&mut kernel, "kern.iossupportversion", "15.2");
    write_ok(&mut kernel, "kern.hostname", b"macsandbox-launchd");
    expect_cstr(&mut kernel, "kern.hostname", "macsandbox-launchd");

    write_ok(&mut kernel, "kern.initproc_spawned", &1i32.to_le_bytes());
    assert_eq!(read_i32(&mut kernel, "kern.initproc_spawned"), 1);
    // Set-once, like XNU.
    write_err(
        &mut kernel,
        "kern.initproc_spawned",
        &0i32.to_le_bytes(),
        EPERM,
    );

    write_ok(&mut kernel, "kern.roots_installed", &42u64.to_le_bytes());
    assert_eq!(read_u64(&mut kernel, "kern.roots_installed"), 42);
    write_err(
        &mut kernel,
        "kern.roots_installed",
        &43u64.to_le_bytes(),
        EPERM,
    );

    write_ok(
        &mut kernel,
        "kern.userspacereboottime",
        &123_456_789u64.to_le_bytes(),
    );
    assert_eq!(
        read_u64(&mut kernel, "kern.userspacereboottime"),
        123_456_789
    );
    write_ok(
        &mut kernel,
        "kern.userspacerebootpurpose",
        &5u32.to_le_bytes(),
    );
    assert_eq!(read_i32(&mut kernel, "kern.userspacerebootpurpose"), 5);

    for name in [
        "kern.willshutdown",
        "kern.willuserspacereboot",
        "security.mac.asp.willshutdown",
    ] {
        write_ok(&mut kernel, name, &1i32.to_le_bytes());
        assert_eq!(read_i32(&mut kernel, name), 1, "{name}");
    }

    write_ok(
        &mut kernel,
        "kern.apfsprebootuuid",
        b"11111111-2222-4333-8444-555555555555",
    );
    expect_cstr(
        &mut kernel,
        "kern.apfsprebootuuid",
        "11111111-2222-4333-8444-555555555555",
    );
    write_ok(
        &mut kernel,
        "kern.bootuuid",
        b"AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE",
    );
    expect_cstr(
        &mut kernel,
        "kern.bootuuid",
        "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE",
    );
    write_ok(&mut kernel, "kern.bootobjectspath", b"/Volumes/Preboot");
    expect_cstr(&mut kernel, "kern.bootobjectspath", "/Volumes/Preboot");
    write_ok(&mut kernel, "kern.workload_config", b"<plist/>");
    expect_cstr(&mut kernel, "kern.workload_config", "<plist/>");

    write_ok(&mut kernel, "kern.syscall_rejection_masks", &[0u8; 16]);
    write_ok(&mut kernel, "vm.shared_region_pivot", &0i32.to_le_bytes());

    let mempath = "/System/Library/LaunchDaemons/com.apple.jetsamproperties.NonUI.plist";
    write_ok(&mut kernel, "hw.mempath", mempath.as_bytes());
    expect_cstr(&mut kernel, "hw.mempath", mempath);
}

#[test]
fn launchd_sysctl_writes_are_validated_and_require_init() {
    let mut kernel = Kernel::new(); // pid 1000, uid 501
    // Non-init/non-root processes cannot write the launchd-populated entries.
    for (name, data) in [
        ("kern.osproductversion", &b"15.0"[..]),
        ("kern.hostname", &b"hacked"[..]),
        ("kern.initproc_spawned", &1i32.to_le_bytes()[..]),
        (
            "hw.mempath",
            &b"/System/Library/LaunchDaemons/com.apple.jetsamproperties.plist"[..],
        ),
    ] {
        write_err(&mut kernel, name, data, EPERM);
    }

    kernel.pid = 1;
    kernel.euid = 0;
    // Read-only kernel entries remain read-only even for init.
    write_err(&mut kernel, "kern.ostype", b"Linux\0", EPERM);
    write_err(&mut kernel, "kern.bootargs", b"-x\0", EPERM);
    // Wrong value widths are rejected.
    write_err(&mut kernel, "kern.initproc_spawned", &[1, 0], EINVAL);
    write_err(&mut kernel, "kern.roots_installed", &[0u8; 4], EINVAL);
    write_err(
        &mut kernel,
        "kern.userspacerebootpurpose",
        &[0u8; 8],
        EINVAL,
    );
    write_err(&mut kernel, "kern.userspacereboottime", &[0u8; 4], EINVAL);
    // launchd clears hw.mempath with a single-NUL string; XNU accepts it.
    write_ok(&mut kernel, "hw.mempath", b"\0");
    expect_cstr(&mut kernel, "hw.mempath", "");
    let long = [b'1'; 60];
    write_err(&mut kernel, "kern.osreleasetype", &long, EINVAL);
    // Invalid UTF-8 in a string sysctl is rejected.
    write_err(&mut kernel, "kern.hostname", &[0xff, 0xfe], EINVAL);
}
