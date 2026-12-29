//! Tests for sysctl, code signing, policy/audit/identity/persona/coalition
//! surface (spec §12 and §14).

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::identity::*;
use crate::ports::TASK_SELF_PORT;
use crate::syscalls::ext_abi as eabi;
use crate::syscalls::sysctl::{KERN_MIB_AMFI_DEVELOPER_MODE, KINFO_PROC_SIZE};
use crate::*;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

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

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(!state.carry(), "expected carry clear, got {state:?}");
    assert_eq!(state.x[0], expected_x0, "unexpected x0: {state:?}");
    assert_eq!(state.x[1], 0, "x1 must be zero on success: {state:?}");
}

fn assert_err(state: &GuestState, expected_errno: u64) {
    assert!(state.carry(), "expected carry set for {expected_errno}");
    assert_eq!(state.x[0], expected_errno);
    assert_eq!(state.x[1], 0);
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn write_u64_guest(kernel: &mut Kernel, addr: u64, value: u64) {
    write_guest(kernel, addr, &value.to_le_bytes());
}

fn write_u32_guest(kernel: &mut Kernel, addr: u64, value: u32) {
    write_guest(kernel, addr, &value.to_le_bytes());
}

fn read_u32_guest(kernel: &Kernel, addr: u64) -> u32 {
    kernel.memory.read_u32(addr).expect("mapped u32")
}

fn read_i32_guest(kernel: &Kernel, addr: u64) -> i32 {
    read_u32_guest(kernel, addr) as i32
}

fn read_u64_guest(kernel: &Kernel, addr: u64) -> u64 {
    kernel.memory.read_u64(addr).expect("mapped u64")
}

fn read_bytes_guest(kernel: &Kernel, addr: u64, len: usize) -> Vec<u8> {
    kernel
        .memory
        .read_bytes(addr, len)
        .expect("mapped bytes")
        .to_vec()
}

fn put_cstr(kernel: &mut Kernel, bytes: &[u8]) -> u64 {
    let addr = map_scratch(kernel, 0x4000);
    write_guest(kernel, addr, bytes);
    write_guest(kernel, addr + bytes.len() as u64, &[0]);
    addr
}

fn sysctl_mib(
    kernel: &mut Kernel,
    mib: &[i32],
    oldp: u64,
    oldlenp: u64,
    newp: u64,
    newlen: u64,
) -> (SyscallOutcome, GuestState) {
    let mib_addr = map_scratch(kernel, 0x4000);
    let mut bytes = Vec::new();
    for v in mib {
        bytes.extend_from_slice(&v.to_le_bytes());
    }
    write_guest(kernel, mib_addr, &bytes);
    let result = call_bsd(
        kernel,
        SYS_SYSCTL,
        &[mib_addr, mib.len() as u64, oldp, oldlenp, newp, newlen],
    );
    kernel.memory.unmap(mib_addr, 0x4000).expect("unmap mib");
    result
}

fn sysctl_name(
    kernel: &mut Kernel,
    name: &str,
    oldp: u64,
    oldlenp: u64,
    newp: u64,
    newlen: u64,
) -> (SyscallOutcome, GuestState) {
    let name_addr = map_scratch(kernel, 0x4000);
    write_guest(kernel, name_addr, name.as_bytes());
    let result = call_bsd(
        kernel,
        SYS_SYSCTLBYNAME,
        &[name_addr, name.len() as u64, oldp, oldlenp, newp, newlen],
    );
    kernel.memory.unmap(name_addr, 0x4000).expect("unmap name");
    result
}

/// Reads a sysctl by name into a freshly mapped buffer; returns `(bytes, needed)`.
fn sysctl_get(kernel: &mut Kernel, name: &str) -> Result<(Vec<u8>, u64), u64> {
    let out = map_scratch(kernel, 0x4000);
    let len_cell = map_scratch(kernel, 0x4000);
    write_u64_guest(kernel, len_cell, 0x4000);
    let (_, state) = sysctl_name(kernel, name, out, len_cell, 0, 0);
    if state.carry() {
        panic!("sysctl_get({name}) failed with {}", state.x[0]);
    }
    assert_eq!(state.x[0], 0);
    let len = read_u64_guest(kernel, len_cell);
    let bytes = read_bytes_guest(kernel, out, len as usize);
    Ok((bytes, len))
}

fn sysctl_get_i32(kernel: &mut Kernel, name: &str) -> i32 {
    let (bytes, _) = sysctl_get(kernel, name).expect("sysctl exists");
    assert_eq!(bytes.len(), 4, "{name} should be int");
    i32::from_le_bytes(bytes.try_into().unwrap())
}

fn sysctl_get_u64(kernel: &mut Kernel, name: &str) -> u64 {
    let (bytes, _) = sysctl_get(kernel, name).expect("sysctl exists");
    assert_eq!(bytes.len(), 8, "{name} should be quad");
    u64::from_le_bytes(bytes.try_into().unwrap())
}

fn sysctl_get_str(kernel: &mut Kernel, name: &str) -> String {
    let (bytes, _) = sysctl_get(kernel, name).expect("sysctl exists");
    assert_eq!(
        *bytes.last().unwrap(),
        0,
        "{name} string must be NUL terminated"
    );
    String::from_utf8(bytes[..bytes.len() - 1].to_vec()).expect("utf8")
}

fn csops(kernel: &mut Kernel, pid: i32, op: u32, addr: u64, size: u64) -> GuestState {
    call_bsd(kernel, SYS_CSOPS, &[pid as u64, op as u64, addr, size]).1
}

fn persona_info_bytes(
    name: &str,
    persona_type: i32,
    uid: u32,
    gid: u32,
) -> [u8; PERSONA_INFO_SIZE] {
    let mut info = [0u8; PERSONA_INFO_SIZE];
    info[PERSONA_INFO_OFF_VERSION..PERSONA_INFO_OFF_VERSION + 4]
        .copy_from_slice(&PERSONA_INFO_VERSION.to_le_bytes());
    info[PERSONA_INFO_OFF_TYPE..PERSONA_INFO_OFF_TYPE + 4]
        .copy_from_slice(&persona_type.to_le_bytes());
    info[PERSONA_INFO_OFF_GID..PERSONA_INFO_OFF_GID + 4].copy_from_slice(&gid.to_le_bytes());
    let nb = name.as_bytes();
    let n = nb.len().min(PERSONA_INFO_OFF_NAME_LEN - 1);
    info[PERSONA_INFO_OFF_NAME..PERSONA_INFO_OFF_NAME + n].copy_from_slice(&nb[..n]);
    info[PERSONA_INFO_OFF_UID..PERSONA_INFO_OFF_UID + 4].copy_from_slice(&uid.to_le_bytes());
    info
}

// ---------------------------------------------------------------------------
// sysctl identity, broad names, sizes and ENOMEM semantics
// ---------------------------------------------------------------------------

#[test]
fn sysctl_identity_profile_and_feature_advertisement() {
    let mut kernel = Kernel::new();
    kernel.set_process(4321, 1, "/Applications/Test.app/Contents/MacOS/Test");

    assert_eq!(sysctl_get_str(&mut kernel, "kern.ostype"), "Darwin");
    assert_eq!(
        sysctl_get_str(&mut kernel, "kern.osproductversion"),
        OS_PRODUCT_VERSION
    );
    assert_eq!(
        sysctl_get_str(&mut kernel, "kern.iossupportversion"),
        OS_PRODUCT_VERSION
    );
    assert_eq!(
        sysctl_get_str(&mut kernel, "kern.osversion"),
        OS_BUILD_VERSION
    );
    assert_eq!(sysctl_get_str(&mut kernel, "kern.osrelease"), OS_RELEASE);
    assert!(!sysctl_get_str(&mut kernel, "kern.version").is_empty());
    assert_eq!(sysctl_get_str(&mut kernel, "kern.hostname"), "macsandbox");
    assert_eq!(sysctl_get_str(&mut kernel, "kern.procname"), "Test");
    assert_eq!(sysctl_get_str(&mut kernel, "kern.bootargs"), "");
    assert_eq!(sysctl_get_str(&mut kernel, "kern.osbuildconfig"), "RELEASE");

    assert_eq!(sysctl_get_i32(&mut kernel, "kern.maxproc"), 2048);
    assert_eq!(sysctl_get_i32(&mut kernel, "kern.maxfiles"), 10240);
    assert_eq!(sysctl_get_i32(&mut kernel, "kern.maxfilesperproc"), 10240);
    assert_eq!(sysctl_get_i32(&mut kernel, "kern.argmax"), 1024 * 1024);
    assert_eq!(sysctl_get_i32(&mut kernel, "kern.securelevel"), 0);
    assert_eq!(sysctl_get_i32(&mut kernel, "kern.posix1version"), 199009);
    assert_eq!(
        sysctl_get_i32(&mut kernel, "kern.speculative_reads_disabled"),
        0
    );
    assert_eq!(sysctl_get_i32(&mut kernel, "kern.hv_vmm_present"), 1);
    assert_eq!(sysctl_get_i32(&mut kernel, "kern.tcsm_enable"), 0);
    assert_eq!(sysctl_get_i32(&mut kernel, "kern.tcsm_available"), 0);
    assert_eq!(sysctl_get_u64(&mut kernel, "kern.dyld_flags"), 0x80);
    assert_eq!(sysctl_get_u64(&mut kernel, "kern.osvariant_status"), 0);
    assert!(sysctl_get_u64(&mut kernel, "kern.monotonicclock_usecs") > 0);
    assert!(sysctl_get_i32(&mut kernel, "kern.wq_max_threads") > 0);
    assert!(sysctl_get_i32(&mut kernel, "kern.wq_max_constrained_threads") > 0);

    let uuid = sysctl_get_str(&mut kernel, "kern.uuid");
    assert_eq!(uuid.len(), 36, "UUID string length");
    assert_eq!(uuid.as_bytes()[8], b'-');
    assert_eq!(uuid.as_bytes()[13], b'-');
    assert_eq!(uuid.as_bytes()[18], b'-');
    assert_eq!(uuid.as_bytes()[23], b'-');
    let boot_uuid = sysctl_get_str(&mut kernel, "kern.bootsessionuuid");
    assert_eq!(boot_uuid.len(), 36);
    assert_ne!(uuid, boot_uuid);

    // boottime/waketime are 16-byte timevals; boottime is stable.
    let (boot, _) = sysctl_get(&mut kernel, "kern.boottime").unwrap();
    assert_eq!(boot.len(), 16);
    assert!(u64::from_le_bytes(boot[0..8].try_into().unwrap()) > 0);
    let (waketime, _) = sysctl_get(&mut kernel, "kern.waketime").unwrap();
    assert_eq!(waketime.len(), 16);

    kernel.usrstack = 0x0000_0001_2345_0000;
    assert_eq!(
        sysctl_get_u64(&mut kernel, "kern.usrstack64"),
        0x0000_0001_2345_0000
    );

    // kern.procname? and IPC/SysV basics.
    assert_eq!(
        sysctl_get_i32(&mut kernel, "kern.ipc.maxsockbuf"),
        8 * 1024 * 1024
    );
    assert_eq!(sysctl_get_i32(&mut kernel, "kern.ipc.somaxconn"), 128);
    assert_eq!(sysctl_get_i32(&mut kernel, "kern.ipc.nmbclusters"), 2048);
    assert_eq!(sysctl_get_i32(&mut kernel, "kern.sysv.shmmni"), 32);
    assert!(sysctl_get_i32(&mut kernel, "kern.sysv.shmmax") > 0);
    assert_eq!(sysctl_get_i32(&mut kernel, "kern.tfp.policy"), 2);

    // Hardware identity: VirtualMac2,1, ARM64e, one CPU, 8 GiB, 16 KiB pages.
    assert_eq!(sysctl_get_str(&mut kernel, "hw.model"), "VirtualMac2,1");
    assert_eq!(sysctl_get_str(&mut kernel, "hw.target"), "VirtualMac2,1");
    assert_eq!(sysctl_get_str(&mut kernel, "hw.product"), "VirtualMac2,1");
    assert_eq!(sysctl_get_str(&mut kernel, "hw.machine"), "arm64");
    assert_eq!(sysctl_get_str(&mut kernel, "hw.machinearch"), "arm64");
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.cputype"), CPU_TYPE_ARM64);
    assert_eq!(
        sysctl_get_i32(&mut kernel, "hw.cpusubtype"),
        CPU_SUBTYPE_ARM64E
    );
    assert_eq!(
        sysctl_get_i32(&mut kernel, "hw.cpufamily"),
        CPUFAMILY_ARM_COLL
    );
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.ncpu"), 1);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.logicalcpu"), 1);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.physicalcpu"), 1);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.activecpu"), 1);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.logicalcpu_max"), 1);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.physicalcpu_max"), 1);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.byteorder"), 1234);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.pagesize"), 0x4000);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.pagesize32"), 4096);
    assert_eq!(
        sysctl_get_u64(&mut kernel, "hw.memsize"),
        DEFAULT_MEMORY_SIZE
    );
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.cachelinesize"), 128);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.l1icachesize"), 131072);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.l1dcachesize"), 65536);
    assert_eq!(
        sysctl_get_i32(&mut kernel, "hw.l2cachesize"),
        4 * 1024 * 1024
    );
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.tbfrequency"), 24_000_000);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.optional.arm64"), 1);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.ephemeral_storage"), 0);

    // JIT/fallback-advertised features: see sysctl.rs for the audit.
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.optional.arm.FEAT_LSE"), 1);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.optional.arm.FEAT_PAuth"), 1);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.optional.arm.FEAT_LSE2"), 1);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.optional.arm.FEAT_AES"), 1);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.optional.arm.FEAT_CRC32"), 1);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.optional.arm.FEAT_FP16"), 0);
    assert_eq!(
        sysctl_get_i32(&mut kernel, "hw.optional.armv8_1_atomics"),
        1
    );
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.optional.armv8_crc32"), 1);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.optional.armv8_2_fhm"), 0);
    assert_eq!(sysctl_get_i32(&mut kernel, "machdep.cpu.core_count"), 1);
    assert_eq!(
        sysctl_get_str(&mut kernel, "machdep.cpu.brand_string"),
        "Apple arm64 (macsandbox)"
    );

    // Perflevels: one active performance level; perflevel1 exists with zeros.
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.nperflevels"), 1);
    assert_eq!(
        sysctl_get_str(&mut kernel, "hw.perflevel0.name"),
        "Performance"
    );
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.perflevel0.physicalcpu"), 1);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.perflevel0.logicalcpu"), 1);
    assert_eq!(
        sysctl_get_i32(&mut kernel, "hw.perflevel0.l2cachesize"),
        4 * 1024 * 1024
    );
    assert_eq!(
        sysctl_get_str(&mut kernel, "hw.perflevel1.name"),
        "Efficiency"
    );
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.perflevel1.physicalcpu"), 0);
    assert_eq!(sysctl_get_i32(&mut kernel, "hw.perflevel1.logicalcpu"), 0);

    // vm.*, security.*, net.*, user.*
    assert!(sysctl_get_i32(&mut kernel, "vm.page_free_count") > 0);
    assert_eq!(sysctl_get_i32(&mut kernel, "vm.memory_pressure"), 0);
    let (loadavg, _) = sysctl_get(&mut kernel, "vm.loadavg").unwrap();
    assert_eq!(loadavg.len(), 24);
    assert_eq!(
        i64::from_le_bytes(loadavg[16..24].try_into().unwrap()),
        2048
    );
    let (swap, _) = sysctl_get(&mut kernel, "vm.swapusage").unwrap();
    assert_eq!(swap.len(), 32);
    assert_eq!(u32::from_le_bytes(swap[24..28].try_into().unwrap()), 0x4000);
    assert_eq!(
        sysctl_get_i32(&mut kernel, "security.mac.amfi.developer_mode_status"),
        0
    );
    assert_eq!(
        sysctl_get_i32(&mut kernel, "security.mac.amfi.unsigned_code_policy"),
        0
    );
    assert_eq!(
        sysctl_get_i32(&mut kernel, "security.mac.lockdown_mode_state"),
        0
    );
    assert_eq!(
        sysctl_get_i32(&mut kernel, "net.link.generic.system.ifcount"),
        2
    );
    assert_eq!(
        sysctl_get_str(&mut kernel, "user.cs_path"),
        "/usr/bin:/bin:/usr/sbin:/sbin"
    );
    assert_eq!(sysctl_get_i32(&mut kernel, "user.line_max"), 2048);
    assert_eq!(sysctl_get_i32(&mut kernel, "user.posix2_version"), 200112);
    assert_eq!(sysctl_get_i32(&mut kernel, "user.stream_max"), 20);
    assert_eq!(sysctl_get_i32(&mut kernel, "user.tzname_max"), 255);
}

#[test]
fn sysctl_sizes_enomem_and_absent_names() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/ls");
    let buf = map_scratch(&mut kernel, 0x4000);
    let len_cell = map_scratch(&mut kernel, 0x4000);

    // Size query (oldp == NULL) writes full size without touching output.
    write_u64_guest(&mut kernel, len_cell, 0);
    let (_, state) = sysctl_name(&mut kernel, "hw.model", 0, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(
        read_u64_guest(&kernel, len_cell),
        b"VirtualMac2,1\0".len() as u64
    );

    // Short buffer: prefix copied, full length reported, ENOMEM.
    write_guest(&mut kernel, buf, &[0xAA; 16]);
    write_u64_guest(&mut kernel, len_cell, 3);
    let (_, state) = sysctl_name(&mut kernel, "hw.model", buf, len_cell, 0, 0);
    assert_err(&state, ENOMEM);
    assert_eq!(read_u64_guest(&kernel, len_cell), 14);
    assert_eq!(read_bytes_guest(&kernel, buf, 3), b"Vir");

    // Quad with 4-byte buffer: partial 4 bytes copied, full length 8, ENOMEM.
    write_guest(&mut kernel, buf, &[0u8; 8]);
    write_u64_guest(&mut kernel, len_cell, 4);
    let (_, state) = sysctl_name(&mut kernel, "hw.memsize", buf, len_cell, 0, 0);
    assert_err(&state, ENOMEM);
    assert_eq!(read_u64_guest(&kernel, len_cell), 8);
    assert_eq!(
        &read_bytes_guest(&kernel, buf, 4),
        &DEFAULT_MEMORY_SIZE.to_le_bytes()[0..4]
    );

    // Exact buffer succeeds and reports the value length.
    write_guest(&mut kernel, buf, &[0u8; 8]);
    write_u64_guest(&mut kernel, len_cell, 8);
    let (_, state) = sysctl_name(&mut kernel, "hw.memsize", buf, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, buf), DEFAULT_MEMORY_SIZE);

    // NULL oldlenp with non-NULL oldp is EFAULT; bad oldp is EFAULT.
    let (_, state) = sysctl_name(&mut kernel, "hw.model", buf, 0, 0, 0);
    assert_err(&state, EFAULT);
    write_u64_guest(&mut kernel, len_cell, 16);
    let (_, state) = sysctl_name(&mut kernel, "hw.model", 0x10, len_cell, 0, 0);
    assert_err(&state, EFAULT);
    write_u64_guest(&mut kernel, len_cell, 16);
    let (_, state) = sysctl_name(&mut kernel, "hw.model", buf, 0x10, 0, 0);
    assert_err(&state, EFAULT);

    // Absent names and absent optional entries return ENOENT.
    write_u64_guest(&mut kernel, len_cell, 64);
    for absent in [
        "hw.cpufrequency",
        "hw.optional.arm.FEAT_BOGUS",
        "hw.optional.armv9_magic",
        "kern.no_such_sysctl",
    ] {
        let (_, state) = sysctl_name(&mut kernel, absent, buf, len_cell, 0, 0);
        assert_err(&state, ENOENT);
    }
    let (_, state) = sysctl_mib(&mut kernel, &[CTL_KERN, 9999], buf, len_cell, 0, 0);
    assert_err(&state, ENOENT);
    // Empty name, overlong name, writes rejected.
    let (_, state) = sysctl_name(&mut kernel, "", buf, len_cell, 0, 0);
    assert_err(&state, ENOENT);
    let long_name = "a".repeat(MAXPATHLEN);
    let name_addr = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, name_addr, long_name.as_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SYSCTLBYNAME,
        &[name_addr, long_name.len() as u64, buf, len_cell, 0, 0],
    );
    assert_err(&state, ENAMETOOLONG);
    write_u64_guest(&mut kernel, len_cell, 16);
    let (_, state) = sysctl_name(&mut kernel, "hw.model", buf, len_cell, buf, 4);
    assert_err(&state, EPERM);

    // sysctl(202) argument validation.
    let (_, state) = call_bsd(&mut kernel, SYS_SYSCTL, &[buf, 1, 0, 0, 0, 0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_SYSCTL, &[buf, 13, 0, 0, 0, 0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_SYSCTL, &[0, 2, 0, 0, 0, 0]);
    assert_err(&state, EFAULT);

    // monotonicclock_usecs increases between calls (24 MHz tick clock).
    let a = sysctl_get_u64(&mut kernel, "kern.monotonicclock_usecs");
    std::thread::sleep(std::time::Duration::from_millis(2));
    let b = sysctl_get_u64(&mut kernel, "kern.monotonicclock_usecs");
    assert!(b > a);
    assert!(a >= 1_000_000, "synthetic 1 s base is included");
}

#[test]
fn sysctl_enumeration_and_name_lookup_nodes() {
    let mut kernel = Kernel::new();
    kernel.set_process(777, 1, "/usr/bin/true");
    let out = map_scratch(&mut kernel, 0x4000);
    let len_cell = map_scratch(&mut kernel, 0x4000);
    let name_buf = map_scratch(&mut kernel, 0x4000);
    let mib_buf = map_scratch(&mut kernel, 0x4000);

    // {0,3} name2oid for a fixed, a synthetic OID_AUTO, and dynamic names.
    for (name, expected) in [
        ("hw.model", vec![CTL_HW, HW_MODEL]),
        ("hw.optional.arm.FEAT_LSE", vec![CTL_HW, 1100]),
        ("hw.perflevel0.name", vec![CTL_HW, 1300, 10]),
        ("kern.proc.pid.777", vec![CTL_KERN, 14, 1, 777]),
    ] {
        write_guest(&mut kernel, name_buf, name.as_bytes());
        write_u64_guest(&mut kernel, len_cell, CTL_MAXNAME as u64 * 4);
        let (_, state) = sysctl_mib(
            &mut kernel,
            &[0, 3],
            mib_buf,
            len_cell,
            name_buf,
            name.len() as u64,
        );
        assert_ok(&state, 0);
        let n = (read_u64_guest(&kernel, len_cell) / 4) as usize;
        assert_eq!(n, expected.len(), "{name}");
        let got: Vec<i32> = (0..n)
            .map(|i| read_i32_guest(&kernel, mib_buf + (i as u64) * 4))
            .collect();
        assert_eq!(got, expected, "{name}");
    }
    // name2oid with trailing NUL in newlen still resolves.
    write_guest(&mut kernel, name_buf, b"hw.model\0");
    write_u64_guest(&mut kernel, len_cell, CTL_MAXNAME as u64 * 4);
    let (_, state) = sysctl_mib(&mut kernel, &[0, 3], mib_buf, len_cell, name_buf, 9);
    assert_ok(&state, 0);
    // name2oid edge cases.
    write_u64_guest(&mut kernel, len_cell, CTL_MAXNAME as u64 * 4);
    let (_, state) = sysctl_mib(&mut kernel, &[0, 3], mib_buf, len_cell, 0, 0);
    assert_err(&state, ENOENT);
    let huge = map_scratch(&mut kernel, MAXPATHLEN + 16);
    write_u64_guest(&mut kernel, len_cell, CTL_MAXNAME as u64 * 4);
    let (_, state) = sysctl_mib(
        &mut kernel,
        &[0, 3],
        mib_buf,
        len_cell,
        huge,
        MAXPATHLEN as u64,
    );
    assert_err(&state, ENAMETOOLONG);
    write_guest(&mut kernel, name_buf, b"kern.bogus");
    write_u64_guest(&mut kernel, len_cell, CTL_MAXNAME as u64 * 4);
    let (_, state) = sysctl_mib(&mut kernel, &[0, 3], mib_buf, len_cell, name_buf, 10);
    assert_err(&state, ENOENT);

    // {0,1,<mib>} returns the dotted name.
    write_u64_guest(&mut kernel, len_cell, 128);
    let (_, state) = sysctl_mib(
        &mut kernel,
        &[0, 1, CTL_HW, HW_MEMSIZE],
        out,
        len_cell,
        0,
        0,
    );
    assert_ok(&state, 0);
    let n = read_u64_guest(&kernel, len_cell) as usize;
    assert_eq!(&read_bytes_guest(&kernel, out, n), b"hw.memsize\0");
    write_u64_guest(&mut kernel, len_cell, 128);
    let (_, state) = sysctl_mib(&mut kernel, &[0, 1, CTL_HW, 1100], out, len_cell, 0, 0);
    assert_ok(&state, 0);
    let n = read_u64_guest(&kernel, len_cell) as usize;
    assert_eq!(
        &read_bytes_guest(&kernel, out, n),
        b"hw.optional.arm.FEAT_LSE\0"
    );
    write_u64_guest(&mut kernel, len_cell, 128);
    let (_, state) = sysctl_mib(&mut kernel, &[0, 1, CTL_KERN, 9999], out, len_cell, 0, 0);
    assert_err(&state, ENOENT);

    // {0,2} next MIB: starting from [CTL_KERN, KERN_OSTYPE] (1,1) yields the
    // next MIB in sorted order; empty target yields the first MIB.
    write_u64_guest(&mut kernel, len_cell, 128);
    let (_, state) = sysctl_mib(
        &mut kernel,
        &[0, 2, CTL_KERN, KERN_OSTYPE],
        out,
        len_cell,
        0,
        0,
    );
    assert_ok(&state, 0);
    let bytes = read_u64_guest(&kernel, len_cell) as usize;
    assert!(bytes >= 8 && bytes.is_multiple_of(4));
    let next: Vec<i32> = (0..bytes / 4)
        .map(|i| read_i32_guest(&kernel, out + (i as u64) * 4))
        .collect();
    assert!(next.as_slice() > [CTL_KERN, KERN_OSTYPE].as_slice());
    // Resolve the next MIB back to a name.
    let mut lookup_mib = vec![0, 1];
    lookup_mib.extend_from_slice(&next);
    write_u64_guest(&mut kernel, len_cell, 128);
    let (_, state) = sysctl_mib(&mut kernel, &lookup_mib, name_buf, len_cell, 0, 0);
    assert_ok(&state, 0);
    let n = read_u64_guest(&kernel, len_cell) as usize;
    assert!(read_bytes_guest(&kernel, name_buf, n - 1).starts_with(b"kern."));

    write_u64_guest(&mut kernel, len_cell, 128);
    let (_, state) = sysctl_mib(&mut kernel, &[0, 2], out, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert!(read_u64_guest(&kernel, len_cell) >= 8);
    // Past the end is ENOENT.
    write_u64_guest(&mut kernel, len_cell, 128);
    let (_, state) = sysctl_mib(&mut kernel, &[0, 2, 1000, 1000], out, len_cell, 0, 0);
    assert_err(&state, ENOENT);
}

#[test]
fn sysctl_proc_entries_and_procargs2() {
    let mut kernel = Kernel::new();
    kernel.set_process(1234, 77, "/bin/myproc");
    kernel.process_name = "myproc".to_string();

    let buf = map_scratch(&mut kernel, 0x4000);
    let len_cell = map_scratch(&mut kernel, 0x4000);

    // kern.proc.all -> one kinfo_proc (648 bytes).
    write_u64_guest(&mut kernel, len_cell, 0x4000);
    let (_, state) = sysctl_name(&mut kernel, "kern.proc.all", buf, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, len_cell), KINFO_PROC_SIZE as u64);
    let kp = read_bytes_guest(&kernel, buf, KINFO_PROC_SIZE);
    assert_eq!(read_i32_guest(&kernel, buf + 40), 1234); // p_pid
    assert_eq!(read_i32_guest(&kernel, buf + 44), 0); // p_oppid
    assert_eq!(kp[36], SRUN as u8); // p_stat
    assert_eq!(read_u32_guest(&kernel, buf + 32), 0x4); // P_LP64
    assert!(kp[243..260].starts_with(b"myproc\0"));
    assert_eq!(read_i32_guest(&kernel, buf + 560), 77); // e_ppid
    assert_eq!(read_i32_guest(&kernel, buf + 564), 1234); // e_pgid
    assert_eq!(read_u32_guest(&kernel, buf + 392), kernel.uid); // p_ruid
    assert_eq!(read_u32_guest(&kernel, buf + 396), kernel.svuid); // p_svuid
    assert_eq!(read_u32_guest(&kernel, buf + 420), kernel.euid); // cr_uid

    // kern.proc.pid.<self> succeeds; foreign pid is ENOENT.
    write_u64_guest(&mut kernel, len_cell, 0x4000);
    let (_, state) = sysctl_name(&mut kernel, "kern.proc.pid.1234", buf, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf + 40), 1234);
    write_u64_guest(&mut kernel, len_cell, 0x4000);
    let (_, state) = sysctl_name(&mut kernel, "kern.proc.pid.999", buf, len_cell, 0, 0);
    assert_err(&state, ENOENT);

    // kern.proc.uid.<uid> matches effective/real uid; other uid is empty.
    let uid_name = format!("kern.proc.uid.{}", kernel.uid);
    write_u64_guest(&mut kernel, len_cell, 0x4000);
    let (_, state) = sysctl_name(&mut kernel, &uid_name, buf, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, len_cell), KINFO_PROC_SIZE as u64);
    write_u64_guest(&mut kernel, len_cell, 0x4000);
    let (_, state) = sysctl_name(&mut kernel, "kern.proc.uid.999", buf, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, len_cell), 0);
    let ruid_name = format!("kern.proc.ruid.{}", kernel.uid);
    write_u64_guest(&mut kernel, len_cell, 0x4000);
    let (_, state) = sysctl_name(&mut kernel, &ruid_name, buf, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, len_cell), KINFO_PROC_SIZE as u64);

    // kern.proc.pathname.
    write_u64_guest(&mut kernel, len_cell, 64);
    let (_, state) = sysctl_name(&mut kernel, "kern.proc.pathname", buf, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf, 12), b"/bin/myproc\0");

    // MIB forms [1,14,1,pid] / [1,14,0] agree.
    write_u64_guest(&mut kernel, len_cell, 0x4000);
    let (_, state) = sysctl_mib(&mut kernel, &[CTL_KERN, 14, 1, 1234], buf, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, len_cell), KINFO_PROC_SIZE as u64);

    // kern.procargs2: argc (1) + executable path + argv[0] + NULs.
    write_u64_guest(&mut kernel, len_cell, 0x4000);
    let (_, state) = sysctl_name(&mut kernel, "kern.procargs2", buf, len_cell, 0, 0);
    assert_ok(&state, 0);
    let args_len = read_u64_guest(&kernel, len_cell) as usize;
    assert!(args_len > 12);
    let args = read_bytes_guest(&kernel, buf, args_len);
    assert_eq!(i32::from_le_bytes(args[0..4].try_into().unwrap()), 1);
    let rest = &args[4..];
    let path_end = rest.iter().position(|&b| b == 0).unwrap();
    assert_eq!(&rest[..path_end], b"/bin/myproc");
    let after = &rest[path_end + 1..];
    assert!(after.windows(7).any(|w| w == b"myproc\0"));
    // MIB form with explicit pid works; foreign pid is ENOENT.
    write_u64_guest(&mut kernel, len_cell, 0x4000);
    let (_, state) = sysctl_mib(&mut kernel, &[CTL_KERN, 49, 1234], buf, len_cell, 0, 0);
    assert_ok(&state, 0);
    write_u64_guest(&mut kernel, len_cell, 0x4000);
    let (_, state) = sysctl_mib(&mut kernel, &[CTL_KERN, 49, 999], buf, len_cell, 0, 0);
    assert_err(&state, ENOENT);

    // amfi dev mode entry under CTL_KERN synthetic id.
    let (bytes, _) = sysctl_get(&mut kernel, "security.mac.amfi.developer_mode_status").unwrap();
    assert_eq!(bytes.len(), 4);
    let mib_dev = [CTL_KERN, KERN_MIB_AMFI_DEVELOPER_MODE];
    write_u64_guest(&mut kernel, len_cell, 4);
    let (_, state) = sysctl_mib(&mut kernel, &mib_dev, buf, len_cell, 0, 0);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), 0);
}

// ---------------------------------------------------------------------------
// Code signing
// ---------------------------------------------------------------------------

#[test]
fn csops_flags_blobs_identity_and_mutation_ops() {
    let mut kernel = Kernel::new();
    kernel.set_process(1234, 1, "/bin/ls");
    let buf = map_scratch(&mut kernel, 0x4000);

    // STATUS default.
    let state = csops(&mut kernel, 0, CS_OPS_STATUS, buf, 4);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), CS_VALID | CS_PLATFORM_BINARY);
    // Debug entitlement flips STATUS flags and entitlements plist.
    kernel.identity.set_debug_entitled(true);
    let state = csops(&mut kernel, 0, CS_OPS_STATUS, buf, 4);
    assert_ok(&state, 0);
    assert_eq!(
        read_u32_guest(&kernel, buf),
        CS_VALID | CS_PLATFORM_BINARY | eabi::CS_GET_TASK_ALLOW | eabi::CS_DEBUGGED
    );
    kernel.identity.set_debug_entitled(false);

    // PIDOFFSET, PIDPATH.
    let state = csops(&mut kernel, 0, CS_OPS_PIDOFFSET, buf, 8);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, buf), 0);
    write_guest(&mut kernel, buf, &[0xAA; 64]);
    let state = csops(&mut kernel, 0, eabi::CS_OPS_PIDPATH, buf, 64);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf, 8), b"/bin/ls\0");

    // CDHASH / CDHASH_WITH_INFO.
    let state = csops(&mut kernel, 0, CS_OPS_CDHASH, buf, 20);
    assert_ok(&state, 0);
    let hash = read_bytes_guest(&kernel, buf, 20);
    assert!(hash.iter().any(|&b| b != 0));
    let state = csops(&mut kernel, 0, CS_OPS_CDHASH, buf, 19);
    assert_err(&state, EINVAL);
    let state = csops(&mut kernel, 0, CS_OPS_CDHASH_WITH_INFO, buf, 21);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf, 20), hash);
    assert_eq!(read_bytes_guest(&kernel, buf + 20, 1), vec![0u8]);
    let state = csops(&mut kernel, 0, CS_OPS_CDHASH_WITH_INFO, buf, 20);
    assert_err(&state, EINVAL);

    // Entitlements blob: valid CS_GenericBlob with XML plist.
    write_guest(&mut kernel, buf, &[0u8; 512]);
    let state = csops(&mut kernel, 0, CS_OPS_ENTITLEMENTS_BLOB, buf, 512);
    assert_ok(&state, 0);
    let ent = read_bytes_guest(&kernel, buf, 512);
    assert_eq!(&ent[0..4], &[0xfa, 0xde, 0x71, 0x71]);
    let total = u32::from_be_bytes(ent[4..8].try_into().unwrap()) as usize;
    assert!(total > 8 && total <= 512);
    let payload = &ent[8..total];
    assert!(std::str::from_utf8(payload).unwrap().contains("<plist"));
    assert!(std::str::from_utf8(payload).unwrap().contains("<dict/>"));
    // Debug entitlements advertise get-task-allow.
    kernel.identity.set_debug_entitled(true);
    let state = csops(&mut kernel, 0, CS_OPS_ENTITLEMENTS_BLOB, buf, 512);
    assert_ok(&state, 0);
    let ent_dbg = read_bytes_guest(&kernel, buf, 512);
    let dbg_len = u32::from_be_bytes(ent_dbg[4..8].try_into().unwrap()) as usize;
    assert!(
        std::str::from_utf8(&ent_dbg[8..dbg_len])
            .unwrap()
            .contains("get-task-allow")
    );
    kernel.identity.set_debug_entitled(false);

    // Small buffers return ERANGE; <8 bytes and bad pointers.
    write_guest(&mut kernel, buf, &[0u8; 64]);
    let state = csops(&mut kernel, 0, CS_OPS_ENTITLEMENTS_BLOB, buf, 8);
    assert_err(&state, ERANGE);
    let hdr = read_bytes_guest(&kernel, buf, 8);
    assert_eq!(
        u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize,
        total
    );
    let state = csops(&mut kernel, 0, CS_OPS_ENTITLEMENTS_BLOB, buf, 4);
    assert_err(&state, ERANGE);
    let state = csops(&mut kernel, 0, CS_OPS_ENTITLEMENTS_BLOB, 0x10, 512);
    assert_err(&state, EFAULT);

    // DER entitlements stack flavour: intentionally no attached blob (zero
    // generic-blob header); see codesign.rs for why.
    write_guest(&mut kernel, buf, &[0u8; 64]);
    let state = csops(&mut kernel, 0, CS_OPS_DER_ENTITLEMENTS_BLOB, buf, 64);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf, 8), [0u8; 8]);

    // Embedded signature superblob wraps the entitlements blob.
    write_guest(&mut kernel, buf, &[0u8; 512]);
    let state = csops(&mut kernel, 0, CS_OPS_BLOB, buf, 512);
    assert_ok(&state, 0);
    let sig = read_bytes_guest(&kernel, buf, 512);
    assert_eq!(&sig[0..4], &[0xfa, 0xde, 0x0c, 0xc0]);
    let sig_len = u32::from_be_bytes(sig[4..8].try_into().unwrap()) as usize;
    assert_eq!(u32::from_be_bytes(sig[8..12].try_into().unwrap()), 1);
    assert!(sig_len > 8 + 8);
    assert_eq!(&sig[20..24], &[0xfa, 0xde, 0x71, 0x71]);

    // Identity and team id (8-byte pseudo header + NUL-terminated string).
    for (op, expected) in [
        (CS_OPS_IDENTITY, SYNTHETIC_SIGNING_ID),
        (CS_OPS_TEAMID, SYNTHETIC_TEAM_ID),
    ] {
        write_guest(&mut kernel, buf, &[0u8; 128]);
        let state = csops(&mut kernel, 0, op, buf, 128);
        assert_ok(&state, 0);
        let hdr = read_bytes_guest(&kernel, buf, 8);
        assert_eq!(&hdr[0..4], &[0, 0, 0, 0]);
        let total_id = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
        assert_eq!(total_id, 8 + expected.len() + 1);
        assert_eq!(
            read_bytes_guest(&kernel, buf + 8, expected.len()),
            expected.as_bytes()
        );
        assert_eq!(
            read_bytes_guest(&kernel, buf + 8 + expected.len() as u64, 1),
            vec![0]
        );
        // Short buffer writes the header and returns ERANGE.
        write_guest(&mut kernel, buf, &[0u8; 64]);
        let state = csops(&mut kernel, 0, op, buf, 8);
        assert_err(&state, ERANGE);
        assert_eq!(
            u32::from_be_bytes(read_bytes_guest(&kernel, buf + 4, 4).try_into().unwrap()) as usize,
            total_id
        );
        let state = csops(&mut kernel, 0, op, buf, 4);
        assert_err(&state, ERANGE);
    }

    // VALIDATION_CATEGORY.
    let state = csops(&mut kernel, 0, CS_OPS_VALIDATION_CATEGORY, buf, 4);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), 1);

    // Flag mutation operations.
    let state = csops(&mut kernel, 0, 0x8 /* CS_OPS_MARKRESTRICT */, 0, 0);
    assert_ok(&state, 0);
    let state = csops(&mut kernel, 0, 0x1 /* MARKINVALID */, 0, 0);
    assert_ok(&state, 0);
    let state = csops(&mut kernel, 0, CS_OPS_STATUS, buf, 4);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf) & CS_VALID, 0);
    // MARKHARD on invalid binary is EINVAL.
    let state = csops(&mut kernel, 0, 0x2 /* MARKHARD */, 0, 0);
    assert_err(&state, EINVAL);

    // Fresh kernel for SET_STATUS / CLEAR ops.
    let mut k2 = Kernel::new();
    let buf2 = map_scratch(&mut k2, 0x4000);
    write_u32_guest(
        &mut k2,
        buf2,
        eabi::CS_HARD | eabi::CS_RESTRICT | 0x8000_0000,
    );
    let state = csops(&mut k2, 0, CS_OPS_SET_STATUS, buf2, 4);
    assert_ok(&state, 0);
    let state = csops(&mut k2, 0, CS_OPS_STATUS, buf2, 4);
    assert_ok(&state, 0);
    let flags = read_u32_guest(&k2, buf2);
    assert_ne!(flags & eabi::CS_HARD, 0);
    assert_ne!(flags & eabi::CS_RESTRICT, 0);
    assert_eq!(flags & 0x8000_0000, 0);
    // SET_STATUS size/value validation.
    let state = csops(&mut k2, 0, CS_OPS_SET_STATUS, buf2, 3);
    assert_err(&state, ERANGE);
    let state = csops(&mut k2, 0, CS_OPS_SET_STATUS, 0x20, 4);
    assert_err(&state, EFAULT);
    // Clear installer / LV / platform / SIGPUP no-op.
    let state = csops(&mut k2, 0, 0xc /* CLEARINSTALLER */, 0, 0);
    assert_ok(&state, 0);
    let state = csops(&mut k2, 0, 0xf /* CLEAR_LV */, 0, 0);
    assert_ok(&state, 0);
    let state = csops(&mut k2, 0, 0xd /* CLEARPLATFORM */, 0, 0);
    assert_ok(&state, 0);
    let state = csops(&mut k2, 0, 0x13 /* SIGPUP */, 0, 0);
    assert_ok(&state, 0);
    let state = csops(&mut k2, 0, 99, 0, 0);
    assert_err(&state, ENOTSUP);
    assert_eq!(k2.unimplemented_syscalls().get("csops(ops=99)"), Some(&1));

    // Foreign pid is ESRCH; NULL status buffer is accepted.
    let state = csops(&mut k2, 999, CS_OPS_STATUS, buf2, 4);
    assert_err(&state, ESRCH);
    let state = csops(&mut k2, 0, CS_OPS_STATUS, 0, 0);
    assert_ok(&state, 0);
}

#[test]
fn csops_audittoken_validates_shared_token() {
    let mut kernel = Kernel::new();
    kernel.set_process(4242, 1, "/bin/sh");
    let buf = map_scratch(&mut kernel, 0x4000);
    let token = map_scratch(&mut kernel, 0x4000);

    // Token generated by the shared helper: [auid, euid, egid, ruid, rgid, pid, asid, version].
    let tbytes = kernel.identity.audit_token_bytes(
        kernel.pid,
        kernel.uid,
        kernel.euid,
        kernel.gid,
        kernel.egid,
    );
    assert_eq!(
        kernel
            .identity
            .audit_token(kernel.pid, kernel.uid, kernel.euid, kernel.gid, kernel.egid),
        [u32::MAX, 501, 20, 501, 20, 4242, 100_000, 1]
    );
    write_guest(&mut kernel, token, &tbytes);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS_AUDITTOKEN,
        &[4242, CS_OPS_ENTITLEMENTS_BLOB as u64, buf, 512, token],
    );
    assert_ok(&state, 0);
    assert_eq!(
        &read_bytes_guest(&kernel, buf, 4),
        &[0xfa, 0xde, 0x71, 0x71]
    );

    // Null token EINVAL, bad token EFAULT, foreign pid/version ESRCH.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS_AUDITTOKEN,
        &[4242, CS_OPS_STATUS as u64, buf, 4, 0],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS_AUDITTOKEN,
        &[4242, CS_OPS_STATUS as u64, buf, 4, 0x10],
    );
    assert_err(&state, EFAULT);
    let bad = map_scratch(&mut kernel, 0x4000);
    let mut bad_bytes = tbytes;
    bad_bytes[20..24].copy_from_slice(&999u32.to_le_bytes());
    write_guest(&mut kernel, bad, &bad_bytes);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS_AUDITTOKEN,
        &[4242, CS_OPS_STATUS as u64, buf, 4, bad],
    );
    assert_err(&state, ESRCH);
    let mut bad_ver = tbytes;
    bad_ver[28..32].copy_from_slice(&2u32.to_le_bytes());
    write_guest(&mut kernel, bad, &bad_ver);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_CSOPS_AUDITTOKEN,
        &[4242, CS_OPS_STATUS as u64, buf, 4, bad],
    );
    assert_err(&state, ESRCH);
}

// ---------------------------------------------------------------------------
// MAC policy calls and labels
// ---------------------------------------------------------------------------

#[test]
fn mac_syscall_policy_verdicts_and_label_calls() {
    let mut kernel = Kernel::new();
    kernel.set_process(1234, 1, "/bin/ls");
    let buf = map_scratch(&mut kernel, 0x4000);

    let sandbox = put_cstr(&mut kernel, b"Sandbox");
    let quarantine = put_cstr(&mut kernel, b"Quarantine");
    let amfi = put_cstr(&mut kernel, b"AMFI");
    let unknown = put_cstr(&mut kernel, b"OtherPolicy");

    for call in [0, 1, 2, 3, 99] {
        let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[sandbox, call, buf]);
        assert_ok(&state, 0);
    }
    for call in 80..=83 {
        let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[quarantine, call, buf]);
        assert_ok(&state, 0);
    }
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[quarantine, 84, buf]);
    assert_err(&state, ENOPOLICY);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 92, buf]);
    assert_err(&state, ENOPOLICY);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[unknown, 1, buf]);
    assert_err(&state, ENOPOLICY);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[0, 1, buf]);
    assert_err(&state, EFAULT);
    let longp = put_cstr(&mut kernel, &[b'X'; 80]);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[longp, 1, buf]);
    assert_err(&state, ENAMETOOLONG);

    // struct user_mac { uint64_t m_buflen; uint64_t m_string; }
    let mac = map_scratch(&mut kernel, 0x4000);
    let label = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, label, b"label-slot\0");
    write_u64_guest(&mut kernel, mac, 64);
    write_u64_guest(&mut kernel, mac + 8, label);

    // __mac_get_proc / __mac_set_proc.
    let (_, state) = call_bsd(&mut kernel, 386, &[mac]);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, label, 1), vec![0]);
    write_guest(&mut kernel, label, b"label-slot\0");
    let (_, state) = call_bsd(&mut kernel, 387, &[mac]);
    assert_ok(&state, 0);
    // Missing/zero struct fields.
    let (_, state) = call_bsd(&mut kernel, 386, &[0]);
    assert_err(&state, EFAULT);
    let bad_mac = map_scratch(&mut kernel, 0x4000);
    write_u64_guest(&mut kernel, bad_mac, 0);
    write_u64_guest(&mut kernel, bad_mac + 8, label);
    let (_, state) = call_bsd(&mut kernel, 386, &[bad_mac]);
    assert_err(&state, EINVAL);

    // __mac_get_pid (390): self/0 ok, foreign ESRCH.
    let (_, state) = call_bsd(&mut kernel, 390, &[1234, mac]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, 390, &[0, mac]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, 390, &[999, mac]);
    assert_err(&state, ESRCH);

    // __mac_get_file / __mac_set_file / link variants validate paths.
    let path = put_cstr(&mut kernel, b"/bin/ls");
    let (_, state) = call_bsd(&mut kernel, 382, &[path, mac]);
    assert_ok(&state, 0);
    write_guest(&mut kernel, label, b"label-slot\0");
    let (_, state) = call_bsd(&mut kernel, 383, &[path, mac]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, 384, &[path, mac]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, 385, &[path, mac]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, 382, &[0, mac]);
    assert_err(&state, EFAULT);

    // __mac_get_fd / __mac_set_fd: console fds 0..2 accepted, bad fd EBADF.
    let (_, state) = call_bsd(&mut kernel, 388, &[1, mac]);
    assert_ok(&state, 0);
    write_guest(&mut kernel, label, b"label-slot\0");
    let (_, state) = call_bsd(&mut kernel, 389, &[2, mac]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, 388, &[42, mac]);
    assert_err(&state, EBADF);
    let (_, state) = call_bsd(&mut kernel, 388, &[-1i64 as u64, mac]);
    assert_err(&state, EBADF);

    // __mac_get_mount / __mac_mount / __mac_getfsstat.
    let (_, state) = call_bsd(&mut kernel, 425, &[path, mac]);
    assert_ok(&state, 0);
    write_guest(&mut kernel, label, b"label-slot\0");
    let (_, state) = call_bsd(&mut kernel, 424, &[path, path, 0, 0, mac]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, 426, &[0, 0, 0, 0, 0]);
    assert_ok(&state, 0);
}

#[test]
fn amfi_mac_syscall_ops_and_argument_validation() {
    let mut kernel = Kernel::new();
    kernel.set_process(1234, 1, "/bin/ls");
    let amfi = put_cstr(&mut kernel, b"AMFI");
    let arg = map_scratch(&mut kernel, 0x4000);
    let out = map_scratch(&mut kernel, 0x4000);
    let data = map_scratch(&mut kernel, 0x4000);

    // Call 90: _amfi_check_dyld_policy_self({options, out_ptr}). Reports 0
    // policy on success; rejects null/unmapped arguments and output slots.
    write_u64_guest(&mut kernel, arg, 0x1234);
    write_u64_guest(&mut kernel, arg + 8, out);
    write_u64_guest(&mut kernel, out, 0xdead);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 90, arg]);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, out), 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 90, 0]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 90, u64::MAX]);
    assert_err(&state, EFAULT);
    write_u64_guest(&mut kernel, arg + 8, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 90, arg]);
    assert_err(&state, EFAULT);
    write_u64_guest(&mut kernel, arg + 8, u64::MAX);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 90, arg]);
    assert_err(&state, EFAULT);

    // Call 91: _amfi_check_dyld_policy_for_pid({options, out_ptr, pid}).
    write_guest(&mut kernel, arg, &[0u8; 24]);
    write_u64_guest(&mut kernel, arg, 0x55);
    write_u64_guest(&mut kernel, arg + 8, out);
    write_u32_guest(&mut kernel, arg + 16, 999);
    write_u64_guest(&mut kernel, out, 0xdead);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 91, arg]);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, out), 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 91, 0]);
    assert_err(&state, EFAULT);
    write_u64_guest(&mut kernel, arg + 8, u64::MAX);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 91, arg]);
    assert_err(&state, EFAULT);

    // Call 95: cdhash trust-cache query. Empty trust cache reports not found
    // (0) and validates length 20..=64 and the cdhash buffer.
    write_guest(&mut kernel, data, &[0x42; 64]);
    write_u64_guest(&mut kernel, arg, data);
    write_u32_guest(&mut kernel, arg + 8, 20);
    write_u32_guest(&mut kernel, arg + 12, 0);
    write_u64_guest(&mut kernel, arg + 16, 0xdead);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 95, arg]);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, arg + 16), 0);
    write_u32_guest(&mut kernel, arg + 8, 64);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 95, arg]);
    assert_ok(&state, 0);
    for bad_len in [0u32, 19, 65] {
        write_u32_guest(&mut kernel, arg + 8, bad_len);
        let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 95, arg]);
        assert_err(&state, EINVAL);
    }
    write_u32_guest(&mut kernel, arg + 8, 20);
    write_u64_guest(&mut kernel, arg, u64::MAX);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 95, arg]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 95, 0]);
    assert_err(&state, EFAULT);

    // Call 96: bootarg state out-pointer writes zero.
    write_u64_guest(&mut kernel, out, 0xdead);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 96, out]);
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, out), 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 96, 0]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 96, u64::MAX]);
    assert_err(&state, EFAULT);

    // Calls 97/98: local signing key getters zero the requested fixed-size
    // buffer (the wrapper treats an all-zero buffer as ENOENT/no key).
    write_guest(&mut kernel, data, &[0x5a; 0x91]);
    write_u64_guest(&mut kernel, arg, data);
    write_u64_guest(&mut kernel, arg + 8, 0x91);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 97, arg]);
    assert_ok(&state, 0);
    assert!(
        read_bytes_guest(&kernel, data, 0x91)
            .iter()
            .all(|&b| b == 0)
    );
    write_u64_guest(&mut kernel, arg + 8, 0x90);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 97, arg]);
    assert_err(&state, EINVAL);
    write_u64_guest(&mut kernel, arg + 8, 0x91);
    write_u64_guest(&mut kernel, arg, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 97, arg]);
    assert_err(&state, EFAULT);
    write_u64_guest(&mut kernel, arg, u64::MAX);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 97, arg]);
    assert_err(&state, EFAULT);

    write_guest(&mut kernel, data, &[0x5a; 0x61]);
    write_u64_guest(&mut kernel, arg, data);
    write_u64_guest(&mut kernel, arg + 8, 0x61);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 98, arg]);
    assert_ok(&state, 0);
    assert!(
        read_bytes_guest(&kernel, data, 0x61)
            .iter()
            .all(|&b| b == 0)
    );
    write_u64_guest(&mut kernel, arg + 8, 0x61 + 1);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 98, arg]);
    assert_err(&state, EINVAL);

    // Call 99: set local signing public key validates {key, 0x61}.
    write_guest(&mut kernel, data, &[0x33; 0x61]);
    write_u64_guest(&mut kernel, arg, data);
    write_u64_guest(&mut kernel, arg + 8, 0x61);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 99, arg]);
    assert_ok(&state, 0);
    write_u64_guest(&mut kernel, arg + 8, 0x60);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 99, arg]);
    assert_err(&state, EINVAL);
    write_u64_guest(&mut kernel, arg + 8, 0x61);
    write_u64_guest(&mut kernel, arg, u64::MAX);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 99, arg]);
    assert_err(&state, EFAULT);

    // Call 100: authorize local signing with length validates {blob, 20..=64}.
    write_guest(&mut kernel, data, &[0x44; 64]);
    write_u64_guest(&mut kernel, arg, data);
    write_u32_guest(&mut kernel, arg + 8, 20);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 100, arg]);
    assert_ok(&state, 0);
    for bad_len in [0u32, 19, 65] {
        write_u32_guest(&mut kernel, arg + 8, bad_len);
        let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 100, arg]);
        assert_err(&state, EINVAL);
    }
    write_u32_guest(&mut kernel, arg + 8, 20);
    write_u64_guest(&mut kernel, arg, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 100, arg]);
    assert_err(&state, EFAULT);

    // Calls 101/105: trust-cache load/unload validate the argument block.
    write_guest(&mut kernel, arg, &[0u8; 0x38]);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 101, arg]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 101, 0]);
    assert_err(&state, EFAULT);
    write_u64_guest(&mut kernel, arg, 0x4141);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 105, arg]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 105, 0]);
    assert_err(&state, EFAULT);

    // Call 102: launch-constraint match reports no match (ENOENT) through the
    // status pointer at arg+0x30 and returns syscall success.
    write_guest(&mut kernel, arg, &[0u8; 0x38]);
    write_u64_guest(&mut kernel, arg + 0x30, out);
    write_u32_guest(&mut kernel, out, 5);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 102, arg]);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, out), ENOENT as u32);
    write_u64_guest(&mut kernel, arg + 0x30, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 102, arg]);
    assert_err(&state, EFAULT);
    write_u64_guest(&mut kernel, arg + 0x30, u64::MAX);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 102, arg]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 102, 0]);
    assert_err(&state, EFAULT);

    // Calls 103/104: restricted execution mode is reported unsupported, not
    // ENOPOLICY (the status wrapper maps any error to false/disabled).
    for call in [103, 104] {
        let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, call, 0]);
        assert_err(&state, ENOTSUP);
    }

    // Other AMFI call numbers are genuinely unknown and still yield ENOPOLICY.
    for call in [92, 93, 94, 106, 1000] {
        let (_, state) = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, call, arg]);
        assert_err(&state, ENOPOLICY);
    }
}

// ---------------------------------------------------------------------------
// task_for_pid policy
// ---------------------------------------------------------------------------

#[test]
fn task_for_pid_policy_requires_debug_entitlement() {
    let mut kernel = Kernel::new();
    kernel.set_process(1234, 1, "/bin/ls");
    let out = map_scratch(&mut kernel, 0x4000);
    write_u32_guest(&mut kernel, out, 0xdead);

    // Default (no debug entitlement): Mach trap writes 0 and returns KERN_FAILURE.
    let (_, state) = call_mach(&mut kernel, 45, &[TASK_SELF_PORT as u64, 1234, out]);
    assert_eq!(state.x[0], KERN_FAILURE);
    assert!(!state.carry());
    assert_eq!(read_u32_guest(&kernel, out), 0);
    // task_name_for_pid (-44) permits a name-only task port for self even
    // without the debug entitlement (matching XNU), while non-self targets
    // still follow the TFP policy.
    write_u32_guest(&mut kernel, out, 0xdead);
    let (_, state) = call_mach(&mut kernel, 44, &[TASK_SELF_PORT as u64, 1234, out]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, out), TASK_SELF_PORT);
    write_u32_guest(&mut kernel, out, 0xdead);
    let (_, state) = call_mach(&mut kernel, 44, &[TASK_SELF_PORT as u64, 999, out]);
    assert_eq!(state.x[0], KERN_FAILURE);
    assert_eq!(read_u32_guest(&kernel, out), 0);
    // BSD task_inspect_for_pid (538) / task_read_for_pid (539): EPERM, port 0.
    write_u32_guest(&mut kernel, out, 0xdead);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_TASK_INSPECT_FOR_PID,
        &[TASK_SELF_PORT as u64, 1234, out],
    );
    assert_err(&state, EPERM);
    assert_eq!(read_u32_guest(&kernel, out), 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_TASK_READ_FOR_PID,
        &[TASK_SELF_PORT as u64, 1234, out],
    );
    assert_err(&state, EPERM);

    // With debug entitlement: success and TASK_SELF_PORT copied out.
    kernel.identity.set_debug_entitled(true);
    write_u32_guest(&mut kernel, out, 0);
    let (_, state) = call_mach(&mut kernel, 45, &[TASK_SELF_PORT as u64, 1234, out]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, out), TASK_SELF_PORT);
    write_u32_guest(&mut kernel, out, 0);
    let (_, state) = call_mach(&mut kernel, 44, &[TASK_SELF_PORT as u64, 1234, out]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, out), TASK_SELF_PORT);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_TASK_INSPECT_FOR_PID,
        &[TASK_SELF_PORT as u64, 1234, out],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, out), TASK_SELF_PORT);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_TASK_READ_FOR_PID,
        &[TASK_SELF_PORT as u64, 1234, out],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, out), TASK_SELF_PORT);

    // Bad target port / pid 0 / unknown pid / null out pointer.
    let (_, state) = call_mach(&mut kernel, 45, &[0x9999, 1234, out]);
    assert_eq!(state.x[0], KERN_FAILURE);
    let (_, state) = call_mach(&mut kernel, 45, &[TASK_SELF_PORT as u64, 0, out]);
    assert_eq!(state.x[0], KERN_FAILURE);
    let (_, state) = call_mach(&mut kernel, 45, &[TASK_SELF_PORT as u64, 999, out]);
    assert_eq!(state.x[0], KERN_FAILURE);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_TASK_INSPECT_FOR_PID,
        &[TASK_SELF_PORT as u64, 1234, 0],
    );
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_TASK_INSPECT_FOR_PID,
        &[TASK_SELF_PORT as u64, 0, out],
    );
    assert_err(&state, EPERM);

    // kern.tfp.policy = DENY overrides the debug entitlement.
    let write_buf = map_scratch(&mut kernel, 0x4000);
    write_u32_guest(&mut kernel, write_buf, 0);
    let len_cell = map_scratch(&mut kernel, 0x4000);
    let (_, state) = sysctl_name(&mut kernel, "kern.tfp.policy", 0, 0, write_buf, 0);
    assert_err(&state, EPERM);
    let mib_write = [CTL_KERN, 61, 1];
    let (_, state) = sysctl_mib(&mut kernel, &mib_write, 0, 0, write_buf, 4);
    assert_ok(&state, 0);
    assert_eq!(sysctl_get_i32(&mut kernel, "kern.tfp.policy"), 0);
    let (_, state) = call_mach(&mut kernel, 45, &[TASK_SELF_PORT as u64, 1234, out]);
    assert_eq!(state.x[0], KERN_FAILURE);
    // Invalid policy value EINVAL; restore DEFAULT (2).
    write_u32_guest(&mut kernel, write_buf, 7);
    let (_, state) = sysctl_mib(&mut kernel, &mib_write, 0, 0, write_buf, 4);
    assert_err(&state, EINVAL);
    write_u32_guest(&mut kernel, write_buf, 2);
    let (_, state) = sysctl_mib(&mut kernel, &mib_write, 0, 0, write_buf, 4);
    assert_ok(&state, 0);
    let (_, state) = call_mach(&mut kernel, 45, &[TASK_SELF_PORT as u64, 1234, out]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    let _ = len_cell;
}

// ---------------------------------------------------------------------------
// Audit sessions / tokens / settid / identitysvc
// ---------------------------------------------------------------------------

#[test]
fn audit_tokens_sessions_audit_calls_and_settid() {
    let mut kernel = Kernel::new();
    kernel.set_process(2000, 1, "/bin/audit");
    let buf = map_scratch(&mut kernel, 0x4000);
    let len = map_scratch(&mut kernel, 0x4000);

    // Shared audit token helper.
    assert_eq!(
        kernel
            .identity
            .audit_token(kernel.pid, kernel.uid, kernel.euid, kernel.gid, kernel.egid),
        [
            u32::MAX,
            kernel.euid,
            kernel.egid,
            kernel.uid,
            kernel.gid,
            2000,
            100_000,
            1
        ]
    );

    // Default audit session and personas/coalitions pre-exist.
    assert!(kernel.identity.audit_sessions.contains_key(&100_000));
    assert!(kernel.identity.personas.contains_key(&DEFAULT_PERSONA_ID));
    assert!(
        kernel
            .identity
            .personas
            .contains_key(&SYSTEM_PROXY_PERSONA_ID)
    );
    assert_eq!(
        kernel.identity.personas[&SYSTEM_PROXY_PERSONA_ID].persona_type,
        PERSONA_SYSTEM_PROXY
    );
    assert!(
        kernel
            .identity
            .coalitions
            .contains_key(&KERNEL_COALITION_ID)
    );
    assert!(
        kernel
            .identity
            .coalitions
            .contains_key(&DEFAULT_COALITION_ID)
    );

    // getaudit_addr: 48 bytes layout.
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_GETAUDIT_ADDR, &[buf, 48]);
    assert_ok(&state, 0);
    let aia = read_bytes_guest(&kernel, buf, 48);
    assert_eq!(u32::from_le_bytes(aia[0..4].try_into().unwrap()), u32::MAX);
    assert_eq!(u32::from_le_bytes(aia[16..20].try_into().unwrap()), AU_IPV4);
    assert_eq!(i32::from_le_bytes(aia[36..40].try_into().unwrap()), 100_000);
    assert_eq!(u64::from_le_bytes(aia[40..48].try_into().unwrap()), 0);
    // Partial length writes prefix; zero length EINVAL; null EFAULT.
    write_guest(&mut kernel, buf, &[0xAA; 48]);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_GETAUDIT_ADDR, &[buf, 20]);
    assert_ok(&state, 0);
    assert_eq!(&read_bytes_guest(&kernel, buf, 4), &u32::MAX.to_le_bytes());
    assert_eq!(read_bytes_guest(&kernel, buf + 20, 4), vec![0xAA; 4]);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_GETAUDIT_ADDR, &[buf, 0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_GETAUDIT_ADDR, &[0, 48]);
    assert_err(&state, EFAULT);

    // setaudit_addr requires root.
    write_guest(&mut kernel, buf, &aia);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_SETAUDIT_ADDR, &[buf, 48]);
    assert_err(&state, EPERM);
    kernel.euid = 0;
    kernel.uid = 0;
    let mut new_aia = aia.clone();
    new_aia[0..4].copy_from_slice(&501u32.to_le_bytes());
    new_aia[16..20].copy_from_slice(&AU_IPV4.to_le_bytes());
    new_aia[36..40].copy_from_slice(&(-1i32).to_le_bytes()); // assign ASID
    new_aia[40..48].copy_from_slice(&0x4000u64.to_le_bytes());
    write_guest(&mut kernel, buf, &new_aia);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_SETAUDIT_ADDR, &[buf, 48]);
    assert_ok(&state, 0);
    assert_ne!(kernel.identity.audit_asid, 100_000);
    assert_eq!(kernel.identity.audit_auid, 501);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_GETAUDIT_ADDR, &[len, 48]);
    assert_ok(&state, 0);
    let got = read_bytes_guest(&kernel, len, 48);
    assert_eq!(u32::from_le_bytes(got[0..4].try_into().unwrap()), 501);
    assert_eq!(u64::from_le_bytes(got[40..48].try_into().unwrap()), 0x4000);
    // Invalid terminal type EINVAL.
    let mut bad_aia = aia;
    bad_aia[16..20].copy_from_slice(&99u32.to_le_bytes());
    write_guest(&mut kernel, buf, &bad_aia);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_SETAUDIT_ADDR, &[buf, 48]);
    assert_err(&state, EINVAL);

    // audit_session_self / port / join round-trip.
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDIT_SESSION_SELF, &[]);
    assert!(!state.carry());
    let port = state.x[0] as u32;
    assert_ne!(port, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDIT_SESSION_SELF, &[]);
    assert_eq!(state.x[0] as u32, port);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_AUDIT_SESSION_PORT,
        &[(-1i64) as u64, len],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, len), port);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDIT_SESSION_JOIN, &[port as u64]);
    assert_ok(&state, kernel.identity.audit_asid as u64);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDIT_SESSION_JOIN, &[0x7777]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDIT_SESSION_PORT, &[999_999, len]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_AUDIT_SESSION_PORT,
        &[(-1i64) as u64, 0],
    );
    assert_err(&state, EFAULT);

    // audit(350), auditon(351), auditctl(359): validation and privilege.
    let rec = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, rec, &[0u8; 32]);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDIT, &[rec, 16]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDIT, &[rec, 0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_AUDIT,
        &[rec, (eabi::MAX_AUDIT_RECORD_SIZE + 1) as u64],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDIT, &[0x10, 16]);
    assert_err(&state, EFAULT);
    kernel.euid = 501;
    kernel.uid = 501;
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDIT, &[rec, 16]);
    assert_err(&state, EPERM);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDITON, &[1, rec, 8]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDITON, &[1, rec, 0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDITON, &[1, 0x10, 8]);
    assert_err(&state, EFAULT);
    let path = put_cstr(&mut kernel, b"/var/audit/current");
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDITCTL, &[path]);
    assert_err(&state, EPERM);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDITCTL, &[0]);
    assert_err(&state, EINVAL);
    kernel.euid = 0;
    kernel.uid = 0;
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDIT, &[rec, 16]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_AUDITCTL, &[path]);
    assert_ok(&state, 0);

    // settid/gettid/settid_with_pid.
    kernel.euid = 501;
    kernel.uid = 501;
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_SETTID, &[501, 20]);
    assert_err(&state, EPERM);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_GETTID, &[buf, len]);
    assert_err(&state, ESRCH);
    kernel.euid = 0;
    let out_uid = map_scratch(&mut kernel, 0x4000);
    let out_gid = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_SETTID, &[600, 70]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_GETTID, &[out_uid, out_gid]);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, out_uid), 600);
    assert_eq!(read_u32_guest(&kernel, out_gid), 70);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_GETTID, &[0, out_gid]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_SETTID_WITH_PID, &[2000, 1]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_GETTID, &[out_uid, out_gid]);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, out_uid), 0);
    assert_eq!(read_u32_guest(&kernel, out_gid), 20);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_SETTID_WITH_PID, &[2000, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_GETTID, &[out_uid, out_gid]);
    assert_err(&state, ESRCH);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_SETTID_WITH_PID, &[0, 1]);
    assert_err(&state, ESRCH);

    // identitysvc (resolution daemon stub): root only.
    kernel.euid = 501;
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_IDENTITYSVC, &[0, 0]);
    assert_err(&state, EPERM);
    kernel.euid = 0;
    let sizes = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_IDENTITYSVC, &[0, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_IDENTITYSVC, &[8, sizes]);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, sizes), 100);
    assert_eq!(read_u32_guest(&kernel, sizes + 4), 100);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_IDENTITYSVC, &[16, sizes]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_IDENTITYSVC, &[16, 0x10]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_IDENTITYSVC, &[32, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_IDENTITYSVC, &[99, 0]);
    assert_err(&state, EPERM);
}

// ---------------------------------------------------------------------------
// Persona
// ---------------------------------------------------------------------------

#[test]
fn persona_table_operations() {
    let mut kernel = Kernel::new();
    kernel.set_process(3000, 1, "/bin/persona");
    let id_cell = map_scratch(&mut kernel, 0x4000);
    let info_buf = map_scratch(&mut kernel, 0x4000);
    let len_cell = map_scratch(&mut kernel, 0x4000);
    let path_buf = map_scratch(&mut kernel, 0x4000);

    // GET returns the pre-existing default persona.
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_GET as u64, 0, 0, id_cell, 0, 0],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, id_cell), DEFAULT_PERSONA_ID);
    // Bad id pointer EFAULT.
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_GET as u64, 0, 0, 0, 0, 0],
    );
    assert_err(&state, EFAULT);

    // INFO writes the 348-byte kpersona_info v2 structure.
    write_u32_guest(&mut kernel, id_cell, 0); // 0 = current persona
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_INFO as u64, 0, info_buf, id_cell, 0, 0],
    );
    assert_ok(&state, 0);
    let info = read_bytes_guest(&kernel, info_buf, PERSONA_INFO_SIZE);
    assert_eq!(
        u32::from_le_bytes(
            info[PERSONA_INFO_OFF_VERSION..PERSONA_INFO_OFF_VERSION + 4]
                .try_into()
                .unwrap()
        ),
        PERSONA_INFO_VERSION
    );
    assert_eq!(
        u32::from_le_bytes(
            info[PERSONA_INFO_OFF_ID..PERSONA_INFO_OFF_ID + 4]
                .try_into()
                .unwrap()
        ),
        DEFAULT_PERSONA_ID
    );
    assert_eq!(
        i32::from_le_bytes(
            info[PERSONA_INFO_OFF_TYPE..PERSONA_INFO_OFF_TYPE + 4]
                .try_into()
                .unwrap()
        ),
        PERSONA_DEFAULT
    );
    assert_eq!(
        u32::from_le_bytes(
            info[PERSONA_INFO_OFF_UID..PERSONA_INFO_OFF_UID + 4]
                .try_into()
                .unwrap()
        ),
        501
    );
    assert!(info[PERSONA_INFO_OFF_NAME..].starts_with(b"default\0"));
    // Unknown persona id ESRCH; bad buffers EFAULT.
    write_u32_guest(&mut kernel, id_cell, 424242);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_INFO as u64, 0, info_buf, id_cell, 0, 0],
    );
    assert_err(&state, ESRCH);
    write_u32_guest(&mut kernel, id_cell, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_INFO as u64, 0, 0x10, id_cell, 0, 0],
    );
    assert_err(&state, EFAULT);

    // PIDINFO: own pid works, foreign EPERM.
    write_u32_guest(&mut kernel, id_cell, 3000);
    write_guest(&mut kernel, info_buf, &[0u8; PERSONA_INFO_SIZE]);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_PIDINFO as u64, 0, info_buf, id_cell, 0, 0],
    );
    assert_ok(&state, 0);
    assert_eq!(
        u32::from_le_bytes(read_bytes_guest(&kernel, info_buf, 4).try_into().unwrap()),
        PERSONA_INFO_VERSION
    );
    write_u32_guest(&mut kernel, id_cell, 9999);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_PIDINFO as u64, 0, info_buf, id_cell, 0, 0],
    );
    assert_err(&state, EPERM);

    // GETPATH for current/default and system-proxy persona.
    write_u32_guest(&mut kernel, id_cell, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_GETPATH as u64, 0, 0, id_cell, 0, path_buf],
    );
    assert_ok(&state, 0);
    assert!(read_bytes_guest(&kernel, path_buf, 32).starts_with(b"/private/var/folders/"));
    write_u32_guest(&mut kernel, id_cell, SYSTEM_PROXY_PERSONA_ID);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_GETPATH as u64, 0, 0, id_cell, 0, path_buf],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_GETPATH as u64, 0, 0, id_cell, 0, 0],
    );
    assert_err(&state, EINVAL);

    // FIND by name; idlen is a pointer to size_t (input cap, output total).
    let find_info = persona_info_bytes("systemproxy", 0, 0, 0);
    write_guest(&mut kernel, info_buf, &find_info);
    write_u64_guest(&mut kernel, len_cell, 0);
    let ids_buf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_FIND as u64, 0, info_buf, ids_buf, len_cell, 0],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, len_cell), 1);
    write_u64_guest(&mut kernel, len_cell, 4);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_FIND as u64, 0, info_buf, ids_buf, len_cell, 0],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, len_cell), 1);
    assert_eq!(read_u32_guest(&kernel, ids_buf), SYSTEM_PROXY_PERSONA_ID);
    // FIND_BY_TYPE: default type.
    let type_info = persona_info_bytes("", PERSONA_DEFAULT, 0, 0);
    write_guest(&mut kernel, info_buf, &type_info);
    write_u64_guest(&mut kernel, len_cell, 4);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[
            PERSONA_OP_FIND_BY_TYPE as u64,
            0,
            info_buf,
            ids_buf,
            len_cell,
            0,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, len_cell), 1);
    assert_eq!(read_u32_guest(&kernel, ids_buf), DEFAULT_PERSONA_ID);

    // ALLOC creates a new persona; INFO/DEALLOC reflect the shared table.
    let alloc_info = persona_info_bytes("work", PERSONA_MANAGED, 600, 60);
    write_guest(&mut kernel, info_buf, &alloc_info);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_ALLOC as u64, 0, info_buf, id_cell, 0, 0],
    );
    assert_ok(&state, 0);
    let new_id = read_u32_guest(&kernel, id_cell);
    assert_eq!(new_id, SYSTEM_PROXY_PERSONA_ID + 1);
    assert!(kernel.identity.personas.contains_key(&new_id));
    write_u32_guest(&mut kernel, id_cell, new_id);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_INFO as u64, 0, info_buf, id_cell, 0, 0],
    );
    assert_ok(&state, 0);
    assert_eq!(
        &read_bytes_guest(&kernel, info_buf + PERSONA_INFO_OFF_NAME as u64, 5),
        b"work\0"
    );
    assert_eq!(
        i32::from_le_bytes(
            read_bytes_guest(&kernel, info_buf + 8, 4)
                .try_into()
                .unwrap()
        ),
        PERSONA_MANAGED
    );
    // Invalid type and bad info pointer.
    let bad_info = persona_info_bytes("bad", 99, 1, 1);
    write_guest(&mut kernel, info_buf, &bad_info);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_ALLOC as u64, 0, info_buf, id_cell, 0, 0],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_ALLOC as u64, 0, 0, id_cell, 0, 0],
    );
    assert_err(&state, EINVAL);
    // PALLOC stores path.
    let pall_info = persona_info_bytes("persisted", PERSONA_GUEST, 700, 70);
    write_guest(&mut kernel, info_buf, &pall_info);
    let new_path = put_cstr(&mut kernel, b"/private/var/folders/zz/persisted");
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_PALLOC as u64, 0, info_buf, id_cell, 0, new_path],
    );
    assert_ok(&state, 0);
    let p_id = read_u32_guest(&kernel, id_cell);
    assert_eq!(
        kernel.identity.personas[&p_id].path.as_deref(),
        Some("/private/var/folders/zz/persisted")
    );
    // DEALLOC removes; double dealloc ESRCH.
    write_u32_guest(&mut kernel, id_cell, new_id);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_DEALLOC as u64, 0, 0, id_cell, 0, 0],
    );
    assert_ok(&state, 0);
    assert!(!kernel.identity.personas.contains_key(&new_id));
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_DEALLOC as u64, 0, 0, id_cell, 0, 0],
    );
    assert_err(&state, ESRCH);
    // Unknown operation ENOSYS; bad idlen pointer EFAULT.
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_PERSONA, &[77, 0, 0, 0, 0, 0]);
    assert_err(&state, ENOSYS);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PERSONA,
        &[PERSONA_OP_FIND as u64, 0, 0, ids_buf, 0x10, 0],
    );
    assert_err(&state, EFAULT);
}

// ---------------------------------------------------------------------------
// Coalitions
// ---------------------------------------------------------------------------

#[test]
fn coalition_table_create_info_terminate_reap_and_policy() {
    let mut kernel = Kernel::new();
    kernel.set_process(4000, 1, "/bin/coalition");
    let cid_cell = map_scratch(&mut kernel, 0x4000);
    let cid_cell2 = map_scratch(&mut kernel, 0x4000);
    let buf = map_scratch(&mut kernel, 0x4000);
    let size_cell = map_scratch(&mut kernel, 0x4000);

    // CREATE (JETSAM type = 1 << 4).
    let flags = COALITION_TYPE_JETSAM << 4;
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION,
        &[COALITION_OP_CREATE as u64, cid_cell, flags as u64],
    );
    assert_ok(&state, 0);
    let cid = read_u64_guest(&kernel, cid_cell);
    assert_eq!(cid, DEFAULT_COALITION_ID + 1);
    let rec = kernel
        .identity
        .coalitions
        .get(&cid)
        .expect("created coalition");
    assert_eq!(rec.coalition_type, COALITION_TYPE_JETSAM);
    // Invalid flags/type.
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION,
        &[COALITION_OP_CREATE as u64, cid_cell2, 0x8000],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION,
        &[COALITION_OP_CREATE as u64, cid_cell2, 0x50],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION,
        &[COALITION_OP_CREATE as u64, 0, flags as u64],
    );
    assert_err(&state, EFAULT);

    // RESOURCE_USAGE flavor writes 360 bytes with qos len 7 and footprint.
    write_u64_guest(&mut kernel, cid_cell, cid);
    write_u64_guest(&mut kernel, size_cell, 360);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION_INFO,
        &[
            COALITION_INFO_RESOURCE_USAGE as u64,
            cid_cell,
            buf,
            size_cell,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, buf + 184), 7);
    assert_eq!(
        read_u64_guest(&kernel, buf + 320),
        kernel.memory.total_mapped_bytes()
    );
    // Short buffer copies prefix.
    write_u64_guest(&mut kernel, size_cell, 16);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION_INFO,
        &[
            COALITION_INFO_RESOURCE_USAGE as u64,
            cid_cell,
            buf,
            size_cell,
        ],
    );
    assert_ok(&state, 0);

    // GET_DEBUG_INFO writes id at offset 0.
    write_u64_guest(&mut kernel, size_cell, 32);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION_INFO,
        &[
            COALITION_INFO_GET_DEBUG_INFO as u64,
            cid_cell,
            buf,
            size_cell,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, buf), cid);

    // SET_NAME and SET_EFFICIENCY.
    let name = put_cstr(&mut kernel, b"mycoalition");
    write_u64_guest(&mut kernel, size_cell, 12);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION_INFO,
        &[COALITION_INFO_SET_NAME as u64, cid_cell, name, size_cell],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.identity.coalitions[&cid].name, "mycoalition");
    let eff = map_scratch(&mut kernel, 0x4000);
    write_u64_guest(&mut kernel, eff, 1);
    write_u64_guest(&mut kernel, size_cell, 8);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION_INFO,
        &[
            COALITION_INFO_SET_EFFICIENCY as u64,
            cid_cell,
            eff,
            size_cell,
        ],
    );
    assert_err(&state, ENOTSUP);
    write_u64_guest(&mut kernel, eff, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION_INFO,
        &[
            COALITION_INFO_SET_EFFICIENCY as u64,
            cid_cell,
            eff,
            size_cell,
        ],
    );
    assert_err(&state, EINVAL);

    // Unknown coalition / flavor.
    write_u64_guest(&mut kernel, cid_cell2, 999_999);
    write_u64_guest(&mut kernel, size_cell, 32);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION_INFO,
        &[
            COALITION_INFO_RESOURCE_USAGE as u64,
            cid_cell2,
            buf,
            size_cell,
        ],
    );
    assert_err(&state, ESRCH);
    write_u64_guest(&mut kernel, size_cell, 32);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION_INFO,
        &[99, cid_cell, buf, size_cell],
    );
    assert_err(&state, EINVAL);

    // coalition_policy_set/get on the shared record.
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_COALITION_POLICY_SET, &[cid, 3, 42]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_COALITION_POLICY_GET, &[cid, 3]);
    assert_ok(&state, 42);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_COALITION_POLICY_GET, &[cid, 4]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_COALITION_POLICY_GET, &[999_999, 1]);
    assert_err(&state, ESRCH);

    // TERMINATE then REAP; double reap ESRCH.
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION,
        &[COALITION_OP_TERMINATE as u64, cid_cell, 0],
    );
    assert_ok(&state, 0);
    assert!(kernel.identity.coalitions[&cid].terminated);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION,
        &[COALITION_OP_REAP as u64, cid_cell, 0],
    );
    assert_ok(&state, 0);
    assert!(!kernel.identity.coalitions.contains_key(&cid));
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION,
        &[COALITION_OP_REAP as u64, cid_cell, 0],
    );
    assert_err(&state, ESRCH);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION,
        &[COALITION_OP_TERMINATE as u64, cid_cell, 0],
    );
    assert_err(&state, ESRCH);
    // Reap of un-terminated default coalition EBUSY.
    write_u64_guest(&mut kernel, cid_cell, DEFAULT_COALITION_ID);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION,
        &[COALITION_OP_REAP as u64, cid_cell, 0],
    );
    assert_err(&state, EBUSY);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_COALITION, &[99, cid_cell, 0]);
    assert_err(&state, ENOSYS);

    // coalition_ledger: root only, needs valid buffer; success otherwise.
    let ledger_buf = map_scratch(&mut kernel, 0x4000);
    write_u64_guest(&mut kernel, ledger_buf, 0);
    write_u64_guest(&mut kernel, cid_cell, DEFAULT_COALITION_ID);
    write_u64_guest(&mut kernel, size_cell, 8);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION_LEDGER,
        &[1, cid_cell, ledger_buf, size_cell],
    );
    assert_err(&state, EPERM);
    kernel.euid = 0;
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION_LEDGER,
        &[1, cid_cell, ledger_buf, size_cell],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_COALITION_LEDGER,
        &[2, cid_cell, ledger_buf, size_cell],
    );
    assert_err(&state, EINVAL);
}

// ---------------------------------------------------------------------------
// memorystatus / rlimit / suspend / thread_selfcounts / misc stubs
// ---------------------------------------------------------------------------

#[test]
fn memorystatus_control_and_level() {
    let mut kernel = Kernel::new();
    kernel.set_process(5000, 1, "/bin/mem");
    let buf = map_scratch(&mut kernel, 0x4000);

    // Pressure status writes 0; bad pointers/sizes.
    write_u32_guest(&mut kernel, buf, 0xdead);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_GET_PRESSURE_STATUS as u64,
            0,
            0,
            buf,
            4,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_GET_PRESSURE_STATUS as u64,
            0,
            0,
            buf,
            2,
        ],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_GET_PRESSURE_STATUS as u64,
            0,
            0,
            0x10,
            4,
        ],
    );
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[1, 0, 0, buf, eabi::MEMORYSTATUS_BUFFERSIZE_MAX + 1],
    );
    assert_err(&state, EINVAL);

    // Managed/freezable/frozen/swappable flags round-trip.
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_SET_PROCESS_IS_MANAGED as u64,
            5000,
            1,
            0,
            0,
        ],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_GET_PROCESS_IS_MANAGED as u64,
            5000,
            0,
            buf,
            4,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), 1);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_SET_PROCESS_IS_FREEZABLE as u64,
            5000,
            1,
            0,
            0,
        ],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_GET_PROCESS_IS_FREEZABLE as u64,
            5000,
            0,
            buf,
            4,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), 1);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_GET_PROCESS_IS_FROZEN as u64,
            5000,
            0,
            buf,
            4,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_MARK_PROCESS_COALITION_SWAPPABLE as u64,
            5000,
            0,
            0,
            0,
        ],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_GET_PROCESS_COALITION_IS_SWAPPABLE as u64,
            5000,
            0,
            buf,
            4,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), 1);
    // Foreign pid on process-targeted command is ESRCH.
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_GET_PROCESS_IS_MANAGED as u64,
            999,
            0,
            buf,
            4,
        ],
    );
    assert_err(&state, ESRCH);

    // Lenient jetsam mode get/enable/disable.
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_AGGRESSIVE_JETSAM_LENIENT_MODE_ENABLE as u64,
            0,
            0,
            0,
            0,
        ],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_GET_AGGRESSIVE_JETSAM_LENIENT_MODE as u64,
            0,
            0,
            buf,
            4,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), 1);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_AGGRESSIVE_JETSAM_LENIENT_MODE_DISABLE as u64,
            0,
            0,
            0,
            0,
        ],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_GET_AGGRESSIVE_JETSAM_LENIENT_MODE as u64,
            0,
            0,
            buf,
            4,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), 0);

    // Kill counts buffer and memlimit properties.
    write_guest(&mut kernel, buf, &[0xAA; 16]);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[eabi::MEMORYSTATUS_CMD_GET_KILL_COUNTS as u64, 0, 0, buf, 16],
    );
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf, 16), vec![0u8; 16]);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[eabi::MEMORYSTATUS_CMD_GET_KILL_COUNTS as u64, 0, 0, buf, 15],
    );
    assert_err(&state, EINVAL);
    write_guest(&mut kernel, buf, &[0xAA; 24]);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES as u64,
            5000,
            0,
            buf,
            24,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf, 24), vec![0u8; 24]);
    // Set/get limits and convert MB accepted.
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT as u64,
            5000,
            0,
            0,
            0,
        ],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[
            eabi::MEMORYSTATUS_CMD_CONVERT_MEMLIMIT_MB as u64,
            5000,
            1024,
            buf,
            4,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), 1024);
    // Unknown command EINVAL; privileged listener enable/disable accepted.
    for cmd in [
        eabi::MEMORYSTATUS_CMD_PRIVILEGED_LISTENER_ENABLE,
        eabi::MEMORYSTATUS_CMD_PRIVILEGED_LISTENER_DISABLE,
        eabi::MEMORYSTATUS_CMD_GET_PRIORITY_LIST,
        eabi::MEMORYSTATUS_CMD_GET_JETSAM_SNAPSHOT,
    ] {
        let (_, state) = call_bsd(
            &mut kernel,
            eabi::SYS_MEMORYSTATUS_CONTROL,
            &[cmd as u64, 0, 0, 0, 0],
        );
        assert_ok(&state, 0);
    }
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_MEMORYSTATUS_CONTROL,
        &[999, 0, 0, 0, 0],
    );
    assert_err(&state, EINVAL);

    // memorystatus_get_level.
    write_u32_guest(&mut kernel, buf, 0xdead);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_MEMORYSTATUS_GET_LEVEL, &[buf]);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, buf), 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_MEMORYSTATUS_GET_LEVEL, &[0]);
    assert_err(&state, EFAULT);
}

#[test]
fn rlimit_control_suspend_thread_selfusage_and_selfcounts() {
    let mut kernel = Kernel::new();
    kernel.set_process(5001, 1, "/bin/threads");
    let buf = map_scratch(&mut kernel, 0x4000);

    // proc_rlimit_control.
    for (flavor, arg) in [
        (eabi::RLIMIT_WAKEUPS_MONITOR, 0),
        (eabi::RLIMIT_CPU_USAGE_MONITOR, 0),
        (eabi::RLIMIT_THREAD_CPULIMITS, 50 | (100 << 8)),
        (
            eabi::RLIMIT_FOOTPRINT_INTERVAL,
            eabi::FOOTPRINT_INTERVAL_RESET,
        ),
    ] {
        let (_, state) = call_bsd(
            &mut kernel,
            eabi::SYS_PROC_RLIMIT_CONTROL,
            &[(-1i64) as u64, flavor, arg],
        );
        assert_ok(&state, 0);
    }
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PROC_RLIMIT_CONTROL,
        &[(-1i64) as u64, eabi::RLIMIT_THREAD_CPULIMITS, 0],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PROC_RLIMIT_CONTROL,
        &[(-1i64) as u64, eabi::RLIMIT_THREAD_CPULIMITS, 100],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PROC_RLIMIT_CONTROL,
        &[5001, eabi::RLIMIT_THREAD_CPULIMITS, 50],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PROC_RLIMIT_CONTROL,
        &[(-1i64) as u64, eabi::RLIMIT_FOOTPRINT_INTERVAL, 0],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PROC_RLIMIT_CONTROL,
        &[(-1i64) as u64, 99, 0],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_PROC_RLIMIT_CONTROL, &[999, 1, 0]);
    assert_err(&state, ESRCH);

    // pid_suspend/resume/hibernate/shutdown_sockets.
    for num in [
        eabi::SYS_PID_SUSPEND,
        eabi::SYS_PID_RESUME,
        eabi::SYS_PID_HIBERNATE,
    ] {
        let (_, state) = call_bsd(&mut kernel, num, &[5001]);
        assert_ok(&state, 0);
        let (_, state) = call_bsd(&mut kernel, num, &[0]);
        assert_err(&state, EPERM);
        let (_, state) = call_bsd(&mut kernel, num, &[9999]);
        assert_err(&state, ESRCH);
    }
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_PID_SHUTDOWN_SOCKETS, &[5001]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_PID_SHUTDOWN_SOCKETS, &[9999]);
    assert_err(&state, ESRCH);

    // thread_selfusage is nonzero in 24 MHz timebase ticks, monotonic, and
    // tracks wall elapsed time through the 125/3 ns-per-tick conversion.
    let (_, first) = call_bsd(&mut kernel, SYS_THREAD_SELFUSAGE, &[]);
    assert!(!first.carry());
    assert!(first.x[0] > 0);
    std::thread::sleep(std::time::Duration::from_millis(5));
    let (_, second) = call_bsd(&mut kernel, SYS_THREAD_SELFUSAGE, &[]);
    assert!(!second.carry());
    assert!(second.x[0] > first.x[0]);
    let delta_ticks = second.x[0] - first.x[0];
    assert!(
        delta_ticks >= timebase::ns_to_ticks(4_000_000),
        "selfusage delta must use 24 MHz ticks, got {delta_ticks}"
    );
    let elapsed_ns = kernel.elapsed_since_start().as_nanos() as u64;
    let expected_ticks = timebase::ns_to_ticks(elapsed_ns);
    let actual_raw_ticks = second.x[0] - timebase::TIME_BASE_OFFSET_TICKS;
    assert!(
        actual_raw_ticks <= expected_ticks
            && expected_ticks - actual_raw_ticks <= timebase::ns_to_ticks(50_000_000),
        "thread_selfusage ticks must roughly equal elapsed ns * 3 / 125 \
         (ticks={actual_raw_ticks}, expected~{expected_ticks})"
    );

    // thread_selfcounts: known kinds and layout.
    for (kind, entry_size, time_off) in [
        (eabi::THSC_CPI, 16usize, None),
        (eabi::THSC_TIME_CPI, 32usize, Some(16usize)),
        (eabi::THSC_TIME_ENERGY_CPI, 40usize, Some(16usize)),
        (eabi::THSC_CPI_PER_PERF_LEVEL, 16, None),
        (eabi::THSC_TIME_CPI_PER_PERF_LEVEL, 32, Some(16)),
        (eabi::THSC_TIME_ENERGY_CPI_PER_PERF_LEVEL, 40, Some(16)),
    ] {
        write_guest(&mut kernel, buf, &vec![0xAAu8; entry_size]);
        let (_, state) = call_bsd(
            &mut kernel,
            eabi::SYS_THREAD_SELFCOUNTS,
            &[kind as u64, buf, entry_size as u64],
        );
        assert_ok(&state, 0);
        let bytes = read_bytes_guest(&kernel, buf, entry_size);
        if let Some(off) = time_off {
            let t = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
            assert!(t > 0, "kind {kind} user time must be nonzero");
        }
    }
    // Small size copies prefix; unknown kind ENOTSUP; null buffer EFAULT.
    write_guest(&mut kernel, buf, &[0xAA; 32]);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_THREAD_SELFCOUNTS,
        &[eabi::THSC_TIME_CPI as u64, buf, 20],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_THREAD_SELFCOUNTS, &[99, buf, 16]);
    assert_err(&state, ENOTSUP);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_THREAD_SELFCOUNTS,
        &[eabi::THSC_CPI as u64, 0, 16],
    );
    assert_err(&state, EFAULT);

    // kdebug_typefilter no-op.
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_KDEBUG_TYPEFILTER, &[buf, 16]);
    assert_ok(&state, 0);
}

#[test]
fn responsibility_basics_and_proc_info_originatorinfo() {
    let mut kernel = Kernel::new();
    kernel.set_process(7000, 1, "/bin/origin");
    let buf = map_scratch(&mut kernel, 0x4000);

    // Default responsible pid is the process itself.
    assert_eq!(kernel.identity.responsible_for(kernel.pid), 7000);
    let (_, state) = call_bsd(&mut kernel, SYS_PROC_INFO, &[0xa, 7000, 3, 0, buf, 48]);
    assert_ok(&state, 48);
    let info = read_bytes_guest(&kernel, buf, 48);
    assert_eq!(i32::from_le_bytes(info[16..20].try_into().unwrap()), 7000);
    assert!(info[0..16].iter().any(|&b| b != 0));

    // proc_set_responsible_pid equivalent overrides attribution.
    kernel.identity.set_responsible_pid(77);
    assert_eq!(kernel.identity.responsible_for(kernel.pid), 77);
    let (_, state) = call_bsd(&mut kernel, SYS_PROC_INFO, &[0xa, 0, 3, 0, buf, 48]);
    assert_ok(&state, 48);
    assert_eq!(read_i32_guest(&kernel, buf + 16), 77);

    // UUID flavor (16 bytes) and background state flavor (4 bytes).
    let (_, state) = call_bsd(&mut kernel, SYS_PROC_INFO, &[0xa, 7000, 1, 0, buf, 16]);
    assert_ok(&state, 16);
    assert_eq!(read_bytes_guest(&kernel, buf, 16).len(), 16);
    write_u32_guest(&mut kernel, buf, 0xdead);
    let (_, state) = call_bsd(&mut kernel, SYS_PROC_INFO, &[0xa, 7000, 2, 0, buf, 4]);
    assert_ok(&state, 4);
    assert_eq!(read_u32_guest(&kernel, buf), 0);

    // Validation: short buffer ENOMEM, foreign pid/invalid flavor EINVAL,
    // null buffer EFAULT.
    let (_, state) = call_bsd(&mut kernel, SYS_PROC_INFO, &[0xa, 7000, 3, 0, buf, 47]);
    assert_err(&state, ENOMEM);
    let (_, state) = call_bsd(&mut kernel, SYS_PROC_INFO, &[0xa, 7000, 1, 0, buf, 15]);
    assert_err(&state, ENOMEM);
    let (_, state) = call_bsd(&mut kernel, SYS_PROC_INFO, &[0xa, 999, 1, 0, buf, 16]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_PROC_INFO, &[0xa, 7000, 9, 0, buf, 16]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_PROC_INFO, &[0xa, 7000, 1, 0, 0, 16]);
    assert_err(&state, EFAULT);
    kernel.identity.set_responsible_pid(0);
    assert_eq!(kernel.identity.responsible_for(kernel.pid), 7000);
}

#[test]
fn misc_policy_stubs_kas_reboot_usrctl_work_interval() {
    let mut kernel = Kernel::new();
    kernel.set_process(6000, 1, "/bin/misc");
    let buf = map_scratch(&mut kernel, 0x4000);

    // kas_info always EPERM (even root).
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_KAS_INFO, &[0, buf, buf]);
    assert_err(&state, EPERM);
    kernel.euid = 0;
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_KAS_INFO, &[0, buf, buf]);
    assert_err(&state, EPERM);

    // reboot: only launchd (pid 1) + root, RB_HALT (8) accepted.
    kernel.euid = 501;
    let msg = put_cstr(&mut kernel, b"reboot");
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_REBOOT, &[8, msg]);
    assert_err(&state, EPERM);
    kernel.set_process(1, 0, "/sbin/launchd");
    kernel.euid = 0;
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_REBOOT, &[8, msg]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_REBOOT, &[0, msg]);
    assert_err(&state, EPERM);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_REBOOT, &[8, 0x10]);
    assert_err(&state, EFAULT);

    // usrctl: only initproc (pid 1) may call.
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_USRCTL, &[0]);
    assert_ok(&state, 0);
    kernel.set_process(6000, 1, "/bin/misc");
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_USRCTL, &[0]);
    assert_err(&state, EPERM);

    // work_interval_ctl.
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_WORK_INTERVAL_CTL,
        &[eabi::WORK_INTERVAL_OPERATION_CREATE as u64, 0, buf, 16],
    );
    assert_err(&state, ENOTSUP);
    write_guest(&mut kernel, buf, &[0u8; 16]);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_WORK_INTERVAL_CTL,
        &[eabi::WORK_INTERVAL_OPERATION_CREATE2 as u64, 0, buf, 16],
    );
    assert_ok(&state, 0);
    assert_eq!(read_u64_guest(&kernel, buf), 1);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_WORK_INTERVAL_CTL,
        &[eabi::WORK_INTERVAL_OPERATION_CREATE2 as u64, 0, 0, 16],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_WORK_INTERVAL_CTL,
        &[eabi::WORK_INTERVAL_OPERATION_CREATE2 as u64, 0, buf, 8],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_WORK_INTERVAL_CTL,
        &[eabi::WORK_INTERVAL_OPERATION_GET_FLAGS as u64, 1, buf, 16],
    );
    assert_ok(&state, 0);
    let name = put_cstr(&mut kernel, b"wi-name");
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_WORK_INTERVAL_CTL,
        &[eabi::WORK_INTERVAL_OPERATION_SET_NAME as u64, 1, name, 16],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_WORK_INTERVAL_CTL, &[99, 0, buf, 16]);
    assert_err(&state, EINVAL);

    // telemetry: voucher-name command accepted, others EINVAL.
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_TELEMETRY, &[1, 0, 0, 0, 0, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_TELEMETRY, &[2, 0, 0, 0, 0, 0]);
    assert_err(&state, EINVAL);

    // ledger no-op; process_policy target checks; proc_uuid_policy; trace log.
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_LEDGER, &[1, 2, 3, 4]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PROCESS_POLICY,
        &[0, 1, 2, 3, 0, 6000, 0],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PROCESS_POLICY,
        &[0, 1, 2, 3, 0, 0, 0],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_PROCESS_POLICY,
        &[0, 1, 2, 3, 0, 999, 0],
    );
    assert_err(&state, ESRCH);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_PROC_UUID_POLICY, &[1, buf, 16, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_PROC_UUID_POLICY, &[1, 0x10, 16, 0]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_PROC_TRACE_LOG, &[6000, 1]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_PROC_TRACE_LOG, &[6000, 99]);
    assert_err(&state, ENOENT);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_PROC_TRACE_LOG, &[999, 1]);
    assert_err(&state, ENOENT);

    // system_override: root only, flags validated, tracks state.
    kernel.euid = 501;
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_SYSTEM_OVERRIDE, &[0, 0]);
    assert_err(&state, EPERM);
    kernel.euid = 0;
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_SYSTEM_OVERRIDE, &[0, 0]);
    assert_ok(&state, 0);
    assert!(kernel.identity.system_override_active);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_SYSTEM_OVERRIDE, &[0, 1]);
    assert_ok(&state, 0);
    assert!(!kernel.identity.system_override_active);
    let (_, state) = call_bsd(&mut kernel, eabi::SYS_SYSTEM_OVERRIDE, &[0, 0x400]);
    assert_err(&state, EINVAL);

    // shared_region_map_and_slide_2_np stub.
    let (_, state) = call_bsd(
        &mut kernel,
        eabi::SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP,
        &[0, 0, 0, 0, 0, 0],
    );
    assert_ok(&state, 0);
}

#[test]
fn sysctl_arm_optional_feature_table_matches_supported_and_deprecated_names() {
    use crate::syscalls::sysctl::{ARM_FEATURES, ARMV8_FEATURES, resolve_name};
    use std::collections::HashSet;

    // Expected values mirror the audit in sysctl.rs: 1 only for extensions
    // fully backed by Dynarmic and/or the runtime fallback.
    let expected_arm: &[(&str, i32)] = &[
        ("FEAT_LSE", 1),
        ("FEAT_LSE2", 1),
        ("FEAT_SB", 1),
        ("FEAT_PAuth", 1),
        ("FEAT_PAuth2", 0),
        ("FEAT_FPAC", 0),
        ("FEAT_FPACCOMBINE", 0),
        ("FEAT_AES", 1),
        ("FEAT_PMULL", 1),
        ("FEAT_SHA1", 1),
        ("FEAT_SHA256", 1),
        ("FEAT_SHA3", 1),
        ("FEAT_SHA512", 1),
        ("FEAT_CRC32", 1),
        ("FEAT_FP16", 0),
        ("FEAT_DotProd", 1),
        ("FEAT_RDM", 0),
        ("FEAT_FHM", 0),
        ("FEAT_FCMA", 1),
        ("FEAT_JSCVT", 0),
        ("FEAT_FRINTTS", 0),
        ("FEAT_FlagM", 1),
        ("FEAT_FlagM2", 1),
        ("FEAT_LRCPC", 1),
        ("FEAT_LRCPC2", 1),
        ("FEAT_DPB", 1),
        ("FEAT_DPB2", 1),
        ("FEAT_PACIMP", 1),
        ("FEAT_SPECRES", 0),
        ("FEAT_AFP", 0),
        ("FEAT_DIT", 0),
        ("FP_SyncExceptions", 0),
        ("FEAT_ECV", 0),
        ("FEAT_RPRES", 0),
        ("FEAT_WFxT", 0),
        ("FEAT_BF16", 0),
        ("FEAT_I8MM", 0),
        ("FEAT_CSV2", 0),
        ("FEAT_CSV3", 0),
        ("FEAT_SME", 0),
        ("FEAT_SME2", 0),
        ("SME_F32F32", 0),
        ("SME_BI32I32", 0),
        ("SME_B16F32", 0),
        ("SME_F16F32", 0),
        ("SME_I8I32", 0),
        ("SME_F64F64", 0),
        ("SME_I16I64", 0),
        ("FEAT_SM3", 1),
        ("FEAT_SM4", 1),
    ];
    assert_eq!(ARM_FEATURES.len(), expected_arm.len());
    let mut names = HashSet::new();
    for (name, expected) in expected_arm {
        assert!(names.insert(*name), "duplicate ARM feature {name}");
        let table_val = ARM_FEATURES
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| *v)
            .unwrap_or_else(|| panic!("missing ARM feature {name}"));
        assert_eq!(table_val, *expected, "table value for {name}");
        assert!(matches!(table_val, 0 | 1), "non-boolean value for {name}");
    }
    for (name, _) in ARM_FEATURES {
        assert!(
            expected_arm.iter().any(|(n, _)| n == name),
            "unexpected ARM feature {name}"
        );
    }

    let expected_armv8: &[(&str, &str)] = &[
        ("armv8_1_atomics", "FEAT_LSE"),
        ("armv8_crc32", "FEAT_CRC32"),
        ("armv8_2_fhm", "FEAT_FHM"),
        ("armv8_2_sha512", "FEAT_SHA512"),
        ("armv8_2_sha3", "FEAT_SHA3"),
        ("armv8_3_compnum", "FEAT_FCMA"),
        ("armv8_gpi", "FEAT_PACIMP"),
        ("armv8_2_fhm_alt", "FEAT_FHM"),
    ];
    assert_eq!(ARMV8_FEATURES.len(), expected_armv8.len());
    let mut kernel = Kernel::new();
    kernel.set_process(4242, 1, "/usr/bin/sysctl-test");

    for (idx, (name, expected)) in expected_arm.iter().enumerate() {
        assert_eq!(
            sysctl_get_i32(&mut kernel, &format!("hw.optional.arm.{name}")),
            *expected,
            "sysctlbyname hw.optional.arm.{name}"
        );
        // MIB ids remain contiguous from the existing base (1100).
        let mib = resolve_name(&format!("hw.optional.arm.{name}"))
            .unwrap_or_else(|| panic!("resolve_name failed for {name}"));
        assert_eq!(mib, vec![CTL_HW, 1100 + idx as i32]);
    }
    for (idx, (name, feat)) in expected_armv8.iter().enumerate() {
        let feat_val = ARM_FEATURES
            .iter()
            .find(|(n, _)| n == feat)
            .map(|(_, v)| *v)
            .unwrap();
        let table_val = ARMV8_FEATURES
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| *v)
            .unwrap_or_else(|| panic!("missing armv8 feature {name}"));
        assert_eq!(table_val, feat_val, "{name} must mirror {feat}");
        assert_eq!(
            sysctl_get_i32(&mut kernel, &format!("hw.optional.{name}")),
            feat_val,
            "sysctlbyname hw.optional.{name}"
        );
        let mib = resolve_name(&format!("hw.optional.{name}"))
            .unwrap_or_else(|| panic!("resolve_name failed for {name}"));
        assert_eq!(mib, vec![CTL_HW, 1200 + idx as i32]);
    }

    // No duplicate names across the two deprecated/current namespaces.
    let mut all = HashSet::new();
    for (name, _) in ARM_FEATURES
        .iter()
        .map(|(n, v)| (*n, *v))
        .chain(ARMV8_FEATURES.iter().map(|(n, v)| (*n, *v)))
    {
        assert!(all.insert(name), "duplicate optional feature name {name}");
    }
}
