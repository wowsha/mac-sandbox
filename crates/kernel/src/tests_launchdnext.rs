//! Launchd-next kernel tests:
//! * `host_get_io_main` fast-path kobject MIG request without an NDR record
//!   (launchd 27.3 sends a 24-byte no-arg request);
//! * the launchd `AppleKeyStore` `io_service_get_matching_service_bin` (2880)
//!   query using IOKit's `OSSerialize` binary matching dictionary;
//! * `kern.safeboot` (MIB 66) and pid-1-only write access to
//!   `kern.dyld_flags`;
//! * the synthetic `SystemVersion.plist` VFS fallback.

use macsandbox_arch::GuestState;
use macsandbox_vfs::Vfs;
use macsandbox_vfs::abi::O_RDONLY;

use crate::abi::*;
use crate::ports::PortKind;
use crate::*;

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn put(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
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

#[allow(clippy::too_many_arguments)]
fn kobject_call(
    kernel: &mut Kernel,
    buf: u64,
    send_size: u32,
    rcv_size: u32,
    remote: u32,
    local: u32,
    id: i32,
) -> GuestState {
    kobject_call_raw(
        kernel, buf, send_size, rcv_size, remote, local, id, false, 0,
    )
}

#[allow(clippy::too_many_arguments)]
fn kobject_call_raw(
    kernel: &mut Kernel,
    buf: u64,
    send_size: u32,
    rcv_size: u32,
    remote: u32,
    local: u32,
    id: i32,
    complex: bool,
    desc_count: u32,
) -> GuestState {
    let bits = if complex {
        MACH_MSGH_BITS_COMPLEX
            | MACH_MSG_TYPE_COPY_SEND
            | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8)
    } else {
        MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8)
    };
    let x2 = (u64::from(send_size) << 32) | u64::from(bits);
    let x3 = (u64::from(local) << 32) | u64::from(remote);
    let x4 = u64::from(id as u32) << 32;
    let x5 = (u64::from(local) << 32) | u64::from(desc_count);
    let x6 = u64::from(rcv_size);
    let options = MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL;
    let (outcome, state) = call_mach(
        kernel,
        MACH_MSG2_TRAP,
        &[buf, options, x2, x3, x4, x5, x6, 0],
    );
    assert_eq!(outcome, SyscallOutcome::Continue);
    state
}

fn sysctl_by_name(
    kernel: &mut Kernel,
    name: &str,
    old_len: usize,
    new: Option<&[u8]>,
) -> (u64, Vec<u8>) {
    let name_addr = map_scratch(kernel, 0x1000);
    put(kernel, name_addr, name.as_bytes());
    put(kernel, name_addr + name.len() as u64, &[0]);
    let oldp = map_scratch(kernel, 0x1000);
    let lenp = map_scratch(kernel, 0x1000);
    put(kernel, lenp, &(old_len as u64).to_le_bytes());
    let (newp, newlen) = match new {
        Some(data) => {
            let ptr = map_scratch(kernel, data.len().max(1));
            put(kernel, ptr, data);
            (ptr, data.len() as u64)
        }
        None => (0, 0),
    };
    let (_, state) = call_bsd(
        kernel,
        SYS_SYSCTLBYNAME,
        &[
            name_addr,
            name.len() as u64 + 1,
            oldp,
            lenp,
            newp,
            newlen,
        ],
    );
    let err = if state.carry() {
        state.x[0]
    } else {
        assert_eq!(state.x[0], 0);
        0
    };
    let copied = if err == 0 && oldp != 0 {
        let len = kernel.memory.read_u64(lenp).unwrap().min(old_len as u64) as usize;
        kernel
            .memory
            .read_bytes(oldp, len)
            .unwrap_or_default()
            .to_vec()
    } else {
        Vec::new()
    };
    (err, copied)
}

fn sysctl_mib(kernel: &mut Kernel, mib: &[i32], old_len: usize) -> (u64, Vec<u8>) {
    let mib_addr = map_scratch(kernel, 0x1000);
    let mut raw = Vec::new();
    for id in mib {
        raw.extend_from_slice(&id.to_le_bytes());
    }
    put(kernel, mib_addr, &raw);
    let oldp = map_scratch(kernel, 0x1000);
    let lenp = map_scratch(kernel, 0x1000);
    put(kernel, lenp, &(old_len as u64).to_le_bytes());
    let (_, state) = call_bsd(
        kernel,
        SYS_SYSCTL,
        &[mib_addr, mib.len() as u64, oldp, lenp, 0, 0],
    );
    let err = if state.carry() {
        state.x[0]
    } else {
        assert_eq!(state.x[0], 0);
        0
    };
    let copied = if err == 0 {
        let len = kernel.memory.read_u64(lenp).unwrap().min(old_len as u64) as usize;
        kernel
            .memory
            .read_bytes(oldp, len)
            .unwrap_or_default()
            .to_vec()
    } else {
        Vec::new()
    };
    (err, copied)
}

#[test]
fn host_get_io_main_accepts_ndrless_fast_request() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x200);
    put(&mut kernel, buf, &[0u8; 0x200]);
    let reply_port = kernel.ports.allocate_receive(PortKind::ReplyPort);

    // launchd's real request is a 24-byte header with no NDR record.
    let st = kobject_call(
        &mut kernel,
        buf,
        24,
        48,
        crate::ports::HOST_SELF_PORT,
        reply_port,
        205,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(kernel.memory.read_u32(buf).unwrap(), 0x8000_0012);
    assert_eq!(kernel.memory.read_u32(buf + 20).unwrap() as i32, 305);
    let io_main = kernel.memory.read_u32(buf + 28).unwrap();
    assert_ne!(io_main, 0);
    assert!(kernel.ports.is_valid(io_main));
    assert_eq!(kernel.io_main_port, Some(io_main));
    assert_eq!(kernel.unimplemented_total(), 0);
}

#[test]
fn launchd_keystore_matching_bin_query_returns_service_port() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x200);
    put(&mut kernel, buf, &[0u8; 0x200]);
    let reply_port = kernel.ports.allocate_receive(PortKind::ReplyPort);

    // Obtain io_main first so the sequence mirrors launchd.
    let st = kobject_call(
        &mut kernel,
        buf,
        24,
        48,
        crate::ports::HOST_SELF_PORT,
        reply_port,
        205,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let io_main = kernel.memory.read_u32(buf + 28).unwrap();

    // Full launchd 27.3 request: header + NDR + count(48) + OSSerialize blob.
    let mut request = Vec::new();
    let send_size = 84u32;
    request.extend_from_slice(&0x1513u32.to_le_bytes());
    request.extend_from_slice(&send_size.to_le_bytes());
    request.extend_from_slice(&io_main.to_le_bytes());
    request.extend_from_slice(&reply_port.to_le_bytes());
    request.extend_from_slice(&0u32.to_le_bytes());
    request.extend_from_slice(&2880u32.to_le_bytes());
    request.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    request.extend_from_slice(&48u32.to_le_bytes());
    request.extend_from_slice(&[0xd3, 0, 0, 0]);
    request.extend_from_slice(&0x8100_0001u32.to_le_bytes());
    request.extend_from_slice(&0x0800_0010u32.to_le_bytes());
    request.extend_from_slice(b"IOProviderClass\0");
    request.extend_from_slice(&0x8900_000du32.to_le_bytes());
    request.extend_from_slice(b"AppleKeyStore\0");
    request.resize(send_size as usize, 0);
    put(&mut kernel, buf, &request);

    let st = kobject_call(
        &mut kernel,
        buf,
        send_size,
        48,
        io_main,
        reply_port,
        2880,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(kernel.memory.read_u32(buf).unwrap(), 0x8000_0012);
    assert_eq!(kernel.memory.read_u32(buf + 20).unwrap(), 2980);
    assert_eq!(kernel.memory.read_u32(buf + 24).unwrap(), 1);
    let service_port = kernel.memory.read_u32(buf + 28).unwrap();
    assert_ne!(service_port, 0);
    assert_eq!(kernel.memory.read_u32(buf + 36).unwrap() >> 16, 17);
    assert_eq!(kernel.unimplemented_total(), 0);
}

#[test]
fn mach_ports_register_and_lookup_roundtrip() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x200);
    put(&mut kernel, buf, &[0u8; 0x200]);
    let reply_port = kernel.ports.allocate_receive(PortKind::ReplyPort);
    let inherited = kernel.ports.allocate_send_right(PortKind::Generic);

    // _kernelrpc_mach_ports_register3: 3 COPY_SEND descriptors, no inline args.
    let mut req = vec![0u8; 64];
    req[0..4].copy_from_slice(&0x8000_1513u32.to_le_bytes());
    req[4..8].copy_from_slice(&64u32.to_le_bytes());
    req[24..28].copy_from_slice(&3u32.to_le_bytes());
    let desc_off = 28;
    req[desc_off..desc_off + 4].copy_from_slice(&inherited.to_le_bytes());
    req[desc_off + 8..desc_off + 12].copy_from_slice(&(19u32 << 16).to_le_bytes());
    for i in [1usize, 2] {
        let off = 28 + i * 12;
        req[off + 8..off + 12].copy_from_slice(&(19u32 << 16).to_le_bytes());
    }
    put(&mut kernel, buf, &req);
    let st = kobject_call_raw(
        &mut kernel,
        buf,
        64,
        44,
        crate::ports::TASK_SELF_PORT,
        reply_port,
        3403,
        true,
        3,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(kernel.memory.read_u32(buf).unwrap(), 0x12);
    assert_eq!(kernel.memory.read_u32(buf + 4).unwrap(), 36);
    assert_eq!(kernel.memory.read_u32(buf + 20).unwrap(), 3503);
    assert_eq!(
        &kernel.memory.read_bytes(buf + 24, 8).unwrap(),
        &[0, 0, 0, 0, 1, 0, 0, 0]
    );
    assert_eq!(kernel.memory.read_u32(buf + 32).unwrap(), 0);
    assert_eq!(kernel.registered_ports, [inherited, 0, 0]);

    // _kernelrpc_mach_ports_lookup3: no args, 3-descriptor complex reply.
    put(&mut kernel, buf, &[0u8; 0x200]);
    let st = kobject_call(
        &mut kernel,
        buf,
        24,
        72,
        crate::ports::TASK_SELF_PORT,
        reply_port,
        3404,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(kernel.memory.read_u32(buf).unwrap(), 0x8000_0012);
    assert_eq!(kernel.memory.read_u32(buf + 4).unwrap(), 64);
    assert_eq!(kernel.memory.read_u32(buf + 20).unwrap(), 3504);
    assert_eq!(kernel.memory.read_u32(buf + 24).unwrap(), 3);
    for (i, expected_name) in [inherited, 0, 0].into_iter().enumerate() {
        let off = 28 + i * 12;
        assert_eq!(kernel.memory.read_u32(buf + off as u64).unwrap(), expected_name);
        assert_eq!(
            kernel.memory.read_u32(buf + off as u64 + 8).unwrap() >> 16,
            17,
            "MOVE_SEND descriptor {i}"
        );
    }
    assert_eq!(kernel.unimplemented_total(), 0);
}

#[test]
fn kern_safeboot_and_dyld_flags_sysctls() {
    let mut kernel = Kernel::new();
    // kern.safeboot is present by name and by MIB [1, 66], default 0.
    let (err, bytes) = sysctl_by_name(&mut kernel, "kern.safeboot", 8, None);
    assert_eq!(err, 0);
    assert_eq!(i32::from_le_bytes(bytes[..4].try_into().unwrap()), 0);
    let (err, mib_bytes) = sysctl_mib(&mut kernel, &[CTL_KERN, 66], 8);
    assert_eq!(err, 0);
    assert_eq!(mib_bytes, bytes);
    // Read-only even for PID 1.
    kernel.pid = 1;
    kernel.euid = 0;
    let (err, _) = sysctl_by_name(&mut kernel, "kern.safeboot", 0, Some(&1i32.to_le_bytes()));
    assert_eq!(err, EPERM);

    // kern.dyld_flags defaults to 0x80, accepts PID 1 writes, and validates.
    let mut kernel = Kernel::new();
    let (err, bytes) = sysctl_by_name(&mut kernel, "kern.dyld_flags", 16, None);
    assert_eq!(err, 0);
    assert_eq!(
        u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        DYLD_FLAGS_DISABLE_PAGE_IN_LINKING
    );

    // Non-PID 1 (even root) cannot write.
    kernel.euid = 0;
    kernel.uid = 0;
    let (err, _) = sysctl_by_name(
        &mut kernel,
        "kern.dyld_flags",
        0,
        Some(&0x1234u64.to_le_bytes()),
    );
    assert_eq!(err, EPERM);

    kernel.pid = 1;
    // Wrong width is EINVAL once PID 1 is allowed.
    let (err, _) = sysctl_by_name(&mut kernel, "kern.dyld_flags", 0, Some(&[0u8; 4]));
    assert_eq!(err, EINVAL);

    let (err, _) = sysctl_by_name(
        &mut kernel,
        "kern.dyld_flags",
        0,
        Some(&0x1234u64.to_le_bytes()),
    );
    assert_eq!(err, 0);
    let (err, bytes) = sysctl_by_name(&mut kernel, "kern.dyld_flags", 16, None);
    assert_eq!(err, 0);
    assert_eq!(u64::from_le_bytes(bytes[..8].try_into().unwrap()), 0x1234);
    let (err, mib_bytes) = sysctl_mib(&mut kernel, &[CTL_KERN, 1001], 16);
    assert_eq!(err, 0);
    assert_eq!(mib_bytes, bytes);
}

#[test]
fn system_version_plist_virtual_fallback_is_readable() {
    let dir = std::env::temp_dir().join(format!(
        "macsandbox-launchdnext-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut kernel = Kernel::with_vfs(Vfs::without_tmp(dir.clone()));
    let path = "/System/Library/CoreServices/SystemVersion.plist";
    let path_addr = map_scratch(&mut kernel, 0x200);
    put(&mut kernel, path_addr, path.as_bytes());
    put(&mut kernel, path_addr + path.len() as u64, &[0]);
    let (_, st) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[path_addr, O_RDONLY as u64, 0],
    );
    assert!(!st.carry(), "open virtual SystemVersion.plist: {}", st.x[0]);
    let fd = st.x[0] as i32;
    let mut data = Vec::new();
    loop {
        let buf = map_scratch(&mut kernel, 0x1000);
        let (_, st) = call_bsd(&mut kernel, SYS_READ, &[fd as u64, buf, 0x1000]);
        assert!(!st.carry());
        if st.x[0] == 0 {
            break;
        }
        data.extend_from_slice(kernel.memory.read_bytes(buf, st.x[0] as usize).unwrap());
    }
    let text = String::from_utf8(data).unwrap();
    assert!(text.contains("<key>ProductVersion</key>"));
    assert!(text.contains("<string>27.3</string>"));
    assert!(text.contains("<string>26C62</string>"));
    assert!(text.contains("<string>macOS</string>"));
    let _ = std::fs::remove_dir_all(&dir);
}
