//! Appcompat tests: real-world host statistics, task info, activity IDs,
//! special reply port dead handling, and virtual system files.

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::ports::PortKind;
use crate::*;

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_u32(kernel: &Kernel, addr: u64) -> u32 {
    kernel.memory.read_u32(addr).expect("mapped u32")
}

fn read_i32(kernel: &Kernel, addr: u64) -> i32 {
    read_u32(kernel, addr) as i32
}

fn read_u64(kernel: &Kernel, addr: u64) -> u64 {
    kernel.memory.read_u64(addr).expect("mapped u64")
}

fn call_mach(kernel: &mut Kernel, trap: u32, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = (-(trap as i64)) as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    assert_eq!(kernel.handle_syscall(&mut state), SyscallOutcome::Continue);
    state
}

fn send_kobject(
    kernel: &mut Kernel,
    buf: u64,
    remote: u32,
    msg_id: i32,
    send_size: u32,
    rcv_size: u64,
) -> GuestState {
    let bits = MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8);
    let x2 = ((send_size as u64) << 32) | u64::from(bits);
    let x3 = u64::from(remote);
    let x4 = (msg_id as u32 as u64) << 32;
    call_mach(
        kernel,
        MACH_MSG2_TRAP,
        &[
            buf,
            MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL,
            x2,
            x3,
            x4,
            0,
            rcv_size,
            0,
        ],
    )
}

#[test]
fn mach_generate_activity_id_uses_target_count_and_pointer() {
    let mut kernel = Kernel::new();
    let out = map_scratch(&mut kernel, 0x100);
    // x0 = target task port, x1 = count, x2 = out pointer.
    let st = call_mach(
        &mut kernel,
        MACH_GENERATE_ACTIVITY_ID,
        &[TASK_SELF_PORT as u64, 2, out],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert_eq!(read_u64(&kernel, out), 1);
    let st = call_mach(
        &mut kernel,
        MACH_GENERATE_ACTIVITY_ID,
        &[TASK_SELF_PORT as u64, 3, out],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert_eq!(read_u64(&kernel, out), 3);

    // Count must be 1..=16; the old swapped argument layout used x0 as count
    // and returned INVALID_ADDRESS for every libdispatch call.
    let st = call_mach(
        &mut kernel,
        MACH_GENERATE_ACTIVITY_ID,
        &[TASK_SELF_PORT as u64, 0, out],
    );
    assert_eq!(st.x[0], KERN_INVALID_ARGUMENT);
    let st = call_mach(
        &mut kernel,
        MACH_GENERATE_ACTIVITY_ID,
        &[TASK_SELF_PORT as u64, 17, out],
    );
    assert_eq!(st.x[0], KERN_INVALID_ARGUMENT);
    let st = call_mach(
        &mut kernel,
        MACH_GENERATE_ACTIVITY_ID,
        &[TASK_SELF_PORT as u64, 1, 0x10],
    );
    assert_eq!(st.x[0], KERN_INVALID_ADDRESS);
}

#[test]
fn host_info_basic_info_returns_extended_layout_without_overflow() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x1000);
    write(&mut kernel, buf, &[0u8; 256]);
    write(&mut kernel, buf + 28, &1u8.to_le_bytes()); // NDR int_rep
    write(&mut kernel, buf + 32, &1i32.to_le_bytes()); // HOST_BASIC_INFO
    write(&mut kernel, buf + 36, &12u32.to_le_bytes()); // HOST_BASIC_INFO_COUNT

    let st = send_kobject(&mut kernel, buf, HOST_SELF_PORT, 200, 40, 256);
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert_eq!(read_u32(&kernel, buf + 4), 88);
    assert_eq!(read_i32(&kernel, buf + 20), 300);
    assert_eq!(read_u32(&kernel, buf + 32), 0);
    assert_eq!(read_u32(&kernel, buf + 36), 12);
    assert_eq!(read_i32(&kernel, buf + 40), 1); // max_cpus
    assert_eq!(read_i32(&kernel, buf + 52), CPU_TYPE_ARM64);
    assert_eq!(read_i32(&kernel, buf + 56), CPU_SUBTYPE_ARM64E);
    assert_eq!(read_u64(&kernel, buf + 80), 8u64 << 30);

    // Legacy count (5) still returns the old five-word layout.
    write(&mut kernel, buf + 28, &1u8.to_le_bytes());
    write(&mut kernel, buf + 32, &1i32.to_le_bytes());
    write(&mut kernel, buf + 36, &5u32.to_le_bytes());
    let st = send_kobject(&mut kernel, buf, HOST_SELF_PORT, 200, 40, 256);
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert_eq!(read_u32(&kernel, buf + 4), 60);
    assert_eq!(read_u32(&kernel, buf + 36), 5);
}

#[test]
fn host_statistics_and_statistics64_flavors() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x1000);
    for (id, flavor, count, expect_size, expect_count, is64) in [
        (201u32, 1i32, 6u32, 64u32, 6u32, false),
        (201, 2, 15, 100, 15, false),
        (201, 3, 4, 56, 4, false),
        (202, 4, 40, 200, 40, true),
        (202, 5, 12, 88, 12, true),
    ] {
        write(&mut kernel, buf, &[0u8; 256]);
        write(&mut kernel, buf + 28, &1u8.to_le_bytes());
        write(&mut kernel, buf + 32, &flavor.to_le_bytes());
        write(&mut kernel, buf + 36, &count.to_le_bytes());
        let st = send_kobject(&mut kernel, buf, HOST_SELF_PORT, id as i32, 40, 256);
        assert_eq!(st.x[0], KERN_SUCCESS, "id={id} flavor={flavor}");
        assert_eq!(read_i32(&kernel, buf + 20), id as i32 + 100);
        assert_eq!(read_u32(&kernel, buf + 32), 0, "retcode id={id} flavor={flavor}");
        assert_eq!(read_u32(&kernel, buf + 36), expect_count);
        assert_eq!(read_u32(&kernel, buf + 4), expect_size);
        if is64 && flavor == 4 {
            // vm_statistics64: free_count at offset 40, swapped_count at 192.
            assert!(read_u32(&kernel, buf + 40) > 0);
            assert_eq!(read_u64(&kernel, buf + 192), 0);
        }
    }

    // Insufficient count is KERN_FAILURE, unknown flavor KERN_INVALID_ARGUMENT.
    write(&mut kernel, buf + 28, &1u8.to_le_bytes());
    write(&mut kernel, buf + 32, &4i32.to_le_bytes());
    write(&mut kernel, buf + 36, &4u32.to_le_bytes());
    let st = send_kobject(&mut kernel, buf, HOST_SELF_PORT, 202, 40, 256);
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert_eq!(read_u32(&kernel, buf + 32), KERN_FAILURE as u32);
    write(&mut kernel, buf + 32, &99i32.to_le_bytes());
    write(&mut kernel, buf + 36, &64u32.to_le_bytes());
    let st = send_kobject(&mut kernel, buf, HOST_SELF_PORT, 201, 40, 256);
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert_eq!(read_u32(&kernel, buf + 32), KERN_INVALID_ARGUMENT as u32);
}

#[test]
fn task_info_appcompat_flavors_return_basic_records() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x1000);

    // MACH_TASK_BASIC_INFO (20), count 12 -> 48 bytes of payload.
    write(&mut kernel, buf, &[0u8; 256]);
    write(&mut kernel, buf + 28, &1u8.to_le_bytes());
    write(&mut kernel, buf + 32, &20u32.to_le_bytes());
    write(&mut kernel, buf + 36, &12u32.to_le_bytes());
    let st = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3405, 40, 256);
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert_eq!(read_i32(&kernel, buf + 20), 3505);
    assert_eq!(read_u32(&kernel, buf + 32), 0);
    assert_eq!(read_u32(&kernel, buf + 36), 12);
    assert_eq!(read_u32(&kernel, buf + 4), 88);
    assert!(read_u64(&kernel, buf + 40) > 0); // virtual_size

    // TASK_BASIC_INFO_64 (5), count 10 -> 40 bytes.
    write(&mut kernel, buf, &[0u8; 256]);
    write(&mut kernel, buf + 28, &1u8.to_le_bytes());
    write(&mut kernel, buf + 32, &5u32.to_le_bytes());
    write(&mut kernel, buf + 36, &10u32.to_le_bytes());
    let st = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3405, 40, 256);
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert_eq!(read_u32(&kernel, buf + 36), 10);
    assert_eq!(read_u32(&kernel, buf + 4), 80);
    assert!(read_u64(&kernel, buf + 44) > 0);

    // TASK_DYLD_INFO (17), count 6 -> 24 bytes.
    write(&mut kernel, buf, &[0u8; 256]);
    write(&mut kernel, buf + 28, &1u8.to_le_bytes());
    write(&mut kernel, buf + 32, &17u32.to_le_bytes());
    write(&mut kernel, buf + 36, &6u32.to_le_bytes());
    let st = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3405, 40, 256);
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert_eq!(read_u32(&kernel, buf + 36), 6);
    assert_eq!(read_u32(&kernel, buf + 4), 64);
    assert_eq!(read_i32(&kernel, buf + 56), 1); // all_image_info_format

    // TASK_AUDIT_TOKEN (15) still handled by the existing path.
    write(&mut kernel, buf, &[0u8; 256]);
    write(&mut kernel, buf + 28, &1u8.to_le_bytes());
    write(&mut kernel, buf + 32, &15u32.to_le_bytes());
    write(&mut kernel, buf + 36, &8u32.to_le_bytes());
    let st = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3405, 40, 256);
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert_eq!(read_u32(&kernel, buf + 36), 8);

    // Count too small returns KERN_FAILURE.
    write(&mut kernel, buf, &[0u8; 256]);
    write(&mut kernel, buf + 28, &1u8.to_le_bytes());
    write(&mut kernel, buf + 32, &20u32.to_le_bytes());
    write(&mut kernel, buf + 36, &4u32.to_le_bytes());
    let st = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3405, 40, 256);
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert_eq!(read_u32(&kernel, buf + 32), KERN_FAILURE as u32);
}

#[test]
fn special_reply_port_unbounded_receive_reports_port_died() {
    let mut kernel = Kernel::new();
    let rcv = map_scratch(&mut kernel, 0x1000);
    let special = kernel
        .ports
        .allocate_send_receive(PortKind::SpecialReplyPort);
    let st = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 64, special as u64, 0, 0],
    );
    assert_eq!(st.x[0], MACH_RCV_PORT_DIED);

    // A regular port keeps the historical non-blocking timeout status.
    let ordinary = kernel.ports.allocate_receive(PortKind::Generic);
    let st = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 64, ordinary as u64, 0, 0],
    );
    assert_eq!(st.x[0], MACH_RCV_TIMED_OUT);
}

#[test]
fn task_get_special_port_bootstrap_is_null_without_launchd() {
    let mut kernel = Kernel::new();
    let buf = map_scratch(&mut kernel, 0x1000);
    write(&mut kernel, buf, &[0u8; 128]);
    write(&mut kernel, buf + 28, &1u8.to_le_bytes());
    write(&mut kernel, buf + 32, &4u32.to_le_bytes());
    let st = send_kobject(&mut kernel, buf, TASK_SELF_PORT, 3409, 36, 128);
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert_eq!(read_u32(&kernel, buf + 28), MACH_PORT_NULL);
}


fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    assert_eq!(kernel.handle_syscall(&mut state), SyscallOutcome::Continue);
    state
}

fn temp_root(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "macsandbox-kernel-appcompat-{}-{}-{}",
        std::process::id(),
        tag,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn put_cstr(kernel: &mut Kernel, addr: u64, s: &str) {
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    write(kernel, addr, &bytes);
}

#[test]
fn writev_readv_and_preadv_cover_multiple_iovecs() {
    let root = temp_root("iov");
    let mut kernel = Kernel::new();
    kernel.attach_vfs(macsandbox_vfs::Vfs::new(root.clone()));
    let scratch = map_scratch(&mut kernel, 0x4000);

    // Open /dev/null and write two buffers via writev_nocancel.
    put_cstr(&mut kernel, scratch, "/dev/null");
    let st = call_bsd(&mut kernel, SYS_OPEN, &[scratch, 1, 0]);
    assert!(!st.carry());
    let fd = st.x[0];
    let a = scratch + 0x100;
    let b = scratch + 0x200;
    put_cstr(&mut kernel, a, "hello ");
    put_cstr(&mut kernel, b, "world");
    let iov = scratch + 0x300;
    let mut raw_iov = [0u8; 32];
    raw_iov[0..8].copy_from_slice(&a.to_le_bytes());
    raw_iov[8..16].copy_from_slice(&6u64.to_le_bytes());
    raw_iov[16..24].copy_from_slice(&b.to_le_bytes());
    raw_iov[24..32].copy_from_slice(&5u64.to_le_bytes());
    write(&mut kernel, iov, &raw_iov);
    let st = call_bsd(&mut kernel, SYS_WRITEV_NOCANCEL, &[fd, iov, 2]);
    assert!(!st.carry());
    assert_eq!(st.x[0], 11);

    // readv from the synthetic /etc/passwd into two buffers.
    put_cstr(&mut kernel, scratch + 0x400, "/etc/passwd");
    let st = call_bsd(&mut kernel, SYS_OPEN, &[scratch + 0x400, 0, 0]);
    assert!(!st.carry());
    let fd = st.x[0];
    let r1 = scratch + 0x500;
    let r2 = scratch + 0x600;
    let mut raw_iov = [0u8; 32];
    raw_iov[0..8].copy_from_slice(&r1.to_le_bytes());
    raw_iov[8..16].copy_from_slice(&8u64.to_le_bytes());
    raw_iov[16..24].copy_from_slice(&r2.to_le_bytes());
    raw_iov[24..32].copy_from_slice(&8u64.to_le_bytes());
    write(&mut kernel, iov, &raw_iov);
    let st = call_bsd(&mut kernel, SYS_READV, &[fd, iov, 2]);
    assert!(!st.carry());
    assert_eq!(st.x[0], 16);
    let mut got = Vec::new();
    got.extend_from_slice(kernel.memory.read_bytes(r1, 8).unwrap());
    got.extend_from_slice(kernel.memory.read_bytes(r2, 8).unwrap());
    assert!(got.starts_with(b"##\n# Synt"));

    // preadv reads at an explicit offset without moving the descriptor offset.
    raw_iov[0..8].copy_from_slice(&r1.to_le_bytes());
    raw_iov[8..16].copy_from_slice(&4u64.to_le_bytes());
    raw_iov[16..24].copy_from_slice(&r2.to_le_bytes());
    raw_iov[24..32].copy_from_slice(&4u64.to_le_bytes());
    write(&mut kernel, iov, &raw_iov);
    let st = call_bsd(&mut kernel, SYS_PREADV, &[fd, iov, 2, 0]);
    assert!(!st.carry());
    assert_eq!(st.x[0], 8);
    assert_eq!(kernel.memory.read_bytes(r1, 4).unwrap(), b"##\n#");
    let st = call_bsd(&mut kernel, SYS_READV, &[fd, iov, 2]);
    assert!(!st.carry());
    assert_eq!(st.x[0], 8);
    let mut after_second = Vec::new();
    after_second.extend_from_slice(kernel.memory.read_bytes(r1, 4).unwrap());
    after_second.extend_from_slice(kernel.memory.read_bytes(r2, 4).unwrap());
    assert_eq!(&after_second, b"ser data");

    // Invalid iovec count and unmapped iovec list.
    let st = call_bsd(&mut kernel, SYS_WRITEV, &[fd, iov, 2048]);
    assert!(st.carry());
    assert_eq!(st.x[0], EINVAL);
    let st = call_bsd(&mut kernel, SYS_READV, &[fd, 0x10, 1]);
    assert!(st.carry());
    assert_eq!(st.x[0], EFAULT);

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn sysctl_kern_proc_all_accepts_trailing_zero_argument() {
    let mut kernel = Kernel::new();
    let mib = map_scratch(&mut kernel, 0x100);
    let lenp = map_scratch(&mut kernel, 0x100);
    write(&mut kernel, mib, &[1i32, 14, 0, 0].iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>());
    write(&mut kernel, lenp, &0u32.to_le_bytes());
    let st = call_bsd(&mut kernel, SYS_SYSCTL, &[mib, 4, 0, lenp, 0, 0]);
    assert!(!st.carry());
    assert_eq!(st.x[0], 0);
    assert_eq!(read_u32(&kernel, lenp), 648);
}
