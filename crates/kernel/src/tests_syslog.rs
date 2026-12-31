//! Unit tests for the synthetic system logging parser, ring buffer and the
//! kernel intercepted `/var/run/syslog` sink (no broker attached).

use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::Vfs;
use macsandbox_vfs::abi as vabi;

use crate::abi::*;
use crate::syslog::{
    LOG_KIND_DATAGRAM, LogChannel, LogStore, is_service_name, is_socket_path, parse_datagram,
    parse_mach_request,
};
use crate::{Kernel, SyscallOutcome};

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    assert_eq!(kernel.handle_syscall(&mut state), SyscallOutcome::Continue);
    state
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn put_sockaddr(kernel: &mut Kernel, path: &str) -> u64 {
    let addr = map_scratch(kernel, 0x1000);
    let mut bytes = [0u8; 106];
    bytes[0] = 106;
    bytes[1] = AF_UNIX as u8;
    let copy = path.len().min(103);
    bytes[2..2 + copy].copy_from_slice(&path.as_bytes()[..copy]);
    write_guest(kernel, addr, &bytes);
    addr
}

fn temp_root(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!(
        "macsandbox-kernel-syslog-{}-{tag}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("bin")).expect("temp root");
    root
}

fn os_log_simple_packet(message: &str, second: &str, kind: u8) -> Vec<u8> {
    let mut first = message.as_bytes().to_vec();
    first.push(0);
    let mut tail = second.as_bytes().to_vec();
    if !tail.is_empty() {
        tail.push(0);
    }
    let mut packet = vec![0u8; 104];
    packet[0..2].copy_from_slice(&(first.len() as u16).to_le_bytes());
    packet[2..4].copy_from_slice(&(tail.len() as u16).to_le_bytes());
    packet[4] = kind;
    // Bytes 5..8 come from uninitialized stack in __os_log_simple_send; the
    // decoder must tolerate arbitrary padding there.
    packet[5..8].copy_from_slice(&[0xaa, 0x55, 0x77]);
    packet.extend_from_slice(&first);
    packet.extend_from_slice(&tail);
    packet
}

#[test]
fn parses_os_log_simple_binary_datagram() {
    let packet = os_log_simple_packet("hello from os_log", "com.example.subsystem", 1);
    let parsed = parse_datagram(&packet);
    assert_eq!(parsed.channel, LogChannel::OsLog);
    assert_eq!(parsed.level, Some(6)); // info
    assert_eq!(parsed.subsystem.as_deref(), Some("com.example.subsystem"));
    assert_eq!(parsed.message, "hello from os_log");

    let packet = os_log_simple_packet("error happened", "custom-category", 16);
    let parsed = parse_datagram(&packet);
    assert_eq!(parsed.channel, LogChannel::OsLog);
    assert_eq!(parsed.level, Some(3)); // err
    assert_eq!(parsed.category.as_deref(), Some("custom-category"));
    assert_eq!(parsed.message, "error happened");

    let fault = parse_datagram(&os_log_simple_packet("fault text", "com.example.f", 17));
    assert_eq!(fault.level, Some(2));
    let debug = parse_datagram(&os_log_simple_packet("debug text", "", 2));
    assert_eq!(debug.level, Some(7));
    assert_eq!(debug.subsystem, None);
}

#[test]
fn parses_syslog_text_priority_and_simple_asl_suffix() {
    let parsed = parse_datagram(b"<13>hello syslog world\n");
    assert_eq!(parsed.channel, LogChannel::Syslog);
    assert_eq!(parsed.facility, Some(1));
    assert_eq!(parsed.level, Some(5));
    assert_eq!(parsed.message, "hello syslog world");

    let parsed = parse_datagram(
        b"plain text [PID 42] [UID 0] [GID 0] [Time 1700000000] [TimeNanoSec 5]\n",
    );
    assert_eq!(parsed.channel, LogChannel::Syslog);
    assert_eq!(parsed.level, None);
    assert_eq!(parsed.message, "plain text");

    let parsed = parse_datagram(b"<3>critical failure\0trailing garbage");
    assert_eq!(parsed.facility, Some(0));
    assert_eq!(parsed.level, Some(3));
    assert_eq!(parsed.message, "critical failure");
}

#[test]
fn parses_mach_request_strings_best_effort() {
    let mut bytes = vec![0u8; 24];
    bytes.extend_from_slice(b"\0Message\0hello from asl service\0com.example.sub\0");
    let parsed = parse_mach_request(&bytes);
    assert_eq!(parsed.channel, LogChannel::Asl);
    assert_eq!(parsed.subsystem.as_deref(), Some("com.example.sub"));
    assert_eq!(parsed.message, "hello from asl service");

    let binary_only = parse_mach_request(&[0u8; 40]);
    assert!(binary_only.message.contains("mach log request"));
}

#[test]
fn log_store_ring_evicts_keeps_sequence_and_releases_nodes() {
    let mut store = LogStore::with_capacity(3);
    for i in 0..4 {
        let record = store.record_datagram(
            if i < 2 { 10 } else { 11 },
            100 + i,
            0,
            0,
            format!("<13>message-{i}\n").as_bytes(),
        );
        assert_eq!(record.seq, i as u64 + 1);
    }
    assert_eq!(store.total_recorded(), 4);
    assert_eq!(store.len(), 3);
    assert_eq!(store.last_seq(), 4);
    let records = store.records();
    assert_eq!(
        records.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![2, 3, 4]
    );
    assert_eq!(records[2].message, "message-3");
    assert_eq!(store.records_since(2).len(), 2);
    assert!(store.records_since(4).is_empty());
    assert_eq!(store.tracked_nodes(), 2);

    // Node exit drops client bookkeeping but log history remains readable.
    store.release_node(10);
    assert_eq!(store.tracked_nodes(), 1);
    assert_eq!(store.len(), 3);
    store.clear();
    assert!(store.is_empty());
    assert_eq!(store.last_seq(), 4);
    store.record_mach(12, 200, 0, 0, b"\0Message\0after clear\0");
    assert_eq!(store.last_seq(), 5);
}

#[test]
fn path_and_service_helpers_match_supported_names() {
    assert!(is_socket_path("/var/run/syslog"));
    assert!(is_socket_path("/private/var/run/syslog"));
    assert!(is_socket_path("/var/run/log"));
    assert!(is_socket_path("/dev/log"));
    assert!(!is_socket_path("/tmp/syslog"));
    assert!(is_service_name("com.apple.system.logger"));
    assert!(is_service_name("com.apple.system.syslog"));
    assert!(is_service_name("com.apple.system.syslog.master"));
    assert!(is_service_name("com.apple.system.syslog.1000"));
    assert!(is_service_name("user.uid.501.syslog.1000"));
    assert!(is_service_name("com.apple.logd"));
    assert!(is_service_name("com.apple.logd.events"));
    assert!(!is_service_name("com.apple.logd.unknown"));
    assert!(!is_service_name("user.uid.501.notify.1000"));
    assert!(!is_service_name("com.apple.system.syslog."));
    assert!(!is_service_name("com.apple.logger"));
    assert_eq!(LOG_KIND_DATAGRAM, 0);
}

#[test]
fn kernel_firehose_registration_slot_extraction_captures_os_log() {
    let root = temp_root("firehose");
    let mut kernel = Kernel::with_vfs(Vfs::new(root.clone()));
    kernel.set_process(1000, 1, "/usr/bin/logger");
    let buffer = kernel.memory.map_anon(0x2000, 0).expect("firehose buffer");
    let mut slot = vec![0u8; 0x1000];
    slot[0..2].copy_from_slice(&0x38u16.to_le_bytes());
    slot[2..4].copy_from_slice(&0xff0u16.to_le_bytes());
    let message = b"firehose-msg\0";
    slot[0xff0..0xff0 + message.len()].copy_from_slice(message);
    assert!(kernel.memory.write_bytes(buffer + 0x1000, &slot));

    kernel.note_firehose_memory_entry(0x1010, buffer, 0x2000);
    // Synthetic firehose registration message with one port descriptor for
    // the memory-entry right (descriptor name at offset 28).
    let mut registration = vec![0u8; 112];
    registration[0..4].copy_from_slice(&0x8000_0013u32.to_le_bytes());
    registration[4..8].copy_from_slice(&112u32.to_le_bytes());
    registration[20..24].copy_from_slice(&11600i32.to_le_bytes());
    registration[24..28].copy_from_slice(&1u32.to_le_bytes());
    registration[28..32].copy_from_slice(&0x1010u32.to_le_bytes());
    registration[36..40].copy_from_slice(&(17u32 << 16).to_le_bytes());
    kernel.note_firehose_registration(&registration);
    kernel.flush_firehose();
    let records = kernel.local_log_records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].channel, LogChannel::OsLog);
    assert_eq!(records[0].message, "firehose-msg");
    assert_eq!(records[0].pid, 1000);

    // Re-scanning the unchanged ring does not duplicate the record; a new
    // slot content in the same ring slot is captured once.
    kernel.flush_firehose();
    assert_eq!(kernel.local_log_records().len(), 1);
    assert!(kernel.memory.write_bytes(buffer + 0x1000, &{
        let mut updated = vec![0u8; 0x1000];
        updated[0..2].copy_from_slice(&0x38u16.to_le_bytes());
        let next = b"hello-final-check\0";
        let next_off = 0x1000 - next.len();
        updated[2..4].copy_from_slice(&(next_off as u16).to_le_bytes());
        updated[8] = 1; // changed timestamp/metadata -> new hash
        updated[next_off..].copy_from_slice(next);
        updated
    }));
    kernel.flush_firehose();
    let records = kernel.local_log_records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[1].message, "hello-final-check");

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn kernel_firehose_positions_acknowledge_ring_heads() {
    let root = temp_root("firehose-heads");
    let mut kernel = Kernel::with_vfs(Vfs::new(root.clone()));
    let buffer = kernel.memory.map_anon(0x2000, 0).expect("firehose buffer");
    kernel.note_firehose_memory_entry(0x1010, buffer, 0x2000);

    // Synthetic firehose registration with one descriptor for the
    // memory-entry right (descriptor name at offset 28).
    let mut registration = vec![0u8; 112];
    registration[0..4].copy_from_slice(&0x8000_0013u32.to_le_bytes());
    registration[4..8].copy_from_slice(&112u32.to_le_bytes());
    registration[20..24].copy_from_slice(&11600i32.to_le_bytes());
    registration[24..28].copy_from_slice(&1u32.to_le_bytes());
    registration[28..32].copy_from_slice(&0x1010u32.to_le_bytes());
    registration[36..40].copy_from_slice(&(17u32 << 16).to_le_bytes());
    kernel.note_firehose_registration(&registration);

    // Producer heads at 0x140/0x180; monotonic acknowledged positions in the
    // bank at 0x1d0/0x1e8.
    assert!(kernel.memory.write_bytes(buffer + 0x140, &7u16.to_le_bytes()));
    assert!(kernel.memory.write_bytes(buffer + 0x180, &3u16.to_le_bytes()));
    assert!(kernel.memory.write_bytes(buffer + 0x1d0, &5u64.to_le_bytes()));
    assert!(kernel.memory.write_bytes(buffer + 0x1e8, &1u64.to_le_bytes()));
    assert_eq!(kernel.firehose_flushed_positions(), (7, 3));

    // Wrapped 16-bit heads extend the 64-bit counters monotonically.
    assert!(kernel.memory.write_bytes(buffer + 0x140, &2u16.to_le_bytes()));
    assert!(kernel.memory.write_bytes(buffer + 0x180, &1u16.to_le_bytes()));
    assert!(kernel.memory.write_bytes(buffer + 0x1d0, &0xfffeu64.to_le_bytes()));
    assert!(kernel.memory.write_bytes(buffer + 0x1e8, &0xffffu64.to_le_bytes()));
    assert_eq!(kernel.firehose_flushed_positions(), (0x10002, 0x10001));

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn kernel_syslog_socket_capture_works_without_broker() {
    let root = temp_root("sink");
    let mut kernel = Kernel::with_vfs(Vfs::new(root.clone()));
    kernel.set_process(1234, 1, "/bin/logger");

    let st = call_bsd(
        &mut kernel,
        SYS_SOCKET,
        &[AF_UNIX as u64, vabi::SOCK_DGRAM as u64, 0],
    );
    assert!(!st.carry(), "socket failed: {}", st.x[0]);
    let fd = st.x[0] as i32;
    let sa = put_sockaddr(&mut kernel, "/var/run/syslog");
    let st = call_bsd(&mut kernel, SYS_CONNECT, &[fd as u64, sa, 106]);
    assert!(!st.carry(), "connect failed: {}", st.x[0]);
    let connected = call_bsd(&mut kernel, SYS_GETPEERNAME, &[fd as u64, sa, sa + 0x200]);
    assert!(!connected.carry(), "getpeername failed: {}", connected.x[0]);

    let buf = map_scratch(&mut kernel, 0x400);
    let text = b"<13>no-broker-message\n";
    write_guest(&mut kernel, buf, text);
    let st = call_bsd(&mut kernel, SYS_WRITE, &[fd as u64, buf, text.len() as u64]);
    assert!(!st.carry(), "write failed: {}", st.x[0]);
    assert_eq!(st.x[0], text.len() as u64);
    let records = kernel.local_log_records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].message, "no-broker-message");
    assert_eq!(records[0].channel, LogChannel::Syslog);
    assert_eq!(records[0].pid, 1234);
    assert_eq!(records[0].level, Some(5));

    // Explicit sendto destination works without a prior connect.
    let st = call_bsd(
        &mut kernel,
        SYS_SOCKET,
        &[AF_UNIX as u64, vabi::SOCK_DGRAM as u64, 0],
    );
    assert!(!st.carry());
    let fd2 = st.x[0] as i32;
    let dest = put_sockaddr(&mut kernel, "/dev/log");
    let packet = os_log_simple_packet("sent to /dev/log", "com.example.kernel", 0);
    write_guest(&mut kernel, buf, &packet);
    let st = call_bsd(
        &mut kernel,
        SYS_SENDTO,
        &[
            fd2 as u64,
            buf,
            packet.len() as u64,
            0,
            dest,
            106,
        ],
    );
    assert!(!st.carry(), "sendto failed: {}", st.x[0]);
    assert_eq!(st.x[0], packet.len() as u64);
    let records = kernel.local_log_records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[1].channel, LogChannel::OsLog);
    assert_eq!(records[1].message, "sent to /dev/log");
    assert_eq!(records[1].subsystem.as_deref(), Some("com.example.kernel"));

    // sendmsg on the connected sink is captured too.
    let msg = map_scratch(&mut kernel, 0x100);
    let iov = map_scratch(&mut kernel, 0x20);
    let body = b"sendmsg-message";
    write_guest(&mut kernel, buf, body);
    write_guest(&mut kernel, iov, &buf.to_le_bytes());
    write_guest(&mut kernel, iov + 8, &(body.len() as u64).to_le_bytes());
    write_guest(&mut kernel, msg, &[0u8; 64]);
    write_guest(&mut kernel, msg + 16, &iov.to_le_bytes());
    write_guest(&mut kernel, msg + 24, &1u32.to_le_bytes());
    let st = call_bsd(&mut kernel, SYS_SENDMSG, &[fd as u64, msg, 0]);
    assert!(!st.carry(), "sendmsg failed: {}", st.x[0]);
    assert_eq!(st.x[0], body.len() as u64);
    assert_eq!(kernel.local_log_records().len(), 3);
    assert_eq!(
        kernel.local_log_records()[2].message,
        "sendmsg-message"
    );

    let _ = std::fs::remove_dir_all(root);
}
