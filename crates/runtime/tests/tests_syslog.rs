//! Cross-worker integration tests for synthetic system logging: the shared
//! broker log ring, `/var/run/syslog` sink interception across workers,
//! `com.apple.system.logger` bootstrap resolution/Mach capture, persistence,
//! node cleanup and non-blocking behavior without a broker.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_kernel::abi::*;
use macsandbox_kernel::syslog::{
    LOG_SERVICE_NAME, LogChannel, SYSLOG_SYNTHETIC_GID, is_socket_path,
};
use macsandbox_kernel::{Kernel, SyscallOutcome};
use macsandbox_runtime::{MachBridgeClient, MachBroker};
use macsandbox_vfs::Vfs;
use macsandbox_vfs::abi as vabi;

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    assert_eq!(kernel.handle_syscall(&mut state), SyscallOutcome::Continue);
    state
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

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_bytes(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_bytes(kernel: &Kernel, addr: u64, len: usize) -> Vec<u8> {
    kernel
        .memory
        .read_bytes(addr, len)
        .expect("guest read")
        .to_vec()
}

fn temp_root(tag: &str) -> PathBuf {
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!(
        "macsandbox-runtime-syslog-{}-{tag}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("bin")).expect("temp root");
    root
}

fn new_worker(broker: &MachBroker, node: u32, pid: i32, vfs_root: &Path) -> Kernel {
    let mut kernel = Kernel::new();
    kernel.set_process(pid, 1, "/bin/syslog-test");
    kernel.attach_vfs(Vfs::new(vfs_root.to_path_buf()));
    let client = MachBridgeClient::connect(&broker.endpoint(), node, pid).expect("connect");
    kernel.set_mach_bridge(Box::new(client));
    kernel
}

fn put_sockaddr(kernel: &mut Kernel, path: &str) -> u64 {
    let addr = map_scratch(kernel, 0x1000);
    let mut bytes = [0u8; 106];
    bytes[0] = 106;
    bytes[1] = AF_UNIX as u8;
    let copy = path.len().min(103);
    bytes[2..2 + copy].copy_from_slice(&path.as_bytes()[..copy]);
    write_bytes(kernel, addr, &bytes);
    addr
}

fn open_log_socket(kernel: &mut Kernel, path: &str) -> i32 {
    let st = call_bsd(
        kernel,
        SYS_SOCKET,
        &[AF_UNIX as u64, vabi::SOCK_DGRAM as u64, 0],
    );
    assert!(!st.carry(), "socket failed: {}", st.x[0]);
    let fd = st.x[0] as i32;
    let sa = put_sockaddr(kernel, path);
    let st = call_bsd(kernel, SYS_CONNECT, &[fd as u64, sa, 106]);
    assert!(!st.carry(), "connect {path} failed: {}", st.x[0]);
    fd
}

fn send_to_sink(kernel: &mut Kernel, fd: i32, bytes: &[u8]) -> u64 {
    let buf = map_scratch(kernel, bytes.len().max(1));
    write_bytes(kernel, buf, bytes);
    let st = call_bsd(kernel, SYS_WRITE, &[fd as u64, buf, bytes.len() as u64]);
    assert!(!st.carry(), "write failed: {}", st.x[0]);
    assert_eq!(st.x[0], bytes.len() as u64);
    st.x[0]
}

fn os_log_simple_packet(message: &str, subsystem: &str, kind: u8) -> Vec<u8> {
    let mut first = message.as_bytes().to_vec();
    first.push(0);
    let mut second = subsystem.as_bytes().to_vec();
    second.push(0);
    let mut packet = vec![0u8; 104];
    packet[0..2].copy_from_slice(&(first.len() as u16).to_le_bytes());
    packet[2..4].copy_from_slice(&(second.len() as u16).to_le_bytes());
    packet[4] = kind;
    packet[5..8].copy_from_slice(&[0xaa, 0x55, 0x77]);
    packet.extend_from_slice(&first);
    packet.extend_from_slice(&second);
    packet
}

fn write_request(
    kernel: &mut Kernel,
    buf: u64,
    bits: u32,
    remote: u32,
    local: u32,
    id: i32,
    body: &[u8],
) -> usize {
    let size = 24 + body.len();
    let mut bytes = vec![0u8; size];
    bytes[0..4].copy_from_slice(&bits.to_le_bytes());
    bytes[4..8].copy_from_slice(&(size as u32).to_le_bytes());
    bytes[8..12].copy_from_slice(&remote.to_le_bytes());
    bytes[12..16].copy_from_slice(&local.to_le_bytes());
    bytes[20..24].copy_from_slice(&id.to_le_bytes());
    bytes[24..].copy_from_slice(body);
    write_bytes(kernel, buf, &bytes);
    size
}

fn send_raw(kernel: &mut Kernel, buf: u64, size: usize) -> u64 {
    call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[buf, MACH_SEND_MSG, size as u64, 0, 0, 0, 0],
    )
    .x[0]
}

fn recv_raw(kernel: &mut Kernel, rcv_name: u32, buf: u64, size: u32) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        kernel.poll_mach_bridge();
        let st = call_mach(
            kernel,
            MACH_MSG_TRAP,
            &[buf, MACH_RCV_MSG, 0, size as u64, rcv_name as u64, 0, 0],
        );
        if st.x[0] == MACH_MSG_SUCCESS {
            return st.x[0];
        }
        assert!(
            Instant::now() < deadline,
            "receive timed out on {rcv_name:#x} (last {:#x})",
            st.x[0]
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn cross_worker_syslog_datagram_and_os_log_simple_capture() {
    let root = temp_root("datagrams");
    let broker = MachBroker::start().expect("broker");
    let mut a = new_worker(&broker, 1000, 500, &root);
    let mut b = new_worker(&broker, 1001, 501, &root);

    // Worker A: classic text datagram over the connected /var/run/syslog sink.
    let fd_a = open_log_socket(&mut a, "/var/run/syslog");
    send_to_sink(&mut a, fd_a, b"<13>worker-a-text-message\n");

    // Worker A: launchd fast-path os_log_simple binary datagram.
    let packet = os_log_simple_packet("worker-a-oslog-message", "com.example.alpha", 16);
    send_to_sink(&mut a, fd_a, &packet);

    // Worker B: explicit sendto without connect and the simple ASL metadata
    // suffix produced by __simple_asl_send.
    let st = call_bsd(
        &mut b,
        SYS_SOCKET,
        &[AF_UNIX as u64, vabi::SOCK_DGRAM as u64, 0],
    );
    assert!(!st.carry());
    let fd_b = st.x[0] as i32;
    let sa = put_sockaddr(&mut b, "/var/run/syslog");
    let buf = map_scratch(&mut b, 0x200);
    let explicit = b"<14>worker-b-explicit-sendto";
    write_bytes(&mut b, buf, explicit);
    let st = call_bsd(
        &mut b,
        SYS_SENDTO,
        &[
            fd_b as u64,
            buf,
            explicit.len() as u64,
            0,
            sa,
            106,
        ],
    );
    assert!(!st.carry(), "sendto failed: {}", st.x[0]);
    assert_eq!(st.x[0], explicit.len() as u64);

    let fd_b_connected = open_log_socket(&mut b, "/private/var/run/syslog");
    send_to_sink(
        &mut b,
        fd_b_connected,
        b"worker-b-simple-asl [PID 501] [UID 0] [GID 0] [Time 123] [TimeNanoSec 4]\n",
    );

    let records = broker.log_records();
    assert_eq!(records.len(), 4, "records: {records:#?}");
    assert_eq!(records[0].pid, 500);
    assert_eq!(records[0].node, 1000);
    assert_eq!(records[0].channel, LogChannel::Syslog);
    assert_eq!(records[0].message, "worker-a-text-message");
    assert_eq!(records[0].level, Some(5));
    assert_eq!(records[0].facility, Some(1));

    assert_eq!(records[1].pid, 500);
    assert_eq!(records[1].channel, LogChannel::OsLog);
    assert_eq!(records[1].message, "worker-a-oslog-message");
    assert_eq!(records[1].subsystem.as_deref(), Some("com.example.alpha"));
    assert_eq!(records[1].level, Some(3));

    assert_eq!(records[2].pid, 501);
    assert_eq!(records[2].node, 1001);
    assert_eq!(records[2].message, "worker-b-explicit-sendto");
    assert_eq!(records[2].level, Some(6));

    assert_eq!(records[3].pid, 501);
    assert_eq!(records[3].message, "worker-b-simple-asl");
    assert_eq!(records[3].channel, LogChannel::Syslog);

    // Broker APIs: total/last_seq/since/clear semantics.
    let last = broker.log_last_seq();
    assert_eq!(last, 4);
    assert_eq!(broker.log_total(), 4);
    assert!(broker.log_records_since(last).is_empty());
    assert_eq!(broker.log_records_since(2).len(), 2);
    assert_eq!(broker.log_tracked_nodes(), 2);

    // Worker/process exit: node bookkeeping is cleaned up, records persist.
    drop(a);
    let deadline = Instant::now() + Duration::from_secs(3);
    while broker.log_tracked_nodes() > 1 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(broker.log_tracked_nodes(), 1);
    assert_eq!(broker.log_records().len(), 4);

    drop(b);
    let deadline = Instant::now() + Duration::from_secs(3);
    while broker.log_tracked_nodes() > 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(broker.log_tracked_nodes(), 0);
    assert_eq!(broker.log_records().len(), 4);

    broker.clear_logs();
    assert_eq!(broker.log_len(), 0);
    assert_eq!(broker.log_total(), 4);
    assert_eq!(broker.log_last_seq(), 4);

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn system_logger_bootstrap_alias_and_mach_capture() {
    let root = temp_root("mach");
    let broker = MachBroker::start().expect("broker");
    let mut k = new_worker(&broker, 2000, 600, &root);

    let service = k.bootstrap_look_up(LOG_SERVICE_NAME).expect("logger lookup");
    assert_eq!(k.ports.object_gid(service), Some(SYSLOG_SYNTHETIC_GID));
    let alias = k
        .bootstrap_look_up("com.apple.system.syslog")
        .expect("logger alias lookup");
    assert_eq!(k.ports.object_gid(alias), Some(SYSLOG_SYNTHETIC_GID));
    let logd = k.bootstrap_look_up("com.apple.logd").expect("logd lookup");
    assert_eq!(k.ports.object_gid(logd), Some(SYSLOG_SYNTHETIC_GID));

    let reply_port = call_mach(&mut k, MACH_REPLY_PORT, &[]).x[0] as u32;
    let req_buf = map_scratch(&mut k, 0x400);
    let mut body = vec![0u8; 8]; // NDR
    body.extend_from_slice(b"Message\0mach-logger-message\0com.example.asl\0");
    let id = 0x1513;
    let size = write_request(
        &mut k,
        req_buf,
        MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8),
        service,
        reply_port,
        id,
        &body,
    );
    assert_eq!(send_raw(&mut k, req_buf, size), MACH_MSG_SUCCESS);

    let rcv_buf = map_scratch(&mut k, 0x200);
    recv_raw(&mut k, reply_port, rcv_buf, 0x80);
    let reply = read_bytes(&k, rcv_buf, 36);
    let reply_id = i32::from_le_bytes(reply[20..24].try_into().unwrap());
    assert_eq!(reply_id, id + 100);
    assert_eq!(u32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);

    let records = broker.log_records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].channel, LogChannel::Asl);
    assert_eq!(records[0].node, 2000);
    assert_eq!(records[0].pid, 600);
    assert!(records[0].message.contains("mach-logger-message"));
    assert_eq!(records[0].subsystem.as_deref(), Some("com.example.asl"));

    drop(k);
    let deadline = Instant::now() + Duration::from_secs(3);
    while broker.log_tracked_nodes() > 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(broker.log_tracked_nodes(), 0);
    // Log history survives sender exit and matches the shared broker ring.
    assert_eq!(broker.log_records().len(), 1);

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn logging_without_broker_never_blocks_or_fails_senders() {
    let root = temp_root("nobroker");
    let mut k = Kernel::new();
    k.set_process(700, 1, "/bin/logger-nobroker");
    k.attach_vfs(Vfs::new(root.clone()));

    let start = Instant::now();
    let fd = open_log_socket(&mut k, "/var/run/syslog");
    send_to_sink(&mut k, fd, b"<13>local-fallback-message\n");
    let packet = os_log_simple_packet("local-oslog-fallback", "com.example.local", 1);
    send_to_sink(&mut k, fd, &packet);
    assert!(start.elapsed() < Duration::from_secs(1));

    let records = k.local_log_records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].message, "local-fallback-message");
    assert_eq!(records[1].message, "local-oslog-fallback");
    assert_eq!(records[1].channel, LogChannel::OsLog);

    // Unsupported stream sockets on the syslog path keep failing rather than
    // being treated as datagram sinks.
    let st = call_bsd(
        &mut k,
        SYS_SOCKET,
        &[AF_UNIX as u64, vabi::SOCK_STREAM as u64, 0],
    );
    let stream_fd = st.x[0] as i32;
    let sa = put_sockaddr(&mut k, "/var/run/syslog");
    let st = call_bsd(&mut k, SYS_CONNECT, &[stream_fd as u64, sa, 106]);
    assert!(st.carry(), "stream connect should not become a log sink");

    // Original socket path helper table remains in sync with the test paths.
    for path in ["/var/run/syslog", "/private/var/run/syslog", "/dev/log"] {
        assert!(is_socket_path(path));
    }

    let _ = std::fs::remove_dir_all(root);
}
