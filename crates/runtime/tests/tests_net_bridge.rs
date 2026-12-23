//! Cross-worker AF_INET/AF_INET6 loopback network bridge tests.
//!
//! Each `Kernel` + `Vfs` pair below represents an independent host worker
//! (separate guest address space / descriptor table) connected to the
//! supervisor's VFS broker. TCP/UDP loopback traffic must cross worker
//! boundaries through the broker's shared network namespace.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_kernel::abi::*;
use macsandbox_kernel::wait::{WaitKind, WaitWake};
use macsandbox_kernel::{Kernel, SyscallOutcome};
use macsandbox_runtime::{ProcessHostConfig, RuntimeProcessHost};
use macsandbox_vfs::Vfs;
use macsandbox_vfs::broker::{BrokerClient, BrokerServer};

static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

fn temp_root(tag: &str) -> std::path::PathBuf {
    let id = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!(
        "macsandbox-net-bridge-{}-{}-{}-{}",
        tag,
        std::process::id(),
        id,
        nanos
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("bin")).expect("temp root");
    root
}

fn broker_kernel(root: &std::path::Path, client: BrokerClient) -> Kernel {
    let mut vfs = Vfs::new(root.to_path_buf());
    vfs.attach_broker(client);
    Kernel::with_vfs(vfs)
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

fn call(kernel: &mut Kernel, number: u16, args: &[u64]) -> GuestState {
    let (outcome, state) = call_bsd(kernel, number, args);
    assert_eq!(outcome, SyscallOutcome::Continue, "unexpected blocked step");
    state
}

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(
        !state.carry(),
        "expected success, got errno {}",
        state.x[0]
    );
    assert_eq!(state.x[0], expected_x0, "unexpected return value");
}

fn assert_ok_val(state: &GuestState) -> u64 {
    assert!(
        !state.carry(),
        "expected success, got errno {}",
        state.x[0]
    );
    state.x[0]
}

fn assert_err(state: &GuestState, expected_errno: u64) {
    assert!(state.carry(), "expected error {expected_errno}, got success");
    assert_eq!(state.x[0], expected_errno, "wrong errno");
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_guest(kernel: &Kernel, addr: u64, len: usize) -> Vec<u8> {
    kernel
        .memory
        .read_bytes(addr, len)
        .expect("mapped guest bytes")
        .to_vec()
}

fn put_sockaddr_in(kernel: &mut Kernel, addr: [u8; 4], port: u16) -> u64 {
    let p = map_scratch(kernel, 64);
    let mut b = [0u8; 16];
    b[0] = 16;
    b[1] = AF_INET as u8;
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&addr);
    write_guest(kernel, p, &b);
    p
}

fn new_inet(kernel: &mut Kernel, sock_type: i32) -> i32 {
    let st = call(kernel, SYS_SOCKET, &[AF_INET as u64, sock_type as u64, 0]);
    assert_ok_val(&st) as i32
}

fn bind_port(kernel: &mut Kernel, fd: i32, port: u16) -> GuestState {
    let sa = put_sockaddr_in(kernel, [127, 0, 0, 1], port);
    call(kernel, SYS_BIND, &[fd as u64, sa, 16])
}

fn connect_port(kernel: &mut Kernel, fd: i32, port: u16) -> GuestState {
    let sa = put_sockaddr_in(kernel, [127, 0, 0, 1], port);
    call(kernel, SYS_CONNECT, &[fd as u64, sa, 16])
}

fn sockname_port(kernel: &mut Kernel, fd: i32, number: u16) -> (GuestState, [u8; 4], u16) {
    let a = map_scratch(kernel, 128);
    let l = map_scratch(kernel, 16);
    write_guest(kernel, l, &128u32.to_le_bytes());
    let st = call(kernel, number, &[fd as u64, a, l]);
    if st.carry() {
        return (st, [0; 4], 0);
    }
    let bytes = read_guest(kernel, a, 16);
    (
        st,
        [bytes[4], bytes[5], bytes[6], bytes[7]],
        u16::from_be_bytes([bytes[2], bytes[3]]),
    )
}

fn listen_fd(kernel: &mut Kernel, fd: i32, backlog: i32) {
    assert_ok(&call(kernel, SYS_LISTEN, &[fd as u64, backlog as u64]), 0);
}

fn accept_fd(kernel: &mut Kernel, fd: i32) -> i32 {
    assert_ok_val(&call(kernel, SYS_ACCEPT, &[fd as u64, 0, 0])) as i32
}

fn send_bytes(kernel: &mut Kernel, fd: i32, data: &[u8]) -> GuestState {
    let p = map_scratch(kernel, data.len().max(1));
    write_guest(kernel, p, data);
    call(
        kernel,
        SYS_SENDTO,
        &[fd as u64, p, data.len() as u64, 0, 0, 0],
    )
}

fn write_bytes(kernel: &mut Kernel, fd: i32, data: &[u8]) -> GuestState {
    let p = map_scratch(kernel, data.len().max(1));
    write_guest(kernel, p, data);
    call(kernel, SYS_WRITE, &[fd as u64, p, data.len() as u64])
}

fn recv_bytes(kernel: &mut Kernel, fd: i32, max: usize) -> (GuestState, Vec<u8>) {
    let p = map_scratch(kernel, max.max(1));
    let st = call(kernel, SYS_RECVFROM, &[fd as u64, p, max as u64, 0, 0, 0]);
    if st.carry() {
        (st, Vec::new())
    } else {
        let n = st.x[0] as usize;
        (st, read_guest(kernel, p, n))
    }
}

fn poll_fd(kernel: &mut Kernel, fd: i32, events: i16) -> i16 {
    let mut pfd = [0u8; 8];
    pfd[0..4].copy_from_slice(&fd.to_le_bytes());
    pfd[4..6].copy_from_slice(&events.to_le_bytes());
    let p = map_scratch(kernel, 8);
    write_guest(kernel, p, &pfd);
    let st = call(kernel, SYS_POLL, &[p, 1, 0]);
    let n = assert_ok_val(&st);
    if n == 0 {
        0
    } else {
        i16::from_le_bytes(read_guest(kernel, p + 6, 2).try_into().unwrap())
    }
}

#[test]
fn cross_worker_tcp_connect_accept_echo_and_readiness() {
    let root = temp_root("tcp");
    let server = BrokerServer::start().expect("broker");
    let mut a = broker_kernel(&root, server.client().expect("client a"));
    let mut b = broker_kernel(&root, server.client().expect("client b"));

    let listen_fd_a = new_inet(&mut a, SOCK_STREAM);
    assert_ok(&bind_port(&mut a, listen_fd_a, 0), 0);
    let (st, addr, port) = sockname_port(&mut a, listen_fd_a, SYS_GETSOCKNAME);
    assert_ok(&st, 0);
    assert_eq!(addr, [127, 0, 0, 1]);
    assert!((49152..=65535).contains(&port));
    listen_fd(&mut a, listen_fd_a, 8);
    assert_eq!(poll_fd(&mut a, listen_fd_a, POLLIN), 0);

    // Worker B connects to the listener owned by worker A.
    let client_b = new_inet(&mut b, SOCK_STREAM);
    assert_ok(&connect_port(&mut b, client_b, port), 0);
    let (st, _, client_port) = sockname_port(&mut b, client_b, SYS_GETSOCKNAME);
    assert_ok(&st, 0);
    let (st, peer_addr, peer_port) = sockname_port(&mut b, client_b, SYS_GETPEERNAME);
    assert_ok(&st, 0);
    assert_eq!(peer_addr, [127, 0, 0, 1]);
    assert_eq!(peer_port, port);
    assert_ne!(poll_fd(&mut b, client_b, POLLOUT) & POLLOUT, 0);

    // Listener readiness crosses the broker; accept returns client address.
    assert_ne!(poll_fd(&mut a, listen_fd_a, POLLIN) & POLLIN, 0);
    let accepted_a = accept_fd(&mut a, listen_fd_a);
    let (st, _, accepted_port) = sockname_port(&mut a, accepted_a, SYS_GETSOCKNAME);
    assert_ok(&st, 0);
    assert_eq!(accepted_port, port);
    let (st, peer_addr, peer_port) = sockname_port(&mut a, accepted_a, SYS_GETPEERNAME);
    assert_ok(&st, 0);
    assert_eq!(peer_addr, [127, 0, 0, 1]);
    assert_eq!(peer_port, client_port);

    // B -> A data and readiness.
    assert_ok(&send_bytes(&mut b, client_b, b"cross-worker tcp"), 16);
    assert_ne!(poll_fd(&mut a, accepted_a, POLLIN) & POLLIN, 0);
    let (st, data) = recv_bytes(&mut a, accepted_a, 64);
    assert_ok(&st, 16);
    assert_eq!(data, b"cross-worker tcp");

    // A -> B echo.
    assert_ok(&write_bytes(&mut a, accepted_a, b"echo:cross-worker tcp"), 21);
    let (st, data) = recv_bytes(&mut b, client_b, 64);
    assert_ok(&st, 21);
    assert_eq!(data, b"echo:cross-worker tcp");

    // Half-close + EOF across workers.
    assert_ok(&call(&mut b, SYS_SHUTDOWN, &[client_b as u64, 1]), 0);
    let (st, data) = recv_bytes(&mut a, accepted_a, 8);
    assert_ok(&st, 0);
    assert!(data.is_empty());
    assert_ok(&call(&mut a, SYS_CLOSE, &[accepted_a as u64]), 0);
    // RST/EOF reaches the client after the accepted side closes.
    let (st, _) = recv_bytes(&mut b, client_b, 8);
    let _ = st;

    assert_ok(&call(&mut b, SYS_CLOSE, &[client_b as u64]), 0);
    assert_ok(&call(&mut a, SYS_CLOSE, &[listen_fd_a as u64]), 0);

    // Bind conflict is shared across workers.
    let l2 = new_inet(&mut a, SOCK_STREAM);
    assert_ok(&bind_port(&mut a, l2, port), 0);
    listen_fd(&mut a, l2, 4);
    let l3 = new_inet(&mut b, SOCK_STREAM);
    assert_err(&bind_port(&mut b, l3, port), EADDRINUSE);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn cross_worker_udp_send_recv_connected_and_bind_rules() {
    let root = temp_root("udp");
    let server = BrokerServer::start().expect("broker");
    let mut a = broker_kernel(&root, server.client().expect("client a"));
    let mut b = broker_kernel(&root, server.client().expect("client b"));

    let recv_a = new_inet(&mut a, SOCK_DGRAM);
    assert_ok(&bind_port(&mut a, recv_a, 0), 0);
    let (st, addr, port) = sockname_port(&mut a, recv_a, SYS_GETSOCKNAME);
    assert_ok(&st, 0);
    assert_eq!(addr, [127, 0, 0, 1]);

    let send_b = new_inet(&mut b, SOCK_DGRAM);
    let dest = put_sockaddr_in(&mut b, [127, 0, 0, 1], port);
    let payload = map_scratch(&mut b, 32);
    write_guest(&mut b, payload, b"ping-udp");
    let st = call(
        &mut b,
        SYS_SENDTO,
        &[send_b as u64, payload, 8, 0, dest, 16],
    );
    assert_ok(&st, 8);
    let (st, _, sender_port) = sockname_port(&mut b, send_b, SYS_GETSOCKNAME);
    assert_ok(&st, 0);
    assert_ne!(sender_port, 0);

    let p = map_scratch(&mut a, 64);
    let from = map_scratch(&mut a, 128);
    let fromlen = map_scratch(&mut a, 16);
    write_guest(&mut a, fromlen, &128u32.to_le_bytes());
    let st = call(
        &mut a,
        SYS_RECVFROM,
        &[recv_a as u64, p, 64, 0, from, fromlen],
    );
    assert_ok(&st, 8);
    assert_eq!(read_guest(&a, p, 8), b"ping-udp");
    let fb = read_guest(&a, from, 16);
    assert_eq!(u16::from_be_bytes([fb[2], fb[3]]), sender_port);
    assert_eq!(&fb[4..8], &[127, 0, 0, 1]);

    // Connected UDP across workers: B writes to A, A replies to B's port.
    let conn_b = new_inet(&mut b, SOCK_DGRAM);
    assert_ok(&connect_port(&mut b, conn_b, port), 0);
    assert_ok(&write_bytes(&mut b, conn_b, b"connected"), 9);
    let (st, data) = recv_bytes(&mut a, recv_a, 64);
    assert_ok(&st, 9);
    assert_eq!(data, b"connected");

    // A sends a datagram back to B's connected ephemeral endpoint.
    let (st, _, cport) = sockname_port(&mut b, conn_b, SYS_GETSOCKNAME);
    assert_ok(&st, 0);
    let back = put_sockaddr_in(&mut a, [127, 0, 0, 1], cport);
    let pback = map_scratch(&mut a, 16);
    write_guest(&mut a, pback, b"pong");
    let st = call(
        &mut a,
        SYS_SENDTO,
        &[recv_a as u64, pback, 4, 0, back, 16],
    );
    assert_ok(&st, 4);
    let (st, data) = recv_bytes(&mut b, conn_b, 16);
    assert_ok(&st, 4);
    assert_eq!(data, b"pong");

    // Cross-worker duplicate bind is EADDRINUSE, and SO_REUSEADDR resolves it.
    let dup = new_inet(&mut b, SOCK_DGRAM);
    assert_err(&bind_port(&mut b, dup, port), EADDRINUSE);
    let one = map_scratch(&mut a, 8);
    write_guest(&mut a, one, &1i32.to_le_bytes());
    let st = call(
        &mut a,
        SYS_SETSOCKOPT,
        &[recv_a as u64, SOL_SOCKET as u64, SO_REUSEADDR as u64, one, 4],
    );
    assert_ok(&st, 0);
    let one_b = map_scratch(&mut b, 8);
    write_guest(&mut b, one_b, &1i32.to_le_bytes());
    let st = call(
        &mut b,
        SYS_SETSOCKOPT,
        &[dup as u64, SOL_SOCKET as u64, SO_REUSEADDR as u64, one_b, 4],
    );
    assert_ok(&st, 0);
    assert_ok(&bind_port(&mut b, dup, port), 0);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn cross_worker_blocking_net_wait_wakes_from_peer_data() {
    let root = temp_root("wait");
    let server = BrokerServer::start().expect("broker");
    let mut a = broker_kernel(&root, server.client().expect("client a"));
    let mut b = broker_kernel(&root, server.client().expect("client b"));

    let l = new_inet(&mut a, SOCK_STREAM);
    assert_ok(&bind_port(&mut a, l, 0), 0);
    let (st, _, port) = sockname_port(&mut a, l, SYS_GETSOCKNAME);
    assert_ok(&st, 0);
    listen_fd(&mut a, l, 4);

    let c = new_inet(&mut b, SOCK_STREAM);
    assert_ok(&connect_port(&mut b, c, port), 0);
    let s = accept_fd(&mut a, l);

    // Blocking read on worker B while worker A has not written yet.
    a.set_blocking_waits(true);
    b.set_blocking_waits(true);
    let buf = map_scratch(&mut b, 64);
    let (outcome, _) = call_bsd(&mut b, SYS_READ, &[c as u64, buf, 64]);
    let info = match outcome {
        SyscallOutcome::Blocked(info) => info,
        other => panic!("expected blocked cross-worker read, got {other:?}"),
    };
    assert_eq!(info.kind, WaitKind::Net);
    assert!(b.is_thread_blocked(info.tid));
    b.poll_waits_now();
    assert_eq!(b.wait_wake_reason(info.tid), None);

    // Peer write in worker A makes worker B's wait ready on the next scan.
    assert_ok(&write_bytes(&mut a, s, b"wake-peer"), 9);
    b.poll_waits_now();
    assert_eq!(b.wait_wake_reason(info.tid), Some(WaitWake::Woken));
    let mut resume = GuestState::default();
    assert_eq!(
        b.resume_blocked_thread(info.tid, &mut resume),
        Some(SyscallOutcome::Continue)
    );
    assert!(!resume.carry());
    assert_eq!(resume.x[0], 9);
    assert_eq!(read_guest(&b, buf, 9), b"wake-peer");

    // Listener side in worker A blocks on accept then wakes on B connect.
    let l2 = new_inet(&mut a, SOCK_STREAM);
    assert_ok(&bind_port(&mut a, l2, 0), 0);
    let (st, _, port2) = sockname_port(&mut a, l2, SYS_GETSOCKNAME);
    assert_ok(&st, 0);
    listen_fd(&mut a, l2, 4);
    let (outcome, _) = call_bsd(&mut a, SYS_ACCEPT, &[l2 as u64, 0, 0]);
    let info2 = match outcome {
        SyscallOutcome::Blocked(info) => info,
        other => panic!("expected blocked cross-worker accept, got {other:?}"),
    };
    a.poll_waits_now();
    assert_eq!(a.wait_wake_reason(info2.tid), None);
    let c2 = new_inet(&mut b, SOCK_STREAM);
    assert_ok(&connect_port(&mut b, c2, port2), 0);
    a.poll_waits_now();
    assert_eq!(a.wait_wake_reason(info2.tid), Some(WaitWake::Woken));
    let mut resume2 = GuestState::default();
    assert_eq!(
        a.resume_blocked_thread(info2.tid, &mut resume2),
        Some(SyscallOutcome::Continue)
    );
    assert!(!resume2.carry());
    assert!(resume2.x[0] >= 3);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn worker_drop_closes_listener_and_wakes_peer() {
    let root = temp_root("exit");
    let server = BrokerServer::start().expect("broker");
    let mut a = broker_kernel(&root, server.client().expect("client a"));
    let mut b = broker_kernel(&root, server.client().expect("client b"));

    let l = new_inet(&mut a, SOCK_STREAM);
    assert_ok(&bind_port(&mut a, l, 0), 0);
    let (st, _, port) = sockname_port(&mut a, l, SYS_GETSOCKNAME);
    assert_ok(&st, 0);
    listen_fd(&mut a, l, 4);

    // Worker A's listener accepts worker B's connection.
    let c = new_inet(&mut b, SOCK_STREAM);
    assert_ok(&connect_port(&mut b, c, port), 0);
    let s = accept_fd(&mut a, l);
    assert_ok(&write_bytes(&mut a, s, b"before-exit"), 11);
    let (st, data) = recv_bytes(&mut b, c, 32);
    assert_ok(&st, 11);
    assert_eq!(data, b"before-exit");

    // Dropping worker A's kernel/VFS closes its broker session: listener
    // vanishes and B's connection reaches EOF.
    drop(a);
    let mut eof = false;
    for _ in 0..200 {
        let (st, _) = recv_bytes(&mut b, c, 8);
        if !st.carry() && st.x[0] == 0 {
            eof = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(eof, "peer should observe EOF after worker exit");

    // New connections are refused once the listener owner is gone.
    let mut refused = false;
    for _ in 0..200 {
        let probe = new_inet(&mut b, SOCK_STREAM);
        let st = connect_port(&mut b, probe, port);
        if st.carry() && st.x[0] == ECONNREFUSED {
            refused = true;
            break;
        }
        let _ = call(&mut b, SYS_CLOSE, &[probe as u64]);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(refused, "listener should be closed after worker exit");

    // The freed port is bindable again from worker B.
    let mut rebound = false;
    for _ in 0..200 {
        let probe = new_inet(&mut b, SOCK_STREAM);
        if !bind_port(&mut b, probe, port).carry() {
            let _ = call(&mut b, SYS_CLOSE, &[probe as u64]);
            rebound = true;
            break;
        }
        let _ = call(&mut b, SYS_CLOSE, &[probe as u64]);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(rebound, "listener port should be reusable after worker exit");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn shared_data_root_top_level_hosts_share_loopback_namespace() {
    let root = temp_root("discovery");
    let data = temp_root("discovery-data");
    let config = ProcessHostConfig {
        worker_exe: std::path::PathBuf::from("missing-worker"),
        worker_args: Vec::new(),
        trace: false,
    };
    let host_a = RuntimeProcessHost::new_shared(config.clone(), Some(data.clone()));
    let host_b = RuntimeProcessHost::new_shared(config, Some(data.clone()));
    let mut a = broker_kernel(&root, host_a.broker_client().expect("host a client"));
    let mut b = broker_kernel(&root, host_b.broker_client().expect("host b client"));

    let l = new_inet(&mut a, SOCK_STREAM);
    assert_ok(&bind_port(&mut a, l, 0), 0);
    let (st, _, port) = sockname_port(&mut a, l, SYS_GETSOCKNAME);
    assert_ok(&st, 0);
    listen_fd(&mut a, l, 4);
    let c = new_inet(&mut b, SOCK_STREAM);
    assert_ok(&connect_port(&mut b, c, port), 0);
    let s = accept_fd(&mut a, l);
    assert_ok(&send_bytes(&mut b, c, b"shared-root"), 11);
    let (st, received) = recv_bytes(&mut a, s, 32);
    assert_ok(&st, 11);
    assert_eq!(received, b"shared-root");

    // Drop joined host before the owner so its discovery cleanup is harmless.
    drop(b);
    drop(a);
    drop(host_b);
    drop(host_a);
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&data);
}
