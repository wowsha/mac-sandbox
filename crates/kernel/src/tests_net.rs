//! User-mode loopback IPv4/IPv6 networking tests: TCP/UDP sockets, state
//! machine, options, poll/select/kevent readiness, blocking waits, interface
//! ioctls/sysctls and per-Kernel namespace isolation.

use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::Vfs;
use macsandbox_vfs::abi as vabi;

use crate::abi::*;
use crate::sync::kqueue::{KEVENT_SIZE, KeventQos};
use crate::wait::{WaitKind, WaitWake};
use crate::*;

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
        "expected success, got errno {} ({})",
        state.x[0],
        errno_name(state.x[0])
    );
    assert_eq!(state.x[0], expected_x0, "unexpected return value");
}

fn assert_ok_val(state: &GuestState) -> u64 {
    assert!(
        !state.carry(),
        "expected success, got errno {} ({})",
        state.x[0],
        errno_name(state.x[0])
    );
    state.x[0]
}

fn assert_err(state: &GuestState, expected_errno: u64) {
    assert!(
        state.carry(),
        "expected error {expected_errno}, got {}",
        state.x[0]
    );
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

fn put_sockaddr_in6(kernel: &mut Kernel, addr: [u8; 16], port: u16) -> u64 {
    let p = map_scratch(kernel, 64);
    let mut b = [0u8; 28];
    b[0] = 28;
    b[1] = AF_INET6 as u8;
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[8..24].copy_from_slice(&addr);
    write_guest(kernel, p, &b);
    p
}

fn get_sockaddr_in(kernel: &mut Kernel, fd: i32, number: u16) -> (u32, [u8; 4], u16) {
    let a = map_scratch(kernel, 128);
    let l = map_scratch(kernel, 16);
    write_guest(kernel, l, &128u32.to_le_bytes());
    let st = call(kernel, number, &[fd as u64, a, l]);
    assert_ok(&st, 0);
    let actual = kernel.memory.read_u32(l).unwrap();
    let bytes = read_guest(kernel, a, (actual as usize).min(128));
    assert_eq!(bytes[1] as i32, AF_INET);
    assert_eq!(bytes[0] as usize, 16);
    let port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let addr = [bytes[4], bytes[5], bytes[6], bytes[7]];
    (actual, addr, port)
}

fn new_inet(kernel: &mut Kernel, sock_type: i32) -> i32 {
    let st = call(kernel, SYS_SOCKET, &[AF_INET as u64, sock_type as u64, 0]);
    assert_ok_val(&st) as i32
}

fn new_inet6(kernel: &mut Kernel, sock_type: i32) -> i32 {
    let st = call(kernel, SYS_SOCKET, &[AF_INET6 as u64, sock_type as u64, 0]);
    assert_ok_val(&st) as i32
}

fn bind_inet(kernel: &mut Kernel, fd: i32, addr: [u8; 4], port: u16) -> GuestState {
    let sa = put_sockaddr_in(kernel, addr, port);
    call(kernel, SYS_BIND, &[fd as u64, sa, 16])
}

fn connect_inet(kernel: &mut Kernel, fd: i32, addr: [u8; 4], port: u16) -> GuestState {
    let sa = put_sockaddr_in(kernel, addr, port);
    call(kernel, SYS_CONNECT, &[fd as u64, sa, 16])
}

fn bind_inet6(kernel: &mut Kernel, fd: i32, addr: [u8; 16], port: u16) -> GuestState {
    let sa = put_sockaddr_in6(kernel, addr, port);
    call(kernel, SYS_BIND, &[fd as u64, sa, 28])
}

fn connect_inet6(kernel: &mut Kernel, fd: i32, addr: [u8; 16], port: u16) -> GuestState {
    let sa = put_sockaddr_in6(kernel, addr, port);
    call(kernel, SYS_CONNECT, &[fd as u64, sa, 28])
}

fn listen_fd(kernel: &mut Kernel, fd: i32, backlog: i32) {
    let st = call(kernel, SYS_LISTEN, &[fd as u64, backlog as u64]);
    assert_ok(&st, 0);
}

fn accept_fd(kernel: &mut Kernel, fd: i32) -> i32 {
    let st = call(kernel, SYS_ACCEPT, &[fd as u64, 0, 0]);
    assert_ok_val(&st) as i32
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
        let bytes = read_guest(kernel, p, n);
        (st, bytes)
    }
}

fn read_bytes(kernel: &mut Kernel, fd: i32, max: usize) -> (GuestState, Vec<u8>) {
    let p = map_scratch(kernel, max.max(1));
    let st = call(kernel, SYS_READ, &[fd as u64, p, max as u64]);
    if st.carry() {
        (st, Vec::new())
    } else {
        let n = st.x[0] as usize;
        let bytes = read_guest(kernel, p, n);
        (st, bytes)
    }
}

fn setsockopt_i32(kernel: &mut Kernel, fd: i32, level: i32, name: i32, value: i32) -> GuestState {
    let p = map_scratch(kernel, 16);
    write_guest(kernel, p, &value.to_le_bytes());
    call(
        kernel,
        SYS_SETSOCKOPT,
        &[fd as u64, level as u64, name as u64, p, 4],
    )
}

fn getsockopt_i32(kernel: &mut Kernel, fd: i32, level: i32, name: i32) -> (GuestState, i32) {
    let p = map_scratch(kernel, 64);
    let l = map_scratch(kernel, 16);
    write_guest(kernel, l, &64u32.to_le_bytes());
    let st = call(
        kernel,
        SYS_GETSOCKOPT,
        &[fd as u64, level as u64, name as u64, p, l],
    );
    if st.carry() {
        return (st, 0);
    }
    let v = i32::from_le_bytes(read_guest(kernel, p, 4).try_into().unwrap());
    (st, v)
}

fn getsockopt_bytes(kernel: &mut Kernel, fd: i32, level: i32, name: i32) -> (GuestState, Vec<u8>) {
    let p = map_scratch(kernel, 512);
    let l = map_scratch(kernel, 16);
    write_guest(kernel, l, &512u32.to_le_bytes());
    let st = call(
        kernel,
        SYS_GETSOCKOPT,
        &[fd as u64, level as u64, name as u64, p, l],
    );
    if st.carry() {
        return (st, Vec::new());
    }
    let n = kernel.memory.read_u32(l).unwrap() as usize;
    (st, read_guest(kernel, p, n))
}

static NEXT_TREE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct VfsTree {
    root: std::path::PathBuf,
}

impl VfsTree {
    fn new(tag: &str) -> Self {
        let id = NEXT_TREE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-kernel-net-{}-{}-{}-{}",
            tag,
            std::process::id(),
            id,
            nanos
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("bin")).expect("create temp root");
        Self { root }
    }

    fn kernel(&self) -> Kernel {
        Kernel::with_vfs(Vfs::new(self.root.clone()))
    }
}

impl Drop for VfsTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn tcp_loopback_echo_and_socket_options() {
    let tree = VfsTree::new("tcp-echo");
    let mut kernel = tree.kernel();
    let server = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&bind_inet(&mut kernel, server, [127, 0, 0, 1], 0), 0);
    let (_, srv_addr, port) = get_sockaddr_in(&mut kernel, server, SYS_GETSOCKNAME);
    assert_eq!(srv_addr, [127, 0, 0, 1]);
    assert_ne!(port, 0);
    listen_fd(&mut kernel, server, 8);

    // SO_ACCEPTCONN is true after listen; SO_TYPE reports SOCK_STREAM.
    let (st, acc) = getsockopt_i32(&mut kernel, server, SOL_SOCKET, SO_ACCEPTCONN);
    assert_ok(&st, 0);
    assert_eq!(acc, 1);
    let (st, ty) = getsockopt_i32(&mut kernel, server, SOL_SOCKET, SO_TYPE);
    assert_ok(&st, 0);
    assert_eq!(ty, SOCK_STREAM);

    // Options round-trip.
    assert_ok(
        &setsockopt_i32(&mut kernel, server, SOL_SOCKET, SO_REUSEADDR, 1),
        0,
    );
    assert_ok(
        &setsockopt_i32(&mut kernel, server, SOL_SOCKET, SO_REUSEPORT, 1),
        0,
    );
    assert_ok(
        &setsockopt_i32(&mut kernel, server, SOL_SOCKET, SO_KEEPALIVE, 1),
        0,
    );
    assert_ok(
        &setsockopt_i32(&mut kernel, server, SOL_SOCKET, SO_NOSIGPIPE, 1),
        0,
    );
    assert_ok(
        &setsockopt_i32(&mut kernel, server, SOL_SOCKET, SO_SNDBUF, 8192),
        0,
    );
    assert_ok(
        &setsockopt_i32(&mut kernel, server, SOL_SOCKET, SO_RCVBUF, 16384),
        0,
    );
    for (name, want) in [
        (SO_REUSEADDR, 1),
        (SO_REUSEPORT, 1),
        (SO_KEEPALIVE, 1),
        (SO_NOSIGPIPE, 1),
        (SO_SNDBUF, 8192),
        (SO_RCVBUF, 16384),
    ] {
        let (st, v) = getsockopt_i32(&mut kernel, server, SOL_SOCKET, name);
        assert_ok(&st, 0);
        assert_eq!(v, want, "option {name:#x}");
    }
    // Linger and timeval options.
    let linger = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, linger, &[1, 0, 0, 0, 5, 0, 0, 0]);
    let st = call(
        &mut kernel,
        SYS_SETSOCKOPT,
        &[
            server as u64,
            SOL_SOCKET as u64,
            SO_LINGER as u64,
            linger,
            8,
        ],
    );
    assert_ok(&st, 0);
    let (st, lval) = getsockopt_bytes(&mut kernel, server, SOL_SOCKET, SO_LINGER);
    assert_ok(&st, 0);
    assert_eq!(lval.len(), 8);
    assert_eq!(i32::from_le_bytes(lval[0..4].try_into().unwrap()), 1);
    assert_eq!(i32::from_le_bytes(lval[4..8].try_into().unwrap()), 5);

    let tv = map_scratch(&mut kernel, 16);
    let mut tvb = [0u8; 16];
    tvb[0..8].copy_from_slice(&2i64.to_le_bytes());
    tvb[8..12].copy_from_slice(&500_000i32.to_le_bytes());
    write_guest(&mut kernel, tv, &tvb);
    let st = call(
        &mut kernel,
        SYS_SETSOCKOPT,
        &[server as u64, SOL_SOCKET as u64, SO_RCVTIMEO as u64, tv, 16],
    );
    assert_ok(&st, 0);
    let (st, got_tv) = getsockopt_bytes(&mut kernel, server, SOL_SOCKET, SO_RCVTIMEO);
    assert_ok(&st, 0);
    assert_eq!(i64::from_le_bytes(got_tv[0..8].try_into().unwrap()), 2);

    // TCP_NODELAY and TCP info.
    assert_ok(
        &setsockopt_i32(&mut kernel, server, IPPROTO_TCP, TCP_NODELAY, 1),
        0,
    );
    let (st, nd) = getsockopt_i32(&mut kernel, server, IPPROTO_TCP, TCP_NODELAY);
    assert_ok(&st, 0);
    assert_eq!(nd, 1);

    // Connect/accept and echo both directions.
    let client = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&connect_inet(&mut kernel, client, [127, 0, 0, 1], port), 0);
    let (_, caddr, cport) = get_sockaddr_in(&mut kernel, client, SYS_GETSOCKNAME);
    assert_eq!(caddr, [127, 0, 0, 1]);
    assert_ne!(cport, 0);
    let (_, paddr, pport) = get_sockaddr_in(&mut kernel, client, SYS_GETPEERNAME);
    assert_eq!(paddr, [127, 0, 0, 1]);
    assert_eq!(pport, port);
    let accepted = accept_fd(&mut kernel, server);
    let (_, aaddr, aport) = get_sockaddr_in(&mut kernel, accepted, SYS_GETSOCKNAME);
    assert_eq!(aaddr, [127, 0, 0, 1]);
    assert_eq!(aport, port);
    let (_, peeraddr, peerport) = get_sockaddr_in(&mut kernel, accepted, SYS_GETPEERNAME);
    assert_eq!(peeraddr, [127, 0, 0, 1]);
    assert_eq!(peerport, cport);

    assert_ok(&send_bytes(&mut kernel, client, b"hello tcp"), 9);
    // FIONREAD reports queued bytes and poll/select see readability.
    let fion = map_scratch(&mut kernel, 8);
    assert_ok(
        &call(&mut kernel, SYS_IOCTL, &[accepted as u64, FIONREAD, fion]),
        0,
    );
    assert_eq!(kernel.memory.read_u32(fion).unwrap(), 9);

    let mut pfd = [0u8; 8];
    pfd[0..4].copy_from_slice(&accepted.to_le_bytes());
    pfd[4..6].copy_from_slice(&POLLIN.to_le_bytes());
    let pfds = map_scratch(&mut kernel, 8);
    write_guest(&mut kernel, pfds, &pfd);
    let st = call(&mut kernel, SYS_POLL, &[pfds, 1, 0]);
    assert_ok(&st, 1);
    let rev = i16::from_le_bytes(read_guest(&kernel, pfds + 6, 2).try_into().unwrap());
    assert_eq!(rev & POLLIN, POLLIN);

    // select read set.
    let rfds = map_scratch(&mut kernel, 128);
    write_guest(&mut kernel, rfds, &[0u8; 128]);
    let word = (accepted as usize) / 32;
    let bit = 1u32 << ((accepted as usize) % 32);
    write_guest(&mut kernel, rfds + (word * 4) as u64, &bit.to_le_bytes());
    let tv0 = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, tv0, &[0u8; 16]);
    let st = call(
        &mut kernel,
        SYS_SELECT,
        &[(accepted + 1) as u64, rfds, 0, 0, tv0],
    );
    assert_ok(&st, 1);

    // kevent EVFILT_READ readiness.
    let kq = assert_ok_val(&call(&mut kernel, SYS_KQUEUE, &[])) as i32;
    let ev = map_scratch(&mut kernel, KEVENT_SIZE * 2);
    let out = map_scratch(&mut kernel, KEVENT_SIZE * 2);
    let kev = KeventQos {
        ident: accepted as u64,
        filter: EVFILT_READ,
        flags: EV_ADD | EV_CLEAR,
        ..Default::default()
    };
    write_guest(&mut kernel, ev, &kev.encode_kevent());
    let st = call(&mut kernel, SYS_KEVENT, &[kq as u64, ev, 1, 0, 0, 0]);
    assert_ok(&st, 0);
    let st = call(&mut kernel, SYS_KEVENT, &[kq as u64, 0, 0, out, 2, 0]);
    assert_eq!(assert_ok_val(&st), 1);

    let (st, data) = recv_bytes(&mut kernel, accepted, 64);
    assert_ok(&st, 9);
    assert_eq!(data, b"hello tcp");

    // read/write syscalls work on accepted socket (through VFS net hook).
    assert_ok(&write_bytes(&mut kernel, accepted, b"world"), 5);
    let (st, data) = read_bytes(&mut kernel, client, 64);
    assert_ok(&st, 5);
    assert_eq!(data, b"world");

    // sendmsg/recvmsg with iovecs and source name.
    let payload = b"msgdata";
    let iovbuf = map_scratch(&mut kernel, 16);
    let datap = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, datap, payload);
    let mut iov = [0u8; 16];
    iov[0..8].copy_from_slice(&datap.to_le_bytes());
    iov[8..16].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    write_guest(&mut kernel, iovbuf, &iov);
    let msg = map_scratch(&mut kernel, 64);
    let mut mh = [0u8; 48];
    mh[16..24].copy_from_slice(&iovbuf.to_le_bytes());
    mh[24..28].copy_from_slice(&1i32.to_le_bytes());
    write_guest(&mut kernel, msg, &mh);
    let st = call(&mut kernel, SYS_SENDMSG, &[client as u64, msg, 0]);
    assert_ok(&st, payload.len() as u64);
    let rbuf = map_scratch(&mut kernel, 64);
    let riov = map_scratch(&mut kernel, 16);
    let mut riovb = [0u8; 16];
    riovb[0..8].copy_from_slice(&rbuf.to_le_bytes());
    riovb[8..16].copy_from_slice(&64u64.to_le_bytes());
    write_guest(&mut kernel, riov, &riovb);
    let rname = map_scratch(&mut kernel, 64);
    let rmsg = map_scratch(&mut kernel, 64);
    let mut rmh = [0u8; 48];
    rmh[0..8].copy_from_slice(&rname.to_le_bytes());
    rmh[8..12].copy_from_slice(&64u32.to_le_bytes());
    rmh[16..24].copy_from_slice(&riov.to_le_bytes());
    rmh[24..28].copy_from_slice(&1i32.to_le_bytes());
    write_guest(&mut kernel, rmsg, &rmh);
    let st = call(&mut kernel, SYS_RECVMSG, &[accepted as u64, rmsg, 0]);
    assert_ok(&st, payload.len() as u64);
    assert_eq!(read_guest(&kernel, rbuf, payload.len()), payload);
    assert_eq!(kernel.memory.read_u32(rmsg + 8).unwrap(), 16);

    // TCP_CONNECTION_INFO reports a plausible established structure.
    let (st, info) = getsockopt_bytes(&mut kernel, client, IPPROTO_TCP, TCP_CONNECTION_INFO);
    assert_ok(&st, 0);
    assert_eq!(info.len(), 112);
    assert_eq!(info[0], 4, "TCPS_ESTABLISHED");
    let (st, _) = getsockopt_bytes(&mut kernel, client, IPPROTO_TCP, TCP_INFO);
    assert_ok(&st, 0);

    // Half-close: client SHUT_WR -> server drains then EOF.
    assert_ok(&call(&mut kernel, SYS_SHUTDOWN, &[client as u64, 1]), 0);
    let (st, data) = read_bytes(&mut kernel, accepted, 8);
    assert_ok(&st, 0);
    assert!(data.is_empty());
    // Writing after SHUT_WR gets EPIPE.
    let st = write_bytes(&mut kernel, client, b"nope");
    assert_err(&st, EPIPE);

    // Closing server -> client sees EOF.
    assert_ok(&call(&mut kernel, SYS_CLOSE, &[accepted as u64]), 0);
    let (st, data) = read_bytes(&mut kernel, client, 8);
    assert_ok(&st, 0);
    assert!(data.is_empty());

    // Close both and verify immediate listener port reuse.
    assert_ok(&call(&mut kernel, SYS_CLOSE, &[client as u64]), 0);
    assert_ok(&call(&mut kernel, SYS_CLOSE, &[server as u64]), 0);
    let server2 = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&bind_inet(&mut kernel, server2, [127, 0, 0, 1], port), 0);
    listen_fd(&mut kernel, server2, 1);
}

#[test]
fn tcp_refused_backlog_rst_and_flow_control() {
    let tree = VfsTree::new("tcp-err");
    let mut kernel = tree.kernel();
    // Connect to a closed loopback port is refused immediately.
    let c = new_inet(&mut kernel, SOCK_STREAM);
    assert_err(
        &connect_inet(&mut kernel, c, [127, 0, 0, 1], 23456),
        ECONNREFUSED,
    );
    // Non-loopback destinations are unreachable.
    let c2 = new_inet(&mut kernel, SOCK_STREAM);
    assert_err(
        &connect_inet(&mut kernel, c2, [10, 0, 0, 1], 80),
        ENETUNREACH,
    );

    // Listener with backlog 1: first connection queued, second refused.
    let l = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&bind_inet(&mut kernel, l, [127, 0, 0, 1], 0), 0);
    let (_, _, port) = get_sockaddr_in(&mut kernel, l, SYS_GETSOCKNAME);
    listen_fd(&mut kernel, l, 1);
    let a = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&connect_inet(&mut kernel, a, [127, 0, 0, 1], port), 0);
    let b = new_inet(&mut kernel, SOCK_STREAM);
    assert_err(
        &connect_inet(&mut kernel, b, [127, 0, 0, 1], port),
        ECONNREFUSED,
    );
    let sacc = accept_fd(&mut kernel, l);
    let _ = b;

    // RST via SO_LINGER {1,0} close -> peer read gets ECONNRESET.
    let linger = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, linger, &[1, 0, 0, 0, 0, 0, 0, 0]);
    let st = call(
        &mut kernel,
        SYS_SETSOCKOPT,
        &[a as u64, SOL_SOCKET as u64, SO_LINGER as u64, linger, 8],
    );
    assert_ok(&st, 0);
    assert_ok(&call(&mut kernel, SYS_CLOSE, &[a as u64]), 0);
    let (st, _) = recv_bytes(&mut kernel, sacc, 8);
    assert_err(&st, ECONNRESET);
    // SO_ERROR reports and clears a pending error; after reset it is 0.
    let (st, err) = getsockopt_i32(&mut kernel, sacc, SOL_SOCKET, SO_ERROR);
    assert_ok(&st, 0);
    assert_eq!(err, 0);

    // Flow control with tiny buffers: writes fill and return EAGAIN.
    let l2 = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&bind_inet(&mut kernel, l2, [127, 0, 0, 1], 0), 0);
    let (_, _, p2) = get_sockaddr_in(&mut kernel, l2, SYS_GETSOCKNAME);
    listen_fd(&mut kernel, l2, 1);
    let cl = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(
        &setsockopt_i32(&mut kernel, cl, SOL_SOCKET, SO_SNDBUF, 1024),
        0,
    );
    assert_ok(&connect_inet(&mut kernel, cl, [127, 0, 0, 1], p2), 0);
    let sv = accept_fd(&mut kernel, l2);
    assert_ok(
        &setsockopt_i32(&mut kernel, sv, SOL_SOCKET, SO_RCVBUF, 1024),
        0,
    );
    let st = send_bytes(&mut kernel, cl, &vec![7u8; 4096]);
    assert_eq!(
        assert_ok_val(&st),
        1024,
        "stream write is bounded by the receive window"
    );
    let st = send_bytes(&mut kernel, cl, b"x");
    assert_err(&st, EAGAIN);
    let (st, data) = recv_bytes(&mut kernel, sv, 512);
    assert_ok(&st, 512);
    assert_eq!(data.len(), 512);
    let (st, rest) = recv_bytes(&mut kernel, sv, 512);
    assert_ok(&st, 512);
    assert_eq!(rest.len(), 512);
    let st = send_bytes(&mut kernel, cl, b"more");
    assert_ok(&st, 4);
}

#[test]
fn udp_loopback_send_recv_connected_and_bind_rules() {
    let tree = VfsTree::new("udp");
    let mut kernel = tree.kernel();
    let a = new_inet(&mut kernel, SOCK_DGRAM);
    assert_ok(&bind_inet(&mut kernel, a, [127, 0, 0, 1], 0), 0);
    let (_, aaddr, aport) = get_sockaddr_in(&mut kernel, a, SYS_GETSOCKNAME);
    assert_eq!(aaddr, [127, 0, 0, 1]);
    assert_ne!(aport, 0);

    let b = new_inet(&mut kernel, SOCK_DGRAM);
    let dest = put_sockaddr_in(&mut kernel, [127, 0, 0, 1], aport);
    let p = map_scratch(&mut kernel, 32);
    write_guest(&mut kernel, p, b"ping");
    let st = call(&mut kernel, SYS_SENDTO, &[b as u64, p, 4, 0, dest, 16]);
    assert_ok(&st, 4);
    let (_, baddr, bport) = get_sockaddr_in(&mut kernel, b, SYS_GETSOCKNAME);
    assert_eq!(baddr, [127, 0, 0, 1]);
    assert_ne!(bport, 0);

    let rp = map_scratch(&mut kernel, 64);
    let from = map_scratch(&mut kernel, 128);
    let fromlen = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, fromlen, &128u32.to_le_bytes());
    let st = call(
        &mut kernel,
        SYS_RECVFROM,
        &[a as u64, rp, 64, 0, from, fromlen],
    );
    assert_ok(&st, 4);
    assert_eq!(read_guest(&kernel, rp, 4), b"ping");
    let actual = kernel.memory.read_u32(fromlen).unwrap();
    assert_eq!(actual, 16);
    let fb = read_guest(&kernel, from, 16);
    assert_eq!(fb[1] as i32, AF_INET);
    assert_eq!(&fb[2..4], &bport.to_be_bytes());
    assert_eq!(&fb[4..8], &[127, 0, 0, 1]);

    // Connected UDP: connect + write/read + getpeername.
    let c = new_inet(&mut kernel, SOCK_DGRAM);
    assert_ok(&connect_inet(&mut kernel, c, [127, 0, 0, 1], aport), 0);
    let (_, _, cport) = get_sockaddr_in(&mut kernel, c, SYS_GETSOCKNAME);
    assert_ne!(cport, 0);
    let (_, peer, pport) = get_sockaddr_in(&mut kernel, c, SYS_GETPEERNAME);
    assert_eq!(peer, [127, 0, 0, 1]);
    assert_eq!(pport, aport);
    assert_ok(&write_bytes(&mut kernel, c, b"connected"), 9);
    let (st, data) = read_bytes(&mut kernel, a, 64);
    assert_ok(&st, 9);
    assert_eq!(data, b"connected");

    // Connected UDP send to a closed port: send succeeds, recv reports
    // ECONNREFUSED.
    let dead = new_inet(&mut kernel, SOCK_DGRAM);
    assert_ok(&connect_inet(&mut kernel, dead, [127, 0, 0, 1], 23457), 0);
    assert_ok(&write_bytes(&mut kernel, dead, b"x"), 1);
    let (st, _) = read_bytes(&mut kernel, dead, 8);
    assert_err(&st, ECONNREFUSED);

    // Unconnected UDP to a closed port is silently accepted.
    let un = new_inet(&mut kernel, SOCK_DGRAM);
    let dead_dest = put_sockaddr_in(&mut kernel, [127, 0, 0, 1], 23458);
    let st = call(
        &mut kernel,
        SYS_SENDTO,
        &[un as u64, p, 1, 0, dead_dest, 16],
    );
    assert_ok(&st, 1);

    // Non-loopback send fails.
    let bad_dest = put_sockaddr_in(&mut kernel, [192, 0, 2, 1], 53);
    let st = call(&mut kernel, SYS_SENDTO, &[un as u64, p, 1, 0, bad_dest, 16]);
    assert_err(&st, ENETUNREACH);

    // Unconnected send without address is EDESTADDRREQ.
    let st = call(&mut kernel, SYS_SENDTO, &[un as u64, p, 1, 0, 0, 0]);
    assert_err(&st, EDESTADDRREQ);

    // Duplicate UDP bind conflicts unless SO_REUSEADDR is set on both.
    let a2 = new_inet(&mut kernel, SOCK_DGRAM);
    assert_err(
        &bind_inet(&mut kernel, a2, [127, 0, 0, 1], aport),
        EADDRINUSE,
    );
    assert_ok(
        &setsockopt_i32(&mut kernel, a, SOL_SOCKET, SO_REUSEADDR, 1),
        0,
    );
    assert_ok(
        &setsockopt_i32(&mut kernel, a2, SOL_SOCKET, SO_REUSEADDR, 1),
        0,
    );
    assert_ok(&bind_inet(&mut kernel, a2, [127, 0, 0, 1], aport), 0);

    // UDP SO_ERROR default 0, SO_TYPE DGRAM.
    let (st, ty) = getsockopt_i32(&mut kernel, a, SOL_SOCKET, SO_TYPE);
    assert_ok(&st, 0);
    assert_eq!(ty, SOCK_DGRAM);
}

#[test]
fn bind_conflicts_ephemeral_ports_and_namespace_isolation() {
    let tree = VfsTree::new("bind");
    let mut kernel = tree.kernel();
    // Ephemeral ports distinct and in range.
    let mut ports = Vec::new();
    for _ in 0..8 {
        let s = new_inet(&mut kernel, SOCK_STREAM);
        assert_ok(&bind_inet(&mut kernel, s, [127, 0, 0, 1], 0), 0);
        let (_, addr, port) = get_sockaddr_in(&mut kernel, s, SYS_GETSOCKNAME);
        assert_eq!(addr, [127, 0, 0, 1]);
        assert!((49152..=65535).contains(&port), "ephemeral port {port}");
        assert!(!ports.contains(&port), "duplicate ephemeral port {port}");
        ports.push(port);
    }
    let port = ports[0];
    // Exact duplicate, wildcard overlap and specific-vs-wildcard conflict.
    let dup = new_inet(&mut kernel, SOCK_STREAM);
    assert_err(
        &bind_inet(&mut kernel, dup, [127, 0, 0, 1], port),
        EADDRINUSE,
    );
    let wild = new_inet(&mut kernel, SOCK_STREAM);
    assert_err(
        &bind_inet(&mut kernel, wild, [0, 0, 0, 0], port),
        EADDRINUSE,
    );
    let wild2 = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&bind_inet(&mut kernel, wild2, [0, 0, 0, 0], 0), 0);
    let (_, _, wport) = get_sockaddr_in(&mut kernel, wild2, SYS_GETSOCKNAME);
    let spec = new_inet(&mut kernel, SOCK_STREAM);
    assert_err(
        &bind_inet(&mut kernel, spec, [127, 0, 0, 1], wport),
        EADDRINUSE,
    );

    // Non-loopback bind is EADDRNOTAVAIL; unspecified/127.x accepted.
    let nonloc = new_inet(&mut kernel, SOCK_DGRAM);
    assert_err(
        &bind_inet(&mut kernel, nonloc, [10, 1, 2, 3], 0),
        EADDRNOTAVAIL,
    );
    assert_ok(&bind_inet(&mut kernel, nonloc, [127, 5, 6, 7], 0), 0);

    // TCP and UDP port namespaces are independent.
    let u = new_inet(&mut kernel, SOCK_DGRAM);
    assert_ok(&bind_inet(&mut kernel, u, [127, 0, 0, 1], port), 0);

    // Invalid family/type/protocol errors.
    let st = call(&mut kernel, SYS_SOCKET, &[AF_INET as u64, 99, 0]);
    assert_err(&st, EPROTOTYPE);
    let st = call(
        &mut kernel,
        SYS_SOCKET,
        &[AF_INET as u64, SOCK_STREAM as u64, 17],
    );
    assert_err(&st, EPROTONOSUPPORT);
    let st = call(
        &mut kernel,
        SYS_SOCKETPAIR,
        &[AF_INET as u64, SOCK_STREAM as u64, 0, 0],
    );
    assert!(st.carry());
    // Wrong sockaddr family for a socket.
    let s4 = new_inet(&mut kernel, SOCK_STREAM);
    let sa6 = put_sockaddr_in6(&mut kernel, [0; 16], 0);
    let st = call(&mut kernel, SYS_BIND, &[s4 as u64, sa6, 28]);
    assert_err(&st, EAFNOSUPPORT);

    // Namespace isolation: a second Kernel has its own loopback registry.
    let mut other = tree.kernel();
    let s_other = new_inet(&mut other, SOCK_STREAM);
    assert_ok(&bind_inet(&mut other, s_other, [127, 0, 0, 1], port), 0);
    listen_fd(&mut other, s_other, 4);
    // A client in the first kernel cannot connect to the other kernel's port
    // unless a listener exists in its own namespace.
    let c = new_inet(&mut kernel, SOCK_STREAM);
    assert_err(
        &connect_inet(&mut kernel, c, [127, 0, 0, 1], port),
        ECONNREFUSED,
    );
    // Listener in `kernel` on the same port is independent of `other`.
    let l_here = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(
        &setsockopt_i32(&mut kernel, l_here, SOL_SOCKET, SO_REUSEADDR, 1),
        0,
    );
    assert_ok(
        &setsockopt_i32(&mut kernel, l_here, SOL_SOCKET, SO_REUSEADDR, 1),
        0,
    );
    // `port` already bound to `dup`/`wild`? Actually those failed; ports[0] is
    // held by the first stream socket in `kernel`, so use a fresh port here.
    let fresh = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&bind_inet(&mut kernel, fresh, [127, 0, 0, 1], 0), 0);
    let (_, _, fport) = get_sockaddr_in(&mut kernel, fresh, SYS_GETSOCKNAME);
    listen_fd(&mut kernel, fresh, 4);
    let c2 = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&connect_inet(&mut kernel, c2, [127, 0, 0, 1], fport), 0);
    let _ = accept_fd(&mut kernel, fresh);
}

#[test]
fn ipv6_loopback_tcp_and_udp() {
    let tree = VfsTree::new("ipv6");
    let mut kernel = tree.kernel();
    let lo6 = {
        let mut a = [0u8; 16];
        a[15] = 1;
        a
    };
    let l = new_inet6(&mut kernel, SOCK_STREAM);
    assert_ok(&bind_inet6(&mut kernel, l, lo6, 0), 0);
    let a = map_scratch(&mut kernel, 128);
    let alen = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, alen, &128u32.to_le_bytes());
    let st = call(&mut kernel, SYS_GETSOCKNAME, &[l as u64, a, alen]);
    assert_ok(&st, 0);
    let bytes = read_guest(&kernel, a, 28);
    assert_eq!(bytes[0], 28);
    assert_eq!(bytes[1], AF_INET6 as u8);
    let port = u16::from_be_bytes([bytes[2], bytes[3]]);
    assert_ne!(port, 0);
    assert_eq!(&bytes[8..24], &lo6);
    listen_fd(&mut kernel, l, 4);
    let c = new_inet6(&mut kernel, SOCK_STREAM);
    assert_ok(&connect_inet6(&mut kernel, c, lo6, port), 0);
    let s = accept_fd(&mut kernel, l);
    assert_ok(&send_bytes(&mut kernel, c, b"v6tcp"), 5);
    let (st, data) = recv_bytes(&mut kernel, s, 16);
    assert_ok(&st, 5);
    assert_eq!(data, b"v6tcp");

    // IPv6 UDP.
    let u = new_inet6(&mut kernel, SOCK_DGRAM);
    assert_ok(&bind_inet6(&mut kernel, u, lo6, 0), 0);
    let ua = map_scratch(&mut kernel, 64);
    let ul = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, ul, &64u32.to_le_bytes());
    let st = call(&mut kernel, SYS_GETSOCKNAME, &[u as u64, ua, ul]);
    assert_ok(&st, 0);
    let ub = read_guest(&kernel, ua, 28);
    let uport = u16::from_be_bytes([ub[2], ub[3]]);
    let c6 = new_inet6(&mut kernel, SOCK_DGRAM);
    let dest = put_sockaddr_in6(&mut kernel, lo6, uport);
    let p = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, p, b"v6udp");
    let st = call(&mut kernel, SYS_SENDTO, &[c6 as u64, p, 5, 0, dest, 28]);
    assert_ok(&st, 5);
    let rp = map_scratch(&mut kernel, 16);
    let st = call(&mut kernel, SYS_RECVFROM, &[u as u64, rp, 16, 0, 0, 0]);
    assert_ok(&st, 5);
    assert_eq!(read_guest(&kernel, rp, 5), b"v6udp");

    // IPv4 and IPv6 port spaces are independent.
    let l4 = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&bind_inet(&mut kernel, l4, [127, 0, 0, 1], port), 0);

    // Connect to non-loopback IPv6 fails.
    let cbad = new_inet6(&mut kernel, SOCK_STREAM);
    let mut other6 = [0u8; 16];
    other6[0] = 0x20;
    other6[1] = 0x01;
    assert_err(&connect_inet6(&mut kernel, cbad, other6, 80), ENETUNREACH);
}

#[test]
fn blocking_waits_for_accept_read_and_write() {
    let tree = VfsTree::new("block");
    let mut kernel = tree.kernel();
    kernel.set_blocking_waits(true);
    let l = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&bind_inet(&mut kernel, l, [127, 0, 0, 1], 0), 0);
    let (_, _, port) = get_sockaddr_in(&mut kernel, l, SYS_GETSOCKNAME);
    listen_fd(&mut kernel, l, 4);

    // accept with no pending connection blocks.
    let (outcome, _st) = call_bsd(&mut kernel, SYS_ACCEPT, &[l as u64, 0, 0]);
    let info = match outcome {
        SyscallOutcome::Blocked(info) => info,
        _ => panic!("expected blocked accept, got {outcome:?}"),
    };
    assert_eq!(info.kind, WaitKind::Net);
    assert!(kernel.is_thread_blocked(info.tid));

    // connect from client makes the accept wait ready.
    let c = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&connect_inet(&mut kernel, c, [127, 0, 0, 1], port), 0);
    kernel.poll_waits_now();
    assert_eq!(kernel.wait_wake_reason(info.tid), Some(WaitWake::Woken));
    let mut resume_state = GuestState::default();
    let out = kernel
        .resume_blocked_thread(info.tid, &mut resume_state)
        .expect("resume accept");
    assert_eq!(out, SyscallOutcome::Continue);
    assert!(!resume_state.carry());
    let s = resume_state.x[0] as i32;
    assert!(s >= 3);

    // Blocking read: empty socket -> Blocked; peer send wakes it.
    let buf = map_scratch(&mut kernel, 64);
    let (outcome, _) = call_bsd(&mut kernel, SYS_READ, &[s as u64, buf, 64]);
    let info = match outcome {
        SyscallOutcome::Blocked(info) => info,
        other => panic!("expected blocked read, got {other:?}"),
    };
    assert_eq!(info.kind, WaitKind::Net);
    assert_ok(&send_bytes(&mut kernel, c, b"blocked-read"), 12);
    kernel.poll_waits_now();
    let mut resume_state = GuestState::default();
    kernel
        .resume_blocked_thread(info.tid, &mut resume_state)
        .expect("resume read");
    assert!(!resume_state.carry());
    assert_eq!(resume_state.x[0], 12);
    assert_eq!(read_guest(&kernel, buf, 12), b"blocked-read");

    // Blocking write: shrink buffers and fill until the next write blocks.
    assert_ok(
        &setsockopt_i32(&mut kernel, c, SOL_SOCKET, SO_SNDBUF, 1024),
        0,
    );
    assert_ok(
        &setsockopt_i32(&mut kernel, s, SOL_SOCKET, SO_RCVBUF, 1024),
        0,
    );
    let big = map_scratch(&mut kernel, 1024);
    write_guest(&mut kernel, big, &vec![9u8; 1024]);
    let (outcome, st) = call_bsd(&mut kernel, SYS_WRITE, &[c as u64, big, 1024]);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_ok(&st, 1024);
    let (outcome, _) = call_bsd(&mut kernel, SYS_WRITE, &[c as u64, big, 1024]);
    let info = match outcome {
        SyscallOutcome::Blocked(info) => info,
        other => panic!("expected blocked write, got {other:?}"),
    };
    // Reading on the server frees space and wakes the writer.
    let (st, got) = read_bytes(&mut kernel, s, 1024);
    assert_ok(&st, 1024);
    assert_eq!(got.len(), 1024);
    kernel.poll_waits_now();
    let mut resume_state = GuestState::default();
    kernel
        .resume_blocked_thread(info.tid, &mut resume_state)
        .expect("resume write");
    assert!(!resume_state.carry());
    assert_eq!(resume_state.x[0], 1024);

    // With blocking disabled, empty reads return EAGAIN (nonblocking model).
    kernel.set_blocking_waits(false);
    let (st, _) = read_bytes(&mut kernel, c, 8);
    assert_err(&st, EAGAIN);
    // O_NONBLOCK also makes a blocking-enabled socket return EAGAIN.
    kernel.set_blocking_waits(true);
    let one = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, one, &1u32.to_le_bytes());
    let st = call(&mut kernel, SYS_IOCTL, &[c as u64, FIONBIO, one]);
    assert_ok(&st, 0);
    let (st, _) = read_bytes(&mut kernel, c, 8);
    assert_err(&st, EAGAIN);
}

#[test]
fn interface_ioctls_and_sysctls_for_getifaddrs() {
    let tree = VfsTree::new("iface");
    let mut kernel = tree.kernel();
    let _s = new_inet(&mut kernel, SOCK_DGRAM);

    // sysctl NET_RT_IFLIST2 produces interface + address messages.
    let mib = [4i32, 17, 0, 0, NET_RT_IFLIST2, 0];
    let mib_ptr = map_scratch(&mut kernel, 64);
    let mut mb = Vec::new();
    for m in mib {
        mb.extend_from_slice(&m.to_le_bytes());
    }
    write_guest(&mut kernel, mib_ptr, &mb);
    let len_ptr = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, len_ptr, &0u32.to_le_bytes());
    let st = call(&mut kernel, SYS_SYSCTL, &[mib_ptr, 6, 0, len_ptr, 0, 0]);
    assert_ok(&st, 0);
    let need = kernel.memory.read_u32(len_ptr).unwrap() as usize;
    assert!(need > 0);
    let buf = map_scratch(&mut kernel, need + 64);
    write_guest(&mut kernel, len_ptr, &(need as u32).to_le_bytes());
    let st = call(&mut kernel, SYS_SYSCTL, &[mib_ptr, 6, buf, len_ptr, 0, 0]);
    assert_ok(&st, 0);
    let got = kernel.memory.read_u32(len_ptr).unwrap() as usize;
    assert_eq!(got, need);
    let data = read_guest(&kernel, buf, got);
    // Parse routing messages and collect interface names / IPv4 address.
    let mut off = 0usize;
    let mut names = Vec::new();
    let mut have_lo_ipv4 = false;
    let mut have_lo_ipv6 = false;
    while off + 4 <= data.len() {
        let msglen = u16::from_le_bytes([data[off], data[off + 1]]) as usize;
        if msglen == 0 || off + msglen > data.len() {
            break;
        }
        let ty = data[off + 3];
        if ty == RTM_IFINFO2 {
            let index = u16::from_le_bytes([data[off + 12], data[off + 13]]);
            let flags = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap());
            assert_ne!(flags & (IFF_UP as u32), 0);
            assert!(
                index == 1 || index == 2,
                "unexpected interface index {index}"
            );
            assert!(data.len() >= 160);
            // sockaddr_dl follows at 160.
            let sdl = &data[off + 160..];
            assert_eq!(sdl[1], AF_LINK as u8);
            let nlen = sdl[5] as usize;
            let name = String::from_utf8_lossy(&sdl[8..8 + nlen]).into_owned();
            names.push(name);
        } else if ty == RTM_NEWADDR {
            let addrs = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap());
            let mut p = off + 20;
            let mut i = 0u32;
            while i < 8 {
                if addrs & (1 << i) != 0 {
                    let slen = data[p] as usize;
                    let fam = data[p + 1];
                    if fam == AF_INET as u8 {
                        assert_eq!(slen, 16);
                        have_lo_ipv4 |= data[p + 4..p + 8] == [127, 0, 0, 1];
                    } else if fam == AF_INET6 as u8 {
                        assert_eq!(slen, 28);
                        let mut lo = [0u8; 16];
                        lo[15] = 1;
                        have_lo_ipv6 |= data[p + 8..p + 24] == lo;
                    }
                    p += (slen + 3) & !3;
                }
                i += 1;
            }
        }
        off += msglen;
    }
    assert!(names.contains(&"lo0".to_string()));
    assert!(have_lo_ipv4, "lo0 IPv4 address in IFLIST2");
    assert!(have_lo_ipv6, "lo0 IPv6 address in IFLIST2");

    // Filter by AF_INET only returns IPv4 address message.
    let mib4 = [4i32, 17, 0, AF_INET, NET_RT_IFLIST2, 0];
    let mut mb4 = Vec::new();
    for m in mib4 {
        mb4.extend_from_slice(&m.to_le_bytes());
    }
    let mib4_ptr = map_scratch(&mut kernel, 64);
    write_guest(&mut kernel, mib4_ptr, &mb4);
    let len4 = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, len4, &0u32.to_le_bytes());
    let st = call(&mut kernel, SYS_SYSCTL, &[mib4_ptr, 6, 0, len4, 0, 0]);
    assert_ok(&st, 0);
    let got4 = kernel.memory.read_u32(len4).unwrap() as usize;
    assert!(
        got4 > 0 && got4 < need,
        "AF_INET filter should drop IPv6 message"
    );

    // ifreq name helper.
    let ifreq = map_scratch(&mut kernel, 64);
    let mut name = [0u8; 32];
    name[..4].copy_from_slice(b"lo0\0");
    write_guest(&mut kernel, ifreq, &name);

    // SIOCGIFFLAGS.
    let st = call(&mut kernel, SYS_IOCTL, &[_s as u64, SIOCGIFFLAGS, ifreq]);
    assert_ok(&st, 0);
    let out = read_guest(&kernel, ifreq, 32);
    let flags = u16::from_le_bytes([out[16], out[17]]);
    assert_ne!(flags & IFF_UP, 0);
    assert_ne!(flags & IFF_LOOPBACK, 0);
    assert_ne!(flags & IFF_RUNNING, 0);

    // SIOCSIFFLAGS sets flags (restore afterwards).
    let mut setf = name;
    setf[16..18].copy_from_slice(&(flags | IFF_UP).to_le_bytes());
    write_guest(&mut kernel, ifreq, &setf);
    let st = call(&mut kernel, SYS_IOCTL, &[_s as u64, SIOCSIFFLAGS, ifreq]);
    assert_ok(&st, 0);

    // SIOCGIFADDR / NETMASK / BRDADDR / MTU.
    for (req, check) in [
        (SIOCGIFADDR, [127u8, 0, 0, 1]),
        (SIOCGIFNETMASK, [255, 0, 0, 0]),
        (SIOCGIFBRDADDR, [127, 255, 255, 255]),
    ] {
        write_guest(&mut kernel, ifreq, &name);
        let st = call(&mut kernel, SYS_IOCTL, &[_s as u64, req, ifreq]);
        assert_ok(&st, 0);
        let out = read_guest(&kernel, ifreq, 32);
        assert_eq!(out[16], 16);
        assert_eq!(out[17], AF_INET as u8);
        assert_eq!(&out[20..24], &check, "ioctl {req:#x}");
    }
    write_guest(&mut kernel, ifreq, &name);
    let st = call(&mut kernel, SYS_IOCTL, &[_s as u64, SIOCGIFMTU, ifreq]);
    assert_ok(&st, 0);
    let mtu = u32::from_le_bytes(read_guest(&kernel, ifreq + 16, 4).try_into().unwrap());
    assert_eq!(mtu, 16384);

    // SIOCGIFCONF returns lo0 127.0.0.1.
    let ifconf = map_scratch(&mut kernel, 64);
    let confbuf = map_scratch(&mut kernel, 256);
    let mut cf = [0u8; 16];
    cf[0..4].copy_from_slice(&256i32.to_le_bytes());
    cf[8..16].copy_from_slice(&confbuf.to_le_bytes());
    write_guest(&mut kernel, ifconf, &cf);
    let st = call(&mut kernel, SYS_IOCTL, &[_s as u64, SIOCGIFCONF, ifconf]);
    assert_ok(&st, 0);
    let cf_out = read_guest(&kernel, ifconf, 16);
    let used = i32::from_le_bytes(cf_out[0..4].try_into().unwrap());
    assert_eq!(used, 32);
    let entries = read_guest(&kernel, confbuf, 32);
    assert_eq!(&entries[..4], b"lo0\0");
    assert_eq!(entries[17], AF_INET as u8);
    assert_eq!(&entries[20..24], &[127, 0, 0, 1]);

    // Unknown/unavailable interfaces return ENXIO.
    let mut bad = name;
    bad[..3].copy_from_slice(b"xx0");
    write_guest(&mut kernel, ifreq, &bad);
    let st = call(&mut kernel, SYS_IOCTL, &[_s as u64, SIOCGIFFLAGS, ifreq]);
    assert_err(&st, ENXIO);

    // Link-layer address: lo0 has none (EADDRNOTAVAIL), en0 has synthetic MAC.
    write_guest(&mut kernel, ifreq, &name);
    let st = call(&mut kernel, SYS_IOCTL, &[_s as u64, SIOCGIFLLADDR, ifreq]);
    assert_err(&st, EADDRNOTAVAIL);
    let mut en0 = [0u8; 32];
    en0[..4].copy_from_slice(b"en0\0");
    write_guest(&mut kernel, ifreq, &en0);
    let st = call(&mut kernel, SYS_IOCTL, &[_s as u64, SIOCGIFLLADDR, ifreq]);
    assert_ok(&st, 0);
    let ll = read_guest(&kernel, ifreq, 32);
    assert_eq!(ll[16], 6);
    assert_eq!(ll[17], AF_LINK as u8);
    assert_eq!(&ll[18..24], &[0x02, 0, 0, 0, 0, 0x01]);
    write_guest(&mut kernel, ifreq, &en0);
    let st = call(&mut kernel, SYS_IOCTL, &[_s as u64, SIOCGIFHWADDR, ifreq]);
    assert_ok(&st, 0);
    let hw = read_guest(&kernel, ifreq, 32);
    assert_eq!(hw[17], AF_LINK as u8);
    assert_eq!(&hw[18..24], &[0x02, 0, 0, 0, 0, 0x01]);

    // sysctlbyname wrappers for net.inet.*.
    let namep = map_scratch(&mut kernel, 64);
    let fwd_name = b"net.inet.ip.forwarding\0";
    write_guest(&mut kernel, namep, fwd_name);
    let valp = map_scratch(&mut kernel, 16);
    let vlen = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, vlen, &4u32.to_le_bytes());
    let st = call(
        &mut kernel,
        SYS_SYSCTLBYNAME,
        &[namep, fwd_name.len() as u64, valp, vlen, 0, 0],
    );
    assert_ok(&st, 0);
    assert_eq!(
        i32::from_le_bytes(read_guest(&kernel, valp, 4).try_into().unwrap()),
        0
    );
    // Hostname/net sysctls exist.
    for (name, want) in [
        ("net.inet.ip.ttl", 64),
        ("net.inet.tcp.rfc1323", 1),
        ("net.inet.tcp.sendspace", 65536),
        ("net.inet.tcp.recvspace", 65536),
        ("net.inet6.ip6.forwarding", 0),
    ] {
        let nb = format!("{name}\0");
        write_guest(&mut kernel, namep, nb.as_bytes());
        write_guest(&mut kernel, vlen, &4u32.to_le_bytes());
        let st = call(
            &mut kernel,
            SYS_SYSCTLBYNAME,
            &[namep, nb.len() as u64, valp, vlen, 0, 0],
        );
        assert_ok(&st, 0);
        let got = i32::from_le_bytes(read_guest(&kernel, valp, 4).try_into().unwrap());
        assert_eq!(got, want, "sysctl {name}");
    }

    // Root can enable forwarding and read it back; non-root gets EPERM.
    kernel.set_process_credentials(Some(0), Some(0));
    write_guest(&mut kernel, namep, fwd_name);
    let one = map_scratch(&mut kernel, 8);
    write_guest(&mut kernel, one, &1i32.to_le_bytes());
    let st = call(
        &mut kernel,
        SYS_SYSCTLBYNAME,
        &[namep, fwd_name.len() as u64, 0, 0, one, 4],
    );
    assert_ok(&st, 0);
    write_guest(&mut kernel, vlen, &4u32.to_le_bytes());
    let st = call(
        &mut kernel,
        SYS_SYSCTLBYNAME,
        &[namep, fwd_name.len() as u64, valp, vlen, 0, 0],
    );
    assert_ok(&st, 0);
    assert_eq!(
        i32::from_le_bytes(read_guest(&kernel, valp, 4).try_into().unwrap()),
        1
    );
    kernel.set_process_credentials(Some(501), Some(20));
    let zero = map_scratch(&mut kernel, 8);
    write_guest(&mut kernel, zero, &0i32.to_le_bytes());
    let st = call(
        &mut kernel,
        SYS_SYSCTLBYNAME,
        &[namep, fwd_name.len() as u64, 0, 0, zero, 4],
    );
    assert_err(&st, EPERM);

    // Routing dump includes loopback entries.
    let mibr = [4i32, 17, 0, 0, NET_RT_DUMP, 0];
    let mut mbr = Vec::new();
    for m in mibr {
        mbr.extend_from_slice(&m.to_le_bytes());
    }
    let mibr_ptr = map_scratch(&mut kernel, 64);
    write_guest(&mut kernel, mibr_ptr, &mbr);
    let rlen = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, rlen, &0u32.to_le_bytes());
    let st = call(&mut kernel, SYS_SYSCTL, &[mibr_ptr, 6, 0, rlen, 0, 0]);
    assert_ok(&st, 0);
    assert!(kernel.memory.read_u32(rlen).unwrap() > 0);
}

#[test]
fn net_poll_select_kevent_errors_and_hup() {
    let tree = VfsTree::new("poll");
    let mut kernel = tree.kernel();
    let l = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&bind_inet(&mut kernel, l, [127, 0, 0, 1], 0), 0);
    let (_, _, port) = get_sockaddr_in(&mut kernel, l, SYS_GETSOCKNAME);
    listen_fd(&mut kernel, l, 1);
    // Listening socket is writable=false, readable only when pending.
    let mut p = [0u8; 8];
    p[0..4].copy_from_slice(&l.to_le_bytes());
    p[4..6].copy_from_slice(&(POLLIN | POLLOUT).to_le_bytes());
    let pp = map_scratch(&mut kernel, 8);
    write_guest(&mut kernel, pp, &p);
    let st = call(&mut kernel, SYS_POLL, &[pp, 1, 0]);
    assert_ok(&st, 0);
    let c = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&connect_inet(&mut kernel, c, [127, 0, 0, 1], port), 0);
    // Now listener readable.
    let st = call(&mut kernel, SYS_POLL, &[pp, 1, 0]);
    assert_ok(&st, 1);
    let rev = i16::from_le_bytes(read_guest(&kernel, pp + 6, 2).try_into().unwrap());
    assert_ne!(rev & POLLIN, 0);
    let s = accept_fd(&mut kernel, l);
    // Client is writable; server has no data (neither readable nor writable?
    // server is writable too).
    p[0..4].copy_from_slice(&c.to_le_bytes());
    p[4..6].copy_from_slice(&POLLOUT.to_le_bytes());
    write_guest(&mut kernel, pp, &p);
    let st = call(&mut kernel, SYS_POLL, &[pp, 1, 0]);
    assert_ok(&st, 1);
    let rev = i16::from_le_bytes(read_guest(&kernel, pp + 6, 2).try_into().unwrap());
    assert_ne!(rev & POLLOUT, 0);

    // Peer shutdown WR => server readable EOF + HUP.
    assert_ok(&call(&mut kernel, SYS_SHUTDOWN, &[c as u64, 1]), 0);
    p[0..4].copy_from_slice(&s.to_le_bytes());
    p[4..6].copy_from_slice(&(POLLIN | POLLHUP).to_le_bytes());
    write_guest(&mut kernel, pp, &p);
    let st = call(&mut kernel, SYS_POLL, &[pp, 1, 0]);
    assert_ok(&st, 1);
    let rev = i16::from_le_bytes(read_guest(&kernel, pp + 6, 2).try_into().unwrap());
    assert_ne!(rev & POLLIN, 0);
    assert_ne!(rev & POLLHUP, 0);

    // Closing a listening socket with a queued connection resets the client.
    let l2 = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&bind_inet(&mut kernel, l2, [127, 0, 0, 1], 0), 0);
    let (_, _, p2) = get_sockaddr_in(&mut kernel, l2, SYS_GETSOCKNAME);
    listen_fd(&mut kernel, l2, 4);
    let c2 = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&connect_inet(&mut kernel, c2, [127, 0, 0, 1], p2), 0);
    assert_ok(&call(&mut kernel, SYS_CLOSE, &[l2 as u64]), 0);
    let (st, _) = read_bytes(&mut kernel, c2, 8);
    assert_err(&st, ECONNRESET);

    // Socket errors on wrong operations.
    let d = new_inet(&mut kernel, SOCK_DGRAM);
    let st = call(&mut kernel, SYS_LISTEN, &[d as u64, 1]);
    assert_err(&st, EOPNOTSUPP);
    let st = call(&mut kernel, SYS_ACCEPT, &[d as u64, 0, 0]);
    assert_err(&st, EOPNOTSUPP);
    let (st, _) = recv_bytes(&mut kernel, d, 8);
    assert_err(&st, EAGAIN);
    let st = call(&mut kernel, SYS_GETPEERNAME, &[d as u64, 0, 0]);
    assert_err(&st, ENOTCONN);
    let st = call(&mut kernel, SYS_SHUTDOWN, &[d as u64, 0]);
    assert_err(&st, ENOTCONN);
    let st = call(&mut kernel, SYS_SENDTO, &[d as u64, pp, 1, 0, 0, 0]);
    assert_err(&st, EDESTADDRREQ);
    let st = call(&mut kernel, SYS_FCNTL, &[d as u64, vabi::F_GETFL as u64, 0]);
    assert_ok_val(&st);
}

#[test]
fn connectx_and_udp_reuse_flag_combinations() {
    let tree = VfsTree::new("connectx");
    let mut kernel = tree.kernel();
    let l = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&bind_inet(&mut kernel, l, [127, 0, 0, 1], 0), 0);
    let (_, _, port) = get_sockaddr_in(&mut kernel, l, SYS_GETSOCKNAME);
    listen_fd(&mut kernel, l, 4);

    // connectx with sa_endpoints_t (40 bytes on LP64): dst sockaddr at offset
    // 24/len at 32; source address optional.
    let c = new_inet(&mut kernel, SOCK_STREAM);
    let dst = put_sockaddr_in(&mut kernel, [127, 0, 0, 1], port);
    let endpoints = map_scratch(&mut kernel, 64);
    let mut ep = [0u8; 40];
    ep[24..32].copy_from_slice(&dst.to_le_bytes());
    ep[32..36].copy_from_slice(&16u32.to_le_bytes());
    write_guest(&mut kernel, endpoints, &ep);
    let lenp = map_scratch(&mut kernel, 8);
    let cidp = map_scratch(&mut kernel, 8);
    write_guest(&mut kernel, lenp, &0xffff_ffffu64.to_le_bytes());
    let st = call(
        &mut kernel,
        SYS_CONNECTX,
        &[c as u64, endpoints, 0, 0, 0, 0, lenp, cidp],
    );
    assert_ok(&st, 0);
    assert_eq!(kernel.memory.read_u64(lenp).unwrap(), 0);
    let s = accept_fd(&mut kernel, l);
    assert_ok(&send_bytes(&mut kernel, c, b"cx"), 2);
    let (st, data) = recv_bytes(&mut kernel, s, 8);
    assert_ok(&st, 2);
    assert_eq!(data, b"cx");
    let st = call(&mut kernel, 448, &[c as u64, 0, 0]);
    assert_ok(&st, 0);
    // connectx to closed port maps to ECONNREFUSED.
    let c2 = new_inet(&mut kernel, SOCK_STREAM);
    let dst2 = put_sockaddr_in(&mut kernel, [127, 0, 0, 1], 23459);
    let mut ep2 = [0u8; 40];
    ep2[24..32].copy_from_slice(&dst2.to_le_bytes());
    ep2[32..36].copy_from_slice(&16u32.to_le_bytes());
    let ep2p = map_scratch(&mut kernel, 64);
    write_guest(&mut kernel, ep2p, &ep2);
    let st = call(
        &mut kernel,
        SYS_CONNECTX,
        &[c2 as u64, ep2p, 0, 0, 0, 0, 0, 0],
    );
    assert_err(&st, ECONNREFUSED);
    let st = call(&mut kernel, SYS_CONNECTX, &[c2 as u64, 0, 0, 0, 0, 0, 0, 0]);
    assert_err(&st, EINVAL);

    // UDP reuse flags: second socket must also set a compatible flag.
    let u1 = new_inet(&mut kernel, SOCK_DGRAM);
    assert_ok(&bind_inet(&mut kernel, u1, [127, 0, 0, 1], 0), 0);
    let (_, _, uport) = get_sockaddr_in(&mut kernel, u1, SYS_GETSOCKNAME);
    let u2 = new_inet(&mut kernel, SOCK_DGRAM);
    assert_ok(
        &setsockopt_i32(&mut kernel, u2, SOL_SOCKET, SO_REUSEADDR, 1),
        0,
    );
    assert_err(
        &bind_inet(&mut kernel, u2, [127, 0, 0, 1], uport),
        EADDRINUSE,
    );
    assert_ok(
        &setsockopt_i32(&mut kernel, u1, SOL_SOCKET, SO_REUSEADDR, 1),
        0,
    );
    assert_ok(&bind_inet(&mut kernel, u2, [127, 0, 0, 1], uport), 0);

    // Two SO_REUSEPORT TCP listeners share the port and accept connections.
    let r1 = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&bind_inet(&mut kernel, r1, [127, 0, 0, 1], 0), 0);
    let (_, _, rport) = get_sockaddr_in(&mut kernel, r1, SYS_GETSOCKNAME);
    assert_ok(
        &setsockopt_i32(&mut kernel, r1, SOL_SOCKET, SO_REUSEPORT, 1),
        0,
    );
    // Rebinding state must include the flag set before/after bind; set before
    // bind on the second socket and on first before listen.
    let r2 = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(
        &setsockopt_i32(&mut kernel, r2, SOL_SOCKET, SO_REUSEPORT, 1),
        0,
    );
    assert_ok(&bind_inet(&mut kernel, r2, [127, 0, 0, 1], rport), 0);
    listen_fd(&mut kernel, r1, 1);
    listen_fd(&mut kernel, r2, 1);
    let a = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&connect_inet(&mut kernel, a, [127, 0, 0, 1], rport), 0);
    let b = new_inet(&mut kernel, SOCK_STREAM);
    assert_ok(&connect_inet(&mut kernel, b, [127, 0, 0, 1], rport), 0);
    let s1 = accept_fd(&mut kernel, r1);
    let s2 = accept_fd(&mut kernel, r2);
    assert_ok(&send_bytes(&mut kernel, a, b"one"), 3);
    assert_ok(&send_bytes(&mut kernel, b, b"two"), 3);
    let (st, d1) = recv_bytes(&mut kernel, s1, 8);
    assert_ok(&st, 3);
    assert_eq!(d1, b"one");
    let (st, d2) = recv_bytes(&mut kernel, s2, 8);
    assert_ok(&st, 3);
    assert_eq!(d2, b"two");
}
