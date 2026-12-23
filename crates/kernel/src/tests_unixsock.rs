//! AF_UNIX socket syscall tests: path bind/listen/connect/accept, data
//! transfer, EOF/EPIPE, nonblocking errors, poll/select/kevent readiness,
//! datagram sendto/recvfrom, sendmsg/recvmsg, socket options and namespace
//! cleanup.

use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::Vfs;
use macsandbox_vfs::abi as vabi;

use crate::abi::*;
use crate::signals::SIGPIPE;
use crate::sync::kqueue::{KEVENT_SIZE, KeventQos};
use crate::*;

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    assert_eq!(outcome, SyscallOutcome::Continue);
    state
}

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(
        !state.carry(),
        "expected success, got errno {}",
        state.x[0]
    );
    assert_eq!(state.x[0], expected_x0);
}

fn assert_err(state: &GuestState, expected_errno: u64) {
    assert!(
        state.carry(),
        "expected error {expected_errno}, got {}",
        state.x[0]
    );
    assert_eq!(state.x[0], expected_errno);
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

fn put_cstr(kernel: &mut Kernel, path: &str) -> u64 {
    let addr = map_scratch(kernel, 0x1000);
    let mut bytes = path.as_bytes().to_vec();
    bytes.push(0);
    write_guest(kernel, addr, &bytes);
    addr
}

fn put_sockaddr(kernel: &mut Kernel, path: &str, len: usize) -> u64 {
    let addr = map_scratch(kernel, 0x1000);
    let mut bytes = vec![0u8; len.max(106)];
    bytes[0] = 106;
    bytes[1] = AF_UNIX as u8;
    let pb = path.as_bytes();
    let copy = pb.len().min(104);
    bytes[2..2 + copy].copy_from_slice(&pb[..copy]);
    write_guest(kernel, addr, &bytes);
    addr
}

fn get_sockaddr(kernel: &Kernel, addr: u64, len_ptr: u64, cap: usize) -> (Vec<u8>, String) {
    let actual = kernel.memory.read_u32(len_ptr).expect("addrlen") as usize;
    let bytes = read_guest(kernel, addr, actual.min(cap));
    let family = bytes.get(1).copied().unwrap_or(0) as i32;
    assert_eq!(family, AF_UNIX);
    let path_bytes = &bytes[2.min(bytes.len())..];
    let end = path_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(path_bytes.len());
    let path = String::from_utf8_lossy(&path_bytes[..end]).into_owned();
    (bytes, path)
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
            "macsandbox-kernel-unixsock-{}-{}-{}-{}",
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

fn new_socket(kernel: &mut Kernel, sock_type: i32) -> i32 {
    let st = call_bsd(
        kernel,
        SYS_SOCKET,
        &[AF_UNIX as u64, sock_type as u64, 0],
    );
    assert!(!st.carry(), "socket failed: {}", st.x[0]);
    st.x[0] as i32
}

fn bind_path(kernel: &mut Kernel, fd: i32, path: &str) -> GuestState {
    let sa = put_sockaddr(kernel, path, 106);
    call_bsd(kernel, SYS_BIND, &[fd as u64, sa, 106])
}

fn connect_path(kernel: &mut Kernel, fd: i32, path: &str) -> GuestState {
    let sa = put_sockaddr(kernel, path, 106);
    call_bsd(kernel, SYS_CONNECT, &[fd as u64, sa, 106])
}

#[test]
fn stream_bind_listen_connect_accept_loopback_and_unlink() {
    let tree = VfsTree::new("stream");
    let mut kernel = tree.kernel();
    let path = "/var/run/macsandbox-test.sock";
    let canonical = "/private/var/run/macsandbox-test.sock";

    let server = new_socket(&mut kernel, SOCK_STREAM);
    let st = bind_path(&mut kernel, server, path);
    assert_ok(&st, 0);

    // getsockname reports the canonical Data-overlay path.
    let addr = map_scratch(&mut kernel, 0x1000);
    let alen = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, alen, &256u32.to_le_bytes());
    let st = call_bsd(&mut kernel, SYS_GETSOCKNAME, &[server as u64, addr, alen]);
    assert_ok(&st, 0);
    let (raw, got_path) = get_sockaddr(&kernel, addr, alen, 256);
    assert_eq!(got_path, canonical);
    assert_eq!(raw[0] as usize, raw.len());

    // bind of a second socket to the same path -> EADDRINUSE.
    let dup = new_socket(&mut kernel, SOCK_STREAM);
    assert_err(&bind_path(&mut kernel, dup, canonical), EADDRINUSE);
    // bind on an already-bound socket -> EINVAL.
    assert_err(&bind_path(&mut kernel, server, "/private/var/run/other.sock"), EINVAL);
    call_bsd(&mut kernel, SYS_CLOSE, &[dup as u64]);

    // stat sees a filesystem socket entry (S_IFSOCK).
    let cpath = put_cstr(&mut kernel, canonical);
    let statbuf = map_scratch(&mut kernel, 0x1000);
    let st = call_bsd(&mut kernel, SYS_STAT64, &[cpath, statbuf]);
    assert_ok(&st, 0);
    let raw_stat = read_guest(&kernel, statbuf, vabi::STAT64_SIZE);
    let stat = vabi::Stat64::decode(&raw_stat).expect("stat64");
    assert_eq!(stat.st_mode & vabi::S_IFMT, vabi::S_IFSOCK);

    // connect before listen is refused.
    let client = new_socket(&mut kernel, SOCK_STREAM);
    assert_err(&connect_path(&mut kernel, client, path), ECONNREFUSED);

    // listen; accept with an empty queue -> EAGAIN.
    let st = call_bsd(&mut kernel, SYS_LISTEN, &[server as u64, 8]);
    assert_ok(&st, 0);
    assert_err(
        &call_bsd(&mut kernel, SYS_ACCEPT, &[server as u64, 0, 0]),
        EAGAIN,
    );

    // SO_ACCEPTCONN reports the listening state.
    let valbuf = map_scratch(&mut kernel, 0x1000);
    let lenbuf = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, lenbuf, &4u32.to_le_bytes());
    let st = call_bsd(
        &mut kernel,
        SYS_GETSOCKOPT,
        &[
            server as u64,
            SOL_SOCKET as u64,
            SO_ACCEPTCONN as u64,
            valbuf,
            lenbuf,
        ],
    );
    assert_ok(&st, 0);
    assert_eq!(kernel.memory.read_u32(valbuf).unwrap(), 1);

    // connect -> accept.
    let st = connect_path(&mut kernel, client, path);
    assert_ok(&st, 0);

    // getpeername on the client returns the server path; getpeername on the
    // listening socket is ENOTCONN; unnamed client getsockname is non-zero
    // sockaddr with family AF_UNIX and empty path.
    write_guest(&mut kernel, alen, &256u32.to_le_bytes());
    let st = call_bsd(&mut kernel, SYS_GETPEERNAME, &[client as u64, addr, alen]);
    assert_ok(&st, 0);
    assert_eq!(get_sockaddr(&kernel, addr, alen, 256).1, canonical);
    write_guest(&mut kernel, alen, &256u32.to_le_bytes());
    assert_err(
        &call_bsd(&mut kernel, SYS_GETPEERNAME, &[server as u64, addr, alen]),
        ENOTCONN,
    );
    write_guest(&mut kernel, alen, &256u32.to_le_bytes());
    let st = call_bsd(&mut kernel, SYS_GETSOCKNAME, &[client as u64, addr, alen]);
    assert_ok(&st, 0);
    let (raw, unnamed) = get_sockaddr(&kernel, addr, alen, 256);
    assert_eq!(unnamed, "");
    assert_eq!(raw.len(), 16);

    let peer = map_scratch(&mut kernel, 0x1000);
    let peerlen = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, peerlen, &256u32.to_le_bytes());
    let st = call_bsd(
        &mut kernel,
        SYS_ACCEPT,
        &[server as u64, peer, peerlen],
    );
    assert!(!st.carry(), "accept failed: {}", st.x[0]);
    let accepted = st.x[0] as i32;
    let (_peer_raw, _peer_name) = get_sockaddr(&kernel, peer, peerlen, 256);

    // Data flows both ways; fstat is S_IFSOCK.
    let buf = map_scratch(&mut kernel, 0x4000);
    let out = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, buf, b"hello socket");
    let st = call_bsd(&mut kernel, SYS_WRITE, &[client as u64, buf, 12]);
    assert_ok(&st, 12);
    let st = call_bsd(&mut kernel, SYS_READ, &[accepted as u64, out, 64]);
    assert_ok(&st, 12);
    assert_eq!(read_guest(&kernel, out, 12), b"hello socket");
    write_guest(&mut kernel, buf, b"pong");
    let st = call_bsd(&mut kernel, SYS_WRITE, &[accepted as u64, buf, 4]);
    assert_ok(&st, 4);
    let st = call_bsd(&mut kernel, SYS_READ, &[client as u64, out, 64]);
    assert_ok(&st, 4);
    assert_eq!(read_guest(&kernel, out, 4), b"pong");

    let fstat = map_scratch(&mut kernel, 0x1000);
    let st = call_bsd(&mut kernel, SYS_FSTAT64, &[accepted as u64, fstat]);
    assert_ok(&st, 0);
    let st64 = vabi::Stat64::decode(&read_guest(&kernel, fstat, vabi::STAT64_SIZE)).unwrap();
    assert_eq!(st64.st_mode & vabi::S_IFMT, vabi::S_IFSOCK);

    // Closing the client makes the accepted side see EOF after draining; a
    // write to the closed peer reports EPIPE and queues SIGPIPE.
    call_bsd(&mut kernel, SYS_CLOSE, &[client as u64]);
    assert_ok(
        &call_bsd(&mut kernel, SYS_READ, &[accepted as u64, out, 64]),
        0,
    );
    call_bsd(&mut kernel, SYS_CLOSE, &[server as u64]);
    // Closing listener doesn't affect an accepted connection.
    let st = call_bsd(&mut kernel, SYS_WRITE, &[accepted as u64, buf, 1]);
    assert_err(&st, EPIPE);
    assert!(kernel.signals.is_pending(SIGPIPE));
    kernel.signals.consume_pending(SIGPIPE);
    call_bsd(&mut kernel, SYS_CLOSE, &[accepted as u64]);

    // unlink removes the socket name; stat then ENOENT and a fresh bind works.
    let st = call_bsd(&mut kernel, SYS_UNLINK, &[cpath]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_STAT64, &[cpath, statbuf]);
    assert_err(&st, ENOENT);
    let rebind = new_socket(&mut kernel, SOCK_STREAM);
    let st = bind_path(&mut kernel, rebind, path);
    assert_ok(&st, 0);
    call_bsd(&mut kernel, SYS_CLOSE, &[rebind as u64]);
}

#[test]
fn stream_eof_shutdown_and_socket_errors() {
    let tree = VfsTree::new("errors");
    let mut kernel = tree.kernel();

    // Unbound/read-only bind errors.
    let s = new_socket(&mut kernel, SOCK_STREAM);
    assert_err(
        &call_bsd(&mut kernel, SYS_LISTEN, &[s as u64, 1]),
        EINVAL,
    );
    assert_err(&bind_path(&mut kernel, s, "/bin/nope.sock"), EROFS);
    assert_err(
        &bind_path(&mut kernel, s, "/private/var/run/missing/dir/sock"),
        ENOENT,
    );
    // Unknown family / address validation.
    let sa = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, sa, &[106, 2]);
    assert_err(
        &call_bsd(&mut kernel, SYS_BIND, &[s as u64, sa, 106]),
        EAFNOSUPPORT,
    );
    assert_err(&call_bsd(&mut kernel, SYS_BIND, &[s as u64, sa, 1]), EINVAL);
    assert_err(
        &call_bsd(&mut kernel, SYS_BIND, &[s as u64, 0x10, 106]),
        EFAULT,
    );
    // Binding missing path for connect -> ENOENT.
    let c = new_socket(&mut kernel, SOCK_STREAM);
    assert_err(
        &connect_path(&mut kernel, c, "/private/tmp/does-not-exist.sock"),
        ENOENT,
    );

    // Listen/connect then shutdown and EOF.
    let path = "/private/tmp/shutdown.sock";
    let server = new_socket(&mut kernel, SOCK_STREAM);
    assert_ok(&bind_path(&mut kernel, server, path), 0);
    assert_ok(&call_bsd(&mut kernel, SYS_LISTEN, &[server as u64, 1]), 0);
    assert_ok(&connect_path(&mut kernel, c, path), 0);
    let st = call_bsd(&mut kernel, SYS_ACCEPT, &[server as u64, 0, 0]);
    assert!(!st.carry(), "accept failed: {}", st.x[0]);
    let accepted = st.x[0] as i32;

    let buf = map_scratch(&mut kernel, 0x1000);
    let out = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, buf, b"tail");
    assert_ok(
        &call_bsd(&mut kernel, SYS_WRITE, &[c as u64, buf, 4]),
        4,
    );
    assert_ok(
        &call_bsd(&mut kernel, SYS_SHUTDOWN, &[c as u64, SHUT_WR as u64]),
        0,
    );
    assert_ok(
        &call_bsd(&mut kernel, SYS_READ, &[accepted as u64, out, 64]),
        4,
    );
    assert_eq!(read_guest(&kernel, out, 4), b"tail");
    assert_ok(
        &call_bsd(&mut kernel, SYS_READ, &[accepted as u64, out, 64]),
        0,
    );
    assert_err(
        &call_bsd(&mut kernel, SYS_WRITE, &[c as u64, buf, 1]),
        EPIPE,
    );
    kernel.signals.consume_pending(SIGPIPE);
    // Nonblocking flag and accept CLOEXEC state.
    assert_ok(
        &call_bsd(
            &mut kernel,
            SYS_FCNTL,
            &[accepted as u64, vabi::F_SETFL as u64, vabi::O_NONBLOCK as u64],
        ),
        0,
    );
    let st = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[accepted as u64, vabi::F_GETFL as u64, 0],
    );
    assert_eq!((st.x[0] as i32) & vabi::O_NONBLOCK, vabi::O_NONBLOCK);
    // Wrong socket type in connect -> EPROTOTYPE.
    let dgram = new_socket(&mut kernel, SOCK_DGRAM);
    assert_err(&connect_path(&mut kernel, dgram, path), EPROTOTYPE);
    // Unlink while listener is open: path disappears, accept on pending still
    // works / connect fails ENOENT.
    let cpath = put_cstr(&mut kernel, path);
    assert_ok(&call_bsd(&mut kernel, SYS_UNLINK, &[cpath]), 0);
    let c2 = new_socket(&mut kernel, SOCK_STREAM);
    assert_err(&connect_path(&mut kernel, c2, path), ENOENT);
    call_bsd(&mut kernel, SYS_CLOSE, &[c2 as u64]);
    call_bsd(&mut kernel, SYS_CLOSE, &[accepted as u64]);
    call_bsd(&mut kernel, SYS_CLOSE, &[c as u64]);
    call_bsd(&mut kernel, SYS_CLOSE, &[server as u64]);
    call_bsd(&mut kernel, SYS_CLOSE, &[dgram as u64]);
    call_bsd(&mut kernel, SYS_CLOSE, &[s as u64]);
}

#[test]
fn poll_select_and_kevent_socket_readiness() {
    let tree = VfsTree::new("poll");
    let mut kernel = tree.kernel();
    let path = "/private/var/run/poll.sock";
    let server = new_socket(&mut kernel, SOCK_STREAM);
    assert_ok(&bind_path(&mut kernel, server, path), 0);
    assert_ok(&call_bsd(&mut kernel, SYS_LISTEN, &[server as u64, 4]), 0);

    let pollfds = map_scratch(&mut kernel, 0x1000);
    let poll_one = |kernel: &mut Kernel, fd: i32, events: i16| -> (i16, u64) {
        let mut bytes = [0u8; 8];
        bytes[0..4].copy_from_slice(&fd.to_le_bytes());
        bytes[4..6].copy_from_slice(&events.to_le_bytes());
        write_guest(kernel, pollfds, &bytes);
        let st = call_bsd(kernel, SYS_POLL, &[pollfds, 1, 0]);
        assert!(!st.carry(), "poll failed: {}", st.x[0]);
        let out = read_guest(kernel, pollfds, 8);
        (i16::from_le_bytes([out[6], out[7]]), st.x[0])
    };
    assert_eq!(poll_one(&mut kernel, server, POLLIN), (0, 0));

    // Register kqueue EVFILT_READ on the listener.
    let kq_st = call_bsd(&mut kernel, SYS_KQUEUE, &[]);
    assert!(!kq_st.carry());
    let kq = kq_st.x[0];
    let change = map_scratch(&mut kernel, 0x1000);
    let events = map_scratch(&mut kernel, 0x1000);
    let kev = KeventQos {
        ident: server as u64,
        filter: EVFILT_READ,
        flags: EV_ADD | EV_CLEAR,
        ..Default::default()
    };
    write_guest(&mut kernel, change, &kev.encode_kevent());
    let st = call_bsd(&mut kernel, SYS_KEVENT, &[kq, change, 1, 0, 0, 0]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_KEVENT, &[kq, 0, 0, events, 4, 0]);
    assert_ok(&st, 0);

    let client = new_socket(&mut kernel, SOCK_STREAM);
    assert_ok(&connect_path(&mut kernel, client, path), 0);
    assert_eq!(poll_one(&mut kernel, server, POLLIN).0 & POLLIN, POLLIN);

    // select reports listener readable.
    let read_set = map_scratch(&mut kernel, 0x100);
    let write_set = map_scratch(&mut kernel, 0x100);
    let except_set = map_scratch(&mut kernel, 0x100);
    write_guest(&mut kernel, read_set, &(1u32 << server).to_le_bytes());
    let st = call_bsd(
        &mut kernel,
        SYS_SELECT,
        &[
            (server + 1) as u64,
            read_set,
            write_set,
            except_set,
            0,
        ],
    );
    assert_ok(&st, 1);
    assert_eq!(kernel.memory.read_u32(read_set).unwrap(), 1u32 << server);

    // kevent sees the pending connection.
    let st = call_bsd(&mut kernel, SYS_KEVENT, &[kq, 0, 0, events, 4, 0]);
    assert_ok(&st, 1);
    let ev = KeventQos::decode_kevent(&read_guest(&kernel, events, KEVENT_SIZE)).unwrap();
    assert_eq!(ev.ident, server as u64);
    assert_eq!(ev.filter, EVFILT_READ);
    assert!(ev.data >= 1);

    let st = call_bsd(&mut kernel, SYS_ACCEPT, &[server as u64, 0, 0]);
    assert!(!st.carry(), "accept failed: {}", st.x[0]);
    let accepted = st.x[0] as i32;
    assert_eq!(poll_one(&mut kernel, accepted, POLLIN), (0, 0));

    // Register accepted EVFILT_READ and write from the client.
    let kev2 = KeventQos {
        ident: accepted as u64,
        filter: EVFILT_READ,
        flags: EV_ADD | EV_CLEAR,
        ..Default::default()
    };
    write_guest(&mut kernel, change, &kev2.encode_kevent());
    let st = call_bsd(&mut kernel, SYS_KEVENT, &[kq, change, 1, 0, 0, 0]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_KEVENT, &[kq, 0, 0, events, 4, 0]);
    assert_ok(&st, 0);
    let buf = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, buf, b"abcd");
    assert_ok(
        &call_bsd(&mut kernel, SYS_WRITE, &[client as u64, buf, 4]),
        4,
    );
    assert_eq!(poll_one(&mut kernel, accepted, POLLIN).0 & POLLIN, POLLIN);
    let st = call_bsd(&mut kernel, SYS_KEVENT, &[kq, 0, 0, events, 4, 0]);
    assert_ok(&st, 1);
    let ev = KeventQos::decode_kevent(&read_guest(&kernel, events, KEVENT_SIZE)).unwrap();
    assert_eq!(ev.ident, accepted as u64);
    assert!(ev.data >= 4);

    // Close peer -> kqueue delivers EV_EOF once data is drained.
    let out = map_scratch(&mut kernel, 0x1000);
    assert_ok(
        &call_bsd(&mut kernel, SYS_READ, &[accepted as u64, out, 4]),
        4,
    );
    call_bsd(&mut kernel, SYS_CLOSE, &[client as u64]);
    let st = call_bsd(&mut kernel, SYS_KEVENT, &[kq, 0, 0, events, 4, 0]);
    assert_ok(&st, 1);
    let ev = KeventQos::decode_kevent(&read_guest(&kernel, events, KEVENT_SIZE)).unwrap();
    assert_ne!(ev.flags & EV_EOF, 0);
}

#[test]
fn datagram_bind_sendto_recvfrom_and_connect() {
    let tree = VfsTree::new("dgram");
    let mut kernel = tree.kernel();
    let server_path = "/private/tmp/dgram-server.sock";
    let client_path = "/private/tmp/dgram-client.sock";

    let server = new_socket(&mut kernel, SOCK_DGRAM);
    let client = new_socket(&mut kernel, SOCK_DGRAM);
    assert_ok(&bind_path(&mut kernel, server, server_path), 0);
    assert_ok(&bind_path(&mut kernel, client, client_path), 0);

    // Unconnected sendto without address -> EDESTADDRREQ? write path does.
    let buf = map_scratch(&mut kernel, 0x1000);
    let out = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, buf, b"one");
    assert_err(
        &call_bsd(&mut kernel, SYS_WRITE, &[client as u64, buf, 3]),
        EDESTADDRREQ,
    );
    let to = put_sockaddr(&mut kernel, server_path, 106);
    let st = call_bsd(
        &mut kernel,
        SYS_SENDTO,
        &[client as u64, buf, 3, 0, to, 106],
    );
    assert_ok(&st, 3);
    write_guest(&mut kernel, buf, b"second");
    let st = call_bsd(
        &mut kernel,
        SYS_SENDTO,
        &[client as u64, buf, 6, 0, to, 106],
    );
    assert_ok(&st, 6);

    // recvfrom reports the sender address and preserves message boundaries.
    let from = map_scratch(&mut kernel, 0x1000);
    let fromlen = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, fromlen, &256u32.to_le_bytes());
    let st = call_bsd(
        &mut kernel,
        SYS_RECVFROM,
        &[server as u64, out, 64, MSG_PEEK as u64, from, fromlen],
    );
    assert_ok(&st, 3);
    assert_eq!(read_guest(&kernel, out, 3), b"one");
    assert_eq!(get_sockaddr(&kernel, from, fromlen, 256).1, client_path);
    // Peek again sees the same datagram.
    write_guest(&mut kernel, fromlen, &256u32.to_le_bytes());
    let st = call_bsd(
        &mut kernel,
        SYS_RECVFROM,
        &[server as u64, out, 64, 0, from, fromlen],
    );
    assert_ok(&st, 3);
    assert_eq!(read_guest(&kernel, out, 3), b"one");
    write_guest(&mut kernel, fromlen, &256u32.to_le_bytes());
    let st = call_bsd(
        &mut kernel,
        SYS_RECVFROM,
        &[server as u64, out, 64, 0, from, fromlen],
    );
    assert_ok(&st, 6);
    assert_eq!(read_guest(&kernel, out, 6), b"second");
    // Empty queue -> EAGAIN.
    assert_err(
        &call_bsd(&mut kernel, SYS_RECVFROM, &[server as u64, out, 64, 0, 0, 0]),
        EAGAIN,
    );
    // Oversized datagram -> EMSGSIZE.
    let big = map_scratch(&mut kernel, 0x8000);
    assert_err(
        &call_bsd(
            &mut kernel,
            SYS_SENDTO,
            &[client as u64, big, 20000, 0, to, 106],
        ),
        EMSGSIZE,
    );

    // connect(dgram) then read/write.
    assert_ok(&connect_path(&mut kernel, client, server_path), 0);
    write_guest(&mut kernel, buf, b"conn");
    assert_ok(
        &call_bsd(&mut kernel, SYS_WRITE, &[client as u64, buf, 4]),
        4,
    );
    assert_ok(
        &call_bsd(&mut kernel, SYS_READ, &[server as u64, out, 8]),
        4,
    );
    assert_eq!(read_guest(&kernel, out, 4), b"conn");

    // Unlink removes the datagram node.
    let cpath = put_cstr(&mut kernel, server_path);
    assert_ok(&call_bsd(&mut kernel, SYS_UNLINK, &[cpath]), 0);
    assert_err(
        &call_bsd(&mut kernel, SYS_SENDTO, &[client as u64, buf, 1, 0, to, 106]),
        ENOENT,
    );
    call_bsd(&mut kernel, SYS_CLOSE, &[client as u64]);
    call_bsd(&mut kernel, SYS_CLOSE, &[server as u64]);
}

#[test]
fn seqpacket_boundaries_and_sendmsg_recvmsg() {
    let tree = VfsTree::new("msg");
    let mut kernel = tree.kernel();

    // SOCK_SEQPACKET socketpair keeps message boundaries.
    let sv = map_scratch(&mut kernel, 0x1000);
    let st = call_bsd(
        &mut kernel,
        SYS_SOCKETPAIR,
        &[AF_UNIX as u64, SOCK_SEQPACKET as u64, 0, sv],
    );
    assert_ok(&st, 0);
    let d0 = kernel.memory.read_u32(sv).unwrap() as i32;
    let d1 = kernel.memory.read_u32(sv + 4).unwrap() as i32;
    let buf = map_scratch(&mut kernel, 0x1000);
    let out = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, buf, b"three");
    assert_ok(&call_bsd(&mut kernel, SYS_WRITE, &[d0 as u64, buf, 5]), 5);
    write_guest(&mut kernel, buf, b"seventy");
    assert_ok(&call_bsd(&mut kernel, SYS_WRITE, &[d0 as u64, buf, 7]), 7);
    assert_ok(&call_bsd(&mut kernel, SYS_READ, &[d1 as u64, out, 64]), 5);
    assert_eq!(read_guest(&kernel, out, 5), b"three");
    // Truncated record consumes the whole message.
    assert_ok(&call_bsd(&mut kernel, SYS_READ, &[d1 as u64, out, 2]), 2);
    assert_eq!(read_guest(&kernel, out, 2), b"se");
    assert_err(
        &call_bsd(&mut kernel, SYS_READ, &[d1 as u64, out, 64]),
        EAGAIN,
    );
    call_bsd(&mut kernel, SYS_CLOSE, &[d0 as u64]);
    call_bsd(&mut kernel, SYS_CLOSE, &[d1 as u64]);

    // sendmsg with two iovecs, recvmsg scatter + peer name updates namelen.
    let sv = map_scratch(&mut kernel, 0x1000);
    let st = call_bsd(
        &mut kernel,
        SYS_SOCKETPAIR,
        &[AF_UNIX as u64, SOCK_STREAM as u64, 0, sv],
    );
    assert_ok(&st, 0);
    let s0 = kernel.memory.read_u32(sv).unwrap() as i32;
    let s1 = kernel.memory.read_u32(sv + 4).unwrap() as i32;
    let part1 = map_scratch(&mut kernel, 0x1000);
    let part2 = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, part1, b"hel");
    write_guest(&mut kernel, part2, b"lo!");
    let iov = map_scratch(&mut kernel, 0x1000);
    let mut iov_bytes = Vec::new();
    iov_bytes.extend_from_slice(&part1.to_le_bytes());
    iov_bytes.extend_from_slice(&3u64.to_le_bytes());
    iov_bytes.extend_from_slice(&part2.to_le_bytes());
    iov_bytes.extend_from_slice(&3u64.to_le_bytes());
    write_guest(&mut kernel, iov, &iov_bytes);
    let msg = map_scratch(&mut kernel, 0x1000);
    let mut hdr = vec![0u8; 48];
    let name = map_scratch(&mut kernel, 0x1000);
    let iov2 = map_scratch(&mut kernel, 0x1000);
    let recv1 = map_scratch(&mut kernel, 0x1000);
    let recv2 = map_scratch(&mut kernel, 0x1000);
    // sendmsg header: name=0, namelen=0, iov, iovlen=2, control=0, controllen=0, flags=0
    hdr[16..24].copy_from_slice(&iov.to_le_bytes());
    hdr[24..28].copy_from_slice(&2i32.to_le_bytes());
    write_guest(&mut kernel, msg, &hdr);
    let st = call_bsd(&mut kernel, SYS_SENDMSG, &[s0 as u64, msg, 0]);
    assert_ok(&st, 6);

    // recvmsg header with name buffer and two iovecs.
    let mut riov_bytes = Vec::new();
    riov_bytes.extend_from_slice(&recv1.to_le_bytes());
    riov_bytes.extend_from_slice(&3u64.to_le_bytes());
    riov_bytes.extend_from_slice(&recv2.to_le_bytes());
    riov_bytes.extend_from_slice(&8u64.to_le_bytes());
    write_guest(&mut kernel, iov2, &riov_bytes);
    let mut rhdr = vec![0u8; 48];
    rhdr[0..8].copy_from_slice(&name.to_le_bytes());
    rhdr[8..12].copy_from_slice(&256u32.to_le_bytes());
    rhdr[16..24].copy_from_slice(&iov2.to_le_bytes());
    rhdr[24..28].copy_from_slice(&2i32.to_le_bytes());
    write_guest(&mut kernel, msg, &rhdr);
    let st = call_bsd(&mut kernel, SYS_RECVMSG, &[s1 as u64, msg, 0]);
    assert_ok(&st, 6);
    assert_eq!(read_guest(&kernel, recv1, 3), b"hel");
    assert_eq!(read_guest(&kernel, recv2, 3), b"lo!");
    let updated_namelen = kernel.memory.read_u32(msg + 8).unwrap();
    assert_eq!(updated_namelen as usize, 16);

    // SCM_RIGHTS over sendmsg is rejected explicitly (not silently dropped).
    let ctrl = map_scratch(&mut kernel, 0x100);
    let mut cmsg = vec![0u8; 20];
    cmsg[0..4].copy_from_slice(&16u32.to_le_bytes());
    cmsg[4..8].copy_from_slice(&SOL_SOCKET.to_le_bytes());
    cmsg[8..12].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
    cmsg[12..16].copy_from_slice(&s1.to_le_bytes());
    write_guest(&mut kernel, ctrl, &cmsg);
    let mut chdr = vec![0u8; 48];
    chdr[0..8].copy_from_slice(&0u64.to_le_bytes());
    chdr[16..24].copy_from_slice(&iov.to_le_bytes());
    chdr[24..28].copy_from_slice(&1i32.to_le_bytes());
    chdr[32..40].copy_from_slice(&ctrl.to_le_bytes());
    chdr[40..44].copy_from_slice(&20u32.to_le_bytes());
    write_guest(&mut kernel, msg, &chdr);
    let st = call_bsd(&mut kernel, SYS_SENDMSG, &[s0 as u64, msg, 0]);
    assert_err(&st, EOPNOTSUPP);

    // getsockopt: SO_TYPE/SNDBUF/NOSIGPIPE and LOCAL_PEERCRED/LOCAL_PEERPID.
    let val = map_scratch(&mut kernel, 0x1000);
    let len = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, len, &4u32.to_le_bytes());
    assert_ok(
        &call_bsd(
            &mut kernel,
            SYS_GETSOCKOPT,
            &[s0 as u64, SOL_SOCKET as u64, SO_TYPE as u64, val, len],
        ),
        0,
    );
    assert_eq!(kernel.memory.read_u32(val).unwrap() as i32, SOCK_STREAM);
    write_guest(&mut kernel, len, &4u32.to_le_bytes());
    assert_ok(
        &call_bsd(
            &mut kernel,
            SYS_GETSOCKOPT,
            &[s0 as u64, SOL_SOCKET as u64, SO_SNDBUF as u64, val, len],
        ),
        0,
    );
    assert_eq!(
        kernel.memory.read_u32(val).unwrap() as i32,
        macsandbox_vfs::ipc::SOCKET_CAPACITY as i32
    );
    write_guest(&mut kernel, val, &1i32.to_le_bytes());
    assert_ok(
        &call_bsd(
            &mut kernel,
            SYS_SETSOCKOPT,
            &[s0 as u64, SOL_SOCKET as u64, SO_NOSIGPIPE as u64, val, 4],
        ),
        0,
    );
    write_guest(&mut kernel, len, &4u32.to_le_bytes());
    assert_ok(
        &call_bsd(
            &mut kernel,
            SYS_GETSOCKOPT,
            &[s0 as u64, SOL_SOCKET as u64, SO_NOSIGPIPE as u64, val, len],
        ),
        0,
    );
    assert_eq!(kernel.memory.read_u32(val).unwrap(), 1);
    // LOCAL_PEERCRED returns a 76-byte xucred populated by the kernel.
    write_guest(&mut kernel, len, &76u32.to_le_bytes());
    assert_ok(
        &call_bsd(
            &mut kernel,
            SYS_GETSOCKOPT,
            &[
                s0 as u64,
                SOL_LOCAL as u64,
                LOCAL_PEERCRED as u64,
                val,
                len,
            ],
        ),
        0,
    );
    assert_eq!(kernel.memory.read_u32(len).unwrap(), 76);
    assert_eq!(kernel.memory.read_u32(val + 4).unwrap(), kernel.euid);
    assert_eq!(kernel.memory.read_u32(val + 12).unwrap(), kernel.egid);
    write_guest(&mut kernel, len, &4u32.to_le_bytes());
    assert_ok(
        &call_bsd(
            &mut kernel,
            SYS_GETSOCKOPT,
            &[s0 as u64, SOL_LOCAL as u64, LOCAL_PEERPID as u64, val, len],
        ),
        0,
    );
    assert_eq!(
        kernel.memory.read_u32(val).unwrap() as i32,
        kernel.pid
    );

    // SO_SNDBUF/SO_RCVBUF/SO_PASSCRED set/get round-trips.
    write_guest(&mut kernel, val, &8192i32.to_le_bytes());
    assert_ok(
        &call_bsd(
            &mut kernel,
            SYS_SETSOCKOPT,
            &[s0 as u64, SOL_SOCKET as u64, SO_SNDBUF as u64, val, 4],
        ),
        0,
    );
    write_guest(&mut kernel, val, &4096i32.to_le_bytes());
    assert_ok(
        &call_bsd(
            &mut kernel,
            SYS_SETSOCKOPT,
            &[s0 as u64, SOL_SOCKET as u64, SO_RCVBUF as u64, val, 4],
        ),
        0,
    );
    write_guest(&mut kernel, val, &1i32.to_le_bytes());
    assert_ok(
        &call_bsd(
            &mut kernel,
            SYS_SETSOCKOPT,
            &[s0 as u64, SOL_SOCKET as u64, SO_PASSCRED as u64, val, 4],
        ),
        0,
    );
    for (name, expected) in [
        (SO_SNDBUF, 8192i32),
        (SO_RCVBUF, 4096i32),
        (SO_PASSCRED, 1i32),
    ] {
        write_guest(&mut kernel, len, &4u32.to_le_bytes());
        assert_ok(
            &call_bsd(
                &mut kernel,
                SYS_GETSOCKOPT,
                &[s0 as u64, SOL_SOCKET as u64, name as u64, val, len],
            ),
            0,
        );
        assert_eq!(kernel.memory.read_u32(val).unwrap() as i32, expected);
    }

    // SO_NOSIGPIPE suppresses SIGPIPE on a broken socket write.
    call_bsd(&mut kernel, SYS_CLOSE, &[s1 as u64]);
    // Drain any pending signal state then write.
    kernel.signals.consume_pending(SIGPIPE);
    write_guest(&mut kernel, part1, b"x");
    assert_err(
        &call_bsd(&mut kernel, SYS_WRITE, &[s0 as u64, part1, 1]),
        EPIPE,
    );
    assert!(!kernel.signals.is_pending(SIGPIPE));
    call_bsd(&mut kernel, SYS_CLOSE, &[s0 as u64]);
}
