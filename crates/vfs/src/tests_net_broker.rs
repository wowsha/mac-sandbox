//! Cross-process loopback IP broker tests at the VFS broker layer: two
//! independent broker client sessions share TCP/UDP 127.0.0.1/::1 listeners,
//! ephemeral ports, bind conflicts, readiness, shutdown and session cleanup.

use super::*;
use crate::broker::BrokerServer;
use crate::net::NetAddr;

fn v4(addr: [u8; 4], port: u16) -> NetAddr {
    NetAddr::V4 { addr, port }
}

fn v6_loopback(port: u16) -> NetAddr {
    let mut addr = [0u8; 16];
    addr[15] = 1;
    NetAddr::V6 {
        addr,
        port,
        scope_id: 0,
    }
}

fn v4_port(addr: NetAddr) -> u16 {
    match addr {
        NetAddr::V4 { port, .. } => port,
        _ => panic!("expected v4"),
    }
}

#[test]
fn broker_tcp_echo_across_client_sessions() {
    let server = BrokerServer::start().expect("broker start");
    let a = server.client().expect("session a");
    let b = server.client().expect("session b");

    let l = a.net_create(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    a.net_bind(l, v4([127, 0, 0, 1], 0)).unwrap();
    let port = v4_port(a.net_getsockname(l).unwrap());
    assert!((49152..=65535).contains(&port));
    a.net_listen(l, 8).unwrap();
    assert!(!a.poll(l).unwrap().readable);

    // Second session connects to the listener and sees the listener address.
    let c = b.net_create(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    b.net_connect(c, v4([127, 0, 0, 1], port)).unwrap();
    let peer = b.net_getpeername(c).unwrap();
    assert_eq!(peer, v4([127, 0, 0, 1], port));
    let cname = b.net_getsockname(c).unwrap();
    assert_ne!(v4_port(cname), 0);
    assert_ne!(v4_port(cname), port);

    // Listener becomes readable and accepts the pending connection.
    assert!(a.poll(l).unwrap().readable);
    let (s, accepted_peer) = a.net_accept(l).unwrap();
    assert_eq!(accepted_peer, cname);
    assert_eq!(a.net_getsockname(s).unwrap(), v4([127, 0, 0, 1], port));
    assert_eq!(a.net_getpeername(s).unwrap(), cname);

    // Client -> server.
    assert_eq!(b.net_write(c, b"hello").unwrap(), 5);
    let p = a.poll(s).unwrap();
    assert!(p.readable);
    assert_eq!(p.read_bytes, 5);
    let (data, from) = a.net_recvfrom(s, 64, 0).unwrap();
    assert_eq!(data, b"hello");
    assert_eq!(from, Some(cname));

    // Server -> client and EOF after SHUT_WR.
    assert_eq!(a.net_write(s, b"world!").unwrap(), 6);
    let (data, from) = b.net_recvfrom(c, 64, 0).unwrap();
    assert_eq!(data, b"world!");
    assert_eq!(from, Some(v4([127, 0, 0, 1], port)));
    a.net_shutdown(s, SHUT_WR).unwrap();
    let (data, _) = b.net_recvfrom(c, 64, 0).unwrap();
    assert!(data.is_empty());
    assert!(b.poll(c).unwrap().read_eof);
    // Half-close only closed the server's write direction: client can still
    // send, and the server can still read it.
    assert_eq!(b.net_write(c, b"tail").unwrap(), 4);
    let (data, _) = a.net_recvfrom(s, 8, 0).unwrap();
    assert_eq!(data, b"tail");
    a.close_handle(s);
    let mut closed = false;
    for _ in 0..100 {
        if let Err(e) = b.net_write(c, b"x") {
            closed = matches!(e.errno(), EPIPE | ECONNRESET);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert!(closed, "write should fail after peer close");

    // Port conflict across sessions without reuse options.
    let dup = b.net_create(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    assert_eq!(
        b.net_bind(dup, v4([127, 0, 0, 1], port)).unwrap_err().errno(),
        EADDRINUSE
    );
}

#[test]
fn broker_udp_send_recv_and_connected_errors() {
    let server = BrokerServer::start().expect("broker start");
    let a = server.client().expect("session a");
    let b = server.client().expect("session b");

    let recv = a.net_create(AF_INET, SOCK_DGRAM, IPPROTO_UDP).unwrap();
    a.net_bind(recv, v4([127, 0, 0, 1], 0)).unwrap();
    let port = v4_port(a.net_getsockname(recv).unwrap());

    let send = b.net_create(AF_INET, SOCK_DGRAM, IPPROTO_UDP).unwrap();
    let n = b
        .net_sendto(send, b"ping", 0, Some(v4([127, 0, 0, 1], port)))
        .unwrap();
    assert_eq!(n, 4);
    let sender_addr = b.net_getsockname(send).unwrap();
    assert_ne!(v4_port(sender_addr), 0);

    let p = a.poll(recv).unwrap();
    assert!(p.readable);
    let (data, from) = a.net_recvfrom(recv, 64, 0).unwrap();
    assert_eq!(data, b"ping");
    assert_eq!(from, Some(sender_addr));

    // Connected UDP: send to a closed port succeeds, then recv reports
    // ECONNREFUSED when the peer does not exist.
    let dead = b.net_create(AF_INET, SOCK_DGRAM, IPPROTO_UDP).unwrap();
    b.net_connect(dead, v4([127, 0, 0, 1], 23457)).unwrap();
    assert_eq!(b.net_write(dead, b"x").unwrap(), 1);
    assert_eq!(
        b.net_recvfrom(dead, 8, 0).unwrap_err().errno(),
        ECONNREFUSED
    );

    // Duplicate bind conflicts across sessions unless reuseaddr is set.
    let dup = b.net_create(AF_INET, SOCK_DGRAM, IPPROTO_UDP).unwrap();
    assert_eq!(
        b.net_bind(dup, v4([127, 0, 0, 1], port)).unwrap_err().errno(),
        EADDRINUSE
    );
    let one = 1i32.to_le_bytes();
    a.net_setsockopt(recv, SOL_SOCKET, SO_REUSEADDR, &one)
        .unwrap();
    b.net_setsockopt(dup, SOL_SOCKET, SO_REUSEADDR, &one)
        .unwrap();
    b.net_bind(dup, v4([127, 0, 0, 1], port)).unwrap();
}

#[test]
fn broker_ipv6_loopback_tcp_and_udp() {
    let server = BrokerServer::start().expect("broker start");
    let a = server.client().expect("session a");
    let b = server.client().expect("session b");

    let l = a.net_create(AF_INET6, SOCK_STREAM, IPPROTO_TCP).unwrap();
    a.net_bind(l, v6_loopback(0)).unwrap();
    let port = a.net_getsockname(l).unwrap().port();
    a.net_listen(l, 4).unwrap();
    let c = b.net_create(AF_INET6, SOCK_STREAM, IPPROTO_TCP).unwrap();
    b.net_connect(c, v6_loopback(port)).unwrap();
    let (s, _) = a.net_accept(l).unwrap();
    assert_eq!(b.net_write(c, b"v6").unwrap(), 2);
    let (data, _) = a.net_recvfrom(s, 8, 0).unwrap();
    assert_eq!(data, b"v6");

    let u = a.net_create(AF_INET6, SOCK_DGRAM, IPPROTO_UDP).unwrap();
    a.net_bind(u, v6_loopback(0)).unwrap();
    let uport = a.net_getsockname(u).unwrap().port();
    let us = b.net_create(AF_INET6, SOCK_DGRAM, IPPROTO_UDP).unwrap();
    b.net_sendto(us, b"u6", 0, Some(v6_loopback(uport)))
        .unwrap();
    let (data, from) = a.net_recvfrom(u, 8, 0).unwrap();
    assert_eq!(data, b"u6");
    assert!(from.unwrap().is_loopback());
}

#[test]
fn broker_net_handle_export_claim_keeps_shared_endpoint() {
    let server = BrokerServer::start().expect("broker start");
    let a = server.client().expect("session a");
    let b = server.client().expect("session b");

    let l = a.net_create(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    a.net_bind(l, v4([127, 0, 0, 1], 0)).unwrap();
    let port = v4_port(a.net_getsockname(l).unwrap());
    a.net_listen(l, 4).unwrap();
    let token = a.export_handle(l).unwrap();
    let claimed = b.claim_handle(token).unwrap();
    assert_eq!(
        claimed.kind,
        ClaimedKind::Net {
            domain: AF_INET,
            sock_type: SOCK_STREAM
        }
    );
    // The claimed handle refers to the same bound/listening socket.
    assert_eq!(b.net_getsockname(claimed.handle).unwrap().port(), port);
    let c = b.net_create(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    b.net_connect(c, v4([127, 0, 0, 1], port)).unwrap();
    let (s, _) = b.net_accept(claimed.handle).unwrap();
    assert_eq!(b.net_write(c, b"shared").unwrap(), 6);
    let (data, _) = b.net_recvfrom(s, 16, 0).unwrap();
    assert_eq!(data, b"shared");
}

#[test]
fn vfs_export_import_inherits_broker_net_listener_fd() {
    let base = std::env::temp_dir().join(format!(
        "macsandbox-vfs-net-fd-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("bin")).unwrap();
    let server = BrokerServer::start().expect("broker");
    let mut va = Vfs::new(base.clone());
    let mut vb = Vfs::new(base.clone());
    va.attach_broker(server.client().expect("client a"));
    vb.attach_broker(server.client().expect("client b"));

    // Install a broker-backed AF_INET listener into VFS A (mirrors kernel
    // socket creation while a broker is attached).
    let ca = va.broker().expect("broker a");
    let h = ca.net_create(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    let ops: Rc<RefCell<dyn crate::NetSocketOps>> = Rc::new(RefCell::new(
        crate::net::BrokerNetSocket::new(ca.clone(), h, AF_INET, SOCK_STREAM),
    ));
    let lfd = va.install_net_socket(ops).unwrap();
    va.net_ops(lfd)
        .unwrap()
        .unwrap()
        .borrow_mut()
        .bind(v4([127, 0, 0, 1], 0))
        .unwrap();
    let port = va
        .net_ops(lfd)
        .unwrap()
        .unwrap()
        .borrow()
        .getsockname()
        .unwrap()
        .port();
    va.net_ops(lfd)
        .unwrap()
        .unwrap()
        .borrow_mut()
        .listen(4)
        .unwrap();

    // Export A's broker-backed socket fds and import into VFS B, as a
    // forked/spawned worker would.
    let snaps = va.export_broker_fds();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].fd, lfd);
    assert_eq!(vb.import_broker_fds(&snaps), 1);
    assert_eq!(vb.broker_handle_of(lfd), Some(snaps[0].token));
    let imported = vb.net_ops(lfd).unwrap().unwrap();
    assert_eq!(imported.borrow().getsockname().unwrap().port(), port);

    // Closing the parent's descriptor keeps the inherited listener usable.
    va.close(lfd).unwrap();
    let cb = vb.broker().expect("broker b");
    let ch = cb.net_create(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    let cops: Rc<RefCell<dyn crate::NetSocketOps>> = Rc::new(RefCell::new(
        crate::net::BrokerNetSocket::new(cb, ch, AF_INET, SOCK_STREAM),
    ));
    let cfd = vb.install_net_socket(cops).unwrap();
    vb.net_ops(cfd)
        .unwrap()
        .unwrap()
        .borrow_mut()
        .connect(v4([127, 0, 0, 1], port))
        .unwrap();
    let (accepted, _) = imported.borrow_mut().accept().unwrap();
    accepted.borrow_mut().write(b"inherited").unwrap();
    let mut buf = [0u8; 16];
    let (n, _) = vb
        .net_ops(cfd)
        .unwrap()
        .unwrap()
        .borrow_mut()
        .read(&mut buf, 0)
        .unwrap();
    assert_eq!(&buf[..n], b"inherited");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn broker_session_close_releases_listener_and_connections() {
    let server = BrokerServer::start().expect("broker start");
    let a = server.client().expect("session a");
    let b = server.client().expect("session b");

    let l = a.net_create(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    a.net_bind(l, v4([127, 0, 0, 1], 0)).unwrap();
    let port = v4_port(a.net_getsockname(l).unwrap());
    a.net_listen(l, 4).unwrap();

    let c = b.net_create(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    b.net_connect(c, v4([127, 0, 0, 1], port)).unwrap();
    drop(a);
    // Wait for the broker connection thread to observe session A closing.
    let mut refused = false;
    for _ in 0..200 {
        let probe = server.client().unwrap();
        let s = probe.net_create(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
        match probe.net_connect(s, v4([127, 0, 0, 1], port)) {
            Err(e) if e.errno() == ECONNREFUSED => {
                refused = true;
                break;
            }
            _ => std::thread::sleep(std::time::Duration::from_millis(5)),
        }
    }
    assert!(refused, "listener should vanish after owner session closes");
    // The pending client connection was reset by the closing listener.
    let err = b.net_recvfrom(c, 8, 0).unwrap_err();
    assert_eq!(err.errno(), ECONNRESET);

    // The freed port can be bound by another session.
    let probe = server.client().unwrap();
    let l2 = probe.net_create(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
    let mut bound = false;
    for _ in 0..200 {
        if probe.net_bind(l2, v4([127, 0, 0, 1], port)).is_ok() {
            bound = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(bound, "port should be reusable after owner session closes");
}
