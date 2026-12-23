//! Cross-process VFS broker tests: two independent `Vfs` instances (as used by
//! separate worker host processes) share AF_UNIX sockets, pipes, socket pairs,
//! POSIX shared memory and SCM_RIGHTS handles through one broker server.

use super::*;
use crate::abi::{O_CREAT, O_RDWR, O_WRONLY, SEEK_SET};
use crate::broker::BrokerServer;

fn temp_roots(tag: &str) -> (PathBuf, PathBuf) {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "macsandbox-vfs-broker-{}-{id}-{tag}",
        std::process::id()
    ));
    let data = std::env::temp_dir().join(format!(
        "macsandbox-vfs-brokerdata-{}-{id}-{tag}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let _ = fs::remove_dir_all(&data);
    fs::create_dir_all(base.join("etc")).unwrap();
    fs::create_dir_all(data.join("private/var/run")).unwrap();
    fs::create_dir_all(data.join("private/tmp")).unwrap();
    fs::write(base.join("etc/readme.txt"), b"broker").unwrap();
    (base, data)
}

fn attach_pair(tag: &str) -> (PathBuf, PathBuf, Vfs, Vfs, std::sync::Arc<BrokerServer>) {
    let (base, data) = temp_roots(tag);
    let server = BrokerServer::start().expect("broker start");
    let mut a = Vfs::new_with_data(base.clone(), data.clone());
    let mut b = Vfs::new_with_data(base.clone(), data.clone());
    a.attach_broker(server.client().expect("client a"));
    b.attach_broker(server.client().expect("client b"));
    (base, data, a, b, server)
}

#[test]
fn cross_vfs_pipe_via_exported_handles() {
    let (base, data, mut a, mut b, _server) = attach_pair("pipe");
    let (r, w) = a.pipe().expect("pipe");
    assert_eq!(a.write(w, b"hello").unwrap(), 5);
    let snaps = a.export_broker_fds();
    assert_eq!(snaps.len(), 2);
    assert_eq!(b.import_broker_fds(&snaps), 2);
    let mut buf = [0u8; 16];
    assert_eq!(b.read(r, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"hello");
    // Nonblocking semantics.
    assert_eq!(b.read(r, &mut buf).unwrap_err().errno(), EAGAIN);
    // B can write to the shared write end and A reads it.
    assert_eq!(b.write(w, b"back").unwrap(), 4);
    assert_eq!(a.read(r, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], b"back");
    // Closing all write ends makes the read end report EOF.
    a.close(w).unwrap();
    b.close(w).unwrap();
    assert_eq!(a.read(r, &mut buf).unwrap(), 0);
    // Writing with no readers is EPIPE.
    let (r2, w2) = b.pipe().unwrap();
    b.close(r2).unwrap();
    assert_eq!(b.write(w2, b"x").unwrap_err().errno(), EPIPE);
    let _ = fs::remove_dir_all(base);
    let _ = fs::remove_dir_all(data);
}

#[test]
fn cross_vfs_unix_stream_socket_echo_accept_poll_unlink() {
    let (base, data, mut server_vfs, mut client_vfs, _server) = attach_pair("stream");
    let lfd = server_vfs.socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
    server_vfs
        .bind(lfd, "/private/var/run/echo.sock")
        .expect("bind");
    server_vfs.listen(lfd, 8).expect("listen");
    // Second bind to the same path fails EADDRINUSE across VFS instances.
    let dup = client_vfs.socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client_vfs
            .bind(dup, "/private/var/run/echo.sock")
            .unwrap_err()
            .errno(),
        EADDRINUSE
    );
    let cfd = client_vfs.socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
    // Accept before connect is EAGAIN.
    assert_eq!(server_vfs.accept(lfd).unwrap_err().errno(), EAGAIN);
    client_vfs
        .connect(cfd, "/private/var/run/echo.sock")
        .expect("connect");
    assert_eq!(
        client_vfs.getpeername(cfd).unwrap().as_deref(),
        Some("/private/var/run/echo.sock")
    );
    assert_eq!(client_vfs.getsockname(cfd).unwrap(), None);
    let poll = server_vfs.poll_fd(lfd).unwrap();
    assert!(poll.readable);
    let (afd, peer) = server_vfs.accept(lfd).expect("accept");
    assert_eq!(peer, None);
    assert_eq!(
        server_vfs.getsockname(afd).unwrap().as_deref(),
        Some("/private/var/run/echo.sock")
    );
    // Client writes, server reads.
    assert_eq!(client_vfs.write(cfd, b"ping").unwrap(), 4);
    let mut buf = [0u8; 8];
    assert_eq!(server_vfs.read(afd, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], b"ping");
    // Nonblocking EAGAIN on empty stream.
    assert_eq!(
        client_vfs.read(cfd, &mut buf).unwrap_err().errno(),
        EAGAIN
    );
    // Server writes back, client poll sees readability.
    assert_eq!(server_vfs.write(afd, b"pong").unwrap(), 4);
    assert!(client_vfs.poll_fd(cfd).unwrap().readable);
    assert_eq!(client_vfs.read(cfd, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], b"pong");
    // Shutdown write -> client EOF; client write -> server EOF.
    client_vfs.shutdown(cfd, SHUT_WR).unwrap();
    assert_eq!(server_vfs.read(afd, &mut buf).unwrap(), 0);
    server_vfs.shutdown(afd, SHUT_WR).unwrap();
    assert_eq!(client_vfs.read(cfd, &mut buf).unwrap(), 0);
    assert_eq!(
        client_vfs.write(cfd, b"x").unwrap_err().errno(),
        EPIPE
    );
    // Unlink removes the namespace entry.
    client_vfs.unlink(AT_FDCWD, "/private/var/run/echo.sock", false).unwrap();
    let cfd2 = client_vfs.socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
    assert_eq!(
        client_vfs
            .connect(cfd2, "/private/var/run/echo.sock")
            .unwrap_err()
            .errno(),
        ECONNREFUSED
    );
    // Rebind after unlink works.
    let lfd2 = server_vfs.socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
    server_vfs
        .bind(lfd2, "/private/var/run/echo.sock")
        .expect("rebind after unlink");
    let _ = fs::remove_dir_all(base);
    let _ = fs::remove_dir_all(data);
}

#[test]
fn cross_vfs_socketpair_and_scm_rights() {
    let (base, data, mut a, mut b, _server) = attach_pair("scm");
    let (s0, s1) = a.socketpair(AF_UNIX, SOCK_STREAM, 0).unwrap();
    assert_eq!(a.write(s0, b"abc").unwrap(), 3);
    let mut buf = [0u8; 8];
    assert_eq!(a.read(s1, &mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"abc");

    // Pass a pipe write end from A to B over a socketpair.
    let (r, w) = a.pipe().unwrap();
    let (x0, x1) = a.socketpair(AF_UNIX, SOCK_STREAM, 0).unwrap();
    assert_eq!(a.send_with_fds(x0, b"fd", 0, None, &[w]).unwrap(), 2);
    let (n, _src, fds) = a.recv_with_fds(x1, &mut buf, 0, true).unwrap();
    assert_eq!(n, 2);
    assert_eq!(fds.len(), 1);
    let recv_w = fds[0];
    // The received descriptor writes into the same pipe.
    assert_eq!(a.write(recv_w, b"viafd").unwrap(), 5);
    assert_eq!(a.read(r, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"viafd");
    // Close original writer; received descriptor still keeps the pipe open.
    a.close(w).unwrap();
    assert_eq!(a.write(recv_w, b"ok").unwrap(), 2);
    assert_eq!(a.read(r, &mut buf).unwrap(), 2);
    a.close(recv_w).unwrap();
    assert_eq!(a.read(r, &mut buf).unwrap(), 0);
    // Cross-VFS receive: transfer through an exported handle.
    let (r2, w2) = a.pipe().unwrap();
    let snaps = a.export_broker_fds();
    // Pick handles by fd: r2/w2 plus maybe old r etc; export all then import into B.
    let _ = snaps;
    let (y0, y1) = a.socketpair(AF_UNIX, SOCK_STREAM, 0).unwrap();
    let ysnap = a.export_broker_fds();
    assert!(b.import_broker_fds(&ysnap) >= 2);
    // Find B's socketpair fds? They are same numbers as A's.
    assert_eq!(a.send_with_fds(y0, b"z", 0, None, &[w2]).unwrap(), 1);
    let (n, _, bfds) = b.recv_with_fds(y1, &mut buf, 0, true).unwrap();
    assert_eq!(n, 1);
    assert_eq!(bfds.len(), 1);
    assert_eq!(b.write(bfds[0], b"cross").unwrap(), 5);
    assert_eq!(a.read(r2, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"cross");
    let _ = fs::remove_dir_all(base);
    let _ = fs::remove_dir_all(data);
}

#[test]
fn cross_vfs_shm_open_share_truncate_unlink() {
    let (base, data, mut a, mut b, _server) = attach_pair("shm");
    let fd = a
        .shm_open("/shared", O_CREAT | O_RDWR, 0o600)
        .expect("shm_open");
    a.ftruncate(fd, 16).unwrap();
    assert_eq!(a.write(fd, b"hello").unwrap(), 5);
    let fd_b = b.shm_open("/shared", O_RDWR, 0o600).expect("open shared");
    let mut buf = [0u8; 16];
    assert_eq!(b.read(fd_b, &mut buf).unwrap(), 16);
    assert_eq!(&buf[..5], b"hello");
    b.lseek(fd_b, 0, SEEK_SET).unwrap();
    assert_eq!(b.write(fd_b, b"world!").unwrap(), 6);
    a.lseek(fd, 0, SEEK_SET).unwrap();
    assert_eq!(a.read(fd, &mut buf).unwrap(), 16);
    assert_eq!(&buf[..6], b"world!");
    assert_eq!(a.fstat(fd).unwrap().st_size, 16);
    a.ftruncate(fd, 4).unwrap();
    assert_eq!(b.fstat(fd_b).unwrap().st_size, 4);
    // O_EXCL on existing name fails.
    assert_eq!(
        b.shm_open("/shared", O_CREAT | crate::abi::O_EXCL | O_RDWR, 0o600)
            .unwrap_err()
            .errno(),
        EEXIST
    );
    // O_TRUNC clears contents.
    let fd_t = b
        .shm_open("/shared", O_TRUNC | O_RDWR, 0o600)
        .expect("trunc");
    assert_eq!(a.fstat(fd).unwrap().st_size, 0);
    let _ = fd_t;
    a.shm_unlink("/shared").unwrap();
    assert_eq!(
        b.shm_open("/shared", O_WRONLY, 0o600)
            .unwrap_err()
            .errno(),
        ENOENT
    );
    // Open descriptors keep the object alive after unlink.
    b.ftruncate(fd_b, 8).unwrap();
    b.lseek(fd_b, 0, SEEK_SET).unwrap();
    assert_eq!(b.write(fd_b, b"still").unwrap(), 5);
    assert_eq!(a.fstat(fd).unwrap().st_size, 8);
    let _ = fs::remove_dir_all(base);
    let _ = fs::remove_dir_all(data);
}

#[test]
fn cross_vfs_unix_datagram_sendto_recvfrom() {
    let (base, data, mut a, mut b, _server) = attach_pair("dgram");
    let sa = a.socket(AF_UNIX, SOCK_DGRAM, 0).unwrap();
    a.bind(sa, "/private/var/run/dgram.a").expect("bind a");
    let sb = b.socket(AF_UNIX, SOCK_DGRAM, 0).unwrap();
    b.bind(sb, "/private/var/run/dgram.b").expect("bind b");
    assert_eq!(
        b.send(sb, b"hello", 0, Some("/private/var/run/dgram.a"))
            .unwrap(),
        5
    );
    let mut buf = [0u8; 16];
    let (n, from) = a.recv(sa, &mut buf, 0).unwrap();
    assert_eq!(n, 5);
    assert_eq!(&buf[..5], b"hello");
    assert_eq!(from.as_deref(), Some("/private/var/run/dgram.b"));
    // Connected datagram send/recv.
    b.connect(sb, "/private/var/run/dgram.a").unwrap();
    assert_eq!(b.write(sb, b"conn").unwrap(), 4);
    assert_eq!(a.recv(sa, &mut buf, 0).unwrap().0, 4);
    let _ = fs::remove_dir_all(base);
    let _ = fs::remove_dir_all(data);
}
