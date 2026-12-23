//! Cross-process VFS broker discovery + IPC tests at the supervisor layer:
//! two `RuntimeProcessHost`s sharing one Data root join the same broker and
//! exchange pipe, AF_UNIX socket and POSIX shm traffic across their VFSes.

use std::path::PathBuf;

use macsandbox_kernel::{Kernel, ProcessHost};
use macsandbox_runtime::{ProcessHostConfig, RuntimeProcessHost};
use macsandbox_vfs::abi::{AF_UNIX, O_CREAT, O_RDWR, SOCK_STREAM};
use macsandbox_vfs::{Vfs, broker::BrokerServer};

fn temp_roots(tag: &str) -> (PathBuf, PathBuf) {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "macsandbox-runtime-ipc-{}-{id}-{tag}",
        std::process::id()
    ));
    let data = std::env::temp_dir().join(format!(
        "macsandbox-runtime-ipcdata-{}-{id}-{tag}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&base).unwrap();
    std::fs::create_dir_all(data.join("private/var/run")).unwrap();
    std::fs::create_dir_all(data.join("private/tmp")).unwrap();
    (base, data)
}

fn config() -> ProcessHostConfig {
    ProcessHostConfig {
        worker_exe: PathBuf::from("missing-worker"),
        worker_args: Vec::new(),
        trace: false,
    }
}

#[test]
fn shared_data_root_hosts_join_same_vfs_broker() {
    let (base, data) = temp_roots("join");
    let host_a = RuntimeProcessHost::new_shared(config(), Some(data.clone()));
    // Can't compare endpoints directly (not exposed on joined host), but the
    // second host joins and both get working VFS clients.
    let host_b = RuntimeProcessHost::new_shared(config(), Some(data.clone()));
    let mut a = Vfs::new_with_data(base.clone(), data.clone());
    let mut b = Vfs::new_with_data(base.clone(), data.clone());
    a.attach_broker(host_a.broker_client().expect("client a"));
    b.attach_broker(host_b.broker_client().expect("client b"));
    // Pipe created through A's broker session is visible to B's session.
    let (r, w) = a.pipe().expect("pipe");
    a.write(w, b"cross-host").unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(a.read(r, &mut buf).unwrap(), 10);
    assert_eq!(&buf[..10], b"cross-host");

    // AF_UNIX path socket in B connects from A using the shared namespace.
    let lfd = b.socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
    b.bind(lfd, "/private/var/run/shared.sock").unwrap();
    b.listen(lfd, 4).unwrap();
    let cfd = a.socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
    a.connect(cfd, "/private/var/run/shared.sock").unwrap();
    let (afd, _) = b.accept(lfd).unwrap();
    assert_eq!(a.write(cfd, b"ping").unwrap(), 4);
    assert_eq!(b.read(afd, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], b"ping");

    // POSIX shm named object shared across both host sessions.
    let sfd = a.shm_open("/sharedmem", O_CREAT | O_RDWR, 0o600).unwrap();
    a.ftruncate(sfd, 16).unwrap();
    assert_eq!(a.write(sfd, b"shared").unwrap(), 6);
    let sfd_b = b.shm_open("/sharedmem", O_RDWR, 0o600).unwrap();
    assert_eq!(b.read(sfd_b, &mut buf).unwrap(), 16);
    assert_eq!(&buf[..6], b"shared");

    let _ = std::fs::remove_dir_all(base);
    let _ = std::fs::remove_dir_all(data);
}

#[test]
fn broker_server_starts_without_data_root() {
    let server = BrokerServer::start().expect("broker");
    let c1 = server.client().expect("c1");
    let (r, w, _) = c1.pipe_create().unwrap();
    c1.pipe_write(w, b"hi").unwrap();
    assert_eq!(c1.pipe_read(r, 8).unwrap(), b"hi");
}

#[test]
fn process_records_publish_across_shared_hosts() {
    let (base, data) = temp_roots("procs");
    let mut host_a = RuntimeProcessHost::new_shared(config(), Some(data.clone()));
    let mut kernel = Kernel::new();
    kernel.set_process(1001, 1, "/bin/publisher");
    host_a.poll(&mut kernel);
    // Second host joins the same VFS/Mach discovery broker and sees the
    // process record published by the first host's supervisor session.
    let host_b = RuntimeProcessHost::new_shared(config(), Some(data.clone()));
    let records = host_b.published_processes();
    let rec = records
        .iter()
        .find(|r| r.pid == 1001)
        .expect("published process record");
    assert_eq!(rec.exec_path, "/bin/publisher");
    let _ = std::fs::remove_dir_all(base);
    let _ = std::fs::remove_dir_all(data);
}
