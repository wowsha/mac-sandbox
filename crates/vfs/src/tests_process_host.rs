//! Descriptor-table export/import tests used by the process supervisor to
//! clone a parent's vnode-backed descriptors into a spawned child worker.

use super::*;
use crate::abi::{FD_CLOEXEC, O_CLOEXEC, O_RDONLY, O_RDWR};
use std::collections::BTreeSet;

fn test_root(tag: &str) -> (PathBuf, PathBuf) {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!(
        "macsandbox-vfs-host-{}-{id}-{tag}",
        std::process::id()
    ));
    let data = std::env::temp_dir().join(format!(
        "macsandbox-vfs-hostdata-{}-{id}-{tag}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let _ = fs::remove_dir_all(&data);
    fs::create_dir_all(base.join("etc")).unwrap();
    fs::write(base.join("etc/readme.txt"), b"hello fd snapshot").unwrap();
    (base, data)
}

#[test]
fn export_import_preserves_vnode_fds_offsets_flags_and_cloexec() {
    let (base, data) = test_root("export");
    let mut parent = Vfs::new_with_data(base.clone(), data.clone());
    let fd = parent.open("/etc/readme.txt", O_RDONLY | O_CLOEXEC).unwrap();
    assert_eq!(fd, FIRST_FD);
    let mut buf = [0u8; 5];
    assert_eq!(parent.read(fd, &mut buf).unwrap(), 5);
    let dev = parent.open("/dev/null", O_RDWR).unwrap();
    let snapshots = parent.export_fd_table();
    assert_eq!(snapshots.len(), 2);
    assert_eq!(snapshots[0].fd, fd);
    assert_eq!(snapshots[0].offset, 5);
    assert_eq!(snapshots[0].fd_flags & FD_CLOEXEC, FD_CLOEXEC);

    let mut child = Vfs::new_with_data(base.clone(), data.clone());
    assert_eq!(child.import_fd_table(&snapshots), 2);
    assert!(child.is_open(fd));
    assert!(child.is_open(dev));
    assert_eq!(child.fd_flags(fd).unwrap() & FD_CLOEXEC, FD_CLOEXEC);
    let mut next = [0u8; 5];
    assert_eq!(child.read(fd, &mut next).unwrap(), 5);
    assert_eq!(&next, b" fd s");

    // CLOEXEC descriptors not explicitly kept are closed; kept ones survive.
    let keep = BTreeSet::from([dev]);
    let closed = child.close_cloexec_except(&keep);
    assert_eq!(closed, vec![fd]);
    assert!(!child.is_open(fd));
    assert!(child.is_open(dev));

    let closed = child.close_all_except(&BTreeSet::new());
    assert_eq!(closed, vec![dev]);
    let _ = fs::remove_dir_all(base);
    let _ = fs::remove_dir_all(data);
}
