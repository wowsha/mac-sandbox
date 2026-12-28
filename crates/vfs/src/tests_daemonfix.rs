//! Regression tests for the synthetic `/Volumes` mount-point directory.

use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

struct ScratchRoot(PathBuf);

impl ScratchRoot {
    fn new() -> Self {
        let id = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-vfs-daemonfix-{}-{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create scratch root");
        Self(root)
    }
}

impl Drop for ScratchRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn errno_of(res: Result<i32, VfsError>) -> u64 {
    match res {
        Ok(fd) => panic!("expected error, got fd {fd}"),
        Err(e) => e.errno(),
    }
}

#[test]
fn volumes_exists_as_synthetic_directory_without_shares() {
    let scratch = ScratchRoot::new();
    let mut vfs = Vfs::new(scratch.0.clone());

    let stat = vfs.stat("/Volumes").expect("/Volumes exists");
    assert_eq!(stat.st_mode & S_IFMT, S_IFDIR);
    assert_eq!(vfs.access("/Volumes", F_OK), Ok(()));

    // diskarbitrationd opens /Volumes as a directory and enumerates it.
    let fd = vfs
        .open("/Volumes", O_RDONLY | O_DIRECTORY)
        .expect("open /Volumes");
    let mut buf = [0u8; 256];
    vfs.getdirentries64(fd, &mut buf)
        .expect("list /Volumes");
    vfs.close(fd).expect("close /Volumes");

    // Shared-folder children remain absent when no shares are configured.
    assert_eq!(errno_of(vfs.open("/Volumes/Shared", O_RDONLY)), ENOENT);
    assert_eq!(
        errno_of(vfs.open("/Volumes/Shared/docs", O_RDONLY)),
        ENOENT
    );
}
