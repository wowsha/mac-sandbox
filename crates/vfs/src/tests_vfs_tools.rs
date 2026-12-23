//! Direct VFS API tests for metadata/tool semantics: overlay creation
//! metadata, FinderInfo xattrs, copyfile/clonefile and resolve-beneath.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::abi::*;
use crate::{CreationMeta, Vfs, inode_of};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct Fixture {
    base: PathBuf,
    data: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-vfs-vfstools-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let base = root.join("base");
        let data = root.join("data");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        Self { base, data }
    }

    fn vfs(&self) -> Vfs {
        Vfs::new_with_data(self.base.clone(), self.data.clone())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(root) = self.base.parent() {
            let _ = std::fs::remove_dir_all(root);
        }
    }
}

fn write_overlay(vfs: &mut Vfs, path: &str, data: &[u8], creation: CreationMeta) {
    let fd = vfs
        .open_with_create(path, O_WRONLY | O_CREAT | O_TRUNC, creation)
        .unwrap();
    vfs.write(fd, data).unwrap();
    vfs.close(fd).unwrap();
}

#[test]
fn overlay_copy_clone_metadata_and_finderinfo() {
    let fx = Fixture::new();
    let mut vfs = fx.vfs();
    write_overlay(
        &mut vfs,
        "/tmp/src",
        b"payload",
        CreationMeta {
            mode: 0o640,
            uid: 501,
            gid: 20,
        },
    );
    let fi = [0x11u8; 32];
    vfs.setxattr_path("/tmp/src", "com.apple.FinderInfo", &fi, 0, true, false)
        .unwrap();
    assert_eq!(vfs.finder_info_guest("/private/tmp/src"), fi);

    // copyfile preserves data, mode, FinderInfo and owns the result by the
    // creating process when not root.
    vfs.copyfile_overlay(
        "/private/tmp/src",
        AT_FDCWD,
        "/tmp/copied",
        0,
        0,
        (502, 30),
        false,
    )
    .unwrap();
    let st = vfs.stat("/tmp/copied").unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o640);
    assert_eq!((st.st_uid, st.st_gid), (502, 30));
    assert_eq!(
        vfs.getxattr_path("/tmp/copied", "com.apple.FinderInfo", true, false)
            .unwrap(),
        fi
    );

    // clonefile copies an overlay file and refuses an existing target.
    vfs.clonefile_overlay(
        "/private/tmp/src",
        AT_FDCWD,
        "/tmp/cloned",
        0,
        (502, 30),
        false,
    )
    .unwrap();
    assert_eq!(
        vfs.getxattr_path("/tmp/cloned", "com.apple.FinderInfo", true, false)
            .unwrap(),
        fi
    );
    assert_eq!(
        vfs.clonefile_overlay(
            "/private/tmp/src",
            AT_FDCWD,
            "/tmp/cloned",
            0,
            (502, 30),
            false
        )
        .unwrap_err()
        .errno(),
        EEXIST
    );

    // resolve-beneath (AT_RESOLVE_BENEATH) accepts relative paths inside an
    // opened directory and rejects escapes/absolute paths.
    let dir = vfs.open("/tmp", O_RDONLY | O_DIRECTORY).unwrap();
    assert!(
        vfs.check_resolve_beneath(dir, "src", false, false, false)
            .is_ok()
    );
    assert_eq!(
        vfs.check_resolve_beneath(dir, "../etc", false, false, false)
            .unwrap_err()
            .errno(),
        EINVAL
    );
    assert_eq!(
        vfs.check_resolve_beneath(AT_FDCWD, "/tmp/src", false, false, false)
            .unwrap_err()
            .errno(),
        ENOTSUP
    );
    vfs.close(dir).unwrap();

    // Root file list uses path-derived identities (smoke check).
    assert_ne!(inode_of("/private/tmp/src"), 0);
}

#[test]
fn mkdir_creation_metadata_and_rename_tree_sidecars() {
    let fx = Fixture::new();
    let mut vfs = fx.vfs();
    vfs.mkdir_with_create(
        AT_FDCWD,
        "/tmp/tree",
        CreationMeta {
            mode: 0o750,
            uid: 501,
            gid: 20,
        },
    )
    .unwrap();
    let st = vfs.stat("/tmp/tree").unwrap();
    assert_eq!(st.st_mode & 0o7777, 0o750);
    assert_eq!((st.st_uid, st.st_gid), (501, 20));
    write_overlay(
        &mut vfs,
        "/tmp/tree/file",
        b"x",
        CreationMeta {
            mode: 0o600,
            uid: 501,
            gid: 20,
        },
    );
    vfs.setxattr_path("/tmp/tree/file", "user.test", b"v", 0, true, false)
        .unwrap();
    vfs.rename(AT_FDCWD, "/tmp/tree", AT_FDCWD, "/tmp/tree2", 0)
        .unwrap();
    assert_eq!(vfs.stat("/tmp/tree2/file").unwrap().st_mode & 0o7777, 0o600);
    assert_eq!(
        vfs.getxattr_path("/tmp/tree2/file", "user.test", true, false)
            .unwrap(),
        b"v"
    );
    assert_eq!(
        vfs.stat("/tmp/tree/file").unwrap_err().errno(),
        ENOENT
    );
}
