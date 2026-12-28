//! Synthetic APFS volume/mount namespace tests: `/System/Volumes`,
//! `/System/Volumes/Data`, firmlinks, volume metadata and helper fallback.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::abi::*;
use crate::volume::VolumeId;
use crate::{DATA_DEV, DEVFS_DEV, ROOT_DEV, Vfs, VolumeInfo, inode_of};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct Fixture {
    root: PathBuf,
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
            "macsandbox-vfs-volumes-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let base = root.join("base");
        let data = root.join("data");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        Self { root, base, data }
    }

    fn write_base(&self, rel: &str, bytes: &[u8]) {
        let path = self.base.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, bytes).unwrap();
    }

    fn vfs(&self) -> Vfs {
        Vfs::new_with_data(self.base.clone(), self.data.clone())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn err_of<T: std::fmt::Debug>(res: Result<T, crate::VfsError>) -> u64 {
    match res {
        Ok(v) => panic!("expected error, got {v:?}"),
        Err(e) => e.errno(),
    }
}

fn read_all(vfs: &mut Vfs, path: &str) -> Vec<u8> {
    let fd = vfs.open(path, O_RDONLY).expect("open for read");
    let mut out = Vec::new();
    let mut buf = [0u8; 128];
    loop {
        let n = vfs.read(fd, &mut buf).expect("read");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    vfs.close(fd).unwrap();
    out
}

fn write_file(vfs: &mut Vfs, path: &str, bytes: &[u8]) {
    let fd = vfs
        .open(path, O_WRONLY | O_CREAT | O_TRUNC)
        .unwrap_or_else(|e| panic!("create {path}: {e}"));
    vfs.write(fd, bytes).unwrap();
    vfs.close(fd).unwrap();
}

fn entry_names(vfs: &mut Vfs, dir: &str) -> Vec<String> {
    let fd = vfs.open(dir, O_RDONLY | O_DIRECTORY).expect("open dir");
    let mut buf = [0u8; 4096];
    let de = vfs.getdirentries64(fd, &mut buf).unwrap();
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < de.bytes {
        let rec = &buf[off..];
        let reclen = u16::from_le_bytes(rec[16..18].try_into().unwrap()) as usize;
        let namlen = u16::from_le_bytes(rec[18..20].try_into().unwrap()) as usize;
        out.push(String::from_utf8(rec[21..21 + namlen].to_vec()).unwrap());
        off += reclen;
    }
    vfs.close(fd).unwrap();
    out
}

fn assert_volume_info_matches_statfs(vfs: &Vfs, volume: VolumeId) {
    let info: &VolumeInfo = volume.info();
    let sf = vfs
        .statfs_for_path(info.mount_point, 501)
        .unwrap_or_else(|e| panic!("statfs {}: {e:?}", info.mount_point));
    assert_eq!(sf.f_bsize, info.block_size);
    assert_eq!(sf.f_blocks, info.block_count);
    assert_eq!(sf.f_bfree, info.free_blocks);
    assert_eq!(sf.f_bavail, info.free_blocks);
    assert_eq!(sf.f_files, info.file_count);
    assert_eq!(sf.f_ffree, info.free_file_count);
    assert_eq!(sf.f_flags, info.flags);
    assert_eq!(sf.f_fsid, info.fsid_words());
    let cstr = |bytes: &[u8]| {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8(bytes[..end].to_vec()).unwrap()
    };
    assert_eq!(cstr(&sf.f_fstypename), info.fs_type_name);
    assert_eq!(cstr(&sf.f_mntonname), info.mount_point);
    assert_eq!(cstr(&sf.f_mntfromname), info.device);
}

#[test]
fn mount_table_reports_system_data_and_devfs_consistently() {
    let fx = Fixture::new();
    let mut vfs = fx.vfs();

    for volume in [VolumeId::System, VolumeId::Data, VolumeId::Devfs] {
        assert_volume_info_matches_statfs(&vfs, volume);
    }

    let mounts = vfs.mounts(501);
    assert_eq!(mounts.len(), 3);
    assert_eq!(mounts[0].f_mntonname[..2], *b"/\0");
    assert_eq!(
        &mounts[1].f_mntonname[..21],
        b"/System/Volumes/Data\0"
    );
    assert_eq!(&mounts[2].f_mntonname[..5], b"/dev\0");
    assert_eq!(mounts, vfs.mounts_with_data(501));
    assert_eq!(mounts[0].f_mntfromname[..15], *b"/dev/disk3s1s1\0");
    assert_eq!(mounts[1].f_mntfromname[..13], *b"/dev/disk3s5\0");
    assert_eq!(mounts[2].f_mntfromname[..6], *b"devfs\0");
    assert_eq!(mounts[0].f_fsid, [ROOT_DEV as u32, 0]);
    assert_eq!(mounts[1].f_fsid, [DATA_DEV as u32, 0]);
    assert_eq!(mounts[2].f_fsid, [DEVFS_DEV as u32, 0]);
    assert_ne!(mounts[0].f_flags, mounts[1].f_flags);
    assert!(mounts[0].f_flags & MNT_RDONLY != 0);
    assert!(mounts[0].f_flags & MNT_JOURNALED != 0);
    assert_eq!(mounts[1].f_flags & MNT_RDONLY, 0);
    assert!(mounts[1].f_flags & MNT_JOURNALED != 0);

    // Every mount point resolves to a directory with its own inode/device.
    let root = vfs.stat_with_path("/", true).unwrap();
    let volumes = vfs.stat_with_path("/System/Volumes", true).unwrap();
    let data = vfs.stat_with_path("/System/Volumes/Data", true).unwrap();
    let dev = vfs.stat_with_path("/dev", true).unwrap();
    assert_eq!(volumes.guest_path, "/System/Volumes");
    assert_eq!(data.guest_path, "/System/Volumes/Data");
    assert_eq!(root.stat.st_dev, ROOT_DEV);
    assert_eq!(volumes.stat.st_dev, ROOT_DEV);
    assert_eq!(data.stat.st_dev, DATA_DEV);
    assert_eq!(dev.stat.st_dev, DEVFS_DEV);
    assert_ne!(root.stat.st_ino, data.stat.st_ino);
    assert_ne!(volumes.stat.st_ino, data.stat.st_ino);
    assert_eq!(data.stat.st_ino, inode_of("/System/Volumes/Data"));
    assert!(data.stat.st_mode & S_IFMT == S_IFDIR);
    assert!(volumes.stat.st_mode & S_IFMT == S_IFDIR);

    // /System/Volumes lists Data even when absent from the base tree.
    let vols = entry_names(&mut vfs, "/System/Volumes");
    assert!(vols.contains(&"Data".to_string()), "{vols:?}");

    // Root exposes firmlink root directories and /usr exposes local.
    let root_entries = entry_names(&mut vfs, "/");
    for expected in ["Applications", "Library", "Users", "opt", "dev", "Volumes"] {
        assert!(
            root_entries.contains(&expected.to_string()),
            "missing /{expected}: {root_entries:?}"
        );
    }
    assert!(entry_names(&mut vfs, "/usr").contains(&"local".to_string()));

    // The Data mount view lists the Data-root skeleton and base root entries.
    let data_entries = entry_names(&mut vfs, "/System/Volumes/Data");
    for expected in ["private", "Users", "Library", "Applications", "opt"] {
        assert!(
            data_entries.contains(&expected.to_string()),
            "missing {expected}: {data_entries:?}"
        );
    }
    assert!(!data_entries.contains(&".macsandbox-vfs".to_string()));

    // Mount point chdir/relative resolution crosses into the root namespace.
    vfs.chdir("/System/Volumes/Data").unwrap();
    write_file(&mut vfs, "private/var/chdir.txt", b"chdir-data");
    assert_eq!(read_all(&mut vfs, "/private/var/chdir.txt"), b"chdir-data");
    assert_eq!(
        vfs.stat_with_path("../..", true).unwrap().guest_path,
        "/System"
    );
    assert_eq!(
        vfs.stat_with_path("..", true).unwrap().guest_path,
        "/System/Volumes"
    );
    vfs.chdir("/").unwrap();

    // readlink on mount-point dirs is EINVAL, not ENOENT.
    let mut link = [0u8; 64];
    assert_eq!(
        err_of(vfs.readlink("/System/Volumes/Data", &mut link)),
        EINVAL
    );

    // fsgetpath-style inode lookup recognizes synthetic mount directories.
    assert_eq!(
        vfs.path_for_inode(inode_of("/System/Volumes")).as_deref(),
        Some("/System/Volumes")
    );
    assert_eq!(
        vfs.path_for_inode(inode_of("/System/Volumes/Data")).as_deref(),
        Some("/System/Volumes/Data")
    );
}

#[test]
fn data_mount_view_and_firmlinks_share_persistent_overlay() {
    let fx = Fixture::new();
    fx.write_base("Library/readme.txt", b"base-library");
    fx.write_base("bin/tool", b"base-bin");
    {
        let mut vfs = fx.vfs();

        // The Data mount view and canonical paths are the same storage.
        write_file(
            &mut vfs,
            "/System/Volumes/Data/private/var/log/via-data.txt",
            b"via-data",
        );
        assert_eq!(
            read_all(&mut vfs, "/private/var/log/via-data.txt"),
            b"via-data"
        );
        let st = vfs.stat("/System/Volumes/Data/private/var/log/via-data.txt").unwrap();
        assert_eq!(st.st_ino, inode_of("/private/var/log/via-data.txt"));
        assert_eq!(st.st_dev, DATA_DEV);

        // `/var/..` crosses the mount point like a real vfs mount.
        assert_eq!(
            vfs.stat("/System/Volumes/Data/..").unwrap().st_ino,
            inode_of("/System/Volumes")
        );

        // Firmlink roots under the Data root are writable and persistent.
        for path in [
            "/Users/alice/Documents/note.txt",
            "/Applications/Test.app/Contents/Info.plist",
            "/Library/Preferences/test.plist",
            "/opt/homebrew/bin/tool",
            "/usr/local/bin/tool",
            "/cores/core.1",
            "/mnt/share",
        ] {
            write_file(&mut vfs, path, path.as_bytes());
            assert_eq!(read_all(&mut vfs, path), path.as_bytes());
            assert_eq!(read_all(&mut vfs, &format!("/System/Volumes/Data{path}")), path.as_bytes());
            let st = vfs.stat(path).unwrap();
            assert_eq!(st.st_dev, DATA_DEV, "{path}");
        }
        assert!(fx.data.join("Users/alice/Documents/note.txt").is_file());
        assert!(fx.data.join("usr/local/bin/tool").is_file());

        // Read-through base fallback on a firmlink: reads see base content,
        // writes copy up into the Data overlay without touching the base.
        assert_eq!(read_all(&mut vfs, "/Library/readme.txt"), b"base-library");
        let st = vfs.stat("/Library/readme.txt").unwrap();
        assert_eq!(st.st_dev, DATA_DEV);
        write_file(&mut vfs, "/Library/readme.txt", b"data-library");
        assert_eq!(read_all(&mut vfs, "/Library/readme.txt"), b"data-library");
        assert_eq!(
            std::fs::read(fx.base.join("Library/readme.txt")).unwrap(),
            b"base-library"
        );
        assert_eq!(
            std::fs::read(fx.data.join("Library/readme.txt")).unwrap(),
            b"data-library"
        );

        // Non-firmlink system paths stay read-only on the system volume.
        assert_eq!(err_of(vfs.open("/bin/tool", O_WRONLY)), EROFS);
        assert_eq!(err_of(vfs.open("/usr/bin/true", O_WRONLY | O_CREAT)), EROFS);
        let st = vfs.stat("/bin/tool").unwrap();
        assert_eq!(st.st_dev, ROOT_DEV);
        assert_eq!(vfs.stat("/dev/disk3s1s1").unwrap().st_dev, DEVFS_DEV);

        // statfs follows the volume for both canonical and mount-view paths.
        let data_sf = vfs.statfs_for_path("/System/Volumes/Data", 0).unwrap();
        for path in [
            "/private/var",
            "/private",
            "/Users/alice",
            "/Library/readme.txt",
            "/Applications",
            "/opt/homebrew",
            "/usr/local/bin",
            "/System/Volumes/Data/private/var",
        ] {
            assert_eq!(vfs.statfs_for_path(path, 0).unwrap(), data_sf, "{path}");
        }
        let root_sf = vfs.statfs_for_path("/", 0).unwrap();
        for path in ["/bin", "/System", "/System/Volumes"] {
            assert_eq!(vfs.statfs_for_path(path, 0).unwrap(), root_sf, "{path}");
        }
        let dev_sf = vfs.statfs_for_path("/dev/disk3s1s1", 0).unwrap();
        assert_eq!(&dev_sf.f_fstypename[..6], b"devfs\0");

        // fsgetpath round-trips firmlink overlay inodes.
        assert_eq!(
            vfs.path_for_inode(inode_of("/Users/alice/Documents/note.txt"))
                .as_deref(),
            Some("/Users/alice/Documents/note.txt")
        );
        assert_eq!(
            vfs.path_for_inode(inode_of("/Library/Preferences/test.plist"))
                .as_deref(),
            Some("/Library/Preferences/test.plist")
        );

        // Mount syscalls recognize the Data mount point as present.
        assert_eq!(vfs.mount_synthetic("apfs", "/System/Volumes/Data", 0), Ok(()));
        assert_eq!(
            err_of(vfs.unmount_synthetic("/System/Volumes/Data", 0)),
            EBUSY
        );
    }

    // Recreate VFS over the same data root: overlay state persists.
    let mut vfs = fx.vfs();
    assert_eq!(
        read_all(&mut vfs, "/System/Volumes/Data/private/var/log/via-data.txt"),
        b"via-data"
    );
    assert_eq!(
        read_all(&mut vfs, "/Users/alice/Documents/note.txt"),
        b"/Users/alice/Documents/note.txt"
    );
    assert_eq!(read_all(&mut vfs, "/Library/readme.txt"), b"data-library");
    assert_eq!(
        vfs.statfs_for_path("/Users/alice", 0).unwrap().f_fsid,
        [DATA_DEV as u32, 0]
    );
}

#[test]
fn missing_apfs_helpers_keep_explicit_guest_identity() {
    let fx = Fixture::new();
    fx.write_base("usr/bin/true", b"true-image");
    fx.write_base("sbin/keep", b"");
    let mut vfs = fx.vfs();

    for helper in ["/sbin/fsck_apfs", "/sbin/mount_apfs"] {
        let ps = vfs.stat_with_path(helper, true).unwrap();
        assert_eq!(ps.guest_path, helper);
        assert_eq!(ps.stat.st_ino, inode_of(helper));
        assert_eq!(ps.stat.st_mode & S_IFMT, S_IFREG);
        assert_eq!(ps.stat.st_mode & 0o111, 0o111);
        assert_eq!(read_all(&mut vfs, helper), b"true-image");
    }
    // A real helper in the base tree shadows the no-op fallback.
    fx.write_base("sbin/fsck_apfs", b"vendor-helper");
    assert_eq!(read_all(&mut vfs, "/sbin/fsck_apfs"), b"vendor-helper");
    let st = vfs.stat_with_path("/sbin/fsck_apfs", true).unwrap();
    assert_eq!(st.guest_path, "/sbin/fsck_apfs");
    // Non-helper missing files remain ENOENT.
    assert_eq!(err_of(vfs.stat("/sbin/other_helper")), ENOENT);
}
