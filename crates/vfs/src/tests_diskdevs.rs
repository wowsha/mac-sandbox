//! VFS tests for the synthetic block-device / volume / mount model.
//!
//! Covers `/dev/disk*` node metadata and open/read/write/lseek semantics,
//! static disk geometry, statfs records (root, Data, devfs), and the
//! mount/unmount/funmount methods over the fixed synthetic mount table.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::abi::*;
use crate::{DiskDevice, DiskInfo, Vfs};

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
            "macsandbox-vfs-diskdevs-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let base = root.join("base");
        let data = root.join("data");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(base.join("mnt")).unwrap();
        std::fs::write(base.join("file.txt"), b"file").unwrap();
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

fn err_of<T: std::fmt::Debug>(r: Result<T, crate::VfsError>) -> u64 {
    r.expect_err("expected error").errno()
}

fn read_all(vfs: &mut Vfs, path: &str) -> Result<Vec<u8>, crate::VfsError> {
    let fd = vfs.open(path, O_RDONLY)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let n = vfs.read(fd, &mut buf)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    vfs.close(fd)?;
    Ok(out)
}

#[test]
fn disk_nodes_stat_metadata_and_listing() {
    let fx = Fixture::new();
    let mut vfs = fx.vfs();

    // Every modelled disk is a block-special node below /dev with a unique
    // rdev and static read-only geometry consistent with statfs.
    let mut rdevs = Vec::new();
    for dev in DiskDevice::ALL {
        let path = format!("/dev/{}", dev.name());
        let st = vfs.stat(&path).unwrap_or_else(|e| panic!("stat {path}: {e:?}"));
        assert_eq!(st.st_mode & S_IFMT, S_IFBLK, "{path} mode {:o}", st.st_mode);
        assert_eq!(st.st_rdev, dev.rdev(), "{path} rdev");
        assert_eq!(st.st_dev, crate::ROOT_DEV);
        assert_eq!(st.st_blksize, 4096);
        assert_eq!(st.st_nlink, 1);
        assert_eq!(st.st_ino, crate::inode_of(&path));
        assert!(!rdevs.contains(&st.st_rdev), "duplicate rdev for {path}");
        rdevs.push(st.st_rdev);
        // lstat and fstatat agree for device nodes (no symlink following).
        assert_eq!(vfs.lstat(&path).unwrap(), st);
        assert_eq!(vfs.fstatat(AT_FDCWD, &path, 0).unwrap(), st);
        let info = dev.info();
        assert_eq!(info.block_size, 4096);
        assert_eq!(info.physical_block_size, 4096);
        assert!(info.block_count > 0);
        assert!(!info.writable);

        // Raw character aliases share geometry/rdev with the block node.
        let raw_path = format!("/dev/{}", dev.raw_name());
        let raw = vfs.stat(&raw_path).unwrap();
        assert_eq!(raw.st_mode & S_IFMT, S_IFCHR, "{raw_path}");
        assert_eq!(raw.st_rdev, dev.rdev(), "{raw_path}");
        assert_eq!(raw.st_blksize, 4096);
    }

    // Root snapshot and Data volume geometry match the statfs figures.
    let root = DiskDevice::Disk3s1s1.info();
    assert_eq!(root.volume_name, "Macintosh HD");
    assert_eq!(root.fs_type, "apfs");
    assert_eq!(root.block_count, 16_000_000);
    assert_eq!(root.size_bytes(), 64_000_000 * 1024);
    let data = DiskDevice::Disk3s5.info();
    assert_eq!(data.volume_name, "Data");
    assert!(data.is_volume());
    assert!(!DiskDevice::Disk0.info().is_volume());

    // Existing character devices stay character devices.
    for (path, rdev) in [
        ("/dev/null", 0x0300_0002),
        ("/dev/zero", 0x0300_0003),
        ("/dev/random", 0x0300_0005),
        ("/dev/urandom", 0x0300_0004),
        ("/dev/console", 0x0300_0007),
        ("/dev/tty", 0x0300_0008),
    ] {
        let st = vfs.stat(path).unwrap();
        assert_eq!(st.st_mode & S_IFMT, S_IFCHR, "{path}");
        assert_eq!(st.st_rdev, rdev, "{path}");
    }

    // Directory listing reports DT_BLK for disk nodes and DT_CHR for char.
    let dir = vfs.open("/dev", O_RDONLY | O_DIRECTORY).unwrap();
    let mut buf = [0u8; 4096];
    let de = vfs.getdirentries64(dir, &mut buf).unwrap();
    let mut seen: Vec<(String, u8)> = Vec::new();
    let mut off = 0usize;
    while off < de.bytes {
        assert!(de.bytes - off >= 24, "truncated dirent");
        let reclen = u16::from_le_bytes([buf[off + 16], buf[off + 17]]) as usize;
        let namlen = u16::from_le_bytes([buf[off + 18], buf[off + 19]]) as usize;
        let dtype = buf[off + 20];
        assert!(reclen >= 24 && off + reclen <= de.bytes);
        assert!(21 + namlen <= reclen);
        let name = String::from_utf8_lossy(&buf[off + 21..off + 21 + namlen]).to_string();
        seen.push((name, dtype));
        off += reclen;
    }
    vfs.close(dir).unwrap();
    for dev in DiskDevice::ALL {
        let name = dev.name().to_string();
        let entry = seen
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap_or_else(|| panic!("missing /dev/{name}"));
        assert_eq!(entry.1, DT_BLK, "/dev/{name} dtype");
    }
    for name in ["null", "zero", "random", "urandom", "full", "console", "tty"] {
        let entry = seen
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap_or_else(|| panic!("missing /dev/{name}"));
        assert_eq!(entry.1, DT_CHR, "/dev/{name} dtype");
    }
    for dev in DiskDevice::ALL {
        let name = dev.raw_name().to_string();
        let entry = seen
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap_or_else(|| panic!("missing /dev/{name}"));
        assert_eq!(entry.1, DT_CHR, "/dev/{name} dtype");
    }
    for name in ["fd", "pts"] {
        assert_eq!(
            seen.iter().find(|(n, _)| *n == name).map(|(_, d)| *d),
            Some(DT_DIR)
        );
    }
    for name in ["stdin", "stdout", "stderr"] {
        assert_eq!(
            seen.iter().find(|(n, _)| *n == name).map(|(_, d)| *d),
            Some(DT_LNK)
        );
    }

    // Device nodes are immutable: no create, truncate, unlink, rename, etc.
    assert_eq!(
        err_of(vfs.open("/dev/disk3s1s1", O_RDONLY | O_CREAT | O_EXCL)),
        EEXIST
    );
    assert_eq!(err_of(vfs.mkdir(AT_FDCWD, "/dev/disk9")), EROFS);
    assert_eq!(err_of(vfs.mkdir(AT_FDCWD, "/dev/newdir")), EROFS);
    assert_eq!(err_of(vfs.unlink(AT_FDCWD, "/dev/disk3s1s1", false)), EPERM);
    assert_eq!(err_of(vfs.stat("/dev/disk3s1s1/child")), ENOTDIR);
    assert_eq!(err_of(vfs.open("/dev/disk3s1s1/child", O_RDONLY)), ENOTDIR);
    assert_eq!(err_of(vfs.stat("/dev/disk9")), ENOENT);
}

#[test]
fn disk_open_read_write_lseek_and_seek_offsets() {
    let fx = Fixture::new();
    let mut vfs = fx.vfs();
    let info = DiskDevice::Disk3s1s1.info();
    let size = info.size_bytes();

    // Read-only open: fstat identifies block media, reads return zeroes and
    // advance the shared offset, and lseek addresses the full capacity.
    let fd = vfs.open("/dev/disk3s1s1", O_RDONLY).unwrap();
    let st = vfs.fstat(fd).unwrap();
    assert_eq!(st.st_mode & S_IFMT, S_IFBLK);
    assert_eq!(st.st_rdev, DiskDevice::Disk3s1s1.rdev());
    assert_eq!(vv_info(&vfs, fd), info);

    let mut first = [0xAAu8; 32];
    assert_eq!(vfs.read(fd, &mut first).unwrap(), 32);
    assert!(first.iter().all(|&b| b == 0));
    assert_eq!(vfs.lseek(fd, 0, SEEK_CUR).unwrap(), 32);
    assert_eq!(vfs.lseek(fd, 0, SEEK_END).unwrap(), size as i64);
    let mut eof = [0xFFu8; 8];
    assert_eq!(vfs.read(fd, &mut eof).unwrap(), 0);
    assert_eq!(eof, [0xFFu8; 8]);
    assert_eq!(vfs.lseek(fd, -4096, SEEK_END).unwrap(), (size - 4096) as i64);
    let mut tail = [0xAAu8; 16];
    assert_eq!(vfs.read(fd, &mut tail).unwrap(), 16);
    assert!(tail.iter().all(|&b| b == 0));
    assert_eq!(vfs.lseek(fd, 4096, SEEK_SET).unwrap(), 4096);
    let mut pread = [0xAAu8; 8];
    assert_eq!(vfs.pread(fd, &mut pread, 0).unwrap(), 8);
    assert!(pread.iter().all(|&b| b == 0));
    // pread does not disturb the descriptor offset.
    assert_eq!(vfs.lseek(fd, 0, SEEK_CUR).unwrap(), 4096);
    let mut at_end = [0u8; 4];
    assert_eq!(vfs.pread(fd, &mut at_end, size as i64).unwrap(), 0);
    assert_eq!(
        vfs.pread(fd, &mut at_end, (size - 2) as i64).unwrap(),
        2
    );
    assert_eq!(vfs.lseek(fd, size as i64 + 100, SEEK_SET).unwrap(), size as i64 + 100);
    assert_eq!(vfs.read(fd, &mut at_end).unwrap(), 0);
    assert_eq!(err_of(vfs.lseek(fd, -1, SEEK_SET)), EINVAL);
    assert_eq!(err_of(vfs.lseek(fd, 0, SEEK_HOLE)), EINVAL);
    assert_eq!(vfs.lseek(fd, 0, SEEK_SET).unwrap(), 0);
    assert_eq!(vfs.fionread(fd).unwrap(), size.min(i32::MAX as u64) as i32);
    vfs.close(fd).unwrap();

    // Write access opens but the synthetic media is read-only.
    let wr = vfs.open("/dev/disk3s1s1", O_RDWR).unwrap();
    assert_eq!(err_of(vfs.write(wr, b"payload")), EROFS);
    vfs.close(wr).unwrap();
    let wo = vfs.open("/dev/disk3s5", O_WRONLY).unwrap();
    assert_eq!(err_of(vfs.write(wo, b"payload")), EROFS);
    vfs.close(wo).unwrap();

    // Dup shares offset; block devices do not read like /dev/null.
    let fd = vfs.open("/dev/disk0", O_RDONLY).unwrap();
    assert_eq!(vfs.read(fd, &mut first[..4]).unwrap(), 4);
    let dup = vfs.dup(fd).unwrap();
    assert_eq!(vfs.lseek(dup, 0, SEEK_CUR).unwrap(), 4);
    assert_eq!(vfs.lseek(dup, 8, SEEK_SET).unwrap(), 8);
    assert_eq!(vfs.lseek(fd, 0, SEEK_CUR).unwrap(), 8);
    vfs.close(fd).unwrap();
    vfs.close(dup).unwrap();

    // mmap zero-fill path is capacity-aware for block media.
    let fd = vfs.open("/dev/disk3s1s1", O_RDONLY).unwrap();
    let mut mm = [0xAAu8; 8];
    assert_eq!(vfs.mmap_read(fd, 0, &mut mm).unwrap(), 8);
    assert!(mm.iter().all(|&b| b == 0));
    assert_eq!(vfs.mmap_read(fd, size, &mut mm).unwrap(), 0);
    vfs.close(fd).unwrap();

    // Other devices keep their established semantics.
    assert_eq!(read_all(&mut vfs, "/dev/null").unwrap(), b"");
    let z = vfs.open("/dev/zero", O_RDONLY).unwrap();
    let mut zeros = [0xAAu8; 8];
    assert_eq!(vfs.read(z, &mut zeros).unwrap(), 8);
    assert!(zeros.iter().all(|&b| b == 0));
    assert_eq!(vfs.lseek(z, 123, SEEK_SET).unwrap(), 0);
    vfs.close(z).unwrap();
    let full = vfs.open("/dev/full", O_WRONLY).unwrap();
    assert_eq!(err_of(vfs.write(full, b"x")), ENOSPC);
    vfs.close(full).unwrap();
}

fn vv_info(vfs: &Vfs, fd: i32) -> DiskInfo {
    vfs.block_device_info(fd).unwrap().expect("block info")
}

#[test]
fn disk_metadata_helpers() {
    let fx = Fixture::new();
    let mut vfs = fx.vfs();
    assert_eq!(err_of(vfs.block_device_info(99)), EBADF);
    let fd = vfs.open("/dev/null", O_RDONLY).unwrap();
    assert_eq!(vfs.block_device_info(fd).unwrap(), None);
    vfs.close(fd).unwrap();
    let fd = vfs.open("/dev/disk3s5", O_RDONLY).unwrap();
    let info = vfs.block_device_info(fd).unwrap().unwrap();
    assert_eq!(info.volume_name, "Data");
    assert_eq!(info.size_bytes(), 64_000_000 * 1024);
    assert_eq!(info.unit, 3);
    vfs.close(fd).unwrap();
    // A block device under dup/export-import keeps its kind and offset.
    let fd = vfs.open("/dev/disk0", O_RDONLY).unwrap();
    let snaps = vfs.export_fd_table();
    let snap = snaps.iter().find(|s| s.fd == fd).expect("block fd snapshot");
    assert_eq!(snap.guest_path, "/dev/disk0");
    vfs.close(fd).unwrap();
    let mut other = fx.vfs();
    assert_eq!(other.import_fd_table(&snaps), 1);
    let reopened = snaps[0].fd;
    assert_eq!(
        other.block_device_info(reopened).unwrap().unwrap().device,
        DiskDevice::Disk0
    );
    // Character device rdevs remain disjoint from block-device rdevs.
    let chr_rdevs = [0x0300_0002, 0x0300_0003, 0x0300_0004, 0x0300_0005, 0x0300_0006, 0x0300_0007, 0x0300_0008, 0x1100_0000];
    for dev in DiskDevice::ALL {
        assert!(!chr_rdevs.contains(&dev.rdev()));
    }
}

#[test]
fn statfs_table_includes_root_data_and_devfs() {
    let fx = Fixture::new();
    let mut vfs = fx.vfs();
    let owner = 501u32;

    let root = vfs.statfs_for_path("/", owner).unwrap();
    assert_eq!(&root.f_fstypename[..5], b"apfs\0");
    assert_eq!(&root.f_mntonname[..2], b"/\0");
    assert_eq!(&root.f_mntfromname[..15], b"/dev/disk3s1s1\0");
    assert_eq!(root.f_blocks, 16_000_000);
    assert_eq!(root.f_fsid, [crate::ROOT_DEV as u32, 0]);
    assert_eq!(root.f_owner, owner);

    // The Data volume alias reports the Data volume, not the root snapshot.
    let data = vfs.statfs_for_path("/System/Volumes/Data", owner).unwrap();
    assert_eq!(&data.f_fstypename[..5], b"apfs\0");
    assert_eq!(
        &data.f_mntonname[..21],
        b"/System/Volumes/Data\0"
    );
    assert_eq!(&data.f_mntfromname[..13], b"/dev/disk3s5\0");
    assert_eq!(data.f_fsid, [crate::ROOT_DEV as u32 + 2, 0]);
    assert_eq!(data.f_flags, DATA_MOUNT_FLAGS);
    // A path below the Data alias resolves through the overlay but still
    // reports the Data mount.
    let child = vfs
        .statfs_for_path("/System/Volumes/Data/file.txt", owner)
        .unwrap();
    assert_eq!(&child.f_mntfromname[..13], b"/dev/disk3s5\0");

    // /dev and every node under it report devfs.
    for path in ["/dev", "/dev/disk3s1s1", "/dev/null", "/dev/disk3s5"] {
        let s = vfs.statfs_for_path(path, owner).unwrap();
        assert_eq!(&s.f_fstypename[..6], b"devfs\0", "{path}");
        assert_eq!(&s.f_mntonname[..4], b"/dev", "{path}");
        assert_eq!(&s.f_mntfromname[..6], b"devfs\0", "{path}");
        assert_eq!(s.f_fsid, [crate::ROOT_DEV as u32 + 1, 0]);
        assert_eq!(s.f_flags, DEVFS_MOUNT_FLAGS);
    }
    assert_eq!(
        err_of(vfs.statfs_for_path("/missing", owner)),
        ENOENT
    );

    // fstatfs follows the path's mount; pipes report EINVAL.
    let file = vfs.open("/file.txt", O_RDONLY).unwrap();
    assert_eq!(&vfs.statfs_for_fd(file, owner).unwrap().f_mntfromname[..15], b"/dev/disk3s1s1\0");
    vfs.close(file).unwrap();
    let disk = vfs.open("/dev/disk3s1s1", O_RDONLY).unwrap();
    assert_eq!(&vfs.statfs_for_fd(disk, owner).unwrap().f_fstypename[..6], b"devfs\0");
    vfs.close(disk).unwrap();
    let (pr, pw) = vfs.pipe().unwrap();
    assert_eq!(err_of(vfs.statfs_for_fd(pr, owner)), EINVAL);
    vfs.close(pr).unwrap();
    vfs.close(pw).unwrap();

    // Default mount order stays root then devfs; extended view adds Data.
    let mounts = vfs.mounts(owner);
    assert_eq!(mounts.len(), 2);
    assert_eq!(&mounts[0].f_mntonname[..2], b"/\0");
    assert_eq!(&mounts[1].f_mntonname[..4], b"/dev");
    let extended = vfs.mounts_with_data(owner);
    assert_eq!(extended.len(), 3);
    assert_eq!(&extended[0].f_mntonname[..2], b"/\0");
    assert_eq!(&extended[1].f_mntonname[..21], b"/System/Volumes/Data\0");
    assert_eq!(&extended[2].f_mntonname[..4], b"/dev");
}

#[test]
fn synthetic_mount_unmount_and_funmount_rules() {
    let fx = Fixture::new();
    let mut vfs = fx.vfs();

    // Idempotent no-op mounts for the fixed synthetic mounts.
    assert_eq!(vfs.mount_synthetic("apfs", "/", MNT_RDONLY as i32), Ok(()));
    assert_eq!(
        vfs.mount_synthetic("apfs", "/", (MNT_UPDATE | MNT_RDONLY) as i32),
        Ok(())
    );
    assert_eq!(vfs.mount_synthetic("devfs", "/dev", 0), Ok(()));
    assert_eq!(
        vfs.mount_synthetic("apfs", "/System/Volumes/Data", 0),
        Ok(())
    );
    // Unknown filesystems are ENODEV; known ones cannot add mounts to the
    // fixed synthetic table; missing/non-directory targets report path errors.
    assert_eq!(err_of(vfs.mount_synthetic("bogus", "/", 0)), ENODEV);
    assert_eq!(err_of(vfs.mount_synthetic("apfs", "/mnt", 0)), EROFS);
    assert_eq!(err_of(vfs.mount_synthetic("devfs", "/mnt", 0)), EROFS);
    assert_eq!(err_of(vfs.mount_synthetic("apfs", "/missing", 0)), ENOENT);
    assert_eq!(
        err_of(vfs.mount_synthetic("apfs", "/file.txt", 0)),
        ENOTDIR
    );

    // Permanent synthetic mounts are busy; non-mount directories are EINVAL.
    assert_eq!(err_of(vfs.unmount_synthetic("/", 0)), EBUSY);
    assert_eq!(err_of(vfs.unmount_synthetic("/dev", 0)), EBUSY);
    assert_eq!(
        err_of(vfs.unmount_synthetic("/System/Volumes/Data", 0)),
        EBUSY
    );
    assert_eq!(err_of(vfs.unmount_synthetic("/tmp", 0)), EINVAL);
    assert_eq!(err_of(vfs.unmount_synthetic("/mnt", MNT_FORCE as i32)), EINVAL);
    assert_eq!(err_of(vfs.unmount_synthetic("/missing", 0)), ENOENT);
    assert_eq!(err_of(vfs.unmount_synthetic("/file.txt", 0)), ENOTDIR);

    // funmount takes an open mount-point descriptor.
    let root_fd = vfs.open("/", O_RDONLY | O_DIRECTORY).unwrap();
    assert_eq!(err_of(vfs.funmount_synthetic(root_fd, 0)), EBUSY);
    vfs.close(root_fd).unwrap();
    let dev_fd = vfs.open("/dev", O_RDONLY | O_DIRECTORY).unwrap();
    assert_eq!(err_of(vfs.funmount_synthetic(dev_fd, 0)), EBUSY);
    vfs.close(dev_fd).unwrap();
    let tmp_fd = vfs.open("/tmp", O_RDONLY | O_DIRECTORY).unwrap();
    assert_eq!(err_of(vfs.funmount_synthetic(tmp_fd, 0)), EINVAL);
    vfs.close(tmp_fd).unwrap();
    assert_eq!(err_of(vfs.funmount_synthetic(99, 0)), EBADF);
}
