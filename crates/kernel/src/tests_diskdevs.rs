//! Kernel syscall tests for the synthetic disk/volume/mount layer:
//! `/dev/disk*` block nodes, open/stat/read/write/ioctl, statfs/getfsstat
//! records, mount/unmount/funmount, and volume getattrlist attributes.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi as vabi;
use macsandbox_vfs::abi::Stat64;
use macsandbox_vfs::statfs::Statfs64;
use macsandbox_vfs::{DEVFS_DEV, DiskDevice, ROOT_DEV, Vfs, VolumeId};

use crate::abi::*;
use crate::syscalls::attrlist as attr;
use crate::{Kernel, SyscallOutcome};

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
            "macsandbox-kernel-diskdevs-{}-{}-{}",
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

    fn kernel(&self) -> Kernel {
        Kernel::with_vfs(Vfs::new_with_data(self.base.clone(), self.data.clone()))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(root) = self.base.parent() {
            let _ = std::fs::remove_dir_all(root);
        }
    }
}

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(!state.carry(), "expected success, got errno {} ({})", state.x[0], vabi::errno_name(state.x[0]));
    assert_eq!(state.x[0], expected_x0);
    assert_eq!(state.x[1], 0);
}

fn assert_err(state: &GuestState, expected_errno: u64) {
    assert!(state.carry(), "expected errno {expected_errno}, got success x0={}", state.x[0]);
    assert_eq!(state.x[0], expected_errno);
    assert_eq!(state.x[1], 0);
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_guest(kernel: &Kernel, addr: u64, len: usize) -> Vec<u8> {
    kernel
        .memory
        .read_bytes(addr, len)
        .expect("mapped read")
        .to_vec()
}

fn put_cstr(kernel: &mut Kernel, bytes: &[u8]) -> u64 {
    let addr = map_scratch(kernel, 0x1000);
    let mut data = bytes.to_vec();
    data.push(0);
    write_guest(kernel, addr, &data);
    addr
}

fn open_fd(kernel: &mut Kernel, path: &[u8], flags: u64) -> i32 {
    let p = put_cstr(kernel, path);
    let (_, st) = call_bsd(kernel, SYS_OPEN, &[p, flags, 0]);
    assert!(!st.carry(), "open {:?} failed errno {} ({})", String::from_utf8_lossy(path), st.x[0], vabi::errno_name(st.x[0]));
    st.x[0] as i32
}

fn write_attrlist(kernel: &mut Kernel, addr: u64, common: u32, vol: u32) {
    let mut bytes = [0u8; 24];
    bytes[0..2].copy_from_slice(&5u16.to_le_bytes());
    bytes[4..8].copy_from_slice(&common.to_le_bytes());
    bytes[8..12].copy_from_slice(&vol.to_le_bytes());
    write_guest(kernel, addr, &bytes);
}

fn stat_path(kernel: &mut Kernel, path: &[u8]) -> Result<Stat64, u64> {
    let p = put_cstr(kernel, path);
    let buf = map_scratch(kernel, 256);
    let (_, st) = call_bsd(kernel, SYS_STAT64, &[p, buf]);
    if st.carry() {
        return Err(st.x[0]);
    }
    assert_eq!(st.x[0], 0);
    Ok(Stat64::decode(&read_guest(kernel, buf, vabi::STAT64_SIZE)).unwrap())
}

#[test]
fn disk_nodes_and_open_stat_ioctl() {
    let fx = Fixture::new();
    let mut kernel = fx.kernel();
    let buf = map_scratch(&mut kernel, 256);
    let ioctl_buf = map_scratch(&mut kernel, 256);

    // Every disk node stats as S_IFBLK with its unique rdev and capacity.
    for dev in DiskDevice::ALL {
        let path = format!("/dev/{}", dev.name());
        let st = stat_path(&mut kernel, path.as_bytes()).unwrap();
        assert_eq!(st.st_mode & vabi::S_IFMT, vabi::S_IFBLK, "{path}");
        assert_eq!(st.st_rdev, dev.rdev(), "{path}");
        assert_eq!(st.st_dev, DEVFS_DEV);
        assert_eq!(st.st_blksize, 4096);
        // fstatat64 of the same path agrees.
        let p = put_cstr(&mut kernel, path.as_bytes());
        let (_, out) = call_bsd(&mut kernel, SYS_FSTATAT64, &[vabi::AT_FDCWD as u64, p, buf, 0]);
        assert_ok(&out, 0);
        let st2 = Stat64::decode(&read_guest(&kernel, buf, vabi::STAT64_SIZE)).unwrap();
        assert_eq!(st2, st);
        // Missing disk names stay ENOENT.
        let missing = format!("/dev/{}-missing", dev.name());
        let missing = put_cstr(&mut kernel, missing.as_bytes());
        let st_missing = call_bsd(&mut kernel, SYS_STAT64, &[missing, buf]).1;
        assert_err(&st_missing, ENOENT);
    }

    // Raw alias character node shares the disk rdev and accepts DKIOC.
    let raw = stat_path(&mut kernel, b"/dev/rdisk3s1s1").unwrap();
    assert_eq!(raw.st_mode & vabi::S_IFMT, vabi::S_IFCHR);
    assert_eq!(raw.st_rdev, DiskDevice::Disk3s1s1.rdev());
    let raw_fd = open_fd(&mut kernel, b"/dev/rdisk3s1s1", vabi::O_RDONLY as u64);
    let (_, out) = call_bsd(&mut kernel, SYS_LSEEK, &[raw_fd as u64, 0, vabi::SEEK_END as u64]);
    assert_ok(&out, DiskDevice::Disk3s1s1.info().size_bytes());
    let (_, out) = call_bsd(&mut kernel, SYS_CLOSE, &[raw_fd as u64]);
    assert_ok(&out, 0);

    // Existing char device metadata is unchanged.
    let st = stat_path(&mut kernel, b"/dev/null").unwrap();
    assert_eq!(st.st_mode & vabi::S_IFMT, vabi::S_IFCHR);
    assert_eq!(st.st_rdev, 0x0300_0002);

    let fd = open_fd(&mut kernel, b"/dev/disk3s1s1", vabi::O_RDONLY as u64);
    let (_, out) = call_bsd(&mut kernel, SYS_FSTAT64, &[fd as u64, buf]);
    assert_ok(&out, 0);
    let st = Stat64::decode(&read_guest(&kernel, buf, vabi::STAT64_SIZE)).unwrap();
    assert_eq!(st.st_mode & vabi::S_IFMT, vabi::S_IFBLK);
    assert_eq!(st.st_rdev, DiskDevice::Disk3s1s1.rdev());

    // Read/write/lseek semantics on the block descriptor.
    let rbuf = map_scratch(&mut kernel, 64);
    write_guest(&mut kernel, rbuf, &[0xAA; 32]);
    let (_, out) = call_bsd(&mut kernel, SYS_READ, &[fd as u64, rbuf, 16]);
    assert_ok(&out, 16);
    assert_eq!(read_guest(&kernel, rbuf, 16), vec![0u8; 16]);
    let (_, out) = call_bsd(&mut kernel, SYS_LSEEK, &[fd as u64, 0, vabi::SEEK_CUR as u64]);
    assert_ok(&out, 16);
    let size = DiskDevice::Disk3s1s1.info().size_bytes();
    let (_, out) = call_bsd(&mut kernel, SYS_LSEEK, &[fd as u64, 0, vabi::SEEK_END as u64]);
    assert_ok(&out, size);
    let (_, out) = call_bsd(&mut kernel, SYS_LSEEK, &[fd as u64, (-4096i64) as u64, vabi::SEEK_END as u64]);
    assert_ok(&out, size - 4096);
    let (_, out) = call_bsd(&mut kernel, SYS_PREAD, &[fd as u64, rbuf, 8, size - 8]);
    assert_ok(&out, 8);
    assert_eq!(read_guest(&kernel, rbuf, 8), vec![0u8; 8]);
    let (_, out) = call_bsd(&mut kernel, SYS_LSEEK, &[fd as u64, 0, vabi::SEEK_CUR as u64]);
    assert_ok(&out, size - 4096);
    let (_, out) = call_bsd(&mut kernel, SYS_LSEEK, &[fd as u64, 0, vabi::SEEK_SET as u64]);
    assert_ok(&out, 0);
    let (_, out) = call_bsd(&mut kernel, SYS_WRITE, &[fd as u64, rbuf, 4]);
    assert_err(&out, EBADF); // descriptor is O_RDONLY
    let wr = open_fd(&mut kernel, b"/dev/disk3s5", (vabi::O_RDWR) as u64);
    let (_, out) = call_bsd(&mut kernel, SYS_WRITE, &[wr as u64, rbuf, 4]);
    assert_err(&out, EROFS);

    // DKIOC* metadata answers for the opened root snapshot device.
    let get_u32 = |kernel: &mut Kernel, req: u32, fd: i32| -> u32 {
        write_guest(kernel, ioctl_buf, &[0u8; 4]);
        let (_, out) = call_bsd(kernel, SYS_IOCTL, &[fd as u64, req as u64, ioctl_buf]);
        assert_ok(&out, 0);
        u32::from_le_bytes(read_guest(kernel, ioctl_buf, 4).try_into().unwrap())
    };
    let get_u64 = |kernel: &mut Kernel, req: u32, fd: i32| -> u64 {
        write_guest(kernel, ioctl_buf, &[0u8; 8]);
        let (_, out) = call_bsd(kernel, SYS_IOCTL, &[fd as u64, req as u64, ioctl_buf]);
        assert_ok(&out, 0);
        u64::from_le_bytes(read_guest(kernel, ioctl_buf, 8).try_into().unwrap())
    };
    assert_eq!(get_u32(&mut kernel, vabi::DKIOCGETBLOCKSIZE, fd), 4096);
    assert_eq!(get_u32(&mut kernel, vabi::DKIOCGETPHYSICALBLOCKSIZE, fd), 4096);
    assert_eq!(get_u64(&mut kernel, vabi::DKIOCGETBLOCKCOUNT, fd), 16_000_000);
    assert_eq!(get_u32(&mut kernel, vabi::DKIOCGETBSDUNIT, fd), 3);
    assert_eq!(get_u32(&mut kernel, vabi::DKIOCISFORMATTED, fd), 1);
    assert_eq!(get_u32(&mut kernel, vabi::DKIOCISWRITABLE, fd), 0);
    assert_eq!(get_u32(&mut kernel, vabi::DKIOCISSOLIDSTATE, fd), 1);
    assert_eq!(get_u32(&mut kernel, vabi::DKIOCISVIRTUAL, fd), 1);
    assert_eq!(get_u32(&mut kernel, vabi::DKIOCGETFEATURES, fd), 0);
    assert_eq!(get_u32(&mut kernel, vabi::DKIOCGETCOMMANDPOOLSIZE, fd), 64);
    assert_eq!(get_u64(&mut kernel, vabi::DKIOCGETLOCATION, fd), 0);
    assert_eq!(get_u64(&mut kernel, vabi::DKIOCGETBASE, fd), 0);
    assert_eq!(get_u64(&mut kernel, vabi::DKIOCGETTHROTTLEMASK, fd), 0);
    assert_eq!(get_u64(&mut kernel, vabi::DKIOCGETMAXBLOCKCOUNTREAD, fd), 16_000_000);
    assert_eq!(get_u64(&mut kernel, vabi::DKIOCGETMAXBLOCKCOUNTWRITE, fd), 16_000_000);
    assert_eq!(get_u64(&mut kernel, vabi::DKIOCGETMAXBYTECOUNTREAD, fd), size);
    assert_eq!(get_u64(&mut kernel, vabi::DKIOCGETMAXBYTECOUNTWRITE, fd), size);
    assert_eq!(get_u64(&mut kernel, vabi::DKIOCGETMAXSEGMENTCOUNTREAD, fd), 256);
    assert_eq!(get_u64(&mut kernel, vabi::DKIOCGETMAXSEGMENTCOUNTWRITE, fd), 256);
    assert_eq!(get_u64(&mut kernel, vabi::DKIOCGETMAXSEGMENTBYTECOUNTREAD, fd), 1_048_576);
    assert_eq!(get_u64(&mut kernel, vabi::DKIOCGETMAXSEGMENTBYTECOUNTWRITE, fd), 1_048_576);
    assert_eq!(get_u64(&mut kernel, vabi::DKIOCGETMINSEGMENTALIGNMENTBYTECOUNT, fd), 4096);
    assert_eq!(get_u64(&mut kernel, vabi::DKIOCGETMAXSEGMENTADDRESSABLEBITCOUNT, fd), 64);
    assert_eq!(get_u32(&mut kernel, vabi::DKIOCGETENCRYPTIONTYPE, fd), 0);
    assert_eq!(get_u32(&mut kernel, vabi::DKIOCISLOWPOWERMODE, fd), 0);
    assert_eq!(get_u32(&mut kernel, vabi::DKIOCGETIOMINSATURATIONBYTECOUNT, fd), 4096);

    // Variable-length string ioctls.
    write_guest(&mut kernel, ioctl_buf, &[0u8; 128]);
    let (_, out) = call_bsd(&mut kernel, SYS_IOCTL, &[fd as u64, vabi::DKIOCGETFIRMWAREPATH as u64, ioctl_buf]);
    assert_ok(&out, 0);
    let fw = read_guest(&kernel, ioctl_buf, 128);
    assert_eq!(&fw[..14], b"AppleAPFSMedia");
    assert_eq!(fw[14], 0);
    write_guest(&mut kernel, ioctl_buf, &[0u8; 128]);
    let (_, out) = call_bsd(&mut kernel, SYS_IOCTL, &[fd as u64, vabi::DKIOCGETVOLUMENAME as u64, ioctl_buf]);
    assert_ok(&out, 0);
    let name = read_guest(&kernel, ioctl_buf, 128);
    assert_eq!(&name[..12], b"Macintosh HD");
    assert_eq!(name[12], 0);

    // Synchronize/eject/write-class and unknown requests.
    for req in [vabi::DKIOCSYNCHRONIZE, vabi::DKIOCSYNCHRONIZECACHE, vabi::DKIOCREQUESTIDLE] {
        let (_, out) = call_bsd(&mut kernel, SYS_IOCTL, &[fd as u64, req as u64, ioctl_buf]);
        assert_ok(&out, 0);
    }
    let (_, out) = call_bsd(&mut kernel, SYS_IOCTL, &[fd as u64, vabi::DKIOCEJECT as u64, ioctl_buf]);
    assert_err(&out, EPERM);
    for req in [vabi::DKIOCSETBLOCKSIZE, vabi::DKIOCFORMAT, vabi::DKIOCUNMAP] {
        let (_, out) = call_bsd(&mut kernel, SYS_IOCTL, &[fd as u64, req as u64, ioctl_buf]);
        assert_err(&out, EROFS);
    }
    let (_, out) = call_bsd(&mut kernel, SYS_IOCTL, &[fd as u64, 0xdead_beef, ioctl_buf]);
    assert_err(&out, ENOTTY);
    // Bad output pointer on a recognized get ioctl is EFAULT.
    let (_, out) = call_bsd(&mut kernel, SYS_IOCTL, &[fd as u64, vabi::DKIOCGETBLOCKSIZE as u64, 0x10]);
    assert_err(&out, EFAULT);
    // Non-block descriptors reject disk ioctls with ENOTTY.
    let null_fd = open_fd(&mut kernel, b"/dev/null", vabi::O_RDONLY as u64);
    let (_, out) = call_bsd(&mut kernel, SYS_IOCTL, &[null_fd as u64, vabi::DKIOCGETBLOCKSIZE as u64, ioctl_buf]);
    assert_err(&out, ENOTTY);

    // Data volume reports its own name and unit.
    let data_fd = open_fd(&mut kernel, b"/dev/disk3s5", vabi::O_RDONLY as u64);
    write_guest(&mut kernel, ioctl_buf, &[0u8; 128]);
    let (_, out) = call_bsd(&mut kernel, SYS_IOCTL, &[data_fd as u64, vabi::DKIOCGETVOLUMENAME as u64, ioctl_buf]);
    assert_ok(&out, 0);
    let name = read_guest(&kernel, ioctl_buf, 128);
    assert_eq!(&name[..4], b"Data");
    assert_eq!(name[4], 0);
    assert_eq!(get_u32(&mut kernel, vabi::DKIOCGETBSDUNIT, data_fd), 3);
    assert_eq!(get_u64(&mut kernel, vabi::DKIOCGETBLOCKCOUNT, data_fd), 16_000_000);

    for fd in [fd, wr, data_fd, null_fd] {
        let (_, out) = call_bsd(&mut kernel, SYS_CLOSE, &[fd as u64]);
        assert_ok(&out, 0);
    }
}

#[test]
fn statfs_getfsstat_and_fstatfs_with_disks() {
    let fx = Fixture::new();
    let mut kernel = fx.kernel();
    let buf = map_scratch(&mut kernel, 0x4000);

    let rootp = put_cstr(&mut kernel, b"/");
    for number in [SYS_STATFS, SYS_STATFS64] {
        let (_, out) = call_bsd(&mut kernel, number, &[rootp, buf]);
        assert_ok(&out, 0);
        let s = Statfs64::decode(&read_guest(&kernel, buf, vabi::STATFS64_SIZE)).unwrap();
        assert_eq!(&s.f_fstypename[..5], b"apfs\0");
        assert_eq!(&s.f_mntfromname[..15], b"/dev/disk3s1s1\0");
        assert_eq!(s.f_blocks, DiskDevice::Disk3s1s1.info().block_count);
        assert_eq!(s.f_bsize, DiskDevice::Disk3s1s1.info().block_size);
        assert_eq!(&s.f_mntonname[..2], b"/\0");
    }

    // Devfs and its block nodes.
    for path in [b"/dev".as_slice(), b"/dev/disk3s1s1".as_slice(), b"/dev/disk0".as_slice()] {
        let p = put_cstr(&mut kernel, path);
        let (_, out) = call_bsd(&mut kernel, SYS_STATFS64, &[p, buf]);
        assert_ok(&out, 0);
        let s = Statfs64::decode(&read_guest(&kernel, buf, vabi::STATFS64_SIZE)).unwrap();
        assert_eq!(&s.f_fstypename[..6], b"devfs\0");
        assert_eq!(&s.f_mntfromname[..6], b"devfs\0");
        assert_eq!(&s.f_mntonname[..4], b"/dev");
        assert_eq!(s.f_fsid, [ROOT_DEV as u32 + 1, 0]);
    }

    // Data volume record at /System/Volumes/Data.
    let datap = put_cstr(&mut kernel, b"/System/Volumes/Data");
    let (_, out) = call_bsd(&mut kernel, SYS_STATFS64, &[datap, buf]);
    assert_ok(&out, 0);
    let s = Statfs64::decode(&read_guest(&kernel, buf, vabi::STATFS64_SIZE)).unwrap();
    assert_eq!(&s.f_fstypename[..5], b"apfs\0");
    assert_eq!(&s.f_mntfromname[..13], b"/dev/disk3s5\0");
    assert_eq!(&s.f_mntonname[..21], b"/System/Volumes/Data\0");
    assert_eq!(s.f_fsid, [ROOT_DEV as u32 + 2, 0]);
    assert_eq!(s.f_flags, vabi::DATA_MOUNT_FLAGS);
    // The Data device capacity agrees with the record.
    assert_eq!(s.f_blocks, DiskDevice::Disk3s5.info().block_count);

    // getfsstat(64) table order: root, Data, devfs.
    for number in [SYS_GETFSSTAT, SYS_GETFSSTAT64] {
        let (_, out) = call_bsd(&mut kernel, number, &[0, 0, 2]);
        assert_ok(&out, 3);
        let (_, out) = call_bsd(&mut kernel, number, &[buf, (vabi::STATFS64_SIZE * 3) as u64, 0]);
        assert_ok(&out, 3);
        let root = Statfs64::decode(&read_guest(&kernel, buf, vabi::STATFS64_SIZE)).unwrap();
        let data = Statfs64::decode(&read_guest(
            &kernel,
            buf + vabi::STATFS64_SIZE as u64,
            vabi::STATFS64_SIZE,
        ))
        .unwrap();
        let dev = Statfs64::decode(&read_guest(
            &kernel,
            buf + (vabi::STATFS64_SIZE * 2) as u64,
            vabi::STATFS64_SIZE,
        ))
        .unwrap();
        assert_eq!(&root.f_fstypename[..5], b"apfs\0");
        assert_eq!(&root.f_mntfromname[..15], b"/dev/disk3s1s1\0");
        assert_eq!(&data.f_mntfromname[..13], b"/dev/disk3s5\0");
        assert_eq!(&data.f_mntonname[..21], b"/System/Volumes/Data\0");
        assert_eq!(data.f_fsid, [ROOT_DEV as u32 + 2, 0]);
        assert_eq!(&dev.f_fstypename[..6], b"devfs\0");
        let (_, out) = call_bsd(&mut kernel, number, &[buf, vabi::STATFS64_SIZE as u64, 0]);
        assert_ok(&out, 1);
    }

    // fstatfs on a block fd reports its devfs mount; a file reports root apfs.
    let block_fd = open_fd(&mut kernel, b"/dev/disk0", vabi::O_RDONLY as u64);
    let (_, out) = call_bsd(&mut kernel, SYS_FSTATFS64, &[block_fd as u64, buf]);
    assert_ok(&out, 0);
    let s = Statfs64::decode(&read_guest(&kernel, buf, vabi::STATFS64_SIZE)).unwrap();
    assert_eq!(&s.f_fstypename[..6], b"devfs\0");
    let file_fd = open_fd(&mut kernel, b"/file.txt", vabi::O_RDONLY as u64);
    for number in [SYS_FSTATFS, SYS_FSTATFS64] {
        let (_, out) = call_bsd(&mut kernel, number, &[file_fd as u64, buf]);
        assert_ok(&out, 0);
        let s = Statfs64::decode(&read_guest(&kernel, buf, vabi::STATFS64_SIZE)).unwrap();
        assert_eq!(&s.f_fstypename[..5], b"apfs\0");
        assert_eq!(&s.f_mntfromname[..15], b"/dev/disk3s1s1\0");
    }
}

#[test]
fn mount_unmount_funmount_syscalls() {
    let fx = Fixture::new();
    let mut kernel = fx.kernel();
    kernel.euid = 0;

    let mount = |kernel: &mut Kernel, fs: &[u8], dir: &[u8], flags: u64| -> GuestState {
        let fs_p = put_cstr(kernel, fs);
        let dir_p = put_cstr(kernel, dir);
        call_bsd(kernel, SYS_MOUNT, &[fs_p, dir_p, flags, 0]).1
    };
    let unmount = |kernel: &mut Kernel, dir: &[u8], flags: u64| -> GuestState {
        let p = put_cstr(kernel, dir);
        call_bsd(kernel, SYS_UNMOUNT, &[p, flags]).1
    };

    // Fixed synthetic mounts accept idempotent mounts / remount updates.
    assert_ok(&mount(&mut kernel, b"apfs", b"/", 0), 0);
    assert_ok(&mount(&mut kernel, b"apfs", b"/", vabi::MNT_UPDATE as u64), 0);
    assert_ok(&mount(&mut kernel, b"devfs", b"/dev", 0), 0);
    assert_ok(&mount(&mut kernel, b"apfs", b"/System/Volumes/Data", 0), 0);
    // Unknown fs type is ENODEV; known type elsewhere is EROFS.
    assert_err(&mount(&mut kernel, b"bogus", b"/", 0), ENODEV);
    assert_err(&mount(&mut kernel, b"", b"/", 0), ENODEV);
    assert_err(&mount(&mut kernel, b"apfs", b"/mnt", 0), EROFS);
    assert_err(&mount(&mut kernel, b"devfs", b"/mnt", 0), EROFS);
    // Path errors and faults.
    assert_err(&mount(&mut kernel, b"apfs", b"/missing", 0), ENOENT);
    assert_err(&mount(&mut kernel, b"apfs", b"/file.txt", 0), ENOTDIR);
    let fs_p = put_cstr(&mut kernel, b"apfs");
    assert_err(
        &call_bsd(&mut kernel, SYS_MOUNT, &[fs_p, 0x10, 0, 0]).1,
        EFAULT,
    );
    assert_err(
        &call_bsd(&mut kernel, SYS_MOUNT, &[0x10, fs_p, 0, 0]).1,
        EFAULT,
    );

    // Permanent synthetic mounts are busy; other dirs are not in the table.
    assert_err(&unmount(&mut kernel, b"/", 0), EBUSY);
    assert_err(&unmount(&mut kernel, b"/dev", 0), EBUSY);
    assert_err(&unmount(&mut kernel, b"/System/Volumes/Data", 0), EBUSY);
    assert_err(&unmount(&mut kernel, b"/tmp", 0), EINVAL);
    assert_err(&unmount(&mut kernel, b"/mnt", vabi::MNT_FORCE as u64), EINVAL);
    assert_err(&unmount(&mut kernel, b"/missing", 0), ENOENT);
    assert_err(&unmount(&mut kernel, b"/file.txt", 0), ENOTDIR);
    assert_err(&call_bsd(&mut kernel, SYS_UNMOUNT, &[0x10, 0]).1, EFAULT);

    // funmount(164) takes an open directory descriptor for the mount point.
    let root_fd = open_fd(&mut kernel, b"/", (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64);
    assert_err(&call_bsd(&mut kernel, SYS_FUNMOUNT, &[root_fd as u64, 0]).1, EBUSY);
    let dev_fd = open_fd(&mut kernel, b"/dev", (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64);
    assert_err(&call_bsd(&mut kernel, SYS_FUNMOUNT, &[dev_fd as u64, 0]).1, EBUSY);
    let tmp_fd = open_fd(&mut kernel, b"/tmp", (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64);
    assert_err(&call_bsd(&mut kernel, SYS_FUNMOUNT, &[tmp_fd as u64, 0]).1, EINVAL);
    assert_err(&call_bsd(&mut kernel, SYS_FUNMOUNT, &[999, 0]).1, EBADF);
    let file_fd = open_fd(&mut kernel, b"/file.txt", vabi::O_RDONLY as u64);
    assert_err(&call_bsd(&mut kernel, SYS_FUNMOUNT, &[file_fd as u64, 0]).1, EINVAL);
}

#[test]
fn volume_getattrlist_and_block_objtype() {
    let fx = Fixture::new();
    let mut kernel = fx.kernel();
    let alist = map_scratch(&mut kernel, 64);
    let buf = map_scratch(&mut kernel, 1024);

    // OBJTYPE for a disk node is VBLK (3).
    let diskp = put_cstr(&mut kernel, b"/dev/disk3s1s1");
    write_attrlist(&mut kernel, alist, attr::ATTR_CMN_RETURNED_ATTRS | attr::ATTR_CMN_OBJTYPE, 0);
    let (_, out) = call_bsd(&mut kernel, SYS_GETATTRLIST, &[diskp, alist, buf, 1024, 0]);
    assert_ok(&out, 0);
    assert_eq!(u32::from_le_bytes(read_guest(&kernel, buf + 24, 4).try_into().unwrap()), 3);

    // Root volume attributes: apfs, /, /dev/disk3s1s1, Macintosh HD.
    let vol = attr::ATTR_VOL_FSTYPENAME
        | attr::ATTR_VOL_FSTYPE
        | attr::ATTR_VOL_NAME
        | attr::ATTR_VOL_MOUNTPOINT
        | attr::ATTR_VOL_MOUNTFLAGS
        | attr::ATTR_VOL_MOUNTEDDEVICE
        | attr::ATTR_VOL_SIZE
        | attr::ATTR_VOL_SPACEFREE
        | attr::ATTR_VOL_IOBLOCKSIZE
        | attr::ATTR_VOL_UUID;
    let rootp = put_cstr(&mut kernel, b"/");
    write_attrlist(&mut kernel, alist, attr::ATTR_CMN_RETURNED_ATTRS, vol);
    let (_, out) = call_bsd(&mut kernel, SYS_GETATTRLIST, &[rootp, alist, buf, 1024, 0]);
    assert_ok(&out, 0);
    let total = u32::from_le_bytes(read_guest(&kernel, buf, 4).try_into().unwrap()) as usize;
    let out_bytes = read_guest(&kernel, buf, total);
    assert!(out_bytes.windows(5).any(|w| w == b"apfs\0"));
    assert!(out_bytes.windows(15).any(|w| w == b"/dev/disk3s1s1\0"));
    assert!(out_bytes.windows(13).any(|w| w == b"Macintosh HD\0"));
    let returned_vol = u32::from_le_bytes(read_guest(&kernel, buf + 8, 4).try_into().unwrap());
    assert_eq!(returned_vol & vol, vol);

    // /dev volume attributes report devfs with /dev mountpoint and device.
    let devp = put_cstr(&mut kernel, b"/dev");
    write_attrlist(&mut kernel, alist, attr::ATTR_CMN_RETURNED_ATTRS, vol);
    let (_, out) = call_bsd(&mut kernel, SYS_GETATTRLIST, &[devp, alist, buf, 1024, 0]);
    assert_ok(&out, 0);
    let total = u32::from_le_bytes(read_guest(&kernel, buf, 4).try_into().unwrap()) as usize;
    let out_bytes = read_guest(&kernel, buf, total);
    assert!(out_bytes.windows(6).any(|w| w == b"devfs\0"));
    assert!(out_bytes.windows(5).any(|w| w == b"/dev\0"));
    assert!(!out_bytes.windows(5).any(|w| w == b"apfs\0"));
    // devfs size figures are zero; root figures are 16M blocks.
    let returned_vol = u32::from_le_bytes(read_guest(&kernel, buf + 8, 4).try_into().unwrap());
    assert_eq!(returned_vol & vol, vol);

    // Volume attrs on a block node under /dev are the devfs mount's.
    let diskp = put_cstr(&mut kernel, b"/dev/disk3s5");
    write_attrlist(&mut kernel, alist, attr::ATTR_CMN_RETURNED_ATTRS, attr::ATTR_VOL_FSTYPENAME | attr::ATTR_VOL_MOUNTEDDEVICE);
    let (_, out) = call_bsd(&mut kernel, SYS_GETATTRLIST, &[diskp, alist, buf, 1024, 0]);
    assert_ok(&out, 0);
    let total = u32::from_le_bytes(read_guest(&kernel, buf, 4).try_into().unwrap()) as usize;
    let out_bytes = read_guest(&kernel, buf, total);
    assert!(out_bytes.windows(6).any(|w| w == b"devfs\0"));
    assert!(out_bytes.windows(6).any(|w| w == b"devfs\0"));
}

#[test]
fn data_mount_view_volume_attributes_and_firmlinks() {
    let fx = Fixture::new();
    let mut kernel = fx.kernel();
    kernel.euid = 0;
    let alist = map_scratch(&mut kernel, 64);
    let buf = map_scratch(&mut kernel, 1024);
    let statbuf = map_scratch(&mut kernel, 256);

    // Synthetic /System/Volumes and Data mount point metadata.
    let data = stat_path(&mut kernel, b"/System/Volumes/Data").unwrap();
    assert_eq!(data.st_mode & vabi::S_IFMT, vabi::S_IFDIR);
    assert_eq!(data.st_dev, macsandbox_vfs::DATA_DEV);
    assert_eq!(data.st_ino, macsandbox_vfs::inode_of("/System/Volumes/Data"));
    let vols = stat_path(&mut kernel, b"/System/Volumes").unwrap();
    assert_eq!(vols.st_mode & vabi::S_IFMT, vabi::S_IFDIR);
    assert_eq!(vols.st_dev, ROOT_DEV);
    assert_eq!(stat_path(&mut kernel, b"/System/Volumes/Missing").unwrap_err(), ENOENT);

    // Data volume attributes match the shared VolumeInfo table.
    let data_info = VolumeId::Data.info();
    let root_info = VolumeId::System.info();
    let vol = attr::ATTR_VOL_FSTYPENAME
        | attr::ATTR_VOL_FSTYPE
        | attr::ATTR_VOL_NAME
        | attr::ATTR_VOL_MOUNTPOINT
        | attr::ATTR_VOL_MOUNTFLAGS
        | attr::ATTR_VOL_MOUNTEDDEVICE
        | attr::ATTR_VOL_SIZE
        | attr::ATTR_VOL_SPACEFREE
        | attr::ATTR_VOL_SPACEUSED
        | attr::ATTR_VOL_IOBLOCKSIZE
        | attr::ATTR_VOL_UUID
        | attr::ATTR_VOL_FSSUBTYPE;
    let datap = put_cstr(&mut kernel, b"/System/Volumes/Data");
    write_attrlist(&mut kernel, alist, attr::ATTR_CMN_RETURNED_ATTRS, vol);
    let (_, out) = call_bsd(&mut kernel, SYS_GETATTRLIST, &[datap, alist, buf, 1024, 0]);
    assert_ok(&out, 0);
    let total = u32::from_le_bytes(read_guest(&kernel, buf, 4).try_into().unwrap()) as usize;
    let out_bytes = read_guest(&kernel, buf, total);
    assert!(out_bytes.windows(5).any(|w| w == b"apfs\0"));
    assert!(out_bytes.windows(21).any(|w| w == b"/System/Volumes/Data\0"));
    assert!(out_bytes.windows(13).any(|w| w == b"/dev/disk3s5\0"));
    assert!(out_bytes.windows(5).any(|w| w == b"Data\0"));
    assert!(!out_bytes.windows(13).any(|w| w == b"Macintosh HD\0"));
    assert!(
        out_bytes
            .windows(16)
            .any(|w| w == data_info.uuid),
        "Data UUID missing"
    );
    assert!(
        !out_bytes.windows(16).any(|w| w == root_info.uuid),
        "root UUID leaked into Data volume attrs"
    );
    assert!(
        out_bytes
            .windows(8)
            .any(|w| w == data_info.size_bytes().to_le_bytes()),
        "Data capacity missing"
    );
    assert!(
        out_bytes
            .windows(4)
            .any(|w| w == data_info.flags.to_le_bytes()),
        "Data mount flags missing"
    );
    let returned_vol = u32::from_le_bytes(read_guest(&kernel, buf + 8, 4).try_into().unwrap());
    assert_eq!(returned_vol & vol, vol);

    // Directory mountstatus marks the Data mount point.
    write_attrlist(
        &mut kernel,
        alist,
        attr::ATTR_CMN_RETURNED_ATTRS,
        0,
    );
    let mut bytes = [0u8; 24];
    bytes[0..2].copy_from_slice(&5u16.to_le_bytes());
    bytes[4..8].copy_from_slice(&attr::ATTR_CMN_RETURNED_ATTRS.to_le_bytes());
    bytes[12..16].copy_from_slice(&attr::ATTR_DIR_MOUNTSTATUS.to_le_bytes());
    write_guest(&mut kernel, alist, &bytes);
    let (_, out) = call_bsd(&mut kernel, SYS_GETATTRLIST, &[datap, alist, buf, 1024, 0]);
    assert_ok(&out, 0);
    assert_eq!(
        u32::from_le_bytes(read_guest(&kernel, buf + 24, 4).try_into().unwrap()),
        1
    );

    // Data-overlay file written through the /Users firmlink.
    let p_user = put_cstr(&mut kernel, b"/Users/tester/note.txt");
    let (_, out) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[
            p_user,
            (vabi::O_WRONLY | vabi::O_CREAT | vabi::O_TRUNC) as u64,
            0o644,
        ],
    );
    assert_ok(&out, 3);
    let msg = map_scratch(&mut kernel, 64);
    write_guest(&mut kernel, msg, b"hello-data");
    let (_, out) = call_bsd(&mut kernel, SYS_WRITE, &[3, msg, 10]);
    assert_ok(&out, 10);
    let (_, out) = call_bsd(&mut kernel, SYS_CLOSE, &[3]);
    assert_ok(&out, 0);
    let st = stat_path(&mut kernel, b"/Users/tester/note.txt").unwrap();
    assert_eq!(st.st_dev, macsandbox_vfs::DATA_DEV);
    let p_view = put_cstr(&mut kernel, b"/System/Volumes/Data/Users/tester/note.txt");
    let (_, out) = call_bsd(&mut kernel, SYS_STAT64, &[p_view, statbuf]);
    assert_ok(&out, 0);
    let view_st = Stat64::decode(&read_guest(&kernel, statbuf, vabi::STAT64_SIZE)).unwrap();
    assert_eq!(view_st.st_ino, st.st_ino);
    assert_eq!(view_st.st_dev, macsandbox_vfs::DATA_DEV);

    // getattrlist on the firmlinked file reports Data FSID/DEVID/volume.
    let common = attr::ATTR_CMN_RETURNED_ATTRS | attr::ATTR_CMN_DEVID | attr::ATTR_CMN_FSID;
    write_attrlist(&mut kernel, alist, common, attr::ATTR_VOL_FSTYPENAME);
    let (_, out) = call_bsd(&mut kernel, SYS_GETATTRLIST, &[p_user, alist, buf, 1024, 0]);
    assert_ok(&out, 0);
    let bytes = read_guest(&kernel, buf, 34);
    let devid = u32::from_le_bytes(bytes[24..28].try_into().unwrap());
    let fsid = u32::from_le_bytes(bytes[28..32].try_into().unwrap());
    assert_eq!(devid, macsandbox_vfs::DATA_DEV as u32);
    assert_eq!(fsid, macsandbox_vfs::DATA_DEV as u32);

    // Mount/unmount on the synthetic Data mount point.
    let datap = put_cstr(&mut kernel, b"/System/Volumes/Data");
    let mnt = put_cstr(&mut kernel, b"apfs");
    let (_, out) = call_bsd(&mut kernel, SYS_MOUNT, &[mnt, datap, 0, 0]);
    assert_ok(&out, 0);
    let dir_fd = open_fd(&mut kernel, b"/System/Volumes/Data", (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64);
    let (_, out) = call_bsd(&mut kernel, SYS_FUNMOUNT, &[dir_fd as u64, 0]);
    assert_err(&out, EBUSY);
    let (_, out) = call_bsd(&mut kernel, SYS_CLOSE, &[dir_fd as u64]);
    assert_ok(&out, 0);
}
