//! Synthetic `statfs` records and mount operations for the VFS mounts.
//!
//! The sandbox serves one read-only APFS volume at `/` backed by the host
//! system tree, a synthetic writable Data volume exposed at
//! `/System/Volumes/Data` (normalized to the Data-root overlay root), and one
//! synthetic devfs mount at `/dev`.  Space figures are fixed guest figures and
//! never query the host file system.

use crate::abi::*;
use crate::{Resolved, Vfs, VfsError};

fn err(errno: u64) -> VfsError {
    VfsError::new(errno)
}

/// Darwin LP64 `struct statfs64` (2168 bytes).  `struct statfs` has the same
/// layout on 64-bit-inode Darwin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statfs64 {
    pub f_bsize: u32,
    pub f_iosize: i32,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_fsid: [u32; 2],
    pub f_owner: u32,
    pub f_type: u32,
    pub f_flags: u32,
    pub f_fssubtype: u32,
    pub f_fstypename: [u8; 16],
    pub f_mntonname: [u8; MAXPATHLEN],
    pub f_mntfromname: [u8; MAXPATHLEN],
    pub f_flags_ext: u32,
    pub f_reserved: [u32; 7],
}

pub const STATFS64_ENCODED_SIZE: usize = 2168;

fn put_u32(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut [u8], off: usize, v: u64) {
    out[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn put_cstr<const N: usize>(out: &mut [u8; N], s: &str) {
    out.fill(0);
    let bytes = s.as_bytes();
    let n = bytes.len().min(N.saturating_sub(1));
    out[..n].copy_from_slice(&bytes[..n]);
}

impl Default for Statfs64 {
    fn default() -> Self {
        Self {
            f_bsize: 4096,
            f_iosize: 4096,
            f_blocks: 0,
            f_bfree: 0,
            f_bavail: 0,
            f_files: 0,
            f_ffree: 0,
            f_fsid: [0, 0],
            f_owner: 0,
            f_type: 0x1a,
            f_flags: 0,
            f_fssubtype: 0,
            f_fstypename: [0; 16],
            f_mntonname: [0; MAXPATHLEN],
            f_mntfromname: [0; MAXPATHLEN],
            f_flags_ext: 0,
            f_reserved: [0; 7],
        }
    }
}

impl Statfs64 {
    /// Synthetic read-only APFS root volume.
    pub fn root(owner: u32) -> Self {
        let mut s = Self {
            f_blocks: 16_000_000,
            f_bfree: 8_000_000,
            f_bavail: 8_000_000,
            f_files: 1_000_000,
            f_ffree: 500_000,
            f_fsid: [crate::ROOT_DEV as u32, 0],
            f_owner: owner,
            f_type: 0x1a,
            f_flags: ROOT_MOUNT_FLAGS,
            ..Default::default()
        };
        put_cstr(&mut s.f_fstypename, "apfs");
        put_cstr(&mut s.f_mntonname, "/");
        put_cstr(&mut s.f_mntfromname, "/dev/disk3s1s1");
        s
    }

    /// Synthetic APFS Data volume at `/System/Volumes/Data`.
    pub fn data(owner: u32) -> Self {
        let mut s = Self {
            f_blocks: 16_000_000,
            f_bfree: 8_000_000,
            f_bavail: 8_000_000,
            f_files: 1_000_000,
            f_ffree: 500_000,
            f_fsid: [crate::ROOT_DEV as u32 + 2, 0],
            f_owner: owner,
            f_type: 0x1a,
            f_flags: DATA_MOUNT_FLAGS,
            ..Default::default()
        };
        put_cstr(&mut s.f_fstypename, "apfs");
        put_cstr(&mut s.f_mntonname, "/System/Volumes/Data");
        put_cstr(&mut s.f_mntfromname, "/dev/disk3s5");
        s
    }

    /// Synthetic devfs mount at `/dev`.
    pub fn devfs(owner: u32) -> Self {
        let mut s = Self {
            f_blocks: 0,
            f_bfree: 0,
            f_bavail: 0,
            f_files: 1024,
            f_ffree: 1024,
            f_fsid: [crate::ROOT_DEV as u32 + 1, 0],
            f_owner: owner,
            f_type: 0x1a,
            f_flags: DEVFS_MOUNT_FLAGS,
            ..Default::default()
        };
        put_cstr(&mut s.f_fstypename, "devfs");
        put_cstr(&mut s.f_mntonname, "/dev");
        put_cstr(&mut s.f_mntfromname, "devfs");
        s
    }

    /// Serializes the record in Darwin LP64 little-endian layout.
    pub fn encode(&self) -> [u8; STATFS64_ENCODED_SIZE] {
        let mut out = [0u8; STATFS64_ENCODED_SIZE];
        put_u32(&mut out, 0, self.f_bsize);
        put_u32(&mut out, 4, self.f_iosize as u32);
        put_u64(&mut out, 8, self.f_blocks);
        put_u64(&mut out, 16, self.f_bfree);
        put_u64(&mut out, 24, self.f_bavail);
        put_u64(&mut out, 32, self.f_files);
        put_u64(&mut out, 40, self.f_ffree);
        put_u32(&mut out, 48, self.f_fsid[0]);
        put_u32(&mut out, 52, self.f_fsid[1]);
        put_u32(&mut out, 56, self.f_owner);
        put_u32(&mut out, 60, self.f_type);
        put_u32(&mut out, 64, self.f_flags);
        put_u32(&mut out, 68, self.f_fssubtype);
        out[72..88].copy_from_slice(&self.f_fstypename);
        out[88..1112].copy_from_slice(&self.f_mntonname);
        out[1112..2136].copy_from_slice(&self.f_mntfromname);
        put_u32(&mut out, 2136, self.f_flags_ext);
        for (i, word) in self.f_reserved.iter().enumerate() {
            put_u32(&mut out, 2140 + i * 4, *word);
        }
        out
    }

    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() < STATFS64_ENCODED_SIZE {
            return None;
        }
        let u32_at =
            |off: usize| u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]]);
        let u64_at = |off: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&src[off..off + 8]);
            u64::from_le_bytes(b)
        };
        Some(Self {
            f_bsize: u32_at(0),
            f_iosize: u32_at(4) as i32,
            f_blocks: u64_at(8),
            f_bfree: u64_at(16),
            f_bavail: u64_at(24),
            f_files: u64_at(32),
            f_ffree: u64_at(40),
            f_fsid: [u32_at(48), u32_at(52)],
            f_owner: u32_at(56),
            f_type: u32_at(60),
            f_flags: u32_at(64),
            f_fssubtype: u32_at(68),
            f_fstypename: src[72..88].try_into().ok()?,
            f_mntonname: src[88..1112].try_into().ok()?,
            f_mntfromname: src[1112..2136].try_into().ok()?,
            f_flags_ext: u32_at(2136),
            f_reserved: [
                u32_at(2140),
                u32_at(2144),
                u32_at(2148),
                u32_at(2152),
                u32_at(2156),
                u32_at(2160),
                u32_at(2164),
            ],
        })
    }
}

impl Vfs {
    fn mount_for_guest_path(&self, guest: &str, owner: u32) -> Statfs64 {
        if guest == "/dev" || guest.starts_with("/dev/") {
            Statfs64::devfs(owner)
        } else {
            Statfs64::root(owner)
        }
    }

    /// True when `path` names the synthetic Data volume mount point or a path
    /// below it.  Matched before alias normalization strips the prefix.
    pub fn is_data_mount_path(path: &str) -> bool {
        let trimmed = if path == "/" {
            "/"
        } else {
            path.trim_end_matches('/')
        };
        trimmed == "/System/Volumes/Data" || trimmed.starts_with("/System/Volumes/Data/")
    }

    /// True when a canonical guest path is firmlinked onto the writable Data
    /// volume (`/private/var`, `/private/etc`, `/private/tmp`).
    pub fn guest_path_on_data_volume(&self, guest: &str) -> bool {
        self.data_root.is_some()
            && (guest == "/private/var"
                || guest.starts_with("/private/var/")
                || guest == "/private/etc"
                || guest.starts_with("/private/etc/")
                || guest == "/private/tmp"
                || guest.starts_with("/private/tmp/"))
    }

    /// `statfs(path)`: synthetic mount record for the resolved path.
    pub fn statfs_for_path(&self, path: &str, owner: u32) -> Result<Statfs64, VfsError> {
        let data_mount = Self::is_data_mount_path(path);
        let base = Self::split_guest(&self.cwd);
        let resolved = self.resolve(&base, path, true, false)?;
        let guest = match &resolved {
            Resolved::Host { guest, .. }
            | Resolved::Dev { guest, .. }
            | Resolved::DevDir { guest }
            | Resolved::DevFdDir { guest }
            | Resolved::DevPtsDir { guest }
            | Resolved::DevPts { guest, .. }
            | Resolved::DevFd { guest, .. }
            | Resolved::DevSymlink { guest, .. }
            | Resolved::VirtualFile { guest, .. }
            | Resolved::VirtualDir { guest }
            | Resolved::Socket { guest } => guest.as_str(),
        };
        if data_mount || self.guest_path_on_data_volume(guest) {
            return Ok(Statfs64::data(owner));
        }
        Ok(self.mount_for_guest_path(guest, owner))
    }

    /// `fstatfs(fd)`.
    pub fn statfs_for_fd(&self, fd: i32, owner: u32) -> Result<Statfs64, VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        if matches!(of.kind, crate::Kind::Pipe { .. }) {
            return Err(err(EINVAL));
        }
        if self.guest_path_on_data_volume(&of.guest_path) {
            return Ok(Statfs64::data(owner));
        }
        Ok(self.mount_for_guest_path(&of.guest_path, owner))
    }

    /// All mounted synthetic file systems, in mount order (`/` then `/dev`).
    pub fn mounts(&self, owner: u32) -> Vec<Statfs64> {
        vec![Statfs64::root(owner), Statfs64::devfs(owner)]
    }

    /// All synthetic mounts including the Data volume (`/`, `/System/Volumes/Data`,
    /// `/dev`).
    pub fn mounts_with_data(&self, owner: u32) -> Vec<Statfs64> {
        vec![
            Statfs64::root(owner),
            Statfs64::data(owner),
            Statfs64::devfs(owner),
        ]
    }

    /// `mount(type, dir, flags, data)` for the fixed synthetic mount table.
    ///
    /// Mounting the already-present synthetic filesystems is an idempotent
    /// no-op (remount/update requests return success).  Unknown filesystem
    /// types report `ENODEV`; known types at a different mount point cannot
    /// alter the read-only synthetic namespace and report `EROFS`.
    pub fn mount_synthetic(
        &self,
        fs_type: &str,
        dir: &str,
        _flags: i32,
    ) -> Result<(), VfsError> {
        let target = self.stat_with_path(dir, true)?;
        if target.stat.st_mode & S_IFMT != S_IFDIR {
            return Err(err(ENOTDIR));
        }
        let point = if Self::is_data_mount_path(dir) {
            "/System/Volumes/Data"
        } else {
            target.guest_path.as_str()
        };
        match (point, fs_type) {
            ("/", "apfs") | ("/dev", "devfs") | ("/System/Volumes/Data", "apfs") => Ok(()),
            (_, "apfs" | "devfs") => Err(err(EROFS)),
            _ => Err(err(ENODEV)),
        }
    }

    /// `unmount(dir, flags)` for the fixed synthetic mount table.
    ///
    /// The synthetic root, Data, and devfs mounts are permanent and report
    /// `EBUSY`; an existing directory that is not a mount point reports
    /// `EINVAL`, matching Darwin.
    pub fn unmount_synthetic(&self, dir: &str, _flags: i32) -> Result<(), VfsError> {
        let target = self.stat_with_path(dir, true)?;
        if target.stat.st_mode & S_IFMT != S_IFDIR {
            return Err(err(ENOTDIR));
        }
        let point = if Self::is_data_mount_path(dir) {
            "/System/Volumes/Data"
        } else {
            target.guest_path.as_str()
        };
        match point {
            "/" | "/dev" | "/System/Volumes/Data" => Err(err(EBUSY)),
            _ => Err(err(EINVAL)),
        }
    }

    /// `funmount(fd, flags)`: unmount by open mount-point descriptor.
    pub fn funmount_synthetic(&self, fd: i32, _flags: i32) -> Result<(), VfsError> {
        let target = self.fstat_with_path(fd)?;
        match target.guest_path.as_str() {
            "/" | "/dev" | "/System/Volumes/Data" => Err(err(EBUSY)),
            _ => Err(err(EINVAL)),
        }
    }
}
