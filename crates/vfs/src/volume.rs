//! Synthetic APFS volume model shared by the VFS, `statfs`, disk ioctls and
//! volume `getattrlist` attributes.
//!
//! The sandbox exposes the same two-volume layout as a sealed macOS system:
//!
//! * [`VolumeId::System`] — read-only sealed root snapshot (`Macintosh HD`,
//!   `/dev/disk3s1s1`, mounted at `/`).
//! * [`VolumeId::Data`] — writable Data volume (`Data`, `/dev/disk3s5`,
//!   mounted at `/System/Volumes/Data`) backing the persistent Data-root
//!   overlay and firmlinked paths (`/private/var`, `/Library`, `/Users`, ...).
//! * [`VolumeId::Devfs`] — synthetic device filesystem at `/dev`.
//!
//! Capacities, UUIDs, roles and mount flags live in one table so `df`,
//! `mount`, `statfs`, `getattrlist` and the `/dev/disk*` metadata stay
//! consistent.  UUID bytes match the synthetic IOKit `Volume UUID`
//! properties for the corresponding media nodes.  Nothing here touches host
//! storage.

use crate::abi::*;
use crate::{DATA_DEV, DEVFS_DEV, ROOT_DEV};

/// Stable identity of one synthetic mounted volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VolumeId {
    /// Read-only sealed root APFS snapshot mounted at `/`.
    System,
    /// Writable APFS Data volume mounted at `/System/Volumes/Data`.
    Data,
    /// Synthetic devfs mounted at `/dev`.
    Devfs,
}

impl VolumeId {
    /// All synthetic mounts in `getfsstat`/`mount` order.
    pub const ALL: [VolumeId; 3] = [VolumeId::System, VolumeId::Data, VolumeId::Devfs];

    /// Static metadata for this volume.
    pub const fn info(self) -> &'static VolumeInfo {
        match self {
            Self::System => &SYSTEM_VOLUME,
            Self::Data => &DATA_VOLUME,
            Self::Devfs => &DEVFS_VOLUME,
        }
    }
}

/// Static metadata and geometry for one synthetic mounted volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeInfo {
    pub id: VolumeId,
    /// Human-readable volume name (`ATTR_VOL_NAME`, `DKIOCGETVOLUMENAME`).
    pub name: &'static str,
    /// IOKit/diskarbitration role name (`System`, `Data`, ...).
    pub role: &'static str,
    /// Raw APFS `apfs_role` value (0 for non-APFS).
    pub role_code: u16,
    /// Mounted block device path (`f_mntfromname`, `ATTR_VOL_MOUNTEDDEVICE`).
    pub device: &'static str,
    /// Mount point (`f_mntonname`, `ATTR_VOL_MOUNTPOINT`).
    pub mount_point: &'static str,
    /// Filesystem type name (`apfs` or `devfs`).
    pub fs_type_name: &'static str,
    /// Darwin `f_type` / `ATTR_VOL_FSTYPE` value.
    pub fs_type: u32,
    /// `ATTR_VOL_SIGNATURE` value.
    pub signature: u32,
    /// 16-byte UUID reported by `ATTR_VOL_UUID`.
    pub uuid: [u8; 16],
    /// Synthetic `st_dev` and low fsid word for this volume.
    pub dev_id: i32,
    /// Logical block size in bytes.
    pub block_size: u32,
    /// Logical block count.
    pub block_count: u64,
    /// Free block count (`f_bfree` / `f_bavail`).
    pub free_blocks: u64,
    /// Maximum object count (`f_files`).
    pub file_count: u64,
    /// Free object count (`f_ffree`).
    pub free_file_count: u64,
    /// Directory count estimate (`ATTR_VOL_DIRCOUNT`).
    pub dir_count: u32,
    /// Mount flags (`f_flags` / `ATTR_VOL_MOUNTFLAGS`).
    pub flags: u32,
    /// Extended mount flags (`f_flags_ext` / `ATTR_VOL_MOUNTEXTFLAGS`).
    pub mount_ext_flags: u32,
    /// True when the volume accepts writes through the VFS.
    pub writable: bool,
    /// True for the sealed system snapshot.
    pub sealed: bool,
}

impl VolumeInfo {
    /// Volume capacity in bytes.
    pub const fn size_bytes(&self) -> u64 {
        (self.block_size as u64).saturating_mul(self.block_count)
    }

    /// Free space in bytes.
    pub const fn free_bytes(&self) -> u64 {
        (self.block_size as u64).saturating_mul(self.free_blocks)
    }

    /// Used space in bytes.
    pub const fn used_bytes(&self) -> u64 {
        self.size_bytes().saturating_sub(self.free_bytes())
    }

    /// `f_fsid` / `ATTR_CMN_FSID` words.
    pub const fn fsid_words(&self) -> [u32; 2] {
        [self.dev_id as u32, 0]
    }

    /// `ATTR_CMN_FSID` little-endian 8-byte value.
    pub fn fsid_bytes(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&(self.dev_id as u32).to_le_bytes());
        out
    }

    /// Canonical upper-case/lower-case 8-4-4-4-12 UUID string.
    pub fn uuid_string(&self) -> String {
        let hex = |b: u8| format!("{b:02x}");
        let mut out = String::with_capacity(36);
        for (i, b) in self.uuid.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                out.push('-');
            }
            out.push_str(&hex(*b));
        }
        out
    }
}

// UUID bytes match the synthetic IOKit `Volume UUID` values for disk3s1s1,
// disk3s5 and the devfs filesystem.
const UUID_SYSTEM: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
];
const UUID_DATA: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
];
const UUID_DEVFS: [u8; 16] = *b"MacsandboxDevfs!";

const SYSTEM_VOLUME: VolumeInfo = VolumeInfo {
    id: VolumeId::System,
    name: "Macintosh HD",
    role: "System",
    role_code: 0x0001,
    device: "/dev/disk3s1s1",
    mount_point: "/",
    fs_type_name: "apfs",
    fs_type: 0x1a,
    signature: 0x4244,
    uuid: UUID_SYSTEM,
    dev_id: ROOT_DEV,
    block_size: 4096,
    block_count: 16_000_000,
    free_blocks: 8_000_000,
    file_count: 1_000_000,
    free_file_count: 500_000,
    dir_count: 100_000,
    flags: ROOT_MOUNT_FLAGS,
    mount_ext_flags: 0,
    writable: false,
    sealed: true,
};

const DATA_VOLUME: VolumeInfo = VolumeInfo {
    id: VolumeId::Data,
    name: "Data",
    role: "Data",
    role_code: 0x0040,
    device: "/dev/disk3s5",
    mount_point: "/System/Volumes/Data",
    fs_type_name: "apfs",
    fs_type: 0x1a,
    signature: 0x4244,
    uuid: UUID_DATA,
    dev_id: DATA_DEV,
    block_size: 4096,
    block_count: 16_000_000,
    free_blocks: 8_000_000,
    file_count: 1_000_000,
    free_file_count: 500_000,
    dir_count: 100_000,
    flags: DATA_MOUNT_FLAGS,
    mount_ext_flags: 0,
    writable: true,
    sealed: false,
};

const DEVFS_VOLUME: VolumeInfo = VolumeInfo {
    id: VolumeId::Devfs,
    name: "dev",
    role: "Devfs",
    role_code: 0,
    device: "devfs",
    mount_point: "/dev",
    fs_type_name: "devfs",
    fs_type: 0x1a,
    signature: 0x4244,
    uuid: UUID_DEVFS,
    dev_id: DEVFS_DEV,
    block_size: 4096,
    block_count: 0,
    free_blocks: 0,
    file_count: 1024,
    free_file_count: 1024,
    dir_count: 16,
    flags: DEVFS_MOUNT_FLAGS,
    mount_ext_flags: 0,
    writable: false,
    sealed: false,
};

/// Top-level Data-volume firmlink directories backed by the persistent Data
/// root when a writable Data overlay is attached.
pub(crate) const DATA_FIRMLINK_ROOTS: [&str; 6] =
    ["Applications", "Library", "Users", "cores", "mnt", "opt"];

/// Returns the number of leading components that name a Data-volume mount
/// root for `comps` (for example `/private/var` -> 2, `/Users` -> 1,
/// `/usr/local` -> 2, `/System/Library/Extensions` -> 3), or `None` when the
/// path is not on the Data volume.
pub(crate) fn data_root_depth(comps: &[String]) -> Option<usize> {
    if comps.len() >= 2
        && comps[0] == "private"
        && matches!(comps[1].as_str(), "var" | "etc" | "tmp")
    {
        return Some(2);
    }
    if comps.first().is_some_and(|first| {
        DATA_FIRMLINK_ROOTS
            .iter()
            .any(|root| first == root)
    }) {
        return Some(1);
    }
    if comps.len() >= 2 && comps[0] == "usr" && comps[1] == "local" {
        return Some(2);
    }
    if comps.len() >= 3
        && comps[0] == "System"
        && comps[1] == "Library"
        && comps[2] == "Extensions"
    {
        return Some(3);
    }
    None
}

/// True when a canonical guest path belongs to the synthetic Data volume
/// (the `/System/Volumes/Data` mount view, firmlink roots and their
/// descendants).  `/dev` and everything under it belongs to devfs; all other
/// paths live on the read-only root system volume.
pub fn is_data_volume_guest(guest: &str) -> bool {
    if guest == "/System/Volumes/Data" || guest.starts_with("/System/Volumes/Data/") {
        return true;
    }
    let comps: Vec<String> = guest
        .split('/')
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .collect();
    if comps.len() == 1 && comps[0] == "private" {
        return true;
    }
    data_root_depth(&comps).is_some()
}

/// Returns the synthetic volume owning a canonical guest path.
pub fn volume_for_guest(guest: &str) -> VolumeId {
    if guest == "/dev" || guest.starts_with("/dev/") {
        VolumeId::Devfs
    } else if is_data_volume_guest(guest) {
        VolumeId::Data
    } else {
        VolumeId::System
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_table_is_consistent_with_devices_and_flags() {
        let root = VolumeId::System.info();
        let data = VolumeId::Data.info();
        let devfs = VolumeId::Devfs.info();

        assert_eq!(root.device, "/dev/disk3s1s1");
        assert_eq!(root.mount_point, "/");
        assert_eq!(root.role, "System");
        assert_eq!(root.role_code, 0x1);
        assert!(root.sealed);
        assert!(!root.writable);
        assert_eq!(root.flags & MNT_RDONLY, MNT_RDONLY);
        assert_eq!(root.flags & MNT_JOURNALED, MNT_JOURNALED);

        assert_eq!(data.device, "/dev/disk3s5");
        assert_eq!(data.mount_point, "/System/Volumes/Data");
        assert_eq!(data.role, "Data");
        assert_eq!(data.role_code, 0x40);
        assert!(!data.sealed);
        assert!(data.writable);
        assert_eq!(data.flags & MNT_RDONLY, 0);
        assert_eq!(data.flags & MNT_JOURNALED, MNT_JOURNALED);

        assert_eq!(devfs.mount_point, "/dev");
        assert_eq!(devfs.fs_type_name, "devfs");
        assert_eq!(devfs.size_bytes(), 0);

        // UUIDs and fsids are unique across volumes and match the IOKit
        // string spelling for the synthetic media.
        assert_ne!(root.uuid, data.uuid);
        assert_ne!(root.uuid, devfs.uuid);
        assert_ne!(data.uuid, devfs.uuid);
        assert_eq!(root.uuid_string(), "00000000-0000-4000-8000-000000000004");
        assert_eq!(data.uuid_string(), "00000000-0000-4000-8000-000000000005");
        assert_eq!(root.fsid_words(), [ROOT_DEV as u32, 0]);
        assert_eq!(data.fsid_words(), [DATA_DEV as u32, 0]);
        assert_eq!(devfs.fsid_words(), [DEVFS_DEV as u32, 0]);
        assert_eq!(root.size_bytes(), 65_536_000_000);
        assert_eq!(root.used_bytes(), 32_768_000_000);

        assert_eq!(volume_for_guest("/"), VolumeId::System);
        assert_eq!(volume_for_guest("/System/Library"), VolumeId::System);
        assert_eq!(volume_for_guest("/private/var/log"), VolumeId::Data);
        assert_eq!(volume_for_guest("/private"), VolumeId::Data);
        assert_eq!(volume_for_guest("/Users/alice"), VolumeId::Data);
        assert_eq!(volume_for_guest("/Library/Preferences"), VolumeId::Data);
        assert_eq!(volume_for_guest("/usr/local/bin"), VolumeId::Data);
        assert_eq!(volume_for_guest("/usr/bin"), VolumeId::System);
        assert_eq!(volume_for_guest("/System/Volumes/Data"), VolumeId::Data);
        assert_eq!(volume_for_guest("/dev/disk3s5"), VolumeId::Devfs);
    }
}
