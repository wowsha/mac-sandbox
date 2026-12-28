//! Synthetic block-device and APFS volume model.
//!
//! The sandbox exposes a fixed set of read-only virtual disks under `/dev`
//! alongside the existing character devices.  No host storage is touched:
//! device metadata, capacities, volume names and ioctl replies are static
//! guest figures, and reads return zeroes up to the reported capacity.
//!
//! The model matches the synthetic mount table in [`crate::statfs`]:
//!
//! * `disk3s1s1` - root APFS system snapshot (`Macintosh HD`) mounted at `/`.
//! * `disk3s5` - writable Data volume (`Data`) exposed at
//!   `/System/Volumes/Data` and backed by the Data-root overlay.
//! * `disk0`, `disk0s1`, `disk0s1s1`, `disk3`, `disk3s1` - supporting whole
//!   disk / partition / container nodes for tools that probe the device tree.

/// Major number used by synthetic block devices (`rdev = major << 24 | minor`).
pub const BLOCK_MAJOR: i32 = 4;

/// One synthetic block device node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiskDevice {
    /// Internal whole disk (`disk0`).
    Disk0,
    /// First partition of `disk0` (`disk0s1`).
    Disk0s1,
    /// First APFS volume/snapshot on `disk0s1` (`disk0s1s1`).
    Disk0s1s1,
    /// APFS synthesized container (`disk3`).
    Disk3,
    /// Root APFS volume (`disk3s1`).
    Disk3s1,
    /// Root APFS system snapshot (`disk3s1s1`) mounted on `/`.
    Disk3s1s1,
    /// APFS Data volume (`disk3s5`).
    Disk3s5,
}

impl DiskDevice {
    /// Every exposed disk node in ascending name order.
    pub const ALL: [DiskDevice; 7] = [
        DiskDevice::Disk0,
        DiskDevice::Disk0s1,
        DiskDevice::Disk0s1s1,
        DiskDevice::Disk3,
        DiskDevice::Disk3s1,
        DiskDevice::Disk3s1s1,
        DiskDevice::Disk3s5,
    ];

    /// Device node name below `/dev` (without the `/dev/` prefix).
    pub const fn name(self) -> &'static str {
        match self {
            Self::Disk0 => "disk0",
            Self::Disk0s1 => "disk0s1",
            Self::Disk0s1s1 => "disk0s1s1",
            Self::Disk3 => "disk3",
            Self::Disk3s1 => "disk3s1",
            Self::Disk3s1s1 => "disk3s1s1",
            Self::Disk3s5 => "disk3s5",
        }
    }

    /// Raw character-device alias name (`/dev/rdisk*`).
    pub const fn raw_name(self) -> &'static str {
        match self {
            Self::Disk0 => "rdisk0",
            Self::Disk0s1 => "rdisk0s1",
            Self::Disk0s1s1 => "rdisk0s1s1",
            Self::Disk3 => "rdisk3",
            Self::Disk3s1 => "rdisk3s1",
            Self::Disk3s1s1 => "rdisk3s1s1",
            Self::Disk3s5 => "rdisk3s5",
        }
    }

    /// Parses a device node name below `/dev`.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|dev| dev.name() == name)
    }

    /// Darwin `dev_t` reported in `st_rdev`.
    pub const fn rdev(self) -> i32 {
        let minor: i32 = match self {
            Self::Disk0 => 0x00,
            Self::Disk0s1 => 0x01,
            Self::Disk0s1s1 => 0x02,
            Self::Disk3 => 0x10,
            Self::Disk3s1 => 0x11,
            Self::Disk3s1s1 => 0x12,
            Self::Disk3s5 => 0x15,
        };
        (BLOCK_MAJOR << 24) | minor
    }

    /// BSD unit number reported by `DKIOCGETBSDUNIT` (`disk0` -> 0,
    /// `disk3*` -> 3).
    pub const fn unit(self) -> u32 {
        match self {
            Self::Disk0 | Self::Disk0s1 | Self::Disk0s1s1 => 0,
            Self::Disk3 | Self::Disk3s1 | Self::Disk3s1s1 | Self::Disk3s5 => 3,
        }
    }

    /// Static properties of this synthetic block device.
    pub const fn info(self) -> DiskInfo {
        let (block_count, volume_name, fs_type) = match self {
            Self::Disk0 => (33_554_432, "AppleAPFSMedia", ""),
            Self::Disk0s1 => (16_000_000, "Macintosh HD", "apfs"),
            Self::Disk0s1s1 => (16_000_000, "Macintosh HD", "apfs"),
            Self::Disk3 => (32_000_000, "AppleAPFSMedia", ""),
            Self::Disk3s1 => (16_000_000, "Macintosh HD", "apfs"),
            Self::Disk3s1s1 => (16_000_000, "Macintosh HD", "apfs"),
            Self::Disk3s5 => (16_000_000, "Data", "apfs"),
        };
        let (volume_role, role_code, volume_uuid) = match self {
            Self::Disk0 | Self::Disk3 => (None, 0, None),
            Self::Disk0s1 | Self::Disk0s1s1 => (
                Some("System"),
                0x0001,
                Some([
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x01,
                ]),
            ),
            Self::Disk3s1 => (
                Some("System"),
                0x0001,
                Some([
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x03,
                ]),
            ),
            Self::Disk3s1s1 => {
                let v = crate::volume::VolumeId::System.info();
                (Some(v.role), v.role_code, Some(v.uuid))
            }
            Self::Disk3s5 => {
                let v = crate::volume::VolumeId::Data.info();
                (Some(v.role), v.role_code, Some(v.uuid))
            }
        };
        DiskInfo {
            device: self,
            unit: self.unit(),
            block_size: 4096,
            physical_block_size: 4096,
            block_count,
            volume_name,
            fs_type,
            volume_role,
            role_code,
            volume_uuid,
            writable: false,
            removable: false,
            solid_state: true,
            virtual_device: true,
        }
    }
}

/// Static metadata and synthetic media geometry for one block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskInfo {
    pub device: DiskDevice,
    /// BSD unit number (`DKIOCGETBSDUNIT`).
    pub unit: u32,
    /// Logical block size in bytes (`DKIOCGETBLOCKSIZE`).
    pub block_size: u32,
    /// Physical block size in bytes (`DKIOCGETPHYSICALBLOCKSIZE`).
    pub physical_block_size: u32,
    /// Logical block count (`DKIOCGETBLOCKCOUNT`).
    pub block_count: u64,
    /// Human-readable volume name.
    pub volume_name: &'static str,
    /// Filesystem type (`"apfs"` for volumes, empty for whole media).
    pub fs_type: &'static str,
    /// APFS/diskarbitration volume role (`System`, `Data`, ...).
    pub volume_role: Option<&'static str>,
    /// Raw APFS `apfs_role` value (0 for non-volume media).
    pub role_code: u16,
    /// 16-byte volume UUID matching `ATTR_VOL_UUID` for mounted volumes.
    pub volume_uuid: Option<[u8; 16]>,
    /// Synthetic media never accepts writes.
    pub writable: bool,
    /// Fixed internal media, never ejectable.
    pub removable: bool,
    /// Solid-state media flag.
    pub solid_state: bool,
    /// Synthetic/virtual device flag.
    pub virtual_device: bool,
}

impl DiskInfo {
    /// Logical capacity in bytes (`block_count * block_size`).
    pub const fn size_bytes(&self) -> u64 {
        self.block_count.saturating_mul(self.block_size as u64)
    }

    /// True when the media represents an APFS volume (has a filesystem).
    pub const fn is_volume(&self) -> bool {
        !self.fs_type.is_empty()
    }

    /// Canonical 8-4-4-4-12 UUID string for a volume, if present.
    pub fn uuid_string(&self) -> Option<String> {
        let uuid = self.volume_uuid?;
        let mut out = String::with_capacity(36);
        for (i, b) in uuid.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                out.push('-');
            }
            out.push_str(&format!("{b:02x}"));
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_rdevs_and_info_are_consistent() {
        let mut seen_rdev = Vec::new();
        let mut prev_name = "";
        for dev in DiskDevice::ALL {
            assert_eq!(DiskDevice::from_name(dev.name()), Some(dev));
            assert!(prev_name < dev.name(), "devices must be name-sorted");
            prev_name = dev.name();
            assert!(!seen_rdev.contains(&dev.rdev()));
            seen_rdev.push(dev.rdev());
            assert_eq!(dev.rdev() >> 24, BLOCK_MAJOR);
            let info = dev.info();
            assert_eq!(info.device, dev);
            assert_eq!(info.block_size, 4096);
            assert_eq!(info.physical_block_size, 4096);
            assert!(info.block_count > 0);
            assert!(!info.writable);
            assert_eq!(info.unit, dev.unit());
        }
        let root = DiskDevice::Disk3s1s1.info();
        assert_eq!(root.volume_name, "Macintosh HD");
        assert_eq!(root.fs_type, "apfs");
        assert_eq!(root.block_count, 16_000_000);
        assert_eq!(root.size_bytes(), 65_536_000_000);
        assert_eq!(DiskDevice::Disk3s5.info().volume_name, "Data");
        assert_eq!(DiskDevice::Disk3s1s1.unit(), 3);
        assert_eq!(DiskDevice::Disk0.unit(), 0);
        assert_eq!(DiskDevice::from_name("disk9"), None);

        // Volume metadata matches the shared mounted-volume table.
        let root_info = DiskDevice::Disk3s1s1.info();
        assert_eq!(root_info.volume_role, Some("System"));
        assert_eq!(root_info.role_code, 0x1);
        assert_eq!(
            root_info.volume_uuid,
            Some(crate::volume::VolumeId::System.info().uuid)
        );
        let data_info = DiskDevice::Disk3s5.info();
        assert_eq!(data_info.volume_role, Some("Data"));
        assert_eq!(data_info.role_code, 0x40);
        assert_eq!(
            data_info.volume_uuid,
            Some(crate::volume::VolumeId::Data.info().uuid)
        );
        assert_eq!(
            data_info.uuid_string().as_deref(),
            Some("00000000-0000-4000-8000-000000000005")
        );
        assert_eq!(DiskDevice::Disk0.info().volume_role, None);
    }
}
