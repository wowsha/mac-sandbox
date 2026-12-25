//! Synthetic block-device ioctls and mount/unmount syscalls.
//!
//! `mount(167)`, `unmount(159)` and `funmount(164)` operate on the fixed
//! synthetic mount table in the VFS: the root APFS snapshot, the Data volume
//! alias and devfs.  Nothing here touches host mounts or storage.
//!
//! Block-device ioctls (`DKIOC*`) answer from the static [`DiskInfo`] model
//! for `/dev/disk*` descriptors.  Unknown requests on block devices and all
//! disk requests on other descriptors fall through to the generic `ENOTTY`
//! path.

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi as vabi;
use macsandbox_vfs::{DiskInfo, VfsError};

use super::{return_error, return_value};
use crate::Kernel;
use crate::abi::*;

fn vfs_err(e: VfsError) -> u64 {
    e.errno()
}

fn write_cstr_128(dst: &mut [u8; 128], text: &str) {
    dst.fill(0);
    let bytes = text.as_bytes();
    let n = bytes.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&bytes[..n]);
}

impl Kernel {
    /// `mount(167)`: `(const char *type, const char *dir, int flags, void *data)`.
    pub(crate) fn sys_mount(&mut self, state: &mut GuestState) {
        if self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        let fs_type = match self.read_guest_path(state.x[0]) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let dir = match self.read_guest_path(state.x[1]) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let flags = state.x[2] as i32;
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.mount_synthetic(&fs_type, &dir, flags),
            None => {
                if matches!(fs_type.as_str(), "apfs" | "devfs" | "hfs") {
                    Ok(())
                } else {
                    Err(VfsError::new(ENODEV))
                }
            }
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    /// `unmount(159)`: `(const char *dir, int flags)`.
    pub(crate) fn sys_unmount(&mut self, state: &mut GuestState) {
        if self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        let dir = match self.read_guest_path(state.x[0]) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let flags = state.x[1] as i32;
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.unmount_synthetic(&dir, flags),
            None => Ok(()),
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    /// `funmount(164)`: `(int fd, int flags)`.
    pub(crate) fn sys_funmount(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let flags = state.x[1] as i32;
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.funmount_synthetic(fd, flags),
            None => Err(VfsError::new(EBADF)),
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    /// Handles `DKIOC*` ioctls for synthetic block devices.  Returns `false`
    /// when `fd` is not a block device or the request is not a disk ioctl.
    pub(crate) fn sys_disk_ioctl(
        &mut self,
        fd: i32,
        req: u64,
        arg: u64,
        state: &mut GuestState,
    ) -> bool {
        let info: DiskInfo = match self
            .vfs
            .as_ref()
            .and_then(|vfs| vfs.block_device_info(fd).ok().flatten())
        {
            Some(info) => info,
            None => return false,
        };
        let req = req as u32;
        let outcome: Result<(), u64> = match req {
            vabi::DKIOCGETBLOCKSIZE => {
                if self.memory.write_u32(arg, info.block_size) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETBLOCKCOUNT => {
                if self.memory.write_u64(arg, info.block_count) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETPHYSICALBLOCKSIZE => {
                if self.memory.write_u32(arg, info.physical_block_size) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETBSDUNIT => {
                if self.memory.write_u32(arg, info.unit) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCISFORMATTED => {
                let value = u32::from(!info.fs_type.is_empty());
                if self.memory.write_u32(arg, value) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCISWRITABLE => {
                if self.memory.write_u32(arg, u32::from(info.writable)) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCISSOLIDSTATE => {
                if self.memory.write_u32(arg, u32::from(info.solid_state)) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCISVIRTUAL => {
                if self
                    .memory
                    .write_u32(arg, u32::from(info.virtual_device))
                {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETFEATURES => {
                if self.memory.write_u32(arg, 0) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETCOMMANDPOOLSIZE => {
                if self.memory.write_u32(arg, 64) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETLOCATION => {
                if self.memory.write_u64(arg, 0) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETBASE => {
                if self.memory.write_u64(arg, 0) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETTHROTTLEMASK => {
                if self.memory.write_u64(arg, 0) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETMAXBLOCKCOUNTREAD | vabi::DKIOCGETMAXBLOCKCOUNTWRITE => {
                if self.memory.write_u64(arg, info.block_count.max(1)) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETMAXBYTECOUNTREAD | vabi::DKIOCGETMAXBYTECOUNTWRITE => {
                if self.memory.write_u64(arg, info.size_bytes().max(1)) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETMAXSEGMENTCOUNTREAD | vabi::DKIOCGETMAXSEGMENTCOUNTWRITE => {
                if self.memory.write_u64(arg, 256) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETMAXSEGMENTBYTECOUNTREAD
            | vabi::DKIOCGETMAXSEGMENTBYTECOUNTWRITE => {
                if self.memory.write_u64(arg, 1_048_576) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETMINSEGMENTALIGNMENTBYTECOUNT => {
                if self
                    .memory
                    .write_u64(arg, u64::from(info.physical_block_size))
                {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETMAXSEGMENTADDRESSABLEBITCOUNT => {
                if self.memory.write_u64(arg, 64) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETENCRYPTIONTYPE => {
                if self.memory.write_u32(arg, 0) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCISLOWPOWERMODE => {
                if self.memory.write_u32(arg, 0) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETIOMINSATURATIONBYTECOUNT => {
                if self.memory.write_u32(arg, info.block_size) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETFIRMWAREPATH => {
                let mut buf = [0u8; 128];
                write_cstr_128(&mut buf, "AppleAPFSMedia");
                if self.memory.write_bytes(arg, &buf) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCGETVOLUMENAME => {
                let mut buf = [0u8; 128];
                write_cstr_128(&mut buf, info.volume_name);
                if self.memory.write_bytes(arg, &buf) {
                    Ok(())
                } else {
                    Err(EFAULT)
                }
            }
            vabi::DKIOCSYNCHRONIZE
            | vabi::DKIOCSYNCHRONIZECACHE
            | vabi::DKIOCREQUESTIDLE => Ok(()),
            vabi::DKIOCEJECT => Err(EPERM),
            vabi::DKIOCSETBLOCKSIZE | vabi::DKIOCFORMAT | vabi::DKIOCUNMAP => Err(EROFS),
            _ => return false,
        };
        match outcome {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
        true
    }
}
