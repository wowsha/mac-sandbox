//! Extended attribute syscalls: `getxattr(234)`, `fgetxattr(235)`,
//! `setxattr(236)`, `fsetxattr(237)`, `removexattr(238)`,
//! `fremovexattr(239)`, `listxattr(240)`, `flistxattr(241)`.
//!
//! The synthetic volumes carry no extended attributes: reads/listing report
//! `ENOATTR`/zero bytes and mutations fail with `EROFS` once arguments and
//! the target object have been validated.

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi as vabi;

use super::fsutil::{read_bytes, write_bytes};
use super::{return_error, return_value};
use crate::Kernel;
use crate::abi::*;

const PATH_GET_OPTIONS: i32 =
    vabi::XATTR_NOFOLLOW | vabi::XATTR_NOFOLLOW_ANY | vabi::XATTR_SHOWCOMPRESSION;
const PATH_SET_OPTIONS: i32 = vabi::XATTR_NOFOLLOW
    | vabi::XATTR_NOFOLLOW_ANY
    | vabi::XATTR_CREATE
    | vabi::XATTR_REPLACE
    | vabi::XATTR_SHOWCOMPRESSION;
const PATH_REMOVE_OPTIONS: i32 = vabi::XATTR_NOFOLLOW | vabi::XATTR_NOFOLLOW_ANY;
const FD_GET_OPTIONS: i32 = vabi::XATTR_SHOWCOMPRESSION;
const FD_SET_OPTIONS: i32 = vabi::XATTR_CREATE | vabi::XATTR_REPLACE | vabi::XATTR_SHOWCOMPRESSION;
const FD_REMOVE_OPTIONS: i32 = 0;
const XATTR_ALL_KNOWN: i32 = vabi::XATTR_NOFOLLOW
    | vabi::XATTR_CREATE
    | vabi::XATTR_REPLACE
    | vabi::XATTR_NOSECURITY
    | vabi::XATTR_NODEFAULT
    | vabi::XATTR_SHOWCOMPRESSION
    | vabi::XATTR_NOFOLLOW_ANY
    | vabi::XATTR_RESOLVE_BENEATH;

fn read_xattr_name(kernel: &Kernel, addr: u64) -> Result<String, u64> {
    if addr == 0 {
        return Err(EFAULT);
    }
    let mut bytes = Vec::new();
    for i in 0..=vabi::XATTR_MAXNAMELEN {
        let Some(b) = kernel.memory.read_bytes(addr + i as u64, 1).map(|s| s[0]) else {
            return Err(EFAULT);
        };
        if b == 0 {
            let s = String::from_utf8(bytes).map_err(|_| EINVAL)?;
            if s.is_empty() {
                return Err(EINVAL);
            }
            return Ok(s);
        }
        if i == vabi::XATTR_MAXNAMELEN {
            return Err(ENAMETOOLONG);
        }
        bytes.push(b);
    }
    Err(ENAMETOOLONG)
}

impl Kernel {
    fn xattr_path_target(&self, path: &str, follow: bool, no_follow_any: bool) -> Result<(), u64> {
        let Some(vfs) = self.vfs.as_ref() else {
            return Err(ENOENT);
        };
        vfs.xattr_check_path(path, follow, no_follow_any)
            .map_err(|e| e.errno())
    }

    fn xattr_fd_target(&self, fd: i32) -> Result<(), u64> {
        if fd < 0 {
            return Err(EBADF);
        }
        if fd < 3 {
            // Console character devices have no extended attributes.
            return Err(EPERM);
        }
        let Some(vfs) = self.vfs.as_ref() else {
            return Err(EBADF);
        };
        if !vfs.is_open(fd) {
            return Err(EBADF);
        }
        vfs.xattr_check_fd(fd).map_err(|e| e.errno())
    }

    fn validate_path_xattr_options(&self, options: i32, allowed: i32) -> Result<bool, u64> {
        // XNU rejects the kernel-internal NOSECURITY/NODEFAULT flags from
        // user syscalls and validates unknown bits.
        if options & (vabi::XATTR_NOSECURITY | vabi::XATTR_NODEFAULT) != 0 {
            return Err(EINVAL);
        }
        if options & !XATTR_ALL_KNOWN != 0 {
            return Err(EINVAL);
        }
        if options & vabi::XATTR_RESOLVE_BENEATH != 0 {
            return Err(ENOTSUP);
        }
        if options & !allowed != 0 {
            return Err(EINVAL);
        }
        Ok(options & vabi::XATTR_NOFOLLOW == 0)
    }

    fn validate_fd_xattr_options(&self, options: i32, allowed: i32) -> Result<(), u64> {
        if options
            & (vabi::XATTR_NOFOLLOW
                | vabi::XATTR_NOSECURITY
                | vabi::XATTR_NODEFAULT
                | vabi::XATTR_NOFOLLOW_ANY
                | vabi::XATTR_RESOLVE_BENEATH)
            != 0
        {
            return Err(EINVAL);
        }
        if options & !XATTR_ALL_KNOWN != 0 {
            return Err(EINVAL);
        }
        if options & !allowed != 0 {
            return Err(EINVAL);
        }
        Ok(())
    }

    fn validate_xattr_common(
        &self,
        name: &str,
        position: u32,
        create_replace: bool,
        options: i32,
    ) -> Result<(), u64> {
        if name.is_empty() || name.len() > vabi::XATTR_MAXNAMELEN {
            return Err(EINVAL);
        }
        if position != 0 && name != "com.apple.ResourceFork" {
            return Err(EINVAL);
        }
        if create_replace
            && options & (vabi::XATTR_CREATE | vabi::XATTR_REPLACE)
                == (vabi::XATTR_CREATE | vabi::XATTR_REPLACE)
        {
            return Err(EINVAL);
        }
        Ok(())
    }

    fn deliver_xattr_value(&mut self, state: &mut GuestState, value: &[u8]) {
        let value_addr = state.x[2];
        let size = state.x[3];
        let len = value.len() as u64;
        if size == 0 || value_addr == 0 {
            return_value(state, len);
            return;
        }
        if size < len {
            return_error(state, ERANGE);
            return;
        }
        match write_bytes(self, value_addr, value) {
            Ok(()) => return_value(state, len),
            Err(e) => return_error(state, e),
        }
    }

    fn deliver_xattr_list(&mut self, state: &mut GuestState, names: &[String]) {
        let buf_addr = state.x[1];
        let size = state.x[2];
        let mut data = Vec::new();
        for name in names {
            data.extend_from_slice(name.as_bytes());
            data.push(0);
        }
        let total = data.len() as u64;
        if total == 0 {
            return_value(state, 0);
            return;
        }
        if size == 0 {
            return_value(state, total);
            return;
        }
        if size < total {
            return_error(state, ERANGE);
            return;
        }
        if buf_addr == 0 {
            return_error(state, EFAULT);
            return;
        }
        match write_bytes(self, buf_addr, &data) {
            Ok(()) => return_value(state, total),
            Err(e) => return_error(state, e),
        }
    }

    /// `getxattr(234)` / `fgetxattr(235)`.
    pub(crate) fn sys_getxattr(&mut self, state: &mut GuestState, fd_variant: bool) {
        let (options, position) = (state.x[5] as i32, state.x[4] as u32);
        let name_addr = state.x[1];
        if fd_variant {
            let fd = state.x[0] as i32;
            if let Err(e) = self.validate_fd_xattr_options(options, FD_GET_OPTIONS) {
                return_error(state, e);
                return;
            }
            // file_vnode lookup happens before copyinstr(name) in XNU.
            if let Err(e) = self.xattr_fd_target(fd) {
                return_error(state, e);
                return;
            }
            let name = match read_xattr_name(self, name_addr) {
                Ok(n) => n,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            if macsandbox_vfs::xattr::protected_xattr_name(&name) {
                return_error(state, EPERM);
                return;
            }
            if let Err(e) = self.validate_xattr_common(&name, position, false, options) {
                return_error(state, e);
                return;
            }
            let result = match self.vfs.as_ref() {
                Some(vfs) => vfs.getxattr_fd(fd, &name),
                None => Err(macsandbox_vfs::VfsError::new(ENOENT)),
            };
            match result {
                Ok(value) => self.deliver_xattr_value(state, &value),
                Err(e) => return_error(state, e.errno()),
            }
            return;
        }
        if let Err(e) = self.validate_path_xattr_options(options, PATH_GET_OPTIONS) {
            return_error(state, e);
            return;
        }
        let path = match self.read_guest_path(state.x[0]) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let follow = options & vabi::XATTR_NOFOLLOW == 0;
        let nofollow_any = options & vabi::XATTR_NOFOLLOW_ANY != 0;
        if let Err(e) = self.xattr_path_target(&path, follow, nofollow_any) {
            return_error(state, e);
            return;
        }
        let name = match read_xattr_name(self, name_addr) {
            Ok(n) => n,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if macsandbox_vfs::xattr::protected_xattr_name(&name) {
            return_error(state, EPERM);
            return;
        }
        if let Err(e) = self.validate_xattr_common(&name, position, false, options) {
            return_error(state, e);
            return;
        }
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.getxattr_path(&path, &name, follow, nofollow_any),
            None => Err(macsandbox_vfs::VfsError::new(ENOENT)),
        };
        match result {
            Ok(value) => self.deliver_xattr_value(state, &value),
            Err(e) => return_error(state, e.errno()),
        }
    }

    /// `listxattr(240)` / `flistxattr(241)`.
    pub(crate) fn sys_listxattr_full(&mut self, state: &mut GuestState, fd_variant: bool) {
        let options = state.x[3] as i32;
        if fd_variant {
            let fd = state.x[0] as i32;
            if let Err(e) = self.validate_fd_xattr_options(options, FD_GET_OPTIONS) {
                return_error(state, e);
                return;
            }
            if let Err(e) = self.xattr_fd_target(fd) {
                return_error(state, e);
                return;
            }
            let result = match self.vfs.as_ref() {
                Some(vfs) => vfs.listxattr_fd(fd),
                None => Err(macsandbox_vfs::VfsError::new(EBADF)),
            };
            match result {
                Ok(names) => self.deliver_xattr_list(state, &names),
                Err(e) => return_error(state, e.errno()),
            }
            return;
        }
        if let Err(e) = self.validate_path_xattr_options(options, PATH_GET_OPTIONS) {
            return_error(state, e);
            return;
        }
        let path = match self.read_guest_path(state.x[0]) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let follow = options & vabi::XATTR_NOFOLLOW == 0;
        let nofollow_any = options & vabi::XATTR_NOFOLLOW_ANY != 0;
        if let Err(e) = self.xattr_path_target(&path, follow, nofollow_any) {
            return_error(state, e);
            return;
        }
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.listxattr_path(&path, follow, nofollow_any),
            None => Err(macsandbox_vfs::VfsError::new(ENOENT)),
        };
        match result {
            Ok(names) => self.deliver_xattr_list(state, &names),
            Err(e) => return_error(state, e.errno()),
        }
    }

    /// `setxattr(236)` / `fsetxattr(237)`.
    pub(crate) fn sys_setxattr(&mut self, state: &mut GuestState, fd_variant: bool) {
        let position = state.x[4] as u32;
        let options = state.x[5] as i32;
        let size_raw = state.x[3];
        let value = state.x[2];
        let name_addr = state.x[1];
        if fd_variant {
            let fd = state.x[0] as i32;
            if let Err(e) = self.validate_fd_xattr_options(options, FD_SET_OPTIONS) {
                return_error(state, e);
                return;
            }
            let name = match read_xattr_name(self, name_addr) {
                Ok(n) => n,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            if macsandbox_vfs::xattr::protected_xattr_name(&name) {
                return_error(state, EPERM);
                return;
            }
            if size_raw != 0 && value == 0 {
                return_error(state, EINVAL);
                return;
            }
            if size_raw > i32::MAX as u64 {
                return_error(state, E2BIG);
                return;
            }
            if let Err(e) = self.xattr_fd_target(fd) {
                return_error(state, e);
                return;
            }
            if let Err(e) = self.validate_xattr_common(&name, position, true, options) {
                return_error(state, e);
                return;
            }
            let data = if size_raw == 0 {
                Vec::new()
            } else {
                match read_bytes(self, value, size_raw as usize) {
                    Ok(b) => b,
                    Err(e) => {
                        return_error(state, e);
                        return;
                    }
                }
            };
            let result = match self.vfs.as_ref() {
                Some(vfs) => vfs.setxattr_fd(fd, &name, &data, options),
                None => Err(macsandbox_vfs::VfsError::new(EBADF)),
            };
            match result {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, e.errno()),
            }
            return;
        }
        if let Err(e) = self.validate_path_xattr_options(options, PATH_SET_OPTIONS) {
            return_error(state, e);
            return;
        }
        let name = match read_xattr_name(self, name_addr) {
            Ok(n) => n,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if macsandbox_vfs::xattr::protected_xattr_name(&name) {
            return_error(state, EPERM);
            return;
        }
        if size_raw != 0 && value == 0 {
            return_error(state, EINVAL);
            return;
        }
        if size_raw > i32::MAX as u64 {
            return_error(state, E2BIG);
            return;
        }
        let path = match self.read_guest_path(state.x[0]) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let follow = options & vabi::XATTR_NOFOLLOW == 0;
        let nofollow_any = options & vabi::XATTR_NOFOLLOW_ANY != 0;
        if let Err(e) = self.xattr_path_target(&path, follow, nofollow_any) {
            return_error(state, e);
            return;
        }
        if let Err(e) = self.validate_xattr_common(&name, position, true, options) {
            return_error(state, e);
            return;
        }
        let data = if size_raw == 0 {
            Vec::new()
        } else {
            match read_bytes(self, value, size_raw as usize) {
                Ok(b) => b,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            }
        };
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.setxattr_path(&path, &name, &data, options, follow, nofollow_any),
            None => Err(macsandbox_vfs::VfsError::new(ENOENT)),
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e.errno()),
        }
    }

    /// `removexattr(238)` / `fremovexattr(239)`.
    pub(crate) fn sys_removexattr(&mut self, state: &mut GuestState, fd_variant: bool) {
        let options = state.x[2] as i32;
        let name_addr = state.x[1];
        if fd_variant {
            let fd = state.x[0] as i32;
            if let Err(e) = self.validate_fd_xattr_options(options, FD_REMOVE_OPTIONS) {
                return_error(state, e);
                return;
            }
            let name = match read_xattr_name(self, name_addr) {
                Ok(n) => n,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            if macsandbox_vfs::xattr::protected_xattr_name(&name) {
                return_error(state, EPERM);
                return;
            }
            if let Err(e) = self.xattr_fd_target(fd) {
                return_error(state, e);
                return;
            }
            if let Err(e) = self.validate_xattr_common(&name, 0, false, options) {
                return_error(state, e);
                return;
            }
            let result = match self.vfs.as_ref() {
                Some(vfs) => vfs.removexattr_fd(fd, &name),
                None => Err(macsandbox_vfs::VfsError::new(EBADF)),
            };
            match result {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, e.errno()),
            }
            return;
        }
        if let Err(e) = self.validate_path_xattr_options(options, PATH_REMOVE_OPTIONS) {
            return_error(state, e);
            return;
        }
        let name = match read_xattr_name(self, name_addr) {
            Ok(n) => n,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if macsandbox_vfs::xattr::protected_xattr_name(&name) {
            return_error(state, EPERM);
            return;
        }
        let path = match self.read_guest_path(state.x[0]) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let follow = options & vabi::XATTR_NOFOLLOW == 0;
        let nofollow_any = options & vabi::XATTR_NOFOLLOW_ANY != 0;
        if let Err(e) = self.xattr_path_target(&path, follow, nofollow_any) {
            return_error(state, e);
            return;
        }
        if let Err(e) = self.validate_xattr_common(&name, 0, false, options) {
            return_error(state, e);
            return;
        }
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.removexattr_path(&path, &name, follow, nofollow_any),
            None => Err(macsandbox_vfs::VfsError::new(ENOENT)),
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e.errno()),
        }
    }
}
