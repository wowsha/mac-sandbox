//! Extended-attribute target checks for the read-only VFS.
//!
//! Files on the synthetic tree carry no extended attributes, so reads report
//! `ENOATTR` (or an empty list) and mutations are refused with `EROFS`.
//! Target-kind checks mirror XNU's `XATTR_VNODE_SUPPORTED` rule: character
//! devices (`/dev/*`) return `EPERM`, while regular files, directories,
//! symlinks and synthetic pipes are valid targets.

use crate::abi::*;
use crate::{Kind, Vfs, VfsError};

fn err(errno: u64) -> VfsError {
    VfsError::new(errno)
}

impl Vfs {
    fn xattr_overlay_path(
        &self,
        path: &str,
        follow_final: bool,
        no_follow_any: bool,
    ) -> Result<Option<String>, VfsError> {
        if path.is_empty() {
            return Err(err(ENOENT));
        }
        let base = Self::split_guest(&self.cwd);
        let resolved = self.resolve(&base, path, follow_final, no_follow_any)?;
        match resolved {
            crate::Resolved::Dev { .. } => Err(err(EPERM)),
            crate::Resolved::Socket { .. } => Err(err(EPERM)),
            crate::Resolved::Host {
                guest,
                overlay: true,
                ..
            } => Ok(Some(guest)),
            _ => Ok(None),
        }
    }

    fn xattr_overlay_fd(&self, fd: i32) -> Result<Option<String>, VfsError> {
        self.xattr_check_fd(fd)?;
        let file = self.file_of(fd)?;
        let of = file.borrow();
        match &of.kind {
            Kind::File(_) | Kind::Dir(_) if of.writable => Ok(Some(of.guest_path.clone())),
            _ => Ok(None),
        }
    }

    /// Resolves a path for an xattr syscall and rejects unsupported vnode
    /// types.  `follow_final` is false for `XATTR_NOFOLLOW`.
    pub fn xattr_check_path(
        &self,
        path: &str,
        follow_final: bool,
        no_follow_any: bool,
    ) -> Result<(), VfsError> {
        if path.is_empty() {
            return Err(err(ENOENT));
        }
        let base = Self::split_guest(&self.cwd);
        let resolved = self.resolve(&base, path, follow_final, no_follow_any)?;
        match resolved {
            crate::Resolved::Dev { .. } => Err(err(EPERM)),
            crate::Resolved::Socket { .. } => Err(err(EPERM)),
            _ => Ok(()),
        }
    }

    /// Resolves a descriptor for an xattr syscall.
    pub fn xattr_check_fd(&self, fd: i32) -> Result<(), VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        match &of.kind {
            Kind::Pipe { .. } | Kind::BrokerPipe { .. } | Kind::Socket(_) => Err(err(EINVAL)),
            Kind::Dev(_) | Kind::Stdio(_) => Err(err(EPERM)),
            Kind::File(_)
            | Kind::Dir(_)
            | Kind::Virtual(_)
            | Kind::Shm { .. }
            | Kind::BrokerShm { .. } => Ok(()),
        }
    }

    /// Names of extended attributes on `fd`'s object.
    pub fn listxattr_fd(&self, fd: i32) -> Result<Vec<String>, VfsError> {
        match self.xattr_overlay_fd(fd)? {
            Some(guest) => self.overlay_xattr_list(&guest),
            None => Ok(Vec::new()),
        }
    }

    /// Names of extended attributes on `path`.
    pub fn listxattr_path(
        &self,
        path: &str,
        follow_final: bool,
        no_follow_any: bool,
    ) -> Result<Vec<String>, VfsError> {
        match self.xattr_overlay_path(path, follow_final, no_follow_any)? {
            Some(guest) => self.overlay_xattr_list(&guest),
            None => Ok(Vec::new()),
        }
    }

    /// Looks up one xattr on `path`.
    pub fn getxattr_path(
        &self,
        path: &str,
        name: &str,
        follow_final: bool,
        no_follow_any: bool,
    ) -> Result<Vec<u8>, VfsError> {
        let target = self.xattr_overlay_path(path, follow_final, no_follow_any)?;
        if !valid_xattr_name(name) {
            return Err(err(EINVAL));
        }
        match target {
            Some(guest) => self
                .overlay_xattr_get(&guest, name)?
                .ok_or_else(|| err(ENOATTR)),
            None => Err(err(ENOATTR)),
        }
    }

    /// Looks up one xattr on `fd`.
    pub fn getxattr_fd(&self, fd: i32, name: &str) -> Result<Vec<u8>, VfsError> {
        let target = self.xattr_overlay_fd(fd)?;
        if !valid_xattr_name(name) {
            return Err(err(EINVAL));
        }
        match target {
            Some(guest) => self
                .overlay_xattr_get(&guest, name)?
                .ok_or_else(|| err(ENOATTR)),
            None => Err(err(ENOATTR)),
        }
    }

    /// Sets one xattr on `path` (writable Data overlay only).
    pub fn setxattr_path(
        &self,
        path: &str,
        name: &str,
        value: &[u8],
        options: i32,
        follow_final: bool,
        no_follow_any: bool,
    ) -> Result<(), VfsError> {
        let target = self.xattr_overlay_path(path, follow_final, no_follow_any)?;
        if !valid_xattr_name(name) {
            return Err(err(EINVAL));
        }
        let Some(guest) = target else {
            return Err(err(EROFS));
        };
        self.overlay_xattr_set(&guest, name, value, options)
    }

    /// Sets one xattr on `fd` (writable Data overlay only).
    pub fn setxattr_fd(
        &self,
        fd: i32,
        name: &str,
        value: &[u8],
        options: i32,
    ) -> Result<(), VfsError> {
        let target = self.xattr_overlay_fd(fd)?;
        if !valid_xattr_name(name) {
            return Err(err(EINVAL));
        }
        let Some(guest) = target else {
            return Err(err(EROFS));
        };
        self.overlay_xattr_set(&guest, name, value, options)
    }

    /// Removes one xattr on `path`.
    pub fn removexattr_path(
        &self,
        path: &str,
        name: &str,
        follow_final: bool,
        no_follow_any: bool,
    ) -> Result<(), VfsError> {
        let target = self.xattr_overlay_path(path, follow_final, no_follow_any)?;
        if !valid_xattr_name(name) {
            return Err(err(EINVAL));
        }
        let Some(guest) = target else {
            return Err(err(EROFS));
        };
        self.overlay_xattr_remove(&guest, name)
    }

    /// Removes one xattr on `fd`.
    pub fn removexattr_fd(&self, fd: i32, name: &str) -> Result<(), VfsError> {
        let target = self.xattr_overlay_fd(fd)?;
        if !valid_xattr_name(name) {
            return Err(err(EINVAL));
        }
        let Some(guest) = target else {
            return Err(err(EROFS));
        };
        self.overlay_xattr_remove(&guest, name)
    }
}

/// Valid XATTR_MAXNAMELEN etc.
pub const FINDERINFO_NAME: &str = "com.apple.FinderInfo";
/// Resource fork attribute name (rejected position handling lives in kernel).
pub const RESOURCE_FORK_NAME: &str = "com.apple.ResourceFork";

/// Validates an extended attribute name: non-empty, at most
/// `XATTR_MAXNAMELEN` bytes, valid UTF-8 and no embedded NUL.
pub fn valid_xattr_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= XATTR_MAXNAMELEN
        && std::str::from_utf8(name.as_bytes()).is_ok()
        && !name.as_bytes().contains(&0)
}

/// True for Apple-protected system attributes (`com.apple.system.*`).
pub fn protected_xattr_name(name: &str) -> bool {
    name.starts_with("com.apple.system.")
}
