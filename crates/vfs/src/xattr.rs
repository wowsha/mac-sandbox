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
            _ => Ok(()),
        }
    }

    /// Resolves a descriptor for an xattr syscall.
    pub fn xattr_check_fd(&self, fd: i32) -> Result<(), VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        match &of.kind {
            Kind::Pipe { .. } | Kind::Socket(_) => Err(err(EINVAL)),
            Kind::Dev(_) => Err(err(EPERM)),
            Kind::File(_) | Kind::Dir(_) | Kind::Shm { .. } => Ok(()),
        }
    }

    /// Names of extended attributes on `fd`'s object (always empty on the
    /// read-only tree).  Validates the target kind first.
    pub fn listxattr_fd(&self, fd: i32) -> Result<Vec<String>, VfsError> {
        self.xattr_check_fd(fd)?;
        Ok(Vec::new())
    }

    /// Names of extended attributes on `path` (always empty).
    pub fn listxattr_path(
        &self,
        path: &str,
        follow_final: bool,
        no_follow_any: bool,
    ) -> Result<Vec<String>, VfsError> {
        self.xattr_check_path(path, follow_final, no_follow_any)?;
        Ok(Vec::new())
    }

    /// Looks up one xattr on `path` (always `ENOATTR` on success targets).
    pub fn getxattr_path(
        &self,
        path: &str,
        name: &str,
        follow_final: bool,
        no_follow_any: bool,
    ) -> Result<Vec<u8>, VfsError> {
        self.xattr_check_path(path, follow_final, no_follow_any)?;
        if !valid_xattr_name(name) {
            return Err(err(EINVAL));
        }
        Err(err(ENOATTR))
    }

    /// Looks up one xattr on `fd` (always `ENOATTR` on success targets).
    pub fn getxattr_fd(&self, fd: i32, name: &str) -> Result<Vec<u8>, VfsError> {
        self.xattr_check_fd(fd)?;
        if !valid_xattr_name(name) {
            return Err(err(EINVAL));
        }
        Err(err(ENOATTR))
    }
}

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
