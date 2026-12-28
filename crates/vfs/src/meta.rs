//! Read-only namespace mutation validation and object identity helpers.
//!
//! The host-backed tree and the synthetic `/dev` are strictly read-only, so
//! namespace and metadata mutations fail with `EROFS` once the path, type,
//! and flag checks that XNU performs before reaching the filesystem have
//! succeeded.  Keeping these checks here means `open`/`stat` paths stay
//! untouched and errno ordering matches Darwin (e.g. `ENOENT`, `ENOTDIR`,
//! `EEXIST`, `EXDEV`, `ENOTEMPTY`, `EBUSY`, `EINVAL` before `EROFS`).

use crate::{CreationMeta, HostKind, MAXPATHLEN, Resolved, Vfs, VfsError, abi::*};

fn err(errno: u64) -> VfsError {
    VfsError::new(errno)
}

/// Coarse object kind exposed to syscall handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjKind {
    File,
    Dir,
    Symlink,
    Other,
    Dev,
    DevDir,
}

impl ObjKind {
    pub fn is_dir(self) -> bool {
        matches!(self, ObjKind::Dir | ObjKind::DevDir)
    }
}

/// Resolved path identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathObject {
    pub kind: ObjKind,
    pub guest_path: String,
}

/// Kind of an open descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdKind {
    File,
    Dir,
    Dev,
    Pipe,
}

struct CreateLookup {
    parent_guest: String,
    parent_is_dev: bool,
    trailing_slash: bool,
    leaf: String,
    existing: Option<(ObjKind, String)>,
}

impl Vfs {
    fn kind_of_resolved(&self, r: &Resolved) -> ObjKind {
        match r {
            Resolved::Host { kind, .. } => match kind {
                HostKind::File => ObjKind::File,
                HostKind::Dir => ObjKind::Dir,
                HostKind::Symlink => ObjKind::Symlink,
                HostKind::Other => ObjKind::Other,
            },
            Resolved::Dev { .. } | Resolved::DevPts { .. } => ObjKind::Dev,
            Resolved::DevDir { .. } | Resolved::DevFdDir { .. } | Resolved::DevPtsDir { .. } => {
                ObjKind::DevDir
            }
            Resolved::DevFd { fd, .. } => {
                if *fd < 3 {
                    ObjKind::Dev
                } else {
                    match self.fd_kind(*fd) {
                        Ok(FdKind::Dir) => ObjKind::Dir,
                        Ok(FdKind::File | FdKind::Pipe) => ObjKind::File,
                        Ok(FdKind::Dev) | Err(_) => ObjKind::Dev,
                    }
                }
            }
            Resolved::DevSymlink { .. } => ObjKind::Symlink,
            Resolved::VirtualFile { .. } => ObjKind::File,
            Resolved::VirtualDir { .. } => ObjKind::Dir,
            Resolved::Socket { .. } => ObjKind::Other,
        }
    }

    fn mount_id(guest: &str) -> u8 {
        if guest == "/dev" || guest.starts_with("/dev/") {
            1
        } else {
            0
        }
    }

    /// Returns kind + canonical guest path for `path` relative to `dirfd`.
    pub fn path_object(
        &self,
        dirfd: i32,
        path: &str,
        follow_final: bool,
        no_follow_any: bool,
    ) -> Result<PathObject, VfsError> {
        let base = self.base_from_dirfd(dirfd, path)?;
        let resolved = self.resolve(&base, path, follow_final, no_follow_any)?;
        Ok(PathObject {
            kind: self.kind_of_resolved(&resolved),
            guest_path: crate::resolved_guest(&resolved).to_string(),
        })
    }

    /// Kind of an open descriptor (`EBADF` when not open).
    pub fn fd_kind(&self, fd: i32) -> Result<FdKind, VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        Ok(match &of.kind {
            crate::Kind::File(_) | crate::Kind::Virtual(_) => FdKind::File,
            crate::Kind::Dir(_) => FdKind::Dir,
            crate::Kind::Dev(_) | crate::Kind::Stdio(_) | crate::Kind::Socket(_) => FdKind::Dev,
            crate::Kind::Pipe { .. } | crate::Kind::BrokerPipe { .. } => FdKind::Pipe,
            crate::Kind::Shm { .. } | crate::Kind::BrokerShm { .. } => FdKind::File,
        })
    }

    fn lookup_create(
        &self,
        base: &[String],
        path: &str,
        no_follow_any: bool,
    ) -> Result<CreateLookup, VfsError> {
        if path.is_empty() {
            return Err(err(ENOENT));
        }
        if path.as_bytes().contains(&0) {
            return Err(err(EINVAL));
        }
        if path.len() >= MAXPATHLEN {
            return Err(err(ENAMETOOLONG));
        }
        let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if comps.is_empty() {
            return Err(err(EEXIST));
        }
        let trailing_slash = path.len() > 1 && path.ends_with('/');
        let leaf = comps[comps.len() - 1].to_string();
        if leaf == "." || leaf == ".." {
            return Err(err(EEXIST));
        }
        Self::validate_component(&leaf)?;
        let parent_comps = &comps[..comps.len() - 1];
        let absolute = path.starts_with('/');
        let parent_path = if parent_comps.is_empty() {
            if absolute {
                "/".to_string()
            } else {
                ".".to_string()
            }
        } else {
            let joined = parent_comps.join("/");
            if absolute {
                format!("/{joined}")
            } else {
                joined
            }
        };
        let parent = self.resolve(base, &parent_path, true, no_follow_any)?;
        let (parent_guest, parent_is_dev, parent_host) = match parent {
            Resolved::Host {
                host,
                guest,
                kind: HostKind::Dir,
                ..
            } => (guest, false, Some(host)),
            Resolved::DevDir { guest } | Resolved::DevFdDir { guest } => (guest, true, None),
            Resolved::VirtualDir { guest } => (guest, false, None),
            _ => return Err(err(ENOTDIR)),
        };
        let mut existing = None;
        if let Some(host_dir) = parent_host {
            if parent_guest == "/" && leaf == "dev" {
                existing = Some((ObjKind::DevDir, "/dev".to_string()));
            } else {
                let child_guest = crate::join_guest(&parent_guest, &leaf);
                if self.socket_nodes.borrow().contains_key(&child_guest) {
                    existing = Some((ObjKind::Other, child_guest));
                } else {
                    let child_host = host_dir.join(&leaf);
                    match std::fs::symlink_metadata(&child_host) {
                        Ok(meta) => {
                            let kind = match crate::host_kind(&meta) {
                                HostKind::File => ObjKind::File,
                                HostKind::Dir => ObjKind::Dir,
                                HostKind::Symlink => ObjKind::Symlink,
                                HostKind::Other => ObjKind::Other,
                            };
                            existing = Some((kind, child_guest));
                        }
                        Err(e) => {
                            if e.kind() != std::io::ErrorKind::NotFound {
                                return Err(crate::io_err(e));
                            }
                        }
                    }
                }
            }
        } else if parent_is_dev && let Some(dev) = crate::DevKind::from_name(&leaf) {
            let _ = dev;
            existing = Some((ObjKind::Dev, crate::join_guest(&parent_guest, &leaf)));
        }
        Ok(CreateLookup {
            parent_guest,
            parent_is_dev,
            trailing_slash,
            leaf,
            existing,
        })
    }

    fn host_dir_is_empty(&self, guest: &str) -> Result<bool, VfsError> {
        let comps = Self::split_guest(guest);
        for (host, _) in self.host_candidates_for(&comps) {
            match std::fs::read_dir(host) {
                Ok(mut rd) => {
                    if rd.next().is_some() {
                        return Ok(false);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(crate::io_err(e)),
            }
        }
        Ok(true)
    }

    fn is_mount_root(guest: &str) -> bool {
        matches!(
            guest,
            "/"
                | "/dev"
                | "/private"
                | "/private/var"
                | "/private/etc"
                | "/private/tmp"
                | "/System/Volumes"
                | "/System/Volumes/Data"
                | "/Applications"
                | "/Library"
                | "/Users"
                | "/cores"
                | "/mnt"
                | "/opt"
                | "/usr/local"
        )
    }

    /// Validates `rename`/`renameat`/`renameatx_np`.  On the read-only
    /// volume successful validation yields `EROFS`; renaming an object onto
    /// itself in the same directory is a Darwin no-op (`0`).
    pub fn meta_rename(
        &self,
        fromfd: i32,
        from: &str,
        tofd: i32,
        to: &str,
        flags: u32,
    ) -> Result<(), VfsError> {
        if flags
            & !(RENAME_SECLUDE
                | RENAME_SWAP
                | RENAME_EXCL
                | RENAME_NOFOLLOW_ANY
                | RENAME_RESOLVE_BENEATH)
            != 0
        {
            return Err(err(EINVAL));
        }
        if flags & RENAME_EXCL != 0 && flags & RENAME_SWAP != 0 {
            return Err(err(EINVAL));
        }
        if flags & RENAME_RESOLVE_BENEATH != 0 {
            return Err(err(ENOTSUP));
        }
        let no_follow_any = flags & RENAME_NOFOLLOW_ANY != 0;
        if from.is_empty() || to.is_empty() {
            return Err(err(ENOENT));
        }
        // Reject "." / ".." as the last component of either operand.
        let is_dot = |p: &str| {
            matches!(
                p.rsplit('/').find(|s| !s.is_empty()).unwrap_or(""),
                "." | ".."
            )
        };
        if is_dot(from) || is_dot(to) {
            return Err(err(EBUSY));
        }
        let from_base = self.base_from_dirfd(fromfd, from)?;
        let src = self.resolve(&from_base, from, false, no_follow_any)?;
        let src_kind = self.kind_of_resolved(&src);
        let src_overlay = matches!(src, Resolved::Host { overlay: true, .. });
        let src_guest = crate::resolved_guest(&src).to_string();

        let to_base = self.base_from_dirfd(tofd, to)?;
        let dst_res = match self.resolve(&to_base, to, false, no_follow_any) {
            Ok(r) => Some(r),
            Err(e) if e.errno() == ENOENT => {
                // Distinguishes a missing parent from an absent destination
                // (both ENOENT, but validates the leaf/parent shape).
                let _ = self.lookup_create(&to_base, to, no_follow_any)?;
                None
            }
            Err(e) => return Err(e),
        };

        // RENAME_SWAP requires the target to exist.
        if dst_res.is_none() && flags & RENAME_SWAP != 0 {
            return Err(err(ENOENT));
        }

        if let Some(dst) = &dst_res {
            // RENAME_EXCL fails if the destination exists (case-sensitive).
            if flags & RENAME_EXCL != 0 {
                return Err(err(EEXIST));
            }
            let dst_kind = self.kind_of_resolved(dst);
            let dst_overlay = matches!(dst, Resolved::Host { overlay: true, .. });
            let dst_guest = crate::resolved_guest(dst).to_string();
            // Cross-mount rename.
            if Self::mount_id(&src_guest) != Self::mount_id(&dst_guest) {
                return Err(err(EXDEV));
            }
            // Same object/name: nothing to do (works even on a read-only
            // volume in XNU's VFS layer).
            if src_guest == dst_guest {
                return Ok(());
            }
            if Self::is_mount_root(&src_guest) || Self::is_mount_root(&dst_guest) {
                return Err(err(EBUSY));
            }
            if src_kind.is_dir() && !dst_kind.is_dir() {
                return Err(err(ENOTDIR));
            }
            if !src_kind.is_dir() && dst_kind.is_dir() {
                return Err(err(EISDIR));
            }
            if src_kind.is_dir() && dst_guest.starts_with(&format!("{src_guest}/")) {
                return Err(err(EINVAL));
            }
            if dst_kind == ObjKind::Dir && !self.host_dir_is_empty(&dst_guest)? {
                return Err(err(ENOTEMPTY));
            }
            if dst_kind == ObjKind::DevDir {
                return Err(err(ENOTEMPTY));
            }
            if src_overlay && dst_overlay {
                return self.rename(fromfd, from, tofd, to, flags as i32);
            }
            return Err(err(EROFS));
        }

        // Destination does not exist: validate the destination parent.
        let lk = self.lookup_create(&to_base, to, no_follow_any)?;
        let dst_mount = if lk.parent_is_dev { 1 } else { 0 };
        if Self::mount_id(&src_guest) != dst_mount {
            return Err(err(EXDEV));
        }
        if Self::is_mount_root(&src_guest) {
            return Err(err(EBUSY));
        }
        if lk.trailing_slash && !src_kind.is_dir() {
            return Err(err(ENOTDIR));
        }
        let dst_guest = crate::join_guest(&lk.parent_guest, &lk.leaf);
        if src_kind.is_dir() && dst_guest.starts_with(&format!("{src_guest}/")) {
            return Err(err(EINVAL));
        }
        let dst_is_data = self.data_target_for_base(&to_base, to)?.is_some();
        if src_overlay && dst_is_data {
            return self.rename(fromfd, from, tofd, to, flags as i32);
        }
        Err(err(EROFS))
    }

    /// Validates `link`/`linkat` and reports `EROFS` for a valid creation.
    pub fn meta_link(
        &self,
        oldfd: i32,
        old: &str,
        newfd: i32,
        new: &str,
        follow_source: bool,
        no_follow_any: bool,
    ) -> Result<(), VfsError> {
        if old.is_empty() || new.is_empty() {
            return Err(err(ENOENT));
        }
        let old_base = self.base_from_dirfd(oldfd, old)?;
        let src = self.resolve(&old_base, old, follow_source, no_follow_any)?;
        let src_kind = self.kind_of_resolved(&src);
        let src_overlay = matches!(src, Resolved::Host { overlay: true, .. });
        let src_guest = crate::resolved_guest(&src).to_string();
        if src_kind.is_dir() {
            return Err(err(EPERM));
        }
        let new_base = self.base_from_dirfd(newfd, new)?;
        let lk = self.lookup_create(&new_base, new, no_follow_any)?;
        if lk.existing.is_some() {
            return Err(err(EEXIST));
        }
        let dst_mount = if lk.parent_is_dev { 1 } else { 0 };
        if Self::mount_id(&src_guest) != dst_mount {
            return Err(err(EXDEV));
        }
        let dst_is_data = self.data_target_for_base(&new_base, new)?.is_some();
        if src_overlay && dst_is_data {
            return self.link(oldfd, old, newfd, new, follow_source, no_follow_any);
        }
        Err(err(EROFS))
    }

    /// Validates `symlink`/`symlinkat` and creates it in the writable Data
    /// overlay when the link path is there; `EROFS` otherwise.
    pub fn meta_symlink(&self, target: &str, dirfd: i32, linkpath: &str) -> Result<(), VfsError> {
        self.meta_symlink_with_owner(target, dirfd, linkpath, None)
    }

    /// `symlink` variant recording the creator's guest ownership.
    pub fn meta_symlink_with_owner(
        &self,
        target: &str,
        dirfd: i32,
        linkpath: &str,
        owner: Option<(u32, u32)>,
    ) -> Result<(), VfsError> {
        if target.is_empty() || target.len() >= MAXPATHLEN {
            return Err(err(ENOENT));
        }
        if linkpath.is_empty() {
            return Err(err(ENOENT));
        }
        let base = self.base_from_dirfd(dirfd, linkpath)?;
        if self.data_target_for_base(&base, linkpath)?.is_some() {
            return self.symlink_with_owner(target, dirfd, linkpath, owner);
        }
        let lk = self.lookup_create(&base, linkpath, false)?;
        if lk.existing.is_some() {
            return Err(err(EEXIST));
        }
        Err(err(EROFS))
    }

    /// Validates `mkdir`/`mkdirat`.
    pub fn meta_mkdir(&self, dirfd: i32, path: &str) -> Result<(), VfsError> {
        self.meta_mkdir_with_create(dirfd, path, None)
    }

    /// `mkdir` with overlay creation metadata (mode after umask, owner).
    pub fn meta_mkdir_with_create(
        &self,
        dirfd: i32,
        path: &str,
        creation: Option<CreationMeta>,
    ) -> Result<(), VfsError> {
        if path.is_empty() {
            return Err(err(ENOENT));
        }
        let base = self.base_from_dirfd(dirfd, path)?;
        // Existing paths (including Data-root directories such as `/private`,
        // `/tmp`, `/var`) report EEXIST before the read-only/new-target checks
        // so `mkdir -p` can walk through them.
        match self.resolve(&base, path, false, false) {
            Ok(_) => return Err(err(EEXIST)),
            Err(e) if e.errno() == ENOENT => {}
            Err(e) => return Err(e),
        }
        if self.data_target_for_base(&base, path)?.is_some() {
            return match creation {
                Some(c) => self.mkdir_with_create(dirfd, path, c),
                None => self.mkdir(dirfd, path),
            };
        }
        let lk = self.lookup_create(&base, path, false)?;
        if lk.existing.is_some() {
            return Err(err(EEXIST));
        }
        Err(err(EROFS))
    }

    /// Validates `mkfifo`/`mkfifoat`.
    pub fn meta_mkfifo(&self, dirfd: i32, path: &str) -> Result<(), VfsError> {
        if path.is_empty() {
            return Err(err(ENOENT));
        }
        let base = self.base_from_dirfd(dirfd, path)?;
        let lk = self.lookup_create(&base, path, false)?;
        if lk.trailing_slash {
            return Err(err(ENOENT));
        }
        if lk.existing.is_some() {
            return Err(err(EEXIST));
        }
        Err(err(EROFS))
    }

    /// Validates non-FIFO `mknod`/`mknodat` path/mode.  The caller handles
    /// the privilege check; invalid file types return `EINVAL`.
    pub fn meta_mknod(&self, dirfd: i32, path: &str, mode: i32) -> Result<(), VfsError> {
        if path.is_empty() {
            return Err(err(ENOENT));
        }
        let ftype = (mode as u16) & S_IFMT;
        let base = self.base_from_dirfd(dirfd, path)?;
        let lk = self.lookup_create(&base, path, false)?;
        if lk.existing.is_some() {
            return Err(err(EEXIST));
        }
        match ftype {
            S_IFCHR | S_IFBLK => Err(err(EROFS)),
            _ => Err(err(EINVAL)),
        }
    }

    /// Validates `unlink`/`unlinkat` (not `AT_REMOVEDIR`).
    pub fn meta_unlink(&self, dirfd: i32, path: &str, no_follow_any: bool) -> Result<(), VfsError> {
        if path.is_empty() {
            return Err(err(ENOENT));
        }
        let last = path.rsplit('/').find(|s| !s.is_empty()).unwrap_or("");
        if last == "." || last == ".." {
            return Err(err(EPERM));
        }
        let base = self.base_from_dirfd(dirfd, path)?;
        let target = self.resolve(&base, path, false, no_follow_any)?;
        let kind = self.kind_of_resolved(&target);
        let target_overlay = matches!(target, Resolved::Host { overlay: true, .. });
        let guest = crate::resolved_guest(&target).to_string();
        if Self::is_mount_root(&guest) {
            return Err(err(EBUSY));
        }
        if kind.is_dir() {
            return Err(err(EPERM));
        }
        if kind == ObjKind::Dev {
            return Err(err(EPERM));
        }
        if path.len() > 1 && path.ends_with('/') {
            return Err(err(ENOTDIR));
        }
        if matches!(target, Resolved::Socket { .. }) {
            return self.unlink(dirfd, path, false);
        }
        if target_overlay {
            return self.unlink(dirfd, path, false);
        }
        Err(err(EROFS))
    }

    /// Validates `rmdir` (and `unlinkat(..., AT_REMOVEDIR)`).
    pub fn meta_rmdir(&self, dirfd: i32, path: &str) -> Result<(), VfsError> {
        if path.is_empty() {
            return Err(err(ENOENT));
        }
        let last = path.rsplit('/').find(|s| !s.is_empty()).unwrap_or("");
        if last == "." || last == ".." {
            return Err(err(EINVAL));
        }
        let base = self.base_from_dirfd(dirfd, path)?;
        let target = self.resolve(&base, path, false, false)?;
        let kind = self.kind_of_resolved(&target);
        let target_overlay = matches!(target, Resolved::Host { overlay: true, .. });
        let guest = crate::resolved_guest(&target).to_string();
        if Self::is_mount_root(&guest) {
            return Err(err(EBUSY));
        }
        if !kind.is_dir() {
            return Err(err(ENOTDIR));
        }
        if kind == ObjKind::DevDir {
            return Err(err(EROFS));
        }
        if !self.host_dir_is_empty(&guest)? {
            return Err(err(ENOTEMPTY));
        }
        if target_overlay {
            return self.unlink(dirfd, path, true);
        }
        Err(err(EROFS))
    }

    /// Validates `truncate(path, length)`; non-dir existing overlay objects
    /// are truncated and read-only tree objects return `EROFS`.
    pub fn meta_truncate_path(&self, path: &str, length: i64) -> Result<(), VfsError> {
        if length < 0 {
            return Err(err(EINVAL));
        }
        if path.is_empty() {
            return Err(err(ENOENT));
        }
        let base = Self::split_guest(&self.cwd);
        let target = self.resolve(&base, path, true, false)?;
        match self.kind_of_resolved(&target) {
            ObjKind::Dir | ObjKind::DevDir => Err(err(EISDIR)),
            ObjKind::Dev => Err(err(EINVAL)),
            _ => {
                if matches!(target, Resolved::Host { overlay: true, .. }) {
                    self.truncate_path(path, length)
                } else {
                    Err(err(EROFS))
                }
            }
        }
    }
}
