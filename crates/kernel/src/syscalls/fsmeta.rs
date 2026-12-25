//! Filesystem namespace/metadata syscall gaps: renames, links, permissions,
//! timestamps, truncate, pathconf, setattrlist, copyfile/clonefile, and the
//! legacy/deprecated FS calls.
//!
//! The VFS is read-only, so after validating paths, flags, structures and
//! privilege (in Darwin's order) mutating calls report `EROFS`.

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi as vabi;
use macsandbox_vfs::meta::{FdKind, ObjKind};
use macsandbox_vfs::{ROOT_DEV, VfsError};

use super::attrlist as attr;
use super::fsutil::*;
use super::{TrapKind, return_error, return_value};
use crate::Kernel;
use crate::SyscallOutcome;
use crate::abi::*;
use crate::limits::{RLIM_INFINITY, RLIMIT_FSIZE};

const AT_FDCWD: i32 = vabi::AT_FDCWD;
const S_IFMT: u16 = vabi::S_IFMT;
const S_IFIFO: u16 = vabi::S_IFIFO;
const AT_SYMLINK_NOFOLLOW_I: i32 = vabi::AT_SYMLINK_NOFOLLOW;
const AT_SYMLINK_NOFOLLOW_ANY_I: i32 = vabi::AT_SYMLINK_NOFOLLOW_ANY;
const AT_RESOLVE_BENEATH_I: i32 = vabi::AT_RESOLVE_BENEATH;
const AT_EACCESS_I: i32 = vabi::AT_EACCESS;
const AT_SYMLINK_FOLLOW_I: i32 = vabi::AT_SYMLINK_FOLLOW;
const AT_REMOVEDIR_I: i32 = vabi::AT_REMOVEDIR;

const FSOPT_NOFOLLOW_U: u64 = attr::FSOPT_NOFOLLOW;
const FSOPT_NOFOLLOW_ANY_U: u64 = attr::FSOPT_NOFOLLOW_ANY;
const FSOPT_RESOLVE_BENEATH_U: u64 = 0x1000;
const FSOPT_NOINMEMUPDATE_U: u64 = 0x2;
const FSOPT_UTIMES_NULL_U: u64 = 0x400;

const ATTR_CMN_SETMASK: u32 = 0x51C7_FF00;
const ATTR_CMN_VOLSETMASK: u32 = 0x0000_6700;
const ATTR_VOL_SETMASK: u32 = 0x8000_2000;
const ATTR_FILE_SETMASK: u32 = 0x0000_0020;

const ATTR_VOL_INFO_U: u32 = attr::ATTR_VOL_INFO;
const ATTR_VOL_NAME_U: u32 = attr::ATTR_VOL_NAME;

fn vfs_err(e: VfsError) -> u64 {
    e.errno()
}

fn flag_i(x: u64) -> i32 {
    x as i32
}

impl Kernel {
    fn read_path_pair(&self, a: u64, b: u64) -> Result<(String, String), u64> {
        let first = self.read_guest_path(a)?;
        let second = self.read_guest_path(b)?;
        Ok((first, second))
    }

    fn check_owner_change(&self, uid: u32, gid: u32) -> Result<(), u64> {
        let no_uid = uid == u32::MAX;
        let no_gid = gid == u32::MAX;
        if self.euid == 0 {
            return Ok(());
        }
        if !no_uid && uid != self.uid {
            return Err(EPERM);
        }
        if !no_gid && gid != self.gid {
            return Err(EPERM);
        }
        Ok(())
    }

    fn fd_meta_check(&self, fd: i32, allow_console: bool) -> Result<Option<FdKind>, u64> {
        if fd < 0 {
            return Err(EBADF);
        }
        if fd < 3 {
            return if allow_console { Ok(None) } else { Err(EBADF) };
        }
        let Some(vfs) = self.vfs.as_ref() else {
            return Err(EBADF);
        };
        if !vfs.is_open(fd) {
            return Err(EBADF);
        }
        let kind = vfs.fd_kind(fd).map_err(vfs_err)?;
        if kind == FdKind::Pipe {
            return Err(EINVAL);
        }
        Ok(Some(kind))
    }

    /// Early dispatcher for all newly implemented filesystem syscalls.
    pub(crate) fn dispatch_fs_extra(
        &mut self,
        number: u16,
        state: &mut GuestState,
    ) -> Option<SyscallOutcome> {
        if let Some(outcome) = self.dispatch_itimer(number, state) {
            return Some(outcome);
        }
        match number {
            SYS_FCNTL | SYS_FCNTL_NOCANCEL => {
                self.sys_fcntl_full(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_FLOCK => {
                self.sys_flock(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_STATFS | SYS_STATFS64 => {
                self.sys_statfs(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_FSTATFS | SYS_FSTATFS64 => {
                self.sys_fstatfs(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_GETFSSTAT | SYS_GETFSSTAT64 => {
                self.sys_getfsstat(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_MOUNT => {
                self.sys_mount(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_UNMOUNT => {
                self.sys_unmount(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_FUNMOUNT => {
                self.sys_funmount(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_GETXATTR => {
                self.sys_getxattr(state, false);
                Some(SyscallOutcome::Continue)
            }
            SYS_FGETXATTR => {
                self.sys_getxattr(state, true);
                Some(SyscallOutcome::Continue)
            }
            SYS_SETXATTR => {
                self.sys_setxattr(state, false);
                Some(SyscallOutcome::Continue)
            }
            SYS_FSETXATTR => {
                self.sys_setxattr(state, true);
                Some(SyscallOutcome::Continue)
            }
            SYS_REMOVEXATTR => {
                self.sys_removexattr(state, false);
                Some(SyscallOutcome::Continue)
            }
            SYS_FREMOVEXATTR => {
                self.sys_removexattr(state, true);
                Some(SyscallOutcome::Continue)
            }
            SYS_LISTXATTR => {
                self.sys_listxattr_full(state, false);
                Some(SyscallOutcome::Continue)
            }
            SYS_FLISTXATTR => {
                self.sys_listxattr_full(state, true);
                Some(SyscallOutcome::Continue)
            }
            SYS_RENAME => {
                self.sys_rename_full(state, AT_FDCWD, AT_FDCWD, state.x[0], state.x[1], 0);
                Some(SyscallOutcome::Continue)
            }
            SYS_RENAMEAT => {
                let fromfd = state.x[0] as i32;
                let tofd = state.x[2] as i32;
                let (from, to) = (state.x[1], state.x[3]);
                self.sys_rename_full(state, fromfd, tofd, from, to, 0);
                Some(SyscallOutcome::Continue)
            }
            SYS_RENAMEATX_NP => {
                let fromfd = state.x[0] as i32;
                let tofd = state.x[2] as i32;
                let (from, to) = (state.x[1], state.x[3]);
                let flags = state.x[4] as u32;
                self.sys_rename_full(state, fromfd, tofd, from, to, flags);
                Some(SyscallOutcome::Continue)
            }
            SYS_LINK | SYS_LINKAT => {
                self.sys_link(state, number);
                Some(SyscallOutcome::Continue)
            }
            SYS_SYMLINK | SYS_SYMLINKAT => {
                self.sys_symlink(state, number);
                Some(SyscallOutcome::Continue)
            }
            SYS_MKDIR | SYS_MKDIRAT => {
                self.sys_fsmeta_mkdir(state, number);
                Some(SyscallOutcome::Continue)
            }
            SYS_RMDIR => {
                let path = match self.read_guest_path(state.x[0]) {
                    Ok(p) => p,
                    Err(e) => {
                        return_error(state, e);
                        return Some(SyscallOutcome::Continue);
                    }
                };
                let res = match self.vfs.as_mut() {
                    Some(vfs) => vfs.meta_rmdir(AT_FDCWD, &path),
                    None => Err(VfsError::new(ENOENT)),
                };
                match res {
                    Ok(()) => return_value(state, 0),
                    Err(e) => return_error(state, vfs_err(e)),
                }
                Some(SyscallOutcome::Continue)
            }
            SYS_UNLINK | SYS_UNLINKAT => {
                self.sys_fsmeta_unlink(state, number);
                Some(SyscallOutcome::Continue)
            }
            SYS_MKFIFO | SYS_MKFIFOAT => {
                self.sys_mkfifo(state, number);
                Some(SyscallOutcome::Continue)
            }
            SYS_MKNOD | SYS_MKNODAT => {
                self.sys_mknod(state, number);
                Some(SyscallOutcome::Continue)
            }
            SYS_CHMOD => {
                let (dirfd, path_addr, mode, flags, follow) =
                    (AT_FDCWD, state.x[0], state.x[1], 0, true);
                self.sys_chmod(state, dirfd, path_addr, mode, flags, follow);
                Some(SyscallOutcome::Continue)
            }
            SYS_FCHMODAT => {
                let dirfd = state.x[0] as i32;
                let path_addr = state.x[1];
                let mode = state.x[2];
                let flags = flag_i(state.x[3]);
                let follow = flags & (AT_SYMLINK_NOFOLLOW_I | AT_SYMLINK_NOFOLLOW_ANY_I) == 0;
                self.sys_chmod(state, dirfd, path_addr, mode, flags, follow);
                Some(SyscallOutcome::Continue)
            }
            SYS_FCHMOD => {
                self.sys_fchmod(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_CHOWN | SYS_LCHOWN | SYS_FCHOWNAT => {
                self.sys_chown(state, number);
                Some(SyscallOutcome::Continue)
            }
            SYS_FCHOWN => {
                self.sys_fchown(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_CHFLAGS | SYS_FCHFLAGS => {
                self.sys_chflags(state, number);
                Some(SyscallOutcome::Continue)
            }
            SYS_FCHFLAGSAT => {
                self.sys_fchflagsat(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_UTIMES | SYS_FUTIMES => {
                self.sys_utimes(state, number);
                Some(SyscallOutcome::Continue)
            }
            SYS_TRUNCATE | SYS_FTRUNCATE => {
                self.sys_truncate(state, number);
                Some(SyscallOutcome::Continue)
            }
            SYS_FACCESSAT => {
                self.sys_faccessat_full(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_FSTATAT | SYS_FSTATAT64 => {
                let flags = flag_i(state.x[3]);
                let allowed = AT_SYMLINK_NOFOLLOW_I
                    | AT_SYMLINK_NOFOLLOW_ANY_I
                    | AT_RESOLVE_BENEATH_I
                    | vabi::AT_REALDEV
                    | vabi::AT_FDONLY;
                if flags & !allowed != 0 {
                    return_error(state, EINVAL);
                } else {
                    self.sys_fstatat(state);
                }
                Some(SyscallOutcome::Continue)
            }
            SYS_PATHCONF | SYS_FPATHCONF => {
                self.sys_pathconf(state, number);
                Some(SyscallOutcome::Continue)
            }
            SYS_FDATASYNC => {
                self.sys_fsync(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_SYNC => {
                return_value(state, 0);
                Some(SyscallOutcome::Continue)
            }
            SYS_SETATTRLIST => {
                let options = state.x[4];
                let dirfd = AT_FDCWD;
                let path = state.x[0];
                let alist = state.x[1];
                let buf = state.x[2];
                let size = state.x[3];
                self.sys_setattrlist(state, Some((dirfd, path)), None, alist, buf, size, options);
                Some(SyscallOutcome::Continue)
            }
            SYS_SETATTRLISTAT => {
                let dirfd = state.x[0] as i32;
                let path = state.x[1];
                let alist = state.x[2];
                let buf = state.x[3];
                let size = state.x[4];
                let options = state.x[5];
                self.sys_setattrlist(state, Some((dirfd, path)), None, alist, buf, size, options);
                Some(SyscallOutcome::Continue)
            }
            SYS_FSETATTRLIST => {
                let fd = state.x[0] as i32;
                let alist = state.x[1];
                let buf = state.x[2];
                let size = state.x[3];
                let options = state.x[4];
                self.sys_setattrlist(state, None, Some(fd), alist, buf, size, options);
                Some(SyscallOutcome::Continue)
            }
            SYS_COPYFILE => {
                self.sys_copyfile(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_CLONEFILEAT | SYS_FCLONEFILEAT => {
                self.sys_clonefile(state, number);
                Some(SyscallOutcome::Continue)
            }
            SYS_SENDFILE => {
                self.sys_sendfile(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_OPENBYID_NP => {
                self.sys_openbyid_np(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_FREADLINK => {
                self.sys_freadlink(state);
                Some(SyscallOutcome::Continue)
            }
            SYS_EXCHANGEDATA
            | SYS_SEARCHFS
            | SYS_UNDELETE
            | SYS_REVOKE
            | SYS_GETFH
            | SYS_FHOPEN
            | SYS_GETDIRENTRIESATTR => {
                self.sys_deprecated_fs(state, number);
                Some(SyscallOutcome::Continue)
            }
            _ => None,
        }
    }

    fn sys_rename_full(
        &mut self,
        state: &mut GuestState,
        fromfd: i32,
        tofd: i32,
        from_addr: u64,
        to_addr: u64,
        flags: u32,
    ) {
        // renameatx_np validates flags before looking up either path.
        if flags
            & !(vabi::RENAME_SECLUDE
                | vabi::RENAME_SWAP
                | vabi::RENAME_EXCL
                | vabi::RENAME_NOFOLLOW_ANY
                | vabi::RENAME_RESOLVE_BENEATH)
            != 0
        {
            return_error(state, EINVAL);
            return;
        }
        if flags & vabi::RENAME_EXCL != 0 && flags & vabi::RENAME_SWAP != 0 {
            return_error(state, EINVAL);
            return;
        }
        if flags & vabi::RENAME_RESOLVE_BENEATH != 0 {
            return_error(state, ENOTSUP);
            return;
        }
        let (from, to) = match self.read_path_pair(from_addr, to_addr) {
            Ok(pair) => pair,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, ENOENT);
            return;
        };
        match vfs.meta_rename(fromfd, &from, tofd, &to, flags) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn sys_link(&mut self, state: &mut GuestState, number: u16) {
        let (oldfd, newfd, old_addr, new_addr, flags) = if number == SYS_LINKAT {
            let flags = flag_i(state.x[4]);
            let allowed = AT_SYMLINK_FOLLOW_I | AT_SYMLINK_NOFOLLOW_ANY_I | AT_RESOLVE_BENEATH_I;
            if flags & !allowed != 0 {
                return_error(state, EINVAL);
                return;
            }
            if flags & AT_RESOLVE_BENEATH_I != 0 {
                return_error(state, ENOTSUP);
                return;
            }
            (
                state.x[0] as i32,
                state.x[2] as i32,
                state.x[1],
                state.x[3],
                flags,
            )
        } else {
            (
                AT_FDCWD,
                AT_FDCWD,
                state.x[0],
                state.x[1],
                AT_SYMLINK_FOLLOW_I,
            )
        };
        let (old, new) = match self.read_path_pair(old_addr, new_addr) {
            Ok(pair) => pair,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let follow = flags & AT_SYMLINK_FOLLOW_I != 0;
        let no_follow_any = flags & AT_SYMLINK_NOFOLLOW_ANY_I != 0;
        let Some(vfs) = self.vfs.as_ref() else {
            return_error(state, ENOENT);
            return;
        };
        match vfs.meta_link(oldfd, &old, newfd, &new, follow, no_follow_any) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn sys_symlink(&mut self, state: &mut GuestState, number: u16) {
        let (target_addr, dirfd, link_addr) = if number == SYS_SYMLINKAT {
            (state.x[0], state.x[1] as i32, state.x[2])
        } else {
            (state.x[0], AT_FDCWD, state.x[1])
        };
        let target = match self.read_guest_path(target_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let link = match self.read_guest_path(link_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let Some(vfs) = self.vfs.as_ref() else {
            return_error(state, ENOENT);
            return;
        };
        let owner = Some((self.euid, self.egid));
        match vfs.meta_symlink_with_owner(&target, dirfd, &link, owner) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn sys_fsmeta_mkdir(&mut self, state: &mut GuestState, number: u16) {
        let (dirfd, mode, path_addr) = if number == SYS_MKDIRAT {
            (state.x[0] as i32, state.x[2] as u16, state.x[1])
        } else {
            (AT_FDCWD, state.x[1] as u16, state.x[0])
        };
        let path = match self.read_guest_path(path_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let umask = (self.current_process().umask & 0o777) as u16;
        let creation = macsandbox_vfs::CreationMeta {
            mode: (mode & 0o7777) & !umask,
            uid: self.euid,
            gid: self.egid,
        };
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, ENOENT);
            return;
        };
        match vfs.meta_mkdir_with_create(dirfd, &path, Some(creation)) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn sys_fsmeta_unlink(&mut self, state: &mut GuestState, number: u16) {
        let (dirfd, path_addr, flags) = if number == SYS_UNLINKAT {
            (state.x[0] as i32, state.x[1], flag_i(state.x[2]))
        } else {
            (AT_FDCWD, state.x[0], 0)
        };
        let allowed = AT_REMOVEDIR_I | AT_SYMLINK_NOFOLLOW_ANY_I | AT_RESOLVE_BENEATH_I;
        if flags & !allowed != 0 {
            return_error(state, EINVAL);
            return;
        }
        if flags & AT_RESOLVE_BENEATH_I != 0 {
            return_error(state, ENOTSUP);
            return;
        }
        let path = match self.read_guest_path(path_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, ENOENT);
            return;
        };
        let res = if flags & AT_REMOVEDIR_I != 0 {
            vfs.meta_rmdir(dirfd, &path)
        } else {
            vfs.meta_unlink(dirfd, &path, flags & AT_SYMLINK_NOFOLLOW_ANY_I != 0)
        };
        match res {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn sys_mkfifo(&mut self, state: &mut GuestState, number: u16) {
        let (dirfd, path_addr) = if number == SYS_MKFIFOAT {
            (state.x[0] as i32, state.x[1])
        } else {
            (AT_FDCWD, state.x[0])
        };
        let path = match self.read_guest_path(path_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let Some(vfs) = self.vfs.as_ref() else {
            return_error(state, ENOENT);
            return;
        };
        match vfs.meta_mkfifo(dirfd, &path) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn sys_mknod(&mut self, state: &mut GuestState, number: u16) {
        let (dirfd, path_addr, mode) = if number == SYS_MKNODAT {
            (state.x[0] as i32, state.x[1], flag_i(state.x[2]))
        } else {
            (AT_FDCWD, state.x[0], flag_i(state.x[1]))
        };
        if mode & S_IFMT as i32 == S_IFIFO as i32 {
            let path = match self.read_guest_path(path_addr) {
                Ok(p) => p,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            let Some(vfs) = self.vfs.as_ref() else {
                return_error(state, ENOENT);
                return;
            };
            match vfs.meta_mkfifo(dirfd, &path) {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, vfs_err(e)),
            }
            return;
        }
        if self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        let path = match self.read_guest_path(path_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let Some(vfs) = self.vfs.as_ref() else {
            return_error(state, ENOENT);
            return;
        };
        match vfs.meta_mknod(dirfd, &path, mode) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn check_resolve_beneath(
        &self,
        dirfd: i32,
        path: &str,
        follow: bool,
        no_follow_any: bool,
        allow_missing: bool,
    ) -> Result<(), u64> {
        match self.vfs.as_ref() {
            Some(vfs) => vfs
                .check_resolve_beneath(dirfd, path, follow, no_follow_any, allow_missing)
                .map_err(vfs_err),
            None => Err(ENOENT),
        }
    }

    fn sys_chmod(
        &mut self,
        state: &mut GuestState,
        dirfd: i32,
        path_addr: u64,
        mode: u64,
        flags: i32,
        follow: bool,
    ) {
        let allowed = AT_SYMLINK_NOFOLLOW_I | AT_SYMLINK_NOFOLLOW_ANY_I | AT_RESOLVE_BENEATH_I;
        if flags & !allowed != 0 {
            return_error(state, EINVAL);
            return;
        }
        let no_follow_any = flags & AT_SYMLINK_NOFOLLOW_ANY_I != 0;
        let path = match self.read_guest_path(path_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if flags & AT_RESOLVE_BENEATH_I != 0
            && let Err(e) = self.check_resolve_beneath(dirfd, &path, follow, no_follow_any, false)
        {
            return_error(state, e);
            return;
        }
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.chmod(dirfd, &path, mode as u16, follow, no_follow_any),
            None => Err(VfsError::new(ENOENT)),
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn sys_fchmod(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let mode = state.x[1] as u16;
        match self.fd_meta_check(fd, true) {
            Ok(None) => return_error(state, EROFS),
            Ok(Some(_)) => {
                let result = match self.vfs.as_ref() {
                    Some(vfs) => vfs.fchmod(fd, mode),
                    None => Err(VfsError::new(EBADF)),
                };
                match result {
                    Ok(()) => return_value(state, 0),
                    Err(e) => return_error(state, vfs_err(e)),
                }
            }
            Err(e) => return_error(state, e),
        }
    }

    fn sys_chown(&mut self, state: &mut GuestState, number: u16) {
        let (dirfd, path_addr, uid, gid, follow, flags) = match number {
            SYS_LCHOWN => (
                AT_FDCWD,
                state.x[0],
                state.x[1] as u32,
                state.x[2] as u32,
                false,
                0,
            ),
            SYS_FCHOWNAT => {
                let flags = flag_i(state.x[4]);
                let follow = flags & (AT_SYMLINK_NOFOLLOW_I | AT_SYMLINK_NOFOLLOW_ANY_I) == 0;
                (
                    state.x[0] as i32,
                    state.x[1],
                    state.x[2] as u32,
                    state.x[3] as u32,
                    follow,
                    flags,
                )
            }
            _ => (
                AT_FDCWD,
                state.x[0],
                state.x[1] as u32,
                state.x[2] as u32,
                true,
                0,
            ),
        };
        let allowed = AT_SYMLINK_NOFOLLOW_I | AT_SYMLINK_NOFOLLOW_ANY_I | AT_RESOLVE_BENEATH_I;
        if flags & !allowed != 0 {
            return_error(state, EINVAL);
            return;
        }
        let path = match self.read_guest_path(path_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let no_follow_any = flags & AT_SYMLINK_NOFOLLOW_ANY_I != 0;
        if flags & AT_RESOLVE_BENEATH_I != 0
            && let Err(e) = self.check_resolve_beneath(dirfd, &path, follow, no_follow_any, false)
        {
            return_error(state, e);
            return;
        }
        let exists = match self.vfs.as_ref() {
            Some(vfs) => vfs
                .path_object(dirfd, &path, follow, no_follow_any)
                .map(|_| ()),
            None => Err(VfsError::new(ENOENT)),
        };
        if let Err(e) = exists {
            return_error(state, vfs_err(e));
            return;
        }
        if let Err(e) = self.check_owner_change(uid, gid) {
            return_error(state, e);
            return;
        }
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.chown(dirfd, &path, uid, gid, follow, no_follow_any),
            None => Err(VfsError::new(ENOENT)),
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn sys_fchown(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let uid = state.x[1] as u32;
        let gid = state.x[2] as u32;
        let kind = match self.fd_meta_check(fd, true) {
            Ok(k) => k,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if let Err(e) = self.check_owner_change(uid, gid) {
            return_error(state, e);
            return;
        }
        let result = match (kind, self.vfs.as_ref()) {
            (Some(_), Some(vfs)) => vfs.fchown(fd, uid, gid),
            _ => {
                return_error(state, EROFS);
                return;
            }
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn sys_chflags(&mut self, state: &mut GuestState, number: u16) {
        if number == SYS_CHFLAGS {
            let flags = state.x[1] as u32;
            let path = match self.read_guest_path(state.x[0]) {
                Ok(p) => p,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            let exists = match self.vfs.as_ref() {
                Some(vfs) => vfs.path_object(AT_FDCWD, &path, true, false).map(|_| ()),
                None => Err(VfsError::new(ENOENT)),
            };
            match exists {
                Err(e) => return_error(state, vfs_err(e)),
                Ok(()) if flags & !vabi::CHFLAGS_MASK != 0 => return_error(state, EINVAL),
                Ok(()) => {
                    let result = match self.vfs.as_ref() {
                        Some(vfs) => vfs.chflags(AT_FDCWD, &path, flags),
                        None => Err(VfsError::new(ENOENT)),
                    };
                    match result {
                        Ok(()) => return_value(state, 0),
                        Err(e) => return_error(state, vfs_err(e)),
                    }
                }
            }
        } else {
            let fd = state.x[0] as i32;
            let flags = state.x[1] as u32;
            let kind = match self.fd_meta_check(fd, true) {
                Ok(k) => k,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            if flags & !vabi::CHFLAGS_MASK != 0 {
                return_error(state, EINVAL);
                return;
            }
            let result = match (kind, self.vfs.as_ref()) {
                (Some(_), Some(vfs)) => vfs.fchflags(fd, flags),
                _ => {
                    return_error(state, EROFS);
                    return;
                }
            };
            match result {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, vfs_err(e)),
            }
        }
    }

    /// `fchflagsat(214)`: `(int fd, const char *path, uint32_t flags, int atflags)`.
    fn sys_fchflagsat(&mut self, state: &mut GuestState) {
        let dirfd = state.x[0] as i32;
        let path_addr = state.x[1];
        let flags = state.x[2] as u32;
        let atflags = flag_i(state.x[3]);
        let allowed = AT_SYMLINK_NOFOLLOW_I | AT_SYMLINK_NOFOLLOW_ANY_I | AT_RESOLVE_BENEATH_I;
        if atflags & !allowed != 0 {
            return_error(state, EINVAL);
            return;
        }
        let path = match self.read_guest_path(path_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let follow = atflags & (AT_SYMLINK_NOFOLLOW_I | AT_SYMLINK_NOFOLLOW_ANY_I) == 0;
        let no_follow_any = atflags & AT_SYMLINK_NOFOLLOW_ANY_I != 0;
        if atflags & AT_RESOLVE_BENEATH_I != 0
            && let Err(e) = self.check_resolve_beneath(dirfd, &path, follow, no_follow_any, false)
        {
            return_error(state, e);
            return;
        }
        let exists = match self.vfs.as_ref() {
            Some(vfs) => vfs
                .path_object(dirfd, &path, follow, no_follow_any)
                .map(|_| ()),
            None => Err(VfsError::new(ENOENT)),
        };
        if let Err(e) = exists {
            return_error(state, vfs_err(e));
            return;
        }
        if flags & !vabi::CHFLAGS_MASK != 0 {
            return_error(state, EINVAL);
            return;
        }
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.chflags_at(dirfd, &path, flags, follow, no_follow_any),
            None => Err(VfsError::new(ENOENT)),
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn parse_timeval_pair(bytes: &[u8]) -> Option<((i64, i64), (i64, i64))> {
        if bytes.len() < 32 {
            return None;
        }
        let sec = |off: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[off..off + 8]);
            i64::from_le_bytes(b)
        };
        let usec = |off: usize| {
            i32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]) as i64
        };
        let at = (sec(0), usec(8).saturating_mul(1000));
        let mt = (sec(16), usec(24).saturating_mul(1000));
        Some((at, mt))
    }

    fn sys_utimes(&mut self, state: &mut GuestState, number: u16) {
        if number == SYS_UTIMES {
            // namei first, then copyin of the timeval array.
            let path = match self.read_guest_path(state.x[0]) {
                Ok(p) => p,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            let exists = match self.vfs.as_ref() {
                Some(vfs) => vfs.path_object(AT_FDCWD, &path, true, false).map(|_| ()),
                None => Err(VfsError::new(ENOENT)),
            };
            if let Err(e) = exists {
                return_error(state, vfs_err(e));
                return;
            }
            let times = if state.x[1] != 0 {
                match read_bytes(self, state.x[1], 32) {
                    Ok(bytes) => match Self::parse_timeval_pair(&bytes) {
                        Some(t) => Some(t),
                        None => {
                            return_error(state, EINVAL);
                            return;
                        }
                    },
                    Err(e) => {
                        return_error(state, e);
                        return;
                    }
                }
            } else {
                None
            };
            let result = match self.vfs.as_ref() {
                Some(vfs) => vfs.utimes(AT_FDCWD, &path, times, true, false),
                None => Err(VfsError::new(ENOENT)),
            };
            match result {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, vfs_err(e)),
            }
            return;
        }
        let fd = state.x[0] as i32;
        let times = if state.x[1] != 0 {
            let bytes = match read_bytes(self, state.x[1], 32) {
                Ok(b) => b,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            match Self::parse_timeval_pair(&bytes) {
                Some(t) => Some(t),
                None => {
                    return_error(state, EINVAL);
                    return;
                }
            }
        } else {
            None
        };
        let kind = match self.fd_meta_check(fd, true) {
            Ok(k) => k,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let result = match (kind, self.vfs.as_ref()) {
            (Some(_), Some(vfs)) => vfs.futimes(fd, times),
            _ => {
                return_error(state, EROFS);
                return;
            }
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn sys_truncate(&mut self, state: &mut GuestState, number: u16) {
        let length = state.x[1] as i64;
        if length < 0 {
            return_error(state, EINVAL);
            return;
        }
        let limit = self.limits[RLIMIT_FSIZE].cur;
        if limit != RLIM_INFINITY && length as u64 > limit {
            self.signals.mark_pending(SIGXFSZ);
            return_error(state, EFBIG);
            return;
        }
        if number == SYS_TRUNCATE {
            let path = match self.read_guest_path(state.x[0]) {
                Ok(p) => p,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            let Some(vfs) = self.vfs.as_ref() else {
                return_error(state, ENOENT);
                return;
            };
            match vfs.meta_truncate_path(&path, length) {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, vfs_err(e)),
            }
            return;
        }
        let fd = state.x[0] as i32;
        let kind = match self.fd_meta_check(fd, true) {
            Ok(Some(k)) => k,
            Ok(None) => {
                return_error(state, EINVAL);
                return;
            }
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        let flags = vfs.fd_status_flags(fd).map_err(vfs_err);
        let flags = match flags {
            Ok(f) => f,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if flags & vabi::O_ACCMODE == vabi::O_RDONLY {
            return_error(state, EINVAL);
            return;
        }
        match kind {
            FdKind::Dev => return_error(state, EINVAL),
            _ => match vfs.ftruncate(fd, length) {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, vfs_err(e)),
            },
        }
    }

    fn sys_faccessat_full(&mut self, state: &mut GuestState) {
        let dirfd = state.x[0] as i32;
        let path_addr = state.x[1];
        let amode = flag_i(state.x[2]);
        let flags = flag_i(state.x[3]);
        let allowed =
            AT_EACCESS_I | AT_SYMLINK_NOFOLLOW_I | AT_SYMLINK_NOFOLLOW_ANY_I | AT_RESOLVE_BENEATH_I;
        if flags & !allowed != 0 {
            return_error(state, EINVAL);
            return;
        }
        if self.vfs.is_none() {
            return_error(state, ENOENT);
            return;
        }
        if amode & !(vabi::R_OK | vabi::W_OK | vabi::X_OK) != 0 {
            return_error(state, EINVAL);
            return;
        }
        let path = match self.read_guest_path(path_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if flags & AT_RESOLVE_BENEATH_I != 0 {
            let follow = flags & (AT_SYMLINK_NOFOLLOW_I | AT_SYMLINK_NOFOLLOW_ANY_I) == 0;
            let no_follow_any = flags & AT_SYMLINK_NOFOLLOW_ANY_I != 0;
            if let Err(e) = self.check_resolve_beneath(dirfd, &path, follow, no_follow_any, false) {
                return_error(state, e);
                return;
            }
        }
        let (uid, gid) = if flags & AT_EACCESS_I != 0 {
            (self.euid, self.egid)
        } else {
            (self.uid, self.gid)
        };
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs
                .faccessat_cred(dirfd, &path, amode, flags, uid, gid),
            None => Err(VfsError::new(ENOENT)),
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn pathconf_value(&self, name: i32) -> Result<i64, u64> {
        Ok(match name {
            vabi::PC_LINK_MAX => 1,
            vabi::PC_MAX_CANON => 1024,
            vabi::PC_MAX_INPUT => 1024,
            vabi::PC_NAME_MAX => vabi::NAME_MAX as i64,
            vabi::PC_PATH_MAX => vabi::MAXPATHLEN as i64,
            vabi::PC_PIPE_BUF => vabi::DARWIN_PIPE_BUF,
            vabi::PC_CHOWN_RESTRICTED => 1,
            vabi::PC_NO_TRUNC => 1,
            vabi::PC_VDISABLE => 0,
            vabi::PC_NAME_CHARS_MAX => 255,
            vabi::PC_CASE_SENSITIVE => 1,
            vabi::PC_CASE_PRESERVING => 1,
            vabi::PC_EXTENDED_SECURITY_NP => 1,
            vabi::PC_AUTH_OPAQUE_NP => 1,
            vabi::PC_2_SYMLINKS => 1,
            vabi::PC_ALLOC_SIZE_MIN => 4096,
            vabi::PC_ASYNC_IO => 1,
            vabi::PC_FILESIZEBITS => 64,
            vabi::PC_PRIO_IO => 0,
            vabi::PC_REC_INCR_XFER_SIZE => 4096,
            vabi::PC_REC_MAX_XFER_SIZE => 65536,
            vabi::PC_REC_MIN_XFER_SIZE => 4096,
            vabi::PC_REC_XFER_ALIGN => 4096,
            vabi::PC_SYMLINK_MAX => 255,
            vabi::PC_SYNC_IO => 1,
            vabi::PC_XATTR_SIZE_BITS => 31,
            vabi::PC_MIN_HOLE_SIZE => 4096,
            _ => return Err(EINVAL),
        })
    }

    fn sys_pathconf(&mut self, state: &mut GuestState, number: u16) {
        if number == SYS_PATHCONF {
            let path = match self.read_guest_path(state.x[0]) {
                Ok(p) => p,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            let name = flag_i(state.x[1]);
            let exists = match self.vfs.as_ref() {
                Some(vfs) => vfs.path_object(AT_FDCWD, &path, true, false).map(|_| ()),
                None => Err(VfsError::new(ENOENT)),
            };
            if let Err(e) = exists {
                return_error(state, vfs_err(e));
                return;
            }
            match self.pathconf_value(name) {
                Ok(v) => return_value(state, v as u64),
                Err(e) => return_error(state, e),
            }
            return;
        }
        let fd = state.x[0] as i32;
        let name = flag_i(state.x[1]);
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd < 3 {
            match self.pathconf_value(name) {
                Ok(v) => return_value(state, v as u64),
                Err(e) => return_error(state, e),
            }
            return;
        }
        let Some(vfs) = self.vfs.as_ref() else {
            return_error(state, EBADF);
            return;
        };
        if !vfs.is_open(fd) {
            return_error(state, EBADF);
            return;
        }
        let kind = match vfs.fd_kind(fd) {
            Ok(k) => k,
            Err(e) => {
                return_error(state, vfs_err(e));
                return;
            }
        };
        if kind == FdKind::Pipe {
            if name != vabi::PC_PIPE_BUF {
                return_error(state, EINVAL);
            } else {
                return_value(state, vabi::DARWIN_PIPE_BUF as u64);
            }
            return;
        }
        match self.pathconf_value(name) {
            Ok(v) => return_value(state, v as u64),
            Err(e) => return_error(state, e),
        }
    }

    fn read_attrlist_header(&self, addr: u64) -> Result<(u32, u32, u32, u32, u32), u64> {
        let bytes = read_bytes(self, addr, 24)?;
        let bitmapcount = get_u16(&bytes, 0);
        if bitmapcount != attr::ATTR_BIT_MAP_COUNT {
            return Err(EINVAL);
        }
        Ok((
            get_u32(&bytes, 4),
            get_u32(&bytes, 8),
            get_u32(&bytes, 12),
            get_u32(&bytes, 16),
            get_u32(&bytes, 20),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn sys_setattrlist(
        &mut self,
        state: &mut GuestState,
        path: Option<(i32, u64)>,
        fd: Option<i32>,
        alist_addr: u64,
        buf_addr: u64,
        buffer_size: u64,
        options: u64,
    ) {
        let allowed_options = FSOPT_NOFOLLOW_U
            | FSOPT_NOINMEMUPDATE_U
            | FSOPT_UTIMES_NULL_U
            | FSOPT_NOFOLLOW_ANY_U
            | FSOPT_RESOLVE_BENEATH_U;
        if options & !allowed_options != 0 {
            return_error(state, EINVAL);
            return;
        }
        // Resolve target first (namei/file_vnode before attrlist copyin).
        let mut target_path: Option<(i32, String, bool, bool)> = None;
        if let Some((dirfd, path_addr)) = path {
            let path = match self.read_guest_path(path_addr) {
                Ok(p) => p,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            let follow = options & (FSOPT_NOFOLLOW_U | FSOPT_NOFOLLOW_ANY_U) == 0;
            let no_follow_any = options & FSOPT_NOFOLLOW_ANY_U != 0;
            if options & FSOPT_RESOLVE_BENEATH_U != 0
                && let Err(e) =
                    self.check_resolve_beneath(dirfd, &path, follow, no_follow_any, false)
            {
                return_error(state, e);
                return;
            }
            let exists = match self.vfs.as_ref() {
                Some(vfs) => vfs
                    .path_object(dirfd, &path, follow, no_follow_any)
                    .map(|_| ()),
                None => Err(VfsError::new(ENOENT)),
            };
            if let Err(e) = exists {
                return_error(state, vfs_err(e));
                return;
            }
            target_path = Some((dirfd, path, follow, no_follow_any));
        } else if let Some(fd) = fd {
            match self.fd_meta_check(fd, true) {
                Ok(_) => {}
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            }
        } else {
            return_error(state, EBADF);
            return;
        }
        let (common, vol, dir, file, fork) = match self.read_attrlist_header(alist_addr) {
            Ok(h) => h,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if vol != 0 {
            if vol & !ATTR_VOL_SETMASK != 0
                || common & !ATTR_CMN_VOLSETMASK != 0
                || file != 0
                || fork != 0
            {
                return_error(state, EINVAL);
                return;
            }
        } else if common & !ATTR_CMN_SETMASK != 0
            || file & !ATTR_FILE_SETMASK != 0
            || dir != 0
            || fork != 0
        {
            return_error(state, EINVAL);
            return;
        }
        if common == 0 && (vol & !ATTR_VOL_INFO_U) == 0 && dir == 0 && file == 0 && fork == 0 {
            return_value(state, 0);
            return;
        }
        if buffer_size > 8192 {
            return_error(state, ENOMEM);
            return;
        }
        let size = buffer_size as usize;
        let buf = if size == 0 {
            Vec::new()
        } else {
            match read_bytes(self, buf_addr, size) {
                Ok(b) => b,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            }
        };
        let mut cursor = 0usize;
        let mut active = false;
        let mut patch = macsandbox_vfs::MetaPatch::default();
        let mut finder_info: Option<[u8; 32]> = None;
        let take = |n: usize, cursor: &mut usize| -> Result<(), u64> {
            if cursor.saturating_add(n) > buf.len() {
                return Err(EINVAL);
            }
            *cursor += n;
            Ok(())
        };
        let read_ts = |off: usize| -> (i64, i64) { (get_i64(&buf, off), get_i64(&buf, off + 8)) };
        let take_time = |bit: u32, cursor: &mut usize| -> Result<Option<(i64, i64)>, u64> {
            if common & bit == 0 {
                return Ok(None);
            }
            let start = *cursor;
            take(16, cursor)?;
            Ok(Some(read_ts(start)))
        };
        macro_rules! try_keep {
            ($e:expr) => {
                match $e {
                    Ok(v) => v,
                    Err(e) => {
                        return_error(state, e);
                        return;
                    }
                }
            };
        }
        if common & attr::ATTR_CMN_SCRIPT != 0 {
            try_keep!(take(4, &mut cursor));
            active = true;
        }
        if let Some(t) = try_keep!(take_time(attr::ATTR_CMN_CRTIME, &mut cursor)) {
            active = true;
            patch.btime = Some(t);
        }
        if let Some(t) = try_keep!(take_time(attr::ATTR_CMN_MODTIME, &mut cursor)) {
            active = true;
            patch.mtime = Some(t);
        }
        if try_keep!(take_time(attr::ATTR_CMN_CHGTIME, &mut cursor)).is_some() {
            // Quietly ignore change time, as XNU does.
        }
        if let Some(t) = try_keep!(take_time(attr::ATTR_CMN_ACCTIME, &mut cursor)) {
            active = true;
            patch.atime = Some(t);
        }
        if try_keep!(take_time(attr::ATTR_CMN_BKUPTIME, &mut cursor)).is_some() {
            active = true;
        }
        if common & attr::ATTR_CMN_FNDRINFO != 0 {
            let start = cursor;
            try_keep!(take(32, &mut cursor));
            let mut info = [0u8; 32];
            info.copy_from_slice(&buf[start..start + 32]);
            finder_info = Some(info);
            active = true;
        }
        if common & attr::ATTR_CMN_OWNERID != 0 {
            let start = cursor;
            try_keep!(take(4, &mut cursor));
            patch.uid = Some(get_u32(&buf, start));
            active = true;
        }
        if common & attr::ATTR_CMN_GRPID != 0 {
            let start = cursor;
            try_keep!(take(4, &mut cursor));
            patch.gid = Some(get_u32(&buf, start));
            active = true;
        }
        if common & attr::ATTR_CMN_ACCESSMASK != 0 {
            let start = cursor;
            try_keep!(take(4, &mut cursor));
            patch.mode = Some((get_u32(&buf, start) as u16) & 0o7777);
            active = true;
        }
        if common & attr::ATTR_CMN_FLAGS != 0 {
            let start = cursor;
            try_keep!(take(4, &mut cursor));
            let flags = get_u32(&buf, start);
            if flags & !vabi::CHFLAGS_MASK != 0 {
                return_error(state, EINVAL);
                return;
            }
            patch.flags = Some(flags);
            active = true;
        }
        if common & attr::ATTR_CMN_EXTENDED_SECURITY != 0 {
            if cursor.saturating_add(8) > buf.len() {
                return_error(state, EINVAL);
                return;
            }
            let data_offset = get_i32(&buf, cursor);
            let data_len = get_u32(&buf, cursor + 4) as usize;
            if data_offset < 0 {
                return_error(state, EINVAL);
                return;
            }
            let data_start = match (cursor as i64).checked_add(data_offset as i64) {
                Some(v) if v >= 0 => v as usize,
                _ => {
                    return_error(state, EINVAL);
                    return;
                }
            };
            if data_start.saturating_add(data_len) > buf.len() {
                return_error(state, EINVAL);
                return;
            }
            cursor += 8;
            active = true;
        }
        if common & attr::ATTR_CMN_UUID != 0 {
            if let Err(e) = take(16, &mut cursor) {
                return_error(state, e);
                return;
            }
            active = true;
        }
        if common & attr::ATTR_CMN_GRPUUID != 0 {
            if let Err(e) = take(16, &mut cursor) {
                return_error(state, e);
                return;
            }
            active = true;
        }
        if common & attr::ATTR_CMN_ADDEDTIME != 0 {
            if let Err(e) = take(16, &mut cursor) {
                return_error(state, e);
                return;
            }
            active = true;
        }
        if common & attr::ATTR_CMN_DATA_PROTECT_FLAGS != 0 {
            if let Err(e) = take(4, &mut cursor) {
                return_error(state, e);
                return;
            }
            active = true;
        }
        if vol != 0 && vol & ATTR_VOL_NAME_U != 0 {
            if cursor.saturating_add(8) > buf.len() {
                return_error(state, EINVAL);
                return;
            }
            let data_offset = get_i32(&buf, cursor);
            let data_len = get_u32(&buf, cursor + 4) as usize;
            if data_offset < 0 || data_len == 0 || (data_len as u64) > buffer_size {
                return_error(state, EINVAL);
                return;
            }
            let data_start = match (cursor as i64).checked_add(data_offset as i64) {
                Some(v) if v >= 0 => v as usize,
                _ => {
                    return_error(state, EINVAL);
                    return;
                }
            };
            if data_start.saturating_add(data_len) > buf.len() {
                return_error(state, EINVAL);
                return;
            }
            active = true;
        }
        if file & attr::ATTR_FILE_DEVTYPE != 0 {
            return_error(state, EINVAL);
            return;
        }
        if !active {
            return_value(state, 0);
            return;
        }
        // Mutations apply only to the writable Data overlay; base-tree
        // objects remain read-only and report EROFS after validation.
        if let Some((dirfd, path, follow, no_follow_any)) = &target_path {
            let Some(vfs) = self.vfs.as_ref() else {
                return_error(state, ENOENT);
                return;
            };
            if let Err(e) = vfs.require_overlay_path(*dirfd, path, *follow, *no_follow_any) {
                return_error(state, vfs_err(e));
                return;
            }
        } else if let Some(fd) = fd {
            if fd < 3 {
                return_error(state, EROFS);
                return;
            }
            let Some(vfs) = self.vfs.as_ref() else {
                return_error(state, EBADF);
                return;
            };
            if let Err(e) = vfs.apply_meta_changes_fd(fd, macsandbox_vfs::MetaPatch::default()) {
                return_error(state, vfs_err(e));
                return;
            }
        }
        if (patch.uid.is_some() || patch.gid.is_some())
            && let Err(e) = self.check_owner_change(
                patch.uid.unwrap_or(u32::MAX),
                patch.gid.unwrap_or(u32::MAX),
            )
        {
            return_error(state, e);
            return;
        }
        let result = if let Some((dirfd, path, follow, no_follow_any)) = &target_path {
            match self.vfs.as_ref() {
                Some(vfs) => vfs.apply_setattrlist_path(
                    *dirfd,
                    path,
                    *follow,
                    *no_follow_any,
                    patch,
                    finder_info.as_ref().map(|b| &b[..]),
                ),
                None => Err(VfsError::new(ENOENT)),
            }
        } else if let Some(fd) = fd {
            match self.vfs.as_ref() {
                Some(vfs) => vfs.apply_setattrlist_fd(
                    fd,
                    patch,
                    finder_info.as_ref().map(|b| &b[..]),
                ),
                None => Err(VfsError::new(EBADF)),
            }
        } else {
            Err(VfsError::new(EBADF))
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn lookup_create_check(
        &self,
        dirfd: i32,
        path: &str,
        no_follow_any: bool,
    ) -> Result<Option<String>, VfsError> {
        // Returns Ok(Some(existing_guest)) / Ok(None) if the path is free;
        // validates parent existence and object names.
        match self.vfs.as_ref() {
            Some(vfs) => match vfs.path_object(dirfd, path, false, no_follow_any) {
                Ok(obj) => Ok(Some(obj.guest_path)),
                Err(_) => match vfs.meta_mkfifo(dirfd, path) {
                    Ok(()) => Ok(None),
                    Err(e) if e.errno() == EEXIST => {
                        let obj = vfs.path_object(dirfd, path, false, no_follow_any)?;
                        Ok(Some(obj.guest_path))
                    }
                    Err(e) if e.errno() == EROFS => Ok(None),
                    Err(e) => Err(e),
                },
            },
            None => Err(VfsError::new(ENOENT)),
        }
    }

    fn sys_copyfile(&mut self, state: &mut GuestState) {
        let flags = flag_i(state.x[3]);
        if flags & !vabi::CPF_MASK != 0 {
            return_error(state, EINVAL);
            return;
        }
        let (from, to) = match self.read_path_pair(state.x[0], state.x[1]) {
            Ok(pair) => pair,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let owner = (self.euid, self.egid);
        let as_root = self.euid == 0;
        let mode = state.x[2] as u32;
        let Some(vfs) = self.vfs.as_ref() else {
            return_error(state, ENOENT);
            return;
        };
        let src = match vfs.path_object(AT_FDCWD, &from, true, false) {
            Ok(o) => o,
            Err(e) => {
                return_error(state, vfs_err(e));
                return;
            }
        };
        let dst = match self.lookup_create_check(AT_FDCWD, &to, false) {
            Ok(v) => v,
            Err(e) => {
                return_error(state, vfs_err(e));
                return;
            }
        };
        if let Some(existing) = dst {
            if flags & vabi::CPF_OVERWRITE == 0 {
                return_error(state, EEXIST);
                return;
            }
            if src.kind.is_dir() {
                return_error(state, EISDIR);
                return;
            }
            if let Ok(dst_obj) = vfs.path_object(AT_FDCWD, &existing, false, false)
                && dst_obj.kind.is_dir()
            {
                return_error(state, EISDIR);
                return;
            }
            if existing == src.guest_path {
                return_value(state, 0);
                return;
            }
        } else if src.kind.is_dir() {
            return_error(state, EISDIR);
            return;
        }
        match vfs.copyfile_overlay(
            &src.guest_path,
            AT_FDCWD,
            &to,
            mode,
            flags as u32,
            owner,
            as_root,
        ) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn sys_clonefile(&mut self, state: &mut GuestState, number: u16) {
        let (src_dirfd, src_path_addr, src_fd, dst_dirfd, dst_addr, flags) =
            if number == SYS_FCLONEFILEAT {
                let src_fd = state.x[0] as i32;
                let dst_dirfd = state.x[1] as i32;
                let dst_addr = state.x[2];
                let flags = state.x[3] as u32;
                (AT_FDCWD, 0, Some(src_fd), dst_dirfd, dst_addr, flags)
            } else {
                let src_dirfd = state.x[0] as i32;
                let src_path_addr = state.x[1];
                let dst_dirfd = state.x[2] as i32;
                let dst_addr = state.x[3];
                let flags = state.x[4] as u32;
                (src_dirfd, src_path_addr, None, dst_dirfd, dst_addr, flags)
            };
        let allowed = vabi::CLONE_NOFOLLOW
            | vabi::CLONE_NOOWNERCOPY
            | vabi::CLONE_ACL
            | vabi::CLONE_NOFOLLOW_ANY
            | vabi::CLONE_RESOLVE_BENEATH;
        if flags & !allowed != 0 {
            return_error(state, EINVAL);
            return;
        }
        if flags & vabi::CLONE_RESOLVE_BENEATH != 0 {
            return_error(state, ENOTSUP);
            return;
        }
        let owner = (self.euid, self.egid);
        let as_root = self.euid == 0;
        let Some(vfs) = self.vfs.as_ref() else {
            return_error(state, ENOENT);
            return;
        };
        let (src_guest, src_kind) = if let Some(fd) = src_fd {
            if fd < 0 || !vfs.is_open(fd) {
                return_error(state, EBADF);
                return;
            }
            let kind = match vfs.fd_kind(fd) {
                Ok(k) => k,
                Err(e) => {
                    return_error(state, vfs_err(e));
                    return;
                }
            };
            if kind == FdKind::Pipe {
                return_error(state, ENOTSUP);
                return;
            }
            let flags = match vfs.fd_status_flags(fd) {
                Ok(f) => f,
                Err(e) => {
                    return_error(state, vfs_err(e));
                    return;
                }
            };
            if flags & vabi::O_ACCMODE == vabi::O_WRONLY {
                return_error(state, EBADF);
                return;
            }
            let ps = match vfs.fstat_with_path(fd) {
                Ok(p) => p,
                Err(e) => {
                    return_error(state, vfs_err(e));
                    return;
                }
            };
            let okind = match ps.stat.st_mode & vabi::S_IFMT {
                vabi::S_IFDIR => ObjKind::Dir,
                vabi::S_IFREG => ObjKind::File,
                vabi::S_IFLNK => ObjKind::Symlink,
                _ => ObjKind::Other,
            };
            (ps.guest_path, okind)
        } else {
            let path = match self.read_guest_path(src_path_addr) {
                Ok(p) => p,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            let follow = flags & vabi::CLONE_NOFOLLOW == 0;
            let no_follow_any = flags & vabi::CLONE_NOFOLLOW_ANY != 0;
            let obj = match vfs.path_object(src_dirfd, &path, follow, no_follow_any) {
                Ok(o) => o,
                Err(e) => {
                    return_error(state, vfs_err(e));
                    return;
                }
            };
            (obj.guest_path, obj.kind)
        };
        match src_kind {
            ObjKind::File | ObjKind::Symlink => {}
            ObjKind::Dir => {
                if src_guest == "/" || src_guest == "/dev" {
                    return_error(state, EINVAL);
                    return;
                }
            }
            _ => {
                return_error(state, EINVAL);
                return;
            }
        }
        let dst = match self.read_guest_path(dst_addr) {
            Ok(p) => p,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let no_follow_any = flags & vabi::CLONE_NOFOLLOW_ANY != 0;
        let existing = match self.lookup_create_check(dst_dirfd, &dst, no_follow_any) {
            Ok(v) => v,
            Err(e) => {
                return_error(state, vfs_err(e));
                return;
            }
        };
        if existing.is_some() {
            return_error(state, EEXIST);
            return;
        }
        let src_dev = if src_guest == "/dev" || src_guest.starts_with("/dev/") {
            1
        } else {
            0
        };
        let dst_dev = if dst == "/dev" || dst.starts_with("/dev/") {
            1
        } else {
            0
        };
        if src_dev != dst_dev {
            return_error(state, EXDEV);
            return;
        }
        match vfs.clonefile_overlay(&src_guest, dst_dirfd, &dst, flags, owner, as_root) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn sys_sendfile(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let s = state.x[1] as i32;
        let offset = state.x[2] as i64;
        let nbytes_ptr = state.x[3];
        let hdtr = state.x[4];
        let flags = flag_i(state.x[5]);
        let Some(vfs) = self.vfs.as_ref() else {
            return_error(state, EBADF);
            return;
        };
        if fd < 0 || !vfs.is_open(fd) {
            return_error(state, EBADF);
            return;
        }
        let kind = match vfs.fd_kind(fd) {
            Ok(k) => k,
            Err(e) => {
                return_error(state, vfs_err(e));
                return;
            }
        };
        if kind == FdKind::Pipe {
            return_error(state, ENOTSUP);
            return;
        }
        let fflags = match vfs.fd_status_flags(fd) {
            Ok(f) => f,
            Err(e) => {
                return_error(state, vfs_err(e));
                return;
            }
        };
        if fflags & vabi::O_ACCMODE == vabi::O_WRONLY {
            return_error(state, EBADF);
            return;
        }
        if kind != FdKind::File {
            return_error(state, ENOTSUP);
            return;
        }
        // The output descriptor must be an open socket; the VFS has no
        // sockets (yet), so open non-socket descriptors report ENOTSOCK.
        if s < 0 {
            return_error(state, EBADF);
            return;
        }
        if s >= 3 && !vfs.is_open(s) {
            return_error(state, EBADF);
            return;
        }
        return_error(state, ENOTSOCK);
        let _ = (offset, nbytes_ptr, hdtr, flags);
    }

    fn sys_openbyid_np(&mut self, state: &mut GuestState) {
        let fsid_ptr = state.x[0];
        let objid_ptr = state.x[1];
        let oflags = flag_i(state.x[2]);
        let fsid = match read_bytes(self, fsid_ptr, 8) {
            Ok(b) => b,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let objid = match read_u64_guest(self, objid_ptr) {
            Ok(v) => v,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let fsid0 = get_i32(&fsid, 0);
        if fsid0 != ROOT_DEV && fsid0 != ROOT_DEV + 1 && fsid0 != ROOT_DEV + 2 {
            return_error(state, ENOENT);
            return;
        }
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, ENOENT);
            return;
        };
        let Some(path) = vfs.path_for_inode(objid) else {
            return_error(state, ENOENT);
            return;
        };
        match vfs.open(&path, oflags) {
            Ok(fd) => return_value(state, fd as u64),
            Err(e) => return_error(state, vfs_err(e)),
        }
    }

    fn sys_freadlink(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let _buf = state.x[1];
        let bufsize = state.x[2];
        if bufsize > i32::MAX as u64 {
            return_error(state, EINVAL);
            return;
        }
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd >= 3 {
            let Some(vfs) = self.vfs.as_ref() else {
                return_error(state, EBADF);
                return;
            };
            if !vfs.is_open(fd) {
                return_error(state, EBADF);
                return;
            }
        }
        return_error(state, EINVAL);
    }

    fn sys_deprecated_fs(&mut self, state: &mut GuestState, number: u16) {
        match number {
            SYS_EXCHANGEDATA => {
                let (a, b) = match self.read_path_pair(state.x[0], state.x[1]) {
                    Ok(p) => p,
                    Err(e) => {
                        return_error(state, e);
                        return;
                    }
                };
                let res = match self.vfs.as_ref() {
                    Some(vfs) => vfs
                        .path_object(AT_FDCWD, &a, true, false)
                        .and_then(|_| vfs.path_object(AT_FDCWD, &b, true, false))
                        .map(|_| ()),
                    None => Err(VfsError::new(ENOENT)),
                };
                match res {
                    Ok(()) => return_error(state, ENOTSUP),
                    Err(e) => return_error(state, vfs_err(e)),
                }
            }
            SYS_SEARCHFS => {
                let path = match self.read_guest_path(state.x[0]) {
                    Ok(p) => p,
                    Err(e) => {
                        return_error(state, e);
                        return;
                    }
                };
                let res = match self.vfs.as_ref() {
                    Some(vfs) => vfs.path_object(AT_FDCWD, &path, true, false).map(|_| ()),
                    None => Err(VfsError::new(ENOENT)),
                };
                match res {
                    Ok(()) => return_error(state, ENOTSUP),
                    Err(e) => return_error(state, vfs_err(e)),
                }
            }
            SYS_UNDELETE => {
                let path = match self.read_guest_path(state.x[0]) {
                    Ok(p) => p,
                    Err(e) => {
                        return_error(state, e);
                        return;
                    }
                };
                let res = match self.vfs.as_ref() {
                    Some(vfs) => vfs.path_object(AT_FDCWD, &path, true, false).map(|_| ()),
                    None => Err(VfsError::new(ENOENT)),
                };
                match res {
                    Ok(()) => return_error(state, ENOTSUP),
                    Err(e) => return_error(state, vfs_err(e)),
                }
            }
            SYS_REVOKE => {
                let path = match self.read_guest_path(state.x[0]) {
                    Ok(p) => p,
                    Err(e) => {
                        return_error(state, e);
                        return;
                    }
                };
                let res = match self.vfs.as_ref() {
                    Some(vfs) => vfs.path_object(AT_FDCWD, &path, true, false).map(|_| ()),
                    None => Err(VfsError::new(ENOENT)),
                };
                match res {
                    Ok(()) => return_error(state, ENOTSUP),
                    Err(e) => return_error(state, vfs_err(e)),
                }
            }
            SYS_GETFH => {
                let path = match self.read_guest_path(state.x[0]) {
                    Ok(p) => p,
                    Err(e) => {
                        return_error(state, e);
                        return;
                    }
                };
                let res = match self.vfs.as_ref() {
                    Some(vfs) => vfs.path_object(AT_FDCWD, &path, true, false).map(|_| ()),
                    None => Err(VfsError::new(ENOENT)),
                };
                if let Err(e) = res {
                    return_error(state, vfs_err(e));
                    return;
                }
                if state.x[1] == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                return_error(state, ENOTSUP);
            }
            SYS_FHOPEN => {
                if state.x[0] == 0 {
                    return_error(state, EFAULT);
                } else {
                    return_error(state, ENOTSUP);
                }
            }
            SYS_GETDIRENTRIESATTR => {
                let fd = state.x[0] as i32;
                if fd < 0 || (fd >= 3 && !self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(fd))) {
                    return_error(state, EBADF);
                } else {
                    return_error(state, ENOTSUP);
                }
            }
            _ => {
                self.note_unimplemented(
                    TrapKind::Bsd,
                    number as i64,
                    format!("bsd#{number}"),
                    state,
                    None,
                );
                return_error(state, ENOTSUP);
            }
        }
    }
}
