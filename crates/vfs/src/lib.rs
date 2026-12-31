//! Host-backed Darwin VFS for the macsandbox guest.
//!
//! A [`Vfs`] serves a guest path namespace (`/System`, `/usr`, `/bin`,
//! `/private`, ...) from a host root directory (the extracted macOS system
//! tree). The base tree is strictly read-only: opens requesting write access
//! to host-backed files fail with `EROFS`. A small synthetic `/dev` provides
//! `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random`, `/dev/full`,
//! `/dev/console`, `/dev/tty`, `/dev/fd/<n>` (opens duplicate descriptor
//! `n`), and the `/dev/stdin`/`/dev/stdout`/`/dev/stderr` aliases. Synthetic
//! read-only fallback files cover launchd metadata (`SystemVersionCompat.plist`,
//! `WorkloadProperties.plist`, `/etc/sysctl.conf`) only when the base tree and
//! Data overlay lack them. A persistent per-sandbox writable Data
//! volume overlay maps `/private/var`, `/private/etc`, `/private/tmp` (and
//! `/var`, `/etc`, `/tmp`, `/System/Volumes/Data/...`) to `<data>/private/...`
//! in a caller-supplied data directory, and maps the `/Library` firmlink
//! (including `/Library/GPUBundles`) plus `/System/Library/Extensions` to the
//! matching Data paths for user plug-in bundles: [`Vfs::new_with_data`]
//! attaches an explicit persistent directory, [`Vfs::new`] creates an
//! automatic temporary data directory removed on drop, and [`Vfs::without_tmp`]
//! keeps the mount strictly read-only. `/private/etc` and the plugin roots read
//! through to the base tree when the data root has no file yet; writes
//! copy-up/create there.
//!
//! * File descriptors are allocated from 3 upward; 0/1/2 are reserved for the
//!   kernel's console streams.
//! * Guest paths are resolved component-by-component against the guest
//!   namespace, so `..` can never climb above `/` and host symlinks whose
//!   targets are absolute or relative are re-rooted inside the host base
//!   directory. Symlinks that were flattened into small text files by a
//!   Windows extraction are followed on a best-effort basis.
//! * [`abi`] holds the Darwin arm64 layout facts: errno values, open/fcntl
//!   flags, the 144-byte `struct stat64`, and the 1048-byte LP64
//!   `struct dirent` record with its 8-byte aligned `d_reclen` packing.
//!
//! Our code is original MIT; the layout facts come from the ABI headers.

pub mod abi;
mod data;
pub mod broker;
pub mod disk;
pub mod ipc;
pub mod locks;
pub mod meta;
pub mod net;
pub mod net_stack;
mod poll;
mod socket;
pub mod statfs;
mod virtual_assets;
pub mod volume;
mod opendirectory_schema;
mod virtual_files;
pub mod xattr;

pub use poll::{FdPollKind, PIPE_CAPACITY};
pub use data::{CreationMeta, MetaPatch, is_plugin_bundle_path};
pub use disk::{DiskDevice, DiskInfo};
pub use net::{NetAddr, NetPoll, NetSocketOps};
pub use volume::{VolumeId, VolumeInfo, is_data_volume_guest, volume_for_guest};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_data;
#[cfg(test)]
mod tests_vfs_tools;
#[cfg(test)]
mod tests_fsgaps;
#[cfg(test)]
mod tests_launchdpolish;
#[cfg(test)]
mod tests_appcompat;
#[cfg(test)]
mod tests_process_host;
#[cfg(test)]
mod tests_broker;
#[cfg(test)]
mod tests_jobctrl;
#[cfg(test)]
mod tests_net_broker;
#[cfg(test)]
mod tests_net_tools;
#[cfg(test)]
mod tests_diskdevs;
#[cfg(test)]
mod tests_daemonfix;
#[cfg(test)]
mod tests_volumes;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_policy::Policy;

use crate::abi::*;
use crate::broker::{BrokerClient, ClaimedHandle, ClaimedKind};
use crate::data::{SIDECAR_MARKER, is_data_overlay_comps};
use crate::ipc::{FdPoll, PipeState, ShmObject, SocketPairState, SocketType};
use crate::socket::{DgramState, SocketNode};
use crate::virtual_files as vfiles;

/// One host folder mounted read-only at `/Volumes/Shared/<name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareMount {
    /// Guest-visible directory name below `/Volumes/Shared/`.
    pub name: String,
    /// Canonical host directory backing the share.
    pub host: PathBuf,
    /// Configured read-only flag. The current VFS always mounts shares
    /// read-only (writes fail with `EROFS`); this records the user's setting.
    pub read_only: bool,
}

/// First descriptor number handed out by the VFS (0/1/2 are the console).
pub const FIRST_FD: i32 = 3;
/// Per-process descriptor cap used for allocation (matches the classic
/// Darwin hard-ish table size used by the sandbox).
pub const MAX_OPEN_FDS: i32 = 1024;
/// Synthetic device id reported in `st_dev` for the read-only system volume.
pub const ROOT_DEV: i32 = 0x0100_0001;
/// Synthetic device id reported in `st_dev` for the `/dev` devfs mount.
pub const DEVFS_DEV: i32 = ROOT_DEV + 1;
/// Synthetic device id reported in `st_dev` for the writable Data volume.
pub const DATA_DEV: i32 = ROOT_DEV + 2;
/// Maximum number of symlinks followed while resolving one path.
pub const MAX_SYMLINK_DEPTH: usize = 40;
/// Nominal block size reported in `st_blksize` and used for `st_blocks`.
const IO_BLOCK_SIZE: i64 = 4096;

/// An error carrying a Darwin errno value (see [`abi`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VfsError(u64);

impl VfsError {
    pub const fn new(errno: u64) -> Self {
        Self(errno)
    }

    /// The positive Darwin errno (`ENOENT`, `EBADF`, ...).
    pub const fn errno(self) -> u64 {
        self.0
    }
}

impl fmt::Display for VfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({})", errno_name(self.0), self.0)
    }
}

impl std::error::Error for VfsError {}

const fn err(errno: u64) -> VfsError {
    VfsError(errno)
}

fn io_err(e: io::Error) -> VfsError {
    VfsError(map_io_error(&e))
}

fn map_io_error(e: &io::Error) -> u64 {
    if let Some(code) = e.raw_os_error() {
        // Host errnos that coincide with Darwin's for the common cases.
        match code {
            2 => return ENOENT,
            5 => return EACCES,
            13 => return EACCES,
            17 => return EEXIST,
            20 => return ENOTDIR,
            21 => return EISDIR,
            28 => return ENOSPC,
            30 => return EROFS,
            39 => return ENAMETOOLONG,
            40 => return ELOOP,
            66 => return ENOTEMPTY,
            78 => return ENOSYS,
            145 => return ENOTEMPTY,
            183 => return EEXIST,
            206 => return ENAMETOOLONG,
            267 => return ENOTDIR,
            _ => {}
        }
    }
    match e.kind() {
        io::ErrorKind::NotFound => ENOENT,
        io::ErrorKind::PermissionDenied => EACCES,
        io::ErrorKind::AlreadyExists => EEXIST,
        io::ErrorKind::NotADirectory => ENOTDIR,
        io::ErrorKind::IsADirectory => EISDIR,
        io::ErrorKind::InvalidInput => EINVAL,
        io::ErrorKind::Unsupported => ENOTSUP,
        _ => EIO,
    }
}

/// Result of one `getdirentries64` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirEntries {
    /// Number of bytes of directory entries written into the caller buffer.
    pub bytes: usize,
    /// Cookie/offset at which this call started (XNU's `*position` out value).
    pub position: i64,
    /// True when the end of the directory stream was reached.
    pub eof: bool,
}

/// Resolved guest path plus its synthetic metadata snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathStat {
    /// Canonical guest path of the resolved object.
    pub guest_path: String,
    /// Synthetic `struct stat64` fields for the object.
    pub stat: Stat64,
}

/// One directory entry with metadata, used by `getattrlistbulk`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirAttrEntry {
    /// Index of the entry in the directory's underlying entry list (the
    /// cookie stored in the open file description after consuming it).
    pub raw_index: usize,
    /// Entry name without any leading path.
    pub name: String,
    /// Full guest path of the entry (`/dir/name`).
    pub guest_path: String,
    /// Guest path of the containing directory.
    pub parent_path: String,
    /// Metadata snapshot for the entry (symlinks are not followed).
    pub stat: Stat64,
}

fn resolved_guest(resolved: &Resolved) -> &str {
    match resolved {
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
        | Resolved::Socket { guest } => guest,
    }
}

/// Parses the decimal descriptor number of a `/dev/fd/<n>` component.
/// Non-digit or overflowing names are treated as absent (ENOENT), matching
/// XNU's fdesc lookup.
fn parse_dev_fd_name(name: &str) -> Option<i32> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    name.parse::<i32>().ok().filter(|fd| *fd >= 0)
}

/// Relative symlink target for `/dev/stdin` style aliases.
fn dev_alias_target(name: &str) -> Option<&'static str> {
    match name {
        "stdin" => Some("fd/0"),
        "stdout" => Some("fd/1"),
        "stderr" => Some("fd/2"),
        _ => None,
    }
}

/// Fallback host image for a missing system filesystem-check/mount helper.
/// The synthetic APFS volumes are clean and already mounted, so when a
/// userland tree lacks Apple's vendor `fsck_apfs`/`mount_apfs` helpers these
/// paths resolve to the guest's no-op `true(1)` image while keeping the
/// requested helper guest path and executable metadata.  Real helper binaries
/// in the extracted tree always take precedence; no destructive writes are
/// performed against the synthetic read-only media.
fn synthetic_missing_helper_alias(guest: &str) -> Option<&'static str> {
    match guest {
        "/sbin/fsck_apfs"
        | "/sbin/mount_apfs"
        | "/System/Library/Filesystems/apfs.fs/Contents/Resources/fsck_apfs"
        | "/System/Library/Filesystems/apfs.fs/Contents/Resources/mount_apfs" => {
            Some("/usr/bin/true")
        }
        _ => None,
    }
}

/// Masks access bits on an fdesc stat snapshot to match the backing open
/// descriptor's access mode (XNU's fdesc_attr behavior).
fn mask_fdesc_mode(st: &mut Stat64, flags: i32) {
    let acc = flags & O_ACCMODE;
    let readable = flags & O_EVTONLY != 0 || matches!(acc, O_RDONLY | O_RDWR);
    let writable = matches!(acc, O_WRONLY | O_RDWR);
    if !readable {
        st.st_mode &= !0o444;
    }
    if !writable {
        st.st_mode &= !0o222;
    }
    // O_EXEC is not supported by the synthetic descriptors.
    st.st_mode &= !0o111;
}

/// Synthetic character-device metadata for a console descriptor slot.
fn console_dev_stat(guest: &str, fd: i32) -> Stat64 {
    let mut st = Stat64 {
        st_dev: ROOT_DEV,
        st_mode: S_IFCHR | 0o620,
        st_nlink: 1,
        st_ino: inode_of(guest),
        st_rdev: 0x0300_0000,
        st_blksize: IO_BLOCK_SIZE as i32,
        ..Default::default()
    };
    let flags = if fd == 0 { O_RDONLY } else { O_WRONLY };
    mask_fdesc_mode(&mut st, flags);
    st
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DevKind {
    Null,
    Zero,
    Urandom,
    Random,
    Full,
    Console,
    Tty,
    Ptmx,
    /// Synthetic block device (`/dev/disk*`).
    Disk(DiskDevice),
    /// Raw character-device alias (`/dev/rdisk*`) sharing the disk geometry
    /// and ioctls with its block counterpart.
    RawDisk(DiskDevice),
}

impl DevKind {
    /// Devices in sorted name order.
    const SORTED: [DevKind; 22] = [
        DevKind::Console,
        DevKind::Disk(DiskDevice::Disk0),
        DevKind::Disk(DiskDevice::Disk0s1),
        DevKind::Disk(DiskDevice::Disk0s1s1),
        DevKind::Disk(DiskDevice::Disk3),
        DevKind::Disk(DiskDevice::Disk3s1),
        DevKind::Disk(DiskDevice::Disk3s1s1),
        DevKind::Disk(DiskDevice::Disk3s5),
        DevKind::Full,
        DevKind::Null,
        DevKind::Ptmx,
        DevKind::Random,
        DevKind::RawDisk(DiskDevice::Disk0),
        DevKind::RawDisk(DiskDevice::Disk0s1),
        DevKind::RawDisk(DiskDevice::Disk0s1s1),
        DevKind::RawDisk(DiskDevice::Disk3),
        DevKind::RawDisk(DiskDevice::Disk3s1),
        DevKind::RawDisk(DiskDevice::Disk3s1s1),
        DevKind::RawDisk(DiskDevice::Disk3s5),
        DevKind::Tty,
        DevKind::Urandom,
        DevKind::Zero,
    ];

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "null" => Some(Self::Null),
            "zero" => Some(Self::Zero),
            "urandom" => Some(Self::Urandom),
            "random" => Some(Self::Random),
            "full" => Some(Self::Full),
            "console" => Some(Self::Console),
            "tty" => Some(Self::Tty),
            "ptmx" => Some(Self::Ptmx),
            other => DiskDevice::from_name(other).map(Self::Disk).or_else(|| {
                other
                    .strip_prefix('r')
                    .and_then(DiskDevice::from_name)
                    .map(Self::RawDisk)
            }),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Zero => "zero",
            Self::Urandom => "urandom",
            Self::Random => "random",
            Self::Full => "full",
            Self::Console => "console",
            Self::Tty => "tty",
            Self::Ptmx => "ptmx",
            Self::Disk(dev) => dev.name(),
            Self::RawDisk(dev) => dev.raw_name(),
        }
    }

    fn rdev(self) -> i32 {
        match self {
            Self::Null => 0x0300_0002,
            Self::Zero => 0x0300_0003,
            Self::Urandom => 0x0300_0004,
            Self::Random => 0x0300_0005,
            Self::Full => 0x0300_0006,
            Self::Console => 0x0300_0007,
            Self::Tty => 0x0300_0008,
            Self::Ptmx => 0x1100_0000,
            Self::Disk(dev) | Self::RawDisk(dev) => dev.rdev(),
        }
    }

    fn is_tty_like(self) -> bool {
        matches!(self, Self::Console | Self::Tty | Self::Ptmx)
    }

    /// True for synthetic block devices (`S_IFBLK`).
    fn is_block(self) -> bool {
        matches!(self, Self::Disk(_))
    }

    /// True for raw disk character aliases (`/dev/rdisk*`).
    fn is_raw_disk(self) -> bool {
        matches!(self, Self::RawDisk(_))
    }

    /// Static metadata for a synthetic disk device, if this is one.
    fn disk_info(self) -> Option<DiskInfo> {
        match self {
            Self::Disk(dev) | Self::RawDisk(dev) => Some(dev.info()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostKind {
    File,
    Dir,
    Symlink,
    Other,
}

fn host_kind(meta: &fs::Metadata) -> HostKind {
    let ft = meta.file_type();
    if ft.is_symlink() {
        HostKind::Symlink
    } else if ft.is_dir() {
        HostKind::Dir
    } else if ft.is_file() {
        HostKind::File
    } else {
        HostKind::Other
    }
}

/// A resolved guest path.
enum Resolved {
    Host {
        host: PathBuf,
        guest: String,
        meta: fs::Metadata,
        kind: HostKind,
        /// True when the object lives in the writable Data overlay rather
        /// than the read-only base tree (including `/private/etc` fallback).
        overlay: bool,
    },
    Dev {
        kind: DevKind,
        guest: String,
    },
    DevDir {
        guest: String,
    },
    /// `/dev/fd`: synthetic directory listing open descriptors.
    DevFdDir {
        guest: String,
    },
    /// `/dev/fd/<n>`: duplicates descriptor `n` when opened.
    DevFd {
        fd: i32,
        guest: String,
    },
    /// `/dev/pts`: synthetic directory of pty slave nodes.
    DevPtsDir {
        guest: String,
    },
    /// `/dev/pts/<n>`: synthetic pty slave character device.
    DevPts {
        id: u32,
        guest: String,
    },
    /// `/dev/stdin`, `/dev/stdout`, `/dev/stderr`: relative symlink to
    /// `fd/<n>` (`lstat`/`readlink` see the link; `stat`/`open` follow it).
    DevSymlink {
        target: &'static str,
        guest: String,
    },
    /// Read-only synthetic file used only when absent from the host tree and
    /// Data overlay.
    VirtualFile {
        guest: String,
        data: &'static [u8],
    },
    /// Synthetic directory such as `/Volumes`, `/Volumes/Shared`, or an
    /// ancestor of a virtual fallback file when the host tree lacks it.
    VirtualDir {
        guest: String,
    },
    /// Filesystem socket entry created by `bind(AF_UNIX)`.
    Socket {
        guest: String,
    },
}

/// One cached directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DirEntryItem {
    name: String,
    ino: u64,
    dtype: u8,
}

#[derive(Clone)]
pub(crate) enum SocketEndpoint {
    Pair {
        state: Rc<RefCell<SocketPairState>>,
        index: usize,
    },
    Unconnected {
        sock_type: SocketType,
        /// Set once `bind` allocated a filesystem socket node; also stores
        /// listener state for bound stream/seqpacket sockets.
        local: Option<Rc<RefCell<SocketNode>>>,
    },
    Datagram {
        state: Rc<RefCell<DgramState>>,
        node: Option<Rc<RefCell<SocketNode>>>,
    },
    /// Kernel network-stack (`AF_INET`/`AF_INET6`) socket endpoint.
    Net(Rc<RefCell<dyn NetSocketOps>>),
    /// Broker-backed bound listener (or bound-until-listen) socket.
    BrokerListener {
        client: BrokerClient,
        handle: u64,
        sock_type: SocketType,
        path: String,
        listening: bool,
    },
    /// Broker-backed connected stream/seqpacket/datagram-socketpair endpoint.
    BrokerStream {
        client: BrokerClient,
        handle: u64,
        sock_type: SocketType,
        local: Option<String>,
        peer: Option<String>,
    },
    /// Broker-backed datagram socket (bound or anonymous).
    BrokerDatagram {
        client: BrokerClient,
        handle: u64,
        local: Option<String>,
        peer: Option<String>,
    },
}

enum Kind {
    File(fs::File),
    Dir(Vec<DirEntryItem>),
    Dev(DevKind),
    /// Synthetic duplicate of a kernel console slot (`/dev/fd/0..2` when the
    /// slot is not redirected to a VFS descriptor).
    Stdio(i32),
    /// Read-only synthetic file content.
    Virtual(&'static [u8]),
    Pipe {
        state: Rc<RefCell<PipeState>>,
        writer: bool,
    },
    BrokerPipe {
        client: BrokerClient,
        handle: u64,
        writer: bool,
        capacity: usize,
    },
    Socket(SocketEndpoint),
    Shm {
        object: Rc<RefCell<ShmObject>>,
    },
    BrokerShm {
        client: BrokerClient,
        handle: u64,
    },
}

#[derive(Clone, Copy)]
enum ReadTarget {
    File,
    Dir,
    Dev,
    Stdio,
    Pipe,
    Socket,
    Shm,
}

enum ReadSource {
    File,
    Dir,
    Dev(DevKind),
    Stdio(i32),
    Virtual(&'static [u8]),
    Pipe(Rc<RefCell<PipeState>>, bool),
    BrokerPipe(BrokerClient, u64, bool),
    Socket(SocketEndpoint),
    Shm(Rc<RefCell<ShmObject>>),
    BrokerShm(BrokerClient, u64),
}

enum WriteSource {
    File,
    Dir,
    Dev(DevKind),
    Stdio(i32),
    Virtual,
    Pipe(Rc<RefCell<PipeState>>, bool),
    BrokerPipe(BrokerClient, u64, bool),
    Socket(SocketEndpoint),
    Shm(Rc<RefCell<ShmObject>>),
    BrokerShm(BrokerClient, u64),
}

/// An open file description: offset, status flags, and object identity are
/// shared by descriptors created with `dup`/`dup2`/`F_DUPFD*`.
struct OpenFile {
    kind: Kind,
    offset: i64,
    /// Status flags returned by `F_GETFL` (access mode plus status bits).
    flags: i32,
    /// Resolved guest path of the opened object.
    guest_path: String,
    /// Metadata snapshot returned by `fstat`.
    stat: Stat64,
    /// True for descriptors opened for writing in the writable `/tmp`
    /// overlay; host-tree files stay read-only (`EROFS` on write).
    writable: bool,
    /// Per-open-file-description fcntl state (shared across dup'd fds).
    extra: locks::OfdState,
}

impl OpenFile {
    fn access_mode(&self) -> i32 {
        self.flags & O_ACCMODE
    }

    fn read_target(&self) -> ReadTarget {
        match &self.kind {
            Kind::File(_) => ReadTarget::File,
            Kind::Dir(_) => ReadTarget::Dir,
            Kind::Dev(_) => ReadTarget::Dev,
            Kind::Stdio(_) => ReadTarget::Stdio,
            Kind::Virtual(_) => ReadTarget::File,
            Kind::Pipe { .. } | Kind::BrokerPipe { .. } => ReadTarget::Pipe,
            Kind::Socket(_) => ReadTarget::Socket,
            Kind::Shm { .. } | Kind::BrokerShm { .. } => ReadTarget::Shm,
        }
    }

    fn read_source(&self) -> ReadSource {
        match &self.kind {
            Kind::File(_) => ReadSource::File,
            Kind::Dir(_) => ReadSource::Dir,
            Kind::Dev(dev) => ReadSource::Dev(*dev),
            Kind::Stdio(slot) => ReadSource::Stdio(*slot),
            Kind::Virtual(data) => ReadSource::Virtual(data),
            Kind::Pipe { state, writer } => ReadSource::Pipe(Rc::clone(state), *writer),
            Kind::BrokerPipe {
                client,
                handle,
                writer,
                ..
            } => ReadSource::BrokerPipe(client.clone(), *handle, *writer),
            Kind::Socket(endpoint) => ReadSource::Socket(endpoint.clone()),
            Kind::Shm { object } => ReadSource::Shm(Rc::clone(object)),
            Kind::BrokerShm { client, handle, .. } => {
                ReadSource::BrokerShm(client.clone(), *handle)
            }
        }
    }

    fn write_source(&self) -> WriteSource {
        match &self.kind {
            Kind::File(_) => WriteSource::File,
            Kind::Dir(_) => WriteSource::Dir,
            Kind::Dev(dev) => WriteSource::Dev(*dev),
            Kind::Stdio(slot) => WriteSource::Stdio(*slot),
            Kind::Virtual(_) => WriteSource::Virtual,
            Kind::Pipe { state, writer } => WriteSource::Pipe(Rc::clone(state), *writer),
            Kind::BrokerPipe {
                client,
                handle,
                writer,
                ..
            } => WriteSource::BrokerPipe(client.clone(), *handle, *writer),
            Kind::Socket(endpoint) => WriteSource::Socket(endpoint.clone()),
            Kind::Shm { object } => WriteSource::Shm(Rc::clone(object)),
            Kind::BrokerShm { client, handle, .. } => {
                WriteSource::BrokerShm(client.clone(), *handle)
            }
        }
    }

    fn is_vnode(&self) -> bool {
        matches!(
            self.kind,
            Kind::File(_) | Kind::Dir(_) | Kind::Dev(_) | Kind::Stdio(_) | Kind::Virtual(_)
        )
    }

    /// Broker handle backing a pipe/socket/shm descriptor, if any.
    pub(crate) fn broker_handle(&self) -> Option<u64> {
        match &self.kind {
            Kind::BrokerPipe { handle, .. } | Kind::BrokerShm { handle, .. } => Some(*handle),
            Kind::Socket(
                SocketEndpoint::BrokerListener { handle, .. }
                | SocketEndpoint::BrokerStream { handle, .. }
                | SocketEndpoint::BrokerDatagram { handle, .. },
            ) => Some(*handle),
            Kind::Socket(SocketEndpoint::Net(ops)) => ops
                .try_borrow()
                .ok()
                .and_then(|o| o.broker_binding())
                .map(|(_, handle)| handle),
            _ => None,
        }
    }

    /// Broker client + handle backing a pipe/socket/shm descriptor, if any.
    pub(crate) fn broker_endpoint(&self) -> Option<(BrokerClient, u64)> {
        match &self.kind {
            Kind::BrokerPipe { client, handle, .. } | Kind::BrokerShm { client, handle, .. } => {
                Some((client.clone(), *handle))
            }
            Kind::Socket(
                SocketEndpoint::BrokerListener { client, handle, .. }
                | SocketEndpoint::BrokerStream { client, handle, .. }
                | SocketEndpoint::BrokerDatagram { client, handle, .. },
            ) => Some((client.clone(), *handle)),
            Kind::Socket(SocketEndpoint::Net(ops)) => {
                ops.try_borrow().ok().and_then(|o| o.broker_binding())
            }
            _ => None,
        }
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        match &self.kind {
            Kind::Pipe { state, writer } => {
                if let Ok(mut pipe) = state.try_borrow_mut() {
                    if *writer {
                        pipe.writers = pipe.writers.saturating_sub(1);
                    } else {
                        pipe.readers = pipe.readers.saturating_sub(1);
                    }
                }
            }
            Kind::BrokerPipe { client, handle, .. } => client.close_handle(*handle),
            Kind::BrokerShm { client, handle, .. } => client.close_handle(*handle),
            Kind::Socket(SocketEndpoint::Pair { state, index }) => {
                if let Ok(mut pair) = state.try_borrow_mut() {
                    let slot = *index & 1;
                    pair.open[slot] = pair.open[slot].saturating_sub(1);
                }
            }
            Kind::Socket(SocketEndpoint::Unconnected {
                local: Some(node), ..
            }) => {
                if let Ok(mut n) = node.try_borrow_mut() {
                    n.close();
                }
            }
            Kind::Socket(SocketEndpoint::Datagram {
                node: Some(node), ..
            }) => {
                if let Ok(mut n) = node.try_borrow_mut() {
                    n.closed = true;
                }
            }
            Kind::Socket(SocketEndpoint::Net(ops)) => {
                if let Ok(mut ops) = ops.try_borrow_mut() {
                    ops.close();
                }
            }
            Kind::Socket(SocketEndpoint::BrokerListener { client, handle, .. })
            | Kind::Socket(SocketEndpoint::BrokerStream { client, handle, .. })
            | Kind::Socket(SocketEndpoint::BrokerDatagram { client, handle, .. }) => {
                client.close_handle(*handle);
            }
            _ => {}
        }
    }
}

/// A descriptor-table slot: shared open file description plus per-descriptor
/// flags (`FD_CLOEXEC`, `FD_CLOFORK`).
struct FdEntry {
    file: Rc<RefCell<OpenFile>>,
    fd_flags: u32,
}

/// Cross-process snapshot of one vnode-backed descriptor (regular file,
/// directory, or synthetic `/dev` device). Pipes, sockets and POSIX shared
/// memory objects are exported separately through the broker when one is
/// attached (`export_broker_fds`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdSnapshot {
    pub fd: i32,
    pub fd_flags: u32,
    /// Open-file-status flags (`O_ACCMODE` plus status bits).
    pub flags: i32,
    pub offset: i64,
    pub guest_path: String,
    pub writable: bool,
}

/// Cross-process snapshot of one broker-backed descriptor (pipe, socket,
/// socket pair, listener, or POSIX shared-memory object). `token` is an
/// unowned broker handle claimed by the child worker's session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerFdSnapshot {
    pub fd: i32,
    pub fd_flags: u32,
    pub flags: i32,
    pub offset: i64,
    pub token: u64,
}

/// Host-backed read-only virtual file system with a per-process descriptor
/// table, guest cwd, synthetic `/dev` devices, and in-memory pipes, socket
/// pairs and POSIX shared memory objects.
pub struct Vfs {
    root: PathBuf,
    /// Absolute normalized guest working directory (`"/"` initially).
    cwd: String,
    /// Open descriptors; numbers start at [`FIRST_FD`].
    fds: BTreeMap<i32, FdEntry>,
    /// Descriptor slots reserved by the kernel for non-VFS objects such as
    /// kqueues; `alloc_fd_from` skips them so `open` cannot collide.
    reserved: BTreeSet<i32>,
    rng_state: u64,
    /// POSIX shared-memory name namespace (`shm_open`/`shm_unlink`).
    shm_objects: BTreeMap<String, Rc<RefCell<ShmObject>>>,
    next_shm_ino: u64,
    /// Local socket filesystem namespace (`bind(AF_UNIX)`), keyed by the
    /// canonical guest path.
    pub(crate) socket_nodes: RefCell<BTreeMap<String, Rc<RefCell<SocketNode>>>>,
    /// Optional cross-process broker client. When present pipes, sockets and
    /// POSIX shared-memory operations route through the supervisor broker.
    broker: Option<BrokerClient>,
    /// Host directory backing the writable Data volume overlay
    /// (`<data>/private/...`); `None` for a strictly read-only mount.
    data_root: Option<PathBuf>,
    /// Scratch data directory created by [`Vfs::new`] and removed on drop.
    auto_data: Option<PathBuf>,
    lock_state: locks::LockState,
    /// Read-only host folders exposed under `/Volumes/Shared/<name>`.
    shares: Vec<ShareMount>,
}

impl Vfs {
    /// Creates a VFS rooted at `base_dir` (the extracted macOS system tree).
    /// The root is canonicalized when possible; the host tree is never
    /// modified.
    pub fn new(base_dir: PathBuf) -> Self {
        // Default-on writable scratch Data volume (`/private/var`,
        // `/private/etc`, `/private/tmp`). A unique directory under the host
        // temp dir backs it and is removed when the VFS is dropped.
        static NEXT_DATA: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT_DATA.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "macsandbox-data-{}-{}-{}-{}",
            std::process::id(),
            id,
            nanos,
            std::process::id()
        ));
        let mut vfs = Self::new_inner(base_dir, None);
        if prepare_data_root(&dir).is_ok() {
            let dir = fs::canonicalize(&dir).unwrap_or(dir);
            vfs.data_root = Some(dir.clone());
            vfs.auto_data = Some(dir);
        }
        vfs
    }

    /// Creates a VFS rooted at `base_dir` with the persistent writable Data
    /// overlay backed by `data_dir` (created with the standard
    /// `private/{var,etc,tmp,...}` skeleton when missing; the caller owns its
    /// lifetime). Guest `/private/{var,etc,tmp}` and the `/var`, `/etc`,
    /// `/tmp` aliases map into `data_dir/private/...`.
    pub fn new_with_data(base_dir: PathBuf, data_dir: PathBuf) -> Self {
        if prepare_data_root(&data_dir).is_err() {
            return Self::new_inner(base_dir, None);
        }
        let data_dir = fs::canonicalize(&data_dir).unwrap_or(data_dir);
        Self::new_inner(base_dir, Some(data_dir))
    }

    /// Backwards-compatible alias for [`Vfs::new_with_data`]. The scratch
    /// directory now uses the persistent Data-volume layout
    /// (`<scratch>/private/...`).
    pub fn new_with_tmp(base_dir: PathBuf, scratch_dir: PathBuf) -> Self {
        Self::new_with_data(base_dir, scratch_dir)
    }

    /// Attaches an explicit persistent data directory to an existing VFS
    /// (replacing any automatic scratch directory).
    pub fn with_data_root(mut self, data_dir: PathBuf) -> Self {
        self.set_data_root(Some(data_dir));
        self
    }

    /// Creates a strictly read-only VFS rooted at `base_dir` (no writable
    /// Data overlay; `/tmp`, `/var` and `/etc` resolve against the base tree).
    pub fn without_tmp(base_dir: PathBuf) -> Self {
        Self::new_inner(base_dir, None)
    }

    /// Attaches or detaches the persistent data root at runtime. Detaching
    /// restores a strictly read-only namespace.
    pub fn set_data_root(&mut self, data_dir: Option<PathBuf>) {
        if let Some(old) = self.auto_data.take() {
            let _ = fs::remove_dir_all(old);
        }
        match data_dir {
            Some(dir) if prepare_data_root(&dir).is_ok() => {
                self.data_root = Some(fs::canonicalize(&dir).unwrap_or(dir));
            }
            _ => {
                self.data_root = None;
            }
        }
    }

    /// Backwards-compatible alias for [`Vfs::set_data_root`].
    pub fn set_tmp_overlay(&mut self, scratch_dir: Option<PathBuf>) {
        self.set_data_root(scratch_dir);
    }

    /// Host directory currently backing the writable Data overlay.
    pub fn data_root(&self) -> Option<&Path> {
        self.data_root.as_deref()
    }

    /// Attaches a cross-process broker client. All subsequently created
    /// pipes, sockets, socket pairs and POSIX shm objects (and this VFS's
    /// bind/connect namespace operations) route through the broker.
    pub fn attach_broker(&mut self, client: BrokerClient) {
        self.broker = Some(client);
    }

    /// The attached broker client, if any.
    pub fn broker(&self) -> Option<BrokerClient> {
        self.broker.clone()
    }

    /// Host directory backing guest `/private/tmp` (if a data root is set).
    pub fn tmp_root(&self) -> Option<PathBuf> {
        self.data_root.as_ref().map(|d| d.join("private/tmp"))
    }

    fn new_inner(base_dir: PathBuf, data_root: Option<PathBuf>) -> Self {
        let root = fs::canonicalize(&base_dir).unwrap_or(base_dir);
        let addr = &root as *const PathBuf as usize as u64;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x1234_5678_9abc_def0);
        let seed = now ^ ((std::process::id() as u64) << 32) ^ addr.rotate_left(17);
        Self {
            root,
            cwd: "/".to_string(),
            fds: BTreeMap::new(),
            reserved: BTreeSet::new(),
            rng_state: (seed ^ 0x9e37_79b9_7f4a_7c15).wrapping_mul(0xbf58_476d_1ce4_e5b9) | 1,
            shm_objects: BTreeMap::new(),
            next_shm_ino: 0x5348_4d00_0000_0000,
            socket_nodes: RefCell::new(BTreeMap::new()),
            broker: None,
            data_root,
            auto_data: None,
            lock_state: locks::LockState::new(),
            shares: Vec::new(),
        }
    }

    /// Replaces the configured shared-folder mounts from `policy`.
    ///
    /// Every folder is re-validated here; invalid, high-risk, duplicate or
    /// overlapping entries are skipped (defense in depth - the launcher also
    /// validates). Returns the number of mounted shares.
    pub fn mount_policy_shares(&mut self, policy: &Policy) -> usize {
        self.shares.clear();
        for folder in &policy.shared_folders {
            let Ok(valid) = folder.validated() else {
                continue;
            };
            if self
                .shares
                .iter()
                .any(|s| s.name.eq_ignore_ascii_case(&valid.name))
            {
                continue;
            }
            let overlaps = self.shares.iter().any(|s| {
                valid.host_path.starts_with(&s.host) || s.host.starts_with(&valid.host_path)
            });
            if overlaps {
                continue;
            }
            self.shares.push(ShareMount {
                name: valid.name,
                host: valid.host_path,
                read_only: valid.read_only,
            });
        }
        self.shares.len()
    }

    /// Currently mounted shared folders, in configuration order.
    pub fn shares(&self) -> &[ShareMount] {
        &self.shares
    }

    /// Length of the `[Volumes, Shared, <name>]` prefix when `comps` is inside
    /// a mounted share root, or `None`.
    fn share_root_len(&self, comps: &[String]) -> Option<usize> {
        if comps.len() >= 3
            && comps[0] == "Volumes"
            && comps[1] == "Shared"
            && self.shares.iter().any(|s| s.name == comps[2])
        {
            Some(3)
        } else {
            None
        }
    }

    /// Host base directory backing the guest root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Current guest working directory (always an absolute normalized path).
    pub fn getcwd(&self) -> &str {
        &self.cwd
    }

    /// True when `fd` is an open VFS descriptor.
    pub fn is_open(&self, fd: i32) -> bool {
        self.fds.contains_key(&fd)
    }

    /// Guest path of an open vnode-backed descriptor (`F_GETPATH`), if it is
    /// still open. Pipes, sockets and POSIX shared memory are not vnodes.
    pub fn fd_path(&self, fd: i32) -> Option<String> {
        self.fds.get(&fd).and_then(|entry| {
            let of = entry.file.try_borrow().ok()?;
            if of.is_vnode() {
                Some(of.guest_path.clone())
            } else {
                None
            }
        })
    }

    /// Status flags of an open descriptor (`F_GETFL`).
    pub fn fd_status_flags(&self, fd: i32) -> Result<i32, VfsError> {
        Ok(self.file_of(fd)?.borrow().flags)
    }

    /// Static block-device metadata when `fd` is a synthetic `/dev/disk*`
    /// descriptor, or `None` for every other descriptor kind.
    pub fn block_device_info(&self, fd: i32) -> Result<Option<DiskInfo>, VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        Ok(match &of.kind {
            Kind::Dev(dev) => dev.disk_info(),
            _ => None,
        })
    }

    /// Descriptor-level flags (`F_GETFD`).
    pub fn fd_flags(&self, fd: i32) -> Result<u32, VfsError> {
        self.fds
            .get(&fd)
            .map(|entry| entry.fd_flags)
            .ok_or(err(EBADF))
    }

    /// Sets or clears `FD_CLOEXEC` on a descriptor (`FIOCLEX`/`FIONCLEX`).
    pub fn set_cloexec(&mut self, fd: i32, cloexec: bool) -> Result<(), VfsError> {
        let entry = self.fds.get_mut(&fd).ok_or(err(EBADF))?;
        if cloexec {
            entry.fd_flags |= FD_CLOEXEC;
        } else {
            entry.fd_flags &= !FD_CLOEXEC;
        }
        Ok(())
    }

    /// Sets or clears `FD_CLOFORK` on a descriptor.
    pub fn set_clofork(&mut self, fd: i32, clofork: bool) -> Result<(), VfsError> {
        let entry = self.fds.get_mut(&fd).ok_or(err(EBADF))?;
        if clofork {
            entry.fd_flags |= FD_CLOFORK;
        } else {
            entry.fd_flags &= !FD_CLOFORK;
        }
        Ok(())
    }

    /// Sets or clears `O_NONBLOCK` on the shared open file description
    /// (`FIONBIO`).
    pub fn set_nonblock(&mut self, fd: i32, nonblock: bool) -> Result<(), VfsError> {
        let file = self.file_of(fd)?;
        let mut of = file.borrow_mut();
        if nonblock {
            of.flags |= O_NONBLOCK;
        } else {
            of.flags &= !O_NONBLOCK;
        }
        Ok(())
    }

    /// `FIONREAD`: bytes immediately readable from `fd`.
    pub fn fionread(&self, fd: i32) -> Result<i32, VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        let n = match &of.kind {
            Kind::Pipe { state, .. } => state.borrow().readable_bytes(),
            Kind::Socket(SocketEndpoint::Pair { state, index }) => {
                state.borrow().readable_bytes(*index)
            }
            Kind::Socket(SocketEndpoint::Unconnected { local, .. }) => local
                .as_ref()
                .map(|n| usize::from(!n.borrow().queue.is_empty()))
                .unwrap_or(0),
            Kind::Socket(SocketEndpoint::Datagram { state, .. }) => state.borrow().bytes,
            Kind::Socket(SocketEndpoint::Net(ops)) => ops.borrow().fionread(),
            Kind::Socket(SocketEndpoint::BrokerStream { client, handle, .. }) => {
                client.poll(*handle)?.read_bytes as usize
            }
            Kind::Socket(SocketEndpoint::BrokerDatagram { client, handle, .. }) => {
                client.poll(*handle)?.read_bytes as usize
            }
            Kind::Socket(SocketEndpoint::BrokerListener { client, handle, .. }) => {
                client.poll(*handle)?.read_bytes as usize
            }
            Kind::Shm { object } => {
                let len = object.borrow().data.len();
                let off = usize::try_from(of.offset.max(0)).unwrap_or(usize::MAX);
                len.saturating_sub(off)
            }
            Kind::BrokerShm { client, handle, .. } => {
                let len = client.shm_size(*handle)?;
                let off = usize::try_from(of.offset.max(0)).unwrap_or(usize::MAX);
                len.saturating_sub(off)
            }
            Kind::BrokerPipe { client, handle, .. } => {
                client.poll(*handle)?.read_bytes as usize
            }
            Kind::Virtual(data) => {
                let off = usize::try_from(of.offset.max(0)).unwrap_or(usize::MAX);
                data.len().saturating_sub(off)
            }
            Kind::Dev(dev) if let Some(info) = dev.disk_info() => {
                let off = u64::try_from(of.offset.max(0)).unwrap_or(u64::MAX);
                usize::try_from(info.size_bytes().saturating_sub(off)).unwrap_or(usize::MAX)
            }
            Kind::Stdio(_) => 0,
            Kind::File(_) | Kind::Dir(_) | Kind::Dev(_) => {
                let off = of.offset.max(0);
                usize::try_from(of.stat.st_size.saturating_sub(off).max(0)).unwrap_or(0)
            }
        };
        Ok(n.min(i32::MAX as usize) as i32)
    }

    /// `mmap` read path: snapshots `out.len()` bytes starting at `offset`
    /// from a host-backed file, shared-memory object or zero device. The
    /// file descriptor offset is not touched.
    pub fn mmap_read(&self, fd: i32, offset: u64, out: &mut [u8]) -> Result<usize, VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        match &of.kind {
            Kind::File(host_file) => read_file_at(host_file, out, offset).map_err(io_err),
            Kind::Shm { object } => Ok(object.borrow().read_at(offset, out)),
            Kind::BrokerShm { client, handle, .. } => {
                let data = client.shm_read(*handle, offset, out.len())?;
                let n = data.len();
                out[..n].copy_from_slice(&data);
                Ok(n)
            }
            Kind::Dev(DevKind::Zero | DevKind::Null) => {
                out.fill(0);
                Ok(out.len())
            }
            Kind::Dev(dev) if let Some(info) = dev.disk_info() => {
                let size = info.size_bytes();
                if offset >= size {
                    return Ok(0);
                }
                let n = usize::try_from(size - offset)
                    .unwrap_or(usize::MAX)
                    .min(out.len());
                out[..n].fill(0);
                Ok(n)
            }
            Kind::Dev(_) | Kind::Stdio(_) => Err(err(ENODEV)),
            Kind::Virtual(data) => {
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                if start >= data.len() {
                    return Ok(0);
                }
                let n = (data.len() - start).min(out.len());
                out[..n].copy_from_slice(&data[start..start + n]);
                Ok(n)
            }
            Kind::Dir(_) | Kind::Pipe { .. } | Kind::BrokerPipe { .. } | Kind::Socket(_) => {
                Err(err(ENODEV))
            }
        }
    }

    fn file_of(&self, fd: i32) -> Result<Rc<RefCell<OpenFile>>, VfsError> {
        self.fds
            .get(&fd)
            .map(|entry| Rc::clone(&entry.file))
            .ok_or(err(EBADF))
    }

    // -- path helpers -------------------------------------------------------

    fn split_guest(path: &str) -> Vec<String> {
        path.split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }

    fn host_path(&self, comps: &[String]) -> PathBuf {
        let mut p = self.root.clone();
        for c in comps {
            p.push(c);
        }
        p
    }

    /// Host path + metadata for a synthetic missing-helper fallback image
    /// (for example `/usr/bin/true`), if present as a regular file in the
    /// base tree.
    fn helper_fallback_host(&self, guest: &str) -> Option<(PathBuf, fs::Metadata)> {
        let comps = Self::split_guest(guest);
        for (host, _) in self.host_candidates_for(&comps) {
            if let Ok(meta) = fs::symlink_metadata(&host)
                && meta.file_type().is_file()
            {
                return Some((host, meta));
            }
        }
        None
    }

    fn base_from_dirfd(&self, dirfd: i32, path: &str) -> Result<Vec<String>, VfsError> {
        if path.starts_with('/') {
            return Ok(Vec::new());
        }
        if dirfd == AT_FDCWD {
            return Ok(Self::split_guest(&self.cwd));
        }
        let of = self.file_of(dirfd)?;
        let of = of.borrow();
        if !matches!(of.kind, Kind::Dir(_)) {
            return Err(err(ENOTDIR));
        }
        Ok(Self::split_guest(&of.guest_path))
    }

    fn validate_component(comp: &str) -> Result<(), VfsError> {
        if comp.len() > NAME_MAX {
            return Err(err(ENAMETOOLONG));
        }
        if comp.as_bytes().contains(&0) {
            return Err(err(EINVAL));
        }
        #[cfg(windows)]
        {
            // Never let a guest component be interpreted as a drive prefix,
            // UNC separator, or alternate data stream by the host.
            if comp.contains(':') || comp.contains('\\') {
                return Err(err(ENOENT));
            }
            if comp
                .chars()
                .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
            {
                return Err(err(ENOENT));
            }
        }
        Ok(())
    }

    fn splice_target(
        &self,
        cur: &mut Vec<String>,
        pending: &mut VecDeque<String>,
        target: &str,
        symlinks: &mut usize,
    ) -> Result<(), VfsError> {
        *symlinks += 1;
        if *symlinks > MAX_SYMLINK_DEPTH {
            return Err(err(ELOOP));
        }
        if target.is_empty() {
            return Err(err(ENOENT));
        }
        if target.len() >= MAXPATHLEN {
            return Err(err(ENAMETOOLONG));
        }
        if target.starts_with('/') {
            // Absolute symlink targets are re-rooted: at the share root for
            // symlinks inside a shared folder, otherwise at the guest root.
            if let Some(root_len) = self.share_root_len(cur) {
                cur.truncate(root_len);
            } else {
                cur.clear();
            }
        } else if let Some(root_len) = self.share_root_len(cur) {
            if cur.len() > root_len {
                cur.pop();
            }
        } else {
            cur.pop();
        }
        for c in target.split('/').filter(|s| !s.is_empty()).rev() {
            pending.push_front(c.to_string());
        }
        Ok(())
    }

    /// Resolves `path` against `base` within the guest namespace.
    fn resolve(
        &self,
        base: &[String],
        path: &str,
        follow_final: bool,
        no_follow_any: bool,
    ) -> Result<Resolved, VfsError> {
        if path.is_empty() {
            return Err(err(ENOENT));
        }
        if path.as_bytes().contains(&0) {
            return Err(err(EINVAL));
        }
        if path.len() >= MAXPATHLEN {
            return Err(err(ENAMETOOLONG));
        }
        let mut cur: Vec<String> = if path.starts_with('/') {
            Vec::new()
        } else {
            base.to_vec()
        };
        let mut pending: VecDeque<String> = path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let mut symlinks = 0usize;

        while let Some(comp) = pending.pop_front() {
            if comp == "." {
                continue;
            }
            if comp == ".." {
                // Clamp at the guest root and at a shared folder's root; `..`
                // can never climb above either.
                if let Some(root_len) = self.share_root_len(&cur)
                    && cur.len() <= root_len
                {
                    continue;
                }
                cur.pop();
                continue;
            }
            // Crossing out of the `/System/Volumes/Data` mount point into its
            // root moves into the Data-root view (the canonical guest root
            // namespace).  `..` above is processed before this crossing, so
            // `/System/Volumes/Data/..` correctly yields `/System/Volumes`.
            if cur.len() == 3 && cur[0] == "System" && cur[1] == "Volumes" && cur[2] == "Data" {
                cur.clear();
            }
            Self::validate_component(&comp)?;
            cur.push(comp);
            Self::normalize_guest_alias(&mut cur);

            // Synthetic `/System/Volumes` mount directory and the Data
            // mount point itself bypass host lookups so the namespace exists
            // even when the extracted tree lacks `/System/Volumes`.
            if cur.len() == 3 && cur[0] == "System" && cur[1] == "Volumes" && cur[2] == "Data" {
                if pending.is_empty() {
                    break;
                }
                continue;
            }
            if cur.len() == 1
                && cur[0] == "System"
                && pending.front().map(String::as_str) == Some("Volumes")
            {
                continue;
            }
            if cur.len() == 2 && cur[0] == "System" && cur[1] == "Volumes" {
                if pending.is_empty() {
                    break;
                }
                if pending.front().map(String::as_str) == Some("Data") {
                    continue;
                }
            }

            // `/Volumes` is always a synthetic mount-point directory, matching
            // macOS. `/Volumes/Shared/<name>` is synthesized only while shared
            // folders are configured; unknown shares are absent.
            if cur.first().map(String::as_str) == Some("Volumes") {
                match cur.len() {
                    1 => {
                        if pending.is_empty() {
                            break;
                        }
                        continue;
                    }
                    2 if self.shares.is_empty() => {}
                    2 if cur[1] == "Shared" => {
                        if pending.is_empty() {
                            break;
                        }
                        continue;
                    }
                    3 if !self.shares.is_empty() && cur[1] == "Shared" => {
                        if !self.shares.iter().any(|s| s.name == cur[2]) {
                            return Err(err(ENOENT));
                        }
                        if pending.is_empty() {
                            break;
                        }
                        continue;
                    }
                    _ => {}
                }
            }

            // Synthetic /dev subtree takes precedence over the host tree.
            if cur.first().map(String::as_str) == Some("dev") {
                match cur.len() {
                    1 => {
                        if pending.is_empty() {
                            break;
                        }
                        continue;
                    }
                    2 => {
                        let name = cur[1].clone();
                        if name == "fd" || name == "pts" {
                            if pending.is_empty() {
                                break;
                            }
                            continue;
                        }
                        if let Some(target) = dev_alias_target(&name) {
                            if no_follow_any {
                                return Err(err(ELOOP));
                            }
                            if pending.is_empty() && !follow_final {
                                break;
                            }
                            self.splice_target(&mut cur, &mut pending, target, &mut symlinks)?;
                            continue;
                        }
                        if DevKind::from_name(&name).is_none() {
                            return Err(err(ENOENT));
                        }
                        if pending.is_empty() {
                            break;
                        }
                        return Err(err(ENOTDIR));
                    }
                    3 if cur[1] == "fd" => {
                        let Some(fd) = parse_dev_fd_name(&cur[2]) else {
                            return Err(err(ENOENT));
                        };
                        if fd >= 3 && !self.fds.contains_key(&fd) {
                            return Err(err(EBADF));
                        }
                        if pending.is_empty() {
                            break;
                        }
                        return Err(err(ENOTDIR));
                    }
                    3 if cur[1] == "pts" => {
                        if parse_dev_fd_name(&cur[2]).is_none() {
                            return Err(err(ENOENT));
                        }
                        if pending.is_empty() {
                            break;
                        }
                        return Err(err(ENOTDIR));
                    }
                    _ => return Err(err(ENOTDIR)),
                }
            }

            // Filesystem socket entries created by `bind(AF_UNIX)` live in a
            // synthetic namespace layered over host/Data-overlay paths.
            let cur_guest = guest_string(&cur);
            if self.socket_nodes.borrow().contains_key(&cur_guest) {
                if pending.is_empty() {
                    return Ok(Resolved::Socket { guest: cur_guest });
                }
                return Err(err(ENOTDIR));
            }

            let mut chosen = None;
            for (host, overlay) in self.host_candidates_for(&cur) {
                match fs::symlink_metadata(&host) {
                    Ok(meta) => {
                        chosen = Some((host, overlay, meta));
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(io_err(e)),
                }
            }
            let Some((host, overlay, meta)) = chosen else {
                let guest = guest_string(&cur);
                if pending.is_empty() && vfiles::file_at(&guest).is_some() {
                    break;
                }
                if vfiles::is_dir(&guest) {
                    if pending.is_empty() {
                        break;
                    }
                    continue;
                }
                if let Some(target) = synthetic_missing_helper_alias(&guest)
                    && let Some((alias_host, alias_meta)) =
                        self.helper_fallback_host(target)
                {
                    // Keep the helper's requested guest path/inode while
                    // backing reads with the no-op helper image.
                    if pending.is_empty() {
                        return Ok(Resolved::Host {
                            host: alias_host,
                            guest,
                            meta: alias_meta,
                            kind: HostKind::File,
                            overlay: false,
                        });
                    }
                    return Err(err(ENOTDIR));
                }
                return Err(err(ENOENT));
            };
            let is_last = pending.is_empty();
            let ft = meta.file_type();
            let marker_target = if overlay {
                self.overlay_symlink_read(&guest_string(&cur))
            } else {
                None
            };
            let is_symlink = ft.is_symlink() || marker_target.is_some();
            if is_symlink {
                if no_follow_any {
                    return Err(err(ELOOP));
                }
                if follow_final || !is_last {
                    let target = match marker_target {
                        Some(target) => target,
                        None => fs::read_link(&host)
                            .map_err(io_err)?
                            .to_string_lossy()
                            .into_owned(),
                    };
                    self.splice_target(&mut cur, &mut pending, &target, &mut symlinks)?;
                    continue;
                }
            }
            if !is_last && !ft.is_dir() {
                // Windows-extracted trees may contain a regular file whose
                // contents are the target of what was originally a symlink.
                if ft.is_file()
                    && let Some(target) = soft_link_target(&host, &meta)
                {
                    if no_follow_any {
                        return Err(err(ELOOP));
                    }
                    self.splice_target(&mut cur, &mut pending, &target, &mut symlinks)?;
                    continue;
                }
                return Err(err(ENOTDIR));
            }
        }

        if cur.first().map(String::as_str) == Some("dev") {
            let guest = guest_string(&cur);
            return match cur.len() {
                1 => Ok(Resolved::DevDir { guest }),
                2 => {
                    let name = cur[1].as_str();
                    if name == "fd" {
                        Ok(Resolved::DevFdDir { guest })
                    } else if name == "pts" {
                        Ok(Resolved::DevPtsDir { guest })
                    } else if let Some(target) = dev_alias_target(name) {
                        Ok(Resolved::DevSymlink { target, guest })
                    } else {
                        match DevKind::from_name(name) {
                            Some(kind) => Ok(Resolved::Dev { kind, guest }),
                            None => Err(err(ENOENT)),
                        }
                    }
                }
                3 if cur[1] == "fd" => match parse_dev_fd_name(&cur[2]) {
                    Some(fd) if fd < 3 || self.fds.contains_key(&fd) => {
                        Ok(Resolved::DevFd { fd, guest })
                    }
                    Some(_) => Err(err(EBADF)),
                    None => Err(err(ENOENT)),
                },
                3 if cur[1] == "pts" => match cur[2].parse::<u32>() {
                    Ok(id) if !cur[2].is_empty() && cur[2].bytes().all(|b| b.is_ascii_digit()) => {
                        Ok(Resolved::DevPts { id, guest })
                    }
                    _ => Err(err(ENOENT)),
                },
                _ => Err(err(ENOTDIR)),
            };
        }
        if (cur.len() == 2 && cur[0] == "System" && cur[1] == "Volumes")
            || (cur.len() == 3 && cur[0] == "System" && cur[1] == "Volumes" && cur[2] == "Data")
        {
            return Ok(Resolved::VirtualDir {
                guest: guest_string(&cur),
            });
        }
        if cur.first().map(String::as_str) == Some("Volumes")
            && (cur.len() == 1
                || (!self.shares.is_empty() && cur.len() == 2 && cur[1] == "Shared"))
        {
            return Ok(Resolved::VirtualDir {
                guest: guest_string(&cur),
            });
        }
        let mut chosen = None;
        for (host, overlay) in self.host_candidates_for(&cur) {
            match fs::symlink_metadata(&host) {
                Ok(meta) => {
                    chosen = Some((host, overlay, meta));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(io_err(e)),
            }
        }
        let guest = guest_string(&cur);
        if let Some((host, overlay, meta)) = chosen {
            let kind = if overlay && self.overlay_symlink_read(&guest).is_some() {
                HostKind::Symlink
            } else {
                host_kind(&meta)
            };
            return Ok(Resolved::Host {
                host,
                guest,
                meta,
                kind,
                overlay,
            });
        }
        if let Some(file) = vfiles::file_at(&guest) {
            return Ok(Resolved::VirtualFile {
                guest,
                data: file.data,
            });
        }
        if vfiles::is_dir(&guest) {
            return Ok(Resolved::VirtualDir { guest });
        }
        Err(err(ENOENT))
    }

    fn resolve_from_cwd(&self, path: &str, follow_final: bool) -> Result<Resolved, VfsError> {
        let base = Self::split_guest(&self.cwd);
        self.resolve(&base, path, follow_final, false)
    }

    // -- metadata synthesis -------------------------------------------------

    fn stat_for_resolved(&self, resolved: &Resolved) -> Stat64 {
        match resolved {
            Resolved::Host {
                guest,
                meta,
                kind,
                overlay,
                ..
            } => self.host_stat(guest, meta, *kind, *overlay),
            Resolved::Dev { kind, guest } => Stat64 {
                st_dev: DEVFS_DEV,
                st_mode: if kind.is_block() {
                    S_IFBLK | 0o660
                } else if kind.is_raw_disk() {
                    S_IFCHR | 0o660
                } else {
                    S_IFCHR | 0o666
                },
                st_nlink: 1,
                st_ino: inode_of(guest),
                st_rdev: kind.rdev(),
                st_blksize: IO_BLOCK_SIZE as i32,
                ..Default::default()
            },
            Resolved::DevPts { id, guest } => Stat64 {
                st_dev: DEVFS_DEV,
                st_mode: S_IFCHR | 0o620,
                st_nlink: 1,
                st_ino: inode_of(guest),
                st_rdev: 0x1000_0000 | *id as i32,
                st_blksize: IO_BLOCK_SIZE as i32,
                ..Default::default()
            },
            Resolved::DevDir { guest }
            | Resolved::DevFdDir { guest }
            | Resolved::DevPtsDir { guest }
            | Resolved::VirtualDir { guest } => synthetic_dir_stat(guest),
            Resolved::DevFd { fd, guest } => self.dev_fd_stat(*fd, guest),
            Resolved::DevSymlink { target, guest } => synthetic_symlink_stat(guest, target.len()),
            Resolved::VirtualFile { guest, data } => virtual_file_stat(guest, data.len()),
            Resolved::Socket { guest } => {
                let mut st = synthetic_socket_stat(SOCK_STREAM);
                st.st_mode = S_IFSOCK | 0o755;
                st.st_ino = inode_of(guest);
                st
            }
        }
    }

    /// Metadata snapshot for `/dev/fd/<fd>` (`stat` path view): follows the
    /// backing descriptor's metadata and masks access/execute bits according
    /// to its open mode. Console slots 0/1/2 report the synthetic console.
    pub fn dev_fd_stat(&self, fd: i32, guest: &str) -> Stat64 {
        if fd >= 3
            && let Ok(mut st) = self.fstat(fd)
        {
            if let Ok(flags) = self.fd_status_flags(fd) {
                mask_fdesc_mode(&mut st, flags);
            }
            return st;
        }
        console_dev_stat(guest, fd)
    }

    fn list_dir_items(&self, comps: &[String], guest: &str) -> Result<Vec<DirEntryItem>, VfsError> {
        let mut items = Vec::new();
        items.push(DirEntryItem {
            name: ".".to_string(),
            ino: inode_of(guest),
            dtype: DT_DIR,
        });
        items.push(DirEntryItem {
            name: "..".to_string(),
            ino: inode_of(&parent_of(guest)),
            dtype: DT_DIR,
        });

        let mut children: Vec<DirEntryItem> = Vec::new();
        if guest == "/System/Volumes" {
            // The synthetic APFS volume mount directory. Keep any real
            // base-tree entries as well as the modeled Data mount point.
            let mut names: Vec<(String, u8)> = vec![("Data".to_string(), DT_DIR)];
            if let Ok(rd) = fs::read_dir(self.root.join("System").join("Volumes")) {
                for ent in rd.flatten() {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    if name == "." || name == ".." || name == "Data" {
                        continue;
                    }
                    let dtype = fs::symlink_metadata(ent.path())
                        .map(|meta| dtype_from_meta(&meta))
                        .unwrap_or(DT_UNKNOWN);
                    names.push((name, dtype));
                }
            }
            names.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, dtype) in names {
                let child_guest = format!("/System/Volumes/{name}");
                children.push(DirEntryItem {
                    ino: inode_of(&child_guest),
                    name,
                    dtype,
                });
            }
        } else if guest == "/System/Volumes/Data" {
            // Data-volume root view: persistent Data-root entries merged with
            // read-only system-root entries (the Data namespace mirrors the
            // guest root through firmlinks).
            let mut names: BTreeMap<String, u8> = BTreeMap::new();
            if let Some(data) = &self.data_root
                && let Ok(rd) = fs::read_dir(data)
            {
                for ent in rd.flatten() {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    if name == "." || name == ".." || name == SIDECAR_MARKER {
                        continue;
                    }
                    let dtype = fs::symlink_metadata(ent.path())
                        .map(|meta| dtype_from_meta(&meta))
                        .unwrap_or(DT_UNKNOWN);
                    names.insert(name, dtype);
                }
            }
            if let Ok(rd) = fs::read_dir(&self.root) {
                for ent in rd.flatten() {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    if name == "." || name == ".." || name == "dev" || name == "Volumes" {
                        continue;
                    }
                    names
                        .entry(name)
                        .or_insert_with(|| {
                            fs::symlink_metadata(ent.path())
                                .map(|meta| dtype_from_meta(&meta))
                                .unwrap_or(DT_UNKNOWN)
                        });
                }
            }
            for (name, dtype) in names {
                let linked = format!("/System/Volumes/Data/{name}");
                let canonical = self
                    .resolve(&[], &linked, false, false)
                    .map(|r| resolved_guest(&r).to_string())
                    .unwrap_or(linked);
                children.push(DirEntryItem {
                    ino: inode_of(&canonical),
                    name,
                    dtype,
                });
            }
        } else if guest == "/dev" {
            let mut names: Vec<(String, u8)> = DevKind::SORTED
                .iter()
                .map(|dev| {
                    let dtype = if dev.is_block() { DT_BLK } else { DT_CHR };
                    (dev.name().to_string(), dtype)
                })
                .collect();
            names.push(("fd".to_string(), DT_DIR));
            names.push(("pts".to_string(), DT_DIR));
            names.push(("stdin".to_string(), DT_LNK));
            names.push(("stdout".to_string(), DT_LNK));
            names.push(("stderr".to_string(), DT_LNK));
            names.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, dtype) in names {
                let child_guest = format!("/dev/{name}");
                children.push(DirEntryItem {
                    ino: inode_of(&child_guest),
                    name,
                    dtype,
                });
            }
        } else if guest == "/dev/pts" {
            // Pseudo-terminal slave directory. Dynamic slave nodes are
            // synthesized by the kernel tty layer when opened/stat'ed; the
            // directory itself lists only . and ..
        } else if guest == "/dev/fd" {
            // XNU's fdesc readdir enumerates currently open descriptors in
            // numeric order. Console slots 0/1/2 always exist in the kernel.
            let mut fds: Vec<i32> = vec![0, 1, 2];
            fds.extend(self.fds.keys().copied());
            fds.sort_unstable();
            fds.dedup();
            for fd in fds {
                let child_guest = format!("/dev/fd/{fd}");
                children.push(DirEntryItem {
                    ino: inode_of(&child_guest),
                    name: fd.to_string(),
                    dtype: DT_UNKNOWN,
                });
            }
        } else if !self.shares.is_empty() && guest == "/Volumes/Shared" {
            for share in &self.shares {
                let child_guest = join_guest(guest, &share.name);
                children.push(DirEntryItem {
                    ino: inode_of(&child_guest),
                    name: share.name.clone(),
                    dtype: DT_DIR,
                });
            }
            children.sort_by(|a, b| a.name.cmp(&b.name));
        } else if guest == "/Volumes" {
            // Any real entries in the base tree's /Volumes plus "Shared" when
            // shared folders are configured.
            if let Ok(rd) = fs::read_dir(self.root.join("Volumes")) {
                for ent in rd.flatten() {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    if name == "Shared" || name == "." || name == ".." {
                        continue;
                    }
                    let dtype = fs::symlink_metadata(ent.path())
                        .map(|meta| dtype_from_meta(&meta))
                        .unwrap_or(DT_UNKNOWN);
                    let child_guest = join_guest(guest, &name);
                    children.push(DirEntryItem {
                        ino: inode_of(&child_guest),
                        name,
                        dtype,
                    });
                }
            }
            if !self.shares.is_empty() {
                children.push(DirEntryItem {
                    ino: inode_of("/Volumes/Shared"),
                    name: "Shared".to_string(),
                    dtype: DT_DIR,
                });
            }
            children.sort_by(|a, b| a.name.cmp(&b.name));
        } else {
            let candidates = self.host_candidates_for(comps);
            let mut dirs: Vec<PathBuf> = Vec::new();
            for (host, _) in &candidates {
                if fs::symlink_metadata(host)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
                {
                    dirs.push(host.clone());
                }
            }
            if dirs.is_empty() && !vfiles::is_dir(guest) {
                let host = candidates
                    .first()
                    .map(|(host, _)| host.clone())
                    .unwrap_or_else(|| self.host_path(comps));
                fs::read_dir(&host).map_err(io_err)?;
            }
            let mut names: Vec<String> = Vec::new();
            for dir in &dirs {
                let Ok(rd) = fs::read_dir(dir) else {
                    continue;
                };
                for ent in rd {
                    let ent = ent.map_err(io_err)?;
                    let name = ent.file_name().to_string_lossy().into_owned();
                    if name != "." && name != ".." {
                        names.push(name);
                    }
                }
            }
            if guest == "/" {
                // /dev, an explicit persistent /private mount and /Volumes are
                // synthetic mount points. The automatic scratch overlay keeps
                // the historic minimal root listing otherwise.
                names.retain(|n| n != "dev");
                names.push("dev".to_string());
                if self.data_root.is_some() && self.auto_data.is_none() {
                    names.retain(|n| n != "private");
                    names.push("private".to_string());
                    // /Library is a firmlink onto the Data volume and holds
                    // the user Metal bundle directory.
                    names.retain(|n| n != "Library");
                    names.push("Library".to_string());
                }
                names.retain(|n| n != "Volumes");
                names.push("Volumes".to_string());
                if self.auto_data.is_none()
                    && let Some(data) = &self.data_root
                {
                    for root in crate::volume::DATA_FIRMLINK_ROOTS {
                        if data.join(root).is_dir() && !names.iter().any(|n| n == root) {
                            names.push(root.to_string());
                        }
                    }
                }
            }
            if guest == "/usr"
                && self.auto_data.is_none()
                && self
                    .data_root
                    .as_ref()
                    .is_some_and(|data| data.join("usr/local").is_dir())
                && !names.iter().any(|n| n == "local")
            {
                names.push("local".to_string());
            }
            // Include bound socket entries directly under this directory.
            let socket_prefix = if guest == "/" {
                "/".to_string()
            } else {
                format!("{guest}/")
            };
            for path in self.socket_nodes.borrow().keys() {
                if let Some(rest) = path.strip_prefix(&socket_prefix)
                    && !rest.contains('/')
                    && !names.iter().any(|n| n == rest)
                {
                    names.push(rest.to_string());
                }
            }
            // Virtual fallback children are listed in subdirectories (both
            // synthetic and host-backed), but the root listing stays exactly
            // the extracted tree plus the `/dev` mount point so `ls /` is not
            // polluted by synthetic ancestor directories.
            if guest != "/" {
                for (name, _is_file) in vfiles::children_of(guest) {
                    if !names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                        names.push(name.to_string());
                    }
                }
            }
            names.sort();
            names.dedup();
            for name in names {
                if name == "." || name == ".." {
                    continue;
                }
                let child_guest = join_guest(guest, &name);
                if child_guest == "/dev" || child_guest == "/Volumes" {
                    children.push(DirEntryItem {
                        ino: inode_of(&child_guest),
                        name,
                        dtype: DT_DIR,
                    });
                    continue;
                }
                let mut dtype = DT_UNKNOWN;
                let mut host_found = false;
                if self.socket_nodes.borrow().contains_key(&child_guest) {
                    dtype = DT_SOCK;
                    host_found = true;
                } else if self.overlay_symlink_read(&child_guest).is_some() {
                    dtype = DT_LNK;
                    host_found = true;
                } else {
                    for dir in &dirs {
                        if let Ok(meta) = fs::symlink_metadata(dir.join(&name)) {
                            dtype = dtype_from_meta(&meta);
                            host_found = true;
                            break;
                        }
                    }
                }
                if !host_found {
                    if vfiles::file_at(&child_guest).is_some() {
                        dtype = DT_REG;
                    } else if vfiles::is_dir(&child_guest) {
                        dtype = DT_DIR;
                    } else if let Ok(resolved) = self.resolve(&[], &child_guest, false, false) {
                        dtype = match resolved {
                            Resolved::Host { kind, .. } => match kind {
                                HostKind::File => DT_REG,
                                HostKind::Dir => DT_DIR,
                                HostKind::Symlink => DT_LNK,
                                HostKind::Other => DT_UNKNOWN,
                            },
                            Resolved::Dev { kind, .. } => {
                                if kind.is_block() {
                                    DT_BLK
                                } else {
                                    DT_CHR
                                }
                            }
                            Resolved::DevDir { .. }
                            | Resolved::DevFdDir { .. }
                            | Resolved::DevPtsDir { .. }
                            | Resolved::VirtualDir { .. } => DT_DIR,
                            Resolved::DevSymlink { .. } => DT_LNK,
                            Resolved::DevFd { .. } => DT_UNKNOWN,
                            Resolved::VirtualFile { .. } => DT_REG,
                            Resolved::DevPts { .. } => DT_CHR,
                            Resolved::Socket { .. } => DT_SOCK,
                        };
                    }
                }
                children.push(DirEntryItem {
                    ino: inode_of(&child_guest),
                    name,
                    dtype,
                });
            }
        }
        items.extend(children);
        Ok(items)
    }

    fn alloc_fd_from(&self, min: i32) -> Result<i32, VfsError> {
        for fd in min.max(FIRST_FD)..MAX_OPEN_FDS {
            if !self.fds.contains_key(&fd) && !self.reserved.contains(&fd) {
                return Ok(fd);
            }
        }
        Err(err(EMFILE))
    }

    fn alloc_two_fds(&self) -> Result<(i32, i32), VfsError> {
        let mut first: Option<i32> = None;
        for fd in FIRST_FD..MAX_OPEN_FDS {
            if !self.fds.contains_key(&fd) && !self.reserved.contains(&fd) {
                if let Some(a) = first {
                    return Ok((a, fd));
                }
                first = Some(fd);
            }
        }
        Err(err(EMFILE))
    }

    // -- pipes --------------------------------------------------------------

    /// Creates an anonymous pipe: returns `(read_fd, write_fd)`. The pipe
    /// holds up to [`ipc::PIPE_CAPACITY`] (16 KiB) bytes and starts with one
    /// read and one write descriptor.
    pub fn pipe(&mut self) -> Result<(i32, i32), VfsError> {
        let (rfd, wfd) = self.alloc_two_fds()?;
        let read_ofd = self.next_ofd_id();
        let write_ofd = self.next_ofd_id();
        if let Some(client) = self.broker.clone() {
            let (rh, wh, capacity) = client.pipe_create()?;
            let make = |writer: bool, handle: u64, ofd: u64| {
                let kind = Kind::BrokerPipe {
                    client: client.clone(),
                    handle,
                    writer,
                    capacity,
                };
                let mut stat = synthetic_fifo_stat();
                stat.st_blksize = capacity as i32;
                OpenFile {
                    kind,
                    offset: 0,
                    flags: if writer { O_WRONLY } else { O_RDONLY },
                    guest_path: "pipe".to_string(),
                    stat,
                    writable: false,
                    extra: locks::OfdState::new(ofd),
                }
            };
            self.fds.insert(
                rfd,
                FdEntry {
                    file: Rc::new(RefCell::new(make(false, rh, read_ofd))),
                    fd_flags: 0,
                },
            );
            self.fds.insert(
                wfd,
                FdEntry {
                    file: Rc::new(RefCell::new(make(true, wh, write_ofd))),
                    fd_flags: 0,
                },
            );
            return Ok((rfd, wfd));
        }
        let mut state = PipeState::new();
        state.readers = 1;
        state.writers = 1;
        let state = Rc::new(RefCell::new(state));
        let make = |writer: bool, ofd: u64| {
            let kind = Kind::Pipe {
                state: Rc::clone(&state),
                writer,
            };
            let mut stat = synthetic_fifo_stat();
            stat.st_blksize = ipc::PIPE_CAPACITY as i32;
            OpenFile {
                kind,
                offset: 0,
                flags: if writer { O_WRONLY } else { O_RDONLY },
                guest_path: "pipe".to_string(),
                stat,
                writable: false,
                extra: locks::OfdState::new(ofd),
            }
        };
        self.fds.insert(
            rfd,
            FdEntry {
                file: Rc::new(RefCell::new(make(false, read_ofd))),
                fd_flags: 0,
            },
        );
        self.fds.insert(
            wfd,
            FdEntry {
                file: Rc::new(RefCell::new(make(true, write_ofd))),
                fd_flags: 0,
            },
        );
        Ok((rfd, wfd))
    }

    // -- sockets (AF_UNIX only) --------------------------------------------

    /// `socket(domain, type, protocol)`: only local `AF_UNIX` stream and
    /// datagram sockets are supported. The returned descriptor is unconnected
    /// (`read`/`write` return `ENOTCONN`, `shutdown` returns `ENOTCONN`).
    pub fn socket(&mut self, domain: i32, sock_type: i32, protocol: i32) -> Result<i32, VfsError> {
        if domain != AF_UNIX {
            return Err(err(EAFNOSUPPORT));
        }
        if protocol != 0 {
            return Err(err(EPROTONOSUPPORT));
        }
        let Some(kind) = SocketType::from_wire(sock_type) else {
            return Err(err(EPROTOTYPE));
        };
        if sock_type != kind.wire() {
            return Err(err(EPROTOTYPE));
        }
        let fd = self.alloc_fd_from(FIRST_FD)?;
        let ofd = self.next_ofd_id();
        let endpoint = match kind {
            SocketType::Datagram => {
                if let Some(client) = self.broker.clone() {
                    let handle = client.dgram_create()?;
                    SocketEndpoint::BrokerDatagram {
                        client,
                        handle,
                        local: None,
                        peer: None,
                    }
                } else {
                    SocketEndpoint::Datagram {
                        state: Rc::new(RefCell::new(DgramState::new())),
                        node: None,
                    }
                }
            }
            _ => SocketEndpoint::Unconnected {
                sock_type: kind,
                local: None,
            },
        };
        let of = OpenFile {
            kind: Kind::Socket(endpoint),
            offset: 0,
            flags: O_RDWR,
            guest_path: "socket".to_string(),
            stat: synthetic_socket_stat(kind.wire()),
            writable: false,
            extra: locks::OfdState::new(ofd),
        };
        self.fds.insert(
            fd,
            FdEntry {
                file: Rc::new(RefCell::new(of)),
                fd_flags: 0,
            },
        );
        Ok(fd)
    }

    /// Installs a kernel-created `AF_INET`/`AF_INET6` socket endpoint under a
    /// newly allocated descriptor.
    pub fn install_net_socket(
        &mut self,
        ops: Rc<RefCell<dyn NetSocketOps>>,
    ) -> Result<i32, VfsError> {
        let (sock_type, domain) = {
            let o = ops.borrow();
            (o.socket_type(), o.domain())
        };
        let fd = self.alloc_fd_from(FIRST_FD)?;
        let ofd = self.next_ofd_id();
        let kind = SocketType::from_wire(sock_type).unwrap_or(SocketType::Stream);
        let guest_path = if domain == 30 { "socket6" } else { "socket4" };
        let of = OpenFile {
            kind: Kind::Socket(SocketEndpoint::Net(ops)),
            offset: 0,
            flags: O_RDWR,
            guest_path: guest_path.to_string(),
            stat: synthetic_socket_stat(kind.wire()),
            writable: false,
            extra: locks::OfdState::new(ofd),
        };
        self.fds.insert(
            fd,
            FdEntry {
                file: Rc::new(RefCell::new(of)),
                fd_flags: 0,
            },
        );
        Ok(fd)
    }

    /// Returns the network-stack endpoint for `fd` when it is an
    /// `AF_INET`/`AF_INET6` socket.
    pub fn net_ops(&self, fd: i32) -> Result<Option<Rc<RefCell<dyn NetSocketOps>>>, VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        Ok(match &of.kind {
            Kind::Socket(SocketEndpoint::Net(ops)) => Some(Rc::clone(ops)),
            _ => None,
        })
    }

    /// True when `fd` is an open network-stack socket.
    pub fn is_net_socket(&self, fd: i32) -> bool {
        self.net_ops(fd).ok().flatten().is_some()
    }

    /// `socketpair(domain, type, protocol)`: creates a connected bidirectional
    /// `AF_UNIX` pair and returns `(fd0, fd1)`.
    pub fn socketpair(
        &mut self,
        domain: i32,
        sock_type: i32,
        protocol: i32,
    ) -> Result<(i32, i32), VfsError> {
        if domain != AF_UNIX {
            return Err(err(EAFNOSUPPORT));
        }
        if protocol != 0 {
            return Err(err(EPROTONOSUPPORT));
        }
        let Some(kind) = SocketType::from_wire(sock_type) else {
            return Err(err(EPROTOTYPE));
        };
        if sock_type != kind.wire() {
            return Err(err(EPROTOTYPE));
        }
        let (fd0, fd1) = self.alloc_two_fds()?;
        let ofd0 = self.next_ofd_id();
        let ofd1 = self.next_ofd_id();
        if let Some(client) = self.broker.clone() {
            let (h0, h1) = client.socketpair(kind.wire())?;
            for (fd, handle, ofd) in [(fd0, h0, ofd0), (fd1, h1, ofd1)] {
                let of = OpenFile {
                    kind: Kind::Socket(SocketEndpoint::BrokerStream {
                        client: client.clone(),
                        handle,
                        sock_type: kind,
                        local: None,
                        peer: None,
                    }),
                    offset: 0,
                    flags: O_RDWR,
                    guest_path: "socket".to_string(),
                    stat: synthetic_socket_stat(kind.wire()),
                    writable: false,
                    extra: locks::OfdState::new(ofd),
                };
                self.fds.insert(
                    fd,
                    FdEntry {
                        file: Rc::new(RefCell::new(of)),
                        fd_flags: 0,
                    },
                );
            }
            return Ok((fd0, fd1));
        }
        let mut state = SocketPairState::new(kind);
        state.open = [1, 1];
        let state = Rc::new(RefCell::new(state));
        for (fd, index) in [(fd0, 0usize), (fd1, 1usize)] {
            let ofd = if index == 0 { ofd0 } else { ofd1 };
            let of = OpenFile {
                kind: Kind::Socket(SocketEndpoint::Pair {
                    state: Rc::clone(&state),
                    index,
                }),
                offset: 0,
                flags: O_RDWR,
                guest_path: "socket".to_string(),
                stat: synthetic_socket_stat(kind.wire()),
                writable: false,
                extra: locks::OfdState::new(ofd),
            };
            self.fds.insert(
                fd,
                FdEntry {
                    file: Rc::new(RefCell::new(of)),
                    fd_flags: 0,
                },
            );
        }
        Ok((fd0, fd1))
    }

    /// Socket type of a descriptor, or `None` when it is not a socket.
    pub fn socket_type(&self, fd: i32) -> Result<Option<SocketType>, VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        Ok(match &of.kind {
            Kind::Socket(SocketEndpoint::Pair { state, .. }) => Some(state.borrow().sock_type()),
            Kind::Socket(SocketEndpoint::Unconnected { sock_type, .. }) => Some(*sock_type),
            Kind::Socket(SocketEndpoint::Datagram { .. }) => Some(SocketType::Datagram),
            Kind::Socket(SocketEndpoint::Net(ops)) => {
                SocketType::from_wire(ops.borrow().socket_type())
            }
            Kind::Socket(SocketEndpoint::BrokerListener { sock_type, .. }) => Some(*sock_type),
            Kind::Socket(SocketEndpoint::BrokerStream { sock_type, .. }) => Some(*sock_type),
            Kind::Socket(SocketEndpoint::BrokerDatagram { .. }) => Some(SocketType::Datagram),
            _ => None,
        })
    }

    /// True when `fd` is a datagram socket (`AF_UNIX`/broker datagram).
    pub fn is_datagram_socket(&self, fd: i32) -> bool {
        matches!(self.socket_type(fd), Ok(Some(SocketType::Datagram)))
    }

    /// Marks an open socket descriptor as a synthetic logging sink targeting
    /// `path` (`/var/run/syslog`). The kernel intercepts writes/sends on the
    /// descriptor and routes the bytes to the shared log service.
    pub fn mark_log_sink(&mut self, fd: i32, path: &str) -> Result<(), VfsError> {
        let file = self.file_of(fd)?;
        let mut of = file.borrow_mut();
        match &of.kind {
            Kind::Socket(_) => {
                of.extra.log_sink = Some(path.to_string());
                Ok(())
            }
            _ => Err(err(ENOTSOCK)),
        }
    }

    /// True once `fd` has been marked as a synthetic logging sink.
    pub fn is_log_sink(&self, fd: i32) -> bool {
        self.file_of(fd)
            .ok()
            .and_then(|file| file.try_borrow().ok().map(|of| of.extra.log_sink.is_some()))
            .unwrap_or(false)
    }

    /// Path originally connected for a synthetic log sink descriptor.
    pub fn log_sink_path(&self, fd: i32) -> Option<String> {
        self.file_of(fd)
            .ok()
            .and_then(|file| file.try_borrow().ok().and_then(|of| of.extra.log_sink.clone()))
    }

    /// `shutdown(fd, how)` on a local socket.
    pub fn shutdown(&mut self, fd: i32, how: i32) -> Result<(), VfsError> {
        let file = self.file_of(fd)?;
        let endpoint = {
            let of = file.borrow();
            if !(0..=2).contains(&how) {
                return match &of.kind {
                    Kind::Socket(_) => Err(err(EINVAL)),
                    _ => Err(err(ENOTSOCK)),
                };
            }
            match &of.kind {
                Kind::Socket(endpoint) => endpoint.clone(),
                _ => return Err(err(ENOTSOCK)),
            }
        };
        match endpoint {
            SocketEndpoint::Pair { state, index } => {
                state.borrow_mut().shutdown(index, how)
            }
            SocketEndpoint::Unconnected { .. } => Err(err(ENOTCONN)),
            SocketEndpoint::Datagram { state, .. } => {
                let mut st = state.borrow_mut();
                if st.peer.is_none() && st.local.is_none() {
                    return Err(err(ENOTCONN));
                }
                if how == SHUT_RD || how == SHUT_RDWR {
                    st.shutdown_rd = true;
                }
                if how == SHUT_WR || how == SHUT_RDWR {
                    st.shutdown_wr = true;
                    st.peer = None;
                }
                Ok(())
            }
            SocketEndpoint::Net(ops) => ops.borrow_mut().shutdown(how),
            SocketEndpoint::BrokerListener { .. } => Err(err(ENOTCONN)),
            SocketEndpoint::BrokerStream { client, handle, .. } => {
                client.shutdown(handle, how)
            }
            SocketEndpoint::BrokerDatagram {
                client,
                handle,
                local,
                peer,
            } => {
                if local.is_none() && peer.is_none() {
                    return Err(err(ENOTCONN));
                }
                client.shutdown(handle, how)?;
                if how == SHUT_WR || how == SHUT_RDWR {
                    let mut of = file.borrow_mut();
                    if let Kind::Socket(SocketEndpoint::BrokerDatagram { peer, .. }) = &mut of.kind
                    {
                        *peer = None;
                    }
                }
                Ok(())
            }
        }
    }

    /// Minimal `setsockopt` for `SOL_SOCKET` options on local sockets.
    pub fn setsockopt(
        &mut self,
        fd: i32,
        level: i32,
        name: i32,
        value: &[u8],
    ) -> Result<(), VfsError> {
        if self.socket_type(fd)?.is_none() {
            return Err(err(ENOTSOCK));
        }
        if let Some(ops) = self.net_ops(fd)? {
            return ops.borrow_mut().setsockopt(level, name, value);
        }
        if level == SOL_LOCAL {
            return Err(err(ENOPROTOOPT));
        }
        if level != SOL_SOCKET {
            return Err(err(ENOPROTOOPT));
        }
        let int_value = || -> Result<i32, VfsError> {
            if value.len() < 4 {
                return Err(err(EINVAL));
            }
            Ok(i32::from_le_bytes([value[0], value[1], value[2], value[3]]))
        };
        match name {
            SO_NOSIGPIPE => {
                let v = int_value()?;
                let file = self.file_of(fd)?;
                file.borrow_mut().extra.nosigpipe = v != 0;
                Ok(())
            }
            SO_PASSCRED => {
                let v = int_value()?;
                let file = self.file_of(fd)?;
                file.borrow_mut().extra.passcred = v != 0;
                Ok(())
            }
            SO_SNDBUF | SO_RCVBUF => {
                let v = int_value()?;
                if v < 0 {
                    return Err(err(EINVAL));
                }
                let file = self.file_of(fd)?;
                let mut of = file.borrow_mut();
                if name == SO_SNDBUF {
                    of.extra.sndbuf = Some(v as usize);
                } else {
                    of.extra.rcvbuf = Some(v as usize);
                }
                Ok(())
            }
            SO_REUSEADDR | SO_REUSEPORT | SO_KEEPALIVE | SO_BROADCAST | SO_OOBINLINE
            | SO_SNDTIMEO | SO_RCVTIMEO => {
                let _ = int_value()?;
                Ok(())
            }
            SO_LINGER => {
                if value.len() < 8 {
                    return Err(err(EINVAL));
                }
                Ok(())
            }
            _ => Err(err(ENOPROTOOPT)),
        }
    }

    /// Returns the encoded value for `getsockopt(fd, level, name)` bounded by
    /// `valsize`.
    pub fn getsockopt_bytes(
        &self,
        fd: i32,
        level: i32,
        name: i32,
        valsize: usize,
    ) -> Result<Vec<u8>, VfsError> {
        let Some(kind) = self.socket_type(fd)? else {
            return Err(err(ENOTSOCK));
        };
        if let Some(ops) = self.net_ops(fd)? {
            return ops.borrow_mut().getsockopt(level, name, valsize);
        }
        if level == SOL_LOCAL {
            match name {
                LOCAL_PEERCRED => {
                    if !self.socket_connected(fd)? {
                        return Err(err(ENOTCONN));
                    }
                    if valsize < 76 {
                        return Err(err(EINVAL));
                    }
                    // struct xucred: cr_version, cr_uid, cr_ngroups, 2 pad,
                    // cr_groups[16]. The kernel patches identity fields.
                    let mut out = vec![0u8; 76];
                    out[8..10].copy_from_slice(&1i16.to_le_bytes());
                    Ok(out)
                }
                LOCAL_PEERPID | LOCAL_PEEREPID => {
                    if !self.socket_connected(fd)? {
                        return Err(err(ENOTCONN));
                    }
                    if valsize < 4 {
                        return Err(err(EINVAL));
                    }
                    Ok(0i32.to_le_bytes().to_vec())
                }
                _ => Err(err(ENOPROTOOPT)),
            }
        } else if level != SOL_SOCKET {
            Err(err(ENOPROTOOPT))
        } else {
            match name {
                SO_TYPE => {
                    if valsize < 4 {
                        return Err(err(EINVAL));
                    }
                    Ok(kind.wire().to_le_bytes().to_vec())
                }
                SO_ERROR => {
                    if valsize < 4 {
                        return Err(err(EINVAL));
                    }
                    Ok(0i32.to_le_bytes().to_vec())
                }
                SO_NOSIGPIPE => {
                    if valsize < 4 {
                        return Err(err(EINVAL));
                    }
                    let file = self.file_of(fd)?;
                    let v = i32::from(file.borrow().extra.nosigpipe);
                    Ok(v.to_le_bytes().to_vec())
                }
                SO_PASSCRED => {
                    if valsize < 4 {
                        return Err(err(EINVAL));
                    }
                    let file = self.file_of(fd)?;
                    let v = i32::from(file.borrow().extra.passcred);
                    Ok(v.to_le_bytes().to_vec())
                }
                SO_SNDBUF | SO_RCVBUF => {
                    if valsize < 4 {
                        return Err(err(EINVAL));
                    }
                    let file = self.file_of(fd)?;
                    let configured = {
                        let of = file.borrow();
                        if name == SO_SNDBUF {
                            of.extra.sndbuf
                        } else {
                            of.extra.rcvbuf
                        }
                    };
                    let value = configured.unwrap_or(ipc::SOCKET_CAPACITY);
                    Ok((value.min(i32::MAX as usize) as i32).to_le_bytes().to_vec())
                }
                SO_ACCEPTCONN | SO_REUSEADDR | SO_REUSEPORT | SO_KEEPALIVE | SO_BROADCAST
                | SO_OOBINLINE => {
                    if valsize < 4 {
                        return Err(err(EINVAL));
                    }
                    let value = if name == SO_ACCEPTCONN {
                        let file = self.file_of(fd)?;
                        let of = file.borrow();
                        i32::from(match &of.kind {
                            Kind::Socket(SocketEndpoint::Unconnected {
                                local: Some(node), ..
                            }) => node.borrow().listening,
                            _ => false,
                        })
                    } else {
                        0
                    };
                    Ok(value.to_le_bytes().to_vec())
                }
                SO_SNDTIMEO | SO_RCVTIMEO => {
                    if valsize < 16 {
                        return Err(err(EINVAL));
                    }
                    Ok(vec![0u8; 16])
                }
                SO_LINGER => {
                    if valsize < 8 {
                        return Err(err(EINVAL));
                    }
                    Ok(vec![0u8; 8])
                }
                _ => Err(err(ENOPROTOOPT)),
            }
        }
    }

    /// Minimal `getsockopt_i32` for `SOL_SOCKET` options on local sockets.
    /// `valsize` is the caller-supplied option buffer size.
    pub fn getsockopt_i32(
        &self,
        fd: i32,
        level: i32,
        name: i32,
        valsize: usize,
    ) -> Result<i32, VfsError> {
        let bytes = self.getsockopt_bytes(fd, level, name, valsize)?;
        if bytes.len() < 4 {
            return Err(err(EINVAL));
        }
        Ok(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    // -- POSIX shared memory ------------------------------------------------

    /// `shm_open(name, oflag, mode)`: opens or creates a named shared-memory
    /// object. Names are limited to 31 characters (Darwin `PSHMNAMLEN`).
    /// `O_ACCMODE`, `O_CREAT`, `O_EXCL` and `O_TRUNC` follow POSIX; the new
    /// descriptor always has `FD_CLOEXEC` set.
    pub fn shm_open(&mut self, name: &str, oflag: i32, mode: i32) -> Result<i32, VfsError> {
        if let Some(client) = self.broker.clone() {
            let (handle, mode, ino, size) = client.shm_open(name, oflag, mode)?;
            let status_flags = oflag & (O_ACCMODE | O_NONBLOCK | O_APPEND | O_ASYNC);
            let fd = self.alloc_fd_from(FIRST_FD)?;
            let stat = Stat64 {
                st_dev: ROOT_DEV,
                st_mode: S_IFREG | mode,
                st_nlink: 1,
                st_ino: ino,
                st_size: size as i64,
                st_blksize: IO_BLOCK_SIZE as i32,
                st_blocks: (size as i64 + 511) / 512,
                ..Default::default()
            };
            let ofd = self.next_ofd_id();
            let of = OpenFile {
                kind: Kind::BrokerShm { client, handle },
                offset: 0,
                flags: status_flags,
                guest_path: format!("shm:{name}"),
                stat,
                writable: false,
                extra: locks::OfdState::new(ofd),
            };
            self.fds.insert(
                fd,
                FdEntry {
                    file: Rc::new(RefCell::new(of)),
                    fd_flags: FD_CLOEXEC,
                },
            );
            return Ok(fd);
        }
        if name.is_empty() {
            return Err(err(EINVAL));
        }
        if name.len() > ipc::SHM_NAME_MAX {
            return Err(err(ENAMETOOLONG));
        }
        if oflag & O_ACCMODE == O_ACCMODE {
            return Err(err(EINVAL));
        }
        let existing = self.shm_objects.get(name).cloned();
        if existing.is_some() && oflag & O_CREAT != 0 && oflag & O_EXCL != 0 {
            return Err(err(EEXIST));
        }
        if existing.is_none() && oflag & O_CREAT == 0 {
            return Err(err(ENOENT));
        }
        let object = match existing {
            Some(obj) => {
                if oflag & O_TRUNC != 0 {
                    obj.borrow_mut().data.clear();
                }
                obj
            }
            None => {
                self.next_shm_ino = self.next_shm_ino.wrapping_add(1);
                let obj = Rc::new(RefCell::new(ShmObject {
                    name: name.to_string(),
                    mode: (mode & 0o7777) as u16,
                    ino: self.next_shm_ino,
                    data: Vec::new(),
                }));
                self.shm_objects.insert(name.to_string(), Rc::clone(&obj));
                obj
            }
        };
        let status_flags = oflag & (O_ACCMODE | O_NONBLOCK | O_APPEND | O_ASYNC);
        let fd = self.alloc_fd_from(FIRST_FD)?;
        let (mode, ino) = {
            let obj = object.borrow();
            (obj.mode, obj.ino)
        };
        let stat = Stat64 {
            st_dev: ROOT_DEV,
            st_mode: S_IFREG | mode,
            st_nlink: 1,
            st_ino: ino,
            st_blksize: IO_BLOCK_SIZE as i32,
            ..Default::default()
        };
        let ofd = self.next_ofd_id();
        let of = OpenFile {
            kind: Kind::Shm { object },
            offset: 0,
            flags: status_flags,
            guest_path: format!("shm:{name}"),
            stat,
            writable: false,
            extra: locks::OfdState::new(ofd),
        };
        self.fds.insert(
            fd,
            FdEntry {
                file: Rc::new(RefCell::new(of)),
                fd_flags: FD_CLOEXEC,
            },
        );
        Ok(fd)
    }

    /// `shm_unlink(name)`: removes a shared-memory name; open descriptors keep
    /// the object alive until closed.
    pub fn shm_unlink(&mut self, name: &str) -> Result<(), VfsError> {
        if let Some(client) = self.broker.clone() {
            return client.shm_unlink(name);
        }
        if name.is_empty() || name.len() > ipc::SHM_NAME_MAX {
            return Err(err(EINVAL));
        }
        match self.shm_objects.remove(name) {
            Some(_) => Ok(()),
            None => Err(err(ENOENT)),
        }
    }

    /// `ftruncate(fd, length)` for shared-memory objects (host files are on a
    /// read-only tree and report `EROFS`).
    pub fn ftruncate(&mut self, fd: i32, length: i64) -> Result<(), VfsError> {
        if length < 0 {
            return Err(err(EINVAL));
        }
        let file = self.file_of(fd)?;
        let mut of = file.borrow_mut();
        match &of.kind {
            Kind::Shm { object } => object.borrow_mut().truncate(length),
            Kind::BrokerShm { client, handle, .. } => {
                let size = client.shm_truncate(*handle, length)?;
                of.stat.st_size = size as i64;
                of.stat.st_blocks = (size as i64 + 511) / 512;
                Ok(())
            }
            Kind::Dir(_) => Err(err(EISDIR)),
            Kind::File(host) => {
                if !of.writable {
                    return Err(err(EROFS));
                }
                host.set_len(length as u64).map_err(io_err)?;
                of.stat.st_size = length;
                of.stat.st_blocks = (length + 511) / 512;
                Ok(())
            }
            Kind::Virtual(_) => Err(err(EROFS)),
            Kind::Stdio(_) => Err(err(ENOTTY)),
            _ => Err(err(EINVAL)),
        }
    }

    // -- multiplexing readiness --------------------------------------------

    /// Readiness of an open descriptor for `poll`/`select`. Console fds are
    /// handled in the kernel layer; this only covers VFS descriptors.
    pub fn poll_fd(&self, fd: i32) -> Result<FdPoll, VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        Ok(match &of.kind {
            Kind::File(_) | Kind::Dir(_) | Kind::Dev(_) | Kind::Shm { .. } => FdPoll {
                readable: true,
                writable: true,
                hup: false,
                err: false,
            },
            Kind::Virtual(_) => FdPoll {
                readable: true,
                writable: false,
                hup: false,
                err: false,
            },
            Kind::Stdio(slot) => FdPoll {
                readable: *slot == 0,
                writable: *slot != 0,
                hup: false,
                err: false,
            },
            Kind::Pipe { state, writer } => {
                let pipe = state.borrow();
                if *writer {
                    let readers = pipe.readers;
                    let full = pipe.bytes_available() >= pipe.capacity();
                    FdPoll {
                        readable: false,
                        writable: readers > 0 && !full,
                        hup: false,
                        err: readers == 0,
                    }
                } else {
                    let writers = pipe.writers;
                    let has_data = pipe.bytes_available() > 0;
                    FdPoll {
                        readable: has_data || writers == 0,
                        writable: false,
                        hup: writers == 0,
                        err: false,
                    }
                }
            }
            Kind::Socket(SocketEndpoint::Pair { state, index }) => state.borrow().poll(*index),
            Kind::Socket(SocketEndpoint::Unconnected { local, .. }) => match local {
                Some(node) => {
                    let n = node.borrow();
                    let n = &*n;
                    if n.listening {
                        FdPoll {
                            readable: !n.queue.is_empty(),
                            writable: false,
                            hup: false,
                            err: n.closed,
                        }
                    } else {
                        FdPoll::default()
                    }
                }
                None => FdPoll::default(),
            },
            Kind::Socket(SocketEndpoint::Net(ops)) => {
                let p = ops.borrow().poll();
                FdPoll {
                    readable: p.readable,
                    writable: p.writable,
                    hup: p.hup,
                    err: p.err,
                }
            }
            Kind::Socket(SocketEndpoint::BrokerStream { client, handle, .. })
            | Kind::Socket(SocketEndpoint::BrokerDatagram { client, handle, .. })
            | Kind::Socket(SocketEndpoint::BrokerListener { client, handle, .. })
            | Kind::BrokerPipe { client, handle, .. } => {
                let p = client.poll(*handle)?;
                FdPoll {
                    readable: p.readable,
                    writable: p.writable,
                    hup: p.hup,
                    err: p.err,
                }
            }
            Kind::BrokerShm { client, handle, .. } => {
                let _ = client.poll(*handle)?;
                FdPoll {
                    readable: true,
                    writable: true,
                    hup: false,
                    err: false,
                }
            }
            Kind::Socket(SocketEndpoint::Datagram { state, .. }) => {
                let st = state.borrow();
                let wake = st.shutdown_rd || !st.queue.is_empty();
                let broken = st.shutdown_wr
                    || st
                        .peer
                        .as_ref()
                        .is_some_and(|p| match self.socket_nodes.borrow().get(p) {
                            Some(node) => node.borrow().closed,
                            None => true,
                        });
                FdPoll {
                    readable: wake,
                    writable: !st.shutdown_wr && !broken,
                    hup: false,
                    err: broken,
                }
            }
        })
    }

    // -- open / close / dup -------------------------------------------------

    /// `open(path, flags)`: opens a file, directory, or synthetic device
    /// relative to the guest cwd. Write access to host-backed objects fails
    /// with `EROFS`.
    pub fn open(&mut self, path: &str, flags: i32) -> Result<i32, VfsError> {
        let base = Self::split_guest(&self.cwd);
        self.open_resolved(&base, path, flags, None)
    }

    /// `open(path, flags, mode)` with guest creation metadata (mode after
    /// umask plus owner) applied when a new overlay file is created.
    pub fn open_with_create(
        &mut self,
        path: &str,
        flags: i32,
        creation: crate::data::CreationMeta,
    ) -> Result<i32, VfsError> {
        let base = Self::split_guest(&self.cwd);
        self.open_resolved(&base, path, flags, Some(creation))
    }

    /// `openat(dirfd, path, flags)`: `dirfd` is `AT_FDCWD` or an open
    /// directory descriptor; absolute paths ignore `dirfd`.
    pub fn openat(&mut self, dirfd: i32, path: &str, flags: i32) -> Result<i32, VfsError> {
        let base = self.base_from_dirfd(dirfd, path)?;
        self.open_resolved(&base, path, flags, None)
    }

    /// `openat` with guest creation metadata for new overlay files.
    pub fn openat_with_create(
        &mut self,
        dirfd: i32,
        path: &str,
        flags: i32,
        creation: crate::data::CreationMeta,
    ) -> Result<i32, VfsError> {
        let base = self.base_from_dirfd(dirfd, path)?;
        self.open_resolved(&base, path, flags, Some(creation))
    }

    fn open_resolved(
        &mut self,
        base: &[String],
        path: &str,
        flags: i32,
        creation: Option<crate::data::CreationMeta>,
    ) -> Result<i32, VfsError> {
        let accmode = flags & O_ACCMODE;
        if accmode == O_ACCMODE {
            return Err(err(EINVAL));
        }
        let write_intent = accmode != O_RDONLY;
        let no_follow_any = flags & O_NOFOLLOW_ANY != 0;
        let follow_final = flags & O_NOFOLLOW == 0;

        let mut created_now = false;
        let mut resolved = match self.resolve(base, path, follow_final, no_follow_any) {
            Ok(r) => r,
            Err(e) if e.errno() == ENOENT && flags & O_CREAT != 0 => {
                let Some(target) = self.data_target_for_base(base, path)? else {
                    return Err(err(EROFS));
                };
                created_now = self.create_data_file(&target, creation)?;
                if !created_now && flags & O_EXCL != 0 {
                    return Err(err(EEXIST));
                }
                self.resolve(base, path, follow_final, no_follow_any)?
            }
            Err(e) => return Err(e),
        };

        if let Resolved::DevFd { fd, .. } = &resolved {
            let fd = *fd;
            return self.open_dev_fd(fd, flags);
        }

        if matches!(
            &resolved,
            Resolved::Host {
                kind: HostKind::Symlink,
                ..
            } | Resolved::DevSymlink { .. }
        ) {
            if flags & O_SYMLINK == 0 {
                return Err(err(ELOOP));
            }
            // Opening the symlink object itself is not supported.
            return Err(err(ENOTSUP));
        }
        if matches!(&resolved, Resolved::Socket { .. }) {
            return Err(err(ENXIO));
        }

        if flags & O_CREAT != 0 && flags & O_EXCL != 0 && !created_now {
            return Err(err(EEXIST));
        }
        if (write_intent || flags & O_TRUNC != 0) && self.copy_up_etc_if_needed(&resolved)? {
            resolved = self.resolve(base, path, follow_final, no_follow_any)?;
            if matches!(
                &resolved,
                Resolved::Host {
                    kind: HostKind::Symlink,
                    ..
                } | Resolved::DevSymlink { .. }
            ) {
                if flags & O_SYMLINK == 0 {
                    return Err(err(ELOOP));
                }
                return Err(err(ENOTSUP));
            }
        }
        let is_overlay = matches!(&resolved, Resolved::Host { overlay: true, .. });
        let is_dir = matches!(
            &resolved,
            Resolved::DevDir { .. }
                | Resolved::DevFdDir { .. }
                | Resolved::DevPtsDir { .. }
                | Resolved::VirtualDir { .. }
        ) || matches!(
            &resolved,
            Resolved::Host {
                kind: HostKind::Dir,
                ..
            }
        );
        let is_dev = matches!(&resolved, Resolved::Dev { .. } | Resolved::DevPts { .. });

        if write_intent {
            if is_dir {
                return Err(err(EISDIR));
            }
            if !is_dev && !is_overlay {
                return Err(err(EROFS));
            }
        }
        if flags & O_TRUNC != 0 && !is_dev {
            if is_dir {
                return Err(err(EISDIR));
            }
            if !is_overlay {
                return Err(err(EROFS));
            }
        }
        if flags & O_DIRECTORY != 0 && !is_dir {
            return Err(err(ENOTDIR));
        }

        let mut stat = self.stat_for_resolved(&resolved);
        let (kind, guest_path) = match resolved {
            Resolved::Host {
                host, guest, kind, ..
            } => match kind {
                HostKind::Dir => {
                    let comps = Self::split_guest(&guest);
                    let entries = self.list_dir_items(&comps, &guest)?;
                    (Kind::Dir(entries), guest)
                }
                HostKind::File | HostKind::Other => {
                    let mut opts = fs::OpenOptions::new();
                    match accmode {
                        O_RDONLY => {
                            opts.read(true);
                        }
                        O_WRONLY => {
                            opts.write(true);
                        }
                        O_RDWR => {
                            opts.read(true).write(true);
                        }
                        _ => return Err(err(EINVAL)),
                    }
                    if is_overlay && flags & O_TRUNC != 0 && accmode != O_RDONLY {
                        opts.truncate(true);
                    }
                    let file = opts.open(&host).map_err(io_err)?;
                    if is_overlay {
                        // O_TRUNC or an existing file's current size must be
                        // reflected in the descriptor's fstat snapshot.
                        if let Ok(meta) = fs::metadata(&host) {
                            stat = self.host_stat(&guest, &meta, host_kind(&meta), true);
                        }
                    }
                    (Kind::File(file), guest)
                }
                HostKind::Symlink => return Err(err(ELOOP)),
            },
            Resolved::Dev { kind: dev, guest } => (Kind::Dev(dev), guest),
            Resolved::DevPts { guest, .. } => (Kind::Dev(DevKind::Tty), guest),
            Resolved::DevDir { guest }
            | Resolved::DevFdDir { guest }
            | Resolved::DevPtsDir { guest }
            | Resolved::VirtualDir { guest } => {
                let comps = Self::split_guest(&guest);
                let entries = self.list_dir_items(&comps, &guest)?;
                (Kind::Dir(entries), guest)
            }
            Resolved::Socket { .. } => return Err(err(ENXIO)),
            Resolved::VirtualFile { guest, data } => (Kind::Virtual(data), guest),
            Resolved::DevFd { .. } | Resolved::DevSymlink { .. } => {
                return Err(err(EINVAL));
            }
        };

        let status_flags = Self::status_flags_from_open(flags);
        let mut fd_flags = 0u32;
        if flags & O_CLOEXEC != 0 {
            fd_flags |= FD_CLOEXEC;
        }
        if flags & O_CLOFORK != 0 {
            fd_flags |= FD_CLOFORK;
        }
        let fd = self.alloc_fd_from(FIRST_FD)?;
        let ofd_id = self.next_ofd_id();
        let extra = locks::OfdState::new(ofd_id);
        self.acquire_open_lock(stat.st_ino, ofd_id, flags)?;
        self.fds.insert(
            fd,
            FdEntry {
                file: Rc::new(RefCell::new(OpenFile {
                    kind,
                    offset: 0,
                    flags: status_flags,
                    guest_path,
                    stat,
                    writable: is_overlay,
                    extra,
                })),
                fd_flags,
            },
        );
        Ok(fd)
    }

    fn status_flags_from_open(flags: i32) -> i32 {
        flags
            & (O_ACCMODE
                | O_NONBLOCK
                | O_APPEND
                | O_ASYNC
                | O_SYNC
                | O_DSYNC
                | O_EVTONLY
                | O_DIRECTORY)
    }

    /// Resolves `path` relative to `dirfd` and, when it names `/dev/fd/<n>`
    /// (or `/dev/stdin|stdout|stderr` with `follow_final`), returns the
    /// descriptor number it refers to. Used by the kernel to honor an active
    /// stdio redirection for slots 0/1/2 before opening.
    pub fn dev_fd_target_at(
        &self,
        dirfd: i32,
        path: &str,
        follow_final: bool,
        no_follow_any: bool,
    ) -> Result<Option<i32>, VfsError> {
        let base = self.base_from_dirfd(dirfd, path)?;
        let resolved = self.resolve(&base, path, follow_final, no_follow_any)?;
        Ok(match resolved {
            Resolved::DevFd { fd, .. } => Some(fd),
            _ => None,
        })
    }

    fn install_stdio_fd(
        &mut self,
        source_fd: i32,
        min_fd: i32,
        status_flags: i32,
        fd_flags: u32,
    ) -> Result<i32, VfsError> {
        let guest = format!("/dev/fd/{source_fd}");
        let stat = self.dev_fd_stat(source_fd, &guest);
        let fd = self.alloc_fd_from(min_fd)?;
        let ofd_id = self.next_ofd_id();
        self.fds.insert(
            fd,
            FdEntry {
                file: Rc::new(RefCell::new(OpenFile {
                    kind: Kind::Stdio(source_fd),
                    offset: 0,
                    flags: status_flags,
                    guest_path: guest,
                    stat,
                    writable: false,
                    extra: locks::OfdState::new(ofd_id),
                })),
                fd_flags,
            },
        );
        Ok(fd)
    }

    /// `fcntl(F_DUPFD)`/`F_DUPFD_CLOEXEC` on a synthetic console stream slot
    /// (0/1/2) when no kernel tty owns the slot. Allocates at or above
    /// `min_fd` an fd backed by the same host standard stream.
    pub fn dup_stdio_fd(
        &mut self,
        source_fd: i32,
        min_fd: i32,
        cloexec: bool,
    ) -> Result<i32, VfsError> {
        if !(0..3).contains(&source_fd) {
            return Err(err(EBADF));
        }
        if !(0..MAX_OPEN_FDS).contains(&min_fd) {
            return Err(err(EINVAL));
        }
        let status_flags = if source_fd == 0 { O_RDONLY } else { O_WRONLY };
        let fd_flags = if cloexec { FD_CLOEXEC } else { 0 };
        self.install_stdio_fd(source_fd, min_fd, status_flags, fd_flags)
    }

    /// Opens `/dev/fd/<source_fd>` semantics: duplicate the open file
    /// description of `source_fd` (or synthesize a console stream duplicate
    /// for slots 0/1/2). Requested access must be a subset of the source
    /// descriptor's access mode (`EACCES` otherwise). The new descriptor
    /// inherits the source `FD_CLOEXEC`/`FD_CLOFORK` bits plus the open
    /// call's `O_CLOEXEC`/`O_CLOFORK` flags, matching XNU's `dupfdopen`.
    pub fn open_dev_fd(&mut self, source_fd: i32, flags: i32) -> Result<i32, VfsError> {
        let accmode = flags & O_ACCMODE;
        if accmode == O_ACCMODE {
            return Err(err(EINVAL));
        }
        if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
            return Err(err(EEXIST));
        }
        let req_read = flags & O_EVTONLY != 0 || matches!(accmode, O_RDONLY | O_RDWR);
        let req_write = matches!(accmode, O_WRONLY | O_RDWR);
        let status_flags = Self::status_flags_from_open(flags);
        let mut fd_flags = 0u32;
        if flags & O_CLOEXEC != 0 {
            fd_flags |= FD_CLOEXEC;
        }
        if flags & O_CLOFORK != 0 {
            fd_flags |= FD_CLOFORK;
        }
        if source_fd < 0 {
            return Err(err(EBADF));
        }
        if source_fd < 3 {
            let src_read = source_fd == 0;
            let src_write = source_fd != 0;
            if (req_read && !src_read) || (req_write && !src_write) {
                return Err(err(EACCES));
            }
            if flags & O_DIRECTORY != 0 {
                return Err(err(ENOTDIR));
            }
            return self.install_stdio_fd(source_fd, FIRST_FD, status_flags, fd_flags);
        }
        let entry = self.fds.get(&source_fd).ok_or_else(|| err(EBADF))?;
        let file = Rc::clone(&entry.file);
        let source_fd_flags = entry.fd_flags;
        let (src_flags, is_dir) = {
            let of = file.borrow();
            (of.flags, matches!(of.kind, Kind::Dir(_)))
        };
        let src_acc = src_flags & O_ACCMODE;
        let src_read = src_flags & O_EVTONLY != 0 || matches!(src_acc, O_RDONLY | O_RDWR);
        let src_write = matches!(src_acc, O_WRONLY | O_RDWR);
        if (req_read && !src_read) || (req_write && !src_write) {
            return Err(err(EACCES));
        }
        if flags & O_DIRECTORY != 0 && !is_dir {
            return Err(err(ENOTDIR));
        }
        fd_flags |= source_fd_flags & (FD_CLOEXEC | FD_CLOFORK);
        let newfd = self.alloc_fd_from(FIRST_FD)?;
        self.fds.insert(newfd, FdEntry { file, fd_flags });
        Ok(newfd)
    }

    /// `close(fd)`: closes a VFS descriptor, freeing its slot (and the open
    /// file description once its last descriptor is closed).  Closing any
    /// descriptor for an inode releases the process's POSIX locks on it.
    pub fn close(&mut self, fd: i32) -> Result<(), VfsError> {
        let entry = self.fds.remove(&fd).ok_or(err(EBADF))?;
        self.release_closed_fd(&entry);
        Ok(())
    }

    /// `dup(fd)`: duplicates to the lowest free descriptor (>= 3); the new
    /// descriptor has `FD_CLOEXEC` cleared and shares the open file
    /// description (and therefore its offset and status flags).
    pub fn dup(&mut self, fd: i32) -> Result<i32, VfsError> {
        let file = self.file_of(fd)?;
        let newfd = self.alloc_fd_from(FIRST_FD)?;
        self.fds.insert(newfd, FdEntry { file, fd_flags: 0 });
        Ok(newfd)
    }

    /// Installs a synthetic `Kind::Stdio(slot)` descriptor at `fd`, replacing
    /// any existing descriptor there. Used to duplicate unredirected console
    /// slots (`dup`, `dup2`, `fcntl(F_DUPFD*)` on fds 0..2) into the VFS
    /// descriptor table.
    fn install_stdio_at(&mut self, fd: i32, slot: i32, fd_flags: u32) {
        let guest = format!("/dev/fd/{slot}");
        let flags = if slot == 0 { O_RDONLY } else { O_WRONLY };
        let stat = self.dev_fd_stat(slot, &guest);
        let ofd_id = self.next_ofd_id();
        let entry = FdEntry {
            file: Rc::new(RefCell::new(OpenFile {
                kind: Kind::Stdio(slot),
                offset: 0,
                flags,
                guest_path: guest,
                stat,
                writable: false,
                extra: locks::OfdState::new(ofd_id),
            })),
            fd_flags,
        };
        if let Some(old) = self.fds.insert(fd, entry) {
            self.release_closed_fd(&old);
        }
    }

    /// `dup(2)`/`fcntl(F_DUPFD*)` on a console slot `0..=2`: allocates the
    /// lowest free descriptor `>= min`, referring to the same console stream.
    pub fn dup_stdio(&mut self, slot: i32, min: i32, cloexec: bool) -> Result<i32, VfsError> {
        if !(0..3).contains(&slot) {
            return Err(err(EBADF));
        }
        if !(0..MAX_OPEN_FDS).contains(&min) {
            return Err(err(EINVAL));
        }
        let fd = self.alloc_fd_from(min.max(FIRST_FD))?;
        self.install_stdio_at(fd, slot, if cloexec { FD_CLOEXEC } else { 0 });
        Ok(fd)
    }

    /// `dup2(console_slot, target)` for `target >= 3`: installs a console
    /// duplicate at `target`, closing any previous occupant and clearing
    /// `FD_CLOEXEC` on the new descriptor (POSIX `dup2` semantics).
    pub fn dup_stdio_at(&mut self, slot: i32, target: i32) -> Result<i32, VfsError> {
        if !(0..3).contains(&slot) || !(FIRST_FD..MAX_OPEN_FDS).contains(&target) {
            return Err(err(EBADF));
        }
        self.install_stdio_at(target, slot, 0);
        Ok(target)
    }

    /// `dup2(from, to)`: duplicates `from` onto descriptor `to` (>= 3),
    /// closing any previous occupant. `FD_CLOEXEC` is cleared on `to`.
    pub fn dup2(&mut self, from: i32, to: i32) -> Result<i32, VfsError> {
        if !(FIRST_FD..MAX_OPEN_FDS).contains(&to) {
            return Err(err(EBADF));
        }
        let file = self.file_of(from)?;
        if from == to {
            return Ok(to);
        }
        let old = self.fds.insert(to, FdEntry { file, fd_flags: 0 });
        if let Some(old) = old {
            self.release_closed_fd(&old);
        }
        Ok(to)
    }

    /// Snapshots every vnode-backed descriptor (`>= 3`) for cloning the
    /// descriptor table into a supervisor child worker. Pipes, sockets and
    /// shared-memory descriptors are skipped.
    pub fn export_fd_table(&self) -> Vec<FdSnapshot> {
        let mut out = Vec::new();
        for (&fd, entry) in &self.fds {
            if fd < FIRST_FD {
                continue;
            }
            let Ok(of) = entry.file.try_borrow() else {
                continue;
            };
            if !of.is_vnode() {
                continue;
            }
            out.push(FdSnapshot {
                fd,
                fd_flags: entry.fd_flags,
                flags: of.flags,
                offset: of.offset,
                guest_path: of.guest_path.clone(),
                writable: of.writable,
            });
        }
        out
    }

    /// Restores descriptors previously exported with [`Self::export_fd_table`]
    /// into this (fresh) VFS. Descriptors whose path can no longer be reopened
    /// are skipped. Returns the number restored.
    pub fn import_fd_table(&mut self, snapshots: &[FdSnapshot]) -> usize {
        let mut restored = 0usize;
        let mut sorted: Vec<&FdSnapshot> = snapshots.iter().collect();
        sorted.sort_by_key(|s| s.fd);
        for snap in sorted {
            if snap.fd < FIRST_FD || snap.fd >= MAX_OPEN_FDS {
                continue;
            }
            let flags = snap.flags & !(O_CREAT | O_TRUNC | O_EXCL | O_CLOEXEC | O_CLOFORK);
            let Ok(opened) = self.open(&snap.guest_path, flags) else {
                continue;
            };
            let target = if opened == snap.fd {
                opened
            } else {
                match self.dup2(opened, snap.fd) {
                    Ok(fd) => {
                        let _ = self.close(opened);
                        fd
                    }
                    Err(_) => {
                        let _ = self.close(opened);
                        continue;
                    }
                }
            };
            if snap.offset > 0 {
                let _ = self.lseek(target, snap.offset, SEEK_SET);
            }
            if let Some(entry) = self.fds.get_mut(&target) {
                entry.fd_flags = snap.fd_flags;
            }
            restored += 1;
        }
        restored
    }

    /// Exports every broker-backed descriptor (`>= 3`) for a spawned worker:
    /// asks the broker for an unowned transfer token for each handle.
    /// Returns empty when no broker is attached.
    pub fn export_broker_fds(&self) -> Vec<BrokerFdSnapshot> {
        let mut out = Vec::new();
        for (&fd, entry) in &self.fds {
            if fd < FIRST_FD {
                continue;
            }
            let Ok(of) = entry.file.try_borrow() else {
                continue;
            };
            let Some((client, handle)) = of.broker_endpoint() else {
                continue;
            };
            let Ok(token) = client.export_handle(handle) else {
                continue;
            };
            out.push(BrokerFdSnapshot {
                fd,
                fd_flags: entry.fd_flags,
                flags: of.flags,
                offset: of.offset,
                token,
            });
        }
        out
    }

    /// Imports broker-backed descriptors exported by
    /// [`Self::export_broker_fds`] into this (fresh) VFS. Requires an attached
    /// broker client. Returns the number of descriptors restored.
    pub fn import_broker_fds(&mut self, snapshots: &[BrokerFdSnapshot]) -> usize {
        let Some(broker) = self.broker.clone() else {
            return 0;
        };
        let mut restored = 0usize;
        for snap in snapshots {
            if snap.fd < FIRST_FD || snap.fd >= MAX_OPEN_FDS {
                continue;
            }
            let Ok(claimed) = broker.claim_handle(snap.token) else {
                continue;
            };
            let ofd = self.next_ofd_id();
            let of = build_claimed_openfile(&broker, claimed, snap.flags, snap.offset, ofd);
            if let Some(old) = self.fds.insert(
                snap.fd,
                FdEntry {
                    file: Rc::new(RefCell::new(of)),
                    fd_flags: snap.fd_flags,
                },
            ) {
                self.release_closed_fd(&old);
            }
            restored += 1;
        }
        restored
    }

    /// Broker handle id of an open descriptor, when it is broker-backed.
    pub fn broker_handle_of(&self, fd: i32) -> Option<u64> {
        let file = self.fds.get(&fd)?.file.try_borrow().ok()?;
        file.broker_handle()
    }

    fn broker_handles_for_fds(&self, fds: &[i32]) -> Result<Vec<u64>, VfsError> {
        let mut out = Vec::with_capacity(fds.len());
        for &fd in fds {
            let file = self.file_of(fd)?;
            let of = file.borrow();
            match of.broker_handle() {
                Some(handle) => out.push(handle),
                None => return Err(err(EOPNOTSUPP)),
            }
        }
        Ok(out)
    }

    fn insert_claimed_fd(
        &mut self,
        broker: &BrokerClient,
        claimed: ClaimedHandle,
    ) -> Result<i32, VfsError> {
        let flags = match &claimed.kind {
            ClaimedKind::Pipe { writer, .. } => {
                if *writer {
                    O_WRONLY
                } else {
                    O_RDONLY
                }
            }
            _ => O_RDWR,
        };
        let fd = match self.alloc_fd_from(FIRST_FD) {
            Ok(fd) => fd,
            Err(e) => {
                broker.close_handle(claimed.handle);
                return Err(e);
            }
        };
        let ofd = self.next_ofd_id();
        let of = build_claimed_openfile(broker, claimed, flags, 0, ofd);
        self.fds.insert(
            fd,
            FdEntry {
                file: Rc::new(RefCell::new(of)),
                fd_flags: 0,
            },
        );
        Ok(fd)
    }

    /// Closes every descriptor `>= 3` carrying `FD_CLOEXEC` whose number is
    /// not in `keep` (used by a supervisor cloning a table for `posix_spawn`).
    pub fn close_cloexec_except(&mut self, keep: &BTreeSet<i32>) -> Vec<i32> {
        let victims: Vec<i32> = self
            .fds
            .iter()
            .filter(|(fd, entry)| {
                **fd >= FIRST_FD && entry.fd_flags & FD_CLOEXEC != 0 && !keep.contains(fd)
            })
            .map(|(fd, _)| *fd)
            .collect();
        for fd in &victims {
            let _ = self.close(*fd);
        }
        victims
    }

    /// Closes every descriptor `>= 3` whose number is not in `keep`.
    pub fn close_all_except(&mut self, keep: &BTreeSet<i32>) -> Vec<i32> {
        let victims: Vec<i32> = self
            .fds
            .keys()
            .copied()
            .filter(|fd| *fd >= FIRST_FD && !keep.contains(fd))
            .collect();
        for fd in &victims {
            let _ = self.close(*fd);
        }
        victims
    }

    // -- I/O ----------------------------------------------------------------

    fn next_random(&mut self) -> u64 {
        self.rng_state = self.rng_state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 24)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 26)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 26)
    }

    fn fill_dev(&mut self, dev: DevKind, buf: &mut [u8]) -> Result<(), VfsError> {
        match dev {
            DevKind::Null => {}
            DevKind::Zero | DevKind::Full => buf.fill(0),
            DevKind::Urandom | DevKind::Random => {
                let mut i = 0;
                while i < buf.len() {
                    let bytes = self.next_random().to_le_bytes();
                    let n = (buf.len() - i).min(8);
                    buf[i..i + n].copy_from_slice(&bytes[..n]);
                    i += n;
                }
            }
            DevKind::Console | DevKind::Tty | DevKind::Ptmx => return Err(err(EAGAIN)),
            DevKind::Disk(_) | DevKind::RawDisk(_) => buf.fill(0),
        }
        Ok(())
    }

    fn read_from(
        &mut self,
        fd: i32,
        buf: &mut [u8],
        offset: i64,
        advance: bool,
    ) -> Result<usize, VfsError> {
        let file = self.file_of(fd)?;
        let mut of = file.borrow_mut();
        if of.access_mode() == O_WRONLY {
            return Err(err(EBADF));
        }
        if offset < 0 {
            return Err(err(EINVAL));
        }
        let source = of.read_source();
        match source {
            ReadSource::Dir => Err(err(EISDIR)),
            ReadSource::File => {
                if buf.is_empty() {
                    return Ok(0);
                }
                let n = match &of.kind {
                    Kind::File(host_file) => {
                        read_file_at(host_file, buf, offset as u64).map_err(io_err)?
                    }
                    _ => return Err(err(EIO)),
                };
                if advance {
                    of.offset = of.offset.saturating_add(n as i64);
                }
                Ok(n)
            }
            ReadSource::Dev(dev) => {
                if let Some(info) = dev.disk_info() {
                    // Synthetic block media: zero-filled reads up to capacity,
                    // with a real seekable offset shared by dup()/fork().
                    let size = info.size_bytes();
                    let start = u64::try_from(offset.max(0)).unwrap_or(u64::MAX);
                    if buf.is_empty() || start >= size {
                        return Ok(0);
                    }
                    let n = usize::try_from(size - start)
                        .unwrap_or(usize::MAX)
                        .min(buf.len());
                    buf[..n].fill(0);
                    if advance {
                        of.offset = offset.saturating_add(n as i64);
                    }
                    return Ok(n);
                }
                drop(of);
                if buf.is_empty() || dev == DevKind::Null {
                    return Ok(0);
                }
                if dev.is_tty_like() {
                    return Err(err(EAGAIN));
                }
                self.fill_dev(dev, buf)?;
                Ok(buf.len())
            }
            ReadSource::Stdio(slot) => {
                drop(of);
                if buf.is_empty() {
                    return Ok(0);
                }
                if slot != 0 {
                    return Err(err(EBADF));
                }
                let mut stdin = std::io::stdin().lock();
                match std::io::Read::read(&mut stdin, buf) {
                    Ok(n) => Ok(n),
                    Err(_) => Err(err(EIO)),
                }
            }
            ReadSource::Virtual(data) => {
                if buf.is_empty() {
                    return Ok(0);
                }
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                if start >= data.len() {
                    return Ok(0);
                }
                let n = (data.len() - start).min(buf.len());
                buf[..n].copy_from_slice(&data[start..start + n]);
                if advance {
                    of.offset = of.offset.saturating_add(n as i64);
                }
                Ok(n)
            }
            ReadSource::Shm(object) => {
                let n = object.borrow().read_at(offset as u64, buf);
                if advance {
                    of.offset = of.offset.saturating_add(n as i64);
                }
                Ok(n)
            }
            ReadSource::BrokerShm(client, handle) => {
                let off = u64::try_from(offset).unwrap_or(0);
                let data = client.shm_read(handle, off, buf.len())?;
                let n = data.len();
                buf[..n].copy_from_slice(&data);
                if advance {
                    of.offset = of.offset.saturating_add(n as i64);
                }
                Ok(n)
            }
            ReadSource::Pipe(state, writer) => {
                if !advance {
                    return Err(err(ESPIPE));
                }
                if writer {
                    return Err(err(EBADF));
                }
                state.borrow_mut().read(buf)
            }
            ReadSource::BrokerPipe(client, handle, writer) => {
                if !advance {
                    return Err(err(ESPIPE));
                }
                if writer {
                    return Err(err(EBADF));
                }
                if buf.is_empty() {
                    return Ok(0);
                }
                let data = client.pipe_read(handle, buf.len())?;
                let n = data.len();
                buf[..n].copy_from_slice(&data);
                Ok(n)
            }
            ReadSource::Socket(endpoint) => {
                if !advance {
                    return Err(err(ESPIPE));
                }
                match endpoint {
                    SocketEndpoint::Pair { state, index } => state.borrow_mut().read(index, buf),
                    SocketEndpoint::Unconnected { .. } => Err(err(ENOTCONN)),
                    SocketEndpoint::Net(ops) => ops
                        .borrow_mut()
                        .read(buf, 0)
                        .map(|(n, _)| n),
                    SocketEndpoint::Datagram { state, .. } => {
                        let mut st = state.borrow_mut();
                        if st.shutdown_rd {
                            return Ok(0);
                        }
                        let Some(front) = st.queue.front() else {
                            if st.peer.is_none() && st.local.is_none() {
                                return Err(err(ENOTCONN));
                            }
                            return Err(err(EAGAIN));
                        };
                        let msg_len = front.data.len();
                        let n = buf.len().min(msg_len);
                        buf[..n].copy_from_slice(&front.data[..n]);
                        st.queue.pop_front();
                        st.bytes = st.bytes.saturating_sub(msg_len);
                        Ok(n)
                    }
                    SocketEndpoint::BrokerStream { client, handle, .. } => {
                        let (data, _, _) = client.stream_recv(handle, buf.len(), 0, false)?;
                        let n = data.len();
                        buf[..n].copy_from_slice(&data);
                        Ok(n)
                    }
                    SocketEndpoint::BrokerDatagram { client, handle, .. } => {
                        let (data, _, _) = client.dgram_recv(handle, buf.len(), 0, false)?;
                        let n = data.len();
                        buf[..n].copy_from_slice(&data);
                        Ok(n)
                    }
                    SocketEndpoint::BrokerListener { .. } => Err(err(ENOTCONN)),
                }
            }
        }
    }

    /// `read(fd, buf)`: reads at the descriptor's current offset (advancing
    /// it) for regular files and shared-memory objects; synthetic devices,
    /// pipes and sockets ignore offsets.
    pub fn read(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, VfsError> {
        let offset = {
            let file = self.file_of(fd)?;
            let of = file.borrow();
            of.offset
        };
        self.read_from(fd, buf, offset, true)
    }

    /// `pread(fd, buf, offset)`: reads at `offset` without changing the
    /// descriptor's offset. Negative offsets return `EINVAL`; non-seekable
    /// descriptors (pipes, sockets) return `ESPIPE`.
    pub fn pread(&mut self, fd: i32, buf: &mut [u8], offset: i64) -> Result<usize, VfsError> {
        if !self.fds.contains_key(&fd) {
            return Err(err(EBADF));
        }
        if offset < 0 {
            return Err(err(EINVAL));
        }
        self.read_from(fd, buf, offset, false)
    }

    /// `write(fd, data)`: succeeds (discarding bytes) on synthetic devices
    /// and writable `/tmp` overlay files; fails with `EBADF` on read-only
    /// descriptors, `EROFS` for read-only host files, and `EPIPE` on a pipe
    /// with no readers. Pipes hold up to 16 KiB; sockets and shared-memory
    /// objects accept bytes in memory.
    pub fn write(&mut self, fd: i32, data: &[u8]) -> Result<usize, VfsError> {
        let file = self.file_of(fd)?;
        let mut guard = file.borrow_mut();
        let of = &mut *guard;
        if of.access_mode() == O_RDONLY {
            return Err(err(EBADF));
        }
        let source = of.write_source();
        match source {
            WriteSource::Dev(dev) => match dev {
                DevKind::Full => Err(err(ENOSPC)),
                DevKind::Disk(_) | DevKind::RawDisk(_) => Err(err(EROFS)),
                _ => Ok(data.len()),
            },
            WriteSource::Dir => Err(err(EISDIR)),
            WriteSource::Stdio(slot) => {
                if slot == 0 {
                    return Err(err(EBADF));
                }
                if data.is_empty() {
                    return Ok(0);
                }
                let result = if slot == 1 {
                    let mut out = std::io::stdout().lock();
                    std::io::Write::write_all(&mut out, data)
                        .and_then(|()| std::io::Write::flush(&mut out))
                } else {
                    let mut err_out = std::io::stderr().lock();
                    std::io::Write::write_all(&mut err_out, data)
                        .and_then(|()| std::io::Write::flush(&mut err_out))
                };
                match result {
                    Ok(()) => Ok(data.len()),
                    Err(_) => Err(err(EIO)),
                }
            }
            WriteSource::Virtual => Err(err(EROFS)),
            WriteSource::File => {
                if !of.writable {
                    return Err(err(EROFS));
                }
                if data.is_empty() {
                    return Ok(0);
                }
                let Kind::File(host) = &of.kind else {
                    return Err(err(EIO));
                };
                let offset = if of.flags & O_APPEND != 0 {
                    of.stat.st_size.max(0)
                } else {
                    of.offset
                };
                if offset < 0 {
                    return Err(err(EINVAL));
                }
                let n = write_file_at(host, data, offset as u64).map_err(io_err)?;
                of.offset = offset.saturating_add(n as i64);
                if of.stat.st_size < of.offset {
                    of.stat.st_size = of.offset;
                    of.stat.st_blocks = of.stat.st_size.saturating_add(511) / 512;
                }
                Ok(n)
            }
            WriteSource::Shm(object) => {
                let mut obj = object.borrow_mut();
                if of.flags & O_APPEND != 0 {
                    of.offset = obj.data.len() as i64;
                }
                if of.offset < 0 {
                    return Err(err(EINVAL));
                }
                let n = obj.write_at(of.offset as u64, data)?;
                of.offset = of.offset.saturating_add(n as i64);
                Ok(n)
            }
            WriteSource::BrokerShm(client, handle) => {
                if of.offset < 0 {
                    return Err(err(EINVAL));
                }
                let append = of.flags & O_APPEND != 0;
                let (n, size) = client.shm_write(handle, of.offset as u64, data, append)?;
                if append {
                    of.offset = size as i64;
                } else {
                    of.offset = of.offset.saturating_add(n as i64);
                }
                of.stat.st_size = size as i64;
                of.stat.st_blocks = of.stat.st_size.saturating_add(511) / 512;
                Ok(n)
            }
            WriteSource::Pipe(state, writer) => {
                if !writer {
                    return Err(err(EBADF));
                }
                state.borrow_mut().write(data)
            }
            WriteSource::BrokerPipe(client, handle, writer) => {
                if !writer {
                    return Err(err(EBADF));
                }
                client.pipe_write(handle, data)
            }
            WriteSource::Socket(endpoint) => match endpoint {
                SocketEndpoint::Pair { state, index } => state.borrow_mut().write(index, data),
                SocketEndpoint::Unconnected { .. }
                | SocketEndpoint::BrokerListener { .. } => Err(err(ENOTCONN)),
                SocketEndpoint::Net(ops) => ops.borrow_mut().write(data),
                SocketEndpoint::BrokerStream { client, handle, .. } => {
                    client.stream_send(handle, data, &[])
                }
                SocketEndpoint::Datagram { state, .. } => {
                    if state.borrow().shutdown_wr {
                        return Err(err(EPIPE));
                    }
                    let dest = state.borrow().peer.clone();
                    let Some(dest) = dest else {
                        return Err(err(EDESTADDRREQ));
                    };
                    self.send_dgram_state(&state, &dest, data)
                }
                SocketEndpoint::BrokerDatagram {
                    client,
                    handle,
                    peer,
                    ..
                } => {
                    if peer.is_none() {
                        return Err(err(EDESTADDRREQ));
                    }
                    client.dgram_send(handle, data, None, &[])
                }
            },
        }
    }

    /// `lseek(fd, offset, whence)`: updates and returns the descriptor's
    /// offset (or directory cookie). Directories support `SEEK_SET`/`SEEK_CUR`
    /// /`SEEK_END` relative to the entry-cookie stream; pipes and sockets
    /// return `ESPIPE`.
    pub fn lseek(&mut self, fd: i32, offset: i64, whence: i32) -> Result<i64, VfsError> {
        let file = self.file_of(fd)?;
        let mut of = file.borrow_mut();
        if let Kind::Pipe { .. } | Kind::BrokerPipe { .. } | Kind::Socket(_) = &of.kind {
            return Err(err(ESPIPE));
        }
        if let Kind::Dev(dev) = &of.kind
            && let Some(info) = dev.disk_info()
        {
            // Block devices are seekable over their synthetic capacity;
            // character devices keep the legacy no-op lseek returning 0.
            let size = i64::try_from(info.size_bytes()).unwrap_or(i64::MAX);
            let cur = of.offset;
            let new = match whence {
                SEEK_SET => offset,
                SEEK_CUR => cur.checked_add(offset).ok_or(err(EINVAL))?,
                SEEK_END => size.checked_add(offset).ok_or(err(EINVAL))?,
                _ => return Err(err(EINVAL)),
            };
            if new < 0 {
                return Err(err(EINVAL));
            }
            of.offset = new;
            return Ok(new);
        }
        let size = match &of.kind {
            Kind::Dir(entries) => entries.len() as i64,
            Kind::Shm { object } => object.borrow().data.len() as i64,
            Kind::BrokerShm { client, handle, .. } => client.shm_size(*handle)? as i64,
            _ => of.stat.st_size,
        };
        let cur = of.offset;
        let target = of.read_target();
        let new = match target {
            ReadTarget::Dev => {
                return match whence {
                    SEEK_SET | SEEK_CUR | SEEK_END => Ok(0),
                    _ => Err(err(EINVAL)),
                };
            }
            ReadTarget::Stdio | ReadTarget::Pipe | ReadTarget::Socket => {
                return Err(err(ESPIPE));
            }
            _ => match whence {
                SEEK_SET => offset,
                SEEK_CUR => cur.checked_add(offset).ok_or(err(EINVAL))?,
                SEEK_END => size.checked_add(offset).ok_or(err(EINVAL))?,
                SEEK_HOLE => {
                    if offset < 0 || offset >= size {
                        return Err(err(ENXIO));
                    }
                    size
                }
                SEEK_DATA => {
                    if offset < 0 {
                        return Err(err(EINVAL));
                    }
                    if offset >= size {
                        return Err(err(ENXIO));
                    }
                    offset
                }
                _ => return Err(err(EINVAL)),
            },
        };
        if new < 0 {
            return Err(err(EINVAL));
        }
        of.offset = new;
        Ok(new)
    }

    /// `getdirentries64(fd, buf)`: packs Darwin LP64 `struct dirent` records
    /// starting at the descriptor's current cookie (advanced past the entries
    /// written). Returns bytes written, the starting cookie (`position`), and
    /// whether EOF was reached. Non-directory descriptors return `EINVAL`.
    ///
    /// The extended trailing 4-byte EOF flag for buffers of at least 1024
    /// bytes is written by the kernel syscall wrapper (this method reserves
    /// nothing and expects the caller to pass the already-shortened slice).
    pub fn getdirentries64(&mut self, fd: i32, buf: &mut [u8]) -> Result<DirEntries, VfsError> {
        let file = self.file_of(fd)?;
        let mut of = file.borrow_mut();
        if of.access_mode() == O_WRONLY {
            return Err(err(EBADF));
        }
        let Kind::Dir(entries) = &of.kind else {
            return Err(err(EINVAL));
        };
        if of.offset < 0 {
            return Err(err(EINVAL));
        }
        let start = of.offset;
        let (next, written) = pack_dirents(entries, start as usize, buf);
        let eof = next >= entries.len();
        of.offset = next as i64;
        Ok(DirEntries {
            bytes: written,
            position: start,
            eof,
        })
    }

    // -- metadata syscalls --------------------------------------------------

    /// Resolves `path` relative to the cwd and returns both its canonical
    /// guest path and metadata snapshot.
    pub fn stat_with_path(&self, path: &str, follow_final: bool) -> Result<PathStat, VfsError> {
        let base = Self::split_guest(&self.cwd);
        let resolved = self.resolve(&base, path, follow_final, false)?;
        Ok(PathStat {
            guest_path: resolved_guest(&resolved).to_string(),
            stat: self.stat_for_resolved(&resolved),
        })
    }

    /// Resolves `path` relative to `dirfd` and returns both its canonical
    /// guest path and metadata snapshot.
    pub fn stat_at_with_path(
        &self,
        dirfd: i32,
        path: &str,
        follow_final: bool,
        no_follow_any: bool,
    ) -> Result<PathStat, VfsError> {
        let base = self.base_from_dirfd(dirfd, path)?;
        let resolved = self.resolve(&base, path, follow_final, no_follow_any)?;
        Ok(PathStat {
            guest_path: resolved_guest(&resolved).to_string(),
            stat: self.stat_for_resolved(&resolved),
        })
    }

    /// Metadata snapshot and guest path of an open descriptor.
    pub fn fstat_with_path(&self, fd: i32) -> Result<PathStat, VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        Ok(PathStat {
            guest_path: of.guest_path.clone(),
            stat: of.stat,
        })
    }

    /// `stat(path)`: follows a final symlink.
    pub fn stat(&self, path: &str) -> Result<Stat64, VfsError> {
        Ok(self.stat_with_path(path, true)?.stat)
    }

    /// `lstat(path)`: does not follow a final symlink.
    pub fn lstat(&self, path: &str) -> Result<Stat64, VfsError> {
        Ok(self.stat_with_path(path, false)?.stat)
    }

    /// `fstat(fd)`: metadata snapshot of an open descriptor. Pipes report
    /// `S_IFIFO` with the buffered byte count and 16 KiB `st_blksize`;
    /// sockets report `S_IFSOCK`; shared-memory objects report the current
    /// size as a regular file.
    pub fn fstat(&self, fd: i32) -> Result<Stat64, VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        let mut st = of.stat;
        match &of.kind {
            Kind::Pipe { state, .. } => {
                let pipe = state.borrow();
                st.st_size = pipe.bytes_available() as i64;
                st.st_blksize = pipe.capacity() as i32;
                st.st_ino = inode_of(&format!("pipe:{fd}"));
            }
            Kind::BrokerPipe {
                client,
                handle,
                capacity,
                ..
            } => {
                let p = client.poll(*handle)?;
                st.st_size = p.read_bytes as i64;
                st.st_blksize = *capacity as i32;
                st.st_ino = inode_of(&format!("pipe:{fd}"));
            }
            Kind::BrokerShm { client, handle, .. } => {
                let size = client.shm_size(*handle)?;
                st.st_size = size as i64;
                st.st_blocks = (size as i64 + 511) / 512;
            }
            Kind::Socket(SocketEndpoint::Pair { state, index }) => {
                st.st_size = state.borrow().readable_bytes(*index) as i64;
                st.st_ino = inode_of(&format!("socket:{fd}"));
            }
            Kind::Socket(SocketEndpoint::Unconnected { .. }) => {
                st.st_ino = inode_of(&format!("socket:{fd}"));
            }
            Kind::Socket(SocketEndpoint::Datagram { state, .. }) => {
                st.st_size = state.borrow().bytes as i64;
                st.st_ino = inode_of(&format!("socket:{fd}"));
            }
            Kind::Socket(SocketEndpoint::Net(ops)) => {
                st.st_size = ops.borrow().fionread() as i64;
                st.st_ino = inode_of(&format!("socket:{fd}"));
            }
            Kind::Socket(SocketEndpoint::BrokerStream { client, handle, .. })
            | Kind::Socket(SocketEndpoint::BrokerDatagram { client, handle, .. })
            | Kind::Socket(SocketEndpoint::BrokerListener { client, handle, .. }) => {
                if let Ok(p) = client.poll(*handle) {
                    st.st_size = p.read_bytes as i64;
                }
                st.st_ino = inode_of(&format!("socket:{fd}"));
            }
            Kind::Shm { object } => {
                let obj = object.borrow();
                st.st_mode = S_IFREG | obj.mode;
                st.st_size = obj.data.len() as i64;
                st.st_blocks = st.st_size.saturating_add(511) / 512;
                st.st_ino = obj.ino;
            }
            _ => {}
        }
        Ok(st)
    }

    /// `fstatat(dirfd, path, flags)`: supports `AT_SYMLINK_NOFOLLOW`,
    /// `AT_FDONLY`, and `AT_SYMLINK_NOFOLLOW_ANY`.
    pub fn fstatat(&self, dirfd: i32, path: &str, flags: i32) -> Result<Stat64, VfsError> {
        if flags & AT_FDONLY != 0 {
            return self.fstat(dirfd);
        }
        let follow_final = flags & AT_SYMLINK_NOFOLLOW == 0;
        let no_follow_any = flags & AT_SYMLINK_NOFOLLOW_ANY != 0;
        Ok(self
            .stat_at_with_path(dirfd, path, follow_final, no_follow_any)?
            .stat)
    }

    /// Number of directory entries in `guest` (excluding `.` and `..`), for
    /// `getattrlist`/`getattrlistbulk` `ATTR_DIR_ENTRYCOUNT`.
    pub fn dir_entry_count(&self, guest: &str) -> u32 {
        let comps = Self::split_guest(guest);
        match self.list_dir_items(&comps, guest) {
            Ok(items) => items.len().saturating_sub(2) as u32,
            Err(_) => 0,
        }
    }

    /// Directory entries with metadata starting at the descriptor's current
    /// cookie. `.` and `..` are omitted. Returns the entries and the starting
    /// cookie; the caller advances the descriptor via `lseek(..., SEEK_SET)`.
    pub fn dir_attr_entries(&self, fd: i32) -> Result<(Vec<DirAttrEntry>, i64), VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        if of.access_mode() == O_WRONLY {
            return Err(err(EBADF));
        }
        let Kind::Dir(entries) = &of.kind else {
            return Err(err(ENOTDIR));
        };
        if of.offset < 0 {
            return Err(err(EINVAL));
        }
        let start = of.offset;
        let parent = of.guest_path.clone();
        let mut out = Vec::new();
        for (index, ent) in entries.iter().enumerate() {
            if (index as i64) < start || ent.name == "." || ent.name == ".." {
                continue;
            }
            let guest = join_guest(&parent, &ent.name);
            let Ok(resolved) = self.resolve(&[], &guest, false, false) else {
                continue;
            };
            out.push(DirAttrEntry {
                raw_index: index,
                name: ent.name.clone(),
                guest_path: guest,
                parent_path: parent.clone(),
                stat: self.stat_for_resolved(&resolved),
            });
        }
        Ok((out, start))
    }

    /// Returns the guest path whose synthetic inode number equals `ino`, or
    /// `None` when no path in the tree has that identity. Used by fsgetpath.
    pub fn path_for_inode(&self, ino: u64) -> Option<String> {
        if ino == inode_of("/") {
            return Some("/".to_string());
        }
        if ino == inode_of("/dev") {
            return Some("/dev".to_string());
        }
        for dev in DevKind::SORTED {
            let path = format!("/dev/{}", dev.name());
            if ino == inode_of(&path) {
                return Some(path);
            }
        }
        for path in ["/dev/fd", "/dev/stdin", "/dev/stdout", "/dev/stderr"] {
            if ino == inode_of(path) {
                return Some(path.to_string());
            }
        }
        for fd in self.fds.keys() {
            let path = format!("/dev/fd/{fd}");
            if ino == inode_of(&path) {
                return Some(path);
            }
        }
        for file in vfiles::VIRTUAL_FILES {
            if ino == inode_of(file.path) {
                return Some(file.path.to_string());
            }
        }
        for dir in vfiles::all_dirs() {
            if ino == inode_of(dir) {
                return Some(dir.to_string());
            }
        }
        for path in ["/System/Volumes", "/System/Volumes/Data"] {
            if ino == inode_of(path) {
                return Some(path.to_string());
            }
        }
        if self.data_root.is_some() && ino == inode_of("/private") {
            return Some("/private".to_string());
        }
        let has_data = self.data_root.is_some();

        // Walk the writable data volume first so shadowed files win.
        if let Some(data) = &self.data_root {
            fn walk_data(
                host: &Path,
                rel: &mut Vec<String>,
                ino: u64,
                depth: u32,
            ) -> Option<String> {
                if depth > 64 {
                    return None;
                }
                let Ok(rd) = fs::read_dir(host) else {
                    return None;
                };
                let mut entries: Vec<fs::DirEntry> = rd.filter_map(|e| e.ok()).collect();
                entries.sort_by_key(|ent| ent.file_name());
                for ent in entries {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    if name == "." || name == ".." || name == SIDECAR_MARKER {
                        continue;
                    }
                    rel.push(name);
                    let visible = is_data_overlay_comps(rel);
                    if visible {
                        let guest = format!("/{}", rel.join("/"));
                        if inode_of(&guest) == ino {
                            rel.pop();
                            return Some(guest);
                        }
                    }
                    let Ok(meta) = fs::symlink_metadata(ent.path()) else {
                        rel.pop();
                        continue;
                    };
                    if meta.file_type().is_dir()
                        && let Some(found) = walk_data(&ent.path(), rel, ino, depth + 1)
                    {
                        rel.pop();
                        return Some(found);
                    }
                    rel.pop();
                }
                None
            }
            let mut rel = Vec::new();
            if let Some(found) = walk_data(data, &mut rel, ino, 0) {
                return Some(found);
            }
        }

        fn walk_base(
            host: &Path,
            guest: &str,
            ino: u64,
            depth: u32,
            has_data: bool,
        ) -> Option<String> {
            if depth > 64 {
                return None;
            }
            let Ok(rd) = fs::read_dir(host) else {
                return None;
            };
            let mut entries: Vec<fs::DirEntry> = rd.filter_map(Result::ok).collect();
            entries.sort_by_key(|ent| ent.file_name());
            for ent in entries {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name == "." || name == ".." {
                    continue;
                }
                let child = if guest == "/" {
                    match name.as_str() {
                        "tmp" if has_data => continue,
                        "var" if has_data => continue,
                        "tmp" => "/private/tmp".to_string(),
                        "var" => "/private/var".to_string(),
                        "etc" => "/private/etc".to_string(),
                        other => format!("/{other}"),
                    }
                } else {
                    // `/private/{var,tmp}` from the base tree is shadowed by
                    // the writable data root when one is attached.
                    if has_data && guest == "/private" && matches!(name.as_str(), "var" | "tmp") {
                        continue;
                    }
                    join_guest(guest, &name)
                };
                if inode_of(&child) == ino {
                    return Some(child);
                }
                let Ok(meta) = fs::symlink_metadata(ent.path()) else {
                    continue;
                };
                if meta.file_type().is_dir()
                    && let Some(found) = walk_base(&ent.path(), &child, ino, depth + 1, has_data)
                {
                    return Some(found);
                }
            }
            None
        }
        walk_base(&self.root, "/", ino, 0, has_data)
    }

    fn check_mode_bits(mode: u16, amode: i32, allow_write: bool) -> Result<(), VfsError> {
        if amode & R_OK != 0 && mode & 0o444 == 0 {
            return Err(err(EACCES));
        }
        if amode & X_OK != 0 && mode & 0o111 == 0 {
            return Err(err(EACCES));
        }
        if amode & W_OK != 0 && (!allow_write || mode & 0o222 == 0) {
            return Err(err(EACCES));
        }
        Ok(())
    }

    /// True when writes to `resolved` are accepted: synthetic devices,
    /// writable Data-overlay objects, or synthetic directories that the Data
    /// overlay can materialize on demand.
    fn resolved_writable(&self, resolved: &Resolved) -> bool {
        matches!(
            resolved,
            Resolved::Dev { .. }
                | Resolved::DevPts { .. }
                | Resolved::Socket { .. }
                | Resolved::Host { overlay: true, .. }
        ) || matches!(
            resolved,
            Resolved::VirtualDir { guest }
                if self.data_root.is_some() && crate::volume::is_data_volume_guest(guest)
        )
    }

    fn check_access(&self, resolved: &Resolved, amode: i32) -> Result<(), VfsError> {
        if amode & !(R_OK | W_OK | X_OK) != 0 {
            return Err(err(EINVAL));
        }
        if let Resolved::DevFd { fd, guest } = resolved {
            // fdesc getattr masks the backing descriptor's mode bits based on
            // its open flags; access() checks those masked bits.
            let st = self.dev_fd_stat(*fd, guest);
            return Self::check_mode_bits(st.st_mode, amode, true);
        }
        let st = self.stat_for_resolved(resolved);
        // Host-backed objects live on the read-only tree; synthetic devices,
        // the writable Data overlay and overlay-backed synthetic directories
        // accept writes.
        let writable = self.resolved_writable(resolved);
        Self::check_mode_bits(st.st_mode, amode, writable)
    }

    /// `access()` check against a descriptor's `/dev/fd/<n>` view. Used by the
    /// kernel when a console slot is redirected to a hidden VFS descriptor.
    pub fn access_dev_fd(&self, fd: i32, guest: &str, amode: i32) -> Result<(), VfsError> {
        if amode & !(R_OK | W_OK | X_OK) != 0 {
            return Err(err(EINVAL));
        }
        let st = self.dev_fd_stat(fd, guest);
        Self::check_mode_bits(st.st_mode, amode, true)
    }

    /// `access(path, amode)`: checks existence plus read/execute bits; write
    /// access is denied (`EACCES`) for read-only host-backed objects.
    /// Synthetic Data-volume directories become writable when a Data overlay
    /// is attached because writes materialize them there.
    pub fn access(&self, path: &str, amode: i32) -> Result<(), VfsError> {
        let base = Self::split_guest(&self.cwd);
        let resolved = self.resolve(&base, path, true, false)?;
        self.check_access(&resolved, amode)
    }

    /// Permission check using the effective owning uid/gid of the caller.
    /// Root bypasses read/write permission bits (execute still needs at
    /// least one execute bit); non-root selects the owner/group/other class.
    fn check_access_as(
        &self,
        resolved: &Resolved,
        amode: i32,
        uid: u32,
        gid: u32,
    ) -> Result<(), VfsError> {
        if amode & !(R_OK | W_OK | X_OK) != 0 {
            return Err(err(EINVAL));
        }
        let st = if let Resolved::DevFd { fd, guest } = resolved {
            self.dev_fd_stat(*fd, guest)
        } else {
            self.stat_for_resolved(resolved)
        };
        let writable = self.resolved_writable(resolved);
        let mode = st.st_mode;
        if amode & W_OK != 0 && !writable {
            return Err(err(EACCES));
        }
        if uid == 0 {
            if amode & X_OK != 0 && mode & 0o111 == 0 {
                return Err(err(EACCES));
            }
            return Ok(());
        }
        let bits = if uid == st.st_uid {
            (mode >> 6) & 0o7
        } else if gid == st.st_gid {
            (mode >> 3) & 0o7
        } else {
            mode & 0o7
        };
        if amode & R_OK != 0 && bits & 0o4 == 0 {
            return Err(err(EACCES));
        }
        if amode & W_OK != 0 && bits & 0o2 == 0 {
            return Err(err(EACCES));
        }
        if amode & X_OK != 0 && bits & 0o1 == 0 {
            return Err(err(EACCES));
        }
        Ok(())
    }

    /// Validates that a relative `path` resolved from `dirfd` stays inside
    /// the directory's subtree (Darwin `AT_RESOLVE_BENEATH`/`FSOPT_RESOLVE_BENEATH`).
    /// Absolute paths and the legacy unsupported shape return `ENOTSUP` so
    /// existing callers keep their previous behaviour for non-relative lookups.
    /// When `allow_missing` is set a missing leaf is permitted as long as the
    /// existing parent resolves beneath the base.
    pub fn check_resolve_beneath(
        &self,
        dirfd: i32,
        path: &str,
        follow: bool,
        no_follow_any: bool,
        allow_missing: bool,
    ) -> Result<(), VfsError> {
        if path.is_empty() {
            return Err(err(ENOENT));
        }
        if path.starts_with('/') || dirfd == AT_FDCWD {
            return Err(err(ENOTSUP));
        }
        let base = self.base_from_dirfd(dirfd, path)?;
        if path.split('/').any(|c| c == "..") {
            return Err(err(EINVAL));
        }
        let base_guest = guest_string(&base);
        let in_base = |guest: &str| {
            guest == base_guest || guest.starts_with(&format!("{base_guest}/"))
        };
        match self.resolve(&base, path, follow, no_follow_any) {
            Ok(resolved) => {
                if in_base(resolved_guest(&resolved)) {
                    Ok(())
                } else {
                    Err(err(EINVAL))
                }
            }
            Err(e) if allow_missing && e.errno() == ENOENT => {
                let trimmed = path.trim_end_matches('/');
                let parent_path = match trimmed.rfind('/') {
                    Some(0) | None => ".".to_string(),
                    Some(idx) => trimmed[..idx].to_string(),
                };
                let parent = self.resolve(&base, &parent_path, true, false)?;
                if in_base(resolved_guest(&parent)) {
                    Ok(())
                } else {
                    Err(err(EINVAL))
                }
            }
            Err(e) => Err(e),
        }
    }

    /// `access(path, amode)` checked against caller credentials.
    pub fn access_cred(
        &self,
        path: &str,
        amode: i32,
        uid: u32,
        gid: u32,
    ) -> Result<(), VfsError> {
        let base = Self::split_guest(&self.cwd);
        let resolved = self.resolve(&base, path, true, false)?;
        self.check_access_as(&resolved, amode, uid, gid)
    }

    /// `faccessat(dirfd, path, amode, flags)` with caller credentials.
    pub fn faccessat_cred(
        &self,
        dirfd: i32,
        path: &str,
        amode: i32,
        flags: i32,
        uid: u32,
        gid: u32,
    ) -> Result<(), VfsError> {
        let base = self.base_from_dirfd(dirfd, path)?;
        let follow = flags & AT_SYMLINK_NOFOLLOW == 0 && flags & AT_SYMLINK_NOFOLLOW_ANY == 0;
        let no_follow_any = flags & AT_SYMLINK_NOFOLLOW_ANY != 0;
        let resolved = self.resolve(&base, path, follow, no_follow_any)?;
        self.check_access_as(&resolved, amode, uid, gid)
    }

    /// `faccessat(dirfd, path, amode, flags)`: like [`Self::access`] relative
    /// to `dirfd`.
    pub fn faccessat(
        &self,
        dirfd: i32,
        path: &str,
        amode: i32,
        _flags: i32,
    ) -> Result<(), VfsError> {
        let base = self.base_from_dirfd(dirfd, path)?;
        let resolved = self.resolve(&base, path, true, false)?;
        self.check_access(&resolved, amode)
    }

    fn readlink_resolved(&self, resolved: &Resolved, out: &mut [u8]) -> Result<usize, VfsError> {
        if out.is_empty() {
            return Err(err(EINVAL));
        }
        if let Resolved::Host {
            guest,
            overlay: true,
            ..
        } = resolved
            && let Some(target) = self.overlay_symlink_read(guest)
        {
            let bytes = target.as_bytes();
            let n = bytes.len().min(out.len());
            out[..n].copy_from_slice(&bytes[..n]);
            return Ok(n);
        }
        let target: String = match resolved {
            Resolved::Host {
                host, meta, kind, ..
            } => match kind {
                HostKind::Symlink => fs::read_link(host)
                    .map_err(io_err)?
                    .to_string_lossy()
                    .into_owned(),
                HostKind::File => soft_link_target(host, meta).ok_or(err(EINVAL))?,
                _ => return Err(err(EINVAL)),
            },
            Resolved::DevSymlink { target, .. } => (*target).to_string(),
            _ => return Err(err(EINVAL)),
        };
        let bytes = target.as_bytes();
        let n = bytes.len().min(out.len());
        out[..n].copy_from_slice(&bytes[..n]);
        Ok(n)
    }

    /// `readlink(path, out)`: copies the symlink target (truncated to
    /// `out.len()`), never NUL-terminated; non-symlinks return `EINVAL`.
    pub fn readlink(&self, path: &str, out: &mut [u8]) -> Result<usize, VfsError> {
        let resolved = self.resolve_from_cwd(path, false)?;
        self.readlink_resolved(&resolved, out)
    }

    /// `readlinkat(dirfd, path, out)`.
    pub fn readlinkat(&self, dirfd: i32, path: &str, out: &mut [u8]) -> Result<usize, VfsError> {
        let base = self.base_from_dirfd(dirfd, path)?;
        let resolved = self.resolve(&base, path, false, false)?;
        self.readlink_resolved(&resolved, out)
    }

    // -- working directory --------------------------------------------------

    /// `chdir(path)`: changes the guest cwd (the path must resolve to a
    /// directory, following symlinks).
    pub fn chdir(&mut self, path: &str) -> Result<(), VfsError> {
        let resolved = self.resolve_from_cwd(path, true)?;
        let guest = match resolved {
            Resolved::Host {
                guest,
                kind: HostKind::Dir,
                ..
            } => guest,
            Resolved::DevDir { guest }
            | Resolved::DevFdDir { guest }
            | Resolved::DevPtsDir { guest }
            | Resolved::VirtualDir { guest } => guest,
            Resolved::DevFd { fd, .. } => {
                let file = self.file_of(fd)?;
                let of = file.borrow();
                if !matches!(of.kind, Kind::Dir(_)) {
                    return Err(err(ENOTDIR));
                }
                of.guest_path.clone()
            }
            _ => return Err(err(ENOTDIR)),
        };
        self.cwd = guest;
        Ok(())
    }

    /// `fchdir(fd)`: changes the guest cwd to the directory behind `fd`.
    pub fn fchdir(&mut self, fd: i32) -> Result<(), VfsError> {
        let file = self.file_of(fd)?;
        let guest = {
            let of = file.borrow();
            if !matches!(of.kind, Kind::Dir(_)) {
                return Err(err(ENOTDIR));
            }
            of.guest_path.clone()
        };
        self.cwd = guest;
        Ok(())
    }

    // -- control ------------------------------------------------------------

    /// `fcntl(fd, cmd, arg)` for commands that do not exchange pointers with
    /// user memory (`F_GETPATH`/`F_GETLK` are handled by the kernel layer).
    /// Advisory locking commands (`F_SETLK` family) succeed as no-ops.
    pub fn fcntl(&mut self, fd: i32, cmd: i32, arg: i64) -> Result<i64, VfsError> {
        let file = self.file_of(fd)?;
        match cmd {
            F_GETFD => {
                let flags = self.fds.get(&fd).map(|e| e.fd_flags).unwrap_or(0);
                Ok(flags as i64)
            }
            F_SETFD => {
                if let Some(entry) = self.fds.get_mut(&fd) {
                    entry.fd_flags = (arg as u32) & (FD_CLOEXEC | FD_CLOFORK);
                }
                Ok(0)
            }
            F_GETFL => {
                let flags = file.borrow().flags;
                Ok(flags as i64)
            }
            F_SETFL => {
                let set = (arg as i32) & (O_APPEND | O_NONBLOCK | O_ASYNC | O_SYNC | O_DSYNC);
                let mut of = file.borrow_mut();
                of.flags = (of.flags & !(O_APPEND | O_NONBLOCK | O_ASYNC | O_SYNC | O_DSYNC)) | set;
                Ok(0)
            }
            F_DUPFD | F_DUPFD_CLOEXEC => {
                let min = i32::try_from(arg).map_err(|_| err(EINVAL))?;
                if !(0..MAX_OPEN_FDS).contains(&min) {
                    return Err(err(EINVAL));
                }
                let newfd = self.alloc_fd_from(min.max(FIRST_FD))?;
                let fd_flags = if cmd == F_DUPFD_CLOEXEC {
                    FD_CLOEXEC
                } else {
                    0
                };
                self.fds.insert(newfd, FdEntry { file, fd_flags });
                Ok(newfd as i64)
            }
            F_SETLK | F_SETLKW | F_SETLKWTIMEOUT | F_OFD_SETLK | F_OFD_SETLKW
            | F_OFD_SETLKWTIMEOUT => Ok(0),
            F_NOCACHE | F_NOCACHE_EXT | F_RDAHEAD | F_FULLFSYNC | F_BARRIERFSYNC | F_FLUSH_DATA
            | F_CHKCLEAN | F_NODIRECT | F_SINGLE_WRITER => Ok(0),
            F_SETNOSIGPIPE => {
                file.borrow_mut().extra.nosigpipe = arg != 0;
                Ok(0)
            }
            F_GETNOSIGPIPE => Ok(if file.borrow().extra.nosigpipe { 1 } else { 0 }),
            F_GETOWN => Ok(file.borrow().extra.owner as i64),
            F_SETOWN => {
                file.borrow_mut().extra.owner = arg as i32;
                Ok(0)
            }
            F_SETPROTECTIONCLASS => Ok(0),
            F_GETDEFAULTPROTLEVEL | F_GETPROTECTIONLEVEL | F_GETPROTECTIONCLASS => {
                Err(err(ENOTSUP))
            }
            _ => Err(err(EINVAL)),
        }
    }

    /// `fsync(fd)`: succeeds for any open descriptor (the tree is read-only
    /// and synthetic devices have nothing to flush).
    pub fn fsync(&self, fd: i32) -> Result<(), VfsError> {
        if self.is_open(fd) {
            Ok(())
        } else {
            Err(err(EBADF))
        }
    }
}

impl Drop for Vfs {
    fn drop(&mut self) {
        if let Some(dir) = self.auto_data.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

/// Creates the standard Data-volume skeleton inside a data root directory.
fn prepare_data_root(root: &Path) -> io::Result<()> {
    fs::create_dir_all(root)?;
    for rel in [
        "private/tmp",
        "private/var/tmp",
        "private/var/run",
        "private/var/db",
        "private/var/log",
        "private/var/root",
        // Root's CFPreferences directories (direct-mode reads/writes and
        // ByHost lookups) live under the root home on the Data volume.
        "private/var/root/Library/Preferences",
        "private/var/root/Library/Preferences/ByHost",
        "private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000",
        "private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/T",
        "private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/C",
        "private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/0",
        "private/etc",
        "Applications",
        "Library",
        "Library/GPUBundles",
        "Library/Preferences",
        "Library/Preferences/ByHost",
        "Users",
        "cores",
        "mnt",
        "opt",
        "System/Library/Extensions",
        "usr/local",
    ] {
        fs::create_dir_all(root.join(rel))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Free helpers
// ---------------------------------------------------------------------------

fn guest_string(comps: &[String]) -> String {
    if comps.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", comps.join("/"))
    }
}

fn join_guest(guest: &str, name: &str) -> String {
    if guest == "/" {
        format!("/{name}")
    } else {
        format!("{guest}/{name}")
    }
}

fn parent_of(guest: &str) -> String {
    if guest == "/" {
        return "/".to_string();
    }
    match guest.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => guest[..i].to_string(),
    }
}

/// Deterministic 64-bit FNV-1a inode number for a guest path. Never zero.
pub fn inode_of(guest: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in guest.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if h == 0 { 1 } else { h }
}

fn dtype_from_meta(meta: &fs::Metadata) -> u8 {
    let ft = meta.file_type();
    if ft.is_symlink() {
        return DT_LNK;
    }
    if ft.is_dir() {
        return DT_DIR;
    }
    if ft.is_file() {
        return DT_REG;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if ft.is_fifo() {
            return DT_FIFO;
        }
        if ft.is_socket() {
            return DT_SOCK;
        }
        if ft.is_block_device() {
            return DT_BLK;
        }
        if ft.is_char_device() {
            return DT_CHR;
        }
    }
    DT_UNKNOWN
}

fn system_time_parts(t: Option<SystemTime>) -> (i64, i64) {
    let Some(t) = t else {
        return (0, 0);
    };
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (
            d.as_secs().min(i64::MAX as u64) as i64,
            d.subsec_nanos() as i64,
        ),
        Err(e) => {
            let d = e.duration();
            let secs = d.as_secs().min(i64::MAX as u64) as i64;
            let nanos = d.subsec_nanos() as i64;
            if nanos == 0 {
                (-secs, 0)
            } else {
                (-secs - 1, 1_000_000_000 - nanos)
            }
        }
    }
}

fn synthetic_symlink_stat(guest: &str, target_len: usize) -> Stat64 {
    Stat64 {
        st_dev: crate::volume::volume_for_guest(guest).info().dev_id,
        st_mode: S_IFLNK | 0o755,
        st_nlink: 1,
        st_ino: inode_of(guest),
        st_size: target_len as i64,
        st_blocks: (target_len as i64).saturating_add(511) / 512,
        st_blksize: IO_BLOCK_SIZE as i32,
        ..Default::default()
    }
}

fn virtual_file_stat(guest: &str, len: usize) -> Stat64 {
    let size = len as i64;
    Stat64 {
        st_dev: crate::volume::volume_for_guest(guest).info().dev_id,
        st_mode: S_IFREG | 0o644,
        st_nlink: 1,
        st_ino: inode_of(guest),
        st_size: size,
        st_blocks: size.saturating_add(511) / 512,
        st_blksize: IO_BLOCK_SIZE as i32,
        ..Default::default()
    }
}

fn synthetic_dir_stat(guest: &str) -> Stat64 {
    Stat64 {
        st_dev: crate::volume::volume_for_guest(guest).info().dev_id,
        st_mode: S_IFDIR | 0o755,
        st_nlink: 2,
        st_ino: inode_of(guest),
        st_size: 64,
        st_blksize: IO_BLOCK_SIZE as i32,
        ..Default::default()
    }
}

fn build_claimed_openfile(
    client: &BrokerClient,
    claimed: ClaimedHandle,
    flags: i32,
    offset: i64,
    ofd: u64,
) -> OpenFile {
    let handle = claimed.handle;
    match claimed.kind {
        ClaimedKind::Pipe { writer, capacity } => {
            let mut stat = synthetic_fifo_stat();
            stat.st_blksize = capacity as i32;
            OpenFile {
                kind: Kind::BrokerPipe {
                    client: client.clone(),
                    handle,
                    writer,
                    capacity,
                },
                offset: 0,
                flags,
                guest_path: "pipe".to_string(),
                stat,
                writable: false,
                extra: locks::OfdState::new(ofd),
            }
        }
        ClaimedKind::Stream {
            sock_type,
            local,
            peer,
        } => {
            let st = sock_type_from_i32(sock_type);
            let local_path = local.clone().unwrap_or_else(|| "socket".to_string());
            OpenFile {
                kind: Kind::Socket(SocketEndpoint::BrokerStream {
                    client: client.clone(),
                    handle,
                    sock_type: st,
                    local,
                    peer,
                }),
                offset: 0,
                flags,
                guest_path: local_path,
                stat: synthetic_socket_stat(sock_type),
                writable: false,
                extra: locks::OfdState::new(ofd),
            }
        }
        ClaimedKind::Listener {
            sock_type,
            path,
            listening,
        } => {
            let st = sock_type_from_i32(sock_type);
            let mut stat = synthetic_socket_stat(sock_type);
            stat.st_ino = inode_of(&path);
            OpenFile {
                kind: Kind::Socket(SocketEndpoint::BrokerListener {
                    client: client.clone(),
                    handle,
                    sock_type: st,
                    path: path.clone(),
                    listening,
                }),
                offset: 0,
                flags,
                guest_path: path,
                stat,
                writable: false,
                extra: locks::OfdState::new(ofd),
            }
        }
        ClaimedKind::Datagram { local, peer } => {
            let local_path = local.clone().unwrap_or_else(|| "socket".to_string());
            OpenFile {
                kind: Kind::Socket(SocketEndpoint::BrokerDatagram {
                    client: client.clone(),
                    handle,
                    local,
                    peer,
                }),
                offset: 0,
                flags,
                guest_path: local_path,
                stat: synthetic_socket_stat(SOCK_DGRAM),
                writable: false,
                extra: locks::OfdState::new(ofd),
            }
        }
        ClaimedKind::Shm { name, mode, ino } => {
            let size = client.shm_size(handle).unwrap_or(0);
            let stat = Stat64 {
                st_dev: ROOT_DEV,
                st_mode: S_IFREG | mode,
                st_nlink: 1,
                st_ino: ino,
                st_size: size as i64,
                st_blksize: IO_BLOCK_SIZE as i32,
                st_blocks: (size as i64 + 511) / 512,
                ..Default::default()
            };
            OpenFile {
                kind: Kind::BrokerShm { client: client.clone(), handle },
                offset,
                flags,
                guest_path: format!("shm:{name}"),
                stat,
                writable: false,
                extra: locks::OfdState::new(ofd),
            }
        }
        ClaimedKind::Net { domain, sock_type } => {
            let ops: Rc<RefCell<dyn NetSocketOps>> = Rc::new(RefCell::new(
                crate::net::BrokerNetSocket::new(client.clone(), handle, domain, sock_type),
            ));
            let guest_path = if domain == 30 { "socket6" } else { "socket4" };
            OpenFile {
                kind: Kind::Socket(SocketEndpoint::Net(ops)),
                offset: 0,
                flags,
                guest_path: guest_path.to_string(),
                stat: synthetic_socket_stat(sock_type),
                writable: false,
                extra: locks::OfdState::new(ofd),
            }
        }
    }
}

fn sock_type_from_i32(v: i32) -> SocketType {
    SocketType::from_wire(v).unwrap_or(SocketType::Stream)
}

fn synthetic_fifo_stat() -> Stat64 {
    Stat64 {
        st_dev: ROOT_DEV,
        st_mode: S_IFIFO | 0o600,
        st_nlink: 1,
        st_blksize: IO_BLOCK_SIZE as i32,
        ..Default::default()
    }
}

fn synthetic_socket_stat(_sock_type: i32) -> Stat64 {
    Stat64 {
        st_dev: ROOT_DEV,
        st_mode: S_IFSOCK | 0o600,
        st_nlink: 1,
        st_blksize: IO_BLOCK_SIZE as i32,
        ..Default::default()
    }
}

/// Paths under these guest prefixes are treated as executable when the host
/// does not carry Unix mode bits (e.g. a Windows extraction).
fn guest_is_executable_path(guest: &str) -> bool {
    const PREFIXES: [&str; 12] = [
        "/bin/",
        "/sbin/",
        "/usr/bin/",
        "/usr/sbin/",
        "/usr/lib/",
        "/usr/libexec/",
        "/usr/local/bin/",
        "/usr/local/sbin/",
        "/System/Library/",
        "/System/Applications/",
        "/Applications/",
        "/Library/",
    ];
    PREFIXES.iter().any(|p| guest.starts_with(p)) || guest.ends_with(".dylib")
}

fn default_perms(kind: HostKind, guest: &str) -> u16 {
    match kind {
        HostKind::Dir => 0o755,
        HostKind::Symlink => 0o755,
        HostKind::File | HostKind::Other => {
            if guest_is_executable_path(guest) {
                0o755
            } else {
                0o644
            }
        }
    }
}

#[cfg(unix)]
fn host_perms(meta: &fs::Metadata, kind: HostKind, guest: &str) -> u16 {
    use std::os::unix::fs::PermissionsExt;
    let bits = (meta.permissions().mode() & 0o7777) as u16;
    if bits != 0 {
        bits
    } else {
        default_perms(kind, guest)
    }
}

#[cfg(not(unix))]
fn host_perms(_meta: &fs::Metadata, kind: HostKind, guest: &str) -> u16 {
    default_perms(kind, guest)
}

fn host_type_bits(meta: &fs::Metadata, kind: HostKind) -> u16 {
    let _ = meta;
    match kind {
        HostKind::File => S_IFREG,
        HostKind::Dir => S_IFDIR,
        HostKind::Symlink => S_IFLNK,
        HostKind::Other => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                let ft = meta.file_type();
                if ft.is_fifo() {
                    S_IFIFO
                } else if ft.is_socket() {
                    S_IFSOCK
                } else if ft.is_block_device() {
                    S_IFBLK
                } else if ft.is_char_device() {
                    S_IFCHR
                } else {
                    S_IFREG
                }
            }
            #[cfg(not(unix))]
            {
                S_IFREG
            }
        }
    }
}

fn stat_from_host(guest: &str, meta: &fs::Metadata, kind: HostKind) -> Stat64 {
    let (asec, ansec) = system_time_parts(meta.accessed().ok());
    let modified = meta.modified().ok();
    let (msec, mnsec) = system_time_parts(modified);
    let created = meta.created().ok().or(modified);
    let (csec, cnsec) = system_time_parts(created);
    let (bsec, bnsec) = system_time_parts(created);
    let size = match kind {
        HostKind::Dir => 64,
        _ => meta.len().min(i64::MAX as u64) as i64,
    };
    let blocks = if kind == HostKind::Dir {
        0
    } else {
        size.saturating_add(511) / 512
    };
    Stat64 {
        st_dev: crate::volume::volume_for_guest(guest).info().dev_id,
        st_mode: host_type_bits(meta, kind) | host_perms(meta, kind, guest),
        st_nlink: if kind == HostKind::Dir { 2 } else { 1 },
        st_ino: inode_of(guest),
        st_atime: asec,
        st_atime_nsec: ansec,
        st_mtime: msec,
        st_mtime_nsec: mnsec,
        st_ctime: csec,
        st_ctime_nsec: cnsec,
        st_birthtime: bsec,
        st_birthtime_nsec: bnsec,
        st_size: size,
        st_blocks: blocks,
        st_blksize: IO_BLOCK_SIZE as i32,
        ..Default::default()
    }
}

/// Best-effort symlink target for a Windows-extracted tree: a small regular
/// file whose text looks like a single path is treated as a flattened
/// symlink when it appears in a directory position.
fn soft_link_target(host: &Path, meta: &fs::Metadata) -> Option<String> {
    if !meta.file_type().is_file() {
        return None;
    }
    let len = meta.len();
    if len == 0 || len >= MAXPATHLEN as u64 {
        return None;
    }
    let bytes = fs::read(host).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let target = text.trim_end_matches(['\r', '\n']);
    if target.is_empty() || target.len() >= MAXPATHLEN {
        return None;
    }
    if target.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
        return None;
    }
    let path_like = target.starts_with('/')
        || target.starts_with("./")
        || target.starts_with("../")
        || (target.contains('/') && !target.contains(' '));
    if path_like {
        Some(target.to_string())
    } else {
        None
    }
}

fn pack_dirents(entries: &[DirEntryItem], start: usize, buf: &mut [u8]) -> (usize, usize) {
    let mut idx = start;
    let mut written = 0usize;
    while idx < entries.len() {
        let ent = &entries[idx];
        let reclen = dirent64_reclen(ent.name.len());
        if written + reclen > buf.len() {
            break;
        }
        let next_cookie = (idx + 1) as u64;
        let n = encode_dirent64(
            ent.ino,
            next_cookie,
            ent.dtype,
            ent.name.as_bytes(),
            &mut buf[written..written + reclen],
        );
        written += n;
        idx += 1;
    }
    (idx, written)
}

#[cfg(unix)]
fn read_file_at(file: &fs::File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

#[cfg(windows)]
fn read_file_at(file: &fs::File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

#[cfg(unix)]
fn write_file_at(file: &fs::File, buf: &[u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.write_at(buf, offset)
}

#[cfg(windows)]
fn write_file_at(file: &fs::File, buf: &[u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_write(buf, offset)
}
