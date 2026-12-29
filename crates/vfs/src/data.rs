//! Persistent per-sandbox writable Data-volume overlay.
//!
//! Guest Data-volume paths (`/private/var`, `/private/etc`, `/private/tmp`
//! and the `/var`, `/etc`, `/tmp` aliases, plus firmlink roots such as
//! `/Users`, `/Library`, `/Applications`, `/opt`, `/cores`, `/mnt` and
//! `/usr/local`) map to a caller-supplied host data directory using the real
//! macOS Data layout (`<data>/private/...`, `<data>/Users/...`, ...). The
//! `/Library` firmlink (including `/Library/GPUBundles` for Metal driver
//! bundles) and `/System/Library/Extensions` also resolve through the Data
//! overlay with read-only base-tree fallback, so user plug-ins can be exposed
//! without touching the read-only OS tree. The base system tree stays strictly
//! read-only; firmlinked files read through to the base tree when the data
//! directory does not contain the object yet, and writes create (copy-up)
//! files under the data directory. A hidden `.macsandbox-vfs` sidecar inside
//! the data directory stores guest
//! ownership/mode/times/flags and extended attributes so they survive VFS
//! recreation and work on hosts without Unix metadata (Windows).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::abi::*;
use crate::{
    HostKind, Resolved, Vfs, VfsError, err, guest_string, inode_of, io_err, join_guest,
    stat_from_host,
};

const SIDECAR_DIR: &str = ".macsandbox-vfs";
pub(crate) const SIDECAR_MARKER: &str = SIDECAR_DIR;
const META_MAGIC: u32 = 0x4d56_4d31; // "MVM1"
const META_BASE_SIZE: usize = 56;
const META_SIZE: usize = 88;
const META_MODE: u32 = 1 << 0;
const META_UID: u32 = 1 << 1;
const META_GID: u32 = 1 << 2;
const META_FLAGS: u32 = 1 << 3;
const META_ATIME: u32 = 1 << 4;
const META_MTIME: u32 = 1 << 5;
const META_BTIME: u32 = 1 << 6;
const META_CTIME: u32 = 1 << 7;

/// True when canonical guest components are backed by the writable Data
/// overlay (all synthetic Data-volume roots, including `/Library` and
/// `/System/Library/Extensions`).
pub(crate) fn is_data_overlay_comps(comps: &[String]) -> bool {
    crate::volume::data_root_depth(comps).is_some()
}

/// True when `guest` is under one of the two locations Metal consults for
/// accelerator driver bundles (the writable Data firmlink `/Library/GPUBundles`
/// first, then `/System/Library/Extensions`).
pub fn is_plugin_bundle_path(guest: &str) -> bool {
    fn under(guest: &str, root: &str) -> bool {
        guest == root
            || guest
                .strip_prefix(root)
                .is_some_and(|rest| rest.starts_with('/'))
    }
    under(guest, "/Library/GPUBundles") || under(guest, "/System/Library/Extensions")
}

/// A lexical guest path that lands inside the writable Data overlay.
#[derive(Debug, Clone)]
pub(crate) struct DataTarget {
    /// Host path below the data directory (`<data>/private/...`,
    /// `<data>/Library/...`, `<data>/System/Library/Extensions/...`).
    pub host: PathBuf,
    /// Canonical guest path (`/private/var/...`, `/private/etc/...`,
    /// `/private/tmp/...`, `/Library/...`, `/System/Library/Extensions/...`).
    pub guest: String,
    /// Canonical guest components.
    pub comps: Vec<String>,
}

/// Guest metadata persisted in the sidecar store.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct OverlayMeta {
    pub mode: Option<u16>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub flags: Option<u32>,
    pub atime: Option<(i64, i64)>,
    pub mtime: Option<(i64, i64)>,
    pub btime: Option<(i64, i64)>,
    pub ctime: Option<(i64, i64)>,
}

/// A partial metadata update applied to an overlay object (permissions,
/// ownership, BSD flags or timestamps). Fields left `None` are unchanged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MetaPatch {
    pub mode: Option<u16>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub flags: Option<u32>,
    pub atime: Option<(i64, i64)>,
    pub mtime: Option<(i64, i64)>,
    pub btime: Option<(i64, i64)>,
    pub ctime: Option<(i64, i64)>,
}

impl MetaPatch {
    pub fn is_empty(&self) -> bool {
        self.mode.is_none()
            && self.uid.is_none()
            && self.gid.is_none()
            && self.flags.is_none()
            && self.atime.is_none()
            && self.mtime.is_none()
            && self.btime.is_none()
            && self.ctime.is_none()
    }
}

/// Initial ownership and mode for a newly created overlay object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreationMeta {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
}

fn now_pair() -> (i64, i64) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    (
        (nanos / 1_000_000_000) as i64,
        (nanos % 1_000_000_000) as i64,
    )
}

impl OverlayMeta {
    fn encode(&self) -> [u8; META_SIZE] {
        let mut out = [0u8; META_SIZE];
        let mut mask = 0u32;
        if self.mode.is_some() {
            mask |= META_MODE;
        }
        if self.uid.is_some() {
            mask |= META_UID;
        }
        if self.gid.is_some() {
            mask |= META_GID;
        }
        if self.flags.is_some() {
            mask |= META_FLAGS;
        }
        if self.atime.is_some() {
            mask |= META_ATIME;
        }
        if self.mtime.is_some() {
            mask |= META_MTIME;
        }
        if self.btime.is_some() {
            mask |= META_BTIME;
        }
        if self.ctime.is_some() {
            mask |= META_CTIME;
        }
        out[0..4].copy_from_slice(&META_MAGIC.to_le_bytes());
        out[4..8].copy_from_slice(&mask.to_le_bytes());
        out[8..12].copy_from_slice(&u32::from(self.mode.unwrap_or(0)).to_le_bytes());
        out[12..16].copy_from_slice(&self.uid.unwrap_or(0).to_le_bytes());
        out[16..20].copy_from_slice(&self.gid.unwrap_or(0).to_le_bytes());
        out[20..24].copy_from_slice(&self.flags.unwrap_or(0).to_le_bytes());
        let (asec, ansec) = self.atime.unwrap_or((0, 0));
        let (msec, mnsec) = self.mtime.unwrap_or((0, 0));
        out[24..32].copy_from_slice(&asec.to_le_bytes());
        out[32..40].copy_from_slice(&ansec.to_le_bytes());
        out[40..48].copy_from_slice(&msec.to_le_bytes());
        out[48..56].copy_from_slice(&mnsec.to_le_bytes());
        let (bsec, bnsec) = self.btime.unwrap_or((0, 0));
        let (csec, cnsec) = self.ctime.unwrap_or((0, 0));
        out[56..64].copy_from_slice(&bsec.to_le_bytes());
        out[64..72].copy_from_slice(&bnsec.to_le_bytes());
        out[72..80].copy_from_slice(&csec.to_le_bytes());
        out[80..88].copy_from_slice(&cnsec.to_le_bytes());
        out
    }

    fn decode(src: &[u8]) -> Option<Self> {
        if src.len() < META_BASE_SIZE {
            return None;
        }
        let u32_at =
            |off: usize| u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]]);
        let i64_at = |off: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&src[off..off + 8]);
            i64::from_le_bytes(b)
        };
        if u32_at(0) != META_MAGIC {
            return None;
        }
        let mask = u32_at(4);
        let ext = src.len() >= META_SIZE;
        Some(Self {
            mode: (mask & META_MODE != 0).then(|| u32_at(8) as u16),
            uid: (mask & META_UID != 0).then(|| u32_at(12)),
            gid: (mask & META_GID != 0).then(|| u32_at(16)),
            flags: (mask & META_FLAGS != 0).then(|| u32_at(20)),
            atime: (mask & META_ATIME != 0).then(|| (i64_at(24), i64_at(32))),
            mtime: (mask & META_MTIME != 0).then(|| (i64_at(40), i64_at(48))),
            btime: (ext && mask & META_BTIME != 0).then(|| (i64_at(56), i64_at(64))),
            ctime: (ext && mask & META_CTIME != 0).then(|| (i64_at(72), i64_at(80))),
        })
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let digit = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        out.push((digit(pair[0])? << 4) | digit(pair[1])?);
    }
    Some(out)
}

impl Vfs {
    // -- path canonicalization and host mapping -----------------------------

    /// Rewrites root Data-volume aliases in place: `/var`, `/etc`, `/tmp`
    /// become `/private/<name>`.  The `/System/Volumes/Data` mount boundary is
    /// handled by the resolver so the mount point itself stays visible while
    /// descendants cross into the Data-root namespace.
    pub(crate) fn normalize_guest_alias(cur: &mut Vec<String>) {
        if cur.len() == 1
            && matches!(cur[0].as_str(), "var" | "etc" | "tmp")
        {
            let name = cur[0].clone();
            *cur = vec!["private".to_string(), name];
        }
    }

    pub(crate) fn is_data_comps(comps: &[String]) -> bool {
        Self::data_mount_depth(comps).is_some()
    }

    pub(crate) fn data_mount_depth(comps: &[String]) -> Option<usize> {
        crate::volume::data_root_depth(comps)
    }

    pub(crate) fn is_etc_comps(comps: &[String]) -> bool {
        comps.len() >= 2 && comps[0] == "private" && comps[1] == "etc"
    }

    /// Primary data-directory host path for canonical Data components.
    pub(crate) fn data_host_path(&self, comps: &[String]) -> Option<PathBuf> {
        if !is_data_overlay_comps(comps) {
            return None;
        }
        let data = self.data_root.as_ref()?;
        let mut path = data.clone();
        for comp in comps {
            path.push(comp);
        }
        Some(path)
    }

    /// Candidate `(host_path, writable_overlay)` pairs for canonical guest
    /// components, in shadowing order: data overlay first, then read-only
    /// base-tree fallbacks (including `/private/etc` -> `<base>/etc` and
    /// Data-overlaid plugin roots such as `/Library`/`/System/Library/Extensions`).
    pub(crate) fn host_candidates_for(&self, comps: &[String]) -> Vec<(PathBuf, bool)> {
        if let Some(root_len) = self.share_root_len(comps) {
            let share = self.shares.iter().find(|s| s.name == comps[2]);
            if let Some(share) = share {
                let mut p = share.host.clone();
                for c in &comps[root_len..] {
                    p.push(c);
                }
                return vec![(p, false)];
            }
        }
        if comps.len() == 1
            && comps[0] == "private"
            && let Some(data) = &self.data_root
        {
            return vec![(data.join("private"), true)];
        }
        if let Some(primary) = self.data_host_path(comps) {
            let mut out = vec![(primary, true)];
            let mut push_base = |path: PathBuf| {
                if !out.iter().any(|(p, _)| p == &path) {
                    out.push((path, false));
                }
            };
            if Self::is_etc_comps(comps) {
                let mut base_private = self.root.clone();
                for c in comps {
                    base_private.push(c);
                }
                push_base(base_private);
                let mut base_etc = self.root.join("etc");
                for c in &comps[2..] {
                    base_etc.push(c);
                }
                push_base(base_etc);
            } else if Self::is_data_comps(comps) {
                let mut base = self.root.clone();
                for c in comps {
                    base.push(c);
                }
                push_base(base);
            }
            return out;
        }
        if self.data_root.is_none() && Self::is_data_comps(comps) {
            // Strictly read-only mount: expose any base-tree firmlink/target
            // folders without creating a writable overlay.
            let mut out = Vec::new();
            let mut direct = self.root.clone();
            for c in comps {
                direct.push(c);
            }
            out.push((direct, false));
            if Self::is_etc_comps(comps) {
                let mut alias = self.root.join("etc");
                for c in &comps[2..] {
                    alias.push(c);
                }
                if !out.iter().any(|(p, _)| p == &alias) {
                    out.push((alias, false));
                }
            }
            return out;
        }
        vec![(self.host_path(comps), false)]
    }

    /// Lexically canonicalizes `path` relative to `base`, applying alias
    /// normalization. Does not touch the host filesystem.
    pub(crate) fn lexical_guest(
        &self,
        base: &[String],
        path: &str,
    ) -> Result<Vec<String>, VfsError> {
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
        for part in path.split('/') {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                if let Some(root_len) = self.share_root_len(&cur)
                    && cur.len() <= root_len
                {
                    continue;
                }
                cur.pop();
                continue;
            }
            Self::validate_component(part)?;
            if cur.len() == 3 && cur[0] == "System" && cur[1] == "Volumes" && cur[2] == "Data" {
                cur.clear();
            }
            cur.push(part.to_string());
            Self::normalize_guest_alias(&mut cur);
        }
        Ok(cur)
    }

    /// Lexical Data-overlay target for `path`, when a data root is attached
    /// and the canonical path lies under a Data-volume/firmlink root
    /// (`/private/{var,etc,tmp}`, `/Users`, `/Library`, `/Applications`,
    /// `/opt`, `/cores`, `/mnt`, `/usr/local`, `/System/Library/Extensions`).
    pub(crate) fn data_target_for_comps(&self, comps: &[String]) -> Option<DataTarget> {
        let data = self.data_root.as_ref()?;
        if !is_data_overlay_comps(comps) {
            return None;
        }
        let mut host = data.clone();
        for comp in comps {
            host.push(comp);
        }
        let guest = if comps.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", comps.join("/"))
        };
        Some(DataTarget {
            host,
            guest,
            comps: comps.to_vec(),
        })
    }

    pub(crate) fn data_target_for_base(
        &self,
        base: &[String],
        path: &str,
    ) -> Result<Option<DataTarget>, VfsError> {
        let comps = self.lexical_guest(base, path)?;
        Ok(self.data_target_for_comps(&comps))
    }

    /// True when a canonical guest path is writable via the data overlay.
    pub fn guest_path_writable(&self, guest: &str) -> bool {
        self.data_root.is_some() && crate::volume::is_data_volume_guest(guest)
    }

    /// Creates all `comps` below the data root as real directories, refusing
    /// to traverse symlinks so a host symlink in the data directory cannot
    /// redirect creation outside it.
    pub(crate) fn ensure_data_parents(&self, comps: &[String]) -> Result<(), VfsError> {
        let data = self.data_root.as_ref().ok_or_else(|| err(EROFS))?;
        fs::create_dir_all(data).map_err(io_err)?;
        let mut cur = data.clone();
        for comp in comps {
            Self::validate_component(comp)?;
            cur.push(comp);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(err(ELOOP));
                    }
                    if !meta.file_type().is_dir() {
                        return Err(err(ENOTDIR));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::create_dir(&cur) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&cur).map_err(io_err)?;
                        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                            return Err(err(ENOTDIR));
                        }
                    }
                    Err(e) => return Err(io_err(e)),
                },
                Err(e) => return Err(io_err(e)),
            }
        }
        Ok(())
    }

    pub(crate) fn ensure_data_parent_of_target(&self, target: &DataTarget) -> Result<(), VfsError> {
        let Some(root_depth) = Self::data_mount_depth(&target.comps) else {
            return Err(err(EROFS));
        };
        if target.comps.len() <= root_depth {
            return Err(err(EROFS));
        }
        self.ensure_data_parents(&target.comps[..target.comps.len() - 1])
    }

    // -- sidecar metadata ---------------------------------------------------

    fn sidecar_root(&self) -> Option<PathBuf> {
        self.data_root.as_ref().map(|d| d.join(SIDECAR_DIR))
    }

    fn meta_key(guest: &str) -> String {
        format!("{:016x}", inode_of(guest))
    }

    fn meta_path(&self, guest: &str) -> Option<PathBuf> {
        Some(
            self.sidecar_root()?
                .join("meta")
                .join(Self::meta_key(guest)),
        )
    }

    fn xattr_dir(&self, guest: &str) -> Option<PathBuf> {
        Some(
            self.sidecar_root()?
                .join("xattr")
                .join(Self::meta_key(guest)),
        )
    }

    fn symlink_marker_path(&self, guest: &str) -> Option<PathBuf> {
        Some(
            self.sidecar_root()?
                .join("symlink")
                .join(Self::meta_key(guest)),
        )
    }

    /// Target of an overlay symlink stored in the sidecar marker (used on
    /// hosts without symlink privileges, e.g. Windows without Developer Mode).
    pub(crate) fn overlay_symlink_read(&self, guest: &str) -> Option<String> {
        let path = self.symlink_marker_path(guest)?;
        let text = fs::read_to_string(path).ok()?;
        Some(text)
    }

    fn overlay_symlink_write(&self, guest: &str, target: &str) -> Result<(), VfsError> {
        let Some(path) = self.symlink_marker_path(guest) else {
            return Err(err(EROFS));
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(io_err)?;
        }
        fs::write(path, target.as_bytes()).map_err(io_err)
    }

    pub(crate) fn overlay_meta_read(&self, guest: &str) -> OverlayMeta {
        let Some(path) = self.meta_path(guest) else {
            return OverlayMeta::default();
        };
        let Ok(bytes) = fs::read(path) else {
            return OverlayMeta::default();
        };
        OverlayMeta::decode(&bytes).unwrap_or_default()
    }

    pub(crate) fn overlay_meta_write(
        &self,
        guest: &str,
        meta: &OverlayMeta,
    ) -> Result<(), VfsError> {
        let Some(path) = self.meta_path(guest) else {
            return Err(err(EROFS));
        };
        if meta.mode.is_none()
            && meta.uid.is_none()
            && meta.gid.is_none()
            && meta.flags.is_none()
            && meta.atime.is_none()
            && meta.mtime.is_none()
            && meta.btime.is_none()
            && meta.ctime.is_none()
        {
            let _ = fs::remove_file(path);
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(io_err)?;
        }
        fs::write(path, meta.encode()).map_err(io_err)
    }

    pub(crate) fn overlay_meta_update(
        &self,
        guest: &str,
        update: impl FnOnce(&mut OverlayMeta),
    ) -> Result<(), VfsError> {
        let mut meta = self.overlay_meta_read(guest);
        update(&mut meta);
        self.overlay_meta_write(guest, &meta)
    }

    pub(crate) fn overlay_meta_remove(&self, guest: &str) {
        if let Some(path) = self.meta_path(guest) {
            let _ = fs::remove_file(path);
        }
        if let Some(dir) = self.xattr_dir(guest) {
            let _ = fs::remove_dir_all(dir);
        }
        if let Some(marker) = self.symlink_marker_path(guest) {
            let _ = fs::remove_file(marker);
        }
    }

    pub(crate) fn overlay_meta_move(&self, from_guest: &str, to_guest: &str) {
        if from_guest == to_guest {
            return;
        }
        self.overlay_meta_remove(to_guest);
        if let (Some(from), Some(to)) = (self.meta_path(from_guest), self.meta_path(to_guest))
            && from.exists()
        {
            if let Some(parent) = to.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::rename(&from, &to);
        }
        if let (Some(from), Some(to)) = (self.xattr_dir(from_guest), self.xattr_dir(to_guest))
            && from.exists()
        {
            if let Some(parent) = to.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::rename(&from, &to);
        }
        if let (Some(from), Some(to)) = (
            self.symlink_marker_path(from_guest),
            self.symlink_marker_path(to_guest),
        ) && from.exists()
        {
            if let Some(parent) = to.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::rename(&from, &to);
        }
    }

    fn swap_sidecar_paths(&self, subdir: &str, first: &str, second: &str) {
        let Some(root) = self.sidecar_root() else {
            return;
        };
        let dir = root.join(subdir);
        let a = dir.join(Self::meta_key(first));
        let b = dir.join(Self::meta_key(second));
        if !a.exists() && !b.exists() {
            return;
        }
        let _ = fs::create_dir_all(&dir);
        static NEXT_SWAP: AtomicU64 = AtomicU64::new(1);
        let tmp = dir.join(format!(
            ".swap-{}-{}",
            std::process::id(),
            NEXT_SWAP.fetch_add(1, Ordering::Relaxed)
        ));
        if a.exists() {
            let _ = fs::rename(&a, &tmp);
        }
        if b.exists() {
            let _ = fs::rename(&b, &a);
        }
        if tmp.exists() {
            let _ = fs::rename(&tmp, &b);
        }
    }

    pub(crate) fn overlay_meta_swap(&self, first_guest: &str, second_guest: &str) {
        if first_guest == second_guest {
            return;
        }
        for subdir in ["meta", "xattr", "symlink"] {
            self.swap_sidecar_paths(subdir, first_guest, second_guest);
        }
    }

    pub(crate) fn overlay_meta_copy(&self, from_guest: &str, to_guest: &str) {
        if from_guest == to_guest {
            return;
        }
        self.overlay_meta_remove(to_guest);
        if let (Some(from), Some(to)) = (self.meta_path(from_guest), self.meta_path(to_guest))
            && let Ok(bytes) = fs::read(from)
            && let Some(parent) = to.parent()
        {
            let _ = fs::create_dir_all(parent);
            let _ = fs::write(to, bytes);
        }
        if let (Some(from), Some(to)) = (self.xattr_dir(from_guest), self.xattr_dir(to_guest))
            && let Ok(rd) = fs::read_dir(from)
        {
            let _ = fs::create_dir_all(&to);
            for ent in rd.flatten() {
                let _ = fs::copy(ent.path(), to.join(ent.file_name()));
            }
        }
        if let Some(target) = self.overlay_symlink_read(from_guest) {
            let _ = self.overlay_symlink_write(to_guest, &target);
        }
    }

    /// Applies persisted guest metadata (mode bits, owner, flags, times) to
    /// a host-derived stat snapshot for an overlay-backed object.
    pub(crate) fn host_stat(
        &self,
        guest: &str,
        meta: &fs::Metadata,
        kind: HostKind,
        overlay: bool,
    ) -> Stat64 {
        let mut st = stat_from_host(guest, meta, kind);
        if !overlay {
            return st;
        }
        let guest_meta = self.overlay_meta_read(guest);
        if let Some(mode) = guest_meta.mode {
            st.st_mode = (st.st_mode & S_IFMT) | (mode & 0o7777);
        } else if kind == HostKind::Dir {
            // Default modes for the macOS Data-volume skeleton directories
            // when the host filesystem carries no Unix mode bits.
            let mode = match guest {
                "/private/tmp" | "/private/var/tmp" => 0o1777,
                "/private/var/root" => 0o700,
                _ => 0o755,
            };
            st.st_mode = (st.st_mode & S_IFMT) | mode;
        }
        if let Some(uid) = guest_meta.uid {
            st.st_uid = uid;
        }
        if let Some(gid) = guest_meta.gid {
            st.st_gid = gid;
        }
        if let Some(flags) = guest_meta.flags {
            st.st_flags = flags;
        }
        if let Some((sec, nsec)) = guest_meta.atime {
            st.st_atime = sec;
            st.st_atime_nsec = nsec;
        }
        if let Some((sec, nsec)) = guest_meta.mtime {
            st.st_mtime = sec;
            st.st_mtime_nsec = nsec;
        }
        if let Some((sec, nsec)) = guest_meta.btime {
            st.st_birthtime = sec;
            st.st_birthtime_nsec = nsec;
        }
        if let Some((sec, nsec)) = guest_meta.ctime {
            st.st_ctime = sec;
            st.st_ctime_nsec = nsec;
        }
        st
    }

    // -- extended attribute sidecar ----------------------------------------

    pub(crate) fn overlay_xattr_list(&self, guest: &str) -> Result<Vec<String>, VfsError> {
        let Some(dir) = self.xattr_dir(guest) else {
            return Ok(Vec::new());
        };
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io_err(e)),
        };
        let mut names = Vec::new();
        for ent in rd {
            let ent = ent.map_err(io_err)?;
            let raw = ent.file_name();
            let Some(raw) = raw.to_str() else {
                continue;
            };
            let Some(bytes) = hex_decode(raw) else {
                continue;
            };
            if let Ok(name) = String::from_utf8(bytes) {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }

    pub(crate) fn overlay_xattr_get(
        &self,
        guest: &str,
        name: &str,
    ) -> Result<Option<Vec<u8>>, VfsError> {
        let Some(dir) = self.xattr_dir(guest) else {
            return Ok(None);
        };
        let path = dir.join(hex_encode(name.as_bytes()));
        match fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_err(e)),
        }
    }

    pub(crate) fn overlay_xattr_set(
        &self,
        guest: &str,
        name: &str,
        value: &[u8],
        options: i32,
    ) -> Result<(), VfsError> {
        let Some(dir) = self.xattr_dir(guest) else {
            return Err(err(EROFS));
        };
        let path = dir.join(hex_encode(name.as_bytes()));
        let exists = path.exists();
        if options & XATTR_CREATE != 0 && exists {
            return Err(err(EEXIST));
        }
        if options & XATTR_REPLACE != 0 && !exists {
            return Err(err(ENOATTR));
        }
        fs::create_dir_all(&dir).map_err(io_err)?;
        fs::write(&path, value).map_err(io_err)?;
        Ok(())
    }

    pub(crate) fn overlay_xattr_remove(&self, guest: &str, name: &str) -> Result<(), VfsError> {
        let Some(dir) = self.xattr_dir(guest) else {
            return Err(err(EROFS));
        };
        let path = dir.join(hex_encode(name.as_bytes()));
        match fs::remove_file(&path) {
            Ok(()) => {
                let _ = fs::remove_dir(&dir);
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(err(ENOATTR)),
            Err(e) => Err(io_err(e)),
        }
    }

    // -- open / create / copy-up -------------------------------------------

    /// Creates a missing data-overlay file (and any missing parent
    /// directories) for `open(..., O_CREAT)`. Returns true when this call
    /// created the file (false when it already existed).
    pub(crate) fn create_data_file(
        &self,
        target: &DataTarget,
        creation: Option<CreationMeta>,
    ) -> Result<bool, VfsError> {
        let Some(name) = target.comps.last() else {
            return Err(err(EISDIR));
        };
        Self::validate_component(name)?;
        self.ensure_data_parent_of_target(target)?;
        match fs::symlink_metadata(&target.host) {
            Ok(_) => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(e)),
        }
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target.host)
        {
            Ok(_) => {
                if let Some(c) = creation {
                    let (now_s, now_ns) = now_pair();
                    self.overlay_meta_update(&target.guest, |m| {
                        m.mode = Some(c.mode & 0o7777);
                        m.uid = Some(c.uid);
                        m.gid = Some(c.gid);
                        m.atime = Some((now_s, now_ns));
                        m.mtime = Some((now_s, now_ns));
                        m.btime = Some((now_s, now_ns));
                        m.ctime = Some((now_s, now_ns));
                    })?;
                }
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(io_err(e)),
        }
    }

    /// Copies a base-tree read-through file (for example `/private/etc/...`
    /// or a firmlink target under `/Library`) into the data overlay before a
    /// write/truncate so the write lands in the writable Data volume.
    pub(crate) fn copy_up_etc_if_needed(&self, resolved: &Resolved) -> Result<bool, VfsError> {
        let Resolved::Host {
            host,
            guest,
            meta,
            kind,
            overlay: false,
            ..
        } = resolved
        else {
            return Ok(false);
        };
        if self.data_root.is_none() {
            return Ok(false);
        }
        if *kind != HostKind::File {
            return Ok(false);
        }
        let comps = Self::split_guest(guest);
        if Self::data_mount_depth(&comps).is_none() {
            return Ok(false);
        }
        let Some(target) = self.data_target_for_comps(&comps) else {
            return Ok(false);
        };
        if target.host.exists() {
            return Ok(true);
        }
        self.ensure_data_parent_of_target(&target)?;
        if fs::copy(host, &target.host).is_err() {
            let bytes = fs::read(host).map_err(io_err)?;
            fs::write(&target.host, bytes).map_err(io_err)?;
        }
        // Carry the base file's metadata into the copied-up sidecar.
        let st = self.host_stat(guest, meta, *kind, false);
        self.overlay_meta_update(&target.guest, |m| {
            m.mode = Some(st.st_mode & 0o7777);
            m.uid = Some(st.st_uid);
            m.gid = Some(st.st_gid);
            m.flags = Some(st.st_flags);
            m.atime = Some((st.st_atime, st.st_atime_nsec));
            m.mtime = Some((st.st_mtime, st.st_mtime_nsec));
            m.btime = Some((st.st_birthtime, st.st_birthtime_nsec));
        })?;
        Ok(true)
    }

    // -- namespace mutations ------------------------------------------------

    /// `mkdir`/`mkdirat` in the writable Data overlay with lazy parents.
    pub fn mkdir(&self, dirfd: i32, path: &str) -> Result<(), VfsError> {
        self.mkdir_with_meta(dirfd, path, None)
    }

    /// `mkdir` with guest creation mode, umask and ownership recorded in the
    /// overlay metadata sidecar.
    pub fn mkdir_with_create(
        &self,
        dirfd: i32,
        path: &str,
        creation: CreationMeta,
    ) -> Result<(), VfsError> {
        self.mkdir_with_meta(dirfd, path, Some(creation))
    }

    fn mkdir_with_meta(
        &self,
        dirfd: i32,
        path: &str,
        creation: Option<CreationMeta>,
    ) -> Result<(), VfsError> {
        if path.is_empty() {
            return Err(err(ENOENT));
        }
        let base = self.base_from_dirfd(dirfd, path)?;
        // Any existing path reports EEXIST before write-protection checks, so
        // `mkdir -p /tmp/...` can proceed past existing Data-root directories
        // (`/private`, `/private/tmp`, `/tmp`, ...) just like real macOS.
        match self.resolve(&base, path, false, false) {
            Ok(_) => return Err(err(EEXIST)),
            Err(e) if e.errno() == ENOENT => {}
            Err(e) => return Err(e),
        }
        let Some(target) = self.data_target_for_base(&base, path)? else {
            return Err(err(EROFS));
        };
        let Some(root_depth) = Self::data_mount_depth(&target.comps) else {
            return Err(err(EROFS));
        };
        if target.comps.len() <= root_depth {
            return Err(err(EROFS));
        }
        if let Some(name) = target.comps.last() {
            Self::validate_component(name)?;
        }
        self.ensure_data_parent_of_target(&target)?;
        match fs::symlink_metadata(&target.host) {
            Ok(_) => return Err(err(EEXIST)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(e)),
        }
        fs::create_dir(&target.host).map_err(io_err)?;
        if let Some(c) = creation {
            let (now_s, now_ns) = now_pair();
            self.overlay_meta_update(&target.guest, |m| {
                m.mode = Some(c.mode & 0o7777);
                m.uid = Some(c.uid);
                m.gid = Some(c.gid);
                m.atime = Some((now_s, now_ns));
                m.mtime = Some((now_s, now_ns));
                m.btime = Some((now_s, now_ns));
                m.ctime = Some((now_s, now_ns));
            })?;
        }
        Ok(())
    }

    /// `unlink`/`unlinkat`/`rmdir` in the writable Data overlay.
    pub fn unlink(&self, dirfd: i32, path: &str, remove_dir: bool) -> Result<(), VfsError> {
        if path.is_empty() {
            return Err(err(ENOENT));
        }
        let base = self.base_from_dirfd(dirfd, path)?;
        let resolved = match self.resolve(&base, path, false, false) {
            Ok(r) => r,
            Err(e) if e.errno() == ENOENT && !remove_dir => {
                if self.unlink_broker_socket(path) {
                    return Ok(());
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        if let Resolved::Socket { guest } = resolved {
            if remove_dir {
                return Err(err(ENOTDIR));
            }
            if self.unlink_socket_node(&guest) {
                return Ok(());
            }
            return Err(err(ENOENT));
        }
        let Resolved::Host {
            host,
            guest,
            kind,
            overlay,
            ..
        } = resolved
        else {
            return Err(err(EPERM));
        };
        if !overlay {
            return Err(err(EROFS));
        }
        if remove_dir {
            if kind != HostKind::Dir {
                return Err(err(ENOTDIR));
            }
            fs::remove_dir(&host).map_err(io_err)?;
            self.overlay_meta_remove(&guest);
            Ok(())
        } else {
            if kind == HostKind::Dir {
                return Err(err(EPERM));
            }
            fs::remove_file(&host).map_err(io_err)?;
            self.overlay_meta_remove(&guest);
            Ok(())
        }
    }

    fn remove_host_for_rename(
        src: &Path,
        dst: &Path,
        src_kind: HostKind,
        dst_kind: HostKind,
    ) -> Result<(), VfsError> {
        use HostKind::*;
        match (src_kind, dst_kind) {
            (Dir, Dir) => {
                let mut rd = fs::read_dir(dst).map_err(io_err)?;
                if rd.next().is_some() {
                    return Err(err(ENOTEMPTY));
                }
                fs::remove_dir(dst).map_err(io_err)?;
            }
            (Dir, _) => return Err(err(ENOTDIR)),
            (_, Dir) => return Err(err(EISDIR)),
            _ => {
                fs::remove_file(dst).map_err(io_err)?;
            }
        }
        match fs::rename(src, dst) {
            Ok(()) => Ok(()),
            Err(e) => {
                // Windows cannot replace existing objects; remove already done.
                Err(io_err(e))
            }
        }
    }

    fn collect_tree_rel(root: &Path, rel: &mut Vec<String>, out: &mut Vec<Vec<String>>, depth: u32) {
        if depth > 128 {
            return;
        }
        let Ok(rd) = fs::read_dir(root) else {
            return;
        };
        let mut ents: Vec<fs::DirEntry> = rd.filter_map(Result::ok).collect();
        ents.sort_by_key(|ent| ent.file_name());
        for ent in ents {
            let name = ent.file_name().to_string_lossy().into_owned();
            if name == "." || name == ".." || name == SIDECAR_MARKER {
                continue;
            }
            rel.push(name);
            out.push(rel.clone());
            let Ok(meta) = fs::symlink_metadata(ent.path()) else {
                rel.pop();
                continue;
            };
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                Self::collect_tree_rel(&ent.path(), rel, out, depth + 1);
            }
            rel.pop();
        }
    }

    fn overlay_meta_move_tree(&self, from_guest: &str, to_guest: &str, rels: &[Vec<String>]) {
        for rel in rels {
            let old = join_guest(from_guest, &rel.join("/"));
            let new = join_guest(to_guest, &rel.join("/"));
            self.overlay_meta_move(&old, &new);
        }
    }

    /// `rename`/`renameat`/`renameatx_np` inside the Data overlay.
    pub fn rename(
        &self,
        olddirfd: i32,
        oldpath: &str,
        newdirfd: i32,
        newpath: &str,
        flags: i32,
    ) -> Result<(), VfsError> {
        const RENAME_SWAP: i32 = 0x2;
        const RENAME_EXCL: i32 = 0x4;
        const RENAME_NOFOLLOW_ANY: i32 = 0x10;
        if flags & !(RENAME_SWAP | RENAME_EXCL | RENAME_NOFOLLOW_ANY) != 0 {
            return Err(err(EINVAL));
        }
        if flags & RENAME_SWAP != 0 && flags & RENAME_EXCL != 0 {
            return Err(err(EINVAL));
        }
        if oldpath.is_empty() || newpath.is_empty() {
            return Err(err(ENOENT));
        }
        let old_base = self.base_from_dirfd(olddirfd, oldpath)?;
        let new_base = self.base_from_dirfd(newdirfd, newpath)?;
        let no_follow_any = flags & RENAME_NOFOLLOW_ANY != 0;
        let src = self.resolve(&old_base, oldpath, false, no_follow_any)?;
        let Resolved::Host {
            host: src_host,
            guest: src_guest,
            kind: src_kind,
            overlay: src_overlay,
            ..
        } = src
        else {
            return Err(err(EROFS));
        };
        if !src_overlay {
            return Err(err(EROFS));
        }
        let dst_res = match self.resolve(&new_base, newpath, false, no_follow_any) {
            Ok(r) => Some(r),
            Err(e) if e.errno() == ENOENT => None,
            Err(e) => return Err(e),
        };
        let (dst_host, dst_guest, dst_kind, dst_exists) = match dst_res {
            Some(Resolved::Host {
                host,
                guest,
                kind,
                overlay,
                ..
            }) => {
                if !overlay {
                    return Err(err(EROFS));
                }
                (host, guest, Some(kind), true)
            }
            Some(_) => return Err(err(EROFS)),
            None => {
                let Some(target) = self.data_target_for_base(&new_base, newpath)? else {
                    return Err(err(EROFS));
                };
                let Some(name) = target.comps.last() else {
                    return Err(err(EBUSY));
                };
                Self::validate_component(name)?;
                let parent = target.host.parent().ok_or_else(|| err(ENOENT))?;
                let pmeta = fs::symlink_metadata(parent).map_err(io_err)?;
                if !pmeta.file_type().is_dir() {
                    return Err(err(ENOTDIR));
                }
                (target.host, target.guest, None, false)
            }
        };
        if dst_exists && flags & RENAME_EXCL != 0 {
            return Err(err(EEXIST));
        }
        if !dst_exists && flags & RENAME_SWAP != 0 {
            return Err(err(ENOENT));
        }
        if src_guest == dst_guest {
            return Ok(());
        }
        if flags & RENAME_SWAP != 0 {
            let dst_kind = dst_kind.unwrap_or(HostKind::Other);
            let src_parent = src_host.parent().ok_or_else(|| err(EBUSY))?;
            static NEXT_SWAP: AtomicU64 = AtomicU64::new(1);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let tmp = src_parent.join(format!(
                ".macsandbox-swap-{}-{}-{}",
                std::process::id(),
                NEXT_SWAP.fetch_add(1, Ordering::Relaxed),
                nanos
            ));
            fs::rename(&src_host, &tmp).map_err(io_err)?;
            if let Err(e) = fs::rename(&dst_host, &src_host) {
                let _ = fs::rename(&tmp, &src_host);
                return Err(io_err(e));
            }
            if let Err(e) = fs::rename(&tmp, &dst_host) {
                let _ = fs::rename(&src_host, &dst_host);
                return Err(io_err(e));
            }
            let _ = dst_kind;
            // Sidecars are keyed by canonical guest path; swap them with the
            // host objects so metadata/xattrs/symlink markers follow contents.
            self.overlay_meta_swap(&src_guest, &dst_guest);
            return Ok(());
        }
        let src_rels = if src_kind == HostKind::Dir {
            let mut out = Vec::new();
            Self::collect_tree_rel(&src_host, &mut Vec::new(), &mut out, 0);
            out
        } else {
            Vec::new()
        };
        if dst_exists {
            let dk = dst_kind.unwrap_or(HostKind::Other);
            if src_kind == HostKind::Dir && dk != HostKind::Dir {
                return Err(err(ENOTDIR));
            }
            if src_kind != HostKind::Dir && dk == HostKind::Dir {
                return Err(err(EISDIR));
            }
            if src_kind == HostKind::Dir && dst_guest.starts_with(&format!("{src_guest}/")) {
                return Err(err(EINVAL));
            }
            self.overlay_meta_remove(&dst_guest);
        }
        if !dst_exists {
            fs::rename(&src_host, &dst_host).map_err(io_err)?;
        } else {
            let dk = dst_kind.unwrap_or(HostKind::Other);
            Self::remove_host_for_rename(&src_host, &dst_host, src_kind, dk)?;
        }
        if !src_rels.is_empty() {
            self.overlay_meta_move_tree(&src_guest, &dst_guest, &src_rels);
        }
        self.overlay_meta_move(&src_guest, &dst_guest);
        Ok(())
    }

    /// `link`/`linkat` inside the writable Data overlay.
    pub fn link(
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
        let Resolved::Host {
            host: src_host,
            guest: src_guest,
            kind,
            overlay,
            ..
        } = src
        else {
            return Err(err(EROFS));
        };
        if kind == HostKind::Dir {
            return Err(err(EPERM));
        }
        if !overlay {
            return Err(err(EROFS));
        }
        let new_base = self.base_from_dirfd(newfd, new)?;
        match self.resolve(&new_base, new, false, false) {
            Ok(_) => return Err(err(EEXIST)),
            Err(e) if e.errno() == ENOENT => {}
            Err(e) => return Err(e),
        }
        let Some(target) = self.data_target_for_base(&new_base, new)? else {
            return Err(err(EROFS));
        };
        let Some(name) = target.comps.last() else {
            return Err(err(EEXIST));
        };
        Self::validate_component(name)?;
        let parent = target.host.parent().ok_or_else(|| err(ENOENT))?;
        let pmeta = fs::symlink_metadata(parent).map_err(io_err)?;
        if !pmeta.file_type().is_dir() {
            return Err(err(ENOTDIR));
        }
        fs::hard_link(&src_host, &target.host).map_err(io_err)?;
        self.overlay_meta_copy(&src_guest, &target.guest);
        Ok(())
    }

    /// `symlink`/`symlinkat` inside the writable Data overlay.
    pub fn symlink(&self, target: &str, dirfd: i32, linkpath: &str) -> Result<(), VfsError> {
        self.symlink_with_owner(target, dirfd, linkpath, None)
    }

    /// `symlink` recording the creator's guest ownership in the overlay
    /// metadata sidecar.
    pub fn symlink_with_owner(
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
        let Some(dst) = self.data_target_for_base(&base, linkpath)? else {
            return Err(err(EROFS));
        };
        let Some(name) = dst.comps.last() else {
            return Err(err(EEXIST));
        };
        Self::validate_component(name)?;
        match self.resolve(&base, linkpath, false, false) {
            Ok(_) => return Err(err(EEXIST)),
            Err(e) if e.errno() == ENOENT => {}
            Err(e) => return Err(e),
        }
        self.ensure_data_parent_of_target(&dst)?;
        self.create_host_symlink(target, &dst.host, &dst.guest)?;
        if let Some((uid, gid)) = owner {
            let (now_s, now_ns) = now_pair();
            self.overlay_meta_update(&dst.guest, |m| {
                m.mode = Some(0o755);
                m.uid = Some(uid);
                m.gid = Some(gid);
                m.atime = Some((now_s, now_ns));
                m.mtime = Some((now_s, now_ns));
                m.btime = Some((now_s, now_ns));
                m.ctime = Some((now_s, now_ns));
            })?;
        }
        Ok(())
    }

    fn create_host_symlink(&self, target: &str, host: &Path, guest: &str) -> Result<(), VfsError> {
        #[cfg(unix)]
        {
            let _ = guest;
            std::os::unix::fs::symlink(target, host).map_err(io_err)
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::{symlink_dir, symlink_file};
            // Try a real symlink first (works when Developer Mode is on).
            if symlink_file(target, host).is_ok() || symlink_dir(target, host).is_ok() {
                return Ok(());
            }
            // Fallback: store the target as a small path-looking file plus a
            // sidecar marker so lstat/readlink/traversal still see a symlink.
            fs::write(host, target.as_bytes()).map_err(io_err)?;
            self.overlay_symlink_write(guest, target)
        }
    }

    fn copy_overlay_xattrs(&self, from_guest: &str, to_guest: &str) {
        if from_guest == to_guest {
            return;
        }
        let Ok(names) = self.overlay_xattr_list(from_guest) else {
            return;
        };
        for name in names {
            if let Ok(Some(value)) = self.overlay_xattr_get(from_guest, &name) {
                let _ = self.overlay_xattr_set(to_guest, &name, &value, 0);
            }
        }
    }

    fn write_clone_meta(&self, guest: &str, st: &Stat64) {
        let _ = self.overlay_meta_update(guest, |m| {
            m.mode = Some(st.st_mode & 0o7777);
            m.uid = Some(st.st_uid);
            m.gid = Some(st.st_gid);
            m.flags = Some(st.st_flags);
            m.atime = Some((st.st_atime, st.st_atime_nsec));
            m.mtime = Some((st.st_mtime, st.st_mtime_nsec));
            m.btime = Some((st.st_birthtime, st.st_birthtime_nsec));
            m.ctime = Some((st.st_ctime, st.st_ctime_nsec));
        });
    }

    fn source_symlink_target(&self, host: &Path, guest: &str) -> Option<String> {
        if let Some(target) = self.overlay_symlink_read(guest) {
            return Some(target);
        }
        fs::read_link(host)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }

    #[allow(clippy::too_many_arguments)]
    fn clone_tree_recursive(
        &self,
        src_host: &Path,
        src_guest: &str,
        dst_host: &Path,
        dst_guest: &str,
        owner: (u32, u32),
        as_root: bool,
        flags: u32,
    ) -> Result<(), VfsError> {
        let resolved = self.resolve(&[], src_guest, false, false)?;
        let Resolved::Host {
            meta,
            kind,
            overlay,
            ..
        } = resolved
        else {
            return Err(err(EINVAL));
        };
        if kind == HostKind::Dir {
            fs::create_dir_all(dst_host).map_err(io_err)?;
        } else if kind == HostKind::Symlink {
            let target = self
                .source_symlink_target(src_host, src_guest)
                .ok_or_else(|| err(EINVAL))?;
            if let Some(parent) = dst_host.parent() {
                fs::create_dir_all(parent).map_err(io_err)?;
            }
            let _ = fs::remove_file(dst_host);
            self.create_host_symlink(&target, dst_host, dst_guest)?;
        } else {
            if let Some(parent) = dst_host.parent() {
                fs::create_dir_all(parent).map_err(io_err)?;
            }
            let _ = fs::remove_file(dst_host);
            fs::copy(src_host, dst_host).map_err(io_err)?;
        }
        let mut st = self.host_stat(src_guest, &meta, kind, overlay);
        let copy_owner = as_root && flags & CLONE_NOOWNERCOPY == 0;
        if !copy_owner {
            st.st_uid = owner.0;
            st.st_gid = owner.1;
        }
        self.write_clone_meta(dst_guest, &st);
        self.copy_overlay_xattrs(src_guest, dst_guest);
        if kind == HostKind::Dir {
            let mut entries: Vec<fs::DirEntry> = fs::read_dir(src_host)
                .map_err(io_err)?
                .filter_map(Result::ok)
                .collect();
            entries.sort_by_key(|ent| ent.file_name());
            for ent in entries {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name == "." || name == ".." || name == SIDECAR_MARKER {
                    continue;
                }
                let child_src_host = ent.path();
                let child_dst_host = dst_host.join(&name);
                let child_src_guest = join_guest(src_guest, &name);
                let child_dst_guest = join_guest(dst_guest, &name);
                self.clone_tree_recursive(
                    &child_src_host,
                    &child_src_guest,
                    &child_dst_host,
                    &child_dst_guest,
                    owner,
                    as_root,
                    flags,
                )?;
            }
        }
        Ok(())
    }

    /// Data copy into the writable Data overlay (`copyfile(227)`).
    #[allow(clippy::too_many_arguments)]
    pub fn copyfile_overlay(
        &self,
        src_guest: &str,
        dst_dirfd: i32,
        dst_path: &str,
        mode: u32,
        flags: u32,
        owner: (u32, u32),
        as_root: bool,
    ) -> Result<(), VfsError> {
        let dst_base = self.base_from_dirfd(dst_dirfd, dst_path)?;
        let Some(target) = self.data_target_for_base(&dst_base, dst_path)? else {
            return Err(err(EROFS));
        };
        let Some(leaf) = target.comps.last() else {
            return Err(err(EISDIR));
        };
        Self::validate_component(leaf)?;
        let src = self.resolve(&[], src_guest, true, false)?;
        let Resolved::Host {
            host: src_host,
            guest: src_guest_canon,
            meta: src_meta,
            kind: src_kind,
            overlay: src_overlay,
        } = src
        else {
            return Err(err(EINVAL));
        };
        if src_kind == HostKind::Dir {
            return Err(err(EISDIR));
        }
        let existing = match self.resolve(&dst_base, dst_path, false, false) {
            Ok(r) => Some(r),
            Err(e) if e.errno() == ENOENT => None,
            Err(e) => return Err(e),
        };
        if let Some(r) = &existing {
            if flags & CPF_OVERWRITE as u32 == 0 {
                return Err(err(EEXIST));
            }
            let dst_guest = crate::resolved_guest(r).to_string();
            if dst_guest == src_guest_canon {
                return Ok(());
            }
            if let Resolved::Host { kind, .. } = r
                && *kind == HostKind::Dir
            {
                return Err(err(EISDIR));
            }
            self.overlay_meta_remove(&dst_guest);
        }
        self.ensure_data_parent_of_target(&target)?;
        match fs::symlink_metadata(&target.host) {
            Ok(m) => {
                if m.file_type().is_dir() {
                    return Err(err(EISDIR));
                }
                let _ = fs::remove_file(&target.host);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(e)),
        }
        if src_kind == HostKind::Symlink {
            let target_str = self
                .source_symlink_target(&src_host, &src_guest_canon)
                .ok_or_else(|| err(EINVAL))?;
            self.create_host_symlink(&target_str, &target.host, &target.guest)?;
        } else {
            fs::copy(&src_host, &target.host).map_err(io_err)?;
        }
        let src_st = self.host_stat(&src_guest_canon, &src_meta, src_kind, src_overlay);
        let mut st = src_st;
        if flags & CPF_IGNORE_MODE as u32 != 0 {
            st.st_mode = (src_st.st_mode & S_IFMT) | ((mode as u16) & 0o7777);
        }
        if !(as_root) {
            st.st_uid = owner.0;
            st.st_gid = owner.1;
        }
        self.write_clone_meta(&target.guest, &st);
        self.copy_overlay_xattrs(&src_guest_canon, &target.guest);
        Ok(())
    }

    /// Copy/clone a file, symlink or directory tree into the Data overlay
    /// (`clonefileat(462)` / `fclonefileat(517)`).
    pub fn clonefile_overlay(
        &self,
        src_guest: &str,
        dst_dirfd: i32,
        dst_path: &str,
        flags: u32,
        owner: (u32, u32),
        as_root: bool,
    ) -> Result<(), VfsError> {
        let dst_base = self.base_from_dirfd(dst_dirfd, dst_path)?;
        let Some(target) = self.data_target_for_base(&dst_base, dst_path)? else {
            return Err(err(EROFS));
        };
        let Some(leaf) = target.comps.last() else {
            return Err(err(EINVAL));
        };
        Self::validate_component(leaf)?;
        let Some(root_depth) = Self::data_mount_depth(&target.comps) else {
            return Err(err(EROFS));
        };
        if target.comps.len() <= root_depth {
            return Err(err(EROFS));
        }
        match self.resolve(&dst_base, dst_path, false, false) {
            Ok(_) => return Err(err(EEXIST)),
            Err(e) if e.errno() == ENOENT => {}
            Err(e) => return Err(e),
        }
        let resolved = self.resolve(&[], src_guest, false, false)?;
        let Resolved::Host {
            host,
            guest,
            kind,
            overlay,
            meta,
        } = resolved
        else {
            return Err(err(EINVAL));
        };
        if kind == HostKind::Dir && (guest == "/" || guest == "/dev") {
            return Err(err(EINVAL));
        }
        let _ = (overlay, meta);
        self.ensure_data_parent_of_target(&target)?;
        self.clone_tree_recursive(
            &host,
            &guest,
            &target.host,
            &target.guest,
            owner,
            as_root,
            flags,
        )
    }

    /// `truncate(path, length)` on an overlay regular file.
    pub fn truncate_path(&self, path: &str, length: i64) -> Result<(), VfsError> {
        if length < 0 {
            return Err(err(EINVAL));
        }
        if path.is_empty() {
            return Err(err(ENOENT));
        }
        let base = Self::split_guest(&self.cwd);
        let resolved = self.resolve(&base, path, true, false)?;
        if self.copy_up_etc_if_needed(&resolved)? {
            return self.truncate_path(path, length);
        }
        let Resolved::Host {
            host,
            guest,
            kind,
            overlay,
            ..
        } = resolved
        else {
            return Err(err(EINVAL));
        };
        if !overlay {
            return Err(err(EROFS));
        }
        match kind {
            HostKind::Dir => return Err(err(EISDIR)),
            HostKind::File | HostKind::Other => {}
            HostKind::Symlink => return Err(err(ELOOP)),
        }
        let file = fs::OpenOptions::new()
            .write(true)
            .open(&host)
            .map_err(io_err)?;
        file.set_len(length as u64).map_err(io_err)?;
        if self.overlay_meta_read(&guest).mtime.is_some() {
            let _ = self.overlay_meta_update(&guest, |m| m.mtime = None);
        }
        Ok(())
    }

    // -- metadata mutations -------------------------------------------------

    /// Replaces the mutable metadata fields of `patch` on the overlay object
    /// at `path`; read-only host objects return `EROFS`.
    pub fn patch_meta_path(
        &self,
        dirfd: i32,
        path: &str,
        follow: bool,
        no_follow_any: bool,
        patch: MetaPatch,
    ) -> Result<(), VfsError> {
        let (_host, guest, _kind) = self.resolve_for_meta(dirfd, path, follow, no_follow_any)?;
        self.apply_meta_patch(&guest, patch)
    }

    /// Applies `patch` to the overlay object behind open descriptor `fd`.
    pub fn patch_meta_fd(&self, fd: i32, patch: MetaPatch) -> Result<(), VfsError> {
        let (guest, _kind) = self.resolve_fd_overlay(fd)?;
        self.apply_meta_patch(&guest, patch)?;
        let file = self.file_of(fd)?;
        let mut of = file.borrow_mut();
        Self::apply_patch_to_stat(&mut of.stat, patch);
        Ok(())
    }

    fn apply_meta_patch(&self, guest: &str, patch: MetaPatch) -> Result<(), VfsError> {
        if patch.is_empty() {
            return Ok(());
        }
        let (now_s, now_ns) = now_pair();
        self.overlay_meta_update(guest, |m| {
            if let Some(mode) = patch.mode {
                m.mode = Some(mode & 0o7777);
            }
            if let Some(uid) = patch.uid {
                m.uid = Some(uid);
            }
            if let Some(gid) = patch.gid {
                m.gid = Some(gid);
            }
            if let Some(flags) = patch.flags {
                m.flags = Some(flags);
            }
            if let Some(at) = patch.atime {
                m.atime = Some(at);
            }
            if let Some(mt) = patch.mtime {
                m.mtime = Some(mt);
            }
            if let Some(bt) = patch.btime {
                m.btime = Some(bt);
            }
            if patch.ctime.is_some() {
                m.ctime = patch.ctime;
            } else if patch.mode.is_some()
                || patch.uid.is_some()
                || patch.gid.is_some()
                || patch.flags.is_some()
            {
                m.ctime = Some((now_s, now_ns));
            }
        })
    }

    /// True when `path` resolves to a writable Data-overlay object (used by
    /// setattrlist before authorising owner changes); non-overlay targets
    /// return `EROFS` so callers preserve read-only errno ordering.
    pub fn require_overlay_path(
        &self,
        dirfd: i32,
        path: &str,
        follow: bool,
        no_follow_any: bool,
    ) -> Result<(), VfsError> {
        self.resolve_for_meta(dirfd, path, follow, no_follow_any)
            .map(|_| ())
    }

    /// Applies `patch` and optional FinderInfo bytes to an overlay path.
    /// Interpreted as a read-only-object check when no fields are present.
    pub fn apply_setattrlist_path(
        &self,
        dirfd: i32,
        path: &str,
        follow: bool,
        no_follow_any: bool,
        patch: MetaPatch,
        finder_info: Option<&[u8]>,
    ) -> Result<(), VfsError> {
        let (_host, guest, _kind) = self.resolve_for_meta(dirfd, path, follow, no_follow_any)?;
        self.apply_meta_patch(&guest, patch)?;
        if let Some(bytes) = finder_info {
            self.overlay_xattr_set(&guest, crate::xattr::FINDERINFO_NAME, bytes, 0)?;
        }
        Ok(())
    }

    /// Descriptor variant of [`Self::apply_setattrlist_path`].
    pub fn apply_setattrlist_fd(
        &self,
        fd: i32,
        patch: MetaPatch,
        finder_info: Option<&[u8]>,
    ) -> Result<(), VfsError> {
        let (guest, _kind) = self.resolve_fd_overlay(fd)?;
        self.apply_meta_patch(&guest, patch)?;
        if let Some(bytes) = finder_info {
            self.overlay_xattr_set(&guest, crate::xattr::FINDERINFO_NAME, bytes, 0)?;
        }
        let file = self.file_of(fd)?;
        let mut of = file.borrow_mut();
        Self::apply_patch_to_stat(&mut of.stat, patch);
        Ok(())
    }

    fn apply_patch_to_stat(st: &mut Stat64, patch: MetaPatch) {
        if let Some(mode) = patch.mode {
            st.st_mode = (st.st_mode & S_IFMT) | (mode & 0o7777);
        }
        if let Some(uid) = patch.uid {
            st.st_uid = uid;
        }
        if let Some(gid) = patch.gid {
            st.st_gid = gid;
        }
        if let Some(flags) = patch.flags {
            st.st_flags = flags;
        }
        if let Some((sec, nsec)) = patch.atime {
            st.st_atime = sec;
            st.st_atime_nsec = nsec;
        }
        if let Some((sec, nsec)) = patch.mtime {
            st.st_mtime = sec;
            st.st_mtime_nsec = nsec;
        }
        if let Some((sec, nsec)) = patch.btime {
            st.st_birthtime = sec;
            st.st_birthtime_nsec = nsec;
        }
        if let Some((sec, nsec)) = patch.ctime {
            st.st_ctime = sec;
            st.st_ctime_nsec = nsec;
        }
    }

    /// FinderInfo (32 bytes) for `guest`, read from the
    /// `com.apple.FinderInfo` sidecar xattr when present.
    pub fn finder_info_guest(&self, guest: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        if let Ok(Some(bytes)) = self.overlay_xattr_get(guest, crate::xattr::FINDERINFO_NAME) {
            let n = bytes.len().min(32);
            out[..n].copy_from_slice(&bytes[..n]);
        }
        out
    }

    /// Applies metadata changes to a path, rejecting non-overlay targets.
    pub fn apply_meta_changes_path(
        &self,
        dirfd: i32,
        path: &str,
        follow: bool,
        no_follow_any: bool,
        patch: MetaPatch,
    ) -> Result<(), VfsError> {
        self.require_overlay_path(dirfd, path, follow, no_follow_any)?;
        self.patch_meta_path(dirfd, path, follow, no_follow_any, patch)
    }

    /// Applies metadata changes to an overlay descriptor.
    pub fn apply_meta_changes_fd(&self, fd: i32, patch: MetaPatch) -> Result<(), VfsError> {
        self.patch_meta_fd(fd, patch)
    }

    /// Independent atime/mtime update for `utimensat`/`futimens` emulation.
    pub fn set_times_path(
        &self,
        dirfd: i32,
        path: &str,
        follow: bool,
        no_follow_any: bool,
        atime: Option<(i64, i64)>,
        mtime: Option<(i64, i64)>,
    ) -> Result<(), VfsError> {
        self.patch_meta_path(
            dirfd,
            path,
            follow,
            no_follow_any,
            MetaPatch {
                atime,
                mtime,
                ..Default::default()
            },
        )
    }

    /// Descriptor variant of [`Self::set_times_path`].
    pub fn set_times_fd(
        &self,
        fd: i32,
        atime: Option<(i64, i64)>,
        mtime: Option<(i64, i64)>,
    ) -> Result<(), VfsError> {
        self.patch_meta_fd(
            fd,
            MetaPatch {
                atime,
                mtime,
                ..Default::default()
            },
        )
    }

    fn resolve_for_meta(
        &self,
        dirfd: i32,
        path: &str,
        follow: bool,
        no_follow_any: bool,
    ) -> Result<(PathBuf, String, HostKind), VfsError> {
        if path.is_empty() {
            return Err(err(ENOENT));
        }
        let base = self.base_from_dirfd(dirfd, path)?;
        let resolved = self.resolve(&base, path, follow, no_follow_any)?;
        let Resolved::Host {
            host,
            guest,
            kind,
            overlay,
            ..
        } = resolved
        else {
            return Err(err(EROFS));
        };
        if !overlay {
            return Err(err(EROFS));
        }
        Ok((host, guest, kind))
    }

    fn resolve_fd_overlay(&self, fd: i32) -> Result<(String, HostKind), VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        match &of.kind {
            crate::Kind::File(_) | crate::Kind::Dir(_) => {
                if !of.writable {
                    return Err(err(EROFS));
                }
                let kind = match of.stat.st_mode & S_IFMT {
                    S_IFDIR => HostKind::Dir,
                    S_IFLNK => HostKind::Symlink,
                    _ => HostKind::File,
                };
                Ok((of.guest_path.clone(), kind))
            }
            crate::Kind::Dev(_) | crate::Kind::Stdio(_) | crate::Kind::Virtual(_) => {
                Err(err(EROFS))
            }
            crate::Kind::Pipe { .. } | crate::Kind::BrokerPipe { .. } => Err(err(EINVAL)),
            crate::Kind::Socket(_) => Err(err(EINVAL)),
            crate::Kind::Shm { .. } | crate::Kind::BrokerShm { .. } => Err(err(EROFS)),
        }
    }

    pub fn chmod(
        &self,
        dirfd: i32,
        path: &str,
        mode: u16,
        follow: bool,
        no_follow_any: bool,
    ) -> Result<(), VfsError> {
        let (_host, guest, kind) = self.resolve_for_meta(dirfd, path, follow, no_follow_any)?;
        if kind == HostKind::Dir && false {
            return Err(err(EINVAL));
        }
        self.overlay_meta_update(&guest, |m| m.mode = Some(mode & 0o7777))
    }

    pub fn fchmod(&self, fd: i32, mode: u16) -> Result<(), VfsError> {
        let (guest, _kind) = self.resolve_fd_overlay(fd)?;
        self.overlay_meta_update(&guest, |m| m.mode = Some(mode & 0o7777))?;
        let file = self.file_of(fd)?;
        let mut of = file.borrow_mut();
        of.stat.st_mode = (of.stat.st_mode & S_IFMT) | (mode & 0o7777);
        Ok(())
    }

    pub fn chown(
        &self,
        dirfd: i32,
        path: &str,
        uid: u32,
        gid: u32,
        follow: bool,
        no_follow_any: bool,
    ) -> Result<(), VfsError> {
        let (_host, guest, _kind) = self.resolve_for_meta(dirfd, path, follow, no_follow_any)?;
        self.overlay_meta_update(&guest, |m| {
            if uid != u32::MAX {
                m.uid = Some(uid);
            }
            if gid != u32::MAX {
                m.gid = Some(gid);
            }
        })
    }

    pub fn fchown(&self, fd: i32, uid: u32, gid: u32) -> Result<(), VfsError> {
        let (guest, _kind) = self.resolve_fd_overlay(fd)?;
        self.overlay_meta_update(&guest, |m| {
            if uid != u32::MAX {
                m.uid = Some(uid);
            }
            if gid != u32::MAX {
                m.gid = Some(gid);
            }
        })?;
        let file = self.file_of(fd)?;
        let mut of = file.borrow_mut();
        if uid != u32::MAX {
            of.stat.st_uid = uid;
        }
        if gid != u32::MAX {
            of.stat.st_gid = gid;
        }
        Ok(())
    }

    pub fn chflags(&self, dirfd: i32, path: &str, flags: u32) -> Result<(), VfsError> {
        self.chflags_at(dirfd, path, flags, true, false)
    }

    /// `chflags` with explicit final-symlink handling (`fchflagsat`).
    pub fn chflags_at(
        &self,
        dirfd: i32,
        path: &str,
        flags: u32,
        follow: bool,
        no_follow_any: bool,
    ) -> Result<(), VfsError> {
        let (_host, guest, _kind) = self.resolve_for_meta(dirfd, path, follow, no_follow_any)?;
        self.overlay_meta_update(&guest, |m| m.flags = Some(flags))
    }

    pub fn fchflags(&self, fd: i32, flags: u32) -> Result<(), VfsError> {
        let (guest, _kind) = self.resolve_fd_overlay(fd)?;
        self.overlay_meta_update(&guest, |m| m.flags = Some(flags))?;
        let file = self.file_of(fd)?;
        file.borrow_mut().stat.st_flags = flags;
        Ok(())
    }

    pub fn utimes(
        &self,
        dirfd: i32,
        path: &str,
        times: Option<((i64, i64), (i64, i64))>,
        follow: bool,
        no_follow_any: bool,
    ) -> Result<(), VfsError> {
        let (_host, guest, _kind) = self.resolve_for_meta(dirfd, path, follow, no_follow_any)?;
        let times = times.unwrap_or_else(|| {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let pair = (
                (nanos / 1_000_000_000) as i64,
                (nanos % 1_000_000_000) as i64,
            );
            (pair, pair)
        });
        self.overlay_meta_update(&guest, |m| {
            m.atime = Some(times.0);
            m.mtime = Some(times.1);
        })
    }

    pub fn futimes(
        &self,
        fd: i32,
        times: Option<((i64, i64), (i64, i64))>,
    ) -> Result<(), VfsError> {
        let (guest, _kind) = self.resolve_fd_overlay(fd)?;
        let times = times.unwrap_or_else(|| {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let pair = (
                (nanos / 1_000_000_000) as i64,
                (nanos % 1_000_000_000) as i64,
            );
            (pair, pair)
        });
        self.overlay_meta_update(&guest, |m| {
            m.atime = Some(times.0);
            m.mtime = Some(times.1);
        })?;
        let file = self.file_of(fd)?;
        let mut of = file.borrow_mut();
        of.stat.st_atime = times.0.0;
        of.stat.st_atime_nsec = times.0.1;
        of.stat.st_mtime = times.1.0;
        of.stat.st_mtime_nsec = times.1.1;
        Ok(())
    }
}

/// Kept for callers that need the canonical guest string of a component
/// list (used by tests).
#[allow(dead_code)]
pub(crate) fn data_guest(comps: &[String]) -> String {
    guest_string(comps)
}
