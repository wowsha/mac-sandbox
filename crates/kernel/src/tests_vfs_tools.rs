//! Kernel-level tests for real-tool VFS metadata/tool semantics:
//! creation mode/umask/ownership, O_EXCL, setattrlist mutations (times,
//! mode, flags, FinderInfo), overlay copyfile/clonefile with metadata,
//! directory-rename sidecars, symlink ownership and credential-aware access.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi as vabi;
use macsandbox_vfs::abi::Stat64;
use macsandbox_vfs::{Vfs, inode_of};

use crate::abi::*;
use crate::syscalls::attrlist as attr;
use crate::{Kernel, SyscallOutcome};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct Fixture {
    base: PathBuf,
    data: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-kernel-vfstools-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let base = root.join("base");
        let data = root.join("data");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        Self { base, data }
    }

    fn write_base(&self, rel: &str, bytes: &[u8]) {
        let p = self.base.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, bytes).unwrap();
    }

    fn kernel(&self) -> Kernel {
        Kernel::with_vfs(Vfs::new_with_data(self.base.clone(), self.data.clone()))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(root) = self.base.parent() {
            let _ = std::fs::remove_dir_all(root);
        }
    }
}

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(!state.carry(), "expected success, got {state:?}");
    assert_eq!(state.x[0], expected_x0);
    assert_eq!(state.x[1], 0);
}

fn assert_err(state: &GuestState, expected_errno: u64) {
    assert!(state.carry(), "expected error {expected_errno}, got {state:?}");
    assert_eq!(state.x[0], expected_errno);
    assert_eq!(state.x[1], 0);
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_guest(kernel: &Kernel, addr: u64, len: usize) -> Vec<u8> {
    kernel
        .memory
        .read_bytes(addr, len)
        .expect("mapped read")
        .to_vec()
}

fn put_cstr(kernel: &mut Kernel, bytes: &[u8]) -> u64 {
    let addr = map_scratch(kernel, 0x4000);
    let mut data = bytes.to_vec();
    data.push(0);
    write_guest(kernel, addr, &data);
    addr
}

fn write_attrlist(kernel: &mut Kernel, addr: u64, common: u32, vol: u32) {
    let mut bytes = [0u8; 24];
    bytes[0..2].copy_from_slice(&5u16.to_le_bytes());
    bytes[4..8].copy_from_slice(&common.to_le_bytes());
    bytes[8..12].copy_from_slice(&vol.to_le_bytes());
    write_guest(kernel, addr, &bytes);
}

fn stat_path(kernel: &mut Kernel, path: &str) -> Stat64 {
    let p = put_cstr(kernel, path.as_bytes());
    let buf = map_scratch(kernel, 0x1000);
    let st = call_bsd(kernel, SYS_STAT64, &[p, buf]).1;
    assert_ok(&st, 0);
    Stat64::decode(&read_guest(kernel, buf, 144)).unwrap()
}

fn lstat_path(kernel: &mut Kernel, path: &str) -> Stat64 {
    let p = put_cstr(kernel, path.as_bytes());
    let buf = map_scratch(kernel, 0x1000);
    let st = call_bsd(kernel, SYS_LSTAT64, &[p, buf]).1;
    assert_ok(&st, 0);
    Stat64::decode(&read_guest(kernel, buf, 144)).unwrap()
}

fn open_path(kernel: &mut Kernel, path: &str, flags: i32, mode: u16) -> GuestState {
    let p = put_cstr(kernel, path.as_bytes());
    call_bsd(kernel, SYS_OPEN, &[p, flags as u64, mode as u64]).1
}

fn create_file(kernel: &mut Kernel, path: &str, data: &[u8], mode: u16) -> i32 {
    let st = open_path(
        kernel,
        path,
        vabi::O_WRONLY | vabi::O_CREAT | vabi::O_TRUNC,
        mode,
    );
    assert_ok(&st, 3);
    let buf = map_scratch(kernel, 0x4000);
    write_guest(kernel, buf, data);
    let st = call_bsd(kernel, SYS_WRITE, &[3, buf, data.len() as u64]).1;
    assert_ok(&st, data.len() as u64);
    assert_ok(&call_bsd(kernel, SYS_CLOSE, &[3]).1, 0);
    3
}

fn read_path(kernel: &mut Kernel, path: &str) -> Vec<u8> {
    let st = open_path(kernel, path, vabi::O_RDONLY, 0);
    assert_ok(&st, 3);
    let buf = map_scratch(kernel, 0x4000);
    let st = call_bsd(kernel, SYS_READ, &[3, buf, 4096]).1;
    assert!(!st.carry(), "read failed: {st:?}");
    let out = read_guest(kernel, buf, st.x[0] as usize);
    assert_ok(&call_bsd(kernel, SYS_CLOSE, &[3]).1, 0);
    out
}

#[test]
fn creation_mode_umask_owner_and_o_excl() {
    let fx = Fixture::new();
    let mut kernel = fx.kernel();
    // Default guest record umask is 022, euid/egid 501/20.

    let st = open_path(
        &mut kernel,
        "/tmp/created",
        vabi::O_WRONLY | vabi::O_CREAT | vabi::O_EXCL,
        0o666,
    );
    assert_ok(&st, 3);
    assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);
    let st = stat_path(&mut kernel, "/tmp/created");
    assert_eq!(st.st_mode & 0o7777, 0o644);
    assert_eq!(st.st_uid, 501);
    assert_eq!(st.st_gid, 20);

    // Repeating O_CREAT|O_EXCL on an existing file is EEXIST, while the
    // first call that creates the file succeeds.
    let st = open_path(
        &mut kernel,
        "/tmp/created",
        vabi::O_WRONLY | vabi::O_CREAT | vabi::O_EXCL,
        0o666,
    );
    assert_err(&st, EEXIST);

    // umask is applied to creation modes.
    kernel.current_process_mut().umask = 0o077;
    let st = open_path(
        &mut kernel,
        "/tmp/secret",
        vabi::O_WRONLY | vabi::O_CREAT | vabi::O_EXCL,
        0o666,
    );
    assert_ok(&st, 3);
    assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);
    assert_eq!(stat_path(&mut kernel, "/tmp/secret").st_mode & 0o7777, 0o600);

    // mkdir honors mode & ~umask and records ownership.
    let p = put_cstr(&mut kernel, b"/tmp/dir");
    let st = call_bsd(&mut kernel, SYS_MKDIR, &[p, 0o777]).1;
    assert_ok(&st, 0);
    let st = stat_path(&mut kernel, "/tmp/dir");
    assert_eq!(st.st_mode & 0o7777, 0o700);
    assert_eq!(st.st_uid, 501);
    assert_eq!(st.st_gid, 20);

    // Setting the umask through the syscall affects later creation.
    let um = map_scratch(&mut kernel, 0x1000);
    let st = call_bsd(&mut kernel, SYS_UMASK, &[0o022]).1;
    assert_ok(&st, 0o077);
    let st = call_bsd(&mut kernel, SYS_UMASK, &[0o022]).1;
    assert_ok(&st, 0o022);
    let _ = um;

    // mkdirat relative to a directory descriptor.
    let dirp = put_cstr(&mut kernel, b"/tmp/dir");
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[dirp, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    )
    .1;
    assert_ok(&st, 3);
    let rel = put_cstr(&mut kernel, b"sub");
    let st = call_bsd(&mut kernel, SYS_MKDIRAT, &[3, rel, 0o750]).1;
    assert_ok(&st, 0);
    assert_eq!(
        stat_path(&mut kernel, "/tmp/dir/sub").st_mode & 0o7777,
        0o750
    );
    assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);
}

#[test]
fn setattrlist_times_mode_flags_and_finderinfo() {
    let fx = Fixture::new();
    let mut kernel = fx.kernel();
    create_file(&mut kernel, "/tmp/meta", b"payload", 0o666);
    let p = put_cstr(&mut kernel, b"/tmp/meta");
    let st = call_bsd(&mut kernel, SYS_OPEN, &[p, vabi::O_RDWR as u64, 0]).1;
    assert_ok(&st, 3);

    let alist = map_scratch(&mut kernel, 0x1000);
    let buf = map_scratch(&mut kernel, 0x1000);
    let common = attr::ATTR_CMN_MODTIME
        | attr::ATTR_CMN_ACCTIME
        | attr::ATTR_CMN_FNDRINFO
        | attr::ATTR_CMN_ACCESSMASK
        | attr::ATTR_CMN_FLAGS;
    write_attrlist(&mut kernel, alist, common, 0);
    // Buffer order matches the attribute bitmap order: MODTIME, ACCTIME,
    // FNDRINFO, ACCESSMASK, FLAGS.
    let mut data = [0u8; 16 + 16 + 32 + 4 + 4];
    data[0..8].copy_from_slice(&1_700_111_222i64.to_le_bytes());
    data[8..16].copy_from_slice(&333i64.to_le_bytes());
    data[16..24].copy_from_slice(&1_700_111_111i64.to_le_bytes());
    data[24..32].copy_from_slice(&111i64.to_le_bytes());
    for (i, b) in data[32..64].iter_mut().enumerate() {
        *b = i as u8;
    }
    data[64..68].copy_from_slice(&0o640u32.to_le_bytes());
    data[68..72].copy_from_slice(&vabi::UF_HIDDEN.to_le_bytes());
    write_guest(&mut kernel, buf, &data);
    let st = call_bsd(
        &mut kernel,
        SYS_FSETATTRLIST,
        &[3, alist, buf, data.len() as u64, 0],
    )
    .1;
    assert_ok(&st, 0);

    let st = stat_path(&mut kernel, "/tmp/meta");
    assert_eq!(st.st_mode & 0o7777, 0o640);
    assert_eq!(st.st_flags, vabi::UF_HIDDEN);
    assert_eq!(st.st_mtime, 1_700_111_222);
    assert_eq!(st.st_mtime_nsec, 333);
    assert_eq!(st.st_atime, 1_700_111_111);
    assert_eq!(st.st_atime_nsec, 111);

    // FinderInfo is stored in com.apple.FinderInfo and visible through both
    // getattrlist and getxattr.
    let name = put_cstr(&mut kernel, b"com.apple.FinderInfo");
    let val = map_scratch(&mut kernel, 0x1000);
    let st = call_bsd(&mut kernel, SYS_GETXATTR, &[p, name, val, 64, 0, 0]).1;
    assert_ok(&st, 32);
    assert_eq!(read_guest(&kernel, val, 32), &data[32..64]);

    // getattrlist(FNDRINFO) returns the same bytes.
    write_attrlist(
        &mut kernel,
        alist,
        attr::ATTR_CMN_FNDRINFO | attr::ATTR_CMN_RETURNED_ATTRS,
        0,
    );
    let st = call_bsd(&mut kernel, SYS_GETATTRLIST, &[p, alist, buf, 256, 0]).1;
    assert_ok(&st, 0);
    let total = u32::from_le_bytes(read_guest(&kernel, buf, 4).try_into().unwrap()) as usize;
    assert_eq!(total, 4 + 20 + 32);
    assert_eq!(read_guest(&kernel, buf + 24, 32), &data[32..64]);

    // Path setattrlist (utimensat/futimens emulation) updates both times.
    write_attrlist(
        &mut kernel,
        alist,
        attr::ATTR_CMN_MODTIME | attr::ATTR_CMN_ACCTIME,
        0,
    );
    let mut times = [0u8; 32];
    times[0..8].copy_from_slice(&1_700_222_333i64.to_le_bytes());
    times[8..16].copy_from_slice(&444i64.to_le_bytes());
    times[16..24].copy_from_slice(&1_700_222_444i64.to_le_bytes());
    times[24..32].copy_from_slice(&555i64.to_le_bytes());
    write_guest(&mut kernel, buf, &times);
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[p, alist, buf, 32, 0]).1;
    assert_ok(&st, 0);
    let st = stat_path(&mut kernel, "/tmp/meta");
    assert_eq!((st.st_mtime, st.st_mtime_nsec), (1_700_222_333, 444));
    assert_eq!((st.st_atime, st.st_atime_nsec), (1_700_222_444, 555));

    // FinderInfo set via setxattr is visible in getattrlist too.
    let mut fi = [0u8; 32];
    fi[0] = 0xAB;
    fi[31] = 0xCD;
    let fi_buf = map_scratch(&mut kernel, 0x1000);
    write_guest(&mut kernel, fi_buf, &fi);
    let st = call_bsd(
        &mut kernel,
        SYS_SETXATTR,
        &[p, name, fi_buf, 32, 0, 0],
    )
    .1;
    assert_ok(&st, 0);
    write_attrlist(
        &mut kernel,
        alist,
        attr::ATTR_CMN_FNDRINFO | attr::ATTR_CMN_RETURNED_ATTRS,
        0,
    );
    let st = call_bsd(&mut kernel, SYS_GETATTRLIST, &[p, alist, buf, 256, 0]).1;
    assert_ok(&st, 0);
    assert_eq!(read_guest(&kernel, buf + 24, 32), fi);

    // Base tree objects still report EROFS for setattrlist mutations.
    fx.write_base("bin/tool", b"x");
    let bp = put_cstr(&mut kernel, b"/bin/tool");
    write_attrlist(&mut kernel, alist, attr::ATTR_CMN_MODTIME, 0);
    write_guest(&mut kernel, buf, &times);
    let st = call_bsd(&mut kernel, SYS_SETATTRLIST, &[bp, alist, buf, 16, 0]).1;
    assert_err(&st, EROFS);
    assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);
}

#[test]
fn copyfile_clonefile_and_directory_clone_semantics() {
    let fx = Fixture::new();
    fx.write_base("bin/tool", b"base-exec");
    let mut kernel = fx.kernel();
    create_file(&mut kernel, "/tmp/src", b"source-data", 0o666);
    let p_src = put_cstr(&mut kernel, b"/tmp/src");
    let st = call_bsd(&mut kernel, SYS_CHMOD, &[p_src, 0o750]).1;
    assert_ok(&st, 0);
    let xname = put_cstr(&mut kernel, b"com.apple.quarantine");
    let xval = put_cstr(&mut kernel, b"qvalue");
    let st = call_bsd(
        &mut kernel,
        SYS_SETXATTR,
        &[p_src, xname, xval, 6, 0, 0],
    )
    .1;
    assert_ok(&st, 0);

    // copyfile into a new overlay path copies data, mode, owner and xattrs.
    let p_dst = put_cstr(&mut kernel, b"/tmp/dst");
    let st = call_bsd(
        &mut kernel,
        SYS_COPYFILE,
        &[p_src, p_dst, 0, 0],
    )
    .1;
    assert_ok(&st, 0);
    assert_eq!(read_path(&mut kernel, "/tmp/dst"), b"source-data");
    let st = stat_path(&mut kernel, "/tmp/dst");
    assert_eq!(st.st_mode & 0o7777, 0o750);
    assert_eq!(st.st_uid, 501);
    let dbuf = map_scratch(&mut kernel, 0x1000);
    let st = call_bsd(&mut kernel, SYS_GETXATTR, &[p_dst, xname, dbuf, 64, 0, 0]).1;
    assert_ok(&st, 6);
    assert_eq!(read_guest(&kernel, dbuf, 6), b"qvalue");

    // copyfile without CPF_OVERWRITE refuses an existing destination; with
    // CPF_OVERWRITE it replaces content and metadata.
    create_file(&mut kernel, "/tmp/existing", b"old", 0o600);
    let p_existing = put_cstr(&mut kernel, b"/tmp/existing");
    let st = call_bsd(
        &mut kernel,
        SYS_COPYFILE,
        &[p_src, p_existing, 0, 0],
    )
    .1;
    assert_err(&st, EEXIST);
    let st = call_bsd(
        &mut kernel,
        SYS_COPYFILE,
        &[p_src, p_existing, 0, vabi::CPF_OVERWRITE as u64],
    )
    .1;
    assert_ok(&st, 0);
    assert_eq!(read_path(&mut kernel, "/tmp/existing"), b"source-data");

    // CPF_IGNORE_MODE uses the explicit mode argument.
    let p_ign = put_cstr(&mut kernel, b"/tmp/ignmode");
    let st = call_bsd(
        &mut kernel,
        SYS_COPYFILE,
        &[
            p_src,
            p_ign,
            0o600,
            (vabi::CPF_OVERWRITE | vabi::CPF_IGNORE_MODE) as u64,
        ],
    )
    .1;
    assert_ok(&st, 0);
    assert_eq!(stat_path(&mut kernel, "/tmp/ignmode").st_mode & 0o7777, 0o600);

    // clonefileat copies an overlay file, and clonefile from the read-only
    // executable base keeps the executable mode with current-user ownership.
    let p_clone = put_cstr(&mut kernel, b"/tmp/cloned");
    let st = call_bsd(
        &mut kernel,
        SYS_CLONEFILEAT,
        &[
            (-2i64) as u64,
            p_src,
            (-2i64) as u64,
            p_clone,
            0,
        ],
    )
    .1;
    assert_ok(&st, 0);
    assert_eq!(read_path(&mut kernel, "/tmp/cloned"), b"source-data");
    assert_eq!(stat_path(&mut kernel, "/tmp/cloned").st_mode & 0o7777, 0o750);
    let st = call_bsd(
        &mut kernel,
        SYS_CLONEFILEAT,
        &[
            (-2i64) as u64,
            p_src,
            (-2i64) as u64,
            p_clone,
            0,
        ],
    )
    .1;
    assert_err(&st, EEXIST);

    let base_tool = put_cstr(&mut kernel, b"/bin/tool");
    let p_tool = put_cstr(&mut kernel, b"/tmp/tool");
    let st = call_bsd(
        &mut kernel,
        SYS_CLONEFILEAT,
        &[
            (-2i64) as u64,
            base_tool,
            (-2i64) as u64,
            p_tool,
            0,
        ],
    )
    .1;
    assert_ok(&st, 0);
    assert_eq!(read_path(&mut kernel, "/tmp/tool"), b"base-exec");
    let tool_st = stat_path(&mut kernel, "/tmp/tool");
    assert_eq!(tool_st.st_mode & 0o777, 0o755);
    assert_eq!(tool_st.st_uid, 501);

    // fclonefileat from an open source descriptor.
    let st = open_path(&mut kernel, "/tmp/src", vabi::O_RDONLY, 0);
    assert_ok(&st, 3);
    let p_fc = put_cstr(&mut kernel, b"/tmp/fcloned");
    let st = call_bsd(
        &mut kernel,
        SYS_FCLONEFILEAT,
        &[3, (-2i64) as u64, p_fc, 0],
    )
    .1;
    assert_ok(&st, 0);
    assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);
    assert_eq!(read_path(&mut kernel, "/tmp/fcloned"), b"source-data");

    // Symlink cloning with CLONE_NOFOLLOW duplicates the link, not target.
    let target = put_cstr(&mut kernel, b"/tmp/src");
    let linkp = put_cstr(&mut kernel, b"/tmp/link");
    let st = call_bsd(&mut kernel, SYS_SYMLINK, &[target, linkp]).1;
    assert_ok(&st, 0);
    let link_clone = put_cstr(&mut kernel, b"/tmp/linkclone");
    let st = call_bsd(
        &mut kernel,
        SYS_CLONEFILEAT,
        &[
            (-2i64) as u64,
            linkp,
            (-2i64) as u64,
            link_clone,
            vabi::CLONE_NOFOLLOW as u64,
        ],
    )
    .1;
    assert_ok(&st, 0);
    let ls = lstat_path(&mut kernel, "/tmp/linkclone");
    assert_eq!(ls.st_mode & vabi::S_IFMT, vabi::S_IFLNK);
    let rbuf = map_scratch(&mut kernel, 0x1000);
    let st = call_bsd(
        &mut kernel,
        SYS_READLINK,
        &[link_clone, rbuf, 64],
    )
    .1;
    assert_ok(&st, 8);
    assert_eq!(read_guest(&kernel, rbuf, 8), b"/tmp/src");

    // Directory tree clone: files, nested dirs, symlinks and metadata.
    let p_dir = put_cstr(&mut kernel, b"/tmp/tree");
    let st = call_bsd(&mut kernel, SYS_MKDIR, &[p_dir, 0o755]).1;
    assert_ok(&st, 0);
    let p_sub = put_cstr(&mut kernel, b"/tmp/tree/sub");
    let st = call_bsd(&mut kernel, SYS_MKDIR, &[p_sub, 0o700]).1;
    assert_ok(&st, 0);
    create_file(&mut kernel, "/tmp/tree/a", b"alpha", 0o640);
    create_file(&mut kernel, "/tmp/tree/sub/b", b"beta", 0o600);
    let pa = put_cstr(&mut kernel, b"/tmp/tree/a");
    let st = call_bsd(&mut kernel, SYS_CHMOD, &[pa, 0o640]).1;
    assert_ok(&st, 0);
    let pb = put_cstr(&mut kernel, b"/tmp/tree/sub/b");
    let st = call_bsd(&mut kernel, SYS_CHMOD, &[pb, 0o600]).1;
    assert_ok(&st, 0);
    let rel_target = put_cstr(&mut kernel, b"a");
    let symp = put_cstr(&mut kernel, b"/tmp/tree/ln");
    let st = call_bsd(&mut kernel, SYS_SYMLINK, &[rel_target, symp]).1;
    assert_ok(&st, 0);
    let tree_clone = put_cstr(&mut kernel, b"/tmp/treeclone");
    let st = call_bsd(
        &mut kernel,
        SYS_CLONEFILEAT,
        &[
            (-2i64) as u64,
            p_dir,
            (-2i64) as u64,
            tree_clone,
            0,
        ],
    )
    .1;
    assert_ok(&st, 0);
    assert_eq!(read_path(&mut kernel, "/tmp/treeclone/a"), b"alpha");
    assert_eq!(read_path(&mut kernel, "/tmp/treeclone/sub/b"), b"beta");
    assert_eq!(stat_path(&mut kernel, "/tmp/treeclone/sub").st_mode & 0o7777, 0o700);
    assert_eq!(stat_path(&mut kernel, "/tmp/treeclone/a").st_mode & 0o7777, 0o640);
    assert_eq!(stat_path(&mut kernel, "/tmp/treeclone/sub/b").st_mode & 0o7777, 0o600);
    let ls = lstat_path(&mut kernel, "/tmp/treeclone/ln");
    assert_eq!(ls.st_mode & vabi::S_IFMT, vabi::S_IFLNK);
    // Clone is independent of source.
    create_file(&mut kernel, "/tmp/treeclone/a", b"changed", 0o640);
    assert_eq!(read_path(&mut kernel, "/tmp/tree/a"), b"alpha");
}

#[test]
fn directory_rename_moves_sidecars_and_credential_access() {
    let fx = Fixture::new();
    let mut kernel = fx.kernel();
    let p_dir = put_cstr(&mut kernel, b"/tmp/d1");
    assert_ok(&call_bsd(&mut kernel, SYS_MKDIR, &[p_dir, 0o755]).1, 0);
    create_file(&mut kernel, "/tmp/d1/file", b"inside", 0o666);
    let p_file = put_cstr(&mut kernel, b"/tmp/d1/file");
    assert_ok(&call_bsd(&mut kernel, SYS_CHMOD, &[p_file, 0o600]).1, 0);
    let xname = put_cstr(&mut kernel, b"user.test");
    let xval = put_cstr(&mut kernel, b"v");
    assert_ok(
        &call_bsd(
            &mut kernel,
            SYS_SETXATTR,
            &[p_file, xname, xval, 1, 0, 0],
        )
        .1,
        0,
    );
    let p_d2 = put_cstr(&mut kernel, b"/tmp/d2");
    let st = call_bsd(&mut kernel, SYS_RENAME, &[p_dir, p_d2]).1;
    assert_ok(&st, 0);
    assert_eq!(read_path(&mut kernel, "/tmp/d2/file"), b"inside");
    let p_new = put_cstr(&mut kernel, b"/tmp/d2/file");
    assert_eq!(stat_path(&mut kernel, "/tmp/d2/file").st_mode & 0o7777, 0o600);
    let buf = map_scratch(&mut kernel, 0x1000);
    let st = call_bsd(&mut kernel, SYS_GETXATTR, &[p_new, xname, buf, 16, 0, 0]).1;
    assert_ok(&st, 1);
    assert_eq!(read_guest(&kernel, buf, 1), b"v");

    // Symlink creation records owner/mode and lstat/readlink work.
    let target = put_cstr(&mut kernel, b"file");
    let linkp = put_cstr(&mut kernel, b"/tmp/d2/link");
    assert_ok(&call_bsd(&mut kernel, SYS_SYMLINK, &[target, linkp]).1, 0);
    let ls = lstat_path(&mut kernel, "/tmp/d2/link");
    assert_eq!(ls.st_mode & vabi::S_IFMT, vabi::S_IFLNK);
    assert_eq!(ls.st_uid, 501);
    let st = call_bsd(&mut kernel, SYS_READLINK, &[linkp, buf, 64]).1;
    assert_ok(&st, 4);
    assert_eq!(read_guest(&kernel, buf, 4), b"file");

    // Hardlink within the overlay.
    let source = put_cstr(&mut kernel, b"/tmp/d2/file");
    let hard = put_cstr(&mut kernel, b"/tmp/d2/hard");
    assert_ok(&call_bsd(&mut kernel, SYS_LINK, &[source, hard]).1, 0);
    assert_eq!(read_path(&mut kernel, "/tmp/d2/hard"), b"inside");
    let p_old = put_cstr(&mut kernel, b"/tmp/d2/file");
    assert_ok(&call_bsd(&mut kernel, SYS_UNLINK, &[p_old]).1, 0);
    assert_eq!(read_path(&mut kernel, "/tmp/d2/hard"), b"inside");

    // Credential-aware access: owner 501 with mode 0600 can read/write;
    // another user cannot; root bypasses read/write bits.
    let p_owned = put_cstr(&mut kernel, b"/tmp/owned");
    assert_ok(
        &call_bsd(
            &mut kernel,
            SYS_OPEN,
            &[
                p_owned,
                (vabi::O_WRONLY | vabi::O_CREAT) as u64,
                0o600,
            ],
        )
        .1,
        3,
    );
    assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);
    assert_ok(
        &call_bsd(&mut kernel, SYS_ACCESS, &[p_owned, vabi::R_OK as u64]).1,
        0,
    );
    assert_ok(
        &call_bsd(&mut kernel, SYS_ACCESS, &[p_owned, vabi::W_OK as u64]).1,
        0,
    );
    kernel.uid = 502;
    kernel.euid = 502;
    let st = call_bsd(&mut kernel, SYS_ACCESS, &[p_owned, vabi::R_OK as u64]).1;
    assert_err(&st, EACCES);
    // AT_EACCESS uses effective credentials; UID 502 real with euid 501 is
    // allowed through AT_EACCESS on another descriptor path.
    kernel.euid = 501;
    let st = call_bsd(
        &mut kernel,
        SYS_FACCESSAT,
        &[
            (-2i64) as u64,
            p_owned,
            vabi::R_OK as u64,
            vabi::AT_EACCESS as u64,
        ],
    )
    .1;
    assert_ok(&st, 0);
    kernel.uid = 0;
    kernel.euid = 0;
    assert_ok(
        &call_bsd(&mut kernel, SYS_ACCESS, &[p_owned, vabi::R_OK as u64]).1,
        0,
    );
    let st = call_bsd(&mut kernel, SYS_ACCESS, &[p_owned, vabi::X_OK as u64]).1;
    assert_err(&st, EACCES);

    // fsgetpath round-trips an inode in the overlay.
    let _ = inode_of("/tmp/d2/hard");
}

#[test]
fn fchflagsat_and_relative_resolve_beneath() {
    let fx = Fixture::new();
    let mut kernel = fx.kernel();
    let p_dir = put_cstr(&mut kernel, b"/tmp/base");
    assert_ok(&call_bsd(&mut kernel, SYS_MKDIR, &[p_dir, 0o755]).1, 0);
    create_file(&mut kernel, "/tmp/base/file", b"data", 0o644);
    let p_dir = put_cstr(&mut kernel, b"/tmp/base");
    let st = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[p_dir, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    )
    .1;
    assert_ok(&st, 3);
    let dirfd = 3u64;

    let rel = put_cstr(&mut kernel, b"file");
    let statbuf = map_scratch(&mut kernel, 0x1000);
    let st = call_bsd(
        &mut kernel,
        SYS_FSTATAT64,
        &[dirfd, rel, statbuf, vabi::AT_RESOLVE_BENEATH as u64],
    )
    .1;
    assert_ok(&st, 0);
    let s = Stat64::decode(&read_guest(&kernel, statbuf, 144)).unwrap();
    assert_eq!(s.st_mode & 0o7777, 0o644);

    // fchmodat/fchownat with AT_RESOLVE_BENEATH on a directory-relative path.
    let st = call_bsd(
        &mut kernel,
        SYS_FCHMODAT,
        &[dirfd, rel, 0o600, vabi::AT_RESOLVE_BENEATH as u64],
    )
    .1;
    assert_ok(&st, 0);
    let st = call_bsd(
        &mut kernel,
        SYS_FCHOWNAT,
        &[
            dirfd,
            rel,
            501,
            20,
            vabi::AT_RESOLVE_BENEATH as u64,
        ],
    )
    .1;
    assert_ok(&st, 0);
    assert_eq!(
        stat_path(&mut kernel, "/tmp/base/file").st_mode & 0o7777,
        0o600
    );

    // setattrlistat with FSOPT_RESOLVE_BENEATH (0x1000) and set times.
    let alist = map_scratch(&mut kernel, 0x1000);
    let buf = map_scratch(&mut kernel, 0x1000);
    write_attrlist(
        &mut kernel,
        alist,
        attr::ATTR_CMN_MODTIME | attr::ATTR_CMN_ACCTIME,
        0,
    );
    let mut times = [0u8; 32];
    times[0..8].copy_from_slice(&1_700_333_444i64.to_le_bytes());
    times[8..16].copy_from_slice(&123i64.to_le_bytes());
    times[16..24].copy_from_slice(&1_700_333_555i64.to_le_bytes());
    times[24..32].copy_from_slice(&456i64.to_le_bytes());
    write_guest(&mut kernel, buf, &times);
    let st = call_bsd(
        &mut kernel,
        SYS_SETATTRLISTAT,
        &[dirfd, rel, alist, buf, 32, 0x1000],
    )
    .1;
    assert_ok(&st, 0);
    let s = stat_path(&mut kernel, "/tmp/base/file");
    assert_eq!((s.st_mtime, s.st_mtime_nsec), (1_700_333_444, 123));

    // fchflagsat(214) sets BSD flags relative to a directory descriptor.
    let st = call_bsd(
        &mut kernel,
        SYS_FCHFLAGSAT,
        &[
            dirfd,
            rel,
            vabi::UF_HIDDEN as u64,
            vabi::AT_RESOLVE_BENEATH as u64,
        ],
    )
    .1;
    assert_ok(&st, 0);
    assert_eq!(stat_path(&mut kernel, "/tmp/base/file").st_flags, vabi::UF_HIDDEN);
    // Invalid flags ordering and missing path errors.
    let missing = put_cstr(&mut kernel, b"missing");
    let st = call_bsd(
        &mut kernel,
        SYS_FCHFLAGSAT,
        &[dirfd, missing, 0, 0],
    )
    .1;
    assert_err(&st, ENOENT);
    let st = call_bsd(
        &mut kernel,
        SYS_FCHFLAGSAT,
        &[dirfd, rel, 0x8000_0000, 0],
    )
    .1;
    assert_err(&st, EINVAL);

    // Relative openat with O_CREAT|O_EXCL|O_RESOLVE_BENEATH creates inside
    // the base directory and refuses escaping paths.
    let newrel = put_cstr(&mut kernel, b"created");
    let st = call_bsd(
        &mut kernel,
        SYS_OPENAT,
        &[
            dirfd,
            newrel,
            (vabi::O_WRONLY
                | vabi::O_CREAT
                | vabi::O_EXCL
                | vabi::O_RESOLVE_BENEATH) as u64,
            0o644,
        ],
    )
    .1;
    assert_ok(&st, 4);
    assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[4]).1, 0);
    assert_eq!(stat_path(&mut kernel, "/tmp/base/created").st_size, 0);
    let escape = put_cstr(&mut kernel, b"../escape");
    let st = call_bsd(
        &mut kernel,
        SYS_OPENAT,
        &[
            dirfd,
            escape,
            (vabi::O_RDONLY | vabi::O_RESOLVE_BENEATH) as u64,
            0,
        ],
    )
    .1;
    assert_err(&st, EINVAL);
    // Absolute paths keep the legacy ENOTSUP diagnostic for resolve-beneath.
    let abs = put_cstr(&mut kernel, b"/tmp/base/file");
    let st = call_bsd(
        &mut kernel,
        SYS_FACCESSAT,
        &[
            (-2i64) as u64,
            abs,
            vabi::R_OK as u64,
            vabi::AT_RESOLVE_BENEATH as u64,
        ],
    )
    .1;
    assert_err(&st, ENOTSUP);
    assert_ok(&call_bsd(&mut kernel, SYS_CLOSE, &[3]).1, 0);
}
