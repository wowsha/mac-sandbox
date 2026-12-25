//! `getattrlist` (220), `fgetattrlist` (228), `getattrlistat` (476), and
//! `getattrlistbulk` (461).
//!
//! The packed attribute buffer layout follows the Darwin ABI: a leading
//! little-endian `u32` byte count, an optional 20-byte `attribute_set_t`
//! returned-attributes word when `ATTR_CMN_RETURNED_ATTRS` was requested
//! (always first), then fixed-width attributes in the canonical order with
//! `attrreference_t` entries for variable-width values packed at the end of
//! the fixed area on 4-byte boundaries. Unique `getattrlistbulk` records are
//! additionally padded to 8 bytes.

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi as vabi;
use macsandbox_vfs::{ROOT_DEV, inode_of};

use super::{return_error, return_value};
use crate::Kernel;
use crate::abi::*;

// -- attrlist request structure -------------------------------------------

pub const ATTR_BIT_MAP_COUNT: u16 = 5;
pub const ATTRLIST_SIZE: usize = 24;

pub const FSOPT_NOFOLLOW: u64 = 0x0000_0001;
pub const FSOPT_PACK_INVAL_ATTRS: u64 = 0x0000_0008;
pub const FSOPT_REPORT_FULLSIZE: u64 = 0x0000_0004;
pub const FSOPT_ATTR_CMN_EXTENDED: u64 = 0x0000_0020;
pub const FSOPT_NOFOLLOW_ANY: u64 = 0x0000_0800;
pub const FSOPT_RETURN_REALDEV: u64 = 0x0000_0200;

pub const ATTR_CMN_NAME: u32 = 0x0000_0001;
pub const ATTR_CMN_DEVID: u32 = 0x0000_0002;
pub const ATTR_CMN_FSID: u32 = 0x0000_0004;
pub const ATTR_CMN_OBJTYPE: u32 = 0x0000_0008;
pub const ATTR_CMN_OBJTAG: u32 = 0x0000_0010;
pub const ATTR_CMN_OBJID: u32 = 0x0000_0020;
pub const ATTR_CMN_OBJPERMANENTID: u32 = 0x0000_0040;
pub const ATTR_CMN_PAROBJID: u32 = 0x0000_0080;
pub const ATTR_CMN_SCRIPT: u32 = 0x0000_0100;
pub const ATTR_CMN_CRTIME: u32 = 0x0000_0200;
pub const ATTR_CMN_MODTIME: u32 = 0x0000_0400;
pub const ATTR_CMN_CHGTIME: u32 = 0x0000_0800;
pub const ATTR_CMN_ACCTIME: u32 = 0x0000_1000;
pub const ATTR_CMN_BKUPTIME: u32 = 0x0000_2000;
pub const ATTR_CMN_FNDRINFO: u32 = 0x0000_4000;
pub const ATTR_CMN_OWNERID: u32 = 0x0000_8000;
pub const ATTR_CMN_GRPID: u32 = 0x0001_0000;
pub const ATTR_CMN_ACCESSMASK: u32 = 0x0002_0000;
pub const ATTR_CMN_FLAGS: u32 = 0x0004_0000;
pub const ATTR_CMN_GEN_COUNT: u32 = 0x0008_0000;
pub const ATTR_CMN_DOCUMENT_ID: u32 = 0x0010_0000;
pub const ATTR_CMN_USERACCESS: u32 = 0x0020_0000;
pub const ATTR_CMN_EXTENDED_SECURITY: u32 = 0x0040_0000;
pub const ATTR_CMN_UUID: u32 = 0x0080_0000;
pub const ATTR_CMN_GRPUUID: u32 = 0x0100_0000;
pub const ATTR_CMN_FILEID: u32 = 0x0200_0000;
pub const ATTR_CMN_PARENTID: u32 = 0x0400_0000;
pub const ATTR_CMN_FULLPATH: u32 = 0x0800_0000;
pub const ATTR_CMN_ADDEDTIME: u32 = 0x1000_0000;
pub const ATTR_CMN_ERROR: u32 = 0x2000_0000;
pub const ATTR_CMN_DATA_PROTECT_FLAGS: u32 = 0x4000_0000;
pub const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;

pub const ATTR_VOL_FSTYPE: u32 = 0x0000_0001;
pub const ATTR_VOL_SIGNATURE: u32 = 0x0000_0002;
pub const ATTR_VOL_SIZE: u32 = 0x0000_0004;
pub const ATTR_VOL_SPACEFREE: u32 = 0x0000_0008;
pub const ATTR_VOL_SPACEAVAIL: u32 = 0x0000_0010;
pub const ATTR_VOL_MINALLOCATION: u32 = 0x0000_0020;
pub const ATTR_VOL_ALLOCATIONCLUMP: u32 = 0x0000_0040;
pub const ATTR_VOL_IOBLOCKSIZE: u32 = 0x0000_0080;
pub const ATTR_VOL_OBJCOUNT: u32 = 0x0000_0100;
pub const ATTR_VOL_FILECOUNT: u32 = 0x0000_0200;
pub const ATTR_VOL_DIRCOUNT: u32 = 0x0000_0400;
pub const ATTR_VOL_MAXOBJCOUNT: u32 = 0x0000_0800;
pub const ATTR_VOL_MOUNTPOINT: u32 = 0x0000_1000;
pub const ATTR_VOL_NAME: u32 = 0x0000_2000;
pub const ATTR_VOL_MOUNTFLAGS: u32 = 0x0000_4000;
pub const ATTR_VOL_MOUNTEDDEVICE: u32 = 0x0000_8000;
pub const ATTR_VOL_ENCODINGSUSED: u32 = 0x0001_0000;
pub const ATTR_VOL_CAPABILITIES: u32 = 0x0002_0000;
pub const ATTR_VOL_UUID: u32 = 0x0004_0000;
pub const ATTR_VOL_MOUNTEXTFLAGS: u32 = 0x0008_0000;
pub const ATTR_VOL_FSTYPENAME: u32 = 0x0010_0000;
pub const ATTR_VOL_FSSUBTYPE: u32 = 0x0020_0000;
pub const ATTR_VOL_OWNER: u32 = 0x0040_0000;
pub const ATTR_VOL_SPACEUSED: u32 = 0x0080_0000;
pub const ATTR_VOL_QUOTA_SIZE: u32 = 0x1000_0000;
pub const ATTR_VOL_RESERVED_SIZE: u32 = 0x2000_0000;
pub const ATTR_VOL_ATTRIBUTES: u32 = 0x4000_0000;
pub const ATTR_VOL_INFO: u32 = 0x8000_0000;

pub const ATTR_DIR_LINKCOUNT: u32 = 0x0000_0001;
pub const ATTR_DIR_ENTRYCOUNT: u32 = 0x0000_0002;
pub const ATTR_DIR_MOUNTSTATUS: u32 = 0x0000_0004;
pub const ATTR_DIR_ALLOCSIZE: u32 = 0x0000_0008;
pub const ATTR_DIR_IOBLOCKSIZE: u32 = 0x0000_0010;
pub const ATTR_DIR_DATALENGTH: u32 = 0x0000_0020;

pub const ATTR_FILE_LINKCOUNT: u32 = 0x0000_0001;
pub const ATTR_FILE_TOTALSIZE: u32 = 0x0000_0002;
pub const ATTR_FILE_ALLOCSIZE: u32 = 0x0000_0004;
pub const ATTR_FILE_IOBLOCKSIZE: u32 = 0x0000_0008;
pub const ATTR_FILE_CLUMPSIZE: u32 = 0x0000_0010;
pub const ATTR_FILE_DEVTYPE: u32 = 0x0000_0020;
pub const ATTR_FILE_DATALENGTH: u32 = 0x0000_0200;
pub const ATTR_FILE_DATAALLOCSIZE: u32 = 0x0000_0400;
pub const ATTR_FILE_RSRCLENGTH: u32 = 0x0000_1000;
pub const ATTR_FILE_RSRCALLOCSIZE: u32 = 0x0000_2000;

pub const ATTR_CMNEXT_RELPATH: u32 = 0x0000_0004;
pub const ATTR_CMNEXT_PRIVATESIZE: u32 = 0x0000_0008;
pub const ATTR_CMNEXT_LINKID: u32 = 0x0000_0010;
pub const ATTR_CMNEXT_NOFIRMLINKPATH: u32 = 0x0000_0020;
pub const ATTR_CMNEXT_REALDEVID: u32 = 0x0000_0040;
pub const ATTR_CMNEXT_REALFSID: u32 = 0x0000_0080;
pub const ATTR_CMNEXT_CLONEID: u32 = 0x0000_0100;
pub const ATTR_CMNEXT_EXT_FLAGS: u32 = 0x0000_0200;
pub const ATTR_CMNEXT_RECURSIVE_GENCOUNT: u32 = 0x0000_0400;
pub const ATTR_CMNEXT_ATTRIBUTION_TAG: u32 = 0x0000_0800;
pub const ATTR_CMNEXT_CLONE_REFCNT: u32 = 0x0000_1000;
pub const ATTR_CMNEXT_VALIDMASK: u32 = 0x0000_1FFC;

const VOL_VALID_MASK: u32 = 0xF0FF_FFFF;
const DIR_VALID_MASK: u32 = 0x0000_003F;
const FILE_VALID_MASK: u32 = 0x0000_363F;

/// `sizeof(uint32_t) + sizeof(attribute_set_t) + sizeof(attrreference_t)`,
/// the minimum residual `getattrlistbulk` needs before reading a new entry.
const MIN_BULK_BUF_REQUIRED: usize = 4 + 20 + 8;
const ATTR_MAX_BUFFER: usize = 8192;

// `fsobj_type_t` values (`enum vtype` in bsd/sys/vnode.h).
const VREG: u32 = 1;
const VDIR: u32 = 2;
const VBLK: u32 = 3;
const VCHR: u32 = 4;
const VLNK: u32 = 5;
const VSOCK: u32 = 6;
const VFIFO: u32 = 7;

const VT_DEVFS: u32 = 18;
const VT_APFS: u32 = 25;

const R_OK: u32 = 4;
const W_OK: u32 = 2;
const X_OK: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct AttributeSet {
    common: u32,
    vol: u32,
    dir: u32,
    file: u32,
    fork: u32,
}

impl AttributeSet {
    fn encode(self) -> [u8; 20] {
        let mut out = [0u8; 20];
        out[0..4].copy_from_slice(&self.common.to_le_bytes());
        out[4..8].copy_from_slice(&self.vol.to_le_bytes());
        out[8..12].copy_from_slice(&self.dir.to_le_bytes());
        out[12..16].copy_from_slice(&self.file.to_le_bytes());
        out[16..20].copy_from_slice(&self.fork.to_le_bytes());
        out
    }

    fn intersect(self, other: AttributeSet) -> AttributeSet {
        AttributeSet {
            common: self.common & other.common,
            vol: self.vol & other.vol,
            dir: self.dir & other.dir,
            file: self.file & other.file,
            fork: self.fork & other.fork,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct AttrList {
    common: u32,
    vol: u32,
    dir: u32,
    file: u32,
    fork: u32,
}

impl AttrList {
    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < ATTRLIST_SIZE {
            return None;
        }
        let bitmapcount = u16::from_le_bytes([bytes[0], bytes[1]]);
        if bitmapcount != ATTR_BIT_MAP_COUNT {
            return None;
        }
        Some(AttrList {
            common: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            vol: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            dir: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            file: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            fork: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
        })
    }

    fn set(self) -> AttributeSet {
        AttributeSet {
            common: self.common,
            vol: self.vol,
            dir: self.dir,
            file: self.file,
            fork: self.fork,
        }
    }
}

// -- packed buffer builder -------------------------------------------------

/// Writes fixed-width attributes immediately and records variable-width data
/// in a trailing area; `attrreference_t` offsets are patched once the fixed
/// area size is known (in [`Packer::finish`]).
struct Packer {
    header_len: usize,
    fixed: Vec<u8>,
    var: Vec<u8>,
    refs: Vec<(usize, usize, usize)>,
}

impl Packer {
    fn new(header_len: usize) -> Self {
        Self {
            header_len,
            fixed: Vec::new(),
            var: Vec::new(),
            refs: Vec::new(),
        }
    }

    fn push4(&mut self, value: u32) {
        self.fixed.extend_from_slice(&value.to_le_bytes());
    }

    fn push8(&mut self, value: u64) {
        self.fixed.extend_from_slice(&value.to_le_bytes());
    }

    fn push_i64(&mut self, value: i64) {
        self.fixed.extend_from_slice(&value.to_le_bytes());
    }

    fn push16(&mut self, value: [u8; 16]) {
        self.fixed.extend_from_slice(&value);
    }

    fn push_bytes(&mut self, value: &[u8]) {
        self.fixed.extend_from_slice(value);
    }

    fn push_time(&mut self, sec: i64, nsec: i64) {
        self.push_i64(sec);
        self.push_i64(nsec);
    }

    fn push_variable(&mut self, data: &[u8]) {
        let field_offset = self.fixed.len();
        let var_offset = self.var.len();
        self.var.extend_from_slice(data);
        while !self.var.len().is_multiple_of(4) {
            self.var.push(0);
        }
        self.refs.push((field_offset, var_offset, data.len()));
        self.fixed.extend_from_slice(&0i32.to_le_bytes());
        self.fixed
            .extend_from_slice(&(data.len() as u32).to_le_bytes());
    }

    fn push_string(&mut self, text: &str) {
        let mut bytes = text.as_bytes().to_vec();
        bytes.push(0);
        self.push_variable(&bytes);
    }

    fn finish(mut self) -> Vec<u8> {
        let fixed_size = self.header_len + self.fixed.len();
        for (field_offset, var_offset, _length) in &self.refs {
            let field_abs = (self.header_len + *field_offset) as i64;
            let data_abs = (fixed_size + *var_offset) as i64;
            let data_offset = i32::try_from(data_abs - field_abs).unwrap_or(0);
            self.fixed[*field_offset..*field_offset + 4]
                .copy_from_slice(&data_offset.to_le_bytes());
        }
        let mut out = vec![0u8; self.header_len];
        out.extend_from_slice(&self.fixed);
        out.extend_from_slice(&self.var);
        out
    }
}

struct ObjInfo<'a> {
    name: &'a str,
    guest_path: &'a str,
    parent_path: &'a str,
    stat: vabi::Stat64,
    overlay: bool,
    data_volume: bool,
    finder_info: [u8; 32],
    dir_entry_count: u32,
}

impl ObjInfo<'_> {
    fn vtype(&self) -> u32 {
        match self.stat.st_mode & vabi::S_IFMT {
            vabi::S_IFREG => VREG,
            vabi::S_IFDIR => VDIR,
            vabi::S_IFBLK => VBLK,
            vabi::S_IFCHR => VCHR,
            vabi::S_IFLNK => VLNK,
            vabi::S_IFSOCK => VSOCK,
            vabi::S_IFIFO => VFIFO,
            _ => 0,
        }
    }

    fn parent_ino(&self) -> u64 {
        inode_of(self.parent_path)
    }

    fn objtag(&self) -> u32 {
        if self.guest_path == "/dev" || self.guest_path.starts_with("/dev/") {
            VT_DEVFS
        } else {
            VT_APFS
        }
    }

    fn user_access(&self) -> u32 {
        let mode = self.stat.st_mode;
        let mut perms = 0;
        if mode & 0o444 != 0 {
            perms |= R_OK;
        }
        if mode & 0o111 != 0 {
            perms |= X_OK;
        }
        if (self.vtype() == VCHR || self.overlay) && mode & 0o222 != 0 {
            perms |= W_OK;
        }
        perms
    }
}

fn split_parent_name(guest_path: &str) -> (String, String) {
    if guest_path == "/" {
        return ("/".to_string(), "/".to_string());
    }
    match guest_path.rfind('/') {
        Some(0) => ("/".to_string(), guest_path[1..].to_string()),
        None => ("/".to_string(), guest_path.to_string()),
        Some(idx) => (
            guest_path[..idx].to_string(),
            guest_path[idx + 1..].to_string(),
        ),
    }
}

fn check_mask(value: u32, mask: u32) -> Result<(), u64> {
    if value & !mask != 0 {
        Err(EINVAL)
    } else {
        Ok(())
    }
}

// -- attribute packing -----------------------------------------------------

fn pack_common(
    p: &mut Packer,
    common: u32,
    obj: &ObjInfo<'_>,
    actual: &mut AttributeSet,
    report_full: bool,
    pack_invalid: bool,
) {
    let _ = (report_full, pack_invalid);
    if common & ATTR_CMN_ERROR != 0 {
        p.push4(0);
        actual.common |= ATTR_CMN_ERROR;
    }
    if common & ATTR_CMN_NAME != 0 {
        p.push_string(obj.name);
        actual.common |= ATTR_CMN_NAME;
    }
    if common & ATTR_CMN_DEVID != 0 {
        p.push4(ROOT_DEV as u32);
        actual.common |= ATTR_CMN_DEVID;
    }
    if common & ATTR_CMN_FSID != 0 {
        let mut bytes = [0u8; 8];
        let dev = if obj.data_volume {
            (ROOT_DEV + 2) as u32
        } else {
            ROOT_DEV as u32
        };
        bytes[0..4].copy_from_slice(&dev.to_le_bytes());
        bytes[4..8].copy_from_slice(&0u32.to_le_bytes());
        p.push_bytes(&bytes);
        actual.common |= ATTR_CMN_FSID;
    }
    if common & ATTR_CMN_OBJTYPE != 0 {
        p.push4(obj.vtype());
        actual.common |= ATTR_CMN_OBJTYPE;
    }
    if common & ATTR_CMN_OBJTAG != 0 {
        p.push4(obj.objtag());
        actual.common |= ATTR_CMN_OBJTAG;
    }
    if common & ATTR_CMN_OBJID != 0 {
        p.push8(obj.stat.st_ino);
        actual.common |= ATTR_CMN_OBJID;
    }
    if common & ATTR_CMN_OBJPERMANENTID != 0 {
        p.push8(obj.stat.st_ino);
        actual.common |= ATTR_CMN_OBJPERMANENTID;
    }
    if common & ATTR_CMN_PAROBJID != 0 {
        p.push8(obj.parent_ino());
        actual.common |= ATTR_CMN_PAROBJID;
    }
    if common & ATTR_CMN_SCRIPT != 0 {
        p.push4(0x7e);
        actual.common |= ATTR_CMN_SCRIPT;
    }
    if common & ATTR_CMN_CRTIME != 0 {
        p.push_time(obj.stat.st_birthtime, obj.stat.st_birthtime_nsec);
        actual.common |= ATTR_CMN_CRTIME;
    }
    if common & ATTR_CMN_MODTIME != 0 {
        p.push_time(obj.stat.st_mtime, obj.stat.st_mtime_nsec);
        actual.common |= ATTR_CMN_MODTIME;
    }
    if common & ATTR_CMN_CHGTIME != 0 {
        p.push_time(obj.stat.st_ctime, obj.stat.st_ctime_nsec);
        actual.common |= ATTR_CMN_CHGTIME;
    }
    if common & ATTR_CMN_ACCTIME != 0 {
        p.push_time(obj.stat.st_atime, obj.stat.st_atime_nsec);
        actual.common |= ATTR_CMN_ACCTIME;
    }
    if common & ATTR_CMN_BKUPTIME != 0 {
        p.push_time(0, 0);
    }
    if common & ATTR_CMN_FNDRINFO != 0 {
        p.push_bytes(&obj.finder_info);
        actual.common |= ATTR_CMN_FNDRINFO;
    }
    if common & ATTR_CMN_OWNERID != 0 {
        p.push4(obj.stat.st_uid);
        actual.common |= ATTR_CMN_OWNERID;
    }
    if common & ATTR_CMN_GRPID != 0 {
        p.push4(obj.stat.st_gid);
        actual.common |= ATTR_CMN_GRPID;
    }
    if common & ATTR_CMN_ACCESSMASK != 0 {
        p.push4(obj.stat.st_mode as u32);
        actual.common |= ATTR_CMN_ACCESSMASK;
    }
    if common & ATTR_CMN_FLAGS != 0 {
        p.push4(obj.stat.st_flags);
        actual.common |= ATTR_CMN_FLAGS;
    }
    if common & ATTR_CMN_GEN_COUNT != 0 {
        p.push4(0);
    }
    if common & ATTR_CMN_DOCUMENT_ID != 0 {
        p.push4(0);
    }
    if common & ATTR_CMN_USERACCESS != 0 {
        p.push4(obj.user_access());
        actual.common |= ATTR_CMN_USERACCESS;
    }
    if common & ATTR_CMN_EXTENDED_SECURITY != 0 {
        p.push_variable(&[]);
    }
    if common & ATTR_CMN_UUID != 0 {
        p.push16([0u8; 16]);
    }
    if common & ATTR_CMN_GRPUUID != 0 {
        p.push16([0u8; 16]);
    }
    if common & ATTR_CMN_FILEID != 0 {
        p.push8(obj.stat.st_ino);
        actual.common |= ATTR_CMN_FILEID;
    }
    if common & ATTR_CMN_PARENTID != 0 {
        p.push8(obj.parent_ino());
        actual.common |= ATTR_CMN_PARENTID;
    }
    if common & ATTR_CMN_FULLPATH != 0 {
        p.push_string(obj.guest_path);
        actual.common |= ATTR_CMN_FULLPATH;
    }
    if common & ATTR_CMN_ADDEDTIME != 0 {
        p.push_time(0, 0);
    }
    if common & ATTR_CMN_DATA_PROTECT_FLAGS != 0 {
        p.push4(0);
    }
}

fn pack_dir(p: &mut Packer, dir: u32, obj: &ObjInfo<'_>, actual: &mut AttributeSet) {
    if dir & ATTR_DIR_LINKCOUNT != 0 {
        p.push4(obj.stat.st_nlink as u32);
        actual.dir |= ATTR_DIR_LINKCOUNT;
    }
    if dir & ATTR_DIR_ENTRYCOUNT != 0 {
        p.push4(obj.dir_entry_count);
        actual.dir |= ATTR_DIR_ENTRYCOUNT;
    }
    if dir & ATTR_DIR_MOUNTSTATUS != 0 {
        let status = if obj.guest_path == "/" { 1 } else { 0 };
        p.push4(status);
        actual.dir |= ATTR_DIR_MOUNTSTATUS;
    }
    if dir & ATTR_DIR_ALLOCSIZE != 0 {
        let alloc = (obj.stat.st_blocks.max(0) as u64).saturating_mul(512);
        p.push8(alloc);
        actual.dir |= ATTR_DIR_ALLOCSIZE;
    }
    if dir & ATTR_DIR_IOBLOCKSIZE != 0 {
        p.push4(obj.stat.st_blksize.max(4096) as u32);
        actual.dir |= ATTR_DIR_IOBLOCKSIZE;
    }
    if dir & ATTR_DIR_DATALENGTH != 0 {
        p.push8(obj.stat.st_size.max(0) as u64);
        actual.dir |= ATTR_DIR_DATALENGTH;
    }
}

fn pack_file(p: &mut Packer, file: u32, obj: &ObjInfo<'_>, actual: &mut AttributeSet) {
    let size = obj.stat.st_size.max(0) as u64;
    let alloc = (obj.stat.st_blocks.max(0) as u64).saturating_mul(512);
    let vtype = obj.vtype();
    if file & ATTR_FILE_LINKCOUNT != 0 {
        p.push4(obj.stat.st_nlink as u32);
        actual.file |= ATTR_FILE_LINKCOUNT;
    }
    if file & ATTR_FILE_TOTALSIZE != 0 {
        p.push8(size);
        actual.file |= ATTR_FILE_TOTALSIZE;
    }
    if file & ATTR_FILE_ALLOCSIZE != 0 {
        p.push8(alloc);
        actual.file |= ATTR_FILE_ALLOCSIZE;
    }
    if file & ATTR_FILE_IOBLOCKSIZE != 0 {
        p.push4(obj.stat.st_blksize.max(4096) as u32);
        actual.file |= ATTR_FILE_IOBLOCKSIZE;
    }
    if file & ATTR_FILE_CLUMPSIZE != 0 {
        p.push4(0);
        actual.file |= ATTR_FILE_CLUMPSIZE;
    }
    if file & ATTR_FILE_DEVTYPE != 0 {
        let dev = if vtype == VCHR || vtype == VBLK {
            obj.stat.st_rdev as u32
        } else {
            0
        };
        p.push4(dev);
        actual.file |= ATTR_FILE_DEVTYPE;
    }
    if file & ATTR_FILE_DATALENGTH != 0 {
        p.push8(size);
        actual.file |= ATTR_FILE_DATALENGTH;
    }
    if file & ATTR_FILE_DATAALLOCSIZE != 0 {
        p.push8(alloc);
        actual.file |= ATTR_FILE_DATAALLOCSIZE;
    }
    if file & ATTR_FILE_RSRCLENGTH != 0 {
        p.push8(0);
        actual.file |= ATTR_FILE_RSRCLENGTH;
    }
    if file & ATTR_FILE_RSRCALLOCSIZE != 0 {
        p.push8(0);
        actual.file |= ATTR_FILE_RSRCALLOCSIZE;
    }
}

fn pack_fork(p: &mut Packer, fork: u32, obj: &ObjInfo<'_>, actual: &mut AttributeSet) {
    if fork & ATTR_CMNEXT_RELPATH != 0 {
        p.push_string(obj.guest_path);
        actual.fork |= ATTR_CMNEXT_RELPATH;
    }
    if fork & ATTR_CMNEXT_PRIVATESIZE != 0 {
        p.push8(0);
        actual.fork |= ATTR_CMNEXT_PRIVATESIZE;
    }
    if fork & ATTR_CMNEXT_LINKID != 0 {
        p.push8(obj.stat.st_ino);
        actual.fork |= ATTR_CMNEXT_LINKID;
    }
    if fork & ATTR_CMNEXT_NOFIRMLINKPATH != 0 {
        p.push_string(obj.guest_path);
        actual.fork |= ATTR_CMNEXT_NOFIRMLINKPATH;
    }
    if fork & ATTR_CMNEXT_REALDEVID != 0 {
        p.push4(ROOT_DEV as u32);
        actual.fork |= ATTR_CMNEXT_REALDEVID;
    }
    if fork & ATTR_CMNEXT_REALFSID != 0 {
        let mut bytes = [0u8; 8];
        bytes[0..4].copy_from_slice(&ROOT_DEV.to_le_bytes());
        p.push_bytes(&bytes);
        actual.fork |= ATTR_CMNEXT_REALFSID;
    }
    if fork & ATTR_CMNEXT_CLONEID != 0 {
        p.push8(0);
        actual.fork |= ATTR_CMNEXT_CLONEID;
    }
    if fork & ATTR_CMNEXT_EXT_FLAGS != 0 {
        p.push8(0);
        actual.fork |= ATTR_CMNEXT_EXT_FLAGS;
    }
    if fork & ATTR_CMNEXT_RECURSIVE_GENCOUNT != 0 {
        p.push8(0);
        actual.fork |= ATTR_CMNEXT_RECURSIVE_GENCOUNT;
    }
    if fork & ATTR_CMNEXT_ATTRIBUTION_TAG != 0 {
        p.push8(0);
        actual.fork |= ATTR_CMNEXT_ATTRIBUTION_TAG;
    }
    if fork & ATTR_CMNEXT_CLONE_REFCNT != 0 {
        p.push4(0);
        actual.fork |= ATTR_CMNEXT_CLONE_REFCNT;
    }
}

fn pack_volume(
    p: &mut Packer,
    al: &AttrList,
    obj: &ObjInfo<'_>,
    actual: &mut AttributeSet,
    report_full: bool,
    pack_invalid: bool,
) {
    pack_common(p, al.common, obj, actual, report_full, pack_invalid);
    let vol = al.vol;
    let devfs = obj.guest_path == "/dev" || obj.guest_path.starts_with("/dev/");
    let data = obj.data_volume && !devfs;
    let (block_size, blocks, free_blocks, files, free_files, dir_count) = if devfs {
        (4096u64, 0u64, 0u64, 1024u64, 1024u64, 16u32)
    } else {
        (
            4096u64,
            16_000_000u64,
            8_000_000u64,
            1_000_000u64,
            500_000u64,
            100_000u32,
        )
    };
    if vol & ATTR_VOL_FSTYPE != 0 {
        p.push4(0x1a);
        actual.vol |= ATTR_VOL_FSTYPE;
    }
    if vol & ATTR_VOL_SIGNATURE != 0 {
        p.push4(0x4244);
        actual.vol |= ATTR_VOL_SIGNATURE;
    }
    if vol & ATTR_VOL_SIZE != 0 {
        p.push8(block_size * blocks);
        actual.vol |= ATTR_VOL_SIZE;
    }
    if vol & ATTR_VOL_SPACEFREE != 0 {
        p.push8(block_size * free_blocks);
        actual.vol |= ATTR_VOL_SPACEFREE;
    }
    if vol & ATTR_VOL_SPACEAVAIL != 0 {
        p.push8(block_size * free_blocks);
        actual.vol |= ATTR_VOL_SPACEAVAIL;
    }
    if vol & ATTR_VOL_SPACEUSED != 0 {
        p.push8(block_size * (blocks - free_blocks));
        actual.vol |= ATTR_VOL_SPACEUSED;
    }
    if vol & ATTR_VOL_MINALLOCATION != 0 {
        p.push8(block_size);
        actual.vol |= ATTR_VOL_MINALLOCATION;
    }
    if vol & ATTR_VOL_ALLOCATIONCLUMP != 0 {
        p.push8(block_size);
        actual.vol |= ATTR_VOL_ALLOCATIONCLUMP;
    }
    if vol & ATTR_VOL_IOBLOCKSIZE != 0 {
        p.push4(block_size as u32);
        actual.vol |= ATTR_VOL_IOBLOCKSIZE;
    }
    if vol & ATTR_VOL_OBJCOUNT != 0 {
        p.push4(files as u32);
        actual.vol |= ATTR_VOL_OBJCOUNT;
    }
    if vol & ATTR_VOL_FILECOUNT != 0 {
        p.push4((files - free_files) as u32);
        actual.vol |= ATTR_VOL_FILECOUNT;
    }
    if vol & ATTR_VOL_DIRCOUNT != 0 {
        p.push4(dir_count);
        actual.vol |= ATTR_VOL_DIRCOUNT;
    }
    if vol & ATTR_VOL_MAXOBJCOUNT != 0 {
        p.push4(files as u32);
        actual.vol |= ATTR_VOL_MAXOBJCOUNT;
    }
    if vol & ATTR_VOL_MOUNTPOINT != 0 {
        p.push_string(if devfs {
            "/dev"
        } else if data {
            "/System/Volumes/Data"
        } else {
            "/"
        });
        actual.vol |= ATTR_VOL_MOUNTPOINT;
    }
    if vol & ATTR_VOL_NAME != 0 {
        p.push_string(if devfs {
            "dev"
        } else if data {
            "Macintosh HD - Data"
        } else {
            "Macintosh HD"
        });
        actual.vol |= ATTR_VOL_NAME;
    }
    if vol & ATTR_VOL_MOUNTFLAGS != 0 {
        p.push4(if devfs {
            vabi::DEVFS_MOUNT_FLAGS
        } else if data {
            vabi::DATA_MOUNT_FLAGS
        } else {
            vabi::ROOT_MOUNT_FLAGS
        });
        actual.vol |= ATTR_VOL_MOUNTFLAGS;
    }
    if vol & ATTR_VOL_MOUNTEDDEVICE != 0 {
        p.push_string(if devfs {
            "devfs"
        } else if data {
            "/dev/disk3s5"
        } else {
            "/dev/disk3s1s1"
        });
        actual.vol |= ATTR_VOL_MOUNTEDDEVICE;
    }
    if vol & ATTR_VOL_ENCODINGSUSED != 0 {
        p.push8(u64::MAX);
        actual.vol |= ATTR_VOL_ENCODINGSUSED;
    }
    if vol & ATTR_VOL_CAPABILITIES != 0 {
        // vol_capabilities_attr_t: capabilities[4] then valid[4].
        let fmt = 0x0000_0001u32
            | 0x0000_0002
            | 0x0000_0004
            | 0x0000_0040
            | 0x0000_0100
            | 0x0000_0200
            | 0x0000_0400
            | 0x0000_0800
            | 0x0000_2000
            | 0x0002_0000;
        let iface = 0x0000_0002u32
            | 0x0000_0008
            | 0x0000_0010
            | 0x0000_0020
            | 0x0000_0040
            | 0x0000_0100
            | 0x0000_0400
            | 0x0000_0800
            | 0x0000_4000
            | 0x0001_0000
            | 0x0002_0000
            | 0x0004_0000
            | 0x0008_0000
            | 0x0010_0000
            | 0x0040_0000
            | 0x0080_0000
            | 0x0100_0000;
        let words = [fmt, iface, 0, 0, fmt, iface, 0, 0];
        let mut bytes = [0u8; 32];
        for (i, word) in words.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        p.push_bytes(&bytes);
        actual.vol |= ATTR_VOL_CAPABILITIES;
    }
    if vol & ATTR_VOL_UUID != 0 {
        if devfs {
            p.push16([
                0x4d, 0x61, 0x63, 0x73, 0x61, 0x6e, 0x64, 0x62, 0x6f, 0x78, 0x44, 0x65, 0x76, 0x66,
                0x73, 0x21,
            ]);
        } else {
            p.push16([
                0x4d, 0x61, 0x63, 0x73, 0x61, 0x6e, 0x64, 0x62, 0x6f, 0x78, 0x56, 0x6f, 0x6c, 0x55,
                0x49, 0x44,
            ]);
        }
        actual.vol |= ATTR_VOL_UUID;
    }
    if vol & ATTR_VOL_MOUNTEXTFLAGS != 0 {
        p.push4(0);
        actual.vol |= ATTR_VOL_MOUNTEXTFLAGS;
    }
    if vol & ATTR_VOL_QUOTA_SIZE != 0 {
        p.push8(0);
        actual.vol |= ATTR_VOL_QUOTA_SIZE;
    }
    if vol & ATTR_VOL_RESERVED_SIZE != 0 {
        p.push8(0);
        actual.vol |= ATTR_VOL_RESERVED_SIZE;
    }
    if vol & ATTR_VOL_ATTRIBUTES != 0 {
        let valid = AttributeSet {
            common: 0xFFFF_FFFF,
            vol: VOL_VALID_MASK,
            dir: DIR_VALID_MASK,
            file: FILE_VALID_MASK,
            fork: 0,
        };
        p.push_bytes(&valid.encode());
        p.push_bytes(&[0u8; 20]);
        actual.vol |= ATTR_VOL_ATTRIBUTES;
    }
    if vol & ATTR_VOL_FSTYPENAME != 0 {
        p.push_string(if devfs { "devfs" } else { "apfs" });
        actual.vol |= ATTR_VOL_FSTYPENAME;
    }
    if vol & ATTR_VOL_FSSUBTYPE != 0 {
        p.push4(0);
        actual.vol |= ATTR_VOL_FSSUBTYPE;
    }
    if vol & ATTR_VOL_OWNER != 0 {
        p.push4(0);
        actual.vol |= ATTR_VOL_OWNER;
    }
    // ATTR_VOL_INFO has no payload.
}

fn validate_attrlist(al: &AttrList, options: u64) -> Result<(), u64> {
    let return_valid = al.common & ATTR_CMN_RETURNED_ATTRS != 0;
    let pack_invalid = options & FSOPT_PACK_INVAL_ATTRS != 0;
    let use_fork = options & FSOPT_ATTR_CMN_EXTENDED != 0;
    if pack_invalid && !return_valid {
        return Err(EINVAL);
    }
    if use_fork && al.fork & 0x0000_0003 != 0 {
        return Err(EINVAL);
    }
    if !use_fork && al.fork & ATTR_CMNEXT_VALIDMASK != 0 {
        return Err(EINVAL);
    }
    if al.vol != 0 {
        if al.file != 0 || al.dir != 0 || (al.fork != 0 && !use_fork) {
            return Err(EINVAL);
        }
        check_mask(al.vol, VOL_VALID_MASK)?;
        return Ok(());
    }
    if al.dir != 0 {
        check_mask(al.dir, DIR_VALID_MASK)?;
    }
    if al.file != 0 {
        check_mask(al.file, FILE_VALID_MASK)?;
    }
    if (al.common & (ATTR_CMN_GEN_COUNT | ATTR_CMN_DOCUMENT_ID)) != 0 && !use_fork {
        return Err(EINVAL);
    }
    Ok(())
}

fn pack_object(al: &AttrList, options: u64, obj: &ObjInfo<'_>) -> Result<Vec<u8>, u64> {
    validate_attrlist(al, options)?;
    let return_valid = al.common & ATTR_CMN_RETURNED_ATTRS != 0;
    let pack_invalid = options & FSOPT_PACK_INVAL_ATTRS != 0;
    let report_full = options & FSOPT_REPORT_FULLSIZE != 0;
    let use_fork = options & FSOPT_ATTR_CMN_EXTENDED != 0;
    let header_len = 4 + if return_valid { 20 } else { 0 };
    let mut packer = Packer::new(header_len);
    let mut actual = AttributeSet::default();
    if al.vol != 0 {
        pack_volume(&mut packer, al, obj, &mut actual, report_full, pack_invalid);
    } else {
        pack_common(
            &mut packer,
            al.common,
            obj,
            &mut actual,
            report_full,
            pack_invalid,
        );
        if obj.vtype() == VDIR {
            pack_dir(&mut packer, al.dir, obj, &mut actual);
        } else {
            pack_file(&mut packer, al.file, obj, &mut actual);
        }
        if use_fork {
            pack_fork(&mut packer, al.fork, obj, &mut actual);
        }
    }
    let mut out = packer.finish();
    if out.len() > ATTR_MAX_BUFFER {
        return Err(ENOMEM);
    }
    if return_valid {
        actual.common |= ATTR_CMN_RETURNED_ATTRS;
        if pack_invalid {
            actual = actual.intersect(al.set());
        }
        out[4..24].copy_from_slice(&actual.encode());
    }
    // Header length is the full needed size; callers override it for
    // non-FSOPT_REPORT_FULLSIZE or getattrlistbulk 8-byte padding.
    let full_len = out.len() as u32;
    out[0..4].copy_from_slice(&full_len.to_le_bytes());
    Ok(out)
}

impl Kernel {
    fn read_guest_attrlist(&self, addr: u64) -> Result<AttrList, u64> {
        if addr == 0 {
            return Err(EFAULT);
        }
        let Some(bytes) = self.memory.read_bytes(addr, ATTRLIST_SIZE) else {
            return Err(EFAULT);
        };
        AttrList::decode(bytes).ok_or(EINVAL)
    }

    fn deliver_attr_buffer(
        &mut self,
        state: &mut GuestState,
        buf: u64,
        buffer_size: usize,
        options: u64,
        out: Vec<u8>,
    ) {
        let full = out.len();
        let needed = if options & FSOPT_REPORT_FULLSIZE != 0 {
            full
        } else {
            full.min(buffer_size)
        };
        if buffer_size < 4 || buf == 0 {
            return_error(state, ERANGE);
            return;
        }
        let mut out = out;
        out[0..4].copy_from_slice(&(needed as u32).to_le_bytes());
        let copy_len = full.min(buffer_size);
        if !self.memory.write_bytes(buf, &out[..copy_len]) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    fn attrlist_path(&mut self, state: &mut GuestState, dirfd: i32, args: [u64; 5]) {
        let [path_addr, alist_addr, buf, buffer_size_raw, options] = args;
        let al = match self.read_guest_attrlist(alist_addr) {
            Ok(al) => al,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let Ok(buffer_size) = usize::try_from(buffer_size_raw) else {
            return_error(state, EFAULT);
            return;
        };
        if self.vfs.is_none() {
            return_error(state, ENOENT);
            return;
        }
        let path = match self.read_guest_path(path_addr) {
            Ok(path) => path,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let follow = options & FSOPT_NOFOLLOW == 0;
        let no_follow_any = options & FSOPT_NOFOLLOW_ANY != 0;
        let result = match self.vfs.as_ref() {
            Some(vfs) => vfs.stat_at_with_path(dirfd, &path, follow, no_follow_any),
            None => {
                return_error(state, ENOENT);
                return;
            }
        };
        let path_stat = match result {
            Ok(ps) => ps,
            Err(e) => {
                return_error(state, e.errno());
                return;
            }
        };
        if buffer_size < 4 {
            return_error(state, ERANGE);
            return;
        }
        let (parent_path, name) = split_parent_name(&path_stat.guest_path);
        let overlay = self
            .vfs
            .as_ref()
            .is_some_and(|vfs| vfs.guest_path_writable(&path_stat.guest_path));
        let data_volume = self.vfs.as_ref().is_some_and(|vfs| {
            vfs.guest_path_on_data_volume(&path_stat.guest_path)
                || macsandbox_vfs::Vfs::is_data_mount_path(&path)
        });
        let obj = ObjInfo {
            name: if al.vol != 0 { "/" } else { &name },
            guest_path: &path_stat.guest_path,
            parent_path: &parent_path,
            stat: path_stat.stat,
            overlay,
            data_volume,
            finder_info: self
                .vfs
                .as_ref()
                .map(|vfs| vfs.finder_info_guest(&path_stat.guest_path))
                .unwrap_or([0u8; 32]),
            dir_entry_count: if path_stat.stat.st_mode & vabi::S_IFMT == vabi::S_IFDIR {
                self.vfs
                    .as_ref()
                    .map(|vfs| vfs.dir_entry_count(&path_stat.guest_path))
                    .unwrap_or(0)
            } else {
                0
            },
        };
        let out = match pack_object(&al, options, &obj) {
            Ok(out) => out,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        self.deliver_attr_buffer(state, buf, buffer_size, options, out);
    }

    /// `getattrlist(220)`.
    pub(crate) fn sys_getattrlist(&mut self, state: &mut GuestState) {
        let (path, alist, buf, size, options) =
            (state.x[0], state.x[1], state.x[2], state.x[3], state.x[4]);
        let args = [path, alist, buf, size, options];
        self.attrlist_path(state, -2, args);
    }

    /// `getattrlistat(476)`.
    pub(crate) fn sys_getattrlistat(&mut self, state: &mut GuestState) {
        let (dirfd, path, alist, buf, size, options) = (
            state.x[0] as i32,
            state.x[1],
            state.x[2],
            state.x[3],
            state.x[4],
            state.x[5],
        );
        let args = [path, alist, buf, size, options];
        self.attrlist_path(state, dirfd, args);
    }

    /// `fgetattrlist(228)`.
    pub(crate) fn sys_fgetattrlist(&mut self, state: &mut GuestState) {
        let (fd, alist, buf, size, options) = (
            state.x[0] as i32,
            state.x[1],
            state.x[2],
            state.x[3],
            state.x[4],
        );
        let al = match self.read_guest_attrlist(alist) {
            Ok(al) => al,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let Ok(buffer_size) = usize::try_from(size) else {
            return_error(state, EFAULT);
            return;
        };
        if fd < 3 || self.vfs.is_none() {
            return_error(state, EBADF);
            return;
        }
        let path_stat = match self.vfs.as_ref().map(|vfs| vfs.fstat_with_path(fd)) {
            Some(Ok(ps)) => ps,
            Some(Err(e)) => {
                return_error(state, e.errno());
                return;
            }
            None => {
                return_error(state, EBADF);
                return;
            }
        };
        if buffer_size < 4 {
            return_error(state, ERANGE);
            return;
        }
        let (parent_path, name) = split_parent_name(&path_stat.guest_path);
        let overlay = self
            .vfs
            .as_ref()
            .is_some_and(|vfs| vfs.guest_path_writable(&path_stat.guest_path));
        let data_volume = self
            .vfs
            .as_ref()
            .is_some_and(|vfs| vfs.guest_path_on_data_volume(&path_stat.guest_path));
        let obj = ObjInfo {
            name: if al.vol != 0 { "/" } else { &name },
            guest_path: &path_stat.guest_path,
            parent_path: &parent_path,
            stat: path_stat.stat,
            overlay,
            data_volume,
            finder_info: self
                .vfs
                .as_ref()
                .map(|vfs| vfs.finder_info_guest(&path_stat.guest_path))
                .unwrap_or([0u8; 32]),
            dir_entry_count: if path_stat.stat.st_mode & vabi::S_IFMT == vabi::S_IFDIR {
                self.vfs
                    .as_ref()
                    .map(|vfs| vfs.dir_entry_count(&path_stat.guest_path))
                    .unwrap_or(0)
            } else {
                0
            },
        };
        let out = match pack_object(&al, options, &obj) {
            Ok(out) => out,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        self.deliver_attr_buffer(state, buf, buffer_size, options, out);
    }

    /// `getattrlistbulk(461)`.
    pub(crate) fn sys_getattrlistbulk(&mut self, state: &mut GuestState) {
        let fd = state.x[0] as i32;
        let alist_addr = state.x[1];
        let buf = state.x[2];
        let buffer_size_raw = state.x[3];
        // XNU's getattrlistbulk always enables extended common attributes.
        let options = state.x[4] | FSOPT_ATTR_CMN_EXTENDED;
        let al = match self.read_guest_attrlist(alist_addr) {
            Ok(al) => al,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if al.vol != 0
            || (al.common & (ATTR_CMN_NAME | ATTR_CMN_RETURNED_ATTRS))
                != (ATTR_CMN_NAME | ATTR_CMN_RETURNED_ATTRS)
        {
            return_error(state, EINVAL);
            return;
        }
        let Ok(buffer_size) = usize::try_from(buffer_size_raw) else {
            return_error(state, EFAULT);
            return;
        };
        let Some(vfs) = self.vfs.as_mut() else {
            return_error(state, EBADF);
            return;
        };
        let (entries, start) = match vfs.dir_attr_entries(fd) {
            Ok(result) => result,
            Err(e) => {
                return_error(state, e.errno());
                return;
            }
        };
        let start_index = usize::try_from(start.max(0)).unwrap_or(usize::MAX);
        let entries: Vec<_> = entries
            .into_iter()
            .filter(|entry| entry.raw_index >= start_index)
            .collect();
        if entries.is_empty() {
            return_value(state, 0);
            return;
        }
        if buffer_size <= MIN_BULK_BUF_REQUIRED {
            return_error(state, ERANGE);
            return;
        }
        let pack_options = options | FSOPT_REPORT_FULLSIZE;
        let mut used = 0usize;
        let mut count = 0u64;
        let mut next_offset = start;
        for entry in &entries {
            let remaining = buffer_size.saturating_sub(used);
            if remaining <= MIN_BULK_BUF_REQUIRED {
                break;
            }
            let overlay = self
                .vfs
                .as_ref()
                .is_some_and(|vfs| vfs.guest_path_writable(&entry.guest_path));
            let data_volume = self
                .vfs
                .as_ref()
                .is_some_and(|vfs| vfs.guest_path_on_data_volume(&entry.guest_path));
            let obj = ObjInfo {
                name: &entry.name,
                guest_path: &entry.guest_path,
                parent_path: &entry.parent_path,
                stat: entry.stat,
                overlay,
                data_volume,
                finder_info: self
                    .vfs
                    .as_ref()
                    .map(|vfs| vfs.finder_info_guest(&entry.guest_path))
                    .unwrap_or([0u8; 32]),
                dir_entry_count: if entry.stat.st_mode & vabi::S_IFMT == vabi::S_IFDIR {
                    self.vfs
                        .as_ref()
                        .map(|vfs| vfs.dir_entry_count(&entry.guest_path))
                        .unwrap_or(0)
                } else {
                    0
                },
            };
            let mut record = match pack_object(&al, pack_options, &obj) {
                Ok(record) => record,
                Err(e) => {
                    return_error(state, e);
                    return;
                }
            };
            let entlen = record.len();
            if entlen > remaining {
                break;
            }
            let pad = (8 - (entlen % 8)) % 8;
            let final_len = if pad > 0 && entlen + pad <= remaining {
                record.resize(entlen + pad, 0);
                entlen + pad
            } else {
                entlen
            };
            record[0..4].copy_from_slice(&(final_len as u32).to_le_bytes());
            if !self
                .memory
                .write_bytes(buf + used as u64, &record[..final_len])
            {
                if count == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                break;
            }
            used += final_len;
            count += 1;
            next_offset = entry.raw_index as i64 + 1;
        }
        if count == 0 {
            return_error(state, ERANGE);
            return;
        }
        if let Some(vfs) = self.vfs.as_mut() {
            let _ = vfs.lseek(fd, next_offset, vabi::SEEK_SET);
        }
        return_value(state, count);
    }
}
