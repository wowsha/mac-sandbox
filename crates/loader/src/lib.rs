//! Mach-O 64 image parser for arm64 and arm64e macOS binaries.
//!
//! The parser accepts thin little-endian 64-bit images and universal ("fat")
//! files (32-bit and 64-bit architecture tables), selecting the arm64e slice
//! when present and otherwise the first arm64 slice. It exposes segment and
//! section headers, the metadata load commands used by dyld (UUID, build
//! version, dylinker, dylibs, symtab, dyld info, export trie, chained fixups,
//! code signature), `nlist_64` symbols, decoded export tries, and a chained
//! fixups model that can iterate and apply rebases/binds to segment bytes.
//!
//! Every offset and size read from the file is bounds-checked; malformed input
//! produces a [`LoaderError`] instead of a panic.

use std::fmt;

pub mod codesign;
pub mod dyld_cache;
pub mod exports;
pub mod fat;
pub mod fixups;
pub mod symtab;
mod util;
#[cfg(test)]
mod tests_pid1;
#[cfg(test)]
mod tests_codesignsec;

pub use exports::{Export, ExportKind};
pub use fat::{
    CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_ARM64_V8, FAT_CIGAM, FAT_CIGAM_64, FAT_MAGIC, FAT_MAGIC_64,
    FatSlice,
};
pub use fixups::{
    ChainStart, ChainedFixup, ChainedFixups, ChainedImport, ChainedSegment, FixupIter, FixupKind,
    PointerAuth,
};
pub use symtab::Symbol;

pub const MH_MAGIC_64: u32 = 0xFEED_FACF;

pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;
/// `CPU_SUBTYPE_ARM64E`: low subtype value of arm64e slices.
pub const CPU_SUBTYPE_ARM64E: u32 = 2;
/// Capability bits in the top byte of `cpusubtype` (`0xff000000`).
pub const CPU_SUBTYPE_MASK: u32 = 0xFF00_0000;
/// Bit indicating the pointer-authentication ABI in `cpusubtype`.
pub const CPU_SUBTYPE_PTRAUTH_ABI: u32 = 0x8000_0000;

pub const MH_EXECUTE: u32 = 2;
pub const MH_DYLIB: u32 = 6;
pub const MH_DYLINKER: u32 = 7;
pub const MH_BUNDLE: u32 = 8;

pub const LC_REQ_DYLD: u32 = 0x8000_0000;

pub const LC_SYMTAB: u32 = 0x2;
pub const LC_LOAD_DYLIB: u32 = 0xC;
pub const LC_ID_DYLIB: u32 = 0xD;
pub const LC_LOAD_DYLINKER: u32 = 0xE;
pub const LC_LOAD_WEAK_DYLIB: u32 = 0x18 | LC_REQ_DYLD;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_UUID: u32 = 0x1B;
pub const LC_CODE_SIGNATURE: u32 = 0x1D;
pub const LC_REEXPORT_DYLIB: u32 = 0x1F | LC_REQ_DYLD;
pub const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
pub const LC_DYLD_INFO: u32 = 0x22;
pub const LC_DYLD_INFO_ONLY: u32 = 0x22 | LC_REQ_DYLD;
pub const LC_LOAD_UPWARD_DYLIB: u32 = 0x23 | LC_REQ_DYLD;
pub const LC_MAIN: u32 = 0x28 | LC_REQ_DYLD;
pub const LC_BUILD_VERSION: u32 = 0x32;
pub const LC_DYLD_EXPORTS_TRIE: u32 = 0x33 | LC_REQ_DYLD;
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x34 | LC_REQ_DYLD;

const HEADER_SIZE: usize = 32;

/// One `section_64` entry inside an `LC_SEGMENT_64` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub sectname: String,
    pub segname: String,
    pub addr: u64,
    pub size: u64,
    /// File offset of the section contents (meaningless for zerofill types).
    pub offset: u32,
    /// Alignment as a power of two.
    pub align: u32,
    pub reloff: u32,
    pub nreloc: u32,
    pub flags: u32,
    pub reserved1: u32,
    pub reserved2: u32,
    pub reserved3: u32,
}

impl Section {
    /// Low byte of `flags`: the section type (`S_REGULAR`, `S_ZEROFILL`, ...).
    pub fn section_type(&self) -> u32 {
        self.flags & 0xff
    }
}

/// One `LC_SEGMENT_64` segment and its sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: u32,
    pub initprot: u32,
    pub nsects: u32,
    pub flags: u32,
    pub sections: Vec<Section>,
}

/// One `build_tool_version` entry from `LC_BUILD_VERSION`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildTool {
    pub tool: u32,
    pub version: u32,
}

/// Parsed `LC_BUILD_VERSION`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildVersion {
    pub platform: u32,
    pub minos: u32,
    pub sdk: u32,
    pub tools: Vec<BuildTool>,
}

/// One `LC_LOAD_DYLIB`-family entry (`LC_ID_DYLIB` is kept separately).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dylib {
    /// The load command constant that introduced this dylib.
    pub cmd: u32,
    pub name: String,
    pub timestamp: u32,
    pub current_version: u32,
    pub compatibility_version: u32,
}

impl Dylib {
    pub fn is_weak(&self) -> bool {
        self.cmd == LC_LOAD_WEAK_DYLIB
    }

    pub fn is_reexport(&self) -> bool {
        self.cmd == LC_REEXPORT_DYLIB
    }

    pub fn is_upward(&self) -> bool {
        self.cmd == LC_LOAD_UPWARD_DYLIB
    }

    pub fn is_lazy(&self) -> bool {
        self.cmd == LC_LAZY_LOAD_DYLIB
    }
}

/// Generic `linkedit_data_command` payload (`LC_DYLD_EXPORTS_TRIE`,
/// `LC_DYLD_CHAINED_FIXUPS`, `LC_CODE_SIGNATURE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkeditData {
    pub dataoff: u32,
    pub datasize: u32,
}

/// Parsed `LC_DYLD_INFO` / `LC_DYLD_INFO_ONLY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DyldInfo {
    pub rebase_off: u32,
    pub rebase_size: u32,
    pub bind_off: u32,
    pub bind_size: u32,
    pub weak_bind_off: u32,
    pub weak_bind_size: u32,
    pub lazy_bind_off: u32,
    pub lazy_bind_size: u32,
    pub export_off: u32,
    pub export_size: u32,
}

/// Parsed `LC_SYMTAB`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SymtabCommand {
    pub symoff: u32,
    pub nsyms: u32,
    pub stroff: u32,
    pub strsize: u32,
}

/// A parsed Mach-O image (thin or one slice of a universal file).
#[derive(Debug, Clone)]
pub struct MachO {
    /// Bytes of the selected Mach-O image. For a universal file this is the
    /// selected slice, not the whole file.
    pub data: Vec<u8>,
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: u32,
    pub flags: u32,
    pub segments: Vec<Segment>,
    /// Guest virtual address of the entry point, or `0` when the image has no
    /// `LC_MAIN` (dylibs, bundles, dylinkers).
    pub entry: u64,
    /// File offset of the entry point from `LC_MAIN`, or `0` when absent.
    pub entry_offset: u64,

    /// `LC_UUID` payload.
    pub uuid: Option<[u8; 16]>,
    pub build_version: Option<BuildVersion>,
    /// Path from `LC_LOAD_DYLINKER` (usually `/usr/lib/dyld`).
    pub dylinker: Option<String>,
    /// `LC_ID_DYLIB`, when present.
    pub id_dylib: Option<Dylib>,
    /// `LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB`,
    /// `LC_LAZY_LOAD_DYLIB` and `LC_LOAD_UPWARD_DYLIB` in load-command order.
    /// Library ordinal `n` (1-based) refers to `dylibs[n - 1]`.
    pub dylibs: Vec<Dylib>,
    pub symtab: Option<SymtabCommand>,
    /// Decoded `nlist_64` entries (empty when there is no `LC_SYMTAB`).
    pub symbols: Vec<Symbol>,
    pub dyld_info: Option<DyldInfo>,
    pub exports_trie: Option<LinkeditData>,
    pub chained_fixups: Option<LinkeditData>,
    pub code_signature: Option<LinkeditData>,
    /// Decoded exports from `LC_DYLD_EXPORTS_TRIE` (or the `LC_DYLD_INFO`
    /// export stream when the trie command is absent).
    pub exports: Vec<Export>,
    /// Parsed chained fixups when `LC_DYLD_CHAINED_FIXUPS` is present.
    pub fixups: Option<ChainedFixups>,

    /// True when the image came from a universal file.
    pub is_fat: bool,
    /// All architecture entries of the universal header (empty for thin files).
    pub fat_slices: Vec<FatSlice>,
    /// The universal entry this image was parsed from (`None` for thin files).
    pub selected_slice: Option<FatSlice>,
}

impl MachO {
    /// Parses a Mach-O image from `data`, which may be thin or universal.
    ///
    /// Universal files select the arm64e slice first, then any arm64 slice.
    pub fn parse(data: Vec<u8>) -> Result<Self, LoaderError> {
        if data.len() < 4 {
            return Err(LoaderError::TooSmall);
        }
        if fat::fat_magic(&data).is_some() {
            let slices = fat::parse_fat_slices(&data)?;
            let index = fat::select_slice_index(&slices).ok_or(LoaderError::NoSupportedSlice)?;
            let selected = slices[index];
            let out_of_bounds = LoaderError::SliceOutOfBounds { index };
            let start = usize::try_from(selected.offset).map_err(|_| out_of_bounds.clone())?;
            let size = usize::try_from(selected.size).map_err(|_| out_of_bounds.clone())?;
            let end = start.checked_add(size).ok_or(out_of_bounds)?;
            let slice = data
                .get(start..end)
                .ok_or(LoaderError::SliceOutOfBounds { index })?;
            let mut macho = Self::parse_thin(slice.to_vec())?;
            macho.is_fat = true;
            macho.fat_slices = slices;
            macho.selected_slice = Some(selected);
            return Ok(macho);
        }
        Self::parse_thin(data)
    }

    fn parse_thin(data: Vec<u8>) -> Result<Self, LoaderError> {
        if data.len() < HEADER_SIZE {
            return Err(LoaderError::TooSmall);
        }
        let header_u32 = |off: usize| -> Result<u32, LoaderError> {
            util::read_u32(&data, off).ok_or(LoaderError::TooSmall)
        };

        let magic = header_u32(0)?;
        if magic != MH_MAGIC_64 {
            return Err(LoaderError::BadMagic(magic));
        }
        let cputype = header_u32(4)?;
        if cputype != CPU_TYPE_ARM64 {
            return Err(LoaderError::UnsupportedCpu(cputype));
        }
        let cpusubtype = header_u32(8)?;
        let filetype = header_u32(12)?;
        if !matches!(filetype, MH_EXECUTE | MH_DYLIB | MH_DYLINKER | MH_BUNDLE) {
            return Err(LoaderError::UnsupportedFileType(filetype));
        }
        let ncmds = header_u32(16)?;
        let sizeofcmds = header_u32(20)?;
        let flags = header_u32(24)?;

        let cmds_end = HEADER_SIZE
            .checked_add(sizeofcmds as usize)
            .ok_or(LoaderError::Truncated("load commands"))?;
        if cmds_end > data.len() {
            return Err(LoaderError::Truncated("load commands"));
        }

        let mut segments: Vec<Segment> = Vec::new();
        let mut entry_offset: Option<u64> = None;
        let mut uuid: Option<[u8; 16]> = None;
        let mut build_version: Option<BuildVersion> = None;
        let mut dylinker: Option<String> = None;
        let mut id_dylib: Option<Dylib> = None;
        let mut dylibs: Vec<Dylib> = Vec::new();
        let mut symtab: Option<SymtabCommand> = None;
        let mut dyld_info: Option<DyldInfo> = None;
        let mut exports_trie: Option<LinkeditData> = None;
        let mut chained_fixups: Option<LinkeditData> = None;
        let mut code_signature: Option<LinkeditData> = None;

        let mut off = HEADER_SIZE;
        for index in 0..ncmds {
            let index_usize = index as usize;
            if off
                .checked_add(8)
                .is_none_or(|header_end| header_end > cmds_end)
            {
                return Err(LoaderError::BadLoadCommand {
                    index: index_usize,
                    reason: "command header past sizeofcmds",
                });
            }
            let cmd = util::read_u32(&data, off).ok_or(LoaderError::BadLoadCommand {
                index: index_usize,
                reason: "command header past sizeofcmds",
            })?;
            let cmdsize = util::read_u32(&data, off + 4).ok_or(LoaderError::BadLoadCommand {
                index: index_usize,
                reason: "command header past sizeofcmds",
            })? as usize;
            if cmdsize < 8
                || off
                    .checked_add(cmdsize)
                    .is_none_or(|cmd_end| cmd_end > cmds_end)
            {
                return Err(LoaderError::BadLoadCommand {
                    index: index_usize,
                    reason: "invalid cmdsize",
                });
            }
            let cmd_data = &data[off..off + cmdsize];

            let bad = |reason: &'static str| LoaderError::BadLoadCommand {
                index: index_usize,
                reason,
            };
            let cmd_u32 = |rel: usize| -> Result<u32, LoaderError> {
                util::read_u32(cmd_data, rel).ok_or_else(|| bad("command truncated"))
            };
            let cmd_u64 = |rel: usize| -> Result<u64, LoaderError> {
                util::read_u64(cmd_data, rel).ok_or_else(|| bad("command truncated"))
            };

            match cmd {
                LC_SEGMENT_64 => {
                    if cmdsize < 72 {
                        return Err(bad("LC_SEGMENT_64 shorter than 72 bytes"));
                    }
                    let name = util::fixed_name(&cmd_data[8..24]);
                    let vmaddr = cmd_u64(24)?;
                    let vmsize = cmd_u64(32)?;
                    let fileoff = cmd_u64(40)?;
                    let filesize = cmd_u64(48)?;
                    let maxprot = cmd_u32(56)?;
                    let initprot = cmd_u32(60)?;
                    let nsects = cmd_u32(64)?;
                    let seg_flags = cmd_u32(68)?;

                    let sections_bytes = (nsects as usize)
                        .checked_mul(80)
                        .ok_or_else(|| bad("section count overflow"))?;
                    let sections_end = 72usize
                        .checked_add(sections_bytes)
                        .ok_or_else(|| bad("section count overflow"))?;
                    if cmdsize < sections_end {
                        return Err(bad("sections past cmdsize"));
                    }
                    let mut sections = Vec::with_capacity(nsects as usize);
                    for s in 0..nsects as usize {
                        let base = 72 + s * 80;
                        let sect = &cmd_data[base..base + 80];
                        sections.push(Section {
                            sectname: util::fixed_name(&sect[0..16]),
                            segname: util::fixed_name(&sect[16..32]),
                            addr: util::read_u64(sect, 32)
                                .ok_or_else(|| bad("command truncated"))?,
                            size: util::read_u64(sect, 40)
                                .ok_or_else(|| bad("command truncated"))?,
                            offset: util::read_u32(sect, 48)
                                .ok_or_else(|| bad("command truncated"))?,
                            align: util::read_u32(sect, 52)
                                .ok_or_else(|| bad("command truncated"))?,
                            reloff: util::read_u32(sect, 56)
                                .ok_or_else(|| bad("command truncated"))?,
                            nreloc: util::read_u32(sect, 60)
                                .ok_or_else(|| bad("command truncated"))?,
                            flags: util::read_u32(sect, 64)
                                .ok_or_else(|| bad("command truncated"))?,
                            reserved1: util::read_u32(sect, 68)
                                .ok_or_else(|| bad("command truncated"))?,
                            reserved2: util::read_u32(sect, 72)
                                .ok_or_else(|| bad("command truncated"))?,
                            reserved3: util::read_u32(sect, 76)
                                .ok_or_else(|| bad("command truncated"))?,
                        });
                    }

                    if fileoff > data.len() as u64 {
                        return Err(LoaderError::SegmentOutOfBounds { index: index_usize });
                    }
                    if filesize > 0 {
                        let end = fileoff
                            .checked_add(filesize)
                            .ok_or(LoaderError::SegmentOutOfBounds { index: index_usize })?;
                        if end > data.len() as u64 {
                            return Err(LoaderError::SegmentOutOfBounds { index: index_usize });
                        }
                        if filesize > vmsize {
                            return Err(bad("filesize exceeds vmsize"));
                        }
                    }
                    segments.push(Segment {
                        name,
                        vmaddr,
                        vmsize,
                        fileoff,
                        filesize,
                        maxprot,
                        initprot,
                        nsects,
                        flags: seg_flags,
                        sections,
                    });
                }
                LC_MAIN => {
                    if cmdsize < 24 {
                        return Err(bad("LC_MAIN shorter than 24 bytes"));
                    }
                    entry_offset = Some(cmd_u64(8)?);
                }
                LC_UUID => {
                    if cmdsize < 24 {
                        return Err(bad("LC_UUID shorter than 24 bytes"));
                    }
                    let mut bytes = [0u8; 16];
                    bytes.copy_from_slice(&cmd_data[8..24]);
                    uuid = Some(bytes);
                }
                LC_BUILD_VERSION => {
                    if cmdsize < 24 {
                        return Err(bad("LC_BUILD_VERSION shorter than 24 bytes"));
                    }
                    let platform = cmd_u32(8)?;
                    let minos = cmd_u32(12)?;
                    let sdk = cmd_u32(16)?;
                    let ntools = cmd_u32(20)?;
                    let tools_bytes = (ntools as usize)
                        .checked_mul(8)
                        .ok_or_else(|| bad("build tool count overflow"))?;
                    let tools_end = 24usize
                        .checked_add(tools_bytes)
                        .ok_or_else(|| bad("build tool count overflow"))?;
                    if cmdsize < tools_end {
                        return Err(bad("build tools past cmdsize"));
                    }
                    let mut tools = Vec::with_capacity(ntools as usize);
                    for t in 0..ntools as usize {
                        let base = 24 + t * 8;
                        tools.push(BuildTool {
                            tool: util::read_u32(cmd_data, base)
                                .ok_or_else(|| bad("command truncated"))?,
                            version: util::read_u32(cmd_data, base + 4)
                                .ok_or_else(|| bad("command truncated"))?,
                        });
                    }
                    build_version = Some(BuildVersion {
                        platform,
                        minos,
                        sdk,
                        tools,
                    });
                }
                LC_LOAD_DYLINKER => {
                    if cmdsize < 12 {
                        return Err(bad("LC_LOAD_DYLINKER shorter than 12 bytes"));
                    }
                    let name_off = cmd_u32(8)? as usize;
                    if name_off < 12 || name_off >= cmdsize {
                        return Err(bad("dylinker name offset out of range"));
                    }
                    let (name, _) = util::read_cstr(cmd_data, name_off)
                        .ok_or_else(|| bad("unterminated dylinker name"))?;
                    dylinker = Some(name);
                }
                LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LAZY_LOAD_DYLIB
                | LC_LOAD_UPWARD_DYLIB | LC_ID_DYLIB => {
                    if cmdsize < 24 {
                        return Err(bad("dylib command shorter than 24 bytes"));
                    }
                    let name_off = cmd_u32(8)? as usize;
                    let timestamp = cmd_u32(12)?;
                    let current_version = cmd_u32(16)?;
                    let compatibility_version = cmd_u32(20)?;
                    if name_off < 24 || name_off >= cmdsize {
                        return Err(bad("dylib name offset out of range"));
                    }
                    let (name, _) = util::read_cstr(cmd_data, name_off)
                        .ok_or_else(|| bad("unterminated dylib name"))?;
                    let dylib = Dylib {
                        cmd,
                        name,
                        timestamp,
                        current_version,
                        compatibility_version,
                    };
                    if cmd == LC_ID_DYLIB {
                        id_dylib = Some(dylib);
                    } else {
                        dylibs.push(dylib);
                    }
                }
                LC_SYMTAB => {
                    if cmdsize < 24 {
                        return Err(bad("LC_SYMTAB shorter than 24 bytes"));
                    }
                    let cmd_symtab = SymtabCommand {
                        symoff: cmd_u32(8)?,
                        nsyms: cmd_u32(12)?,
                        stroff: cmd_u32(16)?,
                        strsize: cmd_u32(20)?,
                    };
                    check_range(
                        &data,
                        u64::from(cmd_symtab.symoff),
                        u64::from(cmd_symtab.nsyms) * symtab::NLIST_64_SIZE as u64,
                        "symbol table",
                    )?;
                    check_range(
                        &data,
                        u64::from(cmd_symtab.stroff),
                        u64::from(cmd_symtab.strsize),
                        "string table",
                    )?;
                    symtab = Some(cmd_symtab);
                }
                LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                    if cmdsize < 48 {
                        return Err(bad("LC_DYLD_INFO shorter than 48 bytes"));
                    }
                    let info = DyldInfo {
                        rebase_off: cmd_u32(8)?,
                        rebase_size: cmd_u32(12)?,
                        bind_off: cmd_u32(16)?,
                        bind_size: cmd_u32(20)?,
                        weak_bind_off: cmd_u32(24)?,
                        weak_bind_size: cmd_u32(28)?,
                        lazy_bind_off: cmd_u32(32)?,
                        lazy_bind_size: cmd_u32(36)?,
                        export_off: cmd_u32(40)?,
                        export_size: cmd_u32(44)?,
                    };
                    for (off, size, what) in [
                        (info.rebase_off, info.rebase_size, "dyld rebase info"),
                        (info.bind_off, info.bind_size, "dyld bind info"),
                        (
                            info.weak_bind_off,
                            info.weak_bind_size,
                            "dyld weak bind info",
                        ),
                        (
                            info.lazy_bind_off,
                            info.lazy_bind_size,
                            "dyld lazy bind info",
                        ),
                        (info.export_off, info.export_size, "dyld export info"),
                    ] {
                        check_range(&data, u64::from(off), u64::from(size), what)?;
                    }
                    dyld_info = Some(info);
                }
                LC_DYLD_EXPORTS_TRIE => {
                    if cmdsize < 16 {
                        return Err(bad("LC_DYLD_EXPORTS_TRIE shorter than 16 bytes"));
                    }
                    let payload = LinkeditData {
                        dataoff: cmd_u32(8)?,
                        datasize: cmd_u32(12)?,
                    };
                    check_range(
                        &data,
                        u64::from(payload.dataoff),
                        u64::from(payload.datasize),
                        "export trie",
                    )?;
                    exports_trie = Some(payload);
                }
                LC_DYLD_CHAINED_FIXUPS => {
                    if cmdsize < 16 {
                        return Err(bad("LC_DYLD_CHAINED_FIXUPS shorter than 16 bytes"));
                    }
                    let payload = LinkeditData {
                        dataoff: cmd_u32(8)?,
                        datasize: cmd_u32(12)?,
                    };
                    check_range(
                        &data,
                        u64::from(payload.dataoff),
                        u64::from(payload.datasize),
                        "chained fixups",
                    )?;
                    chained_fixups = Some(payload);
                }
                LC_CODE_SIGNATURE => {
                    if cmdsize < 16 {
                        return Err(bad("LC_CODE_SIGNATURE shorter than 16 bytes"));
                    }
                    let payload = LinkeditData {
                        dataoff: cmd_u32(8)?,
                        datasize: cmd_u32(12)?,
                    };
                    check_range(
                        &data,
                        u64::from(payload.dataoff),
                        u64::from(payload.datasize),
                        "code signature",
                    )?;
                    code_signature = Some(payload);
                }
                _ => {
                    // Unknown or uninteresting commands are skipped.
                }
            }

            off += cmdsize;
        }

        let symbols = match &symtab {
            Some(cmd) => symtab::parse_symbols(&data, cmd)?,
            None => Vec::new(),
        };

        let exports = if let Some(trie) = exports_trie.filter(|t| t.datasize > 0) {
            exports::parse_export_trie(checked_slice(&data, trie.dataoff, trie.datasize))?
        } else if let Some(info) = dyld_info.filter(|d| d.export_size > 0) {
            exports::parse_export_trie(checked_slice(&data, info.export_off, info.export_size))?
        } else {
            Vec::new()
        };

        let fixups = match &chained_fixups {
            Some(cmd) => Some(ChainedFixups::parse(checked_slice(
                &data,
                cmd.dataoff,
                cmd.datasize,
            ))?),
            None => None,
        };

        let (entry, resolved_entry_offset) = match entry_offset {
            Some(off) => {
                if !off.is_multiple_of(4) {
                    return Err(LoaderError::EntryOutsideSegments(off));
                }
                let mut entry = None;
                for seg in &segments {
                    if off >= seg.fileoff && off < seg.fileoff.saturating_add(seg.filesize) {
                        let delta = off - seg.fileoff;
                        if delta >= seg.vmsize {
                            return Err(LoaderError::EntryOutsideSegments(off));
                        }
                        let Some(addr) = seg.vmaddr.checked_add(delta) else {
                            return Err(LoaderError::EntryOutsideSegments(off));
                        };
                        entry = Some(addr);
                        break;
                    }
                }
                let entry = entry.ok_or(LoaderError::EntryOutsideSegments(off))?;
                (entry, off)
            }
            None => {
                if filetype == MH_EXECUTE {
                    return Err(LoaderError::MissingEntry);
                }
                (0, 0)
            }
        };

        Ok(Self {
            data,
            cputype,
            cpusubtype,
            filetype,
            flags,
            segments,
            entry,
            entry_offset: resolved_entry_offset,
            uuid,
            build_version,
            dylinker,
            id_dylib,
            dylibs,
            symtab,
            symbols,
            dyld_info,
            exports_trie,
            chained_fixups,
            code_signature,
            exports,
            fixups,
            is_fat: false,
            fat_slices: Vec::new(),
            selected_slice: None,
        })
    }

    /// Returns the file bytes backing `segment`.
    pub fn segment_bytes(&self, segment: &Segment) -> &[u8] {
        let Ok(start) = usize::try_from(segment.fileoff) else {
            return &[];
        };
        let Ok(len) = usize::try_from(segment.filesize) else {
            return &[];
        };
        let Some(end) = start.checked_add(len) else {
            return &[];
        };
        self.data.get(start..end).unwrap_or(&[])
    }

    /// Returns the bytes described by a linkedit data command.
    pub fn linkedit_bytes(&self, payload: &LinkeditData) -> &[u8] {
        checked_slice(&self.data, payload.dataoff, payload.datasize)
    }

    /// Finds a segment by name.
    pub fn segment(&self, name: &str) -> Option<&Segment> {
        self.segments.iter().find(|s| s.name == name)
    }

    /// Finds a section by its segment and section names.
    pub fn section(&self, segname: &str, sectname: &str) -> Option<&Section> {
        self.segments
            .iter()
            .filter(|s| s.name == segname)
            .flat_map(|s| s.sections.iter())
            .find(|s| s.sectname == sectname)
    }

    /// The image's preferred load address: the `__TEXT` segment `vmaddr`, or
    /// the lowest segment `vmaddr` when there is no `__TEXT` segment.
    pub fn preferred_load_address(&self) -> u64 {
        if let Some(text) = self.segment("__TEXT") {
            return text.vmaddr;
        }
        self.segments.iter().map(|s| s.vmaddr).min().unwrap_or(0)
    }

    /// True when the CPU subtype identifies an arm64e slice.
    pub fn is_arm64e(&self) -> bool {
        fat::is_arm64e_cpu(self.cputype, self.cpusubtype)
    }

    /// True when the ptrauth ABI bit is set in `cpusubtype`.
    pub fn uses_ptrauth_abi(&self) -> bool {
        self.cpusubtype & CPU_SUBTYPE_PTRAUTH_ABI != 0
    }

    /// Looks up the first non-debug symbol with the given name.
    pub fn lookup_symbol(&self, name: &str) -> Option<&Symbol> {
        self.symbols
            .iter()
            .find(|symbol| !symbol.is_debug() && symbol.name == name)
    }

    /// Looks up an exported symbol by name.
    pub fn export(&self, name: &str) -> Option<&Export> {
        self.exports.iter().find(|export| export.name == name)
    }

    /// Raw embedded code-signature bytes from `LC_CODE_SIGNATURE`.
    pub fn code_signature_bytes(&self) -> &[u8] {
        match self.code_signature {
            Some(payload) => self.linkedit_bytes(&payload),
            None => &[],
        }
    }

    /// Parsed code-signing metadata (cdhash, identifier, team id, flags,
    /// platform byte and XML/DER entitlements) from the embedded signature.
    pub fn code_signature_info(&self) -> Option<codesign::CodeSignatureInfo> {
        let payload = self.code_signature?;
        codesign::parse_code_signature(self.linkedit_bytes(&payload))
    }

    /// Derived 20-byte code-directory hash for `apple[]` `executable_cdhash=`.
    ///
    /// Uses the primary (or first valid alternate) CodeDirectory from the
    /// embedded signature when present and parseable, otherwise a
    /// deterministic SHA-256 truncation of the selected Mach-O image bytes.
    pub fn executable_cdhash(&self) -> [u8; codesign::CDHASH_LEN] {
        self.code_signature_info()
            .map(|info| info.cdhash)
            .unwrap_or_else(|| codesign::fallback_cdhash(&self.data))
    }

    /// Derived 20-byte boot-session hash for `apple[]`
    /// `executable_boothash=`, deterministic for a given main image.
    pub fn executable_boothash(&self) -> [u8; codesign::BOOTHASH_LEN] {
        codesign::boothash_from_cdhash(&self.executable_cdhash())
    }
}

/// Validates that `[offset, offset + size)` fits in `data`. A zero size is
/// treated as an unused range and is always accepted.
fn check_range(data: &[u8], offset: u64, size: u64, what: &'static str) -> Result<(), LoaderError> {
    if size == 0 {
        return Ok(());
    }
    let end = offset
        .checked_add(size)
        .ok_or(LoaderError::DataOutOfBounds { what, offset, size })?;
    if end > data.len() as u64 {
        return Err(LoaderError::DataOutOfBounds { what, offset, size });
    }
    Ok(())
}

/// Returns the subslice for an already-validated `(offset, size)` pair.
fn checked_slice(data: &[u8], offset: u32, size: u32) -> &[u8] {
    if size == 0 {
        return &[];
    }
    let start = offset as usize;
    let Some(end) = start.checked_add(size as usize) else {
        return &[];
    };
    data.get(start..end).unwrap_or(&[])
}

/// Why a Mach-O image could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoaderError {
    TooSmall,
    BadMagic(u32),
    UnsupportedCpu(u32),
    UnsupportedFileType(u32),
    Truncated(&'static str),
    BadLoadCommand {
        index: usize,
        reason: &'static str,
    },
    SegmentOutOfBounds {
        index: usize,
    },
    MissingEntry,
    EntryOutsideSegments(u64),
    BadFatHeader(&'static str),
    SliceOutOfBounds {
        index: usize,
    },
    NoSupportedSlice,
    DataOutOfBounds {
        what: &'static str,
        offset: u64,
        size: u64,
    },
    InvalidSymtab(&'static str),
    InvalidExportTrie(&'static str),
    InvalidChainedFixups(&'static str),
    UnsupportedPointerFormat(u16),
    UnsupportedImportsFormat(u32),
    UnsupportedSymbolsFormat(u32),
    UnresolvedBind {
        ordinal: u32,
        name: String,
    },
}

impl fmt::Display for LoaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoaderError::TooSmall => write!(f, "file is smaller than a mach_header_64"),
            LoaderError::BadMagic(m) => write!(f, "not a 64-bit Mach-O (magic {m:#010x})"),
            LoaderError::UnsupportedCpu(c) => write!(f, "unsupported CPU type {c:#010x}"),
            LoaderError::UnsupportedFileType(t) => write!(f, "unsupported Mach-O file type {t}"),
            LoaderError::Truncated(what) => write!(f, "truncated {what}"),
            LoaderError::BadLoadCommand { index, reason } => {
                write!(f, "load command {index}: {reason}")
            }
            LoaderError::SegmentOutOfBounds { index } => {
                write!(f, "segment {index} extends past the end of the file")
            }
            LoaderError::MissingEntry => write!(f, "image has no LC_MAIN entry point"),
            LoaderError::EntryOutsideSegments(off) => {
                write!(f, "entry offset {off:#x} is outside every segment")
            }
            LoaderError::BadFatHeader(reason) => write!(f, "bad universal header: {reason}"),
            LoaderError::SliceOutOfBounds { index } => {
                write!(
                    f,
                    "universal binary slice {index} extends past the end of the file"
                )
            }
            LoaderError::NoSupportedSlice => {
                write!(f, "universal binary has no arm64 or arm64e slice")
            }
            LoaderError::DataOutOfBounds { what, offset, size } => write!(
                f,
                "{what} at offset {offset:#x} with size {size:#x} extends past the end of the file"
            ),
            LoaderError::InvalidSymtab(reason) => write!(f, "malformed symbol table: {reason}"),
            LoaderError::InvalidExportTrie(reason) => {
                write!(f, "malformed export trie: {reason}")
            }
            LoaderError::InvalidChainedFixups(reason) => {
                write!(f, "malformed chained fixups: {reason}")
            }
            LoaderError::UnsupportedPointerFormat(format) => {
                write!(f, "unsupported chained fixups pointer format {format}")
            }
            LoaderError::UnsupportedImportsFormat(format) => {
                write!(f, "unsupported chained fixups imports format {format}")
            }
            LoaderError::UnsupportedSymbolsFormat(format) => write!(
                f,
                "unsupported chained fixups symbols format {format} (only uncompressed is supported)"
            ),
            LoaderError::UnresolvedBind { ordinal, name } => {
                write!(f, "bind ordinal {ordinal} ({name}) was not resolved")
            }
        }
    }
}

impl std::error::Error for LoaderError {}

#[cfg(test)]
mod tests {
    use super::*;
    use macsandbox_fixture::hello_macho;

    const CPU_TYPE_X86_64: u32 = 0x0100_0007;

    fn put_u32(buf: &mut [u8], off: usize, value: u32) {
        buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(buf: &mut [u8], off: usize, value: u64) {
        buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn put_fixed(buf: &mut [u8], off: usize, name: &str) {
        let bytes = name.as_bytes();
        assert!(bytes.len() <= 16);
        buf[off..off + bytes.len()].copy_from_slice(bytes);
    }

    fn align8(value: usize) -> usize {
        (value + 7) & !7
    }

    fn lc_main(entryoff: u64) -> Vec<u8> {
        let mut out = vec![0u8; 24];
        put_u32(&mut out, 0, LC_MAIN);
        put_u32(&mut out, 4, 24);
        put_u64(&mut out, 8, entryoff);
        out
    }

    fn lc_uuid(uuid: [u8; 16]) -> Vec<u8> {
        let mut out = vec![0u8; 24];
        put_u32(&mut out, 0, LC_UUID);
        put_u32(&mut out, 4, 24);
        out[8..24].copy_from_slice(&uuid);
        out
    }

    fn lc_build_version(platform: u32, minos: u32, sdk: u32, tools: &[(u32, u32)]) -> Vec<u8> {
        let cmdsize = 24 + tools.len() * 8;
        let mut out = vec![0u8; cmdsize];
        put_u32(&mut out, 0, LC_BUILD_VERSION);
        put_u32(&mut out, 4, cmdsize as u32);
        put_u32(&mut out, 8, platform);
        put_u32(&mut out, 12, minos);
        put_u32(&mut out, 16, sdk);
        put_u32(&mut out, 20, tools.len() as u32);
        for (i, &(tool, version)) in tools.iter().enumerate() {
            put_u32(&mut out, 24 + i * 8, tool);
            put_u32(&mut out, 28 + i * 8, version);
        }
        out
    }

    fn lc_dylinker(path: &str) -> Vec<u8> {
        let name_off = 12usize;
        let cmdsize = align8(name_off + path.len() + 1);
        let mut out = vec![0u8; cmdsize];
        put_u32(&mut out, 0, LC_LOAD_DYLINKER);
        put_u32(&mut out, 4, cmdsize as u32);
        put_u32(&mut out, 8, name_off as u32);
        out[name_off..name_off + path.len()].copy_from_slice(path.as_bytes());
        out
    }

    fn lc_dylib(cmd: u32, name: &str, timestamp: u32, current: u32, compat: u32) -> Vec<u8> {
        let name_off = 24usize;
        let cmdsize = align8(name_off + name.len() + 1);
        let mut out = vec![0u8; cmdsize];
        put_u32(&mut out, 0, cmd);
        put_u32(&mut out, 4, cmdsize as u32);
        put_u32(&mut out, 8, name_off as u32);
        put_u32(&mut out, 12, timestamp);
        put_u32(&mut out, 16, current);
        put_u32(&mut out, 20, compat);
        out[name_off..name_off + name.len()].copy_from_slice(name.as_bytes());
        out
    }

    fn lc_symtab(symoff: u32, nsyms: u32, stroff: u32, strsize: u32) -> Vec<u8> {
        let mut out = vec![0u8; 24];
        put_u32(&mut out, 0, LC_SYMTAB);
        put_u32(&mut out, 4, 24);
        put_u32(&mut out, 8, symoff);
        put_u32(&mut out, 12, nsyms);
        put_u32(&mut out, 16, stroff);
        put_u32(&mut out, 20, strsize);
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn lc_dyld_info(
        cmd: u32,
        rebase: (u32, u32),
        bind: (u32, u32),
        weak_bind: (u32, u32),
        lazy_bind: (u32, u32),
        export: (u32, u32),
    ) -> Vec<u8> {
        let mut out = vec![0u8; 48];
        put_u32(&mut out, 0, cmd);
        put_u32(&mut out, 4, 48);
        for (i, value) in [
            rebase.0,
            rebase.1,
            bind.0,
            bind.1,
            weak_bind.0,
            weak_bind.1,
            lazy_bind.0,
            lazy_bind.1,
            export.0,
            export.1,
        ]
        .into_iter()
        .enumerate()
        {
            put_u32(&mut out, 8 + i * 4, value);
        }
        out
    }

    fn lc_linkedit(cmd: u32, dataoff: u32, datasize: u32) -> Vec<u8> {
        let mut out = vec![0u8; 16];
        put_u32(&mut out, 0, cmd);
        put_u32(&mut out, 4, 16);
        put_u32(&mut out, 8, dataoff);
        put_u32(&mut out, 12, datasize);
        out
    }

    fn lc_unknown() -> Vec<u8> {
        let mut out = vec![0u8; 16];
        put_u32(&mut out, 0, 0x7777);
        put_u32(&mut out, 4, 16);
        out
    }

    fn section64(
        sectname: &str,
        segname: &str,
        addr: u64,
        size: u64,
        offset: u32,
        align: u32,
        flags: u32,
    ) -> Vec<u8> {
        let mut out = vec![0u8; 80];
        put_fixed(&mut out, 0, sectname);
        put_fixed(&mut out, 16, segname);
        put_u64(&mut out, 32, addr);
        put_u64(&mut out, 40, size);
        put_u32(&mut out, 48, offset);
        put_u32(&mut out, 52, align);
        put_u32(&mut out, 64, flags);
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn segment64(
        name: &str,
        vmaddr: u64,
        vmsize: u64,
        fileoff: u64,
        filesize: u64,
        maxprot: u32,
        initprot: u32,
        sections: &[Vec<u8>],
    ) -> Vec<u8> {
        let cmdsize = 72 + sections.len() * 80;
        let mut out = vec![0u8; cmdsize];
        put_u32(&mut out, 0, LC_SEGMENT_64);
        put_u32(&mut out, 4, cmdsize as u32);
        put_fixed(&mut out, 8, name);
        put_u64(&mut out, 24, vmaddr);
        put_u64(&mut out, 32, vmsize);
        put_u64(&mut out, 40, fileoff);
        put_u64(&mut out, 48, filesize);
        put_u32(&mut out, 56, maxprot);
        put_u32(&mut out, 60, initprot);
        put_u32(&mut out, 64, sections.len() as u32);
        for (i, section) in sections.iter().enumerate() {
            out[72 + i * 80..72 + (i + 1) * 80].copy_from_slice(section);
        }
        out
    }

    /// Builds a synthetic Mach-O. `make_cmds(payload_off, total_file_len)` is
    /// called twice: once with zeros to learn the command sizes, then with the
    /// real offsets. Command sizes must not depend on the patched values.
    fn build_image<F>(
        cputype: u32,
        cpusubtype: u32,
        filetype: u32,
        flags: u32,
        payload: &[u8],
        make_cmds: F,
    ) -> Vec<u8>
    where
        F: Fn(u32, u64) -> Vec<Vec<u8>>,
    {
        let probe = make_cmds(0, 0);
        let sizeofcmds: usize = probe.iter().map(Vec::len).sum();
        let payload_off = 32 + sizeofcmds;
        let total = (payload_off + payload.len()) as u64;
        let cmds = make_cmds(payload_off as u32, total);
        let actual_size: usize = cmds.iter().map(Vec::len).sum();
        assert_eq!(actual_size, sizeofcmds, "command sizes must be stable");

        let mut out = vec![0u8; 32];
        put_u32(&mut out, 0, MH_MAGIC_64);
        put_u32(&mut out, 4, cputype);
        put_u32(&mut out, 8, cpusubtype);
        put_u32(&mut out, 12, filetype);
        put_u32(&mut out, 16, cmds.len() as u32);
        put_u32(&mut out, 20, sizeofcmds as u32);
        put_u32(&mut out, 24, flags);
        put_u32(&mut out, 28, 0);
        for cmd in cmds {
            out.extend_from_slice(&cmd);
        }
        assert_eq!(out.len(), payload_off);
        out.extend_from_slice(payload);
        out
    }

    fn simple_macho(cputype: u32, cpusubtype: u32, filetype: u32) -> Vec<u8> {
        build_image(cputype, cpusubtype, filetype, 0, &[], |_, total| {
            let seg = segment64("__TEXT", 0x1_0000_0000, 0x4000, 0, total, 7, 5, &[]);
            if filetype == MH_EXECUTE {
                vec![seg, lc_main(0)]
            } else {
                vec![seg]
            }
        })
    }

    fn make_fat_be(slices: &[(u32, u32, Vec<u8>)], is64: bool) -> Vec<u8> {
        let entry_size = if is64 { 32 } else { 20 };
        let table_end = 8 + slices.len() * entry_size;
        let data_start = (table_end + 15) & !15;
        let mut table = Vec::new();
        let mut body = Vec::new();
        let puts = |value: u32| value.to_be_bytes();
        table.extend_from_slice(&if is64 { FAT_MAGIC_64 } else { FAT_MAGIC }.to_be_bytes());
        table.extend_from_slice(&puts(slices.len() as u32));
        let mut data_offset = data_start;
        for (cputype, cpusubtype, bytes) in slices {
            table.extend_from_slice(&puts(*cputype));
            table.extend_from_slice(&puts(*cpusubtype));
            if is64 {
                table.extend_from_slice(&(data_offset as u64).to_be_bytes());
                table.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
                table.extend_from_slice(&puts(4));
                table.extend_from_slice(&puts(0));
            } else {
                table.extend_from_slice(&puts(data_offset as u32));
                table.extend_from_slice(&puts(bytes.len() as u32));
                table.extend_from_slice(&puts(2));
            }
            body.resize(data_offset - data_start, 0);
            body.extend_from_slice(bytes);
            data_offset += bytes.len();
        }
        table.resize(data_start, 0);
        table.extend_from_slice(&body);
        table
    }

    fn push_uleb(mut value: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    /// Trie with a single export: root -> edge `name` -> leaf(flags, value).
    fn single_export_trie(name: &str, flags: u64, value: u64) -> Vec<u8> {
        let mut root = vec![0u8, 1];
        root.extend_from_slice(name.as_bytes());
        root.push(0);
        let padded = |v: u32| -> [u8; 4] {
            [
                ((v & 0x7f) | 0x80) as u8,
                (((v >> 7) & 0x7f) | 0x80) as u8,
                (((v >> 14) & 0x7f) | 0x80) as u8,
                ((v >> 21) & 0x0f) as u8,
            ]
        };
        let child_offset = root.len() + 4;
        root.extend_from_slice(&padded(child_offset as u32));
        let mut payload = Vec::new();
        push_uleb(flags, &mut payload);
        push_uleb(value, &mut payload);
        let mut leaf = Vec::new();
        push_uleb(payload.len() as u64, &mut leaf);
        leaf.extend_from_slice(&payload);
        leaf.push(0);
        root.extend_from_slice(&leaf);
        root
    }

    fn append_nlist(out: &mut Vec<u8>, strx: u32, n_type: u8, n_sect: u8, n_desc: u16, value: u64) {
        out.extend_from_slice(&strx.to_le_bytes());
        out.push(n_type);
        out.push(n_sect);
        out.extend_from_slice(&n_desc.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn parses_hello_fixture() {
        let image = hello_macho("hi").expect("fixture");
        let macho = MachO::parse(image).expect("parse");
        assert_eq!(macho.cputype, CPU_TYPE_ARM64);
        assert_eq!(macho.filetype, MH_EXECUTE);
        assert_eq!(macho.segments.len(), 1);
        let text = &macho.segments[0];
        assert_eq!(text.name, "__TEXT");
        assert_eq!(text.vmaddr, 0x1_0000_0000);
        assert!(text.filesize >= 32);
        assert_eq!(macho.entry, text.vmaddr + macho.entry_offset);
        assert!(!macho.is_fat);
        assert!(macho.selected_slice.is_none());

        let section = macho.section("__TEXT", "__text").expect("__text section");
        assert_eq!(section.sectname, "__text");
        assert_eq!(section.segname, "__TEXT");
        assert_eq!(section.addr, 0x1_0000_0000 + 208);
        assert_eq!(section.size, 36);
        assert_eq!(section.offset, 208);
        assert_eq!(section.align, 2);
        assert_eq!(section.section_type(), 0);
        assert_eq!(section.flags, 0x8000_0400);
        assert_eq!(text.sections, vec![section.clone()]);
        assert_eq!(macho.preferred_load_address(), 0x1_0000_0000);
    }

    #[test]
    fn rejects_bad_magic() {
        assert_eq!(
            MachO::parse(vec![0u8; 64]).unwrap_err(),
            LoaderError::BadMagic(0)
        );
        assert_eq!(
            MachO::parse(vec![0u8; 16]).unwrap_err(),
            LoaderError::TooSmall
        );
    }

    #[test]
    fn parses_sections_inside_segment_64() {
        let text = section64(
            "__text",
            "__TEXT",
            0x1_0000_0F00,
            0x100,
            0x200,
            2,
            0x8000_0400,
        );
        let bss = section64("__bss", "__DATA", 0x1_0000_4000, 0x80, 0, 3, 1);
        let image = build_image(CPU_TYPE_ARM64, 0, MH_EXECUTE, 0, &[], |_, total| {
            vec![
                segment64(
                    "__TEXT",
                    0x1_0000_0000,
                    0x4000,
                    0,
                    total,
                    7,
                    5,
                    std::slice::from_ref(&text),
                ),
                segment64(
                    "__DATA",
                    0x1_0000_4000,
                    0x4000,
                    0,
                    0,
                    7,
                    3,
                    std::slice::from_ref(&bss),
                ),
                lc_main(0),
            ]
        });
        let macho = MachO::parse(image).unwrap();
        assert_eq!(macho.segments.len(), 2);
        assert_eq!(macho.segments[0].nsects, 1);
        assert_eq!(macho.segments[0].sections.len(), 1);
        let sect = &macho.segments[0].sections[0];
        assert_eq!(sect.sectname, "__text");
        assert_eq!(sect.segname, "__TEXT");
        assert_eq!(sect.addr, 0x1_0000_0F00);
        assert_eq!(sect.size, 0x100);
        assert_eq!(sect.offset, 0x200);
        assert_eq!(sect.align, 2);
        assert_eq!(sect.flags, 0x8000_0400);
        assert_eq!(sect.reserved1, 0);
        assert_eq!(sect.reserved2, 0);
        assert_eq!(sect.reserved3, 0);

        let data_sect = macho.section("__DATA", "__bss").unwrap();
        assert_eq!(data_sect.section_type(), 1);
        assert_eq!(data_sect.size, 0x80);
        assert_eq!(data_sect.align, 3);
        assert!(macho.section("__TEXT", "__bss").is_none());
        assert!(macho.section("__DATA", "__text").is_none());
        // __DATA has filesize 0, so it maps no file bytes.
        assert!(macho.segment_bytes(&macho.segments[1]).is_empty());
        assert_eq!(
            macho.segment_bytes(&macho.segments[0]).len(),
            macho.data.len()
        );
    }

    #[test]
    fn parses_metadata_load_commands() {
        // Payload layout: symtab | strtab | export trie | chained fixups | code signature.
        let mut strtab = vec![0u8];
        let main_strx = strtab.len() as u32;
        strtab.extend_from_slice(b"_main\0");
        let undef_strx = strtab.len() as u32;
        strtab.extend_from_slice(b"_undefined\0");

        let mut symtab_blob = Vec::new();
        append_nlist(&mut symtab_blob, main_strx, 0x0f, 1, 0, 0x1_0000_0F00);
        append_nlist(&mut symtab_blob, undef_strx, 0x01, 0, 0x0100, 0);
        assert_eq!(symtab_blob.len(), 32);

        let trie = single_export_trie("_main", 0, 0x1000);

        // Minimal LC_DYLD_CHAINED_FIXUPS payload: one segment slot with no fixups.
        let mut fixups_blob = Vec::new();
        for value in [
            0u32, // fixups_version
            28,   // starts_offset
            36,   // imports_offset
            36,   // symbols_offset
            0,    // imports_count
            1,    // imports_format = DYLD_CHAINED_IMPORT
            0,    // symbols_format
            1,    // seg_count
            0,    // seg_info_offset[0] = no fixups
        ] {
            fixups_blob.extend_from_slice(&value.to_le_bytes());
        }
        let code_sig_blob = vec![0xAAu8; 16];

        let mut payload = Vec::new();
        payload.extend_from_slice(&symtab_blob);
        payload.extend_from_slice(&strtab);
        payload.extend_from_slice(&trie);
        payload.extend_from_slice(&fixups_blob);
        payload.extend_from_slice(&code_sig_blob);

        let symtab_len = symtab_blob.len() as u32;
        let strtab_len = strtab.len() as u32;
        let trie_len = trie.len() as u32;
        let fixups_len = fixups_blob.len() as u32;

        let uuid = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        let image = build_image(
            CPU_TYPE_ARM64,
            0,
            MH_EXECUTE,
            0x0020_0085,
            &payload,
            |payload_off, total| {
                let symoff = payload_off;
                let stroff = symoff + symtab_len;
                let trie_off = stroff + strtab_len;
                let fixups_off = trie_off + trie_len;
                let code_sig_off = fixups_off + fixups_len;
                vec![
                    segment64("__TEXT", 0x1_0000_0000, 0x4000, 0, total, 7, 5, &[]),
                    lc_main(0),
                    lc_uuid(uuid),
                    lc_build_version(1, 0x000d_0000, 0x000e_0000, &[(3, 0x1234), (1, 0x5678)]),
                    lc_dylinker("/usr/lib/dyld"),
                    lc_dylib(
                        LC_LOAD_DYLIB,
                        "/usr/lib/libSystem.B.dylib",
                        2,
                        0x0500_0000,
                        1,
                    ),
                    lc_dylib(
                        LC_LOAD_WEAK_DYLIB,
                        "/usr/lib/libweak.dylib",
                        0,
                        0x0100_0000,
                        0x0100_0000,
                    ),
                    lc_dylib(
                        LC_ID_DYLIB,
                        "/usr/lib/libself.dylib",
                        0,
                        0x0200_0000,
                        0x0200_0000,
                    ),
                    lc_symtab(symoff, 2, stroff, strtab_len),
                    lc_dyld_info(LC_DYLD_INFO_ONLY, (0, 0), (0, 0), (0, 0), (0, 0), (0, 0)),
                    lc_linkedit(LC_DYLD_EXPORTS_TRIE, trie_off, trie_len),
                    lc_linkedit(LC_DYLD_CHAINED_FIXUPS, fixups_off, fixups_len),
                    lc_linkedit(LC_CODE_SIGNATURE, code_sig_off, code_sig_blob.len() as u32),
                    lc_unknown(),
                ]
            },
        );

        let macho = MachO::parse(image).expect("parse metadata image");
        assert_eq!(macho.cputype, CPU_TYPE_ARM64);
        assert_eq!(macho.filetype, MH_EXECUTE);
        assert_eq!(macho.flags, 0x0020_0085);
        assert_eq!(macho.entry, 0x1_0000_0000);
        assert_eq!(macho.entry_offset, 0);

        assert_eq!(macho.uuid, Some(uuid));

        let version = macho.build_version.as_ref().unwrap();
        assert_eq!(version.platform, 1);
        assert_eq!(version.minos, 0x000d_0000);
        assert_eq!(version.sdk, 0x000e_0000);
        assert_eq!(
            version.tools,
            vec![
                BuildTool {
                    tool: 3,
                    version: 0x1234
                },
                BuildTool {
                    tool: 1,
                    version: 0x5678
                },
            ]
        );

        assert_eq!(macho.dylinker.as_deref(), Some("/usr/lib/dyld"));
        assert_eq!(macho.dylibs.len(), 2);
        assert_eq!(macho.dylibs[0].name, "/usr/lib/libSystem.B.dylib");
        assert_eq!(macho.dylibs[0].cmd, LC_LOAD_DYLIB);
        assert_eq!(macho.dylibs[0].timestamp, 2);
        assert_eq!(macho.dylibs[0].current_version, 0x0500_0000);
        assert_eq!(macho.dylibs[0].compatibility_version, 1);
        assert!(!macho.dylibs[0].is_weak());
        assert_eq!(macho.dylibs[1].name, "/usr/lib/libweak.dylib");
        assert!(macho.dylibs[1].is_weak());
        let id = macho.id_dylib.as_ref().unwrap();
        assert_eq!(id.cmd, LC_ID_DYLIB);
        assert_eq!(id.name, "/usr/lib/libself.dylib");

        let symtab = macho.symtab.unwrap();
        assert_eq!(symtab.nsyms, 2);
        assert_eq!(macho.symbols.len(), 2);
        assert_eq!(macho.symbols[0].name, "_main");
        assert_eq!(macho.symbols[0].n_value, 0x1_0000_0F00);
        assert!(macho.symbols[0].is_defined());
        assert_eq!(macho.symbols[1].name, "_undefined");
        assert!(macho.symbols[1].is_undefined());
        let found = macho.lookup_symbol("_main").unwrap();
        assert_eq!(found.n_value, 0x1_0000_0F00);
        assert!(macho.lookup_symbol("_undefined").unwrap().is_undefined());
        assert!(macho.lookup_symbol("_missing").is_none());

        let info = macho.dyld_info.unwrap();
        assert_eq!((info.export_off, info.export_size), (0, 0));
        let trie_cmd = macho.exports_trie.unwrap();
        assert_eq!(trie_cmd.datasize, trie_len);
        assert_eq!(macho.exports.len(), 1);
        assert_eq!(macho.exports[0].name, "_main");
        assert_eq!(
            macho.exports[0].kind,
            ExportKind::Regular { address: 0x1000 }
        );
        assert_eq!(macho.export("_main").unwrap().address(), Some(0x1000));
        assert!(macho.export("_nope").is_none());

        let fixups_cmd = macho.chained_fixups.unwrap();
        assert_eq!(fixups_cmd.datasize, fixups_len);
        let parsed_fixups = macho.fixups.as_ref().unwrap();
        assert_eq!(parsed_fixups.seg_count(), 1);
        assert!(parsed_fixups.segment(0).is_none());
        assert!(parsed_fixups.imports.is_empty());

        let code_sig = macho.code_signature.unwrap();
        assert_eq!(macho.linkedit_bytes(&code_sig), &vec![0xAAu8; 16]);
    }

    #[test]
    fn exports_fall_back_to_dyld_info_stream() {
        let trie = single_export_trie("_start", 0x04, 0x2000);
        let trie_len = trie.len() as u32;
        let image = build_image(
            CPU_TYPE_ARM64,
            0,
            MH_EXECUTE,
            0,
            &trie,
            |payload_off, total| {
                vec![
                    segment64("__TEXT", 0x1_0000_0000, 0x4000, 0, total, 7, 5, &[]),
                    lc_main(0),
                    lc_dyld_info(
                        LC_DYLD_INFO_ONLY,
                        (0, 0),
                        (0, 0),
                        (0, 0),
                        (0, 0),
                        (payload_off, trie_len),
                    ),
                ]
            },
        );
        let macho = MachO::parse(image).unwrap();
        assert!(macho.exports_trie.is_none());
        assert_eq!(macho.exports.len(), 1);
        let export = macho.export("_start").unwrap();
        assert_eq!(export.kind, ExportKind::Regular { address: 0x2000 });
        assert!(export.is_weak());
    }

    #[test]
    fn accepts_arm64e_thin_images_and_exposes_subtype() {
        let image = simple_macho(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64E | CPU_SUBTYPE_PTRAUTH_ABI,
            MH_EXECUTE,
        );
        let macho = MachO::parse(image).unwrap();
        assert_eq!(macho.cputype, CPU_TYPE_ARM64);
        assert_eq!(macho.cpusubtype, 0x8000_0002);
        assert!(macho.is_arm64e());
        assert!(macho.uses_ptrauth_abi());
        assert!(!macho.is_fat);
        assert!(macho.fat_slices.is_empty());
        assert!(macho.selected_slice.is_none());

        // Plain arm64 subtypes are accepted and exposed verbatim too.
        let image = simple_macho(CPU_TYPE_ARM64, fat::CPU_SUBTYPE_ARM64_V8, MH_EXECUTE);
        let macho = MachO::parse(image).unwrap();
        assert_eq!(macho.cpusubtype, fat::CPU_SUBTYPE_ARM64_V8);
        assert!(!macho.is_arm64e());
        assert!(!macho.uses_ptrauth_abi());
    }

    #[test]
    fn accepts_dylibs_without_entry_and_rejects_unknown_filetypes() {
        let dylib = simple_macho(CPU_TYPE_ARM64, 0, MH_DYLIB);
        let macho = MachO::parse(dylib).unwrap();
        assert_eq!(macho.filetype, MH_DYLIB);
        assert_eq!(macho.entry, 0);
        assert_eq!(macho.entry_offset, 0);
        assert!(macho.lookup_symbol("_main").is_none());

        let object = simple_macho(CPU_TYPE_ARM64, 0, 1); // MH_OBJECT
        assert_eq!(
            MachO::parse(object).unwrap_err(),
            LoaderError::UnsupportedFileType(1)
        );

        let x86 = simple_macho(CPU_TYPE_X86_64, 3, MH_EXECUTE);
        assert_eq!(
            MachO::parse(x86).unwrap_err(),
            LoaderError::UnsupportedCpu(CPU_TYPE_X86_64)
        );
    }

    #[test]
    fn fat_prefers_arm64e_slice() {
        let x86 = simple_macho(CPU_TYPE_X86_64, 3, MH_EXECUTE);
        let arm64 = simple_macho(CPU_TYPE_ARM64, 0, MH_EXECUTE);
        let arm64e = simple_macho(CPU_TYPE_ARM64, 0x8000_0002, MH_EXECUTE);
        let fat = make_fat_be(
            &[
                (CPU_TYPE_X86_64, 3, x86),
                (CPU_TYPE_ARM64, 0, arm64.clone()),
                (CPU_TYPE_ARM64, 0x8000_0002, arm64e.clone()),
            ],
            false,
        );
        let macho = MachO::parse(fat).unwrap();
        assert!(macho.is_fat);
        assert_eq!(macho.fat_slices.len(), 3);
        assert_eq!(macho.cpusubtype, 0x8000_0002);
        assert!(macho.is_arm64e());
        assert_eq!(macho.data, arm64e);
        let selected = macho.selected_slice.unwrap();
        assert_eq!(selected.cputype, CPU_TYPE_ARM64);
        assert_eq!(selected.cpusubtype, 0x8000_0002);
        assert!(!selected.is_64);
        assert_eq!(selected.size, arm64e.len() as u64);
        assert_eq!(macho.fat_slices[2], selected);
    }

    #[test]
    fn fat64_selects_arm64_when_no_arm64e_exists() {
        let x86 = simple_macho(CPU_TYPE_X86_64, 3, MH_EXECUTE);
        let arm64 = simple_macho(CPU_TYPE_ARM64, fat::CPU_SUBTYPE_ARM64_V8, MH_EXECUTE);
        let fat = make_fat_be(
            &[
                (CPU_TYPE_X86_64, 3, x86),
                (CPU_TYPE_ARM64, fat::CPU_SUBTYPE_ARM64_V8, arm64.clone()),
            ],
            true,
        );
        let macho = MachO::parse(fat).unwrap();
        assert!(macho.is_fat);
        assert_eq!(macho.data, arm64);
        assert_eq!(macho.cpusubtype, fat::CPU_SUBTYPE_ARM64_V8);
        let selected = macho.selected_slice.unwrap();
        assert!(selected.is_64);
        assert!(macho.fat_slices.iter().all(|s| s.is_64));
        assert_eq!(selected.cputype, CPU_TYPE_ARM64);

        // arm64e appears before arm64: the arm64e slice wins.
        let arm64e = simple_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, MH_EXECUTE);
        let fat = make_fat_be(
            &[
                (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, arm64e.clone()),
                (CPU_TYPE_ARM64, 0, arm64),
            ],
            false,
        );
        let macho = MachO::parse(fat).unwrap();
        assert_eq!(macho.data, arm64e);
        assert!(macho.is_arm64e());
        assert_eq!(macho.selected_slice.unwrap().cpusubtype, CPU_SUBTYPE_ARM64E);
    }

    #[test]
    fn fat_rejects_non_arm_and_bad_tables() {
        let x86 = simple_macho(CPU_TYPE_X86_64, 3, MH_EXECUTE);
        let fat = make_fat_be(&[(CPU_TYPE_X86_64, 3, x86.clone())], false);
        assert_eq!(
            MachO::parse(fat).unwrap_err(),
            LoaderError::NoSupportedSlice
        );

        // Truncated architecture table.
        let full = make_fat_be(&[(CPU_TYPE_ARM64, 0, x86)], false);
        assert_eq!(
            MachO::parse(full[..16].to_vec()).unwrap_err(),
            LoaderError::Truncated("universal architecture table")
        );

        // Slice declared beyond the end of the file.
        let mut oob = Vec::new();
        oob.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        oob.extend_from_slice(&1u32.to_be_bytes());
        oob.extend_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        oob.extend_from_slice(&0u32.to_be_bytes());
        oob.extend_from_slice(&0x40u32.to_be_bytes());
        oob.extend_from_slice(&0x1000u32.to_be_bytes());
        oob.extend_from_slice(&2u32.to_be_bytes());
        oob.resize(0x80, 0);
        assert_eq!(
            MachO::parse(oob).unwrap_err(),
            LoaderError::SliceOutOfBounds { index: 0 }
        );
    }

    #[test]
    fn rejects_out_of_bounds_and_malformed_commands() {
        // sizeofcmds larger than the file.
        let mut truncated = vec![0u8; 40];
        put_u32(&mut truncated, 0, MH_MAGIC_64);
        put_u32(&mut truncated, 4, CPU_TYPE_ARM64);
        put_u32(&mut truncated, 12, MH_EXECUTE);
        put_u32(&mut truncated, 16, 1);
        put_u32(&mut truncated, 20, 0x100);
        assert_eq!(
            MachO::parse(truncated).unwrap_err(),
            LoaderError::Truncated("load commands")
        );

        let raw_image = |filetype: u32, cmds: &[Vec<u8>]| -> Vec<u8> {
            let sizeofcmds: usize = cmds.iter().map(Vec::len).sum();
            let mut out = vec![0u8; 32];
            put_u32(&mut out, 0, MH_MAGIC_64);
            put_u32(&mut out, 4, CPU_TYPE_ARM64);
            put_u32(&mut out, 12, filetype);
            put_u32(&mut out, 16, cmds.len() as u32);
            put_u32(&mut out, 20, sizeofcmds as u32);
            for cmd in cmds {
                out.extend_from_slice(cmd);
            }
            out
        };

        // cmdsize smaller than the 8-byte header.
        let mut tiny = vec![0u8; 16];
        put_u32(&mut tiny, 0, LC_UUID);
        put_u32(&mut tiny, 4, 4);
        assert!(matches!(
            MachO::parse(raw_image(MH_EXECUTE, &[tiny])).unwrap_err(),
            LoaderError::BadLoadCommand { index: 0, .. }
        ));

        // cmdsize running past sizeofcmds.
        let mut past = vec![0u8; 24];
        put_u32(&mut past, 0, LC_UUID);
        put_u32(&mut past, 4, 0x100);
        assert!(matches!(
            MachO::parse(raw_image(MH_EXECUTE, &[past])).unwrap_err(),
            LoaderError::BadLoadCommand { index: 0, .. }
        ));

        // LC_SEGMENT_64 shorter than its fixed header.
        let mut short_seg = vec![0u8; 40];
        put_u32(&mut short_seg, 0, LC_SEGMENT_64);
        put_u32(&mut short_seg, 4, 40);
        assert_eq!(
            MachO::parse(raw_image(MH_EXECUTE, &[short_seg])).unwrap_err(),
            LoaderError::BadLoadCommand {
                index: 0,
                reason: "LC_SEGMENT_64 shorter than 72 bytes",
            }
        );

        // Dylib name offset inside the fixed header.
        let mut bad_dylib = lc_dylib(LC_LOAD_DYLIB, "/usr/lib/libx.dylib", 0, 0, 0);
        put_u32(&mut bad_dylib, 8, 4);
        assert_eq!(
            MachO::parse(raw_image(MH_EXECUTE, &[bad_dylib])).unwrap_err(),
            LoaderError::BadLoadCommand {
                index: 0,
                reason: "dylib name offset out of range",
            }
        );

        // Linkedit payload extending past EOF.
        let image = raw_image(
            MH_EXECUTE,
            &[lc_linkedit(LC_DYLD_EXPORTS_TRIE, 0x100, 0x100)],
        );
        assert_eq!(
            MachO::parse(image).unwrap_err(),
            LoaderError::DataOutOfBounds {
                what: "export trie",
                offset: 0x100,
                size: 0x100,
            }
        );

        // LC_CODE_SIGNATURE and LC_DYLD_CHAINED_FIXUPS bounds are checked too.
        assert!(matches!(
            MachO::parse(raw_image(
                MH_EXECUTE,
                &[lc_linkedit(LC_CODE_SIGNATURE, 0x50, 0x50)]
            ))
            .unwrap_err(),
            LoaderError::DataOutOfBounds {
                what: "code signature",
                ..
            }
        ));
        assert!(matches!(
            MachO::parse(raw_image(
                MH_EXECUTE,
                &[lc_linkedit(LC_DYLD_CHAINED_FIXUPS, 0x50, 0x50)]
            ))
            .unwrap_err(),
            LoaderError::DataOutOfBounds {
                what: "chained fixups",
                ..
            }
        ));

        // LC_SYMTAB extending past EOF.
        assert!(matches!(
            MachO::parse(raw_image(MH_EXECUTE, &[lc_symtab(0x100, 1, 0, 0)])).unwrap_err(),
            LoaderError::DataOutOfBounds {
                what: "symbol table",
                ..
            }
        ));

        // LC_DYLD_INFO stream offsets extending past EOF.
        let bad_info = lc_dyld_info(
            LC_DYLD_INFO_ONLY,
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
            (0x100, 0x20),
        );
        assert!(matches!(
            MachO::parse(raw_image(MH_EXECUTE, &[bad_info])).unwrap_err(),
            LoaderError::DataOutOfBounds {
                what: "dyld export info",
                offset: 0x100,
                size: 0x20,
            }
        ));

        // MH_EXECUTE without LC_MAIN.
        assert_eq!(
            MachO::parse(raw_image(MH_EXECUTE, &[])).unwrap_err(),
            LoaderError::MissingEntry
        );

        // LC_MAIN pointing outside every segment.
        let image = raw_image(MH_EXECUTE, &[lc_main(0x400)]);
        assert_eq!(
            MachO::parse(image).unwrap_err(),
            LoaderError::EntryOutsideSegments(0x400)
        );

        // Segment whose filesize exceeds its vmsize.
        let bad_seg = segment64("__TEXT", 0x1_0000_0000, 0x10, 0, 0x1000, 7, 5, &[]);
        let mut image = raw_image(MH_EXECUTE, &[bad_seg, lc_main(0)]);
        image.resize(0x2000, 0);
        assert_eq!(
            MachO::parse(image).unwrap_err(),
            LoaderError::BadLoadCommand {
                index: 0,
                reason: "filesize exceeds vmsize",
            }
        );
    }

    #[test]
    fn rejects_malformed_embedded_trie_and_fixups() {
        // A malformed export trie inside the image surfaces InvalidExportTrie.
        let bad_trie = vec![0x80u8];
        let image = build_image(CPU_TYPE_ARM64, 0, MH_EXECUTE, 0, &bad_trie, |off, total| {
            let trie_len = bad_trie.len() as u32;
            vec![
                segment64("__TEXT", 0x1_0000_0000, 0x4000, 0, total, 7, 5, &[]),
                lc_main(0),
                lc_linkedit(LC_DYLD_EXPORTS_TRIE, off, trie_len),
            ]
        });
        assert!(matches!(
            MachO::parse(image).unwrap_err(),
            LoaderError::InvalidExportTrie(_)
        ));

        // A malformed chained fixups payload surfaces InvalidChainedFixups.
        let bad_fixups = vec![0u8; 8];
        let image = build_image(
            CPU_TYPE_ARM64,
            0,
            MH_EXECUTE,
            0,
            &bad_fixups,
            |off, total| {
                let len = bad_fixups.len() as u32;
                vec![
                    segment64("__TEXT", 0x1_0000_0000, 0x4000, 0, total, 7, 5, &[]),
                    lc_main(0),
                    lc_linkedit(LC_DYLD_CHAINED_FIXUPS, off, len),
                ]
            },
        );
        assert!(matches!(
            MachO::parse(image).unwrap_err(),
            LoaderError::InvalidChainedFixups(_)
        ));
    }

    #[test]
    fn lookup_symbol_skips_debug_entries() {
        let mut strtab = vec![0u8];
        let main_off = strtab.len() as u32;
        strtab.extend_from_slice(b"_main\0");
        let mut symtab_blob = Vec::new();
        append_nlist(&mut symtab_blob, main_off, 0x24, 0, 0, 0x1); // stab with same name
        append_nlist(&mut symtab_blob, main_off, 0x0f, 1, 0, 0x1_0000_1000);
        let mut payload = symtab_blob.clone();
        payload.extend_from_slice(&strtab);
        let symtab_len = symtab_blob.len() as u32;
        let strtab_len = strtab.len() as u32;
        let image = build_image(CPU_TYPE_ARM64, 0, MH_EXECUTE, 0, &payload, |off, total| {
            vec![
                segment64("__TEXT", 0x1_0000_0000, 0x4000, 0, total, 7, 5, &[]),
                lc_main(0),
                lc_symtab(off, 2, off + symtab_len, strtab_len),
            ]
        });
        let macho = MachO::parse(image).unwrap();
        assert_eq!(macho.symbols.len(), 2);
        assert!(macho.symbols[0].is_debug());
        let found = macho.lookup_symbol("_main").unwrap();
        assert!(!found.is_debug());
        assert_eq!(found.n_value, 0x1_0000_1000);
    }
}
