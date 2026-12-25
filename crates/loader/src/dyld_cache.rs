//! Parser for the dyld shared cache container format (`dyld_shared_cache_arm64e`
//! and its subcache / `.symbols` files).
//!
//! This module works purely on caller-provided byte slices: nothing here
//! touches the filesystem except the optional [`load_cache_dir`] convenience
//! loader at the bottom. It parses:
//!
//! * [`DyldCacheHeader`] — the versioned `dyld_cache_header` at offset 0 of
//!   every cache file, tolerating older (shorter) and newer (longer) layouts
//!   by exposing fields that are not present in the available bytes as `None`.
//! * Mappings — both the legacy `dyld_cache_mapping_info` table and the modern
//!   `dyld_cache_mapping_and_slide_info` table, unified as [`CacheMapping`].
//!   File offsets are always relative to the cache file that owns the mapping:
//!   in the main file `fileOffset` is an offset from byte 0 of the main file
//!   (so the header lives inside the first mapping), while in a subcache file
//!   `fileOffset` is an offset from byte 0 of that subcache file.
//! * Images — `dyld_cache_image_info` entries with their path strings resolved.
//! * Subcaches — `dyld_subcache_entry` / `dyld_subcache_entry_v1` entries and
//!   the combined multi-file [`DyldCache`] view.
//! * Slide info — versions 1 through 5 with raw headers, `page_starts` and
//!   `page_extras` arrays, page layout classification and v3/v5 pointer
//!   decoding. Actually relocating pointers (walking the chains and rewriting
//!   memory) is intentionally left to the caller / a later change.
//! * Local symbols — `dyld_cache_local_symbols_info` plus its nlist entries,
//!   string pool and per-dylib entries (12-byte `entry` and 16-byte `entry_64`).
//!
//! All reads are bounds-checked and little-endian; malformed input yields a
//! [`DyldCacheError`], never a panic.
//!
//! Layouts and constants are an original MIT implementation based on the
//! publicly documented `dyld_cache_format.h` format description; no Apple
//! source code is copied into this crate.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::Symbol;
use crate::symtab::NLIST_64_SIZE;
use crate::util::{fixed_name, read_u32, read_u64};

// ---------------------------------------------------------------------------
// Format constants
// ---------------------------------------------------------------------------

/// Every dyld v1 cache header starts with these 7 bytes.
pub const DYLD_CACHE_MAGIC_PREFIX: &[u8; 7] = b"dyld_v1";

/// Size of the `dyld_cache_header` described by the current format notes.
/// Older caches use a shorter header; newer ones may use a longer one.
pub const DYLD_CACHE_HEADER_SIZE: usize = 552;

/// Size of one `dyld_cache_mapping_info` entry.
pub const DYLD_CACHE_MAPPING_INFO_SIZE: usize = 32;
/// Size of one `dyld_cache_mapping_and_slide_info` entry.
pub const DYLD_CACHE_MAPPING_AND_SLIDE_INFO_SIZE: usize = 56;
/// Size of one `dyld_cache_image_info` entry.
pub const DYLD_CACHE_IMAGE_INFO_SIZE: usize = 32;
/// Size of one `dyld_subcache_entry_v1` entry (UUID + VM offset).
pub const DYLD_SUBCACHE_ENTRY_V1_SIZE: usize = 24;
/// Size of one `dyld_subcache_entry` entry (UUID + VM offset + 32-byte file
/// suffix).
pub const DYLD_SUBCACHE_ENTRY_SIZE: usize = 56;
/// Size of one `dyld_cache_local_symbols_info` header.
pub const DYLD_CACHE_LOCAL_SYMBOLS_INFO_SIZE: usize = 24;
/// Size of one legacy `dyld_cache_local_symbols_entry` entry.
pub const DYLD_CACHE_LOCAL_SYMBOLS_ENTRY_SIZE: usize = 12;
/// Size of one `dyld_cache_local_symbols_entry_64` entry.
pub const DYLD_CACHE_LOCAL_SYMBOLS_ENTRY_64_SIZE: usize = 16;

/// Mapping flag: `__AUTH*` data region.
pub const DYLD_CACHE_MAPPING_AUTH_DATA: u64 = 1 << 0;
/// Mapping flag: dirty data region.
pub const DYLD_CACHE_MAPPING_DIRTY_DATA: u64 = 1 << 1;
/// Mapping flag: constant (read-only after fixups) data region.
pub const DYLD_CACHE_MAPPING_CONST_DATA: u64 = 1 << 2;
/// Mapping flag: text stubs region.
pub const DYLD_CACHE_MAPPING_TEXT_STUBS: u64 = 1 << 3;
/// Mapping flag: dynamic configuration data region.
pub const DYLD_CACHE_DYNAMIC_CONFIG_DATA: u64 = 1 << 4;
/// Mapping flag: read-only data region.
pub const DYLD_CACHE_READ_ONLY_DATA: u64 = 1 << 5;
/// Mapping flag: TPRO constant data region.
pub const DYLD_CACHE_MAPPING_CONST_TPRO_DATA: u64 = 1 << 6;

/// `vm_prot_t` read permission bit.
pub const VM_PROT_READ: u32 = 1;
/// `vm_prot_t` write permission bit.
pub const VM_PROT_WRITE: u32 = 2;
/// `vm_prot_t` execute permission bit.
pub const VM_PROT_EXECUTE: u32 = 4;

/// `cacheType` value for a development cache.
pub const DYLD_CACHE_TYPE_DEVELOPMENT: u64 = 0;
/// `cacheType` value for a production cache.
pub const DYLD_CACHE_TYPE_PRODUCTION: u64 = 1;
/// `cacheType` value for a multi-cache (universal) cache.
pub const DYLD_CACHE_TYPE_UNIVERSAL: u64 = 2;

/// v2 slide info: mask of the flag bits in a `page_starts` entry.
pub const DYLD_CACHE_SLIDE_PAGE_ATTRS: u16 = 0xC000;
/// v2 slide info: `page_starts` entry indexes into `page_extras`.
pub const DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA: u16 = 0x8000;
/// v2 slide info: page has no rebases.
pub const DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE: u16 = 0x4000;
/// v2 slide info: last chain entry for a page in `page_extras`.
pub const DYLD_CACHE_SLIDE_PAGE_ATTR_END: u16 = 0x8000;
/// v3 slide info: `page_starts` entry marking a page with no rebases.
pub const DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE: u16 = 0xFFFF;
/// v4 slide info: `page_starts` entry marking a page with no rebases.
pub const DYLD_CACHE_SLIDE4_PAGE_NO_REBASE: u16 = 0xFFFF;
/// v4 slide info: mask of the `page_extras` index in a `page_starts` entry.
pub const DYLD_CACHE_SLIDE4_PAGE_INDEX: u16 = 0x7FFF;
/// v4 slide info: `page_starts` entry indexes into `page_extras`.
pub const DYLD_CACHE_SLIDE4_PAGE_USE_EXTRA: u16 = 0x8000;
/// v4 slide info: last chain entry for a page in `page_extras`.
pub const DYLD_CACHE_SLIDE4_PAGE_EXTRA_END: u16 = 0x8000;
/// v5 slide info: `page_starts` entry marking a page with no rebases.
pub const DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE: u16 = 0xFFFF;
/// Prewarming data uses 16 KB pages regardless of the cache mapping page size.
pub const DYLD_CACHE_PREWARMING_DATA_PAGE_SIZE: usize = 0x4000;

/// Prefixes under which a cryptex can relocate system paths. Used by
/// [`DyldCache::image_by_path`] to match canonical cache paths against paths
/// reported by a cryptex-mounted filesystem.
pub const CRYPTEX_PREFIXES: [&str; 3] = [
    "/System/Volumes/Preboot/Cryptexes/OS",
    "/private/preboot/Cryptexes/OS",
    "/System/Cryptexes/OS",
];

// Field offsets inside `dyld_cache_header` (natural C alignment, verified
// against `dyld_cache_format.h`). All integers are little-endian.
const HDR_MAPPING_OFFSET: usize = 16;
const HDR_MAPPING_COUNT: usize = 20;
const HDR_IMAGES_OFFSET_OLD: usize = 24;
const HDR_IMAGES_COUNT_OLD: usize = 28;
const HDR_DYLD_BASE_ADDRESS: usize = 32;
const HDR_CODE_SIGNATURE_OFFSET: usize = 40;
const HDR_CODE_SIGNATURE_SIZE: usize = 48;
const HDR_SLIDE_INFO_OFFSET_UNUSED: usize = 56;
const HDR_SLIDE_INFO_SIZE_UNUSED: usize = 64;
const HDR_LOCAL_SYMBOLS_OFFSET: usize = 72;
const HDR_LOCAL_SYMBOLS_SIZE: usize = 80;
const HDR_UUID: usize = 88;
const HDR_CACHE_TYPE: usize = 104;
const HDR_BRANCH_POOLS_OFFSET: usize = 112;
const HDR_BRANCH_POOLS_COUNT: usize = 116;
const HDR_DYLD_IN_CACHE_MH: usize = 120;
const HDR_DYLD_IN_CACHE_ENTRY: usize = 128;
const HDR_IMAGES_TEXT_OFFSET: usize = 136;
const HDR_IMAGES_TEXT_COUNT: usize = 144;
const HDR_PATCH_INFO_ADDR: usize = 152;
const HDR_PATCH_INFO_SIZE: usize = 160;
const HDR_OTHER_IMAGE_GROUP_ADDR_UNUSED: usize = 168;
const HDR_OTHER_IMAGE_GROUP_SIZE_UNUSED: usize = 176;
const HDR_PROG_CLOSURES_ADDR: usize = 184;
const HDR_PROG_CLOSURES_SIZE: usize = 192;
const HDR_PROG_CLOSURES_TRIE_ADDR: usize = 200;
const HDR_PROG_CLOSURES_TRIE_SIZE: usize = 208;
const HDR_PLATFORM: usize = 216;
const HDR_FLAGS: usize = 220;
const HDR_SHARED_REGION_START: usize = 224;
const HDR_SHARED_REGION_SIZE: usize = 232;
const HDR_MAX_SLIDE: usize = 240;
const HDR_DYLIBS_IMAGE_ARRAY_ADDR: usize = 248;
const HDR_DYLIBS_IMAGE_ARRAY_SIZE: usize = 256;
const HDR_DYLIBS_TRIE_ADDR: usize = 264;
const HDR_DYLIBS_TRIE_SIZE: usize = 272;
const HDR_OTHER_IMAGE_ARRAY_ADDR: usize = 280;
const HDR_OTHER_IMAGE_ARRAY_SIZE: usize = 288;
const HDR_OTHER_TRIE_ADDR: usize = 296;
const HDR_OTHER_TRIE_SIZE: usize = 304;
const HDR_MAPPING_WITH_SLIDE_OFFSET: usize = 312;
const HDR_MAPPING_WITH_SLIDE_COUNT: usize = 316;
const HDR_DYLIBS_PBL_STATE_ARRAY_ADDR_UNUSED: usize = 320;
const HDR_DYLIBS_PBL_SET_ADDR: usize = 328;
const HDR_PROGRAMS_PBL_SET_POOL_ADDR: usize = 336;
const HDR_PROGRAMS_PBL_SET_POOL_SIZE: usize = 344;
const HDR_PROGRAM_TRIE_ADDR: usize = 352;
const HDR_PROGRAM_TRIE_SIZE: usize = 360;
const HDR_OS_VERSION: usize = 364;
const HDR_ALT_PLATFORM: usize = 368;
const HDR_ALT_OS_VERSION: usize = 372;
const HDR_SWIFT_OPTS_OFFSET: usize = 376;
const HDR_SWIFT_OPTS_SIZE: usize = 384;
const HDR_SUBCACHE_ARRAY_OFFSET: usize = 392;
const HDR_SUBCACHE_ARRAY_COUNT: usize = 396;
const HDR_SYMBOL_FILE_UUID: usize = 400;
const HDR_ROSETTA_READ_ONLY_ADDR: usize = 416;
const HDR_ROSETTA_READ_ONLY_SIZE: usize = 424;
const HDR_ROSETTA_READ_WRITE_ADDR: usize = 432;
const HDR_ROSETTA_READ_WRITE_SIZE: usize = 440;
const HDR_IMAGES_OFFSET: usize = 448;
const HDR_IMAGES_COUNT: usize = 452;
const HDR_CACHE_SUB_TYPE: usize = 456;
const HDR_OBJC_OPTS_OFFSET: usize = 464;
const HDR_OBJC_OPTS_SIZE: usize = 472;
const HDR_CACHE_ATLAS_OFFSET: usize = 480;
const HDR_CACHE_ATLAS_SIZE: usize = 488;
const HDR_DYNAMIC_DATA_OFFSET: usize = 496;
const HDR_DYNAMIC_DATA_MAX_SIZE: usize = 504;
const HDR_TPRO_MAPPINGS_OFFSET: usize = 512;
const HDR_TPRO_MAPPINGS_COUNT: usize = 516;
const HDR_FUNCTION_VARIANT_INFO_ADDR: usize = 520;
const HDR_FUNCTION_VARIANT_INFO_SIZE: usize = 528;
const HDR_PREWARMING_DATA_OFFSET: usize = 536;
const HDR_PREWARMING_DATA_SIZE: usize = 544;

/// Smallest sensible `mappingOffset`: everything through `imagesCountOld`
/// plus `dyldBaseAddress` and the first field after it.
const MIN_MAPPING_OFFSET: usize = 32;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a dyld shared cache could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DyldCacheError {
    /// The buffer is too small to contain the fixed header prefix.
    TooSmall,
    /// The 16-byte magic does not begin with `"dyld_v1"`.
    BadMagic([u8; 16]),
    /// A header field is inconsistent with the rest of the header.
    InvalidHeader(&'static str),
    /// A table or blob at `offset` with `size` bytes does not fit in the data.
    OutOfBounds {
        what: &'static str,
        offset: u64,
        size: u64,
        available: usize,
    },
    /// A mapping entry is malformed.
    InvalidMapping { index: usize, reason: &'static str },
    /// An image entry or its path string is malformed.
    InvalidImage { index: usize, reason: &'static str },
    /// Subcache information is inconsistent.
    InvalidSubcache(&'static str),
    /// A supplied subcache's header UUID does not match the expected UUID.
    SubcacheUuidMismatch { expected: Uuid, actual: Uuid },
    /// A subcache declared by the main header was not supplied.
    MissingSubcache(Uuid),
    /// A supplied subcache was neither declared by the main header nor the
    /// header's symbol file.
    UnexpectedSubcache(Uuid),
    /// The slide info blob is malformed.
    InvalidSlideInfo(&'static str),
    /// The slide info version is not one of 1..=5.
    UnsupportedSlideVersion(u32),
    /// The local symbols chunk is malformed.
    InvalidLocalSymbols(&'static str),
}

impl fmt::Display for DyldCacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DyldCacheError::TooSmall => {
                write!(f, "cache data is smaller than the dyld cache header prefix")
            }
            DyldCacheError::BadMagic(magic) => {
                let end = magic.iter().position(|&b| b == 0).unwrap_or(magic.len());
                write!(
                    f,
                    "not a dyld shared cache (magic {:?})",
                    String::from_utf8_lossy(&magic[..end])
                )
            }
            DyldCacheError::InvalidHeader(reason) => write!(f, "invalid cache header: {reason}"),
            DyldCacheError::OutOfBounds {
                what,
                offset,
                size,
                available,
            } => write!(
                f,
                "{what} at offset {offset:#x} with size {size:#x} extends past the end of the data ({available:#x} bytes)"
            ),
            DyldCacheError::InvalidMapping { index, reason } => {
                write!(f, "mapping {index}: {reason}")
            }
            DyldCacheError::InvalidImage { index, reason } => write!(f, "image {index}: {reason}"),
            DyldCacheError::InvalidSubcache(reason) => write!(f, "invalid subcache: {reason}"),
            DyldCacheError::SubcacheUuidMismatch { expected, actual } => write!(
                f,
                "subcache UUID mismatch: expected {}, found {}",
                format_uuid(expected),
                format_uuid(actual)
            ),
            DyldCacheError::MissingSubcache(uuid) => {
                write!(f, "missing subcache {}", format_uuid(uuid))
            }
            DyldCacheError::UnexpectedSubcache(uuid) => {
                write!(f, "unexpected subcache {}", format_uuid(uuid))
            }
            DyldCacheError::InvalidSlideInfo(reason) => {
                write!(f, "invalid slide info: {reason}")
            }
            DyldCacheError::UnsupportedSlideVersion(version) => {
                write!(f, "unsupported slide info version {version}")
            }
            DyldCacheError::InvalidLocalSymbols(reason) => {
                write!(f, "invalid local symbols: {reason}")
            }
        }
    }
}

impl std::error::Error for DyldCacheError {}

// ---------------------------------------------------------------------------
// UUID helpers
// ---------------------------------------------------------------------------

/// A 16-byte cache UUID (raw bytes, not endian-swapped).
pub type Uuid = [u8; 16];

/// The all-zero UUID.
pub const UUID_NULL: Uuid = [0u8; 16];

/// True when `uuid` is the all-zero UUID.
pub fn uuid_is_null(uuid: &Uuid) -> bool {
    uuid.iter().all(|&b| b == 0)
}

/// Formats a UUID in the conventional `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`
/// uppercase hex form.
pub fn format_uuid(uuid: &Uuid) -> String {
    let mut out = String::with_capacity(36);
    for (i, byte) in uuid.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02X}");
    }
    out
}

/// Parses a UUID from 32 hex digits, optionally separated by dashes.
pub fn parse_uuid(text: &str) -> Option<Uuid> {
    let mut nibbles = [0u8; 32];
    let mut count = 0usize;
    for ch in text.chars() {
        if ch == '-' {
            continue;
        }
        let digit = ch.to_digit(16)?;
        if count >= nibbles.len() {
            return None;
        }
        nibbles[count] = digit as u8;
        count += 1;
    }
    if count != nibbles.len() {
        return None;
    }
    let mut uuid = [0u8; 16];
    for (i, byte) in uuid.iter_mut().enumerate() {
        *byte = (nibbles[i * 2] << 4) | nibbles[i * 2 + 1];
    }
    Some(uuid)
}

// ---------------------------------------------------------------------------
// Bounds-checked slice helper
// ---------------------------------------------------------------------------

fn checked_slice<'a>(
    data: &'a [u8],
    offset: u64,
    size: u64,
    what: &'static str,
) -> Result<&'a [u8], DyldCacheError> {
    let out_of_bounds = || DyldCacheError::OutOfBounds {
        what,
        offset,
        size,
        available: data.len(),
    };
    let start = usize::try_from(offset).map_err(|_| out_of_bounds())?;
    let len = usize::try_from(size).map_err(|_| out_of_bounds())?;
    let end = start.checked_add(len).ok_or_else(out_of_bounds)?;
    data.get(start..end).ok_or_else(out_of_bounds)
}

fn read_uuid_at(data: &[u8], offset: usize) -> Option<Uuid> {
    let bytes = data.get(offset..offset.checked_add(16)?)?;
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(bytes);
    Some(uuid)
}

// ---------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------

/// Parsed `dyld_cache_header`.
///
/// The first five fields exist in every v1 header and are stored directly.
/// Every later field is `Option`: it is `Some` only when both the caller's
/// buffer and the header's own `mappingOffset` (which points just past the
/// header the producer wrote) cover the full field. This lets one parser read
/// old caches with a shorter header and future caches with a longer header.
///
/// Note: `dyld_cache_header` in the current format notes has no `pageSize`
/// field; page sizes come from the slide info (`page_size`) and the
/// per-mapping region sizes. Prewarming data uses a fixed 16 KB page size
/// ([`DYLD_CACHE_PREWARMING_DATA_PAGE_SIZE`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DyldCacheHeader {
    /// Raw 16-byte magic, e.g. `b"dyld_v1  arm64e\0"`.
    pub magic: [u8; 16],
    /// Architecture name derived from the magic (bytes 7..16, trimmed).
    pub arch: String,
    /// File offset just past the header; also where the legacy mapping table
    /// starts. Doubles as the header's declared size.
    pub mapping_offset: u32,
    /// Number of `dyld_cache_mapping_info` entries at `mapping_offset`.
    pub mapping_count: u32,
    /// Legacy image table offset (unused by newer caches).
    pub images_offset_old: u32,
    /// Legacy image table count (unused by newer caches).
    pub images_count_old: u32,

    pub dyld_base_address: Option<u64>,
    pub code_signature_offset: Option<u64>,
    pub code_signature_size: Option<u64>,
    pub slide_info_offset_unused: Option<u64>,
    pub slide_info_size_unused: Option<u64>,
    pub local_symbols_offset: Option<u64>,
    pub local_symbols_size: Option<u64>,
    /// Unique UUID of this cache file.
    pub uuid: Option<Uuid>,
    /// 0 development, 1 production, 2 multi-cache (universal).
    pub cache_type: Option<u64>,
    pub branch_pools_offset: Option<u32>,
    pub branch_pools_count: Option<u32>,
    /// Unslid address of the cached dyld `mach_header`.
    pub dyld_in_cache_mh: Option<u64>,
    /// Unslid address of the cached dyld entry point (`_dyld_start`).
    pub dyld_in_cache_entry: Option<u64>,
    pub images_text_offset: Option<u64>,
    pub images_text_count: Option<u64>,
    pub patch_info_addr: Option<u64>,
    pub patch_info_size: Option<u64>,
    pub other_image_group_addr_unused: Option<u64>,
    pub other_image_group_size_unused: Option<u64>,
    pub prog_closures_addr: Option<u64>,
    pub prog_closures_size: Option<u64>,
    pub prog_closures_trie_addr: Option<u64>,
    pub prog_closures_trie_size: Option<u64>,
    pub platform: Option<u32>,
    /// Raw bitfield word: `formatVersion:8`, `dylibsExpectedOnDisk:1`,
    /// `simulator:1`, `locallyBuiltCache:1`, `builtFromChainedFixups:1`,
    /// `newFormatTLVs:1`, `padding:19`.
    pub header_flags: Option<u32>,
    pub shared_region_start: Option<u64>,
    pub shared_region_size: Option<u64>,
    pub max_slide: Option<u64>,
    pub dylibs_image_array_addr: Option<u64>,
    pub dylibs_image_array_size: Option<u64>,
    pub dylibs_trie_addr: Option<u64>,
    pub dylibs_trie_size: Option<u64>,
    pub other_image_array_addr: Option<u64>,
    pub other_image_array_size: Option<u64>,
    pub other_trie_addr: Option<u64>,
    pub other_trie_size: Option<u64>,
    pub mapping_with_slide_offset: Option<u32>,
    pub mapping_with_slide_count: Option<u32>,
    pub dylibs_pbl_state_array_addr_unused: Option<u64>,
    pub dylibs_pbl_set_addr: Option<u64>,
    pub programs_pbl_set_pool_addr: Option<u64>,
    pub programs_pbl_set_pool_size: Option<u64>,
    pub program_trie_addr: Option<u64>,
    pub program_trie_size: Option<u32>,
    pub os_version: Option<u32>,
    pub alt_platform: Option<u32>,
    pub alt_os_version: Option<u32>,
    pub swift_opts_offset: Option<u64>,
    pub swift_opts_size: Option<u64>,
    pub sub_cache_array_offset: Option<u32>,
    pub sub_cache_array_count: Option<u32>,
    /// UUID of the separate `.symbols` file when local symbols live there.
    pub symbol_file_uuid: Option<Uuid>,
    pub rosetta_read_only_addr: Option<u64>,
    pub rosetta_read_only_size: Option<u64>,
    pub rosetta_read_write_addr: Option<u64>,
    pub rosetta_read_write_size: Option<u64>,
    pub images_offset: Option<u32>,
    pub images_count: Option<u32>,
    /// 0 development, 1 production when `cache_type` is multi-cache.
    pub cache_sub_type: Option<u32>,
    pub objc_opts_offset: Option<u64>,
    pub objc_opts_size: Option<u64>,
    pub cache_atlas_offset: Option<u64>,
    pub cache_atlas_size: Option<u64>,
    /// VM offset from the cache header to `dyld_cache_dynamic_data_header`.
    pub dynamic_data_offset: Option<u64>,
    pub dynamic_data_max_size: Option<u64>,
    pub tpro_mappings_offset: Option<u32>,
    pub tpro_mappings_count: Option<u32>,
    pub function_variant_info_addr: Option<u64>,
    pub function_variant_info_size: Option<u64>,
    pub prewarming_data_offset: Option<u64>,
    pub prewarming_data_size: Option<u64>,

    /// Number of header bytes considered present: the declared header size
    /// (`mapping_offset`), clamped to the data length.
    header_size: usize,
}

impl DyldCacheHeader {
    /// Parses the header at the beginning of `data`.
    pub fn parse(data: &[u8]) -> Result<Self, DyldCacheError> {
        if data.len() < MIN_MAPPING_OFFSET {
            return Err(DyldCacheError::TooSmall);
        }
        let mut magic = [0u8; 16];
        magic.copy_from_slice(&data[..16]);
        if &magic[..7] != DYLD_CACHE_MAGIC_PREFIX {
            return Err(DyldCacheError::BadMagic(magic));
        }
        let mapping_offset = read_u32(data, HDR_MAPPING_OFFSET).ok_or(DyldCacheError::TooSmall)?;
        let mapping_count = read_u32(data, HDR_MAPPING_COUNT).ok_or(DyldCacheError::TooSmall)?;
        let images_offset_old =
            read_u32(data, HDR_IMAGES_OFFSET_OLD).ok_or(DyldCacheError::TooSmall)?;
        let images_count_old =
            read_u32(data, HDR_IMAGES_COUNT_OLD).ok_or(DyldCacheError::TooSmall)?;

        let declared = usize::try_from(mapping_offset).unwrap_or(usize::MAX);
        if declared < MIN_MAPPING_OFFSET {
            return Err(DyldCacheError::InvalidHeader(
                "mappingOffset points inside the fixed header prefix",
            ));
        }
        if declared > data.len() {
            return Err(DyldCacheError::InvalidHeader(
                "mappingOffset extends past the end of the cache data",
            ));
        }
        let header_size = declared;

        // Architecture bytes follow the "dyld_v1" prefix in magic[7..16].
        let arch_bytes = &magic[7..16];
        let nul = arch_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(arch_bytes.len());
        let mut start = 0;
        let mut end = nul;
        while start < end && magic[7 + start].is_ascii_whitespace() {
            start += 1;
        }
        while end > start && magic[7 + end - 1].is_ascii_whitespace() {
            end -= 1;
        }
        let arch = String::from_utf8_lossy(&magic[7 + start..7 + end]).into_owned();

        let u32_at = |off: usize| -> Option<u32> {
            if off.checked_add(4)? <= header_size {
                read_u32(data, off)
            } else {
                None
            }
        };
        let u64_at = |off: usize| -> Option<u64> {
            if off.checked_add(8)? <= header_size {
                read_u64(data, off)
            } else {
                None
            }
        };
        let uuid_at = |off: usize| -> Option<Uuid> {
            if off.checked_add(16)? <= header_size {
                read_uuid_at(data, off)
            } else {
                None
            }
        };

        Ok(Self {
            magic,
            arch,
            mapping_offset,
            mapping_count,
            images_offset_old,
            images_count_old,
            dyld_base_address: u64_at(HDR_DYLD_BASE_ADDRESS),
            code_signature_offset: u64_at(HDR_CODE_SIGNATURE_OFFSET),
            code_signature_size: u64_at(HDR_CODE_SIGNATURE_SIZE),
            slide_info_offset_unused: u64_at(HDR_SLIDE_INFO_OFFSET_UNUSED),
            slide_info_size_unused: u64_at(HDR_SLIDE_INFO_SIZE_UNUSED),
            local_symbols_offset: u64_at(HDR_LOCAL_SYMBOLS_OFFSET),
            local_symbols_size: u64_at(HDR_LOCAL_SYMBOLS_SIZE),
            uuid: uuid_at(HDR_UUID),
            cache_type: u64_at(HDR_CACHE_TYPE),
            branch_pools_offset: u32_at(HDR_BRANCH_POOLS_OFFSET),
            branch_pools_count: u32_at(HDR_BRANCH_POOLS_COUNT),
            dyld_in_cache_mh: u64_at(HDR_DYLD_IN_CACHE_MH),
            dyld_in_cache_entry: u64_at(HDR_DYLD_IN_CACHE_ENTRY),
            images_text_offset: u64_at(HDR_IMAGES_TEXT_OFFSET),
            images_text_count: u64_at(HDR_IMAGES_TEXT_COUNT),
            patch_info_addr: u64_at(HDR_PATCH_INFO_ADDR),
            patch_info_size: u64_at(HDR_PATCH_INFO_SIZE),
            other_image_group_addr_unused: u64_at(HDR_OTHER_IMAGE_GROUP_ADDR_UNUSED),
            other_image_group_size_unused: u64_at(HDR_OTHER_IMAGE_GROUP_SIZE_UNUSED),
            prog_closures_addr: u64_at(HDR_PROG_CLOSURES_ADDR),
            prog_closures_size: u64_at(HDR_PROG_CLOSURES_SIZE),
            prog_closures_trie_addr: u64_at(HDR_PROG_CLOSURES_TRIE_ADDR),
            prog_closures_trie_size: u64_at(HDR_PROG_CLOSURES_TRIE_SIZE),
            platform: u32_at(HDR_PLATFORM),
            header_flags: u32_at(HDR_FLAGS),
            shared_region_start: u64_at(HDR_SHARED_REGION_START),
            shared_region_size: u64_at(HDR_SHARED_REGION_SIZE),
            max_slide: u64_at(HDR_MAX_SLIDE),
            dylibs_image_array_addr: u64_at(HDR_DYLIBS_IMAGE_ARRAY_ADDR),
            dylibs_image_array_size: u64_at(HDR_DYLIBS_IMAGE_ARRAY_SIZE),
            dylibs_trie_addr: u64_at(HDR_DYLIBS_TRIE_ADDR),
            dylibs_trie_size: u64_at(HDR_DYLIBS_TRIE_SIZE),
            other_image_array_addr: u64_at(HDR_OTHER_IMAGE_ARRAY_ADDR),
            other_image_array_size: u64_at(HDR_OTHER_IMAGE_ARRAY_SIZE),
            other_trie_addr: u64_at(HDR_OTHER_TRIE_ADDR),
            other_trie_size: u64_at(HDR_OTHER_TRIE_SIZE),
            mapping_with_slide_offset: u32_at(HDR_MAPPING_WITH_SLIDE_OFFSET),
            mapping_with_slide_count: u32_at(HDR_MAPPING_WITH_SLIDE_COUNT),
            dylibs_pbl_state_array_addr_unused: u64_at(HDR_DYLIBS_PBL_STATE_ARRAY_ADDR_UNUSED),
            dylibs_pbl_set_addr: u64_at(HDR_DYLIBS_PBL_SET_ADDR),
            programs_pbl_set_pool_addr: u64_at(HDR_PROGRAMS_PBL_SET_POOL_ADDR),
            programs_pbl_set_pool_size: u64_at(HDR_PROGRAMS_PBL_SET_POOL_SIZE),
            program_trie_addr: u64_at(HDR_PROGRAM_TRIE_ADDR),
            program_trie_size: u32_at(HDR_PROGRAM_TRIE_SIZE),
            os_version: u32_at(HDR_OS_VERSION),
            alt_platform: u32_at(HDR_ALT_PLATFORM),
            alt_os_version: u32_at(HDR_ALT_OS_VERSION),
            swift_opts_offset: u64_at(HDR_SWIFT_OPTS_OFFSET),
            swift_opts_size: u64_at(HDR_SWIFT_OPTS_SIZE),
            sub_cache_array_offset: u32_at(HDR_SUBCACHE_ARRAY_OFFSET),
            sub_cache_array_count: u32_at(HDR_SUBCACHE_ARRAY_COUNT),
            symbol_file_uuid: uuid_at(HDR_SYMBOL_FILE_UUID),
            rosetta_read_only_addr: u64_at(HDR_ROSETTA_READ_ONLY_ADDR),
            rosetta_read_only_size: u64_at(HDR_ROSETTA_READ_ONLY_SIZE),
            rosetta_read_write_addr: u64_at(HDR_ROSETTA_READ_WRITE_ADDR),
            rosetta_read_write_size: u64_at(HDR_ROSETTA_READ_WRITE_SIZE),
            images_offset: u32_at(HDR_IMAGES_OFFSET),
            images_count: u32_at(HDR_IMAGES_COUNT),
            cache_sub_type: u32_at(HDR_CACHE_SUB_TYPE),
            objc_opts_offset: u64_at(HDR_OBJC_OPTS_OFFSET),
            objc_opts_size: u64_at(HDR_OBJC_OPTS_SIZE),
            cache_atlas_offset: u64_at(HDR_CACHE_ATLAS_OFFSET),
            cache_atlas_size: u64_at(HDR_CACHE_ATLAS_SIZE),
            dynamic_data_offset: u64_at(HDR_DYNAMIC_DATA_OFFSET),
            dynamic_data_max_size: u64_at(HDR_DYNAMIC_DATA_MAX_SIZE),
            tpro_mappings_offset: u32_at(HDR_TPRO_MAPPINGS_OFFSET),
            tpro_mappings_count: u32_at(HDR_TPRO_MAPPINGS_COUNT),
            function_variant_info_addr: u64_at(HDR_FUNCTION_VARIANT_INFO_ADDR),
            function_variant_info_size: u64_at(HDR_FUNCTION_VARIANT_INFO_SIZE),
            prewarming_data_offset: u64_at(HDR_PREWARMING_DATA_OFFSET),
            prewarming_data_size: u64_at(HDR_PREWARMING_DATA_SIZE),
            header_size,
        })
    }

    /// Number of header bytes present (`mapping_offset`, clamped to the input).
    pub fn header_size(&self) -> usize {
        self.header_size
    }

    /// `formatVersion` (low 8 bits of the flags word).
    pub fn format_version(&self) -> Option<u8> {
        self.header_flags.map(|f| (f & 0xff) as u8)
    }

    /// `dylibsExpectedOnDisk` flag bit.
    pub fn dylibs_expected_on_disk(&self) -> Option<bool> {
        self.header_flags.map(|f| f & (1 << 8) != 0)
    }

    /// `simulator` flag bit.
    pub fn simulator(&self) -> Option<bool> {
        self.header_flags.map(|f| f & (1 << 9) != 0)
    }

    /// `locallyBuiltCache` flag bit.
    pub fn locally_built_cache(&self) -> Option<bool> {
        self.header_flags.map(|f| f & (1 << 10) != 0)
    }

    /// `builtFromChainedFixups` flag bit.
    pub fn built_from_chained_fixups(&self) -> Option<bool> {
        self.header_flags.map(|f| f & (1 << 11) != 0)
    }

    /// `newFormatTLVs` flag bit.
    pub fn new_format_tlvs(&self) -> Option<bool> {
        self.header_flags.map(|f| f & (1 << 12) != 0)
    }

    /// True when subcache entries carry 32-byte `fileSuffix` strings (newer
    /// headers) rather than being bare `dyld_subcache_entry_v1` records.
    pub fn has_subcache_suffixes(&self) -> bool {
        (self.mapping_offset as usize) > HDR_CACHE_SUB_TYPE
    }

    /// True when the header carries a usable `mappingWithSlide*` table and the
    /// `dyld_cache_mapping_and_slide_info` layout should be used instead of
    /// the legacy `dyld_cache_mapping_info` table at `mapping_offset`.
    pub fn uses_mapping_with_slide(&self) -> bool {
        if (self.mapping_offset as usize) <= HDR_MAPPING_WITH_SLIDE_OFFSET {
            return false;
        }
        matches!(
            (self.mapping_with_slide_offset, self.mapping_with_slide_count),
            (Some(offset), Some(count)) if offset != 0 && count != 0
        )
    }

    /// Name for a `cacheType` value.
    pub fn cache_type_name(&self) -> Option<&'static str> {
        self.cache_type.map(cache_type_name)
    }
}

/// Human-readable name for a `cacheType` value.
pub fn cache_type_name(cache_type: u64) -> &'static str {
    match cache_type {
        DYLD_CACHE_TYPE_DEVELOPMENT => "development",
        DYLD_CACHE_TYPE_PRODUCTION => "production",
        DYLD_CACHE_TYPE_UNIVERSAL => "universal",
        _ => "unknown",
    }
}

// ---------------------------------------------------------------------------
// Raw mapping tables
// ---------------------------------------------------------------------------

/// One `dyld_cache_mapping_info` entry (legacy mapping table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldCacheMappingInfo {
    pub address: u64,
    pub size: u64,
    /// File offset from byte 0 of the file containing the mapping table.
    pub file_offset: u64,
    pub max_prot: u32,
    pub init_prot: u32,
}

/// One `dyld_cache_mapping_and_slide_info` entry (modern mapping table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldCacheMappingAndSlideInfo {
    pub address: u64,
    pub size: u64,
    /// File offset from byte 0 of the file containing the mapping table.
    pub file_offset: u64,
    /// File offset of this mapping's slide info (relative to the same file),
    /// or 0 when the mapping has no slide info.
    pub slide_info_file_offset: u64,
    /// Byte size of this mapping's slide info blob.
    pub slide_info_file_size: u64,
    /// `DYLD_CACHE_*` mapping flags.
    pub flags: u64,
    pub max_prot: u32,
    pub init_prot: u32,
}

/// Parses `count` `dyld_cache_mapping_info` entries starting at `offset`.
pub fn parse_mapping_infos(
    data: &[u8],
    offset: u64,
    count: u32,
) -> Result<Vec<DyldCacheMappingInfo>, DyldCacheError> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let total = u64::from(count)
        .checked_mul(DYLD_CACHE_MAPPING_INFO_SIZE as u64)
        .ok_or(DyldCacheError::OutOfBounds {
            what: "mapping infos",
            offset,
            size: u64::MAX,
            available: data.len(),
        })?;
    let chunk = checked_slice(data, offset, total, "mapping infos")?;
    let mut out = Vec::with_capacity(count as usize);
    for entry in chunk.as_chunks::<DYLD_CACHE_MAPPING_INFO_SIZE>().0 {
        out.push(DyldCacheMappingInfo {
            address: read_u64(entry, 0).ok_or(DyldCacheError::TooSmall)?,
            size: read_u64(entry, 8).ok_or(DyldCacheError::TooSmall)?,
            file_offset: read_u64(entry, 16).ok_or(DyldCacheError::TooSmall)?,
            max_prot: read_u32(entry, 24).ok_or(DyldCacheError::TooSmall)?,
            init_prot: read_u32(entry, 28).ok_or(DyldCacheError::TooSmall)?,
        });
    }
    Ok(out)
}

/// Parses `count` `dyld_cache_mapping_and_slide_info` entries at `offset`.
pub fn parse_mapping_and_slide_infos(
    data: &[u8],
    offset: u64,
    count: u32,
) -> Result<Vec<DyldCacheMappingAndSlideInfo>, DyldCacheError> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let total = u64::from(count)
        .checked_mul(DYLD_CACHE_MAPPING_AND_SLIDE_INFO_SIZE as u64)
        .ok_or(DyldCacheError::OutOfBounds {
            what: "mapping-and-slide infos",
            offset,
            size: u64::MAX,
            available: data.len(),
        })?;
    let chunk = checked_slice(data, offset, total, "mapping-and-slide infos")?;
    let mut out = Vec::with_capacity(count as usize);
    for entry in chunk
        .as_chunks::<DYLD_CACHE_MAPPING_AND_SLIDE_INFO_SIZE>()
        .0
    {
        out.push(DyldCacheMappingAndSlideInfo {
            address: read_u64(entry, 0).ok_or(DyldCacheError::TooSmall)?,
            size: read_u64(entry, 8).ok_or(DyldCacheError::TooSmall)?,
            file_offset: read_u64(entry, 16).ok_or(DyldCacheError::TooSmall)?,
            slide_info_file_offset: read_u64(entry, 24).ok_or(DyldCacheError::TooSmall)?,
            slide_info_file_size: read_u64(entry, 32).ok_or(DyldCacheError::TooSmall)?,
            flags: read_u64(entry, 40).ok_or(DyldCacheError::TooSmall)?,
            max_prot: read_u32(entry, 48).ok_or(DyldCacheError::TooSmall)?,
            init_prot: read_u32(entry, 52).ok_or(DyldCacheError::TooSmall)?,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Unified mapping view
// ---------------------------------------------------------------------------

/// A mapping from one cache file, unified across legacy and slide-aware
/// tables and across the main file and its subcaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheMapping {
    /// Unslid VM address of the start of the mapping.
    pub address: u64,
    pub size: u64,
    /// File offset of the mapping inside the file identified by `file_index`.
    pub file_offset: u64,
    pub max_prot: u32,
    pub init_prot: u32,
    /// `DYLD_CACHE_*` flags (0 for legacy mapping tables).
    pub flags: u64,
    /// File offset of this mapping's slide info within `file_index`, or 0.
    pub slide_info_file_offset: u64,
    /// Size of this mapping's slide info blob, or 0.
    pub slide_info_file_size: u64,
    /// Index into [`DyldCache::files`]: 0 is the main cache, 1.. are the
    /// declared subcaches in header order, and the final entry may be the
    /// `.symbols` file.
    pub file_index: usize,
}

impl CacheMapping {
    /// True when `vmaddr` falls inside `[address, address + size)`.
    pub fn contains(&self, vmaddr: u64) -> bool {
        vmaddr >= self.address && vmaddr - self.address < self.size
    }

    /// Translates a VM address inside this mapping to a file offset in the
    /// owning file.
    pub fn file_offset_for_vmaddr(&self, vmaddr: u64) -> Option<u64> {
        if !self.contains(vmaddr) {
            return None;
        }
        self.file_offset.checked_add(vmaddr - self.address)
    }

    /// Translates a file offset in the owning file to a VM address.
    pub fn vmaddr_for_file_offset(&self, file_offset: u64) -> Option<u64> {
        if file_offset < self.file_offset || file_offset - self.file_offset >= self.size {
            return None;
        }
        self.address.checked_add(file_offset - self.file_offset)
    }

    /// True when the mapping is readable at init time.
    pub fn is_readable(&self) -> bool {
        self.init_prot & VM_PROT_READ != 0
    }

    /// True when the mapping is writable at init time.
    pub fn is_writable(&self) -> bool {
        self.init_prot & VM_PROT_WRITE != 0
    }

    /// True when the mapping is executable.
    pub fn is_executable(&self) -> bool {
        self.init_prot & VM_PROT_EXECUTE != 0
    }

    /// dyld's region name for this mapping (`__TEXT`, `__DATA`, `__AUTH`,
    /// `__AUTH_CONST`, `__LINKEDIT`, ...), derived from protections and flags.
    pub fn region_name(&self) -> &'static str {
        if self.max_prot & VM_PROT_EXECUTE != 0 {
            if self.flags & DYLD_CACHE_MAPPING_TEXT_STUBS != 0 {
                "__TEXT_STUBS"
            } else {
                "__TEXT"
            }
        } else if self.max_prot & VM_PROT_WRITE != 0 {
            if self.flags & DYLD_CACHE_MAPPING_AUTH_DATA != 0 {
                if self.flags & DYLD_CACHE_MAPPING_DIRTY_DATA != 0 {
                    "__AUTH_DIRTY"
                } else if self.flags & DYLD_CACHE_MAPPING_CONST_TPRO_DATA != 0 {
                    "__AUTH_TPRO_CONST"
                } else if self.flags & DYLD_CACHE_MAPPING_CONST_DATA != 0 {
                    "__AUTH_CONST"
                } else {
                    "__AUTH"
                }
            } else if self.flags & DYLD_CACHE_MAPPING_DIRTY_DATA != 0 {
                "__DATA_DIRTY"
            } else if self.flags & DYLD_CACHE_MAPPING_CONST_TPRO_DATA != 0 {
                "__TPRO_CONST"
            } else if self.flags & DYLD_CACHE_MAPPING_CONST_DATA != 0 {
                "__DATA_CONST"
            } else {
                "__DATA"
            }
        } else if self.max_prot & VM_PROT_READ != 0 {
            if self.flags & DYLD_CACHE_READ_ONLY_DATA != 0 {
                "__READ_ONLY"
            } else {
                "__LINKEDIT"
            }
        } else {
            "*unknown*"
        }
    }
}

fn validate_mapping(
    index: usize,
    address: u64,
    size: u64,
    file_offset: u64,
    file_len: usize,
) -> Result<(), DyldCacheError> {
    if size == 0 {
        return Err(DyldCacheError::InvalidMapping {
            index,
            reason: "mapping size is zero",
        });
    }
    if address.checked_add(size).is_none() {
        return Err(DyldCacheError::InvalidMapping {
            index,
            reason: "mapping address range overflows",
        });
    }
    let file_end = file_offset
        .checked_add(size)
        .ok_or(DyldCacheError::InvalidMapping {
            index,
            reason: "mapping file range overflows",
        })?;
    if file_end > file_len as u64 {
        return Err(DyldCacheError::InvalidMapping {
            index,
            reason: "mapping extends past the end of its cache file",
        });
    }
    Ok(())
}

/// Parses the mappings of one cache file (main or subcache), producing
/// unified [`CacheMapping`] entries tagged with `file_index`.
fn parse_file_mappings(
    data: &[u8],
    header: &DyldCacheHeader,
    file_index: usize,
) -> Result<Vec<CacheMapping>, DyldCacheError> {
    let mut out = Vec::new();
    if header.uses_mapping_with_slide() {
        let offset = u64::from(header.mapping_with_slide_offset.unwrap_or(0));
        let count = header.mapping_with_slide_count.unwrap_or(0);
        let raw = parse_mapping_and_slide_infos(data, offset, count)?;
        for (index, m) in raw.into_iter().enumerate() {
            validate_mapping(index, m.address, m.size, m.file_offset, data.len())?;
            out.push(CacheMapping {
                address: m.address,
                size: m.size,
                file_offset: m.file_offset,
                max_prot: m.max_prot,
                init_prot: m.init_prot,
                flags: m.flags,
                slide_info_file_offset: m.slide_info_file_offset,
                slide_info_file_size: m.slide_info_file_size,
                file_index,
            });
        }
    } else {
        let raw =
            parse_mapping_infos(data, u64::from(header.mapping_offset), header.mapping_count)?;
        for (index, m) in raw.into_iter().enumerate() {
            validate_mapping(index, m.address, m.size, m.file_offset, data.len())?;
            // Legacy layout: one slide info blob for the data region, which
            // dyld attaches to mapping index 1.
            let (slide_offset, slide_size) =
                if index == 1 && header.slide_info_size_unused.unwrap_or(0) != 0 {
                    (
                        header.slide_info_offset_unused.unwrap_or(0),
                        header.slide_info_size_unused.unwrap_or(0),
                    )
                } else {
                    (0, 0)
                };
            out.push(CacheMapping {
                address: m.address,
                size: m.size,
                file_offset: m.file_offset,
                max_prot: m.max_prot,
                init_prot: m.init_prot,
                flags: 0,
                slide_info_file_offset: slide_offset,
                slide_info_file_size: slide_size,
                file_index,
            });
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Subcache entries
// ---------------------------------------------------------------------------

/// One `dyld_subcache_entry` (or `dyld_subcache_entry_v1` for old headers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DyldSubcacheEntry {
    /// UUID of the subcache file.
    pub uuid: Uuid,
    /// Offset of this subcache's first VM byte from the main cache base.
    pub cache_vm_offset: u64,
    /// File-name suffix appended to the main cache path (e.g. `".01"`,
    /// `".25.data"`). `None` for old v1 entries, where the suffix is derived
    /// from the entry index as `".{i+1}"`.
    pub file_suffix: Option<String>,
}

/// Parses the subcache entry array declared by `header`.
///
/// Newer headers store 56-byte entries with a 32-byte `fileSuffix`; older
/// headers (with `mappingOffset <= offsetof(cacheSubType)`) store 24-byte
/// entries without suffixes.
pub fn parse_subcache_entries(
    data: &[u8],
    header: &DyldCacheHeader,
) -> Result<Vec<DyldSubcacheEntry>, DyldCacheError> {
    let (Some(offset), Some(count)) = (header.sub_cache_array_offset, header.sub_cache_array_count)
    else {
        return Ok(Vec::new());
    };
    if count == 0 {
        return Ok(Vec::new());
    }
    let has_suffixes = header.has_subcache_suffixes();
    let entry_size = if has_suffixes {
        DYLD_SUBCACHE_ENTRY_SIZE
    } else {
        DYLD_SUBCACHE_ENTRY_V1_SIZE
    };
    let total =
        u64::from(count)
            .checked_mul(entry_size as u64)
            .ok_or(DyldCacheError::OutOfBounds {
                what: "subcache entries",
                offset: u64::from(offset),
                size: u64::MAX,
                available: data.len(),
            })?;
    let chunk = checked_slice(data, u64::from(offset), total, "subcache entries")?;
    let mut out = Vec::with_capacity(count as usize);
    for entry in chunk.chunks_exact(entry_size) {
        let uuid = read_uuid_at(entry, 0).ok_or(DyldCacheError::TooSmall)?;
        let cache_vm_offset = read_u64(entry, 16).ok_or(DyldCacheError::TooSmall)?;
        let file_suffix = if has_suffixes {
            Some(fixed_name(&entry[24..56]))
        } else {
            None
        };
        out.push(DyldSubcacheEntry {
            uuid,
            cache_vm_offset,
            file_suffix,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Images
// ---------------------------------------------------------------------------

/// One `dyld_cache_image_info` entry with its resolved install path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DyldCacheImageInfo {
    /// Unslid address of the image's Mach-O header (start of `__TEXT`).
    pub address: u64,
    pub mod_time: u64,
    pub inode: u64,
    /// File offset of the path string in the main cache file.
    pub path_file_offset: u32,
    pub pad: u32,
    /// NUL-terminated path string at `path_file_offset`, decoded lossily.
    pub path: String,
}

fn parse_images(
    data: &[u8],
    header: &DyldCacheHeader,
) -> Result<Vec<DyldCacheImageInfo>, DyldCacheError> {
    let (offset, count) = match (header.images_offset, header.images_count) {
        (Some(offset), Some(count)) => (u64::from(offset), count),
        _ => (u64::from(header.images_offset_old), header.images_count_old),
    };
    if count == 0 {
        return Ok(Vec::new());
    }
    let total = u64::from(count)
        .checked_mul(DYLD_CACHE_IMAGE_INFO_SIZE as u64)
        .ok_or(DyldCacheError::OutOfBounds {
            what: "image infos",
            offset,
            size: u64::MAX,
            available: data.len(),
        })?;
    let chunk = checked_slice(data, offset, total, "image infos")?;
    let mut out = Vec::with_capacity(count as usize);
    for (index, entry) in chunk
        .as_chunks::<DYLD_CACHE_IMAGE_INFO_SIZE>()
        .0
        .iter()
        .enumerate()
    {
        let address = read_u64(entry, 0).ok_or(DyldCacheError::TooSmall)?;
        let mod_time = read_u64(entry, 8).ok_or(DyldCacheError::TooSmall)?;
        let inode = read_u64(entry, 16).ok_or(DyldCacheError::TooSmall)?;
        let path_file_offset = read_u32(entry, 24).ok_or(DyldCacheError::TooSmall)?;
        let pad = read_u32(entry, 28).ok_or(DyldCacheError::TooSmall)?;
        let path_start = path_file_offset as usize;
        let tail = data.get(path_start..).ok_or(DyldCacheError::InvalidImage {
            index,
            reason: "path offset is outside the cache file",
        })?;
        let nul = tail
            .iter()
            .position(|&b| b == 0)
            .ok_or(DyldCacheError::InvalidImage {
                index,
                reason: "path string is not NUL-terminated",
            })?;
        out.push(DyldCacheImageInfo {
            address,
            mod_time,
            inode,
            path_file_offset,
            pad,
            path: String::from_utf8_lossy(&tail[..nul]).into_owned(),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Slide info
// ---------------------------------------------------------------------------

/// Raw `dyld_cache_slide_info` (version 1). Only the fixed header is parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldCacheSlideInfo {
    pub version: u32,
    pub toc_offset: u32,
    pub toc_count: u32,
    pub entries_offset: u32,
    pub entries_count: u32,
    pub entries_size: u32,
}

/// Parsed `dyld_cache_slide_info2` with its `page_starts` / `page_extras`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DyldCacheSlideInfo2 {
    pub version: u32,
    pub page_size: u32,
    pub page_starts_offset: u32,
    pub page_starts_count: u32,
    pub page_extras_offset: u32,
    pub page_extras_count: u32,
    pub delta_mask: u64,
    pub value_add: u64,
    pub page_starts: Vec<u16>,
    pub page_extras: Vec<u16>,
}

/// Parsed `dyld_cache_slide_info3` with its `page_starts` array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DyldCacheSlideInfo3 {
    pub version: u32,
    pub page_size: u32,
    pub page_starts_count: u32,
    pub auth_value_add: u64,
    pub page_starts: Vec<u16>,
}

/// Parsed `dyld_cache_slide_info4` with its `page_starts` / `page_extras`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DyldCacheSlideInfo4 {
    pub version: u32,
    pub page_size: u32,
    pub page_starts_offset: u32,
    pub page_starts_count: u32,
    pub page_extras_offset: u32,
    pub page_extras_count: u32,
    pub delta_mask: u64,
    pub value_add: u64,
    pub page_starts: Vec<u16>,
    pub page_extras: Vec<u16>,
}

/// Parsed `dyld_cache_slide_info5` with its `page_starts` array. This is the
/// format used by current arm64e caches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DyldCacheSlideInfo5 {
    pub version: u32,
    pub page_size: u32,
    pub page_starts_count: u32,
    pub value_add: u64,
    pub page_starts: Vec<u16>,
}

/// Parsed slide info blob of any known version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlideInfo {
    V1(DyldCacheSlideInfo),
    V2(DyldCacheSlideInfo2),
    V3(DyldCacheSlideInfo3),
    V4(DyldCacheSlideInfo4),
    V5(DyldCacheSlideInfo5),
}

/// How the rebase chains of one page are encoded in a slide info blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlidePageLayout {
    /// The page contains no values that need rebasing.
    NoRebase,
    /// One chain starting at `offset` bytes from the start of the page.
    Chain {
        /// Byte offset of the first chained pointer in the page.
        offset: u32,
    },
    /// Multiple chains; `extras_index` indexes the `page_extras` array. Each
    /// extra entry gives a chain's start offset in 4-byte units (masked with
    /// `0x3FFF` for v2, `0x7FFF` for v4), and the high bit (`END`) marks the
    /// last entry for the page.
    ExtraChains { extras_index: usize },
}

fn parse_u16_array(
    bytes: &[u8],
    offset: u32,
    count: u32,
    what: &'static str,
) -> Result<Vec<u16>, DyldCacheError> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let total = u64::from(count) * 2;
    let start = offset as usize;
    let end = start
        .checked_add(total as usize)
        .ok_or(DyldCacheError::InvalidSlideInfo(what))?;
    let slice = bytes
        .get(start..end)
        .ok_or(DyldCacheError::InvalidSlideInfo(what))?;
    Ok(slice
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect())
}

/// Parses a slide info blob and dispatches on its leading `version` word.
///
/// Versions 1..=5 are supported. Full pointer relocation (walking the chains
/// and rewriting the mapped pages) is not performed here; the raw tables and
/// [`SlidePointer3`] / [`SlidePointer5`] decoders are exposed for that.
pub fn parse_slide_info(bytes: &[u8]) -> Result<SlideInfo, DyldCacheError> {
    let version = read_u32(bytes, 0).ok_or(DyldCacheError::InvalidSlideInfo(
        "slide info is shorter than 4 bytes",
    ))?;
    match version {
        1 => {
            let header = bytes.get(..24).ok_or(DyldCacheError::InvalidSlideInfo(
                "version 1 slide info header is truncated",
            ))?;
            Ok(SlideInfo::V1(DyldCacheSlideInfo {
                version: read_u32(header, 0).ok_or(DyldCacheError::TooSmall)?,
                toc_offset: read_u32(header, 4).ok_or(DyldCacheError::TooSmall)?,
                toc_count: read_u32(header, 8).ok_or(DyldCacheError::TooSmall)?,
                entries_offset: read_u32(header, 12).ok_or(DyldCacheError::TooSmall)?,
                entries_count: read_u32(header, 16).ok_or(DyldCacheError::TooSmall)?,
                entries_size: read_u32(header, 20).ok_or(DyldCacheError::TooSmall)?,
            }))
        }
        2 => {
            let header = bytes.get(..40).ok_or(DyldCacheError::InvalidSlideInfo(
                "version 2 slide info header is truncated",
            ))?;
            let page_size = read_u32(header, 4).ok_or(DyldCacheError::TooSmall)?;
            if page_size == 0 {
                return Err(DyldCacheError::InvalidSlideInfo("page_size is zero"));
            }
            let page_starts_offset = read_u32(header, 8).ok_or(DyldCacheError::TooSmall)?;
            let page_starts_count = read_u32(header, 12).ok_or(DyldCacheError::TooSmall)?;
            let page_extras_offset = read_u32(header, 16).ok_or(DyldCacheError::TooSmall)?;
            let page_extras_count = read_u32(header, 20).ok_or(DyldCacheError::TooSmall)?;
            let page_starts = parse_u16_array(
                bytes,
                page_starts_offset,
                page_starts_count,
                "version 2 page_starts array extends past the slide info",
            )?;
            let page_extras = parse_u16_array(
                bytes,
                page_extras_offset,
                page_extras_count,
                "version 2 page_extras array extends past the slide info",
            )?;
            Ok(SlideInfo::V2(DyldCacheSlideInfo2 {
                version,
                page_size,
                page_starts_offset,
                page_starts_count,
                page_extras_offset,
                page_extras_count,
                delta_mask: read_u64(header, 24).ok_or(DyldCacheError::TooSmall)?,
                value_add: read_u64(header, 32).ok_or(DyldCacheError::TooSmall)?,
                page_starts,
                page_extras,
            }))
        }
        3 => {
            let header = bytes.get(..24).ok_or(DyldCacheError::InvalidSlideInfo(
                "version 3 slide info header is truncated",
            ))?;
            let page_size = read_u32(header, 4).ok_or(DyldCacheError::TooSmall)?;
            if page_size == 0 {
                return Err(DyldCacheError::InvalidSlideInfo("page_size is zero"));
            }
            let page_starts_count = read_u32(header, 8).ok_or(DyldCacheError::TooSmall)?;
            let auth_value_add = read_u64(header, 16).ok_or(DyldCacheError::TooSmall)?;
            let page_starts = parse_u16_array(
                bytes,
                24,
                page_starts_count,
                "version 3 page_starts array extends past the slide info",
            )?;
            Ok(SlideInfo::V3(DyldCacheSlideInfo3 {
                version,
                page_size,
                page_starts_count,
                auth_value_add,
                page_starts,
            }))
        }
        4 => {
            let header = bytes.get(..40).ok_or(DyldCacheError::InvalidSlideInfo(
                "version 4 slide info header is truncated",
            ))?;
            let page_size = read_u32(header, 4).ok_or(DyldCacheError::TooSmall)?;
            if page_size == 0 {
                return Err(DyldCacheError::InvalidSlideInfo("page_size is zero"));
            }
            let page_starts_offset = read_u32(header, 8).ok_or(DyldCacheError::TooSmall)?;
            let page_starts_count = read_u32(header, 12).ok_or(DyldCacheError::TooSmall)?;
            let page_extras_offset = read_u32(header, 16).ok_or(DyldCacheError::TooSmall)?;
            let page_extras_count = read_u32(header, 20).ok_or(DyldCacheError::TooSmall)?;
            let page_starts = parse_u16_array(
                bytes,
                page_starts_offset,
                page_starts_count,
                "version 4 page_starts array extends past the slide info",
            )?;
            let page_extras = parse_u16_array(
                bytes,
                page_extras_offset,
                page_extras_count,
                "version 4 page_extras array extends past the slide info",
            )?;
            Ok(SlideInfo::V4(DyldCacheSlideInfo4 {
                version,
                page_size,
                page_starts_offset,
                page_starts_count,
                page_extras_offset,
                page_extras_count,
                delta_mask: read_u64(header, 24).ok_or(DyldCacheError::TooSmall)?,
                value_add: read_u64(header, 32).ok_or(DyldCacheError::TooSmall)?,
                page_starts,
                page_extras,
            }))
        }
        5 => {
            let header = bytes.get(..24).ok_or(DyldCacheError::InvalidSlideInfo(
                "version 5 slide info header is truncated",
            ))?;
            let page_size = read_u32(header, 4).ok_or(DyldCacheError::TooSmall)?;
            if page_size == 0 {
                return Err(DyldCacheError::InvalidSlideInfo("page_size is zero"));
            }
            let page_starts_count = read_u32(header, 8).ok_or(DyldCacheError::TooSmall)?;
            let value_add = read_u64(header, 16).ok_or(DyldCacheError::TooSmall)?;
            let page_starts = parse_u16_array(
                bytes,
                24,
                page_starts_count,
                "version 5 page_starts array extends past the slide info",
            )?;
            Ok(SlideInfo::V5(DyldCacheSlideInfo5 {
                version,
                page_size,
                page_starts_count,
                value_add,
                page_starts,
            }))
        }
        other => Err(DyldCacheError::UnsupportedSlideVersion(other)),
    }
}

/// Reads the version word of a slide info blob without parsing the rest.
pub fn detect_slide_info_version(bytes: &[u8]) -> Result<u32, DyldCacheError> {
    read_u32(bytes, 0).ok_or(DyldCacheError::InvalidSlideInfo(
        "slide info is shorter than 4 bytes",
    ))
}

impl SlideInfo {
    /// Version word (1..=5).
    pub fn version(&self) -> u32 {
        match self {
            SlideInfo::V1(info) => info.version,
            SlideInfo::V2(info) => info.version,
            SlideInfo::V3(info) => info.version,
            SlideInfo::V4(info) => info.version,
            SlideInfo::V5(info) => info.version,
        }
    }

    /// Page size covered by the slide info, or `None` for version 1.
    pub fn page_size(&self) -> Option<u32> {
        match self {
            SlideInfo::V1(_) => None,
            SlideInfo::V2(info) => Some(info.page_size),
            SlideInfo::V3(info) => Some(info.page_size),
            SlideInfo::V4(info) => Some(info.page_size),
            SlideInfo::V5(info) => Some(info.page_size),
        }
    }

    /// The `page_starts` array (empty for version 1).
    pub fn page_starts(&self) -> &[u16] {
        match self {
            SlideInfo::V1(_) => &[],
            SlideInfo::V2(info) => &info.page_starts,
            SlideInfo::V3(info) => &info.page_starts,
            SlideInfo::V4(info) => &info.page_starts,
            SlideInfo::V5(info) => &info.page_starts,
        }
    }

    /// Number of pages described by this slide info.
    pub fn page_count(&self) -> usize {
        self.page_starts().len()
    }

    /// The `page_extras` array (only versions 2 and 4 have one).
    pub fn page_extras(&self) -> &[u16] {
        match self {
            SlideInfo::V2(info) => &info.page_extras,
            SlideInfo::V4(info) => &info.page_extras,
            SlideInfo::V1(_) | SlideInfo::V3(_) | SlideInfo::V5(_) => &[],
        }
    }

    /// Base value added when rebasing (versions 2..=5).
    pub fn value_add(&self) -> Option<u64> {
        match self {
            SlideInfo::V1(_) => None,
            SlideInfo::V2(info) => Some(info.value_add),
            SlideInfo::V3(info) => Some(info.auth_value_add),
            SlideInfo::V4(info) => Some(info.value_add),
            SlideInfo::V5(info) => Some(info.value_add),
        }
    }

    /// Delta bit mask (versions 2 and 4 only).
    pub fn delta_mask(&self) -> Option<u64> {
        match self {
            SlideInfo::V2(info) => Some(info.delta_mask),
            SlideInfo::V4(info) => Some(info.delta_mask),
            SlideInfo::V1(_) | SlideInfo::V3(_) | SlideInfo::V5(_) => None,
        }
    }

    /// Classifies one page's rebase chain encoding. Returns `None` if
    /// `page_index` is outside `page_starts` or for version 1 (which has no
    /// per-page table).
    pub fn page_layout(&self, page_index: usize) -> Option<SlidePageLayout> {
        let start = *self.page_starts().get(page_index)?;
        Some(match self {
            SlideInfo::V1(_) => return None,
            SlideInfo::V2(_) => {
                if start == DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE {
                    SlidePageLayout::NoRebase
                } else if start & DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA != 0 {
                    SlidePageLayout::ExtraChains {
                        extras_index: usize::from(start & !DYLD_CACHE_SLIDE_PAGE_ATTRS),
                    }
                } else {
                    SlidePageLayout::Chain {
                        offset: u32::from(start) * 4,
                    }
                }
            }
            SlideInfo::V3(_) => {
                if start == DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE {
                    SlidePageLayout::NoRebase
                } else {
                    SlidePageLayout::Chain {
                        offset: u32::from(start),
                    }
                }
            }
            SlideInfo::V4(_) => {
                if start == DYLD_CACHE_SLIDE4_PAGE_NO_REBASE {
                    SlidePageLayout::NoRebase
                } else if start & DYLD_CACHE_SLIDE4_PAGE_USE_EXTRA != 0 {
                    SlidePageLayout::ExtraChains {
                        extras_index: usize::from(start & DYLD_CACHE_SLIDE4_PAGE_INDEX),
                    }
                } else {
                    SlidePageLayout::Chain {
                        offset: u32::from(start) * 4,
                    }
                }
            }
            SlideInfo::V5(_) => {
                if start == DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE {
                    SlidePageLayout::NoRebase
                } else {
                    SlidePageLayout::Chain {
                        offset: u32::from(start),
                    }
                }
            }
        })
    }
}

/// Decoded `dyld_cache_slide_pointer3` (version 3 slide info).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlidePointer3 {
    /// Unauthenticated pointer.
    Plain {
        /// 51-bit pointer value (top 8 bits are stored separately in the
        /// target mapping's high bits).
        pointer_value: u64,
        /// Byte- or 8-byte-stride delta to the next pointer (`offsetToNextPointer`).
        offset_to_next: u16,
    },
    /// Authenticated pointer.
    Auth {
        offset_from_shared_cache_base: u32,
        diversity: u16,
        has_address_diversity: bool,
        /// 2-bit key selector (0 = IA, 1 = IB, 2 = DA, 3 = DB on arm64e).
        key: u8,
        offset_to_next: u16,
    },
}

impl SlidePointer3 {
    /// Decodes a raw 64-bit v3 slide pointer.
    pub fn decode(raw: u64) -> Self {
        if raw >> 63 != 0 {
            SlidePointer3::Auth {
                offset_from_shared_cache_base: (raw & 0xFFFF_FFFF) as u32,
                diversity: ((raw >> 32) & 0xFFFF) as u16,
                has_address_diversity: (raw >> 48) & 1 != 0,
                key: ((raw >> 49) & 0x3) as u8,
                offset_to_next: ((raw >> 51) & 0x7FF) as u16,
            }
        } else {
            SlidePointer3::Plain {
                pointer_value: raw & ((1u64 << 51) - 1),
                offset_to_next: ((raw >> 51) & 0x7FF) as u16,
            }
        }
    }
}

/// Decoded `dyld_cache_slide_pointer5` (version 5 slide info), laid out like
/// `dyld_chained_ptr_arm64e_shared_cache_{rebase,auth_rebase}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlidePointer5 {
    /// Unauthenticated shared-cache pointer.
    Regular {
        /// 34-bit offset from the start of the shared cache.
        runtime_offset: u64,
        /// 8-bit value placed in bits 56..64 of the rebased pointer.
        high8: u8,
        /// Unused 10-bit field (preserved as stored).
        unused: u16,
        /// 11-bit delta in 8-byte units to the next chained pointer.
        next: u16,
    },
    /// Authenticated shared-cache pointer.
    Auth {
        /// 34-bit offset from the start of the shared cache.
        runtime_offset: u64,
        diversity: u16,
        addr_div: bool,
        /// False selects key IA, true selects key DA.
        key_is_data: bool,
        /// 11-bit delta in 8-byte units to the next chained pointer.
        next: u16,
    },
}

impl SlidePointer5 {
    /// Decodes a raw 64-bit v5 slide pointer.
    pub fn decode(raw: u64) -> Self {
        let runtime_offset = raw & ((1u64 << 34) - 1);
        let next = ((raw >> 52) & 0x7FF) as u16;
        if raw >> 63 != 0 {
            SlidePointer5::Auth {
                runtime_offset,
                diversity: ((raw >> 34) & 0xFFFF) as u16,
                addr_div: (raw >> 50) & 1 != 0,
                key_is_data: (raw >> 51) & 1 != 0,
                next,
            }
        } else {
            SlidePointer5::Regular {
                runtime_offset,
                high8: ((raw >> 34) & 0xFF) as u8,
                unused: ((raw >> 42) & 0x3FF) as u16,
                next,
            }
        }
    }
}

/// Slide info parsed from one mapping, together with where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingSlideInfo {
    /// Index into [`DyldCache::mappings`] of the mapping this blob describes.
    pub mapping_index: usize,
    /// File (index into [`DyldCache::files`]) holding the slide info blob.
    pub file_index: usize,
    /// File offset of the blob inside `file_index`.
    pub slide_info_file_offset: u64,
    /// Declared size of the blob in bytes.
    pub slide_info_file_size: u64,
    pub info: SlideInfo,
}

fn collect_slide_infos(
    files: &[&[u8]],
    mappings: &[CacheMapping],
) -> Result<Vec<MappingSlideInfo>, DyldCacheError> {
    let mut out = Vec::new();
    for (mapping_index, mapping) in mappings.iter().enumerate() {
        if mapping.slide_info_file_offset == 0 || mapping.slide_info_file_size == 0 {
            continue;
        }
        let bytes = *files
            .get(mapping.file_index)
            .ok_or(DyldCacheError::InvalidMapping {
                index: mapping_index,
                reason: "slide info references a missing file",
            })?;
        let slice = checked_slice(
            bytes,
            mapping.slide_info_file_offset,
            mapping.slide_info_file_size,
            "slide info",
        )?;
        let info = parse_slide_info(slice)?;
        out.push(MappingSlideInfo {
            mapping_index,
            file_index: mapping.file_index,
            slide_info_file_offset: mapping.slide_info_file_offset,
            slide_info_file_size: mapping.slide_info_file_size,
            info,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Local symbols
// ---------------------------------------------------------------------------

/// Raw `dyld_cache_local_symbols_info` header. All offsets are relative to the
/// start of the local symbols chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldCacheLocalSymbolsInfo {
    pub nlist_offset: u32,
    pub nlist_count: u32,
    pub strings_offset: u32,
    pub strings_size: u32,
    pub entries_offset: u32,
    pub entries_count: u32,
}

/// One local-symbols per-dylib entry (`dyld_cache_local_symbols_entry` or
/// `dyld_cache_local_symbols_entry_64`), with `dylib_offset` widened to u64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldCacheLocalSymbolsEntry {
    /// Dylib offset: a VM offset from the cache base in 64-bit entry format
    /// (`entry_format_64 == true`), or a cache file offset in the old format.
    pub dylib_offset: u64,
    /// Index of the first symbol in [`LocalSymbols::symbols`].
    pub nlist_start_index: u32,
    /// Number of symbols belonging to this dylib.
    pub nlist_count: u32,
}

/// Parsed local symbols: header, per-dylib entries and decoded nlist_64 symbols.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSymbols {
    pub info: DyldCacheLocalSymbolsInfo,
    pub entries: Vec<DyldCacheLocalSymbolsEntry>,
    pub symbols: Vec<Symbol>,
    /// True when the per-dylib entries use the 64-bit `dylibOffset` layout.
    pub entry_format_64: bool,
    by_name: HashMap<String, usize>,
}

impl LocalSymbols {
    /// Looks up the first non-debug symbol with `name`.
    pub fn lookup_symbol_by_name(&self, name: &str) -> Option<&Symbol> {
        self.by_name
            .get(name)
            .and_then(|&index| self.symbols.get(index))
    }

    /// Iterates over every symbol (including duplicates and debug entries)
    /// named `name`.
    pub fn symbols_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Symbol> + 'a {
        self.symbols
            .iter()
            .filter(move |symbol| symbol.name == name)
    }

    /// Iterates over every symbol whose `n_value` equals `vmaddr`.
    pub fn lookup_symbols_by_address<'a>(
        &'a self,
        vmaddr: u64,
    ) -> impl Iterator<Item = &'a Symbol> + 'a {
        self.symbols
            .iter()
            .filter(move |symbol| symbol.n_value == vmaddr)
    }

    /// Looks up a symbol by address, preferring non-debug entries.
    pub fn lookup_symbol_by_address(&self, vmaddr: u64) -> Option<&Symbol> {
        let mut fallback = None;
        for symbol in &self.symbols {
            if symbol.n_value != vmaddr {
                continue;
            }
            if !symbol.is_debug() {
                return Some(symbol);
            }
            if fallback.is_none() {
                fallback = Some(symbol);
            }
        }
        fallback
    }

    /// Returns the symbols belonging to the `entry_index`-th per-dylib entry.
    pub fn symbols_for_entry(&self, entry_index: usize) -> Option<&[Symbol]> {
        let entry = self.entries.get(entry_index)?;
        let start = entry.nlist_start_index as usize;
        let end = start.checked_add(entry.nlist_count as usize)?;
        self.symbols.get(start..end)
    }

    /// Finds the per-dylib entry whose `dylib_offset` equals `dylib_offset`,
    /// returning its index and entry.
    pub fn entry_for_dylib_offset(
        &self,
        dylib_offset: u64,
    ) -> Option<(usize, &DyldCacheLocalSymbolsEntry)> {
        self.entries
            .iter()
            .enumerate()
            .find(|(_, entry)| entry.dylib_offset == dylib_offset)
    }
}

/// True when the local-symbols per-dylib entries of a cache with `header` use
/// the 64-bit `dylibOffset` (`_64`) layout.
fn uses_64_bit_local_entries(header: &DyldCacheHeader) -> bool {
    (header.mapping_offset as usize) >= HDR_SYMBOL_FILE_UUID
}

/// Parses a `dyld_cache_local_symbols_info` chunk located at `[offset,
/// offset + size)` inside `data`.
///
/// `entries64` selects the 16-byte `dyld_cache_local_symbols_entry_64` layout
/// (new caches) instead of the 12-byte legacy entry layout.
pub fn parse_local_symbols(
    data: &[u8],
    offset: u64,
    size: u64,
    entries64: bool,
) -> Result<LocalSymbols, DyldCacheError> {
    let chunk = checked_slice(data, offset, size, "local symbols")?;
    if chunk.len() < DYLD_CACHE_LOCAL_SYMBOLS_INFO_SIZE {
        return Err(DyldCacheError::InvalidLocalSymbols(
            "chunk is shorter than dyld_cache_local_symbols_info",
        ));
    }
    let read_info_u32 = |off: usize| -> Result<u32, DyldCacheError> {
        read_u32(chunk, off).ok_or(DyldCacheError::InvalidLocalSymbols(
            "truncated local symbols header",
        ))
    };
    let info = DyldCacheLocalSymbolsInfo {
        nlist_offset: read_info_u32(0)?,
        nlist_count: read_info_u32(4)?,
        strings_offset: read_info_u32(8)?,
        strings_size: read_info_u32(12)?,
        entries_offset: read_info_u32(16)?,
        entries_count: read_info_u32(20)?,
    };

    let nlist_total = (info.nlist_count as usize)
        .checked_mul(NLIST_64_SIZE)
        .ok_or(DyldCacheError::InvalidLocalSymbols("nlist count overflows"))?;
    let nlist_start = info.nlist_offset as usize;
    let nlist_end = nlist_start
        .checked_add(nlist_total)
        .ok_or(DyldCacheError::InvalidLocalSymbols("nlist range overflows"))?;
    let nlist_bytes =
        chunk
            .get(nlist_start..nlist_end)
            .ok_or(DyldCacheError::InvalidLocalSymbols(
                "nlist entries extend past the local symbols chunk",
            ))?;

    let strings_start = info.strings_offset as usize;
    let strings_end = strings_start
        .checked_add(info.strings_size as usize)
        .ok_or(DyldCacheError::InvalidLocalSymbols(
            "string pool range overflows",
        ))?;
    let strings_bytes =
        chunk
            .get(strings_start..strings_end)
            .ok_or(DyldCacheError::InvalidLocalSymbols(
                "string pool extends past the local symbols chunk",
            ))?;

    let entry_size = if entries64 {
        DYLD_CACHE_LOCAL_SYMBOLS_ENTRY_64_SIZE
    } else {
        DYLD_CACHE_LOCAL_SYMBOLS_ENTRY_SIZE
    };
    let entries_total = (info.entries_count as usize)
        .checked_mul(entry_size)
        .ok_or(DyldCacheError::InvalidLocalSymbols(
            "entries count overflows",
        ))?;
    let entries_start = info.entries_offset as usize;
    let entries_end =
        entries_start
            .checked_add(entries_total)
            .ok_or(DyldCacheError::InvalidLocalSymbols(
                "entries range overflows",
            ))?;
    let entries_bytes =
        chunk
            .get(entries_start..entries_end)
            .ok_or(DyldCacheError::InvalidLocalSymbols(
                "per-dylib entries extend past the local symbols chunk",
            ))?;

    let mut symbols = Vec::with_capacity(info.nlist_count as usize);
    for entry in nlist_bytes.as_chunks::<NLIST_64_SIZE>().0 {
        let n_strx = read_u32(entry, 0).ok_or(DyldCacheError::InvalidLocalSymbols(
            "truncated nlist_64 entry",
        ))?;
        let n_type = entry[4];
        let n_sect = entry[5];
        let n_desc = u16::from_le_bytes([entry[6], entry[7]]);
        let n_value = read_u64(entry, 8).ok_or(DyldCacheError::InvalidLocalSymbols(
            "truncated nlist_64 entry",
        ))?;
        let name =
            if n_strx == 0 {
                String::new()
            } else {
                let strx = n_strx as usize;
                let tail = strings_bytes
                    .get(strx..)
                    .ok_or(DyldCacheError::InvalidLocalSymbols(
                        "symbol n_strx is outside the string pool",
                    ))?;
                let nul = tail.iter().position(|&b| b == 0).ok_or(
                    DyldCacheError::InvalidLocalSymbols("symbol name is not NUL-terminated"),
                )?;
                String::from_utf8_lossy(&tail[..nul]).into_owned()
            };
        symbols.push(Symbol {
            name,
            n_type,
            n_sect,
            n_desc,
            n_value,
        });
    }

    let mut entries = Vec::with_capacity(info.entries_count as usize);
    for entry in entries_bytes.chunks_exact(entry_size) {
        let (dylib_offset, nlist_start_index, nlist_count) = if entries64 {
            (
                read_u64(entry, 0).ok_or(DyldCacheError::InvalidLocalSymbols(
                    "truncated local symbols entry",
                ))?,
                read_u32(entry, 8).ok_or(DyldCacheError::InvalidLocalSymbols(
                    "truncated local symbols entry",
                ))?,
                read_u32(entry, 12).ok_or(DyldCacheError::InvalidLocalSymbols(
                    "truncated local symbols entry",
                ))?,
            )
        } else {
            (
                u64::from(
                    read_u32(entry, 0).ok_or(DyldCacheError::InvalidLocalSymbols(
                        "truncated local symbols entry",
                    ))?,
                ),
                read_u32(entry, 4).ok_or(DyldCacheError::InvalidLocalSymbols(
                    "truncated local symbols entry",
                ))?,
                read_u32(entry, 8).ok_or(DyldCacheError::InvalidLocalSymbols(
                    "truncated local symbols entry",
                ))?,
            )
        };
        let range_end = (nlist_start_index as usize).checked_add(nlist_count as usize);
        if range_end.is_none_or(|end| end > symbols.len()) {
            return Err(DyldCacheError::InvalidLocalSymbols(
                "per-dylib entry references nlist entries past the end",
            ));
        }
        entries.push(DyldCacheLocalSymbolsEntry {
            dylib_offset,
            nlist_start_index,
            nlist_count,
        });
    }

    let mut by_name: HashMap<String, usize> = HashMap::new();
    for (index, symbol) in symbols.iter().enumerate() {
        if symbol.name.is_empty() || symbol.is_debug() {
            continue;
        }
        by_name.entry(symbol.name.clone()).or_insert(index);
    }

    Ok(LocalSymbols {
        info,
        entries,
        symbols,
        entry_format_64: entries64,
        by_name,
    })
}

/// Parses a standalone `.symbols` cache file: its header supplies the local
/// symbols chunk offset/size and entry format.
pub fn parse_symbol_file(data: &[u8]) -> Result<LocalSymbols, DyldCacheError> {
    let header = DyldCacheHeader::parse(data)?;
    let (Some(offset), Some(size)) = (header.local_symbols_offset, header.local_symbols_size)
    else {
        return Err(DyldCacheError::InvalidLocalSymbols(
            "symbols file header has no localSymbolsOffset/localSymbolsSize",
        ));
    };
    if offset == 0 || size == 0 {
        return Err(DyldCacheError::InvalidLocalSymbols(
            "symbols file local symbols chunk is empty",
        ));
    }
    parse_local_symbols(data, offset, size, uses_64_bit_local_entries(&header))
}

// ---------------------------------------------------------------------------
// Path normalization
// ---------------------------------------------------------------------------

/// Lexically normalizes a cache path: collapses repeated slashes, resolves
/// `.` and `..`, and removes trailing slashes. No filesystem access occurs.
pub fn normalize_cache_path(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => match parts.last() {
                Some(&last) if last != ".." => {
                    parts.pop();
                }
                Some(_) => {
                    if !absolute {
                        parts.push("..");
                    }
                }
                None => {
                    if !absolute {
                        parts.push("..");
                    }
                }
            },
            other => parts.push(other),
        }
    }
    let mut out = String::new();
    if absolute {
        out.push('/');
    }
    out.push_str(&parts.join("/"));
    if out.is_empty() && !absolute {
        out.push('.');
    }
    out
}

fn strip_cryptex_prefix(normalized: &str) -> &str {
    for prefix in CRYPTEX_PREFIXES {
        if let Some(rest) = normalized.strip_prefix(prefix) {
            if rest.is_empty() {
                return "/";
            }
            if rest.starts_with('/') {
                return rest;
            }
        }
    }
    normalized
}

// ---------------------------------------------------------------------------
// DyldCache: combined single- or multi-file view
// ---------------------------------------------------------------------------

/// One cache file (main, subcache, or `.symbols`) participating in a
/// [`DyldCache`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheFile {
    /// The file's own header (subcache files carry a full header too).
    pub header: DyldCacheHeader,
    /// True for file index 0, the main cache.
    pub is_main: bool,
    /// True for the separate `.symbols` file referenced by `symbolFileUUID`.
    pub is_symbol_file: bool,
    /// Total byte length of the file.
    pub size: u64,
}

impl CacheFile {
    /// The file's UUID from its header.
    pub fn uuid(&self) -> Option<Uuid> {
        self.header.uuid
    }
}

/// Result of translating a VM address into a cache file location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheLocation {
    /// Index into [`DyldCache::files`] (0 = main cache file).
    pub file_index: usize,
    /// Offset of the addressed byte inside that file.
    pub file_offset: u64,
    /// Index into [`DyldCache::mappings`] of the containing mapping.
    pub mapping_index: usize,
    /// The queried (unslid) VM address.
    pub vmaddr: u64,
}

/// Combined view over a main dyld shared cache file and its subcaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DyldCache {
    /// Header of the main cache file.
    pub header: DyldCacheHeader,
    /// All participating files. Index 0 is always the main cache; subcaches
    /// follow in the order declared by the main header; an optional
    /// `.symbols` file is last.
    pub files: Vec<CacheFile>,
    /// Mappings of every file, unified, each tagged with its `file_index`.
    pub mappings: Vec<CacheMapping>,
    /// Subcache entries declared by the main header (correspond to
    /// `files[1..=subcache_entries.len()]`).
    pub subcache_entries: Vec<DyldSubcacheEntry>,
    /// Images declared by the main cache header, in image-table order.
    pub images: Vec<DyldCacheImageInfo>,
    /// Parsed slide info blobs, one per mapping that declares one.
    pub slide_infos: Vec<MappingSlideInfo>,
    /// Local symbols from the main file, a subcache, or the `.symbols` file,
    /// when present.
    pub local_symbols: Option<LocalSymbols>,
}

impl DyldCache {
    /// Parses a standalone main cache file (no subcaches). Fails with
    /// [`DyldCacheError::MissingSubcache`] if the header declares subcaches.
    pub fn parse(data: &[u8]) -> Result<Self, DyldCacheError> {
        Self::parse_with_subcaches(data, &[])
    }

    /// Parses a main cache file combined with subcache (and optionally
    /// `.symbols`) byte slices.
    ///
    /// `subs` pairs each supplied file's expected UUID with its bytes. Every
    /// subcache UUID declared by the main header must be present; the
    /// `.symbols` file is recognized by matching `header.symbolFileUUID` and
    /// contributes local symbols instead of mappings. Supplied subcaches may
    /// be in any order; they are filed in header-declared order.
    pub fn parse_with_subcaches(
        data: &[u8],
        subs: &[(&Uuid, &[u8])],
    ) -> Result<Self, DyldCacheError> {
        let header = DyldCacheHeader::parse(data)?;

        let mut seen: Vec<Uuid> = Vec::with_capacity(subs.len());
        for &(uuid, _) in subs {
            if seen.contains(uuid) {
                return Err(DyldCacheError::InvalidSubcache(
                    "duplicate subcache UUID in supplied subcaches",
                ));
            }
            seen.push(*uuid);
        }

        let entries = parse_subcache_entries(data, &header)?;

        let mut declared: Vec<(DyldCacheHeader, &[u8])> = Vec::with_capacity(entries.len());
        for entry in &entries {
            let Some(&(_, bytes)) = subs.iter().find(|(uuid, _)| **uuid == entry.uuid) else {
                return Err(DyldCacheError::MissingSubcache(entry.uuid));
            };
            let sub_header = DyldCacheHeader::parse(bytes)?;
            match sub_header.uuid {
                Some(actual) if actual == entry.uuid => {}
                Some(actual) => {
                    return Err(DyldCacheError::SubcacheUuidMismatch {
                        expected: entry.uuid,
                        actual,
                    });
                }
                None => {
                    return Err(DyldCacheError::InvalidSubcache(
                        "subcache header is too old to contain a UUID",
                    ));
                }
            }
            declared.push((sub_header, bytes));
        }

        let symbol_uuid = header.symbol_file_uuid.filter(|uuid| !uuid_is_null(uuid));
        let mut symbol_file: Option<(DyldCacheHeader, &[u8])> = None;
        for &(uuid, bytes) in subs {
            if entries.iter().any(|entry| entry.uuid == *uuid) {
                continue;
            }
            if Some(*uuid) == symbol_uuid {
                let sym_header = DyldCacheHeader::parse(bytes)?;
                match sym_header.uuid {
                    Some(actual) if actual == *uuid => {}
                    Some(actual) => {
                        return Err(DyldCacheError::SubcacheUuidMismatch {
                            expected: *uuid,
                            actual,
                        });
                    }
                    None => {
                        return Err(DyldCacheError::InvalidSubcache(
                            "symbols file header is too old to contain a UUID",
                        ));
                    }
                }
                symbol_file = Some((sym_header, bytes));
            } else {
                return Err(DyldCacheError::UnexpectedSubcache(*uuid));
            }
        }

        let images = parse_images(data, &header)?;

        let mut files: Vec<CacheFile> =
            Vec::with_capacity(2 + declared.len() + usize::from(symbol_file.is_some()));
        let mut all_bytes: Vec<&[u8]> = Vec::with_capacity(files.capacity());
        let mut mappings: Vec<CacheMapping> = Vec::new();

        files.push(CacheFile {
            header: header.clone(),
            is_main: true,
            is_symbol_file: false,
            size: data.len() as u64,
        });
        all_bytes.push(data);
        mappings.extend(parse_file_mappings(data, &header, 0)?);

        for (sub_header, bytes) in declared {
            let file_index = files.len();
            let sub_mappings = parse_file_mappings(bytes, &sub_header, file_index)?;
            files.push(CacheFile {
                header: sub_header,
                is_main: false,
                is_symbol_file: false,
                size: bytes.len() as u64,
            });
            all_bytes.push(bytes);
            mappings.extend(sub_mappings);
        }
        if let Some((sym_header, sym_bytes)) = symbol_file {
            files.push(CacheFile {
                header: sym_header,
                is_main: false,
                is_symbol_file: true,
                size: sym_bytes.len() as u64,
            });
            all_bytes.push(sym_bytes);
        }

        let slide_infos = collect_slide_infos(&all_bytes, &mappings)?;

        let mut local_symbols = None;
        if let Some(symbol_index) = files.iter().position(|file| file.is_symbol_file) {
            let sym_header = &files[symbol_index].header;
            let (Some(offset), Some(size)) = (
                sym_header.local_symbols_offset,
                sym_header.local_symbols_size,
            ) else {
                return Err(DyldCacheError::InvalidLocalSymbols(
                    "symbols file has no local symbols chunk",
                ));
            };
            if offset == 0 || size == 0 {
                return Err(DyldCacheError::InvalidLocalSymbols(
                    "symbols file local symbols chunk is empty",
                ));
            }
            local_symbols = Some(parse_local_symbols(
                all_bytes[symbol_index],
                offset,
                size,
                uses_64_bit_local_entries(sym_header),
            )?);
        } else {
            for (file_index, file) in files.iter().enumerate() {
                let (Some(offset), Some(size)) = (
                    file.header.local_symbols_offset,
                    file.header.local_symbols_size,
                ) else {
                    continue;
                };
                if offset == 0 || size == 0 {
                    continue;
                }
                local_symbols = Some(parse_local_symbols(
                    all_bytes[file_index],
                    offset,
                    size,
                    uses_64_bit_local_entries(&file.header),
                )?);
                break;
            }
        }

        Ok(Self {
            header,
            files,
            mappings,
            subcache_entries: entries,
            images,
            slide_infos,
            local_symbols,
        })
    }

    // -- images -------------------------------------------------------------

    /// All images declared by the main cache header, in image-table order.
    pub fn images(&self) -> &[DyldCacheImageInfo] {
        &self.images
    }

    /// Number of images in the main cache.
    pub fn image_count(&self) -> usize {
        self.images.len()
    }

    /// The first image, which is conventionally dyld (or dyld_sim).
    pub fn first_image(&self) -> Option<&DyldCacheImageInfo> {
        self.images.first()
    }

    /// Alias for [`DyldCache::first_image`]: the cached dyld image.
    pub fn dyld_image(&self) -> Option<&DyldCacheImageInfo> {
        self.first_image()
    }

    /// Looks up an image by path: first an exact string match, then a
    /// lexically normalized match (collapsed slashes, resolved `.`/`..`), then
    /// a normalized match that also ignores the cryptex OS prefixes in
    /// [`CRYPTEX_PREFIXES`].
    pub fn image_by_path(&self, path: &str) -> Option<&DyldCacheImageInfo> {
        self.image_index_by_path(path)
            .map(|index| &self.images[index])
    }

    /// Like [`DyldCache::image_by_path`], returning the index into
    /// [`DyldCache::images`].
    pub fn image_index_by_path(&self, path: &str) -> Option<usize> {
        if let Some(index) = self.images.iter().position(|image| image.path == path) {
            return Some(index);
        }
        let wanted = normalize_cache_path(path);
        let wanted_stripped = strip_cryptex_prefix(&wanted);
        self.images.iter().position(|image| {
            let normalized = normalize_cache_path(&image.path);
            normalized == wanted || strip_cryptex_prefix(&normalized) == wanted_stripped
        })
    }

    /// Finds the image whose Mach-O header is at exactly `address`.
    pub fn image_at_address(&self, address: u64) -> Option<&DyldCacheImageInfo> {
        self.images.iter().find(|image| image.address == address)
    }

    // -- mappings and address translation -----------------------------------

    /// All mappings across the main cache and its subcaches.
    pub fn mappings(&self) -> &[CacheMapping] {
        &self.mappings
    }

    /// Returns the mapping containing `vmaddr`, if any. The first containing
    /// mapping in file order wins.
    pub fn mapping_for_vmaddr(&self, vmaddr: u64) -> Option<&CacheMapping> {
        self.mappings
            .iter()
            .find(|mapping| mapping.contains(vmaddr))
    }

    /// Returns the first mapping of `file_index` that contains `file_offset`.
    pub fn mapping_for_file_offset(
        &self,
        file_index: usize,
        file_offset: u64,
    ) -> Option<&CacheMapping> {
        self.mappings.iter().find(|mapping| {
            mapping.file_index == file_index
                && mapping.vmaddr_for_file_offset(file_offset).is_some()
        })
    }

    /// Translates an unslid VM address into the cache file that backs it and
    /// the offset inside that file.
    pub fn location_for_vmaddr(&self, vmaddr: u64) -> Option<CacheLocation> {
        self.mappings
            .iter()
            .enumerate()
            .find_map(|(mapping_index, mapping)| {
                let file_offset = mapping.file_offset_for_vmaddr(vmaddr)?;
                Some(CacheLocation {
                    file_index: mapping.file_index,
                    file_offset,
                    mapping_index,
                    vmaddr,
                })
            })
    }

    /// Convenience wrapper around [`DyldCache::location_for_vmaddr`] returning
    /// `(file_index, file_offset)`.
    pub fn file_offset_for_vmaddr(&self, vmaddr: u64) -> Option<(usize, u64)> {
        self.location_for_vmaddr(vmaddr)
            .map(|location| (location.file_index, location.file_offset))
    }

    /// Translates `(file_index, file_offset)` back to an unslid VM address.
    pub fn vmaddr_for_file_offset(&self, file_index: usize, file_offset: u64) -> Option<u64> {
        self.mappings
            .iter()
            .filter(|mapping| mapping.file_index == file_index)
            .find_map(|mapping| mapping.vmaddr_for_file_offset(file_offset))
    }

    /// Location of an image's Mach-O header.
    pub fn image_location(&self, image: &DyldCacheImageInfo) -> Option<CacheLocation> {
        self.location_for_vmaddr(image.address)
    }

    /// Copies the current-unslid bytes of `[vmaddr, vmaddr + len)` out of the
    /// caller-provided file slices (ordered like [`DyldCache::files`]), but
    /// only when the range lies inside a single mapping.
    pub fn bytes_for_vmaddr<'a>(
        &self,
        files: &[&'a [u8]],
        vmaddr: u64,
        len: u64,
    ) -> Option<&'a [u8]> {
        let mapping = self.mapping_for_vmaddr(vmaddr)?;
        let delta = vmaddr - mapping.address;
        if delta.checked_add(len)? > mapping.size {
            return None;
        }
        let bytes = *files.get(mapping.file_index)?;
        let start = usize::try_from(mapping.file_offset.checked_add(delta)?).ok()?;
        let length = usize::try_from(len).ok()?;
        let end = start.checked_add(length)?;
        bytes.get(start..end)
    }

    /// Returns the bytes from an image's Mach-O header up to the end of the
    /// containing cache mapping. Passing the result to `MachO::parse` is the
    /// usual way to inspect a cached image's load commands and fixups.
    pub fn image_bytes<'a>(
        &self,
        files: &[&'a [u8]],
        image: &DyldCacheImageInfo,
    ) -> Option<&'a [u8]> {
        let location = self.location_for_vmaddr(image.address)?;
        let mapping = self.mappings.get(location.mapping_index)?;
        let remaining = mapping.size.checked_sub(image.address - mapping.address)?;
        let bytes = *files.get(location.file_index)?;
        let start = usize::try_from(location.file_offset).ok()?;
        let end = start.checked_add(usize::try_from(remaining).ok()?)?;
        bytes.get(start..end)
    }

    // -- slide info ---------------------------------------------------------

    /// Slide info of the first mapping that has one (normally the `__DATA`
    /// mapping).
    pub fn slide_info(&self) -> Option<&SlideInfo> {
        self.slide_infos.first().map(|entry| &entry.info)
    }

    /// Version of the first slide info blob, or `None` when the cache carries
    /// no slide info. Current arm64e caches use version 5.
    pub fn slide_info_version(&self) -> Option<u32> {
        self.slide_info().map(SlideInfo::version)
    }

    /// Slide info blob describing the mapping at `mapping_index`, if any.
    pub fn slide_info_for_mapping(&self, mapping_index: usize) -> Option<&SlideInfo> {
        self.slide_infos
            .iter()
            .find(|entry| entry.mapping_index == mapping_index)
            .map(|entry| &entry.info)
    }

    // -- local symbols ------------------------------------------------------

    /// Local symbols parsed from the main file, a subcache, or the `.symbols`
    /// file, when one of them carried a local symbols chunk.
    pub fn local_symbols(&self) -> Option<&LocalSymbols> {
        self.local_symbols.as_ref()
    }

    /// Number of cache files represented (main + subcaches + optional symbols).
    pub fn file_count(&self) -> usize {
        self.files.len()
    }
}

// ---------------------------------------------------------------------------
// Optional on-disk convenience loader
// ---------------------------------------------------------------------------

/// Error returned by [`load_cache_dir`].
#[derive(Debug)]
pub enum CacheLoadError {
    /// Reading a cache file failed.
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// The cache content was malformed.
    Parse(DyldCacheError),
}

impl fmt::Display for CacheLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CacheLoadError::Io { path, source } => {
                write!(f, "failed to read {}: {source}", path.display())
            }
            CacheLoadError::Parse(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for CacheLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CacheLoadError::Io { source, .. } => Some(source),
            CacheLoadError::Parse(error) => Some(error),
        }
    }
}

impl From<DyldCacheError> for CacheLoadError {
    fn from(error: DyldCacheError) -> Self {
        CacheLoadError::Parse(error)
    }
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// Byte buffers read for a cache plus its parsed [`DyldCache`].
#[derive(Debug)]
pub struct LoadedDyldCache {
    /// Bytes of `dyld_shared_cache_<arch>`.
    pub main: Vec<u8>,
    /// `(uuid, bytes)` of each file passed alongside the main file, in
    /// [`DyldCache::files`] order (declared subcaches, then `.symbols` if
    /// present).
    pub subcaches: Vec<(Uuid, Vec<u8>)>,
    /// Parsed combined view; `cache.files[i].size` matches the corresponding
    /// buffer from [`LoadedDyldCache::file_slices`].
    pub cache: DyldCache,
}

impl LoadedDyldCache {
    /// File bytes in [`DyldCache::files`] order: main cache first, then the
    /// supplied subcaches (and `.symbols` file). Suitable for
    /// [`DyldCache::bytes_for_vmaddr`] and [`DyldCache::image_bytes`].
    pub fn file_slices(&self) -> Vec<&[u8]> {
        let mut out: Vec<&[u8]> = Vec::with_capacity(1 + self.subcaches.len());
        out.push(&self.main);
        for (_, bytes) in &self.subcaches {
            out.push(bytes);
        }
        out
    }
}

/// Reads `dyld_shared_cache_<arch>` from `dir` together with every subcache
/// declared in its header and, when present, its `.symbols` file, then parses
/// the combined cache.
///
/// Subcache file names are derived from the header's `fileSuffix` entries
/// (or `".{i}"` for old v1 entries). A missing `.symbols` file is tolerated;
/// missing declared subcaches are an error.
pub fn load_cache_dir(dir: &Path, arch: &str) -> Result<LoadedDyldCache, CacheLoadError> {
    let main_path = dir.join(format!("dyld_shared_cache_{arch}"));
    let read_file = |path: &Path| -> Result<Vec<u8>, CacheLoadError> {
        std::fs::read(path).map_err(|source| CacheLoadError::Io {
            path: path.to_path_buf(),
            source,
        })
    };

    let main = read_file(&main_path)?;
    let header = DyldCacheHeader::parse(&main)?;
    let entries = parse_subcache_entries(&main, &header)?;

    // Base path for subcache suffixes: main path, with a trailing
    // ".development" removed for universal (multi-cache) caches.
    let base_path = if header.cache_type == Some(DYLD_CACHE_TYPE_UNIVERSAL) {
        let file_name = main_path.file_name().and_then(|name| name.to_str());
        match file_name.and_then(|name| name.strip_suffix(".development")) {
            Some(stripped) => dir.join(stripped),
            None => main_path.clone(),
        }
    } else {
        main_path.clone()
    };

    let mut subcaches: Vec<(Uuid, Vec<u8>)> = Vec::with_capacity(entries.len() + 1);
    for (index, entry) in entries.iter().enumerate() {
        let suffix = entry
            .file_suffix
            .clone()
            .filter(|suffix| !suffix.is_empty())
            .unwrap_or_else(|| format!(".{}", index + 1));
        let path = append_suffix(&base_path, &suffix);
        let bytes = read_file(&path)?;
        subcaches.push((entry.uuid, bytes));
    }

    if let Some(symbol_uuid) = header.symbol_file_uuid.filter(|uuid| !uuid_is_null(uuid)) {
        let path = append_suffix(&base_path, ".symbols");
        match std::fs::read(&path) {
            Ok(bytes) => subcaches.push((symbol_uuid, bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(CacheLoadError::Io { path, source });
            }
        }
    }

    let pairs: Vec<(&Uuid, &[u8])> = subcaches
        .iter()
        .map(|(uuid, bytes)| (uuid, bytes.as_slice()))
        .collect();
    let cache = DyldCache::parse_with_subcaches(&main, &pairs)?;
    Ok(LoadedDyldCache {
        main,
        subcaches,
        cache,
    })
}

// ---------------------------------------------------------------------------
// Streaming cache layout (metadata only)
// ---------------------------------------------------------------------------

/// One cache file participating in a [`CacheLayout`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheLayoutFile {
    /// Path of the cache file on the host.
    pub path: PathBuf,
    /// The file's own header.
    pub header: DyldCacheHeader,
    /// Total byte length of the file.
    pub size: u64,
    /// True for file index 0, the main cache.
    pub is_main: bool,
}

/// Metadata for mapping a dyld shared cache without reading all of its bytes
/// into memory: file paths plus the unified mapping table (same indices as
/// [`DyldCache::mappings`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CacheLayout {
    /// Header of the main cache file.
    pub header: DyldCacheHeader,
    /// Main cache file followed by the declared subcaches.
    pub files: Vec<CacheLayoutFile>,
    /// Unified mapping table across the main file and its subcaches.
    pub mappings: Vec<CacheMapping>,
    /// Parsed slide-info blobs for mappings that carry one (same order as
    /// [`DyldCache::slide_infos`]).
    pub slide_infos: Vec<MappingSlideInfo>,
}

/// Reads only the cache headers, subcache table, and mapping tables to build a
/// [`CacheLayout`]. Subcache bodies are never read, so this is fast even for
/// multi-gigabyte caches.
pub fn load_cache_layout(dir: &Path, arch: &str) -> Result<CacheLayout, CacheLoadError> {
    let main_path = dir.join(format!("dyld_shared_cache_{arch}"));
    let main = std::fs::read(&main_path).map_err(|source| CacheLoadError::Io {
        path: main_path.clone(),
        source,
    })?;
    let header = DyldCacheHeader::parse(&main)?;
    let entries = parse_subcache_entries(&main, &header)?;

    let base_path = if header.cache_type == Some(DYLD_CACHE_TYPE_UNIVERSAL) {
        let file_name = main_path.file_name().and_then(|name| name.to_str());
        match file_name.and_then(|name| name.strip_suffix(".development")) {
            Some(stripped) => dir.join(stripped),
            None => main_path.clone(),
        }
    } else {
        main_path.clone()
    };

    let mut files = Vec::with_capacity(1 + entries.len());
    let mut mappings = parse_file_mappings(&main, &header, 0)?;
    files.push(CacheLayoutFile {
        path: main_path,
        header: header.clone(),
        size: main.len() as u64,
        is_main: true,
    });

    const HEADER_PREFIX: usize = 0x4000;
    for (index, entry) in entries.iter().enumerate() {
        let suffix = entry
            .file_suffix
            .clone()
            .filter(|suffix| !suffix.is_empty())
            .unwrap_or_else(|| format!(".{}", index + 1));
        let path = append_suffix(&base_path, &suffix);
        let mut file = std::fs::File::open(&path).map_err(|source| CacheLoadError::Io {
            path: path.clone(),
            source,
        })?;
        let size = file
            .metadata()
            .map_err(|source| CacheLoadError::Io {
                path: path.clone(),
                source,
            })?
            .len();
        use std::io::{Read, Seek, SeekFrom};

        let mut prefix = vec![0u8; usize::try_from(size.min(HEADER_PREFIX as u64)).unwrap_or(0)];
        file.read_exact(&mut prefix)
            .map_err(|source| CacheLoadError::Io {
                path: path.clone(),
                source,
            })?;
        let sub_header = DyldCacheHeader::parse(&prefix)?;
        match sub_header.uuid {
            Some(actual) if actual == entry.uuid => {}
            Some(actual) => {
                return Err(DyldCacheError::SubcacheUuidMismatch {
                    expected: entry.uuid,
                    actual,
                }
                .into());
            }
            None => {
                return Err(DyldCacheError::InvalidSubcache(
                    "subcache header is too old to contain a UUID",
                )
                .into());
            }
        }

        // Make sure the mapping table (which may live past the fixed header)
        // is inside the prefix we read.
        let needed = if sub_header.uses_mapping_with_slide() {
            u64::from(sub_header.mapping_with_slide_offset.unwrap_or(0)).saturating_add(
                u64::from(sub_header.mapping_with_slide_count.unwrap_or(0))
                    .saturating_mul(DYLD_CACHE_MAPPING_AND_SLIDE_INFO_SIZE as u64),
            )
        } else {
            u64::from(sub_header.mapping_offset).saturating_add(
                u64::from(sub_header.mapping_count)
                    .saturating_mul(DYLD_CACHE_MAPPING_INFO_SIZE as u64),
            )
        };
        if needed > prefix.len() as u64 {
            if needed > size {
                return Err(DyldCacheError::InvalidHeader(
                    "mapping table extends past the end of its cache file",
                )
                .into());
            }
            let mut bigger = vec![0u8; usize::try_from(needed).unwrap_or(usize::MAX)];
            file.seek(SeekFrom::Start(0))
                .map_err(|source| CacheLoadError::Io {
                    path: path.clone(),
                    source,
                })?;
            file.read_exact(&mut bigger)
                .map_err(|source| CacheLoadError::Io {
                    path: path.clone(),
                    source,
                })?;
            prefix = bigger;
        }

        let file_index = files.len();
        let sub_mappings = parse_layout_mappings(&prefix, &sub_header, file_index, size)?;
        mappings.extend(sub_mappings);
        files.push(CacheLayoutFile {
            path,
            header: sub_header,
            size,
            is_main: false,
        });
    }

    // Slide info blobs are collected after all mappings are appended so that
    // MappingSlideInfo::mapping_index indexes the unified mapping list.
    let mut slide_infos: Vec<MappingSlideInfo> = Vec::new();
    for (mapping_index, mapping) in mappings.iter().enumerate() {
        if mapping.slide_info_file_offset == 0 || mapping.slide_info_file_size == 0 {
            continue;
        }
        let file = &files[mapping.file_index];
        let mut handle = std::fs::File::open(&file.path).map_err(|source| CacheLoadError::Io {
            path: file.path.clone(),
            source,
        })?;
        use std::io::{Read, Seek, SeekFrom};
        handle
            .seek(SeekFrom::Start(mapping.slide_info_file_offset))
            .map_err(|source| CacheLoadError::Io {
                path: file.path.clone(),
                source,
            })?;
        let mut blob = vec![0u8; usize::try_from(mapping.slide_info_file_size).unwrap_or(0)];
        handle
            .read_exact(&mut blob)
            .map_err(|source| CacheLoadError::Io {
                path: file.path.clone(),
                source,
            })?;
        let info = parse_slide_info(&blob)?;
        slide_infos.push(MappingSlideInfo {
            mapping_index,
            file_index: mapping.file_index,
            slide_info_file_offset: mapping.slide_info_file_offset,
            slide_info_file_size: mapping.slide_info_file_size,
            info,
        });
    }

    Ok(CacheLayout {
        header,
        files,
        mappings,
        slide_infos,
    })
}

/// Parses one file's mappings from its header prefix, validating the file
/// range against the actual file length (not the prefix length).
fn parse_layout_mappings(
    prefix: &[u8],
    header: &DyldCacheHeader,
    file_index: usize,
    file_size: u64,
) -> Result<Vec<CacheMapping>, DyldCacheError> {
    let file_size_usize = usize::try_from(file_size).unwrap_or(usize::MAX);
    let mut out = Vec::new();
    if header.uses_mapping_with_slide() {
        let offset = u64::from(header.mapping_with_slide_offset.unwrap_or(0));
        let count = header.mapping_with_slide_count.unwrap_or(0);
        let raw = parse_mapping_and_slide_infos(prefix, offset, count)?;
        for (index, m) in raw.into_iter().enumerate() {
            validate_mapping(index, m.address, m.size, m.file_offset, file_size_usize)?;
            out.push(CacheMapping {
                address: m.address,
                size: m.size,
                file_offset: m.file_offset,
                max_prot: m.max_prot,
                init_prot: m.init_prot,
                flags: m.flags,
                slide_info_file_offset: m.slide_info_file_offset,
                slide_info_file_size: m.slide_info_file_size,
                file_index,
            });
        }
    } else {
        let raw = parse_mapping_infos(
            prefix,
            u64::from(header.mapping_offset),
            header.mapping_count,
        )?;
        for (index, m) in raw.into_iter().enumerate() {
            validate_mapping(index, m.address, m.size, m.file_offset, file_size_usize)?;
            let (slide_offset, slide_size) =
                if index == 1 && header.slide_info_size_unused.unwrap_or(0) != 0 {
                    (
                        header.slide_info_offset_unused.unwrap_or(0),
                        header.slide_info_size_unused.unwrap_or(0),
                    )
                } else {
                    (0, 0)
                };
            out.push(CacheMapping {
                address: m.address,
                size: m.size,
                file_offset: m.file_offset,
                max_prot: m.max_prot,
                init_prot: m.init_prot,
                flags: 0,
                slide_info_file_offset: slide_offset,
                slide_info_file_size: slide_size,
                file_index,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const BASE: u64 = 0x7FF0_0000_0000;
    const MAPS_OFF: usize = DYLD_CACHE_HEADER_SIZE;
    const SLIDE_MAPS_OFF: usize = MAPS_OFF + 3 * DYLD_CACHE_MAPPING_INFO_SIZE;
    const IMAGES_OFF: usize = SLIDE_MAPS_OFF + 3 * DYLD_CACHE_MAPPING_AND_SLIDE_INFO_SIZE;
    const IMAGE_COUNT: u32 = 2;
    const PATH0_OFF: usize = IMAGES_OFF + IMAGE_COUNT as usize * DYLD_CACHE_IMAGE_INFO_SIZE;
    const PATH1_OFF: usize = 896;
    const SUBCACHE_OFF: usize = 928;
    const SLIDE_INFO_OFF: usize = 0x2000;
    const CACHE_LEN: usize = 0x3000;
    const TEXT_ADDR: u64 = BASE;
    const DATA_ADDR: u64 = BASE + 0x1000;
    const LINKEDIT_ADDR: u64 = BASE + 0x2000;
    const PATH_DYLD: &str = "/usr/lib/dyld";
    const PATH_LIBSYSTEM: &str = "/usr/lib/libSystem.B.dylib";

    fn put_u16(buf: &mut [u8], off: usize, value: u16) {
        buf[off..off + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], off: usize, value: u32) {
        buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(buf: &mut [u8], off: usize, value: u64) {
        buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn test_uuid(tag: u8) -> Uuid {
        [tag; 16]
    }

    fn full_header(arch: &str) -> Vec<u8> {
        let mut buf = vec![0u8; DYLD_CACHE_HEADER_SIZE];
        let magic = format!("dyld_v1{}{}", " ".repeat(8 - arch.len()), arch);
        assert_eq!(magic.len(), 15);
        buf[..15].copy_from_slice(magic.as_bytes());
        put_u32(&mut buf, HDR_MAPPING_OFFSET, DYLD_CACHE_HEADER_SIZE as u32);
        put_u32(&mut buf, HDR_FLAGS, 0x1901);
        buf
    }

    fn v2_slide() -> Vec<u8> {
        let mut buf = vec![0u8; 46];
        put_u32(&mut buf, 0, 2);
        put_u32(&mut buf, 4, 0x1000);
        put_u32(&mut buf, 8, 40);
        put_u32(&mut buf, 12, 2);
        put_u32(&mut buf, 16, 44);
        put_u32(&mut buf, 20, 1);
        put_u64(&mut buf, 24, 0xFFFF_0000_0000_0003);
        put_u64(&mut buf, 32, BASE);
        put_u16(&mut buf, 40, DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE);
        put_u16(&mut buf, 42, DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA);
        put_u16(&mut buf, 44, DYLD_CACHE_SLIDE_PAGE_ATTR_END | 2);
        buf
    }

    fn v3_slide() -> Vec<u8> {
        let mut buf = vec![0u8; 24 + 4];
        put_u32(&mut buf, 0, 3);
        put_u32(&mut buf, 4, 0x4000);
        put_u32(&mut buf, 8, 2);
        put_u64(&mut buf, 16, 0x1234_5678_9ABC);
        put_u16(&mut buf, 24, 0x0020);
        put_u16(&mut buf, 26, DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE);
        buf
    }

    fn v4_slide() -> Vec<u8> {
        let mut buf = vec![0u8; 46];
        put_u32(&mut buf, 0, 4);
        put_u32(&mut buf, 4, 0x1000);
        put_u32(&mut buf, 8, 40);
        put_u32(&mut buf, 12, 2);
        put_u32(&mut buf, 16, 44);
        put_u32(&mut buf, 20, 1);
        put_u64(&mut buf, 24, 0xC000_0000);
        put_u64(&mut buf, 32, 0x1000);
        put_u16(&mut buf, 40, DYLD_CACHE_SLIDE4_PAGE_NO_REBASE);
        put_u16(&mut buf, 42, DYLD_CACHE_SLIDE4_PAGE_USE_EXTRA | 3);
        put_u16(&mut buf, 44, DYLD_CACHE_SLIDE4_PAGE_EXTRA_END);
        buf
    }

    fn v5_slide() -> Vec<u8> {
        let mut buf = vec![0u8; 24 + 4];
        put_u32(&mut buf, 0, 5);
        put_u32(&mut buf, 4, 0x4000);
        put_u32(&mut buf, 8, 2);
        put_u64(&mut buf, 16, BASE);
        put_u16(&mut buf, 24, 0x0020);
        put_u16(&mut buf, 26, DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE);
        buf
    }

    struct CacheSpec {
        arch: String,
        slide: Vec<u8>,
        subcaches: Vec<(String, Uuid, u64)>,
        symbol_uuid: Option<Uuid>,
        local_symbols: Option<(u64, u64)>,
    }

    fn spec() -> CacheSpec {
        CacheSpec {
            arch: "arm64e".to_string(),
            slide: v5_slide(),
            subcaches: Vec::new(),
            symbol_uuid: None,
            local_symbols: None,
        }
    }

    fn write_legacy_mapping(
        buf: &mut [u8],
        off: usize,
        address: u64,
        size: u64,
        file_offset: u64,
        max_prot: u32,
        init_prot: u32,
    ) {
        put_u64(buf, off, address);
        put_u64(buf, off + 8, size);
        put_u64(buf, off + 16, file_offset);
        put_u32(buf, off + 24, max_prot);
        put_u32(buf, off + 28, init_prot);
    }

    #[allow(clippy::too_many_arguments)]
    fn write_modern_mapping(
        buf: &mut [u8],
        off: usize,
        address: u64,
        size: u64,
        file_offset: u64,
        max_prot: u32,
        init_prot: u32,
        flags: u64,
        slide_offset: u64,
        slide_size: u64,
    ) {
        put_u64(buf, off, address);
        put_u64(buf, off + 8, size);
        put_u64(buf, off + 16, file_offset);
        put_u64(buf, off + 24, slide_offset);
        put_u64(buf, off + 32, slide_size);
        put_u64(buf, off + 40, flags);
        put_u32(buf, off + 48, max_prot);
        put_u32(buf, off + 52, init_prot);
    }

    fn write_image(
        buf: &mut [u8],
        off: usize,
        address: u64,
        mod_time: u64,
        inode: u64,
        path_off: u32,
    ) {
        put_u64(buf, off, address);
        put_u64(buf, off + 8, mod_time);
        put_u64(buf, off + 16, inode);
        put_u32(buf, off + 24, path_off);
        put_u32(buf, off + 28, 0);
    }

    fn build_main(spec: &CacheSpec) -> Vec<u8> {
        assert!(spec.arch.len() <= 8);
        assert!(spec.subcaches.len() <= 2);
        assert!(spec.slide.len() <= 0x1000);
        let mut buf = vec![0u8; CACHE_LEN];
        let header = full_header(&spec.arch);
        buf[..DYLD_CACHE_HEADER_SIZE].copy_from_slice(&header);
        put_u32(&mut buf, HDR_MAPPING_OFFSET, MAPS_OFF as u32);
        put_u32(&mut buf, HDR_MAPPING_COUNT, 3);
        put_u32(
            &mut buf,
            HDR_MAPPING_WITH_SLIDE_OFFSET,
            SLIDE_MAPS_OFF as u32,
        );
        put_u32(&mut buf, HDR_MAPPING_WITH_SLIDE_COUNT, 3);
        put_u32(&mut buf, HDR_IMAGES_OFFSET, IMAGES_OFF as u32);
        put_u32(&mut buf, HDR_IMAGES_COUNT, IMAGE_COUNT);
        put_u32(
            &mut buf,
            HDR_SUBCACHE_ARRAY_OFFSET,
            if spec.subcaches.is_empty() {
                0
            } else {
                SUBCACHE_OFF as u32
            },
        );
        put_u32(
            &mut buf,
            HDR_SUBCACHE_ARRAY_COUNT,
            spec.subcaches.len() as u32,
        );
        put_u64(&mut buf, HDR_SHARED_REGION_START, BASE);
        put_u64(&mut buf, HDR_SHARED_REGION_SIZE, 0x3000);
        put_u64(&mut buf, HDR_MAX_SLIDE, 0x1000);
        put_u64(&mut buf, HDR_DYLD_BASE_ADDRESS, BASE);
        put_u64(&mut buf, HDR_DYLD_IN_CACHE_MH, BASE + 0x100);
        put_u64(&mut buf, HDR_DYLD_IN_CACHE_ENTRY, BASE + 0x200);
        buf[HDR_UUID..HDR_UUID + 16].copy_from_slice(&test_uuid(1));
        put_u64(&mut buf, HDR_CACHE_TYPE, DYLD_CACHE_TYPE_UNIVERSAL);
        put_u32(&mut buf, HDR_CACHE_SUB_TYPE, 1);
        put_u32(&mut buf, HDR_PLATFORM, 1);
        put_u32(&mut buf, HDR_OS_VERSION, 0x001B_0300);
        if let Some((offset, size)) = spec.local_symbols {
            put_u64(&mut buf, HDR_LOCAL_SYMBOLS_OFFSET, offset);
            put_u64(&mut buf, HDR_LOCAL_SYMBOLS_SIZE, size);
        }
        if let Some(symbol_uuid) = spec.symbol_uuid {
            buf[HDR_SYMBOL_FILE_UUID..HDR_SYMBOL_FILE_UUID + 16].copy_from_slice(&symbol_uuid);
        }

        write_legacy_mapping(&mut buf, MAPS_OFF, TEXT_ADDR, 0x1000, 0, 5, 5);
        write_legacy_mapping(&mut buf, MAPS_OFF + 32, DATA_ADDR, 0x1000, 0x1000, 3, 3);
        write_legacy_mapping(&mut buf, MAPS_OFF + 64, LINKEDIT_ADDR, 0x1000, 0x2000, 1, 1);

        let (slide_offset, slide_size) = if spec.slide.is_empty() {
            (0, 0)
        } else {
            (SLIDE_INFO_OFF as u64, spec.slide.len() as u64)
        };
        write_modern_mapping(
            &mut buf,
            SLIDE_MAPS_OFF,
            TEXT_ADDR,
            0x1000,
            0,
            5,
            5,
            0,
            0,
            0,
        );
        write_modern_mapping(
            &mut buf,
            SLIDE_MAPS_OFF + 56,
            DATA_ADDR,
            0x1000,
            0x1000,
            3,
            3,
            0,
            slide_offset,
            slide_size,
        );
        write_modern_mapping(
            &mut buf,
            SLIDE_MAPS_OFF + 112,
            LINKEDIT_ADDR,
            0x1000,
            0x2000,
            1,
            1,
            0,
            0,
            0,
        );
        buf[SLIDE_INFO_OFF..SLIDE_INFO_OFF + spec.slide.len()].copy_from_slice(&spec.slide);

        buf[PATH0_OFF..PATH0_OFF + PATH_DYLD.len()].copy_from_slice(PATH_DYLD.as_bytes());
        buf[PATH1_OFF..PATH1_OFF + PATH_LIBSYSTEM.len()].copy_from_slice(PATH_LIBSYSTEM.as_bytes());
        write_image(&mut buf, IMAGES_OFF, TEXT_ADDR, 111, 222, PATH0_OFF as u32);
        write_image(
            &mut buf,
            IMAGES_OFF + 32,
            BASE + 0x800,
            0,
            0,
            PATH1_OFF as u32,
        );

        for (index, (suffix, uuid, vm_offset)) in spec.subcaches.iter().enumerate() {
            let off = SUBCACHE_OFF + index * DYLD_SUBCACHE_ENTRY_SIZE;
            buf[off..off + 16].copy_from_slice(uuid);
            put_u64(&mut buf, off + 16, *vm_offset);
            let bytes = suffix.as_bytes();
            assert!(bytes.len() < 32);
            buf[off + 24..off + 24 + bytes.len()].copy_from_slice(bytes);
        }
        buf
    }

    fn build_subcache(uuid: Uuid, address: u64, slide: Option<&[u8]>) -> Vec<u8> {
        let mut buf = vec![0u8; 0x1000];
        let header = full_header("arm64e");
        buf[..DYLD_CACHE_HEADER_SIZE].copy_from_slice(&header);
        let legacy_off = DYLD_CACHE_HEADER_SIZE; // 552
        let slide_off = legacy_off + DYLD_CACHE_MAPPING_INFO_SIZE; // 584
        put_u32(&mut buf, HDR_MAPPING_OFFSET, legacy_off as u32);
        put_u32(&mut buf, HDR_MAPPING_COUNT, 1);
        put_u32(&mut buf, HDR_MAPPING_WITH_SLIDE_OFFSET, slide_off as u32);
        put_u32(&mut buf, HDR_MAPPING_WITH_SLIDE_COUNT, 1);
        put_u32(&mut buf, HDR_IMAGES_OFFSET, 0);
        put_u32(&mut buf, HDR_IMAGES_COUNT, 0);
        put_u32(&mut buf, HDR_SUBCACHE_ARRAY_OFFSET, 0);
        put_u32(&mut buf, HDR_SUBCACHE_ARRAY_COUNT, 0);
        buf[HDR_UUID..HDR_UUID + 16].copy_from_slice(&uuid);
        put_u64(&mut buf, HDR_CACHE_TYPE, DYLD_CACHE_TYPE_UNIVERSAL);
        put_u32(&mut buf, HDR_CACHE_SUB_TYPE, 1);
        put_u64(&mut buf, HDR_SHARED_REGION_START, BASE);
        put_u64(&mut buf, HDR_SHARED_REGION_SIZE, 0x6000);
        write_legacy_mapping(&mut buf, legacy_off, address, 0x1000, 0, 3, 3);
        let (info_offset, info_size) = match slide {
            Some(slide_bytes) => {
                let info_offset = 0x800usize;
                assert!(info_offset + slide_bytes.len() <= buf.len());
                buf[info_offset..info_offset + slide_bytes.len()].copy_from_slice(slide_bytes);
                (info_offset as u64, slide_bytes.len() as u64)
            }
            None => (0, 0),
        };
        write_modern_mapping(
            &mut buf,
            slide_off,
            address,
            0x1000,
            0,
            3,
            3,
            0,
            info_offset,
            info_size,
        );
        buf
    }

    fn append_nlist(out: &mut Vec<u8>, strx: u32, n_type: u8, n_sect: u8, n_desc: u16, value: u64) {
        out.extend_from_slice(&strx.to_le_bytes());
        out.push(n_type);
        out.push(n_sect);
        out.extend_from_slice(&n_desc.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn build_local_symbols_chunk(entries64: bool) -> Vec<u8> {
        let mut strings = vec![0u8];
        let main_strx = strings.len() as u32;
        strings.extend_from_slice(b"_main\0");
        let helper_strx = strings.len() as u32;
        strings.extend_from_slice(b"_local_helper\0");
        let info_size = DYLD_CACHE_LOCAL_SYMBOLS_INFO_SIZE;
        let nlist_offset = info_size;
        let nlist_count = 3u32;
        let strings_offset = nlist_offset + nlist_count as usize * NLIST_64_SIZE;
        let entries_offset = strings_offset + strings.len();
        let entries_count = 2u32;
        let entry_size = if entries64 {
            DYLD_CACHE_LOCAL_SYMBOLS_ENTRY_64_SIZE
        } else {
            DYLD_CACHE_LOCAL_SYMBOLS_ENTRY_SIZE
        };
        let mut chunk = vec![0u8; entries_offset + entries_count as usize * entry_size];
        put_u32(&mut chunk, 0, nlist_offset as u32);
        put_u32(&mut chunk, 4, nlist_count);
        put_u32(&mut chunk, 8, strings_offset as u32);
        put_u32(&mut chunk, 12, strings.len() as u32);
        put_u32(&mut chunk, 16, entries_offset as u32);
        put_u32(&mut chunk, 20, entries_count);

        let mut nlists = Vec::new();
        append_nlist(&mut nlists, main_strx, 0x0f, 1, 0, BASE + 0x100);
        append_nlist(&mut nlists, helper_strx, 0x0e, 1, 0x10, BASE + 0x200);
        append_nlist(&mut nlists, main_strx, 0x24, 0, 0, BASE + 0x100);
        chunk[nlist_offset..nlist_offset + nlists.len()].copy_from_slice(&nlists);
        chunk[strings_offset..strings_offset + strings.len()].copy_from_slice(&strings);

        if entries64 {
            put_u64(&mut chunk, entries_offset, 0x1000);
            put_u32(&mut chunk, entries_offset + 8, 0);
            put_u32(&mut chunk, entries_offset + 12, 2);
            put_u64(&mut chunk, entries_offset + 16, 0x3000);
            put_u32(&mut chunk, entries_offset + 24, 2);
            put_u32(&mut chunk, entries_offset + 28, 1);
        } else {
            put_u32(&mut chunk, entries_offset, 0x1000);
            put_u32(&mut chunk, entries_offset + 4, 0);
            put_u32(&mut chunk, entries_offset + 8, 2);
            put_u32(&mut chunk, entries_offset + 12, 0x3000);
            put_u32(&mut chunk, entries_offset + 16, 2);
            put_u32(&mut chunk, entries_offset + 20, 1);
        }
        chunk
    }

    fn build_symbol_file(uuid: Uuid, chunk: &[u8]) -> Vec<u8> {
        let mut buf = full_header("arm64e");
        put_u32(&mut buf, HDR_MAPPING_COUNT, 0);
        put_u32(&mut buf, HDR_MAPPING_WITH_SLIDE_OFFSET, 0);
        put_u32(&mut buf, HDR_MAPPING_WITH_SLIDE_COUNT, 0);
        put_u32(&mut buf, HDR_IMAGES_OFFSET, 0);
        put_u32(&mut buf, HDR_IMAGES_COUNT, 0);
        put_u32(&mut buf, HDR_SUBCACHE_ARRAY_OFFSET, 0);
        put_u32(&mut buf, HDR_SUBCACHE_ARRAY_COUNT, 0);
        buf[HDR_UUID..HDR_UUID + 16].copy_from_slice(&uuid);
        put_u64(&mut buf, HDR_LOCAL_SYMBOLS_OFFSET, 0x400);
        put_u64(&mut buf, HDR_LOCAL_SYMBOLS_SIZE, chunk.len() as u64);
        buf.resize(0x400, 0);
        buf.extend_from_slice(chunk);
        buf
    }

    fn build_legacy_cache(slide: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; CACHE_LEN];
        buf[..15].copy_from_slice(b"dyld_v1  arm64e");
        put_u32(&mut buf, HDR_MAPPING_OFFSET, 112);
        put_u32(&mut buf, HDR_MAPPING_COUNT, 3);
        put_u32(&mut buf, HDR_IMAGES_OFFSET_OLD, 208);
        put_u32(&mut buf, HDR_IMAGES_COUNT_OLD, 1);
        put_u64(&mut buf, HDR_DYLD_BASE_ADDRESS, BASE);
        put_u64(
            &mut buf,
            HDR_SLIDE_INFO_OFFSET_UNUSED,
            SLIDE_INFO_OFF as u64,
        );
        put_u64(&mut buf, HDR_SLIDE_INFO_SIZE_UNUSED, slide.len() as u64);
        buf[HDR_UUID..HDR_UUID + 16].copy_from_slice(&test_uuid(9));
        put_u64(&mut buf, HDR_CACHE_TYPE, DYLD_CACHE_TYPE_PRODUCTION);
        write_legacy_mapping(&mut buf, 112, TEXT_ADDR, 0x1000, 0, 5, 5);
        write_legacy_mapping(&mut buf, 144, DATA_ADDR, 0x1000, 0x1000, 3, 3);
        write_legacy_mapping(&mut buf, 176, LINKEDIT_ADDR, 0x1000, 0x2000, 1, 1);
        write_image(&mut buf, 208, TEXT_ADDR, 7, 8, 240);
        buf[240..240 + PATH_DYLD.len()].copy_from_slice(PATH_DYLD.as_bytes());
        buf[SLIDE_INFO_OFF..SLIDE_INFO_OFF + slide.len()].copy_from_slice(slide);
        buf
    }

    #[test]
    fn parses_full_header_fields_and_uuids() {
        let mut sp = spec();
        sp.subcaches.push((".01".into(), test_uuid(2), 0x3000));
        let data = build_main(&sp);
        let header = DyldCacheHeader::parse(&data).unwrap();
        assert_eq!(header.arch, "arm64e");
        assert_eq!(&header.magic[..15], b"dyld_v1  arm64e");
        assert_eq!(header.header_size(), DYLD_CACHE_HEADER_SIZE);
        assert_eq!(header.mapping_offset, 552);
        assert_eq!(header.mapping_count, 3);
        assert_eq!(header.images_offset_old, 0);
        assert_eq!(header.images_count_old, 0);
        assert_eq!(header.images_offset, Some(IMAGES_OFF as u32));
        assert_eq!(header.images_count, Some(IMAGE_COUNT));
        assert_eq!(header.dyld_base_address, Some(BASE));
        assert_eq!(header.uuid, Some(test_uuid(1)));
        assert_eq!(header.cache_type, Some(DYLD_CACHE_TYPE_UNIVERSAL));
        assert_eq!(header.cache_type_name(), Some("universal"));
        assert_eq!(header.cache_sub_type, Some(1));
        assert_eq!(header.shared_region_start, Some(BASE));
        assert_eq!(header.shared_region_size, Some(0x3000));
        assert_eq!(header.max_slide, Some(0x1000));
        assert_eq!(header.dyld_in_cache_mh, Some(BASE + 0x100));
        assert_eq!(header.dyld_in_cache_entry, Some(BASE + 0x200));
        assert_eq!(header.os_version, Some(0x001B_0300));
        assert_eq!(header.platform, Some(1));
        assert_eq!(
            header.mapping_with_slide_offset,
            Some(SLIDE_MAPS_OFF as u32)
        );
        assert_eq!(header.mapping_with_slide_count, Some(3));
        assert_eq!(header.sub_cache_array_offset, Some(SUBCACHE_OFF as u32));
        assert_eq!(header.sub_cache_array_count, Some(1));
        assert_eq!(header.format_version(), Some(1));
        assert_eq!(header.dylibs_expected_on_disk(), Some(true));
        assert_eq!(header.simulator(), Some(false));
        assert_eq!(header.locally_built_cache(), Some(false));
        assert_eq!(header.built_from_chained_fixups(), Some(true));
        assert_eq!(header.new_format_tlvs(), Some(true));
        assert!(header.has_subcache_suffixes());
        assert!(header.uses_mapping_with_slide());
        assert_eq!(header.local_symbols_offset, Some(0));
        assert_eq!(header.symbol_file_uuid, Some(UUID_NULL));
        assert_eq!(header.prewarming_data_size, Some(0));
        assert_eq!(header.prewarming_data_offset, Some(0));
        assert_eq!(cache_type_name(0), "development");
        assert_eq!(cache_type_name(1), "production");
        assert_eq!(cache_type_name(2), "universal");
        assert_eq!(cache_type_name(9), "unknown");

        assert_eq!(
            format_uuid(&test_uuid(0xAB)),
            "ABABABAB-ABAB-ABAB-ABAB-ABABABABABAB"
        );
        assert_eq!(
            parse_uuid("abababab-abab-abab-abab-abababababab"),
            Some(test_uuid(0xAB))
        );
        assert_eq!(
            parse_uuid("00112233445566778899AABBCCDDEEFF"),
            Some([
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
                0xEE, 0xFF
            ])
        );
        assert!(parse_uuid("xyz").is_none());
        assert!(parse_uuid("0011").is_none());
        assert!(parse_uuid("00112233445566778899AABBCCDDEEFF00").is_none());
        assert!(uuid_is_null(&UUID_NULL));
        assert!(!uuid_is_null(&test_uuid(1)));
    }

    #[test]
    fn parses_old_header_sizes_and_legacy_layout() {
        let mut old = vec![0u8; 0x100];
        old[..15].copy_from_slice(b"dyld_v1  arm64e");
        put_u32(&mut old, HDR_MAPPING_OFFSET, 72);
        put_u32(&mut old, HDR_MAPPING_COUNT, 1);
        put_u32(&mut old, HDR_IMAGES_OFFSET_OLD, 0x40);
        put_u32(&mut old, HDR_IMAGES_COUNT_OLD, 0);
        put_u64(&mut old, HDR_DYLD_BASE_ADDRESS, BASE);
        put_u64(&mut old, HDR_SLIDE_INFO_OFFSET_UNUSED, 0x100);
        put_u64(&mut old, HDR_SLIDE_INFO_SIZE_UNUSED, 0x20);
        let header = DyldCacheHeader::parse(&old).unwrap();
        assert_eq!(header.mapping_offset, 72);
        assert_eq!(header.header_size(), 72);
        assert_eq!(header.images_offset_old, 0x40);
        assert_eq!(header.dyld_base_address, Some(BASE));
        assert_eq!(header.slide_info_offset_unused, Some(0x100));
        assert_eq!(header.slide_info_size_unused, Some(0x20));
        assert_eq!(header.local_symbols_offset, None);
        assert_eq!(header.uuid, None);
        assert_eq!(header.cache_type, None);
        assert_eq!(header.cache_type_name(), None);
        assert_eq!(header.format_version(), None);
        assert_eq!(header.mapping_with_slide_offset, None);
        assert_eq!(header.sub_cache_array_count, None);
        assert!(!header.has_subcache_suffixes());
        assert!(!header.uses_mapping_with_slide());

        let slide = v2_slide();
        let data = build_legacy_cache(&slide);
        let cache = DyldCache::parse(&data).unwrap();
        assert_eq!(cache.header.arch, "arm64e");
        assert_eq!(cache.header.local_symbols_offset, Some(0));
        assert_eq!(cache.header.local_symbols_size, Some(0));
        assert_eq!(cache.header.cache_type, Some(DYLD_CACHE_TYPE_PRODUCTION));
        assert_eq!(cache.mappings.len(), 3);
        assert!(cache.mappings.iter().all(|mapping| mapping.flags == 0));
        assert_eq!(cache.mappings[0].address, TEXT_ADDR);
        assert_eq!(cache.mappings[1].address, DATA_ADDR);
        assert_eq!(cache.mappings[2].address, LINKEDIT_ADDR);
        assert_eq!(
            cache.mappings[1].slide_info_file_offset,
            SLIDE_INFO_OFF as u64
        );
        assert_eq!(cache.mappings[1].slide_info_file_size, slide.len() as u64);
        assert_eq!(cache.mappings[0].slide_info_file_offset, 0);
        assert_eq!(cache.mappings[2].slide_info_file_offset, 0);
        assert_eq!(cache.slide_infos.len(), 1);
        assert_eq!(cache.slide_infos[0].mapping_index, 1);
        assert_eq!(cache.slide_info_version(), Some(2));
        assert!(matches!(cache.slide_info(), Some(SlideInfo::V2(_))));
        assert_eq!(cache.images.len(), 1);
        let image = cache.first_image().unwrap();
        assert_eq!(image.path, PATH_DYLD);
        assert_eq!(image.address, TEXT_ADDR);
        assert_eq!(image.mod_time, 7);
        assert_eq!(image.inode, 8);
        assert_eq!(
            cache
                .location_for_vmaddr(DATA_ADDR + 0x10)
                .unwrap()
                .file_offset,
            0x1010
        );
        assert_eq!(cache.files.len(), 1);
        assert_eq!(cache.files[0].size, CACHE_LEN as u64);
        assert!(cache.local_symbols.is_none());
    }

    #[test]
    fn parses_modern_mappings_and_translates_addresses() {
        let data = build_main(&spec());
        let cache = DyldCache::parse(&data).unwrap();
        assert_eq!(cache.files.len(), 1);
        assert!(cache.files[0].is_main);
        assert!(!cache.files[0].is_symbol_file);
        assert_eq!(cache.mappings.len(), 3);
        let text = cache.mappings[0];
        assert_eq!(
            (text.address, text.size, text.file_offset),
            (TEXT_ADDR, 0x1000, 0)
        );
        assert_eq!(
            (text.max_prot, text.init_prot, text.flags, text.file_index),
            (5, 5, 0, 0)
        );
        assert_eq!(text.region_name(), "__TEXT");
        assert!(text.contains(TEXT_ADDR + 0xfff));
        assert!(!text.contains(TEXT_ADDR + 0x1000));
        assert!(text.is_readable() && text.is_executable() && !text.is_writable());
        assert_eq!(text.file_offset_for_vmaddr(TEXT_ADDR + 0x234), Some(0x234));
        assert_eq!(text.file_offset_for_vmaddr(TEXT_ADDR + 0x1234), None);
        assert_eq!(text.file_offset_for_vmaddr(TEXT_ADDR - 1), None);
        assert_eq!(text.vmaddr_for_file_offset(0x2100), None);
        let data_mapping = cache.mappings[1];
        assert_eq!(
            (
                data_mapping.address,
                data_mapping.size,
                data_mapping.file_offset
            ),
            (DATA_ADDR, 0x1000, 0x1000)
        );
        assert_eq!(data_mapping.region_name(), "__DATA");
        assert_eq!(data_mapping.slide_info_file_offset, SLIDE_INFO_OFF as u64);
        assert_eq!(data_mapping.slide_info_file_size, v5_slide().len() as u64);
        assert_eq!(cache.mappings[2].region_name(), "__LINKEDIT");

        assert_eq!(
            cache.mapping_for_vmaddr(DATA_ADDR + 0x10).unwrap().address,
            DATA_ADDR
        );
        assert!(cache.mapping_for_vmaddr(BASE - 1).is_none());
        assert!(cache.mapping_for_vmaddr(BASE + 0x3000).is_none());
        assert_eq!(
            cache
                .mapping_for_file_offset(0, 0x2000 + 0x55)
                .unwrap()
                .address,
            LINKEDIT_ADDR
        );
        assert!(cache.mapping_for_file_offset(0, 0x3000).is_none());
        assert!(cache.mapping_for_file_offset(1, 0).is_none());
        let location = cache.location_for_vmaddr(DATA_ADDR + 0x123).unwrap();
        assert_eq!(
            location,
            CacheLocation {
                file_index: 0,
                file_offset: 0x1123,
                mapping_index: 1,
                vmaddr: DATA_ADDR + 0x123,
            }
        );
        assert_eq!(
            cache.file_offset_for_vmaddr(TEXT_ADDR + 0x20),
            Some((0, 0x20))
        );
        assert!(cache.location_for_vmaddr(BASE + 0x3000).is_none());
        assert_eq!(
            cache.vmaddr_for_file_offset(0, 0x2020),
            Some(LINKEDIT_ADDR + 0x20)
        );
        assert_eq!(cache.vmaddr_for_file_offset(1, 0), None);
        assert_eq!(cache.vmaddr_for_file_offset(0, CACHE_LEN as u64), None);

        let mut file = data.clone();
        file[0x2000..0x2004].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let files: [&[u8]; 1] = [&file];
        assert_eq!(
            cache.bytes_for_vmaddr(&files, BASE + 0x2000, 4),
            Some(&[0xDE, 0xAD, 0xBE, 0xEF][..])
        );
        assert!(cache.bytes_for_vmaddr(&files, BASE + 0x2ffe, 4).is_none());
        assert!(cache.bytes_for_vmaddr(&files, BASE + 0x3000, 1).is_none());
        assert!(cache.bytes_for_vmaddr(&files, BASE, 0).unwrap().is_empty());

        let mut mapping = cache.mappings[0];
        mapping.max_prot = VM_PROT_READ | VM_PROT_WRITE;
        mapping.flags = DYLD_CACHE_MAPPING_AUTH_DATA | DYLD_CACHE_MAPPING_CONST_DATA;
        assert_eq!(mapping.region_name(), "__AUTH_CONST");
        mapping.flags = DYLD_CACHE_MAPPING_AUTH_DATA | DYLD_CACHE_MAPPING_DIRTY_DATA;
        assert_eq!(mapping.region_name(), "__AUTH_DIRTY");
        mapping.flags = DYLD_CACHE_MAPPING_CONST_DATA;
        assert_eq!(mapping.region_name(), "__DATA_CONST");
        mapping.flags = DYLD_CACHE_MAPPING_DIRTY_DATA;
        assert_eq!(mapping.region_name(), "__DATA_DIRTY");
        mapping.flags = 0;
        assert_eq!(mapping.region_name(), "__DATA");
        mapping.max_prot = VM_PROT_READ;
        mapping.flags = DYLD_CACHE_READ_ONLY_DATA;
        assert_eq!(mapping.region_name(), "__READ_ONLY");
        mapping.flags = 0;
        assert_eq!(mapping.region_name(), "__LINKEDIT");
        mapping.max_prot = 0;
        assert_eq!(mapping.region_name(), "*unknown*");
    }

    #[test]
    fn detects_slide_versions_in_cache_files() {
        let cache = DyldCache::parse(&build_main(&spec())).unwrap();
        assert_eq!(cache.slide_infos.len(), 1);
        assert_eq!(cache.slide_infos[0].mapping_index, 1);
        assert_eq!(cache.slide_infos[0].file_index, 0);
        assert_eq!(
            cache.slide_infos[0].slide_info_file_offset,
            SLIDE_INFO_OFF as u64
        );
        assert_eq!(cache.slide_info_version(), Some(5));
        assert!(matches!(cache.slide_info(), Some(SlideInfo::V5(_))));
        assert!(cache.slide_info_for_mapping(1).is_some());
        assert!(cache.slide_info_for_mapping(0).is_none());
        assert!(cache.slide_info_for_mapping(2).is_none());

        for (slide, version) in [
            (v2_slide(), 2),
            (v3_slide(), 3),
            (v4_slide(), 4),
            (v5_slide(), 5),
        ] {
            let mut sp = spec();
            sp.slide = slide;
            let cache = DyldCache::parse(&build_main(&sp)).unwrap();
            assert_eq!(cache.slide_info_version(), Some(version));
        }

        let mut sp = spec();
        sp.slide = Vec::new();
        let cache = DyldCache::parse(&build_main(&sp)).unwrap();
        assert!(cache.slide_infos.is_empty());
        assert!(cache.slide_info().is_none());
        assert_eq!(cache.slide_info_version(), None);
    }

    #[test]
    fn parses_images_and_looks_up_paths() {
        let data = build_main(&spec());
        let cache = DyldCache::parse(&data).unwrap();
        assert_eq!(cache.image_count(), 2);
        assert_eq!(cache.images().len(), 2);
        let dyld = cache.first_image().unwrap();
        assert_eq!(cache.dyld_image(), Some(dyld));
        assert_eq!(dyld.path, PATH_DYLD);
        assert_eq!(dyld.address, TEXT_ADDR);
        assert_eq!(dyld.mod_time, 111);
        assert_eq!(dyld.inode, 222);
        assert_eq!(dyld.path_file_offset, PATH0_OFF as u32);
        assert_eq!(dyld.pad, 0);
        let lib = &cache.images[1];
        assert_eq!(lib.path, PATH_LIBSYSTEM);
        assert_eq!(lib.address, BASE + 0x800);
        assert_eq!(cache.image_by_path(PATH_LIBSYSTEM), Some(lib));
        assert_eq!(cache.image_index_by_path(PATH_LIBSYSTEM), Some(1));
        assert_eq!(
            cache.image_by_path("/usr/lib//./libSystem.B.dylib"),
            Some(lib)
        );
        assert_eq!(
            cache.image_by_path("/usr/lib/../lib/libSystem.B.dylib"),
            Some(lib)
        );
        assert_eq!(
            cache.image_by_path("/System/Volumes/Preboot/Cryptexes/OS/usr/lib/libSystem.B.dylib"),
            Some(lib)
        );
        assert_eq!(
            cache.image_by_path("/System/Cryptexes/OS/usr/lib/libSystem.B.dylib"),
            Some(lib)
        );
        assert_eq!(
            cache.image_by_path("/private/preboot/Cryptexes/OS/usr/lib/dyld"),
            Some(dyld)
        );
        assert_eq!(
            cache.image_by_path("/usr/lib/libSystem.B.dylib/"),
            Some(lib)
        );
        assert!(cache.image_by_path("/usr/lib/libnope.dylib").is_none());
        assert_eq!(cache.image_at_address(BASE + 0x800), Some(lib));
        assert!(cache.image_at_address(BASE + 0x801).is_none());
        let location = cache.image_location(lib).unwrap();
        assert_eq!((location.file_index, location.file_offset), (0, 0x800));

        let mut file = data.clone();
        file[0x800..0x804].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        let files: [&[u8]; 1] = [&file];
        let bytes = cache.image_bytes(&files, lib).unwrap();
        assert_eq!(bytes.len(), 0x800);
        assert_eq!(&bytes[..4], &[0xCF, 0xFA, 0xED, 0xFE]);
        let dyld_bytes = cache.image_bytes(&files, dyld).unwrap();
        assert_eq!(dyld_bytes.len(), 0x1000);

        assert_eq!(
            normalize_cache_path("/usr//lib/./libSystem.B.dylib"),
            "/usr/lib/libSystem.B.dylib"
        );
        assert_eq!(normalize_cache_path("/../../usr/lib/"), "/usr/lib");
        assert_eq!(normalize_cache_path("a/b/../c"), "a/c");
        assert_eq!(normalize_cache_path(""), ".");
        assert_eq!(normalize_cache_path("/"), "/");
    }

    #[test]
    fn combines_subcaches_and_translates_across_files() {
        let uuid_a = test_uuid(0x11);
        let uuid_b = test_uuid(0x22);
        let sub_a = build_subcache(uuid_a, BASE + 0x3000, None);
        let sub_b = build_subcache(uuid_b, BASE + 0x5000, Some(&v5_slide()));
        let mut sp = spec();
        sp.subcaches.push((".01".into(), uuid_a, 0x3000));
        sp.subcaches.push((".25.data".into(), uuid_b, 0x5000));
        let main = build_main(&sp);

        assert_eq!(
            DyldCache::parse(&main).unwrap_err(),
            DyldCacheError::MissingSubcache(uuid_a)
        );

        // Supplied out of order; the parser restores header-declared order.
        let cache = DyldCache::parse_with_subcaches(&main, &[(&uuid_b, &sub_b), (&uuid_a, &sub_a)])
            .unwrap();
        assert_eq!(cache.file_count(), 3);
        assert!(cache.files[0].is_main);
        assert!(!cache.files[1].is_main);
        assert_eq!(cache.files[1].uuid(), Some(uuid_a));
        assert_eq!(cache.files[2].uuid(), Some(uuid_b));
        assert_eq!(cache.files[0].size, CACHE_LEN as u64);
        assert_eq!(cache.files[1].size, 0x1000);
        assert_eq!(cache.files[2].size, 0x1000);
        assert!(!cache.files[0].is_symbol_file);
        assert!(!cache.files[1].is_symbol_file);
        assert!(!cache.files[2].is_symbol_file);
        assert_eq!(cache.subcache_entries.len(), 2);
        assert_eq!(
            cache.subcache_entries[0].file_suffix.as_deref(),
            Some(".01")
        );
        assert_eq!(cache.subcache_entries[0].cache_vm_offset, 0x3000);
        assert_eq!(
            cache.subcache_entries[1].file_suffix.as_deref(),
            Some(".25.data")
        );
        assert_eq!(cache.subcache_entries[1].uuid, uuid_b);
        assert_eq!(cache.subcache_entries[1].cache_vm_offset, 0x5000);

        assert_eq!(cache.mappings.len(), 5);
        assert_eq!(cache.mappings[3].file_index, 1);
        assert_eq!(cache.mappings[3].address, BASE + 0x3000);
        assert_eq!(cache.mappings[4].file_index, 2);
        assert_eq!(cache.mappings[4].address, BASE + 0x5000);
        let location = cache.location_for_vmaddr(BASE + 0x5000 + 0x123).unwrap();
        assert_eq!(
            location,
            CacheLocation {
                file_index: 2,
                file_offset: 0x123,
                mapping_index: 4,
                vmaddr: BASE + 0x5123,
            }
        );
        assert_eq!(cache.file_offset_for_vmaddr(BASE + 0x3040), Some((1, 0x40)));
        assert_eq!(cache.file_offset_for_vmaddr(BASE + 0x3000), Some((1, 0)));
        assert_eq!(cache.vmaddr_for_file_offset(1, 0x40), Some(BASE + 0x3040));
        assert_eq!(cache.vmaddr_for_file_offset(2, 0x900), Some(BASE + 0x5900));
        assert_eq!(cache.vmaddr_for_file_offset(0, 0x3000), None);
        assert_eq!(cache.location_for_vmaddr(BASE + 0x4000), None);
        assert_eq!(cache.location_for_vmaddr(BASE + 0x6000), None);

        assert_eq!(cache.slide_infos.len(), 2);
        assert_eq!(cache.slide_infos[1].mapping_index, 4);
        assert_eq!(cache.slide_infos[1].file_index, 2);
        assert_eq!(cache.slide_infos[1].slide_info_file_offset, 0x800);
        assert_eq!(cache.slide_info_version(), Some(5));
        assert!(cache.slide_info_for_mapping(4).is_some());
        assert!(cache.slide_info_for_mapping(3).is_none());

        let mut sub_b_bytes = sub_b.clone();
        sub_b_bytes[0x100..0x104].copy_from_slice(&[1, 2, 3, 4]);
        let file_slices: [&[u8]; 3] = [&main, &sub_a, &sub_b_bytes];
        assert_eq!(
            cache.bytes_for_vmaddr(&file_slices, BASE + 0x5100, 4),
            Some(&[1u8, 2, 3, 4][..])
        );
        assert_eq!(
            cache
                .bytes_for_vmaddr(&file_slices, BASE + 0x3040, 4)
                .unwrap()
                .len(),
            4
        );
        assert!(
            cache
                .bytes_for_vmaddr(&file_slices, BASE + 0x5ffc, 8)
                .is_none()
        );
    }

    #[test]
    fn reports_subcache_errors() {
        let uuid_a = test_uuid(0x11);
        let uuid_b = test_uuid(0x22);
        let mut sp = spec();
        sp.subcaches.push((".01".into(), uuid_a, 0x3000));
        let main = build_main(&sp);
        let good = build_subcache(uuid_a, BASE + 0x3000, None);
        let extra = build_subcache(uuid_b, BASE + 0x4000, None);

        assert_eq!(
            DyldCache::parse(&main).unwrap_err(),
            DyldCacheError::MissingSubcache(uuid_a)
        );
        assert_eq!(
            DyldCache::parse_with_subcaches(&main, &[(&uuid_a, &good), (&uuid_b, &extra)])
                .unwrap_err(),
            DyldCacheError::UnexpectedSubcache(uuid_b)
        );
        assert_eq!(
            DyldCache::parse_with_subcaches(&main, &[(&uuid_a, &extra)]).unwrap_err(),
            DyldCacheError::SubcacheUuidMismatch {
                expected: uuid_a,
                actual: uuid_b,
            }
        );
        assert_eq!(
            DyldCache::parse_with_subcaches(&main, &[(&uuid_a, &good), (&uuid_a, &good)])
                .unwrap_err(),
            DyldCacheError::InvalidSubcache("duplicate subcache UUID in supplied subcaches")
        );
        let garbage = [0u8; 16];
        assert!(matches!(
            DyldCache::parse_with_subcaches(&main, &[(&uuid_a, &garbage[..])]).unwrap_err(),
            DyldCacheError::TooSmall
        ));
        let big_garbage = vec![0u8; 0x400];
        assert!(matches!(
            DyldCache::parse_with_subcaches(&main, &[(&uuid_a, &big_garbage[..])]).unwrap_err(),
            DyldCacheError::BadMagic(_)
        ));
        // A subcache whose mapping claims bytes past the end of its buffer.
        assert!(matches!(
            DyldCache::parse_with_subcaches(&main, &[(&uuid_a, &good[..0x800])]).unwrap_err(),
            DyldCacheError::InvalidMapping { .. }
        ));
    }

    #[test]
    fn parses_legacy_subcache_entries_without_suffixes() {
        let mut buf = full_header("arm64e");
        put_u32(&mut buf, HDR_MAPPING_OFFSET, 400);
        put_u32(&mut buf, HDR_MAPPING_COUNT, 1);
        put_u32(&mut buf, HDR_IMAGES_OFFSET, 0);
        put_u32(&mut buf, HDR_IMAGES_COUNT, 0);
        put_u32(&mut buf, HDR_SUBCACHE_ARRAY_OFFSET, 0x300);
        put_u32(&mut buf, HDR_SUBCACHE_ARRAY_COUNT, 2);
        put_u32(&mut buf, HDR_MAPPING_WITH_SLIDE_OFFSET, 0);
        put_u32(&mut buf, HDR_MAPPING_WITH_SLIDE_COUNT, 0);
        buf.resize(0x400, 0);
        write_legacy_mapping(&mut buf, 400, BASE, 0x100, 0, 5, 5);
        buf[0x300..0x310].copy_from_slice(&test_uuid(1));
        put_u64(&mut buf, 0x310, 0x2000);
        buf[0x318..0x328].copy_from_slice(&test_uuid(2));
        put_u64(&mut buf, 0x328, 0x4000);

        let header = DyldCacheHeader::parse(&buf).unwrap();
        assert_eq!(header.mapping_offset, 400);
        assert!(!header.has_subcache_suffixes());
        assert!(!header.uses_mapping_with_slide());
        assert_eq!(header.symbol_file_uuid, None);
        assert_eq!(header.cache_sub_type, None);
        let entries = parse_subcache_entries(&buf, &header).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].uuid, test_uuid(1));
        assert_eq!(entries[0].cache_vm_offset, 0x2000);
        assert_eq!(entries[0].file_suffix, None);
        assert_eq!(entries[1].uuid, test_uuid(2));
        assert_eq!(entries[1].cache_vm_offset, 0x4000);
        assert_eq!(entries[1].file_suffix, None);

        // Zero-count tables ignore their offsets entirely.
        let mut zero = buf.clone();
        put_u32(&mut zero, HDR_SUBCACHE_ARRAY_OFFSET, 0xFFFF_FF00);
        put_u32(&mut zero, HDR_SUBCACHE_ARRAY_COUNT, 0);
        let zero_header = DyldCacheHeader::parse(&zero).unwrap();
        assert!(
            parse_subcache_entries(&zero, &zero_header)
                .unwrap()
                .is_empty()
        );

        // Modern entries carry suffixes.
        let mut sp = spec();
        sp.subcaches.push((".01".into(), test_uuid(1), 0x2000));
        let modern = build_main(&sp);
        let modern_header = DyldCacheHeader::parse(&modern).unwrap();
        assert!(modern_header.has_subcache_suffixes());
        let modern_entries = parse_subcache_entries(&modern, &modern_header).unwrap();
        assert_eq!(modern_entries.len(), 1);
        assert_eq!(modern_entries[0].file_suffix.as_deref(), Some(".01"));
        assert_eq!(modern_entries[0].cache_vm_offset, 0x2000);

        // Subcache table claiming more entries than fit in the file.
        let mut sp2 = spec();
        sp2.subcaches.push((".01".into(), test_uuid(1), 0x2000));
        let mut tiny = build_main(&sp2);
        put_u32(&mut tiny, HDR_SUBCACHE_ARRAY_COUNT, 512);
        assert!(matches!(
            DyldCache::parse(&tiny).unwrap_err(),
            DyldCacheError::OutOfBounds {
                what: "subcache entries",
                ..
            }
        ));
    }

    #[test]
    fn parses_slide_info_versions_and_pointers() {
        let mut v1 = vec![0u8; 24];
        put_u32(&mut v1, 0, 1);
        put_u32(&mut v1, 4, 24);
        put_u32(&mut v1, 8, 2);
        put_u32(&mut v1, 12, 28);
        put_u32(&mut v1, 16, 1);
        put_u32(&mut v1, 20, 128);
        let info = parse_slide_info(&v1).unwrap();
        assert_eq!(
            info,
            SlideInfo::V1(DyldCacheSlideInfo {
                version: 1,
                toc_offset: 24,
                toc_count: 2,
                entries_offset: 28,
                entries_count: 1,
                entries_size: 128,
            })
        );
        assert_eq!(info.version(), 1);
        assert_eq!(info.page_size(), None);
        assert!(info.page_starts().is_empty());
        assert!(info.page_extras().is_empty());
        assert_eq!(info.page_count(), 0);
        assert_eq!(info.value_add(), None);
        assert_eq!(info.delta_mask(), None);
        assert_eq!(info.page_layout(0), None);

        let v2 = v2_slide();
        let info = parse_slide_info(&v2).unwrap();
        let SlideInfo::V2(raw2) = &info else {
            panic!("expected v2 slide info");
        };
        assert_eq!(raw2.version, 2);
        assert_eq!(raw2.page_size, 0x1000);
        assert_eq!(raw2.page_starts_offset, 40);
        assert_eq!(raw2.page_starts_count, 2);
        assert_eq!(raw2.page_extras_offset, 44);
        assert_eq!(raw2.page_extras_count, 1);
        assert_eq!(raw2.delta_mask, 0xFFFF_0000_0000_0003);
        assert_eq!(raw2.value_add, BASE);
        assert_eq!(
            raw2.page_starts,
            vec![
                DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE,
                DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA
            ]
        );
        assert_eq!(raw2.page_extras, vec![0x8002]);
        assert_eq!(info.page_layout(0), Some(SlidePageLayout::NoRebase));
        assert_eq!(
            info.page_layout(1),
            Some(SlidePageLayout::ExtraChains { extras_index: 0 })
        );
        assert_eq!(info.page_layout(2), None);
        assert_eq!(info.value_add(), Some(BASE));
        assert_eq!(info.delta_mask(), Some(0xFFFF_0000_0000_0003));

        let v3 = v3_slide();
        let info = parse_slide_info(&v3).unwrap();
        let SlideInfo::V3(raw3) = &info else {
            panic!("expected v3 slide info");
        };
        assert_eq!(raw3.version, 3);
        assert_eq!(raw3.page_size, 0x4000);
        assert_eq!(raw3.page_starts_count, 2);
        assert_eq!(raw3.auth_value_add, 0x1234_5678_9ABC);
        assert_eq!(
            raw3.page_starts,
            vec![0x0020, DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE]
        );
        assert_eq!(
            info.page_layout(0),
            Some(SlidePageLayout::Chain { offset: 0x20 })
        );
        assert_eq!(info.page_layout(1), Some(SlidePageLayout::NoRebase));
        assert_eq!(info.value_add(), Some(0x1234_5678_9ABC));
        assert_eq!(info.delta_mask(), None);

        let v4 = v4_slide();
        let info = parse_slide_info(&v4).unwrap();
        let SlideInfo::V4(raw4) = &info else {
            panic!("expected v4 slide info");
        };
        assert_eq!(raw4.version, 4);
        assert_eq!(raw4.page_size, 0x1000);
        assert_eq!(raw4.delta_mask, 0xC000_0000);
        assert_eq!(raw4.value_add, 0x1000);
        assert_eq!(
            raw4.page_starts,
            vec![
                DYLD_CACHE_SLIDE4_PAGE_NO_REBASE,
                DYLD_CACHE_SLIDE4_PAGE_USE_EXTRA | 3
            ]
        );
        assert_eq!(raw4.page_extras, vec![DYLD_CACHE_SLIDE4_PAGE_EXTRA_END]);
        assert_eq!(info.page_layout(0), Some(SlidePageLayout::NoRebase));
        assert_eq!(
            info.page_layout(1),
            Some(SlidePageLayout::ExtraChains { extras_index: 3 })
        );
        assert_eq!(info.value_add(), Some(0x1000));
        assert_eq!(info.delta_mask(), Some(0xC000_0000));

        let v5 = v5_slide();
        let info = parse_slide_info(&v5).unwrap();
        let SlideInfo::V5(raw5) = &info else {
            panic!("expected v5 slide info");
        };
        assert_eq!(raw5.version, 5);
        assert_eq!(raw5.page_size, 0x4000);
        assert_eq!(raw5.page_starts_count, 2);
        assert_eq!(raw5.value_add, BASE);
        assert_eq!(
            raw5.page_starts,
            vec![0x0020, DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE]
        );
        assert_eq!(info.version(), 5);
        assert_eq!(info.page_size(), Some(0x4000));
        assert_eq!(info.page_count(), 2);
        assert!(info.page_extras().is_empty());
        assert_eq!(
            info.page_layout(0),
            Some(SlidePageLayout::Chain { offset: 0x20 })
        );
        assert_eq!(info.page_layout(1), Some(SlidePageLayout::NoRebase));
        assert_eq!(info.page_layout(2), None);
        assert_eq!(info.value_add(), Some(BASE));
        assert_eq!(info.delta_mask(), None);
        assert_eq!(detect_slide_info_version(&v5), Ok(5));
        assert_eq!(detect_slide_info_version(&v3), Ok(3));
        assert_eq!(detect_slide_info_version(&v1), Ok(1));
        assert!(matches!(
            detect_slide_info_version(&[]).unwrap_err(),
            DyldCacheError::InvalidSlideInfo(_)
        ));

        // Unsupported version and malformed headers.
        let mut unknown = vec![0u8; 24];
        put_u32(&mut unknown, 0, 6);
        assert_eq!(
            parse_slide_info(&unknown).unwrap_err(),
            DyldCacheError::UnsupportedSlideVersion(6)
        );
        assert!(matches!(
            parse_slide_info(&[]).unwrap_err(),
            DyldCacheError::InvalidSlideInfo(_)
        ));
        assert!(matches!(
            parse_slide_info(&v1[..20]).unwrap_err(),
            DyldCacheError::InvalidSlideInfo(_)
        ));
        assert!(matches!(
            parse_slide_info(&v2[..39]).unwrap_err(),
            DyldCacheError::InvalidSlideInfo(_)
        ));
        assert!(matches!(
            parse_slide_info(&v3[..23]).unwrap_err(),
            DyldCacheError::InvalidSlideInfo(_)
        ));
        assert!(matches!(
            parse_slide_info(&v4[..39]).unwrap_err(),
            DyldCacheError::InvalidSlideInfo(_)
        ));
        assert!(matches!(
            parse_slide_info(&v5[..23]).unwrap_err(),
            DyldCacheError::InvalidSlideInfo(_)
        ));
        let mut zero_page = v5.clone();
        put_u32(&mut zero_page, 4, 0);
        assert!(matches!(
            parse_slide_info(&zero_page).unwrap_err(),
            DyldCacheError::InvalidSlideInfo(_)
        ));
        let mut too_many_starts = v5.clone();
        put_u32(&mut too_many_starts, 8, 500);
        assert!(matches!(
            parse_slide_info(&too_many_starts).unwrap_err(),
            DyldCacheError::InvalidSlideInfo(_)
        ));
        let mut bad_extras = v2.clone();
        put_u32(&mut bad_extras, 20, 500);
        assert!(matches!(
            parse_slide_info(&bad_extras).unwrap_err(),
            DyldCacheError::InvalidSlideInfo(_)
        ));
        // Zero page counts ignore out-of-range array offsets.
        let mut empty_v2 = vec![0u8; 40];
        put_u32(&mut empty_v2, 0, 2);
        put_u32(&mut empty_v2, 4, 0x1000);
        put_u32(&mut empty_v2, 8, 0xFFFF);
        put_u32(&mut empty_v2, 12, 0);
        put_u32(&mut empty_v2, 16, 0xFFFF);
        put_u32(&mut empty_v2, 20, 0);
        let info = parse_slide_info(&empty_v2).unwrap();
        assert_eq!(info.page_count(), 0);
        assert_eq!(info.page_layout(0), None);

        // v5 pointer decoding.
        let regular_raw = 0x1_2345_6789u64 | (0xABu64 << 34) | (0x155u64 << 42) | (0x5A5u64 << 52);
        assert_eq!(
            SlidePointer5::decode(regular_raw),
            SlidePointer5::Regular {
                runtime_offset: 0x1_2345_6789,
                high8: 0xAB,
                unused: 0x155,
                next: 0x5A5,
            }
        );
        let auth_raw = 0x2_0000_1234u64
            | (0xBEEFu64 << 34)
            | (1u64 << 50)
            | (1u64 << 51)
            | (0x3C3u64 << 52)
            | (1u64 << 63);
        assert_eq!(
            SlidePointer5::decode(auth_raw),
            SlidePointer5::Auth {
                runtime_offset: 0x2_0000_1234,
                diversity: 0xBEEF,
                addr_div: true,
                key_is_data: true,
                next: 0x3C3,
            }
        );
        assert_eq!(
            SlidePointer5::decode(0),
            SlidePointer5::Regular {
                runtime_offset: 0,
                high8: 0,
                unused: 0,
                next: 0,
            }
        );

        // v3 pointer decoding.
        let plain_raw = 0x0001_2345_6789u64 | (0x7ABu64 << 51);
        assert_eq!(
            SlidePointer3::decode(plain_raw),
            SlidePointer3::Plain {
                pointer_value: 0x0001_2345_6789,
                offset_to_next: 0x7AB,
            }
        );
        let auth3_raw = 0x1234_5678u64
            | (0x9ABCu64 << 32)
            | (1u64 << 48)
            | (2u64 << 49)
            | (0x155u64 << 51)
            | (1u64 << 63);
        assert_eq!(
            SlidePointer3::decode(auth3_raw),
            SlidePointer3::Auth {
                offset_from_shared_cache_base: 0x1234_5678,
                diversity: 0x9ABC,
                has_address_diversity: true,
                key: 2,
                offset_to_next: 0x155,
            }
        );
    }

    #[test]
    fn parses_local_symbols_and_looks_up_symbols() {
        for entries64 in [true, false] {
            let chunk = build_local_symbols_chunk(entries64);
            let mut data = vec![0xAAu8; 16];
            data.extend_from_slice(&chunk);
            let syms = parse_local_symbols(&data, 16, chunk.len() as u64, entries64).unwrap();
            assert_eq!(syms.info.nlist_offset, 24);
            assert_eq!(syms.info.nlist_count, 3);
            assert_eq!(syms.symbols.len(), 3);
            assert_eq!(syms.entry_format_64, entries64);
            assert_eq!(syms.symbols[0].name, "_main");
            assert_eq!(syms.symbols[0].n_type, 0x0f);
            assert_eq!(syms.symbols[0].n_sect, 1);
            assert_eq!(syms.symbols[0].n_value, BASE + 0x100);
            assert_eq!(syms.symbols[1].name, "_local_helper");
            assert_eq!(syms.symbols[1].n_desc, 0x10);
            assert_eq!(syms.symbols[1].n_value, BASE + 0x200);
            assert_eq!(syms.symbols[2].name, "_main");
            assert_eq!(syms.symbols[2].n_type, 0x24);
            assert!(syms.symbols[2].is_debug());

            assert_eq!(
                syms.lookup_symbol_by_name("_main").unwrap().n_value,
                BASE + 0x100
            );
            assert!(!syms.lookup_symbol_by_name("_main").unwrap().is_debug());
            assert_eq!(syms.symbols_named("_main").count(), 2);
            assert_eq!(
                syms.lookup_symbol_by_name("_local_helper").unwrap().n_value,
                BASE + 0x200
            );
            assert!(syms.lookup_symbol_by_name("_missing").is_none());
            assert!(syms.lookup_symbol_by_name("").is_none());
            assert!(
                !syms
                    .lookup_symbol_by_address(BASE + 0x100)
                    .unwrap()
                    .is_debug()
            );
            assert_eq!(syms.lookup_symbols_by_address(BASE + 0x100).count(), 2);
            assert_eq!(
                syms.lookup_symbol_by_address(BASE + 0x200).unwrap().name,
                "_local_helper"
            );
            assert!(syms.lookup_symbol_by_address(BASE + 0x999).is_none());

            assert_eq!(syms.entries.len(), 2);
            assert_eq!(
                syms.entries[0],
                DyldCacheLocalSymbolsEntry {
                    dylib_offset: 0x1000,
                    nlist_start_index: 0,
                    nlist_count: 2,
                }
            );
            assert_eq!(syms.entries[1].dylib_offset, 0x3000);
            assert_eq!(syms.symbols_for_entry(0).unwrap().len(), 2);
            assert_eq!(syms.symbols_for_entry(1).unwrap()[0].name, "_main");
            assert!(syms.symbols_for_entry(2).is_none());
            let (index, entry) = syms.entry_for_dylib_offset(0x3000).unwrap();
            assert_eq!(index, 1);
            assert_eq!(entry.nlist_start_index, 2);
            assert!(syms.entry_for_dylib_offset(0x2000).is_none());
        }
    }

    #[test]
    fn rejects_malformed_local_symbols() {
        let chunk = build_local_symbols_chunk(true);
        assert!(matches!(
            parse_local_symbols(&chunk, 0, 8, true).unwrap_err(),
            DyldCacheError::InvalidLocalSymbols(_)
        ));
        assert!(matches!(
            parse_local_symbols(&chunk, 0, chunk.len() as u64 + 4, true).unwrap_err(),
            DyldCacheError::OutOfBounds {
                what: "local symbols",
                ..
            }
        ));
        // nlist range past the chunk.
        let mut bad = chunk.clone();
        put_u32(&mut bad, 4, 100);
        assert!(matches!(
            parse_local_symbols(&bad, 0, bad.len() as u64, true).unwrap_err(),
            DyldCacheError::InvalidLocalSymbols(_)
        ));
        // n_strx outside the string pool.
        let mut bad = chunk.clone();
        put_u32(&mut bad, 24, 0xFFFF);
        assert!(matches!(
            parse_local_symbols(&bad, 0, bad.len() as u64, true).unwrap_err(),
            DyldCacheError::InvalidLocalSymbols(_)
        ));
        // Unterminated name at the end of the string pool.
        let mut bad = chunk.clone();
        let strings_offset = read_u32(&bad, 8).unwrap() as usize;
        let strings_size = read_u32(&bad, 12).unwrap() as usize;
        bad[strings_offset + strings_size - 1] = b'x';
        put_u32(&mut bad, 24 + NLIST_64_SIZE, 7);
        assert!(matches!(
            parse_local_symbols(&bad, 0, bad.len() as u64, true).unwrap_err(),
            DyldCacheError::InvalidLocalSymbols(_)
        ));
        // Entries array past the chunk.
        let mut bad = chunk.clone();
        put_u32(&mut bad, 20, 999);
        assert!(matches!(
            parse_local_symbols(&bad, 0, bad.len() as u64, true).unwrap_err(),
            DyldCacheError::InvalidLocalSymbols(_)
        ));
        // Entry references nlist entries past the end.
        let entries_offset = read_u32(&chunk, 16).unwrap() as usize;
        let mut bad = chunk.clone();
        put_u32(&mut bad, entries_offset + 12, 99);
        assert!(matches!(
            parse_local_symbols(&bad, 0, bad.len() as u64, true).unwrap_err(),
            DyldCacheError::InvalidLocalSymbols(_)
        ));
    }

    #[test]
    fn reads_local_symbols_from_main_and_symbols_file() {
        let chunk = build_local_symbols_chunk(true);
        let chunk_offset = 0x900usize;
        let mut sp = spec();
        sp.local_symbols = Some((chunk_offset as u64, chunk.len() as u64));
        let mut main = build_main(&sp);
        main[chunk_offset..chunk_offset + chunk.len()].copy_from_slice(&chunk);
        let cache = DyldCache::parse(&main).unwrap();
        let syms = cache.local_symbols().unwrap();
        assert_eq!(syms.symbols.len(), 3);
        assert_eq!(
            syms.lookup_symbol_by_name("_local_helper").unwrap().n_value,
            BASE + 0x200
        );
        assert_eq!(cache.header.local_symbols_offset, Some(chunk_offset as u64));

        // Separate .symbols file recognized through symbolFileUUID.
        let sym_uuid = test_uuid(0x77);
        let sym_file = build_symbol_file(sym_uuid, &chunk);
        let standalone = parse_symbol_file(&sym_file).unwrap();
        assert_eq!(standalone.symbols.len(), 3);
        assert_eq!(standalone.symbols[0].name, "_main");

        let mut sp = spec();
        sp.symbol_uuid = Some(sym_uuid);
        let main = build_main(&sp);
        let cache = DyldCache::parse_with_subcaches(&main, &[(&sym_uuid, &sym_file)]).unwrap();
        assert_eq!(cache.file_count(), 2);
        assert!(cache.files[1].is_symbol_file);
        assert!(!cache.files[1].is_main);
        assert_eq!(cache.files[1].uuid(), Some(sym_uuid));
        assert_eq!(cache.files[1].size, sym_file.len() as u64);
        assert_eq!(cache.header.symbol_file_uuid, Some(sym_uuid));
        assert_eq!(cache.mappings.len(), 3);
        let syms = cache.local_symbols().unwrap();
        assert_eq!(
            syms.lookup_symbol_by_name("_main").unwrap().n_value,
            BASE + 0x100
        );
        assert_eq!(
            cache.file_offset_for_vmaddr(BASE + 0x2000 + 0x10),
            Some((0, 0x2010))
        );

        // The symbol file is optional for parsing; symbols are just absent.
        let cache_without_symbols = DyldCache::parse(&main).unwrap();
        assert!(cache_without_symbols.local_symbols().is_none());
        assert_eq!(cache_without_symbols.file_count(), 1);

        // Supplying a symbol file whose header UUID disagrees is an error.
        let wrong_symbol_file = build_symbol_file(test_uuid(0x78), &chunk);
        assert_eq!(
            DyldCache::parse_with_subcaches(&main, &[(&sym_uuid, &wrong_symbol_file)]).unwrap_err(),
            DyldCacheError::SubcacheUuidMismatch {
                expected: sym_uuid,
                actual: test_uuid(0x78),
            }
        );

        // A symbols file header without local symbols is rejected.
        let empty_symbols = build_symbol_file(sym_uuid, &[]);
        assert!(matches!(
            parse_symbol_file(&empty_symbols).unwrap_err(),
            DyldCacheError::InvalidLocalSymbols(_)
        ));
        let mut no_chunk = full_header("arm64e");
        no_chunk[HDR_UUID..HDR_UUID + 16].copy_from_slice(&sym_uuid);
        assert!(matches!(
            parse_symbol_file(&no_chunk).unwrap_err(),
            DyldCacheError::InvalidLocalSymbols(_)
        ));
    }

    #[test]
    fn rejects_bad_magic_and_headers() {
        assert_eq!(
            DyldCacheHeader::parse(&[]).unwrap_err(),
            DyldCacheError::TooSmall
        );
        assert_eq!(
            DyldCacheHeader::parse(&[0u8; 16]).unwrap_err(),
            DyldCacheError::TooSmall
        );
        let mut bad = full_header("arm64e");
        bad[0] = b'x';
        let expected_magic: [u8; 16] = bad[..16].try_into().unwrap();
        assert_eq!(
            DyldCacheHeader::parse(&bad).unwrap_err(),
            DyldCacheError::BadMagic(expected_magic)
        );
        let mut bad = full_header("arm64e");
        put_u32(&mut bad, HDR_MAPPING_OFFSET, 16);
        assert!(matches!(
            DyldCacheHeader::parse(&bad).unwrap_err(),
            DyldCacheError::InvalidHeader(_)
        ));
        let mut bad = full_header("arm64e");
        put_u32(&mut bad, HDR_MAPPING_OFFSET, 0x1_0000);
        assert!(matches!(
            DyldCacheHeader::parse(&bad).unwrap_err(),
            DyldCacheError::InvalidHeader(_)
        ));
        assert_eq!(DyldCache::parse(&[]).unwrap_err(), DyldCacheError::TooSmall);
        assert!(matches!(
            DyldCache::parse(&[0u8; 64]).unwrap_err(),
            DyldCacheError::BadMagic(_)
        ));
        let mut short = full_header("arm64e");
        put_u32(&mut short, HDR_MAPPING_COUNT, 3);
        put_u32(&mut short, HDR_MAPPING_WITH_SLIDE_COUNT, 3);
        assert!(matches!(
            DyldCache::parse(&short).unwrap_err(),
            DyldCacheError::OutOfBounds { .. }
        ));

        // Arch extraction handles pad-space, compact, and empty magics.
        let mut no_arch = full_header("arm64e");
        for byte in &mut no_arch[7..16] {
            *byte = b' ';
        }
        assert_eq!(DyldCacheHeader::parse(&no_arch).unwrap().arch, "");
        let mut compact = full_header("arm64e");
        compact[..16].copy_from_slice(b"dyld_v1arm64e\0\0\0");
        assert_eq!(DyldCacheHeader::parse(&compact).unwrap().arch, "arm64e");

        let err = DyldCacheHeader::parse(&bad).unwrap_err();
        assert!(err.to_string().contains("mappingOffset"));
        let bad_magic_err = DyldCacheError::BadMagic(expected_magic);
        assert!(
            bad_magic_err
                .to_string()
                .contains("not a dyld shared cache")
        );
    }

    #[test]
    fn rejects_malformed_image_tables_and_paths() {
        let valid = build_main(&spec());
        let mut bad = valid.clone();
        put_u32(&mut bad, IMAGES_OFF + 24, 0xFFFF_0000);
        assert!(matches!(
            DyldCache::parse(&bad).unwrap_err(),
            DyldCacheError::InvalidImage { index: 0, .. }
        ));
        let mut bad = valid.clone();
        put_u32(
            &mut bad,
            IMAGES_OFF + DYLD_CACHE_IMAGE_INFO_SIZE + 24,
            CACHE_LEN as u32,
        );
        assert!(matches!(
            DyldCache::parse(&bad).unwrap_err(),
            DyldCacheError::InvalidImage { index: 1, .. }
        ));
        let mut bad = valid.clone();
        put_u32(&mut bad, HDR_IMAGES_COUNT, 0x1000_0000);
        assert!(matches!(
            DyldCache::parse(&bad).unwrap_err(),
            DyldCacheError::OutOfBounds {
                what: "image infos",
                ..
            }
        ));
        let mut bad = valid.clone();
        put_u32(&mut bad, HDR_IMAGES_OFFSET, 0xFFFF);
        assert!(matches!(
            DyldCache::parse(&bad).unwrap_err(),
            DyldCacheError::OutOfBounds {
                what: "image infos",
                ..
            }
        ));
        // Zero images ignore a garbage offset.
        let mut empty = valid.clone();
        put_u32(&mut empty, HDR_IMAGES_COUNT, 0);
        put_u32(&mut empty, HDR_IMAGES_OFFSET, 0xFFFF_FFF0);
        let cache = DyldCache::parse(&empty).unwrap();
        assert!(cache.images().is_empty());
        assert!(cache.first_image().is_none());
    }

    #[test]
    fn rejects_malformed_mapping_and_slide_tables() {
        let valid = build_main(&spec());

        let mut bad = valid.clone();
        put_u32(&mut bad, HDR_MAPPING_WITH_SLIDE_COUNT, u32::MAX);
        assert!(matches!(
            DyldCache::parse(&bad).unwrap_err(),
            DyldCacheError::OutOfBounds {
                what: "mapping-and-slide infos",
                ..
            }
        ));
        let mut bad = valid.clone();
        put_u32(&mut bad, HDR_MAPPING_WITH_SLIDE_OFFSET, 0x1_0000);
        assert!(matches!(
            DyldCache::parse(&bad).unwrap_err(),
            DyldCacheError::OutOfBounds { .. }
        ));
        let mut bad = valid.clone();
        put_u64(&mut bad, SLIDE_MAPS_OFF + 8, 0);
        assert_eq!(
            DyldCache::parse(&bad).unwrap_err(),
            DyldCacheError::InvalidMapping {
                index: 0,
                reason: "mapping size is zero",
            }
        );
        let mut bad = valid.clone();
        put_u64(&mut bad, SLIDE_MAPS_OFF + 16, 0x2800);
        assert_eq!(
            DyldCache::parse(&bad).unwrap_err(),
            DyldCacheError::InvalidMapping {
                index: 0,
                reason: "mapping extends past the end of its cache file",
            }
        );
        let mut bad = valid.clone();
        put_u64(&mut bad, SLIDE_MAPS_OFF, u64::MAX - 0x800);
        assert_eq!(
            DyldCache::parse(&bad).unwrap_err(),
            DyldCacheError::InvalidMapping {
                index: 0,
                reason: "mapping address range overflows",
            }
        );
        // Legacy table bounds are checked the same way.
        let mut bad = valid.clone();
        put_u32(&mut bad, HDR_MAPPING_WITH_SLIDE_COUNT, 0);
        put_u32(&mut bad, HDR_MAPPING_COUNT, 0x1000_0000);
        assert!(matches!(
            DyldCache::parse(&bad).unwrap_err(),
            DyldCacheError::OutOfBounds {
                what: "mapping infos",
                ..
            }
        ));
        // Subcache table rows are bounds-checked.
        let mut bad = valid.clone();
        put_u32(&mut bad, HDR_SUBCACHE_ARRAY_OFFSET, SUBCACHE_OFF as u32);
        put_u32(&mut bad, HDR_SUBCACHE_ARRAY_COUNT, 0x1000_0000);
        assert!(matches!(
            DyldCache::parse(&bad).unwrap_err(),
            DyldCacheError::OutOfBounds {
                what: "subcache entries",
                ..
            }
        ));
        // Slide info pointer outside the file.
        let mut bad = valid.clone();
        put_u64(&mut bad, SLIDE_MAPS_OFF + 56 + 24, (CACHE_LEN - 8) as u64);
        assert!(matches!(
            DyldCache::parse(&bad).unwrap_err(),
            DyldCacheError::OutOfBounds {
                what: "slide info",
                ..
            }
        ));
        // Unsupported slide version inside a cache.
        let mut sp = spec();
        sp.slide = vec![0u8; 24];
        put_u32(&mut sp.slide, 0, 99);
        let data = build_main(&sp);
        assert_eq!(
            DyldCache::parse(&data).unwrap_err(),
            DyldCacheError::UnsupportedSlideVersion(99)
        );
        // Mapping count zero with all tables empty parses as an empty cache.
        let mut empty = full_header("arm64e");
        put_u32(&mut empty, HDR_MAPPING_COUNT, 0);
        put_u32(&mut empty, HDR_MAPPING_WITH_SLIDE_COUNT, 0);
        put_u32(&mut empty, HDR_IMAGES_OFFSET, 0);
        put_u32(&mut empty, HDR_IMAGES_COUNT, 0);
        put_u32(&mut empty, HDR_SUBCACHE_ARRAY_OFFSET, 0);
        put_u32(&mut empty, HDR_SUBCACHE_ARRAY_COUNT, 0);
        let cache = DyldCache::parse(&empty).unwrap();
        assert!(cache.mappings().is_empty());
        assert!(cache.images().is_empty());
        assert!(cache.first_image().is_none());
        assert!(cache.location_for_vmaddr(BASE).is_none());
        assert!(cache.slide_info_version().is_none());
        assert!(cache.local_symbols().is_none());
    }

    #[test]
    fn every_truncation_of_valid_cache_errors() {
        let data = build_main(&spec());
        for len in 0..data.len() {
            let result = DyldCache::parse(&data[..len]);
            assert!(result.is_err(), "truncation at {len} unexpectedly parsed");
        }
        assert!(DyldCache::parse(&data).is_ok());
    }

    #[test]
    fn loads_cache_directory_from_disk() {
        let sub_uuid = test_uuid(0x33);
        let sym_uuid = test_uuid(0x44);
        let chunk = build_local_symbols_chunk(true);
        let sym_file = build_symbol_file(sym_uuid, &chunk);
        let sub = build_subcache(sub_uuid, BASE + 0x3000, None);
        let mut sp = spec();
        sp.subcaches.push((".01".into(), sub_uuid, 0x3000));
        sp.symbol_uuid = Some(sym_uuid);
        let main = build_main(&sp);

        let dir =
            std::env::temp_dir().join(format!("macsandbox-dyld-cache-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("dyld_shared_cache_arm64e"), &main).unwrap();
        fs::write(dir.join("dyld_shared_cache_arm64e.01"), &sub).unwrap();
        fs::write(dir.join("dyld_shared_cache_arm64e.symbols"), &sym_file).unwrap();

        let loaded = load_cache_dir(&dir, "arm64e").unwrap();
        assert_eq!(loaded.cache.file_count(), 3);
        assert!(loaded.cache.files[0].is_main);
        assert_eq!(loaded.cache.files[1].uuid(), Some(sub_uuid));
        assert!(loaded.cache.files[2].is_symbol_file);
        let slices = loaded.file_slices();
        assert_eq!(slices.len(), 3);
        assert_eq!(slices[0].len(), main.len());
        assert_eq!(slices[1].len(), sub.len());
        assert_eq!(slices[2].len(), sym_file.len());
        assert_eq!(
            loaded.cache.file_offset_for_vmaddr(BASE + 0x3020),
            Some((1, 0x20))
        );
        assert_eq!(
            loaded
                .cache
                .bytes_for_vmaddr(&slices, BASE + 0x3020, 4)
                .unwrap()
                .len(),
            4
        );
        assert_eq!(
            loaded
                .cache
                .local_symbols()
                .unwrap()
                .lookup_symbol_by_name("_main")
                .unwrap()
                .n_value,
            BASE + 0x100
        );

        // Removing the subcache file surfaces an I/O error.
        fs::remove_file(dir.join("dyld_shared_cache_arm64e.01")).unwrap();
        assert!(matches!(
            load_cache_dir(&dir, "arm64e").unwrap_err(),
            CacheLoadError::Io { .. }
        ));
        // Unknown arch / missing main file surfaces an I/O error too.
        assert!(matches!(
            load_cache_dir(&dir, "arm64x").unwrap_err(),
            CacheLoadError::Io { .. }
        ));
        let err = load_cache_dir(&dir, "arm64x").unwrap_err();
        assert!(err.to_string().contains("failed to read"));
        let _ = fs::remove_dir_all(&dir);
    }
}
