//! Universal ("fat") Mach-O headers and arm64 / arm64e slice selection.
//!
//! A universal file starts with a big-endian `fat_header` followed by an array
//! of `fat_arch` (20 bytes) or `fat_arch_64` (32 bytes) entries. The byte-swapped
//! `FAT_CIGAM*` magics describe the same tables stored little-endian.

use crate::util::{read_u32, read_u32_be, read_u64, read_u64_be};
use crate::{
    CPU_SUBTYPE_ARM64E, CPU_SUBTYPE_MASK, CPU_SUBTYPE_PTRAUTH_ABI, CPU_TYPE_ARM64, LoaderError,
};

pub const FAT_MAGIC: u32 = 0xCAFE_BABE;
pub const FAT_CIGAM: u32 = 0xBEBA_FECA;
pub const FAT_MAGIC_64: u32 = 0xCAFE_BABF;
pub const FAT_CIGAM_64: u32 = 0xBFBA_FECA;

pub const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
pub const CPU_SUBTYPE_ARM64_V8: u32 = 1;

const FAT_HEADER_SIZE: usize = 8;
const FAT_ARCH_SIZE: usize = 20;
const FAT_ARCH_64_SIZE: usize = 32;

/// One architecture entry from a universal header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FatSlice {
    pub cputype: u32,
    pub cpusubtype: u32,
    /// Byte offset of the slice inside the universal file.
    pub offset: u64,
    /// Byte length of the slice.
    pub size: u64,
    /// Alignment of the slice in the file, as a power of two.
    pub align: u32,
    /// True when this entry came from a `fat_arch_64` table.
    pub is_64: bool,
}

/// Returns the universal header magic if `data` starts with one.
pub fn fat_magic(data: &[u8]) -> Option<u32> {
    let bytes = data.get(0..4)?;
    let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    matches!(magic, FAT_MAGIC | FAT_CIGAM | FAT_MAGIC_64 | FAT_CIGAM_64).then_some(magic)
}

/// True if the CPU type/subtype pair denotes an arm64e slice.
///
/// An arm64e slice has `cputype == CPU_TYPE_ARM64` and either the
/// `CPU_SUBTYPE_ARM64E` subtype (low 24 bits, ignoring capability bits) or the
/// `CPU_SUBTYPE_PTRAUTH_ABI` bit set.
pub fn is_arm64e_cpu(cputype: u32, cpusubtype: u32) -> bool {
    cputype == CPU_TYPE_ARM64
        && ((cpusubtype & !CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E
            || cpusubtype & CPU_SUBTYPE_PTRAUTH_ABI != 0)
}

fn select_index(slices: &[FatSlice]) -> Option<usize> {
    if let Some(index) = slices
        .iter()
        .position(|s| is_arm64e_cpu(s.cputype, s.cpusubtype))
    {
        return Some(index);
    }
    slices.iter().position(|s| s.cputype == CPU_TYPE_ARM64)
}

/// Picks the preferred slice: arm64e first, otherwise any arm64 slice.
pub fn select_slice(slices: &[FatSlice]) -> Option<FatSlice> {
    select_index(slices).map(|index| slices[index])
}

/// Returns the index of the preferred slice (see [`select_slice`]).
pub fn select_slice_index(slices: &[FatSlice]) -> Option<usize> {
    select_index(slices)
}

/// Parses the universal architecture table at the start of `data`.
///
/// Every slice's byte range is validated against `data`.
pub fn parse_fat_slices(data: &[u8]) -> Result<Vec<FatSlice>, LoaderError> {
    let magic = fat_magic(data).ok_or(LoaderError::BadFatHeader("not a universal header"))?;
    let big_endian = match magic {
        FAT_MAGIC | FAT_MAGIC_64 => true,
        FAT_CIGAM | FAT_CIGAM_64 => false,
        _ => return Err(LoaderError::BadFatHeader("not a universal header")),
    };
    let is_64 = matches!(magic, FAT_MAGIC_64 | FAT_CIGAM_64);

    let read32 = |off: usize| -> Option<u32> {
        if big_endian {
            read_u32_be(data, off)
        } else {
            read_u32(data, off)
        }
    };
    let read64 = |off: usize| -> Option<u64> {
        if big_endian {
            read_u64_be(data, off)
        } else {
            read_u64(data, off)
        }
    };

    let nfat = read32(4).ok_or(LoaderError::Truncated("universal header"))?;
    if nfat == 0 {
        return Err(LoaderError::BadFatHeader("no architecture entries"));
    }
    let entry_size = if is_64 {
        FAT_ARCH_64_SIZE
    } else {
        FAT_ARCH_SIZE
    };
    let table_bytes = u64::from(nfat)
        .checked_mul(entry_size as u64)
        .ok_or(LoaderError::BadFatHeader("architecture count overflow"))?;
    let table_end = (FAT_HEADER_SIZE as u64)
        .checked_add(table_bytes)
        .ok_or(LoaderError::BadFatHeader("architecture count overflow"))?;
    if table_end > data.len() as u64 {
        return Err(LoaderError::Truncated("universal architecture table"));
    }

    let mut slices = Vec::new();
    for index in 0..nfat {
        let base = FAT_HEADER_SIZE + index as usize * entry_size;
        let cputype = read32(base).ok_or(LoaderError::Truncated("universal architecture table"))?;
        let cpusubtype =
            read32(base + 4).ok_or(LoaderError::Truncated("universal architecture table"))?;
        let (offset, size, align) = if is_64 {
            (
                read64(base + 8).ok_or(LoaderError::Truncated("universal architecture table"))?,
                read64(base + 16).ok_or(LoaderError::Truncated("universal architecture table"))?,
                read32(base + 24).ok_or(LoaderError::Truncated("universal architecture table"))?,
            )
        } else {
            (
                u64::from(
                    read32(base + 8)
                        .ok_or(LoaderError::Truncated("universal architecture table"))?,
                ),
                u64::from(
                    read32(base + 12)
                        .ok_or(LoaderError::Truncated("universal architecture table"))?,
                ),
                read32(base + 16).ok_or(LoaderError::Truncated("universal architecture table"))?,
            )
        };
        if offset
            .checked_add(size)
            .is_none_or(|end| end > data.len() as u64)
        {
            return Err(LoaderError::SliceOutOfBounds {
                index: index as usize,
            });
        }
        slices.push(FatSlice {
            cputype,
            cpusubtype,
            offset,
            size,
            align,
            is_64,
        });
    }
    Ok(slices)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fat_bytes(magic: u32, entries: &[(u32, u32, u32, u32, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&magic.to_be_bytes());
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for &(cputype, cpusubtype, offset, size, align) in entries {
            for field in [cputype, cpusubtype, offset, size, align] {
                out.extend_from_slice(&field.to_be_bytes());
            }
        }
        out.resize(0x100, 0);
        out
    }

    #[test]
    fn parses_fat32_and_selects_arm64e() {
        let data = fat_bytes(
            FAT_MAGIC,
            &[
                (0x0100_0007, 3, 0x40, 0x20, 2),
                (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, 0x60, 0x20, 2),
                (
                    CPU_TYPE_ARM64,
                    CPU_SUBTYPE_ARM64E | CPU_SUBTYPE_PTRAUTH_ABI,
                    0x80,
                    0x20,
                    2,
                ),
            ],
        );
        let slices = parse_fat_slices(&data).unwrap();
        assert_eq!(slices.len(), 3);
        assert!(!slices[0].is_64);
        assert_eq!(slices[0].cputype, 0x0100_0007);
        assert!(!is_arm64e_cpu(slices[0].cputype, slices[0].cpusubtype));
        assert!(!is_arm64e_cpu(slices[1].cputype, slices[1].cpusubtype));
        assert!(is_arm64e_cpu(slices[2].cputype, slices[2].cpusubtype));

        let selected = select_slice(&slices).unwrap();
        assert_eq!(selected.offset, 0x80);
        assert_eq!(select_slice_index(&slices), Some(2));
    }

    #[test]
    fn parses_fat64_and_cigam_headers() {
        // FAT_MAGIC_64, big-endian, one arm64 slice with 64-bit offset/size.
        let mut data = Vec::new();
        data.extend_from_slice(&FAT_MAGIC_64.to_be_bytes());
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        data.extend_from_slice(&CPU_SUBTYPE_ARM64_ALL.to_be_bytes());
        data.extend_from_slice(&0x100u64.to_be_bytes());
        data.extend_from_slice(&0x40u64.to_be_bytes());
        data.extend_from_slice(&2u32.to_be_bytes());
        data.extend_from_slice(&0u32.to_be_bytes());
        data.resize(0x140, 0);
        let slices = parse_fat_slices(&data).unwrap();
        assert_eq!(slices.len(), 1);
        assert!(slices[0].is_64);
        assert_eq!(slices[0].offset, 0x100);
        assert_eq!(slices[0].size, 0x40);
        assert_eq!(select_slice(&slices).unwrap().cpusubtype, 0);

        // FAT_CIGAM file magic bytes are BE BA FE CA; the fields are little-endian.
        let mut swapped = Vec::new();
        swapped.extend_from_slice(&FAT_CIGAM.to_be_bytes());
        swapped.extend_from_slice(&1u32.to_le_bytes());
        swapped.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        swapped.extend_from_slice(&CPU_SUBTYPE_ARM64E.to_le_bytes());
        swapped.extend_from_slice(&0x40u32.to_le_bytes());
        swapped.extend_from_slice(&0x10u32.to_le_bytes());
        swapped.extend_from_slice(&3u32.to_le_bytes());
        swapped.resize(0x60, 0);
        let slices = parse_fat_slices(&swapped).unwrap();
        assert_eq!(slices.len(), 1);
        assert_eq!(slices[0].cpusubtype, CPU_SUBTYPE_ARM64E);
        assert_eq!(slices[0].offset, 0x40);
        assert_eq!(select_slice_index(&slices), Some(0));
    }

    #[test]
    fn rejects_empty_truncated_and_out_of_bounds_tables() {
        assert!(matches!(
            parse_fat_slices(&[]).unwrap_err(),
            LoaderError::BadFatHeader(_)
        ));
        let empty = fat_bytes(FAT_MAGIC, &[]);
        assert!(matches!(
            parse_fat_slices(&empty).unwrap_err(),
            LoaderError::BadFatHeader(_)
        ));
        // Truncated before the table ends.
        let truncated = fat_bytes(
            FAT_MAGIC,
            &[
                (CPU_TYPE_ARM64, 0, 0x40, 0x10, 2),
                (CPU_TYPE_ARM64, 0, 0x50, 0x10, 2),
            ],
        );
        assert_eq!(
            parse_fat_slices(&truncated[..40]).unwrap_err(),
            LoaderError::Truncated("universal architecture table")
        );
        // Slice size past the end of the file.
        let oob = fat_bytes(FAT_MAGIC, &[(CPU_TYPE_ARM64, 0, 0x40, 0x1000, 2)]);
        assert_eq!(
            parse_fat_slices(&oob).unwrap_err(),
            LoaderError::SliceOutOfBounds { index: 0 }
        );
    }
}
