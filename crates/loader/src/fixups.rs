//! `LC_DYLD_CHAINED_FIXUPS` parsing, chain iteration, and fixup application.
//!
//! The parser reads the fixups header, the per-segment chain-start tables and
//! the import table. Chains are walked lazily against the raw segment bytes
//! (the on-disk contents of a segment before fixups are applied) and each
//! pointer is decoded into either a rebase or a bind.
//!
//! For rebases the decoded [`FixupKind::Rebase`] carries a VM offset relative
//! to the image base (the Mach-O header): the runtime pointer value is
//! `runtime_load_address + target_vm_offset`. Bind targets are resolved by a
//! caller-supplied callback returning the symbol's runtime address; the import
//! addend and the pointer's embedded addend are added by [`ChainedFixups::apply_segment`].
//!
//! Pointer authentication is intentionally not applied here: the loader
//! exposes the diversity, address-diversity bit and key metadata on
//! [`PointerAuth`] and writes plain pointers.

use crate::LoaderError;
use crate::util::{read_u16, read_u32, read_u64};

// dyld_chained_starts_in_segment.pointer_format values.
pub const DYLD_CHAINED_PTR_ARM64E: u16 = 1;
pub const DYLD_CHAINED_PTR_64: u16 = 2;
pub const DYLD_CHAINED_PTR_32: u16 = 3;
pub const DYLD_CHAINED_PTR_32_CACHE: u16 = 4;
pub const DYLD_CHAINED_PTR_32_FIRMWARE: u16 = 5;
pub const DYLD_CHAINED_PTR_64_OFFSET: u16 = 6;
pub const DYLD_CHAINED_PTR_ARM64E_KERNEL: u16 = 7;
pub const DYLD_CHAINED_PTR_64_KERNEL_CACHE: u16 = 8;
pub const DYLD_CHAINED_PTR_ARM64E_USERLAND: u16 = 9;
pub const DYLD_CHAINED_PTR_ARM64E_FIRMWARE: u16 = 10;
pub const DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE: u16 = 11;
pub const DYLD_CHAINED_PTR_ARM64E_USERLAND24: u16 = 12;
pub const DYLD_CHAINED_PTR_ARM64E_SHARED_CACHE: u16 = 13;
pub const DYLD_CHAINED_PTR_ARM64E_SEGMENTED: u16 = 14;

// dyld_chained_fixups_header.imports_format values.
pub const DYLD_CHAINED_IMPORT: u32 = 1;
pub const DYLD_CHAINED_IMPORT_ADDEND: u32 = 2;
pub const DYLD_CHAINED_IMPORT_ADDEND64: u32 = 3;

// Special page_start[] markers.
pub const DYLD_CHAINED_PTR_START_NONE: u16 = 0xFFFF;
pub const DYLD_CHAINED_PTR_START_MULTI: u16 = 0x8000;
pub const DYLD_CHAINED_PTR_START_LAST: u16 = 0x8000;

const FIXUPS_HEADER_SIZE: usize = 28;
const STARTS_IN_SEGMENT_HEADER_SIZE: usize = 22;

fn err(reason: &'static str) -> LoaderError {
    LoaderError::InvalidChainedFixups(reason)
}

/// One entry of the chained-fixups import table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainedImport {
    /// Library ordinal as encoded (`0` = this image, negative = flat/main
    /// executable special ordinals, positive = index into the dylib list).
    pub lib_ordinal: i32,
    pub weak_import: bool,
    /// Offset into the symbol string pool.
    pub name_offset: u32,
    /// Addend from the import table (zero for `DYLD_CHAINED_IMPORT`).
    pub addend: i64,
    /// Resolved symbol name.
    pub name: String,
}

/// Parsed `dyld_chained_starts_in_segment` for one segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainedSegment {
    pub size: u32,
    pub page_size: u16,
    pub pointer_format: u16,
    /// Offset of the segment from the image base (the Mach-O header).
    pub segment_offset: u64,
    pub max_valid_pointer: u32,
    pub page_count: u16,
    /// `page_start` entries, one per page. `DYLD_CHAINED_PTR_START_NONE` means
    /// the page has no fixups.
    pub page_starts: Vec<u16>,
    /// Extra `u16` entries trailing `page_start[page_count]` inside `size`.
    /// Only used by 32-bit multi-start chains, which this parser rejects.
    pub chain_starts: Vec<u16>,
}

/// Where a chain begins inside a segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainStart {
    pub page_index: usize,
    /// Byte offset from the start of the segment.
    pub offset: usize,
}

/// Pointer authentication metadata for an authenticated chained pointer.
///
/// PAC is not applied by this crate; the fields are exposed for runtimes that
/// sign or strip pointers themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerAuth {
    pub diversity: u16,
    pub addr_div: bool,
    /// 2-bit ARM64E key selector: 0 = IA, 1 = IB, 2 = DA, 3 = DB.
    /// For the shared-cache format this is 0 (IA) or 2 (DA).
    pub key: u8,
}

/// Decoded kind of one chained fixup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixupKind {
    /// Rebase to `runtime_load_address + target_vm_offset`. The offset already
    /// includes the pointer's `high8` bits in the top byte when present.
    Rebase { target_vm_offset: u64 },
    /// Bind to import `ordinal`, plus the pointer's embedded `addend`.
    /// Authenticated arm64e binds have an embedded addend of zero.
    Bind { ordinal: u32, addend: i64 },
}

/// One decoded entry of a fixup chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainedFixup {
    /// Byte offset of the pointer from the start of the segment.
    pub offset: usize,
    /// Byte distance to the next fixup in the chain; `0` ends the chain.
    pub next_offset: usize,
    /// Present for authenticated pointers (including shared-cache ones).
    pub auth: Option<PointerAuth>,
    pub kind: FixupKind,
}

#[derive(Debug, Clone, Copy)]
enum Format {
    Arm64e {
        stride: u16,
        bind_bits: u8,
        rebase_is_vmaddr: bool,
    },
    Ptr64 {
        rebase_is_vmaddr: bool,
    },
    SharedCache,
}

impl Format {
    fn from_raw(raw: u16) -> Result<Self, LoaderError> {
        Ok(match raw {
            DYLD_CHAINED_PTR_ARM64E => Format::Arm64e {
                stride: 8,
                bind_bits: 16,
                rebase_is_vmaddr: true,
            },
            DYLD_CHAINED_PTR_64 => Format::Ptr64 {
                rebase_is_vmaddr: true,
            },
            DYLD_CHAINED_PTR_64_OFFSET => Format::Ptr64 {
                rebase_is_vmaddr: false,
            },
            DYLD_CHAINED_PTR_ARM64E_KERNEL => Format::Arm64e {
                stride: 4,
                bind_bits: 16,
                rebase_is_vmaddr: false,
            },
            DYLD_CHAINED_PTR_ARM64E_USERLAND => Format::Arm64e {
                stride: 8,
                bind_bits: 16,
                rebase_is_vmaddr: false,
            },
            DYLD_CHAINED_PTR_ARM64E_FIRMWARE => Format::Arm64e {
                stride: 4,
                bind_bits: 16,
                rebase_is_vmaddr: true,
            },
            DYLD_CHAINED_PTR_ARM64E_USERLAND24 => Format::Arm64e {
                stride: 8,
                bind_bits: 24,
                rebase_is_vmaddr: false,
            },
            DYLD_CHAINED_PTR_ARM64E_SHARED_CACHE => Format::SharedCache,
            other => return Err(LoaderError::UnsupportedPointerFormat(other)),
        })
    }

    fn stride(self) -> u16 {
        match self {
            Format::Arm64e { stride, .. } => stride,
            Format::Ptr64 { .. } => 4,
            Format::SharedCache => 8,
        }
    }
}

/// Parsed chained fixups for one image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainedFixups {
    pub fixups_version: u32,
    pub starts_offset: u32,
    pub imports_offset: u32,
    pub symbols_offset: u32,
    pub imports_count: u32,
    pub imports_format: u32,
    pub symbols_format: u32,
    pub imports: Vec<ChainedImport>,
    /// One entry per segment index in the image; `None` means the segment has
    /// no chained fixups.
    pub segments: Vec<Option<ChainedSegment>>,
}

impl ChainedFixups {
    /// Parses an `LC_DYLD_CHAINED_FIXUPS` payload.
    ///
    /// Supported pointer formats are `DYLD_CHAINED_PTR_ARM64E`,
    /// `DYLD_CHAINED_PTR_64`, `DYLD_CHAINED_PTR_64_OFFSET`,
    /// `DYLD_CHAINED_PTR_ARM64E_KERNEL`, `DYLD_CHAINED_PTR_ARM64E_USERLAND`,
    /// `DYLD_CHAINED_PTR_ARM64E_FIRMWARE`,
    /// `DYLD_CHAINED_PTR_ARM64E_USERLAND24` and
    /// `DYLD_CHAINED_PTR_ARM64E_SHARED_CACHE`. 32-bit formats and the
    /// kernel-cache / segmented formats are rejected with
    /// [`LoaderError::UnsupportedPointerFormat`]. Compressed symbol pools
    /// (`symbols_format != 0`) are rejected with
    /// [`LoaderError::UnsupportedSymbolsFormat`].
    pub fn parse(payload: &[u8]) -> Result<Self, LoaderError> {
        if payload.len() < FIXUPS_HEADER_SIZE {
            return Err(err("payload is smaller than dyld_chained_fixups_header"));
        }
        let fixups_version = read_u32(payload, 0).ok_or_else(|| err("truncated header"))?;
        let starts_offset = read_u32(payload, 4).ok_or_else(|| err("truncated header"))?;
        let imports_offset = read_u32(payload, 8).ok_or_else(|| err("truncated header"))?;
        let symbols_offset = read_u32(payload, 12).ok_or_else(|| err("truncated header"))?;
        let imports_count = read_u32(payload, 16).ok_or_else(|| err("truncated header"))?;
        let imports_format = read_u32(payload, 20).ok_or_else(|| err("truncated header"))?;
        let symbols_format = read_u32(payload, 24).ok_or_else(|| err("truncated header"))?;

        if fixups_version != 0 {
            return Err(err("unsupported fixups_version"));
        }
        if symbols_format != 0 {
            return Err(LoaderError::UnsupportedSymbolsFormat(symbols_format));
        }

        let imports = parse_imports(
            payload,
            imports_offset,
            imports_count,
            imports_format,
            symbols_offset,
        )?;
        let segments = parse_starts(payload, starts_offset, imports_offset)?;

        Ok(Self {
            fixups_version,
            starts_offset,
            imports_offset,
            symbols_offset,
            imports_count,
            imports_format,
            symbols_format,
            imports,
            segments,
        })
    }

    /// Number of segment slots described by `dyld_chained_starts_in_image`.
    pub fn seg_count(&self) -> usize {
        self.segments.len()
    }

    /// Returns the parsed start table for `seg_index`, if the segment has one.
    pub fn segment(&self, seg_index: usize) -> Option<&ChainedSegment> {
        self.segments.get(seg_index)?.as_ref()
    }

    /// Returns every chain start (one per page that has fixups) inside the
    /// segment, as byte offsets from the start of the segment.
    pub fn chain_starts(&self, seg_index: usize) -> Result<Vec<ChainStart>, LoaderError> {
        let Some(segment) = self.segment(seg_index) else {
            return Ok(Vec::new());
        };
        let page_size = usize::from(segment.page_size);
        let mut starts = Vec::new();
        for (page_index, &start) in segment.page_starts.iter().enumerate() {
            if start == DYLD_CHAINED_PTR_START_NONE {
                continue;
            }
            let offset = page_index
                .checked_mul(page_size)
                .and_then(|base| base.checked_add(usize::from(start)))
                .ok_or_else(|| err("chain start offset overflow"))?;
            starts.push(ChainStart { page_index, offset });
        }
        Ok(starts)
    }

    /// Returns an iterator over the fixups of segment `seg_index`.
    ///
    /// `segment_bytes` is the raw segment content (at least up to the last
    /// fixup referenced by the chain). `preferred_load_address` is the image's
    /// preferred base address (the `__TEXT` segment `vmaddr`) and is only used
    /// to convert vmaddr-based rebase targets to VM offsets.
    ///
    /// Segments without fixups yield an empty iterator.
    pub fn walk_segment<'a>(
        &'a self,
        seg_index: usize,
        segment_bytes: &'a [u8],
        preferred_load_address: u64,
    ) -> Result<FixupIter<'a>, LoaderError> {
        let Some(segment) = self.segment(seg_index) else {
            return Ok(FixupIter {
                segment_bytes,
                preferred_load_address,
                format: None,
                starts: Vec::new().into_iter(),
                cursor: None,
            });
        };
        let format = Format::from_raw(segment.pointer_format)?;
        let mut start_offsets = Vec::new();
        for start in self.chain_starts(seg_index)? {
            let end = start
                .offset
                .checked_add(8)
                .ok_or_else(|| err("chain start offset overflow"))?;
            if end > segment_bytes.len() {
                return Err(err("chain start lies outside the segment"));
            }
            start_offsets.push(start.offset);
        }
        Ok(FixupIter {
            segment_bytes,
            preferred_load_address,
            format: Some(format),
            starts: start_offsets.into_iter(),
            cursor: None,
        })
    }

    /// Walks the fixups of one segment and writes the resolved pointer values
    /// into `segment_bytes` (which must be the mutable segment contents).
    ///
    /// * Rebases write `runtime_load_address + target_vm_offset`.
    /// * Binds call `resolve(import)` for the symbol's runtime address and add
    ///   the import addend and the pointer's embedded addend.
    /// * No PAC bits are written, even for authenticated pointers.
    ///
    /// Returns [`LoaderError::UnresolvedBind`] if `resolve` returns `None`, or
    /// [`LoaderError::InvalidChainedFixups`] for a malformed chain/ordinal.
    pub fn apply_segment<F>(
        &self,
        seg_index: usize,
        segment_bytes: &mut [u8],
        preferred_load_address: u64,
        runtime_load_address: u64,
        mut resolve: F,
    ) -> Result<(), LoaderError>
    where
        F: FnMut(&ChainedImport) -> Option<u64>,
    {
        let entries = self
            .walk_segment(seg_index, segment_bytes, preferred_load_address)?
            .collect::<Result<Vec<_>, _>>()?;
        for fixup in entries {
            let value = match fixup.kind {
                FixupKind::Rebase { target_vm_offset } => {
                    runtime_load_address.wrapping_add(target_vm_offset)
                }
                FixupKind::Bind { ordinal, addend } => {
                    let import = self
                        .imports
                        .get(ordinal as usize)
                        .ok_or_else(|| err("bind ordinal is outside the imports table"))?;
                    let address = resolve(import).ok_or_else(|| LoaderError::UnresolvedBind {
                        ordinal,
                        name: import.name.clone(),
                    })?;
                    address
                        .wrapping_add(import.addend as u64)
                        .wrapping_add(addend as u64)
                }
            };
            let end = fixup
                .offset
                .checked_add(8)
                .ok_or_else(|| err("fixup pointer lies outside the segment"))?;
            let slot = segment_bytes
                .get_mut(fixup.offset..end)
                .ok_or_else(|| err("fixup pointer lies outside the segment"))?;
            slot.copy_from_slice(&value.to_le_bytes());
        }
        Ok(())
    }
}

/// Lazy iterator over decoded fixups; yields `Err` for a malformed chain and
/// then stops.
#[derive(Debug)]
pub struct FixupIter<'a> {
    segment_bytes: &'a [u8],
    preferred_load_address: u64,
    format: Option<Format>,
    starts: std::vec::IntoIter<usize>,
    cursor: Option<usize>,
}

impl Iterator for FixupIter<'_> {
    type Item = Result<ChainedFixup, LoaderError>;

    fn next(&mut self) -> Option<Self::Item> {
        let format = self.format?;
        loop {
            if let Some(offset) = self.cursor.take() {
                let Some(raw) = read_u64(self.segment_bytes, offset) else {
                    return Some(Err(err("fixup pointer lies outside the segment")));
                };
                let decoded = decode_fixup(format, raw, self.preferred_load_address);
                let next_offset = usize::from(decoded.next) * usize::from(format.stride());
                if next_offset != 0 {
                    self.cursor = Some(offset.saturating_add(next_offset));
                }
                return Some(Ok(ChainedFixup {
                    offset,
                    next_offset,
                    auth: decoded.auth,
                    kind: decoded.kind,
                }));
            }
            self.cursor = Some(self.starts.next()?);
        }
    }
}

struct Decoded {
    next: u16,
    auth: Option<PointerAuth>,
    kind: FixupKind,
}

fn sign_extend(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

fn compose_rebase(high8: u64, vm_offset: u64) -> u64 {
    (high8 << 56) | (vm_offset & 0x00ff_ffff_ffff_ffff)
}

fn decode_fixup(format: Format, raw: u64, preferred_load_address: u64) -> Decoded {
    match format {
        Format::Ptr64 { rebase_is_vmaddr } => {
            let next = ((raw >> 51) & 0xfff) as u16;
            if raw >> 63 != 0 {
                let ordinal = (raw & 0x00ff_ffff) as u32;
                let addend = ((raw >> 24) & 0xff) as i64;
                Decoded {
                    next,
                    auth: None,
                    kind: FixupKind::Bind { ordinal, addend },
                }
            } else {
                let target = raw & 0x0000_000f_ffff_ffff;
                let high8 = (raw >> 36) & 0xff;
                let vm_offset = if rebase_is_vmaddr {
                    target.wrapping_sub(preferred_load_address)
                } else {
                    target
                };
                Decoded {
                    next,
                    auth: None,
                    kind: FixupKind::Rebase {
                        target_vm_offset: compose_rebase(high8, vm_offset),
                    },
                }
            }
        }
        Format::Arm64e {
            bind_bits,
            rebase_is_vmaddr,
            ..
        } => {
            let next = ((raw >> 51) & 0x7ff) as u16;
            let auth_bit = raw >> 63 != 0;
            let bind_bit = (raw >> 62) & 1 != 0;
            if bind_bit {
                let ordinal = if bind_bits == 24 {
                    (raw & 0x00ff_ffff) as u32
                } else {
                    (raw & 0xffff) as u32
                };
                if auth_bit {
                    Decoded {
                        next,
                        auth: Some(PointerAuth {
                            diversity: ((raw >> 32) & 0xffff) as u16,
                            addr_div: (raw >> 48) & 1 != 0,
                            key: ((raw >> 49) & 3) as u8,
                        }),
                        kind: FixupKind::Bind { ordinal, addend: 0 },
                    }
                } else {
                    Decoded {
                        next,
                        auth: None,
                        kind: FixupKind::Bind {
                            ordinal,
                            addend: sign_extend((raw >> 32) & 0x7ffff, 19),
                        },
                    }
                }
            } else if auth_bit {
                Decoded {
                    next,
                    auth: Some(PointerAuth {
                        diversity: ((raw >> 32) & 0xffff) as u16,
                        addr_div: (raw >> 48) & 1 != 0,
                        key: ((raw >> 49) & 3) as u8,
                    }),
                    kind: FixupKind::Rebase {
                        target_vm_offset: raw & 0xffff_ffff,
                    },
                }
            } else {
                let target = raw & 0x0000_07ff_ffff_ffff;
                let high8 = (raw >> 43) & 0xff;
                let vm_offset = if rebase_is_vmaddr {
                    target.wrapping_sub(preferred_load_address)
                } else {
                    target
                };
                Decoded {
                    next,
                    auth: None,
                    kind: FixupKind::Rebase {
                        target_vm_offset: compose_rebase(high8, vm_offset),
                    },
                }
            }
        }
        Format::SharedCache => {
            let next = ((raw >> 52) & 0x7ff) as u16;
            let auth_bit = raw >> 63 != 0;
            let runtime_offset = raw & 0x0000_0003_ffff_ffff;
            if auth_bit {
                Decoded {
                    next,
                    auth: Some(PointerAuth {
                        diversity: ((raw >> 34) & 0xffff) as u16,
                        addr_div: (raw >> 50) & 1 != 0,
                        key: if (raw >> 51) & 1 != 0 { 2 } else { 0 },
                    }),
                    kind: FixupKind::Rebase {
                        target_vm_offset: runtime_offset,
                    },
                }
            } else {
                let high8 = (raw >> 34) & 0xff;
                Decoded {
                    next,
                    auth: None,
                    kind: FixupKind::Rebase {
                        target_vm_offset: compose_rebase(high8, runtime_offset),
                    },
                }
            }
        }
    }
}

fn parse_imports(
    payload: &[u8],
    imports_offset: u32,
    imports_count: u32,
    imports_format: u32,
    symbols_offset: u32,
) -> Result<Vec<ChainedImport>, LoaderError> {
    let entry_size: u64 = match imports_format {
        DYLD_CHAINED_IMPORT => 4,
        DYLD_CHAINED_IMPORT_ADDEND => 8,
        DYLD_CHAINED_IMPORT_ADDEND64 => 16,
        other => return Err(LoaderError::UnsupportedImportsFormat(other)),
    };
    let imports_offset = imports_offset as usize;
    let symbols_offset_usize = symbols_offset as usize;
    if imports_offset > payload.len() {
        return Err(err("imports_offset is out of bounds"));
    }
    if symbols_offset_usize > payload.len() {
        return Err(err("symbols_offset is out of bounds"));
    }
    let imports_bytes = u64::from(imports_count)
        .checked_mul(entry_size)
        .ok_or_else(|| err("imports table size overflow"))?;
    let imports_end = (imports_offset as u64)
        .checked_add(imports_bytes)
        .ok_or_else(|| err("imports table size overflow"))?;
    if imports_end > payload.len() as u64 {
        return Err(err("imports table extends past the end of the payload"));
    }
    if imports_end > u64::from(symbols_offset) {
        return Err(err("imports table overlaps the symbol strings"));
    }

    let symbols = &payload[symbols_offset_usize..];
    let mut imports = Vec::new();
    for index in 0..imports_count {
        let base = imports_offset + index as usize * entry_size as usize;
        let (lib_raw, weak_import, name_offset, addend) = match imports_format {
            DYLD_CHAINED_IMPORT => {
                let raw = read_u32(payload, base).ok_or_else(|| err("truncated import entry"))?;
                (raw & 0xff, raw & 0x100 != 0, (raw >> 9) & 0x7f_ffff, 0i64)
            }
            DYLD_CHAINED_IMPORT_ADDEND => {
                let raw = read_u32(payload, base).ok_or_else(|| err("truncated import entry"))?;
                let addend = read_u32(payload, base + 4)
                    .ok_or_else(|| err("truncated import entry"))?
                    as i32;
                (
                    raw & 0xff,
                    raw & 0x100 != 0,
                    (raw >> 9) & 0x7f_ffff,
                    i64::from(addend),
                )
            }
            _ => {
                // DYLD_CHAINED_IMPORT_ADDEND64
                let raw = read_u64(payload, base).ok_or_else(|| err("truncated import entry"))?;
                let addend = read_u64(payload, base + 8)
                    .ok_or_else(|| err("truncated import entry"))?
                    as i64;
                (
                    (raw & 0xffff) as u32,
                    raw & 0x1_0000 != 0,
                    ((raw >> 32) & 0xffff_ffff) as u32,
                    addend,
                )
            }
        };
        let lib_ordinal = if imports_format == DYLD_CHAINED_IMPORT_ADDEND64 {
            if lib_raw > 0xfff0 {
                i32::from(lib_raw as u16 as i16)
            } else {
                lib_raw as i32
            }
        } else if lib_raw > 0xf0 {
            i32::from(lib_raw as u8 as i8)
        } else {
            lib_raw as i32
        };

        let name_index = name_offset as usize;
        if name_index >= symbols.len() {
            return Err(err("import name_offset is out of bounds"));
        }
        let tail = &symbols[name_index..];
        let name_len = tail
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| err("import symbol name is not NUL-terminated"))?;
        let name = String::from_utf8_lossy(&tail[..name_len]).into_owned();

        imports.push(ChainedImport {
            lib_ordinal,
            weak_import,
            name_offset,
            addend,
            name,
        });
    }
    Ok(imports)
}

fn parse_starts(
    payload: &[u8],
    starts_offset: u32,
    imports_offset: u32,
) -> Result<Vec<Option<ChainedSegment>>, LoaderError> {
    let starts_offset = starts_offset as usize;
    let Some(starts_available) = payload.len().checked_sub(starts_offset) else {
        return Err(err("starts_offset is out of bounds"));
    };
    if starts_available < 4 {
        return Err(err("starts_in_image header extends past the payload"));
    }
    // The starts tables must end before the imports table when it follows them.
    let starts_limit = if (imports_offset as usize) >= starts_offset
        && (imports_offset as usize) <= payload.len()
    {
        imports_offset as usize
    } else {
        payload.len()
    };
    let limit_available = starts_limit - starts_offset;

    let seg_count =
        read_u32(payload, starts_offset).ok_or_else(|| err("truncated starts_in_image"))? as usize;
    let offsets_bytes = seg_count
        .checked_mul(4)
        .and_then(|bytes| bytes.checked_add(4))
        .ok_or_else(|| err("seg_count overflow"))?;
    if offsets_bytes > limit_available {
        return Err(err(
            "starts_in_image seg_info_offset array extends past the payload",
        ));
    }

    let mut segments = Vec::new();
    for index in 0..seg_count {
        let entry_off = starts_offset + 4 + index * 4;
        let seg_info_offset =
            read_u32(payload, entry_off).ok_or_else(|| err("truncated starts_in_image"))? as usize;
        if seg_info_offset == 0 {
            segments.push(None);
            continue;
        }
        let base = starts_offset
            .checked_add(seg_info_offset)
            .ok_or_else(|| err("starts_in_segment offset overflow"))?;
        if base < starts_offset
            || base > starts_limit
            || starts_limit - base < STARTS_IN_SEGMENT_HEADER_SIZE
        {
            return Err(err("starts_in_segment lies outside the starts table"));
        }
        let bytes = &payload[base..starts_limit];
        let size = read_u32(bytes, 0).ok_or_else(|| err("truncated starts_in_segment"))?;
        let page_size = read_u16(bytes, 4).ok_or_else(|| err("truncated starts_in_segment"))?;
        let pointer_format =
            read_u16(bytes, 6).ok_or_else(|| err("truncated starts_in_segment"))?;
        let segment_offset =
            read_u64(bytes, 8).ok_or_else(|| err("truncated starts_in_segment"))?;
        let max_valid_pointer =
            read_u32(bytes, 16).ok_or_else(|| err("truncated starts_in_segment"))?;
        let page_count = read_u16(bytes, 20).ok_or_else(|| err("truncated starts_in_segment"))?;

        let size_usize = size as usize;
        if size_usize < STARTS_IN_SEGMENT_HEADER_SIZE {
            return Err(err("starts_in_segment size is smaller than its header"));
        }
        if size_usize > bytes.len() {
            return Err(err("starts_in_segment extends past the starts table"));
        }
        Format::from_raw(pointer_format)?;
        if page_size != 0x1000 && page_size != 0x4000 {
            return Err(err("page_size must be 0x1000 or 0x4000"));
        }
        let pages_bytes = usize::from(page_count) * 2;
        if STARTS_IN_SEGMENT_HEADER_SIZE + pages_bytes > size_usize {
            return Err(err("page_start array overflows starts_in_segment size"));
        }

        let struct_bytes = &bytes[..size_usize];
        let mut page_starts = Vec::with_capacity(usize::from(page_count));
        for page in 0..usize::from(page_count) {
            let start = read_u16(struct_bytes, STARTS_IN_SEGMENT_HEADER_SIZE + page * 2)
                .ok_or_else(|| err("truncated page_start array"))?;
            if start != DYLD_CHAINED_PTR_START_NONE {
                if start & DYLD_CHAINED_PTR_START_MULTI != 0 {
                    return Err(err(
                        "multi-start chains are not supported for 64-bit pointer formats",
                    ));
                }
                if usize::from(start) > usize::from(page_size) {
                    return Err(err("page_start exceeds page_size"));
                }
            }
            page_starts.push(start);
        }
        let total_u16 = (size_usize - STARTS_IN_SEGMENT_HEADER_SIZE) / 2;
        let mut chain_starts = Vec::new();
        for extra in usize::from(page_count)..total_u16 {
            let value = read_u16(struct_bytes, STARTS_IN_SEGMENT_HEADER_SIZE + extra * 2)
                .ok_or_else(|| err("truncated chain_starts array"))?;
            chain_starts.push(value);
        }

        segments.push(Some(ChainedSegment {
            size,
            page_size,
            pointer_format,
            segment_offset,
            max_valid_pointer,
            page_count,
            page_starts,
            chain_starts,
        }));
    }
    Ok(segments)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_u16(out: &mut Vec<u8>, v: u16) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn push_u32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn push_u64(out: &mut Vec<u8>, v: u64) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn set_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn set_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put_slot(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn read_slot(buf: &[u8], off: usize) -> u64 {
        u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
    }

    struct SegSpec {
        page_size: u16,
        pointer_format: u16,
        segment_offset: u64,
        max_valid_pointer: u32,
        page_starts: Vec<u16>,
        chain_starts: Vec<u16>,
    }

    impl SegSpec {
        fn new(pointer_format: u16, segment_offset: u64, page_starts: Vec<u16>) -> Self {
            Self {
                page_size: 0x4000,
                pointer_format,
                segment_offset,
                max_valid_pointer: 0,
                page_starts,
                chain_starts: Vec::new(),
            }
        }
    }

    #[derive(Clone, Copy)]
    struct ImportSpec {
        lib_ordinal: u32,
        weak_import: bool,
        name_offset: u32,
        addend: i64,
    }

    fn encode_import(format: u32, spec: &ImportSpec) -> Vec<u8> {
        let mut out = Vec::new();
        match format {
            DYLD_CHAINED_IMPORT => {
                let raw = (spec.lib_ordinal & 0xff)
                    | (u32::from(spec.weak_import) << 8)
                    | ((spec.name_offset & 0x7f_ffff) << 9);
                push_u32(&mut out, raw);
            }
            DYLD_CHAINED_IMPORT_ADDEND => {
                let raw = (spec.lib_ordinal & 0xff)
                    | (u32::from(spec.weak_import) << 8)
                    | ((spec.name_offset & 0x7f_ffff) << 9);
                push_u32(&mut out, raw);
                out.extend_from_slice(&(spec.addend as i32).to_le_bytes());
            }
            DYLD_CHAINED_IMPORT_ADDEND64 => {
                let raw = (u64::from(spec.lib_ordinal) & 0xffff)
                    | (u64::from(spec.weak_import) << 16)
                    | ((u64::from(spec.name_offset) & 0xffff_ffff) << 32);
                push_u64(&mut out, raw);
                out.extend_from_slice(&(spec.addend as u64).to_le_bytes());
            }
            _ => {
                push_u32(&mut out, spec.lib_ordinal & 0xff);
            }
        }
        out
    }

    fn build_fixups(
        import_format: u32,
        imports: &[ImportSpec],
        symbols: &[&str],
        segs: &[(usize, SegSpec)],
    ) -> Vec<u8> {
        let seg_count = segs.iter().map(|(i, _)| i + 1).max().unwrap_or(0);
        let mut offsets = vec![0u32; seg_count];
        let mut seg_blobs: Vec<Vec<u8>> = Vec::new();
        let mut next_off = 4 + 4 * seg_count;
        for (index, spec) in segs {
            offsets[*index] = next_off as u32;
            let mut blob = Vec::new();
            let size = 22 + 2 * (spec.page_starts.len() + spec.chain_starts.len());
            push_u32(&mut blob, size as u32);
            push_u16(&mut blob, spec.page_size);
            push_u16(&mut blob, spec.pointer_format);
            push_u64(&mut blob, spec.segment_offset);
            push_u32(&mut blob, spec.max_valid_pointer);
            push_u16(&mut blob, spec.page_starts.len() as u16);
            for &start in &spec.page_starts {
                push_u16(&mut blob, start);
            }
            for &start in &spec.chain_starts {
                push_u16(&mut blob, start);
            }
            assert_eq!(blob.len(), size);
            next_off += blob.len();
            seg_blobs.push(blob);
        }
        let mut starts = Vec::new();
        push_u32(&mut starts, seg_count as u32);
        for offset in &offsets {
            push_u32(&mut starts, *offset);
        }
        for blob in &seg_blobs {
            starts.extend_from_slice(blob);
        }

        let mut symbols_blob = Vec::new();
        for symbol in symbols {
            symbols_blob.extend_from_slice(symbol.as_bytes());
            symbols_blob.push(0);
        }
        let mut imports_blob = Vec::new();
        for import in imports {
            imports_blob.extend_from_slice(&encode_import(import_format, import));
        }

        let starts_offset = 28u32;
        let imports_offset = starts_offset + starts.len() as u32;
        let symbols_offset = imports_offset + imports_blob.len() as u32;
        let mut out = Vec::new();
        push_u32(&mut out, 0);
        push_u32(&mut out, starts_offset);
        push_u32(&mut out, imports_offset);
        push_u32(&mut out, symbols_offset);
        push_u32(&mut out, imports.len() as u32);
        push_u32(&mut out, import_format);
        push_u32(&mut out, 0);
        out.extend_from_slice(&starts);
        out.extend_from_slice(&imports_blob);
        out.extend_from_slice(&symbols_blob);
        out
    }

    // Raw pointer encoders mirroring dyld_chained_ptr_* bitfields.

    fn arm64e_rebase(target: u64, high8: u8, next: u16) -> u64 {
        (target & 0x7ff_ffff_ffff) | (u64::from(high8) << 43) | (u64::from(next & 0x7ff) << 51)
    }

    fn arm64e_bind(ordinal: u16, addend: i64, next: u16) -> u64 {
        let addend = (addend as u64) & 0x7ffff;
        u64::from(ordinal) | (addend << 32) | (u64::from(next & 0x7ff) << 51) | (1u64 << 62)
    }

    fn arm64e_auth_rebase(target: u32, diversity: u16, addr_div: bool, key: u8, next: u16) -> u64 {
        u64::from(target)
            | (u64::from(diversity) << 32)
            | (u64::from(addr_div) << 48)
            | (u64::from(key & 3) << 49)
            | (u64::from(next & 0x7ff) << 51)
            | (1u64 << 63)
    }

    fn arm64e_auth_bind(ordinal: u16, diversity: u16, addr_div: bool, key: u8, next: u16) -> u64 {
        u64::from(ordinal)
            | (u64::from(diversity) << 32)
            | (u64::from(addr_div) << 48)
            | (u64::from(key & 3) << 49)
            | (u64::from(next & 0x7ff) << 51)
            | (1u64 << 62)
            | (1u64 << 63)
    }

    fn arm64e_bind24(ordinal: u32, addend: i64, next: u16) -> u64 {
        (u64::from(ordinal) & 0x00ff_ffff)
            | (((addend as u64) & 0x7ffff) << 32)
            | (u64::from(next & 0x7ff) << 51)
            | (1u64 << 62)
    }

    fn arm64e_auth_bind24(ordinal: u32, diversity: u16, addr_div: bool, key: u8, next: u16) -> u64 {
        (u64::from(ordinal) & 0x00ff_ffff)
            | (u64::from(diversity) << 32)
            | (u64::from(addr_div) << 48)
            | (u64::from(key & 3) << 49)
            | (u64::from(next & 0x7ff) << 51)
            | (1u64 << 62)
            | (1u64 << 63)
    }

    fn ptr64_rebase(target: u64, high8: u8, next: u16) -> u64 {
        (target & 0x0000_000f_ffff_ffff)
            | (u64::from(high8) << 36)
            | (u64::from(next & 0xfff) << 51)
    }

    fn ptr64_bind(ordinal: u32, addend: u8, next: u16) -> u64 {
        u64::from(ordinal & 0x00ff_ffff)
            | (u64::from(addend) << 24)
            | (u64::from(next & 0xfff) << 51)
            | (1u64 << 63)
    }

    fn shared_rebase(runtime_offset: u64, high8: u8, next: u16) -> u64 {
        (runtime_offset & 0x3_ffff_ffff)
            | (u64::from(high8) << 34)
            | (u64::from(next & 0x7ff) << 52)
    }

    fn shared_auth_rebase(
        runtime_offset: u64,
        diversity: u16,
        addr_div: bool,
        key_is_data: bool,
        next: u16,
    ) -> u64 {
        (runtime_offset & 0x3_ffff_ffff)
            | (u64::from(diversity) << 34)
            | (u64::from(addr_div) << 50)
            | (u64::from(key_is_data) << 51)
            | (u64::from(next & 0x7ff) << 52)
            | (1u64 << 63)
    }

    fn collect(
        fixups: &ChainedFixups,
        seg_index: usize,
        bytes: &[u8],
        preferred: u64,
    ) -> Vec<ChainedFixup> {
        fixups
            .walk_segment(seg_index, bytes, preferred)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    #[test]
    fn arm64e_userland_iterates_and_applies_chain() {
        let symbols = ["_sym0", "_sym1"];
        let imports = [
            ImportSpec {
                lib_ordinal: 1,
                weak_import: true,
                name_offset: 0,
                addend: 16,
            },
            ImportSpec {
                lib_ordinal: 0xF1,
                weak_import: false,
                name_offset: 6,
                addend: 0,
            },
        ];
        let spec = SegSpec::new(DYLD_CHAINED_PTR_ARM64E_USERLAND, 0x4000, vec![0x10]);
        let payload = build_fixups(DYLD_CHAINED_IMPORT_ADDEND, &imports, &symbols, &[(1, spec)]);
        let fixups = ChainedFixups::parse(&payload).unwrap();
        assert_eq!(fixups.seg_count(), 2);
        assert!(fixups.segment(0).is_none());
        assert!(fixups.segment(3).is_none());
        let seg = fixups.segment(1).unwrap();
        assert_eq!(seg.page_size, 0x4000);
        assert_eq!(seg.pointer_format, DYLD_CHAINED_PTR_ARM64E_USERLAND);
        assert_eq!(seg.segment_offset, 0x4000);
        assert_eq!(seg.page_count, 1);
        assert_eq!(seg.page_starts, vec![0x10]);

        assert_eq!(fixups.imports.len(), 2);
        assert_eq!(fixups.imports[0].name, "_sym0");
        assert_eq!(fixups.imports[0].lib_ordinal, 1);
        assert!(fixups.imports[0].weak_import);
        assert_eq!(fixups.imports[0].addend, 16);
        assert_eq!(fixups.imports[1].name, "_sym1");
        assert_eq!(fixups.imports[1].lib_ordinal, -15);
        assert!(!fixups.imports[1].weak_import);
        assert_eq!(fixups.imports[1].addend, 0);

        let mut bytes = vec![0u8; 0x4000];
        put_slot(&mut bytes, 0x10, arm64e_rebase(0x1000, 0xAB, 2)); // next = 2 * 8 -> 0x20
        put_slot(&mut bytes, 0x20, arm64e_auth_bind(1, 0x1234, true, 2, 1)); // next -> 0x28
        put_slot(&mut bytes, 0x28, arm64e_bind(0, -5, 0));

        assert_eq!(
            fixups.chain_starts(1).unwrap(),
            vec![ChainStart {
                page_index: 0,
                offset: 0x10,
            }]
        );
        assert!(fixups.chain_starts(0).unwrap().is_empty());

        let entries = collect(&fixups, 1, &bytes, 0x1_0000_0000);
        assert_eq!(
            entries,
            vec![
                ChainedFixup {
                    offset: 0x10,
                    next_offset: 16,
                    auth: None,
                    kind: FixupKind::Rebase {
                        target_vm_offset: 0xAB00_0000_0000_1000,
                    },
                },
                ChainedFixup {
                    offset: 0x20,
                    next_offset: 8,
                    auth: Some(PointerAuth {
                        diversity: 0x1234,
                        addr_div: true,
                        key: 2,
                    }),
                    kind: FixupKind::Bind {
                        ordinal: 1,
                        addend: 0,
                    },
                },
                ChainedFixup {
                    offset: 0x28,
                    next_offset: 0,
                    auth: None,
                    kind: FixupKind::Bind {
                        ordinal: 0,
                        addend: -5,
                    },
                },
            ]
        );
        // Segments without fixups yield an empty iterator.
        assert!(fixups.walk_segment(0, &bytes, 0).unwrap().next().is_none());

        let runtime_base = 0x2_0000_0000u64;
        let original = bytes.clone();
        fixups
            .apply_segment(1, &mut bytes, 0x1_0000_0000, runtime_base, |import| {
                Some(if import.name == "_sym0" {
                    0xAAAA_0000
                } else {
                    0xBBBB_0000
                })
            })
            .unwrap();
        assert_eq!(
            read_slot(&bytes, 0x10),
            runtime_base.wrapping_add(0xAB00_0000_0000_1000)
        );
        // Authenticated bind: no PAC bits, no embedded addend, import addend 0.
        assert_eq!(read_slot(&bytes, 0x20), 0xBBBB_0000);
        // Plain bind: symbol + import addend (16) + embedded addend (-5).
        assert_eq!(
            read_slot(&bytes, 0x28),
            0xAAAA_0000u64.wrapping_add(16).wrapping_add((-5i64) as u64)
        );

        // An unresolved bind reports the symbol.
        let mut retry = original.clone();
        let unresolved = fixups
            .apply_segment(1, &mut retry, 0x1_0000_0000, runtime_base, |import| {
                (import.name == "_sym0").then_some(0xAAAA_0000)
            })
            .unwrap_err();
        assert_eq!(
            unresolved,
            LoaderError::UnresolvedBind {
                ordinal: 1,
                name: "_sym1".to_owned(),
            }
        );
    }

    #[test]
    fn decodes_ptr64_vmaddr_and_offset_formats() {
        // DYLD_CHAINED_PTR_64_OFFSET (6): offsets, 4-byte stride.
        let spec = SegSpec::new(DYLD_CHAINED_PTR_64_OFFSET, 0x4000, vec![0x8]);
        let payload = build_fixups(DYLD_CHAINED_IMPORT, &[], &[], &[(0, spec)]);
        let fixups = ChainedFixups::parse(&payload).unwrap();
        let mut bytes = vec![0u8; 0x100];
        // 4-byte stride units: next = 2 places the following pointer at 0x10.
        put_slot(&mut bytes, 0x8, ptr64_rebase(0x3000, 0, 2));
        put_slot(&mut bytes, 0x10, ptr64_bind(3, 200, 0));
        let entries = collect(&fixups, 0, &bytes, 0x1_0000_0000);
        assert_eq!(
            entries,
            vec![
                ChainedFixup {
                    offset: 0x8,
                    next_offset: 8,
                    auth: None,
                    kind: FixupKind::Rebase {
                        target_vm_offset: 0x3000,
                    },
                },
                ChainedFixup {
                    offset: 0x10,
                    next_offset: 0,
                    auth: None,
                    kind: FixupKind::Bind {
                        ordinal: 3,
                        addend: 200,
                    },
                },
            ]
        );

        // DYLD_CHAINED_PTR_64 (2): unauth rebase targets are vmaddrs.
        let preferred = 0x1_0000_0000u64;
        let spec = SegSpec::new(DYLD_CHAINED_PTR_64, 0x4000, vec![0x0]);
        let payload = build_fixups(DYLD_CHAINED_IMPORT, &[], &[], &[(0, spec)]);
        let fixups = ChainedFixups::parse(&payload).unwrap();
        let mut bytes = vec![0u8; 0x40];
        put_slot(&mut bytes, 0x0, ptr64_rebase(preferred + 0x2000, 0x12, 0));
        let entries = collect(&fixups, 0, &bytes, preferred);
        assert_eq!(
            entries,
            vec![ChainedFixup {
                offset: 0,
                next_offset: 0,
                auth: None,
                kind: FixupKind::Rebase {
                    target_vm_offset: 0x1200_0000_0000_2000,
                },
            }]
        );
    }

    #[test]
    fn decodes_arm64e_legacy_and_userland24_formats() {
        // DYLD_CHAINED_PTR_ARM64E (1): vmaddr-based unauth rebases, 8-byte stride.
        let preferred = 0x1_0000_0000u64;
        let spec = SegSpec::new(DYLD_CHAINED_PTR_ARM64E, 0x4000, vec![0]);
        let payload = build_fixups(DYLD_CHAINED_IMPORT, &[], &[], &[(0, spec)]);
        let fixups = ChainedFixups::parse(&payload).unwrap();
        let mut bytes = vec![0u8; 0x40];
        put_slot(&mut bytes, 0, arm64e_rebase(preferred + 0x4000, 0, 1));
        put_slot(&mut bytes, 8, arm64e_bind(7, 0x3ffff, 0));
        let entries = collect(&fixups, 0, &bytes, preferred);
        assert_eq!(
            entries,
            vec![
                ChainedFixup {
                    offset: 0,
                    next_offset: 8,
                    auth: None,
                    kind: FixupKind::Rebase {
                        target_vm_offset: 0x4000,
                    },
                },
                ChainedFixup {
                    offset: 8,
                    next_offset: 0,
                    auth: None,
                    kind: FixupKind::Bind {
                        ordinal: 7,
                        addend: 0x3ffff,
                    },
                },
            ]
        );

        // DYLD_CHAINED_PTR_ARM64E_USERLAND24 (12): 24-bit bind ordinals.
        let spec = SegSpec::new(DYLD_CHAINED_PTR_ARM64E_USERLAND24, 0x4000, vec![0]);
        let payload = build_fixups(DYLD_CHAINED_IMPORT, &[], &[], &[(0, spec)]);
        let fixups = ChainedFixups::parse(&payload).unwrap();
        let mut bytes = vec![0u8; 0x40];
        put_slot(&mut bytes, 0, arm64e_bind24(0x12_3456, -0x100, 1));
        put_slot(
            &mut bytes,
            8,
            arm64e_auth_bind24(0xab_cdef, 0x4321, false, 1, 0),
        );
        let entries = collect(&fixups, 0, &bytes, preferred);
        assert_eq!(
            entries,
            vec![
                ChainedFixup {
                    offset: 0,
                    next_offset: 8,
                    auth: None,
                    kind: FixupKind::Bind {
                        ordinal: 0x12_3456,
                        addend: -0x100,
                    },
                },
                ChainedFixup {
                    offset: 8,
                    next_offset: 0,
                    auth: Some(PointerAuth {
                        diversity: 0x4321,
                        addr_div: false,
                        key: 1,
                    }),
                    kind: FixupKind::Bind {
                        ordinal: 0xab_cdef,
                        addend: 0,
                    },
                },
            ]
        );
    }

    #[test]
    fn decodes_authenticated_rebase_and_shared_cache_formats() {
        // Authenticated rebase in an arm64e userland image: target is a 32-bit
        // vm offset regardless of the format's unauth rebase encoding.
        let spec = SegSpec::new(DYLD_CHAINED_PTR_ARM64E_USERLAND, 0x4000, vec![0]);
        let payload = build_fixups(DYLD_CHAINED_IMPORT, &[], &[], &[(0, spec)]);
        let fixups = ChainedFixups::parse(&payload).unwrap();
        let mut bytes = vec![0u8; 0x20];
        put_slot(
            &mut bytes,
            0,
            arm64e_auth_rebase(0x2000, 0xBEEF, true, 3, 0),
        );
        let entries = collect(&fixups, 0, &bytes, 0);
        assert_eq!(
            entries,
            vec![ChainedFixup {
                offset: 0,
                next_offset: 0,
                auth: Some(PointerAuth {
                    diversity: 0xBEEF,
                    addr_div: true,
                    key: 3,
                }),
                kind: FixupKind::Rebase {
                    target_vm_offset: 0x2000,
                },
            }]
        );

        // DYLD_CHAINED_PTR_ARM64E_SHARED_CACHE (13).
        let spec = SegSpec::new(DYLD_CHAINED_PTR_ARM64E_SHARED_CACHE, 0x4000, vec![0]);
        let payload = build_fixups(DYLD_CHAINED_IMPORT, &[], &[], &[(0, spec)]);
        let fixups = ChainedFixups::parse(&payload).unwrap();
        let mut bytes = vec![0u8; 0x20];
        put_slot(&mut bytes, 0, shared_rebase(0x1234_5678, 0x5A, 1));
        put_slot(
            &mut bytes,
            8,
            shared_auth_rebase(0x2000, 0xABCD, true, true, 0),
        );
        let entries = collect(&fixups, 0, &bytes, 0);
        assert_eq!(
            entries,
            vec![
                ChainedFixup {
                    offset: 0,
                    next_offset: 8,
                    auth: None,
                    kind: FixupKind::Rebase {
                        target_vm_offset: 0x5A00_0000_1234_5678,
                    },
                },
                ChainedFixup {
                    offset: 8,
                    next_offset: 0,
                    auth: Some(PointerAuth {
                        diversity: 0xABCD,
                        addr_div: true,
                        key: 2,
                    }),
                    kind: FixupKind::Rebase {
                        target_vm_offset: 0x2000,
                    },
                },
            ]
        );
    }

    #[test]
    fn parses_all_import_formats_and_lib_ordinals() {
        // DYLD_CHAINED_IMPORT (1): no addend.
        let imports = [
            ImportSpec {
                lib_ordinal: 0xF1,
                weak_import: true,
                name_offset: 0,
                addend: 0,
            },
            ImportSpec {
                lib_ordinal: 0xF0,
                weak_import: false,
                name_offset: 3,
                addend: 0,
            },
        ];
        let payload = build_fixups(DYLD_CHAINED_IMPORT, &imports, &["_a", "_b"], &[]);
        let fixups = ChainedFixups::parse(&payload).unwrap();
        assert!(fixups.segments.is_empty());
        assert_eq!(fixups.imports.len(), 2);
        assert_eq!(fixups.imports[0].name, "_a");
        assert_eq!(fixups.imports[0].lib_ordinal, -15);
        assert!(fixups.imports[0].weak_import);
        assert_eq!(fixups.imports[0].addend, 0);
        assert_eq!(fixups.imports[1].name, "_b");
        assert_eq!(fixups.imports[1].lib_ordinal, 240);
        assert!(!fixups.imports[1].weak_import);

        // DYLD_CHAINED_IMPORT_ADDEND (2): 32-bit addend, signed lib ordinal.
        let imports = [ImportSpec {
            lib_ordinal: 0xFF,
            weak_import: true,
            name_offset: 0,
            addend: -123_456,
        }];
        let payload = build_fixups(DYLD_CHAINED_IMPORT_ADDEND, &imports, &["_c"], &[]);
        let fixups = ChainedFixups::parse(&payload).unwrap();
        assert_eq!(fixups.imports[0].lib_ordinal, -1);
        assert!(fixups.imports[0].weak_import);
        assert_eq!(fixups.imports[0].addend, -123_456);
        assert_eq!(fixups.imports[0].name, "_c");

        // DYLD_CHAINED_IMPORT_ADDEND64 (3): 16-bit lib ordinal, 64-bit addend.
        let imports = [ImportSpec {
            lib_ordinal: 0xFFF1,
            weak_import: true,
            name_offset: 0,
            addend: 0x1_0000_0005,
        }];
        let payload = build_fixups(DYLD_CHAINED_IMPORT_ADDEND64, &imports, &["_d"], &[]);
        let fixups = ChainedFixups::parse(&payload).unwrap();
        assert_eq!(fixups.imports[0].lib_ordinal, -15);
        assert!(fixups.imports[0].weak_import);
        assert_eq!(fixups.imports[0].addend, 0x1_0000_0005);
        assert_eq!(fixups.imports[0].name, "_d");
    }

    #[test]
    fn rejects_malformed_headers_and_imports() {
        assert!(matches!(
            ChainedFixups::parse(&[]).unwrap_err(),
            LoaderError::InvalidChainedFixups(_)
        ));
        // All-zero 28-byte header hits the unknown imports format.
        assert_eq!(
            ChainedFixups::parse(&[0u8; 28]).unwrap_err(),
            LoaderError::UnsupportedImportsFormat(0)
        );

        let base = build_fixups(
            DYLD_CHAINED_IMPORT,
            &[ImportSpec {
                lib_ordinal: 1,
                weak_import: false,
                name_offset: 0,
                addend: 0,
            }],
            &["_s"],
            &[(
                0,
                SegSpec::new(DYLD_CHAINED_PTR_ARM64E_USERLAND, 0, vec![0x10]),
            )],
        );
        assert!(ChainedFixups::parse(&base).is_ok());

        let mut p = base.clone();
        set_u32(&mut p, 0, 1);
        assert_eq!(
            ChainedFixups::parse(&p).unwrap_err(),
            LoaderError::InvalidChainedFixups("unsupported fixups_version")
        );

        let mut p = base.clone();
        set_u32(&mut p, 24, 1);
        assert_eq!(
            ChainedFixups::parse(&p).unwrap_err(),
            LoaderError::UnsupportedSymbolsFormat(1)
        );

        let mut p = base.clone();
        set_u32(&mut p, 20, 9);
        assert_eq!(
            ChainedFixups::parse(&p).unwrap_err(),
            LoaderError::UnsupportedImportsFormat(9)
        );

        let symbols_offset = read_u32(&base, 12).unwrap();
        let mut p = base.clone();
        set_u32(&mut p, 12, 0xffff);
        assert_eq!(
            ChainedFixups::parse(&p).unwrap_err(),
            LoaderError::InvalidChainedFixups("symbols_offset is out of bounds")
        );

        // Imports table overlapping the symbol strings.
        let mut p = base.clone();
        set_u32(&mut p, 12, symbols_offset - 1);
        assert_eq!(
            ChainedFixups::parse(&p).unwrap_err(),
            LoaderError::InvalidChainedFixups("imports table overlaps the symbol strings")
        );

        // name_offset past the symbol strings.
        let bad_name = build_fixups(
            DYLD_CHAINED_IMPORT,
            &[ImportSpec {
                lib_ordinal: 1,
                weak_import: false,
                name_offset: 10,
                addend: 0,
            }],
            &["_s"],
            &[],
        );
        assert_eq!(
            ChainedFixups::parse(&bad_name).unwrap_err(),
            LoaderError::InvalidChainedFixups("import name_offset is out of bounds")
        );

        // Symbol name without a terminating NUL.
        let mut unterminated = build_fixups(
            DYLD_CHAINED_IMPORT,
            &[ImportSpec {
                lib_ordinal: 1,
                weak_import: false,
                name_offset: 0,
                addend: 0,
            }],
            &["_ab"],
            &[],
        );
        unterminated.pop();
        assert_eq!(
            ChainedFixups::parse(&unterminated).unwrap_err(),
            LoaderError::InvalidChainedFixups("import symbol name is not NUL-terminated")
        );
    }

    #[test]
    fn rejects_malformed_starts_tables() {
        let base = build_fixups(
            DYLD_CHAINED_IMPORT,
            &[],
            &[],
            &[(
                0,
                SegSpec::new(DYLD_CHAINED_PTR_ARM64E_USERLAND, 0, vec![0x10]),
            )],
        );
        let starts_offset = read_u32(&base, 4).unwrap() as usize;
        let seg_rel = read_u32(&base, starts_offset + 4).unwrap() as usize;
        let seg_off = starts_offset + seg_rel;

        let mut p = base.clone();
        set_u16(&mut p, seg_off + 6, DYLD_CHAINED_PTR_64_KERNEL_CACHE);
        assert_eq!(
            ChainedFixups::parse(&p).unwrap_err(),
            LoaderError::UnsupportedPointerFormat(DYLD_CHAINED_PTR_64_KERNEL_CACHE)
        );

        let mut p = base.clone();
        set_u16(&mut p, seg_off + 6, DYLD_CHAINED_PTR_32);
        assert_eq!(
            ChainedFixups::parse(&p).unwrap_err(),
            LoaderError::UnsupportedPointerFormat(DYLD_CHAINED_PTR_32)
        );

        let mut p = base.clone();
        set_u16(&mut p, seg_off + 4, 0x2000);
        assert_eq!(
            ChainedFixups::parse(&p).unwrap_err(),
            LoaderError::InvalidChainedFixups("page_size must be 0x1000 or 0x4000")
        );

        let mut p = base.clone();
        set_u16(&mut p, seg_off + 22, 0x8000);
        assert_eq!(
            ChainedFixups::parse(&p).unwrap_err(),
            LoaderError::InvalidChainedFixups(
                "multi-start chains are not supported for 64-bit pointer formats"
            )
        );

        let mut p = base.clone();
        set_u16(&mut p, seg_off + 22, 0x5000);
        assert_eq!(
            ChainedFixups::parse(&p).unwrap_err(),
            LoaderError::InvalidChainedFixups("page_start exceeds page_size")
        );

        let mut p = base.clone();
        set_u32(&mut p, starts_offset + 4, 0xffff);
        assert_eq!(
            ChainedFixups::parse(&p).unwrap_err(),
            LoaderError::InvalidChainedFixups("starts_in_segment lies outside the starts table")
        );

        let mut p = base.clone();
        set_u32(&mut p, starts_offset, 100);
        assert_eq!(
            ChainedFixups::parse(&p).unwrap_err(),
            LoaderError::InvalidChainedFixups(
                "starts_in_image seg_info_offset array extends past the payload"
            )
        );

        let mut p = base.clone();
        set_u32(&mut p, seg_off, 8);
        assert_eq!(
            ChainedFixups::parse(&p).unwrap_err(),
            LoaderError::InvalidChainedFixups("starts_in_segment size is smaller than its header")
        );

        let mut p = base.clone();
        set_u32(&mut p, 4, 0xffff);
        assert_eq!(
            ChainedFixups::parse(&p).unwrap_err(),
            LoaderError::InvalidChainedFixups("starts_offset is out of bounds")
        );
    }

    #[test]
    fn walk_and_apply_report_out_of_bounds_and_bad_ordinals() {
        let spec = SegSpec::new(DYLD_CHAINED_PTR_ARM64E_USERLAND, 0x4000, vec![0x3ff8]);
        let payload = build_fixups(DYLD_CHAINED_IMPORT, &[], &[], &[(0, spec)]);
        let fixups = ChainedFixups::parse(&payload).unwrap();

        // Chain start exists, but the supplied segment bytes are too short.
        let short = vec![0u8; 0x10];
        assert_eq!(
            fixups.walk_segment(0, &short, 0).unwrap_err(),
            LoaderError::InvalidChainedFixups("chain start lies outside the segment")
        );

        // First entry is inside the segment, its `next` pointer is not.
        let mut bytes = vec![0u8; 0x4000];
        put_slot(&mut bytes, 0x3ff8, arm64e_rebase(0, 0, 1));
        let mut iter = fixups.walk_segment(0, &bytes, 0).unwrap();
        let first = iter.next().unwrap().unwrap();
        assert_eq!(first.offset, 0x3ff8);
        assert_eq!(first.next_offset, 8);
        assert_eq!(
            iter.next().unwrap().unwrap_err(),
            LoaderError::InvalidChainedFixups("fixup pointer lies outside the segment")
        );
        assert!(iter.next().is_none());

        // Bind ordinal beyond the (empty) imports table.
        let spec = SegSpec::new(DYLD_CHAINED_PTR_ARM64E_USERLAND, 0x4000, vec![0]);
        let payload = build_fixups(DYLD_CHAINED_IMPORT, &[], &[], &[(0, spec)]);
        let fixups = ChainedFixups::parse(&payload).unwrap();
        let mut bytes = vec![0u8; 0x40];
        put_slot(&mut bytes, 0, arm64e_bind(5, 0, 0));
        assert_eq!(
            fixups
                .apply_segment(0, &mut bytes, 0, 0, |_| Some(0))
                .unwrap_err(),
            LoaderError::InvalidChainedFixups("bind ordinal is outside the imports table")
        );
    }
}
