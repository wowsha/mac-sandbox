//! Mach-O 64 image parser.
//!
//! M1 understands the pieces needed to load a static arm64 executable:
//! the 64-bit header, `LC_SEGMENT_64`, and `LC_MAIN`. Code signature, dyld
//! info, chained fixups and the rest come with M2.

use std::fmt;

pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;
pub const MH_EXECUTE: u32 = 2;

pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_MAIN: u32 = 0x8000_0028;

const HEADER_SIZE: usize = 32;

/// One `LC_SEGMENT_64` segment.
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
}

/// A parsed Mach-O executable.
#[derive(Debug, Clone)]
pub struct MachO {
    pub data: Vec<u8>,
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: u32,
    pub flags: u32,
    pub segments: Vec<Segment>,
    /// Guest virtual address of the entry point.
    pub entry: u64,
    /// File offset of the entry point from `LC_MAIN`.
    pub entry_offset: u64,
}

impl MachO {
    /// Parses a Mach-O image from `data`.
    pub fn parse(data: Vec<u8>) -> Result<Self, LoaderError> {
        if data.len() < HEADER_SIZE {
            return Err(LoaderError::TooSmall);
        }
        let u32_at = |off: usize| -> u32 {
            u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
        };
        let u64_at = |off: usize| -> u64 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[off..off + 8]);
            u64::from_le_bytes(b)
        };

        let magic = u32_at(0);
        if magic != MH_MAGIC_64 {
            return Err(LoaderError::BadMagic(magic));
        }
        let cputype = u32_at(4);
        if cputype != CPU_TYPE_ARM64 {
            return Err(LoaderError::UnsupportedCpu(cputype));
        }
        let cpusubtype = u32_at(8);
        let filetype = u32_at(12);
        if filetype != MH_EXECUTE {
            return Err(LoaderError::UnsupportedFileType(filetype));
        }
        let ncmds = u32_at(16);
        let sizeofcmds = u32_at(20);
        let flags = u32_at(24);

        let cmds_end = HEADER_SIZE
            .checked_add(sizeofcmds as usize)
            .ok_or(LoaderError::Truncated("load commands"))?;
        if cmds_end > data.len() {
            return Err(LoaderError::Truncated("load commands"));
        }

        let mut segments = Vec::new();
        let mut entry_offset: Option<u64> = None;
        let mut off = HEADER_SIZE;

        for index in 0..ncmds {
            if off + 8 > cmds_end {
                return Err(LoaderError::BadLoadCommand {
                    index: index as usize,
                    reason: "command header past sizeofcmds",
                });
            }
            let cmd = u32_at(off);
            let cmdsize = u32_at(off + 4) as usize;
            if cmdsize < 8 || off + cmdsize > cmds_end {
                return Err(LoaderError::BadLoadCommand {
                    index: index as usize,
                    reason: "invalid cmdsize",
                });
            }

            match cmd {
                LC_SEGMENT_64 => {
                    if cmdsize < 72 {
                        return Err(LoaderError::BadLoadCommand {
                            index: index as usize,
                            reason: "LC_SEGMENT_64 shorter than 72 bytes",
                        });
                    }
                    let name = cstr16(&data[off + 8..off + 24]);
                    let vmaddr = u64_at(off + 24);
                    let vmsize = u64_at(off + 32);
                    let fileoff = u64_at(off + 40);
                    let filesize = u64_at(48 + off);
                    let maxprot = u32_at(off + 56);
                    let initprot = u32_at(off + 60);
                    let nsects = u32_at(off + 64);
                    let seg_flags = u32_at(off + 68);

                    let sections_bytes =
                        (nsects as usize)
                            .checked_mul(80)
                            .ok_or(LoaderError::BadLoadCommand {
                                index: index as usize,
                                reason: "section count overflow",
                            })?;
                    if cmdsize < 72 + sections_bytes {
                        return Err(LoaderError::BadLoadCommand {
                            index: index as usize,
                            reason: "sections past cmdsize",
                        });
                    }
                    if fileoff > data.len() as u64 {
                        return Err(LoaderError::SegmentOutOfBounds {
                            index: index as usize,
                        });
                    }
                    if filesize > 0 {
                        let end = fileoff.checked_add(filesize).ok_or(
                            LoaderError::SegmentOutOfBounds {
                                index: index as usize,
                            },
                        )?;
                        if end > data.len() as u64 {
                            return Err(LoaderError::SegmentOutOfBounds {
                                index: index as usize,
                            });
                        }
                        if filesize > vmsize {
                            return Err(LoaderError::BadLoadCommand {
                                index: index as usize,
                                reason: "filesize exceeds vmsize",
                            });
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
                    });
                }
                LC_MAIN => {
                    if cmdsize < 24 {
                        return Err(LoaderError::BadLoadCommand {
                            index: index as usize,
                            reason: "LC_MAIN shorter than 24 bytes",
                        });
                    }
                    entry_offset = Some(u64_at(off + 8));
                }
                _ => {
                    // Unknown commands are skipped for M1.
                }
            }

            off += cmdsize;
        }

        let entry_offset = entry_offset.ok_or(LoaderError::MissingEntry)?;
        if !entry_offset.is_multiple_of(4) {
            return Err(LoaderError::EntryOutsideSegments(entry_offset));
        }
        let mut entry = None;
        for seg in &segments {
            if entry_offset >= seg.fileoff
                && entry_offset < seg.fileoff.saturating_add(seg.filesize)
            {
                let delta = entry_offset - seg.fileoff;
                if delta >= seg.vmsize {
                    return Err(LoaderError::EntryOutsideSegments(entry_offset));
                }
                let Some(addr) = seg.vmaddr.checked_add(delta) else {
                    return Err(LoaderError::EntryOutsideSegments(entry_offset));
                };
                entry = Some(addr);
                break;
            }
        }
        let entry = entry.ok_or(LoaderError::EntryOutsideSegments(entry_offset))?;

        Ok(Self {
            data,
            cputype,
            cpusubtype,
            filetype,
            flags,
            segments,
            entry,
            entry_offset,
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
}

fn cstr16(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Why a Mach-O image could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoaderError {
    TooSmall,
    BadMagic(u32),
    UnsupportedCpu(u32),
    UnsupportedFileType(u32),
    Truncated(&'static str),
    BadLoadCommand { index: usize, reason: &'static str },
    SegmentOutOfBounds { index: usize },
    MissingEntry,
    EntryOutsideSegments(u64),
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
        }
    }
}

impl std::error::Error for LoaderError {}

#[cfg(test)]
mod tests {
    use super::*;
    use macsandbox_fixture::hello_macho;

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
    }

    #[test]
    fn rejects_bad_magic() {
        assert_eq!(
            MachO::parse(vec![0u8; 64]).unwrap_err(),
            LoaderError::BadMagic(0)
        );
    }
}
