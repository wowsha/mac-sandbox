//! `LC_SYMTAB` decoding: `nlist_64` entries and their string table.

use crate::util::read_u32;
use crate::{LoaderError, SymtabCommand};

/// Mask for the debugging-entry bits of `nlist.n_type`.
pub const N_STAB: u8 = 0xe0;
/// Mask for the private-external bit of `nlist.n_type`.
pub const N_PEXT: u8 = 0x10;
/// Mask for the type bits of `nlist.n_type`.
pub const N_TYPE: u8 = 0x0e;
/// Mask for the external bit of `nlist.n_type`.
pub const N_EXT: u8 = 0x01;

pub const N_UNDF: u8 = 0x0;
pub const N_ABS: u8 = 0x2;
pub const N_INDR: u8 = 0xa;
pub const N_PBUD: u8 = 0xc;
pub const N_SECT: u8 = 0xe;

/// Size of one `nlist_64` entry in bytes.
pub const NLIST_64_SIZE: usize = 16;

/// One `nlist_64` symbol table entry with its resolved name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub n_type: u8,
    pub n_sect: u8,
    pub n_desc: u16,
    pub n_value: u64,
}

impl Symbol {
    /// True for debugging (stab) entries, which are not real symbols.
    pub fn is_debug(&self) -> bool {
        self.n_type & N_STAB != 0
    }

    /// True if the `N_EXT` (external) bit is set.
    pub fn is_external(&self) -> bool {
        self.n_type & N_EXT != 0
    }

    /// True if the `N_PEXT` (private external) bit is set.
    pub fn is_private_external(&self) -> bool {
        self.n_type & N_PEXT != 0
    }

    /// The `N_TYPE` bits of `n_type`.
    pub fn kind(&self) -> u8 {
        self.n_type & N_TYPE
    }

    /// True for non-debug undefined symbols (`N_UNDF`).
    pub fn is_undefined(&self) -> bool {
        !self.is_debug() && self.kind() == N_UNDF
    }

    /// True for non-debug symbols defined in a section, absolute, or indirect.
    pub fn is_defined(&self) -> bool {
        !self.is_debug() && matches!(self.kind(), N_SECT | N_ABS | N_INDR)
    }
}

/// Parses the symbol table and string table described by `symtab` out of `data`.
pub fn parse_symbols(data: &[u8], symtab: &SymtabCommand) -> Result<Vec<Symbol>, LoaderError> {
    let sym_bytes = u64::from(symtab.nsyms) * NLIST_64_SIZE as u64;
    if sym_bytes > 0 {
        let end = u64::from(symtab.symoff)
            .checked_add(sym_bytes)
            .ok_or(LoaderError::InvalidSymtab("symbol table range overflow"))?;
        if end > data.len() as u64 {
            return Err(LoaderError::DataOutOfBounds {
                what: "symbol table",
                offset: u64::from(symtab.symoff),
                size: sym_bytes,
            });
        }
    }

    let strtab: &[u8] = if symtab.strsize == 0 {
        &[]
    } else {
        let end = u64::from(symtab.stroff)
            .checked_add(u64::from(symtab.strsize))
            .ok_or(LoaderError::InvalidSymtab("string table range overflow"))?;
        if end > data.len() as u64 {
            return Err(LoaderError::DataOutOfBounds {
                what: "string table",
                offset: u64::from(symtab.stroff),
                size: u64::from(symtab.strsize),
            });
        }
        &data[symtab.stroff as usize..end as usize]
    };

    // nsyms is bounded by the symbol table bounds check above.
    let mut symbols = Vec::new();
    for index in 0..symtab.nsyms {
        let base = symtab.symoff as usize + index as usize * NLIST_64_SIZE;
        let n_strx =
            read_u32(data, base).ok_or(LoaderError::InvalidSymtab("truncated nlist_64 entry"))?;
        let n_type = *data
            .get(base + 4)
            .ok_or(LoaderError::InvalidSymtab("truncated nlist_64 entry"))?;
        let n_sect = *data
            .get(base + 5)
            .ok_or(LoaderError::InvalidSymtab("truncated nlist_64 entry"))?;
        let n_desc = u16::from_le_bytes([
            *data
                .get(base + 6)
                .ok_or(LoaderError::InvalidSymtab("truncated nlist_64 entry"))?,
            *data
                .get(base + 7)
                .ok_or(LoaderError::InvalidSymtab("truncated nlist_64 entry"))?,
        ]);
        let n_value = crate::util::read_u64(data, base + 8)
            .ok_or(LoaderError::InvalidSymtab("truncated nlist_64 entry"))?;

        let name = if n_strx == 0 {
            String::new()
        } else {
            let strx = n_strx as usize;
            if strx >= strtab.len() {
                return Err(LoaderError::InvalidSymtab(
                    "symbol n_strx is outside the string table",
                ));
            }
            let tail = &strtab[strx..];
            let len = tail
                .iter()
                .position(|&b| b == 0)
                .ok_or(LoaderError::InvalidSymtab(
                    "symbol name is not NUL-terminated",
                ))?;
            String::from_utf8_lossy(&tail[..len]).into_owned()
        };

        symbols.push(Symbol {
            name,
            n_type,
            n_sect,
            n_desc,
            n_value,
        });
    }
    Ok(symbols)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn append_symbol(out: &mut Vec<u8>, strx: u32, n_type: u8, n_sect: u8, desc: u16, value: u64) {
        out.extend_from_slice(&strx.to_le_bytes());
        out.push(n_type);
        out.push(n_sect);
        out.extend_from_slice(&desc.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn string_table(names: &[&str]) -> (Vec<u8>, Vec<u32>) {
        let mut table = vec![0u8];
        let mut offsets = Vec::new();
        for name in names {
            offsets.push(table.len() as u32);
            table.extend_from_slice(name.as_bytes());
            table.push(0);
        }
        (table, offsets)
    }

    #[test]
    fn parses_nlist64_entries_and_flags() {
        let (strtab, offs) =
            string_table(&["_stab", "_main", "_printf", "_helper", "_abs", "_pext"]);
        let mut data = Vec::new();
        append_symbol(&mut data, offs[0], 0x24, 0, 0, 1); // stab debug entry
        append_symbol(&mut data, offs[1], N_SECT | N_EXT, 1, 0, 0x1_0000_1000);
        append_symbol(&mut data, offs[2], N_UNDF | N_EXT, 0, 0x0100, 0);
        append_symbol(&mut data, offs[3], N_SECT, 1, 0, 0x2000);
        append_symbol(&mut data, offs[4], N_ABS | N_EXT, 0, 0, 0x1234);
        append_symbol(&mut data, offs[5], N_SECT | N_PEXT | N_EXT, 1, 0, 0x3000);
        append_symbol(&mut data, 0, N_SECT, 1, 0, 0x4000); // n_strx == 0 -> empty name
        let stroff = data.len() as u32;
        let strsize = strtab.len() as u32;
        data.extend_from_slice(&strtab);

        let cmd = SymtabCommand {
            symoff: 0,
            nsyms: 7,
            stroff,
            strsize,
        };
        let symbols = parse_symbols(&data, &cmd).unwrap();
        assert_eq!(symbols.len(), 7);

        assert!(symbols[0].is_debug());
        assert!(!symbols[0].is_defined());
        assert_eq!(symbols[0].name, "_stab");

        assert_eq!(symbols[1].name, "_main");
        assert_eq!(symbols[1].n_sect, 1);
        assert_eq!(symbols[1].n_value, 0x1_0000_1000);
        assert!(symbols[1].is_external());
        assert!(!symbols[1].is_private_external());
        assert!(symbols[1].is_defined());
        assert!(!symbols[1].is_undefined());
        assert_eq!(symbols[1].kind(), N_SECT);

        assert_eq!(symbols[2].name, "_printf");
        assert!(symbols[2].is_undefined());
        assert!(!symbols[2].is_defined());
        assert_eq!(symbols[2].n_desc, 0x0100);

        assert_eq!(symbols[3].name, "_helper");
        assert!(!symbols[3].is_external());
        assert!(symbols[3].is_defined());

        assert_eq!(symbols[4].kind(), N_ABS);
        assert!(symbols[4].is_defined());
        assert_eq!(symbols[4].n_value, 0x1234);

        assert!(symbols[5].is_private_external());
        assert!(symbols[5].is_external());

        assert_eq!(symbols[6].name, "");
        assert_eq!(symbols[6].n_value, 0x4000);
    }

    #[test]
    fn empty_symtab_is_allowed() {
        let cmd = SymtabCommand {
            symoff: 0,
            nsyms: 0,
            stroff: 0xFFFF_0000,
            strsize: 0,
        };
        assert!(parse_symbols(&[], &cmd).unwrap().is_empty());
    }

    #[test]
    fn rejects_bad_symbol_table() {
        let (strtab, offs) = string_table(&["_a", "_b"]);
        let mut data = Vec::new();
        append_symbol(&mut data, offs[0], N_SECT | N_EXT, 1, 0, 0x10);
        let stroff = data.len() as u32;
        data.extend_from_slice(&strtab);
        let cmd = SymtabCommand {
            symoff: 0,
            nsyms: 1,
            stroff,
            strsize: strtab.len() as u32,
        };

        // n_strx past the end of the string table.
        let mut bad = data.clone();
        bad[0..4].copy_from_slice(&(strtab.len() as u32 + 4).to_le_bytes());
        assert_eq!(
            parse_symbols(&bad, &cmd).unwrap_err(),
            LoaderError::InvalidSymtab("symbol n_strx is outside the string table")
        );

        // Symbol name without a terminating NUL.
        let mut one = Vec::new();
        append_symbol(&mut one, 1, N_SECT, 1, 0, 0);
        let str_tail = b"_abc";
        let stroff = one.len() as u32;
        one.extend_from_slice(str_tail);
        let cmd_tail = SymtabCommand {
            symoff: 0,
            nsyms: 1,
            stroff,
            strsize: str_tail.len() as u32,
        };
        assert_eq!(
            parse_symbols(&one, &cmd_tail).unwrap_err(),
            LoaderError::InvalidSymtab("symbol name is not NUL-terminated")
        );

        // Symbol table and string table out of file bounds.
        let cmd_sym_oob = SymtabCommand {
            symoff: 0x1000,
            nsyms: 1,
            stroff: 0,
            strsize: 0,
        };
        assert!(matches!(
            parse_symbols(&data, &cmd_sym_oob).unwrap_err(),
            LoaderError::DataOutOfBounds {
                what: "symbol table",
                ..
            }
        ));
        let cmd_str_oob = SymtabCommand {
            symoff: 0,
            nsyms: 1,
            stroff: 0x1000,
            strsize: 8,
        };
        assert!(matches!(
            parse_symbols(&data, &cmd_str_oob).unwrap_err(),
            LoaderError::DataOutOfBounds {
                what: "string table",
                ..
            }
        ));
    }
}
