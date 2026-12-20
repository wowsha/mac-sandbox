//! Export trie (`LC_DYLD_EXPORTS_TRIE` / `LC_DYLD_INFO` export stream) decoding.

use std::collections::HashSet;

use crate::LoaderError;
use crate::util::read_uleb128;

pub const EXPORT_SYMBOL_FLAGS_KIND_MASK: u64 = 0x03;
pub const EXPORT_SYMBOL_FLAGS_KIND_REGULAR: u64 = 0x00;
pub const EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL: u64 = 0x01;
pub const EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE: u64 = 0x02;
pub const EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION: u64 = 0x04;
pub const EXPORT_SYMBOL_FLAGS_REEXPORT: u64 = 0x08;
pub const EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER: u64 = 0x10;
pub const EXPORT_SYMBOL_FLAGS_FUNCTION_VARIANT: u64 = 0x20;

/// Upper bound on trie nesting. Real symbol names are far shorter; the limit
/// exists only so malformed tries cannot exhaust the stack.
const MAX_TRIE_DEPTH: usize = 1024;

/// One exported symbol with its raw flags and decoded terminal payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    pub name: String,
    /// Raw `EXPORT_SYMBOL_FLAGS_*` bits from the terminal payload.
    pub flags: u64,
    pub kind: ExportKind,
}

/// Decoded form of an export's terminal payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportKind {
    /// Regular exported address (vm offset from the image base for arm64).
    Regular { address: u64 },
    /// Thread-local variable offset within the TLV section.
    ThreadLocal { address: u64 },
    /// Absolute value, not rebased by the loader.
    Absolute { value: u64 },
    /// Re-export from another library; `imported_name` is `None` when the
    /// exporting library uses the same name.
    Reexport {
        ordinal: u64,
        imported_name: Option<String>,
    },
    /// Symbol with a stub address and a dynamic resolver address.
    StubAndResolver { stub: u64, resolver: u64 },
    /// arm64e function-variant export: `address` plus an index into the
    /// image's function-variant table.
    FunctionVariant { address: u64, table_index: u32 },
}

impl Export {
    /// True if `EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION` is set.
    pub fn is_weak(&self) -> bool {
        self.flags & EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION != 0
    }

    /// True for re-exports (`EXPORT_SYMBOL_FLAGS_REEXPORT`).
    pub fn is_reexport(&self) -> bool {
        matches!(self.kind, ExportKind::Reexport { .. })
    }

    /// The address/value/ordinal carried by the terminal entry, if any.
    pub fn address(&self) -> Option<u64> {
        match self.kind {
            ExportKind::Regular { address }
            | ExportKind::ThreadLocal { address }
            | ExportKind::StubAndResolver { stub: address, .. }
            | ExportKind::FunctionVariant { address, .. } => Some(address),
            ExportKind::Absolute { value } => Some(value),
            ExportKind::Reexport { ordinal, .. } => Some(ordinal),
        }
    }
}

fn err(reason: &'static str) -> LoaderError {
    LoaderError::InvalidExportTrie(reason)
}

/// Walks an export trie and returns every exported symbol.
///
/// An empty slice (or a root node with no terminal and no children) yields an
/// empty list.
pub fn parse_export_trie(data: &[u8]) -> Result<Vec<Export>, LoaderError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let mut parser = Parser {
        data,
        exports: Vec::new(),
        visited: HashSet::new(),
    };
    let mut prefix = Vec::new();
    parser.walk(0, &mut prefix, 0)?;
    Ok(parser.exports)
}

struct Parser<'a> {
    data: &'a [u8],
    exports: Vec<Export>,
    visited: HashSet<usize>,
}

impl<'a> Parser<'a> {
    fn walk(
        &mut self,
        node_offset: usize,
        prefix: &mut Vec<u8>,
        depth: usize,
    ) -> Result<(), LoaderError> {
        if depth > MAX_TRIE_DEPTH {
            return Err(err("trie is nested too deeply"));
        }
        if node_offset >= self.data.len() {
            return Err(err("node offset out of bounds"));
        }
        if !self.visited.insert(node_offset) {
            return Err(err("trie contains a cycle or shared node"));
        }

        // Copy the slice reference so edge slices do not borrow `self`.
        let data: &'a [u8] = self.data;
        let mut pos = node_offset;
        let terminal_size =
            read_uleb128(data, &mut pos).ok_or_else(|| err("truncated terminal size"))?;
        let terminal_size =
            usize::try_from(terminal_size).map_err(|_| err("terminal size is too large"))?;
        let terminal_end = pos
            .checked_add(terminal_size)
            .filter(|&end| end <= data.len())
            .ok_or_else(|| err("terminal payload extends past the end of the trie"))?;

        if terminal_size > 0 {
            self.exports
                .push(parse_terminal(data, pos, terminal_end, prefix)?);
        }
        pos = terminal_end;

        let child_count = *data.get(pos).ok_or_else(|| err("missing child count"))?;
        pos += 1;
        for _ in 0..child_count {
            let tail = data
                .get(pos..)
                .ok_or_else(|| err("truncated edge string"))?;
            let edge_len = tail
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| err("unterminated edge string"))?;
            let edge = &tail[..edge_len];
            pos += edge_len + 1;

            let child_offset =
                read_uleb128(data, &mut pos).ok_or_else(|| err("truncated child offset"))?;
            let child_offset =
                usize::try_from(child_offset).map_err(|_| err("child offset is too large"))?;
            if child_offset >= data.len() {
                return Err(err("child offset out of bounds"));
            }

            let saved_len = prefix.len();
            prefix.extend_from_slice(edge);
            self.walk(child_offset, prefix, depth + 1)?;
            prefix.truncate(saved_len);
        }
        Ok(())
    }
}

fn parse_terminal(
    data: &[u8],
    start: usize,
    terminal_end: usize,
    prefix: &[u8],
) -> Result<Export, LoaderError> {
    let payload = &data[..terminal_end];
    let mut pos = start;
    let flags = read_uleb128(payload, &mut pos).ok_or_else(|| err("truncated export flags"))?;
    if flags >> 6 != 0 {
        return Err(err("unknown export flag bits"));
    }
    let value = read_uleb128(payload, &mut pos).ok_or_else(|| err("truncated export value"))?;

    let kind_bits = flags & EXPORT_SYMBOL_FLAGS_KIND_MASK;
    let kind = if kind_bits == EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE {
        ExportKind::Absolute { value }
    } else if kind_bits == EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL {
        ExportKind::ThreadLocal { address: value }
    } else if flags & EXPORT_SYMBOL_FLAGS_REEXPORT != 0 {
        let imported_name = if payload.get(pos) == Some(&0) {
            None
        } else {
            let tail = &payload[pos..];
            let len = tail
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| err("re-export name is not NUL-terminated"))?;
            Some(String::from_utf8_lossy(&tail[..len]).into_owned())
        };
        ExportKind::Reexport {
            ordinal: value,
            imported_name,
        }
    } else if flags & EXPORT_SYMBOL_FLAGS_FUNCTION_VARIANT != 0 {
        let table_index = read_uleb128(payload, &mut pos)
            .ok_or_else(|| err("truncated function variant table index"))?;
        let table_index = u32::try_from(table_index)
            .map_err(|_| err("function variant table index is too large"))?;
        ExportKind::FunctionVariant {
            address: value,
            table_index,
        }
    } else if flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER != 0 {
        let resolver =
            read_uleb128(payload, &mut pos).ok_or_else(|| err("truncated stub resolver"))?;
        ExportKind::StubAndResolver {
            stub: value,
            resolver,
        }
    } else {
        ExportKind::Regular { address: value }
    };

    Ok(Export {
        name: String::from_utf8_lossy(prefix).into_owned(),
        flags,
        kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// Fixed-width 4-byte ULEB so root length calculations are trivial.
    fn padded_uleb(value: u32) -> [u8; 4] {
        [
            ((value & 0x7f) | 0x80) as u8,
            (((value >> 7) & 0x7f) | 0x80) as u8,
            (((value >> 14) & 0x7f) | 0x80) as u8,
            ((value >> 21) & 0x0f) as u8,
        ]
    }

    fn terminal(fields: &[u64]) -> Vec<u8> {
        let mut out = Vec::new();
        for &f in fields {
            push_uleb(f, &mut out);
        }
        out
    }

    /// Builds a trie whose root has one single-edge child per entry.
    fn trie_with_entries(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut root = vec![0u8, entries.len() as u8];
        let mut patch_positions = Vec::new();
        for (name, _) in entries {
            root.extend_from_slice(name.as_bytes());
            root.push(0);
            patch_positions.push(root.len());
            root.extend_from_slice(&[0u8; 4]);
        }
        let mut out = root;
        for ((_, payload), patch) in entries.iter().zip(patch_positions) {
            let node_offset = out.len();
            out[patch..patch + 4].copy_from_slice(&padded_uleb(node_offset as u32));
            push_uleb(payload.len() as u64, &mut out);
            out.extend_from_slice(payload);
            out.push(0); // child_count
        }
        out
    }

    fn find<'a>(exports: &'a [Export], name: &str) -> &'a Export {
        exports
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("missing export {name}"))
    }

    #[test]
    fn parses_all_export_kinds() {
        let mut reexport = terminal(&[EXPORT_SYMBOL_FLAGS_REEXPORT, 3]);
        reexport.extend_from_slice(b"_orig\0");
        let mut reexport_same = terminal(&[
            EXPORT_SYMBOL_FLAGS_REEXPORT | EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION,
            1,
        ]);
        reexport_same.push(0);

        let trie = trie_with_entries(&[
            ("_reg", terminal(&[0, 0x1234])),
            (
                "_weak",
                terminal(&[EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION, 0x2000]),
            ),
            (
                "_tlv",
                terminal(&[EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL, 0x40]),
            ),
            (
                "_abs",
                terminal(&[EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE, 0xdead]),
            ),
            ("_rex", reexport),
            ("_rex_same", reexport_same),
            (
                "_stub",
                terminal(&[EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER, 0x100, 0x200]),
            ),
            (
                "_var",
                terminal(&[EXPORT_SYMBOL_FLAGS_FUNCTION_VARIANT, 0x300, 7]),
            ),
        ]);

        let exports = parse_export_trie(&trie).unwrap();
        assert_eq!(exports.len(), 8);

        let reg = find(&exports, "_reg");
        assert_eq!(reg.kind, ExportKind::Regular { address: 0x1234 });
        assert!(!reg.is_weak());
        assert!(!reg.is_reexport());
        assert_eq!(reg.address(), Some(0x1234));

        let weak = find(&exports, "_weak");
        assert_eq!(weak.kind, ExportKind::Regular { address: 0x2000 });
        assert!(weak.is_weak());
        assert_eq!(weak.flags, EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION);

        assert_eq!(
            find(&exports, "_tlv").kind,
            ExportKind::ThreadLocal { address: 0x40 }
        );
        assert_eq!(
            find(&exports, "_abs").kind,
            ExportKind::Absolute { value: 0xdead }
        );

        let rex = find(&exports, "_rex");
        assert!(rex.is_reexport());
        assert_eq!(
            rex.kind,
            ExportKind::Reexport {
                ordinal: 3,
                imported_name: Some("_orig".to_owned()),
            }
        );
        let rex_same = find(&exports, "_rex_same");
        assert!(rex_same.is_reexport());
        assert!(rex_same.is_weak());
        assert_eq!(
            rex_same.kind,
            ExportKind::Reexport {
                ordinal: 1,
                imported_name: None,
            }
        );

        assert_eq!(
            find(&exports, "_stub").kind,
            ExportKind::StubAndResolver {
                stub: 0x100,
                resolver: 0x200,
            }
        );
        assert_eq!(
            find(&exports, "_var").kind,
            ExportKind::FunctionVariant {
                address: 0x300,
                table_index: 7,
            }
        );
    }

    #[test]
    fn follows_multi_edge_prefixes() {
        // node0 --"ab"--> node1 --"cd"--> node2 (terminal: flags 0, value 0x55)
        let node2 = vec![0x02, 0x00, 0x55, 0x00];
        let mut node1 = vec![0x00, 0x01, b'c', b'd', 0x00];
        node1.extend_from_slice(&padded_uleb(18));
        assert_eq!(node1.len(), 9);
        let mut node0 = vec![0x00, 0x01, b'a', b'b', 0x00];
        node0.extend_from_slice(&padded_uleb(9));
        assert_eq!(node0.len(), 9);
        let mut trie = node0;
        trie.extend_from_slice(&node1);
        trie.extend_from_slice(&node2);
        assert_eq!(trie.len(), 22);

        let exports = parse_export_trie(&trie).unwrap();
        assert_eq!(exports.len(), 1);
        assert_eq!(exports[0].name, "abcd");
        assert_eq!(exports[0].kind, ExportKind::Regular { address: 0x55 });
    }

    #[test]
    fn empty_tries_yield_no_exports() {
        assert!(parse_export_trie(&[]).unwrap().is_empty());
        assert!(parse_export_trie(&[0, 0]).unwrap().is_empty());
    }

    #[test]
    fn rejects_malformed_tries() {
        // Truncated terminal-size ULEB.
        assert!(matches!(
            parse_export_trie(&[0x80]).unwrap_err(),
            LoaderError::InvalidExportTrie(_)
        ));
        // Terminal payload extends past the end of the trie.
        assert!(matches!(
            parse_export_trie(&[5, 0, 0]).unwrap_err(),
            LoaderError::InvalidExportTrie(_)
        ));
        // Missing child count after the terminal.
        assert!(matches!(
            parse_export_trie(&[0]).unwrap_err(),
            LoaderError::InvalidExportTrie(_)
        ));
        // Child offset out of bounds.
        assert!(matches!(
            parse_export_trie(&[0, 1, b'a', 0, 99]).unwrap_err(),
            LoaderError::InvalidExportTrie(_)
        ));
        // Cycle: root points back at itself.
        assert!(matches!(
            parse_export_trie(&[0, 1, b'a', 0, 0]).unwrap_err(),
            LoaderError::InvalidExportTrie(_)
        ));
        // Unterminated edge string.
        assert!(matches!(
            parse_export_trie(&[0, 1, b'a']).unwrap_err(),
            LoaderError::InvalidExportTrie(_)
        ));
        // Unknown flag bits (bit 6).
        let trie = trie_with_entries(&[("_x", vec![0x40, 0])]);
        assert_eq!(
            parse_export_trie(&trie).unwrap_err(),
            LoaderError::InvalidExportTrie("unknown export flag bits")
        );
        // Re-export name without a terminating NUL.
        let trie = trie_with_entries(&[("_r", vec![EXPORT_SYMBOL_FLAGS_REEXPORT as u8, 0, b'a'])]);
        assert_eq!(
            parse_export_trie(&trie).unwrap_err(),
            LoaderError::InvalidExportTrie("re-export name is not NUL-terminated")
        );
        // Truncated function-variant table index.
        let trie =
            trie_with_entries(&[("_v", vec![EXPORT_SYMBOL_FLAGS_FUNCTION_VARIANT as u8, 0x10])]);
        assert!(matches!(
            parse_export_trie(&trie).unwrap_err(),
            LoaderError::InvalidExportTrie(_)
        ));
    }
}
