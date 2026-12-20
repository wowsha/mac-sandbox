//! Mapping APFS paths to safe host paths.
//!
//! Extracted names come from an untrusted disk image, so every path component
//! is validated and encoded on its own before it is joined to the output
//! directory. The same Windows-safe rules are applied on every host so an
//! extracted tree is portable and deterministic; the manifest keeps the
//! original APFS path so nothing is lost.
//!
//! Encoding rules for one component:
//!
//! * empty, `.` and `..` are rejected (path traversal cannot survive);
//! * `%` is written `%25`, control characters (U+0000..U+001F) and the Windows
//!   forbidden characters `" * / : < > ? \ |` are written `%XX`;
//! * a trailing space or dot is written `%20` / `%2E` (Windows strips both);
//! * a reserved DOS device name (`CON`, `NUL`, `COM1`, `LPT9`, `COM¹`, ...,
//!   with any extension) has its first character percent-escaped;
//! * a component longer than 255 UTF-16 code units (possible after escaping)
//!   is truncated and given a `~<hash>` suffix derived from the original name.
//!
//! Because `%` itself is always escaped, the mapping of a single component is
//! injective. Case-insensitive collisions (`README` vs `readme` on NTFS) are
//! resolved by [`PathMapper`], which appends `~1`, `~2`, ... to the later name.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

use crate::error::{Result, UnpackError};

/// Manifest written at the extraction root. The name is reserved there.
pub const MANIFEST_FILE_NAME: &str = "_unpack_manifest.jsonl";

/// Longest single component Windows accepts, in UTF-16 code units.
const MAX_COMPONENT_UNITS: usize = 255;

/// Reserved DOS device names, checked against the part before the first dot
/// with trailing spaces ignored (Windows rules), ASCII case-insensitively.
const RESERVED_NAMES: &[&str] = &[
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "COM\u{00B9}",
    "COM\u{00B2}",
    "COM\u{00B3}",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    "LPT\u{00B9}",
    "LPT\u{00B2}",
    "LPT\u{00B3}",
    "CONIN$",
    "CONOUT$",
];

/// One APFS path after sanitization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedPath {
    /// Original volume-absolute APFS path (leading `/`).
    pub apfs_path: String,
    /// Sanitized path relative to the extraction root, `/` separated, no
    /// leading slash.
    pub relative: String,
    /// Sanitized components, one per path segment.
    pub components: Vec<String>,
    /// True when any component differs from the original APFS name.
    pub changed: bool,
}

impl SanitizedPath {
    /// Build a relative host `PathBuf` by pushing one component at a time, so
    /// the platform separator is used and the result is never absolute.
    pub fn host_relative_path(&self) -> PathBuf {
        let mut path = PathBuf::new();
        for component in &self.components {
            path.push(component);
        }
        path
    }
}

fn invalid(message: impl Into<String>) -> UnpackError {
    UnpackError::InvalidPath(message.into())
}

/// Split a volume-absolute APFS path into validated raw components.
fn apfs_components(apfs_path: &str) -> Result<Vec<&str>> {
    let Some(rest) = apfs_path.strip_prefix('/') else {
        return Err(invalid(format!(
            "APFS path {apfs_path:?} is not absolute (missing leading '/')"
        )));
    };
    if rest.is_empty() {
        return Err(invalid("empty path after the leading '/'".to_string()));
    }
    let mut components = Vec::new();
    for raw in rest.split('/') {
        if raw.is_empty() {
            return Err(invalid(format!(
                "APFS path {apfs_path:?} contains an empty component"
            )));
        }
        if raw == "." || raw == ".." {
            return Err(invalid(format!(
                "APFS path {apfs_path:?} contains a traversal component {raw:?}"
            )));
        }
        components.push(raw);
    }
    Ok(components)
}

fn is_reserved_device_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or("");
    let base = base.trim_end_matches(' ');
    RESERVED_NAMES
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(base))
}

fn needs_escape(ch: char, is_last: bool) -> bool {
    ch < '\u{20}'
        || matches!(
            ch,
            '"' | '*' | ':' | '<' | '>' | '?' | '\\' | '|' | '/' | '%'
        )
        || (is_last && (ch == ' ' || ch == '.'))
}

fn push_escaped(out: &mut String, ch: char) {
    let code = ch as u32;
    if code <= 0xFF {
        // Writing to a String cannot fail.
        let _ = write!(out, "%{code:02X}");
    } else {
        let _ = write!(out, "%u{code:04X}");
    }
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Truncate `base` so `base + suffix` fits in [`MAX_COMPONENT_UNITS`] UTF-16
/// code units. Callers keep `suffix` short.
fn with_suffix(base: &str, suffix: &str) -> String {
    let suffix_units = utf16_len(suffix);
    if suffix_units >= MAX_COMPONENT_UNITS {
        return suffix.chars().take(MAX_COMPONENT_UNITS).collect();
    }
    let budget = MAX_COMPONENT_UNITS - suffix_units;
    let mut units = 0;
    let mut prefix = String::new();
    for ch in base.chars() {
        let ch_units = ch.len_utf16();
        if units + ch_units > budget {
            break;
        }
        units += ch_units;
        prefix.push(ch);
    }
    prefix.push_str(suffix);
    prefix
}

fn hash_suffix(name: &str) -> String {
    let digest = Sha256::digest(name.as_bytes());
    let mut hex = String::with_capacity(17);
    hex.push('~');
    for byte in digest.iter().take(8) {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Encode one APFS name component as a Windows-safe, injective host name.
pub fn sanitize_component(name: &str) -> Result<String> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(invalid(format!("unsafe path component {name:?}")));
    }
    let reserved = is_reserved_device_name(name);
    let char_count = name.chars().count();
    let mut out = String::with_capacity(name.len());
    for (index, ch) in name.chars().enumerate() {
        let is_last = index + 1 == char_count;
        if (reserved && index == 0) || needs_escape(ch, is_last) {
            push_escaped(&mut out, ch);
        } else {
            out.push(ch);
        }
    }
    if utf16_len(&out) > MAX_COMPONENT_UNITS {
        out = with_suffix(&out, &hash_suffix(name));
    }
    Ok(out)
}

/// Stateless sanitization of a volume-absolute APFS path. No case-collision
/// bookkeeping is done here; use [`PathMapper`] when writing a tree.
pub fn sanitize_apfs_path(apfs_path: &str) -> Result<SanitizedPath> {
    let raw_components = apfs_components(apfs_path)?;
    let mut components = Vec::with_capacity(raw_components.len());
    let mut changed = false;
    for raw in raw_components {
        let encoded = sanitize_component(raw)?;
        if encoded != raw {
            changed = true;
        }
        components.push(encoded);
    }
    let relative = components.join("/");
    Ok(SanitizedPath {
        apfs_path: apfs_path.to_string(),
        relative,
        components,
        changed,
    })
}

/// Stateful APFS-path to host-path mapper for one extraction.
///
/// It remembers how every APFS directory was mapped, so implicit parents
/// (directories not selected by a filter, but needed on disk) get the same
/// host path as they would in a full extraction, and it resolves
/// case-insensitive sibling collisions within each host directory.
#[derive(Debug, Clone)]
pub struct PathMapper {
    /// APFS directory path (`/` for the root) -> host relative path (`""` for
    /// the root).
    dirs: HashMap<String, String>,
    /// Host directory relative path -> lower-cased names already used there.
    used: HashMap<String, HashSet<String>>,
}

impl Default for PathMapper {
    fn default() -> Self {
        Self::new()
    }
}

impl PathMapper {
    pub fn new() -> Self {
        let mut dirs = HashMap::new();
        dirs.insert("/".to_string(), String::new());
        let mut used: HashMap<String, HashSet<String>> = HashMap::new();
        // Keep the manifest name free at the extraction root.
        used.entry(String::new())
            .or_default()
            .insert(MANIFEST_FILE_NAME.to_lowercase());
        Self { dirs, used }
    }

    /// Reserve one more name in the extraction root (in addition to the
    /// manifest).
    pub fn reserve_root_name(&mut self, name: &str) {
        self.used
            .entry(String::new())
            .or_default()
            .insert(name.to_lowercase());
    }

    fn allocate(&mut self, host_parent: &str, base: &str) -> String {
        let set = self.used.entry(host_parent.to_string()).or_default();
        let key = base.to_lowercase();
        if !set.contains(&key) {
            set.insert(key);
            return base.to_string();
        }
        let mut n = 1u64;
        loop {
            let suffix = format!("~{n}");
            let candidate = with_suffix(base, &suffix);
            let key = candidate.to_lowercase();
            if !set.contains(&key) {
                set.insert(key);
                return candidate;
            }
            n += 1;
        }
    }

    /// Map an APFS path. `is_dir` must be true for directory entries so their
    /// host path is remembered for children. Returns the full sanitized path,
    /// including all implicit parent components.
    pub fn map(&mut self, apfs_path: &str, is_dir: bool) -> Result<SanitizedPath> {
        let raw_components = apfs_components(apfs_path)?;
        let mut apfs_cur = String::from("/");
        let mut host_cur = String::new();
        let mut components = Vec::with_capacity(raw_components.len());
        let mut changed = false;
        let total = raw_components.len();

        for (index, raw) in raw_components.into_iter().enumerate() {
            let is_directory_component = is_dir || index + 1 < total;
            let child_apfs = if apfs_cur == "/" {
                format!("/{raw}")
            } else {
                format!("{apfs_cur}/{raw}")
            };

            let host_name = if is_directory_component {
                if let Some(existing) = self.dirs.get(&child_apfs) {
                    existing
                        .rsplit('/')
                        .next()
                        .unwrap_or(existing.as_str())
                        .to_string()
                } else {
                    let base = sanitize_component(raw)?;
                    let name = self.allocate(&host_cur, &base);
                    let child_host = if host_cur.is_empty() {
                        name.clone()
                    } else {
                        format!("{host_cur}/{name}")
                    };
                    self.dirs.insert(child_apfs.clone(), child_host);
                    name
                }
            } else {
                let base = sanitize_component(raw)?;
                self.allocate(&host_cur, &base)
            };

            if host_name != raw {
                changed = true;
            }
            components.push(host_name.clone());
            host_cur = if host_cur.is_empty() {
                host_name
            } else {
                format!("{host_cur}/{host_name}")
            };
            apfs_cur = child_apfs;
        }

        let relative = components.join("/");
        Ok(SanitizedPath {
            apfs_path: apfs_path.to_string(),
            relative,
            components,
            changed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_names_are_unchanged() {
        for name in [
            "bin",
            "ls",
            "System",
            "dyld_shared_cache_arm64e",
            "a.b.c",
            "lib+obj.dylib",
        ] {
            assert_eq!(sanitize_component(name).unwrap(), name);
            assert!(!needs_escape('a', true));
        }
    }

    #[test]
    fn windows_forbidden_characters_are_percent_escaped() {
        assert_eq!(sanitize_component("a:b").unwrap(), "a%3Ab");
        assert_eq!(
            sanitize_component("\"*<>?\\|").unwrap(),
            "%22%2A%3C%3E%3F%5C%7C"
        );
        assert_eq!(sanitize_component("a\u{1}b\u{1f}").unwrap(), "a%01b%1F");
        assert_eq!(sanitize_component("a%20b").unwrap(), "a%2520b");
        assert_eq!(sanitize_component("100%").unwrap(), "100%25");
    }

    #[test]
    fn trailing_space_and_dot_are_escaped() {
        assert_eq!(sanitize_component("a b.").unwrap(), "a b%2E");
        assert_eq!(sanitize_component("a.b ").unwrap(), "a.b%20");
        assert_eq!(sanitize_component(" .").unwrap(), " %2E");
        assert_eq!(sanitize_component("...").unwrap(), "..%2E");
    }

    #[test]
    fn reserved_device_names_have_first_char_escaped() {
        assert_eq!(sanitize_component("CON").unwrap(), "%43ON");
        assert_eq!(sanitize_component("con").unwrap(), "%63on");
        assert_eq!(sanitize_component("nul.tar.gz").unwrap(), "%6Eul.tar.gz");
        assert_eq!(sanitize_component("COM1").unwrap(), "%43OM1");
        assert_eq!(sanitize_component("COM\u{00B9}").unwrap(), "%43OM\u{00B9}");
        assert_eq!(sanitize_component("LPT9.log").unwrap(), "%4CPT9.log");
        assert_eq!(sanitize_component("CON ").unwrap(), "%43ON%20");
        assert_eq!(sanitize_component("CON .txt").unwrap(), "%43ON .txt");
        assert_eq!(sanitize_component("CONIN$").unwrap(), "%43ONIN$");
        // Not reserved.
        assert_eq!(sanitize_component("CONSOLE").unwrap(), "CONSOLE");
        assert_eq!(sanitize_component("COM10").unwrap(), "COM10");
        assert_eq!(sanitize_component("xCON").unwrap(), "xCON");
        // A literal percent-escaped spelling cannot alias the escaped name.
        assert_eq!(sanitize_component("%43ON").unwrap(), "%2543ON");
    }

    #[test]
    fn traversal_and_empty_components_are_rejected() {
        for name in ["", ".", ".."] {
            assert!(sanitize_component(name).is_err(), "{name:?}");
        }
        for path in [
            "",
            "/",
            "relative/path",
            "/a/../b",
            "/a/./b",
            "/a//b",
            "/a/",
            "//etc/passwd",
        ] {
            assert!(sanitize_apfs_path(path).is_err(), "{path:?}");
        }
    }

    #[test]
    fn whole_paths_are_sanitized_component_wise() {
        let p = sanitize_apfs_path("/bin/ls").unwrap();
        assert_eq!(p.relative, "bin/ls");
        assert_eq!(p.components, vec!["bin", "ls"]);
        assert!(!p.changed);
        assert_eq!(p.host_relative_path(), PathBuf::from("bin").join("ls"));

        let p = sanitize_apfs_path("/System/Library/a:b?c/AUX").unwrap();
        assert_eq!(p.relative, "System/Library/a%3Ab%3Fc/%41UX");
        assert!(p.changed);
        assert_eq!(
            p.host_relative_path(),
            PathBuf::from("System")
                .join("Library")
                .join("a%3Ab%3Fc")
                .join("%41UX")
        );
    }

    #[test]
    fn long_components_fit_windows_limit_and_stay_distinct() {
        let long_a = format!("{}.txt", "a".repeat(400));
        let long_b = format!("{}.txt", "a".repeat(401));
        let enc_a = sanitize_component(&long_a).unwrap();
        let enc_b = sanitize_component(&long_b).unwrap();
        assert!(utf16_len(&enc_a) <= MAX_COMPONENT_UNITS);
        assert!(utf16_len(&enc_b) <= MAX_COMPONENT_UNITS);
        assert_ne!(enc_a, enc_b);
        assert!(enc_a.contains('~'));
        // Escaping can triple the length; the result must still be bounded.
        let colons = ":".repeat(200);
        let enc = sanitize_component(&colons).unwrap();
        assert!(utf16_len(&enc) <= MAX_COMPONENT_UNITS);
        assert!(enc.contains('~'));
    }

    #[test]
    fn mapper_resolves_case_insensitive_collisions() {
        let mut mapper = PathMapper::new();
        let a = mapper.map("/dir/README", false).unwrap();
        let b = mapper.map("/dir/readme", false).unwrap();
        let c = mapper.map("/dir/README~1", false).unwrap();
        assert_eq!(a.relative, "dir/README");
        assert!(!a.changed);
        assert_eq!(b.relative, "dir/readme~1");
        assert!(b.changed);
        assert_eq!(c.relative, "dir/README~1~1");
        assert!(c.changed);
    }

    #[test]
    fn mapper_keeps_children_under_the_renamed_parent() {
        let mut mapper = PathMapper::new();
        let first = mapper.map("/Apps/Thing/file.txt", false).unwrap();
        assert_eq!(first.relative, "Apps/Thing/file.txt");
        // A second directory differing only by case gets "~1", and its
        // children follow it.
        let dir2 = mapper.map("/Apps/thing", true).unwrap();
        assert_eq!(dir2.relative, "Apps/thing~1");
        let child = mapper.map("/Apps/thing/other.txt", false).unwrap();
        assert_eq!(child.relative, "Apps/thing~1/other.txt");
        assert!(child.changed);
        // Mapping the same directory again reuses its allocation.
        let again = mapper.map("/Apps/thing", true).unwrap();
        assert_eq!(again.relative, "Apps/thing~1");
    }

    #[test]
    fn mapper_reserves_manifest_name_at_root() {
        let mut mapper = PathMapper::new();
        let p = mapper.map("/_unpack_manifest.jsonl", false).unwrap();
        assert_eq!(p.relative, "_unpack_manifest.jsonl~1");
        assert!(p.changed);
        // Same name in a subdirectory is fine.
        let p = mapper.map("/sub/_unpack_manifest.jsonl", false).unwrap();
        assert_eq!(p.relative, "sub/_unpack_manifest.jsonl");
    }

    #[test]
    fn mapper_rejects_traversal() {
        let mut mapper = PathMapper::new();
        assert!(mapper.map("/a/../../evil", false).is_err());
        assert!(mapper.map("C:/Windows/evil", false).is_err());
        assert!(mapper.map("/a/./b", true).is_err());
    }
}
