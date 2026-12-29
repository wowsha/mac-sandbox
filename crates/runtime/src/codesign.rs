//! Bridge from a parsed Mach-O embedded code signature to the kernel's
//! synthetic code-signing process metadata.
//!
//! The loader parses the `LC_CODE_SIGNATURE` superblob (CodeDirectory,
//! identifier/team id, flags, platform byte, XML/DER entitlements) and this
//! helper converts it into [`CodeSignatureMetadata`] for
//! [`Kernel::apply_code_signature`]. Unsigned images clear the metadata so the
//! kernel keeps its deterministic platform-binary fallback.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use macsandbox_kernel::Kernel;
use macsandbox_kernel::identity::CodeSignatureMetadata;
use macsandbox_loader::MachO;
use macsandbox_loader::codesign::fallback_cdhash;

/// Writable Data-volume locations Metal checks for accelerator plug-in
/// bundles. The read-only base OS tree is never scanned or trusted here.
const PLUGIN_TRUST_ROOTS: [&str; 2] = ["Library/GPUBundles", "System/Library/Extensions"];
const MAX_PLUGIN_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PLUGIN_SCAN_FILES: usize = 4096;
const MAX_PLUGIN_SCAN_DEPTH: usize = 16;

/// Summary of the synthetic plugin trust overlay applied from a Data root.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PluginTrustReport {
    /// Mach-O files successfully parsed under the allowed plugin roots.
    pub files: usize,
    /// Distinct CDHashes registered in the kernel trust overlay.
    pub trusted_cdhashes: usize,
}

impl PluginTrustReport {
    pub fn is_empty(&self) -> bool {
        self.files == 0 && self.trusted_cdhashes == 0
    }
}

fn collect_plugin_files(
    dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) {
    if depth > MAX_PLUGIN_SCAN_DEPTH || out.len() >= MAX_PLUGIN_SCAN_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        if out.len() >= MAX_PLUGIN_SCAN_FILES {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_plugin_files(&entry.path(), depth + 1, out);
        } else if meta.is_file() && meta.len() <= MAX_PLUGIN_FILE_BYTES {
            out.push(entry.path());
        }
    }
}

fn macho_file_cdhash(path: &Path) -> Option<[u8; 20]> {
    // Only read full candidate Mach-O files; plug-in bundles also contain
    // plists, Metal libraries and other large non-Mach-O resources.
    let mut header = [0u8; 4];
    fs::File::open(path).ok()?.read_exact(&mut header).ok()?;
    const THIN_64: [u8; 4] = [0xCF, 0xFA, 0xED, 0xFE];
    const FAT: [u8; 4] = [0xCA, 0xFE, 0xBA, 0xBE];
    const FAT_64: [u8; 4] = [0xCA, 0xFE, 0xBA, 0xBF];
    if header != THIN_64 && header != FAT && header != FAT_64 {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let macho = MachO::parse(bytes).ok()?;
    Some(
        macho
            .code_signature_info()
            .map(|info| info.cdhash)
            .unwrap_or_else(|| fallback_cdhash(&macho.data)),
    )
}

/// Scans the writable Data plugin roots (`Library/GPUBundles` and
/// `System/Library/Extensions` below `data_root`) and registers each Mach-O's
/// CDHash in `kernel`'s scoped plugin trust overlay. Returns zeroed counts when
/// no Data root is attached or no plugin Mach-O files are present, leaving the
/// kernel's default OS-root signing/SIP state untouched.
pub fn apply_plugin_trust(kernel: &mut Kernel, data_root: Option<&Path>) -> PluginTrustReport {
    let Some(root) = data_root else {
        return PluginTrustReport::default();
    };
    let mut report = PluginTrustReport::default();
    let mut seen = std::collections::BTreeSet::new();
    for rel in PLUGIN_TRUST_ROOTS {
        let dir = root.join(rel);
        let mut files = Vec::new();
        collect_plugin_files(&dir, 0, &mut files);
        for path in files {
            let Some(cdhash) = macho_file_cdhash(&path) else {
                continue;
            };
            report.files += 1;
            kernel.trust_plugin_cdhash(cdhash);
            seen.insert(cdhash);
        }
    }
    report.trusted_cdhashes = seen.len();
    report
}

/// Converts parsed Mach-O code-signing metadata into the kernel's per-process
/// representation. Returns `None` when the image has no parseable embedded
/// code signature.
pub fn signature_metadata_for_macho(macho: &MachO) -> Option<CodeSignatureMetadata> {
    let info = macho.code_signature_info()?;
    let raw = macho.code_signature_bytes();
    Some(CodeSignatureMetadata {
        cdhash: info.cdhash,
        cdhash_type: info.cdhash_type,
        identifier: info.identifier,
        team_id: info.team_id,
        entitlements_xml: info.entitlements,
        der_entitlements: info.der_entitlements,
        code_directory_flags: info.flags,
        platform: info.platform,
        exec_segment_flags: info.exec_segment_flags,
        raw_signature: if raw.is_empty() {
            None
        } else {
            Some(raw.to_vec())
        },
    })
}

/// Applies a Mach-O's code signature to `kernel` (or restores the synthetic
/// defaults when the image is unsigned). Synthetic entitlement keys from
/// `MACSANDBOX_ENTITLEMENTS` are merged in as well.
pub fn apply_macho_code_signature(kernel: &mut Kernel, macho: &MachO) {
    match signature_metadata_for_macho(macho) {
        Some(metadata) => {
            if std::env::var_os("MACSANDBOX_TRACE_DETAIL").is_some() {
                eprintln!(
                    "[codesign] main image cdhash={} type={} id={:?} team={:?} flags={:#x} platform={} entitlements={} bytes",
                    metadata
                        .cdhash
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>(),
                    metadata.cdhash_type,
                    metadata.identifier,
                    metadata.team_id,
                    metadata.code_directory_flags,
                    metadata.platform,
                    metadata.entitlements_xml.as_ref().map_or(0, Vec::len),
                );
            }
            kernel.apply_code_signature(metadata);
        }
        None => kernel.clear_code_signature(),
    }
    kernel.apply_synthetic_entitlements_env();
}
