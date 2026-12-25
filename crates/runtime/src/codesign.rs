//! Bridge from a parsed Mach-O embedded code signature to the kernel's
//! synthetic code-signing process metadata.
//!
//! The loader parses the `LC_CODE_SIGNATURE` superblob (CodeDirectory,
//! identifier/team id, flags, platform byte, XML/DER entitlements) and this
//! helper converts it into [`CodeSignatureMetadata`] for
//! [`Kernel::apply_code_signature`]. Unsigned images clear the metadata so the
//! kernel keeps its deterministic platform-binary fallback.

use macsandbox_kernel::Kernel;
use macsandbox_kernel::identity::CodeSignatureMetadata;
use macsandbox_loader::MachO;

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
