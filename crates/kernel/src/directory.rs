//! Synthetic OpenDirectory/libinfo service identity and bootstrap names.
//!
//! macOS user/group/host lookup clients (`libsystem_info`, `dscl`,
//! `dscacheutil`, `id`, `groups`, ...) resolve one of the OpenDirectory Mach
//! or XPC services and then speak the libinfo XPC dictionary protocol to it.
//! No real `opendirectoryd` runs inside the sandbox; instead bootstrap lookups
//! for these names resolve to one broker-hosted synthetic service shared by
//! every worker. Kernel Mach routing forwards messages addressed to
//! [`OPENDIRECTORY_SYNTHETIC_GID`] (or to ports handed to the synthetic node
//! by an XPC connection check-in) to the broker's directory database.
//!
//! This module holds the shared constants and name classification helpers
//! used by both the kernel and runtime crates.

/// Reserved bridge node id for the synthetic OpenDirectory service ports.
pub const OPENDIRECTORY_SYNTHETIC_NODE: u32 = 0xFFFF_FFFB;
/// Global port id handed out by bootstrap lookup for OpenDirectory services.
pub const OPENDIRECTORY_SYNTHETIC_GID: u64 = ((OPENDIRECTORY_SYNTHETIC_NODE as u64) << 32) | 1;

/// Primary libinfo XPC service used by `libsystem_info`.
pub const OD_SERVICE_LIBINFO: &str = "com.apple.system.opendirectoryd.libinfo";
/// Debug variant looked up by a few diagnostic clients.
pub const OD_SERVICE_LIBINFO_DEBUG: &str = "com.apple.system.opendirectoryd.libinfo_debug";
/// Legacy libinfo service name (pre-opendirectoryd clients).
pub const OD_SERVICE_LEGACY_LIBINFO: &str = "com.apple.system.DirectoryService.libinfo_v1";
/// Debug legacy libinfo service name.
pub const OD_SERVICE_LEGACY_LIBINFO_DEBUG: &str =
    "com.apple.system.DirectoryService.libinfo_v1_debug";
/// Membership query service used by `mbr_check_membership`.
pub const OD_SERVICE_MEMBERSHIP: &str = "com.apple.system.opendirectoryd.membership";
/// Debug membership service name.
pub const OD_SERVICE_MEMBERSHIP_DEBUG: &str = "com.apple.system.opendirectoryd.membership_debug";
/// Legacy membership service name.
pub const OD_SERVICE_LEGACY_MEMBERSHIP: &str = "com.apple.system.DirectoryService.membership_v1";
/// Debug legacy membership service name.
pub const OD_SERVICE_LEGACY_MEMBERSHIP_DEBUG: &str =
    "com.apple.system.DirectoryService.membership_v1_debug";
/// OpenDirectory framework API XPC service.
pub const OD_SERVICE_API: &str = "com.apple.system.opendirectoryd.api";
/// Debug OpenDirectory framework API service.
pub const OD_SERVICE_API_DEBUG: &str = "com.apple.system.opendirectoryd.api_debug";
/// Legacy DirectoryService API names some tools still probe.
pub const OD_SERVICE_DIRECTORY_SERVICE: &str = "com.apple.system.DirectoryService";
/// Legacy DirectoryService libinfo alias.
pub const OD_SERVICE_DIRECTORY_SERVICE_LIBINFO: &str = "com.apple.system.DirectoryService.libinfo";

/// All bootstrap names served by the synthetic OpenDirectory service.
pub const OPENDIRECTORY_SERVICE_NAMES: &[&str] = &[
    OD_SERVICE_LIBINFO,
    OD_SERVICE_LIBINFO_DEBUG,
    OD_SERVICE_LEGACY_LIBINFO,
    OD_SERVICE_LEGACY_LIBINFO_DEBUG,
    OD_SERVICE_MEMBERSHIP,
    OD_SERVICE_MEMBERSHIP_DEBUG,
    OD_SERVICE_LEGACY_MEMBERSHIP,
    OD_SERVICE_LEGACY_MEMBERSHIP_DEBUG,
    OD_SERVICE_API,
    OD_SERVICE_API_DEBUG,
    OD_SERVICE_DIRECTORY_SERVICE,
    OD_SERVICE_DIRECTORY_SERVICE_LIBINFO,
];

/// True when a bootstrap lookup name belongs to the synthetic
/// OpenDirectory/libinfo service family.
pub fn is_opendirectory_service(name: &str) -> bool {
    OPENDIRECTORY_SERVICE_NAMES.contains(&name)
}
