// STUB(windowserver): synthetic `com.apple.bsd.dirhelper` service identity.
//!
//! WindowServer's `main` calls `_set_user_dir_suffix`, which reaches
//! libsystem's per-user directory helper.  libsystem resolves the bootstrap
//! name `com.apple.bsd.dirhelper` and talks its small Mach/MIG protocol to
//! obtain a temporary directory path; when the lookup/protocol fails,
//! WindowServer exits with status 1 before creating its server port.
//!
//! Real macOS runs `/usr/libexec/dirhelper` on demand.  Here the bootstrap
//! name resolves to a broker-known synthetic gid whose messages are answered
//! in the caller's kernel by [`crate::syscalls::mach`] with a fixed temporary
//! path rooted in the guest's `/private/var` data overlay.  No files are
//! created on the host.

/// Reserved bridge node id for the synthetic dirhelper port.
pub const DIRHELPER_SYNTHETIC_NODE: u32 = 0xFFFF_FFF9;
/// Global port id handed out by bootstrap lookup for dirhelper.
pub const DIRHELPER_SYNTHETIC_GID: u64 = ((DIRHELPER_SYNTHETIC_NODE as u64) << 32) | 1;

/// Bootstrap Mach service name used by libsystem's dirhelper client.
pub const DIRHELPER_SERVICE_NAME: &str = "com.apple.bsd.dirhelper";

/// True when a bootstrap lookup name belongs to the synthetic dirhelper.
pub fn is_dirhelper_service(name: &str) -> bool {
    name == DIRHELPER_SERVICE_NAME
}

/// Guest-visible temporary directory returned by the synthetic dirhelper.
/// It lives under the per-run data overlay, which the VFS materializes on
/// demand, so directory creation/path resolution stays inside the sandbox.
pub const DIRHELPER_TEMP_DIR: &str = "/private/var/tmp/windowserver";
