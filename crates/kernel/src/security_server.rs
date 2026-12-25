//! Synthetic SecurityServer / securityd service identity and names.
//!
//! macOS Security.framework clients (including `/usr/bin/security` and
//! daemons validating keychain/authorization state) resolve
//! `com.apple.SecurityServer` on the bootstrap port and send SecurityServer
//! MIG requests. A few system daemons also expose keychain helper XPC
//! services. No real `securityd` runs inside the sandbox; bootstrap lookups
//! for these names resolve to one broker-hosted synthetic service shared by
//! every worker which answers status/authorization requests with safe
//! synthetic results and never claims real cryptographic security.

/// Reserved bridge node id for the synthetic SecurityServer ports.
pub const SECURITY_SYNTHETIC_NODE: u32 = 0xFFFF_FFFA;
/// Global port id handed out by bootstrap lookup for SecurityServer.
pub const SECURITY_SYNTHETIC_GID: u64 = ((SECURITY_SYNTHETIC_NODE as u64) << 32) | 1;

/// Main securityd Mach service.
pub const SECURITY_SERVICE_SERVER: &str = "com.apple.SecurityServer";
/// System keychain daemon helper service.
pub const SECURITY_SERVICE_SYSTEM_KEYCHAIN: &str = "com.apple.securityd.systemkeychain";
/// Daemon job / auxiliary lookup alias.
pub const SECURITY_SERVICE_DAEMON: &str = "com.apple.securityd";
/// Auxiliary SecurityServer IPC name used by some frameworks.
pub const SECURITY_SERVICE_XPC: &str = "com.apple.securityd.xpc";
/// Keychain synchronization / helper alias probed by security tools.
pub const SECURITY_SERVICE_KEYCHAIN: &str = "com.apple.security.keychain";

/// All bootstrap names served by the synthetic SecurityServer service.
pub const SECURITY_SERVICE_NAMES: &[&str] = &[
    SECURITY_SERVICE_SERVER,
    SECURITY_SERVICE_SYSTEM_KEYCHAIN,
    SECURITY_SERVICE_DAEMON,
    SECURITY_SERVICE_XPC,
    SECURITY_SERVICE_KEYCHAIN,
];

/// True when a bootstrap lookup name belongs to the synthetic
/// SecurityServer/securityd service family.
pub fn is_security_service(name: &str) -> bool {
    SECURITY_SERVICE_NAMES.contains(&name)
}
