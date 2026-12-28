//! Synthetic `configd` / SystemConfiguration dynamic-store service.
//!
//! SystemConfiguration's `SCDynamicStoreCreate` resolves the Mach bootstrap
//! service `com.apple.SystemConfiguration.configd` before creating a store.
//! In a standalone sandbox run there is no real configd process; expose a
//! reserved synthetic port so the framework can create stores and issue its
//! dynamic-store requests, which the kernel acknowledges locally.

/// Bootstrap name used by SystemConfiguration's dynamic store.
pub const CONFIGD_SERVICE_NAME: &str = "com.apple.SystemConfiguration.configd";

/// Reserved bridge node id for the synthetic configd port.
pub const CONFIGD_SYNTHETIC_NODE: u32 = 0xFFFF_FFF8;
/// Global port id handed out by bootstrap lookup for configd.
pub const CONFIGD_SYNTHETIC_GID: u64 = (CONFIGD_SYNTHETIC_NODE as u64) << 32 | 1;
/// Session/server port returned by the configd create-session reply.
pub const CONFIGD_SESSION_SYNTHETIC_GID: u64 = (CONFIGD_SYNTHETIC_NODE as u64) << 32 | 2;
/// `SCDynamicStore` session-create MIG routine id.
pub const CONFIGD_MIG_CREATE_SESSION: i32 = 0x4e20;
