//! Synthetic security state: code-signature metadata, `csrctl`, audit ids and
//! legacy audit records.
//!
//! This module owns the kernel side of the synthetic code-signing/AMFI model:
//!
//! * [`Kernel::apply_code_signature`] installs metadata parsed from a main
//!   binary's embedded Mach-O signature (cdhash/hash type, identifier, team
//!   id, XML/DER entitlements, CodeDirectory flags) into the process identity
//!   and derives the observable `cs_flags`. With no metadata, [`csops`]
//!   keeps the historical deterministic platform-binary fallback.
//! * [`Kernel::csrctl_dispatch`] implements `csrctl(483)` against a synthetic
//!   active configuration (default `0` = SIP fully enabled; configurable via
//!   [`Kernel::set_csr_active_config`] for tests/runtime policy).
//! * `getauid`/`setauid` (353/354) and the legacy `getaudit`/`setaudit`
//!   (355/356) slot share the same audit session table and token fields as
//!   `getaudit_addr`/`setaudit_addr` (357/358).
//!
//! [`csops`]: super::codesign
//! [`Kernel::apply_code_signature`]: Kernel::apply_code_signature

use macsandbox_arch::GuestState;

use super::ext_abi::*;
use super::{return_error, return_value};
use crate::Kernel;
use crate::abi::*;
use crate::identity::{
    AU_ASSIGN_ASID, AU_DEFAUDITSID, CodeSignatureMetadata, DEFAULT_AUDIT_SESSION_ID,
};

/// CodeDirectory flag bits that are meaningful as observable `cs_flags`
/// (`cs_blobs.h`). CS_VALID/CS_PLATFORM_BINARY/CS_GET_TASK_ALLOW/CS_DEBUGGED
/// are derived separately.
const CODE_DIRECTORY_TO_CS: u32 = CS_ADHOC
    | CS_INSTALLER
    | CS_FORCED_LV
    | CS_HARD
    | CS_KILL
    | CS_CHECK_EXPIRATION
    | CS_RESTRICT
    | CS_ENFORCEMENT
    | CS_REQUIRE_LV
    | CS_RUNTIME
    | CS_LINKER_SIGNED;

impl Kernel {
    // -----------------------------------------------------------------------
    // Synthetic code-signing metadata
    // -----------------------------------------------------------------------

    /// Installs parsed Mach-O code-signing metadata for the current process.
    ///
    /// The observable flags start from the permissive synthetic baseline
    /// (`CS_VALID | CS_PLATFORM_BINARY`), then add CodeDirectory flags present
    /// in the signature (`CS_HARD`, `CS_KILL`, `CS_RESTRICT`, `CS_RUNTIME`,
    /// `CS_ADHOC`, ...). Real binaries without a `get-task-allow` entitlement
    /// keep that flag clear unless the runtime enables the debug toggle.
    pub fn apply_code_signature(&mut self, metadata: CodeSignatureMetadata) {
        let mut flags = DEFAULT_CS_FLAGS | CS_VALID | CS_PLATFORM_BINARY;
        flags |= metadata.code_directory_flags & CODE_DIRECTORY_TO_CS;
        if metadata.platform != 0 {
            flags |= CS_PLATFORM_BINARY;
        }
        self.cs_flags = flags;
        self.identity.validation_category = if metadata.platform != 0 {
            CS_VALIDATION_CATEGORY_PLATFORM
        } else {
            0 // CS_VALIDATION_CATEGORY_INVALID
        };
        self.identity.set_code_signature(metadata);
    }

    /// Drops parsed code-signing metadata and restores the synthetic defaults.
    pub fn clear_code_signature(&mut self) {
        self.cs_flags = DEFAULT_CS_FLAGS;
        self.identity.validation_category = CS_VALIDATION_CATEGORY_PLATFORM;
        self.identity.clear_code_signature();
    }

    /// Returns a compact code-signing snapshot of this process for the process
    /// record published to other workers. The raw signature superblob is
    /// dropped to keep publications small.
    pub fn code_sign_snapshot(&self) -> crate::identity::CodeSignSnapshot {
        let code_signature = self.identity.code_signature.clone().map(|mut meta| {
            meta.raw_signature = None;
            meta
        });
        crate::identity::CodeSignSnapshot {
            cs_flags: self.cs_flags,
            validation_category: self.identity.validation_category,
            signing_id: self.identity.signing_id.clone(),
            team_id: self.identity.team_id.clone(),
            code_signature,
            synthetic_entitlements: self
                .identity
                .synthetic_entitlements
                .iter()
                .cloned()
                .collect(),
            debug_entitled: self.identity.debug_entitled,
        }
    }

    /// Replaces the synthetic boolean entitlement keys merged into
    /// `CS_OPS_ENTITLEMENTS_BLOB`.
    pub fn set_synthetic_entitlements<I, S>(&mut self, keys: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.identity.set_synthetic_entitlements(keys);
    }

    /// Adds one synthetic boolean entitlement key.
    pub fn add_synthetic_entitlement(&mut self, key: impl Into<String>) {
        self.identity.add_synthetic_entitlement(key);
    }

    /// Reads `MACSANDBOX_ENTITLEMENTS` (comma- or whitespace-separated keys)
    /// and adds each as a synthetic boolean entitlement. Used by the CLI to
    /// grant `com.apple.private.*` allowances to launchd/daemons without
    /// changing default deterministic behavior.
    pub fn apply_synthetic_entitlements_env(&mut self) {
        let Ok(value) = std::env::var("MACSANDBOX_ENTITLEMENTS") else {
            return;
        };
        for key in value.split([',', ' ', '\t', '\n']) {
            let key = key.trim();
            if !key.is_empty() {
                self.identity.add_synthetic_entitlement(key);
            }
        }
    }

    // -----------------------------------------------------------------------
    // csrctl (483)
    // -----------------------------------------------------------------------

    /// Sets the synthetic `csrctl(CSR_SYSCALL_GET_ACTIVE_CONFIG)` flags. A
    /// value of `0` (the default) reports SIP fully enabled.
    pub fn set_csr_active_config(&mut self, config: u32) {
        self.identity.csr_active_config = config & CSR_VALID_FLAGS;
    }

    /// Returns the synthetic active CSR configuration. When a plugin-bundle
    /// trust overlay is active (clean-room bundles exist under the writable
    /// Data plugin roots), `CSR_ALLOW_UNRESTRICTED_FS` is reported so guest
    /// trust checks accept `/Library/GPUBundles` on the Data volume.
    pub fn csr_active_config(&self) -> u32 {
        let mut config = self.identity.csr_active_config & CSR_VALID_FLAGS;
        if self.plugin_trust_active() {
            config |= CSR_ALLOW_UNRESTRICTED_FS;
        }
        config
    }

    /// Registers one clean-room plugin Mach-O CDHash in the scoped synthetic
    /// trust cache used by `__mac_syscall("AMFI", 95, ...)`.
    pub fn trust_plugin_cdhash(&mut self, cdhash: [u8; 20]) {
        self.identity.trusted_plugin_cdhashes.insert(cdhash);
    }

    /// Removes all plugin-overlay CDHashes, restoring the default empty trust
    /// cache and SIP-enabled CSR configuration.
    pub fn clear_plugin_trust(&mut self) {
        self.identity.trusted_plugin_cdhashes.clear();
    }

    /// True when at least one clean-room plugin CDHash is in the scoped trust
    /// overlay.
    pub fn plugin_trust_active(&self) -> bool {
        !self.identity.trusted_plugin_cdhashes.is_empty()
    }

    /// True when `cdhash` (20 bytes, or a longer buffer whose first 20 bytes
    /// are the Darwin CDHash) is in the scoped plugin trust overlay.
    pub fn plugin_cdhash_trusted(&self, cdhash: &[u8]) -> bool {
        if cdhash.len() < 20 {
            return false;
        }
        let digest: [u8; 20] = cdhash[..20].try_into().expect("20-byte CDHash");
        self.identity.trusted_plugin_cdhashes.contains(&digest)
    }

    /// Number of distinct plugin CDHashes currently trusted by the overlay.
    pub fn trusted_plugin_cdhash_count(&self) -> usize {
        self.identity.trusted_plugin_cdhashes.len()
    }

    /// Synthetic `csr_check(mask)`: succeeds when every requested flag is set
    /// in the active configuration (or `mask == 0`).
    pub fn csr_check_mask(&self, mask: u32) -> bool {
        if mask == 0 {
            return true;
        }
        if mask & CSR_ALLOW_DEVICE_CONFIGURATION != 0 {
            // No synthetic config-mode boot is ever active.
            return false;
        }
        let mut config = self.csr_active_config();
        // XNU derives kernel-debugger allowance from untrusted-kext or
        // Apple-internal allowances (SIP disabled proxy).
        if config & (CSR_ALLOW_UNTRUSTED_KEXTS | CSR_ALLOW_APPLE_INTERNAL) != 0 {
            config |= CSR_ALLOW_KERNEL_DEBUGGER;
        }
        (config & mask) == mask
    }

    /// `csrctl(483)`: `(uint32_t op, void *useraddr, size_t usersize)`.
    ///
    /// Matches XNU's `kern_csr.c`: `CSR_SYSCALL_CHECK` (0) reads a 4-byte mask
    /// and returns `EPERM` when it is not granted; `CSR_SYSCALL_GET_ACTIVE_CONFIG`
    /// (1) copies out the active configuration; null buffers or wrong sizes
    /// return `EINVAL`; unknown ops return `ENOSYS`.
    pub(crate) fn csrctl_dispatch(&mut self, state: &mut GuestState) {
        let op = state.x[0] as u32;
        let useraddr = state.x[1];
        let usersize = state.x[2];
        if useraddr == 0 || usersize != 4 {
            return_error(state, EINVAL);
            return;
        }
        match op {
            CSR_SYSCALL_CHECK => {
                let Some(bytes) = self.memory.read_bytes(useraddr, 4) else {
                    return_error(state, EFAULT);
                    return;
                };
                let mask = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                if self.csr_check_mask(mask) {
                    return_value(state, 0);
                } else {
                    return_error(state, EPERM);
                }
            }
            CSR_SYSCALL_GET_ACTIVE_CONFIG => {
                let config = self.csr_active_config();
                if !self.memory.write_u32(useraddr, config) {
                    return_error(state, EFAULT);
                } else {
                    return_value(state, 0);
                }
            }
            _ => return_error(state, ENOSYS),
        }
    }

    // -----------------------------------------------------------------------
    // getauid / setauid (353 / 354)
    // -----------------------------------------------------------------------

    /// `getauid(353)`: `(au_id_t *auid)`.
    pub(crate) fn sys_getauid(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        if addr == 0 || !self.memory.write_u32(addr, self.identity.audit_auid) {
            return_error(state, EFAULT);
        } else {
            return_value(state, 0);
        }
    }

    /// `setauid(354)`: `(au_id_t *auid)`. Root only, updates the audit session
    /// user id (assigning an ASID when the session is still `AU_DEFAUDITSID`).
    pub(crate) fn sys_setauid(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        if addr == 0 {
            return_error(state, EFAULT);
            return;
        }
        let Some(bytes) = self.memory.read_bytes(addr, 4) else {
            return_error(state, EFAULT);
            return;
        };
        if self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        let auid = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let asid = if self.identity.audit_asid == AU_DEFAUDITSID {
            self.identity.audit_asid.wrapping_add(1).max(1)
        } else {
            self.identity.audit_asid
        };
        let flags = self
            .identity
            .audit_session()
            .map_or(0, |session| session.flags);
        self.identity.update_audit_session(auid, asid, flags);
        return_value(state, 0);
    }

    // -----------------------------------------------------------------------
    // Legacy getaudit / setaudit (355 / 356)
    // -----------------------------------------------------------------------

    /// `getaudit(355)`: `(struct auditinfo *addr[, int length])`.
    ///
    /// Modern XNU reports `nosys` here, but older clients still call the
    /// 24-byte `struct auditinfo` flavor. Accepts a zero/omitted length as 24
    /// bytes and copies the legacy encoding of the current audit session.
    pub(crate) fn sys_getaudit_legacy(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        let length = state.x[1] as i32;
        if addr == 0 {
            return_error(state, EFAULT);
            return;
        }
        let bytes = self
            .identity
            .audit_session()
            .map(|session| session.encode_info())
            .unwrap_or([0u8; 24]);
        let n = if length <= 0 {
            bytes.len()
        } else {
            (length as usize).min(bytes.len())
        };
        if !self.memory.write_bytes(addr, &bytes[..n]) {
            return_error(state, EFAULT);
        } else {
            return_value(state, 0);
        }
    }

    /// `setaudit(356)`: `(struct auditinfo *addr[, int length])`. Root only;
    /// updates the shared audit session from the legacy 24-byte structure.
    pub(crate) fn sys_setaudit_legacy(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        let length = state.x[1] as i32;
        if addr == 0 {
            return_error(state, EFAULT);
            return;
        }
        let n = if length <= 0 { 24 } else { length as usize };
        if n < 24 {
            return_error(state, EINVAL);
            return;
        }
        let Some(bytes) = self.memory.read_bytes(addr, 24) else {
            return_error(state, EFAULT);
            return;
        };
        if self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        let auid = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        self.identity.audit_mask_success =
            u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        self.identity.audit_mask_failure =
            u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let asid_arg = i32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let asid = if asid_arg == AU_ASSIGN_ASID || asid_arg == 0 {
            if asid_arg == AU_ASSIGN_ASID {
                let mut next = self.identity.audit_asid.wrapping_add(1);
                if next == 0 || next == DEFAULT_AUDIT_SESSION_ID {
                    next = DEFAULT_AUDIT_SESSION_ID + 1;
                }
                next
            } else {
                DEFAULT_AUDIT_SESSION_ID
            }
        } else {
            asid_arg as u32
        };
        let flags = self
            .identity
            .audit_session()
            .map_or(0, |session| session.flags);
        self.identity.update_audit_session(auid, asid, flags);
        return_value(state, 0);
    }
}
