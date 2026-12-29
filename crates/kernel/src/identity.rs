//! Shared security/identity state for the synthetic process.
//!
//! One process is modelled, but audit sessions, personas and coalitions are
//! still kept as shared kernel-owned tables (spec §14):
//!
//! * **Audit sessions**: `audit_sessions` is pre-populated with the default
//!   session (ASID 100000, matching `task_info(TASK_AUDIT_TOKEN)`). The audit
//!   token is the eight-word layout `(auid, euid, egid, ruid, rgid, pid, asid,
//!   pidversion)` with a consistent `pidversion` of 1.
//! * **Personas**: `personas` is pre-populated with the default persona
//!   (`DEFAULT_PERSONA_ID`) and a system-proxy persona
//!   (`SYSTEM_PROXY_PERSONA_ID`). No process *needs* a persona; the current
//!   persona defaults to the default one so queries never fail.
//! * **Coalitions**: `coalitions` is pre-populated with the kernel coalition
//!   (id 1, resource type) and the default jetsam coalition
//!   (`DEFAULT_COALITION_ID`).
//!
//! Code signing is permissive: the process is a valid platform binary with a
//! synthetic ad-hoc signature. Entitlements are returned as a real
//! `CS_GenericBlob` containing an XML plist dictionary (`CSMAGIC_EMBEDDED_ENTITLEMENTS
//! = 0xfade7171`, big-endian), so `SecTaskCopyValueForEntitlement` can parse
//! it. `debug_entitled` is false by default and gates `task_for_pid` for
//! same-uid targets; when set the entitlements plist advertises
//! `get-task-allow` and the cs flags advertise `CS_GET_TASK_ALLOW`/`CS_DEBUGGED`.
//!
//! Quarantine and xattr storage lives in the VFS; only identity-related state
//! is here. Code-signature blobs pushed by a future `fcntl(F_ADDSIGS)` can be
//! recorded with [`IdentityState::add_signature_blob`].

use std::collections::{BTreeMap, BTreeSet};

/// Darwin 20-byte cdhash length.
pub const SIGNATURE_CDHASH_LEN: usize = 20;

/// Per-process code-signing metadata applied from a parsed Mach-O embedded
/// signature (or left absent for the synthetic fallback). The fields mirror
/// what XNU's `csops` exposes: cdhash + hash type, CodeDirectory flags and
/// platform byte, identifier/team id, and embedded entitlement payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSignatureMetadata {
    /// Darwin 20-byte cdhash (`CodeDirectory` digest, truncated to 20 bytes).
    pub cdhash: [u8; SIGNATURE_CDHASH_LEN],
    /// Raw `CodeDirectory.hashType` (`1` SHA1, `2` SHA256, `3` truncated).
    pub cdhash_type: u8,
    /// Signing identifier (`CodeDirectory.identifier`).
    pub identifier: Option<String>,
    /// Team identifier, `None` for ad-hoc/unsigned binaries.
    pub team_id: Option<String>,
    /// XML entitlements payload (without the 8-byte generic-blob header).
    pub entitlements_xml: Option<Vec<u8>>,
    /// DER entitlements payload (stored, but not advertised by csops; see
    /// [`super::syscalls::codesign`] for the macOS 27 startup workaround).
    pub der_entitlements: Option<Vec<u8>>,
    /// `CodeDirectory.flags` code-signing bits.
    pub code_directory_flags: u32,
    /// `CodeDirectory.platform` byte (non-zero for platform binaries).
    pub platform: u8,
    /// `CodeDirectory.execSegFlags` (version >= 0x20400).
    pub exec_segment_flags: u64,
    /// Raw embedded signature superblob bytes, returned by `CS_OPS_BLOB`.
    pub raw_signature: Option<Vec<u8>>,
}

/// Compact snapshot of a process's code-signing identity that can travel in
/// cross-process process records. It carries the fields another task needs to
/// answer `csops_audittoken` queries (entitlements for launchd request
/// authorization, observable `cs_flags`, identity/team ids, cdhash metadata).
/// The raw signature superblob is intentionally omitted to keep process
/// publications small; local code-signing queries still use the full
/// [`CodeSignatureMetadata`] held by [`IdentityState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSignSnapshot {
    pub cs_flags: u32,
    pub validation_category: u32,
    pub signing_id: String,
    pub team_id: String,
    pub code_signature: Option<CodeSignatureMetadata>,
    pub synthetic_entitlements: Vec<String>,
    pub debug_entitled: bool,
}

impl Default for CodeSignSnapshot {
    fn default() -> Self {
        Self {
            cs_flags: crate::abi::DEFAULT_CS_FLAGS,
            validation_category: 1, // CS_VALIDATION_CATEGORY_PLATFORM
            signing_id: SYNTHETIC_SIGNING_ID.to_string(),
            team_id: SYNTHETIC_TEAM_ID.to_string(),
            code_signature: None,
            synthetic_entitlements: Vec::new(),
            debug_entitled: false,
        }
    }
}

impl CodeSignSnapshot {
    /// Reconstructs a lightweight [`IdentityState`] view used to answer
    /// read-only code-signing queries against a published remote process.
    pub fn to_identity_state(&self) -> IdentityState {
        let mut state = IdentityState::new();
        state.debug_entitled = self.debug_entitled;
        state.validation_category = self.validation_category;
        state.signing_id = self.signing_id.clone();
        state.team_id = self.team_id.clone();
        state.code_signature = self.code_signature.clone();
        state.synthetic_entitlements = self.synthetic_entitlements.iter().cloned().collect();
        state
    }
}

/// Audit token value count (`audit_token_t.val[8]`).
pub const AUDIT_TOKEN_VAL_COUNT: usize = 8;
/// `AU_DEFAUDITID`: no audit user id assigned yet.
pub const AU_DEFAUDITID: u32 = u32::MAX;
/// Default audit session id used by the synthetic process.
pub const DEFAULT_AUDIT_SESSION_ID: u32 = 100_000;
/// `proc_pidversion` reported for the single synthetic process (consistent with
/// `proc_info` flavor 17 and `csops_audittoken` validation).
pub const PID_VERSION: u32 = 1;
/// `AU_DEFAUDITSID`.
pub const AU_DEFAUDITSID: u32 = 0;
/// `AU_ASSIGN_ASID`.
pub const AU_ASSIGN_ASID: i32 = -1;
/// `AU_IPv4`.
pub const AU_IPV4: u32 = 4;

/// Default persona id (type `PERSONA_DEFAULT`).
pub const DEFAULT_PERSONA_ID: u32 = 501;
/// System-proxy persona id (type `PERSONA_SYSTEM_PROXY`).
pub const SYSTEM_PROXY_PERSONA_ID: u32 = 502;

/// `persona_type_t` values (bsd/sys/persona.h).
pub const PERSONA_GUEST: i32 = 1;
pub const PERSONA_MANAGED: i32 = 2;
pub const PERSONA_PRIV: i32 = 3;
pub const PERSONA_SYSTEM: i32 = 4;
pub const PERSONA_DEFAULT: i32 = 5;
pub const PERSONA_SYSTEM_PROXY: i32 = 6;
pub const PERSONA_SYS_EXT: i32 = 7;
pub const PERSONA_ENTERPRISE: i32 = 8;

/// `sizeof(struct kpersona_info)` on LP64 (v2 layout: 348 bytes).
pub const PERSONA_INFO_SIZE: usize = 348;
/// `PERSONA_INFO_V2`.
pub const PERSONA_INFO_VERSION: u32 = 2;
/// Byte offsets inside `struct kpersona_info`.
pub const PERSONA_INFO_OFF_VERSION: usize = 0;
pub const PERSONA_INFO_OFF_ID: usize = 4;
pub const PERSONA_INFO_OFF_TYPE: usize = 8;
pub const PERSONA_INFO_OFF_GID: usize = 12;
pub const PERSONA_INFO_OFF_NGROUPS: usize = 16;
pub const PERSONA_INFO_OFF_GROUPS: usize = 20;
pub const PERSONA_INFO_OFF_GMUID: usize = 84;
pub const PERSONA_INFO_OFF_NAME: usize = 88;
pub const PERSONA_INFO_OFF_NAME_LEN: usize = 256;
pub const PERSONA_INFO_OFF_UID: usize = 344;

/// `PERSONA_OP_*` syscall operations.
pub const PERSONA_OP_ALLOC: u32 = 1;
pub const PERSONA_OP_PALLOC: u32 = 2;
pub const PERSONA_OP_DEALLOC: u32 = 3;
pub const PERSONA_OP_GET: u32 = 4;
pub const PERSONA_OP_INFO: u32 = 5;
pub const PERSONA_OP_PIDINFO: u32 = 6;
pub const PERSONA_OP_FIND: u32 = 7;
pub const PERSONA_OP_GETPATH: u32 = 8;
pub const PERSONA_OP_FIND_BY_TYPE: u32 = 9;

/// Kernel coalition id (osfmk/mach/coalition.h).
pub const KERNEL_COALITION_ID: u64 = 1;
/// Default jetsam coalition used by the synthetic process.
pub const DEFAULT_COALITION_ID: u64 = 100;

/// `COALITION_TYPE_*`.
pub const COALITION_TYPE_RESOURCE: u32 = 0;
pub const COALITION_TYPE_JETSAM: u32 = 1;

/// `COALITION_OP_*`.
pub const COALITION_OP_CREATE: u32 = 1;
pub const COALITION_OP_TERMINATE: u32 = 2;
pub const COALITION_OP_REAP: u32 = 3;

/// `COALITION_INFO_*` flavors.
pub const COALITION_INFO_RESOURCE_USAGE: u32 = 1;
pub const COALITION_INFO_SET_NAME: u32 = 2;
pub const COALITION_INFO_SET_EFFICIENCY: u32 = 3;
pub const COALITION_INFO_GET_DEBUG_INFO: u32 = 4;

/// `COALITION_CREATE_FLAGS_*`.
pub const COALITION_CREATE_FLAGS_MASK: u32 = 0x0FF3;
pub const COALITION_CREATE_FLAGS_PRIVILEGED: u32 = 0x01;
pub const COALITION_CREATE_FLAGS_EFFICIENT: u32 = 0x02;

/// Size of `struct coalition_resource_usage`.
pub const COALITION_RESOURCE_USAGE_SIZE: usize = 45 * 8;
/// Size of `struct coalinfo_debuginfo`.
pub const COALITION_DEBUG_INFO_SIZE: usize = 32;

/// `CSMAGIC_*` code-signing blob magics (osfmk/kern/cs_blobs.h).
pub const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
pub const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
pub const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xfade_7172;
pub const CSMAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;

/// Synthetic signing identity (ad-hoc signatures have none; we report a
/// stable plausible signing id so `SecTaskCopySigningIdentifier` succeeds).
pub const SYNTHETIC_SIGNING_ID: &str = "com.macsandbox.guest";
/// Synthetic team identifier.
pub const SYNTHETIC_TEAM_ID: &str = "MACSANDBOX";

/// One entry in the persona table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaRecord {
    pub id: u32,
    pub persona_type: i32,
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub path: Option<String>,
    pub valid: bool,
}

impl PersonaRecord {
    /// Encodes the persona in the LP64 `struct kpersona_info` (348 bytes).
    pub fn encode_info(&self) -> [u8; PERSONA_INFO_SIZE] {
        let mut out = [0u8; PERSONA_INFO_SIZE];
        out[PERSONA_INFO_OFF_VERSION..PERSONA_INFO_OFF_VERSION + 4]
            .copy_from_slice(&PERSONA_INFO_VERSION.to_le_bytes());
        out[PERSONA_INFO_OFF_ID..PERSONA_INFO_OFF_ID + 4].copy_from_slice(&self.id.to_le_bytes());
        out[PERSONA_INFO_OFF_TYPE..PERSONA_INFO_OFF_TYPE + 4]
            .copy_from_slice(&self.persona_type.to_le_bytes());
        out[PERSONA_INFO_OFF_GID..PERSONA_INFO_OFF_GID + 4]
            .copy_from_slice(&self.gid.to_le_bytes());
        out[PERSONA_INFO_OFF_NGROUPS..PERSONA_INFO_OFF_NGROUPS + 4]
            .copy_from_slice(&0u32.to_le_bytes());
        out[PERSONA_INFO_OFF_GMUID..PERSONA_INFO_OFF_GMUID + 4]
            .copy_from_slice(&self.uid.to_le_bytes());
        let name = self.name.as_bytes();
        let len = name.len().min(PERSONA_INFO_OFF_NAME_LEN - 1);
        out[PERSONA_INFO_OFF_NAME..PERSONA_INFO_OFF_NAME + len].copy_from_slice(&name[..len]);
        out[PERSONA_INFO_OFF_UID..PERSONA_INFO_OFF_UID + 4]
            .copy_from_slice(&self.uid.to_le_bytes());
        out
    }
}

/// One entry in the coalition table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoalitionRecord {
    pub id: u64,
    pub coalition_type: u32,
    pub role: u32,
    pub flags: u32,
    pub name: String,
    pub terminated: bool,
    /// Opaque per-coalition policy values keyed by flavor.
    pub policy: BTreeMap<u32, u32>,
}

/// One audit session (`struct auditinfo_addr` state).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSessionRecord {
    pub asid: u32,
    pub auid: u32,
    pub mask_success: u32,
    pub mask_failure: u32,
    pub flags: u64,
    /// Synthetic Mach send right name handed out for this session (if any).
    pub port: Option<u32>,
}

impl AuditSessionRecord {
    /// Encodes the 48-byte LP64 `struct auditinfo_addr`.
    pub fn encode_addr(&self) -> [u8; 48] {
        let mut out = [0u8; 48];
        out[0..4].copy_from_slice(&self.auid.to_le_bytes());
        out[4..8].copy_from_slice(&self.mask_success.to_le_bytes());
        out[8..12].copy_from_slice(&self.mask_failure.to_le_bytes());
        // ai_termid: au_tid_addr_t { dev_t at_port; u32 at_type; u32 at_addr[4]; }
        out[12..16].copy_from_slice(&(-1i32).to_le_bytes()); // NODEV
        out[16..20].copy_from_slice(&AU_IPV4.to_le_bytes());
        out[20..36].fill(0);
        out[36..40].copy_from_slice(&(self.asid as i32).to_le_bytes());
        out[40..48].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    /// Encodes the legacy 24-byte `struct auditinfo`.
    pub fn encode_info(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[0..4].copy_from_slice(&self.auid.to_le_bytes());
        out[4..8].copy_from_slice(&self.mask_success.to_le_bytes());
        out[8..12].copy_from_slice(&self.mask_failure.to_le_bytes());
        out[12..16].copy_from_slice(&(-1i32).to_le_bytes());
        out[16..20].copy_from_slice(&0u32.to_le_bytes());
        out[20..24].copy_from_slice(&(self.asid as i32).to_le_bytes());
        out
    }
}

/// Mutable state behind launchd-relevant dynamic sysctls.
///
/// XNU lets the init process (`launchd`, pid 1) populate several kern.* strings
/// from `/System/Library/CoreServices/SystemVersion*.plist`, publish the
/// jetsam mempath and userspace-reboot state, and toggle `kern.initproc_spawned`.
/// The fields below mirror those kernel globals so a guest launchd can write
/// and read them back.
#[derive(Debug, Clone, Default)]
pub struct SysctlDynamicState {
    /// `kern.osproductversion` override written by launchd.
    pub osproductversion: Option<String>,
    /// `kern.osproductversioncompat` (ProductVersion from SystemVersionCompat).
    pub osproductversioncompat: Option<String>,
    /// `kern.osreleasetype` (ReleaseType from SystemVersion.plist).
    pub osreleasetype: Option<String>,
    /// `kern.iossupportversion`.
    pub iossupportversion: Option<String>,
    /// `kern.hostname` override.
    pub hostname: Option<String>,
    /// `kern.initproc_spawned`: set once to 1 by launchd when it reaches main.
    pub initproc_spawned: i32,
    /// `kern.roots_installed` (64-bit; set once by launchd).
    pub roots_installed: u64,
    /// `kern.userspacereboottime` (64-bit; writable by pid 1).
    pub userspacereboottime: u64,
    /// `kern.userspacerebootpurpose` (32-bit; writable by pid 1).
    pub userspacerebootpurpose: u32,
    /// `kern.willshutdown` / `kern.willuserspacereboot` /
    /// `security.mac.asp.willshutdown` flags.
    pub willshutdown: i32,
    pub willuserspacereboot: i32,
    pub asp_willshutdown: i32,
    /// `hw.mempath` (string set by launchd before spawning services).
    pub mempath: Option<String>,
    /// `kern.workload_config` (plist/string set by launchd or tests).
    pub workload_config: Option<String>,
    /// `kern.bootobjectspath` override.
    pub bootobjectspath: Option<String>,
    /// `kern.apfsprebootuuid` / `kern.bootuuid` overrides.
    pub apfsprebootuuid: Option<String>,
    pub bootuuid: Option<String>,
    /// `kern.dyld_flags` (64-bit; writable only by pid 1, default 0x80).
    pub dyld_flags: Option<u64>,
}

/// Shared identity state attached to [`crate::Kernel`].
#[derive(Debug, Clone)]
pub struct IdentityState {
    /// Launchd/dynamic sysctl state (strings and flags writable by pid 1).
    pub sysctl: SysctlDynamicState,
    /// Audit user id carried in audit tokens (default `AU_DEFAUDITID`).
    pub audit_auid: u32,
    /// Current audit session id of the process.
    pub audit_asid: u32,
    /// Process audit preselection masks.
    pub audit_mask_success: u32,
    pub audit_mask_failure: u32,
    /// Audit session table keyed by ASID.
    pub audit_sessions: BTreeMap<u32, AuditSessionRecord>,
    /// Whether kernel auditing records (validation still applies).
    pub audit_enabled: bool,
    /// Persona table keyed by persona id.
    pub personas: BTreeMap<u32, PersonaRecord>,
    pub next_persona_id: u32,
    /// Persona currently adopted by the process.
    pub current_persona: u32,
    /// Coalition table keyed by coalition id.
    pub coalitions: BTreeMap<u64, CoalitionRecord>,
    pub next_coalition_id: u64,
    /// Jetsam coalition currently adopted by the process.
    pub current_coalition: u64,
    /// Same-uid `task_for_pid`/`task_name_for_pid`/`task_inspect_for_pid`
    /// permission (the "debug entitlement"). Off by default; apps probing
    /// for debuggers must receive EPERM.
    pub debug_entitled: bool,
    /// Whether `task_for_pid` policy is DENY (only root/self); default is
    /// permissive-with-entitlement as described above.
    pub task_for_pid_deny: bool,
    /// Code-signature blobs recorded by `fcntl(F_ADDSIGS)` (not implemented
    /// here; see `crate::identity::IdentityState::add_signature_blob`).
    pub signature_blobs: Vec<Vec<u8>>,
    /// Process validation category (17 = CS_OPS_VALIDATION_CATEGORY).
    pub validation_category: u32,
    /// Synthetic signing identity / team id.
    pub signing_id: String,
    pub team_id: String,
    /// Parsed/synthetic non-default code-signature metadata; `None` keeps the
    /// deterministic synthetic fallback (platform binary, FNV cdhash).
    pub code_signature: Option<CodeSignatureMetadata>,
    /// Additional boolean `com.apple.private.*` entitlements synthesized for
    /// the process (configurable by the runtime/tests; merged into the XML
    /// entitlements plist returned by `csops(CS_OPS_ENTITLEMENTS_BLOB)`).
    pub synthetic_entitlements: BTreeSet<String>,
    /// Synthetic `csrctl` active configuration flags (default 0 = SIP on).
    pub csr_active_config: u32,
    /// CDHashes for clean-room/ad-hoc plug-in Mach-O files discovered under
    /// the writable Data plugin roots (`/Library/GPUBundles` and
    /// `/System/Library/Extensions`). Empty for normal OS-root runs, so the
    /// default trust-cache and SIP behavior stays unchanged.
    pub trusted_plugin_cdhashes: BTreeSet<[u8; 20]>,
    /// Per-thread override identity set by `settid`/`settid_with_pid`.
    pub tid_override: Option<(u32, u32)>,
    /// Jetsam/memorystatus per-process flags (basic `memorystatus_control`).
    pub memstat_managed: bool,
    pub memstat_freezable: bool,
    pub memstat_frozen: bool,
    pub memstat_swappable: bool,
    pub memstat_jetsam_lenient: bool,
    /// `system_override` active flag (stub state).
    pub system_override_active: bool,
    /// Responsible pid (`proc_set_responsible_pid`/`responsibility_get_pid_responsible_for_pid`).
    /// 0 means "the process itself"; a positive value overrides attribution.
    pub responsible_pid: i32,
}

impl Default for IdentityState {
    fn default() -> Self {
        Self::new()
    }
}

impl IdentityState {
    /// Creates the shared tables with the default audit session, the default
    /// and system-proxy personas, and the kernel/default coalitions.
    pub fn new() -> Self {
        let mut personas = BTreeMap::new();
        personas.insert(
            DEFAULT_PERSONA_ID,
            PersonaRecord {
                id: DEFAULT_PERSONA_ID,
                persona_type: PERSONA_DEFAULT,
                name: "default".to_string(),
                uid: 501,
                gid: 20,
                path: Some("/private/var/folders/zz/macsandbox-default".to_string()),
                valid: true,
            },
        );
        personas.insert(
            SYSTEM_PROXY_PERSONA_ID,
            PersonaRecord {
                id: SYSTEM_PROXY_PERSONA_ID,
                persona_type: PERSONA_SYSTEM_PROXY,
                name: "systemproxy".to_string(),
                uid: 0,
                gid: 0,
                path: Some("/private/var/folders/zz/macsandbox-systemproxy".to_string()),
                valid: true,
            },
        );

        let mut audit_sessions = BTreeMap::new();
        audit_sessions.insert(
            DEFAULT_AUDIT_SESSION_ID,
            AuditSessionRecord {
                asid: DEFAULT_AUDIT_SESSION_ID,
                auid: AU_DEFAUDITID,
                mask_success: 0,
                mask_failure: 0,
                flags: 0,
                port: None,
            },
        );

        let mut coalitions = BTreeMap::new();
        coalitions.insert(
            KERNEL_COALITION_ID,
            CoalitionRecord {
                id: KERNEL_COALITION_ID,
                coalition_type: COALITION_TYPE_RESOURCE,
                role: 0,
                flags: 0,
                name: "kernel".to_string(),
                terminated: false,
                policy: BTreeMap::new(),
            },
        );
        coalitions.insert(
            DEFAULT_COALITION_ID,
            CoalitionRecord {
                id: DEFAULT_COALITION_ID,
                coalition_type: COALITION_TYPE_JETSAM,
                role: 0,
                flags: 0,
                name: "default".to_string(),
                terminated: false,
                policy: BTreeMap::new(),
            },
        );

        Self {
            sysctl: SysctlDynamicState::default(),
            audit_auid: AU_DEFAUDITID,
            audit_asid: DEFAULT_AUDIT_SESSION_ID,
            audit_mask_success: 0,
            audit_mask_failure: 0,
            audit_sessions,
            audit_enabled: false,
            personas,
            next_persona_id: SYSTEM_PROXY_PERSONA_ID + 1,
            current_persona: DEFAULT_PERSONA_ID,
            coalitions,
            next_coalition_id: DEFAULT_COALITION_ID + 1,
            current_coalition: DEFAULT_COALITION_ID,
            debug_entitled: false,
            task_for_pid_deny: false,
            signature_blobs: Vec::new(),
            validation_category: 1, // CS_VALIDATION_CATEGORY_PLATFORM
            signing_id: SYNTHETIC_SIGNING_ID.to_string(),
            team_id: SYNTHETIC_TEAM_ID.to_string(),
            code_signature: None,
            synthetic_entitlements: BTreeSet::new(),
            csr_active_config: 0,
            trusted_plugin_cdhashes: BTreeSet::new(),
            tid_override: None,
            memstat_managed: false,
            memstat_freezable: false,
            memstat_frozen: false,
            memstat_swappable: false,
            memstat_jetsam_lenient: false,
            system_override_active: false,
            responsible_pid: 0,
        }
    }

    /// True when this process carries the debug entitlement.
    pub fn is_debug_entitled(&self) -> bool {
        self.debug_entitled
    }

    /// Grants/revokes the debug entitlement (used by runtime configuration and
    /// tests; also changes the entitlements plist accordingly).
    pub fn set_debug_entitled(&mut self, entitled: bool) {
        self.debug_entitled = entitled;
    }

    /// Records parsed code-signing metadata for this process and keeps the
    /// legacy `signing_id`/`team_id` fields in sync.
    pub fn set_code_signature(&mut self, metadata: CodeSignatureMetadata) {
        if let Some(identifier) = &metadata.identifier {
            self.signing_id = identifier.clone();
        }
        if let Some(team) = &metadata.team_id {
            self.team_id = team.clone();
        }
        self.code_signature = Some(metadata);
    }

    /// Drops real code-signing metadata, returning to the synthetic defaults.
    pub fn clear_code_signature(&mut self) {
        self.code_signature = None;
        self.signing_id = SYNTHETIC_SIGNING_ID.to_string();
        self.team_id = SYNTHETIC_TEAM_ID.to_string();
    }

    /// Adds one synthetic boolean entitlement key (for `com.apple.private.*`
    /// allowances requested by the runtime, tests or policy configuration).
    pub fn add_synthetic_entitlement(&mut self, key: impl Into<String>) {
        let key = key.into();
        if !key.is_empty() {
            self.synthetic_entitlements.insert(key);
        }
    }

    /// Replaces the synthetic entitlement key set.
    pub fn set_synthetic_entitlements<I, S>(&mut self, keys: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.synthetic_entitlements = keys
            .into_iter()
            .map(Into::into)
            .filter(|key| !key.is_empty())
            .collect();
    }

    /// Stored cdhash from parsed code-signing metadata, if any.
    pub fn stored_cdhash(&self) -> Option<[u8; SIGNATURE_CDHASH_LEN]> {
        self.code_signature.as_ref().map(|meta| meta.cdhash)
    }

    /// Stored `CodeDirectory.hashType`, or `0` for the synthetic fallback.
    pub fn stored_cdhash_type(&self) -> u8 {
        self.code_signature
            .as_ref()
            .map_or(0, |meta| meta.cdhash_type)
    }

    /// Signing identifier for `CS_OPS_IDENTITY`: real metadata absent returns
    /// the synthetic identity; real metadata without an identifier returns
    /// `None` (XNU `ENOENT`).
    pub fn signing_identifier(&self) -> Option<String> {
        match &self.code_signature {
            Some(meta) => meta.identifier.clone(),
            None => Some(self.signing_id.clone()),
        }
    }

    /// Team identifier for `CS_OPS_TEAMID`: real metadata without a team id
    /// returns `None` (XNU `ENOENT`); synthetic default returns
    /// [`SYNTHETIC_TEAM_ID`].
    pub fn team_identifier(&self) -> Option<String> {
        match &self.code_signature {
            Some(meta) => meta.team_id.clone(),
            None => Some(self.team_id.clone()),
        }
    }

    /// True when the process carries the `get-task-allow` entitlement set to
    /// true, from the debug toggle, a synthetic key, or parsed XML plist.
    pub fn has_get_task_allow(&self) -> bool {
        if self.debug_entitled || self.synthetic_entitlements.contains("get-task-allow") {
            return true;
        }
        if let Some(xml) = self
            .code_signature
            .as_ref()
            .and_then(|meta| meta.entitlements_xml.as_ref())
        {
            let text = String::from_utf8_lossy(xml);
            let needle = "<key>get-task-allow</key>";
            if let Some(pos) = text.find(needle) {
                return text[pos + needle.len()..].trim_start().starts_with("<true");
            }
        }
        false
    }

    /// True when `key` is present as an entitlement (debug toggle, synthetic
    /// set or parsed XML plist).
    pub fn has_entitlement(&self, key: &str) -> bool {
        if self.debug_entitled && key == "get-task-allow" {
            return true;
        }
        if self.synthetic_entitlements.contains(key) {
            return true;
        }
        if let Some(xml) = self
            .code_signature
            .as_ref()
            .and_then(|meta| meta.entitlements_xml.as_ref())
        {
            let escaped = xml_escape(key);
            let needle = format!("<key>{escaped}</key>");
            if String::from_utf8_lossy(xml).contains(&needle) {
                return true;
            }
        }
        false
    }

    /// Records a code-signature blob (future `fcntl(F_ADDSIGS)` hook).
    pub fn add_signature_blob(&mut self, blob: &[u8]) {
        self.signature_blobs.push(blob.to_vec());
    }

    /// `proc_set_responsible_pid` equivalent: sets the responsible pid used
    /// for originator attribution. A non-positive value clears attribution
    /// back to the process itself.
    pub fn set_responsible_pid(&mut self, pid: i32) {
        self.responsible_pid = if pid > 0 { pid } else { 0 };
    }

    /// `responsibility_get_pid_responsible_for_pid` equivalent: returns the
    /// responsible pid for `self_pid`.
    pub fn responsible_for(&self, self_pid: i32) -> i32 {
        if self.responsible_pid > 0 {
            self.responsible_pid
        } else {
            self_pid
        }
    }

    /// Audit token: eight u32s `(auid, euid, egid, ruid, rgid, pid, asid,
    /// pidversion)`.
    pub fn audit_token(
        &self,
        pid: i32,
        uid: u32,
        euid: u32,
        gid: u32,
        egid: u32,
    ) -> [u32; AUDIT_TOKEN_VAL_COUNT] {
        [
            self.audit_auid,
            euid,
            egid,
            uid,
            gid,
            pid as u32,
            self.audit_asid,
            PID_VERSION,
        ]
    }

    /// Encodes an audit token as 32 little-endian bytes.
    pub fn audit_token_bytes(
        &self,
        pid: i32,
        uid: u32,
        euid: u32,
        gid: u32,
        egid: u32,
    ) -> [u8; 32] {
        let token = self.audit_token(pid, uid, euid, gid, egid);
        let mut out = [0u8; 32];
        for (i, val) in token.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&val.to_le_bytes());
        }
        out
    }

    /// Returns the current audit session record.
    pub fn audit_session(&self) -> Option<&AuditSessionRecord> {
        self.audit_sessions.get(&self.audit_asid)
    }

    /// Returns the current audit info (`auditinfo_addr`) bytes.
    pub fn auditinfo_addr_bytes(&self) -> [u8; 48] {
        self.audit_session()
            .map(AuditSessionRecord::encode_addr)
            .unwrap_or([0u8; 48])
    }

    /// Updates the current audit session fields.
    pub fn update_audit_session(&mut self, auid: u32, asid: u32, flags: u64) {
        let record = AuditSessionRecord {
            asid,
            auid,
            mask_success: self.audit_mask_success,
            mask_failure: self.audit_mask_failure,
            flags,
            port: self.audit_sessions.get(&asid).and_then(|s| s.port),
        };
        self.audit_sessions.insert(asid, record);
        self.audit_asid = asid;
        self.audit_auid = auid;
    }

    /// Generates the XML entitlements plist for the current process.
    ///
    /// Uses parsed XML entitlements from the binary's code signature when
    /// present, otherwise an empty plist dictionary. Synthetic boolean
    /// entitlements (the debug `get-task-allow` toggle and any
    /// `synthetic_entitlements` keys) are merged in.
    pub fn entitlements_plist(&self) -> Vec<u8> {
        let mut xml = match self
            .code_signature
            .as_ref()
            .and_then(|meta| meta.entitlements_xml.as_ref())
            .filter(|payload| !payload.is_empty())
        {
            Some(payload) => String::from_utf8_lossy(payload).into_owned(),
            None => concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
                "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" ",
                "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
                "<plist version=\"1.0\"><dict/></plist>\n"
            )
            .to_string(),
        };
        if self.debug_entitled {
            xml = insert_entitlement(&xml, "get-task-allow");
        }
        for key in &self.synthetic_entitlements {
            xml = insert_entitlement(&xml, key);
        }
        xml.into_bytes()
    }

    /// `CS_OPS_ENTITLEMENTS_BLOB`: `CS_GenericBlob` with big-endian magic and
    /// length followed by the XML plist.
    pub fn entitlements_blob(&self) -> Vec<u8> {
        cs_generic_blob(CSMAGIC_EMBEDDED_ENTITLEMENTS, &self.entitlements_plist())
    }

    /// `CS_OPS_DER_ENTITLEMENTS_BLOB`: a `CS_GenericBlob` carrying the stored
    /// DER payload or a minimal empty ASN.1 sequence `30 00` fallback. (csops
    /// still reports no DER blob by default; see `codesign.rs`.)
    pub fn der_entitlements_blob(&self) -> Vec<u8> {
        let payload = self
            .code_signature
            .as_ref()
            .and_then(|meta| meta.der_entitlements.as_deref())
            .unwrap_or(&[0x30, 0x00]);
        cs_generic_blob(CSMAGIC_EMBEDDED_DER_ENTITLEMENTS, payload)
    }

    /// `CS_OPS_BLOB`: the raw embedded-signature superblob when parsed from a
    /// real Mach-O signature (or recorded by `fcntl(F_ADDSIGS)`), otherwise a
    /// synthetic superblob wrapper containing the entitlements blob.
    pub fn code_signature_blob(&self) -> Vec<u8> {
        if let Some(blob) = self.signature_blobs.last() {
            return blob.clone();
        }
        if let Some(raw) = self
            .code_signature
            .as_ref()
            .and_then(|meta| meta.raw_signature.as_ref())
        {
            return raw.clone();
        }
        let ent = self.entitlements_blob();
        // CS_SuperBlob: magic (BE), length (BE), count (BE), then index entries
        // { type (BE), offset (BE) }; one entry pointing at the entitlements.
        let header_len = 12 + 8;
        let total = header_len + ent.len();
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
        out.extend_from_slice(&(total as u32).to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&CSMAGIC_EMBEDDED_ENTITLEMENTS.to_be_bytes());
        out.extend_from_slice(&(header_len as u32).to_be_bytes());
        out.extend_from_slice(&ent);
        out
    }
}

/// Escapes the XML metacharacters used in entitlement keys.
fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Inserts `<key>name</key><true/>` into an XML plist dictionary unless the
/// key is already present. Handles both `<dict/>` and `<dict>` forms.
fn insert_entitlement(xml: &str, name: &str) -> String {
    let escaped = xml_escape(name);
    let entry = format!("<key>{escaped}</key><true/>");
    if xml.contains(&format!("<key>{escaped}</key>")) {
        return xml.to_string();
    }
    if let Some(pos) = xml.find("<dict/>") {
        let mut out = String::with_capacity(xml.len() + entry.len() + 5);
        out.push_str(&xml[..pos]);
        out.push_str("<dict>");
        out.push_str(&entry);
        out.push_str("</dict>");
        out.push_str(&xml[pos + "<dict/>".len()..]);
        return out;
    }
    if let Some(pos) = xml.find("<dict>") {
        let insert = pos + "<dict>".len();
        let mut out = String::with_capacity(xml.len() + entry.len());
        out.push_str(&xml[..insert]);
        out.push_str(&entry);
        out.push_str(&xml[insert..]);
        return out;
    }
    if let Some(pos) = xml.find("<dict ")
        && let Some(rel) = xml[pos..].find('>')
    {
        let insert = pos + rel + 1;
        let mut out = String::with_capacity(xml.len() + entry.len());
        out.push_str(&xml[..insert]);
        out.push_str(&entry);
        out.push_str(&xml[insert..]);
        return out;
    }
    xml.to_string()
}

/// Builds a big-endian `CS_GenericBlob`: magic, total length, payload.
pub fn cs_generic_blob(magic: u32, payload: &[u8]) -> Vec<u8> {
    let total = 8 + payload.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&magic.to_be_bytes());
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}
