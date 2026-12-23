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

use std::collections::BTreeMap;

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
    /// The default is a valid empty dictionary; when the debug entitlement is
    /// active the plist advertises `get-task-allow=true`.
    pub fn entitlements_plist(&self) -> Vec<u8> {
        if self.debug_entitled {
            concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
                "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" ",
                "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
                "<plist version=\"1.0\"><dict>",
                "<key>get-task-allow</key><true/>",
                "</dict></plist>\n"
            )
            .as_bytes()
            .to_vec()
        } else {
            concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
                "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" ",
                "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
                "<plist version=\"1.0\"><dict/></plist>\n"
            )
            .as_bytes()
            .to_vec()
        }
    }

    /// `CS_OPS_ENTITLEMENTS_BLOB`: `CS_GenericBlob` with big-endian magic and
    /// length followed by the XML plist.
    pub fn entitlements_blob(&self) -> Vec<u8> {
        cs_generic_blob(CSMAGIC_EMBEDDED_ENTITLEMENTS, &self.entitlements_plist())
    }

    /// `CS_OPS_DER_ENTITLEMENTS_BLOB`: a `CS_GenericBlob` carrying a minimal
    /// DER payload (empty ASN.1 sequence `30 00`; documented stub).
    pub fn der_entitlements_blob(&self) -> Vec<u8> {
        cs_generic_blob(CSMAGIC_EMBEDDED_DER_ENTITLEMENTS, &[0x30, 0x00])
    }

    /// `CS_OPS_BLOB`: an embedded-signature superblob wrapper containing the
    /// entitlements blob. If a real blob was recorded by a signature hook it
    /// is returned instead.
    pub fn code_signature_blob(&self) -> Vec<u8> {
        if let Some(blob) = self.signature_blobs.last() {
            return blob.clone();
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

/// Builds a big-endian `CS_GenericBlob`: magic, total length, payload.
pub fn cs_generic_blob(magic: u32, payload: &[u8]) -> Vec<u8> {
    let total = 8 + payload.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&magic.to_be_bytes());
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}
