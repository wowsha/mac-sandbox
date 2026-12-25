//! Sysctl engine: `sysctl` (202), `sysctlbyname` (274), `sysctlnametomib`.
//!
//! Covers XNU's name-to-MIB node `[0, 3]`, the name/next enumeration nodes
//! `[0, 1]`/`[0, 2]`, and the `kern.*`, `hw.*`, `machdep.cpu.*`, `vm.*`,
//! `security.mac.amfi.*`, `net.link.generic.system.ifcount`, `user.*` and
//! process-inspection entries described in spec §12.
//!
//! Identity profile (VirtualMac2,1): `hw.model`/`hw.target`/`hw.product` =
//! `VirtualMac2,1`, `hw.cputype` = ARM64, `hw.cpusubtype` = 2, `hw.cpufamily`
//! = 0x2876f5b5, `kern.hv_vmm_present` = 1, one CPU, 8 GiB, 16 KiB pages, 128
//! byte cache lines. The kernel clock uses Apple Silicon's 24 MHz timebase
//! ticks (`mach_timebase_info` is `{125,3}`, see `syscalls::time`), so
//! `hw.tbfrequency` = 24_000_000 and `thread_selfusage` ticks are timebase
//! ticks; this is kept consistent between the timebase trap, counter
//! registers and sysctls.
//!
//! ARM optional features are advertised to match what guest code can actually
//! execute: a `FEAT_*` entry is 1 only when its instructions are implemented
//! by the Dynarmic decoder/translator or by the runtime fallback in
//! `crates/runtime/src/pac.rs` (and `lse_atomics.rs`), and 0 when not (or only
//! partially) implemented. Advertised extensions:
//!
//! * Dynarmic: `FEAT_CRC32`, `FEAT_AES`, `FEAT_PMULL` (64-bit form),
//!   `FEAT_SHA1`, `FEAT_SHA256`, `FEAT_SHA3`, `FEAT_SHA512`, `FEAT_SM3`,
//!   `FEAT_SM4`, `FEAT_DotProd`, `FEAT_FCMA` (single/double precision),
//!   `FEAT_FlagM` (`CFINV`/`RMIF`), `FEAT_FlagM2` (`XAFlag`/`AXFlag`) and
//!   `FEAT_DPB` (`DC CVAP`, a cache-maintenance no-op here).
//! * Runtime fallback: `FEAT_LSE` (host atomics), `FEAT_LSE2` (unaligned
//!   1/2/4/8-byte atomics within a 16-byte block), `FEAT_PAuth` (register,
//!   load/store and branch forms; hint-space forms are NOPs in Dynarmic's
//!   generic `HINT` decoder), `FEAT_LRCPC` (`LDAPR*`), `FEAT_LRCPC2`
//!   (`LDAPUR*`/`STLUR*`), `FEAT_FlagM` (`SETF8`/`SETF16`), `FEAT_SB`,
//!   `FEAT_DPB2` (`DC CVADP`) and `FEAT_PACIMP` (`PACGA`).
//! * Not advertised: `FEAT_FP16` is only partial (scalar/vector half
//!   arithmetic is missing; half forms of FCMA are therefore gated by
//!   `FEAT_FP16=0`), and `FEAT_RDM`, `FEAT_FHM`, `FEAT_JSCVT`,
//!   `FEAT_FRINTTS`, `FEAT_PAuth2`, `FEAT_FPAC`, `FEAT_FPACCOMBINE`,
//!   `FEAT_SPECRES`, `FEAT_AFP`, `FEAT_DIT`, `FP_SyncExceptions`, `FEAT_ECV`,
//!   `FEAT_RPRES`, `FEAT_WFxT`, `FEAT_BF16`, `FEAT_I8MM`, `FEAT_CSV2`,
//!   `FEAT_CSV3`, `FEAT_SME`/`FEAT_SME2`/`SME_*` are 0.
//!
//! Deprecated `hw.optional.armv8_*` names mirror their `FEAT_*` equivalents:
//! `armv8_1_atomics`=`FEAT_LSE`, `armv8_crc32`=`FEAT_CRC32`,
//! `armv8_2_fhm`/`armv8_2_fhm_alt`=`FEAT_FHM`,
//! `armv8_2_sha512`=`FEAT_SHA512`, `armv8_2_sha3`=`FEAT_SHA3`,
//! `armv8_3_compnum`=`FEAT_FCMA`, `armv8_gpi`=`FEAT_PACIMP`.
//! Unknown feature names return `ENOENT`.
//!
//! Output semantics follow BSD `oldp`/`oldlenp`: `oldp == NULL` is a size
//! query (`*oldlenp = needed`, success); a short buffer receives the prefix,
//! `*oldlenp` is set to the full needed size, and `ENOMEM` is returned.
//! Absent names/MIBs return `ENOENT`. Values are read-only (writes return
//! `EPERM`), except `kern.tfp.policy` which accepts 0 (DENY) or 2 (DEFAULT).

use std::fmt::Write as _;

use macsandbox_arch::GuestState;

use super::{TrapKind, return_error, return_value, trace_detail, trace_detail_enabled};
use crate::Kernel;
use crate::abi::*;
use crate::process::ProcessRecord;

// Existing synthetic OID_AUTO second-level IDs (kept stable).
pub(crate) const KERN_MIB_OSPRODUCTVERSION: i32 = 1000;
pub(crate) const KERN_MIB_DYLD_FLAGS: i32 = 1001;
pub(crate) const KERN_MIB_TSCM_ENABLE: i32 = 1002;
pub(crate) const KERN_MIB_TSCM_AVAILABLE: i32 = 1003;
pub(crate) const KERN_MIB_SECURE_KERNEL: i32 = 1004;
pub(crate) const KERN_MIB_HV_VMM_PRESENT: i32 = 1005;
pub(crate) const KERN_MIB_PROCNAME: i32 = 1006;
pub(crate) const KERN_MIB_BOOTARGS: i32 = 1007;
pub(crate) const KERN_MIB_LOCKDOWN_MODE_STATE: i32 = 1008;
pub(crate) const KERN_MIB_IOSSUPPORTVERSION: i32 = 1009;
pub(crate) const KERN_MIB_OSVARIANT_STATUS: i32 = 1010;
pub(crate) const KERN_MIB_MONOTONICCLOCK_USECS: i32 = 1011;
pub(crate) const KERN_MIB_WQ_MAX_THREADS: i32 = 1012;
pub(crate) const KERN_MIB_WQ_MAX_CONSTRAINED_THREADS: i32 = 1013;
pub(crate) const KERN_MIB_AMFI_DEVELOPER_MODE: i32 = 1014;
pub(crate) const KERN_MIB_AMFI_UNSIGNED_POLICY: i32 = 1015;
pub(crate) const KERN_MIB_UUID: i32 = 1016;
pub(crate) const KERN_MIB_BOOTSESSIONUUID: i32 = 1017;
pub(crate) const KERN_MIB_WAKETIME: i32 = 1018;
pub(crate) const KERN_MIB_OSBUILDCONFIG: i32 = 1019;
// Launchd-relevant dynamic sysctls (synthetic OID_AUTO ids; names match XNU).
pub(crate) const KERN_MIB_OSPRODUCTVERSIONCOMPAT: i32 = 1022;
pub(crate) const KERN_MIB_OSRELEASETYPE: i32 = 1023;
pub(crate) const KERN_MIB_INITPROC_SPAWNED: i32 = 1024;
pub(crate) const KERN_MIB_ROOTS_INSTALLED: i32 = 1025;
pub(crate) const KERN_MIB_USERSPACEREBOOTPURPOSE: i32 = 1026;
pub(crate) const KERN_MIB_USERSPACEREBOOTTIME: i32 = 1027;
pub(crate) const KERN_MIB_WILLSHUTDOWN: i32 = 1028;
pub(crate) const KERN_MIB_WILLUSERSPACEREBOOT: i32 = 1029;
pub(crate) const KERN_MIB_APFSPREBOOTUUID: i32 = 1030;
pub(crate) const KERN_MIB_BOOTUUID: i32 = 1031;
pub(crate) const KERN_MIB_BOOTOBJECTSPATH: i32 = 1032;
pub(crate) const KERN_MIB_NETBOOT: i32 = 1033;
pub(crate) const KERN_MIB_MINIMALBOOT: i32 = 1034;
pub(crate) const KERN_MIB_SERVERPERFMODE: i32 = 1035;
pub(crate) const KERN_MIB_WORKLOAD_CONFIG: i32 = 1036;
pub(crate) const KERN_MIB_SYSCALL_REJECTION_MASKS: i32 = 1037;
pub(crate) const KERN_MIB_ASP_WILLSHUTDOWN: i32 = 1038;
pub(crate) const KERN_MIB_AMFI_ALLOW_ONLY_PLATFORM: i32 = 1039;
pub(crate) const KERN_MIB_SANDCASTLE_ENABLED: i32 = 1040;
pub(crate) const KERN_MIB_SHARED_REGION_PIVOT: i32 = 1041;
pub(crate) const KERN_MIB_SINGLEUSER: i32 = 1042;
pub(crate) const KERN_MIB_EXCLAVES_STATUS: i32 = 1043;
pub(crate) const KERN_MIB_EXCLAVES_BOOT_STAGE: i32 = 1044;
pub(crate) const KERN_MIB_EXCLAVES_RELAXED_REQUIREMENTS: i32 = 1045;
pub(crate) const KERN_MIB_LOCKDOWN_MODE_STATE_PUBLIC: i32 = 1046;
pub(crate) const KERN_MIB_SYSV_BASE: i32 = 1200;

const KERN_ARGMAX: i32 = 8;
const KERN_MAXVNODES: i32 = 5;
const KERN_HOSTID: i32 = 11;
const KERN_IPC: i32 = 32;
const KERN_PROC_MIB: i32 = 14;
const KERN_SYSV: i32 = 42;
const KERN_PROCARGS: i32 = 38;
const KERN_PROCARGS2: i32 = 49;
const KERN_TFP: i32 = 61;
const KERN_SPECULATIVE_READS: i32 = 64;
const KERN_SAFEBOOT: i32 = 66;
const KERN_TFP_POLICY: i32 = 1;
const CTL_NET: i32 = 4;

const KERN_PROC_ALL: i32 = 0;
const KERN_PROC_PID: i32 = 1;
const KERN_PROC_UID: i32 = 5;
const KERN_PROC_RUID: i32 = 6;
/// Historical BSD `kern.proc.pathname` sub-command (current process path).
const KERN_PROC_PATHNAME: i32 = 12;
const CTL_VM: i32 = 2;
const CTL_USER: i32 = 8;
const VM_LOADAVG: i32 = 2;
const VM_SWAPUSAGE: i32 = 5;

const HW_MIB_CPUTYPE: i32 = 1000;
const HW_MIB_CPUSUBTYPE: i32 = 1001;
const HW_MIB_CPUFAMILY: i32 = 1002;
const HW_MIB_ACTIVECPU: i32 = 1003;
const HW_MIB_LOGICALCPU: i32 = 1004;
const HW_MIB_PHYSICALCPU: i32 = 1005;
const HW_MIB_LOGICALCPU_MAX: i32 = 1006;
const HW_MIB_PHYSICALCPU_MAX: i32 = 1007;
const HW_MIB_CPU64BIT_CAPABLE: i32 = 1008;
const HW_MIB_OPTIONAL_ARM64: i32 = 1009;
const HW_MIB_EPHEMERAL_STORAGE: i32 = 1010;
const HW_MIB_PAGESIZE32: i32 = 1011;
const HW_MIB_FLOATINGPOINT: i32 = 1012;
const HW_MIB_OSENVIRONMENT: i32 = 1013;
const HW_MIB_MEMPATH: i32 = 1014;
/// Device-tree `jetsam-properties-product-type` fallback (VirtualMac2,1).
const HW_MIB_JETSAM_PRODUCT_TYPE: i32 = 1015;
const HW_MIB_NPERFLEVELS: i32 = 1299;
const HW_MIB_OPTIONAL_ARM_FEAT: i32 = 1100;
const HW_MIB_OPTIONAL_ARMV8: i32 = 1200;
const HW_MIB_PERFLEVEL0: i32 = 1300;
const HW_MIB_PERFLEVEL1: i32 = 1400;
const HW_L3CACHESIZE: i32 = 21;
const HW_L2SETTINGS: i32 = 19;

const MACHDEP_CPU_BRAND_STRING: i32 = 1;
const MACHDEP_CPU_CORE_COUNT: i32 = 2;
const MACHDEP_CPU_THREAD_COUNT: i32 = 3;

// Synthetic vm OID_AUTO ids.
const VM_MIB_PAGE_FREE_COUNT: i32 = 2001;
const VM_MIB_MEMORY_PRESSURE: i32 = 2002;
const VM_MIB_PAGE_FREE_TARGET: i32 = 2003;

// Synthetic security.mac.amfi ids are under CTL_KERN above.
const NET_LINK_GENERIC_SYSTEM_IFCOUNT: &[i32] = &[CTL_NET, 18, 0, 1, 5];
/// Deterministic Preboot/recovery volume UUID exposed by
/// `kern.apfsprebootuuid` (canonical uppercase string form).
const APFS_PREBOOT_UUID_STR: &str = "00000000-0000-4000-8000-000000000001";

/// `hw.optional.arm.FEAT_*` names and values. Each 1 must be backed by the
/// Dynarmic decoder/translator or by the runtime fallback (see the module
/// documentation for the full audit); entries are ordered so existing MIB ids
/// (`HW_MIB_OPTIONAL_ARM_FEAT + index`) stay stable, with newly added names
/// appended at the end.
pub(crate) const ARM_FEATURES: &[(&str, i32)] = &[
    ("FEAT_LSE", 1),          // runtime pac.rs LSE + lse_atomics host atomics
    ("FEAT_LSE2", 1),         // unaligned 1/2/4/8-byte atomics within a 16-byte block
    ("FEAT_SB", 1),           // runtime pac.rs no-op
    ("FEAT_PAuth", 1),        // runtime pac.rs register/load-store/branch PAC
    ("FEAT_PAuth2", 0),       // enhanced PAC not modeled
    ("FEAT_FPAC", 0),         // auth failure never traps
    ("FEAT_FPACCOMBINE", 0),  // auth failure never traps
    ("FEAT_AES", 1),          // Dynarmic AESE/AESD/AESMC/AESIMC
    ("FEAT_PMULL", 1),        // Dynarmic 64x64->128 PMULL/PMULL2
    ("FEAT_SHA1", 1),         // Dynarmic SHA1*
    ("FEAT_SHA256", 1),       // Dynarmic SHA256*
    ("FEAT_SHA3", 1),         // Dynarmic EOR3/BCAX/RAX1/XAR
    ("FEAT_SHA512", 1),       // Dynarmic SHA512*
    ("FEAT_CRC32", 1),        // Dynarmic CRC32/CRC32C
    ("FEAT_FP16", 0),         // partial: half arithmetic/FCMLA still fallback
    ("FEAT_DotProd", 1),      // Dynarmic SDOT/UDOT vector and by-element
    ("FEAT_RDM", 0),          // SQRDMLAH/SQRDMLSH undecoded
    ("FEAT_FHM", 0),          // FMLAL/FMLSL undecoded
    ("FEAT_FCMA", 1),         // Dynarmic FCMLA/FCADD 32/64; half needs FEAT_FP16
    ("FEAT_JSCVT", 0),        // FJCVTZS undecoded
    ("FEAT_FRINTTS", 0),      // FRINT32/64 undecoded
    ("FEAT_FlagM", 1),        // Dynarmic CFINV/RMIF + runtime SETF8/SETF16
    ("FEAT_FlagM2", 1),       // Dynarmic XAFlag/AXFlag
    ("FEAT_LRCPC", 1),        // runtime pac.rs LDAPR/LDAPRB/LDAPRH
    ("FEAT_LRCPC2", 1),       // runtime pac.rs LDAPUR*/STLUR*
    ("FEAT_DPB", 1),          // Dynarmic DC CVAP (NOP cache maintenance)
    ("FEAT_DPB2", 1),         // runtime pac.rs DC CVADP (NOP cache maintenance)
    ("FEAT_PACIMP", 1),       // runtime pac.rs PACGA (generic auth)
    ("FEAT_SPECRES", 0),      // CFPRCTX/CPPRCTX/DVPRCTX undecoded
    ("FEAT_AFP", 0),          // alternate FP mode not modeled
    ("FEAT_DIT", 0),          // PSTATE.DIT not modeled
    ("FP_SyncExceptions", 0), // FP synchronous exceptions not modeled
    ("FEAT_ECV", 0),          // enhanced counter virtualization not modeled
    ("FEAT_RPRES", 0),        // FP rounding precision control not modeled
    ("FEAT_WFxT", 0),         // WFET/WFIT undecoded
    ("FEAT_BF16", 0),         // BFDOT/BFMMLA undecoded
    ("FEAT_I8MM", 0),         // SMMLA/UMMLA/USMMLA/USDOT undecoded
    ("FEAT_CSV2", 0),         // speculative behavior not modeled
    ("FEAT_CSV3", 0),         // speculative behavior not modeled
    ("FEAT_SME", 0),          // SME not implemented
    ("FEAT_SME2", 0),         // SME2 not implemented
    ("SME_F32F32", 0),        // SME not implemented
    ("SME_BI32I32", 0),       // SME not implemented
    ("SME_B16F32", 0),        // SME not implemented
    ("SME_F16F32", 0),        // SME not implemented
    ("SME_I8I32", 0),         // SME not implemented
    ("SME_F64F64", 0),        // SME not implemented
    ("SME_I16I64", 0),        // SME not implemented
    ("FEAT_SM3", 1),          // Dynarmic SM3SS1/SM3TT*/SM3PARTW*
    ("FEAT_SM4", 1),          // Dynarmic SM4E/SM4EKEY
];

/// Deprecated `hw.optional.armv8_*` feature names and values. They mirror the
/// corresponding `ARM_FEATURES` value so both spellings stay consistent.
pub(crate) const ARMV8_FEATURES: &[(&str, i32)] = &[
    ("armv8_1_atomics", 1), // FEAT_LSE
    ("armv8_crc32", 1),     // FEAT_CRC32
    ("armv8_2_fhm", 0),     // FEAT_FHM
    ("armv8_2_sha512", 1),  // FEAT_SHA512
    ("armv8_2_sha3", 1),    // FEAT_SHA3
    ("armv8_3_compnum", 1), // FEAT_FCMA
    ("armv8_gpi", 1),       // FEAT_PACIMP
    ("armv8_2_fhm_alt", 0), // FEAT_FHM
];

/// `hw.perflevel{0,1}.*` field names, indexed by field id.
pub(crate) const PERF_FIELDS: &[&str] = &[
    "physicalcpu",
    "logicalcpu",
    "physicalcpu_max",
    "logicalcpu_max",
    "l1icachesize",
    "l1dcachesize",
    "l2cachesize",
    "l3cachesize",
    "cpusperl2",
    "cpusperl3",
    "name",
];

/// Fixed `(name, MIB)` table. Dynamic entries (`kern.proc.*`, optional ARM
/// features, perflevels, process args) are generated in [`all_names`].
const FIXED_SYSCTLS: &[(&str, &[i32])] = &[
    // -- kern.* --
    ("kern.ostype", &[CTL_KERN, KERN_OSTYPE]),
    ("kern.osrelease", &[CTL_KERN, KERN_OSRELEASE]),
    ("kern.osrevision", &[CTL_KERN, KERN_OSREV]),
    ("kern.version", &[CTL_KERN, KERN_VERSION]),
    ("kern.maxvnodes", &[CTL_KERN, KERN_MAXVNODES]),
    ("kern.maxproc", &[CTL_KERN, KERN_MAXPROC]),
    ("kern.maxfiles", &[CTL_KERN, KERN_MAXFILES]),
    ("kern.argmax", &[CTL_KERN, KERN_ARGMAX]),
    ("kern.securelevel", &[CTL_KERN, KERN_SECURELVL]),
    ("kern.hostname", &[CTL_KERN, KERN_HOSTNAME]),
    ("kern.hostid", &[CTL_KERN, KERN_HOSTID]),
    ("kern.posix1version", &[CTL_KERN, KERN_POSIX1]),
    ("kern.boottime", &[CTL_KERN, KERN_BOOTTIME]),
    ("kern.waketime", &[CTL_KERN, KERN_MIB_WAKETIME]),
    ("kern.osreldate", &[CTL_KERN, KERN_OSRELDATE]),
    ("kern.maxfilesperproc", &[CTL_KERN, KERN_MAXFILESPERPROC]),
    ("kern.maxprocperuid", &[CTL_KERN, KERN_MAXPROCPERUID]),
    ("kern.ipc.maxsockbuf", &[CTL_KERN, KERN_IPC, 1]),
    ("kern.ipc.sockbuf_waste_factor", &[CTL_KERN, KERN_IPC, 2]),
    ("kern.ipc.somaxconn", &[CTL_KERN, KERN_IPC, 3]),
    ("kern.ipc.max_linkhdr", &[CTL_KERN, KERN_IPC, 4]),
    ("kern.ipc.max_protohdr", &[CTL_KERN, KERN_IPC, 5]),
    ("kern.ipc.max_hdr", &[CTL_KERN, KERN_IPC, 6]),
    ("kern.ipc.max_datalen", &[CTL_KERN, KERN_IPC, 7]),
    ("kern.ipc.nmbclusters", &[CTL_KERN, KERN_IPC, 9]),
    ("kern.procargs", &[CTL_KERN, KERN_PROCARGS]),
    ("kern.procargs2", &[CTL_KERN, KERN_PROCARGS2]),
    ("kern.dyld_flags", &[CTL_KERN, KERN_MIB_DYLD_FLAGS]),
    ("kern.usrstack64", &[CTL_KERN, KERN_USRSTACK64]),
    ("kern.usrstack", &[CTL_KERN, KERN_USRSTACK64]),
    ("kern.nx", &[CTL_KERN, KERN_NX_PROTECTION]),
    ("kern.tfp.policy", &[CTL_KERN, KERN_TFP, KERN_TFP_POLICY]),
    ("kern.procname", &[CTL_KERN, KERN_MIB_PROCNAME]),
    (
        "kern.speculative_reads_disabled",
        &[CTL_KERN, KERN_SPECULATIVE_READS],
    ),
    ("kern.osversion", &[CTL_KERN, KERN_OSVERSION]),
    (
        "kern.osproductversion",
        &[CTL_KERN, KERN_MIB_OSPRODUCTVERSION],
    ),
    (
        "kern.iossupportversion",
        &[CTL_KERN, KERN_MIB_IOSSUPPORTVERSION],
    ),
    (
        "kern.osvariant_status",
        &[CTL_KERN, KERN_MIB_OSVARIANT_STATUS],
    ),
    ("kern.osbuildconfig", &[CTL_KERN, KERN_MIB_OSBUILDCONFIG]),
    ("kern.tcsm_enable", &[CTL_KERN, KERN_MIB_TSCM_ENABLE]),
    ("kern.tcsm_available", &[CTL_KERN, KERN_MIB_TSCM_AVAILABLE]),
    ("kern.secure_kernel", &[CTL_KERN, KERN_MIB_SECURE_KERNEL]),
    ("kern.hv_vmm_present", &[CTL_KERN, KERN_MIB_HV_VMM_PRESENT]),
    ("kern.bootargs", &[CTL_KERN, KERN_MIB_BOOTARGS]),
    (
        "kern.monotonicclock_usecs",
        &[CTL_KERN, KERN_MIB_MONOTONICCLOCK_USECS],
    ),
    ("kern.wq_max_threads", &[CTL_KERN, KERN_MIB_WQ_MAX_THREADS]),
    (
        "kern.wq_max_constrained_threads",
        &[CTL_KERN, KERN_MIB_WQ_MAX_CONSTRAINED_THREADS],
    ),
    ("kern.uuid", &[CTL_KERN, KERN_MIB_UUID]),
    (
        "kern.bootsessionuuid",
        &[CTL_KERN, KERN_MIB_BOOTSESSIONUUID],
    ),
    // Launchd/init-relevant dynamic sysctls (XNU populates or exposes these
    // during boot; names match real macOS).
    (
        "kern.osproductversioncompat",
        &[CTL_KERN, KERN_MIB_OSPRODUCTVERSIONCOMPAT],
    ),
    ("kern.osreleasetype", &[CTL_KERN, KERN_MIB_OSRELEASETYPE]),
    (
        "kern.initproc_spawned",
        &[CTL_KERN, KERN_MIB_INITPROC_SPAWNED],
    ),
    (
        "kern.roots_installed",
        &[CTL_KERN, KERN_MIB_ROOTS_INSTALLED],
    ),
    (
        "kern.userspacerebootpurpose",
        &[CTL_KERN, KERN_MIB_USERSPACEREBOOTPURPOSE],
    ),
    (
        "kern.userspacereboottime",
        &[CTL_KERN, KERN_MIB_USERSPACEREBOOTTIME],
    ),
    ("kern.willshutdown", &[CTL_KERN, KERN_MIB_WILLSHUTDOWN]),
    (
        "kern.willuserspacereboot",
        &[CTL_KERN, KERN_MIB_WILLUSERSPACEREBOOT],
    ),
    (
        "kern.apfsprebootuuid",
        &[CTL_KERN, KERN_MIB_APFSPREBOOTUUID],
    ),
    ("kern.bootuuid", &[CTL_KERN, KERN_MIB_BOOTUUID]),
    (
        "kern.bootobjectspath",
        &[CTL_KERN, KERN_MIB_BOOTOBJECTSPATH],
    ),
    ("kern.netboot", &[CTL_KERN, KERN_MIB_NETBOOT]),
    ("kern.minimalboot", &[CTL_KERN, KERN_MIB_MINIMALBOOT]),
    ("kern.serverperfmode", &[CTL_KERN, KERN_MIB_SERVERPERFMODE]),
    (
        "kern.workload_config",
        &[CTL_KERN, KERN_MIB_WORKLOAD_CONFIG],
    ),
    (
        "kern.syscall_rejection_masks",
        &[CTL_KERN, KERN_MIB_SYSCALL_REJECTION_MASKS],
    ),
    (
        "security.mac.asp.willshutdown",
        &[CTL_KERN, KERN_MIB_ASP_WILLSHUTDOWN],
    ),
    (
        "security.mac.amfi.allow_only_platform_code",
        &[CTL_KERN, KERN_MIB_AMFI_ALLOW_ONLY_PLATFORM],
    ),
    (
        "security.mac.sandbox.sandcastle.enabled",
        &[CTL_KERN, KERN_MIB_SANDCASTLE_ENABLED],
    ),
    (
        "vm.shared_region_pivot",
        &[CTL_KERN, KERN_MIB_SHARED_REGION_PIVOT],
    ),
    ("kern.safeboot", &[CTL_KERN, KERN_SAFEBOOT]),
    ("kern.singleuser", &[CTL_KERN, KERN_MIB_SINGLEUSER]),
    (
        "kern.exclaves_status",
        &[CTL_KERN, KERN_MIB_EXCLAVES_STATUS],
    ),
    (
        "kern.exclaves_boot_stage",
        &[CTL_KERN, KERN_MIB_EXCLAVES_BOOT_STAGE],
    ),
    (
        "kern.exclaves_relaxed_requirements",
        &[CTL_KERN, KERN_MIB_EXCLAVES_RELAXED_REQUIREMENTS],
    ),
    ("hw.osenvironment", &[CTL_HW, HW_MIB_OSENVIRONMENT]),
    (
        "hw.jetsam_properties_product_type",
        &[CTL_HW, HW_MIB_JETSAM_PRODUCT_TYPE],
    ),
    ("hw.mempath", &[CTL_HW, HW_MIB_MEMPATH]),
    // kern.sysv.* (System V IPC limits; synthetic OID_AUTO ids)
    (
        "kern.sysv.shmmax",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE],
    ),
    (
        "kern.sysv.shmmin",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 1],
    ),
    (
        "kern.sysv.shmmni",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 2],
    ),
    (
        "kern.sysv.shmseg",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 3],
    ),
    (
        "kern.sysv.shmall",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 4],
    ),
    (
        "kern.sysv.semmni",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 5],
    ),
    (
        "kern.sysv.semmns",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 6],
    ),
    (
        "kern.sysv.semmsl",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 7],
    ),
    (
        "kern.sysv.semopm",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 8],
    ),
    (
        "kern.sysv.semume",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 9],
    ),
    (
        "kern.sysv.semusz",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 10],
    ),
    (
        "kern.sysv.semvmx",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 11],
    ),
    (
        "kern.sysv.semaem",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 12],
    ),
    (
        "kern.sysv.msgmax",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 13],
    ),
    (
        "kern.sysv.msgmnb",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 14],
    ),
    (
        "kern.sysv.msgmni",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 15],
    ),
    (
        "kern.sysv.msgssz",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 16],
    ),
    (
        "kern.sysv.msgtql",
        &[CTL_KERN, KERN_SYSV, KERN_MIB_SYSV_BASE + 17],
    ),
    // -- hw.* --
    ("hw.machine", &[CTL_HW, HW_MACHINE]),
    ("hw.model", &[CTL_HW, HW_MODEL]),
    ("hw.ncpu", &[CTL_HW, HW_NCPU]),
    ("hw.byteorder", &[CTL_HW, HW_BYTEORDER]),
    ("hw.physmem", &[CTL_HW, HW_PHYSMEM]),
    ("hw.usermem", &[CTL_HW, HW_USERMEM]),
    ("hw.pagesize", &[CTL_HW, HW_PAGESIZE]),
    ("hw.pagesize32", &[CTL_HW, HW_MIB_PAGESIZE32]),
    ("hw.epoch", &[CTL_HW, HW_EPOCH]),
    ("hw.floatingpoint", &[CTL_HW, HW_FLOATINGPT]),
    ("hw.machinearch", &[CTL_HW, HW_MACHINE_ARCH]),
    ("hw.vectorunit", &[CTL_HW, HW_VECTORUNIT]),
    ("hw.cachelinesize", &[CTL_HW, HW_CACHELINE]),
    ("hw.l1icachesize", &[CTL_HW, HW_L1ICACHESIZE]),
    ("hw.l1dcachesize", &[CTL_HW, HW_L1DCACHESIZE]),
    ("hw.l2settings", &[CTL_HW, HW_L2SETTINGS]),
    ("hw.l2cachesize", &[CTL_HW, HW_L2CACHESIZE]),
    ("hw.l3cachesize", &[CTL_HW, HW_L3CACHESIZE]),
    ("hw.tbfrequency", &[CTL_HW, HW_TB_FREQ]),
    ("hw.memsize", &[CTL_HW, HW_MEMSIZE]),
    ("hw.memsize_usable", &[CTL_HW, 1020]),
    ("hw.availcpu", &[CTL_HW, HW_AVAILCPU]),
    ("hw.target", &[CTL_HW, HW_TARGET]),
    ("hw.product", &[CTL_HW, HW_PRODUCT]),
    ("hw.cputype", &[CTL_HW, HW_MIB_CPUTYPE]),
    ("hw.cpusubtype", &[CTL_HW, HW_MIB_CPUSUBTYPE]),
    ("hw.cpufamily", &[CTL_HW, HW_MIB_CPUFAMILY]),
    ("hw.activecpu", &[CTL_HW, HW_MIB_ACTIVECPU]),
    ("hw.logicalcpu", &[CTL_HW, HW_MIB_LOGICALCPU]),
    ("hw.physicalcpu", &[CTL_HW, HW_MIB_PHYSICALCPU]),
    ("hw.logicalcpu_max", &[CTL_HW, HW_MIB_LOGICALCPU_MAX]),
    ("hw.physicalcpu_max", &[CTL_HW, HW_MIB_PHYSICALCPU_MAX]),
    ("hw.cpu64bit_capable", &[CTL_HW, HW_MIB_CPU64BIT_CAPABLE]),
    ("hw.optional.arm64", &[CTL_HW, HW_MIB_OPTIONAL_ARM64]),
    ("hw.optional.floatingpoint", &[CTL_HW, HW_MIB_FLOATINGPOINT]),
    ("hw.ephemeral_storage", &[CTL_HW, HW_MIB_EPHEMERAL_STORAGE]),
    ("hw.nperflevels", &[CTL_HW, HW_MIB_NPERFLEVELS]),
    // -- machdep.cpu.* --
    (
        "machdep.cpu.brand_string",
        &[CTL_MACHDEP, MACHDEP_CPU_BRAND_STRING],
    ),
    (
        "machdep.cpu.core_count",
        &[CTL_MACHDEP, MACHDEP_CPU_CORE_COUNT],
    ),
    (
        "machdep.cpu.thread_count",
        &[CTL_MACHDEP, MACHDEP_CPU_THREAD_COUNT],
    ),
    // -- vm.* --
    ("vm.loadavg", &[CTL_VM, VM_LOADAVG]),
    ("vm.swapusage", &[CTL_VM, VM_SWAPUSAGE]),
    ("vm.page_free_count", &[CTL_VM, VM_MIB_PAGE_FREE_COUNT]),
    ("vm.memory_pressure", &[CTL_VM, VM_MIB_MEMORY_PRESSURE]),
    ("vm.page_free_target", &[CTL_VM, VM_MIB_PAGE_FREE_TARGET]),
    // -- security.mac.* --
    (
        "security.mac.lockdown_mode_state",
        &[CTL_KERN, KERN_MIB_LOCKDOWN_MODE_STATE],
    ),
    (
        "security.mac.lockdown_mode_state_public",
        &[CTL_KERN, KERN_MIB_LOCKDOWN_MODE_STATE_PUBLIC],
    ),
    (
        "security.mac.amfi.developer_mode_status",
        &[CTL_KERN, KERN_MIB_AMFI_DEVELOPER_MODE],
    ),
    (
        "security.mac.amfi.unsigned_code_policy",
        &[CTL_KERN, KERN_MIB_AMFI_UNSIGNED_POLICY],
    ),
    ("security.mac.amfi.allow_any_signature", &[CTL_KERN, 1020]),
    ("security.codesigning.config", &[CTL_KERN, 1021]),
    // -- net.* --
    (
        "net.link.generic.system.ifcount",
        NET_LINK_GENERIC_SYSTEM_IFCOUNT,
    ),
    ("net.inet.ip.forwarding", &[CTL_NET, 2, 0, 1]),
    ("net.inet.ip.redirect", &[CTL_NET, 2, 0, 2]),
    ("net.inet.ip.ttl", &[CTL_NET, 2, 0, 3]),
    ("net.inet.ip.mtu", &[CTL_NET, 2, 0, 4]),
    ("net.inet.tcp.rfc1323", &[CTL_NET, 2, 6, 1]),
    ("net.inet.tcp.mssdflt", &[CTL_NET, 2, 6, 3]),
    ("net.inet.tcp.sendspace", &[CTL_NET, 2, 6, 8]),
    ("net.inet.tcp.recvspace", &[CTL_NET, 2, 6, 9]),
    ("net.inet.tcp.keepidle", &[CTL_NET, 2, 6, 6]),
    ("net.inet.tcp.keepintvl", &[CTL_NET, 2, 6, 7]),
    ("net.inet.tcp.keepinit", &[CTL_NET, 2, 6, 10]),
    ("net.inet.tcp.v6mssdflt", &[CTL_NET, 2, 6, 13]),
    ("net.inet.ip.portrange.first", &[CTL_NET, 2, 0, 40]),
    ("net.inet.ip.portrange.last", &[CTL_NET, 2, 0, 41]),
    ("net.inet.ip.portrange.lowfirst", &[CTL_NET, 2, 0, 42]),
    ("net.inet.ip.portrange.lowlast", &[CTL_NET, 2, 0, 43]),
    ("net.inet.ip.portrange.hifirst", &[CTL_NET, 2, 0, 44]),
    ("net.inet.ip.portrange.hilast", &[CTL_NET, 2, 0, 45]),
    (
        "net.inet.ip.portrange.ipport_allow_udp_port_exhaustion",
        &[CTL_NET, 2, 0, 46],
    ),
    (
        "net.inet.tcp.pcblist_n",
        &[CTL_NET, 2, 6, 100],
    ),
    ("net.inet.tcp.pcblist64", &[CTL_NET, 2, 6, 101]),
    ("net.inet.tcp.pcblist", &[CTL_NET, 2, 6, 11]),
    (
        "net.inet.udp.pcblist_n",
        &[CTL_NET, 2, 17, 100],
    ),
    ("net.inet.udp.pcblist64", &[CTL_NET, 2, 17, 101]),
    ("net.inet.udp.pcblist", &[CTL_NET, 2, 17, 5]),
    ("net.inet.udp.checksum", &[CTL_NET, 2, 17, 2]),
    ("net.inet.udp.maxdgram", &[CTL_NET, 2, 17, 3]),
    ("net.inet.udp.recvspace", &[CTL_NET, 2, 17, 4]),
    ("net.inet6.tcp6.pcblist_n", &[CTL_NET, 30, 6, 100]),
    ("net.inet6.udp6.pcblist_n", &[CTL_NET, 30, 17, 100]),
    ("net.inet6.ip6.forwarding", &[CTL_NET, 30, 41, 1]),
    ("net.inet6.ip6.hlim", &[CTL_NET, 30, 41, 3]),
    ("net.inet6.ip6.v6only", &[CTL_NET, 30, 41, 24]),
    // -- user.* --
    ("user.cs_path", &[CTL_USER, 1]),
    ("user.bc_base_max", &[CTL_USER, 2]),
    ("user.bc_dim_max", &[CTL_USER, 3]),
    ("user.bc_scale_max", &[CTL_USER, 4]),
    ("user.bc_string_max", &[CTL_USER, 5]),
    ("user.coll_weights_max", &[CTL_USER, 6]),
    ("user.expr_nest_max", &[CTL_USER, 7]),
    ("user.line_max", &[CTL_USER, 8]),
    ("user.re_dup_max", &[CTL_USER, 9]),
    ("user.posix2_version", &[CTL_USER, 10]),
    ("user.posix2_c_bind", &[CTL_USER, 11]),
    ("user.posix2_c_dev", &[CTL_USER, 12]),
    ("user.posix2_char_term", &[CTL_USER, 13]),
    ("user.posix2_fort_dev", &[CTL_USER, 14]),
    ("user.posix2_fort_run", &[CTL_USER, 15]),
    ("user.posix2_localedef", &[CTL_USER, 16]),
    ("user.posix2_sw_dev", &[CTL_USER, 17]),
    ("user.posix2_upe", &[CTL_USER, 18]),
    ("user.stream_max", &[CTL_USER, 19]),
    ("user.tzname_max", &[CTL_USER, 20]),
];

// ---------------------------------------------------------------------------
// Value encoding helpers
// ---------------------------------------------------------------------------

fn sysctl_string(s: &str) -> Vec<u8> {
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    bytes
}

fn sysctl_i32(v: i32) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

fn sysctl_u64(v: u64) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

fn sysctl_timeval(secs: u64, usecs: u32) -> Vec<u8> {
    let mut out = vec![0u8; 16];
    out[0..8].copy_from_slice(&secs.to_le_bytes());
    out[8..12].copy_from_slice(&usecs.to_le_bytes());
    out
}

/// Formats 16 UUID bytes as the uppercase canonical string (`37` bytes with NUL).
fn uuid_string(uuid: &[u8; 16]) -> String {
    let mut s = String::with_capacity(36);
    for (i, b) in uuid.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        let _ = write!(s, "{b:02X}");
    }
    s
}

// ---------------------------------------------------------------------------
// Name / MIB resolution
// ---------------------------------------------------------------------------

fn perflevel_mib(name: &str) -> Option<Vec<i32>> {
    let rest = name.strip_prefix("hw.perflevel")?;
    let (level, rest) = if let Some(r) = rest.strip_prefix('0') {
        (0, r)
    } else {
        let r = rest.strip_prefix('1')?;
        (1, r)
    };
    let field = rest.strip_prefix('.')?;
    let field_idx = PERF_FIELDS.iter().position(|f| *f == field)? as i32;
    let base = if level == 0 {
        HW_MIB_PERFLEVEL0
    } else {
        HW_MIB_PERFLEVEL1
    };
    Some(vec![CTL_HW, base, field_idx])
}

/// Resolves a dotted sysctl name to its MIB (dynamic entries included).
pub(crate) fn resolve_name(name: &str) -> Option<Vec<i32>> {
    if let Some(mib) = FIXED_SYSCTLS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, m)| m.to_vec())
    {
        return Some(mib);
    }
    if let Some(pid) = name.strip_prefix("kern.proc.pid.") {
        let pid: i32 = pid.parse().ok()?;
        return Some(vec![CTL_KERN, KERN_PROC_MIB, KERN_PROC_PID, pid]);
    }
    if name == "kern.proc.all" {
        return Some(vec![CTL_KERN, KERN_PROC_MIB, KERN_PROC_ALL]);
    }
    if name == "kern.proc.pathname" {
        return Some(vec![CTL_KERN, KERN_PROC_MIB, KERN_PROC_PATHNAME]);
    }
    if let Some(pid) = name.strip_prefix("kern.proc.pathname.") {
        let pid: i32 = pid.parse().ok()?;
        return Some(vec![CTL_KERN, KERN_PROC_MIB, KERN_PROC_PATHNAME, pid]);
    }
    if let Some(uid) = name.strip_prefix("kern.proc.uid.") {
        let uid: i32 = uid.parse().ok()?;
        return Some(vec![CTL_KERN, KERN_PROC_MIB, KERN_PROC_UID, uid]);
    }
    if let Some(uid) = name.strip_prefix("kern.proc.ruid.") {
        let uid: i32 = uid.parse().ok()?;
        return Some(vec![CTL_KERN, KERN_PROC_MIB, KERN_PROC_RUID, uid]);
    }
    if let Some(rest) = name.strip_prefix("hw.optional.arm.")
        && let Some(idx) = ARM_FEATURES.iter().position(|(f, _)| *f == rest)
    {
        return Some(vec![CTL_HW, HW_MIB_OPTIONAL_ARM_FEAT + idx as i32]);
    }
    if let Some(rest) = name.strip_prefix("hw.optional.")
        && let Some(idx) = ARMV8_FEATURES.iter().position(|(f, _)| *f == rest)
    {
        return Some(vec![CTL_HW, HW_MIB_OPTIONAL_ARMV8 + idx as i32]);
    }
    perflevel_mib(name)
}

/// Builds every `(name, MIB)` pair for enumeration (`{0,1}` reverse lookup and
/// `{0,2}` next-MIB traversal), including process-specific entries.
fn all_names(kernel: &Kernel) -> Vec<(String, Vec<i32>)> {
    let mut out: Vec<(String, Vec<i32>)> = FIXED_SYSCTLS
        .iter()
        .map(|(n, m)| ((*n).to_string(), m.to_vec()))
        .collect();
    out.push((
        format!("kern.proc.pid.{}", kernel.pid),
        vec![CTL_KERN, KERN_PROC_MIB, KERN_PROC_PID, kernel.pid],
    ));
    out.push((
        "kern.proc.all".to_string(),
        vec![CTL_KERN, KERN_PROC_MIB, KERN_PROC_ALL],
    ));
    out.push((
        format!("kern.proc.uid.{}", kernel.uid),
        vec![CTL_KERN, KERN_PROC_MIB, KERN_PROC_UID, kernel.uid as i32],
    ));
    out.push((
        format!("kern.proc.uid.{}", kernel.euid),
        vec![CTL_KERN, KERN_PROC_MIB, KERN_PROC_UID, kernel.euid as i32],
    ));
    for (idx, (feat, _)) in ARM_FEATURES.iter().enumerate() {
        out.push((
            format!("hw.optional.arm.{feat}"),
            vec![CTL_HW, HW_MIB_OPTIONAL_ARM_FEAT + idx as i32],
        ));
    }
    for (idx, (feat, _)) in ARMV8_FEATURES.iter().enumerate() {
        out.push((
            format!("hw.optional.{feat}"),
            vec![CTL_HW, HW_MIB_OPTIONAL_ARMV8 + idx as i32],
        ));
    }
    for (level, base) in [(0, HW_MIB_PERFLEVEL0), (1, HW_MIB_PERFLEVEL1)] {
        for (field_idx, field) in PERF_FIELDS.iter().enumerate() {
            out.push((
                format!("hw.perflevel{level}.{field}"),
                vec![CTL_HW, base, field_idx as i32],
            ));
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    out
}

// ---------------------------------------------------------------------------
// kinfo_proc / procargs2 synthesis
// ---------------------------------------------------------------------------

/// Size of LP64 `struct kinfo_proc` (`user64_kinfo_proc`) on arm64.
pub(crate) const KINFO_PROC_SIZE: usize = 648;

fn put_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_i32(buf: &mut [u8], off: usize, value: i32) {
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, value: u64) {
    buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_u16(buf: &mut [u8], off: usize, value: u16) {
    buf[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_cstr(buf: &mut [u8], off: usize, max: usize, value: &str) {
    let bytes = value.as_bytes();
    let len = bytes.len().min(max.saturating_sub(1));
    buf[off..off + len].copy_from_slice(&bytes[..len]);
}

impl Kernel {
    /// Builds the LP64 `struct kinfo_proc` (648 bytes) for the current
    /// process at the offsets of XNU's `user64_kinfo_proc`.
    pub fn synthetic_kinfo_proc(&self) -> [u8; KINFO_PROC_SIZE] {
        self.synthetic_kinfo_proc_for(&self.current_process_snapshot())
    }

    /// Builds `struct kinfo_proc` (648 bytes) for a process record.
    pub(crate) fn synthetic_kinfo_proc_for(&self, rec: &ProcessRecord) -> [u8; KINFO_PROC_SIZE] {
        let mut out = [0u8; KINFO_PROC_SIZE];
        let boot = self.boot_time();
        let start_secs = boot
            .as_secs()
            .saturating_add(rec.start_time_ns / 1_000_000_000);
        let start_usecs = (boot.subsec_micros() as u64
            + (rec.start_time_ns % 1_000_000_000) / 1_000)
            .min(999_999) as u32;
        // kp_proc (user64_extern_proc), offsets relative to 0.
        put_u64(&mut out, 0, start_secs);
        put_u32(&mut out, 8, start_usecs);
        put_u64(&mut out, 16, 0); // p_vmspace
        put_u64(&mut out, 24, 0); // p_sigacts
        put_u32(&mut out, 32, 0x0000_0004); // P_LP64
        out[36] = rec.state.as_darwin_stat() as u8; // p_stat
        put_i32(&mut out, 40, rec.pid);
        put_i32(&mut out, 44, 0); // p_oppid
        put_u64(&mut out, 64, 0); // exit_thread
        put_i32(&mut out, 72, 0); // p_debugger
        put_u32(&mut out, 112, 0); // p_swtime
        put_i32(&mut out, 192, 0); // p_traceflag
        put_i32(&mut out, 208, 0); // p_siglist
        put_i32(&mut out, 224, 1); // p_holdcnt
        out[240] = rec.priority.clamp(0, 255) as u8; // p_priority
        out[241] = rec.priority.clamp(0, 255) as u8; // p_usrpri
        out[242] = rec.nice.clamp(-128, 127) as i8 as u8; // p_nice
        put_cstr(&mut out, 243, MAXCOMLEN + 1, &rec.process_name);
        put_u64(&mut out, 264, rec.pgid as u64); // p_pgrp
        // kp_eproc starts at 296.
        const EPROC: usize = 296;
        put_u64(&mut out, EPROC, 0); // e_paddr
        put_u64(&mut out, EPROC + 8, rec.sid as u64); // e_sess
        // e_pcred at EPROC + 16.
        let pcred = EPROC + 16;
        put_u64(&mut out, pcred + 72, 0); // pc_ucred
        put_u32(&mut out, pcred + 80, rec.ruid);
        put_u32(&mut out, pcred + 84, rec.suid);
        put_u32(&mut out, pcred + 88, rec.rgid);
        put_u32(&mut out, pcred + 92, rec.sgid);
        put_i32(&mut out, pcred + 96, 1); // p_refcnt
        // e_ucred at EPROC + 120.
        let ucred = EPROC + 120;
        put_i32(&mut out, ucred, 1); // cr_ref
        put_u32(&mut out, ucred + 4, rec.euid);
        let mut ngroups = 1usize;
        put_u16(&mut out, ucred + 8, 1); // cr_ngroups
        put_u32(&mut out, ucred + 12, rec.rgid); // cr_groups[0]
        for gid in rec.groups.iter() {
            if ngroups >= 16 {
                break;
            }
            let off = ucred + 12 + ngroups * 4;
            if off + 4 > ucred + 80 {
                break;
            }
            put_u32(&mut out, off, *gid);
            ngroups += 1;
        }
        put_u16(&mut out, ucred + 8, ngroups as u16);
        // e_vm at EPROC + 200 (aligned 8, 64 bytes).
        let vm = EPROC + 200;
        let mapped = if rec.pid == self.pid {
            self.memory.total_mapped_bytes()
        } else {
            rec.rusage.maxrss.max(0) as u64
        };
        let pages = (mapped / GUEST_PAGE_SIZE) as i32;
        put_i32(&mut out, vm, 1); // vm_refcnt
        put_u64(&mut out, vm + 8, 0); // vm_shm
        put_i32(&mut out, vm + 16, pages); // vm_rssize
        put_i32(&mut out, vm + 20, pages); // vm_swrss
        put_i32(&mut out, vm + 24, 0); // vm_tsize
        put_i32(&mut out, vm + 28, pages); // vm_dsize
        put_i32(&mut out, vm + 32, 0); // vm_ssize
        put_u64(&mut out, vm + 40, 0); // vm_taddr
        put_u64(&mut out, vm + 48, 0); // vm_daddr
        put_u64(&mut out, vm + 56, self.usrstack); // vm_maxsaddr
        // e_ppid.. etc at EPROC + 264.
        put_i32(&mut out, EPROC + 264, rec.ppid); // e_ppid
        put_i32(&mut out, EPROC + 268, rec.pgid); // e_pgid
        put_i32(&mut out, EPROC + 272, 0); // e_jobc
        put_i32(&mut out, EPROC + 276, -1); // e_tdev (NODEV)
        put_i32(&mut out, EPROC + 280, rec.pgid); // e_tpgid
        put_u64(&mut out, EPROC + 288, 0); // e_tsess
        put_cstr(&mut out, EPROC + 320, 12, &rec.process_name); // e_login
        out
    }

    /// Builds the `kern.procargs2` payload for the current process.
    pub(crate) fn synthetic_procargs2(&self) -> Vec<u8> {
        self.synthetic_procargs2_for(&self.current_process_snapshot())
    }

    /// Builds the `kern.procargs2` payload for a record: `argc`, executable
    /// path, padding to a 4-byte boundary, each argv string NUL-terminated,
    /// each environment string NUL-terminated, then a terminating NUL.
    pub(crate) fn synthetic_procargs2_for(&self, rec: &ProcessRecord) -> Vec<u8> {
        let mut out = Vec::new();
        let argc = rec.argv.len() as i32;
        out.extend_from_slice(&argc.to_le_bytes());
        out.extend_from_slice(rec.exec_path.as_bytes());
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        for arg in &rec.argv {
            out.extend_from_slice(arg.as_bytes());
            out.push(0);
        }
        for var in &rec.env {
            out.extend_from_slice(var.as_bytes());
            out.push(0);
        }
        // Empty environment / end-of-list terminator.
        out.push(0);
        out
    }

    /// Formats the synthetic boot UUID string (37 bytes with NUL).
    fn boot_uuid_string(&self) -> String {
        let mut u = self.synthetic_uuid();
        // Keep the synthetic UUID stable but distinguish boot session.
        u[15] ^= 0x5a;
        uuid_string(&u)
    }
}

fn sysctl_write_i32(data: &[u8]) -> Result<i32, u64> {
    let bytes: [u8; 4] = data.try_into().map_err(|_| EINVAL)?;
    Ok(i32::from_le_bytes(bytes))
}

fn sysctl_write_u32(data: &[u8]) -> Result<u32, u64> {
    let bytes: [u8; 4] = data.try_into().map_err(|_| EINVAL)?;
    Ok(u32::from_le_bytes(bytes))
}

fn sysctl_write_u64(data: &[u8]) -> Result<u64, u64> {
    let bytes: [u8; 8] = data.try_into().map_err(|_| EINVAL)?;
    Ok(u64::from_le_bytes(bytes))
}

/// Treats `data` as a C string (bytes before the first NUL, if any); rejects
/// values longer than `max` bytes or invalid UTF-8.
fn sysctl_write_string(data: &[u8], max: usize) -> Result<String, u64> {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    if end > max {
        return Err(EINVAL);
    }
    std::str::from_utf8(&data[..end])
        .map(str::to_string)
        .map_err(|_| EINVAL)
}

/// Best-effort reverse lookup of a MIB for `MACSANDBOX_TRACE_DETAIL` output.
fn sysctl_name_for_mib(kernel: &Kernel, mib: &[i32]) -> Option<String> {
    all_names(kernel)
        .into_iter()
        .find(|(_, m)| m.as_slice() == mib)
        .map(|(name, _)| name)
}

impl Kernel {
    // -----------------------------------------------------------------------
    // Lookup
    // -----------------------------------------------------------------------

    /// Looks up a MIB value. `Err(ENOENT)` for unknown entries.
    fn sysctl_lookup_mib(&self, mib: &[i32]) -> Result<Vec<u8>, u64> {
        if let Some(value) = self.net_sysctl_lookup(mib) {
            return Ok(value);
        }
        // Dynamic values first.
        match mib {
            [CTL_HW, base, field] if *base == HW_MIB_PERFLEVEL0 || *base == HW_MIB_PERFLEVEL1 => {
                let level = usize::from(*base == HW_MIB_PERFLEVEL1);
                return Ok(match *field {
                    0..=3 => sysctl_i32(if level == 0 { 1 } else { 0 }),
                    4 => sysctl_i32(if level == 0 { 131072 } else { 0 }),
                    5 => sysctl_i32(if level == 0 { 65536 } else { 0 }),
                    6 => sysctl_i32(if level == 0 { 4 * 1024 * 1024 } else { 0 }),
                    7 | 9 => sysctl_i32(0),
                    8 => sysctl_i32(if level == 0 { 1 } else { 0 }),
                    10 => sysctl_string(if level == 0 {
                        "Performance"
                    } else {
                        "Efficiency"
                    }),
                    _ => return Err(ENOENT),
                });
            }
            [CTL_HW, mib_id]
                if *mib_id >= HW_MIB_OPTIONAL_ARM_FEAT
                    && *mib_id < HW_MIB_OPTIONAL_ARM_FEAT + ARM_FEATURES.len() as i32 =>
            {
                let idx = (*mib_id - HW_MIB_OPTIONAL_ARM_FEAT) as usize;
                return ARM_FEATURES
                    .get(idx)
                    .map(|(_, v)| sysctl_i32(*v))
                    .ok_or(ENOENT);
            }
            [CTL_HW, mib_id]
                if *mib_id >= HW_MIB_OPTIONAL_ARMV8
                    && *mib_id < HW_MIB_OPTIONAL_ARMV8 + ARMV8_FEATURES.len() as i32 =>
            {
                let idx = (*mib_id - HW_MIB_OPTIONAL_ARMV8) as usize;
                return ARMV8_FEATURES
                    .get(idx)
                    .map(|(_, v)| sysctl_i32(*v))
                    .ok_or(ENOENT);
            }
            [CTL_KERN, KERN_PROC_MIB, KERN_PROC_ALL]
            | [CTL_KERN, KERN_PROC_MIB, KERN_PROC_ALL, 0] => {
                let mut out = Vec::new();
                for rec in self.process_snapshots_sorted() {
                    out.extend_from_slice(&self.synthetic_kinfo_proc_for(&rec));
                }
                return Ok(out);
            }
            [CTL_KERN, KERN_PROC_MIB, KERN_PROC_PID, pid] => {
                if let Some(rec) = self
                    .process_snapshots_sorted()
                    .into_iter()
                    .find(|r| r.pid == *pid)
                {
                    return Ok(self.synthetic_kinfo_proc_for(&rec).to_vec());
                }
                return Err(ENOENT);
            }
            [CTL_KERN, KERN_PROC_MIB, KERN_PROC_UID, uid] => {
                let mut out = Vec::new();
                for rec in self.process_snapshots_sorted() {
                    if *uid == rec.ruid as i32 || *uid == rec.euid as i32 {
                        out.extend_from_slice(&self.synthetic_kinfo_proc_for(&rec));
                    }
                }
                return Ok(out);
            }
            [CTL_KERN, KERN_PROC_MIB, KERN_PROC_RUID, uid] => {
                let mut out = Vec::new();
                for rec in self.process_snapshots_sorted() {
                    if *uid == rec.ruid as i32 {
                        out.extend_from_slice(&self.synthetic_kinfo_proc_for(&rec));
                    }
                }
                return Ok(out);
            }
            [CTL_KERN, KERN_PROC_MIB, KERN_PROC_PATHNAME]
            | [CTL_KERN, KERN_PROC_MIB, KERN_PROC_PATHNAME, 0] => {
                return Ok(sysctl_string(&self.exec_path));
            }
            [CTL_KERN, KERN_PROC_MIB, KERN_PROC_PATHNAME, pid] => {
                if let Some(rec) = self
                    .process_snapshots_sorted()
                    .into_iter()
                    .find(|r| r.pid == *pid)
                {
                    return Ok(sysctl_string(&rec.exec_path));
                }
                return Err(ENOENT);
            }
            [CTL_KERN, KERN_PROCARGS2] | [CTL_KERN, KERN_PROCARGS2, 0] => {
                return Ok(self.synthetic_procargs2());
            }
            [CTL_KERN, KERN_PROCARGS2, pid] => {
                if let Some(rec) = self
                    .process_snapshots_sorted()
                    .into_iter()
                    .find(|r| r.pid == *pid)
                {
                    return Ok(self.synthetic_procargs2_for(&rec));
                }
                return Err(ENOENT);
            }
            [CTL_KERN, KERN_PROCARGS] => {
                return Ok(sysctl_string(&self.exec_path));
            }
            [CTL_KERN, KERN_TFP, KERN_TFP_POLICY] => {
                return Ok(sysctl_i32(if self.identity.task_for_pid_deny {
                    0
                } else {
                    2
                }));
            }
            _ => {}
        }

        let value = match mib {
            // -- kern.* --
            [CTL_KERN, KERN_OSTYPE] => sysctl_string(OS_TYPE),
            [CTL_KERN, KERN_OSRELEASE] => sysctl_string(OS_RELEASE),
            [CTL_KERN, KERN_OSREV] => sysctl_i32(KERN_OSREVISION_VALUE),
            [CTL_KERN, KERN_VERSION] => sysctl_string(OS_VERSION_STRING),
            [CTL_KERN, KERN_MAXVNODES] => sysctl_i32(65536),
            [CTL_KERN, KERN_MAXPROC] => sysctl_i32(2048),
            [CTL_KERN, KERN_MAXFILES] => sysctl_i32(10240),
            [CTL_KERN, KERN_ARGMAX] => sysctl_i32(1024 * 1024),
            [CTL_KERN, KERN_SECURELVL] => sysctl_i32(0),
            [CTL_KERN, KERN_HOSTNAME] => sysctl_string(
                self.identity
                    .sysctl
                    .hostname
                    .as_deref()
                    .unwrap_or("macsandbox"),
            ),
            [CTL_KERN, KERN_HOSTID] => sysctl_i32(0),
            [CTL_KERN, KERN_POSIX1] => sysctl_i32(199009),
            [CTL_KERN, KERN_BOOTTIME] => {
                let boot = self.boot_time();
                sysctl_timeval(boot.as_secs(), boot.subsec_micros())
            }
            [CTL_KERN, KERN_MIB_WAKETIME] => {
                let boot = self.boot_time();
                sysctl_timeval(boot.as_secs(), boot.subsec_micros())
            }
            [CTL_KERN, KERN_OSRELDATE] => sysctl_i32(270300),
            [CTL_KERN, KERN_MAXFILESPERPROC] => sysctl_i32(10240),
            [CTL_KERN, KERN_MAXPROCPERUID] => sysctl_i32(1024),
            [CTL_KERN, KERN_IPC, 1] => sysctl_i32(8 * 1024 * 1024),
            [CTL_KERN, KERN_IPC, 2] => sysctl_i32(8),
            [CTL_KERN, KERN_IPC, 3] => sysctl_i32(128),
            [CTL_KERN, KERN_IPC, 4] => sysctl_i32(32),
            [CTL_KERN, KERN_IPC, 5] => sysctl_i32(128),
            [CTL_KERN, KERN_IPC, 6] => sysctl_i32(160),
            [CTL_KERN, KERN_IPC, 7] => sysctl_i32(16384),
            [CTL_KERN, KERN_IPC, 9] => sysctl_i32(2048),
            [CTL_KERN, KERN_USRSTACK64] => sysctl_u64(self.usrstack),
            [CTL_KERN, KERN_NX_PROTECTION] => sysctl_i32(1),
            [CTL_KERN, KERN_MIB_OSPRODUCTVERSION] => sysctl_string(
                self.identity
                    .sysctl
                    .osproductversion
                    .as_deref()
                    .unwrap_or(OS_PRODUCT_VERSION),
            ),
            [CTL_KERN, KERN_MIB_OSPRODUCTVERSIONCOMPAT] => sysctl_string(
                self.identity
                    .sysctl
                    .osproductversioncompat
                    .as_deref()
                    .unwrap_or(""),
            ),
            [CTL_KERN, KERN_MIB_OSRELEASETYPE] => sysctl_string(
                self.identity
                    .sysctl
                    .osreleasetype
                    .as_deref()
                    .unwrap_or("RELEASE"),
            ),
            [CTL_KERN, KERN_MIB_IOSSUPPORTVERSION] => sysctl_string(
                self.identity
                    .sysctl
                    .iossupportversion
                    .as_deref()
                    .unwrap_or(OS_PRODUCT_VERSION),
            ),
            [CTL_KERN, KERN_MIB_OSVARIANT_STATUS] => sysctl_u64(0),
            [CTL_KERN, KERN_MIB_OSBUILDCONFIG] => sysctl_string("RELEASE"),
            [CTL_KERN, KERN_MIB_DYLD_FLAGS] => sysctl_u64(
                self.identity
                    .sysctl
                    .dyld_flags
                    .unwrap_or(DYLD_FLAGS_DISABLE_PAGE_IN_LINKING),
            ),
            [CTL_KERN, KERN_SAFEBOOT] => sysctl_i32(0),
            [CTL_KERN, KERN_MIB_TSCM_ENABLE]
            | [CTL_KERN, KERN_MIB_TSCM_AVAILABLE]
            | [CTL_KERN, KERN_MIB_SECURE_KERNEL] => sysctl_i32(0),
            [CTL_KERN, KERN_MIB_HV_VMM_PRESENT] => sysctl_i32(1),
            [CTL_KERN, KERN_MIB_PROCNAME] => sysctl_string(&self.process_name),
            [CTL_KERN, KERN_MIB_BOOTARGS] => sysctl_string(""),
            [CTL_KERN, KERN_MIB_MONOTONICCLOCK_USECS] => {
                sysctl_u64(crate::timebase::ticks_to_ns(self.absolute_time_ticks()) / 1000)
            }
            [CTL_KERN, KERN_MIB_WQ_MAX_THREADS] => sysctl_i32(64),
            [CTL_KERN, KERN_MIB_WQ_MAX_CONSTRAINED_THREADS] => sysctl_i32(16),
            [CTL_KERN, KERN_MIB_UUID] => sysctl_string(&uuid_string(&self.synthetic_uuid())),
            [CTL_KERN, KERN_MIB_BOOTSESSIONUUID] => sysctl_string(&self.boot_uuid_string()),
            [CTL_KERN, KERN_OSVERSION] => sysctl_string(OS_BUILD_VERSION),
            [CTL_KERN, KERN_SPECULATIVE_READS] => sysctl_i32(0),
            [CTL_KERN, KERN_MIB_INITPROC_SPAWNED] => {
                sysctl_i32(self.identity.sysctl.initproc_spawned)
            }
            [CTL_KERN, KERN_MIB_ROOTS_INSTALLED] => {
                sysctl_u64(self.identity.sysctl.roots_installed)
            }
            [CTL_KERN, KERN_MIB_USERSPACEREBOOTTIME] => {
                sysctl_u64(self.identity.sysctl.userspacereboottime)
            }
            [CTL_KERN, KERN_MIB_USERSPACEREBOOTPURPOSE] => {
                sysctl_i32(self.identity.sysctl.userspacerebootpurpose as i32)
            }
            [CTL_KERN, KERN_MIB_WILLSHUTDOWN] => sysctl_i32(self.identity.sysctl.willshutdown),
            [CTL_KERN, KERN_MIB_WILLUSERSPACEREBOOT] => {
                sysctl_i32(self.identity.sysctl.willuserspacereboot)
            }
            [CTL_KERN, KERN_MIB_ASP_WILLSHUTDOWN] => {
                sysctl_i32(self.identity.sysctl.asp_willshutdown)
            }
            [CTL_KERN, KERN_MIB_APFSPREBOOTUUID] => sysctl_string(
                self.identity
                    .sysctl
                    .apfsprebootuuid
                    .as_deref()
                    .unwrap_or(APFS_PREBOOT_UUID_STR),
            ),
            [CTL_KERN, KERN_MIB_BOOTUUID] => {
                if let Some(uuid) = &self.identity.sysctl.bootuuid {
                    sysctl_string(uuid)
                } else {
                    sysctl_string(&uuid_string(&self.synthetic_uuid()))
                }
            }
            [CTL_KERN, KERN_MIB_BOOTOBJECTSPATH] => sysctl_string(
                self.identity
                    .sysctl
                    .bootobjectspath
                    .as_deref()
                    .unwrap_or("/System/Volumes/Preboot"),
            ),
            [CTL_KERN, KERN_MIB_NETBOOT]
            | [CTL_KERN, KERN_MIB_MINIMALBOOT]
            | [CTL_KERN, KERN_MIB_SERVERPERFMODE]
            | [CTL_KERN, KERN_MIB_SHARED_REGION_PIVOT]
            | [CTL_KERN, KERN_MIB_AMFI_ALLOW_ONLY_PLATFORM]
            | [CTL_KERN, KERN_MIB_SANDCASTLE_ENABLED] => sysctl_i32(0),
            [CTL_KERN, KERN_MIB_WORKLOAD_CONFIG] => sysctl_string(
                self.identity
                    .sysctl
                    .workload_config
                    .as_deref()
                    .unwrap_or(""),
            ),
            [CTL_KERN, KERN_MIB_SYSCALL_REJECTION_MASKS] => vec![0u8; 128],
            [CTL_KERN, KERN_MIB_SINGLEUSER] => sysctl_i32(0),
            [CTL_KERN, KERN_MIB_EXCLAVES_STATUS] => sysctl_i32(0xFF),
            [CTL_KERN, KERN_MIB_EXCLAVES_BOOT_STAGE] => sysctl_i32(-1),
            [CTL_KERN, KERN_MIB_EXCLAVES_RELAXED_REQUIREMENTS] => sysctl_u64(0),
            [CTL_KERN, KERN_MIB_LOCKDOWN_MODE_STATE]
            | [CTL_KERN, KERN_MIB_LOCKDOWN_MODE_STATE_PUBLIC] => sysctl_i32(0),
            [CTL_KERN, KERN_MIB_AMFI_DEVELOPER_MODE]
            | [CTL_KERN, KERN_MIB_AMFI_UNSIGNED_POLICY]
            | [CTL_KERN, 1020]
            | [CTL_KERN, 1021] => sysctl_i32(0),
            // kern.sysv.*
            [CTL_KERN, KERN_SYSV, id]
                if *id >= KERN_MIB_SYSV_BASE && *id < KERN_MIB_SYSV_BASE + 20 =>
            {
                let idx = (*id - KERN_MIB_SYSV_BASE) as usize;
                match idx {
                    0 => sysctl_i32(4 * 1024 * 1024), // shmmax
                    1 => sysctl_i32(1),               // shmmin
                    2 => sysctl_i32(32),              // shmmni
                    3 => sysctl_i32(8),               // shmseg
                    4 => sysctl_i32(1024),            // shmall
                    5 => sysctl_i32(32),              // semmni
                    6 => sysctl_i32(128),             // semmns
                    7 => sysctl_i32(1),               // semmsl
                    8 => sysctl_i32(1),               // semopm
                    9 => sysctl_i32(1),               // semume
                    10 => sysctl_i32(1),              // semusz
                    11 => sysctl_i32(32767),          // semvmx
                    12 => sysctl_i32(32767),          // semaem
                    13 => sysctl_i32(8192),           // msgmax
                    14 => sysctl_i32(16384),          // msgmnb
                    15 => sysctl_i32(40),             // msgmni
                    16 => sysctl_i32(8),              // msgssz
                    17 => sysctl_i32(40),             // msgtql
                    _ => return Err(ENOENT),
                }
            }
            // -- hw.* --
            [CTL_HW, HW_MACHINE] => sysctl_string("arm64"),
            [CTL_HW, HW_MODEL] => sysctl_string("VirtualMac2,1"),
            [CTL_HW, HW_NCPU] => sysctl_i32(1),
            [CTL_HW, HW_BYTEORDER] => sysctl_i32(1234),
            [CTL_HW, HW_PHYSMEM] | [CTL_HW, HW_USERMEM] => sysctl_i32(0x7fff_f000),
            [CTL_HW, HW_PAGESIZE] => sysctl_i32(GUEST_PAGE_SIZE as i32),
            [CTL_HW, HW_MIB_PAGESIZE32] => sysctl_i32(4096),
            [CTL_HW, HW_EPOCH] => sysctl_i32(1),
            [CTL_HW, HW_FLOATINGPT] => sysctl_i32(1),
            [CTL_HW, HW_MACHINE_ARCH] => sysctl_string("arm64"),
            [CTL_HW, HW_VECTORUNIT] => sysctl_i32(1),
            [CTL_HW, HW_CACHELINE] => sysctl_i32(128),
            [CTL_HW, HW_L1ICACHESIZE] => sysctl_i32(131072),
            [CTL_HW, HW_L1DCACHESIZE] => sysctl_i32(65536),
            [CTL_HW, HW_L2SETTINGS] => sysctl_i32(0),
            [CTL_HW, HW_L2CACHESIZE] => sysctl_i32(4 * 1024 * 1024),
            [CTL_HW, HW_L3CACHESIZE] => sysctl_i32(0),
            [CTL_HW, HW_TB_FREQ] => sysctl_i32(crate::timebase::TIMEBASE_FREQUENCY_HZ as i32),
            [CTL_HW, HW_MEMSIZE] | [CTL_HW, 1020] => sysctl_u64(DEFAULT_MEMORY_SIZE),
            [CTL_HW, HW_AVAILCPU] => sysctl_i32(1),
            [CTL_HW, HW_TARGET] => sysctl_string("VirtualMac2,1"),
            [CTL_HW, HW_PRODUCT] => sysctl_string("VirtualMac2,1"),
            [CTL_HW, HW_MIB_CPUTYPE] => sysctl_i32(CPU_TYPE_ARM64),
            [CTL_HW, HW_MIB_CPUSUBTYPE] => sysctl_i32(CPU_SUBTYPE_ARM64E),
            [CTL_HW, HW_MIB_CPUFAMILY] => sysctl_i32(CPUFAMILY_ARM_COLL),
            [CTL_HW, HW_MIB_ACTIVECPU]
            | [CTL_HW, HW_MIB_LOGICALCPU]
            | [CTL_HW, HW_MIB_PHYSICALCPU]
            | [CTL_HW, HW_MIB_LOGICALCPU_MAX]
            | [CTL_HW, HW_MIB_PHYSICALCPU_MAX]
            | [CTL_HW, HW_MIB_NPERFLEVELS] => sysctl_i32(1),
            [CTL_HW, HW_MIB_CPU64BIT_CAPABLE]
            | [CTL_HW, HW_MIB_OPTIONAL_ARM64]
            | [CTL_HW, HW_MIB_FLOATINGPOINT] => sysctl_i32(1),
            [CTL_HW, HW_MIB_EPHEMERAL_STORAGE] => sysctl_i32(0),
            [CTL_HW, HW_MIB_OSENVIRONMENT] => sysctl_string(""),
            [CTL_HW, HW_MIB_JETSAM_PRODUCT_TYPE] => sysctl_string("VirtualMac2,1"),
            [CTL_HW, HW_MIB_MEMPATH] => match &self.identity.sysctl.mempath {
                Some(path) => sysctl_string(path),
                None => return Err(EIO),
            },
            // -- machdep.cpu.* --
            [CTL_MACHDEP, MACHDEP_CPU_BRAND_STRING] => sysctl_string("Apple arm64 (macsandbox)"),
            [CTL_MACHDEP, MACHDEP_CPU_CORE_COUNT] | [CTL_MACHDEP, MACHDEP_CPU_THREAD_COUNT] => {
                sysctl_i32(1)
            }
            // -- vm.* --
            [CTL_VM, VM_LOADAVG] => {
                let mut out = vec![0u8; 24];
                // struct loadavg { fixpt_t ldavg[3]; long fscale; } - on
                // LP64 arm64 the long is 8-byte aligned at offset 16, so
                // there are 4 bytes of padding after the three u32 averages.
                out[16..24].copy_from_slice(&2048i64.to_le_bytes());
                out
            }
            [CTL_VM, VM_SWAPUSAGE] => {
                let mut out = vec![0u8; 32];
                // struct xsw_usage { u64 total, avail, used; u32 pagesize; i32 encrypted; }
                out[24..28].copy_from_slice(&(GUEST_PAGE_SIZE as u32).to_le_bytes());
                out
            }
            [CTL_VM, VM_MIB_PAGE_FREE_COUNT] => {
                sysctl_i32((AVAILABLE_MEMORY / GUEST_PAGE_SIZE) as i32)
            }
            [CTL_VM, VM_MIB_MEMORY_PRESSURE] => sysctl_i32(0),
            [CTL_VM, VM_MIB_PAGE_FREE_TARGET] => sysctl_i32(1024),
            // -- net.* --
            [CTL_NET, 18, 0, 1, 5] => sysctl_i32(2), // lo0 + en0 stub
            // -- user.* --
            [CTL_USER, 1] => sysctl_string("/usr/bin:/bin:/usr/sbin:/sbin"),
            [CTL_USER, 2] => sysctl_i32(99),
            [CTL_USER, 3] => sysctl_i32(2048),
            [CTL_USER, 4] => sysctl_i32(99),
            [CTL_USER, 5] => sysctl_i32(2048),
            [CTL_USER, 6] => sysctl_i32(2),
            [CTL_USER, 7] => sysctl_i32(32),
            [CTL_USER, 8] => sysctl_i32(2048),
            [CTL_USER, 9] => sysctl_i32(255),
            [CTL_USER, 10] => sysctl_i32(200112),
            [CTL_USER, 11..=18] => sysctl_i32(200112),
            [CTL_USER, 19] => sysctl_i32(20),
            [CTL_USER, 20] => sysctl_i32(255),
            _ => return Err(ENOENT),
        };
        Ok(value)
    }

    /// Applies a write to a dynamic sysctl. `kern.tfp.policy` and the
    /// launchd/init-populated sysctls (SystemVersion strings, boot progress,
    /// userspace reboot state, jetsam mempath, workload config) are writable
    /// by pid 1 (or root) with validation and read-back state; everything else
    /// is read-only (`EPERM`).
    fn sysctl_apply_write(&mut self, mib: &[i32], data: &[u8]) -> Result<(), u64> {
        if trace_detail_enabled() {
            trace_detail(format_args!(
                "sysctl write mib={mib:?} len={} data={:?}",
                data.len(),
                String::from_utf8_lossy(data)
            ));
        }
        let launchd = self.pid == 1 || self.euid == 0;
        if let Some(result) = self.net_sysctl_write(mib, data, launchd) {
            return result;
        }
        let require_launchd = || -> Result<(), u64> { if launchd { Ok(()) } else { Err(EPERM) } };
        match mib {
            [CTL_KERN, KERN_TFP, KERN_TFP_POLICY] => {
                let value = sysctl_write_u32(data)?;
                match value {
                    0 | 2 => {
                        self.identity.task_for_pid_deny = value == 0;
                        Ok(())
                    }
                    _ => Err(EINVAL),
                }
            }
            [CTL_KERN, KERN_HOSTNAME] => {
                require_launchd()?;
                let value = sysctl_write_string(data, 255)?;
                if value.is_empty() {
                    return Err(EINVAL);
                }
                self.identity.sysctl.hostname = Some(value);
                Ok(())
            }
            [CTL_KERN, id]
                if matches!(
                    *id,
                    KERN_MIB_OSPRODUCTVERSION
                        | KERN_MIB_OSPRODUCTVERSIONCOMPAT
                        | KERN_MIB_OSRELEASETYPE
                        | KERN_MIB_IOSSUPPORTVERSION
                ) =>
            {
                require_launchd()?;
                let value = sysctl_write_string(data, 47)?;
                match *id {
                    KERN_MIB_OSPRODUCTVERSION => {
                        self.identity.sysctl.osproductversion = Some(value)
                    }
                    KERN_MIB_OSPRODUCTVERSIONCOMPAT => {
                        self.identity.sysctl.osproductversioncompat = Some(value)
                    }
                    KERN_MIB_OSRELEASETYPE => self.identity.sysctl.osreleasetype = Some(value),
                    _ => self.identity.sysctl.iossupportversion = Some(value),
                }
                Ok(())
            }
            [CTL_KERN, KERN_MIB_INITPROC_SPAWNED] => {
                require_launchd()?;
                let value = sysctl_write_i32(data)?;
                if self.identity.sysctl.initproc_spawned != 0 {
                    return Err(EPERM);
                }
                self.identity.sysctl.initproc_spawned = value;
                Ok(())
            }
            [CTL_KERN, KERN_MIB_ROOTS_INSTALLED] => {
                require_launchd()?;
                let value = sysctl_write_u64(data)?;
                if self.identity.sysctl.roots_installed != 0 {
                    return Err(EPERM);
                }
                self.identity.sysctl.roots_installed = value;
                Ok(())
            }
            [CTL_KERN, KERN_MIB_USERSPACEREBOOTTIME] => {
                require_launchd()?;
                self.identity.sysctl.userspacereboottime = sysctl_write_u64(data)?;
                Ok(())
            }
            [CTL_KERN, KERN_MIB_USERSPACEREBOOTPURPOSE] => {
                require_launchd()?;
                self.identity.sysctl.userspacerebootpurpose = sysctl_write_u32(data)?;
                Ok(())
            }
            [CTL_KERN, KERN_MIB_WILLSHUTDOWN] => {
                require_launchd()?;
                self.identity.sysctl.willshutdown = sysctl_write_i32(data)?;
                Ok(())
            }
            [CTL_KERN, KERN_MIB_WILLUSERSPACEREBOOT] => {
                require_launchd()?;
                self.identity.sysctl.willuserspacereboot = sysctl_write_i32(data)?;
                Ok(())
            }
            [CTL_KERN, KERN_MIB_ASP_WILLSHUTDOWN] => {
                require_launchd()?;
                self.identity.sysctl.asp_willshutdown = sysctl_write_i32(data)?;
                Ok(())
            }
            [CTL_KERN, KERN_MIB_APFSPREBOOTUUID] => {
                require_launchd()?;
                self.identity.sysctl.apfsprebootuuid = Some(sysctl_write_string(data, 36)?);
                Ok(())
            }
            [CTL_KERN, KERN_MIB_BOOTUUID] => {
                require_launchd()?;
                self.identity.sysctl.bootuuid = Some(sysctl_write_string(data, 36)?);
                Ok(())
            }
            [CTL_KERN, KERN_MIB_BOOTOBJECTSPATH] => {
                require_launchd()?;
                self.identity.sysctl.bootobjectspath = Some(sysctl_write_string(data, 1023)?);
                Ok(())
            }
            [CTL_KERN, KERN_MIB_WORKLOAD_CONFIG] => {
                require_launchd()?;
                self.identity.sysctl.workload_config = Some(sysctl_write_string(data, 4095)?);
                Ok(())
            }
            [CTL_KERN, KERN_MIB_DYLD_FLAGS] => {
                // XNU's sysctl_dyld_flags only permits writes from pid 1
                // (launchd), not merely any root process.
                if self.pid != 1 {
                    return Err(EPERM);
                }
                self.identity.sysctl.dyld_flags = Some(sysctl_write_u64(data)?);
                Ok(())
            }
            [CTL_KERN, KERN_MIB_SYSCALL_REJECTION_MASKS] => {
                require_launchd()?;
                Ok(())
            }
            [CTL_KERN, KERN_MIB_SHARED_REGION_PIVOT] => {
                require_launchd()?;
                let _ = sysctl_write_i32(data)?;
                Ok(())
            }
            [CTL_HW, HW_MIB_MEMPATH] => {
                require_launchd()?;
                // XNU's sysctl_mempath accepts an empty (single-NUL) string;
                // launchd clears hw.mempath this way during boot.
                let value = sysctl_write_string(data, 1023)?;
                self.identity.sysctl.mempath = Some(value);
                Ok(())
            }
            _ => Err(EPERM),
        }
    }

    /// Copies a sysctl value out with BSD `oldp`/`oldlenp` semantics.
    fn sysctl_out(&mut self, oldp: u64, oldlenp: u64, value: &[u8]) -> Result<(), u64> {
        let needed = value.len() as u64;
        if oldp == 0 {
            if oldlenp != 0 && !self.memory.write_u64(oldlenp, needed) {
                return Err(EFAULT);
            }
            return Ok(());
        }
        if oldlenp == 0 {
            return Err(EFAULT);
        }
        let Some(oldlen) = self.memory.read_u64(oldlenp) else {
            return Err(EFAULT);
        };
        let copy_len = oldlen.min(needed) as usize;
        if copy_len > 0 && !self.memory.write_bytes(oldp, &value[..copy_len]) {
            return Err(EFAULT);
        }
        if !self.memory.write_u64(oldlenp, needed) {
            return Err(EFAULT);
        }
        if oldlen < needed { Err(ENOMEM) } else { Ok(()) }
    }

    /// Handles `sysctl(202)` and `sysctlbyname(274)`.
    pub(crate) fn sysctl_syscall(&mut self, state: &mut GuestState, number: u16) {
        if number == SYS_SYSCTLBYNAME {
            self.sysctl_by_name(state);
            return;
        }
        let name_ptr = state.x[0];
        let namelen_raw = state.x[1];
        let oldp = state.x[2];
        let oldlenp = state.x[3];
        let newp = state.x[4];
        let newlen = state.x[5];

        if namelen_raw < 2 || namelen_raw as usize > CTL_MAXNAME {
            return_error(state, EINVAL);
            return;
        }
        let namelen = namelen_raw as usize;
        let Some(raw) = self.memory.read_bytes(name_ptr, namelen * 4) else {
            return_error(state, EFAULT);
            return;
        };
        let mib: Vec<i32> = raw
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| i32::from_le_bytes(*c))
            .collect();

        if self.trace && trace_detail_enabled() {
            if mib.first() == Some(&0) && mib.get(1) == Some(&3) && newp != 0 {
                let len = newlen.min(MAXPATHLEN as u64) as usize;
                let name = self
                    .memory
                    .read_bytes(newp, len)
                    .map(|b| {
                        String::from_utf8_lossy(b)
                            .split('\0')
                            .next()
                            .unwrap_or("")
                            .to_string()
                    })
                    .unwrap_or_default();
                trace_detail(format_args!("sysctl name2oid name={name}"));
            } else {
                let name = sysctl_name_for_mib(self, &mib)
                    .unwrap_or_else(|| format!("mib={mib:?}"));
                let write = newp != 0 || newlen != 0;
                trace_detail(format_args!(
                    "sysctl {name} mib={mib:?} {} oldp={oldp:#x} oldlenp={oldlenp:#x} newp={newp:#x} newlen={newlen}",
                    if write { "write" } else { "read" }
                ));
            }
        }

        // Internal name2oid node [0, 3].
        if mib.as_slice() == [0, 3] {
            if newp == 0 || newlen == 0 {
                return_error(state, ENOENT);
                return;
            }
            if newlen >= MAXPATHLEN as u64 {
                return_error(state, ENAMETOOLONG);
                return;
            }
            let Some(name_bytes) = self.memory.read_bytes(newp, newlen as usize) else {
                return_error(state, EFAULT);
                return;
            };
            let name_str = String::from_utf8_lossy(name_bytes);
            let name = name_str.split('\0').next().unwrap_or("");
            let Some(target) = resolve_name(name) else {
                return_error(state, ENOENT);
                return;
            };
            let mut value = Vec::with_capacity(target.len() * 4);
            for id in target {
                value.extend_from_slice(&id.to_le_bytes());
            }
            match self.sysctl_out(oldp, oldlenp, &value) {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, e),
            }
            return;
        }

        // Internal name/next enumeration nodes: [0, 1, <MIB...>] and
        // [0, 2, <MIB...>].
        if mib.first() == Some(&0) && matches!(mib.get(1), Some(1) | Some(2)) {
            if newp != 0 || newlen != 0 {
                return_error(state, EPERM);
                return;
            }
            let target = &mib[2..];
            let value = if mib[1] == 1 {
                let names = all_names(self);
                let Some((name, _)) = names.iter().find(|(_, m)| m.as_slice() == target) else {
                    return_error(state, ENOENT);
                    return;
                };
                sysctl_string(name)
            } else {
                if target.is_empty() && namelen > 2 {
                    return_error(state, EINVAL);
                    return;
                }
                let names = all_names(self);
                let prev = target.to_vec();
                let Some((_, next)) = names.iter().find(|(_, m)| *m > prev) else {
                    return_error(state, ENOENT);
                    return;
                };
                let mut value = Vec::with_capacity(next.len() * 4);
                for id in next {
                    value.extend_from_slice(&id.to_le_bytes());
                }
                value
            };
            match self.sysctl_out(oldp, oldlenp, &value) {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, e),
            }
            return;
        }

        if newp != 0 || newlen != 0 {
            if newp == 0 || newlen == 0 || newlen > 65536 {
                return_error(state, EINVAL);
                return;
            }
            let Some(bytes) = self.memory.read_bytes(newp, newlen as usize) else {
                return_error(state, EFAULT);
                return;
            };
            let data = bytes.to_vec();
            match self.sysctl_apply_write(&mib, &data) {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, e),
            }
            return;
        }

        match self.sysctl_lookup_mib(&mib) {
            Ok(value) => match self.sysctl_out(oldp, oldlenp, &value) {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, e),
            },
            Err(e) => return_error(state, e),
        }
    }

    /// `sysctlbyname(274)`: `(const char *name, size_t namelen, void *old,
    /// size_t *oldlenp, void *new, size_t newlen)`.
    fn sysctl_by_name(&mut self, state: &mut GuestState) {
        let name_ptr = state.x[0];
        let namelen = state.x[1];
        let oldp = state.x[2];
        let oldlenp = state.x[3];
        let newp = state.x[4];
        let newlen = state.x[5];

        if namelen >= MAXPATHLEN as u64 {
            return_error(state, ENAMETOOLONG);
            return;
        }
        if namelen == 0 {
            return_error(state, ENOENT);
            return;
        }
        let Some(name_bytes) = self.memory.read_bytes(name_ptr, namelen as usize) else {
            return_error(state, EFAULT);
            return;
        };
        let name_str = String::from_utf8_lossy(name_bytes);
        let name = name_str.split('\0').next().unwrap_or("");
        if trace_detail_enabled() {
            let write = newp != 0 || newlen != 0;
            trace_detail(format_args!(
                "sysctlbyname {name} {} oldp={oldp:#x} oldlenp={oldlenp:#x} newp={newp:#x} newlen={newlen}",
                if write { "write" } else { "read" }
            ));
        }
        let Some(mib) = resolve_name(name) else {
            return_error(state, ENOENT);
            return;
        };
        if newp != 0 || newlen != 0 {
            if newp == 0 || newlen == 0 {
                // Preserve the historical sysctlbyname behavior: a malformed
                // write (missing pointer or zero length) is rejected as a
                // write attempt rather than a value validation error.
                return_error(state, EPERM);
                return;
            }
            if newlen > 65536 {
                return_error(state, EINVAL);
                return;
            }
            let Some(bytes) = self.memory.read_bytes(newp, newlen as usize) else {
                return_error(state, EFAULT);
                return;
            };
            let data = bytes.to_vec();
            match self.sysctl_apply_write(&mib, &data) {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, e),
            }
            return;
        }
        match self.sysctl_lookup_mib(&mib) {
            Ok(value) => match self.sysctl_out(oldp, oldlenp, &value) {
                Ok(()) => return_value(state, 0),
                Err(e) => return_error(state, e),
            },
            Err(e) => return_error(state, e),
        }
    }

    /// Records a missing sysctl name for observability (used by tests/diag).
    #[allow(dead_code)]
    pub(crate) fn note_missing_sysctl(&mut self, name: &str, state: &GuestState) {
        let key = format!("sysctl(name={name})");
        self.note_unimplemented(TrapKind::Bsd, SYS_SYSCTL as i64, key, state, None);
    }
}
