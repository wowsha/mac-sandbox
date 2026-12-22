//! Process, credential, resource-limit, kernel-info (`sysctl`, `proc_info`,
//! `csops`), miscellaneous no-op telemetry, and fatal-exit syscalls.
//!
//! Everything here works on the synthetic process record held in
//! [`crate::Kernel`] (`pid`, `ppid`, credentials, `exec_path`, ...). The
//! runtime supplies the real executable path/argv before running M2 userland.

use std::fmt::Write as _;
use std::io::Write;

use macsandbox_arch::GuestState;

use super::{TrapKind, read_c_string_lossy, return_error, return_value};
use crate::Kernel;
use crate::abi::*;
use crate::limits::{RLIMIT_NLIMITS, Rlimit};

// Synthetic second-level sysctl IDs for entries that XNU registers with
// OID_AUTO (their numeric IDs are assigned dynamically at boot and therefore
// not stable ABI). Our own `name2oid` ([0, 3]) returns these numbers, which
// our `sysctl` handler then accepts.
const KERN_MIB_OSPRODUCTVERSION: i32 = 1000;
const KERN_MIB_DYLD_FLAGS: i32 = 1001;
const KERN_MIB_TSCM_ENABLE: i32 = 1002;
const KERN_MIB_TSCM_AVAILABLE: i32 = 1003;
const KERN_MIB_SECURE_KERNEL: i32 = 1004;
const KERN_MIB_HV_VMM_PRESENT: i32 = 1005;
const KERN_MIB_PROCNAME: i32 = 1006;
const KERN_MIB_BOOTARGS: i32 = 1007;
const KERN_MIB_LOCKDOWN_MODE_STATE: i32 = 1008;
const KERN_MIB_IOSSUPPORTVERSION: i32 = 1009;
const KERN_MIB_OSVARIANT_STATUS: i32 = 1010;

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

/// Synthetic child of the top-level 0 (`sysctl`) node for
/// `sysctl.proc_translated`.
const SYSCTL_MIB_PROC_TRANSLATED: i32 = 100;
/// `machdep.cpu.brand_string` under `CTL_MACHDEP`.
const MACHDEP_MIB_CPU_BRAND_STRING: i32 = 1;

// ---------------------------------------------------------------------------
// Sysctl value encoding helpers
// ---------------------------------------------------------------------------

/// XNU sysctl strings include their trailing NUL in the length.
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

/// `struct timeval` (16 bytes: `tv_sec: u64`, `tv_usec: u32`, 4 pad).
fn timeval_bytes(secs: u64, usecs: u32) -> Vec<u8> {
    let mut out = vec![0u8; 16];
    out[0..8].copy_from_slice(&secs.to_le_bytes());
    out[8..12].copy_from_slice(&usecs.to_le_bytes());
    out
}

impl Kernel {
    // -----------------------------------------------------------------------
    // Credentials
    // -----------------------------------------------------------------------

    /// `setuid(23)`. Unprivileged processes may switch `euid` between the real
    /// and saved uid; root may set all three.
    pub(crate) fn sys_setuid(&mut self, state: &mut GuestState) {
        let uid = state.x[0] as u32;
        if self.euid == 0 {
            self.uid = uid;
            self.euid = uid;
            self.svuid = uid;
        } else if uid == self.uid || uid == self.svuid {
            self.euid = uid;
        } else {
            return_error(state, EPERM);
            return;
        }
        return_value(state, 0);
    }

    /// `seteuid(183)`.
    pub(crate) fn sys_seteuid(&mut self, state: &mut GuestState) {
        let euid = state.x[0] as u32;
        if self.euid == 0 || euid == self.uid || euid == self.euid || euid == self.svuid {
            self.euid = euid;
            return_value(state, 0);
        } else {
            return_error(state, EPERM);
        }
    }

    /// `setreuid(126)`: `(ruid, euid)`; `u32::MAX` means "leave unchanged".
    pub(crate) fn sys_setreuid(&mut self, state: &mut GuestState) {
        let ruid = state.x[0] as u32;
        let euid = state.x[1] as u32;
        let old_uid = self.uid;
        let old_euid = self.euid;
        let old_svuid = self.svuid;
        let new_uid = if ruid == u32::MAX { old_uid } else { ruid };
        let new_euid = if euid == u32::MAX { old_euid } else { euid };

        let allowed = old_euid == 0
            || ((new_uid == old_uid || new_uid == old_euid)
                && (new_euid == old_uid || new_euid == old_euid || new_euid == old_svuid));
        if !allowed {
            return_error(state, EPERM);
            return;
        }
        self.uid = new_uid;
        self.euid = new_euid;
        if ruid != u32::MAX {
            // POSIX: changing the real uid sets the saved set-user-ID to the
            // new effective uid.
            self.svuid = new_euid;
        }
        return_value(state, 0);
    }

    /// `setgid(181)`.
    pub(crate) fn sys_setgid(&mut self, state: &mut GuestState) {
        let gid = state.x[0] as u32;
        if self.egid == 0 {
            self.gid = gid;
            self.egid = gid;
            self.svgid = gid;
        } else if gid == self.gid || gid == self.svgid {
            self.egid = gid;
        } else {
            return_error(state, EPERM);
            return;
        }
        return_value(state, 0);
    }

    /// `setegid(182)`.
    pub(crate) fn sys_setegid(&mut self, state: &mut GuestState) {
        let egid = state.x[0] as u32;
        if self.egid == 0 || egid == self.gid || egid == self.egid || egid == self.svgid {
            self.egid = egid;
            return_value(state, 0);
        } else {
            return_error(state, EPERM);
        }
    }

    /// `setregid(127)`: `(rgid, egid)`; `u32::MAX` means "leave unchanged".
    pub(crate) fn sys_setregid(&mut self, state: &mut GuestState) {
        let rgid = state.x[0] as u32;
        let egid = state.x[1] as u32;
        let old_gid = self.gid;
        let old_egid = self.egid;
        let old_svgid = self.svgid;
        let new_gid = if rgid == u32::MAX { old_gid } else { rgid };
        let new_egid = if egid == u32::MAX { old_egid } else { egid };

        let allowed = old_egid == 0
            || ((new_gid == old_gid || new_gid == old_egid)
                && (new_egid == old_gid || new_egid == old_egid || new_egid == old_svgid));
        if !allowed {
            return_error(state, EPERM);
            return;
        }
        self.gid = new_gid;
        self.egid = new_egid;
        if rgid != u32::MAX {
            self.svgid = new_egid;
        }
        return_value(state, 0);
    }

    // -----------------------------------------------------------------------
    // Entropy
    // -----------------------------------------------------------------------

    /// `getentropy(500)`: `(void *buffer, size_t size)`. XNU rejects requests
    /// larger than 256 bytes with `EINVAL`; bytes come from the host CSPRNG.
    pub(crate) fn sys_getentropy(&mut self, state: &mut GuestState) {
        let buf_ptr = state.x[0];
        let size = state.x[1];
        if size > 256 {
            return_error(state, EINVAL);
            return;
        }
        if size == 0 {
            return_value(state, 0);
            return;
        }
        let len = size as usize;
        if !self.memory.is_mapped(buf_ptr, len) {
            return_error(state, EFAULT);
            return;
        }
        let mut bytes = [0u8; 256];
        let fill = crate::rng::fill(&mut bytes[..len]);
        if let Err(detail) = fill {
            if self.trace {
                eprintln!("[kernel] getentropy: host RNG failed: {detail}");
            }
            return_error(state, EIO);
            return;
        }
        if !self.memory.write_bytes(buf_ptr, &bytes[..len]) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    // -----------------------------------------------------------------------
    // Resource limits and usage
    // -----------------------------------------------------------------------

    /// `getrlimit(194)`: `(int which, struct rlimit *rlp)`.
    pub(crate) fn sys_getrlimit(&mut self, state: &mut GuestState) {
        let which = state.x[0] as u32 as usize;
        let rlp = state.x[1];
        if which >= RLIMIT_NLIMITS {
            return_error(state, EINVAL);
            return;
        }
        if rlp == 0 {
            return_error(state, EFAULT);
            return;
        }
        let limit = self.limits[which];
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&limit.cur.to_le_bytes());
        out[8..16].copy_from_slice(&limit.max.to_le_bytes());
        if !self.memory.write_bytes(rlp, &out) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    /// `setrlimit(195)`: `(int which, const struct rlimit *rlp)`.
    ///
    /// Matches XNU: `cur > max` is `EINVAL`; raising either value above the
    /// current hard limit needs root (`EPERM`). Lowering the hard limit is
    /// allowed (and irreversible, as on a real system).
    pub(crate) fn sys_setrlimit(&mut self, state: &mut GuestState) {
        let which = state.x[0] as u32 as usize;
        let rlp = state.x[1];
        if which >= RLIMIT_NLIMITS {
            return_error(state, EINVAL);
            return;
        }
        if rlp == 0 {
            return_error(state, EFAULT);
            return;
        }
        let Some(bytes) = self.memory.read_bytes(rlp, 16) else {
            return_error(state, EFAULT);
            return;
        };
        let new = Rlimit {
            cur: u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes")),
            max: u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes")),
        };
        if new.cur > new.max {
            return_error(state, EINVAL);
            return;
        }
        let old = self.limits[which];
        if (new.cur > old.max || new.max > old.max) && self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        self.limits[which] = new;
        return_value(state, 0);
    }

    /// `getrusage(117)`: `(int who, struct rusage *rusage)`. Returns a
    /// zero-based synthetic `struct rusage` (144 bytes) with elapsed kernel
    /// time as user time and the mapped guest address space as `ru_maxrss`.
    pub(crate) fn sys_getrusage(&mut self, state: &mut GuestState) {
        let who = state.x[0] as i32;
        let rusage_ptr = state.x[1];
        // RUSAGE_SELF = 0, RUSAGE_CHILDREN = -1, RUSAGE_THREAD = 1 on Darwin.
        if !matches!(who, -1..=1) {
            return_error(state, EINVAL);
            return;
        }
        if rusage_ptr == 0 {
            return_error(state, EFAULT);
            return;
        }
        let mut out = [0u8; 144];
        let elapsed = self.elapsed_since_start();
        let tv = timeval_bytes(elapsed.as_secs(), elapsed.subsec_micros());
        out[0..16].copy_from_slice(&tv);
        // ru_stime stays zero.
        let maxrss = self.memory.total_mapped_bytes();
        out[32..40].copy_from_slice(&maxrss.to_le_bytes());
        if !self.memory.write_bytes(rusage_ptr, &out) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    // -----------------------------------------------------------------------
    // Code signing: csops(169)
    // -----------------------------------------------------------------------

    /// `csops(169)`: `(pid, ops, useraddr, usersize)`.
    ///
    /// Supported operations:
    /// * `CS_OPS_STATUS` (0): writes the process's `cs_flags` (default
    ///   `CS_VALID | CS_PLATFORM_BINARY`).
    /// * `CS_OPS_PIDOFFSET` (6): writes the 64-bit Mach-O slice offset (0).
    /// * `CS_OPS_CDHASH` (5): writes a deterministic 20-byte synthetic cdhash
    ///   derived from the executable path and pid; requires `usersize == 20`.
    /// * `CS_OPS_ENTITLEMENTS_BLOB` (7), `CS_OPS_DER_ENTITLEMENTS_BLOB` (16),
    ///   and `CS_OPS_BLOB` (10): copy an 8-byte zero generic-blob header (no
    ///   entitlements/signature blob is attached).
    /// * `CS_OPS_IDENTITY` (11) and `CS_OPS_TEAMID` (14): no identity/team id
    ///   is attached (`ENOENT` after validating the header size).
    /// * `CS_OPS_VALIDATION_CATEGORY` (17): writes `PLATFORM` (1).
    ///
    /// Other ops (mark/set operations, clear flags) return `ENOTSUP` and are
    /// counted as `csops(ops=N)`.
    pub(crate) fn sys_csops(&mut self, state: &mut GuestState) {
        self.csops_internal(state, false);
    }

    /// `csops_audittoken(170)`: `(pid, ops, useraddr, usersize, audittoken)`.
    /// The audit token must match the current process (pid and idversion).
    pub(crate) fn sys_csops_audittoken(&mut self, state: &mut GuestState) {
        self.csops_internal(state, true);
    }

    fn csops_internal(&mut self, state: &mut GuestState, audittoken: bool) {
        let pid = state.x[0] as i32;
        let ops = state.x[1] as u32;
        let useraddr = state.x[2];
        let usersize = state.x[3];
        let token_ptr = state.x[4];
        if audittoken && token_ptr == 0 {
            return_error(state, EINVAL);
            return;
        }
        if pid != 0 && pid != self.pid {
            return_error(state, ESRCH);
            return;
        }
        if audittoken {
            if token_ptr == 0 {
                return_error(state, EINVAL);
                return;
            }
            let Some(bytes) = self.memory.read_bytes(token_ptr, 32) else {
                return_error(state, EFAULT);
                return;
            };
            let token_pid = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            let token_version =
                u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
            if token_pid != self.pid as u32 || token_version != 1 {
                return_error(state, ESRCH);
                return;
            }
        }

        match ops {
            CS_OPS_STATUS => {
                let flags = self.cs_flags;
                if useraddr != 0 && !self.memory.write_u32(useraddr, flags) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            CS_OPS_PIDOFFSET => {
                if useraddr == 0 || !self.memory.write_u64(useraddr, 0) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            CS_OPS_CDHASH => {
                if usersize != CS_CDHASH_LEN as u64 {
                    return_error(state, EINVAL);
                    return;
                }
                if useraddr == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                let digest = self.synthetic_cdhash();
                if !self.memory.write_bytes(useraddr, &digest) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            CS_OPS_CDHASH_WITH_INFO => {
                if usersize != (CS_CDHASH_LEN + 1) as u64 {
                    return_error(state, EINVAL);
                    return;
                }
                if useraddr == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                let digest = self.synthetic_cdhash();
                let mut out = [0u8; CS_CDHASH_LEN + 1];
                out[..CS_CDHASH_LEN].copy_from_slice(&digest);
                out[CS_CDHASH_LEN] = 0; // SHA-1 cdhash type
                if !self.memory.write_bytes(useraddr, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            CS_OPS_ENTITLEMENTS_BLOB | CS_OPS_DER_ENTITLEMENTS_BLOB | CS_OPS_BLOB => {
                if usersize < 8 {
                    return_error(state, ERANGE);
                    return;
                }
                if useraddr == 0 || !self.memory.write_bytes(useraddr, &[0u8; 8]) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            CS_OPS_IDENTITY | CS_OPS_TEAMID => {
                if usersize < 8 {
                    return_error(state, ERANGE);
                    return;
                }
                if (self.cs_flags & (CS_VALID | 0x1000_0000)) == 0 {
                    // CS_DEBUGGED: 0x10000000
                    return_error(state, EINVAL);
                    return;
                }
                return_error(state, ENOENT);
            }
            CS_OPS_VALIDATION_CATEGORY => {
                if useraddr == 0
                    || !self
                        .memory
                        .write_u32(useraddr, CS_VALIDATION_CATEGORY_PLATFORM)
                {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            _ => {
                let key = format!("csops(ops={ops})");
                self.note_unimplemented(TrapKind::Bsd, SYS_CSOPS as i64, key, state, None);
                return_error(state, ENOTSUP);
            }
        }
    }

    /// `csrctl(483)`: `(uint32_t op, void *useraddr, size_t usersize)`.
    ///
    /// The sandbox reports an empty active configuration (all SIP features
    /// enforced): `CSR_SYSCALL_CHECK` succeeds only for a zero mask and
    /// `CSR_SYSCALL_GET_ACTIVE_CONFIG` writes zero. Unknown ops return
    /// `ENOSYS`, matching XNU.
    pub(crate) fn sys_csrctl(&mut self, state: &mut GuestState) {
        const CSR_SYSCALL_CHECK: u32 = 0;
        const CSR_SYSCALL_GET_ACTIVE_CONFIG: u32 = 1;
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
                if mask == 0 {
                    return_value(state, 0);
                } else {
                    return_error(state, EPERM);
                }
            }
            CSR_SYSCALL_GET_ACTIVE_CONFIG => {
                if !self.memory.write_u32(useraddr, 0) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            _ => return_error(state, ENOSYS),
        }
    }

    /// Deterministic synthetic executable UUID derived from pid and path.
    fn synthetic_uuid(&self) -> [u8; 16] {
        let mut state: u64 = 0xcbf2_9ce4_8422_2325;
        let mut mix = |bytes: &[u8]| {
            for &b in bytes {
                state ^= b as u64;
                state = state.wrapping_mul(0x0000_0100_0000_01b3);
            }
        };
        mix(&self.pid.to_le_bytes());
        mix(self.exec_path.as_bytes());
        let mut out = [0u8; 16];
        let mut x = state;
        for chunk in out.chunks_mut(8) {
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        out[6] = (out[6] & 0x0f) | 0x40;
        out[8] = (out[8] & 0x3f) | 0x80;
        out
    }

    /// Deterministic pseudo-hash for the synthetic code directory hash: FNV-1a
    /// over pid and executable path, expanded to 20 bytes.
    fn synthetic_cdhash(&self) -> [u8; CS_CDHASH_LEN] {
        let mut state: u64 = 0xcbf2_9ce4_8422_2325;
        let mut mix = |bytes: &[u8]| {
            for &b in bytes {
                state ^= b as u64;
                state = state.wrapping_mul(0x0000_0100_0000_01b3);
            }
        };
        mix(&self.pid.to_le_bytes());
        mix(self.exec_path.as_bytes());
        let mut out = [0u8; CS_CDHASH_LEN];
        let mut x = state;
        for chunk in out.chunks_mut(8) {
            // SplitMix64 finalizer for decent dispersion.
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        out
    }

    // -----------------------------------------------------------------------
    // proc_info(336)
    // -----------------------------------------------------------------------

    /// `proc_info(336)`: `(callnum, pid, flavor, arg, buffer, buffersize)`.
    ///
    /// Supports `PROC_INFO_CALL_PIDINFO` (2) for the current process:
    /// * `PROC_PIDT_SHORTBSDINFO` (13, 64 bytes)
    /// * `PROC_PIDPATHINFO` (11, path copied NUL-terminated into a buffer of
    ///   1024..=4096 bytes, zero padded; XNU returns `ENOMEM` below 1024 and
    ///   `EOVERFLOW` above 4096)
    /// * `PROC_PIDTASKINFO` (4, 96 bytes)
    ///
    /// Unknown call numbers/flavors return `ENOTSUP`/`EINVAL` and are counted.
    pub(crate) fn sys_proc_info(&mut self, state: &mut GuestState) {
        let callnum = state.x[0] as i32;
        let pid = state.x[1] as i32;
        let flavor = state.x[2] as u32;
        let _arg = state.x[3];
        let buffer = state.x[4];
        let buffersize_raw = state.x[5] as i32;

        if callnum != PROC_INFO_CALL_PIDINFO {
            let key = format!("proc_info(callnum={callnum})");
            self.note_unimplemented(TrapKind::Bsd, SYS_PROC_INFO as i64, key, state, None);
            return_error(state, ENOTSUP);
            return;
        }
        if pid != 0 && pid != self.pid {
            return_error(state, ESRCH);
            return;
        }
        if buffersize_raw < 0 {
            return_error(state, EINVAL);
            return;
        }
        let buffersize = buffersize_raw as u32 as usize;

        match flavor {
            PROC_PIDT_SHORTBSDINFO => {
                if buffersize < 64 {
                    return_error(state, ENOMEM);
                    return;
                }
                if buffer == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                let mut out = [0u8; 64];
                out[0..4].copy_from_slice(&(self.pid as u32).to_le_bytes());
                out[4..8].copy_from_slice(&(self.ppid as u32).to_le_bytes());
                out[8..12].copy_from_slice(&(self.pgid as u32).to_le_bytes());
                out[12..16].copy_from_slice(&SRUN.to_le_bytes());
                let comm = self.process_name.as_bytes();
                let comm_len = comm.len().min(MAXCOMLEN - 1);
                out[16..16 + comm_len].copy_from_slice(&comm[..comm_len]);
                out[32..36].copy_from_slice(&PROC_FLAG_LP64.to_le_bytes());
                out[36..40].copy_from_slice(&self.uid.to_le_bytes());
                out[40..44].copy_from_slice(&self.gid.to_le_bytes());
                out[44..48].copy_from_slice(&self.uid.to_le_bytes());
                out[48..52].copy_from_slice(&self.gid.to_le_bytes());
                out[52..56].copy_from_slice(&self.svuid.to_le_bytes());
                out[56..60].copy_from_slice(&self.svgid.to_le_bytes());
                if !self.memory.write_bytes(buffer, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            PROC_PIDPATHINFO => {
                if buffersize < MAXPATHLEN {
                    return_error(state, ENOMEM);
                    return;
                }
                if buffersize > PROC_PIDPATHINFO_MAXSIZE {
                    return_error(state, EOVERFLOW);
                    return;
                }
                if buffer == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                let mut out = vec![0u8; buffersize];
                let path = self.exec_path.as_bytes();
                let copy_len = path.len().min(buffersize - 1);
                out[..copy_len].copy_from_slice(&path[..copy_len]);
                if !self.memory.write_bytes(buffer, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            PROC_PIDTASKINFO => {
                if buffersize < 96 {
                    return_error(state, ENOMEM);
                    return;
                }
                if buffer == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                let mut out = [0u8; 96];
                let virt = self.memory.total_mapped_bytes();
                let elapsed_ns = self.elapsed_since_start().as_nanos() as u64;
                out[0..8].copy_from_slice(&virt.to_le_bytes()); // pti_virtual_size
                out[8..16].copy_from_slice(&virt.to_le_bytes()); // pti_resident_size
                out[16..24].copy_from_slice(&elapsed_ns.to_le_bytes()); // pti_total_user
                out[32..40].copy_from_slice(&elapsed_ns.to_le_bytes()); // pti_threads_user
                let clamp_i32 = |v: u64| v.min(i32::MAX as u64) as i32;
                out[72..76].copy_from_slice(&clamp_i32(self.mach_trap_count).to_le_bytes());
                out[76..80].copy_from_slice(&clamp_i32(self.bsd_syscall_count).to_le_bytes());
                out[84..88].copy_from_slice(&1i32.to_le_bytes()); // pti_threadnum
                out[88..92].copy_from_slice(&1i32.to_le_bytes()); // pti_numrunning
                out[92..96].copy_from_slice(&31i32.to_le_bytes()); // pti_priority
                if !self.memory.write_bytes(buffer, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            PROC_PIDUNIQIDENTIFIERINFO => {
                if buffersize < 56 {
                    return_error(state, ENOMEM);
                    return;
                }
                if buffer == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                let mut out = [0u8; 56];
                let uuid = self.synthetic_uuid();
                out[0..16].copy_from_slice(&uuid);
                out[16..24].copy_from_slice(&(self.pid as u64).to_le_bytes());
                out[24..32].copy_from_slice(&(self.ppid as u64).to_le_bytes());
                out[32..36].copy_from_slice(&1i32.to_le_bytes()); // p_idversion
                out[36..40].copy_from_slice(&1i32.to_le_bytes()); // p_orig_ppidversion
                if !self.memory.write_bytes(buffer, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            _ => {
                let key = format!("proc_info(flavor={flavor})");
                self.note_unimplemented(TrapKind::Bsd, SYS_PROC_INFO as i64, key, state, None);
                return_error(state, EINVAL);
            }
        }
    }

    // -----------------------------------------------------------------------
    // sysctl(202) and sysctlbyname(274)
    // -----------------------------------------------------------------------

    /// Maps a dotted sysctl name to a MIB. Real numeric MIBs are used where
    /// XNU gives the entry a fixed number; OID_AUTO entries use our synthetic
    /// second-level IDs.
    fn sysctl_name_to_mib(name: &str) -> Option<&'static [i32]> {
        let mib: &'static [i32] = match name {
            // kern.*
            "kern.ostype" => &[CTL_KERN, KERN_OSTYPE],
            "kern.osrelease" => &[CTL_KERN, KERN_OSRELEASE],
            "kern.osrevision" => &[CTL_KERN, KERN_OSREV],
            "kern.version" => &[CTL_KERN, KERN_VERSION],
            "kern.maxproc" => &[CTL_KERN, KERN_MAXPROC],
            "kern.maxfiles" => &[CTL_KERN, KERN_MAXFILES],
            "kern.argmax" => &[CTL_KERN, KERN_ARGMAX],
            "kern.securelevel" => &[CTL_KERN, KERN_SECURELVL],
            "kern.hostname" => &[CTL_KERN, KERN_HOSTNAME],
            "kern.posix1version" => &[CTL_KERN, KERN_POSIX1],
            "kern.boottime" => &[CTL_KERN, KERN_BOOTTIME],
            "kern.osreldate" => &[CTL_KERN, KERN_OSRELDATE],
            "kern.maxfilesperproc" => &[CTL_KERN, KERN_MAXFILESPERPROC],
            "kern.maxprocperuid" => &[CTL_KERN, KERN_MAXPROCPERUID],
            "kern.usrstack64" | "kern.usrstack" => &[CTL_KERN, KERN_USRSTACK64],
            "kern.nx" => &[CTL_KERN, KERN_NX_PROTECTION],
            "kern.osversion" => &[CTL_KERN, KERN_OSVERSION],
            "kern.osproductversion" => &[CTL_KERN, KERN_MIB_OSPRODUCTVERSION],
            "kern.iossupportversion" => &[CTL_KERN, KERN_MIB_IOSSUPPORTVERSION],
            "kern.osvariant_status" => &[CTL_KERN, KERN_MIB_OSVARIANT_STATUS],
            "kern.dyld_flags" => &[CTL_KERN, KERN_MIB_DYLD_FLAGS],
            "kern.tcsm_enable" => &[CTL_KERN, KERN_MIB_TSCM_ENABLE],
            "kern.tcsm_available" => &[CTL_KERN, KERN_MIB_TSCM_AVAILABLE],
            "kern.secure_kernel" => &[CTL_KERN, KERN_MIB_SECURE_KERNEL],
            "kern.hv_vmm_present" => &[CTL_KERN, KERN_MIB_HV_VMM_PRESENT],
            "kern.procname" => &[CTL_KERN, KERN_MIB_PROCNAME],
            "kern.bootargs" => &[CTL_KERN, KERN_MIB_BOOTARGS],
            "security.mac.lockdown_mode_state" => &[CTL_KERN, KERN_MIB_LOCKDOWN_MODE_STATE],
            // hw.*
            "hw.machine" => &[CTL_HW, HW_MACHINE],
            "hw.model" => &[CTL_HW, HW_MODEL],
            "hw.ncpu" => &[CTL_HW, HW_NCPU],
            "hw.byteorder" => &[CTL_HW, HW_BYTEORDER],
            "hw.physmem" => &[CTL_HW, HW_PHYSMEM],
            "hw.usermem" => &[CTL_HW, HW_USERMEM],
            "hw.pagesize" => &[CTL_HW, HW_PAGESIZE],
            "hw.epoch" => &[CTL_HW, HW_EPOCH],
            "hw.floatingpoint" => &[CTL_HW, HW_FLOATINGPT],
            "hw.machinearch" => &[CTL_HW, HW_MACHINE_ARCH],
            "hw.vectorunit" => &[CTL_HW, HW_VECTORUNIT],
            "hw.cachelinesize" => &[CTL_HW, HW_CACHELINE],
            "hw.l1icachesize" => &[CTL_HW, HW_L1ICACHESIZE],
            "hw.l1dcachesize" => &[CTL_HW, HW_L1DCACHESIZE],
            "hw.l2cachesize" => &[CTL_HW, HW_L2CACHESIZE],
            "hw.tbfrequency" => &[CTL_HW, HW_TB_FREQ],
            "hw.memsize" => &[CTL_HW, HW_MEMSIZE],
            "hw.availcpu" => &[CTL_HW, HW_AVAILCPU],
            "hw.target" => &[CTL_HW, HW_TARGET],
            "hw.product" => &[CTL_HW, HW_PRODUCT],
            "hw.cputype" => &[CTL_HW, HW_MIB_CPUTYPE],
            "hw.cpusubtype" => &[CTL_HW, HW_MIB_CPUSUBTYPE],
            "hw.cpufamily" => &[CTL_HW, HW_MIB_CPUFAMILY],
            "hw.activecpu" => &[CTL_HW, HW_MIB_ACTIVECPU],
            "hw.logicalcpu" => &[CTL_HW, HW_MIB_LOGICALCPU],
            "hw.physicalcpu" => &[CTL_HW, HW_MIB_PHYSICALCPU],
            "hw.logicalcpu_max" => &[CTL_HW, HW_MIB_LOGICALCPU_MAX],
            "hw.physicalcpu_max" => &[CTL_HW, HW_MIB_PHYSICALCPU_MAX],
            "hw.cpu64bit_capable" => &[CTL_HW, HW_MIB_CPU64BIT_CAPABLE],
            "hw.optional.arm64" => &[CTL_HW, HW_MIB_OPTIONAL_ARM64],
            "hw.ephemeral_storage" => &[CTL_HW, HW_MIB_EPHEMERAL_STORAGE],
            // sysctl (top-level 0) and machdep
            "sysctl.proc_translated" => &[0, SYSCTL_MIB_PROC_TRANSLATED],
            "machdep.cpu.brand_string" => &[CTL_MACHDEP, MACHDEP_MIB_CPU_BRAND_STRING],
            _ => return None,
        };
        Some(mib)
    }

    /// Looks up a value by numeric MIB. Returns `None` for unknown entries
    /// (which callers turn into `ENOTSUP`).
    fn sysctl_lookup_mib(&self, mib: &[i32]) -> Option<Vec<u8>> {
        let value = match mib {
            [CTL_KERN, KERN_OSTYPE] => sysctl_string(OS_TYPE),
            [CTL_KERN, KERN_OSRELEASE] => sysctl_string(OS_RELEASE),
            [CTL_KERN, KERN_OSREV] => sysctl_i32(KERN_OSREVISION_VALUE),
            [CTL_KERN, KERN_VERSION] => sysctl_string(OS_VERSION_STRING),
            [CTL_KERN, KERN_MAXPROC] => sysctl_i32(2048),
            [CTL_KERN, KERN_MAXFILES] => sysctl_i32(10240),
            [CTL_KERN, KERN_ARGMAX] => sysctl_i32(1024 * 1024),
            [CTL_KERN, KERN_SECURELVL] => sysctl_i32(0),
            [CTL_KERN, KERN_HOSTNAME] => sysctl_string("macsandbox"),
            [CTL_KERN, KERN_POSIX1] => sysctl_i32(199009),
            [CTL_KERN, KERN_BOOTTIME] => {
                let boot = self.boot_time();
                timeval_bytes(boot.as_secs(), boot.subsec_micros())
            }
            [CTL_KERN, KERN_OSRELDATE] => sysctl_i32(270300),
            [CTL_KERN, KERN_MAXFILESPERPROC] => sysctl_i32(10240),
            [CTL_KERN, KERN_MAXPROCPERUID] => sysctl_i32(1024),
            [CTL_KERN, KERN_USRSTACK64] => sysctl_u64(self.usrstack),
            [CTL_KERN, KERN_NX_PROTECTION] => sysctl_i32(1),
            [CTL_KERN, KERN_OSVERSION] => sysctl_string(OS_BUILD_VERSION),
            [CTL_KERN, KERN_MIB_OSPRODUCTVERSION] => sysctl_string(OS_PRODUCT_VERSION),
            [CTL_KERN, KERN_MIB_IOSSUPPORTVERSION] => sysctl_string(OS_PRODUCT_VERSION),
            [CTL_KERN, KERN_MIB_OSVARIANT_STATUS] => sysctl_u64(0),
            [CTL_KERN, KERN_MIB_DYLD_FLAGS] => sysctl_u64(DYLD_FLAGS_DISABLE_PAGE_IN_LINKING),
            [CTL_KERN, KERN_MIB_TSCM_ENABLE]
            | [CTL_KERN, KERN_MIB_TSCM_AVAILABLE]
            | [CTL_KERN, KERN_MIB_SECURE_KERNEL] => sysctl_i32(0),
            [CTL_KERN, KERN_MIB_HV_VMM_PRESENT] => sysctl_i32(1),
            [CTL_KERN, KERN_MIB_PROCNAME] => sysctl_string(&self.process_name),
            [CTL_KERN, KERN_MIB_BOOTARGS] => sysctl_string(""),
            [CTL_KERN, KERN_MIB_LOCKDOWN_MODE_STATE] => sysctl_i32(0),
            // 8 GiB physical memory; the legacy 32-bit physmem/usermem
            // selectors saturate to the largest positive page-aligned int.
            [CTL_HW, HW_MACHINE] => sysctl_string("arm64"),
            [CTL_HW, HW_MODEL] => sysctl_string("VirtualMac2,1"),
            [CTL_HW, HW_NCPU] => sysctl_i32(1),
            [CTL_HW, HW_BYTEORDER] => sysctl_i32(1234),
            [CTL_HW, HW_PHYSMEM] | [CTL_HW, HW_USERMEM] => sysctl_i32(0x7fff_f000),
            [CTL_HW, HW_PAGESIZE] => sysctl_i32(GUEST_PAGE_SIZE as i32),
            [CTL_HW, HW_EPOCH] => sysctl_i32(1),
            [CTL_HW, HW_FLOATINGPT] => sysctl_i32(1),
            [CTL_HW, HW_MACHINE_ARCH] => sysctl_string("arm64"),
            [CTL_HW, HW_VECTORUNIT] => sysctl_i32(1),
            [CTL_HW, HW_CACHELINE] => sysctl_i32(128),
            [CTL_HW, HW_L1ICACHESIZE] => sysctl_i32(131072),
            [CTL_HW, HW_L1DCACHESIZE] => sysctl_i32(65536),
            [CTL_HW, HW_L2CACHESIZE] => sysctl_i32(4 * 1024 * 1024),
            // 1 GHz time base: Mach ticks are nanoseconds (timebase {1, 1}).
            [CTL_HW, HW_TB_FREQ] => sysctl_i32(1_000_000_000),
            [CTL_HW, HW_MEMSIZE] => sysctl_u64(DEFAULT_MEMORY_SIZE),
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
            | [CTL_HW, HW_MIB_PHYSICALCPU_MAX] => sysctl_i32(1),
            [CTL_HW, HW_MIB_CPU64BIT_CAPABLE] | [CTL_HW, HW_MIB_OPTIONAL_ARM64] => sysctl_i32(1),
            [CTL_HW, HW_MIB_EPHEMERAL_STORAGE] => sysctl_i32(0),
            [0, SYSCTL_MIB_PROC_TRANSLATED] => sysctl_i32(0),
            [CTL_MACHDEP, MACHDEP_MIB_CPU_BRAND_STRING] => {
                sysctl_string("Apple arm64 (macsandbox)")
            }
            _ => return None,
        };
        Some(value)
    }

    /// Copies a sysctl value out following BSD `oldp`/`oldlenp` conventions:
    /// `oldp == NULL` is a size query; a too-small buffer copies the prefix,
    /// writes the required length to `*oldlenp`, and returns `ENOMEM`.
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

    /// `sysctl(202)`: `(int *name, u_int namelen, void *old, size_t *oldlenp,
    /// void *new, size_t newlen)`.
    ///
    /// Supports the `kern.*`/`hw.*`/`machdep.*` entries listed in
    /// [`Self::sysctl_name_to_mib`], plus XNU's internal name-to-MIB
    /// translation MIB `[0, 3]` (`sysctl.name2oid`) that libSystem's
    /// `sysctlbyname` uses: pass the dotted name as `new`/`newlen`, receive
    /// an `int[]` MIB in `old`. Unknown MIBs return `ENOTSUP` (rather than
    /// XNU's `ENOENT`) and are counted as `sysctl(mib=...)`.
    pub(crate) fn sys_sysctl(&mut self, state: &mut GuestState) {
        let name_ptr = state.x[0];
        let namelen = state.x[1];
        let oldp = state.x[2];
        let oldlenp = state.x[3];
        let newp = state.x[4];
        let newlen = state.x[5];

        if namelen < 2 || namelen as usize > CTL_MAXNAME {
            return_error(state, EINVAL);
            return;
        }
        let namelen = namelen as usize;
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

        // `sysctl.name2oid` ([0, 3]): translate a dotted name given in
        // `new`/`newlen` to an int MIB copied out via `old`/`oldlenp`.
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
            let Some(target) = Self::sysctl_name_to_mib(name) else {
                let key = format!("sysctl(name={name})");
                self.note_unimplemented(TrapKind::Bsd, SYS_SYSCTL as i64, key, state, None);
                return_error(state, ENOTSUP);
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

        if newp != 0 || newlen != 0 {
            // Every sysctl we expose is read-only.
            return_error(state, EPERM);
            return;
        }

        let Some(value) = self.sysctl_lookup_mib(&mib) else {
            let mib_str = mib
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(".");
            let key = format!("sysctl(mib={mib_str})");
            self.note_unimplemented(TrapKind::Bsd, SYS_SYSCTL as i64, key, state, None);
            return_error(state, ENOTSUP);
            return;
        };
        match self.sysctl_out(oldp, oldlenp, &value) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    /// `sysctlbyname(274)`: `(const char *name, size_t namelen, void *old,
    /// size_t *oldlenp, void *new, size_t newlen)`. XNU has this syscall even
    /// though libSystem usually reaches the same table via `[0, 3]` + 202.
    /// Unknown names return `ENOTSUP` and are counted.
    pub(crate) fn sys_sysctlbyname(&mut self, state: &mut GuestState) {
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
            return_error(state, ENOTSUP);
            return;
        }
        let Some(name_bytes) = self.memory.read_bytes(name_ptr, namelen as usize) else {
            return_error(state, EFAULT);
            return;
        };
        let name_str = String::from_utf8_lossy(name_bytes);
        let name = name_str.split('\0').next().unwrap_or("");
        if newp != 0 || newlen != 0 {
            return_error(state, EPERM);
            return;
        }
        let Some(mib) = Self::sysctl_name_to_mib(name) else {
            let key = format!("sysctl(name={name})");
            self.note_unimplemented(TrapKind::Bsd, SYS_SYSCTLBYNAME as i64, key, state, None);
            return_error(state, ENOTSUP);
            return;
        };
        let Some(value) = self.sysctl_lookup_mib(mib) else {
            let key = format!("sysctl(name={name})");
            self.note_unimplemented(TrapKind::Bsd, SYS_SYSCTLBYNAME as i64, key, state, None);
            return_error(state, ENOTSUP);
            return;
        };
        match self.sysctl_out(oldp, oldlenp, &value) {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    // -----------------------------------------------------------------------
    // Telemetry no-ops
    // -----------------------------------------------------------------------

    /// `kdebug_trace(180)` / `kdebug_trace64(179)`: tracing facility is off,
    /// so the call is a harmless success returning 0.
    pub(crate) fn sys_kdebug_trace(&mut self, state: &mut GuestState) {
        return_value(state, 0);
    }

    /// `kdebug_trace_string(178)`: returns 0 (no string registered).
    pub(crate) fn sys_kdebug_trace_string(&mut self, state: &mut GuestState) {
        return_value(state, 0);
    }

    /// `log_data(533)`: libsystem_trace/os_log bulk log upload; return 0.
    pub(crate) fn sys_log_data(&mut self, state: &mut GuestState) {
        return_value(state, 0);
    }

    // -----------------------------------------------------------------------
    // Fatal exits: abort_with_payload(521) / os_fault_with_payload(529)
    // -----------------------------------------------------------------------

    /// `abort_with_payload(521)`: prints the namespace/code/reason/payload and
    /// terminates with the `SIGABRT` shell status (134). Never returns.
    pub(crate) fn sys_abort_with_payload(
        &mut self,
        state: &mut GuestState,
    ) -> crate::SyscallOutcome {
        self.fatal_with_payload(state, "abort_with_payload", EXIT_SIGABRT)
    }

    /// `os_fault_with_payload(529)`: same reporting as `abort_with_payload`,
    /// with the `SIGSEGV` shell status (139). Never returns.
    pub(crate) fn sys_os_fault_with_payload(
        &mut self,
        state: &mut GuestState,
    ) -> crate::SyscallOutcome {
        self.fatal_with_payload(state, "os_fault_with_payload", EXIT_SIGSEGV)
    }

    fn fatal_with_payload(
        &mut self,
        state: &mut GuestState,
        name: &str,
        exit_code: i32,
    ) -> crate::SyscallOutcome {
        let namespace = state.x[0] as u32;
        let code = state.x[1];
        let payload_ptr = state.x[2];
        let payload_size = state.x[3] as u32 as usize;
        let reason_ptr = state.x[4];
        let reason_flags = state.x[5];

        let reason = read_c_string_lossy(self, reason_ptr, 1024);
        let shown = payload_size.min(64);
        let mut payload_hex = String::new();
        if payload_ptr != 0 && shown > 0 {
            if let Some(bytes) = self.memory.read_bytes(payload_ptr, shown) {
                for byte in bytes {
                    let _ = write!(payload_hex, "{byte:02x}");
                }
            } else {
                payload_hex.push_str("<unreadable>");
            }
            if payload_size > shown {
                let _ = write!(payload_hex, "...(+{} bytes)", payload_size - shown);
            }
        }
        eprintln!(
            "[kernel] {name}: namespace={namespace} code={code:#x} reason={:?} reason_flags={reason_flags:#x} payload_size={payload_size} payload={payload_hex}",
            reason
        );
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        crate::SyscallOutcome::Exit(exit_code)
    }
}
