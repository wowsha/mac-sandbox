//! Process, credential, resource-limit, kernel-info (`sysctl`, `proc_info`,
//! `csops`), miscellaneous no-op telemetry, and fatal-exit syscalls.
//!
//! Everything here works on the synthetic process record held in
//! [`crate::Kernel`] (`pid`, `ppid`, credentials, `exec_path`, ...). The
//! runtime supplies the real executable path/argv before running M2 userland.

use std::fmt::Write as _;
use std::io::Write;

use macsandbox_arch::GuestState;

use super::{read_c_string_lossy, return_error, return_value};
use crate::Kernel;
use crate::abi::*;
use crate::limits::{RLIMIT_NLIMITS, Rlimit};

impl Kernel {
    /// `iopolicysys(322)`: `(int cmd, struct _iopol_param_t *arg)` where the
    /// 12-byte argument is `{ int iop_scope; int iop_iotype; int iop_policy; }`.
    /// `IOPOL_CMD_GET` (1) copies the current policy back out; `IOPOL_CMD_SET`
    /// (2) stores it. Thread-scoped policies are keyed by the current tid.
    pub(crate) fn sys_iopolicysys(&mut self, state: &mut GuestState) {
        const IOPOL_CMD_GET: i32 = 1;
        const IOPOL_CMD_SET: i32 = 2;
        let cmd = state.x[0] as i32;
        let arg_ptr = state.x[1];
        if cmd != IOPOL_CMD_GET && cmd != IOPOL_CMD_SET {
            return_error(state, EINVAL);
            return;
        }
        let Some(bytes) = self.memory.read_bytes(arg_ptr, 12) else {
            return_error(state, EFAULT);
            return;
        };
        let scope = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let iotype = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let policy = i32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if !(0..=2).contains(&scope) {
            return_error(state, EINVAL);
            return;
        }
        let scope_key = if scope == 1 {
            self.threads.current_tid() as u32
        } else {
            0
        };
        let key = (scope_key, iotype, scope);
        if cmd == IOPOL_CMD_SET {
            if iotype == 0 && !(0..=5).contains(&policy) {
                return_error(state, EINVAL);
                return;
            }
            self.io_policies.insert(key, policy);
            return_value(state, 0);
            return;
        }
        let policy = self.io_policies.get(&key).copied().unwrap_or(0);
        let mut out = [0u8; 12];
        out[0..4].copy_from_slice(&scope.to_le_bytes());
        out[4..8].copy_from_slice(&iotype.to_le_bytes());
        out[8..12].copy_from_slice(&policy.to_le_bytes());
        if !self.memory.write_bytes(arg_ptr, &out) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    // -----------------------------------------------------------------------
    // Credentials
    // -----------------------------------------------------------------------

    /// `setuid(23)`. Unprivileged processes may switch `euid` between the real
    /// and saved uid; root may set all three.
    pub(crate) fn sys_setuid(&mut self, state: &mut GuestState) {
        let uid = state.x[0] as u32;
        let before = (self.uid, self.euid, self.svuid);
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
        self.after_credential_change(before != (self.uid, self.euid, self.svuid));
        return_value(state, 0);
    }

    /// `seteuid(183)`.
    pub(crate) fn sys_seteuid(&mut self, state: &mut GuestState) {
        let euid = state.x[0] as u32;
        let before = self.euid;
        if self.euid == 0 || euid == self.uid || euid == self.euid || euid == self.svuid {
            self.euid = euid;
            self.after_credential_change(before != self.euid);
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
        self.after_credential_change(
            (old_uid, old_euid, old_svuid) != (self.uid, self.euid, self.svuid),
        );
        return_value(state, 0);
    }

    /// `setgid(181)`.
    pub(crate) fn sys_setgid(&mut self, state: &mut GuestState) {
        let gid = state.x[0] as u32;
        let before = (self.gid, self.egid, self.svgid);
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
        self.after_credential_change(before != (self.gid, self.egid, self.svgid));
        return_value(state, 0);
    }

    /// `setegid(182)`.
    pub(crate) fn sys_setegid(&mut self, state: &mut GuestState) {
        let egid = state.x[0] as u32;
        let before = self.egid;
        if self.egid == 0 || egid == self.gid || egid == self.egid || egid == self.svgid {
            self.egid = egid;
            self.after_credential_change(before != self.egid);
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
        self.after_credential_change(
            (old_gid, old_egid, old_svgid) != (self.gid, self.egid, self.svgid),
        );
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
        self.sync_current_process();
        return_value(state, 0);
    }

    /// `getrusage(117)`: `(int who, struct rusage *rusage)`. Returns a
    /// 144-byte synthetic `struct rusage`: RUSAGE_SELF/THREAD report elapsed
    /// kernel time as user time and the mapped guest address space as
    /// `ru_maxrss` (plus recorded fields); RUSAGE_CHILDREN reports the
    /// accumulated rusage of reaped children.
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
        self.sync_current_process();
        let rec = self.current_process_snapshot();
        let out = if who == -1 {
            rec.children_rusage.encode()
        } else {
            let mut ru = rec.rusage;
            ru.utime = crate::process::Timeval::from_duration(self.elapsed_since_start());
            if who == 1 {
                ru.stime = crate::process::Timeval::default();
            }
            ru.maxrss = self.memory.total_mapped_bytes() as i64;
            ru.encode()
        };
        if !self.memory.write_bytes(rusage_ptr, &out) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    // -----------------------------------------------------------------------
    // Code signing: csops(169)
    // -----------------------------------------------------------------------

    /// `csops(169)`: `(pid, ops, useraddr, usersize)`. See
    /// [`super::codesign`] for the supported operations (status, cdhash,
    /// pidoffset, entitlements/signature blobs, identity/team id, flags).
    pub(crate) fn sys_csops(&mut self, state: &mut GuestState) {
        self.csops_dispatch(state, false);
    }

    /// `csops_audittoken(170)`: `(pid, ops, useraddr, usersize, audittoken)`.
    /// The audit token's pid/idversion must match the current process.
    pub(crate) fn sys_csops_audittoken(&mut self, state: &mut GuestState) {
        self.csops_dispatch(state, true);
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
    pub(crate) fn synthetic_uuid(&self) -> [u8; 16] {
        self.synthetic_uuid_for(self.pid, &self.exec_path)
    }

    /// Deterministic synthetic executable UUID for an arbitrary process
    /// record (`proc_info` uniq-identifier / originator queries on children).
    pub(crate) fn synthetic_uuid_for(&self, pid: i32, exec_path: &str) -> [u8; 16] {
        let mut state: u64 = 0xcbf2_9ce4_8422_2325;
        let mut mix = |bytes: &[u8]| {
            for &b in bytes {
                state ^= b as u64;
                state = state.wrapping_mul(0x0000_0100_0000_01b3);
            }
        };
        mix(&pid.to_le_bytes());
        mix(exec_path.as_bytes());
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
    pub(crate) fn synthetic_cdhash(&self) -> [u8; CS_CDHASH_LEN] {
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
    /// Implemented call numbers: `PROC_INFO_CALL_LISTPIDS` (1), `PIDINFO` (2)
    /// for any process record, `TERMINATE` (7), and `PIDORIGINATORINFO` (0xa).
    /// PIDINFO flavors: `PROC_PIDLISTFDS` (1), `PROC_PIDTASKALLINFO` (2),
    /// `PROC_PIDTBSDINFO` (3), `PROC_PIDTASKINFO` (4), `PROC_PIDLISTTHREADS`
    /// (6), `PROC_PIDPATHINFO` (11), `PROC_PIDT_SHORTBSDINFO` (13) and
    /// `PROC_PIDUNIQIDENTIFIERINFO` (17). Unknown call numbers/flavors return
    /// `ENOTSUP`/`EINVAL` and are counted.
    pub(crate) fn sys_proc_info(&mut self, state: &mut GuestState) {
        let callnum = state.x[0] as i32;
        let pid = state.x[1] as i32;
        let flavor = state.x[2] as u32;
        let arg = state.x[3];
        let buffer = state.x[4];
        let buffersize_raw = state.x[5] as i32;
        self.proc_info_impl(
            callnum,
            pid,
            flavor,
            arg,
            buffer,
            buffersize_raw,
            0,
            0,
            state,
        );
    }

    // -----------------------------------------------------------------------
    // sysctl(202) and sysctlbyname(274)
    // -----------------------------------------------------------------------

    /// `sysctl(202)` and `sysctlbyname(274)` delegate to [`super::sysctl`],
    /// which owns the full name/MIB table, `{0,1}`/`{0,2}`/`{0,3}` nodes and
    /// ENOMEM-with-length semantics.
    pub(crate) fn sys_sysctl(&mut self, state: &mut GuestState) {
        self.sysctl_syscall(state, SYS_SYSCTL);
    }

    /// `sysctlbyname(274)`.
    pub(crate) fn sys_sysctlbyname(&mut self, state: &mut GuestState) {
        self.sysctl_syscall(state, SYS_SYSCTLBYNAME);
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
