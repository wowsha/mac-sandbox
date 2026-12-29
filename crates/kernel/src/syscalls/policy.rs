//! Policy, audit, persona, coalition and misc security syscalls.
//!
//! Covers the §12/§14 surface around `__mac_syscall` and the `__mac_get_*`/
//! `__mac_set_*` label calls, `task_for_pid`/`task_name_for_pid`/
//! `task_inspect_for_pid`/`task_read_for_pid`, audit sessions and tokens,
//! `persona`, `coalition`/`coalition_info`, `memorystatus_control`,
//! `proc_rlimit_control`, `pid_suspend`/`pid_resume`/`pid_hibernate`,
//! `thread_selfcounts`, `kdebug_typefilter`, `kauth`/`identitysvc`, `settid`/
//! `gettid`, `usrctl`, `work_interval_ctl`, `kas_info`, `reboot`, `telemetry`,
//! `ledger`, `process_policy`, `proc_uuid_policy`, `proc_trace_log`,
//! `system_override` and `pid_shutdown_sockets`.
//!
//! Policy decisions are documented per call:
//! * `__mac_syscall("Sandbox", 2, ...)` and other Sandbox check-style calls
//!   return 0 (permissive / no sandbox profile loaded); the verify branch's
//!   rule that call 2 succeeds is matched.
//! * `__mac_syscall("Quarantine", 80..=83, ...)` returns 0 (quarantine xattr
//!   storage lives in the VFS).
//! * `__mac_syscall("AMFI", call, arg)` implements the operation surface
//!   observed in libsystem_trace/libxpc/AppleMobileFileIntegrity wrappers:
//!   calls 90/91 (dyld policy checks), 95 (cdhash trust-cache lookup), 96
//!   (bootarg state), 97/98 (local signing keys), 99/100 (local signing
//!   authorization), 101/105 (trust-cache load/unload) and 102 (launch
//!   constraint match) succeed with safe permissive outputs; calls 103/104
//!   (restricted execution mode) report `ENOTSUP` (disabled). Unknown AMFI
//!   calls and unknown policy names return `ENOPOLICY`.
//! * `task_for_pid`/`task_name_for_pid`/`task_inspect_for_pid`/`task_read_for_pid`
//!   allow only the same-uid target when `IdentityState::debug_entitled` is
//!   set and the TFP policy is not DENY; otherwise the Mach traps return
//!   `KERN_FAILURE` and the BSD calls return `EPERM` (with `MACH_PORT_NULL`
//!   copied out). Self is treated like any same-uid target because apps probe
//!   these calls to detect debuggers.
//! * `kas_info` always returns `EPERM` (slide/segment info is never exposed).
//! * `reboot` requires pid 1 (launchd) and root; all other callers get `EPERM`;
//!   RB_HALT (8) is accepted but no host reset is performed.
//! * `usrctl` requires pid 1 (initproc), matching XNU.
//! * `proc_uuid_policy`, `work_interval_ctl`, `process_policy`, `ledger`,
//!   `telemetry`, `system_override`, `proc_trace_log` are permissive stubs
//!   with argument validation; `identitysvc` is an entitlement/root-gated stub
//!   (the real user database is opendirectoryd, not the kernel).

use macsandbox_arch::GuestState;

use super::ext_abi::*;
use super::{return_error, return_value};
use crate::Kernel;
use crate::abi::*;
use crate::identity::*;
use crate::ports::{PortKind, TASK_SELF_PORT};

impl Kernel {
    // -----------------------------------------------------------------------
    // __mac_syscall and MAC label calls
    // -----------------------------------------------------------------------

    /// `__mac_syscall(381)`: `(char *policy, int call, user_addr_t arg)`.
    pub(crate) fn policy_mac_syscall(&mut self, state: &mut GuestState) {
        let policy = match self.read_guest_path(state.x[0]) {
            Ok(policy) => policy,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        let call = state.x[1] as i32;
        let arg = state.x[2];
        if self.trace {
            eprintln!("[mac_syscall] policy={policy:?} call={call} arg={arg:#x}");
        }
        if policy.len() >= 64 {
            return_error(state, ENAMETOOLONG);
            return;
        }
        match policy.as_str() {
            "Sandbox" => {
                // Permissive sandbox: no profile is enforced, so check-style
                // queries (including call 2) report "allowed".
                let _ = arg;
                return_value(state, 0);
            }
            "Quarantine" => {
                // Quarantine calls 80..=83 are handled by the VFS xattr store;
                // the kernel policy hook itself is a no-op success.
                if (80..=83).contains(&call) {
                    return_value(state, 0);
                } else {
                    return_error(state, ENOPOLICY);
                }
            }
            "AMFI" => {
                // AMFI is a registered policy (not "no policy"): dispatch its
                // known operations instead of returning ENOPOLICY. Only
                // genuinely unknown AMFI call numbers fall through to
                // ENOPOLICY below.
                match self.amfi_mac_syscall(call, arg) {
                    Ok(()) => return_value(state, 0),
                    Err(e) => return_error(state, e),
                }
            }
            _ => return_error(state, ENOPOLICY),
        }
    }

    /// Validates and copies an AMFI syscall argument struct from guest memory.
    fn amfi_arg(&self, arg: u64, len: usize) -> Result<Vec<u8>, u64> {
        if arg == 0 {
            return Err(EFAULT);
        }
        self.memory
            .read_bytes(arg, len)
            .map(|bytes| bytes.to_vec())
            .ok_or(EFAULT)
    }

    /// Writes a u64 result to a guest pointer, rejecting null/unmapped slots.
    fn amfi_write_u64(&mut self, ptr: u64, value: u64) -> Result<(), u64> {
        if ptr == 0 || !self.memory.write_u64(ptr, value) {
            Err(EFAULT)
        } else {
            Ok(())
        }
    }

    /// Validates `{ buffer_ptr: u64, size: u64 }` for the local-signing-key
    /// calls and zeroes `buffer_ptr` (meaning "no key provisioned").
    fn amfi_zero_key_buffer(&mut self, arg: u64, expected_size: u64) -> Result<(), u64> {
        let args = self.amfi_arg(arg, 16)?;
        let buf = u64::from_le_bytes(args[0..8].try_into().expect("8 bytes"));
        let size = u64::from_le_bytes(args[8..16].try_into().expect("8 bytes"));
        if size != expected_size {
            return Err(EINVAL);
        }
        if buf == 0 {
            return Err(EFAULT);
        }
        let zeros = vec![0u8; usize::try_from(expected_size).map_err(|_| EINVAL)?];
        if !self.memory.write_bytes(buf, &zeros) {
            return Err(EFAULT);
        }
        Ok(())
    }

    /// `__mac_syscall("AMFI", call, arg)` dispatch.
    ///
    /// Call numbers and argument layouts are taken from the wrappers in
    /// libsystem_trace (`_amfi_check_dyld_policy_self` = `0x185597e4c`) and
    /// dyld's embedded copy (`0x1804fe864`, which is what the real launch
    /// trace hits at LR `0x1804fe8a8`), libxpc/AMFI framework
    /// (`_amfi_interface_*`, `_amfi_launch_constraint_matches_process`,
    /// `_amfi_restricted_execution_mode_*`).
    fn amfi_mac_syscall(&mut self, call: i32, arg: u64) -> Result<(), u64> {
        match call {
            90 => {
                // _amfi_check_dyld_policy_self({options: u64, out: u64*}).
                // libsystem_trace's init checks `ret == 0 && (out bit 8)` and
                // gates OS_ACTIVITY_* env prefs on it. Report policy 0 (no
                // extra dyld policy permissions).
                let args = self.amfi_arg(arg, 16)?;
                let out_ptr = u64::from_le_bytes(args[8..16].try_into().expect("8 bytes"));
                self.amfi_write_u64(out_ptr, 0)
            }
            91 => {
                // _amfi_check_dyld_policy_for_pid({options: u64, out: u64*,
                // pid: u32}). Same zero-policy answer for any queried pid.
                let args = self.amfi_arg(arg, 24)?;
                let out_ptr = u64::from_le_bytes(args[8..16].try_into().expect("8 bytes"));
                self.amfi_write_u64(out_ptr, 0)
            }
            95 => {
                // _amfi_interface_cdhash_in_trustcache({cdhash: *const u8,
                // len: u32, pad: u32, result: u64}); len is 20..=64 in the
                // caller. The synthetic trust cache contains only CDHashes of
                // clean-room plug-in Mach-Os registered from the writable
                // Data plugin roots; everything else reports 0 (not found).
                let args = self.amfi_arg(arg, 24)?;
                let cdhash_ptr = u64::from_le_bytes(args[0..8].try_into().expect("8 bytes"));
                let len = u32::from_le_bytes(args[8..12].try_into().expect("4 bytes"));
                if !(20..=64).contains(&len) {
                    return Err(EINVAL);
                }
                if cdhash_ptr == 0 {
                    return Err(EFAULT);
                }
                let bytes = self
                    .memory
                    .read_bytes(cdhash_ptr, len as usize)
                    .ok_or(EFAULT)?;
                let found = self.plugin_cdhash_trusted(bytes);
                let result_ptr = arg.checked_add(16).ok_or(EFAULT)?;
                self.amfi_write_u64(result_ptr, u64::from(found))
            }
            96 => {
                // _amfi_interface_query_bootarg_state(out: u64*): report no
                // AMFI boot-arg overrides (state 0).
                let _args = self.amfi_arg(arg, 8)?;
                self.amfi_write_u64(arg, 0)
            }
            97 => {
                // _amfi_interface_get_local_signing_private_key(
                // {out: *mut u8, size: u64=0x91}). Zeroing the buffer makes
                // the wrapper's all-zero check return ENOENT ("no key").
                self.amfi_zero_key_buffer(arg, 0x91)
            }
            98 => {
                // _amfi_interface_get_local_signing_public_key(
                // {out: *mut u8, size: u64=0x61}).
                self.amfi_zero_key_buffer(arg, 0x61)
            }
            99 => {
                // _amfi_interface_set_local_signing_public_key(
                // {key: *const u8, size: u64=0x61}): validate and accept
                // (no persistent key store).
                let args = self.amfi_arg(arg, 16)?;
                let key_ptr = u64::from_le_bytes(args[0..8].try_into().expect("8 bytes"));
                let size = u64::from_le_bytes(args[8..16].try_into().expect("8 bytes"));
                if size != 0x61 {
                    return Err(EINVAL);
                }
                if key_ptr == 0 || self.memory.read_bytes(key_ptr, 0x61).is_none() {
                    return Err(EFAULT);
                }
                Ok(())
            }
            100 => {
                // _amfi_interface_authorize_local_signing_with_length(
                // {blob: *const u8, len: u32}); callers pass len 20..=64.
                // Accept provisionally signed blobs.
                let args = self.amfi_arg(arg, 16)?;
                let blob_ptr = u64::from_le_bytes(args[0..8].try_into().expect("8 bytes"));
                let len = u32::from_le_bytes(args[8..12].try_into().expect("4 bytes"));
                if !(20..=64).contains(&len) {
                    return Err(EINVAL);
                }
                if blob_ptr == 0 || self.memory.read_bytes(blob_ptr, len as usize).is_none() {
                    return Err(EFAULT);
                }
                Ok(())
            }
            101 => {
                // _amfi_load_trust_cache(args: 0x38-byte struct): no-op
                // success; at minimum require the argument block to be mapped.
                let _args = self.amfi_arg(arg, 0x38)?;
                Ok(())
            }
            102 => {
                // _amfi_launch_constraint_matches_process(
                // {constraint[0x20], argv?: u64, flags?: u32, err: u32*}
                // status pointer at +0x30). The wrapper returns true only
                // when the syscall succeeds and *status == 0. Synthetic
                // processes carry no launch constraints, so report ENOENT
                // (no match) through the status pointer.
                let args = self.amfi_arg(arg, 0x38)?;
                let status_ptr = u64::from_le_bytes(args[0x30..0x38].try_into().expect("8 bytes"));
                if status_ptr == 0 || !self.memory.write_u32(status_ptr, ENOENT as u32) {
                    return Err(EFAULT);
                }
                Ok(())
            }
            103 | 104 => {
                // _amfi_restricted_execution_mode_enable/status: the mode is
                // not implemented. The status wrapper maps any error to
                // false ("disabled").
                Err(ENOTSUP)
            }
            105 => {
                // _amfi_unload_trust_cache({handle: u64}): validate the
                // argument slot and accept (nothing to unload).
                let _args = self.amfi_arg(arg, 8)?;
                Ok(())
            }
            _ => Err(ENOPOLICY),
        }
    }

    /// Validates `struct user_mac { uint64_t m_buflen; uint64_t m_string; }`
    /// and returns `(buflen, m_string)`.
    fn mac_get_user_struct(&self, mac_p: u64) -> Result<(u64, u64), u64> {
        if mac_p == 0 {
            return Err(EFAULT);
        }
        let Some(bytes) = self.memory.read_bytes(mac_p, 16) else {
            return Err(EFAULT);
        };
        let buflen = u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes"));
        let m_string = u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes"));
        if buflen == 0 || buflen > 65536 || m_string == 0 {
            return Err(EINVAL);
        }
        Ok((buflen, m_string))
    }

    /// MAC get-label call: validates the user struct/string and writes an
    /// empty (permissive) label string.
    fn mac_do_get(&mut self, mac_p: u64) -> Result<(), u64> {
        let (buflen, m_string) = self.mac_get_user_struct(mac_p)?;
        let input = self.read_guest_path(m_string)?;
        if input.len() >= buflen as usize {
            return Err(EINVAL);
        }
        if !self.memory.write_bytes(m_string, &[0]) {
            return Err(EFAULT);
        }
        Ok(())
    }

    /// MAC set-label call: validates arguments and accepts the label.
    fn mac_do_set(&mut self, mac_p: u64) -> Result<(), u64> {
        let (buflen, m_string) = self.mac_get_user_struct(mac_p)?;
        let input = self.read_guest_path(m_string)?;
        if input.len() >= buflen as usize {
            return Err(EINVAL);
        }
        Ok(())
    }

    /// `__mac_get_proc(386)` / `__mac_set_proc(387)`.
    pub(crate) fn sys_mac_get_set_proc(&mut self, state: &mut GuestState, is_set: bool) {
        let result = if is_set {
            self.mac_do_set(state.x[0])
        } else {
            self.mac_do_get(state.x[0])
        };
        self.finish_unit(state, result);
    }

    /// `__mac_get_pid(390)`.
    pub(crate) fn sys_mac_get_pid(&mut self, state: &mut GuestState) {
        let pid = state.x[0] as i32;
        let mac_p = state.x[1];
        if pid != 0 && pid != self.pid {
            return_error(state, ESRCH);
            return;
        }
        let result = self.mac_do_get(mac_p);
        self.finish_unit(state, result);
    }

    /// `__mac_get_file`/`__mac_set_file`/`__mac_get_link`/`__mac_set_link`.
    pub(crate) fn sys_mac_get_set_path(&mut self, state: &mut GuestState, is_set: bool) {
        // arg0 path, arg1 mac_p.
        if let Err(e) = self.read_guest_path(state.x[0]) {
            return_error(state, e);
            return;
        }
        let result = if is_set {
            self.mac_do_set(state.x[1])
        } else {
            self.mac_do_get(state.x[1])
        };
        self.finish_unit(state, result);
    }

    /// `__mac_get_fd(388)` / `__mac_set_fd(389)`.
    pub(crate) fn sys_mac_get_set_fd(&mut self, state: &mut GuestState, is_set: bool) {
        let fd = state.x[0] as i32;
        let mac_p = state.x[1];
        if fd < 0 {
            return_error(state, EBADF);
            return;
        }
        if fd >= 3 && !self.vfs.as_ref().is_some_and(|vfs| vfs.is_open(fd)) {
            return_error(state, EBADF);
            return;
        }
        let result = if is_set {
            self.mac_do_set(mac_p)
        } else {
            self.mac_do_get(mac_p)
        };
        self.finish_unit(state, result);
    }

    /// `__mac_get_mount(425)`: `(char *path, struct mac *mac_p)`.
    pub(crate) fn sys_mac_get_mount(&mut self, state: &mut GuestState) {
        if let Err(e) = self.read_guest_path(state.x[0]) {
            return_error(state, e);
            return;
        }
        let result = self.mac_do_get(state.x[1]);
        self.finish_unit(state, result);
    }

    /// `__mac_mount(424)`: `(type, path, flags, data, mac_p)`. Label-only
    /// operation: validate the MAC label and accept.
    pub(crate) fn sys_mac_mount(&mut self, state: &mut GuestState) {
        let _ = (state.x[2], state.x[3]);
        let result = self.mac_do_set(state.x[4]);
        self.finish_unit(state, result);
    }

    /// `__mac_getfsstat(426)`: `(buf, bufsize, mac, macsize, flags)`.
    /// No mount labels are exposed: validate the label buffers if present and
    /// return 0 entries.
    pub(crate) fn sys_mac_getfsstat(&mut self, state: &mut GuestState) {
        let mac_p = state.x[2];
        let macsize = state.x[3];
        if mac_p != 0 && macsize != 0 {
            let result = self.mac_do_get(mac_p);
            if let Err(e) = result {
                return_error(state, e);
                return;
            }
        }
        return_value(state, 0);
    }

    fn finish_unit(&self, state: &mut GuestState, result: Result<(), u64>) {
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    // -----------------------------------------------------------------------
    // task_for_pid family
    // -----------------------------------------------------------------------

    /// Shared policy for `task_for_pid`/`task_name_for_pid`/`task_inspect_for_pid`/
    /// `task_read_for_pid`: only the same-uid target with the debug entitlement
    /// and non-DENY policy is allowed. Returns `KERN_SUCCESS` and the task port
    /// name on success, or `(KERN_FAILURE, MACH_PORT_NULL)` / `EPERM`.
    pub(crate) fn task_port_policy(&self, target_tport: u32, pid: i32) -> Result<u32, u64> {
        if target_tport != TASK_SELF_PORT {
            return Err(KERN_FAILURE);
        }
        if pid == 0 || pid != self.pid {
            return Err(KERN_FAILURE);
        }
        let same_uid = true; // single synthetic process
        let allowed = same_uid
            && self.identity.has_get_task_allow()
            && !self.identity.task_for_pid_deny;
        if !allowed {
            return Err(KERN_FAILURE);
        }
        Ok(TASK_SELF_PORT)
    }

    /// Mach trap `task_for_pid` (-45) / `task_name_for_pid` (-44):
    /// `(target_tport, pid, mach_port_name_t *t)`. Returns `kern_return_t` in
    /// x0 and always writes the result port name (0 on failure).
    pub(crate) fn handle_task_for_pid_trap(&mut self, state: &mut GuestState, name_only: bool) {
        let target_tport = state.x[0] as u32;
        let pid = state.x[1] as i32;
        let t_ptr = state.x[2];
        // `task_name_for_pid` for the calling process itself is permitted
        // without the debugger entitlement on XNU; libraries such as
        // IOHIDEventSystemClient rely on this to obtain a name-only task
        // port.  Preserve the explicit TFP-deny policy and keep the stricter
        // `task_for_pid` entitlement check unchanged.
        let self_name_lookup = name_only
            && target_tport == TASK_SELF_PORT
            && pid != 0
            && pid == self.pid
            && !self.identity.task_for_pid_deny;
        let result = if self_name_lookup {
            Ok(TASK_SELF_PORT)
        } else {
            self.task_port_policy(target_tport, pid)
        };
        let (kr, port) = match result {
            Ok(port) => (KERN_SUCCESS, port),
            Err(_) => (KERN_FAILURE, 0),
        };
        if t_ptr != 0 {
            let _ = self.memory.write_u32(t_ptr, port);
        }
        super::return_mach(state, kr);
    }

    /// BSD `task_inspect_for_pid(538)` / `task_read_for_pid(539)`:
    /// `(mach_port_name_t target_tport, int pid, mach_port_name_t *t)`.
    pub(crate) fn sys_task_inspect_or_read_for_pid(&mut self, state: &mut GuestState) {
        let target_tport = state.x[0] as u32;
        let pid = state.x[1] as i32;
        let t_ptr = state.x[2];
        if pid == 0 {
            if t_ptr != 0 {
                let _ = self.memory.write_u32(t_ptr, 0);
            }
            return_error(state, EPERM);
            return;
        }
        let result = self.task_port_policy(target_tport, pid);
        match result {
            Ok(port) => {
                if t_ptr == 0 || !self.memory.write_u32(t_ptr, port) {
                    return_error(state, EFAULT);
                } else {
                    return_value(state, 0);
                }
            }
            Err(_) => {
                if t_ptr != 0 {
                    let _ = self.memory.write_u32(t_ptr, 0);
                }
                return_error(state, EPERM);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Audit
    // -----------------------------------------------------------------------

    /// `getaudit_addr(357)`: `(struct auditinfo_addr *addr, int length)`.
    pub(crate) fn sys_getaudit_addr(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        let len = state.x[1] as i32;
        if addr == 0 {
            return_error(state, EFAULT);
            return;
        }
        if len <= 0 {
            return_error(state, EINVAL);
            return;
        }
        let mut bytes = self.identity.auditinfo_addr_bytes();
        // XNU hides the real audit mask from non-superusers.
        if self.euid != 0 {
            bytes[4..8].fill(0xff);
            bytes[8..12].fill(0xff);
        }
        let n = bytes.len().min(len as usize);
        if !self.memory.write_bytes(addr, &bytes[..n]) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    /// `setaudit_addr(358)`: `(struct auditinfo_addr *addr, int length)`.
    /// Requires root; updates the shared audit session table.
    pub(crate) fn sys_setaudit_addr(&mut self, state: &mut GuestState) {
        let addr = state.x[0];
        let len = state.x[1] as i32;
        if len <= 0 {
            return_error(state, EINVAL);
            return;
        }
        if addr == 0 {
            return_error(state, EFAULT);
            return;
        }
        let n = (len as usize).min(48);
        // Read up to the available struct bytes; the terminal type at offset 16
        // must be present.
        let Some(bytes) = self.memory.read_bytes(addr, n) else {
            return_error(state, EFAULT);
            return;
        };
        if n < 20 {
            return_error(state, EINVAL);
            return;
        }
        if self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        let at_type = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if at_type != AU_IPV4 && at_type != 16 {
            return_error(state, EINVAL);
            return;
        }
        if n < 40 {
            return_error(state, EINVAL);
            return;
        }
        let auid = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let asid_arg = i32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let new_asid = if asid_arg == AU_ASSIGN_ASID || asid_arg == 0 {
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
        let flags = if n >= 48 {
            let mut f = [0u8; 8];
            f.copy_from_slice(&bytes[40..48]);
            u64::from_le_bytes(f)
        } else {
            0
        };
        self.identity.update_audit_session(auid, new_asid, flags);
        // XNU copies the assigned auditinfo_addr back to the caller when an
        // ASID was requested via AU_ASSIGN_ASID.
        if asid_arg == AU_ASSIGN_ASID {
            let updated = self.identity.auditinfo_addr_bytes();
            let out_len = n.min(updated.len());
            if !self.memory.write_bytes(addr, &updated[..out_len]) {
                return_error(state, EFAULT);
                return;
            }
        }
        return_value(state, 0);
    }

    /// `auditon(351)`: `(int cmd, void *data, int length)`. Validates the
    /// control buffer and accepts the command as a no-op (auditing disabled).
    pub(crate) fn sys_auditon(&mut self, state: &mut GuestState) {
        let _cmd = state.x[0] as i32;
        let data = state.x[1];
        let length = state.x[2] as i32;
        if length <= 0 || length > 4096 {
            return_error(state, EINVAL);
            return;
        }
        if data == 0 || self.memory.read_bytes(data, length as usize).is_none() {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    /// `auditctl(359)`: `(char *path)`. Root only; validates the path and
    /// accepts (no audit trail is written).
    pub(crate) fn sys_auditctl(&mut self, state: &mut GuestState) {
        let path = state.x[0];
        if path == 0 {
            return_error(state, EINVAL);
            return;
        }
        if let Err(e) = self.read_guest_path(path) {
            return_error(state, e);
            return;
        }
        if self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        return_value(state, 0);
    }

    /// `audit(350)`: `(void *record, int length)`. Validates the record (and
    /// privilege); discards it because auditing is off.
    pub(crate) fn sys_audit(&mut self, state: &mut GuestState) {
        let record = state.x[0];
        let length = state.x[1] as i32;
        if length <= 0 || length > MAX_AUDIT_RECORD_SIZE {
            return_error(state, EINVAL);
            return;
        }
        if record == 0 || self.memory.read_bytes(record, length as usize).is_none() {
            return_error(state, EFAULT);
            return;
        }
        if self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        return_value(state, 0);
    }

    /// `audit_session_self(428)`: returns a send right for the current session.
    pub(crate) fn sys_audit_session_self(&mut self, state: &mut GuestState) {
        let asid = self.identity.audit_asid;
        let existing = self.identity.audit_sessions.get(&asid).and_then(|s| s.port);
        let port = match existing {
            Some(port) => port,
            None => {
                let port = self.ports.allocate_send_right(PortKind::Generic);
                if let Some(session) = self.identity.audit_sessions.get_mut(&asid) {
                    session.port = Some(port);
                }
                port
            }
        };
        return_value(state, port as u64);
    }

    /// `audit_session_join(429)`: `(mach_port_name_t port)`. Returns the joined
    /// session id (or `AU_DEFAUDITSID` on failure with EINVAL).
    pub(crate) fn sys_audit_session_join(&mut self, state: &mut GuestState) {
        let port = state.x[0] as u32;
        let found = self
            .identity
            .audit_sessions
            .values()
            .find(|s| s.port == Some(port))
            .map(|s| s.asid);
        match found {
            Some(asid) => {
                self.identity.audit_asid = asid;
                return_value(state, asid as u64);
            }
            None => return_error(state, EINVAL),
        }
    }

    /// `audit_session_port(432)`: `(au_asid_t asid, mach_port_name_t *p)`.
    pub(crate) fn sys_audit_session_port(&mut self, state: &mut GuestState) {
        let asid_arg = state.x[0] as i32;
        let port_ptr = state.x[1];
        let asid = if asid_arg == -1 {
            self.identity.audit_asid
        } else {
            asid_arg as u32
        };
        if !self.identity.audit_sessions.contains_key(&asid) {
            return_error(state, EINVAL);
            return;
        }
        let existing = self.identity.audit_sessions.get(&asid).and_then(|s| s.port);
        let port = match existing {
            Some(port) => port,
            None => {
                let port = self.ports.allocate_send_right(PortKind::Generic);
                if let Some(session) = self.identity.audit_sessions.get_mut(&asid) {
                    session.port = Some(port);
                }
                port
            }
        };
        if port_ptr == 0 || !self.memory.write_u32(port_ptr, port) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    // -----------------------------------------------------------------------
    // Persona
    // -----------------------------------------------------------------------

    /// `persona(494)`: `(operation, flags, info, id, idlen, path)`.
    pub(crate) fn sys_persona(&mut self, state: &mut GuestState) {
        let op = state.x[0] as u32;
        let _flags = state.x[1] as u32;
        let info_ptr = state.x[2];
        let id_ptr = state.x[3];
        let idlen_ptr = state.x[4];
        let path_ptr = state.x[5];

        match op {
            PERSONA_OP_ALLOC | PERSONA_OP_PALLOC => {
                if info_ptr == 0 {
                    return_error(state, EINVAL);
                    return;
                }
                let Some(info) = self.memory.read_bytes(info_ptr, PERSONA_INFO_SIZE) else {
                    return_error(state, EFAULT);
                    return;
                };
                let mut name_bytes = info
                    [PERSONA_INFO_OFF_NAME..PERSONA_INFO_OFF_NAME + PERSONA_INFO_OFF_NAME_LEN]
                    .to_vec();
                if let Some(nul) = name_bytes.iter().position(|&b| b == 0) {
                    name_bytes.truncate(nul);
                }
                let name = String::from_utf8_lossy(&name_bytes).into_owned();
                let persona_type = i32::from_le_bytes([
                    info[PERSONA_INFO_OFF_TYPE],
                    info[PERSONA_INFO_OFF_TYPE + 1],
                    info[PERSONA_INFO_OFF_TYPE + 2],
                    info[PERSONA_INFO_OFF_TYPE + 3],
                ]);
                if !(PERSONA_GUEST..=PERSONA_ENTERPRISE).contains(&persona_type) {
                    return_error(state, EINVAL);
                    return;
                }
                let uid = u32::from_le_bytes([
                    info[PERSONA_INFO_OFF_UID],
                    info[PERSONA_INFO_OFF_UID + 1],
                    info[PERSONA_INFO_OFF_UID + 2],
                    info[PERSONA_INFO_OFF_UID + 3],
                ]);
                let gid = u32::from_le_bytes([
                    info[PERSONA_INFO_OFF_GID],
                    info[PERSONA_INFO_OFF_GID + 1],
                    info[PERSONA_INFO_OFF_GID + 2],
                    info[PERSONA_INFO_OFF_GID + 3],
                ]);
                let path = if op == PERSONA_OP_PALLOC {
                    if path_ptr == 0 {
                        return_error(state, EINVAL);
                        return;
                    }
                    match self.read_guest_path(path_ptr) {
                        Ok(p) => Some(p),
                        Err(e) => {
                            return_error(state, e);
                            return;
                        }
                    }
                } else {
                    None
                };
                let id = self.identity.next_persona_id;
                if self.identity.personas.len() >= 512 {
                    return_error(state, EBUSY);
                    return;
                }
                self.identity.next_persona_id = self.identity.next_persona_id.saturating_add(1);
                let record = PersonaRecord {
                    id,
                    persona_type,
                    name: if name.is_empty() {
                        format!("persona-{id}")
                    } else {
                        name
                    },
                    uid,
                    gid,
                    path: path.or_else(|| {
                        Some(format!("/private/var/folders/zz/macsandbox-persona-{id}"))
                    }),
                    valid: true,
                };
                if id_ptr == 0 || !self.memory.write_u32(id_ptr, id) {
                    return_error(state, EFAULT);
                    return;
                }
                self.identity.personas.insert(id, record);
                return_value(state, 0);
            }
            PERSONA_OP_DEALLOC => {
                let Some(id) = self.memory.read_u32(id_ptr) else {
                    return_error(state, EFAULT);
                    return;
                };
                if self.identity.personas.remove(&id).is_none() {
                    return_error(state, ESRCH);
                    return;
                }
                if self.identity.current_persona == id {
                    self.identity.current_persona = DEFAULT_PERSONA_ID;
                }
                return_value(state, 0);
            }
            PERSONA_OP_GET => {
                let id = self.identity.current_persona;
                if id_ptr == 0 || !self.memory.write_u32(id_ptr, id) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            PERSONA_OP_INFO => {
                let Some(id) = self.memory.read_u32(id_ptr) else {
                    return_error(state, EFAULT);
                    return;
                };
                let lookup = if id == 0 {
                    self.identity.current_persona
                } else {
                    id
                };
                let Some(record) = self.identity.personas.get(&lookup) else {
                    return_error(state, ESRCH);
                    return;
                };
                let encoded = record.encode_info();
                if info_ptr == 0 || !self.memory.write_bytes(info_ptr, &encoded) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            PERSONA_OP_PIDINFO => {
                let Some(pid) = self.memory.read_u32(id_ptr) else {
                    return_error(state, EFAULT);
                    return;
                };
                if pid != 0 && pid as i32 != self.pid {
                    return_error(state, EPERM);
                    return;
                }
                let id = self.identity.current_persona;
                let Some(record) = self.identity.personas.get(&id) else {
                    return_error(state, ESRCH);
                    return;
                };
                let encoded = record.encode_info();
                if info_ptr == 0 || !self.memory.write_bytes(info_ptr, &encoded) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            PERSONA_OP_GETPATH => {
                let Some(id) = self.memory.read_u32(id_ptr) else {
                    return_error(state, EFAULT);
                    return;
                };
                let lookup = if id == 0 {
                    self.identity.current_persona
                } else {
                    id
                };
                let Some(path) = self
                    .identity
                    .personas
                    .get(&lookup)
                    .and_then(|p| p.path.clone())
                else {
                    return_error(state, ESRCH);
                    return;
                };
                if path_ptr == 0 {
                    return_error(state, EINVAL);
                    return;
                }
                let mut bytes = path.into_bytes();
                if bytes.len() >= MAXPATHLEN {
                    return_error(state, ENAMETOOLONG);
                    return;
                }
                bytes.push(0);
                if !self.memory.write_bytes(path_ptr, &bytes) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            PERSONA_OP_FIND | PERSONA_OP_FIND_BY_TYPE => {
                let Some(len_bytes) = self.memory.read_bytes(idlen_ptr, 8) else {
                    return_error(state, EFAULT);
                    return;
                };
                let mut cap = u64::from_le_bytes(len_bytes.try_into().expect("8 bytes")) as usize;
                let filter_info = if info_ptr != 0 {
                    self.memory
                        .read_bytes(info_ptr, PERSONA_INFO_SIZE)
                        .map(|b| b.to_vec())
                } else {
                    None
                };
                let mut ids: Vec<u32> = self
                    .identity
                    .personas
                    .values()
                    .filter(|p| {
                        if op == PERSONA_OP_FIND_BY_TYPE {
                            match &filter_info {
                                Some(info) => {
                                    let ty = i32::from_le_bytes([
                                        info[PERSONA_INFO_OFF_TYPE],
                                        info[PERSONA_INFO_OFF_TYPE + 1],
                                        info[PERSONA_INFO_OFF_TYPE + 2],
                                        info[PERSONA_INFO_OFF_TYPE + 3],
                                    ]);
                                    ty == 0 || p.persona_type == ty
                                }
                                None => true,
                            }
                        } else {
                            match &filter_info {
                                Some(info) => {
                                    let mut name_bytes = info[PERSONA_INFO_OFF_NAME
                                        ..PERSONA_INFO_OFF_NAME + PERSONA_INFO_OFF_NAME_LEN]
                                        .to_vec();
                                    if let Some(nul) = name_bytes.iter().position(|&b| b == 0) {
                                        name_bytes.truncate(nul);
                                    }
                                    let name = String::from_utf8_lossy(&name_bytes).into_owned();
                                    let uid = u32::from_le_bytes([
                                        info[PERSONA_INFO_OFF_UID],
                                        info[PERSONA_INFO_OFF_UID + 1],
                                        info[PERSONA_INFO_OFF_UID + 2],
                                        info[PERSONA_INFO_OFF_UID + 3],
                                    ]);
                                    let ty = i32::from_le_bytes([
                                        info[PERSONA_INFO_OFF_TYPE],
                                        info[PERSONA_INFO_OFF_TYPE + 1],
                                        info[PERSONA_INFO_OFF_TYPE + 2],
                                        info[PERSONA_INFO_OFF_TYPE + 3],
                                    ]);
                                    (name.is_empty() || p.name == name)
                                        && (uid == 0 || p.uid == uid)
                                        && (ty == 0 || p.persona_type == ty)
                                }
                                None => true,
                            }
                        }
                    })
                    .map(|p| p.id)
                    .collect();
                ids.sort_unstable();
                let total = ids.len();
                let copy_count = cap.min(total);
                for (i, id) in ids.iter().take(copy_count).enumerate() {
                    if id_ptr == 0 || !self.memory.write_u32(id_ptr + (i as u64) * 4, *id) {
                        return_error(state, EFAULT);
                        return;
                    }
                }
                cap = total;
                if !self.memory.write_u64(idlen_ptr, cap as u64) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            _ => return_error(state, ENOSYS),
        }
    }

    // -----------------------------------------------------------------------
    // Coalitions
    // -----------------------------------------------------------------------

    /// `coalition(458)`: `(operation, uint64_t *cid, flags)`.
    pub(crate) fn sys_coalition(&mut self, state: &mut GuestState) {
        let operation = state.x[0] as u32;
        let cid_ptr = state.x[1];
        let flags = state.x[2] as u32;
        match operation {
            COALITION_OP_CREATE => {
                if flags & !COALITION_CREATE_FLAGS_MASK != 0 {
                    return_error(state, EINVAL);
                    return;
                }
                let ctype = (flags & 0xF0) >> 4;
                if ctype > COALITION_TYPE_JETSAM {
                    return_error(state, EINVAL);
                    return;
                }
                let role = (flags & 0xF00) >> 8;
                if role > 4 {
                    return_error(state, EINVAL);
                    return;
                }
                let id = self.identity.next_coalition_id;
                self.identity.next_coalition_id = self.identity.next_coalition_id.saturating_add(1);
                let record = CoalitionRecord {
                    id,
                    coalition_type: ctype,
                    role,
                    flags,
                    name: format!("coalition-{id}"),
                    terminated: false,
                    policy: std::collections::BTreeMap::new(),
                };
                if cid_ptr == 0 || !self.memory.write_u64(cid_ptr, id) {
                    return_error(state, EFAULT);
                    return;
                }
                self.identity.coalitions.insert(id, record);
                return_value(state, 0);
            }
            COALITION_OP_TERMINATE => {
                if flags != 0 {
                    return_error(state, EINVAL);
                    return;
                }
                let Some(cid) = self.memory.read_u64(cid_ptr) else {
                    return_error(state, EFAULT);
                    return;
                };
                match self.identity.coalitions.get_mut(&cid) {
                    Some(record) => {
                        record.terminated = true;
                        return_value(state, 0);
                    }
                    None => return_error(state, ESRCH),
                }
            }
            COALITION_OP_REAP => {
                if flags != 0 {
                    return_error(state, EINVAL);
                    return;
                }
                let Some(cid) = self.memory.read_u64(cid_ptr) else {
                    return_error(state, EFAULT);
                    return;
                };
                match self.identity.coalitions.get(&cid) {
                    None => return_error(state, ESRCH),
                    Some(record) if !record.terminated => return_error(state, EBUSY),
                    Some(_) => {
                        self.identity.coalitions.remove(&cid);
                        return_value(state, 0);
                    }
                }
            }
            _ => return_error(state, ENOSYS),
        }
    }

    /// `coalition_info(459)`: `(flavor, uint64_t *cid, buffer, size_t *bufsize)`.
    pub(crate) fn sys_coalition_info(&mut self, state: &mut GuestState) {
        let flavor = state.x[0] as u32;
        let cid_ptr = state.x[1];
        let buffer = state.x[2];
        let bufsize_ptr = state.x[3];
        let Some(cid) = self.memory.read_u64(cid_ptr) else {
            return_error(state, EFAULT);
            return;
        };
        let Some(record) = self.identity.coalitions.get(&cid).cloned() else {
            return_error(state, ESRCH);
            return;
        };
        let Some(size_bytes) = self.memory.read_bytes(bufsize_ptr, 8) else {
            return_error(state, EFAULT);
            return;
        };
        let bufsize = u64::from_le_bytes(size_bytes.try_into().expect("8 bytes")) as usize;
        let result: Result<(), u64> = match flavor {
            COALITION_INFO_RESOURCE_USAGE => {
                if buffer == 0 && bufsize > 0 {
                    Err(EFAULT)
                } else {
                    let mut out = vec![0u8; COALITION_RESOURCE_USAGE_SIZE];
                    // cpu_time_eqos_len @ 184 = 7
                    out[184..192].copy_from_slice(&7u64.to_le_bytes());
                    // phys_footprint @ 320
                    let mapped = self.memory.total_mapped_bytes();
                    out[320..328].copy_from_slice(&mapped.to_le_bytes());
                    let n = bufsize.min(out.len());
                    if n > 0 && !self.memory.write_bytes(buffer, &out[..n]) {
                        Err(EFAULT)
                    } else {
                        Ok(())
                    }
                }
            }
            COALITION_INFO_SET_NAME => {
                if record.coalition_type != COALITION_TYPE_JETSAM {
                    Err(EINVAL)
                } else if buffer == 0 && bufsize > 0 {
                    Err(EFAULT)
                } else {
                    let n = bufsize.min(63);
                    let mut name = vec![0u8; n];
                    if n > 0 {
                        let Some(bytes) = self.memory.read_bytes(buffer, n) else {
                            return_error(state, EFAULT);
                            return;
                        };
                        name.copy_from_slice(bytes);
                    }
                    if let Some(nul) = name.iter().position(|&b| b == 0) {
                        name.truncate(nul);
                    }
                    if let Some(record) = self.identity.coalitions.get_mut(&cid) {
                        record.name = String::from_utf8_lossy(&name).into_owned();
                    }
                    Ok(())
                }
            }
            COALITION_INFO_SET_EFFICIENCY => {
                if record.coalition_type != COALITION_TYPE_JETSAM {
                    Err(EINVAL)
                } else if buffer == 0 || bufsize < 8 {
                    Err(EFAULT)
                } else {
                    match self.memory.read_u64(buffer) {
                        None => Err(EFAULT),
                        Some(flags) => {
                            if flags & !1 != 0 || flags == 0 {
                                Err(EINVAL)
                            } else {
                                // COALITION_FLAGS_EFFICIENT (0x1) no longer supported.
                                Err(ENOTSUP)
                            }
                        }
                    }
                }
            }
            COALITION_INFO_GET_DEBUG_INFO => {
                if buffer == 0 && bufsize > 0 {
                    Err(EFAULT)
                } else {
                    let mut out = [0u8; COALITION_DEBUG_INFO_SIZE];
                    out[0..8].copy_from_slice(&cid.to_le_bytes());
                    let n = bufsize.min(out.len());
                    if n > 0 && !self.memory.write_bytes(buffer, &out[..n]) {
                        Err(EFAULT)
                    } else {
                        Ok(())
                    }
                }
            }
            _ => Err(EINVAL),
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    /// `coalition_ledger(532)`.
    pub(crate) fn sys_coalition_ledger(&mut self, state: &mut GuestState) {
        let operation = state.x[0] as u32;
        let cid_ptr = state.x[1];
        let buffer = state.x[2];
        let bufsize_ptr = state.x[3];
        if self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        let Some(cid) = self.memory.read_u64(cid_ptr) else {
            return_error(state, EFAULT);
            return;
        };
        if !self.identity.coalitions.contains_key(&cid) {
            return_error(state, ESRCH);
            return;
        }
        let Some(size_bytes) = self.memory.read_bytes(bufsize_ptr, 8) else {
            return_error(state, EFAULT);
            return;
        };
        let bufsize = u64::from_le_bytes(size_bytes.try_into().expect("8 bytes"));
        if operation != 1 || bufsize < 8 || buffer == 0 || self.memory.read_u64(buffer).is_none() {
            return_error(state, EINVAL);
            return;
        }
        return_value(state, 0);
    }

    /// `coalition_policy_set(556)` / `coalition_policy_get(557)`.
    pub(crate) fn sys_coalition_policy(&mut self, state: &mut GuestState, is_set: bool) {
        let cid = state.x[0];
        let flavor = state.x[1] as u32;
        let value = state.x[2] as u32;
        let Some(record) = self.identity.coalitions.get_mut(&cid) else {
            return_error(state, ESRCH);
            return;
        };
        if is_set {
            record.policy.insert(flavor, value);
            return_value(state, 0);
        } else {
            let v = record.policy.get(&flavor).copied().unwrap_or(0);
            return_value(state, v as u64);
        }
    }

    // -----------------------------------------------------------------------
    // memorystatus
    // -----------------------------------------------------------------------

    /// `memorystatus_control(440)`: `(command, pid, flags, buffer, buffersize)`.
    pub(crate) fn sys_memorystatus_control(&mut self, state: &mut GuestState) {
        let command = state.x[0] as u32;
        let pid = state.x[1] as i32;
        let flags = state.x[2] as u32;
        let buffer = state.x[3];
        let buffersize = state.x[4];

        if buffersize > MEMORYSTATUS_BUFFERSIZE_MAX {
            return_error(state, EINVAL);
            return;
        }
        if pid != 0 && pid != self.pid {
            // Some commands (e.g. GET_KILL_COUNTS) use pid as a priority; only
            // reject clearly foreign pids for process-targeted commands.
            let process_targeted = matches!(
                command,
                MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT
                    | MEMORYSTATUS_CMD_SET_MEMLIMIT_PROPERTIES
                    | MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES
                    | MEMORYSTATUS_CMD_SET_PROCESS_IS_MANAGED
                    | MEMORYSTATUS_CMD_GET_PROCESS_IS_MANAGED
                    | MEMORYSTATUS_CMD_SET_PROCESS_IS_FREEZABLE
                    | MEMORYSTATUS_CMD_GET_PROCESS_IS_FREEZABLE
                    | MEMORYSTATUS_CMD_GET_PROCESS_IS_FROZEN
                    | MEMORYSTATUS_CMD_MARK_PROCESS_COALITION_SWAPPABLE
                    | MEMORYSTATUS_CMD_GET_PROCESS_COALITION_IS_SWAPPABLE
                    | MEMORYSTATUS_CMD_CONVERT_MEMLIMIT_MB
            );
            if process_targeted {
                return_error(state, ESRCH);
                return;
            }
        }
        let result: Result<(), u64> = match command {
            MEMORYSTATUS_CMD_GET_PRESSURE_STATUS => {
                if buffer != 0 {
                    write_out_u32(self, buffer, buffersize, 0)
                } else {
                    Ok(())
                }
            }
            MEMORYSTATUS_CMD_SET_PROCESS_IS_MANAGED => {
                self.identity.memstat_managed = flags != 0;
                Ok(())
            }
            MEMORYSTATUS_CMD_GET_PROCESS_IS_MANAGED => {
                if buffer == 0 {
                    Err(EFAULT)
                } else {
                    write_out_u32(
                        self,
                        buffer,
                        buffersize,
                        self.identity.memstat_managed as u32,
                    )
                }
            }
            MEMORYSTATUS_CMD_SET_PROCESS_IS_FREEZABLE => {
                self.identity.memstat_freezable = flags != 0;
                Ok(())
            }
            MEMORYSTATUS_CMD_GET_PROCESS_IS_FREEZABLE => {
                if buffer == 0 {
                    Err(EFAULT)
                } else {
                    write_out_u32(
                        self,
                        buffer,
                        buffersize,
                        self.identity.memstat_freezable as u32,
                    )
                }
            }
            MEMORYSTATUS_CMD_GET_PROCESS_IS_FROZEN => {
                if buffer == 0 {
                    Err(EFAULT)
                } else {
                    write_out_u32(
                        self,
                        buffer,
                        buffersize,
                        self.identity.memstat_frozen as u32,
                    )
                }
            }
            MEMORYSTATUS_CMD_MARK_PROCESS_COALITION_SWAPPABLE => {
                self.identity.memstat_swappable = true;
                Ok(())
            }
            MEMORYSTATUS_CMD_GET_PROCESS_COALITION_IS_SWAPPABLE => {
                if buffer == 0 {
                    Err(EFAULT)
                } else {
                    write_out_u32(
                        self,
                        buffer,
                        buffersize,
                        self.identity.memstat_swappable as u32,
                    )
                }
            }
            MEMORYSTATUS_CMD_AGGRESSIVE_JETSAM_LENIENT_MODE_ENABLE => {
                self.identity.memstat_jetsam_lenient = true;
                Ok(())
            }
            MEMORYSTATUS_CMD_AGGRESSIVE_JETSAM_LENIENT_MODE_DISABLE => {
                self.identity.memstat_jetsam_lenient = false;
                Ok(())
            }
            MEMORYSTATUS_CMD_GET_AGGRESSIVE_JETSAM_LENIENT_MODE => {
                if buffer != 0 {
                    write_out_u32(
                        self,
                        buffer,
                        buffersize,
                        self.identity.memstat_jetsam_lenient as u32,
                    )
                } else {
                    Ok(())
                }
            }
            MEMORYSTATUS_CMD_PRIVILEGED_LISTENER_ENABLE
            | MEMORYSTATUS_CMD_PRIVILEGED_LISTENER_DISABLE
            | MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT
            | MEMORYSTATUS_CMD_SET_MEMLIMIT_PROPERTIES => Ok(()),
            MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES => {
                if buffer == 0 && buffersize > 0 {
                    Err(EFAULT)
                } else {
                    // struct memorystatus_memlimit_properties: active/inactive
                    // limits (int32) + flags (uint32); report 0 = unlimited.
                    let out = [0u8; 24];
                    let n = (buffersize as usize).min(out.len());
                    if n > 0 && !self.memory.write_bytes(buffer, &out[..n]) {
                        Err(EFAULT)
                    } else {
                        Ok(())
                    }
                }
            }
            MEMORYSTATUS_CMD_CONVERT_MEMLIMIT_MB => {
                if buffer != 0 {
                    write_out_u32(self, buffer, buffersize, flags)
                } else {
                    Ok(())
                }
            }
            MEMORYSTATUS_CMD_GET_PRIORITY_LIST => Ok(()),
            MEMORYSTATUS_CMD_GET_JETSAM_SNAPSHOT => {
                if buffer != 0 && buffersize >= 8 {
                    let _ = self.memory.write_bytes(buffer, &[0u8; 8]);
                }
                Ok(())
            }
            MEMORYSTATUS_CMD_GET_KILL_COUNTS => {
                if buffer == 0 || !buffersize.is_multiple_of(4) {
                    Err(EINVAL)
                } else if !self
                    .memory
                    .write_bytes(buffer, &vec![0u8; buffersize as usize])
                {
                    Err(EFAULT)
                } else {
                    Ok(())
                }
            }
            _ => Err(EINVAL),
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }

    /// `memorystatus_get_level(453)`: writes the system memory pressure level
    /// (0 = normal).
    pub(crate) fn sys_memorystatus_get_level(&mut self, state: &mut GuestState) {
        let level_ptr = state.x[0];
        if level_ptr == 0 {
            return_error(state, EFAULT);
            return;
        }
        if !self.memory.write_u32(level_ptr, 0) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    // -----------------------------------------------------------------------
    // rlimits / suspend / suspend helpers
    // -----------------------------------------------------------------------

    /// `proc_rlimit_control(446)`: `(pid, flavor, arg)`.
    pub(crate) fn sys_proc_rlimit_control(&mut self, state: &mut GuestState) {
        let pid = state.x[0] as i32;
        let flavor = state.x[1] as i32;
        let arg = state.x[2];
        if pid != -1 && pid != self.pid {
            return_error(state, ESRCH);
            return;
        }
        match flavor as u64 {
            RLIMIT_WAKEUPS_MONITOR => return_value(state, 0),
            RLIMIT_CPU_USAGE_MONITOR => return_value(state, 0),
            RLIMIT_THREAD_CPULIMITS => {
                if pid != -1 {
                    return_error(state, EINVAL);
                    return;
                }
                let percent = (arg & 0xff) as u8;
                if percent == 0 || percent >= 100 {
                    return_error(state, EINVAL);
                } else {
                    return_value(state, 0);
                }
            }
            RLIMIT_FOOTPRINT_INTERVAL => {
                if arg & FOOTPRINT_INTERVAL_RESET == 0 {
                    return_error(state, EINVAL);
                } else {
                    return_value(state, 0);
                }
            }
            _ => return_error(state, EINVAL),
        }
    }

    /// `pid_suspend(433)` / `pid_resume(434)` / `pid_hibernate(435)`.
    pub(crate) fn sys_pid_suspend_family(&mut self, state: &mut GuestState) {
        let pid = state.x[0] as i32;
        if pid == 0 {
            return_error(state, EPERM);
            return;
        }
        if pid != self.pid {
            return_error(state, ESRCH);
            return;
        }
        // Same-uid/self with unprivileged debug policy: suspend/resume of self
        // is accepted as a no-op (single-threaded synthetic process).
        return_value(state, 0);
    }

    /// `pid_shutdown_sockets(436)`.
    pub(crate) fn sys_pid_shutdown_sockets(&mut self, state: &mut GuestState) {
        let pid = state.x[0] as i32;
        if pid == self.pid || pid == 0 {
            return_value(state, 0);
        } else {
            return_error(state, ESRCH);
        }
    }

    // -----------------------------------------------------------------------
    // thread_selfcounts / kdebug
    // -----------------------------------------------------------------------

    /// `thread_selfcounts(186)`: `(kind, buf, size)`.
    pub(crate) fn sys_thread_selfcounts(&mut self, state: &mut GuestState) {
        let kind = state.x[0] as u32;
        let buf = state.x[1];
        let size = state.x[2];
        let one_size: usize = match kind {
            THSC_CPI | THSC_CPI_PER_PERF_LEVEL => 16,
            THSC_TIME_CPI | THSC_TIME_CPI_PER_PERF_LEVEL => 32,
            THSC_TIME_ENERGY_CPI | THSC_TIME_ENERGY_CPI_PER_PERF_LEVEL => 40,
            _ => {
                return_error(state, ENOTSUP);
                return;
            }
        };
        let total = one_size;
        let mut out = vec![0u8; total];
        let user_time = self.absolute_time_ticks();
        let fill_time = |entry: &mut [u8]| match kind {
            THSC_CPI | THSC_CPI_PER_PERF_LEVEL => {}
            THSC_TIME_CPI | THSC_TIME_CPI_PER_PERF_LEVEL => {
                entry[16..24].copy_from_slice(&user_time.to_le_bytes());
            }
            _ => {
                entry[16..24].copy_from_slice(&user_time.to_le_bytes());
            }
        };
        for entry in out.chunks_mut(one_size) {
            fill_time(entry);
        }
        if buf == 0 && size > 0 {
            return_error(state, EFAULT);
            return;
        }
        let n = (size as usize).min(out.len());
        if n > 0 && !self.memory.write_bytes(buf, &out[..n]) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    /// `kdebug_typefilter(177)`: no-op success (no typefilter to copy).
    pub(crate) fn sys_kdebug_typefilter(&mut self, state: &mut GuestState) {
        let _ = (state.x[0], state.x[1]);
        return_value(state, 0);
    }

    // -----------------------------------------------------------------------
    // kauth / identity / credentials
    // -----------------------------------------------------------------------

    /// `settid(285)`: `(uid, gid)`. Root may set the per-thread override.
    pub(crate) fn sys_settid(&mut self, state: &mut GuestState) {
        let uid = state.x[0] as u32;
        let gid = state.x[1] as u32;
        if self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        self.identity.tid_override = Some((uid, gid));
        return_value(state, 0);
    }

    /// `gettid(286)`: `(uid_t *uidp, gid_t *gidp)`. ESRCH when no override is
    /// active (matching XNU).
    pub(crate) fn sys_gettid(&mut self, state: &mut GuestState) {
        let uidp = state.x[0];
        let gidp = state.x[1];
        let Some((uid, gid)) = self.identity.tid_override else {
            return_error(state, ESRCH);
            return;
        };
        if uidp == 0 || gidp == 0 {
            return_error(state, EFAULT);
            return;
        }
        if !self.memory.write_u32(uidp, uid) || !self.memory.write_u32(gidp, gid) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    /// `settid_with_pid(311)`: `(pid, assume)`.
    pub(crate) fn sys_settid_with_pid(&mut self, state: &mut GuestState) {
        let pid = state.x[0] as i32;
        let assume = state.x[1] as i32;
        if assume != 0 {
            if pid == 0 || pid != self.pid {
                return_error(state, ESRCH);
                return;
            }
            if self.euid != 0 {
                return_error(state, EPERM);
                return;
            }
            self.identity.tid_override = Some((self.euid, self.egid));
        } else {
            if self.euid != 0 {
                return_error(state, EPERM);
                return;
            }
            self.identity.tid_override = None;
        }
        return_value(state, 0);
    }

    /// `identitysvc(293)`: `(opcode, message)`. Entitlement-gated in XNU; we
    /// require root (or the identity-resolver role) and implement the
    /// registration/cache-size opcodes without a resolver daemon.
    pub(crate) fn sys_identitysvc(&mut self, state: &mut GuestState) {
        let opcode = state.x[0] as i32;
        let message = state.x[1];
        if self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        match opcode {
            KAUTH_EXTLOOKUP_REGISTER => return_value(state, 0),
            KAUTH_GET_CACHE_SIZES => {
                if message == 0 {
                    return_error(state, EFAULT);
                    return;
                }
                // struct kauth_cache_sizes { u32 kcs_group_size; u32 kcs_id_size; }
                let mut sizes = [0u8; 8];
                sizes[0..4].copy_from_slice(&100u32.to_le_bytes());
                sizes[4..8].copy_from_slice(&100u32.to_le_bytes());
                if !self.memory.write_bytes(message, &sizes) {
                    return_error(state, EFAULT);
                } else {
                    return_value(state, 0);
                }
            }
            KAUTH_SET_CACHE_SIZES => {
                if message == 0 || self.memory.read_bytes(message, 8).is_none() {
                    return_error(state, EFAULT);
                } else {
                    return_value(state, 0);
                }
            }
            KAUTH_CLEAR_CACHES => return_value(state, 0),
            _ => return_error(state, EPERM),
        }
    }

    /// `__kauth_cred_uid2pwnam` family external lookup is resolved in user
    /// space (opendirectoryd) via `identitysvc`; no separate syscall exists.
    /// This hook documents the stub and always reports "no entry".
    #[allow(dead_code)]
    pub(crate) fn kauth_external_lookup_stub(&self) -> Result<(), u64> {
        Err(ENOENT)
    }

    // -----------------------------------------------------------------------
    // Misc policy/telemetry stubs
    // -----------------------------------------------------------------------

    /// `usrctl(445)`: `(flags)`. Only initproc (pid 1) may call it; flushes
    /// are accepted as no-ops.
    pub(crate) fn sys_usrctl(&mut self, state: &mut GuestState) {
        if self.pid != 1 {
            return_error(state, EPERM);
            return;
        }
        return_value(state, 0);
    }

    /// `work_interval_ctl(499)`: `(operation, work_interval_id, arg, len)`.
    /// `WORK_INTERVAL_OPERATION_CREATE` returns ENOTSUP like XNU. CREATE2 and
    /// the remaining operations are permissive stubs with argument validation.
    pub(crate) fn sys_work_interval_ctl(&mut self, state: &mut GuestState) {
        let operation = state.x[0] as u32;
        let id = state.x[1];
        let arg = state.x[2];
        let len = state.x[3];
        const CREATE_PARAMS_SIZE: u64 = 16;
        match operation {
            WORK_INTERVAL_OPERATION_CREATE => return_error(state, ENOTSUP),
            WORK_INTERVAL_OPERATION_CREATE2 => {
                if arg == 0 || id != 0 || len < CREATE_PARAMS_SIZE {
                    return_error(state, EINVAL);
                    return;
                }
                let Some(bytes) = self.memory.read_bytes(arg, CREATE_PARAMS_SIZE as usize) else {
                    return_error(state, EFAULT);
                    return;
                };
                let mut out = bytes.to_vec();
                // Echo the caller's port/flags and assign a synthetic id.
                let synthetic_id: u64 = 1;
                out[0..8].copy_from_slice(&synthetic_id.to_le_bytes());
                if !self.memory.write_bytes(arg, &out) {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            WORK_INTERVAL_OPERATION_SET_FLAGS
            | WORK_INTERVAL_OPERATION_GET_FLAGS
            | WORK_INTERVAL_OPERATION_SET_NAME
            | WORK_INTERVAL_OPERATION_SET_WORKLOAD_ID
            | WORK_INTERVAL_OPERATION_NOTIFY => {
                if arg == 0 || len == 0 {
                    return_error(state, EINVAL);
                    return;
                }
                if operation == WORK_INTERVAL_OPERATION_GET_FLAGS {
                    if len < CREATE_PARAMS_SIZE
                        || self
                            .memory
                            .read_bytes(arg, CREATE_PARAMS_SIZE as usize)
                            .is_none()
                    {
                        return_error(state, EINVAL);
                        return;
                    }
                } else if self
                    .memory
                    .read_bytes(arg, (len as usize).min(4096))
                    .is_none()
                {
                    return_error(state, EFAULT);
                    return;
                }
                return_value(state, 0);
            }
            _ => return_error(state, EINVAL),
        }
    }

    /// `kas_info(439)`: never exposes kernel slide/segment info.
    pub(crate) fn sys_kas_info(&mut self, state: &mut GuestState) {
        let _ = (state.x[0], state.x[1], state.x[2]);
        return_error(state, EPERM);
    }

    /// `reboot(55)`: `(int opt, char *msg)`. Only launchd (pid 1) as root may
    /// request a reboot; RB_HALT (8) is accepted. No host reset is performed.
    pub(crate) fn sys_reboot(&mut self, state: &mut GuestState) {
        let opt = state.x[0] as i32;
        let msg = state.x[1];
        const RB_HALT: i32 = 8;
        if msg != 0 && self.read_guest_path(msg).is_err() {
            return_error(state, EFAULT);
            return;
        }
        if self.pid != 1 || self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        if opt & RB_HALT != 0 {
            // Synthetic halt: accepted but the sandbox keeps running.
            return_value(state, 0);
        } else {
            // Other reboot types are not modelled in the sandbox.
            return_error(state, EPERM);
        }
    }

    /// `telemetry(451)`: six u64 args; telemetry disabled in the sandbox.
    pub(crate) fn sys_telemetry(&mut self, state: &mut GuestState) {
        let cmd = state.x[0];
        // TELEMETRY_CMD_VOUCHER_NAME = 1 (accept); everything else is off.
        if cmd == 1 {
            return_value(state, 0);
        } else {
            return_error(state, EINVAL);
        }
    }

    /// `ledger(373)`: 4 args; no ledger service, permissive no-op.
    pub(crate) fn sys_ledger(&mut self, state: &mut GuestState) {
        let _ = (state.x[0], state.x[1], state.x[2], state.x[3]);
        return_value(state, 0);
    }

    /// `process_policy(323)`: 7 args; no-op success for self/zero target.
    pub(crate) fn sys_process_policy(&mut self, state: &mut GuestState) {
        let target_pid = state.x[5] as i32;
        if target_pid != 0 && target_pid != self.pid {
            return_error(state, ESRCH);
            return;
        }
        return_value(state, 0);
    }

    /// `proc_uuid_policy(452)`: `(operation, uuid, uuidlen, flags)`.
    pub(crate) fn sys_proc_uuid_policy(&mut self, state: &mut GuestState) {
        let _operation = state.x[0] as u32;
        let uuid = state.x[1];
        let uuidlen = state.x[2];
        let _flags = state.x[3] as u32;
        if uuidlen > 0 && (uuid == 0 || self.memory.read_bytes(uuid, uuidlen as usize).is_none()) {
            return_error(state, EFAULT);
            return;
        }
        return_value(state, 0);
    }

    /// `proc_trace_log(477)`: `(pid, uniqueid)`.
    pub(crate) fn sys_proc_trace_log(&mut self, state: &mut GuestState) {
        let pid = state.x[0] as i32;
        let uniqueid = state.x[1];
        if pid == self.pid {
            if uniqueid == 0 || uniqueid == PID_VERSION as u64 || uniqueid == self.pid as u64 {
                return_value(state, 0);
            } else {
                return_error(state, ENOENT);
            }
        } else {
            return_error(state, ENOENT);
        }
    }

    /// `system_override(454)`: `(timeout, flags)`. Requires root; flags are
    /// validated against the known override bits and the request is recorded
    /// as a no-op success.
    pub(crate) fn sys_system_override(&mut self, state: &mut GuestState) {
        let _timeout = state.x[0];
        let flags = state.x[1];
        const FLAGS_MASK: u64 = 0xff;
        const DISABLE: u64 = 0x1;
        if self.euid != 0 {
            return_error(state, EPERM);
            return;
        }
        if flags & !FLAGS_MASK != 0 {
            return_error(state, EINVAL);
            return;
        }
        self.identity.system_override_active = flags & DISABLE == 0;
        return_value(state, 0);
    }

    /// `shared_region_map_and_slide_2_np(536)`: permissive stub returning 0
    /// (modern dyld maps the cache itself and probes this call).
    pub(crate) fn sys_shared_region_map_and_slide_2_np(&mut self, state: &mut GuestState) {
        let _ = (
            state.x[0], state.x[1], state.x[2], state.x[3], state.x[4], state.x[5],
        );
        return_value(state, 0);
    }
}

fn write_out_u32(kernel: &mut Kernel, addr: u64, size: u64, value: u32) -> Result<(), u64> {
    if addr == 0 {
        return Err(EFAULT);
    }
    if size < 4 {
        return Err(EINVAL);
    }
    if !kernel.memory.write_u32(addr, value) {
        return Err(EFAULT);
    }
    Ok(())
}
