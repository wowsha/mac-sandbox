//! Code-signing queries: `csops` (169) and `csops_audittoken` (170).
//!
//! The synthetic process is unsigned/ad-hoc but always accepted: it reports a
//! valid platform binary by default (`Kernel::cs_flags` = `CS_VALID |
//! CS_PLATFORM_BINARY`), deterministic 20-byte cdhashes, and real
//! `CS_GenericBlob` binaries for entitlements (`0xfade7171` + XML plist).
//! `CS_OPS_DER_ENTITLEMENTS_BLOB` intentionally returns the empty zero blob:
//! advertising a DER entitlements blob makes macOS 27 startup take an XPC /
//! dyld-introspection path that loops without a bootstrap server. The embedded
//! signature blob (`0xfade0cc0` superblob) is still synthesised. The
//! entitlements plist is an empty dictionary unless the debug entitlement is
//! enabled, in which case it contains `get-task-allow=true`.
//!
//! Supported operations: STATUS, MARKINVALID, MARKHARD, MARKKILL, PIDPATH,
//! CDHASH, PIDOFFSET, ENTITLEMENTS_BLOB, MARKRESTRICT, SET_STATUS, BLOB,
//! IDENTITY, CLEARINSTALLER, CLEARPLATFORM, TEAMID, CLEAR_LV,
//! DER_ENTITLEMENTS_BLOB, VALIDATION_CATEGORY, CDHASH_WITH_INFO and the
//! benign SIGPUP no-op. Unknown operations return `ENOTSUP` and are counted as
//! `csops(ops=N)`. `fcntl(F_ADDSIGS*)` is owned by the VFS/descriptor work;
//! future code can record blobs through `IdentityState::add_signature_blob`.

use macsandbox_arch::GuestState;

use super::ext_abi::*;
use super::{TrapKind, return_error, return_value};
use crate::Kernel;
use crate::abi::*;

impl Kernel {
    /// Dispatches `csops` (169) or `csops_audittoken` (170).
    pub(crate) fn csops_dispatch(&mut self, state: &mut GuestState, audittoken: bool) {
        let pid = state.x[0] as i32;
        let ops = state.x[1] as u32;
        let useraddr = state.x[2];
        let usersize = state.x[3];
        let token_ptr = state.x[4];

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
            let token_version = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);

            let target_pid = if pid == 0 { self.pid } else { pid };
            if target_pid < 0 {
                return_error(state, ESRCH);
                return;
            }
            if target_pid != self.pid {
                // Cross-process query: launchd authorizes launchctl and
                // daemons by reading their entitlement blob through
                // csops_audittoken(pid, ..., caller_audit_token). Resolve the
                // target's published process record and validate the supplied
                // audit token against its pid/pidversion.
                let Some(rec) = self.snapshot_for_pid(target_pid) else {
                    return_error(state, ESRCH);
                    return;
                };
                if token_pid != target_pid as u32 || token_version != rec.audit.pidversion {
                    return_error(state, ESRCH);
                    return;
                }
                let snapshot = rec.code_sign.clone();
                let identity = snapshot.to_identity_state();
                let result: Result<(), u64> = match ops {
                    CS_OPS_STATUS => {
                        if useraddr != 0
                            && !self.memory.write_u32(useraddr, snapshot.cs_flags)
                        {
                            Err(EFAULT)
                        } else {
                            Ok(())
                        }
                    }
                    CS_OPS_PIDOFFSET => {
                        if useraddr == 0 || !self.memory.write_u64(useraddr, 0) {
                            Err(EFAULT)
                        } else {
                            Ok(())
                        }
                    }
                    CS_OPS_PIDPATH => {
                        let path = rec.exec_path.as_bytes();
                        if usersize as usize <= path.len() {
                            Err(ERANGE)
                        } else if useraddr == 0 {
                            Err(EFAULT)
                        } else {
                            let mut out = path.to_vec();
                            out.push(0);
                            while out.len() < usersize as usize {
                                out.push(0);
                            }
                            if self.memory.write_bytes(useraddr, &out) {
                                Ok(())
                            } else {
                                Err(EFAULT)
                            }
                        }
                    }
                    CS_OPS_CDHASH => {
                        if usersize != CS_CDHASH_LEN as u64 {
                            Err(EINVAL)
                        } else if useraddr == 0 {
                            Err(EFAULT)
                        } else {
                            let digest = snapshot
                                .code_signature
                                .as_ref()
                                .map(|meta| meta.cdhash)
                                .unwrap_or_else(|| {
                                    self.synthetic_cdhash_for(target_pid, &rec.exec_path)
                                });
                            if self.memory.write_bytes(useraddr, &digest) {
                                Ok(())
                            } else {
                                Err(EFAULT)
                            }
                        }
                    }
                    CS_OPS_CDHASH_WITH_INFO => {
                        if usersize != (CS_CDHASH_LEN + 1) as u64 {
                            Err(EINVAL)
                        } else if useraddr == 0 {
                            Err(EFAULT)
                        } else {
                            let digest = snapshot
                                .code_signature
                                .as_ref()
                                .map(|meta| meta.cdhash)
                                .unwrap_or_else(|| {
                                    self.synthetic_cdhash_for(target_pid, &rec.exec_path)
                                });
                            let hash_type = snapshot
                                .code_signature
                                .as_ref()
                                .map_or(0, |meta| meta.cdhash_type);
                            let mut out = [0u8; CS_CDHASH_LEN + 1];
                            out[..CS_CDHASH_LEN].copy_from_slice(&digest);
                            out[CS_CDHASH_LEN] = hash_type;
                            if self.memory.write_bytes(useraddr, &out) {
                                Ok(())
                            } else {
                                Err(EFAULT)
                            }
                        }
                    }
                    CS_OPS_ENTITLEMENTS_BLOB => {
                        let blob = identity.entitlements_blob();
                        copy_blob_out(self, useraddr, usersize, Some(&blob))
                    }
                    CS_OPS_DER_ENTITLEMENTS_BLOB => {
                        let blob = snapshot
                            .code_signature
                            .as_ref()
                            .and_then(|meta| meta.der_entitlements.as_deref())
                            .filter(|payload| !payload.is_empty())
                            .map(|payload| {
                                crate::identity::cs_generic_blob(
                                    crate::identity::CSMAGIC_EMBEDDED_DER_ENTITLEMENTS,
                                    payload,
                                )
                            });
                        copy_blob_out(self, useraddr, usersize, blob.as_deref())
                    }
                    CS_OPS_BLOB => {
                        let blob = identity.code_signature_blob();
                        copy_blob_out(self, useraddr, usersize, Some(&blob))
                    }
                    CS_OPS_IDENTITY => match identity.signing_identifier() {
                        Some(id) => copy_identity_out(self, useraddr, usersize, &id),
                        None => Err(ENOENT),
                    },
                    CS_OPS_TEAMID => match identity.team_identifier() {
                        Some(id) => copy_identity_out(self, useraddr, usersize, &id),
                        None => Err(ENOENT),
                    },
                    CS_OPS_VALIDATION_CATEGORY => {
                        if useraddr == 0
                            || !self
                                .memory
                                .write_u32(useraddr, snapshot.validation_category)
                        {
                            Err(EFAULT)
                        } else {
                            Ok(())
                        }
                    }
                    _ => Err(ENOTSUP),
                };
                match result {
                    Ok(()) => return_value(state, 0),
                    Err(e) => return_error(state, e),
                }
                return;
            }
            if token_pid != self.pid as u32 || token_version != crate::identity::PID_VERSION {
                return_error(state, ESRCH);
                return;
            }
        }
        if pid != 0 && pid != self.pid {
            return_error(state, ESRCH);
            return;
        }

        let result: Result<(), u64> = match ops {
            CS_OPS_STATUS => {
                let mut flags = self.cs_flags;
                if self.identity.has_get_task_allow() {
                    flags |= CS_GET_TASK_ALLOW;
                }
                if self.identity.is_debug_entitled() {
                    flags |= CS_GET_TASK_ALLOW | CS_DEBUGGED;
                }
                if useraddr != 0 && !self.memory.write_u32(useraddr, flags) {
                    Err(EFAULT)
                } else {
                    Ok(())
                }
            }
            CS_OPS_MARKINVALID => {
                if self.cs_flags & CS_VALID != 0 {
                    self.cs_flags &= !CS_VALID;
                    if self.cs_flags & CS_KILL != 0 {
                        self.cs_flags |= CS_KILLED;
                    }
                }
                Ok(())
            }
            CS_OPS_MARKHARD => {
                if self.cs_flags & CS_VALID == 0 {
                    Err(EINVAL)
                } else {
                    self.cs_flags |= CS_HARD;
                    Ok(())
                }
            }
            CS_OPS_MARKKILL => {
                self.cs_flags |= CS_KILL;
                Ok(())
            }
            CS_OPS_MARKRESTRICT => {
                self.cs_flags |= CS_RESTRICT;
                Ok(())
            }
            CS_OPS_SET_STATUS => {
                if usersize < 4 {
                    Err(ERANGE)
                } else if useraddr == 0 {
                    Err(EFAULT)
                } else {
                    match self.memory.read_u32(useraddr) {
                        None => Err(EFAULT),
                        Some(flags) => {
                            if self.cs_flags & CS_VALID == 0 {
                                Err(EINVAL)
                            } else {
                                let mask = CS_HARD
                                    | CS_KILL
                                    | CS_RESTRICT
                                    | CS_ENFORCEMENT
                                    | CS_REQUIRE_LV
                                    | CS_FORCED_LV
                                    | 0x0010_0000
                                    | 0x0020_0000
                                    | 0x0040_0000;
                                self.cs_flags = (self.cs_flags & !mask) | (flags & mask);
                                Ok(())
                            }
                        }
                    }
                }
            }
            CS_OPS_CLEARINSTALLER => {
                self.cs_flags &= !(CS_INSTALLER | 0x8000_0000 | 0x0080_0000);
                Ok(())
            }
            CS_OPS_CLEARPLATFORM => {
                // Development-friendly: accept clearing platform status.
                self.cs_flags &= !(CS_PLATFORM_BINARY | CS_PLATFORM_PATH);
                Ok(())
            }
            CS_OPS_CLEAR_LV => {
                self.cs_flags &= !(CS_REQUIRE_LV | CS_FORCED_LV);
                Ok(())
            }
            CS_OPS_SIGPUP => Ok(()),
            CS_OPS_PIDOFFSET => {
                if useraddr == 0 || !self.memory.write_u64(useraddr, 0) {
                    Err(EFAULT)
                } else {
                    Ok(())
                }
            }
            CS_OPS_PIDPATH => {
                let path = self.exec_path.as_bytes();
                if usersize as usize <= path.len() {
                    Err(ERANGE)
                } else if useraddr == 0 {
                    Err(EFAULT)
                } else {
                    let mut out = path.to_vec();
                    out.push(0);
                    while out.len() < usersize as usize {
                        out.push(0);
                    }
                    if self.memory.write_bytes(useraddr, &out) {
                        Ok(())
                    } else {
                        Err(EFAULT)
                    }
                }
            }
            CS_OPS_CDHASH => {
                if usersize != CS_CDHASH_LEN as u64 {
                    Err(EINVAL)
                } else if useraddr == 0 {
                    Err(EFAULT)
                } else {
                    let digest = self
                        .identity
                        .stored_cdhash()
                        .unwrap_or_else(|| self.synthetic_cdhash());
                    if self.memory.write_bytes(useraddr, &digest) {
                        Ok(())
                    } else {
                        Err(EFAULT)
                    }
                }
            }
            CS_OPS_CDHASH_WITH_INFO => {
                if usersize != (CS_CDHASH_LEN + 1) as u64 {
                    Err(EINVAL)
                } else if useraddr == 0 {
                    Err(EFAULT)
                } else {
                    let digest = self
                        .identity
                        .stored_cdhash()
                        .unwrap_or_else(|| self.synthetic_cdhash());
                    let mut out = [0u8; CS_CDHASH_LEN + 1];
                    out[..CS_CDHASH_LEN].copy_from_slice(&digest);
                    // Raw CodeDirectory hash type (1 SHA-1, 2 SHA-256,
                    // 3 truncated SHA-256); synthetic fallback reports 0.
                    out[CS_CDHASH_LEN] = self.identity.stored_cdhash_type();
                    if self.memory.write_bytes(useraddr, &out) {
                        Ok(())
                    } else {
                        Err(EFAULT)
                    }
                }
            }
            CS_OPS_ENTITLEMENTS_BLOB => {
                let blob = self.identity.entitlements_blob();
                copy_blob_out(self, useraddr, usersize, Some(&blob))
            }
            CS_OPS_DER_ENTITLEMENTS_BLOB => {
                // Self queries keep the historical zero-length header:
                // advertising a DER blob to the current process makes
                // macOS 27 startup walk into a dyld/libxpc introspection
                // loop. Cross-process callers (launchd authorizing launchctl
                // and daemons through csops_audittoken) get the real DER
                // payload in the remote branch above.
                copy_blob_out(self, useraddr, usersize, None)
            }
            CS_OPS_BLOB => {
                let blob = self.identity.code_signature_blob();
                copy_blob_out(self, useraddr, usersize, Some(&blob))
            }
            CS_OPS_IDENTITY => match self.identity.signing_identifier() {
                Some(identity) => copy_identity_out(self, useraddr, usersize, &identity),
                None => Err(ENOENT),
            },
            CS_OPS_TEAMID => match self.identity.team_identifier() {
                Some(team) => copy_identity_out(self, useraddr, usersize, &team),
                None => Err(ENOENT),
            },
            CS_OPS_VALIDATION_CATEGORY => {
                if useraddr == 0
                    || !self
                        .memory
                        .write_u32(useraddr, self.identity.validation_category)
                {
                    Err(EFAULT)
                } else {
                    Ok(())
                }
            }
            _ => {
                let key = format!("csops(ops={ops})");
                self.note_unimplemented(TrapKind::Bsd, SYS_CSOPS as i64, key, state, None);
                Err(ENOTSUP)
            }
        };
        match result {
            Ok(()) => return_value(state, 0),
            Err(e) => return_error(state, e),
        }
    }
}

fn copy_blob_out(
    kernel: &mut Kernel,
    useraddr: u64,
    usersize: u64,
    blob: Option<&[u8]>,
) -> Result<(), u64> {
    if usersize < 8 {
        return Err(ERANGE);
    }
    if useraddr == 0 {
        return Err(EFAULT);
    }
    match blob {
        None => {
            if kernel.memory.write_bytes(useraddr, &[0u8; 8]) {
                Ok(())
            } else {
                Err(EFAULT)
            }
        }
        Some(blob) if usersize < blob.len() as u64 => {
            let mut header = [0u8; 8];
            header[4..8].copy_from_slice(&(blob.len() as u32).to_be_bytes());
            if !kernel.memory.write_bytes(useraddr, &header) {
                return Err(EFAULT);
            }
            Err(ERANGE)
        }
        Some(blob) => {
            if kernel.memory.write_bytes(useraddr, blob) {
                Ok(())
            } else {
                Err(EFAULT)
            }
        }
    }
}

/// XNU's identity format: 8-byte pseudo-blob header (first 4 bytes zero,
/// big-endian total length in bytes 4..8) followed by the NUL-terminated
/// identity string.
fn copy_identity_out(
    kernel: &mut Kernel,
    useraddr: u64,
    usersize: u64,
    identity: &str,
) -> Result<(), u64> {
    if usersize < 8 {
        return Err(ERANGE);
    }
    if useraddr == 0 {
        return Err(EFAULT);
    }
    let str_len = identity.len() + 1;
    let total = 8 + str_len;
    let mut header = [0u8; 8];
    header[4..8].copy_from_slice(&(total as u32).to_be_bytes());
    if !kernel.memory.write_bytes(useraddr, &header) {
        return Err(EFAULT);
    }
    if usersize < total as u64 {
        return Err(ERANGE);
    }
    let mut payload = identity.as_bytes().to_vec();
    payload.push(0);
    if !kernel.memory.write_bytes(useraddr + 8, &payload) {
        return Err(EFAULT);
    }
    Ok(())
}
