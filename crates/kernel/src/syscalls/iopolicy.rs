//! `iopolicysys(322)` — per-process/thread I/O policy state.
//!
//! The syscall takes `(int cmd, struct _iopol_param_t *arg)` where the
//! parameter is three 32-bit integers: `iop_scope`, `iop_iotype` and
//! `iop_policy`. `IOPOL_CMD_GET` copies the current policy back to the caller;
//! `IOPOL_CMD_SET` updates it after validating the scope, type and policy
//! value for that type. Validation and error codes follow XNU's
//! `kern_resource.c` handlers.
//!
//! The sandbox stores the requested policies so later `GET` calls observe
//! them (libraries such as libdispatch probe and set disk I/O policies). The
//! scheduling/I/O side effects of those hints are not modeled: the sandbox
//! has no I/O throttle and its VFS does not update atime/mtime. Policies in
//! the entitlement-gated families are accepted for synthetic root or init
//! (pid 1), matching the privileged-process behavior; other callers receive
//! `EPERM` on `SET`, as unentitled userland does on XNU.

use macsandbox_arch::GuestState;

use super::{return_error, return_value};
use crate::Kernel;
use crate::abi::*;

pub const IOPOL_CMD_GET: i32 = 1;
pub const IOPOL_CMD_SET: i32 = 2;

pub const IOPOL_SCOPE_PROCESS: i32 = 0;
pub const IOPOL_SCOPE_THREAD: i32 = 1;
pub const IOPOL_SCOPE_DARWIN_BG: i32 = 2;

pub const IOPOL_TYPE_DISK: i32 = 0;
pub const IOPOL_TYPE_VFS_HFS_CASE_SENSITIVITY: i32 = 1;
pub const IOPOL_TYPE_VFS_ATIME_UPDATES: i32 = 2;
pub const IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES: i32 = 3;
pub const IOPOL_TYPE_VFS_STATFS_NO_DATA_VOLUME: i32 = 4;
pub const IOPOL_TYPE_VFS_TRIGGER_RESOLVE: i32 = 5;
pub const IOPOL_TYPE_VFS_IGNORE_CONTENT_PROTECTION: i32 = 6;
pub const IOPOL_TYPE_VFS_IGNORE_PERMISSIONS: i32 = 7;
pub const IOPOL_TYPE_VFS_SKIP_MTIME_UPDATE: i32 = 8;
pub const IOPOL_TYPE_VFS_ALLOW_LOW_SPACE_WRITES: i32 = 9;
pub const IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY: i32 = 10;
pub const IOPOL_TYPE_VFS_ALTLINK: i32 = 11;
pub const IOPOL_TYPE_VFS_NOCACHE_WRITE_FS_BLKSIZE: i32 = 12;
pub const IOPOL_TYPE_VFS_SUPPORT_LONG_PATHS: i32 = 13;
pub const IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS: i32 = 14;
const IOPOL_TYPE_COUNT: usize = 15;

pub const IOPOL_DEFAULT: i32 = 0;
pub const IOPOL_IMPORTANT: i32 = 1;
pub const IOPOL_PASSIVE: i32 = 2;
pub const IOPOL_THROTTLE: i32 = 3;
pub const IOPOL_UTILITY: i32 = 4;
pub const IOPOL_STANDARD: i32 = 5;

pub const IOPOL_ATIME_UPDATES_DEFAULT: i32 = 0;
pub const IOPOL_ATIME_UPDATES_OFF: i32 = 1;
pub const IOPOL_MATERIALIZE_DATALESS_FILES_DEFAULT: i32 = 0;
pub const IOPOL_MATERIALIZE_DATALESS_FILES_OFF: i32 = 1;
pub const IOPOL_MATERIALIZE_DATALESS_FILES_ON: i32 = 2;

/// Stored I/O policies for the synthetic process, its current thread and the
/// optional Darwin-background task policy slot. Indexed by `iop_iotype`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IoPolicyState {
    process: [i32; IOPOL_TYPE_COUNT],
    thread: [i32; IOPOL_TYPE_COUNT],
    darwin_bg: [i32; IOPOL_TYPE_COUNT],
}

impl Default for IoPolicyState {
    fn default() -> Self {
        let mut process = [0; IOPOL_TYPE_COUNT];
        // XNU's process dataless-materialize bit defaults off, and GET maps
        // the unset bit to IOPOL_MATERIALIZE_DATALESS_FILES_OFF (1). A thread
        // with no override reports DEFAULT (0, "inherit process").
        process[IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES as usize] =
            IOPOL_MATERIALIZE_DATALESS_FILES_OFF;
        Self {
            process,
            thread: [0; IOPOL_TYPE_COUNT],
            darwin_bg: [0; IOPOL_TYPE_COUNT],
        }
    }
}

impl IoPolicyState {
    fn table(&self, scope: i32) -> Option<&[i32; IOPOL_TYPE_COUNT]> {
        match scope {
            IOPOL_SCOPE_PROCESS => Some(&self.process),
            IOPOL_SCOPE_THREAD => Some(&self.thread),
            IOPOL_SCOPE_DARWIN_BG => Some(&self.darwin_bg),
            _ => None,
        }
    }

    fn table_mut(&mut self, scope: i32) -> Option<&mut [i32; IOPOL_TYPE_COUNT]> {
        match scope {
            IOPOL_SCOPE_PROCESS => Some(&mut self.process),
            IOPOL_SCOPE_THREAD => Some(&mut self.thread),
            IOPOL_SCOPE_DARWIN_BG => Some(&mut self.darwin_bg),
            _ => None,
        }
    }

    /// Returns the stored policy for `(scope, iotype)`.
    fn get(&self, scope: i32, iotype: i32) -> Result<i32, u64> {
        let table = self.table(scope).ok_or(EINVAL)?;
        let slot = table.get(iotype as usize).ok_or(EINVAL)?;
        Ok(*slot)
    }

    fn set(&mut self, scope: i32, iotype: i32, policy: i32) -> Result<(), u64> {
        let table = self.table_mut(scope).ok_or(EINVAL)?;
        let slot = table.get_mut(iotype as usize).ok_or(EINVAL)?;
        *slot = policy;
        Ok(())
    }
}

/// The five XNU policy levels shared by `IOPOL_TYPE_DISK`.
fn valid_disk_policy(policy: i32) -> bool {
    (IOPOL_DEFAULT..=IOPOL_STANDARD).contains(&policy)
}

impl Kernel {
    /// `iopolicysys(322)`: `(int cmd, struct _iopol_param_t *arg)`.
    pub(crate) fn sys_iopolicysys(&mut self, state: &mut GuestState) {
        let cmd = state.x[0] as i32;
        let arg = state.x[1];
        let Some(bytes) = self.memory.read_bytes(arg, 12) else {
            return_error(state, EFAULT);
            return;
        };
        let scope = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let iotype = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let requested = i32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let result = match cmd {
            IOPOL_CMD_GET => {
                if !Self::iopol_valid_scope(iotype, scope) {
                    Err(EINVAL)
                } else {
                    self.iopolicy.get(scope, iotype)
                }
            }
            IOPOL_CMD_SET => self.iopolicysys_set(scope, iotype, requested),
            _ => Err(EINVAL),
        };
        let policy = match result {
            Ok(policy) => policy,
            Err(e) => {
                return_error(state, e);
                return;
            }
        };
        if cmd == IOPOL_CMD_GET {
            let mut out = [0u8; 12];
            out[0..4].copy_from_slice(&scope.to_le_bytes());
            out[4..8].copy_from_slice(&iotype.to_le_bytes());
            out[8..12].copy_from_slice(&policy.to_le_bytes());
            if !self.memory.write_bytes(arg, &out) {
                return_error(state, EFAULT);
                return;
            }
        }
        return_value(state, 0);
    }

    /// Scope validation for `iotype`, mirroring XNU's per-type switches.
    fn iopol_valid_scope(iotype: i32, scope: i32) -> bool {
        match iotype {
            IOPOL_TYPE_DISK => matches!(
                scope,
                IOPOL_SCOPE_PROCESS | IOPOL_SCOPE_THREAD | IOPOL_SCOPE_DARWIN_BG
            ),
            IOPOL_TYPE_VFS_HFS_CASE_SENSITIVITY
            | IOPOL_TYPE_VFS_STATFS_NO_DATA_VOLUME
            | IOPOL_TYPE_VFS_TRIGGER_RESOLVE
            | IOPOL_TYPE_VFS_IGNORE_CONTENT_PROTECTION
            | IOPOL_TYPE_VFS_ALLOW_LOW_SPACE_WRITES
            | IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY
            | IOPOL_TYPE_VFS_ALTLINK
            | IOPOL_TYPE_VFS_NOCACHE_WRITE_FS_BLKSIZE => scope == IOPOL_SCOPE_PROCESS,
            IOPOL_TYPE_VFS_ATIME_UPDATES
            | IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES
            | IOPOL_TYPE_VFS_IGNORE_PERMISSIONS
            | IOPOL_TYPE_VFS_SKIP_MTIME_UPDATE
            | IOPOL_TYPE_VFS_SUPPORT_LONG_PATHS
            | IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS => {
                matches!(scope, IOPOL_SCOPE_PROCESS | IOPOL_SCOPE_THREAD)
            }
            _ => false,
        }
    }

    /// Validates and stores a `IOPOL_CMD_SET` policy. Returns the stored
    /// policy (which may differ from the request for `IOPOL_DEFAULT`).
    fn iopolicysys_set(&mut self, scope: i32, iotype: i32, requested: i32) -> Result<i32, u64> {
        if !Self::iopol_valid_scope(iotype, scope) {
            return Err(EINVAL);
        }
        // Types whose XNU handler requires root or a private entitlement.
        // The synthetic sandbox has no entitlement database; root and init
        // (pid 1) carry the privileged set, everyone else is unentitled.
        let privileged = self.euid == 0 || self.pid == 1;
        let need_privilege = matches!(
            iotype,
            IOPOL_TYPE_VFS_HFS_CASE_SENSITIVITY
                | IOPOL_TYPE_VFS_STATFS_NO_DATA_VOLUME
                | IOPOL_TYPE_VFS_IGNORE_CONTENT_PROTECTION
                | IOPOL_TYPE_VFS_IGNORE_PERMISSIONS
                | IOPOL_TYPE_VFS_SKIP_MTIME_UPDATE
                | IOPOL_TYPE_VFS_ALLOW_LOW_SPACE_WRITES
                | IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY
                | IOPOL_TYPE_VFS_SUPPORT_LONG_PATHS
                | IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS
        );
        if need_privilege && !privileged {
            return Err(EPERM);
        }
        let policy = match iotype {
            IOPOL_TYPE_DISK => {
                if !valid_disk_policy(requested) {
                    return Err(EINVAL);
                }
                let mapped = if requested == IOPOL_DEFAULT {
                    if scope == IOPOL_SCOPE_DARWIN_BG {
                        IOPOL_UTILITY
                    } else {
                        IOPOL_IMPORTANT
                    }
                } else {
                    requested
                };
                // Background-task policy accepts only throttle/utility.
                if scope == IOPOL_SCOPE_DARWIN_BG
                    && !matches!(mapped, IOPOL_THROTTLE | IOPOL_UTILITY)
                {
                    return Err(EINVAL);
                }
                mapped
            }
            IOPOL_TYPE_VFS_HFS_CASE_SENSITIVITY => match requested {
                0 | 1 => requested,
                _ => return Err(EINVAL),
            },
            IOPOL_TYPE_VFS_ATIME_UPDATES => match requested {
                0 | 1 => requested,
                _ => return Err(EINVAL),
            },
            IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES => match requested {
                0 if scope == IOPOL_SCOPE_PROCESS => IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
                0..=2 => requested,
                _ => return Err(EINVAL),
            },
            IOPOL_TYPE_VFS_STATFS_NO_DATA_VOLUME
            | IOPOL_TYPE_VFS_TRIGGER_RESOLVE
            | IOPOL_TYPE_VFS_IGNORE_CONTENT_PROTECTION
            | IOPOL_TYPE_VFS_IGNORE_PERMISSIONS
            | IOPOL_TYPE_VFS_ALLOW_LOW_SPACE_WRITES
            | IOPOL_TYPE_VFS_SUPPORT_LONG_PATHS
            | IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS => match requested {
                0 | 1 => requested,
                _ => return Err(EINVAL),
            },
            IOPOL_TYPE_VFS_SKIP_MTIME_UPDATE => match requested {
                0 | 1 => requested,
                2 if scope != IOPOL_SCOPE_PROCESS => requested,
                _ => return Err(EINVAL),
            },
            // Once set these "deny" policies cannot be cleared; only the ON
            // value is accepted by SET.
            IOPOL_TYPE_VFS_DISALLOW_RW_FOR_O_EVTONLY
            | IOPOL_TYPE_VFS_ALTLINK
            | IOPOL_TYPE_VFS_NOCACHE_WRITE_FS_BLKSIZE => match requested {
                1 => 1,
                _ => return Err(EINVAL),
            },
            _ => return Err(EINVAL),
        };
        self.iopolicy.set(scope, iotype, policy)?;
        Ok(policy)
    }
}
