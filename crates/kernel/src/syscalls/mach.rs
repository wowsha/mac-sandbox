//! Mach trap table (negative `x16`; trap number is `-x16`).
//!
//! Mach traps return a `kern_return_t` (or port name for the port-returning
//! traps) in `x0` only and never set the BSD carry flag.
//!
//! Implemented here:
//! * VM traps are delegated to [`super::vm`].
//! * Time traps (-89, -90) to [`super::time`].
//! * Yield/`pfz_exit` traps to [`super::thread`].
//! * Port name/right bookkeeping (-16, -18, -19, -20, -21, -22, -23, -24, -25,
//!   -26, -27, -28, -29, -50, -76) and simple timer (-91..-95), activity-id
//!   (-43) and `pid_for_task` (-46) traps.
//! * Message IPC (-31, -32, -47): in-process send/receive queues plus the
//!   synthetic kernel-object (MIG) replies used by libSystem/libdispatch.
//! * Voucher traps (-70, -72): synthetic voucher send rights.
//!
//! Everything else returns `KERN_INVALID_ARGUMENT` and is counted under its
//! canonical trap name (or `mach#-N` when not in the XNU trap table).

use macsandbox_arch::GuestState;
use macsandbox_iokit::{IOKIT_MIG_FIRST, IOKIT_MIG_LAST};

use super::{
    TrapKind, mach_trap_name, return_mach, trace_detail, trace_detail_enabled, write_u32, write_u64,
};
use crate::abi::*;
use crate::memory::PAGE_READ;
use crate::syscalls::vm::{guest_size_usize, vm_map_alignment};
use crate::mach_bridge::{
    BRIDGE_GID_DEAD, BRIDGE_GID_NULL, BridgeDescriptor, KERNEL_SECURITY_TOKEN, MessageMetadata,
    OolMemoryBlob, OolPortRef, OolPortsArray, OutgoingMessage, ParsedDescriptor, QueuedDescriptor,
    SharedMemoryEntry, parse_descriptors,
};
use crate::ports::{HOST_SELF_PORT, PortKind, TASK_SELF_PORT};
use crate::wait::{MachMsgWaitCtx, WaitContext, WaitKind, WaitWake};
use crate::{Kernel, SyscallOutcome};

/// Largest message accepted by the synthetic IPC layer (16 MiB).
const MAX_MESSAGE_SIZE: u32 = 16 * 1024 * 1024;

/// `MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE`.
const MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE: usize = 5120;

/// User-visible bits accepted in `msgh_bits` (`MACH_MSGH_BITS_USER`).
const MSGH_BITS_USER: u32 = 0x801f_1f1f;

/// `mach_msg_header_t` decoded from the wire (24 bytes on arm64).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MachMsgHeader {
    bits: u32,
    size: u32,
    remote: u32,
    local: u32,
    voucher: u32,
    id: i32,
}

impl MachMsgHeader {
    fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 24 {
            return None;
        }
        Some(Self {
            bits: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            size: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            remote: u32::from_le_bytes(bytes[8..12].try_into().ok()?),
            local: u32::from_le_bytes(bytes[12..16].try_into().ok()?),
            voucher: u32::from_le_bytes(bytes[16..20].try_into().ok()?),
            id: i32::from_le_bytes(bytes[20..24].try_into().ok()?),
        })
    }

    fn encode(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[0..4].copy_from_slice(&self.bits.to_le_bytes());
        out[4..8].copy_from_slice(&self.size.to_le_bytes());
        out[8..12].copy_from_slice(&self.remote.to_le_bytes());
        out[12..16].copy_from_slice(&self.local.to_le_bytes());
        out[16..20].copy_from_slice(&self.voucher.to_le_bytes());
        out[20..24].copy_from_slice(&self.id.to_le_bytes());
        out
    }
}

/// Decoded arguments of one `mach_msg*` trap call.
#[derive(Debug, Clone)]
struct MachMsgCall {
    data: u64,
    options: u64,
    send_size: u32,
    rcv_size: u32,
    rcv_name: u32,
    /// Destination for a received message (may differ from `data` for
    /// `mach_msg_overwrite`).
    rcv_ptr: u64,
    /// Header packed into the `mach_msg2` trap arguments. For legacy
    /// `mach_msg_trap`/`mach_msg_overwrite_trap` this is `None` and the
    /// header is read from guest memory.
    packed_header: Option<MachMsgHeader>,
    desc_count: Option<u32>,
    /// Timeout argument in milliseconds (0 with the TIMEOUT options means
    /// the operation expires immediately).
    timeout: u32,
}

fn msg_bits_remote(bits: u32) -> u32 {
    bits & MACH_MSGH_BITS_REMOTE_MASK
}

fn msg_bits_local(bits: u32) -> u32 {
    (bits & MACH_MSGH_BITS_LOCAL_MASK) >> 8
}

fn msg_bits_voucher(bits: u32) -> u32 {
    (bits & MACH_MSGH_BITS_VOUCHER_MASK) >> 16
}

fn mig_error_to_u64(kr: i32) -> u64 {
    i64::from(kr) as u64
}

fn is_kobject_id(id: i32) -> bool {
    matches!(
        id,
        200 | 201 | 202 | 205
            | 206
            | 222
            | 225
            | 408
            | 412
            | 413
            | 1000
            | 1001
            | 1002
            | 1200
            | 1201
            | 3403
            | 3405
            | 3409
            | 3410
            | 3413
            | 3418
            | 3419
            | 3420
            | 3613
            | 4811
            | 4817
            | 4822
            | 8000
            | 8001
            | 3215
            | 3216
            | 3228
            | 3229
    ) || crate::thread_mig::is_thread_mig_id(id)
}

/// Requested format-0 trailer size from `MACH_RCV_TRAILER_ELEMENTS(options)`.
pub(crate) fn requested_trailer_size(options: u64) -> usize {
    match ((options >> 24) & 0xf) as u32 {
        MACH_RCV_TRAILER_NULL => 8,    // mach_msg_trailer_t
        MACH_RCV_TRAILER_SEQNO => 12,  // + seqno
        MACH_RCV_TRAILER_SENDER => 20, // + security token
        MACH_RCV_TRAILER_AUDIT => 52,  // + audit token
        MACH_RCV_TRAILER_CTX => 60,    // + context
        _ => 68,                       // AV / LABELS / max trailer
    }
}

/// `ipc_object_copyin_type`: converts a sender disposition to the
/// disposition shown in the received descriptor.
fn copyin_type(disposition: u32) -> u32 {
    match disposition {
        MACH_MSG_TYPE_MOVE_RECEIVE => MACH_MSG_TYPE_MOVE_RECEIVE,
        MACH_MSG_TYPE_MOVE_SEND_ONCE | MACH_MSG_TYPE_MAKE_SEND_ONCE => MACH_MSG_TYPE_MOVE_SEND_ONCE,
        MACH_MSG_TYPE_MOVE_SEND | MACH_MSG_TYPE_MAKE_SEND | MACH_MSG_TYPE_COPY_SEND => {
            MACH_MSG_TYPE_MOVE_SEND
        }
        _ => 0,
    }
}

/// Rounds an OOL payload size up to the 16 KiB guest page size.
fn ool_alloc_size(len: usize) -> Option<usize> {
    if len == 0 {
        return Some(0);
    }
    let page = GUEST_PAGE_SIZE as usize;
    len.checked_add(page - 1).map(|v| v & !(page - 1))
}

const MAX_OOL_TOTAL: usize = 16 * 1024 * 1024;

/// Resolved message descriptors ready for queueing or bridging.
struct PreparedDescriptors {
    metadata: MessageMetadata,
    bridge_descriptors: Vec<BridgeDescriptor>,
    /// Sender `(name, disposition)` rights to consume after acceptance.
    consume: Vec<(u32, u32)>,
    /// Gids whose receive right moves to the destination worker.
    move_receive_gids: Vec<u64>,
    /// Sender virtual ranges to deallocate after acceptance.
    ool_unmap: Vec<(u64, u64)>,
}

impl Kernel {
    /// Dispatches one Mach trap. `trap` is the positive trap number
    /// (guest `x16 = -trap`; special -3/-4 are handled before this).
    pub(crate) fn dispatch_mach(&mut self, trap: u32, state: &mut GuestState) -> SyscallOutcome {
        match trap {
            // -- VM --
            MACH_VM_ALLOCATE => self.handle_mach_vm_allocate(state),
            MACH_VM_PURGABLE_CONTROL => self.handle_mach_vm_purgable_control(state),
            MACH_VM_DEALLOCATE => self.handle_mach_vm_deallocate(state),
            MACH_VM_PROTECT => self.handle_mach_vm_protect(state),
            MACH_VM_MAP => self.handle_mach_vm_map(state),

            // -- port naming / rights --
            MACH_PORT_ALLOCATE => self.mach_port_allocate(state),
            MACH_PORT_DEALLOCATE => self.mach_port_deallocate(state),
            MACH_PORT_MOD_REFS => self.mach_port_mod_refs(state),
            // libdispatch/QuartzCore query port attributes (qlimit) via the
            // direct kernelrpc trap.
            MACH_PORT_GET_ATTRIBUTES => self.mach_port_get_attributes(state),
            MACH_PORT_MOVE_MEMBER => self.mach_port_set_op(state, 0),
            MACH_PORT_INSERT_RIGHT => self.mach_port_insert_right(state),
            MACH_PORT_INSERT_MEMBER => self.mach_port_set_op(state, 1),
            MACH_PORT_EXTRACT_MEMBER => self.mach_port_set_op(state, 2),
            MACH_PORT_CONSTRUCT => self.mach_port_construct(state),
            MACH_PORT_DESTRUCT => self.mach_port_destruct(state),
            MACH_PORT_TYPE => self.mach_port_type(state),
            MACH_PORT_GUARD => self.mach_port_guard(state, false),
            MACH_PORT_UNGUARD => self.mach_port_guard(state, true),
            MACH_PORT_REQUEST_NOTIFICATION => self.mach_port_request_notification(state),
            MACH_REPLY_PORT => {
                let name = self.ports.allocate_receive(PortKind::ReplyPort);
                return_mach(state, name as u64);
            }
            MACH_THREAD_SELF => {
                let port = self.threads.current().port;
                return_mach(state, u64::from(port));
            }
            MACH_TASK_SELF => return_mach(state, TASK_SELF_PORT as u64),
            MACH_HOST_SELF => return_mach(state, HOST_SELF_PORT as u64),
            MACH_THREAD_GET_SPECIAL_REPLY_PORT => {
                let name = self.ports.allocate_send_receive(PortKind::SpecialReplyPort);
                return_mach(state, name as u64);
            }

            // -- Mach message IPC --
            MACH_MSG_TRAP => self.mach_msg_trap(state),
            MACH_MSG_OVERWRITE_TRAP => self.mach_msg_overwrite_trap(state),
            MACH_MSG2_TRAP => self.mach_msg2_trap(state),

            // -- vouchers / exclaves --
            MACH_HOST_CREATE_VOUCHER => self.host_create_mach_voucher_trap(state),
            MACH_VOUCHER_EXTRACT_ATTR_RECIPE => self.mach_voucher_extract_attr_recipe_trap(state),
            MACH_EXCLAVES_CTL => self.handle_mach_exclaves_ctl(state),

            // -- activity id / task queries --
            MACH_GENERATE_ACTIVITY_ID => self.mach_generate_activity_id(state),
            MACH_PID_FOR_TASK => self.mach_pid_for_task(state),
            super::ext_abi::MACH_TASK_FOR_PID => {
                self.handle_task_for_pid_trap(state, false);
            }
            super::ext_abi::MACH_TASK_NAME_FOR_PID => {
                self.handle_task_for_pid_trap(state, true);
            }

            // -- IOKit fast trap: user clients use MIG io_connect_method for now --
            // A null connection is an invalid argument (historic
            // unimplemented-trap accounting); real connections fall back to
            // KERN_FAILURE until the IOKit fast path is wired.
            MACH_IOKIT_USER_CLIENT => {
                if state.x[0] == 0 {
                    return self.unimplemented_mach(
                        MACH_IOKIT_USER_CLIENT,
                        state,
                        KERN_INVALID_ARGUMENT,
                    );
                }
                let connection_port = state.x[0] as u32;
                let trap_index = state.x[1] as u32;
                let surface_id = state.x[2];
                let arg = state.x[3];
                let result = self.bridge_iokit_trap(crate::mach_bridge::IokitTrapRequest {
                    connection_port,
                    trap_index,
                    surface_id,
                    arg,
                });
                let (status, seed) = if let Some(reply) = result {
                    (reply.status, reply.seed)
                } else {
                    match self.iokit.handle_user_client_trap(
                        connection_port,
                        trap_index,
                        surface_id,
                        arg,
                    ) {
                        Ok(seed) => (KERN_SUCCESS as u32, seed),
                        Err(err) => (err, 0),
                    }
                };
                if status == 0
                    && matches!(trap_index, 2 | 3)
                    && state.x[4] != 0
                    && !self.memory.write_bytes(state.x[4], &seed.to_le_bytes())
                {
                    return_mach(state, KERN_INVALID_ADDRESS);
                    return SyscallOutcome::Continue;
                }
                return_mach(state, u64::from(status));
            }

            // -- yield / PFZ --
            MACH_SWTCH_PRI | MACH_SWTCH | MACH_THREAD_SWITCH => {
                self.handle_mach_yield(state);
            }
            MACH_PFZ_EXIT => self.handle_pfz_exit(state),

            // -- time --
            MACH_TIMEBASE_INFO => self.handle_mach_timebase_info(state),
            MACH_WAIT_UNTIL => self.handle_mach_wait_until(state),
            MACH_MACX_TRIGGERS => {
                // (hi_water, low_water, flags, alert_port); launchd's
                // enable-swap boot task passes SWAP_COMPACT_ENABLE (0x20).
                let flags = state.x[2] as u32;
                let kr = if flags & (0x10 | 0x20) != 0 && self.euid == 0 {
                    KERN_SUCCESS
                } else {
                    KERN_FAILURE
                };
                return_mach(state, kr);
            }

            // -- synchronisation: mk_timer (sync/timer.rs) --
            MACH_MK_TIMER_CREATE => self.handle_mk_timer_create(state),
            MACH_MK_TIMER_DESTROY => self.handle_mk_timer_destroy(state),
            MACH_MK_TIMER_ARM => self.handle_mk_timer_arm(state),
            MACH_MK_TIMER_CANCEL => self.handle_mk_timer_cancel(state),
            MACH_MK_TIMER_ARM_LEEWAY => self.handle_mk_timer_arm_leeway(state),

            // -- synchronisation: semaphore traps (sync/semaphore.rs) --
            MACH_SEMAPHORE_SIGNAL => self.mach_semaphore_signal(state),
            MACH_SEMAPHORE_SIGNAL_ALL => self.mach_semaphore_signal_all(state),
            MACH_SEMAPHORE_SIGNAL_THREAD => self.mach_semaphore_signal_thread(state),
            MACH_SEMAPHORE_WAIT => self.mach_semaphore_wait(state),
            MACH_SEMAPHORE_WAIT_SIGNAL => self.mach_semaphore_wait_signal(state),
            MACH_SEMAPHORE_TIMEDWAIT => self.mach_semaphore_timedwait(state),
            MACH_SEMAPHORE_TIMEDWAIT_SIGNAL => self.mach_semaphore_timedwait_signal(state),

            // -- everything else: not implemented, reported and counted --
            _ => return self.unimplemented_mach(trap, state, KERN_INVALID_ARGUMENT),
        }
        SyscallOutcome::Continue
    }

    fn is_self_task(&self, name: u64) -> bool {
        name as u32 == TASK_SELF_PORT
    }

    /// Records an unimplemented Mach trap under its canonical name and returns
    /// `kr` in `x0`.
    pub(crate) fn unimplemented_mach(
        &mut self,
        trap: u32,
        state: &mut GuestState,
        kr: u64,
    ) -> SyscallOutcome {
        let key = match mach_trap_name(trap) {
            Some(name) => name.to_string(),
            None => format!("mach#-{trap}"),
        };
        self.note_unimplemented(TrapKind::Mach, trap as i64, key, state, None);
        return_mach(state, kr);
        SyscallOutcome::Continue
    }

    // -- port traps ----------------------------------------------------------

    /// `_kernelrpc_mach_port_allocate_trap` (-16): `(task, right, name*)`.
    fn mach_port_allocate(&mut self, state: &mut GuestState) {
        if !self.is_self_task(state.x[0]) {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        let right = state.x[1] as u32;
        let name_ptr = state.x[2];
        match self.ports.allocate_with_right(right) {
            Ok(name) => {
                let kr = if write_u32(self, name_ptr, name) {
                    KERN_SUCCESS
                } else {
                    KERN_INVALID_ADDRESS
                };
                return_mach(state, kr);
            }
            Err(kr) => return_mach(state, kr),
        }
    }

    /// `_kernelrpc_mach_port_deallocate_trap` (-18): `(task, name)`.
    fn mach_port_deallocate(&mut self, state: &mut GuestState) {
        if !self.is_self_task(state.x[0]) {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        let kr = self.ports.deallocate(state.x[1] as u32);
        return_mach(state, kr);
    }

    /// `_kernelrpc_mach_port_mod_refs_trap` (-19): `(task, name, right, delta)`.
    fn mach_port_mod_refs(&mut self, state: &mut GuestState) {
        if !self.is_self_task(state.x[0]) {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        let kr = self
            .ports
            .mod_refs(state.x[1] as u32, state.x[2] as u32, state.x[3] as i32);
        return_mach(state, kr);
    }

    /// `_kernelrpc_mach_port_insert_right_trap` (-21): `(task, name, poly,
    /// polyPoly)`.
    fn mach_port_insert_right(&mut self, state: &mut GuestState) {
        if !self.is_self_task(state.x[0]) {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        let kr = self
            .ports
            .insert_right(state.x[1] as u32, state.x[2] as u32, state.x[3] as u32);
        return_mach(state, kr);
    }

    /// Member operations on port sets: `move_member` (-20), `insert_member`
    /// (-22), `extract_member` (-23).
    fn mach_port_set_op(&mut self, state: &mut GuestState, kind: u32) {
        if !self.is_self_task(state.x[0]) {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        let a = state.x[1] as u32;
        let b = state.x[2] as u32;
        let kr = match kind {
            0 => self.ports.move_member(a, b),
            1 => self.ports.insert_member(a, b),
            _ => self.ports.extract_member(a, b),
        };
        return_mach(state, kr);
    }

    /// `_kernelrpc_mach_port_construct_trap` (-24): `(task, options, context,
    /// name*)`.
    fn mach_port_construct(&mut self, state: &mut GuestState) {
        if !self.is_self_task(state.x[0]) {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        let options_ptr = state.x[1];
        let context = state.x[2];
        let name_ptr = state.x[3];
        let mut flags = 0u32;
        let mut qlimit = MACH_PORT_QLIMIT_DEFAULT;
        if options_ptr != 0
            && let Some(bytes) = self.memory.read_bytes(options_ptr, 8)
        {
            flags = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            qlimit = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        }
        let name = self.ports.construct_port(flags, qlimit, context);
        let kr = if write_u32(self, name_ptr, name) {
            KERN_SUCCESS
        } else {
            KERN_INVALID_ADDRESS
        };
        return_mach(state, kr);
    }

    /// `_kernelrpc_mach_port_destruct_trap` (-25): `(task, name, srdelta,
    /// guard)`.
    fn mach_port_destruct(&mut self, state: &mut GuestState) {
        if !self.is_self_task(state.x[0]) {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        let kr = self
            .ports
            .destruct(state.x[1] as u32, state.x[2] as i32, state.x[3]);
        return_mach(state, kr);
    }

    /// `_kernelrpc_mach_port_guard_trap` (-41): `(task, name, guard, strict)`;
    /// `_kernelrpc_mach_port_unguard_trap` (-42): `(task, name, guard)`.
    fn mach_port_guard(&mut self, state: &mut GuestState, unguard: bool) {
        if !self.is_self_task(state.x[0]) {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        let name = state.x[1] as u32;
        let guard = state.x[2];
        let strict = state.x[3] != 0;
        let kr = if unguard {
            self.ports.unguard_port(name, guard)
        } else {
            self.ports.guard_port(name, guard, strict)
        };
        return_mach(state, kr);
    }

    /// `_kernelrpc_mach_port_get_attributes_trap` (-40): `(task, name,
    /// flavor, info*, count*)`. Models `MACH_PORT_LIMITS_INFO` (flavor 1),
    /// used by libdispatch/IOKit to validate freshly allocated queue ports.
    fn mach_port_get_attributes(&mut self, state: &mut GuestState) {
        if !self.is_self_task(state.x[0]) {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        let name = state.x[1] as u32;
        let flavor = state.x[2] as u32;
        let info_ptr = state.x[3];
        let count_ptr = state.x[4];
        if count_ptr == 0 || !self.memory.is_mapped(count_ptr, 4) {
            return_mach(state, KERN_INVALID_ADDRESS);
            return;
        }
        let count = self.memory.read_u32(count_ptr).unwrap_or(0);
        let kr = if flavor != 1 {
            KERN_INVALID_ARGUMENT
        } else if count < 1 {
            KERN_FAILURE
        } else if name == MACH_PORT_NULL || name == MACH_PORT_DEAD {
            if self.memory.write_u32(count_ptr, 0) {
                KERN_SUCCESS
            } else {
                KERN_INVALID_ADDRESS
            }
        } else if let Some(qlimit) = self.ports.qlimit(name) {
            if info_ptr == 0
                || !self.memory.is_mapped(info_ptr, 4)
                || !self.memory.write_u32(info_ptr, qlimit)
                || !self.memory.write_u32(count_ptr, 1)
            {
                KERN_INVALID_ADDRESS
            } else {
                KERN_SUCCESS
            }
        } else {
            KERN_INVALID_RIGHT
        };
        return_mach(state, kr);
    }

    /// `_kernelrpc_mach_port_type_trap` (-76): `(task, name, type*)`.
    fn mach_port_type(&mut self, state: &mut GuestState) {
        if !self.is_self_task(state.x[0]) {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        let name = state.x[1] as u32;
        let type_ptr = state.x[2];
        match self.ports.port_type(name) {
            Ok(port_type) => {
                let kr = if write_u32(self, type_ptr, port_type) {
                    KERN_SUCCESS
                } else {
                    KERN_INVALID_ADDRESS
                };
                return_mach(state, kr);
            }
            Err(kr) => return_mach(state, kr),
        }
    }

    /// `_kernelrpc_mach_port_request_notification_trap` (-77):
    /// `(task, name, msgid, sync, notify, notifyPoly, previous*)`. Only
    /// `MACH_NOTIFY_DEAD_NAME` is modeled; the notify right is not consumed
    /// until the notification is delivered (kept simple for one task).
    fn mach_port_request_notification(&mut self, state: &mut GuestState) {
        if !self.is_self_task(state.x[0]) {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        let name = state.x[1] as u32;
        let msgid = state.x[2] as i32;
        let sync = state.x[3] as u32;
        let notify = state.x[4] as u32;
        let notify_poly = state.x[5] as u32;
        let previous_ptr = state.x[6];
        if previous_ptr != 0 && !self.memory.is_mapped(previous_ptr, 4) {
            return_mach(state, KERN_INVALID_ADDRESS);
            return;
        }
        match self
            .ports
            .request_notification(name, msgid, sync, notify, notify_poly)
        {
            Ok(previous) => {
                if previous_ptr != 0 && !self.memory.write_u32(previous_ptr, previous) {
                    return_mach(state, KERN_INVALID_ADDRESS);
                    return;
                }
                return_mach(state, KERN_SUCCESS);
            }
            Err(kr) => return_mach(state, kr),
        }
    }

    // -- vouchers ------------------------------------------------------------

    /// `host_create_mach_voucher_trap` (-70): `(host, recipes, recipes_size,
    /// voucher*)`.
    fn host_create_mach_voucher_trap(&mut self, state: &mut GuestState) {
        let host = state.x[0] as u32;
        let recipes = state.x[1];
        let recipes_size = state.x[2] as i32;
        let voucher_out = state.x[3];

        let host_ok =
            host == HOST_SELF_PORT || matches!(self.ports.kind(host), Some(PortKind::Host));
        if !host_ok {
            return_mach(state, MACH_SEND_INVALID_DEST);
            return;
        }
        if recipes_size < 0 {
            return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        }
        let size = recipes_size as usize;
        if size > MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE {
            return_mach(state, mig_error_to_u64(MIG_ARRAY_TOO_LARGE));
            return;
        }
        if size > 0 && !self.memory.is_mapped(recipes, size) {
            return_mach(state, KERN_INVALID_ADDRESS);
            return;
        }
        if !self.memory.is_mapped(voucher_out, 4) {
            return_mach(state, KERN_INVALID_ADDRESS);
            return;
        }
        let name = self.ports.allocate_voucher();
        let kr = if write_u32(self, voucher_out, name) {
            KERN_SUCCESS
        } else {
            KERN_INVALID_ADDRESS
        };
        return_mach(state, kr);
    }

    /// `mach_voucher_extract_attr_recipe_trap` (-72): `(voucher_name, key,
    /// recipe, recipe_size*)`.
    fn mach_voucher_extract_attr_recipe_trap(&mut self, state: &mut GuestState) {
        let voucher = state.x[0] as u32;
        let _key = state.x[1] as u32;
        let recipe = state.x[2];
        let size_ptr = state.x[3];
        let Some(size_bytes) = self.memory.read_bytes(size_ptr, 4) else {
            return_mach(state, KERN_INVALID_ADDRESS);
            return;
        };
        let max_size =
            u32::from_le_bytes([size_bytes[0], size_bytes[1], size_bytes[2], size_bytes[3]]);
        if max_size as usize > MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE {
            return_mach(state, mig_error_to_u64(MIG_ARRAY_TOO_LARGE));
            return;
        }
        if voucher == MACH_PORT_NULL || !self.ports.is_voucher(voucher) {
            return_mach(state, MACH_SEND_INVALID_DEST);
            return;
        }
        if max_size > 0 && !self.memory.is_mapped(recipe, max_size as usize) {
            return_mach(state, KERN_INVALID_ADDRESS);
            return;
        }
        // Our synthetic vouchers are empty: report zero recipe bytes used.
        let kr = if write_u32(self, size_ptr, 0) {
            KERN_SUCCESS
        } else {
            KERN_INVALID_ADDRESS
        };
        return_mach(state, kr);
    }

    /// `_exclaves_ctl_trap` (-88): the exclaves L4 proxy trap. XNU built
    /// without `CONFIG_EXCLAVES` returns `KERN_NOT_SUPPORTED` immediately,
    /// without inspecting the arguments; libsystem_trace and libxpc treat that
    /// as "exclaves unavailable" and use their in-process fallback paths.
    fn handle_mach_exclaves_ctl(&mut self, state: &mut GuestState) {
        return_mach(state, KERN_NOT_SUPPORTED);
    }

    // -- misc traps ----------------------------------------------------------

    /// `mach_generate_activity_id` (-43): `(target, count, activity_id*)`.
    ///
    /// The target port is accepted for ABI compatibility (XNU's implementation
    /// only validates the count); the returned id is the pre-increment value.
    fn mach_generate_activity_id(&mut self, state: &mut GuestState) {
        let _target = state.x[0] as u32;
        let count = state.x[1] as i32;
        let id_ptr = state.x[2];
        // MACH_ACTIVITY_ID_COUNT_MAX is 16.
        if count <= 0 || count > 16 || id_ptr == 0 {
            return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        }
        let id = self.next_activity_id;
        self.next_activity_id = self.next_activity_id.saturating_add(count as u64);
        let kr = if write_u64(self, id_ptr, id) {
            KERN_SUCCESS
        } else {
            KERN_INVALID_ADDRESS
        };
        return_mach(state, kr);
    }

    /// `pid_for_task` (-46): `(task_port, pid*)`.
    fn mach_pid_for_task(&mut self, state: &mut GuestState) {
        let task = state.x[0] as u32;
        let pid_ptr = state.x[1];
        if task != TASK_SELF_PORT || pid_ptr == 0 {
            return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        }
        let pid = self.pid as u32;
        let kr = if write_u32(self, pid_ptr, pid) {
            KERN_SUCCESS
        } else {
            KERN_INVALID_ADDRESS
        };
        return_mach(state, kr);
    }

    // -- Mach message traps --------------------------------------------------

    /// `mach_msg_trap` (-31): `(msg, option, send_size, rcv_size, rcv_name,
    /// timeout, priority)`.
    fn mach_msg_trap(&mut self, state: &mut GuestState) {
        let call = MachMsgCall {
            data: state.x[0],
            options: state.x[1] & 0xffff_ffff,
            send_size: state.x[2] as u32,
            rcv_size: state.x[3] as u32,
            rcv_name: state.x[4] as u32,
            rcv_ptr: state.x[0],
            packed_header: None,
            desc_count: None,
            timeout: state.x[5] as u32,
        };
        let kr = self.do_mach_msg(call, state);
        return_mach(state, kr);
    }

    /// `mach_msg_overwrite_trap` (-32): `(msg, option, send_size, rcv_size,
    /// rcv_name, timeout, priority, rcv_msg)`.
    fn mach_msg_overwrite_trap(&mut self, state: &mut GuestState) {
        let rcv_msg = state.x[7];
        let call = MachMsgCall {
            data: state.x[0],
            options: state.x[1] & 0xffff_ffff,
            send_size: state.x[2] as u32,
            rcv_size: state.x[3] as u32,
            rcv_name: state.x[4] as u32,
            rcv_ptr: if rcv_msg != 0 { rcv_msg } else { state.x[0] },
            packed_header: None,
            desc_count: None,
            timeout: state.x[5] as u32,
        };
        let kr = self.do_mach_msg(call, state);
        return_mach(state, kr);
    }

    /// `mach_msg2_trap` (-47): 8 packed arguments:
    /// `(data, options, msgh_bits_and_send_size, msgh_remote_and_local_port,
    /// msgh_voucher_and_id, desc_count_and_rcv_name, rcv_size_and_priority,
    /// timeout)`.
    fn mach_msg2_trap(&mut self, state: &mut GuestState) {
        let packed_send_size = (state.x[2] >> 32) as u32;
        let bits = state.x[2] as u32;
        let remote = state.x[3] as u32;
        let local = (state.x[3] >> 32) as u32;
        let voucher = state.x[4] as u32;
        let id = (state.x[4] >> 32) as i32;
        let desc_count = state.x[5] as u32;
        let rcv_name = (state.x[5] >> 32) as u32;
        let rcv_size = state.x[6] as u32;
        let packets = MachMsgCall {
            data: state.x[0],
            options: state.x[1],
            send_size: packed_send_size,
            rcv_size,
            rcv_name,
            rcv_ptr: state.x[0],
            packed_header: Some(MachMsgHeader {
                bits,
                size: packed_send_size,
                remote,
                local,
                voucher,
                id,
            }),
            desc_count: Some(desc_count),
            timeout: state.x[7] as u32,
        };
        let kr = self.do_mach_msg(packets, state);
        return_mach(state, kr);
    }

    /// Creates a fresh send-right name for a voucher object copied out to a
    /// receiver. XNU grants the receiver its own voucher reference; in our
    /// single-task namespace sharing the sender's name would let a receiver
    /// deallocate the sender's voucher right.
    fn materialize_voucher_right(&mut self, voucher: u32) -> u32 {
        let Some(object_id) = self.ports.object_id_for_name(voucher) else {
            return 0;
        };
        self.ports
            .materialize_port_ref(OolPortRef::Local(object_id), MACH_MSG_TYPE_MOVE_SEND)
            .unwrap_or(0)
    }

    /// Common send and/or receive path for the three `mach_msg*` traps.
    fn do_mach_msg(&mut self, mut call: MachMsgCall, state: &mut GuestState) -> u64 {
        let send = call.options & MACH_SEND_MSG != 0;
        let rcv = call.options & MACH_RCV_MSG != 0;
        if !send && !rcv {
            return MACH_MSG_SUCCESS;
        }
        let pending_signal = self.signals.pending & !self.signals.mask != 0;

        // Vector calls: `data` points at an array of `mach_msg_vector_t`
        // entries (at most two: the message and optional auxiliary data).
        // `mach_msg2` packs the vector counts into the high half of the send
        // size and the low half of the receive size; the header fields stay
        // in the packed registers, with `msgh_size` supplied by vector 0.
        if call.options & MACH64_MSG_VECTOR != 0 {
            let send_vec_count = call.send_size;
            let rcv_vec_count = call.rcv_size;
            let vector_count = send_vec_count.max(rcv_vec_count) as usize;
            if vector_count == 0 || vector_count > 2 {
                return if send {
                    if vector_count == 0 {
                        MACH_SEND_MSG_TOO_SMALL
                    } else {
                        MACH_SEND_INVALID_DATA
                    }
                } else {
                    MACH_RCV_INVALID_ARGUMENTS
                };
            }
            let Some(vec_bytes) = self.memory.read_bytes(call.data, vector_count * 24) else {
                return if send {
                    MACH_SEND_INVALID_DATA
                } else {
                    MACH_RCV_INVALID_ARGUMENTS
                };
            };
            let vec_data = u64::from_le_bytes(vec_bytes[0..8].try_into().unwrap());
            let vec_rcv = u64::from_le_bytes(vec_bytes[8..16].try_into().unwrap());
            let vec_send_size = u32::from_le_bytes(vec_bytes[16..20].try_into().unwrap());
            let vec_rcv_size = u32::from_le_bytes(vec_bytes[20..24].try_into().unwrap());
            if send {
                call.data = vec_data;
                call.send_size = vec_send_size;
                if let Some(header) = call.packed_header.as_mut() {
                    header.size = vec_send_size;
                }
            }
            if rcv {
                call.rcv_size = vec_rcv_size;
                call.rcv_ptr = if vec_rcv != 0 { vec_rcv } else { vec_data };
            }
        }

        let mut header = call.packed_header;
        let mut send_destination_has_receiver = true;
        if send {
            if call.send_size < 24 || call.send_size & 3 != 0 {
                return MACH_SEND_MSG_TOO_SMALL;
            }
            if call.send_size > MAX_MESSAGE_SIZE {
                return MACH_SEND_TOO_LARGE;
            }
            if call.data == 0 || !self.memory.is_mapped(call.data, call.send_size as usize) {
                return MACH_SEND_INVALID_MEMORY;
            }
            if let Some(h) = header.as_mut() {
                h.size = call.send_size;
            } else {
                let Some(bytes) = self.memory.read_bytes(call.data, 24) else {
                    return MACH_SEND_INVALID_MEMORY;
                };
                let Some(h) = MachMsgHeader::parse(bytes) else {
                    return MACH_SEND_INVALID_HEADER;
                };
                if h.size < 24 || h.size > call.send_size || h.size & 3 != 0 {
                    return MACH_SEND_INVALID_HEADER;
                }
                header = Some(h);
            }
            let h = header.expect("header populated above");
            if h.bits & !MSGH_BITS_USER != 0 {
                return MACH_SEND_INVALID_HEADER;
            }
            let remote_disp = msg_bits_remote(h.bits);
            if !(MACH_MSG_TYPE_MOVE_RECEIVE..=MACH_MSG_TYPE_MAKE_SEND_ONCE).contains(&remote_disp) {
                return MACH_SEND_INVALID_HEADER;
            }
            let local_disp = msg_bits_local(h.bits);
            if h.local != 0
                && h.local != MACH_PORT_DEAD
                && local_disp > MACH_MSG_TYPE_MAKE_SEND_ONCE
            {
                return MACH_SEND_INVALID_HEADER;
            }
            let voucher_disp = msg_bits_voucher(h.bits);
            if h.voucher != 0 {
                if h.voucher == MACH_PORT_DEAD || !self.ports.is_voucher(h.voucher) {
                    return MACH_SEND_INVALID_VOUCHER;
                }
                if !(MACH_MSG_TYPE_MOVE_RECEIVE..=MACH_MSG_TYPE_MAKE_SEND_ONCE)
                    .contains(&voucher_disp)
                {
                    return MACH_SEND_INVALID_VOUCHER;
                }
            } else if voucher_disp != 0 {
                return MACH_SEND_INVALID_VOUCHER;
            }

            let complex = h.bits & MACH_MSGH_BITS_COMPLEX != 0;
            let desc_count = if let Some(count) = call.desc_count {
                count
            } else if complex {
                if call.send_size < 28 {
                    return MACH_SEND_MSG_TOO_SMALL;
                }
                let Some(bytes) = self.memory.read_bytes(call.data + 24, 4) else {
                    return MACH_SEND_INVALID_MEMORY;
                };
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            } else {
                0
            };
            if complex {
                if call.send_size < 28 {
                    return MACH_SEND_MSG_TOO_SMALL;
                }
                let max_desc = (call.send_size - 28) / 12;
                if desc_count > max_desc {
                    return MACH_SEND_MSG_TOO_SMALL;
                }
            } else if desc_count != 0 {
                return MACH_SEND_TOO_LARGE;
            }

            // Reply port validation.
            if h.local != 0 && h.local != MACH_PORT_DEAD {
                if !self.ports.is_valid(h.local) {
                    return MACH_SEND_INVALID_REPLY;
                }
                let local_ok = match local_disp {
                    MACH_MSG_TYPE_MAKE_SEND | MACH_MSG_TYPE_MAKE_SEND_ONCE => {
                        self.ports.has_receive(h.local)
                    }
                    MACH_MSG_TYPE_COPY_SEND | MACH_MSG_TYPE_MOVE_SEND => {
                        self.ports.has_send(h.local)
                    }
                    MACH_MSG_TYPE_MOVE_SEND_ONCE => {
                        self.ports.has_send_once(h.local) || self.ports.has_receive(h.local)
                    }
                    0 => true,
                    _ => true,
                };
                if !local_ok {
                    return MACH_SEND_INVALID_REPLY;
                }
            }

            // Kernel-object MIG calls (host/task/thread service ports, IOKit).
            let is_iokit = (IOKIT_MIG_FIRST..=IOKIT_MIG_LAST).contains(&(h.id as u32));
            if rcv
                && (self.ports.is_kernel_service(h.remote) || is_iokit)
                && (call.options & MACH64_SEND_KOBJECT_CALL != 0 || is_kobject_id(h.id) || is_iokit)
                && let Some(kr) = self.handle_kobject_mig(
                    h.id,
                    h.remote,
                    call.data,
                    call.send_size,
                    call.rcv_size,
                    state,
                )
            {
                return kr;
            }

            // Cross-process Mach transport: messages addressed to a port
            // owned by another worker are routed through the broker.
            if self.has_mach_bridge() {
                let bridge_raw = self
                    .memory
                    .read_bytes(call.data, call.send_size as usize)
                    .map(|b| b.to_vec());
                if let Some(raw) = bridge_raw {
                    let handled = self.try_bridged_send(
                        &h,
                        &raw,
                        desc_count,
                        remote_disp,
                        local_disp,
                        voucher_disp,
                    );
                    if let Some(kr) = handled {
                        if kr != KERN_SUCCESS {
                            return kr;
                        }
                        if rcv {
                            let rcv_ptr = if call.rcv_ptr != 0 {
                                call.rcv_ptr
                            } else {
                                call.data
                            };
                            return self.receive_message(
                                call.rcv_name,
                                rcv_ptr,
                                call.rcv_size,
                                call.options,
                                call.timeout,
                                pending_signal,
                                true,
                            );
                        }
                        return KERN_SUCCESS;
                    }
                }
            }

            // Synthetic bootstrap MIG service: intercept bootstrap routine
            // ids addressed to the task bootstrap port and answer locally
            // after consulting the broker-backed global name registry. This
            // applies even when the bootstrap port is owned by this process
            // (standalone runs without launchd), not only cross-worker sends.
            let dest_gid = self
                .ports
                .send_object_and_gid(h.remote, remote_disp)
                .ok()
                .map(|(_, gid)| gid);
            if dest_gid.is_some()
                && dest_gid == self.task_bootstrap_gid()
                && let Some(raw) =
                    self.memory.read_bytes(call.data, call.send_size as usize)
            {
                let raw = raw.to_vec();
                if self.trace && trace_detail_enabled() {
                    let n = raw.len().min(512);
                    let hex: String = raw[..n].iter().map(|b| format!("{b:02x}")).collect();
                    trace_detail(format_args!(
                        "bootstrap send id={:#x} size={} remote={:#x} local={:#x} bytes={hex}",
                        h.id,
                        call.send_size,
                        h.remote,
                        h.local
                    ));
                }
                let parsed = if h.bits & MACH_MSGH_BITS_COMPLEX != 0 {
                    match parse_descriptors(&raw, desc_count) {
                        Ok(parsed) => parsed,
                        Err(kr) => return kr,
                    }
                } else {
                    Vec::new()
                };
                if let Some(kr) =
                    self.try_synthetic_bootstrap_mig(&h, &raw, &parsed, remote_disp, local_disp)
                {
                    if kr != KERN_SUCCESS {
                        return kr;
                    }
                    if rcv {
                        let rcv_ptr = if call.rcv_ptr != 0 {
                            call.rcv_ptr
                        } else {
                            call.data
                        };
                        return self.receive_message(
                            call.rcv_name,
                            rcv_ptr,
                            call.rcv_size,
                            call.options,
                            call.timeout,
                            pending_signal,
                            true,
                        );
                    }
                    return KERN_SUCCESS;
                }
                // For unhandled XPC bootstrap pipe routines on a task-local
                // bootstrap port, answer with an error dictionary rather than
                // failing the send: libxpc marks its shared bootstrap pipe
                // dead on MACH_SEND_INVALID_DEST and then fails every later
                // bootstrap call (including watchdog check-in) with 0x20.
                if let Some(kr) =
                    crate::xpc_service::reply_unsupported_bootstrap_xpc_routine(
                        self,
                        h.id,
                        h.bits,
                        h.remote,
                        h.local,
                        &raw,
                        remote_disp,
                        local_disp,
                    )
                {
                    if kr != KERN_SUCCESS {
                        return kr;
                    }
                    if rcv {
                        let rcv_ptr = if call.rcv_ptr != 0 {
                            call.rcv_ptr
                        } else {
                            call.data
                        };
                        return self.receive_message(
                            call.rcv_name,
                            rcv_ptr,
                            call.rcv_size,
                            call.options,
                            call.timeout,
                            pending_signal,
                            true,
                        );
                    }
                    return KERN_SUCCESS;
                }
                // No launchd bootstrap server is running in the sandbox for
                // other bootstrap wire protocols (e.g. legacy MIG service
                // discovery). Fail the send instead of queueing an
                // unanswerable message on the bootstrap port, which would
                // fill the queue and wedge the client.
                return MACH_SEND_INVALID_DEST;
            }

            if let Err(kr) = self.ports.send_destination(h.remote, remote_disp) {
                return kr;
            }
            send_destination_has_receiver = self.ports.object_has_receive_right(h.remote);
            let Some(raw) = self.memory.read_bytes(call.data, call.send_size as usize) else {
                return MACH_SEND_INVALID_MEMORY;
            };
            let raw = raw.to_vec();
            let parsed = if h.bits & MACH_MSGH_BITS_COMPLEX != 0 {
                match parse_descriptors(&raw, desc_count) {
                    Ok(parsed) => parsed,
                    Err(kr) => return kr,
                }
            } else {
                Vec::new()
            };
            let PreparedDescriptors {
                metadata,
                consume,
                ool_unmap,
                ..
            } = match self.prepare_descriptors(&parsed, false) {
                Ok(prepared) => prepared,
                Err(kr) => return kr,
            };
            let mut bytes = raw;
            bytes[..24].copy_from_slice(&h.encode());
            let mut metadata = metadata;
            metadata.audit_token = self.current_audit_token();
            metadata.security_token = KERNEL_SECURITY_TOKEN;
            let kr = self.ports.enqueue_message_with_metadata(
                h.remote,
                remote_disp,
                bytes,
                metadata,
                call.options,
                call.timeout,
                pending_signal,
            );
            if kr != KERN_SUCCESS {
                return kr;
            }
            if h.local != 0 && h.local != MACH_PORT_DEAD {
                self.ports.grant_local_disposition(h.local, local_disp);
            }
            self.consume_sender_rights(&consume, None);
            if remote_disp == MACH_MSG_TYPE_MOVE_SEND {
                self.ports.consume_transfer(h.remote, remote_disp, None);
            }
            self.unmap_sender_ranges(&ool_unmap);
        }

        if rcv {
            let rcv_ptr = if call.rcv_ptr != 0 {
                call.rcv_ptr
            } else {
                call.data
            };
            return self.receive_message(
                call.rcv_name,
                rcv_ptr,
                call.rcv_size,
                call.options,
                call.timeout,
                pending_signal,
                send_destination_has_receiver,
            );
        }
        KERN_SUCCESS
    }

    /// Returns the current process's sender audit token in `audit_token_t`
    /// word layout `(auid, euid, egid, ruid, rgid, pid, asid, pidversion)`.
    fn current_audit_token(&mut self) -> [u32; 8] {
        use crate::identity::{AU_DEFAUDITID, DEFAULT_AUDIT_SESSION_ID, PID_VERSION};
        self.sync_current_process();
        let pidversion = self
            .processes
            .get(self.pid)
            .map(|rec| rec.audit.pidversion)
            .unwrap_or(PID_VERSION);
        // The live audit session lives in `IdentityState` (updated by
        // setaudit_addr). A worker configured from a supervisor record may
        // still have the default identity while carrying an inherited
        // non-default session on its process record; prefer that record.
        let (auid, asid) = if self.identity.audit_auid == AU_DEFAUDITID
            && self.identity.audit_asid == DEFAULT_AUDIT_SESSION_ID
            && let Some(rec) = self.processes.get(self.pid)
            && (rec.audit.auid != AU_DEFAUDITID || rec.audit.asid != DEFAULT_AUDIT_SESSION_ID)
        {
            (rec.audit.auid, rec.audit.asid)
        } else {
            (self.identity.audit_auid, self.identity.audit_asid)
        };
        [
            auid,
            self.euid,
            self.egid,
            self.uid,
            self.gid,
            self.pid as u32,
            asid,
            pidversion,
        ]
    }

    /// Copies OOL payloads out of sender memory and validates every port
    /// descriptor right. `bridged` selects global port ids instead of local
    /// object ids.
    fn prepare_descriptors(
        &mut self,
        parsed: &[ParsedDescriptor],
        bridged: bool,
    ) -> Result<PreparedDescriptors, u64> {
        let mut metadata = MessageMetadata::default();
        let mut bridge_descriptors = Vec::new();
        let mut consume = Vec::new();
        let mut move_receive_gids = Vec::new();
        let mut ool_unmap = Vec::new();
        let mut total_ool = 0usize;

        let port_target = |ports: &crate::ports::PortTable,
                           name: u32,
                           disposition: u32|
         -> Result<(OolPortRef, Option<u64>), u64> {
            if name == MACH_PORT_NULL {
                return Ok((OolPortRef::Null, None));
            }
            if name == MACH_PORT_DEAD {
                return Ok((OolPortRef::Dead, None));
            }
            let (object_id, gid) = ports
                .validate_transfer_target(name, disposition)
                .map_err(|_| MACH_SEND_INVALID_RIGHT)?;
            if bridged {
                if gid == 0 {
                    return Err(MACH_SEND_INVALID_RIGHT);
                }
                Ok((OolPortRef::Gid(gid), Some(gid)))
            } else {
                Ok((OolPortRef::Local(object_id), None))
            }
        };

        for desc in parsed {
            match desc.kind {
                crate::mach_bridge::MACH_MSG_DESC_PORT
                | crate::mach_bridge::MACH_MSG_DESC_GUARDED_PORT => {
                    let (target, move_gid) = port_target(&self.ports, desc.name, desc.disposition)?;
                    if !matches!(target, OolPortRef::Null | OolPortRef::Dead) {
                        consume.push((desc.name, desc.disposition));
                        if desc.disposition == MACH_MSG_TYPE_MOVE_RECEIVE
                            && let Some(gid) = move_gid
                        {
                            move_receive_gids.push(gid);
                        }
                    }
                    metadata.descriptors.push(QueuedDescriptor {
                        offset: desc.offset as u32,
                        descriptor_offset: desc.descriptor_offset as u32,
                        target,
                        disposition: desc.disposition,
                        kind: desc.kind,
                    });
                    if bridged {
                        let bridge_gid = match target {
                            OolPortRef::Gid(gid) => gid,
                            OolPortRef::Null => BRIDGE_GID_NULL,
                            OolPortRef::Dead => BRIDGE_GID_DEAD,
                            OolPortRef::Local(_) => BRIDGE_GID_DEAD,
                        };
                        bridge_descriptors.push(BridgeDescriptor {
                            offset: desc.offset as u32,
                            gid: bridge_gid,
                            disposition: desc.disposition,
                            kind: desc.kind,
                        });
                    }
                }
                crate::mach_bridge::MACH_MSG_DESC_OOL
                | crate::mach_bridge::MACH_MSG_DESC_OOL_VOLATILE => {
                    if desc.copy != MACH_MSG_PHYSICAL_COPY && desc.copy != MACH_MSG_VIRTUAL_COPY {
                        return Err(MACH_SEND_INVALID_TYPE);
                    }
                    let size = desc.size as usize;
                    let shared_backing = if self.shared_memory_enabled && size > 0 {
                        self.memory.shared_backing(desc.address, size).filter(|backing| {
                            backing.offset.is_multiple_of(GUEST_PAGE_SIZE)
                                && backing.perms & PAGE_READ != 0
                        })
                    } else {
                        None
                    };
                    let (bytes, shared) = if let Some(backing) = shared_backing {
                        // Shared-backed OOL memory maps the same physical
                        // pages in the receiver: no eager byte copy and no
                        // 16 MiB eager-copy cap for these descriptors.
                        (
                            Vec::new(),
                            Some(SharedMemoryEntry {
                                object_id: backing.object_id,
                                offset: backing.offset,
                                size: size as u64,
                                backing_size: backing.backing_size,
                                permission: (backing.perms & 7) as u32,
                            }),
                        )
                    } else {
                        total_ool = total_ool.checked_add(size).ok_or(MACH_SEND_TOO_LARGE)?;
                        if total_ool > MAX_OOL_TOTAL {
                            return Err(MACH_SEND_TOO_LARGE);
                        }
                        let bytes = if size == 0 {
                            Vec::new()
                        } else {
                            let Some(src) = self.memory.read_bytes(desc.address, size) else {
                                return Err(MACH_SEND_INVALID_MEMORY);
                            };
                            src.to_vec()
                        };
                        (bytes, None)
                    };
                    if desc.deallocate && size > 0 {
                        ool_unmap.push((desc.address, size as u64));
                    }
                    metadata.ool_memory.push(OolMemoryBlob {
                        offset: desc.descriptor_offset as u32,
                        copy: desc.copy as u8,
                        kind: desc.kind as u8,
                        bytes,
                        shared,
                    });
                }
                crate::mach_bridge::MACH_MSG_DESC_OOL_PORTS => {
                    if desc.copy != MACH_MSG_PHYSICAL_COPY && desc.copy != MACH_MSG_VIRTUAL_COPY {
                        return Err(MACH_SEND_INVALID_TYPE);
                    }
                    let count = desc.count as usize;
                    let names_len = count.checked_mul(4).ok_or(MACH_SEND_TOO_LARGE)?;
                    total_ool = total_ool
                        .checked_add(names_len)
                        .ok_or(MACH_SEND_TOO_LARGE)?;
                    if total_ool > MAX_OOL_TOTAL {
                        return Err(MACH_SEND_TOO_LARGE);
                    }
                    let names: Vec<u32> = if names_len == 0 {
                        Vec::new()
                    } else {
                        let Some(raw) = self.memory.read_bytes(desc.address, names_len) else {
                            return Err(MACH_SEND_INVALID_MEMORY);
                        };
                        let mut names = Vec::with_capacity(count);
                        for c in raw.chunks(4) {
                            if let [a, b, c, d] = c {
                                names.push(u32::from_le_bytes([*a, *b, *c, *d]));
                            }
                        }
                        names
                    };
                    let mut entries = Vec::with_capacity(names.len());
                    for name in names {
                        let (target, move_gid) = port_target(&self.ports, name, desc.disposition)?;
                        if !matches!(target, OolPortRef::Null | OolPortRef::Dead) {
                            consume.push((name, desc.disposition));
                            if desc.disposition == MACH_MSG_TYPE_MOVE_RECEIVE
                                && let Some(gid) = move_gid
                            {
                                move_receive_gids.push(gid);
                            }
                        }
                        entries.push(target);
                    }
                    if desc.deallocate && names_len > 0 {
                        ool_unmap.push((desc.address, names_len as u64));
                    }
                    metadata.ool_ports.push(OolPortsArray {
                        offset: desc.descriptor_offset as u32,
                        disposition: desc.disposition,
                        copy: desc.copy as u8,
                        kind: desc.kind as u8,
                        entries,
                    });
                }
                _ => return Err(MACH_SEND_INVALID_HEADER),
            }
        }
        Ok(PreparedDescriptors {
            metadata,
            bridge_descriptors,
            consume,
            move_receive_gids,
            ool_unmap,
        })
    }

    /// Consumes sender-side rights after a message has been accepted.
    fn consume_sender_rights(&mut self, consume: &[(u32, u32)], receiver_node: Option<u32>) {
        for &(name, disposition) in consume {
            let new_owner = if disposition == MACH_MSG_TYPE_MOVE_RECEIVE {
                receiver_node
            } else {
                None
            };
            let _ = self.ports.consume_transfer(name, disposition, new_owner);
        }
    }

    /// Deallocates sender OOL ranges whose descriptors requested deallocate.
    fn unmap_sender_ranges(&mut self, ranges: &[(u64, u64)]) {
        for &(address, len) in ranges {
            if len == 0 {
                continue;
            }
            let start = address & !(GUEST_PAGE_SIZE - 1);
            let Some(end) = address.checked_add(len) else {
                continue;
            };
            let Some(end) = end
                .checked_add(GUEST_PAGE_SIZE - 1)
                .map(|v| v & !(GUEST_PAGE_SIZE - 1))
            else {
                continue;
            };
            if end <= start {
                continue;
            }
            let Ok(size) = usize::try_from(end - start) else {
                continue;
            };
            let _ = self.memory.unmap(start, size);
        }
    }

    /// Handles a message whose destination port is owned by another worker.
    /// Returns `None` when the message is purely local (the local path
    /// handles it unchanged), or `Some(kr)` when it was routed through the
    /// cross-process bridge (including synthetic bootstrap MIG replies).
    fn try_bridged_send(
        &mut self,
        h: &MachMsgHeader,
        raw: &[u8],
        desc_count: u32,
        remote_disp: u32,
        local_disp: u32,
        voucher_disp: u32,
    ) -> Option<u64> {
        if !self.has_mach_bridge() {
            return None;
        }
        let (dest_object, dest_gid) = match self.ports.send_object_and_gid(h.remote, remote_disp) {
            Ok(value) => value,
            Err(kr) => return Some(kr),
        };
        if dest_gid == 0 {
            return None;
        }
        let owner = self
            .ports
            .object_owner_node(dest_object)
            .unwrap_or_else(|| crate::ports::gid_node(dest_gid));
        let is_bootstrap = self.task_bootstrap_gid() == Some(dest_gid);
        let is_notify = dest_gid == crate::notify::NOTIFY_SYNTHETIC_GID;
        let is_log = dest_gid == crate::syslog::SYSLOG_SYNTHETIC_GID
            || owner == crate::syslog::SYSLOG_SYNTHETIC_NODE;
        let is_cfprefs = dest_gid == crate::cfprefs::CFPREFS_SYNTHETIC_GID
            || owner == crate::cfprefs::CFPREFS_SYNTHETIC_NODE;
        let is_opendirectory = dest_gid == crate::directory::OPENDIRECTORY_SYNTHETIC_GID
            || owner == crate::directory::OPENDIRECTORY_SYNTHETIC_NODE;
        let is_security = dest_gid == crate::security_server::SECURITY_SYNTHETIC_GID
            || owner == crate::security_server::SECURITY_SYNTHETIC_NODE;
        // STUB(windowserver): synthetic dirhelper service messages.
        let is_dirhelper = dest_gid == crate::dirhelper::DIRHELPER_SYNTHETIC_GID
            || owner == crate::dirhelper::DIRHELPER_SYNTHETIC_NODE;
        let is_configd = matches!(
            dest_gid,
            crate::configd::CONFIGD_SYNTHETIC_GID
                | crate::configd::CONFIGD_SESSION_SYNTHETIC_GID
        );
        // STUB(windowserver): synthetic display-timing/HID helper services.
        let is_window_service = crate::window_services::service_node_for_gid(dest_gid).is_some()
            || crate::window_services::is_window_service_node(owner);
        if owner == self.mach_node_id as u32
            && !is_bootstrap
            && !is_notify
            && !is_log
            && !is_cfprefs
            && !is_opendirectory
            && !is_security
            && !is_dirhelper
            && !is_configd
            && !is_window_service
        {
            return None;
        }
        if raw.len() > MAX_MESSAGE_SIZE as usize {
            return Some(MACH_SEND_TOO_LARGE);
        }
        let bytes = raw.to_vec();
        let parsed = if h.bits & MACH_MSGH_BITS_COMPLEX != 0 {
            match parse_descriptors(&bytes, desc_count) {
                Ok(parsed) => parsed,
                Err(kr) => return Some(kr),
            }
        } else {
            Vec::new()
        };
        // Resolve the reply port right.
        let reply_gid = if h.local != 0 && h.local != MACH_PORT_DEAD {
            match self.ports.validate_transfer(h.local, local_disp) {
                Ok(gid) => Some(gid),
                Err(_) => return Some(MACH_SEND_INVALID_REPLY),
            }
        } else {
            None
        };
        let voucher_gid = if h.voucher != 0 && h.voucher != MACH_PORT_DEAD {
            self.ports.object_gid(h.voucher).filter(|gid| *gid != 0)
        } else {
            None
        };
        // Synthetic bootstrap MIG service: intercept bootstrap routine ids
        // addressed to the task bootstrap port and answer locally after
        // consulting the broker-backed global name registry.
        let bootstrap_gid = self.task_bootstrap_gid();
        if bootstrap_gid == Some(dest_gid) {
            if self.trace && trace_detail_enabled() {
                let n = bytes.len().min(512);
                let hex: String = bytes[..n].iter().map(|b| format!("{b:02x}")).collect();
                trace_detail(format_args!(
                    "bootstrap send id={:#x} size={} remote={:#x} local={:#x} bytes={hex}",
                    h.id,
                    bytes.len(),
                    h.remote,
                    h.local
                ));
            }
            if let Some(kr) =
                self.try_synthetic_bootstrap_mig(h, &bytes, &parsed, remote_disp, local_disp)
            {
                return Some(kr);
            }
            // Fail unhandled bootstrap wire protocols immediately when the
            // bootstrap port is process-local (standalone run): queueing an
            // unanswerable message on our own port would wedge the client.
            // Unhandled XPC pipe routines instead get a well-formed error
            // reply so libxpc does not permanently poison its shared pipe.
            // When the bootstrap port is launchd's remote root port, forward
            // the message to its owner through the broker instead.
            if owner == self.mach_node_id as u32 {
                if let Some(kr) =
                    crate::xpc_service::reply_unsupported_bootstrap_xpc_routine(
                        self,
                        h.id,
                        h.bits,
                        h.remote,
                        h.local,
                        &bytes,
                        remote_disp,
                        local_disp,
                    )
                {
                    return Some(kr);
                }
                return Some(MACH_SEND_INVALID_DEST);
            }
        }
        // Synthetic notification center (`com.apple.system.notification_center`):
        // forward the raw MIG request to the shared broker-hosted notifyd and
        // queue its reply locally.
        if dest_gid == crate::notify::NOTIFY_SYNTHETIC_GID {
            return Some(self.try_synthetic_notify_mig(h, &bytes, &parsed));
        }
        // Synthetic system logger (`com.apple.system.logger`): forward the
        // raw Mach/MIG request to the shared broker-hosted log ring and
        // acknowledge two-way requests so callers never block.
        if is_log {
            return Some(self.try_synthetic_log_mig(h, &bytes, &parsed));
        }
        // Synthetic cfprefsd: forward the raw XPC wire message to the shared
        // broker-hosted preference store. Ports whose receive right was moved
        // to the synthetic service by an XPC connection check-in also route
        // here even though their gid keeps the original client node.
        if is_cfprefs {
            return Some(self.try_synthetic_cfprefs_mig(h, &bytes, &parsed));
        }
        if is_opendirectory {
            return Some(self.try_synthetic_opendirectory_mig(h, &bytes, &parsed));
        }
        if is_security {
            return Some(self.try_synthetic_security_mig(h, &bytes, &parsed));
        }
        // STUB(windowserver): synthetic `com.apple.bsd.dirhelper`.
        if is_dirhelper {
            return Some(self.try_synthetic_dirhelper_mig(h, &bytes, &parsed));
        }
        // Synthetic configd: SCDynamicStore clients resolve this service and
        // send dynamic-store requests to it. Acknowledge them locally.
        if matches!(
            dest_gid,
            crate::configd::CONFIGD_SYNTHETIC_GID
                | crate::configd::CONFIGD_SESSION_SYNTHETIC_GID
        ) {
            return Some(self.try_synthetic_configd_mig(h, &bytes, dest_gid));
        }
        // STUB(windowserver): synthetic display-timing/HID helper services.
        if is_window_service {
            return Some(self.try_synthetic_window_service_mig(h, &bytes, &parsed, dest_gid, owner));
        }
        let PreparedDescriptors {
            metadata,
            bridge_descriptors,
            consume,
            mut move_receive_gids,
            ool_unmap,
        } = match self.prepare_descriptors(&parsed, true) {
            Ok(prepared) => prepared,
            Err(kr) => return Some(kr),
        };
        if let Some(gid) = reply_gid
            && local_disp == MACH_MSG_TYPE_MOVE_RECEIVE
        {
            move_receive_gids.push(gid);
        }
        let audit_token = self.current_audit_token();
        let outgoing = OutgoingMessage {
            dest_gid,
            dest_disposition: remote_disp,
            reply_gid,
            reply_disposition: local_disp,
            voucher_gid,
            header_bits: h.bits,
            header_id: h.id,
            bytes: bytes.clone(),
            descriptors: bridge_descriptors,
            ool_memory: metadata.ool_memory,
            ool_ports: metadata.ool_ports,
            move_receive_gids,
            shmem_writes: self.collect_shmem_writes(),
            source_pid: self.pid,
            source_uid: self.uid,
            source_euid: self.euid,
            source_audit_token: audit_token,
            source_security_token: KERNEL_SECURITY_TOKEN,
        };
        if let Err(kr) = self.bridge_send(outgoing) {
            return Some(kr);
        }
        // Commit sender-side right dispositions only after the broker
        // accepted the message.
        let receiver_node = crate::ports::gid_node(dest_gid);
        if matches!(
            remote_disp,
            MACH_MSG_TYPE_MOVE_SEND | MACH_MSG_TYPE_MOVE_SEND_ONCE
        ) {
            self.ports.consume_transfer(h.remote, remote_disp, None);
        }
        if h.local != 0 && h.local != MACH_PORT_DEAD {
            let new_owner = (local_disp == MACH_MSG_TYPE_MOVE_RECEIVE).then_some(receiver_node);
            self.ports.consume_transfer(h.local, local_disp, new_owner);
        }
        self.consume_sender_rights(&consume, Some(receiver_node));
        self.unmap_sender_ranges(&ool_unmap);
        // Silence unused variable warnings when voucher disposition is unused.
        let _ = voucher_disp;
        Some(KERN_SUCCESS)
    }

    /// Handles notification-center MIG requests addressed to the synthetic
    /// notification center port. The broker owns the shared state; this side
    /// extracts/allocates Mach port rights and queues replies locally.
    fn try_synthetic_notify_mig(
        &mut self,
        h: &MachMsgHeader,
        bytes: &[u8],
        descriptors: &[crate::mach_bridge::ParsedDescriptor],
    ) -> u64 {
        use crate::notify::msg;
        let wants_reply = matches!(
            h.id,
            msg::CHECK
                | msg::SUSPEND
                | msg::RESUME
                | msg::POST
                | msg::REGISTER_CHECK
                | msg::GET_STATE64
                | msg::GET_STATE
                | msg::SET_STATE
                | msg::CHECK_V2
                | msg::ALLOC_PORT
                | msg::REGISTER_MACH_PORT_DISPATCH
                | msg::HANDSHAKE_LOGGING
                | msg::HANDSHAKE_INFO
        );
        if wants_reply && (h.local == 0 || h.local == MACH_PORT_DEAD) {
            return MACH_SEND_INVALID_REPLY;
        }
        let mut port_gid = None;
        let mut allocated_port = None;
        if h.id == msg::REGISTER_MACH_PORT || h.id == msg::REGISTER_FILE {
            if let Some(desc) = descriptors.iter().find(|d| d.kind == 0) {
                port_gid = self.ports.object_gid(desc.name);
                if port_gid.is_none() {
                    return MACH_SEND_INVALID_RIGHT;
                }
            }
        } else if h.id == msg::REGISTER_MACH_PORT_DISPATCH || h.id == msg::ALLOC_PORT {
            let port = self.ports.allocate();
            if let Some(gid) = self.ports.object_gid(port) {
                port_gid = Some(gid);
                allocated_port = Some(port);
            }
        }
        let request = crate::mach_bridge::NotifyRpcRequest {
            node: self.mach_node_id as u32,
            pid: self.pid,
            uid: self.uid,
            euid: self.euid,
            bytes: bytes.to_vec(),
            port_gid,
        };
        let Some(response) = self.bridge_notify(request) else {
            return MACH_SEND_INVALID_DEST;
        };
        if let Some(mut reply) = response.reply {
            if let Some(port) = allocated_port
                && reply.len() >= 32
                && u32::from_le_bytes([reply[0], reply[1], reply[2], reply[3]]) & 0x8000_0000 != 0
            {
                reply[28..32].copy_from_slice(&port.to_le_bytes());
            }
            self.enqueue_synthetic_reply(h.local, reply);
        }
        KERN_SUCCESS
    }

    /// Handles one raw Mach/MIG request addressed to the synthetic system
    /// logger service. The broker parses/extracts the payload into the shared
    /// ring buffer; a generic success reply unblocks reply-waiting clients.
    fn try_synthetic_configd_mig(
        &mut self,
        h: &MachMsgHeader,
        _bytes: &[u8],
        dest_gid: u64,
    ) -> u64 {
        if h.local == 0 || h.local == MACH_PORT_DEAD {
            return KERN_SUCCESS;
        }
        if dest_gid == crate::configd::CONFIGD_SYNTHETIC_GID
            && h.id == crate::configd::CONFIGD_MIG_CREATE_SESSION
        {
            // The create-session routine returns a MOVE_SEND descriptor for
            // the per-store configd server port (and RetCode 0).
            if let Ok(session_port) = self.ports.materialize_right_for_gid(
                crate::configd::CONFIGD_SESSION_SYNTHETIC_GID,
                MACH_MSG_TYPE_COPY_SEND,
            ) {
                let mut reply = vec![0u8; 52];
                reply[0..4].copy_from_slice(&0x8000_0012u32.to_le_bytes());
                reply[4..8].copy_from_slice(&52u32.to_le_bytes());
                reply[20..24].copy_from_slice(&(h.id + 100).to_le_bytes());
                reply[24..28].copy_from_slice(&1u32.to_le_bytes());
                reply[28..32].copy_from_slice(&session_port.to_le_bytes());
                reply[36..40].copy_from_slice(&(0x11u32 << 16).to_le_bytes());
                reply[40..48].copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
                reply[48..52].copy_from_slice(&0u32.to_le_bytes());
                self.enqueue_synthetic_system_reply(h.local, reply);
                return KERN_SUCCESS;
            }
        }
        if dest_gid == crate::configd::CONFIGD_SESSION_SYNTHETIC_GID && h.id == 0x4e39 {
            // SCDynamicStore notification-key update reply: simple MIG reply
            // with RetCode followed by the out status word.
            let mut reply = vec![0u8; 40];
            reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
            reply[4..8].copy_from_slice(&40u32.to_le_bytes());
            reply[20..24].copy_from_slice(&(h.id + 100).to_le_bytes());
            reply[24..32].copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
            self.enqueue_synthetic_system_reply(h.local, reply);
            return KERN_SUCCESS;
        }
        let reply = crate::notify::build_simple_reply(h.id, &0u32.to_le_bytes());
        self.enqueue_synthetic_system_reply(h.local, reply);
        KERN_SUCCESS
    }

    fn try_synthetic_log_mig(
        &mut self,
        h: &MachMsgHeader,
        bytes: &[u8],
        descriptors: &[crate::mach_bridge::ParsedDescriptor],
    ) -> u64 {
        use crate::syslog::{
            FIREHOSE_GET_LOGGING_PREFS_MIG_ID, FIREHOSE_PUSH_AND_WAIT_MIG_ID,
            FIREHOSE_PUSH_ASYNC_MIG_ID, FIREHOSE_REGISTER_MIG_ID,
            FIREHOSE_SHOULD_SEND_STRINGS_MIG_ID, SYSLOG_SYNTHETIC_NODE,
        };
        let is_firehose = matches!(
            h.id,
            FIREHOSE_REGISTER_MIG_ID
                | FIREHOSE_PUSH_AND_WAIT_MIG_ID
                | FIREHOSE_PUSH_ASYNC_MIG_ID
                | FIREHOSE_GET_LOGGING_PREFS_MIG_ID
                | FIREHOSE_SHOULD_SEND_STRINGS_MIG_ID
        );
        if h.id == FIREHOSE_REGISTER_MIG_ID {
            self.note_firehose_registration(bytes);
            // XNU's firehose_register moves the client's push-port receive
            // rights to logd (the client keeps send rights) and consumes the
            // moved memory-entry send rights. Redirect those receive rights
            // to the synthetic logger node so later push/push-and-wait MIG
            // calls are served here instead of being queued back to the
            // client's own receive ports.
            for desc in descriptors {
                if !matches!(
                    desc.kind,
                    crate::mach_bridge::MACH_MSG_DESC_PORT
                        | crate::mach_bridge::MACH_MSG_DESC_GUARDED_PORT
                ) {
                    continue;
                }
                match desc.disposition {
                    crate::abi::MACH_MSG_TYPE_MOVE_RECEIVE => {
                        let _ = self.ports.consume_transfer(
                            desc.name,
                            crate::abi::MACH_MSG_TYPE_MOVE_RECEIVE,
                            Some(SYSLOG_SYNTHETIC_NODE),
                        );
                    }
                    crate::abi::MACH_MSG_TYPE_MOVE_SEND
                    | crate::abi::MACH_MSG_TYPE_MOVE_SEND_ONCE => {
                        let _ = self.ports.consume_transfer(desc.name, desc.disposition, None);
                    }
                    _ => {}
                }
            }
            return KERN_SUCCESS;
        }
        // Firehose push/prefs MIG traffic is binary metadata; only actual
        // in-band log records (legacy ASL/Mach log requests) are captured.
        if !is_firehose {
            self.capture_log_mach(bytes);
        }
        if h.local == 0 || h.local == MACH_PORT_DEAD {
            return KERN_SUCCESS;
        }
        let ndr: [u8; 8] = if bytes.len() >= 32 {
            bytes[24..32].try_into().unwrap_or([0, 0, 0, 0, 1, 0, 0, 0])
        } else {
            [0, 0, 0, 0, 1, 0, 0, 0]
        };
        let reply: Vec<u8> = match h.id {
            FIREHOSE_PUSH_AND_WAIT_MIG_ID => {
                // RetCode + firehose_push_reply_t (two u64s) + quarantined
                // boolean. Acknowledge every chunk currently enqueued on the
                // client's ring so it can recycle slots.
                let (mem_flushed, io_flushed) = self.firehose_flushed_positions();
                let mut reply = vec![0u8; 56];
                reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
                reply[4..8].copy_from_slice(&56u32.to_le_bytes());
                reply[20..24].copy_from_slice(&(h.id + 100).to_le_bytes());
                reply[24..32].copy_from_slice(&ndr);
                reply[36..44].copy_from_slice(&mem_flushed.to_le_bytes());
                reply[44..52].copy_from_slice(&io_flushed.to_le_bytes());
                reply
            }
            FIREHOSE_SHOULD_SEND_STRINGS_MIG_ID => {
                // RetCode + out boolean `strings_needed` (FALSE).
                let mut reply = vec![0u8; 40];
                reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
                reply[4..8].copy_from_slice(&40u32.to_le_bytes());
                reply[20..24].copy_from_slice(&(h.id + 100).to_le_bytes());
                reply[24..32].copy_from_slice(&ndr);
                reply
            }
            FIREHOSE_GET_LOGGING_PREFS_MIG_ID => {
                let prefs_size: u64 = 0x4000;
                match self.allocate_shared_object(prefs_size) {
                    Ok((object_id, backing_size)) => {
                        let port_name = self.ports.allocate_send_right(PortKind::MemoryEntry);
                        if let Some(gid) = self.ports.object_gid(port_name)
                            && self.register_memory_entry(
                                gid,
                                crate::mach_bridge::SharedMemoryEntry {
                                    object_id,
                                    offset: 0,
                                    size: prefs_size,
                                    backing_size,
                                    permission: crate::abi::VM_PROT_READ,
                                },
                            )
                        {
                            // Complex reply: descriptor count(4), one
                            // MOVE_SEND port descriptor(12), NDR(8), out
                            // memory size(8).
                            let mut reply = vec![0u8; 56];
                            reply[0..4].copy_from_slice(&0x8000_0012u32.to_le_bytes());
                            reply[4..8].copy_from_slice(&56u32.to_le_bytes());
                            reply[20..24].copy_from_slice(&(h.id + 100).to_le_bytes());
                            reply[24..28].copy_from_slice(&1u32.to_le_bytes());
                            reply[28..32].copy_from_slice(&port_name.to_le_bytes());
                            reply[36..40].copy_from_slice(&(17u32 << 16).to_le_bytes());
                            reply[40..48].copy_from_slice(&ndr);
                            reply[48..56].copy_from_slice(&prefs_size.to_le_bytes());
                            reply
                        } else {
                            let _ = self.ports.consume_transfer(
                                port_name,
                                crate::abi::MACH_MSG_TYPE_MOVE_SEND,
                                None,
                            );
                            crate::notify::build_simple_reply(h.id, &0u32.to_le_bytes())
                        }
                    }
                    Err(_) => crate::notify::build_simple_reply(h.id, &0u32.to_le_bytes()),
                }
            }
            FIREHOSE_PUSH_ASYNC_MIG_ID => {
                // One-way simpleroutine; no reply.
                return KERN_SUCCESS;
            }
            _ => crate::notify::build_simple_reply(h.id, &0u32.to_le_bytes()),
        };
        self.enqueue_synthetic_system_reply(h.local, reply);
        KERN_SUCCESS
    }

    /// Handles cfprefsd messages addressed to the synthetic cfprefsd port.
    /// The broker owns the shared preference store and XPC payload handling;
    /// the kernel forwards the raw request and queues any reply bytes on the
    /// client's reply port.
    fn try_synthetic_cfprefs_mig(
        &mut self,
        h: &MachMsgHeader,
        bytes: &[u8],
        descriptors: &[crate::mach_bridge::ParsedDescriptor],
    ) -> u64 {
        let header_id = h.id as u32;
        if header_id == crate::cfprefs::XPC_MSG_ID_CONNECTION_CHECKIN
            || header_id == crate::cfprefs::XPC_MSG_ID_CONNECTION_RECHECKIN
        {
            for desc in descriptors {
                if desc.disposition == crate::abi::MACH_MSG_TYPE_MOVE_RECEIVE {
                    self.ports.transfer_receive_to_synthetic(
                        desc.name,
                        crate::cfprefs::CFPREFS_SYNTHETIC_NODE,
                    );
                }
            }
            return KERN_SUCCESS;
        }
        let mut port_gids = Vec::new();
        for desc in descriptors {
            if matches!(
                desc.kind,
                crate::mach_bridge::MACH_MSG_DESC_PORT
                    | crate::mach_bridge::MACH_MSG_DESC_GUARDED_PORT
            ) {
                port_gids.push(self.ports.object_gid(desc.name));
            }
        }
        let request = crate::mach_bridge::CfPrefsRpcRequest {
            node: self.mach_node_id as u32,
            pid: self.pid,
            uid: self.uid,
            euid: self.euid,
            header_id: h.id,
            bytes: bytes.to_vec(),
            port_gids,
            ool_memory: Vec::new(),
        };
        let Some(response) = self.bridge_cfprefs(request) else {
            return MACH_SEND_INVALID_DEST;
        };
        if response.status != 0 {
            return MACH_SEND_INVALID_DEST;
        }
        if let Some(reply) = response.reply
            && let Some(reply_port) =
                self.synthetic_xpc_reply_port(crate::cfprefs::CFPREFS_SYNTHETIC_NODE, h)
        {
            self.enqueue_synthetic_system_reply(reply_port, reply);
        }
        KERN_SUCCESS
    }

    /// Handles XPC connection check-in for a synthetic XPC service: a
    /// MOVE_RECEIVE port descriptor hands the client's connection receive
    /// port to the synthetic service node so subsequent requests addressed to
    /// that port route back here. Returns true when the message was a
    /// check-in/re-check-in.
    fn handle_synthetic_xpc_checkin(
        &mut self,
        h: &MachMsgHeader,
        descriptors: &[crate::mach_bridge::ParsedDescriptor],
        owner_node: u32,
    ) -> bool {
        let header_id = h.id as u32;
        if header_id != crate::cfprefs::XPC_MSG_ID_CONNECTION_CHECKIN
            && header_id != crate::cfprefs::XPC_MSG_ID_CONNECTION_RECHECKIN
        {
            return false;
        }
        let mut request_ports = Vec::new();
        let mut reply_ports = Vec::new();
        for desc in descriptors {
            match desc.disposition {
                crate::abi::MACH_MSG_TYPE_MOVE_RECEIVE => {
                    request_ports.push(desc.name);
                    self.ports
                        .transfer_receive_to_synthetic(desc.name, owner_node);
                }
                crate::abi::MACH_MSG_TYPE_MAKE_SEND
                | crate::abi::MACH_MSG_TYPE_COPY_SEND
                | crate::abi::MACH_MSG_TYPE_MOVE_SEND
                | crate::abi::MACH_MSG_TYPE_MAKE_SEND_ONCE
                | crate::abi::MACH_MSG_TYPE_MOVE_SEND_ONCE => {
                    reply_ports.push(desc.name);
                }
                _ => {}
            }
        }
        if !request_ports.is_empty() && !reply_ports.is_empty() {
            for request_port in request_ports {
                for &reply_port in &reply_ports {
                    self.synthetic_xpc_reply_ports
                        .insert((owner_node, request_port), reply_port);
                }
            }
        }
        true
    }

    /// Returns the port that should receive a synthetic XPC service reply.
    /// Two-way Mach requests carry a reply port in `msgh_local`; one-way XPC
    /// connection requests rely on the event/reply port registered in the
    /// connection check-in message instead.
    fn synthetic_xpc_reply_port(&self, owner_node: u32, h: &MachMsgHeader) -> Option<u32> {
        if h.local != 0 && h.local != MACH_PORT_DEAD {
            return Some(h.local);
        }
        self.synthetic_xpc_reply_ports
            .get(&(owner_node, h.remote))
            .copied()
    }

    fn synthetic_service_port_gids(
        &self,
        descriptors: &[crate::mach_bridge::ParsedDescriptor],
    ) -> Vec<Option<u64>> {
        let mut port_gids = Vec::new();
        for desc in descriptors {
            if matches!(
                desc.kind,
                crate::mach_bridge::MACH_MSG_DESC_PORT
                    | crate::mach_bridge::MACH_MSG_DESC_GUARDED_PORT
            ) {
                port_gids.push(self.ports.object_gid(desc.name));
            }
        }
        port_gids
    }

    /// Handles messages addressed to the synthetic OpenDirectory/libinfo
    /// service (and ports checked in to its synthetic node).
    fn try_synthetic_opendirectory_mig(
        &mut self,
        h: &MachMsgHeader,
        bytes: &[u8],
        descriptors: &[crate::mach_bridge::ParsedDescriptor],
    ) -> u64 {
        if self.handle_synthetic_xpc_checkin(
            h,
            descriptors,
            crate::directory::OPENDIRECTORY_SYNTHETIC_NODE,
        ) {
            return KERN_SUCCESS;
        }
        let port_gids = self.synthetic_service_port_gids(descriptors);
        let request = crate::mach_bridge::OpenDirectoryRpcRequest {
            node: self.mach_node_id as u32,
            pid: self.pid,
            uid: self.uid,
            euid: self.euid,
            header_id: h.id,
            bytes: bytes.to_vec(),
            port_gids,
            ool_memory: Vec::new(),
        };
        let Some(response) = self.bridge_opendirectory(request) else {
            return MACH_SEND_INVALID_DEST;
        };
        if response.status != 0 {
            return MACH_SEND_INVALID_DEST;
        }
        let mut replies = Vec::new();
        if let Some(reply) = response.reply {
            replies.push(reply);
        }
        replies.extend(response.follow_ups);
        let two_way = h.local != 0 && h.local != MACH_PORT_DEAD;
        if let Some(reply_port) =
            self.synthetic_xpc_reply_port(crate::directory::OPENDIRECTORY_SYNTHETIC_NODE, h)
        {
            for (i, reply) in replies.into_iter().enumerate() {
                if i == 0 && two_way {
                    self.enqueue_synthetic_system_reply(reply_port, reply);
                } else {
                    // One-way connection replies (and reply-port follow-ups)
                    // are connection events on the checked-in event port.
                    // Deliver asynchronously like a real daemon: responding
                    // synchronously inside the send syscall races ahead of
                    // libxpc's reply registration.
                    let deadline = self
                        .absolute_time_ns()
                        .saturating_add(5_000_000u64.saturating_mul((i + 1) as u64));
                    self.deferred_synthetic_replies
                        .push((deadline, reply_port, reply));
                }
            }
        }
        KERN_SUCCESS
    }

    /// Handles messages addressed to the synthetic SecurityServer/securityd
    /// service (and ports checked in to its synthetic node).
    fn try_synthetic_security_mig(
        &mut self,
        h: &MachMsgHeader,
        bytes: &[u8],
        descriptors: &[crate::mach_bridge::ParsedDescriptor],
    ) -> u64 {
        if self.handle_synthetic_xpc_checkin(
            h,
            descriptors,
            crate::security_server::SECURITY_SYNTHETIC_NODE,
        ) {
            return KERN_SUCCESS;
        }
        let port_gids = self.synthetic_service_port_gids(descriptors);
        let request = crate::mach_bridge::SecurityServiceRpcRequest {
            node: self.mach_node_id as u32,
            pid: self.pid,
            uid: self.uid,
            euid: self.euid,
            header_id: h.id,
            bytes: bytes.to_vec(),
            port_gids,
            ool_memory: Vec::new(),
        };
        let Some(response) = self.bridge_security_service(request) else {
            return MACH_SEND_INVALID_DEST;
        };
        if response.status != 0 {
            return MACH_SEND_INVALID_DEST;
        }
        if let Some(reply) = response.reply
            && let Some(reply_port) =
                self.synthetic_xpc_reply_port(crate::security_server::SECURITY_SYNTHETIC_NODE, h)
        {
            if h.local != 0 && h.local != MACH_PORT_DEAD {
                self.enqueue_synthetic_system_reply(reply_port, reply);
            } else {
                let deadline = self.absolute_time_ns().saturating_add(5_000_000);
                self.deferred_synthetic_replies
                    .push((deadline, reply_port, reply));
            }
        }
        KERN_SUCCESS
    }

    /// STUB(windowserver): synthetic `com.apple.bsd.dirhelper` service.
    /// libsystem resolves this bootstrap name and sends its per-user
    /// directory helper requests here instead of launching `/usr/libexec/dirhelper`.
    fn try_synthetic_dirhelper_mig(
        &mut self,
        h: &MachMsgHeader,
        bytes: &[u8],
        descriptors: &[crate::mach_bridge::ParsedDescriptor],
    ) -> u64 {
        if self.handle_synthetic_xpc_checkin(
            h,
            descriptors,
            crate::dirhelper::DIRHELPER_SYNTHETIC_NODE,
        ) {
            return KERN_SUCCESS;
        }
        if self.trace && trace_detail_enabled() {
            let n = bytes.len().min(96);
            let hex: String = bytes[..n].iter().map(|b| format!("{b:02x}")).collect();
            trace_detail(format_args!(
                "dirhelper id={:#x} bits={:#x} size={} local={:#x} descs={} bytes={hex}",
                h.id,
                h.bits,
                bytes.len(),
                h.local,
                descriptors.len()
            ));
        }
        if h.local == 0 || h.local == MACH_PORT_DEAD {
            return MACH_SEND_INVALID_REPLY;
        }
        // STUB(windowserver): acknowledge the per-user directory request with
        // a fixed guest temp path.  Reply shape follows the caller's MIG
        // out-parameter layout: header(24) + NDR(8) + status(4) + field(4) +
        // path_len(4) + NUL-terminated path (4-byte aligned) + trailing u32.
        let path = format!("{}/", crate::dirhelper::DIRHELPER_TEMP_DIR);
        let mut path_bytes = path.into_bytes();
        path_bytes.push(0);
        let path_len = path_bytes.len() as u32;
        while path_bytes.len() % 4 != 0 {
            path_bytes.push(0);
        }
        let size = 48 + path_bytes.len();
        let mut reply = vec![0u8; size];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&(size as u32).to_le_bytes());
        reply[20..24].copy_from_slice(&(h.id.wrapping_add(100)).to_le_bytes());
        // NDR at 24..32 (mig_vers/flags 0, int_rep little-endian 1).
        reply[28..32].copy_from_slice(&1u32.to_le_bytes());
        // status = 0 at 32..36, auxiliary field 0 at 36..40.
        reply[40..44].copy_from_slice(&path_len.to_le_bytes());
        reply[44..44 + path_bytes.len()].copy_from_slice(&path_bytes);
        // Trailing out value stays zero.
        self.enqueue_synthetic_system_reply(h.local, reply);
        KERN_SUCCESS
    }

    /// STUB(windowserver): synthetic display-timing/HID helper service.
    /// Accepts XPC peer connection check-ins and answers other requests with a
    /// safe default dictionary so WindowServer does not stall on missing
    /// helper daemons. This does not implement real display timing or HID.
    fn try_synthetic_window_service_mig(
        &mut self,
        h: &MachMsgHeader,
        bytes: &[u8],
        descriptors: &[crate::mach_bridge::ParsedDescriptor],
        dest_gid: u64,
        owner: u32,
    ) -> u64 {
        use crate::window_services::WindowServiceXpcReply;
        let service_node = crate::window_services::service_node_for_gid(dest_gid)
            .or_else(|| {
                crate::window_services::is_window_service_node(owner).then_some(owner)
            })
            .unwrap_or(crate::window_services::TIMESYNC_SYNTHETIC_NODE);
        if self.handle_synthetic_xpc_checkin(h, descriptors, service_node) {
            return KERN_SUCCESS;
        }
        if std::env::var_os("MACSANDBOX_TRACE_SYNTHETIC").is_some() {
            let n = bytes.len().min(160);
            let hex: String = bytes[..n].iter().map(|b| format!("{b:02x}")).collect();
            let name = crate::window_services::service_name_for_node(service_node).unwrap_or("?");
            eprintln!(
                "[window-service] {name} pid={} id={:#x} bits={:#x} size={} local={:#x} bytes={hex}",
                self.pid,
                h.id,
                h.bits,
                bytes.len(),
                h.local
            );
        }
        let action = crate::window_services::service_xpc_reply_action_for_pid(
            service_node,
            self.pid,
            bytes,
        );
        if h.local == 0 || h.local == MACH_PORT_DEAD {
            if let WindowServiceXpcReply::Reply(reply) = action
                && let Some(reply_port) = self.synthetic_xpc_reply_port(service_node, h)
            {
                let deadline = self.absolute_time_ns().saturating_add(5_000_000);
                self.deferred_synthetic_replies
                    .push((deadline, reply_port, reply));
            }
            return KERN_SUCCESS;
        }
        let reply = match action {
            WindowServiceXpcReply::Reply(reply) => reply,
            WindowServiceXpcReply::NoReply => {
                // One-way `async_*` request: accept without a reply even when
                // the sender supplied a reply port.
                return KERN_SUCCESS;
            }
            WindowServiceXpcReply::Unsupported => {
                if std::env::var_os("MACSANDBOX_TRACE_SYNTHETIC").is_some() {
                    let name = crate::window_services::service_name_for_node(service_node)
                        .unwrap_or("?");
                    eprintln!(
                        "[window-service] {name} unsupported request id={:#x} size={} (legacy fallback reply)",
                        h.id,
                        bytes.len()
                    );
                }
                crate::notify::build_simple_reply(h.id, &0u32.to_le_bytes())
            }
        };
        let reply_port = self
            .synthetic_xpc_reply_port(service_node, h)
            .unwrap_or(h.local);
        self.enqueue_synthetic_system_reply(reply_port, reply);
        KERN_SUCCESS
    }

    #[allow(clippy::too_many_arguments)]
    fn try_synthetic_bootstrap_mig(
        &mut self,
        h: &MachMsgHeader,
        bytes: &[u8],
        descriptors: &[crate::mach_bridge::ParsedDescriptor],
        remote_disp: u32,
        local_disp: u32,
    ) -> Option<u64> {
        use crate::mach_bridge::{BootstrapOp, BootstrapRequest, bootstrap_op_from_mig_id};
        // Modern libxpc bootstrap/XPC pipe routines (CheckIn, check-in3,
        // look_up3, ...) carry CPX@ dictionaries on the same bootstrap port.
        if let Some(kr) = crate::xpc_service::try_synthetic_bootstrap_xpc_message(
            self,
            h.id,
            h.bits,
            h.remote,
            h.local,
            bytes,
            remote_disp,
            local_disp,
        ) {
            return Some(kr);
        }
        // libxpc's XPC bootstrap pipe routines are sent to the bootstrap
        // port with XPC message id 0x40000000 | routine and a CPX-serialized
        // dictionary payload (after the optional Mach descriptor table):
        //  * 0x324 lookup-handle: service lookup used by bootstrap_look_up3
        //  * 0x12d domain-port query (XPC domain/port state handshake)
        let xpc_routine = match h.id as u32 {
            id if id
                == crate::cfprefs::XPC_MSG_ID_REQUEST
                    | crate::cfprefs::XPC_ROUTINE_LOOKUP_HANDLE =>
            {
                Some(crate::cfprefs::XPC_ROUTINE_LOOKUP_HANDLE)
            }
            id if id == crate::cfprefs::XPC_MSG_ID_REQUEST | crate::cfprefs::XPC_ROUTINE_DOMAIN_PORT => {
                Some(crate::cfprefs::XPC_ROUTINE_DOMAIN_PORT)
            }
            _ => None,
        };
        if let Some(routine) = xpc_routine {
            if h.local == 0 || h.local == MACH_PORT_DEAD {
                return Some(MACH_SEND_INVALID_REPLY);
            }
            let payload_off = if bytes.len() >= 28 && h.bits & 0x8000_0000 != 0 {
                let desc_count = u32::from_le_bytes(bytes[24..28].try_into().unwrap()) as usize;
                28usize.saturating_add(desc_count.saturating_mul(12))
            } else {
                24
            };
            let payload = bytes.get(payload_off..).unwrap_or(&[]);
            let request = crate::cfprefs::wire::decode_payload(payload);
            let name = request
                .as_ref()
                .and_then(|v| crate::cfprefs::wire::dictionary_string(v, "name"))
                .unwrap_or("");
            // Reply with a CPX dictionary. libxpc's xpc_pipe_routine expects
            // launchd replies to carry the requester's audit identity in
            // `req_pid` / `rec_execcnt` (pid and pidversion); without them it
            // rejects the reply with XPC_ERROR_CONNECTION_INVALID (0x76).
            // For cfprefsd lookups, also return a send right to the
            // broker-hosted synthetic cfprefsd port under the "port" key.
            // Other services get no "port" key so callers can fall back.
            let audit = self.current_audit_token();
            let synthetic_gid = if crate::cfprefs::is_cfprefs_service(name) {
                Some(crate::cfprefs::CFPREFS_SYNTHETIC_GID)
            } else if crate::directory::is_opendirectory_service(name) {
                Some(crate::directory::OPENDIRECTORY_SYNTHETIC_GID)
            } else if crate::security_server::is_security_service(name) {
                Some(crate::security_server::SECURITY_SYNTHETIC_GID)
            } else if crate::dirhelper::is_dirhelper_service(name) {
                Some(crate::dirhelper::DIRHELPER_SYNTHETIC_GID)
            } else if name == crate::configd::CONFIGD_SERVICE_NAME {
                Some(crate::configd::CONFIGD_SYNTHETIC_GID)
            } else {
                crate::window_services::service_gid_for_name(name)
            };
            let lookup_scope_uid = request
                .as_ref()
                .and_then(|v| {
                    v.get("uid")
                        .and_then(crate::cfprefs::wire::Value::as_u64)
                        .map(|uid| uid as u32)
                        .or_else(|| {
                            let is_user = v
                                .get("type")
                                .and_then(crate::cfprefs::wire::Value::as_u64)
                                == Some(2);
                            if is_user {
                                v.get("handle")
                                    .and_then(crate::cfprefs::wire::Value::as_u64)
                                    .map(|handle| handle as u32)
                            } else {
                                None
                            }
                        })
                })
                .unwrap_or_else(|| self.bootstrap_scope().uid);
            let lookup_flags = request
                .as_ref()
                .and_then(|v| v.get("flags"))
                .and_then(crate::cfprefs::wire::Value::as_u64)
                .unwrap_or(0);
            let lookup_target_pid = request
                .as_ref()
                .and_then(|v| v.get("targetpid"))
                .and_then(crate::cfprefs::wire::Value::as_i64)
                .unwrap_or(0) as i32;
            let broker_lookup_gid = |kernel: &mut Self| -> Option<u64> {
                if !kernel.has_mach_bridge() || name.is_empty() {
                    return None;
                }
                let lookup = BootstrapRequest {
                    op: BootstrapOp::LookUp,
                    scope_uid: lookup_scope_uid,
                    session_id: 0,
                    name: name.to_string(),
                    gid: 0,
                    caller_pid: kernel.pid,
                    target_pid: lookup_target_pid,
                    flags: lookup_flags,
                };
                match kernel.bridge_bootstrap(lookup) {
                    Some(response)
                        if response.status == crate::bootstrap::BOOTSTRAP_SUCCESS
                            && response.gid != 0 =>
                    {
                        Some(response.gid)
                    }
                    _ => None,
                }
            };
            let lookup_port = if routine == crate::cfprefs::XPC_ROUTINE_LOOKUP_HANDLE {
                if let Some(gid) = synthetic_gid {
                    // Window helper names normally resolve to broker-hosted
                    // synthetic endpoints, but a real in-sandbox provider
                    // (e.g. runningboardd launched under launchd) must take
                    // precedence once it has checked in.
                    let resolved_gid = if crate::window_services::is_window_service(name) {
                        broker_lookup_gid(self).unwrap_or(gid)
                    } else {
                        gid
                    };
                    self.ports.allocate_send_right_for_gid(resolved_gid).ok()
                } else if !name.is_empty() {
                    if self.has_mach_bridge() {
                        broker_lookup_gid(self)
                            .and_then(|gid| self.ports.allocate_send_right_for_gid(gid).ok())
                    } else {
                        let scope = crate::bootstrap::BootstrapScope::new(lookup_scope_uid, 0);
                        self.bootstrap.look_up(scope, name, &mut self.ports).ok()
                    }
                } else {
                    None
                }
            } else {
                None
            };
            let mut entries = vec![
                (
                    "req_pid".to_string(),
                    crate::cfprefs::wire::Value::UInt64(u64::from(audit[5])),
                ),
                (
                    "rec_execcnt".to_string(),
                    crate::cfprefs::wire::Value::UInt64(u64::from(audit[7])),
                ),
            ];
            let reply = if routine == crate::cfprefs::XPC_ROUTINE_LOOKUP_HANDLE
                && let Some(port_name) = lookup_port
            {
                entries.push(("port".to_string(), crate::cfprefs::wire::Value::Port(0)));
                let payload = crate::cfprefs::wire::encode_dictionary(&entries);
                crate::cfprefs::wire::build_mach_reply_with_port(
                    crate::cfprefs::XPC_MSG_ID_RESPONSE,
                    port_name,
                    &payload,
                )
            } else {
                if routine == crate::cfprefs::XPC_ROUTINE_LOOKUP_HANDLE {
                    // launchd's XPC lookup reply reports unknown services via
                    // an `"error"` key matching BOOTSTRAP_UNKNOWN_SERVICE.
                    // libxpc fetches it with a strict int64 type check, so an
                    // unsigned value is silently ignored and callers would
                    // treat the lookup as successful with a null port.
                    entries.push((
                        "error".to_string(),
                        crate::cfprefs::wire::Value::Int64(
                            crate::bootstrap::BOOTSTRAP_UNKNOWN_SERVICE as i64,
                        ),
                    ));
                }
                crate::cfprefs::wire::build_mach_reply(
                    crate::cfprefs::XPC_MSG_ID_RESPONSE,
                    &crate::cfprefs::wire::encode_dictionary(&entries),
                )
            };
            self.enqueue_synthetic_system_reply(h.local, reply);
            if matches!(
                remote_disp,
                MACH_MSG_TYPE_MOVE_SEND | MACH_MSG_TYPE_MOVE_SEND_ONCE
            ) {
                self.ports.consume_transfer(h.remote, remote_disp, None);
            }
            return Some(KERN_SUCCESS);
        }
        // libxpc's direct-MIG bootstrap_look_up2 variant uses routine id 439
        // (`reply = 539`) with the same name_t at offset 32 as bootstrap
        // look_up2, but returns a 56-byte complex reply (MOVE_SEND port
        // descriptor) with room for the caller's audit trailer.
        if h.id == 439 {
            if h.local == 0 || h.local == MACH_PORT_DEAD {
                return Some(MACH_SEND_INVALID_REPLY);
            }
            let mut name = String::new();
            if bytes.len() >= 32 {
                let slice = &bytes[32..(32 + crate::bootstrap::BOOTSTRAP_MAX_NAME_LEN).min(bytes.len())];
                let nul = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
                if nul > 0 {
                    name = String::from_utf8_lossy(&slice[..nul]).into_owned();
                }
            }
            let scope = self.bootstrap_scope();
            let request = BootstrapRequest {
                op: BootstrapOp::LookUp2,
                scope_uid: scope.uid,
                session_id: scope.session_id,
                name: name.clone(),
                gid: 0,
                caller_pid: self.pid,
                target_pid: 0,
                flags: 0,
            };
            let response = match self.bridge_bootstrap(request) {
                Some(response) => response,
                None => {
                    // Broker-less standalone runs still resolve the synthetic
                    // helper names locally.
                    if let Some(gid) = crate::window_services::service_gid_for_name(&name) {
                        crate::mach_bridge::BootstrapResponse {
                            status: crate::bootstrap::BOOTSTRAP_SUCCESS,
                            gid,
                            pid: 1,
                        }
                    } else {
                        crate::mach_bridge::BootstrapResponse {
                            status: crate::bootstrap::BOOTSTRAP_UNKNOWN_SERVICE,
                            gid: 0,
                            pid: 0,
                        }
                    }
                }
            };
            let reply = if response.status == crate::bootstrap::BOOTSTRAP_SUCCESS {
                match self.ports.allocate_send_right_for_gid(response.gid) {
                    Ok(port_name) => {
                        let mut reply = vec![0u8; 56];
                        reply[0..4].copy_from_slice(&0x8000_0012u32.to_le_bytes());
                        reply[4..8].copy_from_slice(&56u32.to_le_bytes());
                        reply[20..24].copy_from_slice(&539i32.to_le_bytes());
                        reply[24..28].copy_from_slice(&1u32.to_le_bytes());
                        reply[28..32].copy_from_slice(&port_name.to_le_bytes());
                        reply[36..40].copy_from_slice(&(17u32 << 16).to_le_bytes());
                        reply[40..48].copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
                        reply[48..52].copy_from_slice(&(self.pid as u32).to_le_bytes());
                        reply[52..56].copy_from_slice(&1u32.to_le_bytes());
                        reply
                    }
                    Err(_) => crate::notify::build_simple_reply(
                        439,
                        &(crate::bootstrap::BOOTSTRAP_UNKNOWN_SERVICE as u32).to_le_bytes(),
                    ),
                }
            } else {
                crate::notify::build_simple_reply(439, &(response.status as u32).to_le_bytes())
            };
            self.enqueue_synthetic_system_reply(h.local, reply);
            if matches!(
                remote_disp,
                MACH_MSG_TYPE_MOVE_SEND | MACH_MSG_TYPE_MOVE_SEND_ONCE
            ) {
                self.ports.consume_transfer(h.remote, remote_disp, None);
            }
            return Some(KERN_SUCCESS);
        }
        let (op, reply_id) = bootstrap_op_from_mig_id(h.id)?;
        if h.local == 0 || h.local == MACH_PORT_DEAD {
            return Some(MACH_SEND_INVALID_REPLY);
        }
        // Extract the service name from the MIG request body. Layout:
        // header(24), NDR(8), name_t(128) for the synthetic bootstrap server.
        let mut name = String::new();
        if bytes.len() >= 32 {
            let start = 32usize;
            let end = (start + crate::bootstrap::BOOTSTRAP_MAX_NAME_LEN).min(bytes.len());
            let slice = &bytes[start..end];
            let nul = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
            if nul > 0 {
                name = String::from_utf8_lossy(&slice[..nul]).into_owned();
            }
        }
        // Service port for register/check-in comes from the first inline port
        // descriptor, or is newly allocated for check-in.
        let mut checked_in_port: Option<u32> = None;
        let mut input_desc = None;
        if let Some(desc) = descriptors.iter().find(|d| {
            matches!(
                d.kind,
                crate::mach_bridge::MACH_MSG_DESC_PORT
                    | crate::mach_bridge::MACH_MSG_DESC_GUARDED_PORT
            )
        }) {
            input_desc = Some(*desc);
        }
        let scope_uid = self.uid;
        let pid = self.pid;
        let request = match op {
            BootstrapOp::Register => {
                let gid = match input_desc {
                    Some(desc) => match self.ports.validate_transfer(desc.name, desc.disposition) {
                        Ok(gid) => gid,
                        Err(_) => return Some(MACH_SEND_INVALID_RIGHT),
                    },
                    None => return Some(MACH_SEND_INVALID_RIGHT),
                };
                BootstrapRequest {
                    op,
                    scope_uid,
                    session_id: 0,
                    name,
                    gid,
                    caller_pid: pid,
                    target_pid: 0,
                    flags: 0,
                }
            }
            BootstrapOp::Unregister => BootstrapRequest {
                op,
                scope_uid,
                session_id: 0,
                name,
                gid: 0,
                caller_pid: pid,
                target_pid: 0,
                flags: 0,
            },
            BootstrapOp::LookUp | BootstrapOp::LookUp2 => BootstrapRequest {
                op,
                scope_uid,
                session_id: 0,
                name,
                gid: 0,
                caller_pid: pid,
                target_pid: 0,
                flags: 0,
            },
            BootstrapOp::CheckIn | BootstrapOp::CheckIn2 => {
                if let Some(desc) = input_desc {
                    let gid = match self.ports.validate_transfer(desc.name, desc.disposition) {
                        Ok(gid) => gid,
                        Err(_) => return Some(MACH_SEND_INVALID_RIGHT),
                    };
                    BootstrapRequest {
                        op,
                        scope_uid,
                        session_id: 0,
                        name,
                        gid,
                        caller_pid: pid,
                        target_pid: 0,
                        flags: 0,
                    }
                } else {
                    let port = self.ports.allocate();
                    let gid = self.ports.object_gid(port).unwrap_or(0);
                    checked_in_port = Some(port);
                    BootstrapRequest {
                        op,
                        scope_uid,
                        session_id: 0,
                        name,
                        gid,
                        caller_pid: pid,
                        target_pid: 0,
                        flags: 0,
                    }
                }
            }
            BootstrapOp::GetPpid => BootstrapRequest {
                op,
                scope_uid,
                session_id: 0,
                name,
                gid: 0,
                caller_pid: pid,
                target_pid: 0,
                flags: 0,
            },
        };
        let response = match self.bridge_bootstrap(request.clone()) {
            Some(response) => response,
            None => {
                if matches!(
                    op,
                    BootstrapOp::LookUp | BootstrapOp::LookUp2 | BootstrapOp::GetPpid
                ) && let Some(gid) =
                    crate::window_services::service_gid_for_name(&request.name)
                {
                    crate::mach_bridge::BootstrapResponse {
                        status: crate::bootstrap::BOOTSTRAP_SUCCESS,
                        gid,
                        pid: 1,
                    }
                } else {
                    crate::mach_bridge::BootstrapResponse {
                        status: crate::bootstrap::BOOTSTRAP_UNKNOWN_SERVICE,
                        gid: 0,
                        pid: 0,
                    }
                }
            }
        };
        // Build the reply body.
        let mut reply = Vec::new();
        let status = response.status as u32;
        let with_port = (matches!(
            op,
            BootstrapOp::LookUp
                | BootstrapOp::LookUp2
                | BootstrapOp::CheckIn
                | BootstrapOp::CheckIn2
        )) && status == crate::bootstrap::BOOTSTRAP_SUCCESS as u32;
        if with_port {
            let port_name = if let Some(port) = checked_in_port {
                port
            } else if matches!(op, BootstrapOp::CheckIn | BootstrapOp::CheckIn2) {
                self.ports
                    .ensure_receive_for_gid(response.gid, crate::ports::PortKind::Generic)
            } else {
                match self.ports.allocate_send_right_for_gid(response.gid) {
                    Ok(name) => name,
                    Err(_) => {
                        // Service disappeared between lookup and reply.
                        reply.extend_from_slice(&0x12u32.to_le_bytes());
                        reply.extend_from_slice(&36u32.to_le_bytes());
                        reply.extend_from_slice(&0u32.to_le_bytes());
                        reply.extend_from_slice(&h.local.to_le_bytes());
                        reply.extend_from_slice(&0u32.to_le_bytes());
                        reply.extend_from_slice(&(reply_id as u32).to_le_bytes());
                        reply.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
                        reply.extend_from_slice(
                            &(crate::bootstrap::BOOTSTRAP_UNKNOWN_SERVICE as u32).to_le_bytes(),
                        );
                        self.enqueue_synthetic_reply(h.local, reply);
                        return Some(KERN_SUCCESS);
                    }
                }
            };
            let disposition = if matches!(op, BootstrapOp::CheckIn | BootstrapOp::CheckIn2) {
                MACH_MSG_TYPE_MOVE_RECEIVE
            } else {
                MACH_MSG_TYPE_MOVE_SEND
            };
            let size = 40u32;
            reply.extend_from_slice(&0x8000_0012u32.to_le_bytes());
            reply.extend_from_slice(&size.to_le_bytes());
            reply.extend_from_slice(&0u32.to_le_bytes());
            reply.extend_from_slice(&h.local.to_le_bytes());
            reply.extend_from_slice(&0u32.to_le_bytes());
            reply.extend_from_slice(&(reply_id as u32).to_le_bytes());
            reply.extend_from_slice(&1u32.to_le_bytes()); // desc count
            reply.extend_from_slice(&port_name.to_le_bytes());
            reply.extend_from_slice(&0u32.to_le_bytes());
            reply.extend_from_slice(&(disposition << 16).to_le_bytes());
        } else {
            let size = 36u32;
            reply.extend_from_slice(&0x12u32.to_le_bytes());
            reply.extend_from_slice(&size.to_le_bytes());
            reply.extend_from_slice(&0u32.to_le_bytes());
            reply.extend_from_slice(&h.local.to_le_bytes());
            reply.extend_from_slice(&0u32.to_le_bytes());
            reply.extend_from_slice(&(reply_id as u32).to_le_bytes());
            reply.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
            reply.extend_from_slice(&status.to_le_bytes());
        }
        self.enqueue_synthetic_reply(h.local, reply);
        if matches!(op, BootstrapOp::CheckIn | BootstrapOp::CheckIn2)
            && response.status == crate::bootstrap::BOOTSTRAP_SUCCESS
            && let Some(port) = checked_in_port
        {
            self.ports.pin_service_receive(port);
        }
        // Consume sender-honored input rights after success.
        if let Some(desc) = input_desc
            && response.status == crate::bootstrap::BOOTSTRAP_SUCCESS
        {
            self.ports
                .consume_transfer(desc.name, desc.disposition, None);
        }
        // Consume a remote send / send-once destination disposition.
        if matches!(
            remote_disp,
            MACH_MSG_TYPE_MOVE_SEND | MACH_MSG_TYPE_MOVE_SEND_ONCE
        ) {
            self.ports.consume_transfer(h.remote, remote_disp, None);
        }
        if reply_id != 0 {
            // reply disposition for the request's local reply port
            if local_disp != MACH_MSG_TYPE_MAKE_SEND_ONCE && local_disp != 0 {
                self.ports.consume_transfer(h.local, local_disp, None);
            }
        }
        Some(KERN_SUCCESS)
    }

    fn enqueue_synthetic_reply(&mut self, reply_port: u32, bytes: Vec<u8>) {
        let Ok(sources) = self.ports.receive_sources(reply_port) else {
            return;
        };
        if let Some(first) = sources.first() {
            let metadata = crate::mach_bridge::MessageMetadata {
                audit_token: self.current_audit_token(),
                ..Default::default()
            };
            let _ = self
                .ports
                .enqueue_object_message_with_metadata(*first, bytes, metadata);
        }
    }

    /// Enqueues a synthetic reply attributed to the system launchd identity
    /// (audit token euid 0, pid 1), as privileged bootstrap lookups require.
    pub(crate) fn enqueue_synthetic_system_reply(&mut self, reply_port: u32, bytes: Vec<u8>) {
        let Ok(sources) = self.ports.receive_sources(reply_port) else {
            return;
        };
        if let Some(first) = sources.first() {
            self.ports.enqueue_object_message_with_audit(
                *first,
                bytes,
                Some([0, 0, 0, 0, 0, 1, 0, 1]),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn receive_message(
        &mut self,
        rcv_name: u32,
        rcv_ptr: u64,
        rcv_size: u32,
        options: u64,
        timeout: u32,
        pending_signal: bool,
        allow_block: bool,
    ) -> u64 {
        if rcv_name == MACH_PORT_NULL || !self.ports.is_valid(rcv_name) {
            return MACH_RCV_INVALID_NAME;
        }
        let sources = match self.ports.receive_sources(rcv_name) {
            Ok(sources) => sources,
            Err(kr) => return kr,
        };
        let mut found = None;
        for object_id in sources {
            if let Some(message) = self.ports.dequeue_object(object_id) {
                found = Some(message);
                break;
            }
        }
        let Some(message) = found else {
            if self.ports.receive_dead(rcv_name) {
                return MACH_RCV_PORT_DIED;
            }
            // A zero timeout expires immediately, before signals are checked
            // (matching ipc_mqueue_receive).
            if options & MACH_RCV_TIMEOUT != 0 && timeout == 0 {
                return MACH_RCV_TIMED_OUT;
            }
            if options & MACH_RCV_INTERRUPT != 0 && pending_signal {
                return MACH_RCV_INTERRUPTED;
            }
            if allow_block && self.blocking_enabled {
                let deadline_ns = if options & MACH_RCV_TIMEOUT != 0 {
                    let delta = u64::from(timeout).saturating_mul(1_000_000);
                    Some(self.wait_deadline_after_ns(delta))
                } else {
                    None
                };
                let ctx = MachMsgWaitCtx {
                    rcv_name,
                    rcv_ptr,
                    rcv_size,
                    options,
                    abortable: options & MACH_RCV_INTERRUPT != 0,
                };
                if self.request_block(
                    WaitKind::MachMsg { rcv_name },
                    deadline_ns,
                    WaitContext::MachMsg(ctx),
                ) {
                    return MACH_RCV_IN_PROGRESS;
                }
            }
            // Historical non-blocking statuses.
            if options & MACH_RCV_INTERRUPT != 0 && pending_signal {
                return MACH_RCV_INTERRUPTED;
            }
            // A special reply port is per-thread and transient. Returning a
            // permanent timeout for an unbounded receive on one makes
            // libdispatch's Mach receive path treat it as an unexpected
            // error (and deliberately trap). Report the reply port as gone
            // instead, which clients already handle as a failed operation.
            if !self.blocking_enabled
                && options & MACH_RCV_TIMEOUT == 0
                && self.ports.kind(rcv_name) == Some(crate::ports::PortKind::SpecialReplyPort)
            {
                return MACH_RCV_PORT_DIED;
            }
            return MACH_RCV_TIMED_OUT;
        };
        match self.copyout_received_message(message, rcv_name, rcv_ptr, rcv_size, options) {
            Ok(_) => MACH_MSG_SUCCESS,
            Err(kr) => kr,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn copyout_received_message(
        &mut self,
        message: crate::ports::DequeuedMessage,
        rcv_name: u32,
        rcv_ptr: u64,
        rcv_size: u32,
        options: u64,
    ) -> Result<(u32, u32), u64> {
        let msg_size = message.bytes.len();
        if msg_size < 24 {
            return Err(MACH_RCV_HEADER_ERROR);
        }
        if msg_size > rcv_size as usize {
            if options & MACH_RCV_LARGE != 0 {
                self.ports.requeue_message(message);
                // XNU patches the required size into msgh_size (and with
                // MACH_RCV_LARGE_IDENTITY the receiver name into
                // msgh_local_port) before returning MACH_RCV_TOO_LARGE.
                if rcv_ptr != 0
                    && rcv_size >= 8
                    && !self.memory.write_u32(rcv_ptr + 4, msg_size as u32)
                {
                    return Err(MACH_RCV_INVALID_DATA);
                }
                if options & MACH_RCV_LARGE_IDENTITY != 0
                    && rcv_ptr != 0
                    && rcv_size >= 16
                    && !self.memory.write_u32(rcv_ptr + 12, rcv_name)
                {
                    return Err(MACH_RCV_INVALID_DATA);
                }
            }
            return Err(MACH_RCV_TOO_LARGE);
        }
        if rcv_ptr == 0 || !self.memory.is_mapped(rcv_ptr, msg_size) {
            self.ports.requeue_message(message);
            return Err(MACH_RCV_INVALID_DATA);
        }
        let Some(original_hdr) = MachMsgHeader::parse(&message.bytes[..24]) else {
            return Err(MACH_RCV_HEADER_ERROR);
        };

        // Validate descriptor offsets before doing any side effects.
        for blob in &message.metadata.ool_memory {
            if blob.offset as usize + 16 > msg_size {
                return Err(MACH_RCV_BODY_ERROR);
            }
        }
        for arr in &message.metadata.ool_ports {
            if arr.offset as usize + 16 > msg_size {
                return Err(MACH_RCV_BODY_ERROR);
            }
        }

        // Allocate receiver-side guest memory for every OOL payload before
        // materializing rights or mutating the message.
        let mut allocated: Vec<(u64, usize)> = Vec::new();
        let mut mem_addrs: Vec<Option<u64>> = Vec::with_capacity(message.metadata.ool_memory.len());
        let mut port_addrs: Vec<Option<u64>> = Vec::with_capacity(message.metadata.ool_ports.len());
        let mut alloc_failed = false;
        for blob in &message.metadata.ool_memory {
            if let Some(shared) = blob.shared {
                let Ok(requested_len) = usize::try_from(shared.size) else {
                    alloc_failed = true;
                    break;
                };
                let Some(alloc_size) = ool_alloc_size(requested_len) else {
                    alloc_failed = true;
                    break;
                };
                if alloc_size == 0 {
                    mem_addrs.push(None);
                    continue;
                }
                let Ok(section) = self.open_shared_object(shared.object_id, shared.backing_size)
                else {
                    alloc_failed = true;
                    break;
                };
                match self.memory.map_shared_object_anywhere(
                    alloc_size,
                    GUEST_PAGE_SIZE,
                    section.handle(),
                    shared.offset,
                    shared.backing_size,
                    shared.object_id,
                ) {
                    Ok(addr) => {
                        let permission = shared.permission & 7;
                        if permission != (VM_PROT_READ | VM_PROT_WRITE)
                            && self.memory.protect(addr, alloc_size, permission).is_err()
                        {
                            let _ = self.memory.unmap(addr, alloc_size);
                            alloc_failed = true;
                            break;
                        }
                        allocated.push((addr, alloc_size));
                        mem_addrs.push(Some(addr));
                    }
                    Err(_) => {
                        alloc_failed = true;
                        break;
                    }
                }
                continue;
            }
            let Some(alloc_size) = ool_alloc_size(blob.bytes.len()) else {
                alloc_failed = true;
                break;
            };
            if alloc_size == 0 {
                mem_addrs.push(None);
                continue;
            }
            match self.memory.map_anon(alloc_size, 0) {
                Ok(addr) => {
                    if !blob.bytes.is_empty() && !self.memory.write_bytes(addr, &blob.bytes) {
                        let _ = self.memory.unmap(addr, alloc_size);
                        alloc_failed = true;
                        break;
                    }
                    allocated.push((addr, alloc_size));
                    mem_addrs.push(Some(addr));
                }
                Err(_) => {
                    alloc_failed = true;
                    break;
                }
            }
        }
        if !alloc_failed {
            for arr in &message.metadata.ool_ports {
                let Some(len) = arr.entries.len().checked_mul(4) else {
                    alloc_failed = true;
                    break;
                };
                let Some(alloc_size) = ool_alloc_size(len) else {
                    alloc_failed = true;
                    break;
                };
                if alloc_size == 0 {
                    port_addrs.push(None);
                    continue;
                }
                match self.memory.map_anon(alloc_size, 0) {
                    Ok(addr) => {
                        allocated.push((addr, alloc_size));
                        port_addrs.push(Some(addr));
                    }
                    Err(_) => {
                        alloc_failed = true;
                        break;
                    }
                }
            }
        }
        if alloc_failed {
            for (addr, size) in allocated {
                let _ = self.memory.unmap(addr, size);
            }
            self.ports.requeue_message(message);
            return Err(MACH_RCV_BODY_ERROR);
        }

        let crate::ports::DequeuedMessage {
            bytes: mut out,
            seqno,
            object_id,
            metadata,
        } = message;
        // XNU ipc_object_copyin_type() converts sender dispositions into the
        // receiver-side types that are reflected back in the header bits.
        let dest_disp = copyin_type(msg_bits_remote(original_hdr.bits));
        let reply_disp = copyin_type(msg_bits_local(original_hdr.bits));
        let other = original_hdr.bits & !MACH_MSGH_BITS_PORTS_MASK;
        let sender_reply_disp = msg_bits_local(original_hdr.bits);

        // Reply port right: materialize the sender's reply name as a fresh
        // right in this task's namespace rather than reusing the raw name.
        let mut reply_name = original_hdr.local;
        if let Some((target, disposition)) = metadata.reply {
            reply_name = self
                .ports
                .materialize_port_ref(target, disposition)
                .unwrap_or(MACH_PORT_DEAD);
            out[12..16].copy_from_slice(&reply_name.to_le_bytes());
        } else if original_hdr.local != 0
            && original_hdr.local != MACH_PORT_DEAD
            && sender_reply_disp != 0
            && let Some(object_id) = self.ports.object_id_for_name(original_hdr.local)
        {
            reply_name = self
                .ports
                .materialize_port_ref(OolPortRef::Local(object_id), sender_reply_disp)
                .unwrap_or(MACH_PORT_DEAD);
            out[12..16].copy_from_slice(&reply_name.to_le_bytes());
        }
        let voucher_name = if options & MACH_RCV_VOUCHER != 0 {
            if let Some(target) = metadata.voucher {
                let disposition = MACH_MSG_TYPE_MOVE_SEND;
                match target {
                    OolPortRef::Gid(gid) => self
                        .ports
                        .materialize_voucher_for_gid(gid, disposition)
                        .unwrap_or(MACH_PORT_DEAD),
                    other => self
                        .ports
                        .materialize_port_ref(other, disposition)
                        .unwrap_or(MACH_PORT_DEAD),
                }
            } else if original_hdr.voucher != 0
                && original_hdr.voucher != MACH_PORT_DEAD
            {
                self.materialize_voucher_right(original_hdr.voucher)
            } else {
                0
            }
        } else {
            0
        };
        let voucher_disp = if voucher_name != 0 {
            MACH_MSG_TYPE_MOVE_SEND
        } else {
            0
        };

        // Inline port / guarded-port descriptors.
        for desc in &metadata.descriptors {
            let name = self
                .ports
                .materialize_port_ref(desc.target, desc.disposition)
                .unwrap_or(MACH_PORT_DEAD);
            let name_off = desc.offset as usize;
            let disp_off = desc.descriptor_offset as usize + 10;
            if name_off + 4 <= out.len() {
                out[name_off..name_off + 4].copy_from_slice(&name.to_le_bytes());
            }
            if disp_off < out.len() {
                out[disp_off] = copyin_type(desc.disposition) as u8;
            }
        }

        // Out-of-line memory descriptors: rewrite to receiver mappings.
        for (blob, addr) in metadata.ool_memory.iter().zip(mem_addrs.iter()) {
            let off = blob.offset as usize;
            let mapped = addr.unwrap_or(0);
            let blob_len = blob
                .shared
                .map_or(blob.bytes.len(), |shared| shared.size as usize);
            let deallocate = if blob.shared.is_some() {
                1
            } else {
                u8::from(blob.copy == MACH_MSG_VIRTUAL_COPY as u8)
            };
            out[off..off + 8].copy_from_slice(&mapped.to_le_bytes());
            out[off + 8] = deallocate;
            out[off + 9] = blob.copy;
            out[off + 10] = 0;
            out[off + 11] = blob.kind;
            out[off + 12..off + 16].copy_from_slice(&(blob_len as u32).to_le_bytes());
        }

        // Out-of-line port arrays: materialize rights and write names into
        // receiver guest memory.
        for (arr, addr) in metadata.ool_ports.iter().zip(port_addrs.iter()) {
            let off = arr.offset as usize;
            let count = arr.entries.len();
            let mut raw = Vec::with_capacity(count * 4);
            for entry in &arr.entries {
                let name = self
                    .ports
                    .materialize_port_ref(*entry, arr.disposition)
                    .unwrap_or(MACH_PORT_DEAD);
                raw.extend_from_slice(&name.to_le_bytes());
            }
            let mapped = addr.unwrap_or(0);
            if let Some(mapped) = addr
                && !raw.is_empty()
            {
                let _ = self.memory.write_bytes(*mapped, &raw);
            }
            out[off..off + 8].copy_from_slice(&mapped.to_le_bytes());
            out[off + 8] = 1; // deallocate
            out[off + 9] = MACH_MSG_VIRTUAL_COPY as u8;
            out[off + 10] = copyin_type(arr.disposition) as u8;
            out[off + 11] = crate::mach_bridge::MACH_MSG_DESC_OOL_PORTS as u8;
            out[off + 12..off + 16].copy_from_slice(&(count as u32).to_le_bytes());
        }

        // Copyout swaps the two port fields: the receiver gets the reply port
        // in msgh_remote_port and the destination send right in
        // msgh_local_port, exactly like XNU's ipc_kmsg_copyout_header().
        let dest_name = self
            .ports
            .receive_name_for_object(object_id)
            .or_else(|| (original_hdr.remote != 0).then_some(original_hdr.remote))
            .unwrap_or(rcv_name);
        let received = MachMsgHeader {
            bits: other | reply_disp | (dest_disp << 8) | (voucher_disp << 16),
            size: msg_size as u32,
            remote: reply_name,
            local: dest_name,
            voucher: voucher_name,
            id: original_hdr.id,
        };
        out[..24].copy_from_slice(&received.encode());
        if !self.memory.write_bytes(rcv_ptr, &out) {
            for (addr, size) in allocated {
                let _ = self.memory.unmap(addr, size);
            }
            return Err(MACH_RCV_INVALID_DATA);
        }

        // Append the requested format-0 trailer (best effort when the receive
        // buffer cannot hold the whole requested trailer).
        let trailer_size = requested_trailer_size(options);
        let remaining = (rcv_size as usize).saturating_sub(msg_size);
        let mut trailer_written = 0usize;
        if trailer_size > 0 && remaining > 0 {
            let mut trailer = vec![0u8; trailer_size];
            trailer[0..4].copy_from_slice(&MACH_MSG_TRAILER_FORMAT_0.to_le_bytes());
            trailer[4..8].copy_from_slice(&(trailer_size as u32).to_le_bytes());
            let elements = ((options >> 24) & 0xf) as u32;
            if elements >= MACH_RCV_TRAILER_SEQNO && trailer_size >= 12 {
                trailer[8..12].copy_from_slice(&seqno.to_le_bytes());
            }
            if elements >= MACH_RCV_TRAILER_SENDER && trailer_size >= 20 {
                trailer[12..16].copy_from_slice(&metadata.security_token[0].to_le_bytes());
                trailer[16..20].copy_from_slice(&metadata.security_token[1].to_le_bytes());
            }
            if elements >= MACH_RCV_TRAILER_AUDIT && trailer_size >= 52 {
                for (i, value) in metadata.audit_token.iter().enumerate() {
                    let off = 20 + i * 4;
                    trailer[off..off + 4].copy_from_slice(&value.to_le_bytes());
                }
            }
            if elements >= MACH_RCV_TRAILER_CTX && trailer_size >= 60 {
                let context = self.ports.object_context_by_id(object_id).unwrap_or(0);
                trailer[52..60].copy_from_slice(&context.to_le_bytes());
            }
            // msgh_ad and msg_labels_t sender (elements >= AV/LABELS) stay
            // zero as no MAC labels are attached in the sandbox.
            let copy_len = trailer_size.min(remaining);
            trailer_written = copy_len;
            let _ = self
                .memory
                .write_bytes(rcv_ptr + msg_size as u64, &trailer[..copy_len]);
        }
        Ok((msg_size as u32, (msg_size + trailer_written) as u32))
    }

    /// Resumes a blocking Mach receive after its wait became ready.
    pub(crate) fn resume_mach_msg_wait(
        &mut self,
        ctx: &MachMsgWaitCtx,
        wake: WaitWake,
        state: &mut GuestState,
    ) {
        let kr = match wake {
            WaitWake::Timeout => MACH_RCV_TIMED_OUT,
            WaitWake::Interrupted | WaitWake::Terminated => MACH_RCV_INTERRUPTED,
            WaitWake::Woken => {
                let pending_signal = self.signals.pending & !self.signals.mask != 0;
                self.receive_message(
                    ctx.rcv_name,
                    ctx.rcv_ptr,
                    ctx.rcv_size,
                    ctx.options,
                    0,
                    pending_signal,
                    false,
                )
            }
        };
        return_mach(state, kr);
    }

    /// Dispatches a kobject MIG request to the synthetic kernel services.
    /// Returns `None` when the id is not one of the known routines so the
    /// caller can queue/report it (the legacy stub path used to do this).
    fn handle_kobject_mig(
        &mut self,
        msg_id: i32,
        remote: u32,
        data: u64,
        send_size: u32,
        rcv_size: u32,
        state: &mut GuestState,
    ) -> Option<u64> {
        if self.trace && trace_detail_enabled() {
            let len = (send_size as usize).min(128);
            let bytes = self.memory.read_bytes(data, len).unwrap_or_default();
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            trace_detail(format_args!(
                "mig id={msg_id} remote={remote:#x} send_size={send_size} rcv_size={rcv_size} bytes={hex}"
            ));
        }
        if (IOKIT_MIG_FIRST..=IOKIT_MIG_LAST).contains(&(msg_id as u32))
            && self.complete_iokit_mig(data, send_size, rcv_size)
        {
            return Some(KERN_SUCCESS);
        }
        if let Some(kr) =
            crate::thread_mig::dispatch(self, msg_id, remote, data, send_size, rcv_size)
        {
            return Some(kr);
        }
        let known = {
            match msg_id {
                200 => self.complete_host_info(data, send_size, rcv_size),
                201 => self.complete_host_statistics(data, send_size, rcv_size, false),
                202 => self.complete_host_statistics(data, send_size, rcv_size, true),
                205 => self.complete_host_get_io_main(data, send_size, rcv_size),
                206 => self.complete_host_get_clock_service(data, send_size, rcv_size),
                217 => self.complete_host_request_notification(data, send_size, rcv_size),
                225 => self.complete_host_set_atm_diagnostic_flag(data, send_size, rcv_size),
                408 => self.complete_host_get_clock_control(data, send_size, rcv_size),
                1000 => self.complete_clock_get_time(remote, data, send_size, rcv_size),
                1001 => self.complete_clock_get_attributes(remote, data, send_size, rcv_size),
                1002 => {
                    self.complete_clock_error(data, send_size, rcv_size, 1002, KERN_NOT_SUPPORTED)
                }
                1200 => self.complete_clock_set_time(remote, data, send_size, rcv_size),
                1201 => {
                    self.complete_clock_error(data, send_size, rcv_size, 1201, KERN_NOT_SUPPORTED)
                }
                3403 => self.complete_task_ports_register(data, send_size, rcv_size),
                3404 => self.complete_task_ports_lookup(data, send_size, rcv_size),
                3418 => self.complete_semaphore_create(data, send_size, rcv_size),
                3419 => self.complete_semaphore_destroy(data, send_size, rcv_size),
                3420 => self.complete_task_policy_set(data, send_size, rcv_size),
                3409 => self.complete_task_get_special_port(data, send_size, rcv_size),
                3405 => match self.complete_task_info_appcompat(data, send_size, rcv_size) {
                    Some(ok) => ok,
                    None => self.complete_task_info(data, send_size, rcv_size),
                },
                3218 => self.complete_mach_port_set_attributes(data, send_size, rcv_size),
                3410 => self.complete_task_set_special_port(data, send_size, rcv_size),
                3413 => self.complete_exception_ports_set(data, send_size, rcv_size, false),
                3613 => self.complete_exception_ports_set(data, send_size, rcv_size, true),
                414 => self.complete_simple_success_reply(data, rcv_size, 414),
                412 => self.complete_host_get_special_port(data, send_size, rcv_size),
                413 => self.complete_host_set_special_port(data, send_size, rcv_size),
                425 => self.complete_host_kext_request(data, send_size, rcv_size),
                415 => {
                    self.complete_host_get_exception_ports(data, send_size, rcv_size)
                }
                222 => self.complete_host_create_mach_voucher(data, send_size, rcv_size),
                4811 => self.complete_mach_vm_map(data, send_size, rcv_size),
                4817 => self.complete_mach_make_memory_entry_64(data, send_size, rcv_size),
                4822 => {
                    self.complete_mach_vm_deferred_reclamation_allocate(data, send_size, rcv_size)
                }
                8000 | 8001 => self.complete_simple_success_reply(data, rcv_size, msg_id),
                3215 => {
                    self.complete_mach_port_extract_right(remote, data, send_size, rcv_size)
                }
                3216 => self.complete_mach_port_set_seqno(data, send_size, rcv_size),
                3228 => {
                    self.complete_mach_port_get_context(remote, data, send_size, rcv_size)
                }
                3229 => {
                    self.complete_mach_port_set_context(remote, data, send_size, rcv_size)
                }
                _ => {
                    // Unknown MIG routine: answer with a generic MIG error
                    // reply (MIG_BAD_ID) so the caller does not stall.
                    if data == 0 || rcv_size < 36 || !self.memory.is_mapped(data, 36) {
                        let detail = format!(
                            "id={msg_id} data={data:#x} send_size={send_size} rcv_size={rcv_size}"
                        );
                        self.note_unimplemented(
                            TrapKind::Mach,
                            MACH_MSG2_TRAP as i64,
                            format!("kobject_mig#{msg_id}"),
                            state,
                            Some(detail),
                        );
                        return Some(MACH_SEND_INVALID_MEMORY);
                    }
                    let ndr = self
                        .memory
                        .read_bytes(data + 24, 8)
                        .map(|b| {
                            let mut out = [0u8; 8];
                            out.copy_from_slice(b);
                            out
                        })
                        .unwrap_or([0, 0, 0, 0, 1, 0, 0, 0]);
                    let mut reply = [0u8; 36];
                    reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
                    reply[4..8].copy_from_slice(&36u32.to_le_bytes());
                    reply[20..24].copy_from_slice(&(msg_id.wrapping_add(100)).to_le_bytes());
                    reply[24..32].copy_from_slice(&ndr);
                    reply[32..36].copy_from_slice(&MIG_BAD_ID.to_le_bytes());
                    let _ = self.memory.write_bytes(data, &reply);
                    let detail = format!(
                        "id={msg_id} data={data:#x} send_size={send_size} rcv_size={rcv_size}"
                    );
                    self.note_unimplemented(
                        TrapKind::Mach,
                        MACH_MSG2_TRAP as i64,
                        format!("kobject_mig#{msg_id}"),
                        state,
                        Some(detail),
                    );
                    return Some(MACH_MSG_SUCCESS);
                }
            }
        };
        if known {
            return Some(KERN_SUCCESS);
        }
        // A known routine whose request did not have the expected shape must
        // still receive a clean MIG error reply rather than crashing or
        // leaving the client blocked.
        if data != 0 && rcv_size >= 36 && self.memory.is_mapped(data, 36) {
            let ndr = self
                .memory
                .read_bytes(data + 24, 8)
                .map(|b| {
                    let mut out = [0u8; 8];
                    out.copy_from_slice(b);
                    out
                })
                .unwrap_or([0, 0, 0, 0, 1, 0, 0, 0]);
            let mut reply = [0u8; 36];
            reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
            reply[4..8].copy_from_slice(&36u32.to_le_bytes());
            reply[20..24].copy_from_slice(&(msg_id.wrapping_add(100)).to_le_bytes());
            reply[24..32].copy_from_slice(&ndr);
            reply[32..36].copy_from_slice(&MIG_BAD_ARGUMENTS.to_le_bytes());
            let _ = self.memory.write_bytes(data, &reply);
            return Some(MACH_MSG_SUCCESS);
        }
        Some(if data == 0 {
            KERN_FAILURE
        } else {
            MACH_SEND_INVALID_MEMORY
        })
    }

    // -- host / clock kobject MIG services -----------------------------------

    fn mig_simple_reply(
        &mut self,
        data: u64,
        rcv_size: u32,
        request_id: i32,
        retcode: u64,
    ) -> bool {
        if data == 0 || rcv_size < 36 || !self.memory.is_mapped(data, 36) {
            return false;
        }
        let ndr = self
            .memory
            .read_bytes(data + 24, 8)
            .map(|b| {
                let mut out = [0u8; 8];
                out.copy_from_slice(b);
                out
            })
            .unwrap_or([0, 0, 0, 0, 1, 0, 0, 0]);
        let mut reply = [0u8; 36];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&36u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(request_id.wrapping_add(100)).to_le_bytes());
        reply[24..32].copy_from_slice(&ndr);
        reply[32..36].copy_from_slice(&(retcode as u32).to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    fn mig_port_reply(&mut self, data: u64, rcv_size: u32, request_id: i32, port: u32) -> bool {
        if data == 0 || rcv_size < 40 || !self.memory.is_mapped(data, 40) {
            return false;
        }
        let mut reply = [0u8; 40];
        reply[0..4].copy_from_slice(&0x8000_0012u32.to_le_bytes());
        reply[4..8].copy_from_slice(&40u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(request_id.wrapping_add(100)).to_le_bytes());
        reply[24..28].copy_from_slice(&1u32.to_le_bytes());
        reply[28..32].copy_from_slice(&port.to_le_bytes());
        reply[36..40].copy_from_slice(&(17u32 << 16).to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// Id 205: `host_get_io_main(host, out io_main)`.
    fn complete_host_get_io_main(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 24 || rcv_size < 40 {
            return false;
        }
        let port = match self.io_main_port {
            Some(port) => port,
            None => {
                let port = self.ports.allocate_send_right(PortKind::Generic);
                self.io_main_port = Some(port);
                port
            }
        };
        if self.trace && trace_detail_enabled() {
            trace_detail(format_args!("host_get_io_main -> port {port:#x}"));
        }
        self.mig_port_reply(data, rcv_size, 205, port)
    }

    /// Id 225: `host_set_atm_diagnostic_flag(host, flag)`.
    fn complete_host_set_atm_diagnostic_flag(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0 || send_size < 36 || rcv_size < 36 {
            return false;
        }
        let Some(bytes) = self.memory.read_bytes(data + 32, 4) else {
            return false;
        };
        self.atm_diagnostic_flag = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        self.mig_simple_reply(data, rcv_size, 225, KERN_SUCCESS)
    }

    /// Id 413: `host_set_special_port(host_priv, which, port)` — complex
    /// request (port descriptor, NDR, which) and simple success reply.
    fn complete_host_set_special_port(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 52 || rcv_size < 36 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 52) else {
            return false;
        };
        let port_name = u32::from_le_bytes([req[28], req[29], req[30], req[31]]);
        let which = i32::from_le_bytes([req[48], req[49], req[50], req[51]]);
        if port_name != MACH_PORT_NULL && !self.ports.is_valid(port_name) {
            return false;
        }
        if port_name == MACH_PORT_NULL {
            self.special_ports.remove(&(which as u32));
        } else {
            self.special_ports.insert(which as u32, port_name);
        }
        let mut ndr = [0u8; 8];
        ndr.copy_from_slice(&req[40..48]);
        let mut reply = [0u8; 36];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&36u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(413 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&ndr);
        // RetCode already zero (KERN_SUCCESS).
        self.memory.write_bytes(data, &reply)
    }

    /// Id 408: `host_get_clock_control(host_priv, clock_id, out ctrl)`.
    fn complete_host_get_clock_control(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0 || send_size < 36 || rcv_size < 40 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data + 32, 4) else {
            return false;
        };
        let clock_id = i32::from_le_bytes([req[0], req[1], req[2], req[3]]);
        if !(0..=1).contains(&clock_id) {
            return self.mig_simple_reply(data, rcv_size, 408, KERN_INVALID_ARGUMENT);
        }
        let port = self.ports.allocate_send_right(PortKind::Clock);
        self.ports.set_object_context(port, clock_id as u64);
        self.mig_port_reply(data, rcv_size, 408, port)
    }

    fn clock_service_id(&self, remote: u32) -> Option<u64> {
        if self.ports.kind(remote) == Some(PortKind::Clock) {
            self.ports.object_context(remote).or(Some(0))
        } else {
            None
        }
    }

    /// Id 1000: `clock_get_time(clock_serv, out mach_timespec_t)`.
    fn complete_clock_get_time(
        &mut self,
        remote: u32,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0 || send_size < 24 || rcv_size < 44 {
            return false;
        }
        let Some(clock_id) = self.clock_service_id(remote) else {
            return self.mig_simple_reply(data, rcv_size, 1000, KERN_INVALID_ARGUMENT);
        };
        // Real kobject MIG calls (launchd's libsyscall) may omit the NDR
        // record from the fast-path request (send_size == 24); the reply
        // still carries the canonical little-endian NDR record.
        let ndr = [0u8, 0, 0, 0, 1, 0, 0, 0];
        let total_ns = match clock_id {
            0 => self.absolute_time_ns(),
            1 => self.wall_time().as_nanos().min(u64::MAX as u128) as u64,
            _ => {
                return self.mig_simple_reply(data, rcv_size, 1000, KERN_INVALID_ARGUMENT);
            }
        };
        let sec = (total_ns / 1_000_000_000) as u32;
        let nsec = (total_ns % 1_000_000_000) as i32;
        let mut reply = [0u8; 44];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&44u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(1000 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&ndr);
        // RetCode at 32..36 is KERN_SUCCESS.
        reply[36..40].copy_from_slice(&sec.to_le_bytes());
        reply[40..44].copy_from_slice(&nsec.to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// Id 1001: `clock_get_attributes(clock_serv, flavor, out attr, count)`.
    fn complete_clock_get_attributes(
        &mut self,
        remote: u32,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0 || send_size < 40 || rcv_size < 44 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data + 32, 8) else {
            return false;
        };
        let flavor = i32::from_le_bytes([req[0], req[1], req[2], req[3]]);
        let count = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
        let Some(clock_id) = self.clock_service_id(remote) else {
            return self.mig_simple_reply(data, rcv_size, 1001, KERN_INVALID_ARGUMENT);
        };
        let ndr = self
            .memory
            .read_bytes(data + 24, 8)
            .map(|b| {
                let mut out = [0u8; 8];
                out.copy_from_slice(b);
                out
            })
            .unwrap_or([0, 0, 0, 0, 1, 0, 0, 0]);
        let mut reply = [0u8; 44];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&44u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(1001 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&ndr);
        let (retcode, out_count, attr) = if count != 1 {
            (KERN_FAILURE, 1u32, 0i32)
        } else {
            match flavor {
                1 => (KERN_SUCCESS, 1, 10_000_000i32), // NSEC_PER_SEC / 100
                3..=5 => {
                    if clock_id == 0 {
                        (KERN_SUCCESS, 1, 10_000_000i32)
                    } else {
                        (KERN_SUCCESS, 1, 0i32)
                    }
                }
                _ => (KERN_INVALID_VALUE, 1, 0i32),
            }
        };
        reply[32..36].copy_from_slice(&(retcode as u32).to_le_bytes());
        reply[36..40].copy_from_slice(&out_count.to_le_bytes());
        reply[40..44].copy_from_slice(&attr.to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// Id 1200: `clock_set_time(clock_ctrl, new_time)`.
    fn complete_clock_set_time(
        &mut self,
        remote: u32,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0 || send_size < 40 || rcv_size < 36 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data + 32, 8) else {
            return false;
        };
        let nsec = i32::from_le_bytes([req[4], req[5], req[6], req[7]]);
        if self.clock_service_id(remote).is_none() {
            return self.mig_simple_reply(data, rcv_size, 1200, KERN_INVALID_ARGUMENT);
        }
        if !(0..1_000_000_000).contains(&nsec) {
            return self.mig_simple_reply(data, rcv_size, 1200, KERN_INVALID_VALUE);
        }
        // The sandbox keeps its monotonic base fixed; acknowledging the set
        // avoids caller retry loops while preserving monotonic time.
        self.mig_simple_reply(data, rcv_size, 1200, KERN_SUCCESS)
    }

    fn complete_clock_error(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
        request_id: i32,
        kr: u64,
    ) -> bool {
        if send_size < 32 {
            return false;
        }
        self.mig_simple_reply(data, rcv_size, request_id, kr)
    }

    // -- synthetic MIG replies ----------------------------------------------

    /// Handles `task_set_exception_ports` (3400 + 13) and
    /// `thread_set_exception_ports` (3600 + 13): stores the exception port /
    /// behavior / flavor for the selected exception types and replies with a
    /// simple `RetCode`.
    fn complete_exception_ports_set(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
        thread: bool,
    ) -> bool {
        if data == 0 || send_size < 52 || rcv_size < 36 {
            return false;
        }
        let Some(request) = self.memory.read_bytes(data, 52) else {
            return false;
        };
        let request = request.to_vec();
        let Some((mask, new_port, behavior, flavor)) =
            crate::signals::exception::parse_exception_ports_request(&request)
        else {
            return false;
        };
        let kr = if thread {
            self.set_thread_exception_ports(mask, new_port, behavior, flavor)
        } else {
            self.set_task_exception_ports(mask, new_port, behavior, flavor)
        };
        let mut reply = [0u8; 36];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&36u32.to_le_bytes());
        let msg_id = if thread { 3613 } else { 3413 };
        reply[20..24].copy_from_slice(&(msg_id + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&request[24..32]);
        reply[32..36].copy_from_slice(&(kr as u32).to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// Synthesizes the reply to a `host_info` MIG kobject call (`mach_host`
    /// subsystem message id 200) in-place in the caller's send/receive buffer.
    ///
    /// Request layout: header (24), NDR (8), `flavor` (4), `count` (4).
    /// Reply layout: header (24), NDR (8), `RetCode` (4), `count` (4), data.
    fn complete_host_info(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 40 || rcv_size < 40 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 40) else {
            return false;
        };
        let flavor = i32::from_le_bytes([req[32], req[33], req[34], req[35]]);
        let count = u32::from_le_bytes([req[36], req[37], req[38], req[39]]);
        let mut ndr = [0u8; 8];
        ndr.copy_from_slice(&req[24..32]);
        let mut reply = vec![0u8; 40];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes()); // MOVE_SEND_ONCE
        reply[20..24].copy_from_slice(&300i32.to_le_bytes()); // id + 100
        reply[24..32].copy_from_slice(&ndr);
        // NDR_record: int_rep = little endian.
        reply[28] = 1;
        // RetCode = KERN_SUCCESS (offset 32..36).
        let mut status = KERN_SUCCESS;
        match flavor {
            1 => {
                // HOST_BASIC_INFO. The first five words are the legacy
                // layout; newer callers pass HOST_BASIC_INFO_COUNT (12) and
                // receive the extended fields including max_mem. Older
                // callers receive HOST_BASIC_INFO_OLD_COUNT (5).
                if count < 5 {
                    status = KERN_FAILURE;
                } else {
                    let mut words: Vec<u32> = vec![
                        1,                 // max_cpus
                        1,                 // avail_cpus
                        0x7fff_f000,       // memory_size (capped at 2 GiB)
                        CPU_TYPE_ARM64 as u32,
                        CPU_SUBTYPE_ARM64E as u32,
                    ];
                    if count >= 12 {
                        words.extend_from_slice(&[
                            0, // cpu_threadtype
                            1, // physical_cpu
                            1, // physical_cpu_max
                            1, // logical_cpu
                            1, // logical_cpu_max
                        ]);
                        let max_mem = 8u64 << 30;
                        words.push(max_mem as u32);
                        words.push((max_mem >> 32) as u32);
                    }
                    reply[36..40].copy_from_slice(&(words.len() as u32).to_le_bytes());
                    let base = reply.len();
                    reply.resize(base + words.len() * 4, 0);
                    for (i, word) in words.iter().enumerate() {
                        let off = base + i * 4;
                        reply[off..off + 4].copy_from_slice(&word.to_le_bytes());
                    }
                }
            }
            5 => {
                // HOST_PRIORITY_INFO: eight priorities, mirroring xnu host.c.
                if count < 8 {
                    status = KERN_FAILURE;
                } else {
                    let priorities: [i32; 8] = [80, 80, 64, 31, 0, 0, 0, 79];
                    reply[36..40].copy_from_slice(&8u32.to_le_bytes());
                    let base = reply.len();
                    reply.resize(base + 32, 0);
                    for (i, value) in priorities.iter().enumerate() {
                        let off = base + i * 4;
                        reply[off..off + 4].copy_from_slice(&value.to_le_bytes());
                    }
                }
            }
            6 => {
                // HOST_SCHED_INFO: { min_timeout, min_quantum } in ms.
                if count < 2 {
                    status = KERN_FAILURE;
                } else {
                    reply[36..40].copy_from_slice(&2u32.to_le_bytes());
                    let base = reply.len();
                    reply.resize(base + 8, 0);
                    reply[base..base + 4].copy_from_slice(&1u32.to_le_bytes());
                    reply[base + 4..base + 8].copy_from_slice(&1u32.to_le_bytes());
                }
            }
            7 | 8 => {
                // HOST_SEMAPHORE_TRAPS / HOST_MACH_MSG_TRAP: present, no data.
                reply[36..40].copy_from_slice(&0u32.to_le_bytes());
            }
            11 => {
                // HOST_CAN_HAS_DEBUGGER: true.
                if count < 1 {
                    status = KERN_FAILURE;
                } else {
                    reply[36..40].copy_from_slice(&1u32.to_le_bytes());
                    let base = reply.len();
                    reply.resize(base + 4, 0);
                    reply[base..base + 4].copy_from_slice(&1u32.to_le_bytes());
                }
            }
            _ => {
                // Unsupported flavor: return KERN_FAILURE.
                status = KERN_FAILURE;
            }
        }
        if status != KERN_SUCCESS {
            reply.truncate(40);
            reply[4..8].copy_from_slice(&40u32.to_le_bytes());
            reply[32..36].copy_from_slice(&(status as u32).to_le_bytes());
        } else {
            let len = reply.len() as u32;
            reply[4..8].copy_from_slice(&len.to_le_bytes());
        }
        if reply.len() > rcv_size as usize {
            return false;
        }
        self.memory.write_bytes(data, &reply)
    }

        /// Synthesizes a complex MIG reply for `host_get_clock_service`
    /// (`mach_host` id 206) carrying one `MOVE_SEND` port descriptor.
    fn complete_host_get_clock_service(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0 || send_size < 36 || rcv_size < 40 {
            return false;
        }
        let clock_id = self
            .memory
            .read_bytes(data + 32, 4)
            .map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .unwrap_or(0);
        if !(0..=1).contains(&clock_id) {
            return self.mig_simple_reply(data, rcv_size, 206, KERN_INVALID_ARGUMENT);
        }
        let port_name = self.ports.allocate_send_right(PortKind::Clock);
        self.ports.set_object_context(port_name, clock_id as u64);
        self.mig_port_reply(data, rcv_size, 206, port_name)
    }

    /// Id 415: `host_get_exception_ports(host_priv, mask, out arrays)`.
    ///
    /// The sandbox has no host exception handlers; a successful reply with a
    /// zero handler count satisfies launchd's bootstrap exception setup.
    fn complete_host_get_exception_ports(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        const REPLY_SIZE: usize = 424;
        const PORT_DESCRIPTORS: usize = 32;
        const NDR_OFFSET: usize = 24 + 4 + PORT_DESCRIPTORS * 12;
        if data == 0
            || send_size < 36
            || rcv_size < REPLY_SIZE as u32
            || !self.memory.is_mapped(data, REPLY_SIZE)
        {
            return false;
        }
        let mut reply = [0u8; REPLY_SIZE];
        reply[0..4].copy_from_slice(&0x8000_0012u32.to_le_bytes());
        reply[4..8].copy_from_slice(&(REPLY_SIZE as u32).to_le_bytes());
        reply[20..24].copy_from_slice(&(415 + 100i32).to_le_bytes());
        reply[24..28].copy_from_slice(&(PORT_DESCRIPTORS as u32).to_le_bytes());
        for i in 0..PORT_DESCRIPTORS {
            let off = 28 + i * 12;
            reply[off..off + 4].copy_from_slice(&0u32.to_le_bytes());
            reply[off + 4..off + 8].copy_from_slice(&0u32.to_le_bytes());
            reply[off + 8..off + 12].copy_from_slice(&(17u32 << 16).to_le_bytes());
        }
        reply[NDR_OFFSET..NDR_OFFSET + 8]
            .copy_from_slice(&[0u8, 0, 0, 0, 1, 0, 0, 0]);
        // RetCode (NDR_OFFSET+8) and masksCnt (NDR_OFFSET+12) are zero; with
        // a zero count the variable masks/behaviors/flavors arrays are empty.
        self.memory.write_bytes(data, &reply)
    }

    /// Synthesizes the complex `host_get_special_port` reply (host_priv
    /// subsystem id 412) with a send-right descriptor for the requested
    /// special port. Request layout: header(24), NDR(8), node(4), which(4).
    fn complete_host_get_special_port(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 40 || rcv_size < 40 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 40) else {
            return false;
        };
        let which = u32::from_le_bytes([req[36], req[37], req[38], req[39]]);
        let port_name = match which {
            // HOST_PORT and HOST_PRIV_PORT are backed by the pinned self port.
            1 | 2 => HOST_SELF_PORT,
            _ => {
                if let Some(&name) = self.special_ports.get(&which) {
                    // Return a fresh send right for the stored special port so
                    // callers can send to it even when launchd stored its own
                    // receive-right name.
                    if let Some(gid) = self.ports.object_gid(name) {
                        self.ports
                            .materialize_right_for_gid(gid, MACH_MSG_TYPE_COPY_SEND)
                            .unwrap_or(name)
                    } else {
                        name
                    }
                } else {
                    let name = self.ports.allocate_send_right(PortKind::Generic);
                    self.special_ports.insert(which, name);
                    name
                }
            }
        };
        let mut ndr = [0u8; 8];
        ndr.copy_from_slice(&req[24..32]);
        let mut reply = [0u8; 40];
        reply[0..4].copy_from_slice(&(0x8000_0012u32).to_le_bytes());
        reply[4..8].copy_from_slice(&40u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(412 + 100i32).to_le_bytes());
        reply[24..28].copy_from_slice(&1u32.to_le_bytes());
        reply[28..32].copy_from_slice(&port_name.to_le_bytes());
        reply[36..40].copy_from_slice(&(17u32 << 16).to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// Id 217: `host_request_notification(host, notify_type, notify_port)`.
    /// The port descriptor supplies a send-once notification right; no host
    /// notifications are generated in the sandbox, so acknowledge the request
    /// with a simple MIG success reply.
    fn complete_host_request_notification(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0 || send_size < 52 || rcv_size < 36 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 52).map(|b| b.to_vec()) else {
            return false;
        };
        let mut reply = [0u8; 36];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&36u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(217 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&req[40..48]); // NDR record
        self.memory.write_bytes(data, &reply)
    }

    /// Id 425: `host_priv` `kext_request(host_priv, flags, request_data, ...)`.
    ///
    /// The sandbox has no kernel extensions.  A successful complex reply with
    /// two empty OOL byte arrays (response/log), zero counts, and op_result
    /// KERN_SUCCESS gives libtrace's loader-info query an empty result instead
    /// of a MIG bad-id error.  Reply layout: header(24), desc_count(4), two
    /// OOL descriptors(32), NDR(8), response_len(4), log_len(4), op_result(4).
    fn complete_host_kext_request(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        const REPLY_SIZE: usize = 80;
        if data == 0 || send_size < 60 || rcv_size < REPLY_SIZE as u32 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 60).map(|b| b.to_vec()) else {
            return false;
        };
        let mut reply = [0u8; REPLY_SIZE];
        reply[0..4].copy_from_slice(&0x8000_0012u32.to_le_bytes());
        reply[4..8].copy_from_slice(&(REPLY_SIZE as u32).to_le_bytes());
        reply[20..24].copy_from_slice(&(425 + 100i32).to_le_bytes());
        reply[24..28].copy_from_slice(&2u32.to_le_bytes());
        // OOL descriptors: empty response_data and log_data arrays.
        for off in [28usize, 44usize] {
            reply[off + 9] = 1;
            reply[off + 11] = crate::mach_bridge::MACH_MSG_DESC_OOL as u8;
        }
        reply[60..68].copy_from_slice(&req[44..52]); // NDR record
        // response/log counts at 68..76 and op_result (KERN_SUCCESS) at 76..80.
        self.memory.write_bytes(data, &reply)
    }

    /// Synthesizes the complex `host_create_mach_voucher` reply (mach_host id
    /// 222): a fresh synthetic voucher send right.
    fn complete_host_create_mach_voucher(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0 || send_size < 32 || rcv_size < 40 {
            return false;
        }
        let port_name = self.ports.allocate_voucher();
        let mut reply = [0u8; 40];
        reply[0..4].copy_from_slice(&(0x8000_0012u32).to_le_bytes());
        reply[4..8].copy_from_slice(&40u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(222 + 100i32).to_le_bytes());
        reply[24..28].copy_from_slice(&1u32.to_le_bytes());
        reply[28..32].copy_from_slice(&port_name.to_le_bytes());
        reply[36..40].copy_from_slice(&(17u32 << 16).to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// Builds a minimal simple `mig_reply_error_t` (header + NDR + RetCode)
    /// with `KERN_SUCCESS` for routines without out parameters.
    /// `mach_port_extract_right` (mach_port subsystem id 3215, kobject call on
    /// a task port): `(name, msgt_name)` after the 8-byte NDR record, with a
    /// complex MIG reply carrying the extracted right descriptor (the shape
    /// `__kernelrpc_mach_port_extract_right` expects: header + descriptor
    /// count + one port descriptor, 40 bytes).
    fn complete_mach_port_extract_right(
        &mut self,
        remote: u32,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0
            || send_size < 40
            || rcv_size < 36
            || !self.memory.is_mapped(data, send_size as usize)
        {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 40) else {
            return false;
        };
        let name = u32::from_le_bytes([req[32], req[33], req[34], req[35]]);
        let msgt_name = u32::from_le_bytes([req[36], req[37], req[38], req[39]]);
        if remote != TASK_SELF_PORT {
            return self.mig_simple_reply(data, rcv_size, 3215, KERN_INVALID_TASK);
        }
        if rcv_size < 40 || !self.memory.is_mapped(data, 40) {
            return false;
        }
        match self.ports.extract_right(name, msgt_name) {
            Ok((poly, poly_type)) => {
                let mut reply = [0u8; 40];
                reply[0..4].copy_from_slice(&0x8000_0012u32.to_le_bytes());
                reply[4..8].copy_from_slice(&40u32.to_le_bytes());
                reply[20..24].copy_from_slice(&(3215 + 100i32).to_le_bytes());
                reply[24..28].copy_from_slice(&1u32.to_le_bytes());
                reply[28..32].copy_from_slice(&poly.to_le_bytes());
                reply[36..40].copy_from_slice(&(poly_type << 16).to_le_bytes());
                self.memory.write_bytes(data, &reply)
            }
            Err(kr) => self.mig_simple_reply(data, rcv_size, 3215, kr),
        }
    }

    /// `mach_port_set_seqno` (mach_port subsystem id 3216, kobject call on a
    /// task port): `(name, seqno)` after the 8-byte NDR record.
    fn complete_mach_port_set_seqno(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0 || send_size < 40 || rcv_size < 36 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 40) else {
            return false;
        };
        let name = u32::from_le_bytes([req[32], req[33], req[34], req[35]]);
        let seqno = u32::from_le_bytes([req[36], req[37], req[38], req[39]]);
        let kr = if self.ports.set_seqno(name, seqno) {
            KERN_SUCCESS
        } else {
            KERN_INVALID_NAME
        };
        let mut reply = [0u8; 36];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&36u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(3216 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&req[24..32]);
        reply[32..36].copy_from_slice(&(kr as u32).to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// `mach_port_set_context` (mach_port subsystem id 3229): kobject MIG
    /// call on a task-port space, request `(name, context)` after the NDR
    /// record, simple success/error reply.
    fn complete_mach_port_set_context(
        &mut self,
        remote: u32,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0 || send_size < 44 || rcv_size < 36 || !self.memory.is_mapped(data, 36) {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 44) else {
            return false;
        };
        let name = u32::from_le_bytes([req[32], req[33], req[34], req[35]]);
        let context = u64::from_le_bytes(req[36..44].try_into().unwrap());
        if remote != TASK_SELF_PORT {
            return self.mig_simple_reply(data, rcv_size, 3229, KERN_INVALID_ARGUMENT);
        }
        match self.ports.set_receive_context(name, context) {
            Ok(()) => self.mig_simple_reply(data, rcv_size, 3229, KERN_SUCCESS),
            Err(kr) => self.mig_simple_reply(data, rcv_size, 3229, kr),
        }
    }

    fn complete_simple_success_reply(&mut self, data: u64, rcv_size: u32, request_id: i32) -> bool {
        if data == 0 || rcv_size < 36 {
            return false;
        }
        let Some(ndr) = self.memory.read_bytes(data + 24, 8).map(|b| {
            let mut out = [0u8; 8];
            out.copy_from_slice(b);
            out
        }) else {
            return false;
        };
        let mut reply = [0u8; 36];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&36u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(request_id + 100).to_le_bytes());
        reply[24..32].copy_from_slice(&ndr);
        // RetCode at 32..36 remains KERN_SUCCESS (zero).
        self.memory.write_bytes(data, &reply)
    }

    /// `_kernelrpc_mach_ports_register3` (task subsystem id 3403):
    /// complex request with up to three COPY_SEND port descriptors at offset
    /// 28 and a simple success reply. launchd registers one port (the rest
    /// null) during early boot.
    fn complete_task_ports_register(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 28 || rcv_size < 36 || !self.memory.is_mapped(data, 36) {
            return false;
        }
        let mut ports = [0u32; 3];
        let count = self.memory.read_u32(data + 24).unwrap_or(0).min(3) as usize;
        for (i, slot) in ports.iter_mut().enumerate().take(count) {
            let off = 28 + (i as u64) * 12;
            if off + 12 > u64::from(send_size) {
                break;
            }
            let Some(name) = self.memory.read_u32(data + off) else {
                return false;
            };
            if name != 0 && !self.ports.is_valid(name) {
                return self.mig_simple_reply(data, rcv_size, 3403, KERN_INVALID_RIGHT);
            }
            *slot = name;
        }
        self.registered_ports = ports;
        // launchd stashes its root bootstrap/XPC port in slot 0 when it starts
        // (right after clearing its own TASK_BOOTSTRAP_PORT). Publish that
        // port's gid so independently launched top-level clients can bind to
        // the same bootstrap service through the shared broker.
        if self.pid == 1
            && ports[0] != 0
            && self.ports.is_valid(ports[0])
            && let Some(gid) = self.ports.object_gid(ports[0])
        {
            self.bridge_set_root_bootstrap_gid(gid);
        }
        let mut reply = [0u8; 36];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&36u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(3403 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
        self.memory.write_bytes(data, &reply)
    }

    /// `_kernelrpc_mach_ports_lookup3` (task subsystem id 3404): no inline
    /// args, complex reply carrying three MOVE_SEND port descriptors.
    /// xpcproxy calls this to recover the port stash registered by launchd.
    fn complete_task_ports_lookup(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 24 || rcv_size < 64 || !self.memory.is_mapped(data, 64) {
            return false;
        }
        let mut reply = [0u8; 64];
        reply[0..4].copy_from_slice(&0x8000_0012u32.to_le_bytes());
        reply[4..8].copy_from_slice(&64u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(3404 + 100i32).to_le_bytes());
        reply[24..28].copy_from_slice(&3u32.to_le_bytes());
        for (i, name) in self.registered_ports.iter().enumerate() {
            let off = 28 + i * 12;
            let name = if *name != 0 && self.ports.is_valid(*name) {
                *name
            } else {
                0
            };
            reply[off..off + 4].copy_from_slice(&name.to_le_bytes());
            reply[off + 8..off + 12].copy_from_slice(&(17u32 << 16).to_le_bytes());
        }
        self.memory.write_bytes(data, &reply)
    }

    /// Synthesizes the complex `task_get_special_port` reply (task subsystem
    /// id 3409) with a send-right descriptor for the requested special port.
    fn complete_task_get_special_port(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 36 || rcv_size < 40 {
            return false;
        }
        let which = {
            let Some(req) = self.memory.read_bytes(data, 36) else {
                return false;
            };
            u32::from_le_bytes([req[32], req[33], req[34], req[35]])
        };
        let port_name = match which {
            1 => TASK_SELF_PORT,
            2 => HOST_SELF_PORT,
            4 => {
                // TASK_BOOTSTRAP_PORT: prefer the launchd-inherited/registered
                // bootstrap port, but never hand libxpc a stale or dead name
                // (its pipe setup treats a failed send-right mod_refs as
                // fatal). Fall back to the published root bootstrap gid, then
                // to an unset slot.
                let mut selected = MACH_PORT_NULL;
                if let Some(&name) = self.special_ports.get(&4)
                    && self.ports.is_valid(name)
                    && !self.ports.is_dead_name(name)
                {
                    if let Some(gid) = self.ports.object_gid(name) {
                        if !self.ports.object_is_dead_by_gid(gid)
                            && let Ok(candidate) = self
                                .ports
                                .materialize_right_for_gid(gid, MACH_MSG_TYPE_COPY_SEND)
                            && !self.ports.is_dead_name(candidate)
                        {
                            selected = candidate;
                        }
                    } else {
                        selected = name;
                    }
                }
                if selected == MACH_PORT_NULL
                    && let Some(gid) = self.bridge_root_bootstrap_gid()
                    && !self.ports.object_is_dead_by_gid(gid)
                    && let Ok(name) = self
                        .ports
                        .materialize_right_for_gid(gid, MACH_MSG_TYPE_COPY_SEND)
                    && !self.ports.is_dead_name(name)
                {
                    self.special_ports.insert(4, name);
                    selected = name;
                }
                selected
            }
            _ => {
                // Unset special ports (for example TASK_DEBUG_CONTROL_PORT,
                // flavor 10) have no server in the sandbox. Report a null
                // port, as XNU does when the slot is empty, instead of
                // fabricating a send right that accepts an XPC request and
                // then never answers it.
                if let Some(&name) = self.special_ports.get(&which) {
                    if self.ports.is_valid(name) && !self.ports.is_dead_name(name) {
                        if let Some(gid) = self.ports.object_gid(name) {
                            self.ports
                                .materialize_right_for_gid(gid, MACH_MSG_TYPE_COPY_SEND)
                                .unwrap_or(MACH_PORT_NULL)
                        } else {
                            name
                        }
                    } else {
                        MACH_PORT_NULL
                    }
                } else {
                    MACH_PORT_NULL
                }
            }
        };
        let mut reply = [0u8; 40];
        reply[0..4].copy_from_slice(&(0x8000_0012u32).to_le_bytes());
        reply[4..8].copy_from_slice(&40u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(3409 + 100i32).to_le_bytes());
        reply[24..28].copy_from_slice(&1u32.to_le_bytes());
        reply[28..32].copy_from_slice(&port_name.to_le_bytes());
        reply[36..40].copy_from_slice(&(17u32 << 16).to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// `task_policy_set` (task subsystem id 3420): `(flavor, count,
    /// policy_info[count])` after the NDR record; validates the inline array
    /// and returns a simple success reply. xpcproxy sets its QoS policy
    /// before exec and treats `MIG_BAD_ID` as fatal.
    fn complete_task_policy_set(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0 || send_size < 40 || rcv_size < 36 || !self.memory.is_mapped(data, 36) {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 40) else {
            return false;
        };
        let count = u32::from_le_bytes([req[36], req[37], req[38], req[39]]);
        let needed = 40u32.saturating_add(count.saturating_mul(4));
        if send_size < needed {
            return self.mig_simple_reply(data, rcv_size, 3420, KERN_INVALID_ARGUMENT);
        }
        let mut reply = [0u8; 36];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&36u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(3420 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&req[24..32]);
        // RetCode at 32..36 remains KERN_SUCCESS.
        self.memory.write_bytes(data, &reply)
    }

    /// Synthesizes the simple success reply for `task_set_special_port`
    /// (task subsystem id 3410). The request is complex (one COPY_SEND port
    /// descriptor), so its NDR record starts at offset 40 rather than 24.
    fn complete_task_set_special_port(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 52 || rcv_size < 36 {
            return false;
        }
        let (port_name, which, ndr) = {
            let Some(req) = self.memory.read_bytes(data, 52) else {
                return false;
            };
            let port_name = u32::from_le_bytes([req[28], req[29], req[30], req[31]]);
            let which = u32::from_le_bytes([req[48], req[49], req[50], req[51]]);
            let mut ndr = [0u8; 8];
            ndr.copy_from_slice(&req[40..48]);
            (port_name, which, ndr)
        };
        if port_name == MACH_PORT_NULL {
            self.special_ports.remove(&which);
        } else {
            if !self.ports.is_valid(port_name) {
                return false;
            }
            self.special_ports.insert(which, port_name);
            if which == 4
                && self.pid == 1
                && let Some(gid) = self.ports.object_gid(port_name)
            {
                self.bridge_set_root_bootstrap_gid(gid);
            }
        }
        let mut reply = [0u8; 36];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&36u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(3410 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&ndr);
        self.memory.write_bytes(data, &reply)
    }

    /// Handles `mach_port_set_attributes` (mach_port subsystem id 3218).
    ///
    /// WatchdogClient activates its watchdog endpoint by setting
    /// `MACH_PORT_LIMITS_INFO` (flavor 1) on the receive right returned by
    /// `bootstrap_check_in3`.  Request layout: header(24), NDR(8), name(4),
    /// flavor(4), count(4), inline info array.  Reply layout: header(24),
    /// NDR(8), RetCode(4) — a simple 36-byte MIG reply.
    fn complete_mach_port_set_attributes(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0 || send_size < 44 || rcv_size < 36 || !self.memory.is_mapped(data, 36) {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 44) else {
            return false;
        };
        let word = |off: usize| u32::from_le_bytes(req[off..off + 4].try_into().unwrap());
        let name = word(32);
        let flavor = word(36);
        let count = word(40);
        let ndr: [u8; 8] = req[24..32].try_into().unwrap();

        let mut reply = [0u8; 36];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&36u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(3218 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&ndr);

        let ret = if flavor != 1 {
            KERN_INVALID_ARGUMENT
        } else if count < 1 {
            KERN_FAILURE
        } else if name == 0 || name == MACH_PORT_DEAD {
            KERN_INVALID_RIGHT
        } else if self.ports.receive_sources(name).is_ok() {
            let qlimit = if send_size >= 48 && self.memory.is_mapped(data, 48) {
                self.memory.read_u32(data + 44).unwrap_or(5)
            } else {
                5
            };
            if qlimit > MACH_PORT_QLIMIT_MAX {
                KERN_INVALID_VALUE
            } else {
                self.ports.set_qlimit(name, qlimit);
                KERN_SUCCESS
            }
        } else {
            KERN_INVALID_RIGHT
        };
        reply[32..36].copy_from_slice(&(ret as u32).to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// `mach_port_get_context` (mach_port subsystem id 3228): kobject MIG
    /// call on a task-port space, request `(name: mach_port_name_t)` after
    /// the NDR record, reply `RetCode` plus the receive right's 64-bit
    /// context at offset 36 (`mach_vm_address_t`/`mach_port_context_t`).
    fn complete_mach_port_get_context(
        &mut self,
        remote: u32,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0 || send_size < 36 || rcv_size < 36 || !self.memory.is_mapped(data, 36) {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 36) else {
            return false;
        };
        let name = u32::from_le_bytes([req[32], req[33], req[34], req[35]]);
        let ndr: [u8; 8] = req[24..32].try_into().unwrap();
        if remote != TASK_SELF_PORT {
            return self.mig_simple_reply(data, rcv_size, 3228, KERN_INVALID_ARGUMENT);
        }
        let context = match self.ports.receive_context(name) {
            Ok(context) => context,
            Err(kr) => return self.mig_simple_reply(data, rcv_size, 3228, kr),
        };
        if rcv_size < 44 || !self.memory.is_mapped(data, 44) {
            return false;
        }
        let mut reply = [0u8; 44];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&44u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(3228 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&ndr);
        reply[32..36].copy_from_slice(&(KERN_SUCCESS as u32).to_le_bytes());
        reply[36..44].copy_from_slice(&context.to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// Handles the MIG `task_info` call (task subsystem id 3405).
    fn complete_task_info(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 40 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 40) else {
            return false;
        };
        let flavor = u32::from_le_bytes([req[32], req[33], req[34], req[35]]);
        let count = u32::from_le_bytes([req[36], req[37], req[38], req[39]]);
        let mut ndr = [0u8; 8];
        ndr.copy_from_slice(&req[24..32]);

        if flavor == 15 {
            let out_count = count.min(8);
            let reply_size = 40 + out_count * 4;
            if rcv_size < reply_size {
                return false;
            }
            let token: [u32; 8] = self
                .identity
                .audit_token(self.pid, self.uid, self.euid, self.gid, self.egid);
            let mut reply = vec![0u8; reply_size as usize];
            reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
            reply[4..8].copy_from_slice(&reply_size.to_le_bytes());
            reply[20..24].copy_from_slice(&(3405 + 100i32).to_le_bytes());
            reply[24..32].copy_from_slice(&ndr);
            // RetCode at 32..36 remains KERN_SUCCESS.
            reply[36..40].copy_from_slice(&out_count.to_le_bytes());
            for (i, value) in token.iter().take(out_count as usize).enumerate() {
                let off = 40 + i * 4;
                reply[off..off + 4].copy_from_slice(&value.to_le_bytes());
            }
            return self.memory.write_bytes(data, &reply);
        }

        if rcv_size < 36 {
            return false;
        }
        let mut reply = [0u8; 36];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&36u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(3405 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&ndr);
        reply[32..36].copy_from_slice(&(KERN_INVALID_ARGUMENT as u32).to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// Handles `mach_vm_deferred_reclamation_buffer_allocate` (mach_vm
    /// subsystem id 4822), used by libsystem_malloc's deferred-reclamation
    /// ring.
    fn complete_mach_vm_deferred_reclamation_allocate(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0 || send_size < 40 || rcv_size < 52 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 40) else {
            return false;
        };
        let len = u32::from_le_bytes([req[32], req[33], req[34], req[35]]);
        let max_len = u32::from_le_bytes([req[36], req[37], req[38], req[39]]);
        let mut ndr = [0u8; 8];
        ndr.copy_from_slice(&req[24..32]);

        const RING_HEADER: u64 = 112;
        const ENTRY_SIZE: u64 = 16;
        const MAX_RING_SIZE: u64 = 128 << 20;
        let ring_size = (max_len as u64)
            .checked_mul(ENTRY_SIZE)
            .and_then(|v| v.checked_add(RING_HEADER))
            .and_then(|v| v.checked_add(GUEST_PAGE_SIZE - 1))
            .map(|v| v & !(GUEST_PAGE_SIZE - 1));
        let result = match ring_size {
            Some(size) if len != 0 && max_len >= len && size <= MAX_RING_SIZE => {
                match self.memory.map_anon(size as usize, 0) {
                    Ok(addr) => Ok(addr),
                    Err(_) => Err(KERN_NO_SPACE),
                }
            }
            Some(_) if len != 0 && max_len >= len => Err(KERN_NO_SPACE),
            _ => Err(KERN_INVALID_ARGUMENT),
        };
        let mut reply = vec![0u8; if result.is_ok() { 52 } else { 36 }];
        let reply_size = reply.len() as u32;
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&reply_size.to_le_bytes());
        reply[20..24].copy_from_slice(&(4822 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&ndr);
        match result {
            Ok(address) => {
                self.deferred_reclamation_buffer = Some(address);
                let sampling_period: u64 = 10_000_000_000;
                reply[36..44].copy_from_slice(&address.to_le_bytes());
                reply[44..52].copy_from_slice(&sampling_period.to_le_bytes());
            }
            Err(kr) => {
                reply[32..36].copy_from_slice(&(kr as u32).to_le_bytes());
            }
        }
        self.memory.write_bytes(data, &reply)
    }

    /// Writes a 36-byte MIG error reply for `mach_make_memory_entry_64`.
    fn make_memory_entry_error(
        &mut self,
        data: u64,
        ndr: &[u8; 8],
        code: u64,
    ) -> bool {
        let mut reply = [0u8; 36];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&36u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(4817 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(ndr);
        reply[32..36].copy_from_slice(&(code as u32).to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// Handles `mach_make_memory_entry_64` (mach_vm subsystem id 4817),
    /// returning a send right for a memory-entry port backed by a shared host
    /// section.
    ///
    /// With a shared-memory bridge the exported guest pages are promoted to a
    /// shared section (copying the initial contents and remapping the source
    /// range in place, preserving permissions), so writes through the
    /// original range and every mapped entry are coherent immediately. A range
    /// that already lies in a shared object reuses that object and records its
    /// offset. `MAP_MEM_VM_COPY` allocates a new independent shared object with
    /// a snapshot of the source bytes, `MAP_MEM_NAMED_CREATE` creates a new
    /// zero-filled shared object, and the `MAP_MEM_*` flag set is validated
    /// against XNU's `memory_object_types.h` mask. Bridges without shared-memory
    /// service keep the historical eager-writeback behavior for in-process
    /// mock tests (except explicit copy/named-create paths, which use local
    /// shared sections).
    fn complete_mach_make_memory_entry_64(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> bool {
        if data == 0 || send_size < 68 || rcv_size < 56 || !self.memory.is_mapped(data, 56) {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 68) else {
            return false;
        };
        let size = u64::from_le_bytes(req[48..56].try_into().unwrap());
        let address = u64::from_le_bytes(req[56..64].try_into().unwrap());
        let mut ndr = [0u8; 8];
        ndr.copy_from_slice(&req[40..48]);
        let raw_permission = u32::from_le_bytes(req[64..68].try_into().unwrap());
        let prot_raw = raw_permission & MAP_MEM_PROT_MASK;
        let map_flags = raw_permission & MAP_MEM_FLAGS_MASK;
        if map_flags & !MAP_MEM_FLAGS_USER != 0 {
            return self.make_memory_entry_error(data, &ndr, KERN_INVALID_VALUE);
        }
        if map_flags & MAP_MEM_ONLY != 0 {
            // MAP_MEM_ONLY requires a parent memory-entry handle and returns
            // no object handle; parent entries are not modeled.
            return self.make_memory_entry_error(data, &ndr, KERN_INVALID_ARGUMENT);
        }
        let named_create = map_flags & MAP_MEM_NAMED_CREATE != 0;
        let vm_copy = map_flags & MAP_MEM_VM_COPY != 0;
        let purgable = map_flags & MAP_MEM_PURGABLE != 0;
        let purgable_kernel_only = map_flags & MAP_MEM_PURGABLE_KERNEL_ONLY != 0;
        let prot = prot_raw & (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);
        if purgable && (!named_create || prot & VM_PROT_WRITE == 0) {
            return self.make_memory_entry_error(data, &ndr, KERN_INVALID_ARGUMENT);
        }
        if purgable_kernel_only && !purgable {
            return self.make_memory_entry_error(data, &ndr, KERN_INVALID_ARGUMENT);
        }
        if map_flags & (MAP_MEM_USE_DATA_ADDR | MAP_MEM_4K_DATA_ADDR) != 0
            && !address.is_multiple_of(GUEST_PAGE_SIZE)
        {
            return self.make_memory_entry_error(data, &ndr, KERN_INVALID_ARGUMENT);
        }
        // Shared host sections keep the low VM_PROT bits as the entry's allowed
        // protections; MAP_MEM_* flags drive object creation/copy/share below.
        let permission = prot;
        let legacy_mock = !self.shared_memory_enabled && !named_create && !vm_copy;

        if legacy_mock {
            let port_name = self.ports.allocate_send_right(PortKind::MemoryEntry);
            if let Some(gid) = self.ports.object_gid(port_name) {
                self.shmem_exports.insert(gid, (address, size));
            }
            if permission != 0 {
                self.note_firehose_memory_entry(port_name, address, size);
            }
            let mut reply = [0u8; 56];
            reply[0..4].copy_from_slice(&0x8000_0012u32.to_le_bytes());
            reply[4..8].copy_from_slice(&56u32.to_le_bytes());
            reply[20..24].copy_from_slice(&(4817 + 100i32).to_le_bytes());
            reply[24..28].copy_from_slice(&1u32.to_le_bytes());
            reply[28..32].copy_from_slice(&port_name.to_le_bytes());
            reply[36..40].copy_from_slice(&(17u32 << 16).to_le_bytes());
            reply[40..48].copy_from_slice(&ndr);
            reply[48..56].copy_from_slice(&size.to_le_bytes());
            return self.memory.write_bytes(data, &reply);
        }

        if size == 0 {
            return self.make_memory_entry_error(data, &ndr, KERN_INVALID_ARGUMENT);
        }
        let Some(end) = address.checked_add(size) else {
            return self.make_memory_entry_error(data, &ndr, KERN_INVALID_ARGUMENT);
        };
        let aligned_start = address & !(GUEST_PAGE_SIZE - 1);
        let Some(aligned_end) = end
            .checked_add(GUEST_PAGE_SIZE - 1)
            .map(|v| v & !(GUEST_PAGE_SIZE - 1))
        else {
            return self.make_memory_entry_error(data, &ndr, KERN_INVALID_ARGUMENT);
        };
        let entry_size = aligned_end.saturating_sub(aligned_start);
        if entry_size == 0 {
            return self.make_memory_entry_error(data, &ndr, KERN_INVALID_ARGUMENT);
        }
        let Ok(entry_size_usize) = usize::try_from(entry_size) else {
            return self.make_memory_entry_error(data, &ndr, KERN_INVALID_ARGUMENT);
        };
        if !self.memory.is_mapped(aligned_start, entry_size_usize) {
            return self.make_memory_entry_error(data, &ndr, KERN_INVALID_ADDRESS);
        }

        let entry = if named_create {
            // MAP_MEM_NAMED_CREATE: create a fresh zero-filled VM object of
            // the sanitized range size; the source contents are not copied.
            match self.allocate_shared_object(entry_size) {
                Ok((object_id, backing_size)) => SharedMemoryEntry {
                    object_id,
                    offset: 0,
                    size: entry_size,
                    backing_size,
                    permission,
                },
                Err(kr) => return self.make_memory_entry_error(data, &ndr, kr),
            }
        } else if vm_copy {
            // MAP_MEM_VM_COPY: snapshot the source range into a new independent
            // shared object (writes on either side are isolated).
            let Some(copy_bytes) = self.memory.read_bytes(aligned_start, entry_size_usize) else {
                return self.make_memory_entry_error(data, &ndr, KERN_INVALID_ADDRESS);
            };
            let copy_bytes = copy_bytes.to_vec();
            let (object_id, backing_size) = match self.allocate_shared_object(entry_size) {
                Ok(values) => values,
                Err(kr) => return self.make_memory_entry_error(data, &ndr, kr),
            };
            let section = match self.open_shared_object(object_id, backing_size) {
                Ok(section) => section,
                Err(kr) => return self.make_memory_entry_error(data, &ndr, kr),
            };
            let tmp = match self.memory.map_shared_object_anywhere(
                entry_size_usize,
                GUEST_PAGE_SIZE,
                section.handle(),
                0,
                backing_size,
                object_id,
            ) {
                Ok(addr) => addr,
                Err(_) => return self.make_memory_entry_error(data, &ndr, KERN_NO_SPACE),
            };
            let wrote = self.memory.write_bytes(tmp, &copy_bytes);
            let _ = self.memory.unmap(tmp, entry_size_usize);
            if !wrote {
                return self.make_memory_entry_error(data, &ndr, KERN_INVALID_ADDRESS);
            }
            SharedMemoryEntry {
                object_id,
                offset: 0,
                size: entry_size,
                backing_size,
                permission,
            }
        } else if let Some(backing) = self.memory.shared_backing(aligned_start, entry_size_usize)
        {
            SharedMemoryEntry {
                object_id: backing.object_id,
                offset: backing.offset,
                size: entry_size,
                backing_size: backing.backing_size,
                permission,
            }
        } else if self.memory.is_sealed_mapping(aligned_start, entry_size_usize) {
            return self.make_memory_entry_error(data, &ndr, KERN_PROTECTION_FAILURE);
        } else {
            // Default / MAP_MEM_VM_SHARE / MAP_MEM_NAMED_REUSE without a parent
            // entry: promote and share the existing source pages.
            let Ok((block_base, block_len)) =
                self.memory.shared_promotion_block(aligned_start, entry_size_usize)
            else {
                return self.make_memory_entry_error(data, &ndr, KERN_INVALID_ARGUMENT);
            };
            let (object_id, backing_size) = match self.allocate_shared_object(block_len) {
                Ok(values) => values,
                Err(kr) => return self.make_memory_entry_error(data, &ndr, kr),
            };
            let section = match self.open_shared_object(object_id, backing_size) {
                Ok(section) => section,
                Err(kr) => return self.make_memory_entry_error(data, &ndr, kr),
            };
            if let Err(err) = self.memory.promote_block_to_shared(
                block_base,
                block_len,
                backing_size,
                section.handle(),
                object_id,
            ) {
                return self.make_memory_entry_error(
                    data,
                    &ndr,
                    if matches!(err, crate::MemoryError::HostMappingOccupied { .. }) {
                        KERN_NO_SPACE
                    } else {
                        KERN_INVALID_ARGUMENT
                    },
                );
            }
            SharedMemoryEntry {
                object_id,
                offset: aligned_start - block_base,
                size: entry_size,
                backing_size,
                permission,
            }
        };

        let port_name = self.ports.allocate_send_right(PortKind::MemoryEntry);
        let Some(gid) = self.ports.object_gid(port_name) else {
            let _ = self.ports.consume_transfer(port_name, MACH_MSG_TYPE_MOVE_SEND, None);
            return self.make_memory_entry_error(data, &ndr, KERN_FAILURE);
        };
        if !self.register_memory_entry(gid, entry) {
            let _ = self.ports.consume_transfer(port_name, MACH_MSG_TYPE_MOVE_SEND, None);
            return self.make_memory_entry_error(data, &ndr, KERN_FAILURE);
        }
        if permission != 0 {
            self.note_firehose_memory_entry(port_name, address, size);
        }
        let mut reply = [0u8; 56];
        reply[0..4].copy_from_slice(&0x8000_0012u32.to_le_bytes());
        reply[4..8].copy_from_slice(&56u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(4817 + 100i32).to_le_bytes());
        reply[24..28].copy_from_slice(&1u32.to_le_bytes());
        reply[28..32].copy_from_slice(&port_name.to_le_bytes());
        reply[36..40].copy_from_slice(&(17u32 << 16).to_le_bytes());
        reply[40..48].copy_from_slice(&ndr);
        reply[48..56].copy_from_slice(&entry.size.to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// Maps a range of a shared memory entry into this worker's guest address
    /// space, validating entry bounds and VM protections.
    #[allow(clippy::too_many_arguments)]
    fn map_vm_memory_entry(
        &mut self,
        entry: SharedMemoryEntry,
        requested: u64,
        size: u64,
        mask: u64,
        flags: u64,
        object_offset: u64,
        cur_prot: u32,
        max_prot: u32,
    ) -> Result<u64, u64> {
        if size == 0 {
            return Err(KERN_INVALID_ARGUMENT);
        }
        let Some(size) = guest_size_usize(size) else {
            return Err(KERN_INVALID_ARGUMENT);
        };
        if !object_offset.is_multiple_of(GUEST_PAGE_SIZE)
            || object_offset
                .checked_add(size as u64)
                .is_none_or(|end| end > entry.size)
        {
            return Err(KERN_INVALID_ARGUMENT);
        }
        if cur_prot & !entry.permission != 0 {
            return Err(KERN_PROTECTION_FAILURE);
        }
        let effective_max = if max_prot == 0 {
            entry.permission
        } else {
            max_prot
        };
        if cur_prot & !effective_max != 0 {
            return Err(KERN_PROTECTION_FAILURE);
        }
        let section = self.open_shared_object(entry.object_id, entry.backing_size)?;
        let Some(abs_offset) = entry.offset.checked_add(object_offset) else {
            return Err(KERN_INVALID_ARGUMENT);
        };
        let mapped = if flags & VM_FLAGS_ANYWHERE != 0 {
            let Some(alignment) = vm_map_alignment(mask) else {
                return Err(KERN_INVALID_ARGUMENT);
            };
            self.memory
                .map_shared_object_anywhere(
                    size,
                    alignment,
                    section.handle(),
                    abs_offset,
                    entry.backing_size,
                    entry.object_id,
                )
                .map_err(|_| KERN_NO_SPACE)?
        } else {
            if requested == 0 || !requested.is_multiple_of(GUEST_PAGE_SIZE) {
                return Err(KERN_INVALID_ADDRESS);
            }
            if flags & VM_FLAGS_OVERWRITE != 0 {
                let _ = self.memory.unmap(requested, size);
            }
            self.memory
                .map_shared_object_fixed(
                    requested,
                    size,
                    section.handle(),
                    abs_offset,
                    entry.backing_size,
                    entry.object_id,
                )
                .map_err(|_| KERN_NO_SPACE)?;
            requested
        };
        if cur_prot != (VM_PROT_READ | VM_PROT_WRITE)
            && self.memory.protect(mapped, size, cur_prot).is_err()
        {
            let _ = self.memory.unmap(mapped, size);
            return Err(KERN_PROTECTION_FAILURE);
        }
        Ok(mapped)
    }

    /// Handles the MIG `mach_vm_map` kobject call (mach_vm subsystem id 4811).
    fn complete_mach_vm_map(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 100 || rcv_size < 44 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 100) else {
            return false;
        };
        let word = |off: usize| u32::from_le_bytes(req[off..off + 4].try_into().unwrap());
        let dword = |off: usize| u64::from_le_bytes(req[off..off + 8].try_into().unwrap());
        let object_name = word(28);
        let address_in = dword(48);
        let size = dword(56);
        let mask = dword(64);
        let flags = word(72) as u64;
        let object_offset = dword(76);
        let copy = word(84);
        // Callers such as libxpc pass VM_PROT_IS_LOCAL alongside the base
        // protection bits; only the base RWX bits affect the synthetic map.
        let cur_prot = word(88) & (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);
        let max_prot = word(92) & (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);
        let inheritance = word(96);
        let mut ndr = [0u8; 8];
        ndr.copy_from_slice(&req[40..48]);

        let result = if object_name != 0 {
            let gid = self.ports.object_gid(object_name).unwrap_or(0);
            if gid == 0 {
                Err(KERN_INVALID_ARGUMENT)
            } else if let Some(entry) = self.resolve_memory_entry(gid) {
                self.map_vm_memory_entry(
                    entry,
                    address_in,
                    size,
                    mask,
                    flags,
                    object_offset,
                    cur_prot,
                    max_prot,
                )
            } else if self.shared_memory_enabled {
                Err(KERN_INVALID_CAPABILITY)
            } else if object_offset != 0 {
                Err(KERN_INVALID_ARGUMENT)
            } else {
                // Legacy bridge-less memory-entry mapping: allocate local pages
                // and remember the association so unmaps can copy bytes back to
                // the owner through the bridge messages (old mock tests only).
                let _ = (copy, max_prot);
                match self.map_vm_anonymous(address_in, size, mask, flags, cur_prot) {
                    Ok(mapped) => {
                        self.shmem_mappings.push((gid, mapped, size));
                        Ok(mapped)
                    }
                    Err(kr) => Err(kr),
                }
            }
        } else if object_offset != 0 {
            Err(KERN_INVALID_ARGUMENT)
        } else {
            let _ = (copy, max_prot, inheritance);
            self.map_vm_anonymous(address_in, size, mask, flags, cur_prot)
        };
        let mut reply = vec![0u8; if result.is_ok() { 44 } else { 36 }];
        let reply_bits = 0x12u32; // MOVE_SEND_ONCE, simple reply
        let reply_size = reply.len() as u32;
        reply[0..4].copy_from_slice(&reply_bits.to_le_bytes());
        reply[4..8].copy_from_slice(&reply_size.to_le_bytes());
        reply[20..24].copy_from_slice(&(4811 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&ndr);
        match result {
            Ok(mapped) => {
                reply[36..44].copy_from_slice(&mapped.to_le_bytes());
            }
            Err(kr) => {
                reply[32..36].copy_from_slice(&(kr as u32).to_le_bytes());
            }
        }
        self.memory.write_bytes(data, &reply)
    }

    /// Synthesizes the complex `semaphore_create` reply (task subsystem id
    /// 3418), returning a fresh send right descriptor.
    fn complete_semaphore_create(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 40 || rcv_size < 40 {
            return false;
        }
        let value = if send_size >= 40 {
            self.memory
                .read_bytes(data + 36, 4)
                .map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                .unwrap_or(0)
        } else {
            0
        };
        let port_name = self.ports.allocate_send_right(PortKind::Semaphore);
        self.sync.semaphores.create(port_name, value);
        let mut reply = [0u8; 40];
        reply[0..4].copy_from_slice(&(0x8000_0012u32).to_le_bytes());
        reply[4..8].copy_from_slice(&40u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(3418 + 100i32).to_le_bytes());
        reply[24..28].copy_from_slice(&1u32.to_le_bytes());
        reply[28..32].copy_from_slice(&port_name.to_le_bytes());
        reply[36..40].copy_from_slice(&(17u32 << 16).to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// Destroys a Mach semaphore (task subsystem id 3419). libplatform sends
    /// the semaphore as a complex `MOVE_SEND` port descriptor; consuming that
    /// right and dropping the semaphore state matches XNU's lifetime.
    fn complete_semaphore_destroy(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 40 || rcv_size < 36 {
            return false;
        }
        let desc_count = self.memory.read_u32(data + 24).unwrap_or(0);
        let name = self.memory.read_u32(data + 28).unwrap_or(0);
        if desc_count == 0 || self.ports.kind(name) != Some(PortKind::Semaphore) {
            return self.mig_simple_reply(data, rcv_size, 3419, KERN_INVALID_RIGHT);
        }
        self.sync.semaphores.destroy(name);
        let _ = self.ports.deallocate(name);
        self.mig_simple_reply(data, rcv_size, 3419, KERN_SUCCESS)
    }

    /// Dispatches an IOKit MIG request (ids 2800-2890) through
    /// [`macsandbox_iokit::Iokit::handle_mig`] and writes its reply back into
    /// the caller's message buffer.
    ///
    /// Out-of-line reply blobs use pseudo addresses in the reply's
    /// `mach_msg_ool_descriptor_t`; we map a guest anon region per blob and
    /// patch the descriptor address so the caller sees a real guest VA.
    fn complete_iokit_mig(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 24 {
            return false;
        }
        let Some(request) = self
            .memory
            .read_bytes(data, send_size as usize)
            .map(|b| b.to_vec())
        else {
            return false;
        };
        // Forward the IOKit MIG call to the supervisor-hosted registry when a
        // Mach bridge is installed so every worker shares one IOKit object
        // namespace. Wake/notification port descriptors carry local Mach
        // names; record their global gids so the broker can rewrite them.
        let mut port_bindings = Vec::new();
        let mut ool_inputs = Vec::new();
        if request.len() >= 28
            && u32::from_le_bytes(request[0..4].try_into().unwrap()) & MACH_MSGH_BITS_COMPLEX != 0
        {
            let desc_count = u32::from_le_bytes(request[24..28].try_into().unwrap());
            if let Ok(parsed) = crate::mach_bridge::parse_port_descriptors(&request, desc_count) {
                for desc in parsed {
                    if desc.name < crate::ports::IOKIT_PORT_BASE
                        && !self.ports.is_iokit_service(desc.name)
                        && let Some(gid) = self.ports.object_gid(desc.name)
                        && gid != 0
                    {
                        port_bindings.push(crate::mach_bridge::IokitPortBinding {
                            offset: desc.offset as u32,
                            gid,
                        });
                    }
                }
            }
            // Collect out-of-line input payloads so OOL matching/path MIG
            // routines work against guest buffers.
            let mut pos = 28usize;
            for _ in 0..desc_count {
                if pos + 12 > request.len() {
                    break;
                }
                match request[pos + 11] {
                    0 => pos += 12,
                    1..=3 => {
                        if pos + 16 > request.len() {
                            break;
                        }
                        let address = u64::from_le_bytes(request[pos..pos + 8].try_into().unwrap());
                        let size =
                            u32::from_le_bytes(request[pos + 12..pos + 16].try_into().unwrap());
                        let blob = if size > 0 && size as usize <= MAX_MESSAGE_SIZE as usize {
                            self.memory
                                .read_bytes(address, size as usize)
                                .map(|b| b.to_vec())
                                .unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        ool_inputs.push(blob);
                        pos += 16;
                    }
                    4 => pos += 16,
                    _ => break,
                }
            }
        }
        let (mut reply, ool_blobs, mappings) = if let Some(bridged) =
            self.bridge_iokit_call(crate::mach_bridge::IokitMigRequest {
                request: request.clone(),
                port_bindings,
                ool_inputs: ool_inputs.clone(),
            }) {
            (bridged.reply, bridged.ool_blobs, bridged.mappings)
        } else {
            let reply = self.iokit.handle_mig_with_ool(&request, &ool_inputs);
            let blobs = self.iokit.take_ool_blobs();
            self.ensure_local_iokit_surface_backings();
            let mut mappings = self.iokit.surface_mappings();
            mappings.extend(self.iokit.take_iogpu_mappings());
            (reply, blobs, mappings)
        };
        self.apply_iogpu_mappings(&mappings);
        self.drain_local_iokit_notifications();
        if self.trace && trace_detail_enabled() {
            let len = reply.len().min(128);
            let head = &reply[..len];
            let hex: String = head.iter().map(|b| format!("{b:02x}")).collect();
            let ret = if reply.len() >= 36 {
                u32::from_le_bytes(reply[32..36].try_into().unwrap())
            } else {
                0
            };
            trace_detail(format_args!(
                "iokit reply id={} size={} ret={ret:#x} bytes={hex}",
                if request.len() >= 24 {
                    i32::from_le_bytes(request[20..24].try_into().unwrap())
                } else {
                    0
                },
                reply.len()
            ));
        }
        if reply.is_empty() || reply.len() > rcv_size as usize {
            return false;
        }
        for (pseudo, blob) in ool_blobs {
            let len = blob.len().max(1) as u64;
            let size = len.div_ceil(GUEST_PAGE_SIZE) * GUEST_PAGE_SIZE;
            let Ok(address) = self.memory.map_anon(size as usize, 0) else {
                return false;
            };
            if !self.memory.write_bytes(address, &blob) {
                return false;
            }
            let needle = pseudo.to_le_bytes();
            let replacement = address.to_le_bytes();
            let mut offset = 0usize;
            while offset + 8 <= reply.len() {
                if reply[offset..offset + 8] == needle {
                    reply[offset..offset + 8].copy_from_slice(&replacement);
                    offset += 8;
                } else {
                    offset += 1;
                }
            }
        }
        // Port descriptors returned by IOKit name synthetic IOKit object ports.
        // Register each returned right in the local port table so callers can
        // deallocate, transfer or pass them in later Mach messages.
        if reply.len() >= 28
            && u32::from_le_bytes(reply[0..4].try_into().unwrap()) & MACH_MSGH_BITS_COMPLEX != 0
        {
            let count = u32::from_le_bytes(reply[24..28].try_into().unwrap()) as usize;
            let mut pos = 28usize;
            for _ in 0..count {
                if pos + 12 > reply.len() {
                    break;
                }
                let kind = reply[pos + 11];
                match kind {
                    0 => {
                        let name = u32::from_le_bytes(reply[pos..pos + 4].try_into().unwrap());
                        if name >= crate::ports::IOKIT_PORT_BASE {
                            self.ports
                                .ensure_iokit_port_name(name, MACH_MSG_TYPE_MOVE_SEND);
                        }
                        pos += 12;
                    }
                    1..=3 => {
                        if pos + 16 > reply.len() {
                            break;
                        }
                        pos += 16;
                    }
                    4 => {
                        if pos + 16 > reply.len() {
                            break;
                        }
                        let name =
                            u32::from_le_bytes(reply[pos + 12..pos + 16].try_into().unwrap());
                        if name >= crate::ports::IOKIT_PORT_BASE {
                            self.ports
                                .ensure_iokit_port_name(name, MACH_MSG_TYPE_MOVE_SEND);
                        }
                        pos += 16;
                    }
                    _ => break,
                }
            }
        }
        // io_connect_method scalar outputs may carry synthetic IOKit port
        // names (for example IOSurface CreateMachPort selector 35). Ensure
        // those names exist in the local port namespace.
        if request.len() >= 24
            && i32::from_le_bytes(request[20..24].try_into().unwrap()) == 2865
            && reply.len() >= 40
            && u32::from_le_bytes(reply[0..4].try_into().unwrap()) & MACH_MSGH_BITS_COMPLEX == 0
            && u32::from_le_bytes(reply[32..36].try_into().unwrap()) == 0
        {
            let inband_len =
                u32::from_le_bytes(reply[36..40].try_into().unwrap()) as usize;
            let mut pos = 40 + ((inband_len + 3) & !3);
            if pos + 4 <= reply.len() {
                let scalar_len =
                    u32::from_le_bytes(reply[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                for _ in 0..scalar_len {
                    if pos + 8 > reply.len() {
                        break;
                    }
                    let value = u64::from_le_bytes(reply[pos..pos + 8].try_into().unwrap());
                    let raw = value as u32;
                    if u64::from(raw) == value && raw >= crate::ports::IOKIT_PORT_BASE {
                        self.ports
                            .ensure_iokit_port_name(raw, MACH_MSG_TYPE_COPY_SEND);
                    }
                    pos += 8;
                }
            }
        }
        self.memory.write_bytes(data, &reply)
    }
}

#[cfg(test)]
mod firehose_tests {
    use super::*;
    use crate::abi::{
        MACH_MSG_TYPE_MOVE_RECEIVE, MACH_MSG_TYPE_MOVE_SEND, MPO_CONTEXT_AS_GUARD,
        MPO_INSERT_SEND_RIGHT,
    };
    use crate::mach_bridge::{MACH_MSG_DESC_PORT, ParsedDescriptor};

    fn log_header(id: i32, local: u32) -> MachMsgHeader {
        MachMsgHeader {
            bits: MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8),
            size: 24,
            remote: 0,
            local,
            voucher: 0,
            id,
        }
    }

    fn descriptor(name: u32, disposition: u32) -> ParsedDescriptor {
        ParsedDescriptor {
            offset: 28,
            descriptor_offset: 24,
            name,
            disposition,
            kind: MACH_MSG_DESC_PORT,
            guarded_context: None,
            guard_flags: 0,
            address: 0,
            size: 0,
            count: 0,
            deallocate: false,
            copy: 0,
        }
    }

    #[test]
    fn firehose_register_moves_push_port_to_synthetic_logger() {
        let mut kernel = Kernel::new();
        kernel.ports.set_node_id(1000);
        let port = kernel.ports.construct_port(
            MPO_CONTEXT_AS_GUARD | MPO_INSERT_SEND_RIGHT,
            1,
            0x1234_5678,
        );
        assert!(kernel.ports.has_receive(port));
        assert!(kernel.ports.has_send(port));
        let object_id = kernel.ports.object_id_for_name(port).expect("object id");
        let h = log_header(crate::syslog::FIREHOSE_REGISTER_MIG_ID, 0);
        let descriptors = [descriptor(port, MACH_MSG_TYPE_MOVE_RECEIVE)];
        assert_eq!(
            kernel.try_synthetic_log_mig(&h, &[0u8; 24], &descriptors),
            KERN_SUCCESS
        );
        // The receive right moved to the synthetic logger node; the client
        // keeps its send right so subsequent push MIG calls are routed to the
        // synthetic logger handler. The guard/context is cleared by the move.
        assert!(!kernel.ports.has_receive(port));
        assert!(kernel.ports.has_send(port));
        assert_eq!(
            kernel.ports.object_owner_node(object_id),
            Some(crate::syslog::SYSLOG_SYNTHETIC_NODE)
        );
        assert_eq!(kernel.ports.object_context(port), Some(0));

        // A MOVE_SEND memory-entry style right is consumed from the client.
        let moved = kernel.ports.construct_port(MPO_INSERT_SEND_RIGHT, 1, 0);
        let h = log_header(crate::syslog::FIREHOSE_REGISTER_MIG_ID, 0);
        let descriptors = [descriptor(moved, MACH_MSG_TYPE_MOVE_SEND)];
        assert_eq!(
            kernel.try_synthetic_log_mig(&h, &[0u8; 24], &descriptors),
            KERN_SUCCESS
        );
        assert!(!kernel.ports.has_send(moved));
    }

    #[test]
    fn firehose_replies_have_mig_expected_shapes() {
        let mut kernel = Kernel::new();
        kernel.ports.set_node_id(1000);
        let reply = kernel.ports.allocate_receive(PortKind::Generic);

        // should_send_strings: RetCode + out boolean -> 40 bytes.
        let h = log_header(crate::syslog::FIREHOSE_SHOULD_SEND_STRINGS_MIG_ID, reply);
        assert_eq!(
            kernel.try_synthetic_log_mig(&h, &[0u8; 24], &[]),
            KERN_SUCCESS
        );
        let msg = kernel
            .ports
            .dequeue_message_for(reply)
            .expect("should_send_strings reply");
        assert_eq!(u32::from_le_bytes(msg.bytes[4..8].try_into().unwrap()), 40);
        assert_eq!(i32::from_le_bytes(msg.bytes[20..24].try_into().unwrap()), 11704);
        assert_eq!(u32::from_le_bytes(msg.bytes[32..36].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(msg.bytes[36..40].try_into().unwrap()), 0);

        // push_and_wait: RetCode + 16-byte push_reply + boolean -> 56 bytes.
        let h = log_header(crate::syslog::FIREHOSE_PUSH_AND_WAIT_MIG_ID, reply);
        assert_eq!(
            kernel.try_synthetic_log_mig(&h, &[0u8; 24], &[]),
            KERN_SUCCESS
        );
        let msg = kernel
            .ports
            .dequeue_message_for(reply)
            .expect("push_and_wait reply");
        assert_eq!(u32::from_le_bytes(msg.bytes[4..8].try_into().unwrap()), 56);
        assert_eq!(i32::from_le_bytes(msg.bytes[20..24].try_into().unwrap()), 11701);
        assert_eq!(u32::from_le_bytes(msg.bytes[32..36].try_into().unwrap()), 0);
        assert_eq!(&msg.bytes[36..56], &[0u8; 20]);

        // One-way push_async must not enqueue a reply.
        let h = log_header(crate::syslog::FIREHOSE_PUSH_ASYNC_MIG_ID, reply);
        assert_eq!(
            kernel.try_synthetic_log_mig(&h, &[0u8; 24], &[]),
            KERN_SUCCESS
        );
        assert!(kernel.ports.dequeue_message_for(reply).is_none());

        // get_logging_prefs: complex reply with a memory-entry port and size.
        let h = log_header(crate::syslog::FIREHOSE_GET_LOGGING_PREFS_MIG_ID, reply);
        assert_eq!(
            kernel.try_synthetic_log_mig(&h, &[0u8; 24], &[]),
            KERN_SUCCESS
        );
        let msg = kernel
            .ports
            .dequeue_message_for(reply)
            .expect("get_logging_prefs reply");
        assert_eq!(u32::from_le_bytes(msg.bytes[4..8].try_into().unwrap()), 56);
        assert_eq!(i32::from_le_bytes(msg.bytes[20..24].try_into().unwrap()), 11703);
        assert_eq!(u32::from_le_bytes(msg.bytes[24..28].try_into().unwrap()), 1);
        let mem_port = u32::from_le_bytes(msg.bytes[28..32].try_into().unwrap());
        assert!(kernel.ports.is_valid(mem_port));
        assert_eq!(
            u64::from_le_bytes(msg.bytes[48..56].try_into().unwrap()),
            0x4000
        );
    }
}

