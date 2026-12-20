//! Mach trap table (negative `x16`; trap number is `-x16`).
//!
//! Mach traps return a `kern_return_t` (or port name for the port-returning
//! traps) in `x0` only and never set the BSD carry flag.
//!
//! Implemented here:
//! * VM traps are delegated to [`super::vm`].
//! * Time traps (-89, -90) to [`super::time`].
//! * Yield/`pfz_exit` traps to [`super::thread`].
//! * Port name bookkeeping (-16, -18, -19, -20, -21, -22, -23, -24, -25, -26,
//!   -27, -28, -29, -50, -76) and simple timer (-91..-95), activity-id (-43)
//!   and `pid_for_task` (-46) traps.
//! * `mach_msg_trap` (-31), `mach_msg_overwrite_trap` (-32) and
//!   `mach_msg2_trap` (-47) are deliberate stubs: they decode what they can,
//!   record the request in the unimplemented map / `last_unimplemented`, and
//!   return `KERN_FAILURE`. Message IPC is the next layer.
//!
//! Everything else returns `KERN_INVALID_ARGUMENT` and is counted under its
//! canonical trap name (or `mach#-N` when not in the XNU trap table).

use macsandbox_arch::GuestState;

use super::{TrapKind, mach_trap_name, return_mach, write_u32, write_u64};
use crate::abi::*;
use crate::ports::{HOST_SELF_PORT, TASK_SELF_PORT, THREAD_SELF_PORT};
use crate::{Kernel, SyscallOutcome};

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
            MACH_PORT_MOVE_MEMBER => self.mach_port_set_op(state, 2),
            MACH_PORT_INSERT_RIGHT => self.mach_port_insert_right(state),
            MACH_PORT_INSERT_MEMBER => self.mach_port_set_op(state, 2),
            MACH_PORT_EXTRACT_MEMBER => self.mach_port_set_op(state, 2),
            MACH_PORT_CONSTRUCT => self.mach_port_construct(state),
            MACH_PORT_DESTRUCT => self.mach_port_destruct(state),
            MACH_PORT_TYPE => self.mach_port_type(state),
            MACH_REPLY_PORT => {
                let name = self.ports.allocate();
                return_mach(state, name as u64);
            }
            MACH_THREAD_SELF => return_mach(state, THREAD_SELF_PORT as u64),
            MACH_TASK_SELF => return_mach(state, TASK_SELF_PORT as u64),
            MACH_HOST_SELF => return_mach(state, HOST_SELF_PORT as u64),
            MACH_THREAD_GET_SPECIAL_REPLY_PORT => {
                // A fresh name each call is enough for accounting; a cached
                // per-thread special reply port can replace this later.
                let name = self.ports.allocate();
                return_mach(state, name as u64);
            }

            // -- Mach message IPC: stubs that report clearly what was asked --
            MACH_MSG_TRAP => self.mach_msg_stub(state, 31, "mach_msg_trap"),
            MACH_MSG_OVERWRITE_TRAP => self.mach_msg_stub(state, 32, "mach_msg_overwrite_trap"),
            MACH_MSG2_TRAP => self.mach_msg2_stub(state),

            // -- activity id / task queries --
            MACH_GENERATE_ACTIVITY_ID => self.mach_generate_activity_id(state),
            MACH_PID_FOR_TASK => self.mach_pid_for_task(state),

            // -- yield / PFZ --
            MACH_SWTCH_PRI | MACH_SWTCH | MACH_THREAD_SWITCH => {
                self.handle_mach_yield(state);
            }
            MACH_PFZ_EXIT => self.handle_pfz_exit(state),

            // -- time --
            MACH_TIMEBASE_INFO => self.handle_mach_timebase_info(state),
            MACH_WAIT_UNTIL => self.handle_mach_wait_until(state),

            // -- mk_timer: names exist, but timers never fire yet --
            MACH_MK_TIMER_CREATE => {
                let name = self.ports.allocate();
                return_mach(state, name as u64);
            }
            MACH_MK_TIMER_DESTROY
            | MACH_MK_TIMER_ARM
            | MACH_MK_TIMER_CANCEL
            | MACH_MK_TIMER_ARM_LEEWAY => {
                return_mach(state, KERN_SUCCESS);
            }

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
        if name_ptr == 0 {
            return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        }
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
        self.ports.deallocate(state.x[1] as u32);
        return_mach(state, KERN_SUCCESS);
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
    /// poly_poly)`.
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
    /// (-22), `extract_member` (-23). Port-set membership is not tracked; both
    /// names must exist.
    fn mach_port_set_op(&mut self, state: &mut GuestState, _kind: u32) {
        if !self.is_self_task(state.x[0]) {
            return_mach(state, KERN_INVALID_TASK);
            return;
        }
        let a = state.x[1] as u32;
        let b = state.x[2] as u32;
        let kr = if self.ports.is_valid(a) && self.ports.is_valid(b) {
            KERN_SUCCESS
        } else {
            KERN_INVALID_NAME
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
        let name_ptr = state.x[3];
        if name_ptr == 0 {
            return_mach(state, KERN_INVALID_ARGUMENT);
            return;
        }
        let name = self.ports.allocate();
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
        let name = state.x[1] as u32;
        if name == MACH_PORT_NULL {
            return_mach(state, KERN_SUCCESS);
        }
        if name == MACH_PORT_DEAD || self.ports.is_valid(name) {
            self.ports.deallocate(name);
            return_mach(state, KERN_SUCCESS);
        } else {
            return_mach(state, KERN_INVALID_NAME);
        }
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
                let kr = if type_ptr == 0 || write_u32(self, type_ptr, port_type) {
                    KERN_SUCCESS
                } else {
                    KERN_INVALID_ADDRESS
                };
                return_mach(state, kr);
            }
            Err(kr) => return_mach(state, kr),
        }
    }

    // -- misc traps ----------------------------------------------------------

    /// `mach_generate_activity_id` (-43): `(count, activity_id*)`.
    fn mach_generate_activity_id(&mut self, state: &mut GuestState) {
        let count = state.x[0] as i32;
        let id_ptr = state.x[1];
        if count <= 0 || count > 0x1_0000 || id_ptr == 0 {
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

    // -- Mach message stubs --------------------------------------------------

    /// `mach_msg_trap` (-31) / `mach_msg_overwrite_trap` (-32).
    ///
    /// Arguments: `(msg*, option, send_size, rcv_size, rcv_name, timeout,
    /// notify)` (overwrite adds `rcv_msg*`). No IPC is delivered yet; decode
    /// the message header when readable, record it, and return `KERN_FAILURE`.
    fn mach_msg_stub(&mut self, state: &mut GuestState, trap: u32, name: &'static str) {
        let msg_ptr = state.x[0];
        let option = state.x[1];
        let send_size = state.x[2];
        let rcv_size = state.x[3];
        let rcv_name = state.x[4];
        let timeout = state.x[5];
        let mut detail = format!(
            "msg={msg_ptr:#x} option={option:#x} send_size={send_size:#x} rcv_size={rcv_size:#x} rcv_name={rcv_name:#x} timeout={timeout}"
        );
        if msg_ptr != 0
            && let Some(bytes) = self.memory.read_bytes(msg_ptr, 24)
        {
            let bits = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            let remote = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
            let local = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
            let voucher = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let id = i32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            detail.push_str(&format!(
                " header{{bits={bits:#x} size={size} remote={remote:#x} local={local:#x} voucher={voucher:#x} id={id}}}"
            ));
        }
        self.note_unimplemented(TrapKind::Mach, trap as i64, name, state, Some(detail));
        return_mach(state, KERN_FAILURE);
    }

    /// `mach_msg2_trap` (-47): 8 packed arguments:
    /// `(data, options, msgh_bits_and_send_size, msgh_remote_and_local_port,
    /// msgh_voucher_and_id, desc_count_and_rcv_name, rcv_size_and_priority,
    /// timeout)`. Stubbed like `mach_msg_trap`.
    fn mach_msg2_stub(&mut self, state: &mut GuestState) {
        let data = state.x[0];
        let options = state.x[1];
        let bits_and_send_size = state.x[2];
        let remote_and_local = state.x[3];
        let voucher_and_id = state.x[4];
        let desc_count_and_rcv_name = state.x[5];
        let rcv_size_and_priority = state.x[6];
        let timeout = state.x[7];
        let detail = format!(
            "data={data:#x} options={options:#x} bits={:#x} send_size={} remote={:#x} local={:#x} voucher={:#x} id={} desc_count={} rcv_name={:#x} rcv_size={} priority={} timeout={}",
            bits_and_send_size as u32,
            (bits_and_send_size >> 32) as u32,
            remote_and_local as u32,
            (remote_and_local >> 32) as u32,
            voucher_and_id as u32,
            (voucher_and_id >> 32) as i32,
            (desc_count_and_rcv_name >> 32) as u32,
            desc_count_and_rcv_name as u32,
            (rcv_size_and_priority >> 32) as u32,
            rcv_size_and_priority as u32,
            timeout
        );
        self.note_unimplemented(
            TrapKind::Mach,
            MACH_MSG2_TRAP as i64,
            "mach_msg2_trap",
            state,
            Some(detail),
        );
        return_mach(state, KERN_FAILURE);
    }
}
