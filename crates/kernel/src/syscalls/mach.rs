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
        let send_size = (bits_and_send_size >> 32) as u32;
        let rcv_size = (rcv_size_and_priority & 0xffff_ffff) as u32;
        let msg_id = (voucher_and_id >> 32) as i32;
        // Kernel-object (MIG) call to the host port, sent as a combined
        // send+receive with a reply port. We synthesize the handful of host
        // MIG replies the startup path needs.
        if (options & 0x2_0000_0000) != 0 && (options & 0x3) == 0x3 {
            if msg_id == 200 && self.complete_host_info(data, send_size, rcv_size) {
                return_mach(state, KERN_SUCCESS);
                return;
            }
            if msg_id == 206 && self.complete_host_get_clock_service(data, send_size, rcv_size) {
                return_mach(state, KERN_SUCCESS);
                return;
            }
            if msg_id == 3418 && self.complete_semaphore_create(data, send_size, rcv_size) {
                return_mach(state, KERN_SUCCESS);
                return;
            }
            if msg_id == 3409 && self.complete_task_get_special_port(data, send_size, rcv_size) {
                return_mach(state, KERN_SUCCESS);
                return;
            }
            if msg_id == 3405 && self.complete_task_info(data, send_size, rcv_size) {
                return_mach(state, KERN_SUCCESS);
                return;
            }
            if msg_id == 3410 && self.complete_task_set_special_port(data, send_size, rcv_size) {
                return_mach(state, KERN_SUCCESS);
                return;
            }
            if msg_id == 4811 && self.complete_mach_vm_map(data, send_size, rcv_size) {
                return_mach(state, KERN_SUCCESS);
                return;
            }
            if msg_id == 4822
                && self.complete_mach_vm_deferred_reclamation_allocate(data, send_size, rcv_size)
            {
                return_mach(state, KERN_SUCCESS);
                return;
            }
            // task_restartable subsystem (8000): libobjc registers restartable
            // PC ranges at startup. Accept the registration and synchronization
            // as no-ops; the sandbox never injects restart ASTs.
            if (msg_id == 8000 || msg_id == 8001)
                && self.complete_simple_success_reply(data, rcv_size, msg_id)
            {
                return_mach(state, KERN_SUCCESS);
                return;
            }
        }
        let mut detail = format!(
            "data={data:#x} options={options:#x} bits={:#x} send_size={} remote={:#x} local={:#x} voucher={:#x} id={} desc_count={} rcv_name={:#x} rcv_size={} priority={} timeout={}",
            bits_and_send_size as u32,
            send_size,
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
        if data != 0
            && let Some(bytes) = self.memory.read_bytes(data, (send_size as usize).min(256))
        {
            let mut hex = String::with_capacity(bytes.len() * 2);
            for byte in bytes {
                use std::fmt::Write as _;
                let _ = write!(hex, "{byte:02x}");
            }
            detail.push_str(&format!(" send_hex={hex}"));
        }
        self.note_unimplemented(
            TrapKind::Mach,
            MACH_MSG2_TRAP as i64,
            "mach_msg2_trap",
            state,
            Some(detail),
        );
        return_mach(state, KERN_FAILURE);
    }

    /// Synthesizes the reply to a `host_info` MIG kobject call (`mach_host`
    /// subsystem message id 200) in-place in the caller's send/receive buffer.
    ///
    /// Request layout: header (24), NDR (8), `flavor` (4), `count` (4).
    /// Reply layout: header (24), NDR (8), `RetCode` (4), `count` (4), data.
    fn complete_host_info(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 40 || rcv_size < 72 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 40) else {
            return false;
        };
        let flavor = i32::from_le_bytes([req[32], req[33], req[34], req[35]]);
        let count = u32::from_le_bytes([req[36], req[37], req[38], req[39]]);
        let mut reply = vec![0u8; 72];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes()); // MOVE_SEND_ONCE
        reply[4..8].copy_from_slice(&72u32.to_le_bytes());
        reply[20..24].copy_from_slice(&300i32.to_le_bytes()); // id + 100
        // NDR_record: int_rep = little endian.
        reply[28] = 1;
        // RetCode = KERN_SUCCESS (offset 32..36).
        if flavor == 5 {
            // HOST_PRIORITY_INFO: eight priorities, mirroring xnu host.c.
            let priorities: [i32; 8] = [80, 80, 64, 31, 0, 0, 0, 79];
            let out_count = count.min(8);
            reply[36..40].copy_from_slice(&out_count.to_le_bytes());
            for (i, value) in priorities.iter().take(out_count as usize).enumerate() {
                let off = 40 + i * 4;
                reply[off..off + 4].copy_from_slice(&value.to_le_bytes());
            }
        } else if flavor == 1 {
            // HOST_BASIC_INFO: one CPU, arm64e, 8 GiB RAM.
            let basic: [i32; 10] = [
                1,
                1,
                0x7fff_f000,
                CPU_TYPE_ARM64,
                CPU_SUBTYPE_ARM64E,
                0,
                1,
                1,
                1,
                1,
            ];
            let out_count = count.min(basic.len() as u32);
            reply[36..40].copy_from_slice(&out_count.to_le_bytes());
            let mut off = 40;
            for value in basic.iter().take(out_count as usize) {
                reply[off..off + 4].copy_from_slice(&value.to_le_bytes());
                off += 4;
            }
            if out_count == basic.len() as u32 {
                let size = off + 8;
                reply[4..8].copy_from_slice(&(size as u32).to_le_bytes());
                reply.resize(size, 0);
                reply[off..off + 8].copy_from_slice(&(8u64 << 30).to_le_bytes());
            }
        } else {
            // Unsupported flavor: return KERN_FAILURE.
            reply[32..36].copy_from_slice(&5u32.to_le_bytes());
        }
        if !self.memory.write_bytes(data, &reply) {
            return false;
        }
        true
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
        let port_name = self.ports.allocate();
        let mut reply = [0u8; 40];
        reply[0..4].copy_from_slice(&(0x8000_0012u32).to_le_bytes());
        reply[4..8].copy_from_slice(&40u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(206 + 100i32).to_le_bytes());
        reply[24..28].copy_from_slice(&1u32.to_le_bytes()); // descriptor count
        // mach_msg_port_descriptor_t at offset 28:
        // name, pad1, then pad2:16 | disposition:8 (MOVE_SEND=17) | type:8 (PORT=0).
        reply[28..32].copy_from_slice(&port_name.to_le_bytes());
        reply[36..40].copy_from_slice(&(17u32 << 16).to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// Builds a minimal simple `mig_reply_error_t` (header + NDR + RetCode)
    /// with `KERN_SUCCESS` for routines without out parameters.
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

    /// Synthesizes the complex `task_get_special_port` reply (task subsystem
    /// id 3409) with a send-right descriptor for the requested special port.
    fn complete_task_get_special_port(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 36 || rcv_size < 40 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 36) else {
            return false;
        };
        let which = u32::from_le_bytes([req[32], req[33], req[34], req[35]]);
        let port_name = match which {
            1 => TASK_SELF_PORT,
            2 => HOST_SELF_PORT,
            _ => {
                if let Some(&name) = self.special_ports.get(&which) {
                    name
                } else {
                    let name = self.ports.allocate();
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
        reply[20..24].copy_from_slice(&(3409 + 100i32).to_le_bytes());
        reply[24..28].copy_from_slice(&1u32.to_le_bytes());
        reply[28..32].copy_from_slice(&port_name.to_le_bytes());
        reply[36..40].copy_from_slice(&(17u32 << 16).to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }

    /// Synthesizes the simple success reply for `task_set_special_port`
    /// (task subsystem id 3410). The request is complex (one COPY_SEND port
    /// descriptor), so its NDR record starts at offset 40 rather than 24.
    fn complete_task_set_special_port(&mut self, data: u64, send_size: u32, rcv_size: u32) -> bool {
        if data == 0 || send_size < 52 || rcv_size < 36 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 52) else {
            return false;
        };
        let port_name = u32::from_le_bytes([req[28], req[29], req[30], req[31]]);
        let which = u32::from_le_bytes([req[48], req[49], req[50], req[51]]);
        self.special_ports.insert(which, port_name);
        let mut reply = [0u8; 36];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&36u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(3410 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&req[40..48]);
        self.memory.write_bytes(data, &reply)
    }

    /// Handles the MIG `task_info` call (task subsystem id 3405).
    ///
    /// Currently answers `TASK_AUDIT_TOKEN` (flavor 15); the startup path
    /// compares the returned pid and requires a non-zero pidversion.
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
            let token: [u32; 8] = [
                0xffff_ffff,
                self.euid,
                self.egid,
                self.uid,
                self.gid,
                self.pid as u32,
                100_000,
                1,
            ];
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
    /// ring. Allocates a zeroed ring mapping large enough for `max_len`
    /// entries and reports a 10s sampling period.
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
                // 10 seconds, matching vm_reclaim_sampling_period_ns; the
                // kernel timebase is 1:1 nanoseconds in this sandbox.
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

    /// Handles the MIG `mach_vm_map` kobject call (mach_vm subsystem id 4811)
    /// used by libSystem when the fast `_kernelrpc_mach_vm_map_trap` path does
    /// not apply (e.g. non-default max protection or inheritance).
    ///
    /// Request layout: header (24), complex body descriptor count (4), one
    /// port descriptor (12), NDR (8), inout address (8), size (8), mask (8),
    /// flags (4), object offset (8), copy (4), cur_protection (4),
    /// max_protection (4), inheritance (4); total 100 bytes.
    /// Reply: simple 44-byte success with the out address, or 36-byte error.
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
        let cur_prot = word(88);
        let max_prot = word(92);
        let inheritance = word(96);
        let mut ndr = [0u8; 8];
        ndr.copy_from_slice(&req[40..48]);

        let result = if object_name != 0 || object_offset != 0 {
            // No memory-object backing is available in the sandbox.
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
        // Copy the NDR record from the request (offset 40..48).
        reply[24..32].copy_from_slice(&ndr);
        match result {
            Ok(mapped) => {
                // RetCode = KERN_SUCCESS at offset 32, out address at 36.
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
        let port_name = self.ports.allocate();
        let mut reply = [0u8; 40];
        reply[0..4].copy_from_slice(&(0x8000_0012u32).to_le_bytes());
        reply[4..8].copy_from_slice(&40u32.to_le_bytes());
        reply[20..24].copy_from_slice(&(3418 + 100i32).to_le_bytes());
        reply[24..28].copy_from_slice(&1u32.to_le_bytes());
        reply[28..32].copy_from_slice(&port_name.to_le_bytes());
        reply[36..40].copy_from_slice(&(17u32 << 16).to_le_bytes());
        self.memory.write_bytes(data, &reply)
    }
}
