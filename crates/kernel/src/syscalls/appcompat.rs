//! Compatibility additions for real-world BSD/Mach clients.
//!
//! This module implements the host-statistics and task-info MIG flavors that
//! common macOS command-line tools (ps, top, lsof, Swift/Foundation runtimes)
//! query. It lives in its own file so it can be merged independently from the
//! core Mach trap implementation.

use crate::Kernel;
use crate::abi::*;
use std::time::Duration;

const PAGE_SIZE: u64 = 16 * 1024;
const TOTAL_PAGES: u32 = ((8u64 << 30) / PAGE_SIZE) as u32; // 8 GiB / 16 KiB

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_i32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_time_value(out: &mut Vec<u8>, sec: i64, usec: i32) {
    put_i32(out, sec as i32);
    put_i32(out, usec);
}

impl Kernel {
    /// Builds a MIG reply for a host statistics routine.
    #[allow(clippy::too_many_arguments)]
    fn host_stats_reply(
        &mut self,
        data: u64,
        rcv_size: u32,
        request_id: i32,
        ndr: &[u8; 8],
        status: u64,
        count: u32,
        payload: &[u8],
    ) -> bool {
        let size = 40usize + if status == KERN_SUCCESS { payload.len() } else { 0 };
        if size > rcv_size as usize {
            return false;
        }
        let mut reply = vec![0u8; size];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&(size as u32).to_le_bytes());
        reply[20..24].copy_from_slice(&(request_id + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(ndr);
        reply[32..36].copy_from_slice(&(status as u32).to_le_bytes());
        reply[36..40].copy_from_slice(&count.to_le_bytes());
        if status == KERN_SUCCESS {
            reply[40..].copy_from_slice(payload);
        }
        self.memory.write_bytes(data, &reply)
    }

    /// `host_statistics` (201) and `host_statistics64` (202) MIG routines.
    pub(crate) fn complete_host_statistics(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
        is64: bool,
    ) -> bool {
        if data == 0 || send_size < 40 || rcv_size < 40 {
            return false;
        }
        let Some(req) = self.memory.read_bytes(data, 40).map(|b| b.to_vec()) else {
            return false;
        };
        let flavor = i32::from_le_bytes([req[32], req[33], req[34], req[35]]);
        let count = u32::from_le_bytes([req[36], req[37], req[38], req[39]]);
        let mut ndr = [0u8; 8];
        ndr.copy_from_slice(&req[24..32]);
        ndr[4] = 1; // NDR int_rep little-endian
        let request_id = if is64 { 202 } else { 201 };

        let mut payload = Vec::new();
        let mut out_count = 0u32;
        let mut status: u64 = KERN_SUCCESS;
        let mut handled = true;
        match flavor {
            // HOST_LOAD_INFO: avenrun[3], mach_factor[3]
            1 => {
                if count < 6 {
                    status = KERN_FAILURE;
                } else {
                    for _ in 0..3 {
                        put_i32(&mut payload, 0);
                    }
                    for _ in 0..3 {
                        put_i32(&mut payload, 0);
                    }
                    out_count = 6;
                }
            }
            // HOST_VM_INFO
            2 if !is64 => {
                let required = 15u32;
                if count < 3 {
                    status = KERN_FAILURE;
                } else {
                    let free = TOTAL_PAGES / 2;
                    let active = TOTAL_PAGES / 4;
                    let inactive = TOTAL_PAGES / 8;
                    let wire = TOTAL_PAGES / 8;
                    let speculative = 1024u32.min(free);
                    let fields: [u32; 15] = [
                        free, active, inactive, wire, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, speculative,
                    ];
                    let emit = if count >= required { required } else { count };
                    for value in fields.iter().take(emit as usize) {
                        put_u32(&mut payload, *value);
                    }
                    out_count = emit;
                }
            }
            // HOST_CPU_LOAD_INFO: cpu_ticks[CPU_STATE_MAX]
            3 => {
                if count < 4 {
                    status = KERN_FAILURE;
                } else {
                    let ticks = (self.absolute_time_ticks() & 0xffff_ffff) as u32;
                    put_u32(&mut payload, ticks / 4);
                    put_u32(&mut payload, ticks / 16);
                    put_u32(&mut payload, ticks.saturating_mul(2));
                    put_u32(&mut payload, 0);
                    out_count = 4;
                }
            }
            // HOST_VM_INFO64: vm_statistics64
            4 if is64 => {
                if count < 16 {
                    status = KERN_FAILURE;
                } else {
                    let full = count >= 40;
                    let free = TOTAL_PAGES / 2;
                    let active = TOTAL_PAGES / 4;
                    let inactive = TOTAL_PAGES / 8;
                    let wire = TOTAL_PAGES / 8;
                    // First four natural_t counts.
                    put_u32(&mut payload, free);
                    put_u32(&mut payload, active);
                    put_u32(&mut payload, inactive);
                    put_u32(&mut payload, wire);
                    // Nine 64-bit lifetime counters through purges.
                    for _ in 0..9 {
                        put_u64(&mut payload, 0);
                    }
                    put_u32(&mut payload, 0); // purgeable_count
                    put_u32(&mut payload, 1024u32.min(free)); // speculative_count
                    if full {
                        put_u64(&mut payload, 0); // decompressions
                        put_u64(&mut payload, 0); // compressions
                        put_u64(&mut payload, 0); // swapins
                        put_u64(&mut payload, 0); // swapouts
                        put_u32(&mut payload, 0); // compressor_page_count
                        put_u32(&mut payload, 0); // throttled_count
                        put_u32(&mut payload, 0); // external_page_count
                        put_u32(&mut payload, active + wire); // internal_page_count
                        put_u64(&mut payload, 0); // total_uncompressed...
                        put_u64(&mut payload, 0); // swapped_count
                        out_count = 40;
                    } else {
                        out_count = 16;
                    }
                }
            }
            // HOST_EXTMOD_INFO64: six int64 counters
            5 if is64 => {
                if count < 12 {
                    status = KERN_FAILURE;
                } else {
                    for _ in 0..6 {
                        put_u64(&mut payload, 0);
                    }
                    out_count = 12;
                }
            }
            // HOST_SCHED_INFO (other host_info flavor fallback)
            6 => {
                if count < 2 {
                    status = KERN_FAILURE;
                } else {
                    put_u32(&mut payload, 1);
                    put_u32(&mut payload, 1);
                    out_count = 2;
                }
            }
            // HOST_PREFERRED_USER_ARCH (12)
            12 => {
                if count < 2 {
                    status = KERN_FAILURE;
                } else {
                    put_i32(&mut payload, CPU_TYPE_ARM64);
                    put_i32(&mut payload, CPU_SUBTYPE_ARM64E);
                    out_count = 2;
                }
            }
            // HOST_CAN_HAS_DEBUGGER (11)
            11 => {
                if count < 1 {
                    status = KERN_FAILURE;
                } else {
                    put_i32(&mut payload, 1);
                    out_count = 1;
                }
            }
            _ => {
                handled = false;
            }
        }
        if !handled {
            status = KERN_INVALID_ARGUMENT;
            payload.clear();
            out_count = 0;
        }
        self.host_stats_reply(
            data,
            rcv_size,
            request_id,
            &ndr,
            status,
            out_count,
            &payload,
        )
    }

    fn task_time_values(&self) -> (i64, i32, i64, i32) {
        let rec = self.current_process_snapshot();
        let elapsed = self.elapsed_since_start();
        let user = Duration::from_secs(rec.rusage.utime.sec.max(0) as u64)
            .saturating_add(Duration::from_micros(rec.rusage.utime.usec.max(0) as u64));
        let user = if user.is_zero() { elapsed } else { user };
        let system = Duration::from_secs(rec.rusage.stime.sec.max(0) as u64)
            .saturating_add(Duration::from_micros(rec.rusage.stime.usec.max(0) as u64));
        (
            user.as_secs() as i64,
            user.subsec_micros() as i32,
            system.as_secs() as i64,
            system.subsec_micros() as i32,
        )
    }

    /// Extra `task_info` (task subsystem id 3405) flavors. Returns `None`
    /// when the flavor is not one of the compatibility flavors so the
    /// existing handler can process fallback flavors (audit token, errors).
    pub(crate) fn complete_task_info_appcompat(
        &mut self,
        data: u64,
        send_size: u32,
        rcv_size: u32,
    ) -> Option<bool> {
        if data == 0 || send_size < 40 {
            return None;
        }
        let req = self.memory.read_bytes(data, 40)?.to_vec();
        let flavor = u32::from_le_bytes([req[32], req[33], req[34], req[35]]);
        let count = u32::from_le_bytes([req[36], req[37], req[38], req[39]]);
        let mut ndr = [0u8; 8];
        ndr.copy_from_slice(&req[24..32]);
        ndr[4] = 1;
        let mapped = self.memory.total_mapped_bytes();
        let (user_s, user_us, sys_s, sys_us) = self.task_time_values();
        let ticks = self.absolute_time_ticks();

        let mut payload = Vec::new();
        let required: u32;
        match flavor {
            // TASK_BASIC_INFO_32
            4 => {
                required = 8;
                put_i32(&mut payload, 0);
                put_u32(&mut payload, mapped.min(u32::MAX as u64) as u32);
                put_u32(&mut payload, mapped.min(u32::MAX as u64) as u32);
                put_time_value(&mut payload, user_s, user_us);
                put_time_value(&mut payload, sys_s, sys_us);
                put_i32(&mut payload, 0);
            }
            // TASK_BASIC_INFO_64 / TASK_BASIC_INFO_64_2
            5 | 18 => {
                required = 10;
                put_i32(&mut payload, 0);
                put_u64(&mut payload, mapped);
                put_u64(&mut payload, mapped);
                put_time_value(&mut payload, user_s, user_us);
                put_time_value(&mut payload, sys_s, sys_us);
                put_i32(&mut payload, 0);
            }
            // MACH_TASK_BASIC_INFO
            20 => {
                required = 12;
                put_u64(&mut payload, mapped);
                put_u64(&mut payload, mapped);
                put_u64(&mut payload, mapped);
                put_time_value(&mut payload, user_s, user_us);
                put_time_value(&mut payload, sys_s, sys_us);
                put_i32(&mut payload, 0);
                put_i32(&mut payload, 0);
            }
            // TASK_ABSOLUTETIME_INFO
            1 => {
                required = 8;
                put_u64(&mut payload, ticks);
                put_u64(&mut payload, 0);
                put_u64(&mut payload, ticks);
                put_u64(&mut payload, 0);
            }
            // TASK_EVENTS_INFO
            2 => {
                required = 8;
                put_i32(&mut payload, 0);
                put_i32(&mut payload, 0);
                put_i32(&mut payload, 0);
                put_i32(&mut payload, self.mach_trap_count.min(i32::MAX as u64) as i32);
                put_i32(&mut payload, 0);
                put_i32(&mut payload, self.mach_trap_count.min(i32::MAX as u64) as i32);
                put_i32(&mut payload, self.bsd_syscall_count.min(i32::MAX as u64) as i32);
                put_i32(&mut payload, 0);
            }
            // TASK_THREAD_TIMES_INFO
            3 => {
                required = 4;
                put_time_value(&mut payload, user_s, user_us);
                put_time_value(&mut payload, sys_s, sys_us);
            }
            // TASK_KERNELMEMORY_INFO
            7 => {
                required = 8;
                for _ in 0..4 {
                    put_u64(&mut payload, 0);
                }
            }
            // TASK_SECURITY_TOKEN
            13 => {
                required = 2;
                put_u32(&mut payload, 0);
                put_u32(&mut payload, 0);
            }
            // TASK_DYLD_INFO
            17 => {
                required = 6;
                put_u64(&mut payload, 0);
                put_u64(&mut payload, 0);
                put_i32(&mut payload, 1);
                put_i32(&mut payload, 0);
            }
            _ => return None,
        }

        let status = if count < required {
            KERN_FAILURE
        } else {
            KERN_SUCCESS
        };
        let out_count = if status == KERN_SUCCESS { required } else { 0 };
        let len = 40usize + if status == KERN_SUCCESS { payload.len() } else { 0 };
        if len > rcv_size as usize {
            // Fall back to the generic MIG error reply path in mach.rs.
            return None;
        }
        let mut reply = vec![0u8; len];
        reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
        reply[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        reply[20..24].copy_from_slice(&(3405 + 100i32).to_le_bytes());
        reply[24..32].copy_from_slice(&ndr);
        reply[32..36].copy_from_slice(&(status as u32).to_le_bytes());
        reply[36..40].copy_from_slice(&out_count.to_le_bytes());
        if status == KERN_SUCCESS {
            reply[40..].copy_from_slice(&payload);
        }
        Some(self.memory.write_bytes(data, &reply))
    }
}
