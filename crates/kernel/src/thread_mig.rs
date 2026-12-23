//! Mach MIG kernel-object services for `task` (subsystem 3400) and
//! `thread_act` (subsystem 3600) thread operations.
//!
//! Requests arrive through `mach_msg` to a task or thread control port. The
//! kernel answers synchronously by writing a MIG reply into the caller's
//! buffer (the same in-place convention as the other synthetic kobject
//! handlers in [`crate::syscalls::mach`]).
//!
//! Implemented:
//! * task: `task_threads` (3402), `thread_create` (3411),
//!   `thread_create_running` (3412);
//! * thread_act: `thread_terminate` (3600), `act_get_state` (3601),
//!   `act_set_state` (3602), `thread_get_state` (3603),
//!   `thread_set_state` (3604), `thread_suspend` (3605),
//!   `thread_resume` (3606), `thread_abort` (3607),
//!   `thread_abort_safely` (3608), `thread_depress_abort` (3609),
//!   `thread_get_special_port` (3610), `thread_set_special_port` (3611),
//!   `thread_info` (3612), `thread_policy` (3616),
//!   `thread_policy_set` (3617), `thread_policy_get` (3618).

use crate::Kernel;
use crate::abi::*;
use crate::ports::{PortKind, TASK_SELF_PORT};
use crate::threads::{
    ARM_THREAD_STATE64_COUNT, THREAD_BASIC_INFO_COUNT, THREAD_EXTENDED_INFO_COUNT,
    THREAD_IDENTIFIER_INFO_COUNT, THREAD_INFO_MAX, ThreadRecord, ThreadRunState,
};

pub const TASK_THREADS_ID: i32 = 3402;
pub const TASK_THREAD_CREATE_ID: i32 = 3411;
pub const TASK_THREAD_CREATE_RUNNING_ID: i32 = 3412;

pub const THREAD_TERMINATE_ID: i32 = 3600;
pub const THREAD_ACT_GET_STATE_ID: i32 = 3601;
pub const THREAD_ACT_SET_STATE_ID: i32 = 3602;
pub const THREAD_GET_STATE_ID: i32 = 3603;
pub const THREAD_SET_STATE_ID: i32 = 3604;
pub const THREAD_SUSPEND_ID: i32 = 3605;
pub const THREAD_RESUME_ID: i32 = 3606;
pub const THREAD_ABORT_ID: i32 = 3607;
pub const THREAD_ABORT_SAFELY_ID: i32 = 3608;
pub const THREAD_DEPRESS_ABORT_ID: i32 = 3609;
pub const THREAD_GET_SPECIAL_PORT_ID: i32 = 3610;
pub const THREAD_SET_SPECIAL_PORT_ID: i32 = 3611;
pub const THREAD_INFO_ID: i32 = 3612;
pub const THREAD_POLICY_ID: i32 = 3616;
pub const THREAD_POLICY_SET_ID: i32 = 3617;
pub const THREAD_POLICY_GET_ID: i32 = 3618;

const DEFAULT_NDR: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];
const ARM_EXCEPTION_STATE64_COUNT_WORDS: usize = 4;
const ARM_NEON_STATE64_COUNT_WORDS: usize = 132;

/// True for the MIG routine ids handled by this module.
pub fn is_thread_mig_id(id: i32) -> bool {
    matches!(
        id,
        TASK_THREADS_ID
            | TASK_THREAD_CREATE_ID
            | TASK_THREAD_CREATE_RUNNING_ID
            | THREAD_TERMINATE_ID
            ..=THREAD_INFO_ID | THREAD_POLICY_ID | THREAD_POLICY_SET_ID | THREAD_POLICY_GET_ID
    )
}

fn u32_at(req: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(req.get(off..off + 4)?.try_into().ok()?))
}

fn i32_at(req: &[u8], off: usize) -> Option<i32> {
    u32_at(req, off).map(|v| v as i32)
}

fn req_ndr(req: &[u8]) -> [u8; 8] {
    if req.len() >= 32 {
        let mut ndr = [0u8; 8];
        ndr.copy_from_slice(&req[24..32]);
        ndr
    } else {
        DEFAULT_NDR
    }
}

fn is_task_port(kernel: &Kernel, remote: u32) -> bool {
    remote == TASK_SELF_PORT
        || (kernel.ports.kind(remote) == Some(PortKind::Task) && kernel.ports.is_valid(remote))
}

fn write_simple_reply(
    kernel: &mut Kernel,
    data: u64,
    rcv_size: u32,
    req: &[u8],
    msg_id: i32,
    kr: u64,
    payload: &[u8],
) -> u64 {
    let size = 36usize + payload.len();
    if (rcv_size as usize) < size {
        return MACH_RCV_TOO_LARGE;
    }
    let mut reply = vec![0u8; size];
    reply[0..4].copy_from_slice(&0x12u32.to_le_bytes());
    reply[4..8].copy_from_slice(&(size as u32).to_le_bytes());
    reply[20..24].copy_from_slice(&(msg_id + 100).to_le_bytes());
    reply[24..32].copy_from_slice(&req_ndr(req));
    reply[32..36].copy_from_slice(&(kr as i32).to_le_bytes());
    reply[36..].copy_from_slice(payload);
    if kernel.memory.write_bytes(data, &reply) {
        KERN_SUCCESS
    } else {
        MACH_RCV_INVALID_DATA
    }
}

fn write_basic_error(
    kernel: &mut Kernel,
    data: u64,
    rcv_size: u32,
    req: &[u8],
    msg_id: i32,
    kr: u64,
) -> u64 {
    write_simple_reply(kernel, data, rcv_size, req, msg_id, kr, &[])
}

fn write_port_reply(kernel: &mut Kernel, data: u64, rcv_size: u32, msg_id: i32, port: u32) -> u64 {
    if rcv_size < 40 {
        return MACH_RCV_TOO_LARGE;
    }
    let mut reply = [0u8; 40];
    reply[0..4].copy_from_slice(&0x8000_0012u32.to_le_bytes());
    reply[4..8].copy_from_slice(&40u32.to_le_bytes());
    reply[20..24].copy_from_slice(&(msg_id + 100).to_le_bytes());
    reply[24..28].copy_from_slice(&1u32.to_le_bytes());
    reply[28..32].copy_from_slice(&port.to_le_bytes());
    reply[36..40].copy_from_slice(&(17u32 << 16).to_le_bytes()); // MOVE_SEND, PORT
    if kernel.memory.write_bytes(data, &reply) {
        KERN_SUCCESS
    } else {
        MACH_RCV_INVALID_DATA
    }
}

fn read_request(kernel: &Kernel, data: u64, send_size: u32) -> Option<Vec<u8>> {
    if data == 0 || send_size < 24 {
        return None;
    }
    let size = usize::try_from(send_size).ok()?;
    kernel.memory.read_bytes(data, size).map(|b| b.to_vec())
}

fn thread_lookup(kernel: &Kernel, remote: u32) -> Option<u64> {
    let tid = kernel.thread_id_for_port(remote)?;
    kernel.threads.record(tid)?;
    Some(tid)
}

fn active_thread_lookup(kernel: &Kernel, remote: u32) -> Result<u64, u64> {
    let tid = thread_lookup(kernel, remote).ok_or(KERN_INVALID_ARGUMENT)?;
    let record = kernel.threads.record(tid).ok_or(KERN_INVALID_ARGUMENT)?;
    if record.terminated {
        return Err(KERN_TERMINATED);
    }
    Ok(tid)
}

fn parse_arm_state_words(
    req: &[u8],
    count: u32,
) -> Result<[u32; ARM_THREAD_STATE64_COUNT as usize], u64> {
    if count < ARM_THREAD_STATE64_COUNT {
        return Err(KERN_INVALID_ARGUMENT);
    }
    let words_count = ARM_THREAD_STATE64_COUNT as usize;
    let start = 40usize;
    let end = start
        .checked_add(words_count * 4)
        .ok_or(KERN_INVALID_ARGUMENT)?;
    if req.len() < end {
        return Err(KERN_INVALID_ARGUMENT);
    }
    let mut words = [0u32; ARM_THREAD_STATE64_COUNT as usize];
    for (i, word) in words.iter_mut().enumerate() {
        let off = start + i * 4;
        *word = u32::from_le_bytes(req[off..off + 4].try_into().expect("4 bytes"));
    }
    Ok(words)
}

fn effective_state_count(flavor: u32, capacity: u32) -> Result<u32, u64> {
    match flavor {
        ARM_THREAD_STATE64 => {
            if capacity < ARM_THREAD_STATE64_COUNT {
                Err(KERN_INVALID_ARGUMENT)
            } else {
                Ok(ARM_THREAD_STATE64_COUNT)
            }
        }
        ARM_EXCEPTION_STATE64 => {
            let required = ARM_EXCEPTION_STATE64_COUNT_WORDS as u32;
            if capacity < required {
                Err(KERN_INVALID_ARGUMENT)
            } else {
                Ok(required)
            }
        }
        ARM_NEON_STATE64 => {
            let required = ARM_NEON_STATE64_COUNT_WORDS as u32;
            if capacity < required {
                Err(KERN_INVALID_ARGUMENT)
            } else {
                Ok(required)
            }
        }
        _ => Err(KERN_INVALID_ARGUMENT),
    }
}

fn fill_state_words(record: &ThreadRecord, flavor: u32) -> Vec<u32> {
    match flavor {
        ARM_THREAD_STATE64 => record.cpu_state.encode_words(),
        ARM_EXCEPTION_STATE64 => vec![0; ARM_EXCEPTION_STATE64_COUNT_WORDS],
        ARM_NEON_STATE64 => vec![0; ARM_NEON_STATE64_COUNT_WORDS],
        _ => Vec::new(),
    }
}

fn push_count_and_words(payload: &mut Vec<u8>, count: u32, words: &[u32]) {
    payload.extend_from_slice(&count.to_le_bytes());
    for word in words {
        payload.extend_from_slice(&word.to_le_bytes());
    }
}

/// Dispatches one task/thread_act MIG request. Returns `None` when `msg_id`
/// is not a routine handled here.
pub(crate) fn dispatch(
    kernel: &mut Kernel,
    msg_id: i32,
    remote: u32,
    data: u64,
    send_size: u32,
    rcv_size: u32,
) -> Option<u64> {
    if !is_thread_mig_id(msg_id) {
        return None;
    }
    let Some(req) = read_request(kernel, data, send_size) else {
        return Some(MACH_SEND_INVALID_MEMORY);
    };

    let kr = match msg_id {
        TASK_THREADS_ID => handle_task_threads(kernel, remote, data, rcv_size, &req, msg_id),
        TASK_THREAD_CREATE_ID => match create_thread(kernel, remote, None) {
            Ok((port, _tid)) => write_port_reply(kernel, data, rcv_size, msg_id, port),
            Err(kr) => write_basic_error(kernel, data, rcv_size, &req, msg_id, kr),
        },
        TASK_THREAD_CREATE_RUNNING_ID => {
            let result = (|| -> Result<u32, u64> {
                if req.len() < 40 {
                    return Err(KERN_INVALID_ARGUMENT);
                }
                if !is_task_port(kernel, remote) {
                    return Err(KERN_INVALID_TASK);
                }
                let flavor = u32_at(&req, 32).ok_or(KERN_INVALID_ARGUMENT)?;
                let count = u32_at(&req, 36).ok_or(KERN_INVALID_ARGUMENT)?;
                if flavor != ARM_THREAD_STATE64 {
                    return Err(KERN_INVALID_ARGUMENT);
                }
                let words = parse_arm_state_words(&req, count)?;
                let state = crate::threads::ArmThreadState64::decode_words(&words)
                    .ok_or(KERN_INVALID_ARGUMENT)?;
                let (port, _tid) = create_thread(kernel, remote, Some(state))?;
                Ok(port)
            })();
            match result {
                Ok(port) => write_port_reply(kernel, data, rcv_size, msg_id, port),
                Err(kr) => write_basic_error(kernel, data, rcv_size, &req, msg_id, kr),
            }
        }
        THREAD_GET_STATE_ID | THREAD_ACT_GET_STATE_ID => handle_thread_get_state(
            kernel,
            remote,
            &req,
            data,
            rcv_size,
            msg_id,
            msg_id == THREAD_ACT_GET_STATE_ID,
        ),
        THREAD_SET_STATE_ID | THREAD_ACT_SET_STATE_ID => handle_thread_set_state(
            kernel,
            remote,
            &req,
            data,
            rcv_size,
            msg_id,
            msg_id == THREAD_ACT_SET_STATE_ID,
        ),
        THREAD_SUSPEND_ID => match active_thread_lookup(kernel, remote) {
            Ok(tid) => {
                if let Some(record) = kernel.threads.record_mut(tid) {
                    record.suspend_count = record.suspend_count.saturating_add(1);
                }
                write_basic_error(kernel, data, rcv_size, &req, msg_id, KERN_SUCCESS)
            }
            Err(kr) => write_basic_error(kernel, data, rcv_size, &req, msg_id, kr),
        },
        THREAD_RESUME_ID => {
            let kr = match active_thread_lookup(kernel, remote) {
                Ok(tid) => {
                    let record = kernel.threads.record_mut(tid).expect("looked up");
                    if record.suspend_count > 0 {
                        record.suspend_count -= 1;
                        if record.suspend_count == 0 && !record.terminated {
                            record.run_state = crate::threads::ThreadRunState::Running;
                        }
                        KERN_SUCCESS
                    } else {
                        KERN_FAILURE
                    }
                }
                Err(kr) => kr,
            };
            write_basic_error(kernel, data, rcv_size, &req, msg_id, kr)
        }
        THREAD_TERMINATE_ID => {
            let kr = match thread_lookup(kernel, remote) {
                Some(tid) => {
                    let (terminated, tag) = kernel
                        .threads
                        .record(tid)
                        .map(|r| (r.terminated, r.tag))
                        .unwrap_or((true, 0));
                    if terminated {
                        KERN_TERMINATED
                    } else if tag & crate::threads::THREAD_TAG_PTHREAD != 0 {
                        KERN_DENIED
                    } else if kernel.terminate_thread_tid(tid, 0) {
                        KERN_SUCCESS
                    } else {
                        KERN_TERMINATED
                    }
                }
                None => KERN_INVALID_ARGUMENT,
            };
            write_basic_error(kernel, data, rcv_size, &req, msg_id, kr)
        }
        THREAD_ABORT_ID | THREAD_ABORT_SAFELY_ID => {
            let kr = match active_thread_lookup(kernel, remote) {
                Ok(tid) => {
                    if let Some(record) = kernel.threads.record_mut(tid) {
                        record.abort_pending = true;
                    }
                    KERN_SUCCESS
                }
                Err(kr) => kr,
            };
            write_basic_error(kernel, data, rcv_size, &req, msg_id, kr)
        }
        THREAD_DEPRESS_ABORT_ID => {
            let kr = match active_thread_lookup(kernel, remote) {
                Ok(tid) => {
                    if let Some(record) = kernel.threads.record_mut(tid) {
                        record.abort_pending = false;
                    }
                    KERN_SUCCESS
                }
                Err(kr) => kr,
            };
            write_basic_error(kernel, data, rcv_size, &req, msg_id, kr)
        }
        THREAD_GET_SPECIAL_PORT_ID => {
            let result = (|| -> Result<u32, u64> {
                if req.len() < 36 {
                    return Err(KERN_INVALID_ARGUMENT);
                }
                let tid = thread_lookup(kernel, remote).ok_or(KERN_INVALID_ARGUMENT)?;
                let which = i32_at(&req, 32).ok_or(KERN_INVALID_ARGUMENT)?;
                let record = kernel.threads.record(tid).ok_or(KERN_INVALID_ARGUMENT)?;
                if record.terminated {
                    return Err(KERN_TERMINATED);
                }
                if let Some(&port) = record.special_ports.get(&which) {
                    return Ok(port);
                }
                if (1..=3).contains(&which) {
                    return Ok(record.port);
                }
                Err(KERN_INVALID_ARGUMENT)
            })();
            match result {
                Ok(port) => write_port_reply(kernel, data, rcv_size, msg_id, port),
                Err(kr) => write_basic_error(kernel, data, rcv_size, &req, msg_id, kr),
            }
        }
        THREAD_SET_SPECIAL_PORT_ID => {
            let kr = (|| -> u64 {
                if req.len() < 52 {
                    return KERN_INVALID_ARGUMENT;
                }
                let tid = match thread_lookup(kernel, remote) {
                    Some(tid) => tid,
                    None => return KERN_INVALID_ARGUMENT,
                };
                let port = u32_at(&req, 28).unwrap_or(0);
                let which = i32_at(&req, 48).unwrap_or(0);
                if port != MACH_PORT_NULL && port != MACH_PORT_DEAD && !kernel.ports.is_valid(port)
                {
                    return KERN_INVALID_RIGHT;
                }
                if let Some(record) = kernel.threads.record_mut(tid) {
                    record.special_ports.insert(which, port);
                    KERN_SUCCESS
                } else {
                    KERN_INVALID_ARGUMENT
                }
            })();
            write_basic_error(kernel, data, rcv_size, &req, msg_id, kr)
        }
        THREAD_INFO_ID => handle_thread_info(kernel, remote, &req, data, rcv_size, msg_id),
        THREAD_POLICY_ID => {
            // Obsolete thread_policy(thread, policy, base, set_limit).
            let kr = (|| -> u64 {
                if let Err(kr) = active_thread_lookup(kernel, remote) {
                    return kr;
                }
                if req.len() < 40 {
                    return KERN_INVALID_ARGUMENT;
                }
                let policy = i32_at(&req, 32).unwrap_or(0);
                if !matches!(policy, POLICY_TIMESHARE | POLICY_RR | POLICY_FIFO) {
                    return KERN_INVALID_POLICY;
                }
                KERN_SUCCESS
            })();
            write_basic_error(kernel, data, rcv_size, &req, msg_id, kr)
        }
        THREAD_POLICY_SET_ID => {
            handle_thread_policy_set(kernel, remote, &req, data, rcv_size, msg_id)
        }
        THREAD_POLICY_GET_ID => {
            handle_thread_policy_get(kernel, remote, &req, data, rcv_size, msg_id)
        }
        _ => return None,
    };
    Some(kr)
}

fn handle_task_threads(
    kernel: &mut Kernel,
    remote: u32,
    data: u64,
    rcv_size: u32,
    req: &[u8],
    msg_id: i32,
) -> u64 {
    if !is_task_port(kernel, remote) {
        return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
    }
    let ports: Vec<u32> = kernel
        .threads
        .records()
        .filter(|r| !r.terminated)
        .map(|r| r.port)
        .collect();
    let count = ports.len() as u32;
    let reply_size = 56usize;
    if (rcv_size as usize) < reply_size {
        return MACH_RCV_TOO_LARGE;
    }
    let buf_addr = if count > 0 {
        let size = (count as usize) * 4;
        match kernel.memory.map_anon(size, 0) {
            Ok(addr) => {
                let mut raw = Vec::with_capacity(size);
                for port in &ports {
                    raw.extend_from_slice(&port.to_le_bytes());
                }
                if !kernel.memory.write_bytes(addr, &raw) {
                    let _ = kernel.memory.unmap(addr, size);
                    return write_basic_error(
                        kernel,
                        data,
                        rcv_size,
                        req,
                        msg_id,
                        KERN_RESOURCE_SHORTAGE,
                    );
                }
                addr
            }
            Err(_) => {
                return write_basic_error(
                    kernel,
                    data,
                    rcv_size,
                    req,
                    msg_id,
                    KERN_RESOURCE_SHORTAGE,
                );
            }
        }
    } else {
        0
    };
    let mut reply = [0u8; 56];
    reply[0..4].copy_from_slice(&0x8000_0012u32.to_le_bytes());
    reply[4..8].copy_from_slice(&56u32.to_le_bytes());
    reply[20..24].copy_from_slice(&(msg_id + 100).to_le_bytes());
    reply[24..28].copy_from_slice(&1u32.to_le_bytes()); // desc count
    reply[28..36].copy_from_slice(&buf_addr.to_le_bytes()); // ool ports address
    // packed bitfields: deallocate=0, copy=1 (virtual), disposition=17
    // (MOVE_SEND), type=2 (MACH_MSG_OOL_PORTS_DESCRIPTOR)
    let bits = (1u32 << 8) | (17u32 << 16) | (2u32 << 24);
    reply[36..40].copy_from_slice(&bits.to_le_bytes());
    reply[40..44].copy_from_slice(&count.to_le_bytes());
    reply[44..52].copy_from_slice(&DEFAULT_NDR);
    reply[52..56].copy_from_slice(&count.to_le_bytes());
    if kernel.memory.write_bytes(data, &reply) {
        KERN_SUCCESS
    } else {
        MACH_RCV_INVALID_DATA
    }
}

fn create_thread(
    kernel: &mut Kernel,
    remote: u32,
    running_state: Option<crate::threads::ArmThreadState64>,
) -> Result<(u32, u64), u64> {
    if !is_task_port(kernel, remote) {
        return Err(KERN_INVALID_TASK);
    }
    if kernel.threads.live_count() >= kernel.threads.max_threads {
        return Err(KERN_RESOURCE_SHORTAGE);
    }
    let port = kernel.ports.allocate_send_right(PortKind::Thread);
    let mut record = ThreadRecord::new_mach(kernel.pid, port);
    if let Some(state) = running_state {
        record.cpu_state = state;
        record.suspend_count = 0;
        record.started = true;
        record.run_state = ThreadRunState::Running;
    }
    let Some(tid) = kernel.threads.insert(record) else {
        let _ = kernel.ports.deallocate(port);
        return Err(KERN_RESOURCE_SHORTAGE);
    };
    kernel.push_thread_event(crate::threads::ThreadEvent::Create { tid });
    Ok((port, tid))
}

fn handle_thread_get_state(
    kernel: &mut Kernel,
    remote: u32,
    req: &[u8],
    data: u64,
    rcv_size: u32,
    msg_id: i32,
    act_style: bool,
) -> u64 {
    if req.len() < 40 {
        return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
    }
    let flavor = u32_at(req, 32).unwrap_or(0);
    let capacity = u32_at(req, 36).unwrap_or(0);
    let tid = match thread_lookup(kernel, remote) {
        Some(tid) => tid,
        None => {
            return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
        }
    };
    if act_style && tid == kernel.threads.current_tid() {
        return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
    }
    let record = match kernel.threads.record(tid) {
        Some(record) => record,
        None => {
            return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
        }
    };
    if record.terminated {
        return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_TERMINATED);
    }
    let count = match effective_state_count(flavor, capacity) {
        Ok(count) => count,
        Err(kr) => {
            return write_basic_error(kernel, data, rcv_size, req, msg_id, kr);
        }
    };
    let words = fill_state_words(record, flavor);
    let mut payload = Vec::with_capacity(4 + words.len() * 4);
    push_count_and_words(&mut payload, count, &words);
    write_simple_reply(kernel, data, rcv_size, req, msg_id, KERN_SUCCESS, &payload)
}

fn handle_thread_set_state(
    kernel: &mut Kernel,
    remote: u32,
    req: &[u8],
    data: u64,
    rcv_size: u32,
    msg_id: i32,
    act_style: bool,
) -> u64 {
    if req.len() < 40 {
        return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
    }
    let flavor = u32_at(req, 32).unwrap_or(0);
    let count = u32_at(req, 36).unwrap_or(0);
    let tid = match thread_lookup(kernel, remote) {
        Some(tid) => tid,
        None => {
            return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
        }
    };
    if act_style && tid == kernel.threads.current_tid() {
        return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
    }
    match active_thread_lookup(kernel, remote) {
        Ok(_) => {}
        Err(kr) => return write_basic_error(kernel, data, rcv_size, req, msg_id, kr),
    }
    if flavor != ARM_THREAD_STATE64 {
        return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
    }
    let words = match parse_arm_state_words(req, count) {
        Ok(words) => words,
        Err(kr) => return write_basic_error(kernel, data, rcv_size, req, msg_id, kr),
    };
    let state = match crate::threads::ArmThreadState64::decode_words(&words) {
        Some(state) => state,
        None => {
            return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
        }
    };
    if let Some(record) = kernel.threads.record_mut(tid) {
        record.cpu_state = state;
    }
    write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_SUCCESS)
}

fn handle_thread_info(
    kernel: &mut Kernel,
    remote: u32,
    req: &[u8],
    data: u64,
    rcv_size: u32,
    msg_id: i32,
) -> u64 {
    if req.len() < 40 {
        return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
    }
    let flavor = u32_at(req, 32).unwrap_or(0);
    let capacity = u32_at(req, 36).unwrap_or(0).min(THREAD_INFO_MAX);
    let tid = match thread_lookup(kernel, remote) {
        Some(tid) => tid,
        None => {
            return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
        }
    };
    let dispatch_offset = kernel.threads.dispatch_queue_offset();
    let (words, required) = {
        let record = match kernel.threads.record(tid) {
            Some(record) => record,
            None => {
                return write_basic_error(
                    kernel,
                    data,
                    rcv_size,
                    req,
                    msg_id,
                    KERN_INVALID_ARGUMENT,
                );
            }
        };
        if record.terminated {
            return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_TERMINATED);
        }
        match flavor {
            THREAD_BASIC_INFO => (record.basic_info_words(), THREAD_BASIC_INFO_COUNT),
            THREAD_IDENTIFIER_INFO => (
                record.identifier_info_words(dispatch_offset),
                THREAD_IDENTIFIER_INFO_COUNT,
            ),
            THREAD_EXTENDED_INFO => (record.extended_info_words(), THREAD_EXTENDED_INFO_COUNT),
            _ => {
                return write_basic_error(
                    kernel,
                    data,
                    rcv_size,
                    req,
                    msg_id,
                    KERN_INVALID_ARGUMENT,
                );
            }
        }
    };
    if capacity < required {
        return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
    }
    let mut payload = Vec::with_capacity(4 + words.len() * 4);
    push_count_and_words(&mut payload, required, &words);
    write_simple_reply(kernel, data, rcv_size, req, msg_id, KERN_SUCCESS, &payload)
}

fn record_is_realtime(record: &ThreadRecord) -> bool {
    record.time_constraint[2] != 0 && record.time_constraint[1] <= record.time_constraint[2]
}

fn handle_thread_policy_set(
    kernel: &mut Kernel,
    remote: u32,
    req: &[u8],
    data: u64,
    rcv_size: u32,
    msg_id: i32,
) -> u64 {
    if req.len() < 40 {
        return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
    }
    let flavor = u32_at(req, 32).unwrap_or(0);
    let count = u32_at(req, 36).unwrap_or(0) as usize;
    if count > 16 || req.len() < 40 + count * 4 {
        return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
    }
    let tid = match thread_lookup(kernel, remote) {
        Some(tid) => tid,
        None => {
            return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
        }
    };
    if let Err(kr) = active_thread_lookup(kernel, remote) {
        return write_basic_error(kernel, data, rcv_size, req, msg_id, kr);
    }
    let mut words = [0i32; 16];
    for (i, word) in words.iter_mut().take(count).enumerate() {
        let off = 40 + i * 4;
        *word = i32::from_le_bytes(req[off..off + 4].try_into().expect("4 bytes"));
    }
    let kr = match flavor {
        THREAD_EXTENDED_POLICY => {
            let timeshare = if count >= 1 { words[0] != 0 } else { true };
            if let Some(record) = kernel.threads.record_mut(tid) {
                record.timeshare = timeshare;
                record.time_constraint = [0; 5];
            }
            KERN_SUCCESS
        }
        THREAD_TIME_CONSTRAINT_POLICY | THREAD_TIME_CONSTRAINT_WITH_PRIORITY_POLICY => {
            let min = if flavor == THREAD_TIME_CONSTRAINT_POLICY {
                4
            } else {
                5
            };
            if count < min {
                KERN_INVALID_ARGUMENT
            } else {
                let period = words[0] as u32;
                let mut computation = words[1] as u32;
                let constraint = words[2] as u32;
                let preemptible = words[3] as u32;
                if constraint < computation {
                    KERN_INVALID_ARGUMENT
                } else {
                    if computation < constraint / 2 {
                        computation = constraint / 2;
                    }
                    if let Some(record) = kernel.threads.record_mut(tid) {
                        record.time_constraint[0] = period;
                        record.time_constraint[1] = computation;
                        record.time_constraint[2] = constraint;
                        record.time_constraint[3] = preemptible;
                        record.time_constraint[4] =
                            if flavor == THREAD_TIME_CONSTRAINT_WITH_PRIORITY_POLICY {
                                words[4] as u32
                            } else {
                                0
                            };
                    }
                    KERN_SUCCESS
                }
            }
        }
        THREAD_PRECEDENCE_POLICY => {
            if count < 1 {
                KERN_INVALID_ARGUMENT
            } else {
                if let Some(record) = kernel.threads.record_mut(tid) {
                    record.precedence = words[0];
                }
                KERN_SUCCESS
            }
        }
        THREAD_AFFINITY_POLICY => {
            if count < 1 {
                KERN_INVALID_ARGUMENT
            } else {
                if let Some(record) = kernel.threads.record_mut(tid) {
                    record.affinity_tag = words[0];
                }
                KERN_SUCCESS
            }
        }
        THREAD_BACKGROUND_POLICY => {
            if count < 1 {
                KERN_INVALID_ARGUMENT
            } else {
                KERN_SUCCESS
            }
        }
        THREAD_LATENCY_QOS_POLICY => {
            if count < 1 {
                KERN_INVALID_ARGUMENT
            } else {
                if let Some(record) = kernel.threads.record_mut(tid) {
                    record.latency_qos = words[0];
                }
                KERN_SUCCESS
            }
        }
        THREAD_THROUGHPUT_QOS_POLICY => {
            if count < 1 {
                KERN_INVALID_ARGUMENT
            } else {
                if let Some(record) = kernel.threads.record_mut(tid) {
                    record.throughput_qos = words[0];
                }
                KERN_SUCCESS
            }
        }
        THREAD_QOS_POLICY => {
            if count < 2 {
                KERN_INVALID_ARGUMENT
            } else {
                let tier = words[0];
                let importance = words[1];
                if !(0..i32::from(THREAD_QOS_LAST)).contains(&tier)
                    || !(THREAD_QOS_MIN_TIER_IMPORTANCE..=0).contains(&importance)
                    || (tier == 0 && importance != 0)
                {
                    KERN_INVALID_ARGUMENT
                } else {
                    if let Some(record) = kernel.threads.record_mut(tid) {
                        record.qos = tier as u8;
                        record.qos_importance = importance;
                    }
                    KERN_SUCCESS
                }
            }
        }
        _ => KERN_INVALID_ARGUMENT,
    };
    write_basic_error(kernel, data, rcv_size, req, msg_id, kr)
}

fn handle_thread_policy_get(
    kernel: &mut Kernel,
    remote: u32,
    req: &[u8],
    data: u64,
    rcv_size: u32,
    msg_id: i32,
) -> u64 {
    if req.len() < 44 {
        return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
    }
    let flavor = u32_at(req, 32).unwrap_or(0);
    let want = u32_at(req, 36).unwrap_or(0);
    let get_default_in = u32_at(req, 40).unwrap_or(0) != 0;
    let tid = match thread_lookup(kernel, remote) {
        Some(tid) => tid,
        None => {
            return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
        }
    };
    if let Err(kr) = active_thread_lookup(kernel, remote) {
        return write_basic_error(kernel, data, rcv_size, req, msg_id, kr);
    }
    let record = match kernel.threads.record(tid) {
        Some(record) => record,
        None => {
            return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
        }
    };
    let required: u32 = match flavor {
        THREAD_EXTENDED_POLICY => 1,
        THREAD_TIME_CONSTRAINT_POLICY => 4,
        THREAD_TIME_CONSTRAINT_WITH_PRIORITY_POLICY => 5,
        THREAD_PRECEDENCE_POLICY
        | THREAD_AFFINITY_POLICY
        | THREAD_BACKGROUND_POLICY
        | THREAD_LATENCY_QOS_POLICY
        | THREAD_THROUGHPUT_QOS_POLICY => 1,
        THREAD_QOS_POLICY => 2,
        _ => {
            return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
        }
    };
    if flavor != THREAD_EXTENDED_POLICY && want < required {
        return write_basic_error(kernel, data, rcv_size, req, msg_id, KERN_INVALID_ARGUMENT);
    }
    let out_count = required.min(want);
    let mut get_default_out = get_default_in;
    let mut info = vec![0u32; out_count as usize];
    match flavor {
        THREAD_EXTENDED_POLICY => {
            let timeshare = if get_default_in || record_is_realtime(record) {
                get_default_out = true;
                true
            } else {
                record.timeshare
            };
            if out_count >= 1 {
                info[0] = u32::from(timeshare);
            }
        }
        THREAD_TIME_CONSTRAINT_POLICY | THREAD_TIME_CONSTRAINT_WITH_PRIORITY_POLICY => {
            let with_priority = flavor == THREAD_TIME_CONSTRAINT_WITH_PRIORITY_POLICY;
            if get_default_in || !record_is_realtime(record) {
                get_default_out = true;
                let defaults = [0u32, 120_000, 240_000, 1, 97];
                for (i, value) in info.iter_mut().enumerate() {
                    *value = defaults.get(i).copied().unwrap_or(0);
                }
            } else {
                let stored = record.time_constraint;
                for (i, value) in info.iter_mut().enumerate() {
                    *value = match i {
                        0 => stored[0],
                        1 => stored[1],
                        2 => stored[2],
                        3 => stored[3],
                        4 if with_priority => {
                            if stored[4] == 0 {
                                97
                            } else {
                                stored[4]
                            }
                        }
                        _ => 0,
                    };
                }
            }
        }
        THREAD_PRECEDENCE_POLICY => {
            if out_count >= 1 {
                info[0] = if get_default_in {
                    0
                } else {
                    record.precedence as u32
                };
            }
        }
        THREAD_AFFINITY_POLICY => {
            if out_count >= 1 {
                info[0] = if get_default_in {
                    0
                } else {
                    record.affinity_tag as u32
                };
            }
        }
        THREAD_BACKGROUND_POLICY => {
            if out_count >= 1 {
                info[0] = 0;
            }
        }
        THREAD_LATENCY_QOS_POLICY => {
            if out_count >= 1 {
                info[0] = if get_default_in {
                    0
                } else {
                    record.latency_qos as u32
                };
            }
        }
        THREAD_THROUGHPUT_QOS_POLICY => {
            if out_count >= 1 {
                info[0] = if get_default_in {
                    0
                } else {
                    record.throughput_qos as u32
                };
            }
        }
        THREAD_QOS_POLICY if out_count >= 2 => {
            let (qos, importance) = if get_default_in {
                (0, 0)
            } else {
                (u32::from(record.qos), record.qos_importance as u32)
            };
            info[0] = qos;
            info[1] = importance;
        }
        _ => {}
    }
    let mut payload = Vec::with_capacity(4 + info.len() * 4 + 4);
    push_count_and_words(&mut payload, out_count, &info);
    payload.extend_from_slice(&u32::from(get_default_out).to_le_bytes());
    write_simple_reply(kernel, data, rcv_size, req, msg_id, KERN_SUCCESS, &payload)
}
