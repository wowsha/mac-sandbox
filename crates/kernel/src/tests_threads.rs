//! Tests for the Threads and Workqueue kernel layer: BSD thread syscalls,
//! pthread/TSD publication, workqueue admission/state machine, and Mach
//! thread MIG services.

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::ports::{PortKind, THREAD_SELF_PORT};
use crate::thread_mig::{
    TASK_THREAD_CREATE_ID, TASK_THREAD_CREATE_RUNNING_ID, TASK_THREADS_ID, THREAD_ABORT_ID,
    THREAD_ACT_GET_STATE_ID, THREAD_ACT_SET_STATE_ID, THREAD_GET_SPECIAL_PORT_ID,
    THREAD_GET_STATE_ID, THREAD_INFO_ID, THREAD_POLICY_GET_ID, THREAD_POLICY_SET_ID,
    THREAD_RESUME_ID, THREAD_SET_SPECIAL_PORT_ID, THREAD_SET_STATE_ID, THREAD_SUSPEND_ID,
    THREAD_TERMINATE_ID,
};
use crate::threads::{
    ARM_THREAD_STATE64_COUNT, THREAD_BASIC_INFO_COUNT, THREAD_EXTENDED_INFO_COUNT,
    THREAD_IDENTIFIER_INFO_COUNT, THREAD_TAG_PTHREAD, THREAD_TAG_WORKQUEUE, ThreadOrigin,
    ThreadRecord, ThreadRunState,
};
use crate::workqueue::{WorkqReturnOutcome, WorkqWorkerKind, WorkqWorkerState, valid_workq_qos};
use crate::*;

const NDR: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = u64::from(number);
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn call_mach(kernel: &mut Kernel, trap: u32, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = (-(i64::from(trap))) as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(
        !state.carry(),
        "expected success, got error {:?}",
        state.x[0]
    );
    assert_eq!(state.x[0], expected_x0);
    assert_eq!(state.x[1], 0);
}

fn assert_err(state: &GuestState, expected_errno: u64) {
    assert!(
        state.carry(),
        "expected error {expected_errno}, got x0={}",
        state.x[0]
    );
    assert_eq!(state.x[0], expected_errno);
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_u32_guest(kernel: &Kernel, addr: u64) -> u32 {
    kernel.memory.read_u32(addr).expect("mapped u32")
}

fn read_u64_guest(kernel: &Kernel, addr: u64) -> u64 {
    kernel.memory.read_u64(addr).expect("mapped u64")
}

fn read_bytes_guest(kernel: &Kernel, addr: u64, len: usize) -> Vec<u8> {
    kernel
        .memory
        .read_bytes(addr, len)
        .expect("mapped bytes")
        .to_vec()
}

fn u32_at(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}

fn i32_at(bytes: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
}

fn push_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn push_i32(buf: &mut Vec<u8>, value: i32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn with_ndr(args: &[u8]) -> Vec<u8> {
    let mut body = NDR.to_vec();
    body.extend_from_slice(args);
    body
}

/// Sends a synthetic kobject MIG call through `mach_msg2_trap` and returns
/// the in-place reply bytes.
fn kobject_call(
    kernel: &mut Kernel,
    remote: u32,
    msg_id: i32,
    body: &[u8],
    rcv_size: u32,
) -> Vec<u8> {
    let kbuf = map_scratch(kernel, 0x4000);
    write_guest(kernel, kbuf, &[0u8; 64]);
    if !body.is_empty() {
        write_guest(kernel, kbuf + 24, body);
    }
    let send_size = 24u32 + body.len() as u32;
    let bits = MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8);
    let x2 = (u64::from(send_size) << 32) | u64::from(bits);
    let x4 = u64::from(msg_id as u32) << 32;
    let (_, state) = call_mach(
        kernel,
        MACH_MSG2_TRAP,
        &[
            kbuf,
            MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL,
            x2,
            u64::from(remote),
            x4,
            0,
            u64::from(rcv_size),
            0,
        ],
    );
    assert_eq!(
        state.x[0],
        MACH_MSG_SUCCESS,
        "kobject call {msg_id} remote={remote:#x} valid={} kind={:?}",
        kernel.ports.is_valid(remote),
        kernel.ports.kind(remote)
    );
    let len = usize::try_from(rcv_size).unwrap().min(0x4000);
    let reply = read_bytes_guest(kernel, kbuf, len);
    kernel.memory.unmap(kbuf, 0x4000).unwrap();
    reply
}

fn reply_is_complex(reply: &[u8]) -> bool {
    u32_at(reply, 0) & 0x8000_0000 != 0
}

fn reply_ret(reply: &[u8]) -> i32 {
    if reply_is_complex(reply) {
        0
    } else {
        i32_at(reply, 32)
    }
}

fn reply_id(reply: &[u8]) -> i32 {
    i32_at(reply, 20)
}

fn reply_size(reply: &[u8]) -> u32 {
    u32_at(reply, 4)
}

fn assert_simple_reply(reply: &[u8], msg_id: i32, ret: i32) {
    assert!(
        !reply_is_complex(reply),
        "expected simple reply for {msg_id}"
    );
    assert_eq!(reply_size(reply), 36, "simple reply size for {msg_id}");
    assert_eq!(reply_id(reply), msg_id + 100);
    assert_eq!(reply_ret(reply), ret, "RetCode for {msg_id}");
}

fn port_from_reply(reply: &[u8], msg_id: i32) -> u32 {
    assert!(
        reply_is_complex(reply),
        "expected complex port reply for {msg_id}"
    );
    assert_eq!(reply_size(reply), 40);
    assert_eq!(reply_id(reply), msg_id + 100);
    assert_eq!(u32_at(reply, 24), 1);
    assert_eq!(u32_at(reply, 36), 17u32 << 16);
    u32_at(reply, 28)
}

fn register_legacy(
    kernel: &mut Kernel,
    threadstart: u64,
    wqthread: u64,
    tsd_offset: u32,
    dispatchqueue_offset: u32,
) -> GuestState {
    let (_, state) = call_bsd(
        kernel,
        SYS_BSDTHREAD_REGISTER,
        &[
            threadstart,
            wqthread,
            0x5,
            0x7000_0000,
            0x8000_0000,
            u64::from(dispatchqueue_offset),
            u64::from(tsd_offset),
        ],
    );
    state
}

fn register_modern(kernel: &mut Kernel, threadstart: u64, wqthread: u64) -> (u64, Vec<u8>) {
    let data_addr = map_scratch(kernel, 0x4000);
    let mut data = [0u8; 56];
    data[0..8].copy_from_slice(&56u64.to_le_bytes());
    data[8..16].copy_from_slice(&0x18u64.to_le_bytes());
    data[24..28].copy_from_slice(&0x100u32.to_le_bytes());
    data[28..32].copy_from_slice(&0x28u32.to_le_bytes());
    data[32..36].copy_from_slice(&0x18u32.to_le_bytes());
    data[48..52].copy_from_slice(&0x40u32.to_le_bytes());
    data[52..56].copy_from_slice(&0x50u32.to_le_bytes());
    write_guest(kernel, data_addr, &data);
    let (_, state) = call_bsd(
        kernel,
        SYS_BSDTHREAD_REGISTER,
        &[threadstart, wqthread, 0x2000, data_addr, 56, 0x18, 0],
    );
    assert!(!state.carry(), "modern registration should succeed");
    let out = read_bytes_guest(kernel, data_addr, 56);
    (state.x[0], out)
}

fn setup_workqueue(kernel: &mut Kernel) {
    let state = register_legacy(kernel, 0x1000_1000, 0x1000_2000, 0x100, 0x18);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(kernel, SYS_WORKQ_OPEN, &[]);
    assert_ok(&state, 0);
}

fn create_mach_thread(kernel: &mut Kernel) -> (u32, u64) {
    let reply = kobject_call(kernel, TASK_SELF_PORT, TASK_THREAD_CREATE_ID, &[], 128);
    assert_simple_like_complex(&reply, TASK_THREAD_CREATE_ID);
    let port = port_from_reply(&reply, TASK_THREAD_CREATE_ID);
    let tid = kernel
        .threads
        .record_by_port(port)
        .expect("created thread record")
        .tid;
    (port, tid)
}

fn assert_simple_like_complex(reply: &[u8], msg_id: i32) {
    assert_eq!(reply_id(reply), msg_id + 100);
    assert_eq!(reply_ret(reply), 0);
}

fn thread_info_call(
    kernel: &mut Kernel,
    port: u32,
    flavor: u32,
    capacity: u32,
) -> (i32, u32, Vec<u32>) {
    let mut args = Vec::new();
    push_u32(&mut args, flavor);
    push_u32(&mut args, capacity);
    let body = with_ndr(&args);
    let rcv = 512 + capacity * 4;
    let reply = kobject_call(kernel, port, THREAD_INFO_ID, &body, rcv);
    let ret = reply_ret(&reply);
    if ret != 0 {
        return (ret, 0, Vec::new());
    }
    let count = u32_at(&reply, 36);
    let mut words = Vec::new();
    for i in 0..count as usize {
        words.push(u32_at(&reply, 40 + i * 4));
    }
    (0, count, words)
}

fn thread_get_state_call(
    kernel: &mut Kernel,
    port: u32,
    msg_id: i32,
    flavor: u32,
    capacity: u32,
) -> (i32, u32, Vec<u32>) {
    let mut args = Vec::new();
    push_u32(&mut args, flavor);
    push_u32(&mut args, capacity);
    let body = with_ndr(&args);
    let reply = kobject_call(kernel, port, msg_id, &body, 1024);
    let ret = reply_ret(&reply);
    if ret != 0 {
        return (ret, 0, Vec::new());
    }
    let count = u32_at(&reply, 36);
    let mut words = Vec::new();
    for i in 0..count as usize {
        words.push(u32_at(&reply, 40 + i * 4));
    }
    (0, count, words)
}

fn thread_set_state_call(
    kernel: &mut Kernel,
    port: u32,
    msg_id: i32,
    flavor: u32,
    words: &[u32],
) -> i32 {
    let mut args = Vec::new();
    push_u32(&mut args, flavor);
    push_u32(&mut args, words.len() as u32);
    for word in words {
        push_u32(&mut args, *word);
    }
    let body = with_ndr(&args);
    let reply = kobject_call(kernel, port, msg_id, &body, 128);
    reply_ret(&reply)
}

fn policy_set_call(kernel: &mut Kernel, port: u32, flavor: u32, words: &[i32]) -> i32 {
    let mut args = Vec::new();
    push_u32(&mut args, flavor);
    push_u32(&mut args, words.len() as u32);
    for word in words {
        push_i32(&mut args, *word);
    }
    let body = with_ndr(&args);
    let reply = kobject_call(kernel, port, THREAD_POLICY_SET_ID, &body, 128);
    reply_ret(&reply)
}

fn policy_get_call(
    kernel: &mut Kernel,
    port: u32,
    flavor: u32,
    want: u32,
    get_default: u32,
) -> (i32, u32, Vec<u32>, u32) {
    let mut args = Vec::new();
    push_u32(&mut args, flavor);
    push_u32(&mut args, want);
    push_u32(&mut args, get_default);
    let body = with_ndr(&args);
    let reply = kobject_call(kernel, port, THREAD_POLICY_GET_ID, &body, 256);
    let ret = reply_ret(&reply);
    if ret != 0 {
        return (ret, 0, Vec::new(), 0);
    }
    let count = u32_at(&reply, 36);
    let mut words = Vec::new();
    for i in 0..count as usize {
        words.push(u32_at(&reply, 40 + i * 4));
    }
    let get_def = u32_at(&reply, 40 + (count as usize) * 4);
    (0, count, words, get_def)
}

// ---------------------------------------------------------------------------
// Syscall numbers and pthread registration
// ---------------------------------------------------------------------------

#[test]
fn thread_syscall_numbers_and_registration_gating() {
    assert_eq!(SYS_BSDTHREAD_CREATE, 360);
    assert_eq!(SYS_BSDTHREAD_TERMINATE, 361);
    assert_eq!(SYS_BSDTHREAD_REGISTER, 366);
    assert_eq!(SYS_WORKQ_OPEN, 367);
    assert_eq!(SYS_WORKQ_KERNRETURN, 368);
    assert_eq!(SYS_THREAD_SELFID, 372);
    assert_eq!(SYS_BSDTHREAD_CTL, 478);
    assert_eq!(SYS_THREAD_SELFUSAGE, 482);
    assert_eq!(SYS_PTHREAD_MARKCANCEL, 332);
    assert_eq!(SYS_PTHREAD_CANCELED, 333);
    assert_eq!(SYS_THREAD_SELFCOUNTS, 186);
    assert_eq!(THREAD_TERMINATE_ID, 3600);
    assert_eq!(THREAD_INFO_ID, 3612);
    assert_eq!(THREAD_POLICY_SET_ID, 3617);
    assert_eq!(TASK_THREAD_CREATE_ID, 3411);

    let mut kernel = Kernel::new();
    let (_, state) = call_bsd(&mut kernel, SYS_WORKQ_OPEN, &[]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_BSDTHREAD_CREATE,
        &[
            0x1000,
            0,
            0x7000_0000,
            0x7000_1000,
            u64::from(PTHREAD_START_CUSTOM),
        ],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_QUEUE_NEWSPISUPP), 0, 0x18, 1],
    );
    assert_err(&state, EINVAL);

    let (_, state) = call_bsd(&mut kernel, SYS_THREAD_SELFID, &[]);
    assert_ok(&state, 1);
    let (_, state) = call_bsd(&mut kernel, SYS_THREAD_SELFUSAGE, &[]);
    assert!(!state.carry());
    assert!(state.x[0] > 0);
    let buf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, SYS_THREAD_SELFCOUNTS, &[1, buf, 16]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_THREAD_SELFCOUNTS, &[3, buf, 32]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_THREAD_SELFCOUNTS, &[99, buf, 16]);
    assert_err(&state, ENOTSUP);
    let (_, state) = call_bsd(&mut kernel, SYS_THREAD_SELFCOUNTS, &[1, 0x10, 16]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_BSDTHREAD_CTL, &[0x40, 1, 2, 3]);
    assert_ok(&state, 0);
    assert_eq!(kernel.threads.current_tid(), 1);
    assert_eq!(kernel.threads.current().origin, ThreadOrigin::Main);
    assert_eq!(kernel.threads.current().port, THREAD_SELF_PORT);
}

#[test]
fn bsdthread_register_modern_data_copyout_and_features() {
    let mut kernel = Kernel::new();
    let (features, data) = register_modern(&mut kernel, 0x1000_2000, 0x1000_3000);
    assert_eq!(
        features & u64::from(PTHREAD_FEATURE_SUPPORTED),
        u64::from(PTHREAD_FEATURE_SUPPORTED)
    );
    let required = PTHREAD_FEATURE_FINEPRIO
        | PTHREAD_FEATURE_BSDTHREADCTL
        | PTHREAD_FEATURE_SETSELF
        | PTHREAD_FEATURE_QOS_MAINTENANCE
        | PTHREAD_FEATURE_QOS_DEFAULT;
    assert_eq!((features as u32) & required, required);
    assert_ne!(features & u64::from(PTHREAD_FEATURE_COOPERATIVE_WORKQ), 0);

    assert_eq!(u64_at(&data, 0), 56);
    assert_eq!(u64_at(&data, 8), 0x18);
    let main_qos = u64_at(&data, 16) as u32;
    assert_eq!(
        crate::threads::priority_thread_qos(u64::from(main_qos)),
        THREAD_QOS_LEGACY
    );
    assert_eq!(crate::threads::priority_relpri(u64::from(main_qos)), 0);
    assert_eq!(u32_at(&data, 24), 0x100);
    assert_eq!(u32_at(&data, 28), 0x28);
    assert_eq!(u32_at(&data, 32), 0x18);
    let hint = u64_at(&data, 36);
    assert_ne!(hint, 0);
    assert_eq!(hint & (GUEST_PAGE_SIZE - 1), 0);
    assert_eq!(u32_at(&data, 44), 0);
    assert_eq!(u32_at(&data, 48), 0x40);
    assert_eq!(u32_at(&data, 52), 0x50);

    let reg = &kernel.threads.registration;
    assert!(reg.registered && reg.modern);
    assert_eq!(reg.threadstart, 0x1000_2000);
    assert_eq!(reg.wqthread, 0x1000_3000);
    assert_eq!(reg.pthsize, 0x2000);
    assert_eq!(reg.dispatchqueue_offset, 0x18);
    assert_eq!(reg.tsd_offset, 0x100);
    assert_eq!(reg.mach_thread_self_offset, 0x18);
    assert_eq!(reg.return_to_kernel_offset, 0x28);
    assert_eq!(reg.wq_quantum_expiry_offset, 0x50);
    assert!(kernel.thread.pthread_registered);
    assert_eq!(kernel.threads.current().qos, THREAD_QOS_LEGACY);

    // XNU rejects a second registration.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_BSDTHREAD_REGISTER,
        &[0x1, 0x2, 0x2000, 0, 56, 0, 0],
    );
    assert_err(&state, EINVAL);
}

// ---------------------------------------------------------------------------
// bsdthread_create / terminate / cancellation
// ---------------------------------------------------------------------------

#[test]
fn bsdthread_create_publishes_port_tsd_and_resume_state() {
    let mut kernel = Kernel::new();
    let _ = register_modern(&mut kernel, 0x1000_2000, 0x1000_3000);
    let pthread = map_scratch(&mut kernel, 0x4000);
    let stack = map_scratch(&mut kernel, 0x4000) + 0x3000;

    let flags = PTHREAD_START_CUSTOM | PTHREAD_START_SUSPENDED;
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_BSDTHREAD_CREATE,
        &[0x1000_4000, 0x5555, stack, pthread, u64::from(flags)],
    );
    assert_ok(&state, pthread);

    assert_eq!(kernel.threads.len(), 2);
    let tid = kernel.threads.thread_ids()[1];
    assert_eq!(tid, 2);
    let record = kernel.threads.record(tid).unwrap().clone();
    assert_eq!(record.origin, ThreadOrigin::Pthread);
    assert_eq!(record.task_pid, kernel.pid);
    assert_eq!(record.pthread, pthread);
    assert_eq!(record.cthread_self, pthread + 0x100);
    assert_eq!(record.stack, stack);
    assert_eq!(record.function, 0x1000_4000);
    assert_eq!(record.function_arg, 0x5555);
    assert_eq!(record.tag, THREAD_TAG_PTHREAD);
    assert_eq!(record.suspend_count, 1);
    assert_eq!(record.effective_run_state(), ThreadRunState::Stopped);
    assert!(record.is_active());
    assert_eq!(kernel.ports.kind(record.port), Some(PortKind::Thread));
    assert!(kernel.ports.is_valid(record.port));
    assert_eq!(kernel.threads.tid_by_port(record.port), Some(2));

    // Starts in libpthread's trampoline with the ABI register arguments and
    // the SUSPENDED flag stripped / TSD_BASE_SET observed by libpthread.
    let expected_flags = flags & !PTHREAD_START_SUSPENDED | PTHREAD_START_TSD_BASE_SET;
    assert_eq!(record.cpu_state.pc, 0x1000_2000);
    assert_eq!(record.cpu_state.sp, stack);
    assert_eq!(record.cpu_state.x[0], pthread);
    assert_eq!(record.cpu_state.x[1], u64::from(record.port));
    assert_eq!(record.cpu_state.x[2], 0x1000_4000);
    assert_eq!(record.cpu_state.x[3], 0x5555);
    assert_eq!(record.cpu_state.x[4], stack);
    assert_eq!(record.cpu_state.x[5], u64::from(expected_flags));
    assert_eq!(record.start_flags, expected_flags);

    // The kernel published the Mach port into pthread->tsd[MACH_THREAD_SELF].
    assert_eq!(
        read_u64_guest(&kernel, pthread + 0x100 + 0x18),
        u64::from(record.port)
    );

    // Created-running thread and QoS-class decoding.
    let priority = crate::threads::make_priority_from_qos(THREAD_QOS_USER_INITIATED, -3, 0);
    let pthread2 = map_scratch(&mut kernel, 0x4000);
    let stack2 = map_scratch(&mut kernel, 0x4000) + 0x2000;
    let flags2 =
        PTHREAD_START_CUSTOM | PTHREAD_START_QOSCLASS | (priority & PTHREAD_START_QOSCLASS_MASK);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_BSDTHREAD_CREATE,
        &[0x1000_5000, 0, stack2, pthread2, u64::from(flags2)],
    );
    assert_ok(&state, pthread2);
    let tid2 = kernel.threads.thread_ids()[2];
    assert_eq!(tid2, 3);
    let rec2 = kernel.threads.record(tid2).unwrap().clone();
    assert_eq!(rec2.qos, THREAD_QOS_USER_INITIATED);
    assert_eq!(rec2.qos_importance, -3);
    assert_eq!(rec2.suspend_count, 0);
    assert_eq!(rec2.effective_run_state(), ThreadRunState::Running);

    // Missing PTHREAD_START_CUSTOM, bad QoS, and full thread table failures.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_BSDTHREAD_CREATE,
        &[1, 2, stack, pthread, 0],
    );
    assert_err(&state, EINVAL);
    let bad_flags = PTHREAD_START_CUSTOM | PTHREAD_START_QOSCLASS;
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_BSDTHREAD_CREATE,
        &[1, 2, stack, pthread, u64::from(bad_flags)],
    );
    assert_err(&state, EINVAL);

    // The Mach thread port answers MIG thread_info for the new pthread.
    let (ret, count, words) = thread_info_call(&mut kernel, rec2.port, THREAD_BASIC_INFO, 10);
    assert_eq!(ret, 0);
    assert_eq!(count, THREAD_BASIC_INFO_COUNT);
    assert_eq!(words[5], POLICY_TIMESHARE as u32);
    assert_eq!(words[6], ThreadRunState::Running.as_i32() as u32);
    let (ret, count, words) = thread_info_call(&mut kernel, rec2.port, THREAD_IDENTIFIER_INFO, 6);
    assert_eq!(ret, 0);
    assert_eq!(count, THREAD_IDENTIFIER_INFO_COUNT);
    assert_eq!(u64::from(words[0]) | (u64::from(words[1]) << 32), tid2);
    let handle = u64::from(words[2]) | (u64::from(words[3]) << 32);
    assert_eq!(handle, pthread2 + 0x100);
    let dq = u64::from(words[4]) | (u64::from(words[5]) << 32);
    assert_eq!(dq, pthread2 + 0x100 + 0x18);

    // A pthread-tagged thread cannot be terminated through Mach MIG.
    let reply = kobject_call(&mut kernel, rec2.port, THREAD_TERMINATE_ID, &[], 64);
    assert_simple_reply(&reply, THREAD_TERMINATE_ID, KERN_DENIED as i32);
}

#[test]
fn bsdthread_terminate_marks_current_frees_stack_and_deallocates_port() {
    let mut kernel = Kernel::new();
    let stack = map_scratch(&mut kernel, 0x4000);
    let extra_port = {
        let (_, state) = call_mach(&mut kernel, MACH_REPLY_PORT, &[]);
        state.x[0] as u32
    };
    let (outcome, state) = call_bsd(
        &mut kernel,
        SYS_BSDTHREAD_TERMINATE,
        &[stack, 0x4000, u64::from(extra_port), 0],
    );
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_ok(&state, 0);
    assert!(!kernel.memory.is_mapped(stack, 0x4000));
    assert!(!kernel.ports.is_valid(extra_port));
    let current = kernel.threads.current();
    assert!(current.terminated);
    assert_eq!(current.exit_status, Some(0));
    assert_eq!(current.run_state, ThreadRunState::Halted);

    // A null port/stack is fine and termination is idempotent bookkeeping-wise.
    let (_, state) = call_bsd(&mut kernel, SYS_BSDTHREAD_TERMINATE, &[0, 0, 0, 0]);
    assert_ok(&state, 0);
}

#[test]
fn pthread_cancel_syscalls_track_per_thread_state() {
    let mut kernel = Kernel::new();
    let _ = register_modern(&mut kernel, 0x1000_2000, 0x1000_3000);
    let pthread = map_scratch(&mut kernel, 0x4000);
    let stack = map_scratch(&mut kernel, 0x4000) + 0x3000;
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_BSDTHREAD_CREATE,
        &[
            0x1000_4000,
            0,
            stack,
            pthread,
            u64::from(PTHREAD_START_CUSTOM),
        ],
    );
    assert_ok(&state, pthread);
    let tid = kernel.threads.thread_ids()[1];
    let port = kernel.threads.record(tid).unwrap().port;

    let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_MARKCANCEL, &[u64::from(port)]);
    assert_ok(&state, 0);
    assert!(kernel.threads.record(tid).unwrap().cancel_pending);
    let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_MARKCANCEL, &[0xdead]);
    assert_err(&state, ESRCH);

    // Operations act on the current thread; switch to the target worker.
    assert!(kernel.switch_current_thread(tid));
    let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_CANCELED, &[2]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_CANCELED, &[0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_CANCELED, &[1]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_CANCELED, &[0]);
    assert_ok(&state, 0);
    assert!(kernel.threads.record(tid).unwrap().canceled);
    assert!(!kernel.threads.record(tid).unwrap().cancel_pending);
    let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_CANCELED, &[0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_PTHREAD_CANCELED, &[9]);
    assert_err(&state, EINVAL);

    // Back on main, markcancel of the self port mirrors into the legacy state.
    assert!(kernel.switch_current_thread(1));
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_PTHREAD_MARKCANCEL,
        &[u64::from(THREAD_SELF_PORT)],
    );
    assert_ok(&state, 0);
    assert!(kernel.thread.cancel_pending);
    assert!(kernel.threads.current().cancel_pending);
}

// ---------------------------------------------------------------------------
// Mach thread MIG services
// ---------------------------------------------------------------------------

#[test]
fn mach_thread_create_suspend_resume_terminate() {
    let mut kernel = Kernel::new();
    let (port, tid) = create_mach_thread(&mut kernel);
    let record = kernel.threads.record(tid).unwrap().clone();
    assert_eq!(record.origin, ThreadOrigin::Mach);
    assert_eq!(record.suspend_count, 1);
    assert_eq!(record.effective_run_state(), ThreadRunState::Stopped);
    assert_eq!(record.port, port);
    assert!(kernel.ports.is_valid(port));

    let (ret, count, words) = thread_info_call(&mut kernel, port, THREAD_BASIC_INFO, 10);
    assert_eq!(ret, 0);
    assert_eq!(count, THREAD_BASIC_INFO_COUNT);
    assert_eq!(words[6], ThreadRunState::Stopped.as_i32() as u32);
    assert_eq!(words[8], 1); // suspend_count

    // Resume from created-suspended: count 1 -> 0, running.
    let reply = kobject_call(&mut kernel, port, THREAD_RESUME_ID, &[], 64);
    assert_simple_reply(&reply, THREAD_RESUME_ID, 0);
    assert_eq!(kernel.threads.record(tid).unwrap().suspend_count, 0);
    assert_eq!(
        kernel.threads.record(tid).unwrap().effective_run_state(),
        ThreadRunState::Running
    );
    // Extra resume when not suspended fails like XNU.
    let reply = kobject_call(&mut kernel, port, THREAD_RESUME_ID, &[], 64);
    assert_simple_reply(&reply, THREAD_RESUME_ID, KERN_FAILURE as i32);

    // Recursive suspend counts.
    let reply = kobject_call(&mut kernel, port, THREAD_SUSPEND_ID, &[], 64);
    assert_simple_reply(&reply, THREAD_SUSPEND_ID, 0);
    let reply = kobject_call(&mut kernel, port, THREAD_SUSPEND_ID, &[], 64);
    assert_simple_reply(&reply, THREAD_SUSPEND_ID, 0);
    assert_eq!(kernel.threads.record(tid).unwrap().suspend_count, 2);
    assert_eq!(
        kernel.threads.record(tid).unwrap().effective_run_state(),
        ThreadRunState::Stopped
    );
    let reply = kobject_call(&mut kernel, port, THREAD_ABORT_ID, &[], 64);
    assert_simple_reply(&reply, THREAD_ABORT_ID, 0);
    assert!(kernel.threads.record(tid).unwrap().abort_pending);
    let reply = kobject_call(&mut kernel, port, THREAD_ABORT_ID + 1, &[], 64);
    assert_simple_reply(&reply, THREAD_ABORT_ID + 1, 0);
    let reply = kobject_call(&mut kernel, port, THREAD_ABORT_ID + 2, &[], 64);
    assert_simple_reply(&reply, THREAD_ABORT_ID + 2, 0);
    assert!(!kernel.threads.record(tid).unwrap().abort_pending);

    for _ in 0..2 {
        let reply = kobject_call(&mut kernel, port, THREAD_RESUME_ID, &[], 64);
        assert_simple_reply(&reply, THREAD_RESUME_ID, 0);
    }
    assert_eq!(
        kernel.threads.record(tid).unwrap().effective_run_state(),
        ThreadRunState::Running
    );

    // Terminate and verify subsequent calls report KERN_TERMINATED.
    let reply = kobject_call(&mut kernel, port, THREAD_TERMINATE_ID, &[], 64);
    assert_simple_reply(&reply, THREAD_TERMINATE_ID, 0);
    assert!(kernel.threads.record(tid).unwrap().terminated);
    assert_eq!(kernel.threads.record(tid).unwrap().exit_status, Some(0));
    let reply = kobject_call(&mut kernel, port, THREAD_TERMINATE_ID, &[], 64);
    assert_simple_reply(&reply, THREAD_TERMINATE_ID, KERN_TERMINATED as i32);
    let reply = kobject_call(&mut kernel, port, THREAD_SUSPEND_ID, &[], 64);
    assert_simple_reply(&reply, THREAD_SUSPEND_ID, KERN_TERMINATED as i32);
    let reply = kobject_call(&mut kernel, port, THREAD_RESUME_ID, &[], 64);
    assert_simple_reply(&reply, THREAD_RESUME_ID, KERN_TERMINATED as i32);
    let (ret, _, _) = thread_info_call(&mut kernel, port, THREAD_BASIC_INFO, 10);
    assert_eq!(ret, KERN_TERMINATED as i32);

    // A thread routine sent to a non-thread service port is invalid. (Sending
    // to an entirely unknown port fails earlier in mach_msg with
    // MACH_SEND_INVALID_DEST.)
    let reply = kobject_call(&mut kernel, TASK_SELF_PORT, THREAD_SUSPEND_ID, &[], 64);
    assert_simple_reply(&reply, THREAD_SUSPEND_ID, KERN_INVALID_ARGUMENT as i32);
}

#[test]
fn mach_thread_state_get_set_arm64_and_create_running() {
    let mut kernel = Kernel::new();
    let mut initial = crate::threads::ArmThreadState64::default();
    for (i, reg) in initial.x.iter_mut().enumerate() {
        *reg = 0x1000_0000_0000_0000 + i as u64;
    }
    initial.fp = 0x7000_1000;
    initial.lr = 0x1000_1234;
    initial.sp = 0x7000_2000;
    initial.pc = 0x1000_5000;
    initial.cpsr = 0x6000_0000;
    initial.flags = 0x1;

    let words = initial.encode_words();
    assert_eq!(words.len() as u32, ARM_THREAD_STATE64_COUNT);
    let mut args = Vec::new();
    push_u32(&mut args, ARM_THREAD_STATE64);
    push_u32(&mut args, words.len() as u32);
    for word in &words {
        push_u32(&mut args, *word);
    }
    let body = with_ndr(&args);
    let reply = kobject_call(
        &mut kernel,
        TASK_SELF_PORT,
        TASK_THREAD_CREATE_RUNNING_ID,
        &body,
        128,
    );
    let port = port_from_reply(&reply, TASK_THREAD_CREATE_RUNNING_ID);
    let tid = kernel.threads.record_by_port(port).unwrap().tid;
    let record = kernel.threads.record(tid).unwrap().clone();
    assert_eq!(record.cpu_state, initial);
    assert_eq!(record.suspend_count, 0);
    assert_eq!(record.effective_run_state(), ThreadRunState::Running);

    // thread_get_state on the new thread returns the exact ARM_THREAD_STATE64.
    let (ret, count, got) = thread_get_state_call(
        &mut kernel,
        port,
        THREAD_GET_STATE_ID,
        ARM_THREAD_STATE64,
        ARM_THREAD_STATE64_COUNT,
    );
    assert_eq!(ret, 0);
    assert_eq!(count, ARM_THREAD_STATE64_COUNT);
    assert_eq!(got, words);
    assert_eq!(
        crate::threads::ArmThreadState64::decode_words(&got).unwrap(),
        initial
    );

    // act_get_state targeting the current thread is invalid; on a peer it
    // behaves like thread_get_state.
    let (ret, _, _) = thread_get_state_call(
        &mut kernel,
        THREAD_SELF_PORT,
        THREAD_ACT_GET_STATE_ID,
        ARM_THREAD_STATE64,
        ARM_THREAD_STATE64_COUNT,
    );
    assert_eq!(ret, KERN_INVALID_ARGUMENT as i32);
    let (ret, _, got_peer) = thread_get_state_call(
        &mut kernel,
        port,
        THREAD_ACT_GET_STATE_ID,
        ARM_THREAD_STATE64,
        ARM_THREAD_STATE64_COUNT,
    );
    assert_eq!(ret, 0);
    assert_eq!(got_peer, words);
    // act_set_state on self is also invalid.
    let mut new_state = initial;
    new_state.x[10] = 0xDEAD_BEEF;
    new_state.pc = 0x1000_6000;
    new_state.sp = 0x6FFF_F000;
    let new_words = new_state.encode_words();
    assert_eq!(
        thread_set_state_call(
            &mut kernel,
            THREAD_SELF_PORT,
            THREAD_ACT_SET_STATE_ID,
            ARM_THREAD_STATE64,
            &new_words
        ),
        KERN_INVALID_ARGUMENT as i32
    );
    assert_eq!(
        thread_set_state_call(
            &mut kernel,
            port,
            THREAD_ACT_SET_STATE_ID,
            ARM_THREAD_STATE64,
            &new_words
        ),
        0
    );
    let (ret, _, got_new) = thread_get_state_call(
        &mut kernel,
        port,
        THREAD_GET_STATE_ID,
        ARM_THREAD_STATE64,
        ARM_THREAD_STATE64_COUNT,
    );
    assert_eq!(ret, 0);
    assert_eq!(got_new, new_words);
    assert_eq!(kernel.threads.record(tid).unwrap().cpu_state, new_state);

    // Short buffer / bad flavor / short request are rejected.
    let (ret, _, _) = thread_get_state_call(
        &mut kernel,
        port,
        THREAD_GET_STATE_ID,
        ARM_THREAD_STATE64,
        10,
    );
    assert_eq!(ret, KERN_INVALID_ARGUMENT as i32);
    let (ret, _, _) = thread_get_state_call(
        &mut kernel,
        port,
        THREAD_GET_STATE_ID,
        999,
        ARM_THREAD_STATE64_COUNT,
    );
    assert_eq!(ret, KERN_INVALID_ARGUMENT as i32);
    assert_eq!(
        thread_set_state_call(&mut kernel, port, THREAD_SET_STATE_ID, 999, &new_words),
        KERN_INVALID_ARGUMENT as i32
    );
    let short_words = &new_words[..10];
    assert_eq!(
        thread_set_state_call(
            &mut kernel,
            port,
            THREAD_SET_STATE_ID,
            ARM_THREAD_STATE64,
            short_words
        ),
        KERN_INVALID_ARGUMENT as i32
    );

    // Thread identifier handle uses the thread's TSD base (zero for Mach threads).
    let (ret, _, ident) = thread_info_call(
        &mut kernel,
        port,
        THREAD_IDENTIFIER_INFO,
        THREAD_IDENTIFIER_INFO_COUNT,
    );
    assert_eq!(ret, 0);
    assert_eq!(u64::from(ident[0]) | (u64::from(ident[1]) << 32), tid);
    assert_eq!(u64::from(ident[2]) | (u64::from(ident[3]) << 32), 0);
    assert_eq!(u64::from(ident[4]) | (u64::from(ident[5]) << 32), 0);
}

#[test]
fn mach_thread_info_flavors_and_main_thread_identifier() {
    let mut kernel = Kernel::new();
    let _ = register_legacy(&mut kernel, 0x1000_2000, 0x1000_3000, 0x100, 0x18);
    // Platform trap: set the main thread's TSD base.
    let mut state = GuestState::default();
    state.x[16] = u64::from(PLATFORM_SYSCALL_TRAP_NO);
    state.x[3] = PLATFORM_SYSCALL_SET_CTHREAD;
    state.x[0] = 0x1000_0000;
    assert_eq!(kernel.handle_syscall(&mut state), SyscallOutcome::Continue);
    assert_eq!(kernel.threads.current().cthread_self, 0x1000_0000);
    assert_eq!(kernel.thread.cthread_self, 0x1000_0000);

    let (ret, count, basic) = thread_info_call(
        &mut kernel,
        THREAD_SELF_PORT,
        THREAD_BASIC_INFO,
        THREAD_BASIC_INFO_COUNT,
    );
    assert_eq!(ret, 0);
    assert_eq!(count, THREAD_BASIC_INFO_COUNT);
    assert_eq!(basic.len(), 10);
    assert_eq!(basic[4], 0); // cpu_usage
    assert_eq!(basic[5], POLICY_TIMESHARE as u32);
    assert_eq!(basic[6], ThreadRunState::Running.as_i32() as u32);
    assert_eq!(basic[7], 0); // flags
    assert_eq!(basic[8], 0); // suspend_count
    assert_eq!(basic[9], 0); // sleep_time

    let (ret, count, ident) = thread_info_call(
        &mut kernel,
        THREAD_SELF_PORT,
        THREAD_IDENTIFIER_INFO,
        THREAD_IDENTIFIER_INFO_COUNT,
    );
    assert_eq!(ret, 0);
    assert_eq!(count, THREAD_IDENTIFIER_INFO_COUNT);
    assert_eq!(u64::from(ident[0]) | (u64::from(ident[1]) << 32), 1);
    assert_eq!(
        u64::from(ident[2]) | (u64::from(ident[3]) << 32),
        0x1000_0000
    );
    assert_eq!(
        u64::from(ident[4]) | (u64::from(ident[5]) << 32),
        0x1000_0018
    );

    let (ret, count, ext) = thread_info_call(
        &mut kernel,
        THREAD_SELF_PORT,
        THREAD_EXTENDED_INFO,
        THREAD_EXTENDED_INFO_COUNT,
    );
    assert_eq!(ret, 0);
    assert_eq!(count, THREAD_EXTENDED_INFO_COUNT);
    assert_eq!(ext.len(), 28);
    assert_eq!(ext[5], POLICY_TIMESHARE as u32); // pth_policy at word 5
    assert_eq!(ext[6], ThreadRunState::Running.as_i32() as u32);
    assert!(ext[12..].iter().all(|w| *w == 0)); // empty name

    // Zero user/system time plus accounting hook.
    kernel.account_thread_time(1, 2_500_000_000, 750_000_000);
    let (_, _, basic) = thread_info_call(&mut kernel, THREAD_SELF_PORT, THREAD_BASIC_INFO, 10);
    assert_eq!(basic[0], 2);
    assert_eq!(basic[1], 500_000);
    assert_eq!(basic[2], 0);
    assert_eq!(basic[3], 750_000);

    // Too-small count and unknown flavor.
    let (ret, _, _) = thread_info_call(&mut kernel, THREAD_SELF_PORT, THREAD_BASIC_INFO, 4);
    assert_eq!(ret, KERN_INVALID_ARGUMENT as i32);
    let (ret, _, _) = thread_info_call(&mut kernel, THREAD_SELF_PORT, 99, 32);
    assert_eq!(ret, KERN_INVALID_ARGUMENT as i32);

    // TSD base is per-thread: switching changes platform-trap get/set and
    // thread_info identifier handle; main keeps its own.
    let stack3 = map_scratch(&mut kernel, 0x4000) + 0x3000;
    let pthread3 = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_BSDTHREAD_CREATE,
        &[
            0x1000_4000,
            0,
            stack3,
            pthread3,
            u64::from(PTHREAD_START_CUSTOM),
        ],
    );
    assert!(!state.carry());
    let tid2 = kernel.threads.thread_ids()[1];
    assert!(kernel.switch_current_thread(tid2));
    let mut state = GuestState::default();
    state.x[16] = u64::from(PLATFORM_SYSCALL_TRAP_NO);
    state.x[3] = PLATFORM_SYSCALL_SET_CTHREAD;
    state.x[0] = 0x2000_0000;
    assert_eq!(kernel.handle_syscall(&mut state), SyscallOutcome::Continue);
    assert_eq!(
        kernel.threads.record(tid2).unwrap().cthread_self,
        0x2000_0000
    );
    assert_eq!(kernel.threads.current().cthread_self, 0x2000_0000);
    let (_, state) = call_bsd(&mut kernel, SYS_THREAD_SELFID, &[]);
    assert_ok(&state, tid2);
    let mut state = GuestState::default();
    state.x[16] = u64::from(PLATFORM_SYSCALL_TRAP_NO);
    state.x[3] = PLATFORM_SYSCALL_GET_CTHREAD;
    kernel.handle_syscall(&mut state);
    assert_eq!(state.x[0], 0x2000_0000);
    assert!(kernel.switch_current_thread(1));
    let mut state = GuestState::default();
    state.x[16] = u64::from(PLATFORM_SYSCALL_TRAP_NO);
    state.x[3] = PLATFORM_SYSCALL_GET_CTHREAD;
    kernel.handle_syscall(&mut state);
    assert_eq!(state.x[0], 0x1000_0000);
}

#[test]
fn mach_thread_policy_set_get_and_special_ports() {
    let mut kernel = Kernel::new();
    let (port, _tid) = create_mach_thread(&mut kernel);

    // QOS policy set/get round trip.
    assert_eq!(
        policy_set_call(&mut kernel, port, THREAD_QOS_POLICY, &[3, -5]),
        0
    );
    let (ret, count, words, get_def) = policy_get_call(&mut kernel, port, THREAD_QOS_POLICY, 2, 0);
    assert_eq!(ret, 0);
    assert_eq!(count, 2);
    assert_eq!(words, vec![3, (-5i32) as u32]);
    assert_eq!(get_def, 0);
    let (ret, count, words, get_def) = policy_get_call(&mut kernel, port, THREAD_QOS_POLICY, 2, 1);
    assert_eq!(ret, 0);
    assert_eq!(count, 2);
    assert_eq!(words, vec![0, 0]);
    assert_eq!(get_def, 1);

    // Invalid QoS tier / importance / short buffer.
    assert_eq!(
        policy_set_call(&mut kernel, port, THREAD_QOS_POLICY, &[7, 0]),
        KERN_INVALID_ARGUMENT as i32
    );
    assert_eq!(
        policy_set_call(&mut kernel, port, THREAD_QOS_POLICY, &[3, 1]),
        KERN_INVALID_ARGUMENT as i32
    );
    assert_eq!(
        policy_set_call(&mut kernel, port, THREAD_QOS_POLICY, &[0, -1]),
        KERN_INVALID_ARGUMENT as i32
    );
    assert_eq!(
        policy_get_call(&mut kernel, port, THREAD_QOS_POLICY, 1, 0).0,
        KERN_INVALID_ARGUMENT as i32
    );
    assert_eq!(
        policy_set_call(&mut kernel, port, 999, &[0]),
        KERN_INVALID_ARGUMENT as i32
    );

    // Extended policy: timeshare vs fixed.
    assert_eq!(
        policy_set_call(&mut kernel, port, THREAD_EXTENDED_POLICY, &[0]),
        0
    );
    let (ret, count, words, get_def) =
        policy_get_call(&mut kernel, port, THREAD_EXTENDED_POLICY, 1, 0);
    assert_eq!(ret, 0);
    assert_eq!(count, 1);
    assert_eq!(words, vec![0]);
    assert_eq!(get_def, 0);
    assert_eq!(
        policy_set_call(&mut kernel, port, THREAD_EXTENDED_POLICY, &[1]),
        0
    );
    let (_, _, words, _) = policy_get_call(&mut kernel, port, THREAD_EXTENDED_POLICY, 1, 0);
    assert_eq!(words, vec![1]);
    // Precedence and affinity.
    assert_eq!(
        policy_set_call(&mut kernel, port, THREAD_PRECEDENCE_POLICY, &[7]),
        0
    );
    let (_, count, words, _) = policy_get_call(&mut kernel, port, THREAD_PRECEDENCE_POLICY, 1, 0);
    assert_eq!(count, 1);
    assert_eq!(words, vec![7]);
    assert_eq!(
        policy_set_call(&mut kernel, port, THREAD_AFFINITY_POLICY, &[42]),
        0
    );
    let (_, _, words, _) = policy_get_call(&mut kernel, port, THREAD_AFFINITY_POLICY, 1, 0);
    assert_eq!(words, vec![42]);
    // Time constraint policy and default reporting.
    assert_eq!(
        policy_set_call(
            &mut kernel,
            port,
            THREAD_TIME_CONSTRAINT_POLICY,
            &[1000, 200, 500, 1]
        ),
        0
    );
    let (ret, count, words, get_def) =
        policy_get_call(&mut kernel, port, THREAD_TIME_CONSTRAINT_POLICY, 4, 0);
    assert_eq!(ret, 0);
    assert_eq!(count, 4);
    assert_eq!(words, vec![1000, 250, 500, 1]); // computation raised to constraint/2
    assert_eq!(get_def, 0);
    assert_eq!(
        policy_get_call(&mut kernel, port, THREAD_TIME_CONSTRAINT_POLICY, 3, 0).0,
        KERN_INVALID_ARGUMENT as i32
    );
    // Extended policy reports default for a realtime thread.
    let (_, _, words, get_def) = policy_get_call(&mut kernel, port, THREAD_EXTENDED_POLICY, 1, 0);
    assert_eq!(words, vec![1]);
    assert_eq!(get_def, 1);

    // Thread special port get/set.
    let mut args = Vec::new();
    push_i32(&mut args, 1); // THREAD_KERNEL_PORT
    let reply = kobject_call(
        &mut kernel,
        port,
        THREAD_GET_SPECIAL_PORT_ID,
        &with_ndr(&args),
        128,
    );
    let returned = port_from_reply(&reply, THREAD_GET_SPECIAL_PORT_ID);
    assert_eq!(returned, port);

    let special = {
        let (_, state) = call_mach(&mut kernel, MACH_REPLY_PORT, &[]);
        state.x[0] as u32
    };
    let mut args = Vec::new();
    push_u32(&mut args, 1); // desc_count
    push_u32(&mut args, special);
    push_u32(&mut args, 0);
    push_u32(&mut args, 0);
    args.extend_from_slice(&NDR);
    push_i32(&mut args, 1);
    let reply = kobject_call(&mut kernel, port, THREAD_SET_SPECIAL_PORT_ID, &args, 128);
    assert_simple_reply(&reply, THREAD_SET_SPECIAL_PORT_ID, 0);
    let mut args = Vec::new();
    push_i32(&mut args, 1);
    let reply = kobject_call(
        &mut kernel,
        port,
        THREAD_GET_SPECIAL_PORT_ID,
        &with_ndr(&args),
        128,
    );
    assert_eq!(port_from_reply(&reply, THREAD_GET_SPECIAL_PORT_ID), special);
}

#[test]
fn mach_task_threads_lists_live_threads() {
    let mut kernel = Kernel::new();
    let (port, _tid) = create_mach_thread(&mut kernel);
    let reply = kobject_call(&mut kernel, TASK_SELF_PORT, TASK_THREADS_ID, &[], 256);
    assert!(reply_is_complex(&reply));
    assert_eq!(reply_size(&reply), 56);
    assert_eq!(reply_id(&reply), TASK_THREADS_ID + 100);
    assert_eq!(u32_at(&reply, 24), 1);
    let buf_addr = u64_at(&reply, 28);
    let count = u32_at(&reply, 52);
    assert_eq!(count, 2);
    assert_eq!(u32_at(&reply, 40), 2);
    let names: Vec<u32> = (0..count)
        .map(|i| read_u32_guest(&kernel, buf_addr + u64::from(i) * 4))
        .collect();
    assert!(names.contains(&THREAD_SELF_PORT));
    assert!(names.contains(&port));
    // After terminating the created thread task_threads only lists main.
    let term = kobject_call(&mut kernel, port, THREAD_TERMINATE_ID, &[], 64);
    assert_simple_reply(&term, THREAD_TERMINATE_ID, 0);
    let reply = kobject_call(&mut kernel, TASK_SELF_PORT, TASK_THREADS_ID, &[], 256);
    assert_eq!(u32_at(&reply, 52), 1);
}

// ---------------------------------------------------------------------------
// Workqueue engine
// ---------------------------------------------------------------------------

#[test]
fn workq_open_dispatch_config_and_errors() {
    let mut kernel = Kernel::new();
    let state = register_legacy(&mut kernel, 0x1000_1000, 0x1000_2000, 0x100, 0x18);
    assert_ok(&state, 0);

    // NEWSPISUPP is allowed before workq_open.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_QUEUE_NEWSPISUPP), 0, 0x20, 1],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.workqueue.dispatchqueue_serialno_offset, 0x20);
    assert!(kernel.workqueue.kevent_supported);

    // REQTHREADS before open is EINVAL.
    let priority = crate::threads::make_priority_from_qos(THREAD_QOS_UTILITY, 0, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_QUEUE_REQTHREADS), 0, 1, u64::from(priority)],
    );
    assert_err(&state, EINVAL);

    let (_, state) = call_bsd(&mut kernel, SYS_WORKQ_OPEN, &[]);
    assert_ok(&state, 0);
    assert!(kernel.workqueue.opened);
    let (_, state) = call_bsd(&mut kernel, SYS_WORKQ_OPEN, &[]);
    assert_ok(&state, 0);

    // WQOPS_SETUP_DISPATCH v2.
    let cfg = map_scratch(&mut kernel, 0x4000);
    let mut bytes = Vec::new();
    push_u32(&mut bytes, 2);
    push_u32(&mut bytes, 0);
    bytes.extend_from_slice(&0x1111u64.to_le_bytes());
    bytes.extend_from_slice(&0x2222u64.to_le_bytes());
    write_guest(&mut kernel, cfg, &bytes);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_SETUP_DISPATCH), cfg, 24, 0],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.workqueue.dispatchqueue_serialno_offset, 0x1111);
    assert_eq!(kernel.workqueue.dispatchqueue_label_offset, 0x2222);

    // Unsupported flags/version -> ENOTSUP; invalid pointer -> EFAULT.
    write_guest(&mut kernel, cfg + 4, &1u32.to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_SETUP_DISPATCH), cfg, 24, 0],
    );
    assert_err(&state, ENOTSUP);
    write_guest(&mut kernel, cfg + 4, &0u32.to_le_bytes());
    write_guest(&mut kernel, cfg, &0u32.to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_SETUP_DISPATCH), cfg, 24, 0],
    );
    assert_err(&state, ENOTSUP);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_SETUP_DISPATCH), 0x10, 24, 0],
    );
    assert_err(&state, EFAULT);

    // Invalid operations / priorities / worker-only returns on main.
    let (_, state) = call_bsd(&mut kernel, SYS_WORKQ_KERNRETURN, &[0x99, 0, 0, 0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_THREAD_RETURN), 0, 0, 0],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_SHOULD_NARROW), 0, u64::from(priority), 0],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_QUEUE_REQTHREADS), 0, 1, 0],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_QUEUE_REQTHREADS), 0, 0, u64::from(priority)],
    );
    assert_err(&state, EINVAL);
    assert_eq!(kernel.workqueue.nthreads, 0);
}

#[test]
fn workq_constrained_admission_blocking_and_pool_limits() {
    let mut kernel = Kernel::new();
    setup_workqueue(&mut kernel);
    kernel.workqueue.configure_limits(8, 2, 2);
    let priority = crate::threads::make_priority_from_qos(THREAD_QOS_UTILITY, 0, 0);

    // Ask for 3 constrained workers: only max_constrained=2 are admitted; the
    // remaining demand stays queued.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_QUEUE_REQTHREADS), 0, 3, u64::from(priority)],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.workqueue.nthreads, 2);
    assert_eq!(kernel.workqueue.constrained_threads_scheduled, 2);
    assert_eq!(kernel.workqueue.runnable_constrained, 2);
    assert_eq!(kernel.workqueue.threads_scheduled, 2);
    assert_eq!(kernel.workqueue.pending_requests.len(), 1);
    assert_eq!(kernel.workqueue.pending_requests[0].remaining, 1);
    let worker_ids: Vec<u64> = kernel.workqueue.workers.keys().copied().collect();
    assert_eq!(worker_ids.len(), 2);
    for id in &worker_ids {
        let worker = kernel.workqueue.worker(*id).unwrap();
        assert_eq!(worker.kind, WorkqWorkerKind::Constrained);
        assert_eq!(worker.state, WorkqWorkerState::Runnable);
        assert_eq!(worker.qos, THREAD_QOS_UTILITY);
        assert_ne!(worker.upcall_flags & WQ_FLAG_THREAD_NEWSPI, 0);
        assert_eq!(worker.upcall_flags & WQ_FLAG_THREAD_REUSE, 0);
        assert_eq!(
            worker.upcall_flags & WQ_FLAG_THREAD_PRIO_QOS,
            WQ_FLAG_THREAD_PRIO_QOS
        );
        assert_eq!(
            worker.upcall_flags & WQ_FLAG_THREAD_PRIO_MASK,
            u32::from(THREAD_QOS_UTILITY)
        );
        assert!(worker.tid >= 2);
        assert!(kernel.ports.is_valid(worker.port));
        let record = kernel.threads.record(worker.tid).unwrap();
        assert_eq!(record.origin, ThreadOrigin::Workqueue);
        assert_eq!(record.tag, THREAD_TAG_WORKQUEUE);
        assert_eq!(record.workq_worker, Some(*id));
        assert_eq!(record.nice, 0);
    }

    // Blocking releases the runnable slot (CPU parallelism) but the worker
    // still counts against the constrained pool of 2, so the pending demand
    // is not admitted.
    let first = worker_ids[0];
    assert!(kernel.workq_block_worker(first));
    assert_eq!(
        kernel.workqueue.worker(first).unwrap().state,
        WorkqWorkerState::Blocked
    );
    assert_eq!(kernel.workqueue.runnable_constrained, 1);
    assert_eq!(kernel.workqueue.constrained_threads_scheduled, 2);
    assert_eq!(kernel.workqueue.nthreads, 2);
    assert_eq!(kernel.workqueue.pending_requests[0].remaining, 1);
    assert_eq!(
        kernel
            .threads
            .record(kernel.workqueue.worker(first).unwrap().tid)
            .unwrap()
            .effective_run_state(),
        ThreadRunState::Waiting
    );
    assert!(kernel.workq_unblock_worker(first));
    assert_eq!(kernel.workqueue.runnable_constrained, 2);

    // Raising the CPU count lets a blocked worker's released slot be used:
    // with pool limit raised to 3 and CPU 1, blocking one worker admits the
    // pending demand into a new runnable worker while keeping two scheduled.
    kernel.workqueue.configure_limits(8, 3, 3);
    // configure_limits dispatches pending immediately (pool now has room):
    assert_eq!(kernel.workqueue.nthreads, 3);
    assert_eq!(kernel.workqueue.pending_requests.len(), 0);
    assert_eq!(kernel.workqueue.creations, 3);

    // Terminating a worker frees its slot and re-evaluates pending work.
    let second = worker_ids[1];
    assert!(kernel.workq_terminate_worker(second));
    assert_eq!(kernel.workqueue.nthreads, 2);
    assert_ne!(
        kernel.workqueue.worker(second).unwrap().state,
        WorkqWorkerState::Runnable
    );
    let tid = kernel.workqueue.worker(second).unwrap().tid;
    assert!(kernel.threads.record(tid).unwrap().terminated);
    // New request now spawns a fresh worker (id beyond the initial two).
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_QUEUE_REQTHREADS), 0, 1, u64::from(priority)],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.workqueue.nthreads, 3);
    assert_eq!(kernel.workqueue.creations, 4);
}

#[test]
fn workq_runnable_slot_is_capped_by_cpu_count() {
    let mut kernel = Kernel::new();
    setup_workqueue(&mut kernel);
    kernel.workqueue.configure_limits(8, 8, 1);
    let priority = crate::threads::make_priority_from_qos(THREAD_QOS_USER_INITIATED, 0, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_QUEUE_REQTHREADS), 0, 2, u64::from(priority)],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.workqueue.nthreads, 1);
    assert_eq!(kernel.workqueue.runnable_constrained, 1);
    assert_eq!(kernel.workqueue.pending_requests[0].remaining, 1);

    let first = *kernel.workqueue.workers.keys().next().unwrap();
    assert!(kernel.workq_block_worker(first));
    // Blocked releases the runnable slot, so the pending constrained request
    // is admitted into a second runnable worker.
    assert_eq!(kernel.workqueue.nthreads, 2);
    assert_eq!(kernel.workqueue.constrained_threads_scheduled, 2);
    assert_eq!(kernel.workqueue.runnable_constrained, 1);
    assert_eq!(kernel.workqueue.pending_requests.len(), 0);
    let second = *kernel.workqueue.workers.keys().last().unwrap();
    assert_ne!(first, second);
    assert_eq!(
        kernel.workqueue.worker(second).unwrap().state,
        WorkqWorkerState::Runnable
    );
}

#[test]
fn workq_overcommit_and_cooperative_pools() {
    let mut kernel = Kernel::new();
    setup_workqueue(&mut kernel);
    kernel.workqueue.configure_limits(10, 1, 1);

    // Overcommit ignores constrained and CPU limits.
    let overcommit = PTHREAD_PRIORITY_OVERCOMMIT_FLAG
        | crate::threads::make_priority_from_qos(THREAD_QOS_BACKGROUND, 0, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[
            u64::from(WQOPS_QUEUE_REQTHREADS),
            0,
            2,
            u64::from(overcommit),
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.workqueue.nthreads, 2);
    assert_eq!(kernel.workqueue.constrained_threads_scheduled, 0);
    for worker in kernel.workqueue.workers.values() {
        assert_eq!(worker.kind, WorkqWorkerKind::Overcommit);
        assert_ne!(worker.upcall_flags & WQ_FLAG_THREAD_OVERCOMMIT, 0);
        assert_eq!(worker.qos, THREAD_QOS_BACKGROUND);
    }
    let over_ids: Vec<u64> = kernel.workqueue.workers.keys().copied().collect();

    // Cooperative request validation: count > 1 is ENOTSUP; overcommit +
    // cooperative is EINVAL.
    let coop_pri = crate::threads::make_priority_from_qos(THREAD_QOS_USER_INITIATED, 0, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[
            u64::from(WQOPS_QUEUE_REQTHREADS2),
            0,
            2,
            u64::from(coop_pri),
        ],
    );
    assert_err(&state, ENOTSUP);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[
            u64::from(WQOPS_QUEUE_REQTHREADS2),
            0,
            1,
            u64::from(coop_pri | PTHREAD_PRIORITY_OVERCOMMIT_FLAG),
        ],
    );
    assert_err(&state, EINVAL);

    // Cooperative pool with CPU count 2 (and 2 overcommit workers already).
    kernel.workqueue.configure_limits(10, 1, 2);
    assert_eq!(kernel.workqueue.max_cooperative_threads, 2);
    for _ in 0..2 {
        let (_, state) = call_bsd(
            &mut kernel,
            SYS_WORKQ_KERNRETURN,
            &[
                u64::from(WQOPS_QUEUE_REQTHREADS2),
                0,
                1,
                u64::from(coop_pri),
            ],
        );
        assert_ok(&state, 0);
    }
    let coop_ids: Vec<u64> = kernel
        .workqueue
        .workers
        .values()
        .filter(|w| w.kind == WorkqWorkerKind::Cooperative)
        .map(|w| w.id)
        .collect();
    assert_eq!(coop_ids.len(), 2);
    assert_eq!(kernel.workqueue.cooperative_threads_scheduled, 2);
    for id in &coop_ids {
        let worker = kernel.workqueue.worker(*id).unwrap();
        assert_eq!(worker.state, WorkqWorkerState::Runnable);
        assert_ne!(worker.upcall_flags & WQ_FLAG_THREAD_COOPERATIVE, 0);
        assert_eq!(worker.upcall_flags & WQ_FLAG_THREAD_OVERCOMMIT, 0);
    }

    // A third cooperative request waits while the pool is saturated.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[
            u64::from(WQOPS_QUEUE_REQTHREADS2),
            0,
            1,
            u64::from(coop_pri),
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.workqueue.cooperative_threads_scheduled, 2);
    assert_eq!(
        kernel
            .workqueue
            .pending_requests
            .iter()
            .filter(|r| r.kind == WorkqWorkerKind::Cooperative)
            .map(|r| r.remaining)
            .sum::<u32>(),
        1
    );

    // Terminating the overcommit workers doesn't disturb cooperative counts;
    // terminating a cooperative worker admits the queued cooperative demand
    // (via the unserviced-bucket rule or free pool slot).
    for id in &over_ids {
        assert!(kernel.workq_terminate_worker(*id));
    }
    let removed = coop_ids[0];
    assert!(kernel.workq_terminate_worker(removed));
    let coop_now: Vec<u64> = kernel
        .workqueue
        .workers
        .values()
        .filter(|w| {
            w.kind == WorkqWorkerKind::Cooperative && w.state != WorkqWorkerState::Terminated
        })
        .map(|w| w.id)
        .collect();
    assert_eq!(coop_now.len(), 2);
    assert_eq!(kernel.workqueue.cooperative_threads_scheduled, 2);
}

#[test]
fn workq_worker_return_reuse_park_and_kevent_flags() {
    let mut kernel = Kernel::new();
    setup_workqueue(&mut kernel);
    kernel.workqueue.configure_limits(8, 2, 1);
    let priority = crate::threads::make_priority_from_qos(THREAD_QOS_LEGACY, 0, 0);
    kernel
        .workqueue
        .request_worker(
            WorkqWorkerKind::Constrained,
            THREAD_QOS_LEGACY,
            1,
            false,
            false,
            false,
        )
        .unwrap();
    kernel.sync_workqueue_workers();
    let wid = *kernel.workqueue.workers.keys().next().unwrap();
    let worker = kernel.workqueue.worker(wid).unwrap().clone();
    assert_eq!(worker.state, WorkqWorkerState::Runnable);
    assert_eq!(kernel.workqueue.creations, 1);

    // Queue a second constrained request; CPU cap keeps it pending.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_QUEUE_REQTHREADS), 0, 1, u64::from(priority)],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.workqueue.pending_requests.len(), 1);

    // Returning the worker rebinds it (REUSE flag) to the pending request
    // without spawning a new thread.
    let outcome = kernel
        .workq_return_worker(wid, WQOPS_THREAD_RETURN, 0, 0)
        .unwrap();
    match outcome {
        WorkqReturnOutcome::Rebound { flags, qos, kind } => {
            assert_eq!(kind, WorkqWorkerKind::Constrained);
            assert_eq!(qos, THREAD_QOS_LEGACY);
            assert_ne!(flags & WQ_FLAG_THREAD_NEWSPI, 0);
            assert_ne!(flags & WQ_FLAG_THREAD_REUSE, 0);
            assert_eq!(flags & WQ_FLAG_THREAD_PRIO_QOS, WQ_FLAG_THREAD_PRIO_QOS);
            assert_eq!(
                flags & WQ_FLAG_THREAD_PRIO_MASK,
                u32::from(THREAD_QOS_LEGACY)
            );
        }
        other => panic!("expected rebound, got {other:?}"),
    }
    assert_eq!(kernel.workqueue.creations, 1);
    assert_eq!(kernel.workqueue.nthreads, 1);
    assert_eq!(kernel.workqueue.pending_requests.len(), 0);
    assert_eq!(kernel.workqueue.fulfilled, 2);

    // No pending work -> park the worker on the idle list.
    let outcome = kernel
        .workq_return_worker(wid, WQOPS_THREAD_RETURN, 0, 0)
        .unwrap();
    assert_eq!(outcome, WorkqReturnOutcome::Parked);
    assert_eq!(
        kernel.workqueue.worker(wid).unwrap().state,
        WorkqWorkerState::Parked
    );
    assert_eq!(kernel.workqueue.thidlecount, 1);
    assert_eq!(kernel.workqueue.threads_scheduled, 0);
    assert_eq!(kernel.workqueue.constrained_threads_scheduled, 0);
    assert_eq!(kernel.workqueue.park_count, 1);
    let tid = kernel.workqueue.worker(wid).unwrap().tid;
    assert_eq!(
        kernel.threads.record(tid).unwrap().effective_run_state(),
        ThreadRunState::Waiting
    );

    // A new request wakes the parked worker instead of creating another.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_QUEUE_REQTHREADS), 0, 1, u64::from(priority)],
    );
    assert_ok(&state, 0);
    assert_eq!(kernel.workqueue.creations, 1);
    assert_eq!(kernel.workqueue.nthreads, 1);
    assert_eq!(kernel.workqueue.thidlecount, 0);
    assert_eq!(kernel.workqueue.wake_count, 1);
    assert_eq!(
        kernel.workqueue.worker(wid).unwrap().state,
        WorkqWorkerState::Runnable
    );
    assert_ne!(
        kernel.workqueue.worker(wid).unwrap().upcall_flags & WQ_FLAG_THREAD_REUSE,
        0
    );

    // Switch execution context to the worker and exercise the syscall path:
    // return with events from a non-kevent-bound worker is EINVAL.
    assert!(kernel.switch_current_thread(tid));
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_THREAD_KEVENT_RETURN), 0x1234, 3, 0],
    );
    assert_err(&state, EINVAL);
    // Returning with no events parks via syscall.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_THREAD_RETURN), 0, 0, 0],
    );
    assert_ok(&state, 0);
    assert_eq!(
        kernel.workqueue.worker(wid).unwrap().state,
        WorkqWorkerState::Parked
    );
    // SHOULD_NARROW on a parked worker still validates worker identity but
    // the worker is not overcommit; it computes allowance. Use a fresh
    // running worker below instead.
    assert!(kernel.switch_current_thread(1));

    // Kevent worker: events returning with a bound worker are accepted and
    // stored for the future kqueue layer.
    kernel
        .workqueue
        .request_worker(
            WorkqWorkerKind::Overcommit,
            THREAD_QOS_UTILITY,
            1,
            true,
            false,
            false,
        )
        .unwrap();
    kernel.sync_workqueue_workers();
    let kevent_worker = kernel
        .workqueue
        .workers
        .values()
        .find(|w| w.state == WorkqWorkerState::Runnable && w.kevent_bound)
        .unwrap()
        .clone();
    assert_ne!(kevent_worker.upcall_flags & WQ_FLAG_THREAD_KEVENT, 0);
    assert_ne!(kevent_worker.upcall_flags & WQ_FLAG_THREAD_OVERCOMMIT, 0);
    assert!(kernel.switch_current_thread(kevent_worker.tid));
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_THREAD_KEVENT_RETURN), 0xABCD_0000, 5, 0],
    );
    assert_ok(&state, 0);
    let after = kernel.workqueue.worker(kevent_worker.id).unwrap();
    assert_eq!(after.state, WorkqWorkerState::Parked);
    assert_eq!(
        after
            .last_kevent_return
            .map(|r| (r.eventlist, r.nevents, r.workloop)),
        Some((0xABCD_0000, 5, false))
    );
    kernel.threads.set_current_tid(1);
    kernel.switch_current_thread(1);

    // Workloop return is recorded as a workloop event return.
    kernel
        .workqueue
        .request_worker(
            WorkqWorkerKind::Overcommit,
            THREAD_QOS_USER_INITIATED,
            1,
            true,
            true,
            false,
        )
        .unwrap();
    kernel.sync_workqueue_workers();
    let wl = kernel
        .workqueue
        .workers
        .values()
        .find(|w| {
            w.state == WorkqWorkerState::Runnable
                && w.workloop_bound
                && w.last_kevent_return.is_none()
        })
        .unwrap()
        .clone();
    assert!(kernel.switch_current_thread(wl.tid));
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_THREAD_WORKLOOP_RETURN), 0x1111, 1, 0],
    );
    assert_ok(&state, 0);
    let after = kernel.workqueue.worker(wl.id).unwrap();
    assert_eq!(after.state, WorkqWorkerState::Parked);
    assert_eq!(
        after
            .last_kevent_return
            .map(|r| (r.eventlist, r.nevents, r.workloop)),
        Some((0x1111, 1, true))
    );
}

#[test]
fn workq_event_manager_exclusive_priority_and_should_narrow() {
    let mut kernel = Kernel::new();
    setup_workqueue(&mut kernel);
    kernel.workqueue.configure_limits(8, 2, 2);

    // Exclusive event manager.
    assert!(kernel.workq_request_event_manager());
    assert_eq!(kernel.workqueue.nthreads, 1);
    let manager_id = kernel.workqueue.event_manager_worker.unwrap();
    let manager = kernel.workqueue.worker(manager_id).unwrap().clone();
    assert_eq!(manager.kind, WorkqWorkerKind::EventManager);
    assert_eq!(manager.qos, WORKQ_THREAD_QOS_MANAGER);
    assert_ne!(manager.upcall_flags & WQ_FLAG_THREAD_EVENT_MANAGER, 0);
    assert_ne!(manager.upcall_flags & WQ_FLAG_THREAD_KEVENT, 0);
    assert!(kernel.workqueue.event_manager_scheduled());

    // A second manager request while the first is active does not create a
    // second manager thread.
    assert!(kernel.workq_request_event_manager());
    assert_eq!(kernel.workqueue.nthreads, 1);
    assert!(kernel.workqueue.event_manager_requested);
    assert_eq!(kernel.workqueue.creations, 1);

    // Returning the manager worker reuses it for the pending manager request.
    let outcome = kernel
        .workq_return_worker(manager_id, WQOPS_THREAD_KEVENT_RETURN, 0, 0)
        .unwrap();
    match outcome {
        WorkqReturnOutcome::Rebound { flags, kind, .. } => {
            assert_eq!(kind, WorkqWorkerKind::EventManager);
            assert_ne!(flags & WQ_FLAG_THREAD_REUSE, 0);
            assert_ne!(flags & WQ_FLAG_THREAD_EVENT_MANAGER, 0);
        }
        other => panic!("expected manager rebound, got {other:?}"),
    }
    assert_eq!(kernel.workqueue.nthreads, 1);
    assert!(!kernel.workqueue.event_manager_requested);
    assert_eq!(kernel.workqueue.event_manager_worker, Some(manager_id));

    // Return with no request parks the manager and releases the slot.
    let outcome = kernel
        .workq_return_worker(manager_id, WQOPS_THREAD_RETURN, 0, 0)
        .unwrap();
    assert_eq!(outcome, WorkqReturnOutcome::Parked);
    assert_eq!(kernel.workqueue.event_manager_worker, None);
    assert!(!kernel.workqueue.event_manager_scheduled());
    assert!(kernel.workqueue.thidlecount >= 1);

    // New manager request wakes the parked worker (still exclusive).
    assert!(kernel.workq_request_event_manager());
    assert_eq!(kernel.workqueue.creations, 1);
    assert_eq!(kernel.workqueue.event_manager_worker, Some(manager_id));
    assert_eq!(
        kernel.workqueue.worker(manager_id).unwrap().state,
        WorkqWorkerState::Runnable
    );

    // Event manager priority validation (priority is in `affinity`).
    let set_prio = |kernel: &mut Kernel, prio: u32| -> GuestState {
        let (_, state) = call_bsd(
            kernel,
            SYS_WORKQ_KERNRETURN,
            &[
                u64::from(WQOPS_SET_EVENT_MANAGER_PRIORITY),
                0,
                u64::from(prio),
                0,
            ],
        );
        state
    };
    let bad_zero = set_prio(&mut kernel, 0);
    assert_err(&bad_zero, EINVAL);
    let bad_relpri = crate::threads::make_priority_from_qos(THREAD_QOS_UTILITY, 1, 0);
    let bad = set_prio(&mut kernel, bad_relpri);
    assert_err(&bad, EINVAL);
    let legacy = crate::threads::make_priority_from_qos(THREAD_QOS_LEGACY, 0, 0);
    let ok = set_prio(&mut kernel, legacy);
    assert_ok(&ok, 0);
    let ui = crate::threads::make_priority_from_qos(THREAD_QOS_USER_INTERACTIVE, -2, 0);
    let ok = set_prio(&mut kernel, ui);
    assert_ok(&ok, 0);
    assert_eq!(kernel.workqueue.event_manager_priority, ui);
    let lower = crate::threads::make_priority_from_qos(THREAD_QOS_BACKGROUND, 0, 0);
    let ok = set_prio(&mut kernel, lower);
    assert_ok(&ok, 0);
    assert_eq!(kernel.workqueue.event_manager_priority, ui);
    let sched = PTHREAD_PRIORITY_SCHED_PRI_FLAG | 40;
    let ok = set_prio(&mut kernel, sched);
    assert_ok(&ok, 0);
    assert_eq!(kernel.workqueue.event_manager_priority, sched);

    // SHOULD_NARROW: two constrained runnable workers with cpu_count reduced
    // to 1 makes the allowance for an additional constrained thread zero.
    let mut k2 = Kernel::new();
    setup_workqueue(&mut k2);
    k2.workqueue.configure_limits(8, 2, 2);
    let pri = crate::threads::make_priority_from_qos(THREAD_QOS_USER_INITIATED, 0, 0);
    k2.workq_request_threads(WorkqWorkerKind::Constrained, THREAD_QOS_USER_INITIATED, 2)
        .unwrap();
    let ids: Vec<u64> = k2.workqueue.workers.keys().copied().collect();
    assert_eq!(ids.len(), 2);
    let narrow_worker = ids[0];
    assert!(!k2.workq_should_narrow(narrow_worker, pri).unwrap());
    k2.workqueue.cpu_count = 1;
    k2.workqueue.recompute_counts();
    assert!(k2.workq_should_narrow(narrow_worker, pri).unwrap());
    assert_eq!(k2.workqueue.narrow_count, 1);
    // Invalid priority on should_narrow is EINVAL.
    assert_eq!(k2.workq_should_narrow(narrow_worker, 0), Err(EINVAL));

    // Syscall path on worker thread.
    let tid = k2.workqueue.worker(narrow_worker).unwrap().tid;
    assert!(k2.switch_current_thread(tid));
    let (_, state) = call_bsd(
        &mut k2,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_SHOULD_NARROW), 0, u64::from(pri), 0],
    );
    assert_ok(&state, 1);
    let (_, state) = call_bsd(
        &mut k2,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_SHOULD_NARROW), 0, 0, 0],
    );
    assert_err(&state, EINVAL);
}

#[test]
fn thread_record_guest_state_conversion_and_workq_return_outcome_shape() {
    let mut record = ThreadRecord::new_mach(1000, 0x4000);
    record.cpu_state.pc = 0x1234;
    record.cpu_state.sp = 0x8000;
    record.cpu_state.x[0] = 0xAA;
    let mut state = record.to_guest_state();
    assert_eq!(state.pc, 0x1234);
    assert_eq!(state.sp, 0x8000);
    assert_eq!(state.x[0], 0xAA);
    state.x[1] = 0xBB;
    record.from_guest_state(&state);
    assert_eq!(record.cpu_state.x[1], 0xBB);
    assert!(valid_workq_qos(THREAD_QOS_MAINTENANCE));
    assert!(valid_workq_qos(THREAD_QOS_USER_INTERACTIVE));
    assert!(!valid_workq_qos(0));
    assert!(!valid_workq_qos(7));
    assert_eq!(
        crate::workqueue::kevent_upcall_addresses(0x7000_4000),
        Some((0x7000_4000 - 1152, 0x7000_4000 - 1152 - 32 * 1024))
    );
    // Tags/flags of a pthread record.
    let pthread = ThreadRecord::new_pthread(
        1000,
        0x4001,
        0x7000_1000,
        0x7000_1100,
        0x7000_2000,
        0x1000,
        0x2000,
        PTHREAD_START_CUSTOM,
        true,
    );
    assert_eq!(pthread.tag, THREAD_TAG_PTHREAD);
    assert_eq!(pthread.effective_run_state(), ThreadRunState::Stopped);
    assert_eq!(
        pthread.basic_info_words().len(),
        THREAD_BASIC_INFO_COUNT as usize
    );
    assert_eq!(
        pthread.extended_info_words().len(),
        THREAD_EXTENDED_INFO_COUNT as usize
    );
}
