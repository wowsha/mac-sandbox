//! Workloop thread-request and workqueue worker lifecycle tests: worker
//! creation, register/stack/event ABI setup, workqueue parking, rebinding on a
//! new workloop request, and the host exception-ports MIG reply.

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::sync::kqueue::{KEVENT_QOS_SIZE, KeventQos};
use crate::threads::{THREAD_TAG_WORKQUEUE, ThreadEvent};
use crate::workqueue::{
    KEVENT_QOS_S_SIZE, WQ_KEVENT_LIST_BYTES, WorkqWorkerState,
};
use crate::{Kernel, SyscallOutcome};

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
    state.x[16] = (-(trap as i64)) as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn scratch(kernel: &mut Kernel, len: usize) -> u64 {
    kernel.memory.map_anon(len, 0).expect("scratch mapping")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn register_workqueue(kernel: &mut Kernel) {
    const WQTHREAD: u64 = 0x1000_2000;
    let (_, state) = call_bsd(
        kernel,
        SYS_BSDTHREAD_REGISTER,
        &[0x1000_1000, WQTHREAD, 0x5, 0, 0, 0, 0x100],
    );
    assert!(!state.carry(), "bsdthread_register failed: {state:?}");
    let (_, state) = call_bsd(kernel, SYS_WORKQ_OPEN, &[]);
    assert!(!state.carry(), "workq_open failed: {state:?}");
}

fn request_workloop(
    kernel: &mut Kernel,
    workloop_id: u64,
    wlh_udata: u64,
) -> (SyscallOutcome, GuestState) {
    let change = scratch(kernel, KEVENT_QOS_SIZE);
    let kev = KeventQos {
        ident: workloop_id,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_ENABLE,
        qos: crate::threads::make_priority_from_qos(THREAD_QOS_LEGACY, 0, 0) as i32,
        udata: wlh_udata,
        fflags: NOTE_WL_THREAD_REQUEST | NOTE_WL_UPDATE_QOS | NOTE_WL_IGNORE_ESTALE,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    write_guest(kernel, change, &kev.encode_qos());
    let flags = KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST;
    call_bsd(
        kernel,
        SYS_KEVENT_ID,
        &[workloop_id, change, 1, 0, 0, 0, 0, u64::from(flags)],
    )
}

fn take_worker_event(kernel: &mut Kernel) -> u64 {
    kernel
        .drain_thread_events()
        .into_iter()
        .find_map(|event| match event {
            ThreadEvent::Create { tid } => Some(tid),
            ThreadEvent::Exit { .. } => None,
        })
        .expect("workqueue worker create event")
}

#[test]
fn workloop_thread_request_spawns_worker_with_event_abi() {
    let mut kernel = Kernel::new();
    register_workqueue(&mut kernel);
    let wl_id = 0x1234_5678;
    let wlh = 0x7000_0000_00a0;

    let (outcome, state) = request_workloop(&mut kernel, wl_id, wlh);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(!state.carry(), "kevent_id failed: {state:?}");

    let tid = take_worker_event(&mut kernel);
    let record = kernel.threads.record(tid).unwrap().clone();
    assert_eq!(record.tag, THREAD_TAG_WORKQUEUE);
    let worker_id = record.workq_worker.expect("workqueue worker id");
    let worker = kernel.workqueue.worker(worker_id).unwrap().clone();
    assert!(worker.workloop_bound);
    assert_eq!(worker.workloop_id, wl_id);
    assert_ne!(worker.upcall_flags & WQ_FLAG_THREAD_WORKLOOP, 0);
    assert_ne!(worker.upcall_flags & WQ_FLAG_THREAD_KEVENT, 0);

    assert!(kernel.prepare_workqueue_thread(tid));
    let record = kernel.threads.record(tid).unwrap().clone();
    let eventlist = record.pthread - WQ_KEVENT_LIST_BYTES as u64;
    let data_buf = eventlist - WORKQ_KEVENT_DATA_SIZE as u64;
    let expected_sp = (data_buf + (WORKQ_KEVENT_DATA_SIZE - 8) as u64) & !0xF;
    assert_eq!(record.cpu_state.pc, 0x1000_2000);
    assert_eq!(record.cpu_state.sp, expected_sp);
    assert_eq!(record.cpu_state.x[0], record.pthread);
    assert_eq!(record.cpu_state.x[1], u64::from(record.port));
    assert_eq!(record.cpu_state.x[2], record.stack_bottom);
    assert_eq!(record.cpu_state.x[3], eventlist);
    assert_eq!(record.cpu_state.x[4], u64::from(record.start_flags));
    assert_eq!(record.cpu_state.x[5], 1);
    assert_ne!(record.start_flags & WQ_FLAG_THREAD_TSD_BASE_SET, 0);
    assert_ne!(record.start_flags & WQ_FLAG_THREAD_WORKLOOP, 0);
    assert_eq!(
        kernel.memory.read_u64(eventlist - 8),
        Some(wl_id),
        "workloop id is copied below the eventlist"
    );
    let bytes = kernel
        .memory
        .read_bytes(eventlist, KEVENT_QOS_S_SIZE)
        .expect("eventlist bytes");
    let event = KeventQos::decode_qos(bytes).expect("decode workloop event");
    assert_eq!(event.ident, wl_id);
    assert_eq!(event.filter, EVFILT_WORKLOOP);
    assert_eq!(event.fflags & NOTE_WL_THREAD_REQUEST, NOTE_WL_THREAD_REQUEST);
    assert_eq!(event.udata, wlh);

    let kq = kernel.sync.kqueues.workloops.get(&wl_id).expect("workloop");
    let kq = kq.borrow();
    assert!(!kq.workloop.as_ref().unwrap().thread_request);
    let note = &kq.knotes[0];
    assert_eq!(note.filter, EVFILT_WORKLOOP);
    assert!(!note.pending);
}

#[test]
fn parked_workqueue_worker_rebinds_to_next_workloop_request() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    register_workqueue(&mut kernel);
    let wl1 = 0x1111_2222;
    let wl2 = 0x3333_4444;
    let (_, state) = request_workloop(&mut kernel, wl1, 0x8000_0000_1111);
    assert!(!state.carry());
    let tid = take_worker_event(&mut kernel);
    assert!(kernel.prepare_workqueue_thread(tid));
    let record = kernel.threads.record(tid).unwrap().clone();
    let eventlist = record.pthread - WQ_KEVENT_LIST_BYTES as u64;
    let worker_id = record.workq_worker.expect("worker id");

    assert!(kernel.switch_current_thread(tid));
    let (outcome, _) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_THREAD_WORKLOOP_RETURN), eventlist, 1, 0],
    );
    match outcome {
        SyscallOutcome::Blocked(info) => {
            assert_eq!(info.kind, crate::wait::WaitKind::WorkqPark);
            assert_eq!(info.tid, tid);
        }
        other => panic!("expected WorkqPark block, got {other:?}"),
    }
    assert!(kernel.is_thread_blocked(tid));
    assert_eq!(
        kernel.workqueue.worker(worker_id).unwrap().state,
        WorkqWorkerState::Parked
    );
    assert!(kernel.switch_current_thread(1));

    // A new workloop thread request reuses the parked worker and wakes it.
    let (outcome, state) = request_workloop(&mut kernel, wl2, 0x8000_0000_2222);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(!state.carry());
    assert!(
        kernel.drain_thread_events().is_empty(),
        "parked worker should be rebound, not duplicated"
    );
    assert!(kernel.has_ready_wait(tid));
    assert_eq!(
        kernel.wait_wake_reason(tid),
        Some(crate::wait::WaitWake::Woken)
    );
    let worker = kernel.workqueue.worker(worker_id).unwrap().clone();
    assert_eq!(worker.state, WorkqWorkerState::Runnable);
    assert_eq!(worker.workloop_id, wl2);
    assert_ne!(worker.upcall_flags & WQ_FLAG_THREAD_REUSE, 0);
    assert_ne!(worker.upcall_flags & WQ_FLAG_THREAD_WORKLOOP, 0);

    let mut resumed = GuestState::default();
    let outcome = kernel
        .resume_blocked_thread(tid, &mut resumed)
        .expect("resume parked worker");
    assert_eq!(outcome, SyscallOutcome::Continue);
    let record = kernel.threads.record(tid).unwrap().clone();
    assert_eq!(resumed.pc, 0x1000_2000);
    assert_eq!(resumed.x[0], record.pthread);
    assert_eq!(resumed.x[1], u64::from(record.port));
    assert_eq!(resumed.x[2], record.stack_bottom);
    assert_eq!(resumed.x[3], eventlist);
    assert_eq!(resumed.x[4], u64::from(record.start_flags));
    assert_eq!(resumed.x[5], 1);
    assert_ne!(record.start_flags & WQ_FLAG_THREAD_REUSE, 0);
    assert_eq!(
        kernel.memory.read_u64(eventlist - 8),
        Some(wl2),
        "rebind copies the new workloop id into the stack data area"
    );
    let bytes = kernel
        .memory
        .read_bytes(eventlist, KEVENT_QOS_S_SIZE)
        .expect("eventlist bytes");
    let event = KeventQos::decode_qos(bytes).expect("decode rebound event");
    assert_eq!(event.ident, wl2);
    assert_eq!(event.filter, EVFILT_WORKLOOP);
    assert_eq!(event.fflags & NOTE_WL_THREAD_REQUEST, NOTE_WL_THREAD_REQUEST);
    assert_eq!(event.udata, 0x8000_0000_2222);
    assert!(!kernel.is_thread_blocked(tid));
}

fn read_u32(kernel: &Kernel, addr: u64) -> u32 {
    kernel.memory.read_u32(addr).expect("mapped u32")
}

fn read_i32(kernel: &Kernel, addr: u64) -> i32 {
    read_u32(kernel, addr) as i32
}

#[allow(clippy::too_many_arguments)]
fn kobject_call(
    kernel: &mut Kernel,
    buf: u64,
    send_size: u32,
    rcv_size: u32,
    remote: u32,
    id: i32,
    complex: bool,
    desc_count: u32,
) -> (SyscallOutcome, GuestState) {
    let bits = if complex {
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND
    } else {
        MACH_MSG_TYPE_COPY_SEND
    };
    let x2 = (u64::from(send_size) << 32) | u64::from(bits);
    let x3 = u64::from(remote);
    let x4 = u64::from(id as u32) << 32;
    let x5 = u64::from(desc_count);
    let x6 = u64::from(rcv_size);
    let options = MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL;
    call_mach(
        kernel,
        MACH_MSG2_TRAP,
        &[buf, options, x2, x3, x4, x5, x6, 0],
    )
}

#[test]
fn host_get_exception_ports_mig_reply_matches_fixed_layout() {
    let mut kernel = Kernel::new();
    let buf = scratch(&mut kernel, 0x400);
    write_guest(&mut kernel, buf, &[0u8; 0x400]);
    let (outcome, state) = kobject_call(
        &mut kernel,
        buf,
        36,
        816,
        crate::ports::HOST_SELF_PORT,
        415,
        false,
        0,
    );
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_eq!(state.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32(&kernel, buf), 0x8000_0012);
    assert_eq!(read_u32(&kernel, buf + 4), 424);
    assert_eq!(read_i32(&kernel, buf + 20), 515);
    assert_eq!(read_u32(&kernel, buf + 24), 32);
    for i in 0..32u64 {
        let off = buf + 28 + i * 12;
        assert_eq!(read_u32(&kernel, off), 0);
        assert_eq!(read_u32(&kernel, off + 4), 0);
        assert_eq!(read_u32(&kernel, off + 8), 17 << 16);
    }
    assert_eq!(read_u32(&kernel, buf + 412), 0);
    assert_eq!(read_u32(&kernel, buf + 416), 1);
    assert_eq!(read_i32(&kernel, buf + 420), KERN_SUCCESS as i32);
}

#[test]
fn kevent_id_reports_failed_change_as_ev_error_event() {
    let mut kernel = Kernel::new();
    register_workqueue(&mut kernel);
    let wl_id = 0x5151_6161;
    let (_, state) = request_workloop(&mut kernel, wl_id, 0x8000_0000_1111);
    assert!(!state.carry());
    let _ = take_worker_event(&mut kernel);

    let change = scratch(&mut kernel, KEVENT_QOS_SIZE);
    let kev = KeventQos {
        ident: 0x9999,
        filter: EVFILT_WORKLOOP,
        flags: EV_DELETE,
        qos: 0,
        udata: 0,
        fflags: 0,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    write_guest(&mut kernel, change, &kev.encode_qos());
    let event = scratch(&mut kernel, KEVENT_QOS_SIZE);
    let flags = KEVENT_FLAG_WORKLOOP
        | KEVENT_FLAG_IMMEDIATE
        | KEVENT_FLAG_ERROR_EVENTS
        | KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST;
    let (outcome, state) = call_bsd(
        &mut kernel,
        SYS_KEVENT_ID,
        &[wl_id, change, 1, event, 1, 0, 0, u64::from(flags)],
    );
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(!state.carry(), "change error must be an EV_ERROR event");
    assert_eq!(state.x[0], 1);
    let bytes = kernel
        .memory
        .read_bytes(event, KEVENT_QOS_SIZE)
        .expect("event bytes");
    let out = KeventQos::decode_qos(bytes).expect("decode ev_error");
    assert_ne!(out.flags & EV_ERROR, 0);
    assert_eq!(out.data, ENOENT as i64);
}
