//! Runtime thread-lifecycle hook tests: kernel-to-runtime create/exit events,
//! thread port/stack cleanup, and workqueue worker materialization.

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::threads::{THREAD_TAG_WORKQUEUE, ThreadEvent, ThreadOrigin};
use crate::workqueue::WorkqWorkerState;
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

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(
        !state.carry(),
        "expected success, got errno {} (state {state:?})",
        state.x[0]
    );
    assert_eq!(state.x[0], expected_x0);
}

fn register_legacy(
    kernel: &mut Kernel,
    threadstart: u64,
    wqthread: u64,
    tsd_offset: u32,
    dispatchqueue_offset: u32,
) {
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
    assert_ok(&state, 0);
}

#[test]
fn bsdthread_create_and_terminate_emit_runtime_events() {
    let mut kernel = Kernel::new();
    register_legacy(&mut kernel, 0x1000_1000, 0x1000_2000, 0x100, 0x18);

    let pthread = kernel.memory.map_anon(0x4000, 0).unwrap();
    let stack = kernel.memory.map_anon(0x4000, 0).unwrap() + 0x4000;
    let stack_base = stack - 0x4000;
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_BSDTHREAD_CREATE,
        &[
            0x1000_3000,
            0x1234,
            stack,
            pthread,
            u64::from(PTHREAD_START_CUSTOM),
        ],
    );
    assert_ok(&state, pthread);

    let events = kernel.drain_thread_events();
    assert_eq!(events, vec![ThreadEvent::Create { tid: 2 }]);
    assert!(kernel.drain_thread_events().is_empty());

    let record = kernel.threads.record(2).unwrap().clone();
    assert_eq!(record.origin, ThreadOrigin::Pthread);
    assert_eq!(record.cpu_state.pc, 0x1000_1000);
    assert_eq!(record.cthread_self, pthread + 0x100);
    assert!(kernel.ports.is_valid(record.port));

    // The runtime switches the kernel's current thread before running the
    // worker's syscalls. Terminating it emits Exit and frees its own port and
    // stack mapping.
    assert!(kernel.switch_current_thread(2));
    let (outcome, state) = call_bsd(
        &mut kernel,
        SYS_BSDTHREAD_TERMINATE,
        &[stack_base, 0x4000, 0, 0],
    );
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_ok(&state, 0);
    assert!(!kernel.memory.is_mapped(stack_base, 0x4000));
    assert!(
        !kernel.ports.is_valid(record.port),
        "own port {:#x} kind={:?} dyn={}",
        record.port,
        kernel.ports.kind(record.port),
        kernel.ports.dynamic_count()
    );
    assert!(kernel.threads.record(2).unwrap().terminated);
    assert!(kernel.threads.record(2).unwrap().exit_status == Some(0));
    let events = kernel.drain_thread_events();
    assert_eq!(events, vec![ThreadEvent::Exit { tid: 2, status: 0 }]);
    // Main remains current/active.
    assert!(kernel.switch_current_thread(1));
    assert!(!kernel.threads.record(1).unwrap().terminated);
}

#[test]
fn workqueue_request_events_and_prepare_materialize_worker_state() {
    let mut kernel = Kernel::new();
    register_legacy(&mut kernel, 0x1000_1000, 0x1000_2000, 0x100, 0x18);
    let (_, state) = call_bsd(&mut kernel, SYS_WORKQ_OPEN, &[]);
    assert_ok(&state, 0);

    let priority = crate::threads::make_priority_from_qos(THREAD_QOS_UTILITY, 0, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_QUEUE_REQTHREADS), 0, 1, u64::from(priority)],
    );
    assert_ok(&state, 0);

    let events = kernel.drain_thread_events();
    assert_eq!(events.len(), 1);
    let ThreadEvent::Create { tid } = events[0] else {
        panic!("expected Create event, got {:?}", events[0]);
    };
    assert!(tid >= 2);
    let record = kernel.threads.record(tid).unwrap().clone();
    assert_eq!(record.origin, ThreadOrigin::Workqueue);
    assert_eq!(record.tag, THREAD_TAG_WORKQUEUE);
    assert_eq!(record.cpu_state.pc, 0, "worker state starts unmaterialized");
    let worker_id = record.workq_worker.expect("worker id");
    assert_eq!(
        kernel.workqueue.worker(worker_id).unwrap().state,
        WorkqWorkerState::Runnable
    );

    // The runtime materializes the guest stack, pthread struct, TSD base,
    // register arguments and kernel port publication before spawning a host
    // worker for it. Calling again is idempotent once pc is set.
    assert!(kernel.prepare_workqueue_thread(tid));
    let record = kernel.threads.record(tid).unwrap().clone();
    assert_eq!(record.cpu_state.pc, 0x1000_2000);
    assert_eq!(record.cthread_self, record.pthread + 0x100);
    assert_eq!(record.stack, record.stack_bottom + record.stack_size);
    assert_ne!(record.pthread, 0);
    assert_eq!(record.stack_size, 512 * 1024);
    assert!(
        kernel
            .memory
            .is_mapped(record.stack_bottom, record.stack_size as usize)
    );
    assert!(kernel.memory.is_mapped(record.pthread, 0x100));
    assert_eq!(record.cpu_state.x[0], record.pthread);
    assert_eq!(record.cpu_state.x[1], u64::from(record.port));
    assert_eq!(record.cpu_state.x[2], record.stack_bottom);
    assert_eq!(record.cpu_state.x[3], 0);
    assert_ne!(record.cpu_state.x[4] & u64::from(WQ_FLAG_THREAD_TSD_BASE_SET), 0);
    assert_eq!(record.cpu_state.x[4], u64::from(record.start_flags));
    assert_eq!(record.cpu_state.x[5], 0);
    assert_eq!(record.cpu_state.sp, record.stack);
    assert_eq!(
        kernel.memory.read_u64(record.cthread_self + 0x18),
        Some(u64::from(record.port))
    );
    assert_eq!(
        kernel.workqueue.worker(worker_id).unwrap().pthread,
        record.pthread
    );
    assert_eq!(
        kernel.workqueue.worker(worker_id).unwrap().stack,
        record.stack
    );
    assert!(kernel.prepare_workqueue_thread(tid));
    let after = kernel.threads.record(tid).unwrap().clone();
    assert_eq!(after.cpu_state, record.cpu_state);
    assert_eq!(after.stack_bottom, record.stack_bottom);

    // Unknown tid fails cleanly.
    assert!(!kernel.prepare_workqueue_thread(0xDEAD));
}
