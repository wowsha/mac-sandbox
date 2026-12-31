//! Tests for the blocking-wait model, Mach clock/host MIG services,
//! asynchronous signal delivery and timer/kqueue deadlines.

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::ports::PortKind;
use crate::signals::{
    CLD_EXITED, SIGCHLD, SIGCONT, SIGSTOP, SIGTERM, SIGUSR1, SIGUSR2, SYS_SIGSUSPEND,
    SYS_SIGWAIT, SigAction, SigInfo, SignalOutcome,
};
use crate::sync::kqueue::KeventQos;
use crate::threads::{ThreadRecord, ThreadRunState};
use crate::*;

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, a) in args.iter().enumerate() {
        state.x[i] = *a;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn call_mach(kernel: &mut Kernel, trap: u32, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = (-(trap as i64)) as u64;
    for (i, a) in args.iter().enumerate() {
        state.x[i] = *a;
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

fn read_u32(kernel: &Kernel, addr: u64) -> u32 {
    kernel.memory.read_u32(addr).expect("mapped u32")
}

fn read_i32(kernel: &Kernel, addr: u64) -> i32 {
    read_u32(kernel, addr) as i32
}

#[track_caller]
fn assert_blocked(outcome: SyscallOutcome, kernel: &Kernel) -> WaitInfo {
    match outcome {
        SyscallOutcome::Blocked(info) => {
            assert!(kernel.is_thread_blocked(info.tid));
            info
        }
        other => panic!("expected Blocked, got {other:?}"),
    }
}

fn add_pthread(kernel: &mut Kernel) -> (u64, u32) {
    let port = kernel.ports.allocate_send_right(PortKind::Thread);
    let record = ThreadRecord::new_pthread(
        kernel.pid, port, 0x1000, 0, 0x100000, 0, 0, 0, false,
    );
    let tid = kernel.threads.insert(record).expect("thread slot");
    (tid, port)
}

fn new_sema(kernel: &mut Kernel, value: i32) -> u32 {
    let name = kernel.ports.allocate_send_right(PortKind::Semaphore);
    kernel.sync.semaphores.create(name, value);
    name
}

/// Dispatches a packed `mach_msg2_trap` kobject call in place and returns the
/// syscall result/outcome.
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
    let x5 = u64::from(desc_count); // rcv_name = 0; kobject calls reply in place
    let x6 = u64::from(rcv_size);
    let options = MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL;
    call_mach(
        kernel,
        MACH_MSG2_TRAP,
        &[buf, options, x2, x3, x4, x5, x6, 0],
    )
}

#[test]
fn blocking_waits_are_opt_in() {
    let mut kernel = Kernel::new();
    let sema = new_sema(&mut kernel, 0);
    let outcome = call_mach(&mut kernel, MACH_SEMAPHORE_WAIT, &[sema as u64]).0;
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(!kernel.is_thread_blocked(1));
}

#[test]
fn semaphore_blocks_wakes_times_out_and_aborts() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let sema = new_sema(&mut kernel, 0);

    let (outcome, mut blocked) = call_mach(&mut kernel, MACH_SEMAPHORE_WAIT, &[sema as u64]);
    let info = assert_blocked(outcome, &kernel);
    assert_eq!(info.tid, 1);
    assert_eq!(info.kind, WaitKind::Semaphore { name: sema });
    assert_eq!(kernel.waits.get(1).unwrap().wake, None);
    assert_eq!(
        kernel.threads.record(1).unwrap().run_state,
        ThreadRunState::Waiting
    );

    // Signal wakes the waiter, the scheduler observes readiness, and resume
    // completes the wait with KERN_SUCCESS.
    let (outcome, _) = call_mach(&mut kernel, MACH_SEMAPHORE_SIGNAL, &[sema as u64]);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(kernel.has_ready_wait(1));
    assert_eq!(kernel.wait_wake_reason(1), Some(WaitWake::Woken));
    assert_eq!(
        kernel.resume_blocked_thread(1, &mut blocked),
        Some(SyscallOutcome::Continue)
    );
    assert_eq!(blocked.x[0], KERN_SUCCESS);
    assert!(!kernel.is_thread_blocked(1));

    // Timeout via the wait deadline.
    let (outcome, mut blocked) = call_mach(
        &mut kernel,
        MACH_SEMAPHORE_TIMEDWAIT,
        &[sema as u64, 0, 5_000_000],
    );
    let info = assert_blocked(outcome, &kernel);
    let deadline = info.deadline_ns.expect("timedwait deadline");
    kernel.poll_waits_at(deadline.saturating_sub(1_000_000));
    assert!(!kernel.has_ready_wait(1));
    kernel.poll_waits_at(deadline);
    assert_eq!(kernel.wait_wake_reason(1), Some(WaitWake::Timeout));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume timeout");
    assert_eq!(blocked.x[0], KERN_OPERATION_TIMED_OUT);
    assert!(kernel.sync.semaphores.get(sema).unwrap().waiters.is_empty());

    // Pending signal aborts the wait.
    let (outcome, mut blocked) = call_mach(&mut kernel, MACH_SEMAPHORE_WAIT, &[sema as u64]);
    assert_blocked(outcome, &kernel);
    kernel.signals.mark_pending(SIGTERM);
    kernel.poll_waits_now();
    assert_eq!(kernel.wait_wake_reason(1), Some(WaitWake::Interrupted));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume abort");
    assert_eq!(blocked.x[0], KERN_ABORTED);
    kernel.signals.pending = 0;
}

#[test]
fn eventlink_blocks_wakes_and_respects_deadline() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let port = kernel.ports.allocate_send_right(PortKind::Generic);

    let (outcome, mut blocked) = call_bsd(
        &mut kernel,
        SYS_MACH_EVENTLINK_WAIT_UNTIL,
        &[
            port as u64,
            0,
            0,
            KERN_CLOCK_MACH_ABSOLUTE_TIME as u64,
            0,
        ],
    );
    let info = assert_blocked(outcome, &kernel);
    assert_eq!(
        info.kind,
        WaitKind::Eventlink {
            port,
            wait_count: 0
        }
    );
    let (outcome, _) = call_bsd(&mut kernel, SYS_MACH_EVENTLINK_SIGNAL, &[port as u64, 0]);
    assert_eq!(outcome, SyscallOutcome::Continue);
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume eventlink");
    let count = crate::sync::eventlink::decode_eventlink_count(blocked.x[0]);
    let err = crate::sync::eventlink::decode_eventlink_error(blocked.x[0]);
    assert_eq!(count, 1);
    assert_eq!(err, KERN_SUCCESS);

    // Deadline: wake turns into encoded KERN_OPERATION_TIMED_OUT.
    let now = kernel.absolute_time_ns();
    let deadline = now + 2_000_000;
    let (outcome, mut blocked) = call_bsd(
        &mut kernel,
        SYS_MACH_EVENTLINK_WAIT_UNTIL,
        &[
            port as u64,
            5,
            deadline,
            KERN_CLOCK_MACH_ABSOLUTE_TIME as u64,
            0,
        ],
    );
    assert_blocked(outcome, &kernel);
    kernel.poll_waits_at(deadline);
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume eventlink timeout");
    assert_eq!(
        crate::sync::eventlink::decode_eventlink_error(blocked.x[0]),
        KERN_OPERATION_TIMED_OUT
    );
}

#[test]
fn ulock_blocks_wake_and_timeout() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let addr = scratch(&mut kernel, 0x1000);
    assert!(kernel.memory.write_u32(addr, 1));

    let op = UL_COMPARE_AND_WAIT as u64;
    let (outcome, mut blocked) =
        call_bsd(&mut kernel, SYS_ULOCK_WAIT, &[op, addr, 1, 0]);
    let info = assert_blocked(outcome, &kernel);
    assert_eq!(info.kind, WaitKind::Ulock { addr });
    let (outcome, _) = call_bsd(&mut kernel, SYS_ULOCK_WAKE, &[op, addr, 0]);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(kernel.has_ready_wait(1));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume ulock");
    assert!(!blocked.carry());
    assert_eq!(blocked.x[0], 0);
    assert_eq!(kernel.sync.ulocks.waiter_count(addr), 0);

    // Timeout through __ulock_wait2.
    let (outcome, mut blocked) = call_bsd(
        &mut kernel,
        SYS_ULOCK_WAIT2,
        &[op, addr, 1, 2_000_000, 0],
    );
    let info = assert_blocked(outcome, &kernel);
    kernel.poll_waits_at(info.deadline_ns.unwrap());
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume ulock timeout");
    assert!(blocked.carry());
    assert_eq!(blocked.x[0], ETIMEDOUT);
}

#[test]
fn psynch_mutex_and_cv_waits_block_and_wake() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let base = scratch(&mut kernel, 0x1000);
    let mutex = base;
    let cv = base + 0x100;

    // Thread 1 owns the mutex in user space (fast path; the kernel has not
    // seen it yet). Thread 2 enters mutexwait with tid=1 as the *owner hint*;
    // that hint must not be mistaken for thread 2's own id.
    let tid2 = {
        let (tid, _port) = add_pthread(&mut kernel);
        tid
    };
    assert!(kernel.switch_current_thread(tid2));
    let (outcome, mut blocked) =
        call_bsd(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex, 1, 0, 1, 0]);
    assert_blocked(outcome, &kernel);
    assert_eq!(
        kernel.threads.record(tid2).unwrap().run_state,
        ThreadRunState::Waiting
    );
    let waiter = &kernel.sync.psynch.mutexes[&mutex].waiters[0];
    assert_eq!(waiter.thread, tid2);

    // Thread 1 drops the mutex; thread 2 becomes runnable and owns it.
    assert!(kernel.switch_current_thread(1));
    let (_, st) = call_bsd(&mut kernel, SYS_PSYNCH_MUTEXDROP, &[mutex, 1, 0, 1, 0]);
    assert!(!st.carry());
    assert!(kernel.has_ready_wait(tid2));
    kernel
        .resume_blocked_thread(tid2, &mut blocked)
        .expect("resume psynch mutex");
    assert_eq!(blocked.x[0] as i32, 0);
    assert_eq!(kernel.sync.psynch.mutexes[&mutex].owner, Some(tid2));

    // Condition variable wait blocks and cvsignal wakes it.
    assert!(kernel.switch_current_thread(tid2));
    let (outcome, mut cv_blocked) =
        call_bsd(&mut kernel, SYS_PSYNCH_CVWAIT, &[cv, 0, 0, mutex, 0, 0, 0, 0]);
    assert_blocked(outcome, &kernel);
    let (_, st) = call_bsd(&mut kernel, SYS_PSYNCH_CVSIGNAL, &[cv, 0, 0, 0, mutex, 0, 0, 0]);
    assert!(!st.carry());
    assert!(kernel.has_ready_wait(tid2));
    kernel
        .resume_blocked_thread(tid2, &mut cv_blocked)
        .expect("resume cvwait");
    assert_eq!(cv_blocked.x[0] as i32, 0);
}

#[test]
fn psynch_mutexwait_owner_hint_is_not_waiter_identity() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let mutex = scratch(&mut kernel, 0x1000);

    // Thread 1 owns the mutex in the kernel (via a preposted unlock grant).
    let (_, st) = call_bsd(&mut kernel, SYS_PSYNCH_MUTEXDROP, &[mutex, 0, 0, 1, 0]);
    assert!(!st.carry());
    let (_, st) = call_bsd(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex, 0, 1, 0, 0]);
    assert!(!st.carry());
    assert_eq!(kernel.sync.psynch.mutexes[&mutex].owner, Some(1));

    // Thread 2 contends with tid=1 as the owner hint. It must block as tid2,
    // not be rejected as a recursive acquisition by tid1.
    let tid2 = {
        let (tid, _port) = add_pthread(&mut kernel);
        tid
    };
    assert!(kernel.switch_current_thread(tid2));
    let (outcome, mut blocked) =
        call_bsd(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex, 1, 1, 1, 0]);
    let info = assert_blocked(outcome, &kernel);
    assert_eq!(info.tid, tid2);
    let mutex_state = &kernel.sync.psynch.mutexes[&mutex];
    assert_eq!(mutex_state.waiters.len(), 1);
    assert_eq!(mutex_state.waiters[0].thread, tid2);

    assert!(kernel.switch_current_thread(1));
    let (_, st) = call_bsd(&mut kernel, SYS_PSYNCH_MUTEXDROP, &[mutex, 1, 0, 1, 0]);
    assert!(!st.carry());
    assert!(kernel.has_ready_wait(tid2));
    kernel
        .resume_blocked_thread(tid2, &mut blocked)
        .expect("resume psynch mutex");
    assert!(!blocked.carry());
    assert_eq!(blocked.x[0], 0);
    assert_eq!(kernel.sync.psynch.mutexes[&mutex].owner, Some(tid2));
    assert!(kernel.sync.psynch.mutexes[&mutex].waiters.is_empty());
}

#[test]
fn psynch_cvwait_releases_mutex_and_wakes_mutex_waiter() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let base = scratch(&mut kernel, 0x1000);
    let mutex = base;
    let cv = base + 0x100;

    // Thread 2 waits on a contended mutex whose owner only touched user space.
    let tid2 = {
        let (tid, _port) = add_pthread(&mut kernel);
        tid
    };
    assert!(kernel.switch_current_thread(tid2));
    let (outcome, mut mutex_blocked) =
        call_bsd(&mut kernel, SYS_PSYNCH_MUTEXWAIT, &[mutex, 1, 0, 1, 0]);
    assert_blocked(outcome, &kernel);

    // Thread 1 enters cvwait passing that mutex. The kernel must process the
    // internal mutexdrop and make thread 2 runnable even though no owner was
    // cached in the kernel.
    assert!(kernel.switch_current_thread(1));
    let (outcome, mut cv_blocked) = call_bsd(
        &mut kernel,
        SYS_PSYNCH_CVWAIT,
        &[cv, 0, 0, mutex, 0, 0, 0, 0],
    );
    assert_blocked(outcome, &kernel);
    assert!(kernel.sync.psynch.mutexes[&mutex].waiters[0].woken);
    assert!(kernel.has_ready_wait(tid2));
    kernel
        .resume_blocked_thread(tid2, &mut mutex_blocked)
        .expect("resume mutex waiter");
    assert_eq!(mutex_blocked.x[0], 0);
    assert_eq!(kernel.sync.psynch.mutexes[&mutex].owner, Some(tid2));

    // Thread 2 signals the condition variable; thread 1 resumes.
    assert!(kernel.switch_current_thread(tid2));
    let (_, st) = call_bsd(
        &mut kernel,
        SYS_PSYNCH_CVSIGNAL,
        &[cv, 0, 0, 0, 0, 0, 0, 0],
    );
    assert!(!st.carry());
    assert!(kernel.has_ready_wait(1));
    kernel
        .resume_blocked_thread(1, &mut cv_blocked)
        .expect("resume cv waiter");
    assert!(!cv_blocked.carry());
    assert_eq!(cv_blocked.x[0], 0);
}

#[test]
fn sigsuspend_and_sigwait_block_then_resume() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let old_mask = sigmask(SIGUSR2);
    kernel.signals.mask = old_mask;

    // sigsuspend with a temporary mask that permits SIGUSR1.
    let (outcome, mut blocked) = call_bsd(&mut kernel, SYS_SIGSUSPEND, &[0]);
    let info = assert_blocked(outcome, &kernel);
    assert_eq!(info.kind, WaitKind::SignalSuspend);
    assert_eq!(kernel.signals.mask, 0);
    kernel.post_signal_process(SIGUSR1, SigInfo::user(SIGUSR1, 1, 0));
    assert!(kernel.has_ready_wait(1));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume sigsuspend");
    assert!(blocked.carry());
    assert_eq!(blocked.x[0], EINTR);
    assert_eq!(kernel.signals.sigsuspend_old_mask, Some(old_mask));

    // __sigwait blocks and consumes the matching pending signal.
    kernel.signals.pending = 0;
    kernel.signals.process_pending = 0;
    kernel.signals.mask = 0;
    let set_cell = scratch(&mut kernel, 0x100);
    let sig_cell = scratch(&mut kernel, 0x100);
    write_guest(&mut kernel, set_cell, &sigmask(SIGUSR1).to_le_bytes());
    let (outcome, mut blocked) =
        call_bsd(&mut kernel, SYS_SIGWAIT, &[set_cell, sig_cell]);
    let info = assert_blocked(outcome, &kernel);
    assert_eq!(info.kind, WaitKind::SignalWait { set: sigmask(SIGUSR1) });
    kernel.post_signal_process(SIGUSR1, SigInfo::user(SIGUSR1, 1, 0));
    assert!(kernel.has_ready_wait(1));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume sigwait");
    assert!(!blocked.carry());
    assert_eq!(blocked.x[0], 0);
    assert_eq!(read_i32(&kernel, sig_cell), SIGUSR1 as i32);
    assert_eq!(kernel.signals.effective_pending() & sigmask(SIGUSR1), 0);
}

fn make_message(kernel: &mut Kernel, remote: u32, id: i32, body: &[u8]) -> (u64, u32) {
    let aligned = body.len().div_ceil(4) * 4;
    let size = (24 + aligned) as u32;
    let addr = scratch(kernel, 0x100);
    let mut bytes = vec![0u8; size as usize];
    bytes[0..4].copy_from_slice(&MACH_MSG_TYPE_COPY_SEND.to_le_bytes());
    bytes[4..8].copy_from_slice(&size.to_le_bytes());
    bytes[8..12].copy_from_slice(&remote.to_le_bytes());
    bytes[20..24].copy_from_slice(&id.to_le_bytes());
    bytes[24..24 + body.len()].copy_from_slice(body);
    write_guest(kernel, addr, &bytes);
    (addr, size)
}

#[test]
fn mach_msg_receive_blocks_and_wakes_on_send_and_port_set() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let port = kernel.ports.allocate_send_receive(PortKind::Generic);
    let (peer_tid, _) = add_pthread(&mut kernel);
    assert!(kernel.switch_current_thread(peer_tid));

    let rcv_buf = scratch(&mut kernel, 0x100);
    let (msg, msg_size) = make_message(&mut kernel, port, 7, b"hello");
    // Return to thread 1 before receiving.
    assert!(kernel.switch_current_thread(1));
    let (outcome, mut blocked) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv_buf, MACH_RCV_MSG, 0, 0x100, port as u64, 0, 0, 0],
    );
    let info = assert_blocked(outcome, &kernel);
    assert_eq!(info.kind, WaitKind::MachMsg { rcv_name: port });
    assert_eq!(info.tid, 1);

    // Peer sends the message; handle_syscall scans and wakes the receiver.
    assert!(kernel.switch_current_thread(peer_tid));
    let (outcome, st) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG, msg_size as u64, 0, 0, 0, 0, 0],
    );
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert!(kernel.has_ready_wait(1));
    assert!(kernel.switch_current_thread(1));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume receive");
    assert_eq!(blocked.x[0], MACH_MSG_SUCCESS);
    let received = kernel.memory.read_bytes(rcv_buf, 32).expect("received");
    assert_eq!(read_i32(&kernel, rcv_buf + 20), 7);
    assert_eq!(&received[24..29], b"hello");

    // Port set receive wakes when a member gets a message.
    let pset = kernel.ports.allocate_port_set();
    let member = kernel.ports.allocate_send_receive(PortKind::Generic);
    assert_eq!(
        kernel.ports.insert_member(member, pset),
        KERN_SUCCESS
    );
    let rcv2 = scratch(&mut kernel, 0x100);
    let (outcome, mut blocked) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv2, MACH_RCV_MSG, 0, 0x100, pset as u64, 0, 0, 0],
    );
    assert_blocked(outcome, &kernel);
    let (msg2, msg2_size) = make_message(&mut kernel, member, 9, b"set");
    let (_, st) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[msg2, MACH_SEND_MSG, msg2_size as u64, 0, 0, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert!(kernel.has_ready_wait(1));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume port set receive");
    assert_eq!(blocked.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32(&kernel, rcv2 + 20), 9);

    // Timeout and interrupt paths.
    let rcv3 = scratch(&mut kernel, 0x100);
    let (outcome, mut blocked) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[
            rcv3,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            0x100,
            port as u64,
            3,
            0,
            0,
        ],
    );
    let info = assert_blocked(outcome, &kernel);
    kernel.poll_waits_at(info.deadline_ns.unwrap());
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume receive timeout");
    assert_eq!(blocked.x[0], MACH_RCV_TIMED_OUT);

    let (outcome, mut blocked) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[
            rcv3,
            MACH_RCV_MSG | MACH_RCV_INTERRUPT,
            0,
            0x100,
            port as u64,
            0,
            0,
            0,
        ],
    );
    assert_blocked(outcome, &kernel);
    kernel.signals.mark_pending(SIGUSR1);
    kernel.poll_waits_now();
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume receive interrupt");
    assert_eq!(blocked.x[0], MACH_RCV_INTERRUPTED);
    kernel.signals.pending = 0;
}

#[test]
fn clock_and_host_kobject_mig_services() {
    let mut kernel = Kernel::new();

    // host_get_clock_service(206, clock_id=SYSTEM_CLOCK=0) returns a port.
    let buf = scratch(&mut kernel, 0x100);
    write_guest(&mut kernel, buf, &[0u8; 0x100]);
    write_guest(&mut kernel, buf + 28, &1u8.to_le_bytes());
    write_guest(&mut kernel, buf + 32, &0i32.to_le_bytes());
    let (outcome, st) = kobject_call(&mut kernel, buf, 36, 64, HOST_SELF_PORT, 206, false, 0);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let reply_bits = read_u32(&kernel, buf);
    assert_eq!(reply_bits, 0x8000_0012);
    assert_eq!(read_i32(&kernel, buf + 20), 306);
    let clock_port = read_u32(&kernel, buf + 28);
    assert_eq!(kernel.ports.kind(clock_port), Some(PortKind::Clock));

    // clock_get_time (1000).
    write_guest(&mut kernel, buf, &[0u8; 0x100]);
    write_guest(&mut kernel, buf + 28, &1u8.to_le_bytes());
    let (outcome, st) = kobject_call(&mut kernel, buf, 32, 64, clock_port, 1000, false, 0);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32(&kernel, buf + 20), 1100);
    assert_eq!(read_u32(&kernel, buf + 4), 44);
    assert_eq!(read_i32(&kernel, buf + 32), 0);
    let sec = read_u32(&kernel, buf + 36);
    let nsec = read_i32(&kernel, buf + 40);
    assert!(sec > 0);
    assert!((0..1_000_000_000).contains(&nsec));

    // clock_get_attributes (1001), flavor CLOCK_GET_TIME_RES (1), count 1.
    write_guest(&mut kernel, buf, &[0u8; 0x100]);
    write_guest(&mut kernel, buf + 28, &1u8.to_le_bytes());
    write_guest(&mut kernel, buf + 32, &1i32.to_le_bytes());
    write_guest(&mut kernel, buf + 36, &1u32.to_le_bytes());
    let (_, st) = kobject_call(&mut kernel, buf, 40, 64, clock_port, 1001, false, 0);
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32(&kernel, buf + 20), 1101);
    assert_eq!(read_i32(&kernel, buf + 32), 0);
    assert_eq!(read_u32(&kernel, buf + 36), 1);
    assert_eq!(read_i32(&kernel, buf + 40), 10_000_000);

    // clock_set_time (1200) accepts a valid timespec.
    write_guest(&mut kernel, buf, &[0u8; 0x100]);
    write_guest(&mut kernel, buf + 28, &1u8.to_le_bytes());
    write_guest(&mut kernel, buf + 32, &1234u32.to_le_bytes());
    write_guest(&mut kernel, buf + 36, &567u32.to_le_bytes());
    let (_, st) = kobject_call(&mut kernel, buf, 40, 64, clock_port, 1200, false, 0);
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32(&kernel, buf + 20), 1300);
    assert_eq!(read_i32(&kernel, buf + 32), 0);

    // host_get_io_main (205).
    write_guest(&mut kernel, buf, &[0u8; 0x100]);
    write_guest(&mut kernel, buf + 28, &1u8.to_le_bytes());
    let (_, st) = kobject_call(&mut kernel, buf, 32, 64, HOST_SELF_PORT, 205, false, 0);
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32(&kernel, buf + 20), 305);
    let io_main = read_u32(&kernel, buf + 28);
    assert!(kernel.ports.is_valid(io_main));
    assert_eq!(kernel.io_main_port, Some(io_main));

    // host_set_atm_diagnostic_flag (225).
    write_guest(&mut kernel, buf, &[0u8; 0x100]);
    write_guest(&mut kernel, buf + 28, &1u8.to_le_bytes());
    write_guest(&mut kernel, buf + 32, &7u32.to_le_bytes());
    let (_, st) = kobject_call(&mut kernel, buf, 36, 64, HOST_SELF_PORT, 225, false, 0);
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32(&kernel, buf + 20), 325);
    assert_eq!(read_i32(&kernel, buf + 32), 0);
    assert_eq!(kernel.atm_diagnostic_flag, 7);

    // host_set_special_port (413): complex request with one port descriptor.
    let special = kernel.ports.allocate_send_right(PortKind::Generic);
    write_guest(&mut kernel, buf, &[0u8; 0x100]);
    write_guest(&mut kernel, buf + 24, &1u32.to_le_bytes()); // desc count
    write_guest(&mut kernel, buf + 28, &special.to_le_bytes());
    write_guest(&mut kernel, buf + 32, &0x0000_0011u32.to_le_bytes()); // MOVE_SEND
    write_guest(&mut kernel, buf + 44, &0u8.to_le_bytes());
    write_guest(&mut kernel, buf + 48, &30i32.to_le_bytes()); // which
    let (_, st) = kobject_call(&mut kernel, buf, 52, 64, HOST_SELF_PORT, 413, true, 1);
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32(&kernel, buf + 20), 513);
    assert_eq!(read_i32(&kernel, buf + 32), 0);
    assert_eq!(kernel.special_ports.get(&30), Some(&special));

    // Malformed clock request gets a clean MIG error reply, not a crash.
    write_guest(&mut kernel, buf, &[0u8; 0x100]);
    write_guest(&mut kernel, buf + 28, &1u8.to_le_bytes());
    let (outcome, st) = kobject_call(&mut kernel, buf, 32, 64, HOST_SELF_PORT, 1000, false, 0);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_i32(&kernel, buf + 20), 1100);
    assert_eq!(read_i32(&kernel, buf + 32), KERN_INVALID_ARGUMENT as i32);
}

#[test]
fn mk_timer_and_kevent_timers_block_and_wake_at_deadline() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();

    // mk_timer expiry wakes a blocked receive on the timer port.
    let (_, st) = call_mach(&mut kernel, MACH_MK_TIMER_CREATE, &[]);
    let timer = st.x[0] as u32;
    let now = kernel.absolute_time_ns();
    let now_ticks = kernel.absolute_time_ticks();
    let deadline_ticks = now_ticks + timebase::ns_to_ticks(5_000_000); // 5 ms
    let deadline = timebase::ticks_to_ns(deadline_ticks);
    let (_, st) = call_mach(&mut kernel, MACH_MK_TIMER_ARM, &[timer as u64, deadline_ticks]);
    assert_eq!(st.x[0], KERN_SUCCESS);
    let rcv = scratch(&mut kernel, 0x100);
    let (outcome, mut blocked) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 0x100, timer as u64, 0, 0, 0],
    );
    assert_blocked(outcome, &kernel);
    let next = kernel.next_wakeup_ns().expect("mk_timer wakeup");
    assert_eq!(next, deadline);
    assert!(next > now);
    kernel.poll_waits_at(deadline - 1_000_000);
    assert!(!kernel.has_ready_wait(1));
    kernel.poll_waits_at(deadline);
    assert!(kernel.has_ready_wait(1));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume timer receive");
    assert_eq!(blocked.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32(&kernel, rcv + 4), 48);
    // Copyout swaps ports: the timer name lands in msgh_local_port.
    assert_eq!(read_u32(&kernel, rcv + 12), timer);

    // kevent_qos timer knote blocks then fires at its virtual deadline.
    let (_, st) = call_bsd(&mut kernel, 362, &[]); // kqueue()
    let kq = st.x[0] as i32;
    assert!(kq >= 3);
    let change = scratch(&mut kernel, 0x100);
    let events = scratch(&mut kernel, 0x100);
    let kev = KeventQos {
        ident: 1,
        filter: EVFILT_TIMER,
        flags: EV_ADD | EV_ENABLE,
        fflags: NOTE_NSECONDS,
        data: 4_000_000,
        ..Default::default()
    };
    write_guest(&mut kernel, change, &kev.encode_qos());
    let (outcome, mut blocked) = call_bsd(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[kq as u64, change, 1, events, 1, 0, 0, 0],
    );
    assert_blocked(outcome, &kernel);
    let timer_deadline = kernel.next_wakeup_ns().expect("kqueue timer deadline");
    assert!(timer_deadline > now);
    kernel.poll_waits_at(timer_deadline);
    assert!(kernel.has_ready_wait(1));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume kevent timer");
    assert!(!blocked.carry());
    assert_eq!(blocked.x[0], 1);
    let bytes = kernel.memory.read_bytes(events, 72).unwrap();
    let out = KeventQos::decode_qos(bytes).unwrap();
    assert_eq!(out.ident, 1);
    assert_eq!(out.filter, EVFILT_TIMER);
    assert!(out.data >= 1);
    assert_eq!(kernel.sync.kqueues.fds.len(), 1);

    // EVFILT_USER trigger via a change-only call wakes a blocked workq kevent.
    let wq_events = scratch(&mut kernel, 0x100);
    let user_add = KeventQos {
        ident: 42,
        filter: EVFILT_USER,
        flags: EV_ADD | EV_CLEAR,
        ..Default::default()
    };
    write_guest(&mut kernel, change, &user_add.encode_qos());
    let (_, st) = call_bsd(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[
            0xffff_ffff,
            change,
            1,
            0,
            0,
            0,
            0,
            (KEVENT_FLAG_WORKQ | KEVENT_FLAG_IMMEDIATE) as u64,
        ],
    );
    assert!(!st.carry());
    let (outcome, mut blocked) = call_bsd(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[0xffff_ffff, 0, 0, wq_events, 1, 0, 0, KEVENT_FLAG_WORKQ as u64],
    );
    assert_blocked(outcome, &kernel);
    let trigger = KeventQos {
        ident: 42,
        filter: EVFILT_USER,
        flags: EV_ADD | EV_ENABLE | EV_CLEAR,
        fflags: NOTE_TRIGGER,
        ..Default::default()
    };
    write_guest(&mut kernel, change, &trigger.encode_qos());
    let (_, st) = call_bsd(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[
            0xffff_ffff,
            change,
            1,
            0,
            0,
            0,
            0,
            (KEVENT_FLAG_WORKQ | KEVENT_FLAG_IMMEDIATE) as u64,
        ],
    );
    assert!(!st.carry());
    assert!(kernel.has_ready_wait(1));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume workq kevent");
    assert!(!blocked.carry());
    assert_eq!(blocked.x[0], 1);
    let out = KeventQos::decode_qos(kernel.memory.read_bytes(wq_events, 72).unwrap()).unwrap();
    assert_eq!(out.ident, 42);
    assert_eq!(out.filter, EVFILT_USER);
    assert_ne!(out.flags & EV_CLEAR, 0);
}

#[test]
fn poll_and_select_block_until_fd_ready() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let root = std::env::temp_dir().join(format!(
        "macsandbox-wait-poll-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("temp root");
    kernel.attach_vfs(Vfs::new(root.clone()));
    let (_, st) = call_bsd(&mut kernel, SYS_PIPE, &[]);
    assert!(!st.carry());
    let rfd = st.x[0] as i32;
    let wfd = st.x[1] as i32;

    let pfd = scratch(&mut kernel, 0x100);
    let mut entries = Vec::new();
    entries.extend_from_slice(&rfd.to_le_bytes());
    entries.extend_from_slice(&POLLIN.to_le_bytes());
    entries.extend_from_slice(&0i16.to_le_bytes());
    write_guest(&mut kernel, pfd, &entries);
    let (outcome, mut blocked) =
        call_bsd(&mut kernel, SYS_POLL, &[pfd, 1, (-1i64) as u64]);
    let info = assert_blocked(outcome, &kernel);
    assert_eq!(info.kind, WaitKind::Poll);

    // Writing from the peer side makes the read fd ready; the write syscall
    // finishes with a wait scan that wakes the poller.
    let data = scratch(&mut kernel, 0x100);
    write_guest(&mut kernel, data, b"x");
    let (_, st) = call_bsd(&mut kernel, SYS_WRITE, &[wfd as u64, data, 1]);
    assert_eq!(st.x[0], 1);
    assert!(kernel.has_ready_wait(1));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume poll");
    assert!(!blocked.carry());
    assert_eq!(blocked.x[0], 1);
    let revents = i16::from_le_bytes([
        kernel.memory.read_bytes(pfd + 6, 1).unwrap()[0],
        kernel.memory.read_bytes(pfd + 7, 1).unwrap()[0],
    ]);
    assert_ne!(revents & POLLIN, 0);

    // select with a timeout: blocks, then resumes with 0 at the deadline.
    let read_set = scratch(&mut kernel, 0x100);
    let write_set = scratch(&mut kernel, 0x100);
    let except_set = scratch(&mut kernel, 0x100);
    let tv = scratch(&mut kernel, 0x100);
    write_guest(&mut kernel, tv, &0i64.to_le_bytes());
    write_guest(&mut kernel, tv + 8, &2_000i32.to_le_bytes()); // 2 ms
    let (outcome, mut blocked) = call_bsd(
        &mut kernel,
        SYS_SELECT,
        &[
            (rfd + 1) as u64,
            read_set,
            write_set,
            except_set,
            tv,
        ],
    );
    let info = assert_blocked(outcome, &kernel);
    kernel.poll_waits_at(info.deadline_ns.unwrap());
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume select timeout");
    assert!(!blocked.carry());
    assert_eq!(blocked.x[0], 0);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn asynchronous_signal_delivery_into_thread_state_and_defaults() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let stack = kernel.memory.map_anon(0x40000, 0).unwrap() + 0x3f000;

    // Install a caught SIGUSR1 handler with a trampoline.
    let handler = 0x1000_1234;
    let tramp = 0x1000_5678;
    kernel
        .signals
        .set_action(
            SIGUSR1,
            SigAction::sanitized(handler, tramp, sigmask(SIGUSR2), SA_SIGINFO),
        )
        .unwrap();

    // A blocked wait is interrupted by the signal, then the resumed thread
    // gets its signal frame when the scheduler calls prepare_thread_resume.
    let sema = new_sema(&mut kernel, 0);
    let (outcome, mut blocked) = call_mach(&mut kernel, MACH_SEMAPHORE_WAIT, &[sema as u64]);
    assert_blocked(outcome, &kernel);
    kernel.signals.mark_pending(SIGUSR1);
    kernel.poll_waits_now();
    assert_eq!(kernel.wait_wake_reason(1), Some(WaitWake::Interrupted));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume interrupted semaphore");
    assert_eq!(blocked.x[0], KERN_ABORTED);
    let mut state = blocked;
    state.pc = 0x4000_0000;
    state.sp = stack;
    let signal_outcome = kernel.prepare_thread_resume(1, &mut state);
    let SignalOutcome::Handler(info) = signal_outcome else {
        panic!("expected handler, got {signal_outcome:?}");
    };
    assert_eq!(info.signal, SIGUSR1);
    assert_eq!(info.handler, handler);
    assert_eq!(state.pc, tramp);
    assert!(state.sp < stack);
    assert!((state.sp..state.sp + 976).all(|addr| kernel.memory.is_mapped(addr, 1)));
    assert_ne!(kernel.signals.mask & sigmask(SIGUSR1), 0);
    // Thread record's CPU state is updated for the runtime scheduler.
    assert_eq!(kernel.threads.record(1).unwrap().cpu_state.pc, tramp);

    // Default stop / continue actions update process and thread state.
    kernel.signals.pending = 0;
    kernel.signals.process_pending = 0;
    kernel.signals.mask = 0;
    kernel.signals.mark_pending(SIGSTOP);
    let mut state = GuestState::default();
    assert!(matches!(
        kernel.prepare_thread_resume(1, &mut state),
        SignalOutcome::Stop { signal: SIGSTOP }
    ));
    assert_eq!(
        kernel.processes.get(kernel.pid).unwrap().state,
        crate::process::ProcessState::Stopped
    );
    assert_eq!(
        kernel.threads.record(1).unwrap().run_state,
        ThreadRunState::Stopped
    );
    kernel.signals.mark_pending(SIGCONT);
    let mut state = GuestState::default();
    assert!(matches!(
        kernel.prepare_thread_resume(1, &mut state),
        SignalOutcome::Continue { signal: SIGCONT }
    ));
    assert_eq!(
        kernel.processes.get(kernel.pid).unwrap().state,
        crate::process::ProcessState::Runnable
    );

    // Default terminate action marks the process zombie and wakes waits.
    // Block before arming SIGTERM so the wait itself is in the wait table.
    let term_sema = new_sema(&mut kernel, 0);
    let (outcome, _) = call_mach(&mut kernel, MACH_SEMAPHORE_WAIT, &[term_sema as u64]);
    assert_blocked(outcome, &kernel);
    kernel.signals.mark_pending(SIGTERM);
    kernel.poll_waits_now();
    let mut state = GuestState::default();
    let term = kernel.prepare_thread_resume(1, &mut state);
    assert!(matches!(term, SignalOutcome::Terminate { signal: SIGTERM, .. }));
    assert_eq!(
        kernel.processes.get(kernel.pid).unwrap().state,
        crate::process::ProcessState::Zombie
    );
    assert_eq!(kernel.wait_wake_reason(1), Some(WaitWake::Terminated));
}

#[test]
fn io_policy_and_exclaves_control_are_clean_stubs() {
    let mut kernel = Kernel::new();
    let arg = scratch(&mut kernel, 0x100);
    let mut set = [0u8; 12];
    set[0..4].copy_from_slice(&0i32.to_le_bytes()); // IOPOL_SCOPE_PROCESS
    set[4..8].copy_from_slice(&0i32.to_le_bytes()); // IOPOL_TYPE_DISK
    set[8..12].copy_from_slice(&3i32.to_le_bytes()); // IOPOL_THROTTLE
    write_guest(&mut kernel, arg, &set);
    let (_, st) = call_bsd(&mut kernel, SYS_IOPOLICYSYS, &[2, arg]);
    assert!(!st.carry());
    assert_eq!(st.x[0], 0);

    // GET rewrites the struct with the stored policy.
    write_guest(&mut kernel, arg, &[0u8; 12]);
    write_guest(&mut kernel, arg, &set[..8]);
    let (_, st) = call_bsd(&mut kernel, SYS_IOPOLICYSYS, &[1, arg]);
    assert!(!st.carry());
    assert_eq!(st.x[0], 0);
    assert_eq!(read_i32(&kernel, arg + 8), 3);

    // Invalid command / null pointer are clean errors.
    let (_, st) = call_bsd(&mut kernel, SYS_IOPOLICYSYS, &[99, arg]);
    assert!(st.carry());
    assert_eq!(st.x[0], EINVAL);
    let (_, st) = call_bsd(&mut kernel, SYS_IOPOLICYSYS, &[1, 0]);
    assert!(st.carry());
    assert_eq!(st.x[0], EFAULT);

    // _exclaves_ctl_trap reports KERN_NOT_SUPPORTED without being counted as
    // an unimplemented trap.
    let (outcome, st) = call_mach(&mut kernel, MACH_EXCLAVES_CTL_TRAP, &[0; 8]);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_eq!(st.x[0], KERN_NOT_SUPPORTED);
    assert_eq!(kernel.unimplemented_total(), 0);
}

#[test]
fn per_thread_signal_routing_mask_and_sigchld_wake() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let (tid2, port2) = add_pthread(&mut kernel);

    // A caught signal for thread 2 via __pthread_kill does not leak into the
    // current (main) thread's pending set.
    kernel
        .signals
        .set_action(
            SIGUSR1,
            SigAction::sanitized(0x1000_0000, 0, 0, 0),
        )
        .unwrap();
    let (_, st) = call_bsd(
        &mut kernel,
        SYS_PTHREAD_KILL,
        &[port2 as u64, SIGUSR1 as u64],
    );
    assert!(!st.carry());
    assert_eq!(kernel.signals.effective_pending() & sigmask(SIGUSR1), 0);
    assert_ne!(
        kernel.threads.record(tid2).unwrap().pending_signals & sigmask(SIGUSR1),
        0
    );

    // Signal masks are per-thread and restored on switch.
    assert!(kernel.switch_current_thread(tid2));
    kernel.signals.mask = sigmask(SIGUSR2);
    assert!(kernel.switch_current_thread(1));
    assert_eq!(kernel.signals.mask, 0);
    assert!(kernel.switch_current_thread(tid2));
    assert_eq!(kernel.signals.mask, sigmask(SIGUSR2));
    assert!(kernel.switch_current_thread(1));

    // Thread 2 waiting on a semaphore wakes when a thread-directed signal
    // arrives for it. Clear the earlier queued signal first.
    kernel.threads.record_mut(tid2).unwrap().pending_signals = 0;
    assert!(kernel.switch_current_thread(tid2));
    kernel.signals.pending = 0;
    let sema = new_sema(&mut kernel, 0);
    let (outcome, _blocked) = call_mach(&mut kernel, MACH_SEMAPHORE_WAIT, &[sema as u64]);
    assert_blocked(outcome, &kernel);
    assert!(kernel.switch_current_thread(1));
    kernel.signals.mask = 0;
    let (_, st) = call_bsd(
        &mut kernel,
        SYS_PTHREAD_KILL,
        &[port2 as u64, SIGUSR1 as u64],
    );
    assert!(!st.carry());
    assert!(kernel.has_ready_wait(tid2));
    assert_eq!(kernel.wait_wake_reason(tid2), Some(WaitWake::Interrupted));

    // SIGCHLD posted by a child state change wakes a blocked sigsuspend when
    // SIGCHLD is caught.
    kernel.signals.pending = 0;
    kernel.signals.process_pending = 0;
    kernel.signals.mask = 0;
    kernel
        .signals
        .set_action(
            SIGCHLD,
            SigAction::sanitized(0x1000_2000, 0, 0, 0),
        )
        .unwrap();
    let (outcome, mut blocked) = call_bsd(&mut kernel, SYS_SIGSUSPEND, &[0]);
    assert_blocked(outcome, &kernel);
    assert!(kernel.note_child_status(4242, 0, CLD_EXITED, 0));
    assert!(kernel.has_ready_wait(1));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume sigsuspend on SIGCHLD");
    assert_eq!(blocked.x[0], EINTR);
}

#[test]
fn non_current_sigwait_resume_switches_thread_state() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let (tid2, _port) = add_pthread(&mut kernel);
    let set_cell = scratch(&mut kernel, 0x100);
    let sig_cell = scratch(&mut kernel, 0x100);
    write_guest(&mut kernel, set_cell, &sigmask(SIGUSR1).to_le_bytes());

    assert!(kernel.switch_current_thread(tid2));
    let (outcome, mut blocked) =
        call_bsd(&mut kernel, SYS_SIGWAIT, &[set_cell, sig_cell]);
    assert_blocked(outcome, &kernel);
    assert!(kernel.switch_current_thread(1));

    kernel.post_signal_process(SIGUSR1, SigInfo::user(SIGUSR1, 1, 0));
    assert!(kernel.has_ready_wait(tid2));
    assert_eq!(kernel.wait_wake_reason(tid2), Some(WaitWake::Woken));

    // Resume without an explicit switch: the wait model brings thread 2 in.
    kernel
        .resume_blocked_thread(tid2, &mut blocked)
        .expect("resume thread 2 sigwait");
    assert_eq!(kernel.threads.current_tid(), tid2);
    assert!(!blocked.carry());
    assert_eq!(blocked.x[0], 0);
    assert_eq!(read_i32(&kernel, sig_cell), SIGUSR1 as i32);
    assert_eq!(kernel.signals.effective_pending() & sigmask(SIGUSR1), 0);
}
