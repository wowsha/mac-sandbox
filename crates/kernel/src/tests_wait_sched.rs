//! Scheduler-oriented blocking-wait tests: tty waits and Ctrl-C wakeups,
//! per-thread `__disable_threadsignal`, serverless Mach send/receive, and
//! next-wakeup filtering for unawaited kqueue timers.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::Vfs;

use crate::abi::*;
use crate::ports::PortKind;
use crate::signals::{
    SIGINT, SIGUSR1, SYS_DISABLE_THREADSIGNAL, SYS_SIGSUSPEND, SignalOutcome,
};
use crate::sync::kqueue::KeventQos;
use crate::threads::ThreadRecord;
use crate::tty::*;
use crate::wait::{WaitKind, WaitWake};
use crate::{Kernel, SyscallOutcome};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct SharedBackend(Rc<RefCell<MemoryTtyBackend>>);

impl TtyBackend for SharedBackend {
    fn is_console(&self) -> bool {
        self.0.borrow().is_console()
    }
    fn poll_input(&mut self) -> bool {
        self.0.borrow_mut().poll_input()
    }
    fn read_input(&mut self, block: bool) -> TtyInput {
        self.0.borrow_mut().read_input(block)
    }
    fn wait_input(&mut self, _timeout: Option<Duration>) -> bool {
        self.0.borrow_mut().poll_input()
    }
    fn write_output(&mut self, data: &[u8], is_stderr: bool) -> Result<(), u64> {
        self.0.borrow_mut().write_output(data, is_stderr)
    }
    fn window_size(&mut self) -> Winsize {
        self.0.borrow_mut().window_size()
    }
}

struct TtyWaitFixture {
    kernel: Kernel,
    backend: Rc<RefCell<MemoryTtyBackend>>,
    root: PathBuf,
}

impl TtyWaitFixture {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-wait-tty-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let mut kernel = Kernel::with_vfs(Vfs::new(root.clone()));
        kernel.enable_blocking_waits();
        let backend = Rc::new(RefCell::new(
            MemoryTtyBackend::new()
                .with_console(true)
                .with_window(24, 80),
        ));
        assert!(kernel.attach_tty_backend(Box::new(SharedBackend(backend.clone()))));
        Self {
            kernel,
            backend,
            root,
        }
    }

    fn push(&self, bytes: &[u8]) {
        self.backend.borrow_mut().push_input(bytes);
    }
}

impl Drop for TtyWaitFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = u64::from(number);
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

fn add_pthread(kernel: &mut Kernel) -> u64 {
    let port = kernel.ports.allocate_send_right(PortKind::Thread);
    let record = ThreadRecord::new_pthread(
        kernel.pid, port, 0x1000, 0, 0x100000, 0, 0, 0, false,
    );
    kernel.threads.insert(record).expect("thread slot")
}

fn new_sema(kernel: &mut Kernel, value: i32) -> u32 {
    let name = kernel.ports.allocate_send_right(PortKind::Semaphore);
    kernel.sync.semaphores.create(name, value);
    name
}

#[test]
fn tty_read_poll_select_block_and_wake_on_input() {
    let mut fx = TtyWaitFixture::new();
    let buf = scratch(&mut fx.kernel, 0x100);

    // Blocking read on fd 0 parks with a TtyRead wait.
    let (outcome, mut blocked) = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert!(
        matches!(&outcome, SyscallOutcome::Blocked(info) if info.kind == WaitKind::TtyRead { fd: 0 }),
        "unexpected outcome {outcome:?}"
    );
    fx.push(b"hi\n");
    fx.kernel.poll_waits_now();
    assert!(fx.kernel.has_ready_wait(1));
    fx.kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume tty read");
    assert!(!blocked.carry());
    assert_eq!(blocked.x[0], 3);
    assert_eq!(
        fx.kernel.memory.read_bytes(buf, 3).unwrap(),
        b"hi\n"
    );

    // poll(fd 0, POLLIN, 1000) blocks until a full canonical line arrives.
    let pfd = scratch(&mut fx.kernel, 0x40);
    let mut entry = vec![0u8; 8];
    entry[0..4].copy_from_slice(&0i32.to_le_bytes());
    entry[4..6].copy_from_slice(&POLLIN.to_le_bytes());
    write_guest(&mut fx.kernel, pfd, &entry);
    let (outcome, mut blocked) = call_bsd(&mut fx.kernel, SYS_POLL, &[pfd, 1, 1000]);
    assert!(matches!(outcome, SyscallOutcome::Blocked(_)));
    fx.push(b"poll\n");
    fx.kernel.poll_waits_now();
    fx.kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume tty poll");
    assert_eq!(blocked.x[0], 1);
    let revents = fx.kernel.memory.read_bytes(pfd + 6, 2).unwrap();
    assert_ne!(i16::from_le_bytes([revents[0], revents[1]]) & POLLIN, 0);
    // Consume the line so the select test really starts with an empty queue.
    let (_, st) = call_bsd(&mut fx.kernel, SYS_READ, &[0, buf, 64]);
    assert!(!st.carry());
    assert_eq!(st.x[0], 5);

    // select(fd 0 read set, 1000 ms) blocks in the same wait engine.
    let rset = scratch(&mut fx.kernel, 0x40);
    let wset = scratch(&mut fx.kernel, 0x40);
    let eset = scratch(&mut fx.kernel, 0x40);
    let tv = scratch(&mut fx.kernel, 0x40);
    write_guest(&mut fx.kernel, rset, &1u32.to_le_bytes());
    write_guest(&mut fx.kernel, tv, &1i64.to_le_bytes());
    write_guest(&mut fx.kernel, tv + 8, &0i64.to_le_bytes());
    let (outcome, mut blocked) = call_bsd(
        &mut fx.kernel,
        SYS_SELECT,
        &[1, rset, wset, eset, tv],
    );
    assert!(matches!(outcome, SyscallOutcome::Blocked(_)));
    fx.push(b"sel\n");
    fx.kernel.poll_waits_now();
    fx.kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume tty select");
    assert_eq!(blocked.x[0], 1);
}

#[test]
fn tty_ctrl_c_poll_wakes_sigsuspend_waiter() {
    let mut fx = TtyWaitFixture::new();
    let (outcome, mut blocked) = call_bsd(&mut fx.kernel, SYS_SIGSUSPEND, &[0]);
    assert!(
        matches!(&outcome, SyscallOutcome::Blocked(info) if info.kind == WaitKind::SignalSuspend),
        "unexpected outcome {outcome:?}"
    );

    // Feeding ^C to the backend must be noticed by poll_waits_now even though
    // the blocked thread is not waiting on a tty descriptor.
    fx.push(&[0x03]);
    fx.kernel.poll_waits_now();
    assert!(fx.kernel.has_ready_wait(1));
    assert_eq!(fx.kernel.wait_wake_reason(1), Some(WaitWake::Woken));
    fx.kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume sigsuspend");
    assert!(blocked.carry());
    assert_eq!(blocked.x[0], EINTR);

    let mut state = GuestState {
        pc: 0x1000,
        sp: 0x2000,
        ..Default::default()
    };
    let outcome = fx.kernel.prepare_thread_resume(1, &mut state);
    assert!(
        matches!(outcome, SignalOutcome::Terminate { signal, .. } if signal == SIGINT),
        "expected SIGINT termination, got {outcome:?}"
    );
}

#[test]
fn disable_threadsignal_is_per_thread() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let tid2 = add_pthread(&mut kernel);

    assert!(kernel.switch_current_thread(tid2));
    let (outcome, _) = call_bsd(&mut kernel, SYS_DISABLE_THREADSIGNAL, &[0]);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(kernel.signals.no_sigmask);

    // Switching back to the main thread clears the disabled flag; the main
    // thread can still block in sigsuspend and be woken by a signal.
    assert!(kernel.switch_current_thread(1));
    assert!(!kernel.signals.no_sigmask);
    let (outcome, mut blocked) = call_bsd(&mut kernel, SYS_SIGSUSPEND, &[0]);
    assert!(matches!(outcome, SyscallOutcome::Blocked(_)));
    kernel.post_signal_process(SIGUSR1, crate::signals::SigInfo::user(SIGUSR1, 1, 0));
    kernel.poll_waits_now();
    assert!(kernel.has_ready_wait(1));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume main sigsuspend");
}

#[test]
fn serverless_send_receive_returns_timed_out_instead_of_blocking() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    // A synthetic task bootstrap / special port is a send-only Generic port
    // with no receive right anywhere in the namespace.
    let remote = kernel.ports.allocate_send_right(PortKind::Generic);
    let reply = kernel.ports.allocate_receive(PortKind::ReplyPort);
    assert!(!kernel.ports.object_has_receive_right(remote));

    let msg = scratch(&mut kernel, 0x100);
    let mut bytes = vec![0u8; 32];
    let bits = MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND << 8);
    bytes[0..4].copy_from_slice(&bits.to_le_bytes());
    bytes[4..8].copy_from_slice(&32u32.to_le_bytes());
    bytes[8..12].copy_from_slice(&remote.to_le_bytes());
    bytes[12..16].copy_from_slice(&reply.to_le_bytes());
    bytes[20..24].copy_from_slice(&7i32.to_le_bytes());
    write_guest(&mut kernel, msg, &bytes);

    let (outcome, state) = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[
            msg,
            MACH_SEND_MSG | MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            32,
            32,
            u64::from(reply),
            100,
            0,
            0,
        ],
    );
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_eq!(state.x[0], MACH_RCV_TIMED_OUT);
    assert!(!kernel.is_thread_blocked(1));
}

#[test]
fn semwait_signal_blocks_wakes_times_out_and_interrupts() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let sema = new_sema(&mut kernel, 0);
    // Blocks with a 1 second relative timeout, then wakes on semaphore signal.
    let (outcome, mut blocked) = call_bsd(
        &mut kernel,
        SYS_SEMWAIT_SIGNAL,
        &[u64::from(sema), 0, 1, 1, 1, 0],
    );
    assert!(matches!(
        &outcome,
        SyscallOutcome::Blocked(info) if info.kind == WaitKind::Semaphore { name: sema }
    ));
    let (outcome, _) = call_mach(&mut kernel, MACH_SEMAPHORE_SIGNAL, &[u64::from(sema)]);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(kernel.has_ready_wait(1));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume semwait_signal wake");
    assert!(!blocked.carry());
    assert_eq!(blocked.x[0], 0);

    // 2 ms relative timeout -> ETIMEDOUT under the BSD return convention.
    let (outcome, mut blocked) = call_bsd(
        &mut kernel,
        SYS_SEMWAIT_SIGNAL_NOCANCEL,
        &[u64::from(sema), 0, 1, 1, 0, 2_000_000],
    );
    let info = match outcome {
        SyscallOutcome::Blocked(info) => info,
        other => panic!("expected Blocked, got {other:?}"),
    };
    kernel.poll_waits_at(info.deadline_ns.expect("semwait deadline"));
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume semwait timeout");
    assert!(blocked.carry());
    assert_eq!(blocked.x[0], ETIMEDOUT);

    // No timeout + pending signal -> EINTR.
    let (outcome, mut blocked) = call_bsd(
        &mut kernel,
        SYS_SEMWAIT_SIGNAL,
        &[u64::from(sema), 0, 0, 0, 0, 0],
    );
    assert!(matches!(outcome, SyscallOutcome::Blocked(_)));
    kernel.signals.mark_pending(SIGUSR1);
    kernel.poll_waits_now();
    kernel
        .resume_blocked_thread(1, &mut blocked)
        .expect("resume semwait interrupt");
    assert!(blocked.carry());
    assert_eq!(blocked.x[0], EINTR);
    kernel.signals.pending = 0;

    // Invalid cond/mutex ports fail immediately with EINVAL.
    let (outcome, st) = call_bsd(
        &mut kernel,
        SYS_SEMWAIT_SIGNAL,
        &[0xdead, 0, 0, 0, 0, 0],
    );
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(st.carry());
    assert_eq!(st.x[0], EINVAL);
}

#[test]
fn unawaited_kqueue_timer_does_not_drive_next_wakeup() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let (_, st) = call_bsd(&mut kernel, SYS_KQUEUE, &[]);
    let kq = st.x[0] as i32;
    let change = scratch(&mut kernel, 0x100);
    let kev = KeventQos {
        ident: 7,
        filter: EVFILT_TIMER,
        flags: EV_ADD | EV_ENABLE,
        fflags: NOTE_NSECONDS,
        data: 5_000_000,
        ..Default::default()
    };
    write_guest(&mut kernel, change, &kev.encode_qos());
    let (outcome, _) = call_bsd(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[kq as u64, change, 1, 0, 0, 0, 0, 0],
    );
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert_eq!(kernel.next_wakeup_ns(), None);
    assert!(!kernel.has_ready_waits());
}
