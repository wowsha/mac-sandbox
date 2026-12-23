//! Cross-worker job-control runtime tests: broker-routed signals between two
//! kernels/process hosts, published process-record existence, supervisor
//! `PGID` updates on the worker control stream and parent-death reparenting.

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use macsandbox_arch::GuestState;
use macsandbox_kernel::abi::{EPERM, ESRCH, SYS_GETPGRP, SYS_KILL, SYS_SETPGID};
use macsandbox_kernel::process::ProcessRecord;
use macsandbox_kernel::signals::{SIGCONT, SIGSTOP, SIGUSR1, SigAction};
use macsandbox_kernel::{Kernel, SyscallOutcome};
use macsandbox_runtime::{ProcessHostConfig, RuntimeProcessHost};

fn config() -> ProcessHostConfig {
    ProcessHostConfig {
        worker_exe: PathBuf::from("unused-worker"),
        worker_args: Vec::new(),
        trace: false,
    }
}

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    assert_eq!(outcome, SyscallOutcome::Continue);
    state
}

fn temp_data_dir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "macsandbox-jobctrl-rt-{}-{id}-{tag}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp data dir");
    dir
}

#[test]
fn cross_worker_signals_siblings_and_existence_semantics() {
    let data = temp_data_dir("signals");
    let mut a = Kernel::new();
    a.set_process(2000, 1, "/bin/a");
    a.pgid = 2000;
    a.sid = 2000;
    a.uid = 501;
    a.euid = 501;
    a.svuid = 501;
    let mut b = Kernel::new();
    b.set_process(2001, 1, "/bin/b");
    b.pgid = 2000;
    b.sid = 2000;
    b.uid = 501;
    b.euid = 501;
    b.svuid = 501;
    a.signals
        .set_action(SIGUSR1, SigAction::sanitized(0x1234, 0, 0, 0))
        .unwrap();
    b.signals
        .set_action(SIGUSR1, SigAction::sanitized(0x1234, 0, 0, 0))
        .unwrap();
    let host_a = RuntimeProcessHost::new_shared(config(), Some(data.clone()));
    let host_b = RuntimeProcessHost::new_shared(config(), Some(data.clone()));
    assert!(host_a.broker_endpoint().is_some());
    assert!(host_b.broker_endpoint().is_some());
    a.set_process_host(Box::new(host_a));
    b.set_process_host(Box::new(host_b));

    // Publish both self records by polling each host once.
    a.poll_process_host();
    b.poll_process_host();
    std::thread::sleep(Duration::from_millis(15));

    // b signals the published sibling a by pid.
    let st = call_bsd(&mut b, SYS_KILL, &[2000, SIGUSR1 as u64, 0]);
    assert!(!st.carry(), "kill sibling failed: {st:?}");
    // kill(pid, 0) existence on remote succeeds, missing pid is ESRCH.
    let st = call_bsd(&mut b, SYS_KILL, &[2000, 0, 0]);
    assert!(!st.carry());
    let st = call_bsd(&mut b, SYS_KILL, &[4242, 0, 0]);
    assert!(st.carry());
    assert_eq!(st.x[0], ESRCH);

    // a drains the queued broker request on its next process-host poll.
    std::thread::sleep(Duration::from_millis(5));
    a.poll_process_host();
    assert!(
        a.signals.is_pending(SIGUSR1),
        "cross-worker SIGUSR1 was not delivered to the sibling"
    );
    a.signals.consume_pending(SIGUSR1);

    // Process-group signal (kill(-pgid, ...)) reaches the sibling in the
    // shared published process group.
    let st = call_bsd(&mut b, SYS_KILL, &[(-2000i64) as u64, SIGUSR1 as u64, 0]);
    assert!(!st.carry(), "kill(-pgrp) failed: {st:?}");
    std::thread::sleep(Duration::from_millis(5));
    a.poll_process_host();
    assert!(a.signals.is_pending(SIGUSR1));
    a.signals.consume_pending(SIGUSR1);

    // Cross-worker stop/continue state transitions.
    let st = call_bsd(&mut b, SYS_KILL, &[2000, SIGSTOP as u64, 0]);
    assert!(!st.carry());
    std::thread::sleep(Duration::from_millis(5));
    a.poll_process_host();
    assert!(a.signals.stopped);
    assert_eq!(
        a.current_process_snapshot().state,
        macsandbox_kernel::ProcessState::Stopped
    );
    let st = call_bsd(&mut b, SYS_KILL, &[2000, SIGCONT as u64, 0]);
    assert!(!st.carry());
    std::thread::sleep(Duration::from_millis(5));
    a.poll_process_host();
    assert!(!a.signals.stopped);
    assert_eq!(
        a.current_process_snapshot().state,
        macsandbox_kernel::ProcessState::Runnable
    );
    assert!(a.current_process_snapshot().continued);

    // Dropping the target host removes its published record; kill(pid, 0)
    // from the sibling then reports ESRCH (existence semantics).
    drop(a);
    let st = call_bsd(&mut b, SYS_KILL, &[2000, 0, 0]);
    assert!(st.carry());
    assert_eq!(st.x[0], ESRCH);
    let _ = std::fs::remove_dir_all(data);
}

#[test]
fn worker_control_channel_applies_pgid_and_parent_death_reparents() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("listener");
    let addr = listener.local_addr().expect("addr");
    let mut supervisor = TcpStream::connect(addr).expect("connect");
    let (accepted, _) = listener.accept().expect("accept");
    accepted.set_nonblocking(true).expect("nonblocking");
    let stream = Arc::new(Mutex::new(accepted));

    let mut kernel = Kernel::new();
    let rec = ProcessRecord::new(3000, 2000, "/bin/job");
    kernel.configure_from_record(rec);
    let host = RuntimeProcessHost::new_worker(config(), stream, 3000);
    kernel.set_process_host(Box::new(host));
    assert_eq!(kernel.pgid, 3000);
    assert_eq!(kernel.ppid, 2000);

    // Parent supervisor pushes a setpgid(child) update over the control line.
    supervisor.write_all(b"PGID 3000\n").expect("write pgid");
    supervisor.flush().expect("flush");
    std::thread::sleep(Duration::from_millis(5));
    kernel.poll_process_host();
    assert_eq!(kernel.pgid, 3000);
    assert_eq!(kernel.current_process_snapshot().pgid, 3000);
    let st = call_bsd(&mut kernel, SYS_GETPGRP, &[]);
    assert!(!st.carry());
    assert_eq!(st.x[0], 3000);

    // And a parent setpgid to another group becomes visible to getpgrp/setpgid.
    supervisor.write_all(b"PGID 3100\n").expect("write pgid 2");
    supervisor.flush().expect("flush");
    std::thread::sleep(Duration::from_millis(5));
    kernel.poll_process_host();
    assert_eq!(kernel.pgid, 3100);
    let st = call_bsd(&mut kernel, SYS_GETPGRP, &[]);
    assert_eq!(st.x[0], 3100);

    // Closing the supervisor control connection is parent death: reparent to
    // PID 1 and publish the updated record on the next poll.
    drop(supervisor);
    std::thread::sleep(Duration::from_millis(10));
    kernel.poll_process_host();
    assert_eq!(kernel.ppid, 1);
    assert_eq!(kernel.current_process_snapshot().ppid, 1);

    // Also verify SYS_SETPGID still validates locally after the update: the
    // current process is still a session leader, so it cannot change groups.
    let st = call_bsd(&mut kernel, SYS_SETPGID, &[0, 3100]);
    assert!(st.carry());
    assert_eq!(st.x[0], EPERM);
}
