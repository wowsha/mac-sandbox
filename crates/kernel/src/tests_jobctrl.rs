//! Job-control tests: sessions/process groups, cross-worker kill/group
//! routing through the process host, stopped/continued wait status, tty
//! foreground-pgrp signals across workers, orphan reparenting and terminal
//! hangup.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::process::*;
use crate::signals::*;
use crate::tty::*;
use crate::*;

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

fn assert_ok(state: &GuestState, expected: u64) {
    assert!(
        !state.carry(),
        "expected success {expected}, got errno {}",
        state.x[0]
    );
    assert_eq!(state.x[0], expected);
}

fn assert_err(state: &GuestState, expected: u64) {
    assert!(
        state.carry(),
        "expected errno {expected}, got success {}",
        state.x[0]
    );
    assert_eq!(state.x[0], expected);
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_i32_guest(kernel: &Kernel, addr: u64) -> i32 {
    kernel.memory.read_u32(addr).expect("mapped i32") as i32
}

#[derive(Default)]
struct HostLog {
    published: Vec<ProcessRecord>,
    remote_signals: Vec<(i32, u32, SignalCred, bool)>,
    child_pgids: Vec<(i32, i32)>,
    child_signals: Vec<(i32, u32)>,
    reaped: Vec<i32>,
    events: Vec<(i32, ChildEvent)>,
}

struct JobHost {
    log: Arc<Mutex<HostLog>>,
}

impl ProcessHost for JobHost {
    fn spawn_child(
        &mut self,
        _kernel: &mut Kernel,
        _request: SpawnRequest,
    ) -> Result<SpawnResult, u64> {
        Err(ENOSYS)
    }

    fn signal_child(
        &mut self,
        _kernel: &mut Kernel,
        pid: i32,
        signal: u32,
        _sender_pid: i32,
        _sender_uid: u32,
    ) {
        self.log.lock().unwrap().child_signals.push((pid, signal));
    }

    fn on_child_event(&mut self, _kernel: &mut Kernel, pid: i32, event: ChildEvent) {
        self.log.lock().unwrap().events.push((pid, event));
    }

    fn published_processes(&self) -> Vec<ProcessRecord> {
        self.log.lock().unwrap().published.clone()
    }

    fn set_child_pgid(&mut self, _kernel: &mut Kernel, pid: i32, pgid: i32) {
        self.log.lock().unwrap().child_pgids.push((pid, pgid));
    }

    fn send_remote_signal(
        &mut self,
        _kernel: &mut Kernel,
        target_pid: i32,
        signal: u32,
        sender: SignalCred,
        privileged: bool,
    ) -> Result<(), u64> {
        self.log
            .lock()
            .unwrap()
            .remote_signals
            .push((target_pid, signal, sender, privileged));
        Ok(())
    }

    fn on_child_reaped(&mut self, _kernel: &mut Kernel, pid: i32) {
        self.log.lock().unwrap().reaped.push(pid);
    }
}

fn install_host(kernel: &mut Kernel) -> Arc<Mutex<HostLog>> {
    let log = Arc::new(Mutex::new(HostLog::default()));
    kernel.set_process_host(Box::new(JobHost { log: log.clone() }));
    log
}

fn process_record(pid: i32, ppid: i32, pgid: i32, sid: i32, path: &str) -> ProcessRecord {
    let mut rec = ProcessRecord::new(pid, ppid, path);
    rec.pgid = pgid;
    rec.sid = sid;
    rec.ruid = 501;
    rec.euid = 501;
    rec.suid = 501;
    rec.rgid = 20;
    rec.egid = 20;
    rec.sgid = 20;
    rec
}

fn caught_action(kernel: &mut Kernel, sig: u32, handler: u64) {
    kernel
        .signals
        .set_action(sig, SigAction::sanitized(handler, 0, 0, 0))
        .unwrap();
}

#[test]
fn setpgid_setsid_and_remote_getpgid_getsid() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/sh");
    let log = install_host(&mut kernel);
    let child = process_record(1001, 1000, 1000, 1000, "/bin/sleep");
    assert!(kernel.install_process(child));
    // Published sibling in another session (owned by another worker).
    let sibling = process_record(2000, 1000, 5000, 4000, "/bin/cat");
    log.lock().unwrap().published.push(sibling);

    let st = call_bsd(&mut kernel, SYS_GETPGRP, &[]);
    assert_ok(&st, 1000);
    let st = call_bsd(&mut kernel, SYS_GETPGID, &[0]);
    assert_ok(&st, 1000);
    let st = call_bsd(&mut kernel, SYS_GETSID, &[0]);
    assert_ok(&st, 1000);

    // Published sibling records are visible to getpgid/getsid.
    let st = call_bsd(&mut kernel, SYS_GETPGID, &[2000]);
    assert_ok(&st, 5000);
    let st = call_bsd(&mut kernel, SYS_GETSID, &[2000]);
    assert_ok(&st, 4000);
    let st = call_bsd(&mut kernel, SYS_GETPGID, &[9999]);
    assert_err(&st, ESRCH);
    let st = call_bsd(&mut kernel, SYS_GETSID, &[9999]);
    assert_err(&st, ESRCH);

    // Parent puts child into a new process group: local record updates and
    // the child worker is instructed over the supervisor channel.
    let st = call_bsd(&mut kernel, SYS_SETPGID, &[1001, 1001]);
    assert_ok(&st, 0);
    assert_eq!(kernel.process_record(1001).unwrap().pgid, 1001);
    assert_eq!(
        log.lock().unwrap().child_pgids,
        vec![(1001, 1001)],
        "setpgid(child) must propagate to the child worker"
    );

    // pgid 0 means the child's own pid.
    let st = call_bsd(&mut kernel, SYS_SETPGID, &[1001, 0]);
    assert_ok(&st, 0);
    assert_eq!(kernel.process_record(1001).unwrap().pgid, 1001);

    // Joining a nonexistent group or another session is EPERM.
    let st = call_bsd(&mut kernel, SYS_SETPGID, &[1001, 4321]);
    assert_err(&st, EPERM);
    let st = call_bsd(&mut kernel, SYS_SETPGID, &[1001, 5000]);
    assert_err(&st, EPERM);
    // Negative pgid is EINVAL; non-child target is ESRCH.
    let st = call_bsd(&mut kernel, SYS_SETPGID, &[1001, (-2i64) as u64]);
    assert_err(&st, EINVAL);
    let st = call_bsd(&mut kernel, SYS_SETPGID, &[2000, 2000]);
    assert_err(&st, ESRCH);

    // A session leader cannot setpgid itself.
    let st = call_bsd(&mut kernel, SYS_SETPGID, &[1000, 2000]);
    assert_err(&st, EPERM);

    // setsid requires a non-session-leader; the default kernel process is a
    // group leader, so it gets EPERM unless it is pid 1.
    let st = call_bsd(&mut kernel, SYS_SETSID, &[]);
    assert_err(&st, EPERM);

    // A non-leader process gets a new session, detaching any controlling tty.
    let mut k2 = Kernel::new();
    k2.set_process(1500, 1, "/bin/job");
    k2.pgid = 1000;
    k2.sid = 1000;
    let st = call_bsd(&mut k2, SYS_SETSID, &[]);
    assert_ok(&st, 1500);
    assert_eq!(k2.pgid, 1500);
    assert_eq!(k2.sid, 1500);
    assert_eq!(k2.process_record(1500).unwrap().controlling_tty, None);
}

#[test]
fn kill_routes_to_self_children_siblings_and_process_groups() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/sh");
    let log = install_host(&mut kernel);
    // Local children.
    let child = process_record(1001, 1000, 1000, 1000, "/bin/sleep");
    assert!(kernel.install_process(child));
    let group_local = process_record(1002, 1000, 7000, 1000, "/bin/cat");
    assert!(kernel.install_process(group_local));
    // Remote published siblings in the same group and a standalone one.
    {
        let mut hl = log.lock().unwrap();
        hl.published
            .push(process_record(2000, 1, 5000, 1, "/bin/other"));
        hl.published
            .push(process_record(2001, 1, 7000, 1, "/bin/peer"));
        hl.published
            .push(process_record(1, 0, 1, 1, "/sbin/launchd"));
    }

    // Remote single-pid kill sends a broker request with sender creds.
    let st = call_bsd(&mut kernel, SYS_KILL, &[2000, SIGTERM as u64, 0]);
    assert_ok(&st, 0);
    let remote = log.lock().unwrap().remote_signals.clone();
    assert_eq!(remote.len(), 1);
    assert_eq!(remote[0].0, 2000);
    assert_eq!(remote[0].1, SIGTERM);
    assert_eq!(remote[0].2.pid, 1000);
    assert!(!remote[0].3);
    // kill(pid, 0) existence check on a published remote process succeeds
    // without enqueueing another signal; missing pid is ESRCH.
    let st = call_bsd(&mut kernel, SYS_KILL, &[2000, 0, 0]);
    assert_ok(&st, 0);
    assert_eq!(log.lock().unwrap().remote_signals.len(), 1);
    let st = call_bsd(&mut kernel, SYS_KILL, &[9999, 0, 0]);
    assert_err(&st, ESRCH);

    // Local child terminate updates the local record and notifies its worker.
    let st = call_bsd(&mut kernel, SYS_KILL, &[1001, SIGTERM as u64, 0]);
    assert_ok(&st, 0);
    assert_eq!(
        kernel.process_record(1001).unwrap().state,
        ProcessState::Zombie
    );
    assert!(log.lock().unwrap().child_signals.contains(&(1001, SIGTERM)));

    // Negative pid group reaches both local members and published remote
    // members of the same process group.
    let st = call_bsd(
        &mut kernel,
        SYS_KILL,
        &[(-7000i64) as u64, SIGUSR1 as u64, 0],
    );
    assert_ok(&st, 0);
    assert_eq!(
        kernel.process_record(1002).unwrap().state,
        ProcessState::Zombie
    );
    let remote = log.lock().unwrap().remote_signals.clone();
    assert!(
        remote
            .iter()
            .any(|(pid, sig, _, priv_)| *pid == 2001 && *sig == SIGUSR1 && !*priv_)
    );
    // Missing group is ESRCH even with posix=1.
    let st = call_bsd(
        &mut kernel,
        SYS_KILL,
        &[(-8888i64) as u64, SIGTERM as u64, 1],
    );
    assert_err(&st, ESRCH);

    // pid 0 targets the caller's group; the caller gets pending SIGUSR2 and
    // published members of that group get a remote request.
    {
        let mut hl = log.lock().unwrap();
        hl.published
            .push(process_record(2002, 1, 1000, 1, "/bin/pgrp-peer"));
    }
    let st = call_bsd(&mut kernel, SYS_KILL, &[0, SIGUSR2 as u64, 0]);
    assert_ok(&st, 0);
    assert!(kernel.signals.is_pending(SIGUSR2));
    assert!(
        log.lock()
            .unwrap()
            .remote_signals
            .iter()
            .any(|(pid, sig, _, _)| *pid == 2002 && *sig == SIGUSR2)
    );

    // pid -1 broadcast reaches published siblings but not pid 1.
    let st = call_bsd(&mut kernel, SYS_KILL, &[(-1i64) as u64, SIGHUP as u64, 0]);
    assert_ok(&st, 0);
    let remote = log.lock().unwrap().remote_signals.clone();
    assert!(
        remote
            .iter()
            .any(|(pid, sig, _, _)| *pid == 2000 && *sig == SIGHUP)
    );
    assert!(!remote.iter().any(|(pid, _, _, _)| *pid == 1));

    // Permission checks apply to published targets: an unprivileged sender
    // cannot signal another user's process but can signal its own uid.
    let mut k2 = Kernel::new();
    k2.set_process(1000, 1, "/bin/sh");
    let log2 = install_host(&mut k2);
    k2.uid = 501;
    k2.euid = 501;
    k2.svuid = 501;
    let mut other = process_record(2000, 1, 5000, 1, "/bin/other");
    other.ruid = 502;
    other.euid = 502;
    other.suid = 502;
    log2.lock().unwrap().published.push(other);
    let st = call_bsd(&mut k2, SYS_KILL, &[2000, SIGTERM as u64, 0]);
    assert_err(&st, EPERM);
    assert!(log2.lock().unwrap().remote_signals.is_empty());
    let st = call_bsd(&mut k2, SYS_KILL, &[2000, 0, 0]);
    assert_err(&st, EPERM);
    let mut same = process_record(2001, 1, 5000, 1, "/bin/same");
    same.ruid = 501;
    same.euid = 501;
    same.suid = 501;
    log2.lock().unwrap().published.push(same);
    let st = call_bsd(&mut k2, SYS_KILL, &[2001, SIGTERM as u64, 0]);
    assert_ok(&st, 0);
    assert_eq!(log2.lock().unwrap().remote_signals.len(), 1);
}

#[test]
fn orphan_reparent_and_wait_reaping_notifies_host() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 900, "/bin/worker");
    let log = install_host(&mut kernel);
    // An orphaned stopped process group gets SIGHUP + SIGCONT on parent death.
    kernel.pgid = 7000;
    kernel.sid = 7000;
    let mut stopped = process_record(1001, 1000, 7000, 7000, "/bin/stopped");
    stopped.state = ProcessState::Stopped;
    stopped.stop_signal = Some(crate::signals::SIGSTOP);
    stopped
        .signals
        .set_action(SIGHUP, SigAction::sanitized(0x1234, 0, 0, 0))
        .unwrap();
    assert!(kernel.install_process(stopped));
    kernel.on_parent_gone();
    assert_eq!(kernel.ppid, 1);
    assert_eq!(kernel.process_record(1000).unwrap().ppid, 1);
    assert!(kernel.signals.is_pending(SIGHUP));
    assert!(kernel.signals.is_pending(SIGCONT));
    let child_signals = log.lock().unwrap().child_signals.clone();
    assert!(child_signals.contains(&(1001, SIGHUP)));
    assert!(child_signals.contains(&(1001, SIGCONT)));

    // Reaping a zombie child notifies the supervisor so it can unpublish the
    // cross-worker process record.
    let mut k2 = Kernel::new();
    k2.set_process(1000, 1, "/bin/parent");
    let log2 = install_host(&mut k2);
    let child = process_record(1001, 1000, 1000, 1000, "/bin/child");
    assert!(k2.install_process(child));
    caught_action(&mut k2, SIGCHLD, 0x5000);
    k2.report_child_status(1001, ChildEvent::Exited(3)).unwrap();
    let buf = map_scratch(&mut k2, 0x100);
    let st = call_bsd(&mut k2, SYS_WAIT4, &[1001, buf, 0, 0]);
    assert_ok(&st, 1001);
    assert_eq!(read_i32_guest(&k2, buf), 3 << 8);
    assert_eq!(log2.lock().unwrap().reaped, vec![1001]);
}

#[test]
fn stopped_continued_wait_status_and_sigchld_payloads() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/parent");
    let _log = install_host(&mut kernel);
    caught_action(&mut kernel, SIGCHLD, 0x5000);
    let child = process_record(1001, 1000, 1001, 1000, "/bin/job");
    assert!(kernel.install_process(child));
    let buf = map_scratch(&mut kernel, 0x100);

    // Worker-reported stop posts SIGCHLD CLD_STOPPED and WUNTRACED reports it.
    kernel
        .report_child_status(1001, ChildEvent::Stopped(SIGTSTP))
        .unwrap();
    assert_eq!(
        kernel.process_record(1001).unwrap().state,
        ProcessState::Stopped
    );
    assert!(kernel.signals.is_pending(SIGCHLD));
    let info = kernel.signals.pending_info[SIGCHLD as usize];
    assert_eq!(info.code, CLD_STOPPED);
    assert_eq!(info.status, SIGTSTP as i32);
    kernel.signals.consume_pending(SIGCHLD);

    // Without WUNTRACED a stopped child is not reported.
    let st = call_bsd(&mut kernel, SYS_WAIT4, &[1001, buf, WNOHANG as u64, 0]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_WAIT4, &[1001, buf, WUNTRACED as u64, 0]);
    assert_ok(&st, 1001);
    let status = read_i32_guest(&kernel, buf);
    assert!(wait_status::stopped(status));
    assert_eq!(wait_status::stop_sig(status), SIGTSTP);
    // Already reported stop is not returned twice.
    let st = call_bsd(&mut kernel, SYS_WAIT4, &[1001, buf, WUNTRACED as u64, 0]);
    assert_ok(&st, 0);

    // Continue posts SIGCHLD CLD_CONTINUED and WCONTINUED reports it.
    kernel
        .report_child_status(1001, ChildEvent::Continued)
        .unwrap();
    assert_eq!(
        kernel.process_record(1001).unwrap().state,
        ProcessState::Runnable
    );
    assert!(kernel.signals.is_pending(SIGCHLD));
    let info = kernel.signals.pending_info[SIGCHLD as usize];
    assert_eq!(info.code, CLD_CONTINUED);
    assert_eq!(info.status, SIGCONT as i32);
    kernel.signals.consume_pending(SIGCHLD);
    let st = call_bsd(&mut kernel, SYS_WAIT4, &[1001, buf, WCONTINUED as u64, 0]);
    assert_ok(&st, 1001);
    let status = read_i32_guest(&kernel, buf);
    assert!(wait_status::continued(status));
    assert_eq!(wait_status::stop_sig(status), SIGCONT);
    let st = call_bsd(&mut kernel, SYS_WAIT4, &[1001, buf, WCONTINUED as u64, 0]);
    assert_ok(&st, 0);

    // SA_NOCLDSTOP suppresses SIGCHLD for stop/continue only.
    let mut action = kernel.signals.action(SIGCHLD);
    action.flags |= SA_NOCLDSTOP;
    kernel.signals.set_action(SIGCHLD, action).unwrap();
    kernel
        .report_child_status(1001, ChildEvent::Stopped(crate::signals::SIGSTOP))
        .unwrap();
    assert!(!kernel.signals.is_pending(SIGCHLD));
    kernel
        .report_child_status(1001, ChildEvent::Continued)
        .unwrap();
    assert!(!kernel.signals.is_pending(SIGCHLD));
    kernel
        .report_child_status(1001, ChildEvent::Exited(0))
        .unwrap();
    assert!(kernel.signals.is_pending(SIGCHLD));
}

struct SharedBackendAdapter(Rc<RefCell<MemoryTtyBackend>>);

impl TtyBackend for SharedBackendAdapter {
    fn is_console(&self) -> bool {
        self.0.borrow().is_console()
    }
    fn poll_input(&mut self) -> bool {
        self.0.borrow_mut().poll_input()
    }
    fn read_input(&mut self, block: bool) -> TtyInput {
        self.0.borrow_mut().read_input(block)
    }
    fn wait_input(&mut self, _timeout: Option<std::time::Duration>) -> bool {
        self.0.borrow_mut().poll_input()
    }
    fn write_output(&mut self, data: &[u8], is_stderr: bool) -> Result<(), u64> {
        self.0.borrow_mut().write_output(data, is_stderr)
    }
    fn window_size(&mut self) -> Winsize {
        self.0.borrow_mut().window_size()
    }
}

#[test]
fn tty_foreground_pgrp_signals_and_hangup_cross_workers() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/sh");
    let log = install_host(&mut kernel);
    let backend = Rc::new(RefCell::new(
        MemoryTtyBackend::new()
            .with_console(true)
            .with_window(24, 80),
    ));
    assert!(kernel.attach_tty_backend(Box::new(SharedBackendAdapter(backend.clone()))));

    // Local child with caught SIGWINCH in pgrp 1001.
    let mut child = process_record(1001, 1000, 1001, 1000, "/bin/job");
    child
        .signals
        .set_action(SIGWINCH, SigAction::sanitized(0x1234, 0, 0, 0))
        .unwrap();
    assert!(kernel.install_process(child));
    // Published remote pgrp member in the same session.
    {
        let mut hl = log.lock().unwrap();
        hl.published
            .push(process_record(2002, 1, 2002, 1000, "/bin/remote-job"));
        hl.published
            .push(process_record(3003, 1, 3003, 1000, "/bin/fg-remote"));
    }
    let buf = map_scratch(&mut kernel, 0x100);

    // tcsetpgrp accepts a pgrp known only from a published record.
    write_guest(&mut kernel, buf, &2002i32.to_le_bytes());
    let st = call_bsd(&mut kernel, SYS_IOCTL, &[0, TIOCSPGRP, buf]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_IOCTL, &[0, TIOCGPGRP, buf]);
    assert_ok(&st, 0);
    assert_eq!(read_i32_guest(&kernel, buf), 2002);

    // TIOCSWINSZ delivers SIGWINCH to the foreground pgrp across workers.
    let mut ws = [0u8; 8];
    ws[0..2].copy_from_slice(&40u16.to_le_bytes());
    ws[2..4].copy_from_slice(&100u16.to_le_bytes());
    let waddr = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, waddr, &ws);
    let st = call_bsd(&mut kernel, SYS_IOCTL, &[0, TIOCSWINSZ, waddr]);
    assert_ok(&st, 0);
    assert!(
        log.lock()
            .unwrap()
            .remote_signals
            .iter()
            .any(|(pid, sig, _, priv_)| *pid == 2002 && *sig == SIGWINCH && *priv_),
        "tty SIGWINCH must reach published foreground pgrp members"
    );

    // A background job-control shell ignores SIGTTOU while it reclaims or
    // hands off the foreground pgrp; do the same for the next switches.
    kernel
        .signals
        .set_action(SIGTTOU, SigAction::sanitized(SIG_IGN, 0, 0, 0))
        .unwrap();
    // TIOCSPGRP to the local child group and TIOCSWINSZ signals it locally.
    write_guest(&mut kernel, buf, &1001i32.to_le_bytes());
    let st = call_bsd(&mut kernel, SYS_IOCTL, &[0, TIOCSPGRP, buf]);
    assert_ok(&st, 0);
    ws[0..2].copy_from_slice(&50u16.to_le_bytes());
    write_guest(&mut kernel, waddr, &ws);
    let st = call_bsd(&mut kernel, SYS_IOCTL, &[0, TIOCSWINSZ, waddr]);
    assert_ok(&st, 0);
    assert!(
        kernel
            .process_record(1001)
            .unwrap()
            .signals
            .is_pending(SIGWINCH)
    );

    // Ctrl-C typed on the tty delivers SIGINT to every pgrp member, including
    // the current process and a published remote member of its group.
    log.lock()
        .unwrap()
        .published
        .push(process_record(4004, 1, 1000, 1000, "/bin/remote-peer"));
    write_guest(&mut kernel, buf, &1000i32.to_le_bytes());
    let st = call_bsd(&mut kernel, SYS_IOCTL, &[0, TIOCSPGRP, buf]);
    assert_ok(&st, 0);
    backend.borrow_mut().push_input(b"\x03");
    let read_buf = map_scratch(&mut kernel, 0x100);
    let st = call_bsd(&mut kernel, SYS_READ, &[0, read_buf, 32]);
    assert_err(&st, EINTR);
    assert!(kernel.signals.is_pending(SIGINT));
    assert!(
        log.lock()
            .unwrap()
            .remote_signals
            .iter()
            .any(|(pid, sig, _, priv_)| *pid == 4004 && *sig == SIGINT && *priv_),
        "tty SIGINT must reach published members of the foreground pgrp"
    );
    kernel.signals.consume_pending(SIGINT);

    // Background reads raise SIGTTIN for the caller's group; TOSTOP writes
    // raise SIGTTOU; a background tcsetpgrp also raises SIGTTOU.
    write_guest(&mut kernel, buf, &3003i32.to_le_bytes());
    let st = call_bsd(&mut kernel, SYS_IOCTL, &[0, TIOCSPGRP, buf]);
    // Current process is still foreground at this moment (fg is 1000), so the
    // switch succeeds; 3003 becomes the foreground pgrp and current is bg.
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_READ, &[0, read_buf, 8]);
    assert_err(&st, EINTR);
    assert!(kernel.signals.is_pending(SIGTTIN));
    kernel.signals.consume_pending(SIGTTIN);

    // TOSTOP background write -> SIGTTOU.
    let mut termios = Termios::default_tty();
    termios.c_lflag |= TOSTOP;
    let taddr = map_scratch(&mut kernel, 0x100);
    write_guest(&mut kernel, taddr, &termios.encode());
    // Restore foreground first so the tcsetattr operation itself is allowed,
    // then restore SIGTTOU's default disposition before testing background
    // writes from the background pgrp.
    write_guest(&mut kernel, buf, &1000i32.to_le_bytes());
    let st = call_bsd(&mut kernel, SYS_IOCTL, &[0, TIOCSPGRP, buf]);
    assert_ok(&st, 0);
    kernel.signals.reset_action(SIGTTOU);
    let st = call_bsd(&mut kernel, SYS_IOCTL, &[0, TIOCSETA, taddr]);
    assert_ok(&st, 0);
    write_guest(&mut kernel, buf, &3003i32.to_le_bytes());
    let st = call_bsd(&mut kernel, SYS_IOCTL, &[0, TIOCSPGRP, buf]);
    assert_ok(&st, 0);
    let st = call_bsd(&mut kernel, SYS_WRITE, &[1, read_buf, 2]);
    assert_err(&st, EINTR);
    assert!(kernel.signals.is_pending(SIGTTOU));
    kernel.signals.consume_pending(SIGTTOU);
    // Background tcsetpgrp is rejected with SIGTTOU (with SIGTTOU back at
    // its default disposition the operation does not proceed).
    write_guest(&mut kernel, buf, &1000i32.to_le_bytes());
    let st = call_bsd(&mut kernel, SYS_IOCTL, &[0, TIOCSPGRP, buf]);
    assert_err(&st, EINTR);
    assert!(kernel.signals.is_pending(SIGTTOU));
    kernel.signals.consume_pending(SIGTTOU);

    // Session-leader exit hangs up the tty: detach and SIGHUP + SIGCONT to
    // the foreground group (including published remote members).
    write_guest(&mut kernel, buf, &3003i32.to_le_bytes());
    // Ignore SIGTTOU again so the background shell can hand foreground to
    // the target group before exiting (job-control shell behavior).
    kernel
        .signals
        .set_action(SIGTTOU, SigAction::sanitized(SIG_IGN, 0, 0, 0))
        .unwrap();
    let st = call_bsd(&mut kernel, SYS_IOCTL, &[0, TIOCSPGRP, buf]);
    assert_ok(&st, 0);
    log.lock().unwrap().remote_signals.clear();
    kernel.finish_current_process(ExitStatus::Exited(0));
    let remote = log.lock().unwrap().remote_signals.clone();
    assert!(
        remote
            .iter()
            .any(|(pid, sig, _, priv_)| *pid == 3003 && *sig == SIGHUP && *priv_),
        "session-leader exit must send SIGHUP before clearing fg pgrp: {remote:?}"
    );
    assert!(
        remote
            .iter()
            .any(|(pid, sig, _, priv_)| *pid == 3003 && *sig == SIGCONT && *priv_),
        "session-leader exit must follow SIGHUP with SIGCONT: {remote:?}"
    );
    assert!(kernel.tty_controlling_endpoint().is_none());
}
