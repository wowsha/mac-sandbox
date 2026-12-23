//! Supervisor hook and spawn file-action tests covering the runtime
//! multi-process additions: `signal_child`/`poll` host callbacks,
//! `apply_spawn_file_actions`/`finish_spawn_fd_table`, console redirect
//! replication and executable path validation with a VFS attached.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi::{O_RDONLY, O_WRONLY};

use crate::abi::*;
use crate::process::*;
use crate::signals::SIGTERM;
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

struct SignalHost {
    signals: Arc<Mutex<Vec<(i32, u32)>>>,
    polls: Arc<AtomicUsize>,
}

impl ProcessHost for SignalHost {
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
        self.signals.lock().unwrap().push((pid, signal));
    }

    fn poll(&mut self, _kernel: &mut Kernel) {
        self.polls.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn kill_notifies_host_signal_child_and_poll_pumps_host() {
    let signals = Arc::new(Mutex::new(Vec::new()));
    let polls = Arc::new(AtomicUsize::new(0));
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/parent");
    let mut child = ProcessRecord::new(1001, 1000, "/bin/child");
    child.ruid = kernel.uid;
    child.euid = kernel.euid;
    child.suid = kernel.svuid;
    child.rgid = kernel.gid;
    child.egid = kernel.egid;
    child.sgid = kernel.svgid;
    assert!(kernel.install_process(child));
    kernel.set_process_host(Box::new(SignalHost {
        signals: Arc::clone(&signals),
        polls: Arc::clone(&polls),
    }));

    let state = call_bsd(&mut kernel, SYS_KILL, &[1001, SIGTERM as u64, 0]);
    assert!(!state.carry(), "kill failed: {state:?}");
    assert_eq!(*signals.lock().unwrap(), vec![(1001, SIGTERM)]);
    let rec = kernel.process_record(1001).unwrap();
    assert_eq!(rec.state, ProcessState::Zombie);

    kernel.poll_process_host();
    assert_eq!(polls.load(Ordering::Relaxed), 1);
}

#[test]
fn apply_file_actions_redirect_open_close_and_chdir() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/prog");
    let vfs = Vfs::new_with_data(
        std::env::temp_dir().join(format!("macsandbox-kernel-base-{}", std::process::id())),
        std::env::temp_dir().join(format!("macsandbox-kernel-data-{}", std::process::id())),
    );
    kernel.attach_vfs(vfs);

    let actions = vec![
        SpawnFileAction::Open {
            fd: 1,
            oflag: O_WRONLY,
            mode: 0o600,
            path: "/dev/null".to_string(),
        },
        SpawnFileAction::Chdir {
            path: "/private/tmp".to_string(),
        },
    ];
    kernel.apply_spawn_file_actions(&actions).expect("actions");
    assert!(kernel.stdio_redirect_backings()[1].is_some());
    assert_eq!(kernel.getcwd(), Some("/private/tmp"));

    // CLOEXEC_DEFAULT without an Inherit action closes unmentioned VFS fds
    // but preserves the stdio backing installed above.
    let vfs = kernel.vfs.as_mut().unwrap();
    let fd = vfs.open("/dev/null", O_RDONLY).expect("open");
    assert!(fd >= 3);
    kernel.finish_spawn_fd_table(&actions, true);
    assert!(!kernel.vfs.as_ref().unwrap().is_open(fd));
    assert!(kernel.stdio_redirect_backings()[1].is_some());

    // Close action drops the console redirect backing.
    kernel
        .apply_spawn_file_actions(&[SpawnFileAction::Close { fd: 1 }])
        .expect("close action");
    assert!(kernel.stdio_redirect_backings()[1].is_none());
}

#[test]
fn validate_exec_path_requires_regular_file_when_vfs_attached() {
    let base = std::env::temp_dir().join(format!("macsandbox-kernel-exec-{}", std::process::id()));
    let data = std::env::temp_dir().join(format!("macsandbox-kernel-execdata-{}", std::process::id()));
    std::fs::create_dir_all(base.join("bin")).expect("base dir");
    std::fs::write(base.join("bin/tool"), b"not-a-real-macho").expect("write tool");
    let mut kernel = Kernel::new();
    kernel.attach_vfs(Vfs::new_with_data(base.clone(), data.clone()));
    assert!(kernel.validate_exec_path("/bin/tool").is_ok());
    assert_eq!(kernel.validate_exec_path("/bin/missing"), Err(ENOENT));
    assert_eq!(kernel.validate_exec_path("/bin"), Err(EACCES));

    // Without a VFS the metadata-only kernel path stays permissive.
    let bare = Kernel::new();
    assert!(bare.validate_exec_path("/bin/missing").is_ok());
    let _ = std::fs::remove_dir_all(base);
    let _ = std::fs::remove_dir_all(data);
}
