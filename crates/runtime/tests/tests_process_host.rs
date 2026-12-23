//! Runtime process-host unit tests: launch descriptor wire round-trip,
//! unsupported fork semantics and host configuration.

use std::path::PathBuf;

use macsandbox_kernel::process::{
    ProcessRecord, ProcessState, SpawnFileAction, SpawnKind, SpawnRequest,
};
use macsandbox_kernel::{ENOSYS, Kernel, ProcessHost, ThreadTable};
use macsandbox_runtime::{
    ProcessHostConfig, RuntimeProcessHost, WorkerLaunchWire, decode_launch, encode_launch,
};
use macsandbox_vfs::FdSnapshot;

fn sample_launch() -> WorkerLaunchWire {
    let mut child = ProcessRecord::new(1001, 1000, "/bin/echo");
    child.pgid = 1001;
    child.sid = 1001;
    child.argv = vec!["/bin/echo".into(), "hi".into()];
    child.env = vec!["PATH=/usr/bin:/bin".into()];
    child.cwd = "/private/tmp".into();
    child.groups = vec![20, 30];
    child.umask = 0o077;
    child.state = ProcessState::Suspended;
    child.fds.cloexec_default = true;
    child.fds.clofork_default = true;
    child
        .signals
        .set_action(
            2,
            macsandbox_kernel::SigAction::sanitized(0x1234, 0, 0, 0),
        )
        .unwrap();
    child.signals.mask = 0x10;
    WorkerLaunchWire {
        child,
        file_actions: vec![
            SpawnFileAction::Open {
                fd: 1,
                oflag: 2,
                mode: 0o600,
                path: "/dev/null".into(),
            },
            SpawnFileAction::Dup2 { fd: 3, new_fd: 4 },
            SpawnFileAction::Close { fd: 5 },
            SpawnFileAction::Inherit { fd: 6 },
            SpawnFileAction::Chdir {
                path: "/private/tmp".into(),
            },
            SpawnFileAction::Fchdir { fd: 7 },
        ],
        fds: vec![FdSnapshot {
            fd: 3,
            fd_flags: 1,
            flags: 0,
            offset: 42,
            guest_path: "/etc/hosts".into(),
            writable: false,
        }],
        stdio_redirects: [None, Some(9), None],
        data_root: Some(r"C:\sandbox\data".into()),
        suspended: true,
        bootstrap_gid: 0,
    }
}

#[test]
fn launch_descriptor_wire_round_trip() {
    let launch = sample_launch();
    let encoded = encode_launch(&launch);
    let decoded = decode_launch(&encoded).expect("decode launch");
    assert_eq!(decoded.child.pid, 1001);
    assert_eq!(decoded.child.ppid, 1000);
    assert_eq!(decoded.child.pgid, 1001);
    assert_eq!(decoded.child.sid, 1001);
    assert_eq!(decoded.child.exec_path, "/bin/echo");
    assert_eq!(decoded.child.argv, launch.child.argv);
    assert_eq!(decoded.child.env, launch.child.env);
    assert_eq!(decoded.child.cwd, "/private/tmp");
    assert_eq!(decoded.child.groups, vec![20, 30]);
    assert_eq!(decoded.child.umask, 0o077);
    assert_eq!(decoded.child.state, ProcessState::Suspended);
    assert!(decoded.child.fds.cloexec_default);
    assert!(decoded.child.fds.clofork_default);
    assert_eq!(decoded.child.signals.mask, 0x10);
    assert_eq!(
        decoded.child.signals.action(2).handler,
        launch.child.signals.action(2).handler
    );
    assert_eq!(decoded.file_actions, launch.file_actions);
    assert_eq!(decoded.fds, launch.fds);
    assert_eq!(decoded.stdio_redirects, launch.stdio_redirects);
    assert_eq!(decoded.data_root, launch.data_root);
    assert!(decoded.suspended);
    assert_eq!(decoded.bootstrap_gid, 0);
    assert!(decode_launch(b"junk").is_none());
}

#[test]
fn fork_without_image_returns_enosys_from_runtime_host() {
    let mut kernel = Kernel::new();
    let mut child = ProcessRecord::new(1001, 1000, "/bin/parent");
    child.ppid = 1000;
    let request = SpawnRequest {
        kind: SpawnKind::Fork,
        child_pid: 1001,
        child,
        threads: ThreadTable::new(1001),
        file_actions: Vec::new(),
        exec: None,
        notes: Default::default(),
    };
    let mut host = RuntimeProcessHost::new(ProcessHostConfig {
        worker_exe: PathBuf::from("missing-worker"),
        worker_args: Vec::new(),
        trace: false,
    });
    let error = host.spawn_child(&mut kernel, request).unwrap_err();
    assert_eq!(error, ENOSYS);
    assert!(!kernel.has_process_host());
}
