use crate::process::ProcessState;
use crate::Kernel;

#[test]
fn credential_override_updates_legacy_fields_and_process_record() {
    let mut kernel = Kernel::new();
    kernel.set_process(2222, 1, "/bin/tool");
    assert_eq!((kernel.uid, kernel.euid, kernel.svuid), (501, 501, 501));
    assert_eq!((kernel.gid, kernel.egid, kernel.svgid), (20, 20, 20));

    kernel.set_process_credentials(None, None);
    let rec = kernel.current_process().clone();
    assert_eq!((rec.ruid, rec.euid, rec.suid), (501, 501, 501));
    assert_eq!((rec.rgid, rec.egid, rec.sgid), (20, 20, 20));

    kernel.set_process_credentials(Some(0), None);
    assert_eq!((kernel.uid, kernel.euid, kernel.svuid), (0, 0, 0));
    assert_eq!((kernel.gid, kernel.egid, kernel.svgid), (20, 20, 20));
    let rec = kernel.current_process().clone();
    assert_eq!((rec.ruid, rec.euid, rec.suid), (0, 0, 0));
    assert_eq!((rec.rgid, rec.egid, rec.sgid), (20, 20, 20));

    kernel.set_process_credentials(None, Some(42));
    let rec = kernel.process_record(2222).expect("process record").clone();
    assert_eq!((kernel.uid, kernel.euid, kernel.svuid), (0, 0, 0));
    assert_eq!((rec.rgid, rec.egid, rec.sgid), (42, 42, 42));
    assert_eq!(rec.pid, 2222);
    assert_eq!(rec.ppid, 1);
}

#[test]
fn configure_init_process_is_consistent_after_generic_identity() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/zsh");
    kernel.set_process_credentials(Some(501), Some(20));
    kernel.configure_init_process("/sbin/launchd");

    assert_eq!(kernel.pid, 1);
    assert_eq!(kernel.ppid, 0);
    assert_eq!(kernel.pgid, 1);
    assert_eq!(kernel.sid, 1);
    assert_eq!((kernel.uid, kernel.euid, kernel.svuid), (0, 0, 0));
    assert_eq!((kernel.gid, kernel.egid, kernel.svgid), (0, 0, 0));
    assert_eq!(kernel.exec_path, "/sbin/launchd");
    assert_eq!(kernel.process_name, "launchd");
    assert_eq!(kernel.threads.current().task_pid, 1);
    assert!(!kernel.processes.contains(1000));

    let rec = kernel.current_process().clone();
    assert_eq!(rec.pid, 1);
    assert_eq!(rec.ppid, 0);
    assert_eq!(rec.pgid, 1);
    assert_eq!(rec.sid, 1);
    assert_eq!((rec.ruid, rec.euid, rec.suid), (0, 0, 0));
    assert_eq!((rec.rgid, rec.egid, rec.sgid), (0, 0, 0));
    assert!(rec.groups.is_empty());
    assert_eq!(rec.umask, 0o022);
    assert_eq!(rec.cwd, "/");
    assert_eq!(rec.root, "/");
    assert_eq!(rec.fds.cwd, "/");
    assert_eq!(rec.fds.root, "/");
    assert_eq!(rec.exec_path, "/sbin/launchd");
    assert_eq!(rec.process_name, "launchd");
    assert_eq!(rec.argv, vec!["/sbin/launchd".to_string()]);
    assert!(rec.env.is_empty());
    assert!(rec.is_init);
    assert_eq!(rec.state, ProcessState::Runnable);
    assert_eq!(rec.thread_ids.iter().copied().collect::<Vec<_>>(), vec![1]);

    let record = kernel.process_record(1).expect("pid 1 record").clone();
    assert_eq!(record.pid, rec.pid);
    assert_eq!(record.ppid, rec.ppid);
    assert_eq!(record.pgid, rec.pgid);
    assert_eq!(record.sid, rec.sid);
    assert_eq!(record.ruid, rec.ruid);
    assert_eq!(record.rgid, rec.rgid);
    assert_eq!(record.groups, rec.groups);
    assert_eq!(record.umask, rec.umask);
    assert_eq!(record.cwd, rec.cwd);
    assert_eq!(record.root, rec.root);
    assert!(record.is_init);

    let sorted = kernel.process_snapshots_sorted();
    assert_eq!(sorted.len(), 1);
    assert_eq!(sorted[0].pid, 1);
    assert_eq!(sorted[0].exec_path, "/sbin/launchd");
    assert_eq!(sorted[0].cwd, "/");
    assert_eq!(sorted[0].root, "/");
    assert!(sorted[0].groups.is_empty());
    assert_eq!(sorted[0].umask, 0o022);
}

#[test]
fn configure_init_process_resets_vfs_cwd_and_record_root() {
    use macsandbox_vfs::Vfs;
    use std::path::PathBuf;

    // The VFS only needs an existing host base for chdir("/") normalization.
    let base = std::env::temp_dir();
    let mut vfs = Vfs::new(PathBuf::from(&base));
    // chdir("/") is valid on a fresh VFS and mirrored into the record.
    vfs.chdir("/").expect("vfs chdir /");
    let mut kernel = Kernel::with_vfs(vfs);
    kernel.set_process(1000, 1, "/bin/zsh");
    kernel.configure_init_process("/sbin/launchd");

    let rec = kernel.current_process().clone();
    assert_eq!(rec.cwd, "/");
    assert_eq!(rec.root, "/");
    assert_eq!(rec.fds.cwd, "/");
    assert_eq!(rec.fds.root, "/");
    assert_eq!(rec.ruid, 0);
    assert_eq!(rec.rgid, 0);
    assert_eq!(rec.umask, 0o022);
    assert!(rec.groups.is_empty());
}
