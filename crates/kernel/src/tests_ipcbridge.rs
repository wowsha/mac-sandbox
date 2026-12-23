//! Cross-process IPC bridge kernel-level tests: fork CPU-state capture in
//! `SpawnRequest`, guest memory snapshot round-trip, and merge of process
//! records published by other workers through a `ProcessHost`.

use std::sync::{Arc, Mutex};

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::process::*;
use crate::*;

struct RecordingHost {
    spawns: Arc<Mutex<Vec<SpawnRequest>>>,
    published: Vec<ProcessRecord>,
}

impl ProcessHost for RecordingHost {
    fn spawn_child(
        &mut self,
        _kernel: &mut Kernel,
        request: SpawnRequest,
    ) -> Result<SpawnResult, u64> {
        self.spawns.lock().unwrap().push(request);
        Ok(SpawnResult {
            handle: Some(7),
            suspended: false,
        })
    }

    fn published_processes(&self) -> Vec<ProcessRecord> {
        self.published.clone()
    }
}

#[test]
fn fork_captures_child_cpu_state_with_zero_return_and_parent_pid() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/parent");
    let spawns = Arc::new(Mutex::new(Vec::new()));
    kernel.set_process_host(Box::new(RecordingHost {
        spawns: Arc::clone(&spawns),
        published: Vec::new(),
    }));
    let mut state = GuestState {
        pc: 0x1_0000_1234,
        sp: 0x1_6fd_ff000,
        ..Default::default()
    };
    state.x[0] = 0xdead_beef;
    state.x[29] = 0x1111;
    state.x[30] = 0x2222;
    state.x[16] = SYS_FORK as u64;
    let outcome = kernel.handle_syscall(&mut state);
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(!state.carry());
    assert_eq!(state.x[0], 1001, "parent observes child pid");
    assert_eq!(state.pc, 0x1_0000_1234);
    let spawns = spawns.lock().unwrap();
    assert_eq!(spawns.len(), 1);
    let req = &spawns[0];
    assert_eq!(req.kind, SpawnKind::Fork);
    let child = req.fork_state.as_ref().expect("fork state captured");
    assert_eq!(child.x[0], 0, "child fork return value is 0");
    assert_eq!(child.x[1], 0);
    assert!(!child.carry());
    assert_eq!(child.pc, 0x1_0000_1234, "child resumes after the svc");
    assert_eq!(child.sp, 0x1_6fd_ff000);
    assert_eq!(child.x[29], 0x1111);
    assert_eq!(child.x[30], 0x2222);
}

#[test]
fn fork_memory_snapshot_round_trips_mappings_and_bytes() {
    let mut parent = GuestMemory::new();
    let base = parent
        .map_anon(0x8000, 0x2_0000_0000)
        .expect("map anon");
    assert!(parent.write_bytes(base, b"fork-snapshot"));
    parent
        .protect(base + 0x4000, 0x4000, PAGE_READ as u32)
        .expect("protect ro");
    let snap = parent.export_fork_snapshot();
    parent.unmap(base, 0x8000).expect("unmap parent");
    let mut child = GuestMemory::new();
    child.import_fork_snapshot(&snap).expect("import snapshot");
    assert_eq!(
        child.read_bytes(base, 13).expect("mapped bytes"),
        b"fork-snapshot"
    );
    assert!(child.check_write(base, 8));
    assert!(!child.check_write(base + 0x4000, 8));
    assert!(child.check_read(base + 0x4000, 8));
}

#[test]
fn published_worker_processes_merge_into_enumeration_without_overriding_local() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/bin/self");
    let mut launchd = ProcessRecord::new(1, 0, "/sbin/launchd");
    launchd.is_init = true;
    let self_remote = ProcessRecord::new(1000, 1, "/bin/stale");
    let sibling = ProcessRecord::new(1002, 1, "/sbin/launchctl");
    kernel.set_process_host(Box::new(RecordingHost {
        spawns: Arc::new(Mutex::new(Vec::new())),
        published: vec![launchd, self_remote, sibling],
    }));
    let all = kernel.process_snapshots_sorted();
    let pids: Vec<i32> = all.iter().map(|r| r.pid).collect();
    assert!(pids.contains(&1));
    assert!(pids.contains(&1000));
    assert!(pids.contains(&1002));
    let local = all.iter().find(|r| r.pid == 1000).unwrap();
    assert_eq!(local.exec_path, "/bin/self");
    assert_eq!(
        kernel.snapshot_for_pid(1002).unwrap().exec_path,
        "/sbin/launchctl"
    );
    // Ask for a record published by another worker (launchd pid 1).
    let init = kernel.snapshot_for_pid(1).unwrap();
    assert_eq!(init.exec_path, "/sbin/launchd");
    assert!(init.is_init);
}
