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
        sp: 0x0001_6fdf_f000,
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
    // XNU arm64 thread_set_child: child resumes with x0 = its pid, x1 = 1
    // (libsystem_kernel's __fork wrapper detects the child via x1, resets the
    // getpid cache, and returns 0 to user code).
    assert_eq!(child.x[0], 1001, "child fork return pid");
    assert_eq!(child.x[1], 1, "child fork return flag");
    assert!(!child.carry());
    assert_eq!(child.pc, 0x1_0000_1234, "child resumes after the svc");
    assert_eq!(child.sp, 0x0001_6fdf_f000);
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
fn fork_memory_snapshot_preserves_small_sealed_readonly_runtime_data() {
    let base = 0x2_0200_0000u64;
    let mut parent = GuestMemory::new();
    parent.map_fixed(base, 0x4000, &[], true).expect("map parent");
    parent.seal_mapping(base, 0x4000).expect("seal parent");
    assert!(parent.write_bytes(base + 0x100, b"tpro-state"));
    parent
        .protect(base, 0x4000, PAGE_READ as u32)
        .expect("protect ro");

    let snap = parent.export_fork_snapshot();
    drop(parent);
    let mut child = GuestMemory::new();
    child
        .map_fixed(base, 0x4000, &[], true)
        .expect("map child sealed region");
    child.seal_mapping(base, 0x4000).expect("seal child");
    child.import_fork_snapshot(&snap).expect("import snapshot");

    assert_eq!(
        child.read_bytes(base + 0x100, 10).expect("mapped bytes"),
        b"tpro-state"
    );
    assert!(!child.check_write(base, 8));
    assert!(child.check_read(base, 8));
}

#[test]
fn registered_port_stash_gids_round_trip_to_child_kernel() {
    let mut parent = Kernel::new();
    parent.ports.set_node_id(5);
    parent.mach_node_id = 5;
    let port = parent.ports.allocate();
    parent.registered_ports = [port, 0, 0];
    let gids = parent.registered_port_gids();
    assert_ne!(gids[0], 0);
    assert_eq!(gids[0] >> 32, 5);
    assert_eq!(gids[1], 0);
    assert_eq!(gids[2], 0);

    let mut child = Kernel::new();
    child.ports.set_node_id(6);
    child.mach_node_id = 6;
    child.inherit_registered_port_gids(gids);
    assert_ne!(child.registered_ports[0], 0);
    assert_eq!(child.registered_ports[1], 0);
    assert_eq!(child.registered_ports[2], 0);
    assert_eq!(
        child.ports.object_gid(child.registered_ports[0]),
        Some(gids[0]),
        "child local stash name names the parent-side global port object"
    );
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
