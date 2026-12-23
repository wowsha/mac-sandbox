//! Real host-worker spawn test with the loopback Mach broker enabled in the
//! root process: the worker receives the broker environment, connects as its
//! own node and inherits `TASK_BOOTSTRAP_PORT` through the spawn descriptor.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use macsandbox_fixture::spawn_macho;
use macsandbox_loader::MachO;
use macsandbox_policy::Policy;
use macsandbox_runtime::{
    LaunchSpec, MachBridgeClient, MachBroker, ProcessHostConfig, RunError, RuntimeProcessHost,
    Sandbox,
};
use macsandbox_vfs::Vfs;

static SANDBOX_LOCK: Mutex<()> = Mutex::new(());

const PROBE_ROOT: &str = r"D:\macos\storage\work\launchd-probe\root";
const CACHE_DIR: &str =
    r"D:\macos\storage\system\macos-27.3-26C62\systemos-dyld\System\Library\dyld";

fn sandbox_guard() -> MutexGuard<'static, ()> {
    SANDBOX_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn probe_available() -> bool {
    Path::new(PROBE_ROOT).join("bin/echo").is_file() && Path::new(CACHE_DIR).is_dir()
}

#[test]
fn posix_spawn_worker_with_mach_broker_and_inherited_bootstrap() {
    if !probe_available() {
        eprintln!("skipping: probe userland/dyld cache not available");
        return;
    }
    let _guard = sandbox_guard();
    let bytes = spawn_macho("/bin/echo", "broker-child").expect("spawn fixture");
    let macho = MachO::parse(bytes).expect("parse fixture");
    let entry = macho.entry;
    let header = macho.preferred_load_address();
    let mut sandbox = Sandbox::from_macho(&macho).expect("map fixture");
    sandbox.kernel.set_policy(Policy::standard());
    let data_dir = std::env::temp_dir().join(format!(
        "macsandbox-cli-mach-data-{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&data_dir);
    sandbox
        .kernel
        .attach_vfs(Vfs::new_with_data(PathBuf::from(PROBE_ROOT), data_dir));
    sandbox
        .kernel
        .set_process(1000, 1, "/bin/spawn-fixture");

    let broker = Arc::new(MachBroker::start().expect("broker"));
    let client = MachBridgeClient::connect(&broker.endpoint(), 1000, 1000)
        .expect("root bridge client");
    sandbox.kernel.set_mach_bridge(Box::new(client));
    let bootstrap_gid = sandbox.kernel.ensure_task_bootstrap_port();
    assert_ne!(bootstrap_gid, 0);

    let host_config = ProcessHostConfig {
        worker_exe: PathBuf::from(env!("CARGO_BIN_EXE_macsandbox-run")),
        worker_args: vec![
            "--userland".into(),
            PROBE_ROOT.into(),
            "--cache-dir".into(),
            CACHE_DIR.into(),
        ],
        trace: false,
    };
    let host = RuntimeProcessHost::new(host_config)
        .with_mach_broker(broker.endpoint())
        .with_local_broker(Arc::clone(&broker));
    sandbox.kernel.set_process_host(Box::new(host));
    let spec = LaunchSpec::simple("/bin/spawn-fixture", header);
    match sandbox.start(entry, &spec) {
        Ok(code) => assert_eq!(code, 0),
        Err(RunError::HostAddressCollision) => panic!("unexpected host collision"),
        Err(e) => panic!("spawn fixture failed: {e}"),
    }
}
