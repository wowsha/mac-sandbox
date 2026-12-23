//! Real worker-supervision tests for `macsandbox-run`.
//!
//! A tiny arm64 fixture calls `posix_spawn` and `wait4`; it runs directly on
//! the sandbox runtime while the spawned `/bin/echo` child is executed by a
//! real `macsandbox-run` worker process. Tests are skipped when the host does
//! not have the extracted macOS probe root/dyld cache available (no Apple
//! binaries are part of this repository).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard};

use macsandbox_fixture::spawn_macho;
use macsandbox_loader::MachO;
use macsandbox_policy::Policy;
use macsandbox_runtime::{
    LaunchSpec, ProcessHostConfig, RunError, RuntimeProcessHost, Sandbox,
};
use macsandbox_vfs::Vfs;

/// Guest memory is identity-mapped, so fixtures in this test binary must not
/// run concurrently.
static SANDBOX_LOCK: Mutex<()> = Mutex::new(());

fn sandbox_guard() -> MutexGuard<'static, ()> {
    SANDBOX_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

const PROBE_ROOT: &str = r"D:\macos\storage\work\launchd-probe\root";
const OS_ROOT: &str = r"D:\macos\storage\system\macos-27.3-26C62\os";
const CACHE_DIR: &str =
    r"D:\macos\storage\system\macos-27.3-26C62\systemos-dyld\System\Library\dyld";

fn probe_available() -> bool {
    Path::new(PROBE_ROOT).join("bin/echo").is_file() && Path::new(CACHE_DIR).is_dir()
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "macsandbox-cli-tests-{}-{name}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("temp test dir");
    dir
}

fn run_spawn_fixture(child_path: &str, child_arg: &str) -> i32 {
    let _guard = sandbox_guard();
    let bytes = spawn_macho(child_path, child_arg).expect("build spawn fixture");
    let macho = MachO::parse(bytes).expect("parse spawn fixture");
    let entry = macho.entry;
    let header = macho.preferred_load_address();
    let mut sandbox = Sandbox::from_macho(&macho).expect("map spawn fixture");
    sandbox.kernel.set_policy(Policy::standard());
    let data_dir = temp_dir("probe-data");
    let vfs = Vfs::new_with_data(PathBuf::from(PROBE_ROOT), data_dir);
    sandbox.kernel.attach_vfs(vfs);
    sandbox.kernel.set_process(1000, 1, "/bin/spawn-fixture");
    let trace = std::env::var_os("MACSANDBOX_TEST_TRACE").is_some();
    sandbox.trace = trace;
    sandbox.kernel.trace = trace;
    let mut worker_args: Vec<std::ffi::OsString> = vec![
        "--userland".into(),
        PROBE_ROOT.into(),
        "--cache-dir".into(),
        CACHE_DIR.into(),
    ];
    if trace {
        worker_args.push("--trace".into());
    }
    let host_config = ProcessHostConfig {
        worker_exe: PathBuf::from(env!("CARGO_BIN_EXE_macsandbox-run")),
        worker_args,
        trace,
    };
    sandbox
        .kernel
        .set_process_host(Box::new(RuntimeProcessHost::new(host_config)));
    let spec = LaunchSpec::simple("/bin/spawn-fixture", header);
    match sandbox.start(entry, &spec) {
        Ok(code) => code,
        Err(RunError::HostAddressCollision) => panic!("unexpected host collision"),
        Err(e) => panic!("spawn fixture failed: {e}"),
    }
}

#[test]
fn posix_spawn_real_echo_child_exits_zero() {
    if !probe_available() {
        eprintln!("skipping: probe userland/dyld cache not available");
        return;
    }
    let code = run_spawn_fixture("/bin/echo", "spawned-hi");
    assert_eq!(code, 0, "/bin/echo child should exit cleanly");
}

#[test]
fn posix_spawn_missing_image_returns_error() {
    if !probe_available() {
        eprintln!("skipping: probe userland/dyld cache not available");
        return;
    }
    let code = run_spawn_fixture("/bin/definitely-missing", "x");
    assert_eq!(code, 99, "missing image should fail posix_spawn/wait");
}

#[test]
fn standalone_image_smoke_unchanged() {
    if !Path::new(OS_ROOT).is_dir() || !Path::new(CACHE_DIR).is_dir() {
        eprintln!("skipping: OS tree/dyld cache not available");
        return;
    }
    let ls = Path::new(OS_ROOT).join("bin/ls");
    if !ls.is_file() {
        eprintln!("skipping: /bin/ls not available");
        return;
    }
    let output = Command::new(env!("CARGO_BIN_EXE_macsandbox-run"))
        .arg("--userland")
        .arg(OS_ROOT)
        .arg("--cache-dir")
        .arg(CACHE_DIR)
        .arg(&ls)
        .arg("-l")
        .arg("/")
        .output()
        .expect("run ls");
    assert!(
        output.status.success(),
        "ls failed: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
}
