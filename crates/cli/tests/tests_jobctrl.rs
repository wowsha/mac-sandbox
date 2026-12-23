//! Real CLI cross-worker job-control smoke tests.
//!
//! Two independent `macsandbox-run` top-level processes share a Data-root VFS
//! broker: process 2000 runs a long-lived guest image and publishes its process
//! record; process 2001 runs the real `/bin/kill` utility to signal it across
//! host workers.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const PROBE_ROOT: &str = r"D:\macos\storage\work\launchd-probe\root";
const CACHE_DIR: &str =
    r"D:\macos\storage\system\macos-27.3-26C62\systemos-dyld\System\Library\dyld";

fn probe_available() -> bool {
    Path::new(PROBE_ROOT).join("bin/kill").is_file()
        && Path::new(PROBE_ROOT).join("bin/dash").is_file()
        && Path::new(CACHE_DIR).is_dir()
}

fn temp_data_dir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "macsandbox-cli-jobctrl-{}-{id}-{tag}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp data dir");
    dir
}

fn endpoint_from_file(path: &Path) -> Option<macsandbox_vfs::broker::BrokerEndpoint> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let addr = lines.next()?.trim().to_string();
    let token = lines.next()?.trim().to_string();
    if addr.is_empty() || token.is_empty() {
        return None;
    }
    Some(macsandbox_vfs::broker::BrokerEndpoint { addr, token })
}

#[test]
fn real_bin_kill_signals_sibling_top_level_worker_via_broker() {
    if !probe_available() {
        eprintln!("skipping: probe userland/dyld cache not available");
        return;
    }
    let data = temp_data_dir("kill");
    let dash = Path::new(PROBE_ROOT).join("bin/dash");
    let kill = Path::new(PROBE_ROOT).join("bin/kill");
    let exe = env!("CARGO_BIN_EXE_macsandbox-run");

    let broker_file = data.join(".macsandbox-broker");
    let mut holder = None;
    for attempt in 0..2 {
        // Top-level process 2000: busy shell loop issuing write syscalls so
        // its host poll drains broker signals promptly (the base sandbox's
        // guest nanosleep rejects some durations, so /bin/sleep is not a
        // stable holder).
        let mut child = Command::new(exe)
            .args(["--userland", PROBE_ROOT, "--cache-dir", CACHE_DIR])
            .arg("--data-dir")
            .arg(&data)
            .args(["--pid", "2000"])
            .arg(&dash)
            .args(["-c", "while :; do echo x >/dev/null; done"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn holder");

        // Wait for the holder to publish its process record through the
        // shared Data-root broker discovery file.
        let deadline = Instant::now() + Duration::from_secs(90);
        let mut published = false;
        while Instant::now() < deadline {
            if let Some(endpoint) = endpoint_from_file(&broker_file)
                && let Ok(client) = macsandbox_vfs::broker::BrokerClient::connect(&endpoint)
                && let Ok(records) = client.list_processes()
                && !records.is_empty()
            {
                published = true;
                break;
            }
            if child.try_wait().ok().flatten().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if published {
            holder = Some(child);
            break;
        }
        let _ = child.kill();
        let output = child.wait_with_output().ok();
        if attempt == 1 {
            panic!(
                "holder never published a process record (status={:?}, stderr={:?})",
                output.as_ref().map(|o| o.status),
                output
                    .as_ref()
                    .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
            );
        }
    }
    let mut holder = holder.expect("holder spawned");

    // A second top-level process with another guest pid runs real /bin/kill.
    let output = Command::new(exe)
        .args(["--userland", PROBE_ROOT, "--cache-dir", CACHE_DIR])
        .arg("--data-dir")
        .arg(&data)
        .args(["--pid", "2001"])
        .arg(&kill)
        .args(["-s", "TERM", "2000"])
        .stdin(Stdio::null())
        .output()
        .expect("run /bin/kill worker");
    assert!(
        output.status.success(),
        "/bin/kill -s TERM 2000 failed: status={:?} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    // The holder receives SIGTERM through the broker on its host poll and
    // exits.
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut exited = false;
    while Instant::now() < deadline {
        if holder.try_wait().expect("wait holder").is_some() {
            exited = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if !exited {
        let _ = holder.kill();
    }
    let _ = holder.wait();
    if !exited {
        panic!("holder did not exit after cross-worker SIGTERM");
    }
    let _ = std::fs::remove_dir_all(&data);
}
