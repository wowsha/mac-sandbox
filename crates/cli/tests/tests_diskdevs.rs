//! Real-userland disk/mount smokes.
//!
//! Runs the probe userland's `/bin/df -h` against the synthetic disk/mount
//! layer.  When the probe root contains a real `/sbin/mount` binary (rather
//! than the tiny synthetic bootstrap stub) it also verifies the `mount`
//! listing.  Tests skip cleanly when the probe tree is not available.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const PROBE_ROOT: &str = r"D:\macos\storage\work\launchd-probe\root";
const CACHE_DIR: &str =
    r"D:\macos\storage\system\macos-27.3-26C62\systemos-dyld\System\Library\dyld";

fn probe_available() -> bool {
    Path::new(PROBE_ROOT).join("bin/df").is_file() && Path::new(CACHE_DIR).is_dir()
}

fn run_guest(main: &Path, args: &[&str]) -> std::process::Output {
    let exe = env!("CARGO_BIN_EXE_macsandbox-run");
    let mut child = Command::new(exe)
        .args(["--userland", PROBE_ROOT, "--cache-dir", CACHE_DIR])
        .arg(main)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn macsandbox-run");
    let deadline = Instant::now() + Duration::from_secs(150);
    loop {
        if child.try_wait().expect("poll guest").is_some() {
            return child.wait_with_output().expect("guest output");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("guest timed out: {}", main.display());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn real_df_and_mount_report_synthetic_disks() {
    if !probe_available() {
        eprintln!("skipping: probe userland/dyld cache not available");
        return;
    }

    let df = Path::new(PROBE_ROOT).join("bin/df");
    let out = run_guest(&df, &["-h"]);
    assert!(
        out.status.success(),
        "df -h failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("/dev/disk3s1s1"), "df output: {text}");
    assert!(text.contains("devfs"), "df output: {text}");
    assert!(text.contains("/dev"), "df output: {text}");

    // The shared probe root may carry a tiny synthetic mount bootstrap stub
    // instead of the real mount(8).  Only run the listing smoke when a real
    // Mach-O mount binary is present.
    let mount = Path::new(PROBE_ROOT).join("sbin/mount");
    let is_real_mount = std::fs::metadata(&mount)
        .map(|m| m.len() > 16 * 1024)
        .unwrap_or(false);
    if !is_real_mount {
        eprintln!("skipping mount listing: probe root has no real /sbin/mount");
        return;
    }
    let out = run_guest(&mount, &[]);
    assert!(
        out.status.success(),
        "mount failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("/dev/disk3s1s1 on /"), "mount output: {text}");
    assert!(text.contains("devfs on /dev"), "mount output: {text}");
}
