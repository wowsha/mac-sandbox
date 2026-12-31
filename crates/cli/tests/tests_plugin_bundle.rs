//! End-to-end real-dyld smoke: load a clean-room arm64/arm64e MH_BUNDLE from
//! the writable Data plugin roots through unmodified guest dyld.
//!
//! Skipped when the macOS 27.3 probe userland and dyld cache are absent.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use macsandbox_fixture::{
    dlopen_loader, metal_plugin_bundle_layout, metal_plugin_loader, signed_plugin_bundle,
    signed_plugin_dylib,
};

const PROBE_ROOT: &str = r"D:\macos\storage\work\launchd-probe\root";
const CACHE_DIR: &str =
    r"D:\macos\storage\system\macos-27.3-26C62\systemos-dyld\System\Library\dyld";

fn probe_available() -> bool {
    Path::new(PROBE_ROOT).join("usr/bin/true").is_file() && Path::new(CACHE_DIR).is_dir()
}

fn temp_root(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "macsandbox-plugin-bundle-{}-{id}-{tag}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("create temp root");
    root
}

fn run_guest(loader: &Path, data: &Path, bundle: &str) -> std::process::Output {
    let exe = env!("CARGO_BIN_EXE_macsandbox-run");
    let mut child = Command::new(exe)
        .args(["--userland", PROBE_ROOT, "--cache-dir", CACHE_DIR])
        .arg("--data-dir")
        .arg(data)
        .arg(loader)
        .arg(bundle)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn macsandbox-run");
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if child.try_wait().expect("poll guest").is_some() {
            return child.wait_with_output().expect("guest output");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("plugin bundle guest timed out");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn guest_dyld_loads_arm64e_signed_bundle_from_library_gpubundles() {
    if !probe_available() {
        eprintln!("skipping: probe userland/dyld cache not available");
        return;
    }
    let root = temp_root("arm64e-lib");
    let data = root.join("data");
    let loader = root.join("dlopen_loader");
    let bundle_rel = "Library/GPUBundles/MacSandboxTest.bundle/Contents/MacOS/MacSandboxTest";
    let bundle_host = data.join(bundle_rel);
    fs::create_dir_all(bundle_host.parent().expect("bundle parent")).expect("bundle dirs");
    fs::write(
        &bundle_host,
        signed_plugin_bundle("plugin_answer", true, "com.macsandbox.test.plugin")
            .expect("signed bundle fixture"),
    )
    .expect("write bundle");
    fs::write(
        data.join("Library/GPUBundles/MacSandboxTest.bundle/Contents/Info.plist"),
        b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict/></plist>",
    )
    .expect("write Info.plist");
    fs::write(&loader, dlopen_loader(true).expect("loader fixture")).expect("write loader");

    let out = run_guest(
        &loader,
        &data,
        "/Library/GPUBundles/MacSandboxTest.bundle/Contents/MacOS/MacSandboxTest",
    );
    assert!(
        out.status.success(),
        "dlopen of signed arm64e bundle failed (status {:?}):\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );

    // The same plugin trust root can also dlopen a nested MH_DYLIB (as a
    // Metal framework dependency inside the bundle would be).
    let dylib_rel = "Library/GPUBundles/MacSandboxTest.bundle/Contents/Frameworks/libMacSandboxTest.dylib";
    let dylib_host = data.join(dylib_rel);
    fs::create_dir_all(dylib_host.parent().expect("framework parent")).expect("framework dirs");
    fs::write(
        &dylib_host,
        signed_plugin_dylib("plugin_answer", true, "com.macsandbox.test.dylib")
            .expect("signed dylib fixture"),
    )
    .expect("write dylib");
    let out = run_guest(
        &loader,
        &data,
        "/Library/GPUBundles/MacSandboxTest.bundle/Contents/Frameworks/libMacSandboxTest.dylib",
    );
    assert!(
        out.status.success(),
        "dlopen of signed arm64e dylib failed (status {:?}):\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn guest_dyld_loads_metal_plugin_bundle_class() {
    if !probe_available() {
        eprintln!("skipping: probe userland/dyld cache not available");
        return;
    }
    let root = temp_root("metal-class");
    let data = root.join("data");
    let layout = metal_plugin_bundle_layout().expect("metal bundle layout");
    layout
        .write_to_data_root(&data)
        .expect("write metal bundle to data root");
    let loader = root.join("metal_plugin_loader");
    fs::write(&loader, metal_plugin_loader().expect("metal loader fixture")).expect("write loader");

    let out = run_guest(&loader, &data, &layout.guest_executable_path());
    assert!(
        out.status.success(),
        "metal plugin class probe failed (status {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn guest_dyld_loads_arm64_bundle_from_system_library_extensions() {
    if !probe_available() {
        eprintln!("skipping: probe userland/dyld cache not available");
        return;
    }
    let root = temp_root("arm64-ext");
    let data = root.join("data");
    let loader = root.join("dlopen_loader");
    let bundle_rel =
        "System/Library/Extensions/MacSandboxTest.bundle/Contents/MacOS/MacSandboxTest";
    let bundle_host = data.join(bundle_rel);
    fs::create_dir_all(bundle_host.parent().expect("bundle parent")).expect("bundle dirs");
    fs::write(
        &bundle_host,
        signed_plugin_bundle("plugin_answer", false, "com.macsandbox.test.ext")
            .expect("signed arm64 bundle fixture"),
    )
    .expect("write bundle");
    fs::write(&loader, dlopen_loader(false).expect("loader fixture")).expect("write loader");

    let out = run_guest(
        &loader,
        &data,
        "/System/Library/Extensions/MacSandboxTest.bundle/Contents/MacOS/MacSandboxTest",
    );
    assert!(
        out.status.success(),
        "dlopen of signed arm64 bundle failed (status {:?}):\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&root);
}
