//! Fixture parsing and plugin trust-overlay tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use macsandbox_fixture::{
    dlopen_loader, metal_plugin_bundle_layout, plugin_bundle, signed_plugin_bundle,
};
use macsandbox_iokit::iogpu::{METAL_PLUGIN_CLASS, METAL_PLUGIN_NAME};
use macsandbox_iokit::plist::{self, Value as PlistValue};
use macsandbox_kernel::Kernel;
use macsandbox_kernel::syscalls::ext_abi::CSR_ALLOW_UNRESTRICTED_FS;
use macsandbox_loader::MachO;
use macsandbox_loader::codesign::fallback_cdhash;
use macsandbox_vfs::abi::O_RDONLY;
use macsandbox_vfs::{Vfs, is_plugin_bundle_path};

use crate::codesign::apply_plugin_trust;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn temp_root(tag: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "macsandbox-codesign-{}-{}-{tag}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("create temp root");
    root
}

fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    fs::write(path, bytes).expect("write fixture");
}

fn read_guest_file(vfs: &mut Vfs, path: &str) -> Vec<u8> {
    let fd = vfs.open(path, O_RDONLY).expect("open guest file");
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = vfs.read(fd, &mut buf).expect("read guest file");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    vfs.close(fd).expect("close guest file");
    out
}

#[test]
fn plugin_and_loader_fixtures_parse_with_chained_fixups_and_signatures() {
    let bundle = signed_plugin_bundle("plugin_answer", true, "com.macsandbox.plugin")
        .expect("signed bundle fixture");
    let macho = MachO::parse(bundle).expect("parse signed bundle");
    assert_eq!(macho.filetype, 8);
    assert!(macho.is_arm64e());
    assert_eq!(
        macho.dylibs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
        vec!["/usr/lib/libSystem.B.dylib"]
    );
    let fixups = macho.fixups.as_ref().expect("chained fixups");
    assert_eq!(fixups.imports.len(), 1);
    assert_eq!(fixups.imports[0].name, "_getpid");
    assert_eq!(fixups.imports[0].lib_ordinal, 1);
    let info = macho.code_signature_info().expect("embedded signature");
    assert_eq!(info.identifier.as_deref(), Some("com.macsandbox.plugin"));
    assert_eq!(info.cdhash_type, 2);
    assert!(info.flags & 0x2 != 0, "ad-hoc flag set");
    assert!(!macho.code_signature_bytes().is_empty());

    let unsigned = plugin_bundle("plugin_answer", false).expect("bundle fixture");
    let macho = MachO::parse(unsigned).expect("parse unsigned bundle");
    assert_eq!(macho.filetype, 8);
    assert!(!macho.is_arm64e());
    assert!(macho.fixups.is_some());
    assert!(macho.code_signature_info().is_none());

    for arm64e in [false, true] {
        let loader = dlopen_loader(arm64e).expect("loader fixture");
        let macho = MachO::parse(loader).expect("parse loader");
        assert_eq!(macho.filetype, 2);
        assert_eq!(macho.is_arm64e(), arm64e);
        assert_ne!(macho.entry, 0);
        assert_eq!(
            macho.dylibs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            vec!["/usr/lib/libSystem.B.dylib"]
        );
        let fixups = macho.fixups.expect("loader chained fixups");
        assert_eq!(
            fixups.imports.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            vec!["_dlopen", "_dlsym"]
        );
    }
}

#[test]
fn apply_plugin_trust_scans_only_data_plugin_roots() {
    let root = temp_root("trust");
    let signed = signed_plugin_bundle("plugin_answer", true, "com.macsandbox.plugin")
        .expect("signed bundle");
    let signed_cdhash = MachO::parse(signed.clone())
        .expect("parse signed")
        .code_signature_info()
        .expect("signature")
        .cdhash;
    let unsigned = plugin_bundle("plugin_answer", false).expect("unsigned bundle");
    let unsigned_macho = MachO::parse(unsigned.clone()).expect("parse unsigned");
    let unsigned_cdhash = fallback_cdhash(&unsigned_macho.data);

    write_file(
        &root,
        "Library/GPUBundles/Test.bundle/Contents/MacOS/Test",
        &signed,
    );
    write_file(
        &root,
        "Library/GPUBundles/Test.bundle/Contents/Info.plist",
        b"<plist/>",
    );
    write_file(
        &root,
        "System/Library/Extensions/Other.bundle/Contents/MacOS/Other",
        &unsigned,
    );
    // Files outside the two plugin roots must not be trusted.
    write_file(
        &root,
        "System/Library/Frameworks/Ignore.framework/Ignore",
        &signed,
    );
    write_file(&root, "private/tmp/Ignore", &unsigned);

    let mut kernel = Kernel::new();
    let report = apply_plugin_trust(&mut kernel, Some(&root));
    assert_eq!(report.files, 2);
    assert_eq!(report.trusted_cdhashes, 2);
    assert!(kernel.plugin_trust_active());
    assert_eq!(kernel.trusted_plugin_cdhash_count(), 2);
    assert!(kernel.plugin_cdhash_trusted(&signed_cdhash));
    assert!(kernel.plugin_cdhash_trusted(&unsigned_cdhash));
    assert!(kernel.csr_check_mask(CSR_ALLOW_UNRESTRICTED_FS));
    assert_eq!(kernel.csr_active_config(), CSR_ALLOW_UNRESTRICTED_FS);

    // Without a Data root (or with an empty/missing plugin dir), the default
    // trust cache and SIP-enabled state stay untouched.
    let mut plain = Kernel::new();
    let report = apply_plugin_trust(&mut plain, None);
    assert!(report.is_empty());
    assert!(!plain.plugin_trust_active());
    assert_eq!(plain.csr_active_config(), 0);
    assert!(!plain.csr_check_mask(CSR_ALLOW_UNRESTRICTED_FS));

    // The trusted set is strictly the Data plugin roots, not arbitrary
    // matching CDHashes from the base tree; a fresh kernel does not inherit it.
    let fresh = Kernel::new();
    assert!(!fresh.plugin_cdhash_trusted(&signed_cdhash));
    assert!(!fresh.plugin_cdhash_trusted(&unsigned_cdhash));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn metal_plugin_bundle_resolves_from_data_root_and_registers_trust() {
    // The synthetic accelerator advertises MetalPluginName/MetalPluginClassName
    // (`MacSandboxMetal`/`MacSandboxMTLDevice`). Build the matching clean-room
    // bundle layout and verify both available discovery surfaces: VFS Data-root
    // path resolution + Mach-O parsing, and apply_plugin_trust's CDHash overlay.
    //
    // The sandbox has no Objective-C Metal plug-in loader yet. A real plug-in
    // still needs an arm64e Objective-C NSPrincipalClass implementing Metal's
    // MTLDevice/IOAccelerator SPI (`__objc_classlist` metadata, signed
    // entitlements, linked Metal/Foundation/IOKit frameworks, and the full
    // device contract); this fixture is a neutral C-symbol MH_BUNDLE only.
    let layout = metal_plugin_bundle_layout().expect("metal bundle layout");
    assert_eq!(
        layout.bundle_rel_dir,
        format!("Library/GPUBundles/{METAL_PLUGIN_NAME}.bundle")
    );
    assert_eq!(
        layout.executable_rel,
        format!("Library/GPUBundles/{METAL_PLUGIN_NAME}.bundle/Contents/MacOS/{METAL_PLUGIN_NAME}")
    );
    assert_eq!(
        layout.info_plist_rel,
        format!("Library/GPUBundles/{METAL_PLUGIN_NAME}.bundle/Contents/Info.plist")
    );
    let plist = plist::parse(layout.info_plist.as_bytes()).expect("parse Info.plist");
    let dict = plist.as_dict().expect("Info.plist dictionary");
    assert_eq!(
        dict.get("CFBundleExecutable").and_then(PlistValue::as_str),
        Some(METAL_PLUGIN_NAME)
    );
    assert_eq!(
        dict.get("CFBundleIdentifier").and_then(PlistValue::as_str),
        Some("org.macsandbox.plugin.MacSandboxMetal")
    );
    assert_eq!(
        dict.get("NSPrincipalClass").and_then(PlistValue::as_str),
        Some(METAL_PLUGIN_CLASS)
    );

    let root = temp_root("metal");
    let base = root.join("base");
    let data = root.join("data");
    fs::create_dir_all(&base).expect("create base root");
    fs::create_dir_all(&data).expect("create data root");
    layout
        .write_to_data_root(&data)
        .expect("write metal bundle layout to data root");
    assert!(data.join(&layout.executable_rel).is_file());
    assert!(data.join(&layout.info_plist_rel).is_file());
    assert!(!base.join("Library/GPUBundles").exists());

    let guest_executable = layout.guest_executable_path();
    let guest_plist = layout.guest_info_plist_path();
    assert_eq!(
        guest_executable,
        "/Library/GPUBundles/MacSandboxMetal.bundle/Contents/MacOS/MacSandboxMetal"
    );
    assert_eq!(
        guest_plist,
        "/Library/GPUBundles/MacSandboxMetal.bundle/Contents/Info.plist"
    );
    let mut vfs = Vfs::new_with_data(base, data.clone());
    let executable_bytes = read_guest_file(&mut vfs, &guest_executable);
    assert_eq!(executable_bytes, layout.executable);
    assert_eq!(
        read_guest_file(&mut vfs, &guest_plist),
        layout.info_plist.as_bytes()
    );
    assert_eq!(
        read_guest_file(
            &mut vfs,
            &format!("/System/Volumes/Data{guest_executable}")
        ),
        layout.executable
    );
    let stat = vfs
        .stat_with_path(&guest_executable, true)
        .expect("stat bundle executable through VFS");
    assert!(is_plugin_bundle_path(&stat.guest_path));
    assert!(vfs.guest_path_on_data_volume(&stat.guest_path));
    assert!(vfs.guest_path_writable(&stat.guest_path));

    let macho = MachO::parse(executable_bytes).expect("parse bundle executable");
    assert_eq!(macho.filetype, 8);
    assert!(macho.is_arm64e());
    let signature = macho.code_signature_info().expect("embedded signature");
    assert_eq!(
        signature.identifier.as_deref(),
        Some("org.macsandbox.plugin.MacSandboxMetal")
    );

    let mut kernel = Kernel::new();
    let report = apply_plugin_trust(&mut kernel, Some(&data));
    assert_eq!(report.files, 1, "Info.plist must not count as a Mach-O");
    assert_eq!(report.trusted_cdhashes, 1);
    assert!(kernel.plugin_trust_active());
    assert!(kernel.plugin_cdhash_trusted(&signature.cdhash));
    assert!(kernel.csr_check_mask(CSR_ALLOW_UNRESTRICTED_FS));

    let _ = fs::remove_dir_all(&root);
}
