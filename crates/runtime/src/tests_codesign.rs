//! Fixture parsing and plugin trust-overlay tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use macsandbox_fixture::{dlopen_loader, plugin_bundle, signed_plugin_bundle};
use macsandbox_kernel::Kernel;
use macsandbox_kernel::syscalls::ext_abi::CSR_ALLOW_UNRESTRICTED_FS;
use macsandbox_loader::MachO;
use macsandbox_loader::codesign::fallback_cdhash;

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
