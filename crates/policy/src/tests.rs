//! Unit tests for sandbox policy defaults, TOML tolerance, shared-folder
//! validation, guest share path resolution and the denial log.

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Creates a scratch directory under the workspace `target` folder. This is
/// normally outside the user's profile/AppData, so the path passes the
/// high-risk folder rules even when `std::env::temp_dir()` would not.
struct Scratch {
    dir: PathBuf,
}

impl Scratch {
    fn new() -> Self {
        let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join("test-tmp");
        fs::create_dir_all(&base).expect("create scratch base");
        let base = fs::canonicalize(&base).unwrap_or(base);
        let dir = base.join(format!("policy-{}-{}", std::process::id(), id));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create scratch dir");
        Self { dir }
    }

    fn join(&self, rel: &str) -> PathBuf {
        let p = self.dir.join(rel);
        fs::create_dir_all(&p).expect("create subdir");
        p
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn policy_with(share: &SharedFolder) -> Policy {
    let mut policy = Policy::standard();
    policy.shared_folders.push(share.clone());
    policy
}

fn assert_high_risk(res: Result<SharedFolder, PolicyError>, needle: &str) {
    match res {
        Err(PolicyError::HighRisk { reason, .. }) => {
            assert!(
                reason.contains(needle),
                "reason {reason:?} lacks {needle:?}"
            );
        }
        other => panic!("expected HighRisk containing {needle:?}, got {other:?}"),
    }
}

#[test]
fn standard_defaults_and_deny_all() {
    let policy = Policy::standard();
    assert_eq!(policy, Policy::default());
    assert_eq!(policy, SandboxRules::standard());
    assert!(policy.network);
    assert!(!policy.clipboard);
    assert!(policy.shared_folders.is_empty());
    assert!(!policy.host_file_import);
    assert!(policy.audio_out);
    assert!(!policy.audio_in);
    assert!(!policy.usb);
    assert!(!policy.camera);
    assert!(policy.notifications);
    assert!(policy.gpu);

    for (cap, expected) in [
        (Capability::Network, true),
        (Capability::Clipboard, false),
        (Capability::SharedFolders, false),
        (Capability::HostFileImport, false),
        (Capability::AudioOut, true),
        (Capability::AudioIn, false),
        (Capability::Usb, false),
        (Capability::Camera, false),
        (Capability::Notifications, true),
        (Capability::Gpu, true),
    ] {
        assert_eq!(policy.allow(cap), expected, "{cap}");
        assert_eq!(policy.check(cap).is_ok(), expected, "{cap}");
    }
    assert!(policy.check_network().is_ok());

    let denied = Policy::deny_all();
    for cap in Capability::ALL {
        assert!(!denied.allow(cap), "{cap} must be denied by deny_all");
        let err = denied.check(cap).unwrap_err();
        assert_eq!(err.capability, cap);
        assert!(err.to_string().contains(cap.label()));
    }
    assert!(denied.check_network().is_err());

    // SharedFolders follows the list instead of a separate switch.
    let mut toggled = Policy::deny_all();
    assert!(!toggled.set(Capability::SharedFolders, true));
    assert!(!toggled.allow(Capability::SharedFolders));
    assert!(toggled.set(Capability::Network, true));
    assert!(toggled.allow(Capability::Network));
}

#[test]
fn toml_loading_is_tolerant_and_roundtrips() {
    // Empty text and missing keys use the standard defaults; unknown keys are
    // ignored so newer configs still load in older builds.
    let empty: Policy = Policy::from_toml_str("").expect("empty toml");
    assert_eq!(empty, Policy::standard());

    let partial: Policy =
        Policy::from_toml_str("network = false\nclipboard = true\nfuture_option = 42\n")
            .expect("partial toml");
    assert!(!partial.network);
    assert!(partial.clipboard);
    assert!(partial.audio_out);
    assert!(partial.shared_folders.is_empty());

    let mut policy = Policy::standard();
    policy.network = false;
    policy.usb = true;

    let scratch = Scratch::new();
    let docs = scratch.join("docs");
    policy.add_shared_folder(&docs, "docs").expect("add docs");
    policy.shared_folders[0].read_only = false;
    let text = policy.to_toml_string().expect("serialize");
    assert!(text.contains("network = false"), "{text}");
    assert!(text.contains("[[shared_folders]]"), "{text}");
    let back: Policy = Policy::from_toml_str(&text).expect("parse roundtrip");
    assert_eq!(back, policy);

    // read_only defaults to true when omitted in a hand-written entry.
    let text = format!(
        "[[shared_folders]]\nhost_path = {}\nname = \"manual\"\n",
        toml::Value::String(docs.display().to_string())
    );
    let parsed: Policy = Policy::from_toml_str(&text).expect("parse without read_only");
    assert_eq!(parsed.shared_folders.len(), 1);
    assert!(parsed.shared_folders[0].read_only);
}

#[test]
fn launcher_config_sandbox_section_is_extracted() {
    // Old config without [sandbox] -> standard policy, data_root preserved.
    let old = "schema_version = 1\nsetup_completed = true\ndata_root = 'D:\\\\macos\\\\storage'\n[sizes]\nx = 1\n";
    let (policy, root) = Policy::from_app_config_toml(old).expect("old launcher config");
    assert_eq!(policy, Policy::standard());
    assert_eq!(root, Some(PathBuf::from(r"D:\macos\storage")));

    let scratch = Scratch::new();
    let docs = scratch.join("docs");
    let text = format!(
        "schema_version = 1\ndata_root = {}\n[sandbox]\nnetwork = false\nclipboard = true\nfuture = true\n[[sandbox.shared_folders]]\nhost_path = {}\nname = \"docs\"\n",
        toml::Value::String(scratch.dir.display().to_string()),
        toml::Value::String(docs.display().to_string()),
    );
    let (policy, root) = Policy::from_app_config_toml(&text).expect("launcher config");
    assert!(!policy.network);
    assert!(policy.clipboard);
    assert_eq!(policy.shared_folders.len(), 1);
    assert_eq!(policy.shared_folders[0].name, "docs");
    assert_eq!(root, Some(scratch.dir.clone()));
    // Unknown keys at the top level are ignored too.
    let (policy, _) =
        Policy::from_app_config_toml("unknown_top = [1, 2, 3]\n").expect("unknown keys");
    assert_eq!(policy, Policy::standard());
}

#[test]
fn denial_log_records_bounded_entries() {
    let mut log = DenialLog::new(2);
    assert!(log.is_empty());
    assert!(log.format_report().is_empty());

    let policy = Policy::deny_all();
    let err = policy.check_network().unwrap_err();
    assert_eq!(log.record_denial(&err), 1);
    assert_eq!(log.record(None, "guest path outside shares"), 2);
    assert_eq!(log.record(Some(Capability::Camera), "camera stream"), 3);

    assert_eq!(log.len(), 2);
    assert_eq!(log.total_recorded(), 3);
    let reasons: Vec<&str> = log.entries().map(|d| d.reason.as_str()).collect();
    assert_eq!(reasons, ["camera stream", "guest path outside shares"]);
    assert_eq!(log.last().map(|d| d.seq), Some(3));
    let report = log.format_report();
    assert!(report.contains("#2 guest path outside shares"), "{report}");
    assert!(report.contains("#3 Camera: camera stream"), "{report}");
    assert!(!report.contains("#1"), "{report}");
    log.clear();
    assert!(log.is_empty());
}

#[test]
fn share_names_are_validated() {
    for good in ["docs", "A", "Share-1_2.3", &"a".repeat(48)] {
        assert!(
            validate_share_name(good).is_ok(),
            "{good:?} should be valid"
        );
    }
    for bad in [
        "",
        " ",
        ".",
        "..",
        "a/b",
        "a\\b",
        "a:b",
        "a\nb",
        "a\tb",
        ".hidden",
        "-dash",
        "_under",
        "with space",
        "trail.",
        "caf\u{e9}",
        &"a".repeat(49),
    ] {
        match validate_share_name(bad) {
            Err(PolicyError::InvalidName { .. }) => {}
            other => panic!("{bad:?} should be rejected, got {other:?}"),
        }
    }
}

#[test]
fn host_target_validation_rejects_unsafe_paths() {
    let scratch = Scratch::new();
    let docs = scratch.join("docs");

    // Relative, missing and non-directory paths.
    assert!(matches!(
        SharedFolder::new(Path::new("relative/docs"), "docs"),
        Err(PolicyError::NotAbsolute(_))
    ));
    assert!(matches!(
        SharedFolder::new(&scratch.dir.join("missing"), "missing"),
        Err(PolicyError::NotFound(_)) | Err(PolicyError::HighRisk { .. })
    ));
    let file = scratch.dir.join("file.txt");
    fs::write(&file, b"x").expect("write file");
    assert!(matches!(
        SharedFolder::new(&file, "file"),
        Err(PolicyError::NotADirectory(_)) | Err(PolicyError::HighRisk { .. })
    ));

    // Valid folder: canonicalized copy keeps read_only true.
    let valid = SharedFolder::new(&docs, "docs").expect("valid share");
    assert_eq!(valid.name, "docs");
    assert!(valid.read_only);
    assert_eq!(valid.guest_path(), "/Volumes/Shared/docs");
    assert!(valid.host_path.is_absolute());

    // Our own extra denied roots (the macsandbox data root) cannot be shared,
    // nor anything inside them, nor a parent that contains them.
    let blocked = scratch.join("storage");
    let inside = scratch.join("storage/system");
    let res = SharedFolder {
        host_path: blocked.clone(),
        name: "storage".into(),
        read_only: true,
    }
    .validated_with(std::slice::from_ref(&blocked));
    assert_high_risk(res, "data folders");
    let res = SharedFolder {
        host_path: inside.clone(),
        name: "system".into(),
        read_only: true,
    }
    .validated_with(std::slice::from_ref(&blocked));
    assert_high_risk(res, "data folders");
    // Ancestor of the data root (the scratch dir contains `storage`).
    let res = SharedFolder {
        host_path: docs.clone(),
        name: "parent".into(),
        read_only: true,
    }
    .validated_with(std::slice::from_ref(&blocked));
    // docs and storage are siblings, so docs is allowed; use a true parent.
    assert!(res.is_ok());
    let res = SharedFolder {
        host_path: scratch.dir.clone(),
        name: "root".into(),
        read_only: true,
    }
    .validated_with(std::slice::from_ref(&blocked));
    assert_high_risk(res, "data folders");
}

#[cfg(windows)]
#[test]
fn windows_high_risk_targets_are_rejected() {
    let res = SharedFolder::new(Path::new(r"C:\"), "drive");
    assert_high_risk(res, "root");

    if Path::new(r"C:\Windows").is_dir() {
        let res = SharedFolder::new(Path::new(r"C:\Windows"), "win");
        assert_high_risk(res, "Windows");
        let res = SharedFolder::new(Path::new(r"C:\Windows\System32"), "sys");
        assert_high_risk(res, "Windows");
    }
    if let Some(home) = std::env::var_os("USERPROFILE").map(PathBuf::from)
        && home.is_dir()
    {
        let res = SharedFolder::new(&home, "home");
        assert_high_risk(res, "home");
        if let Some(parent) = home.parent() {
            let res = SharedFolder::new(parent, "users");
            assert_high_risk(res, "user");
        }
        for sensitive in ["AppData", ".ssh"] {
            let p = home.join(sensitive);
            if p.is_dir() {
                let res = SharedFolder::new(&p, "secret");
                assert_high_risk(res, "protected");
            }
        }
    }
}

#[cfg(not(windows))]
#[test]
fn unix_high_risk_targets_are_rejected() {
    let res = SharedFolder::new(Path::new("/"), "root");
    assert_high_risk(res, "root");
    let res = SharedFolder::new(Path::new("/etc"), "etc");
    assert_high_risk(res, "protected");
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
        && home.is_dir()
    {
        let res = SharedFolder::new(&home, "home");
        assert_high_risk(res, "home");
    }
}

#[test]
fn duplicate_names_and_overlapping_folders_are_rejected() {
    let scratch = Scratch::new();
    let a = scratch.join("a");
    let b = scratch.join("b");
    let nested = scratch.join("a/nested");

    let mut policy = Policy::standard();
    policy.add_shared_folder(&a, "first").expect("add first");
    // Same name (also case-insensitive) on a separate directory.
    assert_eq!(
        policy.add_shared_folder(&b, "FIRST").unwrap_err(),
        PolicyError::DuplicateName("FIRST".into())
    );
    // Nested host directory overlaps.
    match policy.add_shared_folder(&nested, "nested").unwrap_err() {
        PolicyError::Overlap { first, second } => {
            assert_eq!(first, "first");
            assert_eq!(second, "nested");
        }
        other => panic!("expected overlap, got {other:?}"),
    }
    // Same host directory under another name overlaps.
    assert!(matches!(
        policy.add_shared_folder(&a, "other").unwrap_err(),
        PolicyError::Overlap { .. }
    ));
    assert_eq!(policy.shared_folders.len(), 1);

    // Full validation reports the same problem for hand-edited configs.
    let mut bad = policy.clone();
    bad.shared_folders.push(SharedFolder {
        host_path: nested,
        name: "nested".into(),
        read_only: true,
    });
    assert!(matches!(bad.validate(), Err(PolicyError::Overlap { .. })));
}

#[test]
fn auto_names_are_sanitized_and_unique() {
    let scratch = Scratch::new();
    let first = scratch.join("My Docs!");
    let second = scratch.join("nested/My Docs!");
    let third = scratch.join("plain");

    let mut policy = Policy::standard();
    let name = policy.add_shared_folder_auto(&first).expect("auto 1");
    assert_eq!(name, "My-Docs");
    let name = policy.add_shared_folder_auto(&second).expect("auto 2");
    assert_eq!(name, "My-Docs-2");
    let name = policy.add_shared_folder_auto(&third).expect("auto 3");
    assert_eq!(name, "plain");
    assert!(policy.validate().is_ok());
    assert_eq!(policy.shared_folders.len(), 3);
    assert!(policy.remove_shared_folder("My-Docs-2"));
    assert!(!policy.remove_shared_folder("My-Docs-2"));
}

#[test]
fn retain_valid_drops_bad_entries_and_reports_them() {
    let scratch = Scratch::new();
    let docs = scratch.join("docs");
    let secret = scratch.join("storage").join("cache");
    let mut policy = Policy::standard();
    policy.shared_folders = vec![
        SharedFolder {
            host_path: docs,
            name: "docs".into(),
            read_only: true,
        },
        SharedFolder {
            host_path: secret.clone(),
            name: "cache".into(),
            read_only: true,
        },
        SharedFolder {
            host_path: secret,
            name: "../bad".into(),
            read_only: true,
        },
    ];
    let dropped = policy.retain_valid(&[scratch.join("storage")]);
    assert_eq!(policy.shared_folders.len(), 1);
    assert_eq!(policy.shared_folders[0].name, "docs");
    assert_eq!(dropped.len(), 2, "{dropped:?}");
    assert!(dropped.iter().any(|d| d.contains("cache")), "{dropped:?}");
    assert!(
        dropped
            .iter()
            .any(|d| d.contains("invalid shared folder name")),
        "{dropped:?}"
    );
    assert!(policy.validate_with(&[scratch.join("storage")]).is_ok());
}

#[test]
fn guest_share_paths_resolve_without_escaping() {
    let scratch = Scratch::new();
    let docs = scratch.join("docs");
    fs::create_dir_all(docs.join("sub")).expect("nested dir");
    fs::write(docs.join("readme.txt"), b"hello").expect("write file");
    let outside = scratch.dir.join("outside.txt");
    fs::write(&outside, b"secret").expect("write outside");
    let folder = SharedFolder::new(&docs, "docs").expect("share");
    let policy = policy_with(&folder);

    let (found, rel) = policy
        .resolve_guest_share("/Volumes/Shared/docs")
        .expect("share root");
    assert_eq!(found.name, "docs");
    assert_eq!(rel, "");
    let (_, rel) = policy
        .resolve_guest_share("/Volumes/Shared/docs/readme.txt")
        .expect("file");
    assert_eq!(rel, "readme.txt");
    let (_, rel) = policy
        .resolve_guest_share("/Volumes/Shared/docs/sub//./dir/")
        .expect("nested");
    assert_eq!(rel, "sub/dir");
    // Share root itself and unknown/outside paths are not shares.
    for bad in [
        "/",
        "/Volumes",
        "/Volumes/Shared",
        "/Volumes/Shared/",
        "/Volumes/Shared/other",
        "/Volumes/Shared/docsx/readme.txt",
        "/etc/passwd",
        "/Volumes/Shared/docs/../outside.txt",
        "/Volumes/Shared/docs/sub/../../outside.txt",
        "/Volumes/Shared/docs/..",
        r"/Volumes/Shared/docs\..\outside.txt",
        "/Volumes/Shared/docs/readme.txt:stream",
        "/Volumes/Shared/docs/bad\name",
        "/Volumes/Shared/docs/line\nbreak",
        "/Volumes/Shared/docs/\0",
        "relative/docs/file",
    ] {
        assert!(
            policy.resolve_guest_share(bad).is_none(),
            "{bad:?} must not resolve"
        );
    }

    assert!(policy.host_path_allowed(&docs.join("readme.txt")));
    assert!(policy.host_path_allowed(&docs.join("sub")));
    assert!(!policy.host_path_allowed(&outside));
    assert!(!policy.host_path_allowed(&scratch.dir));
    assert!(!policy.host_path_allowed(&docs.join("does-not-exist")));

    // A policy with no configured shares resolves nothing and allows no host
    // path at all.
    let empty = Policy::standard();
    assert!(
        empty
            .resolve_guest_share("/Volumes/Shared/docs/readme.txt")
            .is_none()
    );
    assert!(!empty.host_path_allowed(&docs.join("readme.txt")));
}
