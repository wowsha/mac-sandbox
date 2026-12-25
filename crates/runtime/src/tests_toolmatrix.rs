//! Runtime tool-compatibility tests: `#!` script interpreter resolution.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::exec::{resolve_exec_launch, resolve_shebang};

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-runtime-toolmatrix-{}-{}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        Self { root }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn resolve_shebang_builds_interpreter_argv_and_ignores_binaries() {
    let fx = Fixture::new();
    std::fs::write(fx.root.join("plain.sh"), b"#!/bin/sh -e\nprintf 'hi\\n'\n").unwrap();
    std::fs::write(fx.root.join("bin"), b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01").unwrap();

    let argv = vec!["/plain.sh".to_string(), "arg1".to_string()];
    let (interp, out) = resolve_shebang(&fx.root, "/plain.sh", &argv).expect("shebang");
    assert_eq!(interp, "/bin/sh");
    assert_eq!(out, vec!["/bin/sh", "-e", "/plain.sh", "arg1"]);

    assert!(resolve_shebang(&fx.root, "/bin", &[]).is_none());
    let (path, argv) = resolve_exec_launch(&fx.root, "/bin", &argv);
    assert_eq!(path, "/bin");
    assert_eq!(argv, vec!["/plain.sh", "arg1"]);

    // A script without arguments still receives the script path.
    let (interp, out) = resolve_shebang(&fx.root, "/plain.sh", &[]).expect("shebang");
    assert_eq!(interp, "/bin/sh");
    assert_eq!(out, vec!["/bin/sh", "-e", "/plain.sh"]);
}
