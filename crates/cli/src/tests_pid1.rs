use super::{IdentityOptions, ResolvedIdentity, parse_args_from};

fn parse(args: &[&str]) -> Result<super::Options, String> {
    parse_args_from(args.iter().map(|s| (*s).to_string()))
}

#[test]
fn identity_options_default_to_legacy_synthetic_process() {
    let options = parse(&["/bin/ls"]).expect("parse defaults");
    assert_eq!(
        options.identity,
        ResolvedIdentity {
            pid: 1000,
            ppid: 1,
            uid: None,
            gid: None,
            init_process: false,
        }
    );
    assert_eq!(options.positional, vec!["/bin/ls".to_string()]);
}

#[test]
fn identity_options_parse_numeric_overrides() {
    let options = parse(&[
        "--pid", "4321", "--ppid", "99", "--uid", "501", "--gid", "20", "/bin/true",
    ])
    .expect("parse overrides");
    assert_eq!(
        options.identity,
        ResolvedIdentity {
            pid: 4321,
            ppid: 99,
            uid: Some(501),
            gid: Some(20),
            init_process: false,
        }
    );
    assert_eq!(options.positional, vec!["/bin/true".to_string()]);
}

#[test]
fn init_flag_selects_pid1_root_process() {
    let options = parse(&["--init", "/sbin/launchd"]).expect("parse --init");
    assert_eq!(
        options.identity,
        ResolvedIdentity {
            pid: 1,
            ppid: 0,
            uid: Some(0),
            gid: Some(0),
            init_process: true,
        }
    );

    // Explicit init identity without the convenience flag also selects init.
    let explicit = parse(&[
        "--pid", "1", "--ppid", "0", "--uid", "0", "--gid", "0", "/sbin/launchd",
    ])
    .expect("parse explicit init");
    assert!(explicit.identity.init_process);
    assert_eq!(explicit.identity, options.identity);
}

#[test]
fn init_flag_defaults_can_be_overridden() {
    let options = parse(&["--init", "--pid", "2", "--ppid", "1", "/bin/test"])
        .expect("parse init override");
    assert_eq!(
        options.identity,
        ResolvedIdentity {
            pid: 2,
            ppid: 1,
            uid: Some(0),
            gid: Some(0),
            init_process: false,
        }
    );

    // --init with a non-root uid stays generic (not configure_init_process).
    let non_root = parse(&["--init", "--uid", "501", "/bin/test"]).expect("parse");
    assert_eq!(non_root.identity.uid, Some(501));
    assert_eq!(non_root.identity.gid, Some(0));
    assert!(!non_root.identity.init_process);
}

#[test]
fn invalid_identity_numbers_are_rejected() {
    assert!(parse(&["--pid", "0", "/bin/ls"]).is_err());
    assert!(parse(&["--pid", "-5", "/bin/ls"]).is_err());
    assert!(parse(&["--pid", "abc", "/bin/ls"]).is_err());
    assert!(parse(&["--ppid", "-1", "/bin/ls"]).is_err());
    assert!(parse(&["--uid", "-1", "/bin/ls"]).is_err());
    assert!(parse(&["--gid", "x", "/bin/ls"]).is_err());
    assert!(parse(&["--pid"]).is_err());
    assert!(parse(&["--uid"]).is_err());
}

#[test]
fn resolve_rejects_invalid_identity_directly() {
    let opts = IdentityOptions {
        pid: Some(0),
        ..IdentityOptions::default()
    };
    assert!(opts.resolve().is_err());
    let ok = IdentityOptions {
        init: true,
        ..IdentityOptions::default()
    }
    .resolve()
    .expect("valid init");
    assert!(ok.init_process);
    assert_eq!((ok.pid, ok.ppid, ok.uid, ok.gid), (1, 0, Some(0), Some(0)));
}
