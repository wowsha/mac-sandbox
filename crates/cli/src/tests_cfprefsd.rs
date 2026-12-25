//! CLI environment tests for the opt-in synthetic `cfprefsd` mode.

use super::{default_guest_env, parse_args_from};

fn parse(args: &[&str]) -> Result<super::Options, String> {
    parse_args_from(args.iter().map(|s| (*s).to_string()))
}

#[test]
fn cfprefsd_flag_is_opt_in() {
    let default = parse(&["/bin/ls"]).expect("parse default");
    assert!(!default.cfprefsd);

    let enabled = parse(&["--cfprefsd", "/bin/ls"]).expect("parse --cfprefsd");
    assert!(enabled.cfprefsd);
    assert_eq!(enabled.positional, vec!["/bin/ls".to_string()]);
}

#[test]
fn default_env_keeps_direct_file_fallback_unless_opt_in() {
    let default = parse(&["/bin/ls"]).expect("parse default");
    let env = default_guest_env(&default.identity, default.cfprefsd);
    assert!(env.iter().any(|entry| entry == "CFPREFERENCES_AVOID_DAEMON=1"));
    assert!(env.iter().any(|entry| entry == "__CFPREFERENCES_AVOID_DAEMON=1"));
    assert!(env.iter().any(|entry| entry == "HOME=/var/empty"));
    assert!(env.iter().any(|entry| entry == "CFFIXED_USER_HOME=/var/empty"));

    let enabled = parse(&["--cfprefsd", "/bin/ls"]).expect("parse --cfprefsd");
    let env = default_guest_env(&enabled.identity, enabled.cfprefsd);
    assert!(!env.iter().any(|entry| entry.starts_with("CFPREFERENCES_AVOID_DAEMON=")));
    assert!(!env.iter().any(|entry| entry.starts_with("__CFPREFERENCES_AVOID_DAEMON=")));

    let root = parse(&["--init", "--cfprefsd", "/bin/ls"]).expect("parse init cfprefsd");
    let env = default_guest_env(&root.identity, root.cfprefsd);
    assert!(env.iter().any(|entry| entry == "HOME=/var/root"));
    assert!(env.iter().any(|entry| entry == "CFFIXED_USER_HOME=/var/root"));
}
