use super::{parse_args_from};

fn parse(args: &[&str]) -> Result<super::Options, String> {
    parse_args_from(args.iter().map(|s| (*s).to_string()))
}

#[test]
fn guest_arguments_after_main_are_not_parsed_as_runner_options() {
    let options = parse(&[
        "--userland",
        "root",
        "--cache-dir",
        "cache",
        "/usr/bin/curl",
        "--version",
        "-h",
        "--",
        "http://127.0.0.1/",
    ])
    .expect("guest args after positional should pass through");
    assert_eq!(
        options.positional,
        vec![
            "/usr/bin/curl".to_string(),
            "--version".to_string(),
            "-h".to_string(),
            "--".to_string(),
            "http://127.0.0.1/".to_string(),
        ]
    );
}

#[test]
fn runner_options_before_main_still_work() {
    let options = parse(&["--trace", "--network", "on", "/bin/ls", "-l", "/"])
        .expect("parse");
    assert!(options.trace);
    assert_eq!(options.network, Some(true));
    assert_eq!(
        options.positional,
        vec!["/bin/ls".to_string(), "-l".to_string(), "/".to_string()]
    );
}
