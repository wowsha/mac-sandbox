//! CLI tests for the opt-in headless display frame capture flags.

use macsandbox_runtime::display_sidecar::CaptureFormat;

use super::parse_args_from;

fn parse(args: &[&str]) -> Result<super::Options, String> {
    parse_args_from(args.iter().map(|s| (*s).to_string()))
}

#[test]
fn display_capture_is_opt_in() {
    let options = parse(&["/bin/ls"]).expect("parse default");
    assert!(options.display_capture.is_none());
    assert_eq!(options.display_capture_format, CaptureFormat::Ppm);
    assert!(options.display_capture_keep.is_none());
}

#[test]
fn display_capture_flags_parse_and_preserve_guest_args() {
    let options = parse(&[
        "--display-capture",
        "frames",
        "--display-capture-format",
        "png",
        "--display-capture-keep",
        "3",
        "/bin/ls",
        "--display-capture",
    ])
    .expect("parse capture flags");
    assert_eq!(
        options.display_capture.as_deref(),
        Some(std::path::Path::new("frames"))
    );
    assert_eq!(options.display_capture_format, CaptureFormat::Png);
    assert_eq!(options.display_capture_keep, Some(3));
    assert_eq!(
        options.positional,
        vec!["/bin/ls".to_string(), "--display-capture".to_string()]
    );
}

#[test]
fn display_capture_rejects_bad_format_and_count() {
    assert!(parse(&["--display-capture-format", "bmp", "/bin/ls"]).is_err());
    assert!(parse(&["--display-capture-keep", "many", "/bin/ls"]).is_err());
    assert!(parse(&["--display-capture"]).is_err());
}
