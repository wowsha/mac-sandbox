//! Writes the arm64 Mach-O hello fixture.
//!
//! Usage: mkfixture <output.macho> [message]

use std::process::ExitCode;

use macsandbox_fixture::hello_macho;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(output) = args.next() else {
        eprintln!("usage: mkfixture <output.macho> [message]");
        return ExitCode::from(2);
    };
    let message = args
        .next()
        .unwrap_or_else(|| "hello from arm64 mach-o\n".to_string());
    if args.next().is_some() {
        eprintln!("usage: mkfixture <output.macho> [message]");
        return ExitCode::from(2);
    }

    let image = match hello_macho(&message) {
        Ok(image) => image,
        Err(e) => {
            eprintln!("mkfixture: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(parent) = std::path::Path::new(&output).parent()
        && !parent.as_os_str().is_empty()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        eprintln!("mkfixture: cannot create {}: {e}", parent.display());
        return ExitCode::FAILURE;
    }
    if let Err(e) = std::fs::write(&output, &image) {
        eprintln!("mkfixture: cannot write {output}: {e}");
        return ExitCode::FAILURE;
    }
    println!("wrote {output} ({} bytes)", image.len());
    ExitCode::SUCCESS
}
