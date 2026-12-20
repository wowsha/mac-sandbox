//! `macsandbox-run`: runs one arm64 Mach-O image on the user-mode sandbox.
//!
//! Usage: macsandbox-run [--trace] <image.macho>

use std::process::ExitCode;

use macsandbox_loader::MachO;
use macsandbox_runtime::Sandbox;

const USAGE: &str = "usage: macsandbox-run [--trace] <image.macho>";

fn main() -> ExitCode {
    let mut trace = false;
    let mut path: Option<String> = None;

    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--trace" => trace = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            _ if path.is_none() => path = Some(arg),
            other => {
                eprintln!("macsandbox-run: unexpected argument: {other}");
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }

    let Some(path) = path else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };

    let data = match std::fs::read(&path) {
        Ok(data) => data,
        Err(e) => {
            eprintln!("macsandbox-run: cannot read {path}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let macho = match MachO::parse(data) {
        Ok(macho) => macho,
        Err(e) => {
            eprintln!("macsandbox-run: {path}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let entry = macho.entry;
    let mut sandbox = match Sandbox::from_macho(&macho) {
        Ok(sandbox) => sandbox,
        Err(e) => {
            eprintln!("macsandbox-run: {e}");
            return ExitCode::FAILURE;
        }
    };
    sandbox.trace = trace;
    sandbox.kernel.trace = trace;

    match sandbox.run(entry) {
        Ok(code) => {
            if trace {
                eprintln!("[run] guest exited with status {code}");
            }
            if code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from((code & 0xFF) as u8)
            }
        }
        Err(e) => {
            eprintln!("macsandbox-run: {e}");
            ExitCode::FAILURE
        }
    }
}
