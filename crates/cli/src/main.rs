//! `macsandbox-run`: runs one arm64 Mach-O image on the user-mode sandbox.
//!
//! Usage: macsandbox-run [--trace] [--max-blocks N] <image.macho>

use std::process::ExitCode;

use macsandbox_loader::MachO;
use macsandbox_runtime::Sandbox;

const USAGE: &str = "usage: macsandbox-run [--trace] [--max-blocks N] <image.macho>";

fn main() -> ExitCode {
    let mut trace = false;
    let mut max_blocks: Option<u64> = None;
    let mut path: Option<String> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--trace" => trace = true,
            "--max-blocks" => {
                let Some(value) = args.next() else {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                };
                match value.parse::<u64>() {
                    Ok(n) => max_blocks = Some(n),
                    Err(_) => {
                        eprintln!("macsandbox-run: invalid --max-blocks value: {value}");
                        return ExitCode::from(2);
                    }
                }
            }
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
    sandbox.max_blocks = max_blocks;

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
