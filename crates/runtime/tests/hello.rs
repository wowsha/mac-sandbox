use std::sync::Mutex;

use macsandbox_fixture::hello_macho;
use macsandbox_loader::MachO;
use macsandbox_runtime::{RunError, Sandbox};

// Guest images are mapped at fixed guest addresses, and one process hosts one
// sandbox, so tests in this binary run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn runs_hello_fixture_to_exit_zero() {
    let _guard = SERIAL.lock().unwrap();
    let image = hello_macho("integration hello\n").expect("build fixture");
    let macho = MachO::parse(image).expect("parse fixture");
    let entry = macho.entry;

    let mut sandbox = Sandbox::from_macho(&macho).expect("map image");
    sandbox.max_blocks = Some(16);
    let code = sandbox.run(entry).expect("run fixture");
    assert_eq!(code, 0);
    // write block and exit block.
    assert_eq!(sandbox.compiled_blocks(), 2);
}

#[test]
fn block_limit_is_enforced() {
    let _guard = SERIAL.lock().unwrap();
    let image = hello_macho("x").expect("build fixture");
    let macho = MachO::parse(image).expect("parse fixture");
    let entry = macho.entry;
    let mut sandbox = Sandbox::from_macho(&macho).expect("map image");
    sandbox.max_blocks = Some(1);

    match sandbox.run(entry) {
        Err(RunError::BlockLimit(1)) => {}
        other => panic!("expected BlockLimit(1), got {other:?}"),
    }
}
