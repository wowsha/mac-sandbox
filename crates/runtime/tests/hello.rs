use macsandbox_fixture::hello_macho;
use macsandbox_loader::MachO;
use macsandbox_runtime::Sandbox;

#[test]
fn runs_hello_fixture_to_exit_zero() {
    let image = hello_macho("integration hello\n").expect("build fixture");
    let macho = MachO::parse(image).expect("parse fixture");
    let entry = macho.entry;

    let mut sandbox = Sandbox::from_macho(&macho).expect("map image");
    let code = sandbox.run(entry).expect("run fixture");
    assert_eq!(code, 0);
}
