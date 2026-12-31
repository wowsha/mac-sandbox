use crate::Kernel;

#[test]
fn diagnostic_state_dump_includes_all_subsystems() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let dump = kernel.diagnostic_state_dump("test");
    for section in [
        "=== MACSANDBOX STATE DUMP [test]",
        "-- THREADS --",
        "-- WAITS --",
        "-- ULOCKS --",
        "-- WORKQUEUE --",
        "-- KQUEUES --",
        "-- PORTS --",
        "-- SYNTHETIC XPC --",
        "-- IOKIT --",
    ] {
        assert!(dump.contains(section), "missing section {section}:\n{dump}");
    }
    assert!(dump.contains("tid=1 origin=Main"));
}
