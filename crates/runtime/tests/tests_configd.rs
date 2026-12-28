//! Cross-worker broker test for the synthetic configd bootstrap service.

use macsandbox_kernel::bootstrap::BOOTSTRAP_SUCCESS;
use macsandbox_kernel::configd::{
    CONFIGD_SERVICE_NAME, CONFIGD_SYNTHETIC_GID, CONFIGD_SYNTHETIC_NODE,
};
use macsandbox_kernel::mach_bridge::{BootstrapOp, BootstrapRequest, MachBridge};
use macsandbox_runtime::{MachBridgeClient, MachBroker};

#[test]
fn broker_bootstrap_lookup_resolves_synthetic_configd_service() {
    let broker = MachBroker::start().expect("start mach broker");
    let endpoint = broker.endpoint();
    let mut client = MachBridgeClient::connect(&endpoint, 41, 1001).expect("connect");

    let looked = client.bootstrap_call(BootstrapRequest {
        op: BootstrapOp::LookUp,
        scope_uid: 0,
        session_id: 0,
        name: CONFIGD_SERVICE_NAME.to_string(),
        gid: 0,
        caller_pid: 1001,
        target_pid: 0,
        flags: 0,
    });
    assert_eq!(looked.status, BOOTSTRAP_SUCCESS);
    assert_eq!(looked.gid, CONFIGD_SYNTHETIC_GID);
    assert_eq!(looked.pid, 1);
    assert_eq!((looked.gid >> 32) as u32, CONFIGD_SYNTHETIC_NODE);
}
