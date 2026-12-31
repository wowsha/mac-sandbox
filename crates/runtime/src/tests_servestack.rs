//! Cross-worker broker tests for the synthetic bootstrap registry lifecycle
//! used by the XPC CheckIn/lookup service stack.

use macsandbox_kernel::bootstrap::{
    BOOTSTRAP_SERVICE_ACTIVE, BOOTSTRAP_SUCCESS, BOOTSTRAP_UNKNOWN_SERVICE,
};
use macsandbox_kernel::mach_bridge::{BootstrapOp, BootstrapRequest, MachBridge};
use macsandbox_kernel::notify::NOTIFY_SYNTHETIC_GID;
use macsandbox_kernel::syslog::SYSLOG_SYNTHETIC_GID;

use crate::mach_broker::{MachBridgeClient, MachBroker};

fn bootstrap_request(op: BootstrapOp, name: &str, gid: u64, pid: i32) -> BootstrapRequest {
    BootstrapRequest {
        op,
        scope_uid: 0,
        session_id: 0,
        name: name.to_string(),
        gid,
        caller_pid: pid,
        target_pid: 0,
        flags: 0,
    }
}

fn lookup(client: &mut MachBridgeClient, name: &str) -> u64 {
    client
        .bootstrap_call(bootstrap_request(BootstrapOp::LookUp, name, 0, 0))
        .status
}

#[test]
fn broker_bootstrap_registry_lookup_and_cleanup_lifecycle() {
    let broker = MachBroker::start().expect("start mach broker");
    let endpoint = broker.endpoint();
    let mut client_a = MachBridgeClient::connect(&endpoint, 41, 1001).expect("connect A");
    let mut client_b = MachBridgeClient::connect(&endpoint, 42, 1002).expect("connect B");

    let service_gid = (41u64 << 32) | 0x55;
    let response = client_a.bootstrap_call(bootstrap_request(
        BootstrapOp::CheckIn,
        "com.example.servicestack",
        service_gid,
        1001,
    ));
    assert_eq!(response.status, BOOTSTRAP_SUCCESS);
    assert_eq!(response.gid, service_gid);

    // A second client cannot re-check-in an active service.
    let duplicate_gid = (42u64 << 32) | 0x66;
    let duplicate = client_b.bootstrap_call(bootstrap_request(
        BootstrapOp::CheckIn,
        "com.example.servicestack",
        duplicate_gid,
        1002,
    ));
    assert_eq!(duplicate.status, BOOTSTRAP_SERVICE_ACTIVE);

    let looked = client_b.bootstrap_call(bootstrap_request(
        BootstrapOp::LookUp,
        "com.example.servicestack",
        0,
        0,
    ));
    assert_eq!(looked.status, BOOTSTRAP_SUCCESS);
    assert_eq!(looked.gid, service_gid);

    // Unregister removes the service for every client.
    let removed = client_a.bootstrap_call(bootstrap_request(
        BootstrapOp::Unregister,
        "com.example.servicestack",
        0,
        0,
    ));
    assert_eq!(removed.status, BOOTSTRAP_SUCCESS);
    assert_eq!(
        lookup(&mut client_b, "com.example.servicestack"),
        BOOTSTRAP_UNKNOWN_SERVICE
    );

    // Port death notification from the owning worker retires the service.
    let response = client_a.bootstrap_call(bootstrap_request(
        BootstrapOp::CheckIn,
        "com.example.servicestack",
        service_gid,
        1001,
    ));
    assert_eq!(response.status, BOOTSTRAP_SUCCESS);
    client_a.port_died(service_gid);
    // A synchronous RPC on the same connection is a barrier for the async
    // port-died frame.
    let barrier = client_a.bootstrap_call(bootstrap_request(
        BootstrapOp::GetPpid,
        "com.example.servicestack",
        0,
        0,
    ));
    assert_eq!(barrier.status, BOOTSTRAP_UNKNOWN_SERVICE);
    assert_eq!(
        lookup(&mut client_b, "com.example.servicestack"),
        BOOTSTRAP_UNKNOWN_SERVICE
    );

    // Re-check-in, then drop the owning worker: node cleanup removes the
    // registration asynchronously.
    let response = client_a.bootstrap_call(bootstrap_request(
        BootstrapOp::CheckIn,
        "com.example.servicestack",
        service_gid,
        1001,
    ));
    assert_eq!(response.status, BOOTSTRAP_SUCCESS);
    drop(client_a);
    let mut gone = false;
    for _ in 0..100 {
        if lookup(&mut client_b, "com.example.servicestack") == BOOTSTRAP_UNKNOWN_SERVICE {
            gone = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(gone, "service registration survives worker node death");

    // Synthetic notification/log services stay routed to their broker state.
    let noticed = client_b.bootstrap_call(bootstrap_request(
        BootstrapOp::LookUp,
        "com.apple.system.notification_center",
        0,
        0,
    ));
    assert_eq!(noticed.status, BOOTSTRAP_SUCCESS);
    assert_eq!(noticed.gid, NOTIFY_SYNTHETIC_GID);
    let logged = client_b.bootstrap_call(bootstrap_request(
        BootstrapOp::LookUp,
        "com.apple.system.logger",
        0,
        0,
    ));
    assert_eq!(logged.status, BOOTSTRAP_SUCCESS);
    assert_eq!(logged.gid, SYSLOG_SYNTHETIC_GID);
}

#[test]
fn broker_resolves_windowserver_helper_services_to_synthetic_endpoints() {
    use macsandbox_kernel::window_services::{
        ANALYTICS_SERVICE_NAME, ANALYTICS_SYNTHETIC_GID, HIDPREFS_SERVICE_NAME,
        HIDPREFS_SYNTHETIC_GID, RUNNINGBOARD_SERVICE_NAME, RUNNINGBOARD_SYNTHETIC_GID,
        SYSTEMSTATUS_SERVICE_NAME, SYSTEMSTATUS_SYNTHETIC_GID, TIMESYNC_SERVICE_NAME,
        TIMESYNC_SYNTHETIC_GID,
    };
    let broker = MachBroker::start().expect("start mach broker");
    let endpoint = broker.endpoint();
    let mut client = MachBridgeClient::connect(&endpoint, 43, 1003).expect("connect");
    for (name, gid) in [
        (TIMESYNC_SERVICE_NAME, TIMESYNC_SYNTHETIC_GID),
        (HIDPREFS_SERVICE_NAME, HIDPREFS_SYNTHETIC_GID),
        (ANALYTICS_SERVICE_NAME, ANALYTICS_SYNTHETIC_GID),
        (SYSTEMSTATUS_SERVICE_NAME, SYSTEMSTATUS_SYNTHETIC_GID),
        (RUNNINGBOARD_SERVICE_NAME, RUNNINGBOARD_SYNTHETIC_GID),
    ] {
        let response = client.bootstrap_call(bootstrap_request(
            BootstrapOp::LookUp,
            name,
            0,
            0,
        ));
        assert_eq!(response.status, BOOTSTRAP_SUCCESS, "lookup {name}");
        assert_eq!(response.gid, gid, "gid for {name}");
    }
}

#[test]
fn broker_prefers_windowserver_checked_in_mach_services_over_fallback() {
    use macsandbox_kernel::window_services::{
        IOHID_EVENTS_SERVICE_NAME, IOHID_EVENTS_SYNTHETIC_GID, TIMESYNC_SERVICE_NAME,
        TIMESYNC_SYNTHETIC_GID,
    };
    let broker = MachBroker::start().expect("start mach broker");
    let endpoint = broker.endpoint();
    let mut client = MachBridgeClient::connect(&endpoint, 44, 1004).expect("connect");
    // Standalone WindowServer looks this service up before its own listener
    // is checked in, so the reserved synthetic fallback keeps startup moving.
    let before = client.bootstrap_call(bootstrap_request(
        BootstrapOp::LookUp,
        IOHID_EVENTS_SERVICE_NAME,
        0,
        0,
    ));
    assert_eq!(before.status, BOOTSTRAP_SUCCESS);
    assert_eq!(before.gid, IOHID_EVENTS_SYNTHETIC_GID);

    // Once the in-sandbox provider checks in, lookups prefer the real port.
    let real_gid = (44u64 << 32) | 0x77;
    let checked_in = client.bootstrap_call(bootstrap_request(
        BootstrapOp::CheckIn,
        IOHID_EVENTS_SERVICE_NAME,
        real_gid,
        1004,
    ));
    assert_eq!(checked_in.status, BOOTSTRAP_SUCCESS);
    let looked = client.bootstrap_call(bootstrap_request(
        BootstrapOp::LookUp,
        IOHID_EVENTS_SERVICE_NAME,
        0,
        0,
    ));
    assert_eq!(looked.status, BOOTSTRAP_SUCCESS);
    assert_eq!(looked.gid, real_gid);

    let timesync = client.bootstrap_call(bootstrap_request(
        BootstrapOp::LookUp,
        TIMESYNC_SERVICE_NAME,
        0,
        0,
    ));
    assert_eq!(timesync.status, BOOTSTRAP_SUCCESS);
    assert_eq!(timesync.gid, TIMESYNC_SYNTHETIC_GID);
}
