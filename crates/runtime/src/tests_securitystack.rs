//! Tests for the broker-hosted synthetic OpenDirectory/libinfo directory
//! service and minimal SecurityServer compatibility service.

use std::time::{Duration, Instant};

use macsandbox_kernel::directory::{
    OPENDIRECTORY_SYNTHETIC_GID, is_opendirectory_service,
};
use macsandbox_kernel::mach_bridge::{
    BootstrapOp, BootstrapRequest, MachBridge, OpenDirectoryRpcRequest,
    SecurityServiceRpcRequest,
};
use macsandbox_kernel::security_server::SECURITY_SYNTHETIC_GID;
use macsandbox_kernel::xpc_wire::{self, XpcValue};

use crate::mach_broker::{MachBridgeClient, MachBroker};
use crate::opendirectory::OpenDirectoryService;
use crate::security_server::SecurityService;

fn encode_xpc_request(rpc_name: &str, entries: Vec<(&str, XpcValue)>) -> Vec<u8> {
    let mut dict = XpcValue::dictionary();
    dict.insert("rpc_version", XpcValue::Int64(2));
    dict.insert("rpc_name", XpcValue::String(rpc_name.to_string()));
    for (key, value) in entries {
        dict.insert(key, value);
    }
    let (payload, _ports) = xpc_wire::encode_message_body(&dict).expect("encode request");
    let size = 24 + payload.len();
    let mut bytes = vec![0u8; size];
    bytes[0..4].copy_from_slice(&0x13u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&(size as u32).to_le_bytes());
    bytes[20..24].copy_from_slice(&0x4000_0000u32.to_le_bytes());
    bytes[24..].copy_from_slice(&payload);
    bytes
}

fn od_request(node: u32, rpc_name: &str, entries: Vec<(&str, XpcValue)>) -> OpenDirectoryRpcRequest {
    OpenDirectoryRpcRequest {
        node,
        pid: 1000,
        uid: 0,
        euid: 0,
        header_id: 0x4000_0000,
        bytes: encode_xpc_request(rpc_name, entries),
        port_gids: Vec::new(),
        ool_memory: Vec::new(),
    }
}

fn decode_od_reply(reply: Option<Vec<u8>>) -> XpcValue {
    let bytes = reply.expect("reply bytes");
    assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), 0x2000_0000);
    let bits = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let complex = bits & 0x8000_0000 != 0;
    let (body, ports) = xpc_wire::locate_message_body(&bytes, complex).expect("reply body");
    xpc_wire::decode_message_body_with_ports(body, &ports).expect("decode reply")
}

fn call_od(
    service: &mut OpenDirectoryService,
    node: u32,
    rpc_name: &str,
    entries: Vec<(&str, XpcValue)>,
) -> XpcValue {
    let response = service
        .handle_rpc(od_request(node, rpc_name, entries))
        .expect("od response");
    assert_eq!(response.status, 0);
    decode_od_reply(response.reply)
}

fn array_strings(value: &XpcValue) -> Vec<String> {
    value
        .as_array()
        .expect("array")
        .iter()
        .filter_map(|item| item.as_str().map(str::to_string))
        .collect()
}

#[test]
fn synthetic_database_seeds_users_groups_and_hosts() {
    let service = OpenDirectoryService::new();
    assert_eq!(service.users().len(), 4);
    assert_eq!(service.groups().len(), 12);
    let root = service.user_by_name("root").expect("root");
    assert_eq!((root.uid, root.gid, root.dir.as_str(), root.shell.as_str()), (0, 0, "/var/root", "/bin/sh"));
    assert_eq!(root.gecos, "System Administrator");
    assert_eq!(service.user_by_uid(501).map(|u| u.name.as_str()), Some("user"));
    assert_eq!(service.user_by_name("daemon").map(|u| u.uid), Some(1));
    assert_eq!(service.user_by_name("nobody").map(|u| u.uid), Some(-2));
    assert_eq!(service.user_by_uid(0).map(|u| u.name.as_str()), Some("root"));
    assert!(service.user_by_uid(4242).is_none());

    let staff = service.group_by_name("staff").expect("staff");
    assert_eq!(staff.gid, 20);
    assert_eq!(staff.members, vec!["root".to_string(), "user".to_string()]);
    assert_eq!(service.group_by_gid(0).map(|g| g.name.as_str()), Some("wheel"));
    assert!(service.is_user_in_group("user", "staff"));
    assert!(service.is_user_in_group("root", "wheel"));
    assert!(!service.is_user_in_group("daemon", "staff"));

    let root_groups: Vec<&str> = service
        .groups_for_user("root")
        .into_iter()
        .map(|g| g.name.as_str())
        .collect();
    assert!(root_groups.contains(&"wheel"));
    assert!(root_groups.contains(&"staff"));
    assert_eq!(
        service.gids_for_user("user"),
        vec![20],
        "user primary gid is staff"
    );
    assert_eq!(
        service.gids_for_user("root"),
        vec![0, 1, 2, 3, 4, 5, 6, 7, 20]
    );

    let hosts = service.hosts_by_name("localhost");
    assert_eq!(hosts.len(), 2);
    let addresses: Vec<&str> = hosts.iter().map(|h| h.address.as_str()).collect();
    assert!(addresses.contains(&"127.0.0.1"));
    assert!(addresses.contains(&"::1"));
    assert!(hosts[0].aliases.contains(&"macsandbox".to_string()));
    assert_eq!(service.host_by_address("255.255.255.255").map(|h| h.name.as_str()), Some("broadcasthost"));
    assert!(service.hosts_by_name("missing.invalid").is_empty());

    // Deterministic UUID lookups find the seeded records.
    let uuid = root.uuid;
    assert_eq!(service.user_by_uuid(&uuid).map(|u| u.name.as_str()), Some("root"));
    let group_uuid = staff.uuid;
    assert_eq!(service.group_by_uuid(&group_uuid).map(|g| g.name.as_str()), Some("staff"));
}

#[test]
fn libinfo_passwd_group_protocol_handlers() {
    let mut service = OpenDirectoryService::new();
    let reply = call_od(&mut service, 21, "getpwnam", vec![("name", XpcValue::String("root".into()))]);
    assert_eq!(reply.get("pw_name").and_then(XpcValue::as_str), Some("root"));
    assert_eq!(reply.get("pw_passwd").and_then(XpcValue::as_str), Some("*"));
    assert_eq!(reply.get("pw_uid").and_then(XpcValue::as_i64), Some(0));
    assert_eq!(reply.get("pw_gid").and_then(XpcValue::as_i64), Some(0));
    assert_eq!(reply.get("pw_dir").and_then(XpcValue::as_str), Some("/var/root"));
    assert_eq!(reply.get("pw_shell").and_then(XpcValue::as_str), Some("/bin/sh"));
    assert_eq!(reply.get("pw_gecos").and_then(XpcValue::as_str), Some("System Administrator"));

    let reply = call_od(&mut service, 21, "getpwuid", vec![("uid", XpcValue::Int64(501))]);
    assert_eq!(reply.get("pw_name").and_then(XpcValue::as_str), Some("user"));
    assert_eq!(reply.get("pw_uid").and_then(XpcValue::as_i64), Some(501));
    assert_eq!(reply.get("pw_gid").and_then(XpcValue::as_i64), Some(20));

    let missing = call_od(&mut service, 21, "getpwnam", vec![("name", XpcValue::String("nope".into()))]);
    assert!(missing.as_dictionary().unwrap().is_empty());

    let reply = call_od(&mut service, 21, "getpwent", vec![]);
    let result = reply
        .get("result")
        .and_then(XpcValue::as_array)
        .expect("getpwent result array");
    let names: Vec<&str> = result
        .iter()
        .filter_map(|entry| entry.get("pw_name").and_then(XpcValue::as_str))
        .collect();
    assert_eq!(names, vec!["root", "daemon", "nobody", "user"]);

    let reply = call_od(
        &mut service,
        21,
        "getgrnam",
        vec![("name", XpcValue::String("staff".into()))],
    );
    assert_eq!(reply.get("gr_name").and_then(XpcValue::as_str), Some("staff"));
    assert_eq!(reply.get("gr_gid").and_then(XpcValue::as_i64), Some(20));
    assert_eq!(
        array_strings(reply.get("gr_mem").expect("gr_mem")),
        vec!["root", "user"]
    );

    let reply = call_od(&mut service, 21, "getgrgid", vec![("gid", XpcValue::Int64(0))]);
    assert_eq!(reply.get("gr_name").and_then(XpcValue::as_str), Some("wheel"));

    let reply = call_od(&mut service, 21, "getgrent", vec![]);
    let result = reply.get("result").and_then(XpcValue::as_array).expect("getgrent result");
    assert_eq!(result.len(), 12);
    assert_eq!(result[0].get("gr_name").and_then(XpcValue::as_str), Some("wheel"));

    let reply = call_od(
        &mut service,
        21,
        "getgrouplist",
        vec![("name", XpcValue::String("root".into())), ("ngroups", XpcValue::Int64(64))],
    );
    assert_eq!(reply.get("count").and_then(XpcValue::as_i64), Some(9));
    let data = reply.get("groups").and_then(XpcValue::as_data).expect("groups data");
    assert_eq!(data.len(), 9 * 4);
    let (chunks, remainder) = data.as_chunks::<4>();
    assert!(remainder.is_empty());
    let gids: Vec<i32> = chunks
        .iter()
        .map(|c| i32::from_le_bytes(*c))
        .collect();
    assert_eq!(gids, vec![0, 1, 2, 3, 4, 5, 6, 7, 20]);
}

#[test]
fn libinfo_membership_and_host_handlers() {
    let mut service = OpenDirectoryService::new();
    let uid0 = 0u32.to_le_bytes().to_vec();
    let gid0 = 0u32.to_le_bytes().to_vec();
    let reply = call_od(
        &mut service,
        22,
        "mbr_check_membership",
        vec![
            ("user_idtype", XpcValue::Int64(1)),
            ("user_id", XpcValue::Data(uid0.clone())),
            ("group_idtype", XpcValue::Int64(1)),
            ("group_id", XpcValue::Data(gid0.clone())),
            ("refresh", XpcValue::Bool(false)),
        ],
    );
    assert_eq!(reply.get("ismember").and_then(XpcValue::as_bool), Some(true));

    let uid9 = 9u32.to_le_bytes().to_vec();
    let reply = call_od(
        &mut service,
        22,
        "mbr_check_membership",
        vec![
            ("user_idtype", XpcValue::Int64(1)),
            ("user_id", XpcValue::Data(uid9)),
            ("group_idtype", XpcValue::Int64(1)),
            ("group_id", XpcValue::Data(gid0)),
        ],
    );
    assert_eq!(reply.get("ismember").and_then(XpcValue::as_bool), Some(false));

    let reply = call_od(
        &mut service,
        22,
        "mbr_check_membership",
        vec![
            ("user_idtype", XpcValue::Int64(5)),
            ("user_id", XpcValue::Data(b"user".to_vec())),
            ("group_idtype", XpcValue::Int64(5)),
            ("group_id", XpcValue::Data(b"staff".to_vec())),
        ],
    );
    assert_eq!(reply.get("ismember").and_then(XpcValue::as_bool), Some(true));

    let reply = call_od(
        &mut service,
        22,
        "mbr_check_service_membership",
        vec![
            ("user_idtype", XpcValue::Int64(6)),
            ("user_id", XpcValue::Data(vec![0u8; 16])),
            ("service", XpcValue::String("system.login.console".into())),
        ],
    );
    assert_eq!(reply.get("ismember").and_then(XpcValue::as_bool), Some(false));

    let reply = call_od(
        &mut service,
        22,
        "gethostbyname",
        vec![("name", XpcValue::String("localhost".into()))],
    );
    assert_eq!(reply.get("name").and_then(XpcValue::as_str), Some("localhost"));
    assert_eq!(
        array_strings(reply.get("addresses").expect("addresses")),
        vec!["127.0.0.1", "::1"]
    );
    assert_eq!(reply.get("address").and_then(XpcValue::as_str), Some("127.0.0.1"));
    assert_eq!(reply.get("h_addrtype").and_then(XpcValue::as_i64), Some(2));
    assert_eq!(reply.get("h_length").and_then(XpcValue::as_i64), Some(4));
    assert_eq!(reply.get("h_name").and_then(XpcValue::as_str), Some("localhost"));

    let reply = call_od(
        &mut service,
        22,
        "gethostbyaddr",
        vec![("address", XpcValue::String("127.0.0.1".into()))],
    );
    assert_eq!(reply.get("name").and_then(XpcValue::as_str), Some("localhost"));

    let unknown = call_od(&mut service, 22, "no.such.rpc", vec![]);
    assert!(unknown.as_dictionary().unwrap().is_empty());
    assert_eq!(service.unknown_query_count(), 1);
}

#[test]
fn node_tracking_and_cleanup_are_per_worker() {
    let mut service = OpenDirectoryService::new();
    call_od(&mut service, 31, "getpwuid", vec![("uid", XpcValue::Int64(0))]);
    call_od(&mut service, 31, "getpwuid", vec![("uid", XpcValue::Int64(1))]);
    call_od(&mut service, 32, "getgrgid", vec![("gid", XpcValue::Int64(0))]);
    assert_eq!(service.tracked_nodes(), 2);
    assert_eq!(service.request_count_for_node(31), 2);
    assert_eq!(service.request_count_for_node(32), 1);
    assert_eq!(service.query_count(), 3);
    service.release_node(31);
    assert_eq!(service.tracked_nodes(), 1);
    assert_eq!(service.request_count_for_node(31), 0);
    service.release_node(32);
    assert_eq!(service.tracked_nodes(), 0);
}

#[test]
fn security_service_answers_xpc_and_mig_safely_and_releases_nodes() {
    let mut service = SecurityService::new();
    let xpc_request = encode_xpc_request("security.status", vec![]);
    let response = service
        .handle_rpc(SecurityServiceRpcRequest {
            node: 41,
            pid: 1001,
            uid: 0,
            euid: 0,
            header_id: 0x4000_0000,
            bytes: xpc_request,
            port_gids: Vec::new(),
            ool_memory: Vec::new(),
        })
        .expect("xpc response");
    assert_eq!(response.status, 0);
    let reply = response.reply.expect("xpc reply");
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 0x2000_0000);
    let (body, ports) = xpc_wire::locate_message_body(&reply, false).expect("body");
    let decoded = xpc_wire::decode_message_body_with_ports(body, &ports).expect("decode");
    assert_eq!(decoded.get("status").and_then(XpcValue::as_i64), Some(0));
    assert_eq!(decoded.get("authorized").and_then(XpcValue::as_bool), Some(false));
    assert_eq!(decoded.get("allowed").and_then(XpcValue::as_bool), Some(false));
    assert_eq!(service.xpc_request_count(), 1);
    assert_eq!(service.mig_request_count(), 0);

    let mut mig = vec![0u8; 24];
    mig[0..4].copy_from_slice(&0x13u32.to_le_bytes());
    mig[4..8].copy_from_slice(&24u32.to_le_bytes());
    mig[12..16].copy_from_slice(&0x1001u32.to_le_bytes());
    mig[20..24].copy_from_slice(&0x2222u32.to_le_bytes());
    let response = service
        .handle_rpc(SecurityServiceRpcRequest {
            node: 42,
            pid: 1002,
            uid: 0,
            euid: 0,
            header_id: 0x2222,
            bytes: mig,
            port_gids: Vec::new(),
            ool_memory: Vec::new(),
        })
        .expect("mig response");
    let reply = response.reply.expect("mig reply");
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 0x2222 + 100);
    assert_eq!(
        u32::from_le_bytes(reply[32..36].try_into().unwrap()),
        macsandbox_kernel::abi::KERN_FAILURE as u32
    );
    assert_eq!(service.mig_request_count(), 1);
    assert_eq!(service.unknown_request_count(), 1);
    assert_eq!(service.tracked_nodes(), 2);
    assert_eq!(service.request_count_for_node(41), 1);
    service.release_node(41);
    assert_eq!(service.tracked_nodes(), 1);
    service.release_node(42);
    assert_eq!(service.tracked_nodes(), 0);
}

fn bootstrap_lookup(client: &mut MachBridgeClient, name: &str) -> u64 {
    client
        .bootstrap_call(BootstrapRequest {
            op: BootstrapOp::LookUp,
            scope_uid: 0,
            session_id: 0,
            name: name.to_string(),
            gid: 0,
            caller_pid: 0,
            target_pid: 0,
            flags: 0,
        })
        .gid
}

fn wait_for_nodes(broker: &MachBroker, expected_od: usize, expected_security: usize) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if broker.opendirectory_tracked_nodes() == expected_od
            && broker.security_tracked_nodes() == expected_security
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(broker.opendirectory_tracked_nodes(), expected_od);
    assert_eq!(broker.security_tracked_nodes(), expected_security);
}

#[test]
fn broker_serves_shared_directory_and_security_across_workers() {
    let broker = MachBroker::start().expect("start broker");
    let endpoint = broker.endpoint();
    let mut client_a = MachBridgeClient::connect(&endpoint, 51, 2001).expect("connect A");
    let mut client_b = MachBridgeClient::connect(&endpoint, 52, 2002).expect("connect B");

    assert!(is_opendirectory_service("com.apple.system.opendirectoryd.libinfo"));
    assert_eq!(
        bootstrap_lookup(&mut client_a, "com.apple.system.opendirectoryd.libinfo"),
        OPENDIRECTORY_SYNTHETIC_GID
    );
    assert_eq!(
        bootstrap_lookup(&mut client_b, "com.apple.system.DirectoryService.libinfo_v1"),
        OPENDIRECTORY_SYNTHETIC_GID
    );
    assert_eq!(
        bootstrap_lookup(&mut client_a, "com.apple.SecurityServer"),
        SECURITY_SYNTHETIC_GID
    );

    let req_a = OpenDirectoryRpcRequest {
        node: 0,
        pid: 2001,
        uid: 0,
        euid: 0,
        header_id: 0x4000_0000,
        bytes: encode_xpc_request("getpwuid", vec![("uid", XpcValue::Int64(0))]),
        port_gids: Vec::new(),
        ool_memory: Vec::new(),
    };
    let reply_a = client_a
        .opendirectory_call(req_a)
        .expect("worker A directory RPC");
    let reply_a = decode_od_reply(reply_a.reply);
    assert_eq!(reply_a.get("pw_name").and_then(XpcValue::as_str), Some("root"));
    assert_eq!(reply_a.get("pw_uid").and_then(XpcValue::as_i64), Some(0));

    let req_b = OpenDirectoryRpcRequest {
        node: 0,
        pid: 2002,
        uid: 501,
        euid: 501,
        header_id: 0x4000_0000,
        bytes: encode_xpc_request(
            "getgrouplist",
            vec![
                ("name", XpcValue::String("user".into())),
                ("ngroups", XpcValue::Int64(16)),
            ],
        ),
        port_gids: Vec::new(),
        ool_memory: Vec::new(),
    };
    let reply_b = client_b
        .opendirectory_call(req_b)
        .expect("worker B directory RPC");
    let reply_b = decode_od_reply(reply_b.reply);
    assert_eq!(reply_b.get("count").and_then(XpcValue::as_i64), Some(1));
    assert_eq!(
        reply_b.get("groups").and_then(XpcValue::as_data),
        Some([20i32.to_le_bytes()].concat().as_slice())
    );

    // Shared broker APIs observe both workers and the seeded state.
    assert_eq!(broker.opendirectory_lookup_user("root").map(|u| u.uid), Some(0));
    assert_eq!(broker.opendirectory_lookup_uid(501).map(|u| u.name), Some("user".to_string()));
    assert_eq!(broker.opendirectory_lookup_group("staff").map(|g| g.gid), Some(20));
    assert_eq!(broker.opendirectory_groups_for_user("user").len(), 1);
    assert_eq!(
        broker
            .opendirectory_lookup_host("localhost")
            .iter()
            .map(|h| h.address.clone())
            .collect::<Vec<_>>(),
        vec!["127.0.0.1".to_string(), "::1".to_string()]
    );
    assert_eq!(broker.opendirectory_query_count(), 2);
    assert_eq!(broker.opendirectory_tracked_nodes(), 2);

    // Both workers also reach the shared synthetic SecurityServer.
    let mig_bytes = {
        let mut bytes = vec![0u8; 24];
        bytes[0..4].copy_from_slice(&0x13u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&24u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&0x3333u32.to_le_bytes());
        bytes
    };
    for (client, pid) in [(&mut client_a, 2001), (&mut client_b, 2002)] {
        let response = client
            .security_service_call(SecurityServiceRpcRequest {
                node: 0,
                pid,
                uid: 0,
                euid: 0,
                header_id: 0x3333,
                bytes: mig_bytes.clone(),
                port_gids: Vec::new(),
                ool_memory: Vec::new(),
            })
            .expect("security RPC");
        let reply = response.reply.expect("security reply");
        assert_eq!(
            u32::from_le_bytes(reply[20..24].try_into().unwrap()),
            0x3333 + 100
        );
    }
    assert_eq!(broker.security_request_count(), 2);
    assert_eq!(broker.security_tracked_nodes(), 2);

    // Dropping a worker releases its per-node directory/security state.
    drop(client_a);
    wait_for_nodes(&broker, 1, 1);
    assert_eq!(broker.opendirectory_query_count(), 2);
    assert_eq!(broker.security_request_count(), 2);

    // Remaining worker still resolves directory queries and bootstrap names.
    let reply_b2 = client_b
        .opendirectory_call(OpenDirectoryRpcRequest {
            node: 0,
            pid: 2002,
            uid: 0,
            euid: 0,
            header_id: 0x4000_0000,
            bytes: encode_xpc_request("getgrgid", vec![("gid", XpcValue::Int64(0))]),
            port_gids: Vec::new(),
            ool_memory: Vec::new(),
        })
        .expect("worker B second RPC");
    let reply_b2 = decode_od_reply(reply_b2.reply);
    assert_eq!(reply_b2.get("gr_name").and_then(XpcValue::as_str), Some("wheel"));
    assert_eq!(broker.opendirectory_query_count(), 3);
    assert_eq!(
        bootstrap_lookup(&mut client_b, "com.apple.system.opendirectoryd.libinfo"),
        OPENDIRECTORY_SYNTHETIC_GID
    );
}
