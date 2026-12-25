//! Tests for the broker-hosted synthetic `cfprefsd` protocol and storage.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use macsandbox_iokit::plist::{self, Dictionary, Value as PlistValue};
use macsandbox_kernel::cfprefs::wire::{self, Value as WireValue};
use macsandbox_kernel::mach_bridge::{CfPrefsRpcRequest, CfPrefsRpcResponse};

use crate::cfprefs::{CfPrefsService, SYNTHETIC_HOST_UUID};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn temp_root(name: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "macsandbox-cfprefs-{}-{}-{}",
        name,
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&root);
    let _ = fs::create_dir_all(&root);
    root
}

fn request(
    uid: u32,
    op: i64,
    domain: &str,
    user: Option<&str>,
    key: Option<&str>,
    value: Option<WireValue>,
    by_host: bool,
) -> CfPrefsRpcRequest {
    let mut entries = vec![
        (
            "CFPreferencesOperation".to_string(),
            WireValue::Int64(op),
        ),
        (
            "CFPreferencesDomain".to_string(),
            WireValue::String(domain.to_string()),
        ),
    ];
    if let Some(user) = user {
        entries.push((
            "CFPreferencesUser".to_string(),
            WireValue::String(user.to_string()),
        ));
    }
    if let Some(key) = key {
        entries.push(("Key".to_string(), WireValue::String(key.to_string())));
    }
    if let Some(value) = value {
        entries.push(("Value".to_string(), value));
    }
    if by_host {
        entries.push(("CFPreferencesIsByHost".to_string(), WireValue::Bool(true)));
    }
    let payload = wire::encode_dictionary(&entries);
    CfPrefsRpcRequest {
        node: 42,
        pid: 1000,
        uid,
        euid: uid,
        header_id: 0x4000_0000,
        bytes: wire::build_mach_reply(0x4000_0000, &payload),
        port_gids: Vec::new(),
        ool_memory: Vec::new(),
    }
}

fn call(service: &mut CfPrefsService, req: CfPrefsRpcRequest) -> Vec<(String, WireValue)> {
    let response = service.handle_rpc(req).expect("rpc response");
    assert_eq!(response.status, 0);
    let reply = response.reply.expect("reply");
    let payload = wire::message_payload(&reply).expect("payload");
    let WireValue::Dictionary(entries) = wire::decode_payload(payload).expect("decode reply") else {
        panic!("reply is not a dictionary");
    };
    entries
}

fn reply_dict(
    service: &mut CfPrefsService,
    req: CfPrefsRpcRequest,
) -> Dictionary {
    let entries = call(service, req);
    let data = entries
        .iter()
        .find(|(key, _)| key == "CFPreferencesPropertyList")
        .and_then(|(_, value)| value.as_data())
        .expect("CFPreferencesPropertyList data");
    match plist::parse(data).expect("plist reply") {
        PlistValue::Dictionary(dict) => dict,
        other => panic!("reply plist is not a dictionary: {other:?}"),
    }
}

fn write_value(
    service: &mut CfPrefsService,
    uid: u32,
    domain: &str,
    user: Option<&str>,
    key: &str,
    value: WireValue,
    by_host: bool,
) {
    let _ = call(
        service,
        request(
            uid,
            1,
            domain,
            user,
            Some(key),
            Some(value),
            by_host,
        ),
    );
}

fn assert_absent(response: Option<CfPrefsRpcResponse>) {
    let response = response.expect("response");
    assert!(response.reply.is_none());
    assert_ne!(response.status, 0);
}

#[test]
fn write_read_delete_round_trip_through_protocol_and_xml_plist() {
    let root = temp_root("roundtrip");
    let mut service = CfPrefsService::new(Some(root.clone()));
    let domain = "com.example.cfprefs";

    write_value(
        &mut service,
        0,
        domain,
        Some("kCFPreferencesCurrentUser"),
        "TestKey",
        WireValue::String("hello".to_string()),
        false,
    );
    let path = root
        .join("private")
        .join("var")
        .join("root")
        .join("Library")
        .join("Preferences")
        .join(format!("{domain}.plist"));
    assert!(path.is_file(), "plist written under current user home");
    let stored = plist::parse(&fs::read(&path).unwrap()).expect("stored plist");
    assert_eq!(
        stored.get("TestKey").and_then(PlistValue::as_str),
        Some("hello")
    );

    let all = reply_dict(
        &mut service,
        request(
            0,
            1,
            domain,
            Some("kCFPreferencesCurrentUser"),
            None,
            None,
            false,
        ),
    );
    assert_eq!(all.get("TestKey").and_then(PlistValue::as_str), Some("hello"));

    let one = reply_dict(
        &mut service,
        request(
            0,
            1,
            domain,
            Some("kCFPreferencesCurrentUser"),
            Some("TestKey"),
            None,
            false,
        ),
    );
    assert_eq!(one.len(), 1);
    assert_eq!(one.get("TestKey").and_then(PlistValue::as_str), Some("hello"));

    // CoreFoundation deletes a key by writing Null with operation 1.
    let _ = call(
        &mut service,
        request(
            0,
            1,
            domain,
            Some("kCFPreferencesCurrentUser"),
            Some("TestKey"),
            Some(WireValue::Null),
            false,
        ),
    );
    assert!(!path.exists(), "empty domain file removed after key delete");
    let after = reply_dict(
        &mut service,
        request(
            0,
            1,
            domain,
            Some("kCFPreferencesCurrentUser"),
            None,
            None,
            false,
        ),
    );
    assert!(after.is_empty());

    // Explicit operation 2 deletes a domain as well.
    write_value(
        &mut service,
        0,
        domain,
        Some("kCFPreferencesAnyUser"),
        "SysKey",
        WireValue::String("system".to_string()),
        false,
    );
    let sys_path = root
        .join("Library")
        .join("Preferences")
        .join(format!("{domain}.plist"));
    assert!(sys_path.is_file());
    let _ = call(
        &mut service,
        request(
            0,
            2,
            domain,
            Some("kCFPreferencesAnyUser"),
            None,
            None,
            false,
        ),
    );
    assert!(!sys_path.exists());

    let _ = fs::remove_dir_all(root);
}

#[test]
fn unwraps_binary_plist_values_and_round_trips_all_property_list_types() {
    let root = temp_root("types");
    let mut service = CfPrefsService::new(Some(root.clone()));
    let domain = "com.example.types";
    let user = Some("kCFPreferencesCurrentUser");

    write_value(
        &mut service,
        0,
        domain,
        user,
        "Count",
        WireValue::Data(plist::to_binary(&PlistValue::Integer(42))),
        false,
    );
    write_value(
        &mut service,
        0,
        domain,
        user,
        "Ratio",
        WireValue::Data(plist::to_binary(&PlistValue::Real(1.5))),
        false,
    );
    write_value(
        &mut service,
        0,
        domain,
        user,
        "Blob",
        WireValue::Data(plist::to_binary(&PlistValue::Data(vec![1, 2, 255]))),
        false,
    );
    write_value(
        &mut service,
        0,
        domain,
        user,
        "List",
        WireValue::Data(plist::to_binary(&PlistValue::Array(vec![
            PlistValue::String("a".to_string()),
            PlistValue::Integer(2),
            PlistValue::Bool(false),
        ]))),
        false,
    );
    write_value(
        &mut service,
        0,
        domain,
        user,
        "Map",
        WireValue::Data(plist::to_binary(&PlistValue::Dictionary(
            [("nested".to_string(), PlistValue::String("v".to_string()))]
                .into_iter()
                .collect(),
        ))),
        false,
    );
    write_value(
        &mut service,
        0,
        domain,
        user,
        "When",
        WireValue::Data(plist::to_binary(&PlistValue::Date(789_015_845.0))),
        false,
    );
    write_value(
        &mut service,
        0,
        domain,
        user,
        "DirectDate",
        WireValue::Date(789_015_845.0),
        false,
    );
    write_value(
        &mut service,
        0,
        domain,
        user,
        "Flag",
        WireValue::Bool(true),
        false,
    );

    let reply = reply_dict(
        &mut service,
        request(0, 1, domain, user, None, None, false),
    );
    assert_eq!(reply.get("Count"), Some(&PlistValue::Integer(42)));
    assert_eq!(reply.get("Ratio"), Some(&PlistValue::Real(1.5)));
    assert_eq!(
        reply.get("Blob"),
        Some(&PlistValue::Data(vec![1, 2, 255]))
    );
    assert_eq!(
        reply.get("List"),
        Some(&PlistValue::Array(vec![
            PlistValue::String("a".to_string()),
            PlistValue::Integer(2),
            PlistValue::Bool(false),
        ]))
    );
    assert!(matches!(reply.get("Map"), Some(PlistValue::Dictionary(map)) if map.get("nested").and_then(PlistValue::as_str) == Some("v")));
    assert_eq!(reply.get("When"), Some(&PlistValue::Date(789_015_845.0)));
    assert_eq!(
        reply.get("DirectDate"),
        Some(&PlistValue::Date(789_015_845.0))
    );
    assert_eq!(reply.get("Flag"), Some(&PlistValue::Bool(true)));

    // XML storage preserves the date type.
    let path = root
        .join("private")
        .join("var")
        .join("root")
        .join("Library")
        .join("Preferences")
        .join(format!("{domain}.plist"));
    let xml = fs::read_to_string(&path).unwrap();
    assert!(xml.contains("<date>2026-01-02T03:04:05Z</date>"), "{xml}");
    let parsed = plist::parse(xml.as_bytes()).unwrap();
    assert_eq!(
        parsed.get("When"),
        Some(&PlistValue::Date(789_015_845.0))
    );

    let _ = fs::remove_dir_all(root);
}

#[test]
fn global_byhost_and_any_user_preference_paths() {
    let root = temp_root("paths");
    let mut service = CfPrefsService::new(Some(root.clone()));

    write_value(
        &mut service,
        0,
        "NSGlobalDomain",
        Some("kCFPreferencesCurrentUser"),
        "GlobalKey",
        WireValue::String("global".to_string()),
        false,
    );
    let global_path = root
        .join("private")
        .join("var")
        .join("root")
        .join("Library")
        .join("Preferences")
        .join(".GlobalPreferences.plist");
    assert!(global_path.is_file());
    assert!(
        reply_dict(
            &mut service,
            request(
                0,
                1,
                "NSGlobalDomain",
                Some("kCFPreferencesCurrentUser"),
                None,
                None,
                false
            )
        )
        .get("GlobalKey")
        .and_then(PlistValue::as_str)
        == Some("global")
    );

    write_value(
        &mut service,
        0,
        "com.example.host",
        Some("kCFPreferencesCurrentUser"),
        "HostKey",
        WireValue::String("host".to_string()),
        true,
    );
    let host_path = root
        .join("private")
        .join("var")
        .join("root")
        .join("Library")
        .join("Preferences")
        .join("ByHost")
        .join(format!(
            "com.example.host.{SYNTHETIC_HOST_UUID}.plist"
        ));
    assert!(host_path.is_file());
    let host_reply = reply_dict(
        &mut service,
        request(
            0,
            1,
            "com.example.host",
            Some("kCFPreferencesCurrentUser"),
            None,
            None,
            true,
        ),
    );
    assert_eq!(
        host_reply.get("HostKey").and_then(PlistValue::as_str),
        Some("host")
    );
    // ByHost data is isolated from the non-ByHost domain.
    let plain = reply_dict(
        &mut service,
        request(
            0,
            1,
            "com.example.host",
            Some("kCFPreferencesCurrentUser"),
            None,
            None,
            false,
        ),
    );
    assert!(plain.is_empty());

    write_value(
        &mut service,
        0,
        "com.example.system",
        Some("kCFPreferencesAnyUser"),
        "SystemKey",
        WireValue::String("system".to_string()),
        false,
    );
    let system_path = root
        .join("Library")
        .join("Preferences")
        .join("com.example.system.plist");
    assert!(system_path.is_file());

    // Non-root current-user domains use the sandbox's /var/empty home.
    write_value(
        &mut service,
        501,
        "com.example.user",
        Some("kCFPreferencesCurrentUser"),
        "UserKey",
        WireValue::String("user".to_string()),
        false,
    );
    let user_path = root
        .join("private")
        .join("var")
        .join("empty")
        .join("Library")
        .join("Preferences")
        .join("com.example.user.plist");
    assert!(user_path.is_file());

    // Domain names cannot escape the Preferences directory.
    write_value(
        &mut service,
        0,
        "../../escape",
        Some("kCFPreferencesAnyUser"),
        "Key",
        WireValue::String("value".to_string()),
        false,
    );
    assert!(
        root.join("Library")
            .join("Preferences")
            .join(".._.._escape.plist")
            .is_file()
    );
    assert!(!root.join("escape.plist").exists());

    let _ = fs::remove_dir_all(root);
}

#[test]
fn whole_domain_write_delete_and_synchronize() {
    let root = temp_root("domain");
    let mut service = CfPrefsService::new(Some(root.clone()));
    let domain = "com.example.domain";
    let user = Some("kCFPreferencesCurrentUser");

    let entries = vec![
        ("A".to_string(), WireValue::String("one".to_string())),
        ("B".to_string(), WireValue::Int64(2)),
    ];
    let _ = call(
        &mut service,
        request(
            0,
            1,
            domain,
            user,
            None,
            Some(WireValue::Dictionary(entries.clone())),
            false,
        ),
    );
    let reply = reply_dict(&mut service, request(0, 1, domain, user, None, None, false));
    assert_eq!(reply.len(), 2);
    assert_eq!(reply.get("A").and_then(PlistValue::as_str), Some("one"));
    assert_eq!(reply.get("B"), Some(&PlistValue::Integer(2)));

    // Whole-domain write packed as binary plist data replaces the dictionary.
    let packed = plist::to_binary(&PlistValue::Dictionary(
        [("C".to_string(), PlistValue::Bool(true))]
            .into_iter()
            .collect(),
    ));
    let _ = call(
        &mut service,
        request(
            0,
            1,
            domain,
            user,
            None,
            Some(WireValue::Data(packed)),
            false,
        ),
    );
    let reply = reply_dict(&mut service, request(0, 1, domain, user, None, None, false));
    assert_eq!(reply.len(), 3);
    assert_eq!(reply.get("A").and_then(PlistValue::as_str), Some("one"));
    assert_eq!(reply.get("B"), Some(&PlistValue::Integer(2)));
    assert_eq!(reply.get("C"), Some(&PlistValue::Bool(true)));

    // Synchronize (operation 4) is an empty successful acknowledgement.
    let entries = call(&mut service, request(0, 4, domain, user, None, None, false));
    assert!(entries.is_empty());

    // Clearing a domain via operation 1 with a Null value and no key removes
    // the backing file.
    let path = root
        .join("private")
        .join("var")
        .join("root")
        .join("Library")
        .join("Preferences")
        .join(format!("{domain}.plist"));
    write_value(
        &mut service,
        0,
        domain,
        user,
        "Again",
        WireValue::String("value".to_string()),
        false,
    );
    let _ = call(
        &mut service,
        request(0, 1, domain, user, None, Some(WireValue::Null), false),
    );
    assert!(!path.exists());

    // `defaults delete <domain>` sends a whole-domain dictionary mapping
    // every key to Null; applying it removes the domain file.
    write_value(
        &mut service,
        0,
        domain,
        user,
        "D1",
        WireValue::String("one".to_string()),
        false,
    );
    write_value(
        &mut service,
        0,
        domain,
        user,
        "D2",
        WireValue::String("two".to_string()),
        false,
    );
    let _ = call(
        &mut service,
        request(
            0,
            1,
            domain,
            user,
            None,
            Some(WireValue::Dictionary(vec![
                ("D1".to_string(), WireValue::Null),
                ("D2".to_string(), WireValue::Null),
            ])),
            false,
        ),
    );
    assert!(!path.exists());

    // Deleting a whole domain via operation 2 also removes the backing file.
    write_value(
        &mut service,
        0,
        domain,
        user,
        "Again",
        WireValue::String("value".to_string()),
        false,
    );
    assert!(path.exists());
    let _ = call(&mut service, request(0, 2, domain, user, None, None, false));
    assert!(!path.exists());

    let _ = fs::remove_dir_all(root);
}

#[test]
fn malformed_and_unsupported_messages_are_rejected() {
    let root = temp_root("malformed");
    let mut service = CfPrefsService::new(Some(root.clone()));

    let mut bad = request(
        0,
        1,
        "com.example.bad",
        Some("kCFPreferencesCurrentUser"),
        None,
        None,
        false,
    );
    bad.bytes.truncate(10);
    assert_absent(service.handle_rpc(bad));

    // Valid Mach framing but not a CPX payload.
    let mut not_cpx = request(
        0,
        1,
        "com.example.bad",
        Some("kCFPreferencesCurrentUser"),
        None,
        None,
        false,
    );
    not_cpx.bytes[24..].fill(b'x');
    assert_absent(service.handle_rpc(not_cpx));

    // Missing domain is rejected as a malformed protocol message.
    let payload = wire::encode_dictionary(&[(
        "CFPreferencesOperation".to_string(),
        WireValue::Int64(1),
    )]);
    let missing_domain = CfPrefsRpcRequest {
        node: 42,
        pid: 1000,
        uid: 0,
        euid: 0,
        header_id: 0x4000_0000,
        bytes: wire::build_mach_reply(0x4000_0000, &payload),
        port_gids: Vec::new(),
        ool_memory: Vec::new(),
    };
    assert_absent(service.handle_rpc(missing_domain));

    let _ = fs::remove_dir_all(root);
}

#[test]
fn service_tracks_data_root_and_releases_nodes() {
    let root = Path::new("relative-root");
    let service = CfPrefsService::new(None).with_data_root(Some(root.to_path_buf()));
    assert_eq!(service.data_root(), Some(&root.to_path_buf()));
    let mut service = CfPrefsService::new(Some(root.to_path_buf()));
    service.release_node(42);
    let _ = service.handle_rpc(request(
        0,
        4,
        "com.example.noop",
        Some("kCFPreferencesCurrentUser"),
        None,
        None,
        false,
    ));
    service.release_node(42);

    // Without a Data root the broker keeps an in-memory overlay.
    let mut volatile = CfPrefsService::new(None);
    write_value(
        &mut volatile,
        0,
        "com.example.volatile",
        Some("kCFPreferencesCurrentUser"),
        "Key",
        WireValue::String("value".to_string()),
        false,
    );
    let reply = reply_dict(
        &mut volatile,
        request(
            0,
            1,
            "com.example.volatile",
            Some("kCFPreferencesCurrentUser"),
            None,
            None,
            false,
        ),
    );
    assert_eq!(reply.get("Key").and_then(PlistValue::as_str), Some("value"));
}
