//! Synthetic async IOKit notifications: interest registration delivery,
//! matching notification iterators, power/property/thermal/AC events,
//! RootDomainUserClient external methods and wake-port lifecycle cleanup.

use macsandbox_iokit::events::{
    KIO_MESSAGE_SERVICE_PROPERTY_CHANGE, KIO_MESSAGE_SYSTEM_HAS_POWERED_ON,
    KIO_MESSAGE_SYSTEM_WILL_SLEEP, KIOSERVICE_MATCHED_NOTIFICATION_TYPE,
    OS_NOTIFICATION_MESSAGE_ID, notification_message_type,
};
use macsandbox_iokit::plist::{self, Dictionary, Value};
use macsandbox_iokit::{
    Iokit, KIORETURN_UNSUPPORTED, PERIODIC_NOTIFICATION_INTERVAL_NS, PowerEvent,
};

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_padded(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn header(bits: u32, size: u32, remote: u32, id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    put_u32(&mut out, bits);
    put_u32(&mut out, size);
    put_u32(&mut out, remote);
    put_u32(&mut out, 0x1003);
    put_u32(&mut out, 0);
    put_u32(&mut out, id);
    out
}

fn simple_request(id: u32, remote: u32, body: &[u8]) -> Vec<u8> {
    let size = 32 + body.len();
    let mut out = header(0x1513, size as u32, remote, id);
    out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    out.extend_from_slice(body);
    out
}

fn no_arg_request(id: u32, remote: u32) -> Vec<u8> {
    header(0x1513, 24, remote, id)
}

fn push_cstring(out: &mut Vec<u8>, text: &str) {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    put_u32(out, 0);
    put_u32(out, bytes.len() as u32);
    push_padded(out, &bytes);
}

fn port_desc(name: u32, disposition: u32) -> Vec<u8> {
    let mut out = Vec::new();
    put_u32(&mut out, name);
    put_u32(&mut out, 0);
    put_u32(&mut out, disposition << 16);
    out
}

fn ool_desc(address: u64, size: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&address.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 1]);
    put_u32(&mut out, size);
    out
}

fn complex_request(id: u32, remote: u32, descs: &[Vec<u8>], body: &[u8]) -> Vec<u8> {
    let desc_len: usize = descs.iter().map(Vec::len).sum();
    let size = 28 + desc_len + 8 + body.len();
    let mut out = header(0x8000_1513, size as u32, remote, id);
    put_u32(&mut out, descs.len() as u32);
    for desc in descs {
        out.extend_from_slice(desc);
    }
    out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    out.extend_from_slice(body);
    out
}

fn matching_bin(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut dict = Dictionary::new();
    for (k, v) in pairs {
        dict.insert((*k).to_string(), Value::String((*v).to_string()));
    }
    plist::to_binary(&Value::Dictionary(dict))
}

fn match_service(io: &mut Iokit, pairs: &[(&str, &str)]) -> u32 {
    let blob = matching_bin(pairs);
    let mut body = Vec::new();
    put_u32(&mut body, blob.len() as u32);
    push_padded(&mut body, &blob);
    let reply = io.handle_mig(&simple_request(2880, 0x101, &body));
    u32::from_le_bytes(reply[28..32].try_into().unwrap())
}

fn register_interest(
    io: &mut Iokit,
    service: u32,
    interest_type: &str,
    wake_port: u32,
    reference: &[u64],
) -> u32 {
    let mut body = Vec::new();
    push_cstring(&mut body, interest_type);
    put_u32(&mut body, reference.len() as u32);
    for value in reference {
        put_u64(&mut body, *value);
    }
    let reply = io.handle_mig(&complex_request(
        2869,
        service,
        &[port_desc(wake_port, 19)],
        &body,
    ));
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 2969);
    u32::from_le_bytes(reply[28..32].try_into().unwrap())
}

fn open_service(io: &mut Iokit, service: u32) -> u32 {
    let descs = vec![port_desc(0x0203, 19), ool_desc(0, 0)];
    let mut body = Vec::new();
    put_u32(&mut body, 0); // connect_type
    body.extend_from_slice(&[0u8; 8]);
    put_u32(&mut body, 0); // properties count
    let reply = io.handle_mig(&complex_request(2862, service, &descs, &body));
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 2962);
    u32::from_le_bytes(reply[28..32].try_into().unwrap())
}

fn connect_call(
    io: &mut Iokit,
    conn: u32,
    selector: u32,
    scalars: &[u64],
) -> (u32, Vec<u64>, Vec<u8>) {
    let mut body = Vec::new();
    put_u32(&mut body, selector);
    put_u32(&mut body, scalars.len() as u32);
    for value in scalars {
        put_u64(&mut body, *value);
    }
    put_u32(&mut body, 0); // inband input
    put_u64(&mut body, 0); // ool input
    put_u64(&mut body, 0); // ool input size
    put_u32(&mut body, 64); // inband output capacity
    put_u32(&mut body, 4); // scalar output capacity
    put_u64(&mut body, 0); // ool output
    put_u64(&mut body, 0); // ool output size
    let reply = io.handle_mig(&simple_request(2865, conn, &body));
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 2965);
    let ret = u32::from_le_bytes(reply[32..36].try_into().unwrap());
    if ret != 0 {
        return (ret, Vec::new(), Vec::new());
    }
    let data = &reply[36..];
    let inband_len = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    let inband = data[4..4 + inband_len].to_vec();
    let mut pos = 4 + ((inband_len + 3) & !3);
    let scalar_len = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let mut scalars_out = Vec::new();
    for _ in 0..scalar_len {
        scalars_out.push(u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap()));
        pos += 8;
    }
    (0, scalars_out, inband)
}

#[test]
fn power_events_are_delivered_to_interest_clients() {
    let mut io = Iokit::new();
    let root = match_service(&mut io, &[("IOProviderClass", "IOPMrootDomain")]);
    let notifier = register_interest(
        &mut io,
        root,
        "IOAppPowerStateInterest",
        0x777,
        &[0x11, 0x22],
    );
    assert_ne!(notifier, 0);
    assert_eq!(io.notification_count(), 1);

    assert_eq!(io.post_power_event(PowerEvent::SystemWillSleep), 1);
    let pending = io.take_notifications();
    assert_eq!(pending.len(), 1);
    let note = &pending[0];
    assert_eq!(note.wake_port, 0x777);
    assert_eq!(note.message_type, KIO_MESSAGE_SYSTEM_WILL_SLEEP);
    assert_eq!(note.provider_port, Some(root));
    assert_eq!(note.reference, vec![0x11, 0x22]);
    assert_eq!(note.bytes.len(), 124);
    assert_eq!(
        u32::from_le_bytes(note.bytes[0..4].try_into().unwrap()),
        0x8000_1113
    );
    assert_eq!(
        i32::from_le_bytes(note.bytes[20..24].try_into().unwrap()),
        OS_NOTIFICATION_MESSAGE_ID
    );
    assert_eq!(
        notification_message_type(&note.bytes),
        Some(KIO_MESSAGE_SYSTEM_WILL_SLEEP)
    );
    // Message reference is zero padded to 8 words and content carries type.
    assert_eq!(
        u64::from_le_bytes(note.bytes[48..56].try_into().unwrap()),
        0x11
    );
    assert_eq!(
        u64::from_le_bytes(note.bytes[56..64].try_into().unwrap()),
        0x22
    );
    assert_eq!(
        u64::from_le_bytes(note.bytes[64..72].try_into().unwrap()),
        0
    );
    assert_eq!(
        u32::from_le_bytes(note.bytes[112..116].try_into().unwrap()),
        KIO_MESSAGE_SYSTEM_WILL_SLEEP
    );

    // Root domain property reflects the sleep transition.
    let entry = io.entry_for_port(root).unwrap();
    assert_eq!(
        io.registry
            .entry(entry)
            .unwrap()
            .properties
            .get("PowerManagementState")
            .and_then(Value::as_i64),
        Some(1)
    );
    assert!(io.post_power_event(PowerEvent::SystemHasPoweredOn) == 1);
    let note = io.take_notifications().pop().unwrap();
    assert_eq!(note.message_type, KIO_MESSAGE_SYSTEM_HAS_POWERED_ON);
    assert_eq!(
        io.registry
            .entry(entry)
            .unwrap()
            .properties
            .get("PowerManagementState")
            .and_then(Value::as_i64),
        Some(0)
    );

    // No notifier on an unrelated service receives IOPMrootDomain events.
    let battery = match_service(&mut io, &[("IOProviderClass", "AppleSmartBattery")]);
    register_interest(&mut io, battery, "IOGeneralInterest", 0x888, &[]);
    assert_eq!(io.post_power_event(PowerEvent::CanSystemSleep), 1);
    let pending = io.take_notifications();
    assert_eq!(pending[0].wake_port, 0x777);
}

#[test]
fn property_thermal_ac_battery_and_clamshell_events() {
    let mut io = Iokit::new();
    let root = match_service(&mut io, &[("IOProviderClass", "IOPMrootDomain")]);
    let battery = match_service(&mut io, &[("IOProviderClass", "AppleSmartBattery")]);
    let ac = match_service(&mut io, &[("IOProviderClass", "AppleACAdapter")]);
    let smc = match_service(&mut io, &[("IOProviderClass", "AppleSMC")]);
    let cpu = match_service(&mut io, &[("IOProviderClass", "AppleARMCPU")]);
    register_interest(&mut io, root, "IOGeneralInterest", 0x101, &[1]);
    register_interest(&mut io, battery, "IOGeneralInterest", 0x102, &[2]);
    register_interest(&mut io, ac, "IOGeneralInterest", 0x103, &[3]);
    register_interest(&mut io, smc, "IOGeneralInterest", 0x104, &[4]);
    register_interest(&mut io, cpu, "IOGeneralInterest", 0x105, &[5]);

    assert_eq!(io.set_clamshell_state(true), 1);
    let note = io.take_notifications().pop().unwrap();
    assert_eq!(note.wake_port, 0x101);
    assert_eq!(note.message_type, KIO_MESSAGE_SERVICE_PROPERTY_CHANGE);
    let root_entry = io.entry_for_port(root).unwrap();
    assert_eq!(
        io.registry
            .entry(root_entry)
            .unwrap()
            .properties
            .get("AppleClamshellState")
            .and_then(Value::as_bool),
        Some(true)
    );

    // AC + battery both fire property-change notifications.
    assert_eq!(io.set_ac_online(false), 2);
    let mut ports: Vec<u32> = io
        .take_notifications()
        .iter()
        .map(|n| n.wake_port)
        .collect();
    ports.sort_unstable();
    assert_eq!(ports, vec![0x102, 0x103]);
    let battery_entry = io.entry_for_port(battery).unwrap();
    let props = &io.registry.entry(battery_entry).unwrap().properties;
    assert_eq!(
        props.get("ExternalConnected").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        props.get("IsCharging").and_then(Value::as_bool),
        Some(false)
    );

    assert_eq!(io.set_battery_state(42, true, true), 2);
    let notes = io.take_notifications();
    assert_eq!(notes.len(), 2);
    assert!(
        notes
            .iter()
            .all(|n| n.message_type == KIO_MESSAGE_SERVICE_PROPERTY_CHANGE)
    );
    let props = &io.registry.entry(battery_entry).unwrap().properties;
    assert_eq!(
        props.get("CurrentCapacity").and_then(Value::as_i64),
        Some(42)
    );
    assert_eq!(props.get("IsCharging").and_then(Value::as_bool), Some(true));
    assert_eq!(
        props.get("ExternalConnected").and_then(Value::as_bool),
        Some(true)
    );

    // Thermal event updates SMC override and READ_KEY sees it.
    assert_eq!(io.set_thermal_level(55), 1);
    let note = io.take_notifications().pop().unwrap();
    assert_eq!(note.wake_port, 0x104);
    let open = open_service(&mut io, smc);
    let key = u64::from(u32::from_be_bytes(*b"TC0P"));
    let mut body = Vec::new();
    put_u32(&mut body, 3); // READ_KEY
    put_u32(&mut body, 1);
    put_u64(&mut body, key);
    put_u32(&mut body, 0); // inband input
    put_u64(&mut body, 0);
    put_u64(&mut body, 0);
    put_u32(&mut body, 64);
    put_u32(&mut body, 4);
    put_u64(&mut body, 0);
    put_u64(&mut body, 0);
    let reply = io.handle_mig(&simple_request(2865, open, &body));
    let data = &reply[36..];
    let inband_len = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    let value = &data[4..4 + inband_len];
    assert_eq!(i16::from_le_bytes([value[0], value[1]]), 55);

    // CPU load property change.
    assert_eq!(io.set_cpu_load(750), 1);
    let note = io.take_notifications().pop().unwrap();
    assert_eq!(note.wake_port, 0x105);
    let cpu_entry = io.entry_for_port(cpu).unwrap();
    assert_eq!(
        io.registry
            .entry(cpu_entry)
            .unwrap()
            .properties
            .get("IOReportCPUUsagePermille")
            .and_then(Value::as_i64),
        Some(750)
    );
}

#[test]
fn matching_notification_iterator_and_later_publish_ping() {
    let mut io = Iokit::new();
    let dict = plist::to_binary(&Value::Dictionary(Dictionary::from([(
        "IOProviderClass".to_string(),
        Value::String("IOMedia".into()),
    )])));
    // Use the binary matching variant (2884) with OSSerialize matching.
    let mut body = Vec::new();
    push_cstring(&mut body, "IOServiceMatched");
    put_u32(&mut body, dict.len() as u32);
    push_padded(&mut body, &dict);
    put_u32(&mut body, 1); // reference count
    put_u64(&mut body, 0xabc);
    let req = complex_request(2884, 0x101, &[port_desc(0x222, 19)], &body);
    let reply = io.handle_mig(&req);
    let notifier = u32::from_le_bytes(reply[28..32].try_into().unwrap());
    assert_ne!(notifier, 0);
    assert!(
        io.take_notifications().is_empty(),
        "initial matches stay in iterator"
    );

    let mut names = Vec::new();
    loop {
        let reply = io.handle_mig(&no_arg_request(2802, notifier));
        if u32::from_le_bytes(reply[4..8].try_into().unwrap()) == 36 {
            break;
        }
        let port = u32::from_le_bytes(reply[28..32].try_into().unwrap());
        let entry = io.entry_for_port(port).unwrap();
        names.push(io.registry.entry(entry).unwrap().name.clone());
    }
    assert_eq!(
        names,
        vec![
            "disk0",
            "disk0s1",
            "disk0s1s1",
            "disk3",
            "disk3s1",
            "disk3s1s1",
            "disk3s5"
        ]
    );
    assert_eq!(io.notification_count(), 1);

    // A new matching service uses the registry entry id for notification.
    let new_entry = io.registry.add_entry(
        "disk9",
        "IOMedia",
        Dictionary::from([("BSD Name".to_string(), Value::String("disk9".into()))]),
    );
    io.registry.link_service(new_entry, 1);
    assert_eq!(io.notify_new_service(new_entry), 1);
    let note = io.take_notifications().pop().unwrap();
    assert_eq!(note.wake_port, 0x222);
    assert_eq!(note.message_type, KIOSERVICE_MATCHED_NOTIFICATION_TYPE);
    assert_eq!(note.reference, vec![0xabc]);
    // Simple message with OSNotificationHeader64.
    assert_eq!(
        u32::from_le_bytes(note.bytes[0..4].try_into().unwrap()),
        0x1113
    );
    assert_eq!(notification_message_type(&note.bytes), Some(101));
    let reply = io.handle_mig(&no_arg_request(2802, notifier));
    let port = u32::from_le_bytes(reply[28..32].try_into().unwrap());
    assert_eq!(
        io.registry
            .entry(io.entry_for_port(port).unwrap())
            .unwrap()
            .name,
        "disk9"
    );

    // Termination notifies registered terminate matching iterators once.
    let mut body = Vec::new();
    push_cstring(&mut body, "IOServiceTerminate");
    put_u32(&mut body, dict.len() as u32);
    push_padded(&mut body, &dict);
    put_u32(&mut body, 0);
    let req = complex_request(2884, 0x101, &[port_desc(0x223, 19)], &body);
    let reply = io.handle_mig(&req);
    let term_notifier = u32::from_le_bytes(reply[28..32].try_into().unwrap());
    assert_ne!(term_notifier, 0);
    let _ = io.handle_mig(&no_arg_request(2802, term_notifier)); // arms
    assert_eq!(io.post_service_terminated(new_entry), 1);
    let note = io.take_notifications().pop().unwrap();
    assert_eq!(note.wake_port, 0x223);
    assert_eq!(note.message_type, 102);
    assert_eq!(io.post_service_terminated(new_entry), 0);
}

#[test]
fn root_domain_user_client_external_methods() {
    let mut io = Iokit::new();
    let root = match_service(&mut io, &[("IOProviderClass", "IOPMrootDomain")]);
    let conn = open_service(&mut io, root);

    assert_eq!(connect_call(&mut io, conn, 0, &[1, 2]).0, 0);
    let (ret, scalars, _) = connect_call(&mut io, conn, 1, &[1]);
    assert_eq!(ret, 0);
    assert_eq!(scalars, vec![2]);

    let (ret, scalars, _) = connect_call(&mut io, conn, 2, &[]);
    assert_eq!(ret, 0);
    assert_eq!(scalars, vec![0]);

    for selector in [3u32, 4] {
        assert_eq!(connect_call(&mut io, conn, selector, &[7]).0, 0);
    }
    assert_eq!(connect_call(&mut io, conn, 5, &[]).0, KIORETURN_UNSUPPORTED);
    assert_eq!(connect_call(&mut io, conn, 7, &[]).0, 0);
    assert_eq!(connect_call(&mut io, conn, 8, &[]).0, 0);
    assert_eq!(connect_call(&mut io, conn, 9, &[0xf]).0, 0);
    assert_eq!(connect_call(&mut io, conn, 10, &[]).0, 0);
    let (ret, scalars, _) = connect_call(&mut io, conn, 11, &[]);
    assert_eq!(ret, 0);
    assert_eq!(scalars, vec![0, 0]);
    assert_eq!(connect_call(&mut io, conn, 12, &[1]).0, 0);
    assert_eq!(connect_call(&mut io, conn, 15, &[1]).0, 0);
    let (ret, scalars, _) = connect_call(&mut io, conn, 17, &[]);
    assert_eq!(ret, 0);
    assert_eq!(scalars, vec![1]);
    assert_eq!(connect_call(&mut io, conn, 18, &[0]).0, 0);

    let root_entry = io.entry_for_port(root).unwrap();
    let props = &io.registry.entry(root_entry).unwrap().properties;
    assert_eq!(props.get("Aggressiveness").and_then(Value::as_i64), Some(2));
    assert_eq!(
        props
            .get("AppleClamshellCausesSleep")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        props.get("DisplayPowerOn").and_then(Value::as_bool),
        Some(true)
    );
    assert!(
        props
            .get("UserActivityLevel")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            > 0
    );
}

#[test]
fn platform_registry_surface_for_early_daemons() {
    let io = Iokit::new();
    for (path, class) in [
        ("IODeviceTree:/arm-io/sep", "AppleARMIODevice"),
        ("IODeviceTree:/arm-io/aop", "AppleARMIODevice"),
        ("IODeviceTree:/arm-io/smc", "AppleARMIODevice"),
        ("IODeviceTree:/arm-io/uart0", "AppleUART"),
        ("IODeviceTree:/arm-io/pmgr", "ApplePMGR"),
        ("IODeviceTree:/options", "IODeviceTree"),
        ("IODeviceTree:/product", "IODeviceTree"),
    ] {
        let id = io
            .registry
            .entry_from_path(path)
            .unwrap_or_else(|| panic!("missing {path}"));
        let entry = io.registry.entry(id).unwrap();
        assert_eq!(entry.class, class, "class of {path}");
        assert!(entry.properties.contains_key("compatible"));
        // STUB(windowserver): device-tree arm-io children expose OSData
        // compatible (for IOMobileFramebuffer); other DT nodes keep arrays.
        if path.starts_with("IODeviceTree:/arm-io/") {
            assert!(matches!(
                entry.properties.get("compatible"),
                Some(Value::Data(_))
            ));
        } else {
            assert!(matches!(
                entry.properties.get("compatible"),
                Some(Value::Array(_))
            ));
        }
        if entry.properties.contains_key("reg") {
            assert!(matches!(entry.properties.get("reg"), Some(Value::Data(_))));
        }
        if entry.properties.contains_key("interrupts") {
            assert!(matches!(
                entry.properties.get("interrupts"),
                Some(Value::Data(_))
            ));
        }
    }
    // Service-plane platform devices.
    let platform_control = io
        .registry
        .matching_service(&Dictionary::from([(
            "IOProviderClass".to_string(),
            Value::String("IOPlatformControl".into()),
        )]))
        .expect("IOPlatformControl");
    let entry = io.registry.entry(platform_control).unwrap();
    assert_eq!(entry.class, "IOPlatformControl");
    assert!(matches!(
        entry.properties.get("power-states"),
        Some(Value::Array(_))
    ));

    let interrupt_controller = io
        .registry
        .matching_service(&Dictionary::from([(
            "IOProviderClass".to_string(),
            Value::String("IOInterruptController".into()),
        )]))
        .expect("IOInterruptController");
    let entry = io.registry.entry(interrupt_controller).unwrap();
    assert_eq!(
        entry
            .properties
            .get("interrupt-controller")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        entry
            .properties
            .get("#interrupt-cells")
            .and_then(Value::as_i64),
        Some(3)
    );

    let aop = io
        .registry
        .matching_service(&Dictionary::from([(
            "IOProviderClass".to_string(),
            Value::String("AppleAOP".into()),
        )]))
        .expect("AppleAOP");
    assert_eq!(io.registry.entry(aop).unwrap().name, "AppleAOP");
    let dart = io
        .registry
        .matching_service(&Dictionary::from([(
            "IOProviderClass".to_string(),
            Value::String("AppleDART".into()),
        )]))
        .expect("AppleDART");
    assert_eq!(io.registry.entry(dart).unwrap().class, "AppleDART");

    // Battery and AC adapter expose rich typed properties.
    let battery = io
        .registry
        .matching_service(&Dictionary::from([(
            "IOProviderClass".to_string(),
            Value::String("AppleSmartBattery".into()),
        )]))
        .expect("battery");
    let props = &io.registry.entry(battery).unwrap().properties;
    assert!(matches!(
        props.get("ExternalConnected"),
        Some(Value::Bool(_))
    ));
    assert!(matches!(
        props.get("CurrentCapacity"),
        Some(Value::Integer(_))
    ));
    assert!(matches!(props.get("Serial"), Some(Value::String(_))));
    assert_eq!(
        props.get("BatteryHealth").and_then(Value::as_str),
        Some("Good")
    );
    let ac = io
        .registry
        .matching_service(&Dictionary::from([(
            "IOProviderClass".to_string(),
            Value::String("AppleACAdapter".into()),
        )]))
        .expect("AC adapter");
    assert_eq!(
        io.registry
            .entry(ac)
            .unwrap()
            .properties
            .get("ACPresent")
            .and_then(Value::as_bool),
        Some(true)
    );

    // IOMedia nodes mirror the synthetic /dev/disk* devices and geometry.
    let media: Vec<_> = io
        .registry
        .matching_services(&Dictionary::from([(
            "IOProviderClass".to_string(),
            Value::String("IOMedia".into()),
        )]))
        .into_iter()
        .map(|id| io.registry.entry(id).unwrap().clone())
        .collect();
    let names: Vec<&str> = media
        .iter()
        .map(|entry| {
            entry
                .properties
                .get("BSD Name")
                .and_then(Value::as_str)
                .unwrap()
        })
        .collect();
    assert_eq!(
        names,
        vec![
            "disk0",
            "disk0s1",
            "disk0s1s1",
            "disk3",
            "disk3s1",
            "disk3s1s1",
            "disk3s5"
        ]
    );
    let by_name = |name: &str| {
        media
            .iter()
            .find(|entry| entry.properties.get("BSD Name").and_then(Value::as_str) == Some(name))
            .unwrap()
    };
    assert_eq!(
        by_name("disk0")
            .properties
            .get("Size")
            .and_then(Value::as_i64),
        Some(33_554_432i64 * 4096)
    );
    assert_eq!(
        by_name("disk3")
            .properties
            .get("Size")
            .and_then(Value::as_i64),
        Some(32_000_000i64 * 4096)
    );
    assert_eq!(
        by_name("disk3s1s1")
            .properties
            .get("Mount Point")
            .and_then(Value::as_str),
        Some("/")
    );
    assert_eq!(
        by_name("disk3s5")
            .properties
            .get("Mount Point")
            .and_then(Value::as_str),
        Some("/System/Volumes/Data")
    );
    assert_eq!(
        by_name("disk3s5")
            .properties
            .get("Volume Name")
            .and_then(Value::as_str),
        Some("Data")
    );
    assert_eq!(
        by_name("disk3s1s1")
            .properties
            .get("Content")
            .and_then(Value::as_str),
        Some("Apple_APFS")
    );
    assert!(matches!(
        by_name("disk0").properties.get("IOMediaIcon"),
        Some(Value::Dictionary(_))
    ));
    assert_eq!(
        by_name("disk0")
            .properties
            .get("Whole")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        by_name("disk0")
            .properties
            .get("BSD Major")
            .and_then(Value::as_i64),
        Some(4)
    );
}

fn register_iomfb_notification_port(
    io: &mut Iokit,
    conn: u32,
    notification_type: u32,
    port: u32,
    reference: u64,
) {
    let mut body = Vec::new();
    put_u32(&mut body, notification_type);
    put_u64(&mut body, reference);
    let reply = io.handle_mig(&complex_request(
        2867,
        conn,
        &[port_desc(port, 20)],
        &body,
    ));
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 2967);
    assert_eq!(u32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
}

fn enable_iomfb_callback(
    io: &mut Iokit,
    conn: u32,
    callback: u64,
    refcon: u64,
    notification_type: u32,
) {
    let (ret, _, _) = connect_call(
        io,
        conn,
        72,
        &[callback, refcon, u64::from(notification_type), 0],
    );
    assert_eq!(ret, 0);
}

#[test]
fn iomobile_framebuffer_keeps_multiple_notifications_and_delivers_hotplug() {
    let mut io = Iokit::new();
    let fb = match_service(&mut io, &[("IOProviderClass", "IOMobileFramebuffer")]);
    let fb_entry = io.entry_for_port(fb).unwrap();
    let conn = open_service(&mut io, fb);

    register_iomfb_notification_port(&mut io, conn, 0, 0x701, 0);
    register_iomfb_notification_port(&mut io, conn, 7, 0x702, 0);
    register_iomfb_notification_port(&mut io, conn, 9, 0x703, 0);
    assert!(io.take_notifications().is_empty());

    // Selector 72 registers callbacks per type; only enabling type 0 emits the
    // synthetic display-connected notification.
    enable_iomfb_callback(&mut io, conn, 0x1b61bfee8, 0x10000519170, 9);
    enable_iomfb_callback(&mut io, conn, 0x1b61bfdb4, 0x10000519170, 7);
    assert!(io.take_notifications().is_empty());
    enable_iomfb_callback(&mut io, conn, 0x1b61bf8f0, 0x10000519170, 0);

    let notes = io.take_notifications();
    assert_eq!(notes.len(), 1);
    let note = &notes[0];
    assert_eq!(note.wake_port, 0x701);
    assert_eq!(note.message_type, 150);
    assert_eq!(note.bytes.len(), 116);
    assert_eq!(u32::from_le_bytes(note.bytes[0..4].try_into().unwrap()), 0x13);
    assert_eq!(i32::from_le_bytes(note.bytes[20..24].try_into().unwrap()), 53);
    assert_eq!(u32::from_le_bytes(note.bytes[24..28].try_into().unwrap()), 20);
    assert_eq!(u32::from_le_bytes(note.bytes[28..32].try_into().unwrap()), 150);
    assert_eq!(
        u64::from_le_bytes(note.bytes[40..48].try_into().unwrap()),
        0x1b61bf8f0
    );
    assert_eq!(
        u64::from_le_bytes(note.bytes[48..56].try_into().unwrap()),
        0x10000519170
    );
    assert_eq!(u32::from_le_bytes(note.bytes[96..100].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(note.bytes[100..108].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(note.bytes[108..116].try_into().unwrap()), 0);

    // Other enabled types retain their own ports, callbacks, and argument layout.
    assert_eq!(io.post_framebuffer_notification(fb_entry, 9, 0, &[]), 1);
    let note = io.take_notifications().pop().unwrap();
    assert_eq!(note.wake_port, 0x703);
    assert_eq!(note.bytes.len(), 100);
    assert_eq!(
        u64::from_le_bytes(note.bytes[40..48].try_into().unwrap()),
        0x1b61bfee8
    );

    assert_eq!(
        io.post_framebuffer_notification(fb_entry, 7, 0, &[1, 2, 3, 4, 5]),
        1
    );
    let note = io.take_notifications().pop().unwrap();
    assert_eq!(note.wake_port, 0x702);
    assert_eq!(note.bytes.len(), 140);
    assert_eq!(
        u64::from_le_bytes(note.bytes[40..48].try_into().unwrap()),
        0x1b61bfdb4
    );
    assert_eq!(u64::from_le_bytes(note.bytes[132..140].try_into().unwrap()), 5);

    // Disabling a callback stops that type without disturbing the others.
    enable_iomfb_callback(&mut io, conn, 0, 0, 9);
    assert_eq!(io.post_framebuffer_notification(fb_entry, 9, 0, &[]), 0);
    assert_eq!(io.post_framebuffer_notification(fb_entry, 0, 0, &[1, 0]), 1);
    assert_eq!(io.take_notifications().pop().unwrap().wake_port, 0x701);

    // A callback registered before its port still receives the first event
    // once the port arrives, while the already-notified client is not repeated.
    let conn2 = open_service(&mut io, fb);
    enable_iomfb_callback(&mut io, conn2, 0xabc0, 0xdef0, 0);
    assert!(io.take_notifications().is_empty());
    register_iomfb_notification_port(&mut io, conn2, 0, 0x705, 0);
    let notes = io.take_notifications();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].wake_port, 0x705);
    assert_eq!(
        u64::from_le_bytes(notes[0].bytes[40..48].try_into().unwrap()),
        0xabc0
    );
    assert_eq!(
        u64::from_le_bytes(notes[0].bytes[48..56].try_into().unwrap()),
        0xdef0
    );
}

#[test]
fn wake_port_death_and_periodic_tick_cleanup() {
    let mut io = Iokit::new();
    let root = match_service(&mut io, &[("IOProviderClass", "IOPMrootDomain")]);
    register_interest(&mut io, root, "IOGeneralInterest", 0x501, &[]);
    register_interest(&mut io, root, "IOGeneralInterest", 0x502, &[]);
    assert_eq!(io.notification_count(), 2);

    // Periodic tick only fires once per interval and queues property changes.
    assert_eq!(io.tick(0), 0);
    assert_eq!(io.tick(PERIODIC_NOTIFICATION_INTERVAL_NS), 2);
    assert_eq!(io.take_notifications().len(), 2);
    assert_eq!(io.tick(PERIODIC_NOTIFICATION_INTERVAL_NS + 1), 0);

    // Releasing one wake port removes only its registration.
    assert_eq!(io.release_wake_port(0x501), 1);
    assert_eq!(io.notification_count(), 1);
    assert_eq!(io.post_power_event(PowerEvent::CanSystemSleep), 1);
    let note = io.take_notifications().pop().unwrap();
    assert_eq!(note.wake_port, 0x502);

    // Pruning dead ports drops the remaining registration.
    assert_eq!(io.prune_wake_ports(|port| port == 0x501), 1);
    assert_eq!(io.notification_count(), 0);
    assert_eq!(io.post_power_event(PowerEvent::SystemWillSleep), 0);
}
