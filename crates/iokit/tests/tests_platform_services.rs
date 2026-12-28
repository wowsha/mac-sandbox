//! Expanded synthetic platform/power IOKit services: device-tree identity,
//! PMGR/arm-io, AppleSMC keys and power-root-domain properties.

use macsandbox_iokit::plist::{self, Dictionary, Value};
use macsandbox_iokit::{Iokit, KIORETURN_NOT_FOUND};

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
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 2980);
    u32::from_le_bytes(reply[28..32].try_into().unwrap())
}

fn open_smc(io: &mut Iokit) -> (u32, u32) {
    let service = match_service(io, &[("IOProviderClass", "AppleSMC")]);
    let descs = vec![port_desc(0x203, 19)];
    let mut body = Vec::new();
    put_u32(&mut body, 0);
    body.extend_from_slice(&[0u8; 8]);
    put_u32(&mut body, 0);
    let reply = io.handle_mig(&complex_request(2862, service, &descs, &body));
    let conn = u32::from_le_bytes(reply[28..32].try_into().unwrap());
    (service, conn)
}

fn smc_call(io: &mut Iokit, conn: u32, selector: u32, scalars: &[u64]) -> Vec<u8> {
    let mut body = Vec::new();
    put_u32(&mut body, selector);
    put_u32(&mut body, scalars.len() as u32);
    for s in scalars {
        put_u64(&mut body, *s);
    }
    put_u32(&mut body, 0); // inband input count
    put_u64(&mut body, 0);
    put_u64(&mut body, 0);
    put_u32(&mut body, 64);
    put_u32(&mut body, 4);
    put_u64(&mut body, 0);
    put_u64(&mut body, 0);
    io.handle_mig(&simple_request(2865, conn, &body))
}

#[test]
fn platform_device_tree_and_pmgr_registry_entries() {
    let io = Iokit::new();
    let dt = io
        .registry
        .entry_from_path("IODeviceTree:/")
        .expect("device-tree root");
    let dt_entry = io.registry.entry(dt).unwrap();
    assert_eq!(dt_entry.class, "IOPlatformExpertDevice");
    assert_eq!(
        dt_entry
            .properties
            .get("IOPlatformUUID")
            .and_then(Value::as_str),
        Some("A1B2C3D4-E5F6-4711-8899-AABBCCDDEEFF")
    );
    assert_eq!(
        dt_entry
            .properties
            .get("platform-uuid")
            .and_then(Value::as_str),
        Some("A1B2C3D4-E5F6-4711-8899-AABBCCDDEEFF")
    );
    assert_eq!(
        dt_entry.properties.get("board-id").and_then(Value::as_str),
        Some("Mac-0000000000000001")
    );
    assert_eq!(
        dt_entry
            .properties
            .get("target-type")
            .and_then(Value::as_str),
        Some("VirtualMac2,1")
    );
    assert_eq!(
        dt_entry
            .properties
            .get("IOPlatformSerialNumber")
            .and_then(Value::as_str),
        Some("C02VIRTUAL001")
    );

    let pmgr = io
        .registry
        .entry_from_path("IODeviceTree:/arm-io/pmgr")
        .expect("pmgr device-tree node");
    assert_eq!(io.registry.entry(pmgr).unwrap().class, "ApplePMGR");
    assert!(io.registry.class_conforms("ApplePMGR", "AppleARMIODevice"));
    assert!(io.registry.class_conforms("ApplePMGR", "IOService"));

    let arm_io = io.registry.entry_from_path("IODeviceTree:/arm-io").unwrap();
    assert_eq!(
        io.registry
            .entry(arm_io)
            .unwrap()
            .properties
            .get("name")
            .and_then(Value::as_str),
        Some("arm-io")
    );

    // Matching ApplePMGR works through both IOService and DT plane entries.
    let matched = io
        .registry
        .matching_service(&Dictionary::from([(
            "IOProviderClass".to_string(),
            Value::String("ApplePMGR".to_string()),
        )]))
        .expect("ApplePMGR service");
    assert_eq!(io.registry.entry(matched).unwrap().name, "ApplePMGR");

    // CPU service properties.
    let cpu = io
        .registry
        .entry_from_path("IOService:/AppleARMPE/cpu0")
        .expect("cpu service");
    assert_eq!(
        io.registry
            .entry(cpu)
            .unwrap()
            .properties
            .get("IOClass")
            .and_then(Value::as_str),
        Some("AppleARMCPU")
    );
    assert_eq!(
        io.registry
            .entry(cpu)
            .unwrap()
            .properties
            .get("timebase-frequency")
            .and_then(Value::as_i64),
        Some(24_000_000)
    );
}

#[test]
fn power_root_domain_properties_and_class() {
    let mut io = Iokit::new();
    let service = match_service(&mut io, &[("IOProviderClass", "IOPMrootDomain")]);
    let entry_id = io.entry_for_port(service).unwrap();
    let props = &io.registry.entry(entry_id).unwrap().properties;
    assert_eq!(
        props.get("SystemSleepType").and_then(Value::as_str),
        Some("Normal")
    );
    assert_eq!(
        props.get("SleepType").and_then(Value::as_str),
        Some("Normal")
    );
    assert_eq!(props.get("HibernateMode").and_then(Value::as_i64), Some(0));
    assert_eq!(
        props.get("AppleClamshellState").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        props.get("IOUserClientClass").and_then(Value::as_str),
        Some("RootDomainUserClient")
    );

    // io_registry_entry_get_properties (2811) returns an XML OOL blob.
    let reply = io.handle_mig(&no_arg_request(2811, service));
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 2911);
    let pseudo = u64::from_le_bytes(reply[28..36].try_into().unwrap());
    let blobs = io.take_ool_blobs();
    let xml = &blobs
        .iter()
        .find(|(address, _)| *address == pseudo)
        .expect("properties xml blob")
        .1;
    let parsed = plist::parse(xml).expect("xml properties parse");
    let dict = parsed.as_dict().expect("dictionary");
    assert_eq!(
        dict.get("SystemSleepType").and_then(Value::as_str),
        Some("Normal")
    );
}

#[test]
fn smc_expanded_keys_and_selectors() {
    let mut io = Iokit::new();
    let (_, conn) = open_smc(&mut io);

    // GET_KEY_COUNT -> 256.
    let reply = smc_call(&mut io, conn, 5, &[]);
    assert_eq!(u32::from_le_bytes(reply[40..44].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(reply[44..52].try_into().unwrap()), 256);

    // READ_KEY "TC0P" (temperature key) returns a non-empty synthetic value.
    let key = u64::from(u32::from_be_bytes(*b"TC0P"));
    let reply = smc_call(&mut io, conn, 3, &[key]);
    assert_eq!(u32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
    let inband_count = u32::from_le_bytes(reply[36..40].try_into().unwrap()) as usize;
    assert_eq!(inband_count, 2);

    // GET_KEY_FROM_INDEX returns a 4CC key.
    let reply = smc_call(&mut io, conn, 6, &[0]);
    assert_eq!(u32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
    let inband_count = u32::from_le_bytes(reply[36..40].try_into().unwrap()) as usize;
    assert_eq!(inband_count, 4);

    // GET_KEY_INFO returns key info bytes.
    let reply = smc_call(&mut io, conn, 7, &[key]);
    assert_eq!(u32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
    let inband_count = u32::from_le_bytes(reply[36..40].try_into().unwrap()) as usize;
    assert_eq!(inband_count, 12);

    // Unknown key remains NotFound.
    let bad = u64::from(u32::from_be_bytes(*b"ZZZZ"));
    let reply = smc_call(&mut io, conn, 3, &[bad]);
    assert_eq!(
        u32::from_le_bytes(reply[32..36].try_into().unwrap()),
        KIORETURN_NOT_FOUND
    );
}

#[test]
fn ool_matching_path_and_legacy_method_dispatch() {
    let mut io = Iokit::new();
    let matching = matching_bin(&[("IOProviderClass", "AppleSMC")]);

    // 2874 io_service_get_matching_service_ool with OOL matching dictionary.
    let req = complex_request(2874, 0x101, &[ool_desc(0, matching.len() as u32)], &[]);
    let reply = io.handle_mig_with_ool(&req, std::slice::from_ref(&matching));
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 2974);
    let service = u32::from_le_bytes(reply[28..32].try_into().unwrap());
    assert_eq!(
        io.registry
            .entry(io.entry_for_port(service).unwrap())
            .unwrap()
            .name,
        "AppleSMC"
    );

    // 2858 io_service_match_property_table_ool.
    let req = complex_request(2858, service, &[ool_desc(0, matching.len() as u32)], &[]);
    let reply = io.handle_mig_with_ool(&req, std::slice::from_ref(&matching));
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 2958);
    assert_eq!(u32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(reply[40..44].try_into().unwrap()), 1);

    // 2886 io_registry_entry_from_path_ool (inline path, OOL descriptor slot).
    let mut body = Vec::new();
    push_cstring(&mut body, "IODeviceTree:/arm-io/pmgr");
    let req = complex_request(2886, 0x101, &[ool_desc(0, 0)], &body);
    let reply = io.handle_mig_with_ool(&req, &[Vec::new()]);
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 2986);
    let pmgr = u32::from_le_bytes(reply[28..32].try_into().unwrap());
    let req = no_arg_request(2800, pmgr);
    let reply = io.handle_mig(&req);
    let count = u32::from_le_bytes(reply[40..44].try_into().unwrap()) as usize;
    assert_eq!(
        String::from_utf8_lossy(&reply[44..44 + count]).trim_end_matches('\0'),
        "ApplePMGR"
    );

    // 2822 legacy io_connect_method_scalarI_scalarO: scalar array [OPEN].
    let (_, conn) = open_smc(&mut io);
    let mut body = Vec::new();
    put_u32(&mut body, 1);
    put_u64(&mut body, 0); // smc::OPEN selector
    let reply = io.handle_mig(&simple_request(2822, conn, &body));
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 2922);
    assert_eq!(u32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(reply[36..40].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(reply[40..48].try_into().unwrap()), 1);
}

#[test]
fn interest_notification_registration_and_conformance() {
    let mut io = Iokit::new();
    let service = match_service(&mut io, &[("IOProviderClass", "AppleSMC")]);
    let mut body = Vec::new();
    push_cstring(&mut body, "IOGeneralInterest");
    put_u32(&mut body, 0);
    let reply = io.handle_mig(&complex_request(
        2869,
        service,
        &[port_desc(0x777, 19)],
        &body,
    ));
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 2969);
    let notifier = u32::from_le_bytes(reply[28..32].try_into().unwrap());
    let class_reply = io.handle_mig(&no_arg_request(2800, notifier));
    let count = u32::from_le_bytes(class_reply[40..44].try_into().unwrap()) as usize;
    assert_eq!(
        String::from_utf8_lossy(&class_reply[44..44 + count]).trim_end_matches('\0'),
        "IONotifier"
    );
    let mut body = Vec::new();
    push_cstring(&mut body, "IOService");
    let reply = io.handle_mig(&simple_request(2801, service, &body));
    assert_eq!(u32::from_le_bytes(reply[36..40].try_into().unwrap()), 1);
}

#[test]
fn arm_io_device_tree_uses_data_for_display_enumeration() {
    // STUB(windowserver): IOMobileFramebuffer reads device_type/compatible
    // from arm-io and its children as OSData and scans for a
    // "display-subsystem" child.
    let io = Iokit::new();
    let arm_io = io
        .registry
        .entry_from_path("IODeviceTree:/arm-io")
        .expect("arm-io");
    let props = &io.registry.entry(arm_io).unwrap().properties;
    assert_eq!(
        props.get("device_type").and_then(Value::as_data),
        Some(&b"arm-io"[..])
    );
    assert_eq!(
        props.get("compatible").and_then(Value::as_data),
        Some(&b"arm-io\0apple,arm-io"[..])
    );

    let pmgr = io
        .registry
        .entry_from_path("IODeviceTree:/arm-io/pmgr")
        .expect("pmgr");
    assert_eq!(
        io.registry
            .entry(pmgr)
            .unwrap()
            .properties
            .get("device_type")
            .and_then(Value::as_data),
        Some(&b"pmgr"[..])
    );

    let display = io
        .registry
        .entry_from_path("IODeviceTree:/arm-io/display-subsystem")
        .expect("display-subsystem child");
    let display_props = &io.registry.entry(display).unwrap().properties;
    assert_eq!(
        display_props.get("device_type").and_then(Value::as_data),
        Some(&b"display-subsystem"[..])
    );
    assert_eq!(
        display_props.get("compatible").and_then(Value::as_data),
        Some(&b"display-subsystem"[..])
    );
}
