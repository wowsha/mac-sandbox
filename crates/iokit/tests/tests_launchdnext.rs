//! Launchd-next IOKit tests: IOKit's `OSSerialize` binary matching/property
//! format used by modern libIOKit (`*_bin` MIG routines) rather than CF's
//! `bplist00`, and the concrete `AppleKeyStore` lookup launchd performs at
//! startup.

use macsandbox_iokit::plist::{self, Dictionary, Value};
use macsandbox_iokit::Iokit;

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_padded(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn hdr(bits: u32, size: u32, remote: u32, id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    put_u32(&mut out, bits);
    put_u32(&mut out, size);
    put_u32(&mut out, remote);
    put_u32(&mut out, 0x1003);
    put_u32(&mut out, 0);
    put_u32(&mut out, id);
    out
}

/// `io_service_get_matching_service_bin` request as emitted by launchd 27.3:
/// non-complex message, NDR record, MIG compact `io_struct_inband_t` count and
/// an `OSSerialize` binary dictionary (`d3 00 00 00 ...`).
fn matching_bin_request(id: u32, remote: u32, blob: &[u8]) -> Vec<u8> {
    let body_len = 8 + 4 + blob.len();
    let size = 24 + body_len;
    let mut out = hdr(0x1513, size as u32, remote, id);
    out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]); // NDR_record_t
    put_u32(&mut out, blob.len() as u32);
    out.extend_from_slice(blob);
    out
}

fn launchd_keystore_matching_blob() -> Vec<u8> {
    // Captured turn layout of launchd's OSSerialize matching dictionary:
    //   d3 00 00 00 | dict(1, end) | symbol(16) "IOProviderClass\0" |
    //   string(13, end) "AppleKeyStore"
    let mut expected = Vec::new();
    expected.extend_from_slice(&[0xd3, 0, 0, 0]);
    put_u32(&mut expected, 0x8100_0001);
    put_u32(&mut expected, 0x0800_0010);
    push_padded(&mut expected, b"IOProviderClass\0");
    put_u32(&mut expected, 0x8900_000d);
    expected.extend_from_slice(b"AppleKeyStore");
    while expected.len() % 4 != 0 {
        expected.push(0);
    }
    expected
}

#[test]
fn osserialize_parser_matches_launchd_matching_dictionary() {
    let blob = launchd_keystore_matching_blob();
    let value = plist::parse(&blob).expect("launchd OSSerialize blob parses");
    let dict = value.as_dict().expect("dictionary root");
    assert_eq!(
        dict.get("IOProviderClass").and_then(Value::as_str),
        Some("AppleKeyStore")
    );
    // The serializer emits the same canonical bytes for this dictionary.
    let mut dict = Dictionary::new();
    dict.insert(
        "IOProviderClass".to_string(),
        Value::String("AppleKeyStore".to_string()),
    );
    assert_eq!(
        plist::to_osserialize(&Value::Dictionary(dict)),
        blob,
        "OSSerialize round-trip bytes"
    );
}

#[test]
fn osserialize_roundtrip_nested_values_and_truncation() {
    let mut inner = Dictionary::new();
    inner.insert("flag".to_string(), Value::Bool(true));
    inner.insert("off".to_string(), Value::Bool(false));
    inner.insert("num".to_string(), Value::Integer(-7));
    inner.insert("real".to_string(), Value::Real(1.5));
    inner.insert("blob".to_string(), Value::Data(vec![1, 2, 3]));
    inner.insert("empty".to_string(), Value::Data(Vec::new()));
    let value = Value::Dictionary({
        let mut root = Dictionary::new();
        root.insert("nested".to_string(), Value::Dictionary(inner));
        root.insert(
            "list".to_string(),
            Value::Array(vec![
                Value::String("a".to_string()),
                Value::String("bc".to_string()),
                Value::Integer(42),
            ]),
        );
        root
    });
    let bytes = plist::to_osserialize(&value);
    assert_eq!(&bytes[..4], &[0xd3, 0, 0, 0]);
    assert_eq!(bytes.len() % 4, 0);
    assert_eq!(plist::parse(&bytes).unwrap(), value);

    // Every truncated prefix is rejected without panicking.
    for len in 0..bytes.len() {
        assert!(plist::parse(&bytes[..len]).is_err(), "prefix len {len}");
    }
    // Indexed OSSerialize blobs are rejected cleanly.
    assert!(plist::parse(&[0xd4, 0, 0, 0]).is_err());
}

#[test]
fn matching_service_bin_accepts_osseserialize_keystore_query() {
    let mut io = Iokit::new();
    let blob = launchd_keystore_matching_blob();
    let req = matching_bin_request(2880, 0x100a, &blob);
    let reply = io.handle_mig(&req);
    assert_eq!(reply.len(), 40, "complex port reply");
    assert_eq!(
        u32::from_le_bytes(reply[0..4].try_into().unwrap()),
        0x8000_0012
    );
    assert_eq!(
        u32::from_le_bytes(reply[20..24].try_into().unwrap()),
        2980
    );
    assert_eq!(u32::from_le_bytes(reply[24..28].try_into().unwrap()), 1);
    let service_port = u32::from_le_bytes(reply[28..32].try_into().unwrap());
    assert_ne!(service_port, 0);
    assert_eq!(
        u32::from_le_bytes(reply[36..40].try_into().unwrap()) >> 16,
        17
    );
    let entry_id = io.entry_for_port(service_port).expect("service port maps");
    let entry = io.registry.entry(entry_id).expect("registry entry");
    assert_eq!(entry.class, "AppleKeyStore");
}

#[test]
fn properties_bin_replies_use_osseserialize_and_parse() {
    let mut io = Iokit::new();
    let blob = launchd_keystore_matching_blob();
    let req = matching_bin_request(2880, 0x100a, &blob);
    let reply = io.handle_mig(&req);
    let service_port = u32::from_le_bytes(reply[28..32].try_into().unwrap());

    // io_registry_entry_get_properties_bin (2878) -> OOL OSSerialize blob.
    let req = {
        let mut out = hdr(0x1513, 32, service_port, 2878);
        out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
        out
    };
    let reply = io.handle_mig(&req);
    assert_eq!(
        u32::from_le_bytes(reply[0..4].try_into().unwrap()),
        0x8000_0012
    );
    assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), 2978);
    assert_eq!(
        u32::from_le_bytes(reply[24..28].try_into().unwrap()),
        1
    );
    let pseudo = u64::from_le_bytes(reply[28..36].try_into().unwrap());
    assert_eq!(reply[36], 1, "deallocate");
    assert_eq!(reply[39], 1, "OOL descriptor");
    let len = u32::from_le_bytes(reply[40..44].try_into().unwrap()) as usize;
    assert_eq!(
        u32::from_le_bytes(reply[52..56].try_into().unwrap()) as usize,
        len
    );
    let blobs = io.take_ool_blobs();
    let bytes = blobs
        .iter()
        .find(|(addr, _)| *addr == pseudo)
        .map(|(_, data)| data.as_slice())
        .expect("properties OOL blob");
    assert_eq!(bytes.len(), len);
    assert_eq!(&bytes[..4], &[0xd3, 0, 0, 0]);
    let value = plist::parse(bytes).expect("OSSeserialize properties parse");
    let dict = value.as_dict().expect("dictionary");
    assert_eq!(
        dict.get("IOClass").and_then(Value::as_str),
        Some("AppleKeyStore")
    );
}

#[test]
fn bplist_and_xml_matching_remain_supported() {
    let mut dict = Dictionary::new();
    dict.insert(
        "IOProviderClass".to_string(),
        Value::String("AppleSMC".to_string()),
    );
    let mut io = Iokit::new();

    let bplist = plist::to_binary(&Value::Dictionary(dict.clone()));
    let req = matching_bin_request(2880, 0x100a, &bplist);
    let reply = io.handle_mig(&req);
    assert_eq!(reply.len(), 40);
    assert_ne!(
        u32::from_le_bytes(reply[28..32].try_into().unwrap()),
        0,
        "bplist matching still works"
    );

    let xml = plist::to_xml(&Value::Dictionary(dict));
    let mut inband = Vec::new();
    put_u32(&mut inband, xml.len() as u32);
    push_padded(&mut inband, xml.as_bytes());
    let req = matching_bin_request(2880, 0x100a, &[]);
    let mut req = req[..32].to_vec();
    req.extend_from_slice(&inband);
    let size = req.len() as u32;
    req[4..8].copy_from_slice(&size.to_le_bytes());
    let reply = io.handle_mig(&req);
    assert_eq!(reply.len(), 40, "XML matching still works");
}
