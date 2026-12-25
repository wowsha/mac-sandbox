//! Code-signature / entitlements parsing tests for `codesign.rs`.

use crate::codesign::{
    CDHASH_LEN, parse_code_signature, sha1, sha256,
};
use crate::MachO;

const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xfade_7172;

fn code_directory(
    hash_type: u8,
    identifier: &str,
    team_id: Option<&str>,
    flags: u32,
    platform: u8,
    exec_segment_flags: u64,
) -> Vec<u8> {
    const HEADER: usize = 88;
    let ident_off = HEADER;
    let team_off = ident_off + identifier.len() + 1;
    let team_len = team_id.map_or(0, |team| team.len() + 1);
    let total = team_off + team_len;
    let mut cd = vec![0u8; total];
    cd[0..4].copy_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    cd[4..8].copy_from_slice(&(total as u32).to_be_bytes());
    cd[8..12].copy_from_slice(&0x0002_0400u32.to_be_bytes());
    cd[12..16].copy_from_slice(&flags.to_be_bytes());
    cd[16..20].copy_from_slice(&(HEADER as u32).to_be_bytes());
    cd[20..24].copy_from_slice(&(ident_off as u32).to_be_bytes());
    cd[36] = 32;
    cd[37] = hash_type;
    cd[38] = platform;
    cd[39] = 14; // 16 KiB pages
    cd[48..52].copy_from_slice(&(if team_id.is_some() { team_off as u32 } else { 0 }).to_be_bytes());
    cd[80..88].copy_from_slice(&exec_segment_flags.to_be_bytes());
    cd[ident_off..ident_off + identifier.len()].copy_from_slice(identifier.as_bytes());
    if let Some(team) = team_id {
        cd[team_off..team_off + team.len()].copy_from_slice(team.as_bytes());
    }
    cd
}

fn generic_blob(magic: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&magic.to_be_bytes());
    out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn superblob(entries: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let header_len = 12 + entries.len() * 8;
    let total: usize = header_len + entries.iter().map(|(_, blob)| blob.len()).sum::<usize>();
    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    out[4..8].copy_from_slice(&(total as u32).to_be_bytes());
    out[8..12].copy_from_slice(&(entries.len() as u32).to_be_bytes());
    let mut offset = header_len;
    for (index, (slot, blob)) in entries.iter().enumerate() {
        let entry = 12 + index * 8;
        out[entry..entry + 4].copy_from_slice(&slot.to_be_bytes());
        out[entry + 4..entry + 8].copy_from_slice(&(offset as u32).to_be_bytes());
        out[offset..offset + blob.len()].copy_from_slice(blob);
        offset += blob.len();
    }
    out
}

fn minimal_macho(signature: &[u8]) -> Vec<u8> {
    let mut cmds = Vec::new();
    let mut seg = vec![0u8; 72];
    seg[0..4].copy_from_slice(&0x19u32.to_le_bytes());
    seg[4..8].copy_from_slice(&72u32.to_le_bytes());
    seg[8..14].copy_from_slice(b"__TEXT");
    seg[24..32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    seg[32..40].copy_from_slice(&0x4000u64.to_le_bytes());
    seg[56..60].copy_from_slice(&7u32.to_le_bytes());
    seg[60..64].copy_from_slice(&5u32.to_le_bytes());
    cmds.push(seg);
    let mut main = vec![0u8; 24];
    main[0..4].copy_from_slice(&0x8000_0028u32.to_le_bytes());
    main[4..8].copy_from_slice(&24u32.to_le_bytes());
    cmds.push(main);
    let payload_off = 32 + 72 + 24 + 16;
    let mut link = vec![0u8; 16];
    link[0..4].copy_from_slice(&0x1du32.to_le_bytes());
    link[4..8].copy_from_slice(&16u32.to_le_bytes());
    link[8..12].copy_from_slice(&(payload_off as u32).to_le_bytes());
    link[12..16].copy_from_slice(&(signature.len() as u32).to_le_bytes());
    cmds.push(link);
    let sizeofcmds: usize = cmds.iter().map(Vec::len).sum();
    let total = payload_off + signature.len();
    cmds[0][48..56].copy_from_slice(&(total as u64).to_le_bytes());
    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    out[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    out[12..16].copy_from_slice(&2u32.to_le_bytes());
    out[16..20].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    out[20..24].copy_from_slice(&(sizeofcmds as u32).to_le_bytes());
    let mut off = 32;
    for cmd in cmds {
        out[off..off + cmd.len()].copy_from_slice(&cmd);
        off += cmd.len();
    }
    out[payload_off..payload_off + signature.len()].copy_from_slice(signature);
    out
}

#[test]
fn parses_cdhash_identifier_team_flags_and_entitlements() {
    let cd = code_directory(2, "com.apple.ls", Some("EQHXZ8M8AV"), 0x0001_0200, 1, 0x203);
    let entitlements = b"<?xml version=\"1.0\"?><plist><dict><key>get-task-allow</key><true/></dict></plist>";
    let der = [0x30u8, 0x03, 0x01, 0x01, 0x00];
    let sig = superblob(&[
        (0, cd.clone()),
        (5, generic_blob(CSMAGIC_EMBEDDED_ENTITLEMENTS, entitlements)),
        (7, generic_blob(CSMAGIC_EMBEDDED_DER_ENTITLEMENTS, &der)),
    ]);
    let info = parse_code_signature(&sig).expect("parsed signature");
    let mut expected = [0u8; CDHASH_LEN];
    expected.copy_from_slice(&sha256(&cd)[..CDHASH_LEN]);
    assert_eq!(info.cdhash, expected);
    assert_eq!(info.cdhash_type, 2);
    assert_eq!(info.identifier.as_deref(), Some("com.apple.ls"));
    assert_eq!(info.team_id.as_deref(), Some("EQHXZ8M8AV"));
    assert_eq!(info.flags, 0x0001_0200);
    assert_eq!(info.platform, 1);
    assert_eq!(info.exec_segment_flags, 0x203);
    assert_eq!(info.version, 0x0002_0400);
    assert_eq!(info.entitlements.as_deref(), Some(entitlements.as_slice()));
    assert_eq!(info.der_entitlements.as_deref(), Some(der.as_slice()));

    // SHA-1 and truncated SHA-256 CodeDirectories use their respective digest.
    for hash_type in [1u8, 3u8] {
        let mut blob = cd.clone();
        blob[37] = hash_type;
        let expected_digest = if hash_type == 1 {
            sha1(&blob).to_vec()
        } else {
            sha256(&blob)[..CDHASH_LEN].to_vec()
        };
        let sig = superblob(&[(0, blob)]);
        let info = parse_code_signature(&sig).expect("supported hash");
        assert_eq!(info.cdhash_type, hash_type);
        assert_eq!(&info.cdhash[..], &expected_digest[..CDHASH_LEN]);
    }
}

#[test]
fn alternate_code_directory_and_missing_optional_fields() {
    // Minimal version-0x20400 CD without team id / exec fields: only the
    // 44-byte fixed header is present, optional fields must read as defaults.
    let mut minimal = vec![0u8; 44];
    minimal[0..4].copy_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    minimal[4..8].copy_from_slice(&44u32.to_be_bytes());
    minimal[8..12].copy_from_slice(&0x0002_0400u32.to_be_bytes());
    minimal[36] = 32;
    minimal[37] = 3;
    let sig = superblob(&[(0x1001, minimal.clone())]);
    let info = parse_code_signature(&sig).expect("alternate CD");
    assert_eq!(info.cdhash_type, 3);
    assert_eq!(info.identifier, None);
    assert_eq!(info.team_id, None);
    assert_eq!(info.platform, 0);
    assert_eq!(info.exec_segment_flags, 0);
    assert_eq!(
        &info.cdhash[..],
        &sha256(&minimal)[..CDHASH_LEN]
    );
}

#[test]
fn malformed_superblobs_and_slots_are_rejected_or_ignored() {
    let cd = code_directory(2, "com.apple.test", None, 0, 0, 0);
    assert!(parse_code_signature(&[]).is_none());
    assert!(parse_code_signature(b"short").is_none());
    // Unsupported CodeDirectory hash type.
    let mut bad_type = cd.clone();
    bad_type[37] = 9;
    assert!(parse_code_signature(&superblob(&[(0, bad_type)])).is_none());
    // Declared superblob length larger than the buffer.
    let mut truncated = superblob(&[(0, cd.clone())]);
    truncated.truncate(truncated.len() - 4);
    assert!(parse_code_signature(&truncated).is_none());
    // Bad entitlements slot magic is ignored, cdhash still parses.
    let sig = superblob(&[
        (0, cd),
        (5, generic_blob(0xdead_beef, b"<plist/>")),
        (7, vec![0u8; 4]),
    ]);
    let info = parse_code_signature(&sig).expect("cdhash still parses");
    assert!(info.entitlements.is_none());
    assert!(info.der_entitlements.is_none());
}

#[test]
fn macho_exposes_code_signature_info_and_raw_bytes() {
    let cd = code_directory(2, "com.apple.signed", Some("TEAMID1234"), 0x100, 1, 0);
    let sig = superblob(&[(0, cd.clone())]);
    let image = minimal_macho(&sig);
    let macho = MachO::parse(image).expect("parse signed macho");
    assert_eq!(macho.code_signature_bytes(), &sig[..]);
    let info = macho.code_signature_info().expect("signature info");
    assert_eq!(info.identifier.as_deref(), Some("com.apple.signed"));
    assert_eq!(info.team_id.as_deref(), Some("TEAMID1234"));
    assert_eq!(info.platform, 1);
    assert_eq!(macho.executable_cdhash(), info.cdhash);

    let unsigned = minimal_macho(&[]);
    // Remove the LC_CODE_SIGNATURE by parsing a plain unsigned image instead.
    let mut plain = unsigned;
    plain.truncate(32 + 72 + 24);
    plain[16..20].copy_from_slice(&2u32.to_le_bytes());
    plain[20..24].copy_from_slice(&(72u32 + 24).to_le_bytes());
    let plain_len = plain.len() as u64;
    plain[32 + 48..32 + 56].copy_from_slice(&plain_len.to_le_bytes());
    let macho = MachO::parse(plain).expect("parse unsigned macho");
    assert!(macho.code_signature_info().is_none());
    assert!(macho.code_signature_bytes().is_empty());
}
