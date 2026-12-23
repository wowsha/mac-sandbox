use crate::codesign::{
    BOOTHASH_LEN, CDHASH_LEN, boothash_from_cdhash, cdhash_from_code_signature, fallback_cdhash,
    sha1, sha256,
};
use crate::MachO;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn cd_blob(hash_type: u8, hash_size: u8) -> Vec<u8> {
    let mut cd = vec![0u8; 44];
    let len = cd.len() as u32;
    cd[0..4].copy_from_slice(&0xfade_0c02u32.to_be_bytes());
    cd[4..8].copy_from_slice(&len.to_be_bytes());
    cd[8..12].copy_from_slice(&0x0002_0400u32.to_be_bytes());
    cd[36] = hash_size;
    cd[37] = hash_type;
    cd
}

fn superblob(entries: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let header_len = 12 + entries.len() * 8;
    let total: usize = header_len + entries.iter().map(|(_, blob)| blob.len()).sum::<usize>();
    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(&0xfade_0cc0u32.to_be_bytes());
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

fn minimal_macho(signature: Option<&[u8]>) -> Vec<u8> {
    let mut cmds = Vec::new();
    // LC_SEGMENT_64 __TEXT covering the whole file (patched once total is known).
    let mut seg = vec![0u8; 72];
    seg[0..4].copy_from_slice(&0x19u32.to_le_bytes());
    seg[4..8].copy_from_slice(&72u32.to_le_bytes());
    seg[8..14].copy_from_slice(b"__TEXT");
    seg[24..32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    seg[32..40].copy_from_slice(&0x4000u64.to_le_bytes());
    seg[40..48].copy_from_slice(&0u64.to_le_bytes());
    seg[56..60].copy_from_slice(&7u32.to_le_bytes());
    seg[60..64].copy_from_slice(&5u32.to_le_bytes());
    cmds.push(seg);
    // LC_MAIN entryoff 0.
    let mut main = vec![0u8; 24];
    main[0..4].copy_from_slice(&0x8000_0028u32.to_le_bytes());
    main[4..8].copy_from_slice(&24u32.to_le_bytes());
    cmds.push(main);
    let cmd_bytes_no_sig: usize = 72 + 24;
    let payload_off = 32 + cmd_bytes_no_sig + if signature.is_some() { 16 } else { 0 };
    if let Some(sig) = signature {
        let mut link = vec![0u8; 16];
        link[0..4].copy_from_slice(&0x1du32.to_le_bytes());
        link[4..8].copy_from_slice(&16u32.to_le_bytes());
        link[8..12].copy_from_slice(&(payload_off as u32).to_le_bytes());
        link[12..16].copy_from_slice(&(sig.len() as u32).to_le_bytes());
        cmds.push(link);
    }
    let sizeofcmds: usize = cmds.iter().map(Vec::len).sum();
    let total = payload_off + signature.map_or(0, <[u8]>::len);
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
    if let Some(sig) = signature {
        out[payload_off..payload_off + sig.len()].copy_from_slice(sig);
    }
    out
}

#[test]
fn hash_primitives_match_standard_vectors() {
    assert_eq!(
        hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let long = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    assert_eq!(
        hex(&sha256(long)),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(
        hex(&sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        hex(&sha1(long)),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
}

#[test]
fn embedded_code_directory_hash_is_parsed() {
    let cd = cd_blob(2, 32);
    let sig = superblob(&[(0, cd.clone())]);
    let expected = sha256(&cd);
    let got = cdhash_from_code_signature(&sig).expect("sha256 CodeDirectory");
    assert_eq!(got.len(), CDHASH_LEN);
    assert_eq!(&got[..], &expected[..CDHASH_LEN]);

    let cd1 = cd_blob(1, 20);
    let sig1 = superblob(&[(0, cd1.clone())]);
    let expected1 = sha1(&cd1);
    assert_eq!(
        cdhash_from_code_signature(&sig1).expect("sha1 CodeDirectory"),
        expected1
    );

    // Alternate slot is used when the primary is absent/unsupported.
    let alt = cd_blob(2, 32);
    let sig_alt = superblob(&[(0, cd_blob(9, 32)), (0x1000, alt.clone())]);
    let expected_alt = sha256(&alt);
    assert_eq!(
        cdhash_from_code_signature(&sig_alt).expect("alternate CodeDirectory"),
        expected_alt[..CDHASH_LEN]
    );

    // Malformed/unsupported signatures fall back instead of panicking.
    assert!(cdhash_from_code_signature(&[]).is_none());
    assert!(cdhash_from_code_signature(b"short").is_none());
    assert!(cdhash_from_code_signature(&superblob(&[(0, cd_blob(9, 32))])).is_none());
    let mut truncated = superblob(&[(0, cd_blob(2, 32))]);
    truncated.truncate(truncated.len() - 4);
    assert!(cdhash_from_code_signature(&truncated).is_none());
}

#[test]
fn macho_derives_cdhash_and_boothash_from_signature_or_fallback() {
    let cd = cd_blob(2, 32);
    let sig = superblob(&[(0, cd.clone())]);
    let image = minimal_macho(Some(&sig));
    let macho = MachO::parse(image.clone()).expect("parse signed image");
    let expected_cdhash = sha256(&cd)[..CDHASH_LEN].to_vec();
    assert_eq!(
        &macho.executable_cdhash()[..],
        expected_cdhash.as_slice()
    );
    assert_eq!(macho.executable_boothash(), boothash_from_cdhash(&macho.executable_cdhash()));
    assert_eq!(macho.executable_cdhash().len(), CDHASH_LEN);
    assert_eq!(macho.executable_boothash().len(), BOOTHASH_LEN);

    let unsigned = minimal_macho(None);
    let macho_unsigned = MachO::parse(unsigned.clone()).expect("parse unsigned image");
    assert_eq!(
        macho_unsigned.executable_cdhash(),
        fallback_cdhash(&unsigned)
    );
    assert_eq!(
        macho_unsigned.executable_boothash(),
        boothash_from_cdhash(&macho_unsigned.executable_cdhash())
    );
    // Deterministic and image-sensitive.
    assert_eq!(macho_unsigned.executable_cdhash(), fallback_cdhash(&unsigned));
    let mut other = unsigned.clone();
    *other.last_mut().unwrap() ^= 1;
    let macho_other = MachO::parse(other.clone()).expect("parse other image");
    assert_ne!(macho_unsigned.executable_cdhash(), macho_other.executable_cdhash());
    assert_ne!(
        macho_unsigned.executable_boothash(),
        macho_other.executable_boothash()
    );
}
