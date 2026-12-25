//! Deterministic main-executable code hashes for `apple[]`.
//!
//! `executable_cdhash=` and `executable_boothash=` are part of the
//! `exec_add_apple_strings` contract consumed by dyld and libmalloc. The
//! CodeDirectory hash is derived from the embedded code signature when a
//! syntactically valid CodeDirectory is present (SHA-1, SHA-256 or truncated
//! SHA-256, always truncated to Darwin's 20-byte `CS_CDHASH_LEN`); otherwise a
//! deterministic SHA-256 of the selected Mach-O image bytes provides a
//! stable 20-byte value. The boot-session hash is a domain-separated SHA-256
//! over the cdhash, mirroring XNU's `SHA256(cdhash || boot-session)` intent
//! without depending on host boot state.

/// Darwin `CS_CDHASH_LEN` / `SHA1_RESULTLEN` (20 bytes, 40 hex characters).
pub const CDHASH_LEN: usize = 20;
/// Darwin `executable_boothash=` value length (20 bytes, 40 hex chars).
pub const BOOTHASH_LEN: usize = 20;

const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xfade_7172;
const CSSLOT_CODEDIRECTORY: u32 = 0;
const CSSLOT_ENTITLEMENTS: u32 = 5;
const CSSLOT_DER_ENTITLEMENTS: u32 = 7;
const CSSLOT_ALTERNATE_FIRST: u32 = 0x1000;
const CSSLOT_ALTERNATE_LAST: u32 = 0x1004;
const CS_HASHTYPE_SHA1: u8 = 1;
const CS_HASHTYPE_SHA256: u8 = 2;
const CS_HASHTYPE_SHA256_TRUNCATED: u8 = 3;

// CodeDirectory versions that introduce optional trailing fields.
const CS_SUPPORTSTEAMID: u32 = 0x20200;
const CS_SUPPORTSEXECSEG: u32 = 0x20400;

/// Parsed metadata from an embedded code-signature superblob.
///
/// Only fields present in the blob are populated; optional strings are
/// `None` when their offset/version is absent. `entitlements` and
/// `der_entitlements` contain the payload bytes following the generic-blob
/// header (the XML plist or DER sequence respectively), ready for the kernel
/// to wrap in a fresh `CS_GenericBlob`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSignatureInfo {
    /// Darwin 20-byte cdhash (truncated digest of the primary/alternate CD).
    pub cdhash: [u8; CDHASH_LEN],
    /// Raw `CodeDirectory.hashType` (`1`=SHA1, `2`=SHA256, `3`=truncated).
    pub cdhash_type: u8,
    /// `CodeDirectory.identifier`, e.g. `com.apple.ls`.
    pub identifier: Option<String>,
    /// `CodeDirectory.teamID` (version >= 0x20200), e.g. `EQHXZ8M8AV`.
    pub team_id: Option<String>,
    /// `CodeDirectory.flags` code-signing flags.
    pub flags: u32,
    /// `CodeDirectory.platform` byte (non-zero for platform binaries).
    pub platform: u8,
    /// Embedded XML entitlements payload, when slot 5 is present.
    pub entitlements: Option<Vec<u8>>,
    /// Embedded DER entitlements payload, when slot 7 is present.
    pub der_entitlements: Option<Vec<u8>>,
    /// `CodeDirectory.execSegFlags` (version >= 0x20400).
    pub exec_segment_flags: u64,
    /// `CodeDirectory.version`.
    pub version: u32,
}

/// Minimal streaming SHA-256 implementation (FIPS 180-4).
struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffered: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            buffer: [0; 64],
            buffered: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buffered != 0 {
            let take = (64 - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffered = 0;
            }
        }
        while data.len() >= 64 {
            let block: [u8; 64] = data[..64].try_into().expect("64-byte block");
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffered = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a_2f98,
            0x7137_4491,
            0xb5c0_fbcf,
            0xe9b5_dba5,
            0x3956_c25b,
            0x59f1_11f1,
            0x923f_82a4,
            0xab1c_5ed5,
            0xd807_aa98,
            0x1283_5b01,
            0x2431_85be,
            0x550c_7dc3,
            0x72be_5d74,
            0x80de_b1fe,
            0x9bdc_06a7,
            0xc19b_f174,
            0xe49b_69c1,
            0xefbe_4786,
            0x0fc1_9dc6,
            0x240c_a1cc,
            0x2de9_2c6f,
            0x4a74_84aa,
            0x5cb0_a9dc,
            0x76f9_88da,
            0x983e_5152,
            0xa831_c66d,
            0xb003_27c8,
            0xbf59_7fc7,
            0xc6e0_0bf3,
            0xd5a7_9147,
            0x06ca_6351,
            0x1429_2967,
            0x27b7_0a85,
            0x2e1b_2138,
            0x4d2c_6dfc,
            0x5338_0d13,
            0x650a_7354,
            0x766a_0abb,
            0x81c2_c92e,
            0x9272_2c85,
            0xa2bf_e8a1,
            0xa81a_664b,
            0xc24b_8b70,
            0xc76c_51a3,
            0xd192_e819,
            0xd699_0624,
            0xf40e_3585,
            0x106a_a070,
            0x19a4_c116,
            0x1e37_6c08,
            0x2748_774c,
            0x34b0_bcb5,
            0x391c_0cb3,
            0x4ed8_aa4a,
            0x5b9c_ca4f,
            0x682e_6ff3,
            0x748f_82ee,
            0x78a5_636f,
            0x84c8_7814,
            0x8cc7_0208,
            0x90be_fffa,
            0xa450_6ceb,
            0xbef9_a3f7,
            0xc671_78f2,
        ];
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        let delta = [a, b, c, d, e, f, g, h];
        for (slot, value) in self.state.iter_mut().zip(delta) {
            *slot = slot.wrapping_add(value);
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let pad_len = if self.buffered < 56 {
            56 - self.buffered
        } else {
            120 - self.buffered
        };
        pad[pad_len..pad_len + 8].copy_from_slice(&bit_len.to_be_bytes());
        self.update(&pad[..pad_len + 8]);
        let mut out = [0u8; 32];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Minimal streaming SHA-1 implementation (FIPS 180-4).
struct Sha1 {
    state: [u32; 5],
    buffer: [u8; 64],
    buffered: usize,
    total_len: u64,
}

impl Sha1 {
    fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476, 0xc3d2_e1f0],
            buffer: [0; 64],
            buffered: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buffered != 0 {
            let take = (64 - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffered = 0;
            }
        }
        while data.len() >= 64 {
            let block: [u8; 64] = data[..64].try_into().expect("64-byte block");
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffered = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        let delta = [a, b, c, d, e];
        for (slot, value) in self.state.iter_mut().zip(delta) {
            *slot = slot.wrapping_add(value);
        }
    }

    fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_len.wrapping_mul(8);
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let pad_len = if self.buffered < 56 {
            56 - self.buffered
        } else {
            120 - self.buffered
        };
        pad[pad_len..pad_len + 8].copy_from_slice(&bit_len.to_be_bytes());
        self.update(&pad[..pad_len + 8]);
        let mut out = [0u8; 20];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(data);
    hash.finalize()
}

/// SHA-1 digest of `data`.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut hash = Sha1::new();
    hash.update(data);
    hash.finalize()
}

fn be_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

fn be_u64(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_be_bytes(bytes.try_into().ok()?))
}

/// Reads a NUL-terminated string at `offset` within `blob`. Offsets below the
/// fixed CodeDirectory header (44 bytes) or missing terminators yield `None`.
fn cd_string(blob: &[u8], offset: usize) -> Option<String> {
    if offset < 44 || offset >= blob.len() {
        return None;
    }
    let rest = &blob[offset..];
    let end = rest.iter().position(|&b| b == 0)?;
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

/// Parses one CodeDirectory blob starting at `offset` inside `signature`.
fn parse_code_directory(
    signature: &[u8],
    offset: usize,
    limit: usize,
) -> Option<CodeSignatureInfo> {
    if offset < 12 || offset.checked_add(44)? > limit {
        return None;
    }
    if be_u32(signature, offset)? != CSMAGIC_CODEDIRECTORY {
        return None;
    }
    let length = be_u32(signature, offset.checked_add(4)?)? as usize;
    if length < 44 || offset.checked_add(length)? > limit {
        return None;
    }
    let blob = &signature[offset..offset + length];
    let version = be_u32(blob, 8)?;
    let flags = be_u32(blob, 12)?;
    let ident_offset = be_u32(blob, 20)? as usize;
    let hash_type = blob[37];
    let platform = blob[38];

    let mut out = [0u8; CDHASH_LEN];
    match hash_type {
        CS_HASHTYPE_SHA1 => out.copy_from_slice(&sha1(blob)),
        CS_HASHTYPE_SHA256 | CS_HASHTYPE_SHA256_TRUNCATED => {
            out.copy_from_slice(&sha256(blob)[..CDHASH_LEN]);
        }
        _ => return None,
    }

    let identifier = cd_string(blob, ident_offset);
    let team_offset = if version >= CS_SUPPORTSTEAMID && blob.len() >= 52 {
        be_u32(blob, 48)? as usize
    } else {
        0
    };
    let team_id = if team_offset != 0 {
        cd_string(blob, team_offset)
    } else {
        None
    };
    let exec_segment_flags = if version >= CS_SUPPORTSEXECSEG && blob.len() >= 88 {
        be_u64(blob, 80)?
    } else {
        0
    };

    Some(CodeSignatureInfo {
        cdhash: out,
        cdhash_type: hash_type,
        identifier,
        team_id,
        flags,
        platform,
        entitlements: None,
        der_entitlements: None,
        exec_segment_flags,
        version,
    })
}

/// Extracts the payload of an embedded generic blob (entitlements / DER
/// entitlements) at `offset` inside the signature, if the slot is present.
fn parse_embedded_payload(
    signature: &[u8],
    offset: usize,
    limit: usize,
    expected_magic: u32,
) -> Option<Vec<u8>> {
    if offset < 12 {
        return None;
    }
    if offset.checked_add(8)? > limit {
        return None;
    }
    if be_u32(signature, offset)? != expected_magic {
        return None;
    }
    let length = be_u32(signature, offset.checked_add(4)?)? as usize;
    if length < 8 || offset.checked_add(length)? > limit {
        return None;
    }
    Some(signature[offset + 8..offset + length].to_vec())
}

/// Parses an embedded-signature superblob into code-signing metadata.
///
/// Returns `None` when the superblob is absent/malformed or has no
/// CodeDirectory with a supported hash type. Entitlements slots are optional
/// and decoded independently; malformed slots are ignored.
pub fn parse_code_signature(signature: &[u8]) -> Option<CodeSignatureInfo> {
    if signature.len() < 12 {
        return None;
    }
    if be_u32(signature, 0)? != CSMAGIC_EMBEDDED_SIGNATURE {
        return None;
    }
    let length = be_u32(signature, 4)? as usize;
    let count = be_u32(signature, 8)? as usize;
    if length < 12 || length > signature.len() {
        return None;
    }
    let mut primary: Option<CodeSignatureInfo> = None;
    let mut alternate: Option<CodeSignatureInfo> = None;
    let mut entitlements: Option<Vec<u8>> = None;
    let mut der_entitlements: Option<Vec<u8>> = None;
    let max_entries = (length - 12) / 8;
    for index in 0..count.min(max_entries) {
        let entry = 12usize.checked_add(index.checked_mul(8)?)?;
        let slot = be_u32(signature, entry)?;
        let offset = be_u32(signature, entry + 4)? as usize;
        match slot {
            CSSLOT_CODEDIRECTORY if primary.is_none() => {
                primary = parse_code_directory(signature, offset, length);
            }
            CSSLOT_ALTERNATE_FIRST..=CSSLOT_ALTERNATE_LAST if alternate.is_none() => {
                alternate = parse_code_directory(signature, offset, length);
            }
            CSSLOT_ENTITLEMENTS if entitlements.is_none() => {
                entitlements = parse_embedded_payload(
                    signature,
                    offset,
                    length,
                    CSMAGIC_EMBEDDED_ENTITLEMENTS,
                );
            }
            CSSLOT_DER_ENTITLEMENTS if der_entitlements.is_none() => {
                der_entitlements = parse_embedded_payload(
                    signature,
                    offset,
                    length,
                    CSMAGIC_EMBEDDED_DER_ENTITLEMENTS,
                );
            }
            _ => {}
        }
    }
    let mut info = primary.or(alternate)?;
    info.entitlements = entitlements;
    info.der_entitlements = der_entitlements;
    Some(info)
}

/// Extracts the primary (or first supported alternate) CodeDirectory hash from
/// an embedded-signature superblob. Returns `None` if the superblob is absent,
/// malformed, or uses an unsupported hash type.
pub fn cdhash_from_code_signature(signature: &[u8]) -> Option<[u8; CDHASH_LEN]> {
    parse_code_signature(signature).map(|info| info.cdhash)
}

/// Fallback cdhash: first 20 bytes of SHA-256 over the Mach-O image bytes.
pub fn fallback_cdhash(image: &[u8]) -> [u8; CDHASH_LEN] {
    let digest = sha256(image);
    let mut out = [0u8; CDHASH_LEN];
    out.copy_from_slice(&digest[..CDHASH_LEN]);
    out
}

/// Deterministic boot-session hash derived from the executable cdhash.
pub fn boothash_from_cdhash(cdhash: &[u8; CDHASH_LEN]) -> [u8; BOOTHASH_LEN] {
    let mut hash = Sha256::new();
    hash.update(b"macsandbox executable_boothash\0");
    hash.update(cdhash);
    let digest = hash.finalize();
    let mut out = [0u8; BOOTHASH_LEN];
    out.copy_from_slice(&digest[..BOOTHASH_LEN]);
    out
}
