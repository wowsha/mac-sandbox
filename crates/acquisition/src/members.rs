//! Best-effort discovery of the userland ZIP members needed for the `VirtualMac2,1`
//! identity (`vma2macosap`), by range-reading and parsing `BuildManifest.plist`.
//!
//! This is optional polish on top of the core downloader: every function here has a
//! non-failing `inspect_*` wrapper that captures the reason in [`MembersInfo::error`],
//! so preflight can still report version/size/hashes when the manifest cannot be read.

use std::io::Read;

use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};

use crate::error::{AcquireError, Result};
use crate::plist::{self, PlistValue};
use crate::verify::to_hex;
use crate::zip::{self, RangeReader, ZipEntry, ZipIndex};

/// ZIP name of the build manifest.
pub const BUILD_MANIFEST_NAME: &str = "BuildManifest.plist";
/// Device class in `BuildManifest.plist` that corresponds to `VirtualMac2,1`.
pub const VIRTUAL_MAC_DEVICE_CLASS: &str = "vma2macosap";
/// Components M2 needs from the IPSW, in display order.
pub const USERLAND_COMPONENTS: [&str; 3] = ["OS", "Cryptex1,SystemOS", "Cryptex1,AppOS"];

const MAX_MANIFEST_PACKED: u64 = 32 * 1024 * 1024;
const MAX_MANIFEST_UNPACKED: u64 = 160 * 1024 * 1024;

/// One userland component resolved through the build manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserlandMember {
    /// Manifest component name (`OS`, `Cryptex1,SystemOS`, `Cryptex1,AppOS`).
    pub component: String,
    /// ZIP member path from the manifest (e.g. `141-78788-086.dmg.aea`).
    pub path: String,
    /// SHA-384 component digest from the manifest (lower-case hex), if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha384: Option<String>,
    /// ZIP compression method from the central directory (0 = stored, 8 = deflated).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<u16>,
    /// Compressed size in the archive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packed_size: Option<u64>,
    /// Uncompressed size reported by the central directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uncompressed_size: Option<u64>,
}

/// Outcome of the optional member inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MembersInfo {
    pub resolved: bool,
    /// Chosen build identity (e.g. `vma2macosap / Customer Erase Install (IPSW) / macOS Customer`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<UserlandMember>,
    /// Why resolution failed, when `resolved` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Index the archive through `reader` and resolve userland members; never fails,
/// capturing errors in [`MembersInfo::error`].
pub fn inspect_remote_members(reader: &dyn RangeReader) -> MembersInfo {
    match resolve_from_reader(reader) {
        Ok(info) => info,
        Err(err) => MembersInfo {
            resolved: false,
            identity: None,
            members: Vec::new(),
            error: Some(err.to_string()),
        },
    }
}

/// Index the archive through `reader` and resolve the userland members.
pub fn resolve_from_reader(reader: &dyn RangeReader) -> Result<MembersInfo> {
    let index = ZipIndex::from_reader(reader)?;
    members_from_index(&index, reader)
}

/// Resolve the userland members using an already-parsed [`ZipIndex`].
pub fn members_from_index(index: &ZipIndex, reader: &dyn RangeReader) -> Result<MembersInfo> {
    let manifest_entry = index.get(BUILD_MANIFEST_NAME).ok_or_else(|| {
        AcquireError::Zip(format!("{BUILD_MANIFEST_NAME} not found in the archive"))
    })?;
    let manifest_bytes = read_member_bytes(manifest_entry, reader)?;
    let manifest_xml = String::from_utf8(manifest_bytes)
        .map_err(|e| AcquireError::Zip(format!("{BUILD_MANIFEST_NAME} is not valid UTF-8: {e}")))?;
    let root = plist::parse_plist(&manifest_xml)?;
    let identities = root
        .get("BuildIdentities")
        .and_then(PlistValue::as_array)
        .ok_or_else(|| {
            AcquireError::Catalog(format!(
                "{BUILD_MANIFEST_NAME} has no BuildIdentities array"
            ))
        })?;

    let candidates: Vec<&PlistValue> = identities
        .iter()
        .filter(|identity| {
            identity
                .get_path(&["Info", "DeviceClass"])
                .and_then(PlistValue::as_str)
                == Some(VIRTUAL_MAC_DEVICE_CLASS)
        })
        .collect();
    if candidates.is_empty() {
        return Err(AcquireError::Catalog(format!(
            "{BUILD_MANIFEST_NAME} has no identity with Info.DeviceClass = {VIRTUAL_MAC_DEVICE_CLASS} (VirtualMac2,1)"
        )));
    }
    let chosen = candidates
        .iter()
        .find(|identity| is_customer_erase_identity(identity))
        .copied()
        .unwrap_or(candidates[0]);

    let device_class = chosen
        .get_path(&["Info", "DeviceClass"])
        .and_then(PlistValue::as_str)
        .unwrap_or(VIRTUAL_MAC_DEVICE_CLASS);
    let variant = chosen
        .get_path(&["Info", "Variant"])
        .and_then(PlistValue::as_str)
        .unwrap_or("");
    let macos_variant = chosen
        .get_path(&["Info", "MacOSVariant"])
        .and_then(PlistValue::as_str)
        .unwrap_or("");
    let identity = [device_class, variant, macos_variant]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" / ");

    let manifest = chosen
        .get("Manifest")
        .and_then(PlistValue::as_dict)
        .ok_or_else(|| {
            AcquireError::Catalog(format!(
                "identity {identity:?} in {BUILD_MANIFEST_NAME} has no Manifest dictionary"
            ))
        })?;

    let mut members = Vec::with_capacity(USERLAND_COMPONENTS.len());
    for component in USERLAND_COMPONENTS {
        let comp = manifest
            .get(component)
            .and_then(PlistValue::as_dict)
            .ok_or_else(|| {
                AcquireError::Catalog(format!(
                    "identity {identity:?} has no {component} entry in its Manifest"
                ))
            })?;
        let info = comp.get("Info").and_then(PlistValue::as_dict);
        let path = info
            .and_then(|i| i.get("Path"))
            .or_else(|| comp.get("Path"))
            .and_then(PlistValue::as_str)
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .ok_or_else(|| {
                AcquireError::Catalog(format!(
                    "component {component} of identity {identity:?} has no Info.Path"
                ))
            })?;
        let digest = comp
            .get("Digest")
            .and_then(PlistValue::as_data)
            .or_else(|| {
                info.and_then(|i| i.get("Digest"))
                    .and_then(PlistValue::as_data)
            });
        let sha384 = match digest {
            Some(bytes) => {
                if bytes.len() != 48 {
                    return Err(AcquireError::Catalog(format!(
                        "component {component} digest is {} bytes, expected a 48-byte SHA-384",
                        bytes.len()
                    )));
                }
                Some(to_hex(bytes))
            }
            None => None,
        };
        let zip_entry = index.get(path);
        members.push(UserlandMember {
            component: component.to_string(),
            path: path.to_string(),
            sha384,
            method: zip_entry.map(|e| e.method),
            packed_size: zip_entry.map(|e| e.compressed_size),
            uncompressed_size: zip_entry.map(|e| e.uncompressed_size),
        });
    }

    Ok(MembersInfo {
        resolved: true,
        identity: Some(identity),
        members,
        error: None,
    })
}

fn is_customer_erase_identity(identity: &PlistValue) -> bool {
    let variant = identity
        .get_path(&["Info", "Variant"])
        .and_then(PlistValue::as_str)
        .unwrap_or("");
    let macos_variant = identity
        .get_path(&["Info", "MacOSVariant"])
        .and_then(PlistValue::as_str)
        .unwrap_or("");
    variant.contains("Erase") && (variant.contains("Customer") || macos_variant == "macOS Customer")
}

/// Read, inflate (if needed), and size-check one ZIP member. Intended for small
/// metadata members such as `BuildManifest.plist`; bounded by [`MAX_MANIFEST_UNPACKED`].
pub fn read_member_bytes(entry: &ZipEntry, reader: &dyn RangeReader) -> Result<Vec<u8>> {
    if entry.uncompressed_size > MAX_MANIFEST_UNPACKED {
        return Err(AcquireError::Zip(format!(
            "member {:?} is too large to buffer ({} bytes uncompressed; limit {MAX_MANIFEST_UNPACKED})",
            entry.name, entry.uncompressed_size
        )));
    }
    if entry.compressed_size > MAX_MANIFEST_PACKED {
        return Err(AcquireError::Zip(format!(
            "member {:?} is too large to fetch in one range ({} bytes compressed; limit {MAX_MANIFEST_PACKED})",
            entry.name, entry.compressed_size
        )));
    }
    let offset = zip::member_data_offset(entry, reader)?;
    let packed = reader.read_range(offset, entry.compressed_size)?;
    match entry.method {
        0 => {
            if packed.len() as u64 != entry.uncompressed_size {
                return Err(AcquireError::Zip(format!(
                    "stored member {:?} has {} bytes but the central directory says {}",
                    entry.name,
                    packed.len(),
                    entry.uncompressed_size
                )));
            }
            Ok(packed)
        }
        8 => {
            let mut out = Vec::with_capacity(entry.uncompressed_size.min(1 << 20) as usize);
            let mut decoder = DeflateDecoder::new(&packed[..]).take(entry.uncompressed_size + 1);
            decoder.read_to_end(&mut out).map_err(|e| {
                AcquireError::Zip(format!("inflating {:?} failed: {e}", entry.name))
            })?;
            if out.len() as u64 != entry.uncompressed_size {
                return Err(AcquireError::Zip(format!(
                    "inflated size mismatch for {:?}: expected {} bytes, got {}",
                    entry.name,
                    entry.uncompressed_size,
                    out.len()
                )));
            }
            Ok(out)
        }
        other => Err(AcquireError::Zip(format!(
            "unsupported ZIP compression method {other} for {:?}",
            entry.name
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zip::SliceRangeReader;
    use crate::zip::test_support::{TestEntry, build_zip};

    fn encode_base64(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
            if chunk.len() > 1 {
                out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(ALPHABET[(n & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    const OS_PATH: &str = "141-78788-086.dmg.aea";
    const SYS_PATH: &str = "141-78703-088.dmg.aea";
    const APP_PATH: &str = "141-78526-089.dmg";
    const OTHER_SYS_PATH: &str = "141-78712-088.dmg.aea";

    fn digest(seed: u8) -> Vec<u8> {
        (0..48).map(|i| seed.wrapping_add(i as u8)).collect()
    }

    fn manifest_xml() -> String {
        let os_digest = encode_base64(&digest(0x10));
        let sys_digest = encode_base64(&digest(0x40));
        let app_digest = encode_base64(&digest(0x70));
        let other_digest = encode_base64(&digest(0x90));
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>SupportedProductTypes</key>
  <array>
    <string>VirtualMac2,1</string>
    <string>Mac17,2</string>
  </array>
  <key>BuildIdentities</key>
  <array>
    <dict>
      <key>Info</key>
      <dict>
        <key>DeviceClass</key>
        <string>j804ap</string>
        <key>Variant</key>
        <string>Customer Erase Install (IPSW)</string>
        <key>MacOSVariant</key>
        <string>macOS Customer</string>
      </dict>
      <key>Manifest</key>
      <dict>
        <key>OS</key>
        <dict>
          <key>Digest</key>
          <data>{os_digest}</data>
          <key>Info</key>
          <dict><key>Path</key><string>{OS_PATH}</string></dict>
        </dict>
        <key>Cryptex1,SystemOS</key>
        <dict>
          <key>Digest</key>
          <data>{other_digest}</data>
          <key>Info</key>
          <dict><key>Path</key><string>{OTHER_SYS_PATH}</string></dict>
        </dict>
      </dict>
    </dict>
    <dict>
      <key>Info</key>
      <dict>
        <key>DeviceClass</key>
        <string>vma2macosap</string>
        <key>Variant</key>
        <string>Customer Update Install (IPSW)</string>
        <key>MacOSVariant</key>
        <string>macOS Customer</string>
      </dict>
      <key>Manifest</key>
      <dict>
        <key>OS</key>
        <dict>
          <key>Digest</key>
          <data>{os_digest}</data>
          <key>Info</key>
          <dict><key>Path</key><string>{OS_PATH}</string></dict>
        </dict>
        <key>Cryptex1,SystemOS</key>
        <dict>
          <key>Digest</key>
          <data>{other_digest}</data>
          <key>Info</key>
          <dict><key>Path</key><string>{OTHER_SYS_PATH}</string></dict>
        </dict>
      </dict>
    </dict>
    <dict>
      <key>Info</key>
      <dict>
        <key>DeviceClass</key>
        <string>vma2macosap</string>
        <key>Variant</key>
        <string>Customer Erase Install (IPSW)</string>
        <key>MacOSVariant</key>
        <string>macOS Customer</string>
      </dict>
      <key>Manifest</key>
      <dict>
        <key>OS</key>
        <dict>
          <key>Digest</key>
          <data>{os_digest}</data>
          <key>Info</key>
          <dict>
            <key>Path</key>
            <string>{OS_PATH}</string>
            <key>Personalize</key>
            <false/>
          </dict>
        </dict>
        <key>Cryptex1,SystemOS</key>
        <dict>
          <key>Digest</key>
          <data>{sys_digest}</data>
          <key>Info</key>
          <dict><key>Path</key><string>{SYS_PATH}</string></dict>
        </dict>
        <key>Cryptex1,AppOS</key>
        <dict>
          <key>Digest</key>
          <data>{app_digest}</data>
          <key>Info</key>
          <dict><key>Path</key><string>{APP_PATH}</string></dict>
        </dict>
        <key>Cryptex1,RosettaOS</key>
        <dict>
          <key>Digest</key>
          <data>{other_digest}</data>
          <key>Info</key>
          <dict><key>Path</key><string>141-78745-087.dmg</string></dict>
        </dict>
      </dict>
    </dict>
  </array>
</dict>
</plist>
"#
        )
    }

    fn sample_archive(manifest: &str) -> Vec<u8> {
        // Repetitive so the deflated member is actually smaller than the stored one.
        let app_data = b"app-cryptex-placeholder-data".repeat(16);
        build_zip(
            &[
                TestEntry {
                    name: "BuildManifest.plist",
                    data: manifest.as_bytes(),
                    deflate: true,
                },
                TestEntry {
                    name: OS_PATH,
                    data: b"os-image-placeholder",
                    deflate: false,
                },
                TestEntry {
                    name: SYS_PATH,
                    data: b"system-os-image-placeholder",
                    deflate: false,
                },
                TestEntry {
                    name: APP_PATH,
                    data: &app_data,
                    deflate: true,
                },
                TestEntry {
                    name: OTHER_SYS_PATH,
                    data: b"other-system-os",
                    deflate: false,
                },
            ],
            true,
        )
    }

    #[test]
    fn resolves_three_userland_members_for_virtual_mac_identity() {
        let xml = manifest_xml();
        let zip = sample_archive(&xml);
        let reader = SliceRangeReader::new(&zip);
        let info = resolve_from_reader(&reader).unwrap();
        assert!(info.resolved);
        assert_eq!(info.error, None);
        assert_eq!(
            info.identity.as_deref(),
            Some("vma2macosap / Customer Erase Install (IPSW) / macOS Customer")
        );
        let paths: Vec<&str> = info.members.iter().map(|m| m.path.as_str()).collect();
        assert_eq!(paths, vec![OS_PATH, SYS_PATH, APP_PATH]);
        let components: Vec<&str> = info.members.iter().map(|m| m.component.as_str()).collect();
        assert_eq!(
            components,
            vec!["OS", "Cryptex1,SystemOS", "Cryptex1,AppOS"]
        );

        let os = &info.members[0];
        assert_eq!(os.method, Some(0));
        assert_eq!(os.packed_size, Some(20));
        assert_eq!(os.uncompressed_size, Some(20));
        assert_eq!(os.sha384.as_deref(), Some(to_hex(&digest(0x10)).as_str()));
        let sys = &info.members[1];
        // Must pick the vma2macosap SystemOS (141-78703-088), not the newer-board image.
        assert_eq!(sys.path, SYS_PATH);
        assert_eq!(sys.packed_size, Some(27));
        assert_eq!(sys.sha384.as_deref(), Some(to_hex(&digest(0x40)).as_str()));
        let app = &info.members[2];
        assert_eq!(app.method, Some(8));
        assert!(app.packed_size.unwrap() < app.uncompressed_size.unwrap());
        assert_eq!(app.uncompressed_size, Some(28 * 16));
        assert_eq!(app.sha384.as_deref(), Some(to_hex(&digest(0x70)).as_str()));
    }

    #[test]
    fn reads_deflated_and_stored_members() {
        let zip = sample_archive(&manifest_xml());
        let index = ZipIndex::from_bytes(&zip).unwrap();
        let reader = SliceRangeReader::new(&zip);
        let manifest = index.get("BuildManifest.plist").unwrap();
        let bytes = read_member_bytes(manifest, &reader).unwrap();
        assert_eq!(String::from_utf8(bytes).unwrap(), manifest_xml());
        let stored = index.get(OS_PATH).unwrap();
        assert_eq!(
            read_member_bytes(stored, &reader).unwrap(),
            b"os-image-placeholder"
        );
    }

    #[test]
    fn inspect_wrapper_reports_errors_without_failing() {
        // Archive without BuildManifest.plist.
        let zip = build_zip(
            &[TestEntry {
                name: OS_PATH,
                data: b"x",
                deflate: false,
            }],
            false,
        );
        let info = inspect_remote_members(&SliceRangeReader::new(&zip));
        assert!(!info.resolved);
        assert!(info.members.is_empty());
        assert!(
            info.error
                .as_deref()
                .unwrap()
                .contains("BuildManifest.plist")
        );

        // Not a ZIP at all.
        let info = inspect_remote_members(&SliceRangeReader::new(b"not a zip archive at all"));
        assert!(!info.resolved);
        assert!(info.error.is_some());

        // Manifest without a vma2macosap identity.
        let xml = manifest_xml().replace("vma2macosap", "j999ap");
        let zip = sample_archive(&xml);
        let info = inspect_remote_members(&SliceRangeReader::new(&zip));
        assert!(!info.resolved);
        assert!(info.error.as_deref().unwrap().contains("vma2macosap"));
    }

    #[test]
    fn missing_component_or_bad_digest_is_an_error() {
        let xml = manifest_xml().replace("<key>Cryptex1,AppOS</key>", "<key>Cryptex1,Other</key>");
        let zip = sample_archive(&xml);
        let err = resolve_from_reader(&SliceRangeReader::new(&zip)).unwrap_err();
        assert!(err.to_string().contains("Cryptex1,AppOS"), "{err}");

        // A 32-byte digest (not SHA-384) must be rejected.
        let short = encode_base64(&[7u8; 32]);
        let xml = manifest_xml().replace(
            &format!("<data>{}</data>", encode_base64(&digest(0x10))),
            &format!("<data>{short}</data>"),
        );
        let zip = sample_archive(&xml);
        let err = resolve_from_reader(&SliceRangeReader::new(&zip)).unwrap_err();
        assert!(err.to_string().contains("48-byte"), "{err}");
    }
}
