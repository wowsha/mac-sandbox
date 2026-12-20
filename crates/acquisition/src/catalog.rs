//! Apple catalog parsing: GDMF (`gdmf.apple.com/v2/pmv`) and the macOS IPSW
//! catalog (`mesu.apple.com/.../com_apple_macOSIPSW.xml`).

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{AcquireError, Result};
use crate::plist::{self, PlistValue};
use crate::verify::normalize_sha1;

/// GDMF public asset catalog.
pub const GDMF_URL: &str = "https://gdmf.apple.com/v2/pmv";
/// Apple's XML plist catalog of macOS IPSW restore images.
pub const MESU_URL: &str =
    "https://mesu.apple.com/assets/macos/com_apple_macOSIPSW/com_apple_macOSIPSW.xml";
/// The device model whose restore entry describes the arm64 Virtualization.framework Mac.
pub const VIRTUAL_MAC_MODEL: &str = "VirtualMac2,1";
/// We only target macOS 27.
pub const TARGET_VERSION_PREFIX: &str = "27.";

/// One macOS entry from `PublicAssetSets.macOS` in the GDMF JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GdmfEntry {
    pub product_version: String,
    pub build: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub posting_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiration_date: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_devices: Vec<String>,
}

/// Parse the GDMF document and return every usable macOS entry in `PublicAssetSets`.
pub fn parse_gdmf(json: &str) -> Result<Vec<GdmfEntry>> {
    let value: serde_json::Value = serde_json::from_str(json)
        .map_err(|e| AcquireError::Catalog(format!("GDMF catalog is not valid JSON: {e}")))?;
    let array = value
        .pointer("/PublicAssetSets/macOS")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            AcquireError::Catalog(
                "GDMF catalog has no PublicAssetSets.macOS array (Apple may have changed the format)"
                    .into(),
            )
        })?;
    let mut entries = Vec::new();
    for item in array {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(product_version) = obj.get("ProductVersion").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(build) = obj.get("Build").and_then(|v| v.as_str()) else {
            continue;
        };
        let product_version = product_version.trim();
        let build = build.trim();
        if product_version.is_empty() || build.is_empty() {
            continue;
        }
        let non_empty = |key: &str| {
            obj.get(key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let supported_devices = obj
            .get("SupportedDevices")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        entries.push(GdmfEntry {
            product_version: product_version.to_string(),
            build: build.to_string(),
            posting_date: non_empty("PostingDate"),
            expiration_date: non_empty("ExpirationDate"),
            supported_devices,
        });
    }
    if entries.is_empty() {
        return Err(AcquireError::Catalog(
            "GDMF PublicAssetSets.macOS contains no usable entries".into(),
        ));
    }
    Ok(entries)
}

fn version_parts(version: &str) -> Option<Vec<u64>> {
    if version.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for piece in version.split('.') {
        if piece.is_empty() || !piece.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts.push(piece.parse::<u64>().ok()?);
    }
    Some(parts)
}

/// Numeric comparison of dotted version strings (`27.10` > `27.9`, `27.3.1` > `27.3`).
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let pa = version_parts(a).unwrap_or_default();
    let pb = version_parts(b).unwrap_or_default();
    let len = pa.len().max(pb.len());
    for i in 0..len {
        let x = pa.get(i).copied().unwrap_or(0);
        let y = pb.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            Ordering::Equal => continue,
            other => return other,
        }
    }
    Ordering::Equal
}

/// True when `version` is a well-formed `27.x` version.
pub fn is_macos27_version(version: &str) -> bool {
    version.starts_with(TARGET_VERSION_PREFIX)
        && version_parts(version).is_some_and(|p| p.first() == Some(&27) && p.len() >= 2)
}

/// Pick the newest public macOS 27 entry (highest numeric version; ties broken by
/// posting date, then build).
pub fn select_latest_macos27(entries: &[GdmfEntry]) -> Result<GdmfEntry> {
    entries
        .iter()
        .filter(|e| is_macos27_version(&e.product_version))
        .max_by(|a, b| {
            compare_versions(&a.product_version, &b.product_version)
                .then_with(|| a.posting_date.cmp(&b.posting_date))
                .then_with(|| a.build.cmp(&b.build))
        })
        .cloned()
        .ok_or_else(|| {
            AcquireError::Catalog(
                "GDMF PublicAssetSets.macOS has no entry with ProductVersion starting '27.'".into(),
            )
        })
}

/// Parse the `mesu` XML plist catalog.
pub fn parse_mesu(xml: &str) -> Result<PlistValue> {
    plist::parse_plist(xml)
}

/// Resolved restore entry for `VirtualMac2,1` with the SHA-1 borrowed from a
/// physical-Mac entry that shares the same `FirmwareURL`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualMacIpsw {
    pub product_version: String,
    pub build_version: String,
    pub firmware_url: String,
    pub firmware_sha1: String,
    /// Device model whose `Restore` entry supplied `FirmwareSHA1` (or `VirtualMac2,1` itself).
    pub firmware_sha1_source: String,
}

fn devices_dict<'a>(root: &'a PlistValue, model: &str) -> Result<&'a BTreeMap<String, PlistValue>> {
    let by_version = root
        .get("MobileDeviceSoftwareVersionsByVersion")
        .and_then(PlistValue::as_dict)
        .ok_or_else(|| {
            AcquireError::Catalog(
                "mesu plist has no MobileDeviceSoftwareVersionsByVersion dictionary".into(),
            )
        })?;
    // Apple uses "1". If that changes, fall back to any top-level version dictionary
    // that actually contains the requested model (BTreeMap order keeps it deterministic).
    if let Some(devices) = by_version
        .get("1")
        .and_then(|v| v.get("MobileDeviceSoftwareVersions"))
        .and_then(PlistValue::as_dict)
        && devices.contains_key(model)
    {
        return Ok(devices);
    }
    for version_value in by_version.values() {
        if let Some(devices) = version_value
            .get("MobileDeviceSoftwareVersions")
            .and_then(PlistValue::as_dict)
            && devices.contains_key(model)
        {
            return Ok(devices);
        }
    }
    Err(AcquireError::Catalog(format!(
        "mesu plist has no MobileDeviceSoftwareVersions entry for {model}"
    )))
}

fn required_string(
    dict: &BTreeMap<String, PlistValue>,
    key: &str,
    context: &str,
) -> Result<String> {
    dict.get(key)
        .and_then(PlistValue::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AcquireError::Catalog(format!("{context} is missing {key}")))
}

/// Walk `MobileDeviceSoftwareVersionsByVersion."1".MobileDeviceSoftwareVersions.
/// "VirtualMac2,1"."<build>".Restore` and resolve its `FirmwareSHA1` from physical-Mac
/// entries that share the same `FirmwareURL`.
pub fn find_virtual_mac_restore(
    root: &PlistValue,
    model: &str,
    build: &str,
) -> Result<VirtualMacIpsw> {
    let devices = devices_dict(root, model)?;
    let context = format!("mesu Restore entry for {model} build {build}");
    let model_dict = devices
        .get(model)
        .and_then(PlistValue::as_dict)
        .ok_or_else(|| AcquireError::Catalog(format!("mesu has no dictionary for {model}")))?;
    let build_dict = model_dict
        .get(build)
        .and_then(PlistValue::as_dict)
        .ok_or_else(|| {
            AcquireError::Catalog(format!(
                "mesu catalog has no {model} entry for build {build} (Apple only lists the current release)"
            ))
        })?;
    let restore = build_dict
        .get("Restore")
        .and_then(PlistValue::as_dict)
        .ok_or_else(|| AcquireError::Catalog(format!("{context} has no Restore dictionary")))?;
    let product_version = required_string(restore, "ProductVersion", &context)?;
    let build_version = required_string(restore, "BuildVersion", &context)?;
    let firmware_url = required_string(restore, "FirmwareURL", &context)?;
    if build_version != build {
        return Err(AcquireError::Catalog(format!(
            "{context} reports BuildVersion {build_version}, expected {build}"
        )));
    }

    let mut own_sha1: Option<String> = None;
    if let Some(raw) = restore
        .get("FirmwareSHA1")
        .and_then(PlistValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let normalized = normalize_sha1(raw).map_err(|e| {
            AcquireError::Catalog(format!("{context} has an invalid FirmwareSHA1: {e}"))
        })?;
        own_sha1 = Some(normalized);
    }

    // Collect FirmwareSHA1 values from every other device entry that shares the URL.
    let mut candidates: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (device, device_value) in devices {
        if device == model {
            continue;
        }
        let Some(device_dict) = device_value.as_dict() else {
            continue;
        };
        let Some(build_value) = device_dict.get(build) else {
            continue;
        };
        let Some(restore) = build_value
            .as_dict()
            .and_then(|d| d.get("Restore"))
            .and_then(PlistValue::as_dict)
        else {
            continue;
        };
        let Some(url) = restore.get("FirmwareURL").and_then(PlistValue::as_str) else {
            continue;
        };
        if url.trim() != firmware_url {
            continue;
        }
        let Some(raw_sha1) = restore
            .get("FirmwareSHA1")
            .and_then(PlistValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let normalized = normalize_sha1(raw_sha1).map_err(|e| {
            AcquireError::Catalog(format!(
                "mesu Restore entry for {device} build {build} has an invalid FirmwareSHA1: {e}"
            ))
        })?;
        candidates
            .entry(normalized)
            .or_default()
            .push(device.clone());
    }

    if let Some(sha1) = own_sha1 {
        if let Some(conflict) = candidates.keys().find(|k| **k != sha1) {
            return Err(AcquireError::Catalog(format!(
                "mesu catalog has conflicting FirmwareSHA1 values for {firmware_url}: {sha1} ({model}) vs {conflict}"
            )));
        }
        return Ok(VirtualMacIpsw {
            product_version,
            build_version,
            firmware_url,
            firmware_sha1: sha1,
            firmware_sha1_source: model.to_string(),
        });
    }

    match candidates.len() {
        0 => Err(AcquireError::Catalog(format!(
            "mesu catalog has no physical-Mac Restore entry with a FirmwareSHA1 for {firmware_url} (build {build})"
        ))),
        1 => {
            let (sha1, sources) = candidates.into_iter().next().expect("one candidate");
            let source = sources
                .iter()
                .find(|d| !d.eq_ignore_ascii_case(model))
                .or_else(|| sources.first())
                .cloned()
                .unwrap_or_default();
            Ok(VirtualMacIpsw {
                product_version,
                build_version,
                firmware_url,
                firmware_sha1: sha1,
                firmware_sha1_source: source,
            })
        }
        _ => Err(AcquireError::Catalog(format!(
            "mesu catalog has conflicting FirmwareSHA1 values for {firmware_url}: {}",
            candidates
                .iter()
                .map(|(sha1, devs)| format!("{sha1} ({})", devs.join(", ")))
                .collect::<Vec<_>>()
                .join(" vs ")
        ))),
    }
}

/// Search the whole catalog for `Restore` entries whose `FirmwareURL` equals `url`
/// (after trimming) and return the unique `FirmwareSHA1` if one exists.
///
/// Returns `Ok(None)` when no entry with that URL carries a SHA-1. Conflicting
/// SHA-1 values are an error.
pub fn find_firmware_sha1_for_url(
    root: &PlistValue,
    url: &str,
) -> Result<Option<(String, String)>> {
    let wanted = url.trim();
    let by_version = root
        .get("MobileDeviceSoftwareVersionsByVersion")
        .and_then(PlistValue::as_dict)
        .ok_or_else(|| {
            AcquireError::Catalog(
                "mesu plist has no MobileDeviceSoftwareVersionsByVersion dictionary".into(),
            )
        })?;
    let mut found: BTreeMap<String, String> = BTreeMap::new();
    for version_value in by_version.values() {
        let Some(devices) = version_value
            .get("MobileDeviceSoftwareVersions")
            .and_then(PlistValue::as_dict)
        else {
            continue;
        };
        for (device, device_value) in devices {
            let Some(device_dict) = device_value.as_dict() else {
                continue;
            };
            for build_value in device_dict.values() {
                let Some(restore) = build_value
                    .as_dict()
                    .and_then(|d| d.get("Restore"))
                    .and_then(PlistValue::as_dict)
                else {
                    continue;
                };
                let Some(candidate_url) = restore.get("FirmwareURL").and_then(PlistValue::as_str)
                else {
                    continue;
                };
                if candidate_url.trim() != wanted {
                    continue;
                }
                let Some(raw_sha1) = restore
                    .get("FirmwareSHA1")
                    .and_then(PlistValue::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let normalized = normalize_sha1(raw_sha1).map_err(|e| {
                    AcquireError::Catalog(format!(
                        "mesu Restore entry for {device} has an invalid FirmwareSHA1: {e}"
                    ))
                })?;
                found.entry(normalized).or_insert_with(|| device.clone());
            }
        }
    }
    match found.len() {
        0 => Ok(None),
        1 => Ok(found.into_iter().next()),
        _ => Err(AcquireError::Catalog(format!(
            "mesu catalog has conflicting FirmwareSHA1 values for {wanted}: {}",
            found
                .iter()
                .map(|(sha1, dev)| format!("{sha1} ({dev})"))
                .collect::<Vec<_>>()
                .join(" vs ")
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GDMF_SAMPLE: &str = r#"{
      "PublicAssetSets": {
        "iOS": [
          {"ProductVersion": "27.2", "Build": "24C100", "PostingDate": "2026-12-01", "SupportedDevices": ["iPhone99,1"]}
        ],
        "macOS": [
          {"ProductVersion": "26.7.4", "Build": "25G429", "PostingDate": "2026-12-14", "ExpirationDate": "2027-03-20", "SupportedDevices": ["Mac17,1"]},
          {"ProductVersion": "27.2.1", "Build": "26B131", "PostingDate": "2026-11-09", "SupportedDevices": ["Mac17,2"]},
          {"ProductVersion": "27.3", "Build": "26C62", "PostingDate": "2026-12-14", "ExpirationDate": "2027-03-20", "SupportedDevices": ["J180dAP", "VMA2MACOSAP"]},
          {"ProductVersion": "27.3", "Build": "26C99", "PostingDate": "2026-12-01", "SupportedDevices": []},
          {"ProductVersion": "15.8.4", "Build": "24H326", "PostingDate": "2026-12-14"},
          {"ProductVersion": "27.0", "Build": "26A428", "PostingDate": "2026-09-14"},
          {"Build": "26X1", "PostingDate": "2026-12-14"}
        ],
        "visionOS": []
      },
      "AssetSets": {"macOS": [{"ProductVersion": "27.9", "Build": "26Z99"}]}
    }"#;

    #[test]
    fn parses_gdmf_and_picks_newest_27() {
        let entries = parse_gdmf(GDMF_SAMPLE).unwrap();
        assert_eq!(entries.len(), 6);
        let latest = select_latest_macos27(&entries).unwrap();
        assert_eq!(latest.product_version, "27.3");
        // Same version: later posting date wins.
        assert_eq!(latest.build, "26C62");
        assert_eq!(latest.posting_date.as_deref(), Some("2026-12-14"));
        assert_eq!(latest.expiration_date.as_deref(), Some("2027-03-20"));
        assert_eq!(latest.supported_devices, vec!["J180dAP", "VMA2MACOSAP"]);
    }

    #[test]
    fn numeric_version_ordering() {
        assert_eq!(compare_versions("27.10", "27.9"), Ordering::Greater);
        assert_eq!(compare_versions("27.3.1", "27.3"), Ordering::Greater);
        assert_eq!(compare_versions("27.3", "27.3.0"), Ordering::Equal);
        assert_eq!(compare_versions("27.3", "27.2.9"), Ordering::Greater);
        assert!(is_macos27_version("27.3"));
        assert!(is_macos27_version("27.10.2"));
        assert!(!is_macos27_version("27"));
        assert!(!is_macos27_version("27."));
        assert!(!is_macos27_version("26.7.4"));
        assert!(!is_macos27_version("270.1"));

        let entries = vec![
            GdmfEntry {
                product_version: "27.9".into(),
                build: "26J1".into(),
                posting_date: None,
                expiration_date: None,
                supported_devices: vec![],
            },
            GdmfEntry {
                product_version: "27.10".into(),
                build: "26K1".into(),
                posting_date: None,
                expiration_date: None,
                supported_devices: vec![],
            },
        ];
        assert_eq!(select_latest_macos27(&entries).unwrap().build, "26K1");
    }

    #[test]
    fn gdmf_errors_are_clear() {
        let err = parse_gdmf("not json").unwrap_err();
        assert!(matches!(err, AcquireError::Catalog(_)));
        let err = parse_gdmf(r#"{"PublicAssetSets":{"iOS":[]}}"#).unwrap_err();
        assert!(err.to_string().contains("PublicAssetSets.macOS"));
        let err = parse_gdmf(r#"{"PublicAssetSets":{"macOS":[]}}"#).unwrap_err();
        assert!(matches!(err, AcquireError::Catalog(_)));
        assert!(select_latest_macos27(&[]).is_err());
        let only26 = parse_gdmf(
            r#"{"PublicAssetSets":{"macOS":[{"ProductVersion":"26.7.4","Build":"25G429"}]}}"#,
        )
        .unwrap();
        let err = select_latest_macos27(&only26).unwrap_err();
        assert!(err.to_string().contains("'27.'"));
    }

    // Shape mirrors the live mesu catalog (2026-12-20): VirtualMac2,1 has no SHA-1,
    // physical Macs sharing its URL carry FirmwareSHA1, plus a second URL for another build.
    const MESU_SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>MobileDeviceProductTypes</key>
  <dict>
    <key>DFU</key>
    <dict>
      <key>570458371</key>
      <string>Macmini9,1</string>
    </dict>
  </dict>
  <key>MobileDeviceSoftwareVersionsByVersion</key>
  <dict>
    <key>1</key>
    <dict>
      <key>MobileDeviceSoftwareVersions</key>
      <dict>
        <key>VirtualMac2,1</key>
        <dict>
          <key>26C62</key>
          <dict>
            <key>Restore</key>
            <dict>
              <key>BuildVersion</key>
              <string>26C62</string>
              <key>FirmwareURL</key>
              <string>https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw</string>
              <key>ProductVersion</key>
              <string>27.3</string>
            </dict>
          </dict>
        </dict>
        <key>Macmini9,1</key>
        <dict>
          <key>26C62</key>
          <dict>
            <key>Restore</key>
            <dict>
              <key>BuildVersion</key>
              <string>26C62</string>
              <key>DocumentationURL</key>
              <string></string>
              <key>FirmwareSHA1</key>
              <string>01a520263721633a6f67b70dd7c3b54d544824b6</string>
              <key>FirmwareURL</key>
              <string>https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw</string>
              <key>ProductVersion</key>
              <string>27.3</string>
            </dict>
          </dict>
          <key>Unknown</key>
          <dict>
            <key>Universal</key>
            <dict>
              <key>Restore</key>
              <dict>
                <key>BuildVersion</key>
                <string>26C62</string>
                <key>FirmwareURL</key>
                <string>https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw</string>
              </dict>
            </dict>
          </dict>
        </dict>
        <key>MacBookPro18,1</key>
        <dict>
          <key>26C62</key>
          <dict>
            <key>Restore</key>
            <dict>
              <key>BuildVersion</key>
              <string>26C62</string>
              <key>FirmwareSHA1</key>
              <string>01A520263721633A6F67B70DD7C3B54D544824B6</string>
              <key>FirmwareURL</key>
              <string>https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw</string>
              <key>ProductVersion</key>
              <string>27.3</string>
            </dict>
          </dict>
        </dict>
        <key>Mac17,2</key>
        <dict>
          <key>26B131</key>
          <dict>
            <key>Restore</key>
            <dict>
              <key>BuildVersion</key>
              <string>26B131</string>
              <key>FirmwareSHA1</key>
              <string>1111111111111111111111111111111111111111</string>
              <key>FirmwareURL</key>
              <string>https://updates.cdn-apple.com/2026FallFCS/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/UniversalMac_27.2.1_26B131_Restore.ipsw</string>
              <key>ProductVersion</key>
              <string>27.2.1</string>
            </dict>
          </dict>
        </dict>
      </dict>
    </dict>
  </dict>
</dict>
</plist>
"#;

    const REF_SHA1: &str = "01a520263721633a6f67b70dd7c3b54d544824b6";
    const REF_URL: &str = "https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw";

    #[test]
    fn finds_virtual_mac_restore_and_borrows_sha1() {
        let root = parse_mesu(MESU_SAMPLE).unwrap();
        let entry = find_virtual_mac_restore(&root, VIRTUAL_MAC_MODEL, "26C62").unwrap();
        assert_eq!(entry.product_version, "27.3");
        assert_eq!(entry.build_version, "26C62");
        assert_eq!(entry.firmware_url, REF_URL);
        assert_eq!(entry.firmware_sha1, REF_SHA1);
        // Candidates are BTreeMap-sorted: MacBookPro18,1 comes before Macmini9,1.
        assert_eq!(entry.firmware_sha1_source, "MacBookPro18,1");
    }

    #[test]
    fn missing_build_and_missing_or_conflicting_sha1_are_errors() {
        let root = parse_mesu(MESU_SAMPLE).unwrap();
        let err = find_virtual_mac_restore(&root, VIRTUAL_MAC_MODEL, "26Z99").unwrap_err();
        assert!(err.to_string().contains("26Z99"));

        // No physical entry for this URL -> no SHA-1.
        let orphan = MESU_SAMPLE
            .replace(
                "01a520263721633a6f67b70dd7c3b54d544824b6",
                "2222222222222222222222222222222222222222",
            )
            .replace(
                "01A520263721633A6F67B70DD7C3B54D544824B6",
                "3333333333333333333333333333333333333333",
            );
        let root = parse_mesu(&orphan).unwrap();
        let err = find_virtual_mac_restore(&root, VIRTUAL_MAC_MODEL, "26C62").unwrap_err();
        assert!(err.to_string().contains("conflicting"), "{err}");

        let orphan = MESU_SAMPLE
            .replace("01a520263721633a6f67b70dd7c3b54d544824b6", "")
            .replace("01A520263721633A6F67B70DD7C3B54D544824B6", "");
        assert!(!orphan.contains("01a520263721633a6f67b70dd7c3b54d544824b6"));
        assert!(orphan.contains("FirmwareSHA1"));
        let root = parse_mesu(&orphan).unwrap();
        let err = find_virtual_mac_restore(&root, VIRTUAL_MAC_MODEL, "26C62").unwrap_err();
        assert!(err.to_string().contains("no physical-Mac"), "{err}");
    }

    #[test]
    fn lookups_by_url_for_explicit_downloads() {
        let root = parse_mesu(MESU_SAMPLE).unwrap();
        let (sha1, device) = find_firmware_sha1_for_url(&root, REF_URL).unwrap().unwrap();
        assert_eq!(sha1, REF_SHA1);
        assert!(device == "MacBookPro18,1" || device == "Macmini9,1");
        assert!(
            find_firmware_sha1_for_url(
                &root,
                "https://updates.cdn-apple.com/2026FallFCS/00000000-0000-0000-0000-000000000000/UniversalMac_27.0_26A428_Restore.ipsw"
            )
            .unwrap()
            .is_none()
        );
        let other = find_firmware_sha1_for_url(
            &root,
            "https://updates.cdn-apple.com/2026FallFCS/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/UniversalMac_27.2.1_26B131_Restore.ipsw",
        )
        .unwrap()
        .unwrap();
        assert_eq!(other.0, "1111111111111111111111111111111111111111");
    }

    #[test]
    fn virtual_mac_entry_with_its_own_sha1_is_accepted() {
        let xml = MESU_SAMPLE.replace(
            "<key>FirmwareURL</key>\n              <string>https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw</string>\n              <key>ProductVersion</key>\n              <string>27.3</string>\n            </dict>\n          </dict>\n        </dict>\n        <key>Macmini9,1</key>",
            "<key>FirmwareSHA1</key>\n              <string>01a520263721633a6f67b70dd7c3b54d544824b6</string>\n              <key>FirmwareURL</key>\n              <string>https://updates.cdn-apple.com/2026FallFCS/4686dae0-e307-41d0-91de-505318423d84/UniversalMac_27.3_26C62_Restore.ipsw</string>\n              <key>ProductVersion</key>\n              <string>27.3</string>\n            </dict>\n          </dict>\n        </dict>\n        <key>Macmini9,1</key>",
        );
        let root = parse_mesu(&xml).unwrap();
        let entry = find_virtual_mac_restore(&root, VIRTUAL_MAC_MODEL, "26C62").unwrap();
        assert_eq!(entry.firmware_sha1, REF_SHA1);
        assert_eq!(entry.firmware_sha1_source, VIRTUAL_MAC_MODEL);
    }
}
