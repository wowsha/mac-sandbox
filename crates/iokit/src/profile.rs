//! Single source of truth for the Mac identity exposed by the IOKit registry.
//!
//! The kernel layer's sysctls (`hw.model`, `hw.target`, `hw.product`,
//! `hw.cputype`, `hw.cpusubtype`, `hw.cpufamily`, `kern.hv_vmm_present`,
//! `hw.memsize`, `hw.ncpu`, ...) and commpage CPU information must be kept in
//! sync with the selected [`PlatformIdentity`]. The kernel crate should import
//! these values (or assert against them in tests) instead of hardcoding a
//! second copy.
//!
//! Two profiles are defined:
//! * [`PlatformIdentity::VIRTUAL_MAC_2_1`] — the default VM-style profile.
//! * [`PlatformIdentity::MACBOOK_AIR_10_1`] — a real-Mac M1 profile kept as a
//!   table entry for testing profile switching; it is **not** the default.
//!
//! Switching profiles only changes this table plus the kernel/commpage values
//! derived from it (notably `hv_vmm_present`: `1` for VirtualMac2,1 and `0` for
//! a real Mac). It does not add real hardware drivers; IOKit still exposes the
//! same stub service set unless entries are added/removed.

use crate::plist::{Dictionary, Value};

/// `CPU_TYPE_ARM64`.
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
/// `CPU_SUBTYPE_ARM64E`.
pub const CPU_SUBTYPE_ARM64E: u32 = 2;
/// `CPUFAMILY_ARM_COLL`.
pub const CPUFAMILY_ARM_COLL: u32 = 0x2876_f5b5;

/// Identity values for one Mac model/profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformIdentity {
    /// `hw.model`, device-tree `model`, `target-type`, `product-name`.
    pub model: &'static str,
    /// Device-tree `target-type`.
    pub target_type: &'static str,
    /// Device-tree `product-name` / `product`.
    pub product_name: &'static str,
    /// Device-tree `compatible` values. A single entry is exposed as a string
    /// property; multiple entries are exposed as an array.
    pub compatible: &'static [&'static str],
    /// Device-tree `board-id`.
    pub board_id: &'static str,
    /// Device-tree `IOPlatformUUID`.
    pub platform_uuid: &'static str,
    /// Device-tree `IOPlatformSerialNumber` / `serial-number`.
    pub serial_number: &'static str,
    /// Device-tree `manufacturer`.
    pub manufacturer: &'static str,
    /// `hw.memsize` / device-tree `memory-size`.
    pub memory_size: u64,
    /// CPU core clock frequency reported in the device tree.
    pub cpu_clock_frequency_hz: u64,
    /// ARM counter/timebase frequency (`mach_timebase_info` must agree).
    pub timebase_frequency_hz: u64,
    /// `hw.cputype`.
    pub cpu_type: u32,
    /// `hw.cpusubtype`.
    pub cpu_subtype: u32,
    /// `hw.cpufamily`.
    pub cpu_family: u32,
    /// `machdep.cpu.brand_string`.
    pub cpu_brand_string: &'static str,
    /// Logical CPU count exposed by sysctl/commpage.
    pub logical_cpu_count: u32,
    /// `kern.hv_vmm_present` (1 when running under a VM profile).
    pub hv_vmm_present: u8,
}

impl PlatformIdentity {
    /// Default VM-style Apple silicon profile. Keep this the default unless the
    /// whole kernel identity/commpage set is switched together.
    pub const VIRTUAL_MAC_2_1: Self = Self {
        model: "VirtualMac2,1",
        target_type: "VirtualMac2,1",
        product_name: "VirtualMac2,1",
        compatible: &["VirtualMac2,1"],
        board_id: "Mac-0000000000000001",
        platform_uuid: "A1B2C3D4-E5F6-4711-8899-AABBCCDDEEFF",
        serial_number: "C02VIRTUAL001",
        manufacturer: "Apple Inc.",
        memory_size: 8 * 1024 * 1024 * 1024,
        cpu_clock_frequency_hz: 3_200_000_000,
        timebase_frequency_hz: 24_000_000,
        cpu_type: CPU_TYPE_ARM64,
        cpu_subtype: CPU_SUBTYPE_ARM64E,
        cpu_family: CPUFAMILY_ARM_COLL,
        cpu_brand_string: "Apple M1",
        logical_cpu_count: 1,
        hv_vmm_present: 1,
    };

    /// Real MacBook Air (M1) profile for profile-switch tests. Not the default.
    pub const MACBOOK_AIR_10_1: Self = Self {
        model: "MacBookAir10,1",
        target_type: "MacBookAir10,1",
        product_name: "MacBookAir10,1",
        compatible: &["MacBookAir10,1", "AppleARM64"],
        board_id: "Mac-4B682C642B45593E",
        platform_uuid: "B4E7A1C2-5D3F-4E6A-9C8B-7F2D1A0B3C4D",
        serial_number: "C02M1AIR0001",
        manufacturer: "Apple Inc.",
        memory_size: 8 * 1024 * 1024 * 1024,
        cpu_clock_frequency_hz: 3_200_000_000,
        timebase_frequency_hz: 24_000_000,
        cpu_type: CPU_TYPE_ARM64,
        cpu_subtype: CPU_SUBTYPE_ARM64E,
        cpu_family: CPUFAMILY_ARM_COLL,
        cpu_brand_string: "Apple M1",
        logical_cpu_count: 8,
        hv_vmm_present: 0,
    };

    /// The profile value for the `compatible` device-tree property.
    pub fn compatible_value(&self) -> Value {
        if self.compatible.len() == 1 {
            Value::String(self.compatible[0].to_string())
        } else {
            Value::Array(
                self.compatible
                    .iter()
                    .map(|value| Value::String((*value).to_string()))
                    .collect(),
            )
        }
    }

    /// Identity properties for the `IOPlatformExpertDevice` / `IODeviceTree`
    /// root entry, derived entirely from this profile.
    pub fn identity_properties(&self) -> Dictionary {
        let mut props = Dictionary::new();
        props.insert(
            "IOPlatformUUID".to_string(),
            Value::String(self.platform_uuid.to_string()),
        );
        props.insert(
            "platform-uuid".to_string(),
            Value::String(self.platform_uuid.to_string()),
        );
        props.insert(
            "IOPlatformSerialNumber".to_string(),
            Value::String(self.serial_number.to_string()),
        );
        props.insert("model".to_string(), Value::String(self.model.to_string()));
        props.insert("compatible".to_string(), self.compatible_value());
        props.insert(
            "target-type".to_string(),
            Value::String(self.target_type.to_string()),
        );
        props.insert(
            "product-name".to_string(),
            Value::String(self.product_name.to_string()),
        );
        props.insert(
            "product".to_string(),
            Value::String(self.product_name.to_string()),
        );
        props.insert(
            "manufacturer".to_string(),
            Value::String(self.manufacturer.to_string()),
        );
        props.insert(
            "board-id".to_string(),
            Value::String(self.board_id.to_string()),
        );
        props.insert(
            "IOBoardProduct".to_string(),
            Value::String(self.model.to_string()),
        );
        props.insert(
            "serial-number".to_string(),
            Value::String(self.serial_number.to_string()),
        );
        props.insert(
            "clock-frequency".to_string(),
            Value::Integer(self.timebase_frequency_hz as i64),
        );
        props.insert(
            "memory-size".to_string(),
            Value::Integer(self.memory_size as i64),
        );
        props.insert("boot-args".to_string(), Value::String(String::new()));
        props.insert(
            "IOPlatformBootMode".to_string(),
            Value::String("normal".to_string()),
        );
        props.insert("IOPlatformSystemSleepPolicy".to_string(), Value::Integer(0));
        props.insert("SystemSleepPolicy".to_string(), Value::Integer(0));
        props.insert(
            "IOPlatformModel".to_string(),
            Value::String(self.model.to_string()),
        );
        props.insert(
            "reg".to_string(),
            Value::Data({
                let mut bytes = Vec::with_capacity(16);
                bytes.extend_from_slice(&0u64.to_le_bytes());
                bytes.extend_from_slice(&self.memory_size.to_le_bytes());
                bytes
            }),
        );
        props
    }

    /// Validates that the profile contains plausible, printable, safe identity
    /// values (no control characters, whitespace, shell metacharacters or
    /// Apple-internal build markers).
    pub fn validate(&self) -> Result<(), &'static str> {
        validate_model(self.model)?;
        if self.target_type != self.model || self.product_name != self.model {
            return Err("target-type and product-name must match model");
        }
        validate_safe_string(self.manufacturer, "manufacturer")?;
        validate_safe_string(self.cpu_brand_string, "cpu-brand")?;
        if self.compatible.is_empty() {
            return Err("compatible list is empty");
        }
        for value in self.compatible {
            validate_safe_string(value, "compatible")?;
        }
        if !self.compatible.contains(&self.model) {
            return Err("compatible list must contain model");
        }
        validate_board_id(self.board_id)?;
        validate_uuid(self.platform_uuid)?;
        validate_serial(self.serial_number)?;
        if self.memory_size < 512 * 1024 * 1024 || self.memory_size > 1024u64 * 1024 * 1024 * 1024 {
            return Err("memory-size out of range");
        }
        if self.timebase_frequency_hz != 24_000_000 {
            return Err("timebase-frequency must be 24 MHz");
        }
        if self.cpu_clock_frequency_hz == 0 || self.cpu_clock_frequency_hz > 10_000_000_000 {
            return Err("clock-frequency out of range");
        }
        if self.cpu_type != CPU_TYPE_ARM64
            || self.cpu_subtype != CPU_SUBTYPE_ARM64E
            || self.cpu_family != CPUFAMILY_ARM_COLL
        {
            return Err("unexpected ARM64e CPU identity");
        }
        if self.logical_cpu_count == 0 || self.hv_vmm_present > 1 {
            return Err("invalid cpu-count or hv_vmm_present");
        }
        Ok(())
    }
}

/// Helper for building a registry with a single profile in tests/diagnostics.
pub fn validate_safe_string(value: &str, what: &'static str) -> Result<(), &'static str> {
    if value.is_empty() || value.len() > 128 {
        return Err(what);
    }
    if value.trim() != value
        || !value
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && !b";|&$`<>(){}[]\\'\"".contains(&b))
    {
        return Err(what);
    }
    let lower = value.to_ascii_lowercase();
    if lower.contains("appleinternal") || lower.contains("internal") {
        return Err(what);
    }
    Ok(())
}

fn validate_model(model: &str) -> Result<(), &'static str> {
    validate_safe_string(model, "model")?;
    let (family, minor) = model.split_once(',').ok_or("model format")?;
    if family.is_empty()
        || !family.bytes().all(|b| b.is_ascii_alphanumeric())
        || minor.is_empty()
        || !minor.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("model format");
    }
    Ok(())
}

fn validate_board_id(board_id: &str) -> Result<(), &'static str> {
    let Some(rest) = board_id.strip_prefix("Mac-") else {
        return Err("board-id prefix");
    };
    if rest.len() != 16
        || !rest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    {
        return Err("board-id format");
    }
    Ok(())
}

fn validate_uuid(uuid: &str) -> Result<(), &'static str> {
    let groups: Vec<&str> = uuid.split('-').collect();
    let lengths = [8usize, 4, 4, 4, 12];
    if groups.len() != lengths.len() {
        return Err("uuid format");
    }
    for (group, expected) in groups.iter().zip(lengths) {
        if group.len() != expected
            || !group
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        {
            return Err("uuid format");
        }
    }
    Ok(())
}

fn validate_serial(serial: &str) -> Result<(), &'static str> {
    if !(8..=16).contains(&serial.len())
        || !serial
            .bytes()
            .all(|b: u8| b.is_ascii_digit() || b.is_ascii_uppercase())
    {
        return Err("serial format");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_profiles_validate() {
        for profile in [
            PlatformIdentity::VIRTUAL_MAC_2_1,
            PlatformIdentity::MACBOOK_AIR_10_1,
        ] {
            assert_eq!(profile.validate(), Ok(()));
            assert!(profile.compatible.contains(&profile.model));
        }
        assert_eq!(PlatformIdentity::VIRTUAL_MAC_2_1.validate(), Ok(()));
        assert_eq!(PlatformIdentity::MACBOOK_AIR_10_1.validate(), Ok(()));
    }

    #[test]
    fn invalid_profiles_are_rejected() {
        let mut bad = PlatformIdentity::VIRTUAL_MAC_2_1;
        bad.model = "VirtualMac2,1; rm -rf /";
        assert!(bad.validate().is_err());

        let mut bad = PlatformIdentity::VIRTUAL_MAC_2_1;
        bad.board_id = "not-a-board";
        assert!(bad.validate().is_err());

        let mut bad = PlatformIdentity::VIRTUAL_MAC_2_1;
        bad.platform_uuid = "not-a-uuid";
        assert!(bad.validate().is_err());

        let mut bad = PlatformIdentity::VIRTUAL_MAC_2_1;
        bad.compatible = &[];
        assert!(bad.validate().is_err());

        let mut bad = PlatformIdentity::VIRTUAL_MAC_2_1;
        bad.hv_vmm_present = 2;
        assert!(bad.validate().is_err());

        let mut bad = PlatformIdentity::VIRTUAL_MAC_2_1;
        bad.manufacturer = "AppleInternal";
        assert!(bad.validate().is_err());
    }

    #[test]
    fn compatible_single_vs_list() {
        assert_eq!(
            PlatformIdentity::VIRTUAL_MAC_2_1.compatible_value(),
            Value::String("VirtualMac2,1".to_string())
        );
        assert_eq!(
            PlatformIdentity::MACBOOK_AIR_10_1.compatible_value(),
            Value::Array(vec![
                Value::String("MacBookAir10,1".to_string()),
                Value::String("AppleARM64".to_string())
            ])
        );
    }
}
