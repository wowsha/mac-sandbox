//! In-memory IOKit registry: entries, planes, class conformance and matching.
//!
//! The registry is deliberately data-driven: [`Registry::apple_silicon`]
//! describes a plausible Apple silicon (`VirtualMac2,1`-style) machine as a
//! table of entries and class relationships, while matching and traversal are
//! generic over that table.

use std::collections::{BTreeMap, BTreeSet};

use crate::plist::{Dictionary, Value};
use crate::profile::PlatformIdentity;

/// Default IOService plane name.
pub const IOSERVICE_PLANE: &str = "IOService";
/// Device tree plane name.
pub const IODEVICETREE_PLANE: &str = "IODeviceTree";
/// Power plane name.
pub const IOPOWER_PLANE: &str = "IOPower";
/// USB plane name.
pub const IOUSB_PLANE: &str = "IOUSB";
/// Default match category used when an entry has no `IOMatchCategory`.
pub const DEFAULT_MATCH_CATEGORY: &str = "IODefaultMatchCategory";

/// User-client personality attached to a service entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserClientKind {
    Generic,
    AppleSmc,
    AppleKeyStore,
    AppleMobileFileIntegrity,
    IoSurfaceRoot,
    IoHidSystem,
    IoGpuDevice,
    IoMobileFramebuffer,
}

/// One registry entry (an IOKit service or registry node).
#[derive(Debug, Clone)]
pub struct Entry {
    /// Stable 64-bit registry entry id (`io_registry_entry_get_registry_entry_id`).
    pub id: u64,
    /// Entry name (`IORegistryEntryGetName`).
    pub name: String,
    /// Most-derived class name (`io_object_get_class`).
    pub class: String,
    /// Plane memberships. A `None` parent means the entry is the root of that
    /// plane; `Some(id)` is its provider in the plane.
    pub parents: BTreeMap<String, Option<u64>>,
    /// Properties exposed through the registry MIG routines.
    pub properties: Dictionary,
    /// Optional `location` in plane (`IORegistryEntryGetLocationInPlane`).
    pub location: Option<String>,
    /// User client handed out by `io_service_open_extended`.
    pub user_client: Option<UserClientKind>,
    /// Synthetic busy state returned by `io_service_get_busy_state`.
    pub busy: bool,
    /// Synthetic retain count for `io_object_get_retain_count`.
    pub retain_count: u32,
    /// Authorization id (`io_service_get_authorization_id`).
    pub authorization_id: u64,
}

/// The IOKit registry.
#[derive(Debug, Clone)]
pub struct Registry {
    entries: Vec<Entry>,
    by_id: BTreeMap<u64, usize>,
    class_parents: BTreeMap<String, Option<String>>,
    next_id: u64,
    profile: PlatformIdentity,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    /// Empty registry with the base `IORegistryEntry` class registered.
    pub fn new() -> Self {
        let mut class_parents = BTreeMap::new();
        class_parents.insert("IORegistryEntry".to_string(), None);
        Self {
            entries: Vec::new(),
            by_id: BTreeMap::new(),
            class_parents,
            next_id: 1,
            profile: PlatformIdentity::VIRTUAL_MAC_2_1,
        }
    }

    /// Declares `class` as a subclass of `parent` (or a root class when
    /// `parent` is `None`).
    pub fn register_class(&mut self, class: &str, parent: Option<&str>) {
        self.class_parents
            .insert(class.to_string(), parent.map(|p| p.to_string()));
    }

    /// True when `class` is `target` or inherits from it. Every class is
    /// treated as conforming to `IORegistryEntry`.
    pub fn class_conforms(&self, class: &str, target: &str) -> bool {
        if class == target || target == "IORegistryEntry" {
            return true;
        }
        let mut current = Some(class);
        let mut hops = 0usize;
        while let Some(name) = current {
            if name == target {
                return true;
            }
            hops += 1;
            if hops > 64 {
                break;
            }
            current = match self.class_parents.get(name) {
                Some(parent) => parent.as_deref(),
                None => None,
            };
        }
        false
    }

    /// Superclass name of `class` (`io_object_get_superclass`).
    pub fn superclass(&self, class: &str) -> Option<&str> {
        self.class_parents
            .get(class)
            .and_then(|parent| parent.as_deref())
    }

    /// Adds an entry and returns its id.
    pub fn add_entry(
        &mut self,
        name: impl Into<String>,
        class: impl Into<String>,
        properties: Dictionary,
    ) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let entry = Entry {
            id,
            name: name.into(),
            class: class.into(),
            parents: BTreeMap::new(),
            properties,
            location: None,
            user_client: None,
            busy: false,
            retain_count: 1,
            authorization_id: 0,
        };
        self.by_id.insert(id, self.entries.len());
        self.entries.push(entry);
        id
    }

    /// Sets the class conformance of a registered entry, e.g. when an entry
    /// is created before its placeholder class exists.
    pub fn set_class(&mut self, id: u64, class: &str) {
        if let Some(entry) = self.entry_mut(id) {
            entry.class = class.to_string();
        }
    }

    /// Attaches `client` as the user-client personality for an entry.
    pub fn set_user_client(&mut self, id: u64, client: UserClientKind) {
        if let Some(entry) = self.entry_mut(id) {
            entry.user_client = Some(client);
        }
    }

    /// Sets the entry's location string (e.g. `"0"`).
    pub fn set_location(&mut self, id: u64, location: impl Into<String>) {
        if let Some(entry) = self.entry_mut(id) {
            entry.location = Some(location.into());
        }
    }

    /// Sets a property on an entry.
    pub fn set_property(&mut self, id: u64, key: impl Into<String>, value: Value) {
        if let Some(entry) = self.entry_mut(id) {
            entry.properties.insert(key.into(), value);
        }
    }

    /// Adds `child` to `plane`, optionally under `parent`.
    ///
    /// Passing `None` makes `child` a root of the plane.
    pub fn link(&mut self, child: u64, plane: &str, parent: Option<u64>) {
        if let Some(entry) = self.entry_mut(child) {
            entry.parents.insert(plane.to_string(), parent);
        }
    }

    /// Links a child in the IOService and IOPower planes.
    pub fn link_service(&mut self, child: u64, parent: u64) {
        self.link(child, IOSERVICE_PLANE, Some(parent));
        self.link(child, IOPOWER_PLANE, Some(parent));
    }

    /// Links a child in the IODeviceTree plane.
    pub fn link_device_tree(&mut self, child: u64, parent: u64) {
        self.link(child, IODEVICETREE_PLANE, Some(parent));
    }

    /// Looks up an entry by id.
    pub fn entry(&self, id: u64) -> Option<&Entry> {
        self.by_id.get(&id).map(|&index| &self.entries[index])
    }

    /// Mutable entry lookup by id.
    pub fn entry_mut(&mut self, id: u64) -> Option<&mut Entry> {
        let index = *self.by_id.get(&id)?;
        self.entries.get_mut(index)
    }

    /// All entries in insertion (registration) order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Entry ids in insertion order.
    pub fn ids(&self) -> Vec<u64> {
        self.entries.iter().map(|entry| entry.id).collect()
    }

    /// Root entry of the registry (`IORegistryGetRootEntry`), conventionally
    /// entry id 1.
    pub fn root_entry(&self) -> Option<u64> {
        self.entry(1).map(|entry| entry.id).or_else(|| {
            self.entries
                .iter()
                .find(|entry| entry.parents.get(IOSERVICE_PLANE) == Some(&None))
                .map(|entry| entry.id)
        })
    }

    /// Parent of `entry` in `plane`.
    pub fn parent_in_plane(&self, entry: u64, plane: &str) -> Option<u64> {
        self.entry(entry)?.parents.get(plane).copied().flatten()
    }

    /// True when `entry` belongs to `plane` (root or child).
    pub fn in_plane(&self, entry: u64, plane: &str) -> bool {
        self.entry(entry)
            .is_some_and(|entry| entry.parents.contains_key(plane))
    }

    /// Direct children of `entry` in `plane`, in id order.
    pub fn children_in_plane(&self, entry: u64, plane: &str) -> Vec<u64> {
        let mut children: Vec<u64> = self
            .entries
            .iter()
            .filter(|candidate| candidate.parents.get(plane) == Some(&Some(entry)))
            .map(|candidate| candidate.id)
            .collect();
        children.sort_unstable();
        children
    }

    /// Parents of `entry` in `plane`, nearest first.
    pub fn parent_chain(&self, entry: u64, plane: &str) -> Vec<u64> {
        let mut chain = Vec::new();
        let mut current = self.parent_in_plane(entry, plane);
        let mut seen = BTreeSet::new();
        while let Some(parent) = current {
            if !seen.insert(parent) {
                break;
            }
            chain.push(parent);
            current = self.parent_in_plane(parent, plane);
        }
        chain
    }

    /// Roots of `plane` (entries whose parent is `None`).
    pub fn plane_roots(&self, plane: &str) -> Vec<u64> {
        self.entries
            .iter()
            .filter(|entry| entry.parents.get(plane) == Some(&None))
            .map(|entry| entry.id)
            .collect()
    }

    /// All entries in `plane`, depth-first pre-order starting at the roots.
    pub fn entries_in_plane(&self, plane: &str) -> Vec<u64> {
        let mut out = Vec::new();
        let mut stack: Vec<u64> = self.plane_roots(plane);
        stack.reverse();
        while let Some(id) = stack.pop() {
            out.push(id);
            let mut children = self.children_in_plane(id, plane);
            children.reverse();
            stack.extend(children);
        }
        out
    }

    /// Descendants of `entry` in `plane` (pre-order). The starting entry is
    /// not included.
    pub fn descendants_in_plane(&self, entry: u64, plane: &str) -> Vec<u64> {
        let mut out = Vec::new();
        let mut stack: Vec<u64> = self.children_in_plane(entry, plane);
        stack.reverse();
        while let Some(id) = stack.pop() {
            out.push(id);
            let mut children = self.children_in_plane(id, plane);
            children.reverse();
            stack.extend(children);
        }
        out
    }

    /// Canonical path of `entry` in `plane`, e.g. `IOService:/AppleARMPE/...`
    /// or `IODeviceTree:/chosen`.
    pub fn path_in_plane(&self, entry: u64, plane: &str) -> Option<String> {
        let target = self.entry(entry)?;
        if !target.parents.contains_key(plane) {
            return None;
        }
        let mut names = Vec::new();
        let mut seen = BTreeSet::new();
        let mut current = entry;
        loop {
            if !seen.insert(current) {
                return None;
            }
            let node = self.entry(current)?;
            names.push(node.name.clone());
            match node.parents.get(plane).copied() {
                Some(Some(parent)) => current = parent,
                Some(None) => break,
                None => return None,
            }
        }
        names.reverse();
        if names.len() <= 1 {
            Some(format!("{plane}:/"))
        } else {
            Some(format!("{plane}:/{}", names[1..].join("/")))
        }
    }

    /// Resolves a registry path such as `IODeviceTree:/memory` or
    /// `IOService:/AppleARMPE/AppleARMIODevice/AppleSMC`.
    pub fn entry_from_path(&self, path: &str) -> Option<u64> {
        let (plane, rest) = path.split_once(':')?;
        let plane = if plane.is_empty() {
            IOSERVICE_PLANE
        } else {
            plane
        };
        let rest = rest.trim_start_matches('/');
        let mut roots = self.plane_roots(plane);
        if roots.is_empty() {
            return None;
        }
        let mut current = roots.remove(0);
        if rest.is_empty() {
            return Some(current);
        }
        for segment in rest.split('/').filter(|s| !s.is_empty()) {
            let next = self
                .children_in_plane(current, plane)
                .into_iter()
                .find(|id| self.entry(*id).is_some_and(|e| e.name == segment))?;
            current = next;
        }
        Some(current)
    }

    /// Resolves a path in any plane, for `IOPathMatch`.
    fn matches_path(&self, entry: u64, wanted: &str) -> bool {
        if let Some(candidate) = self.entry(entry) {
            for plane in candidate.parents.keys() {
                if let Some(path) = self.path_in_plane(entry, plane)
                    && path == wanted
                {
                    return true;
                }
            }
        }
        false
    }

    /// Evaluates a property-list matching dictionary against one entry.
    pub fn entry_matches(&self, entry: u64, matching: &Dictionary) -> bool {
        let Some(candidate) = self.entry(entry) else {
            return false;
        };
        for (key, expected) in matching {
            let matched = match key.as_str() {
                "IOProviderClass" | "IOClass" => match expected {
                    Value::String(class) => self.class_conforms(&candidate.class, class),
                    Value::Array(classes) => classes.iter().any(|value| {
                        value
                            .as_str()
                            .is_some_and(|class| self.class_conforms(&candidate.class, class))
                    }),
                    _ => false,
                },
                "IONameMatch" => match expected {
                    Value::String(pattern) => name_matches(&candidate.name, pattern),
                    Value::Array(patterns) => patterns.iter().any(|value| {
                        value
                            .as_str()
                            .is_some_and(|pattern| name_matches(&candidate.name, pattern))
                    }),
                    _ => false,
                },
                "IOLocationMatch" => expected
                    .as_str()
                    .is_some_and(|wanted| candidate.location.as_deref() == Some(wanted)),
                "IOPropertyMatch" => match expected {
                    Value::Dictionary(wanted) => {
                        property_dict_matches(&candidate.properties, wanted)
                    }
                    _ => false,
                },
                "IOResourceMatch" => match expected {
                    Value::String(name) => candidate.properties.contains_key(name),
                    Value::Array(names) => names.iter().all(|value| {
                        value
                            .as_str()
                            .is_some_and(|name| candidate.properties.contains_key(name))
                    }),
                    Value::Dictionary(names) => names
                        .keys()
                        .all(|name| candidate.properties.contains_key(name)),
                    _ => false,
                },
                "IOBSDNameMatch" => {
                    let actual = candidate.properties.get("BSD Name").and_then(Value::as_str);
                    match expected {
                        Value::String(pattern) => {
                            actual.is_some_and(|name| name_matches(name, pattern))
                        }
                        Value::Array(patterns) => patterns.iter().any(|value| {
                            value.as_str().is_some_and(|pattern| {
                                actual.is_some_and(|name| name_matches(name, pattern))
                            })
                        }),
                        _ => false,
                    }
                }
                "IOPathMatch" => {
                    if expected
                        .as_str()
                        .is_some_and(|wanted| self.matches_path(entry, wanted))
                    {
                        true
                    } else {
                        // Also accept an IOPathMatch key inside IOPropertyMatch
                        // via the device-tree `name` property.
                        expected.as_str().is_some_and(|wanted| {
                            wanted == candidate.name || self.entry_from_path(wanted) == Some(entry)
                        })
                    }
                }
                "IOMatchCategory" => expected.as_str().is_some_and(|wanted| {
                    let effective = candidate
                        .properties
                        .get("IOMatchCategory")
                        .and_then(Value::as_str)
                        .unwrap_or(DEFAULT_MATCH_CATEGORY);
                    effective == wanted
                }),
                "IORegistryEntryID" => expected.as_u64().is_some_and(|wanted| wanted == entry),
                "IOPropertyExistsMatch" => match expected {
                    Value::String(name) => candidate.properties.contains_key(name),
                    Value::Array(names) => names.iter().all(|value| {
                        value
                            .as_str()
                            .is_some_and(|name| candidate.properties.contains_key(name))
                    }),
                    _ => false,
                },
                "IOParentMatch" => {
                    let wants = expected.as_deref_dict();
                    if let Some(wants) = wants {
                        let mut found = false;
                        for plane in candidate.parents.keys() {
                            for parent in self.parent_chain(entry, plane) {
                                if self.entry_matches(parent, wants) {
                                    found = true;
                                    break;
                                }
                            }
                            if found {
                                break;
                            }
                        }
                        found
                    } else {
                        false
                    }
                }
                // Unknown keys are ignored by the matching engine, like IOKit.
                _ => true,
            };
            if !matched {
                return false;
            }
        }
        true
    }

    /// All IOService entries matching `matching`, in registry id order.
    pub fn matching_services(&self, matching: &Dictionary) -> Vec<u64> {
        let mut out = Vec::new();
        for candidate in &self.entries {
            let in_service_plane = candidate.parents.contains_key(IOSERVICE_PLANE);
            if !in_service_plane || !self.class_conforms(&candidate.class, "IOService") {
                continue;
            }
            if self.entry_matches(candidate.id, matching) {
                out.push(candidate.id);
            }
        }
        out.sort_unstable();
        out
    }

    /// First matching service.
    pub fn matching_service(&self, matching: &Dictionary) -> Option<u64> {
        self.matching_services(matching).into_iter().next()
    }

    /// Profile whose identity properties this registry was built from.
    pub fn profile(&self) -> &PlatformIdentity {
        &self.profile
    }

    /// Builds the default plausible Apple silicon (`VirtualMac2,1`) machine.
    pub fn apple_silicon() -> Self {
        Self::from_profile(&PlatformIdentity::VIRTUAL_MAC_2_1)
    }

    /// Builds the registry for an explicit [`PlatformIdentity`] profile.
    ///
    /// Switching profiles only changes the identity table (and the derived
    /// device-tree properties); the service/user-client set stays the same.
    pub fn from_profile(profile: &PlatformIdentity) -> Self {
        let mut reg = Self::new();
        reg.profile = *profile;
        reg.register_classes();
        reg.populate(profile);
        reg
    }

    fn register_classes(&mut self) {
        let classes: &[(&str, &str)] = &[
            ("IOService", "IORegistryEntry"),
            ("IOPlatformExpert", "IOService"),
            ("IOPlatformExpertDevice", "IOPlatformExpert"),
            ("IOPlatformControl", "IOService"),
            ("IOPlatformDevice", "IOService"),
            ("AppleARMPE", "IOPlatformExpert"),
            ("AppleARMIODevice", "IOService"),
            ("ApplePMGR", "AppleARMIODevice"),
            ("AppleAOP", "AppleARMIODevice"),
            ("AppleDART", "IOPlatformDevice"),
            ("AppleUART", "IOPlatformDevice"),
            ("IOInterruptController", "IOService"),
            ("IODeviceTree", "IORegistryEntry"),
            ("AppleARMCPU", "IOService"),
            ("IOResources", "IOService"),
            ("IOPMrootDomain", "IOService"),
            ("IOPowerConnection", "IORegistryEntry"),
            ("AppleSMC", "IOService"),
            ("AppleSEPManager", "IOService"),
            ("AppleCredentialManager", "IOService"),
            ("AppleMobileFileIntegrity", "IOService"),
            ("AppleKeyStore", "IOService"),
            ("AppleARMBacklight", "IOService"),
            ("IOReportHub", "IOService"),
            ("AppleDisplayManager", "IOService"),
            ("IOMobileFramebuffer", "IOService"),
            ("IOMobileFramebufferUserClient", "IOUserClient"),
            ("AppleCLCD", "IOService"),
            ("IOSurfaceRoot", "IOService"),
            ("IOHIDSystem", "IOService"),
            ("IOHIDEventService", "IOService"),
            ("IOHIDEventDriver", "IOHIDEventService"),
            ("AppleHIDKeyboardEventDriver", "IOHIDEventDriver"),
            ("AppleHIDMouseEventDriver", "IOHIDEventDriver"),
            ("IOPMPowerSource", "IOService"),
            ("AppleSmartBattery", "IOPMPowerSource"),
            ("AppleACAdapter", "IOService"),
            ("IOMedia", "IOService"),
            ("IOBlockStorageDevice", "IOService"),
            ("AppleANS3NVMeController", "IOBlockStorageDevice"),
            ("AppleANS3NVMeBlockDevice", "IOMedia"),
            ("AppleAPFSContainer", "IOMedia"),
            ("AppleAPFSVolume", "IOMedia"),
            ("IONetworkStack", "IOService"),
            ("IONetworkInterface", "IOService"),
            ("IOEthernetInterface", "IONetworkInterface"),
            ("IO80211Interface", "IOEthernetInterface"),
            ("IOUSBHostDevice", "IOService"),
            ("IOUserClient", "IORegistryEntry"),
            ("AppleSMCUserClient", "IOUserClient"),
            ("AppleKeyStoreUserClient", "IOUserClient"),
            ("AppleMobileFileIntegrityUserClient", "IOUserClient"),
            ("IOSurfaceRootUserClient", "IOUserClient"),
            ("IOHIDSystemUserClient", "IOUserClient"),
            ("RootDomainUserClient", "IOUserClient"),
            ("ApplePMGRUserClient", "IOUserClient"),
            ("IOAccelerator", "IOService"),
            ("IOGPU", "IOAccelerator"),
            ("MacSandboxAccelerator", "IOGPU"),
            ("IOGPUDeviceUserClient", "IOUserClient"),
            ("IOIterator", "IORegistryEntry"),
            ("IOSemaphore", "IORegistryEntry"),
            ("IOSurface", "IORegistryEntry"),
            ("IONotifier", "IORegistryEntry"),
        ];
        for &(class, parent) in classes {
            self.register_class(class, Some(parent));
        }
    }

    fn populate(&mut self, profile: &PlatformIdentity) {
        let root = self.add_entry("root", "IORegistryEntry", dict(&[]));
        self.link(root, IOSERVICE_PLANE, None);
        self.link(root, IOPOWER_PLANE, None);

        // IODeviceTree:/ (the platform expert device) and its device-tree nodes.
        let device_tree = self.add_entry(
            "device-tree",
            "IOPlatformExpertDevice",
            profile.identity_properties(),
        );
        self.link(device_tree, IODEVICETREE_PLANE, None);
        self.link(device_tree, IOSERVICE_PLANE, Some(root));
        self.link(device_tree, IOPOWER_PLANE, Some(root));
        self.set_property(
            device_tree,
            "IORegistryEntryName",
            Value::String("device-tree".into()),
        );
        self.set_property(device_tree, "name", Value::String("device-tree".into()));
        self.set_property(
            device_tree,
            "IOClass",
            Value::String("IOPlatformExpertDevice".into()),
        );
        self.set_property(device_tree, "device_type", Value::String("bootrom".into()));
        self.set_property(
            device_tree,
            "IOPlatformExpert",
            Value::String("AppleARMPE".into()),
        );
        self.set_property(device_tree, "battery-present", Value::Bool(true));
        self.set_property(device_tree, "IOPlatformSleepAction", Value::Integer(0));
        self.set_property(device_tree, "IOPlatformWakeAction", Value::Integer(0));

        let chosen = self.add_entry(
            "chosen",
            "IODeviceTree",
            dict(&[
                ("model", Value::String(profile.model.into())),
                ("boot-args", Value::String(String::new())),
                (
                    "firmware-version",
                    Value::String(profile.product_name.into()),
                ),
                (
                    "IOPlatformUUID",
                    Value::String(profile.platform_uuid.into()),
                ),
                ("random-seed", Value::Data(vec![0x5a; 32])),
                ("name", Value::String("chosen".into())),
            ]),
        );
        self.link_device_tree(chosen, device_tree);

        let options = self.add_entry(
            "options",
            "IODeviceTree",
            dict(&[
                ("name", Value::String("options".into())),
                ("device_type", Value::String("bootbridge".into())),
                ("boot-args", Value::String(String::new())),
                ("boot-command", Value::String("boot".into())),
                (
                    "IOPlatformUUID",
                    Value::String(profile.platform_uuid.into()),
                ),
                ("flag", Value::Integer(0)),
                (
                    "compatible",
                    Value::Array(vec![Value::String("options".into())]),
                ),
            ]),
        );
        self.link_device_tree(options, device_tree);

        let product = self.add_entry(
            "product",
            "IODeviceTree",
            dict(&[
                ("name", Value::String("product".into())),
                ("device_type", Value::String("product".into())),
                ("model", Value::String(profile.model.into())),
                ("target-type", Value::String(profile.target_type.into())),
                ("product-name", Value::String(profile.product_name.into())),
                ("board-id", Value::String(profile.board_id.into())),
                ("serial-number", Value::String(profile.serial_number.into())),
                (
                    "compatible",
                    Value::Array(vec![Value::String(profile.model.into())]),
                ),
            ]),
        );
        self.link_device_tree(product, device_tree);

        let memory = self.add_entry(
            "memory",
            "IODeviceTree",
            dict(&[
                ("device_type", Value::String("memory".into())),
                ("name", Value::String("memory".into())),
                (
                    "reg",
                    Value::Data({
                        let mut bytes = Vec::with_capacity(16);
                        bytes.extend_from_slice(&0u64.to_le_bytes());
                        bytes.extend_from_slice(&profile.memory_size.to_le_bytes());
                        bytes
                    }),
                ),
                ("memory-size", Value::Integer(profile.memory_size as i64)),
            ]),
        );
        self.link_device_tree(memory, device_tree);

        let cpus = self.add_entry(
            "cpus",
            "IODeviceTree",
            dict(&[
                ("device_type", Value::String("cpu".into())),
                ("name", Value::String("cpus".into())),
                (
                    "timebase-frequency",
                    Value::Integer(profile.timebase_frequency_hz as i64),
                ),
                (
                    "compatible",
                    Value::Array(vec![Value::String("cpus".into())]),
                ),
            ]),
        );
        self.link_device_tree(cpus, device_tree);

        let cpu0 = self.add_entry(
            "cpu0",
            "AppleARMCPU",
            dict(&[
                ("device_type", Value::String("cpu".into())),
                ("name", Value::String("cpu0".into())),
                ("IOClass", Value::String("AppleARMCPU".into())),
                ("cpu-id", Value::Integer(0)),
                (
                    "compatible",
                    Value::Array(vec![
                        Value::String("apple,armv8".into()),
                        Value::String("armv8".into()),
                    ]),
                ),
                (
                    "clock-frequency",
                    Value::Integer(profile.cpu_clock_frequency_hz as i64),
                ),
                (
                    "timebase-frequency",
                    Value::Integer(profile.timebase_frequency_hz as i64),
                ),
                ("reg", Value::Data(vec![0, 0, 0, 0])),
            ]),
        );
        self.link_device_tree(cpu0, cpus);

        let arm_io_dt = self.add_entry(
            "arm-io",
            "IODeviceTree",
            dict(&[
                // STUB(windowserver): IOMobileFramebuffer's display enumeration
                // calls CFDataGetBytes on device-tree `device_type`/`compatible`
                // values; real device-tree values are OSData, so model the
                // arm-io children as data to avoid NSString selector faults.
                ("device_type", Value::Data(b"arm-io".to_vec())),
                ("name", Value::String("arm-io".into())),
                ("IOClass", Value::String("AppleARMIODevice".into())),
                (
                    "compatible",
                    Value::Data(b"arm-io\0apple,arm-io".to_vec()),
                ),
                ("ranges", Value::Data(Vec::new())),
                ("#address-cells", Value::Integer(2)),
                ("#size-cells", Value::Integer(2)),
                ("built-in", Value::Bool(true)),
                ("apple,preferred-pagesize", Value::Integer(16_384)),
                (
                    "reg",
                    Value::Data({
                        let mut bytes = Vec::with_capacity(16);
                        bytes.extend_from_slice(&0x2000_0000u64.to_le_bytes());
                        bytes.extend_from_slice(&0x1000_0000u64.to_le_bytes());
                        bytes
                    }),
                ),
            ]),
        );
        self.link_device_tree(arm_io_dt, device_tree);

        let pmgr_dt = self.add_entry(
            "pmgr",
            "ApplePMGR",
            dict(&[
                // STUB(windowserver): OSData device_type/compatible for the
                // IOMobileFramebuffer arm-io child scan.
                ("device_type", Value::Data(b"pmgr".to_vec())),
                ("name", Value::String("pmgr".into())),
                ("IOClass", Value::String("ApplePMGR".into())),
                (
                    "compatible",
                    Value::Data(b"apple,pmgr\0arm-io-pmgr".to_vec()),
                ),
                ("#clock-cells", Value::Integer(1)),
                (
                    "clock-frequency",
                    Value::Integer(profile.timebase_frequency_hz as i64),
                ),
                ("reg", Value::Data(vec![0; 16])),
                ("interrupts", Value::Data(vec![0; 8])),
                ("apple,always-on", Value::Bool(true)),
            ]),
        );
        self.link_device_tree(pmgr_dt, arm_io_dt);

        for (name, compatible, cls, dev_type) in [
            ("aop", "apple,aop", "AppleARMIODevice", "aop"),
            ("sep", "apple,sep", "AppleARMIODevice", "sep"),
            ("uart0", "apple,uart", "AppleUART", "serial"),
            ("smc", "smc", "AppleARMIODevice", "smc"),
        ] {
            let node = self.add_entry(
                name,
                cls,
                dict(&[
                    ("name", Value::String(name.into())),
                    // STUB(windowserver): OSData device_type/compatible for
                    // arm-io device-tree children (IOMFB child scan).
                    ("device_type", Value::Data(dev_type.as_bytes().to_vec())),
                    ("IOClass", Value::String(cls.into())),
                    (
                        "compatible",
                        Value::Data(compatible.as_bytes().to_vec()),
                    ),
                    ("reg", Value::Data(vec![0; 16])),
                    ("interrupts", Value::Data(vec![0; 8])),
                    ("ranges", Value::Data(Vec::new())),
                    ("built-in", Value::Bool(true)),
                ]),
            );
            self.link_device_tree(node, arm_io_dt);
        }

        for (name, compatible, cls, dev_type) in [
            ("uart1", "apple,uart", "AppleUART", "serial"),
            ("uart2", "apple,uart", "AppleUART", "serial"),
            ("i2c0", "apple,i2c", "IOPlatformDevice", "i2c"),
            ("i2c1", "apple,i2c", "IOPlatformDevice", "i2c"),
            ("spi0", "apple,spi", "IOPlatformDevice", "spi"),
            ("spi1", "apple,spi", "IOPlatformDevice", "spi"),
            ("dart-0", "apple,dart", "AppleDART", "dart"),
            ("dart-1", "apple,dart", "AppleDART", "dart"),
            ("ans", "apple,ans3", "AppleARMIODevice", "nvme"),
            ("display", "apple,dcp", "AppleARMIODevice", "display"),
            ("dcp", "apple,dcp", "AppleARMIODevice", "dcp"),
            ("pmp", "apple,pmp", "AppleARMIODevice", "pmp"),
            ("sart", "apple,sart", "AppleARMIODevice", "sart"),
            ("wlan", "apple,wlan", "IOPlatformDevice", "wlan"),
            (
                "bluetooth",
                "apple,bluetooth",
                "IOPlatformDevice",
                "bluetooth",
            ),
            ("pcie", "apple,pcie", "IOPlatformDevice", "pcie"),
        ] {
            let node = self.add_entry(
                name,
                cls,
                dict(&[
                    ("name", Value::String(name.into())),
                    // STUB(windowserver): OSData device-tree property types
                    // for the arm-io child scan (see above).
                    ("device_type", Value::Data(dev_type.as_bytes().to_vec())),
                    ("IOClass", Value::String(cls.into())),
                    (
                        "compatible",
                        Value::Data(compatible.as_bytes().to_vec()),
                    ),
                    ("reg", Value::Data(vec![0; 16])),
                    ("interrupts", Value::Data(vec![0; 8])),
                    ("built-in", Value::Bool(true)),
                ]),
            );
            self.link_device_tree(node, arm_io_dt);
        }

        // STUB(windowserver): IOMobileFramebuffer enumerates children of
        // /arm-io and counts those whose device_type OSData is
        // "display-subsystem" (or "ext-display-subsystem"). Provide one
        // synthetic display-subsystem child so display_count_of_type sees a
        // display instead of zero.
        let display_subsystem = self.add_entry(
            "display-subsystem",
            "IODeviceTree",
            dict(&[
                ("name", Value::String("display-subsystem".into())),
                (
                    "device_type",
                    Value::Data(b"display-subsystem".to_vec()),
                ),
                ("IOClass", Value::String("AppleARMIODevice".into())),
                ("compatible", Value::Data(b"display-subsystem".to_vec())),
            ]),
        );
        self.link_device_tree(display_subsystem, arm_io_dt);

        // IOService tree: platform expert, arm-io device, resources.
        let armpe = self.add_entry(
            "AppleARMPE",
            "AppleARMPE",
            dict(&[
                ("name", Value::String("AppleARMPE".into())),
                ("device_type", Value::String("platform".into())),
                (
                    "compatible",
                    Value::Array(vec![
                        Value::String("AppleARMPE".into()),
                        Value::String("apple,arm-pe".into()),
                    ]),
                ),
                ("IOClass", Value::String("AppleARMPE".into())),
                ("model", Value::String(profile.model.into())),
            ]),
        );
        self.link_service(armpe, root);

        let arm_io = self.add_entry(
            "AppleARMIODevice",
            "AppleARMIODevice",
            dict(&[
                ("name", Value::String("arm-io".into())),
                ("device_type", Value::String("arm-io".into())),
                (
                    "compatible",
                    Value::Array(vec![
                        Value::String("arm-io".into()),
                        Value::String("apple,arm-io".into()),
                    ]),
                ),
                ("IOClass", Value::String("AppleARMIODevice".into())),
                ("#address-cells", Value::Integer(2)),
                ("#size-cells", Value::Integer(2)),
                ("ranges", Value::Data(Vec::new())),
                ("canvas-width", Value::Data(1280u32.to_le_bytes().to_vec())),
                ("canvas-height", Value::Data(720u32.to_le_bytes().to_vec())),
                (
                    "reg",
                    Value::Data({
                        let mut bytes = Vec::with_capacity(16);
                        bytes.extend_from_slice(&0x2000_0000u64.to_le_bytes());
                        bytes.extend_from_slice(&0x1000_0000u64.to_le_bytes());
                        bytes
                    }),
                ),
            ]),
        );
        self.link_service(arm_io, armpe);

        let pmgr = self.add_entry(
            "ApplePMGR",
            "ApplePMGR",
            dict(&[
                ("IOClass", Value::String("ApplePMGR".into())),
                (
                    "IOUserClientClass",
                    Value::String("ApplePMGRUserClient".into()),
                ),
                (
                    "compatible",
                    Value::Array(vec![
                        Value::String("apple,pmgr".into()),
                        Value::String("arm-io-pmgr".into()),
                    ]),
                ),
                ("#clock-cells", Value::Integer(1)),
                (
                    "clock-frequency",
                    Value::Integer(profile.timebase_frequency_hz as i64),
                ),
                ("reg", Value::Data(vec![0; 16])),
            ]),
        );
        self.link_service(pmgr, arm_io);
        self.set_user_client(pmgr, UserClientKind::Generic);

        let platform_control = self.add_entry(
            "IOPlatformControl",
            "IOPlatformControl",
            dict(&[
                ("IOClass", Value::String("IOPlatformControl".into())),
                ("name", Value::String("IOPlatformControl".into())),
                ("target", Value::String("AppleARMPE".into())),
                (
                    "IOUserClientClass",
                    Value::String("IOPlatformControlUserClient".into()),
                ),
                (
                    "power-states",
                    Value::Array(vec![
                        Value::String("OFF".into()),
                        Value::String("ON".into()),
                    ]),
                ),
            ]),
        );
        self.link_service(platform_control, armpe);
        self.set_user_client(platform_control, UserClientKind::Generic);

        let interrupt_controller = self.add_entry(
            "AppleARMPLIC",
            "IOInterruptController",
            dict(&[
                ("IOClass", Value::String("IOInterruptController".into())),
                ("name", Value::String("AppleARMPLIC".into())),
                ("interrupt-controller", Value::Bool(true)),
                ("#interrupt-cells", Value::Integer(3)),
                ("reg", Value::Data(vec![0; 16])),
                (
                    "compatible",
                    Value::Array(vec![Value::String("apple,arm-plic".into())]),
                ),
            ]),
        );
        self.link_service(interrupt_controller, arm_io);

        let aop = self.add_entry(
            "AppleAOP",
            "AppleAOP",
            dict(&[
                ("IOClass", Value::String("AppleAOP".into())),
                ("name", Value::String("AppleAOP".into())),
                (
                    "IOUserClientClass",
                    Value::String("AppleAOPUserClient".into()),
                ),
                (
                    "compatible",
                    Value::Array(vec![Value::String("apple,aop".into())]),
                ),
                ("reg", Value::Data(vec![0; 16])),
            ]),
        );
        self.link_service(aop, arm_io);
        self.set_user_client(aop, UserClientKind::Generic);

        let dart = self.add_entry(
            "AppleDART",
            "AppleDART",
            dict(&[
                ("IOClass", Value::String("AppleDART".into())),
                ("name", Value::String("dart-0".into())),
                (
                    "compatible",
                    Value::Array(vec![Value::String("apple,dart".into())]),
                ),
                ("apple,preferred-pagesize", Value::Integer(16_384)),
                ("reg", Value::Data(vec![0; 16])),
            ]),
        );
        self.link_service(dart, arm_io);

        let uart = self.add_entry(
            "uart0",
            "AppleUART",
            dict(&[
                ("IOClass", Value::String("AppleUART".into())),
                ("name", Value::String("uart0".into())),
                ("device_type", Value::String("serial".into())),
                (
                    "compatible",
                    Value::Array(vec![Value::String("apple,uart".into())]),
                ),
                ("IOTTYBaseName", Value::String("uart".into())),
                (
                    "IOSerialBSDClientType",
                    Value::String("IORS232SerialStream".into()),
                ),
                ("reg", Value::Data(vec![0; 16])),
            ]),
        );
        self.link_service(uart, arm_io);
        self.set_user_client(uart, UserClientKind::Generic);

        let cpu_service = self.add_entry(
            "cpu0",
            "AppleARMCPU",
            dict(&[
                ("IOClass", Value::String("AppleARMCPU".into())),
                ("name", Value::String("cpu0".into())),
                ("device_type", Value::String("cpu".into())),
                ("cpu-id", Value::Integer(0)),
                (
                    "compatible",
                    Value::Array(vec![
                        Value::String("apple,armv8".into()),
                        Value::String("armv8".into()),
                    ]),
                ),
                (
                    "clock-frequency",
                    Value::Integer(profile.cpu_clock_frequency_hz as i64),
                ),
                (
                    "timebase-frequency",
                    Value::Integer(profile.timebase_frequency_hz as i64),
                ),
                ("reg", Value::Data(vec![0, 0, 0, 0])),
            ]),
        );
        self.link_service(cpu_service, armpe);

        let smc = self.add_entry(
            "AppleSMC",
            "AppleSMC",
            dict(&[
                ("IOClass", Value::String("AppleSMC".into())),
                (
                    "IOUserClientClass",
                    Value::String("AppleSMCUserClient".into()),
                ),
                ("name", Value::String("AppleSMC".into())),
                ("device_type", Value::String("smc".into())),
                (
                    "compatible",
                    Value::Array(vec![
                        Value::String("smc".into()),
                        Value::String("apple,smc".into()),
                    ]),
                ),
                ("smc-key-count", Value::Integer(256)),
                ("smc-sensor-count", Value::Integer(64)),
                ("smc-version", Value::String("VirtualSMC-1".into())),
                (
                    "smc-key-names",
                    Value::Array(vec![
                        Value::String("TC0P".into()),
                        Value::String("TC0D".into()),
                        Value::String("TG0P".into()),
                        Value::String("TB0T".into()),
                    ]),
                ),
            ]),
        );
        self.link_service(smc, arm_io);
        self.set_user_client(smc, UserClientKind::AppleSmc);

        let sep = self.add_entry(
            "AppleSEPManager",
            "AppleSEPManager",
            dict(&[
                ("IOClass", Value::String("AppleSEPManager".into())),
                (
                    "IOUserClientClass",
                    Value::String("AppleSEPManagerUserClient".into()),
                ),
                (
                    "compatible",
                    Value::Array(vec![Value::String("sep".into())]),
                ),
            ]),
        );
        self.link_service(sep, arm_io);
        self.set_user_client(sep, UserClientKind::Generic);

        let cred = self.add_entry(
            "AppleCredentialManager",
            "AppleCredentialManager",
            dict(&[
                ("IOClass", Value::String("AppleCredentialManager".into())),
                (
                    "IOUserClientClass",
                    Value::String("AppleCredentialManagerUserClient".into()),
                ),
            ]),
        );
        self.link_service(cred, arm_io);
        self.set_user_client(cred, UserClientKind::Generic);

        let amfi = self.add_entry(
            "AppleMobileFileIntegrity",
            "AppleMobileFileIntegrity",
            dict(&[
                ("IOClass", Value::String("AppleMobileFileIntegrity".into())),
                (
                    "IOUserClientClass",
                    Value::String("AppleMobileFileIntegrityUserClient".into()),
                ),
                ("AMFIEnabled", Value::Bool(true)),
            ]),
        );
        self.link_service(amfi, arm_io);
        self.set_user_client(amfi, UserClientKind::AppleMobileFileIntegrity);

        let keystore = self.add_entry(
            "AppleKeyStore",
            "AppleKeyStore",
            dict(&[
                ("IOClass", Value::String("AppleKeyStore".into())),
                (
                    "IOUserClientClass",
                    Value::String("AppleKeyStoreUserClient".into()),
                ),
            ]),
        );
        self.link_service(keystore, arm_io);
        self.set_user_client(keystore, UserClientKind::AppleKeyStore);

        let mut brightness_params = Dictionary::new();
        brightness_params.insert("value".into(), Value::Integer(0x8000));
        brightness_params.insert("min".into(), Value::Integer(0));
        brightness_params.insert("max".into(), Value::Integer(0x1_0000));
        let mut display_params = Dictionary::new();
        display_params.insert("brightness".into(), Value::Dictionary(brightness_params));
        let backlight = self.add_entry(
            "AppleARMBacklight",
            "AppleARMBacklight",
            dict(&[
                ("IOClass", Value::String("AppleARMBacklight".into())),
                ("IODisplayBrightness", Value::Integer(100)),
                ("backlight-control", Value::Bool(true)),
                ("IODisplayParameters", Value::Dictionary(display_params)),
            ]),
        );
        self.link_service(backlight, arm_io);
        self.set_user_client(backlight, UserClientKind::Generic);

        // STUB(windowserver): synthetic IOMobileFramebuffer service with the
        // property set and user-client personality used by IOMobileFramebuffer
        // framework/WindowServer display enumeration and display-pipe setup.
        let mut framebuffer_props =
            crate::iomfb::FramebufferState::service_properties();
        framebuffer_props.insert(
            "IOClass".into(),
            Value::String("IOMobileFramebuffer".into()),
        );
        framebuffer_props.insert(
            "IOUserClientClass".into(),
            Value::String("IOMobileFramebufferUserClient".into()),
        );
        let framebuffer =
            self.add_entry("IOMobileFramebuffer", "IOMobileFramebuffer", framebuffer_props);
        self.link_service(framebuffer, arm_io);
        self.set_user_client(framebuffer, UserClientKind::IoMobileFramebuffer);

        // STUB(windowserver): display manager service discovered by
        // WindowServer's display bring-up before it opens IOMobileFramebuffer.
        let display_manager = self.add_entry(
            "AppleDisplayManager",
            "AppleDisplayManager",
            dict(&[
                ("IOClass", Value::String("AppleDisplayManager".into())),
                ("name", Value::String("AppleDisplayManager".into())),
                ("IOUserClientClass", Value::String("AppleDisplayManagerUserClient".into())),
            ]),
        );
        self.link_service(display_manager, arm_io);
        self.set_user_client(display_manager, UserClientKind::Generic);

        let clcd = self.add_entry(
            "AppleCLCD",
            "AppleCLCD",
            dict(&[("IOClass", Value::String("AppleCLCD".into()))]),
        );
        self.link_service(clcd, framebuffer);

        // STUB(metal/iogpu): synthetic accelerator service for Metal's
        // IOServiceMatching("IOAccelerator") discovery. It advertises a
        // custom plug-in contract (MetalPluginName/MetalPluginClassName) and
        // an IOGPUDeviceUserClient; it does not provide rendering.
        let accelerator = self.add_entry(
            "MacSandboxGPU",
            crate::iogpu::ACCEL_CLASS,
            dict(&[
                ("IOClass", Value::String(crate::iogpu::ACCEL_CLASS.into())),
                ("IOProviderClass", Value::String("AppleARMIODevice".into())),
                ("IONameMatch", Value::String("macsandbox,gpu".into())),
                ("IOMatchCategory", Value::String("IOAccelerator".into())),
                (
                    "IOUserClientClass",
                    Value::String(crate::iogpu::USER_CLIENT_CLASS.into()),
                ),
                (
                    "MetalPluginName",
                    Value::String(crate::iogpu::METAL_PLUGIN_NAME.into()),
                ),
                (
                    "MetalPluginClassName",
                    Value::String(crate::iogpu::METAL_PLUGIN_CLASS.into()),
                ),
                ("name", Value::String("MacSandboxGPU".into())),
                ("model", Value::String("MacSandbox Virtual GPU".into())),
                (
                    "CFBundleIdentifier",
                    Value::String("org.macsandbox.driver.MacSandboxGPU".into()),
                ),
                (
                    "compatible",
                    Value::Data(b"macsandbox,gpu".to_vec()),
                ),
            ]),
        );
        self.link_service(accelerator, arm_io);
        self.set_user_client(accelerator, UserClientKind::IoGpuDevice);

        let gpu_dt = self.add_entry(
            "gpu",
            "IODeviceTree",
            dict(&[
                ("name", Value::String("gpu".into())),
                ("device_type", Value::Data(b"gpu".to_vec())),
                ("IOClass", Value::String(crate::iogpu::ACCEL_CLASS.into())),
                ("compatible", Value::Data(b"macsandbox,gpu".to_vec())),
                ("reg", Value::Data(vec![0; 16])),
            ]),
        );
        self.link_device_tree(gpu_dt, arm_io_dt);

        let resources = self.add_entry(
            "IOResources",
            "IOResources",
            dict(&[
                ("IOClass", Value::String("IOResources".into())),
                ("IOKit", Value::Bool(true)),
                (
                    "IOResourceMatch",
                    Value::Array(vec![Value::String("IOKit".into())]),
                ),
            ]),
        );
        self.link_service(resources, root);

        // The IOPower plane places power-management entries under the
        // IOPowerConnection node (`IOPower:/IOPowerConnection/...`), which
        // IOKit's IORegisterForSystemPower resolves by path.
        let power_connection = self.add_entry(
            "IOPowerConnection",
            "IOPowerConnection",
            dict(&[
                ("IOClass", Value::String("IOPowerConnection".into())),
                ("name", Value::String("IOPowerConnection".into())),
            ]),
        );
        self.link(power_connection, IOPOWER_PLANE, Some(root));

        let pm_root = self.add_entry(
            "IOPMrootDomain",
            "IOPMrootDomain",
            dict(&[
                ("IOClass", Value::String("IOPMrootDomain".into())),
                (
                    "IOUserClientClass",
                    Value::String("RootDomainUserClient".into()),
                ),
                ("IOKitDebug", Value::Integer(0)),
                ("SystemSleepType", Value::String("Normal".into())),
                ("SleepType", Value::String("Normal".into())),
                ("WakeType", Value::String("Normal".into())),
                ("HibernateMode", Value::Integer(0)),
                ("HibernateState", Value::Integer(0)),
                ("AppleClamshellState", Value::Bool(false)),
                ("AppleClamshellCausesSleep", Value::Bool(false)),
                ("AppleDisplaySleepUsesLidState", Value::Bool(false)),
                ("UserActivityLevel", Value::Integer(0)),
                ("UserActivityLevelForWake", Value::Integer(0)),
                ("DesktopMode", Value::Bool(false)),
                ("SleepDisabled", Value::Bool(false)),
                (
                    "SleepWakeUUID",
                    Value::String("00000000-0000-0000-0000-000000000000".into()),
                ),
                ("WakeTime", Value::Integer(0)),
                ("LastSleepTime", Value::Integer(0)),
                ("LastWakeTime", Value::Integer(0)),
                ("PowerManagementState", Value::Integer(0)),
                ("Aggressiveness", Value::Integer(0)),
                ("UserAssertionLevels", Value::Integer(0)),
                ("DisplayPowerOn", Value::Bool(true)),
                ("DisplaySleep", Value::Bool(false)),
                ("DarkWake", Value::Bool(false)),
                ("WakeReason", Value::String("Normal".into())),
                ("SleepReason", Value::String("Idle".into())),
                ("AcPower", Value::Bool(true)),
                ("IOPlatformSystemSleepPolicy", Value::Integer(0)),
                ("SystemSleepPolicy", Value::Integer(0)),
                ("LastAllowedPowerChange", Value::Integer(0)),
                ("LastCancelledPowerChange", Value::Integer(0)),
            ]),
        );
        self.link(pm_root, IOSERVICE_PLANE, Some(resources));
        self.link(pm_root, IOPOWER_PLANE, Some(power_connection));
        self.set_user_client(pm_root, UserClientKind::Generic);

        let surface_root = self.add_entry(
            "IOSurfaceRoot",
            "IOSurfaceRoot",
            dict(&[
                ("IOClass", Value::String("IOSurfaceRoot".into())),
                (
                    "IOUserClientClass",
                    Value::String("IOSurfaceRootUserClient".into()),
                ),
            ]),
        );
        self.link_service(surface_root, resources);
        self.set_user_client(surface_root, UserClientKind::IoSurfaceRoot);

        let hid_system = self.add_entry(
            "IOHIDSystem",
            "IOHIDSystem",
            dict(&[
                ("IOClass", Value::String("IOHIDSystem".into())),
                (
                    "IOUserClientClass",
                    Value::String("IOHIDSystemUserClient".into()),
                ),
                ("HIDIdleTime", Value::Integer(0)),
                ("HIDParameters", Value::Dictionary(Dictionary::new())),
                ("HIDClickTime", Value::Integer(500)),
                ("HIDClickSpace", Value::Integer(1)),
            ]),
        );
        self.link_service(hid_system, resources);
        self.set_user_client(hid_system, UserClientKind::IoHidSystem);

        let event_service = self.add_entry(
            "IOHIDEventService",
            "IOHIDEventService",
            dict(&[
                ("IOClass", Value::String("IOHIDEventService".into())),
                ("HIDServiceSupport", Value::Bool(true)),
                ("HIDPrimaryUsagePage", Value::Integer(1)),
                ("HIDPrimaryUsage", Value::Integer(0)),
            ]),
        );
        self.link_service(event_service, hid_system);

        let keyboard = self.add_entry(
            "AppleHIDKeyboardEventDriver",
            "AppleHIDKeyboardEventDriver",
            dict(&[
                (
                    "IOClass",
                    Value::String("AppleHIDKeyboardEventDriver".into()),
                ),
                ("HIDServiceSupport", Value::Bool(true)),
                ("HIDPrimaryUsagePage", Value::Integer(1)),
                ("HIDPrimaryUsage", Value::Integer(6)),
                ("Product", Value::String("Virtual Keyboard".into())),
                ("Transport", Value::String("Virtual".into())),
            ]),
        );
        self.link_service(keyboard, event_service);

        let mouse = self.add_entry(
            "AppleHIDMouseEventDriver",
            "AppleHIDMouseEventDriver",
            dict(&[
                ("IOClass", Value::String("AppleHIDMouseEventDriver".into())),
                ("HIDServiceSupport", Value::Bool(true)),
                ("HIDPrimaryUsagePage", Value::Integer(1)),
                ("HIDPrimaryUsage", Value::Integer(2)),
                ("Product", Value::String("Virtual Trackpad".into())),
                ("Transport", Value::String("Virtual".into())),
            ]),
        );
        self.link_service(mouse, event_service);

        let report_hub = self.add_entry(
            "IOReportHub",
            "IOReportHub",
            dict(&[("IOClass", Value::String("IOReportHub".into()))]),
        );
        self.link_service(report_hub, resources);
        self.set_user_client(report_hub, UserClientKind::Generic);

        let battery = self.add_entry(
            "AppleSmartBattery",
            "AppleSmartBattery",
            dict(&[
                ("IOClass", Value::String("AppleSmartBattery".into())),
                (
                    "IOUserClientClass",
                    Value::String("AppleSmartBatteryUserClient".into()),
                ),
                ("Name", Value::String("AppleSmartBattery".into())),
                ("Manufacturer", Value::String("Apple".into())),
                ("DeviceName", Value::String("bq20z451".into())),
                ("CurrentCapacity", Value::Integer(100)),
                ("MaxCapacity", Value::Integer(100)),
                ("DesignCapacity", Value::Integer(100)),
                ("AppleRawCurrentCapacity", Value::Integer(100)),
                ("AppleRawMaxCapacity", Value::Integer(100)),
                ("IsCharging", Value::Bool(false)),
                ("IsPresent", Value::Bool(true)),
                ("BatteryInstalled", Value::Bool(true)),
                ("ExternalConnected", Value::Bool(true)),
                ("FullyCharged", Value::Bool(true)),
                ("AtCriticalLevel", Value::Bool(false)),
                ("CycleCount", Value::Integer(3)),
                ("DesignCycleCount9C", Value::Integer(1000)),
                ("Voltage", Value::Integer(12_000)),
                ("Amperage", Value::Integer(0)),
                ("InstantAmperage", Value::Integer(0)),
                ("Temperature", Value::Integer(300)),
                ("TimeRemaining", Value::Integer(100)),
                ("AvgTimeToEmpty", Value::Integer(100)),
                ("AvgTimeToFull", Value::Integer(0)),
                ("BatteryHealth", Value::String("Good".into())),
                ("BatteryHealthCondition", Value::String("Good".into())),
                ("PermanentFailureStatus", Value::Integer(0)),
                ("Serial", Value::String("C02VIRTUAL001".into())),
                ("BatterySerialNumber", Value::String("C02VIRTUAL001".into())),
            ]),
        );
        self.link_service(battery, armpe);
        self.set_user_client(battery, UserClientKind::Generic);

        let ac_adapter = self.add_entry(
            "AppleACAdapter",
            "AppleACAdapter",
            dict(&[
                ("IOClass", Value::String("AppleACAdapter".into())),
                ("name", Value::String("AppleACAdapter".into())),
                ("ExternalConnected", Value::Bool(true)),
                ("ACPresent", Value::Bool(true)),
                ("IsCharging", Value::Bool(false)),
                ("Voltage", Value::Integer(20_000)),
                ("Amperage", Value::Integer(0)),
                ("Watts", Value::Integer(0)),
                ("FamilyCode", Value::Integer(0)),
            ]),
        );
        self.link_service(ac_adapter, armpe);

        // Storage: every synthetic /dev/disk* node is also an IOMedia service
        // matching the synthetic diskdevs geometry and volume metadata.
        let nvme = self.add_entry(
            "AppleANS3NVMeController",
            "AppleANS3NVMeController",
            dict(&[
                ("IOClass", Value::String("AppleANS3NVMeController".into())),
                ("name", Value::String("AppleANS3NVMeController".into())),
                (
                    "IOUserClientClass",
                    Value::String("AppleANS3NVMeControllerUserClient".into()),
                ),
                ("IOBlockStorageDevice", Value::Bool(true)),
                ("Physical Block Size", Value::Integer(4096)),
                ("Preferred Block Size", Value::Integer(4096)),
                ("Content", Value::String("AppleAPFS".into())),
            ]),
        );
        self.link_service(nvme, arm_io);
        self.set_user_client(nvme, UserClientKind::Generic);

        let mut disk_entries: BTreeMap<&'static str, u64> = BTreeMap::new();
        for (name, class, whole, size, minor) in [
            (
                "disk0",
                "AppleANS3NVMeBlockDevice",
                true,
                33_554_432i64,
                0i64,
            ),
            ("disk0s1", "AppleAPFSContainer", false, 16_000_000, 1),
            ("disk0s1s1", "AppleAPFSVolume", false, 16_000_000, 2),
            ("disk3", "AppleAPFSContainer", true, 32_000_000, 0x10),
            ("disk3s1", "AppleAPFSVolume", false, 16_000_000, 0x11),
            ("disk3s1s1", "AppleAPFSVolume", false, 16_000_000, 0x12),
            ("disk3s5", "AppleAPFSVolume", false, 16_000_000, 0x15),
        ] {
            let mut props = dict(&[
                ("IOClass", Value::String(class.into())),
                ("BSD Name", Value::String(name.into())),
                ("Whole", Value::Bool(whole)),
                ("Size", Value::Integer(size * 4096)),
                ("Block Size", Value::Integer(4096)),
                ("Preferred Block Size", Value::Integer(4096)),
                ("BSD Major", Value::Integer(4)),
                ("BSD Minor", Value::Integer(minor)),
                ("Leaf", Value::Bool(!whole && class == "AppleAPFSVolume")),
                ("Writable", Value::Bool(false)),
                ("Removable", Value::Bool(false)),
                ("Ejectable", Value::Bool(false)),
                ("Solid State", Value::Bool(true)),
                ("Virtual", Value::Bool(true)),
            ]);
            let (content, volume_name, mount_point, role) = match name {
                "disk0" => ("AppleAPFS", "AppleAPFSMedia", None, None),
                "disk0s1" => ("Apple_APFS", "Macintosh HD", None, Some("System")),
                "disk0s1s1" => ("Apple_APFS", "Macintosh HD", None, Some("System")),
                "disk3" => ("Apple_APFS", "AppleAPFSMedia", None, Some("Container")),
                "disk3s1" => ("Apple_APFS", "Macintosh HD", None, Some("System")),
                "disk3s1s1" => ("Apple_APFS", "Macintosh HD", Some("/"), Some("System")),
                "disk3s5" => (
                    "Apple_APFS",
                    "Data",
                    Some("/System/Volumes/Data"),
                    Some("Data"),
                ),
                _ => ("Apple_APFS", "", None, None),
            };
            props.insert("Content".to_string(), Value::String(content.to_string()));
            props.insert(
                "Content Hint".to_string(),
                Value::String(content.to_string()),
            );
            if class == "AppleAPFSVolume" || class == "AppleAPFSContainer" {
                props.insert(
                    "Volume Name".to_string(),
                    Value::String(volume_name.to_string()),
                );
                props.insert(
                    "Media Name".to_string(),
                    Value::String(volume_name.to_string()),
                );
            }
            if let Some(mount) = mount_point {
                props.insert("Mount Point".to_string(), Value::String(mount.to_string()));
            }
            if let Some(role) = role {
                props.insert("Role".to_string(), Value::String(role.to_string()));
            }
            if whole {
                props.insert(
                    "IOMediaIcon".to_string(),
                    Value::Dictionary(dict(&[
                        (
                            "IOBundleResourceFile",
                            Value::String("Internal.icns".into()),
                        ),
                        (
                            "CFBundleIdentifier",
                            Value::String("com.apple.iokit.IOStorageFamily".into()),
                        ),
                    ])),
                );
            } else {
                props.insert(
                    "Volume UUID".to_string(),
                    Value::String(match name {
                        "disk0s1" | "disk0s1s1" => "00000000-0000-4000-8000-000000000001".into(),
                        "disk3s1" => "00000000-0000-4000-8000-000000000003".into(),
                        "disk3s1s1" => "00000000-0000-4000-8000-000000000004".into(),
                        "disk3s5" => "00000000-0000-4000-8000-000000000005".into(),
                        _ => "00000000-0000-4000-8000-000000000000".into(),
                    }),
                );
            }
            let entry = self.add_entry(name, class, props);
            let parent = match name {
                "disk0" => nvme,
                "disk0s1" => *disk_entries.get("disk0").unwrap_or(&nvme),
                "disk0s1s1" => *disk_entries.get("disk0s1").unwrap_or(&nvme),
                "disk3" => arm_io,
                "disk3s1" | "disk3s1s1" | "disk3s5" => {
                    *disk_entries.get("disk3").unwrap_or(&arm_io)
                }
                _ => arm_io,
            };
            self.link_service(entry, parent);
            disk_entries.insert(name, entry);
        }

        // Networking: minimal Ethernet and 802.11 interfaces. USB host device
        // is deliberately absent (like a VM without USB passthrough yet).
        let network_stack = self.add_entry(
            "IONetworkStack",
            "IONetworkStack",
            dict(&[("IOClass", Value::String("IONetworkStack".into()))]),
        );
        self.link_service(network_stack, resources);
        self.set_user_client(network_stack, UserClientKind::Generic);

        let ethernet = self.add_entry(
            "en0",
            "IOEthernetInterface",
            dict(&[
                ("IOClass", Value::String("IOEthernetInterface".into())),
                ("BSD Name", Value::String("en0".into())),
                ("IOInterfaceType", Value::Integer(6)),
                ("IOInterfaceUnit", Value::Integer(0)),
                ("IOMACAddress", Value::Data(vec![0x02, 0, 0, 0, 0, 0x01])),
            ]),
        );
        self.link_service(ethernet, network_stack);

        let wifi = self.add_entry(
            "awdl0",
            "IO80211Interface",
            dict(&[
                ("IOClass", Value::String("IO80211Interface".into())),
                ("BSD Name", Value::String("awdl0".into())),
                ("IOInterfaceType", Value::Integer(6)),
                ("IOInterfaceUnit", Value::Integer(1)),
                ("IOMACAddress", Value::Data(vec![0x02, 0, 0, 0, 0, 0x02])),
            ]),
        );
        self.link_service(wifi, network_stack);
    }
}

trait ValueExt {
    fn as_deref_dict(&self) -> Option<&Dictionary>;
}

impl ValueExt for Value {
    fn as_deref_dict(&self) -> Option<&Dictionary> {
        self.as_dict()
    }
}

fn dict(pairs: &[(&str, Value)]) -> Dictionary {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
}

fn property_dict_matches(actual: &Dictionary, wanted: &Dictionary) -> bool {
    wanted.iter().all(|(key, expected)| {
        actual
            .get(key)
            .is_some_and(|value| value_matches(value, expected))
    })
}

fn value_matches(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Dictionary(actual), Value::Dictionary(expected)) => {
            property_dict_matches(actual, expected)
        }
        (Value::Array(actual), Value::Array(expected)) => {
            actual.len() == expected.len()
                && actual
                    .iter()
                    .zip(expected.iter())
                    .all(|(a, e)| value_matches(a, e))
        }
        (Value::Integer(a), Value::Integer(e)) => a == e,
        (Value::Real(a), Value::Real(e)) => a == e,
        (Value::Real(a), Value::Integer(e)) => *a == *e as f64,
        (Value::Integer(a), Value::Real(e)) => *a as f64 == *e,
        _ => actual == expected,
    }
}

/// Simple IOKit name matching: exact match plus `*` / `?` shell-style
/// wildcards used by `IONameMatch`.
pub fn name_matches(name: &str, pattern: &str) -> bool {
    if !pattern.contains(['*', '?']) {
        return name == pattern;
    }
    let name_bytes = name.as_bytes();
    let pat_bytes = pattern.as_bytes();
    // Classic greedy glob matcher with backtracking on '*'.
    let (mut ni, mut pi) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ni < name_bytes.len() {
        if pi < pat_bytes.len() && (pat_bytes[pi] == b'?' || pat_bytes[pi] == name_bytes[ni]) {
            ni += 1;
            pi += 1;
        } else if pi < pat_bytes.len() && pat_bytes[pi] == b'*' {
            star = Some((pi, ni));
            pi += 1;
        } else if let Some((star_pi, star_ni)) = star {
            pi = star_pi + 1;
            ni = star_ni + 1;
            star = Some((star_pi, star_ni + 1));
        } else {
            return false;
        }
    }
    while pi < pat_bytes.len() && pat_bytes[pi] == b'*' {
        pi += 1;
    }
    pi == pat_bytes.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matching(pairs: &[(&str, Value)]) -> Dictionary {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    #[test]
    fn classes_conform() {
        let reg = Registry::apple_silicon();
        assert!(reg.class_conforms("AppleAPFSContainer", "IOMedia"));
        assert!(reg.class_conforms("AppleAPFSContainer", "IOService"));
        assert!(reg.class_conforms("AppleAPFSContainer", "IORegistryEntry"));
        assert!(reg.class_conforms("AppleAPFSVolume", "IOMedia"));
        assert!(reg.class_conforms("AppleSmartBattery", "IOPMPowerSource"));
        assert!(reg.class_conforms("AppleHIDKeyboardEventDriver", "IOHIDEventService"));
        assert!(!reg.class_conforms("AppleSMC", "IOMedia"));
        assert_eq!(reg.superclass("AppleAPFSContainer"), Some("IOMedia"));
        assert_eq!(reg.superclass("AppleSMC"), Some("IOService"));
    }

    #[test]
    fn name_globs() {
        assert!(name_matches("AppleSMC", "AppleSMC"));
        assert!(name_matches("AppleSMC", "Apple*"));
        assert!(name_matches("AppleSMC", "AppleSM?"));
        assert!(name_matches("AppleSMC", "*SMC"));
        assert!(!name_matches("AppleSMC", "AppleSM"));
        assert!(name_matches("disk3s1", "disk?s?"));
        assert!(name_matches("anything", "*"));
    }

    #[test]
    fn matching_services_class_name_property() {
        let reg = Registry::apple_silicon();
        let smc = reg.matching_service(&matching(&[(
            "IOProviderClass",
            Value::String("AppleSMC".into()),
        )]));
        let smc = smc.expect("AppleSMC matched");
        assert_eq!(reg.entry(smc).unwrap().name, "AppleSMC");

        // Matching by superclass names too.
        let media = reg.matching_services(&matching(&[(
            "IOProviderClass",
            Value::String("IOMedia".into()),
        )]));
        assert_eq!(media.len(), 7); // synthetic diskdevs media/container/volumes

        let by_name = reg.matching_services(&matching(&[(
            "IONameMatch",
            Value::String("Apple*".into()),
        )]));
        assert!(
            by_name
                .iter()
                .any(|id| reg.entry(*id).unwrap().name == "AppleARMIODevice")
        );
        assert!(
            by_name
                .iter()
                .all(|id| reg.entry(*id).unwrap().name.starts_with("Apple"))
        );

        let by_prop = reg.matching_service(&matching(&[
            (
                "IOProviderClass",
                Value::String("IOPlatformExpertDevice".into()),
            ),
            (
                "IOPropertyMatch",
                Value::Dictionary(matching(&[(
                    "model",
                    Value::String("VirtualMac2,1".into()),
                )])),
            ),
        ]));
        let by_prop = by_prop.expect("platform expert matched by model");
        assert_eq!(reg.entry(by_prop).unwrap().name, "device-tree");
        assert_eq!(
            reg.entry(by_prop)
                .unwrap()
                .properties
                .get("IOPlatformUUID")
                .and_then(Value::as_str),
            Some("A1B2C3D4-E5F6-4711-8899-AABBCCDDEEFF")
        );
    }

    #[test]
    fn matching_bsd_path_category_resource_parent() {
        let reg = Registry::apple_silicon();
        let disk = reg.matching_service(&matching(&[(
            "IOBSDNameMatch",
            Value::String("disk3s5".into()),
        )]));
        assert_eq!(reg.entry(disk.unwrap()).unwrap().name, "disk3s5");

        let by_path = reg.matching_service(&matching(&[(
            "IOPathMatch",
            Value::String("IODeviceTree:/".into()),
        )]));
        assert_eq!(reg.entry(by_path.unwrap()).unwrap().name, "device-tree");

        let by_category = reg.matching_service(&matching(&[
            ("IOProviderClass", Value::String("IOSurfaceRoot".into())),
            (
                "IOMatchCategory",
                Value::String(DEFAULT_MATCH_CATEGORY.into()),
            ),
        ]));
        assert!(by_category.is_some());

        let by_parent = reg.matching_services(&matching(&[(
            "IOParentMatch",
            Value::Dictionary(matching(&[(
                "IOProviderClass",
                Value::String("AppleAPFSContainer".into()),
            )])),
        )]));
        assert_eq!(by_parent.len(), 4);

        let resources = reg.matching_service(&matching(&[(
            "IOResourceMatch",
            Value::String("IOKit".into()),
        )]));
        assert_eq!(reg.entry(resources.unwrap()).unwrap().name, "IOResources");
    }

    #[test]
    fn paths_and_traversal() {
        let reg = Registry::apple_silicon();
        let root = reg.root_entry().unwrap();
        assert_eq!(root, 1);
        assert_eq!(
            reg.path_in_plane(root, IOSERVICE_PLANE).as_deref(),
            Some("IOService:/")
        );
        let memory_path = "IODeviceTree:/memory";
        let memory = reg.entry_from_path(memory_path).unwrap();
        assert_eq!(reg.entry(memory).unwrap().name, "memory");
        assert_eq!(
            reg.path_in_plane(memory, IODEVICETREE_PLANE).as_deref(),
            Some(memory_path)
        );
        let chosen = reg.entry_from_path("IODeviceTree:/chosen").unwrap();
        assert_eq!(reg.entry(chosen).unwrap().name, "chosen");
        let self_path = reg
            .entry_from_path("IOService:/AppleARMPE/AppleARMIODevice/AppleSMC")
            .unwrap();
        assert_eq!(reg.entry(self_path).unwrap().name, "AppleSMC");
        assert_eq!(
            reg.path_in_plane(self_path, IOSERVICE_PLANE).as_deref(),
            Some("IOService:/AppleARMPE/AppleARMIODevice/AppleSMC")
        );
        assert!(reg.in_plane(memory, IODEVICETREE_PLANE));
        assert!(!reg.in_plane(memory, IOSERVICE_PLANE));

        let dt = reg.entries_in_plane(IODEVICETREE_PLANE);
        assert_eq!(reg.entry(dt[0]).unwrap().name, "device-tree");
        assert!(dt.contains(&memory));

        let children = reg.children_in_plane(
            reg.entry_from_path("IOService:/AppleARMPE/AppleARMIODevice")
                .unwrap(),
            IOSERVICE_PLANE,
        );
        assert!(children.contains(&self_path));
    }

    #[test]
    fn iopower_plane_resolves_root_domain_under_power_connection() {
        let reg = Registry::apple_silicon();
        let pm_root = reg
            .entry_from_path("IOPower:/IOPowerConnection/IOPMrootDomain")
            .expect("IOPower path resolves IOPMrootDomain");
        assert_eq!(reg.entry(pm_root).unwrap().name, "IOPMrootDomain");
        assert_eq!(
            reg.path_in_plane(pm_root, IOPOWER_PLANE).as_deref(),
            Some("IOPower:/IOPowerConnection/IOPMrootDomain")
        );
        assert_eq!(
            reg.path_in_plane(pm_root, IOSERVICE_PLANE).as_deref(),
            Some("IOService:/IOResources/IOPMrootDomain")
        );
        assert_eq!(
            reg.entry_from_path("IOService:/IOResources/IOPMrootDomain"),
            Some(pm_root)
        );
        let power_connection = reg
            .entry_from_path("IOPower:/IOPowerConnection")
            .expect("IOPowerConnection node");
        assert_eq!(
            reg.entry(power_connection).unwrap().class,
            "IOPowerConnection"
        );
        assert!(reg.class_conforms("IOPowerConnection", "IORegistryEntry"));
    }

    #[test]
    fn default_identity_matches_virtualmac_profile() {
        let reg = Registry::apple_silicon();
        let profile = PlatformIdentity::VIRTUAL_MAC_2_1;
        assert_eq!(reg.profile(), &profile);
        assert_eq!(profile.model, "VirtualMac2,1");
        assert_eq!(profile.target_type, "VirtualMac2,1");
        assert_eq!(profile.product_name, "VirtualMac2,1");
        assert_eq!(profile.board_id, "Mac-0000000000000001");
        assert_eq!(
            profile.platform_uuid,
            "A1B2C3D4-E5F6-4711-8899-AABBCCDDEEFF"
        );
        assert_eq!(profile.serial_number, "C02VIRTUAL001");
        assert_eq!(profile.cpu_type, crate::profile::CPU_TYPE_ARM64);
        assert_eq!(profile.cpu_subtype, crate::profile::CPU_SUBTYPE_ARM64E);
        assert_eq!(profile.cpu_family, crate::profile::CPUFAMILY_ARM_COLL);
        assert_eq!(profile.hv_vmm_present, 1);
        assert_eq!(profile.validate(), Ok(()));

        let dt_id = reg.entry_from_path("IODeviceTree:/").unwrap();
        let dt = reg.entry(dt_id).unwrap();
        let expected = profile.identity_properties();
        for (key, value) in &expected {
            assert_eq!(
                dt.properties.get(key),
                Some(value),
                "device-tree property {key} must come from PlatformIdentity"
            );
        }
        assert_eq!(
            dt.properties.get("model").and_then(Value::as_str),
            Some("VirtualMac2,1")
        );
        assert_eq!(
            dt.properties.get("target-type").and_then(Value::as_str),
            Some("VirtualMac2,1")
        );
        assert_eq!(
            dt.properties.get("product-name").and_then(Value::as_str),
            Some("VirtualMac2,1")
        );
        assert_eq!(
            dt.properties.get("compatible"),
            Some(&Value::String("VirtualMac2,1".into()))
        );
        assert_eq!(
            dt.properties.get("IOPlatformUUID").and_then(Value::as_str),
            Some(profile.platform_uuid)
        );
        assert_eq!(
            dt.properties
                .get("IOPlatformSerialNumber")
                .and_then(Value::as_str),
            Some(profile.serial_number)
        );
        assert_eq!(
            dt.properties.get("board-id").and_then(Value::as_str),
            Some(profile.board_id)
        );

        // Derived device-tree nodes use the same profile table.
        let chosen = reg
            .entry(reg.entry_from_path("IODeviceTree:/chosen").unwrap())
            .unwrap();
        assert_eq!(
            chosen.properties.get("model").and_then(Value::as_str),
            Some(profile.model)
        );
        let memory = reg
            .entry(reg.entry_from_path("IODeviceTree:/memory").unwrap())
            .unwrap();
        assert_eq!(
            memory.properties.get("memory-size").and_then(Value::as_i64),
            Some(profile.memory_size as i64)
        );
        let cpu0 = reg
            .entry(reg.entry_from_path("IODeviceTree:/cpus/cpu0").unwrap())
            .unwrap();
        assert_eq!(
            cpu0.properties
                .get("clock-frequency")
                .and_then(Value::as_i64),
            Some(profile.cpu_clock_frequency_hz as i64)
        );
        assert_eq!(
            cpu0.properties
                .get("timebase-frequency")
                .and_then(Value::as_i64),
            Some(profile.timebase_frequency_hz as i64)
        );
    }

    #[test]
    fn second_profile_is_data_driven_not_default() {
        assert_eq!(
            Registry::apple_silicon().profile(),
            &PlatformIdentity::VIRTUAL_MAC_2_1
        );
        let profile = PlatformIdentity::MACBOOK_AIR_10_1;
        assert_eq!(profile.validate(), Ok(()));
        assert_eq!(profile.model, "MacBookAir10,1");
        assert_eq!(profile.hv_vmm_present, 0);
        assert_ne!(profile.model, PlatformIdentity::VIRTUAL_MAC_2_1.model);

        let reg = Registry::from_profile(&profile);
        assert_eq!(reg.profile(), &profile);
        let dt_id = reg.entry_from_path("IODeviceTree:/").unwrap();
        let dt = reg.entry(dt_id).unwrap();
        assert_eq!(
            dt.properties.get("model").and_then(Value::as_str),
            Some("MacBookAir10,1")
        );
        assert_eq!(
            dt.properties.get("board-id").and_then(Value::as_str),
            Some(profile.board_id)
        );
        assert_eq!(
            dt.properties.get("IOPlatformUUID").and_then(Value::as_str),
            Some(profile.platform_uuid)
        );
        assert_eq!(
            dt.properties
                .get("IOPlatformSerialNumber")
                .and_then(Value::as_str),
            Some(profile.serial_number)
        );
        assert_eq!(
            dt.properties.get("compatible"),
            Some(&Value::Array(vec![
                Value::String("MacBookAir10,1".into()),
                Value::String("AppleARM64".into()),
            ]))
        );
        // Service set is unchanged when switching the identity profile.
        assert_eq!(
            reg.entries().len(),
            Registry::apple_silicon().entries().len()
        );
    }
}
