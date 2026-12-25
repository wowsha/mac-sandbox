//!
//! CoreFoundation preference clients open an XPC connection to
//! `com.apple.cfprefsd.daemon` or `com.apple.cfprefsd.agent` and exchange
//! serialized XPC dictionaries over Mach messages. The kernel forwards those
//! raw messages to this service through the shared Mach broker, so preference
//! state and on-disk plist files are shared across every worker process.
//!
//! This module owns the client protocol handling and preference storage. The
//! implementation is original MIT code based on observed wire messages from
//! macOS 27.3 (`CFPreferences`/`libxpc`); no Apple source is used.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use macsandbox_iokit::plist::{self, Dictionary, Value as PlistValue};
use macsandbox_kernel::cfprefs::wire::{self, Value as WireValue};
use macsandbox_kernel::mach_bridge::{CfPrefsRpcRequest, CfPrefsRpcResponse};

/// Stable synthetic hardware UUID used for `ByHost` preference file names.
/// Matches the default `IOPlatformUUID` reported by the synthetic IOKit
/// registry (`PlatformIdentity::VIRTUAL_MAC_2_1`).
pub const SYNTHETIC_HOST_UUID: &str = "A1B2C3D4-E5F6-4711-8899-AABBCCDDEEFF";

const KEY_OPERATION: &str = "CFPreferencesOperation";
const KEY_DOMAIN: &str = "CFPreferencesDomain";
const KEY_USER: &str = "CFPreferencesUser";
const KEY_KEY: &str = "Key";
const KEY_VALUE: &str = "Value";
const KEY_PROPERTY_LIST: &str = "CFPreferencesPropertyList";
const KEY_BY_HOST: &str = "CFPreferencesIsByHost";
const KEY_ANY_HOST: &str = "CFPreferencesAnyHost";
const KEY_CURRENT_HOST: &str = "CFPreferencesCurrentHost";

const USER_CURRENT: &str = "kCFPreferencesCurrentUser";
const USER_ANY: &str = "kCFPreferencesAnyUser";
const GLOBAL_DOMAIN: &str = ".GlobalPreferences";

/// Shared preference service hosted by [`crate::mach_broker::MachBroker`].
#[derive(Debug, Clone, Default)]
pub struct CfPrefsService {
    data_root: Option<PathBuf>,
    /// Per-worker connection/reference accounting.
    nodes: BTreeMap<u32, u64>,
    /// Volatile store used when the broker has no Data root configured.
    memory: BTreeMap<PathBuf, Dictionary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operation {
    /// CoreFoundation's daemon protocol multiplexes reads, writes and key
    /// deletion through the same generic operation: `Value` present means
    /// write, `Value` absent means read.
    ReadWrite,
    /// Domain/key deletion request.
    Delete,
    /// Multi-key read request.
    Read,
    /// Synchronize/flush barrier. The store is written eagerly, so this is
    /// a no-op acknowledgement.
    Synchronize,
    Other(i64),
}

impl Operation {
    fn from_raw(raw: i64) -> Self {
        match raw {
            1 => Operation::ReadWrite,
            2 => Operation::Delete,
            3 => Operation::Read,
            4 => Operation::Synchronize,
            other => Operation::Other(other),
        }
    }
}

impl CfPrefsService {
    pub fn new(data_root: Option<PathBuf>) -> Self {
        Self {
            data_root,
            nodes: BTreeMap::new(),
            memory: BTreeMap::new(),
        }
    }

    pub fn with_data_root(mut self, data_root: Option<PathBuf>) -> Self {
        self.data_root = data_root;
        self
    }

    pub fn data_root(&self) -> Option<&PathBuf> {
        self.data_root.as_ref()
    }

    /// Handles one raw client message. Returns a response containing the raw
    /// Mach reply bytes to queue on the caller's reply port, or `status: 1`
    /// when the message is malformed/unhandled.
    pub fn handle_rpc(&mut self, request: CfPrefsRpcRequest) -> Option<CfPrefsRpcResponse> {
        self.nodes
            .entry(request.node)
            .and_modify(|count| *count = count.saturating_add(1))
            .or_insert(1);

        let payload = match wire::message_payload(&request.bytes) {
            Some(payload) => payload,
            None => return Some(error_response()),
        };
        let WireValue::Dictionary(entries) = (match wire::decode_payload(payload) {
            Some(value) => value,
            None => return Some(error_response()),
        }) else {
            return Some(error_response());
        };
        let message = WireMessage::from_entries(&entries);
        let Some(domain) = message.domain.clone() else {
            return Some(error_response());
        };
        let reply = match self.dispatch(&request, &domain, &message) {
            Ok(entries) => {
                let payload = wire::encode_dictionary(&entries);
                wire::build_mach_reply(macsandbox_kernel::cfprefs::XPC_MSG_ID_RESPONSE, &payload)
            }
            Err(()) => return Some(error_response()),
        };
        Some(CfPrefsRpcResponse {
            reply: Some(reply),
            status: 0,
        })
    }

    fn dispatch(
        &mut self,
        request: &CfPrefsRpcRequest,
        domain: &str,
        message: &WireMessage,
    ) -> Result<Vec<(String, WireValue)>, ()> {
        let op = match message.operation {
            Some(raw) => Operation::from_raw(raw),
            None => Operation::Synchronize,
        };
        let path = match self.preference_path(
            request,
            domain,
            message.user.as_deref(),
            message.by_host,
        ) {
            Some(path) => path,
            None => return Ok(Vec::new()),
        };
        match op {
            Operation::ReadWrite => match (&message.key, &message.value) {
                (Some(key), Some(WireValue::Null)) => {
                    self.remove_key(&path, key);
                    Ok(Vec::new())
                }
                (Some(key), Some(value)) => {
                    let plist_value = wire_to_plist(value).ok_or(())?;
                    let mut dict = self.load_or_default(&path);
                    dict.insert(key.clone(), plist_value);
                    self.store(&path, &dict);
                    Ok(Vec::new())
                }
                (None, Some(WireValue::Null)) => {
                    // Clearing/deleting a whole domain.
                    self.remove_domain(&path);
                    Ok(Vec::new())
                }
                (None, Some(value)) => {
                    // Whole-domain update: the client sends a dictionary of
                    // key/value changes where a Null value deletes that key.
                    let mut dict = self.load_or_default(&path);
                    match value {
                        WireValue::Dictionary(entries) => {
                            for (key, value) in entries {
                                if matches!(value, WireValue::Null) {
                                    dict.remove(key);
                                } else {
                                    dict.insert(key.clone(), wire_to_plist(value).ok_or(())?);
                                }
                            }
                        }
                        WireValue::Data(_) => {
                            if let Some(PlistValue::Dictionary(entries)) = wire_to_plist(value) {
                                for (key, value) in entries {
                                    if value == PlistValue::Null {
                                        dict.remove(&key);
                                    } else {
                                        dict.insert(key, value);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                    if dict.is_empty() {
                        self.remove_domain(&path);
                    } else {
                        self.store(&path, &dict);
                    }
                    Ok(Vec::new())
                }
                (Some(key), None) => {
                    let dict = self.load_or_default(&path);
                    let mut selected = Dictionary::new();
                    if let Some(value) = dict.get(key) {
                        selected.insert(key.clone(), value.clone());
                    }
                    Ok(reply_property_list(&selected))
                }
                (None, None) => {
                    let dict = self.load_or_default(&path);
                    Ok(reply_property_list(&dict))
                }
            },
            Operation::Delete => {
                if let Some(key) = &message.key {
                    self.remove_key(&path, key);
                } else {
                    self.remove_domain(&path);
                }
                Ok(Vec::new())
            }
            Operation::Read => {
                let dict = self.load_or_default(&path);
                if let Some(key) = &message.key {
                    let mut selected = Dictionary::new();
                    if let Some(value) = dict.get(key) {
                        selected.insert(key.clone(), value.clone());
                    }
                    Ok(reply_property_list(&selected))
                } else {
                    Ok(reply_property_list(&dict))
                }
            }
            Operation::Synchronize => Ok(Vec::new()),
            Operation::Other(_) => Ok(Vec::new()),
        }
    }

    /// Resolves the preference plist backing a request.
    ///
    /// Layout mirrors macOS:
    /// * `kCFPreferencesCurrentUser` -> `<home>/Library/Preferences`
    /// * `kCFPreferencesAnyUser` -> `/Library/Preferences`
    /// * ByHost -> the `ByHost` subdirectory with `.<host-uuid>` appended
    /// * global domains -> `.GlobalPreferences`
    fn preference_path(
        &self,
        request: &CfPrefsRpcRequest,
        domain: &str,
        user: Option<&str>,
        by_host: bool,
    ) -> Option<PathBuf> {
        if domain.is_empty() || domain.as_bytes().contains(&0) {
            return None;
        }
        let root = self
            .data_root
            .clone()
            .unwrap_or_else(|| PathBuf::from("/"));
        let any_user = matches!(user, Some(USER_ANY));
        let prefs_dir = if any_user {
            root.join("Library").join("Preferences")
        } else {
            let home = match user {
                None | Some("") | Some(USER_CURRENT) => {
                    if request.uid == 0 || request.euid == 0 {
                        root.join("private").join("var").join("root")
                    } else {
                        root.join("private").join("var").join("empty")
                    }
                }
                Some("root") => root.join("private").join("var").join("root"),
                Some("user") => root.join("private").join("var").join("empty"),
                Some(other) => root.join("Users").join(sanitize_path_component(other)),
            };
            home.join("Library").join("Preferences")
        };
        let base = if by_host {
            prefs_dir.join("ByHost")
        } else {
            prefs_dir
        };
        let is_global = matches!(
            domain,
            "NSGlobalDomain" | "kCFPreferencesAnyApplication" | GLOBAL_DOMAIN
        ) || domain == "Apple Global Domain";
        let file_stem = if is_global {
            GLOBAL_DOMAIN.to_string()
        } else {
            sanitize_domain(domain)
        };
        let file_name = if by_host {
            format!("{file_stem}.{SYNTHETIC_HOST_UUID}.plist")
        } else {
            format!("{file_stem}.plist")
        };
        Some(base.join(file_name))
    }

    fn load_or_default(&self, path: &Path) -> Dictionary {
        if self.data_root.is_none() {
            return self.memory.get(path).cloned().unwrap_or_default();
        }
        fs::read(path)
            .ok()
            .and_then(|bytes| plist::parse(&bytes).ok())
            .and_then(|value| match value {
                PlistValue::Dictionary(dict) => Some(dict),
                _ => None,
            })
            .unwrap_or_default()
    }

    fn store(&mut self, path: &Path, dict: &Dictionary) {
        if self.data_root.is_none() {
            self.memory.insert(path.to_path_buf(), dict.clone());
            return;
        }
        let Some(parent) = path.parent() else {
            return;
        };
        if fs::create_dir_all(parent).is_err() {
            return;
        }
        let xml = plist::to_xml(&PlistValue::Dictionary(dict.clone()));
        let tmp = path.with_file_name(format!(
            "{}.{}.tmp",
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| "prefs".to_string()),
            std::process::id()
        ));
        if fs::write(&tmp, xml).is_ok() {
            if fs::rename(&tmp, path).is_err() {
                let _ = fs::remove_file(path);
                let _ = fs::rename(&tmp, path);
            }
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }

    fn remove_key(&mut self, path: &Path, key: &str) {
        let mut dict = self.load_or_default(path);
        if dict.remove(key).is_some() {
            if dict.is_empty() {
                self.remove_domain(path);
            } else {
                self.store(path, &dict);
            }
        }
    }

    fn remove_domain(&mut self, path: &Path) {
        if self.data_root.is_none() {
            self.memory.remove(path);
            return;
        }
        let _ = fs::remove_file(path);
    }

    /// Releases per-worker client state when a worker exits.
    pub fn release_node(&mut self, node: u32) {
        self.nodes.remove(&node);
    }
}

fn reply_property_list(dict: &Dictionary) -> Vec<(String, WireValue)> {
    let xml = plist::to_xml(&PlistValue::Dictionary(dict.clone()));
    vec![(
        KEY_PROPERTY_LIST.to_string(),
        WireValue::Data(xml.into_bytes()),
    )]
}

#[derive(Debug, Default)]
struct WireMessage {
    operation: Option<i64>,
    domain: Option<String>,
    user: Option<String>,
    key: Option<String>,
    value: Option<WireValue>,
    by_host: bool,
}

impl WireMessage {
    fn from_entries(entries: &[(String, WireValue)]) -> Self {
        let get = |key: &str| {
            entries
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
        };
        let operation = get(KEY_OPERATION).and_then(|v| v.as_i64());
        let domain = get(KEY_DOMAIN).and_then(|v| v.as_str().map(str::to_string));
        let user = get(KEY_USER).and_then(|v| v.as_str().map(str::to_string));
        let key = get(KEY_KEY).and_then(|v| v.as_str().map(str::to_string));
        let value = get(KEY_VALUE);
        let by_host = get(KEY_BY_HOST)
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || get(KEY_CURRENT_HOST)
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            || get(KEY_ANY_HOST)
                .and_then(|v| v.as_bool())
                .map(|any| !any)
                .unwrap_or(false);
        Self {
            operation,
            domain,
            user,
            key,
            value,
            by_host,
        }
    }
}

fn sanitize_domain(domain: &str) -> String {
    sanitize_path_component(domain)
}

fn sanitize_path_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch == '/' || ch == '\\' || ch == ':' || ch == '\0' {
            // ':' is included so the on-disk layout is also valid on Windows
            // hosts hosting the sandbox Data root.
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        out = "default".to_string();
    }
    out
}

fn wire_to_plist(value: &WireValue) -> Option<PlistValue> {
    match value {
        WireValue::Null => None,
        WireValue::Bool(v) => Some(PlistValue::Bool(*v)),
        WireValue::Int64(v) => Some(PlistValue::Integer(*v)),
        WireValue::UInt64(v) => i64::try_from(*v).ok().map(PlistValue::Integer),
        WireValue::Double(v) => Some(PlistValue::Real(*v)),
        WireValue::Date(v) => Some(PlistValue::Date(*v)),
        WireValue::Data(v) => {
            // CoreFoundation's key/value request encoding packs every
            // non-string property-list value (numbers, arrays, dictionaries,
            // data, dates) into binary plist data carried as an XPC data
            // object. Unwrap one property-list layer; arbitrary literal data
            // that is not a valid binary plist is stored verbatim.
            if v.starts_with(b"bplist00")
                && let Ok(parsed) = plist::parse_binary(v)
            {
                return Some(parsed);
            }
            Some(PlistValue::Data(v.clone()))
        }
        WireValue::Uuid(v) => Some(PlistValue::Data(v.to_vec())),
        WireValue::String(v) => Some(PlistValue::String(v.clone())),
        WireValue::Array(values) => {
            let items = values
                .iter()
                .map(wire_to_plist)
                .collect::<Option<Vec<_>>>()?;
            Some(PlistValue::Array(items))
        }
        WireValue::Dictionary(entries) => {
            let mut dict = Dictionary::new();
            for (key, value) in entries {
                dict.insert(key.clone(), wire_to_plist(value)?);
            }
            Some(PlistValue::Dictionary(dict))
        }
        WireValue::Port(_) | WireValue::Raw { .. } => None,
    }
}

fn error_response() -> CfPrefsRpcResponse {
    CfPrefsRpcResponse {
        reply: None,
        status: 1,
    }
}
