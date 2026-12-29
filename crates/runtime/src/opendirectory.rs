//! Broker-hosted synthetic OpenDirectory/libinfo directory service.
//!
//! `libsystem_info` and OpenDirectory clients talk to broker-hosted XPC
//! services (`com.apple.system.opendirectoryd.libinfo`, its legacy
//! `DirectoryService` aliases, the membership service, and the parent
//! `opendirectoryd.api` service). This module answers the common libinfo
//! dictionary requests from a synthetic user/group/host database seeded from
//! the same synthetic `/etc/passwd`, `/etc/group`, and `/etc/hosts` contents
//! exposed by the VFS, so user/group/host lookups succeed without a real
//! `opendirectoryd`.
//!
//! The implementation is original MIT code based on observed wire messages
//! from macOS 27.3 (`libsystem_info`/libxpc). Unknown operations return an
//! empty/not-found reply instead of blocking, so clients fall back cleanly.

use std::collections::BTreeMap;

use macsandbox_iokit::plist::{self, Dictionary as PlistDictionary, Value as PlistValue};
use macsandbox_kernel::mach_bridge::{OpenDirectoryRpcRequest, OpenDirectoryRpcResponse};
use macsandbox_kernel::xpc_wire::{self, XpcValue};

/// Synthetic `/etc/passwd` contents (aligned with the VFS virtual file).
pub const SYNTHETIC_PASSWD: &str = "\
##
# Synthetic user database for the macsandbox guest.
##
root:*:0:0:System Administrator:/var/root:/bin/sh
daemon:*:1:1:System Services:/var/root:/usr/bin/false
nobody:*:-2:-2:Unprivileged User:/var/empty:/usr/bin/false
user:*:501:20:User:/var/empty:/bin/sh
";

/// Synthetic `/etc/group` contents (aligned with the VFS virtual file).
pub const SYNTHETIC_GROUP: &str = "\
wheel:*:0:root
daemon:*:1:root
kmem:x:2:root
sys:x:3:root
tty:x:4:root
operator:x:5:root
mail:x:6:root
bin:x:7:root
everyone:x:12:
staff:*:20:root,user
nobody:x:-2:
nogroup:x:-1:
";

/// Synthetic `/etc/hosts` contents (aligned with the VFS virtual file).
pub const SYNTHETIC_HOSTS: &str = "\
##
# Host Database (synthetic; loopback only)
##
127.0.0.1\tlocalhost localhost.localdomain macsandbox
255.255.255.255\tbroadcasthost
::1\tlocalhost localhost.localdomain
";

/// One parsed passwd entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    pub name: String,
    pub password: String,
    pub uid: i32,
    pub gid: i32,
    pub gecos: String,
    pub dir: String,
    pub shell: String,
    pub uuid: [u8; 16],
}

/// One parsed group entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRecord {
    pub name: String,
    pub password: String,
    pub gid: i32,
    pub members: Vec<String>,
    pub uuid: [u8; 16],
}

/// One parsed hosts line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRecord {
    pub address: String,
    pub name: String,
    pub aliases: Vec<String>,
}

/// Broker-hosted OpenDirectory/libinfo service state.
#[derive(Debug, Clone)]
pub struct OpenDirectoryService {
    users: Vec<UserRecord>,
    groups: Vec<GroupRecord>,
    hosts: Vec<HostRecord>,
    /// Per-worker node request counters (cleared on node death).
    nodes: BTreeMap<u32, u64>,
    queries: u64,
    unknown_queries: u64,
    /// Pending synthetic OD API query descriptors (hex key -> query state).
    api_queries: BTreeMap<Vec<u8>, ApiQuery>,
    next_api_id: u64,
}

#[derive(Debug, Clone)]
struct ApiQuery {
    record_type: String,
    attribute: String,
    match_type: i64,
    query_values: Vec<String>,
    max_results: usize,
    returned: bool,
}

impl Default for OpenDirectoryService {
    fn default() -> Self {
        Self::new()
    }
}

fn stable_uuid(prefix: &str, name: &str) -> [u8; 16] {
    let mut a: u64 = 0xcbf2_9ce4_8422_2325;
    let mut b: u64 = 0x9e37_79b9_7f4a_7c15;
    for byte in prefix
        .bytes()
        .chain(b":".iter().copied())
        .chain(name.bytes())
    {
        a ^= u64::from(byte);
        a = a.wrapping_mul(0x0000_0100_0000_01b3);
        b ^= u64::from(byte).wrapping_add(a.rotate_left(7));
        b = b.wrapping_mul(0xbf58_476d_1ce4_e5b9).rotate_left(13);
    }
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&a.to_le_bytes());
    out[8..].copy_from_slice(&b.to_le_bytes());
    out[6] = (out[6] & 0x0f) | 0x40;
    out[8] = (out[8] & 0x3f) | 0x80;
    out
}

fn parse_passwd(text: &str) -> Vec<UserRecord> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }
        let Ok(uid) = fields[2].parse::<i32>() else {
            continue;
        };
        let Ok(gid) = fields[3].parse::<i32>() else {
            continue;
        };
        let name = fields[0].to_string();
        out.push(UserRecord {
            uuid: stable_uuid("user", &name),
            name,
            password: fields[1].to_string(),
            uid,
            gid,
            gecos: fields[4].to_string(),
            dir: fields[5].to_string(),
            shell: fields[6].to_string(),
        });
    }
    out
}

fn parse_group(text: &str) -> Vec<GroupRecord> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 4 {
            continue;
        }
        let Ok(gid) = fields[2].parse::<i32>() else {
            continue;
        };
        let name = fields[0].to_string();
        let members = fields[3]
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(str::to_string)
            .collect();
        out.push(GroupRecord {
            uuid: stable_uuid("group", &name),
            name,
            password: fields[1].to_string(),
            gid,
            members,
        });
    }
    out
}

fn parse_hosts(text: &str) -> Vec<HostRecord> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        let Some(name) = fields.next() else {
            continue;
        };
        let aliases = fields.map(str::to_string).collect();
        out.push(HostRecord {
            address: address.to_string(),
            name: name.to_string(),
            aliases,
        });
    }
    out
}

impl OpenDirectoryService {
    /// Builds the service from the synthetic VFS passwd/group/hosts data.
    pub fn new() -> Self {
        Self::from_databases(SYNTHETIC_PASSWD, SYNTHETIC_GROUP, SYNTHETIC_HOSTS)
    }

    /// Builds the service from explicit passwd/group/hosts text databases.
    pub fn from_databases(passwd: &str, group: &str, hosts: &str) -> Self {
        Self {
            users: parse_passwd(passwd),
            groups: parse_group(group),
            hosts: parse_hosts(hosts),
            nodes: BTreeMap::new(),
            queries: 0,
            unknown_queries: 0,
            api_queries: BTreeMap::new(),
            next_api_id: 0,
        }
    }

    pub fn users(&self) -> &[UserRecord] {
        &self.users
    }

    pub fn groups(&self) -> &[GroupRecord] {
        &self.groups
    }

    pub fn hosts(&self) -> &[HostRecord] {
        &self.hosts
    }

    pub fn user_by_name(&self, name: &str) -> Option<&UserRecord> {
        self.users.iter().find(|u| u.name == name)
    }

    pub fn user_by_uid(&self, uid: i32) -> Option<&UserRecord> {
        self.users.iter().find(|u| u.uid == uid)
    }

    pub fn user_by_uuid(&self, uuid: &[u8; 16]) -> Option<&UserRecord> {
        self.users.iter().find(|u| &u.uuid == uuid)
    }

    pub fn group_by_name(&self, name: &str) -> Option<&GroupRecord> {
        self.groups.iter().find(|g| g.name == name)
    }

    pub fn group_by_gid(&self, gid: i32) -> Option<&GroupRecord> {
        self.groups.iter().find(|g| g.gid == gid)
    }

    pub fn group_by_uuid(&self, uuid: &[u8; 16]) -> Option<&GroupRecord> {
        self.groups.iter().find(|g| &g.uuid == uuid)
    }

    /// Group database entries naming `user` as a member.
    pub fn groups_for_user(&self, user: &str) -> Vec<&GroupRecord> {
        self.groups
            .iter()
            .filter(|g| g.members.iter().any(|m| m == user))
            .collect()
    }

    /// Group ids for `user`, including the user's primary passwd gid.
    pub fn gids_for_user(&self, user: &str) -> Vec<i32> {
        let mut gids = Vec::new();
        if let Some(rec) = self.user_by_name(user) {
            gids.push(rec.gid);
        }
        for group in self.groups_for_user(user) {
            if !gids.contains(&group.gid) {
                gids.push(group.gid);
            }
        }
        gids
    }

    /// Group membership check (explicit member list or primary gid match).
    pub fn is_user_in_group(&self, user: &str, group: &str) -> bool {
        let Some(group_rec) = self.group_by_name(group) else {
            return false;
        };
        if group_rec.members.iter().any(|m| m == user) {
            return true;
        }
        self.user_by_name(user)
            .is_some_and(|u| u.gid == group_rec.gid)
    }

    pub fn hosts_by_name(&self, name: &str) -> Vec<&HostRecord> {
        self.hosts
            .iter()
            .filter(|h| h.name == name || h.aliases.iter().any(|a| a == name))
            .collect()
    }

    pub fn host_by_address(&self, address: &str) -> Option<&HostRecord> {
        self.hosts.iter().find(|h| h.address == address)
    }

    /// Number of worker/client nodes currently tracked.
    pub fn tracked_nodes(&self) -> usize {
        self.nodes.len()
    }

    pub fn request_count_for_node(&self, node: u32) -> u64 {
        self.nodes.get(&node).copied().unwrap_or(0)
    }

    pub fn query_count(&self) -> u64 {
        self.queries
    }

    pub fn unknown_query_count(&self) -> u64 {
        self.unknown_queries
    }

    /// Cleans up per-node client state after a worker disconnects.
    pub fn release_node(&mut self, node: u32) {
        self.nodes.remove(&node);
    }

    /// Handles one raw message from the synthetic OpenDirectory port.
    pub fn handle_rpc(
        &mut self,
        request: OpenDirectoryRpcRequest,
    ) -> Option<OpenDirectoryRpcResponse> {
        self.nodes
            .entry(request.node)
            .and_modify(|count| *count = count.saturating_add(1))
            .or_insert(1);
        self.queries = self.queries.saturating_add(1);

        let bits = request
            .bytes
            .get(0..4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
            .unwrap_or(0);
        let is_complex = bits & 0x8000_0000 != 0;
        let Ok((body, ports)) = xpc_wire::locate_message_body(&request.bytes, is_complex) else {
            self.unknown_queries = self.unknown_queries.saturating_add(1);
            return Some(OpenDirectoryRpcResponse {
                reply: None,
                follow_ups: Vec::new(),
                status: 0,
            });
        };
        let decoded = match xpc_wire::decode_message_body_with_ports(body, &ports) {
            Ok(value) => value,
            Err(_) => {
                self.unknown_queries = self.unknown_queries.saturating_add(1);
                return Some(OpenDirectoryRpcResponse {
                    reply: Some(reply_dictionary(XpcValue::dictionary())),
                    follow_ups: Vec::new(),
                    status: 0,
                });
            }
        };
        if let Some(payload) = decoded.get("request").and_then(XpcValue::as_data) {
            let mut messages = self.dispatch_api_rpc(&decoded, payload);
            if messages.is_empty() {
                messages.push(reply_dictionary(XpcValue::dictionary()));
            }
            let reply = messages.remove(0);
            return Some(OpenDirectoryRpcResponse {
                reply: Some(reply),
                follow_ups: messages,
                status: 0,
            });
        }
        let value = self.dispatch_rpc(&request, &decoded);
        Some(OpenDirectoryRpcResponse {
            reply: Some(reply_dictionary(value)),
            follow_ups: Vec::new(),
            status: 0,
        })
    }

    fn dispatch_api_rpc(&mut self, outer: &XpcValue, payload: &[u8]) -> Vec<Vec<u8>> {
        let request = plist::parse(payload).ok();
        let funcname = request
            .as_ref()
            .and_then(|value| value.get("funcname"))
            .and_then(PlistValue::as_str)
            .unwrap_or("");
        let mut reply = self.dispatch_api_function(funcname, request.as_ref());
        reply.insert(
            "funcname".to_string(),
            PlistValue::String(funcname.to_string()),
        );

        let mut primary_complete = true;
        let mut follow_ups: Vec<(PlistDictionary, bool)> = Vec::new();
        if funcname == "ODQueryCreateWithNode" {
            // OpenDirectory query creation is an asynchronous transaction:
            // acknowledge the query UUID with complete=false, then stream one
            // ODQueryResponse per record (the last carries complete=true).
            primary_complete = false;
            let query_id = reply
                .get("query")
                .and_then(PlistValue::as_data)
                .map(|data| data.to_vec());
            if let Some(query_id) = query_id {
                follow_ups = self.build_query_responses(&query_id);
            }
        }

        let mut messages = Vec::new();
        if let Some(message) = encode_api_reply_message(outer, primary_complete, &reply) {
            messages.push(message);
        }
        for (follow_up, complete) in follow_ups {
            if let Some(message) = encode_api_reply_message(outer, complete, &follow_up) {
                messages.push(message);
            }
        }
        messages
    }

    fn build_query_responses(&mut self, query_id: &[u8]) -> Vec<(PlistDictionary, bool)> {
        let Some(query) = self.api_queries.get_mut(query_id) else {
            return vec![(query_response_dict(query_id, None), true)];
        };
        query.returned = true;
        let query = query.clone();
        let record_type = query.record_type.clone();
        let mut attrs_list: Vec<PlistDictionary> = Vec::new();
        if record_type.contains("Users") {
            for user in &self.users {
                if query_matches(&query, &user.name) {
                    attrs_list.push(self.user_attributes(user, &record_type));
                }
            }
        } else if record_type.contains("Groups") {
            for group in &self.groups {
                if query_matches(&query, &group.name) {
                    attrs_list.push(self.group_attributes(group, &record_type));
                }
            }
        } else if record_type.contains("Hosts") || record_type.contains("Computers") {
            for host in &self.hosts {
                if query_matches(&query, &host.name) {
                    attrs_list.push(self.host_attributes(host, &record_type));
                }
            }
        }
        if query.max_results > 0 {
            attrs_list.truncate(query.max_results);
        }
        if attrs_list.is_empty() {
            return vec![(query_response_dict(query_id, None), true)];
        }
        let count = attrs_list.len();
        attrs_list
            .into_iter()
            .enumerate()
            .map(|(i, attrs)| (query_response_dict(query_id, Some(attrs)), i + 1 == count))
            .collect()
    }

    fn user_attributes(&self, user: &UserRecord, record_type: &str) -> PlistDictionary {
        let mut attrs = PlistDictionary::new();
        attrs.insert(
            "dsAttrTypeStandard:RecordName".to_string(),
            string_array(std::slice::from_ref(&user.name)),
        );
        attrs.insert(
            "dsAttrTypeStandard:RecordType".to_string(),
            string_array(&[canonical_record_type(record_type, "Users")]),
        );
        attrs.insert(
            "dsAttrTypeStandard:GeneratedUID".to_string(),
            PlistValue::Array(vec![PlistValue::Data(user.uuid.to_vec())]),
        );
        attrs.insert(
            "dsAttrTypeStandard:AppleMetaRecordName".to_string(),
            string_array(std::slice::from_ref(&user.name)),
        );
        attrs.insert(
            "dsAttrTypeStandard:AppleMetaNodeLocation".to_string(),
            string_array(&["/Local/Default".to_string()]),
        );
        attrs.insert(
            "dsAttrTypeStandard:UniqueID".to_string(),
            string_array(&[user.uid.to_string()]),
        );
        attrs.insert(
            "dsAttrTypeStandard:PrimaryGroupID".to_string(),
            string_array(&[user.gid.to_string()]),
        );
        attrs.insert(
            "dsAttrTypeStandard:RealName".to_string(),
            string_array(std::slice::from_ref(&user.gecos)),
        );
        attrs.insert(
            "dsAttrTypeStandard:NFSHomeDirectory".to_string(),
            string_array(std::slice::from_ref(&user.dir)),
        );
        attrs.insert(
            "dsAttrTypeStandard:UserShell".to_string(),
            string_array(std::slice::from_ref(&user.shell)),
        );
        let memberships: Vec<String> = self
            .groups
            .iter()
            .filter(|group| group.members.iter().any(|member| member == &user.name))
            .map(|group| group.name.clone())
            .collect();
        if !memberships.is_empty() {
            attrs.insert(
                "dsAttrTypeStandard:GroupMembership".to_string(),
                string_array(&memberships),
            );
        }
        attrs
    }

    fn group_attributes(&self, group: &GroupRecord, record_type: &str) -> PlistDictionary {
        let mut attrs = PlistDictionary::new();
        attrs.insert(
            "dsAttrTypeStandard:RecordName".to_string(),
            string_array(std::slice::from_ref(&group.name)),
        );
        attrs.insert(
            "dsAttrTypeStandard:RecordType".to_string(),
            string_array(&[canonical_record_type(record_type, "Groups")]),
        );
        attrs.insert(
            "dsAttrTypeStandard:GeneratedUID".to_string(),
            PlistValue::Array(vec![PlistValue::Data(group.uuid.to_vec())]),
        );
        attrs.insert(
            "dsAttrTypeStandard:AppleMetaRecordName".to_string(),
            string_array(std::slice::from_ref(&group.name)),
        );
        attrs.insert(
            "dsAttrTypeStandard:AppleMetaNodeLocation".to_string(),
            string_array(&["/Local/Default".to_string()]),
        );
        attrs.insert(
            "dsAttrTypeStandard:PrimaryGroupID".to_string(),
            string_array(&[group.gid.to_string()]),
        );
        attrs.insert(
            "dsAttrTypeStandard:GroupMembership".to_string(),
            string_array(&group.members),
        );
        attrs.insert(
            "dsAttrTypeStandard:GroupMembers".to_string(),
            string_array(&group.members),
        );
        attrs
    }

    fn host_attributes(&self, host: &HostRecord, record_type: &str) -> PlistDictionary {
        let mut attrs = PlistDictionary::new();
        attrs.insert(
            "dsAttrTypeStandard:RecordName".to_string(),
            string_array(std::slice::from_ref(&host.name)),
        );
        attrs.insert(
            "dsAttrTypeStandard:RecordType".to_string(),
            string_array(&[canonical_record_type(record_type, "Hosts")]),
        );
        attrs.insert(
            "dsAttrTypeStandard:AppleMetaRecordName".to_string(),
            string_array(std::slice::from_ref(&host.name)),
        );
        attrs.insert(
            "dsAttrTypeStandard:AppleMetaNodeLocation".to_string(),
            string_array(&["/Local/Default".to_string()]),
        );
        attrs.insert(
            "dsAttrTypeStandard:IPAddress".to_string(),
            string_array(std::slice::from_ref(&host.address)),
        );
        attrs
    }

    fn dispatch_api_function(
        &mut self,
        funcname: &str,
        request: Option<&PlistValue>,
    ) -> PlistDictionary {
        let mut reply = PlistDictionary::new();
        match funcname {
            "ODSessionCreate" => {
                reply.insert(
                    "session".to_string(),
                    PlistValue::Data(stable_uuid("session", "root").to_vec()),
                );
                reply.insert("error".to_string(), PlistValue::Integer(0));
            }
            "ODSessionCopyNodeNames" => {
                reply.insert(
                    "array".to_string(),
                    PlistValue::Array(vec![PlistValue::String("/Local/Default".to_string())]),
                );
                reply.insert("error".to_string(), PlistValue::Integer(0));
            }
            "ODNodeCreateWithName" | "ODNodeCreateWithNameAndOptions" => {
                let name = request
                    .and_then(|value| value.get("node name"))
                    .and_then(PlistValue::as_str)
                    .unwrap_or("/Local/Default");
                reply.insert(
                    "node".to_string(),
                    PlistValue::Data(stable_uuid("od-node", name).to_vec()),
                );
                reply.insert("error".to_string(), PlistValue::Integer(0));
            }
            "ODNodeCopySubnodeNames" => {
                let name = request
                    .and_then(|value| value.get("node name"))
                    .and_then(PlistValue::as_str)
                    .unwrap_or("/Local/Default");
                let subnodes = if name == "/Local" || name == "/" {
                    vec![PlistValue::String("/Local/Default".to_string())]
                } else {
                    Vec::new()
                };
                reply.insert("array".to_string(), PlistValue::Array(subnodes));
                reply.insert("error".to_string(), PlistValue::Integer(0));
            }
            "ODNodeCopySupportedRecordTypes" => {
                reply.insert(
                    "array".to_string(),
                    PlistValue::Array(vec![
                        PlistValue::String("dsRecTypeStandard:Users".to_string()),
                        PlistValue::String("dsRecTypeStandard:Groups".to_string()),
                    ]),
                );
                reply.insert("error".to_string(), PlistValue::Integer(0));
            }
            "ODNodeCopySupportedAttributes" => {
                let record_type = request
                    .and_then(|value| value.get("recordtype"))
                    .and_then(PlistValue::as_str)
                    .unwrap_or("");
                let attrs = supported_attributes(record_type);
                reply.insert(
                    "array".to_string(),
                    PlistValue::Array(
                        attrs
                            .into_iter()
                            .map(|a| PlistValue::String(a.to_string()))
                            .collect(),
                    ),
                );
                reply.insert("error".to_string(), PlistValue::Integer(0));
            }
            "ODNodeCopyDetails" => {
                let mut details = PlistDictionary::new();
                let keys = request
                    .and_then(|value| value.get("keys"))
                    .and_then(PlistValue::as_array);
                let defaults = vec![
                    PlistValue::String("dsAttrTypeStandard:RecordType".to_string()),
                    PlistValue::String("dsAttrTypeStandard:NodeName".to_string()),
                ];
                let requested = keys.unwrap_or(&defaults);
                for key in requested {
                    let Some(key) = key.as_str() else {
                        continue;
                    };
                    let values = match key {
                        "dsAttrTypeStandard:RecordType" => vec![
                            PlistValue::String("dsRecTypeStandard:Users".to_string()),
                            PlistValue::String("dsRecTypeStandard:Groups".to_string()),
                            PlistValue::String("dsRecTypeStandard:Hosts".to_string()),
                        ],
                        "dsAttrTypeStandard:NodeName"
                        | "dsAttrTypeStandard:AppleMetaNodeLocation" => {
                            vec![PlistValue::String("/Local/Default".to_string())]
                        }
                        _ => Vec::new(),
                    };
                    if !values.is_empty() {
                        details.insert(key.to_string(), PlistValue::Array(values));
                    }
                }
                reply.insert("dictionary".to_string(), PlistValue::Dictionary(details));
                reply.insert("error".to_string(), PlistValue::Integer(0));
            }
            "ODNodeCopyPolicies" | "ODNodeCopySupportedPolicies" => {
                reply.insert("policies".to_string(), PlistValue::Array(Vec::new()));
                reply.insert("error".to_string(), PlistValue::Integer(0));
            }
            "ODNodeCopyUnreachableSubnodeNames" => {
                reply.insert("array".to_string(), PlistValue::Array(Vec::new()));
                reply.insert("error".to_string(), PlistValue::Integer(0));
            }
            "ODQueryCreateWithNode" => {
                self.next_api_id = self.next_api_id.wrapping_add(1).max(1);
                let id = stable_uuid("od-query", &self.next_api_id.to_string()).to_vec();
                let record_type = request
                    .and_then(|value| value.get("recordlist"))
                    .and_then(PlistValue::as_array)
                    .and_then(|list| list.first())
                    .and_then(PlistValue::as_str)
                    .unwrap_or("dsRecTypeStandard:Users")
                    .to_string();
                let query_values = request
                    .and_then(|value| value.get("querylist"))
                    .and_then(PlistValue::as_array)
                    .map(|list| {
                        list.iter()
                            .filter_map(PlistValue::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let attribute = request
                    .and_then(|value| value.get("attribute"))
                    .and_then(PlistValue::as_str)
                    .unwrap_or("dsAttrTypeStandard:RecordName")
                    .to_string();
                let match_type = request
                    .and_then(|value| value.get("matchtype"))
                    .and_then(PlistValue::as_i64)
                    .unwrap_or(0);
                let max_results = request
                    .and_then(|value| value.get("maxresults"))
                    .and_then(PlistValue::as_i64)
                    .unwrap_or(0)
                    .clamp(0, 4096) as usize;
                self.api_queries.insert(
                    id.clone(),
                    ApiQuery {
                        record_type,
                        attribute,
                        match_type,
                        query_values,
                        max_results,
                        returned: false,
                    },
                );
                reply.insert("query".to_string(), PlistValue::Data(id));
                reply.insert("error".to_string(), PlistValue::Integer(0));
            }
            "ODQuerySynchronize" => {
                // Synchronous query completion is acknowledged by the caller
                // polling/receiving `ODQueryResponse`; nothing else required.
            }
            "ODQueryCancel" => {
                if let Some(id) = request
                    .and_then(|value| value.get("query"))
                    .and_then(PlistValue::as_data)
                {
                    self.api_queries.remove(id);
                }
            }
            "ODQueryResponse" => {
                let id = request
                    .and_then(|value| value.get("query"))
                    .and_then(PlistValue::as_data)
                    .unwrap_or(&[])
                    .to_vec();
                reply.insert("query".to_string(), PlistValue::Data(id.clone()));
                reply.insert("result".to_string(), PlistValue::Array(Vec::new()));
                reply.insert("error".to_string(), PlistValue::Integer(0));
            }
            "ODQueryResponseSync" => {
                let id = request
                    .and_then(|value| value.get("query"))
                    .and_then(PlistValue::as_data)
                    .unwrap_or(&[])
                    .to_vec();
                reply.insert("query".to_string(), PlistValue::Data(id));
            }
            "ODNodeRelease" | "ODSessionRelease" | "ODContextRelease" => {}
            _ => {
                self.unknown_queries = self.unknown_queries.saturating_add(1);
                reply.insert("error".to_string(), PlistValue::Integer(-1));
            }
        }
        reply
    }

    fn dispatch_rpc(&mut self, request: &OpenDirectoryRpcRequest, decoded: &XpcValue) -> XpcValue {
        let Some(rpc_name) = decoded.get("rpc_name").and_then(XpcValue::as_str) else {
            self.unknown_queries = self.unknown_queries.saturating_add(1);
            return XpcValue::dictionary();
        };
        match rpc_name {
            "getpwnam" => {
                let name = decoded.get("name").and_then(XpcValue::as_str).unwrap_or("");
                match self.user_by_name(name) {
                    Some(user) => passwd_dictionary(user),
                    None => XpcValue::dictionary(),
                }
            }
            "getpwuid" => {
                let uid = decoded
                    .get("uid")
                    .and_then(XpcValue::as_i64)
                    .unwrap_or(i64::from(request.uid)) as i32;
                match self.user_by_uid(uid) {
                    Some(user) => passwd_dictionary(user),
                    None => XpcValue::dictionary(),
                }
            }
            "getpwuuid" => {
                let uuid = decoded.get("uuid").and_then(XpcValue::as_data);
                match uuid
                    .and_then(|bytes| bytes.try_into().ok())
                    .and_then(|uuid| self.user_by_uuid(&uuid))
                {
                    Some(user) => passwd_dictionary(user),
                    None => XpcValue::dictionary(),
                }
            }
            "getpwent" => {
                // Enumeration requests return every record in a `result`
                // array; libinfo caches the list and iterates locally.
                let mut reply = XpcValue::dictionary();
                reply.insert(
                    "result",
                    XpcValue::Array(self.users.iter().map(passwd_dictionary).collect()),
                );
                reply
            }
            "getgrnam" => {
                let name = decoded.get("name").and_then(XpcValue::as_str).unwrap_or("");
                match self.group_by_name(name) {
                    Some(group) => group_dictionary(group),
                    None => XpcValue::dictionary(),
                }
            }
            "getgrgid" => {
                let gid = decoded
                    .get("gid")
                    .and_then(XpcValue::as_i64)
                    .unwrap_or(i64::from(request.uid)) as i32;
                match self.group_by_gid(gid) {
                    Some(group) => group_dictionary(group),
                    None => XpcValue::dictionary(),
                }
            }
            "getgruuid" => {
                let uuid = decoded.get("uuid").and_then(XpcValue::as_data);
                match uuid
                    .and_then(|bytes| bytes.try_into().ok())
                    .and_then(|uuid| self.group_by_uuid(&uuid))
                {
                    Some(group) => group_dictionary(group),
                    None => XpcValue::dictionary(),
                }
            }
            "getgrent" => {
                let mut reply = XpcValue::dictionary();
                reply.insert(
                    "result",
                    XpcValue::Array(self.groups.iter().map(group_dictionary).collect()),
                );
                reply
            }
            "getgrouplist" => {
                let name = decoded.get("name").and_then(XpcValue::as_str).unwrap_or("");
                let gids = self.gids_for_user(name);
                let mut blob = Vec::with_capacity(gids.len() * 4);
                for gid in &gids {
                    blob.extend_from_slice(&gid.to_le_bytes());
                }
                let mut reply = XpcValue::dictionary();
                reply.insert("groups", XpcValue::Data(blob));
                reply.insert("count", XpcValue::Int64(gids.len() as i64));
                // Legacy/diagnostic aliases kept for clients that read the
                // explicit list instead of the packed gid buffer.
                reply.insert("ngroups", XpcValue::Int64(gids.len() as i64));
                reply
            }
            "getgroupcount" | "getgrouplist_2" => {
                let name = decoded.get("name").and_then(XpcValue::as_str).unwrap_or("");
                let gids = self.gids_for_user(name);
                let mut reply = XpcValue::dictionary();
                reply.insert("count", XpcValue::Int64(gids.len() as i64));
                reply.insert(
                    "groups",
                    XpcValue::Array(
                        gids.into_iter()
                            .map(|gid| XpcValue::Int64(i64::from(gid)))
                            .collect(),
                    ),
                );
                reply
            }
            "mbr_check_membership" => {
                let user = self.member_user(decoded);
                let group = self.member_group(decoded);
                let ismember = match (user, group) {
                    (Some(user), Some(group)) => {
                        group.members.contains(&user.name) || user.gid == group.gid
                    }
                    _ => false,
                };
                let mut reply = XpcValue::dictionary();
                reply.insert("error", XpcValue::Int64(0));
                reply.insert("ismember", XpcValue::Bool(ismember));
                reply
            }
            "mbr_identifier_translate" => self.translate_identifier(decoded),
            "mbr_check_service_membership" => {
                let user = self.member_user(decoded);
                let service = decoded
                    .get("service")
                    .and_then(XpcValue::as_str)
                    .or_else(|| decoded.get("group").and_then(XpcValue::as_str))
                    .unwrap_or("");
                let access_group = format!("com.apple.access_{service}");
                let ismember = user.is_some()
                    && self.group_by_name(&access_group).is_some_and(|g| {
                        user.as_ref()
                            .is_some_and(|u| g.members.iter().any(|m| m == &u.name))
                    });
                let mut reply = XpcValue::dictionary();
                reply.insert("error", XpcValue::Int64(0));
                reply.insert("ismember", XpcValue::Bool(ismember));
                reply
            }
            "gethostbyname" | "gethostbyname2" | "getaddrinfo" | "getnameinfo" => {
                let name = decoded
                    .get("name")
                    .and_then(XpcValue::as_str)
                    .or_else(|| decoded.get("host").and_then(XpcValue::as_str))
                    .or_else(|| decoded.get("nodename").and_then(XpcValue::as_str))
                    .unwrap_or("");
                self.host_reply(name)
            }
            "gethostbyaddr" => {
                let address = decoded
                    .get("address")
                    .and_then(XpcValue::as_str)
                    .or_else(|| decoded.get("addr").and_then(XpcValue::as_str))
                    .unwrap_or("");
                match self.host_by_address(address) {
                    Some(host) => host_dictionary(&[host]),
                    None => XpcValue::dictionary(),
                }
            }
            "gethostbymac" | "getmacbyname" | "getnetbyname" | "getnetbyaddr" | "getservbyname"
            | "getservbyport" | "getprotobyname" | "getprotobynumber" | "getrpcbyname"
            | "getrpcbynumber" | "getfsbyname" => XpcValue::dictionary(),
            _ => {
                self.unknown_queries = self.unknown_queries.saturating_add(1);
                XpcValue::dictionary()
            }
        }
    }

    fn translate_identifier(&self, decoded: &XpcValue) -> XpcValue {
        let id_type = decoded.get("type").and_then(XpcValue::as_i64).unwrap_or(-1);
        let target_type = decoded
            .get("requesting")
            .and_then(XpcValue::as_i64)
            .unwrap_or(-1);
        let identifier = decoded
            .get("identifier")
            .and_then(XpcValue::as_data)
            .unwrap_or(&[]);
        let source = match id_type {
            0 => identifier
                .get(0..4)
                .map(|b| i32::from_le_bytes(b.try_into().unwrap()))
                .and_then(|uid| self.user_by_uid(uid))
                .map(IdentifierRecord::User),
            1 => identifier
                .get(0..4)
                .map(|b| i32::from_le_bytes(b.try_into().unwrap()))
                .and_then(|gid| self.group_by_gid(gid))
                .map(IdentifierRecord::Group),
            4 | 8 => {
                let name = identifier_name(identifier);
                self.user_by_name(&name).map(IdentifierRecord::User)
            }
            5 | 7 => {
                let name = identifier_name(identifier);
                self.group_by_name(&name).map(IdentifierRecord::Group)
            }
            6 => identifier
                .get(0..16)
                .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
                .and_then(|uuid| {
                    self.user_by_uuid(&uuid)
                        .map(IdentifierRecord::User)
                        .or_else(|| self.group_by_uuid(&uuid).map(IdentifierRecord::Group))
                }),
            31 => {
                let name = identifier_name(identifier);
                self.user_by_name(&name)
                    .map(IdentifierRecord::User)
                    .or_else(|| self.group_by_name(&name).map(IdentifierRecord::Group))
            }
            _ => None,
        };
        let Some(source) = source else {
            let mut reply = XpcValue::dictionary();
            reply.insert("error", XpcValue::Int64(2)); // ENOENT
            return reply;
        };
        let (name, numeric_id, uuid, rec_type) = match source {
            IdentifierRecord::User(user) => (
                user.name.as_str(),
                user.uid,
                &user.uuid,
                1i64, // MBR_REC_TYPE_USER
            ),
            IdentifierRecord::Group(group) => (
                group.name.as_str(),
                group.gid,
                &group.uuid,
                2i64, // MBR_REC_TYPE_GROUP
            ),
        };
        let mut reply = XpcValue::dictionary();
        let mismatch = matches!(
            (target_type, &source),
            (0, IdentifierRecord::Group(_))
                | (1, IdentifierRecord::User(_))
                | (4 | 8, IdentifierRecord::Group(_))
                | (5 | 7, IdentifierRecord::User(_))
        );
        if mismatch {
            reply.insert("error", XpcValue::Int64(2));
            return reply;
        }
        let output = match target_type {
            0 | 1 | 30 => XpcValue::Data(numeric_id.to_le_bytes().to_vec()),
            6 => XpcValue::Data(uuid.to_vec()),
            4 | 5 | 7 | 8 | 31 => {
                let mut bytes = name.as_bytes().to_vec();
                bytes.push(0);
                XpcValue::Data(bytes)
            }
            _ => {
                reply.insert("error", XpcValue::Int64(22)); // EINVAL
                return reply;
            }
        };
        reply.insert("error", XpcValue::Int64(0));
        reply.insert("identifier", output);
        reply.insert("rectype", XpcValue::Int64(rec_type));
        reply
    }

    fn member_user(&self, decoded: &XpcValue) -> Option<&UserRecord> {
        let id_type = decoded.get("user_idtype").and_then(XpcValue::as_i64);
        let id = decode_member_id(decoded.get("user_id"), id_type);
        self.resolve_user_id(id)
    }

    fn member_group(&self, decoded: &XpcValue) -> Option<&GroupRecord> {
        let id_type = decoded.get("group_idtype").and_then(XpcValue::as_i64);
        let id = decode_member_id(decoded.get("group_id"), id_type);
        self.resolve_group_id(id)
    }

    fn resolve_user_id(&self, id: Option<MemberId>) -> Option<&UserRecord> {
        let id = id?;
        match id {
            MemberId::Numeric(value) => self.user_by_uid(value as i32),
            MemberId::Uuid(uuid) => self.user_by_uuid(&uuid),
            MemberId::Name(name) => self.user_by_name(&name).or_else(|| {
                name.parse::<i32>()
                    .ok()
                    .and_then(|uid| self.user_by_uid(uid))
            }),
        }
    }

    fn resolve_group_id(&self, id: Option<MemberId>) -> Option<&GroupRecord> {
        let id = id?;
        match id {
            MemberId::Numeric(value) => self.group_by_gid(value as i32),
            MemberId::Uuid(uuid) => self.group_by_uuid(&uuid),
            MemberId::Name(name) => self.group_by_name(&name).or_else(|| {
                name.parse::<i32>()
                    .ok()
                    .and_then(|gid| self.group_by_gid(gid))
            }),
        }
    }

    fn host_reply(&self, name: &str) -> XpcValue {
        let hosts = self.hosts_by_name(name);
        if hosts.is_empty() {
            return XpcValue::dictionary();
        }
        host_dictionary(&hosts)
    }
}

fn identifier_name(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

enum IdentifierRecord<'a> {
    User(&'a UserRecord),
    Group(&'a GroupRecord),
}

enum MemberId {
    Numeric(u64),
    Uuid([u8; 16]),
    Name(String),
}

fn decode_member_id(value: Option<&XpcValue>, id_type: Option<i64>) -> Option<MemberId> {
    let value = value?;
    let bytes: Vec<u8> = match value {
        XpcValue::Data(bytes) => bytes.clone(),
        XpcValue::String(s) => s.as_bytes().to_vec(),
        XpcValue::Uuid(uuid) => uuid.to_vec(),
        _ => return None,
    };
    if id_type == Some(1) && bytes.len() >= 4 {
        return Some(MemberId::Numeric(u64::from(u32::from_le_bytes(
            bytes[..4].try_into().ok()?,
        ))));
    }
    if id_type == Some(6) && bytes.len() >= 16 {
        return Some(MemberId::Uuid(bytes[..16].try_into().ok()?));
    }
    if matches!(id_type, Some(3 | 5 | 7)) {
        let trimmed = bytes.split(|b| *b == 0).next().unwrap_or(&bytes);
        if trimmed.is_empty() {
            return None;
        }
        return Some(MemberId::Name(
            String::from_utf8_lossy(trimmed).into_owned(),
        ));
    }
    if bytes.len() == 16 {
        return Some(MemberId::Uuid(bytes.try_into().ok()?));
    }
    let trimmed = bytes.split(|b| *b == 0).next().unwrap_or(&bytes);
    if trimmed.is_empty() {
        return None;
    }
    let name = String::from_utf8_lossy(trimmed).into_owned();
    if name.bytes().all(|b| b.is_ascii_digit())
        && name.len() <= 10
        && let Ok(value) = name.parse::<u64>()
    {
        return Some(MemberId::Numeric(value));
    }
    Some(MemberId::Name(name))
}

/// Builds a host reply dictionary from matching hosts records. Supports both
/// the modern libinfo (`name`/`aliases`/`addresses`) and BSD hostent-style
/// (`h_name`/`h_aliases`/`h_addrtype`/`h_length`/`h_addr_list`) keys.
fn host_dictionary(hosts: &[&HostRecord]) -> XpcValue {
    let primary = hosts
        .iter()
        .find(|h| h.name == "localhost")
        .copied()
        .unwrap_or(hosts[0]);
    let mut aliases: Vec<String> = Vec::new();
    let mut addresses: Vec<String> = Vec::new();
    for host in hosts {
        if host.name == primary.name {
            for alias in &host.aliases {
                if !aliases.contains(alias) {
                    aliases.push(alias.clone());
                }
            }
        }
        if !addresses.contains(&host.address) {
            addresses.push(host.address.clone());
        }
    }
    let is_ipv6 = primary.address.contains(':');
    let addr_type = if is_ipv6 { 30 } else { 2 };
    let mut reply = XpcValue::dictionary();
    reply.insert("name", XpcValue::String(primary.name.clone()));
    reply.insert("h_name", XpcValue::String(primary.name.clone()));
    reply.insert(
        "aliases",
        XpcValue::Array(
            aliases
                .iter()
                .map(|alias| XpcValue::String(alias.clone()))
                .collect(),
        ),
    );
    reply.insert(
        "h_aliases",
        XpcValue::Array(aliases.into_iter().map(XpcValue::String).collect()),
    );
    reply.insert(
        "addresses",
        XpcValue::Array(
            addresses
                .iter()
                .map(|address| XpcValue::String(address.clone()))
                .collect(),
        ),
    );
    if let Some(first) = addresses.first() {
        reply.insert("address", XpcValue::String(first.clone()));
    }
    reply.insert("h_addrtype", XpcValue::Int64(addr_type));
    reply.insert("h_length", XpcValue::Int64(if is_ipv6 { 16 } else { 4 }));
    reply.insert(
        "h_addr_list",
        XpcValue::Array(
            addresses
                .into_iter()
                .map(|address| XpcValue::Data(address.into_bytes()))
                .collect(),
        ),
    );
    reply
}

fn passwd_dictionary(user: &UserRecord) -> XpcValue {
    let mut reply = XpcValue::dictionary();
    reply.insert("pw_name", XpcValue::String(user.name.clone()));
    reply.insert("pw_passwd", XpcValue::String(user.password.clone()));
    reply.insert("pw_uid", XpcValue::Int64(i64::from(user.uid)));
    reply.insert("pw_gid", XpcValue::Int64(i64::from(user.gid)));
    reply.insert("pw_change", XpcValue::Int64(0));
    reply.insert("pw_expire", XpcValue::Int64(0));
    reply.insert("pw_class", XpcValue::String(String::new()));
    reply.insert("pw_gecos", XpcValue::String(user.gecos.clone()));
    reply.insert("pw_dir", XpcValue::String(user.dir.clone()));
    reply.insert("pw_shell", XpcValue::String(user.shell.clone()));
    reply
}

fn group_dictionary(group: &GroupRecord) -> XpcValue {
    let mut reply = XpcValue::dictionary();
    reply.insert("gr_name", XpcValue::String(group.name.clone()));
    reply.insert("gr_passwd", XpcValue::String(group.password.clone()));
    reply.insert("gr_gid", XpcValue::Int64(i64::from(group.gid)));
    reply.insert(
        "gr_mem",
        XpcValue::Array(
            group
                .members
                .iter()
                .map(|member| XpcValue::String(member.clone()))
                .collect(),
        ),
    );
    reply
}

fn supported_attributes(record_type: &str) -> Vec<&'static str> {
    if record_type.contains("Groups") {
        vec![
            "dsAttrTypeStandard:RecordName",
            "dsAttrTypeStandard:RecordType",
            "dsAttrTypeStandard:PrimaryGroupID",
            "dsAttrTypeStandard:GroupMembership",
            "dsAttrTypeStandard:GeneratedUID",
        ]
    } else {
        vec![
            "dsAttrTypeStandard:RecordName",
            "dsAttrTypeStandard:RecordType",
            "dsAttrTypeStandard:RealName",
            "dsAttrTypeStandard:UniqueID",
            "dsAttrTypeStandard:PrimaryGroupID",
            "dsAttrTypeStandard:NFSHomeDirectory",
            "dsAttrTypeStandard:UserShell",
            "dsAttrTypeStandard:GeneratedUID",
        ]
    }
}

fn string_array(values: &[String]) -> PlistValue {
    PlistValue::Array(
        values
            .iter()
            .map(|value| PlistValue::String(value.clone()))
            .collect(),
    )
}

fn canonical_record_type(_requested: &str, suffix: &str) -> String {
    format!("dsRecTypeStandard:{suffix}")
}

fn query_matches(query: &ApiQuery, name: &str) -> bool {
    let _ = (&query.attribute, query.match_type);
    if query.query_values.is_empty() {
        return true;
    }
    let wildcard = query
        .query_values
        .iter()
        .any(|value| value.starts_with("dsRecords"));
    if wildcard {
        return true;
    }
    query.query_values.iter().any(|value| {
        if value == "*" {
            return true;
        }
        value.eq_ignore_ascii_case(name)
            || name
                .to_ascii_lowercase()
                .contains(&value.to_ascii_lowercase())
    })
}

fn query_response_dict(query_id: &[u8], attrs: Option<PlistDictionary>) -> PlistDictionary {
    let mut reply = PlistDictionary::new();
    reply.insert(
        "funcname".to_string(),
        PlistValue::String("ODQueryResponse".to_string()),
    );
    reply.insert("query".to_string(), PlistValue::Data(query_id.to_vec()));
    if let Some(attrs) = attrs {
        reply.insert("result".to_string(), PlistValue::Dictionary(attrs));
    }
    reply.insert("error".to_string(), PlistValue::Integer(0));
    reply
}

fn encode_api_reply_message(
    outer: &XpcValue,
    complete: bool,
    reply: &PlistDictionary,
) -> Option<Vec<u8>> {
    let encoded = plist::to_binary(&PlistValue::Dictionary(reply.clone()));
    let mut response = XpcValue::dictionary();
    response.insert(
        "node",
        outer
            .get("node")
            .cloned()
            .unwrap_or(XpcValue::Uuid([0u8; 16])),
    );
    response.insert(
        "session",
        outer
            .get("session")
            .cloned()
            .unwrap_or(XpcValue::Uuid([0u8; 16])),
    );
    response.insert(
        "client_id",
        outer
            .get("client_id")
            .cloned()
            .unwrap_or(XpcValue::Uint64(1)),
    );
    response.insert("reqtype", XpcValue::Uint64(1));
    response.insert("complete", XpcValue::Bool(complete));
    response.insert("data", XpcValue::Data(encoded));
    let (body, ports) = xpc_wire::encode_message_body(&response).ok()?;
    if !ports.is_empty() {
        return None;
    }
    let mut message = vec![0u8; 24 + body.len()];
    message[0..4].copy_from_slice(&0x13u32.to_le_bytes());
    message[4..8].copy_from_slice(&((24 + body.len()) as u32).to_le_bytes());
    message[20..24].copy_from_slice(&0x4000_0000u32.to_le_bytes());
    message[24..].copy_from_slice(&body);
    Some(message)
}

/// Encodes `value` as an XPC Mach reply message.
pub fn reply_dictionary(value: XpcValue) -> Vec<u8> {
    xpc_wire::build_reply_message(&value).unwrap_or_default()
}
