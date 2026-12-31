//! Synthetic Mach port namespace, right bookkeeping and message queues.
//!
//! The sandbox runs one guest task in one address space, but Darwin userland
//! (libSystem, libdispatch, libxpc, ...) still builds Mach messages and moves
//! port rights around. This module models the task-local name namespace:
//!
//! * every name maps to a shared port object plus the rights held under that
//!   name (`send`, `send_once`, `receive`, dead-name, port-set);
//! * port objects carry a small receive queue used by the `mach_msg*` traps;
//! * well-known self ports (host/task/thread) are pinned kernel objects;
//! * reply/special-reply ports, vouchers, timers and constructed ports are
//!   ordinary synthetic objects so the full `mach_port_*` trap family can
//!   validate them.
//!
//! This is intentionally a minimal in-process model: blocks on send/receive
//! never wait (they report timeout/no-buffer/interrupted status immediately
//! in this single-threaded kernel), there is one task namespace, and
//! receive on an empty queue never blocks (the kernel layer reports a timeout
//! instead).
//!
//! # Cross-process transport
//!
//! The port table remains fully usable on its own (the historical
//! single-process model, with every object gid equal to `0`). When the runtime
//! installs a [`crate::mach_bridge::MachBridge`], [`PortTable::set_node_id`]
//! gives every object a global id `(node_id << 32) | object_id`; the kernel
//! then routes sends to foreign gids through the bridge, materializes
//! transferred rights and rewrites header/descriptor names on delivery.
//! Dead-name notifications, port sets and the receive queues keep their local
//! semantics. Out-of-line memory descriptors (OOL memory/OOL ports) are not
//! copied across workers.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::abi::*;
use crate::mach_bridge::{MessageMetadata, OolPortRef};

mod fork_snapshot;

/// Synthetic name of the host port (`host_self_trap`, -29).
pub const HOST_SELF_PORT: u32 = 0x0103;
/// Synthetic name of the task port (`task_self_trap`, -28).
pub const TASK_SELF_PORT: u32 = 0x0203;
/// Synthetic name of the current thread port (`thread_self_trap`, -27).
pub const THREAD_SELF_PORT: u32 = 0x0303;

/// First dynamic name handed out by `allocate_*`.
///
/// XNU port names come from `MACH_PORT_MAKE(index, generation)`: the low two
/// bits carry the `IE_BITS_ROLL_MASK` generation bits and are always `0b11`.
/// Userland relies on this (libsystem_platform's `os_unfair_lock` stores the
/// `__TSD_MACH_THREAD_SELF` token in the lock word and checks `(word | 1) ==
/// token`; an even thread-port name trips `os_unfair_lock_assert_owner`).
const FIRST_DYNAMIC_PORT: u32 = 0x1003;
/// Keep the XNU low-bit generation invariant (`name & 3 == 3`) for every
/// synthetic dynamic port name.
const DYNAMIC_PORT_STEP: u32 = 4;

/// First synthetic IOKit object port name (`io_object_t` / `io_connect_t`).
pub const IOKIT_PORT_BASE: u32 = 0x4100_0000;
/// Synthetic gid node marker for IOKit objects shared by every worker.
pub const IOKIT_GID_NODE: u32 = 0x494f_4b49;

/// Default message queue limit (`MACH_PORT_QLIMIT_DEFAULT`).
const DEFAULT_QLIMIT: u32 = 5;

/// Global port id layout: upper 32 bits are the owning worker node id, lower
/// 32 bits the object id within that worker.
pub const fn make_gid(node_id: u64, object_id: u64) -> u64 {
    ((node_id & 0xffff_ffff) << 32) | (object_id & 0xffff_ffff)
}

/// Owning worker node encoded in a global port id.
pub const fn gid_node(gid: u64) -> u32 {
    (gid >> 32) as u32
}

/// Stable cross-worker gid for a synthetic IOKit object port.
pub const fn iokit_gid(port: u32) -> u64 {
    ((IOKIT_GID_NODE as u64) << 32) | (port as u64)
}

/// Raw IOKit object port encoded in a global gid, if it is one.
pub fn iokit_port_from_gid(gid: u64) -> Option<u32> {
    let port = gid as u32;
    (gid_node(gid) == IOKIT_GID_NODE && port >= IOKIT_PORT_BASE).then_some(port)
}

/// Kind of kernel object backing a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortKind {
    /// Plain user-created port / memory / semaphore style object.
    Generic,
    Host,
    Task,
    Thread,
    Voucher,
    /// Shared-memory object returned by `mach_make_memory_entry_64`.
    MemoryEntry,
    /// `mach_reply_port` (receive right only).
    ReplyPort,
    /// `thread_get_special_reply_port` (receive + send right).
    SpecialReplyPort,
    Clock,
    Semaphore,
    Timer,
    PortSet,
    /// Synthetic IOKit service/iterator/connection/notifier object whose
    /// lifetime and state live in the shared IOKit registry.
    IoKitService,
}

impl PortKind {
    /// Kernel service ports that have kernel-side MIG handlers.
    pub fn is_kernel_service(self) -> bool {
        matches!(
            self,
            PortKind::Host
                | PortKind::Task
                | PortKind::Thread
                | PortKind::Voucher
                | PortKind::Clock
                | PortKind::Semaphore
                | PortKind::Timer
                | PortKind::IoKitService
        )
    }
}

/// One message queued on a port object: raw bytes plus sender metadata.
#[derive(Debug, Clone)]
pub struct QueuedMessage {
    pub bytes: Vec<u8>,
    pub metadata: MessageMetadata,
}

impl QueuedMessage {
    pub fn new(bytes: Vec<u8>, metadata: MessageMetadata) -> Self {
        Self { bytes, metadata }
    }

    pub fn default_metadata(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            metadata: MessageMetadata::default(),
        }
    }
}

#[derive(Debug, Clone)]
struct PortObject {
    kind: PortKind,
    messages: VecDeque<QueuedMessage>,
    qlimit: u32,
    seqno: u32,
    dead: bool,
    guarded: bool,
    strict_guard: bool,
    guard: u64,
    context: u64,
    /// Registered `MACH_NOTIFY_PORT_DESTROYED` request: `(notify name, notify object id)`.
    pd_notify: Option<(u32, u64)>,
    /// Registered `MACH_NOTIFY_NO_SENDERS` request: `(notify name, notify object id)`.
    ns_notify: Option<(u32, u64)>,
    /// Highest send-right make count observed by the port.
    mscount: u32,
    /// Member port object ids for a port set.
    members: BTreeSet<u64>,
    /// Globally unique port id when the cross-process Mach bridge is active
    /// (`0` in the single-process/local model).
    gid: u64,
    /// Node (host worker) that currently owns this port object's receive right.
    owner_node: u32,
}

impl PortObject {
    fn new(kind: PortKind, qlimit: u32) -> Self {
        Self {
            kind,
            messages: VecDeque::new(),
            qlimit,
            seqno: 0,
            dead: false,
            guarded: false,
            strict_guard: false,
            guard: 0,
            context: 0,
            pd_notify: None,
            ns_notify: None,
            mscount: 0,
            members: BTreeSet::new(),
            gid: 0,
            owner_node: 0,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct PortName {
    /// Object id, or 0 for a dead name.
    object: u64,
    send: u32,
    send_once: u32,
    receive: bool,
    port_set: bool,
    dead_name: u32,
    pinned: bool,
    /// True for a receive right registered through bootstrap check-in.
    /// Explicit receive-right release from the holder keeps this port alive
    /// until the object dies (process exit / unregister), so transient libxpc
    /// check-in probes cannot unregister a self-provided provider.
    service_pinned: bool,
    /// Registered dead-name notification: `(notify port name, notify object id)`.
    dn_notify: Option<(u32, u64)>,
}

impl PortName {
    fn is_empty(&self) -> bool {
        self.send == 0
            && self.send_once == 0
            && !self.receive
            && !self.port_set
            && self.dead_name == 0
            && self.dn_notify.is_none()
    }

    fn type_bits(&self) -> u32 {
        let mut bits = 0;
        if self.send > 0 {
            bits |= MACH_PORT_TYPE_SEND;
        }
        if self.send_once > 0 {
            bits |= MACH_PORT_TYPE_SEND_ONCE;
        }
        if self.receive {
            bits |= MACH_PORT_TYPE_RECEIVE;
        }
        if self.port_set {
            bits |= MACH_PORT_TYPE_PORT_SET;
        }
        if self.dead_name > 0 {
            bits |= MACH_PORT_TYPE_DEAD_NAME;
        }
        if self.dn_notify.is_some() {
            bits |= MACH_PORT_TYPE_DNREQUEST;
        }
        bits
    }
}

/// One message returned by `dequeue_object`.
#[derive(Debug, Clone)]
pub struct DequeuedMessage {
    pub bytes: Vec<u8>,
    pub seqno: u32,
    pub object_id: u64,
    pub metadata: MessageMetadata,
}

/// The synthetic port namespace of the process.
#[derive(Debug, Clone)]
pub struct PortTable {
    next_name: u32,
    next_object: u64,
    entries: BTreeMap<u32, PortName>,
    objects: BTreeMap<u64, PortObject>,
    /// Cross-process identity: `node_id == 0` keeps the local-only model
    /// (all object gids stay 0). With a node id every object gets a global id
    /// of the form `(node_id << 32) | object_id`.
    node_id: u64,
    gid_index: BTreeMap<u64, u64>,
    pending_dead_gids: Vec<u64>,
}

impl Default for PortTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PortTable {
    pub fn new() -> Self {
        let mut table = Self {
            next_name: FIRST_DYNAMIC_PORT,
            next_object: 1,
            entries: BTreeMap::new(),
            objects: BTreeMap::new(),
            node_id: 0,
            gid_index: BTreeMap::new(),
            pending_dead_gids: Vec::new(),
        };
        let host = table.new_object(PortKind::Host, DEFAULT_QLIMIT);
        let task = table.new_object(PortKind::Task, DEFAULT_QLIMIT);
        let thread = table.new_object(PortKind::Thread, DEFAULT_QLIMIT);
        table.entries.insert(
            HOST_SELF_PORT,
            PortName {
                object: host,
                send: 1,
                pinned: true,
                ..PortName::default()
            },
        );
        table.entries.insert(
            TASK_SELF_PORT,
            PortName {
                object: task,
                send: 1,
                pinned: true,
                ..PortName::default()
            },
        );
        table.entries.insert(
            THREAD_SELF_PORT,
            PortName {
                object: thread,
                send: 1,
                pinned: true,
                ..PortName::default()
            },
        );
        table
    }

    fn new_object(&mut self, kind: PortKind, qlimit: u32) -> u64 {
        let id = self.next_object;
        self.next_object = self.next_object.saturating_add(1).max(1);
        let mut object = PortObject::new(kind, qlimit);
        if self.node_id != 0 {
            let gid = make_gid(self.node_id, id);
            object.gid = gid;
            object.owner_node = self.node_id as u32;
            self.gid_index.insert(gid, id);
        }
        self.objects.insert(id, object);
        id
    }

    fn new_remote_object(&mut self, kind: PortKind, qlimit: u32, gid: u64) -> u64 {
        if let Some(existing) = self.gid_index.get(&gid) {
            return *existing;
        }
        let id = self.next_object;
        self.next_object = self.next_object.saturating_add(1).max(1);
        let mut object = PortObject::new(kind, qlimit);
        object.gid = gid;
        object.owner_node = gid_node(gid);
        self.gid_index.insert(gid, id);
        self.objects.insert(id, object);
        id
    }

    /// Installs the cross-process node identity. Existing objects that were
    /// created before the bridge was attached receive gids as well.
    pub fn set_node_id(&mut self, node_id: u64) {
        self.node_id = node_id;
        if node_id == 0 {
            return;
        }
        let ids: Vec<u64> = self.objects.keys().copied().collect();
        for id in ids {
            let gid = make_gid(node_id, id);
            if let Some(object) = self.objects.get_mut(&id)
                && object.gid == 0
            {
                object.gid = gid;
                object.owner_node = node_id as u32;
                self.gid_index.insert(gid, id);
            }
        }
    }

    pub fn node_id(&self) -> u64 {
        self.node_id
    }

    fn alloc_name(&mut self) -> u32 {
        loop {
            if self.next_name >= IOKIT_PORT_BASE {
                self.next_name = FIRST_DYNAMIC_PORT;
            }
            let name = self.next_name;
            self.next_name = self.next_name.wrapping_add(DYNAMIC_PORT_STEP);
            if self.next_name < FIRST_DYNAMIC_PORT || self.next_name >= IOKIT_PORT_BASE {
                self.next_name = FIRST_DYNAMIC_PORT;
            }
            if name == MACH_PORT_NULL
                || name == MACH_PORT_DEAD
                || is_well_known(name)
                || self.entries.contains_key(&name)
            {
                continue;
            }
            return name;
        }
    }

    fn allocate_entry(&mut self, make_entry: impl FnOnce(u64) -> PortName, kind: PortKind) -> u32 {
        let name = self.alloc_name_for_kind(kind);
        let object = self.new_object(kind, DEFAULT_QLIMIT);
        let entry = make_entry(object);
        self.entries.insert(name, entry);
        name
    }

    /// Allocates a fresh name with a receive right on a plain port.
    pub fn allocate(&mut self) -> u32 {
        self.allocate_receive(PortKind::Generic)
    }

    /// Thread port names are published as `__TSD_MACH_THREAD_SELF` and used
    /// by libsystem_platform as the owner token for `os_unfair_lock` (it
    /// expects the port-name low bits to be `3`, as in XNU).  Skip names that
    /// do not have those low bits so unfair-lock ownership assertions hold.
    fn alloc_name_for_kind(&mut self, kind: PortKind) -> u32 {
        loop {
            let name = self.alloc_name();
            if kind != PortKind::Thread || (name & 3) == 3 {
                return name;
            }
        }
    }

    /// Allocates a receive right of the given kind.
    pub fn allocate_receive(&mut self, kind: PortKind) -> u32 {
        self.allocate_entry(
            |object| PortName {
                object,
                receive: true,
                ..PortName::default()
            },
            kind,
        )
    }

    /// Allocates a send right of the given kind.
    pub fn allocate_send_right(&mut self, kind: PortKind) -> u32 {
        self.allocate_entry(
            |object| PortName {
                object,
                send: 1,
                ..PortName::default()
            },
            kind,
        )
    }

    /// Allocates a combined receive+send right (used by special reply ports).
    pub fn allocate_send_receive(&mut self, kind: PortKind) -> u32 {
        self.allocate_entry(
            |object| PortName {
                object,
                send: 1,
                receive: true,
                ..PortName::default()
            },
            kind,
        )
    }

    /// Allocates a voucher send right (`host_create_mach_voucher`).
    pub fn allocate_voucher(&mut self) -> u32 {
        self.allocate_send_right(PortKind::Voucher)
    }

    /// Allocates a port set name.
    pub fn allocate_port_set(&mut self) -> u32 {
        self.allocate_entry(
            |object| PortName {
                object,
                port_set: true,
                ..PortName::default()
            },
            PortKind::PortSet,
        )
    }

    /// Allocates a dead-name entry.
    pub fn allocate_dead_name(&mut self) -> u32 {
        let name = self.alloc_name();
        self.entries.insert(
            name,
            PortName {
                object: 0,
                dead_name: 1,
                ..PortName::default()
            },
        );
        name
    }

    /// `mach_port_allocate`: right must be RECEIVE, PORT_SET or DEAD_NAME.
    pub fn allocate_with_right(&mut self, right: u32) -> Result<u32, u64> {
        match right {
            MACH_PORT_RIGHT_RECEIVE => Ok(self.allocate_receive(PortKind::Generic)),
            MACH_PORT_RIGHT_PORT_SET => Ok(self.allocate_port_set()),
            MACH_PORT_RIGHT_DEAD_NAME => Ok(self.allocate_dead_name()),
            _ => Err(KERN_INVALID_VALUE),
        }
    }

    /// Allocates `mach_port_construct` with a parsed options flag word and
    /// guard context. Returns the new name.
    pub fn construct_port(&mut self, flags: u32, qlimit: u32, context: u64) -> u32 {
        let kind = match flags & 0x1dc00 {
            MPO_REPLY_PORT => PortKind::ReplyPort,
            MPO_PROVISIONAL_REPLY_PORT => PortKind::SpecialReplyPort,
            _ => PortKind::Generic,
        };
        let limit = if flags & MPO_QLIMIT != 0 {
            qlimit.clamp(0, MACH_PORT_QLIMIT_MAX)
        } else {
            DEFAULT_QLIMIT
        };
        let send = if flags & MPO_INSERT_SEND_RIGHT != 0 {
            1
        } else {
            0
        };
        let bound = (flags & MPO_CONTEXT_AS_GUARD != 0).then_some(context);
        let name = self.alloc_name();
        let object = self.new_object(kind, limit);
        if let Some(obj) = self.objects.get_mut(&object) {
            // XNU stores the context/guard word in ip_context; a guarded port
            // reads back its guard via mach_port_get_context unless it is a
            // strictly guarded port (which reports zero context).
            obj.context = context;
            if let Some(guard) = bound {
                obj.guarded = true;
                obj.guard = guard;
                obj.strict_guard = flags & MPO_STRICT != 0;
            }
        }
        self.entries.insert(
            name,
            PortName {
                object,
                send,
                receive: true,
                ..PortName::default()
            },
        );
        name
    }

    /// True for the well-known self ports and every dynamic name currently
    /// held by the guest with at least one right.
    pub fn is_valid(&self, name: u32) -> bool {
        if is_well_known(name) {
            return true;
        }
        self.entries
            .get(&name)
            .is_some_and(|entry| !entry.is_empty())
    }

    /// Number of live dynamic names (diagnostics/tests).
    pub fn dynamic_count(&self) -> usize {
        self.entries
            .keys()
            .filter(|name| !is_well_known(**name))
            .count()
    }

    /// Total user references across every port name in the table (one unit
    /// per send, send-once, receive, port-set or dead-name right). Used by
    /// lifecycle/leak tests.
    pub fn total_rights(&self) -> u64 {
        self.entries
            .values()
            .map(|entry| {
                u64::from(entry.send)
                    + u64::from(entry.send_once)
                    + u64::from(entry.receive)
                    + u64::from(entry.port_set)
                    + u64::from(entry.dead_name)
            })
            .sum()
    }

    /// Number of entries in the name table, including the pinned wells.
    pub fn name_count(&self) -> usize {
        self.entries.len()
    }

    /// Number of live port objects (dead objects are pruned).
    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    /// True if the name denotes a voucher send right.
    pub fn is_voucher(&self, name: u32) -> bool {
        self.entries
            .get(&name)
            .and_then(|entry| self.objects.get(&entry.object))
            .is_some_and(|object| object.kind == PortKind::Voucher && !object.dead)
    }

    /// Kind of the kernel object behind a name.
    pub fn kind(&self, name: u32) -> Option<PortKind> {
        let entry = self.entries.get(&name)?;
        if entry.object == 0 {
            return None;
        }
        self.objects.get(&entry.object).map(|object| object.kind)
    }

    /// True for host/task/thread/voucher/time service ports.
    pub fn is_kernel_service(&self, name: u32) -> bool {
        self.kind(name).is_some_and(PortKind::is_kernel_service)
    }

    /// Reads the receive queue limit of the object behind `name`.
    pub fn qlimit(&self, name: u32) -> Option<u32> {
        let entry = self.entries.get(&name)?;
        if !entry.receive || entry.is_empty() {
            return None;
        }
        let object = self.objects.get(&entry.object)?;
        (!object.dead).then_some(object.qlimit)
    }

    /// Updates the receive queue limit of the object behind `name`.
    pub fn set_qlimit(&mut self, name: u32, qlimit: u32) -> bool {
        let Some(entry) = self.entries.get(&name) else {
            return false;
        };
        let Some(object) = self.objects.get_mut(&entry.object) else {
            return false;
        };
        object.qlimit = qlimit.clamp(0, MACH_PORT_QLIMIT_MAX);
        true
    }

    /// `_kernelrpc_mach_port_guard_trap`: guard a receive right with `guard`.
    pub fn guard_port(&mut self, name: u32, guard: u64, strict: bool) -> u64 {
        let Some(entry) = self.entries.get(&name).cloned() else {
            return KERN_INVALID_NAME;
        };
        if !entry.receive {
            return KERN_INVALID_RIGHT;
        }
        let Some(object) = self.objects.get_mut(&entry.object) else {
            return KERN_INVALID_NAME;
        };
        if object.guarded && object.guard == guard {
            object.strict_guard |= strict;
            return KERN_SUCCESS;
        }
        object.guarded = true;
        object.strict_guard = strict;
        object.guard = guard;
        // XNU's guarded-port context is the guard word clients read back
        // through mach_port_get_context.
        object.context = guard;
        KERN_SUCCESS
    }

    /// `_kernelrpc_mach_port_unguard_trap`: remove a matching port guard.
    pub fn unguard_port(&mut self, name: u32, guard: u64) -> u64 {
        let Some(entry) = self.entries.get(&name).cloned() else {
            return KERN_INVALID_NAME;
        };
        if !entry.receive {
            return KERN_INVALID_RIGHT;
        }
        let Some(object) = self.objects.get_mut(&entry.object) else {
            return KERN_INVALID_NAME;
        };
        if !object.guarded || object.guard != guard {
            return KERN_INVALID_ARGUMENT;
        }
        object.guarded = false;
        object.strict_guard = false;
        object.guard = 0;
        object.context = 0;
        KERN_SUCCESS
    }

    /// Stores an opaque context word on the object behind `name` (used for
    /// clock-service ids and similar per-port metadata).
    pub fn set_object_context(&mut self, name: u32, context: u64) -> bool {
        let Some(entry) = self.entries.get(&name) else {
            return false;
        };
        let Some(object) = self.objects.get_mut(&entry.object) else {
            return false;
        };
        object.context = context;
        true
    }

    /// `mach_port_get_context`: returns a receive right's context word.
    /// Follows XNU's error contract: null/dead names and non-receive rights
    /// are `KERN_INVALID_RIGHT`, while names not present in the space are
    /// `KERN_INVALID_NAME`.
    pub fn receive_context(&self, name: u32) -> Result<u64, u64> {
        if name == MACH_PORT_NULL || name == MACH_PORT_DEAD {
            return Err(KERN_INVALID_RIGHT);
        }
        let Some(entry) = self.entries.get(&name) else {
            return Err(KERN_INVALID_NAME);
        };
        if entry.dead_name > 0 || !entry.receive || entry.object == 0 {
            return Err(KERN_INVALID_RIGHT);
        }
        let Some(object) = self.objects.get(&entry.object) else {
            return Err(KERN_INVALID_NAME);
        };
        if object.dead {
            return Err(KERN_INVALID_NAME);
        }
        Ok(if object.strict_guard { 0 } else { object.context })
    }

    /// `mach_port_set_context`: updates a receive right's context word.
    pub fn set_receive_context(&mut self, name: u32, context: u64) -> Result<(), u64> {
        if name == MACH_PORT_NULL || name == MACH_PORT_DEAD {
            return Err(KERN_INVALID_RIGHT);
        }
        let Some(entry) = self.entries.get(&name) else {
            return Err(KERN_INVALID_NAME);
        };
        if entry.dead_name > 0 || !entry.receive || entry.object == 0 {
            return Err(KERN_INVALID_RIGHT);
        }
        let Some(object) = self.objects.get_mut(&entry.object) else {
            return Err(KERN_INVALID_NAME);
        };
        if object.dead {
            return Err(KERN_INVALID_NAME);
        }
        if object.strict_guard {
            return Err(KERN_INVALID_ARGUMENT);
        }
        object.context = context;
        Ok(())
    }

    /// Reads the context word stored on the object behind `name`.
    pub fn object_context(&self, name: u32) -> Option<u64> {
        let entry = self.entries.get(&name)?;
        self.objects.get(&entry.object).map(|object| object.context)
    }

    /// Reads the context word stored on an object id.
    pub fn object_context_by_id(&self, object_id: u64) -> Option<u64> {
        self.objects.get(&object_id).map(|object| object.context)
    }

    /// Local receive-right name for an object id (the member port name when
    /// receiving through a port set).
    pub fn receive_name_for_object(&self, object_id: u64) -> Option<u32> {
        self.entries
            .iter()
            .find(|(_, entry)| entry.object == object_id && entry.receive && !entry.pinned)
            .map(|(name, _)| *name)
            .or_else(|| {
                self.entries
                    .iter()
                    .find(|(_, entry)| entry.object == object_id && entry.receive)
                    .map(|(name, _)| *name)
            })
    }

    /// True if this name is a pinned self port.
    pub fn is_well_known(&self, name: u32) -> bool {
        is_well_known(name)
    }

    /// Local port object id behind a name (0/None for dead or unknown names).
    pub fn object_id_for_name(&self, name: u32) -> Option<u64> {
        self.entries
            .get(&name)
            .map(|entry| entry.object)
            .filter(|object| *object != 0)
    }

    pub fn has_receive(&self, name: u32) -> bool {
        self.entries.get(&name).is_some_and(|entry| entry.receive)
    }

    /// Marks the receive right under `name` as a pinned bootstrap-service
    /// port. Such ports ignore the holder's explicit receive-right release
    /// (`mach_port_mod_refs(..., RECEIVE, -1)`, `deallocate`, `destruct`)
    /// until the object is destroyed by process death or unregister.
    pub fn pin_service_receive(&mut self, name: u32) -> bool {
        let Some(entry) = self.entries.get_mut(&name) else {
            return false;
        };
        if !entry.receive || entry.object == 0 || entry.dead_name > 0 {
            return false;
        }
        let object = entry.object;
        if !self.objects.get(&object).is_some_and(|object| !object.dead) {
            return false;
        }
        entry.service_pinned = true;
        true
    }

    /// `mach_port_set_seqno(task, name, seqno)`: updates the sequence number
    /// of the port object behind `name`.
    pub fn set_seqno(&mut self, name: u32, seqno: u32) -> bool {
        let Some(object_id) = self.entries.get(&name).map(|entry| entry.object) else {
            return false;
        };
        let Some(object) = self.objects.get_mut(&object_id) else {
            return false;
        };
        object.seqno = seqno;
        true
    }

    pub fn has_send(&self, name: u32) -> bool {
        self.entries.get(&name).is_some_and(|entry| entry.send > 0)
    }

    pub fn has_send_once(&self, name: u32) -> bool {
        self.entries
            .get(&name)
            .is_some_and(|entry| entry.send_once > 0)
    }

    /// `mach_port_extract_right`: takes or derives a right named by `name` for
    /// transfer out of this space, returning the newly materialized local name
    /// and the `mach_msg_type_name_t` reported to the caller.
    ///
    /// Like XNU's `ipc_object_copyin` + `ipc_object_copyin_type`, this checks
    /// the source right required by `msgt_name`, consumes one user ref for
    /// `MOVE_*` dispositions (the `MAKE_*`/`COPY_*` forms leave the source
    /// intact), and reports the received-port disposition (`MOVE_RECEIVE`,
    /// `MOVE_SEND` or `MOVE_SEND_ONCE`).
    pub fn extract_right(&mut self, name: u32, msgt_name: u32) -> Result<(u32, u32), u64> {
        if !(MACH_MSG_TYPE_MOVE_RECEIVE..=MACH_MSG_TYPE_MAKE_SEND_ONCE).contains(&msgt_name) {
            return Err(KERN_INVALID_VALUE);
        }
        if name == MACH_PORT_NULL || name == MACH_PORT_DEAD {
            return Err(KERN_INVALID_RIGHT);
        }
        let Some(entry) = self.entries.get(&name).cloned() else {
            return Err(KERN_INVALID_NAME);
        };
        if entry.dead_name > 0 || entry.object == 0 {
            return Err(KERN_INVALID_RIGHT);
        }
        let Some(object) = self.objects.get(&entry.object) else {
            return Err(KERN_INVALID_RIGHT);
        };
        if object.dead {
            return Err(KERN_INVALID_RIGHT);
        }
        enum Consume {
            None,
            Send,
            SendOnce,
            Receive,
        }
        let (receive, send, send_once, consume) = match msgt_name {
            MACH_MSG_TYPE_MOVE_RECEIVE => {
                if !entry.receive {
                    return Err(KERN_INVALID_RIGHT);
                }
                (true, 0, 0, Consume::Receive)
            }
            MACH_MSG_TYPE_MOVE_SEND => {
                if entry.send == 0 {
                    return Err(KERN_INVALID_RIGHT);
                }
                (false, 1, 0, Consume::Send)
            }
            MACH_MSG_TYPE_COPY_SEND => {
                if entry.send == 0 {
                    return Err(KERN_INVALID_RIGHT);
                }
                (false, 1, 0, Consume::None)
            }
            MACH_MSG_TYPE_MAKE_SEND => {
                if !entry.receive {
                    return Err(KERN_INVALID_RIGHT);
                }
                (false, 1, 0, Consume::None)
            }
            MACH_MSG_TYPE_MOVE_SEND_ONCE => {
                if entry.send_once == 0 {
                    return Err(KERN_INVALID_RIGHT);
                }
                (false, 0, 1, Consume::SendOnce)
            }
            MACH_MSG_TYPE_MAKE_SEND_ONCE => {
                if !entry.receive {
                    return Err(KERN_INVALID_RIGHT);
                }
                (false, 0, 1, Consume::None)
            }
            _ => return Err(KERN_INVALID_VALUE),
        };
        let new_name = self.alloc_name();
        self.entries.insert(
            new_name,
            PortName {
                object: entry.object,
                receive,
                send,
                send_once,
                service_pinned: receive && entry.service_pinned,
                ..PortName::default()
            },
        );
        match consume {
            Consume::None => {}
            Consume::Send => {
                if let Some(current) = self.entries.get_mut(&name) {
                    current.send = current.send.saturating_sub(1);
                }
            }
            Consume::SendOnce => {
                if let Some(current) = self.entries.get_mut(&name) {
                    current.send_once = current.send_once.saturating_sub(1);
                }
            }
            Consume::Receive => {
                if let Some(current) = self.entries.get_mut(&name) {
                    current.receive = false;
                    current.service_pinned = false;
                }
            }
        }
        if !matches!(consume, Consume::None)
            && self.entries.get(&name).is_some_and(PortName::is_empty)
        {
            self.entries.remove(&name);
        }
        let poly_type = match msgt_name {
            MACH_MSG_TYPE_MOVE_RECEIVE => MACH_MSG_TYPE_MOVE_RECEIVE,
            MACH_MSG_TYPE_MOVE_SEND_ONCE | MACH_MSG_TYPE_MAKE_SEND_ONCE => {
                MACH_MSG_TYPE_MOVE_SEND_ONCE
            }
            _ => MACH_MSG_TYPE_MOVE_SEND,
        };
        Ok((new_name, poly_type))
    }

    /// True when any name in this task's namespace holds a receive right for
    /// the object behind `name`. A send-only synthetic service port (for
    /// example the placeholder task bootstrap port) has no possible guest
    /// receiver, so a combined send/receive to it must not wait forever.
    pub fn object_has_receive_right(&self, name: u32) -> bool {
        let Some(entry) = self.entries.get(&name) else {
            return false;
        };
        if entry.object == 0 {
            return false;
        }
        let object = entry.object;
        self.entries
            .values()
            .any(|e| e.object == object && (e.receive || e.port_set))
    }

    /// True when `name` denotes a dead-name entry (a destroyed port name
    /// retained only to report MACH_PORT_DEAD to userspace).
    pub fn is_dead_name(&self, name: u32) -> bool {
        name == MACH_PORT_DEAD
            || self
                .entries
                .get(&name)
                .is_some_and(|entry| entry.object == 0 && entry.dead_name > 0)
    }

    /// Approximate port type bits for `_kernelrpc_mach_port_type_trap`.
    pub fn port_type(&self, name: u32) -> Result<u32, u64> {
        if name == MACH_PORT_NULL {
            return Ok(0);
        }
        if name == MACH_PORT_DEAD {
            return Ok(MACH_PORT_TYPE_DEAD_NAME);
        }
        let Some(entry) = self.entries.get(&name) else {
            return Err(KERN_INVALID_NAME);
        };
        if entry.is_empty() {
            return Err(KERN_INVALID_NAME);
        }
        Ok(entry.type_bits())
    }

    /// `mach_port_mod_refs`: adjust user references for one right.
    pub fn mod_refs(&mut self, name: u32, right: u32, delta: i32) -> u64 {
        if right >= MACH_PORT_RIGHT_NUMBER {
            return KERN_INVALID_RIGHT;
        }
        if name == MACH_PORT_NULL || name == MACH_PORT_DEAD {
            return if right == MACH_PORT_RIGHT_SEND || right == MACH_PORT_RIGHT_SEND_ONCE {
                KERN_SUCCESS
            } else {
                KERN_INVALID_NAME
            };
        }
        let Some(entry) = self.entries.get(&name).cloned() else {
            return KERN_INVALID_NAME;
        };
        if entry.pinned {
            // Pinned self ports cannot lose their last right.
            return KERN_SUCCESS;
        }
        if entry.service_pinned
            && right == MACH_PORT_RIGHT_RECEIVE
            && delta == -1
        {
            // A checked-in bootstrap service keeps its receive right across
            // the holder's explicit release; the registration is retired on
            // process death or unregister instead.
            return KERN_SUCCESS;
        }
        if entry.is_empty() {
            return KERN_INVALID_NAME;
        }
        let mut updated = entry.clone();
        match right {
            MACH_PORT_RIGHT_SEND => {
                if updated.send == 0 {
                    // Compatibility with userspace that adds the first send
                    // right to a port it already owns the receive right for.
                    if delta == 1 && updated.receive {
                        updated.send = 1;
                    } else {
                        return KERN_INVALID_RIGHT;
                    }
                } else {
                    let new = updated.send as i64 + delta as i64;
                    if !(0..=u32::MAX as i64).contains(&new) {
                        return if new < 0 {
                            KERN_INVALID_VALUE
                        } else {
                            KERN_UREFS_OVERFLOW
                        };
                    }
                    updated.send = new as u32;
                }
            }
            MACH_PORT_RIGHT_SEND_ONCE => {
                if updated.send_once == 0 {
                    return KERN_INVALID_RIGHT;
                }
                if delta == 0 {
                    // no-op
                } else if delta == -1 {
                    updated.send_once = 0;
                } else {
                    return KERN_INVALID_VALUE;
                }
            }
            MACH_PORT_RIGHT_RECEIVE => {
                if !updated.receive {
                    return KERN_INVALID_RIGHT;
                }
                if delta == 0 {
                    // no-op
                } else if delta == -1 {
                    updated.receive = false;
                } else {
                    return KERN_INVALID_VALUE;
                }
            }
            MACH_PORT_RIGHT_PORT_SET => {
                if !updated.port_set {
                    return KERN_INVALID_RIGHT;
                }
                if delta == 0 {
                    // no-op
                } else if delta == -1 {
                    updated.port_set = false;
                } else {
                    return KERN_INVALID_VALUE;
                }
            }
            MACH_PORT_RIGHT_DEAD_NAME => {
                if updated.dead_name == 0 {
                    return KERN_INVALID_RIGHT;
                }
                let new = updated.dead_name as i64 + delta as i64;
                if !(0..=u32::MAX as i64).contains(&new) {
                    return KERN_INVALID_VALUE;
                }
                updated.dead_name = new as u32;
            }
            _ => return KERN_INVALID_RIGHT,
        }
        let object_id = updated.object;
        let removed_receive = entry.receive && !updated.receive;
        if updated.is_empty() && !updated.pinned {
            self.entries.remove(&name);
        } else {
            self.entries.insert(name, updated);
        }
        if removed_receive && object_id != 0 {
            self.destroy_object(object_id);
        } else if object_id != 0 {
            self.maybe_deliver_no_senders(object_id);
        }
        KERN_SUCCESS
    }

    /// Releases one user reference, choosing the right type the way XNU does.
    pub fn deallocate(&mut self, name: u32) -> u64 {
        if name == MACH_PORT_NULL {
            return KERN_SUCCESS;
        }
        if name == MACH_PORT_DEAD {
            return KERN_INVALID_NAME;
        }
        let Some(entry) = self.entries.get(&name).cloned() else {
            return KERN_INVALID_NAME;
        };
        if entry.is_empty() {
            return KERN_INVALID_NAME;
        }
        if entry.pinned {
            return KERN_SUCCESS;
        }
        let object_id = entry.object;
        let mut updated = entry.clone();
        if updated.send > 0 {
            updated.send -= 1;
        } else if updated.send_once > 0 {
            updated.send_once -= 1;
        } else if updated.dead_name > 0 {
            updated.dead_name -= 1;
        } else if updated.port_set {
            updated.port_set = false;
        } else if updated.receive {
            if entry.service_pinned {
                return KERN_SUCCESS;
            }
            updated.receive = false;
        } else {
            return KERN_INVALID_RIGHT;
        }
        let removed_receive = entry.receive && !updated.receive;
        if updated.is_empty() {
            self.entries.remove(&name);
        } else {
            self.entries.insert(name, updated);
        }
        if removed_receive && object_id != 0 {
            self.destroy_object(object_id);
        } else if object_id != 0 {
            self.maybe_deliver_no_senders(object_id);
        }
        KERN_SUCCESS
    }

    /// `mach_port_insert_right`: validate both names and add/transfer the right.
    pub fn insert_right(&mut self, name: u32, poly: u32, poly_type: u32) -> u64 {
        if name == MACH_PORT_NULL || name == MACH_PORT_DEAD {
            return KERN_INVALID_VALUE;
        }
        let Some(poly_entry) = self.entries.get(&poly).cloned() else {
            return KERN_INVALID_NAME;
        };
        if poly_entry.is_empty() {
            return KERN_INVALID_NAME;
        }
        if !matches!(
            poly_type,
            MACH_MSG_TYPE_MOVE_RECEIVE
                | MACH_MSG_TYPE_MOVE_SEND
                | MACH_MSG_TYPE_MOVE_SEND_ONCE
                | MACH_MSG_TYPE_COPY_SEND
                | MACH_MSG_TYPE_MAKE_SEND
                | MACH_MSG_TYPE_MAKE_SEND_ONCE
        ) {
            return KERN_INVALID_VALUE;
        }
        if poly_entry.object == 0 {
            return KERN_INVALID_CAPABILITY;
        }
        // Check the source holds the requested right.
        let source_ok = match poly_type {
            MACH_MSG_TYPE_MOVE_RECEIVE => poly_entry.receive,
            MACH_MSG_TYPE_MOVE_SEND | MACH_MSG_TYPE_COPY_SEND => poly_entry.send > 0,
            MACH_MSG_TYPE_MOVE_SEND_ONCE => poly_entry.send_once > 0,
            MACH_MSG_TYPE_MAKE_SEND | MACH_MSG_TYPE_MAKE_SEND_ONCE => poly_entry.receive,
            _ => false,
        };
        if !source_ok {
            return KERN_INVALID_RIGHT;
        }
        let object_id = poly_entry.object;
        let target = self.entries.get(&name).cloned();
        match target {
            Some(existing) => {
                if existing.object != object_id {
                    return if existing.dead_name > 0 {
                        KERN_INVALID_CAPABILITY
                    } else {
                        KERN_NAME_EXISTS
                    };
                }
                let mut updated = existing;
                self.apply_insert_right(&mut updated, name, poly, poly_type);
                self.entries.insert(name, updated);
                if name != poly {
                    self.take_source_right(poly, poly_type);
                }
            }
            None => {
                if is_well_known(name) {
                    return KERN_INVALID_VALUE;
                }
                let entry = self.build_entry_for_right(object_id, poly_type);
                self.entries.insert(name, entry);
                if name != poly {
                    self.take_source_right(poly, poly_type);
                }
            }
        }
        KERN_SUCCESS
    }

    fn apply_insert_right(&self, target: &mut PortName, name: u32, poly: u32, poly_type: u32) {
        match poly_type {
            MACH_MSG_TYPE_MOVE_RECEIVE => {
                if name != poly {
                    target.receive = true;
                }
            }
            MACH_MSG_TYPE_MOVE_SEND => {
                if name != poly {
                    target.send = target.send.saturating_add(1);
                }
            }
            MACH_MSG_TYPE_COPY_SEND | MACH_MSG_TYPE_MAKE_SEND => {
                target.send = target.send.saturating_add(1);
            }
            MACH_MSG_TYPE_MOVE_SEND_ONCE => {
                if name != poly {
                    target.send_once = target.send_once.saturating_add(1);
                }
            }
            MACH_MSG_TYPE_MAKE_SEND_ONCE => {
                target.send_once = target.send_once.saturating_add(1);
            }
            _ => {}
        }
    }

    fn build_entry_for_right(&self, object_id: u64, poly_type: u32) -> PortName {
        let mut entry = PortName {
            object: object_id,
            ..PortName::default()
        };
        match poly_type {
            MACH_MSG_TYPE_MOVE_RECEIVE => entry.receive = true,
            MACH_MSG_TYPE_MOVE_SEND | MACH_MSG_TYPE_COPY_SEND | MACH_MSG_TYPE_MAKE_SEND => {
                entry.send = 1;
            }
            MACH_MSG_TYPE_MOVE_SEND_ONCE | MACH_MSG_TYPE_MAKE_SEND_ONCE => {
                entry.send_once = 1;
            }
            _ => {}
        }
        entry
    }

    /// Consume the source right for MOVE-ish dispositions.
    fn take_source_right(&mut self, poly: u32, poly_type: u32) {
        let Some(entry) = self.entries.get(&poly).cloned() else {
            return;
        };
        if entry.pinned {
            return;
        }
        let mut updated = entry;
        match poly_type {
            MACH_MSG_TYPE_MOVE_RECEIVE => {
                updated.receive = false;
                updated.service_pinned = false;
            }
            MACH_MSG_TYPE_MOVE_SEND => updated.send = updated.send.saturating_sub(1),
            MACH_MSG_TYPE_MOVE_SEND_ONCE => {
                updated.send_once = updated.send_once.saturating_sub(1);
            }
            _ => return,
        }
        if updated.is_empty() {
            self.entries.remove(&poly);
        } else {
            self.entries.insert(poly, updated);
        }
    }

    /// `mach_port_destruct`: destroy a receive right (and its name).
    pub fn destruct(&mut self, name: u32, _srdelta: i32, guard: u64) -> u64 {
        if name == MACH_PORT_NULL || name == MACH_PORT_DEAD {
            return KERN_INVALID_NAME;
        }
        let Some(entry) = self.entries.get(&name).cloned() else {
            return KERN_INVALID_NAME;
        };
        if entry.pinned || entry.service_pinned {
            return KERN_SUCCESS;
        }
        if !entry.receive {
            return KERN_INVALID_RIGHT;
        }
        if let Some(object) = self.objects.get(&entry.object)
            && object.guarded
            && object.guard != guard
        {
            return KERN_INVALID_ARGUMENT;
        }
        let object_id = entry.object;
        // Keep the entry so send rights sharing this name survive as dead
        // names; `destroy_object` converts them (and removes the name when
        // only the receive right existed). `_srdelta` releases additional
        // send refs before the receive right is destroyed.
        if let Some(current) = self.entries.get_mut(&name) {
            current.receive = false;
            if _srdelta > 0 {
                let delta = _srdelta as u32;
                current.send = current.send.saturating_sub(delta);
                current.send_once = current.send_once.saturating_sub(delta);
            }
        }
        if object_id != 0 {
            self.destroy_object(object_id);
        }
        KERN_SUCCESS
    }

    fn destroy_object(&mut self, object_id: u64) {
        {
            let Some(object) = self.objects.get_mut(&object_id) else {
                return;
            };
            if object.dead {
                return;
            }
            object.dead = true;
            object.messages.clear();
        }
        // A receive right in a port set is removed from that set when its
        // port dies (there is no surviving receive right to receive on).
        for object in self.objects.values_mut() {
            if object.kind == PortKind::PortSet {
                object.members.remove(&object_id);
            }
        }
        let names: Vec<u32> = self
            .entries
            .iter()
            .filter(|(_, e)| e.object == object_id)
            .map(|(name, _)| *name)
            .collect();
        let mut notifications: Vec<(u64, u32)> = Vec::new();
        for name in names {
            let Some(entry) = self.entries.get(&name).cloned() else {
                continue;
            };
            if entry.pinned {
                continue;
            }
            if let Some((_, notify_object)) = entry.dn_notify {
                notifications.push((notify_object, name));
            }
            let dead_refs = entry.send.saturating_add(entry.send_once);
            let mut updated = entry;
            updated.object = 0;
            updated.receive = false;
            updated.port_set = false;
            updated.send = 0;
            updated.send_once = 0;
            updated.dn_notify = None;
            if dead_refs > 0 {
                updated.dead_name = updated.dead_name.saturating_add(dead_refs).max(1);
            }
            if updated.is_empty() || (updated.dead_name == 0 && updated.send == 0) {
                self.entries.remove(&name);
            } else {
                self.entries.insert(name, updated);
            }
        }
        // Dead objects are no longer referenced by any name; prune them so
        // repeated allocate/destroy cycles do not grow the object table.
        if let Some(object) = self.objects.remove(&object_id)
            && object.gid != 0
        {
            self.gid_index.remove(&object.gid);
            if self.node_id != 0 && object.owner_node == self.node_id as u32 {
                self.pending_dead_gids.push(object.gid);
            }
        }
        for (notify_object, dead_name) in notifications {
            self.deliver_dead_name_notification(notify_object, dead_name);
        }
    }

    /// Registers (or cancels, with `notify == MACH_PORT_NULL`) a dead-name
    /// notification request on `name`. Returns the previously registered
    /// notify-port name (0 when none).
    pub fn request_dead_name_notification(
        &mut self,
        name: u32,
        msgid: i32,
        notify: u32,
        notify_poly: u32,
    ) -> Result<u32, u64> {
        self.request_notification(name, msgid, 0, notify, notify_poly)
    }

    /// Registers a port notification request (`MACH_NOTIFY_DEAD_NAME`,
    /// `MACH_NOTIFY_PORT_DESTROYED`, or `MACH_NOTIFY_NO_SENDERS`). Returns the
    /// previously registered notify-port name (0 when none).
    pub fn request_notification(
        &mut self,
        name: u32,
        msgid: i32,
        sync: u32,
        notify: u32,
        notify_poly: u32,
    ) -> Result<u32, u64> {
        if !matches!(
            msgid,
            MACH_NOTIFY_DEAD_NAME | MACH_NOTIFY_PORT_DESTROYED | MACH_NOTIFY_NO_SENDERS
        ) {
            return Err(KERN_INVALID_VALUE);
        }
        if msgid == MACH_NOTIFY_PORT_DESTROYED && sync != 0 {
            return Err(KERN_INVALID_VALUE);
        }
        let Some(entry) = self.entries.get(&name).cloned() else {
            return Err(KERN_INVALID_NAME);
        };
        if entry.is_empty() {
            return Err(KERN_INVALID_NAME);
        }
        if (msgid == MACH_NOTIFY_PORT_DESTROYED || msgid == MACH_NOTIFY_NO_SENDERS)
            && !entry.receive
        {
            return Err(KERN_INVALID_RIGHT);
        }
        let existing_notify = if msgid == MACH_NOTIFY_DEAD_NAME {
            entry.dn_notify
        } else if msgid == MACH_NOTIFY_PORT_DESTROYED {
            self.objects.get(&entry.object).and_then(|o| o.pd_notify)
        } else {
            self.objects.get(&entry.object).and_then(|o| o.ns_notify)
        };
        if notify == MACH_PORT_NULL {
            let previous = existing_notify.map(|(prev, _)| prev).unwrap_or(0);
            match msgid {
                MACH_NOTIFY_DEAD_NAME => {
                    if let Some(entry) = self.entries.get_mut(&name) {
                        entry.dn_notify = None;
                    }
                }
                MACH_NOTIFY_PORT_DESTROYED => {
                    if let Some(object) = self.objects.get_mut(&entry.object) {
                        object.pd_notify = None;
                    }
                }
                _ => {
                    if let Some(object) = self.objects.get_mut(&entry.object) {
                        object.ns_notify = None;
                    }
                }
            }
            return Ok(previous);
        }
        if notify == MACH_PORT_DEAD {
            return Err(KERN_INVALID_CAPABILITY);
        }
        let Some(notify_entry) = self.entries.get(&notify).cloned() else {
            return Err(KERN_INVALID_NAME);
        };
        if notify_entry.is_empty() || notify_entry.object == 0 {
            return Err(KERN_INVALID_CAPABILITY);
        }
        let notify_live = self
            .objects
            .get(&notify_entry.object)
            .is_some_and(|object| !object.dead);
        if !notify_live {
            return Err(KERN_INVALID_CAPABILITY);
        }
        match notify_poly {
            MACH_MSG_TYPE_MOVE_SEND_ONCE => {
                if notify_entry.send_once == 0 && !notify_entry.receive {
                    return Err(KERN_INVALID_RIGHT);
                }
            }
            MACH_MSG_TYPE_COPY_SEND | MACH_MSG_TYPE_MOVE_SEND => {
                if notify_entry.send == 0 {
                    return Err(KERN_INVALID_RIGHT);
                }
            }
            MACH_MSG_TYPE_MAKE_SEND_ONCE => {
                if !notify_entry.receive && notify_entry.send_once == 0 {
                    return Err(KERN_INVALID_RIGHT);
                }
            }
            _ => return Err(KERN_INVALID_VALUE),
        }
        // A dead name fires immediately (with the already-consumed/kernelled
        // send-once right); XNU requires a valid notify port for this case.
        if entry.object == 0 && entry.dead_name > 0 {
            if entry.dn_notify.is_none() {
                self.deliver_dead_name_notification(notify_entry.object, name);
            }
            return Ok(entry.dn_notify.map(|(prev, _)| prev).unwrap_or(0));
        }
        let previous = existing_notify.map(|(prev, _)| prev).unwrap_or(0);
        match msgid {
            MACH_NOTIFY_DEAD_NAME => {
                if let Some(entry) = self.entries.get_mut(&name) {
                    entry.dn_notify = Some((notify, notify_entry.object));
                }
            }
            MACH_NOTIFY_PORT_DESTROYED => {
                if let Some(object) = self.objects.get_mut(&entry.object) {
                    object.pd_notify = Some((notify, notify_entry.object));
                }
            }
            _ => {
                let mscount = self
                    .objects
                    .get(&entry.object)
                    .map(|o| o.mscount)
                    .unwrap_or(0);
                let no_senders = self.object_send_refs(entry.object) == 0;
                if let Some(object) = self.objects.get_mut(&entry.object) {
                    object.ns_notify = if no_senders && sync <= mscount {
                        None
                    } else {
                        Some((notify, notify_entry.object))
                    };
                }
                if no_senders && sync <= mscount {
                    self.deliver_no_senders_notification(notify_entry.object, mscount);
                }
            }
        }
        Ok(previous)
    }

    fn object_send_refs(&self, object_id: u64) -> u64 {
        self.entries
            .values()
            .filter(|e| e.object == object_id)
            .map(|e| u64::from(e.send) + u64::from(e.send_once))
            .sum()
    }

    /// Enqueues a `mach_notify_no_senders` message on `notify_object`.
    fn deliver_no_senders_notification(&mut self, notify_object: u64, mscount: u32) {
        let Some(object) = self.objects.get_mut(&notify_object) else {
            return;
        };
        if object.dead {
            return;
        }
        // mach_notify_no_senders: header(24) + NDR(8) + mscount(4) = 36 bytes.
        let mut msg = vec![0u8; 36];
        msg[4..8].copy_from_slice(&36u32.to_le_bytes());
        msg[20..24].copy_from_slice(&MACH_NOTIFY_NO_SENDERS.to_le_bytes());
        msg[28] = 1; // NDR int_rep: little endian
        msg[32..36].copy_from_slice(&mscount.to_le_bytes());
        object
            .messages
            .push_back(QueuedMessage::default_metadata(msg));
    }

    fn maybe_deliver_no_senders(&mut self, object_id: u64) {
        if self.object_send_refs(object_id) != 0 {
            return;
        }
        let Some((_name, notify_object)) = self
            .objects
            .get_mut(&object_id)
            .and_then(|o| o.ns_notify.take())
        else {
            return;
        };
        let mscount = self
            .objects
            .get(&object_id)
            .map(|o| o.mscount)
            .unwrap_or(0);
        self.deliver_no_senders_notification(notify_object, mscount);
    }

    fn deliver_dead_name_notification(&mut self, notify_object: u64, dead_name: u32) {
        let Some(object) = self.objects.get_mut(&notify_object) else {
            return;
        };
        if object.dead {
            return;
        }
        // mach_dead_name_notification_t: header(24) + NDR(8) + not_port(4).
        let mut msg = vec![0u8; 36];
        msg[0..4].copy_from_slice(&0u32.to_le_bytes()); // msgh_bits
        msg[4..8].copy_from_slice(&36u32.to_le_bytes()); // msgh_size
        msg[8..12].copy_from_slice(&0u32.to_le_bytes()); // remote (sender reply)
        msg[12..16].copy_from_slice(&0u32.to_le_bytes()); // local (filled on rcv)
        msg[20..24].copy_from_slice(&MACH_NOTIFY_DEAD_NAME.to_le_bytes());
        msg[28] = 1; // NDR int_rep = little endian
        msg[32..36].copy_from_slice(&dead_name.to_le_bytes());
        object
            .messages
            .push_back(QueuedMessage::default_metadata(msg));
    }

    /// Move/insert/extract members on port sets (minimal, single task).
    pub fn move_member(&mut self, member: u32, after: u32) -> u64 {
        if !self.is_valid(member) || (after != MACH_PORT_NULL && !self.is_valid(after)) {
            return KERN_INVALID_NAME;
        }
        let Some(member_entry) = self.entries.get(&member).cloned() else {
            return KERN_INVALID_NAME;
        };
        if member_entry.object == 0 {
            return KERN_INVALID_RIGHT;
        }
        // Remove from every port set.
        for object in self.objects.values_mut() {
            if object.kind == PortKind::PortSet {
                object.members.remove(&member_entry.object);
            }
        }
        if after == MACH_PORT_NULL {
            return KERN_SUCCESS;
        }
        let Some(after_entry) = self.entries.get(&after).cloned() else {
            return KERN_INVALID_NAME;
        };
        if !after_entry.port_set {
            // Be forgiving for callers that pass a plain port as the target.
            return KERN_SUCCESS;
        }
        if !member_entry.receive {
            return KERN_INVALID_RIGHT;
        }
        if let Some(pset) = self.objects.get_mut(&after_entry.object) {
            pset.members.insert(member_entry.object);
        }
        KERN_SUCCESS
    }

    /// `mach_port_insert_member`.
    pub fn insert_member(&mut self, member: u32, pset: u32) -> u64 {
        if !self.is_valid(member) || !self.is_valid(pset) {
            return KERN_INVALID_NAME;
        }
        let Some(member_entry) = self.entries.get(&member).cloned() else {
            return KERN_INVALID_NAME;
        };
        let Some(pset_entry) = self.entries.get(&pset).cloned() else {
            return KERN_INVALID_NAME;
        };
        if !pset_entry.port_set {
            return KERN_SUCCESS;
        }
        if !member_entry.receive || member_entry.object == 0 {
            return KERN_INVALID_RIGHT;
        }
        if let Some(object) = self.objects.get_mut(&pset_entry.object)
            && !object.members.insert(member_entry.object)
        {
            return KERN_ALREADY_IN_SET;
        }
        KERN_SUCCESS
    }

    /// `mach_port_extract_member`.
    pub fn extract_member(&mut self, member: u32, pset: u32) -> u64 {
        if !self.is_valid(member) || !self.is_valid(pset) {
            return KERN_INVALID_NAME;
        }
        let Some(member_entry) = self.entries.get(&member).cloned() else {
            return KERN_INVALID_NAME;
        };
        let Some(pset_entry) = self.entries.get(&pset).cloned() else {
            return KERN_INVALID_NAME;
        };
        if !pset_entry.port_set {
            return KERN_SUCCESS;
        }
        if let Some(object) = self.objects.get_mut(&pset_entry.object)
            && !object.members.remove(&member_entry.object)
        {
            return KERN_NOT_IN_SET;
        }
        KERN_SUCCESS
    }

    // -- message queues -----------------------------------------------------

    /// Destination object id for a send to `name`, validating the held right
    /// for the requested disposition. Returns 0 for a drop-only service port
    /// (voucher) and `MACH_SEND_INVALID_DEST` on failure.
    pub fn send_destination(&self, name: u32, disp: u32) -> Result<Option<u64>, u64> {
        if name == MACH_PORT_NULL || name == MACH_PORT_DEAD {
            return Err(MACH_SEND_INVALID_DEST);
        }
        let Some(entry) = self.entries.get(&name) else {
            return Err(MACH_SEND_INVALID_DEST);
        };
        if entry.is_empty() {
            return Err(MACH_SEND_INVALID_DEST);
        }
        if entry.dead_name > 0 && entry.object == 0 {
            return Err(MACH_SEND_INVALID_DEST);
        }
        if entry.object == 0 {
            return Err(MACH_SEND_INVALID_DEST);
        }
        let Some(object) = self.objects.get(&entry.object) else {
            return Err(MACH_SEND_INVALID_DEST);
        };
        if object.dead {
            return Err(MACH_SEND_INVALID_DEST);
        }
        if object.kind == PortKind::Voucher && !entry.pinned {
            // Vouchers are kernel objects with a send right; there is no
            // user receiver, but sending to one is a valid no-op/queue.
            return Ok(None);
        }
        let service = object.kind.is_kernel_service();
        match disp {
            MACH_MSG_TYPE_MOVE_RECEIVE | MACH_MSG_TYPE_COPY_SEND | MACH_MSG_TYPE_MOVE_SEND => {
                if entry.send == 0 && !service {
                    return Err(MACH_SEND_INVALID_DEST);
                }
            }
            MACH_MSG_TYPE_MOVE_SEND_ONCE => {
                if entry.send_once == 0 && !service {
                    return Err(MACH_SEND_INVALID_DEST);
                }
            }
            MACH_MSG_TYPE_MAKE_SEND | MACH_MSG_TYPE_MAKE_SEND_ONCE => {
                if !entry.receive && !service {
                    return Err(MACH_SEND_INVALID_DEST);
                }
            }
            _ => {
                // Unknown disposition was already rejected by the header
                // validation.
                return Err(MACH_SEND_INVALID_DEST);
            }
        }
        if entry.send == 0 && entry.send_once == 0 && !service {
            // A receive-only port is not a valid destination unless it is a
            // service port.
            if !(entry.receive
                && matches!(
                    object.kind,
                    PortKind::ReplyPort | PortKind::SpecialReplyPort
                ))
            {
                return Err(MACH_SEND_INVALID_DEST);
            }
        }
        if !service {
            // Ports handed out by synthetic kernel services (special ports,
            // vouchers, ...) have no user receive name in this single-task
            // model; sends to them are still valid and are queued/dropped.
        }
        Ok(Some(entry.object))
    }

    /// Consumes a send-once right used as the destination (if any) and queues
    /// the raw message bytes on the destination object.
    pub fn enqueue_message(
        &mut self,
        name: u32,
        disp: u32,
        bytes: Vec<u8>,
        options: u64,
        timeout: u32,
        pending_signal: bool,
    ) -> u64 {
        self.enqueue_message_with_metadata(
            name,
            disp,
            bytes,
            MessageMetadata::default(),
            options,
            timeout,
            pending_signal,
        )
    }

    /// Enqueues a message together with its sender/descriptor metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_message_with_metadata(
        &mut self,
        name: u32,
        disp: u32,
        bytes: Vec<u8>,
        metadata: MessageMetadata,
        options: u64,
        timeout: u32,
        pending_signal: bool,
    ) -> u64 {
        let Some(entry) = self.entries.get(&name).cloned() else {
            return MACH_SEND_INVALID_DEST;
        };
        if entry.object == 0 {
            return MACH_SEND_INVALID_DEST;
        }
        let object_id = entry.object;
        let kind = match self.objects.get(&object_id) {
            Some(object) if !object.dead => object.kind,
            _ => return MACH_SEND_INVALID_DEST,
        };
        if kind == PortKind::Voucher {
            return KERN_SUCCESS;
        }
        let full = self
            .objects
            .get(&object_id)
            .map(|object| object.messages.len() >= object.qlimit as usize)
            .unwrap_or(true);
        if full {
            // Single-threaded model: a full queue cannot wait for another
            // thread to drain it. Honor timeouts and pending signals the way
            // XNU would when the wait ends, otherwise report no buffer.
            if options & MACH_SEND_TIMEOUT != 0 && timeout == 0 {
                return MACH_SEND_TIMED_OUT;
            }
            if options & MACH_SEND_INTERRUPT != 0 && pending_signal {
                return MACH_SEND_INTERRUPTED;
            }
            return if options & MACH_SEND_TIMEOUT != 0 {
                MACH_SEND_TIMED_OUT
            } else {
                MACH_SEND_NO_BUFFER
            };
        }
        if let Some(object) = self.objects.get_mut(&object_id) {
            object
                .messages
                .push_back(QueuedMessage::new(bytes, metadata));
        }
        // MOVE_SEND_ONCE consumes a send-once right, and a send-only right
        // whose send-once is all it has disappears after the send.
        let consume_once = if !entry.pinned && entry.send_once > 0 {
            disp == MACH_MSG_TYPE_MOVE_SEND_ONCE
                || (disp != MACH_MSG_TYPE_MOVE_SEND && disp != MACH_MSG_TYPE_COPY_SEND)
                    && entry.send == 0
        } else {
            false
        };
        if consume_once {
            let mut updated = entry;
            updated.send_once = updated.send_once.saturating_sub(1);
            if updated.is_empty() {
                self.entries.remove(&name);
            } else {
                self.entries.insert(name, updated);
            }
        }
        KERN_SUCCESS
    }

    /// Grants the right designated by the reply-port disposition on a message
    /// header. In a single task and single namespace the kernel-created right
    /// lands back under the same reply-port name.
    pub fn grant_local_disposition(&mut self, local: u32, local_disp: u32) {
        if local == MACH_PORT_NULL || local == MACH_PORT_DEAD || local_disp == 0 {
            return;
        }
        let Some(entry) = self.entries.get(&local).cloned() else {
            return;
        };
        if entry.pinned {
            return;
        }
        let mut updated = entry;
        match local_disp {
            MACH_MSG_TYPE_MAKE_SEND | MACH_MSG_TYPE_COPY_SEND => {
                if updated.send == 0 && updated.receive {
                    updated.send = 1;
                } else if updated.send > 0 {
                    updated.send = updated.send.saturating_add(1);
                } else {
                    return;
                }
            }
            MACH_MSG_TYPE_MAKE_SEND_ONCE => {
                if !updated.receive && updated.send_once == 0 {
                    return;
                }
                updated.send_once = updated.send_once.saturating_add(1);
            }
            _ => return,
        }
        self.entries.insert(local, updated);
    }

    // -- cross-process bridge helpers --------------------------------------

    /// Global id of the object behind `name` (`0` for dead/unknown names or
    /// when the bridge is inactive).
    pub fn object_gid(&self, name: u32) -> Option<u64> {
        let entry = self.entries.get(&name)?;
        if entry.object == 0 {
            return None;
        }
        self.objects
            .get(&entry.object)
            .map(|object| object.gid)
            .filter(|gid| *gid != 0)
    }

    pub fn object_gid_by_id(&self, object_id: u64) -> Option<u64> {
        self.objects
            .get(&object_id)
            .map(|object| object.gid)
            .filter(|gid| *gid != 0)
    }

    pub fn object_owner_node(&self, object_id: u64) -> Option<u32> {
        self.objects.get(&object_id).map(|object| object.owner_node)
    }

    pub fn name_owner_node(&self, name: u32) -> Option<u32> {
        let entry = self.entries.get(&name)?;
        let object = self.objects.get(&entry.object)?;
        Some(object.owner_node)
    }

    pub fn object_id_for_gid(&self, gid: u64) -> Option<u64> {
        self.gid_index.get(&gid).copied()
    }

    pub fn receive_name_for_gid(&self, gid: u64) -> Option<u32> {
        let object_id = self.object_id_for_gid(gid)?;
        self.entries
            .iter()
            .find(|(_, entry)| entry.object == object_id && entry.receive && !entry.pinned)
            .map(|(name, _)| *name)
    }

    pub fn object_is_dead_by_gid(&self, gid: u64) -> bool {
        match self.object_id_for_gid(gid) {
            Some(id) => self.objects.get(&id).is_none_or(|object| object.dead),
            None => false,
        }
    }

    /// Makes sure an object with `gid` exists locally. Foreign objects are
    /// created as send-only-capable generic objects; local ones as plain
    /// generic objects. Used when delivering a cross-process message.
    pub fn ensure_object_for_gid(&mut self, gid: u64) -> Option<u64> {
        if let Some(id) = self.gid_index.get(&gid) {
            return Some(*id);
        }
        if gid == 0 {
            return None;
        }
        Some(self.new_remote_object(PortKind::Generic, DEFAULT_QLIMIT, gid))
    }

    /// Creates (or reuses) a receive right for `gid` and returns its local
    /// name. Used when a receive right is transferred across processes.
    pub fn ensure_receive_for_gid(&mut self, gid: u64, kind: PortKind) -> u32 {
        let object_id = match self.gid_index.get(&gid) {
            Some(id) => *id,
            None => self.new_remote_object(kind, DEFAULT_QLIMIT, gid),
        };
        if let Some(name) = self
            .entries
            .iter()
            .find(|(_, entry)| entry.object == object_id && entry.receive && !entry.pinned)
            .map(|(name, _)| *name)
        {
            if let Some(object) = self.objects.get_mut(&object_id) {
                object.dead = false;
                if self.node_id != 0 {
                    object.owner_node = self.node_id as u32;
                }
            }
            return name;
        }
        let name = self.alloc_name();
        if let Some(object) = self.objects.get_mut(&object_id) {
            object.dead = false;
            if self.node_id != 0 {
                object.owner_node = self.node_id as u32;
            }
        }
        self.entries.insert(
            name,
            PortName {
                object: object_id,
                receive: true,
                ..PortName::default()
            },
        );
        name
    }

    fn allocate_right_entry(&mut self, object_id: u64, disposition: u32) -> u32 {
        let name = self.alloc_name();
        let mut entry = PortName {
            object: object_id,
            ..PortName::default()
        };
        match disposition {
            MACH_MSG_TYPE_MOVE_RECEIVE => entry.receive = true,
            MACH_MSG_TYPE_MOVE_SEND | MACH_MSG_TYPE_COPY_SEND | MACH_MSG_TYPE_MAKE_SEND => {
                entry.send = 1
            }
            MACH_MSG_TYPE_MOVE_SEND_ONCE | MACH_MSG_TYPE_MAKE_SEND_ONCE => entry.send_once = 1,
            _ => entry.send = 1,
        }
        self.entries.insert(name, entry);
        name
    }

    fn allocate_dead_name_with_refs(&mut self, refs: u32) -> u32 {
        let name = self.alloc_name();
        self.entries.insert(
            name,
            PortName {
                object: 0,
                dead_name: refs.max(1),
                ..PortName::default()
            },
        );
        name
    }

    /// Ensures the local name table holds a right for the synthetic IOKit
    /// object `raw` (which lives in the shared IOKit registry). The raw IOKit
    /// port id is used as the local Mach name so replies, descriptors and
    /// cross-worker transfers all agree on the object identity.
    pub fn ensure_iokit_port_name(&mut self, raw: u32, disposition: u32) -> u32 {
        if raw < IOKIT_PORT_BASE {
            return self.alloc_name();
        }
        let gid = iokit_gid(raw);
        let object_id = self.new_remote_object(PortKind::IoKitService, DEFAULT_QLIMIT, gid);
        if let Some(entry) = self.entries.get_mut(&raw)
            && entry.object == object_id
        {
            match disposition {
                MACH_MSG_TYPE_MOVE_SEND_ONCE | MACH_MSG_TYPE_MAKE_SEND_ONCE => {
                    entry.send_once = entry.send_once.saturating_add(1);
                }
                _ => entry.send = entry.send.saturating_add(1),
            }
            return raw;
        }
        let mut entry = PortName {
            object: object_id,
            ..PortName::default()
        };
        match disposition {
            MACH_MSG_TYPE_MOVE_SEND_ONCE | MACH_MSG_TYPE_MAKE_SEND_ONCE => entry.send_once = 1,
            _ => entry.send = 1,
        }
        self.entries.insert(raw, entry);
        raw
    }

    /// True when `name` denotes a synthetic IOKit object port.
    pub fn is_iokit_service(&self, name: u32) -> bool {
        self.kind(name) == Some(PortKind::IoKitService)
    }

    /// Materializes a transferred port right for `gid` in this process,
    /// returning the new local name. Dead ports yield a dead-name right for
    /// send-ish dispositions (or `MACH_PORT_DEAD` for receive transfers).
    pub fn materialize_right_for_gid(&mut self, gid: u64, disposition: u32) -> Result<u32, u64> {
        self.materialize_right_for_gid_kind(gid, disposition, PortKind::Generic)
    }

    /// Materializes a cross-process voucher right, creating it as a voucher
    /// object so voucher validation and attribute traps recognize it.
    pub fn materialize_voucher_for_gid(
        &mut self,
        gid: u64,
        disposition: u32,
    ) -> Result<u32, u64> {
        self.materialize_right_for_gid_kind(gid, disposition, PortKind::Voucher)
    }

    fn materialize_right_for_gid_kind(
        &mut self,
        gid: u64,
        disposition: u32,
        kind: PortKind,
    ) -> Result<u32, u64> {
        if gid == 0 {
            return Err(KERN_INVALID_CAPABILITY);
        }
        if let Some(raw) = iokit_port_from_gid(gid) {
            return Ok(self.ensure_iokit_port_name(raw, disposition));
        }
        let is_receive = disposition == MACH_MSG_TYPE_MOVE_RECEIVE;
        if let Some(object_id) = self.gid_index.get(&gid).copied() {
            let dead = self
                .objects
                .get(&object_id)
                .is_none_or(|object| object.dead);
            if dead {
                if is_receive {
                    return Ok(MACH_PORT_DEAD);
                }
                return Ok(self.allocate_dead_name_with_refs(1));
            }
            if kind == PortKind::Voucher
                && let Some(object) = self.objects.get_mut(&object_id)
                && object.kind == PortKind::Generic
            {
                object.kind = PortKind::Voucher;
            }
            if is_receive
                && self.node_id != 0
                && let Some(object) = self.objects.get_mut(&object_id)
            {
                object.owner_node = self.node_id as u32;
            }
            // A received send right to a port the task already holds reuses
            // the existing port name (XNU's ipc_port_copyout_send coalesces
            // rights by object). launchd depends on this: domain->port stores
            // the bootstrap port name and identifies domains by comparing it
            // with the port name received in a `domain-port` descriptor.
            if matches!(
                disposition,
                MACH_MSG_TYPE_MOVE_SEND | MACH_MSG_TYPE_COPY_SEND | MACH_MSG_TYPE_MAKE_SEND
            ) && let Some((&name, entry)) = self
                .entries
                .iter_mut()
                .find(|(_, entry)| entry.object == object_id && (entry.receive || entry.send > 0))
            {
                entry.send = entry.send.saturating_add(1).max(1);
                return Ok(name);
            }
            let name = self.allocate_right_entry(object_id, disposition);
            if is_receive {
                // A receive transfer makes the existing receive alias (if
                // any) obsolete only when there was no local receive; if a
                // receive name already exists this is an additional right, so
                // nothing else to do.
            }
            return Ok(name);
        }
        // Materialize a brand-new receive right for a transferred port.
        if is_receive {
            return Ok(self.ensure_receive_for_gid(gid, kind));
        }
        let object_id = self.new_remote_object(kind, DEFAULT_QLIMIT, gid);
        Ok(self.allocate_right_entry(object_id, disposition))
    }

    /// Transfers the receive right under `name` to a synthetic service node
    /// (used when an XPC connection check-in hands its request port to the
    /// synthetic cfprefsd). The caller keeps (or is granted) a send right to
    /// the moved port, matching Mach MOVE_RECEIVE semantics for a
    /// receive+send right name.
    pub fn transfer_receive_to_synthetic(&mut self, name: u32, owner_node: u32) -> bool {
        let Some(entry) = self.entries.get(&name).cloned() else {
            return false;
        };
        if !entry.receive || entry.object == 0 {
            return false;
        }
        let object_id = entry.object;
        if let Some(object) = self.objects.get_mut(&object_id) {
            object.owner_node = owner_node;
        }
        let mut updated = entry;
        updated.receive = false;
        updated.service_pinned = false;
        updated.send = updated.send.max(1);
        updated.dn_notify = None;
        self.entries.insert(name, updated);
        true
    }

    /// Creates a new send right name to `gid` (used by bootstrap lookup).
    pub fn allocate_send_right_for_gid(&mut self, gid: u64) -> Result<u32, u64> {
        if gid == 0 {
            return Err(KERN_INVALID_CAPABILITY);
        }
        self.materialize_right_for_gid(gid, MACH_MSG_TYPE_COPY_SEND)
    }

    /// Validates that `name` holds the right required to transfer it with
    /// `disposition`; returns the object's global id.
    pub fn validate_transfer(&self, name: u32, disposition: u32) -> Result<u64, u64> {
        self.validate_transfer_target(name, disposition)
            .map(|(_, gid)| gid)
    }

    /// Like [`Self::validate_transfer`], also returning the local object id.
    pub fn validate_transfer_target(&self, name: u32, disposition: u32) -> Result<(u64, u64), u64> {
        if name == MACH_PORT_NULL || name == MACH_PORT_DEAD {
            return Err(KERN_INVALID_NAME);
        }
        let Some(entry) = self.entries.get(&name) else {
            return Err(KERN_INVALID_NAME);
        };
        if entry.is_empty() || entry.object == 0 {
            return Err(KERN_INVALID_CAPABILITY);
        }
        let Some(object) = self.objects.get(&entry.object) else {
            return Err(KERN_INVALID_CAPABILITY);
        };
        if object.dead {
            return Err(KERN_INVALID_CAPABILITY);
        }
        let ok = match disposition {
            MACH_MSG_TYPE_MOVE_RECEIVE => entry.receive,
            MACH_MSG_TYPE_MOVE_SEND | MACH_MSG_TYPE_COPY_SEND => entry.send > 0,
            MACH_MSG_TYPE_MOVE_SEND_ONCE => entry.send_once > 0,
            MACH_MSG_TYPE_MAKE_SEND | MACH_MSG_TYPE_MAKE_SEND_ONCE => entry.receive,
            _ => false,
        };
        if !ok {
            return Err(KERN_INVALID_RIGHT);
        }
        Ok((entry.object, object.gid))
    }

    /// Materializes a transferred port reference into a local right name.
    pub fn materialize_port_ref(
        &mut self,
        target: OolPortRef,
        disposition: u32,
    ) -> Result<u32, u64> {
        match target {
            OolPortRef::Null => Ok(MACH_PORT_NULL),
            OolPortRef::Dead => Ok(MACH_PORT_DEAD),
            OolPortRef::Gid(gid) => self.materialize_right_for_gid(gid, disposition),
            OolPortRef::Local(object_id) => {
                let dead = self
                    .objects
                    .get(&object_id)
                    .is_none_or(|object| object.dead);
                if dead {
                    if disposition == MACH_MSG_TYPE_MOVE_RECEIVE {
                        return Ok(MACH_PORT_DEAD);
                    }
                    return Ok(self.allocate_dead_name_with_refs(1));
                }
                Ok(self.allocate_right_entry(object_id, disposition))
            }
        }
    }

    /// Consumes a sender-side right after a successful cross-process message
    /// handoff. For `MOVE_RECEIVE`, the object's owner moves to
    /// `new_owner_node` and the local receive right is dropped without making
    /// peers' send rights dead.
    pub fn consume_transfer(
        &mut self,
        name: u32,
        disposition: u32,
        new_owner_node: Option<u32>,
    ) -> u64 {
        let Some(entry) = self.entries.get(&name).cloned() else {
            return KERN_INVALID_NAME;
        };
        if entry.pinned {
            return KERN_SUCCESS;
        }
        let mut updated = entry.clone();
        match disposition {
            MACH_MSG_TYPE_MOVE_SEND => {
                if updated.send == 0 {
                    return KERN_INVALID_RIGHT;
                }
                updated.send -= 1;
            }
            MACH_MSG_TYPE_MOVE_SEND_ONCE => {
                if updated.send_once == 0 {
                    return KERN_INVALID_RIGHT;
                }
                updated.send_once -= 1;
            }
            MACH_MSG_TYPE_MOVE_RECEIVE => {
                if !updated.receive {
                    return KERN_INVALID_RIGHT;
                }
                updated.receive = false;
                updated.service_pinned = false;
                // XNU ipc_port_prepare_move() unguards a receive right when it
                // enters a message; the receiver only gets a guard again via
                // a guarded port descriptor with IMMOVABLE_RECEIVE.
                let object_id = entry.object;
                if let Some(object) = self.objects.get_mut(&object_id) {
                    object.guarded = false;
                    object.strict_guard = false;
                    object.guard = 0;
                    object.context = 0;
                }
                if let Some(owner) = new_owner_node {
                    let object_id = entry.object;
                    if let Some(object) = self.objects.get_mut(&object_id) {
                        object.owner_node = owner;
                        if self.node_id != 0 && owner == self.node_id as u32 {
                            object.dead = false;
                        }
                    }
                    for object in self.objects.values_mut() {
                        if object.kind == PortKind::PortSet {
                            object.members.remove(&object_id);
                        }
                    }
                }
            }
            MACH_MSG_TYPE_COPY_SEND | MACH_MSG_TYPE_MAKE_SEND | MACH_MSG_TYPE_MAKE_SEND_ONCE => {
                return KERN_SUCCESS;
            }
            _ => return KERN_INVALID_VALUE,
        }
        if updated.is_empty() {
            self.entries.remove(&name);
        } else {
            self.entries.insert(name, updated);
        }
        if disposition != MACH_MSG_TYPE_MOVE_RECEIVE {
            self.maybe_deliver_no_senders(entry.object);
        }
        KERN_SUCCESS
    }

    /// Marks every port object owned by `node` dead, converting local send
    /// rights into dead names and firing dead-name notifications.
    pub fn mark_node_dead(&mut self, node: u32) -> usize {
        if node == 0 || (self.node_id != 0 && node == self.node_id as u32) {
            return 0;
        }
        let ids: Vec<u64> = self
            .objects
            .iter()
            .filter(|(_, object)| object.owner_node == node && !object.dead)
            .map(|(id, _)| *id)
            .collect();
        let count = ids.len();
        for id in ids {
            self.destroy_object(id);
        }
        count
    }

    /// Marks the object with `gid` dead (used when a transferred owner dies).
    pub fn mark_gid_dead(&mut self, gid: u64) -> bool {
        let Some(object_id) = self.gid_index.get(&gid).copied() else {
            return false;
        };
        self.destroy_object(object_id);
        true
    }

    /// Appends a raw message to a port object's queue (delivery path).
    pub fn enqueue_object_message(&mut self, object_id: u64, bytes: Vec<u8>) -> bool {
        self.enqueue_object_message_with_metadata(object_id, bytes, MessageMetadata::default())
    }

    /// Appends a message with sender/descriptor metadata to a port queue.
    pub fn enqueue_object_message_with_metadata(
        &mut self,
        object_id: u64,
        bytes: Vec<u8>,
        metadata: MessageMetadata,
    ) -> bool {
        let Some(object) = self.objects.get_mut(&object_id) else {
            return false;
        };
        if object.dead {
            return false;
        }
        object
            .messages
            .push_back(QueuedMessage::new(bytes, metadata));
        true
    }

    /// Appends a synthetic kernel/broker reply with an optional sender audit
    /// token override (used by notifyd and privileged bootstrap replies).
    pub fn enqueue_object_message_with_audit(
        &mut self,
        object_id: u64,
        bytes: Vec<u8>,
        audit: Option<[u32; 8]>,
    ) -> bool {
        let mut metadata = MessageMetadata::default();
        if let Some(audit) = audit {
            metadata.audit_token = audit;
        }
        self.enqueue_object_message_with_metadata(object_id, bytes, metadata)
    }

    /// Drains gids whose local receive right was destroyed so the kernel can
    /// tell the broker to convert remote send rights into dead names.
    pub fn drain_pending_dead_gids(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.pending_dead_gids)
    }

    /// True if `name` is a valid send destination for `disp` (exposed for the
    /// cross-process send path; no kernel-object side effects).
    pub fn send_object_and_gid(&self, name: u32, disp: u32) -> Result<(u64, u64), u64> {
        let object_id = match self.send_destination(name, disp)? {
            Some(id) => id,
            None => return Err(MACH_SEND_INVALID_DEST),
        };
        Ok((object_id, self.object_gid_by_id(object_id).unwrap_or(0)))
    }

    /// Objects that `rcv_name` can receive from (one for a receive right,
    /// many for a port set).
    pub fn receive_sources(&self, name: u32) -> Result<Vec<u64>, u64> {
        let Some(entry) = self.entries.get(&name) else {
            return Err(MACH_RCV_INVALID_NAME);
        };
        if entry.is_empty() {
            return Err(MACH_RCV_INVALID_NAME);
        }
        if entry.receive && entry.object != 0 {
            return Ok(vec![entry.object]);
        }
        if entry.port_set && entry.object != 0 {
            let Some(object) = self.objects.get(&entry.object) else {
                return Err(MACH_RCV_INVALID_NAME);
            };
            return Ok(object.members.iter().copied().collect());
        }
        Err(MACH_RCV_INVALID_NAME)
    }

    /// True if the named receive right's object is dead.
    pub fn receive_dead(&self, name: u32) -> bool {
        self.entries
            .get(&name)
            .and_then(|entry| self.objects.get(&entry.object))
            .is_none_or(|object| object.dead)
    }

    /// Pops the front message from an object queue.
    pub fn dequeue_object(&mut self, object_id: u64) -> Option<DequeuedMessage> {
        let object = self.objects.get_mut(&object_id)?;
        let message = object.messages.pop_front()?;
        object.seqno = object.seqno.wrapping_add(1);
        let seqno = object.seqno;
        Some(DequeuedMessage {
            bytes: message.bytes,
            seqno,
            object_id,
            metadata: message.metadata,
        })
    }

    /// Puts a message back at the front of an object queue (RCV_LARGE /
    /// Puts a message back at the front of an object queue (RCV_LARGE /
    /// copyout failure), preserving sender metadata.
    pub fn requeue_message(&mut self, message: DequeuedMessage) {
        if let Some(object) = self.objects.get_mut(&message.object_id) {
            object
                .messages
                .push_front(QueuedMessage::new(message.bytes, message.metadata));
            object.seqno = object.seqno.saturating_sub(1);
        }
    }

    /// Raw-bytes requeue helper retained for callers without metadata.
    pub fn requeue_object(&mut self, object_id: u64, bytes: Vec<u8>) {
        self.requeue_message(DequeuedMessage {
            bytes,
            seqno: 0,
            object_id,
            metadata: MessageMetadata::default(),
        });
    }

    /// Human-readable diagnostic snapshot of queued messages and port
    /// ownership (used by the runtime timeout state dump).
    pub(crate) fn diagnostic_lines(&self) -> Vec<String> {
        use std::fmt::Write as _;
        let mut out = Vec::new();
        out.push(format!(
            "entries={} objects={} pending_dead_gids={}",
            self.entries.len(),
            self.objects.len(),
            self.pending_dead_gids.len()
        ));
        let mut nonempty = 0usize;
        let mut total_messages = 0usize;
        for (&id, object) in &self.objects {
            total_messages += object.messages.len();
            if object.messages.is_empty() {
                continue;
            }
            nonempty += 1;
            let names: Vec<String> = self
                .entries
                .iter()
                .filter(|(_, entry)| entry.object == id && !entry.is_empty())
                .map(|(&name, entry)| {
                    format!(
                        "{name:#x}(r={},s={},so={},ps={},dead={})",
                        u8::from(entry.receive),
                        entry.send,
                        entry.send_once,
                        u8::from(entry.port_set),
                        entry.dead_name
                    )
                })
                .collect();
            let mut line = format!(
                "object={id} gid={:#x} kind={:?} owner_node={} qlen={} qlimit={} seqno={} dead={} context={:#x}",
                self.object_gid_by_id(id).unwrap_or(0),
                object.kind,
                object.owner_node,
                object.messages.len(),
                object.qlimit,
                object.seqno,
                object.dead,
                object.context
            );
            if !names.is_empty() {
                let _ = write!(line, " names=[{}]", names.join(","));
            }
            out.push(line);
            for (index, message) in object.messages.iter().enumerate() {
                let mut msg = format!("  msg[{index}] len={}", message.bytes.len());
                if message.bytes.len() >= 24 {
                    let bits = u32::from_le_bytes(message.bytes[0..4].try_into().unwrap());
                    let size = u32::from_le_bytes(message.bytes[4..8].try_into().unwrap());
                    let remote = u32::from_le_bytes(message.bytes[8..12].try_into().unwrap());
                    let local = u32::from_le_bytes(message.bytes[12..16].try_into().unwrap());
                    let id = i32::from_le_bytes(message.bytes[20..24].try_into().unwrap());
                    let _ = write!(
                        msg,
                        " id={id:#x} bits={bits:#x} size={size} remote={remote:#x} local={local:#x}"
                    );
                }
                let _ = write!(
                    msg,
                    " audit_pid={} audit_tid={} descs={} ool_mem={} ool_ports={} reply={}",
                    message.metadata.audit_token[5],
                    message.metadata.audit_token[7],
                    message.metadata.descriptors.len(),
                    message.metadata.ool_memory.len(),
                    message.metadata.ool_ports.len(),
                    u8::from(message.metadata.reply.is_some())
                );
                out.push(msg);
            }
        }
        out.insert(
            1,
            format!("nonempty_objects={nonempty} total_queued_messages={total_messages}"),
        );
        out
    }

    /// Number of queued messages on an object (diagnostics/tests).
    pub fn queued_messages(&self, name: u32) -> usize {
        self.entries
            .get(&name)
            .and_then(|entry| self.objects.get(&entry.object))
            .map(|object| object.messages.len())
            .unwrap_or(0)
    }

    /// Number of queued messages reachable through `name`, including port
    /// sets (sum over member objects).
    pub fn queued_messages_for(&self, name: u32) -> usize {
        let Ok(sources) = self.receive_sources(name) else {
            return 0;
        };
        sources
            .iter()
            .map(|object_id| {
                self.objects
                    .get(object_id)
                    .map(|object| object.messages.len())
                    .unwrap_or(0)
            })
            .sum()
    }

    /// Byte length of the next queued message reachable through `name`.
    pub fn front_message_len_for(&self, name: u32) -> Option<usize> {
        let sources = self.receive_sources(name).ok()?;
        sources.into_iter().find_map(|object_id| {
            self.objects
                .get(&object_id)
                .and_then(|object| object.messages.front())
                .map(|message| message.bytes.len())
        })
    }

    /// Dequeues one message from the first member object with data.
    pub fn dequeue_message_for(&mut self, name: u32) -> Option<DequeuedMessage> {
        let sources = self.receive_sources(name).ok()?;
        for object_id in sources {
            if let Some(message) = self.dequeue_object(object_id) {
                return Some(message);
            }
        }
        None
    }
}

fn is_well_known(name: u32) -> bool {
    matches!(name, HOST_SELF_PORT | TASK_SELF_PORT | THREAD_SELF_PORT)
}
