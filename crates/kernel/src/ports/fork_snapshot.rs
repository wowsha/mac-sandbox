//! Fork-time Mach port namespace snapshot.
//!
//! The runtime launches `fork()` children as separate host workers and copies
//! the parent guest memory image.  Libraries keep cached Mach port names in
//! that memory (libxpc's bootstrap pipe, libdispatch ports, ...), so the child
//! kernel needs the same task-local name namespace as its parent rather than
//! a fresh table of well-known names.  These helpers serialize and restore
//! the port table (entries, objects, rights, gids), task special ports and the
//! `mach_ports_register` stash across the worker launch wire.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::{PortKind, PortName, PortObject, PortTable};
use crate::Kernel;

const MAGIC: u32 = 0x464b_5054; // "FKPT"
const VERSION: u32 = 3;
const MAX_COUNT: usize = 1_000_000;

fn put_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.data.len() {
            return None;
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn bool(&mut self) -> Option<bool> {
        Some(self.u8()? != 0)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
}

fn kind_code(kind: PortKind) -> u8 {
    match kind {
        PortKind::Generic => 0,
        PortKind::Host => 1,
        PortKind::Task => 2,
        PortKind::Thread => 3,
        PortKind::Voucher => 4,
        PortKind::ReplyPort => 5,
        PortKind::SpecialReplyPort => 6,
        PortKind::Clock => 7,
        PortKind::Semaphore => 8,
        PortKind::Timer => 9,
        PortKind::PortSet => 10,
        PortKind::IoKitService => 11,
        PortKind::MemoryEntry => 12,
    }
}

fn kind_from_code(code: u8) -> Option<PortKind> {
    Some(match code {
        0 => PortKind::Generic,
        1 => PortKind::Host,
        2 => PortKind::Task,
        3 => PortKind::Thread,
        4 => PortKind::Voucher,
        5 => PortKind::ReplyPort,
        6 => PortKind::SpecialReplyPort,
        7 => PortKind::Clock,
        8 => PortKind::Semaphore,
        9 => PortKind::Timer,
        10 => PortKind::PortSet,
        11 => PortKind::IoKitService,
        12 => PortKind::MemoryEntry,
        _ => return None,
    })
}

impl Kernel {
    /// Serializes the task Mach port namespace for a `fork()` child worker.
    pub fn export_fork_port_state(&self) -> Vec<u8> {
        let table = &self.ports;
        let mut out = Vec::new();
        put_u32(&mut out, MAGIC);
        put_u32(&mut out, VERSION);
        put_u32(&mut out, table.next_name);
        put_u64(&mut out, table.next_object);
        put_u64(&mut out, table.node_id);

        put_u32(&mut out, table.entries.len() as u32);
        for (&name, entry) in &table.entries {
            put_u32(&mut out, name);
            put_u64(&mut out, entry.object);
            put_u32(&mut out, entry.send);
            put_u32(&mut out, entry.send_once);
            put_u8(&mut out, u8::from(entry.receive));
            put_u8(&mut out, u8::from(entry.port_set));
            put_u32(&mut out, entry.dead_name);
            put_u8(&mut out, u8::from(entry.pinned));
            put_u8(&mut out, u8::from(entry.service_pinned));
            match entry.dn_notify {
                Some((notify_name, notify_object)) => {
                    put_u8(&mut out, 1);
                    put_u32(&mut out, notify_name);
                    put_u64(&mut out, notify_object);
                }
                None => put_u8(&mut out, 0),
            }
        }

        put_u32(&mut out, table.objects.len() as u32);
        for (&id, object) in &table.objects {
            put_u64(&mut out, id);
            put_u8(&mut out, kind_code(object.kind));
            put_u32(&mut out, object.qlimit);
            put_u32(&mut out, object.seqno);
            put_u8(&mut out, u8::from(object.dead));
            put_u8(&mut out, u8::from(object.guarded));
            put_u8(&mut out, u8::from(object.strict_guard));
            put_u64(&mut out, object.guard);
            put_u64(&mut out, object.context);
            put_u32(&mut out, object.members.len() as u32);
            for &member in &object.members {
                put_u64(&mut out, member);
            }
            put_u64(&mut out, object.gid);
            put_u32(&mut out, object.owner_node);
        }

        put_u32(&mut out, table.pending_dead_gids.len() as u32);
        for &gid in &table.pending_dead_gids {
            put_u64(&mut out, gid);
        }

        put_u32(&mut out, self.special_ports.len() as u32);
        for (&which, &name) in &self.special_ports {
            put_u32(&mut out, which);
            put_u32(&mut out, name);
        }
        for &name in &self.registered_ports {
            put_u32(&mut out, name);
        }
        out
    }

    /// Restores a port namespace snapshot exported by
    /// [`Self::export_fork_port_state`].  Returns false (leaving the kernel
    /// unchanged) when the snapshot is malformed.
    pub fn import_fork_port_state(&mut self, bytes: &[u8]) -> bool {
        let Some(table) = decode_port_table(bytes) else {
            return false;
        };
        let Some((special_ports, registered_ports)) = decode_full(bytes) else {
            return false;
        };
        self.ports = table;
        self.special_ports = special_ports;
        self.registered_ports = registered_ports;
        true
    }
}

fn decode_full(
    bytes: &[u8],
) -> Option<(BTreeMap<u32, u32>, [u32; 3])> {
    let mut reader = Reader::new(bytes);
    if reader.u32()? != MAGIC || reader.u32()? != VERSION {
        return None;
    }
    let _next_name = reader.u32()?;
    let _next_object = reader.u64()?;
    let _node_id = reader.u64()?;
    let entry_count = reader.u32()? as usize;
    if entry_count > MAX_COUNT {
        return None;
    }
    for _ in 0..entry_count {
        let _ = reader.u32()?;
        let _ = reader.u64()?;
        let _ = reader.u32()?;
        let _ = reader.u32()?;
        let _ = reader.u8()?;
        let _ = reader.u8()?;
        let _ = reader.u32()?;
        let _ = reader.u8()?;
        let _ = reader.u8()?;
        if reader.bool()? {
            let _ = reader.u32()?;
            let _ = reader.u64()?;
        }
    }
    let object_count = reader.u32()? as usize;
    if object_count > MAX_COUNT {
        return None;
    }
    for _ in 0..object_count {
        let _ = reader.u64()?;
        let _ = reader.u8()?;
        let _ = reader.u32()?;
        let _ = reader.u32()?;
        let _ = reader.u8()?;
        let _ = reader.u8()?;
        let _ = reader.u8()?;
        let _ = reader.u64()?;
        let _ = reader.u64()?;
        let member_count = reader.u32()? as usize;
        if member_count > MAX_COUNT {
            return None;
        }
        for _ in 0..member_count {
            let _ = reader.u64()?;
        }
        let _ = reader.u64()?;
        let _ = reader.u32()?;
    }
    let pending_count = reader.u32()? as usize;
    if pending_count > MAX_COUNT {
        return None;
    }
    for _ in 0..pending_count {
        let _ = reader.u64()?;
    }
    let special_count = reader.u32()? as usize;
    if special_count > MAX_COUNT {
        return None;
    }
    let mut special_ports = BTreeMap::new();
    for _ in 0..special_count {
        special_ports.insert(reader.u32()?, reader.u32()?);
    }
    let mut registered_ports = [0u32; 3];
    for slot in &mut registered_ports {
        *slot = reader.u32()?;
    }
    if reader.remaining() != 0 {
        return None;
    }
    Some((special_ports, registered_ports))
}

fn decode_port_table(bytes: &[u8]) -> Option<PortTable> {
    let mut reader = Reader::new(bytes);
    if reader.u32()? != MAGIC || reader.u32()? != VERSION {
        return None;
    }
    let next_name = reader.u32()?;
    let next_object = reader.u64()?;
    let node_id = reader.u64()?;
    let entry_count = reader.u32()? as usize;
    if entry_count > MAX_COUNT {
        return None;
    }
    let mut entries = BTreeMap::new();
    for _ in 0..entry_count {
        let name = reader.u32()?;
        let object = reader.u64()?;
        let send = reader.u32()?;
        let send_once = reader.u32()?;
        let receive = reader.bool()?;
        let port_set = reader.bool()?;
        let dead_name = reader.u32()?;
        let pinned = reader.bool()?;
        let service_pinned = reader.bool()?;
        let dn_notify = if reader.bool()? {
            Some((reader.u32()?, reader.u64()?))
        } else {
            None
        };
        entries.insert(
            name,
            PortName {
                object,
                send,
                send_once,
                receive,
                port_set,
                dead_name,
                pinned,
                service_pinned,
                dn_notify,
            },
        );
    }
    let object_count = reader.u32()? as usize;
    if object_count > MAX_COUNT {
        return None;
    }
    let mut objects = BTreeMap::new();
    for _ in 0..object_count {
        let id = reader.u64()?;
        let kind = kind_from_code(reader.u8()?)?;
        let qlimit = reader.u32()?;
        let seqno = reader.u32()?;
        let dead = reader.bool()?;
        let guarded = reader.bool()?;
        let strict_guard = reader.bool()?;
        let guard = reader.u64()?;
        let context = reader.u64()?;
        let member_count = reader.u32()? as usize;
        if member_count > MAX_COUNT {
            return None;
        }
        let mut members = BTreeSet::new();
        for _ in 0..member_count {
            members.insert(reader.u64()?);
        }
        let gid = reader.u64()?;
        let owner_node = reader.u32()?;
        objects.insert(
            id,
            PortObject {
                kind,
                messages: VecDeque::new(),
                qlimit,
                seqno,
                dead,
                guarded,
                strict_guard,
                guard,
                context,
                pd_notify: None,
                ns_notify: None,
                mscount: 0,
                members,
                gid,
                owner_node,
            },
        );
    }
    let pending_count = reader.u32()? as usize;
    if pending_count > MAX_COUNT {
        return None;
    }
    let mut pending_dead_gids = Vec::with_capacity(pending_count);
    for _ in 0..pending_count {
        pending_dead_gids.push(reader.u64()?);
    }
    let mut gid_index = BTreeMap::new();
    for (&id, object) in &objects {
        if object.gid != 0 {
            gid_index.insert(object.gid, id);
        }
    }
    Some(PortTable {
        next_name,
        next_object,
        entries,
        objects,
        node_id,
        gid_index,
        pending_dead_gids,
    })
}
