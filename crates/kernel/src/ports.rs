//! Synthetic Mach port-name bookkeeping.
//!
//! M2 does not deliver Mach messages yet, but libSystem, libdispatch and
//! libplatform allocate, retain and release port names during startup. This
//! table hands out stable synthetic names for the well-known self ports and
//! unique dynamic names for reply/special-reply ports, port allocations, and
//! constructed ports. Message queues and port rights are a later layer.

use std::collections::BTreeSet;

use crate::abi::{
    KERN_INVALID_NAME, KERN_INVALID_RIGHT, KERN_INVALID_VALUE, KERN_SUCCESS, MACH_PORT_DEAD,
    MACH_PORT_NULL, MACH_PORT_RIGHT_DEAD_NAME, MACH_PORT_RIGHT_NUMBER, MACH_PORT_TYPE_SEND_RECEIVE,
};

/// Synthetic name of the host port (`host_self_trap`, -29).
pub const HOST_SELF_PORT: u32 = 0x0103;
/// Synthetic name of the task port (`task_self_trap`, -28).
pub const TASK_SELF_PORT: u32 = 0x0203;
/// Synthetic name of the current thread port (`thread_self_trap`, -27).
pub const THREAD_SELF_PORT: u32 = 0x0303;

/// First dynamic name handed out by `allocate`.
const FIRST_DYNAMIC_PORT: u32 = 0x1000;

/// The synthetic port namespace of the process.
#[derive(Debug, Clone)]
pub struct PortTable {
    next_name: u32,
    dynamic: BTreeSet<u32>,
}

impl Default for PortTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PortTable {
    pub fn new() -> Self {
        Self {
            next_name: FIRST_DYNAMIC_PORT,
            dynamic: BTreeSet::new(),
        }
    }

    /// Allocates a fresh, process-unique port name.
    pub fn allocate(&mut self) -> u32 {
        loop {
            let name = self.next_name;
            self.next_name = self.next_name.wrapping_add(1);
            if self.next_name < FIRST_DYNAMIC_PORT {
                self.next_name = FIRST_DYNAMIC_PORT;
            }
            if name == MACH_PORT_NULL
                || name == MACH_PORT_DEAD
                || is_well_known(name)
                || self.dynamic.contains(&name)
            {
                continue;
            }
            self.dynamic.insert(name);
            return name;
        }
    }

    /// True for the well-known self ports and every dynamic name currently
    /// held by the guest.
    pub fn is_valid(&self, name: u32) -> bool {
        is_well_known(name) || self.dynamic.contains(&name)
    }

    /// Releases a name if it is dynamic. Unknown names and the null/dead names
    /// are tolerated (the guest may release rights we never tracked), matching
    /// the forgiving behavior early userland depends on.
    pub fn deallocate(&mut self, name: u32) {
        if !is_well_known(name) {
            self.dynamic.remove(&name);
        }
    }

    /// Number of live dynamic names (diagnostics/tests).
    pub fn dynamic_count(&self) -> usize {
        self.dynamic.len()
    }

    /// `mach_port_mod_refs`: adjust user references. We do not track reference
    /// counts per right yet; any valid name (or the null name) succeeds.
    pub fn mod_refs(&mut self, name: u32, right: u32, delta: i32) -> u64 {
        if right >= MACH_PORT_RIGHT_NUMBER {
            return KERN_INVALID_RIGHT;
        }
        let _ = delta;
        if name == MACH_PORT_NULL {
            return KERN_SUCCESS;
        }
        if self.is_valid(name) {
            KERN_SUCCESS
        } else {
            KERN_INVALID_NAME
        }
    }

    /// `mach_port_insert_right`: validate the destination name and right.
    pub fn insert_right(&mut self, name: u32, _poly: u32, _poly_poly: u32) -> u64 {
        if self.is_valid(name) {
            KERN_SUCCESS
        } else {
            KERN_INVALID_NAME
        }
    }

    /// `mach_port_allocate`: allocate a name for `right`.
    pub fn allocate_with_right(&mut self, right: u32) -> Result<u32, u64> {
        if right > MACH_PORT_RIGHT_DEAD_NAME {
            return Err(KERN_INVALID_VALUE);
        }
        Ok(self.allocate())
    }

    /// Approximate port type bits for `_kernelrpc_mach_port_type_trap`.
    pub fn port_type(&self, name: u32) -> Result<u32, u64> {
        if name == MACH_PORT_NULL {
            Ok(0)
        } else if self.is_valid(name) {
            Ok(MACH_PORT_TYPE_SEND_RECEIVE)
        } else {
            Err(KERN_INVALID_NAME)
        }
    }
}

fn is_well_known(name: u32) -> bool {
    matches!(name, HOST_SELF_PORT | TASK_SELF_PORT | THREAD_SELF_PORT)
}
