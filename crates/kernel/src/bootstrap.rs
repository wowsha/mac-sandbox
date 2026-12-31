//! Mach bootstrap name-service registry.
//!
//! In real macOS the bootstrap namespace is served by launchd over Mach
//! messages. This module is the in-kernel seat for that name service: it
//! stores named service ports per `(uid, session)` scope, hands out fresh
//! synthetic Mach send-right names for lookups through [`PortTable`], and
//! models the MIG routine shapes used by libxpc/launchd clients so the future
//! `mach_msg`/MIG dispatch layer can forward bootstrap requests here.
//!
//! It is deliberately additive: no existing Mach trap dispatch is changed;
//! the Mach IPC agent can call [`BootstrapRegistry::dispatch`] (or the
//! individual `register`/`check_in`/`look_up` methods) once message delivery
//! exists.
//!
//! Status values follow Apple's `mach/bootstrap.h` `bootstrap_status_t`
//! (`BOOTSTRAP_SUCCESS` 0, 1100-1108 errors). `BOOTSTRAP_BAD_SERVICE` is also
//! returned for a null/dead service port (`BOOTSTRAP_PORT_NULL` alias).

use std::collections::BTreeMap;

use crate::abi::{MACH_PORT_DEAD, MACH_PORT_NULL};
use crate::ports::PortTable;

/// `BOOTSTRAP_MAX_NAME_LEN`: size of `name_t` including the NUL terminator.
pub const BOOTSTRAP_MAX_NAME_LEN: usize = 128;

pub const BOOTSTRAP_SUCCESS: u64 = 0;
pub const BOOTSTRAP_NOT_PRIVILEGED: u64 = 1100;
pub const BOOTSTRAP_NAME_IN_USE: u64 = 1101;
pub const BOOTSTRAP_UNKNOWN_SERVICE: u64 = 1102;
pub const BOOTSTRAP_SERVICE_ACTIVE: u64 = 1103;
pub const BOOTSTRAP_BAD_COUNT: u64 = 1104;
pub const BOOTSTRAP_NO_MEMORY: u64 = 1105;
pub const BOOTSTRAP_NOT_SUPPORTED: u64 = 1106;
pub const BOOTSTRAP_BAD_SERVICE: u64 = 1107;
pub const BOOTSTRAP_BAD_SUBSET: u64 = 1108;
/// Alias for the error returned when a service port is null/dead.
pub const BOOTSTRAP_PORT_NULL: u64 = BOOTSTRAP_BAD_SERVICE;

/// Conventional launchd bootstrap MIG routine ids. Replies use `id + 100`.
pub const BOOTSTRAP_MIG_REGISTER: u64 = 100;
pub const BOOTSTRAP_MIG_UNREGISTER: u64 = 101;
pub const BOOTSTRAP_MIG_LOOK_UP: u64 = 102;
pub const BOOTSTRAP_MIG_CHECK_IN: u64 = 103;
pub const BOOTSTRAP_MIG_GET_PPID: u64 = 104;
pub const BOOTSTRAP_MIG_LOOK_UP2: u64 = 105;
pub const BOOTSTRAP_MIG_CHECK_IN2: u64 = 106;
pub const BOOTSTRAP_MIG_GET_PPID2: u64 = 107;
pub const BOOTSTRAP_MIG_LOOK_UP3: u64 = 108;
pub const BOOTSTRAP_MIG_REPLY_ID_OFFSET: u64 = 100;

/// Plausible lookup names that can be seeded as placeholder services for
/// early XPC/libsystem_info probes (not registered automatically).
pub const WELL_KNOWN_SYSTEM_SERVICES: &[&str] = &[
    "com.apple.system.notification_center",
    "com.apple.system.logger",
    "com.apple.system.DirectoryService",
    "com.apple.system.distributed_notifications",
    "com.apple.system.Security",
];

/// Bootstrap namespace scope: services are visible per user and per audit
/// session (the system bootstrap domain is `uid = 0, session_id = 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct BootstrapScope {
    pub uid: u32,
    pub session_id: u32,
}

impl BootstrapScope {
    pub const fn new(uid: u32, session_id: u32) -> Self {
        Self { uid, session_id }
    }

    /// The system/root bootstrap domain.
    pub const fn system() -> Self {
        Self {
            uid: 0,
            session_id: 0,
        }
    }
}

type BootstrapKey = (u32, u32, String);

/// A registered service entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapService {
    pub name: String,
    /// Service port name (receive right owner's synthetic name or the
    /// registered send-right target).
    pub port: u32,
    /// Owner/bootstrap domain of the registration.
    pub owner_uid: u32,
    pub session_id: u32,
    /// Process that registered / checked in the service (`get_ppid`).
    pub pid: i32,
    /// Monotonic registration generation, bumped on replace.
    pub generation: u64,
    /// True once the service checked in a receive right (vs. a placeholder
    /// registered by the bootstrap domain / launchd).
    pub checked_in: bool,
}

/// Result of handling one bootstrap MIG routine shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootstrapReply {
    /// Reply message id (`routine + BOOTSTRAP_MIG_REPLY_ID_OFFSET` on
    /// success/error; the Mach MIG layer fills the rest of the header).
    pub routine: u64,
    /// `bootstrap_status_t` / `kern_return_t` value.
    pub status: u64,
    /// Out port name for look_up/check_in routines (`MACH_PORT_NULL` on error).
    pub port: u32,
    /// Out pid for `get_ppid*` (`0` on error).
    pub pid: i32,
}

/// Per-process view of the bootstrap name service.
#[derive(Debug, Clone, Default)]
pub struct BootstrapRegistry {
    services: BTreeMap<BootstrapKey, BootstrapService>,
    next_generation: u64,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < BOOTSTRAP_MAX_NAME_LEN
        && !name.as_bytes().contains(&0)
}

impl BootstrapRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn key(scope: BootstrapScope, name: &str) -> BootstrapKey {
        (scope.uid, scope.session_id, name.to_string())
    }

    /// Number of registered names across all scopes (diagnostics/tests).
    pub fn len(&self) -> usize {
        self.services.len()
    }

    /// True when no service is registered in any scope.
    pub fn is_empty(&self) -> bool {
        self.services.is_empty()
    }

    /// Looks up a service entry without allocating a port name.
    pub fn service(&self, scope: BootstrapScope, name: &str) -> Option<&BootstrapService> {
        self.services.get(&Self::key(scope, name))
    }

    /// Low-level insert. When `replace` is false an existing name yields
    /// `BOOTSTRAP_NAME_IN_USE`.
    fn insert(
        &mut self,
        scope: BootstrapScope,
        name: &str,
        port: u32,
        pid: i32,
        checked_in: bool,
        replace: bool,
    ) -> u64 {
        if !valid_name(name) {
            return BOOTSTRAP_BAD_SERVICE;
        }
        if port == MACH_PORT_NULL || port == MACH_PORT_DEAD {
            return BOOTSTRAP_BAD_SERVICE;
        }
        let key = Self::key(scope, name);
        if self.services.contains_key(&key) && !replace {
            return BOOTSTRAP_NAME_IN_USE;
        }
        self.next_generation = self.next_generation.saturating_add(1);
        self.services.insert(
            key,
            BootstrapService {
                name: name.to_string(),
                port,
                owner_uid: scope.uid,
                session_id: scope.session_id,
                pid,
                generation: self.next_generation,
                checked_in,
            },
        );
        BOOTSTRAP_SUCCESS
    }

    /// `bootstrap_register(bp, name, port)`: registers a service port under
    /// `name` in `scope`. Fails with `BOOTSTRAP_NAME_IN_USE` if the name is
    /// already taken; use [`Self::register_replace`] for launchd-style
    /// replacement.
    pub fn register(
        &mut self,
        scope: BootstrapScope,
        name: &str,
        port: u32,
        pid: i32,
    ) -> u64 {
        self.insert(scope, name, port, pid, false, false)
    }

    /// Replaces (or creates) a service registration in `scope`, e.g. when the
    /// bootstrap domain updates a placeholder with the real service port.
    pub fn register_replace(
        &mut self,
        scope: BootstrapScope,
        name: &str,
        port: u32,
        pid: i32,
    ) -> u64 {
        self.insert(scope, name, port, pid, false, true)
    }

    /// Removes a registration. Returns `BOOTSTRAP_UNKNOWN_SERVICE` if absent.
    pub fn unregister(&mut self, scope: BootstrapScope, name: &str) -> u64 {
        if !valid_name(name) {
            return BOOTSTRAP_BAD_SERVICE;
        }
        match self.services.remove(&Self::key(scope, name)) {
            Some(_) => BOOTSTRAP_SUCCESS,
            None => BOOTSTRAP_UNKNOWN_SERVICE,
        }
    }

    /// `bootstrap_check_in(bp, name, &port)`: a service checks in its receive
    /// port. If the name is already actively checked in, returns
    /// `BOOTSTRAP_SERVICE_ACTIVE`. An existing placeholder registration is
    /// upgraded in place.
    pub fn check_in(
        &mut self,
        scope: BootstrapScope,
        name: &str,
        port: u32,
        pid: i32,
    ) -> u64 {
        if !valid_name(name) {
            return BOOTSTRAP_BAD_SERVICE;
        }
        if port == MACH_PORT_NULL || port == MACH_PORT_DEAD {
            return BOOTSTRAP_BAD_SERVICE;
        }
        let key = Self::key(scope, name);
        if let Some(existing) = self.services.get(&key)
            && existing.checked_in
        {
            return BOOTSTRAP_SERVICE_ACTIVE;
        }
        self.insert(scope, name, port, pid, true, true)
    }

    /// Convenience for the MIG path: allocates a fresh synthetic receive port
    /// name via `ports` and checks the service in with it. Returns
    /// `(status, port)`; `port` is `MACH_PORT_NULL` on failure.
    pub fn check_in_alloc(
        &mut self,
        scope: BootstrapScope,
        name: &str,
        ports: &mut PortTable,
        pid: i32,
    ) -> (u64, u32) {
        if !valid_name(name) {
            return (BOOTSTRAP_BAD_SERVICE, MACH_PORT_NULL);
        }
        if let Some(existing) = self.service(scope, name)
            && existing.checked_in
        {
            return (BOOTSTRAP_SERVICE_ACTIVE, MACH_PORT_NULL);
        }
        let port = ports.allocate();
        let status = self.check_in(scope, name, port, pid);
        if status == BOOTSTRAP_SUCCESS {
            ports.pin_service_receive(port);
            (status, port)
        } else {
            ports.deallocate(port);
            (status, MACH_PORT_NULL)
        }
    }

    /// `bootstrap_look_up(bp, name, &port)`: returns a fresh synthetic send
    /// right name allocated from `ports` for the service, or
    /// `BOOTSTRAP_UNKNOWN_SERVICE`.
    pub fn look_up(
        &mut self,
        scope: BootstrapScope,
        name: &str,
        ports: &mut PortTable,
    ) -> Result<u32, u64> {
        if !valid_name(name) {
            return Err(BOOTSTRAP_BAD_SERVICE);
        }
        let Some(entry) = self.services.get(&Self::key(scope, name)) else {
            return Err(BOOTSTRAP_UNKNOWN_SERVICE);
        };
        if entry.port == MACH_PORT_NULL || entry.port == MACH_PORT_DEAD {
            return Err(BOOTSTRAP_BAD_SERVICE);
        }
        Ok(ports.allocate())
    }

    /// `bootstrap_look_up2(bp, name, &port, target_pid, flags)`: currently
    /// the local process is the only target, so this is equivalent to
    /// [`Self::look_up`]. `target_pid`/`flags` are accepted for MIG shape
    /// compatibility.
    pub fn look_up2(
        &mut self,
        scope: BootstrapScope,
        name: &str,
        _target_pid: i32,
        _flags: u64,
        ports: &mut PortTable,
    ) -> Result<u32, u64> {
        self.look_up(scope, name, ports)
    }

    /// `bootstrap_get_ppid(bp, name, &ppid)`: reports the pid that
    /// registered/checked in the service.
    pub fn get_ppid(&self, scope: BootstrapScope, name: &str) -> Result<i32, u64> {
        if !valid_name(name) {
            return Err(BOOTSTRAP_BAD_SERVICE);
        }
        self.services
            .get(&Self::key(scope, name))
            .map(|entry| entry.pid)
            .ok_or(BOOTSTRAP_UNKNOWN_SERVICE)
    }

    /// Pre-registers placeholder services with fresh synthetic ports so a
    /// future XPC lookup finds a well-known name instead of failing. Returns
    /// the number of newly registered names (existing names are untouched).
    pub fn register_placeholders(
        &mut self,
        scope: BootstrapScope,
        ports: &mut PortTable,
        pid: i32,
    ) -> usize {
        let mut added = 0usize;
        for name in WELL_KNOWN_SYSTEM_SERVICES {
            if self.services.contains_key(&Self::key(scope, name)) {
                continue;
            }
            let port = ports.allocate();
            if self.register(scope, name, port, pid) == BOOTSTRAP_SUCCESS {
                added += 1;
            } else {
                ports.deallocate(port);
            }
        }
        added
    }

    /// Handles one bootstrap MIG routine shape. The future `mach_msg`/MIG
    /// dispatch calls this with the request routine id, decoded service name,
    /// input port (for register/check_in) and caller identity.
    pub fn dispatch(
        &mut self,
        routine: u64,
        scope: BootstrapScope,
        name: &str,
        port_in: u32,
        ports: &mut PortTable,
        caller_pid: i32,
    ) -> BootstrapReply {
        let reply_routine = routine.saturating_add(BOOTSTRAP_MIG_REPLY_ID_OFFSET);
        let mut reply = BootstrapReply {
            routine: reply_routine,
            status: BOOTSTRAP_NOT_SUPPORTED,
            port: MACH_PORT_NULL,
            pid: 0,
        };
        match routine {
            BOOTSTRAP_MIG_REGISTER => {
                reply.status = self.register(scope, name, port_in, caller_pid);
            }
            BOOTSTRAP_MIG_UNREGISTER => {
                reply.status = self.unregister(scope, name);
            }
            BOOTSTRAP_MIG_LOOK_UP | BOOTSTRAP_MIG_LOOK_UP2 | BOOTSTRAP_MIG_LOOK_UP3 => {
                match self.look_up(scope, name, ports) {
                    Ok(port) => {
                        reply.status = BOOTSTRAP_SUCCESS;
                        reply.port = port;
                    }
                    Err(status) => reply.status = status,
                }
            }
            BOOTSTRAP_MIG_CHECK_IN | BOOTSTRAP_MIG_CHECK_IN2 => {
                let (status, port) = if port_in != 0 {
                    let status = self.check_in(scope, name, port_in, caller_pid);
                    if status == BOOTSTRAP_SUCCESS {
                        ports.pin_service_receive(port_in);
                    }
                    (status, port_in)
                } else {
                    self.check_in_alloc(scope, name, ports, caller_pid)
                };
                reply.status = status;
                if status == BOOTSTRAP_SUCCESS {
                    reply.port = port;
                }
            }
            BOOTSTRAP_MIG_GET_PPID | BOOTSTRAP_MIG_GET_PPID2 => {
                match self.get_ppid(scope, name) {
                    Ok(pid) => {
                        reply.status = BOOTSTRAP_SUCCESS;
                        reply.pid = pid;
                    }
                    Err(status) => reply.status = status,
                }
            }
            _ => {}
        }
        reply
    }
}

impl crate::Kernel {
    /// Task bootstrap special port (`TASK_BOOTSTRAP_PORT == 4`) gid, if set.
    pub fn task_bootstrap_gid(&self) -> Option<u64> {
        self.special_ports
            .get(&4)
            .and_then(|name| self.ports.object_gid(*name))
    }

    /// Ensures this task has a bootstrap port (a receive right owned by this
    /// process when none was inherited) and returns its gid.
    ///
    /// When a cross-process bridge is installed and launchd has published its
    /// root bootstrap port, prefer that port (matching macOS, where children
    /// inherit launchd's bootstrap send right) instead of creating a private
    /// receive right in the parent.
    pub fn ensure_task_bootstrap_port(&mut self) -> u64 {
        if let Some(gid) = self.task_bootstrap_gid() {
            return gid;
        }
        if let Some(gid) = self.bridge_root_bootstrap_gid() {
            let name = self.set_task_bootstrap_gid(gid);
            if name != MACH_PORT_NULL {
                return gid;
            }
        }
        let port = self.ports.allocate();
        let gid = self.ports.object_gid(port).unwrap_or(0);
        self.special_ports.insert(4, port);
        gid
    }

    /// Installs an inherited bootstrap port (send right to a gid owned by
    /// launchd/parent) as this task's `TASK_BOOTSTRAP_PORT`.
    pub fn inherit_task_bootstrap_gid(&mut self, gid: u64) {
        if gid == 0 {
            return;
        }
        let name = self
            .ports
            .materialize_right_for_gid(gid, crate::abi::MACH_MSG_TYPE_COPY_SEND)
            .unwrap_or(MACH_PORT_NULL);
        if name != MACH_PORT_NULL {
            self.special_ports.insert(4, name);
        }
    }

    /// Sets the task bootstrap port to a send right for `gid` and returns the
    /// local name (used by tests/spawn inheritance helpers).
    pub fn set_task_bootstrap_gid(&mut self, gid: u64) -> u32 {
        if gid == 0 {
            return MACH_PORT_NULL;
        }
        let name = self
            .ports
            .materialize_right_for_gid(gid, crate::abi::MACH_MSG_TYPE_COPY_SEND)
            .unwrap_or(MACH_PORT_NULL);
        if name != MACH_PORT_NULL {
            self.special_ports.insert(4, name);
        }
        name
    }

    /// Installs a standalone process-local bootstrap port and publishes it as
    /// the first slot of the task port stash returned by `mach_ports_lookup3`
    /// (MIG 3404). Real launchd does this with `mach_ports_register` before
    /// exec so `xpcproxy`/libxpc jobs find their bootstrap port; standalone
    /// daemon runs need the same shape to reach the synthetic bootstrap MIG
    /// service and the broker-backed name registry. Returns the local
    /// bootstrap port name (never `MACH_PORT_NULL` when allocation succeeds).
    pub fn install_standalone_bootstrap_ports(&mut self) -> u32 {
        self.ensure_task_bootstrap_port();
        let port = self
            .special_ports
            .get(&4)
            .copied()
            .unwrap_or(MACH_PORT_NULL);
        if port != MACH_PORT_NULL {
            self.registered_ports[0] = port;
        }
        port
    }

    /// Exports the three `mach_ports_register` stash entries as global port
    /// gids (0 for empty/invalid slots) for a child worker launch descriptor.
    pub fn registered_port_gids(&self) -> [u64; 3] {
        let mut out = [0u64; 3];
        for (slot, &name) in self.registered_ports.iter().enumerate() {
            if name != 0 && self.ports.is_valid(name) {
                out[slot] = self.ports.object_gid(name).unwrap_or(0);
            }
        }
        out
    }

    /// Materializes inherited `mach_ports_register` stash ports from global
    /// gids into this child kernel, giving each slot a local send-right name
    /// that `mach_ports_lookup3` (3404) returns to xpcproxy/daemons.
    pub fn inherit_registered_port_gids(&mut self, gids: [u64; 3]) {
        let mut names = [0u32; 3];
        for (slot, &gid) in gids.iter().enumerate() {
            if gid == 0 {
                continue;
            }
            if let Ok(name) = self
                .ports
                .materialize_right_for_gid(gid, crate::abi::MACH_MSG_TYPE_COPY_SEND)
            {
                names[slot] = name;
            }
        }
        self.registered_ports = names;
    }

    /// Registers a service port in this process's bootstrap scope.
    pub fn bootstrap_register(&mut self, name: &str, port: u32) -> u64 {
        let scope = self.bootstrap_scope();
        let pid = self.pid;
        if self.has_mach_bridge() {
            let gid = match self.ports.object_gid(port) {
                Some(gid)
                    if gid != 0
                        && port != MACH_PORT_NULL
                        && port != MACH_PORT_DEAD
                        && self.ports.is_valid(port) =>
                {
                    gid
                }
                _ => return crate::bootstrap::BOOTSTRAP_BAD_SERVICE,
            };
            let request = crate::mach_bridge::BootstrapRequest {
                op: crate::mach_bridge::BootstrapOp::Register,
                scope_uid: scope.uid,
                session_id: scope.session_id,
                name: name.to_string(),
                gid,
                caller_pid: pid,
                target_pid: 0,
                flags: 0,
            };
            return self
                .bridge_bootstrap(request)
                .map(|r| r.status)
                .unwrap_or(crate::bootstrap::BOOTSTRAP_UNKNOWN_SERVICE);
        }
        self.bootstrap.register(scope, name, port, pid)
    }

    /// Looks up a service, returning a fresh synthetic Mach port name from
    /// the kernel port table.
    pub fn bootstrap_look_up(&mut self, name: &str) -> Result<u32, u64> {
        let scope = self.bootstrap_scope();
        if self.has_mach_bridge() {
            let request = crate::mach_bridge::BootstrapRequest {
                op: crate::mach_bridge::BootstrapOp::LookUp,
                scope_uid: scope.uid,
                session_id: scope.session_id,
                name: name.to_string(),
                gid: 0,
                caller_pid: self.pid,
                target_pid: 0,
                flags: 0,
            };
            let response = self
                .bridge_bootstrap(request)
                .unwrap_or_default();
            if response.status != crate::bootstrap::BOOTSTRAP_SUCCESS {
                return Err(response.status);
            }
            if response.gid == 0 {
                return Err(crate::bootstrap::BOOTSTRAP_UNKNOWN_SERVICE);
            }
            return self
                .ports
                .materialize_right_for_gid(response.gid, crate::abi::MACH_MSG_TYPE_COPY_SEND)
                .map_err(|_| crate::bootstrap::BOOTSTRAP_UNKNOWN_SERVICE);
        }
        self.bootstrap.look_up(scope, name, &mut self.ports)
    }

    /// Checks in a service with the given port (or allocates one with
    /// [`Self::bootstrap_check_in_alloc`]).
    pub fn bootstrap_check_in(&mut self, name: &str, port: u32) -> u64 {
        let scope = self.bootstrap_scope();
        let pid = self.pid;
        let status = if self.has_mach_bridge() {
            let gid = match self.ports.object_gid(port) {
                Some(gid)
                    if gid != 0
                        && port != MACH_PORT_NULL
                        && port != MACH_PORT_DEAD
                        && self.ports.is_valid(port) =>
                {
                    gid
                }
                _ => return crate::bootstrap::BOOTSTRAP_BAD_SERVICE,
            };
            let request = crate::mach_bridge::BootstrapRequest {
                op: crate::mach_bridge::BootstrapOp::CheckIn,
                scope_uid: scope.uid,
                session_id: scope.session_id,
                name: name.to_string(),
                gid,
                caller_pid: pid,
                target_pid: 0,
                flags: 0,
            };
            self.bridge_bootstrap(request)
                .map(|r| r.status)
                .unwrap_or(crate::bootstrap::BOOTSTRAP_UNKNOWN_SERVICE)
        } else {
            self.bootstrap.check_in(scope, name, port, pid)
        };
        if status == BOOTSTRAP_SUCCESS {
            self.ports.pin_service_receive(port);
        }
        status
    }

    /// Checks in a service with a freshly allocated synthetic receive port.
    pub fn bootstrap_check_in_alloc(&mut self, name: &str) -> (u64, u32) {
        let scope = self.bootstrap_scope();
        let pid = self.pid;
        if self.has_mach_bridge() {
            let port = self.ports.allocate();
            let gid = self.ports.object_gid(port).unwrap_or(0);
            let request = crate::mach_bridge::BootstrapRequest {
                op: crate::mach_bridge::BootstrapOp::CheckIn,
                scope_uid: scope.uid,
                session_id: scope.session_id,
                name: name.to_string(),
                gid,
                caller_pid: pid,
                target_pid: 0,
                flags: 0,
            };
            let status = self
                .bridge_bootstrap(request)
                .map(|r| r.status)
                .unwrap_or(crate::bootstrap::BOOTSTRAP_UNKNOWN_SERVICE);
            if status == crate::bootstrap::BOOTSTRAP_SUCCESS {
                self.ports.pin_service_receive(port);
                return (status, port);
            }
            self.ports.deallocate(port);
            return (status, MACH_PORT_NULL);
        }
        let (status, port) = self
            .bootstrap
            .check_in_alloc(scope, name, &mut self.ports, pid);
        if status == BOOTSTRAP_SUCCESS {
            self.ports.pin_service_receive(port);
        }
        (status, port)
    }

    /// Registers the placeholder well-known system service names in this
    /// process's bootstrap scope (returns the number newly added).
    pub fn bootstrap_register_placeholders(&mut self) -> usize {
        let scope = self.bootstrap_scope();
        let pid = self.pid;
        self.bootstrap
            .register_placeholders(scope, &mut self.ports, pid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_lookup_duplicate_replace_and_unknown() {
        let mut registry = BootstrapRegistry::new();
        let mut ports = PortTable::new();
        let scope = BootstrapScope::new(501, 100);

        assert_eq!(
            registry.look_up(scope, "com.example.missing", &mut ports),
            Err(BOOTSTRAP_UNKNOWN_SERVICE)
        );
        assert_eq!(
            registry.unregister(scope, "com.example.missing"),
            BOOTSTRAP_UNKNOWN_SERVICE
        );

        let svc = ports.allocate();
        assert_eq!(
            registry.register(scope, "com.example.svc", svc, 42),
            BOOTSTRAP_SUCCESS
        );
        assert_eq!(registry.len(), 1);
        assert!(!registry.is_empty());
        let entry = registry.service(scope, "com.example.svc").expect("entry");
        assert_eq!(entry.port, svc);
        assert_eq!(entry.pid, 42);
        assert!(!entry.checked_in);
        let gen_before = entry.generation;

        let looked_up = registry
            .look_up(scope, "com.example.svc", &mut ports)
            .expect("lookup");
        assert!(ports.is_valid(looked_up));
        assert_ne!(looked_up, svc);
        let looked_up_again = registry
            .look_up(scope, "com.example.svc", &mut ports)
            .expect("second lookup");
        assert_ne!(looked_up_again, looked_up);

        // Duplicate registration is rejected; replace succeeds and bumps the
        // generation.
        let other = ports.allocate();
        assert_eq!(
            registry.register(scope, "com.example.svc", other, 43),
            BOOTSTRAP_NAME_IN_USE
        );
        assert_eq!(
            registry.register_replace(scope, "com.example.svc", other, 43),
            BOOTSTRAP_SUCCESS
        );
        let entry = registry.service(scope, "com.example.svc").expect("entry");
        assert_eq!(entry.port, other);
        assert_eq!(entry.pid, 43);
        assert!(entry.generation > gen_before);

        assert_eq!(registry.get_ppid(scope, "com.example.svc"), Ok(43));
        assert_eq!(
            registry.get_ppid(scope, "com.example.missing"),
            Err(BOOTSTRAP_UNKNOWN_SERVICE)
        );

        assert_eq!(registry.unregister(scope, "com.example.svc"), BOOTSTRAP_SUCCESS);
        assert_eq!(
            registry.look_up(scope, "com.example.svc", &mut ports),
            Err(BOOTSTRAP_UNKNOWN_SERVICE)
        );
        assert_eq!(
            registry.unregister(scope, "com.example.svc"),
            BOOTSTRAP_UNKNOWN_SERVICE
        );
    }

    #[test]
    fn invalid_names_and_ports_are_rejected() {
        let mut registry = BootstrapRegistry::new();
        let mut ports = PortTable::new();
        let scope = BootstrapScope::system();
        let svc = ports.allocate();

        assert_eq!(
            registry.register(scope, "", svc, 1),
            BOOTSTRAP_BAD_SERVICE
        );
        let long_name = "a".repeat(BOOTSTRAP_MAX_NAME_LEN);
        assert_eq!(
            registry.register(scope, &long_name, svc, 1),
            BOOTSTRAP_BAD_SERVICE
        );
        assert_eq!(
            registry.register(scope, "bad\0name", svc, 1),
            BOOTSTRAP_BAD_SERVICE
        );
        assert_eq!(
            registry.register(scope, "com.example.null", MACH_PORT_NULL, 1),
            BOOTSTRAP_BAD_SERVICE
        );
        assert_eq!(
            registry.register(scope, "com.example.dead", MACH_PORT_DEAD, 1),
            BOOTSTRAP_BAD_SERVICE
        );
        assert_eq!(
            registry.look_up(scope, "", &mut ports),
            Err(BOOTSTRAP_BAD_SERVICE)
        );
        assert_eq!(
            registry.get_ppid(scope, &long_name),
            Err(BOOTSTRAP_BAD_SERVICE)
        );
        assert_eq!(
            registry.unregister(scope, ""),
            BOOTSTRAP_BAD_SERVICE
        );
        assert_eq!(BOOTSTRAP_PORT_NULL, BOOTSTRAP_BAD_SERVICE);
    }

    #[test]
    fn check_in_semantics_and_ppid() {
        let mut registry = BootstrapRegistry::new();
        let mut ports = PortTable::new();
        let scope = BootstrapScope::new(501, 7);

        let (status, port) = registry.check_in_alloc(scope, "com.example.server", &mut ports, 77);
        assert_eq!(status, BOOTSTRAP_SUCCESS);
        assert_ne!(port, MACH_PORT_NULL);
        assert!(ports.is_valid(port));
        let entry = registry.service(scope, "com.example.server").expect("entry");
        assert!(entry.checked_in);
        assert_eq!(entry.port, port);
        assert_eq!(registry.get_ppid(scope, "com.example.server"), Ok(77));

        // A second check_in for an active service reports SERVICE_ACTIVE.
        let (status, port2) =
            registry.check_in_alloc(scope, "com.example.server", &mut ports, 78);
        assert_eq!(status, BOOTSTRAP_SERVICE_ACTIVE);
        assert_eq!(port2, MACH_PORT_NULL);
        let other = ports.allocate();
        assert_eq!(
            registry.check_in(scope, "com.example.server", other, 78),
            BOOTSTRAP_SERVICE_ACTIVE
        );
        assert_eq!(registry.get_ppid(scope, "com.example.server"), Ok(77));

        // A placeholder registration can be upgraded by check_in.
        let placeholder = ports.allocate();
        assert_eq!(
            registry.register(scope, "com.example.later", placeholder, 1),
            BOOTSTRAP_SUCCESS
        );
        let real = ports.allocate();
        assert_eq!(
            registry.check_in(scope, "com.example.later", real, 99),
            BOOTSTRAP_SUCCESS
        );
        let entry = registry.service(scope, "com.example.later").expect("entry");
        assert!(entry.checked_in);
        assert_eq!(entry.port, real);
        assert_eq!(registry.get_ppid(scope, "com.example.later"), Ok(99));

        assert_eq!(
            registry.check_in(scope, "com.example.bad", MACH_PORT_NULL, 1),
            BOOTSTRAP_BAD_SERVICE
        );
        let looked_up = registry
            .look_up(scope, "com.example.server", &mut ports)
            .expect("lookup after check_in");
        assert!(ports.is_valid(looked_up));
    }

    #[test]
    fn namespaces_are_isolated_per_user_and_session() {
        let mut registry = BootstrapRegistry::new();
        let mut ports = PortTable::new();
        let a = BootstrapScope::new(501, 1);
        let b = BootstrapScope::new(502, 1);
        let c = BootstrapScope::new(501, 2);

        let pa = ports.allocate();
        let pb = ports.allocate();
        assert_eq!(
            registry.register(a, "com.example.shared", pa, 10),
            BOOTSTRAP_SUCCESS
        );
        assert_eq!(
            registry.register(b, "com.example.shared", pb, 20),
            BOOTSTRAP_SUCCESS
        );
        assert_eq!(
            registry.look_up(c, "com.example.shared", &mut ports),
            Err(BOOTSTRAP_UNKNOWN_SERVICE)
        );

        let pc = ports.allocate();
        assert_eq!(
            registry.register(c, "com.example.shared", pc, 30),
            BOOTSTRAP_SUCCESS
        );
        assert_eq!(registry.service(a, "com.example.shared").unwrap().port, pa);
        assert_eq!(registry.service(b, "com.example.shared").unwrap().port, pb);
        assert_eq!(registry.service(c, "com.example.shared").unwrap().port, pc);
        assert_eq!(registry.get_ppid(a, "com.example.shared"), Ok(10));
        assert_eq!(registry.get_ppid(b, "com.example.shared"), Ok(20));
        assert_eq!(registry.get_ppid(c, "com.example.shared"), Ok(30));

        // Unregistering one scope leaves the others intact.
        assert_eq!(
            registry.unregister(a, "com.example.shared"),
            BOOTSTRAP_SUCCESS
        );
        assert_eq!(
            registry.look_up(a, "com.example.shared", &mut ports),
            Err(BOOTSTRAP_UNKNOWN_SERVICE)
        );
        assert!(registry.look_up(b, "com.example.shared", &mut ports).is_ok());
    }

    #[test]
    fn mig_routine_dispatch_shapes() {
        let mut registry = BootstrapRegistry::new();
        let mut ports = PortTable::new();
        let scope = BootstrapScope::new(501, 9);
        let svc = ports.allocate();

        let reply = registry.dispatch(
            BOOTSTRAP_MIG_REGISTER,
            scope,
            "com.example.mig",
            svc,
            &mut ports,
            55,
        );
        assert_eq!(reply.routine, BOOTSTRAP_MIG_REGISTER + 100);
        assert_eq!(reply.status, BOOTSTRAP_SUCCESS);
        assert_eq!(reply.port, MACH_PORT_NULL);

        for routine in [
            BOOTSTRAP_MIG_LOOK_UP,
            BOOTSTRAP_MIG_LOOK_UP2,
            BOOTSTRAP_MIG_LOOK_UP3,
        ] {
            let reply =
                registry.dispatch(routine, scope, "com.example.mig", 0, &mut ports, 55);
            assert_eq!(reply.status, BOOTSTRAP_SUCCESS);
            assert!(ports.is_valid(reply.port));
        }

        let reply = registry.dispatch(
            BOOTSTRAP_MIG_GET_PPID,
            scope,
            "com.example.mig",
            0,
            &mut ports,
            55,
        );
        assert_eq!(reply.status, BOOTSTRAP_SUCCESS);
        assert_eq!(reply.pid, 55);
        let reply = registry.dispatch(
            BOOTSTRAP_MIG_GET_PPID2,
            scope,
            "com.example.mig",
            0,
            &mut ports,
            55,
        );
        assert_eq!(reply.status, BOOTSTRAP_SUCCESS);
        assert_eq!(reply.pid, 55);

        let reply = registry.dispatch(
            BOOTSTRAP_MIG_CHECK_IN,
            scope,
            "com.example.mig.server",
            0,
            &mut ports,
            66,
        );
        assert_eq!(reply.status, BOOTSTRAP_SUCCESS);
        assert!(ports.is_valid(reply.port));
        let reply = registry.dispatch(
            BOOTSTRAP_MIG_CHECK_IN2,
            scope,
            "com.example.mig.server",
            0,
            &mut ports,
            66,
        );
        assert_eq!(reply.status, BOOTSTRAP_SERVICE_ACTIVE);
        assert_eq!(reply.port, MACH_PORT_NULL);

        let reply = registry.dispatch(
            BOOTSTRAP_MIG_UNREGISTER,
            scope,
            "com.example.mig",
            0,
            &mut ports,
            55,
        );
        assert_eq!(reply.status, BOOTSTRAP_SUCCESS);
        let reply = registry.dispatch(
            BOOTSTRAP_MIG_LOOK_UP,
            scope,
            "com.example.mig",
            0,
            &mut ports,
            55,
        );
        assert_eq!(reply.status, BOOTSTRAP_UNKNOWN_SERVICE);
        assert_eq!(reply.port, MACH_PORT_NULL);

        let reply = registry.dispatch(999, scope, "com.example.mig", 0, &mut ports, 55);
        assert_eq!(reply.status, BOOTSTRAP_NOT_SUPPORTED);
        assert_eq!(reply.routine, 999 + 100);
        assert_eq!(reply.port, MACH_PORT_NULL);
        assert_eq!(reply.pid, 0);
    }

    #[test]
    fn placeholder_system_services_are_optional() {
        let mut registry = BootstrapRegistry::new();
        let mut ports = PortTable::new();
        let scope = BootstrapScope::new(501, 99);
        assert_eq!(
            registry.register_placeholders(scope, &mut ports, 1),
            WELL_KNOWN_SYSTEM_SERVICES.len()
        );
        // Second call is idempotent (names already exist).
        assert_eq!(registry.register_placeholders(scope, &mut ports, 1), 0);
        for name in WELL_KNOWN_SYSTEM_SERVICES {
            assert!(registry.service(scope, name).is_some());
            assert!(registry.look_up(scope, name, &mut ports).is_ok());
        }
    }

    #[test]
    fn kernel_convenience_methods_use_process_scope_and_port_table() {
        let mut kernel = crate::Kernel::new();
        let port = kernel.ports.allocate();
        assert_eq!(
            kernel.bootstrap_register("com.example.kernel", port),
            BOOTSTRAP_SUCCESS
        );
        let looked_up = kernel
            .bootstrap_look_up("com.example.kernel")
            .expect("lookup");
        assert!(kernel.ports.is_valid(looked_up));
        assert_eq!(
            kernel.bootstrap_look_up("com.example.unknown"),
            Err(BOOTSTRAP_UNKNOWN_SERVICE)
        );
        let (status, checked_in) = kernel.bootstrap_check_in_alloc("com.example.svc");
        assert_eq!(status, BOOTSTRAP_SUCCESS);
        assert!(kernel.ports.is_valid(checked_in));
        assert_eq!(
            kernel.bootstrap_check_in("com.example.svc", checked_in),
            BOOTSTRAP_SERVICE_ACTIVE
        );
        assert_eq!(
            kernel.bootstrap_register_placeholders(),
            WELL_KNOWN_SYSTEM_SERVICES.len()
        );
        assert_eq!(kernel.bootstrap_register_placeholders(), 0);
    }
}
