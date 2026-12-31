// SPDX-License-Identifier: MIT
//!
//! STUB(metal/iogpu): synthetic IOGPU accelerator contract.
//!
//! This module models the narrow IOKit user-client surface that a Metal
//! driver plug-in (and `IOGPU.framework`) uses to discover and open an
//! accelerator, allocate shared resources, map the event/stamp page and
//! submit command buffers. It intentionally implements **no rendering**: the
//! command queue is a bounded submission ledger and completions advance
//! synthetic stamps only.
//!
//! Interface facts (selector numbers, payload sizes and the stamp encoding)
//! follow the MIT Snapintosh SnapAdreno/SnapMetal contract for the 26A428
//! IOGPU family, plus public IOGPU user-client documentation for the
//! resource/queue shapes. The values in this file are our own clean-room
//! model; no Apple headers or binaries are included.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::mig::{
    KIORETURN_BAD_ARGUMENT, KIORETURN_BUSY, KIORETURN_NO_MEMORY, KIORETURN_NOT_FOUND,
    KIORETURN_NOT_READY, KIORETURN_UNSUPPORTED,
};

/// User-client type (low 16 bits of `IOServiceOpen`/`io_service_open_extended`
/// connect type) used by `IOGPUDeviceUserClient`.
pub const DEVICE_USER_CLIENT_TYPE: u32 = 5;
/// Registry class of the synthetic accelerator service.
pub const ACCEL_CLASS: &str = "MacSandboxAccelerator";
/// Human-readable accelerator/device name.
pub const ACCEL_NAME: &str = "MacSandboxGPU";
/// Bundle name Metal looks up as `MetalPluginName`.
pub const METAL_PLUGIN_NAME: &str = "MacSandboxMetal";
/// Principal class Metal looks up as `MetalPluginClassName`.
pub const METAL_PLUGIN_CLASS: &str = "MacSandboxMTLDevice";
/// User-client class advertised on the accelerator service.
pub const USER_CLIENT_CLASS: &str = "IOGPUDeviceUserClient";

/// Output size of the synthetic device info structure (selector 5).
pub const DEVICE_INFO_OUT_SIZE: usize = 0x20;
/// Output size of the synthetic device config structure (selector 0).
pub const CONFIG_OUT_SIZE: usize = 0x40;
/// Output size of the event-machine description (selector 2).
pub const EVENT_MACHINE_OUT_SIZE: usize = 0x218;
/// Maximum name length returned by selector 1 (`strlcpy(..., 64)`).
pub const NAME_OUT_SIZE: usize = 64;
/// Output size of the synthetic surface-info reply (selector 3).
pub const SURFACE_INFO_OUT_SIZE: usize = 0x10;
/// Output size of the synthetic trace-filter reply (selector 4).
pub const TRACE_FILTER_OUT_SIZE: usize = 8;
/// Output size of the synthetic global-trace-id reply (selector 6).
pub const TRACE_ID_OUT_SIZE: usize = 0x10;
/// Output size of the synthetic device shared-memory create reply (selector
/// 14): virtual address (u64), shmem id (u32), shmem size (u32).
pub const DEVICE_SHMEM_OUT_SIZE: usize = 0x10;
/// Output size of the notification-queue create reply (selector 16).
pub const NOTIFICATION_QUEUE_OUT_SIZE: usize = 0x10;
/// Output size of the fence create reply (selector 21).
pub const FENCE_ID_SIZE: usize = 4;
/// Output size of the event create reply (selector 23).
pub const EVENT_OUT_SIZE: usize = 0x18;
/// Output size of the memory-data reply (selector 25).
pub const MEMORY_DATA_OUT_SIZE: usize = 0x30;

/// Number of event/fence stamp slots exposed by the event machine.
pub const NUM_STAMPS: usize = 128;
/// Bytes per stamp slot.
pub const STAMP_BYTES: usize = 4;
/// Logical size of the stamp page.
pub const STAMPS_LOGICAL_SIZE: u64 = (NUM_STAMPS * STAMP_BYTES) as u64;
/// Stamp increment used by IOGPU's event machine.
pub const STAMP_STEP: u32 = 0x100;
/// Number of 32-bit words in an `IOGPUEvent` (mask + 15 slots).
pub const EVENT_WORDS: usize = 16;

/// Minimum accepted `IOGPUNewResourceArgs` input size.
pub const RESOURCE_ARGS_MIN: usize = 0x58;
/// Maximum accepted new-resource input size (driver tail included).
pub const RESOURCE_ARGS_MAX: usize = 0x1000;
/// Offset of the logical size (`u64`) inside real IOGPUMetal new-resource args.
pub const RESOURCE_SIZE_OFFSET: usize = 0x48;
/// Legacy fixture layout that placed the requested size at 0x18.
pub const RESOURCE_SIZE_LEGACY_OFFSET: usize = 0x18;
/// Legacy `IOGPUNewResourceReturnData`-shaped reply capacity used by older
/// fixtures; the real client ABI reply carries at least 0x58 bytes.
pub const RESOURCE_RETURN_SIZE: usize = 0x50;
/// Minimum ABI-sized new-resource reply (`0x58` bytes of fields).
pub const RESOURCE_RETURN_ABI_SIZE: usize = 0x58;
/// Minimum accepted `IOGPUDeviceNewCommandQueueArgs` input size.
pub const QUEUE_ARGS_MIN: usize = 0x408;
/// Maximum accepted new-command-queue input size (MIG in-band limit).
pub const QUEUE_ARGS_MAX: usize = 0x1000;

/// Largest single resource this stub will model (256 MiB).
pub const MAX_RESOURCE_BYTES: u64 = 256 * 1024 * 1024;
/// Largest resource namespace.
pub const MAX_RESOURCES: u32 = 4096;
/// Largest command-queue namespace.
pub const MAX_QUEUES: u32 = 256;
/// Bound on queued command-buffer submissions.
pub const MAX_PENDING_SUBMISSIONS: usize = 1024;
/// Largest opaque command-buffer submission accepted by the stub.
pub const MAX_SUBMIT_BYTES: usize = 1 << 20;
/// Default resource size when the args request zero bytes.
pub const DEFAULT_RESOURCE_SIZE: u64 = 0x4000;
/// Guest page alignment for shared resource mappings.
pub const GUEST_PAGE: u64 = 0x4000;
/// Fixed shared mappings must be 64 KiB aligned on the host backend.
pub const MAPPING_ALIGN: u64 = 0x10000;
/// Base of the synthetic fixed-mapping arena (32 TiB, inside the 47-bit
/// user address range on both supported hosts).
pub const MAPPING_BASE: u64 = 0x0000_2000_0000_0000;
/// Base of synthetic GPU virtual addresses.
pub const GPU_VA_BASE: u64 = 0x0000_0001_0000_0000;
/// GPU virtual address allocation alignment.
pub const GPU_VA_ALIGN: u64 = 0x10000;
/// VM protection bits for CPU-visible shared resources (read + write).
pub const RESOURCE_PERMISSION: u32 = 3;
/// VM protection bits for the stamp page (read-only to user space).
pub const STAMP_PERMISSION: u32 = 1;
/// Shared system-memory limit advertised in the device config (offset 0x20).
pub const DEVICE_SHARED_MEMORY_SIZE: u64 = 512 * 1024 * 1024;
/// Recommended working-set size advertised in the device config (offset 0x10).
pub const DEVICE_RECOMMENDED_WORKING_SET: u64 = 384 * 1024 * 1024;
/// Device-config output offset of the advertised shared-memory size (`u64`).
pub const CONFIG_SHARED_MEMORY_OFFSET: usize = 0x20;
/// Device-config output offset of the advertised maximum resource size (`u64`).
pub const CONFIG_MAX_RESOURCE_OFFSET: usize = 0x28;

/// Synthetic `IOGPUDeviceUserClient` selectors.
pub mod selector {
    /// `GET_CONFIG` (0): 0x40-byte device config.
    pub const GET_CONFIG: u32 = 0;
    /// `GET_NAME` (1): accelerator name string.
    pub const GET_NAME: u32 = 1;
    /// `GET_EVENT_MACHINE` (2): 0x218-byte stamp-page description.
    pub const GET_EVENT_MACHINE: u32 = 2;
    /// `GET_SURFACE_INFO` (3): one scalar input, 0x10-byte surface info.
    pub const GET_SURFACE_INFO: u32 = 3;
    /// `GET_CURRENT_TRACE_FILTER` (4): 8-byte trace-filter value.
    pub const GET_CURRENT_TRACE_FILTER: u32 = 4;
    /// `GET_DEVICE_INFO` (5): 0x20-byte device info.
    pub const GET_DEVICE_INFO: u32 = 5;
    /// `GET_NEXT_GLOBAL_TRACE_ID` (6): 0x10-byte trace-id pair.
    pub const GET_NEXT_GLOBAL_TRACE_ID: u32 = 6;
    /// `NEW_COMMAND_QUEUE` (7): input 0x408..=0x410, 0x10-byte queue/id pair.
    pub const NEW_COMMAND_QUEUE: u32 = 7;
    /// `FINALIZE_COMMAND_QUEUE` (8): one scalar queue id.
    pub const FINALIZE_COMMAND_QUEUE: u32 = 8;
    /// `NEW_RESOURCE` (9): input >=0x58, output >=0x58-byte return data.
    pub const NEW_RESOURCE: u32 = 9;
    /// `CREATE_DEVICE_SHMEM` (14): (size, type) -> (address, id, size).
    pub const CREATE_DEVICE_SHMEM: u32 = 14;
    /// `DESTROY_DEVICE_SHMEM` (15): one scalar shmem id.
    pub const DESTROY_DEVICE_SHMEM: u32 = 15;
    /// `CREATE_NOTIFICATION_QUEUE` (16): (capacity, entry size) -> 0x10 bytes.
    pub const CREATE_NOTIFICATION_QUEUE: u32 = 16;
    /// `DESTROY_NOTIFICATION_QUEUE` (17): one scalar notification-queue id.
    pub const DESTROY_NOTIFICATION_QUEUE: u32 = 17;
    /// `CREATE_FENCE` (21): 4-byte fence id.
    pub const CREATE_FENCE: u32 = 21;
    /// `DESTROY_FENCE` (22): one scalar fence id.
    pub const DESTROY_FENCE: u32 = 22;
    /// `CREATE_EVENT` (23): one scalar option word, 0x18-byte event record.
    pub const CREATE_EVENT: u32 = 23;
    /// `DESTROY_EVENT` (24): one scalar event id.
    pub const DESTROY_EVENT: u32 = 24;
    /// `GET_MEMORY_DATA` (25): 0x30-byte memory statistics.
    pub const GET_MEMORY_DATA: u32 = 25;
    /// `GET_ALLOCATED_SIZE` (27): one scalar allocated-size total.
    pub const GET_ALLOCATED_SIZE: u32 = 27;
    /// `SET_COMMAND_QUEUE_NOTIFICATION_QUEUE` (28): (queue id, notification id).
    pub const SET_COMMAND_QUEUE_NOTIFICATION_QUEUE: u32 = 28;
    /// `SUBMIT_COMMAND_BUFFERS` (29): four scalar inputs plus argument array.
    pub const SUBMIT_COMMAND_BUFFERS: u32 = 29;
    /// `SET_COMMAND_QUEUE_PRIORITY_BACKGROUND` (30): queue id + 0x0c bytes.
    pub const SET_COMMAND_QUEUE_PRIORITY_BACKGROUND: u32 = 30;
    /// `SET_COMMAND_QUEUE_QOS` (31): queue id + 4 bytes.
    pub const SET_COMMAND_QUEUE_QOS: u32 = 31;
    /// `CREATE_LATE_EVAL_EVENT` (32): two scalar outputs (id, trace id).
    pub const CREATE_LATE_EVAL_EVENT: u32 = 32;
    /// `DESTROY_LATE_EVAL_EVENT` (33): one scalar event id.
    pub const DESTROY_LATE_EVAL_EVENT: u32 = 33;
    /// `SET_LATE_EVAL_EVENT_VALUE` (34): (event id, value).
    pub const SET_LATE_EVAL_EVENT_VALUE: u32 = 34;
    /// `GET_LATE_EVAL_EVENT_VALUE` (35): event id -> value scalars.
    pub const GET_LATE_EVAL_EVENT_VALUE: u32 = 35;
    /// `SET_APP_GPU_ROLE` (37): (role, pid) scalars.
    pub const SET_APP_GPU_ROLE: u32 = 37;
    /// `GET_APP_GPU_ROLE` (38): pid scalar -> role scalar.
    pub const GET_APP_GPU_ROLE: u32 = 38;
    /// `RESOURCE_SET_OWNER_IDENTITY` (39): (resource id, owner id).
    pub const RESOURCE_SET_OWNER_IDENTITY: u32 = 39;
    /// `RESOURCE_CREATE_IOSURFACE` (40): create/lookup IOSurface for resource.
    pub const RESOURCE_CREATE_IOSURFACE: u32 = 40;
    /// `RESOURCE_DETACH_BACKING` (41): one scalar resource id.
    pub const RESOURCE_DETACH_BACKING: u32 = 41;
    /// `RESOURCE_REPLACE_BACKING_WITH_BYTES` (42): 0x18-byte args.
    pub const RESOURCE_REPLACE_BACKING_WITH_BYTES: u32 = 42;
    /// `RESOURCE_REPLACE_BACKING_WITH_RANGES` (43): 0x18-byte args.
    pub const RESOURCE_REPLACE_BACKING_WITH_RANGES: u32 = 43;
    /// `RESOURCE_GROUP_UPDATE` (56/57): resource-group update requests.
    pub const RESOURCE_GROUP_UPDATE_A: u32 = 56;
    pub const RESOURCE_GROUP_UPDATE_B: u32 = 57;
    /// `CREATE_DEVICE_ASSERTION` (58): (type, owner) -> assertion id scalar.
    pub const CREATE_DEVICE_ASSERTION: u32 = 58;
}

/// One mapping request the kernel/broker should install into the guest task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoGpuMapping {
    /// Fixed guest virtual address. Always 64 KiB aligned.
    pub address: u64,
    /// Logical mapping length in bytes.
    pub size: u64,
    /// Host backing section size.
    pub backing_size: u64,
    /// Shared-memory broker object id.
    pub object_id: u64,
    /// Byte offset inside the shared object.
    pub offset: u64,
    /// Allowed guest VM protection bits (`VM_PROT_READ`/`VM_PROT_WRITE`).
    pub permission: u32,
}

/// A shared-memory resource created by `NEW_RESOURCE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoGpuResource {
    pub id: u32,
    /// Page-rounded logical size requested for the resource.
    pub size: u64,
    /// CPU-visible mapping address returned in `shm_addr`/`ro_addr`.
    pub mapping_address: u64,
    pub gpu_address: u64,
    pub shm_id: u64,
    pub shm_backing_size: u64,
    pub permission: u32,
    pub map_requested: bool,
    pub map_emitted: bool,
    /// True for device shared-memory pool allocations from selector 14.
    pub device_shmem: bool,
}

/// One bounded synthetic command-buffer submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoGpuSubmission {
    pub id: u64,
    pub queue_id: u32,
    pub client_id: u64,
    pub input_bytes: u32,
    pub fence_stamp_index: u32,
    /// Set once the submission completes and the stamp is advanced.
    pub fence_stamp_value: Option<u32>,
}

/// A synthetic command queue. `pending` is a ledger only; nothing executes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoGpuQueue {
    pub id: u32,
    pub priority: u32,
    pub submitted: u64,
    pub completed: u64,
    pub pending: VecDeque<IoGpuSubmission>,
    /// Notification queue bound with selector 28, if any.
    pub notification_id: Option<u32>,
}

/// Event-machine stamp page state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoGpuStamps {
    pub num_stamps: u32,
    pub values: Vec<u32>,
    pub object_id: u64,
    pub logical_size: u64,
    pub backing_size: u64,
    pub mapping_address: u64,
    pub permission: u32,
    pub map_requested: bool,
    pub map_emitted: bool,
    pub signaled: u64,
}

/// An event/fence watch over one stamp slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoGpuEvent {
    pub stamp_index: u32,
    pub expected: u32,
    pub mask: u32,
}

/// Update returned when the host backend signals a stamp slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoGpuStampUpdate {
    pub index: u32,
    pub value: u32,
    pub object_id: u64,
    pub logical_size: u64,
    pub backing_size: u64,
    pub mapping_address: u64,
}

/// Call inputs passed from the MIG user-client dispatcher.
pub struct IoGpuCall<'a> {
    pub selector: u32,
    pub scalar_input: &'a [u64],
    pub inband_input: &'a [u8],
    pub inband_output_capacity: u32,
    pub scalar_output_capacity: u32,
}

/// Method reply produced by the synthetic accelerator user client.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IoGpuOutput {
    pub inband: Vec<u8>,
    pub scalar: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExtraMapping {
    resource_id: u32,
    address: u64,
    size: u64,
    permission: u32,
}

/// Synthetic IOGPU device state shared by every device-user-client connection.
#[derive(Debug, Clone)]
pub struct IoGpuState {
    resources: BTreeMap<u32, IoGpuResource>,
    queues: BTreeMap<u32, IoGpuQueue>,
    stamps: IoGpuStamps,
    extra_mappings: Vec<ExtraMapping>,
    next_resource_id: u32,
    next_queue_id: u32,
    next_submission_id: u64,
    next_gpu_address: u64,
    next_mapping_address: u64,
    notifications: BTreeMap<u32, u64>,
    notification_backings: BTreeMap<u32, u32>,
    fences: BTreeSet<u32>,
    events: BTreeSet<u32>,
    late_events: BTreeMap<u32, u64>,
    next_notification_id: u32,
    next_fence_id: u32,
    next_event_id: u32,
    next_late_eval_event_id: u32,
    next_global_trace_id: u64,
    next_assertion_id: u32,
    app_gpu_role: u32,
}

impl Default for IoGpuState {
    fn default() -> Self {
        Self::new()
    }
}

impl IoGpuState {
    /// Creates empty synthetic accelerator state.
    pub fn new() -> Self {
        Self {
            resources: BTreeMap::new(),
            queues: BTreeMap::new(),
            stamps: IoGpuStamps {
                num_stamps: NUM_STAMPS as u32,
                values: vec![0; NUM_STAMPS],
                object_id: 0,
                logical_size: STAMPS_LOGICAL_SIZE,
                backing_size: 0,
                mapping_address: 0,
                permission: STAMP_PERMISSION,
                map_requested: false,
                map_emitted: false,
                signaled: 0,
            },
            extra_mappings: Vec::new(),
            next_resource_id: 1,
            next_queue_id: 1,
            next_submission_id: 1,
            next_gpu_address: GPU_VA_BASE,
            next_mapping_address: MAPPING_BASE,
            notifications: BTreeMap::new(),
            notification_backings: BTreeMap::new(),
            fences: BTreeSet::new(),
            events: BTreeSet::new(),
            late_events: BTreeMap::new(),
            next_notification_id: 1,
            next_fence_id: 1,
            next_event_id: 1,
            next_late_eval_event_id: 1,
            next_global_trace_id: 1,
            next_assertion_id: 1,
            app_gpu_role: 0,
        }
    }

    fn alloc_trace_id(&mut self) -> u64 {
        let id = self.next_global_trace_id.max(1);
        self.next_global_trace_id = id.wrapping_add(1);
        id
    }

    /// Resources created but still waiting for a shared-memory backing object.
    pub fn resources_needing_backing(&self) -> Vec<(u32, u64)> {
        self.resources
            .values()
            .filter(|resource| resource.shm_id == 0)
            .map(|resource| (resource.id, resource.size))
            .collect()
    }

    /// Attaches broker/kernel shared backing to a resource.
    pub fn set_resource_backing(
        &mut self,
        id: u32,
        object_id: u64,
        backing_size: u64,
    ) -> bool {
        let Some(resource) = self.resources.get_mut(&id) else {
            return false;
        };
        resource.shm_id = object_id;
        resource.shm_backing_size = backing_size;
        true
    }

    /// Logical size of the stamp page if it still needs backing.
    pub fn stamps_needing_backing(&self) -> Option<u64> {
        (self.stamps.map_requested && self.stamps.object_id == 0)
            .then_some(self.stamps.logical_size)
    }

    /// Attaches broker/kernel shared backing to the stamp page.
    pub fn set_stamps_backing(&mut self, object_id: u64, backing_size: u64) -> bool {
        if self.stamps.object_id != 0 {
            return false;
        }
        self.stamps.object_id = object_id;
        self.stamps.backing_size = backing_size;
        true
    }

    /// Emits mappings whose backing has been attached since the last call.
    pub fn take_mappings(&mut self) -> Vec<IoGpuMapping> {
        let mut out = Vec::new();
        for resource in self.resources.values_mut() {
            if resource.map_requested
                && !resource.map_emitted
                && resource.shm_id != 0
                && resource.shm_backing_size != 0
            {
                out.push(IoGpuMapping {
                    address: resource.mapping_address,
                    size: resource.size,
                    backing_size: resource.shm_backing_size,
                    object_id: resource.shm_id,
                    offset: 0,
                    permission: resource.permission,
                });
                resource.map_emitted = true;
            }
        }
        if self.stamps.map_requested
            && !self.stamps.map_emitted
            && self.stamps.object_id != 0
            && self.stamps.backing_size != 0
        {
            out.push(IoGpuMapping {
                address: self.stamps.mapping_address,
                size: self.stamps.logical_size,
                backing_size: self.stamps.backing_size,
                object_id: self.stamps.object_id,
                offset: 0,
                permission: self.stamps.permission,
            });
            self.stamps.map_emitted = true;
        }
        let mut pending = Vec::new();
        for extra in self.extra_mappings.drain(..) {
            let Some(resource) = self.resources.get(&extra.resource_id) else {
                continue;
            };
            if resource.shm_id == 0 || resource.shm_backing_size == 0 {
                pending.push(extra);
                continue;
            }
            out.push(IoGpuMapping {
                address: extra.address,
                size: extra.size,
                backing_size: resource.shm_backing_size,
                object_id: resource.shm_id,
                offset: 0,
                permission: extra.permission,
            });
        }
        self.extra_mappings = pending;
        out
    }

    /// Resource table (diagnostics/tests).
    pub fn resources(&self) -> &BTreeMap<u32, IoGpuResource> {
        &self.resources
    }

    /// Command queue table (diagnostics/tests).
    pub fn queues(&self) -> &BTreeMap<u32, IoGpuQueue> {
        &self.queues
    }

    /// Notification-queue table (id -> capacity * entry size) for tests.
    pub fn notifications(&self) -> &BTreeMap<u32, u64> {
        &self.notifications
    }

    /// Late-eval event values (id -> signaled value) for tests.
    pub fn late_eval_events(&self) -> &BTreeMap<u32, u64> {
        &self.late_events
    }

    /// Event-machine stamp state (diagnostics/tests).
    pub fn stamps(&self) -> &IoGpuStamps {
        &self.stamps
    }

    /// Current value of a stamp slot.
    pub fn stamp_value(&self, index: u32) -> Option<u32> {
        self.stamps.values.get(index as usize).copied()
    }

    /// Creates an event that completes when `index` is advanced one step.
    pub fn event_for_stamp(&self, index: u32, mask: u32) -> Option<IoGpuEvent> {
        let current = self.stamp_value(index)?;
        Some(IoGpuEvent {
            stamp_index: index,
            expected: current.wrapping_add(STAMP_STEP),
            mask,
        })
    }

    /// Tests whether the stamp slot reached the event's expected value.
    pub fn event_complete(&self, event: IoGpuEvent) -> bool {
        self.stamp_value(event.stamp_index) == Some(event.expected)
    }

    /// Advances one stamp slot by `STAMP_STEP` and returns the new value.
    pub fn signal_stamp(&mut self, index: u32) -> Option<IoGpuStampUpdate> {
        let slot = self.stamps.values.get_mut(index as usize)?;
        *slot = slot.wrapping_add(STAMP_STEP);
        let value = *slot;
        self.stamps.signaled = self.stamps.signaled.wrapping_add(1);
        Some(IoGpuStampUpdate {
            index,
            value,
            object_id: self.stamps.object_id,
            logical_size: self.stamps.logical_size,
            backing_size: self.stamps.backing_size,
            mapping_address: self.stamps.mapping_address,
        })
    }

    /// Completes the oldest pending submission, signaling its fence stamp.
    /// Returns `None` when no submission is queued.
    pub fn complete_next_submission(&mut self) -> Option<IoGpuSubmission> {
        let queue_id = self
            .queues
            .iter()
            .find_map(|(id, queue)| (!queue.pending.is_empty()).then_some(*id))?;
        let mut submission = self.queues.get_mut(&queue_id)?.pending.pop_front()?;
        if let Some(queue) = self.queues.get_mut(&queue_id) {
            queue.completed = queue.completed.saturating_add(1);
        }
        if let Some(update) = self.signal_stamp(submission.fence_stamp_index) {
            submission.fence_stamp_value = Some(update.value);
        }
        Some(submission)
    }

    /// Completes every pending submission in queue order.
    pub fn complete_all_submissions(&mut self) -> Vec<IoGpuSubmission> {
        let mut done = Vec::new();
        while let Some(submission) = self.complete_next_submission() {
            done.push(submission);
        }
        done
    }

    fn push_submission(
        &mut self,
        queue_id: u32,
        client_id: u64,
        input_bytes: u32,
    ) -> Result<(), u32> {
        let pending_len = self
            .queues
            .get(&queue_id)
            .ok_or(KIORETURN_NOT_FOUND)?
            .pending
            .len();
        if pending_len >= MAX_PENDING_SUBMISSIONS {
            return Err(KIORETURN_BUSY);
        }
        let id = self.next_submission_id;
        self.next_submission_id = id.wrapping_add(1);
        let fence_stamp_index = ((id - 1) as u32) % (NUM_STAMPS as u32);
        let queue = self.queues.get_mut(&queue_id).ok_or(KIORETURN_NOT_FOUND)?;
        queue.submitted = queue.submitted.saturating_add(1);
        queue.pending.push_back(IoGpuSubmission {
            id,
            queue_id,
            client_id,
            input_bytes,
            fence_stamp_index,
            fence_stamp_value: None,
        });
        Ok(())
    }

    /// Fast-path `iokit_user_client_trap` entry for the single-command-buffer
    /// submission path (trap index 0): the kernel forwards the queue id and
    /// argument-buffer size instead of a MIG method body.
    pub fn handle_user_trap(
        &mut self,
        client_id: u64,
        queue_id: u32,
        args_size: u64,
    ) -> Result<u32, u32> {
        if args_size == 0 || args_size > MAX_SUBMIT_BYTES as u64 {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        self.push_submission(queue_id, client_id, args_size as u32)?;
        Ok(0)
    }

    fn submit_command_buffers(
        &mut self,
        client_id: u64,
        call: &IoGpuCall<'_>,
    ) -> Result<IoGpuOutput, u32> {
        if call.inband_input.is_empty() || call.inband_input.len() > MAX_SUBMIT_BYTES {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        let (queue_id, count, args_size, legacy) = match call.scalar_input {
            [queue_id] => (*queue_id as u32, 1usize, call.inband_input.len(), true),
            [queue_id, _flags, count, args_size, ..] => {
                let count = *count as usize;
                let args_size = *args_size as usize;
                if count == 0 || args_size == 0 {
                    return Err(KIORETURN_BAD_ARGUMENT);
                }
                let expected = count.checked_mul(args_size).ok_or(KIORETURN_BAD_ARGUMENT)?;
                if expected != call.inband_input.len() {
                    return Err(KIORETURN_BAD_ARGUMENT);
                }
                (*queue_id as u32, count, args_size, false)
            }
            _ => return Err(KIORETURN_BAD_ARGUMENT),
        };
        let pending = self
            .queues
            .get(&queue_id)
            .ok_or(KIORETURN_NOT_FOUND)?
            .pending
            .len();
        if pending.saturating_add(count) > MAX_PENDING_SUBMISSIONS {
            return Err(KIORETURN_BUSY);
        }
        if legacy {
            self.push_submission(queue_id, client_id, args_size as u32)?;
        } else {
            for _ in 0..count {
                self.push_submission(queue_id, client_id, args_size as u32)?;
            }
        }
        Ok(IoGpuOutput {
            inband: Vec::new(),
            scalar: if call.scalar_output_capacity > 0 {
                vec![0]
            } else {
                Vec::new()
            },
        })
    }

    fn alloc_mapping(&mut self, size: u64) -> u64 {
        let address = self.next_mapping_address;
        let advance = align_up(size.max(GUEST_PAGE), MAPPING_ALIGN);
        self.next_mapping_address = self
            .next_mapping_address
            .saturating_add(advance.max(MAPPING_ALIGN));
        address
    }

    fn ensure_stamps_mapping(&mut self) -> u64 {
        // Each GET_EVENT_MACHINE call returns a fresh task mapping address
        // for the shared stamp section; different tasks need not share a
        // virtual address, only the backing object.
        let address = self.alloc_mapping(self.stamps.logical_size);
        self.stamps.mapping_address = address;
        self.stamps.map_requested = true;
        self.stamps.map_emitted = false;
        address
    }

    /// Adds an explicit connection memory mapping (`IOConnectMapMemory64`) of
    /// a resource. Returns the fixed guest address and aligned size.
    pub fn map_resource(
        &mut self,
        resource_id: u32,
        requested_address: u64,
        requested_size: u64,
        permission: u32,
    ) -> Result<(u64, u64), u32> {
        if permission & !7 != 0 {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        let (resource_size, resource_permission) = match self.resources.get(&resource_id) {
            Some(resource) => (resource.size, resource.permission),
            None => return Err(KIORETURN_NOT_FOUND),
        };
        if resource_size == 0 {
            return Err(KIORETURN_NOT_READY);
        }
        let size = if requested_size == 0 {
            resource_size
        } else {
            align_up(requested_size, GUEST_PAGE)
        };
        if size == 0 || size > resource_size {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        let address = if requested_address == 0 {
            self.alloc_mapping(size)
        } else {
            if !requested_address.is_multiple_of(MAPPING_ALIGN) {
                return Err(KIORETURN_BAD_ARGUMENT);
            }
            requested_address
        };
        let permission = if permission == 0 {
            resource_permission
        } else {
            permission
        };
        self.extra_mappings.push(ExtraMapping {
            resource_id,
            address,
            size,
            permission,
        });
        Ok((address, size))
    }

    /// Handles one user-client selector call.
    pub fn handle_call(
        &mut self,
        client_id: u64,
        call: &IoGpuCall<'_>,
    ) -> Result<IoGpuOutput, u32> {
        match call.selector {
            selector::GET_CONFIG => {
                let mut out = vec![0u8; CONFIG_OUT_SIZE];
                // Byte 1 of the leading word carries the low-power, headless
                // and removable flags; zero advertises a built-in display GPU.
                out[0x10..0x18]
                    .copy_from_slice(&DEVICE_RECOMMENDED_WORKING_SET.to_le_bytes());
                out[CONFIG_SHARED_MEMORY_OFFSET..CONFIG_SHARED_MEMORY_OFFSET + 8]
                    .copy_from_slice(&DEVICE_SHARED_MEMORY_SIZE.to_le_bytes());
                out[CONFIG_MAX_RESOURCE_OFFSET..CONFIG_MAX_RESOURCE_OFFSET + 8]
                    .copy_from_slice(&MAX_RESOURCE_BYTES.to_le_bytes());
                Ok(IoGpuOutput {
                    inband: out,
                    scalar: Vec::new(),
                })
            }
            selector::GET_NAME => {
                let mut name = vec![0u8; NAME_OUT_SIZE];
                let bytes = ACCEL_NAME.as_bytes();
                let len = bytes.len().min(NAME_OUT_SIZE - 1);
                name[..len].copy_from_slice(&bytes[..len]);
                Ok(IoGpuOutput {
                    inband: name,
                    scalar: Vec::new(),
                })
            }
            selector::GET_EVENT_MACHINE => {
                let base = self.ensure_stamps_mapping();
                let mut out = vec![0u8; EVENT_MACHINE_OUT_SIZE];
                out[0..8].copy_from_slice(&base.to_le_bytes());
                // Offsets 8..20 carry config fields (wait timeout / resource
                // args tail) that this stub leaves zero.
                out[20..24].copy_from_slice(&self.stamps.num_stamps.to_le_bytes());
                for index in 0..NUM_STAMPS {
                    let off = 24 + index * STAMP_BYTES;
                    out[off..off + 4]
                        .copy_from_slice(&((index * STAMP_BYTES) as u32).to_le_bytes());
                }
                Ok(IoGpuOutput {
                    inband: out,
                    scalar: Vec::new(),
                })
            }
            selector::GET_SURFACE_INFO => Ok(IoGpuOutput {
                inband: vec![0u8; SURFACE_INFO_OUT_SIZE],
                scalar: Vec::new(),
            }),
            selector::GET_CURRENT_TRACE_FILTER => Ok(IoGpuOutput {
                inband: vec![0u8; TRACE_FILTER_OUT_SIZE],
                scalar: Vec::new(),
            }),
            selector::GET_DEVICE_INFO => {
                let trace_id = self.alloc_trace_id();
                let mut out = vec![0u8; DEVICE_INFO_OUT_SIZE];
                out[0..8].copy_from_slice(&trace_id.to_le_bytes());
                // Keep field 0x18 below the version-4 threshold and leave the
                // pointer-shaped slot at 0x10 null so optional memory queries
                // degrade cleanly instead of dereferencing synthetic data.
                out[24..28].copy_from_slice(&1u32.to_le_bytes());
                Ok(IoGpuOutput {
                    inband: out,
                    scalar: Vec::new(),
                })
            }
            selector::GET_NEXT_GLOBAL_TRACE_ID => {
                let trace_id = self.alloc_trace_id();
                let mut out = vec![0u8; TRACE_ID_OUT_SIZE];
                out[0..8].copy_from_slice(&trace_id.to_le_bytes());
                Ok(IoGpuOutput {
                    inband: out,
                    scalar: Vec::new(),
                })
            }
            selector::NEW_COMMAND_QUEUE => {
                if call.inband_input.len() < QUEUE_ARGS_MIN
                    || call.inband_input.len() > QUEUE_ARGS_MAX
                {
                    return Err(KIORETURN_BAD_ARGUMENT);
                }
                if self.next_queue_id > MAX_QUEUES {
                    return Err(KIORETURN_NO_MEMORY);
                }
                let id = self.next_queue_id;
                self.next_queue_id += 1;
                let priority = call
                    .inband_input
                    .get(0..4)
                    .and_then(|b| b.try_into().ok())
                    .map(u32::from_le_bytes)
                    .unwrap_or(0);
                self.queues.insert(
                    id,
                    IoGpuQueue {
                        id,
                        priority,
                        submitted: 0,
                        completed: 0,
                        pending: VecDeque::new(),
                        notification_id: None,
                    },
                );
                let trace_id = self.alloc_trace_id();
                let mut out = vec![0u8; 0x10];
                out[0..8].copy_from_slice(&u64::from(id).to_le_bytes());
                out[8..16].copy_from_slice(&trace_id.to_le_bytes());
                Ok(IoGpuOutput {
                    inband: out,
                    scalar: Vec::new(),
                })
            }
            selector::FINALIZE_COMMAND_QUEUE => {
                if let Some(id) = call.scalar_input.first().copied() {
                    self.queues.remove(&(id as u32));
                }
                Ok(IoGpuOutput::default())
            }
            selector::NEW_RESOURCE => {
                if call.inband_input.len() < RESOURCE_ARGS_MIN
                    || call.inband_input.len() > RESOURCE_ARGS_MAX
                {
                    return Err(KIORETURN_BAD_ARGUMENT);
                }
                if self.next_resource_id > MAX_RESOURCES {
                    return Err(KIORETURN_NO_MEMORY);
                }
                let requested = call
                    .inband_input
                    .get(RESOURCE_SIZE_OFFSET..RESOURCE_SIZE_OFFSET + 8)
                    .and_then(|b| b.try_into().ok())
                    .map(u64::from_le_bytes)
                    .unwrap_or(0);
                let requested = if requested == 0 {
                    call.inband_input
                        .get(RESOURCE_SIZE_LEGACY_OFFSET..RESOURCE_SIZE_LEGACY_OFFSET + 8)
                        .and_then(|b| b.try_into().ok())
                        .map(u64::from_le_bytes)
                        .unwrap_or(0)
                } else {
                    requested
                };
                let size = if requested == 0 {
                    DEFAULT_RESOURCE_SIZE
                } else {
                    requested
                };
                if size > MAX_RESOURCE_BYTES {
                    return Err(KIORETURN_BAD_ARGUMENT);
                }
                let Some(size) = size
                    .checked_add(GUEST_PAGE - 1)
                    .map(|v| v & !(GUEST_PAGE - 1))
                else {
                    return Err(KIORETURN_BAD_ARGUMENT);
                };
                let resource_type = call
                    .inband_input
                    .get(0..4)
                    .and_then(|b| b.try_into().ok())
                    .map(u32::from_le_bytes)
                    .unwrap_or(0);
                let id = self.next_resource_id;
                self.next_resource_id += 1;
                let mapping_address = self.alloc_mapping(size);
                let gpu_address = self.next_gpu_address;
                self.next_gpu_address = self
                    .next_gpu_address
                    .saturating_add(align_up(size, GPU_VA_ALIGN));
                self.resources.insert(
                    id,
                    IoGpuResource {
                        id,
                        size,
                        mapping_address,
                        gpu_address,
                        shm_id: 0,
                        shm_backing_size: 0,
                        permission: RESOURCE_PERMISSION,
                        map_requested: true,
                        map_emitted: false,
                        device_shmem: false,
                    },
                );
                let abi_layout =
                    call.inband_output_capacity >= RESOURCE_RETURN_ABI_SIZE as u32;
                let mut out = vec![0u8; RESOURCE_RETURN_ABI_SIZE];
                out[0..8].copy_from_slice(&gpu_address.to_le_bytes());
                out[8..16].copy_from_slice(&mapping_address.to_le_bytes());
                out[16..24].copy_from_slice(&mapping_address.to_le_bytes());
                if abi_layout {
                    if resource_type == 0x40 {
                        out[0x18..0x20].copy_from_slice(&mapping_address.to_le_bytes());
                    }
                    out[0x24..0x28].copy_from_slice(&id.to_le_bytes());
                    out[0x28..0x30].copy_from_slice(&size.to_le_bytes());
                    let trace_id = self.alloc_trace_id();
                    out[0x30..0x38].copy_from_slice(&trace_id.to_le_bytes());
                    out[0x50..0x58].copy_from_slice(&size.to_le_bytes());
                } else {
                    out[0x1c..0x20].copy_from_slice(&id.to_le_bytes());
                    out[0x20..0x28].copy_from_slice(&size.to_le_bytes());
                    out[0x40..0x48]
                        .copy_from_slice(&u64::from(RESOURCE_PERMISSION).to_le_bytes());
                }
                Ok(IoGpuOutput {
                    inband: out,
                    scalar: Vec::new(),
                })
            }
            selector::CREATE_DEVICE_SHMEM => {
                let requested = call.scalar_input.first().copied().unwrap_or(0);
                let size = if requested == 0 {
                    DEFAULT_RESOURCE_SIZE
                } else {
                    requested
                };
                if size > MAX_RESOURCE_BYTES || size > u64::from(u32::MAX) {
                    return Err(KIORETURN_BAD_ARGUMENT);
                }
                let Some(size) = size
                    .checked_add(GUEST_PAGE - 1)
                    .map(|v| v & !(GUEST_PAGE - 1))
                else {
                    return Err(KIORETURN_BAD_ARGUMENT);
                };
                if size > u64::from(u32::MAX) {
                    return Err(KIORETURN_BAD_ARGUMENT);
                }
                if self.next_resource_id > MAX_RESOURCES {
                    return Err(KIORETURN_NO_MEMORY);
                }
                let id = self.next_resource_id;
                self.next_resource_id += 1;
                let mapping_address = self.alloc_mapping(size);
                self.resources.insert(
                    id,
                    IoGpuResource {
                        id,
                        size,
                        mapping_address,
                        gpu_address: 0,
                        shm_id: 0,
                        shm_backing_size: 0,
                        permission: RESOURCE_PERMISSION,
                        map_requested: true,
                        map_emitted: false,
                        device_shmem: true,
                    },
                );
                let mut out = vec![0u8; DEVICE_SHMEM_OUT_SIZE];
                out[0..8].copy_from_slice(&mapping_address.to_le_bytes());
                out[8..12].copy_from_slice(&id.to_le_bytes());
                out[12..16].copy_from_slice(&(size as u32).to_le_bytes());
                Ok(IoGpuOutput {
                    inband: out,
                    scalar: Vec::new(),
                })
            }
            selector::DESTROY_DEVICE_SHMEM => {
                if let Some(id) = call.scalar_input.first().copied() {
                    let id = id as u32;
                    if self
                        .resources
                        .get(&id)
                        .is_some_and(|resource| resource.device_shmem)
                    {
                        self.resources.remove(&id);
                    }
                }
                Ok(IoGpuOutput::default())
            }
            selector::CREATE_NOTIFICATION_QUEUE => {
                let capacity = call.scalar_input.first().copied().unwrap_or(0);
                let entry_size = call.scalar_input.get(1).copied().unwrap_or(0);
                if capacity == 0 || entry_size == 0 {
                    return Err(KIORETURN_BAD_ARGUMENT);
                }
                if self.notifications.len() >= MAX_QUEUES as usize {
                    return Err(KIORETURN_NO_MEMORY);
                }
                if self.next_resource_id > MAX_RESOURCES {
                    return Err(KIORETURN_NO_MEMORY);
                }
                let id = self.next_notification_id;
                self.next_notification_id = id.wrapping_add(1).max(1);
                let bytes = capacity.saturating_mul(entry_size);
                let map_size = align_up(
                    bytes
                        .saturating_add(0x100)
                        .max(GUEST_PAGE),
                    GUEST_PAGE,
                );
                if map_size > MAX_RESOURCE_BYTES {
                    return Err(KIORETURN_NO_MEMORY);
                }
                let backing_id = self.next_resource_id;
                self.next_resource_id += 1;
                let mapping_address = self.alloc_mapping(map_size);
                self.resources.insert(
                    backing_id,
                    IoGpuResource {
                        id: backing_id,
                        size: map_size,
                        mapping_address,
                        gpu_address: 0,
                        shm_id: 0,
                        shm_backing_size: 0,
                        permission: RESOURCE_PERMISSION,
                        map_requested: true,
                        map_emitted: false,
                        device_shmem: true,
                    },
                );
                self.notification_backings.insert(id, backing_id);
                self.notifications.insert(id, bytes);
                let mut out = vec![0u8; NOTIFICATION_QUEUE_OUT_SIZE];
                // The first word is the guest pointer to the notification
                // queue memory the client dequeues from; the second is the
                // opaque notification-queue id used for binding/finalizing.
                out[0..8].copy_from_slice(&mapping_address.to_le_bytes());
                out[8..12].copy_from_slice(&id.to_le_bytes());
                Ok(IoGpuOutput {
                    inband: out,
                    scalar: Vec::new(),
                })
            }
            selector::DESTROY_NOTIFICATION_QUEUE => {
                if let Some(id) = call.scalar_input.first().copied() {
                    let id = id as u32;
                    self.notifications.remove(&id);
                    if let Some(backing_id) = self.notification_backings.remove(&id) {
                        self.resources.remove(&backing_id);
                    }
                }
                Ok(IoGpuOutput::default())
            }
            selector::CREATE_FENCE => {
                let id = self.next_fence_id;
                self.next_fence_id = self.next_fence_id.wrapping_add(1).max(1);
                self.fences.insert(id);
                Ok(IoGpuOutput {
                    inband: id.to_le_bytes().to_vec(),
                    scalar: Vec::new(),
                })
            }
            selector::DESTROY_FENCE => {
                if let Some(id) = call.scalar_input.first().copied() {
                    self.fences.remove(&(id as u32));
                }
                Ok(IoGpuOutput::default())
            }
            selector::CREATE_EVENT => {
                let id = self.next_event_id;
                self.next_event_id = self.next_event_id.wrapping_add(1).max(1);
                self.events.insert(id);
                let trace_id = self.alloc_trace_id();
                let mut out = vec![0u8; EVENT_OUT_SIZE];
                out[0..4].copy_from_slice(&id.to_le_bytes());
                out[8..16].copy_from_slice(&trace_id.to_le_bytes());
                Ok(IoGpuOutput {
                    inband: out,
                    scalar: Vec::new(),
                })
            }
            selector::DESTROY_EVENT => {
                if let Some(id) = call.scalar_input.first().copied() {
                    self.events.remove(&(id as u32));
                }
                Ok(IoGpuOutput::default())
            }
            selector::GET_MEMORY_DATA => Ok(IoGpuOutput {
                inband: vec![0u8; MEMORY_DATA_OUT_SIZE],
                scalar: Vec::new(),
            }),
            selector::GET_ALLOCATED_SIZE => {
                let total = self
                    .resources
                    .values()
                    .fold(0u64, |acc, resource| acc.saturating_add(resource.size));
                Ok(IoGpuOutput {
                    inband: Vec::new(),
                    scalar: vec![total],
                })
            }
            selector::SET_COMMAND_QUEUE_NOTIFICATION_QUEUE => {
                let queue_id = call.scalar_input.first().copied().unwrap_or(0) as u32;
                let notification_id = call.scalar_input.get(1).copied().unwrap_or(0) as u32;
                if !self.notifications.contains_key(&notification_id) {
                    return Err(KIORETURN_NOT_FOUND);
                }
                let queue = self.queues.get_mut(&queue_id).ok_or(KIORETURN_NOT_FOUND)?;
                queue.notification_id = Some(notification_id);
                Ok(IoGpuOutput::default())
            }
            selector::SUBMIT_COMMAND_BUFFERS => {
                self.submit_command_buffers(client_id, call)
            }
            selector::SET_COMMAND_QUEUE_PRIORITY_BACKGROUND => {
                let queue_id = call.scalar_input.first().copied().unwrap_or(0) as u32;
                let queue = self.queues.get_mut(&queue_id).ok_or(KIORETURN_NOT_FOUND)?;
                if let Some(bytes) = call.inband_input.get(0..4)
                    && let Ok(arr) = bytes.try_into()
                {
                    queue.priority = u32::from_le_bytes(arr);
                }
                Ok(IoGpuOutput::default())
            }
            selector::SET_COMMAND_QUEUE_QOS => {
                let queue_id = call.scalar_input.first().copied().unwrap_or(0) as u32;
                if !self.queues.contains_key(&queue_id) {
                    return Err(KIORETURN_NOT_FOUND);
                }
                Ok(IoGpuOutput::default())
            }
            selector::CREATE_LATE_EVAL_EVENT => {
                let id = self.next_late_eval_event_id;
                self.next_late_eval_event_id = self.next_late_eval_event_id.wrapping_add(1).max(1);
                self.late_events.insert(id, 0);
                let trace_id = self.alloc_trace_id();
                Ok(IoGpuOutput {
                    inband: Vec::new(),
                    scalar: vec![u64::from(id), trace_id],
                })
            }
            selector::DESTROY_LATE_EVAL_EVENT => {
                if let Some(id) = call.scalar_input.first().copied() {
                    self.late_events.remove(&(id as u32));
                }
                Ok(IoGpuOutput::default())
            }
            selector::SET_LATE_EVAL_EVENT_VALUE => {
                let id = call.scalar_input.first().copied().unwrap_or(0) as u32;
                let value = call.scalar_input.get(1).copied().unwrap_or(0);
                if let Some(slot) = self.late_events.get_mut(&id) {
                    *slot = value;
                }
                Ok(IoGpuOutput::default())
            }
            selector::GET_LATE_EVAL_EVENT_VALUE => {
                let id = call.scalar_input.first().copied().unwrap_or(0) as u32;
                let value = self.late_events.get(&id).copied().unwrap_or(0);
                Ok(IoGpuOutput {
                    inband: Vec::new(),
                    scalar: vec![value, 0],
                })
            }
            selector::SET_APP_GPU_ROLE => {
                self.app_gpu_role = call.scalar_input.first().copied().unwrap_or(0) as u32;
                Ok(IoGpuOutput::default())
            }
            selector::GET_APP_GPU_ROLE => Ok(IoGpuOutput {
                inband: Vec::new(),
                scalar: vec![u64::from(self.app_gpu_role)],
            }),
            selector::RESOURCE_SET_OWNER_IDENTITY
            | selector::RESOURCE_DETACH_BACKING
            | selector::RESOURCE_REPLACE_BACKING_WITH_BYTES
            | selector::RESOURCE_REPLACE_BACKING_WITH_RANGES
            | selector::RESOURCE_GROUP_UPDATE_A
            | selector::RESOURCE_GROUP_UPDATE_B => Ok(IoGpuOutput::default()),
            selector::CREATE_DEVICE_ASSERTION => {
                let id = self.next_assertion_id;
                self.next_assertion_id = self.next_assertion_id.wrapping_add(1).max(1);
                Ok(IoGpuOutput {
                    inband: Vec::new(),
                    scalar: vec![u64::from(id)],
                })
            }
            _ => Err(KIORETURN_UNSUPPORTED),
        }
    }
}

/// Rounds `value` up to `align` (a power of two); saturates on overflow.
pub fn align_up(value: u64, align: u64) -> u64 {
    if align == 0 {
        return value;
    }
    match value.checked_add(align - 1) {
        Some(v) if align.is_power_of_two() => v & !(align - 1),
        _ => value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call<'a>(
        selector: u32,
        scalar_input: &'a [u64],
        inband_input: &'a [u8],
    ) -> IoGpuCall<'a> {
        IoGpuCall {
            selector,
            scalar_input,
            inband_input,
            inband_output_capacity: 0x400,
            scalar_output_capacity: 1,
        }
    }

    #[test]
    fn event_machine_and_stamp_events() {
        let mut state = IoGpuState::new();
        let out = state
            .handle_call(1, &call(selector::GET_EVENT_MACHINE, &[], &[]))
            .expect("event machine");
        assert_eq!(out.inband.len(), EVENT_MACHINE_OUT_SIZE);
        let base = u64::from_le_bytes(out.inband[0..8].try_into().unwrap());
        assert_eq!(base, MAPPING_BASE);
        assert_eq!(
            u32::from_le_bytes(out.inband[20..24].try_into().unwrap()),
            NUM_STAMPS as u32
        );
        assert_eq!(
            u32::from_le_bytes(out.inband[24..28].try_into().unwrap()),
            0
        );
        assert_eq!(
            u32::from_le_bytes(out.inband[28..32].try_into().unwrap()),
            4
        );
        let event = state.event_for_stamp(0, 1).expect("event");
        assert!(!state.event_complete(event));
        let update = state.signal_stamp(0).expect("signal");
        assert_eq!(update.value, STAMP_STEP);
        assert!(state.event_complete(event));
        assert!(state.stamps_needing_backing().is_some());
        assert!(state.set_stamps_backing(0x77, 0x10000));
        let mappings = state.take_mappings();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].object_id, 0x77);
        assert_eq!(mappings[0].address, base);
        assert_eq!(mappings[0].size, STAMPS_LOGICAL_SIZE);
        assert_eq!(mappings[0].permission, STAMP_PERMISSION);
    }

    #[test]
    fn queue_submission_requires_selector_shapes_and_completes_stamp() {
        let mut state = IoGpuState::new();
        assert_eq!(
            state.handle_call(1, &call(selector::NEW_COMMAND_QUEUE, &[], &[0; 0x10])),
            Err(KIORETURN_BAD_ARGUMENT)
        );
        let out = state
            .handle_call(1, &call(selector::NEW_COMMAND_QUEUE, &[], &[0; 0x410]))
            .expect("queue");
        assert_eq!(out.inband.len(), 0x10);
        assert_eq!(
            u64::from_le_bytes(out.inband[0..8].try_into().unwrap()),
            1
        );
        assert_eq!(
            state.handle_call(1, &call(selector::SUBMIT_COMMAND_BUFFERS, &[9], b"x")),
            Err(KIORETURN_NOT_FOUND)
        );
        let out = state
            .handle_call(
                7,
                &call(selector::SUBMIT_COMMAND_BUFFERS, &[1], b"command"),
            )
            .expect("submit");
        assert_eq!(out.scalar, vec![0]);
        assert_eq!(state.queues()[&1].submitted, 1);
        let completed = state.complete_next_submission().expect("completed");
        assert_eq!(completed.queue_id, 1);
        assert_eq!(completed.client_id, 7);
        assert_eq!(completed.fence_stamp_value, Some(STAMP_STEP));
        assert_eq!(state.queues()[&1].completed, 1);
        assert_eq!(state.stamp_value(0), Some(STAMP_STEP));
    }

    #[test]
    fn device_config_info_and_trace_selectors() {
        let mut state = IoGpuState::new();
        let out = state
            .handle_call(1, &call(selector::GET_CONFIG, &[], &[]))
            .expect("config");
        assert_eq!(out.inband.len(), CONFIG_OUT_SIZE);
        assert_eq!(out.inband[1] & 0x2c, 0);
        assert_eq!(
            u64::from_le_bytes(
                out.inband[CONFIG_SHARED_MEMORY_OFFSET..CONFIG_SHARED_MEMORY_OFFSET + 8]
                    .try_into()
                    .unwrap()
            ),
            DEVICE_SHARED_MEMORY_SIZE
        );
        assert_eq!(
            u64::from_le_bytes(
                out.inband[CONFIG_MAX_RESOURCE_OFFSET..CONFIG_MAX_RESOURCE_OFFSET + 8]
                    .try_into()
                    .unwrap()
            ),
            MAX_RESOURCE_BYTES
        );

        let info = state
            .handle_call(1, &call(selector::GET_DEVICE_INFO, &[], &[]))
            .expect("device info");
        assert_eq!(info.inband.len(), DEVICE_INFO_OUT_SIZE);
        assert_ne!(u64::from_le_bytes(info.inband[0..8].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(info.inband[16..24].try_into().unwrap()), 0);
        assert!(u32::from_le_bytes(info.inband[24..28].try_into().unwrap()) < 4);

        let trace_a = state
            .handle_call(1, &call(selector::GET_NEXT_GLOBAL_TRACE_ID, &[], &[]))
            .expect("trace a");
        let trace_b = state
            .handle_call(1, &call(selector::GET_NEXT_GLOBAL_TRACE_ID, &[], &[]))
            .expect("trace b");
        let id_a = u64::from_le_bytes(trace_a.inband[0..8].try_into().unwrap());
        let id_b = u64::from_le_bytes(trace_b.inband[0..8].try_into().unwrap());
        assert!(id_a > 0 && id_b > id_a);

        let surface = state
            .handle_call(1, &call(selector::GET_SURFACE_INFO, &[1], &[]))
            .expect("surface info");
        assert_eq!(surface.inband.len(), SURFACE_INFO_OUT_SIZE);
        let filter = state
            .handle_call(1, &call(selector::GET_CURRENT_TRACE_FILTER, &[], &[]))
            .expect("trace filter");
        assert_eq!(filter.inband.len(), TRACE_FILTER_OUT_SIZE);
        let memory = state
            .handle_call(1, &call(selector::GET_MEMORY_DATA, &[], &[]))
            .expect("memory data");
        assert_eq!(memory.inband.len(), MEMORY_DATA_OUT_SIZE);
        let allocated = state
            .handle_call(1, &call(selector::GET_ALLOCATED_SIZE, &[], &[]))
            .expect("allocated size");
        assert_eq!(allocated.scalar, vec![0]);
    }

    #[test]
    fn device_shmem_allocates_mapping_and_destroys() {
        let mut state = IoGpuState::new();
        let out = state
            .handle_call(
                1,
                &call(selector::CREATE_DEVICE_SHMEM, &[0x3000, 1], &[]),
            )
            .expect("device shmem");
        assert_eq!(out.inband.len(), DEVICE_SHMEM_OUT_SIZE);
        let address = u64::from_le_bytes(out.inband[0..8].try_into().unwrap());
        let shmem_id = u32::from_le_bytes(out.inband[8..12].try_into().unwrap());
        let shmem_size = u32::from_le_bytes(out.inband[12..16].try_into().unwrap());
        assert_ne!(address, 0);
        assert_eq!(shmem_id, 1);
        assert_eq!(shmem_size, 0x4000);
        let resource = state.resources()[&shmem_id].clone();
        assert!(resource.device_shmem);
        assert_eq!(resource.mapping_address, address);
        assert_eq!(resource.size, 0x4000);
        assert_eq!(state.resources_needing_backing(), vec![(shmem_id, 0x4000)]);
        assert!(state.set_resource_backing(shmem_id, 0x51, 0x10000));
        let mappings = state.take_mappings();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].address, address);
        assert_eq!(mappings[0].object_id, 0x51);
        assert_eq!(mappings[0].permission, RESOURCE_PERMISSION);
        let allocated = state
            .handle_call(1, &call(selector::GET_ALLOCATED_SIZE, &[], &[]))
            .expect("allocated");
        assert_eq!(allocated.scalar, vec![0x4000]);
        state
            .handle_call(
                1,
                &call(selector::DESTROY_DEVICE_SHMEM, &[u64::from(shmem_id)], &[]),
            )
            .expect("destroy shmem");
        assert!(state.resources().is_empty());
    }

    #[test]
    fn notification_queue_binding_and_scalar_batch_submit() {
        let mut state = IoGpuState::new();
        let queue = state
            .handle_call(
                1,
                &call(selector::NEW_COMMAND_QUEUE, &[], &[0u8; 0x408]),
            )
            .expect("queue");
        let queue_id = u64::from_le_bytes(queue.inband[0..8].try_into().unwrap()) as u32;
        assert_eq!(queue_id, 1);
        let notification = state
            .handle_call(
                1,
                &call(selector::CREATE_NOTIFICATION_QUEUE, &[0x100, 0x28], &[]),
            )
            .expect("notification queue");
        assert_eq!(notification.inband.len(), NOTIFICATION_QUEUE_OUT_SIZE);
        let notification_id =
            u32::from_le_bytes(notification.inband[8..12].try_into().unwrap());
        assert_ne!(notification_id, 0);
        let queue_memory = u64::from_le_bytes(notification.inband[0..8].try_into().unwrap());
        assert_ne!(queue_memory, 0);
        assert!(state.notifications().contains_key(&notification_id));
        assert!(state
            .resources_needing_backing()
            .iter()
            .any(|(id, size)| *id == 1 && *size >= 0x100 * 0x28));

        state
            .handle_call(
                1,
                &call(
                    selector::SET_COMMAND_QUEUE_NOTIFICATION_QUEUE,
                    &[u64::from(queue_id), u64::from(notification_id)],
                    &[],
                ),
            )
            .expect("bind notification queue");
        assert_eq!(
            state.queues()[&queue_id].notification_id,
            Some(notification_id)
        );
        assert_eq!(
            state.handle_call(
                1,
                &call(selector::SET_COMMAND_QUEUE_QOS, &[u64::from(queue_id)], &[0; 4])
            ),
            Ok(IoGpuOutput::default())
        );
        state
            .handle_call(
                1,
                &call(
                    selector::SET_COMMAND_QUEUE_PRIORITY_BACKGROUND,
                    &[u64::from(queue_id)],
                    &[7, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0],
                ),
            )
            .expect("priority");
        assert_eq!(state.queues()[&queue_id].priority, 7);

        // Real client shape: 4 scalars + 2 * 0x20 bytes of command-buffer args.
        let args = vec![0u8; 0x40];
        let out = state
            .handle_call(
                9,
                &call(selector::SUBMIT_COMMAND_BUFFERS, &[1, 0, 2, 0x20], &args),
            )
            .expect("submit batch");
        assert_eq!(out.scalar, vec![0]);
        assert_eq!(state.queues()[&1].submitted, 2);
        assert_eq!(state.queues()[&1].pending.len(), 2);
        assert_eq!(state.queues()[&1].pending[0].input_bytes, 0x20);
        assert_eq!(state.queues()[&1].pending[0].client_id, 9);
        let first = state.complete_next_submission().expect("first");
        assert_eq!(first.fence_stamp_index, 0);
        assert_eq!(first.fence_stamp_value, Some(STAMP_STEP));
        let second = state.complete_next_submission().expect("second");
        assert_eq!(second.fence_stamp_index, 1);
        assert_eq!(state.queues()[&1].completed, 2);

        // Trap fast path records one command submission on the target queue.
        assert_eq!(state.handle_user_trap(3, 1, 0x40).expect("trap"), 0);
        assert_eq!(state.queues()[&1].submitted, 3);
        assert_eq!(state.queues()[&1].pending[0].input_bytes, 0x40);
        assert_eq!(
            state.handle_user_trap(3, 9, 0x40),
            Err(KIORETURN_NOT_FOUND)
        );

        state
            .handle_call(1, &call(selector::FINALIZE_COMMAND_QUEUE, &[1], &[]))
            .expect("finalize queue");
        assert!(state.queues().is_empty());
        state
            .handle_call(
                1,
                &call(
                    selector::DESTROY_NOTIFICATION_QUEUE,
                    &[u64::from(notification_id)],
                    &[],
                ),
            )
            .expect("destroy notification queue");
        assert!(state.notifications().is_empty());
    }

    #[test]
    fn fence_event_and_late_eval_lifecycle() {
        let mut state = IoGpuState::new();
        let fence = state
            .handle_call(1, &call(selector::CREATE_FENCE, &[], &[]))
            .expect("fence");
        assert_eq!(fence.inband, 1u32.to_le_bytes());
        state
            .handle_call(1, &call(selector::DESTROY_FENCE, &[1], &[]))
            .expect("destroy fence");

        let event = state
            .handle_call(1, &call(selector::CREATE_EVENT, &[3], &[]))
            .expect("event");
        assert_eq!(event.inband.len(), EVENT_OUT_SIZE);
        assert_eq!(
            u32::from_le_bytes(event.inband[0..4].try_into().unwrap()),
            1
        );
        state
            .handle_call(1, &call(selector::DESTROY_EVENT, &[1], &[]))
            .expect("destroy event");

        let mut two_outputs = call(selector::CREATE_LATE_EVAL_EVENT, &[], &[]);
        two_outputs.scalar_output_capacity = 2;
        let late = state
            .handle_call(1, &two_outputs)
            .expect("late eval event");
        assert_eq!(late.scalar.len(), 2);
        let late_id = late.scalar[0];
        assert_ne!(late_id, 0);
        assert_eq!(
            state.handle_call(
                1,
                &call(
                    selector::SET_LATE_EVAL_EVENT_VALUE,
                    &[late_id, 42],
                    &[]
                )
            ),
            Ok(IoGpuOutput::default())
        );
        let value = state
            .handle_call(
                1,
                &call(selector::GET_LATE_EVAL_EVENT_VALUE, &[late_id], &[]),
            )
            .expect("late value");
        assert_eq!(value.scalar[0], 42);
        assert_eq!(state.late_eval_events().get(&(late_id as u32)), Some(&42));
        state
            .handle_call(
                1,
                &call(selector::DESTROY_LATE_EVAL_EVENT, &[late_id], &[]),
            )
            .expect("destroy late event");
        assert!(state.late_eval_events().is_empty());

        state
            .handle_call(1, &call(selector::SET_APP_GPU_ROLE, &[1, 0], &[]))
            .expect("set role");
        let role = state
            .handle_call(1, &call(selector::GET_APP_GPU_ROLE, &[0], &[]))
            .expect("get role");
        assert_eq!(role.scalar, vec![1]);
        let assertion = state
            .handle_call(
                1,
                &call(selector::CREATE_DEVICE_ASSERTION, &[1, 2], &[]),
            )
            .expect("assertion");
        assert_eq!(assertion.scalar, vec![1]);
    }

    #[test]
    fn resource_abi_reply_exposes_client_shared_and_limits() {
        let mut state = IoGpuState::new();
        let mut args = vec![0u8; 0x68];
        args[0..4].copy_from_slice(&0x40u32.to_le_bytes());
        args[RESOURCE_SIZE_OFFSET..RESOURCE_SIZE_OFFSET + 8]
            .copy_from_slice(&0x12345u64.to_le_bytes());
        let mut call = call(selector::NEW_RESOURCE, &[], &args);
        call.inband_output_capacity = 0x58;
        let out = state.handle_call(1, &call).expect("resource");
        assert_eq!(out.inband.len(), RESOURCE_RETURN_ABI_SIZE);
        let gpu_address = u64::from_le_bytes(out.inband[0..8].try_into().unwrap());
        let mapping = u64::from_le_bytes(out.inband[8..16].try_into().unwrap());
        let client_shared = u64::from_le_bytes(out.inband[16..24].try_into().unwrap());
        assert_ne!(gpu_address, 0);
        assert_eq!(mapping, client_shared);
        assert_eq!(u64::from_le_bytes(out.inband[0x18..0x20].try_into().unwrap()), mapping);
        assert_eq!(u32::from_le_bytes(out.inband[0x24..0x28].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(out.inband[0x28..0x30].try_into().unwrap()), 0x14000);
        assert_ne!(u64::from_le_bytes(out.inband[0x30..0x38].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(out.inband[0x50..0x58].try_into().unwrap()), 0x14000);
    }

    #[test]
    fn new_resource_accepts_legacy_size_offset_as_fallback() {
        let mut state = IoGpuState::new();
        let mut args = vec![0u8; 0x60];
        args[RESOURCE_SIZE_LEGACY_OFFSET..RESOURCE_SIZE_LEGACY_OFFSET + 8]
            .copy_from_slice(&0x20000u64.to_le_bytes());
        let mut call = call(selector::NEW_RESOURCE, &[], &args);
        call.inband_output_capacity = RESOURCE_RETURN_ABI_SIZE as u32;
        let out = state.handle_call(1, &call).expect("resource");
        assert_eq!(out.inband.len(), RESOURCE_RETURN_ABI_SIZE);
        assert_eq!(
            u64::from_le_bytes(out.inband[0x28..0x30].try_into().unwrap()),
            0x20000
        );
        assert_eq!(state.resources()[&1].size, 0x20000);
    }
}
