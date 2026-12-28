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

use std::collections::{BTreeMap, VecDeque};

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
/// Offset of the synthetic logical size (`u64`) inside the new-resource args.
/// STUB(metal/iogpu): public IOGPU structures are opaque here, so this stub
/// documents a fixed field for fixtures and the future host backend.
pub const RESOURCE_SIZE_OFFSET: usize = 0x18;
/// Size of the `IOGPUNewResourceReturnData`-shaped reply.
pub const RESOURCE_RETURN_SIZE: usize = 0x50;
/// Minimum accepted `IOGPUDeviceNewCommandQueueArgs` input size.
pub const QUEUE_ARGS_MIN: usize = 0x408;
/// Maximum accepted new-command-queue input size (0x408 generic + 8 tail).
pub const QUEUE_ARGS_MAX: usize = 0x410;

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

/// Synthetic `IOGPUDeviceUserClient` selectors.
pub mod selector {
    /// `GET_CONFIG` (0): 0x40-byte device config.
    pub const GET_CONFIG: u32 = 0;
    /// `GET_NAME` (1): accelerator name string.
    pub const GET_NAME: u32 = 1;
    /// `GET_EVENT_MACHINE` (2): 0x218-byte stamp-page description.
    pub const GET_EVENT_MACHINE: u32 = 2;
    /// `GET_DEVICE_INFO` (5): 0x20-byte device info.
    pub const GET_DEVICE_INFO: u32 = 5;
    /// `NEW_COMMAND_QUEUE` (7): input 0x408..=0x410, output queue id.
    pub const NEW_COMMAND_QUEUE: u32 = 7;
    /// `NEW_RESOURCE` (9): input >=0x58, output 0x50-byte return data.
    pub const NEW_RESOURCE: u32 = 9;
    /// STUB(metal/iogpu): command-buffer submission selector (30 mirrors
    /// public IOGPU user-client usage on macOS). It only records a submission.
    pub const SUBMIT_COMMAND_BUFFERS: u32 = 30;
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
        }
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
            selector::GET_CONFIG => Ok(IoGpuOutput {
                inband: vec![0; CONFIG_OUT_SIZE],
                scalar: Vec::new(),
            }),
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
            selector::GET_DEVICE_INFO => {
                let mut out = vec![0u8; DEVICE_INFO_OUT_SIZE];
                out[0..4].copy_from_slice(&1u32.to_le_bytes()); // version
                out[4..8].copy_from_slice(&0x4d53u32.to_le_bytes()); // 'MS'
                out[8..16].copy_from_slice(&(1024u64 << 20).to_le_bytes());
                out[16..24].copy_from_slice(&(512u64 << 20).to_le_bytes());
                out[24..28].copy_from_slice(&1u32.to_le_bytes()); // family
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
                    },
                );
                Ok(IoGpuOutput {
                    inband: id.to_le_bytes().to_vec(),
                    scalar: Vec::new(),
                })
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
                    },
                );
                let mut out = vec![0u8; RESOURCE_RETURN_SIZE];
                out[0..8].copy_from_slice(&gpu_address.to_le_bytes());
                out[8..16].copy_from_slice(&mapping_address.to_le_bytes());
                out[16..24].copy_from_slice(&mapping_address.to_le_bytes());
                out[24..28].copy_from_slice(&0u32.to_le_bytes());
                out[28..32].copy_from_slice(&id.to_le_bytes());
                out[32..40].copy_from_slice(&size.to_le_bytes());
                out[64..72].copy_from_slice(&u64::from(RESOURCE_PERMISSION).to_le_bytes());
                Ok(IoGpuOutput {
                    inband: out,
                    scalar: Vec::new(),
                })
            }
            selector::SUBMIT_COMMAND_BUFFERS => {
                let queue_id = call.scalar_input.first().copied().unwrap_or(0) as u32;
                if call.inband_input.is_empty() || call.inband_input.len() > MAX_SUBMIT_BYTES {
                    return Err(KIORETURN_BAD_ARGUMENT);
                }
                let queue = self.queues.get_mut(&queue_id).ok_or(KIORETURN_NOT_FOUND)?;
                if queue.pending.len() >= MAX_PENDING_SUBMISSIONS {
                    return Err(KIORETURN_BUSY);
                }
                let id = self.next_submission_id;
                self.next_submission_id += 1;
                let fence_stamp_index = ((id - 1) as u32) % (NUM_STAMPS as u32);
                queue.submitted = queue.submitted.saturating_add(1);
                queue.pending.push_back(IoGpuSubmission {
                    id,
                    queue_id,
                    client_id,
                    input_bytes: call.inband_input.len() as u32,
                    fence_stamp_index,
                    fence_stamp_value: None,
                });
                Ok(IoGpuOutput {
                    inband: Vec::new(),
                    scalar: if call.scalar_output_capacity > 0 {
                        vec![0]
                    } else {
                        Vec::new()
                    },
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
        assert_eq!(out.inband, 1u32.to_le_bytes());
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
}
