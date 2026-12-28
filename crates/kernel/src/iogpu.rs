// SPDX-License-Identifier: MIT
//!
//! STUB(metal/iogpu): kernel-side hooks for the synthetic IOGPU accelerator.
//!
//! `crates/iokit/src/iogpu.rs` models the device contract and shared-memory
//! resources. This module installs the mappings the broker/kernel allocated
//! into the worker's guest address space, and provides the stamp signaling
//! primitive a future host backend calls when a command buffer completes.
//! Nothing here renders or submits work to a real GPU.

use macsandbox_iokit::IoGpuMapping;

use crate::Kernel;

impl Kernel {
    /// Allocates local shared backing for synthetic IOGPU resources/stamps
    /// when no broker-hosted shared-memory service is attached.
    pub(crate) fn ensure_local_iogpu_backings(&mut self) {
        let missing = self.iokit.iogpu_resources_needing_backing();
        for (resource_id, logical) in missing {
            let logical = logical.max(1);
            let Ok((object_id, backing_size)) = self.allocate_shared_object(logical) else {
                continue;
            };
            let _ = self
                .iokit
                .set_iogpu_resource_backing(resource_id, object_id, backing_size);
        }
        if let Some(logical) = self.iokit.iogpu_stamps_needing_backing() {
            let logical = logical.max(1);
            if let Ok((object_id, backing_size)) = self.allocate_shared_object(logical) {
                let _ = self.iokit.set_iogpu_stamps_backing(object_id, backing_size);
            }
        }
    }

    /// Maps shared IOGPU resources/stamp pages into this worker's guest
    /// address space at the fixed addresses returned by the user client.
    pub(crate) fn apply_iogpu_mappings(&mut self, mappings: &[IoGpuMapping]) -> usize {
        let mut applied = 0;
        for mapping in mappings {
            if mapping.address == 0
                || mapping.size == 0
                || mapping.object_id == 0
                || mapping.backing_size == 0
            {
                continue;
            }
            let mapped_bytes =
                macsandbox_iokit::iogpu::align_up(mapping.size, macsandbox_iokit::iogpu::GUEST_PAGE);
            let Ok(size) = usize::try_from(mapped_bytes) else {
                continue;
            };
            if self.memory.is_mapped(mapping.address, size) {
                continue;
            }
            let Ok(section) =
                self.open_shared_object(mapping.object_id, mapping.backing_size)
            else {
                continue;
            };
            if self
                .memory
                .map_shared_object_fixed(
                    mapping.address,
                    size,
                    section.handle(),
                    mapping.offset,
                    mapping.backing_size,
                    mapping.object_id,
                )
                .is_err()
            {
                continue;
            }
            if mapping.permission & 3 != 3
                && self
                    .memory
                    .protect(mapping.address, size, mapping.permission & 7)
                    .is_err()
            {
                let _ = self.memory.unmap(mapping.address, size);
                continue;
            }
            applied += 1;
        }
        applied
    }

    fn write_iogpu_stamp_word(
        &mut self,
        index: u32,
        value: u32,
        object_id: u64,
        backing_size: u64,
        mapping_address: u64,
    ) {
        if object_id == 0 || backing_size == 0 {
            return;
        }
        let offset = index as usize * macsandbox_iokit::iogpu::STAMP_BYTES;
        let bytes = value.to_le_bytes();
        let mut wrote = false;
        if let Ok(mut view) = crate::sharedmem::MappedSection::open_read_write(
            object_id,
            backing_size as usize,
        ) && offset + bytes.len() <= view.len()
        {
            view.as_slice_mut()[offset..offset + bytes.len()].copy_from_slice(&bytes);
            wrote = true;
        }
        if !wrote {
            let _ = self.memory.write_bytes(
                mapping_address.saturating_add(offset as u64),
                &bytes,
            );
        }
    }

    /// Advances one synthetic IOGPU stamp slot and mirrors the new value into
    /// the shared stamp page when its backing is available.
    ///
    /// STUB(metal/iogpu): this is the completion/fence primitive a future host
    /// backend signals; it performs no GPU work.
    pub fn signal_iogpu_stamp(&mut self, index: u32) -> Option<u32> {
        let update = self.iokit.signal_iogpu_stamp(index)?;
        self.write_iogpu_stamp_word(
            update.index,
            update.value,
            update.object_id,
            update.backing_size,
            update.mapping_address,
        );
        Some(update.value)
    }

    /// Completes the oldest queued synthetic command-buffer submission and
    /// advances its fence stamp. Returns the new stamp value, if any.
    pub fn complete_iogpu_submission(&mut self) -> Option<u32> {
        let submission = self.iokit.complete_iogpu_next_submission()?;
        let value = submission.fence_stamp_value?;
        let stamps = self.iokit.iogpu().stamps().clone();
        self.write_iogpu_stamp_word(
            submission.fence_stamp_index,
            value,
            stamps.object_id,
            stamps.backing_size,
            stamps.mapping_address,
        );
        Some(value)
    }
}
