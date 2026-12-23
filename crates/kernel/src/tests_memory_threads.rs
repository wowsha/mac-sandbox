//! Concurrency tests for the lock-free page-table snapshot and guarded JIT
//! memory validation leases.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

use crate::{
    GuestMemory, PAGE_READ, PAGE_WRITE, release_guest_memory_guarded, validate_guest_memory_guarded,
};

#[test]
fn guarded_validator_serializes_with_concurrent_page_table_mutations() {
    const BASE: u64 = 0x3_3000_0000; // 64 KiB aligned for Windows fixed maps
    const SIZE: usize = 0x4000;
    let mut memory = GuestMemory::new();
    memory
        .map_fixed(BASE, SIZE, &[], true)
        .expect("map data page");
    assert!(memory.write_u64(BASE, 0x1122_3344_5566_7788));
    let ctx = memory.validator_context() as usize;

    let stop = Arc::new(AtomicBool::new(false));
    let successes = Arc::new(AtomicU64::new(0));
    let mut workers = Vec::new();
    for _ in 0..4 {
        let stop = Arc::clone(&stop);
        let successes = Arc::clone(&successes);
        workers.push(thread::spawn(move || {
            let ctx = ctx as *mut std::ffi::c_void;
            let mut local = 0u64;
            while !stop.load(Ordering::Relaxed) {
                // Guarded validation returns with a read lease held on
                // success; the JIT calls the release callback after its
                // memcpy. Here we mimic that by reading under the lease.
                let ok = unsafe { validate_guest_memory_guarded(ctx, BASE, 8, PAGE_READ) };
                if ok != 0 {
                    let value = unsafe { std::ptr::read_volatile(BASE as *const u64) };
                    let _ = value;
                    unsafe { release_guest_memory_guarded(ctx) };
                    local += 1;
                }
            }
            successes.fetch_add(local, Ordering::Relaxed);
        }));
    }

    for i in 0..600 {
        memory
            .protect(BASE, SIZE, u32::from(PAGE_READ))
            .expect("protect read-only");
        memory
            .protect(BASE, SIZE, u32::from(PAGE_READ | PAGE_WRITE))
            .expect("protect read-write");
        if i % 4 == 0 {
            memory.unmap(BASE, SIZE).expect("unmap data page");
            memory
                .map_fixed(BASE, SIZE, &[], true)
                .expect("remap data page");
        }
    }
    stop.store(true, Ordering::Relaxed);
    for worker in workers {
        worker.join().expect("validator worker");
    }
    assert!(
        successes.load(Ordering::Relaxed) > 0,
        "workers must have performed validated reads"
    );
    // Write validation reflects the final read-write permission.
    let ctx = memory.validator_context();
    assert_ne!(
        unsafe { validate_guest_memory_guarded(ctx, BASE, 8, PAGE_WRITE) },
        0
    );
    unsafe { release_guest_memory_guarded(ctx) };
    assert!(memory.is_mapped(BASE, 8));
}
