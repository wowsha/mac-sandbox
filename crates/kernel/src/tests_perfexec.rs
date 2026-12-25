//! Targeted tests for exec/fork memory performance work: sealed shared-cache
//! preservation across reset, cross-process shared COW views, and fork
//! snapshot byte accounting.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::*;

static NEXT_BASE: AtomicU64 = AtomicU64::new(0x0000_00a0_0000_0000);

fn unique_base() -> u64 {
    // Each test gets a fresh 16 MiB window away from the runtime's normal
    // image/cache/commpage regions and from other tests' fixed mappings.
    NEXT_BASE.fetch_add(0x0100_0000, Ordering::Relaxed)
}

#[test]
fn reset_preserving_sealed_keeps_cache_mapping_and_drops_other_allocations() {
    let base = unique_base();
    let mut memory = GuestMemory::new();
    memory.map_fixed(base, 0x8000, &[], true).expect("map sealed");
    assert!(memory.write_bytes(base, b"sealed-cache-state"));
    memory
        .protect(base + 0x4000, 0x4000, PAGE_READ as u32)
        .expect("protect sealed page");
    memory.seal_mapping(base, 0x8000).expect("seal cache");

    let anon = memory.map_anon(0x4000, 0).expect("map anon");
    let generation = memory.generation();

    memory.reset_preserving_sealed();

    assert!(memory.is_sealed_mapping(base, 0x8000));
    assert_eq!(
        memory.read_bytes(base, 18).expect("sealed bytes"),
        b"sealed-cache-state"
    );
    assert!(memory.check_write(base, 4));
    assert!(!memory.check_write(base + 0x4000, 4));
    assert!(!memory.is_mapped(anon, 1), "non-sealed mapping dropped");
    assert_ne!(memory.generation(), generation);
    assert!(
        memory.unmap(base, 0x8000).is_err(),
        "sealed mapping stays protected from guest unmap"
    );
}

#[test]
fn fork_snapshot_copies_only_small_ro_and_writable_sealed_runs() {
    let base = unique_base();
    let writable_off = 0x4000u64;
    let big_ro_off = 0x8000u64;
    let size = 0x40_0000usize;

    let mut parent = GuestMemory::new();
    parent.map_fixed(base, size, &[], true).expect("map parent");
    parent.seal_mapping(base, size).expect("seal parent");
    // Simulate runtime writes: a small read-only runtime page (like
    // __TPRO_CONST), a writable cache page, and a large RO page that was
    // unexpectedly touched before being protected.
    assert!(parent.write_bytes(base, b"small-ro-runtime!"));
    assert!(parent.write_bytes(base + writable_off, b"writable-runtime"));
    assert!(parent.write_bytes(base + big_ro_off, b"touched-large-ro"));
    parent
        .protect(base, 0x4000, PAGE_READ as u32)
        .expect("protect small ro");
    parent
        .protect(
            base + big_ro_off,
            size - big_ro_off as usize,
            PAGE_READ as u32,
        )
        .expect("protect big ro");

    let snapshot = parent.export_fork_snapshot();
    let sealed_bytes: usize = snapshot
        .runs
        .iter()
        .filter(|run| run.start >= base && run.end <= base + size as u64)
        .filter_map(|run| run.data.as_ref())
        .map(Vec::len)
        .sum();
    assert_eq!(
        sealed_bytes, 0x8000,
        "only small RO runtime data and writable runs belong in the snapshot"
    );
    let big_run = snapshot
        .runs
        .iter()
        .find(|run| run.start == base + big_ro_off)
        .expect("big RO run present");
    assert!(
        big_run.data.is_none(),
        "large RO cache runs are reconstructed from cache backing, not copied"
    );
    drop(parent);

    let mut child = GuestMemory::new();
    child.map_fixed(base, size, &[], true).expect("map child");
    child.seal_mapping(base, size).expect("seal child");
    child.import_fork_snapshot(&snapshot).expect("import fork");

    assert_eq!(
        child.read_bytes(base, 17).expect("child small ro"),
        b"small-ro-runtime!"
    );
    assert_eq!(
        child
            .read_bytes(base + writable_off, 16)
            .expect("child writable"),
        b"writable-runtime"
    );
    assert!(!child.check_write(base, 4));
    assert!(child.check_write(base + writable_off, 4));
    assert_eq!(
        child
            .read_bytes(base + big_ro_off, 16)
            .expect("child big ro"),
        &[0u8; 16]
    );
    assert!(!child.check_write(base + big_ro_off, 4));
}

#[cfg(windows)]
mod win_shm {
    use std::ffi::c_void;

    type Handle = *mut c_void;
    const PAGE_READWRITE: u32 = 0x04;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileMappingW(
            h_file: Handle,
            attrs: *mut c_void,
            protect: u32,
            high: u32,
            low: u32,
            name: *const u16,
        ) -> Handle;
        fn CloseHandle(h: Handle) -> i32;
    }

    pub fn create_section(name: &str, size: usize) -> Option<usize> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = unsafe {
            CreateFileMappingW(
                usize::MAX as Handle,
                std::ptr::null_mut(),
                PAGE_READWRITE,
                (size as u64 >> 32) as u32,
                size as u32,
                wide.as_ptr(),
            )
        };
        (!handle.is_null()).then_some(handle as usize)
    }

    pub fn close(handle: usize) {
        unsafe {
            CloseHandle(handle as Handle);
        }
    }
}

#[cfg(windows)]
#[test]
fn shared_section_views_are_cow_private_and_refresh_to_canonical_data() {
    let size = 0x40000usize;
    let name = format!(
        "Local\\macsandbox-perfexec-test-{}-{}",
        std::process::id(),
        unique_base()
    );
    let section = win_shm::create_section(&name, size).expect("create section");
    let block = unique_base();
    let a = block;
    let b = block + 0x10_0000;

    {
        let mut staging = GuestMemory::new();
        staging
            .map_shared_view(a, size, section, true)
            .expect("map writable staging view");
        assert!(staging.write_bytes(a, b"canonical-page0"));
        assert!(staging.write_bytes(a + 0x10000, b"canonical-page1"));
        assert!(!staging.is_sealed_mapping(a, size));
    }

    {
        let mut viewer_a = GuestMemory::new();
        let mut viewer_b = GuestMemory::new();
        viewer_a
            .map_shared_view(a, size, section, false)
            .expect("map COW view A");
        viewer_b
            .map_shared_view(b, size, section, false)
            .expect("map COW view B");
        viewer_a.seal_mapping(a, size).expect("seal A");
        viewer_b.seal_mapping(b, size).expect("seal B");
        assert_eq!(viewer_a.shared_sealed_view_count(), 1);
        let canonical = b"canonical-page0";
        assert_eq!(viewer_a.read_bytes(a, canonical.len()).expect("read A"), canonical);
        assert_eq!(viewer_b.read_bytes(b, canonical.len()).expect("read B"), canonical);

        // A private write must not be visible to another process/view.
        let private = b"private-page0!";
        assert!(viewer_a.write_bytes(a, private));
        assert_eq!(
            viewer_a.read_bytes(a, private.len()).expect("read private A"),
            private
        );
        assert_eq!(
            viewer_b.read_bytes(b, canonical.len()).expect("read canonical B"),
            canonical,
            "copy-on-write writes stay private"
        );

        // Guest protection changes are supported on shared COW views.
        viewer_a
            .protect(a, 0x1000, PAGE_READ as u32)
            .expect("protect shared page RO");
        assert!(!viewer_a.check_write(a, 4));
        assert!(!viewer_a.write_bytes(a, b"reject"));
        viewer_a
            .protect(
                a,
                0x1000,
                (PAGE_READ | PAGE_WRITE | PAGE_EXEC) as u32,
            )
            .expect("reprotect shared page RWX");
        assert!(viewer_a.check_write(a, 4));

        // Exec-style refresh reloads pristine section contents and drops the
        // private COW pages without touching other views.
        assert_eq!(viewer_a.refresh_shared_sealed_views().expect("refresh"), 1);
        assert_eq!(
            viewer_a.read_bytes(a, canonical.len()).expect("read canonical again"),
            canonical
        );
        assert!(viewer_a.check_write(a, 4));
        assert!(viewer_a.write_bytes(a, b"post-refresh"));
        assert_eq!(
            viewer_b.read_bytes(b, canonical.len()).expect("B still canonical"),
            canonical
        );
    }
    win_shm::close(section);
}

#[cfg(windows)]
#[test]
fn fork_snapshot_restores_runtime_data_into_cow_shared_cache_view() {
    let size = 0x40_0000usize;
    let name = format!(
        "Local\\macsandbox-perfexec-fork-{}-{}",
        std::process::id(),
        unique_base()
    );
    let section = win_shm::create_section(&name, size).expect("create section");
    let block = unique_base();
    let a = block;
    let b = block + 0x80_0000;

    {
        let mut staging = GuestMemory::new();
        staging
            .map_shared_view(a, size, section, true)
            .expect("map staging");
        assert!(staging.write_bytes(a + 0x4000, b"canonical-large-ro"));
    }

    let snapshot = {
        let mut parent = GuestMemory::new();
        parent
            .map_shared_view(a, size, section, false)
            .expect("map parent COW");
        parent.seal_mapping(a, size).expect("seal parent");
        assert!(parent.write_bytes(a + 0x1000, b"runtime-small-ro-data"));
        assert!(parent.write_bytes(a + 0x4000, b"stale-large-ro-write"));
        parent
            .protect(a + 0x1000, 0x1000, PAGE_READ as u32)
            .expect("protect small ro");
        // Keep a writable page between the runtime small RO page and the
        // large RO cache range, matching cache layout boundaries.
        parent
            .protect(a + 0x3000, size - 0x3000, PAGE_READ as u32)
            .expect("protect large ro");
        let snap = parent.export_fork_snapshot();
        let copied: usize = snap
            .runs
            .iter()
            .filter(|r| r.start >= a && r.end <= a + size as u64)
            .filter_map(|r| r.data.as_ref())
            .map(Vec::len)
            .sum();
        assert_eq!(
            copied, 0x3000,
            "only writable pages and the small RO runtime page are copied"
        );
        let small_run = snap
            .runs
            .iter()
            .find(|r| r.start == a + 0x1000)
            .expect("small RO run");
        assert_eq!(small_run.data.as_ref().map(Vec::len), Some(0x1000));
        drop(parent);
        snap
    };

    {
        let mut child = GuestMemory::new();
        let mut sibling = GuestMemory::new();
        child
            .map_shared_view(a, size, section, false)
            .expect("map child COW");
        sibling
            .map_shared_view(b, size, section, false)
            .expect("map sibling COW");
        child.seal_mapping(a, size).expect("seal child");
        child
            .import_fork_snapshot(&snapshot)
            .expect("import snapshot into shared view");
        assert_eq!(
            child
                .read_bytes(a + 0x1000, 21)
                .expect("small RO restored"),
            b"runtime-small-ro-data"
        );
        assert!(!child.check_write(a + 0x1000, 4));
        assert_eq!(
            child
                .read_bytes(a + 0x4000, 18)
                .expect("canonical large RO"),
            b"canonical-large-ro",
            "large RO comes from the shared section, not stale parent writes"
        );
        assert!(!child.check_write(a + 0x4000, 4));
        assert_eq!(
            sibling
                .read_bytes(b + 0x4000, 18)
                .expect("sibling canonical"),
            b"canonical-large-ro"
        );
    }
    win_shm::close(section);
}

