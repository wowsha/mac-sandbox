//! Focused host-memory tests for shared-section promotion and mapping:
//! cross-mapping coherence, offset mapping, permissions, partial promotion
//! preserving neighbors, and named-section cleanup.

#[cfg(windows)]
use crate::sharedmem::MappedSection;
use crate::sharedmem::{SharedSection, allocate_local_id, section_size};
use crate::{GuestMemory, MemoryError, PAGE_READ, PAGE_WRITE};

#[test]
fn shared_section_roundtrip_and_name_uniqueness() {
    let id = allocate_local_id();
    let size = section_size(0x9000).expect("section size");
    assert_eq!(size, 0x1_0000);
    let section = SharedSection::create(id, size).expect("create section");
    assert_eq!(section.id(), id);
    assert_eq!(section.size(), size);
    assert!(SharedSection::exists(id));
    let duplicate = SharedSection::create(id, size);
    assert!(
        matches!(duplicate, Err(crate::sharedmem::SharedMemError::AlreadyExists(other)) if other == id),
        "creating the same id twice must not alias"
    );
    drop(section);
    assert!(!SharedSection::exists(id));
}

#[test]
fn promoted_block_and_mapped_view_share_physical_pages() {
    let section_id = allocate_local_id();
    let block_len = 0x2_0000u64; // 128 KiB
    let section_size = section_size(block_len).unwrap();
    let section = SharedSection::create(section_id, section_size).unwrap();

    let mut source = GuestMemory::new();
    let base = source.map_anon(block_len as usize, 0).unwrap();
    let pattern: Vec<u8> = (0..block_len as usize)
        .map(|i| ((i * 13 + 7) & 0xff) as u8)
        .collect();
    assert!(source.write_bytes(base, &pattern));

    source
        .promote_block_to_shared(base, block_len, section_size, section.handle(), section_id)
        .expect("promote block");
    let backing = source
        .shared_backing(base, block_len as usize)
        .expect("source now shared-backed");
    assert_eq!(backing.object_id, section_id);
    assert_eq!(backing.offset, 0);
    assert!(backing.writable());
    assert!(backing.perms & PAGE_READ != 0);

    // Map the same section at offset 0x8000 in a second guest address space.
    let mut target = GuestMemory::new();
    let mapped = target
        .map_shared_object_anywhere(
            0x8000,
            0x4000,
            section.handle(),
            0x8000,
            section_size,
            section_id,
        )
        .expect("map shared object at offset");
    assert_eq!(
        target.read_bytes(mapped, 0x200).unwrap(),
        &pattern[0x8000..0x8200]
    );

    // Writes through either mapping are immediately visible through the other.
    assert!(target.write_bytes(mapped + 0x40, b"from-target"));
    assert_eq!(
        source
            .read_bytes(base + 0x8040, 11)
            .expect("source read"),
        b"from-target"
    );
    assert!(source.write_bytes(base + 0x8080, b"from-source"));
    assert_eq!(
        target.read_bytes(mapped + 0x80, 11).expect("target read"),
        b"from-source"
    );

    // Page permissions are per mapping: read-only target rejects writes while
    // the writable source mapping still updates the shared pages.
    target.protect(mapped, 0x8000, 1).unwrap();
    assert!(!target.write_bytes(mapped, b"x"));
    assert!(source.write_bytes(base + 0x8000, b"y"));
    assert_eq!(target.read_bytes(mapped, 1).unwrap(), b"y");
    assert!(
        target
            .protect(mapped, 0x8000, u32::from(PAGE_READ | PAGE_WRITE))
            .is_ok()
    );

    // Unmap/cleanup: both mappings release their duplicate section handles.
    target.unmap(mapped, 0x8000).unwrap();
    assert!(!target.is_mapped(mapped, 0x4000));
    source.unmap(base, block_len as usize).unwrap();
    assert!(SharedSection::exists(section_id));
    drop(section);
    assert!(!SharedSection::exists(section_id));
}

#[cfg(windows)]
#[test]
fn mapped_section_host_view_reads_and_writes_existing_section() {
    let id = allocate_local_id();
    let size = section_size(0x4000).expect("section size");
    let section = SharedSection::create(id, size).expect("create section");
    {
        let mut rw =
            MappedSection::open_read_write(id, size as usize).expect("map read-write view");
        assert_eq!(rw.id(), id);
        assert_eq!(rw.len(), size as usize);
        assert!(rw.is_writable());
        rw.as_slice_mut()[..8].copy_from_slice(b"hostview");
    }
    let ro = MappedSection::open_read_only(id, size as usize).expect("map read-only view");
    assert!(!ro.is_writable());
    assert_eq!(&ro.as_slice()[..8], b"hostview");
    assert!(MappedSection::open_read_only(id, 0).is_err());
    assert!(MappedSection::open_read_only(id ^ 1, 0x1000).is_err());
    drop(ro);
    assert!(SharedSection::exists(id));
    drop(section);
    assert!(!SharedSection::exists(id));
}

#[test]
fn partial_promotion_preserves_surrounding_private_pages() {
    let section_id = allocate_local_id();
    let total = 0x5_0000usize; // 320 KiB
    let block_base = 0x1_0000u64;
    let block_len = 0x1_0000u64;
    let section_size = section_size(block_len).unwrap();
    let section = SharedSection::create(section_id, section_size).unwrap();

    let mut memory = GuestMemory::new();
    let base = memory.map_anon(total, 0).unwrap();
    let before = vec![0x11u8; 0x10000];
    let block = vec![0x22u8; 0x10000];
    let after = vec![0x33u8; 0x10000];
    assert!(memory.write_bytes(base, &before));
    assert!(memory.write_bytes(base + block_base, &block));
    assert!(memory.write_bytes(base + block_base + block_len, &after));

    let (computed_base, computed_len) = memory
        .shared_promotion_block(base + block_base + 0x2000, 0x4000)
        .expect("promotion block");
    assert_eq!(computed_base, base + block_base);
    assert_eq!(computed_len, block_len);

    memory
        .promote_block_to_shared(
            base + block_base,
            block_len,
            section_size,
            section.handle(),
            section_id,
        )
        .expect("partial promote");
    assert_eq!(memory.read_bytes(base, 0x10000).unwrap(), &before[..]);
    assert_eq!(
        memory
            .read_bytes(base + block_base, 0x10000)
            .unwrap()[..],
        block[..]
    );
    assert_eq!(
        memory
            .read_bytes(base + block_base + block_len, 0x10000)
            .unwrap()[..],
        after[..]
    );
    assert!(memory.shared_backing(base, 0x10000).is_none());
    let inner = memory
        .shared_backing(base + block_base + 0x2000, 0x4000)
        .expect("promoted block shared");
    assert_eq!(inner.offset, 0x2000);

    // The promoted block is still writable through the original VA; a failed
    // fixed mapping at an impossible non-granular-aligned view base reports an
    // error instead of aliasing unrelated memory.
    assert!(memory.write_bytes(base + block_base + 0x2000, b"ok"));
    let mut other = GuestMemory::new();
    let impossible = other.map_shared_object_fixed(
        base + block_base + 0x2000,
        0x4000,
        section.handle(),
        0x2000,
        section_size,
        section_id,
    );
    assert!(matches!(
        impossible,
        Err(MemoryError::FixedMappingUnavailable { .. })
            | Err(MemoryError::HostMappingOccupied { .. })
    ));
}
