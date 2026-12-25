//! Runtime-level tests for in-place exec preserving the sealed shared-cache
//! mapping instead of dropping and remapping multi-gigabyte cache bytes.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use macsandbox_fixture::hello_macho;
use macsandbox_kernel::process::{ExecRequest, SpawnAttributes};
use macsandbox_kernel::{PAGE_READ, SpawnFileAction};
use macsandbox_loader::MachO;
use macsandbox_loader::dyld_cache::CacheLayout;
use macsandbox_runtime::{
    DYLD_BOOTSTRAP_SCRATCH, MappedSharedCache, Sandbox, prepare_exec_sandbox,
};

static SERIAL: Mutex<()> = Mutex::new(());
static NEXT_BASE: AtomicU64 = AtomicU64::new(0x0000_00a0_0000_0000);

fn unique_base() -> u64 {
    NEXT_BASE.fetch_add(0x0100_0000, Ordering::Relaxed)
}

fn fixture_sandbox(message: &str) -> Sandbox {
    let bytes = hello_macho(message).expect("build fixture");
    let macho = MachO::parse(bytes).expect("parse fixture");
    Sandbox::from_macho(&macho).expect("map fixture")
}

#[test]
fn reset_for_exec_keeps_sealed_mapping_and_reinstalls_commpage() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let bytes = hello_macho("reset fixture").expect("build fixture");
    let macho = MachO::parse(bytes).expect("parse fixture");
    let image_header = macho.preferred_load_address();
    let mut sandbox = Sandbox::from_macho(&macho).expect("map fixture");

    let base = unique_base();
    let size = 0x8000usize;
    sandbox
        .kernel
        .memory
        .map_fixed(base, size, &[], true)
        .expect("map sealed region");
    assert!(
        sandbox
            .kernel
            .memory
            .write_bytes(base, b"sealed-cache-state")
    );
    sandbox
        .kernel
        .memory
        .protect(base + 0x4000, 0x4000, PAGE_READ as u32)
        .expect("protect sealed page");
    sandbox
        .kernel
        .memory
        .seal_mapping(base, size)
        .expect("seal region");
    let anon = sandbox
        .kernel
        .memory
        .map_anon(0x4000, 0)
        .expect("map temp anon");
    assert!(sandbox.kernel.memory.is_mapped(image_header, 4));

    sandbox.reset_for_exec();

    assert!(sandbox.kernel.memory.is_sealed_mapping(base, size));
    assert_eq!(
        sandbox.kernel.memory.read_bytes(base, 18).expect("sealed bytes"),
        b"sealed-cache-state"
    );
    assert!(!sandbox.kernel.memory.check_write(base + 0x4000, 4));
    assert!(!sandbox.kernel.memory.is_mapped(anon, 1));
    assert!(
        !sandbox.kernel.memory.is_mapped(image_header, 4),
        "old image mapping is dropped for exec"
    );
    assert!(
        sandbox.commpage_mapping().is_mapped(),
        "commpage is reinstalled after reset"
    );
}

#[test]
fn prepare_exec_preserves_sealed_cache_and_rebuilds_image_and_bootstrap() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let base = unique_base();
    let size = 0x1_0000usize;
    let info_addr = base + 0x2000;

    // Synthetic cached dyld mach_header with one __all_image_info section.
    let mut cached = vec![0u8; 32 + 152];
    cached[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    cached[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds
    cached[20..24].copy_from_slice(&152u32.to_le_bytes()); // sizeofcmds
    let cmd = 32usize;
    cached[cmd..cmd + 4].copy_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    cached[cmd + 4..cmd + 8].copy_from_slice(&152u32.to_le_bytes());
    cached[cmd + 64..cmd + 68].copy_from_slice(&1u32.to_le_bytes()); // nsects
    let section = cmd + 72;
    cached[section..section + 16].copy_from_slice(b"__all_image_info");
    cached[section + 32..section + 40].copy_from_slice(&info_addr.to_le_bytes());

    let mut sandbox = fixture_sandbox("old image");
    sandbox
        .kernel
        .memory
        .map_fixed(base, size, &[], true)
        .expect("map synthetic sealed cache");
    assert!(sandbox.kernel.memory.write_bytes(base, &cached));
    sandbox
        .kernel
        .memory
        .seal_mapping(base, size)
        .expect("seal synthetic cache");

    let root = std::env::temp_dir().join(format!(
        "macsandbox-perfexec-{}-{}",
        std::process::id(),
        base
    ));
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).expect("create test userland");
    let new_bytes = hello_macho("new image").expect("build new image");
    std::fs::write(bin.join("newprog"), &new_bytes).expect("write new image");
    let new_macho = MachO::parse(new_bytes).expect("parse new image");
    let new_header = new_macho.preferred_load_address();

    let mapped = MappedSharedCache {
        base,
        size: size as u64,
        dyld_mach_header: base,
        dyld_entry: base + 0x100,
        mapping_count: 0,
        shared: true,
        bytes_copied: 0,
    };
    let request = ExecRequest {
        pid: 1000,
        path: "/bin/newprog".to_string(),
        argv: Vec::new(),
        env: Vec::new(),
        attrs: SpawnAttributes::default(),
        file_actions: Vec::<SpawnFileAction>::new(),
        replace_current: true,
    };
    let layout = CacheLayout::default();
    let spec = prepare_exec_sandbox(&mut sandbox, &request, &layout, &mapped, &root)
        .expect("prepare preserved-cache exec");

    assert_eq!(spec.executable_path, "/bin/newprog");
    assert_eq!(spec.main_header_addr, new_header);
    assert!(
        sandbox.kernel.memory.is_sealed_mapping(base, size),
        "sealed cache mapping is preserved across exec"
    );
    assert_eq!(
        sandbox.kernel.memory.read_u32(base),
        Some(0xFEED_FACF),
        "synthetic cached dyld header still valid"
    );
    assert_eq!(
        sandbox.kernel.memory.read_u64(info_addr + 0x48),
        Some(DYLD_BOOTSTRAP_SCRATCH),
        "bootstrap rewrote dyld_all_image_infos over the cached mapping"
    );
    assert_eq!(
        sandbox
            .kernel
            .memory
            .read_u64(DYLD_BOOTSTRAP_SCRATCH + 0x20),
        Some(info_addr)
    );
    assert!(sandbox.kernel.memory.is_mapped(new_header, 4));
    assert_eq!(sandbox.kernel.shared_region_base, Some(base));
    assert_eq!(sandbox.kernel.shared_region_size, Some(size as u64));
    let _ = std::fs::remove_dir_all(&root);
}
