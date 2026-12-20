use std::sync::{Mutex, MutexGuard};

use macsandbox_fixture::hello_macho;
use macsandbox_loader::MachO;
use macsandbox_runtime::{
    COMMPAGE_DATA_ADDR, COMMPAGE_PAGE_SIZE, COMMPAGE_RO_ADDR, COMMPAGE_TEXT_ADDR,
    DEFAULT_GUARD_SIZE, DEFAULT_STACK_TOP, LaunchSpec, Sandbox, build_initial_stack,
};

/// Guest virtual address == host virtual address, so two sandboxes running in
/// parallel threads of this test binary cannot share the image or commpage
/// addresses. Serialize the tests that create a Sandbox.
static SANDBOX_LOCK: Mutex<()> = Mutex::new(());

fn sandbox_guard() -> MutexGuard<'static, ()> {
    SANDBOX_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn hello_image() -> MachO {
    let bytes = hello_macho("startup integration hello\n").expect("build fixture");
    MachO::parse(bytes).expect("parse fixture")
}

fn read_c_string(memory: &macsandbox_kernel::GuestMemory, addr: u64) -> String {
    let mut bytes = Vec::new();
    let mut cursor = addr;
    loop {
        let byte = memory
            .read_bytes(cursor, 1)
            .unwrap_or_else(|| panic!("unmapped string byte at {cursor:#x}"))[0];
        if byte == 0 {
            break;
        }
        bytes.push(byte);
        cursor += 1;
    }
    String::from_utf8(bytes).expect("utf-8 guest string")
}

#[test]
fn from_macho_installs_commpage_at_documented_addresses() {
    let _guard = sandbox_guard();
    let macho = hello_image();
    let sandbox = Sandbox::from_macho(&macho).expect("create sandbox");
    let mapping = sandbox.commpage_mapping();
    assert!(
        mapping.is_mapped(),
        "commpage should be mapped on this host (got {mapping:?})"
    );
    let memory = &sandbox.kernel.memory;
    assert!(memory.is_mapped(COMMPAGE_DATA_ADDR, COMMPAGE_PAGE_SIZE));
    assert!(memory.is_mapped(COMMPAGE_RO_ADDR, COMMPAGE_PAGE_SIZE));
    assert!(memory.is_mapped(COMMPAGE_TEXT_ADDR, COMMPAGE_PAGE_SIZE));

    let data = memory
        .read_bytes(COMMPAGE_DATA_ADDR, COMMPAGE_PAGE_SIZE)
        .expect("data page readable");
    assert_eq!(&data[0x000..0x010], b"commpage 64-bit\0");
    assert_eq!(u16::from_le_bytes([data[0x01E], data[0x01F]]), 3);
    assert_eq!(data[0x025], 14, "16 KiB guest page shift");
    assert_eq!(data[0x037], 14, "kernel page shift");
    assert_eq!(
        u64::from_le_bytes(data[0x160..0x168].try_into().unwrap()),
        0x80,
        "DYLD_FLAGS.disablePageInLinking"
    );

    let ro = memory
        .read_bytes(COMMPAGE_RO_ADDR, 0x040)
        .expect("RO alias readable");
    assert_eq!(ro[0x025], 14);
    assert_eq!(ro[0x037], 14);

    let text = memory
        .read_bytes(COMMPAGE_TEXT_ADDR, 16)
        .expect("PFZ text page readable");
    let (words, _) = text.as_chunks::<4>();
    for word in words {
        assert_eq!(u32::from_le_bytes(*word), 0xD65F_03C0, "PFZ stubs are RET");
    }
}

#[test]
fn start_runs_hello_with_default_main_stack_and_guard_gap() {
    let _guard = sandbox_guard();
    let macho = hello_image();
    let entry = macho.entry;
    let header = macho
        .segments
        .iter()
        .find(|seg| seg.name == "__TEXT")
        .expect("__TEXT segment")
        .vmaddr;
    let mut sandbox = Sandbox::from_macho(&macho).expect("create sandbox");
    let spec = LaunchSpec::simple("/bin/hello", header);

    let code = sandbox.start(entry, &spec).expect("start hello");
    assert_eq!(code, 0);

    let top = DEFAULT_STACK_TOP;
    let base = top - spec.stack_size;
    let guard = base - spec.guard_size;
    assert_eq!(spec.stack_size, 8 * 1024 * 1024);
    assert_eq!(spec.guard_size, DEFAULT_GUARD_SIZE);
    assert!(
        sandbox
            .kernel
            .memory
            .is_mapped(base, spec.stack_size as usize)
    );
    assert!(sandbox.kernel.memory.is_mapped(top - 8, 8));
    assert!(
        !sandbox
            .kernel
            .memory
            .is_mapped(guard, spec.guard_size as usize)
    );
    assert!(!sandbox.kernel.memory.is_mapped(guard + 1, 1));
    assert_eq!(sandbox.kernel.usrstack, top);

    // The stack frame is laid out near the top of the mapping: the 16-byte
    // pad is zero.
    let stack_text = sandbox
        .kernel
        .memory
        .read_bytes(top - 16, 16)
        .expect("stack top readable");
    assert_eq!(stack_text, &[0u8; 16]);
    // Rebuilding the same frame on a scratch mapping yields the same header
    // word at the lowest slot and a 16-byte-aligned SP; sanity-check that the
    // public frame builder is usable independently of Sandbox::start.
    let mut scratch = macsandbox_kernel::GuestMemory::new();
    let scratch_spec =
        LaunchSpec::simple("/bin/hello", header).with_stack(0x2_0000_0000, 0x2_0000, 0x4000);
    let startup = scratch_spec.startup_spec();
    scratch
        .map_fixed(0x2_0000_0000 - 0x2_0000, 0x2_0000, &[], true)
        .unwrap();
    let built = build_initial_stack(&mut scratch, &startup).expect("scratch stack");
    assert_eq!(built.sp % 16, 0);
    assert_eq!(scratch.read_u64(built.sp), Some(header));
}

#[test]
fn prepare_start_lays_out_kernel_args_and_updates_usrstack() {
    let _guard = sandbox_guard();
    let macho = hello_image();
    let header = macho
        .segments
        .iter()
        .find(|seg| seg.name == "__TEXT")
        .expect("__TEXT segment")
        .vmaddr;
    let mut sandbox = Sandbox::from_macho(&macho).expect("create sandbox");
    let top = 0x2_0000_0000u64;
    let size = 0x2_0000u64;
    let guard = 0x4000u64;
    let spec = LaunchSpec::new(
        "/bin/ls",
        vec!["/bin/ls".into(), "-la".into()],
        vec!["PATH=/usr/bin:/bin".into()],
        header,
    )
    .with_stack(top, size, guard)
    .with_entropy_seed(0x1234_5678_9ABC_DEF0);

    let info = sandbox.prepare_start(&spec).expect("prepare start");
    let memory = &sandbox.kernel.memory;

    assert_eq!(info.sp % 16, 0);
    assert_eq!(info.argc, 2);
    assert_eq!(memory.read_u64(info.sp), Some(header));
    assert_eq!(memory.read_u64(info.sp + 8), Some(2));
    assert_eq!(info.argv_ptr, info.sp + 16);

    // argv[0], argv[1], NULL, envp[0], NULL, apple[0]...
    assert_eq!(
        read_c_string(memory, memory.read_u64(info.argv_ptr).unwrap()),
        "/bin/ls"
    );
    assert_eq!(
        read_c_string(memory, memory.read_u64(info.argv_ptr + 8).unwrap()),
        "-la"
    );
    assert_eq!(memory.read_u64(info.argv_ptr + 16), Some(0));
    assert_eq!(info.envp_ptr, info.argv_ptr + 24);
    assert_eq!(
        read_c_string(memory, memory.read_u64(info.envp_ptr).unwrap()),
        "PATH=/usr/bin:/bin"
    );
    assert_eq!(memory.read_u64(info.envp_ptr + 8), Some(0));
    assert_eq!(info.apple_ptr, info.envp_ptr + 16);

    let mut apple = Vec::new();
    let mut cursor = info.apple_ptr;
    loop {
        let ptr = memory.read_u64(cursor).expect("apple pointer slot");
        if ptr == 0 {
            break;
        }
        apple.push(read_c_string(memory, ptr));
        cursor += 8;
    }
    assert_eq!(apple[0], "executable_path=/bin/ls");
    assert!(apple.iter().any(|entry| entry == "pfz=0xfffff0000"));
    assert!(apple.iter().any(|entry| entry == "executable_file=0x1,0x2"));
    assert!(apple.iter().any(|entry| entry == "th_port=0x303"));
    assert!(apple.iter().any(|entry| entry == "dyld_flags=0x80"));
    assert!(
        apple
            .iter()
            .any(|entry| entry == "main_stack=0x200000000,0x20000,0x1fffdc000,0x24000")
    );
    assert!(
        apple
            .iter()
            .any(|entry| entry.starts_with("stack_guard=0x"))
    );
    assert!(
        apple
            .iter()
            .any(|entry| entry.starts_with("malloc_entropy=0x"))
    );
    assert!(apple.iter().any(|entry| entry.starts_with("ptr_munge=0x")));
    assert!(
        !apple
            .iter()
            .any(|entry| entry.starts_with("ptrauth_disabled="))
    );

    // The first apple string is the first string in the string area, just
    // above the apple NULL terminator plus a 0..15-byte alignment gap.
    let first_apple_ptr = memory.read_u64(info.apple_ptr).unwrap();
    assert!(first_apple_ptr >= cursor + 8);
    assert!(first_apple_ptr <= cursor + 8 + 15);
    assert_eq!(
        read_c_string(memory, first_apple_ptr),
        "executable_path=/bin/ls"
    );

    // Stack mapping and guard gap.
    let base = top - size;
    assert!(memory.is_mapped(base, size as usize));
    assert!(memory.is_mapped(info.sp, 8));
    assert!(!memory.is_mapped(base - guard, guard as usize));
    assert!(!memory.is_mapped(base - 1, 1));
    assert_eq!(sandbox.kernel.usrstack, top);

    // A second prepare_start at the same address fails cleanly with a memory
    // error rather than silently corrupting the existing stack.
    let second = sandbox.prepare_start(&spec);
    assert!(second.is_err());
}

#[test]
fn prepare_start_rejects_bad_geometry() {
    let _guard = sandbox_guard();
    let macho = hello_image();
    let header = macho
        .segments
        .iter()
        .find(|seg| seg.name == "__TEXT")
        .expect("__TEXT segment")
        .vmaddr;
    let mut sandbox = Sandbox::from_macho(&macho).expect("create sandbox");

    // Size not a multiple of the 16 KiB guest page.
    let bad = LaunchSpec::simple("/bin/hello", header).with_stack(0x2_0000_0000, 0x1000, 0x4000);
    assert!(sandbox.prepare_start(&bad).is_err());

    // Stack top too small for the requested size.
    let bad = LaunchSpec::simple("/bin/hello", header).with_stack(0x1000, 0x1_0000, 0x4000);
    assert!(sandbox.prepare_start(&bad).is_err());

    // Too many argv+envp+apple entries for dyld's KernelArgs.
    let mut spec =
        LaunchSpec::simple("/bin/hello", header).with_stack(0x2_0000_0000, 0x2_0000, 0x4000);
    spec.argv = (0..130).map(|i| format!("arg{i}")).collect();
    assert!(sandbox.prepare_start(&spec).is_err());
    // A failed start must not leave the stack mapped.
    assert!(
        !sandbox
            .kernel
            .memory
            .is_mapped(0x2_0000_0000 - 0x2_0000, 0x2_0000)
    );
}
