use macsandbox_kernel::GuestMemory;
use macsandbox_loader::MachO;

use crate::startup::{
    AppleParams, DEFAULT_STACK_SIZE, DEFAULT_STACK_TOP, LaunchSpec, MAX_KERNEL_ARGS,
    build_apple_strings, build_initial_stack,
};

fn find_apple<'a>(apple: &'a [String], key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    apple
        .iter()
        .find_map(|entry| entry.strip_prefix(&prefix))
}

fn is_lower_hex_40(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[test]
fn launch_spec_emits_cdhash_and_boothash_apple_entries() {
    let cdhash = [0xABu8; 20];
    let boothash = [0x0Fu8; 20];
    let spec = LaunchSpec::simple("/sbin/launchd", 0x1_0000_0000)
        .with_executable_hashes(cdhash, boothash);
    let startup = spec.startup_spec();

    assert_eq!(startup.apple[0], "executable_path=/sbin/launchd");
    let cd = find_apple(&startup.apple, "executable_cdhash").expect("cdhash entry");
    let boot = find_apple(&startup.apple, "executable_boothash").expect("boothash entry");
    assert_eq!(cd, "ab".repeat(20));
    assert_eq!(boot, "0f".repeat(20));
    assert!(is_lower_hex_40(cd));
    assert!(is_lower_hex_40(boot));
    assert_eq!(
        startup
            .apple
            .iter()
            .filter(|s| s.starts_with("executable_cdhash="))
            .count(),
        1
    );
    assert_eq!(
        startup
            .apple
            .iter()
            .filter(|s| s.starts_with("executable_boothash="))
            .count(),
        1
    );
    assert!(startup.apple.len() <= MAX_KERNEL_ARGS);

    // Even a hand-built LaunchSpec with no explicit hashes emits deterministic
    // well-formed 40-hex entries.
    let default_startup = LaunchSpec::simple("/bin/handbuilt", 0x1_0000_0000).startup_spec();
    let default_cd = find_apple(&default_startup.apple, "executable_cdhash")
        .expect("default cdhash entry");
    let default_boot = find_apple(&default_startup.apple, "executable_boothash")
        .expect("default boothash entry");
    assert!(is_lower_hex_40(default_cd));
    assert!(is_lower_hex_40(default_boot));
    assert_eq!(
        default_cd,
        find_apple(
            &LaunchSpec::simple("/bin/handbuilt", 0x1_0000_0000)
                .startup_spec()
                .apple,
            "executable_cdhash"
        )
        .unwrap()
    );
}

#[test]
fn launch_spec_derives_hashes_from_main_macho() {
    let image = macsandbox_fixture::hello_macho("hi").expect("fixture macho");
    let macho = MachO::parse(image.clone()).expect("parse fixture");
    let spec = LaunchSpec::simple("/bin/hello", 0x1_0000_0000).with_macho_hashes(&macho);
    let startup = spec.startup_spec();

    let cd = find_apple(&startup.apple, "executable_cdhash").expect("cdhash entry");
    let boot = find_apple(&startup.apple, "executable_boothash").expect("boothash entry");
    let expected_cd = macho
        .executable_cdhash()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let expected_boot = macho
        .executable_boothash()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(cd, expected_cd);
    assert_eq!(boot, expected_boot);
    assert!(is_lower_hex_40(cd));
    assert!(is_lower_hex_40(boot));

    // Same image -> same entries; different image -> different entries.
    let same = LaunchSpec::simple("/bin/hello", 0x1_0000_0000)
        .with_macho_hashes(&MachO::parse(image.clone()).unwrap())
        .startup_spec();
    assert_eq!(startup.apple, same.apple);
    let other_image = macsandbox_fixture::hello_macho("bye").expect("other fixture");
    let other = LaunchSpec::simple("/bin/hello", 0x1_0000_0000)
        .with_macho_hashes(&MachO::parse(other_image).unwrap())
        .startup_spec();
    assert_ne!(
        find_apple(&other.apple, "executable_cdhash"),
        Some(cd)
    );
}

#[test]
fn apple_hash_entries_are_optional_and_well_formed() {
    let params = AppleParams::new("/bin/ls", [1, 2, 3, 4]);
    let apple = build_apple_strings(&params);
    assert!(find_apple(&apple, "executable_cdhash").is_none());
    assert!(find_apple(&apple, "executable_boothash").is_none());

    let mut with_hashes = params;
    with_hashes.executable_cdhash = Some([0x01; 20]);
    with_hashes.executable_boothash = Some([0xFE; 20]);
    let apple = build_apple_strings(&with_hashes);
    assert_eq!(
        find_apple(&apple, "executable_cdhash"),
        Some("01".repeat(20).as_str())
    );
    assert_eq!(
        find_apple(&apple, "executable_boothash"),
        Some("fe".repeat(20).as_str())
    );
}

#[test]
fn extra_hash_entries_lay_out_on_initial_stack() {
    let stack_size = 0x1_0000u64;
    let stack_top = 0x2_4000_0000u64 + stack_size;
    let base = stack_top - stack_size;
    let mut memory = GuestMemory::new();
    memory
        .map_fixed(base, stack_size as usize, &[], true)
        .expect("map test stack");
    let spec = LaunchSpec::simple("/bin/ls", 0x1_0000_0000)
        .with_stack(stack_top, stack_size, 0x4000)
        .with_executable_hashes([0x12; 20], [0x34; 20]);
    let startup = spec.startup_spec();
    let info = build_initial_stack(&mut memory, &startup).expect("stack layout");
    assert_eq!(info.sp % 16, 0);

    // Walk the apple[] pointer array and confirm both hash strings are present.
    let mut entries = Vec::new();
    let mut index = 0u64;
    loop {
        let ptr = memory
            .read_u64(info.apple_ptr + index * 8)
            .expect("apple slot");
        if ptr == 0 {
            break;
        }
        let mut bytes = Vec::new();
        let mut cursor = ptr;
        loop {
            let byte = memory.read_bytes(cursor, 1).expect("string byte")[0];
            if byte == 0 {
                break;
            }
            bytes.push(byte);
            cursor += 1;
        }
        entries.push(String::from_utf8(bytes).expect("utf8"));
        index += 1;
    }
    assert_eq!(entries.len(), startup.apple.len());
    assert_eq!(
        find_apple(&entries, "executable_cdhash"),
        Some("12".repeat(20).as_str())
    );
    assert_eq!(
        find_apple(&entries, "executable_boothash"),
        Some("34".repeat(20).as_str())
    );
    assert!(startup.apple.len() < MAX_KERNEL_ARGS);
}

#[test]
fn default_stack_constants_unchanged() {
    assert_eq!(DEFAULT_STACK_TOP, 0x1_6FE0_0000);
    assert_eq!(DEFAULT_STACK_SIZE, 0x0080_0000);
}
