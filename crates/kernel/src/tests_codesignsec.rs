//! Synthetic code-signing metadata, `csrctl`, audit id and legacy audit tests.

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::identity::*;
use crate::ports::TASK_SELF_PORT;
use crate::process::{ProcessHost, ProcessRecord, SpawnRequest, SpawnResult};
use crate::syscalls::ext_abi as eabi;
use crate::*;

struct PublishedHost {
    published: Vec<ProcessRecord>,
}

impl ProcessHost for PublishedHost {
    fn spawn_child(
        &mut self,
        _kernel: &mut Kernel,
        _request: SpawnRequest,
    ) -> Result<SpawnResult, u64> {
        Err(ENOSYS)
    }

    fn published_processes(&self) -> Vec<ProcessRecord> {
        self.published.clone()
    }
}

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let _ = kernel.handle_syscall(&mut state);
    state
}

fn call_mach(kernel: &mut Kernel, trap: u32, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = (-(trap as i64)) as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let _ = kernel.handle_syscall(&mut state);
    state
}

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(!state.carry(), "expected success, got {state:?}");
    assert_eq!(state.x[0], expected_x0);
    assert_eq!(state.x[1], 0);
}

fn assert_err(state: &GuestState, expected_errno: u64) {
    assert!(state.carry(), "expected error {expected_errno}, got {state:?}");
    assert_eq!(state.x[0], expected_errno);
    assert_eq!(state.x[1], 0);
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_bytes_guest(kernel: &Kernel, addr: u64, len: usize) -> Vec<u8> {
    kernel
        .memory
        .read_bytes(addr, len)
        .expect("mapped bytes")
        .to_vec()
}

fn csops(kernel: &mut Kernel, ops: u32, addr: u64, size: u64) -> GuestState {
    let pid = kernel.pid as u64;
    call_bsd(kernel, SYS_CSOPS, &[pid, ops as u64, addr, size])
}

fn read_identity(kernel: &mut Kernel, ops: u32, buf: u64) -> String {
    write_guest(kernel, buf, &[0u8; 128]);
    let state = csops(kernel, ops, buf, 128);
    assert_ok(&state, 0);
    let hdr = read_bytes_guest(kernel, buf, 8);
    assert_eq!(&hdr[0..4], &[0, 0, 0, 0]);
    let total = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
    let payload = read_bytes_guest(kernel, buf + 8, total - 8);
    assert_eq!(payload.last(), Some(&0));
    String::from_utf8(payload[..payload.len() - 1].to_vec()).unwrap()
}

fn entitlement_payload(kernel: &mut Kernel, buf: u64) -> String {
    write_guest(kernel, buf, &[0u8; 1024]);
    let state = csops(kernel, CS_OPS_ENTITLEMENTS_BLOB, buf, 1024);
    assert_ok(&state, 0);
    let blob = read_bytes_guest(kernel, buf, 1024);
    assert_eq!(&blob[0..4], &[0xfa, 0xde, 0x71, 0x71]);
    let total = u32::from_be_bytes(blob[4..8].try_into().unwrap()) as usize;
    assert!(total > 8 && total <= 1024);
    String::from_utf8(blob[8..total].to_vec()).unwrap()
}

#[test]
fn code_signature_metadata_drives_csops_and_task_ports() {
    let mut kernel = Kernel::new();
    kernel.set_process(1234, 1, "/usr/bin/codesign");
    let buf = map_scratch(&mut kernel, 0x2000);
    let raw = vec![
        0xfa, 0xde, 0x0c, 0xc0, 0, 0, 0, 32, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let xml = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<plist version=\"1.0\"><dict>",
        "<key>com.apple.private.codesign.test</key><true/>",
        "<key>get-task-allow</key><true/>",
        "</dict></plist>\n"
    );
    kernel.apply_code_signature(CodeSignatureMetadata {
        cdhash: [0x5A; SIGNATURE_CDHASH_LEN],
        cdhash_type: 2,
        identifier: Some("com.apple.codesign".to_string()),
        team_id: Some("TEAM123456".to_string()),
        entitlements_xml: Some(xml.as_bytes().to_vec()),
        der_entitlements: Some(vec![0x30, 0x00]),
        code_directory_flags: eabi::CS_ADHOC
            | eabi::CS_HARD
            | eabi::CS_KILL
            | eabi::CS_RESTRICT
            | CS_RUNTIME,
        platform: 1,
        exec_segment_flags: 0x200,
        raw_signature: Some(raw.clone()),
    });

    // STATUS reports synthetic baseline plus the signature's CodeDirectory
    // flags and the get-task-allow entitlement (without CS_DEBUGGED, since the
    // kernel debug toggle is off).
    let state = csops(&mut kernel, CS_OPS_STATUS, buf, 4);
    assert_ok(&state, 0);
    let flags = u32::from_le_bytes(read_bytes_guest(&kernel, buf, 4).try_into().unwrap());
    let expected = DEFAULT_CS_FLAGS
        | CS_VALID
        | CS_PLATFORM_BINARY
        | eabi::CS_ADHOC
        | eabi::CS_HARD
        | eabi::CS_KILL
        | eabi::CS_RESTRICT
        | CS_RUNTIME
        | eabi::CS_GET_TASK_ALLOW;
    assert_eq!(flags, expected);
    assert_eq!(flags & eabi::CS_DEBUGGED, 0);

    // CDHASH / CDHASH_WITH_INFO return the stored cdhash and raw hash type.
    let state = csops(&mut kernel, CS_OPS_CDHASH, buf, 20);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf, 20), vec![0x5A; 20]);
    write_guest(&mut kernel, buf, &[0u8; 24]);
    let state = csops(&mut kernel, CS_OPS_CDHASH_WITH_INFO, buf, 21);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf, 20), vec![0x5A; 20]);
    assert_eq!(read_bytes_guest(&kernel, buf + 20, 1), vec![2]);

    // Entitlements blob returns the parsed XML payload; DER stays a zero
    // header (macOS 27 bootstrap-loop workaround).
    let payload = entitlement_payload(&mut kernel, buf);
    assert!(payload.contains("<key>com.apple.private.codesign.test</key>"));
    assert!(payload.contains("<key>get-task-allow</key>"));
    write_guest(&mut kernel, buf, &[0xAA; 32]);
    let state = csops(&mut kernel, CS_OPS_DER_ENTITLEMENTS_BLOB, buf, 32);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf, 8), vec![0u8; 8]);

    // CS_OPS_BLOB returns the raw embedded signature superblob.
    write_guest(&mut kernel, buf, &[0u8; 32]);
    let state = csops(&mut kernel, CS_OPS_BLOB, buf, 32);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf, 32), raw);

    // Identity/team id and validation category come from the metadata.
    assert_eq!(
        read_identity(&mut kernel, CS_OPS_IDENTITY, buf),
        "com.apple.codesign"
    );
    assert_eq!(
        read_identity(&mut kernel, CS_OPS_TEAMID, buf),
        "TEAM123456"
    );
    let state = csops(&mut kernel, CS_OPS_VALIDATION_CATEGORY, buf, 4);
    assert_ok(&state, 0);
    assert_eq!(
        u32::from_le_bytes(read_bytes_guest(&kernel, buf, 4).try_into().unwrap()),
        CS_VALIDATION_CATEGORY_PLATFORM
    );

    // get-task-allow permits self task_for_pid even without the debug toggle.
    let out = buf + 0x100;
    write_guest(&mut kernel, out, &0xdead_beefu32.to_le_bytes());
    let pid = kernel.pid as u64;
    let state = call_mach(&mut kernel, 45, &[TASK_SELF_PORT as u64, pid, out]);
    assert_eq!(state.x[0], KERN_SUCCESS);
    assert_eq!(
        u32::from_le_bytes(read_bytes_guest(&kernel, out, 4).try_into().unwrap()),
        TASK_SELF_PORT
    );
}

#[test]
fn csops_audittoken_reads_remote_code_sign_snapshot_and_der_entitlements() {
    let mut kernel = Kernel::new();
    kernel.set_process(1000, 1, "/sbin/launchd");
    let xml = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<plist version=\"1.0\"><dict>",
        "<key>com.apple.private.xpc.service-attach</key><true/>",
        "</dict></plist>\n"
    );
    let der = vec![0x30, 0x06, 0x30, 0x04, 0x04, 0x02, 0x01, 0x02];
    let mut target = ProcessRecord::new(2000, 1, "/bin/launchctl");
    target.audit.pidversion = 7;
    target.code_sign = CodeSignSnapshot {
        cs_flags: CS_VALID | CS_PLATFORM_BINARY | eabi::CS_RESTRICT,
        validation_category: CS_VALIDATION_CATEGORY_PLATFORM,
        signing_id: "com.apple.launchctl".to_string(),
        team_id: "TEAMREMOTE".to_string(),
        code_signature: Some(CodeSignatureMetadata {
            cdhash: [0x33; SIGNATURE_CDHASH_LEN],
            cdhash_type: 2,
            identifier: Some("com.apple.launchctl".to_string()),
            team_id: Some("TEAMREMOTE".to_string()),
            entitlements_xml: Some(xml.as_bytes().to_vec()),
            der_entitlements: Some(der.clone()),
            code_directory_flags: eabi::CS_RESTRICT,
            platform: 1,
            exec_segment_flags: 0,
            raw_signature: None,
        }),
        synthetic_entitlements: Vec::new(),
        debug_entitled: false,
    };
    kernel.set_process_host(Box::new(PublishedHost {
        published: vec![target],
    }));
    let buf = map_scratch(&mut kernel, 0x2000);
    let token = map_scratch(&mut kernel, 0x100);
    let mut tbytes = [0u8; 32];
    tbytes[20..24].copy_from_slice(&2000u32.to_le_bytes());
    tbytes[28..32].copy_from_slice(&7u32.to_le_bytes());
    write_guest(&mut kernel, token, &tbytes);

    let audittoken = |kernel: &mut Kernel, ops: u32, size: u64, token: u64| {
        call_bsd(
            kernel,
            SYS_CSOPS_AUDITTOKEN,
            &[2000, ops as u64, buf, size, token],
        )
    };

    // The remote DER entitlement payload is returned as a generic blob even
    // though local self-queries keep returning the empty zero header.
    write_guest(&mut kernel, buf, &[0xAA; 0x100]);
    let state = audittoken(&mut kernel, CS_OPS_DER_ENTITLEMENTS_BLOB, 0x100, token);
    assert_ok(&state, 0);
    let blob = read_bytes_guest(&kernel, buf, 8 + der.len());
    assert_eq!(
        u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]),
        CSMAGIC_EMBEDDED_DER_ENTITLEMENTS
    );
    assert_eq!(
        u32::from_be_bytes([blob[4], blob[5], blob[6], blob[7]]) as usize,
        8 + der.len()
    );
    assert_eq!(&blob[8..], &der[..]);
    let state = audittoken(&mut kernel, CS_OPS_DER_ENTITLEMENTS_BLOB, 8, token);
    assert_err(&state, ERANGE);

    // XML entitlements and identity fields come from the snapshot.
    write_guest(&mut kernel, buf, &[0u8; 1024]);
    let state = audittoken(&mut kernel, CS_OPS_ENTITLEMENTS_BLOB, 1024, token);
    assert_ok(&state, 0);
    let ent = read_bytes_guest(&kernel, buf, 1024);
    let total = u32::from_be_bytes([ent[4], ent[5], ent[6], ent[7]]) as usize;
    let xml_out = String::from_utf8(ent[8..total].to_vec()).unwrap();
    assert!(xml_out.contains("com.apple.private.xpc.service-attach"));
    assert_eq!(
        read_identity_from_audittoken(&mut kernel, CS_OPS_IDENTITY, buf, token),
        "com.apple.launchctl"
    );
    let state = audittoken(&mut kernel, CS_OPS_STATUS, 4, token);
    assert_ok(&state, 0);
    assert_eq!(
        read_bytes_guest(&kernel, buf, 4),
        (CS_VALID | CS_PLATFORM_BINARY | eabi::CS_RESTRICT).to_le_bytes()
    );
    let state = audittoken(&mut kernel, eabi::CS_OPS_PIDPATH, 128, token);
    assert_ok(&state, 0);
    let path = read_bytes_guest(&kernel, buf, "/bin/launchctl".len() + 1);
    assert_eq!(&path[.."/bin/launchctl".len()], b"/bin/launchctl");
    assert_eq!(path["/bin/launchctl".len()], 0);
    let state = audittoken(&mut kernel, CS_OPS_CDHASH, CS_CDHASH_LEN as u64, token);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf, CS_CDHASH_LEN), [0x33; 20]);
    let state = audittoken(&mut kernel, 99, 4, token);
    assert_err(&state, ENOTSUP);

    // Token pid/pidversion must match the target's published record.
    let mut bad = tbytes;
    bad[28..32].copy_from_slice(&8u32.to_le_bytes());
    let bad_token = map_scratch(&mut kernel, 0x100);
    write_guest(&mut kernel, bad_token, &bad);
    let state = audittoken(&mut kernel, CS_OPS_STATUS, 4, bad_token);
    assert_err(&state, ESRCH);
    let state = call_bsd(
        &mut kernel,
        SYS_CSOPS_AUDITTOKEN,
        &[2001, CS_OPS_STATUS as u64, buf, 4, token],
    );
    assert_err(&state, ESRCH);
}

fn read_identity_from_audittoken(
    kernel: &mut Kernel,
    ops: u32,
    buf: u64,
    token: u64,
) -> String {
    write_guest(kernel, buf, &[0u8; 128]);
    let state = call_bsd(
        kernel,
        SYS_CSOPS_AUDITTOKEN,
        &[2000, ops as u64, buf, 128, token],
    );
    assert_ok(&state, 0);
    let hdr = read_bytes_guest(kernel, buf, 8);
    let total = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
    let payload = read_bytes_guest(kernel, buf + 8, total - 8);
    String::from_utf8(payload[..payload.len() - 1].to_vec()).unwrap()
}

#[test]
fn real_metadata_missing_identity_returns_enoent_and_synthetic_keys_merge() {
    let mut kernel = Kernel::new();
    kernel.set_process(2345, 1, "/usr/bin/tool");
    let buf = map_scratch(&mut kernel, 0x2000);
    kernel.apply_code_signature(CodeSignatureMetadata {
        cdhash: [0x11; SIGNATURE_CDHASH_LEN],
        cdhash_type: 1,
        identifier: None,
        team_id: None,
        entitlements_xml: None,
        der_entitlements: None,
        code_directory_flags: 0,
        platform: 1,
        exec_segment_flags: 0,
        raw_signature: None,
    });
    // Real metadata with no identifier/team id reports ENOENT (unlike the
    // synthetic default where plausible placeholder strings are returned).
    let state = csops(&mut kernel, CS_OPS_IDENTITY, buf, 128);
    assert_err(&state, ENOENT);
    let state = csops(&mut kernel, CS_OPS_TEAMID, buf, 128);
    assert_err(&state, ENOENT);

    // CDHASH_WITH_INFO reports SHA-1 (type 1) for the stored hash.
    let state = csops(&mut kernel, CS_OPS_CDHASH_WITH_INFO, buf, 21);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf, 20), vec![0x11; 20]);
    assert_eq!(read_bytes_guest(&kernel, buf + 20, 1), vec![1]);

    // Synthetic entitlement keys are merged into an empty synthetic plist.
    kernel.set_synthetic_entitlements([
        "com.apple.private.security.no-sandbox",
        "com.apple.private.amfi.disable_validation",
    ]);
    let payload = entitlement_payload(&mut kernel, buf);
    assert!(payload.contains("<key>com.apple.private.security.no-sandbox</key><true/>"));
    assert!(payload.contains("<key>com.apple.private.amfi.disable_validation</key><true/>"));
    assert!(!payload.contains("get-task-allow"));
    assert!(!payload.contains("<dict/>"));

    // Debug toggle still adds get-task-allow and status flags.
    kernel.identity.set_debug_entitled(true);
    let payload = entitlement_payload(&mut kernel, buf);
    assert!(payload.contains("<key>get-task-allow</key><true/>"));
    let state = csops(&mut kernel, CS_OPS_STATUS, buf, 4);
    assert_ok(&state, 0);
    let flags = u32::from_le_bytes(read_bytes_guest(&kernel, buf, 4).try_into().unwrap());
    assert_ne!(flags & eabi::CS_GET_TASK_ALLOW, 0);
    assert_ne!(flags & eabi::CS_DEBUGGED, 0);

    // Replacing the synthetic key set drops previous synthetic keys.
    kernel.set_synthetic_entitlements(["com.apple.private.only"]);
    let payload = entitlement_payload(&mut kernel, buf);
    assert!(payload.contains("com.apple.private.only"));
    assert!(!payload.contains("no-sandbox"));

    // Clearing real metadata restores the deterministic synthetic defaults.
    kernel.identity.set_debug_entitled(false);
    kernel.clear_code_signature();
    let state = csops(&mut kernel, CS_OPS_STATUS, buf, 4);
    assert_ok(&state, 0);
    assert_eq!(
        u32::from_le_bytes(read_bytes_guest(&kernel, buf, 4).try_into().unwrap()),
        DEFAULT_CS_FLAGS
    );
    assert_eq!(
        read_identity(&mut kernel, CS_OPS_IDENTITY, buf),
        SYNTHETIC_SIGNING_ID
    );
    assert_eq!(
        read_identity(&mut kernel, CS_OPS_TEAMID, buf),
        SYNTHETIC_TEAM_ID
    );
    let state = csops(&mut kernel, CS_OPS_CDHASH_WITH_INFO, buf, 21);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf + 20, 1), vec![0]);
    assert_ne!(read_bytes_guest(&kernel, buf, 20), vec![0x11; 20]);
}

#[test]
fn csrctl_active_config_and_check_flavors() {
    let mut kernel = Kernel::new();
    kernel.set_process(1234, 1, "/usr/bin/csrutil");
    let buf = map_scratch(&mut kernel, 0x2000);

    // Default active config is 0 (SIP enabled).
    write_guest(&mut kernel, buf, &0xdead_beefu32.to_le_bytes());
    let state = call_bsd(
        &mut kernel,
        SYS_CSRCTL,
        &[eabi::CSR_SYSCALL_GET_ACTIVE_CONFIG as u64, buf, 4],
    );
    assert_ok(&state, 0);
    assert_eq!(
        u32::from_le_bytes(read_bytes_guest(&kernel, buf, 4).try_into().unwrap()),
        0
    );
    write_guest(&mut kernel, buf, &0u32.to_le_bytes());
    let state = call_bsd(&mut kernel, SYS_CSRCTL, &[0, buf, 4]);
    assert_ok(&state, 0);
    write_guest(&mut kernel, buf, &eabi::CSR_ALLOW_TASK_FOR_PID.to_le_bytes());
    let state = call_bsd(&mut kernel, SYS_CSRCTL, &[0, buf, 4]);
    assert_err(&state, EPERM);

    // Enabling flags makes matching masks succeed; invalid bits are masked
    // off and kernel-debugger allowance follows untrusted-kext/internal.
    kernel.set_csr_active_config(
        eabi::CSR_ALLOW_UNTRUSTED_KEXTS
            | eabi::CSR_ALLOW_TASK_FOR_PID
            | 0x8000_0000,
    );
    let expected = eabi::CSR_ALLOW_UNTRUSTED_KEXTS | eabi::CSR_ALLOW_TASK_FOR_PID;
    assert_eq!(kernel.csr_active_config(), expected);
    let state = call_bsd(
        &mut kernel,
        SYS_CSRCTL,
        &[eabi::CSR_SYSCALL_GET_ACTIVE_CONFIG as u64, buf, 4],
    );
    assert_ok(&state, 0);
    assert_eq!(
        u32::from_le_bytes(read_bytes_guest(&kernel, buf, 4).try_into().unwrap()),
        expected
    );
    write_guest(
        &mut kernel,
        buf,
        &(eabi::CSR_ALLOW_TASK_FOR_PID | eabi::CSR_ALLOW_KERNEL_DEBUGGER).to_le_bytes(),
    );
    let state = call_bsd(&mut kernel, SYS_CSRCTL, &[0, buf, 4]);
    assert_ok(&state, 0);
    write_guest(
        &mut kernel,
        buf,
        &(eabi::CSR_ALLOW_UNTRUSTED_KEXTS | eabi::CSR_ALLOW_UNRESTRICTED_FS).to_le_bytes(),
    );
    let state = call_bsd(&mut kernel, SYS_CSRCTL, &[0, buf, 4]);
    assert_err(&state, EPERM);
    // Device-configuration checks require config mode, which is never on.
    kernel.set_csr_active_config(eabi::CSR_ALLOW_DEVICE_CONFIGURATION);
    assert_eq!(
        kernel.csr_active_config(),
        eabi::CSR_ALLOW_DEVICE_CONFIGURATION
    );
    write_guest(
        &mut kernel,
        buf,
        &eabi::CSR_ALLOW_DEVICE_CONFIGURATION.to_le_bytes(),
    );
    let state = call_bsd(&mut kernel, SYS_CSRCTL, &[0, buf, 4]);
    assert_err(&state, EPERM);

    // Argument validation and unknown ops.
    let state = call_bsd(&mut kernel, SYS_CSRCTL, &[0, 0, 4]);
    assert_err(&state, EINVAL);
    let state = call_bsd(&mut kernel, SYS_CSRCTL, &[0, buf, 3]);
    assert_err(&state, EINVAL);
    let state = call_bsd(
        &mut kernel,
        SYS_CSRCTL,
        &[eabi::CSR_SYSCALL_GET_ACTIVE_CONFIG as u64, buf, 8],
    );
    assert_err(&state, EINVAL);
    let state = call_bsd(&mut kernel, SYS_CSRCTL, &[0, 0x10, 4]);
    assert_err(&state, EFAULT);
    let state = call_bsd(&mut kernel, SYS_CSRCTL, &[2, buf, 4]);
    assert_err(&state, ENOSYS);
}

#[test]
fn audit_ids_and_legacy_audit_records_share_session_state() {
    let mut kernel = Kernel::new();
    kernel.set_process(2000, 1, "/bin/audit");
    let buf = map_scratch(&mut kernel, 0x2000);

    // getaudit_addr hides the real mask from non-root callers.
    let state = call_bsd(&mut kernel, eabi::SYS_GETAUDIT_ADDR, &[buf, 48]);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, buf + 4, 4), vec![0xff; 4]);
    assert_eq!(read_bytes_guest(&kernel, buf + 8, 4), vec![0xff; 4]);

    // getauid returns AU_DEFAUDITID initially.
    let state = call_bsd(&mut kernel, eabi::SYS_GETAUID, &[buf]);
    assert_ok(&state, 0);
    assert_eq!(
        u32::from_le_bytes(read_bytes_guest(&kernel, buf, 4).try_into().unwrap()),
        AU_DEFAUDITID
    );
    // setauid requires root, then updates audit_auid and getaudit_addr.
    write_guest(&mut kernel, buf, &501u32.to_le_bytes());
    let state = call_bsd(&mut kernel, eabi::SYS_SETAUID, &[buf]);
    assert_err(&state, EPERM);
    kernel.euid = 0;
    kernel.uid = 0;
    let state = call_bsd(&mut kernel, eabi::SYS_SETAUID, &[buf]);
    assert_ok(&state, 0);
    assert_eq!(kernel.identity.audit_auid, 501);
    let state = call_bsd(&mut kernel, eabi::SYS_GETAUID, &[buf]);
    assert_ok(&state, 0);
    assert_eq!(
        u32::from_le_bytes(read_bytes_guest(&kernel, buf, 4).try_into().unwrap()),
        501
    );
    let state = call_bsd(&mut kernel, eabi::SYS_GETAUDIT_ADDR, &[buf, 48]);
    assert_ok(&state, 0);
    let aia = read_bytes_guest(&kernel, buf, 48);
    assert_eq!(u32::from_le_bytes(aia[0..4].try_into().unwrap()), 501);

    // Legacy getaudit (355): omitted length defaults to the 24-byte struct.
    write_guest(&mut kernel, buf, &[0u8; 32]);
    let state = call_bsd(&mut kernel, eabi::SYS_GETAUDIT, &[buf]);
    assert_ok(&state, 0);
    let info = read_bytes_guest(&kernel, buf, 24);
    assert_eq!(u32::from_le_bytes(info[0..4].try_into().unwrap()), 501);
    assert_eq!(
        i32::from_le_bytes(info[20..24].try_into().unwrap()),
        DEFAULT_AUDIT_SESSION_ID as i32
    );
    // Short length copies a prefix only.
    write_guest(&mut kernel, buf, &[0xAA; 32]);
    let state = call_bsd(&mut kernel, eabi::SYS_GETAUDIT, &[buf, 12]);
    assert_ok(&state, 0);
    assert_eq!(
        u32::from_le_bytes(read_bytes_guest(&kernel, buf, 4).try_into().unwrap()),
        501
    );
    assert_eq!(read_bytes_guest(&kernel, buf + 12, 4), vec![0xAA; 4]);
    let state = call_bsd(&mut kernel, eabi::SYS_GETAUDIT, &[0, 24]);
    assert_err(&state, EFAULT);

    // Legacy setaudit (356): root-only, updates auid/masks/asid. Assign ASID
    // (-1) when requested.
    let mut legacy = vec![0u8; 24];
    legacy[0..4].copy_from_slice(&777u32.to_le_bytes());
    legacy[4..8].copy_from_slice(&1u32.to_le_bytes());
    legacy[8..12].copy_from_slice(&2u32.to_le_bytes());
    legacy[12..16].copy_from_slice(&(-1i32).to_le_bytes());
    legacy[20..24].copy_from_slice(&(-1i32).to_le_bytes());
    write_guest(&mut kernel, buf, &legacy);
    kernel.euid = 501;
    kernel.uid = 501;
    let state = call_bsd(&mut kernel, eabi::SYS_SETAUDIT, &[buf, 24]);
    assert_err(&state, EPERM);
    let state = call_bsd(&mut kernel, eabi::SYS_SETAUDIT, &[buf, 12]);
    assert_err(&state, EINVAL);
    let state = call_bsd(&mut kernel, eabi::SYS_SETAUDIT, &[0, 24]);
    assert_err(&state, EFAULT);
    kernel.euid = 0;
    kernel.uid = 0;
    let state = call_bsd(&mut kernel, eabi::SYS_SETAUDIT, &[buf, 24]);
    assert_ok(&state, 0);
    assert_eq!(kernel.identity.audit_auid, 777);
    assert_eq!(kernel.identity.audit_mask_success, 1);
    assert_eq!(kernel.identity.audit_mask_failure, 2);
    assert_ne!(kernel.identity.audit_asid, DEFAULT_AUDIT_SESSION_ID);
    let session = kernel.identity.audit_session().expect("session");
    assert_eq!(session.auid, 777);
    assert_eq!(session.asid, kernel.identity.audit_asid);
    // Audit tokens carry the updated auid/asid consistently.
    let token = kernel.identity.audit_token(
        kernel.pid,
        kernel.uid,
        kernel.euid,
        kernel.gid,
        kernel.egid,
    );
    assert_eq!(token[0], 777);
    assert_eq!(token[6], kernel.identity.audit_asid);
    let state = call_bsd(&mut kernel, eabi::SYS_GETAUDIT_ADDR, &[buf, 48]);
    assert_ok(&state, 0);
    let aia = read_bytes_guest(&kernel, buf, 48);
    assert_eq!(u32::from_le_bytes(aia[0..4].try_into().unwrap()), 777);
    assert_eq!(u32::from_le_bytes(aia[4..8].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(aia[8..12].try_into().unwrap()), 2);
    assert_eq!(
        i32::from_le_bytes(aia[36..40].try_into().unwrap()) as u32,
        kernel.identity.audit_asid
    );

    // setaudit_addr with AU_ASSIGN_ASID copies the assigned session back out.
    let mut assign = vec![0u8; 48];
    assign[0..4].copy_from_slice(&888u32.to_le_bytes());
    assign[16..20].copy_from_slice(&AU_IPV4.to_le_bytes());
    assign[36..40].copy_from_slice(&(-1i32).to_le_bytes());
    assign[40..48].copy_from_slice(&0x4000u64.to_le_bytes());
    write_guest(&mut kernel, buf, &assign);
    let state = call_bsd(&mut kernel, eabi::SYS_SETAUDIT_ADDR, &[buf, 48]);
    assert_ok(&state, 0);
    assert_eq!(kernel.identity.audit_auid, 888);
    let assigned_asid = kernel.identity.audit_asid;
    assert_ne!(assigned_asid, DEFAULT_AUDIT_SESSION_ID);
    let out = read_bytes_guest(&kernel, buf, 48);
    assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), 888);
    assert_eq!(
        i32::from_le_bytes(out[36..40].try_into().unwrap()) as u32,
        assigned_asid
    );
    assert_eq!(u64::from_le_bytes(out[40..48].try_into().unwrap()), 0x4000);
}

#[test]
fn plugin_trust_overlay_registers_cdhash_and_scoped_csr_bit() {
    let mut kernel = Kernel::new();
    kernel.set_process(1234, 1, "/System/Library/PrivateFrameworks/SkyLight.framework");
    assert!(!kernel.plugin_trust_active());
    assert_eq!(kernel.csr_active_config(), 0);
    assert!(!kernel.csr_check_mask(eabi::CSR_ALLOW_UNRESTRICTED_FS));

    let cdhash = [0x5Au8; 20];
    kernel.trust_plugin_cdhash(cdhash);
    assert!(kernel.plugin_trust_active());
    assert_eq!(kernel.trusted_plugin_cdhash_count(), 1);
    assert!(kernel.plugin_cdhash_trusted(&cdhash));
    assert!(!kernel.plugin_cdhash_trusted(&[0x5A; 19]));
    assert!(!kernel.plugin_cdhash_trusted(&[0xA5; 20]));

    // The scoped overlay grants only CSR_ALLOW_UNRESTRICTED_FS, matching the
    // writable Data plugin-root trust requirement; other SIP checks stay off.
    assert!(kernel.csr_check_mask(eabi::CSR_ALLOW_UNRESTRICTED_FS));
    assert_eq!(
        kernel.csr_active_config(),
        eabi::CSR_ALLOW_UNRESTRICTED_FS
    );
    assert!(!kernel.csr_check_mask(eabi::CSR_ALLOW_TASK_FOR_PID));

    let buf = map_scratch(&mut kernel, 0x2000);
    write_guest(&mut kernel, buf, &eabi::CSR_ALLOW_UNRESTRICTED_FS.to_le_bytes());
    let state = call_bsd(&mut kernel, SYS_CSRCTL, &[0, buf, 4]);
    assert_ok(&state, 0);
    write_guest(&mut kernel, buf, &eabi::CSR_ALLOW_TASK_FOR_PID.to_le_bytes());
    let state = call_bsd(&mut kernel, SYS_CSRCTL, &[0, buf, 4]);
    assert_err(&state, EPERM);
    write_guest(&mut kernel, buf, &0u32.to_le_bytes());
    let state = call_bsd(
        &mut kernel,
        SYS_CSRCTL,
        &[eabi::CSR_SYSCALL_GET_ACTIVE_CONFIG as u64, buf, 4],
    );
    assert_ok(&state, 0);
    assert_eq!(
        u32::from_le_bytes(read_bytes_guest(&kernel, buf, 4).try_into().unwrap()),
        eabi::CSR_ALLOW_UNRESTRICTED_FS
    );

    // AMFI call 95 reports the registered plugin CDHash as present (result 1)
    // using the first 20 bytes, while other CDHashes remain not found (0).
    let amfi = map_scratch(&mut kernel, 0x100);
    write_guest(&mut kernel, amfi, b"AMFI\0");
    let arg = map_scratch(&mut kernel, 0x100);
    let data = map_scratch(&mut kernel, 0x100);
    write_guest(&mut kernel, data, &[0x5Au8; 64]);
    write_guest(&mut kernel, arg, &data.to_le_bytes());
    write_guest(&mut kernel, arg + 8, &20u32.to_le_bytes());
    write_guest(&mut kernel, arg + 12, &0u32.to_le_bytes());
    write_guest(&mut kernel, arg + 16, &0u64.to_le_bytes());
    let state = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 95, arg]);
    assert_ok(&state, 0);
    assert_eq!(
        u64::from_le_bytes(read_bytes_guest(&kernel, arg + 16, 8).try_into().unwrap()),
        1
    );
    write_guest(&mut kernel, data, &[0xA5u8; 32]);
    let state = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 95, arg]);
    assert_ok(&state, 0);
    assert_eq!(
        u64::from_le_bytes(read_bytes_guest(&kernel, arg + 16, 8).try_into().unwrap()),
        0
    );

    // Clearing the overlay restores SIP-enabled defaults immediately.
    kernel.clear_plugin_trust();
    assert!(!kernel.plugin_trust_active());
    assert_eq!(kernel.csr_active_config(), 0);
    assert!(!kernel.csr_check_mask(eabi::CSR_ALLOW_UNRESTRICTED_FS));
    write_guest(&mut kernel, data, &[0x5Au8; 20]);
    let state = call_bsd(&mut kernel, SYS_MAC_SYSCALL, &[amfi, 95, arg]);
    assert_ok(&state, 0);
    assert_eq!(
        u64::from_le_bytes(read_bytes_guest(&kernel, arg + 16, 8).try_into().unwrap()),
        0
    );
}
