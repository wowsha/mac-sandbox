//! Regression tests for the Foundation/FeatureFlags/plist fixes:
//! port-name invariants, synthetic virtual files, Data-volume mount records,
//! Mach notification ids, guarded-port transfer, normalized Mach copyout with
//! fresh voucher rights, and dispatch workloop event delivery/returns.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi as vabi;
use macsandbox_vfs::{ROOT_DEV, Vfs};

use crate::abi::*;
use crate::mach_bridge::OolPortRef;
use crate::ports::{PortKind, PortTable};
use crate::sync::kqueue::{KEVENT_QOS_SIZE, KeventQos};
use crate::syscalls::attrlist as attr;
use crate::threads::THREAD_TAG_WORKQUEUE;
use crate::workqueue::{WQ_KEVENT_LIST_BYTES, WorkqWorkerState};
use crate::{Kernel, SyscallOutcome};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct Fixture {
    base: PathBuf,
    data: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-foundationfix-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let base = root.join("base");
        let data = root.join("data");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        Self { base, data }
    }

    fn vfs(&self) -> Vfs {
        Vfs::new_with_data(self.base.clone(), self.data.clone())
    }

    fn kernel(&self) -> Kernel {
        Kernel::with_vfs(self.vfs())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(root) = self.base.parent() {
            let _ = std::fs::remove_dir_all(root);
        }
    }
}

fn read_guest_file(vfs: &mut Vfs, path: &str) -> Vec<u8> {
    let fd = vfs.open(path, vabi::O_RDONLY).expect("open guest file");
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = vfs.read(fd, &mut buf).expect("read guest file");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    vfs.close(fd).expect("close guest file");
    out
}

fn assert_cstr_field(buf: &[u8], expected: &str) {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    assert_eq!(&buf[..end], expected.as_bytes());
}

#[test]
fn port_names_are_always_three_mod_four() {
    let mut ports = PortTable::new();
    let mut names = Vec::new();
    for _ in 0..32 {
        let name = ports.allocate_receive(PortKind::Generic);
        assert_eq!(name & 3, 3, "port name {name:#x} violates IE_BITS_ROLL_MASK");
        names.push(name);
        for other in &names[..names.len() - 1] {
            assert_ne!(*other, name);
        }
    }
    for name in [
        ports.allocate_send_right(PortKind::Generic),
        ports.allocate_send_receive(PortKind::SpecialReplyPort),
        ports.allocate_voucher(),
        ports.allocate_port_set(),
        ports.allocate_dead_name(),
        ports.construct_port(MPO_INSERT_SEND_RIGHT, 0, 0),
    ] {
        assert_eq!(name & 3, 3, "port name {name:#x} violates IE_BITS_ROLL_MASK");
    }
}

#[test]
fn feature_flags_virtual_plists_are_served() {
    let fx = Fixture::new();
    let mut vfs = fx.vfs();
    let domains = [
        "/System/Library/FeatureFlags/Domain/CoreFoundation.plist",
        "/System/Library/FeatureFlags/Unified/Domain/CoreFoundation.plist",
        "/Library/Preferences/FeatureFlags/Domain/CoreFoundation.plist",
    ];
    for path in domains {
        let text = String::from_utf8(read_guest_file(&mut vfs, path)).expect("UTF-8 plist");
        assert!(text.contains("<key>CFPreferencesWorkloops</key>"), "{path}");
        assert!(text.contains("<key>DevelopmentPhase</key>"), "{path}");
        assert!(text.contains("<string>FeatureComplete</string>"), "{path}");
        assert!(!text.contains("<key>Enabled</key>"), "{path}");
    }
    for path in [
        "/System/Library/FeatureFlags/Domain/Foundation.plist",
        "/System/Library/FeatureFlags/Unified/Global.plist",
        "/System/Library/FeatureFlags/Settings.plist",
        "/Library/Preferences/FeatureFlags/Settings.plist",
        "/System/AppleInternal/Library/FeatureFlags/GlobalDisclosureOverrides.plist",
    ] {
        let text = String::from_utf8(read_guest_file(&mut vfs, path)).expect("UTF-8 plist");
        assert!(text.starts_with("<?xml"), "{path}");
        assert!(text.contains("<dict>"), "{path}");
    }
}

#[test]
fn etc_master_passwd_is_bsd_ten_field_layout() {
    let fx = Fixture::new();
    let mut vfs = fx.vfs();
    let bytes = read_guest_file(&mut vfs, "/etc/master.passwd");
    let text = String::from_utf8(bytes.clone()).expect("UTF-8 master.passwd");
    let root = text.lines().next().expect("root passwd entry");
    let fields: Vec<&str> = root.split(':').collect();
    assert_eq!(fields.len(), 10, "BSD master.passwd entry: {root}");
    assert_eq!(fields[0], "root");
    assert_eq!(fields[2], "0");
    assert_eq!(fields[3], "0");
    assert_eq!(fields[8], "/var/root");
    assert_eq!(fields[9], "/bin/sh");
    assert_eq!(
        read_guest_file(&mut vfs, "/private/etc/master.passwd"),
        bytes
    );
}

#[test]
fn data_volume_mounts_and_root_tempdir_skeleton() {
    let fx = Fixture::new();
    let mut vfs = fx.vfs();
    let root = vfs.statfs_for_path("/", 0).expect("statfs /");
    assert_eq!(root.f_flags, vabi::ROOT_MOUNT_FLAGS);
    assert_eq!(root.f_fsid, [ROOT_DEV as u32, 0]);
    assert_cstr_field(&root.f_mntonname, "/");

    let data = vfs
        .statfs_for_path("/var/root", 0)
        .expect("statfs Data path");
    assert_eq!(data.f_flags, vabi::DATA_MOUNT_FLAGS);
    assert_eq!(data.f_fsid, [ROOT_DEV as u32 + 2, 0]);
    assert_cstr_field(&data.f_mntonname, "/System/Volumes/Data");
    assert_cstr_field(&data.f_mntfromname, "/dev/disk3s5");
    for path in ["/etc", "/private/tmp", "/System/Volumes/Data"] {
        assert_eq!(
            vfs.statfs_for_path(path, 0).expect("statfs Data path"),
            data,
            "{path} must report the Data volume"
        );
    }

    let tempdir = "/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000";
    let st = vfs.stat(tempdir).expect("root tempdir skeleton exists");
    assert_eq!(st.st_mode & vabi::S_IFMT, vabi::S_IFDIR);
    let fd = vfs
        .open(tempdir, vabi::O_RDONLY)
        .expect("open root tempdir");
    assert_eq!(vfs.statfs_for_fd(fd, 0).expect("fstatfs tempdir"), data);
    vfs.close(fd).expect("close tempdir");
}

#[test]
fn attrlist_volume_attributes_follow_data_volume() {
    let fx = Fixture::new();
    let mut kernel = fx.kernel();
    let alist = kernel.memory.map_anon(0x100, 0).expect("attrlist scratch");
    let buf = kernel.memory.map_anon(0x1000, 0).expect("attr buf");
    let data_path = kernel.memory.map_anon(0x100, 0).expect("path scratch");
    let root_path = kernel.memory.map_anon(0x100, 0).expect("path scratch");
    write_bytes(&mut kernel, data_path, b"/var/root\0");
    write_bytes(&mut kernel, root_path, b"/\0");

    let common = attr::ATTR_CMN_RETURNED_ATTRS | attr::ATTR_CMN_FSID;
    let vol = attr::ATTR_VOL_FSTYPENAME
        | attr::ATTR_VOL_FSTYPE
        | attr::ATTR_VOL_MOUNTPOINT
        | attr::ATTR_VOL_MOUNTFLAGS
        | attr::ATTR_VOL_MOUNTEDDEVICE;
    write_attrlist(&mut kernel, alist, common, vol);

    let (_, st) = call_bsd(&mut kernel, SYS_GETATTRLIST, &[data_path, alist, buf, 0x1000, 0]);
    assert!(!st.carry(), "getattrlist Data path failed: {st:?}");
    assert_eq!(st.x[0], 0);
    let total = read_u32(&kernel, buf) as usize;
    let out = kernel.memory.read_bytes(buf, total).expect("attr output");
    assert_eq!(
        u32::from_le_bytes(out[24..28].try_into().unwrap()),
        (ROOT_DEV + 2) as u32,
        "FSID must be the Data volume's"
    );
    assert!(out.windows(21).any(|w| w == b"/System/Volumes/Data\0"));
    assert!(out.windows(13).any(|w| w == b"/dev/disk3s5\0"));
    assert!(!out.windows(15).any(|w| w == b"/dev/disk3s1s1\0"));

    let (_, st) = call_bsd(&mut kernel, SYS_GETATTRLIST, &[root_path, alist, buf, 0x1000, 0]);
    assert!(!st.carry(), "getattrlist root failed: {st:?}");
    let total = read_u32(&kernel, buf) as usize;
    let out = kernel.memory.read_bytes(buf, total).expect("root attr output");
    assert_eq!(
        u32::from_le_bytes(out[24..28].try_into().unwrap()),
        ROOT_DEV as u32
    );
    assert!(out.windows(15).any(|w| w == b"/dev/disk3s1s1\0"));
}

#[test]
fn port_notifications_support_msgids_and_no_senders_delivery() {
    let mut ports = PortTable::new();
    let port = ports.allocate_receive(PortKind::Generic);
    let notify = ports.allocate_send_receive(PortKind::Generic);

    // MACH_NOTIFY_PORT_DESTROYED requires a receive right and sync == 0.
    assert_eq!(
        ports.request_notification(
            port,
            MACH_NOTIFY_PORT_DESTROYED,
            1,
            notify,
            MACH_MSG_TYPE_COPY_SEND
        ),
        Err(KERN_INVALID_VALUE)
    );
    assert_eq!(
        ports.request_notification(
            port,
            MACH_NOTIFY_PORT_DESTROYED,
            0,
            notify,
            MACH_MSG_TYPE_COPY_SEND
        ),
        Ok(0)
    );
    assert_eq!(
        ports.request_notification(
            port,
            MACH_NOTIFY_PORT_DESTROYED,
            0,
            MACH_PORT_NULL,
            0
        ),
        Ok(notify)
    );
    assert_eq!(
        ports.request_notification(port, 0x1234, 0, notify, MACH_MSG_TYPE_COPY_SEND),
        Err(KERN_INVALID_VALUE)
    );

    // NO_SENDERS: adding then dropping the last send right queues the
    // notification with msgh_id 0x46 on the registered notify port.
    let target = ports.allocate_receive(PortKind::Generic);
    let notify2 = ports.allocate_send_receive(PortKind::Generic);
    assert_eq!(ports.mod_refs(target, MACH_PORT_RIGHT_SEND, 1), KERN_SUCCESS);
    assert_eq!(
        ports.request_notification(
            target,
            MACH_NOTIFY_NO_SENDERS,
            0,
            notify2,
            MACH_MSG_TYPE_COPY_SEND
        ),
        Ok(0)
    );
    assert_eq!(ports.queued_messages(notify2), 0);
    assert_eq!(ports.mod_refs(target, MACH_PORT_RIGHT_SEND, -1), KERN_SUCCESS);
    assert_eq!(ports.queued_messages(notify2), 1);
    let msg = ports
        .dequeue_message_for(notify2)
        .expect("no-senders notification queued");
    assert_eq!(msg.bytes.len(), 36);
    assert_eq!(
        i32::from_le_bytes(msg.bytes[20..24].try_into().unwrap()),
        MACH_NOTIFY_NO_SENDERS
    );
}

#[test]
fn guarded_port_transfer_clears_guard_and_context() {
    let mut ports = PortTable::new();
    let guarded = ports.construct_port(
        MPO_CONTEXT_AS_GUARD | MPO_INSERT_SEND_RIGHT,
        0,
        0xCAFE_BABE,
    );
    let object_id = ports.object_id_for_name(guarded).expect("object id");
    assert_eq!(
        ports.destruct(guarded, 0, 0x1111_2222),
        KERN_INVALID_ARGUMENT
    );
    assert!(ports.has_receive(guarded));
    assert_eq!(
        ports.consume_transfer(guarded, MACH_MSG_TYPE_MOVE_RECEIVE, None),
        KERN_SUCCESS
    );
    let moved = ports
        .materialize_port_ref(OolPortRef::Local(object_id), MACH_MSG_TYPE_MOVE_RECEIVE)
        .expect("move receive right");
    assert!(ports.has_receive(moved));
    assert_eq!(
        ports.destruct(moved, 0, 0x1111_2222),
        KERN_SUCCESS,
        "prepare_move must unguard the receive right"
    );
    assert!(!ports.has_receive(moved));

    let with_context = ports.construct_port(MPO_INSERT_SEND_RIGHT, 0, 0x1234_5678);
    assert_eq!(ports.object_context(with_context), Some(0x1234_5678));
    assert_eq!(
        ports.consume_transfer(with_context, MACH_MSG_TYPE_MOVE_RECEIVE, None),
        KERN_SUCCESS
    );
    assert_eq!(
        ports.object_context(with_context),
        Some(0),
        "prepare_move must clear the port context"
    );
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_bytes(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_u32(kernel: &Kernel, addr: u64) -> u32 {
    u32::from_le_bytes(kernel.memory.read_bytes(addr, 4).unwrap().try_into().unwrap())
}

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = u64::from(number);
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn call_mach(kernel: &mut Kernel, trap: u32, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = (-(trap as i64)) as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    assert_eq!(kernel.handle_syscall(&mut state), SyscallOutcome::Continue);
    state
}

#[allow(clippy::too_many_arguments)]
fn write_header(
    kernel: &mut Kernel,
    addr: u64,
    bits: u32,
    size: u32,
    remote: u32,
    local: u32,
    voucher: u32,
    id: i32,
) {
    let mut h = [0u8; 24];
    h[0..4].copy_from_slice(&bits.to_le_bytes());
    h[4..8].copy_from_slice(&size.to_le_bytes());
    h[8..12].copy_from_slice(&remote.to_le_bytes());
    h[12..16].copy_from_slice(&local.to_le_bytes());
    h[16..20].copy_from_slice(&voucher.to_le_bytes());
    h[20..24].copy_from_slice(&id.to_le_bytes());
    write_bytes(kernel, addr, &h);
}

fn send_msg(kernel: &mut Kernel, buf: u64, size: u32) -> u64 {
    let state = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[buf, MACH_SEND_MSG, u64::from(size), 0, 0, 0, 0],
    );
    state.x[0]
}

fn recv_msg(kernel: &mut Kernel, name: u32, buf: u64, size: u32, options: u64) -> u64 {
    let state = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[
            buf,
            options | MACH_RCV_MSG,
            0,
            u64::from(size),
            u64::from(name),
            0,
            0,
        ],
    );
    state.x[0]
}

#[test]
fn copyout_normalizes_headers_and_materializes_fresh_voucher_rights() {
    let mut kernel = Kernel::new();
    let inbox = kernel.ports.allocate_send_receive(PortKind::Generic);
    let reply = kernel.ports.allocate_send_receive(PortKind::Generic);
    let voucher = kernel.ports.allocate_voucher();
    let msg = map_scratch(&mut kernel, 0x1000);
    let rcv = map_scratch(&mut kernel, 0x1000);
    let size = 32u32;
    let bits = MACH_MSG_TYPE_COPY_SEND
        | (MACH_MSG_TYPE_COPY_SEND << 8)
        | (MACH_MSG_TYPE_COPY_SEND << 16);
    write_header(&mut kernel, msg, bits, size, inbox, reply, voucher, 0x777);
    write_bytes(&mut kernel, msg + 24, b"payload!");
    assert_eq!(send_msg(&mut kernel, msg, size), MACH_MSG_SUCCESS);
    assert_eq!(
        recv_msg(&mut kernel, inbox, rcv, 0x400, MACH_RCV_VOUCHER),
        MACH_MSG_SUCCESS
    );

    let out = kernel.memory.read_bytes(rcv, size as usize).unwrap();
    let rbits = u32::from_le_bytes(out[0..4].try_into().unwrap());
    assert_eq!(u32::from_le_bytes(out[4..8].try_into().unwrap()), size);
    let remote = u32::from_le_bytes(out[8..12].try_into().unwrap());
    let local = u32::from_le_bytes(out[12..16].try_into().unwrap());
    let rvoucher = u32::from_le_bytes(out[16..20].try_into().unwrap());
    let id = i32::from_le_bytes(out[20..24].try_into().unwrap());
    assert_eq!(id, 0x777);
    assert_eq!(
        rbits,
        MACH_MSG_TYPE_MOVE_SEND
            | (MACH_MSG_TYPE_MOVE_SEND << 8)
            | (MACH_MSG_TYPE_MOVE_SEND << 16),
        "copyin_type conversion must be reflected in received header bits"
    );
    assert_eq!(local, inbox, "local is the destination send right name");
    assert_ne!(remote, reply, "reply port must be materialized fresh");
    assert!(kernel.ports.has_send(remote));
    assert_ne!(rvoucher, voucher, "voucher must be materialized fresh");
    assert!(kernel.ports.is_voucher(rvoucher));
    assert!(kernel.ports.has_send(rvoucher));
    assert_eq!(&out[24..32], b"payload!");

    // Deallocating the receiver's voucher must not remove the sender's right.
    kernel.ports.deallocate(rvoucher);
    assert!(kernel.ports.is_voucher(voucher));
    assert!(kernel.ports.has_send(voucher));

    // Without MACH_RCV_VOUCHER the received voucher is omitted.
    write_header(&mut kernel, msg, bits, size, inbox, reply, voucher, 0x778);
    assert_eq!(send_msg(&mut kernel, msg, size), MACH_MSG_SUCCESS);
    assert_eq!(recv_msg(&mut kernel, inbox, rcv, 0x400, 0), MACH_MSG_SUCCESS);
    assert_eq!(read_u32(&kernel, rcv + 16), 0);
    assert_eq!(
        read_u32(&kernel, rcv) & MACH_MSGH_BITS_VOUCHER_MASK,
        0
    );
}

#[test]
fn port_notification_wire_msgid_constant() {
    assert_eq!(MACH_NOTIFY_PORT_DESTROYED, 0x45);
    assert_eq!(MACH_NOTIFY_NO_SENDERS, 0x46);
    assert_eq!(MACH_NOTIFY_SEND_ONCE, 0x47);
    assert_eq!(MACH_NOTIFY_DEAD_NAME, 0x48);
}

fn write_attrlist(kernel: &mut Kernel, addr: u64, common: u32, vol: u32) {
    let mut bytes = [0u8; attr::ATTRLIST_SIZE];
    bytes[0..2].copy_from_slice(&attr::ATTR_BIT_MAP_COUNT.to_le_bytes());
    bytes[4..8].copy_from_slice(&common.to_le_bytes());
    bytes[8..12].copy_from_slice(&vol.to_le_bytes());
    write_bytes(kernel, addr, &bytes);
}

fn register_workqueue(kernel: &mut Kernel) {
    const WQTHREAD: u64 = 0x1000_2000;
    let (_, state) = call_bsd(
        kernel,
        SYS_BSDTHREAD_REGISTER,
        &[0x1000_1000, WQTHREAD, 0x5, 0, 0, 0, 0x100],
    );
    assert!(!state.carry(), "bsdthread_register failed: {state:?}");
    let (_, state) = call_bsd(kernel, SYS_WORKQ_OPEN, &[]);
    assert!(!state.carry(), "workq_open failed: {state:?}");
}

fn kevent_id_change(
    kernel: &mut Kernel,
    workloop_id: u64,
    kev: &KeventQos,
    dynamic_must_not_exist: bool,
) {
    let change = map_scratch(kernel, KEVENT_QOS_SIZE);
    write_bytes(kernel, change, &kev.encode_qos());
    let mut flags = KEVENT_FLAG_WORKLOOP;
    if dynamic_must_not_exist {
        flags |= KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST;
    }
    let (_, state) = call_bsd(
        kernel,
        SYS_KEVENT_ID,
        &[workloop_id, change, 1, 0, 0, 0, 0, u64::from(flags)],
    );
    assert!(!state.carry(), "kevent_id failed: {state:?}");
}

fn add_workloop_machport(
    kernel: &mut Kernel,
    workloop_id: u64,
    port: u32,
    fflags: u32,
    udata: u64,
) {
    let kev = KeventQos {
        ident: u64::from(port),
        filter: EVFILT_MACHPORT,
        flags: EV_ADD,
        qos: 0,
        udata,
        fflags,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    kevent_id_change(kernel, workloop_id, &kev, false);
}

fn request_workloop(kernel: &mut Kernel, workloop_id: u64, wlh_udata: u64) {
    let kev = KeventQos {
        ident: workloop_id,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_ENABLE,
        qos: crate::threads::make_priority_from_qos(THREAD_QOS_LEGACY, 0, 0) as i32,
        udata: wlh_udata,
        fflags: NOTE_WL_THREAD_REQUEST | NOTE_WL_UPDATE_QOS | NOTE_WL_IGNORE_ESTALE,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    kevent_id_change(kernel, workloop_id, &kev, false);
}

fn take_worker_tid(kernel: &mut Kernel) -> u64 {
    kernel
        .drain_thread_events()
        .into_iter()
        .find_map(|event| match event {
            crate::threads::ThreadEvent::Create { tid } => Some(tid),
            crate::threads::ThreadEvent::Exit { .. } => None,
        })
        .expect("workqueue worker create event")
}

fn decode_event(kernel: &Kernel, addr: u64) -> KeventQos {
    let bytes = kernel
        .memory
        .read_bytes(addr, KEVENT_QOS_SIZE)
        .expect("event bytes");
    KeventQos::decode_qos(bytes).expect("decode KeventQos")
}

#[test]
fn workloop_worker_delivers_machport_message_into_stack_data_area() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    register_workqueue(&mut kernel);
    let wl_id = 0x5151_0001;
    let inbox = kernel.ports.allocate_send_receive(PortKind::Generic);
    add_workloop_machport(&mut kernel, wl_id, inbox, MACH_RCV_MSG as u32, 0x1111);

    let msg = map_scratch(&mut kernel, 0x1000);
    let size = 32u32;
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        size,
        inbox,
        0,
        0,
        0x1234,
    );
    write_bytes(&mut kernel, msg + 24, b"workloop");
    assert_eq!(send_msg(&mut kernel, msg, size), MACH_MSG_SUCCESS);

    request_workloop(&mut kernel, wl_id, 0x7000_0000_1111);
    let tid = take_worker_tid(&mut kernel);
    assert!(kernel.prepare_workqueue_thread(tid));
    let record = kernel.threads.record(tid).unwrap().clone();
    assert_eq!(record.tag, THREAD_TAG_WORKQUEUE);
    let eventlist = record.pthread - WQ_KEVENT_LIST_BYTES as u64;
    let data_buf = eventlist - WORKQ_KEVENT_DATA_SIZE as u64;
    let nkevents = record.cpu_state.x[5] as usize;
    assert_ne!(nkevents, 0);
    assert_eq!(record.cpu_state.x[3], eventlist);
    assert_eq!(record.cpu_state.x[4] & u64::from(WQ_FLAG_THREAD_WORKLOOP), u64::from(WQ_FLAG_THREAD_WORKLOOP));

    let mut mach_event = None;
    let mut workloop_event = None;
    for i in 0..nkevents {
        let ev = decode_event(&kernel, eventlist + (i * KEVENT_QOS_SIZE) as u64);
        match ev.filter {
            EVFILT_MACHPORT => mach_event = Some(ev),
            EVFILT_WORKLOOP => workloop_event = Some(ev),
            _ => {}
        }
    }
    let mach = mach_event.expect("EVFILT_MACHPORT event delivered to worker");
    assert_eq!(mach.ident, u64::from(inbox));
    assert_eq!(mach.data, 0);
    assert_eq!(mach.ext[0], data_buf);
    assert_eq!(mach.ext[1], u64::from(size));
    let hdr = kernel.memory.read_bytes(data_buf, size as usize).unwrap();
    assert_eq!(
        u32::from_le_bytes(hdr[0..4].try_into().unwrap()),
        MACH_MSG_TYPE_MOVE_SEND << 8
    );
    assert_eq!(
        u32::from_le_bytes(hdr[12..16].try_into().unwrap()),
        inbox
    );
    assert_eq!(i32::from_le_bytes(hdr[20..24].try_into().unwrap()), 0x1234);
    assert_eq!(&hdr[24..32], b"workloop");
    assert_eq!(kernel.ports.queued_messages_for(inbox), 0);

    let wl = workloop_event.expect("workloop thread-request event delivered");
    assert_eq!(wl.ident, wl_id);
    assert_ne!(wl.fflags & NOTE_WL_THREAD_REQUEST, 0);
    assert_eq!(wl.udata, 0x7000_0000_1111);
    assert!(!kernel.workloop_has_ready_events(wl_id));
}

#[test]
fn workloop_return_changes_are_applied_and_resume_same_worker() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    register_workqueue(&mut kernel);
    let wl_id = 0x5151_0002;
    let inbox = kernel.ports.allocate_send_receive(PortKind::Generic);
    add_workloop_machport(&mut kernel, wl_id, inbox, MACH_RCV_MSG as u32, 0x1111);

    let msg = map_scratch(&mut kernel, 0x1000);
    let size = 32u32;
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        size,
        inbox,
        0,
        0,
        0x2001,
    );
    write_bytes(&mut kernel, msg + 24, b"firstmsg");
    assert_eq!(send_msg(&mut kernel, msg, size), MACH_MSG_SUCCESS);

    request_workloop(&mut kernel, wl_id, 0x7000_0000_2222);
    let tid = take_worker_tid(&mut kernel);
    assert!(kernel.prepare_workqueue_thread(tid));
    let eventlist = kernel.threads.record(tid).unwrap().pthread - WQ_KEVENT_LIST_BYTES as u64;
    assert!(!kernel.workloop_has_ready_events(wl_id));

    // Queue a second port and return a changelist that adds its MachPort
    // knote; the same worker must be resumed with the new event list rather
    // than parked.
    let port2 = kernel.ports.allocate_send_receive(PortKind::Generic);
    write_header(
        &mut kernel,
        msg,
        MACH_MSG_TYPE_COPY_SEND,
        size,
        port2,
        0,
        0,
        0x2002,
    );
    write_bytes(&mut kernel, msg + 24, b"secondmg");
    assert_eq!(send_msg(&mut kernel, msg, size), MACH_MSG_SUCCESS);

    let change = map_scratch(&mut kernel, KEVENT_QOS_SIZE);
    let add_port = KeventQos {
        ident: u64::from(port2),
        filter: EVFILT_MACHPORT,
        flags: EV_ADD,
        qos: 0,
        udata: 0x3333,
        fflags: MACH_RCV_MSG as u32,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    write_bytes(&mut kernel, change, &add_port.encode_qos());

    // Before the returned change is applied, port2 is not watched yet.
    assert_eq!(
        kernel.apply_workloop_return_changes(wl_id, change, 0),
        0,
        "zero changes applies nothing"
    );
    assert!(!kernel.workloop_has_ready_events(wl_id));

    assert!(kernel.switch_current_thread(tid));
    let (outcome, state) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_THREAD_WORKLOOP_RETURN), change, 1, 0],
    );
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(!state.carry());
    assert!(!kernel.is_thread_blocked(tid));
    let record = kernel.threads.record(tid).unwrap().clone();
    let worker_id = record.workq_worker.expect("worker id");
    assert_eq!(
        kernel.workqueue.worker(worker_id).unwrap().state,
        WorkqWorkerState::Runnable,
        "worker keeps servicing the workloop"
    );
    assert_eq!(record.cpu_state.x[5], 1, "one new event for port2");
    let ev = decode_event(&kernel, eventlist);
    assert_eq!(ev.filter, EVFILT_MACHPORT);
    assert_eq!(ev.ident, u64::from(port2));
    assert_eq!(ev.udata, 0x3333);
    let data_buf = eventlist - WORKQ_KEVENT_DATA_SIZE as u64;
    assert_eq!(ev.ext[0], data_buf);
    assert_eq!(ev.ext[1], u64::from(size));
    let hdr = kernel.memory.read_bytes(data_buf, size as usize).unwrap();
    assert_eq!(
        u32::from_le_bytes(hdr[12..16].try_into().unwrap()),
        port2
    );
    assert_eq!(&hdr[24..32], b"secondmg");
    assert_eq!(kernel.ports.queued_messages_for(port2), 0);
}

#[test]
fn workloop_sync_wait_blocks_wakes_and_discovers_port_owner() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let wl_id = 0x5151_0101;
    let wait_change = map_scratch(&mut kernel, KEVENT_QOS_SIZE);
    let wait = KeventQos {
        ident: u64::from(crate::ports::THREAD_SELF_PORT),
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: crate::threads::make_priority_from_qos(THREAD_QOS_LEGACY, 0, 0) as i32,
        udata: wl_id,
        fflags: NOTE_WL_SYNC_WAIT,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    write_bytes(&mut kernel, wait_change, &wait.encode_qos());
    let event = map_scratch(&mut kernel, KEVENT_QOS_SIZE);
    let flags = KEVENT_FLAG_WORKLOOP
        | KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST
        | KEVENT_FLAG_IMMEDIATE
        | KEVENT_FLAG_ERROR_EVENTS;
    let (outcome, state) = call_bsd(
        &mut kernel,
        SYS_KEVENT_ID,
        &[wl_id, wait_change, 1, event, 1, 0, 0, u64::from(flags)],
    );
    let SyscallOutcome::Blocked(info) = outcome else {
        panic!("SYNC_WAIT should block, got {outcome:?}");
    };
    assert_eq!(
        info.kind,
        crate::wait::WaitKind::Kevent {
            key: crate::wait::KqueueKey::Workloop(wl_id)
        }
    );
    assert_eq!(state.x[0], 0);
    assert!(kernel.is_thread_blocked(1));
    assert!(!kernel.has_ready_wait(1));

    // A second thread wakes the waiter with SYNC_WAKE on the waiter's port.
    let port2 = kernel.ports.allocate_send_right(PortKind::Thread);
    let tid2 = kernel
        .threads
        .insert(crate::threads::ThreadRecord::new_pthread(
            kernel.pid, port2, 0x1000, 0, 0x100000, 0, 0, 0, false,
        ))
        .expect("thread 2");
    assert!(kernel.switch_current_thread(tid2));
    let wake_change = map_scratch(&mut kernel, KEVENT_QOS_SIZE);
    let wake = KeventQos {
        ident: u64::from(crate::ports::THREAD_SELF_PORT),
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: wl_id,
        fflags: NOTE_WL_SYNC_WAKE,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    write_bytes(&mut kernel, wake_change, &wake.encode_qos());
    let (outcome, state) = call_bsd(
        &mut kernel,
        SYS_KEVENT_ID,
        &[
            wl_id,
            wake_change,
            1,
            event,
            1,
            0,
            0,
            u64::from(
                KEVENT_FLAG_WORKLOOP
                    | KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST
                    | KEVENT_FLAG_IMMEDIATE
                    | KEVENT_FLAG_ERROR_EVENTS,
            ),
        ],
    );
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(!state.carry(), "waker kevent_id failed: {state:?}");
    kernel.poll_waits_now();
    assert!(kernel.has_ready_wait(1));
    assert_eq!(
        kernel.wait_wake_reason(1),
        Some(crate::wait::WaitWake::Woken)
    );
    let mut resumed = state;
    kernel
        .resume_blocked_thread(1, &mut resumed)
        .expect("resume sync waiter");
    assert!(!kernel.is_thread_blocked(1));
    assert!(!resumed.carry());
    assert_eq!(resumed.x[0], 0, "woken sync wait returns zero events");

    // DISCOVER_OWNER decodes the thread port stored in dq_state; the owner
    // is that named thread, not the thread issuing the kevent change.
    let owner_word = map_scratch(&mut kernel, 8);
    assert!(kernel.memory.write_u64(owner_word, u64::from(port2)));
    let discover_change = map_scratch(&mut kernel, KEVENT_QOS_SIZE);
    let mut discover = KeventQos {
        ident: u64::from(port2),
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: wl_id,
        fflags: NOTE_WL_SYNC_WAKE | NOTE_WL_DISCOVER_OWNER | NOTE_WL_IGNORE_ESTALE,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    discover.ext[EV_EXTIDX_WL_ADDR] = owner_word;
    discover.ext[EV_EXTIDX_WL_MASK] = u64::from(u32::MAX);
    discover.ext[EV_EXTIDX_WL_VALUE] = u64::from(port2);
    write_bytes(&mut kernel, discover_change, &discover.encode_qos());
    let (outcome, state) = call_bsd(
        &mut kernel,
        SYS_KEVENT_ID,
        &[
            wl_id,
            discover_change,
            1,
            event,
            1,
            0,
            0,
            u64::from(
                KEVENT_FLAG_WORKLOOP
                    | KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST
                    | KEVENT_FLAG_IMMEDIATE
                    | KEVENT_FLAG_ERROR_EVENTS,
            ),
        ],
    );
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(!state.carry(), "owner discovery failed: {state:?}");
    let kq = kernel.sync.kqueues.workloops.get(&wl_id).expect("workloop");
    assert_eq!(kq.borrow().workloop.as_ref().unwrap().owner, Some(tid2));
}

#[test]
fn workloop_sync_wait_survives_combined_delete_wake_in_return_changes() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let wl_id = 0x5151_0102;
    let waiter_port = u64::from(crate::ports::THREAD_SELF_PORT);
    let wait_change = map_scratch(&mut kernel, KEVENT_QOS_SIZE);
    let wait = KeventQos {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: crate::threads::make_priority_from_qos(THREAD_QOS_LEGACY, 0, 0) as i32,
        udata: wl_id,
        fflags: NOTE_WL_SYNC_WAIT,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    write_bytes(&mut kernel, wait_change, &wait.encode_qos());
    let event = map_scratch(&mut kernel, KEVENT_QOS_SIZE);
    let flags = KEVENT_FLAG_WORKLOOP
        | KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST
        | KEVENT_FLAG_IMMEDIATE
        | KEVENT_FLAG_ERROR_EVENTS;
    let (outcome, state) = call_bsd(
        &mut kernel,
        SYS_KEVENT_ID,
        &[wl_id, wait_change, 1, event, 1, 0, 0, u64::from(flags)],
    );
    let SyscallOutcome::Blocked(info) = outcome else {
        panic!("SYNC_WAIT should block, got {outcome:?}");
    };
    assert_eq!(info.kind, crate::wait::WaitKind::Kevent {
        key: crate::wait::KqueueKey::Workloop(wl_id),
    });
    assert!(kernel.is_thread_blocked(1));

    // Worker return changelist combines delete and synchronisation wake.
    let wake_change = map_scratch(&mut kernel, KEVENT_QOS_SIZE);
    let wake = KeventQos {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_DELETE,
        qos: 0,
        udata: 0,
        fflags: NOTE_WL_SYNC_WAKE,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    write_bytes(&mut kernel, wake_change, &wake.encode_qos());
    assert_eq!(kernel.apply_workloop_return_changes(wl_id, wake_change, 1), 1);

    // EV_DELETE removed the knote, but the wake token must keep the waiter
    // ready.
    {
        let kq = kernel.sync.kqueues.workloops.get(&wl_id).expect("workloop");
        let kq = kq.borrow();
        assert!(
            kq.knotes
                .iter()
                .all(|kn| !(kn.filter == EVFILT_WORKLOOP && kn.ident == waiter_port)),
            "combined delete must still remove the waiter knote"
        );
        assert_eq!(
            kq.workloop
                .as_ref()
                .and_then(|wl| wl.sync_wakes.get(&waiter_port).copied()),
            Some(1),
            "wake token must survive waiter knote removal"
        );
    }
    kernel.poll_waits_now();
    assert!(kernel.has_ready_wait(1));
    assert_eq!(
        kernel.wait_wake_reason(1),
        Some(crate::wait::WaitWake::Woken)
    );

    let mut resumed = state;
    kernel
        .resume_blocked_thread(1, &mut resumed)
        .expect("resume sync waiter");
    assert!(!kernel.is_thread_blocked(1));
    assert!(!resumed.carry());
    assert_eq!(resumed.x[0], 0, "woken sync wait returns zero events");
    let kq = kernel.sync.kqueues.workloops.get(&wl_id).expect("workloop");
    let kq = kq.borrow();
    assert!(
        kq.workloop.as_ref().unwrap().sync_wakes.is_empty(),
        "resuming the waiter must clear the persistent wake token"
    );
    assert!(
        kq.knotes
            .iter()
            .all(|kn| !(kn.filter == EVFILT_WORKLOOP && kn.ident == waiter_port)),
        "waiter knote must be cleaned up on resume"
    );
}

#[test]
fn workloop_sync_wait_normal_wake_preserves_knote_for_cleanup() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    let wl_id = 0x5151_0103;
    let waiter_port = u64::from(crate::ports::THREAD_SELF_PORT);
    let wait_change = map_scratch(&mut kernel, KEVENT_QOS_SIZE);
    let wait = KeventQos {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: crate::threads::make_priority_from_qos(THREAD_QOS_LEGACY, 0, 0) as i32,
        udata: wl_id,
        fflags: NOTE_WL_SYNC_WAIT,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    write_bytes(&mut kernel, wait_change, &wait.encode_qos());
    let event = map_scratch(&mut kernel, KEVENT_QOS_SIZE);
    let flags = KEVENT_FLAG_WORKLOOP
        | KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST
        | KEVENT_FLAG_IMMEDIATE
        | KEVENT_FLAG_ERROR_EVENTS;
    let (outcome, wait_state) = call_bsd(
        &mut kernel,
        SYS_KEVENT_ID,
        &[wl_id, wait_change, 1, event, 1, 0, 0, u64::from(flags)],
    );
    assert!(matches!(outcome, SyscallOutcome::Blocked(_)));
    assert!(kernel.is_thread_blocked(1));

    // Normal wake path from a second thread.
    let port2 = kernel.ports.allocate_send_right(PortKind::Thread);
    let tid2 = kernel
        .threads
        .insert(crate::threads::ThreadRecord::new_pthread(
            kernel.pid, port2, 0x1000, 0, 0x100000, 0, 0, 0, false,
        ))
        .expect("thread 2");
    assert!(kernel.switch_current_thread(tid2));
    let wake_change = map_scratch(&mut kernel, KEVENT_QOS_SIZE);
    let wake = KeventQos {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: wl_id,
        fflags: NOTE_WL_SYNC_WAKE,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    write_bytes(&mut kernel, wake_change, &wake.encode_qos());
    let (outcome, state) = call_bsd(
        &mut kernel,
        SYS_KEVENT_ID,
        &[
            wl_id,
            wake_change,
            1,
            event,
            1,
            0,
            0,
            u64::from(
                KEVENT_FLAG_WORKLOOP
                    | KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST
                    | KEVENT_FLAG_IMMEDIATE
                    | KEVENT_FLAG_ERROR_EVENTS,
            ),
        ],
    );
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(!state.carry(), "normal wake failed: {state:?}");
    {
        let kq = kernel.sync.kqueues.workloops.get(&wl_id).expect("workloop");
        let kq = kq.borrow();
        assert!(
            kq.knotes
                .iter()
                .any(|kn| kn.filter == EVFILT_WORKLOOP && kn.ident == waiter_port),
            "normal wake must leave the woken waiter knote present"
        );
        assert!(
            kq.workloop.as_ref().unwrap().sync_wakes.is_empty(),
            "normal wake must not leave a persistent token while the knote remains"
        );
    }
    assert!(kernel.kqueue_sync_wait_ready(
        crate::wait::KqueueKey::Workloop(wl_id),
        waiter_port
    ));
    kernel.poll_waits_now();
    assert!(kernel.has_ready_wait(1));
    assert_eq!(
        kernel.wait_wake_reason(1),
        Some(crate::wait::WaitWake::Woken)
    );

    assert!(kernel.switch_current_thread(1));
    let mut resumed = wait_state;
    kernel
        .resume_blocked_thread(1, &mut resumed)
        .expect("resume sync waiter");
    assert!(!kernel.is_thread_blocked(1));
    assert_eq!(resumed.x[0], 0, "woken sync wait returns zero events");
    {
        let kq = kernel.sync.kqueues.workloops.get(&wl_id).expect("workloop");
        let kq = kq.borrow();
        assert!(
            kq.workloop.as_ref().unwrap().sync_wakes.is_empty(),
            "resume must not leave a persistent token"
        );
        assert!(
            kq.knotes
                .iter()
                .any(|kn| kn.filter == EVFILT_WORKLOOP && kn.ident == waiter_port),
            "resume must not eagerly delete the knote libdispatch will clean up"
        );
    }

    // libdispatch's wake-owner cleanup shape after a normal wake is
    // EV_DELETE|EV_ENABLE with NOTE_WL_SYNC_WAKE|NOTE_WL_END_OWNERSHIP. It runs
    // with ERROR_EVENTS and expects zero returned events, not an ENOENT
    // EV_ERROR.
    let cleanup_change = map_scratch(&mut kernel, KEVENT_QOS_SIZE);
    let cleanup = KeventQos {
        ident: waiter_port,
        filter: EVFILT_WORKLOOP,
        flags: EV_DELETE | EV_ENABLE,
        qos: 0,
        udata: 0,
        fflags: NOTE_WL_SYNC_WAKE | NOTE_WL_END_OWNERSHIP,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    write_bytes(&mut kernel, cleanup_change, &cleanup.encode_qos());
    let (outcome, cleanup_state) = call_bsd(
        &mut kernel,
        SYS_KEVENT_ID,
        &[
            wl_id,
            cleanup_change,
            1,
            event,
            1,
            0,
            0,
            u64::from(
                KEVENT_FLAG_WORKLOOP
                    | KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST
                    | KEVENT_FLAG_IMMEDIATE
                    | KEVENT_FLAG_ERROR_EVENTS,
            ),
        ],
    );
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(!cleanup_state.carry(), "cleanup change failed: {cleanup_state:?}");
    assert_eq!(
        cleanup_state.x[0], 0,
        "libdispatch wake-owner cleanup must produce zero events, not an EV_ERROR"
    );
    let kq = kernel.sync.kqueues.workloops.get(&wl_id).expect("workloop");
    assert!(
        kq.borrow()
            .knotes
            .iter()
            .all(|kn| !(kn.filter == EVFILT_WORKLOOP && kn.ident == waiter_port)),
        "cleanup change must remove the waiter knote"
    );
}
