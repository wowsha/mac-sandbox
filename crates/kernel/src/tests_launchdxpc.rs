//! Regression tests for the launchd <-> launchctl bootstrap/XPC control
//! plane: dynamic port naming, root bootstrap publishing, workloop delivery
//! and supporting syscall/trap behavior.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::bootstrap::BOOTSTRAP_UNKNOWN_SERVICE;
use crate::mach_bridge::{
    BootstrapRequest, BootstrapResponse, BridgeEvent, IncomingMessage, MachBridge,
    MessageMetadata, OolPortRef, OutgoingMessage, QueuedDescriptor, MACH_MSG_DESC_PORT,
};
use crate::ports::{PortKind, PortTable, TASK_SELF_PORT, gid_node};
use crate::sync::kqueue::{KEVENT_QOS_SIZE, KeventQos};
use crate::threads::THREAD_TAG_WORKQUEUE;
use crate::workqueue::{WQ_KEVENT_LIST_BYTES, WorkqWorkerState};
use crate::{Kernel, SyscallOutcome};

#[derive(Default)]
struct HubState {
    root_bootstrap_gid: u64,
    pending: HashMap<u32, Vec<BridgeEvent>>,
}

struct HubBridge {
    node: u64,
    state: Arc<Mutex<HubState>>,
}

impl MachBridge for HubBridge {
    fn node_id(&self) -> u64 {
        self.node
    }

    fn send_message(&mut self, message: OutgoingMessage) -> Result<(), u64> {
        let dest_node = gid_node(message.dest_gid);
        if dest_node == 0 || dest_node == self.node as u32 {
            return Err(MACH_SEND_INVALID_DEST);
        }
        let event = BridgeEvent::Message(Box::new(IncomingMessage {
            dest_gid: message.dest_gid,
            dest_disposition: message.dest_disposition,
            reply_gid: message.reply_gid,
            reply_disposition: message.reply_disposition,
            voucher_gid: message.voucher_gid,
            header_bits: message.header_bits,
            header_id: message.header_id,
            bytes: message.bytes,
            descriptors: message.descriptors,
            ool_memory: message.ool_memory,
            ool_ports: message.ool_ports,
            shmem_writes: message.shmem_writes,
            source_pid: message.source_pid,
            source_uid: message.source_uid,
            source_euid: message.source_euid,
            source_audit_token: message.source_audit_token,
            source_security_token: message.source_security_token,
        }));
        self.state
            .lock()
            .unwrap()
            .pending
            .entry(dest_node)
            .or_default()
            .push(event);
        Ok(())
    }

    fn bootstrap_call(&mut self, _request: BootstrapRequest) -> BootstrapResponse {
        BootstrapResponse {
            status: BOOTSTRAP_UNKNOWN_SERVICE,
            ..Default::default()
        }
    }

    fn poll_events(&mut self) -> Vec<BridgeEvent> {
        self.state
            .lock()
            .unwrap()
            .pending
            .remove(&(self.node as u32))
            .unwrap_or_default()
    }

    fn port_died(&mut self, _gid: u64) {}

    fn set_root_bootstrap_gid(&mut self, gid: u64) {
        self.state.lock().unwrap().root_bootstrap_gid = gid;
    }

    fn root_bootstrap_gid(&mut self) -> Option<u64> {
        let gid = self.state.lock().unwrap().root_bootstrap_gid;
        (gid != 0).then_some(gid)
    }
}

fn bridged_kernel(node: u64, pid: i32, hub: &Arc<Mutex<HubState>>) -> Kernel {
    let mut kernel = Kernel::new();
    kernel.set_process(pid, 1, "/bin/test");
    kernel.set_mach_bridge(Box::new(HubBridge {
        node,
        state: Arc::clone(hub),
    }));
    kernel
}

fn call_mach(kernel: &mut Kernel, trap: u32, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = (-(trap as i64)) as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    assert!(
        matches!(outcome, SyscallOutcome::Continue),
        "mach trap {trap} blocked"
    );
    state
}

#[allow(clippy::too_many_arguments)]
fn mach2_call(
    kernel: &mut Kernel,
    buf: u64,
    send_size: u32,
    rcv_size: u32,
    bits: u32,
    remote: u32,
    id: i32,
    desc_count: u32,
) -> GuestState {
    let options = MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL;
    call_mach(
        kernel,
        MACH_MSG2_TRAP,
        &[
            buf,
            options,
            (u64::from(send_size) << 32) | u64::from(bits),
            u64::from(remote),
            u64::from(id as u32) << 32,
            u64::from(desc_count),
            u64::from(rcv_size),
            0,
        ],
    )
}

fn read_u32_guest(kernel: &Kernel, addr: u64) -> u32 {
    u32::from_le_bytes(
        kernel
            .memory
            .read_bytes(addr, 4)
            .expect("guest u32")
            .try_into()
            .unwrap(),
    )
}

fn write_u32_guest(kernel: &mut Kernel, addr: u64, value: u32) {
    write_guest(kernel, addr, &value.to_le_bytes());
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

fn scratch(kernel: &mut Kernel, len: usize) -> u64 {
    kernel.memory.map_anon(len, 0).expect("scratch mapping")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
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

fn kevent_id_call(
    kernel: &mut Kernel,
    id: u64,
    changes: &[KeventQos],
    nevents: usize,
    flags: u32,
) -> (GuestState, Vec<KeventQos>) {
    let change_addr = if changes.is_empty() {
        0
    } else {
        let a = scratch(kernel, changes.len() * KEVENT_QOS_SIZE);
        let mut bytes = Vec::new();
        for c in changes {
            bytes.extend_from_slice(&c.encode_qos());
        }
        write_guest(kernel, a, &bytes);
        a
    };
    let event_addr = scratch(kernel, KEVENT_QOS_SIZE * nevents.max(1));
    let state = {
        let mut st = GuestState::default();
        st.x[16] = u64::from(SYS_KEVENT_ID);
        st.x[0] = id;
        st.x[1] = change_addr;
        st.x[2] = changes.len() as u64;
        st.x[3] = event_addr;
        st.x[4] = nevents as u64;
        st.x[5] = 0;
        st.x[6] = 0;
        st.x[7] = u64::from(flags);
        let outcome = kernel.handle_syscall(&mut st);
        assert!(
            matches!(outcome, SyscallOutcome::Continue),
            "kevent_id blocked"
        );
        st
    };
    let mut out = Vec::new();
    if !state.carry() {
        for i in 0..state.x[0] as usize {
            let b = kernel
                .memory
                .read_bytes(event_addr + (i * KEVENT_QOS_SIZE) as u64, KEVENT_QOS_SIZE)
                .unwrap();
            out.push(KeventQos::decode_qos(b).unwrap());
        }
    }
    (state, out)
}

#[test]
fn workloop_worker_wakes_for_machport_event() {
    let mut kernel = Kernel::new();
    kernel.enable_blocking_waits();
    register_workqueue(&mut kernel);
    let wl_id = 0x1111_2222_3333_4444;
    let wlh = 0x7000_0000_00a0;
    let wlflags =
        KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_IMMEDIATE | KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST;

    // Request a workloop thread; the spawned worker consumes the thread
    // request when it is prepared/launched.
    let req = KeventQos {
        ident: wl_id,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_ENABLE,
        qos: crate::threads::make_priority_from_qos(THREAD_QOS_LEGACY, 0, 0) as i32,
        udata: wlh,
        fflags: NOTE_WL_THREAD_REQUEST | NOTE_WL_UPDATE_QOS | NOTE_WL_IGNORE_ESTALE,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let (state, _) = kevent_id_call(&mut kernel, wl_id, &[req], 1, wlflags);
    assert!(!state.carry(), "create/request workloop failed: {state:?}");

    let tid = kernel
        .drain_thread_events()
        .into_iter()
        .find_map(|event| match event {
            crate::threads::ThreadEvent::Create { tid } => Some(tid),
            _ => None,
        })
        .expect("workqueue worker create event");
    assert!(kernel.prepare_workqueue_thread(tid));
    let record = kernel.threads.record(tid).unwrap().clone();
    assert_eq!(record.tag, THREAD_TAG_WORKQUEUE);
    let eventlist = record.pthread - WQ_KEVENT_LIST_BYTES as u64;
    let worker_id = record.workq_worker.expect("worker id");
    let worker = kernel.workqueue.worker(worker_id).unwrap().clone();
    assert!(worker.workloop_bound);
    assert_eq!(worker.workloop_id, wl_id);

    // Register an EVFILT_MACHPORT knote on the workloop.
    let port = kernel.ports.allocate_receive(PortKind::Generic);
    let mp = KeventQos {
        ident: u64::from(port),
        filter: EVFILT_MACHPORT,
        flags: EV_ADD | EV_ENABLE | EV_CLEAR | EV_DISPATCH,
        qos: 0,
        udata: wlh + 0x80,
        fflags: (MACH_RCV_MSG | ((MACH_RCV_TRAILER_AUDIT as u64) << 24)) as u32,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let existflags =
        KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_IMMEDIATE | KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST;
    let (state, _) = kevent_id_call(&mut kernel, wl_id, &[mp], 1, existflags);
    assert!(!state.carry(), "add machport knote failed: {state:?}");

    // Worker finishes its current upcall and parks on the workloop.
    assert!(kernel.switch_current_thread(tid));
    let (outcome, _) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_THREAD_WORKLOOP_RETURN), eventlist, 1, 0],
    );
    assert!(matches!(outcome, SyscallOutcome::Blocked(_)));
    assert_eq!(
        kernel.workqueue.worker(worker_id).unwrap().state,
        WorkqWorkerState::Parked
    );
    assert_eq!(
        kernel.workqueue.worker(worker_id).unwrap().workloop_id,
        wl_id
    );
    assert!(kernel.switch_current_thread(1));

    // A message arriving on the watched port must wake the parked workloop
    // worker and include the EVFILT_MACHPORT event in its upcall list.
    let mut msg = vec![0u8; 40];
    msg[4..8].copy_from_slice(&40u32.to_le_bytes());
    msg[8..12].copy_from_slice(&port.to_le_bytes());
    msg[20..24].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    assert_eq!(
        kernel.ports.enqueue_message(
            port,
            MACH_MSG_TYPE_COPY_SEND,
            msg,
            0,
            0,
            true
        ),
        KERN_SUCCESS
    );
    kernel.poll_waits_now();
    assert!(
        kernel.has_ready_wait(tid),
        "parked workloop worker must be woken for a queued Mach message"
    );
    let mut resumed = GuestState::default();
    let outcome = kernel
        .resume_blocked_thread(tid, &mut resumed)
        .expect("resume workloop worker");
    assert_eq!(outcome, SyscallOutcome::Continue);
    let record = kernel.threads.record(tid).unwrap().clone();
    let eventlist = record.pthread - WQ_KEVENT_LIST_BYTES as u64;
    let mut saw_machport = false;
    for i in 0..resumed.x[5] as usize {
        let bytes = kernel
            .memory
            .read_bytes(eventlist + (i * KEVENT_QOS_SIZE) as u64, KEVENT_QOS_SIZE)
            .expect("eventlist entry");
        let ev = KeventQos::decode_qos(bytes).expect("decode event");
        if ev.filter == EVFILT_MACHPORT {
            assert_eq!(ev.ident, u64::from(port));
            assert_eq!(ev.udata, wlh + 0x80);
            let data_buf = eventlist - WORKQ_KEVENT_DATA_SIZE as u64;
            assert_eq!(ev.ext[0], data_buf);
            assert_eq!(ev.ext[1], 40);
            assert_eq!(ev.ext[2], 52u64 << 32);
            assert_eq!(ev.ext[3], 0);
            saw_machport = true;
        }
    }
    assert!(saw_machport, "worker upcall must include EVFILT_MACHPORT");
    assert_eq!(
        kernel.ports.queued_messages_for(port),
        0,
        "worker upcall must consume the queued message"
    );
    let data_buf = eventlist - WORKQ_KEVENT_DATA_SIZE as u64;
    assert_eq!(
        kernel.memory.read_u32(data_buf + 12),
        Some(port),
        "received message header carries the receiver port name"
    );
    assert_eq!(kernel.memory.read_u32(data_buf + 20), Some(0x1234_5678));

    // Return from the workloop upcall: the worker parks and remains bound to
    // the workloop.
    assert!(kernel.switch_current_thread(tid));
    let (outcome, _) = call_bsd(
        &mut kernel,
        SYS_WORKQ_KERNRETURN,
        &[u64::from(WQOPS_THREAD_WORKLOOP_RETURN), eventlist, 1, 0],
    );
    assert!(matches!(outcome, SyscallOutcome::Blocked(_)));
    assert_eq!(
        kernel.workqueue.worker(worker_id).unwrap().state,
        WorkqWorkerState::Parked
    );
    assert_eq!(
        kernel.workqueue.worker(worker_id).unwrap().workloop_id,
        wl_id
    );
    assert!(kernel.switch_current_thread(1));

    // EV_DISPATCH must not disable the workloop machport source: a second
    // queued message wakes the parked worker and is delivered again.
    let mut msg2 = vec![0u8; 40];
    msg2[4..8].copy_from_slice(&40u32.to_le_bytes());
    msg2[8..12].copy_from_slice(&port.to_le_bytes());
    msg2[20..24].copy_from_slice(&0x5678_9abcu32.to_le_bytes());
    assert_eq!(
        kernel.ports.enqueue_message(
            port,
            MACH_MSG_TYPE_COPY_SEND,
            msg2,
            0,
            0,
            true
        ),
        KERN_SUCCESS
    );
    kernel.poll_waits_now();
    assert!(
        kernel.has_ready_wait(tid),
        "EV_DISPATCH machport knote must stay armed for the next message"
    );
    let mut resumed2 = GuestState::default();
    let outcome = kernel
        .resume_blocked_thread(tid, &mut resumed2)
        .expect("resume workloop worker for second event");
    assert_eq!(outcome, SyscallOutcome::Continue);
    assert!(resumed2.x[5] >= 1);
    assert_eq!(kernel.ports.queued_messages_for(port), 0);
    assert_eq!(read_u32_guest(&kernel, data_buf + 20), 0x5678_9abc);
    let mut saw_second = false;
    for i in 0..resumed2.x[5] as usize {
        let bytes = kernel
            .memory
            .read_bytes(eventlist + (i * KEVENT_QOS_SIZE) as u64, KEVENT_QOS_SIZE)
            .expect("second eventlist entry");
        let second = KeventQos::decode_qos(bytes).expect("decode second event");
        if second.filter == EVFILT_MACHPORT {
            assert_eq!(second.ident, u64::from(port));
            saw_second = true;
        }
    }
    assert!(saw_second, "second upcall must include the MachPort event");
}

#[test]
fn dynamic_port_names_keep_xnu_low_bits() {
    let mut ports = PortTable::new();
    let names = [
        ports.allocate(),
        ports.allocate_send_right(PortKind::Generic),
        ports.allocate_send_receive(PortKind::Generic),
        ports.allocate_voucher(),
    ];
    assert_eq!(names[0], 0x1003);
    for (i, &name) in names.iter().enumerate() {
        assert_eq!(name & 3, 3, "port {name:#x} must keep generation low bits");
        if i > 0 {
            assert_eq!(name, names[i - 1] + 4);
        }
    }
}

#[test]
fn macx_triggers_accepts_swap_compaction_flags() {
    let mut kernel = Kernel::new();
    kernel.euid = 0;
    for flags in [0x10u64, 0x20u64] {
        let st = call_mach(&mut kernel, MACH_MACX_TRIGGERS, &[0, 0, flags, 0]);
        assert_eq!(st.x[0], KERN_SUCCESS, "flags {flags:#x}");
    }
    let st = call_mach(&mut kernel, MACH_MACX_TRIGGERS, &[0, 0, 0x40, 0]);
    assert_eq!(st.x[0], KERN_FAILURE);
    kernel.euid = 501;
    let st = call_mach(&mut kernel, MACH_MACX_TRIGGERS, &[0, 0, 0x20, 0]);
    assert_eq!(st.x[0], KERN_FAILURE);
}

#[test]
fn voucher_materialization_preserves_voucher_kind() {
    let mut kernel = Kernel::new();
    kernel.ports.set_node_id(3);
    let generic = kernel.ports.allocate_send_right(PortKind::Generic);
    let gid = kernel.ports.object_gid(generic).unwrap();
    assert!(!kernel.ports.is_voucher(generic));
    let local_voucher = kernel
        .ports
        .materialize_voucher_for_gid(gid, MACH_MSG_TYPE_COPY_SEND)
        .unwrap();
    assert_eq!(local_voucher, generic);
    assert!(kernel.ports.is_voucher(local_voucher));

    let remote_gid = 4u64 << 32 | 0x33;
    let remote = kernel
        .ports
        .materialize_voucher_for_gid(remote_gid, MACH_MSG_TYPE_COPY_SEND)
        .unwrap();
    assert_ne!(remote, MACH_PORT_NULL);
    assert!(kernel.ports.is_voucher(remote));
    assert_eq!(kernel.ports.object_gid(remote), Some(remote_gid));
    assert_eq!(remote & 3, 3);
}

#[test]
fn local_descriptor_coalesces_with_existing_receive_name() {
    let mut kernel = Kernel::new();
    kernel.ports.set_node_id(1);
    let port = kernel.ports.allocate();
    let gid = kernel.ports.object_gid(port).unwrap();
    let mut bytes = vec![0u8; 48];
    bytes[0..4].copy_from_slice(&(MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND).to_le_bytes());
    bytes[4..8].copy_from_slice(&48u32.to_le_bytes());
    bytes[8..12].copy_from_slice(&port.to_le_bytes());
    bytes[20..24].copy_from_slice(&0x5151_0001i32.to_le_bytes());
    bytes[24..28].copy_from_slice(&1u32.to_le_bytes());
    bytes[28..32].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    bytes[36..40].copy_from_slice(&(MACH_MSG_TYPE_COPY_SEND << 16).to_le_bytes());
    let metadata = MessageMetadata {
        descriptors: vec![QueuedDescriptor {
            offset: 28,
            descriptor_offset: 28,
            target: OolPortRef::Gid(gid),
            disposition: MACH_MSG_TYPE_COPY_SEND,
            kind: MACH_MSG_DESC_PORT,
        }],
        ..Default::default()
    };
    assert_eq!(
        kernel.ports.enqueue_message_with_metadata(
            port,
            MACH_MSG_TYPE_COPY_SEND,
            bytes,
            metadata,
            0,
            0,
            true
        ),
        KERN_SUCCESS
    );
    let rcv = scratch(&mut kernel, 0x200);
    assert_eq!(
        kernel.receive_message(port, rcv, 256, 0, 0, false, false),
        MACH_MSG_SUCCESS
    );
    assert_eq!(
        read_u32_guest(&kernel, rcv + 28),
        port,
        "local descriptor must resolve to the existing receive name"
    );
    assert!(kernel.ports.has_send(port));
    assert_eq!(
        kernel.ports.mod_refs(port, MACH_PORT_RIGHT_SEND, -1),
        KERN_SUCCESS
    );

    assert_eq!(
        kernel
            .ports
            .materialize_right_for_gid(gid, MACH_MSG_TYPE_MAKE_SEND),
        Ok(port)
    );
    assert_eq!(
        kernel.ports.mod_refs(port, MACH_PORT_RIGHT_SEND, -1),
        KERN_SUCCESS
    );
}

#[test]
fn root_bootstrap_gid_publish_and_task_get_special_port_fallback() {
    let hub = Arc::new(Mutex::new(HubState::default()));
    let mut launchd = bridged_kernel(7, 1, &hub);
    let bootstrap = launchd.ports.allocate();
    let bootstrap_gid = launchd.ports.object_gid(bootstrap).unwrap();

    // launchd registers its root bootstrap port in slot 0 via
    // mach_ports_register (task MIG 3403).
    let req = scratch(&mut launchd, 0x200);
    write_u32_guest(&mut launchd, req + 24, 1);
    write_u32_guest(&mut launchd, req + 28, bootstrap);
    let st = mach2_call(
        &mut launchd,
        req,
        40,
        64,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        TASK_SELF_PORT,
        3403,
        1,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(hub.lock().unwrap().root_bootstrap_gid, bootstrap_gid);

    // An independently launched client binds TASK_BOOTSTRAP_PORT to the
    // published root gid and task_get_special_port(4) reports that right.
    let mut client = bridged_kernel(9, 1000, &hub);
    assert_eq!(client.ensure_task_bootstrap_port(), bootstrap_gid);
    let get_req = scratch(&mut client, 0x200);
    write_u32_guest(&mut client, get_req + 32, 4);
    let st = mach2_call(
        &mut client,
        get_req,
        36,
        64,
        MACH_MSG_TYPE_COPY_SEND,
        TASK_SELF_PORT,
        3409,
        0,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let name = read_u32_guest(&client, get_req + 28);
    assert_ne!(name, MACH_PORT_NULL);
    assert_eq!(name & 3, 3);
    assert_eq!(client.ports.object_gid(name), Some(bootstrap_gid));
    assert!(client.ports.has_send(name));

    let get_req2 = scratch(&mut client, 0x200);
    write_u32_guest(&mut client, get_req2 + 32, 4);
    let st = mach2_call(
        &mut client,
        get_req2,
        36,
        64,
        MACH_MSG_TYPE_COPY_SEND,
        TASK_SELF_PORT,
        3409,
        0,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&client, get_req2 + 28), name);

    // task_set_special_port(TASK_BOOTSTRAP_PORT) from pid 1 also publishes.
    let mut launchd2 = bridged_kernel(11, 1, &hub);
    let bootstrap2 = launchd2.ports.allocate();
    let bootstrap2_gid = launchd2.ports.object_gid(bootstrap2).unwrap();
    let set_req = scratch(&mut launchd2, 0x200);
    write_u32_guest(&mut launchd2, set_req + 28, bootstrap2);
    write_u32_guest(&mut launchd2, set_req + 48, 4);
    let st = mach2_call(
        &mut launchd2,
        set_req,
        52,
        64,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        TASK_SELF_PORT,
        3410,
        1,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(hub.lock().unwrap().root_bootstrap_gid, bootstrap2_gid);
}

#[test]
fn task_get_special_port_rebinds_stale_bootstrap_name_to_root_gid() {
    let hub = Arc::new(Mutex::new(HubState::default()));
    let mut launchd = bridged_kernel(7, 1, &hub);
    let bootstrap = launchd.ports.allocate();
    let bootstrap_gid = launchd.ports.object_gid(bootstrap).unwrap();
    hub.lock().unwrap().root_bootstrap_gid = bootstrap_gid;

    let mut client = bridged_kernel(9, 1000, &hub);
    // Simulate a stale TASK_BOOTSTRAP_PORT name left in the table (the port
    // right was deallocated before libxpc initializes its bootstrap pipe).
    let stale = client.ports.allocate_send_right(PortKind::Generic);
    assert_eq!(client.ports.deallocate(stale), KERN_SUCCESS);
    client.special_ports.insert(4, stale);

    let req = scratch(&mut client, 0x200);
    write_u32_guest(&mut client, req + 32, 4);
    let st = mach2_call(
        &mut client,
        req,
        36,
        64,
        MACH_MSG_TYPE_COPY_SEND,
        TASK_SELF_PORT,
        3409,
        0,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let name = read_u32_guest(&client, req + 28);
    assert_ne!(name, MACH_PORT_NULL);
    assert_ne!(name, stale, "stale dead name must not be returned");
    assert_eq!(client.ports.object_gid(name), Some(bootstrap_gid));
    assert!(client.ports.is_valid(name));

    // Without a published root bootstrap port, a stale slot reports null
    // instead of handing libxpc a dead name that breaks mod_refs.
    let empty_hub = Arc::new(Mutex::new(HubState::default()));
    let mut lonely = bridged_kernel(11, 1001, &empty_hub);
    let stale2 = lonely.ports.allocate_send_right(PortKind::Generic);
    assert_eq!(lonely.ports.deallocate(stale2), KERN_SUCCESS);
    lonely.special_ports.insert(4, stale2);
    let req2 = scratch(&mut lonely, 0x200);
    write_u32_guest(&mut lonely, req2 + 32, 4);
    let st = mach2_call(
        &mut lonely,
        req2,
        36,
        64,
        MACH_MSG_TYPE_COPY_SEND,
        TASK_SELF_PORT,
        3409,
        0,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&lonely, req2 + 28), MACH_PORT_NULL);
}

#[test]
fn memory_entry_export_map_and_unmap_writeback() {
    let hub = Arc::new(Mutex::new(HubState::default()));
    let mut exporter = bridged_kernel(3, 1000, &hub);
    let mut importer = bridged_kernel(4, 1001, &hub);
    let src = scratch(&mut exporter, 0x4000);
    let size = 0x4000u64;

    // Export a guest range via mach_make_memory_entry_64 (MIG 4817).
    let mut request = [0u8; 68];
    request[40..48].copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    request[48..56].copy_from_slice(&size.to_le_bytes());
    request[56..64].copy_from_slice(&src.to_le_bytes());
    let req_addr = scratch(&mut exporter, 0x200);
    write_guest(&mut exporter, req_addr, &request);
    let st = mach2_call(
        &mut exporter,
        req_addr,
        68,
        64,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        TASK_SELF_PORT,
        4817,
        1,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&exporter, req_addr + 4), 56);
    assert_eq!(read_u32_guest(&exporter, req_addr + 48), size as u32);
    let entry_port = read_u32_guest(&exporter, req_addr + 28);
    assert_ne!(entry_port, MACH_PORT_NULL);
    assert_eq!(
        exporter.ports.kind(entry_port),
        Some(PortKind::MemoryEntry)
    );
    let entry_gid = exporter.ports.object_gid(entry_port).unwrap();

    // Map the exported entry in another worker via mach_vm_map (MIG 4811).
    let remote_entry = importer
        .ports
        .materialize_right_for_gid(entry_gid, MACH_MSG_TYPE_COPY_SEND)
        .unwrap();
    let mut map_req = [0u8; 100];
    map_req[24..28].copy_from_slice(&1u32.to_le_bytes());
    map_req[28..32].copy_from_slice(&remote_entry.to_le_bytes());
    map_req[36..40].copy_from_slice(&(MACH_MSG_TYPE_COPY_SEND << 16).to_le_bytes());
    map_req[40..48].copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    map_req[56..64].copy_from_slice(&size.to_le_bytes());
    map_req[72..76].copy_from_slice(&(VM_FLAGS_ANYWHERE as u32).to_le_bytes());
    map_req[88..92].copy_from_slice(&(VM_PROT_READ | VM_PROT_WRITE).to_le_bytes());
    map_req[92..96].copy_from_slice(&(VM_PROT_READ | VM_PROT_WRITE).to_le_bytes());
    let map_addr = scratch(&mut importer, 0x200);
    write_guest(&mut importer, map_addr, &map_req);
    let st = mach2_call(
        &mut importer,
        map_addr,
        100,
        64,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
        TASK_SELF_PORT,
        4811,
        1,
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let mapped = u64::from_le_bytes(
        importer
            .memory
            .read_bytes(map_addr + 36, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_ne!(mapped, 0);
    assert!(importer.memory.is_mapped(mapped, size as usize));

    // Writes through the mapping are captured on munmap and delivered back
    // to the exporter's original guest range.
    write_guest(&mut importer, mapped, b"version = 42\n");
    let (_, unmapped) = call_bsd(&mut importer, SYS_MUNMAP, &[mapped, size]);
    assert_eq!(unmapped.x[0], 0);
    let writes = importer.collect_shmem_writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].gid, entry_gid);
    assert_eq!(writes[0].bytes, b"version = 42\n");

    let catch = exporter.ports.allocate();
    let catch_gid = exporter.ports.object_gid(catch).unwrap();
    let mut msg = vec![0u8; 24];
    msg[4..8].copy_from_slice(&24u32.to_le_bytes());
    msg[8..12].copy_from_slice(&catch.to_le_bytes());
    hub.lock()
        .unwrap()
        .pending
        .entry(3)
        .or_default()
        .push(BridgeEvent::Message(Box::new(IncomingMessage {
            dest_gid: catch_gid,
            dest_disposition: MACH_MSG_TYPE_COPY_SEND,
            reply_gid: None,
            reply_disposition: 0,
            voucher_gid: None,
            header_bits: MACH_MSG_TYPE_COPY_SEND,
            header_id: 1,
            bytes: msg,
            descriptors: Vec::new(),
            ool_memory: Vec::new(),
            ool_ports: Vec::new(),
            shmem_writes: writes,
            source_pid: 1001,
            source_uid: 501,
            source_euid: 501,
            source_audit_token: [0; 8],
            source_security_token: [0, 0],
        })));
    exporter.poll_mach_bridge();
    assert_eq!(
        exporter.memory.read_bytes(src, 13).unwrap(),
        b"version = 42\n"
    );
}

#[test]
fn cross_worker_xpc_request_reply_with_reply_and_voucher_rights() {
    let hub = Arc::new(Mutex::new(HubState::default()));
    let mut server = bridged_kernel(2, 1, &hub);
    let mut client = bridged_kernel(1, 1000, &hub);
    let service = server.ports.allocate();
    let service_gid = server.ports.object_gid(service).unwrap();
    let client_dest = client
        .ports
        .materialize_right_for_gid(service_gid, MACH_MSG_TYPE_COPY_SEND)
        .unwrap();
    let reply = client.ports.allocate_receive(PortKind::ReplyPort);
    let reply_gid = client.ports.object_gid(reply).unwrap();
    let voucher = client.ports.allocate_voucher();
    let voucher_gid = client.ports.object_gid(voucher).unwrap();

    let req_buf = scratch(&mut client, 0x400);
    let mut req_msg = [0u8; 40];
    let bits = MACH_MSG_TYPE_COPY_SEND
        | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8)
        | (MACH_MSG_TYPE_COPY_SEND << 16);
    req_msg[0..4].copy_from_slice(&bits.to_le_bytes());
    req_msg[4..8].copy_from_slice(&40u32.to_le_bytes());
    req_msg[8..12].copy_from_slice(&client_dest.to_le_bytes());
    req_msg[12..16].copy_from_slice(&reply.to_le_bytes());
    req_msg[16..20].copy_from_slice(&voucher.to_le_bytes());
    req_msg[20..24].copy_from_slice(&0x4000_0001i32.to_le_bytes());
    req_msg[24..28].copy_from_slice(b"ping");
    write_guest(&mut client, req_buf, &req_msg);
    let st = call_mach(
        &mut client,
        MACH_MSG_TRAP,
        &[req_buf, MACH_SEND_MSG, 40, 0, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);

    server.poll_mach_bridge();
    let rcv_buf = scratch(&mut server, 0x400);
    let st = call_mach(
        &mut server,
        MACH_MSG_TRAP,
        &[
            rcv_buf,
            MACH_RCV_MSG | MACH_RCV_VOUCHER,
            0,
            256,
            u64::from(service),
            0,
            0,
        ],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let recv_bits = read_u32_guest(&server, rcv_buf);
    assert_eq!(
        recv_bits & 0xff,
        MACH_MSG_TYPE_MOVE_SEND_ONCE,
        "reply port must be received as MOVE_SEND_ONCE"
    );
    assert_eq!((recv_bits >> 8) & 0xff, MACH_MSG_TYPE_MOVE_SEND);
    assert_eq!((recv_bits >> 16) & 0xff, MACH_MSG_TYPE_MOVE_SEND);
    let reply_name = read_u32_guest(&server, rcv_buf + 8);
    let local_name = read_u32_guest(&server, rcv_buf + 12);
    let voucher_name = read_u32_guest(&server, rcv_buf + 16);
    assert_eq!(local_name, service);
    assert_eq!(read_u32_guest(&server, rcv_buf + 20), 0x4000_0001);
    assert_eq!(
        server.memory.read_bytes(rcv_buf + 24, 4).unwrap(),
        b"ping"
    );
    assert_eq!(server.ports.object_gid(reply_name), Some(reply_gid));
    assert!(server.ports.has_send_once(reply_name));
    assert_eq!(server.ports.object_gid(voucher_name), Some(voucher_gid));
    assert!(server.ports.is_voucher(voucher_name));

    // Reply over the received send-once right.
    let srv_buf = scratch(&mut server, 0x400);
    let mut reply_msg = [0u8; 40];
    reply_msg[0..4].copy_from_slice(&MACH_MSG_TYPE_MOVE_SEND_ONCE.to_le_bytes());
    reply_msg[4..8].copy_from_slice(&40u32.to_le_bytes());
    reply_msg[8..12].copy_from_slice(&reply_name.to_le_bytes());
    reply_msg[20..24].copy_from_slice(&0x2000_0000i32.to_le_bytes());
    reply_msg[24..28].copy_from_slice(b"pong");
    write_guest(&mut server, srv_buf, &reply_msg);
    let st = call_mach(
        &mut server,
        MACH_MSG_TRAP,
        &[srv_buf, MACH_SEND_MSG, 40, 0, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);

    client.poll_mach_bridge();
    let ctl_buf = scratch(&mut client, 0x400);
    let st = call_mach(
        &mut client,
        MACH_MSG_TRAP,
        &[ctl_buf, MACH_RCV_MSG, 0, 256, u64::from(reply), 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&client, ctl_buf + 20), 0x2000_0000);
    assert_eq!(
        client.memory.read_bytes(ctl_buf + 24, 4).unwrap(),
        b"pong"
    );
}

#[test]
fn memory_entry_handles_map_mem_share_and_copy_flags() {
    // libdispatch/WindowServer firehose/logging paths pass MAP_MEM_VM_SHARE
    // (0x400000) and MAP_MEM_VM_COPY (0x200000) in the permission word of
    // mach_make_memory_entry_64. Real semantics are tested against a shared
    // broker in runtime/tests/tests_shared_memory.rs; this checks the mock path.
    let hub = Arc::new(Mutex::new(HubState::default()));
    let mut kernel = bridged_kernel(41, 1000, &hub);
    let size = 0x4000u64;
    for raw_permission in [VM_PROT_READ | 0x0040_0000, VM_PROT_READ | 0x0020_0000] {
        let src = scratch(&mut kernel, size as usize);
        let mut request = [0u8; 68];
        request[40..48].copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
        request[48..56].copy_from_slice(&size.to_le_bytes());
        request[56..64].copy_from_slice(&src.to_le_bytes());
        request[64..68].copy_from_slice(&raw_permission.to_le_bytes());
        let req_addr = scratch(&mut kernel, 0x200);
        write_guest(&mut kernel, req_addr, &request);
        let st = mach2_call(
            &mut kernel,
            req_addr,
            68,
            64,
            MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
            TASK_SELF_PORT,
            4817,
            1,
        );
        assert_eq!(st.x[0], MACH_MSG_SUCCESS);
        assert_eq!(read_u32_guest(&kernel, req_addr + 4), 56);
        assert_eq!(read_u32_guest(&kernel, req_addr + 48), size as u32);
        let entry_port = read_u32_guest(&kernel, req_addr + 28);
        assert_ne!(entry_port, MACH_PORT_NULL);
        assert_eq!(
            kernel.ports.kind(entry_port),
            Some(PortKind::MemoryEntry)
        );
    }
}

#[test]
fn synthetic_dirhelper_replies_with_temp_path() {
    // STUB(windowserver): synthetic com.apple.bsd.dirhelper answers the
    // libsystem directory-helper request with a guest temp path.
    let hub = Arc::new(Mutex::new(HubState::default()));
    let mut kernel = bridged_kernel(43, 1000, &hub);
    let dir_port = kernel
        .ports
        .allocate_send_right_for_gid(crate::dirhelper::DIRHELPER_SYNTHETIC_GID)
        .expect("dirhelper send right");
    let reply_port = kernel.ports.allocate_receive(PortKind::Generic);
    let send_buf = scratch(&mut kernel, 0x400);
    let rcv_buf = scratch(&mut kernel, 0x400);
    let mut raw = vec![0u8; 68];
    raw[0..4].copy_from_slice(&0x0000_1513u32.to_le_bytes());
    raw[4..8].copy_from_slice(&68u32.to_le_bytes());
    raw[8..12].copy_from_slice(&dir_port.to_le_bytes());
    raw[12..16].copy_from_slice(&reply_port.to_le_bytes());
    raw[20..24].copy_from_slice(&0xb872u32.to_le_bytes());
    write_guest(&mut kernel, send_buf, &raw);
    let st = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[send_buf, MACH_SEND_MSG, 68, 0, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let st = call_mach(
        &mut kernel,
        MACH_MSG_TRAP,
        &[rcv_buf, MACH_RCV_MSG, 0, 0x400, u64::from(reply_port), 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    assert_eq!(read_u32_guest(&kernel, rcv_buf), 0x1200);
    assert_eq!(read_u32_guest(&kernel, rcv_buf + 20), 0xb8d6);
    assert_eq!(read_u32_guest(&kernel, rcv_buf + 32), 0);
    let path_len = read_u32_guest(&kernel, rcv_buf + 40) as usize;
    assert_eq!(read_u32_guest(&kernel, rcv_buf + 4) as usize, 48 + path_len.div_ceil(4) * 4);
    let path = kernel
        .memory
        .read_bytes(rcv_buf + 44, path_len)
        .expect("dirhelper path");
    let path = String::from_utf8_lossy(path);
    assert!(path.starts_with("/private/var/tmp/windowserver/"));
    assert!(path.ends_with('\0'));
}
