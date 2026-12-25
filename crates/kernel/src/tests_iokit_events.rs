//! Kernel-local synthetic IOKit async notification tests (no Mach bridge):
//! interest registration, power/property event delivery into a local Mach
//! wake port, RootDomainUserClient method dispatch, and wake-port death
//! cleanup.

use macsandbox_arch::GuestState;
use macsandbox_iokit::events::{
    KIO_MESSAGE_SERVICE_PROPERTY_CHANGE, KIO_MESSAGE_SYSTEM_WILL_SLEEP, OS_NOTIFICATION_MESSAGE_ID,
    notification_message_type,
};
use macsandbox_iokit::plist::{self, Dictionary, Value};
use macsandbox_iokit::{PERIODIC_NOTIFICATION_INTERVAL_NS, PowerEvent};

use crate::abi::*;
use crate::ports::{IOKIT_PORT_BASE, PortKind};
use crate::*;

const TASK_SELF_PORT: u32 = 0x0203;

fn scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch")
}

fn put(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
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

fn header(bits: u32, size: u32, remote: u32, local: u32, id: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&bits.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&remote.to_le_bytes());
    out.extend_from_slice(&local.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(id as u32).to_le_bytes());
    out
}

fn simple_request(id: i32, remote: u32, local: u32, body: &[u8]) -> Vec<u8> {
    let size = 32 + body.len();
    let mut out = header(0x1513, size as u32, remote, local, id);
    out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    out.extend_from_slice(body);
    out
}

fn padded(mut bytes: Vec<u8>) -> Vec<u8> {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
    bytes
}

fn push_cstring(out: &mut Vec<u8>, text: &str) {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&padded(bytes));
}

fn port_desc(name: u32, disposition: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&name.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(disposition << 16).to_le_bytes());
    out
}

fn ool_desc(address: u64, size: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&address.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 1]);
    out.extend_from_slice(&size.to_le_bytes());
    out
}

fn complex_request(id: i32, remote: u32, local: u32, descs: &[Vec<u8>], body: &[u8]) -> Vec<u8> {
    let desc_len: usize = descs.iter().map(Vec::len).sum();
    let size = 28 + desc_len + 8 + body.len();
    let mut out = header(
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8),
        size as u32,
        remote,
        local,
        id,
    );
    out.extend_from_slice(&(descs.len() as u32).to_le_bytes());
    for desc in descs {
        out.extend_from_slice(desc);
    }
    out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    out.extend_from_slice(body);
    out
}

fn kobject_call(kernel: &mut Kernel, buf: u64, request: &[u8], rcv_size: u32) -> (u32, Vec<u8>) {
    put(kernel, buf, request);
    let bits = u32::from_le_bytes(request[0..4].try_into().unwrap());
    let remote = u32::from_le_bytes(request[8..12].try_into().unwrap());
    let local = u32::from_le_bytes(request[12..16].try_into().unwrap());
    let id = i32::from_le_bytes(request[20..24].try_into().unwrap());
    let desc_count = if bits & MACH_MSGH_BITS_COMPLEX != 0 {
        u32::from_le_bytes(request[24..28].try_into().unwrap())
    } else {
        0
    };
    let send_size = request.len() as u32;
    let x2 = (u64::from(send_size) << 32) | u64::from(bits);
    let x3 = (u64::from(local) << 32) | u64::from(remote);
    let x4 = u64::from(id as u32) << 32;
    let x5 = (u64::from(local) << 32) | u64::from(desc_count);
    let options = MACH_SEND_MSG | MACH_RCV_MSG | MACH64_SEND_KOBJECT_CALL;
    let st = call_mach(
        kernel,
        MACH_MSG2_TRAP,
        &[buf, options, x2, x3, x4, x5, u64::from(rcv_size), 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let reply_len = u32::from_le_bytes(
        kernel
            .memory
            .read_bytes(buf + 4, 4)
            .expect("reply size")
            .try_into()
            .unwrap(),
    ) as usize;
    let reply = kernel
        .memory
        .read_bytes(buf, reply_len.max(36).min(rcv_size as usize))
        .unwrap()
        .to_vec();
    (st.x[0] as u32, reply)
}

fn reply_port(reply: &[u8]) -> u32 {
    assert_ne!(
        u32::from_le_bytes(reply[0..4].try_into().unwrap()) & MACH_MSGH_BITS_COMPLEX,
        0
    );
    u32::from_le_bytes(reply[28..32].try_into().unwrap())
}

fn matching_service(kernel: &mut Kernel, buf: u64, class: &str) -> u32 {
    let mut dict = Dictionary::new();
    dict.insert(
        "IOProviderClass".to_string(),
        Value::String(class.to_string()),
    );
    let blob = plist::to_binary(&Value::Dictionary(dict));
    let mut body = Vec::new();
    body.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    body.extend_from_slice(&padded(blob));
    let reply = kernel.ports.allocate_receive(PortKind::ReplyPort);
    let request = simple_request(2880, 0x101, reply, &body);
    let (_, reply_bytes) = kobject_call(kernel, buf, &request, 64);
    let service = reply_port(&reply_bytes);
    assert!(service >= IOKIT_PORT_BASE);
    service
}

fn alloc_receive_port(kernel: &mut Kernel) -> u32 {
    let cell = scratch(kernel, 0x100);
    put(kernel, cell, &0u32.to_le_bytes());
    let st = call_mach(
        kernel,
        MACH_PORT_ALLOCATE,
        &[
            u64::from(TASK_SELF_PORT),
            u64::from(MACH_PORT_RIGHT_RECEIVE),
            cell,
        ],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);
    kernel.memory.read_u32(cell).unwrap()
}

fn register_interest(
    kernel: &mut Kernel,
    buf: u64,
    service: u32,
    wake: u32,
    interest: &str,
    reference: &[u64],
) -> u32 {
    let reply = kernel.ports.allocate_receive(PortKind::ReplyPort);
    let mut body = Vec::new();
    push_cstring(&mut body, interest);
    body.extend_from_slice(&(reference.len() as u32).to_le_bytes());
    for value in reference {
        body.extend_from_slice(&value.to_le_bytes());
    }
    let req = complex_request(
        2869,
        service,
        reply,
        &[port_desc(wake, MACH_MSG_TYPE_COPY_SEND)],
        &body,
    );
    let (_, reply) = kobject_call(kernel, buf, &req, 64);
    let notifier = reply_port(&reply);
    assert!(notifier >= IOKIT_PORT_BASE);
    notifier
}

fn receive_on(kernel: &mut Kernel, wake: u32, rcv: u64) -> Vec<u8> {
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 0x200, u64::from(wake), 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS, "receive notification");
    let len = u32::from_le_bytes(
        kernel
            .memory
            .read_bytes(rcv + 4, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    kernel.memory.read_bytes(rcv, len).unwrap().to_vec()
}

#[test]
fn local_power_event_delivers_interest_message_and_port_death_cleans_up() {
    let mut kernel = Kernel::new();
    kernel.set_process(2001, 1, "/bin/powerd");
    let buf = scratch(&mut kernel, 0x400);
    let root = matching_service(&mut kernel, buf, "IOPMrootDomain");
    let wake = alloc_receive_port(&mut kernel);
    let notifier = register_interest(
        &mut kernel,
        buf,
        root,
        wake,
        "IOAppPowerStateInterest",
        &[0x1111, 0x2222],
    );
    assert_ne!(notifier, 0);
    assert_eq!(kernel.iokit.notification_count(), 1);

    assert_eq!(
        kernel.iokit.post_power_event(PowerEvent::SystemWillSleep),
        1
    );
    assert_eq!(kernel.iokit.pending_notification_count(), 1);
    kernel.poll_mach_bridge();
    assert_eq!(kernel.iokit.pending_notification_count(), 0);

    let rcv = scratch(&mut kernel, 0x400);
    let msg = receive_on(&mut kernel, wake, rcv);
    assert_eq!(msg.len(), 124);
    assert_eq!(
        i32::from_le_bytes(msg[20..24].try_into().unwrap()),
        OS_NOTIFICATION_MESSAGE_ID
    );
    assert_ne!(
        u32::from_le_bytes(msg[0..4].try_into().unwrap()) & MACH_MSGH_BITS_COMPLEX,
        0
    );
    // Receiver bits: MOVE_SEND reply, MOVE_SEND destination (sender's
    // COPY_SEND is normalized on copyin like XNU), and complex.
    assert_eq!(
        u32::from_le_bytes(msg[0..4].try_into().unwrap()),
        0x8000_1111
    );
    let provider = u32::from_le_bytes(msg[28..32].try_into().unwrap());
    assert!(provider >= IOKIT_PORT_BASE);
    assert!(kernel.ports.is_iokit_service(provider));
    assert_eq!(
        notification_message_type(&msg),
        Some(KIO_MESSAGE_SYSTEM_WILL_SLEEP)
    );
    assert_eq!(u64::from_le_bytes(msg[48..56].try_into().unwrap()), 0x1111);
    assert_eq!(u64::from_le_bytes(msg[56..64].try_into().unwrap()), 0x2222);
    assert_eq!(
        u32::from_le_bytes(msg[112..116].try_into().unwrap()),
        KIO_MESSAGE_SYSTEM_WILL_SLEEP
    );

    // Destroying the wake port prunes the registration on the next poll.
    let st = call_mach(
        &mut kernel,
        MACH_PORT_DEALLOCATE,
        &[u64::from(TASK_SELF_PORT), u64::from(wake)],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);
    assert!(!kernel.ports.has_receive(wake));
    kernel.poll_mach_bridge();
    assert_eq!(kernel.iokit.notification_count(), 0);
    assert_eq!(kernel.iokit.post_power_event(PowerEvent::CanSystemSleep), 0);
}

#[test]
fn local_periodic_tick_and_property_change_delivery() {
    let mut kernel = Kernel::new();
    kernel.set_process(2002, 1, "/usr/libexec/configd");
    let buf = scratch(&mut kernel, 0x400);
    let smc = matching_service(&mut kernel, buf, "AppleSMC");
    let wake = alloc_receive_port(&mut kernel);
    register_interest(&mut kernel, buf, smc, wake, "IOGeneralInterest", &[0x55]);
    assert_eq!(kernel.iokit.set_thermal_level(60), 1);
    kernel.poll_mach_bridge();
    let rcv = scratch(&mut kernel, 0x400);
    let msg = receive_on(&mut kernel, wake, rcv);
    assert_eq!(
        notification_message_type(&msg),
        Some(KIO_MESSAGE_SERVICE_PROPERTY_CHANGE)
    );

    // Periodic timer fires a root-domain property change to interested SMC?
    // The SMC registration is service-specific, so register root too.
    let root = matching_service(&mut kernel, buf, "IOPMrootDomain");
    let wake2 = alloc_receive_port(&mut kernel);
    register_interest(&mut kernel, buf, root, wake2, "IOGeneralInterest", &[]);
    assert_eq!(kernel.iokit.tick(PERIODIC_NOTIFICATION_INTERVAL_NS), 1);
    kernel.poll_mach_bridge();
    let rcv2 = scratch(&mut kernel, 0x400);
    let msg2 = receive_on(&mut kernel, wake2, rcv2);
    assert_eq!(
        notification_message_type(&msg2),
        Some(KIO_MESSAGE_SERVICE_PROPERTY_CHANGE)
    );
}

#[test]
fn local_root_domain_connect_methods_and_clamshell_state() {
    let mut kernel = Kernel::new();
    kernel.set_process(2003, 1, "/usr/libexec/powerd");
    let buf = scratch(&mut kernel, 0x400);
    let root = matching_service(&mut kernel, buf, "IOPMrootDomain");
    let reply = kernel.ports.allocate_receive(PortKind::ReplyPort);
    let mut open_body = Vec::new();
    open_body.extend_from_slice(&0u32.to_le_bytes());
    open_body.extend_from_slice(&[0u8; 8]);
    open_body.extend_from_slice(&0u32.to_le_bytes());
    let req = complex_request(
        2862,
        root,
        reply,
        &[
            port_desc(TASK_SELF_PORT, MACH_MSG_TYPE_COPY_SEND),
            ool_desc(0, 0),
        ],
        &open_body,
    );
    let (_, reply_bytes) = kobject_call(&mut kernel, buf, &req, 64);
    let conn = reply_port(&reply_bytes);
    assert!(conn >= IOKIT_PORT_BASE);
    assert_eq!(kernel.iokit.connection_count(), 1);

    // Selector 12 (kPMSetClamshellSleepState) with scalar input 1.
    let mut call_body = Vec::new();
    call_body.extend_from_slice(&12u32.to_le_bytes());
    call_body.extend_from_slice(&1u32.to_le_bytes());
    call_body.extend_from_slice(&1u64.to_le_bytes());
    call_body.extend_from_slice(&0u32.to_le_bytes()); // inband input count
    call_body.extend_from_slice(&0u64.to_le_bytes());
    call_body.extend_from_slice(&0u64.to_le_bytes());
    call_body.extend_from_slice(&64u32.to_le_bytes());
    call_body.extend_from_slice(&4u32.to_le_bytes());
    call_body.extend_from_slice(&0u64.to_le_bytes());
    call_body.extend_from_slice(&0u64.to_le_bytes());
    let reply = kernel.ports.allocate_receive(PortKind::ReplyPort);
    let req = simple_request(2865, conn, reply, &call_body);
    let (_, reply_bytes) = kobject_call(&mut kernel, buf, &req, 64);
    assert_eq!(
        u32::from_le_bytes(reply_bytes[32..36].try_into().unwrap()),
        0
    );
    let root_entry = kernel.iokit.entry_for_port(root).unwrap();
    assert_eq!(
        kernel
            .iokit
            .registry
            .entry(root_entry)
            .unwrap()
            .properties
            .get("AppleClamshellCausesSleep")
            .and_then(Value::as_bool),
        Some(true)
    );
}
