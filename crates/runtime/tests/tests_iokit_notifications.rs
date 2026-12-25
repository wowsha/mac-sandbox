//! Runtime cross-worker IOKit async notification tests against the loopback
//! Mach broker: broker-side event injection, delivery to another worker's
//! wake port, provider port right materialization, port-death cleanup and
//! node-exit cleanup.

use std::thread::sleep;
use std::time::{Duration, Instant};

use macsandbox_arch::GuestState;
use macsandbox_iokit::events::{
    KIO_MESSAGE_SERVICE_PROPERTY_CHANGE, KIO_MESSAGE_SYSTEM_WILL_SLEEP, OS_NOTIFICATION_MESSAGE_ID,
    notification_message_type,
};
use macsandbox_iokit::{PowerEvent, Value, plist};
use macsandbox_kernel::Kernel;
use macsandbox_kernel::SyscallOutcome;
use macsandbox_kernel::abi::*;
use macsandbox_runtime::{MachBridgeClient, MachBroker};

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

fn port_desc(name: u32, disposition: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&name.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(disposition << 16).to_le_bytes());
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

fn kobject_call(kernel: &mut Kernel, buf: u64, request: &[u8], rcv_size: u32) -> Vec<u8> {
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
    kernel
        .memory
        .read_bytes(buf, reply_len.max(36).min(rcv_size as usize))
        .unwrap()
        .to_vec()
}

fn reply_port(reply: &[u8]) -> u32 {
    assert_ne!(
        u32::from_le_bytes(reply[0..4].try_into().unwrap()) & MACH_MSGH_BITS_COMPLEX,
        0
    );
    assert_eq!(u32::from_le_bytes(reply[24..28].try_into().unwrap()), 1);
    u32::from_le_bytes(reply[28..32].try_into().unwrap())
}

fn match_bytes(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut dict = std::collections::BTreeMap::new();
    for (k, v) in pairs {
        dict.insert((*k).to_string(), Value::String((*v).to_string()));
    }
    plist::to_binary(&Value::Dictionary(dict))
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

fn matching_service(kernel: &mut Kernel, buf: u64, class: &str) -> u32 {
    let reply = alloc_receive_port(kernel);
    let matching = match_bytes(&[("IOProviderClass", class)]);
    let mut body = Vec::new();
    body.extend_from_slice(&(matching.len() as u32).to_le_bytes());
    body.extend_from_slice(&padded(matching));
    let req = simple_request(2880, 0x101, reply, &body);
    let reply = kobject_call(kernel, buf, &req, 64);
    reply_port(&reply)
}

fn register_interest(
    kernel: &mut Kernel,
    buf: u64,
    service: u32,
    wake: u32,
    interest: &str,
    reference: &[u64],
) -> u32 {
    let reply = alloc_receive_port(kernel);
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
    let reply = kobject_call(kernel, buf, &req, 64);
    reply_port(&reply)
}

fn receive_after_poll(kernel: &mut Kernel, wake: u32) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        kernel.poll_mach_bridge();
        if kernel.ports.queued_messages(wake) > 0 {
            break;
        }
        sleep(Duration::from_millis(2));
    }
    assert!(
        kernel.ports.queued_messages(wake) > 0,
        "no notification delivered to wake port"
    );
    let rcv = scratch(kernel, 0x400);
    let st = call_mach(
        kernel,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 0x200, u64::from(wake), 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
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
fn broker_delivers_power_and_property_events_across_workers() {
    let broker = MachBroker::start().expect("broker");
    let endpoint = broker.endpoint();
    let mut worker_a = Kernel::new();
    worker_a.set_process(6001, 1, "/bin/worker-a");
    worker_a.set_mach_bridge(Box::new(
        MachBridgeClient::connect(&endpoint, 6001, 6001).expect("bridge a"),
    ));
    let mut worker_b = Kernel::new();
    worker_b.set_process(6002, 1, "/bin/worker-b");
    worker_b.set_mach_bridge(Box::new(
        MachBridgeClient::connect(&endpoint, 6002, 6002).expect("bridge b"),
    ));

    let buf_a = scratch(&mut worker_a, 0x400);
    let buf_b = scratch(&mut worker_b, 0x400);

    let root = matching_service(&mut worker_a, buf_a, "IOPMrootDomain");

    // Transfer the service port from A to B via bootstrap, as a daemon would.
    let (status, dest_b) = worker_b.bootstrap_check_in_alloc("com.example.iokit.root");
    assert_eq!(status, macsandbox_kernel::bootstrap::BOOTSTRAP_SUCCESS);
    let remote = worker_a
        .bootstrap_look_up("com.example.iokit.root")
        .expect("lookup worker B port");
    let msg = scratch(&mut worker_a, 0x100);
    let send_size = 40u32;
    let bits = MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND;
    let mut request = header(bits, send_size, remote, 0, 0);
    request.extend_from_slice(&1u32.to_le_bytes());
    request.extend_from_slice(&port_desc(root, MACH_MSG_TYPE_MOVE_SEND));
    put(&mut worker_a, msg, &request);
    let st = call_mach(
        &mut worker_a,
        MACH_MSG_TRAP,
        &[msg, MACH_SEND_MSG, u64::from(send_size), 0, 0, 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        worker_b.poll_mach_bridge();
        if worker_b.ports.has_receive(dest_b) {
            break;
        }
        sleep(Duration::from_millis(2));
    }
    let rcv = scratch(&mut worker_b, 0x100);
    let st = call_mach(
        &mut worker_b,
        MACH_MSG_TRAP,
        &[rcv, MACH_RCV_MSG, 0, 0x80, u64::from(dest_b), 0, 0],
    );
    assert_eq!(st.x[0], MACH_MSG_SUCCESS);
    let transferred = u32::from_le_bytes(
        worker_b
            .memory
            .read_bytes(rcv + 28, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(transferred, root);

    let wake = alloc_receive_port(&mut worker_b);
    let notifier = register_interest(
        &mut worker_b,
        buf_b,
        transferred,
        wake,
        "IOAppPowerStateInterest",
        &[0xaa, 0xbb],
    );
    assert_ne!(notifier, 0);
    assert_eq!(broker.iokit_notification_count(), 1);

    assert_eq!(
        broker.iokit_post_power_event(PowerEvent::SystemWillSleep),
        1
    );
    let msg = receive_after_poll(&mut worker_b, wake);
    assert_eq!(msg.len(), 124);
    assert_eq!(
        i32::from_le_bytes(msg[20..24].try_into().unwrap()),
        OS_NOTIFICATION_MESSAGE_ID
    );
    assert_ne!(
        u32::from_le_bytes(msg[0..4].try_into().unwrap()) & MACH_MSGH_BITS_COMPLEX,
        0
    );
    let provider = u32::from_le_bytes(msg[28..32].try_into().unwrap());
    assert_eq!(provider, transferred);
    assert!(worker_b.ports.is_iokit_service(provider));
    assert_eq!(
        notification_message_type(&msg),
        Some(KIO_MESSAGE_SYSTEM_WILL_SLEEP)
    );
    assert_eq!(u64::from_le_bytes(msg[48..56].try_into().unwrap()), 0xaa);
    assert_eq!(u64::from_le_bytes(msg[56..64].try_into().unwrap()), 0xbb);
    assert_eq!(
        u32::from_le_bytes(msg[112..116].try_into().unwrap()),
        KIO_MESSAGE_SYSTEM_WILL_SLEEP
    );

    // Live property event (clamshell change) cross-worker.
    assert_eq!(broker.iokit_set_clamshell(true), 1);
    let msg = receive_after_poll(&mut worker_b, wake);
    assert_eq!(
        notification_message_type(&msg),
        Some(KIO_MESSAGE_SERVICE_PROPERTY_CHANGE)
    );

    // Periodic tick hook delivers a root-domain property change too.
    assert_eq!(
        broker.iokit_tick(macsandbox_iokit::PERIODIC_NOTIFICATION_INTERVAL_NS),
        1
    );
    let msg = receive_after_poll(&mut worker_b, wake);
    assert_eq!(
        notification_message_type(&msg),
        Some(KIO_MESSAGE_SERVICE_PROPERTY_CHANGE)
    );

    // Port death in worker B removes its broker registrations.
    let st = call_mach(
        &mut worker_b,
        MACH_PORT_DEALLOCATE,
        &[u64::from(TASK_SELF_PORT), u64::from(wake)],
    );
    assert_eq!(st.x[0], KERN_SUCCESS);
    worker_b.poll_mach_bridge();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && broker.iokit_notification_count() != 0 {
        sleep(Duration::from_millis(5));
    }
    assert_eq!(broker.iokit_notification_count(), 0);
    assert_eq!(broker.iokit_post_power_event(PowerEvent::CanSystemSleep), 0);
}

#[test]
fn broker_battery_and_ac_events_and_node_exit_cleanup() {
    let broker = MachBroker::start().expect("broker");
    let endpoint = broker.endpoint();
    let mut worker = Kernel::new();
    worker.set_process(6100, 1, "/usr/libexec/powerd");
    worker.set_mach_bridge(Box::new(
        MachBridgeClient::connect(&endpoint, 6100, 6100).expect("bridge"),
    ));
    let buf = scratch(&mut worker, 0x400);
    let battery = matching_service(&mut worker, buf, "AppleSmartBattery");
    let ac = matching_service(&mut worker, buf, "AppleACAdapter");
    let wake_bat = alloc_receive_port(&mut worker);
    let wake_ac = alloc_receive_port(&mut worker);
    register_interest(
        &mut worker,
        buf,
        battery,
        wake_bat,
        "IOGeneralInterest",
        &[],
    );
    register_interest(&mut worker, buf, ac, wake_ac, "IOGeneralInterest", &[]);
    assert_eq!(broker.iokit_notification_count(), 2);

    assert_eq!(broker.iokit_set_ac_online(false), 2);
    for wake in [wake_bat, wake_ac] {
        let msg = receive_after_poll(&mut worker, wake);
        assert_eq!(
            notification_message_type(&msg),
            Some(KIO_MESSAGE_SERVICE_PROPERTY_CHANGE)
        );
    }
    assert_eq!(broker.iokit_set_battery_state(55, true, true), 2);
    for wake in [wake_bat, wake_ac] {
        let msg = receive_after_poll(&mut worker, wake);
        assert_eq!(
            notification_message_type(&msg),
            Some(KIO_MESSAGE_SERVICE_PROPERTY_CHANGE)
        );
    }

    // Node exit drops its notification registrations and pending events.
    broker.node_exited(6100);
    assert_eq!(broker.iokit_notification_count(), 0);
    assert_eq!(
        broker.iokit_post_power_event(PowerEvent::SystemWillSleep),
        0
    );
}
