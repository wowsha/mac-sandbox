// SPDX-License-Identifier: MIT
//! Kernel-path tests for the synthetic IOGPU accelerator: IOKit service
//! discovery, device user-client open, shared stamp/resource mappings and the
//! submission stub (STUB(metal/iogpu)).

use macsandbox_arch::GuestState;
use macsandbox_iokit::iogpu::{self, selector};
use macsandbox_iokit::plist::{self, Value};

use crate::abi::*;
use crate::ports::PortKind;
use crate::*;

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

fn call_iokit(kernel: &mut Kernel, buf: u64, request: &[u8], rcv_size: u32) -> Vec<u8> {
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
            .unwrap()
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
        u32::from_le_bytes(reply[0..4].try_into().unwrap()) & 0x8000_0000,
        0
    );
    u32::from_le_bytes(reply[28..32].try_into().unwrap())
}

fn reply_retcode(reply: &[u8]) -> u32 {
    u32::from_le_bytes(reply[32..36].try_into().unwrap())
}

fn decode_method_reply(reply: &[u8]) -> (Vec<u8>, Vec<u64>) {
    assert_eq!(reply_retcode(reply), 0);
    let ret = &reply[36..];
    let inband_cnt = u32::from_le_bytes(ret[0..4].try_into().unwrap()) as usize;
    let inband = ret[4..4 + inband_cnt].to_vec();
    let mut pos = 4 + ((inband_cnt + 3) & !3);
    let scalar_cnt = u32::from_le_bytes(ret[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let mut scalars = Vec::new();
    for _ in 0..scalar_cnt {
        scalars.push(u64::from_le_bytes(ret[pos..pos + 8].try_into().unwrap()));
        pos += 8;
    }
    (inband, scalars)
}

#[allow(clippy::too_many_arguments)]
fn device_call(
    kernel: &mut Kernel,
    buf: u64,
    conn: u32,
    selector: u32,
    scalars: &[u64],
    inband: &[u8],
    inband_out: u32,
    scalar_out: u32,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&selector.to_le_bytes());
    body.extend_from_slice(&(scalars.len() as u32).to_le_bytes());
    for value in scalars {
        body.extend_from_slice(&value.to_le_bytes());
    }
    body.extend_from_slice(&(inband.len() as u32).to_le_bytes());
    body.extend_from_slice(inband);
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&inband_out.to_le_bytes());
    body.extend_from_slice(&scalar_out.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    body.extend_from_slice(&0u64.to_le_bytes());
    let reply = kernel.ports.allocate_receive(PortKind::ReplyPort);
    let request = simple_request(2865, conn, reply, &body);
    call_iokit(kernel, buf, &request, 1024)
}

fn open_accelerator(kernel: &mut Kernel, buf: u64) -> u32 {
    let mut dict = std::collections::BTreeMap::new();
    dict.insert(
        "IOProviderClass".to_string(),
        Value::String("IOAccelerator".to_string()),
    );
    let blob = plist::to_binary(&Value::Dictionary(dict));
    let mut body = Vec::new();
    body.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    body.extend_from_slice(&blob);
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    let reply = kernel.ports.allocate_receive(PortKind::ReplyPort);
    let request = simple_request(2880, 0x101, reply, &body);
    let reply = call_iokit(kernel, buf, &request, 64);
    let service = reply_port(&reply);

    let reply = kernel.ports.allocate_receive(PortKind::ReplyPort);
    let mut open_body = Vec::new();
    open_body.extend_from_slice(&iogpu::DEVICE_USER_CLIENT_TYPE.to_le_bytes());
    open_body.extend_from_slice(&[0u8; 8]);
    open_body.extend_from_slice(&0u32.to_le_bytes());
    let request = complex_request(
        2862,
        service,
        reply,
        &[
            port_desc(0x0203, 19),
            ool_desc(0, 0),
        ],
        &open_body,
    );
    let reply = call_iokit(kernel, buf, &request, 64);
    assert_eq!(reply_retcode(&reply), 0);
    reply_port(&reply)
}

#[test]
fn accelerator_discovery_maps_shared_stamps_and_resources() {
    let mut kernel = Kernel::new();
    let buf = scratch(&mut kernel, 0x4000);
    let conn = open_accelerator(&mut kernel, buf);

    // Event machine returns a fixed guest mapping backed by a shared section.
    let reply = device_call(
        &mut kernel,
        buf,
        conn,
        selector::GET_EVENT_MACHINE,
        &[],
        &[],
        0x218,
        0,
    );
    let (event_machine, _) = decode_method_reply(&reply);
    assert_eq!(event_machine.len(), iogpu::EVENT_MACHINE_OUT_SIZE);
    let stamp_base = u64::from_le_bytes(event_machine[0..8].try_into().unwrap());
    assert_eq!(stamp_base, iogpu::MAPPING_BASE);
    assert_eq!(kernel.memory.read_bytes(stamp_base, 4).unwrap(), [0, 0, 0, 0]);
    let backing = kernel.memory.shared_backing(stamp_base, 4).expect("shared stamp page");
    assert_eq!(backing.object_id, kernel.iokit.iogpu().stamps().object_id);
    assert_eq!(backing.perms & crate::memory::PAGE_WRITE, 0);

    // The stamp page is read-only to user space; host completion writes it.
    assert_eq!(kernel.signal_iogpu_stamp(0), Some(iogpu::STAMP_STEP));
    assert_eq!(
        kernel.memory.read_bytes(stamp_base, 4).unwrap(),
        iogpu::STAMP_STEP.to_le_bytes()
    );

    // Resource creation returns a mapped CPU-visible shared backing as well.
    let mut args = vec![0u8; 0x68];
    args[0x18..0x20].copy_from_slice(&0x8000u64.to_le_bytes());
    let reply = device_call(
        &mut kernel,
        buf,
        conn,
        selector::NEW_RESOURCE,
        &[],
        &args,
        0x50,
        0,
    );
    let (resource_return, _) = decode_method_reply(&reply);
    assert_eq!(resource_return.len(), iogpu::RESOURCE_RETURN_SIZE);
    let resource_id = i32::from_le_bytes(resource_return[28..32].try_into().unwrap());
    assert_eq!(resource_id, 1);
    let shm_addr = u64::from_le_bytes(resource_return[8..16].try_into().unwrap());
    assert_ne!(shm_addr, stamp_base);
    assert!(kernel.memory.write_bytes(shm_addr, b"resource-data"));
    assert_eq!(kernel.memory.read_bytes(shm_addr, 13).unwrap(), b"resource-data");
    let backing = kernel.memory.shared_backing(shm_addr, 0x4000).expect("shared resource");
    assert_eq!(backing.object_id, kernel.iokit.iogpu().resources()[&1].shm_id);

    // Queue creation and the opaque submission stub record work without
    // touching a real GPU.
    let reply = device_call(
        &mut kernel,
        buf,
        conn,
        selector::NEW_COMMAND_QUEUE,
        &[],
        &[0u8; 0x410],
        4,
        0,
    );
    let (queue_id, _) = decode_method_reply(&reply);
    assert_eq!(u32::from_le_bytes(queue_id.try_into().unwrap()), 1);
    let reply = device_call(
        &mut kernel,
        buf,
        conn,
        selector::SUBMIT_COMMAND_BUFFERS,
        &[1],
        b"stub command buffer",
        0,
        1,
    );
    let (_, scalars) = decode_method_reply(&reply);
    assert_eq!(scalars, vec![0]);
    assert_eq!(kernel.iokit.iogpu().queues()[&1].submitted, 1);
    assert_eq!(kernel.complete_iogpu_submission(), Some(2 * iogpu::STAMP_STEP));
    assert_eq!(
        kernel.memory.read_bytes(stamp_base, 4).unwrap(),
        (2 * iogpu::STAMP_STEP).to_le_bytes()
    );
    assert_eq!(kernel.iokit.iogpu().queues()[&1].completed, 1);
}
