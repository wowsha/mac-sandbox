// SPDX-License-Identifier: MIT
//! Synthetic accelerator discovery, device-user-client open and IOGPU selector
//! tests (STUB(metal/iogpu)).

use macsandbox_iokit::iogpu::{self, selector};
use macsandbox_iokit::plist::{self, Dictionary, Value};
use macsandbox_iokit::{Iokit, KIORETURN_BAD_ARGUMENT, KIORETURN_SUCCESS};

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_padded(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn header(bits: u32, size: u32, remote: u32, id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    put_u32(&mut out, bits);
    put_u32(&mut out, size);
    put_u32(&mut out, remote);
    put_u32(&mut out, 0x1234);
    put_u32(&mut out, 0);
    put_u32(&mut out, id);
    out
}

fn simple_request(id: u32, remote: u32, body: &[u8]) -> Vec<u8> {
    let size = 32 + body.len();
    let mut out = header(0x1513, size as u32, remote, id);
    out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    out.extend_from_slice(body);
    out
}

fn port_desc(name: u32, disposition: u32) -> Vec<u8> {
    let mut out = Vec::new();
    put_u32(&mut out, name);
    put_u32(&mut out, 0);
    put_u32(&mut out, disposition << 16);
    out
}

fn ool_desc(address: u64, size: u32) -> Vec<u8> {
    let mut out = Vec::new();
    put_u64(&mut out, address);
    out.extend_from_slice(&[0, 0, 0, 1]);
    put_u32(&mut out, size);
    out
}

fn complex_request(id: u32, remote: u32, descs: &[Vec<u8>], body: &[u8]) -> Vec<u8> {
    let desc_len: usize = descs.iter().map(Vec::len).sum();
    let size = 28 + desc_len + 8 + body.len();
    let mut out = header(0x8000_1513, size as u32, remote, id);
    put_u32(&mut out, descs.len() as u32);
    for desc in descs {
        out.extend_from_slice(desc);
    }
    out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
    out.extend_from_slice(body);
    out
}

fn reply_retcode(reply: &[u8]) -> u32 {
    u32::from_le_bytes(reply[32..36].try_into().unwrap())
}

fn reply_port(reply: &[u8]) -> u32 {
    assert_ne!(
        u32::from_le_bytes(reply[0..4].try_into().unwrap()) & 0x8000_0000,
        0
    );
    assert_eq!(u32::from_le_bytes(reply[24..28].try_into().unwrap()), 1);
    u32::from_le_bytes(reply[28..32].try_into().unwrap())
}

fn decode_method_reply(reply: &[u8]) -> (Vec<u8>, Vec<u64>, u64) {
    assert_eq!(reply_retcode(reply), KIORETURN_SUCCESS);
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
    let ool_size = u64::from_le_bytes(ret[pos..pos + 8].try_into().unwrap());
    (inband, scalars, ool_size)
}

fn matching_bin(pairs: &[(&str, Value)]) -> Vec<u8> {
    let dict: Dictionary = pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), value.clone()))
        .collect();
    plist::to_binary(&Value::Dictionary(dict))
}

fn match_service(io: &mut Iokit, pairs: &[(&str, Value)]) -> Result<u32, u32> {
    let blob = matching_bin(pairs);
    let mut body = Vec::new();
    put_u32(&mut body, blob.len() as u32);
    push_padded(&mut body, &blob);
    let reply = io.handle_mig(&simple_request(2880, 0x101, &body));
    let ret = reply_retcode(&reply);
    if ret != 0 {
        return Err(ret);
    }
    Ok(reply_port(&reply))
}

fn open_device(io: &mut Iokit, service: u32, connect_type: u32) -> Result<u32, u32> {
    let descs = vec![port_desc(0x0203, 19), ool_desc(0, 0)];
    let mut body = Vec::new();
    put_u32(&mut body, connect_type);
    body.extend_from_slice(&[0u8; 8]);
    put_u32(&mut body, 0);
    let reply = io.handle_mig(&complex_request(2862, service, &descs, &body));
    let ret = u32::from_le_bytes(reply[32..36].try_into().unwrap());
    if ret != 0 {
        return Err(ret);
    }
    Ok(reply_port(&reply))
}

fn device_call(
    io: &mut Iokit,
    conn: u32,
    selector: u32,
    scalars: &[u64],
    inband: &[u8],
    inband_out: u32,
    scalar_out: u32,
) -> Vec<u8> {
    let mut body = Vec::new();
    put_u32(&mut body, selector);
    put_u32(&mut body, scalars.len() as u32);
    for value in scalars {
        put_u64(&mut body, *value);
    }
    put_u32(&mut body, inband.len() as u32);
    push_padded(&mut body, inband);
    put_u64(&mut body, 0);
    put_u64(&mut body, 0);
    put_u32(&mut body, inband_out);
    put_u32(&mut body, scalar_out);
    put_u64(&mut body, 0);
    put_u64(&mut body, 0);
    io.handle_mig(&simple_request(2865, conn, &body))
}

#[test]
fn accelerator_is_discovered_as_ioaccelerator_with_plugin_properties() {
    let mut io = Iokit::new();
    let service = match_service(
        &mut io,
        &[(
            "IOProviderClass",
            Value::String("IOAccelerator".to_string()),
        )],
    )
    .expect("IOAccelerator service");
    let entry_id = io.entry_for_port(service).expect("service entry");
    let entry = io.registry.entry(entry_id).expect("entry");
    assert_eq!(entry.name, "MacSandboxGPU");
    assert_eq!(entry.class, iogpu::ACCEL_CLASS);
    assert_eq!(
        entry.properties.get("MetalPluginName").and_then(Value::as_str),
        Some(iogpu::METAL_PLUGIN_NAME)
    );
    assert_eq!(
        entry
            .properties
            .get("MetalPluginClassName")
            .and_then(Value::as_str),
        Some(iogpu::METAL_PLUGIN_CLASS)
    );
    assert_eq!(
        entry
            .properties
            .get("IOUserClientClass")
            .and_then(Value::as_str),
        Some(iogpu::USER_CLIENT_CLASS)
    );
    assert!(io.registry.class_conforms(&entry.class, "IOAccelerator"));
    assert!(io.registry.class_conforms(&entry.class, "IOGPU"));
    assert!(io.registry.class_conforms("IOGPUDeviceUserClient", "IOUserClient"));

    // The device-tree node is also present under arm-io.
    let gpu_dt = io
        .registry
        .entry_from_path("IODeviceTree:/arm-io/gpu")
        .expect("gpu device-tree node");
    assert_eq!(
        io.registry
            .entry(gpu_dt)
            .unwrap()
            .properties
            .get("compatible"),
        Some(&Value::Data(b"macsandbox,gpu".to_vec()))
    );

    // A device client only opens with type 5 (or the generic 0 alias), and
    // rejects an unrelated connect type.
    let bad = open_device(&mut io, service, 4).expect_err("type 4 rejected");
    assert_eq!(bad, KIORETURN_BAD_ARGUMENT);
    let conn = open_device(&mut io, service, iogpu::DEVICE_USER_CLIENT_TYPE | (3 << 16))
        .expect("type 5 accepted");
    let class_reply = io.handle_mig(&simple_request(2800, conn, &[]));
    assert!(
        class_reply
            .windows(iogpu::USER_CLIENT_CLASS.len() + 1)
            .any(|window| window == b"IOGPUDeviceUserClient\0")
    );
}

#[test]
fn device_selectors_expose_shared_stamps_and_resources() {
    let mut io = Iokit::new();
    let service = match_service(
        &mut io,
        &[(
            "IOProviderClass",
            Value::String("IOAccelerator".to_string()),
        )],
    )
    .unwrap();
    let conn = open_device(&mut io, service, iogpu::DEVICE_USER_CLIENT_TYPE).unwrap();

    let reply = device_call(&mut io, conn, selector::GET_NAME, &[], &[], 64, 0);
    let (inband, _, _) = decode_method_reply(&reply);
    assert_eq!(&inband[..iogpu::ACCEL_NAME.len()], iogpu::ACCEL_NAME.as_bytes());
    assert_eq!(inband[iogpu::ACCEL_NAME.len()], 0);

    let reply = device_call(&mut io, conn, selector::GET_CONFIG, &[], &[], 0x40, 0);
    let (inband, _, _) = decode_method_reply(&reply);
    assert_eq!(inband.len(), iogpu::CONFIG_OUT_SIZE);

    let reply = device_call(
        &mut io,
        conn,
        selector::GET_DEVICE_INFO,
        &[],
        &[],
        0x20,
        0,
    );
    let (inband, _, _) = decode_method_reply(&reply);
    assert_eq!(inband.len(), iogpu::DEVICE_INFO_OUT_SIZE);

    // Event machine description references the fixed stamp-page mapping.
    let reply = device_call(
        &mut io,
        conn,
        selector::GET_EVENT_MACHINE,
        &[],
        &[],
        0x218,
        0,
    );
    let (inband, _, _) = decode_method_reply(&reply);
    assert_eq!(inband.len(), iogpu::EVENT_MACHINE_OUT_SIZE);
    let stamp_base = u64::from_le_bytes(inband[0..8].try_into().unwrap());
    assert_eq!(stamp_base, iogpu::MAPPING_BASE);
    assert_eq!(
        u32::from_le_bytes(inband[20..24].try_into().unwrap()),
        iogpu::NUM_STAMPS as u32
    );
    assert_eq!(
        u32::from_le_bytes(inband[24..28].try_into().unwrap()),
        0
    );
    assert_eq!(
        u32::from_le_bytes(inband[0x214..0x218].try_into().unwrap()),
        ((iogpu::NUM_STAMPS - 1) * iogpu::STAMP_BYTES) as u32
    );
    assert_eq!(io.iogpu_stamps_needing_backing(), Some(512));
    assert!(io.set_iogpu_stamps_backing(0x51, 0x10000));
    let mappings = io.take_iogpu_mappings();
    assert_eq!(mappings.len(), 1);
    assert_eq!(mappings[0].address, stamp_base);
    assert_eq!(mappings[0].object_id, 0x51);
    assert_eq!(mappings[0].size, 512);
    assert_eq!(mappings[0].backing_size, 0x10000);
    assert_eq!(mappings[0].permission, 1);
    assert!(io.take_iogpu_mappings().is_empty());

    // Command queue creation accepts the 0x408..=0x410 generic args.
    let bad = device_call(&mut io, conn, selector::NEW_COMMAND_QUEUE, &[], &[0; 0x10], 4, 0);
    assert_eq!(reply_retcode(&bad), KIORETURN_BAD_ARGUMENT);
    let reply = device_call(&mut io, conn, selector::NEW_COMMAND_QUEUE, &[], &[0; 0x410], 4, 0);
    let (inband, _, _) = decode_method_reply(&reply);
    assert_eq!(u32::from_le_bytes(inband.try_into().unwrap()), 1);

    // Resource creation returns resource id, aligned size and mapping address.
    let mut args = vec![0u8; 0x68];
    args[0x18..0x20].copy_from_slice(&0x12345u64.to_le_bytes());
    let reply = device_call(&mut io, conn, selector::NEW_RESOURCE, &[], &args, 0x50, 0);
    let (inband, _, _) = decode_method_reply(&reply);
    assert_eq!(inband.len(), iogpu::RESOURCE_RETURN_SIZE);
    let resource_id = i32::from_le_bytes(inband[28..32].try_into().unwrap());
    assert_eq!(resource_id, 1);
    assert_eq!(u64::from_le_bytes(inband[32..40].try_into().unwrap()), 0x14000);
    let mapped = u64::from_le_bytes(inband[8..16].try_into().unwrap());
    assert_ne!(mapped, stamp_base);
    assert_eq!(io.iogpu_resources_needing_backing(), vec![(1, 0x14000)]);
    assert!(io.set_iogpu_resource_backing(1, 0x52, 0x20000));
    let mappings = io.take_iogpu_mappings();
    assert_eq!(mappings.len(), 1);
    assert_eq!(mappings[0].address, mapped);
    assert_eq!(mappings[0].object_id, 0x52);
    assert_eq!(mappings[0].size, 0x14000);
    assert_eq!(mappings[0].backing_size, 0x20000);
    assert_eq!(mappings[0].permission, 3);

    // IOConnectMapMemory64-style mapping of the same resource emits another
    // shared mapping when its backing already exists.
    let mut map_body = Vec::new();
    put_u32(&mut map_body, resource_id as u32);
    put_u64(&mut map_body, 0);
    put_u64(&mut map_body, 0);
    put_u32(&mut map_body, 0);
    let reply = io.handle_mig(&simple_request(2863, conn, &map_body));
    assert_eq!(reply_retcode(&reply), KIORETURN_SUCCESS);
    let map_addr = u64::from_le_bytes(reply[36..44].try_into().unwrap());
    let map_size = u64::from_le_bytes(reply[44..52].try_into().unwrap());
    assert_eq!(map_size, 0x14000);
    assert_ne!(map_addr, mapped);
    let mappings = io.take_iogpu_mappings();
    assert_eq!(mappings.len(), 1);
    assert_eq!(mappings[0].address, map_addr);
    assert_eq!(mappings[0].object_id, 0x52);
    assert_eq!(mappings[0].offset, 0);

    // Submission is a bounded stub ledger; completion advances the fence stamp.
    let reply = device_call(
        &mut io,
        conn,
        selector::SUBMIT_COMMAND_BUFFERS,
        &[1],
        b"opaque command buffer",
        0,
        1,
    );
    let (_, scalars, _) = decode_method_reply(&reply);
    assert_eq!(scalars, vec![0]);
    assert_eq!(io.iogpu().queues()[&1].submitted, 1);
    assert_eq!(io.iogpu().stamp_value(0), Some(0));
    let update = io.signal_iogpu_stamp(0).expect("stamp");
    assert_eq!(update.value, iogpu::STAMP_STEP);
    assert_eq!(io.iogpu().stamp_value(0), Some(iogpu::STAMP_STEP));
    assert_eq!(io.iogpu().stamps().signaled, 1);

    let done = io.complete_iogpu_next_submission().expect("submission");
    assert_eq!(done.queue_id, 1);
    assert_eq!(done.fence_stamp_value, Some(2 * iogpu::STAMP_STEP));
    assert_eq!(io.iogpu().queues()[&1].completed, 1);
}

#[test]
fn device_abi_selectors_cover_shmem_notifications_events_and_trap() {
    let mut io = Iokit::new();
    let service = match_service(
        &mut io,
        &[(
            "IOProviderClass",
            Value::String("IOAccelerator".to_string()),
        )],
    )
    .unwrap();
    let conn = open_device(&mut io, service, iogpu::DEVICE_USER_CLIENT_TYPE).unwrap();

    let reply = device_call(&mut io, conn, selector::GET_CONFIG, &[], &[], 0x40, 0);
    let (config, _, _) = decode_method_reply(&reply);
    assert_eq!(
        u64::from_le_bytes(config[0x20..0x28].try_into().unwrap()),
        iogpu::DEVICE_SHARED_MEMORY_SIZE
    );
    assert_eq!(
        u64::from_le_bytes(config[0x28..0x30].try_into().unwrap()),
        iogpu::MAX_RESOURCE_BYTES
    );
    assert_eq!(config[1] & 0x2c, 0);

    let reply = device_call(&mut io, conn, selector::GET_DEVICE_INFO, &[], &[], 0x20, 0);
    let (info, _, _) = decode_method_reply(&reply);
    assert_eq!(info.len(), iogpu::DEVICE_INFO_OUT_SIZE);
    assert_ne!(u64::from_le_bytes(info[0..8].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(info[16..24].try_into().unwrap()), 0);

    let reply = device_call(
        &mut io,
        conn,
        selector::GET_NEXT_GLOBAL_TRACE_ID,
        &[],
        &[],
        0x10,
        0,
    );
    let (trace, _, _) = decode_method_reply(&reply);
    assert_ne!(u64::from_le_bytes(trace[0..8].try_into().unwrap()), 0);

    // Real command-queue creation returns a 16-byte (id, trace) record and
    // binds a notification queue through selector 28.
    let reply = device_call(
        &mut io,
        conn,
        selector::NEW_COMMAND_QUEUE,
        &[],
        &[0u8; 0x408],
        0x10,
        0,
    );
    let (queue, _, _) = decode_method_reply(&reply);
    assert_eq!(queue.len(), 0x10);
    let queue_id = u64::from_le_bytes(queue[0..8].try_into().unwrap());
    assert_eq!(queue_id, 1);
    assert_ne!(u64::from_le_bytes(queue[8..16].try_into().unwrap()), 0);

    let reply = device_call(
        &mut io,
        conn,
        selector::CREATE_NOTIFICATION_QUEUE,
        &[0x100, 0x28],
        &[],
        0x10,
        0,
    );
    let (notification, _, _) = decode_method_reply(&reply);
    let notification_id = u32::from_le_bytes(notification[8..12].try_into().unwrap());
    assert_ne!(notification_id, 0);
    let reply = device_call(
        &mut io,
        conn,
        selector::SET_COMMAND_QUEUE_NOTIFICATION_QUEUE,
        &[queue_id, u64::from(notification_id)],
        &[],
        0,
        0,
    );
    assert_eq!(reply_retcode(&reply), KIORETURN_SUCCESS);
    assert_eq!(
        io.iogpu().queues()[&1].notification_id,
        Some(notification_id)
    );

    // Real submit ABI: (queue id, flags, count, per-buffer args size).
    let reply = device_call(
        &mut io,
        conn,
        selector::SUBMIT_COMMAND_BUFFERS,
        &[1, 0, 1, 0x20],
        &[0u8; 0x20],
        0,
        1,
    );
    let (_, scalars, _) = decode_method_reply(&reply);
    assert_eq!(scalars, vec![0]);
    assert_eq!(io.iogpu().queues()[&1].submitted, 1);
    assert_eq!(io.iogpu().queues()[&1].pending[0].input_bytes, 0x20);
    // Fast trap index 0 records a single up-to-64-byte submission.
    assert_eq!(io.handle_user_client_trap(conn, 0, 1, 0x40).unwrap(), 0);
    assert_eq!(io.iogpu().queues()[&1].submitted, 2);
    assert_eq!(io.iogpu().queues()[&1].pending[1].input_bytes, 0x40);
    let reply = device_call(
        &mut io,
        conn,
        selector::SET_COMMAND_QUEUE_PRIORITY_BACKGROUND,
        &[1],
        &[7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
        0,
        0,
    );
    assert_eq!(reply_retcode(&reply), KIORETURN_SUCCESS);
    let reply = device_call(
        &mut io,
        conn,
        selector::SET_COMMAND_QUEUE_QOS,
        &[1],
        &[2, 0, 0, 0],
        0,
        0,
    );
    assert_eq!(reply_retcode(&reply), KIORETURN_SUCCESS);

    // Device shared-memory pool allocations become resources needing backing
    // so the existing kernel/broker mapping path maps them at the returned VA.
    let reply = device_call(
        &mut io,
        conn,
        selector::CREATE_DEVICE_SHMEM,
        &[0x3000, 1],
        &[],
        0x10,
        0,
    );
    let (shmem, _, _) = decode_method_reply(&reply);
    assert_eq!(shmem.len(), iogpu::DEVICE_SHMEM_OUT_SIZE);
    let shmem_addr = u64::from_le_bytes(shmem[0..8].try_into().unwrap());
    let shmem_id = u32::from_le_bytes(shmem[8..12].try_into().unwrap());
    let shmem_size = u32::from_le_bytes(shmem[12..16].try_into().unwrap());
    assert_ne!(shmem_addr, 0);
    // The notification queue created above also owns a backing resource.
    assert_eq!(shmem_id, 2);
    assert_eq!(shmem_size, 0x4000);
    assert!(io
        .iogpu_resources_needing_backing()
        .contains(&(shmem_id, 0x4000)));
    assert!(io.set_iogpu_resource_backing(shmem_id, 0x60, 0x10000));
    let mappings = io.take_iogpu_mappings();
    assert_eq!(mappings.len(), 1);
    assert_eq!(mappings[0].address, shmem_addr);
    assert_eq!(mappings[0].permission, iogpu::RESOURCE_PERMISSION);
    let reply = device_call(
        &mut io,
        conn,
        selector::DESTROY_DEVICE_SHMEM,
        &[u64::from(shmem_id)],
        &[],
        0,
        0,
    );
    assert_eq!(reply_retcode(&reply), KIORETURN_SUCCESS);

    // Fences, MTLEvents and late-eval events are tracked per connection id.
    let reply = device_call(&mut io, conn, selector::CREATE_FENCE, &[], &[], 4, 0);
    let (fence, _, _) = decode_method_reply(&reply);
    assert_eq!(fence, 1u32.to_le_bytes());
    let reply = device_call(&mut io, conn, selector::DESTROY_FENCE, &[1], &[], 0, 0);
    assert_eq!(reply_retcode(&reply), KIORETURN_SUCCESS);
    let reply = device_call(&mut io, conn, selector::CREATE_EVENT, &[3], &[], 0x18, 0);
    let (event, _, _) = decode_method_reply(&reply);
    assert_eq!(event.len(), iogpu::EVENT_OUT_SIZE);
    assert_ne!(u32::from_le_bytes(event[0..4].try_into().unwrap()), 0);
    let reply = device_call(&mut io, conn, selector::DESTROY_EVENT, &[1], &[], 0, 0);
    assert_eq!(reply_retcode(&reply), KIORETURN_SUCCESS);

    let reply = device_call(
        &mut io,
        conn,
        selector::CREATE_LATE_EVAL_EVENT,
        &[],
        &[],
        0,
        2,
    );
    let (_, late, _) = decode_method_reply(&reply);
    assert_eq!(late.len(), 2);
    let late_id = late[0];
    assert_ne!(late_id, 0);
    let reply = device_call(
        &mut io,
        conn,
        selector::SET_LATE_EVAL_EVENT_VALUE,
        &[late_id, 99],
        &[],
        0,
        0,
    );
    assert_eq!(reply_retcode(&reply), KIORETURN_SUCCESS);
    let reply = device_call(
        &mut io,
        conn,
        selector::GET_LATE_EVAL_EVENT_VALUE,
        &[late_id],
        &[],
        0,
        2,
    );
    let (_, value, _) = decode_method_reply(&reply);
    assert_eq!(value[0], 99);
    let reply = device_call(
        &mut io,
        conn,
        selector::DESTROY_LATE_EVAL_EVENT,
        &[late_id],
        &[],
        0,
        0,
    );
    assert_eq!(reply_retcode(&reply), KIORETURN_SUCCESS);
}
