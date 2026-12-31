// SPDX-License-Identifier: MIT
//!
//! End-to-end broker-backed display sidecar test: create a synthetic
//! IOSurface through the broker-hosted `IOSurfaceRoot` user client, write live
//! pixels into its broker-allocated shared backing, map/present it through the
//! host sidecar (including cursor, panel power, display-pipe completions and
//! opt-in PPM/PNG capture), and verify the composed frames.

#![cfg(windows)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use macsandbox_iokit::iomfb::{self, selector};
use macsandbox_iokit::mig::iosurface;
use macsandbox_iokit::plist::{self, Value};
use macsandbox_kernel::mach_bridge::{IokitMigRequest, MachBridge};
use macsandbox_kernel::sharedmem::MappedSection;
use macsandbox_runtime::display_sidecar::{CaptureFormat, CursorImage, Mode};
use macsandbox_runtime::{DisplaySidecar, FrameOutput, MachBridgeClient, MachBroker};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "macsandbox-sidecar-it-{name}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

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

fn header(bits: u32, size: u32, remote: u32, local: u32, id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    put_u32(&mut out, bits);
    put_u32(&mut out, size);
    put_u32(&mut out, remote);
    put_u32(&mut out, local);
    put_u32(&mut out, 0);
    put_u32(&mut out, id);
    out
}

const NDR_RECORD: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];

fn simple_request(id: u32, remote: u32, local: u32, body: &[u8]) -> Vec<u8> {
    let size = 32 + body.len();
    let mut out = header(0x1513, size as u32, remote, local, id);
    out.extend_from_slice(&NDR_RECORD);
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

fn complex_request(id: u32, remote: u32, local: u32, descs: &[Vec<u8>], body: &[u8]) -> Vec<u8> {
    let desc_len: usize = descs.iter().map(Vec::len).sum();
    let size = 28 + desc_len + 8 + body.len();
    let mut out = header(0x8000_1513, size as u32, remote, local, id);
    put_u32(&mut out, descs.len() as u32);
    for desc in descs {
        out.extend_from_slice(desc);
    }
    out.extend_from_slice(&NDR_RECORD);
    out.extend_from_slice(body);
    out
}

fn iokit(client: &mut MachBridgeClient, request: Vec<u8>) -> Vec<u8> {
    let reply = client
        .iokit_call(IokitMigRequest {
            request,
            port_bindings: Vec::new(),
            ool_inputs: Vec::new(),
        })
        .expect("broker IOKit reply");
    assert!(!reply.reply.is_empty(), "empty IOKit MIG reply");
    reply.reply
}

fn reply_id(reply: &[u8]) -> u32 {
    u32::from_le_bytes(reply[20..24].try_into().unwrap())
}

fn reply_port(reply: &[u8]) -> u32 {
    assert_ne!(
        u32::from_le_bytes(reply[0..4].try_into().unwrap()) & 0x8000_0000,
        0
    );
    assert_eq!(u32::from_le_bytes(reply[24..28].try_into().unwrap()), 1);
    u32::from_le_bytes(reply[28..32].try_into().unwrap())
}

fn reply_retcode(reply: &[u8]) -> u32 {
    assert_eq!(
        u32::from_le_bytes(reply[0..4].try_into().unwrap()) & 0x8000_0000,
        0
    );
    u32::from_le_bytes(reply[32..36].try_into().unwrap())
}

fn matching_dict(provider_class: &str) -> Vec<u8> {
    let mut dict = BTreeMap::new();
    dict.insert(
        "IOProviderClass".to_string(),
        Value::String(provider_class.to_string()),
    );
    plist::to_binary(&Value::Dictionary(dict))
}

fn match_service(client: &mut MachBridgeClient, provider_class: &str) -> u32 {
    let dict = matching_dict(provider_class);
    let mut body = Vec::new();
    put_u32(&mut body, dict.len() as u32);
    push_padded(&mut body, &dict);
    let reply = iokit(client, simple_request(2880, 0x101, 0, &body));
    assert_eq!(reply_id(&reply), 2980);
    reply_port(&reply)
}

fn open_service(client: &mut MachBridgeClient, service: u32) -> u32 {
    let descs = vec![port_desc(0x0203, 19), ool_desc(0, 0)];
    let mut body = Vec::new();
    put_u32(&mut body, 0);
    body.extend_from_slice(&[0u8; 8]);
    put_u32(&mut body, 0);
    let reply = iokit(client, complex_request(2862, service, 0, &descs, &body));
    assert_eq!(reply_id(&reply), 2962);
    reply_port(&reply)
}

#[allow(clippy::too_many_arguments)]
fn connect_call(
    client: &mut MachBridgeClient,
    conn: u32,
    id: u32,
    selector: u32,
    scalars: &[u64],
    inband: &[u8],
    inband_cap: u32,
    scalar_cap: u32,
) -> Vec<u8> {
    let mut body = Vec::new();
    put_u32(&mut body, selector);
    put_u32(&mut body, scalars.len() as u32);
    for scalar in scalars {
        put_u64(&mut body, *scalar);
    }
    put_u32(&mut body, inband.len() as u32);
    push_padded(&mut body, inband);
    put_u64(&mut body, 0);
    put_u64(&mut body, 0);
    put_u32(&mut body, inband_cap);
    put_u32(&mut body, scalar_cap);
    put_u64(&mut body, 0);
    put_u64(&mut body, 0);
    iokit(client, simple_request(id, conn, 0, &body))
}

fn decode_method_reply(reply: &[u8]) -> (Vec<u8>, Vec<u64>) {
    assert_eq!(reply_retcode(reply), 0);
    assert!(matches!(reply_id(reply), 2965 | 2966));
    let ret = &reply[36..];
    let inband_len = u32::from_le_bytes(ret[0..4].try_into().unwrap()) as usize;
    let inband = ret[4..4 + inband_len].to_vec();
    let mut pos = 4 + ((inband_len + 3) & !3);
    let scalar_len = u32::from_le_bytes(ret[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let mut scalars = Vec::with_capacity(scalar_len);
    for _ in 0..scalar_len {
        scalars.push(u64::from_le_bytes(ret[pos..pos + 8].try_into().unwrap()));
        pos += 8;
    }
    (inband, scalars)
}

fn create_surface(client: &mut MachBridgeClient, width: u32, height: u32) -> u64 {
    let service = match_service(client, "IOSurfaceRoot");
    let conn = open_service(client, service);
    let reply = connect_call(
        client,
        conn,
        2865,
        iosurface::CREATE,
        &[
            u64::from(width),
            u64::from(height),
            u64::from(width * 4),
            u64::from(iosurface::DEFAULT_PIXEL_FORMAT),
            4,
            0,
        ],
        &[],
        0,
        4,
    );
    let (_, scalars) = decode_method_reply(&reply);
    scalars[0]
}

fn display_mode(width: u32, height: u32) -> Mode {
    Mode {
        width,
        height,
        refresh_mhz: 60_000,
        scale_120ths: 120,
    }
}

#[test]
fn broker_shared_surface_presents_through_sidecar_with_cursor_power_and_capture() {
    let temp = TempDir::new("broker");
    let capture_dir = temp.path.join("capture");
    let output = FrameOutput::new(&capture_dir, CaptureFormat::Ppm).with_kept_frames(2);
    let broker = MachBroker::start_with_display_capture(None, Some(output)).expect("start broker");
    let mut client =
        MachBridgeClient::connect(&broker.endpoint(), 61, 7001).expect("connect worker");

    // Guest-style IOSurfaceRoot create through the shared broker IOKit.
    let surface_id = create_surface(&mut client, 4, 3);
    assert_eq!(surface_id, 1);

    // The broker allocated a real shared backing section before replying.
    let meta = broker.iokit_surface(surface_id).expect("surface metadata");
    assert_eq!((meta.width, meta.height), (4, 3));
    assert_eq!(meta.bytes_per_row, 16);
    assert_eq!(meta.pixel_format, iosurface::DEFAULT_PIXEL_FORMAT);
    assert_ne!(meta.shm_id, 0);
    assert!(meta.shm_size > 0);

    // Simulate the guest writing live BGRA pixels into the broker-shared section.
    let mut pixels = MappedSection::open_read_write(meta.shm_id, meta.shm_size as usize)
        .expect("map shared backing");
    let slice = pixels.as_slice_mut();
    // Row 0: pixel (0,0) BGRA [10,20,30,255], pixel (1,0) [40,50,60,255].
    slice[0..4].copy_from_slice(&[10, 20, 30, 255]);
    slice[4..8].copy_from_slice(&[40, 50, 60, 255]);
    for index in 2..12 {
        let off = index * 4;
        // 4 pixels per row, bytes_per_row == 16 (tight).
        let value = [index as u8, index as u8 + 1, index as u8 + 2, 255];
        slice[off..off + 4].copy_from_slice(&value);
    }

    let mode = display_mode(4, 3);
    broker.display_set_mode(mode).expect("set mode");
    assert_eq!(broker.display_mode().expect("mode"), mode);
    assert_eq!(broker.display_sync_surfaces(), 1);
    assert!(broker.display_panel_on().expect("panel"));

    // Install a 2x1 cursor where pixel 0 is opaque red and pixel 1 transparent.
    broker
        .display_set_cursor_image(Some(CursorImage {
            width: 2,
            height: 1,
            hot_spot: (0, 0),
            rgba: vec![255, 0, 0, 255, 255, 255, 255, 0],
        }))
        .expect("cursor image");
    broker.display_move_cursor(0, 0, true).expect("cursor move");
    assert!(broker.display_cursor().expect("cursor state").is_some());

    // First display-pipe transaction presents the broker-shared surface.
    let first = broker.display_begin_transaction().expect("begin");
    assert_eq!(first, 1);
    broker
        .display_submit_transaction(first, Some(surface_id), 0xCAFE)
        .expect("submit");
    let first_refresh = broker.display_refresh(None).expect("refresh");
    assert_eq!(first_refresh.completions.len(), 1);
    let completion = first_refresh.completions[0];
    assert_eq!(completion.transaction, first);
    assert_eq!(completion.surface, Some(surface_id));
    assert_eq!(completion.shown_surface, Some(surface_id));
    assert_eq!(completion.cookie, 0xCAFE);
    assert_eq!(completion.refresh, 1);
    let presented = &first_refresh.presented;
    assert_eq!(presented.sequence, 1);
    // Cursor overlay covers (0,0) with opaque red; (1,0) is the surface pixel.
    assert_eq!(presented.frame.pixel(0, 0), Some([0, 0, 255, 255]));
    assert_eq!(presented.frame.pixel(1, 0), Some([40, 50, 60, 255]));
    assert_eq!(
        presented.files,
        vec![
            capture_dir.join("latest.ppm"),
            capture_dir.join("frame-000001.ppm"),
        ]
    );
    let ppm = fs::read(capture_dir.join("latest.ppm")).expect("latest ppm");
    assert_eq!(&ppm[..11], b"P6\n4 3\n255\n");
    // PPM RGB: cursor red at pixel 0, surface RGB (60,50,40) at pixel 1.
    assert_eq!(&ppm[11..14], &[255, 0, 0]);
    assert_eq!(&ppm[14..17], &[60, 50, 40]);

    // A keep-current-surface transaction completes with the same shown surface.
    let second = broker.display_begin_transaction().expect("begin second");
    assert_eq!(second, 2);
    broker
        .display_submit_transaction(second, None, 0xBB)
        .expect("submit keep");
    let second_refresh = broker.display_refresh(None).expect("refresh second");
    assert_eq!(second_refresh.completions.len(), 1);
    assert_eq!(second_refresh.completions[0].surface, None);
    assert_eq!(
        second_refresh.completions[0].shown_surface,
        Some(surface_id)
    );
    assert_eq!(second_refresh.completions[0].cookie, 0xBB);
    assert_eq!(second_refresh.completions[0].refresh, 2);
    assert_eq!(second_refresh.presented.sequence, 2);
    assert_eq!(
        second_refresh.presented.frame.pixel(1, 0),
        Some([40, 50, 60, 255])
    );

    // Panel power off blanks the composed frame and capture output, then on
    // restores the live shared pixels.
    broker.display_set_panel_power(false).expect("panel off");
    assert!(!broker.display_panel_on().expect("panel state"));
    let off = broker.display_refresh(None).expect("refresh off");
    assert_eq!(off.presented.sequence, 3);
    assert_eq!(off.presented.frame.pixel(1, 0), Some([0, 0, 0, 255]));
    let off_ppm = fs::read(capture_dir.join("latest.ppm")).expect("off ppm");
    assert_eq!(&off_ppm[11..14], &[0, 0, 0]);
    assert_eq!(
        off.presented.files,
        vec![
            capture_dir.join("latest.ppm"),
            capture_dir.join("frame-000003.ppm"),
        ]
    );
    assert!(!capture_dir.join("frame-000001.ppm").exists());
    assert!(capture_dir.join("frame-000002.ppm").exists());
    assert!(capture_dir.join("frame-000003.ppm").exists());

    broker.display_set_panel_power(true).expect("panel on");
    let on = broker.display_refresh(None).expect("refresh on");
    assert_eq!(on.presented.sequence, 4);
    assert_eq!(on.presented.frame.pixel(1, 0), Some([40, 50, 60, 255]));
    // A fifth refresh bounds the in-memory ring to its default capacity (4).
    let fifth = broker.display_refresh(None).expect("refresh 5");
    assert_eq!(fifth.presented.sequence, 5);
    let ring = broker.display_frame_ring().expect("ring");
    assert_eq!(ring.len(), 4);
    assert_eq!(
        ring.iter().map(|frame| frame.sequence).collect::<Vec<_>>(),
        vec![2, 3, 4, 5]
    );
    assert_eq!(ring.latest().expect("latest").sequence, 5);
    assert_eq!(broker.display_frame_sequence().expect("seq"), 5);

    // A standalone sidecar can also query the live broker metadata through
    // SurfaceSource and capture PNG output.
    let png_dir = temp.path.join("png");
    let mut standalone =
        DisplaySidecar::new(mode).with_output(FrameOutput::new(&png_dir, CaptureFormat::Png));
    assert_eq!(standalone.sync_surfaces(&broker), 1);
    assert_eq!(
        standalone.surface(surface_id).expect("synced meta").shm_id,
        meta.shm_id
    );
    let txn = standalone.begin_transaction();
    standalone
        .submit_transaction(txn, Some(surface_id), 7)
        .expect("submit standalone");
    let out = standalone.refresh(None).expect("standalone refresh");
    assert_eq!(out.completions.len(), 1);
    assert_eq!(out.presented.frame.pixel(1, 0), Some([40, 50, 60, 255]));
    let png = fs::read(png_dir.join("latest.png")).expect("latest png");
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
    assert_eq!(&png[12..16], b"IHDR");
}
#[test]
fn broker_iomobile_framebuffer_swap_presents_and_captures_through_sidecar() {
    let temp = TempDir::new("iomfb");
    let capture_dir = temp.path.join("capture");
    let broker = MachBroker::start_with_display_capture(
        None,
        Some(FrameOutput::new(&capture_dir, CaptureFormat::Ppm)),
    )
    .expect("start broker");
    let mut client =
        MachBridgeClient::connect(&broker.endpoint(), 62, 7002).expect("connect worker");

    let surface_id = create_surface(&mut client, 4, 3);
    let meta = broker.iokit_surface(surface_id).expect("surface metadata");
    let mut pixels = MappedSection::open_read_write(meta.shm_id, meta.shm_size as usize)
        .expect("map shared backing");
    for pixel in 0..12u32 {
        let off = pixel as usize * 4;
        pixels.as_slice_mut()[off..off + 4].copy_from_slice(&[10, 20, 30, 255]);
    }

    let service = match_service(&mut client, "IOMobileFramebuffer");
    let conn = open_service(&mut client, service);
    let reply = connect_call(
        &mut client,
        conn,
        2865,
        selector::GET_DISPLAY_SIZE,
        &[],
        &[],
        0,
        2,
    );
    let (_, scalars) = decode_method_reply(&reply);
    assert_eq!(scalars, vec![1280, 720]);

    let reply = connect_call(
        &mut client,
        conn,
        2865,
        selector::SWAP_BEGIN,
        &[],
        &[],
        0,
        4,
    );
    let (_, scalars) = decode_method_reply(&reply);
    let token = scalars[0] as u32;
    assert_ne!(token, 0);

    let mut record = vec![0u8; iomfb::SWAP_RECORD_SIZE];
    record[iomfb::swap_record::ID..iomfb::swap_record::ID + 4]
        .copy_from_slice(&token.to_le_bytes());
    record[iomfb::swap_record::LAYER_SURFACES..iomfb::swap_record::LAYER_SURFACES + 4]
        .copy_from_slice(&(surface_id as u32).to_le_bytes());
    record[iomfb::swap_record::LAYERS_SET..iomfb::swap_record::LAYERS_SET + 4]
        .copy_from_slice(&1u32.to_le_bytes());
    let reply = connect_call(
        &mut client,
        conn,
        2865,
        selector::SWAP_END,
        &[],
        &record,
        0,
        0,
    );
    let _ = decode_method_reply(&reply);

    // SwapEnd itself refreshes/presents so capture happens without SwapWait.
    assert_eq!(broker.display_frame_sequence().expect("sequence"), 1);
    let ppm = fs::read(capture_dir.join("latest.ppm")).expect("latest ppm");
    assert_eq!(&ppm[..16], b"P6\n1280 720\n255\n");
    assert_eq!(&ppm[16..19], &[30, 20, 10]);

    // A later SwapWait for the already-completed token does not double-capture.
    let reply = connect_call(
        &mut client,
        conn,
        2865,
        selector::SWAP_WAIT,
        &[u64::from(token)],
        &[],
        0,
        0,
    );
    let _ = decode_method_reply(&reply);
    assert_eq!(broker.display_frame_sequence().expect("sequence"), 1);
}
