//! IOKit Mach MIG subsystem (ids 2800-2890), user-client dispatch and the
//! pure `handle_mig` entry point.
//!
//! # Wire format
//!
//! Requests and replies are in-line MIG messages: a 24-byte `mach_msg_header_t`
//! followed, for routines with arguments, by an 8-byte `NDR_record_t`. Complex
//! messages (those carrying port or out-of-line descriptors) put a 4-byte
//! descriptor count after the header, then the descriptors, then the NDR
//! record if the routine has in-line user data. MIG on LP64 packs generated
//! request/reply structs with 4-byte alignment (`#pragma pack(4)`), and
//! variable-length in-line arrays/c_strings are sent compactly with their
//! count fields, padded to 4 bytes. Reply message ids are request id + 100.
//!
//! Replies without descriptors use `simple_ok`/`simple_error` (header + NDR +
//! RetCode + optional UData). Replies with descriptors are complex on success
//! and omit `RetCode`; errors are always the 36-byte simple reply carrying a
//! `kern_return_t`/`IOReturn` in `RetCode`.
//!
//! Out-of-line reply blobs (`io_buf_ptr_t`) are stored in this object's
//! pending table keyed by a pseudo address placed in the reply's
//! `mach_msg_ool_descriptor_t`; call [`Iokit::take_ool_blobs`] after
//! `handle_mig` to materialise them.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use crate::events::{
    KIO_ASYNC_COMPLETION_NOTIFICATION_TYPE, KIO_MESSAGE_SERVICE_IS_TERMINATED,
    KIO_MESSAGE_SERVICE_PROPERTY_CHANGE, KIOSERVICE_MATCHED_NOTIFICATION_TYPE,
    KIOSERVICE_PUBLISH_NOTIFICATION_TYPE, KIOSERVICE_TERMINATED_NOTIFICATION_TYPE,
    NOTIFICATION_REFERENCE_WORDS, PERIODIC_NOTIFICATION_INTERVAL_NS, PendingNotification,
    PowerEvent, build_async_completion_notification_message, build_interest_notification_message,
    build_matching_notification_message,
};
use crate::iogpu::{self, IoGpuCall, IoGpuMapping, IoGpuState};
use crate::iomfb::{self, FramebufferEvent, FramebufferState};
use crate::plist::{self, Dictionary, Value};
use crate::profile::PlatformIdentity;
use crate::registry::{IODEVICETREE_PLANE, IOSERVICE_PLANE, Registry, UserClientKind};

pub const IOKIT_MIG_FIRST: u32 = 2800;
pub const IOKIT_MIG_LAST: u32 = 2890;
pub const IOKIT_SERVER_VERSION: u64 = 20_240_401;
/// First synthetic IOKit object port name (`io_object_t` / `io_connect_t`).
pub const IOKIT_PORT_BASE: u32 = 0x4100_0000;

/// MIG reply id offset.
pub const MIG_REPLY_OFFSET: u32 = 100;
/// MIG error for an unknown message id.
pub const MIG_BAD_ID: i32 = -303;

/// `NDR_record_t` for little-endian in-line data.
pub const NDR_RECORD: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];

pub const MACH_MSGH_BITS_COMPLEX: u32 = 0x8000_0000;
const REPLY_BITS_SIMPLE: u32 = 0x12; // MACH_MSG_TYPE_MOVE_SEND_ONCE
const REPLY_BITS_COMPLEX: u32 = MACH_MSGH_BITS_COMPLEX | REPLY_BITS_SIMPLE;

const MACH_MSG_PORT_DESCRIPTOR: u8 = 0;
const MACH_MSG_OOL_DESCRIPTOR: u8 = 1;
const MACH_MSG_TYPE_MOVE_SEND: u8 = 17;

/// Opt-in synthetic IOKit tracing (`MACSANDBOX_TRACE_SYNTHETIC` or
/// `MACSANDBOX_TRACE_IOKIT`), capped at `MACSANDBOX_TRACE_MAX` lines.
fn iokit_trace_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var_os("MACSANDBOX_TRACE_SYNTHETIC").is_some()
            || std::env::var_os("MACSANDBOX_TRACE_IOKIT").is_some()
    })
}

fn iokit_trace(args: std::fmt::Arguments<'_>) {
    if !iokit_trace_enabled() {
        return;
    }
    static LINES: AtomicU64 = AtomicU64::new(0);
    let count = LINES.fetch_add(1, Ordering::Relaxed) + 1;
    if let Some(max) = std::env::var("MACSANDBOX_TRACE_MAX")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        && max > 0
        && count > max
    {
        return;
    }
    eprintln!("[iokit] {args}");
}

// Darwin IOReturn values (sys_iokit | sub_iokit_common | code).
pub const KIORETURN_SUCCESS: u32 = 0;
pub const KIORETURN_ERROR: u32 = 0xe000_02bc;
pub const KIORETURN_NO_MEMORY: u32 = 0xe000_02bd;
pub const KIORETURN_NO_RESOURCES: u32 = 0xe000_02be;
pub const KIORETURN_IPC_ERROR: u32 = 0xe000_02bf;
pub const KIORETURN_NO_DEVICE: u32 = 0xe000_02c0;
pub const KIORETURN_NOT_PRIVILEGED: u32 = 0xe000_02c1;
pub const KIORETURN_BAD_ARGUMENT: u32 = 0xe000_02c2;
pub const KIORETURN_UNSUPPORTED: u32 = 0xe000_02c7;
pub const KIORETURN_VM_ERROR: u32 = 0xe000_02c8;
pub const KIORETURN_BUSY: u32 = 0xe000_02d5;
pub const KIORETURN_TIMEOUT: u32 = 0xe000_02d6;
pub const KIORETURN_NOT_READY: u32 = 0xe000_02d8;
pub const KIORETURN_MESSAGE_TOO_LARGE: u32 = 0xe000_02e1;
pub const KIORETURN_NOT_PERMITTED: u32 = 0xe000_02e2;
pub const KIORETURN_ABORTED: u32 = 0xe000_02eb;
pub const KIORETURN_NOT_FOUND: u32 = 0xe000_02f0;

const KERN_FAILURE: u32 = 5;

/// IOKit notification type names.
pub const NOTIFICATION_MATCHED: &str = "IOServiceMatched";
pub const NOTIFICATION_FIRST_MATCH: &str = "IOServiceFirstMatch";
pub const NOTIFICATION_TERMINATED: &str = "IOServiceTerminate";
pub const NOTIFICATION_GENERAL: &str = "IOGeneralInterest";
pub const NOTIFICATION_BUSY: &str = "IOBusyInterest";

/// IOSurface user-client methods (selector values).
///
/// Supported synthetic surface state: `CREATE`, `LOOKUP`, `LOCK`, `UNLOCK`,
/// `SET_VALUE`, `GET_VALUE`, `INCREMENT_USE_COUNT`, `DECREMENT_USE_COUNT`,
/// `GET_INFO`, plus the synthetic extension `GET_MEMORY_ENTRY` (returns a
/// Mach memory-entry port descriptor backed by the surface's shared host
/// section; not a stock macOS selector).
///
/// Unsupported IOSurfaceRootUserClient methods (compressed surfaces, plane
/// helpers, purgeable/volatile controls, lookup-by-name, bulk property
/// dictionary setters) return `kIOReturnUnsupported`. Surface geometry is
/// fixed at creation; `SET_VALUE`/`GET_VALUE` maintain arbitrary per-surface
/// value bytes and are shared across workers through the broker-hosted IOKit
/// instance.
pub mod iosurface {
    pub const CREATE: u32 = 0;
    pub const LOOKUP: u32 = 1;
    pub const LOCK: u32 = 2;
    pub const UNLOCK: u32 = 3;
    pub const SET_VALUE: u32 = 4;
    pub const GET_VALUE: u32 = 5;
    pub const INCREMENT_USE_COUNT: u32 = 6;
    pub const DECREMENT_USE_COUNT: u32 = 7;
    pub const GET_INFO: u32 = 8;
    /// Synthetic extension: allocate/reuse the surface's shared-memory
    /// backing and return a Mach memory-entry port for it. Input scalar 0 is
    /// the surface id; optional scalar 1 is the VM protection mask (default
    /// `READ | WRITE`).
    pub const GET_MEMORY_ENTRY: u32 = 9;
    /// Alias documenting the same operation as creating a surface Mach port.
    pub const CREATE_MACH_PORT: u32 = GET_MEMORY_ENTRY;
    /// Framework/kext compatibility handshake (`_iosConnectInitialize`).
    pub const GET_INFO_HEADER: u32 = 13;
    /// Lookup serialized client state by surface id.
    pub const LOOKUP_CLIENT: u32 = 34;

    /// Pixel format used when the caller does not supply one ('BGRA').
    pub const DEFAULT_PIXEL_FORMAT: u32 = 0x4247_5241;
    /// Size of the little-endian surface info blob returned by `GET_INFO`.
    pub const INFO_SIZE: usize = 48;
    /// Page alignment used when sizing the surface backing object.
    pub const BACKING_ALIGN: u64 = 0x4000;
    /// Size of the compatibility handshake reply.
    pub const INFO_HEADER_SIZE: usize = 40;
    /// Size of the serialized client-state lookup reply.
    pub const CLIENT_STATE_SIZE: usize = 0xc68;
    /// Local-table sentinel in the lookup reply.
    pub const CLIENT_STATE_LOCAL_SENTINEL: u64 = u64::MAX;
    /// Surface id offset within the serialized client state.
    pub const CLIENT_STATE_ID_OFFSET: usize = 0x18;
    /// Lookup serialized client state from a surface Mach port.
    pub const LOOKUP_FROM_MACH_PORT: u32 = 34;
    /// Create a surface Mach port (`scalar [surface_id, options] -> port`).
    pub const CREATE_MACH_PORT_SELECTOR: u32 = 35;
    /// Fixed guest VA arena for IOSurface pixel mappings (40 TiB).
    pub const SURFACE_MAPPING_BASE: u64 = 0x0000_2800_0000_0000;
    /// Stride between consecutive IOSurface pixel mappings (1 GiB).
    pub const SURFACE_MAPPING_STRIDE: u64 = 0x4000_0000;
    /// Fixed guest VA arena for IOSurface metadata pages (56 TiB).
    pub const SURFACE_METADATA_BASE: u64 = 0x0000_3800_0000_0000;
    /// Stride between consecutive IOSurface metadata pages (64 KiB).
    pub const SURFACE_METADATA_STRIDE: u64 = 0x1_0000;
    /// Guest page size used for surface mappings.
    pub const SURFACE_PAGE_SIZE: u64 = 0x4000;
    /// Host allocation granularity / metadata offset alignment.
    pub const SURFACE_ALLOC_GRANULARITY: u64 = 0x1_0000;
    /// Extra backing bytes reserved after the pixel data for the metadata page.
    pub const SURFACE_BACKING_PADDING: u64 = 0x1_0000;
    /// Metadata page seed offset.
    pub const METADATA_SEED_OFFSET: usize = 0x0c;
    /// Metadata page in-use count offset.
    pub const METADATA_IN_USE_OFFSET: usize = 0x18;
    /// Client-state layout offsets.
    pub const CLIENT_STATE_BASE_VA_OFFSET: usize = 0x00;
    pub const CLIENT_STATE_METADATA_VA_OFFSET: usize = 0x08;
    pub const CLIENT_STATE_ALLOC_SIZE_OFFSET: usize = 0x20;
    pub const CLIENT_STATE_WIDTH_OFFSET: usize = 0x28;
    pub const CLIENT_STATE_HEIGHT_OFFSET: usize = 0x30;
    pub const CLIENT_STATE_BPR_OFFSET: usize = 0x38;
    pub const CLIENT_STATE_PLANE0_OFFSET: usize = 0x40;
    pub const CLIENT_STATE_PIXEL_FORMAT_OFFSET: usize = 0x48;
    pub const CLIENT_STATE_PLANE_COUNT_OFFSET: usize = 0x58;
    pub const CLIENT_STATE_BPE_OFFSET: usize = 0x60;
    pub const CLIENT_STATE_ELEMENT_WIDTH_OFFSET: usize = 0x62;
    pub const CLIENT_STATE_ELEMENT_HEIGHT_OFFSET: usize = 0x63;
    pub const CLIENT_STATE_LOCK_OFFSET: usize = 0x68;
    pub const CLIENT_STATE_PROTECTION_OFFSET: usize = 0x80;
    pub const CLIENT_STATE_PLANE0_RECORD_OFFSET: usize = 0x88;
    pub const CLIENT_STATE_PLANE0_RECORD_SIZE: usize = 0x98;
    pub const CLIENT_STATE_PLANE_RECORD_WIDTH_OFFSET: usize = 0x00;
    pub const CLIENT_STATE_PLANE_RECORD_HEIGHT_OFFSET: usize = 0x08;
    pub const CLIENT_STATE_PLANE_RECORD_OFFSET_OFFSET: usize = 0x18;
    pub const CLIENT_STATE_PLANE_RECORD_BPR_OFFSET: usize = 0x20;
    pub const CLIENT_STATE_PLANE_RECORD_BPE_OFFSET: usize = 0x30;
    pub const CLIENT_STATE_PLANE_RECORD_ELEMENT_WIDTH_OFFSET: usize = 0x32;
    pub const CLIENT_STATE_PLANE_RECORD_ELEMENT_HEIGHT_OFFSET: usize = 0x33;
    pub const CLIENT_STATE_PLANE_RECORD_COMPRESSED_OFFSET: usize = 0x6c;
}

/// AppleDisplayManager user-client selectors and synthetic display model.
///
/// The model exposes one fixed 1280x720 BGRA display (framebuffer/display id
/// 1, matching the synthetic IOMobileFramebuffer contract) with scalar/in-band
/// replies sized for the user-client external-method contracts.  Request and
/// reply blobs start with a one-byte entry count unless noted; array entries
/// are packed little-endian records.
///
/// Synthetic layouts:
/// * `CAPABILITIES_GET`: u32 capability word (bit 0 = display wall).
/// * `ALLOCATION_GET`: u8 count + 16 entries of
///   `{u32 id, u64 bw_allocated, u64 bw_available, u32 w_allocated, u32 w_available}`.
/// * `ALLOCATION_GET_V2`: u8 count + 16 entries of
///   `{u32 id, u64 bw_allocated, u64 bw_available, u64 bw_external_sync,
///     u32 w_allocated, u32 w_available, u32 w_external_sync}`.
/// * `ALLOCATION_SET` / `REARRANGE` input: u8 count + 16 entries of
///   `{u32 id, u32 width, u64 bandwidth}`.
/// * `VALIDATE_ALLOCATION_SET`: u8 count + 16 entries of
///   `{u8 accepted, u32 id}`.
/// * `VALIDATE_ALLOCATION_SET_EX`: u8 count + 16 entries of
///   `{u8 accepted, [u8;3] reserved, u32 id, u8 hw_reconfig,
///     u8 modeset, u8 release}`.
/// * `RECONFIG_COMPLETE` input: u8 count + 16 u32 display ids.
/// * `DISPLAY_WALL_ENUMERATE`: u32 group count + 16 groups of
///   `{u32 group_id, u32 display_count, [u32;8] display_ids}`.
/// * `DISPLAY_WALL_{VALIDATE_CONFIG,ENABLE}` input: `{u32 grid_width,
///   u32 grid_height, [u32;8] display_ids}`.
/// * `MAPPING_GET`: u8 count + 16 entries of `{u32 id, u32 mapping_id,
///   u32 width, u32 height, u32 refresh_mhz, u32 pixel_format,
///   u32 bytes_per_row, u32 x, u32 y, u32 scale_120ths, u32 flags}`.
/// * `MAPPING_SET` input: u8 count + 16 entries of `{u32 id,
///   u32 mapping_id, u32 width, u32 height, u32 x, u32 y, u32 flags,
///   u32 reserved0, u32 reserved1, u16 scale_120ths}` plus 2 reserved
///   trailing bytes.
pub mod display_manager {
    use super::{KIORETURN_BAD_ARGUMENT, KIORETURN_NOT_FOUND};

    pub const OPEN: u32 = 0;
    pub const OPEN_DEFAULT: u32 = 1;
    pub const DISPLAY_WALL_ENUMERATE: u32 = 3;
    pub const DISPLAY_WALL_VALIDATE_CONFIG: u32 = 4;
    pub const DISPLAY_WALL_ENABLE: u32 = 5;
    pub const DISPLAY_WALL_DISABLE: u32 = 6;
    pub const DISPLAY_WALL_STATUS: u32 = 7;
    pub const MAPPING_GET: u32 = 8;
    pub const MAPPING_SET: u32 = 9;
    pub const ALLOCATION_GET: u32 = 10;
    pub const ALLOCATION_SET: u32 = 11;
    pub const VALIDATE_ALLOCATION_SET: u32 = 12;
    pub const ALLOCATION_GET_V2: u32 = 13;
    pub const CAPABILITIES_GET: u32 = 0x0e;
    pub const VALIDATE_ALLOCATION_SET_EX: u32 = 15;
    pub const RECONFIG_COMPLETE: u32 = 16;
    pub const REARRANGE: u32 = 17;

    pub const MAX_DISPLAYS: usize = 16;
    pub const MAX_WALL_GROUPS: usize = 16;
    pub const MAX_WALL_DISPLAYS: usize = 8;
    pub const PRIMARY_DISPLAY_ID: u32 = 1;
    pub const FIXED_WIDTH: u32 = 1280;
    pub const FIXED_HEIGHT: u32 = 720;
    pub const FIXED_REFRESH_MHZ: u32 = 60_000;
    pub const FIXED_PIXEL_FORMAT: u32 = 0x4247_5241;
    pub const FIXED_BYTES_PER_ROW: u32 = FIXED_WIDTH * 4;
    /// Pixel bandwidth for the fixed 1280x720 BGRA 60 Hz mode (bytes/s).
    pub const FIXED_BANDWIDTH: u64 =
        FIXED_BYTES_PER_ROW as u64 * FIXED_HEIGHT as u64 * 60;
    pub const DEFAULT_SCALE_120THS: u32 = 120;
    pub const CAPABILITY_DISPLAY_WALL: u32 = 1;

    pub const CAPABILITIES_SIZE: usize = 4;
    pub const DISPLAY_WALL_GROUP_SIZE: usize = 40;
    pub const DISPLAY_WALL_ENUMERATE_SIZE: usize =
        4 + MAX_WALL_GROUPS * DISPLAY_WALL_GROUP_SIZE;
    pub const DISPLAY_WALL_CONFIG_SIZE: usize = 8 + MAX_WALL_DISPLAYS * 4;
    pub const MAPPING_GET_ENTRY_SIZE: usize = 44;
    pub const MAPPING_GET_SIZE: usize = 1 + MAX_DISPLAYS * MAPPING_GET_ENTRY_SIZE;
    pub const MAPPING_SET_ENTRY_SIZE: usize = 38;
    pub const MAPPING_SET_SIZE: usize =
        1 + MAX_DISPLAYS * MAPPING_SET_ENTRY_SIZE + 2;
    pub const ALLOCATION_GET_ENTRY_SIZE: usize = 28;
    pub const ALLOCATION_GET_SIZE: usize = 1 + MAX_DISPLAYS * ALLOCATION_GET_ENTRY_SIZE;
    pub const ALLOCATION_GET_V2_ENTRY_SIZE: usize = 40;
    pub const ALLOCATION_GET_V2_SIZE: usize =
        1 + MAX_DISPLAYS * ALLOCATION_GET_V2_ENTRY_SIZE;
    pub const ALLOCATION_SET_ENTRY_SIZE: usize = 16;
    pub const ALLOCATION_SET_SIZE: usize = 1 + MAX_DISPLAYS * ALLOCATION_SET_ENTRY_SIZE;
    pub const VALIDATE_ALLOCATION_SET_ENTRY_SIZE: usize = 5;
    pub const VALIDATE_ALLOCATION_SET_SIZE: usize =
        1 + MAX_DISPLAYS * VALIDATE_ALLOCATION_SET_ENTRY_SIZE;
    pub const VALIDATE_ALLOCATION_SET_EX_ENTRY_SIZE: usize = 11;
    pub const VALIDATE_ALLOCATION_SET_EX_SIZE: usize =
        1 + MAX_DISPLAYS * VALIDATE_ALLOCATION_SET_EX_ENTRY_SIZE;
    pub const RECONFIG_COMPLETE_SIZE: usize = 1 + MAX_DISPLAYS * 4;
    pub const REARRANGE_SIZE: usize = 1 + MAX_DISPLAYS * 16;

    /// Allocation entry in `ALLOCATION_GET`/`ALLOCATION_SET`/rearrange buffers.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DisplayAllocation {
        pub display_id: u32,
        pub width: u32,
        pub bandwidth: u64,
    }

    impl DisplayAllocation {
        pub fn full_primary() -> Self {
            Self {
                display_id: PRIMARY_DISPLAY_ID,
                width: FIXED_WIDTH,
                bandwidth: FIXED_BANDWIDTH,
            }
        }
    }

    /// Per-display validation outcome for `VALIDATE_ALLOCATION_SET*`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DisplayReconfigFlags {
        pub hw_reconfig_required: bool,
        pub modeset_required: bool,
        pub resource_release_required: bool,
    }

    /// Validation result entry emitted in both validate reply layouts.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AllocationValidation {
        pub allocation: DisplayAllocation,
        pub accepted: bool,
        pub flags: DisplayReconfigFlags,
    }

    /// A requested/active mapping for one display.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DisplayMapping {
        pub display_id: u32,
        pub mapping_id: u32,
        pub width: u32,
        pub height: u32,
        pub refresh_mhz: u32,
        pub pixel_format: u32,
        pub bytes_per_row: u32,
        pub x: u32,
        pub y: u32,
        pub scale_120ths: u32,
        pub flags: u32,
    }

    impl DisplayMapping {
        pub fn primary() -> Self {
            Self {
                display_id: PRIMARY_DISPLAY_ID,
                mapping_id: 1,
                width: FIXED_WIDTH,
                height: FIXED_HEIGHT,
                refresh_mhz: FIXED_REFRESH_MHZ,
                pixel_format: FIXED_PIXEL_FORMAT,
                bytes_per_row: FIXED_BYTES_PER_ROW,
                x: 0,
                y: 0,
                scale_120ths: DEFAULT_SCALE_120THS,
                flags: 0,
            }
        }
    }

    /// Parsed `MAPPING_SET` entry.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DisplayMappingRequest {
        pub display_id: u32,
        pub mapping_id: u32,
        pub width: u32,
        pub height: u32,
        pub x: u32,
        pub y: u32,
        pub flags: u32,
        pub scale_120ths: u16,
    }

    /// One display-wall group returned by `DISPLAY_WALL_ENUMERATE`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DisplayWallGroup {
        pub group_id: u32,
        pub display_ids: Vec<u32>,
    }

    /// Parsed display-wall configuration (`DISPLAY_WALL_*CONFIG`/enable).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DisplayWallConfig {
        pub grid_width: u32,
        pub grid_height: u32,
        pub display_ids: Vec<u32>,
    }

    /// Per-service synthetic AppleDisplayManager state.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DisplayManagerState {
        pub opened: bool,
        pub default_opened: bool,
        pub capabilities: u32,
        pub display_id: u32,
        pub width: u32,
        pub height: u32,
        pub refresh_mhz: u32,
        pub pixel_format: u32,
        pub bytes_per_row: u32,
        pub max_bandwidth: u64,
        pub allocation: DisplayAllocation,
        pub reconfig_pending: bool,
        pub display_order: Vec<u32>,
        pub mapping: DisplayMapping,
        pub wall_groups: Vec<DisplayWallGroup>,
        pub wall_enabled: bool,
        pub wall_config: Option<DisplayWallConfig>,
        pub last_reconfig_ids: Vec<u32>,
        pub last_rearrange: Vec<DisplayAllocation>,
    }

    impl Default for DisplayManagerState {
        fn default() -> Self {
            Self::new()
        }
    }

    impl DisplayManagerState {
        pub fn new() -> Self {
            Self {
                opened: false,
                default_opened: false,
                capabilities: CAPABILITY_DISPLAY_WALL,
                display_id: PRIMARY_DISPLAY_ID,
                width: FIXED_WIDTH,
                height: FIXED_HEIGHT,
                refresh_mhz: FIXED_REFRESH_MHZ,
                pixel_format: FIXED_PIXEL_FORMAT,
                bytes_per_row: FIXED_BYTES_PER_ROW,
                max_bandwidth: FIXED_BANDWIDTH,
                allocation: DisplayAllocation::full_primary(),
                reconfig_pending: false,
                display_order: vec![PRIMARY_DISPLAY_ID],
                mapping: DisplayMapping::primary(),
                wall_groups: vec![DisplayWallGroup {
                    group_id: 1,
                    display_ids: vec![PRIMARY_DISPLAY_ID],
                }],
                wall_enabled: false,
                wall_config: None,
                last_reconfig_ids: Vec::new(),
                last_rearrange: Vec::new(),
            }
        }

        pub fn validate_allocation(&self, request: &DisplayAllocation) -> Result<(), u32> {
            if request.display_id != self.display_id {
                return Err(KIORETURN_NOT_FOUND);
            }
            if request.width > self.width || request.bandwidth > self.max_bandwidth {
                return Err(KIORETURN_BAD_ARGUMENT);
            }
            Ok(())
        }

        /// Applies an allocation request immediately and returns whether it
        /// changed the current allocation (and thus awaits reconfig complete).
        pub fn apply_allocation(&mut self, request: DisplayAllocation) -> Result<bool, u32> {
            self.validate_allocation(&request)?;
            let changed = request.width != self.allocation.width
                || request.bandwidth != self.allocation.bandwidth;
            self.allocation = request;
            if changed {
                self.reconfig_pending = true;
            }
            Ok(changed)
        }

        pub fn validation_flags(
            &self,
            request: &DisplayAllocation,
        ) -> Result<DisplayReconfigFlags, u32> {
            self.validate_allocation(request)?;
            Ok(DisplayReconfigFlags {
                hw_reconfig_required: request.width != self.allocation.width
                    || request.bandwidth != self.allocation.bandwidth,
                modeset_required: false,
                resource_release_required: request.width < self.allocation.width
                    || request.bandwidth < self.allocation.bandwidth,
            })
        }

        pub fn validate_mapping_request(
            &self,
            request: &DisplayMappingRequest,
        ) -> Result<(), u32> {
            if request.display_id != self.display_id {
                return Err(KIORETURN_NOT_FOUND);
            }
            let width = if request.width == 0 {
                self.width
            } else {
                request.width
            };
            let height = if request.height == 0 {
                self.height
            } else {
                request.height
            };
            if width != self.width || height != self.height {
                return Err(KIORETURN_BAD_ARGUMENT);
            }
            Ok(())
        }

        pub fn apply_mapping_request(&mut self, request: &DisplayMappingRequest) {
            if request.mapping_id != 0 {
                self.mapping.mapping_id = request.mapping_id;
            }
            self.mapping.x = request.x;
            self.mapping.y = request.y;
            self.mapping.flags = request.flags;
            self.mapping.scale_120ths = if request.scale_120ths == 0 {
                self.mapping.scale_120ths
            } else {
                u32::from(request.scale_120ths)
            };
        }

        pub fn validate_wall_config(&self, config: &DisplayWallConfig) -> Result<(), u32> {
            if config.grid_width == 0 || config.grid_height == 0 {
                return Err(KIORETURN_BAD_ARGUMENT);
            }
            let cells = (config.grid_width as usize)
                .checked_mul(config.grid_height as usize)
                .ok_or(KIORETURN_BAD_ARGUMENT)?;
            if cells == 0
                || cells > MAX_WALL_DISPLAYS
                || config.display_ids.len() != cells
            {
                return Err(KIORETURN_BAD_ARGUMENT);
            }
            if config.display_ids.iter().any(|id| *id != self.display_id) {
                return Err(KIORETURN_NOT_FOUND);
            }
            Ok(())
        }
    }

    fn write_u32(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u64(buf: &mut [u8], offset: usize, value: u64) {
        buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn read_u16(buf: &[u8], offset: usize) -> u16 {
        u16::from_le_bytes(buf[offset..offset + 2].try_into().unwrap())
    }

    fn read_u32(buf: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap())
    }

    fn read_u64(buf: &[u8], offset: usize) -> u64 {
        u64::from_le_bytes(buf[offset..offset + 8].try_into().unwrap())
    }

    pub fn encode_allocation_get(state: &DisplayManagerState) -> Vec<u8> {
        let mut out = vec![0u8; ALLOCATION_GET_SIZE];
        out[0] = 1;
        let base = 1;
        write_u32(&mut out, base, state.allocation.display_id);
        write_u64(&mut out, base + 4, state.allocation.bandwidth);
        write_u64(&mut out, base + 12, state.max_bandwidth);
        write_u32(&mut out, base + 20, state.allocation.width);
        write_u32(&mut out, base + 24, state.width);
        out
    }

    pub fn encode_allocation_get_v2(state: &DisplayManagerState) -> Vec<u8> {
        let mut out = vec![0u8; ALLOCATION_GET_V2_SIZE];
        out[0] = 1;
        let base = 1;
        write_u32(&mut out, base, state.allocation.display_id);
        write_u64(&mut out, base + 4, state.allocation.bandwidth);
        write_u64(&mut out, base + 12, state.max_bandwidth);
        write_u64(&mut out, base + 20, 0); // bandwidth_external_sync
        write_u32(&mut out, base + 28, state.allocation.width);
        write_u32(&mut out, base + 32, state.width);
        write_u32(&mut out, base + 36, 0); // width_external_sync
        out
    }

    pub fn parse_allocation_set(input: &[u8]) -> Result<Vec<DisplayAllocation>, u32> {
        if input.len() != ALLOCATION_SET_SIZE {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        let count = input[0] as usize;
        if count > MAX_DISPLAYS {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        let mut out = Vec::with_capacity(count);
        for index in 0..count {
            let base = 1 + index * ALLOCATION_SET_ENTRY_SIZE;
            out.push(DisplayAllocation {
                display_id: read_u32(input, base),
                width: read_u32(input, base + 4),
                bandwidth: read_u64(input, base + 8),
            });
        }
        Ok(out)
    }

    pub fn parse_rearrange(input: &[u8]) -> Result<Vec<DisplayAllocation>, u32> {
        if input.len() != REARRANGE_SIZE {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        let count = input[0] as usize;
        if count > MAX_DISPLAYS {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        let mut out = Vec::with_capacity(count);
        for index in 0..count {
            let base = 1 + index * ALLOCATION_SET_ENTRY_SIZE;
            out.push(DisplayAllocation {
                display_id: read_u32(input, base),
                width: read_u32(input, base + 4),
                bandwidth: read_u64(input, base + 8),
            });
        }
        Ok(out)
    }

    pub fn encode_validate_allocation(results: &[AllocationValidation]) -> Vec<u8> {
        let mut out = vec![0u8; VALIDATE_ALLOCATION_SET_SIZE];
        let count = results.len().min(MAX_DISPLAYS);
        out[0] = count as u8;
        for (index, result) in results.iter().take(count).enumerate() {
            let base = 1 + index * VALIDATE_ALLOCATION_SET_ENTRY_SIZE;
            out[base] = u8::from(result.accepted);
            write_u32(&mut out, base + 1, result.allocation.display_id);
        }
        out
    }

    pub fn encode_validate_allocation_ex(results: &[AllocationValidation]) -> Vec<u8> {
        let mut out = vec![0u8; VALIDATE_ALLOCATION_SET_EX_SIZE];
        let count = results.len().min(MAX_DISPLAYS);
        out[0] = count as u8;
        for (index, result) in results.iter().take(count).enumerate() {
            let base = 1 + index * VALIDATE_ALLOCATION_SET_EX_ENTRY_SIZE;
            out[base] = u8::from(result.accepted);
            write_u32(&mut out, base + 4, result.allocation.display_id);
            out[base + 8] = u8::from(result.flags.hw_reconfig_required);
            out[base + 9] = u8::from(result.flags.modeset_required);
            out[base + 10] = u8::from(result.flags.resource_release_required);
        }
        out
    }

    pub fn encode_mapping_get(state: &DisplayManagerState) -> Vec<u8> {
        let mut out = vec![0u8; MAPPING_GET_SIZE];
        out[0] = 1;
        let base = 1;
        write_u32(&mut out, base, state.mapping.display_id);
        write_u32(&mut out, base + 4, state.mapping.mapping_id);
        write_u32(&mut out, base + 8, state.mapping.width);
        write_u32(&mut out, base + 12, state.mapping.height);
        write_u32(&mut out, base + 16, state.mapping.refresh_mhz);
        write_u32(&mut out, base + 20, state.mapping.pixel_format);
        write_u32(&mut out, base + 24, state.mapping.bytes_per_row);
        write_u32(&mut out, base + 28, state.mapping.x);
        write_u32(&mut out, base + 32, state.mapping.y);
        write_u32(&mut out, base + 36, state.mapping.scale_120ths);
        write_u32(&mut out, base + 40, state.mapping.flags);
        out
    }

    pub fn parse_mapping_set(input: &[u8]) -> Result<Vec<DisplayMappingRequest>, u32> {
        if input.len() != MAPPING_SET_SIZE {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        let count = input[0] as usize;
        if count > MAX_DISPLAYS {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        let mut out = Vec::with_capacity(count);
        for index in 0..count {
            let base = 1 + index * MAPPING_SET_ENTRY_SIZE;
            out.push(DisplayMappingRequest {
                display_id: read_u32(input, base),
                mapping_id: read_u32(input, base + 4),
                width: read_u32(input, base + 8),
                height: read_u32(input, base + 12),
                x: read_u32(input, base + 16),
                y: read_u32(input, base + 20),
                flags: read_u32(input, base + 24),
                scale_120ths: read_u16(input, base + 36),
            });
        }
        Ok(out)
    }

    pub fn encode_display_wall_enumerate(state: &DisplayManagerState) -> Vec<u8> {
        let mut out = vec![0u8; DISPLAY_WALL_ENUMERATE_SIZE];
        let group_count = state.wall_groups.len().min(MAX_WALL_GROUPS);
        write_u32(&mut out, 0, group_count as u32);
        for (group_index, group) in state.wall_groups.iter().take(group_count).enumerate() {
            let base = 4 + group_index * DISPLAY_WALL_GROUP_SIZE;
            write_u32(&mut out, base, group.group_id);
            let display_count = group.display_ids.len().min(MAX_WALL_DISPLAYS);
            write_u32(&mut out, base + 4, display_count as u32);
            for (display_index, display_id) in
                group.display_ids.iter().take(display_count).enumerate()
            {
                write_u32(&mut out, base + 8 + display_index * 4, *display_id);
            }
        }
        out
    }

    pub fn parse_wall_config(input: &[u8]) -> Result<DisplayWallConfig, u32> {
        if input.len() != DISPLAY_WALL_CONFIG_SIZE {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        let grid_width = read_u32(input, 0);
        let grid_height = read_u32(input, 4);
        let cells = (grid_width as usize)
            .checked_mul(grid_height as usize)
            .ok_or(KIORETURN_BAD_ARGUMENT)?;
        if cells == 0 || cells > MAX_WALL_DISPLAYS {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        let mut display_ids = Vec::with_capacity(cells);
        for index in 0..cells {
            display_ids.push(read_u32(input, 8 + index * 4));
        }
        Ok(DisplayWallConfig {
            grid_width,
            grid_height,
            display_ids,
        })
    }

    pub fn parse_reconfig_complete(input: &[u8]) -> Result<Vec<u32>, u32> {
        if input.len() != RECONFIG_COMPLETE_SIZE {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        let count = input[0] as usize;
        if count > MAX_DISPLAYS {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        let mut out = Vec::with_capacity(count);
        for index in 0..count {
            out.push(read_u32(input, 1 + index * 4));
        }
        Ok(out)
    }
}

/// AppleSMC user-client selectors.
pub mod smc {
    pub const OPEN: u32 = 0;
    pub const CLOSE: u32 = 1;
    pub const HANDLE_YPC_EVENT: u32 = 2;
    pub const READ_KEY: u32 = 3;
    pub const WRITE_KEY: u32 = 4;
    pub const GET_KEY_COUNT: u32 = 5;
    pub const GET_KEY_FROM_INDEX: u32 = 6;
    pub const GET_KEY_INFO: u32 = 7;
}

/// `RootDomainUserClient` external method selectors (`IOPMLibDefs.h`).
pub mod root_domain {
    pub const SET_AGGRESSIVENESS: u32 = 0;
    pub const GET_AGGRESSIVENESS: u32 = 1;
    pub const SLEEP_SYSTEM: u32 = 2;
    pub const ALLOW_POWER_CHANGE: u32 = 3;
    pub const CANCEL_POWER_CHANGE: u32 = 4;
    pub const SHUTDOWN_SYSTEM: u32 = 5;
    pub const RESTART_SYSTEM: u32 = 6;
    pub const SLEEP_SYSTEM_OPTIONS: u32 = 7;
    pub const SET_MAINTENANCE_WAKE_CALENDAR: u32 = 8;
    pub const SET_USER_ASSERTION_LEVELS: u32 = 9;
    pub const ACTIVITY_TICKLE: u32 = 10;
    pub const GET_SYSTEM_SLEEP_TYPE: u32 = 11;
    pub const SET_CLAMSHELL_SLEEP_STATE: u32 = 12;
    pub const SLEEP_WAKE_WATCHDOG_ENABLE: u32 = 13;
    pub const SLEEP_WAKE_DEBUG_TRIG: u32 = 14;
    pub const SET_DISPLAY_POWER_ON: u32 = 15;
    pub const SET_DISPLAY_STATE: u32 = 16;
    pub const REQUEST_IDLE_SLEEP_REVERT: u32 = 17;
    pub const SET_LDM_HIBERNATION_DISABLE: u32 = 18;
}

// ---------------------------------------------------------------------------
// Objects and state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Object {
    Service(u64),
    Iterator(u64),
    Connection(u64),
    Notification(u64),
    Semaphore,
    /// Synthetic memory-entry port exposing a surface's shared backing.
    SurfaceMemoryEntry { surface_id: u64, permission: u32 },
    /// Synthetic IOSurface Mach port resolved by LookupFromMachPort.
    SurfacePort { surface_id: u64 },
}

#[derive(Debug, Clone)]
struct IteratorState {
    items: Vec<u64>,
    index: usize,
}

#[derive(Debug, Clone, Copy)]
struct ConnectionNotificationPort {
    port: u32,
    #[allow(dead_code)]
    reference: u64,
}

#[derive(Debug, Clone, Copy)]
struct ConnectionNotificationCallback {
    callback: u64,
    refcon: u64,
}

#[derive(Debug, Clone)]
struct Connection {
    service_id: u64,
    client: UserClientKind,
    /// Per-notification-type wake ports registered with
    /// `io_connect_set_notification_port`.
    notification_ports: BTreeMap<u32, ConnectionNotificationPort>,
    /// Per-type async callbacks registered with selector 72.
    notification_callbacks: BTreeMap<u32, ConnectionNotificationCallback>,
    hotplug_notified: bool,
    properties: Dictionary,
}

type InterestTarget = (u64, u32, String, Vec<u64>);
type MatchingTarget = (
    u64,
    u32,
    String,
    Vec<u64>,
    Dictionary,
    bool,
    bool,
);

#[derive(Debug, Clone)]
struct NotificationState {
    notification_type: String,
    matching: Option<Dictionary>,
    wake_port: u32,
    reference: Vec<u64>,
    service: Option<u64>,
    /// Matching notification iterator queue (existing/future matches).
    matches: VecDeque<u64>,
    /// True once the client has drained the iterator and is waiting for new
    /// matching notifications.
    armed: bool,
    /// True once this matching notification has delivered an initial match.
    matched_once: bool,
    /// Set once a termination notification has been delivered.
    terminated: bool,
}

/// One synthetic IOSurface object owned by an `IOSurfaceRoot` user client.
#[derive(Debug, Clone)]
pub struct Surface {
    pub id: u64,
    pub width: u32,
    pub height: u32,
    pub bytes_per_row: u32,
    pub bytes_per_element: u32,
    pub pixel_format: u32,
    pub alloc_size: u64,
    pub seed: u32,
    pub lock_count: u32,
    pub use_count: u32,
    pub values: BTreeMap<u64, Vec<u8>>,
    /// Shared host object id backing the pixel/datum pages (0 until assigned
    /// by the broker/kernel shared-memory allocator).
    pub shm_id: u64,
    /// Logical page-rounded size exposed through memory-entry mappings.
    pub shm_size: u64,
    /// Host backing section size (extra allocation-granularity padding).
    pub shm_backing_size: u64,
    pub element_width: u32,
    pub element_height: u32,
    pub protection_options: u64,
}

impl Surface {
    /// Deterministic guest VA at which this surface's pixel backing is mapped.
    pub fn pixel_va(&self) -> u64 {
        surface_mapping_va(self.id)
    }

    /// Deterministic guest VA at which this surface's metadata page is mapped.
    pub fn metadata_va(&self) -> u64 {
        surface_metadata_va(self.id)
    }

    /// Offset of the metadata page inside the shared backing object.
    pub fn metadata_offset(&self) -> u64 {
        align_u64(self.backing_request_size(), iosurface::SURFACE_ALLOC_GRANULARITY)
    }

    /// Initial metadata page bytes (seed and in-use count).
    pub fn metadata_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; iosurface::METADATA_IN_USE_OFFSET + 4];
        out[iosurface::METADATA_SEED_OFFSET..iosurface::METADATA_SEED_OFFSET + 4]
            .copy_from_slice(&self.seed.to_le_bytes());
        out[iosurface::METADATA_IN_USE_OFFSET..iosurface::METADATA_IN_USE_OFFSET + 4]
            .copy_from_slice(&self.use_count.to_le_bytes());
        out
    }

    /// Serialized IOSurface client state (`0xc68` bytes) returned by the
    /// real external create/lookup selectors.
    pub fn client_state_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; iosurface::CLIENT_STATE_SIZE];
        out[iosurface::CLIENT_STATE_BASE_VA_OFFSET..iosurface::CLIENT_STATE_BASE_VA_OFFSET + 8]
            .copy_from_slice(&self.pixel_va().to_le_bytes());
        out[iosurface::CLIENT_STATE_METADATA_VA_OFFSET
            ..iosurface::CLIENT_STATE_METADATA_VA_OFFSET + 8]
            .copy_from_slice(&self.metadata_va().to_le_bytes());
        out[iosurface::CLIENT_STATE_ID_OFFSET..iosurface::CLIENT_STATE_ID_OFFSET + 4]
            .copy_from_slice(&(self.id as u32).to_le_bytes());
        out[iosurface::CLIENT_STATE_ALLOC_SIZE_OFFSET
            ..iosurface::CLIENT_STATE_ALLOC_SIZE_OFFSET + 8]
            .copy_from_slice(&self.alloc_size.to_le_bytes());
        out[iosurface::CLIENT_STATE_WIDTH_OFFSET..iosurface::CLIENT_STATE_WIDTH_OFFSET + 8]
            .copy_from_slice(&u64::from(self.width).to_le_bytes());
        out[iosurface::CLIENT_STATE_HEIGHT_OFFSET..iosurface::CLIENT_STATE_HEIGHT_OFFSET + 8]
            .copy_from_slice(&u64::from(self.height).to_le_bytes());
        out[iosurface::CLIENT_STATE_BPR_OFFSET..iosurface::CLIENT_STATE_BPR_OFFSET + 8]
            .copy_from_slice(&u64::from(self.bytes_per_row).to_le_bytes());
        out[iosurface::CLIENT_STATE_PLANE0_OFFSET..iosurface::CLIENT_STATE_PLANE0_OFFSET + 8]
            .copy_from_slice(&0u64.to_le_bytes());
        out[iosurface::CLIENT_STATE_PIXEL_FORMAT_OFFSET
            ..iosurface::CLIENT_STATE_PIXEL_FORMAT_OFFSET + 4]
            .copy_from_slice(&self.pixel_format.to_le_bytes());
        out[iosurface::CLIENT_STATE_PLANE_COUNT_OFFSET
            ..iosurface::CLIENT_STATE_PLANE_COUNT_OFFSET + 4]
            .copy_from_slice(&1u32.to_le_bytes());
        out[iosurface::CLIENT_STATE_BPE_OFFSET..iosurface::CLIENT_STATE_BPE_OFFSET + 2]
            .copy_from_slice(&(self.bytes_per_element.min(u32::from(u16::MAX)) as u16).to_le_bytes());
        out[iosurface::CLIENT_STATE_ELEMENT_WIDTH_OFFSET] = self.element_width as u8;
        out[iosurface::CLIENT_STATE_ELEMENT_HEIGHT_OFFSET] = self.element_height as u8;
        out[iosurface::CLIENT_STATE_LOCK_OFFSET..iosurface::CLIENT_STATE_LOCK_OFFSET + 4]
            .copy_from_slice(&self.lock_count.to_le_bytes());
        out[iosurface::CLIENT_STATE_PROTECTION_OFFSET
            ..iosurface::CLIENT_STATE_PROTECTION_OFFSET + 8]
            .copy_from_slice(&self.protection_options.to_le_bytes());
        let p = iosurface::CLIENT_STATE_PLANE0_RECORD_OFFSET;
        out[p + iosurface::CLIENT_STATE_PLANE_RECORD_WIDTH_OFFSET
            ..p + iosurface::CLIENT_STATE_PLANE_RECORD_WIDTH_OFFSET + 8]
            .copy_from_slice(&u64::from(self.width).to_le_bytes());
        out[p + iosurface::CLIENT_STATE_PLANE_RECORD_HEIGHT_OFFSET
            ..p + iosurface::CLIENT_STATE_PLANE_RECORD_HEIGHT_OFFSET + 8]
            .copy_from_slice(&u64::from(self.height).to_le_bytes());
        out[p + iosurface::CLIENT_STATE_PLANE_RECORD_OFFSET_OFFSET
            ..p + iosurface::CLIENT_STATE_PLANE_RECORD_OFFSET_OFFSET + 8]
            .copy_from_slice(&0u64.to_le_bytes());
        out[p + iosurface::CLIENT_STATE_PLANE_RECORD_BPR_OFFSET
            ..p + iosurface::CLIENT_STATE_PLANE_RECORD_BPR_OFFSET + 8]
            .copy_from_slice(&u64::from(self.bytes_per_row).to_le_bytes());
        out[p + iosurface::CLIENT_STATE_PLANE_RECORD_BPE_OFFSET
            ..p + iosurface::CLIENT_STATE_PLANE_RECORD_BPE_OFFSET + 2]
            .copy_from_slice(&(self.bytes_per_element.min(u32::from(u16::MAX)) as u16).to_le_bytes());
        out[p + iosurface::CLIENT_STATE_PLANE_RECORD_ELEMENT_WIDTH_OFFSET] =
            self.element_width as u8;
        out[p + iosurface::CLIENT_STATE_PLANE_RECORD_ELEMENT_HEIGHT_OFFSET] =
            self.element_height as u8;
        out[p + iosurface::CLIENT_STATE_PLANE_RECORD_COMPRESSED_OFFSET] = 0;
        debug_assert_eq!(out.len(), iosurface::CLIENT_STATE_SIZE);
        out
    }

    /// Shared mappings needed to expose pixels and metadata to a guest.
    pub fn mappings(&self) -> Vec<IoGpuMapping> {
        if self.shm_id == 0 || self.shm_size == 0 || self.shm_backing_size == 0 {
            return Vec::new();
        }
        let mut out = vec![IoGpuMapping {
            address: self.pixel_va(),
            size: self.shm_size,
            backing_size: self.shm_backing_size,
            object_id: self.shm_id,
            offset: 0,
            permission: 3,
        }];
        let meta_offset = self.metadata_offset();
        if meta_offset
            .checked_add(iosurface::SURFACE_PAGE_SIZE)
            .is_some_and(|end| end <= self.shm_backing_size)
        {
            out.push(IoGpuMapping {
                address: self.metadata_va(),
                size: iosurface::SURFACE_PAGE_SIZE,
                backing_size: self.shm_backing_size,
                object_id: self.shm_id,
                offset: meta_offset,
                permission: 3,
            });
        }
        out
    }
    /// Little-endian surface info blob (`GET_INFO`).
    pub fn info_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(iosurface::INFO_SIZE);
        out.extend_from_slice(&self.id.to_le_bytes());
        out.extend_from_slice(&self.width.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.bytes_per_row.to_le_bytes());
        out.extend_from_slice(&self.pixel_format.to_le_bytes());
        out.extend_from_slice(&self.bytes_per_element.to_le_bytes());
        out.extend_from_slice(&self.seed.to_le_bytes());
        out.extend_from_slice(&self.alloc_size.to_le_bytes());
        out.extend_from_slice(&self.lock_count.to_le_bytes());
        out.extend_from_slice(&self.use_count.to_le_bytes());
        debug_assert_eq!(out.len(), iosurface::INFO_SIZE);
        out
    }

    /// Logical shared-backing size rounded up to the guest page granularity.
    pub fn backing_request_size(&self) -> u64 {
        let align = iosurface::BACKING_ALIGN;
        self.alloc_size
            .max(1)
            .checked_add(align - 1)
            .map(|v| v & !(align - 1))
            .unwrap_or(!(align - 1))
    }
}

fn align_u64(value: u64, align: u64) -> u64 {
    if align <= 1 {
        return value;
    }
    value
        .checked_add(align - 1)
        .map(|v| v & !(align - 1))
        .unwrap_or(value)
}

/// Deterministic guest pixel mapping VA for a surface id.
pub fn surface_mapping_va(surface_id: u64) -> u64 {
    iosurface::SURFACE_MAPPING_BASE.saturating_add(
        surface_id
            .saturating_sub(1)
            .saturating_mul(iosurface::SURFACE_MAPPING_STRIDE),
    )
}

/// Deterministic guest metadata mapping VA for a surface id.
pub fn surface_metadata_va(surface_id: u64) -> u64 {
    iosurface::SURFACE_METADATA_BASE.saturating_add(
        surface_id
            .saturating_sub(1)
            .saturating_mul(iosurface::SURFACE_METADATA_STRIDE),
    )
}

/// One synthetic surface memory-entry port handed to the shared-memory broker
/// or kernel so it can register the port gid's object mapping metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceMemoryEntry {
    pub port: u32,
    pub object_id: u64,
    pub offset: u64,
    pub size: u64,
    pub backing_size: u64,
    pub permission: u32,
}

#[derive(Debug, Clone, Default)]
struct MethodOutput {
    scalar: Vec<u64>,
    inband: Vec<u8>,
    var_output: Option<Vec<u8>>,
    /// Synthetic Mach port rights returned in a complex reply.
    ports: Vec<u32>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct MethodCall {
    selector: u32,
    scalar_input: Vec<u64>,
    inband_input: Vec<u8>,
    ool_input: u64,
    ool_input_size: u64,
    inband_output_capacity: u32,
    scalar_output_capacity: u32,
    #[allow(dead_code)]
    ool_output: u64,
    #[allow(dead_code)]
    ool_output_size: u64,
}

/// IOKit service: registry plus user-client objects and MIG dispatch.
#[derive(Debug)]
pub struct Iokit {
    pub registry: Registry,
    ports: BTreeMap<u32, Object>,
    service_ports: BTreeMap<u64, u32>,
    next_port: u32,
    iterators: BTreeMap<u64, IteratorState>,
    connections: BTreeMap<u64, Connection>,
    notifications: BTreeMap<u64, NotificationState>,
    surfaces: BTreeMap<u64, Surface>,
    /// STUB(windowserver): per-IOMobileFramebuffer-service display state.
    framebuffers: BTreeMap<u64, FramebufferState>,
    /// Side effects of synthetic IOMobileFramebuffer calls awaiting host
    /// display-sidecar presentation/capture.
    framebuffer_events: Vec<FramebufferEvent>,
    /// Synthetic AppleDisplayManager per-service display/allocation state.
    display_managers: BTreeMap<u64, display_manager::DisplayManagerState>,
    next_iterator_id: u64,
    next_connection_id: u64,
    next_notification_id: u64,
    next_surface_id: u64,
    next_map_address: u64,
    pending_ool: BTreeMap<u64, Vec<u8>>,
    next_ool_address: u64,
    pending_surface_memory_entries: Vec<SurfaceMemoryEntry>,
    iogpu: IoGpuState,
    pending_notifications: VecDeque<PendingNotification>,
    smc_overrides: BTreeMap<String, Vec<u8>>,
    next_periodic_ns: u64,
    event_sequence: u64,
}

impl Default for Iokit {
    fn default() -> Self {
        Self::new()
    }
}

impl Iokit {
    /// Creates an IOKit service with the default Apple silicon registry.
    pub fn new() -> Self {
        Self::with_registry(Registry::apple_silicon())
    }

    /// Creates an IOKit service for an explicit platform identity profile.
    pub fn for_profile(profile: &PlatformIdentity) -> Self {
        Self::with_registry(Registry::from_profile(profile))
    }

    /// Creates an IOKit service around a caller-supplied registry.
    pub fn with_registry(registry: Registry) -> Self {
        Self {
            registry,
            ports: BTreeMap::new(),
            service_ports: BTreeMap::new(),
            next_port: IOKIT_PORT_BASE,
            iterators: BTreeMap::new(),
            connections: BTreeMap::new(),
            notifications: BTreeMap::new(),
            surfaces: BTreeMap::new(),
            framebuffers: BTreeMap::new(),
            framebuffer_events: Vec::new(),
            display_managers: BTreeMap::new(),
            next_iterator_id: 1,
            next_connection_id: 1,
            next_notification_id: 1,
            next_surface_id: 1,
            next_map_address: iogpu::MAPPING_BASE,
            pending_ool: BTreeMap::new(),
            next_ool_address: 0x7000_0000_0000,
            pending_surface_memory_entries: Vec::new(),
            iogpu: IoGpuState::new(),
            pending_notifications: VecDeque::new(),
            smc_overrides: BTreeMap::new(),
            next_periodic_ns: PERIODIC_NOTIFICATION_INTERVAL_NS,
            event_sequence: 0,
        }
    }

    /// Returns and drains the out-of-line reply blobs produced by previous
    /// `handle_mig` calls, keyed by the pseudo address written into the reply
    /// descriptor.
    pub fn take_ool_blobs(&mut self) -> Vec<(u64, Vec<u8>)> {
        std::mem::take(&mut self.pending_ool).into_iter().collect()
    }

    /// Looks up a pending out-of-line blob without draining it.
    pub fn ool_blob(&self, address: u64) -> Option<&[u8]> {
        self.pending_ool.get(&address).map(Vec::as_slice)
    }

    /// Looks up the registry entry backing an object port, if any.
    pub fn entry_for_port(&self, port: u32) -> Option<u64> {
        match self.ports.get(&port) {
            Some(Object::Service(id)) => Some(*id),
            _ => None,
        }
    }

    /// Surface table (for tests/diagnostics).
    pub fn surfaces(&self) -> &BTreeMap<u64, Surface> {
        &self.surfaces
    }

    /// Surfaces whose backing object id has not been assigned yet, paired with
    /// their page-rounded logical backing size. The broker/kernel allocates a
    /// shared object for each and calls [`Self::set_surface_backing`].
    pub fn surfaces_needing_backing(&self) -> Vec<(u64, u64)> {
        self.surfaces
            .values()
            .filter(|surface| surface.shm_id == 0)
            .map(|surface| (surface.id, surface.backing_request_size()))
            .collect()
    }

    /// Attaches a shared host object id and backing size to a surface.
    pub fn set_surface_backing(
        &mut self,
        surface_id: u64,
        shm_id: u64,
        logical_size: u64,
        backing_size: u64,
    ) -> bool {
        let Some(surface) = self.surfaces.get_mut(&surface_id) else {
            return false;
        };
        surface.shm_id = shm_id;
        surface.shm_size = logical_size;
        surface.shm_backing_size = backing_size;
        true
    }

    /// Drains synthetic surface memory-entry ports created by
    /// `GET_MEMORY_ENTRY` so the caller can register their object metadata.
    pub fn take_surface_memory_entries(&mut self) -> Vec<SurfaceMemoryEntry> {
        std::mem::take(&mut self.pending_surface_memory_entries)
    }

    /// Drops all synthetic surfaces and pending entry records (used when the
    /// owning broker/test tears down shared state).
    pub fn clear_surfaces(&mut self) {
        self.surfaces.clear();
        self.pending_surface_memory_entries.clear();
    }

    /// Synthetic IOGPU accelerator state (resources, queues, stamps).
    pub fn iogpu(&self) -> &IoGpuState {
        &self.iogpu
    }

    /// IOGPU resources still waiting for a shared-memory backing object.
    pub fn iogpu_resources_needing_backing(&self) -> Vec<(u32, u64)> {
        self.iogpu.resources_needing_backing()
    }

    /// Attaches a shared-memory backing object to an IOGPU resource.
    pub fn set_iogpu_resource_backing(
        &mut self,
        resource_id: u32,
        object_id: u64,
        backing_size: u64,
    ) -> bool {
        self.iogpu
            .set_resource_backing(resource_id, object_id, backing_size)
    }

    /// Logical size of the IOGPU stamp page while it still needs backing.
    pub fn iogpu_stamps_needing_backing(&self) -> Option<u64> {
        self.iogpu.stamps_needing_backing()
    }

    /// Attaches a shared-memory backing object to the IOGPU stamp page.
    pub fn set_iogpu_stamps_backing(&mut self, object_id: u64, backing_size: u64) -> bool {
        self.iogpu.set_stamps_backing(object_id, backing_size)
    }

    /// Emits IOGPU shared mappings whose backing has just been attached.
    pub fn take_iogpu_mappings(&mut self) -> Vec<IoGpuMapping> {
        self.iogpu.take_mappings()
    }

    /// Mappings for every backed synthetic IOSurface (pixels + metadata page).
    pub fn surface_mappings(&self) -> Vec<IoGpuMapping> {
        self.surfaces.values().flat_map(Surface::mappings).collect()
    }

    /// Handles an `iokit_user_client_trap` fast-path call for an IOSurface or
    /// IOGPU device connection. IOSurface traps return the surface seed for
    /// lock/unlock; IOGPU trap 0 records a single-command-buffer submission.
    pub fn handle_user_client_trap(
        &mut self,
        connection_port: u32,
        trap_index: u32,
        surface_id: u64,
        arg: u64,
    ) -> Result<u32, u32> {
        let Some(Object::Connection(conn_id)) = self.ports.get(&connection_port).copied() else {
            return Err(KIORETURN_BAD_ARGUMENT);
        };
        let Some(client) = self.connections.get(&conn_id).map(|conn| conn.client) else {
            return Err(KIORETURN_BAD_ARGUMENT);
        };
        if client == UserClientKind::IoGpuDevice {
            let result = match trap_index {
                // `IOConnectTrap4` fast path for one <=64-byte command
                // buffer: surface_id carries the queue id and arg the size.
                0 => self.iogpu.handle_user_trap(conn_id, surface_id as u32, arg),
                _ => Err(KIORETURN_UNSUPPORTED),
            };
            iokit_trace(format_args!(
                "trap conn={conn_id} trap_index={trap_index} surface={surface_id} arg={arg:#x} -> {result:?}"
            ));
            return result;
        }
        if client != UserClientKind::IoSurfaceRoot {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        match trap_index {
            0 => {
                let surface = self
                    .surfaces
                    .get_mut(&surface_id)
                    .ok_or(KIORETURN_NOT_FOUND)?;
                surface.use_count = surface.use_count.saturating_add(1);
                Ok(surface.seed)
            }
            1 => {
                let surface = self
                    .surfaces
                    .get_mut(&surface_id)
                    .ok_or(KIORETURN_NOT_FOUND)?;
                surface.use_count = surface.use_count.saturating_sub(1);
                Ok(surface.seed)
            }
            2 => {
                let surface = self
                    .surfaces
                    .get_mut(&surface_id)
                    .ok_or(KIORETURN_NOT_FOUND)?;
                surface.lock_count = surface.lock_count.saturating_add(1);
                Ok(surface.seed)
            }
            3 => {
                let surface = self
                    .surfaces
                    .get_mut(&surface_id)
                    .ok_or(KIORETURN_NOT_FOUND)?;
                surface.lock_count = surface.lock_count.saturating_sub(1);
                Ok(surface.seed)
            }
            4 | 5 | 8 | 9 => Ok(0),
            _ => Err(KIORETURN_UNSUPPORTED),
        }
    }

    /// Advances an IOGPU stamp slot and returns the metadata needed to write
    /// the shared stamp page.
    pub fn signal_iogpu_stamp(&mut self, index: u32) -> Option<iogpu::IoGpuStampUpdate> {
        self.iogpu.signal_stamp(index)
    }

    /// Completes the oldest queued synthetic IOGPU submission.
    pub fn complete_iogpu_next_submission(&mut self) -> Option<iogpu::IoGpuSubmission> {
        self.iogpu.complete_next_submission()
    }

    /// Connection count (diagnostics).
    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }

    /// STUB(windowserver): synthetic display state for an IOMobileFramebuffer
    /// registry entry, if any user client has touched it.
    pub fn framebuffer(&self, service_id: u64) -> Option<&FramebufferState> {
        self.framebuffers.get(&service_id)
    }

    /// All synthetic framebuffer states (for a host presenter or tests).
    pub fn framebuffers(&self) -> &BTreeMap<u64, FramebufferState> {
        &self.framebuffers
    }

    pub fn framebuffer_mut(&mut self, service_id: u64) -> &mut FramebufferState {
        self.framebuffers
            .entry(service_id)
            .or_default()
    }

    /// Drains IOMobileFramebuffer side effects in request order so the broker
    /// can mirror them into the host display sidecar.
    pub fn take_framebuffer_events(&mut self) -> Vec<FramebufferEvent> {
        std::mem::take(&mut self.framebuffer_events)
    }

    /// Synthetic AppleDisplayManager state for a service, if any calls have
    /// touched it.
    pub fn display_manager(&self, service_id: u64) -> Option<&display_manager::DisplayManagerState> {
        self.display_managers.get(&service_id)
    }

    /// Mutable synthetic AppleDisplayManager state for a service.
    pub fn display_manager_mut(
        &mut self,
        service_id: u64,
    ) -> &mut display_manager::DisplayManagerState {
        self.display_managers.entry(service_id).or_default()
    }

    /// Number of live notification registrations (diagnostics).
    pub fn notification_count(&self) -> usize {
        self.notifications.len()
    }

    /// Returns and drains pending synthetic notification messages.
    pub fn take_notifications(&mut self) -> Vec<PendingNotification> {
        self.pending_notifications.drain(..).collect()
    }

    /// Pending notification count without draining (diagnostics).
    pub fn pending_notification_count(&self) -> usize {
        self.pending_notifications.len()
    }

    /// Queues an IOMobileFramebuffer async-completion notification for every
    /// client of `service_id` with both a notification port and a selector-72
    /// callback registered for `notification_type`.
    pub fn post_framebuffer_notification(
        &mut self,
        service_id: u64,
        notification_type: u32,
        result: u32,
        args: &[u64],
    ) -> usize {
        let targets: Vec<u64> = self
            .connections
            .iter()
            .filter_map(|(id, conn)| {
                (conn.client == UserClientKind::IoMobileFramebuffer
                    && conn.service_id == service_id
                    && conn.notification_ports.contains_key(&notification_type)
                    && conn
                        .notification_callbacks
                        .contains_key(&notification_type))
                    .then_some(*id)
            })
            .collect();
        let mut queued = 0;
        for conn_id in targets {
            if self.queue_framebuffer_async_notification(
                conn_id,
                notification_type,
                result,
                args,
            ) {
                queued += 1;
            }
        }
        queued
    }

    /// Removes every notification registration bound to `wake_port`.
    pub fn release_wake_port(&mut self, wake_port: u32) -> usize {
        if wake_port == 0 {
            return 0;
        }
        let before = self.notifications.len();
        self.notifications
            .retain(|_, notif| notif.wake_port != wake_port);
        for conn in self.connections.values_mut() {
            conn.notification_ports
                .retain(|_, registration| registration.port != wake_port);
        }
        before.saturating_sub(self.notifications.len())
    }

    /// Removes registrations bound to any of `wake_ports`.
    pub fn release_wake_ports(&mut self, wake_ports: &[u32]) -> usize {
        let mut removed = 0;
        for port in wake_ports {
            removed += self.release_wake_port(*port);
        }
        removed
    }

    /// Drops registrations whose wake port no longer exists locally.
    pub fn prune_wake_ports(&mut self, alive: impl Fn(u32) -> bool) -> usize {
        let before = self.notifications.len();
        self.notifications
            .retain(|_, notif| notif.wake_port == 0 || alive(notif.wake_port));
        before.saturating_sub(self.notifications.len())
    }

    /// Posts a synthetic power/sleep/wake event to IOPMrootDomain clients.
    pub fn post_power_event(&mut self, event: PowerEvent) -> usize {
        let Some(root) = self.pm_root_entry() else {
            return 0;
        };
        self.event_sequence = self.event_sequence.wrapping_add(1);
        let seq = self.event_sequence;
        match event {
            PowerEvent::CanSystemSleep => {}
            PowerEvent::SystemWillSleep => {
                self.set_entry_property(root, "PowerManagementState", Value::Integer(1));
                self.set_entry_property(root, "LastSleepTime", Value::Integer(seq as i64));
                self.set_entry_property(root, "SleepType", Value::String("Normal".into()));
                let uuid = format!("00000000-0000-0000-0000-{:012x}", seq & 0xffff_ffff_ffff);
                self.set_entry_property(root, "SleepWakeUUID", Value::String(uuid));
            }
            PowerEvent::SystemWillNotSleep => {
                self.set_entry_property(root, "PowerManagementState", Value::Integer(0));
            }
            PowerEvent::SystemWillPowerOff | PowerEvent::SystemWillRestart => {}
            PowerEvent::SystemWillPowerOn => {
                self.set_entry_property(root, "PowerManagementState", Value::Integer(2));
            }
            PowerEvent::SystemHasPoweredOn => {
                self.set_entry_property(root, "PowerManagementState", Value::Integer(0));
                self.set_entry_property(root, "WakeTime", Value::Integer(seq as i64));
                self.set_entry_property(root, "LastWakeTime", Value::Integer(seq as i64));
                self.set_entry_property(root, "WakeType", Value::String("Normal".into()));
            }
            PowerEvent::DeviceWillPowerOff
            | PowerEvent::DeviceHasPoweredOn
            | PowerEvent::DeviceSignaledWakeup
            | PowerEvent::SystemCapabilityChange => {}
        }
        let message_type = event.message_type();
        self.queue_interest_message(root, message_type, 0, None)
    }

    /// Posts `kIOMessageServicePropertyChange` to clients of `entry_id`.
    pub fn post_property_change(&mut self, entry_id: u64, _property: &str) -> usize {
        self.queue_interest_message(entry_id, KIO_MESSAGE_SERVICE_PROPERTY_CHANGE, 0, None)
    }

    /// Posts `kIOMessageServiceIsTerminated` to interest and matching clients.
    pub fn post_service_terminated(&mut self, entry_id: u64) -> usize {
        let count =
            self.queue_interest_message(entry_id, KIO_MESSAGE_SERVICE_IS_TERMINATED, 0, None);
        for notif in self.notifications.values_mut() {
            if notif.service == Some(entry_id) {
                notif.terminated = true;
            }
        }
        let delivered =
            self.queue_matching_event(entry_id, KIOSERVICE_TERMINATED_NOTIFICATION_TYPE, false);
        count + delivered
    }

    /// Notifies matching notification clients that `entry_id` was published
    /// or matched. Uses the existing registry properties for matching.
    pub fn notify_new_service(&mut self, entry_id: u64) -> usize {
        self.queue_matching_event(entry_id, KIOSERVICE_PUBLISH_NOTIFICATION_TYPE, true)
            + self.queue_matching_event(entry_id, KIOSERVICE_MATCHED_NOTIFICATION_TYPE, false)
    }

    /// Updates the synthetic lid/clamshell state and notifies root domain
    /// interest clients of the property change.
    pub fn set_clamshell_state(&mut self, closed: bool) -> usize {
        let Some(root) = self.pm_root_entry() else {
            return 0;
        };
        self.set_entry_property(root, "AppleClamshellState", Value::Bool(closed));
        self.set_entry_property(root, "AppleClamshellCausesSleep", Value::Bool(closed));
        self.post_property_change(root, "AppleClamshellState")
    }

    /// Updates synthetic AC adapter / battery external power state.
    pub fn set_ac_online(&mut self, online: bool) -> usize {
        let mut delivered = 0;
        let battery_ids = self.entry_ids_by_class("AppleSmartBattery");
        for id in battery_ids {
            self.set_entry_property(id, "ExternalConnected", Value::Bool(online));
            if !online {
                self.set_entry_property(id, "IsCharging", Value::Bool(false));
            }
            self.set_entry_property(
                id,
                "FullyCharged",
                Value::Bool(online && !self.is_charging(id)),
            );
            delivered +=
                self.queue_interest_message(id, KIO_MESSAGE_SERVICE_PROPERTY_CHANGE, 0, None);
        }
        let ac_ids = self.entry_ids_by_class("AppleACAdapter");
        for id in ac_ids {
            self.set_entry_property(id, "ExternalConnected", Value::Bool(online));
            self.set_entry_property(id, "ACPresent", Value::Bool(online));
            delivered +=
                self.queue_interest_message(id, KIO_MESSAGE_SERVICE_PROPERTY_CHANGE, 0, None);
        }
        delivered
    }

    /// Updates battery capacity/charging state and posts property changes.
    pub fn set_battery_state(&mut self, current: i64, charging: bool, external: bool) -> usize {
        let mut delivered = 0;
        let battery_ids = self.entry_ids_by_class("AppleSmartBattery");
        for id in battery_ids {
            let max = self
                .registry
                .entry(id)
                .and_then(|entry| entry.properties.get("MaxCapacity"))
                .and_then(Value::as_i64)
                .unwrap_or(100);
            let clamped = current.clamp(0, max.max(1));
            self.set_entry_property(id, "CurrentCapacity", Value::Integer(clamped));
            self.set_entry_property(id, "IsCharging", Value::Bool(charging && external));
            self.set_entry_property(id, "ExternalConnected", Value::Bool(external));
            self.set_entry_property(
                id,
                "FullyCharged",
                Value::Bool(external && !charging && clamped >= max),
            );
            self.set_entry_property(id, "AtCriticalLevel", Value::Bool(clamped <= 5));
            self.set_entry_property(
                id,
                "TimeRemaining",
                Value::Integer(if charging { 60 } else { clamped.max(0) }),
            );
            self.set_entry_property(
                id,
                "Amperage",
                Value::Integer(if charging && external { 500 } else { 0 }),
            );
            delivered +=
                self.queue_interest_message(id, KIO_MESSAGE_SERVICE_PROPERTY_CHANGE, 0, None);
        }
        let ac_ids = self.entry_ids_by_class("AppleACAdapter");
        for id in ac_ids {
            self.set_entry_property(id, "ExternalConnected", Value::Bool(external));
            self.set_entry_property(id, "ACPresent", Value::Bool(external));
            self.set_entry_property(id, "IsCharging", Value::Bool(charging && external));
            delivered +=
                self.queue_interest_message(id, KIO_MESSAGE_SERVICE_PROPERTY_CHANGE, 0, None);
        }
        delivered
    }

    /// Updates a synthetic SMC key value and posts a property change on the
    /// AppleSMC service.
    pub fn set_smc_key(&mut self, key: &str, value: Vec<u8>) -> usize {
        self.smc_overrides.insert(key.to_string(), value);
        let smc_ids = self.entry_ids_by_class("AppleSMC");
        let mut delivered = 0;
        for id in smc_ids {
            delivered +=
                self.queue_interest_message(id, KIO_MESSAGE_SERVICE_PROPERTY_CHANGE, 0, None);
        }
        delivered
    }

    /// Sets a synthetic temperature reading (degrees Celsius) for common SMC
    /// temperature keys.
    pub fn set_thermal_level(&mut self, celsius: i64) -> usize {
        let clamped = celsius.clamp(-128, 127);
        let mut temperatures = Vec::new();
        let mut value = (clamped as i16 as u16).to_le_bytes().to_vec();
        value.truncate(2);
        for key in [
            "TC0P", "TC0D", "TC0E", "TC0F", "TC0H", "TC1P", "TC2P", "TA0P", "TG0P", "TM0P", "Tp0P",
            "Ts0P", "Ts1P",
        ] {
            self.smc_overrides.insert(key.to_string(), value.clone());
            temperatures.push(key);
        }
        let _ = temperatures;
        let smc_ids = self.entry_ids_by_class("AppleSMC");
        let mut delivered = 0;
        for id in smc_ids {
            delivered +=
                self.queue_interest_message(id, KIO_MESSAGE_SERVICE_PROPERTY_CHANGE, 0, None);
        }
        delivered
    }

    /// Sets a synthetic CPU load (per-mille) on every CPU service.
    pub fn set_cpu_load(&mut self, permille: u32) -> usize {
        let cpu_ids = self.entry_ids_by_class("AppleARMCPU");
        let mut delivered = 0;
        for id in cpu_ids {
            self.set_entry_property(
                id,
                "IOReportCPUUsagePermille",
                Value::Integer(i64::from(permille.min(1000))),
            );
            delivered +=
                self.queue_interest_message(id, KIO_MESSAGE_SERVICE_PROPERTY_CHANGE, 0, None);
        }
        delivered
    }

    /// Advances the synthetic event clock and posts periodic property-change
    /// events once the interval elapses.
    pub fn tick(&mut self, now_ns: u64) -> usize {
        if now_ns < self.next_periodic_ns {
            return 0;
        }
        self.next_periodic_ns = now_ns.saturating_add(PERIODIC_NOTIFICATION_INTERVAL_NS);
        if self.notifications.is_empty() {
            return 0;
        }
        self.event_sequence = self.event_sequence.wrapping_add(1);
        let mut delivered = 0;
        let root_ids = self.entry_ids_by_class("IOPMrootDomain");
        for id in root_ids {
            delivered +=
                self.queue_interest_message(id, KIO_MESSAGE_SERVICE_PROPERTY_CHANGE, 0, None);
        }
        delivered
    }

    fn alloc_port(&mut self, object: Object) -> u32 {
        loop {
            let port = self.next_port;
            self.next_port = self.next_port.wrapping_add(1);
            if self.next_port < IOKIT_PORT_BASE {
                self.next_port = IOKIT_PORT_BASE;
            }
            if port == 0 || port == u32::MAX || self.ports.contains_key(&port) {
                continue;
            }
            self.ports.insert(port, object);
            return port;
        }
    }

    fn service_port(&mut self, entry_id: u64) -> u32 {
        if let Some(&port) = self.service_ports.get(&entry_id) {
            return port;
        }
        let port = self.alloc_port(Object::Service(entry_id));
        self.service_ports.insert(entry_id, port);
        if let Some(entry) = self.registry.entry_mut(entry_id) {
            entry.retain_count = entry.retain_count.saturating_add(1);
        }
        port
    }

    fn alloc_ool(&mut self, bytes: Vec<u8>) -> u64 {
        let address = self.next_ool_address;
        self.next_ool_address = self.next_ool_address.wrapping_add(0x1000);
        self.pending_ool.insert(address, bytes);
        address
    }

    fn iter_port(&mut self, items: Vec<u64>) -> u32 {
        let id = self.next_iterator_id;
        self.next_iterator_id += 1;
        self.iterators.insert(id, IteratorState { items, index: 0 });
        self.alloc_port(Object::Iterator(id))
    }

    fn client_class(kind: UserClientKind) -> &'static str {
        match kind {
            UserClientKind::Generic => "IOUserClient",
            UserClientKind::AppleSmc => "AppleSMCUserClient",
            UserClientKind::AppleKeyStore => "AppleKeyStoreUserClient",
            UserClientKind::AppleMobileFileIntegrity => "AppleMobileFileIntegrityUserClient",
            UserClientKind::IoSurfaceRoot => "IOSurfaceRootUserClient",
            UserClientKind::IoHidSystem => "IOHIDSystemUserClient",
            UserClientKind::IoGpuDevice => iogpu::USER_CLIENT_CLASS,
            UserClientKind::IoMobileFramebuffer => "IOMobileFramebufferUserClient",
        }
    }

    fn object_class(&self, port: u32) -> Option<String> {
        match self.ports.get(&port)? {
            Object::Service(id) => self.registry.entry(*id).map(|entry| entry.class.clone()),
            Object::Iterator(_) => Some("IOIterator".to_string()),
            Object::Connection(id) => {
                let conn = self.connections.get(id)?;
                Some(Self::client_class(conn.client).to_string())
            }
            Object::Notification(_) => Some("IONotifier".to_string()),
            Object::Semaphore => Some("IOSemaphore".to_string()),
            Object::SurfaceMemoryEntry { .. } => Some("IOSurfaceMemoryEntry".to_string()),
            Object::SurfacePort { .. } => Some("IOSurface".to_string()),
        }
    }

    fn object_retain_count(&self, port: u32) -> Option<u32> {
        match self.ports.get(&port)? {
            Object::Service(id) => self
                .registry
                .entry(*id)
                .map(|entry| entry.retain_count.max(1)),
            Object::Iterator(_)
            | Object::Connection(_)
            | Object::Notification(_)
            | Object::Semaphore
            | Object::SurfaceMemoryEntry { .. }
            | Object::SurfacePort { .. } => Some(1),
        }
    }

    fn lookup_entry_port(&self, port: u32) -> Option<u64> {
        match self.ports.get(&port)? {
            Object::Service(id) => Some(*id),
            _ => None,
        }
    }

    fn lookup_iterator(&self, port: u32) -> Option<u64> {
        match self.ports.get(&port)? {
            Object::Iterator(id) => Some(*id),
            _ => None,
        }
    }

    fn lookup_connection(&self, port: u32) -> Option<u64> {
        match self.ports.get(&port)? {
            Object::Connection(id) => Some(*id),
            _ => None,
        }
    }

    // -- synthetic notification/event helpers --------------------------------

    /// Queues one `IOUserClient` async-completion notification for a
    /// registered IOMobileFramebuffer connection/type.
    fn queue_framebuffer_async_notification(
        &mut self,
        conn_id: u64,
        notification_type: u32,
        result: u32,
        args: &[u64],
    ) -> bool {
        let Some(conn) = self.connections.get(&conn_id) else {
            return false;
        };
        let Some(callback) = conn.notification_callbacks.get(&notification_type).copied() else {
            return false;
        };
        let Some(port) = conn.notification_ports.get(&notification_type).copied() else {
            return false;
        };
        if port.port == 0 {
            return false;
        }
        let mut reference = [0u64; NOTIFICATION_REFERENCE_WORDS];
        reference[1] = callback.callback;
        reference[2] = callback.refcon;
        let bytes = build_async_completion_notification_message(&reference, result, args);
        self.pending_notifications.push_back(PendingNotification {
            notification_id: conn_id,
            wake_port: port.port,
            notification_type: format!("IOMobileFramebuffer:{notification_type}"),
            message_type: KIO_ASYNC_COMPLETION_NOTIFICATION_TYPE,
            message_argument: args.first().copied().unwrap_or(0),
            reference: reference.to_vec(),
            provider_port: None,
            bytes,
        });
        true
    }

    /// Emits the initial hotplug/display-connected event once each client
    /// has both a type-0 notification port and selector-72 callback.
    fn maybe_queue_framebuffer_hotplug(&mut self, service_id: u64) -> usize {
        let targets: Vec<u64> = self
            .connections
            .iter()
            .filter_map(|(id, conn)| {
                (conn.client == UserClientKind::IoMobileFramebuffer
                    && conn.service_id == service_id
                    && !conn.hotplug_notified
                    && conn
                        .notification_ports
                        .contains_key(&iomfb::notify::HOTPLUG_DETECT)
                    && conn
                        .notification_callbacks
                        .contains_key(&iomfb::notify::HOTPLUG_DETECT))
                    .then_some(*id)
            })
            .collect();
        let mut queued = 0;
        for conn_id in targets {
            if self.queue_framebuffer_async_notification(
                conn_id,
                iomfb::notify::HOTPLUG_DETECT,
                0,
                &[1, 0],
            ) {
                if let Some(conn) = self.connections.get_mut(&conn_id) {
                    conn.hotplug_notified = true;
                }
                queued += 1;
            }
        }
        queued
    }

    fn pm_root_entry(&self) -> Option<u64> {
        self.registry
            .entries()
            .iter()
            .find(|entry| entry.class == "IOPMrootDomain")
            .map(|entry| entry.id)
    }

    fn entry_ids_by_class(&self, class: &str) -> Vec<u64> {
        self.registry
            .entries()
            .iter()
            .filter(|entry| entry.class == class)
            .map(|entry| entry.id)
            .collect()
    }

    fn set_entry_property(&mut self, entry_id: u64, key: &str, value: Value) {
        if let Some(entry) = self.registry.entry_mut(entry_id) {
            entry.properties.insert(key.to_string(), value);
        }
    }

    fn is_charging(&self, entry_id: u64) -> bool {
        self.registry
            .entry(entry_id)
            .and_then(|entry| entry.properties.get("IsCharging"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    fn queue_interest_message(
        &mut self,
        service: u64,
        message_type: u32,
        argument: u64,
        _filter: Option<&str>,
    ) -> usize {
        let targets: Vec<InterestTarget> = self
            .notifications
            .iter()
            .filter(|(_, notif)| {
                notif.service == Some(service) && !notif.terminated && notif.wake_port != 0
            })
            .map(|(id, notif)| {
                (
                    *id,
                    notif.wake_port,
                    notif.notification_type.clone(),
                    notif.reference.clone(),
                )
            })
            .collect();
        if targets.is_empty() {
            return 0;
        }
        let provider_port = self.service_port(service);
        let mut delivered = 0;
        for (notification_id, wake_port, notification_type, reference) in targets {
            let bytes = build_interest_notification_message(
                &reference,
                message_type,
                argument,
                provider_port,
            );
            self.pending_notifications.push_back(PendingNotification {
                notification_id,
                wake_port,
                notification_type,
                message_type,
                message_argument: argument,
                reference,
                provider_port: Some(provider_port),
                bytes,
            });
            delivered += 1;
        }
        delivered
    }

    fn matching_notification_accepts(notification_type: &str, event_type: u32) -> bool {
        match event_type {
            KIOSERVICE_PUBLISH_NOTIFICATION_TYPE => matches!(
                notification_type,
                "IOServicePublish" | "IOFirstPublishNotification" | "IOServiceFirstPublish"
            ),
            KIOSERVICE_MATCHED_NOTIFICATION_TYPE => matches!(
                notification_type,
                NOTIFICATION_MATCHED | NOTIFICATION_FIRST_MATCH
            ),
            KIOSERVICE_TERMINATED_NOTIFICATION_TYPE => matches!(
                notification_type,
                NOTIFICATION_TERMINATED | "IOServiceWillTerminate"
            ),
            _ => false,
        }
    }

    fn queue_matching_event(&mut self, entry_id: u64, event_type: u32, _publish: bool) -> usize {
        if self.registry.entry(entry_id).is_none() {
            return 0;
        }
        let candidates: Vec<MatchingTarget> = self
            .notifications
            .iter()
            .filter_map(|(id, notif)| {
                let matching = notif.matching.as_ref()?;
                if notif.terminated
                    || !Self::matching_notification_accepts(&notif.notification_type, event_type)
                {
                    return None;
                }
                Some((
                    *id,
                    notif.wake_port,
                    notif.notification_type.clone(),
                    notif.reference.clone(),
                    matching.clone(),
                    notif.armed,
                    notif.matched_once,
                ))
            })
            .collect();
        let mut delivered = 0;
        for (id, wake_port, notification_type, reference, matching, armed, matched_once) in
            candidates
        {
            if !self.registry.entry_matches(entry_id, &matching) {
                continue;
            }
            if notification_type == NOTIFICATION_FIRST_MATCH && matched_once {
                continue;
            }
            let mut ping = false;
            if let Some(notif) = self.notifications.get_mut(&id) {
                notif.matches.push_back(entry_id);
                notif.matched_once = true;
                if event_type == KIOSERVICE_TERMINATED_NOTIFICATION_TYPE {
                    notif.terminated = true;
                }
                ping = armed && notif.wake_port != 0;
            }
            if ping {
                let bytes = build_matching_notification_message(event_type, &reference);
                self.pending_notifications.push_back(PendingNotification {
                    notification_id: id,
                    wake_port,
                    notification_type,
                    message_type: event_type,
                    message_argument: 0,
                    reference,
                    provider_port: None,
                    bytes,
                });
                delivered += 1;
            }
        }
        delivered
    }

    fn initial_matching_services(
        &self,
        notification_type: &str,
        matching: &Dictionary,
    ) -> VecDeque<u64> {
        let publish = matches!(
            notification_type,
            "IOServicePublish" | "IOFirstPublishNotification" | "IOServiceFirstPublish"
        );
        let matched = matches!(
            notification_type,
            NOTIFICATION_MATCHED | NOTIFICATION_FIRST_MATCH
        );
        if !publish && !matched {
            return VecDeque::new();
        }
        let mut ids = self.registry.matching_services(matching);
        if notification_type == NOTIFICATION_FIRST_MATCH {
            ids.truncate(1);
        }
        ids.into()
    }

    // -- MIG entry point ----------------------------------------------------

    /// Handles one IOKit MIG request (full Mach message bytes) and returns
    /// the reply message bytes. Never panics on malformed input.
    pub fn handle_mig(&mut self, request: &[u8]) -> Vec<u8> {
        self.handle_mig_with_ool(request, &[])
    }

    /// Like [`Iokit::handle_mig`], with contents of out-of-line input
    /// descriptors supplied in descriptor order (for `*_ool` MIG routines).
    pub fn handle_mig_with_ool(&mut self, request: &[u8], ool_inputs: &[Vec<u8>]) -> Vec<u8> {
        let Some(header) = parse_header(request) else {
            return Vec::new();
        };
        let req_id = header.id as u32;
        if !(IOKIT_MIG_FIRST..=IOKIT_MIG_LAST).contains(&req_id) {
            return simple_error(req_id, MIG_BAD_ID as u32);
        }
        let Some(req) = Request::parse(header, request, ool_inputs) else {
            return simple_error(req_id, KERN_FAILURE);
        };
        self.dispatch(&req)
    }

    fn dispatch(&mut self, req: &Request<'_>) -> Vec<u8> {
        let id = req.header.id as u32;
        let remote = req.header.remote;
        let reply = match id {
            2800 => self.io_object_get_class(id, remote, req),
            2801 => self.io_object_conforms_to(id, remote, req),
            2802 => self.io_iterator_next(id, remote, req),
            2803 => self.io_iterator_reset(id, remote, req),
            2804 => self.io_service_get_matching_services(id, req, false),
            2805 => self.io_registry_entry_get_property(id, remote, req),
            2806 => self.io_registry_create_iterator(id, req),
            2807 | 2808 => {
                // enter_entry / exit_entry
                if self.lookup_iterator(remote).is_some() {
                    simple_ok(id, &[])
                } else {
                    simple_error(id, KIORETURN_BAD_ARGUMENT)
                }
            }
            2809 => self.io_registry_entry_from_path(id, req),
            2810 => self.io_registry_entry_get_name(id, remote, req),
            2811 => self.io_registry_entry_get_properties(id, remote, req),
            2812 => self.io_registry_entry_get_property_bytes(id, remote, req),
            2813 => self.io_registry_entry_get_child_iterator(id, remote, req),
            2814 => self.io_registry_entry_get_parent_iterator(id, remote, req),
            2816 => self.io_service_close(id, remote, req),
            2817 => self.io_connect_get_service(id, remote, req),
            2818 => self.io_connect_set_notification_port(id, remote, req),
            2819 => self.io_connect_map_memory(id, remote, req),
            2820 => self.io_connect_add_client(id, remote, req),
            2821 => self.io_connect_set_properties(id, remote, req),
            2822..=2825 => self.io_connect_method_legacy(id, remote, req, (id - 2822) as u8),
            2826 => self.io_registry_entry_get_path(id, remote, req),
            2827 => self.io_registry_get_root_entry(id, req),
            2828 => self.io_registry_entry_set_properties(id, remote, req),
            2829 => self.io_registry_entry_in_plane(id, remote, req),
            2830 => self.io_object_get_retain_count(id, remote, req),
            2831 => self.io_service_get_busy_state(id, remote, req),
            2832 => self.io_service_wait_quiet(id, remote, req),
            2833 => self.io_registry_entry_create_iterator(id, remote, req),
            2834 => self.io_iterator_is_valid(id, remote, req),
            2836..=2841 => simple_error(id, KIORETURN_NOT_PRIVILEGED),
            2842 => self.io_service_request_probe(id, remote, req),
            2843 => self.io_registry_entry_get_name_in_plane(id, remote, req),
            2844 => self.io_service_match_property_table(id, remote, req, false),
            2845..=2848 => self.io_async_method_legacy(id, remote, req, (id - 2845) as u8),
            2849 => self.io_service_add_notification(id, req, false, false),
            2850 => self.io_service_add_interest_notification(id, req),
            2851 => simple_ok(id, &[]),
            2852 => self.io_connect_get_notification_semaphore(id, remote, req),
            2853 => self.io_connect_unmap_memory_from_task(id, remote, req),
            2854 => self.io_registry_entry_get_location_in_plane(id, remote, req),
            2855 => self.io_registry_entry_get_property_recursively(id, remote, req),
            2856 => self.io_service_get_state(id, remote, req),
            2857 => self.io_service_get_matching_ool(id, req, false),
            2858 => self.io_service_match_property_table_ool(id, remote, req),
            2859 => self.io_service_add_notification_ool(id, req),
            2860 => self.io_object_get_superclass(id, req),
            2861 => self.io_object_get_bundle_identifier(id, req),
            2862 => self.io_service_open_extended(id, remote, req),
            2863 => self.io_connect_map_memory_into_task(id, remote, req),
            2864 => self.io_connect_unmap_memory_from_task(id, remote, req),
            2865 => self.io_connect_method(id, remote, req, false),
            2866 => self.io_connect_async_method(id, remote, req),
            2867 => self.io_connect_set_notification_port(id, remote, req),
            2868 => self.io_service_add_notification(id, req, false, false),
            2869 => self.io_service_add_interest_notification(id, req),
            2870 => self.io_service_add_notification_ool(id, req),
            2871 => self.io_registry_entry_get_registry_entry_id(id, remote, req),
            2872 => self.io_connect_method(id, remote, req, true),
            2873 => self.io_service_get_matching_services(id, req, true),
            2874 => self.io_service_get_matching_ool(id, req, true),
            2875 => self.io_service_get_authorization_id(id, remote, req),
            2876 => self.io_service_set_authorization_id(id, remote, req),
            2877 => {
                let mut ud = Vec::with_capacity(8);
                put_u64(&mut ud, IOKIT_SERVER_VERSION);
                simple_ok(id, &ud)
            }
            2878 => self.io_registry_entry_get_properties_bin(id, remote, req),
            2879 => self.io_registry_entry_get_property_bin(id, remote, req),
            2880 => self.io_service_get_matching_services(id, req, false),
            2881 => self.io_service_get_matching_services(id, req, false),
            2882 => self.io_service_match_property_table(id, remote, req, true),
            2883 | 2884 => self.io_service_add_notification(id, req, true, id == 2884),
            2885 => self.io_registry_entry_get_path_ool(id, remote, req),
            2886 => self.io_registry_entry_from_path_ool(id, req),
            2887 => self.io_device_tree_entry_exists_with_name(id, req),
            2888 => self.io_registry_entry_get_properties_bin_buf(id, remote, req),
            2889 => self.io_registry_entry_get_property_bin_buf(id, remote, req),
            2890 => self.io_service_wait_quiet(id, remote, req),
            _ => simple_error(id, MIG_BAD_ID as u32),
        };
        if iokit_trace_enabled() {
            let ret = if reply.len() >= 36 {
                u32::from_le_bytes(reply[32..36].try_into().unwrap())
            } else {
                0
            };
            iokit_trace(format_args!(
                "mig id={id} remote={remote:#x} reply_len={} ret={ret:#x}",
                reply.len()
            ));
        }
        reply
    }

    // -- object / registry introspection ------------------------------------

    fn io_object_get_class(&mut self, id: u32, remote: u32, _req: &Request<'_>) -> Vec<u8> {
        match self.object_class(remote) {
            Some(class) => cstring_ok(id, &class, 128),
            None => simple_error(id, KIORETURN_BAD_ARGUMENT),
        }
    }

    fn io_object_conforms_to(&mut self, id: u32, remote: u32, req: &Request<'_>) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(class_name) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(object_class) = self.object_class(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let conforms = self.registry.class_conforms(&object_class, &class_name);
        let mut ud = Vec::with_capacity(4);
        put_u32(&mut ud, u32::from(conforms));
        simple_ok(id, &ud)
    }

    fn io_iterator_next(&mut self, id: u32, remote: u32, _req: &Request<'_>) -> Vec<u8> {
        let next = if let Some(iter_id) = self.lookup_iterator(remote) {
            let Some(iter) = self.iterators.get_mut(&iter_id) else {
                return simple_error(id, KIORETURN_BAD_ARGUMENT);
            };
            if iter.index < iter.items.len() {
                let item = iter.items[iter.index];
                iter.index += 1;
                Some(item)
            } else {
                None
            }
        } else if let Some(Object::Notification(notif_id)) = self.ports.get(&remote).cloned() {
            match self.notifications.get_mut(&notif_id) {
                Some(notif) => match notif.matches.pop_front() {
                    Some(entry) => Some(entry),
                    None => {
                        notif.armed = true;
                        None
                    }
                },
                None => return simple_error(id, KIORETURN_BAD_ARGUMENT),
            }
        } else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        match next {
            Some(entry_id) => {
                let port = self.service_port(entry_id);
                complex_ok(id, &[OutDesc::Port { name: port }], None)
            }
            None => simple_error(id, KIORETURN_NO_DEVICE),
        }
    }

    fn io_iterator_reset(&mut self, id: u32, remote: u32, _req: &Request<'_>) -> Vec<u8> {
        if let Some(iter_id) = self.lookup_iterator(remote) {
            if let Some(iter) = self.iterators.get_mut(&iter_id) {
                iter.index = 0;
            }
            return simple_ok(id, &[]);
        }
        if let Some(Object::Notification(notif_id)) = self.ports.get(&remote).cloned()
            && let Some(notif) = self.notifications.get_mut(&notif_id)
        {
            notif.armed = false;
            return simple_ok(id, &[]);
        }
        simple_error(id, KIORETURN_BAD_ARGUMENT)
    }

    fn io_iterator_is_valid(&mut self, id: u32, remote: u32, _req: &Request<'_>) -> Vec<u8> {
        let valid = self.lookup_iterator(remote).is_some()
            || matches!(self.ports.get(&remote), Some(Object::Notification(_)));
        let mut ud = Vec::with_capacity(4);
        put_u32(&mut ud, u32::from(valid));
        simple_ok(id, &ud)
    }

    fn io_object_get_retain_count(&mut self, id: u32, remote: u32, _req: &Request<'_>) -> Vec<u8> {
        match self.object_retain_count(remote) {
            Some(count) => {
                let mut ud = Vec::with_capacity(4);
                put_u32(&mut ud, count);
                simple_ok(id, &ud)
            }
            None => simple_error(id, KIORETURN_BAD_ARGUMENT),
        }
    }

    fn io_registry_entry_get_name(&mut self, id: u32, remote: u32, _req: &Request<'_>) -> Vec<u8> {
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some(entry) = self.registry.entry(entry_id) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        cstring_ok(id, &entry.name.clone(), 128)
    }

    fn io_registry_entry_get_name_in_plane(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(plane) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let plane = if plane.is_empty() {
            IOSERVICE_PLANE.to_string()
        } else {
            plane
        };
        if !self.registry.in_plane(entry_id, &plane) {
            return simple_error(id, KIORETURN_NOT_FOUND);
        }
        let Some(entry) = self.registry.entry(entry_id) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        cstring_ok(id, &entry.name.clone(), 128)
    }

    fn io_registry_entry_get_location_in_plane(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(plane) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let plane = if plane.is_empty() {
            IOSERVICE_PLANE.to_string()
        } else {
            plane
        };
        if !self.registry.in_plane(entry_id, &plane) {
            return simple_error(id, KIORETURN_NOT_FOUND);
        }
        let Some(entry) = self.registry.entry(entry_id) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        cstring_ok(id, entry.location.as_deref().unwrap_or(""), 128)
    }

    fn io_registry_entry_get_path(&mut self, id: u32, remote: u32, req: &Request<'_>) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(plane) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let plane = if plane.is_empty() {
            IOSERVICE_PLANE.to_string()
        } else {
            plane
        };
        let Some(path) = self.registry.path_in_plane(entry_id, &plane) else {
            return simple_error(id, KIORETURN_NOT_FOUND);
        };
        cstring_ok(id, &path, 512)
    }

    fn io_registry_entry_get_path_ool(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(plane) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let plane = if plane.is_empty() {
            IOSERVICE_PLANE.to_string()
        } else {
            plane
        };
        let Some(path) = self.registry.path_in_plane(entry_id, &plane) else {
            return simple_error(id, KIORETURN_NOT_FOUND);
        };
        let bytes = path.into_bytes();
        let ool_len = bytes.len() as u32;
        let address = self.alloc_ool(bytes.clone());
        let mut cbytes = bytes.clone();
        cbytes.push(0);
        let mut ud = Vec::new();
        put_u32(&mut ud, 0); // pathOffset
        put_u32(&mut ud, cbytes.len() as u32); // pathCnt
        push_padded(&mut ud, &cbytes);
        put_u32(&mut ud, ool_len); // path_oolCnt
        complex_ok(
            id,
            &[OutDesc::Ool {
                address,
                size: ool_len,
            }],
            Some(&ud),
        )
    }

    fn io_registry_entry_in_plane(&mut self, id: u32, remote: u32, req: &Request<'_>) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(plane) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let plane = if plane.is_empty() {
            IOSERVICE_PLANE.to_string()
        } else {
            plane
        };
        let in_plane = self.registry.in_plane(entry_id, &plane);
        let mut ud = Vec::with_capacity(4);
        put_u32(&mut ud, u32::from(in_plane));
        simple_ok(id, &ud)
    }

    fn io_registry_entry_get_registry_entry_id(
        &mut self,
        id: u32,
        remote: u32,
        _req: &Request<'_>,
    ) -> Vec<u8> {
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let mut ud = Vec::with_capacity(8);
        put_u64(&mut ud, entry_id);
        simple_ok(id, &ud)
    }

    fn io_registry_get_root_entry(&mut self, id: u32, _req: &Request<'_>) -> Vec<u8> {
        let Some(root) = self.registry.root_entry() else {
            return simple_error(id, KIORETURN_NOT_FOUND);
        };
        let port = self.service_port(root);
        complex_ok(id, &[OutDesc::Port { name: port }], None)
    }

    fn io_registry_entry_from_path(&mut self, id: u32, req: &Request<'_>) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(path) = r.cstring(512) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(entry_id) = self.registry.entry_from_path(&path) else {
            return simple_error(id, KIORETURN_NOT_FOUND);
        };
        let port = self.service_port(entry_id);
        complex_ok(id, &[OutDesc::Port { name: port }], None)
    }

    fn io_registry_create_iterator(&mut self, id: u32, req: &Request<'_>) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(plane) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let _options = r.u32().unwrap_or(0);
        let plane = if plane.is_empty() {
            IOSERVICE_PLANE.to_string()
        } else {
            plane
        };
        if self.registry.plane_roots(&plane).is_empty() {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        }
        let ids = self.registry.entries_in_plane(&plane);
        let port = self.iter_port(ids);
        complex_ok(id, &[OutDesc::Port { name: port }], None)
    }

    fn io_registry_entry_create_iterator(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(plane) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let options = r.u32().unwrap_or(0);
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let plane = if plane.is_empty() {
            IOSERVICE_PLANE.to_string()
        } else {
            plane
        };
        if !self.registry.in_plane(entry_id, &plane) {
            return simple_error(id, KIORETURN_NOT_FOUND);
        }
        let ids = if options & 1 != 0 {
            self.registry.descendants_in_plane(entry_id, &plane)
        } else if options & 2 != 0 {
            self.registry.parent_chain(entry_id, &plane)
        } else {
            self.registry.children_in_plane(entry_id, &plane)
        };
        let port = self.iter_port(ids);
        complex_ok(id, &[OutDesc::Port { name: port }], None)
    }

    fn io_registry_entry_get_child_iterator(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(plane) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let plane = if plane.is_empty() {
            IOSERVICE_PLANE.to_string()
        } else {
            plane
        };
        let ids = self.registry.children_in_plane(entry_id, &plane);
        let port = self.iter_port(ids);
        complex_ok(id, &[OutDesc::Port { name: port }], None)
    }

    fn io_registry_entry_get_parent_iterator(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(plane) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let plane = if plane.is_empty() {
            IOSERVICE_PLANE.to_string()
        } else {
            plane
        };
        let ids = self.registry.parent_chain(entry_id, &plane);
        let port = self.iter_port(ids);
        complex_ok(id, &[OutDesc::Port { name: port }], None)
    }

    // -- matching / properties ----------------------------------------------

    fn io_service_get_matching_services(
        &mut self,
        id: u32,
        req: &Request<'_>,
        string_mode: bool,
    ) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let matching = if string_mode {
            // io_service_get_matching_service: io_string_t c_string
            let Some(s) = r.cstring(512) else {
                return simple_error(id, KERN_FAILURE);
            };
            s.into_bytes()
        } else if id == 2880 || id == 2881 || id == 2882 || id == 2884 {
            // *_bin: io_struct_inband_t (count + compact bytes)
            let Some(bytes) = r.inband_array(4096) else {
                return simple_error(id, KERN_FAILURE);
            };
            bytes.to_vec()
        } else {
            // io_service_get_matching_services (2804): io_string_t c_string
            let Some(s) = r.cstring(512) else {
                return simple_error(id, KERN_FAILURE);
            };
            s.into_bytes()
        };
        let dict = match parse_matching(&matching) {
            Ok(dict) => dict,
            Err(err) => return simple_error(id, err),
        };
        if id == 2873 || id == 2880 {
            match self.registry.matching_service(&dict) {
                Some(entry_id) => {
                    let port = self.service_port(entry_id);
                    complex_ok(id, &[OutDesc::Port { name: port }], None)
                }
                None => simple_error(id, KIORETURN_NOT_FOUND),
            }
        } else {
            let ids = self.registry.matching_services(&dict);
            let port = self.iter_port(ids);
            complex_ok(id, &[OutDesc::Port { name: port }], None)
        }
    }

    fn io_service_match_property_table(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
        bin: bool,
    ) -> Vec<u8> {
        let dict = match self.parse_matching_arg(req, bin) {
            Ok(dict) => dict,
            Err(reply) => return reply,
        };
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let matches = self.registry.entry_matches(entry_id, &dict);
        let mut ud = Vec::with_capacity(4);
        put_u32(&mut ud, u32::from(matches));
        simple_ok(id, &ud)
    }

    fn parse_matching_arg(&self, req: &Request<'_>, bin: bool) -> Result<Dictionary, Vec<u8>> {
        let id = req.header.id as u32;
        let Some((_h, data)) = req.header_and_inline() else {
            return Err(simple_error(id, KERN_FAILURE));
        };
        let mut r = Reader::new(data);
        let matching = if bin {
            let Some(bytes) = r.inband_array(4096) else {
                return Err(simple_error(id, KERN_FAILURE));
            };
            bytes.to_vec()
        } else {
            let Some(s) = r.cstring(512) else {
                return Err(simple_error(id, KERN_FAILURE));
            };
            s.into_bytes()
        };
        parse_matching(&matching).map_err(|err| simple_error(id, err))
    }

    fn io_service_get_matching_ool(&mut self, id: u32, req: &Request<'_>, single: bool) -> Vec<u8> {
        let Some(bytes) = req.ool_blobs.first().filter(|b| !b.is_empty()) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let dict = match parse_matching(bytes) {
            Ok(dict) => dict,
            Err(err) => return simple_error(id, err),
        };
        let mut result = Vec::with_capacity(4);
        put_u32(&mut result, 0);
        if single {
            match self.registry.matching_service(&dict) {
                Some(entry_id) => {
                    let port = self.service_port(entry_id);
                    complex_ok(id, &[OutDesc::Port { name: port }], Some(&result))
                }
                None => simple_error(id, KIORETURN_NOT_FOUND),
            }
        } else {
            let ids = self.registry.matching_services(&dict);
            let port = self.iter_port(ids);
            complex_ok(id, &[OutDesc::Port { name: port }], Some(&result))
        }
    }

    fn io_service_match_property_table_ool(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some(bytes) = req.ool_blobs.first().filter(|b| !b.is_empty()) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let dict = match parse_matching(bytes) {
            Ok(dict) => dict,
            Err(err) => return simple_error(id, err),
        };
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let matches = self.registry.entry_matches(entry_id, &dict);
        let mut ud = Vec::with_capacity(8);
        put_u32(&mut ud, 0); // result
        put_u32(&mut ud, u32::from(matches));
        simple_ok(id, &ud)
    }

    fn io_service_add_notification_ool(&mut self, id: u32, req: &Request<'_>) -> Vec<u8> {
        let Some(matching_bytes) = req.ool_blobs.first().filter(|b| !b.is_empty()) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let matching = match parse_matching(matching_bytes) {
            Ok(dict) => dict,
            Err(err) => return simple_error(id, err),
        };
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(notification_type) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(reference_cnt) = r.u32() else {
            return simple_error(id, KERN_FAILURE);
        };
        if reference_cnt > 8 {
            return simple_error(id, KERN_FAILURE);
        }
        let mut reference = Vec::new();
        for _ in 0..reference_cnt {
            let Some(value) = r.u64() else {
                return simple_error(id, KERN_FAILURE);
            };
            reference.push(value);
        }
        let wake_port = req
            .port_descriptor(0)
            .map(|(name, _disp)| name)
            .unwrap_or(0);
        let matches = self.initial_matching_services(&notification_type, &matching);
        let matched_once = !matches.is_empty();
        let notif_id = self.next_notification_id;
        self.next_notification_id += 1;
        self.notifications.insert(
            notif_id,
            NotificationState {
                notification_type,
                matching: Some(matching),
                wake_port,
                reference,
                service: None,
                matches,
                armed: false,
                matched_once,
                terminated: false,
            },
        );
        let port = self.alloc_port(Object::Notification(notif_id));
        let mut result = Vec::with_capacity(4);
        put_u32(&mut result, 0);
        complex_ok(id, &[OutDesc::Port { name: port }], Some(&result))
    }

    fn io_registry_entry_from_path_ool(&mut self, id: u32, req: &Request<'_>) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let mut path = r.cstring(4096).unwrap_or_default();
        if path.is_empty()
            && let Some(bytes) = req.ool_blobs.first()
        {
            let trimmed = match bytes.iter().position(|b| *b == 0) {
                Some(nul) => &bytes[..nul],
                None => bytes.as_slice(),
            };
            path = String::from_utf8_lossy(trimmed).into_owned();
        }
        let Some(entry_id) = self.registry.entry_from_path(&path) else {
            return simple_error(id, KIORETURN_NOT_FOUND);
        };
        let port = self.service_port(entry_id);
        let mut result = Vec::with_capacity(4);
        put_u32(&mut result, 0);
        complex_ok(id, &[OutDesc::Port { name: port }], Some(&result))
    }

    fn find_property(
        &self,
        entry_id: u64,
        plane: &str,
        property: &str,
        recursive: bool,
    ) -> Option<&Value> {
        let entry = self.registry.entry(entry_id)?;
        if let Some(value) = entry.properties.get(property) {
            return Some(value);
        }
        if recursive {
            let plane = if plane.is_empty() {
                IOSERVICE_PLANE
            } else {
                plane
            };
            for parent in self.registry.parent_chain(entry_id, plane) {
                if let Some(value) = self
                    .registry
                    .entry(parent)
                    .and_then(|e| e.properties.get(property))
                {
                    return Some(value);
                }
            }
        }
        None
    }

    fn io_registry_entry_get_property(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(name) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some(value) = self.find_property(entry_id, "", &name, false).cloned() else {
            return simple_error(id, KIORETURN_NOT_FOUND);
        };
        let bytes = plist::to_xml(&value).into_bytes();
        let len = bytes.len() as u32;
        let address = self.alloc_ool(bytes);
        let mut ud = Vec::with_capacity(4);
        put_u32(&mut ud, len);
        complex_ok(id, &[OutDesc::Ool { address, size: len }], Some(&ud))
    }

    fn io_registry_entry_get_property_bin(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(plane) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(name) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let options = r.u32().unwrap_or(0);
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let recursive = options & 1 != 0;
        let Some(value) = self
            .find_property(entry_id, &plane, &name, recursive)
            .cloned()
        else {
            return simple_error(id, KIORETURN_NOT_FOUND);
        };
        let bytes = plist::to_osserialize(&value);
        let len = bytes.len() as u32;
        let address = self.alloc_ool(bytes);
        let mut ud = Vec::with_capacity(4);
        put_u32(&mut ud, len);
        complex_ok(id, &[OutDesc::Ool { address, size: len }], Some(&ud))
    }

    fn io_registry_entry_get_properties(
        &mut self,
        id: u32,
        remote: u32,
        _req: &Request<'_>,
    ) -> Vec<u8> {
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some(entry) = self.registry.entry(entry_id) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let bytes = plist::to_xml(&Value::Dictionary(entry.properties.clone())).into_bytes();
        let len = bytes.len() as u32;
        let address = self.alloc_ool(bytes);
        let mut ud = Vec::with_capacity(4);
        put_u32(&mut ud, len);
        complex_ok(id, &[OutDesc::Ool { address, size: len }], Some(&ud))
    }

    fn io_registry_entry_get_properties_bin(
        &mut self,
        id: u32,
        remote: u32,
        _req: &Request<'_>,
    ) -> Vec<u8> {
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some(entry) = self.registry.entry(entry_id) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let dict = entry.properties.clone();
        let bytes = plist::to_osserialize(&Value::Dictionary(dict));
        let len = bytes.len() as u32;
        let address = self.alloc_ool(bytes);
        let mut ud = Vec::with_capacity(4);
        put_u32(&mut ud, len);
        complex_ok(id, &[OutDesc::Ool { address, size: len }], Some(&ud))
    }

    fn io_registry_entry_get_properties_bin_buf(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let _buf = r.u64().unwrap_or(0);
        let _bufsize = r.u64().unwrap_or(0);
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some(entry) = self.registry.entry(entry_id) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let bytes = plist::to_osserialize(&Value::Dictionary(entry.properties.clone()));
        let len = bytes.len() as u32;
        let address = self.alloc_ool(bytes);
        let mut ud = Vec::new();
        put_u64(&mut ud, 0); // bufsize not filled in-band
        put_u32(&mut ud, len);
        complex_ok(id, &[OutDesc::Ool { address, size: len }], Some(&ud))
    }

    fn io_registry_entry_get_property_bin_buf(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(plane) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(name) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let options = r.u32().unwrap_or(0);
        let _buf = r.u64().unwrap_or(0);
        let _bufsize = r.u64().unwrap_or(0);
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some(value) = self
            .find_property(entry_id, &plane, &name, options & 1 != 0)
            .cloned()
        else {
            return simple_error(id, KIORETURN_NOT_FOUND);
        };
        let bytes = plist::to_osserialize(&value);
        let len = bytes.len() as u32;
        let address = self.alloc_ool(bytes);
        let mut ud = Vec::new();
        put_u64(&mut ud, 0);
        put_u32(&mut ud, len);
        complex_ok(id, &[OutDesc::Ool { address, size: len }], Some(&ud))
    }

    fn io_registry_entry_get_property_bytes(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(name) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some(value) = self.find_property(entry_id, "", &name, false).cloned() else {
            return simple_error(id, KIORETURN_NO_RESOURCES);
        };
        let Some(bytes) = property_raw_bytes(&value) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        if bytes.len() > 4096 {
            return simple_error(id, KIORETURN_MESSAGE_TOO_LARGE);
        }
        let mut ud = Vec::with_capacity(4 + bytes.len().div_ceil(4) * 4);
        put_u32(&mut ud, bytes.len() as u32);
        push_padded(&mut ud, &bytes);
        simple_ok(id, &ud)
    }

    fn io_registry_entry_get_property_recursively(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(plane) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(name) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let _options = r.u32().unwrap_or(0);
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let plane = if plane.is_empty() {
            IOSERVICE_PLANE.to_string()
        } else {
            plane
        };
        let chain = if plane.is_empty() {
            vec![entry_id]
        } else {
            self.registry
                .parent_chain(entry_id, &plane)
                .into_iter()
                .collect::<Vec<_>>()
        };
        let mut value = self
            .registry
            .entry(entry_id)
            .and_then(|e| e.properties.get(&name))
            .cloned();
        if value.is_none() {
            for ancestor in chain {
                if let Some(v) = self
                    .registry
                    .entry(ancestor)
                    .and_then(|e| e.properties.get(&name))
                {
                    value = Some(v.clone());
                    break;
                }
            }
        }
        let Some(value) = value else {
            return simple_error(id, KIORETURN_NOT_FOUND);
        };
        let bytes = plist::to_xml(&value).into_bytes();
        let len = bytes.len() as u32;
        let address = self.alloc_ool(bytes);
        let mut ud = Vec::with_capacity(4);
        put_u32(&mut ud, len);
        complex_ok(id, &[OutDesc::Ool { address, size: len }], Some(&ud))
    }

    fn io_registry_entry_set_properties(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        if self.lookup_entry_port(remote).is_none() {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        }
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let _cnt = r.u32().unwrap_or(0);
        let mut ud = Vec::with_capacity(4);
        put_u32(&mut ud, KIORETURN_SUCCESS);
        simple_ok(id, &ud)
    }

    fn io_service_get_authorization_id(
        &mut self,
        id: u32,
        remote: u32,
        _req: &Request<'_>,
    ) -> Vec<u8> {
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some(entry) = self.registry.entry(entry_id) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let mut ud = Vec::with_capacity(8);
        put_u64(&mut ud, entry.authorization_id);
        simple_ok(id, &ud)
    }

    fn io_service_set_authorization_id(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(auth_id) = r.u64() else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        if let Some(entry) = self.registry.entry_mut(entry_id) {
            entry.authorization_id = auth_id;
        }
        simple_ok(id, &[])
    }

    fn io_service_get_busy_state(&mut self, id: u32, remote: u32, _req: &Request<'_>) -> Vec<u8> {
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let busy = self
            .registry
            .entry(entry_id)
            .map(|entry| entry.busy)
            .unwrap_or(false);
        let mut ud = Vec::with_capacity(4);
        put_u32(&mut ud, u32::from(busy));
        simple_ok(id, &ud)
    }

    fn io_service_get_state(&mut self, id: u32, remote: u32, _req: &Request<'_>) -> Vec<u8> {
        let Some(entry_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let busy = self
            .registry
            .entry(entry_id)
            .map(|entry| entry.busy)
            .unwrap_or(false);
        let mut ud = Vec::with_capacity(20);
        put_u64(&mut ud, 0x10); // kIOServiceRegistered
        put_u32(&mut ud, u32::from(busy));
        put_u64(&mut ud, 0); // accumulated busy time
        simple_ok(id, &ud)
    }

    fn io_service_wait_quiet(&mut self, id: u32, remote: u32, req: &Request<'_>) -> Vec<u8> {
        if self.lookup_entry_port(remote).is_none() {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        }
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let _ = r.u32();
        let _ = r.u32();
        if req.header.id as u32 == 2890 {
            let _ = r.u32();
        }
        simple_ok(id, &[])
    }

    fn io_service_request_probe(&mut self, id: u32, remote: u32, req: &Request<'_>) -> Vec<u8> {
        if self.lookup_entry_port(remote).is_none() {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        }
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let _ = r.u32();
        simple_ok(id, &[])
    }

    fn io_object_get_superclass(&mut self, id: u32, req: &Request<'_>) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(class_name) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(superclass) = self.registry.superclass(&class_name) else {
            return simple_error(id, KIORETURN_NOT_FOUND);
        };
        cstring_ok(id, superclass, 128)
    }

    fn io_object_get_bundle_identifier(&mut self, id: u32, req: &Request<'_>) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(class_name) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        if self.registry.superclass(&class_name).is_none() && class_name != "IORegistryEntry" {
            return simple_error(id, KIORETURN_NOT_FOUND);
        }
        cstring_ok(id, "com.apple.iokit.IOKit", 128)
    }

    fn io_device_tree_entry_exists_with_name(&mut self, id: u32, req: &Request<'_>) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(name) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let exists = self
            .registry
            .entries_in_plane(IODEVICETREE_PLANE)
            .into_iter()
            .any(|entry_id| {
                self.registry
                    .entry(entry_id)
                    .is_some_and(|entry| entry.name == name)
            });
        let mut ud = Vec::with_capacity(4);
        put_u32(&mut ud, u32::from(exists));
        simple_ok(id, &ud)
    }

    // -- connections and user clients ---------------------------------------

    fn io_service_close(&mut self, id: u32, remote: u32, _req: &Request<'_>) -> Vec<u8> {
        let Some(conn_id) = self.lookup_connection(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        self.connections.remove(&conn_id);
        if self.ports.remove(&remote).is_none() {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        }
        simple_ok(id, &[])
    }

    fn io_connect_get_service(&mut self, id: u32, remote: u32, _req: &Request<'_>) -> Vec<u8> {
        let Some(conn_id) = self.lookup_connection(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some(service_id) = self.connections.get(&conn_id).map(|c| c.service_id) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let port = self.service_port(service_id);
        complex_ok(id, &[OutDesc::Port { name: port }], None)
    }

    fn io_service_open_extended(&mut self, id: u32, remote: u32, req: &Request<'_>) -> Vec<u8> {
        let Some(service_id) = self.lookup_entry_port(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some(kind) = self
            .registry
            .entry(service_id)
            .and_then(|entry| entry.user_client)
        else {
            return simple_error(id, KIORETURN_UNSUPPORTED);
        };
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let connect_type = r.u32().unwrap_or(0);
        if iokit_trace_enabled() {
            let class = self
                .registry
                .entry(service_id)
                .map(|entry| entry.class.as_str())
                .unwrap_or("?");
            iokit_trace(format_args!(
                "open service={service_id} class={class} kind={kind:?} connect_type={connect_type:#x}"
            ));
        }
        if kind == UserClientKind::IoGpuDevice {
            let subtype = connect_type & 0xffff;
            if subtype != 0 && subtype != iogpu::DEVICE_USER_CLIENT_TYPE {
                return simple_error(id, KIORETURN_BAD_ARGUMENT);
            }
        }
        if r.take(8).is_none() {
            return simple_error(id, KERN_FAILURE);
        }
        let _properties_cnt = r.u32();
        let conn_id = self.next_connection_id;
        self.next_connection_id += 1;
        self.connections.insert(
            conn_id,
            Connection {
                service_id,
                client: kind,
                notification_ports: BTreeMap::new(),
                notification_callbacks: BTreeMap::new(),
                hotplug_notified: false,
                properties: Dictionary::new(),
            },
        );
        let port = self.alloc_port(Object::Connection(conn_id));
        let mut ud = Vec::with_capacity(4);
        put_u32(&mut ud, KIORETURN_SUCCESS);
        complex_ok(id, &[OutDesc::Port { name: port }], Some(&ud))
    }

    fn io_connect_add_client(&mut self, id: u32, remote: u32, _req: &Request<'_>) -> Vec<u8> {
        if self.lookup_connection(remote).is_none() {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        }
        simple_ok(id, &[])
    }

    fn io_connect_set_properties(&mut self, id: u32, remote: u32, req: &Request<'_>) -> Vec<u8> {
        let Some(conn_id) = self.lookup_connection(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let _cnt = r.u32().unwrap_or(0);
        if let Some(conn) = self.connections.get_mut(&conn_id) {
            conn.properties.clear();
        }
        let mut ud = Vec::with_capacity(4);
        put_u32(&mut ud, KIORETURN_SUCCESS);
        simple_ok(id, &ud)
    }

    fn io_connect_set_notification_port(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some(conn_id) = self.lookup_connection(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let notification_type = r.u32().unwrap_or(0);
        let reference = r.u64().unwrap_or(0);
        let port_name = req
            .port_descriptor(0)
            .map(|(name, _disp)| name)
            .unwrap_or(0);
        let mut framebuffer_service = None;
        if let Some(conn) = self.connections.get_mut(&conn_id) {
            if port_name == 0 {
                conn.notification_ports.remove(&notification_type);
            } else {
                conn.notification_ports.insert(
                    notification_type,
                    ConnectionNotificationPort {
                        port: port_name,
                        reference,
                    },
                );
            }
            if conn.client == UserClientKind::IoMobileFramebuffer {
                framebuffer_service = Some(conn.service_id);
            }
        }
        if let Some(service_id) = framebuffer_service {
            self.maybe_queue_framebuffer_hotplug(service_id);
        }
        simple_ok(id, &[])
    }

    fn io_connect_get_notification_semaphore(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        if self.lookup_connection(remote).is_none() {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        }
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let _notification_type = r.u32().unwrap_or(0);
        let port = self.alloc_port(Object::Semaphore);
        complex_ok(id, &[OutDesc::Port { name: port }], None)
    }

    fn io_connect_map_memory(&mut self, id: u32, remote: u32, req: &Request<'_>) -> Vec<u8> {
        let Some(conn_id) = self.lookup_connection(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let memory_type = r.u32().unwrap_or(0);
        let address_in = r.u32().unwrap_or(0);
        let size_in = r.u32().unwrap_or(0);
        let flags = r.u32().unwrap_or(0);
        let is_iogpu = self
            .connections
            .get(&conn_id)
            .is_some_and(|conn| conn.client == UserClientKind::IoGpuDevice);
        if is_iogpu {
            let permission = if flags & 3 == 0 {
                0
            } else {
                flags & 3
            };
            let (address, size) = match self.iogpu.map_resource(
                memory_type,
                u64::from(address_in),
                u64::from(size_in),
                permission,
            ) {
                Ok(mapping) => mapping,
                Err(err) => return simple_error(id, err),
            };
            let mut ud = Vec::with_capacity(8);
            put_u32(&mut ud, address as u32);
            put_u32(&mut ud, size as u32);
            return simple_ok(id, &ud);
        }
        let aligned_size = if size_in == 0 {
            0x4000
        } else {
            size_in.saturating_add(0x3fff) & !0x3fff
        };
        let address = if address_in != 0 {
            address_in & !0x3fff
        } else {
            let addr = self.next_map_address as u32;
            self.next_map_address = self.next_map_address.wrapping_add(u64::from(aligned_size));
            addr
        };
        let mut ud = Vec::with_capacity(8);
        put_u32(&mut ud, address);
        put_u32(&mut ud, aligned_size);
        simple_ok(id, &ud)
    }

    fn io_connect_map_memory_into_task(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        let Some(conn_id) = self.lookup_connection(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let memory_type = r.u32().unwrap_or(0);
        let address_in = r.u64().unwrap_or(0);
        let size_in = r.u64().unwrap_or(0);
        let flags = r.u32().unwrap_or(0);
        let is_iogpu = self
            .connections
            .get(&conn_id)
            .is_some_and(|conn| conn.client == UserClientKind::IoGpuDevice);
        if is_iogpu {
            let permission = if flags & 3 == 0 {
                0
            } else {
                flags & 3
            };
            let (address, size) = match self.iogpu.map_resource(
                memory_type,
                address_in,
                size_in,
                permission,
            ) {
                Ok(mapping) => mapping,
                Err(err) => return simple_error(id, err),
            };
            let mut ud = Vec::with_capacity(16);
            put_u64(&mut ud, address);
            put_u64(&mut ud, size);
            return simple_ok(id, &ud);
        }
        let aligned_size = if size_in == 0 {
            0x4000
        } else {
            size_in.saturating_add(0x3fff) & !0x3fff
        };
        let address = if address_in != 0 {
            address_in & !0x3fff
        } else {
            let addr = self.next_map_address;
            self.next_map_address = self.next_map_address.wrapping_add(aligned_size);
            addr
        };
        let mut ud = Vec::with_capacity(16);
        put_u64(&mut ud, address);
        put_u64(&mut ud, aligned_size);
        simple_ok(id, &ud)
    }

    fn io_connect_unmap_memory_from_task(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
    ) -> Vec<u8> {
        if self.lookup_connection(remote).is_none() {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        }
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let _memory_type = r.u32().unwrap_or(0);
        let _address = r.u64().unwrap_or(0);
        simple_ok(id, &[])
    }

    fn io_connect_method(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
        var_output: bool,
    ) -> Vec<u8> {
        let Some(conn_id) = self.lookup_connection(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(call) = parse_method_call(&mut r, !var_output) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some((kind, service_id)) = self
            .connections
            .get(&conn_id)
            .map(|c| (c.client, c.service_id))
        else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        match self.dispatch_client(kind, service_id, conn_id, &call) {
            Ok(output) => {
                let ports: Vec<OutDesc> = output
                    .ports
                    .iter()
                    .map(|name| OutDesc::Port { name: *name })
                    .collect();
                if var_output {
                    let var = output.var_output.unwrap_or_default();
                    let inband = clamp_inband(output.inband, call.inband_output_capacity);
                    let scalar = clamp_scalar(output.scalar, call.scalar_output_capacity);
                    let var_len = var.len() as u32;
                    let address = self.alloc_ool(var);
                    let mut ud = Vec::new();
                    put_u32(&mut ud, inband.len() as u32);
                    push_padded(&mut ud, &inband);
                    put_u32(&mut ud, scalar.len() as u32);
                    for value in scalar {
                        put_u64(&mut ud, value);
                    }
                    put_u32(&mut ud, var_len);
                    let mut descs = ports;
                    descs.push(OutDesc::Ool {
                        address,
                        size: var_len,
                    });
                    complex_ok(id, &descs, Some(&ud))
                } else if !ports.is_empty() {
                    let inband = clamp_inband(output.inband, call.inband_output_capacity);
                    let scalar = clamp_scalar(output.scalar, call.scalar_output_capacity);
                    if inband.is_empty() && scalar.is_empty() {
                        complex_ok(id, &ports, None)
                    } else {
                        let mut ud = Vec::new();
                        put_u32(&mut ud, inband.len() as u32);
                        push_padded(&mut ud, &inband);
                        put_u32(&mut ud, scalar.len() as u32);
                        for value in scalar {
                            put_u64(&mut ud, value);
                        }
                        put_u64(&mut ud, 0);
                        complex_ok(id, &ports, Some(&ud))
                    }
                } else {
                    let inband = clamp_inband(output.inband, call.inband_output_capacity);
                    let scalar = clamp_scalar(output.scalar, call.scalar_output_capacity);
                    let mut ud = Vec::new();
                    put_u32(&mut ud, inband.len() as u32);
                    push_padded(&mut ud, &inband);
                    put_u32(&mut ud, scalar.len() as u32);
                    for value in scalar {
                        put_u64(&mut ud, value);
                    }
                    put_u64(&mut ud, 0); // ool_output_size
                    simple_ok(id, &ud)
                }
            }
            Err(err) => simple_error(id, err),
        }
    }

    fn io_connect_async_method(&mut self, id: u32, remote: u32, req: &Request<'_>) -> Vec<u8> {
        let Some(conn_id) = self.lookup_connection(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(reference_cnt) = r.u32() else {
            return simple_error(id, KERN_FAILURE);
        };
        if reference_cnt > 8 {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        }
        for _ in 0..reference_cnt {
            if r.u64().is_none() {
                return simple_error(id, KERN_FAILURE);
            }
        }
        let Some(call) = parse_method_call(&mut r, true) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some((kind, service_id)) = self
            .connections
            .get(&conn_id)
            .map(|c| (c.client, c.service_id))
        else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        match self.dispatch_client(kind, service_id, conn_id, &call) {
            Ok(output) => {
                let ports: Vec<OutDesc> = output
                    .ports
                    .iter()
                    .map(|name| OutDesc::Port { name: *name })
                    .collect();
                let inband = clamp_inband(output.inband, call.inband_output_capacity);
                let scalar = clamp_scalar(output.scalar, call.scalar_output_capacity);
                let mut ud = Vec::new();
                put_u32(&mut ud, inband.len() as u32);
                push_padded(&mut ud, &inband);
                put_u32(&mut ud, scalar.len() as u32);
                for value in scalar {
                    put_u64(&mut ud, value);
                }
                put_u64(&mut ud, 0);
                if ports.is_empty() {
                    simple_ok(id, &ud)
                } else if ud.len() == 16 {
                    complex_ok(id, &ports, None)
                } else {
                    complex_ok(id, &ports, Some(&ud))
                }
            }
            Err(err) => simple_error(id, err),
        }
    }

    fn io_connect_method_legacy(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
        variant: u8,
    ) -> Vec<u8> {
        let Some(conn_id) = self.lookup_connection(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let (scalar_input, inband_input) = match variant {
            0 | 1 => {
                let Some(scalars) = parse_scalar_array(&mut r) else {
                    return simple_error(id, KIORETURN_BAD_ARGUMENT);
                };
                (scalars, Vec::new())
            }
            2 => {
                let Some(scalars) = parse_scalar_array(&mut r) else {
                    return simple_error(id, KIORETURN_BAD_ARGUMENT);
                };
                let Some(bytes) = parse_struct_array(&mut r) else {
                    return simple_error(id, KIORETURN_BAD_ARGUMENT);
                };
                (scalars, bytes)
            }
            3 => {
                let Some(bytes) = parse_struct_array(&mut r) else {
                    return simple_error(id, KIORETURN_BAD_ARGUMENT);
                };
                (Vec::new(), bytes)
            }
            _ => return simple_error(id, KIORETURN_BAD_ARGUMENT),
        };
        let selector = scalar_input.first().copied().unwrap_or(0) as u32;
        let call = MethodCall {
            selector,
            scalar_input,
            inband_input,
            ool_input: 0,
            ool_input_size: 0,
            inband_output_capacity: if matches!(variant, 1 | 3) { 4096 } else { 0 },
            scalar_output_capacity: if variant == 0 { 16 } else { 0 },
            ool_output: 0,
            ool_output_size: 0,
        };
        let Some((kind, service_id)) = self
            .connections
            .get(&conn_id)
            .map(|c| (c.client, c.service_id))
        else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        match self.dispatch_client(kind, service_id, conn_id, &call) {
            Ok(output) if !output.ports.is_empty() => {
                let ports: Vec<OutDesc> = output
                    .ports
                    .iter()
                    .map(|name| OutDesc::Port { name: *name })
                    .collect();
                complex_ok(id, &ports, None)
            }
            Ok(output) => match variant {
                0 => {
                    let scalar = clamp_scalar(output.scalar, 16);
                    let mut ud = Vec::new();
                    put_u32(&mut ud, scalar.len() as u32);
                    for value in scalar {
                        put_u64(&mut ud, value);
                    }
                    simple_ok(id, &ud)
                }
                1 | 3 => {
                    let inband = clamp_inband(output.inband, 4096);
                    let mut ud = Vec::new();
                    put_u32(&mut ud, inband.len() as u32);
                    push_padded(&mut ud, &inband);
                    simple_ok(id, &ud)
                }
                _ => simple_ok(id, &[]),
            },
            Err(err) => simple_error(id, err),
        }
    }

    fn io_async_method_legacy(
        &mut self,
        id: u32,
        remote: u32,
        req: &Request<'_>,
        variant: u8,
    ) -> Vec<u8> {
        let Some(conn_id) = self.lookup_connection(remote) else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(reference_cnt) = r.u32() else {
            return simple_error(id, KERN_FAILURE);
        };
        if reference_cnt > 8 {
            return simple_error(id, KERN_FAILURE);
        }
        for _ in 0..reference_cnt {
            if r.u64().is_none() {
                return simple_error(id, KERN_FAILURE);
            }
        }
        let Some(selector) = r.u32() else {
            return simple_error(id, KERN_FAILURE);
        };
        let (scalar_input, inband_input) = match variant {
            0 | 1 => {
                let Some(scalars) = parse_scalar_array(&mut r) else {
                    return simple_error(id, KIORETURN_BAD_ARGUMENT);
                };
                (scalars, Vec::new())
            }
            2 => {
                let Some(scalars) = parse_scalar_array(&mut r) else {
                    return simple_error(id, KIORETURN_BAD_ARGUMENT);
                };
                let Some(bytes) = parse_struct_array(&mut r) else {
                    return simple_error(id, KIORETURN_BAD_ARGUMENT);
                };
                (scalars, bytes)
            }
            3 => {
                let Some(bytes) = parse_struct_array(&mut r) else {
                    return simple_error(id, KIORETURN_BAD_ARGUMENT);
                };
                (Vec::new(), bytes)
            }
            _ => return simple_error(id, KIORETURN_BAD_ARGUMENT),
        };
        let call = MethodCall {
            selector,
            scalar_input,
            inband_input,
            ool_input: 0,
            ool_input_size: 0,
            inband_output_capacity: if matches!(variant, 1 | 3) { 4096 } else { 0 },
            scalar_output_capacity: if variant == 0 { 16 } else { 0 },
            ool_output: 0,
            ool_output_size: 0,
        };
        let Some((kind, service_id)) = self
            .connections
            .get(&conn_id)
            .map(|c| (c.client, c.service_id))
        else {
            return simple_error(id, KIORETURN_BAD_ARGUMENT);
        };
        match self.dispatch_client(kind, service_id, conn_id, &call) {
            Ok(output) => match variant {
                0 => {
                    let scalar = clamp_scalar(output.scalar, 16);
                    let mut ud = Vec::new();
                    put_u32(&mut ud, scalar.len() as u32);
                    for value in scalar {
                        put_u64(&mut ud, value);
                    }
                    simple_ok(id, &ud)
                }
                1 | 3 => {
                    let inband = clamp_inband(output.inband, 4096);
                    let mut ud = Vec::new();
                    put_u32(&mut ud, inband.len() as u32);
                    push_padded(&mut ud, &inband);
                    simple_ok(id, &ud)
                }
                _ => simple_ok(id, &[]),
            },
            Err(err) => simple_error(id, err),
        }
    }

    fn io_service_add_notification(
        &mut self,
        id: u32,
        req: &Request<'_>,
        is_bin: bool,
        _is_64: bool,
    ) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(notification_type) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let matching_bytes = if is_bin {
            let Some(bytes) = r.inband_array(4096) else {
                return simple_error(id, KERN_FAILURE);
            };
            bytes.to_vec()
        } else {
            let Some(s) = r.cstring(512) else {
                return simple_error(id, KERN_FAILURE);
            };
            s.into_bytes()
        };
        let Some(reference_cnt) = r.u32() else {
            return simple_error(id, KERN_FAILURE);
        };
        if reference_cnt > 8 {
            return simple_error(id, KERN_FAILURE);
        }
        let mut reference = Vec::new();
        for _ in 0..reference_cnt {
            let Some(value) = r.u64() else {
                return simple_error(id, KERN_FAILURE);
            };
            reference.push(value);
        }
        let matching = if matching_bytes.is_empty() {
            None
        } else {
            match parse_matching(&matching_bytes) {
                Ok(dict) => Some(dict),
                Err(err) => return simple_error(id, err),
            }
        };
        let wake_port = req
            .port_descriptor(0)
            .map(|(name, _disp)| name)
            .unwrap_or(0);
        let matches = matching
            .as_ref()
            .map(|dict| self.initial_matching_services(&notification_type, dict))
            .unwrap_or_default();
        let matched_once = !matches.is_empty();
        let notif_id = self.next_notification_id;
        self.next_notification_id += 1;
        self.notifications.insert(
            notif_id,
            NotificationState {
                notification_type,
                matching,
                wake_port,
                reference,
                service: None,
                matches,
                armed: false,
                matched_once,
                terminated: false,
            },
        );
        let port = self.alloc_port(Object::Notification(notif_id));
        complex_ok(id, &[OutDesc::Port { name: port }], None)
    }

    fn io_service_add_interest_notification(&mut self, id: u32, req: &Request<'_>) -> Vec<u8> {
        let Some((_h, data)) = req.header_and_inline() else {
            return simple_error(id, KERN_FAILURE);
        };
        let mut r = Reader::new(data);
        let Some(notification_type) = r.cstring(128) else {
            return simple_error(id, KERN_FAILURE);
        };
        let Some(reference_cnt) = r.u32() else {
            return simple_error(id, KERN_FAILURE);
        };
        if reference_cnt > 8 {
            return simple_error(id, KERN_FAILURE);
        }
        let mut reference = Vec::new();
        for _ in 0..reference_cnt {
            let Some(value) = r.u64() else {
                return simple_error(id, KERN_FAILURE);
            };
            reference.push(value);
        }
        let wake_port = req
            .port_descriptor(0)
            .map(|(name, _disp)| name)
            .unwrap_or(0);
        let service = self.lookup_entry_port(req.header.remote);
        let notif_id = self.next_notification_id;
        self.next_notification_id += 1;
        self.notifications.insert(
            notif_id,
            NotificationState {
                notification_type,
                matching: None,
                wake_port,
                reference,
                service,
                matches: VecDeque::new(),
                armed: false,
                matched_once: false,
                terminated: false,
            },
        );
        let port = self.alloc_port(Object::Notification(notif_id));
        complex_ok(id, &[OutDesc::Port { name: port }], None)
    }

    // -- user client dispatch ------------------------------------------------

    fn dispatch_client(
        &mut self,
        kind: UserClientKind,
        service_id: u64,
        conn_id: u64,
        call: &MethodCall,
    ) -> Result<MethodOutput, u32> {
        let class = self
            .registry
            .entry(service_id)
            .map(|entry| entry.class.clone())
            .unwrap_or_default();
        let result = match kind {
            UserClientKind::Generic => {
                match class.as_str() {
                    "IOPMrootDomain" => self.dispatch_root_domain(service_id, call),
                    "ApplePMGR" => self.dispatch_pmgr(service_id, call),
                    "AppleSmartBattery" | "IOPMPowerSource" => {
                        self.dispatch_battery(service_id, call)
                    }
                    "AppleARMBacklight" => self.dispatch_backlight(service_id, call),
                    "AppleDisplayManager" => self.dispatch_display_manager(service_id, call),
                    "AppleARMIODevice"
                    | "IOPlatformControl"
                    | "AppleARMCPU"
                    | "IOInterruptController"
                    | "AppleSMC" => Ok(MethodOutput {
                        scalar: vec![0; (call.scalar_output_capacity as usize).min(16)],
                        ..Default::default()
                    }),
                    _ => Ok(MethodOutput {
                        scalar: vec![0; (call.scalar_output_capacity as usize).min(16)],
                        ..Default::default()
                    }),
                }
            }
            UserClientKind::AppleKeyStore => Ok(MethodOutput {
                scalar: vec![0; (call.scalar_output_capacity as usize).min(16)],
                ..Default::default()
            }),
            UserClientKind::AppleMobileFileIntegrity => Ok(MethodOutput {
                scalar: vec![0; (call.scalar_output_capacity as usize).min(16)],
                ..Default::default()
            }),
            UserClientKind::IoHidSystem => Ok(MethodOutput {
                scalar: vec![0; (call.scalar_output_capacity as usize).min(16)],
                ..Default::default()
            }),
            UserClientKind::AppleSmc => self.dispatch_smc(call),
            UserClientKind::IoSurfaceRoot => self.dispatch_iosurface(call),
            UserClientKind::IoGpuDevice => self.dispatch_iogpu(conn_id, call),
            UserClientKind::IoMobileFramebuffer => {
                self.dispatch_framebuffer(service_id, conn_id, call)
            }
        };
        if iokit_trace_enabled() {
            match &result {
                Ok(output) => iokit_trace(format_args!(
                    "client class={class} service={service_id} conn={conn_id} selector={} scalars={:?} in={} -> ok scalars={:?} inband={} ports={}",
                    call.selector,
                    call.scalar_input,
                    call.inband_input.len(),
                    output.scalar,
                    output.inband.len(),
                    output.ports.len(),
                )),
                Err(err) => iokit_trace(format_args!(
                    "client class={class} service={service_id} conn={conn_id} selector={} scalars={:?} in={} -> err={err:#x}",
                    call.selector,
                    call.scalar_input,
                    call.inband_input.len(),
                )),
            }
        }
        result
    }

    /// Allocates a synthetic memory-entry port for a surface's shared backing.
    fn surface_memory_entry_port(&mut self, surface_id: u64, requested: u32) -> Result<u32, u32> {
        if requested & !7 != 0 {
            return Err(KIORETURN_BAD_ARGUMENT);
        }
        let permission = if requested == 0 { 3 } else { requested };
        let Some(surface) = self.surfaces.get(&surface_id) else {
            return Err(KIORETURN_NOT_FOUND);
        };
        if surface.shm_id == 0 || surface.shm_size == 0 || surface.shm_backing_size == 0 {
            return Err(KIORETURN_NOT_READY);
        }
        let object_id = surface.shm_id;
        let size = surface.shm_size;
        let backing_size = surface.shm_backing_size;
        let port = self.alloc_port(Object::SurfaceMemoryEntry {
            surface_id,
            permission,
        });
        self.pending_surface_memory_entries.push(SurfaceMemoryEntry {
            port,
            object_id,
            offset: 0,
            size,
            backing_size,
            permission,
        });
        Ok(port)
    }

    fn ensure_framebuffer_surface(&mut self, service_id: u64) -> Result<u64, u32> {
        let (width, height, existing) = {
            let fb = self
                .framebuffers
                .entry(service_id)
                .or_default();
            let mode = fb.display().mode();
            (mode.width, mode.height, fb.scanout_surface_id())
        };
        if let Some(id) = existing
            && self.surfaces.contains_key(&id)
        {
            return Ok(id);
        }
        let stride = width
            .saturating_mul(4)
            .next_multiple_of(iomfb::SCANOUT_STRIDE_ALIGN);
        let alloc_size = u64::from(stride).saturating_mul(u64::from(height));
        let id = self.next_surface_id;
        self.next_surface_id += 1;
        let surface = Surface {
            id,
            width,
            height,
            bytes_per_row: stride,
            bytes_per_element: 4,
            pixel_format: iosurface::DEFAULT_PIXEL_FORMAT,
            alloc_size,
            seed: (id as u32).wrapping_mul(0x9e37_79b9).wrapping_add(1),
            lock_count: 0,
            use_count: 1,
            values: BTreeMap::new(),
            shm_id: 0,
            shm_size: 0,
            shm_backing_size: 0,
            element_width: 1,
            element_height: 1,
            protection_options: 0,
        };
        self.surfaces.insert(id, surface);
        if let Some(fb) = self.framebuffers.get_mut(&service_id) {
            fb.set_scanout_surface_id(id);
        }
        Ok(id)
    }

    fn encode_completions(completions: &[macsandbox_gpu_core::Completion]) -> Vec<u8> {
        let mut out = Vec::with_capacity(completions.len() * 40);
        for completion in completions {
            put_u32(&mut out, completion.transaction);
            put_u32(&mut out, 0);
            put_u64(&mut out, completion.surface.unwrap_or(0));
            put_u64(&mut out, completion.shown_surface.unwrap_or(0));
            put_u64(&mut out, completion.cookie);
            put_u64(&mut out, completion.refresh);
        }
        out
    }

    /// STUB(windowserver): synthetic IOMobileFramebuffer display-pipe user
    /// client. Modes/timings/swap/cursor/brightness state lives in the shared
    /// IOKit namespace so workers observe one display; the underlying policy
    /// and pipe queue come from `macsandbox-gpu-core` (also used by
    /// `crates/gpu`).
    fn dispatch_framebuffer(
        &mut self,
        service_id: u64,
        conn_id: u64,
        call: &MethodCall,
    ) -> Result<MethodOutput, u32> {
        use crate::iomfb::selector;
        self.framebuffers
            .entry(service_id)
            .or_default();
        let scalar = |index: usize| call.scalar_input.get(index).copied();
        match call.selector {
            selector::OPEN_BY_NAME => Ok(MethodOutput::default()),
            selector::SET_DISPLAY_DEVICE => {
                let fb = self.framebuffers.get_mut(&service_id).unwrap();
                fb.set_display_device(scalar(0).unwrap_or(0) as u32);
                Ok(MethodOutput::default())
            }
            selector::GET_DISPLAY_SIZE => {
                let mode = self.framebuffers.get(&service_id).unwrap().display().mode();
                Ok(MethodOutput {
                    scalar: vec![u64::from(mode.width), u64::from(mode.height)],
                    ..Default::default()
                })
            }
            selector::SET_DIGITAL_OUT_MODE => {
                let first = scalar(0).unwrap_or(0) as u32;
                let second = scalar(1).unwrap_or(0) as u32;
                let mode = {
                    let fb = self.framebuffers.get_mut(&service_id).unwrap();
                    fb.set_digital_out_mode(first, second)?;
                    fb.display().mode()
                };
                self.framebuffer_events.push(FramebufferEvent::Mode(mode));
                Ok(MethodOutput::default())
            }
            selector::GET_DIGITAL_OUT_STATE => Ok(MethodOutput {
                scalar: vec![1],
                ..Default::default()
            }),
            selector::GET_ID => Ok(MethodOutput {
                scalar: vec![1],
                ..Default::default()
            }),
            selector::GET_LAYER_DEFAULT_SURFACE | selector::DISPLAYED_FB_SURFACE => {
                let fb = self.framebuffers.get(&service_id).unwrap();
                Ok(MethodOutput {
                    scalar: vec![fb.scanout_surface_id().unwrap_or(0)],
                    ..Default::default()
                })
            }
            selector::SET_DEBUG_FLAGS => Ok(MethodOutput {
                scalar: vec![0],
                ..Default::default()
            }),
            selector::REQUEST_POWER_CHANGE => {
                let on = scalar(0).unwrap_or(1) != 0;
                self.framebuffers
                    .get_mut(&service_id)
                    .unwrap()
                    .set_panel_power(on);
                self.framebuffer_events
                    .push(FramebufferEvent::PanelPower(on));
                Ok(MethodOutput::default())
            }
            selector::ENABLE_DISABLE_VIDEO_POWER_SAVINGS => {
                let enabled = scalar(0).unwrap_or(0) != 0;
                self.framebuffers
                    .get_mut(&service_id)
                    .unwrap()
                    .set_power_savings(enabled);
                self.framebuffer_events
                    .push(FramebufferEvent::PanelPower(!enabled));
                Ok(MethodOutput::default())
            }
            selector::GET_DOT_PITCH => Ok(MethodOutput {
                scalar: vec![0, 0],
                ..Default::default()
            }),
            selector::GET_DISPLAY_AREA => {
                let mode = self.framebuffers.get(&service_id).unwrap().display().mode();
                let mut inband = Vec::with_capacity(8);
                put_u32(&mut inband, mode.width);
                put_u32(&mut inband, mode.height);
                Ok(MethodOutput {
                    inband,
                    ..Default::default()
                })
            }
            selector::GET_COLOR_REMAP_MODE => Ok(MethodOutput {
                scalar: vec![6],
                ..Default::default()
            }),
            selector::SET_CANVAS_SIZE => {
                let width = scalar(0).unwrap_or(0) as u32;
                let height = scalar(1).unwrap_or(0) as u32;
                self.framebuffers
                    .get_mut(&service_id)
                    .unwrap()
                    .set_canvas_size(width, height);
                Ok(MethodOutput::default())
            }
            selector::NOTIFICATIONS => {
                if call.scalar_input.len() < 3 {
                    return Err(KIORETURN_BAD_ARGUMENT);
                }
                let callback = scalar(0).unwrap_or(0);
                let refcon = scalar(1).unwrap_or(0);
                let notification_type = scalar(2).unwrap_or(0) as u32;
                if let Some(conn) = self.connections.get_mut(&conn_id) {
                    if callback == 0 {
                        conn.notification_callbacks.remove(&notification_type);
                    } else {
                        conn.notification_callbacks.insert(
                            notification_type,
                            ConnectionNotificationCallback { callback, refcon },
                        );
                    }
                }
                if callback != 0 && notification_type == iomfb::notify::HOTPLUG_DETECT {
                    self.maybe_queue_framebuffer_hotplug(service_id);
                }
                Ok(MethodOutput::default())
            }
            selector::CHANGE_FRAME_INFO
            | selector::SET_BLOCK
            | selector::SET_BRIGHTNESS_CORRECTION => Ok(MethodOutput::default()),
            selector::SUPPORTED_FRAME_INFO => {
                let index = scalar(0).unwrap_or(0);
                if index != 0 {
                    return Err(KIORETURN_NOT_FOUND);
                }
                let mut key = [0u8; 64];
                let name = b"Issued_time";
                key[..name.len()].copy_from_slice(name);
                Ok(MethodOutput {
                    scalar: vec![1, 0],
                    inband: key.to_vec(),
                    ..Default::default()
                })
            }
            selector::GET_CURRENT_ABSOLUTE_TIME => {
                let now = self.framebuffers.get(&service_id).unwrap().clock_ns();
                Ok(MethodOutput {
                    scalar: vec![now],
                    ..Default::default()
                })
            }
            selector::GET_BLOCK_SIZE => {
                let block = scalar(0).unwrap_or(0);
                if block == iomfb::BLOCK_DIGITAL_OUT_MODE
                    || block == iomfb::BLOCK_DIGITAL_OUT_MODE_LEGACY
                {
                    Ok(MethodOutput {
                        scalar: vec![iomfb::DIGITAL_OUT_MODE_BLOCK_SIZE as u64],
                        ..Default::default()
                    })
                } else {
                    Err(KIORETURN_UNSUPPORTED)
                }
            }
            selector::GET_BLOCK => {
                let block = scalar(0).unwrap_or(0);
                if block != iomfb::BLOCK_DIGITAL_OUT_MODE
                    && block != iomfb::BLOCK_DIGITAL_OUT_MODE_LEGACY
                {
                    return Err(KIORETURN_UNSUPPORTED);
                }
                let fb = self.framebuffers.get(&service_id).unwrap();
                let mut inband = vec![0u8; iomfb::DIGITAL_OUT_MODE_BLOCK_SIZE];
                inband[4..8].copy_from_slice(&fb.current_color_id().to_le_bytes());
                inband[8..12].copy_from_slice(&fb.current_timing_id().to_le_bytes());
                Ok(MethodOutput {
                    inband,
                    ..Default::default()
                })
            }
            selector::SURFACE_IS_REPLACEABLE => Ok(MethodOutput {
                scalar: vec![1],
                ..Default::default()
            }),
            selector::SET_COLOR_REMAP_MODE => Ok(MethodOutput::default()),
            selector::GET_PROTECTION_OPTIONS => Ok(MethodOutput {
                scalar: vec![0],
                ..Default::default()
            }),
            selector::GAIN_ENCODER_FINISH => Ok(MethodOutput {
                scalar: vec![0],
                ..Default::default()
            }),
            selector::SWAP_BEGIN => {
                let token = self
                    .framebuffers
                    .get_mut(&service_id)
                    .unwrap()
                    .swap_begin();
                self.framebuffer_events
                    .push(FramebufferEvent::BeginTransaction);
                Ok(MethodOutput {
                    scalar: vec![u64::from(token)],
                    ..Default::default()
                })
            }
            selector::SWAP_END => {
                let parsed = iomfb::parse_swap_record(&call.inband_input)?;
                let had_open = self
                    .framebuffers
                    .get(&service_id)
                    .unwrap()
                    .pipe()
                    .open_transaction()
                    .is_some();
                let applied = {
                    let fb = self.framebuffers.get_mut(&service_id).unwrap();
                    fb.swap_end(&call.inband_input)?
                };
                if !had_open {
                    self.framebuffer_events
                        .push(FramebufferEvent::BeginTransaction);
                }
                let cursor_layer = 1usize;
                if parsed.layers & (1 << cursor_layer) != 0
                    || parsed.layers_cleared & (1 << cursor_layer) != 0
                {
                    let rect = parsed.dst_rects[cursor_layer];
                    self.framebuffer_events.push(FramebufferEvent::CursorMove {
                        x: rect.x,
                        y: rect.y,
                        visible: parsed.layer_present(cursor_layer),
                    });
                }
                self.framebuffer_events
                    .push(FramebufferEvent::SubmitTransaction {
                        surface: applied.surface,
                        cookie: u64::from(parsed.swap_id),
                    });
                self.framebuffers
                    .get_mut(&service_id)
                    .unwrap()
                    .refresh();
                self.framebuffer_events
                    .push(FramebufferEvent::Refresh);
                Ok(MethodOutput::default())
            }
            selector::SWAP_WAIT => {
                let token = scalar(0).unwrap_or(0) as u32;
                let refreshed = self
                    .framebuffers
                    .get_mut(&service_id)
                    .unwrap()
                    .swap_wait(token)?;
                if refreshed {
                    self.framebuffer_events
                        .push(FramebufferEvent::Refresh);
                }
                Ok(MethodOutput::default())
            }
            selector::SWAP_SIGNAL => {
                let token = scalar(0).unwrap_or(0) as u32;
                let refreshed = self
                    .framebuffers
                    .get_mut(&service_id)
                    .unwrap()
                    .swap_wait(token)?;
                if refreshed {
                    self.framebuffer_events
                        .push(FramebufferEvent::Refresh);
                }
                Ok(MethodOutput::default())
            }
            selector::SWAP_GET_CURRENT => {
                let id = self.framebuffers.get(&service_id).unwrap().last_swap_id();
                Ok(MethodOutput {
                    scalar: vec![u64::from(id)],
                    ..Default::default()
                })
            }
            selector::SWAP_CANCEL_ALL_GET_CURRENT => {
                let fb = self.framebuffers.get_mut(&service_id).unwrap();
                fb.swap_cancel();
                let id = fb.last_swap_id();
                Ok(MethodOutput {
                    scalar: vec![u64::from(id)],
                    ..Default::default()
                })
            }
            selector::SWAP_CANCEL | selector::SWAP_CANCEL_ALL => {
                self.framebuffers
                    .get_mut(&service_id)
                    .unwrap()
                    .swap_cancel();
                Ok(MethodOutput::default())
            }
            selector::SET_PARAMETER => {
                let name = scalar(0).unwrap_or(u64::MAX);
                let value = if call.inband_input.len() >= 8 {
                    u64::from_le_bytes(call.inband_input[0..8].try_into().unwrap())
                } else if call.inband_input.len() >= 4 {
                    u64::from(u32::from_le_bytes(
                        call.inband_input[0..4].try_into().unwrap(),
                    ))
                } else {
                    scalar(1).unwrap_or(0)
                };
                let fb = self.framebuffers.get_mut(&service_id).unwrap();
                fb.set_parameter(name, value)?;
                Ok(MethodOutput::default())
            }
            selector::SET_CONTRAST => Err(KIORETURN_UNSUPPORTED),
            selector::SYNTHETIC_GET_MODES => {
                let fb = self.framebuffers.get(&service_id).unwrap();
                let mut inband = Vec::with_capacity(fb.modes().len() * 16);
                for mode in fb.modes() {
                    put_u32(&mut inband, mode.width);
                    put_u32(&mut inband, mode.height);
                    put_u32(&mut inband, mode.refresh_mhz);
                    put_u32(&mut inband, mode.scale_120ths);
                }
                Ok(MethodOutput {
                    scalar: vec![fb.modes().len() as u64],
                    inband,
                    ..Default::default()
                })
            }
            selector::SYNTHETIC_GET_TIMING => {
                let fb = self.framebuffers.get(&service_id).unwrap();
                let mode = fb.display().mode();
                Ok(MethodOutput {
                    scalar: vec![
                        u64::from(mode.width),
                        u64::from(mode.height),
                        u64::from(mode.refresh_mhz),
                        u64::from(mode.scale_120ths),
                        mode.period_ns(),
                        u64::from(fb.current_color_id()),
                        u64::from(fb.current_timing_id()),
                    ],
                    ..Default::default()
                })
            }
            selector::SYNTHETIC_SET_SCANOUT => {
                if call.scalar_input.len() == 1 {
                    let surface_id = scalar(0).unwrap_or(0);
                    let Some(surface) = self.surfaces.get(&surface_id) else {
                        return Err(KIORETURN_NOT_FOUND);
                    };
                    let (width, height, stride) =
                        (surface.width, surface.height, surface.bytes_per_row);
                    self.framebuffers
                        .get_mut(&service_id)
                        .unwrap()
                        .set_scanout(width, height, stride, 0);
                } else {
                    let width = scalar(0).unwrap_or(0) as u32;
                    let height = scalar(1).unwrap_or(0) as u32;
                    let stride = scalar(2).unwrap_or(0) as u32;
                    let offset = scalar(3).unwrap_or(0);
                    if width == 0
                        || height == 0
                        || stride < width.saturating_mul(iomfb::BYTES_PER_PIXEL)
                    {
                        return Err(KIORETURN_BAD_ARGUMENT);
                    }
                    self.framebuffers
                        .get_mut(&service_id)
                        .unwrap()
                        .set_scanout(width, height, stride, offset);
                }
                let scanout = self
                    .framebuffers
                    .get(&service_id)
                    .unwrap()
                    .display()
                    .scanout();
                self.framebuffer_events
                    .push(FramebufferEvent::Scanout(scanout));
                Ok(MethodOutput::default())
            }
            selector::SYNTHETIC_GET_SCANOUT => {
                let fb = self.framebuffers.get(&service_id).unwrap();
                let mut inband = Vec::with_capacity(24);
                match fb.display().scanout() {
                    Some(scanout) => {
                        put_u32(&mut inband, scanout.width);
                        put_u32(&mut inband, scanout.height);
                        put_u32(&mut inband, scanout.stride);
                        put_u32(&mut inband, 0);
                        put_u64(&mut inband, scanout.offset);
                    }
                    None => {
                        put_u32(&mut inband, 0);
                        put_u32(&mut inband, 0);
                        put_u32(&mut inband, 0);
                        put_u32(&mut inband, 0);
                        put_u64(&mut inband, 0);
                    }
                }
                Ok(MethodOutput {
                    inband,
                    ..Default::default()
                })
            }
            selector::SYNTHETIC_SET_CURSOR_IMAGE => {
                let width = scalar(0).unwrap_or(0) as u32;
                let height = scalar(1).unwrap_or(0) as u32;
                let hot_x = scalar(2).unwrap_or(0) as u32;
                let hot_y = scalar(3).unwrap_or(0) as u32;
                let fb = self.framebuffers.get_mut(&service_id).unwrap();
                fb.set_cursor_image(width, height, hot_x, hot_y, &call.inband_input)?;
                let image = macsandbox_gpu_core::CursorImage {
                    width,
                    height,
                    hot_spot: (hot_x, hot_y),
                    rgba: macsandbox_gpu_core::straight_rgba(&call.inband_input),
                };
                self.framebuffer_events
                    .push(FramebufferEvent::CursorImage(Some(image)));
                Ok(MethodOutput::default())
            }
            selector::SYNTHETIC_MOVE_CURSOR => {
                let x = scalar(0).unwrap_or(0) as i32;
                let y = scalar(1).unwrap_or(0) as i32;
                let visible = scalar(2).unwrap_or(1) != 0;
                self.framebuffers
                    .get_mut(&service_id)
                    .unwrap()
                    .move_cursor(x, y, visible);
                self.framebuffer_events
                    .push(FramebufferEvent::CursorMove { x, y, visible });
                Ok(MethodOutput::default())
            }
            selector::SYNTHETIC_SET_BRIGHTNESS => {
                let level = scalar(0).unwrap_or(0) as u32;
                self.framebuffers
                    .get_mut(&service_id)
                    .unwrap()
                    .set_brightness(level);
                Ok(MethodOutput::default())
            }
            selector::SYNTHETIC_GET_BRIGHTNESS => {
                let fb = self.framebuffers.get(&service_id).unwrap();
                Ok(MethodOutput {
                    scalar: vec![u64::from(fb.brightness()), fb.brightness_nits().to_bits()],
                    ..Default::default()
                })
            }
            selector::SYNTHETIC_REFRESH => {
                let fb = self.framebuffers.get_mut(&service_id).unwrap();
                let done = fb.refresh();
                let now = fb.clock_ns();
                self.framebuffer_events
                    .push(FramebufferEvent::Refresh);
                Ok(MethodOutput {
                    scalar: vec![done.len() as u64, now],
                    inband: Self::encode_completions(&done),
                    ..Default::default()
                })
            }
            selector::SYNTHETIC_GET_COMPLETIONS => {
                let fb = self.framebuffers.get(&service_id).unwrap();
                Ok(MethodOutput {
                    scalar: vec![fb.completions().len() as u64, fb.clock_ns()],
                    inband: Self::encode_completions(fb.completions()),
                    ..Default::default()
                })
            }
            selector::SYNTHETIC_GET_FRAMEBUFFER_MEMORY_ENTRY => {
                let surface_id = self.ensure_framebuffer_surface(service_id)?;
                let requested = scalar(0).unwrap_or(3) as u32;
                let port = self.surface_memory_entry_port(surface_id, requested)?;
                Ok(MethodOutput {
                    ports: vec![port],
                    ..Default::default()
                })
            }
            selector::SYNTHETIC_GET_SURFACE_MEMORY_ENTRY => {
                let surface_id = scalar(0).unwrap_or(0);
                let requested = scalar(1).unwrap_or(0) as u32;
                let port = self.surface_memory_entry_port(surface_id, requested)?;
                Ok(MethodOutput {
                    ports: vec![port],
                    ..Default::default()
                })
            }
            _ => Ok(MethodOutput {
                scalar: vec![0; (call.scalar_output_capacity as usize).min(16)],
                ..Default::default()
            }),
        }
    }

    fn dispatch_iogpu(
        &mut self,
        conn_id: u64,
        call: &MethodCall,
    ) -> Result<MethodOutput, u32> {
        let output = self.iogpu.handle_call(
            conn_id,
            &IoGpuCall {
                selector: call.selector,
                scalar_input: &call.scalar_input,
                inband_input: &call.inband_input,
                inband_output_capacity: call.inband_output_capacity,
                scalar_output_capacity: call.scalar_output_capacity,
            },
        )?;
        Ok(MethodOutput {
            scalar: output.scalar,
            inband: output.inband,
            ..Default::default()
        })
    }

    fn dispatch_root_domain(
        &mut self,
        service_id: u64,
        call: &MethodCall,
    ) -> Result<MethodOutput, u32> {
        match call.selector {
            root_domain::SET_AGGRESSIVENESS => {
                let level = call.scalar_input.get(1).copied().unwrap_or(0);
                self.set_entry_property(service_id, "Aggressiveness", Value::Integer(level as i64));
                Ok(MethodOutput {
                    scalar: vec![0],
                    ..Default::default()
                })
            }
            root_domain::GET_AGGRESSIVENESS => {
                let level = self
                    .registry
                    .entry(service_id)
                    .and_then(|entry| entry.properties.get("Aggressiveness"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0) as u64;
                Ok(MethodOutput {
                    scalar: vec![level],
                    ..Default::default()
                })
            }
            root_domain::SLEEP_SYSTEM => Ok(MethodOutput {
                scalar: vec![0],
                ..Default::default()
            }),
            root_domain::ALLOW_POWER_CHANGE | root_domain::CANCEL_POWER_CHANGE => {
                let token = call.scalar_input.first().copied().unwrap_or(0);
                let key = if call.selector == root_domain::ALLOW_POWER_CHANGE {
                    "LastAllowedPowerChange"
                } else {
                    "LastCancelledPowerChange"
                };
                self.set_entry_property(service_id, key, Value::Integer(token as i64));
                Ok(MethodOutput::default())
            }
            root_domain::SHUTDOWN_SYSTEM | root_domain::RESTART_SYSTEM => {
                Err(KIORETURN_UNSUPPORTED)
            }
            root_domain::SLEEP_SYSTEM_OPTIONS | root_domain::SET_MAINTENANCE_WAKE_CALENDAR => {
                Ok(MethodOutput {
                    inband: vec![0; 4],
                    ..Default::default()
                })
            }
            root_domain::SET_USER_ASSERTION_LEVELS => {
                let levels = call.scalar_input.first().copied().unwrap_or(0);
                self.set_entry_property(
                    service_id,
                    "UserAssertionLevels",
                    Value::Integer(levels as i64),
                );
                Ok(MethodOutput::default())
            }
            root_domain::ACTIVITY_TICKLE => {
                self.event_sequence = self.event_sequence.wrapping_add(1);
                let seq = self.event_sequence as i64;
                self.set_entry_property(service_id, "UserActivityLevel", Value::Integer(seq));
                self.set_entry_property(
                    service_id,
                    "UserActivityLevelForWake",
                    Value::Integer(seq),
                );
                Ok(MethodOutput::default())
            }
            root_domain::GET_SYSTEM_SLEEP_TYPE => Ok(MethodOutput {
                scalar: vec![0, 0],
                ..Default::default()
            }),
            root_domain::SET_CLAMSHELL_SLEEP_STATE => {
                let closed = call.scalar_input.first().copied().unwrap_or(0) != 0;
                self.set_entry_property(
                    service_id,
                    "AppleClamshellCausesSleep",
                    Value::Bool(closed),
                );
                Ok(MethodOutput::default())
            }
            root_domain::SET_DISPLAY_POWER_ON | root_domain::SET_DISPLAY_STATE => {
                let on = call.scalar_input.first().copied().unwrap_or(1) != 0;
                self.set_entry_property(service_id, "DisplayPowerOn", Value::Bool(on));
                Ok(MethodOutput::default())
            }
            root_domain::REQUEST_IDLE_SLEEP_REVERT => Ok(MethodOutput {
                scalar: vec![1],
                ..Default::default()
            }),
            root_domain::SET_LDM_HIBERNATION_DISABLE
            | root_domain::SLEEP_WAKE_WATCHDOG_ENABLE
            | root_domain::SLEEP_WAKE_DEBUG_TRIG => Ok(MethodOutput::default()),
            _ => Err(KIORETURN_BAD_ARGUMENT),
        }
    }

    fn dispatch_pmgr(&mut self, service_id: u64, call: &MethodCall) -> Result<MethodOutput, u32> {
        let clock = self
            .registry
            .entry(service_id)
            .and_then(|entry| entry.properties.get("clock-frequency"))
            .and_then(Value::as_i64)
            .unwrap_or(24_000_000) as u64;
        match call.selector {
            0 => Ok(MethodOutput {
                scalar: vec![clock],
                ..Default::default()
            }),
            1 => Ok(MethodOutput {
                scalar: vec![0],
                ..Default::default()
            }),
            _ => Ok(MethodOutput {
                scalar: vec![0; (call.scalar_output_capacity as usize).min(16)],
                ..Default::default()
            }),
        }
    }

    fn dispatch_battery(
        &mut self,
        service_id: u64,
        call: &MethodCall,
    ) -> Result<MethodOutput, u32> {
        let capacity = self
            .registry
            .entry(service_id)
            .and_then(|entry| entry.properties.get("CurrentCapacity"))
            .and_then(Value::as_i64)
            .unwrap_or(100) as u64;
        match call.selector {
            0 => Ok(MethodOutput {
                scalar: vec![capacity],
                ..Default::default()
            }),
            1 => Ok(MethodOutput {
                scalar: vec![
                    self.registry
                        .entry(service_id)
                        .and_then(|entry| entry.properties.get("ExternalConnected"))
                        .and_then(Value::as_bool)
                        .map(u64::from)
                        .unwrap_or(1),
                ],
                ..Default::default()
            }),
            _ => Ok(MethodOutput {
                scalar: vec![0; (call.scalar_output_capacity as usize).min(16)],
                ..Default::default()
            }),
        }
    }

    fn dispatch_backlight(
        &mut self,
        service_id: u64,
        call: &MethodCall,
    ) -> Result<MethodOutput, u32> {
        match call.selector {
            0 => {
                let brightness = self
                    .registry
                    .entry(service_id)
                    .and_then(|entry| entry.properties.get("IODisplayBrightness"))
                    .and_then(Value::as_i64)
                    .unwrap_or(100) as u64;
                Ok(MethodOutput {
                    scalar: vec![brightness],
                    ..Default::default()
                })
            }
            1 => {
                let level = call.scalar_input.first().copied().unwrap_or(100);
                self.set_entry_property(
                    service_id,
                    "IODisplayBrightness",
                    Value::Integer(level.min(100) as i64),
                );
                Ok(MethodOutput::default())
            }
            _ => Err(KIORETURN_BAD_ARGUMENT),
        }
    }

    fn dispatch_display_manager(
        &mut self,
        service_id: u64,
        call: &MethodCall,
    ) -> Result<MethodOutput, u32> {
        use display_manager as dm;
        let state = self.display_managers.entry(service_id).or_default();
        // Preserve the previous fallback shape: zeroed scalar outputs up to
        // the caller-provided scalar capacity.
        let scalar = || vec![0u64; (call.scalar_output_capacity as usize).min(16)];
        match call.selector {
            dm::OPEN | dm::OPEN_DEFAULT => {
                state.opened = true;
                if call.selector == dm::OPEN_DEFAULT {
                    state.default_opened = true;
                }
                let mut inband = Vec::new();
                if call.inband_output_capacity >= 4 {
                    inband.resize(4, 0);
                }
                Ok(MethodOutput {
                    scalar: scalar(),
                    inband,
                    ..Default::default()
                })
            }
            dm::CAPABILITIES_GET => {
                // WindowServer issues selector 0x0e with a 4-byte in-band
                // output before display enumeration; bit 0 advertises the
                // synthetic display wall capability.
                let mut inband = Vec::new();
                if call.inband_output_capacity >= dm::CAPABILITIES_SIZE as u32 {
                    inband.extend_from_slice(&state.capabilities.to_le_bytes());
                }
                Ok(MethodOutput {
                    scalar: scalar(),
                    inband,
                    ..Default::default()
                })
            }
            dm::ALLOCATION_GET => Ok(MethodOutput {
                scalar: scalar(),
                inband: dm::encode_allocation_get(state),
                ..Default::default()
            }),
            dm::ALLOCATION_GET_V2 => Ok(MethodOutput {
                scalar: scalar(),
                inband: dm::encode_allocation_get_v2(state),
                ..Default::default()
            }),
            dm::ALLOCATION_SET => {
                let requests = dm::parse_allocation_set(&call.inband_input)?;
                for request in &requests {
                    state.validate_allocation(request)?;
                }
                for request in requests {
                    state.apply_allocation(request)?;
                }
                Ok(MethodOutput {
                    scalar: scalar(),
                    ..Default::default()
                })
            }
            dm::VALIDATE_ALLOCATION_SET | dm::VALIDATE_ALLOCATION_SET_EX => {
                let requests = dm::parse_allocation_set(&call.inband_input)?;
                let mut results = Vec::with_capacity(requests.len());
                for request in requests {
                    let flags = state.validation_flags(&request)?;
                    results.push(dm::AllocationValidation {
                        allocation: request,
                        accepted: true,
                        flags,
                    });
                }
                let inband = if call.selector == dm::VALIDATE_ALLOCATION_SET {
                    dm::encode_validate_allocation(&results)
                } else {
                    dm::encode_validate_allocation_ex(&results)
                };
                Ok(MethodOutput {
                    scalar: scalar(),
                    inband,
                    ..Default::default()
                })
            }
            dm::RECONFIG_COMPLETE => {
                let display_ids = dm::parse_reconfig_complete(&call.inband_input)?;
                if display_ids.iter().any(|id| *id != state.display_id) {
                    return Err(KIORETURN_NOT_FOUND);
                }
                state.last_reconfig_ids = display_ids;
                state.reconfig_pending = false;
                Ok(MethodOutput {
                    scalar: scalar(),
                    ..Default::default()
                })
            }
            dm::REARRANGE => {
                let entries = dm::parse_rearrange(&call.inband_input)?;
                if entries.iter().any(|entry| entry.display_id != state.display_id) {
                    return Err(KIORETURN_NOT_FOUND);
                }
                if !entries.is_empty() {
                    state.display_order = entries.iter().map(|entry| entry.display_id).collect();
                }
                state.last_rearrange = entries;
                Ok(MethodOutput {
                    scalar: scalar(),
                    ..Default::default()
                })
            }
            dm::MAPPING_GET => Ok(MethodOutput {
                scalar: scalar(),
                inband: dm::encode_mapping_get(state),
                ..Default::default()
            }),
            dm::MAPPING_SET => {
                let requests = dm::parse_mapping_set(&call.inband_input)?;
                for request in &requests {
                    state.validate_mapping_request(request)?;
                }
                for request in &requests {
                    state.apply_mapping_request(request);
                }
                Ok(MethodOutput {
                    scalar: scalar(),
                    ..Default::default()
                })
            }
            dm::DISPLAY_WALL_ENUMERATE => Ok(MethodOutput {
                scalar: scalar(),
                inband: dm::encode_display_wall_enumerate(state),
                ..Default::default()
            }),
            dm::DISPLAY_WALL_VALIDATE_CONFIG | dm::DISPLAY_WALL_ENABLE => {
                let config = dm::parse_wall_config(&call.inband_input)?;
                state.validate_wall_config(&config)?;
                if call.selector == dm::DISPLAY_WALL_ENABLE {
                    state.wall_enabled = true;
                    state.wall_config = Some(config);
                }
                Ok(MethodOutput {
                    scalar: scalar(),
                    ..Default::default()
                })
            }
            dm::DISPLAY_WALL_DISABLE => {
                let display_id = call.scalar_input.first().copied().unwrap_or(0) as u32;
                if display_id != 0 && display_id != state.display_id {
                    return Err(KIORETURN_NOT_FOUND);
                }
                state.wall_enabled = false;
                state.wall_config = None;
                Ok(MethodOutput {
                    scalar: scalar(),
                    ..Default::default()
                })
            }
            dm::DISPLAY_WALL_STATUS => {
                let display_id = call.scalar_input.first().copied().unwrap_or(0) as u32;
                if display_id != 0 && display_id != state.display_id {
                    return Err(KIORETURN_NOT_FOUND);
                }
                Ok(MethodOutput {
                    scalar: scalar(),
                    ..Default::default()
                })
            }
            _ => {
                // Unknown selectors keep the previous conservative in-band
                // success reply (four zero bytes when capacity allows).
                let mut inband = Vec::new();
                if call.inband_output_capacity >= 4 {
                    inband.resize(4, 0);
                }
                Ok(MethodOutput {
                    scalar: scalar(),
                    inband,
                    ..Default::default()
                })
            }
        }
    }

    fn smc_lookup(&self, key: &str) -> Option<Vec<u8>> {
        if let Some(value) = self.smc_overrides.get(key) {
            return Some(value.clone());
        }
        smc_key_value(key)
    }

    fn dispatch_smc(&mut self, call: &MethodCall) -> Result<MethodOutput, u32> {
        match call.selector {
            smc::OPEN => Ok(MethodOutput {
                scalar: vec![1],
                ..Default::default()
            }),
            smc::CLOSE | smc::WRITE_KEY => Ok(MethodOutput::default()),
            smc::HANDLE_YPC_EVENT | smc::READ_KEY => {
                let Some(key) = smc_key(call) else {
                    return Err(KIORETURN_BAD_ARGUMENT);
                };
                let key_str = String::from_utf8_lossy(&key).into_owned();
                match self.smc_lookup(&key_str) {
                    Some(value) => Ok(MethodOutput {
                        scalar: vec![value.len() as u64],
                        inband: value,
                        ..Default::default()
                    }),
                    None => Err(KIORETURN_NOT_FOUND),
                }
            }
            smc::GET_KEY_COUNT => Ok(MethodOutput {
                scalar: vec![256],
                ..Default::default()
            }),
            smc::GET_KEY_FROM_INDEX => {
                let index = call.scalar_input.first().copied().unwrap_or(0) as usize;
                let keys = smc_known_keys();
                if index >= keys.len() {
                    return Err(KIORETURN_NOT_FOUND);
                }
                let key = keys[index];
                let key_bytes: [u8; 4] = key.as_bytes().try_into().unwrap();
                Ok(MethodOutput {
                    scalar: vec![u64::from(u32::from_be_bytes(key_bytes))],
                    inband: key_bytes.to_vec(),
                    ..Default::default()
                })
            }
            smc::GET_KEY_INFO => {
                let Some(key) = smc_key(call) else {
                    return Err(KIORETURN_BAD_ARGUMENT);
                };
                let key_str = String::from_utf8_lossy(&key).into_owned();
                let Some(value) = self.smc_lookup(&key_str) else {
                    return Err(KIORETURN_NOT_FOUND);
                };
                // Synthetic SMCKeyInfoData: dataSize, dataType ('ui8 ', 'flt ', ...),
                // dataAttributes.
                let mut info = Vec::with_capacity(12);
                put_u32(&mut info, value.len().min(255) as u32);
                info.extend_from_slice(if value.len() <= 4 { b"ui32" } else { b"ch8*" });
                put_u32(&mut info, 0xd0);
                Ok(MethodOutput {
                    scalar: vec![value.len() as u64],
                    inband: info,
                    ..Default::default()
                })
            }
            _ => Err(KIORETURN_UNSUPPORTED),
        }
    }

    fn dispatch_iosurface(&mut self, call: &MethodCall) -> Result<MethodOutput, u32> {
        match call.selector {
            iosurface::CREATE => {
                let real_client = call.scalar_input.len() <= 1 && !call.inband_input.is_empty();
                let id = self.next_surface_id;
                self.next_surface_id += 1;
                let surface = self.parse_surface_create(id, call);
                let surface_id = surface.id;
                let state = surface.client_state_bytes();
                self.surfaces.insert(surface_id, surface);
                if real_client {
                    Ok(MethodOutput {
                        inband: state,
                        ..Default::default()
                    })
                } else {
                    Ok(MethodOutput {
                        scalar: vec![surface_id],
                        ..Default::default()
                    })
                }
            }
            iosurface::LOOKUP => {
                let id = call.scalar_input.first().copied().unwrap_or(0);
                if self.surfaces.contains_key(&id) {
                    Ok(MethodOutput {
                        scalar: vec![id],
                        ..Default::default()
                    })
                } else {
                    Err(KIORETURN_NOT_FOUND)
                }
            }
            iosurface::LOCK => {
                let id = call.scalar_input.first().copied().unwrap_or(0);
                let surface = self.surfaces.get_mut(&id).ok_or(KIORETURN_NOT_FOUND)?;
                surface.lock_count = surface.lock_count.saturating_add(1);
                Ok(MethodOutput {
                    scalar: vec![u64::from(surface.lock_count)],
                    ..Default::default()
                })
            }
            iosurface::UNLOCK => {
                let id = call.scalar_input.first().copied().unwrap_or(0);
                let surface = self.surfaces.get_mut(&id).ok_or(KIORETURN_NOT_FOUND)?;
                surface.lock_count = surface.lock_count.saturating_sub(1);
                Ok(MethodOutput {
                    scalar: vec![u64::from(surface.lock_count)],
                    ..Default::default()
                })
            }
            iosurface::SET_VALUE => {
                // Shape-based dispatch: real selector 4 is LOOKUP by id with a
                // single scalar and a 0xc68 client-state output struct. The
                // legacy synthetic selector 4 is SET_VALUE with >=2 scalars
                // and/or in-band value bytes.
                if call.scalar_input.len() == 1 && call.inband_input.is_empty() {
                    let id = call.scalar_input[0];
                    let surface = self.surfaces.get(&id).ok_or(KIORETURN_NOT_FOUND)?;
                    return Ok(MethodOutput {
                        inband: surface.client_state_bytes(),
                        ..Default::default()
                    });
                }
                let id = call.scalar_input.first().copied().unwrap_or(0);
                let key = call.scalar_input.get(1).copied().unwrap_or(0);
                let value = if !call.inband_input.is_empty() {
                    call.inband_input.clone()
                } else if let Some(&scalar) = call.scalar_input.get(2) {
                    scalar.to_le_bytes().to_vec()
                } else {
                    Vec::new()
                };
                let surface = self.surfaces.get_mut(&id).ok_or(KIORETURN_NOT_FOUND)?;
                surface.values.insert(key, value);
                Ok(MethodOutput::default())
            }
            iosurface::GET_VALUE => {
                let id = call.scalar_input.first().copied().unwrap_or(0);
                let key = call.scalar_input.get(1).copied().unwrap_or(0);
                let surface = self.surfaces.get(&id).ok_or(KIORETURN_NOT_FOUND)?;
                let Some(value) = surface.values.get(&key).cloned() else {
                    return Err(KIORETURN_NOT_FOUND);
                };
                let len = value.len() as u64;
                Ok(MethodOutput {
                    scalar: vec![len],
                    inband: value,
                    ..Default::default()
                })
            }
            iosurface::INCREMENT_USE_COUNT => {
                let id = call.scalar_input.first().copied().unwrap_or(0);
                let surface = self.surfaces.get_mut(&id).ok_or(KIORETURN_NOT_FOUND)?;
                surface.use_count = surface.use_count.saturating_add(1);
                Ok(MethodOutput {
                    scalar: vec![u64::from(surface.use_count)],
                    ..Default::default()
                })
            }
            iosurface::DECREMENT_USE_COUNT => {
                let id = call.scalar_input.first().copied().unwrap_or(0);
                let surface = self.surfaces.get_mut(&id).ok_or(KIORETURN_NOT_FOUND)?;
                surface.use_count = surface.use_count.saturating_sub(1);
                Ok(MethodOutput {
                    scalar: vec![u64::from(surface.use_count)],
                    ..Default::default()
                })
            }
            iosurface::GET_INFO => {
                let id = call.scalar_input.first().copied().unwrap_or(0);
                let surface = self.surfaces.get(&id).ok_or(KIORETURN_NOT_FOUND)?;
                Ok(MethodOutput {
                    inband: surface.info_bytes(),
                    ..Default::default()
                })
            }
            iosurface::GET_MEMORY_ENTRY => {
                // Shape-based dispatch: real selector 9 is SetValue with no
                // scalars and >=12 bytes of header+plist in-band. Legacy
                // selector 9 is GET_MEMORY_ENTRY with surface id in scalar 0.
                if call.scalar_input.is_empty() && call.inband_input.len() >= 12 {
                    return self.iosurface_set_value(call);
                }
                let id = call.scalar_input.first().copied().unwrap_or(0);
                let requested = call.scalar_input.get(1).copied().unwrap_or(0) as u32;
                let port = self.surface_memory_entry_port(id, requested)?;
                Ok(MethodOutput {
                    ports: vec![port],
                    ..Default::default()
                })
            }
            iosurface::GET_INFO_HEADER => {
                let mut info = vec![0u8; iosurface::INFO_HEADER_SIZE];
                info[0x22..0x24].copy_from_slice(&1u16.to_le_bytes());
                Ok(MethodOutput {
                    inband: info,
                    ..Default::default()
                })
            }
            iosurface::LOOKUP_CLIENT => {
                let arg = call.scalar_input.first().copied().unwrap_or(0);
                let id = self.resolve_surface_lookup_arg(arg)?;
                let surface = self.surfaces.get(&id).ok_or(KIORETURN_NOT_FOUND)?;
                let mut state = surface.client_state_bytes();
                state[0..8].copy_from_slice(
                    &iosurface::CLIENT_STATE_LOCAL_SENTINEL.to_le_bytes(),
                );
                Ok(MethodOutput {
                    inband: state,
                    ..Default::default()
                })
            }
            iosurface::CREATE_MACH_PORT_SELECTOR => {
                let id = call.scalar_input.first().copied().ok_or(KIORETURN_BAD_ARGUMENT)?;
                if !self.surfaces.contains_key(&id) {
                    return Err(KIORETURN_NOT_FOUND);
                }
                let port = self.alloc_port(Object::SurfacePort { surface_id: id });
                Ok(MethodOutput {
                    scalar: vec![u64::from(port)],
                    ..Default::default()
                })
            }
            _ => Err(KIORETURN_UNSUPPORTED),
        }
    }

    fn resolve_surface_lookup_arg(&self, arg: u64) -> Result<u64, u32> {
        let raw = arg as u32;
        if let Some(Object::SurfacePort { surface_id })
        | Some(Object::SurfaceMemoryEntry { surface_id, .. }) = self.ports.get(&raw)
        {
            return Ok(*surface_id);
        }
        if self.surfaces.contains_key(&arg) {
            return Ok(arg);
        }
        Err(KIORETURN_NOT_FOUND)
    }

    fn iosurface_set_value(&mut self, call: &MethodCall) -> Result<MethodOutput, u32> {
        let dict = extract_plist_dict(&call.inband_input);
        let header = &call.inband_input[..call.inband_input.len().min(12)];
        let mut id = None;
        for off in [0usize, 4, 8] {
            if off + 4 <= header.len() {
                let candidate = u32::from_le_bytes(header[off..off + 4].try_into().unwrap()) as u64;
                if self.surfaces.contains_key(&candidate) {
                    id = Some(candidate);
                    break;
                }
            }
        }
        if id.is_none()
            && let Some(d) = dict.as_ref()
        {
            for key in ["IOSurfaceID", "IOSurfaceSurfaceID", "SurfaceID", "ID", "id"] {
                if let Some(v) = d.get(key).and_then(Value::as_u64)
                    && self.surfaces.contains_key(&v)
                {
                    id = Some(v);
                    break;
                }
            }
        }
        let id = match id {
            Some(id) => id,
            None if self.surfaces.len() == 1 => *self.surfaces.keys().next().unwrap(),
            None => return Err(KIORETURN_NOT_FOUND),
        };
        if let Some(d) = dict {
            let key = ["IOSurfaceKey", "Key", "key"]
                .iter()
                .find_map(|k| d.get(*k).and_then(Value::as_u64))
                .unwrap_or(0);
            let value = ["IOSurfaceValue", "Value", "value"]
                .iter()
                .find_map(|k| d.get(*k))
                .map(|v| match v {
                    Value::Data(bytes) => bytes.clone(),
                    Value::String(s) => s.as_bytes().to_vec(),
                    Value::Integer(n) => (*n as u64).to_le_bytes().to_vec(),
                    _ => Vec::new(),
                })
                .unwrap_or_default();
            if let Some(surface) = self.surfaces.get_mut(&id) {
                surface.values.insert(key, value);
            }
        }
        let mut out = vec![0u8; 4];
        if call.inband_output_capacity == 0 {
            out.clear();
        }
        Ok(MethodOutput {
            inband: out,
            ..Default::default()
        })
    }
    fn parse_surface_create(&self, id: u64, call: &MethodCall) -> Surface {
        let mut width = call.scalar_input.first().copied().unwrap_or(0) as u32;
        let mut height = call.scalar_input.get(1).copied().unwrap_or(0) as u32;
        let mut bpr = call.scalar_input.get(2).copied().unwrap_or(0) as u32;
        let mut pixel_format = call.scalar_input.get(3).copied().unwrap_or(0) as u32;
        let mut bpe = call.scalar_input.get(4).copied().unwrap_or(0) as u32;
        let mut alloc_size = call.scalar_input.get(5).copied().unwrap_or(0);
        let mut element_width = 1u32;
        let mut element_height = 1u32;
        let mut protection_options = 0u64;
        let mut name: Option<String> = None;

        if !call.inband_input.is_empty() {
            let direct = extract_plist_dict(&call.inband_input);
            if let Some(mut dict) = direct {
                // Real framework create dictionaries may wrap the surface
                // properties in CreationProperties.
                for key in ["CreationProperties", "IOSurfaceCreationProperties"] {
                    if let Some(nested) = dict.get(key).and_then(Value::as_dict).cloned() {
                        for (k, v) in nested {
                            dict.entry(k).or_insert(v);
                        }
                    }
                }
                let mut plane_dict: Option<Dictionary> = None;
                if let Some(v) = dict.get("PlaneInfo").and_then(Value::as_array)
                    && let Some(first) = v.first().and_then(Value::as_dict)
                {
                    plane_dict = Some(first.clone());
                } else if let Some(d) = dict.get("PlaneInfo").and_then(Value::as_dict) {
                    plane_dict = Some(d.clone());
                }
                if let Some(plane) = plane_dict {
                    if let Some(v) = first_u64(&plane, &["IOSurfacePlaneWidth", "Width", "width"]) {
                        width = v as u32;
                    }
                    if let Some(v) = first_u64(&plane, &["IOSurfacePlaneHeight", "Height", "height"]) {
                        height = v as u32;
                    }
                    if let Some(v) = first_u64(&plane, &["IOSurfacePlaneBytesPerRow", "BytesPerRow", "bytesPerRow"]) {
                        bpr = v as u32;
                    }
                    if let Some(v) = first_u64(&plane, &["IOSurfacePlaneBytesPerElement", "BytesPerElement", "bytesPerElement"]) {
                        bpe = v as u32;
                    }
                    if let Some(v) = first_u64(&plane, &["ElementWidth", "elementWidth"]) {
                        element_width = v as u32;
                    }
                    if let Some(v) = first_u64(&plane, &["ElementHeight", "elementHeight"]) {
                        element_height = v as u32;
                    }
                }
                if let Some(v) = first_u64(&dict, &["IOSurfaceWidth", "Width"]) {
                    width = v as u32;
                }
                if let Some(v) = first_u64(&dict, &["IOSurfaceHeight", "Height"]) {
                    height = v as u32;
                }
                if let Some(v) = first_u64(&dict, &["IOSurfaceBytesPerRow", "BytesPerRow"]) {
                    bpr = v as u32;
                }
                if let Some(v) = first_u64(&dict, &["IOSurfacePixelFormat", "PixelFormat"]) {
                    pixel_format = v as u32;
                }
                if let Some(v) = first_u64(&dict, &["IOSurfaceBytesPerElement", "BytesPerElement"]) {
                    bpe = v as u32;
                }
                if let Some(v) = first_u64(&dict, &["IOSurfaceElementWidth", "ElementWidth"]) {
                    element_width = v as u32;
                }
                if let Some(v) = first_u64(&dict, &["IOSurfaceElementHeight", "ElementHeight"]) {
                    element_height = v as u32;
                }
                if let Some(v) = first_u64(&dict, &["IOSurfaceAllocSize", "AllocSize"]) {
                    alloc_size = v;
                }
                if let Some(v) = first_u64(
                    &dict,
                    &["IOSurfaceProtectionOptions", "ProtectionOptions"],
                ) {
                    protection_options = v;
                }
                name = ["IOSurfaceName", "Name"]
                    .iter()
                    .find_map(|k| dict.get(*k).and_then(Value::as_str))
                    .map(str::to_string);
            } else if call.inband_input.len() >= 16 {
                // Legacy synthetic packed geometry fallback.
                width = u32::from_le_bytes(call.inband_input[0..4].try_into().unwrap());
                height = u32::from_le_bytes(call.inband_input[4..8].try_into().unwrap());
                bpr = u32::from_le_bytes(call.inband_input[8..12].try_into().unwrap());
                pixel_format = u32::from_le_bytes(call.inband_input[12..16].try_into().unwrap());
                if call.inband_input.len() >= 20 {
                    bpe = u32::from_le_bytes(call.inband_input[16..20].try_into().unwrap());
                }
            }
        }

        if width == 0 {
            width = 64;
        }
        if height == 0 {
            height = 64;
        }
        if pixel_format == 0 {
            pixel_format = iosurface::DEFAULT_PIXEL_FORMAT;
        }
        if bpe == 0 {
            bpe = pixel_format_bytes_per_element(pixel_format);
        }
        if element_width == 0 {
            element_width = 1;
        }
        if element_height == 0 {
            element_height = 1;
        }
        if bpr == 0 {
            bpr = width.saturating_mul(bpe);
        }
        if alloc_size == 0 {
            alloc_size = u64::from(bpr).saturating_mul(u64::from(height));
        }
        let mut values = BTreeMap::new();
        if let Some(name) = name {
            values.insert(1, name.into_bytes());
        }
        Surface {
            id,
            width,
            height,
            bytes_per_row: bpr,
            bytes_per_element: bpe,
            pixel_format,
            alloc_size,
            seed: (id as u32).wrapping_mul(0x9e37_79b9).wrapping_add(1),
            lock_count: 0,
            use_count: 1,
            values,
            shm_id: 0,
            shm_size: 0,
            shm_backing_size: 0,
            element_width,
            element_height,
            protection_options,
        }
    }
}
// ---------------------------------------------------------------------------
// Wire helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct MsgHeader {
    bits: u32,
    size: u32,
    remote: u32,
    #[allow(dead_code)]
    local: u32,
    #[allow(dead_code)]
    voucher: u32,
    id: i32,
}

fn parse_header(bytes: &[u8]) -> Option<MsgHeader> {
    if bytes.len() < 24 {
        return None;
    }
    let u32_at = |off: usize| u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
    Some(MsgHeader {
        bits: u32_at(0),
        size: u32_at(4),
        remote: u32_at(8),
        local: u32_at(12),
        voucher: u32_at(16),
        id: i32::from_le_bytes(bytes[20..24].try_into().unwrap()),
    })
}

#[derive(Debug, Clone, Copy)]
enum Desc {
    Port { name: u32, disposition: u8 },
    Ool { address: u64, size: u32 },
}

#[derive(Debug, Clone, Copy)]
enum OutDesc {
    Port { name: u32 },
    Ool { address: u64, size: u32 },
}

struct Request<'a> {
    header: MsgHeader,
    bytes: &'a [u8],
    descs: Vec<Desc>,
    ool_blobs: Vec<Vec<u8>>,
    body_offset: usize,
}

impl<'a> Request<'a> {
    fn parse(header: MsgHeader, bytes: &'a [u8], ool_inputs: &[Vec<u8>]) -> Option<Self> {
        let len = (header.size as usize).clamp(24, bytes.len());
        let bytes = &bytes[..len];
        let mut descs = Vec::new();
        let mut pos = 24usize;
        let mut ool_index = 0usize;
        let mut ool_blobs = Vec::new();
        if header.bits & MACH_MSGH_BITS_COMPLEX != 0 {
            if len < 28 {
                return None;
            }
            let count = u32::from_le_bytes(bytes[24..28].try_into().unwrap()) as usize;
            if count > 64 {
                return None;
            }
            pos = 28;
            for _ in 0..count {
                if pos + 12 > len {
                    return None;
                }
                let typ = bytes[pos + 11];
                match typ {
                    MACH_MSG_PORT_DESCRIPTOR => {
                        if pos + 12 > len {
                            return None;
                        }
                        let name = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
                        let disposition = bytes[pos + 10];
                        descs.push(Desc::Port { name, disposition });
                        pos += 12;
                    }
                    MACH_MSG_OOL_DESCRIPTOR => {
                        if pos + 16 > len {
                            return None;
                        }
                        let address = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
                        let size =
                            u32::from_le_bytes(bytes[pos + 12..pos + 16].try_into().unwrap());
                        descs.push(Desc::Ool { address, size });
                        ool_blobs.push(ool_inputs.get(ool_index).cloned().unwrap_or_default());
                        ool_index += 1;
                        pos += 16;
                    }
                    _ => return None,
                }
            }
        }
        Some(Self {
            header,
            bytes,
            descs,
            ool_blobs,
            body_offset: pos,
        })
    }

    fn header_and_inline(&self) -> Option<(MsgHeader, &'a [u8])> {
        let start = self.body_offset.checked_add(8)?;
        let data = self.bytes.get(start..)?;
        Some((self.header, data))
    }

    fn port_descriptor(&self, index: usize) -> Option<(u32, u8)> {
        self.descs
            .iter()
            .filter_map(|desc| match desc {
                Desc::Port { name, disposition } => Some((*name, *disposition)),
                _ => None,
            })
            .nth(index)
    }

    #[allow(dead_code)]
    fn ool_descriptor(&self, index: usize) -> Option<(u64, u32)> {
        self.descs
            .iter()
            .filter_map(|desc| match desc {
                Desc::Ool { address, size } => Some((*address, *size)),
                _ => None,
            })
            .nth(index)
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.take(4)?;
        Some(u32::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn u64(&mut self) -> Option<u64> {
        let bytes = self.take(8)?;
        Some(u64::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn align4(&mut self) {
        let rem = self.pos % 4;
        if rem != 0 {
            self.pos = self.pos.saturating_add(4 - rem).min(self.data.len());
        }
    }

    /// Reads a MIG compact array: count (u32) followed by `bytes` padded to 4.
    fn inband_array(&mut self, max: usize) -> Option<&'a [u8]> {
        let count = self.u32()? as usize;
        if count > max {
            return None;
        }
        let bytes = self.take(count)?;
        self.align4();
        Some(bytes)
    }

    /// Reads a MIG compact c_string: offset (u32, ignored), count (u32),
    /// bytes padded to 4. A trailing NUL is stripped.
    fn cstring(&mut self, max: usize) -> Option<String> {
        let _offset = self.u32()?;
        let count = self.u32()? as usize;
        if count > max {
            return None;
        }
        let bytes = self.take(count)?;
        self.align4();
        let text = String::from_utf8_lossy(bytes);
        let text = text.trim_end_matches('\0');
        Some(text.to_string())
    }
}

fn parse_scalar_array(r: &mut Reader<'_>) -> Option<Vec<u64>> {
    let count = r.u32()? as usize;
    if count > 16 {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(r.u64()?);
    }
    Some(out)
}

fn parse_struct_array(r: &mut Reader<'_>) -> Option<Vec<u8>> {
    Some(r.inband_array(4096)?.to_vec())
}

fn parse_method_call(r: &mut Reader<'_>, has_ool_output: bool) -> Option<MethodCall> {
    let selector = r.u32()?;
    let scalar_cnt = r.u32()? as usize;
    if scalar_cnt > 16 {
        return None;
    }
    let mut scalar_input = Vec::with_capacity(scalar_cnt);
    for _ in 0..scalar_cnt {
        scalar_input.push(r.u64()?);
    }
    let inband_input = r.inband_array(4096)?.to_vec();
    let ool_input = r.u64()?;
    let ool_input_size = r.u64()?;
    let inband_output_capacity = r.u32()?;
    let scalar_output_capacity = r.u32()?;
    let (ool_output, ool_output_size) = if has_ool_output {
        (r.u64()?, r.u64()?)
    } else {
        (0, 0)
    };
    Some(MethodCall {
        selector,
        scalar_input,
        inband_input,
        ool_input,
        ool_input_size,
        inband_output_capacity,
        scalar_output_capacity,
        ool_output,
        ool_output_size,
    })
}

fn clamp_inband(mut bytes: Vec<u8>, capacity: u32) -> Vec<u8> {
    let cap = capacity as usize;
    if bytes.len() > cap {
        bytes.truncate(cap);
    }
    bytes
}

fn clamp_scalar(mut values: Vec<u64>, capacity: u32) -> Vec<u64> {
    let cap = (capacity as usize).min(16);
    if values.len() > cap {
        values.truncate(cap);
    }
    values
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

fn put_header(out: &mut Vec<u8>, bits: u32, size: u32, id: u32) {
    put_u32(out, bits);
    put_u32(out, size);
    put_u32(out, 0); // remote port (filled by Mach on real systems; zero here)
    put_u32(out, 0); // local port
    put_u32(out, 0); // voucher port
    put_u32(out, id.wrapping_add(MIG_REPLY_OFFSET));
}

fn simple_error(id: u32, ret: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    put_header(&mut out, REPLY_BITS_SIMPLE, 36, id);
    out.extend_from_slice(&NDR_RECORD);
    put_u32(&mut out, ret);
    out
}

fn simple_ok(id: u32, u_data: &[u8]) -> Vec<u8> {
    let size = 36 + u_data.len();
    let mut out = Vec::with_capacity(size);
    put_header(&mut out, REPLY_BITS_SIMPLE, size as u32, id);
    out.extend_from_slice(&NDR_RECORD);
    put_u32(&mut out, 0);
    out.extend_from_slice(u_data);
    out
}

fn cstring_payload(text: &str, max: usize) -> Vec<u8> {
    let max = max.max(1);
    let mut bytes = text.as_bytes().to_vec();
    if bytes.len() >= max {
        bytes.truncate(max - 1);
    }
    bytes.push(0);
    let mut out = Vec::with_capacity(8 + bytes.len().div_ceil(4) * 4);
    put_u32(&mut out, 0); // offset (MiG does not use it)
    put_u32(&mut out, bytes.len() as u32);
    push_padded(&mut out, &bytes);
    out
}

fn cstring_ok(id: u32, text: &str, max: usize) -> Vec<u8> {
    simple_ok(id, &cstring_payload(text, max))
}

fn complex_ok(id: u32, descs: &[OutDesc], u_data: Option<&[u8]>) -> Vec<u8> {
    let desc_bytes: usize = descs
        .iter()
        .map(|desc| match desc {
            OutDesc::Port { .. } => 12,
            OutDesc::Ool { .. } => 16,
        })
        .sum();
    let mut out = Vec::with_capacity(28 + desc_bytes + 8 + u_data.map_or(0, <[u8]>::len));
    let size =
        28 + desc_bytes + if u_data.is_some() { 8 } else { 0 } + u_data.map_or(0, <[u8]>::len);
    put_header(&mut out, REPLY_BITS_COMPLEX, size as u32, id);
    put_u32(&mut out, descs.len() as u32);
    for desc in descs {
        match desc {
            OutDesc::Port { name } => {
                put_u32(&mut out, *name);
                put_u32(&mut out, 0); // pad1
                let word = u32::from(MACH_MSG_TYPE_MOVE_SEND) << 16;
                put_u32(&mut out, word);
                debug_assert_ne!(MACH_MSG_PORT_DESCRIPTOR, 255);
            }
            OutDesc::Ool { address, size } => {
                put_u64(&mut out, *address);
                out.push(1); // deallocate
                out.push(0); // copy = MACH_MSG_PHYSICAL_COPY
                out.push(0); // pad
                out.push(MACH_MSG_OOL_DESCRIPTOR);
                put_u32(&mut out, *size);
            }
        }
    }
    if let Some(u_data) = u_data {
        out.extend_from_slice(&NDR_RECORD);
        out.extend_from_slice(u_data);
    }
    out
}

fn first_u64(dict: &Dictionary, keys: &[&str]) -> Option<u64> {
    keys.iter().find_map(|key| dict.get(*key).and_then(Value::as_u64))
}

/// Extracts a plist dictionary from an in-band buffer that may carry a small
/// binary header before the serialized IOKit (`d3`) or CF (`bplist00`) form.
fn extract_plist_dict(bytes: &[u8]) -> Option<Dictionary> {
    let mut offsets = vec![0usize];
    for i in 0..bytes.len().min(256) {
        let rest = &bytes[i..];
        if i != 0
            && (rest.starts_with(b"bplist00")
                || rest.starts_with(&[0xd3, 0, 0, 0])
                || rest.starts_with(b"<"))
        {
            offsets.push(i);
        }
    }
    for off in offsets {
        let slice = &bytes[off..];
        if let Ok(Value::Dictionary(dict)) = plist::parse(slice) {
            return Some(dict);
        }
        let trimmed_len = slice.iter().rposition(|b| *b != 0).map(|i| i + 1).unwrap_or(0);
        if trimmed_len > 0
            && trimmed_len < slice.len()
            && let Ok(Value::Dictionary(dict)) = plist::parse(&slice[..trimmed_len])
        {
            return Some(dict);
        }
    }
    None
}

fn parse_matching(bytes: &[u8]) -> Result<Dictionary, u32> {
    if bytes.is_empty() {
        return Ok(Dictionary::new());
    }
    let value = plist::parse(bytes).map_err(|_| KIORETURN_BAD_ARGUMENT)?;
    match value {
        Value::Dictionary(dict) => Ok(dict),
        _ => Err(KIORETURN_BAD_ARGUMENT),
    }
}

fn property_raw_bytes(value: &Value) -> Option<Vec<u8>> {
    match value {
        Value::Data(bytes) => Some(bytes.clone()),
        Value::String(s) => {
            let mut bytes = s.as_bytes().to_vec();
            bytes.push(0);
            Some(bytes)
        }
        Value::Bool(true) => Some(b"Yes\0".to_vec()),
        Value::Bool(false) => Some(b"No\0".to_vec()),
        Value::Integer(n) => {
            let unsigned = *n as u64;
            let bytes = if unsigned <= 0xFF {
                vec![unsigned as u8]
            } else if unsigned <= 0xFFFF {
                (unsigned as u16).to_le_bytes().to_vec()
            } else if unsigned <= 0xFFFF_FFFF {
                (unsigned as u32).to_le_bytes().to_vec()
            } else {
                unsigned.to_le_bytes().to_vec()
            };
            Some(bytes)
        }
        _ => None,
    }
}

fn smc_key(call: &MethodCall) -> Option<[u8; 4]> {
    if call.inband_input.len() >= 4 {
        return Some([
            call.inband_input[0],
            call.inband_input[1],
            call.inband_input[2],
            call.inband_input[3],
        ]);
    }
    let value = *call.scalar_input.first()? as u32;
    let be = value.to_be_bytes();
    if smc_key_known(std::str::from_utf8(&be).unwrap_or("")) {
        return Some(be);
    }
    let le = value.to_le_bytes();
    if smc_key_known(std::str::from_utf8(&le).unwrap_or("")) {
        return Some(le);
    }
    Some(be)
}

fn smc_known_keys() -> &'static [&'static str] {
    &[
        "#KEY", "$Num", "REV ", "OSK0", "OSK1", "MSTf", "NTOK", "AC-N", "AC-P", "BEMB", "BNum",
        "BSN#", "DPLM", "Ldwn", "Lsen", "MOAC", "SBF!", "SPHT", "TC0P", "TC0D", "TC0E", "TC0F",
        "TC0H", "TC0C", "TC1P", "TC1D", "TC1E", "TC2P", "TC2D", "TC3P", "TA0P", "TA1P", "TG0P",
        "TG0D", "TG0H", "TM0P", "Tp0P", "Tp1P", "TH0P", "TN0P", "TB0T", "TB1T", "TB2T", "Ts0P",
        "Ts1P", "Ts2P", "TW0P", "PSTR", "CLKT", "STMP", "MSTr", "F0Ac", "F0Mn", "F0Mx", "F0ID",
        "B0AC", "B0FC", "B0St", "B0TF", "B0CT", "B0AV", "B0RM", "B0SN", "B0Qp", "B0IM", "B0VL",
        "B0CE", "B0CR", "B0Dc", "B0DI", "B0AI", "B0BI", "B0Cl", "B0Fl", "B0Li", "B0St", "B0TF",
        "ACID", "ACFP", "ACEN", "MPRr", "SP87", "SP5D", "RPlt", "DTTG", "SIT!",
    ]
}

fn smc_key_known(key: &str) -> bool {
    smc_known_keys().contains(&key)
}

fn smc_fixed_key(key: &str, len: usize, fill: u8) -> Vec<u8> {
    let mut out = vec![fill; len];
    let bytes = key.as_bytes();
    let n = bytes.len().min(len);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

fn smc_key_value(key: &str) -> Option<Vec<u8>> {
    let temp_sp78: [u8; 2] = [0x28, 0x00]; // 40.0 C in fixed 8.8 format
    match key {
        "#KEY" | "$Num" => Some(256u32.to_le_bytes().to_vec()),
        "REV " => Some(vec![0x01, 0x02, 0x00, 0x00]),
        "OSK0" | "OSK1" => Some(vec![0x41; 32]),
        "MSTf" | "NTOK" | "DPLM" | "MOAC" | "PSTR" | "MSTr" => Some(vec![0, 0, 0, 0]),
        "Ldwn" | "Lsen" => Some(vec![0x00, 0x01]),
        "AC-N" => Some(vec![0x00]),
        "AC-P" => Some(vec![0x00, 0x01]),
        "BEMB" => Some(vec![0x00]),
        "BNum" => Some(vec![0x01]),
        "BSN#" => Some(smc_fixed_key("C02VIRTUAL001", 16, 0)),
        "SBF!" => Some(vec![0x01]),
        "SPHT" => Some(temp_sp78.to_vec()),
        "TC0P" | "TC0D" | "TC0E" | "TC0F" | "TC0H" | "TC0C" | "TC1P" | "TC1D" | "TC1E" | "TC2P"
        | "TC2D" | "TC3P" | "TA0P" | "TA1P" | "TG0P" | "TG0D" | "TG0H" | "TM0P" | "Tp0P"
        | "Tp1P" | "TH0P" | "TN0P" | "TW0P" | "Ts0P" | "Ts1P" | "Ts2P" => Some(temp_sp78.to_vec()),
        "TB0T" | "TB1T" | "TB2T" => Some(vec![0x07, 0xd0]), // 30.0 C
        "CLKT" => Some(24_000_000u32.to_le_bytes().to_vec()),
        "STMP" => Some(0u32.to_le_bytes().to_vec()),
        "F0Ac" | "F0Mn" | "F0Mx" => Some(1200u16.to_be_bytes().to_vec()),
        "F0ID" => Some(b"Fan0".to_vec()),
        "B0AC" | "B0FC" => Some(100u16.to_le_bytes().to_vec()),
        "B0St" => Some(vec![0x00]),
        "B0TF" => Some(vec![0x0f, 0xa0]),
        "B0CT" => Some(3u16.to_le_bytes().to_vec()),
        "B0AV" => Some(12_000u16.to_le_bytes().to_vec()),
        "B0RM" => Some(0u16.to_le_bytes().to_vec()),
        "B0SN" => Some(smc_fixed_key("C02VIRTUAL001", 16, 0)),
        "B0Qp" => Some(100u16.to_le_bytes().to_vec()),
        "B0IM" => Some(0u16.to_le_bytes().to_vec()),
        "B0VL" => Some(12_000u16.to_le_bytes().to_vec()),
        "ACID" => Some(vec![0x01, 0x00, 0x00, 0x00]),
        "ACFP" | "ACEN" => Some(vec![0x01]),
        "MPRr" | "SIT!" | "SP87" | "SP5D" | "RPlt" | "DTTG" => Some(vec![0, 0, 0, 0]),
        "B0CE" | "B0CR" => Some(100u16.to_le_bytes().to_vec()),
        "B0Dc" | "B0DI" | "B0AI" | "B0BI" => Some(0u16.to_le_bytes().to_vec()),
        "B0Cl" | "B0Fl" | "B0Li" => Some(vec![0x00, 0x01]),
        _ => None,
    }
}

/// Default bytes-per-pixel for common IOSurface fourcc formats when the
/// caller does not supply `IOSurfaceBytesPerElement`.
fn pixel_format_bytes_per_element(format: u32) -> u32 {
    match format.to_be_bytes() {
        [b'L', b'0', b'0', b'8']
        | [b'l', b'0', b'0', b'8']
        | [b'G', b'R', b'A', b'Y']
        | [b'R', b'8', b' ', b' '] => 1,
        [b'5', b'6', b'5', b' '] | [b'4', b'4', b'4', b'4'] => 2,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mig::display_manager as dm;
    use crate::plist;

    fn header(bits: u32, size: u32, remote: u32, id: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(24);
        put_u32(&mut out, bits);
        put_u32(&mut out, size);
        put_u32(&mut out, remote);
        put_u32(&mut out, 0x1234); // reply port
        put_u32(&mut out, 0);
        put_u32(&mut out, id);
        out
    }

    fn simple_request(id: u32, remote: u32, u_data: &[u8]) -> Vec<u8> {
        let size = 32 + u_data.len();
        let mut out = header(0x1513, size as u32, remote, id);
        out.extend_from_slice(&NDR_RECORD);
        out.extend_from_slice(u_data);
        out
    }

    fn no_arg_request(id: u32, remote: u32) -> Vec<u8> {
        header(0x1513, 24, remote, id)
    }

    fn port_desc(name: u32, disposition: u8) -> Vec<u8> {
        let mut out = Vec::new();
        put_u32(&mut out, name);
        put_u32(&mut out, 0);
        let word = (u32::from(disposition) << 16) & 0xffff_0000;
        put_u32(&mut out, word);
        out
    }

    fn ool_desc(address: u64, size: u32) -> Vec<u8> {
        let mut out = Vec::new();
        put_u64(&mut out, address);
        out.push(0);
        out.push(0);
        out.push(0);
        out.push(MACH_MSG_OOL_DESCRIPTOR);
        put_u32(&mut out, size);
        out
    }

    fn complex_request(
        id: u32,
        remote: u32,
        descs: &[Vec<u8>],
        u_data: &[u8],
        with_ndr: bool,
    ) -> Vec<u8> {
        let desc_len: usize = descs.iter().map(Vec::len).sum();
        let size = 28 + desc_len + if with_ndr { 8 } else { 0 } + u_data.len();
        let mut out = header(0x8000_1513, size as u32, remote, id);
        put_u32(&mut out, descs.len() as u32);
        for desc in descs {
            out.extend_from_slice(desc);
        }
        if with_ndr {
            out.extend_from_slice(&NDR_RECORD);
        }
        out.extend_from_slice(u_data);
        out
    }

    fn push_cstring(ud: &mut Vec<u8>, text: &str) {
        let mut bytes = text.as_bytes().to_vec();
        bytes.push(0);
        put_u32(ud, 0);
        put_u32(ud, bytes.len() as u32);
        push_padded(ud, &bytes);
    }

    fn push_inband(ud: &mut Vec<u8>, bytes: &[u8]) {
        put_u32(ud, bytes.len() as u32);
        push_padded(ud, bytes);
    }

    fn reply_id(reply: &[u8]) -> u32 {
        u32::from_le_bytes(reply[20..24].try_into().unwrap())
    }

    fn reply_bits(reply: &[u8]) -> u32 {
        u32::from_le_bytes(reply[0..4].try_into().unwrap())
    }

    fn reply_size(reply: &[u8]) -> usize {
        u32::from_le_bytes(reply[4..8].try_into().unwrap()) as usize
    }

    fn reply_retcode(reply: &[u8]) -> u32 {
        assert_eq!(reply_size(reply), 36, "simple reply expected");
        assert_eq!(reply_bits(reply) & MACH_MSGH_BITS_COMPLEX, 0);
        u32::from_le_bytes(reply[32..36].try_into().unwrap())
    }

    /// Returns (port name, descriptor disposition, word) from a complex reply
    /// with one port descriptor and no UData.
    fn decode_single_port_reply(reply: &[u8]) -> u32 {
        assert_ne!(reply_bits(reply) & MACH_MSGH_BITS_COMPLEX, 0);
        assert_eq!(reply_size(reply), 40);
        let count = u32::from_le_bytes(reply[24..28].try_into().unwrap());
        assert_eq!(count, 1);
        let name = u32::from_le_bytes(reply[28..32].try_into().unwrap());
        let word = u32::from_le_bytes(reply[36..40].try_into().unwrap());
        assert_eq!(word >> 16, 17); // MOVE_SEND
        name
    }

    fn decode_single_port_reply_with_udata(reply: &[u8]) -> (u32, &[u8]) {
        assert_ne!(reply_bits(reply) & MACH_MSGH_BITS_COMPLEX, 0);
        let count = u32::from_le_bytes(reply[24..28].try_into().unwrap());
        assert_eq!(count, 1);
        let name = u32::from_le_bytes(reply[28..32].try_into().unwrap());
        let word = u32::from_le_bytes(reply[36..40].try_into().unwrap());
        assert_eq!(word >> 16, 17);
        let size = reply_size(reply);
        assert_eq!(&reply[40..48], &NDR_RECORD);
        (name, &reply[48..size])
    }

    fn decode_single_ool_reply(reply: &[u8]) -> (u64, u32, &[u8]) {
        assert_ne!(reply_bits(reply) & MACH_MSGH_BITS_COMPLEX, 0);
        let count = u32::from_le_bytes(reply[24..28].try_into().unwrap());
        assert_eq!(count, 1);
        let address = u64::from_le_bytes(reply[28..36].try_into().unwrap());
        assert_eq!(reply[36], 1); // deallocate
        assert_eq!(reply[39], MACH_MSG_OOL_DESCRIPTOR);
        let size = u32::from_le_bytes(reply[40..44].try_into().unwrap());
        assert_eq!(&reply[44..52], &NDR_RECORD);
        let total = reply_size(reply);
        (address, size, &reply[52..total])
    }

    fn cstring_arg(reply_udata: &[u8]) -> String {
        let count = u32::from_le_bytes(reply_udata[4..8].try_into().unwrap()) as usize;
        let bytes = &reply_udata[8..8 + count];
        String::from_utf8_lossy(bytes)
            .trim_end_matches('\0')
            .to_string()
    }

    fn matching_bin(pairs: &[(&str, Value)]) -> Vec<u8> {
        let dict: Dictionary = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        plist::to_binary(&Value::Dictionary(dict))
    }

    fn match_service(io: &mut Iokit, dict_bytes: &[u8]) -> u32 {
        let mut ud = Vec::new();
        put_u32(&mut ud, dict_bytes.len() as u32);
        push_padded(&mut ud, dict_bytes);
        let req = simple_request(2880, 0x101, &ud);
        let reply = io.handle_mig(&req);
        assert_eq!(reply_id(&reply), 2980);
        decode_single_port_reply(&reply)
    }

    fn open_service(io: &mut Iokit, service_port: u32) -> u32 {
        let descs = vec![port_desc(0x0203, 19), ool_desc(0, 0)];
        let mut ud = Vec::new();
        put_u32(&mut ud, 0); // connect_type
        ud.extend_from_slice(&[0u8; 8]); // ndr
        put_u32(&mut ud, 0); // propertiesCnt
        let req = complex_request(2862, service_port, &descs, &ud, true);
        let reply = io.handle_mig(&req);
        assert_eq!(reply_id(&reply), 2962);
        let (port, data) = decode_single_port_reply_with_udata(&reply);
        assert_eq!(data.len(), 4);
        assert_eq!(u32::from_le_bytes(data.try_into().unwrap()), 0);
        port
    }

    #[allow(clippy::too_many_arguments)]
    fn connect_call(
        io: &mut Iokit,
        conn: u32,
        id: u32,
        selector: u32,
        scalars: &[u64],
        inband_in: &[u8],
        inband_cap: u32,
        scalar_cap: u32,
    ) -> Vec<u8> {
        let mut ud = Vec::new();
        put_u32(&mut ud, selector);
        put_u32(&mut ud, scalars.len() as u32);
        for s in scalars {
            put_u64(&mut ud, *s);
        }
        push_inband(&mut ud, inband_in);
        put_u64(&mut ud, 0); // ool_input
        put_u64(&mut ud, 0); // ool_input_size
        put_u32(&mut ud, inband_cap);
        put_u32(&mut ud, scalar_cap);
        if id != 2872 {
            put_u64(&mut ud, 0); // ool_output
            put_u64(&mut ud, 0); // ool_output_size
        }
        let req = simple_request(id, conn, &ud);
        io.handle_mig(&req)
    }

    fn decode_method_reply(reply: &[u8]) -> (Vec<u8>, Vec<u64>, u64) {
        assert_eq!(reply_bits(reply) & MACH_MSGH_BITS_COMPLEX, 0);
        assert!(matches!(reply_id(reply), 2965 | 2966));
        assert_eq!(u32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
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
        assert_eq!(pos + 8, ret.len());
        (inband, scalars, ool_size)
    }

    #[test]
    fn matching_service_bin_returns_stable_port_and_class() {
        let mut io = Iokit::new();
        let dict = matching_bin(&[("IOProviderClass", Value::String("AppleSMC".into()))]);
        let p1 = match_service(&mut io, &dict);
        let p2 = match_service(&mut io, &dict);
        assert_eq!(p1, p2);
        let entry_id = io.entry_for_port(p1).unwrap();
        assert_eq!(io.registry.entry(entry_id).unwrap().name, "AppleSMC");

        let reply = io.handle_mig(&no_arg_request(2800, p1));
        assert_eq!(reply_id(&reply), 2900);
        assert_eq!(reply_size(&reply), 44 + 12); // 4-byte len+offset+class incl NUL padded
        assert_eq!(u32::from_le_bytes(reply[32..36].try_into().unwrap()), 0);
        assert_eq!(cstring_arg(&reply[36..]), "AppleSMC");
    }

    #[test]
    fn matching_service_string_xml_and_not_found() {
        let mut io = Iokit::new();
        let xml = b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>IOProviderClass</key><string>IOSurfaceRoot</string></dict></plist>";
        let mut ud = Vec::new();
        let mut bytes = xml.to_vec();
        bytes.push(0);
        put_u32(&mut ud, 0);
        put_u32(&mut ud, bytes.len() as u32);
        push_padded(&mut ud, &bytes);
        let reply = io.handle_mig(&simple_request(2873, 0x101, &ud));
        assert_eq!(reply_id(&reply), 2973);
        let port = decode_single_port_reply(&reply);
        assert_eq!(
            io.registry
                .entry(io.entry_for_port(port).unwrap())
                .unwrap()
                .class,
            "IOSurfaceRoot"
        );

        let missing = matching_bin(&[("IOProviderClass", Value::String("NoSuchService".into()))]);
        let mut ud = Vec::new();
        put_u32(&mut ud, missing.len() as u32);
        push_padded(&mut ud, &missing);
        let reply = io.handle_mig(&simple_request(2880, 0x101, &ud));
        assert_eq!(reply_retcode(&reply), KIORETURN_NOT_FOUND);
    }

    #[test]
    fn iterator_next_and_reset() {
        let mut io = Iokit::new();
        let dict = matching_bin(&[("IOProviderClass", Value::String("IOMedia".into()))]);
        let mut ud = Vec::new();
        put_u32(&mut ud, dict.len() as u32);
        push_padded(&mut ud, &dict);
        let reply = io.handle_mig(&simple_request(2881, 0x101, &ud));
        assert_eq!(reply_id(&reply), 2981);
        let iter_port = decode_single_port_reply(&reply);

        let mut names = Vec::new();
        loop {
            let reply = io.handle_mig(&no_arg_request(2802, iter_port));
            if reply_size(&reply) == 36 {
                assert_eq!(reply_retcode(&reply), KIORETURN_NO_DEVICE);
                break;
            }
            let port = decode_single_port_reply(&reply);
            let entry = io.entry_for_port(port).unwrap();
            names.push(io.registry.entry(entry).unwrap().name.clone());
        }
        assert_eq!(
            names,
            vec![
                "disk0",
                "disk0s1",
                "disk0s1s1",
                "disk3",
                "disk3s1",
                "disk3s1s1",
                "disk3s5"
            ]
        );

        let reset = io.handle_mig(&no_arg_request(2803, iter_port));
        assert_eq!(reply_retcode(&reset), 0);
        let reply = io.handle_mig(&no_arg_request(2802, iter_port));
        let port = decode_single_port_reply(&reply);
        assert_eq!(
            io.registry
                .entry(io.entry_for_port(port).unwrap())
                .unwrap()
                .name,
            "disk0"
        );
    }

    #[test]
    fn conforms_to_and_superclass() {
        let mut io = Iokit::new();
        let dict = matching_bin(&[("IOProviderClass", Value::String("AppleSmartBattery".into()))]);
        let port = match_service(&mut io, &dict);
        let mut ud = Vec::new();
        push_cstring(&mut ud, "IOPMPowerSource");
        let reply = io.handle_mig(&simple_request(2801, port, &ud));
        assert_eq!(reply_size(&reply), 40);
        assert_eq!(u32::from_le_bytes(reply[36..40].try_into().unwrap()), 1);

        let mut ud = Vec::new();
        push_cstring(&mut ud, "IOMedia");
        let reply = io.handle_mig(&simple_request(2801, port, &ud));
        assert_eq!(u32::from_le_bytes(reply[36..40].try_into().unwrap()), 0);

        let mut ud = Vec::new();
        push_cstring(&mut ud, "AppleSmartBattery");
        let reply = io.handle_mig(&simple_request(2860, 0x101, &ud));
        assert_eq!(cstring_arg(&reply[36..]), "IOPMPowerSource");
    }

    #[test]
    fn properties_bin_xml_bytes_and_missing() {
        let mut io = Iokit::new();
        let dict = matching_bin(&[("IOProviderClass", Value::String("AppleSMC".into()))]);
        let port = match_service(&mut io, &dict);

        // io_registry_entry_get_property_bin: plane + property + options.
        let mut ud = Vec::new();
        push_cstring(&mut ud, "");
        push_cstring(&mut ud, "IOUserClientClass");
        put_u32(&mut ud, 0);
        let reply = io.handle_mig(&simple_request(2879, port, &ud));
        assert_eq!(reply_id(&reply), 2979);
        let (address, size, udata) = decode_single_ool_reply(&reply);
        assert_eq!(u32::from_le_bytes(udata.try_into().unwrap()), size);
        let blobs = io.take_ool_blobs();
        let blob = blobs.iter().find(|(a, _)| *a == address).unwrap();
        assert_eq!(blob.1.len(), size as usize);
        let value = plist::parse(&blob.1).unwrap();
        assert_eq!(value.as_str(), Some("AppleSMCUserClient"));

        // io_registry_entry_get_property (XML OOL).
        let mut ud = Vec::new();
        push_cstring(&mut ud, "IOUserClientClass");
        let reply = io.handle_mig(&simple_request(2805, port, &ud));
        let (address, size, udata) = decode_single_ool_reply(&reply);
        assert_eq!(u32::from_le_bytes(udata.try_into().unwrap()), size);
        let blobs = io.take_ool_blobs();
        let blob = blobs.iter().find(|(a, _)| *a == address).unwrap();
        let value = plist::parse(&blob.1).unwrap();
        assert_eq!(value.as_str(), Some("AppleSMCUserClient"));

        // io_registry_entry_get_property_bytes (raw integer bytes).
        let mut ud = Vec::new();
        push_cstring(&mut ud, "smc-key-count");
        let reply = io.handle_mig(&simple_request(2812, port, &ud));
        assert_eq!(reply_size(&reply), 44);
        let count = u32::from_le_bytes(reply[36..40].try_into().unwrap());
        assert_eq!(count, 2);
        assert_eq!(&reply[40..42], &[0x00, 0x01]);

        // Missing property -> kIOReturnNotFound.
        let mut ud = Vec::new();
        push_cstring(&mut ud, "");
        push_cstring(&mut ud, "NoSuchProperty");
        put_u32(&mut ud, 0);
        let reply = io.handle_mig(&simple_request(2879, port, &ud));
        assert_eq!(reply_retcode(&reply), KIORETURN_NOT_FOUND);
    }

    #[test]
    fn open_extended_and_smc_methods() {
        let mut io = Iokit::new();
        let dict = matching_bin(&[("IOProviderClass", Value::String("AppleSMC".into()))]);
        let service = match_service(&mut io, &dict);
        let conn = open_service(&mut io, service);
        assert_eq!(io.connection_count(), 1);

        let get_service = io.handle_mig(&no_arg_request(2817, conn));
        let service_again = decode_single_port_reply(&get_service);
        assert_eq!(service_again, service);

        // #KEY as big-endian fourcc in scalar_input[0].
        let key = u64::from(u32::from_be_bytes(*b"#KEY"));
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            smc::HANDLE_YPC_EVENT,
            &[key],
            &[],
            16,
            4,
        );
        let (inband, scalars, ool) = decode_method_reply(&reply);
        assert_eq!(inband, 256u32.to_le_bytes().to_vec());
        assert_eq!(scalars, vec![4]);
        assert_eq!(ool, 0);

        // Unknown key -> kIOReturnNotFound simple error.
        let bad_key = u64::from(u32::from_be_bytes(*b"ZZZZ"));
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            smc::HANDLE_YPC_EVENT,
            &[bad_key],
            &[],
            16,
            4,
        );
        assert_eq!(reply_retcode(&reply), KIORETURN_NOT_FOUND);

        // Unknown selector -> kIOReturnUnsupported.
        let reply = connect_call(&mut io, conn, 2865, 99, &[], &[], 16, 4);
        assert_eq!(reply_retcode(&reply), KIORETURN_UNSUPPORTED);

        let close = io.handle_mig(&no_arg_request(2816, conn));
        assert_eq!(reply_retcode(&close), 0);
        assert_eq!(io.connection_count(), 0);
    }

    #[test]
    fn open_unsupported_service_fails() {
        let mut io = Iokit::new();
        let dict = matching_bin(&[("IOProviderClass", Value::String("IOResources".into()))]);
        let service = match_service(&mut io, &dict);
        let descs = vec![port_desc(0x0203, 19), ool_desc(0, 0)];
        let mut ud = Vec::new();
        put_u32(&mut ud, 0);
        ud.extend_from_slice(&[0u8; 8]);
        put_u32(&mut ud, 0);
        let req = complex_request(2862, service, &descs, &ud, true);
        let reply = io.handle_mig(&req);
        assert_eq!(reply_retcode(&reply), KIORETURN_UNSUPPORTED);
    }

    #[test]
    fn iosurface_create_lock_value_info() {
        let mut io = Iokit::new();
        let dict = matching_bin(&[("IOProviderClass", Value::String("IOSurfaceRoot".into()))]);
        let service = match_service(&mut io, &dict);
        let conn = open_service(&mut io, service);

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iosurface::CREATE,
            &[
                64,
                32,
                256,
                u64::from(iosurface::DEFAULT_PIXEL_FORMAT),
                4,
                0,
            ],
            &[],
            0,
            4,
        );
        let (_, scalars, _) = decode_method_reply(&reply);
        let surface_id = scalars[0];
        assert_eq!(surface_id, 1);
        assert_eq!(io.surfaces().get(&1).unwrap().width, 64);

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iosurface::GET_INFO,
            &[surface_id],
            &[],
            iosurface::INFO_SIZE as u32,
            1,
        );
        let (inband, _, _) = decode_method_reply(&reply);
        assert_eq!(inband.len(), iosurface::INFO_SIZE);
        assert_eq!(u64::from_le_bytes(inband[0..8].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(inband[8..12].try_into().unwrap()), 64);
        assert_eq!(u32::from_le_bytes(inband[12..16].try_into().unwrap()), 32);
        assert_eq!(u32::from_le_bytes(inband[16..20].try_into().unwrap()), 256);
        assert_eq!(
            u32::from_le_bytes(inband[20..24].try_into().unwrap()),
            iosurface::DEFAULT_PIXEL_FORMAT
        );
        assert_ne!(u32::from_le_bytes(inband[24..28].try_into().unwrap()), 0); // seed

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iosurface::LOCK,
            &[surface_id],
            &[],
            0,
            2,
        );
        let (_, scalars, _) = decode_method_reply(&reply);
        assert_eq!(scalars, vec![1]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iosurface::UNLOCK,
            &[surface_id],
            &[],
            0,
            2,
        );
        let (_, scalars, _) = decode_method_reply(&reply);
        assert_eq!(scalars, vec![0]);

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iosurface::SET_VALUE,
            &[surface_id, 0xdead],
            b"hello",
            0,
            0,
        );
        let (_, scalars, _) = decode_method_reply(&reply);
        assert!(scalars.is_empty());
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iosurface::GET_VALUE,
            &[surface_id, 0xdead],
            &[],
            16,
            1,
        );
        let (inband, scalars, _) = decode_method_reply(&reply);
        assert_eq!(inband, b"hello");
        assert_eq!(scalars, vec![5]);

        // lookup on missing surface -> kIOReturnNotFound.
        let reply = connect_call(&mut io, conn, 2865, iosurface::LOOKUP, &[999], &[], 0, 1);
        assert_eq!(reply_retcode(&reply), KIORETURN_NOT_FOUND);
    }

    #[test]
    fn iosurface_backing_request_and_memory_entry_port() {
        let mut io = Iokit::new();
        let dict = matching_bin(&[("IOProviderClass", Value::String("IOSurfaceRoot".into()))]);
        let service = match_service(&mut io, &dict);
        let conn = open_service(&mut io, service);

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iosurface::CREATE,
            &[64, 32, 256, u64::from(iosurface::DEFAULT_PIXEL_FORMAT), 4, 0],
            &[],
            0,
            1,
        );
        let (_, scalars, _) = decode_method_reply(&reply);
        let surface_id = scalars[0];
        let surface = io.surfaces().get(&surface_id).unwrap();
        assert_eq!(surface.alloc_size, 256 * 32);
        assert_eq!(surface.backing_request_size(), 0x4000);
        assert!(io.surfaces_needing_backing().contains(&(surface_id, 0x4000)));

        // Assign fake broker backing (the broker owns the host section).
        assert!(io.set_surface_backing(surface_id, 0x1122_3344, 0x4000, 0x1_0000));
        assert!(io.surfaces_needing_backing().is_empty());

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iosurface::GET_MEMORY_ENTRY,
            &[surface_id],
            &[],
            0,
            1,
        );
        let port = decode_single_port_reply(&reply);
        assert!(port >= IOKIT_PORT_BASE);
        let entries = io.take_surface_memory_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].port, port);
        assert_eq!(entries[0].object_id, 0x1122_3344);
        assert_eq!(entries[0].offset, 0);
        assert_eq!(entries[0].size, 0x4000);
        assert_eq!(entries[0].backing_size, 0x1_0000);
        assert_eq!(entries[0].permission, 3);
        assert!(io.take_surface_memory_entries().is_empty());

        // Invalid protection bits fail cleanly.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iosurface::GET_MEMORY_ENTRY,
            &[surface_id, 0x10],
            &[],
            0,
            1,
        );
        assert_eq!(reply_retcode(&reply), KIORETURN_BAD_ARGUMENT);
        // A surface without assigned backing reports not-ready.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iosurface::CREATE,
            &[16, 16, 64, u64::from(iosurface::DEFAULT_PIXEL_FORMAT), 4, 0],
            &[],
            0,
            1,
        );
        let (_, scalars, _) = decode_method_reply(&reply);
        let second = scalars[0];
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iosurface::GET_MEMORY_ENTRY,
            &[second],
            &[],
            0,
            1,
        );
        assert_eq!(reply_retcode(&reply), KIORETURN_NOT_READY);
    }

    #[test]
    fn connect_method_var_output_and_async_shapes() {
        let mut io = Iokit::new();
        let dict = matching_bin(&[("IOProviderClass", Value::String("IOSurfaceRoot".into()))]);
        let service = match_service(&mut io, &dict);
        let conn = open_service(&mut io, service);

        let reply = connect_call(
            &mut io,
            conn,
            2872,
            iosurface::CREATE,
            &[16, 16, 64, u64::from(iosurface::DEFAULT_PIXEL_FORMAT), 4, 0],
            &[],
            0,
            2,
        );
        assert_ne!(reply_bits(&reply) & MACH_MSGH_BITS_COMPLEX, 0);
        assert_eq!(reply_id(&reply), 2972);
        let count = u32::from_le_bytes(reply[24..28].try_into().unwrap());
        assert_eq!(count, 1);
        assert_eq!(reply[39], MACH_MSG_OOL_DESCRIPTOR);
        let size = reply_size(&reply);
        assert_eq!(&reply[44..52], &NDR_RECORD);
        let ret = &reply[52..size];
        let inband_cnt = u32::from_le_bytes(ret[0..4].try_into().unwrap()) as usize;
        let mut pos = 4 + ((inband_cnt + 3) & !3);
        let scalar_cnt = u32::from_le_bytes(ret[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        let first_scalar = u64::from_le_bytes(ret[pos..pos + 8].try_into().unwrap());
        assert_eq!(scalar_cnt, 1);
        assert_eq!(first_scalar, 1);
        pos += 8;
        let var_cnt = u32::from_le_bytes(ret[pos..pos + 4].try_into().unwrap());
        assert_eq!(var_cnt, 0);

        // io_connect_async_method request: wake port descriptor + reference array + call.
        let wake = port_desc(0x777, 19);
        let mut ud = Vec::new();
        put_u32(&mut ud, 0); // referenceCnt
        put_u32(&mut ud, smc::OPEN); // selector
        put_u32(&mut ud, 0); // scalar_inputCnt
        push_inband(&mut ud, &[]); // inband_input
        put_u64(&mut ud, 0); // ool_input
        put_u64(&mut ud, 0); // ool_input_size
        put_u32(&mut ud, 0); // inband_output capacity
        put_u32(&mut ud, 2); // scalar output capacity
        put_u64(&mut ud, 0);
        put_u64(&mut ud, 0);
        let smc = match_service(
            &mut io,
            &matching_bin(&[("IOProviderClass", Value::String("AppleSMC".into()))]),
        );
        let smc_conn = open_service(&mut io, smc);
        let req = complex_request(2866, smc_conn, &[wake], &ud, true);
        let reply = io.handle_mig(&req);
        let (_, scalars, _) = decode_method_reply(&reply);
        assert_eq!(scalars, vec![1]);
    }

    #[test]
    fn device_tree_iterator_and_path_lookup() {
        let mut io = Iokit::new();
        let mut ud = Vec::new();
        push_cstring(&mut ud, "IODeviceTree");
        put_u32(&mut ud, 0);
        let reply = io.handle_mig(&simple_request(2806, 0x101, &ud));
        let iter = decode_single_port_reply(&reply);
        let first = decode_single_port_reply(&io.handle_mig(&no_arg_request(2802, iter)));
        let first_id = io.entry_for_port(first).unwrap();
        let entry = io.registry.entry(first_id).unwrap();
        assert_eq!(entry.name, "device-tree");
        assert_eq!(entry.class, "IOPlatformExpertDevice");
        let path_reply = {
            let mut ud = Vec::new();
            push_cstring(&mut ud, "IODeviceTree");
            io.handle_mig(&simple_request(2826, first, &ud))
        };
        assert_eq!(cstring_arg(&path_reply[36..]), "IODeviceTree:/");

        // Get child iterator for memory and resolve it to entry path.
        let mut ud = Vec::new();
        push_cstring(&mut ud, "IODeviceTree");
        let child_reply = io.handle_mig(&simple_request(2813, first, &ud));
        let child_iter = decode_single_port_reply(&child_reply);
        let mut names = Vec::new();
        loop {
            let r = io.handle_mig(&no_arg_request(2802, child_iter));
            if reply_size(&r) == 36 {
                break;
            }
            let p = decode_single_port_reply(&r);
            names.push(
                io.registry
                    .entry(io.entry_for_port(p).unwrap())
                    .unwrap()
                    .name
                    .clone(),
            );
        }
        assert_eq!(
            names,
            vec!["chosen", "options", "product", "memory", "cpus", "arm-io"]
        );

        let mut ud = Vec::new();
        push_cstring(&mut ud, "IODeviceTree:/memory");
        let reply = io.handle_mig(&simple_request(2809, 0x101, &ud));
        let mem_port = decode_single_port_reply(&reply);
        let mut ud = Vec::new();
        push_cstring(&mut ud, "");
        let reply = io.handle_mig(&simple_request(2810, mem_port, &ud));
        assert_eq!(cstring_arg(&reply[36..]), "memory");
    }

    #[test]
    fn notification_and_match_property_table() {
        let mut io = Iokit::new();
        let service = match_service(
            &mut io,
            &matching_bin(&[("IOProviderClass", Value::String("AppleSMC".into()))]),
        );
        let dict = matching_bin(&[("IOProviderClass", Value::String("AppleSMC".into()))]);
        let mut ud = Vec::new();
        put_u32(&mut ud, dict.len() as u32);
        push_padded(&mut ud, &dict);
        let reply = io.handle_mig(&simple_request(2882, service, &ud));
        assert_eq!(u32::from_le_bytes(reply[36..40].try_into().unwrap()), 1);

        let mut ud = Vec::new();
        push_cstring(&mut ud, NOTIFICATION_MATCHED);
        put_u32(&mut ud, dict.len() as u32);
        push_padded(&mut ud, &dict);
        put_u32(&mut ud, 0); // referenceCnt
        let req = complex_request(2884, 0x101, &[port_desc(0x555, 19)], &ud, true);
        let reply = io.handle_mig(&req);
        let notif = decode_single_port_reply(&reply);
        let class_reply = io.handle_mig(&no_arg_request(2800, notif));
        assert_eq!(cstring_arg(&class_reply[36..]), "IONotifier");
    }

    fn open_framebuffer(io: &mut Iokit) -> (u64, u32) {
        let service = match_service(
            io,
            &matching_bin(&[(
                "IOProviderClass",
                Value::String("IOMobileFramebuffer".into()),
            )]),
        );
        let service_id = io.entry_for_port(service).expect("framebuffer entry");
        let conn = open_service(io, service);
        (service_id, conn)
    }

    fn open_display_manager(io: &mut Iokit) -> (u64, u32) {
        let service = match_service(
            io,
            &matching_bin(&[(
                "IOProviderClass",
                Value::String("AppleDisplayManager".into()),
            )]),
        );
        let service_id = io
            .entry_for_port(service)
            .expect("display manager entry");
        let conn = open_service(io, service);
        (service_id, conn)
    }

    fn display_manager_allocation_set(entries: &[(u32, u32, u64)]) -> Vec<u8> {
        let mut out = vec![0u8; dm::ALLOCATION_SET_SIZE];
        out[0] = entries.len() as u8;
        for (index, (display_id, width, bandwidth)) in entries.iter().enumerate() {
            let base = 1 + index * dm::ALLOCATION_SET_ENTRY_SIZE;
            out[base..base + 4].copy_from_slice(&display_id.to_le_bytes());
            out[base + 4..base + 8].copy_from_slice(&width.to_le_bytes());
            out[base + 8..base + 16].copy_from_slice(&bandwidth.to_le_bytes());
        }
        out
    }

    fn display_manager_reconfig_complete(display_ids: &[u32]) -> Vec<u8> {
        let mut out = vec![0u8; dm::RECONFIG_COMPLETE_SIZE];
        out[0] = display_ids.len() as u8;
        for (index, display_id) in display_ids.iter().enumerate() {
            let base = 1 + index * 4;
            out[base..base + 4].copy_from_slice(&display_id.to_le_bytes());
        }
        out
    }

    fn display_manager_wall_config(grid: (u32, u32), display_ids: &[u32]) -> Vec<u8> {
        let mut out = vec![0u8; dm::DISPLAY_WALL_CONFIG_SIZE];
        out[0..4].copy_from_slice(&grid.0.to_le_bytes());
        out[4..8].copy_from_slice(&grid.1.to_le_bytes());
        for (index, display_id) in display_ids.iter().enumerate() {
            let base = 8 + index * 4;
            out[base..base + 4].copy_from_slice(&display_id.to_le_bytes());
        }
        out
    }

    fn display_manager_mapping_set(entries: &[dm::DisplayMappingRequest]) -> Vec<u8> {
        let mut out = vec![0u8; dm::MAPPING_SET_SIZE];
        out[0] = entries.len() as u8;
        for (index, entry) in entries.iter().enumerate() {
            let base = 1 + index * dm::MAPPING_SET_ENTRY_SIZE;
            out[base..base + 4].copy_from_slice(&entry.display_id.to_le_bytes());
            out[base + 4..base + 8].copy_from_slice(&entry.mapping_id.to_le_bytes());
            out[base + 8..base + 12].copy_from_slice(&entry.width.to_le_bytes());
            out[base + 12..base + 16].copy_from_slice(&entry.height.to_le_bytes());
            out[base + 16..base + 20].copy_from_slice(&entry.x.to_le_bytes());
            out[base + 20..base + 24].copy_from_slice(&entry.y.to_le_bytes());
            out[base + 24..base + 28].copy_from_slice(&entry.flags.to_le_bytes());
            out[base + 36..base + 38].copy_from_slice(&entry.scale_120ths.to_le_bytes());
        }
        out
    }



    fn swap_record(token: u32, layers: u32, surface: u32) -> Vec<u8> {
        let mut record = vec![0u8; iomfb::SWAP_RECORD_SIZE];
        record[iomfb::swap_record::ID..iomfb::swap_record::ID + 4]
            .copy_from_slice(&token.to_le_bytes());
        let surfaces = iomfb::swap_record::LAYER_SURFACES;
        record[surfaces..surfaces + 4].copy_from_slice(&surface.to_le_bytes());
        record[iomfb::swap_record::LAYERS_SET..iomfb::swap_record::LAYERS_SET + 4]
            .copy_from_slice(&layers.to_le_bytes());
        record
    }

    #[test]
    fn iomobile_framebuffer_properties_modes_and_timings() {
        let mut io = Iokit::new();
        let (service_id, conn) = open_framebuffer(&mut io);
        let entry = io.registry.entry(service_id).expect("entry");
        assert_eq!(entry.class, "IOMobileFramebuffer");
        assert_eq!(
            entry.properties.get("CursorPlane"),
            Some(&Value::Integer(1))
        );
        assert_eq!(entry.properties.get("external"), Some(&Value::Bool(false)));
        assert_eq!(
            entry.user_client,
            Some(UserClientKind::IoMobileFramebuffer)
        );

        let class_reply = io.handle_mig(&no_arg_request(2800, conn));
        assert_eq!(cstring_arg(&class_reply[36..]), "IOMobileFramebufferUserClient");

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::GET_DISPLAY_SIZE,
            &[],
            &[],
            0,
            2,
        );
        let (_, scalars, _) = decode_method_reply(&reply);
        assert_eq!(scalars, vec![1280, 720]);

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SYNTHETIC_GET_MODES,
            &[],
            &[],
            4096,
            1,
        );
        let (inband, scalars, _) = decode_method_reply(&reply);
        let count = scalars[0] as usize;
        assert_eq!(count, 1);
        assert_eq!(inband.len(), count * 16);
        assert_eq!(u32::from_le_bytes(inband[0..4].try_into().unwrap()), 1280);
        assert_eq!(u32::from_le_bytes(inband[4..8].try_into().unwrap()), 720);
        assert_eq!(u32::from_le_bytes(inband[8..12].try_into().unwrap()), 60_000);

        // Published color/timing pair selects the fixed mode.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SET_DIGITAL_OUT_MODE,
            &[100, 1000],
            &[],
            0,
            0,
        );
        let (_, scalars, _) = decode_method_reply(&reply);
        assert!(scalars.is_empty());
        let mode = io
            .framebuffer(service_id)
            .unwrap()
            .display()
            .mode();
        assert_eq!(mode, io.framebuffer(service_id).unwrap().modes()[0]);

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SYNTHETIC_GET_TIMING,
            &[],
            &[],
            0,
            7,
        );
        let (_, scalars, _) = decode_method_reply(&reply);
        assert_eq!(scalars[0], u64::from(mode.width));
        assert_eq!(scalars[1], u64::from(mode.height));
        assert_eq!(scalars[2], u64::from(mode.refresh_mhz));
        assert_eq!(scalars[4], mode.period_ns());
        assert_eq!(scalars[5], 100);
        assert_eq!(scalars[6], 1000);

        // GET_BLOCK(0x40) reports the active color/timing pair at +4/+8.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::GET_BLOCK,
            &[0x40],
            &[],
            64,
            0,
        );
        let (inband, _, _) = decode_method_reply(&reply);
        assert_eq!(inband.len(), 0x2c);
        assert_eq!(u32::from_le_bytes(inband[4..8].try_into().unwrap()), 100);
        assert_eq!(u32::from_le_bytes(inband[8..12].try_into().unwrap()), 1000);

        // Invalid digital-out pair is rejected with kIOReturnNotFound.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SET_DIGITAL_OUT_MODE,
            &[100, 1001],
            &[],
            0,
            0,
        );
        assert_eq!(reply_retcode(&reply), KIORETURN_NOT_FOUND);

        // GET_COLOR_REMAP_MODE and DISPLAYED_FB_SURFACE return scalar values.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::GET_COLOR_REMAP_MODE,
            &[],
            &[],
            0,
            1,
        );
        let (_, scalars, _) = decode_method_reply(&reply);
        assert_eq!(scalars, vec![6]);
    }

    #[test]
    fn iomobile_framebuffer_swap_cursor_brightness_and_completions() {
        let mut io = Iokit::new();
        let (service_id, conn) = open_framebuffer(&mut io);

        // Start and submit a swap with a layer-0 surface and swap nits.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SWAP_BEGIN,
            &[],
            &[],
            0,
            1,
        );
        let (_, scalars, _) = decode_method_reply(&reply);
        let token = scalars[0] as u32;
        assert_eq!(token, 1);
        let mut record = swap_record(token, 1, 42);
        record[iomfb::swap_record::BRIGHTNESS_PRESENT] = 1;
        record[iomfb::swap_record::BRIGHTNESS_NITS
            ..iomfb::swap_record::BRIGHTNESS_NITS + 8]
            .copy_from_slice(&123.5f64.to_le_bytes());
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SWAP_END,
            &[],
            &record,
            0,
            0,
        );
        let (_, _, _) = decode_method_reply(&reply);
        {
            let fb = io.framebuffer(service_id).unwrap();
            assert_eq!(fb.pipe().pending_count(), 0);
            assert_eq!(fb.pipe().refresh_count(), 1);
            assert_eq!(fb.pipe().presented_surface(), Some(42));
            assert_eq!(fb.completions().len(), 1);
            let completion = fb.completions()[0];
            assert_eq!(completion.transaction, token);
            assert_eq!(completion.surface, Some(42));
            assert_eq!(completion.shown_surface, Some(42));
            assert_eq!(completion.refresh, 1);
            assert_eq!(fb.clock_ns(), 16_666_666);
            assert!((fb.brightness_nits() - 123.5).abs() < 0.01);
        }

        // SwapWait on an already-completed token does not refresh again.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SWAP_WAIT,
            &[u64::from(token)],
            &[],
            0,
            1,
        );
        let (_, _, _) = decode_method_reply(&reply);
        {
            let fb = io.framebuffer(service_id).unwrap();
            assert_eq!(fb.pipe().pending_count(), 0);
            assert_eq!(fb.pipe().refresh_count(), 1);
            assert_eq!(fb.clock_ns(), 16_666_666);
        }

        // Cursor image conversion and movement.
        let pixels = [0u8, 0, 255, 255, 128, 128, 128, 128];
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SYNTHETIC_SET_CURSOR_IMAGE,
            &[2, 1, 0, 0],
            &pixels,
            0,
            0,
        );
        let (_, _, _) = decode_method_reply(&reply);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SYNTHETIC_MOVE_CURSOR,
            &[5, 6, 1],
            &[],
            0,
            0,
        );
        let (_, _, _) = decode_method_reply(&reply);
        {
            let cursor = io
                .framebuffer(service_id)
                .unwrap()
                .display()
                .cursor()
                .expect("cursor visible");
            assert_eq!(cursor.x, 5);
            assert_eq!(cursor.y, 6);
            assert_eq!(&cursor.image.rgba[0..4], &[255, 0, 0, 255]);
            assert_eq!(cursor.image.rgba.get(4..8), Some(&[255u8, 255, 255, 128][..]));
        }

        // Cursor-only layer swap moves the cursor and keeps the presented
        // surface; brightness from SetParameter.
        let token = {
            let reply = connect_call(
                &mut io,
                conn,
                2865,
                iomfb::selector::SWAP_BEGIN,
                &[],
                &[],
                0,
                1,
            );
            let (_, scalars, _) = decode_method_reply(&reply);
            scalars[0] as u32
        };
        let mut record = swap_record(token, 2, 0);
        let surfaces = iomfb::swap_record::LAYER_SURFACES;
        record[surfaces + 4..surfaces + 8].copy_from_slice(&55u32.to_le_bytes());
        let dst = iomfb::swap_record::DST_RECTS + 16;
        record[dst..dst + 4].copy_from_slice(&10i32.to_le_bytes());
        record[dst + 4..dst + 8].copy_from_slice(&20i32.to_le_bytes());
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SWAP_END,
            &[],
            &record,
            0,
            0,
        );
        let (_, _, _) = decode_method_reply(&reply);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SWAP_WAIT,
            &[u64::from(token)],
            &[],
            0,
            1,
        );
        let (_, _, _) = decode_method_reply(&reply);
        {
            let fb = io.framebuffer(service_id).unwrap();
            assert_eq!(fb.cursor_surface(), Some(55));
            assert_eq!(fb.pipe().presented_surface(), Some(42));
            let cursor = fb.display().cursor().expect("cursor");
            assert_eq!((cursor.x, cursor.y), (10, 20));
        }

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SYNTHETIC_SET_BRIGHTNESS,
            &[32_768],
            &[],
            0,
            0,
        );
        let (_, _, _) = decode_method_reply(&reply);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SYNTHETIC_GET_BRIGHTNESS,
            &[],
            &[],
            0,
            2,
        );
        let (_, scalars, _) = decode_method_reply(&reply);
        assert_eq!(scalars[0], 32_768);
        assert_eq!(f64::from_bits(scalars[1]), 250.0);

        // SetParameter name 1 carries 16.16 nits.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SET_PARAMETER,
            &[1, 64 << 16],
            &[],
            0,
            0,
        );
        let (_, _, _) = decode_method_reply(&reply);
        assert!((io.framebuffer(service_id).unwrap().brightness_nits() - 64.0).abs() < 0.01);

        // Consecutive swaps each complete at the implicit SwapEnd refresh,
        // so they never accumulate outstanding transactions.
        let before_refreshes = io.framebuffer(service_id).unwrap().pipe().refresh_count();
        for surface in [7u32, 8u32] {
            let reply = connect_call(
                &mut io,
                conn,
                2865,
                iomfb::selector::SWAP_BEGIN,
                &[],
                &[],
                0,
                1,
            );
            let (_, scalars, _) = decode_method_reply(&reply);
            let record = swap_record(scalars[0] as u32, 1, surface);
            let reply = connect_call(
                &mut io,
                conn,
                2865,
                iomfb::selector::SWAP_END,
                &[],
                &record,
                0,
                0,
            );
            let (_, _, _) = decode_method_reply(&reply);
        }
        {
            let fb = io.framebuffer(service_id).unwrap();
            assert_eq!(fb.pipe().pending_count(), 0);
            assert_eq!(fb.pipe().refresh_count(), before_refreshes + 2);
            assert_eq!(fb.pipe().presented_surface(), Some(8));
        }

        // Explicit refresh on an empty pipe succeeds without completions.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SYNTHETIC_REFRESH,
            &[],
            &[],
            128,
            2,
        );
        let (inband, scalars, _) = decode_method_reply(&reply);
        assert_eq!(scalars[0], 0);
        assert!(inband.is_empty());
    }

    #[test]
    fn iomobile_framebuffer_surface_memory_entries_and_scanout() {
        let mut io = Iokit::new();
        let (service_id, conn) = open_framebuffer(&mut io);

        // First request creates the synthetic framebuffer surface; it reports
        // not-ready until shared backing is attached.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SYNTHETIC_GET_FRAMEBUFFER_MEMORY_ENTRY,
            &[3],
            &[],
            0,
            0,
        );
        assert_eq!(reply_retcode(&reply), KIORETURN_NOT_READY);
        let surface_id = io
            .framebuffer(service_id)
            .unwrap()
            .scanout_surface_id()
            .expect("framebuffer surface created");
        let surface = io.surfaces().get(&surface_id).expect("surface").clone();
        assert_eq!(surface.width, 1280);
        assert_eq!(surface.height, 720);
        assert_eq!(surface.bytes_per_row, 1280 * 4);
        assert_eq!(surface.alloc_size, u64::from(surface.bytes_per_row) * 720);

        let logical = surface.backing_request_size();
        assert!(io.set_surface_backing(surface_id, 0x1122_3344, logical, 0x20_0000));
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SYNTHETIC_GET_FRAMEBUFFER_MEMORY_ENTRY,
            &[3],
            &[],
            0,
            128,
        );
        let port = decode_single_port_reply(&reply);
        let entries = io.take_surface_memory_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].port, port);
        assert_eq!(entries[0].object_id, 0x1122_3344);
        assert_eq!(entries[0].size, logical);
        assert_eq!(entries[0].permission, 3);

        // Map an existing IOSurface's backing through the framebuffer client.
        let surface_root = match_service(
            &mut io,
            &matching_bin(&[("IOProviderClass", Value::String("IOSurfaceRoot".into()))]),
        );
        let surface_conn = open_service(&mut io, surface_root);
        let reply = connect_call(
            &mut io,
            surface_conn,
            2865,
            iosurface::CREATE,
            &[64, 32, 256, u64::from(iosurface::DEFAULT_PIXEL_FORMAT), 4, 0],
            &[],
            0,
            1,
        );
        let (_, scalars, _) = decode_method_reply(&reply);
        let other = scalars[0];
        assert!(io.set_surface_backing(other, 0x5566_7788, 0x4000, 0x1_0000));
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SYNTHETIC_GET_SURFACE_MEMORY_ENTRY,
            &[other, 1],
            &[],
            0,
            128,
        );
        let port = decode_single_port_reply(&reply);
        let entries = io.take_surface_memory_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].port, port);
        assert_eq!(entries[0].object_id, 0x5566_7788);
        assert_eq!(entries[0].size, 0x4000);
        assert_eq!(entries[0].permission, 1);

        // Synthetic scanout setup/query uses the shared scanout descriptor.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SYNTHETIC_SET_SCANOUT,
            &[surface_id],
            &[],
            0,
            0,
        );
        let (_, _, _) = decode_method_reply(&reply);
        let scanout = io
            .framebuffer(service_id)
            .unwrap()
            .display()
            .scanout()
            .expect("scanout");
        assert_eq!(scanout.width, 1280);
        assert_eq!(scanout.height, 720);
        assert_eq!(scanout.stride, 5120);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SYNTHETIC_GET_SCANOUT,
            &[],
            &[],
            64,
            0,
        );
        let (inband, _, _) = decode_method_reply(&reply);
        assert_eq!(inband.len(), 24);
        assert_eq!(u32::from_le_bytes(inband[0..4].try_into().unwrap()), 1280);
        assert_eq!(u32::from_le_bytes(inband[8..12].try_into().unwrap()), 5120);

        // SUPPORTED_FRAME_INFO returns one key string and count/version scalars.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SUPPORTED_FRAME_INFO,
            &[0],
            &[],
            64,
            2,
        );
        let (inband, scalars, _) = decode_method_reply(&reply);
        assert_eq!(inband.len(), 64);
        assert_eq!(&inband[..12], b"Issued_time\0");
        assert_eq!(scalars, vec![1, 0]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iomfb::selector::SUPPORTED_FRAME_INFO,
            &[1],
            &[],
            64,
            2,
        );
        assert_eq!(reply_retcode(&reply), KIORETURN_NOT_FOUND);
    }

    #[test]
    fn display_manager_capabilities_open_and_unknown_fallback() {
        let mut io = Iokit::new();
        let (service_id, conn) = open_display_manager(&mut io);

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::CAPABILITIES_GET,
            &[],
            &[],
            4,
            0,
        );
        let (inband, scalars, ool) = decode_method_reply(&reply);
        assert_eq!(inband, dm::CAPABILITY_DISPLAY_WALL.to_le_bytes().to_vec());
        assert!(scalars.is_empty());
        assert_eq!(ool, 0);

        // A shorter-than-word output keeps the previous empty in-band reply.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::CAPABILITIES_GET,
            &[],
            &[],
            2,
            0,
        );
        let (inband, _, _) = decode_method_reply(&reply);
        assert!(inband.is_empty());

        let reply = connect_call(&mut io, conn, 2865, dm::OPEN, &[], &[], 16, 2);
        let (inband, scalars, _) = decode_method_reply(&reply);
        assert_eq!(inband, vec![0; 4]);
        assert_eq!(scalars, vec![0, 0]);
        let reply = connect_call(&mut io, conn, 2865, dm::OPEN_DEFAULT, &[], &[], 4, 0);
        let (inband, _, _) = decode_method_reply(&reply);
        assert_eq!(inband.len(), 4);

        let state = io
            .display_manager(service_id)
            .expect("display manager state");
        assert!(state.opened);
        assert!(state.default_opened);
        assert_eq!(state.capabilities, dm::CAPABILITY_DISPLAY_WALL);
        assert_eq!(
            (state.display_id, state.width, state.height),
            (1, 1280, 720)
        );
        assert_eq!(state.refresh_mhz, 60_000);
        assert_eq!(state.pixel_format, dm::FIXED_PIXEL_FORMAT);
        assert_eq!(state.bytes_per_row, 5120);
        assert_eq!(state.allocation, dm::DisplayAllocation::full_primary());

        let reply = connect_call(&mut io, conn, 2865, 99, &[], &[], 8, 2);
        let (inband, scalars, _) = decode_method_reply(&reply);
        assert_eq!(inband, vec![0; 4]);
        assert_eq!(scalars, vec![0, 0]);
    }

    #[test]
    fn display_manager_allocation_validate_and_reconfig_state() {
        let mut io = Iokit::new();
        let (service_id, conn) = open_display_manager(&mut io);

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::ALLOCATION_GET,
            &[],
            &[],
            dm::ALLOCATION_GET_SIZE as u32,
            0,
        );
        let (inband, _, _) = decode_method_reply(&reply);
        assert_eq!(inband.len(), dm::ALLOCATION_GET_SIZE);
        assert_eq!(inband[0], 1);
        let base = 1;
        assert_eq!(
            u32::from_le_bytes(inband[base..base + 4].try_into().unwrap()),
            1
        );
        assert_eq!(
            u64::from_le_bytes(inband[base + 4..base + 12].try_into().unwrap()),
            dm::FIXED_BANDWIDTH
        );
        assert_eq!(
            u64::from_le_bytes(inband[base + 12..base + 20].try_into().unwrap()),
            dm::FIXED_BANDWIDTH
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 20..base + 24].try_into().unwrap()),
            1280
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 24..base + 28].try_into().unwrap()),
            1280
        );
        assert!(inband[base + 28..].iter().all(|byte| *byte == 0));

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::ALLOCATION_GET_V2,
            &[],
            &[],
            dm::ALLOCATION_GET_V2_SIZE as u32,
            0,
        );
        let (inband, _, _) = decode_method_reply(&reply);
        assert_eq!(inband.len(), dm::ALLOCATION_GET_V2_SIZE);
        assert_eq!(inband[0], 1);
        let base = 1;
        assert_eq!(
            u32::from_le_bytes(inband[base..base + 4].try_into().unwrap()),
            1
        );
        assert_eq!(
            u64::from_le_bytes(inband[base + 4..base + 12].try_into().unwrap()),
            dm::FIXED_BANDWIDTH
        );
        assert_eq!(
            u64::from_le_bytes(inband[base + 12..base + 20].try_into().unwrap()),
            dm::FIXED_BANDWIDTH
        );
        assert_eq!(
            u64::from_le_bytes(inband[base + 20..base + 28].try_into().unwrap()),
            0
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 28..base + 32].try_into().unwrap()),
            1280
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 32..base + 36].try_into().unwrap()),
            1280
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 36..base + 40].try_into().unwrap()),
            0
        );
        assert!(inband[base + 40..].iter().all(|byte| *byte == 0));

        let request = display_manager_allocation_set(&[(1, 1024, 100_000_000)]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::ALLOCATION_SET,
            &[],
            &request,
            0,
            0,
        );
        let _ = decode_method_reply(&reply);
        {
            let state = io.display_manager(service_id).unwrap();
            assert_eq!(
                state.allocation,
                dm::DisplayAllocation {
                    display_id: 1,
                    width: 1024,
                    bandwidth: 100_000_000,
                }
            );
            assert!(state.reconfig_pending);
        }

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::ALLOCATION_GET_V2,
            &[],
            &[],
            dm::ALLOCATION_GET_V2_SIZE as u32,
            0,
        );
        let (inband, _, _) = decode_method_reply(&reply);
        let base = 1;
        assert_eq!(
            u64::from_le_bytes(inband[base + 4..base + 12].try_into().unwrap()),
            100_000_000
        );
        assert_eq!(
            u64::from_le_bytes(inband[base + 12..base + 20].try_into().unwrap()),
            dm::FIXED_BANDWIDTH
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 28..base + 32].try_into().unwrap()),
            1024
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 32..base + 36].try_into().unwrap()),
            1280
        );

        // V1 validate reply: count 1 + packed {accepted: u8, display_id: u32}.
        let request = display_manager_allocation_set(&[(1, 960, 80_000_000)]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::VALIDATE_ALLOCATION_SET,
            &[],
            &request,
            dm::VALIDATE_ALLOCATION_SET_SIZE as u32,
            0,
        );
        let (inband, _, _) = decode_method_reply(&reply);
        assert_eq!(inband.len(), dm::VALIDATE_ALLOCATION_SET_SIZE);
        assert_eq!(inband[0], 1);
        assert_eq!(inband[1], 1);
        assert_eq!(
            u32::from_le_bytes(inband[2..6].try_into().unwrap()),
            1
        );
        assert!(inband[6..].iter().all(|byte| *byte == 0));
        assert_eq!(
            io.display_manager(service_id).unwrap().allocation.width,
            1024
        );

        // Ex validate reply: count 1 + packed 11-byte entries with display id
        // at +4 and three reconfiguration flags at +8..+11.
        let request = display_manager_allocation_set(&[(1, 1280, dm::FIXED_BANDWIDTH)]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::VALIDATE_ALLOCATION_SET_EX,
            &[],
            &request,
            dm::VALIDATE_ALLOCATION_SET_EX_SIZE as u32,
            0,
        );
        let (inband, _, _) = decode_method_reply(&reply);
        assert_eq!(inband.len(), dm::VALIDATE_ALLOCATION_SET_EX_SIZE);
        assert_eq!(inband[0], 1);
        assert_eq!(inband[1], 1);
        assert_eq!(
            u32::from_le_bytes(inband[5..9].try_into().unwrap()),
            1
        );
        assert_eq!(inband[9], 1); // hw_reconfig_required
        assert_eq!(inband[10], 0); // modeset_required
        assert_eq!(inband[11], 0); // resource_release_required
        assert!(inband[12..].iter().all(|byte| *byte == 0));

        let bad_width = display_manager_allocation_set(&[(1, 1281, dm::FIXED_BANDWIDTH)]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::VALIDATE_ALLOCATION_SET_EX,
            &[],
            &bad_width,
            dm::VALIDATE_ALLOCATION_SET_EX_SIZE as u32,
            0,
        );
        assert_eq!(reply_retcode(&reply), KIORETURN_BAD_ARGUMENT);
        let bad_id = display_manager_allocation_set(&[(2, 1280, dm::FIXED_BANDWIDTH)]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::VALIDATE_ALLOCATION_SET_EX,
            &[],
            &bad_id,
            dm::VALIDATE_ALLOCATION_SET_EX_SIZE as u32,
            0,
        );
        assert_eq!(reply_retcode(&reply), KIORETURN_NOT_FOUND);

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::ALLOCATION_SET,
            &[],
            &bad_width,
            0,
            0,
        );
        assert_eq!(reply_retcode(&reply), KIORETURN_BAD_ARGUMENT);
        assert_eq!(
            io.display_manager(service_id).unwrap().allocation.width,
            1024
        );

        let complete = display_manager_reconfig_complete(&[1]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::RECONFIG_COMPLETE,
            &[],
            &complete,
            0,
            0,
        );
        let _ = decode_method_reply(&reply);
        {
            let state = io.display_manager(service_id).unwrap();
            assert!(!state.reconfig_pending);
            assert_eq!(state.last_reconfig_ids, vec![1]);
        }

        let rearrange = display_manager_allocation_set(&[(1, 1280, dm::FIXED_BANDWIDTH)]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::REARRANGE,
            &[],
            &rearrange,
            0,
            0,
        );
        let _ = decode_method_reply(&reply);
        {
            let state = io.display_manager(service_id).unwrap();
            assert_eq!(state.display_order, vec![1]);
            assert_eq!(
                state.last_rearrange,
                vec![dm::DisplayAllocation {
                    display_id: 1,
                    width: 1280,
                    bandwidth: dm::FIXED_BANDWIDTH,
                }]
            );
        }
        let bad_rearrange = display_manager_allocation_set(&[(2, 1280, dm::FIXED_BANDWIDTH)]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::REARRANGE,
            &[],
            &bad_rearrange,
            0,
            0,
        );
        assert_eq!(reply_retcode(&reply), KIORETURN_NOT_FOUND);
    }

    #[test]
    fn display_manager_mapping_and_display_wall_state() {
        let mut io = Iokit::new();
        let (service_id, conn) = open_display_manager(&mut io);

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::MAPPING_GET,
            &[],
            &[],
            dm::MAPPING_GET_SIZE as u32,
            0,
        );
        let (inband, _, _) = decode_method_reply(&reply);
        assert_eq!(inband.len(), dm::MAPPING_GET_SIZE);
        assert_eq!(inband[0], 1);
        let base = 1;
        assert_eq!(
            u32::from_le_bytes(inband[base..base + 4].try_into().unwrap()),
            1
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 4..base + 8].try_into().unwrap()),
            1
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 8..base + 12].try_into().unwrap()),
            1280
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 12..base + 16].try_into().unwrap()),
            720
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 16..base + 20].try_into().unwrap()),
            60_000
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 20..base + 24].try_into().unwrap()),
            dm::FIXED_PIXEL_FORMAT
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 24..base + 28].try_into().unwrap()),
            5120
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 28..base + 32].try_into().unwrap()),
            0
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 32..base + 36].try_into().unwrap()),
            0
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 36..base + 40].try_into().unwrap()),
            120
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 40..base + 44].try_into().unwrap()),
            0
        );
        assert!(inband[base + 44..].iter().all(|byte| *byte == 0));

        let set = display_manager_mapping_set(&[dm::DisplayMappingRequest {
            display_id: 1,
            mapping_id: 2,
            width: 1280,
            height: 720,
            x: 100,
            y: 200,
            flags: 4,
            scale_120ths: 240,
        }]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::MAPPING_SET,
            &[],
            &set,
            0,
            0,
        );
        let _ = decode_method_reply(&reply);
        {
            let state = io.display_manager(service_id).unwrap();
            assert_eq!(state.mapping.mapping_id, 2);
            assert_eq!((state.mapping.x, state.mapping.y), (100, 200));
            assert_eq!(state.mapping.scale_120ths, 240);
            assert_eq!(state.mapping.flags, 4);
            assert_eq!((state.mapping.width, state.mapping.height), (1280, 720));
        }

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::MAPPING_GET,
            &[],
            &[],
            dm::MAPPING_GET_SIZE as u32,
            0,
        );
        let (inband, _, _) = decode_method_reply(&reply);
        let base = 1;
        assert_eq!(
            u32::from_le_bytes(inband[base + 4..base + 8].try_into().unwrap()),
            2
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 28..base + 32].try_into().unwrap()),
            100
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 32..base + 36].try_into().unwrap()),
            200
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 36..base + 40].try_into().unwrap()),
            240
        );
        assert_eq!(
            u32::from_le_bytes(inband[base + 40..base + 44].try_into().unwrap()),
            4
        );

        let bad_geometry = display_manager_mapping_set(&[dm::DisplayMappingRequest {
            display_id: 1,
            mapping_id: 2,
            width: 1024,
            height: 720,
            x: 0,
            y: 0,
            flags: 0,
            scale_120ths: 120,
        }]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::MAPPING_SET,
            &[],
            &bad_geometry,
            0,
            0,
        );
        assert_eq!(reply_retcode(&reply), KIORETURN_BAD_ARGUMENT);
        let bad_id = display_manager_mapping_set(&[dm::DisplayMappingRequest {
            display_id: 9,
            mapping_id: 2,
            width: 1280,
            height: 720,
            x: 0,
            y: 0,
            flags: 0,
            scale_120ths: 120,
        }]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::MAPPING_SET,
            &[],
            &bad_id,
            0,
            0,
        );
        assert_eq!(reply_retcode(&reply), KIORETURN_NOT_FOUND);
        let state = io.display_manager(service_id).unwrap();
        assert_eq!((state.mapping.x, state.mapping.y), (100, 200));

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::DISPLAY_WALL_ENUMERATE,
            &[],
            &[],
            dm::DISPLAY_WALL_ENUMERATE_SIZE as u32,
            0,
        );
        let (inband, _, _) = decode_method_reply(&reply);
        assert_eq!(inband.len(), dm::DISPLAY_WALL_ENUMERATE_SIZE);
        assert_eq!(u32::from_le_bytes(inband[0..4].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(inband[4..8].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(inband[8..12].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_le_bytes(inband[12..16].try_into().unwrap()),
            1
        );
        assert!(inband[16..].iter().all(|byte| *byte == 0));

        let config = display_manager_wall_config((1, 1), &[1]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::DISPLAY_WALL_VALIDATE_CONFIG,
            &[],
            &config,
            0,
            0,
        );
        let _ = decode_method_reply(&reply);
        assert!(!io.display_manager(service_id).unwrap().wall_enabled);

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::DISPLAY_WALL_ENABLE,
            &[],
            &config,
            0,
            0,
        );
        let _ = decode_method_reply(&reply);
        {
            let state = io.display_manager(service_id).unwrap();
            assert!(state.wall_enabled);
            let wall = state.wall_config.as_ref().expect("wall config");
            assert_eq!((wall.grid_width, wall.grid_height), (1, 1));
            assert_eq!(wall.display_ids, vec![1]);
        }

        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::DISPLAY_WALL_STATUS,
            &[1],
            &[],
            0,
            0,
        );
        let _ = decode_method_reply(&reply);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::DISPLAY_WALL_DISABLE,
            &[1],
            &[],
            0,
            0,
        );
        let _ = decode_method_reply(&reply);
        {
            let state = io.display_manager(service_id).unwrap();
            assert!(!state.wall_enabled);
            assert!(state.wall_config.is_none());
        }

        let bad_config = display_manager_wall_config((0, 0), &[]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::DISPLAY_WALL_VALIDATE_CONFIG,
            &[],
            &bad_config,
            0,
            0,
        );
        assert_eq!(reply_retcode(&reply), KIORETURN_BAD_ARGUMENT);
        let bad_config = display_manager_wall_config((1, 1), &[9]);
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            dm::DISPLAY_WALL_ENABLE,
            &[],
            &bad_config,
            0,
            0,
        );
        assert_eq!(reply_retcode(&reply), KIORETURN_NOT_FOUND);
    }

    #[test]
    fn unknown_routine_and_malformed_input() {
        let mut io = Iokit::new();
        // 2835 is an unused (skip;) slot in the generated IOKit MIG table.
        let req = no_arg_request(2835, 0x101);
        let reply = io.handle_mig(&req);
        assert_eq!(reply_id(&reply), 2935);
        assert_eq!(reply_retcode(&reply), MIG_BAD_ID as u32);

        let req = no_arg_request(2999, 0x101);
        let reply = io.handle_mig(&req);
        assert_eq!(reply_retcode(&reply), MIG_BAD_ID as u32);

        assert!(io.handle_mig(&[1, 2, 3]).is_empty());
        let truncated = simple_request(2880, 0x101, &[1, 2, 3, 4]);
        let reply = io.handle_mig(&truncated);
        assert_eq!(reply_id(&reply), 2980);
        assert_eq!(reply_retcode(&reply), KERN_FAILURE);
    }

    #[test]
    fn iosurface_real_client_state_mach_port_and_traps() {
        let mut io = Iokit::new();
        let service = match_service(
            &mut io,
            &matching_bin(&[("IOProviderClass", Value::String("IOSurfaceRoot".into()))]),
        );
        let conn = open_service(&mut io, service);
        let mut props = Dictionary::new();
        props.insert("IOSurfaceWidth".into(), Value::Integer(4));
        props.insert("IOSurfaceHeight".into(), Value::Integer(3));
        props.insert("IOSurfaceBytesPerRow".into(), Value::Integer(16));
        props.insert(
            "IOSurfacePixelFormat".into(),
            Value::Integer(u64::from(iosurface::DEFAULT_PIXEL_FORMAT) as i64),
        );
        props.insert("IOSurfaceElementWidth".into(), Value::Integer(1));
        props.insert("IOSurfaceElementHeight".into(), Value::Integer(1));
        props.insert("IOSurfaceName".into(), Value::String("test".into()));
        let blob = plist::to_binary(&Value::Dictionary(props));
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iosurface::CREATE,
            &[0],
            &blob,
            iosurface::CLIENT_STATE_SIZE as u32,
            0,
        );
        let (state, scalars, _) = decode_method_reply(&reply);
        assert!(scalars.is_empty());
        assert_eq!(state.len(), iosurface::CLIENT_STATE_SIZE);
        let base_va = u64::from_le_bytes(state[0..8].try_into().unwrap());
        let meta_va = u64::from_le_bytes(state[8..16].try_into().unwrap());
        assert_eq!(base_va, surface_mapping_va(1));
        assert_eq!(meta_va, surface_metadata_va(1));
        assert_eq!(u32::from_le_bytes(state[0x18..0x1c].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(state[0x20..0x28].try_into().unwrap()), 48);
        assert_eq!(u64::from_le_bytes(state[0x28..0x30].try_into().unwrap()), 4);
        assert_eq!(u64::from_le_bytes(state[0x30..0x38].try_into().unwrap()), 3);
        assert_eq!(u64::from_le_bytes(state[0x38..0x40].try_into().unwrap()), 16);
        assert_eq!(u32::from_le_bytes(state[0x48..0x4c].try_into().unwrap()), iosurface::DEFAULT_PIXEL_FORMAT);
        assert_eq!(u32::from_le_bytes(state[0x58..0x5c].try_into().unwrap()), 1);
        assert_eq!(u16::from_le_bytes(state[0x60..0x62].try_into().unwrap()), 4);
        assert_eq!(state[0x62], 1);
        assert_eq!(state[0x63], 1);
        assert_eq!(u32::from_le_bytes(state[0x88 + 0x6c..0x88 + 0x70].try_into().unwrap()), 0);

        // Selector 4 lookup by id returns the same client state.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iosurface::SET_VALUE,
            &[1],
            &[],
            iosurface::CLIENT_STATE_SIZE as u32,
            0,
        );
        let (lookup, _, _) = decode_method_reply(&reply);
        assert_eq!(lookup, state);

        // Selector 35 creates a Mach port; selector 34 resolves it and also
        // accepts a direct surface id.
        let reply = connect_call(
            &mut io,
            conn,
            2865,
            iosurface::CREATE_MACH_PORT_SELECTOR,
            &[1, 0],
            &[],
            0,
            1,
        );
        let (_, port_scalars, _) = decode_method_reply(&reply);
        let port = port_scalars[0] as u32;
        assert!(port >= IOKIT_PORT_BASE);
        for arg in [u64::from(port), 1] {
            let reply = connect_call(
                &mut io,
                conn,
                2865,
                iosurface::LOOKUP_FROM_MACH_PORT,
                &[arg],
                &[],
                iosurface::CLIENT_STATE_SIZE as u32,
                0,
            );
            let (sentinel, _, _) = decode_method_reply(&reply);
            assert_eq!(sentinel.len(), iosurface::CLIENT_STATE_SIZE);
            assert_eq!(
                u64::from_le_bytes(sentinel[0..8].try_into().unwrap()),
                iosurface::CLIENT_STATE_LOCAL_SENTINEL
            );
            assert_eq!(u32::from_le_bytes(sentinel[0x18..0x1c].try_into().unwrap()), 1);
        }

        // Backing yields pixel+metadata mappings with metadata seed/in-use.
        assert!(io.set_surface_backing(1, 0x1234, 0x4000, 0x20000));
        let maps = io.surface_mappings();
        assert_eq!(maps.len(), 2);
        assert_eq!(maps[0].address, base_va);
        assert_eq!(maps[0].offset, 0);
        assert_eq!(maps[1].address, meta_va);
        assert_eq!(maps[1].offset, 0x10000);
        let surf = io.surfaces().get(&1).unwrap();
        let meta = surf.metadata_bytes();
        assert_ne!(u32::from_le_bytes(meta[0x0c..0x10].try_into().unwrap()), 0);
        assert_ne!(u32::from_le_bytes(meta[0x18..0x1c].try_into().unwrap()), 0);

        // Real selector 9 SetValue (no scalars, 12-byte header + plist).
        let mut inband = vec![0u8; 12];
        inband[0..4].copy_from_slice(&1u32.to_le_bytes());
        inband.extend_from_slice(&blob);
        let reply = connect_call(&mut io, conn, 2865, 9, &[], &inband, 4, 0);
        let (out, _, _) = decode_method_reply(&reply);
        assert_eq!(out.len(), 4);

        // Fast-path traps update lock/use counts and expose the seed.
        let seed = io.handle_user_client_trap(conn, 2, 1, 0).unwrap();
        assert_ne!(seed, 0);
        assert_eq!(io.surfaces().get(&1).unwrap().lock_count, 1);
        assert_eq!(io.handle_user_client_trap(conn, 3, 1, 0).unwrap(), seed);
        assert_eq!(io.surfaces().get(&1).unwrap().lock_count, 0);
        assert!(io.handle_user_client_trap(conn, 0, 1, 0).is_ok());
        assert_eq!(io.surfaces().get(&1).unwrap().use_count, 2);
        assert!(io.handle_user_client_trap(conn, 8, 1, 0).is_ok());
    }
}
