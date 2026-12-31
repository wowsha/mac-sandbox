//! Clean-room IOKit registry and MIG service for the macsandbox kernel layer.
//!
//! This crate has no dependency on the guest runtime: it is a pure,
//! testable model of the IOKit registry (`registry`) and of the `iokit`
//! Mach MIG subsystem (`mig`, routine ids 2800-2890). The kernel layer feeds
//! raw Mach messages to [`Iokit::handle_mig`] and writes the returned reply
//! bytes back to the caller.
//!
//! Properties and matching dictionaries are CF property-list values
//! (`plist`): the codec understands binary (`bplist00`) and XML plists.
//! Out-of-line (`io_buf_ptr_t`) replies are represented by a pseudo address
//! in the OOL descriptor; the kernel adapter (or a test) collects the bytes
//! with [`Iokit::take_ool_blobs`] and substitutes a real guest allocation.

pub mod events;
pub mod iogpu;
pub mod iomfb;
pub mod mig;
pub mod plist;
pub mod profile;
pub mod registry;

pub use events::{
    KIO_MESSAGE_CAN_SYSTEM_SLEEP, KIO_MESSAGE_DEVICE_HAS_POWERED_ON,
    KIO_MESSAGE_DEVICE_SIGNALED_WAKEUP, KIO_MESSAGE_DEVICE_WILL_POWER_OFF,
    KIO_MESSAGE_SERVICE_IS_REQUESTING_CLOSE, KIO_MESSAGE_SERVICE_IS_SUSPENDED,
    KIO_MESSAGE_SERVICE_IS_TERMINATED, KIO_MESSAGE_SERVICE_PROPERTY_CHANGE,
    KIO_MESSAGE_SERVICE_WAS_CLOSED, KIO_MESSAGE_SYSTEM_CAPABILITY_CHANGE,
    KIO_MESSAGE_SYSTEM_HAS_POWERED_ON, KIO_MESSAGE_SYSTEM_WILL_NOT_SLEEP,
    KIO_MESSAGE_SYSTEM_WILL_POWER_ON, KIO_MESSAGE_SYSTEM_WILL_SLEEP, OS_NOTIFICATION_MESSAGE_ID,
    PERIODIC_NOTIFICATION_INTERVAL_NS, PendingNotification, PowerEvent,
    build_interest_notification_message, build_matching_notification_message,
};
pub use iogpu::{
    ACCEL_CLASS, ACCEL_NAME, DEVICE_USER_CLIENT_TYPE, IoGpuCall, IoGpuEvent, IoGpuMapping,
    IoGpuOutput, IoGpuQueue, IoGpuResource, IoGpuStampUpdate, IoGpuStamps, IoGpuState,
    IoGpuSubmission, METAL_PLUGIN_CLASS, METAL_PLUGIN_NAME, NUM_STAMPS, STAMP_STEP,
    USER_CLIENT_CLASS,
};
pub use mig::{
    IOKIT_MIG_FIRST, IOKIT_MIG_LAST, IOKIT_PORT_BASE, IOKIT_SERVER_VERSION, Iokit,
    KIORETURN_ABORTED, KIORETURN_BAD_ARGUMENT, KIORETURN_BUSY, KIORETURN_ERROR,
    KIORETURN_IPC_ERROR, KIORETURN_MESSAGE_TOO_LARGE, KIORETURN_NO_DEVICE, KIORETURN_NO_MEMORY,
    KIORETURN_NO_RESOURCES, KIORETURN_NOT_FOUND, KIORETURN_NOT_PERMITTED, KIORETURN_NOT_PRIVILEGED,
    KIORETURN_NOT_READY, KIORETURN_SUCCESS, KIORETURN_TIMEOUT, KIORETURN_UNSUPPORTED,
    KIORETURN_VM_ERROR, Surface, SurfaceMemoryEntry,
};
pub use plist::{Dictionary, PlistError, Value};
pub use profile::{CPU_SUBTYPE_ARM64E, CPU_TYPE_ARM64, CPUFAMILY_ARM_COLL, PlatformIdentity};
pub use registry::{Entry, Registry, UserClientKind};
