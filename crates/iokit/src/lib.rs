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

pub mod mig;
pub mod plist;
pub mod profile;
pub mod registry;

pub use mig::{
    IOKIT_MIG_FIRST, IOKIT_MIG_LAST, IOKIT_SERVER_VERSION, IOKIT_PORT_BASE, Iokit,
    KIORETURN_ABORTED, KIORETURN_BAD_ARGUMENT, KIORETURN_BUSY, KIORETURN_ERROR,
    KIORETURN_IPC_ERROR, KIORETURN_MESSAGE_TOO_LARGE, KIORETURN_NO_DEVICE, KIORETURN_NO_MEMORY,
    KIORETURN_NO_RESOURCES, KIORETURN_NOT_FOUND, KIORETURN_NOT_PERMITTED,
    KIORETURN_NOT_PRIVILEGED, KIORETURN_NOT_READY, KIORETURN_SUCCESS, KIORETURN_TIMEOUT,
    KIORETURN_UNSUPPORTED, KIORETURN_VM_ERROR,
};
pub use plist::{Dictionary, PlistError, Value};
pub use profile::{CPU_SUBTYPE_ARM64E, CPU_TYPE_ARM64, CPUFAMILY_ARM_COLL, PlatformIdentity};
pub use registry::{Entry, Registry, UserClientKind};
