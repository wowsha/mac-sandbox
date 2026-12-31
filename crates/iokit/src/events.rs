//! Synthetic ASYNC IOKit notification engine.
//!
//! IOKit user clients register interest or matching notifications with a Mach
//! wake port (`IOServiceAddInterestNotification` /
//! `IOServiceAddMatchingNotification`). The kernel later posts a Mach message
//! with `msgh_id == kOSNotificationMessageID` (53) to that port. This module
//! owns the wire layout of those messages and the synthetic power/property
//! event vocabulary used by the pure registry model.
//!
//! The message layout follows the public IOKit notification ABI:
//!
//! * matching notifications: a simple message whose payload is an
//!   `OSNotificationHeader64` (`size`, `type`, 8 reference words).
//! * interest notifications: a complex message carrying one send-right
//!   descriptor for the provider service port, followed by an
//!   `OSNotificationHeader64` and a packed `IOServiceInterestContent64`
//!   (`messageType`, `messageArgument`).
//!
//! Everything here is derived from public header constants; no Apple source
//! code is used.

/// `kOSNotificationMessageID` in `mach_msg_header_t.msgh_id`.
pub const OS_NOTIFICATION_MESSAGE_ID: i32 = 53;

/// IOKit matching notification type codes (`OSMessageNotification.h`).
pub const KIOSERVICE_PUBLISH_NOTIFICATION_TYPE: u32 = 100;
pub const KIOSERVICE_MATCHED_NOTIFICATION_TYPE: u32 = 101;
pub const KIOSERVICE_TERMINATED_NOTIFICATION_TYPE: u32 = 102;
/// `kIOServiceMessageNotificationType` used by interest notifications.
pub const KIOSERVICE_MESSAGE_NOTIFICATION_TYPE: u32 = 160;

/// `kIOAsyncCompletionNotificationType` in `OSNotificationHeader64.type`.
pub const KIO_ASYNC_COMPLETION_NOTIFICATION_TYPE: u32 = 150;

/// IOKit common message codes (`sys_iokit | sub_iokit_common | code`).
pub const KIO_MESSAGE_SERVICE_IS_TERMINATED: u32 = 0xe000_0010;
pub const KIO_MESSAGE_SERVICE_IS_SUSPENDED: u32 = 0xe000_0020;
pub const KIO_MESSAGE_SERVICE_IS_RESUMED: u32 = 0xe000_0030;
pub const KIO_MESSAGE_SERVICE_IS_REQUESTING_CLOSE: u32 = 0xe000_0100;
pub const KIO_MESSAGE_SERVICE_IS_ATTEMPTING_OPEN: u32 = 0xe000_0101;
pub const KIO_MESSAGE_SERVICE_WAS_CLOSED: u32 = 0xe000_0110;
pub const KIO_MESSAGE_SERVICE_BUSY_STATE_CHANGE: u32 = 0xe000_0120;
pub const KIO_MESSAGE_SERVICE_PROPERTY_CHANGE: u32 = 0xe000_0130;
pub const KIO_MESSAGE_DEVICE_WILL_POWER_OFF: u32 = 0xe000_0210;
pub const KIO_MESSAGE_DEVICE_HAS_POWERED_ON: u32 = 0xe000_0230;
pub const KIO_MESSAGE_SYSTEM_WILL_POWER_OFF: u32 = 0xe000_0250;
pub const KIO_MESSAGE_CAN_SYSTEM_SLEEP: u32 = 0xe000_0270;
pub const KIO_MESSAGE_SYSTEM_WILL_SLEEP: u32 = 0xe000_0280;
pub const KIO_MESSAGE_SYSTEM_WILL_NOT_SLEEP: u32 = 0xe000_0290;
pub const KIO_MESSAGE_SYSTEM_HAS_POWERED_ON: u32 = 0xe000_0300;
pub const KIO_MESSAGE_SYSTEM_WILL_RESTART: u32 = 0xe000_0310;
pub const KIO_MESSAGE_SYSTEM_WILL_POWER_ON: u32 = 0xe000_0320;
pub const KIO_MESSAGE_SYSTEM_CAPABILITY_CHANGE: u32 = 0xe000_0340;
pub const KIO_MESSAGE_DEVICE_SIGNALED_WAKEUP: u32 = 0xe000_0350;

/// `kIOUserNotifyMaxMessageSize`: maximum inline interest notification payload.
pub const KIO_USER_NOTIFY_MAX_MESSAGE_SIZE: usize = 64;
/// Size of `OSAsyncReference64` (8 x `io_user_reference_t`).
pub const NOTIFICATION_REFERENCE_WORDS: usize = 8;

/// Synthetic periodic event interval (30 seconds).
pub const PERIODIC_NOTIFICATION_INTERVAL_NS: u64 = 30_000_000_000;

const MACH_MSG_TYPE_MOVE_SEND: u32 = 17;
const MACH_MSG_TYPE_COPY_SEND: u32 = 19;
const MACH_MSGH_BITS_COMPLEX: u32 = 0x8000_0000;
const PORT_DESCRIPTOR_OFFSET: usize = 28;
const INTEREST_NOTIFY_HEADER_OFFSET: usize = 40;
const INTEREST_CONTENT_OFFSET: usize =
    INTEREST_NOTIFY_HEADER_OFFSET + 8 + NOTIFICATION_REFERENCE_WORDS * 8;
const INTEREST_MESSAGE_SIZE: usize = INTEREST_CONTENT_OFFSET + 12;
const MATCHING_MESSAGE_SIZE: usize = 24 + 8 + NOTIFICATION_REFERENCE_WORDS * 8;

/// Synthetic system/device power event delivered to IOPMrootDomain clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerEvent {
    CanSystemSleep,
    SystemWillSleep,
    SystemWillNotSleep,
    SystemWillPowerOff,
    SystemWillRestart,
    SystemWillPowerOn,
    SystemHasPoweredOn,
    DeviceWillPowerOff,
    DeviceHasPoweredOn,
    DeviceSignaledWakeup,
    SystemCapabilityChange,
}

impl PowerEvent {
    /// `kIOMessage*` code posted to interest clients.
    pub const fn message_type(self) -> u32 {
        match self {
            Self::CanSystemSleep => KIO_MESSAGE_CAN_SYSTEM_SLEEP,
            Self::SystemWillSleep => KIO_MESSAGE_SYSTEM_WILL_SLEEP,
            Self::SystemWillNotSleep => KIO_MESSAGE_SYSTEM_WILL_NOT_SLEEP,
            Self::SystemWillPowerOff => KIO_MESSAGE_SYSTEM_WILL_POWER_OFF,
            Self::SystemWillRestart => KIO_MESSAGE_SYSTEM_WILL_RESTART,
            Self::SystemWillPowerOn => KIO_MESSAGE_SYSTEM_WILL_POWER_ON,
            Self::SystemHasPoweredOn => KIO_MESSAGE_SYSTEM_HAS_POWERED_ON,
            Self::DeviceWillPowerOff => KIO_MESSAGE_DEVICE_WILL_POWER_OFF,
            Self::DeviceHasPoweredOn => KIO_MESSAGE_DEVICE_HAS_POWERED_ON,
            Self::DeviceSignaledWakeup => KIO_MESSAGE_DEVICE_SIGNALED_WAKEUP,
            Self::SystemCapabilityChange => KIO_MESSAGE_SYSTEM_CAPABILITY_CHANGE,
        }
    }

    /// True for system-wide transitions that originate at IOPMrootDomain.
    pub const fn is_system_event(self) -> bool {
        matches!(
            self,
            Self::CanSystemSleep
                | Self::SystemWillSleep
                | Self::SystemWillNotSleep
                | Self::SystemWillPowerOff
                | Self::SystemWillRestart
                | Self::SystemWillPowerOn
                | Self::SystemHasPoweredOn
                | Self::SystemCapabilityChange
        )
    }
}

/// One synthetic notification ready for delivery to a wake port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingNotification {
    /// Internal notifier object id.
    pub notification_id: u64,
    /// Wake port name (local Mach name or broker wake handle).
    pub wake_port: u32,
    /// Registration type (`IOGeneralInterest`, `IOServiceMatched`, ...).
    pub notification_type: String,
    /// `kIOMessage*` code (interest) or notification type (matching).
    pub message_type: u32,
    /// Argument carried in `IOServiceInterestContent64.messageArgument[0]`.
    pub message_argument: u64,
    /// Registration reference words (truncated to 8).
    pub reference: Vec<u64>,
    /// Provider service port for interest notifications.
    pub provider_port: Option<u32>,
    /// Fully encoded Mach message bytes (header port fields patched at
    /// delivery time).
    pub bytes: Vec<u8>,
}

/// Encodes a `kOSNotificationMessageID` interest notification message.
pub fn build_interest_notification_message(
    reference: &[u64],
    message_type: u32,
    message_argument: u64,
    provider_port: u32,
) -> Vec<u8> {
    let mut out = vec![0u8; INTEREST_MESSAGE_SIZE];
    let message_size = out.len() as u32;
    put_u32(
        &mut out,
        0,
        MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MOVE_SEND << 8),
    );
    put_u32(&mut out, 4, message_size);
    put_u32(&mut out, 20, OS_NOTIFICATION_MESSAGE_ID as u32);
    // One inline port descriptor for the provider service.
    put_u32(&mut out, 24, 1);
    put_u32(&mut out, PORT_DESCRIPTOR_OFFSET, provider_port);
    put_u32(
        &mut out,
        PORT_DESCRIPTOR_OFFSET + 8,
        MACH_MSG_TYPE_MOVE_SEND << 16,
    );
    // OSNotificationHeader64.
    put_u32(
        &mut out,
        INTEREST_NOTIFY_HEADER_OFFSET,
        (KIO_USER_NOTIFY_MAX_MESSAGE_SIZE + 12) as u32,
    );
    let arg_size = std::mem::size_of::<u64>() as u32;
    let notification_type =
        (KIOSERVICE_MESSAGE_NOTIFICATION_TYPE & 0x0fff) | ((arg_size & 3) << 30);
    put_u32(
        &mut out,
        INTEREST_NOTIFY_HEADER_OFFSET + 4,
        notification_type,
    );
    let reference_offset = INTEREST_NOTIFY_HEADER_OFFSET + 8;
    for (index, value) in reference
        .iter()
        .take(NOTIFICATION_REFERENCE_WORDS)
        .enumerate()
    {
        out[reference_offset + index * 8..reference_offset + index * 8 + 8]
            .copy_from_slice(&value.to_le_bytes());
    }
    // Packed IOServiceInterestContent64: messageType then messageArgument[0].
    put_u32(&mut out, INTEREST_CONTENT_OFFSET, message_type);
    out[INTEREST_CONTENT_OFFSET + 4..INTEREST_CONTENT_OFFSET + 12]
        .copy_from_slice(&message_argument.to_le_bytes());
    debug_assert_eq!(out.len(), 124);
    out
}

/// Encodes a `kOSNotificationMessageID` matching notification message.
pub fn build_matching_notification_message(notification_type: u32, reference: &[u64]) -> Vec<u8> {
    let mut out = vec![0u8; MATCHING_MESSAGE_SIZE];
    let message_size = out.len() as u32;
    put_u32(
        &mut out,
        0,
        MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MOVE_SEND << 8),
    );
    put_u32(&mut out, 4, message_size);
    put_u32(&mut out, 20, OS_NOTIFICATION_MESSAGE_ID as u32);
    // OSNotificationHeader64 for IOServiceUserNotification (`size` is 0).
    put_u32(&mut out, 24, 0);
    put_u32(&mut out, 28, notification_type & 0x0fff);
    let reference_offset = 32;
    for (index, value) in reference
        .iter()
        .take(NOTIFICATION_REFERENCE_WORDS)
        .enumerate()
    {
        out[reference_offset + index * 8..reference_offset + index * 8 + 8]
            .copy_from_slice(&value.to_le_bytes());
    }
    debug_assert_eq!(out.len(), 96);
    out
}

/// Encodes a `kOSNotificationMessageID` async completion notification.
///
/// `reference` is an `OSAsyncReference64`: reference[1] is the callout
/// function and reference[2] is its refcon, matching IOKit's
/// `setAsyncReference64` layout. The content is a packed
/// `IOAsyncCompletionContent` (`IOReturn result`, immediately followed by
/// the 64-bit arguments).
pub fn build_async_completion_notification_message(
    reference: &[u64],
    result: u32,
    args: &[u64],
) -> Vec<u8> {
    let size = 100 + args.len() * 8;
    let mut out = vec![0u8; size];
    put_u32(&mut out, 0, MACH_MSG_TYPE_COPY_SEND);
    put_u32(&mut out, 4, size as u32);
    put_u32(&mut out, 20, OS_NOTIFICATION_MESSAGE_ID as u32);
    // OSNotificationHeader64.
    put_u32(&mut out, 24, (4 + args.len() * 8) as u32);
    put_u32(&mut out, 28, KIO_ASYNC_COMPLETION_NOTIFICATION_TYPE);
    for (index, value) in reference.iter().take(NOTIFICATION_REFERENCE_WORDS).enumerate() {
        let offset = 32 + index * 8;
        out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    // IOAsyncCompletionContent: result then packed 64-bit arguments.
    put_u32(&mut out, 96, result);
    for (index, value) in args.iter().enumerate() {
        let offset = 100 + index * 8;
        out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    debug_assert_eq!(out.len(), size);
    out
}

/// Reads the `kIOMessage*` / notification type carried in a notification
/// message. Works on both simple matching and complex interest messages.
pub fn notification_message_type(message: &[u8]) -> Option<u32> {
    let bits = u32::from_le_bytes(message.get(0..4)?.try_into().ok()?);
    if bits & MACH_MSGH_BITS_COMPLEX != 0 {
        // Interest message content starts at INTEREST_CONTENT_OFFSET.
        Some(u32::from_le_bytes(
            message
                .get(INTEREST_CONTENT_OFFSET..INTEREST_CONTENT_OFFSET + 4)?
                .try_into()
                .ok()?,
        ))
    } else {
        Some(u32::from_le_bytes(message.get(28..32)?.try_into().ok()?))
    }
}

/// Reads the interest notification argument carried in a notification message.
pub fn interest_message_argument(message: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(
        message
            .get(INTEREST_CONTENT_OFFSET + 4..INTEREST_CONTENT_OFFSET + 12)?
            .try_into()
            .ok()?,
    ))
}

/// Reads the provider port name from a complex interest notification message.
pub fn interest_message_provider_port(message: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(
        message
            .get(PORT_DESCRIPTOR_OFFSET..PORT_DESCRIPTOR_OFFSET + 4)?
            .try_into()
            .ok()?,
    ))
}

/// Reads the matching notification type from the `OSNotificationHeader64`.
pub fn matching_notification_type(message: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(message.get(28..32)?.try_into().ok()?))
}

fn put_u32(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interest_message_layout_matches_header_offsets() {
        let msg = build_interest_notification_message(
            &[0x1111, 0x2222],
            KIO_MESSAGE_SYSTEM_WILL_SLEEP,
            7,
            0x4100_0001,
        );
        assert_eq!(msg.len(), 124);
        assert_eq!(
            u32::from_le_bytes(msg[0..4].try_into().unwrap()),
            0x8000_1113
        );
        assert_eq!(u32::from_le_bytes(msg[4..8].try_into().unwrap()), 124);
        assert_eq!(i32::from_le_bytes(msg[20..24].try_into().unwrap()), 53);
        assert_eq!(u32::from_le_bytes(msg[24..28].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_le_bytes(msg[28..32].try_into().unwrap()),
            0x4100_0001
        );
        assert_eq!(
            u32::from_le_bytes(msg[36..40].try_into().unwrap()) >> 16,
            17
        );
        assert_eq!(u32::from_le_bytes(msg[40..44].try_into().unwrap()), 76);
        assert_eq!(u32::from_le_bytes(msg[44..48].try_into().unwrap()), 160);
        assert_eq!(u64::from_le_bytes(msg[48..56].try_into().unwrap()), 0x1111);
        assert_eq!(u64::from_le_bytes(msg[56..64].try_into().unwrap()), 0x2222);
        assert_eq!(
            notification_message_type(&msg),
            Some(KIO_MESSAGE_SYSTEM_WILL_SLEEP)
        );
        assert_eq!(interest_message_argument(&msg), Some(7));
        assert_eq!(interest_message_provider_port(&msg), Some(0x4100_0001));
    }

    #[test]
    fn matching_message_is_simple_and_carries_reference() {
        let msg = build_matching_notification_message(KIOSERVICE_MATCHED_NOTIFICATION_TYPE, &[42]);
        assert_eq!(msg.len(), 96);
        assert_eq!(u32::from_le_bytes(msg[0..4].try_into().unwrap()), 0x1113);
        assert_eq!(i32::from_le_bytes(msg[20..24].try_into().unwrap()), 53);
        assert_eq!(matching_notification_type(&msg), Some(101));
        assert_eq!(u64::from_le_bytes(msg[32..40].try_into().unwrap()), 42);
    }

    #[test]
    fn async_completion_message_layout() {
        let mut reference = [0u64; NOTIFICATION_REFERENCE_WORDS];
        reference[1] = 0x1b61bf8f0;
        reference[2] = 0x10000519170;
        let msg = build_async_completion_notification_message(&reference, 0, &[1, 0]);
        assert_eq!(msg.len(), 116);
        assert_eq!(u32::from_le_bytes(msg[0..4].try_into().unwrap()), 0x13);
        assert_eq!(u32::from_le_bytes(msg[4..8].try_into().unwrap()), 116);
        assert_eq!(i32::from_le_bytes(msg[20..24].try_into().unwrap()), 53);
        assert_eq!(u32::from_le_bytes(msg[24..28].try_into().unwrap()), 20);
        assert_eq!(
            u32::from_le_bytes(msg[28..32].try_into().unwrap()),
            KIO_ASYNC_COMPLETION_NOTIFICATION_TYPE
        );
        assert_eq!(u64::from_le_bytes(msg[32..40].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(msg[40..48].try_into().unwrap()), 0x1b61bf8f0);
        assert_eq!(
            u64::from_le_bytes(msg[48..56].try_into().unwrap()),
            0x10000519170
        );
        assert_eq!(u32::from_le_bytes(msg[96..100].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(msg[100..108].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(msg[108..116].try_into().unwrap()), 0);
    }
}
