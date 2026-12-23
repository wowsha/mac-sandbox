//! Apple Silicon architected timebase constants and conversions.
//!
//! Apple Silicon's generic counter runs at a fixed 24 MHz: one tick is
//! `125 / 3` nanoseconds, so `mach_timebase_info` reports
//! `{ numer = 125, denom = 3 }`, `hw.tbfrequency` reports `24_000_000`, and
//! `CNTFRQ_EL0` reads `24_000_000`. Every guest-visible absolute time
//! (`mach_absolute_time`, `mach_continuous_time`, generic counter registers,
//! `thread_selfusage`, `mach_wait_until` deadlines and the `gettimeofday`
//! absolute-time out-parameter) is expressed in these ticks.
//!
//! Conversion helpers use `u128` intermediates so no intermediate product can
//! overflow. Both directions truncate toward zero (floor):
//!
//! * `ns_to_ticks(ns) = floor(ns * 3 / 125)`
//! * `ticks_to_ns(ticks) = min(u64::MAX, floor(ticks * 125 / 3))`
//!
//! Round-tripping through both directions can lose up to one tick
//! (less than 42 ns), like reading a 24 MHz counter on real hardware.

use std::time::Duration;

/// Frequency of the arm64 generic counter / Apple Silicon timebase in Hz.
pub const TIMEBASE_FREQUENCY_HZ: u64 = 24_000_000;

/// `mach_timebase_info.numer`: nanoseconds per tick numerator.
pub const TIMEBASE_NUMER: u32 = 125;

/// `mach_timebase_info.denom`: nanoseconds per tick denominator.
pub const TIMEBASE_DENOM: u32 = 3;

/// Synthetic uptime base added to the raw counter so Mach time is never zero
/// right after kernel creation: one second, expressed in timebase ticks.
pub const TIME_BASE_OFFSET_TICKS: u64 = TIMEBASE_FREQUENCY_HZ;

/// The same one-second synthetic base in nanoseconds (for wall/boot time
/// bookkeeping).
pub const TIME_BASE_OFFSET_NS: u64 = 1_000_000_000;

/// Converts nanoseconds to timebase ticks, truncating toward zero.
pub const fn ns_to_ticks(ns: u64) -> u64 {
    ((ns as u128 * TIMEBASE_DENOM as u128) / TIMEBASE_NUMER as u128) as u64
}

/// Converts timebase ticks to nanoseconds, truncating toward zero and
/// saturating at `u64::MAX`.
pub const fn ticks_to_ns(ticks: u64) -> u64 {
    let ns = (ticks as u128 * TIMEBASE_NUMER as u128) / TIMEBASE_DENOM as u128;
    if ns > u64::MAX as u128 {
        u64::MAX
    } else {
        ns as u64
    }
}

/// Converts a [`Duration`] to timebase ticks, truncating toward zero.
pub fn duration_to_ticks(duration: Duration) -> u64 {
    let ns = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
    ns_to_ticks(ns)
}

/// Converts timebase ticks to a [`Duration`] (nanosecond resolution,
/// truncating toward zero and saturating at `u64::MAX` nanoseconds).
pub fn ticks_to_duration(ticks: u64) -> Duration {
    Duration::from_nanos(ticks_to_ns(ticks))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_second_is_24_million_ticks_and_125_over_3_ns_per_tick() {
        assert_eq!(TIMEBASE_FREQUENCY_HZ, 24_000_000);
        assert_eq!((TIMEBASE_NUMER, TIMEBASE_DENOM), (125, 3));
        assert_eq!(TIME_BASE_OFFSET_TICKS, 24_000_000);
        assert_eq!(ns_to_ticks(1_000_000_000), 24_000_000);
        assert_eq!(ticks_to_ns(24_000_000), 1_000_000_000);
        assert_eq!(ns_to_ticks(1_000), 24);
        assert_eq!(ticks_to_ns(3), 125);
    }

    #[test]
    fn conversions_truncate_and_saturate_without_overflow() {
        // Truncation toward zero in both directions.
        assert_eq!(ns_to_ticks(41), 0); // 41 * 3 / 125 = 0.984
        assert_eq!(ns_to_ticks(42), 1); // 42 * 3 / 125 = 1.008
        assert_eq!(ticks_to_ns(1), 41); // 125 / 3 = 41.67
        assert_eq!(ticks_to_ns(2), 83); // 250 / 3 = 83.33

        // Extreme inputs use u128 intermediates and saturate on output.
        let max_ns_ticks = ns_to_ticks(u64::MAX);
        assert_eq!(max_ns_ticks, (((u64::MAX as u128) * 3) / 125) as u64);
        assert_eq!(ticks_to_ns(u64::MAX), u64::MAX);

        let d = ticks_to_duration(24_000_000);
        assert_eq!(d, Duration::from_secs(1));
        assert_eq!(duration_to_ticks(d), 24_000_000);
    }
}
