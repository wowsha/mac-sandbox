//! Host-atomic implementations of the ARMv8.1 LSE operations emulated in
//! `pac.rs`: CAS/CASP, LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN,
//! SWP and LDAPR.
//!
//! The guest runtime is single-threaded today, but libdispatch and libpthread
//! use these instructions as locks and reference counts, and one emulated
//! instruction is a read-modify-write sequence in the host. If two guest
//! threads ever execute LSE instructions concurrently, plain accesses would
//! lose updates. Every emulated operation therefore takes a lock striped by
//! the 16-byte block holding the address. All naturally aligned accesses of
//! up to 8 bytes — and a 16-byte `CASP` pair — touch at most one stripe;
//! an unaligned multi-byte access can cross into the next stripe and the
//! locks are taken in ascending stripe order to avoid deadlock.
//!
//! The mutex acquire/release also supplies the ordering the instructions'
//! acquire/release bits ask for (we treat every emulated operation as fully
//! ordered, which is a valid implementation of the weaker orderings).

use std::sync::{Mutex, MutexGuard};

/// Number of lock stripes; must be a power of two.
const STRIPES: usize = 256;

static LOCKS: [Mutex<()>; STRIPES] = [const { Mutex::new(()) }; STRIPES];

fn lock_stripe(index: usize) -> MutexGuard<'static, ()> {
    match LOCKS[index].lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn stripe_index(addr: usize) -> usize {
    (addr >> 4) & (STRIPES - 1)
}

/// Locks every stripe that `[addr, addr + len)` touches (at most two for
/// `len <= 16`), in ascending stripe order.
fn lock_range(
    addr: usize,
    len: usize,
) -> (MutexGuard<'static, ()>, Option<MutexGuard<'static, ()>>) {
    debug_assert!(len >= 1 && len <= 16);
    let first = stripe_index(addr);
    let last = stripe_index(addr + (len - 1));
    if first == last {
        (lock_stripe(first), None)
    } else if first < last {
        let a = lock_stripe(first);
        let b = lock_stripe(last);
        (a, Some(b))
    } else {
        let a = lock_stripe(last);
        let b = lock_stripe(first);
        (b, Some(a))
    }
}

/// Number of bytes accessed for an A64 `size` field (0=8, 1=16, 2=32, 3=64).
#[inline]
pub(crate) fn size_bytes(size: u32) -> usize {
    1usize << size
}

#[inline]
pub(crate) fn mask_for(size: u32) -> u64 {
    match size {
        0 => 0xff,
        1 => 0xffff,
        2 => 0xffff_ffff,
        _ => u64::MAX,
    }
}

#[inline]
fn sign_extend(value: u64, size: u32) -> i64 {
    let bits = 8u32 << size;
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// Plain little-endian load of `size` bytes from a guest address. The caller
/// holds the stripe lock for the range, and the address was validated against
/// guest memory before the call.
#[inline]
unsafe fn load(ptr: *const u8, size: u32) -> u64 {
    unsafe {
        match size {
            0 => u64::from(std::ptr::read_unaligned(ptr)),
            1 => u64::from(std::ptr::read_unaligned(ptr.cast::<u16>())),
            2 => u64::from(std::ptr::read_unaligned(ptr.cast::<u32>())),
            _ => std::ptr::read_unaligned(ptr.cast::<u64>()),
        }
    }
}

/// Plain little-endian store of `size` bytes to a guest address.
#[inline]
unsafe fn store(ptr: *mut u8, size: u32, value: u64) {
    unsafe {
        match size {
            0 => std::ptr::write_unaligned(ptr, value as u8),
            1 => std::ptr::write_unaligned(ptr.cast::<u16>(), value as u16),
            2 => std::ptr::write_unaligned(ptr.cast::<u32>(), value as u32),
            _ => std::ptr::write_unaligned(ptr.cast::<u64>(), value),
        }
    }
}

/// Compare-and-swap: if `*addr == compare` store `new`, returning the old
/// value. B/H/W/X (`size` 0..=3).
///
/// # Safety
/// `addr .. addr + 1 << size` must be readable and writable for the duration
/// of the call, and no other guest thread may access those bytes outside
/// these helpers.
pub(crate) unsafe fn cas(addr: *mut u8, size: u32, compare: u64, new: u64) -> u64 {
    let mask = mask_for(size);
    let compare = compare & mask;
    let new = new & mask;
    let _guards = lock_range(addr as usize, size_bytes(size));
    unsafe {
        let old = load(addr, size) & mask;
        if old == compare {
            store(addr, size, new);
        }
        old
    }
}

/// Compare-and-swap a register pair (CASP). `pair64` selects two 64-bit
/// registers and a 128-bit memory pair (CASP); otherwise two 32-bit registers
/// and a 64-bit memory pair (CASP W). Returns the pair of old memory values.
///
/// # Safety
/// Same contract as [`cas`] for `2 << 2` (W pair) or 16 (X pair) bytes.
pub(crate) unsafe fn casp(
    addr: *mut u8,
    pair64: bool,
    compare_lo: u64,
    compare_hi: u64,
    new_lo: u64,
    new_hi: u64,
) -> (u64, u64) {
    let size = if pair64 { 3 } else { 2 };
    let width = size_bytes(size);
    let mask = mask_for(size);
    let compare_lo = compare_lo & mask;
    let compare_hi = compare_hi & mask;
    let new_lo = new_lo & mask;
    let new_hi = new_hi & mask;
    let _guards = lock_range(addr as usize, width * 2);
    unsafe {
        let second = addr.wrapping_add(width);
        let old_lo = load(addr, size) & mask;
        let old_hi = load(second, size) & mask;
        if old_lo == compare_lo && old_hi == compare_hi {
            store(addr, size, new_lo);
            store(second, size, new_hi);
        }
        (old_lo, old_hi)
    }
}

/// Atomic read-modify-write (`opc` 0..=7) or SWP (`opc` 8), returning the old
/// memory value. B/H/W/X (`size` 0..=3).
///
/// # Safety
/// Same contract as [`cas`].
pub(crate) unsafe fn rmw(addr: *mut u8, size: u32, opc: u32, operand: u64) -> u64 {
    let mask = mask_for(size);
    let operand = operand & mask;
    let _guards = lock_range(addr as usize, size_bytes(size));
    unsafe {
        let old = load(addr, size) & mask;
        let new_value = match opc {
            0x0 => old.wrapping_add(operand),
            0x1 => old & !operand,
            0x2 => old ^ operand,
            0x3 => old | operand,
            0x4 => {
                if sign_extend(old, size) >= sign_extend(operand, size) {
                    old
                } else {
                    operand
                }
            }
            0x5 => {
                if sign_extend(old, size) <= sign_extend(operand, size) {
                    old
                } else {
                    operand
                }
            }
            0x6 => old.max(operand),
            0x7 => old.min(operand),
            _ => operand, // 0x8 SWP: store the operand, return the old value.
        } & mask;
        store(addr, size, new_value);
        old
    }
}

/// Ordered load (LDAPR/LDAPRB/LDAPRH).
///
/// # Safety
/// `addr .. addr + 1 << size` must be readable for the duration of the call.
/// Callers that read shared mutable state must do so only through these
/// helpers (or other code holding the same stripe locks).
pub(crate) unsafe fn ldapr(addr: *const u8, size: u32) -> u64 {
    let _guards = lock_range(addr as usize, size_bytes(size));
    unsafe { load(addr, size) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    const THREADS: usize = 8;

    /// Stress tests each spawn several threads that spin on shared stripes;
    /// run them one at a time so they do not starve each other on a loaded
    /// machine (the test harness would otherwise run them in parallel).
    static STRESS_SERIAL: Mutex<()> = Mutex::new(());

    fn stress_serial() -> MutexGuard<'static, ()> {
        match STRESS_SERIAL.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn iters(divisor: usize) -> usize {
        let scale: usize = std::env::var("LSE_STRESS_SCALE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1)
            .clamp(1, 64);
        (8_000 / divisor) * scale
    }

    fn spawn_all<F, R>(threads: usize, f: F) -> Vec<thread::JoinHandle<R>>
    where
        F: Fn(usize) -> R + Send + Sync + 'static,
        R: Send + 'static,
    {
        let f = std::sync::Arc::new(f);
        (0..threads)
            .map(|i| {
                let f = std::sync::Arc::clone(&f);
                thread::spawn(move || f(i))
            })
            .collect()
    }

    /// CAS-based fetch-and-increment loop: no lost updates.
    #[test]
    fn cas_increment_loop_is_linearizable() {
        let _serial = stress_serial();
        #[repr(align(16))]
        struct Slot([u64; 2]);
        let slot = Box::leak(Box::new(Slot([0, 0])));
        let addr = slot as *const Slot as usize;
        let per_thread = iters(1);
        let handles = spawn_all(THREADS, move |_| {
            let p = addr as *mut u8;
            for _ in 0..per_thread {
                loop {
                    let old = unsafe { ldapr(addr as *const u8, 3) };
                    let prev = unsafe { cas(p, 3, old, old.wrapping_add(1)) };
                    if prev == old {
                        break;
                    }
                    std::thread::yield_now();
                }
            }
        });
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(slot.0[0], (THREADS * per_thread) as u64);
        assert_eq!(slot.0[1], 0, "neighbouring word must be untouched");
    }

    /// CASP X used as a mutex: exactly one thread owns the lock, and a
    /// non-atomic counter guarded by it sees every increment.
    #[test]
    fn casp_mutex_serializes_critical_sections() {
        let _serial = stress_serial();
        #[repr(align(16))]
        struct Pair([u64; 4]); // [0..2) = CASP lock pair, [2] = counter
        let pair = Box::leak(Box::new(Pair([0; 4])));
        let addr = pair as *const Pair as usize;
        let counter_addr = pair.0.as_ptr().wrapping_add(2) as usize;
        let per_thread = iters(8);
        let handles = spawn_all(THREADS, move |_| {
            let p = addr as *mut u8;
            for _ in 0..per_thread {
                // Acquire: CASP (0,0) -> (1,0), spinning until it succeeds.
                loop {
                    let (lo, hi) = unsafe { casp(p, true, 0, 0, 1, 0) };
                    if lo == 0 && hi == 0 {
                        break;
                    }
                    std::thread::yield_now();
                }
                // Critical section: non-atomic increment (would race without
                // a genuinely atomic CASP).
                unsafe {
                    let c = counter_addr as *mut u64;
                    *c = *c + 1;
                }
                // Release: CASP (1,0) -> (0,0) must succeed.
                let (lo, hi) = unsafe { casp(p, true, 1, 0, 0, 0) };
                assert_eq!((lo, hi), (1, 0), "mutex owner changed while held");
            }
        });
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(pair.0[2], (THREADS * per_thread) as u64);
        assert_eq!((pair.0[0], pair.0[1]), (0, 0));
    }

    /// CASP W (32-bit register pair over a 64-bit memory pair) mutex variant.
    #[test]
    fn casp_w_pair_mutex_serializes() {
        let _serial = stress_serial();
        #[repr(align(16))]
        struct Slot([u64; 2]); // [0] = CASP W lock pair (two u32), [1] = counter
        let slot = Box::leak(Box::new(Slot([0; 2])));
        let addr = slot as *const Slot as u64;
        let counter_addr = slot.0.as_ptr().wrapping_add(1) as usize;
        let per_thread = iters(12);
        let handles = spawn_all(THREADS, move |_| {
            let p = addr as *mut u8;
            for _ in 0..per_thread {
                loop {
                    let (lo, hi) = unsafe { casp(p, false, 0, 0, 1, 0) };
                    if lo == 0 && hi == 0 {
                        break;
                    }
                    std::thread::yield_now();
                }
                unsafe {
                    let c = counter_addr as *mut u64;
                    *c = *c + 1;
                }
                let (lo, hi) = unsafe { casp(p, false, 1, 0, 0, 0) };
                assert_eq!((lo, hi), (1, 0));
            }
        });
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(slot.0[1], (THREADS * per_thread) as u64);
        assert_eq!(slot.0[0], 0);
    }

    /// CASP transferring tokens between two adjacent 64-bit words (16-byte
    /// pair): the sum must be invariant and no update may be lost.
    #[test]
    fn casp_token_transfer_preserves_sum() {
        let _serial = stress_serial();
        const TOTAL: u64 = 1_000_000;
        #[repr(align(16))]
        struct Pair([u64; 2]);
        let pair = Box::leak(Box::new(Pair([TOTAL, 0])));
        let addr = pair as *const Pair as usize;
        let per_thread = iters(40);
        let handles = spawn_all(THREADS, move |i| {
            let p = addr as *mut u8;
            for k in 0..per_thread {
                loop {
                    // Atomic snapshot of the pair: a CASP whose compare values
                    // can never match returns both halves consistently.
                    let (lo, hi) = unsafe { casp(p, true, u64::MAX, u64::MAX, 0, 0) };
                    assert_eq!(lo + hi, TOTAL, "sum must be invariant at every snapshot");
                    let (nlo, nhi) = if (k + i) % 2 == 0 {
                        if lo == 0 {
                            continue;
                        }
                        (lo - 1, hi + 1)
                    } else {
                        if hi == 0 {
                            continue;
                        }
                        (lo + 1, hi - 1)
                    };
                    let (olo, ohi) = unsafe { casp(p, true, lo, hi, nlo, nhi) };
                    if olo == lo && ohi == hi {
                        break;
                    }
                    std::thread::yield_now();
                }
            }
        });
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(pair.0[0] + pair.0[1], TOTAL);
    }

    /// LDADD fetch-add on every access size: the returned old values must be
    /// exactly 0..N (each once), which proves no update was lost or doubled.
    #[test]
    fn rmw_fetch_add_all_sizes_returns_unique_sequence() {
        let _serial = stress_serial();
        let per_thread = iters(4);
        let total = (THREADS * per_thread) as u64;

        // 64-bit slot: returned old values 0..total, final value = total.
        let mem = Box::leak(Box::new([0u64; 4]));
        let base = mem.as_mut_ptr() as usize;
        let handles = spawn_all(THREADS, move |_| {
            let mut sum = 0u128;
            let mut max = 0u64;
            let p = base as *mut u8;
            for _ in 0..per_thread {
                let old = unsafe { rmw(p, 3, 0, 1) };
                sum += u128::from(old);
                max = max.max(old);
            }
            (sum, max)
        });
        let (mut sum, mut max) = (0u128, 0u64);
        for h in handles {
            let (s, m) = h.join().unwrap();
            sum += s;
            max = max.max(m);
        }
        assert_eq!(mem[0], total);
        assert_eq!(max, total - 1);
        assert_eq!(sum, u128::from(total - 1) * u128::from(total) / 2);

        // 8-bit slot: wraps modulo 256; each returned old in 0..=255 and the
        // multiset over all threads is uniform.
        let mem8 = Box::leak(Box::new([0u64; 2]));
        let base8 = mem8.as_mut_ptr() as usize;
        let per_thread8 = iters(20); // THREADS * per_thread8 <= 64*256 safety not required for wrap, keep small
        let handles = spawn_all(THREADS, move |_| {
            let mut counts = [0u32; 256];
            let p = base8 as *mut u8;
            for _ in 0..per_thread8 {
                let old = unsafe { rmw(p, 0, 0, 1) };
                counts[old as usize] += 1;
            }
            counts
        });
        let mut counts = [0u32; 256];
        for h in handles {
            let c = h.join().unwrap();
            for (g, v) in counts.iter_mut().zip(c.iter()) {
                *g += v;
            }
        }
        let total8 = (THREADS * per_thread8) as u64;
        assert_eq!(mem8[0].to_le_bytes()[0], (total8 % 256) as u8);
        let full_cycles = total8 / 256;
        for (v, n) in counts.iter().enumerate() {
            let expected = full_cycles
                + if (v as u64) < total8 % 256 { 1 } else { 0 };
            assert_eq!(u64::from(*n), expected, "byte value {v} visited {n} times");
        }

        // 16-bit and 32-bit slots: plain totals.
        let mem16 = Box::leak(Box::new([0u32; 2]));
        let base16 = mem16.as_mut_ptr() as usize;
        let mem32 = Box::leak(Box::new([0u64; 2]));
        let base32 = mem32.as_mut_ptr() as usize;
        let pt = iters(4);
        let handles = spawn_all(THREADS, move |_| {
            for _ in 0..pt {
                unsafe {
                    rmw(base16 as *mut u8, 1, 0, 3);
                    rmw(base32 as *mut u8, 2, 0, 5);
                }
            }
        });
        for h in handles {
            h.join().unwrap();
        }
        let n = (THREADS * pt) as u64;
        assert_eq!(u32::from(mem16[0] as u16), (n * 3) as u16 as u32);
        assert_eq!(mem32[0], n * 5);
        assert_eq!(mem16[0] >> 16, 0, "LDADDH result must not spill");
    }

    /// LDSET / LDCLR / LDEOR on shared bit words: every bit must be set,
    /// cleared, or toggled exactly as requested.
    #[test]
    fn rmw_bit_operations_are_atomic() {
        let _serial = stress_serial();
        #[repr(align(16))]
        struct Words([u64; 4]); // set, clear, eor, and
        let w = Box::leak(Box::new(Words([0, u64::MAX, 0, u64::MAX])));
        let addr = w as *const Words as usize;
        let per_thread = iters(4);
        let handles = spawn_all(THREADS, move |t| {
            for i in 0..per_thread {
                let bit = ((t * per_thread + i) % 64) as u32;
                let mask = 1u64 << bit;
                unsafe {
                    rmw(addr as *mut u8, 3, 3, mask); // LDSET
                    rmw((addr + 8) as *mut u8, 3, 1, mask); // LDCLR
                    rmw((addr + 16) as *mut u8, 3, 2, mask); // LDEOR
                }
            }
            // Toggle every bit of the 4th word twice (overall) via XOR pairs:
            // each thread toggles bits 0..64 in pairs below.
        });
        for h in handles {
            h.join().unwrap();
        }
        // Every bit 0..63 is hit at least once across the threads when
        // THREADS * per_thread >= 64 (20k/4 >= 64).
        assert!(THREADS * per_thread >= 64);
        assert_eq!(w.0[0], u64::MAX, "LDSET must set every bit");
        assert_eq!(w.0[1], 0, "LDCLR must clear every bit");
        let toggled = w.0[2];
        // Each bit toggled count_i times: parity gives final value. Verify
        // by recomputing the expected parity from the same schedule.
        let mut expected = 0u64;
        for t in 0..THREADS {
            for i in 0..per_thread {
                expected ^= 1u64 << (((t * per_thread + i) % 64) as u32);
            }
        }
        assert_eq!(toggled, expected, "LDEOR parity mismatch");

        // LDAND? There is no LDAND; sweep signed/unsigned min/max instead.
        #[repr(align(16))]
        struct Mm([u64; 4]);
        let mm = Box::leak(Box::new(Mm([
            u64::MAX, // UMIN from max
            0,        // UMAX from 0
            0,        // SMAX from 0
            u64::MAX, // SMIN from max
        ])));
        let maddr = mm as *const Mm as usize;
        let pt = iters(8);
        let handles = spawn_all(THREADS, move |t| {
            let v_unsigned = ((t as u64 + 1) * 0x0123_4567_89ab_cdef) ^ 0x5a5a_5a5a_5a5a_5a5a;
            let v_signed = (t as i64 + 1) * -0x1234_5678_9abc - 3;
            for i in 0..pt {
                let a = v_unsigned.wrapping_add(i as u64);
                let b = (v_signed.wrapping_add(-(i as i64))) as u64;
                unsafe {
                    rmw(maddr as *mut u8, 3, 7, a); // UMIN
                    rmw((maddr + 8) as *mut u8, 3, 6, a); // UMAX
                    rmw((maddr + 16) as *mut u8, 3, 4, b); // SMAX
                    rmw((maddr + 24) as *mut u8, 3, 5, b); // SMIN
                }
            }
        });
        for h in handles {
            h.join().unwrap();
        }
        // Recompute expected extreme values from the same schedule.
        // Slot initial values: umin starts at u64::MAX, umax at 0, smax at 0
        // (all operands below are negative, so LDSMAX leaves 0), smin at -1
        // (u64::MAX as i64, which the negative operands will beat).
        let (mut umin, mut umax, mut smax, mut smin) = (u64::MAX, 0u64, 0i64, -1i64);
        for t in 0..THREADS {
            let v_unsigned = ((t as u64 + 1) * 0x0123_4567_89ab_cdef) ^ 0x5a5a_5a5a_5a5a_5a5a;
            let v_signed = (t as i64 + 1) * -0x1234_5678_9abc - 3;
            for i in 0..pt {
                let a = v_unsigned.wrapping_add(i as u64);
                let b = (v_signed.wrapping_add(-(i as i64))) as u64;
                umin = umin.min(a);
                umax = umax.max(a);
                smax = smax.max(b as i64);
                smin = smin.min(b as i64);
            }
        }
        assert_eq!(mm.0[0], umin, "LDUMIN");
        assert_eq!(mm.0[1], umax, "LDUMAX");
        assert_eq!(mm.0[2] as i64, smax, "LDSMAX");
        assert_eq!(mm.0[3] as i64, smin, "LDSMIN");
    }

    /// SWP must never return or store a torn value: threads exchange distinct
    /// 64-bit magic constants and every returned old value must be one of them.
    #[test]
    fn swp_values_are_never_torn() {
        let _serial = stress_serial();
        const MAGICS: [u64; 3] = [
            0x1111_2222_3333_4444,
            0xaaaa_bbbb_cccc_dddd,
            0xdead_beef_cafe_f00d,
        ];
        let slot = Box::leak(Box::new([0u64; 1]));
        let addr = slot.as_mut_ptr() as usize;
        let per_thread = iters(2);
        let handles = spawn_all(THREADS, move |t| {
            let mut seen = [0u64; 3];
            let p = addr as *mut u8;
            for i in 0..per_thread {
                let next = MAGICS[(t + i) % MAGICS.len()];
                let old = unsafe { rmw(p, 3, 8, next) };
                if old != 0 {
                    let idx = MAGICS
                        .iter()
                        .position(|m| *m == old)
                        .expect("SWP returned a torn or foreign value");
                    seen[idx] += 1;
                }
            }
            seen.iter().sum::<u64>()
        });
        let mut total_swaps = 0u64;
        for h in handles {
            total_swaps += h.join().unwrap();
        }
        // The first exchange by each... actually only one thread sees 0
        // (the very first SWP overall); all other swaps see a magic.
        assert_eq!(total_swaps, (THREADS * per_thread) as u64 - 1);
        assert!(MAGICS.contains(&slot[0]));
    }

    /// LDAPR concurrent with CAS writers remains in range (monotonic per
    /// reader) and never observes a half-written 64-bit value.
    #[test]
    fn ldapr_reads_are_consistent_with_cas_writers() {
        let _serial = stress_serial();
        #[repr(align(16))]
        struct Slot([u64; 2]);
        let slot = Box::leak(Box::new(Slot([0, 0])));
        let addr = slot as *const Slot as usize;
        let per_thread = iters(4);
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut readers = Vec::new();
        for _ in 0..2 {
            let done = std::sync::Arc::clone(&done);
            readers.push(thread::spawn(move || {
                let mut last = 0u64;
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    let v = unsafe { ldapr(addr as *const u8, 3) };
                    assert!(v >= last, "LDAPR went backwards: {last} -> {v}");
                    assert!(v <= (THREADS * per_thread) as u64 * 2);
                    last = v;
                }
            }));
        }
        let writers = spawn_all(THREADS, move |_| {
            let p = addr as *mut u8;
            for _ in 0..per_thread {
                loop {
                    let old = unsafe { rmw(p, 3, 0, 1) }; // LDADD 1
                    let _ = old;
                    break;
                }
            }
        });
        for h in writers {
            h.join().unwrap();
        }
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        for r in readers {
            r.join().unwrap();
        }
        assert_eq!(slot.0[0], (THREADS * per_thread) as u64);
    }
}
