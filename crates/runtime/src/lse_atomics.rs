//! Host-atomic implementations of the ARMv8.1 LSE operations emulated in
//! `pac.rs`: CAS/CASP, LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN,
//! SWP and LDAPR.
//!
//! Every operation is a host atomic applied directly to guest memory:
//!
//! * 1, 2, 4 and 8 bytes use Rust's `AtomicU8`/`AtomicU16`/`AtomicU32`/
//!   `AtomicU64`, which lower to `LOCK`-prefixed x86-64 instructions.
//! * 16-byte `CASP` uses `core::arch::x86_64::cmpxchg16b` (`LOCK CMPXCHG16B`).
//!
//! Using real host atomics on the guest bytes (rather than a host lock around
//! an emulated read-modify-write) matters because guest code reaches the same
//! memory through other paths that do not take any lock:
//!
//! * Ordinary guest loads and stores are emitted by the JIT as plain host
//!   accesses. A plain store landing between a locked RMW's load and store
//!   would be overwritten by the stale value, which real hardware never does.
//! * `LDXR`/`STXR` go through the Dynarmic shim's exclusive-store callbacks,
//!   which are themselves host compare-exchange operations.
//! * Two guest processes sharing memory (once the multi-process supervisor
//!   exists; tested today with two host processes mapping one shared region)
//!   would not share a process-local lock at all, while host atomics live in
//!   the shared bytes.
//!
//! All RMW operations use sequentially consistent ordering; x86 `LOCK`
//! operations are already full barriers, so this is at least as strong as any
//! acquire/release combination the instruction's A/R bits request (`CAS`/`RMW`
//! with neither bit set is stronger than required, which is a valid
//! implementation). `LDAPR` is implemented as an acquire load.
//!
//! Atomic instructions require naturally aligned addresses: 1/2/4/8-byte
//! accesses aligned to their size, 8-byte `CASP` W pairs aligned to 8 bytes
//! and 16-byte `CASP` X pairs aligned to 16 bytes. With FEAT_LSE2 (Apple
//! Silicon), naturally unaligned 1/2/4/8-byte LSE accesses are also allowed
//! as long as they stay inside one 16-byte aligned block: they are emulated
//! with atomic 16-byte `cmpxchg16b` operations on that block (CAS/RMW) and a
//! single wide load (LDAPR, read-only-safe). `pac.rs` validates permissions
//! and faults accesses that cross a 16-byte block boundary.

use std::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};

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

/// Result of applying RMW operation `opc` (0..=7; anything else is SWP) to
/// `old` with `operand`, at access size `size`. Used for the CAS loops of the
/// min/max operations and as the reference model in tests.
#[inline]
fn rmw_result(old: u64, opc: u32, operand: u64, size: u32) -> u64 {
    let mask = mask_for(size);
    let old = old & mask;
    let operand = operand & mask;
    let result = match opc {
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
    };
    result & mask
}

macro_rules! atomic_cas {
    ($atomic:ty, $ty:ty, $addr:expr, $compare:expr, $new:expr) => {{
        // SAFETY: the caller guarantees `addr` is aligned for `$atomic` and
        // that the bytes are valid, writable guest memory.
        let atom = unsafe { &*$addr.cast::<$atomic>() };
        match atom.compare_exchange(
            $compare as $ty,
            $new as $ty,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => u64::from($compare as $ty),
            Err(old) => u64::from(old),
        }
    }};
}

macro_rules! atomic_rmw {
    ($atomic:ty, $ty:ty, $addr:expr, $size:expr, $opc:expr, $operand:expr) => {{
        // SAFETY: same contract as `atomic_cas!`.
        let atom = unsafe { &*$addr.cast::<$atomic>() };
        let operand = $operand as $ty;
        let old: $ty = match $opc {
            0x0 => atom.fetch_add(operand, Ordering::SeqCst),
            0x1 => atom.fetch_and(!operand, Ordering::SeqCst),
            0x2 => atom.fetch_xor(operand, Ordering::SeqCst),
            0x3 => atom.fetch_or(operand, Ordering::SeqCst),
            0x8 => atom.swap(operand, Ordering::SeqCst),
            opc => {
                let mut current = atom.load(Ordering::SeqCst);
                loop {
                    let next =
                        rmw_result(u64::from(current), opc, u64::from(operand), $size) as $ty;
                    match atom.compare_exchange_weak(
                        current,
                        next,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    ) {
                        Ok(_) => break current,
                        Err(actual) => current = actual,
                    }
                }
            }
        };
        u64::from(old)
    }};
}

#[inline]
fn part_mask(bytes: usize) -> u64 {
    if bytes >= 8 {
        u64::MAX
    } else {
        (1u64 << (bytes * 8)) - 1
    }
}

#[inline]
fn load_part(block: u128, offset: usize, bytes: usize) -> u64 {
    ((block >> (offset * 8)) as u64) & part_mask(bytes)
}

#[inline]
fn store_part(block: u128, offset: usize, bytes: usize, value: u64) -> u128 {
    let mask = part_mask(bytes) as u128;
    let shift = offset * 8;
    let cleared = block & !(mask << shift);
    cleared | ((u128::from(value) & mask) << shift)
}

#[cfg(not(target_arch = "x86_64"))]
static BLOCK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Atomically snapshots the 16-byte block at `block` (which must be 16-byte
/// aligned and writable; used by the CAS/RMW paths).
#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn block_load(block: *mut u8) -> u128 {
    // If the old value is 0, compare=0/new=0 writes back the same value;
    // otherwise it only returns the old value.
    unsafe {
        std::arch::x86_64::cmpxchg16b(
            block.cast::<u128>(),
            0,
            0,
            Ordering::SeqCst,
            Ordering::SeqCst,
        )
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
unsafe fn block_load(block: *mut u8) -> u128 {
    let _guard = match BLOCK_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let mut bytes = [0u8; 16];
    unsafe {
        std::ptr::copy_nonoverlapping(block, bytes.as_mut_ptr(), 16);
    }
    u128::from_le_bytes(bytes)
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn block_cas(block: *mut u8, expected: u128, new: u128) -> bool {
    unsafe {
        std::arch::x86_64::cmpxchg16b(
            block.cast::<u128>(),
            expected,
            new,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) == expected
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
unsafe fn block_cas(block: *mut u8, expected: u128, new: u128) -> bool {
    let _guard = match BLOCK_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let mut bytes = [0u8; 16];
    unsafe {
        std::ptr::copy_nonoverlapping(block, bytes.as_mut_ptr(), 16);
    }
    if u128::from_le_bytes(bytes) != expected {
        return false;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(new.to_le_bytes().as_ptr(), block, 16);
    }
    true
}

/// Single wide load for unaligned LDAPR; works on host read-only pages.
#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn unaligned_load(addr: *const u8, size: u32) -> u64 {
    let addr = addr as usize;
    let value = match size {
        0 => {
            let v: u32;
            unsafe {
                std::arch::asm!(
                    "movzx {0:e}, byte ptr [{1}]",
                    out(reg) v,
                    in(reg) addr,
                    options(readonly, nostack, preserves_flags)
                );
            }
            u64::from(v)
        }
        1 => {
            let v: u32;
            unsafe {
                std::arch::asm!(
                    "movzx {0:e}, word ptr [{1}]",
                    out(reg) v,
                    in(reg) addr,
                    options(readonly, nostack, preserves_flags)
                );
            }
            u64::from(v)
        }
        2 => {
            let v: u32;
            unsafe {
                std::arch::asm!(
                    "mov {0:e}, dword ptr [{1}]",
                    out(reg) v,
                    in(reg) addr,
                    options(readonly, nostack, preserves_flags)
                );
            }
            u64::from(v)
        }
        _ => {
            let v: u64;
            unsafe {
                std::arch::asm!(
                    "mov {0}, qword ptr [{1}]",
                    out(reg) v,
                    in(reg) addr,
                    options(readonly, nostack, preserves_flags)
                );
            }
            v
        }
    };
    std::sync::atomic::compiler_fence(Ordering::Acquire);
    value
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
unsafe fn unaligned_load(addr: *const u8, size: u32) -> u64 {
    let bytes = 1usize << size;
    let raw = addr as usize;
    let block = (raw & !15) as *mut u8;
    let offset = raw - (raw & !15);
    unsafe { load_part(block_load(block), offset, bytes) & mask_for(size) }
}

unsafe fn cas_unaligned(addr: *mut u8, size: u32, compare: u64, new: u64) -> u64 {
    let bytes = 1usize << size;
    let mask = mask_for(size);
    let compare = compare & mask;
    let new = new & mask;
    let raw = addr as usize;
    let block_addr = raw & !15;
    let offset = raw - block_addr;
    debug_assert!(offset + bytes <= 16);
    let block_ptr = block_addr as *mut u8;
    loop {
        let block = unsafe { block_load(block_ptr) };
        let old = load_part(block, offset, bytes) & mask;
        if old != compare {
            return old;
        }
        let next = store_part(block, offset, bytes, new);
        if unsafe { block_cas(block_ptr, block, next) } {
            return old;
        }
    }
}

unsafe fn rmw_unaligned(addr: *mut u8, size: u32, opc: u32, operand: u64) -> u64 {
    let bytes = 1usize << size;
    let mask = mask_for(size);
    let operand = operand & mask;
    let raw = addr as usize;
    let block_addr = raw & !15;
    let offset = raw - block_addr;
    debug_assert!(offset + bytes <= 16);
    let block_ptr = block_addr as *mut u8;
    loop {
        let block = unsafe { block_load(block_ptr) };
        let old = load_part(block, offset, bytes) & mask;
        let next_value = rmw_result(old, opc, operand, size) & mask;
        let next = store_part(block, offset, bytes, next_value);
        if unsafe { block_cas(block_ptr, block, next) } {
            return old;
        }
    }
}

/// Compare-and-swap: if `*addr == compare` store `new`, returning the old
/// value. B/H/W/X (`size` 0..=3).
///
/// # Safety
/// `addr .. addr + (1 << size)` must be valid, writable guest memory for the
/// duration of the call. Unaligned addresses must stay inside one 16-byte
/// aligned block (validated by `pac.rs`).
pub(crate) unsafe fn cas(addr: *mut u8, size: u32, compare: u64, new: u64) -> u64 {
    let bytes = 1usize << size;
    if (addr as usize) & (bytes - 1) != 0 {
        return unsafe { cas_unaligned(addr, size, compare, new) };
    }
    let mask = mask_for(size);
    let compare = compare & mask;
    let new = new & mask;
    match size {
        0 => atomic_cas!(AtomicU8, u8, addr, compare, new),
        1 => atomic_cas!(AtomicU16, u16, addr, compare, new),
        2 => atomic_cas!(AtomicU32, u32, addr, compare, new),
        _ => atomic_cas!(AtomicU64, u64, addr, compare, new),
    }
}

#[inline]
fn pack_pair(lo: u64, hi: u64) -> u128 {
    (u128::from(hi) << 64) | u128::from(lo)
}

#[inline]
fn unpack_pair(value: u128) -> (u64, u64) {
    (value as u64, (value >> 64) as u64)
}

/// 16-byte atomic compare-and-exchange returning the old pair. x86-64 uses
/// `LOCK CMPXCHG16B`; the caller guarantees 16-byte alignment.
#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn cas16(addr: *mut u8, compare: u128, new: u128) -> u128 {
    // `u128` is stored little-endian: the low 64 bits are at `addr`, matching
    // CMPXCHG16B's RDX:RAX / memory layout.
    unsafe {
        std::arch::x86_64::cmpxchg16b(
            addr.cast::<u128>(),
            compare,
            new,
            Ordering::SeqCst,
            Ordering::SeqCst,
        )
    }
}

/// Non-x86-64 fallback so other hosts still build; not atomic against plain
/// guest stores, so only x86-64 hosts are supported for running guests.
#[cfg(not(target_arch = "x86_64"))]
#[inline]
unsafe fn cas16(addr: *mut u8, compare: u128, new: u128) -> u128 {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = match LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let mut old = [0u8; 16];
    unsafe {
        std::ptr::copy_nonoverlapping(addr, old.as_mut_ptr(), 16);
    }
    let current = u128::from_le_bytes(old);
    if current == compare {
        unsafe {
            std::ptr::copy_nonoverlapping(new.to_le_bytes().as_ptr(), addr, 16);
        }
    }
    current
}

/// Compare-and-swap a register pair (CASP). `pair64` selects two 64-bit
/// registers and a 128-bit memory pair (CASP X, 16-byte aligned); otherwise
/// two 32-bit registers and a 64-bit memory pair (CASP W, 8-byte aligned).
/// Returns the pair of old memory values.
///
/// # Safety
/// `addr` must be aligned to 16 bytes (X) or 8 bytes (W) and the whole pair
/// must be valid, writable guest memory.
pub(crate) unsafe fn casp(
    addr: *mut u8,
    pair64: bool,
    compare_lo: u64,
    compare_hi: u64,
    new_lo: u64,
    new_hi: u64,
) -> (u64, u64) {
    if pair64 {
        let compare = pack_pair(compare_lo, compare_hi);
        let new = pack_pair(new_lo, new_hi);
        unpack_pair(unsafe { cas16(addr, compare, new) })
    } else {
        const MASK: u64 = 0xffff_ffff;
        let compare = (compare_lo & MASK) | ((compare_hi & MASK) << 32);
        let new = (new_lo & MASK) | ((new_hi & MASK) << 32);
        // SAFETY: CASP W requires 8-byte alignment, guaranteed by the caller.
        let atom = unsafe { &*addr.cast::<AtomicU64>() };
        let old = match atom.compare_exchange(compare, new, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => compare,
            Err(old) => old,
        };
        (old & MASK, (old >> 32) & MASK)
    }
}

/// Atomic read-modify-write (`opc` 0..=7) or SWP (`opc` 8), returning the old
/// memory value. B/H/W/X (`size` 0..=3).
///
/// # Safety
/// `addr .. addr + (1 << size)` must be valid, writable guest memory for the
/// duration of the call. Unaligned addresses must stay inside one 16-byte
/// aligned block (validated by `pac.rs`).
pub(crate) unsafe fn rmw(addr: *mut u8, size: u32, opc: u32, operand: u64) -> u64 {
    let bytes = 1usize << size;
    if (addr as usize) & (bytes - 1) != 0 {
        return unsafe { rmw_unaligned(addr, size, opc, operand) };
    }
    let operand = operand & mask_for(size);
    match size {
        0 => atomic_rmw!(AtomicU8, u8, addr, size, opc, operand),
        1 => atomic_rmw!(AtomicU16, u16, addr, size, opc, operand),
        2 => atomic_rmw!(AtomicU32, u32, addr, size, opc, operand),
        _ => atomic_rmw!(AtomicU64, u64, addr, size, opc, operand),
    }
}

/// Ordered load (LDAPR/LDAPRB/LDAPRH).
///
/// # Safety
/// `addr .. addr + (1 << size)` must be valid, readable guest memory for the
/// duration of the call. Unaligned addresses must stay inside one 16-byte
/// aligned block (validated by `pac.rs`).
pub(crate) unsafe fn ldapr(addr: *const u8, size: u32) -> u64 {
    let bytes = 1usize << size;
    if (addr as usize) & (bytes - 1) != 0 {
        return unsafe { unaligned_load(addr, size) & mask_for(size) };
    }
    unsafe {
        match size {
            0 => u64::from((&*addr.cast::<AtomicU8>()).load(Ordering::Acquire)),
            1 => u64::from((&*addr.cast::<AtomicU16>()).load(Ordering::Acquire)),
            2 => u64::from((&*addr.cast::<AtomicU32>()).load(Ordering::Acquire)),
            _ => (&*addr.cast::<AtomicU64>()).load(Ordering::Acquire),
        }
    }
}

/// Ordered store used by LRCPC2 (`STLUR*`) fallback. B/H/W/X (`size` 0..=3).
///
/// # Safety
/// `addr` must be aligned to `1 << size` and `addr .. addr + (1 << size)` must
/// be valid, writable guest memory for the duration of the call.
pub(crate) unsafe fn stlr(addr: *mut u8, size: u32, value: u64) {
    let value = value & mask_for(size);
    unsafe {
        match size {
            0 => (&*addr.cast::<AtomicU8>()).store(value as u8, Ordering::Release),
            1 => (&*addr.cast::<AtomicU16>()).store(value as u16, Ordering::Release),
            2 => (&*addr.cast::<AtomicU32>()).store(value as u32, Ordering::Release),
            _ => (&*addr.cast::<AtomicU64>()).store(value, Ordering::Release),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    const THREADS: usize = 8;

    /// Stress tests each spawn several threads that spin on shared memory;
    /// run them one at a time so they do not starve each other on a loaded
    /// machine (the test harness would otherwise run them in parallel).
    static STRESS_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn stress_serial() -> std::sync::MutexGuard<'static, ()> {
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

    fn stress_scale() -> usize {
        std::env::var("LSE_STRESS_SCALE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1)
            .clamp(1, 64)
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
                    *c += 1;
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
                    *c += 1;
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
        // Keep both halves far from zero: with 8 threads advancing at
        // different rates, a thread that needs to move a token out of the
        // empty half after the others have finished would wait forever.
        let pair = Box::leak(Box::new(Pair([TOTAL / 2, TOTAL - TOTAL / 2])));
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
        let per_thread8 = iters(20);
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
            let expected = full_cycles + if (v as u64) < total8 % 256 { 1 } else { 0 };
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

        // Signed/unsigned min/max.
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
        // Only one swap (the very first SWP overall) sees the initial 0.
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
                let _old = unsafe { rmw(p, 3, 0, 1) }; // LDADD 1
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

    /// An ordinary guest store (`STR` from JIT code writes plain bytes, no
    /// lock) must never be clobbered by an LSE read-modify-write in another
    /// thread. LDADD 0 loads the word and writes the same value back: if it is
    /// not a real host atomic, a plain store that lands between its load and
    /// store gets overwritten by the stale value.
    #[test]
    fn plain_store_is_never_clobbered_by_lse_ldadd() {
        let _serial = stress_serial();
        let rounds = 2_000_000usize.saturating_mul(stress_scale());
        #[allow(dead_code)]
        #[repr(align(16))]
        struct Slot([u64; 2]);
        let slot = Box::leak(Box::new(Slot([0, 0])));
        let addr = slot as *const Slot as usize;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_spinner = std::sync::Arc::clone(&stop);
        let spinner = thread::spawn(move || {
            let p = addr as *mut u8;
            while !stop_spinner.load(std::sync::atomic::Ordering::Relaxed) {
                unsafe {
                    rmw(p, 3, 0, 0); // LDADD xzr, xzr, [x]
                }
            }
        });
        let p = addr as *mut u64;
        for i in 1..=(rounds as u64) {
            unsafe {
                std::ptr::write_volatile(p, i); // ordinary STR
                let back = std::ptr::read_volatile(p);
                assert_eq!(back, i, "plain store at round {i} was overwritten");
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        spinner.join().unwrap();
    }

    /// Same contract for plain 8-byte `CAS`: the spinner reads the word and
    /// writes the same value back with CAS (a no-op release-style update).
    /// A plain store landing between the CAS's load and store must not be
    /// clobbered.
    #[test]
    fn plain_store_is_never_clobbered_by_lse_cas() {
        let _serial = stress_serial();
        let rounds = 500_000usize.saturating_mul(stress_scale());
        #[allow(dead_code)]
        #[repr(align(16))]
        struct Slot([u64; 2]);
        let slot = Box::leak(Box::new(Slot([0, 0])));
        let addr = slot as *const Slot as usize;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_spinner = std::sync::Arc::clone(&stop);
        let spinner = thread::spawn(move || {
            let p = addr as *mut u8;
            while !stop_spinner.load(std::sync::atomic::Ordering::Relaxed) {
                let cur = unsafe { ldapr(addr as *const u8, 3) };
                unsafe {
                    cas(p, 3, cur, cur);
                }
            }
        });
        let p = addr as *mut u64;
        for i in 1..=(rounds as u64) {
            unsafe {
                std::ptr::write_volatile(p, i);
                let back = std::ptr::read_volatile(p);
                assert_eq!(back, i, "plain store at round {i} was clobbered by CAS");
            }
            std::hint::spin_loop();
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        spinner.join().unwrap();
    }

    /// Same contract for the 16-byte CASP: a plain store into the upper half
    /// of the pair must never be clobbered by a concurrent CASP that writes the
    /// pair back unchanged.
    #[test]
    fn plain_store_is_never_clobbered_by_lse_casp() {
        let _serial = stress_serial();
        let rounds = 500_000usize.saturating_mul(stress_scale());
        #[allow(dead_code)]
        #[repr(align(16))]
        struct Pair([u64; 2]);
        let pair = Box::leak(Box::new(Pair([0, 0])));
        let addr = pair as *const Pair as usize;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_spinner = std::sync::Arc::clone(&stop);
        let spinner = thread::spawn(move || {
            let p = addr as *mut u8;
            while !stop_spinner.load(std::sync::atomic::Ordering::Relaxed) {
                // Snapshot the pair, then CASP with expected == new (a write-back
                // no-op such as a lock release).
                let (lo, hi) = unsafe { casp(p, true, u64::MAX, u64::MAX, 0, 0) };
                unsafe {
                    casp(p, true, lo, hi, lo, hi);
                }
            }
        });
        let p = unsafe { (addr as *mut u64).add(1) };
        for i in 1..=(rounds as u64) {
            unsafe {
                std::ptr::write_volatile(p, i);
                let back = std::ptr::read_volatile(p);
                assert_eq!(back, i, "plain store at round {i} was clobbered by CASP");
            }
            std::hint::spin_loop();
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        spinner.join().unwrap();
    }

    /// Guest `LDXR`/`STXR` loops run by Dynarmic JIT threads (which reach the
    /// C++ shim's exclusive-store callbacks) concurrently with emulated LSE
    /// `LDADD` and `CAS` loops on the same 64-bit word: every increment must
    /// survive. Guest memory is mapped identity-style above the shim's
    /// minimum guest address so both paths operate on the same host bytes.
    #[test]
    fn lse_mixed_with_ldxr_stxr_from_jit_threads() {
        use macsandbox_arch::{Executor, GuestState, Halt};
        use macsandbox_kernel::GuestMemory;

        let _serial = stress_serial();
        let mut memory = GuestMemory::new();
        let base = 0x3_0000_0000u64;
        memory
            .map_fixed(base, 0x8000, &[], true)
            .expect("map identity guest memory");
        let data_addr = base + 0x100;
        let code_addr = base + 0x5000;
        let code = [
            0xC85F_7C01u32, // ldxr x1, [x0]
            0x9100_0421,    // add x1, x1, #1
            0xC802_7C01,    // stxr w2, x1, [x0]
            0x35FF_FFA2,    // cbnz w2, -12 (retry if the reservation was lost)
            0xF100_0463,    // subs x3, x3, #1
            0x54FF_FF61,    // b.ne -20 (next increment)
            0xD400_0001,    // svc #0
        ];
        for (i, word) in code.iter().enumerate() {
            assert!(memory.write_u32(code_addr + 4 * i as u64, *word));
        }
        // Code lives on its own executable page; data stays read-write.
        memory
            .protect(base + 0x4000, 0x4000, 1 | 4)
            .expect("protect code RX");
        let data = memory.read_bytes_mut(data_addr, 8).unwrap().as_mut_ptr() as usize;
        let per_thread = iters(4);

        // A Dynarmic JIT instance is expensive to construct (seconds on a
        // loaded machine), so build it on the test thread before spawning;
        // the guest loop itself runs on its own thread concurrently with the
        // LSE threads.
        let mut executor = Executor::new().expect("create JIT");
        let memory_ctx = &memory as *const GuestMemory as usize;
        let validate =
            Some(macsandbox_kernel::validate_guest_memory as macsandbox_arch::MemoryValidator);
        unsafe {
            executor.set_memory_validator(memory_ctx as *mut std::ffi::c_void, validate);
        }
        let exec_handle = thread::spawn(move || {
            let mut state = GuestState {
                pc: code_addr,
                ..Default::default()
            };
            state.set_reg(0, data_addr);
            state.set_reg(3, per_thread as u64);
            match executor.run(&mut state) {
                Halt::Svc { imm: 0 } => {}
                other => panic!("guest LDXR/STXR loop halted with {other:?}"),
            }
        });
        let lse_handles: Vec<_> = (0..2)
            .map(|which| {
                thread::spawn(move || {
                    let p = data as *mut u8;
                    for _ in 0..per_thread {
                        if which == 0 {
                            unsafe {
                                rmw(p, 3, 0, 1); // LDADD
                            }
                        } else {
                            loop {
                                let old = unsafe { ldapr(p as *const u8, 3) };
                                let prev = unsafe { cas(p, 3, old, old.wrapping_add(1)) };
                                if prev == old {
                                    break;
                                }
                                std::thread::yield_now();
                            }
                        }
                    }
                })
            })
            .collect();
        lse_handles.into_iter().for_each(|h| h.join().unwrap());
        exec_handle.join().unwrap();
        assert_eq!(
            memory.read_u64(data_addr).unwrap(),
            (3 * per_thread) as u64,
            "increments were lost between LDXR/STXR and LSE atomics"
        );
    }

    /// The shim's exclusive-store callbacks for every width behave as a host
    /// compare-exchange: unchanged memory on mismatch, store on match.
    #[test]
    fn shim_exclusive_store_callbacks_are_compare_exchanges() {
        use macsandbox_arch::test_exclusive_store;
        use macsandbox_kernel::GuestMemory;

        let mut memory = GuestMemory::new();
        let base = 0x3_0200_0000u64;
        memory
            .map_fixed(base, 0x4000, &[], true)
            .expect("map identity guest memory");
        let pack = |bytes: &[u8]| -> (u64, u64) {
            let mut lo = [0u8; 8];
            let mut hi = [0u8; 8];
            for (i, b) in bytes.iter().enumerate() {
                if i < 8 {
                    lo[i] = *b;
                } else {
                    hi[i - 8] = *b;
                }
            }
            (u64::from_le_bytes(lo), u64::from_le_bytes(hi))
        };
        for size in [1u32, 2, 4, 8, 16] {
            let len = size as usize;
            let old: Vec<u8> = (0..len).map(|i| 0x10 + i as u8).collect();
            let new: Vec<u8> = old.iter().map(|b| b.wrapping_add(1)).collect();
            assert!(memory.write_bytes(base, &old));
            let ctx = &memory as *const GuestMemory as *mut std::ffi::c_void;
            let validate =
                Some(macsandbox_kernel::validate_guest_memory as macsandbox_arch::MemoryValidator);
            let (olo, ohi) = pack(&old);
            let (nlo, nhi) = pack(&new);
            let (wlo, whi) = (olo ^ 1, ohi);
            assert!(
                !unsafe { test_exclusive_store(ctx, validate, base, size, nlo, nhi, wlo, whi) },
                "size={size}: mismatched exclusive store must report failure"
            );
            assert_eq!(
                memory.read_bytes(base, len).unwrap(),
                &old[..],
                "size={size}: mismatched exclusive store must not modify memory"
            );
            assert!(
                unsafe { test_exclusive_store(ctx, validate, base, size, nlo, nhi, olo, ohi) },
                "size={size}: matching exclusive store must succeed"
            );
            assert_eq!(
                memory.read_bytes(base, len).unwrap(),
                &new[..],
                "size={size}: matching exclusive store must write the new value"
            );
        }
    }

    /// 16-byte exclusive store callback (STXP's path) racing with emulated
    /// CASP token transfers on the same 16-byte pair: no increment or
    /// transfer may be lost or tear the pair.
    #[test]
    fn exclusive_16_byte_store_is_atomic_with_casp() {
        use macsandbox_arch::test_exclusive_store;
        use macsandbox_kernel::GuestMemory;

        let _serial = stress_serial();
        let mut memory = GuestMemory::new();
        let base = 0x3_0300_0000u64;
        memory
            .map_fixed(base, 0x4000, &[], true)
            .expect("map identity guest memory");
        const TOTAL: u64 = 1_000_000;
        let ptr = memory.read_bytes_mut(base, 16).unwrap();
        ptr[..8].copy_from_slice(&(TOTAL / 2).to_le_bytes());
        ptr[8..16].copy_from_slice(&(TOTAL - TOTAL / 2).to_le_bytes());
        let addr = base as usize;
        let memory_ctx = &memory as *const GuestMemory as usize;
        let per_thread = iters(4);
        let handles = spawn_all(4, move |t| {
            let p = addr as *mut u8;
            let ctx = memory_ctx as *mut std::ffi::c_void;
            let validate =
                Some(macsandbox_kernel::validate_guest_memory as macsandbox_arch::MemoryValidator);
            for k in 0..per_thread {
                if t < 2 {
                    // LDXP/STXP-style increment of the low word via the
                    // exclusive-store callback.
                    loop {
                        let (lo, hi) = unsafe { casp(p, true, u64::MAX, u64::MAX, 0, 0) };
                        if unsafe {
                            test_exclusive_store(ctx, validate, base, 16, lo + 1, hi, lo, hi)
                        } {
                            break;
                        }
                        std::thread::yield_now();
                    }
                } else {
                    // CASP token transfer between the two halves.
                    loop {
                        let (lo, hi) = unsafe { casp(p, true, u64::MAX, u64::MAX, 0, 0) };
                        let (nlo, nhi) = if k % 2 == 0 {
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
            }
        });
        for h in handles {
            h.join().unwrap();
        }
        let lo = memory.read_u64(base).unwrap();
        let hi = memory.read_u64(base + 8).unwrap();
        assert_eq!(
            lo + hi,
            TOTAL + 2 * per_thread as u64,
            "exclusive 16-byte stores and CASP lost an update (lo={lo} hi={hi})"
        );
    }

    #[cfg(windows)]
    mod shm {
        //! Minimal Windows named shared-memory mapping (pagefile-backed, no
        //! file) used to run the LSE atomics in two host processes.

        use super::*;
        use std::ffi::c_void;

        type Handle = *mut c_void;
        const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
        const PAGE_READWRITE: u32 = 0x04;
        const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateFileMappingW(
                file: Handle,
                attributes: *mut c_void,
                protect: u32,
                max_high: u32,
                max_low: u32,
                name: *const u16,
            ) -> Handle;
            fn OpenFileMappingW(access: u32, inherit: i32, name: *const u16) -> Handle;
            fn MapViewOfFile(
                mapping: Handle,
                access: u32,
                offset_high: u32,
                offset_low: u32,
                bytes: usize,
            ) -> *mut c_void;
            fn UnmapViewOfFile(base: *const c_void) -> i32;
            fn CloseHandle(object: Handle) -> i32;
        }

        #[repr(C, align(16))]
        pub(super) struct Shared {
            pub rmw_counter: u64,
            pub cas_counter: u64,
            pub casp_lo: u64,
            pub casp_hi: u64,
            pub child_rmw_sum: u64,
            pub child_rmw_max: u64,
            pub _pad: [u64; 2],
        }

        fn wide(name: &str) -> Vec<u16> {
            name.encode_utf16().chain(std::iter::once(0)).collect()
        }

        pub(super) struct Mapping {
            mapping: Handle,
            view: *mut Shared,
        }

        // The view pointer is plain shared memory operated on atomically.
        unsafe impl Send for Mapping {}

        impl Drop for Mapping {
            fn drop(&mut self) {
                unsafe {
                    UnmapViewOfFile(self.view.cast::<c_void>());
                    CloseHandle(self.mapping);
                }
            }
        }

        impl Mapping {
            pub(super) fn create(name: &str, total_tokens: u64) -> Self {
                let w = wide(name);
                let mapping = unsafe {
                    CreateFileMappingW(
                        INVALID_HANDLE_VALUE,
                        std::ptr::null_mut(),
                        PAGE_READWRITE,
                        0,
                        std::mem::size_of::<Shared>() as u32,
                        w.as_ptr(),
                    )
                };
                assert!(
                    !mapping.is_null(),
                    "CreateFileMappingW failed: {}",
                    std::io::Error::last_os_error()
                );
                let view = unsafe {
                    MapViewOfFile(
                        mapping,
                        FILE_MAP_ALL_ACCESS,
                        0,
                        0,
                        std::mem::size_of::<Shared>(),
                    )
                } as *mut Shared;
                if view.is_null() {
                    let err = std::io::Error::last_os_error();
                    unsafe {
                        CloseHandle(mapping);
                    }
                    panic!("MapViewOfFile failed: {err}");
                }
                let mapping = Self { mapping, view };
                assert_eq!(view as usize % 16, 0, "shared view must be 16-byte aligned");
                unsafe {
                    std::ptr::write(
                        view,
                        Shared {
                            rmw_counter: 0,
                            cas_counter: 0,
                            casp_lo: total_tokens / 2,
                            casp_hi: total_tokens - total_tokens / 2,
                            child_rmw_sum: 0,
                            child_rmw_max: 0,
                            _pad: [0; 2],
                        },
                    );
                }
                mapping
            }

            pub(super) fn open(name: &str) -> Self {
                let w = wide(name);
                let mapping = unsafe { OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, w.as_ptr()) };
                assert!(
                    !mapping.is_null(),
                    "OpenFileMappingW failed: {}",
                    std::io::Error::last_os_error()
                );
                let view = unsafe {
                    MapViewOfFile(
                        mapping,
                        FILE_MAP_ALL_ACCESS,
                        0,
                        0,
                        std::mem::size_of::<Shared>(),
                    )
                } as *mut Shared;
                if view.is_null() {
                    let err = std::io::Error::last_os_error();
                    unsafe {
                        CloseHandle(mapping);
                    }
                    panic!("MapViewOfFile failed: {err}");
                }
                Self { mapping, view }
            }

            pub(super) fn ptr(&self) -> *mut Shared {
                self.view
            }
        }

        /// Runs `iters` LDADD, CAS and CASP-token-transfer operations against
        /// the shared region; returns the sum and maximum of the old values
        /// returned by LDADD so the caller can check they form 0..2*iters-1.
        pub(super) fn run_workload(shared: *mut Shared, iters: usize) -> (u128, u64) {
            let rmw_ptr = unsafe { std::ptr::addr_of_mut!((*shared).rmw_counter).cast::<u8>() };
            let mut sum = 0u128;
            let mut max = 0u64;
            for _ in 0..iters {
                let old = unsafe { rmw(rmw_ptr, 3, 0, 1) };
                sum += u128::from(old);
                max = max.max(old);
            }

            let cas_ptr = unsafe { std::ptr::addr_of_mut!((*shared).cas_counter).cast::<u8>() };
            for _ in 0..iters {
                loop {
                    let old = unsafe { ldapr(cas_ptr.cast_const(), 3) };
                    let prev = unsafe { cas(cas_ptr, 3, old, old.wrapping_add(1)) };
                    if prev == old {
                        break;
                    }
                    std::thread::yield_now();
                }
            }

            let casp_ptr = unsafe { std::ptr::addr_of_mut!((*shared).casp_lo).cast::<u8>() };
            for k in 0..iters {
                loop {
                    let (lo, hi) = unsafe { casp(casp_ptr, true, u64::MAX, u64::MAX, 0, 0) };
                    let (nlo, nhi) = if k % 2 == 0 {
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
                    let (olo, ohi) = unsafe { casp(casp_ptr, true, lo, hi, nlo, nhi) };
                    if olo == lo && ohi == hi {
                        break;
                    }
                    std::thread::yield_now();
                }
            }
            (sum, max)
        }
    }

    /// Child half of [`lse_atomics_shared_across_processes`]: attaches to the
    /// named shared region and runs the workload on it.
    #[cfg(windows)]
    #[test]
    #[ignore = "spawned as a child process by lse_atomics_shared_across_processes"]
    fn shared_memory_child_worker() {
        let name = std::env::var("MACSANDBOX_LSE_SHM_NAME").expect("child: shared memory name");
        let iters: usize = std::env::var("MACSANDBOX_LSE_SHM_ITERS")
            .expect("child: iteration count")
            .parse()
            .expect("child: iteration count is a number");
        let mapping = shm::Mapping::open(&name);
        let (sum, max) = shm::run_workload(mapping.ptr(), iters);
        // The result fields are only read by the parent after this process
        // exits, so a plain write is sufficient.
        unsafe {
            (*mapping.ptr()).child_rmw_sum = sum as u64;
            (*mapping.ptr()).child_rmw_max = max;
        }
    }

    /// Two host processes operating on one shared memory region with LSE
    /// atomics: `LDADD`, `CAS` and 16-byte `CASP` must not lose a single
    /// update across process boundaries (a process-local lock would).
    #[cfg(windows)]
    #[test]
    fn lse_atomics_shared_across_processes() {
        let _serial = stress_serial();
        let iters = (200_000usize.saturating_mul(stress_scale())) & !1;
        let name = format!(
            "Local\\macsandbox-lse-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let total_tokens = 4 * iters as u64;
        let mapping = shm::Mapping::create(&name, total_tokens);
        let exe = std::env::current_exe().expect("current test executable");
        let mut child = std::process::Command::new(exe)
            .args([
                "--exact",
                "lse_atomics::tests::shared_memory_child_worker",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("MACSANDBOX_LSE_SHM_NAME", &name)
            .env("MACSANDBOX_LSE_SHM_ITERS", iters.to_string())
            .spawn()
            .expect("spawn child test process");
        let (parent_sum, parent_max) = shm::run_workload(mapping.ptr(), iters);
        let status = child.wait().expect("wait for child test process");
        assert!(status.success(), "child test process failed: {status:?}");

        let s = mapping.ptr();
        let (rmw, cas, lo, hi, child_sum, child_max) = unsafe {
            (
                (*s).rmw_counter,
                (*s).cas_counter,
                (*s).casp_lo,
                (*s).casp_hi,
                (*s).child_rmw_sum,
                (*s).child_rmw_max,
            )
        };
        let total = (2 * iters) as u64;
        assert_eq!(rmw, total, "LDADD lost updates across processes");
        assert_eq!(cas, total, "CAS lost updates across processes");
        assert_eq!(
            lo + hi,
            total_tokens,
            "CASP pair broke across processes (lo={lo} hi={hi})"
        );
        assert_eq!(
            parent_max.max(child_max),
            total - 1,
            "LDADD old values must cover 0..total-1 exactly once"
        );
        assert_eq!(
            parent_sum + u128::from(child_sum),
            u128::from(total - 1) * u128::from(total) / 2,
            "LDADD old values across both processes must be 0..total-1 exactly once"
        );
    }
}
