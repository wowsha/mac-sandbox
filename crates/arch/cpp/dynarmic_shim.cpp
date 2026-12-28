// C ABI shim over the Eden Dynarmic A64 JIT (0BSD).
//
// Guest virtual addresses are host addresses: the sandbox maps guest memory
// one-to-one into its own address space. Every memory callback first asks the
// Rust-installed validator whether the access is allowed by the sandbox-owned
// guest page table; with no validator installed every access faults.

#include "dynarmic_shim.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <memory>
#include <new>
#include <optional>

#if defined(_MSC_VER)
#include <intrin.h>
#endif

#include <xbyak/xbyak.h>

#include "dynarmic/interface/A64/a64.h"
#include "dynarmic/interface/exclusive_monitor.h"
#include "dynarmic/interface/halt_reason.h"

namespace {

using Dynarmic::A64::Jit;
using Dynarmic::A64::UserCallbacks;
using Dynarmic::A64::VAddr;
using Dynarmic::A64::Vector;
using Dynarmic::HaltReason;

inline void *host_ptr(VAddr vaddr) {
    return reinterpret_cast<void *>(static_cast<std::uintptr_t>(vaddr));
}

inline const void *host_cptr(VAddr vaddr) {
    return reinterpret_cast<const void *>(static_cast<std::uintptr_t>(vaddr));
}

// Apple arm64e user data pointers use TBI: bits 63:56 are a tag that hardware
// ignores for data memory accesses (for example ObjC's FAST_IS_RW_POINTER
// marker on class pointers). Instruction fetches are not tagged.
inline VAddr data_address(VAddr vaddr) {
    return vaddr & 0x00ffffffffffffffULL;
}

// Exclusive stores (STXR/STLXR/STXP) are host atomics: the compare and the
// store must be one atomic instruction so they are atomic with respect to
// other exclusive stores and with the LSE atomics emulated in Rust
// (`lse_atomics.rs`), which apply the same host atomic instructions directly
// to guest memory. A plain load/compare/store here would race with both.

bool ExclusiveStore8(void *p, std::uint8_t expected, std::uint8_t value) {
#if defined(_MSC_VER)
    char old = _InterlockedCompareExchange8(static_cast<volatile char *>(p),
                                            static_cast<char>(value),
                                            static_cast<char>(expected));
    return static_cast<std::uint8_t>(old) == expected;
#else
    return __atomic_compare_exchange_n(static_cast<std::uint8_t *>(p), &expected, value,
                                       false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
#endif
}

bool ExclusiveStore16(void *p, std::uint16_t expected, std::uint16_t value) {
#if defined(_MSC_VER)
    short old = _InterlockedCompareExchange16(static_cast<volatile short *>(p),
                                              static_cast<short>(value),
                                              static_cast<short>(expected));
    return static_cast<std::uint16_t>(old) == expected;
#else
    return __atomic_compare_exchange_n(static_cast<std::uint16_t *>(p), &expected, value,
                                       false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
#endif
}

bool ExclusiveStore32(void *p, std::uint32_t expected, std::uint32_t value) {
#if defined(_MSC_VER)
    long old = _InterlockedCompareExchange(static_cast<volatile long *>(p),
                                           static_cast<long>(value),
                                           static_cast<long>(expected));
    return static_cast<std::uint32_t>(old) == expected;
#else
    return __atomic_compare_exchange_n(static_cast<std::uint32_t *>(p), &expected, value,
                                       false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
#endif
}

bool ExclusiveStore64(void *p, std::uint64_t expected, std::uint64_t value) {
#if defined(_MSC_VER)
    __int64 old = _InterlockedCompareExchange64(static_cast<volatile __int64 *>(p),
                                                static_cast<__int64>(value),
                                                static_cast<__int64>(expected));
    return static_cast<std::uint64_t>(old) == expected;
#else
    return __atomic_compare_exchange_n(static_cast<std::uint64_t *>(p), &expected, value,
                                       false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
#endif
}

bool ExclusiveStore128(void *p, std::uint64_t expected_lo, std::uint64_t expected_hi,
                       std::uint64_t value_lo, std::uint64_t value_hi) {
#if defined(_MSC_VER)
    __int64 comparand[2] = {static_cast<__int64>(expected_lo),
                            static_cast<__int64>(expected_hi)};
    return _InterlockedCompareExchange128(static_cast<volatile __int64 *>(p),
                                          static_cast<__int64>(value_hi),
                                          static_cast<__int64>(value_lo),
                                          comparand) != 0;
#else
    unsigned __int128 expected =
        (static_cast<unsigned __int128>(expected_hi) << 64) | expected_lo;
    unsigned __int128 desired = (static_cast<unsigned __int128>(value_hi) << 64) | value_lo;
    return __atomic_compare_exchange_n(static_cast<unsigned __int128 *>(p), &expected, desired,
                                       false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
#endif
}

class ShimCallbacks final : public UserCallbacks {
public:
    // Apple Silicon's architected counter: 24 MHz, one tick = 125/3 ns.
    // `GetCNTPCT()` models CNTPCT_EL0/CNTVCT_EL0 as a host monotonic clock
    // advancing in these ticks. `clock_epoch` is the instant at which the
    // counter read `clock_base_ticks`; the runtime re-bases both when it
    // attaches an executor to a kernel so the counter is cleanly related to
    // mach_absolute_time (mach_absolute_time = CNTVCT + TIME_BASE_OFFSET).
    using HostClock = std::chrono::steady_clock;
    static constexpr std::uint64_t kTimebaseFrequencyHz = 24000000ULL;
    static constexpr std::uint64_t kTimebaseNumer = 125ULL;
    static constexpr std::uint64_t kTimebaseDenom = 3ULL;

    HostClock::time_point clock_epoch = HostClock::now();
    std::uint64_t clock_base_ticks = 0;

    void SetClockBase(std::uint64_t ticks) {
        clock_base_ticks = ticks;
        clock_epoch = HostClock::now();
    }

    std::uint64_t CounterTicks() const {
        const auto elapsed = HostClock::now() - clock_epoch;
        const auto ns_dur =
            std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed);
        std::uint64_t ns = ns_dur.count() > 0
                               ? static_cast<std::uint64_t>(ns_dur.count())
                               : 0ULL;
        // ticks = ns * 3 / 125 without overflowing for large host uptimes:
        // (ns / 125) * 3 + ((ns % 125) * 3) / 125.
        const std::uint64_t ticks = (ns / kTimebaseNumer) * kTimebaseDenom +
                                    ((ns % kTimebaseNumer) * kTimebaseDenom) /
                                        kTimebaseNumer;
        return clock_base_ticks + ticks;
    }

    Jit *jit = nullptr;
    bool svc_pending = false;
    std::uint32_t last_svc = 0;
    bool exc_pending = false;
    std::int32_t last_exc_kind = 0;
    std::uint64_t last_exc_pc = 0;
    bool fallback_pending = false;
    std::uint64_t last_fallback_pc = 0;
    bool fault_pending = false;
    std::uint64_t last_fault_addr = 0;
    std::uint64_t last_fault_pc = 0;
    // Instruction fetch address denied during the most recent translation.
    // A denied fetch that only aborts Dynarmic's interpret-block merge probe
    // is not a fault; one that reaches the executed block is reported as
    // Exception::NoExecuteFault with this address.
    std::uint64_t last_fetch_fault_addr = 0;

    // Guest memory permission gate. Default deny until the sandbox installs
    // a validator backed by its page table. A successful check may acquire a
    // shared read lease in the memory backend; when `release_validator` is
    // installed it is called after the actual host memory access, keeping
    // concurrent munmap/mprotect from racing the access.
    void *validator_context = nullptr;
    DynMemoryValidator validator = nullptr;
    DynMemoryValidatorRelease release_validator = nullptr;
    // Set asynchronously by dyn_shim_request_halt().
    std::atomic<bool> halt_requested{false};

    bool CheckMemory(VAddr vaddr, std::uint64_t size, std::uint8_t access) {
        if (validator == nullptr) return false;
        if (vaddr > ~static_cast<std::uint64_t>(0) - size) return false;
        return validator(validator_context, static_cast<std::uint64_t>(vaddr), size, access) != 0;
    }

    void ReleaseMemory() {
        if (validator != nullptr && release_validator != nullptr) {
            release_validator(validator_context);
        }
    }

    struct MemoryAccessGuard {
        ShimCallbacks *self;
        bool allowed;
        MemoryAccessGuard(ShimCallbacks *s, VAddr vaddr, std::uint64_t size,
                          std::uint8_t access)
            : self(s), allowed(s->CheckMemory(vaddr, size, access)) {}
        ~MemoryAccessGuard() {
            if (allowed) self->ReleaseMemory();
        }
        explicit operator bool() const { return allowed; }
        MemoryAccessGuard(const MemoryAccessGuard &) = delete;
        MemoryAccessGuard &operator=(const MemoryAccessGuard &) = delete;
    };

    void RecordFault(VAddr vaddr) {
        fault_pending = true;
        last_fault_addr = vaddr;
        last_fault_pc = jit ? jit->GetPC() : 0;
        if (jit) {
            jit->HaltExecution(HaltReason::UserDefined2);
        }
    }

    // --- memory -----------------------------------------------------------

    std::optional<std::uint32_t> MemoryReadCode(VAddr vaddr) override {
        MemoryAccessGuard guard(this, vaddr, 4, DYN_MEM_ACCESS_EXEC);
        if (!guard) {
            // Do not report a fault here: Dynarmic's
            // A64MergeInterpretBlocksPass probes the instruction after an
            // Interpret terminal, including bytes past the end of a mapped
            // region when that terminal is followed by zero-filled padding.
            // A probe failure must only stop the merge lookahead. If the
            // instruction being fetched is actually executed, the translator
            // emits an Exception::NoExecuteFault which ExceptionRaised turns
            // into a guest memory fault.
            last_fetch_fault_addr = vaddr;
            return std::nullopt;
        }
        last_fetch_fault_addr = 0;
        std::uint32_t value = 0;
        std::memcpy(&value, host_cptr(vaddr), sizeof(value));
        return value;
    }

    std::uint8_t MemoryRead8(VAddr vaddr_in) override {
        const VAddr addr = data_address(vaddr_in);
        MemoryAccessGuard guard(this, addr, 1, DYN_MEM_ACCESS_READ);
        if (!guard) {
            RecordFault(addr);
            return 0;
        }
        std::uint8_t value = 0;
        std::memcpy(&value, host_cptr(addr), 1);
        return value;
    }

    std::uint16_t MemoryRead16(VAddr vaddr_in) override {
        const VAddr addr = data_address(vaddr_in);
        MemoryAccessGuard guard(this, addr, 2, DYN_MEM_ACCESS_READ);
        if (!guard) {
            RecordFault(addr);
            return 0;
        }
        std::uint16_t value = 0;
        std::memcpy(&value, host_cptr(addr), 2);
        return value;
    }

    std::uint32_t MemoryRead32(VAddr vaddr_in) override {
        const VAddr addr = data_address(vaddr_in);
        MemoryAccessGuard guard(this, addr, 4, DYN_MEM_ACCESS_READ);
        if (!guard) {
            RecordFault(addr);
            return 0;
        }
        std::uint32_t value = 0;
        std::memcpy(&value, host_cptr(addr), 4);
        return value;
    }

    std::uint64_t MemoryRead64(VAddr vaddr_in) override {
        const VAddr addr = data_address(vaddr_in);
        MemoryAccessGuard guard(this, addr, 8, DYN_MEM_ACCESS_READ);
        if (!guard) {
            RecordFault(addr);
            return 0;
        }
        std::uint64_t value = 0;
        std::memcpy(&value, host_cptr(addr), 8);
        return value;
    }

    Vector MemoryRead128(VAddr vaddr_in) override {
        const VAddr addr = data_address(vaddr_in);
        MemoryAccessGuard guard(this, addr, 16, DYN_MEM_ACCESS_READ);
        Vector value{};
        if (!guard) {
            RecordFault(addr);
            return value;
        }
        std::memcpy(value.data(), host_cptr(addr), 16);
        return value;
    }

    void MemoryWrite8(VAddr vaddr_in, std::uint8_t value) override {
        const VAddr addr = data_address(vaddr_in);
        MemoryAccessGuard guard(this, addr, 1, DYN_MEM_ACCESS_WRITE);
        if (!guard) {
            RecordFault(addr);
            return;
        }
        std::memcpy(host_ptr(addr), &value, 1);
    }

    void MemoryWrite16(VAddr vaddr_in, std::uint16_t value) override {
        const VAddr addr = data_address(vaddr_in);
        MemoryAccessGuard guard(this, addr, 2, DYN_MEM_ACCESS_WRITE);
        if (!guard) {
            RecordFault(addr);
            return;
        }
        std::memcpy(host_ptr(addr), &value, 2);
    }

    void MemoryWrite32(VAddr vaddr_in, std::uint32_t value) override {
        const VAddr addr = data_address(vaddr_in);
        MemoryAccessGuard guard(this, addr, 4, DYN_MEM_ACCESS_WRITE);
        if (!guard) {
            RecordFault(addr);
            return;
        }
        std::memcpy(host_ptr(addr), &value, 4);
    }

    void MemoryWrite64(VAddr vaddr_in, std::uint64_t value) override {
        const VAddr addr = data_address(vaddr_in);
        MemoryAccessGuard guard(this, addr, 8, DYN_MEM_ACCESS_WRITE);
        if (!guard) {
            RecordFault(addr);
            return;
        }
        std::memcpy(host_ptr(addr), &value, 8);
    }

    void MemoryWrite128(VAddr vaddr_in, Vector value) override {
        const VAddr addr = data_address(vaddr_in);
        MemoryAccessGuard guard(this, addr, 16, DYN_MEM_ACCESS_WRITE);
        if (!guard) {
            RecordFault(addr);
            return;
        }
        std::memcpy(host_ptr(addr), value.data(), 16);
    }

    // Exclusive stores: host atomic compare-exchange. They return true when
    // the store completed and false when the reservation was lost (the word
    // no longer held `expected`). Exclusive stores need read+write permission
    // (compare-exchange reads and writes); unaligned reservations fault like
    // the alignment fault real exclusive instructions raise.

    bool MemoryWriteExclusive8(VAddr vaddr_in, std::uint8_t value,
                               std::uint8_t expected) override {
        const VAddr addr = data_address(vaddr_in);
        MemoryAccessGuard guard(this, addr, 1,
                                DYN_MEM_ACCESS_READ | DYN_MEM_ACCESS_WRITE);
        if (!guard) {
            RecordFault(addr);
            return false;
        }
        return ExclusiveStore8(host_ptr(addr), expected, value);
    }

    bool MemoryWriteExclusive16(VAddr vaddr_in, std::uint16_t value,
                                std::uint16_t expected) override {
        const VAddr addr = data_address(vaddr_in);
        if ((addr & 1) != 0) {
            RecordFault(addr);
            return false;
        }
        MemoryAccessGuard guard(this, addr, 2,
                                DYN_MEM_ACCESS_READ | DYN_MEM_ACCESS_WRITE);
        if (!guard) {
            RecordFault(addr);
            return false;
        }
        return ExclusiveStore16(host_ptr(addr), expected, value);
    }

    bool MemoryWriteExclusive32(VAddr vaddr_in, std::uint32_t value,
                                std::uint32_t expected) override {
        const VAddr addr = data_address(vaddr_in);
        if ((addr & 3) != 0) {
            RecordFault(addr);
            return false;
        }
        MemoryAccessGuard guard(this, addr, 4,
                                DYN_MEM_ACCESS_READ | DYN_MEM_ACCESS_WRITE);
        if (!guard) {
            RecordFault(addr);
            return false;
        }
        return ExclusiveStore32(host_ptr(addr), expected, value);
    }

    bool MemoryWriteExclusive64(VAddr vaddr_in, std::uint64_t value,
                                std::uint64_t expected) override {
        const VAddr addr = data_address(vaddr_in);
        if ((addr & 7) != 0) {
            RecordFault(addr);
            return false;
        }
        MemoryAccessGuard guard(this, addr, 8,
                                DYN_MEM_ACCESS_READ | DYN_MEM_ACCESS_WRITE);
        if (!guard) {
            RecordFault(addr);
            return false;
        }
        return ExclusiveStore64(host_ptr(addr), expected, value);
    }

    bool MemoryWriteExclusive128(VAddr vaddr_in, Vector value,
                                 Vector expected) override {
        const VAddr addr = data_address(vaddr_in);
        if ((addr & 15) != 0) {
            RecordFault(addr);
            return false;
        }
        MemoryAccessGuard guard(this, addr, 16,
                                DYN_MEM_ACCESS_READ | DYN_MEM_ACCESS_WRITE);
        if (!guard) {
            RecordFault(addr);
            return false;
        }
        return ExclusiveStore128(host_ptr(addr), expected[0], expected[1], value[0], value[1]);
    }

    // --- execution events -------------------------------------------------

    void InterpreterFallback(VAddr pc, size_t /*num_instructions*/) override {
        last_fetch_fault_addr = 0;
        fallback_pending = true;
        last_fallback_pc = pc;
        if (jit) {
            jit->HaltExecution(HaltReason::UserDefined1);
        }
    }

    void CallSVC(std::uint32_t swi) override {
        last_svc = swi;
        svc_pending = true;
        if (jit) {
            jit->HaltExecution(HaltReason::UserDefined1);
        }
    }

    void ExceptionRaised(VAddr pc, Dynarmic::A64::Exception exception) override {
        if (exception == Dynarmic::A64::Exception::NoExecuteFault) {
            // The translator could not fetch the instruction it wanted to
            // execute; report the denied fetch address recorded by
            // MemoryReadCode (or the exception PC for a cached block).
            RecordFault(last_fetch_fault_addr != 0 ? last_fetch_fault_addr : pc);
            last_fetch_fault_addr = 0;
            return;
        }
        last_exc_pc = pc;
        last_exc_kind = static_cast<std::int32_t>(exception);
        exc_pending = true;
        if (jit) {
            jit->HaltExecution(HaltReason::UserDefined1);
        }
    }

    // --- timing (cycle counting is disabled in the config) ----------------

    void AddTicks(std::uint64_t /*ticks*/) override {}

    std::uint64_t GetTicksRemaining() override { return 1000000; }

    std::uint64_t GetCNTPCT() override { return CounterTicks(); }
};

}  // namespace

struct DynMonitor {
    std::unique_ptr<Dynarmic::ExclusiveMonitor> monitor;
};

struct DynShim {
    // Pointed to by the JIT for MSR/MRS TPIDR_EL0 and TPIDRRO_EL0; must stay
    // alive for as long as `jit` does.
    std::uint64_t tpidr_el0 = 0;
    std::uint64_t tpidrro_el0 = 0;

    std::unique_ptr<Dynarmic::ExclusiveMonitor> owned_monitor;
    Dynarmic::ExclusiveMonitor *monitor = nullptr;
    std::size_t processor_id = 0;
    ShimCallbacks callbacks;
    std::unique_ptr<Jit> jit;

    DynShim(Dynarmic::ExclusiveMonitor *shared_monitor, std::size_t pid,
            std::size_t code_cache_size)
        : processor_id(pid) {
        if (shared_monitor != nullptr) {
            monitor = shared_monitor;
        } else {
            owned_monitor = std::make_unique<Dynarmic::ExclusiveMonitor>(1);
            monitor = owned_monitor.get();
            processor_id = 0;
        }

        Dynarmic::A64::UserConfig conf{};
        conf.callbacks = &callbacks;
        conf.processor_id = processor_id;
        conf.global_monitor = monitor;
        conf.enable_cycle_counting = false;
        conf.define_unpredictable_behaviour = false;
        conf.hook_data_cache_operations = false;
        conf.hook_isb = false;
        conf.hook_hint_instructions = false;
        conf.cntfrq_el0 = static_cast<std::uint32_t>(ShimCallbacks::kTimebaseFrequencyHz);
        conf.wall_clock_cntpct = true;
        conf.tpidr_el0 = &tpidr_el0;
        conf.tpidrro_el0 = &tpidrro_el0;
        conf.code_cache_size = code_cache_size;

        jit = std::make_unique<Jit>(conf);
        callbacks.jit = jit.get();
    }
};

extern "C" {

DynMonitor *dyn_monitor_create(size_t processor_count) {
    try {
        if (processor_count == 0) return nullptr;
        auto *monitor = new DynMonitor();
        monitor->monitor = std::make_unique<Dynarmic::ExclusiveMonitor>(processor_count);
        return monitor;
    } catch (const std::exception &e) {
        std::fprintf(stderr, "dynarmic_shim: monitor create failed: %s\n", e.what());
        return nullptr;
    } catch (...) {
        std::fprintf(stderr, "dynarmic_shim: monitor create failed: unknown exception\n");
        return nullptr;
    }
}

void dyn_monitor_destroy(DynMonitor *monitor) {
    delete monitor;
}

DynShim *dyn_shim_create(void) {
    try {
        return new DynShim(nullptr, 0, 128 * 1024 * 1024);
    } catch (const Xbyak::Error &e) {
        std::fprintf(stderr, "dynarmic_shim: xbyak error %d: %s\n", static_cast<int>(e), e.what());
        return nullptr;
    } catch (const std::exception &e) {
        std::fprintf(stderr, "dynarmic_shim: create failed: %s\n", e.what());
        return nullptr;
    } catch (...) {
        std::fprintf(stderr, "dynarmic_shim: create failed: unknown exception\n");
        return nullptr;
    }
}

DynShim *dyn_shim_create_with_monitor(DynMonitor *monitor, size_t processor_id,
                                      size_t code_cache_size) {
    if (monitor == nullptr || !monitor->monitor) return nullptr;
    if (processor_id >= monitor->monitor->GetProcessorCount()) return nullptr;
    try {
        return new DynShim(monitor->monitor.get(), processor_id, code_cache_size);
    } catch (const Xbyak::Error &e) {
        std::fprintf(stderr, "dynarmic_shim: xbyak error %d: %s\n", static_cast<int>(e), e.what());
        return nullptr;
    } catch (const std::exception &e) {
        std::fprintf(stderr, "dynarmic_shim: create failed: %s\n", e.what());
        return nullptr;
    } catch (...) {
        std::fprintf(stderr, "dynarmic_shim: create failed: unknown exception\n");
        return nullptr;
    }
}

void dyn_shim_destroy(DynShim *shim) {
    delete shim;
}

void dyn_shim_clear_exclusive_state(DynShim *shim) {
    if (!shim || !shim->jit) return;
    shim->jit->ClearExclusiveState();
    if (shim->monitor != nullptr) {
        shim->monitor->ClearProcessor(shim->processor_id);
    }
}

void dyn_shim_request_halt(DynShim *shim) {
    if (!shim) return;
    shim->callbacks.halt_requested.store(true, std::memory_order_release);
    if (shim->jit) {
        shim->jit->HaltExecution(HaltReason::UserDefined1);
    }
}

void dyn_shim_clear_halt_request(DynShim *shim) {
    if (!shim) return;
    shim->callbacks.halt_requested.store(false, std::memory_order_release);
    if (shim->jit) {
        shim->jit->ClearHalt(HaltReason::UserDefined1);
        shim->jit->ClearHalt(HaltReason::UserDefined2);
    }
}

void dyn_shim_set_clock_base(DynShim *shim, std::uint64_t ticks) {
    if (shim) {
        shim->callbacks.SetClockBase(ticks);
    }
}

void dyn_shim_set_memory_validator(DynShim *shim, void *context,
                                   DynMemoryValidator validator) {
    if (!shim) return;
    shim->callbacks.validator_context = validator ? context : nullptr;
    shim->callbacks.validator = validator;
    shim->callbacks.release_validator = nullptr;
}

void dyn_shim_set_memory_validator_ex(DynShim *shim, void *context,
                                      DynMemoryValidator validator,
                                      DynMemoryValidatorRelease release) {
    if (!shim) return;
    shim->callbacks.validator_context = validator ? context : nullptr;
    shim->callbacks.validator = validator;
    shim->callbacks.release_validator = validator ? release : nullptr;
}

void dyn_shim_get_gprs(const DynShim *shim, std::uint64_t out[31]) {
    if (!shim || !out) return;
    const auto regs = shim->jit->GetRegisters();
    std::memcpy(out, regs.data(), 31 * sizeof(std::uint64_t));
}

void dyn_shim_set_gprs(DynShim *shim, const std::uint64_t in[31]) {
    if (!shim || !in) return;
    std::array<std::uint64_t, 31> regs{};
    std::memcpy(regs.data(), in, 31 * sizeof(std::uint64_t));
    shim->jit->SetRegisters(regs);
}

std::uint64_t dyn_shim_get_sp(const DynShim *shim) {
    return (shim && shim->jit) ? shim->jit->GetSP() : 0;
}

void dyn_shim_set_sp(DynShim *shim, std::uint64_t value) {
    if (shim && shim->jit) shim->jit->SetSP(value);
}

std::uint64_t dyn_shim_get_pc(const DynShim *shim) {
    return (shim && shim->jit) ? shim->jit->GetPC() : 0;
}

void dyn_shim_set_pc(DynShim *shim, std::uint64_t value) {
    if (shim && shim->jit) shim->jit->SetPC(value);
}

std::uint32_t dyn_shim_get_pstate(const DynShim *shim) {
    return (shim && shim->jit) ? shim->jit->GetPstate() : 0;
}

void dyn_shim_set_pstate(DynShim *shim, std::uint32_t value) {
    if (shim && shim->jit) shim->jit->SetPstate(value);
}

void dyn_shim_get_vectors(const DynShim *shim, std::uint64_t out[64]) {
    if (!shim || !out) return;
    const auto vectors = shim->jit->GetVectors();
    for (std::size_t i = 0; i < vectors.size(); ++i) {
        out[i * 2] = vectors[i][0];
        out[i * 2 + 1] = vectors[i][1];
    }
}

void dyn_shim_set_vectors(DynShim *shim, const std::uint64_t in[64]) {
    if (!shim || !in) return;
    std::array<Vector, 32> vectors{};
    for (std::size_t i = 0; i < vectors.size(); ++i) {
        vectors[i][0] = in[i * 2];
        vectors[i][1] = in[i * 2 + 1];
    }
    shim->jit->SetVectors(vectors);
}

std::uint32_t dyn_shim_get_fpcr(const DynShim *shim) {
    return (shim && shim->jit) ? shim->jit->GetFpcr() : 0;
}

void dyn_shim_set_fpcr(DynShim *shim, std::uint32_t value) {
    if (shim && shim->jit) shim->jit->SetFpcr(value);
}

std::uint32_t dyn_shim_get_fpsr(const DynShim *shim) {
    return (shim && shim->jit) ? shim->jit->GetFpsr() : 0;
}

void dyn_shim_set_fpsr(DynShim *shim, std::uint32_t value) {
    if (shim && shim->jit) shim->jit->SetFpsr(value);
}

std::uint64_t dyn_shim_get_tpidr_el0(const DynShim *shim) {
    return shim ? shim->tpidr_el0 : 0;
}

void dyn_shim_set_tpidr_el0(DynShim *shim, std::uint64_t value) {
    if (shim) shim->tpidr_el0 = value;
}

std::uint64_t dyn_shim_get_tpidrro_el0(const DynShim *shim) {
    return shim ? shim->tpidrro_el0 : 0;
}

void dyn_shim_set_tpidrro_el0(DynShim *shim, std::uint64_t value) {
    if (shim) shim->tpidrro_el0 = value;
}

std::uint32_t dyn_shim_run(DynShim *shim) {
    if (!shim || !shim->jit) return DYN_HALT_OTHER;

    for (;;) {
        if (shim->callbacks.halt_requested.load(std::memory_order_acquire)) {
            return DYN_HALT_STOP;
        }
        shim->callbacks.svc_pending = false;
        shim->callbacks.exc_pending = false;
        shim->callbacks.fallback_pending = false;
        shim->callbacks.fault_pending = false;
        shim->callbacks.last_fetch_fault_addr = 0;

        const auto reason = shim->jit->Run();
        shim->jit->ClearHalt(HaltReason::UserDefined1);
        shim->jit->ClearHalt(HaltReason::UserDefined2);

        if (shim->callbacks.halt_requested.load(std::memory_order_acquire)) {
            return DYN_HALT_STOP;
        }
        if (shim->callbacks.fault_pending) return DYN_HALT_MEMORY_FAULT;
        if (shim->callbacks.svc_pending) return DYN_HALT_SVC;
        if (shim->callbacks.exc_pending) return DYN_HALT_EXCEPTION;
        if (shim->callbacks.fallback_pending) return DYN_HALT_FALLBACK;

        if (static_cast<std::uint32_t>(reason) == 0) {
            return DYN_HALT_OTHER;
        }
        // Some other halt (e.g. a cache invalidation notice): keep running.
    }
}

std::uint32_t dyn_shim_last_svc(const DynShim *shim) {
    return shim ? shim->callbacks.last_svc : 0;
}

std::int32_t dyn_shim_last_exception_kind(const DynShim *shim) {
    return shim ? shim->callbacks.last_exc_kind : 0;
}

std::uint64_t dyn_shim_last_exception_pc(const DynShim *shim) {
    return shim ? shim->callbacks.last_exc_pc : 0;
}

std::uint64_t dyn_shim_last_fallback_pc(const DynShim *shim) {
    return shim ? shim->callbacks.last_fallback_pc : 0;
}

std::uint64_t dyn_shim_last_fault_addr(const DynShim *shim) {
    return shim ? shim->callbacks.last_fault_addr : 0;
}

std::uint64_t dyn_shim_last_fault_pc(const DynShim *shim) {
    return shim ? shim->callbacks.last_fault_pc : 0;
}

void dyn_shim_clear_cache(DynShim *shim) {
    if (shim && shim->jit) shim->jit->ClearCache();
}

void dyn_shim_invalidate_cache_range(DynShim *shim, std::uint64_t start,
                                      std::uint64_t length) {
    if (shim && shim->jit) shim->jit->InvalidateCacheRange(start, static_cast<std::size_t>(length));
}

// Test hook: runs the exclusive-store callback paths (the same code STXR/STXP
// reaches) against identity-mapped guest memory at `vaddr`. Returns 1 if the
// store completed, 0 if the reservation was lost or the validator denied the
// access, -1 for an invalid size.
int dyn_shim_test_exclusive_store(void *context, DynMemoryValidator validator,
                                  std::uint64_t vaddr, std::uint32_t size,
                                  std::uint64_t value_lo, std::uint64_t value_hi,
                                  std::uint64_t expected_lo, std::uint64_t expected_hi) {
    ShimCallbacks callbacks;
    callbacks.validator_context = validator ? context : nullptr;
    callbacks.validator = validator;
    switch (size) {
    case 1:
        return callbacks.MemoryWriteExclusive8(vaddr, static_cast<std::uint8_t>(value_lo),
                                               static_cast<std::uint8_t>(expected_lo)) ? 1 : 0;
    case 2:
        return callbacks.MemoryWriteExclusive16(vaddr, static_cast<std::uint16_t>(value_lo),
                                                static_cast<std::uint16_t>(expected_lo)) ? 1 : 0;
    case 4:
        return callbacks.MemoryWriteExclusive32(vaddr, static_cast<std::uint32_t>(value_lo),
                                                static_cast<std::uint32_t>(expected_lo)) ? 1 : 0;
    case 8:
        return callbacks.MemoryWriteExclusive64(vaddr, value_lo, expected_lo) ? 1 : 0;
    case 16: {
        Vector value{value_lo, value_hi};
        Vector expected{expected_lo, expected_hi};
        return callbacks.MemoryWriteExclusive128(vaddr, value, expected) ? 1 : 0;
    }
    default:
        return -1;
    }
}

}  // extern "C"
