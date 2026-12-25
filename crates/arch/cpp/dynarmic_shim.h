#ifndef MACSANDBOX_DYNARMIC_SHIM_H
#define MACSANDBOX_DYNARMIC_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct DynShim DynShim;
typedef struct DynMonitor DynMonitor;

/* Result flags returned by dyn_shim_run. */
#define DYN_HALT_SVC 1u
#define DYN_HALT_EXCEPTION 2u
#define DYN_HALT_FALLBACK 4u
#define DYN_HALT_OTHER 8u
#define DYN_HALT_MEMORY_FAULT 16u
#define DYN_HALT_STOP 32u

/* Shared exclusive monitor for multiple JIT instances (one processor id per
   concurrently running guest thread). */
DynMonitor *dyn_monitor_create(size_t processor_count);
void dyn_monitor_destroy(DynMonitor *monitor);

DynShim *dyn_shim_create(void);
/* Creates a JIT attached to a shared monitor with a fixed processor id.
   `monitor` must outlive the shim; `code_cache_size` is in bytes. */
DynShim *dyn_shim_create_with_monitor(DynMonitor *monitor, size_t processor_id,
                                      size_t code_cache_size);
void dyn_shim_destroy(DynShim *shim);
/* Clears this processor's exclusive reservation in the shared monitor and
   the JIT's local exclusive flag. Call only when the shim is not executing. */
void dyn_shim_clear_exclusive_state(DynShim *shim);
/* Asynchronously requests that dyn_shim_run return DYN_HALT_STOP. Safe to
   call from any thread while the shim is running or idle. */
void dyn_shim_request_halt(DynShim *shim);
/* Clears a pending halt request and any latched halt reason so the shim can
   run again (used after execve resets the process image). */
void dyn_shim_clear_halt_request(DynShim *shim);
/* Sets the value returned by CNTPCT_EL0 at this instant; it advances at 24 MHz. */
void dyn_shim_set_clock_base(DynShim *shim, uint64_t ticks);

/* Guest memory access kinds passed to the validator (bitmask). */
#define DYN_MEM_ACCESS_READ 1u
#define DYN_MEM_ACCESS_WRITE 2u
#define DYN_MEM_ACCESS_EXEC 4u

/* Returns non-zero if the guest access may proceed, zero to fault. The JIT
   denies all guest memory accesses until a validator is installed. */
typedef uint8_t (*DynMemoryValidator)(void *context, uint64_t vaddr,
                                      uint64_t size, uint8_t access);
void dyn_shim_set_memory_validator(DynShim *shim, void *context,
                                   DynMemoryValidator validator);
/* Like dyn_shim_set_memory_validator, but a successful validation must be
   balanced by `release(context)` after the guest memory access completes.
   The validator is not required to release on failure. */
typedef void (*DynMemoryValidatorRelease)(void *context);
void dyn_shim_set_memory_validator_ex(DynShim *shim, void *context,
                                      DynMemoryValidator validator,
                                      DynMemoryValidatorRelease release);

void dyn_shim_get_gprs(const DynShim *shim, uint64_t out[31]);
void dyn_shim_set_gprs(DynShim *shim, const uint64_t in[31]);
uint64_t dyn_shim_get_sp(const DynShim *shim);
void dyn_shim_set_sp(DynShim *shim, uint64_t value);
uint64_t dyn_shim_get_pc(const DynShim *shim);
void dyn_shim_set_pc(DynShim *shim, uint64_t value);
uint32_t dyn_shim_get_pstate(const DynShim *shim);
void dyn_shim_set_pstate(DynShim *shim, uint32_t value);

void dyn_shim_get_vectors(const DynShim *shim, uint64_t out[64]);
void dyn_shim_set_vectors(DynShim *shim, const uint64_t in[64]);
uint32_t dyn_shim_get_fpcr(const DynShim *shim);
void dyn_shim_set_fpcr(DynShim *shim, uint32_t value);
uint32_t dyn_shim_get_fpsr(const DynShim *shim);
void dyn_shim_set_fpsr(DynShim *shim, uint32_t value);

uint64_t dyn_shim_get_tpidr_el0(const DynShim *shim);
void dyn_shim_set_tpidr_el0(DynShim *shim, uint64_t value);
uint64_t dyn_shim_get_tpidrro_el0(const DynShim *shim);
void dyn_shim_set_tpidrro_el0(DynShim *shim, uint64_t value);

/* Runs guest code until an SVC, an exception, or a fallback request. */
uint32_t dyn_shim_run(DynShim *shim);

uint32_t dyn_shim_last_svc(const DynShim *shim);
int32_t dyn_shim_last_exception_kind(const DynShim *shim);
uint64_t dyn_shim_last_exception_pc(const DynShim *shim);
uint64_t dyn_shim_last_fallback_pc(const DynShim *shim);
uint64_t dyn_shim_last_fault_addr(const DynShim *shim);
uint64_t dyn_shim_last_fault_pc(const DynShim *shim);

void dyn_shim_clear_cache(DynShim *shim);
void dyn_shim_invalidate_cache_range(DynShim *shim, uint64_t start, uint64_t length);

/* Test hook: invoke the exclusive-store callbacks directly with the same
   memory validator contract as the JIT. Returns 1 when the store completed,
   0 when the reservation was lost or the validator faulted, -1 for a bad
   size. */
int dyn_shim_test_exclusive_store(void *context, DynMemoryValidator validator,
                                  uint64_t vaddr, uint32_t size,
                                  uint64_t value_lo, uint64_t value_hi,
                                  uint64_t expected_lo, uint64_t expected_hi);

#ifdef __cplusplus
}
#endif

#endif /* MACSANDBOX_DYNARMIC_SHIM_H */
