#ifndef MACSANDBOX_DYNARMIC_SHIM_H
#define MACSANDBOX_DYNARMIC_SHIM_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct DynShim DynShim;

/* Result flags returned by dyn_shim_run. */
#define DYN_HALT_SVC 1u
#define DYN_HALT_EXCEPTION 2u
#define DYN_HALT_FALLBACK 4u
#define DYN_HALT_OTHER 8u
#define DYN_HALT_MEMORY_FAULT 16u

DynShim *dyn_shim_create(void);
void dyn_shim_destroy(DynShim *shim);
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
