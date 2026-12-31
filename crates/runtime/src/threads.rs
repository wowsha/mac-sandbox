//! Multi-threaded guest execution runtime.
//!
//! Each guest thread gets its own Dynarmic [`Executor`] (register file and
//! per-thread code cache) with a unique processor id in a shared
//! [`SharedMonitor`], plus its own host thread so guest spinlocks and LSE
//! atomics make progress concurrently. Kernel state and guest address-space
//! bookkeeping remain shared and are accessed through [`RuntimeShared`]:
//!
//! * syscalls and kernel state changes are serialized by a host mutex, with
//!   the kernel's current-thread id set to the calling guest thread;
//! * the JIT memory validator uses the lock-free page-table snapshot in
//!   [`macsandbox_kernel::GuestMemory`] and its guarded read lease, so workers
//!   validate concurrently without taking the kernel mutex while mapping
//!   changes wait for in-flight accesses before unmapping host pages;
//! * every guest mapping/permission change bumps the kernel memory generation;
//!   the runtime then clears every registered executor's code cache (and each
//!   worker also checks the generation before every run);
//! * kernel thread lifecycle events (`ThreadEvent::Create`/`Exit`) spawn host
//!   workers, stop terminated siblings, and process exit halts all executors.

use std::collections::{BTreeMap, HashMap};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use macsandbox_arch::{
    Executor, ExecutorControl, GuestState, Halt, MemoryValidator, MemoryValidatorRelease,
    SharedMonitor,
};
use macsandbox_kernel::{
    ExitStatus, ExecRequest, Kernel, SignalOutcome, SyscallOutcome, ThreadEvent, ThreadOrigin,
    release_guest_memory_guarded, validate_guest_memory_guarded,
};

use crate::{RunError, RunOutcome, counter, pac};

/// Maximum guest threads tracked by the kernel and exclusive monitor. The
/// monitor's processor ids are `0..MAX_GUEST_THREADS`; id 0 is the main thread.
pub(crate) const MAX_GUEST_THREADS: usize = 512;

/// Main thread code cache size: the hot single-threaded path keeps the full
/// 128 MiB cache.
pub(crate) const MAIN_CODE_CACHE_SIZE: usize = 128 * 1024 * 1024;

fn lock_unpoison<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Per-worker JIT code cache size. Dynarmic's minimum is about 8 MiB; workers
/// get a configurable smaller cache so a few dozen threads do not reserve
/// 128 MiB each. `MACSANDBOX_WORKER_CACHE_MIB` overrides (clamped to 8..=128).
fn worker_code_cache_size() -> usize {
    let mib = std::env::var("MACSANDBOX_WORKER_CACHE_MIB")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .map(|value| value.clamp(8, 128))
        .unwrap_or(16);
    mib * 1024 * 1024
}

/// Failure observed by a guest worker thread, transferable to the main
/// runtime thread so it can return the usual [`RunError`].
#[derive(Debug, Clone)]
pub(crate) enum WorkerFailure {
    HostAddressCollision,
    GuestException { pc: u64, kind: i32 },
    GuestMemoryFault { pc: u64, addr: u64 },
    UnsupportedInstruction { pc: u64 },
    Executor(String),
}

impl From<WorkerFailure> for RunError {
    fn from(value: WorkerFailure) -> Self {
        match value {
            WorkerFailure::HostAddressCollision => RunError::HostAddressCollision,
            WorkerFailure::GuestException { pc, kind } => RunError::GuestException { pc, kind },
            WorkerFailure::GuestMemoryFault { pc, addr } => RunError::GuestMemoryFault { pc, addr },
            WorkerFailure::UnsupportedInstruction { pc } => RunError::UnsupportedInstruction { pc },
            WorkerFailure::Executor(message) => RunError::Executor(message),
        }
    }
}

/// How a guest thread's execution loop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoopEnd {
    /// The process requested exit (guest `exit` syscall or failure stop).
    ProcessExit,
    /// This guest thread terminated but the process may still have siblings.
    ThreadExit,
    /// Execution stopped because the whole process is shutting down.
    Stopped,
}

/// Maximum scheduler sleep while an external event source (tty input or
/// active process-host children) needs periodic polling.
const EXTERNAL_POLL_INTERVAL: Duration = Duration::from_millis(5);

/// Serialized access to the shared [`Kernel`].
///
/// The raw pointer is valid for the lifetime of one `Sandbox::run_state`
/// invocation: all spawned host workers are joined before the runtime is
/// dropped and before `Sandbox` can move.
struct SharedKernel {
    ptr: *mut Kernel,
    lock: Mutex<()>,
}

unsafe impl Send for SharedKernel {}
unsafe impl Sync for SharedKernel {}

struct KernelGuard<'a> {
    kernel: &'a SharedKernel,
    _guard: MutexGuard<'a, ()>,
}

impl std::ops::Deref for KernelGuard<'_> {
    type Target = Kernel;
    fn deref(&self) -> &Kernel {
        // SAFETY: the guard serializes all access to the kernel for its
        // lifetime and the kernel outlives the runtime.
        unsafe { &*self.kernel.ptr }
    }
}

impl std::ops::DerefMut for KernelGuard<'_> {
    fn deref_mut(&mut self) -> &mut Kernel {
        // SAFETY: see Deref; `Mutex<()>` guarantees exclusive access.
        unsafe { &mut *self.kernel.ptr }
    }
}

struct ActiveExecutor {
    control: ExecutorControl,
    stop: Arc<AtomicBool>,
}

/// Shared runtime coordinator for the main guest thread and all guest-worker
/// host threads.
pub(crate) struct RuntimeShared {
    kernel: SharedKernel,
    memory_ctx: usize,
    monitor: Arc<SharedMonitor>,
    stop: AtomicBool,
    exit_code: Mutex<Option<i32>>,
    exec_request: Mutex<Option<ExecRequest>>,
    generation: AtomicU64,
    active: Mutex<BTreeMap<u64, ActiveExecutor>>,
    free_processor_ids: Mutex<Vec<usize>>,
    failure: Mutex<Option<WorkerFailure>>,
    joins: Mutex<HashMap<u64, JoinHandle<()>>>,
    /// Epoch bumped (and `sched_cv` notified) whenever a kernel wait became
    /// ready or the runtime requested process/thread exit. Parked guest
    /// workers capture it before checking the kernel so a concurrent wake
    /// cannot be lost between the check and `Condvar::wait`.
    sched_epoch: Mutex<u64>,
    sched_cv: Condvar,
}

impl RuntimeShared {
    pub(crate) fn new(kernel: &mut Kernel, monitor: Arc<SharedMonitor>) -> Arc<Self> {
        kernel.enable_blocking_waits();
        let memory_ctx = kernel.memory.validator_context() as usize;
        let generation = kernel.memory.generation();
        let runtime = Arc::new(Self {
            kernel: SharedKernel {
                ptr: kernel as *mut Kernel,
                lock: Mutex::new(()),
            },
            memory_ctx,
            monitor,
            stop: AtomicBool::new(false),
            exit_code: Mutex::new(None),
            exec_request: Mutex::new(None),
            generation: AtomicU64::new(generation),
            active: Mutex::new(BTreeMap::new()),
            free_processor_ids: Mutex::new((1..MAX_GUEST_THREADS).rev().collect()),
            failure: Mutex::new(None),
            joins: Mutex::new(HashMap::new()),
            sched_epoch: Mutex::new(0),
            sched_cv: Condvar::new(),
        });
        runtime.spawn_state_dump_watchdog();
        runtime
    }

    /// Spawns an optional host watchdog that dumps the kernel/runtime state at
    /// wall-clock offsets supplied in `MACSANDBOX_DUMP_STATE_AT_MS` (comma
    /// separated milliseconds from runtime start). `MACSANDBOX_DUMP_STATE_PID`
    /// optionally restricts dumping to one guest pid.
    fn spawn_state_dump_watchdog(self: &Arc<Self>) {
        let Ok(schedule) = std::env::var("MACSANDBOX_DUMP_STATE_AT_MS") else {
            return;
        };
        let mut times: Vec<u64> = schedule
            .split(',')
            .filter_map(|part| part.trim().parse::<u64>().ok())
            .collect();
        times.sort_unstable();
        times.dedup();
        if times.is_empty() {
            return;
        }
        let pid_filter = std::env::var("MACSANDBOX_DUMP_STATE_PID")
            .ok()
            .and_then(|value| value.trim().parse::<i32>().ok());
        let weak = Arc::downgrade(self);
        let _ = thread::Builder::new()
            .name("state-dump-watchdog".to_string())
            .spawn(move || {
                let start = std::time::Instant::now();
                for target_ms in times {
                    let target = Duration::from_millis(target_ms);
                    let elapsed = start.elapsed();
                    if let Some(remaining) = target.checked_sub(elapsed) {
                        thread::sleep(remaining);
                    }
                    let Some(runtime) = weak.upgrade() else {
                        return;
                    };
                    let dump = {
                        let kernel = runtime.lock_kernel();
                        if pid_filter.is_some_and(|pid| kernel.pid != pid) {
                            None
                        } else {
                            Some(
                                kernel.diagnostic_state_dump(&format!("watchdog {target_ms}ms")),
                            )
                        }
                    };
                    if let Some(dump) = dump {
                        eprintln!("{dump}");
                    }
                }
            });
    }

    /// Wakes parked guest threads so they re-check the kernel wait table and
    /// stop flags. Must be called after any kernel state change that may make
    /// a blocked wait ready.
    fn notify_waiters(&self) {
        let mut epoch = lock_unpoison(&self.sched_epoch);
        *epoch = epoch.wrapping_add(1);
        self.sched_cv.notify_all();
    }

    fn sched_epoch(&self) -> u64 {
        *lock_unpoison(&self.sched_epoch)
    }

    fn lock_kernel(&self) -> KernelGuard<'_> {
        KernelGuard {
            kernel: &self.kernel,
            _guard: lock_unpoison(&self.kernel.lock),
        }
    }

    fn alloc_processor_id(&self) -> Option<usize> {
        lock_unpoison(&self.free_processor_ids).pop()
    }

    fn release_processor_id(&self, id: usize) {
        if id != 0 {
            lock_unpoison(&self.free_processor_ids).push(id);
        }
    }

    /// Registers the main guest thread's executor before starting execution.
    pub(crate) fn register_main(&self, tid: u64, control: ExecutorControl, stop: Arc<AtomicBool>) {
        lock_unpoison(&self.active).insert(tid, ActiveExecutor { control, stop });
    }

    pub(crate) fn unregister_executor(&self, tid: u64) {
        lock_unpoison(&self.active).remove(&tid);
    }

    /// Discards all translated code in every live executor. Called while a
    /// mapping/permission change was observed; the active-registry lock keeps
    /// shims alive for the duration of the C++ invalidation call.
    fn invalidate_all_caches(&self) {
        let active = lock_unpoison(&self.active);
        for entry in active.values() {
            entry.control.clear_cache();
        }
    }

    fn install_validator(executor: &mut Executor, memory_ctx: usize) {
        // SAFETY: memory_ctx belongs to the GuestMemory owned by the kernel
        // for the whole runtime lifetime; guarded validation leaves a read
        // lease held until the C++ callback invokes the release function.
        unsafe {
            executor.set_memory_validator_with_release(
                memory_ctx as *mut c_void,
                Some(validate_guest_memory_guarded as MemoryValidator),
                Some(release_guest_memory_guarded as MemoryValidatorRelease),
            );
        }
    }

    /// Spawns a host worker for a newly created guest thread record.
    fn spawn_guest_thread(self: &Arc<Self>, tid: u64) -> Result<(), WorkerFailure> {
        if self.stop.load(Ordering::Acquire) {
            return Ok(());
        }
        // Snapshot the new thread record under the kernel lock; prepare
        // workqueue worker stack/register state if the kernel created one.
        let (record, timebase_ticks) = {
            let mut kernel = self.lock_kernel();
            let Some(record) = kernel.threads.record(tid).cloned() else {
                return Ok(());
            };
            if record.terminated {
                return Ok(());
            }
            if record.origin == ThreadOrigin::Workqueue
                && record.cpu_state.pc == 0
                && !kernel.prepare_workqueue_thread(tid)
            {
                if kernel.trace {
                    eprintln!("[runtime] could not prepare workqueue thread tid={tid}");
                }
                return Ok(());
            }
            let record = kernel.threads.record(tid).cloned().unwrap_or(record);
            if record.terminated || record.cpu_state.pc == 0 {
                return Ok(());
            }
            (record, kernel.elapsed_timebase_ticks())
        };

        let Some(processor_id) = self.alloc_processor_id() else {
            return Err(WorkerFailure::Executor(format!(
                "no free exclusive-monitor processor id for guest thread {tid}"
            )));
        };
        let mut executor = match Executor::new_shared(
            self.monitor.clone(),
            processor_id,
            worker_code_cache_size(),
        ) {
            Ok(executor) => executor,
            Err(err) => {
                self.release_processor_id(processor_id);
                return Err(WorkerFailure::Executor(format!(
                    "could not create JIT for guest thread {tid}: {err}"
                )));
            }
        };
        executor.set_timebase_ticks(timebase_ticks);
        Self::install_validator(&mut executor, self.memory_ctx);
        let mut state = record.to_guest_state();
        executor.set_tpidrro_el0(record.cthread_self);
        // Darwin arm64 stores the TSD pointer in TPIDRRO_EL0; TPIDR_EL0 is
        // reserved/zero for userland unless a thread explicitly writes it.
        let _ = &mut state;
        let control = executor.control();
        let thread_stop = Arc::new(AtomicBool::new(false));
        {
            let mut active = lock_unpoison(&self.active);
            if active.contains_key(&tid) {
                drop(active);
                executor.clear_exclusive_state();
                self.release_processor_id(processor_id);
                return Ok(());
            }
            active.insert(
                tid,
                ActiveExecutor {
                    control,
                    stop: thread_stop.clone(),
                },
            );
        }

        let shared = Arc::clone(self);
        let stop_for_worker = thread_stop;
        let spawn = thread::Builder::new()
            .name(format!("guest-tid-{tid}"))
            .spawn(move || {
                shared.worker_entry(tid, state, executor, stop_for_worker);
            });
        match spawn {
            Ok(handle) => {
                lock_unpoison(&self.joins).insert(tid, handle);
                Ok(())
            }
            Err(err) => {
                // The closure (and its Executor) was dropped by the failed
                // spawn, so only remove bookkeeping and return the processor id.
                lock_unpoison(&self.active).remove(&tid);
                self.release_processor_id(processor_id);
                Err(WorkerFailure::Executor(format!(
                    "failed to spawn host thread for guest tid {tid}: {err}"
                )))
            }
        }
    }

    fn worker_entry(
        self: Arc<Self>,
        tid: u64,
        state: GuestState,
        mut executor: Executor,
        stop: Arc<AtomicBool>,
    ) {
        let processor_id = executor.processor_id();
        let result = self.run_thread_loop(tid, state, &mut executor, &stop);
        // Ensure no stale wait entry survives a worker that stopped while
        // parked (the wait loop normally drops it, this covers all other
        // exit paths).
        self.drop_wait_if_blocked(tid);
        if let Err(failure) = result {
            self.fail_and_stop(failure);
        }
        // Clear the exclusive reservation before the shim/monitor slot is
        // recycled; unregister before dropping so cache invalidators can never
        // observe a dangling shim pointer.
        executor.clear_exclusive_state();
        self.unregister_executor(tid);
        self.release_processor_id(processor_id);
        drop(executor);
    }

    fn record_failure(&self, failure: WorkerFailure) {
        let mut slot = lock_unpoison(&self.failure);
        if slot.is_none() {
            *slot = Some(failure);
        }
    }

    fn fail_and_stop(&self, failure: WorkerFailure) {
        self.record_failure(failure);
        self.request_process_exit(None);
    }

    fn request_process_exit(&self, code: Option<i32>) {
        if let Some(code) = code {
            let mut exit = lock_unpoison(&self.exit_code);
            if exit.is_none() {
                *exit = Some(code);
            }
        }
        self.stop.store(true, Ordering::SeqCst);
        {
            let active = lock_unpoison(&self.active);
            for entry in active.values() {
                entry.stop.store(true, Ordering::SeqCst);
                entry.control.request_halt();
            }
        }
        self.notify_waiters();
    }

    pub(crate) fn take_failure(&self) -> Option<WorkerFailure> {
        lock_unpoison(&self.failure).take()
    }

    pub(crate) fn exit_code(&self) -> Option<i32> {
        *lock_unpoison(&self.exit_code)
    }

    fn request_exec(&self, request: ExecRequest) {
        let mut slot = lock_unpoison(&self.exec_request);
        if slot.is_none() {
            *slot = Some(request);
        }
        drop(slot);
        self.stop.store(true, Ordering::SeqCst);
        {
            let active = lock_unpoison(&self.active);
            for entry in active.values() {
                entry.stop.store(true, Ordering::SeqCst);
                entry.control.request_halt();
            }
        }
        self.notify_waiters();
    }

    fn take_exec_request(&self) -> Option<ExecRequest> {
        lock_unpoison(&self.exec_request).take()
    }

    fn wait_until_runnable(&self, tid: u64, stop: &AtomicBool) -> bool {
        loop {
            if stop.load(Ordering::Acquire) || self.stop.load(Ordering::Acquire) {
                return false;
            }
            let (terminated, suspended, stopped) = {
                let mut kernel = self.lock_kernel();
                kernel.poll_process_host();
                let stopped = kernel.signals.stopped;
                match kernel.threads.record(tid) {
                    Some(record) => (record.terminated, record.suspend_count > 0, stopped),
                    None => (true, false, stopped),
                }
            };
            if terminated {
                return false;
            }
            if !suspended && !stopped {
                return true;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn stop_active_tid(&self, tid: u64) {
        // Hold the active map while requesting halt so the shim cannot be
        // removed/destroyed by the target worker between lookup and call.
        {
            let active = lock_unpoison(&self.active);
            if let Some(entry) = active.get(&tid) {
                entry.stop.store(true, Ordering::SeqCst);
                entry.control.request_halt();
            }
        }
        self.notify_waiters();
    }

    fn handle_thread_events(
        self: &Arc<Self>,
        current_tid: u64,
        events: Vec<ThreadEvent>,
    ) -> Result<bool, WorkerFailure> {
        let mut self_exited = false;
        for event in events {
            match event {
                ThreadEvent::Create { tid } => {
                    if !self.stop.load(Ordering::Acquire) {
                        self.spawn_guest_thread(tid)?;
                    }
                }
                ThreadEvent::Exit { tid, .. } => {
                    self.stop_active_tid(tid);
                    if tid == current_tid {
                        self_exited = true;
                    }
                    if tid == 1 {
                        self.stop_active_tid(1);
                    }
                }
            }
        }
        Ok(self_exited)
    }

    fn report_guest_exception(&self, tid: u64, state: &GuestState, pc: u64, kind: i32) {
        eprintln!(
            "[runtime] guest exception tid={tid} kind={kind} pc={pc:#x} state.pc={:#x} sp={:#x} x0={:#x} x1={:#x} x2={:#x} x8={:#x} x16={:#x} x19={:#x} x20={:#x} x21={:#x} x22={:#x} x23={:#x} x24={:#x} x29={:#x} x30={:#x}",
            state.pc,
            state.sp,
            state.x[0],
            state.x[1],
            state.x[2],
            state.x[8],
            state.x[16],
            state.x[19],
            state.x[20],
            state.x[21],
            state.x[22],
            state.x[23],
            state.x[24],
            state.x[29],
            state.x[30],
        );
        let kernel = self.lock_kernel();
        report_frames(&kernel, state);
    }

    fn report_guest_memory_fault(&self, tid: u64, state: &GuestState, pc: u64, addr: u64) {
        eprintln!(
            "[runtime] guest memory fault tid={tid} addr={addr:#x} state.pc={:#x} hint_pc={pc:#x} sp={:#x} x0={:#x} x1={:#x} x8={:#x} x16={:#x} x19={:#x} x20={:#x} x21={:#x} x29={:#x} x30={:#x}",
            state.pc,
            state.sp,
            state.x[0],
            state.x[1],
            state.x[8],
            state.x[16],
            state.x[19],
            state.x[20],
            state.x[21],
            state.x[29],
            state.x[30],
        );
        let kernel = self.lock_kernel();
        report_frames(&kernel, state);
    }

    fn handle_fallback(&self, state: &mut GuestState, pc: u64) -> Result<(), WorkerFailure> {
        let mut kernel = self.lock_kernel();
        let Some(word) = kernel.memory.read_code_u32(pc) else {
            return Err(WorkerFailure::UnsupportedInstruction { pc });
        };
        if counter::emulate_cntvct_read(state, word, kernel.elapsed_timebase_ticks()) {
            return Ok(());
        }
        match pac::emulate(state, &mut kernel.memory, word) {
            pac::EmulateOutcome::Emulated => Ok(()),
            pac::EmulateOutcome::MemoryFault(addr) => {
                Err(WorkerFailure::GuestMemoryFault { pc, addr })
            }
            pac::EmulateOutcome::Unsupported => Err(WorkerFailure::UnsupportedInstruction { pc }),
        }
    }

    fn after_syscall(
        self: &Arc<Self>,
        tid: u64,
        executor: &mut Executor,
        state: &mut GuestState,
        stop: &AtomicBool,
    ) -> Result<(SyscallOutcome, bool), WorkerFailure> {
        let (
            outcome,
            exit_status,
            pending_exec,
            events,
            cthread_self,
            terminated,
            waits_ready,
        ) = {
            let mut kernel = self.lock_kernel();
            kernel.switch_current_thread(tid);
            kernel.poll_process_host();
            let outcome = kernel.handle_syscall(state);
            if let Some(record) = kernel.threads.record_mut(tid) {
                record.from_guest_state(state);
            }
            kernel.poll_process_host();
            if kernel.memory.host_collision() {
                return Err(WorkerFailure::HostAddressCollision);
            }
            // Publish any mapping/permission change to every executor's code
            // cache before returning from the syscall. Done under the kernel
            // guard so a later syscall cannot observe the new generation
            // before the caches are cleared.
            let generation = kernel.memory.generation();
            let observed = self.generation.load(Ordering::Acquire);
            if generation != observed {
                self.generation.store(generation, Ordering::Release);
                self.invalidate_all_caches();
            }
            let cthread_self = kernel
                .threads
                .record(tid)
                .map(|record| record.cthread_self)
                .unwrap_or(kernel.thread.cthread_self);
            let terminated = kernel
                .threads
                .record(tid)
                .is_none_or(|record| record.terminated);
            let exit_status = kernel.current_exit_status();
            let pending_exec = kernel.take_pending_exec();
            let events = kernel.drain_thread_events();
            let waits_ready = kernel.has_ready_waits();
            (
                outcome,
                exit_status,
                pending_exec,
                events,
                cthread_self,
                terminated,
                waits_ready,
            )
        };
        if waits_ready {
            self.notify_waiters();
        }
        if executor.tpidrro_el0() != cthread_self {
            executor.set_tpidrro_el0(cthread_self);
        }
        if let Some(request) = pending_exec {
            self.request_exec(request);
            return Ok((outcome, true));
        }
        // A process exit/termination marks the process record zombie. Report
        // that status to the runtime before any further guest code runs.
        if let Some(status) = exit_status {
            let code = match status {
                ExitStatus::Exited(code) => code,
                ExitStatus::Signaled { signal, .. } => 128 + signal as i32,
            };
            self.request_process_exit(Some(code));
            return Ok((outcome, true));
        }
        let self_exited = self.handle_thread_events(tid, events)?;
        if stop.load(Ordering::Acquire) || self.stop.load(Ordering::Acquire) {
            return Ok((outcome, true));
        }
        if self_exited || terminated {
            return Ok((outcome, true));
        }
        Ok((outcome, false))
    }

    /// Parks the current guest thread until its recorded kernel wait becomes
    /// ready, polling external events/deadlines and resuming the syscall in
    /// place. Returns `Ok(false)` if the thread/process was stopped or
    /// terminated while blocked.
    /// Removes a parked thread's wait record when it exits before resuming
    /// (for example because the process is stopping). Stale ready entries
    /// would otherwise keep other waiters awake.
    fn drop_wait_if_blocked(&self, tid: u64) {
        let mut kernel = self.lock_kernel();
        if kernel.is_thread_blocked(tid) {
            kernel.drop_wait(tid);
        }
    }

    fn wait_for_blocked_wait(
        self: &Arc<Self>,
        tid: u64,
        state: &mut GuestState,
        stop: &AtomicBool,
    ) -> Result<bool, WorkerFailure> {
        loop {
            if stop.load(Ordering::Acquire) || self.stop.load(Ordering::Acquire) {
                self.drop_wait_if_blocked(tid);
                return Ok(false);
            }
            let observed_epoch = self.sched_epoch();
            let mut timeout: Option<Duration> = None;
            let notify_others;
            {
                let mut kernel = self.lock_kernel();
                if !kernel.switch_current_thread(tid)
                    || kernel
                        .threads
                        .record(tid)
                        .is_none_or(|record| record.terminated)
                {
                    if kernel.is_thread_blocked(tid) {
                        kernel.drop_wait(tid);
                    }
                    return Ok(false);
                }
                kernel.poll_process_host();
                let now = kernel.absolute_time_ns();
                kernel.poll_waits_at(now);
                if kernel.has_ready_wait(tid) {
                    let resumed = kernel.resume_blocked_thread(tid, state).is_some();
                    let terminated = kernel
                        .threads
                        .record(tid)
                        .is_none_or(|record| record.terminated);
                    let notify = kernel.has_ready_waits();
                    drop(kernel);
                    if notify {
                        self.notify_waiters();
                    }
                    return Ok(resumed && !terminated);
                }
                if !kernel.is_thread_blocked(tid) {
                    return Ok(false);
                }
                let now = kernel.absolute_time_ns();
                let mut next = kernel.next_wakeup_ns();
                if kernel.needs_polling_wakeup() {
                    let cap = now.saturating_add(
                        EXTERNAL_POLL_INTERVAL
                            .as_nanos()
                            .min(u64::MAX as u128) as u64,
                    );
                    next = Some(next.map_or(cap, |deadline| deadline.min(cap)));
                }
                if let Some(deadline) = next {
                    timeout = Some(Duration::from_nanos(deadline.saturating_sub(now)));
                }
                notify_others = kernel.has_ready_waits();
            }
            if notify_others {
                self.notify_waiters();
            }
            if stop.load(Ordering::Acquire) || self.stop.load(Ordering::Acquire) {
                self.drop_wait_if_blocked(tid);
                return Ok(false);
            }
            let epoch = lock_unpoison(&self.sched_epoch);
            if *epoch != observed_epoch {
                drop(epoch);
                continue;
            }
            match timeout {
                Some(duration) => {
                    let _guard = self.sched_cv.wait_timeout(epoch, duration);
                }
                None => {
                    let _guard = self.sched_cv.wait(epoch);
                }
            }
        }
    }

    fn run_thread_loop(
        self: &Arc<Self>,
        tid: u64,
        mut state: GuestState,
        executor: &mut Executor,
        stop: &Arc<AtomicBool>,
    ) -> Result<LoopEnd, WorkerFailure> {
        let mut seen_generation = self.generation.load(Ordering::Acquire);
        loop {
            if stop.load(Ordering::Acquire) || self.stop.load(Ordering::Acquire) {
                return Ok(if self.stop.load(Ordering::Acquire) {
                    LoopEnd::Stopped
                } else {
                    LoopEnd::ThreadExit
                });
            }
            if !self.wait_until_runnable(tid, stop) {
                return Ok(if self.stop.load(Ordering::Acquire) {
                    LoopEnd::Stopped
                } else {
                    LoopEnd::ThreadExit
                });
            }
            let generation = self.generation.load(Ordering::Acquire);
            if generation != seen_generation {
                executor.clear_cache();
                seen_generation = generation;
            }
            // Deliver any pending (possibly tty-generated or cross-thread)
            // signal into this thread's saved state just before running it.
            let signal_outcome = {
                let mut kernel = self.lock_kernel();
                kernel.switch_current_thread(tid);
                kernel.prepare_thread_resume(tid, &mut state)
            };
            if let SignalOutcome::Terminate { exit_code, .. } = signal_outcome {
                self.request_process_exit(Some(exit_code));
                return Ok(LoopEnd::ProcessExit);
            }
            let halt = executor.run(&mut state);
            match halt {
                Halt::Stop => {
                    return Ok(if self.stop.load(Ordering::Acquire) {
                        LoopEnd::Stopped
                    } else {
                        LoopEnd::ThreadExit
                    });
                }
                Halt::Svc { .. } => {
                    let (outcome, exited_self) =
                        self.after_syscall(tid, executor, &mut state, stop)?;
                    seen_generation = self.generation.load(Ordering::Acquire);
                    if lock_unpoison(&self.exec_request).is_some() {
                        return Ok(LoopEnd::Stopped);
                    }
                    if let SyscallOutcome::Exit(code) = &outcome {
                        self.request_process_exit(Some(*code));
                        return Ok(LoopEnd::ProcessExit);
                    }
                    if exited_self {
                        return Ok(if self.stop.load(Ordering::Acquire) {
                            LoopEnd::Stopped
                        } else {
                            LoopEnd::ThreadExit
                        });
                    }
                    if matches!(&outcome, SyscallOutcome::Blocked(_)) {
                        let resumed = self.wait_for_blocked_wait(tid, &mut state, stop)?;
                        seen_generation = self.generation.load(Ordering::Acquire);
                        if !resumed {
                            return Ok(if self.stop.load(Ordering::Acquire) {
                                LoopEnd::Stopped
                            } else {
                                LoopEnd::ThreadExit
                            });
                        }
                    }
                }
                Halt::Fallback { pc } => {
                    if let Err(failure) = self.handle_fallback(&mut state, pc) {
                        if let WorkerFailure::GuestMemoryFault { pc, addr } = &failure {
                            self.report_guest_memory_fault(tid, &state, *pc, *addr);
                        }
                        return Err(failure);
                    }
                }
                Halt::MemoryFault { pc, addr } => {
                    self.report_guest_memory_fault(tid, &state, pc, addr);
                    return Err(WorkerFailure::GuestMemoryFault { pc, addr });
                }
                Halt::Exception { pc, kind } => {
                    // Dynarmic reports the A64 hint "wait"/event instructions
                    // (WFI, WFE, SEV, SEVL, YIELD) through ExceptionRaised.
                    // They are architectural hints, not guest faults: advance
                    // past the instruction and yield the host thread so spin
                    // loops (e.g. libdispatch's WFE retry loop) make progress.
                    if matches!(kind, 3..=7) {
                        state.pc = pc.wrapping_add(4);
                        if matches!(kind, 3 | 4 | 7) {
                            std::thread::yield_now();
                        }
                        continue;
                    }
                    self.report_guest_exception(tid, &state, pc, kind);
                    return Err(WorkerFailure::GuestException { pc, kind });
                }
                Halt::Other(flags) => {
                    return Err(WorkerFailure::Executor(format!(
                        "unexpected Dynarmic halt flags {flags:#x}"
                    )));
                }
            }
        }
    }

    /// Called after the main guest thread stops executing while sibling
    /// workers may still be running (for example main called `pthread_exit`).
    /// Waits until the process exits or the last sibling ends.
    pub(crate) fn wait_for_main_exit(&self) -> i32 {
        loop {
            if lock_unpoison(&self.failure).is_some() || self.stop.load(Ordering::Acquire) {
                return self.exit_code().unwrap_or(0);
            }
            let has_workers = lock_unpoison(&self.active).keys().any(|&tid| tid != 1);
            if !has_workers {
                self.request_process_exit(Some(0));
                return 0;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Runs the main guest thread to completion and joins all spawned workers.
    pub(crate) fn run_main(
        self: &Arc<Self>,
        tid: u64,
        state: GuestState,
        executor: &mut Executor,
        stop: Arc<AtomicBool>,
    ) -> Result<RunOutcome, WorkerFailure> {
        Self::install_validator(executor, self.memory_ctx);
        self.register_main(tid, executor.control(), Arc::clone(&stop));
        let result = match self.run_thread_loop(tid, state, executor, &stop) {
            Ok(LoopEnd::ProcessExit) => Ok(self.exit_code().unwrap_or(0)),
            Ok(LoopEnd::Stopped) => match self.take_failure() {
                Some(failure) => Err(failure),
                None => Ok(self.exit_code().unwrap_or(0)),
            },
            Ok(LoopEnd::ThreadExit) => match self.take_failure() {
                Some(failure) => Err(failure),
                None => {
                    let code = self.wait_for_main_exit();
                    match self.take_failure() {
                        Some(failure) => Err(failure),
                        None => Ok(code),
                    }
                }
            },
            Err(failure) => {
                self.fail_and_stop(failure.clone());
                Err(failure)
            }
        };
        self.shutdown();
        self.unregister_executor(tid);
        if let Some(request) = self.take_exec_request() {
            // execve replaces the process image; the caller rebuilds the
            // sandbox and runs the new image with fresh threads.
            return Ok(RunOutcome::Exec(Box::new(request)));
        }
        result.map(RunOutcome::Exited)
    }

    /// Stops and joins every spawned host worker. Must be called before the
    /// Sandbox kernel/executors are dropped.
    pub(crate) fn shutdown(&self) {
        self.request_process_exit(None);
        let handles: Vec<(u64, JoinHandle<()>)> = lock_unpoison(&self.joins).drain().collect();
        for (_, handle) in handles {
            let _ = handle.join();
        }
    }
}

fn report_frames(kernel: &Kernel, state: &GuestState) {
    let mut fp = state.x[29];
    let mut frames = Vec::new();
    for _ in 0..12 {
        if fp == 0 {
            break;
        }
        let Some(saved_fp) = kernel.memory.read_u64(fp) else {
            break;
        };
        let Some(lr) = kernel.memory.read_u64(fp + 8) else {
            break;
        };
        frames.push(format!("{lr:#x}"));
        if saved_fp <= fp || saved_fp - fp > 0x10000 {
            break;
        }
        fp = saved_fp;
    }
    if !frames.is_empty() {
        eprintln!("[runtime] guest frames: {}", frames.join(" <- "));
    }
}
