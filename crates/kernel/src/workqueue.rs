//! Kernel-side workqueue (libdispatch engine) state machine.
//!
//! The current runtime runs one guest thread, so this module models the
//! bookkeeping XNU performs around `workq_open` (BSD 367) and
//! `workq_kernreturn` (BSD 368):
//!
//! * QoS buckets (`THREAD_QOS_MAINTENANCE`..`THREAD_QOS_USER_INTERACTIVE`);
//! * constrained requests limited to `maxthreads / 8` scheduled workers and
//!   at most the CPU count runnable at once (blocked workers release their
//!   runnable slot);
//! * overcommit requests that ignore those limits;
//! * the cooperative pool (Swift concurrency), marked with the cooperative
//!   upcall flag;
//! * the exclusive event-manager slot;
//! * parked idle workers, wake/reuse, and the worker return transitions
//!   (`WQOPS_THREAD_RETURN`, `WQOPS_THREAD_KEVENT_RETURN`,
//!   `WQOPS_THREAD_WORKLOOP_RETURN`).
//!
//! Spawning a worker creates a [`WorkqWorker`] with `tid == 0`; the kernel
//! layer calls [`crate::Kernel::sync_workqueue_workers`] to publish a
//! [`crate::threads::ThreadRecord`] and Mach thread port for it. The runtime
//! can later schedule those threads for real; the worker's `upcall_flags`
//! are the flags passed to `_pthread_wqthread`.

use std::collections::BTreeMap;

use crate::abi::*;
use crate::threads::{make_priority_from_qos, priority_relpri, priority_thread_qos};

/// Kind of worker/request in the workqueue pools.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkqWorkerKind {
    /// Non-overcommit, non-cooperative: runs on the constrained pool.
    Constrained,
    /// Overcommit request: ignores constrained/CPU limits.
    Overcommit,
    /// Cooperative thread pool worker (Swift concurrency).
    Cooperative,
    /// Exclusive event-manager worker.
    EventManager,
}

impl WorkqWorkerKind {
    pub fn is_overcommit(self) -> bool {
        self == WorkqWorkerKind::Overcommit
    }

    pub fn is_cooperative(self) -> bool {
        self == WorkqWorkerKind::Cooperative
    }

    pub fn is_manager(self) -> bool {
        self == WorkqWorkerKind::EventManager
    }
}

/// Lifecycle state of a worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkqWorkerState {
    /// Parked idle, waiting for work (not counted as scheduled/runnable).
    Parked,
    /// Bound to a request and runnable/running.
    Runnable,
    /// Bound but blocked in the kernel; releases its runnable slot.
    Blocked,
    /// Worker exited/terminated.
    Terminated,
}

/// One pending request for one or more workers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkqRequest {
    pub id: u64,
    pub kind: WorkqWorkerKind,
    pub qos: u8,
    pub remaining: u32,
    pub kevent: bool,
    pub workloop: bool,
    /// Workloop dynamic id bound to this request (`0` for non-workloops).
    pub workloop_id: u64,
    pub outside_qos: bool,
    pub permanent_bind: bool,
}

/// Kevent/workloop event array returned by a worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkqKeventReturn {
    pub eventlist: u64,
    pub nevents: i32,
    pub workloop: bool,
}

/// A workqueue worker thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkqWorker {
    pub id: u64,
    /// Thread id in the kernel thread table (0 until attached).
    pub tid: u64,
    /// Mach thread port name (0 until attached).
    pub port: u32,
    /// `pthread_t` pointer (set by the runtime/workqueue stack setup hook).
    pub pthread: u64,
    pub stack: u64,
    pub stack_bottom: u64,
    pub qos: u8,
    pub kind: WorkqWorkerKind,
    pub state: WorkqWorkerState,
    /// Flags the worker receives when it next enters `_pthread_wqthread`.
    pub upcall_flags: u32,
    pub kevent_bound: bool,
    pub workloop_bound: bool,
    /// Binding id of the workloop this worker is servicing (`0` if none).
    pub workloop_id: u64,
    pub has_stack: bool,
    pub request_id: Option<u64>,
    pub bind_count: u64,
    pub last_kevent_return: Option<WorkqKeventReturn>,
    /// Worker niceness; reset to the default when a worker starts/rebinds.
    pub nice: i32,
}

/// Result of a worker return transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkqReturnOutcome {
    /// The worker picked up another request and re-enters `_pthread_wqthread`.
    Rebound {
        flags: u32,
        qos: u8,
        kind: WorkqWorkerKind,
    },
    /// No work was available; the worker is parked on the idle list.
    Parked,
}

/// Size of `struct kevent_qos_s` on arm64 (72 bytes).
pub const KEVENT_QOS_S_SIZE: usize = 72;
/// Maximum event list space placed below the pthread_t in a workqueue thread.
pub const WQ_KEVENT_LIST_BYTES: usize = WORKQ_KEVENT_LIST_LEN * KEVENT_QOS_S_SIZE;

/// Addresses of the kevent upcall stack area for a worker whose `pthread_t`
/// pointer is `pthread` (at the top of its stack). The kevent array sits
/// `WQ_KEVENT_LIST_LEN * sizeof(kevent_qos_s)` bytes below the pthread_t and
/// the kernel/user event data buffer (`WQ_KEVENT_DATA_SIZE`) sits below that:
///
/// ```text
/// [ higher addresses ]
///   pthread_t
///   kevent list (16 * 72 bytes)  <- event_list
///   kevent data (32 KiB)         <- data_buf
/// [ lower addresses / stack ]
/// ```
pub fn kevent_upcall_addresses(pthread: u64) -> Option<(u64, u64)> {
    let event_list = pthread.checked_sub(WQ_KEVENT_LIST_BYTES as u64)?;
    let data_buf = event_list.checked_sub(WORKQ_KEVENT_DATA_SIZE as u64)?;
    Some((event_list, data_buf))
}

fn qos_bucket(qos: u8) -> Option<usize> {
    match qos {
        THREAD_QOS_MAINTENANCE | THREAD_QOS_BACKGROUND => Some(0),
        THREAD_QOS_UTILITY => Some(1),
        THREAD_QOS_LEGACY => Some(2),
        THREAD_QOS_USER_INITIATED => Some(3),
        THREAD_QOS_USER_INTERACTIVE => Some(4),
        // Tightening/custom tier 7 maps to bucket 5; normal priorities only
        // encode tiers 1..6.
        7 => Some(5),
        _ => None,
    }
}

/// Validates a QoS tier for a worker request.
pub fn valid_workq_qos(qos: u8) -> bool {
    (1..=6).contains(&qos)
}

/// The kernel workqueue state for the single task.
#[derive(Debug, Clone)]
pub struct Workqueue {
    pub opened: bool,
    pub exiting: bool,
    pub flags: u32,
    pub dispatchqueue_serialno_offset: u64,
    pub dispatchqueue_label_offset: u64,
    pub kevent_supported: bool,

    pub max_threads: u32,
    pub max_constrained_threads: u32,
    pub cpu_count: u32,
    pub max_cooperative_threads: u32,
    pub cooperative_has_limited_max_size: bool,

    pub event_manager_priority: u32,
    pub event_manager_requested: bool,
    pub event_manager_worker: Option<u64>,

    // Derived counters (recomputed after every state change).
    pub nthreads: u32,
    pub thidlecount: u32,
    pub threads_scheduled: u32,
    pub constrained_threads_scheduled: u32,
    pub runnable_constrained: u32,
    pub runnable_cooperative: u32,
    pub cooperative_threads_scheduled: u32,
    pub thscheduled_count: [u16; WORKQ_NUM_QOS_BUCKETS],
    pub cooperative_scheduled_count: [u16; WORKQ_NUM_QOS_BUCKETS],

    pub workers: BTreeMap<u64, WorkqWorker>,
    pub pending_requests: Vec<WorkqRequest>,
    next_worker_id: u64,
    next_request_id: u64,

    // Observability counters.
    pub creations: u64,
    pub fulfilled: u64,
    pub park_count: u64,
    pub return_count: u64,
    pub request_count: u64,
    pub rejected_count: u64,
    pub wake_count: u64,
    pub terminate_count: u64,
    pub block_count: u64,
    pub narrow_count: u64,
}

impl Default for Workqueue {
    fn default() -> Self {
        Self::new()
    }
}

impl Workqueue {
    pub fn new() -> Self {
        let max_threads = WORKQUEUE_MAXTHREADS;
        let cpu_count = 1;
        Self {
            opened: false,
            exiting: false,
            flags: 0,
            dispatchqueue_serialno_offset: 0,
            dispatchqueue_label_offset: 0,
            kevent_supported: false,
            max_threads,
            max_constrained_threads: max_threads / 8,
            cpu_count,
            max_cooperative_threads: cpu_count,
            cooperative_has_limited_max_size: false,
            event_manager_priority: make_priority_from_qos(THREAD_QOS_LEGACY, 0, 0),
            event_manager_requested: false,
            event_manager_worker: None,
            nthreads: 0,
            thidlecount: 0,
            threads_scheduled: 0,
            constrained_threads_scheduled: 0,
            runnable_constrained: 0,
            runnable_cooperative: 0,
            cooperative_threads_scheduled: 0,
            thscheduled_count: [0; WORKQ_NUM_QOS_BUCKETS],
            cooperative_scheduled_count: [0; WORKQ_NUM_QOS_BUCKETS],
            workers: BTreeMap::new(),
            pending_requests: Vec::new(),
            next_worker_id: 1,
            next_request_id: 1,
            creations: 0,
            fulfilled: 0,
            park_count: 0,
            return_count: 0,
            request_count: 0,
            rejected_count: 0,
            wake_count: 0,
            terminate_count: 0,
            block_count: 0,
            narrow_count: 0,
        }
    }

    /// `workq_open` (367), idempotent like XNU's `proc_get_wqptr` check.
    pub fn open(&mut self) {
        if self.opened {
            return;
        }
        self.opened = true;
        self.max_threads = self.max_threads.max(1);
        if self.max_constrained_threads == 0 || self.max_constrained_threads > self.max_threads {
            self.max_constrained_threads = (self.max_threads / 8).max(1);
        }
        if self.cpu_count == 0 {
            self.cpu_count = 1;
        }
        if self.max_cooperative_threads == 0 {
            self.max_cooperative_threads = self.cpu_count;
        }
        if self.event_manager_priority == 0 {
            self.event_manager_priority = make_priority_from_qos(THREAD_QOS_LEGACY, 0, 0);
        }
        self.recompute_counts();
    }

    /// Test/runtime hook to configure admission limits. Normally the defaults
    /// are 512 max threads, 64 constrained threads (512/8), 1 CPU.
    pub fn configure_limits(
        &mut self,
        max_threads: u32,
        max_constrained_threads: u32,
        cpu_count: u32,
    ) {
        self.max_threads = max_threads.max(1);
        self.max_constrained_threads = max_constrained_threads.min(self.max_threads).max(1);
        self.cpu_count = cpu_count.max(1);
        self.max_cooperative_threads = self.cpu_count;
        self.recompute_counts();
        self.dispatch_pending();
        self.recompute_counts();
    }

    pub fn recompute_counts(&mut self) {
        self.nthreads = 0;
        self.thidlecount = 0;
        self.threads_scheduled = 0;
        self.constrained_threads_scheduled = 0;
        self.runnable_constrained = 0;
        self.runnable_cooperative = 0;
        self.cooperative_threads_scheduled = 0;
        self.thscheduled_count = [0; WORKQ_NUM_QOS_BUCKETS];
        self.cooperative_scheduled_count = [0; WORKQ_NUM_QOS_BUCKETS];
        for worker in self.workers.values() {
            if worker.state == WorkqWorkerState::Terminated {
                continue;
            }
            self.nthreads += 1;
            if worker.state == WorkqWorkerState::Parked {
                self.thidlecount += 1;
                continue;
            }
            self.threads_scheduled += 1;
            if let Some(bucket) = qos_bucket(worker.qos) {
                self.thscheduled_count[bucket] = self.thscheduled_count[bucket].saturating_add(1);
            }
            let active = worker.state == WorkqWorkerState::Runnable;
            match worker.kind {
                WorkqWorkerKind::Constrained => {
                    self.constrained_threads_scheduled += 1;
                    if active {
                        self.runnable_constrained += 1;
                    }
                }
                WorkqWorkerKind::Cooperative => {
                    self.cooperative_threads_scheduled += 1;
                    if let Some(bucket) = qos_bucket(worker.qos) {
                        self.cooperative_scheduled_count[bucket] =
                            self.cooperative_scheduled_count[bucket].saturating_add(1);
                    }
                    if active {
                        self.runnable_cooperative += 1;
                    }
                }
                WorkqWorkerKind::Overcommit | WorkqWorkerKind::EventManager => {}
            }
        }
        if let Some(id) = self.event_manager_worker {
            let still_active = self.workers.get(&id).is_some_and(|w| {
                w.kind == WorkqWorkerKind::EventManager
                    && matches!(
                        w.state,
                        WorkqWorkerState::Runnable | WorkqWorkerState::Blocked
                    )
            });
            if !still_active {
                self.event_manager_worker = None;
            }
        }
    }

    /// Number of additional constrained workers that may be admitted for the
    /// given QoS, excluding `exclude` if it is itself a scheduled constrained
    /// worker (matching XNU's worker-reuse allowance calculation).
    pub fn constrained_allowance(&self, _qos: u8, exclude: Option<u64>) -> u32 {
        let mut constrained = self.constrained_threads_scheduled;
        let mut runnable = self.runnable_constrained;
        if let Some(worker) = exclude.and_then(|id| self.workers.get(&id))
            && worker.kind == WorkqWorkerKind::Constrained
            && matches!(
                worker.state,
                WorkqWorkerState::Runnable | WorkqWorkerState::Blocked
            )
        {
            constrained = constrained.saturating_sub(1);
            if worker.state == WorkqWorkerState::Runnable {
                runnable = runnable.saturating_sub(1);
            }
        }
        let by_pool = self.max_constrained_threads.saturating_sub(constrained);
        let by_cpu = self.cpu_count.saturating_sub(runnable);
        by_pool.min(by_cpu)
    }

    /// Cooperative pool admission: the pool may not exceed the CPU count,
    /// except that an unserviced bucket with pending work or a QoS level below
    /// the pool's saturation point may still be admitted (XNU's cooperative
    /// allowance rules).
    pub fn cooperative_allowance(&self, qos: u8, exclude: Option<u64>) -> bool {
        let max_coop = if self.cooperative_has_limited_max_size {
            1
        } else {
            self.max_cooperative_threads.max(1)
        };
        let exclude_worker = exclude.and_then(|id| self.workers.get(&id));
        let excluded_coop = exclude_worker.filter(|w| {
            w.kind == WorkqWorkerKind::Cooperative
                && matches!(
                    w.state,
                    WorkqWorkerState::Runnable | WorkqWorkerState::Blocked
                )
        });
        let mut total = self.cooperative_threads_scheduled;
        if excluded_coop.is_some() {
            total = total.saturating_sub(1);
        }
        if total < max_coop {
            return true;
        }
        let Some(bucket) = qos_bucket(qos) else {
            return false;
        };
        let mut bucket_scheduled = self.cooperative_scheduled_count[bucket] as u32;
        if let Some(w) = excluded_coop
            && qos_bucket(w.qos) == Some(bucket)
        {
            bucket_scheduled = bucket_scheduled.saturating_sub(1);
        }
        let pending_in_bucket: u32 = self
            .pending_requests
            .iter()
            .filter(|r| {
                r.kind == WorkqWorkerKind::Cooperative
                    && r.remaining > 0
                    && qos_bucket(r.qos) == Some(bucket)
            })
            .map(|r| r.remaining)
            .sum();
        if bucket_scheduled == 0 && pending_in_bucket > 0 {
            return true;
        }
        let mut aggregate = 0u32;
        for q in qos..=7 {
            if let Some(b) = qos_bucket(q) {
                aggregate = aggregate.saturating_add(self.cooperative_scheduled_count[b] as u32);
            }
            if let Some(w) = excluded_coop
                && w.qos == q
            {
                aggregate = aggregate.saturating_sub(1);
            }
        }
        aggregate < max_coop
    }

    /// The event manager is exclusive: only one worker may be scheduled at a
    /// time, though that same manager worker may be reused for the next
    /// manager request when it returns.
    pub fn may_start_event_manager(&self, exclude: Option<u64>) -> bool {
        match self.event_manager_worker {
            None => true,
            Some(id) => {
                if Some(id) == exclude {
                    return true;
                }
                !self.workers.get(&id).is_some_and(|w| {
                    matches!(
                        w.state,
                        WorkqWorkerState::Runnable | WorkqWorkerState::Blocked
                    )
                })
            }
        }
    }

    pub fn event_manager_scheduled(&self) -> bool {
        self.event_manager_worker
            .and_then(|id| self.workers.get(&id))
            .is_some_and(|w| {
                w.kind == WorkqWorkerKind::EventManager
                    && matches!(
                        w.state,
                        WorkqWorkerState::Runnable | WorkqWorkerState::Blocked
                    )
            })
    }

    fn manager_request() -> WorkqRequest {
        WorkqRequest {
            id: 0,
            kind: WorkqWorkerKind::EventManager,
            qos: WORKQ_THREAD_QOS_MANAGER,
            remaining: 1,
            kevent: true,
            workloop: false,
            workloop_id: 0,
            outside_qos: false,
            permanent_bind: false,
        }
    }

    /// True if another worker (besides `exclude`) is already servicing
    /// `workloop_id`.
    fn has_other_active_workloop_worker(&self, workloop_id: u64, exclude: Option<u64>) -> bool {
        self.workers.values().any(|w| {
            w.workloop_id == workloop_id
                && Some(w.id) != exclude
                && !matches!(
                    w.state,
                    WorkqWorkerState::Parked | WorkqWorkerState::Terminated
                )
        })
    }

    /// Selects the next admissible pending request (manager first, then the
    /// highest QoS; cooperative beats overcommit at equal QoS, and constrained
    /// only wins with a strictly higher QoS).
    fn pick_candidate(&self, exclude: Option<u64>) -> Option<(WorkqRequest, Option<u64>)> {
        if self.exiting {
            return None;
        }
        if self.event_manager_requested && self.may_start_event_manager(exclude) {
            return Some((Self::manager_request(), None));
        }
        let mut best: Option<(WorkqRequest, u64, (u8, u8))> = None;
        for req in &self.pending_requests {
            if req.remaining == 0 {
                continue;
            }
            if req.workloop && self.has_other_active_workloop_worker(req.workloop_id, exclude) {
                continue;
            }
            let admissible = match req.kind {
                WorkqWorkerKind::Overcommit => true,
                WorkqWorkerKind::Constrained => self.constrained_allowance(req.qos, exclude) > 0,
                WorkqWorkerKind::Cooperative => self.cooperative_allowance(req.qos, exclude),
                WorkqWorkerKind::EventManager => false,
            };
            if !admissible {
                continue;
            }
            let tie = match req.kind {
                WorkqWorkerKind::Cooperative => 3,
                WorkqWorkerKind::Overcommit => 2,
                WorkqWorkerKind::Constrained => 1,
                WorkqWorkerKind::EventManager => 0,
            };
            let key = (req.qos, tie);
            if best.as_ref().is_none_or(|(_, _, k)| key > *k) {
                best = Some((*req, req.id, key));
            }
        }
        best.map(|(req, id, _)| (req, Some(id)))
    }

    fn upcall_flags_for(req: &WorkqRequest, reuse: bool) -> u32 {
        let mut flags = WQ_FLAG_THREAD_NEWSPI;
        if reuse {
            flags |= WQ_FLAG_THREAD_REUSE;
        }
        match req.kind {
            WorkqWorkerKind::Overcommit => flags |= WQ_FLAG_THREAD_OVERCOMMIT,
            WorkqWorkerKind::Cooperative => flags |= WQ_FLAG_THREAD_COOPERATIVE,
            WorkqWorkerKind::EventManager => {
                flags |= WQ_FLAG_THREAD_EVENT_MANAGER;
                flags |= WQ_FLAG_THREAD_KEVENT;
            }
            WorkqWorkerKind::Constrained => {}
        }
        if req.kevent {
            flags |= WQ_FLAG_THREAD_KEVENT;
        }
        if req.workloop {
            flags |= WQ_FLAG_THREAD_WORKLOOP;
        }
        if req.outside_qos {
            flags |= WQ_FLAG_THREAD_OUTSIDEQOS;
        } else if req.kind != WorkqWorkerKind::EventManager {
            flags |= WQ_FLAG_THREAD_PRIO_QOS | u32::from(req.qos & WQ_FLAG_THREAD_PRIO_MASK as u8);
        }
        flags
    }

    fn assign_request_to_worker(&mut self, worker_id: u64, req: &WorkqRequest, reuse: bool) {
        let flags = Self::upcall_flags_for(req, reuse);
        let worker = self
            .workers
            .get_mut(&worker_id)
            .expect("worker assigned must exist");
        let was_parked = worker.state == WorkqWorkerState::Parked;
        worker.state = WorkqWorkerState::Runnable;
        worker.kind = req.kind;
        worker.qos = req.qos;
        worker.upcall_flags = flags;
        worker.kevent_bound = req.kevent || req.kind == WorkqWorkerKind::EventManager;
        worker.workloop_bound = req.workloop;
        worker.workloop_id = req.workloop_id;
        worker.last_kevent_return = None;
        worker.request_id = if req.kind == WorkqWorkerKind::EventManager {
            None
        } else {
            Some(req.id)
        };
        worker.bind_count += 1;
        worker.nice = 0; // reset inherited niceness when the worker starts
        if was_parked {
            self.wake_count += 1;
        }
        self.fulfilled += 1;
        if req.kind == WorkqWorkerKind::EventManager {
            self.event_manager_worker = Some(worker_id);
        } else if self.event_manager_worker == Some(worker_id) {
            self.event_manager_worker = None;
        }
    }

    fn spawn_worker_for(&mut self, req: &WorkqRequest) {
        let id = self.next_worker_id;
        self.next_worker_id = self.next_worker_id.saturating_add(1);
        let flags = Self::upcall_flags_for(req, false);
        let worker = WorkqWorker {
            id,
            tid: 0,
            port: 0,
            pthread: 0,
            stack: 0,
            stack_bottom: 0,
            qos: req.qos,
            kind: req.kind,
            state: WorkqWorkerState::Runnable,
            upcall_flags: flags,
            kevent_bound: req.kevent || req.kind == WorkqWorkerKind::EventManager,
            workloop_bound: req.workloop,
            workloop_id: req.workloop_id,
            has_stack: true,
            request_id: if req.kind == WorkqWorkerKind::EventManager {
                None
            } else {
                Some(req.id)
            },
            bind_count: 1,
            last_kevent_return: None,
            nice: 0,
        };
        self.workers.insert(id, worker);
        self.creations += 1;
        self.fulfilled += 1;
        if req.kind == WorkqWorkerKind::EventManager {
            self.event_manager_worker = Some(id);
        }
    }

    fn consume_request(&mut self, req_id: u64) {
        if let Some(pos) = self.pending_requests.iter().position(|r| r.id == req_id) {
            if self.pending_requests[pos].remaining > 1 {
                self.pending_requests[pos].remaining -= 1;
            } else {
                self.pending_requests.remove(pos);
            }
        }
    }

    fn take_candidate(
        &mut self,
        req: &WorkqRequest,
        req_id: Option<u64>,
        exclude: Option<u64>,
    ) -> Option<(u64, u32)> {
        // Prefer reusing a parked idle worker.
        let idle = self
            .workers
            .values()
            .filter(|w| w.state == WorkqWorkerState::Parked)
            .min_by_key(|w| (if w.has_stack { 0u8 } else { 1u8 }, w.id))
            .map(|w| w.id);
        let worker_id = if let Some(id) = idle {
            self.assign_request_to_worker(id, req, true);
            id
        } else {
            if self.nthreads >= self.max_threads {
                return None;
            }
            // A new worker also has to be admissible as a *new* slot. For
            // request-path reuse the caller already selected an admissible
            // request with the current worker excluded, so check only the
            // hard thread cap here.
            self.spawn_worker_for(req);
            self.workers.values().next_back().map(|w| w.id).unwrap_or(0)
        };
        let _ = exclude;
        if req.kind == WorkqWorkerKind::EventManager {
            self.event_manager_requested = false;
        } else if let Some(id) = req_id {
            self.consume_request(id);
        }
        let flags = self
            .workers
            .get(&worker_id)
            .map(|w| w.upcall_flags)
            .unwrap_or(0);
        self.recompute_counts();
        Some((worker_id, flags))
    }

    /// Fills idle/new workers for all currently admissible pending requests.
    pub fn dispatch_pending(&mut self) {
        while let Some((req, req_id)) = self.pick_candidate(None) {
            // Stop if we would have to create a worker past max_threads.
            let has_idle = self
                .workers
                .values()
                .any(|w| w.state == WorkqWorkerState::Parked);
            if !has_idle && self.nthreads >= self.max_threads {
                break;
            }
            if self.take_candidate(&req, req_id, None).is_none() {
                break;
            }
        }
    }

    /// Queues a worker request and dispatches everything currently admissible.
    pub fn request_worker(
        &mut self,
        kind: WorkqWorkerKind,
        qos: u8,
        count: u32,
        kevent: bool,
        workloop: bool,
        outside_qos: bool,
    ) -> Result<(), u64> {
        self.request_worker_for_workloop(kind, qos, count, kevent, workloop, outside_qos, 0)
    }

    #[allow(clippy::too_many_arguments)]
    fn request_worker_for_workloop(
        &mut self,
        kind: WorkqWorkerKind,
        qos: u8,
        count: u32,
        kevent: bool,
        workloop: bool,
        outside_qos: bool,
        workloop_id: u64,
    ) -> Result<(), u64> {
        if self.exiting {
            return Ok(());
        }
        if !self.opened {
            return Err(EINVAL);
        }
        if kind == WorkqWorkerKind::EventManager {
            return Err(EINVAL);
        }
        if count == 0 || count > u32::from(u16::MAX) {
            self.rejected_count += 1;
            return Err(EINVAL);
        }
        if !valid_workq_qos(qos) {
            self.rejected_count += 1;
            return Err(EINVAL);
        }
        if kind == WorkqWorkerKind::Cooperative && count > 1 {
            self.rejected_count += 1;
            return Err(ENOTSUP);
        }
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1);
        self.request_count = self.request_count.saturating_add(u64::from(count));
        self.pending_requests.push(WorkqRequest {
            id,
            kind,
            qos,
            remaining: count,
            kevent,
            workloop,
            workloop_id,
            outside_qos,
            permanent_bind: false,
        });
        self.dispatch_pending();
        self.recompute_counts();
        Ok(())
    }

    /// Queues an exclusive event-manager request (called by the kqueue glue or
    /// a future work queue engine hook).
    pub fn request_event_manager(&mut self) -> bool {
        if self.exiting || !self.opened {
            return false;
        }
        self.event_manager_requested = true;
        self.request_count = self.request_count.saturating_add(1);
        self.dispatch_pending();
        self.recompute_counts();
        true
    }

    /// True while a worker is still bound to (running or blocked on) the given
    /// workloop. Used by the workloop watchdog to avoid dispatching a second
    /// worker for a workloop whose current worker has not returned yet.
    pub fn workloop_worker_active(&self, workloop_id: u64) -> bool {
        self.workers.values().any(|w| {
            w.workloop_id == workloop_id
                && matches!(
                    w.state,
                    WorkqWorkerState::Runnable | WorkqWorkerState::Blocked
                )
        })
    }

    /// Queues a kevent/workloop worker request. In the kernel this is what the
    /// kqueue layer uses to bring up a servicer; without a kqueue engine we
    /// model it as an overcommit worker with KEVENT/WORKLOOP flags.
    pub fn request_kevent_worker(&mut self, qos: u8, workloop: bool) -> Result<(), u64> {
        self.request_worker(WorkqWorkerKind::Overcommit, qos, 1, true, workloop, false)
    }

    /// Queues an overcommit worker bound to a specific workloop.
    pub fn request_workloop_worker(&mut self, qos: u8, workloop_id: u64) -> Result<(), u64> {
        self.request_worker_for_workloop(
            WorkqWorkerKind::Overcommit,
            qos,
            1,
            true,
            true,
            false,
            workloop_id,
        )
    }

    /// `workq_kernreturn` WQOPS_SET_EVENT_MANAGER_PRIORITY.
    pub fn set_event_manager_priority(&mut self, priority: u32) -> Result<(), u64> {
        if !self.opened || self.exiting {
            return Err(EINVAL);
        }
        let normalized = if priority & PTHREAD_PRIORITY_SCHED_PRI_FLAG != 0 {
            priority & (PTHREAD_PRIORITY_SCHED_PRI_FLAG | PTHREAD_PRIORITY_SCHED_PRI_MASK)
        } else {
            let qos = priority_thread_qos(u64::from(priority));
            let relpri = priority_relpri(u64::from(priority));
            if !(THREAD_QOS_MIN_TIER_IMPORTANCE..=0).contains(&relpri)
                || qos == THREAD_QOS_UNSPECIFIED
            {
                return Err(EINVAL);
            }
            priority & !PTHREAD_PRIORITY_FLAGS_MASK
        };
        if normalized > self.event_manager_priority {
            self.event_manager_priority = normalized;
        }
        Ok(())
    }

    pub fn worker(&self, id: u64) -> Option<&WorkqWorker> {
        self.workers.get(&id)
    }

    /// True when a worker is currently assigned to `workloop_id` and has not
    /// yet parked or terminated. Prevents the kqueue bridge from handing the
    /// same workloop more than one servicer before libdispatch claims
    /// ownership of it.
    pub fn has_active_workloop_worker(&self, workloop_id: u64) -> bool {
        self.workers.values().any(|w| {
            w.workloop_id == workloop_id
                && !matches!(
                    w.state,
                    WorkqWorkerState::Parked | WorkqWorkerState::Terminated
                )
        })
    }

    /// True when a workloop worker request is queued but not dispatched yet.
    pub fn has_pending_workloop_request(&self, workloop_id: u64) -> bool {
        self.pending_requests
            .iter()
            .any(|r| r.workloop && r.workloop_id == workloop_id && r.remaining > 0)
    }

    pub fn worker_mut(&mut self, id: u64) -> Option<&mut WorkqWorker> {
        self.workers.get_mut(&id)
    }

    pub fn worker_id_for_tid(&self, tid: u64) -> Option<u64> {
        if tid == 0 {
            return None;
        }
        self.workers
            .values()
            .find(|w| w.tid == tid && w.state != WorkqWorkerState::Terminated)
            .map(|w| w.id)
    }

    /// Runtime hook: records the guest stack/pthread_t geometry for a worker
    /// when the runtime allocates or schedules a real guest thread for it.
    pub fn set_worker_stack(
        &mut self,
        id: u64,
        pthread: u64,
        stack: u64,
        stack_bottom: u64,
    ) -> bool {
        let Some(worker) = self.workers.get_mut(&id) else {
            return false;
        };
        worker.pthread = pthread;
        worker.stack = stack;
        worker.stack_bottom = stack_bottom;
        worker.has_stack = stack != 0 || pthread != 0;
        true
    }

    pub fn runnable_workers(&self) -> impl Iterator<Item = &WorkqWorker> {
        self.workers
            .values()
            .filter(|w| w.state == WorkqWorkerState::Runnable)
    }

    /// Marks a worker blocked in the kernel; releases its runnable slot and
    /// re-evaluates admission for pending constrained requests.
    pub fn worker_block(&mut self, id: u64) -> bool {
        let Some(worker) = self.workers.get_mut(&id) else {
            return false;
        };
        if worker.state != WorkqWorkerState::Runnable {
            return false;
        }
        worker.state = WorkqWorkerState::Blocked;
        self.block_count += 1;
        self.recompute_counts();
        self.dispatch_pending();
        self.recompute_counts();
        true
    }

    /// Marks a blocked worker runnable again.
    pub fn worker_unblock(&mut self, id: u64) -> bool {
        let Some(worker) = self.workers.get_mut(&id) else {
            return false;
        };
        if worker.state != WorkqWorkerState::Blocked {
            return false;
        }
        worker.state = WorkqWorkerState::Runnable;
        self.recompute_counts();
        true
    }

    /// Terminates a worker (thread exit or Mach thread_terminate).
    pub fn worker_terminate(&mut self, id: u64) -> bool {
        let Some(worker) = self.workers.get_mut(&id) else {
            return false;
        };
        if worker.state == WorkqWorkerState::Terminated {
            return false;
        }
        worker.state = WorkqWorkerState::Terminated;
        worker.request_id = None;
        worker.kevent_bound = false;
        worker.workloop_bound = false;
        worker.upcall_flags = 0;
        if self.event_manager_worker == Some(id) {
            self.event_manager_worker = None;
        }
        self.terminate_count += 1;
        self.recompute_counts();
        self.dispatch_pending();
        self.recompute_counts();
        true
    }

    /// Worker return path for `WQOPS_THREAD_RETURN` (0x004),
    /// `WQOPS_THREAD_KEVENT_RETURN` (0x040), and
    /// `WQOPS_THREAD_WORKLOOP_RETURN` (0x100).
    ///
    /// For kevent/workloop returns the returned event changes are applied
    /// before selecting the next request; since no kqueue engine is attached
    /// yet, the event pointer/count and a `last_kevent_return` record are
    /// retained for that future layer and the worker is unbound.
    pub fn return_worker(
        &mut self,
        id: u64,
        op: u32,
        item: u64,
        nevents: i32,
    ) -> Result<WorkqReturnOutcome, u64> {
        if !self.opened || self.exiting {
            return Err(EINVAL);
        }
        if !matches!(
            op,
            WQOPS_THREAD_RETURN | WQOPS_THREAD_KEVENT_RETURN | WQOPS_THREAD_WORKLOOP_RETURN
        ) {
            return Err(EINVAL);
        }
        let Some(worker) = self.workers.get_mut(&id) else {
            return Err(EINVAL);
        };
        if worker.state == WorkqWorkerState::Terminated {
            return Err(EINVAL);
        }
        if op != WQOPS_THREAD_RETURN && item != 0 && nevents != 0 {
            if !(worker.kevent_bound || worker.workloop_bound) {
                return Err(EINVAL);
            }
            worker.last_kevent_return = Some(WorkqKeventReturn {
                eventlist: item,
                nevents,
                workloop: op == WQOPS_THREAD_WORKLOOP_RETURN,
            });
        } else if op != WQOPS_THREAD_RETURN && (item != 0 || nevents != 0) {
            // Empty/partial return still records the event array location.
            worker.last_kevent_return = Some(WorkqKeventReturn {
                eventlist: item,
                nevents,
                workloop: op == WQOPS_THREAD_WORKLOOP_RETURN,
            });
        }
        worker.kevent_bound = false;
        worker.workloop_bound = false;
        if worker.state == WorkqWorkerState::Blocked {
            worker.state = WorkqWorkerState::Runnable;
        }
        self.return_count += 1;

        // Selection must consider this worker as reusable (excluded from the
        // current scheduled/active counts).
        if let Some((req, req_id)) = self.pick_candidate(Some(id)) {
            self.assign_request_to_worker(id, &req, true);
            if req.kind == WorkqWorkerKind::EventManager {
                self.event_manager_requested = false;
            } else if let Some(rid) = req_id {
                self.consume_request(rid);
            }
            self.recompute_counts();
            let worker = self.workers.get(&id).expect("worker rebound exists");
            return Ok(WorkqReturnOutcome::Rebound {
                flags: worker.upcall_flags,
                qos: worker.qos,
                kind: worker.kind,
            });
        }

        let worker = self.workers.get_mut(&id).expect("worker exists");
        worker.state = WorkqWorkerState::Parked;
        worker.request_id = None;
        worker.upcall_flags = 0;
        worker.kevent_bound = false;
        worker.workloop_bound = false;
        // A parked workloop worker stays attached to its workloop so that
        // later events can wake the same worker.
        if op != WQOPS_THREAD_WORKLOOP_RETURN {
            worker.workloop_id = 0;
        }
        worker.has_stack = true;
        if self.event_manager_worker == Some(id) {
            self.event_manager_worker = None;
        }
        self.park_count += 1;
        self.recompute_counts();
        Ok(WorkqReturnOutcome::Parked)
    }

    /// WQOPS_SHOULD_NARROW: true when a constrained request at `priority`
    /// cannot be admitted.
    pub fn should_narrow(&mut self, worker_id: u64, priority: u32) -> Result<bool, u64> {
        if !self.opened || self.exiting {
            return Err(EINVAL);
        }
        let Some(worker) = self.workers.get(&worker_id) else {
            return Err(EINVAL);
        };
        if worker.state == WorkqWorkerState::Terminated || worker.kind.is_overcommit() {
            return Err(EINVAL);
        }
        let qos = priority_thread_qos(u64::from(priority));
        if qos == THREAD_QOS_UNSPECIFIED {
            return Err(EINVAL);
        }
        let narrow = self.constrained_allowance(qos, Some(worker_id)) == 0;
        if narrow {
            self.narrow_count += 1;
        }
        Ok(narrow)
    }

    /// Notifies the workqueue the process is exiting (equivalent to
    /// `workq_mark_exiting` + `workq_exit` bookkeeping).
    pub fn mark_exiting(&mut self) {
        self.exiting = true;
        self.flags |= 0x1; // WQ_EXITING
        self.event_manager_requested = false;
        self.pending_requests.clear();
        self.recompute_counts();
    }
}
