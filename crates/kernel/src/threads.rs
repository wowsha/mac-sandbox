//! Per-thread kernel bookkeeping for the single-task sandbox kernel.
//!
//! Darwin userland expects real thread identities even though the current
//! runtime executes one guest thread at a time:
//!
//! * the main thread (tid 1, port [`crate::ports::THREAD_SELF_PORT`]);
//! * pthreads created through `bsdthread_create` (BSD 360), tagged
//!   [`THREAD_TAG_PTHREAD`] and starting in libpthread's trampoline;
//! * threads created through the `task` Mach MIG service (`thread_create`
//!   3411 / `thread_create_running` 3412);
//! * workqueue workers created by the workqueue engine, tagged
//!   [`THREAD_TAG_WORKQUEUE`].
//!
//! Every thread has a stable 64-bit id, a Mach thread port name, a TSD base
//! (`TPIDRRO_EL0` / `cthread_self`), a suspend count and run state, QoS/policy
//! state, an ARM64 register state used by `thread_get_state`/`set_state`, and
//! hooks for exit status and CPU accounting. The runtime can later run real
//! guest threads by switching [`Kernel::switch_current_thread`] and copying the
//! record's [`ArmThreadState64`] into a `GuestState` (or via
//! [`ThreadRecord::to_guest_state`]).

use std::collections::BTreeMap;

use macsandbox_arch::GuestState;

use crate::abi::*;
use crate::ports::THREAD_SELF_PORT;
use crate::signals::SigInfo;
use crate::wait::WaitInfo;

/// Main thread tag (`THREAD_TAG_MAINTHREAD` in XNU's thread.h).
pub const THREAD_TAG_MAINTHREAD: u16 = 0x01;
/// Thread created by libpthread via `bsdthread_create`.
pub const THREAD_TAG_PTHREAD: u16 = 0x10;
/// Workqueue worker thread (`THREAD_TAG_WORKQUEUE`).
pub const THREAD_TAG_WORKQUEUE: u16 = 0x20;

/// Maximum number of ARM_THREAD_STATE64 words (68).
pub const ARM_THREAD_STATE64_COUNT: u32 = 68;
/// Number of words in `thread_basic_info` (10).
pub const THREAD_BASIC_INFO_COUNT: u32 = 10;
/// Number of words in `thread_identifier_info` (6).
pub const THREAD_IDENTIFIER_INFO_COUNT: u32 = 6;
/// Number of words in `thread_extended_info` (28).
pub const THREAD_EXTENDED_INFO_COUNT: u32 = 28;
/// `THREAD_INFO_MAX` in cap word count terms.
pub const THREAD_INFO_MAX: u32 = 32;

/// Extended per-process pthread registration state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PthreadRegistrationInfo {
    pub registered: bool,
    /// Entry point for new pthreads (`threadstart(pthread_ptr, ...)`).
    pub threadstart: u64,
    /// Entry point for workqueue workers (`_pthread_wqthread`).
    pub wqthread: u64,
    /// Raw third argument (flags in the legacy form, PTHREAD_SIZE in the
    /// registration-data form).
    pub flags: u32,
    pub stack_addr_hint: u64,
    pub targetconc_ptr: u64,
    pub dispatchqueue_offset: u64,
    pub tsd_offset: u32,
    pub pthsize: u32,
    pub return_to_kernel_offset: u32,
    pub mach_thread_self_offset: u32,
    pub wq_quantum_expiry_offset: u32,
    pub joinable_offset_bits: u32,
    /// True when registration came through `_pthread_registration_data`.
    pub modern: bool,
}

impl PthreadRegistrationInfo {
    /// Legacy (pre-registration-data) form: offsets are passed raw.
    pub fn legacy(
        threadstart: u64,
        wqthread: u64,
        flags: u32,
        stack_addr_hint: u64,
        targetconc_ptr: u64,
        dispatchqueue_offset: u32,
        tsd_offset: u32,
    ) -> Self {
        Self {
            registered: true,
            threadstart,
            wqthread,
            flags,
            stack_addr_hint,
            targetconc_ptr,
            dispatchqueue_offset: dispatchqueue_offset as u64,
            tsd_offset,
            pthsize: 0,
            return_to_kernel_offset: 0,
            // Darwin's fixed TSD slot 3 holds the thread self port. Legacy
            // libpthread layouts used the same direct TSD array offset.
            mach_thread_self_offset: if tsd_offset != 0 { 24 } else { 0 },
            wq_quantum_expiry_offset: 0,
            joinable_offset_bits: 0,
            modern: false,
        }
    }
}

/// Kernel-to-runtime notifications produced by thread syscalls and Mach
/// thread services. The runtime drains these after each syscall (under its
/// kernel lock) to start host workers for new guest threads and to stop
/// workers whose records were terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadEvent {
    /// A new thread record was inserted (its `cpu_state` is populated).
    Create { tid: u64 },
    /// A thread was marked terminated (by itself or another thread).
    Exit { tid: u64, status: i32 },
}

/// Where a thread record came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadOrigin {
    Main,
    Pthread,
    Mach,
    Workqueue,
}

/// `run_state` values reported by `THREAD_BASIC_INFO` (mach/thread_info.h).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadRunState {
    Running = 1,
    Stopped = 2,
    Waiting = 3,
    Uninterruptible = 4,
    Halted = 5,
}

impl ThreadRunState {
    pub fn as_i32(self) -> i32 {
        self as i32
    }
}

/// `arm_thread_state64_t` layout (mach/arm/_structs.h, 272 bytes / 68 words).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ArmThreadState64 {
    pub x: [u64; 29],
    pub fp: u64,
    pub lr: u64,
    pub sp: u64,
    pub pc: u64,
    pub cpsr: u32,
    pub flags: u32,
}

impl ArmThreadState64 {
    /// Decodes the 68 little-endian words of ARM_THREAD_STATE64.
    pub fn decode_words(words: &[u32]) -> Option<Self> {
        if words.len() < ARM_THREAD_STATE64_COUNT as usize {
            return None;
        }
        let mut out = Self::default();
        let mut off = 0usize;
        let read_u64 = |w: &[u32], idx: &mut usize| -> u64 {
            let v = u64::from(w[*idx]) | (u64::from(w[*idx + 1]) << 32);
            *idx += 2;
            v
        };
        for reg in &mut out.x {
            *reg = read_u64(words, &mut off);
        }
        out.fp = read_u64(words, &mut off);
        out.lr = read_u64(words, &mut off);
        out.sp = read_u64(words, &mut off);
        out.pc = read_u64(words, &mut off);
        out.cpsr = words[off];
        out.flags = words[off + 1];
        Some(out)
    }

    /// Encodes into the 68 words expected by `thread_get_state` and stored in
    /// guest memory for `thread_set_state`/`thread_create_running`.
    pub fn encode_words(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(ARM_THREAD_STATE64_COUNT as usize);
        for reg in self.x {
            out.push(reg as u32);
            out.push((reg >> 32) as u32);
        }
        for v in [self.fp, self.lr, self.sp, self.pc] {
            out.push(v as u32);
            out.push((v >> 32) as u32);
        }
        out.push(self.cpsr);
        out.push(self.flags);
        out
    }

    pub fn from_guest_state(state: &GuestState) -> Self {
        let mut x = [0u64; 29];
        x.copy_from_slice(&state.x[..29]);
        Self {
            x,
            fp: state.x[29],
            lr: state.x[30],
            sp: state.sp,
            pc: state.pc,
            cpsr: state.nzcv,
            flags: 0,
        }
    }

    pub fn to_guest_state(&self) -> GuestState {
        let mut state = GuestState::default();
        state.x[..29].copy_from_slice(&self.x);
        state.x[29] = self.fp;
        state.x[30] = self.lr;
        state.sp = self.sp;
        state.pc = self.pc;
        state.nzcv = self.cpsr;
        state
    }
}

/// Full kernel-side record for one thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadRecord {
    pub tid: u64,
    /// The single task/process this thread belongs to.
    pub task_pid: i32,
    pub origin: ThreadOrigin,
    /// `pthread_t` pointer passed to `bsdthread_create` (0 until known).
    pub pthread: u64,
    /// TSD base (`TPIDRRO_EL0` / `thread->machine.cthread_self`).
    pub cthread_self: u64,
    /// User stack top passed to `bsdthread_create`/`thread_create_running`.
    pub stack: u64,
    pub stack_bottom: u64,
    pub stack_size: u64,
    /// Requested QoS tier (`THREAD_QOS_*`, 0 unspecified, 1..6).
    pub qos: u8,
    /// Relative QoS importance (negative or zero).
    pub qos_importance: i32,
    pub timeshare: bool,
    pub precedence: i32,
    pub affinity_tag: i32,
    pub latency_qos: i32,
    pub throughput_qos: i32,
    /// `thread_time_constraint_policy_data_t` / with-priority variant.
    pub time_constraint: [u32; 5],
    pub suspend_count: i32,
    /// Mach thread control port name with a send right for this thread.
    pub port: u32,
    pub run_state: ThreadRunState,
    pub started: bool,
    pub terminated: bool,
    pub tag: u16,
    pub cancel_pending: bool,
    pub cancel_disabled: bool,
    pub canceled: bool,
    pub abort_pending: bool,
    pub exit_status: Option<i32>,
    /// Per-thread CPU accounting hooks (nanoseconds).
    pub user_time_ns: u64,
    pub system_time_ns: u64,
    pub cpu_state: ArmThreadState64,
    pub name: String,
    /// Thread special ports (`thread_get/set_special_port`).
    pub special_ports: BTreeMap<i32, u32>,
    /// Workqueue worker id when this thread belongs to the worker pool.
    pub workq_worker: Option<u64>,
    pub function: u64,
    pub function_arg: u64,
    pub start_flags: u32,
    pub base_priority: i32,
    pub cur_priority: i32,
    pub max_priority: i32,
    /// Nice value (workqueue workers reset inherited niceness on start).
    pub nice: i32,
    /// Blocking wait currently owning this thread, if any.
    pub blocked_on: Option<WaitInfo>,
    /// Thread-directed pending signals (non-current threads; the current
    /// thread mirrors them in `Kernel::signals`).
    pub pending_signals: u32,
    /// Payloads for `pending_signals`, keyed by signal number.
    pub pending_infos: BTreeMap<u32, SigInfo>,
    /// Per-thread signal mask mirrored while the thread is not current.
    pub signal_mask: u32,
    /// Per-thread `__disable_threadsignal` state (mirrored into
    /// `SignalState::no_sigmask` while the thread is current).
    pub no_sigmask: bool,
}

impl ThreadRecord {
    pub fn new_main(task_pid: i32) -> Self {
        Self {
            tid: 1,
            task_pid,
            origin: ThreadOrigin::Main,
            pthread: 0,
            cthread_self: 0,
            stack: 0,
            stack_bottom: 0,
            stack_size: 0,
            qos: THREAD_QOS_UNSPECIFIED,
            qos_importance: 0,
            timeshare: true,
            precedence: 0,
            affinity_tag: 0,
            latency_qos: 0,
            throughput_qos: 0,
            time_constraint: [0; 5],
            suspend_count: 0,
            port: THREAD_SELF_PORT,
            run_state: ThreadRunState::Running,
            started: true,
            terminated: false,
            tag: THREAD_TAG_MAINTHREAD,
            cancel_pending: false,
            cancel_disabled: false,
            canceled: false,
            abort_pending: false,
            exit_status: None,
            user_time_ns: 0,
            system_time_ns: 0,
            cpu_state: ArmThreadState64::default(),
            name: String::new(),
            special_ports: BTreeMap::new(),
            workq_worker: None,
            function: 0,
            function_arg: 0,
            start_flags: 0,
            base_priority: 31,
            cur_priority: 31,
            max_priority: 63,
            nice: 0,
            blocked_on: None,
            pending_signals: 0,
            pending_infos: BTreeMap::new(),
            signal_mask: 0,
            no_sigmask: false,
        }
    }

    pub fn new_mach(task_pid: i32, port: u32) -> Self {
        let mut r = Self::new_main(task_pid);
        r.tid = 0;
        r.origin = ThreadOrigin::Mach;
        r.port = port;
        r.suspend_count = 1;
        r.run_state = ThreadRunState::Stopped;
        r.started = false;
        r.tag = 0;
        r
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_pthread(
        task_pid: i32,
        port: u32,
        pthread: u64,
        tsd_base: u64,
        stack: u64,
        function: u64,
        function_arg: u64,
        flags: u32,
        suspended: bool,
    ) -> Self {
        let mut r = Self::new_main(task_pid);
        r.tid = 0;
        r.origin = ThreadOrigin::Pthread;
        r.port = port;
        r.pthread = pthread;
        r.cthread_self = tsd_base;
        r.stack = stack;
        r.function = function;
        r.function_arg = function_arg;
        r.start_flags = flags;
        r.started = true;
        r.tag = THREAD_TAG_PTHREAD;
        r.suspend_count = if suspended { 1 } else { 0 };
        r.run_state = if suspended {
            ThreadRunState::Stopped
        } else {
            ThreadRunState::Running
        };
        r
    }

    pub fn new_workqueue(task_pid: i32, port: u32, qos: u8, worker_id: u64) -> Self {
        let mut r = Self::new_main(task_pid);
        r.tid = 0;
        r.origin = ThreadOrigin::Workqueue;
        r.port = port;
        r.qos = qos;
        r.started = true;
        r.tag = THREAD_TAG_WORKQUEUE;
        r.run_state = ThreadRunState::Running;
        r.workq_worker = Some(worker_id);
        r
    }

    pub fn is_active(&self) -> bool {
        !self.terminated
    }

    pub fn effective_run_state(&self) -> ThreadRunState {
        if self.terminated {
            ThreadRunState::Halted
        } else if self.suspend_count > 0 {
            ThreadRunState::Stopped
        } else {
            self.run_state
        }
    }

    /// Mark the thread as terminated and return whether it was active.
    pub fn terminate(&mut self, status: i32) -> bool {
        if self.terminated {
            return false;
        }
        self.terminated = true;
        self.run_state = ThreadRunState::Halted;
        self.exit_status.get_or_insert(status);
        true
    }

    /// `thread_basic_info` (10 words, 40 bytes).
    pub fn basic_info_words(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(THREAD_BASIC_INFO_COUNT as usize);
        push_time_value(&mut out, self.user_time_ns);
        push_time_value(&mut out, self.system_time_ns);
        out.push(0); // cpu_usage
        out.push(if self.timeshare {
            POLICY_TIMESHARE as u32
        } else {
            POLICY_RR as u32
        });
        out.push(self.effective_run_state().as_i32() as u32);
        out.push(0); // flags: not swapped/idle
        out.push(self.suspend_count.max(0) as u32);
        out.push(0); // sleep_time
        out
    }

    /// `thread_identifier_info` (6 words: tid, thread_handle, dispatch_qaddr).
    pub fn identifier_info_words(&self, dispatch_queue_offset: u64) -> Vec<u32> {
        let handle = self.cthread_self;
        let dq = if handle == 0 {
            0
        } else {
            handle.wrapping_add(dispatch_queue_offset)
        };
        let mut out = Vec::with_capacity(THREAD_IDENTIFIER_INFO_COUNT as usize);
        push_u64_words(&mut out, self.tid);
        push_u64_words(&mut out, handle);
        push_u64_words(&mut out, dq);
        out
    }

    /// `thread_extended_info` (28 words, 112 bytes).
    pub fn extended_info_words(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(THREAD_EXTENDED_INFO_COUNT as usize);
        push_u64_words(&mut out, self.user_time_ns);
        push_u64_words(&mut out, self.system_time_ns);
        out.push(0); // pth_cpu_usage
        out.push(if self.timeshare {
            POLICY_TIMESHARE as u32
        } else {
            POLICY_RR as u32
        });
        out.push(self.effective_run_state().as_i32() as u32);
        out.push(0); // pth_flags
        out.push(0); // pth_sleep_time
        out.push(self.cur_priority as u32);
        out.push(self.base_priority as u32);
        out.push(self.max_priority as u32);
        let mut name = [0u8; 64];
        let bytes = self.name.as_bytes();
        let n = bytes.len().min(63);
        name[..n].copy_from_slice(&bytes[..n]);
        let (chunks, _) = name.as_chunks::<4>();
        for chunk in chunks {
            out.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
        out
    }

    /// Hook for the runtime to convert the record into JIT execution state.
    pub fn to_guest_state(&self) -> GuestState {
        self.cpu_state.to_guest_state()
    }

    pub fn from_guest_state(&mut self, state: &GuestState) {
        self.cpu_state = ArmThreadState64::from_guest_state(state);
    }
}

fn push_time_value(out: &mut Vec<u32>, ns: u64) {
    let sec = (ns / 1_000_000_000) as u32;
    let usec = ((ns % 1_000_000_000) / 1_000) as u32;
    out.push(sec);
    out.push(usec);
}

fn push_u64_words(out: &mut Vec<u32>, value: u64) {
    out.push(value as u32);
    out.push((value >> 32) as u32);
}

/// Per-process thread table.
#[derive(Debug, Clone)]
pub struct ThreadTable {
    pub current_tid: u64,
    pub next_tid: u64,
    pub registration: PthreadRegistrationInfo,
    pub max_threads: usize,
    records: BTreeMap<u64, ThreadRecord>,
    port_index: BTreeMap<u32, u64>,
}

impl ThreadTable {
    pub fn new(task_pid: i32) -> Self {
        let main = ThreadRecord::new_main(task_pid);
        let mut records = BTreeMap::new();
        let mut port_index = BTreeMap::new();
        port_index.insert(main.port, main.tid);
        records.insert(main.tid, main);
        Self {
            current_tid: 1,
            next_tid: 2,
            registration: PthreadRegistrationInfo::default(),
            max_threads: 512,
            records,
            port_index,
        }
    }

    pub fn update_task_pid(&mut self, pid: i32) {
        for record in self.records.values_mut() {
            record.task_pid = pid;
        }
    }

    pub fn current(&self) -> &ThreadRecord {
        self.records
            .get(&self.current_tid)
            .expect("current thread record must exist")
    }

    pub fn current_mut(&mut self) -> &mut ThreadRecord {
        let tid = self.current_tid;
        self.records
            .get_mut(&tid)
            .expect("current thread record must exist")
    }

    pub fn current_tid(&self) -> u64 {
        self.current_tid
    }

    /// Selects an existing active thread as the kernel's current thread.
    /// The runtime calls this when it begins executing a different guest
    /// thread; syscalls use it to resolve self-identifying operations.
    pub fn set_current_tid(&mut self, tid: u64) -> bool {
        if self.records.get(&tid).is_some_and(ThreadRecord::is_active) {
            self.current_tid = tid;
            true
        } else {
            false
        }
    }

    pub fn record(&self, tid: u64) -> Option<&ThreadRecord> {
        self.records.get(&tid)
    }

    pub fn record_mut(&mut self, tid: u64) -> Option<&mut ThreadRecord> {
        self.records.get_mut(&tid)
    }

    pub fn tid_by_port(&self, port: u32) -> Option<u64> {
        self.port_index.get(&port).copied()
    }

    pub fn record_by_port(&self, port: u32) -> Option<&ThreadRecord> {
        let tid = self.port_index.get(&port)?;
        self.records.get(tid)
    }

    pub fn record_by_port_mut(&mut self, port: u32) -> Option<&mut ThreadRecord> {
        let tid = *self.port_index.get(&port)?;
        self.records.get_mut(&tid)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn live_count(&self) -> usize {
        self.records.values().filter(|r| r.is_active()).count()
    }

    pub fn records(&self) -> impl Iterator<Item = &ThreadRecord> {
        self.records.values()
    }

    pub fn records_mut(&mut self) -> impl Iterator<Item = &mut ThreadRecord> {
        self.records.values_mut()
    }

    pub fn thread_ids(&self) -> Vec<u64> {
        self.records.keys().copied().collect()
    }

    /// Inserts a new thread record, allocating its tid. Returns `None` when
    /// the task thread limit is reached.
    pub fn insert(&mut self, mut record: ThreadRecord) -> Option<u64> {
        if self.live_count() >= self.max_threads {
            return None;
        }
        let tid = self.next_tid;
        self.next_tid = self.next_tid.saturating_add(1).max(2);
        record.tid = tid;
        if record.port != 0 && record.port != MACH_PORT_NULL {
            self.port_index.insert(record.port, tid);
        }
        self.records.insert(tid, record);
        Some(tid)
    }

    /// Registers the thread's port name mapping (used when ports are
    /// allocated after the record is inserted).
    pub fn register_port(&mut self, tid: u64, port: u32) {
        if let Some(record) = self.records.get_mut(&tid) {
            record.port = port;
            self.port_index.insert(port, tid);
        }
    }

    pub fn set_current_tsd_base(&mut self, value: u64) {
        let reg = &self.registration;
        let offset = if reg.registered && reg.tsd_offset != 0 {
            Some(reg.tsd_offset as u64)
        } else {
            None
        };
        let current = self.current_mut();
        current.cthread_self = value;
        if current.pthread == 0
            && let Some(off) = offset
            && value >= off
        {
            current.pthread = value - off;
        }
    }

    pub fn dispatch_queue_offset(&self) -> u64 {
        if self.registration.registered {
            self.registration.dispatchqueue_offset
        } else {
            0
        }
    }

    pub fn mark_current_terminated(&mut self, status: i32) -> bool {
        let tid = self.current_tid;
        match self.records.get_mut(&tid) {
            Some(record) => record.terminate(status),
            None => false,
        }
    }
}

/// Convert a thread priority (`pthread_priority_t`) to a QoS tier.
/// Matches libpthread's `_pthread_priority_thread_qos`: bits 8..13 are a
/// one-hot class mask and ffs() yields the tier (1..6).
pub fn priority_thread_qos(priority: u64) -> u8 {
    if priority
        & (PTHREAD_PRIORITY_SCHED_PRI_FLAG as u64 | PTHREAD_PRIORITY_EVENT_MANAGER_FLAG as u64)
        != 0
    {
        return THREAD_QOS_UNSPECIFIED;
    }
    let bits = ((priority as u32) & PTHREAD_PRIORITY_VALID_QOS_CLASS_MASK)
        >> PTHREAD_PRIORITY_QOS_CLASS_SHIFT;
    if bits == 0 {
        THREAD_QOS_UNSPECIFIED
    } else {
        (bits.trailing_zeros() + 1) as u8
    }
}

/// Relative priority from a `pthread_priority_t` low byte (libpthread
/// `_pthread_priority_relpri`).
pub fn priority_relpri(priority: u64) -> i32 {
    if priority_thread_qos(priority) == THREAD_QOS_UNSPECIFIED {
        return 0;
    }
    i32::from((priority as u8) as i8) + 1
}

/// Encodes a thread QoS/relprio as a `pthread_priority_t`.
pub fn make_priority_from_qos(qos: u8, relpri: i32, flags: u32) -> u32 {
    let mut pp = flags & PTHREAD_PRIORITY_FLAGS_MASK;
    if qos != 0 && qos < THREAD_QOS_LAST {
        pp |= 1u32 << (PTHREAD_PRIORITY_QOS_CLASS_SHIFT + u32::from(qos) - 1);
        pp |= ((relpri as u8).wrapping_sub(1)) as u32 & PTHREAD_PRIORITY_PRIORITY_MASK;
    }
    pp
}

impl crate::Kernel {
    /// Drains pending kernel-to-runtime thread creation/exit notifications.
    pub fn drain_thread_events(&mut self) -> Vec<ThreadEvent> {
        std::mem::take(&mut self.pending_thread_events)
    }

    /// Returns pending thread events without consuming them (tests/diagnostics).
    pub fn pending_thread_events(&self) -> &[ThreadEvent] {
        &self.pending_thread_events
    }

    pub(crate) fn push_thread_event(&mut self, event: ThreadEvent) {
        self.pending_thread_events.push(event);
    }
}
