//! BSD thread and workqueue syscalls (BSD 360/361/366/367/368/332/333).
//!
//! The handlers keep [`crate::threads::ThreadTable`] and
//! [`crate::workqueue::Workqueue`] up to date and mirror the current thread's
//! identity into the legacy `Kernel::thread` field so pre-existing callers
//! continue to work. Real guest thread scheduling is left to the runtime via
//! [`Kernel::switch_current_thread`] and the stored CPU state.

use macsandbox_arch::GuestState;

use crate::Kernel;
use crate::abi::*;
use crate::ports::{PortKind, THREAD_SELF_PORT};
use crate::syscalls::{return_error, return_value};
use crate::thread::PthreadRegistration;
use crate::threads::{
    ArmThreadState64, PthreadRegistrationInfo, THREAD_TAG_WORKQUEUE, ThreadRecord,
    make_priority_from_qos, priority_relpri, priority_thread_qos,
};
use crate::workqueue::{
    WQ_KEVENT_LIST_BYTES, WorkqReturnOutcome, WorkqWorkerKind, WorkqWorkerState,
};

/// Size of `struct _pthread_registration_data` (packed).
const PTHREAD_REGISTRATION_DATA_SIZE: usize = 56;
/// `MAX_PTHREAD_SIZE` in libpthread.
const MAX_PTHREAD_SIZE: u32 = 64 * 1024;

fn align_down(value: u64, align: u64) -> u64 {
    value & !(align - 1)
}

fn align_up(value: u64, align: u64) -> u64 {
    value.saturating_add(align - 1) & !(align - 1)
}

impl Kernel {
    fn sync_legacy_thread_identity(&mut self) {
        let current = self.threads.current();
        self.thread.thread_id = current.tid;
        self.thread.cthread_self = current.cthread_self;
        self.thread.cancel_pending = current.cancel_pending;
    }

    /// Switches the kernel's notion of the current thread and mirrors its
    /// identity into the legacy per-thread fields. Runtime hook for a future
    /// guest scheduler; returns false if the thread does not exist or has
    /// terminated.
    pub fn switch_current_thread(&mut self, tid: u64) -> bool {
        let old_tid = self.threads.current_tid();
        if old_tid != tid {
            self.stash_current_thread_signal_state();
        }
        if !self.threads.set_current_tid(tid) {
            return false;
        }
        self.sync_legacy_thread_identity();
        if old_tid != tid {
            self.load_thread_signal_state(tid);
        }
        true
    }

    /// Looks up the thread owning a Mach thread port name.
    pub fn thread_id_for_port(&self, port: u32) -> Option<u64> {
        if port == MACH_PORT_NULL || port == MACH_PORT_DEAD {
            return None;
        }
        let is_thread_port = port == THREAD_SELF_PORT
            || (self.ports.kind(port) == Some(PortKind::Thread) && self.ports.is_valid(port));
        if !is_thread_port {
            return None;
        }
        self.threads.tid_by_port(port)
    }

    /// Looks up a thread record by its Mach port name.
    pub fn thread_for_port(&self, port: u32) -> Option<&ThreadRecord> {
        let tid = self.thread_id_for_port(port)?;
        self.threads.record(tid)
    }

    /// Core of `bsdthread_register` (366). Supports both the modern
    /// `_pthread_registration_data` ABI (a copy-in/copy-out struct whose
    /// `version == size`) and the historical raw-argument form.
    pub(crate) fn handle_bsdthread_register(&mut self, state: &mut GuestState) {
        let threadstart = state.x[0];
        let wqthread = state.x[1];
        let arg2 = state.x[2];
        let arg3 = state.x[3];
        let arg4 = state.x[4];
        let arg5 = state.x[5];
        let arg6 = state.x[6];

        // XNU rejects a second registration in the same process.
        if self.threads.registration.registered || self.thread.pthread_registered {
            return_error(state, EINVAL);
            return;
        }

        let modern = arg3 != 0
            && arg4 >= 8
            && self
                .memory
                .read_u64(arg3)
                .is_some_and(|version| version == arg4);

        if !modern {
            let flags = arg2 as u32;
            let dispatchqueue_offset = arg5 as u32;
            let tsd_offset = arg6 as u32;
            let reg = PthreadRegistrationInfo::legacy(
                threadstart,
                wqthread,
                flags,
                arg3,
                arg4,
                dispatchqueue_offset,
                tsd_offset,
            );
            self.threads.registration = reg;
            self.thread.pthread = PthreadRegistration {
                threadstart,
                wqthread,
                flags,
                stack_addr_hint: arg3,
                targetconc_ptr: arg4,
                dispatchqueue_offset,
                tsd_offset,
            };
            self.thread.pthread_registered = true;
            return_value(state, 0);
            return;
        }

        // Modern form: x2 is PTHREAD_SIZE (passed through as `flags` by the
        // syscall table), x3 points at _pthread_registration_data and x4 is
        // its size.
        let pthsize_u = arg2 as u32;
        if arg2 > u64::from(MAX_PTHREAD_SIZE) {
            return_error(state, EINVAL);
            return;
        }
        let data_size = arg4;
        if data_size < 8 {
            return_error(state, EINVAL);
            return;
        }
        let copy_len = (data_size as usize).min(PTHREAD_REGISTRATION_DATA_SIZE);
        let Some(bytes) = self.memory.read_bytes(arg3, copy_len) else {
            return_error(state, EFAULT);
            return;
        };
        let mut data = [0u8; PTHREAD_REGISTRATION_DATA_SIZE];
        data[..copy_len].copy_from_slice(bytes);
        let version = u64::from_le_bytes(data[0..8].try_into().expect("8 bytes"));
        if version != data_size {
            return_error(state, EINVAL);
            return;
        }
        let mut dispatch_queue_offset =
            u64::from_le_bytes(data[8..16].try_into().expect("8 bytes"));
        let mut tsd_offset = u32::from_le_bytes(data[24..28].try_into().expect("4 bytes"));
        let mut return_to_kernel_offset =
            u32::from_le_bytes(data[28..32].try_into().expect("4 bytes"));
        let mut mach_thread_self_offset =
            u32::from_le_bytes(data[32..36].try_into().expect("4 bytes"));
        let joinable_offset_bits = u32::from_le_bytes(data[48..52].try_into().expect("4 bytes"));
        let mut wq_quantum_expiry_offset =
            u32::from_le_bytes(data[52..56].try_into().expect("4 bytes"));

        let max_tsd_offset = if pthsize_u >= 8 && tsd_offset <= pthsize_u - 8 {
            (pthsize_u - 8) - tsd_offset
        } else {
            tsd_offset = 0;
            0
        };
        if dispatch_queue_offset > u64::from(max_tsd_offset) {
            dispatch_queue_offset = 0;
        }
        if return_to_kernel_offset > max_tsd_offset {
            return_to_kernel_offset = 0;
        }
        if mach_thread_self_offset > max_tsd_offset {
            mach_thread_self_offset = 0;
        }
        if wq_quantum_expiry_offset > max_tsd_offset {
            wq_quantum_expiry_offset = 0;
        }

        let stack_addr_hint = align_down(
            if self.usrstack != 0 {
                self.usrstack
            } else {
                DEFAULT_USRSTACK
            },
            GUEST_PAGE_SIZE,
        )
        .max(GUEST_PAGE_SIZE);

        // XNU promotes a thread with unspecified QoS to legacy on
        // registration and reports that through main_qos.
        if self.threads.current().qos == THREAD_QOS_UNSPECIFIED {
            let current = self.threads.current_mut();
            current.qos = THREAD_QOS_LEGACY;
            current.qos_importance = 0;
        }
        let main_qos = make_priority_from_qos(THREAD_QOS_LEGACY, 0, 0) as u64;

        let mut out = data;
        out[0..8].copy_from_slice(&(PTHREAD_REGISTRATION_DATA_SIZE as u64).to_le_bytes());
        out[8..16].copy_from_slice(&dispatch_queue_offset.to_le_bytes());
        out[16..24].copy_from_slice(&main_qos.to_le_bytes());
        out[24..28].copy_from_slice(&tsd_offset.to_le_bytes());
        out[28..32].copy_from_slice(&return_to_kernel_offset.to_le_bytes());
        out[32..36].copy_from_slice(&mach_thread_self_offset.to_le_bytes());
        out[36..44].copy_from_slice(&stack_addr_hint.to_le_bytes());
        out[44..48].copy_from_slice(&0u32.to_le_bytes());
        out[48..52].copy_from_slice(&joinable_offset_bits.to_le_bytes());
        out[52..56].copy_from_slice(&wq_quantum_expiry_offset.to_le_bytes());
        if !self.memory.write_bytes(arg3, &out[..copy_len]) {
            return_error(state, EFAULT);
            return;
        }

        self.threads.registration = PthreadRegistrationInfo {
            registered: true,
            threadstart,
            wqthread,
            flags: pthsize_u,
            stack_addr_hint,
            targetconc_ptr: data_size,
            dispatchqueue_offset: dispatch_queue_offset,
            tsd_offset,
            pthsize: pthsize_u,
            return_to_kernel_offset,
            mach_thread_self_offset,
            wq_quantum_expiry_offset,
            joinable_offset_bits,
            modern: true,
        };
        self.thread.pthread = PthreadRegistration {
            threadstart,
            wqthread,
            flags: pthsize_u,
            stack_addr_hint,
            targetconc_ptr: data_size,
            dispatchqueue_offset: dispatch_queue_offset as u32,
            tsd_offset,
        };
        self.thread.pthread_registered = true;
        return_value(state, u64::from(PTHREAD_FEATURE_SUPPORTED));
    }

    /// `bsdthread_create` (360):
    /// `(func, func_arg, stack, pthread, flags) -> pthread` on success.
    pub(crate) fn handle_bsdthread_create(&mut self, state: &mut GuestState) {
        let func = state.x[0];
        let func_arg = state.x[1];
        let stack = state.x[2];
        let pthread = state.x[3];
        let flags = state.x[4] as u32;

        if !self.threads.registration.registered && !self.thread.pthread_registered {
            return_error(state, EINVAL);
            return;
        }
        if flags & PTHREAD_START_CUSTOM == 0 {
            return_error(state, EINVAL);
            return;
        }

        let mut qos = THREAD_QOS_UNSPECIFIED;
        let mut qos_importance = 0i32;
        if flags & PTHREAD_START_SETSCHED != 0 {
            // Legacy scheduling parameters: allowed, accepted as timeshare
            // unless a later policy call changes them.
        } else if flags & PTHREAD_START_QOSCLASS != 0 {
            let priority = u64::from(flags & PTHREAD_START_QOSCLASS_MASK);
            let tier = priority_thread_qos(priority);
            let relpri = priority_relpri(priority);
            if tier == THREAD_QOS_UNSPECIFIED
                || tier >= THREAD_QOS_LAST
                || !(THREAD_QOS_MIN_TIER_IMPORTANCE..=0).contains(&relpri)
            {
                return_error(state, EINVAL);
                return;
            }
            qos = tier;
            qos_importance = relpri;
        }

        if self.threads.live_count() >= self.threads.max_threads {
            return_error(state, ENOMEM);
            return;
        }

        let reg = self.threads.registration.clone();
        let tsd_base = if reg.tsd_offset != 0 {
            pthread.wrapping_add(u64::from(reg.tsd_offset))
        } else {
            0
        };
        let mut flags_after = flags & !PTHREAD_START_SUSPENDED;
        if tsd_base != 0 {
            flags_after |= PTHREAD_START_TSD_BASE_SET;
        }
        let suspended = flags & PTHREAD_START_SUSPENDED != 0;

        let port = self.ports.allocate_send_right(PortKind::Thread);
        let mut record = ThreadRecord::new_pthread(
            self.pid,
            port,
            pthread,
            tsd_base,
            stack,
            func,
            func_arg,
            flags_after,
            suspended,
        );
        record.qos = qos;
        record.qos_importance = qos_importance;
        record.stack_bottom = stack;
        let mut cpu = ArmThreadState64 {
            pc: reg.threadstart,
            sp: stack,
            ..Default::default()
        };
        cpu.x[0] = pthread;
        cpu.x[1] = u64::from(port);
        cpu.x[2] = func;
        cpu.x[3] = func_arg;
        cpu.x[4] = stack;
        cpu.x[5] = u64::from(flags_after);
        record.cpu_state = cpu;

        // Publish the Mach thread port into the new pthread's TSD
        // (slot __TSD_MACH_THREAD_SELF, relative to the TSD base).
        if tsd_base != 0 && reg.mach_thread_self_offset != 0 {
            let addr = tsd_base.wrapping_add(u64::from(reg.mach_thread_self_offset));
            if !self.memory.write_u64(addr, u64::from(port)) {
                self.ports.deallocate(port);
                return_error(state, EFAULT);
                return;
            }
        }

        let Some(tid) = self.threads.insert(record) else {
            self.ports.deallocate(port);
            return_error(state, ENOMEM);
            return;
        };
        self.push_thread_event(crate::threads::ThreadEvent::Create { tid });
        return_value(state, pthread);
    }

    /// `bsdthread_terminate` (361):
    /// `(stackaddr, freesize, port, sema_or_ulock)`.
    ///
    /// The current thread is marked halted; the runtime observes
    /// `ThreadTable::current().terminated` (and workqueue worker state) to
    /// schedule the next thread or leave the process. In the single-threaded
    /// execution model the syscall returns 0 rather than blocking.
    pub(crate) fn handle_bsdthread_terminate(&mut self, state: &mut GuestState) {
        let stackaddr = state.x[0];
        let freesize = state.x[1];
        let port = state.x[2] as u32;
        let _sema_or_ulock = state.x[3] as u32;
        let tid = self.threads.current_tid();

        // Free the thread stack when it corresponds to a whole guest mapping.
        // The main stack is left in place, matching XNU which only marks it
        // reusable/protected, not deallocated.
        if stackaddr != 0 && freesize != 0 {
            let start = align_down(stackaddr, GUEST_PAGE_SIZE);
            let size = align_up(freesize, GUEST_PAGE_SIZE);
            let is_main_stack = tid == 1
                && stackaddr <= self.usrstack
                && self.usrstack.saturating_sub(size) <= stackaddr;
            if !is_main_stack
                && let Some((region_start, region_len)) = self.memory.region_containing(start)
                && region_start == start
                && size >= region_len
            {
                let _ = self.memory.unmap(region_start, region_len as usize);
            }
        }

        let worker_id = self
            .threads
            .record(tid)
            .and_then(|record| record.workq_worker);
        let own_port = self.threads.record(tid).map(|record| record.port);
        let was_active = self.threads.mark_current_terminated(0);
        if was_active {
            self.push_thread_event(crate::threads::ThreadEvent::Exit { tid, status: 0 });
        }
        if let Some(wid) = worker_id {
            self.workqueue.worker_terminate(wid);
            self.sync_workqueue_workers();
        }
        // Deallocate an explicitly passed port, and this thread's own
        // synthetic Mach thread port (leaving the pinned main self port).
        if port != MACH_PORT_NULL && port != THREAD_SELF_PORT && self.ports.is_valid(port) {
            let _ = self.ports.deallocate(port);
        }
        if let Some(own) = own_port
            && own != port
            && own != MACH_PORT_NULL
            && own != THREAD_SELF_PORT
            && self.ports.is_valid(own)
        {
            let _ = self.ports.deallocate(own);
        }
        self.sync_legacy_thread_identity();
        return_value(state, 0);
    }

    /// `__pthread_markcancel` (332): `(int thread_port)`.
    pub(crate) fn handle_pthread_markcancel(&mut self, state: &mut GuestState) {
        let port = state.x[0] as u32;
        let Some(tid) = self.thread_id_for_port(port) else {
            return_error(state, ESRCH);
            return;
        };
        if let Some(record) = self.threads.record_mut(tid)
            && !(record.cancel_pending || record.canceled)
        {
            record.cancel_pending = true;
            if !record.cancel_disabled {
                record.abort_pending = true;
            }
        }
        if tid == self.threads.current_tid() {
            self.sync_legacy_thread_identity();
        }
        return_value(state, 0);
    }

    /// `__pthread_canceled` (333): `(int action)`.
    /// action 0 consumes a pending cancellation, 1 enables, 2 disables.
    pub(crate) fn handle_pthread_canceled(&mut self, state: &mut GuestState) {
        let action = state.x[0] as i32;
        let tid = self.threads.current_tid();
        let result = match self.threads.record_mut(tid) {
            Some(record) => match action {
                1 => {
                    record.cancel_disabled = false;
                    0
                }
                2 => {
                    record.cancel_disabled = true;
                    0
                }
                0 => {
                    if !record.cancel_disabled && record.cancel_pending && !record.canceled {
                        record.cancel_pending = false;
                        record.canceled = true;
                        record.abort_pending = false;
                        0
                    } else {
                        EINVAL
                    }
                }
                _ => EINVAL,
            },
            None => EINVAL,
        };
        self.sync_legacy_thread_identity();
        if result == 0 {
            return_value(state, 0);
        } else {
            return_error(state, result);
        }
    }

    /// `workq_open` (367): requires prior `bsdthread_register`.
    pub(crate) fn handle_workq_open(&mut self, state: &mut GuestState) {
        if !self.threads.registration.registered && !self.thread.pthread_registered {
            return_error(state, EINVAL);
            return;
        }
        self.workqueue.open();
        return_value(state, 0);
    }

    /// `workq_kernreturn` (368):
    /// `(options, item, affinity, prio)`.
    pub(crate) fn handle_workq_kernreturn(&mut self, state: &mut GuestState) {
        let options = state.x[0] as u32;
        let item = state.x[1];
        let affinity = state.x[2] as u32 as i32;
        let prio = state.x[3] as u32 as i32;

        if !self.threads.registration.registered && !self.thread.pthread_registered {
            return_error(state, EINVAL);
            return;
        }

        match options {
            WQOPS_QUEUE_NEWSPISUPP => {
                self.workqueue.dispatchqueue_serialno_offset = i64::from(affinity) as u64;
                self.workqueue.kevent_supported = (prio & 0x1) != 0;
                return_value(state, 0);
            }
            WQOPS_QUEUE_REQTHREADS | WQOPS_QUEUE_REQTHREADS2 => {
                if !self.workqueue.opened {
                    return_error(state, EINVAL);
                    return;
                }
                let cooperative = options == WQOPS_QUEUE_REQTHREADS2;
                let count = affinity as u32;
                let priority = prio as u32;
                let overcommit = priority & PTHREAD_PRIORITY_OVERCOMMIT_FLAG != 0;
                let kind = if cooperative {
                    if count > 1 {
                        return_error(state, ENOTSUP);
                        return;
                    }
                    if overcommit {
                        return_error(state, EINVAL);
                        return;
                    }
                    WorkqWorkerKind::Cooperative
                } else if overcommit {
                    WorkqWorkerKind::Overcommit
                } else {
                    WorkqWorkerKind::Constrained
                };
                let qos = priority_thread_qos(u64::from(priority));
                if qos == THREAD_QOS_UNSPECIFIED || !crate::workqueue::valid_workq_qos(qos) {
                    return_error(state, EINVAL);
                    return;
                }
                match self
                    .workqueue
                    .request_worker(kind, qos, count, false, false, false)
                {
                    Ok(()) => {
                        self.sync_workqueue_workers();
                        return_value(state, 0);
                    }
                    Err(errno) => return_error(state, errno),
                }
            }
            WQOPS_SET_EVENT_MANAGER_PRIORITY => {
                // libpthread passes the priority in `affinity` (arg2).
                match self.workqueue.set_event_manager_priority(affinity as u32) {
                    Ok(()) => return_value(state, 0),
                    Err(errno) => return_error(state, errno),
                }
            }
            WQOPS_THREAD_RETURN | WQOPS_THREAD_KEVENT_RETURN | WQOPS_THREAD_WORKLOOP_RETURN => {
                if crate::syscalls::trace_detail_enabled() {
                    crate::syscalls::trace_detail(format_args!(
                        "workq_return tid={} options={:#x} item={:#x} affinity={:#x} prio={:#x}",
                        self.threads.current_tid(), options, item, affinity, prio
                    ));
                }
                if !self.workqueue.opened {
                    return_error(state, EINVAL);
                    return;
                }
                let tid = self.threads.current_tid();
                let Some(record) = self.threads.record(tid) else {
                    return_error(state, EINVAL);
                    return;
                };
                if record.terminated || record.tag & THREAD_TAG_WORKQUEUE == 0 {
                    return_error(state, EINVAL);
                    return;
                }
                let Some(worker_id) = self.workqueue.worker_id_for_tid(tid) else {
                    return_error(state, EINVAL);
                    return;
                };
                if options == WQOPS_THREAD_WORKLOOP_RETURN {
                    let workloop_id = self
                        .workqueue
                        .worker(worker_id)
                        .map(|w| w.workloop_id)
                        .unwrap_or(0);
                    if workloop_id != 0 {
                        if item != 0 && affinity > 0 {
                            let _ = self.apply_workloop_return_changes(
                                workloop_id,
                                item,
                                affinity,
                            );
                        }
                        if self.workloop_has_ready_events(workloop_id)
                            && self.blocking_enabled
                            && self.resume_workqueue_worker_state(tid, worker_id, state)
                        {
                            // Same worker keeps servicing the workloop with the
                            // next ready eventlist, like XNU's stack-events path.
                            return;
                        }
                    }
                }
                let outcome = self
                    .workqueue
                    .return_worker(worker_id, options, item, affinity);
                match outcome {
                    Ok(WorkqReturnOutcome::Rebound { .. }) => {
                        self.sync_workqueue_workers();
                        if !self.blocking_enabled
                            || !self.resume_workqueue_worker_state(tid, worker_id, state)
                        {
                            return_value(state, 0);
                        }
                    }
                    Ok(WorkqReturnOutcome::Parked) => {
                        self.sync_workqueue_workers();
                        if self.blocking_enabled
                            && self.request_block(
                                crate::wait::WaitKind::WorkqPark,
                                None,
                                crate::wait::WaitContext::WorkqPark { worker_id },
                            )
                        {
                            return;
                        }
                        return_value(state, 0);
                    }
                    Err(errno) => return_error(state, errno),
                }
            }
            WQOPS_SHOULD_NARROW => {
                if !self.workqueue.opened {
                    return_error(state, EINVAL);
                    return;
                }
                let tid = self.threads.current_tid();
                let Some(record) = self.threads.record(tid) else {
                    return_error(state, EINVAL);
                    return;
                };
                if record.terminated || record.tag & THREAD_TAG_WORKQUEUE == 0 {
                    return_error(state, EINVAL);
                    return;
                }
                let Some(worker_id) = self.workqueue.worker_id_for_tid(tid) else {
                    return_error(state, EINVAL);
                    return;
                };
                // libpthread passes the priority to test in `affinity` (arg2).
                match self.workqueue.should_narrow(worker_id, affinity as u32) {
                    Ok(narrow) => return_value(state, u64::from(narrow)),
                    Err(errno) => return_error(state, errno),
                }
            }
            WQOPS_SETUP_DISPATCH => {
                // struct workq_dispatch_config (packed, 24 bytes).
                let copy_len = if affinity < 0 {
                    24usize
                } else {
                    (affinity as usize).min(24)
                };
                let mut cfg = [0u8; 24];
                if copy_len > 0 {
                    if item == 0 || !self.memory.is_mapped(item, copy_len) {
                        return_error(state, EFAULT);
                        return;
                    }
                    let Some(bytes) = self.memory.read_bytes(item, copy_len) else {
                        return_error(state, EFAULT);
                        return;
                    };
                    cfg[..copy_len].copy_from_slice(bytes);
                }
                let version = u32::from_le_bytes(cfg[0..4].try_into().expect("4 bytes"));
                let flags = u32::from_le_bytes(cfg[4..8].try_into().expect("4 bytes"));
                let serialno = u64::from_le_bytes(cfg[8..16].try_into().expect("8 bytes"));
                let label = u64::from_le_bytes(cfg[16..24].try_into().expect("8 bytes"));
                if flags != 0 || version < 1 {
                    return_error(state, ENOTSUP);
                    return;
                }
                self.workqueue.dispatchqueue_serialno_offset = serialno;
                if version >= 2 {
                    self.workqueue.dispatchqueue_label_offset = label;
                }
                return_value(state, 0);
            }
            _ => return_error(state, EINVAL),
        }
    }

    // -- workqueue <-> thread table integration -----------------------------

    /// Runtime hook: materializes a real guest stack, `pthread_t` and starting
    /// register state for a workqueue worker record that
    /// [`Self::sync_workqueue_workers`] published with only bookkeeping.
    ///
    /// Returns false if the record is missing, registration lacks a `wqthread`
    /// entry point, or the guest stack cannot be mapped.
    fn workqueue_launch_state(
        &mut self,
        tid: u64,
        pthread: u64,
        stack_base: u64,
        tsd_base: u64,
        mut upcall_flags: u32,
    ) -> Option<ArmThreadState64> {
        let record = self.threads.record(tid)?.clone();
        let reg = self.threads.registration.clone();
        if (!reg.registered && !self.thread.pthread_registered) || reg.wqthread == 0 {
            return None;
        }
        if tsd_base != 0 && reg.mach_thread_self_offset != 0 {
            let addr = tsd_base.wrapping_add(u64::from(reg.mach_thread_self_offset));
            if !self.memory.write_u64(addr, u64::from(record.port)) {
                return None;
            }
        }
        if tsd_base != 0 {
            upcall_flags |= WQ_FLAG_THREAD_TSD_BASE_SET;
        }
        let worker_id = record.workq_worker;
        let workloop_id = worker_id
            .and_then(|wid| self.workqueue.worker(wid))
            .map(|w| w.workloop_id)
            .unwrap_or(0);
        let kevent_flag = upcall_flags & WQ_FLAG_THREAD_KEVENT != 0;
        let event_list = pthread - WQ_KEVENT_LIST_BYTES as u64;
        let data_buf = event_list - WORKQ_KEVENT_DATA_SIZE as u64;
        let mut nkevents = 0usize;
        let mut stack_top = pthread;
        if kevent_flag {
            let mut data_resid = WORKQ_KEVENT_DATA_SIZE;
            if workloop_id != 0 {
                let id_addr = event_list - 8;
                if !self.memory.write_u64(id_addr, workloop_id) {
                    return None;
                }
                data_resid -= 8;
                nkevents = self.prepare_workloop_worker_events(
                    workloop_id,
                    event_list,
                    data_buf,
                    data_resid,
                    WORKQ_KEVENT_LIST_LEN,
                )?;
            }
            stack_top = (data_buf + data_resid as u64) & !0xF;
        }
        if crate::syscalls::trace_detail_enabled() {
            crate::syscalls::trace_detail(format_args!(
                "wq_launch tid={} worker={:?} wl={:#x} flags={:#x} nkevents={} sp={:#x}",
                tid, worker_id, workloop_id, upcall_flags, nkevents, stack_top
            ));
        }
        let mut cpu = ArmThreadState64 {
            pc: reg.wqthread,
            sp: stack_top,
            ..Default::default()
        };
        // `_pthread_wqthread(self, kport, stack_bottom, keventlist,
        // upcall_flags, nkevents)` ABI (libpthread `workq_setup_thread`).
        cpu.x[0] = pthread;
        cpu.x[1] = u64::from(record.port);
        cpu.x[2] = stack_base;
        cpu.x[3] = if kevent_flag { event_list } else { 0 };
        cpu.x[4] = u64::from(upcall_flags);
        cpu.x[5] = nkevents as u64;
        if let Some(rec) = self.threads.record_mut(tid) {
            rec.start_flags = upcall_flags;
        }
        if let Some(wid) = worker_id
            && let Some(w) = self.workqueue.worker_mut(wid)
        {
            w.upcall_flags = upcall_flags;
        }
        Some(cpu)
    }

    pub(crate) fn resume_workqueue_worker_state(
        &mut self,
        tid: u64,
        worker_id: u64,
        state: &mut GuestState,
    ) -> bool {
        let Some(record) = self.threads.record(tid).cloned() else {
            return false;
        };
        if record.pthread == 0 || record.stack_bottom == 0 {
            return false;
        }
        let upcall_flags = self
            .workqueue
            .worker(worker_id)
            .map(|w| w.upcall_flags)
            .unwrap_or(record.start_flags);
        let Some(cpu) = self.workqueue_launch_state(
            tid,
            record.pthread,
            record.stack_bottom,
            record.cthread_self,
            upcall_flags,
        ) else {
            return false;
        };
        if let Some(rec) = self.threads.record_mut(tid) {
            rec.cpu_state = cpu;
            rec.stack = record.pthread;
        }
        state.pc = cpu.pc;
        state.sp = cpu.sp;
        state.x[..6].copy_from_slice(&cpu.x[..6]);
        state.x[29] = cpu.fp;
        state.x[30] = cpu.lr;
        state.nzcv = cpu.cpsr;
        state.set_carry(false);
        true
    }

    pub fn prepare_workqueue_thread(&mut self, tid: u64) -> bool {
        let Some(record) = self.threads.record(tid).cloned() else {
            return false;
        };
        if record.cpu_state.pc != 0 {
            return true;
        }
        let reg = self.threads.registration.clone();
        if (!reg.registered && !self.thread.pthread_registered) || reg.wqthread == 0 {
            return false;
        }
        const WORKQ_STACK_SIZE: usize = 512 * 1024;
        const WORKQ_GUARD_SIZE: usize = 4096;
        let pthsize_raw = if reg.pthsize != 0 {
            u64::from(reg.pthsize)
        } else {
            0x1000
        };
        let pthsize = pthsize_raw.clamp(0x100, WORKQ_STACK_SIZE as u64) as usize;
        let pthsize_page = (pthsize + 4095) & !4095;
        let map_size = WORKQ_GUARD_SIZE + WORKQ_STACK_SIZE + pthsize_page;
        let map_base = match self.memory.map_anon(map_size, 0) {
            Ok(addr) => addr,
            Err(_) => return false,
        };
        let stack_base = map_base + WORKQ_GUARD_SIZE as u64;
        let pthread = stack_base + WORKQ_STACK_SIZE as u64;
        let tsd_base = if reg.tsd_offset != 0 {
            pthread + u64::from(reg.tsd_offset)
        } else {
            0
        };
        let worker_id = record.workq_worker;
        let upcall_flags = worker_id
            .and_then(|wid| self.workqueue.worker(wid))
            .map(|w| w.upcall_flags)
            .unwrap_or(record.start_flags);
        let Some(cpu) = self.workqueue_launch_state(
            tid,
            pthread,
            stack_base,
            tsd_base,
            upcall_flags,
        ) else {
            let _ = self.memory.unmap(map_base, map_size);
            return false;
        };
        let Some(worker) = self.threads.record_mut(tid) else {
            let _ = self.memory.unmap(map_base, map_size);
            return false;
        };
        worker.pthread = pthread;
        worker.cthread_self = tsd_base;
        worker.stack = pthread;
        worker.stack_bottom = stack_base;
        worker.stack_size = WORKQ_STACK_SIZE as u64;
        worker.cpu_state = cpu;
        if let Some(wid) = worker_id {
            self.workqueue
                .set_worker_stack(wid, pthread, pthread, stack_base);
        }
        true
    }

    /// Publishes new workers as thread records/ports and mirrors worker state
    /// into existing thread records (and vice versa for worker termination).
    pub fn sync_workqueue_workers(&mut self) {
        for _ in 0..32 {
            let mut changed = false;

            let new_workers: Vec<(u64, u8, u32)> = self
                .workqueue
                .workers
                .values()
                .filter(|w| w.tid == 0 && w.state != WorkqWorkerState::Terminated)
                .map(|w| (w.id, w.qos, w.upcall_flags))
                .collect();
            for (wid, qos, flags) in new_workers {
                let port = self.ports.allocate_send_right(PortKind::Thread);
                let mut record = ThreadRecord::new_workqueue(self.pid, port, qos, wid);
                record.start_flags = flags;
                if let Some(w) = self.workqueue.workers.get(&wid) {
                    record.run_state = match w.state {
                        WorkqWorkerState::Parked | WorkqWorkerState::Blocked => {
                            crate::threads::ThreadRunState::Waiting
                        }
                        WorkqWorkerState::Runnable => crate::threads::ThreadRunState::Running,
                        WorkqWorkerState::Terminated => crate::threads::ThreadRunState::Halted,
                    };
                }
                if let Some(tid) = self.threads.insert(record) {
                    if let Some(w) = self.workqueue.workers.get_mut(&wid) {
                        w.tid = tid;
                        w.port = port;
                    }
                    self.push_thread_event(crate::threads::ThreadEvent::Create { tid });
                    changed = true;
                } else {
                    let _ = self.ports.deallocate(port);
                    self.workqueue.worker_terminate(wid);
                    changed = true;
                }
            }

            let dead_workers: Vec<u64> = self
                .workqueue
                .workers
                .values()
                .filter(|w| {
                    w.tid != 0
                        && w.state != WorkqWorkerState::Terminated
                        && self
                            .threads
                            .record(w.tid)
                            .is_some_and(|record| record.terminated)
                })
                .map(|w| w.id)
                .collect();
            for wid in dead_workers {
                if self.workqueue.worker_terminate(wid) {
                    changed = true;
                }
            }

            if !changed {
                break;
            }
        }

        let updates: Vec<(u64, u64, u8, WorkqWorkerState, u32)> = self
            .workqueue
            .workers
            .values()
            .filter(|w| w.tid != 0)
            .map(|w| (w.id, w.tid, w.qos, w.state, w.upcall_flags))
            .collect();
        for (wid, tid, qos, state, _flags) in updates {
            if let Some(record) = self.threads.record_mut(tid) {
                record.qos = qos;
                record.workq_worker = Some(wid);
                record.tag = THREAD_TAG_WORKQUEUE;
                record.nice = 0;
                match state {
                    WorkqWorkerState::Parked | WorkqWorkerState::Blocked => {
                        if !record.terminated {
                            record.run_state = crate::threads::ThreadRunState::Waiting;
                        }
                    }
                    WorkqWorkerState::Runnable => {
                        if !record.terminated {
                            record.run_state = crate::threads::ThreadRunState::Running;
                            record.started = true;
                        }
                    }
                    WorkqWorkerState::Terminated => {
                        let _ = record.terminate(0);
                    }
                }
            }
        }
    }

    // -- public workqueue hooks for tests/runtime ---------------------------

    pub fn workq_request_threads(
        &mut self,
        kind: WorkqWorkerKind,
        qos: u8,
        count: u32,
    ) -> Result<(), u64> {
        let result = self
            .workqueue
            .request_worker(kind, qos, count, false, false, false);
        self.sync_workqueue_workers();
        result
    }

    pub fn workq_request_event_manager(&mut self) -> bool {
        let ok = self.workqueue.request_event_manager();
        self.sync_workqueue_workers();
        ok
    }

    pub fn workq_request_kevent_worker(&mut self, qos: u8, workloop: bool) -> Result<(), u64> {
        let result = self.workqueue.request_kevent_worker(qos, workloop);
        self.sync_workqueue_workers();
        result
    }

    pub fn workq_request_workloop_worker(
        &mut self,
        qos: u8,
        workloop_id: u64,
    ) -> Result<(), u64> {
        if crate::syscalls::trace_detail_enabled() {
            crate::syscalls::trace_detail(format_args!(
                "wq_req_wl tid={} qos={:#x} wl={:#x} active={} pending={}",
                self.threads.current_tid(),
                qos,
                workloop_id,
                self.workqueue.has_active_workloop_worker(workloop_id),
                self.workqueue.has_pending_workloop_request(workloop_id)
            ));
        }
        let result = self.workqueue.request_workloop_worker(qos, workloop_id);
        self.sync_workqueue_workers();
        result
    }

    pub fn workq_block_worker(&mut self, worker_id: u64) -> bool {
        let ok = self.workqueue.worker_block(worker_id);
        self.sync_workqueue_workers();
        ok
    }

    pub fn workq_unblock_worker(&mut self, worker_id: u64) -> bool {
        let ok = self.workqueue.worker_unblock(worker_id);
        self.sync_workqueue_workers();
        ok
    }

    pub fn workq_terminate_worker(&mut self, worker_id: u64) -> bool {
        let ok = self.workqueue.worker_terminate(worker_id);
        self.sync_workqueue_workers();
        ok
    }

    pub fn workq_return_worker(
        &mut self,
        worker_id: u64,
        op: u32,
        item: u64,
        nevents: i32,
    ) -> Result<WorkqReturnOutcome, u64> {
        let result = self.workqueue.return_worker(worker_id, op, item, nevents);
        self.sync_workqueue_workers();
        result
    }

    pub fn workq_should_narrow(&mut self, worker_id: u64, priority: u32) -> Result<bool, u64> {
        self.workqueue.should_narrow(worker_id, priority)
    }

    pub fn workq_set_event_manager_priority(&mut self, priority: u32) -> Result<(), u64> {
        self.workqueue.set_event_manager_priority(priority)
    }

    /// Terminates a thread record by tid, notifying the workqueue if it is a
    /// worker, and updates the legacy mirror if it was the current thread.
    pub(crate) fn terminate_thread_tid(&mut self, tid: u64, status: i32) -> bool {
        let (was_active, worker_id) = match self.threads.record_mut(tid) {
            Some(record) => {
                let worker = record.workq_worker;
                let active = record.terminate(status);
                (active, worker)
            }
            None => (false, None),
        };
        if let Some(wid) = worker_id {
            self.workqueue.worker_terminate(wid);
        }
        if was_active {
            self.push_thread_event(crate::threads::ThreadEvent::Exit { tid, status });
            self.sync_workqueue_workers();
            if tid == self.threads.current_tid() {
                self.sync_legacy_thread_identity();
            }
        }
        was_active
    }

    /// Records CPU accounting against a thread (runtime / rusage hook).
    pub fn account_thread_time(&mut self, tid: u64, user_ns: u64, system_ns: u64) {
        if let Some(record) = self.threads.record_mut(tid) {
            record.user_time_ns = record.user_time_ns.saturating_add(user_ns);
            record.system_time_ns = record.system_time_ns.saturating_add(system_ns);
        }
    }
}
