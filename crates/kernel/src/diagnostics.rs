//! Runtime state dump for debugging blocked guest processes.
//!
//! The dump is deliberately comprehensive and plain-text: it snapshots the
//! kernel-visible thread table, blocking wait table, ulock owners/waiters,
//! workqueue/workloop state, queued Mach messages, and kqueue knotes. It is
//! invoked by the runtime watchdog (or tests) while holding the kernel lock.

use std::fmt::Write as _;
use std::rc::Rc;

use crate::ThreadRunState;
use crate::sync::kqueue::Kqueue;

impl crate::Kernel {
    /// Produces a complete diagnostic snapshot of this worker kernel.
    pub fn diagnostic_state_dump(&self, label: &str) -> String {
        let mut out = String::new();
        let now = self.absolute_time_ns();
        let _ = writeln!(
            out,
            "=== MACSANDBOX STATE DUMP [{label}] pid={} ppid={} exec={} node={} now_ns={now} current_tid={} === ",
            self.pid,
            self.ppid,
            self.exec_path,
            self.mach_node_id,
            self.threads.current_tid()
        );

        // -- threads ---------------------------------------------------------
        let _ = writeln!(out, "-- THREADS --");
        let mut thread_count = 0usize;
        for record in self.threads.records() {
            thread_count += 1;
            let state = &record.cpu_state;
            let blocked = match record.blocked_on {
                Some(info) => format!("{:?} deadline={:?}", info.kind, info.deadline_ns),
                None => "-".to_string(),
            };
            let workq = record
                .workq_worker
                .map(|id| format!("worker={id}"))
                .unwrap_or_else(|| "worker=-".to_string());
            let _ = writeln!(
                out,
                "tid={} origin={:?} name={:?} run_state={:?} started={} terminated={} suspend={} pc={:#x} lr={:#x} sp={:#x} fp={:#x} x0={:#x} blocked_on={blocked} {workq} pthread={:#x} cthread={:#x} stack={:#x}+{:#x} qos={} port={:#x} pending_sigs={:#x} sig_mask={:#x} cancel={}/{}/{}",
                record.tid,
                record.origin,
                record.name,
                record.run_state,
                record.started,
                record.terminated,
                record.suspend_count,
                state.pc,
                state.lr,
                state.sp,
                state.fp,
                state.x[0],
                record.pthread,
                record.cthread_self,
                record.stack_bottom,
                record.stack_size,
                record.qos,
                record.port,
                record.pending_signals,
                record.signal_mask,
                record.cancel_pending,
                record.cancel_disabled,
                record.canceled,
            );
            if std::env::var_os("MACSANDBOX_DUMP_STACKS").is_some() {
                let mut frames = vec![format!("{:#x}", state.pc)];
                let mut fp = state.fp;
                for _ in 0..48 {
                    if fp == 0 || fp % 8 != 0 {
                        break;
                    }
                    let Some(saved_fp) = self.memory.read_u64(fp) else {
                        break;
                    };
                    let Some(lr) = fp.checked_add(8).and_then(|a| self.memory.read_u64(a)) else {
                        break;
                    };
                    frames.push(format!("{lr:#x}"));
                    if saved_fp <= fp || saved_fp - fp > 0x10000 {
                        break;
                    }
                    fp = saved_fp;
                }
                let _ = writeln!(out, "[stack] tid={} {}", record.tid, frames.join(" <- "));
            }
        }
        let active_tids: Vec<u64> = self
            .threads
            .records()
            .filter(|record| record.run_state == ThreadRunState::Running && !record.terminated)
            .map(|record| record.tid)
            .collect();
        let _ = writeln!(
            out,
            "threads_total={thread_count} active_tids={active_tids:?} pending_thread_events={:?}",
            self.pending_thread_events()
        );

        // -- processes -------------------------------------------------------
        let _ = writeln!(out, "-- PROCESSES --");
        for proc_rec in self.processes.records() {
            let _ = writeln!(
                out,
                "pid={} ppid={} state={:?} exit={:?} exec={} argv={:?} threads={:?}",
                proc_rec.pid,
                proc_rec.ppid,
                proc_rec.state,
                proc_rec.exit,
                proc_rec.exec_path,
                proc_rec.argv,
                proc_rec.thread_ids
            );
        }

        // -- wait table ------------------------------------------------------
        let _ = writeln!(out, "-- WAITS --");
        let mut wait_count = 0usize;
        for (tid, entry) in self.waits.diagnostic_entries() {
            wait_count += 1;
            let _ = writeln!(
                out,
                "tid={tid} kind={:?} deadline_ns={:?} wake={:?} ctx={:?}",
                entry.info.kind, entry.info.deadline_ns, entry.wake, entry.context
            );
        }
        let _ = writeln!(
            out,
            "waits_total={wait_count} blocked={} ready={} next_wakeup_ns={:?} polling_wakeup={}",
            self.blocked_wait_count(),
            self.has_ready_waits(),
            self.next_wakeup_ns(),
            self.needs_polling_wakeup()
        );

        // -- ulocks ----------------------------------------------------------
        let _ = writeln!(out, "-- ULOCKS --");
        let mut ulock_count = 0usize;
        for (addr, entry) in self.sync.ulocks.diagnostic_entries() {
            ulock_count += 1;
            let owner_state = entry.owner_thread.and_then(|tid| {
                self.threads.record(tid).map(|record| {
                    format!(
                        "tid={tid}:{:?}:pc={:#x}",
                        record.run_state, record.cpu_state.pc
                    )
                })
            });
            let waiters: Vec<String> = entry
                .waiters
                .iter()
                .map(|waiter| {
                    format!(
                        "tid={}:deadline={:?}:woken={}",
                        waiter.thread, waiter.deadline, waiter.woken
                    )
                })
                .collect();
            let _ = writeln!(
                out,
                "addr={addr:#x} opcode={} owner_hint={:?} owner_thread={:?} owner_state={owner_state:?} waiters=[{}] total_waits={} total_wakes={}",
                entry.opcode,
                entry.owner_hint,
                entry.owner_thread,
                waiters.join(","),
                entry.total_waits,
                entry.total_wakes
            );
        }
        let _ = writeln!(out, "ulocks_total={ulock_count}");

        // -- psynch mutexes/cvars/rwlocks -----------------------------------
        let _ = writeln!(out, "-- PSYNCH --");
        for (addr, mutex) in &self.sync.psynch.mutexes {
            let waiters: Vec<String> = mutex
                .waiters
                .iter()
                .map(|waiter| format!("tid={}:woken={}", waiter.thread, waiter.woken))
                .collect();
            let owner_state = mutex.owner.and_then(|tid| {
                self.threads.record(tid).map(|record| {
                    format!(
                        "tid={tid}:{:?}:pc={:#x}",
                        record.run_state, record.cpu_state.pc
                    )
                })
            });
            let _ = writeln!(
                out,
                "mutex addr={addr:#x} owner={:?} owner_state={owner_state:?} mgen={} ugen={} prepost={} waiters=[{}] total_waits={} total_drops={}",
                mutex.owner,
                mutex.mgen,
                mutex.ugen,
                mutex.prepost,
                waiters.join(","),
                mutex.total_waits,
                mutex.total_drops
            );
        }
        for (addr, cvst) in &self.sync.psynch.cvs {
            let waiters: Vec<String> = cvst
                .waiters
                .iter()
                .map(|waiter| {
                    format!(
                        "tid={}:mutex={:#x}:woken={}:deadline={:?}",
                        waiter.thread, waiter.mutex, waiter.woken, waiter.deadline
                    )
                })
                .collect();
            let preposts: Vec<String> = cvst
                .preposts
                .iter()
                .map(|p| format!("{}:{}", p.preposeq, p.prepocnt))
                .collect();
            let _ = writeln!(
                out,
                "cv addr={addr:#x} cgen={} waiters=[{}] preposts=[{}] total_waits={} signals={} broadcasts={}",
                cvst.cgen,
                waiters.join(","),
                preposts.join(","),
                cvst.total_waits,
                cvst.total_signals,
                cvst.total_broadcasts
            );
        }
        for (addr, lock) in &self.sync.psynch.rwlocks {
            let waiters: Vec<String> = lock
                .waiters
                .iter()
                .map(|waiter| {
                    format!(
                        "tid={}:{:?}:woken={}",
                        waiter.thread, waiter.kind, waiter.woken
                    )
                })
                .collect();
            let _ = writeln!(
                out,
                "rwlock addr={addr:#x} readers={:?} writer={:?} lgen={} ugen={} prepost_unlocks={} waiters=[{}]",
                lock.readers,
                lock.writer,
                lock.lgen,
                lock.ugen,
                lock.prepost_unlocks,
                waiters.join(",")
            );
        }

        // -- workqueue -------------------------------------------------------
        let wq = &self.workqueue;
        let _ = writeln!(out, "-- WORKQUEUE --");
        let _ = writeln!(
            out,
            "opened={} exiting={} threads={} idle={} scheduled={} constrained_scheduled={} pending={} event_manager_requested={} event_manager_worker={:?} creations={} fulfilled={} parks={} returns={} requests={} rejected={} wakes={} terminates={} blocks={} narrows={}",
            wq.opened,
            wq.exiting,
            wq.nthreads,
            wq.thidlecount,
            wq.threads_scheduled,
            wq.constrained_threads_scheduled,
            wq.pending_requests.len(),
            wq.event_manager_requested,
            wq.event_manager_worker,
            wq.creations,
            wq.fulfilled,
            wq.park_count,
            wq.return_count,
            wq.request_count,
            wq.rejected_count,
            wq.wake_count,
            wq.terminate_count,
            wq.block_count,
            wq.narrow_count
        );
        for worker in wq.workers.values() {
            let _ = writeln!(
                out,
                "worker id={} tid={} kind={:?} state={:?} qos={} upcall_flags={:#x} request_id={:?} kevent_bound={} workloop_bound={} workloop_id={} bind_count={} pthread={:#x} stack={:#x} has_stack={} last_kevent_return={:?} nice={}",
                worker.id,
                worker.tid,
                worker.kind,
                worker.state,
                worker.qos,
                worker.upcall_flags,
                worker.request_id,
                worker.kevent_bound,
                worker.workloop_bound,
                worker.workloop_id,
                worker.bind_count,
                worker.pthread,
                worker.stack,
                worker.has_stack,
                worker.last_kevent_return,
                worker.nice
            );
        }
        for request in &wq.pending_requests {
            let _ = writeln!(
                out,
                "request id={} kind={:?} qos={} remaining={} kevent={} workloop={} workloop_id={} outside_qos={} permanent_bind={}",
                request.id,
                request.kind,
                request.qos,
                request.remaining,
                request.kevent,
                request.workloop,
                request.workloop_id,
                request.outside_qos,
                request.permanent_bind
            );
        }

        // -- kqueues / workloops / queued kevents ---------------------------
        let _ = writeln!(out, "-- KQUEUES --");
        let mut seen: Vec<*const std::cell::RefCell<Kqueue>> = Vec::new();
        let mut dump_kqueue = |label: String, kq: &Rc<std::cell::RefCell<Kqueue>>, out: &mut String| {
            let ptr = Rc::as_ptr(kq);
            if seen.contains(&ptr) {
                return;
            }
            seen.push(ptr);
            let kq = kq.borrow();
            let _ = writeln!(out, "kqueue {label} knotes={}", kq.knotes.len());
            if let Some(wl) = &kq.workloop {
                let sync_wakes: Vec<String> = wl
                    .sync_wakes
                    .iter()
                    .map(|(token, value)| format!("{token:#x}:{value}"))
                    .collect();
                let _ = writeln!(
                    out,
                    "  workloop id={} owner={:?} thread_request={} watchdog_rearms={} qos={} sched_pri={} sched_pol={} cpu_percent={} cpu_refillms={} wi_port={:#x} sync_wakes=[{}] last_activity_ns={}",
                    wl.id,
                    wl.owner,
                    wl.thread_request,
                    wl.watchdog_rearms,
                    wl.qos,
                    wl.sched_pri,
                    wl.sched_pol,
                    wl.cpu_percent,
                    wl.cpu_refillms,
                    wl.wi_port,
                    sync_wakes.join(","),
                    wl.last_activity_ns
                );
            }
            for (idx, knote) in kq.knotes.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "  knote[{idx}] ident={:#x} filter={} flags={:#x} fflags={:#x} data={:#x} udata={:#x} qos={} ext={:x?} enabled={} out_flags={:#x} pending={}",
                    knote.ident,
                    knote.filter,
                    knote.flags,
                    knote.fflags,
                    knote.data,
                    knote.udata,
                    knote.qos,
                    knote.ext,
                    knote.enabled,
                    knote.out_flags,
                    knote.pending
                );
            }
        };
        for (&fd, kq) in &self.sync.kqueues.fds {
            dump_kqueue(format!("fd({fd})"), kq, &mut out);
        }
        for (&id, kq) in &self.sync.kqueues.workloops {
            dump_kqueue(format!("workloop({id})"), kq, &mut out);
        }
        if let Some(kq) = &self.sync.kqueues.workq {
            dump_kqueue("workq".to_string(), kq, &mut out);
        }

        // -- pending Mach messages/ports ------------------------------------
        let _ = writeln!(out, "-- PORTS --");
        for line in self.ports.diagnostic_lines() {
            let _ = writeln!(out, "{line}");
        }

        // -- synthetic XPC routing ------------------------------------------
        let _ = writeln!(out, "-- SYNTHETIC XPC --");
        let reply_ports: Vec<String> = self
            .synthetic_xpc_reply_ports
            .iter()
            .map(|((node, req), reply)| format!("node={node:#x}:req={req:#x}:reply={reply:#x}"))
            .collect();
        let _ = writeln!(
            out,
            "reply_ports={} [{}]",
            reply_ports.len(),
            reply_ports.join(",")
        );
        for (deadline, port, bytes) in &self.deferred_synthetic_replies {
            let id = if bytes.len() >= 24 {
                i32::from_le_bytes(bytes[20..24].try_into().unwrap())
            } else {
                0
            };
            let _ = writeln!(
                out,
                "deferred_reply deadline_ns={deadline} reply_port={port:#x} len={} msgh_id={id:#x}",
                bytes.len()
            );
        }

        // -- IOKit -----------------------------------------------------------
        let _ = writeln!(out, "-- IOKIT --");
        let _ = writeln!(
            out,
            "connections={} notifications={} pending_notifications={} surfaces={} framebuffers={}",
            self.iokit.connection_count(),
            self.iokit.notification_count(),
            self.iokit.pending_notification_count(),
            self.iokit.surfaces().len(),
            self.iokit.framebuffers().len()
        );

        out
    }
}
