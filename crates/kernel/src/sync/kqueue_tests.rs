//! Unit tests for kqueue/kevent syscalls, layouts, flags, filters and
//! workloops.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::Vfs;
use macsandbox_vfs::abi as vabi;

use super::kqueue::*;
use crate::abi::*;
use crate::ports::{PortKind, THREAD_SELF_PORT};
use crate::*;

struct TempTree {
    root: PathBuf,
}

impl TempTree {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-kq-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        Self { root }
    }
    fn file(&self, rel: &str, data: &[u8]) {
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, data).unwrap();
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn call(kernel: &mut Kernel, number: u16, args: &[u64]) -> GuestState {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, a) in args.iter().enumerate() {
        state.x[i] = *a;
    }
    let outcome = kernel.handle_syscall(&mut state);
    assert_eq!(outcome, SyscallOutcome::Continue);
    state
}

fn ok(state: &GuestState, x0: u64) {
    assert!(!state.carry(), "expected success: {:?}", state);
    assert_eq!(state.x[0], x0);
}

fn err(state: &GuestState, e: u64) {
    assert!(state.carry(), "expected error {e}: {:?}", state);
    assert_eq!(state.x[0], e);
}

fn new_kq(kernel: &mut Kernel) -> i32 {
    let st = call(kernel, SYS_KQUEUE, &[]);
    ok(&st, 3);
    3
}

fn ev(filter: i16, ident: u64, flags: u16, fflags: u32, data: i64, udata: u64) -> KeventQos {
    KeventQos {
        ident,
        filter,
        flags,
        fflags,
        data,
        udata,
        ..Default::default()
    }
}

fn kevent_legacy(
    kernel: &mut Kernel,
    fd: i32,
    changes: &[KeventQos],
) -> (GuestState, Vec<KeventQos>) {
    let change = if changes.is_empty() {
        0
    } else {
        let a = kernel.memory.map_anon(0x4000, 0).unwrap();
        let mut bytes = Vec::new();
        for c in changes {
            bytes.extend_from_slice(&c.encode_kevent());
        }
        assert!(kernel.memory.write_bytes(a, &bytes));
        a
    };
    let events = kernel.memory.map_anon(0x4000, 0).unwrap();
    let st = call(
        kernel,
        SYS_KEVENT,
        &[fd as u64, change, changes.len() as u64, events, 16, 0],
    );
    let mut out = Vec::new();
    if !st.carry() {
        let n = st.x[0] as usize;
        for i in 0..n {
            let b = kernel
                .memory
                .read_bytes(events + (i * KEVENT_SIZE) as u64, KEVENT_SIZE)
                .unwrap();
            out.push(KeventQos::decode_kevent(b).unwrap());
        }
    }
    (st, out)
}

fn add(kernel: &mut Kernel, fd: i32, kev: KeventQos) -> GuestState {
    // Change-only call (nevents = 0) so a triggered knote is not delivered by
    // the registration call itself.
    let change = kernel.memory.map_anon(0x4000, 0).unwrap();
    assert!(kernel.memory.write_bytes(change, &kev.encode_kevent()));
    call(kernel, SYS_KEVENT, &[fd as u64, change, 1, 0, 0, 0])
}

fn query(kernel: &mut Kernel, fd: i32) -> (GuestState, Vec<KeventQos>) {
    kevent_legacy(kernel, fd, &[])
}

#[test]
fn kevent_codec_layouts_match_darwin() {
    let k = KeventQos {
        ident: 0x1122334455667788,
        filter: EVFILT_TIMER,
        flags: EV_ADD | EV_ONESHOT,
        qos: 0x21,
        udata: 0xaabbccddeeff0011,
        fflags: NOTE_NSECONDS,
        xflags: 7,
        data: -5,
        ext: [1, 2, 3, 4],
    };
    let legacy = k.encode_kevent();
    assert_eq!(legacy.len(), 32);
    assert_eq!(&legacy[0..8], &k.ident.to_le_bytes());
    assert_eq!(&legacy[8..10], &k.filter.to_le_bytes());
    assert_eq!(&legacy[10..12], &k.flags.to_le_bytes());
    assert_eq!(&legacy[12..16], &k.fflags.to_le_bytes());
    assert_eq!(&legacy[16..24], &k.data.to_le_bytes());
    assert_eq!(&legacy[24..32], &k.udata.to_le_bytes());
    let d = KeventQos::decode_kevent(&legacy).unwrap();
    assert_eq!(d.ident, k.ident);
    assert_eq!(d.filter, k.filter);
    assert_eq!(d.data, k.data);
    assert_eq!(d.udata, k.udata);

    let k64 = k.encode_kevent64();
    assert_eq!(k64.len(), 48);
    let d64 = KeventQos::decode_kevent64(&k64).unwrap();
    assert_eq!(d64.ext[0], 1);
    assert_eq!(d64.ext[1], 2);
    assert_eq!(d64.udata, k.udata);

    let q = k.encode_qos();
    assert_eq!(q.len(), 72);
    assert_eq!(&q[12..16], &k.qos.to_le_bytes());
    assert_eq!(&q[24..28], &k.fflags.to_le_bytes());
    assert_eq!(&q[28..32], &k.xflags.to_le_bytes());
    assert_eq!(&q[32..40], &k.data.to_le_bytes());
    let dq = KeventQos::decode_qos(&q).unwrap();
    assert_eq!(dq.qos, k.qos);
    assert_eq!(dq.ext, [1, 2, 3, 4]);
    assert_eq!(dq.xflags, 7);
}

#[test]
fn kqueue_fd_lifecycle_vfs_reservation_close_dup_guarded() {
    let tree = TempTree::new("fd");
    tree.file("f", b"hello");
    let mut kernel = Kernel::with_vfs(Vfs::new(tree.root.clone()));
    let kq = new_kq(&mut kernel);
    let fd = kernel
        .vfs
        .as_mut()
        .unwrap()
        .open("/f", vabi::O_RDONLY)
        .unwrap();
    assert_eq!(fd, 4);

    let st = call(&mut kernel, SYS_DUP, &[kq as u64]);
    ok(&st, 5);
    assert_eq!(kernel.sync.kqueues.kqueue_fd_count(), 2);

    let (st, _) = kevent_legacy(&mut kernel, fd, &[]);
    err(&st, EINVAL);
    let (st, _) = kevent_legacy(&mut kernel, 99, &[]);
    err(&st, EBADF);

    let st = call(&mut kernel, SYS_CLOSE, &[kq as u64]);
    ok(&st, 0);
    assert_eq!(kernel.sync.kqueues.kqueue_fd_count(), 1);
    let (st, _) = query(&mut kernel, 5);
    ok(&st, 0);
    let st = call(&mut kernel, SYS_CLOSE, &[5]);
    ok(&st, 0);
    assert_eq!(kernel.sync.kqueues.kqueue_fd_count(), 0);
    let fd3 = kernel
        .vfs
        .as_mut()
        .unwrap()
        .open("/f", vabi::O_RDONLY)
        .unwrap();
    assert_eq!(fd3, 3);

    let guard_cell = kernel.memory.map_anon(0x4000, 0).unwrap();
    assert!(kernel.memory.write_u64(guard_cell, 0xfeed_face));
    let st = call(&mut kernel, SYS_GUARDED_KQUEUE_NP, &[guard_cell, 0]);
    assert!(!st.carry());
    let gfd = st.x[0] as i32;
    assert!(kernel.sync.kqueues.is_kqueue_fd(gfd));
    let kq_ref = kernel.sync.kqueues.fds.get(&gfd).unwrap();
    assert_eq!(kq_ref.borrow().guard, Some(0xfeed_face));
    let st = call(&mut kernel, SYS_GUARDED_KQUEUE_NP, &[0, 1]);
    err(&st, EINVAL);
}

#[test]
fn read_write_filters_recheck_readiness_and_eof() {
    let tree = TempTree::new("rw");
    tree.file("f", b"hello");
    let mut kernel = Kernel::with_vfs(Vfs::new(tree.root.clone()));
    let kq = new_kq(&mut kernel);
    let (r, w) = kernel.vfs.as_mut().unwrap().pipe().unwrap();

    ok(
        &add(&mut kernel, kq, ev(EVFILT_READ, r as u64, EV_ADD, 0, 0, 11)),
        0,
    );
    let (_, out) = query(&mut kernel, kq);
    assert!(out.is_empty());

    kernel.vfs.as_mut().unwrap().write(w, b"abc").unwrap();
    let (_, out) = query(&mut kernel, kq);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].ident, r as u64);
    assert_eq!(out[0].data, 3);
    assert_eq!(out[0].udata, 11);

    let mut buf = [0u8; 3];
    kernel.vfs.as_mut().unwrap().read(r, &mut buf).unwrap();
    let (_, out) = query(&mut kernel, kq);
    assert!(out.is_empty());

    kernel.vfs.as_mut().unwrap().close(w).unwrap();
    let (_, out) = query(&mut kernel, kq);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].flags & EV_EOF, EV_EOF);
    assert_eq!(out[0].data, 0);

    let (r2, w2) = kernel.vfs.as_mut().unwrap().pipe().unwrap();
    ok(
        &add(
            &mut kernel,
            kq,
            ev(EVFILT_WRITE, w2 as u64, EV_ADD, 0, 0, 12),
        ),
        0,
    );
    let (_, out) = query(&mut kernel, kq);
    assert!(out.iter().any(|e| e.ident == w2 as u64 && e.data > 0));
    let (st, out) = kevent_legacy(
        &mut kernel,
        kq,
        &[ev(EVFILT_WRITE, r2 as u64, EV_ADD | EV_RECEIPT, 0, 0, 13)],
    );
    assert!(!st.carry());
    assert!(!out.is_empty());
    assert_eq!(out[0].flags, EV_ERROR);
    assert_eq!(out[0].data, EBADF as i64);

    let fd = kernel
        .vfs
        .as_mut()
        .unwrap()
        .open("/f", vabi::O_RDONLY)
        .unwrap();
    ok(
        &add(
            &mut kernel,
            kq,
            ev(EVFILT_READ, fd as u64, EV_ADD, 0, 0, 14),
        ),
        0,
    );
    let (_, out) = query(&mut kernel, kq);
    let f_ev = out.iter().find(|e| e.ident == fd as u64).unwrap();
    assert_eq!(f_ev.data, 5);
    assert_eq!(f_ev.flags & EV_EOF, 0);
    kernel
        .vfs
        .as_mut()
        .unwrap()
        .lseek(fd, 5, vabi::SEEK_SET)
        .unwrap();
    let (_, out) = query(&mut kernel, kq);
    assert!(!out.iter().any(|e| e.ident == fd as u64));

    ok(
        &add(
            &mut kernel,
            kq,
            ev(EVFILT_READ, fd as u64, EV_ADD | EV_FLAG0, 0, 0, 14),
        ),
        0,
    );
    let (_, out) = query(&mut kernel, kq);
    let f_ev = out.iter().find(|e| e.ident == fd as u64).unwrap();
    assert_eq!(f_ev.data, 0);
    assert_eq!(f_ev.flags & EV_EOF, EV_EOF);

    ok(
        &add(&mut kernel, kq, ev(EVFILT_READ, 0, EV_ADD, 0, 0, 15)),
        0,
    );
    let (_, out) = query(&mut kernel, kq);
    assert!(out.iter().any(|e| e.ident == 0));
    let (st, out) = kevent_legacy(
        &mut kernel,
        kq,
        &[ev(EVFILT_WRITE, 0, EV_ADD | EV_RECEIPT, 0, 0, 16)],
    );
    assert!(!st.carry());
    assert!(!out.is_empty());
    assert_eq!(out[0].flags, EV_ERROR);
    assert_eq!(out[0].data, EBADF as i64);
}

#[test]
fn flags_delete_disable_oneshot_clear_dispatch_udata_specific() {
    let mut kernel = Kernel::new();
    let kq = new_kq(&mut kernel);
    err(
        &add(&mut kernel, kq, ev(EVFILT_USER, 7, EV_DELETE, 0, 0, 1)),
        ENOENT,
    );
    let (st, out) = kevent_legacy(
        &mut kernel,
        kq,
        &[ev(EVFILT_USER, 7, EV_DELETE | EV_RECEIPT, 0, 0, 1)],
    );
    ok(&st, 1);
    assert_eq!(out[0].flags, EV_ERROR);
    assert_eq!(out[0].data, ENOENT as i64);

    let (st, out) = kevent_legacy(
        &mut kernel,
        kq,
        &[ev(
            EVFILT_USER,
            1,
            EV_ADD | EV_RECEIPT | EV_CLEAR,
            NOTE_FFCOPY | 0x42,
            0x1234,
            99,
        )],
    );
    ok(&st, 1);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].flags, EV_ERROR);
    assert_eq!(out[0].data, 0);
    assert_eq!(out[0].udata, 99);
    let (_, out) = query(&mut kernel, kq);
    assert!(out.is_empty());

    add(
        &mut kernel,
        kq,
        ev(
            EVFILT_USER,
            1,
            EV_ADD | EV_CLEAR,
            NOTE_FFCOPY | NOTE_TRIGGER | 0x77,
            0x5555,
            99,
        ),
    );
    let (_, out) = query(&mut kernel, kq);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].filter, EVFILT_USER);
    assert_eq!(out[0].fflags, 0x77);
    assert_eq!(out[0].data, 0x5555);
    let (_, out) = query(&mut kernel, kq);
    assert!(out.is_empty());

    add(
        &mut kernel,
        kq,
        ev(
            EVFILT_USER,
            2,
            EV_ADD,
            NOTE_FFCOPY | 0x0f | NOTE_TRIGGER,
            5,
            1,
        ),
    );
    let (_, out) = query(&mut kernel, kq);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].fflags, 0x0f);
    let (_, out) = query(&mut kernel, kq);
    assert_eq!(out.len(), 1);
    add(
        &mut kernel,
        kq,
        ev(EVFILT_USER, 2, EV_ADD, NOTE_FFAND | 0x03, 5, 1),
    );
    let (_, out) = query(&mut kernel, kq);
    assert_eq!(out.iter().find(|e| e.ident == 2).unwrap().fflags, 0x03);
    add(
        &mut kernel,
        kq,
        ev(EVFILT_USER, 2, EV_ADD, NOTE_FFOR | 0x40, 5, 1),
    );
    let (_, out) = query(&mut kernel, kq);
    assert_eq!(out.iter().find(|e| e.ident == 2).unwrap().fflags, 0x43);

    add(
        &mut kernel,
        kq,
        ev(EVFILT_USER, 3, EV_ADD | EV_CLEAR, NOTE_TRIGGER, 1, 3),
    );
    let (_, out) = query(&mut kernel, kq);
    assert!(out.iter().any(|e| e.ident == 3));
    add(
        &mut kernel,
        kq,
        ev(
            EVFILT_USER,
            3,
            EV_ADD | EV_CLEAR | EV_DISABLE,
            NOTE_TRIGGER,
            1,
            3,
        ),
    );
    let (_, out) = query(&mut kernel, kq);
    assert!(!out.iter().any(|e| e.ident == 3));
    add(&mut kernel, kq, ev(EVFILT_USER, 3, EV_ENABLE, 0, 0, 0));
    let (_, out) = query(&mut kernel, kq);
    assert!(out.iter().any(|e| e.ident == 3));

    add(
        &mut kernel,
        kq,
        ev(EVFILT_USER, 4, EV_ADD | EV_ONESHOT, NOTE_TRIGGER, 2, 4),
    );
    let (_, out) = query(&mut kernel, kq);
    assert!(out.iter().any(|e| e.ident == 4));
    let kq_ref = kernel.sync.kqueues.fds.get(&kq).unwrap();
    assert!(!kq_ref.borrow().knotes.iter().any(|k| k.ident == 4));

    add(
        &mut kernel,
        kq,
        ev(EVFILT_USER, 5, EV_ADD | EV_DISPATCH, NOTE_TRIGGER, 2, 5),
    );
    let (_, out) = query(&mut kernel, kq);
    assert_eq!(
        out.iter().find(|e| e.ident == 5).unwrap().flags & EV_DISPATCH,
        EV_DISPATCH
    );
    let (_, out) = query(&mut kernel, kq);
    assert!(!out.iter().any(|e| e.ident == 5));
    add(&mut kernel, kq, ev(EVFILT_USER, 5, EV_ENABLE, 0, 0, 0));
    let (_, out) = query(&mut kernel, kq);
    assert!(out.iter().any(|e| e.ident == 5));

    add(
        &mut kernel,
        kq,
        ev(
            EVFILT_USER,
            6,
            EV_ADD | EV_DISPATCH2 | EV_ONESHOT,
            NOTE_TRIGGER,
            1,
            0xaa,
        ),
    );
    add(
        &mut kernel,
        kq,
        ev(EVFILT_USER, 6, EV_ADD | EV_DISPATCH2, NOTE_TRIGGER, 2, 0xbb),
    );
    let count_before = kernel.sync.kqueues.fds[&kq]
        .borrow()
        .knotes
        .iter()
        .filter(|k| k.ident == 6)
        .count();
    assert_eq!(count_before, 2);
    let (_, out) = query(&mut kernel, kq);
    assert_eq!(out.iter().filter(|e| e.ident == 6).count(), 2);
    let remaining = kernel.sync.kqueues.fds[&kq]
        .borrow()
        .knotes
        .iter()
        .filter(|k| k.ident == 6)
        .count();
    assert_eq!(remaining, 2);
    add(
        &mut kernel,
        kq,
        ev(EVFILT_USER, 6, EV_DELETE | EV_UDATA_SPECIFIC, 0, 0, 0xaa),
    );
    let left: Vec<u64> = kernel.sync.kqueues.fds[&kq]
        .borrow()
        .knotes
        .iter()
        .filter(|k| k.ident == 6)
        .map(|k| k.udata)
        .collect();
    assert_eq!(left, vec![0xbb]);
}

#[test]
fn vanished_and_unsupported_filters_and_validation() {
    let tree = TempTree::new("vanish");
    let mut kernel = Kernel::with_vfs(Vfs::new(tree.root.clone()));
    let kq = new_kq(&mut kernel);
    let (r, w) = kernel.vfs.as_mut().unwrap().pipe().unwrap();
    let (st, out) = kevent_legacy(
        &mut kernel,
        kq,
        &[ev(
            EVFILT_READ,
            r as u64,
            EV_ADD | EV_VANISHED | EV_RECEIPT,
            0,
            0,
            1,
        )],
    );
    ok(&st, 1);
    assert_eq!(out[0].data, EINVAL as i64);

    ok(
        &add(
            &mut kernel,
            kq,
            ev(
                EVFILT_READ,
                r as u64,
                EV_ADD | EV_DISPATCH2 | EV_VANISHED,
                0,
                0,
                1,
            ),
        ),
        0,
    );
    kernel.vfs.as_mut().unwrap().close(r).unwrap();
    kernel.vfs.as_mut().unwrap().close(w).unwrap();
    let (_, out) = query(&mut kernel, kq);
    let evn = out.iter().find(|e| e.ident == r as u64).unwrap();
    assert_eq!(evn.flags & EV_VANISHED, EV_VANISHED);
    assert_eq!(evn.flags & EV_EOF, EV_EOF);

    for filter in [EVFILT_AIO, EVFILT_SOCK, EVFILT_EXCEPT, EVFILT_NW_CHANNEL] {
        let (st, out) = kevent_legacy(
            &mut kernel,
            kq,
            &[ev(filter, 1, EV_ADD | EV_RECEIPT, 0, 0, 0)],
        );
        ok(&st, 1);
        assert_eq!(out[0].flags, EV_ERROR);
        assert_eq!(out[0].data, ENOTSUP as i64);
    }
    let (st, out) = kevent_legacy(&mut kernel, kq, &[ev(-99, 1, EV_ADD | EV_RECEIPT, 0, 0, 0)]);
    ok(&st, 1);
    assert_eq!(out[0].data, EINVAL as i64);
    let (st, out) = kevent_legacy(
        &mut kernel,
        kq,
        &[ev(EVFILT_USER, 1, EV_ADD | 0x0800 | EV_RECEIPT, 0, 0, 0)],
    );
    ok(&st, 1);
    assert_eq!(out[0].data, EINVAL as i64);

    let st = call(
        &mut kernel,
        SYS_KEVENT,
        &[kq as u64, 0, (-1i64) as u64, 0, 0, 0],
    );
    err(&st, EINVAL);
    let st = call(&mut kernel, SYS_KEVENT, &[kq as u64, 0, 1, 0, 0, 0]);
    err(&st, EFAULT);
    let st = call(&mut kernel, SYS_KEVENT, &[kq as u64, 0, 0, 0, 1, 0]);
    err(&st, EFAULT);

    let ts = kernel.memory.map_anon(0x4000, 0).unwrap();
    assert!(kernel.memory.write_bytes(ts, &[0u8; 8]));
    assert!(kernel.memory.write_u64(ts + 8, 2_000_000_000));
    let st = call(&mut kernel, SYS_KEVENT, &[kq as u64, 0, 0, 0, 0, ts]);
    err(&st, EINVAL);
    let st = call(
        &mut kernel,
        SYS_KEVENT64,
        &[kq as u64, 0, 0, 0, 0, KEVENT_FLAG_IMMEDIATE as u64, ts],
    );
    ok(&st, 0);
}

#[test]
fn signal_filter_counts_signals_and_fires_when_masked_or_ignored() {
    let mut kernel = Kernel::new();
    let kq = new_kq(&mut kernel);
    let (st, out) = kevent_legacy(
        &mut kernel,
        kq,
        &[ev(EVFILT_SIGNAL, 0, EV_ADD | EV_RECEIPT, 0, 0, 0)],
    );
    ok(&st, 1);
    assert_eq!(out[0].data, EINVAL as i64);

    ok(
        &add(
            &mut kernel,
            kq,
            ev(EVFILT_SIGNAL, SIGABRT as u64, EV_ADD, 0, 0, 6),
        ),
        0,
    );
    kernel.signals.actions[SIGABRT as usize].handler = SIG_IGN;
    kernel.signals.mask |= sigmask(SIGABRT);
    ok(&call(&mut kernel, SYS_KILL, &[0, SIGABRT as u64, 0]), 0);
    ok(&call(&mut kernel, SYS_KILL, &[0, SIGABRT as u64, 0]), 0);
    let (_, out) = query(&mut kernel, kq);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].ident, SIGABRT as u64);
    assert_eq!(out[0].data, 2);
    let (_, out) = query(&mut kernel, kq);
    assert!(out.is_empty());
}

#[test]
fn timer_filter_units_negative_clamp_absolute_leeway_drift() {
    let mut kernel = Kernel::new();
    let kq = new_kq(&mut kernel);

    let (st, out) = kevent_legacy(
        &mut kernel,
        kq,
        &[ev(
            EVFILT_TIMER,
            1,
            EV_ADD | EV_RECEIPT,
            NOTE_SECONDS | NOTE_USECONDS,
            1,
            0,
        )],
    );
    ok(&st, 1);
    assert_eq!(out[0].data, EINVAL as i64);

    ok(
        &add(&mut kernel, kq, ev(EVFILT_TIMER, 2, EV_ADD, 0, -100, 0)),
        0,
    );
    let (_, out) = query(&mut kernel, kq);
    let e = out.iter().find(|e| e.ident == 2).unwrap();
    assert_eq!(e.data, 1);
    assert!(
        !kernel.sync.kqueues.fds[&kq]
            .borrow()
            .knotes
            .iter()
            .any(|k| k.ident == 2)
    );

    ok(
        &add(
            &mut kernel,
            kq,
            ev(EVFILT_TIMER, 3, EV_ADD, NOTE_NSECONDS, 5_000_000, 0),
        ),
        0,
    );
    let (_, out) = query(&mut kernel, kq);
    assert!(!out.iter().any(|e| e.ident == 3));
    std::thread::sleep(std::time::Duration::from_millis(8));
    let (_, out) = query(&mut kernel, kq);
    let e = out.iter().find(|e| e.ident == 3).unwrap();
    assert!(e.data >= 1);

    ok(
        &add(&mut kernel, kq, ev(EVFILT_TIMER, 4, EV_ADD, 0, 10, 0)),
        0,
    );
    std::thread::sleep(std::time::Duration::from_millis(25));
    let (_, out) = query(&mut kernel, kq);
    let e = out.iter().find(|e| e.ident == 4).unwrap();
    assert!(e.data >= 2, "expected >=2 intervals, got {}", e.data);
    assert!(
        kernel.sync.kqueues.fds[&kq]
            .borrow()
            .knotes
            .iter()
            .any(|k| k.ident == 4)
    );
    add(&mut kernel, kq, ev(EVFILT_TIMER, 4, EV_DELETE, 0, 0, 0));

    let now = kernel.absolute_time_ns();
    ok(
        &add(
            &mut kernel,
            kq,
            ev(
                EVFILT_TIMER,
                5,
                EV_ADD,
                NOTE_ABSOLUTE | NOTE_MACHTIME,
                now.saturating_sub(1) as i64,
                0,
            ),
        ),
        0,
    );
    let (_, out) = query(&mut kernel, kq);
    assert!(out.iter().any(|e| e.ident == 5));
    let future = (now + 60_000_000_000) as i64;
    ok(
        &add(
            &mut kernel,
            kq,
            ev(
                EVFILT_TIMER,
                6,
                EV_ADD,
                NOTE_ABSOLUTE | NOTE_MACHTIME,
                future,
                0,
            ),
        ),
        0,
    );
    let (_, out) = query(&mut kernel, kq);
    assert!(!out.iter().any(|e| e.ident == 6));

    let mut k = ev(
        EVFILT_TIMER,
        7,
        EV_ADD | EV_RECEIPT,
        NOTE_SECONDS | NOTE_LEEWAY,
        1,
        0,
    );
    k.ext[1] = u64::MAX;
    let qchg = kernel.memory.map_anon(0x4000, 0).unwrap();
    let qev = kernel.memory.map_anon(0x4000, 0).unwrap();
    assert!(kernel.memory.write_bytes(qchg, &k.encode_qos()));
    let st = call(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[kq as u64, qchg, 1, qev, 4, 0, 0, 0],
    );
    assert!(!st.carry());
    assert!(st.x[0] >= 1);
    let out =
        KeventQos::decode_qos(kernel.memory.read_bytes(qev, KEVENT_QOS_SIZE).unwrap()).unwrap();
    assert_eq!(out.flags, EV_ERROR);
    assert_eq!(out.data, ERANGE as i64);

    let mut k = ev(
        EVFILT_TIMER,
        8,
        EV_ADD,
        NOTE_USECONDS | NOTE_LEEWAY | NOTE_CRITICAL | NOTE_BACKGROUND,
        60_000_000,
        0,
    );
    k.ext[1] = 1000;
    let qchg2 = kernel.memory.map_anon(0x4000, 0).unwrap();
    assert!(kernel.memory.write_bytes(qchg2, &k.encode_qos()));
    ok(
        &call(
            &mut kernel,
            SYS_KEVENT_QOS,
            &[kq as u64, qchg2, 1, 0, 0, 0, 0, 0],
        ),
        0,
    );
    let kq_ref = kernel.sync.kqueues.fds.get(&kq).unwrap();
    let kq_b = kq_ref.borrow();
    let k8 = kq_b.knotes.iter().find(|k| k.ident == 8).unwrap();
    assert_eq!(k8.timer_leeway_for_test(), Some(1_000_000));
}

#[test]
fn proc_vnode_fs_vm_memorystatus_filters_and_notifications() {
    let tree = TempTree::new("filters");
    tree.file("f", b"x");
    let mut kernel = Kernel::with_vfs(Vfs::new(tree.root.clone()));
    let kq = new_kq(&mut kernel);

    let (st, out) = kevent_legacy(
        &mut kernel,
        kq,
        &[ev(EVFILT_PROC, 9999, EV_ADD | EV_RECEIPT, NOTE_EXIT, 0, 0)],
    );
    ok(&st, 1);
    assert_eq!(out[0].data, ESRCH as i64);
    let pid = kernel.pid as u64;
    let (st, out) = kevent_legacy(
        &mut kernel,
        kq,
        &[ev(EVFILT_PROC, pid, EV_ADD | EV_RECEIPT, NOTE_TRACK, 0, 0)],
    );
    ok(&st, 1);
    assert_eq!(out[0].data, ENOTSUP as i64);

    ok(
        &add(
            &mut kernel,
            kq,
            ev(
                EVFILT_PROC,
                pid,
                EV_ADD,
                NOTE_EXIT | NOTE_EXITSTATUS | NOTE_FORK | NOTE_EXEC,
                0,
                70,
            ),
        ),
        0,
    );
    kernel.kqueue_notify_proc_event(kernel.pid, NOTE_FORK, 0);
    let (_, out) = query(&mut kernel, kq);
    let e = out.iter().find(|e| e.filter == EVFILT_PROC).unwrap();
    assert_eq!(e.fflags & NOTE_FORK, NOTE_FORK);

    kernel.kqueue_notify_proc_event(kernel.pid, NOTE_EXEC, 0);
    let (_, out) = query(&mut kernel, kq);
    assert!(out.iter().any(|e| e.fflags & NOTE_EXEC != 0));

    kernel.kqueue_notify_proc_event(kernel.pid, NOTE_EXIT, 7);
    let (_, out) = query(&mut kernel, kq);
    let e = out.iter().find(|e| e.filter == EVFILT_PROC).unwrap();
    assert_eq!(e.fflags & NOTE_EXIT, NOTE_EXIT);
    assert_eq!(e.fflags & NOTE_EXITSTATUS, NOTE_EXITSTATUS);
    assert_eq!(e.data, 7);
    assert_eq!(e.flags & EV_EOF, EV_EOF);
    assert!(
        !kernel.sync.kqueues.fds[&kq]
            .borrow()
            .knotes
            .iter()
            .any(|k| k.filter == EVFILT_PROC)
    );

    let fd = kernel
        .vfs
        .as_mut()
        .unwrap()
        .open("/f", vabi::O_RDONLY)
        .unwrap();
    ok(
        &add(
            &mut kernel,
            kq,
            ev(
                EVFILT_VNODE,
                fd as u64,
                EV_ADD,
                NOTE_WRITE | NOTE_DELETE,
                0,
                80,
            ),
        ),
        0,
    );
    kernel.kqueue_notify_vnode(fd as u64, NOTE_WRITE | NOTE_ATTRIB);
    let (_, out) = query(&mut kernel, kq);
    let e = out.iter().find(|e| e.filter == EVFILT_VNODE).unwrap();
    assert_eq!(e.fflags, NOTE_WRITE);
    let (_, out) = query(&mut kernel, kq);
    assert!(!out.iter().any(|e| e.filter == EVFILT_VNODE));

    ok(&add(&mut kernel, kq, ev(EVFILT_FS, 0, EV_ADD, 0, 0, 90)), 0);
    kernel.kqueue_notify_fs(0x1234);
    let (_, out) = query(&mut kernel, kq);
    let e = out.iter().find(|e| e.filter == EVFILT_FS).unwrap();
    assert_eq!(e.fflags, 0x1234);

    ok(&add(&mut kernel, kq, ev(EVFILT_VM, 0, EV_ADD, 0, 0, 91)), 0);
    kernel.kqueue_notify_vm(NOTE_VM_PRESSURE);
    let (_, out) = query(&mut kernel, kq);
    let e = out.iter().find(|e| e.filter == EVFILT_VM).unwrap();
    assert_eq!(e.fflags, NOTE_VM_PRESSURE);

    ok(
        &add(
            &mut kernel,
            kq,
            ev(EVFILT_MEMORYSTATUS, 0, EV_ADD, 0, 0, 92),
        ),
        0,
    );
    kernel.kqueue_notify_memorystatus(NOTE_MEMORYSTATUS_PRESSURE_CRITICAL);
    let (_, out) = query(&mut kernel, kq);
    let e = out
        .iter()
        .find(|e| e.filter == EVFILT_MEMORYSTATUS)
        .unwrap();
    assert_eq!(e.fflags, NOTE_MEMORYSTATUS_PRESSURE_CRITICAL);
}

#[test]
fn machport_filter_and_qos_data_area() {
    let mut kernel = Kernel::new();
    let kq = new_kq(&mut kernel);
    let port = kernel.ports.allocate_receive(PortKind::Generic);

    let (st, out) = kevent_legacy(
        &mut kernel,
        kq,
        &[ev(EVFILT_MACHPORT, 0xdead, EV_ADD | EV_RECEIPT, 0, 0, 0)],
    );
    ok(&st, 1);
    assert_eq!(out[0].data, EBADF as i64);

    let k64 = ev(
        EVFILT_MACHPORT,
        port as u64,
        EV_ADD,
        MACH_RCV_MSG as u32,
        0,
        0xabc,
    );
    let change = kernel.memory.map_anon(0x4000, 0).unwrap();
    let event = kernel.memory.map_anon(0x4000, 0).unwrap();
    let data_out = kernel.memory.map_anon(0x4000, 0).unwrap();
    let data_avail = kernel.memory.map_anon(0x4000, 0).unwrap();
    assert!(kernel.memory.write_bytes(change, &k64.encode_qos()));
    assert!(kernel.memory.write_u64(data_avail, 64));
    let st = call(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[kq as u64, change, 1, event, 8, data_out, data_avail, 0],
    );
    ok(&st, 0);

    let st = call(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[kq as u64, 0, 0, event, 8, data_out, data_avail, 0],
    );
    ok(&st, 0);

    let mut msg = vec![0u8; 32];
    msg[0..4].copy_from_slice(&MACH_MSG_TYPE_COPY_SEND.to_le_bytes());
    msg[4..8].copy_from_slice(&32u32.to_le_bytes());
    msg[8..12].copy_from_slice(&port.to_le_bytes());
    msg[20..24].copy_from_slice(&0x1234_5678i32.to_le_bytes());
    msg[24..32].copy_from_slice(b"testbody");
    let kr = kernel
        .ports
        .enqueue_message(port, MACH_MSG_TYPE_COPY_SEND, msg.clone(), 0, 0, true);
    assert_eq!(kr, KERN_SUCCESS);
    let st = call(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[kq as u64, 0, 0, event, 8, data_out, data_avail, 0],
    );
    ok(&st, 1);
    let evbytes = kernel.memory.read_bytes(event, KEVENT_QOS_SIZE).unwrap();
    let out = KeventQos::decode_qos(evbytes).unwrap();
    assert_eq!(out.filter, EVFILT_MACHPORT);
    assert_eq!(out.data, 32);
    assert_eq!(out.udata, 0xabc);
    // The queued message is copied out with the receiver header and an
    // 8-byte default trailer, consuming 40 bytes of the data area.
    assert_eq!(kernel.memory.read_u32(data_out + 4), Some(32));
    assert_eq!(kernel.memory.read_u32(data_out + 12), Some(port));
    assert_eq!(
        kernel.memory.read_u32(data_out + 20),
        Some(0x1234_5678)
    );
    assert_eq!(
        kernel.memory.read_bytes(data_out + 24, 8).unwrap(),
        b"testbody"
    );
    assert_eq!(kernel.memory.read_u32(data_out + 32), Some(0));
    assert_eq!(kernel.memory.read_u32(data_out + 36), Some(8));
    assert_eq!(kernel.memory.read_u64(data_avail).unwrap(), 24);
    assert_eq!(kernel.ports.queued_messages_for(port), 0);

    assert_eq!(
        kernel
            .ports
            .enqueue_message(port, MACH_MSG_TYPE_COPY_SEND, msg.clone(), 0, 0, true),
        KERN_SUCCESS
    );
    let k2 = ev(EVFILT_MACHPORT, port as u64, EV_DELETE, 0, 0, 0);
    assert!(kernel.memory.write_bytes(change, &k2.encode_qos()));
    let st = call(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[kq as u64, change, 1, event, 8, data_out, data_avail, 0],
    );
    ok(&st, 0);
    let k2 = ev(EVFILT_MACHPORT, port as u64, EV_ADD, 0, 0, 0xdef);
    assert!(kernel.memory.write_bytes(change, &k2.encode_qos()));
    let st = call(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[kq as u64, change, 1, event, 8, data_out, data_avail, 0],
    );
    ok(&st, 1);
    let out =
        KeventQos::decode_qos(kernel.memory.read_bytes(event, KEVENT_QOS_SIZE).unwrap()).unwrap();
    assert_eq!(out.data, 0);
    assert_eq!(kernel.ports.queued_messages_for(port), 1);
}

#[test]
fn kevent64_and_qos_flags_and_udata_layout_roundtrip() {
    let mut kernel = Kernel::new();
    let kq = new_kq(&mut kernel);
    let change = kernel.memory.map_anon(0x4000, 0).unwrap();
    let event = kernel.memory.map_anon(0x4000, 0).unwrap();
    let mut k = ev(
        EVFILT_USER,
        42,
        EV_ADD | EV_CLEAR,
        NOTE_TRIGGER,
        0x777,
        0x999,
    );
    k.qos = 4;
    k.ext[0] = 0x11;
    k.ext[1] = 0x22;
    assert!(kernel.memory.write_bytes(change, &k.encode_kevent64()));
    let st = call(
        &mut kernel,
        SYS_KEVENT64,
        &[kq as u64, change, 1, 0, 0, 0, 0],
    );
    ok(&st, 0);
    let st = call(
        &mut kernel,
        SYS_KEVENT64,
        &[kq as u64, 0, 0, event, 8, 0, 0],
    );
    ok(&st, 1);
    let b = kernel.memory.read_bytes(event, KEVENT64_SIZE).unwrap();
    let out = KeventQos::decode_kevent64(b).unwrap();
    assert_eq!(out.ident, 42);
    assert_eq!(out.filter, EVFILT_USER);
    assert_eq!(out.data, 0x777);
    assert_eq!(out.udata, 0x999);
    assert_eq!(out.ext[0], 0x11);

    let change = kernel.memory.map_anon(0x4000, 0).unwrap();
    let event = kernel.memory.map_anon(0x4000, 0).unwrap();
    let mut k = ev(EVFILT_USER, 43, EV_ADD | EV_CLEAR, NOTE_TRIGGER, 9, 0x1234);
    k.qos = 0x15;
    k.ext = [1, 2, 3, 4];
    assert!(kernel.memory.write_bytes(change, &k.encode_qos()));
    let st = call(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[kq as u64, change, 1, 0, 0, 0, 0, 0],
    );
    ok(&st, 0);
    let st = call(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[kq as u64, 0, 0, event, 8, 0, 0, 0],
    );
    ok(&st, 1);
    let out =
        KeventQos::decode_qos(kernel.memory.read_bytes(event, KEVENT_QOS_SIZE).unwrap()).unwrap();
    assert_eq!(out.qos, 0x15);
    assert_eq!(out.udata, 0x1234);
    assert_eq!(out.ext, [1, 2, 3, 4]);
    assert_eq!(out.xflags, 0);

    let st = call(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[
            kq as u64,
            0,
            0,
            event,
            8,
            0,
            0,
            (KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST) as u64,
        ],
    );
    err(&st, EINVAL);

    let change = kernel.memory.map_anon(0x4000, 0).unwrap();
    let k = ev(EVFILT_USER, 44, EV_ADD | EV_RECEIPT, NOTE_TRIGGER, 1, 0);
    assert!(kernel.memory.write_bytes(change, &k.encode_qos()));
    let st = call(
        &mut kernel,
        SYS_KEVENT_QOS,
        &[
            kq as u64,
            change,
            1,
            event,
            8,
            0,
            0,
            KEVENT_FLAG_ERROR_EVENTS as u64,
        ],
    );
    ok(&st, 1);
    let out =
        KeventQos::decode_qos(kernel.memory.read_bytes(event, KEVENT_QOS_SIZE).unwrap()).unwrap();
    assert_eq!(out.flags, EV_ERROR);
    assert_eq!(out.data, 0);
}

#[test]
fn workloop_ctl_create_validation_and_destroy() {
    let mut kernel = Kernel::new();
    let cell = kernel.memory.map_anon(0x4000, 0).unwrap();
    let write_params = |kernel: &mut Kernel, version: i32, flags: i32, id: u64, pri: i32| {
        let mut b = [0u8; 36];
        b[0..4].copy_from_slice(&version.to_le_bytes());
        b[4..8].copy_from_slice(&flags.to_le_bytes());
        b[8..16].copy_from_slice(&id.to_le_bytes());
        b[16..20].copy_from_slice(&pri.to_le_bytes());
        assert!(kernel.memory.write_bytes(cell, &b));
    };
    write_params(&mut kernel, 35, KQ_WORKLOOP_CREATE_SCHED_PRI, 1, 32);
    err(
        &call(
            &mut kernel,
            SYS_KQUEUE_WORKLOOP_CTL,
            &[KQ_WORKLOOP_CREATE as u64, 0, cell, 36],
        ),
        EINVAL,
    );
    write_params(&mut kernel, 36, 0, 1, 32);
    err(
        &call(
            &mut kernel,
            SYS_KQUEUE_WORKLOOP_CTL,
            &[KQ_WORKLOOP_CREATE as u64, 0, cell, 36],
        ),
        EINVAL,
    );
    write_params(&mut kernel, 36, KQ_WORKLOOP_CREATE_SCHED_PRI, 1, 0);
    err(
        &call(
            &mut kernel,
            SYS_KQUEUE_WORKLOOP_CTL,
            &[KQ_WORKLOOP_CREATE as u64, 0, cell, 36],
        ),
        EINVAL,
    );
    err(
        &call(
            &mut kernel,
            SYS_KQUEUE_WORKLOOP_CTL,
            &[KQ_WORKLOOP_CREATE as u64, 0, cell, 2],
        ),
        EINVAL,
    );
    err(
        &call(
            &mut kernel,
            SYS_KQUEUE_WORKLOOP_CTL,
            &[KQ_WORKLOOP_CREATE as u64, 0, 0, 36],
        ),
        EFAULT,
    );

    write_params(&mut kernel, 36, KQ_WORKLOOP_CREATE_SCHED_PRI, 0x42, 32);
    ok(
        &call(
            &mut kernel,
            SYS_KQUEUE_WORKLOOP_CTL,
            &[KQ_WORKLOOP_CREATE as u64, 0, cell, 36],
        ),
        0,
    );
    assert_eq!(kernel.sync.kqueues.workloop_count(), 1);
    let kq = kernel.sync.kqueues.workloops.get(&0x42).unwrap();
    assert_eq!(kq.borrow().workloop.as_ref().unwrap().sched_pri, 32);
    err(
        &call(
            &mut kernel,
            SYS_KQUEUE_WORKLOOP_CTL,
            &[KQ_WORKLOOP_CREATE as u64, 0, cell, 36],
        ),
        EEXIST,
    );
    write_params(&mut kernel, 36, KQ_WORKLOOP_CREATE_SCHED_PRI, 0, 32);
    err(
        &call(
            &mut kernel,
            SYS_KQUEUE_WORKLOOP_CTL,
            &[KQ_WORKLOOP_CREATE as u64, 0, cell, 36],
        ),
        EINVAL,
    );

    write_params(&mut kernel, 36, 0, 0x42, 0);
    ok(
        &call(
            &mut kernel,
            SYS_KQUEUE_WORKLOOP_CTL,
            &[KQ_WORKLOOP_DESTROY as u64, 0, cell, 36],
        ),
        0,
    );
    assert_eq!(kernel.sync.kqueues.workloop_count(), 0);
    err(
        &call(
            &mut kernel,
            SYS_KQUEUE_WORKLOOP_CTL,
            &[KQ_WORKLOOP_DESTROY as u64, 0, cell, 36],
        ),
        ENOENT,
    );
    err(
        &call(&mut kernel, SYS_KQUEUE_WORKLOOP_CTL, &[99, 0, cell, 36]),
        EINVAL,
    );
}

fn workloop_id_call(
    kernel: &mut Kernel,
    id: u64,
    flags: u32,
    changes: &[KeventQos],
    nevents: usize,
) -> (GuestState, Vec<KeventQos>) {
    let change = if changes.is_empty() {
        0
    } else {
        let a = kernel.memory.map_anon(0x4000, 0).unwrap();
        let mut bytes = Vec::new();
        for c in changes {
            bytes.extend_from_slice(&c.encode_qos());
        }
        assert!(kernel.memory.write_bytes(a, &bytes));
        a
    };
    let events = kernel.memory.map_anon(0x4000, 0).unwrap();
    let st = call(
        kernel,
        SYS_KEVENT_ID,
        &[
            id,
            change,
            changes.len() as u64,
            events,
            nevents as u64,
            0,
            0,
            flags as u64,
        ],
    );
    let mut out = Vec::new();
    if !st.carry() {
        for i in 0..st.x[0] as usize {
            let b = kernel
                .memory
                .read_bytes(events + (i * KEVENT_QOS_SIZE) as u64, KEVENT_QOS_SIZE)
                .unwrap();
            out.push(KeventQos::decode_qos(b).unwrap());
        }
    }
    (st, out)
}

#[test]
fn kevent_id_workloop_sync_wait_wake_thread_request_and_watchdog() {
    let mut kernel = Kernel::new();
    let (st, _) = workloop_id_call(&mut kernel, 7, 0, &[], 0);
    err(&st, EINVAL);
    let (st, _) = workloop_id_call(
        &mut kernel,
        7,
        KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_WORKQ,
        &[],
        0,
    );
    err(&st, EINVAL);
    let (st, _) = workloop_id_call(
        &mut kernel,
        0x77,
        KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST,
        &[],
        0,
    );
    err(&st, ENOENT);
    let wlflags = KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST;
    let (st, _) = workloop_id_call(&mut kernel, 0x77, wlflags, &[], 0);
    ok(&st, 0);
    let existflags = KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST;
    assert_eq!(kernel.sync.kqueues.workloop_count(), 1);
    let (st, _) = workloop_id_call(&mut kernel, 0x77, wlflags, &[], 0);
    err(&st, EEXIST);

    let bad = ev(
        EVFILT_WORKLOOP,
        0x78,
        EV_ADD | EV_RECEIPT,
        NOTE_WL_THREAD_REQUEST,
        0,
        0,
    );
    let (st, out) = workloop_id_call(&mut kernel, 0x77, existflags, &[bad], 4);
    ok(&st, 1);
    assert_eq!(out[0].data, EINVAL as i64);

    let req = ev(EVFILT_WORKLOOP, 0x77, EV_ADD, NOTE_WL_THREAD_REQUEST, 0, 0);
    let (st, out) = workloop_id_call(&mut kernel, 0x77, existflags, &[req], 4);
    ok(&st, 0);
    assert!(out.is_empty());
    let (st, out) = workloop_id_call(&mut kernel, 0x77, existflags, &[], 4);
    ok(&st, 0);
    assert!(out.is_empty(), "idle workloop must not hand out a thread");

    let user = ev(
        EVFILT_USER,
        1,
        EV_ADD | EV_DISABLE | EV_CLEAR,
        NOTE_TRIGGER,
        0,
        0,
    );
    let (st, out) = workloop_id_call(&mut kernel, 0x77, existflags, &[user], 4);
    ok(&st, 0);
    assert!(out.is_empty());
    let user_enable = ev(EVFILT_USER, 1, EV_ENABLE, 0, 0, 0);
    let req_touch = ev(EVFILT_WORKLOOP, 0x77, EV_ADD, NOTE_WL_THREAD_REQUEST, 0, 0);
    let (st, out) = workloop_id_call(&mut kernel, 0x77, existflags, &[user_enable, req_touch], 4);
    assert!(!st.carry());
    assert_eq!(out.len(), 2);
    assert!(out.iter().any(|e| e.filter == EVFILT_WORKLOOP
        && e.fflags & NOTE_WL_THREAD_REQUEST == NOTE_WL_THREAD_REQUEST));
    assert!(out.iter().any(|e| e.filter == EVFILT_USER));

    let req2 = ev(EVFILT_WORKLOOP, 0x77, EV_ADD, NOTE_WL_THREAD_REQUEST, 0, 0);
    let (st, _) = workloop_id_call(&mut kernel, 0x77, existflags, &[req2], 4);
    ok(&st, 0);
    let user_trig = ev(EVFILT_USER, 1, EV_ADD | EV_CLEAR, NOTE_TRIGGER, 0, 0);
    // Apply the trigger without scanning so the request stays pending=false.
    let (st, _) = workloop_id_call(&mut kernel, 0x77, existflags, &[user_trig], 0);
    ok(&st, 0);
    {
        let kq = kernel.sync.kqueues.workloops.get(&0x77).unwrap();
        let mut kq = kq.borrow_mut();
        for k in kq.knotes.iter_mut() {
            if k.filter == EVFILT_WORKLOOP {
                k.pending = false;
            }
        }
        kq.workloop.as_mut().unwrap().thread_request = false;
    }
    let rearmed = kernel.workloop_watchdog();
    assert_eq!(rearmed, 1);
    let (st, out) = workloop_id_call(&mut kernel, 0x77, existflags, &[], 4);
    ok(&st, 2);
    assert!(out.iter().any(|e| e.filter == EVFILT_WORKLOOP));
    assert!(out.iter().any(|e| e.filter == EVFILT_USER));

    let id = 0x88;
    let newflags = KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST;
    let wait5 = ev(
        EVFILT_WORKLOOP,
        5,
        EV_ADD | EV_DISABLE,
        NOTE_WL_SYNC_WAIT,
        0,
        0,
    );
    let wait6 = ev(
        EVFILT_WORKLOOP,
        6,
        EV_ADD | EV_DISABLE,
        NOTE_WL_SYNC_WAIT,
        0,
        0,
    );
    let (st, _) = workloop_id_call(&mut kernel, id, newflags, &[wait5, wait6], 4);
    ok(&st, 0);
    // SYNC_WAIT without EV_DISABLE on attach is EINVAL.
    let (st, out) = workloop_id_call(
        &mut kernel,
        id,
        existflags,
        &[ev(
            EVFILT_WORKLOOP,
            7,
            EV_ADD | EV_RECEIPT,
            NOTE_WL_SYNC_WAIT,
            0,
            0,
        )],
        4,
    );
    ok(&st, 1);
    assert_eq!(out[0].data, EINVAL as i64);

    let wake5 = ev(
        EVFILT_WORKLOOP,
        5,
        EV_ADD | EV_DISABLE,
        NOTE_WL_SYNC_WAKE,
        0,
        0,
    );
    let (st, _) = workloop_id_call(&mut kernel, id, existflags, &[wake5], 0);
    ok(&st, 0);
    let kq = kernel.sync.kqueues.workloops.get(&id).unwrap();
    assert_eq!(kq.borrow().workloop.as_ref().unwrap().owner, Some(1));
    let (st, out) = workloop_id_call(&mut kernel, id, existflags, &[], 4);
    ok(&st, 1);
    assert_eq!(out[0].ident, 5);
    assert_eq!(out[0].fflags & NOTE_WL_SYNC_WAKE, NOTE_WL_SYNC_WAKE);

    let wake9 = ev(
        EVFILT_WORKLOOP,
        9,
        EV_ADD | EV_DISABLE,
        NOTE_WL_SYNC_WAKE | NOTE_WL_END_OWNERSHIP,
        0,
        0,
    );
    let (st, _) = workloop_id_call(&mut kernel, id, existflags, &[wake9], 4);
    ok(&st, 0);
    let wait9 = ev(
        EVFILT_WORKLOOP,
        9,
        EV_ADD | EV_DISABLE,
        NOTE_WL_SYNC_WAIT,
        0,
        0,
    );
    let (st, _) = workloop_id_call(&mut kernel, id, existflags, &[wait9], 4);
    ok(&st, 0);
    let kq = kernel.sync.kqueues.workloops.get(&id).unwrap();
    assert_eq!(kq.borrow().workloop.as_ref().unwrap().owner, Some(1));

    let addr = kernel.memory.map_anon(0x4000, 0).unwrap();
    assert!(kernel.memory.write_u64(addr, 0x1111));
    let mut stale = ev(
        EVFILT_WORKLOOP,
        10,
        EV_ADD | EV_DISABLE,
        NOTE_WL_SYNC_WAIT | NOTE_WL_IGNORE_ESTALE,
        0,
        0,
    );
    stale.ext[EV_EXTIDX_WL_ADDR] = addr;
    stale.ext[EV_EXTIDX_WL_MASK] = 0xff;
    stale.ext[EV_EXTIDX_WL_VALUE] = 0x22;
    let before = kernel.sync.kqueues.workloops[&id].borrow().knotes.len();
    let (st, _) = workloop_id_call(&mut kernel, id, existflags, &[stale], 4);
    ok(&st, 0);
    let after = kernel.sync.kqueues.workloops[&id].borrow().knotes.len();
    assert_eq!(before, after);

    let mut stale2 = stale;
    stale2.flags = EV_ADD | EV_DISABLE | EV_RECEIPT;
    let (st, out) = workloop_id_call(&mut kernel, id, existflags, &[stale2], 4);
    ok(&st, 1);
    assert_eq!(out[0].flags, EV_ERROR);
    assert_eq!(out[0].data, 0);
    let mut stale3 = stale2;
    stale3.fflags = NOTE_WL_SYNC_WAIT;
    let (st, out) = workloop_id_call(&mut kernel, id, existflags, &[stale3], 4);
    ok(&st, 1);
    assert_eq!(out[0].data, ESTALE as i64);

    assert!(kernel.memory.write_u64(addr, THREAD_SELF_PORT as u64));
    let change_buf = kernel.memory.map_anon(0x4000, 0).unwrap();
    let mut discover = ev(
        EVFILT_WORKLOOP,
        11,
        EV_ADD | EV_DISABLE,
        NOTE_WL_SYNC_WAKE | NOTE_WL_DISCOVER_OWNER,
        0,
        0,
    );
    discover.ext[EV_EXTIDX_WL_ADDR] = addr;
    discover.ext[EV_EXTIDX_WL_MASK] = 0xffff;
    discover.ext[EV_EXTIDX_WL_VALUE] = THREAD_SELF_PORT as u64 & 0xffff;
    assert!(
        kernel
            .memory
            .write_bytes(change_buf, &discover.encode_qos())
    );
    let event = kernel.memory.map_anon(0x4000, 0).unwrap();
    let st = call(
        &mut kernel,
        SYS_KEVENT_ID,
        &[id, change_buf, 1, event, 4, 0, 0, existflags as u64],
    );
    ok(&st, 0);
    assert_eq!(
        kernel.memory.read_u64(change_buf + 64).unwrap(),
        THREAD_SELF_PORT as u64
    );
    let kq = kernel.sync.kqueues.workloops.get(&id).unwrap();
    assert_eq!(kq.borrow().workloop.as_ref().unwrap().owner, Some(1));
}
