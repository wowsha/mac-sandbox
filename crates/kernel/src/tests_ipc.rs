//! Kernel syscall tests for pipes, local sockets, POSIX shared memory,
//! file-backed mmap, mincore/msync and select/poll/pselect.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::abi as vabi;
use macsandbox_vfs::Vfs;

use crate::abi::*;
use crate::*;

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(!state.carry(), "expected carry clear, got {state:?}");
    assert_eq!(state.x[0], expected_x0, "unexpected x0: {state:?}");
    assert_eq!(state.x[1], 0, "x1 must be zero on success: {state:?}");
}

fn assert_err(state: &GuestState, expected_errno: u64) {
    assert!(
        state.carry(),
        "expected carry set for errno {expected_errno}: {state:?}"
    );
    assert_eq!(state.x[0], expected_errno);
    assert_eq!(state.x[1], 0);
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_u32_guest(kernel: &Kernel, addr: u64) -> u32 {
    kernel.memory.read_u32(addr).expect("mapped u32")
}

fn read_i32_guest(kernel: &Kernel, addr: u64) -> i32 {
    read_u32_guest(kernel, addr) as i32
}

fn read_bytes_guest(kernel: &Kernel, addr: u64, len: usize) -> Vec<u8> {
    kernel
        .memory
        .read_bytes(addr, len)
        .expect("mapped bytes")
        .to_vec()
}

fn put_cstr(kernel: &mut Kernel, bytes: &[u8]) -> u64 {
    let addr = map_scratch(kernel, 0x4000);
    let mut data = bytes.to_vec();
    data.push(0);
    write_guest(kernel, addr, &data);
    addr
}

fn read_stat64_guest(kernel: &Kernel, addr: u64) -> vabi::Stat64 {
    let bytes = read_bytes_guest(kernel, addr, vabi::STAT64_SIZE);
    vabi::Stat64::decode(&bytes).expect("decode stat64")
}

static NEXT_TREE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct VfsTree {
    root: std::path::PathBuf,
}

impl VfsTree {
    fn new() -> Self {
        let id = NEXT_TREE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-kernel-ipc-test-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create temp root");
        Self { root }
    }

    fn write(&self, rel: &str, data: &[u8]) {
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(p, data).expect("write temp file");
    }

    fn mkdir(&self, rel: &str) {
        std::fs::create_dir_all(self.root.join(rel)).expect("create temp dir");
    }

    fn kernel(&self) -> Kernel {
        Kernel::with_vfs(Vfs::new(self.root.clone()))
    }
}

impl Drop for VfsTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn pipe_read_write_fcntl_ioctl_and_eof_epipe() {
    let tree = VfsTree::new();
    let mut kernel = tree.kernel();

    let (_, state) = call_bsd(&mut kernel, SYS_PIPE, &[]);
    assert!(!state.carry());
    let rfd = state.x[0] as i32;
    let wfd = state.x[1] as i32;
    assert_eq!((rfd, wfd), (3, 4));

    let buf = map_scratch(&mut kernel, 0x8000);
    let out = map_scratch(&mut kernel, 0x8000);
    write_guest(&mut kernel, buf, b"hello");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[wfd as u64, buf, 5]);
    assert_ok(&state, 5);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[rfd as u64, out, 32]);
    assert_ok(&state, 5);
    assert_eq!(read_bytes_guest(&kernel, out, 5), b"hello");

    // Empty with writers open returns EAGAIN (single-threaded, never blocks).
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[rfd as u64, out, 32]);
    assert_err(&state, EAGAIN);

    // Access mode checks.
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[wfd as u64, out, 1]);
    assert_err(&state, EBADF);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[rfd as u64, buf, 1]);
    assert_err(&state, EBADF);

    // Non-seekable.
    let (_, state) = call_bsd(&mut kernel, SYS_PREAD, &[rfd as u64, out, 1, 0]);
    assert_err(&state, ESPIPE);
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[rfd as u64, 0, 0]);
    assert_err(&state, ESPIPE);

    // fstat reports a FIFO with 16 KiB pipe capacity.
    let statbuf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT64, &[rfd as u64, statbuf]);
    assert_ok(&state, 0);
    let st = read_stat64_guest(&kernel, statbuf);
    assert_eq!(st.st_mode & vabi::S_IFMT, vabi::S_IFIFO);
    assert_eq!(st.st_blksize, 16384);

    // fcntl on pipe descriptors.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[rfd as u64, vabi::F_GETFL as u64, 0],
    );
    assert_ok(&state, vabi::O_RDONLY as u64);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[rfd as u64, vabi::F_SETFL as u64, vabi::O_NONBLOCK as u64],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[rfd as u64, vabi::F_GETFL as u64, 0],
    );
    assert_ok(&state, vabi::O_NONBLOCK as u64);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[rfd as u64, vabi::F_SETFD as u64, vabi::FD_CLOEXEC as u64],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[rfd as u64, vabi::F_GETFD as u64, 0],
    );
    assert_ok(&state, vabi::FD_CLOEXEC as u64);
    // F_GETPATH on a pipe is EBADF (not a vnode).
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[rfd as u64, vabi::F_GETPATH as u64, out],
    );
    assert_err(&state, EBADF);
    // F_SETNOSIGPIPE / F_GETNOSIGPIPE round-trip.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[wfd as u64, vabi::F_SETNOSIGPIPE as u64, 1],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[wfd as u64, vabi::F_GETNOSIGPIPE as u64, 0],
    );
    assert_ok(&state, 1);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[wfd as u64, vabi::F_SETNOSIGPIPE as u64, 0],
    );
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[wfd as u64, vabi::F_GETNOSIGPIPE as u64, 0],
    );
    assert_ok(&state, 0);

    // ioctl FIONREAD / FIONBIO / unknown.
    write_guest(&mut kernel, buf, b"abc");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[wfd as u64, buf, 3]);
    assert_ok(&state, 3);
    let intbuf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, SYS_IOCTL, &[rfd as u64, FIONREAD, intbuf]);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, intbuf), 3);
    write_guest(&mut kernel, intbuf, &0i32.to_le_bytes());
    let (_, state) = call_bsd(&mut kernel, SYS_IOCTL, &[rfd as u64, FIONBIO, intbuf]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[rfd as u64, vabi::F_GETFL as u64, 0],
    );
    assert_ok(&state, 0);
    write_guest(&mut kernel, intbuf, &1i32.to_le_bytes());
    let (_, state) = call_bsd(&mut kernel, SYS_IOCTL, &[rfd as u64, FIONBIO, intbuf]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[rfd as u64, vabi::F_GETFL as u64, 0],
    );
    assert_ok(&state, vabi::O_NONBLOCK as u64);
    let (_, state) = call_bsd(&mut kernel, SYS_IOCTL, &[rfd as u64, FIONREAD, 0x10]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_IOCTL, &[rfd as u64, 0x2000_6603, intbuf]);
    assert_err(&state, ENOTTY);

    // dup shares the write endpoint: EOF only after both copies close.
    let (_, state) = call_bsd(&mut kernel, SYS_DUP, &[wfd as u64]);
    assert_ok(&state, 5);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[wfd as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[rfd as u64, out, 32]);
    assert_ok(&state, 3);
    assert_eq!(read_bytes_guest(&kernel, out, 3), b"abc");
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[rfd as u64, out, 32]);
    assert_err(&state, EAGAIN);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[5]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[rfd as u64, out, 32]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[rfd as u64]);
    assert_ok(&state, 0);

    // EPIPE when all readers are gone (no SIGPIPE delivery yet).
    let (_, state) = call_bsd(&mut kernel, SYS_PIPE, &[]);
    assert!(!state.carry());
    let rfd = state.x[0] as i32;
    let wfd = state.x[1] as i32;
    let (_, state) = call_bsd(&mut kernel, SYS_DUP2, &[wfd as u64, 20]);
    assert_ok(&state, 20);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[rfd as u64]);
    assert_ok(&state, 0);
    write_guest(&mut kernel, buf, b"x");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[20, buf, 1]);
    assert_err(&state, EPIPE);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[20]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[wfd as u64]);
    assert_ok(&state, 0);

    // 16 KiB capacity: partial write then EAGAIN, drain all bytes.
    let (_, state) = call_bsd(&mut kernel, SYS_PIPE, &[]);
    assert!(!state.carry());
    let rfd = state.x[0] as i32;
    let wfd = state.x[1] as i32;
    let big = map_scratch(&mut kernel, 0x8000);
    let pattern: Vec<u8> = (0..20000u32).map(|i| (i % 251) as u8).collect();
    write_guest(&mut kernel, big, &pattern);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[wfd as u64, big, 20000]);
    assert_ok(&state, 16384);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[wfd as u64, big, 1]);
    assert_err(&state, EAGAIN);
    let drain = map_scratch(&mut kernel, 0x8000);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[rfd as u64, drain, 20000]);
    assert_ok(&state, 16384);
    assert_eq!(read_bytes_guest(&kernel, drain, 16384), pattern[..16384]);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[rfd as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[wfd as u64]);
    assert_ok(&state, 0);
}

#[test]
fn socketpair_socket_shutdown_and_sockopts() {
    let tree = VfsTree::new();
    tree.write("file.txt", b"data");
    let mut kernel = tree.kernel();

    // socketpair(AF_UNIX, SOCK_STREAM, 0, sv).
    let sv = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SOCKETPAIR,
        &[AF_UNIX as u64, SOCK_STREAM as u64, 0, sv],
    );
    assert_ok(&state, 0);
    let fd0 = read_i32_guest(&kernel, sv);
    let fd1 = read_i32_guest(&kernel, sv + 4);
    assert_eq!((fd0, fd1), (3, 4));

    let buf = map_scratch(&mut kernel, 0x8000);
    let out = map_scratch(&mut kernel, 0x8000);
    write_guest(&mut kernel, buf, b"ping");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[fd0 as u64, buf, 4]);
    assert_ok(&state, 4);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[fd1 as u64, out, 16]);
    assert_ok(&state, 4);
    assert_eq!(read_bytes_guest(&kernel, out, 4), b"ping");
    write_guest(&mut kernel, buf, b"pong");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[fd1 as u64, buf, 4]);
    assert_ok(&state, 4);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[fd0 as u64, out, 16]);
    assert_ok(&state, 4);
    assert_eq!(read_bytes_guest(&kernel, out, 4), b"pong");

    // Empty stream read with peer open returns EAGAIN; fstat is S_IFSOCK.
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[fd0 as u64, out, 1]);
    assert_err(&state, EAGAIN);
    let statbuf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT, &[fd0 as u64, statbuf]);
    assert_ok(&state, 0);
    assert_eq!(
        read_stat64_guest(&kernel, statbuf).st_mode & vabi::S_IFMT,
        vabi::S_IFSOCK
    );
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[fd0 as u64, 0, 0]);
    assert_err(&state, ESPIPE);
    let (_, state) = call_bsd(&mut kernel, SYS_PREAD, &[fd0 as u64, out, 1, 0]);
    assert_err(&state, ESPIPE);

    // getsockopt / setsockopt (SOL_SOCKET options).
    let val = map_scratch(&mut kernel, 0x4000);
    let len = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, len, &64u32.to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETSOCKOPT,
        &[fd0 as u64, SOL_SOCKET as u64, SO_TYPE as u64, val, len],
    );
    assert_ok(&state, 0);
    assert_eq!(read_i32_guest(&kernel, val), SOCK_STREAM);
    assert_eq!(read_u32_guest(&kernel, len), 4);

    write_guest(&mut kernel, len, &4u32.to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETSOCKOPT,
        &[fd0 as u64, SOL_SOCKET as u64, SO_ERROR as u64, val, len],
    );
    assert_ok(&state, 0);
    assert_eq!(read_i32_guest(&kernel, val), 0);

    // SO_NOSIGPIPE via setsockopt/getsockopt, and F_GETNOSIGPIPE sees it.
    write_guest(&mut kernel, val, &1i32.to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SETSOCKOPT,
        &[fd0 as u64, SOL_SOCKET as u64, SO_NOSIGPIPE as u64, val, 4],
    );
    assert_ok(&state, 0);
    write_guest(&mut kernel, len, &4u32.to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETSOCKOPT,
        &[
            fd0 as u64,
            SOL_SOCKET as u64,
            SO_NOSIGPIPE as u64,
            val,
            len,
        ],
    );
    assert_ok(&state, 0);
    assert_eq!(read_i32_guest(&kernel, val), 1);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_FCNTL,
        &[fd0 as u64, vabi::F_GETNOSIGPIPE as u64, 0],
    );
    assert_ok(&state, 1);

    // Unknown option / too-small option buffer / bad level.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETSOCKOPT,
        &[fd0 as u64, SOL_SOCKET as u64, 0x7777, val, len],
    );
    assert_err(&state, ENOPROTOOPT);
    write_guest(&mut kernel, len, &2u32.to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETSOCKOPT,
        &[fd0 as u64, SOL_SOCKET as u64, SO_TYPE as u64, val, len],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETSOCKOPT,
        &[fd0 as u64, 1, SO_TYPE as u64, val, len],
    );
    assert_err(&state, ENOPROTOOPT);
    write_guest(&mut kernel, len, &4u32.to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETSOCKOPT,
        &[fd0 as u64, SOL_SOCKET as u64, SO_TYPE as u64, 0x10, len],
    );
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETSOCKOPT,
        &[fd0 as u64, SOL_SOCKET as u64, SO_TYPE as u64, val, 0x10],
    );
    assert_err(&state, EFAULT);

    // Non-socket descriptor -> ENOTSOCK; console fd -> ENOTSOCK.
    let path = put_cstr(&mut kernel, b"/file.txt");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[path, vabi::O_RDONLY as u64, 0],
    );
    assert_ok(&state, 5);
    let file_fd = state.x[0];
    kernel.memory.unmap(path, 0x4000).unwrap();
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETSOCKOPT,
        &[file_fd, SOL_SOCKET as u64, SO_TYPE as u64, val, len],
    );
    assert_err(&state, ENOTSOCK);
    let (_, state) = call_bsd(&mut kernel, SYS_SHUTDOWN, &[file_fd, SHUT_RD as u64]);
    assert_err(&state, ENOTSOCK);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETSOCKOPT,
        &[0, SOL_SOCKET as u64, SO_TYPE as u64, val, len],
    );
    assert_err(&state, ENOTSOCK);

    // shutdown(SHUT_WR) on fd1: fd0 drains then EOF, writes on fd1 EPIPE.
    write_guest(&mut kernel, buf, b"tail");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[fd1 as u64, buf, 4]);
    assert_ok(&state, 4);
    let (_, state) = call_bsd(&mut kernel, SYS_SHUTDOWN, &[fd1 as u64, SHUT_WR as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[fd0 as u64, out, 16]);
    assert_ok(&state, 4);
    assert_eq!(read_bytes_guest(&kernel, out, 4), b"tail");
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[fd0 as u64, out, 16]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[fd1 as u64, buf, 1]);
    assert_err(&state, EPIPE);
    let (_, state) = call_bsd(&mut kernel, SYS_SHUTDOWN, &[fd0 as u64, 9]);
    assert_err(&state, EINVAL);
    // Closing fd1 also makes fd0 EOF and fd0 writes EPIPE.
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[fd1 as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[fd0 as u64, buf, 1]);
    assert_err(&state, EPIPE);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[fd0 as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[file_fd]);
    assert_ok(&state, 0);

    // SOCK_DGRAM keeps message boundaries.
    let sv = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SOCKETPAIR,
        &[AF_UNIX as u64, SOCK_DGRAM as u64, 0, sv],
    );
    assert_ok(&state, 0);
    let d0 = read_i32_guest(&kernel, sv) as u64;
    let d1 = read_i32_guest(&kernel, sv + 4) as u64;
    for msg in [&b"one"[..], b"two", b"three"] {
        write_guest(&mut kernel, buf, msg);
        let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[d0, buf, msg.len() as u64]);
        assert_ok(&state, msg.len() as u64);
    }
    for msg in [&b"one"[..], b"two", b"three"] {
        let (_, state) = call_bsd(&mut kernel, SYS_READ, &[d1, out, 64]);
        assert_ok(&state, msg.len() as u64);
        assert_eq!(read_bytes_guest(&kernel, out, msg.len()), msg);
    }
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[d1, out, 64]);
    assert_err(&state, EAGAIN);
    // A datagram larger than the per-direction buffer is EMSGSIZE.
    let big = map_scratch(&mut kernel, 0x8000);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[d0, big, 20000]);
    assert_err(&state, EMSGSIZE);
    // Shutdown read on receiver -> 0; writing to it -> EPIPE.
    let (_, state) = call_bsd(&mut kernel, SYS_SHUTDOWN, &[d1, SHUT_RD as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[d1, out, 64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[d0, buf, 1]);
    assert_err(&state, EPIPE);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[d0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[d1]);
    assert_ok(&state, 0);

    // socket(): AF_UNIX creates an unconnected fd; other domains fail safely.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SOCKET,
        &[AF_UNIX as u64, SOCK_STREAM as u64, 0],
    );
    assert_ok(&state, 3);
    let sock_fd = 3u64;
    write_guest(&mut kernel, buf, b"x");
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[sock_fd, out, 1]);
    assert_err(&state, ENOTCONN);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[sock_fd, buf, 1]);
    assert_err(&state, ENOTCONN);
    let (_, state) = call_bsd(&mut kernel, SYS_SHUTDOWN, &[sock_fd, SHUT_RDWR as u64]);
    assert_err(&state, ENOTCONN);
    write_guest(&mut kernel, len, &4u32.to_le_bytes());
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_GETSOCKOPT,
        &[sock_fd, SOL_SOCKET as u64, SO_TYPE as u64, val, len],
    );
    assert_ok(&state, 0);
    assert_eq!(read_i32_guest(&kernel, val), SOCK_STREAM);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[sock_fd]);
    assert_ok(&state, 0);

    let (_, state) = call_bsd(&mut kernel, SYS_SOCKET, &[99, SOCK_STREAM as u64, 0]);
    assert_err(&state, EAFNOSUPPORT);
    let (_, state) = call_bsd(&mut kernel, SYS_SOCKET, &[AF_UNIX as u64, 99, 0]);
    assert_err(&state, EPROTOTYPE);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SOCKET,
        &[AF_UNIX as u64, SOCK_STREAM as u64, 6],
    );
    assert_err(&state, EPROTONOSUPPORT);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SOCKETPAIR,
        &[2, SOCK_STREAM as u64, 0, sv],
    );
    assert_err(&state, EAFNOSUPPORT);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SOCKETPAIR,
        &[AF_UNIX as u64, SOCK_STREAM as u64, 0, 0x10],
    );
    assert_err(&state, EFAULT);
    // Failed socketpair leaves no descriptors behind: next pipe gets 3/4.
    let (_, state) = call_bsd(&mut kernel, SYS_PIPE, &[]);
    assert!(!state.carry());
    assert_eq!((state.x[0], state.x[1]), (3, 4));
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[3]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[4]);
    assert_ok(&state, 0);
}

#[test]
fn shm_open_ftruncate_mmap_and_unlink() {
    let tree = VfsTree::new();
    tree.write("small.txt", b"abc");
    let mut kernel = tree.kernel();

    let name = put_cstr(&mut kernel, b"/testshm");
    let name2 = put_cstr(&mut kernel, b"/other");

    // Without O_CREAT a missing name is ENOENT.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SHM_OPEN,
        &[name, vabi::O_RDWR as u64, 0o600],
    );
    assert_err(&state, ENOENT);

    // Create with O_CREAT|O_RDWR; descriptor is FD_CLOEXEC.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SHM_OPEN,
        &[name, (vabi::O_RDWR | vabi::O_CREAT) as u64, 0o600],
    );
    assert_ok(&state, 3);
    let fd = 3u64;
    let (_, state) = call_bsd(&mut kernel, SYS_FCNTL, &[fd, vabi::F_GETFD as u64, 0]);
    assert_ok(&state, vabi::FD_CLOEXEC as u64);

    // Basic fstat: regular file with mode and zero size.
    let statbuf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT64, &[fd, statbuf]);
    assert_ok(&state, 0);
    let st = read_stat64_guest(&kernel, statbuf);
    assert_eq!(st.st_mode, vabi::S_IFREG | 0o600);
    assert_eq!(st.st_size, 0);

    // O_CREAT|O_EXCL on existing -> EEXIST.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SHM_OPEN,
        &[
            name,
            (vabi::O_RDWR | vabi::O_CREAT | vabi::O_EXCL) as u64,
            0o600,
        ],
    );
    assert_err(&state, EEXIST);
    // O_CREAT without O_EXCL opens the same object on a new description.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SHM_OPEN,
        &[name, (vabi::O_RDWR | vabi::O_CREAT) as u64, 0o600],
    );
    assert_ok(&state, 4);
    let fd2 = 4u64;
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT64, &[fd2, statbuf]);
    assert_ok(&state, 0);
    assert_eq!(read_stat64_guest(&kernel, statbuf).st_ino, st.st_ino);

    // ftruncate grows zero-filled storage.
    let (_, state) = call_bsd(&mut kernel, SYS_FTRUNCATE, &[fd, 0x5000]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT64, &[fd2, statbuf]);
    assert_ok(&state, 0);
    assert_eq!(read_stat64_guest(&kernel, statbuf).st_size, 0x5000);
    let (_, state) = call_bsd(&mut kernel, SYS_FTRUNCATE, &[fd, (-1i64) as u64]);
    assert_err(&state, EINVAL);

    // write/lseek/read through independent descriptions.
    let buf = map_scratch(&mut kernel, 0x4000);
    let out = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, buf, b"shared");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[fd, buf, 6]);
    assert_ok(&state, 6);
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[fd2, 0, vabi::SEEK_SET as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[fd2, out, 6]);
    assert_ok(&state, 6);
    assert_eq!(read_bytes_guest(&kernel, out, 6), b"shared");
    let (_, state) = call_bsd(&mut kernel, SYS_PREAD, &[fd2, out, 4, 2]);
    assert_ok(&state, 4);
    assert_eq!(read_bytes_guest(&kernel, out, 4), b"ared");

    // File-backed mmap MAP_PRIVATE of the shm object is a snapshot copy.
    let (_, state) = call_bsd(&mut kernel, SYS_FTRUNCATE, &[fd, 0x10000]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[fd, 0, vabi::SEEK_SET as u64]);
    assert_ok(&state, 0);
    let pattern: Vec<u8> = (0..0x10000u32).map(|i| (i % 253) as u8).collect();
    let big = map_scratch(&mut kernel, 0x10000);
    write_guest(&mut kernel, big, &pattern);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[fd, big, 0x10000]);
    assert_ok(&state, 0x10000);

    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0x8000, 3, MAP_PRIVATE, fd, 0],
    );
    assert_ok(&state, state.x[0]);
    let base = state.x[0];
    assert_eq!(
        read_bytes_guest(&kernel, base, 0x8000),
        pattern[..0x8000].to_vec()
    );
    // Writing the private mapping does not change the shm object.
    write_guest(&mut kernel, base, b"CHANGED!");
    let (_, state) = call_bsd(&mut kernel, SYS_PREAD, &[fd, out, 8, 0]);
    assert_ok(&state, 8);
    assert_eq!(read_bytes_guest(&kernel, out, 8), &pattern[..8]);
    // mprotect / madvise / msync / mincore on the mapping.
    let (_, state) = call_bsd(&mut kernel, SYS_MPROTECT, &[base, 0x4000, 1]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MADVISE, &[base, 0x8000, 4]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MSYNC, &[base, 0x8000, MS_SYNC]);
    assert_ok(&state, 0);
    let vec = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, vec, &[0u8; 16]);
    let (_, state) = call_bsd(&mut kernel, SYS_MINCORE, &[base, 0x8000, vec]);
    assert_ok(&state, 0);
    assert_eq!(&read_bytes_guest(&kernel, vec, 2), &[1, 1]);
    // Offset must be page-aligned; MAP_SHARED is unsupported.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0x4000, 3, MAP_PRIVATE, fd, 0x1000],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0x4000, 3, MAP_SHARED, fd, 0],
    );
    assert_ok(&state, state.x[0]);
    let shared = state.x[0];
    assert_eq!(
        read_bytes_guest(&kernel, shared, 0x4000),
        pattern[..0x4000].to_vec()
    );
    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[shared, 0x4000]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0x4000, 3, MAP_PRIVATE, fd, (-0x4000i64) as u64],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[base, 0x8000]);
    assert_ok(&state, 0);

    // MAP_FIXED file-backed mapping at a host-granularity aligned address.
    const FIXED: u64 = 0x4002_0000; // 64 KiB aligned (Windows allocation granularity)
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[
            FIXED,
            0x4000,
            (VM_PROT_READ | VM_PROT_WRITE) as u64,
            MAP_PRIVATE | MAP_FIXED,
            fd,
            0x4000,
        ],
    );
    assert_ok(&state, FIXED);
    assert_eq!(
        read_bytes_guest(&kernel, FIXED, 0x4000),
        pattern[0x4000..0x8000].to_vec()
    );
    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[FIXED, 0x4000]);
    assert_ok(&state, 0);

    // O_WRONLY shm descriptor cannot be mapped PROT_READ.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SHM_OPEN,
        &[name, (vabi::O_WRONLY | vabi::O_CREAT) as u64, 0o600],
    );
    assert_ok(&state, 5);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0x4000, VM_PROT_READ as u64, MAP_PRIVATE, 5, 0],
    );
    assert_err(&state, EACCES);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[5]);
    assert_ok(&state, 0);

    // O_TRUNC clears an existing object on open.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SHM_OPEN,
        &[name, (vabi::O_RDWR | vabi::O_TRUNC) as u64, 0o600],
    );
    assert_ok(&state, 5);
    let (_, state) = call_bsd(&mut kernel, SYS_FSTAT64, &[5, statbuf]);
    assert_ok(&state, 0);
    assert_eq!(read_stat64_guest(&kernel, statbuf).st_size, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[5]);
    assert_ok(&state, 0);

    // Refill after O_TRUNC so the unlinked descriptor still has content.
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[fd, 0, vabi::SEEK_SET as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[fd, buf, 6]);
    assert_ok(&state, 6);

    // shm_unlink: open descriptors keep working, name disappears.
    let (_, state) = call_bsd(&mut kernel, SYS_SHM_UNLINK, &[name]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_SHM_OPEN, &[name, vabi::O_RDWR as u64, 0]);
    assert_err(&state, ENOENT);
    let (_, state) = call_bsd(&mut kernel, SYS_SHM_UNLINK, &[name]);
    assert_err(&state, ENOENT);
    let (_, state) = call_bsd(&mut kernel, SYS_LSEEK, &[fd, 0, vabi::SEEK_SET as u64]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[fd, out, 6]);
    assert_ok(&state, 6);

    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SHM_OPEN,
        &[name2, (vabi::O_RDWR | vabi::O_CREAT) as u64, 0o600],
    );
    assert_ok(&state, 5);
    let (_, state) = call_bsd(&mut kernel, SYS_SHM_UNLINK, &[name2]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[5]);
    assert_ok(&state, 0);

    let empty = put_cstr(&mut kernel, b"");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SHM_OPEN,
        &[empty, (vabi::O_CREAT | vabi::O_RDWR) as u64, 0o600],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_SHM_UNLINK, &[empty]);
    assert_err(&state, EINVAL);
    let long = put_cstr(&mut kernel, &[b'a'; 40]);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SHM_OPEN,
        &[long, (vabi::O_CREAT | vabi::O_RDWR) as u64, 0o600],
    );
    assert_err(&state, ENAMETOOLONG);
    let (_, state) = call_bsd(&mut kernel, SYS_SHM_UNLINK, &[long]);
    assert_err(&state, EINVAL);
    // Bad guest names are EFAULT.
    let (_, state) = call_bsd(&mut kernel, SYS_SHM_OPEN, &[0x10, 0, 0]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_SHM_UNLINK, &[0x10]);
    assert_err(&state, EFAULT);

    // ftruncate on an O_RDONLY descriptor -> EINVAL (and on console -> EINVAL).
    let path = put_cstr(&mut kernel, b"/small.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[path, vabi::O_RDONLY as u64, 0]);
    assert_ok(&state, 5);
    let (_, state) = call_bsd(&mut kernel, SYS_FTRUNCATE, &[5, 1]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_FTRUNCATE, &[0, 1]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[fd2]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[fd]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[5]);
    assert_ok(&state, 0);
}

#[test]
fn mmap_file_backed_vfs_mincore_and_msync() {
    let tree = VfsTree::new();
    let content: Vec<u8> = (0..0x3000u32).map(|i| (i % 251) as u8).collect();
    tree.write("data.bin", &content);
    tree.mkdir("dir");
    let mut kernel = tree.kernel();

    let path = put_cstr(&mut kernel, b"/data.bin");
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[path, vabi::O_RDONLY as u64, 0]);
    assert_ok(&state, 3);
    let fd = 3u64;
    kernel.memory.unmap(path, 0x4000).unwrap();

    // len 0x5000 rounds to 0x8000; 0x3000 file bytes + zero tail past EOF.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[
            0,
            0x5000,
            (VM_PROT_READ | VM_PROT_WRITE) as u64,
            MAP_PRIVATE,
            fd,
            0,
        ],
    );
    assert_ok(&state, state.x[0]);
    let base = state.x[0];
    assert!(base.is_multiple_of(GUEST_PAGE_SIZE));
    assert_eq!(read_bytes_guest(&kernel, base, 0x3000), content);
    assert_eq!(
        read_bytes_guest(&kernel, base + 0x3000, 0x5000 - 0x3000),
        vec![0u8; 0x2000]
    );
    assert!(kernel.memory.is_mapped(base, 0x8000));

    // MAP_PRIVATE modifications do not modify the host file.
    write_guest(&mut kernel, base, b"MODIFIED");
    let buf = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(&mut kernel, SYS_PREAD, &[fd, buf, 8, 0]);
    assert_ok(&state, 8);
    assert_eq!(read_bytes_guest(&kernel, buf, 8), &content[..8]);

    // Non-page-aligned offset rejected (16 KiB guest page).
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0x4000, VM_PROT_READ as u64, MAP_PRIVATE, fd, 0x1000],
    );
    assert_err(&state, EINVAL);
    // Offset 0x4000 is valid but past EOF -> all zeros.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0x4000, VM_PROT_READ as u64, MAP_PRIVATE, fd, 0x4000],
    );
    assert_ok(&state, state.x[0]);
    let past = state.x[0];
    assert_eq!(read_bytes_guest(&kernel, past, 0x4000), vec![0u8; 0x4000]);
    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[past, 0x4000]);
    assert_ok(&state, 0);

    // PROT_READ mapping still readable; mprotect/madvise succeed.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0x3000, VM_PROT_READ as u64, MAP_PRIVATE, fd, 0],
    );
    assert_ok(&state, state.x[0]);
    let ro = state.x[0];
    assert_eq!(read_bytes_guest(&kernel, ro, 0x3000), content);
    let (_, state) = call_bsd(&mut kernel, SYS_MPROTECT, &[ro, 0x4000, 3]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MPROTECT, &[ro, 0x4000, 0x80]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_MADVISE, &[ro, 0x4000, 1]);
    assert_ok(&state, 0);

    // msync validation.
    let (_, state) = call_bsd(&mut kernel, SYS_MSYNC, &[ro, 0x4000, 0]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MSYNC_NOCANCEL, &[ro, 0x4000, MS_ASYNC]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_MSYNC, &[ro, 0x4000, 0x80]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_MSYNC, &[ro, 0, 0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_MSYNC, &[ro + 0x10, 0x4000, 0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_MSYNC, &[0x4002_0000, 0x4000, 0]);
    assert_err(&state, ENOMEM);

    // mincore validation and residency bits.
    let vec = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, vec, &[0u8; 16]);
    let (_, state) = call_bsd(&mut kernel, SYS_MINCORE, &[ro, 0x4000, vec]);
    assert_ok(&state, 0);
    assert_eq!(read_bytes_guest(&kernel, vec, 1), vec![1u8]);
    let (_, state) = call_bsd(&mut kernel, SYS_MINCORE, &[ro, 0, vec]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_MINCORE, &[ro + 0x10, 0x4000, vec]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_MINCORE, &[ro, 0x4000, 0x10]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_MINCORE, &[0x4002_0000, 0x4000, vec]);
    assert_err(&state, ENOMEM);
    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[ro, 0x4000]);
    assert_ok(&state, 0);

    // Error cases: unreachable fd, console fd, directory, no MAP_PRIVATE/SHARED.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0x4000, VM_PROT_READ as u64, MAP_PRIVATE, 99, 0],
    );
    assert_err(&state, EBADF);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0x4000, VM_PROT_READ as u64, MAP_PRIVATE, 0, 0],
    );
    assert_err(&state, ENODEV);

    let dir_path = put_cstr(&mut kernel, b"/dir");
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_OPEN,
        &[dir_path, (vabi::O_RDONLY | vabi::O_DIRECTORY) as u64, 0],
    );
    assert_ok(&state, 4);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0x4000, VM_PROT_READ as u64, MAP_PRIVATE, 4, 0],
    );
    assert_err(&state, ENODEV);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[4]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[0, 0x4000, VM_PROT_READ as u64, 0, fd, 0],
    );
    assert_err(&state, EINVAL);

    // MAP_FIXED file-backed replaces an existing anonymous mapping.
    const FIXED: u64 = 0x4002_0000;
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[
            FIXED,
            0x4000,
            3,
            MAP_ANON | MAP_PRIVATE | MAP_FIXED,
            u64::MAX,
            0,
        ],
    );
    assert_ok(&state, FIXED);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[
            FIXED,
            0x4000,
            (VM_PROT_READ | VM_PROT_WRITE) as u64,
            MAP_PRIVATE | MAP_FIXED,
            fd,
            0,
        ],
    );
    assert_ok(&state, FIXED);
    assert_eq!(read_bytes_guest(&kernel, FIXED, 0x3000), content);
    // Unaligned fixed address rejected.
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_MMAP,
        &[
            FIXED + 0x10,
            0x4000,
            VM_PROT_READ as u64,
            MAP_PRIVATE | MAP_FIXED,
            fd,
            0,
        ],
    );
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[FIXED, 0x4000]);
    assert_ok(&state, 0);

    let (_, state) = call_bsd(&mut kernel, SYS_MUNMAP, &[base, 0x8000]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[fd]);
    assert_ok(&state, 0);
}

fn fd_set_word(fds: &[usize]) -> u32 {
    let mut word = 0u32;
    for &fd in fds {
        assert!(fd < 32);
        word |= 1u32 << fd;
    }
    word
}

fn put_pollfds(kernel: &mut Kernel, addr: u64, entries: &[(i32, i16)]) {
    let mut bytes = Vec::new();
    for (fd, events) in entries {
        bytes.extend_from_slice(&fd.to_le_bytes());
        bytes.extend_from_slice(&events.to_le_bytes());
        bytes.extend_from_slice(&0i16.to_le_bytes());
    }
    write_guest(kernel, addr, &bytes);
}

fn read_poll_revents(kernel: &Kernel, addr: u64, count: usize) -> Vec<i16> {
    let bytes = read_bytes_guest(kernel, addr, count * 8);
    (0..count)
        .map(|i| i16::from_le_bytes([bytes[i * 8 + 6], bytes[i * 8 + 7]]))
        .collect()
}

#[test]
fn select_poll_and_pselect_readiness_and_timeouts() {
    let tree = VfsTree::new();
    tree.write("reg.txt", b"file-data");
    let mut kernel = tree.kernel();

    let path = put_cstr(&mut kernel, b"/reg.txt");
    let (_, state) = call_bsd(&mut kernel, SYS_OPEN, &[path, vabi::O_RDONLY as u64, 0]);
    assert_ok(&state, 3);
    let file_fd = 3usize;
    kernel.memory.unmap(path, 0x4000).unwrap();

    let (_, state) = call_bsd(&mut kernel, SYS_PIPE, &[]);
    assert!(!state.carry());
    let rfd = state.x[0] as i32;
    let wfd = state.x[1] as i32;
    assert_eq!((rfd, wfd), (4, 5));

    let sv = map_scratch(&mut kernel, 0x4000);
    let (_, state) = call_bsd(
        &mut kernel,
        SYS_SOCKETPAIR,
        &[AF_UNIX as u64, SOCK_STREAM as u64, 0, sv],
    );
    assert_ok(&state, 0);
    let s0 = read_i32_guest(&kernel, sv) as usize;
    let s1 = read_i32_guest(&kernel, sv + 4) as usize;
    assert_eq!((s0, s1), (6, 7));

    // select: file readable, console stdout writable, pipe write end
    // writable, empty pipe/socket read ends not ready.
    let in_set = map_scratch(&mut kernel, 0x4000);
    let out_set = map_scratch(&mut kernel, 0x4000);
    let ex_set = map_scratch(&mut kernel, 0x4000);
    let zero_word = [0u8; 4];
    write_guest(
        &mut kernel,
        in_set,
        &fd_set_word(&[file_fd, rfd as usize, s0]).to_le_bytes(),
    );
    write_guest(
        &mut kernel,
        out_set,
        &fd_set_word(&[1, wfd as usize]).to_le_bytes(),
    );
    write_guest(&mut kernel, ex_set, &zero_word);
    let (_, state) = call_bsd(&mut kernel, SYS_SELECT, &[8, in_set, out_set, ex_set, 0]);
    assert_ok(&state, 3);
    assert_eq!(read_u32_guest(&kernel, in_set), 1 << file_fd);
    assert_eq!(
        read_u32_guest(&kernel, out_set),
        (1 << 1) | (1 << wfd as usize)
    );
    assert_eq!(read_u32_guest(&kernel, ex_set), 0);

    // Accumulate data in the pipe and socket, then select both read ends.
    let buf = map_scratch(&mut kernel, 0x4000);
    let out = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, buf, b"hi");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[wfd as u64, buf, 2]);
    assert_ok(&state, 2);
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[s1 as u64, buf, 2]);
    assert_ok(&state, 2);
    write_guest(
        &mut kernel,
        in_set,
        &fd_set_word(&[rfd as usize, s0]).to_le_bytes(),
    );
    let (_, state) = call_bsd(&mut kernel, SYS_SELECT, &[8, in_set, 0, 0, 0]);
    assert_ok(&state, 2);
    assert_eq!(
        read_u32_guest(&kernel, in_set),
        (1 << rfd as usize) | (1 << s0)
    );

    // Drain both; select with a zero timeval reports timeout (0) and clears sets.
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[rfd as u64, out, 2]);
    assert_ok(&state, 2);
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[s0 as u64, out, 2]);
    assert_ok(&state, 2);
    let tv = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, tv, &[0u8; 16]);
    write_guest(
        &mut kernel,
        in_set,
        &fd_set_word(&[rfd as usize, s0]).to_le_bytes(),
    );
    let (_, state) = call_bsd(&mut kernel, SYS_SELECT, &[8, in_set, 0, 0, tv]);
    assert_ok(&state, 0);
    assert_eq!(read_u32_guest(&kernel, in_set), 0);

    // select EBADF for a closed descriptor bit; validation errors.
    write_guest(&mut kernel, in_set, &fd_set_word(&[8]).to_le_bytes());
    let (_, state) = call_bsd(&mut kernel, SYS_SELECT, &[9, in_set, 0, 0, tv]);
    assert_err(&state, EBADF);
    let (_, state) = call_bsd(&mut kernel, SYS_SELECT, &[2000, in_set, 0, 0, tv]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_SELECT, &[(-1i64) as u64, in_set, 0, 0, tv]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_SELECT, &[8, 0x10, 0, 0, tv]);
    assert_err(&state, EFAULT);
    let (_, state) = call_bsd(&mut kernel, SYS_SELECT, &[8, 0, 0, 0, 0x10]);
    assert_err(&state, EFAULT);
    let bad_tv = map_scratch(&mut kernel, 0x4000);
    let mut bad_bytes = [0u8; 16];
    bad_bytes[8..12].copy_from_slice(&1_000_000i32.to_le_bytes());
    write_guest(&mut kernel, bad_tv, &bad_bytes);
    let (_, state) = call_bsd(&mut kernel, SYS_SELECT, &[8, 0, 0, 0, bad_tv]);
    assert_err(&state, EINVAL);

    // Console fds: fd0 readable, fd1 writable, neither EBADF.
    write_guest(&mut kernel, in_set, &fd_set_word(&[0]).to_le_bytes());
    write_guest(&mut kernel, out_set, &fd_set_word(&[1]).to_le_bytes());
    let (_, state) = call_bsd(&mut kernel, SYS_SELECT, &[2, in_set, out_set, 0, tv]);
    assert_ok(&state, 2);
    assert_eq!(read_u32_guest(&kernel, in_set), 1);
    assert_eq!(read_u32_guest(&kernel, out_set), 1 << 1);

    // select timeout waits briefly (20 ms) then returns 0.
    let mut wait_tv = [0u8; 16];
    wait_tv[8..12].copy_from_slice(&20_000i32.to_le_bytes());
    write_guest(&mut kernel, tv, &wait_tv);
    write_guest(
        &mut kernel,
        in_set,
        &fd_set_word(&[rfd as usize]).to_le_bytes(),
    );
    let start = Instant::now();
    let (_, state) = call_bsd(&mut kernel, SYS_SELECT, &[8, in_set, 0, 0, tv]);
    let elapsed = start.elapsed();
    assert_ok(&state, 0);
    assert!(
        elapsed >= std::time::Duration::from_millis(5),
        "select did not wait: {elapsed:?}"
    );
    assert_eq!(read_u32_guest(&kernel, in_set), 0);

    // Closing the pipe write end makes the read end readable (EOF) + HUP.
    let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[wfd as u64]);
    assert_ok(&state, 0);
    write_guest(
        &mut kernel,
        in_set,
        &fd_set_word(&[rfd as usize]).to_le_bytes(),
    );
    let (_, state) = call_bsd(&mut kernel, SYS_SELECT, &[8, in_set, 0, 0, tv]);
    assert_ok(&state, 1);
    assert_eq!(read_u32_guest(&kernel, in_set), 1 << rfd as usize);

    // pselect uses a timespec; mask pointer is read and ignored.
    let ts = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, ts, &[0u8; 16]);
    let mask = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, mask, &0u32.to_le_bytes());
    write_guest(
        &mut kernel,
        in_set,
        &fd_set_word(&[rfd as usize]).to_le_bytes(),
    );
    let (_, state) = call_bsd(&mut kernel, SYS_PSELECT, &[8, in_set, 0, 0, ts, mask]);
    assert_ok(&state, 1);
    let (_, state) = call_bsd(&mut kernel, SYS_PSELECT_NOCANCEL, &[8, 0, 0, 0, ts, mask]);
    assert_ok(&state, 0);
    let (_, state) = call_bsd(&mut kernel, SYS_PSELECT, &[8, 0, 0, 0, ts, 0x10]);
    assert_err(&state, EFAULT);
    let mut bad_ts = [0u8; 16];
    bad_ts[8..16].copy_from_slice(&1_000_000_000i64.to_le_bytes());
    let bad_ts_addr = map_scratch(&mut kernel, 0x4000);
    write_guest(&mut kernel, bad_ts_addr, &bad_ts);
    let (_, state) = call_bsd(&mut kernel, SYS_PSELECT, &[8, 0, 0, 0, bad_ts_addr, 0]);
    assert_err(&state, EINVAL);
    let neg_ts = map_scratch(&mut kernel, 0x4000);
    let mut neg_bytes = [0u8; 16];
    neg_bytes[0..8].copy_from_slice(&(-1i64).to_le_bytes());
    write_guest(&mut kernel, neg_ts, &neg_bytes);
    let (_, state) = call_bsd(&mut kernel, SYS_PSELECT, &[8, 0, 0, 0, neg_ts, 0]);
    assert_err(&state, EINVAL);

    // poll: console fd0 IN, fd1 OUT, invalid fd NVAL, negative fd ignored.
    let pollfds = map_scratch(&mut kernel, 0x4000);
    put_pollfds(
        &mut kernel,
        pollfds,
        &[(0, POLLIN), (1, POLLOUT), (99, POLLIN), (-1, POLLIN)],
    );
    let (_, state) = call_bsd(&mut kernel, SYS_POLL, &[pollfds, 4, 0]);
    assert_ok(&state, 3);
    let rev = read_poll_revents(&kernel, pollfds, 4);
    assert_eq!(rev[0] & POLLIN, POLLIN);
    assert_eq!(rev[1] & POLLOUT, POLLOUT);
    assert_eq!(rev[2], POLLNVAL);
    assert_eq!(rev[3], 0);

    // poll on the EOF pipe read end reports POLLIN|POLLHUP.
    put_pollfds(&mut kernel, pollfds, &[(rfd, POLLIN | POLLOUT)]);
    let (_, state) = call_bsd(&mut kernel, SYS_POLL, &[pollfds, 1, 0]);
    assert_ok(&state, 1);
    let rev = read_poll_revents(&kernel, pollfds, 1);
    assert_eq!(rev[0] & POLLIN, POLLIN);
    assert_eq!(rev[0] & POLLHUP, POLLHUP);
    assert_eq!(rev[0] & POLLOUT, 0);

    // Socket pair: data makes peer readable, writable when open.
    put_pollfds(
        &mut kernel,
        pollfds,
        &[(s0 as i32, POLLIN), (s1 as i32, POLLOUT)],
    );
    let (_, state) = call_bsd(&mut kernel, SYS_POLL, &[pollfds, 2, 0]);
    assert_ok(&state, 1);
    let rev = read_poll_revents(&kernel, pollfds, 2);
    assert_eq!(rev[0], 0);
    assert_eq!(rev[1] & POLLOUT, POLLOUT);
    write_guest(&mut kernel, buf, b"yo");
    let (_, state) = call_bsd(&mut kernel, SYS_WRITE, &[s1 as u64, buf, 2]);
    assert_ok(&state, 2);
    let (_, state) = call_bsd(&mut kernel, SYS_POLL, &[pollfds, 2, 0]);
    assert_ok(&state, 2);
    let rev = read_poll_revents(&kernel, pollfds, 2);
    assert_eq!(rev[0] & POLLIN, POLLIN);
    assert_eq!(rev[1] & POLLOUT, POLLOUT);

    // poll timeout waits briefly and returns 0; negative timeout with no
    // ready descriptors also returns 0 immediately.
    let (_, state) = call_bsd(&mut kernel, SYS_READ, &[s0 as u64, out, 2]);
    assert_ok(&state, 2);
    put_pollfds(&mut kernel, pollfds, &[(s0 as i32, POLLIN)]);
    let start = Instant::now();
    let (_, state) = call_bsd(&mut kernel, SYS_POLL, &[pollfds, 1, 20]);
    let elapsed = start.elapsed();
    assert_ok(&state, 0);
    assert!(
        elapsed >= std::time::Duration::from_millis(5),
        "poll did not wait: {elapsed:?}"
    );
    let start = Instant::now();
    let (_, state) = call_bsd(&mut kernel, SYS_POLL, &[pollfds, 1, (-1i64) as u64]);
    assert_ok(&state, 0);
    assert!(start.elapsed() < std::time::Duration::from_millis(500));

    // poll validation.
    let (_, state) = call_bsd(&mut kernel, SYS_POLL, &[pollfds, 5000, 0]);
    assert_err(&state, EINVAL);
    let (_, state) = call_bsd(&mut kernel, SYS_POLL, &[0x10, 1, 0]);
    assert_err(&state, EFAULT);
    put_pollfds(&mut kernel, pollfds, &[(file_fd as i32, POLLIN | POLLOUT)]);
    let (_, state) = call_bsd(&mut kernel, SYS_POLL, &[pollfds, 1, 0]);
    assert_ok(&state, 1);
    let rev = read_poll_revents(&kernel, pollfds, 1);
    assert_eq!(rev[0] & (POLLIN | POLLOUT), POLLIN | POLLOUT);

    for fd in [3u64, rfd as u64, s0 as u64, s1 as u64] {
        let (_, state) = call_bsd(&mut kernel, SYS_CLOSE, &[fd]);
        assert_ok(&state, 0);
    }
}
