//! Descriptor readiness snapshots for `kqueue(2)` filters and non-VFS slot
//! reservation.
//!
//! The kernel layer owns descriptors for non-file objects (kqueues). To keep
//! them in the same descriptor number space as VFS descriptors, the VFS can
//! reserve a slot; `open`, `pipe`, `dup`, and `fcntl(F_DUPFD)` skip reserved
//! slots. [`Vfs::fd_poll`] exposes a read-only snapshot of a descriptor's
//! readiness for `EVFILT_READ` / `EVFILT_WRITE` without consuming data.

use super::*;

/// Capacity reported for synthetic pipes (bytes writable before full).
pub const PIPE_CAPACITY: usize = crate::ipc::PIPE_CAPACITY;

/// Broad object class of an open descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdPollKind {
    File,
    Dir,
    Device,
    PipeRead,
    PipeWrite,
    Socket,
}

/// Readiness snapshot for one descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdPoll {
    pub kind: FdPollKind,
    /// The descriptor's access mode permits reading.
    pub readable: bool,
    /// The descriptor's access mode permits writing.
    pub writable: bool,
    /// Bytes currently readable (regular file remaining, pipe buffer, or a
    /// synthetic positive value for infinite devices).
    pub read_bytes: i64,
    /// Bytes currently writable without blocking (pipe space or synthetic 1).
    pub write_bytes: i64,
    /// Reading reached end-of-file (regular file at/past size, `/dev/null`, or
    /// pipe buffer empty with no writers left).
    pub read_eof: bool,
    /// Writing has no reader left (broken pipe).
    pub write_eof: bool,
    /// Current descriptor offset (regular files, devices, dirs).
    pub offset: i64,
    /// Regular file size snapshot (`0` for non-files).
    pub size: i64,
}

impl Vfs {
    /// Reserves the lowest free descriptor slot `>= FIRST_FD` for a kernel
    /// object such as a kqueue. The slot is skipped by VFS allocation.
    pub fn reserve_fd(&mut self) -> Result<i32, VfsError> {
        for fd in FIRST_FD..MAX_OPEN_FDS {
            if !self.fds.contains_key(&fd) && !self.reserved.contains(&fd) {
                self.reserved.insert(fd);
                return Ok(fd);
            }
        }
        Err(err(EMFILE))
    }

    /// Reserves a specific descriptor number for a kernel object (used by
    /// `dup2` onto a kernel-object slot).
    pub fn reserve_fd_at(&mut self, fd: i32) -> Result<(), VfsError> {
        if !(FIRST_FD..MAX_OPEN_FDS).contains(&fd) {
            return Err(err(EBADF));
        }
        if self.fds.contains_key(&fd) {
            // Replacing an open VFS descriptor from the kernel layer closes it.
            self.fds.remove(&fd);
        }
        self.reserved.insert(fd);
        Ok(())
    }

    /// Releases a descriptor slot previously reserved by [`Self::reserve_fd`].
    pub fn release_fd(&mut self, fd: i32) {
        self.reserved.remove(&fd);
    }

    /// True when `fd` is reserved for a non-VFS kernel object.
    pub fn is_reserved(&self, fd: i32) -> bool {
        self.reserved.contains(&fd)
    }

    /// True when `fd` is an open VFS descriptor or a reserved kernel slot.
    pub fn is_open_or_reserved(&self, fd: i32) -> bool {
        self.fds.contains_key(&fd) || self.reserved.contains(&fd)
    }

    /// Access modes of `fd` as `(can_read, can_write)` without consulting
    /// current readiness. Used by `EVFILT_READ`/`EVFILT_WRITE` registration,
    /// which must succeed for a valid descriptor whose data is not ready yet.
    pub fn fd_access(&self, fd: i32) -> Result<(bool, bool), VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        let access = of.access_mode();
        let mut can_read = access != O_WRONLY;
        let mut can_write = access != O_RDONLY;
        match &of.kind {
            Kind::Dir(_) => {
                can_read = true;
                can_write = false;
            }
            Kind::Virtual(_) => {
                can_read = true;
                can_write = false;
            }
            Kind::Stdio(slot) => {
                can_read = *slot == 0;
                can_write = *slot != 0;
            }
            Kind::Pipe { writer, .. } | Kind::BrokerPipe { writer, .. } => {
                can_read = !*writer;
                can_write = *writer;
            }
            Kind::Socket(_) => {
                can_read = access != O_WRONLY;
                can_write = access != O_RDONLY;
            }
            _ => {}
        }
        Ok((can_read, can_write))
    }

    /// Returns a readiness snapshot for `fd`, or `EBADF` when it is not open.
    pub fn fd_poll(&self, fd: i32) -> Result<FdPoll, VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        let access = of.access_mode();
        let can_read = access != O_WRONLY;
        let can_write = access != O_RDONLY;
        let base = FdPoll {
            kind: FdPollKind::File,
            readable: can_read,
            writable: can_write,
            read_bytes: 0,
            write_bytes: 0,
            read_eof: false,
            write_eof: false,
            offset: of.offset,
            size: 0,
        };
        match &of.kind {
            Kind::File(_) => {
                let size = of.stat.st_size.max(0);
                let remaining = (size - of.offset).max(0);
                Ok(FdPoll {
                    kind: FdPollKind::File,
                    read_bytes: if can_read { remaining } else { 0 },
                    write_bytes: if can_write { 1 } else { 0 },
                    read_eof: can_read && remaining == 0,
                    size,
                    ..base
                })
            }
            Kind::Dir(_) => Ok(FdPoll {
                kind: FdPollKind::Dir,
                readable: false,
                writable: false,
                ..base
            }),
            Kind::Virtual(data) => {
                let size = data.len() as i64;
                let remaining = (size - of.offset).max(0);
                Ok(FdPoll {
                    kind: FdPollKind::File,
                    readable: can_read,
                    writable: false,
                    read_bytes: if can_read { remaining } else { 0 },
                    write_bytes: 0,
                    read_eof: can_read && remaining == 0,
                    size,
                    ..base
                })
            }
            Kind::Stdio(slot) => Ok(FdPoll {
                kind: FdPollKind::Device,
                readable: can_read && *slot == 0,
                writable: can_write && *slot != 0,
                read_bytes: if can_read && *slot == 0 { 1 } else { 0 },
                write_bytes: if can_write && *slot != 0 { 1 } else { 0 },
                read_eof: false,
                write_eof: false,
                ..base
            }),
            Kind::Dev(dev) => {
                if let Some(info) = dev.disk_info() {
                    let size = info.size_bytes();
                    let off = u64::try_from(of.offset.max(0)).unwrap_or(u64::MAX);
                    let remaining = size.saturating_sub(off);
                    return Ok(FdPoll {
                        kind: FdPollKind::Device,
                        readable: can_read && remaining > 0,
                        writable: false,
                        read_bytes: if can_read {
                            remaining.min(i64::MAX as u64) as i64
                        } else {
                            0
                        },
                        write_bytes: 0,
                        read_eof: can_read && remaining == 0,
                        ..base
                    });
                }
                let infinite = *dev != DevKind::Null;
                let read_bytes = if can_read && infinite { 1 } else { 0 };
                Ok(FdPoll {
                    kind: FdPollKind::Device,
                    read_bytes,
                    write_bytes: if can_write { 1 } else { 0 },
                    read_eof: can_read && !infinite,
                    ..base
                })
            }
            Kind::Pipe { state, writer } => {
                let state = state.borrow();
                if *writer {
                    let used = state.bytes_available().min(state.capacity());
                    Ok(FdPoll {
                        kind: FdPollKind::PipeWrite,
                        readable: false,
                        writable: true,
                        write_bytes: (state.capacity() - used) as i64,
                        write_eof: state.readers == 0,
                        ..base
                    })
                } else {
                    let len = state.bytes_available() as i64;
                    Ok(FdPoll {
                        kind: FdPollKind::PipeRead,
                        readable: true,
                        writable: false,
                        read_bytes: len,
                        read_eof: len == 0 && state.writers == 0,
                        ..base
                    })
                }
            }
            Kind::BrokerPipe {
                client,
                handle,
                writer,
                capacity: _capacity,
            } => {
                let p = client.poll(*handle)?;
                if *writer {
                    Ok(FdPoll {
                        kind: FdPollKind::PipeWrite,
                        readable: false,
                        writable: p.writable,
                        write_bytes: p.write_bytes as i64,
                        write_eof: p.write_eof,
                        ..base
                    })
                } else {
                    Ok(FdPoll {
                        kind: FdPollKind::PipeRead,
                        readable: p.readable,
                        writable: false,
                        read_bytes: p.read_bytes as i64,
                        read_eof: p.read_eof,
                        ..base
                    })
                }
            }
            Kind::BrokerShm { client, handle, .. } => {
                let size = client.shm_size(*handle)? as i64;
                let remaining = (size - of.offset).max(0);
                Ok(FdPoll {
                    kind: FdPollKind::File,
                    read_bytes: if can_read { remaining } else { 0 },
                    write_bytes: if can_write { 1 } else { 0 },
                    read_eof: can_read && remaining == 0,
                    size,
                    ..base
                })
            }
            Kind::Shm { object } => {
                let size = object.borrow().data.len() as i64;
                let remaining = (size - of.offset).max(0);
                Ok(FdPoll {
                    kind: FdPollKind::File,
                    read_bytes: if can_read { remaining } else { 0 },
                    write_bytes: if can_write { 1 } else { 0 },
                    read_eof: can_read && remaining == 0,
                    size,
                    ..base
                })
            }
            Kind::Socket(endpoint) => {
                let mut out = FdPoll {
                    kind: FdPollKind::Socket,
                    readable: can_read,
                    writable: can_write,
                    read_bytes: 0,
                    write_bytes: 0,
                    read_eof: false,
                    write_eof: false,
                    ..base
                };
                match endpoint {
                    SocketEndpoint::Pair { state, index } => {
                        let st = state.borrow();
                        let avail = st.readable_bytes(*index);
                        out.read_bytes = if can_read { avail as i64 } else { 0 };
                        out.write_bytes = if can_write {
                            st.writable_bytes(*index) as i64
                        } else {
                            0
                        };
                        out.read_eof = can_read && avail == 0 && st.read_eof(*index);
                        out.write_eof = can_write && st.write_eof(*index);
                    }
                    SocketEndpoint::Unconnected { local, .. } => {
                        if let Some(node) = local {
                            let n = node.borrow();
                            if n.listening {
                                out.read_bytes = n.queue.len() as i64;
                                out.writable = false;
                            }
                        } else {
                            out.writable = false;
                        }
                    }
                    SocketEndpoint::Net(ops) => {
                        let p = ops.borrow().poll();
                        out.read_bytes = if can_read { p.read_bytes as i64 } else { 0 };
                        out.write_bytes = if can_write { p.write_bytes as i64 } else { 0 };
                        out.readable = can_read && p.readable;
                        out.writable = can_write && p.writable;
                        out.read_eof = can_read && p.read_eof;
                        out.write_eof = can_write && p.write_eof;
                    }
                    SocketEndpoint::BrokerStream {
                        client,
                        handle,
                        ..
                    }
                    | SocketEndpoint::BrokerDatagram {
                        client,
                        handle,
                        ..
                    }
                    | SocketEndpoint::BrokerListener {
                        client,
                        handle,
                        ..
                    } => {
                        let p = client.poll(*handle)?;
                        out.read_bytes = if can_read { p.read_bytes as i64 } else { 0 };
                        out.write_bytes = if can_write { p.write_bytes as i64 } else { 0 };
                        out.read_eof = can_read && p.read_eof;
                        out.write_eof = can_write && p.write_eof;
                        out.readable = can_read && p.readable;
                        out.writable = can_write && p.writable;
                    }
                    SocketEndpoint::Datagram { state, .. } => {
                        let st = state.borrow();
                        out.read_bytes = if can_read { st.bytes as i64 } else { 0 };
                        out.read_eof = can_read && st.shutdown_rd;
                        out.write_bytes = if can_write && !st.shutdown_wr {
                            crate::ipc::SOCKET_CAPACITY as i64
                        } else {
                            0
                        };
                        out.write_eof = can_write && st.shutdown_wr;
                    }
                }
                Ok(out)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-vfs-poll-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("temp root");
        root
    }

    #[test]
    fn reserved_fds_are_skipped_and_released() {
        let root = temp_root("reserve");
        fs::write(root.join("f"), b"abc").unwrap();
        let mut vfs = Vfs::new(root.clone());
        let r = vfs.reserve_fd().unwrap();
        assert_eq!(r, FIRST_FD);
        assert!(vfs.is_reserved(r));
        assert!(!vfs.is_open(r));
        let fd = vfs.open("/f", O_RDONLY).unwrap();
        assert_eq!(fd, FIRST_FD + 1);
        vfs.release_fd(r);
        assert!(!vfs.is_reserved(r));
        let fd2 = vfs.open("/f", O_RDONLY).unwrap();
        assert_eq!(fd2, FIRST_FD);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn regular_file_readiness_tracks_offset_and_eof() {
        let root = temp_root("file");
        fs::write(root.join("f"), b"hello").unwrap();
        let mut vfs = Vfs::new(root.clone());
        let fd = vfs.open("/f", O_RDONLY).unwrap();
        let p = vfs.fd_poll(fd).unwrap();
        assert_eq!(p.kind, FdPollKind::File);
        assert!(p.readable && !p.writable);
        assert_eq!(p.read_bytes, 5);
        assert!(!p.read_eof);
        assert_eq!(p.size, 5);
        assert_eq!(p.offset, 0);
        vfs.lseek(fd, 5, SEEK_SET).unwrap();
        let p = vfs.fd_poll(fd).unwrap();
        assert_eq!(p.read_bytes, 0);
        assert!(p.read_eof);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pipe_readiness_reports_data_space_and_eof() {
        let mut vfs = Vfs::new(temp_root("pipe"));
        let (r, w) = vfs.pipe().unwrap();
        let pr = vfs.fd_poll(r).unwrap();
        assert_eq!(pr.kind, FdPollKind::PipeRead);
        assert_eq!(pr.read_bytes, 0);
        assert!(!pr.read_eof, "writer still open");
        let pw = vfs.fd_poll(w).unwrap();
        assert_eq!(pw.kind, FdPollKind::PipeWrite);
        assert_eq!(pw.write_bytes, PIPE_CAPACITY as i64);
        vfs.write(w, b"abcd").unwrap();
        let pr = vfs.fd_poll(r).unwrap();
        assert_eq!(pr.read_bytes, 4);
        let pw = vfs.fd_poll(w).unwrap();
        assert_eq!(pw.write_bytes, (PIPE_CAPACITY - 4) as i64);
        let mut buf = [0u8; 4];
        vfs.read(r, &mut buf).unwrap();
        vfs.close(w).unwrap();
        let pr = vfs.fd_poll(r).unwrap();
        assert_eq!(pr.read_bytes, 0);
        assert!(pr.read_eof);
        vfs.close(r).unwrap();
        assert_eq!(vfs.fd_poll(r).unwrap_err().errno(), EBADF);
    }

    #[test]
    fn device_readiness() {
        let mut vfs = Vfs::new(temp_root("dev"));
        let nr = vfs.open("/dev/null", O_RDONLY).unwrap();
        let p = vfs.fd_poll(nr).unwrap();
        assert_eq!(p.kind, FdPollKind::Device);
        assert!(p.read_eof);
        let zr = vfs.open("/dev/zero", O_RDONLY).unwrap();
        let p = vfs.fd_poll(zr).unwrap();
        assert_eq!(p.read_bytes, 1);
        assert!(!p.read_eof);
    }
}
