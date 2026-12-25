//! Local (`AF_UNIX`) socket namespace support.
//!
//! Connected stream/seqpacket pairs share [`SocketPairState`] with
//! `socketpair`, so read/write/EOF/backpressure/shutdown behavior is uniform.
//! Path-bound sockets live in a per-VFS namespace table (`socket_nodes`)
//! layered over the read-only tree and the writable Data overlay: `bind`
//! creates a filesystem socket entry, `listen`/`accept`/`connect` connect
//! endpoints, and `unlink` removes the name. Datagram sockets use a lightweight
//! per-socket receive queue and address lookup through the same namespace.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use crate::abi::*;
use crate::ipc::{
    SOCKET_CAPACITY, SOCKET_DGRAM_MAX_QUEUE, SocketPairState, SocketType,
};
use crate::{
    HostKind, Kind, OpenFile, Resolved, SocketEndpoint, Vfs, VfsError, err, guest_string, inode_of,
    join_guest, locks,
};

/// Pending server-side endpoint queued by `connect` until `accept` claims it.
/// If the queue entry is dropped without being accepted (listener closed),
/// the reserved server endpoint is closed so the client observes EOF.
pub(crate) struct PendingConnection {
    pair: Option<Rc<RefCell<SocketPairState>>>,
}

impl PendingConnection {
    fn new(pair: Rc<RefCell<SocketPairState>>) -> Self {
        Self { pair: Some(pair) }
    }

    pub(crate) fn take(mut self) -> Rc<RefCell<SocketPairState>> {
        self.pair.take().expect("pending connection already taken")
    }
}

impl Drop for PendingConnection {
    fn drop(&mut self) {
        if let Some(pair) = self.pair.take()
            && let Ok(mut state) = pair.try_borrow_mut()
        {
            state.open[0] = state.open[0].saturating_sub(1);
        }
    }
}

/// One received datagram with its optional sender address.
pub(crate) struct DgramMessage {
    pub(crate) data: Vec<u8>,
    pub(crate) from: Option<String>,
}

/// Datagram endpoint state: bound local name, optional connected peer, and
/// received messages.
pub(crate) struct DgramState {
    pub(crate) local: Option<String>,
    pub(crate) peer: Option<String>,
    pub(crate) queue: VecDeque<DgramMessage>,
    pub(crate) bytes: usize,
    pub(crate) shutdown_rd: bool,
    pub(crate) shutdown_wr: bool,
}

impl DgramState {
    pub(crate) fn new() -> Self {
        Self {
            local: None,
            peer: None,
            queue: VecDeque::new(),
            bytes: 0,
            shutdown_rd: false,
            shutdown_wr: false,
        }
    }
}

/// A filesystem socket node in the guest namespace.
pub(crate) struct SocketNode {
    pub(crate) path: String,
    pub(crate) sock_type: SocketType,
    pub(crate) listening: bool,
    pub(crate) closed: bool,
    pub(crate) backlog: usize,
    pub(crate) queue: VecDeque<PendingConnection>,
    pub(crate) dgram: Option<Rc<RefCell<DgramState>>>,
}

impl SocketNode {
    fn listener(path: &str, sock_type: SocketType) -> Self {
        Self {
            path: path.to_string(),
            sock_type,
            listening: false,
            closed: false,
            backlog: 0,
            queue: VecDeque::new(),
            dgram: None,
        }
    }

    fn datagram(path: &str, state: Rc<RefCell<DgramState>>) -> Self {
        Self {
            path: path.to_string(),
            sock_type: SocketType::Datagram,
            listening: false,
            closed: false,
            backlog: 0,
            queue: VecDeque::new(),
            dgram: Some(state),
        }
    }

    pub(crate) fn close(&mut self) {
        self.closed = true;
        self.listening = false;
        self.queue.clear();
    }
}

fn socket_path_stat(path: &str) -> crate::abi::Stat64 {
    let mut st = crate::abi::Stat64 {
        st_dev: crate::ROOT_DEV,
        st_mode: crate::abi::S_IFSOCK | 0o755,
        st_nlink: 1,
        st_ino: inode_of(path),
        st_blksize: 4096,
        ..Default::default()
    };
    st.st_blksize = 4096;
    st
}

impl Vfs {
    /// Walks the parent of `raw` (relative to the guest cwd), applies guest alias
    /// normalization and symlink resolution on the parent directory, and returns
    /// the canonical guest path of the (possibly missing) leaf.
    fn canonical_socket_path(&self, raw: &str) -> Result<String, VfsError> {
    if raw.is_empty() {
        return Err(err(EINVAL));
    }
    if raw.as_bytes().contains(&0) {
        return Err(err(EINVAL));
    }
    if raw.len() >= crate::MAXPATHLEN {
        return Err(err(ENAMETOOLONG));
    }
    let base = crate::Vfs::split_guest(&self.cwd);
    let comps = self.lexical_guest(&base, raw)?;
    if comps.is_empty() {
        return Err(err(EINVAL));
    }
    let leaf = comps.last().expect("non-empty").clone();
    let parent_comps = &comps[..comps.len() - 1];
    let parent_guest = guest_string(parent_comps);
    let parent = self.resolve(&[], &parent_guest, true, false)?;
    let canonical_parent = match &parent {
        Resolved::Host {
            guest,
            kind: HostKind::Dir,
            ..
        } => guest.clone(),
        Resolved::DevDir { guest }
        | Resolved::DevFdDir { guest }
        | Resolved::DevPtsDir { guest }
        | Resolved::VirtualDir { guest } => guest.clone(),
        Resolved::Host { .. }
        | Resolved::Dev { .. }
        | Resolved::DevPts { .. }
        | Resolved::DevFd { .. }
        | Resolved::DevSymlink { .. }
        | Resolved::VirtualFile { .. }
        | Resolved::Socket { .. } => {
            return Err(err(ENOTDIR));
        }
    };
    Ok(join_guest(&canonical_parent, &leaf))
}
}

impl Vfs {
    fn bind_path(&self, raw: &str) -> Result<String, VfsError> {
        let path = self.canonical_socket_path(raw)?;
        if !self.guest_path_writable(&path) {
            return Err(err(EROFS));
        }
        if self.socket_nodes.borrow().contains_key(&path) {
            return Err(err(EADDRINUSE));
        }
        match self.resolve(&[], &path, false, false) {
            Ok(_) => return Err(err(EADDRINUSE)),
            Err(e) if e.errno() == ENOENT => {}
            Err(e) => return Err(e),
        }
        Ok(path)
    }

    /// Canonical bind path when the cross-process broker owns the namespace
    /// (local mirror entries are not treated as the namespace source of truth).
    fn broker_bind_path(&self, raw: &str) -> Result<String, VfsError> {
        let path = self.canonical_socket_path(raw)?;
        if !self.guest_path_writable(&path) {
            return Err(err(EROFS));
        }
        match self.resolve(&[], &path, false, false) {
            Ok(Resolved::Socket { .. }) => {}
            Ok(_) => return Err(err(EADDRINUSE)),
            Err(e) if e.errno() == ENOENT => {}
            Err(e) => return Err(e),
        }
        Ok(path)
    }

    fn mirror_socket_node(&self, path: &str, sock_type: SocketType, datagram: bool) {
        let mut nodes = self.socket_nodes.borrow_mut();
        if nodes.contains_key(path) {
            return;
        }
        let node = if datagram {
            SocketNode::datagram(path, Rc::new(RefCell::new(DgramState::new())))
        } else {
            SocketNode::listener(path, sock_type)
        };
        nodes.insert(path.to_string(), Rc::new(RefCell::new(node)));
    }

    fn lookup_socket_node(&self, raw: &str) -> Result<(String, Rc<RefCell<SocketNode>>), VfsError> {
        let path = self.canonical_socket_path(raw)?;
        if let Some(node) = self.socket_nodes.borrow().get(&path) {
            return Ok((path, Rc::clone(node)));
        }
        match self.resolve(&[], &path, false, false) {
            Ok(_) => Err(err(ECONNREFUSED)),
            Err(e) => Err(e),
        }
    }

    /// `bind(fd, path)` for a local socket. Creates a filesystem socket entry
    /// in the writable Data overlay; EADDRINUSE when the name exists.
    pub fn bind(&mut self, fd: i32, path: &str) -> Result<(), VfsError> {
        let file = self.file_of(fd)?;
        let mut of = file.borrow_mut();
        let (is_stream, sock_type) = match &of.kind {
            Kind::Socket(SocketEndpoint::Unconnected { sock_type, local }) => {
                if local.is_some() {
                    return Err(err(EINVAL));
                }
                if *sock_type == SocketType::Datagram {
                    return Err(err(EOPNOTSUPP));
                }
                (true, *sock_type)
            }
            Kind::Socket(SocketEndpoint::Datagram { node, .. }) => {
                if node.is_some() {
                    return Err(err(EINVAL));
                }
                (false, SocketType::Datagram)
            }
            Kind::Socket(SocketEndpoint::BrokerDatagram { local, .. }) => {
                if local.is_some() {
                    return Err(err(EINVAL));
                }
                (false, SocketType::Datagram)
            }
            Kind::Socket(SocketEndpoint::BrokerListener { .. })
            | Kind::Socket(SocketEndpoint::BrokerStream { .. }) => return Err(err(EINVAL)),
            Kind::Socket(SocketEndpoint::Pair { .. }) => return Err(err(EINVAL)),
            _ => return Err(err(ENOTSOCK)),
        };
        if is_stream && let Some(client) = self.broker.clone() {
            let bind_path = self.broker_bind_path(path)?;
            let handle = client.stream_bind(&bind_path, sock_type.wire())?;
            let mut stat = socket_path_stat(&bind_path);
            stat.st_ino = crate::inode_of(&bind_path);
            let _ = &mut stat;
            self.mirror_socket_node(&bind_path, sock_type, false);
            of.kind = Kind::Socket(SocketEndpoint::BrokerListener {
                client,
                handle,
                sock_type,
                path: bind_path.clone(),
                listening: false,
            });
            of.guest_path = bind_path;
            of.stat = socket_path_stat(&of.guest_path);
            return Ok(());
        }
        if !is_stream
            && let Some(client) = self.broker.clone()
        {
            let bind_path = self.broker_bind_path(path)?;
            let handle = match &of.kind {
                Kind::Socket(SocketEndpoint::BrokerDatagram { handle, .. }) => *handle,
                _ => return Err(err(ENOTSOCK)),
            };
            client.dgram_bind(handle, &bind_path)?;
            self.mirror_socket_node(&bind_path, sock_type, true);
            of.kind = Kind::Socket(SocketEndpoint::BrokerDatagram {
                client,
                handle,
                local: Some(bind_path.clone()),
                peer: None,
            });
            of.guest_path = bind_path;
            of.stat = socket_path_stat(&of.guest_path);
            return Ok(());
        }
        match &mut of.kind {
            Kind::Socket(SocketEndpoint::Unconnected { local, .. }) => {
                let bind_path = self.bind_path(path)?;
                let node = Rc::new(RefCell::new(SocketNode::listener(&bind_path, sock_type)));
                self.socket_nodes
                    .borrow_mut()
                    .insert(bind_path.clone(), Rc::clone(&node));
                *local = Some(node);
                of.guest_path = bind_path;
                of.stat = socket_path_stat(&of.guest_path);
                Ok(())
            }
            Kind::Socket(SocketEndpoint::Datagram { state, node }) => {
                let bind_path = self.bind_path(path)?;
                state.borrow_mut().local = Some(bind_path.clone());
                let new_node = Rc::new(RefCell::new(SocketNode::datagram(
                    &bind_path,
                    Rc::clone(state),
                )));
                self.socket_nodes
                    .borrow_mut()
                    .insert(bind_path.clone(), Rc::clone(&new_node));
                *node = Some(new_node);
                of.guest_path = bind_path;
                of.stat = socket_path_stat(&of.guest_path);
                Ok(())
            }
            _ => Err(err(EINVAL)),
        }
    }

    /// `listen(fd, backlog)` on a bound stream/seqpacket socket.
    pub fn listen(&mut self, fd: i32, backlog: i32) -> Result<(), VfsError> {
        let file = self.file_of(fd)?;
        let mut of = file.borrow_mut();
        match &mut of.kind {
            Kind::Socket(SocketEndpoint::Unconnected { sock_type, local }) => {
                if *sock_type == SocketType::Datagram {
                    return Err(err(EOPNOTSUPP));
                }
                let Some(node) = local else {
                    return Err(err(EINVAL));
                };
                let mut n = node.borrow_mut();
                if n.closed {
                    return Err(err(EINVAL));
                }
                let cap = if backlog <= 0 {
                    SOMAXCONN
                } else {
                    (backlog as usize).min(SOMAXCONN)
                };
                n.backlog = cap.max(1);
                n.listening = true;
                Ok(())
            }
            Kind::Socket(SocketEndpoint::BrokerListener {
                client,
                handle,
                listening,
                ..
            }) => {
                client.stream_listen(*handle, backlog)?;
                *listening = true;
                Ok(())
            }
            Kind::Socket(SocketEndpoint::Datagram { .. }) => Err(err(EOPNOTSUPP)),
            Kind::Socket(SocketEndpoint::BrokerDatagram { .. }) => Err(err(EOPNOTSUPP)),
            Kind::Socket(SocketEndpoint::BrokerStream { .. })
            | Kind::Socket(SocketEndpoint::Pair { .. }) => Err(err(EINVAL)),
            Kind::Socket(SocketEndpoint::Net(_)) => Err(err(EOPNOTSUPP)),
            _ => Err(err(ENOTSOCK)),
        }
    }

    /// `connect(fd, path)` to a bound (and for stream sockets, listening)
    /// local socket.
    pub fn connect(&mut self, fd: i32, path: &str) -> Result<(), VfsError> {
        let file = self.file_of(fd)?;
        let mut of = file.borrow_mut();
        let broker = self.broker.clone();
        let endpoint = match &mut of.kind {
            Kind::Socket(endpoint) => endpoint,
            _ => return Err(err(ENOTSOCK)),
        };
        match endpoint {
            SocketEndpoint::Pair { .. } => Err(err(EISCONN)),
            SocketEndpoint::BrokerStream { .. } => Err(err(EISCONN)),
            SocketEndpoint::Datagram { state, .. } => {
                let (_target_path, node) = self.lookup_socket_node(path)?;
                let target = node.borrow();
                if target.sock_type != SocketType::Datagram {
                    return Err(err(EPROTOTYPE));
                }
                if target.closed {
                    return Err(err(ECONNREFUSED));
                }
                let target_path = target.path.clone();
                drop(target);
                state.borrow_mut().peer = Some(target_path);
                Ok(())
            }
            SocketEndpoint::BrokerDatagram {
                client,
                handle,
                peer,
                ..
            } => {
                let target_path = self.canonical_socket_path(path)?;
                client.dgram_connect(*handle, &target_path)?;
                *peer = Some(target_path);
                Ok(())
            }
            SocketEndpoint::Unconnected { sock_type, .. } => {
                let st = *sock_type;
                if st == SocketType::Datagram {
                    return Err(err(EOPNOTSUPP));
                }
                if let Some(client) = broker {
                    let target_path = self.canonical_socket_path(path)?;
                    let (handle, local, peer) =
                        client.stream_connect(&target_path, st.wire(), None)?;
                    let local = local.or(None);
                    *endpoint = SocketEndpoint::BrokerStream {
                        client,
                        handle,
                        sock_type: st,
                        local,
                        peer: peer.clone(),
                    };
                    of.guest_path = target_path;
                    Ok(())
                } else {
                    let client_local = match endpoint {
                        SocketEndpoint::Unconnected { local, .. } => {
                            local.as_ref().map(|n| n.borrow().path.clone())
                        }
                        _ => None,
                    };
                    let (_target_path, node) = self.lookup_socket_node(path)?;
                    let mut target = node.borrow_mut();
                    if target.sock_type != st {
                        return Err(err(EPROTOTYPE));
                    }
                    if target.closed || !target.listening {
                        return Err(err(ECONNREFUSED));
                    }
                    if target.queue.len() >= target.backlog.max(1) {
                        return Err(err(EAGAIN));
                    }
                    let target_path = target.path.clone();
                    let mut pair = SocketPairState::new(st);
                    pair.open = [1, 1];
                    pair.set_names(0, Some(target_path.clone()), client_local.clone());
                    pair.set_names(1, client_local.clone(), Some(target_path.clone()));
                    let pair = Rc::new(RefCell::new(pair));
                    target
                        .queue
                        .push_back(PendingConnection::new(Rc::clone(&pair)));
                    drop(target);
                    let old_local = match endpoint {
                        SocketEndpoint::Unconnected { local, .. } => local.take(),
                        _ => None,
                    };
                    if let Some(client_node) = old_local {
                        // A connected previously-bound client no longer accepts
                        // new connections at its bound path.
                        client_node.borrow_mut().closed = true;
                    }
                    *endpoint = SocketEndpoint::Pair {
                        state: pair,
                        index: 1,
                    };
                    of.guest_path = target_path;
                    Ok(())
                }
            }
            SocketEndpoint::BrokerListener {
                client,
                handle,
                sock_type,
                path: local_path,
                ..
            } => {
                let st = *sock_type;
                let old_handle = *handle;
                let old_client = client.clone();
                let local = local_path.clone();
                let target_path = self.canonical_socket_path(path)?;
                let (new_handle, local_name, peer_name) =
                    old_client.stream_connect(&target_path, st.wire(), Some(&local))?;
                old_client.close_handle(old_handle);
                *endpoint = SocketEndpoint::BrokerStream {
                    client: old_client,
                    handle: new_handle,
                    sock_type: st,
                    local: local_name.or(Some(local)),
                    peer: peer_name.clone(),
                };
                of.guest_path = target_path;
                Ok(())
            }
            SocketEndpoint::Net(_) => Err(err(EOPNOTSUPP)),
        }
    }

    /// `accept(fd)`: dequeues one pending connection and returns its new
    /// descriptor together with the optional peer address.
    pub fn accept(&mut self, fd: i32) -> Result<(i32, Option<String>), VfsError> {
        let broker_req = {
            let file = self.file_of(fd)?;
            let of = file.borrow();
            match &of.kind {
                Kind::Socket(SocketEndpoint::BrokerListener {
                    client,
                    handle,
                    sock_type,
                    path,
                    ..
                }) => Some((client.clone(), *handle, *sock_type, path.clone())),
                _ => None,
            }
        };
        if let Some((client, handle, sock_type, server_path)) = broker_req {
            let (new_handle, peer, local) = client.stream_accept(handle)?;
            let newfd = self.alloc_fd_from(crate::FIRST_FD)?;
            let ofd = self.next_ofd_id();
            let mut stat = socket_path_stat(&server_path);
            stat.st_mode = crate::abi::S_IFSOCK | 0o600;
            let of = OpenFile {
                kind: Kind::Socket(SocketEndpoint::BrokerStream {
                    client,
                    handle: new_handle,
                    sock_type,
                    local: Some(local),
                    peer: peer.clone(),
                }),
                offset: 0,
                flags: O_RDWR,
                guest_path: server_path,
                stat,
                writable: false,
                extra: locks::OfdState::new(ofd),
            };
            self.fds.insert(
                newfd,
                crate::FdEntry {
                    file: Rc::new(RefCell::new(of)),
                    fd_flags: 0,
                },
            );
            return Ok((newfd, peer));
        }
        let (node, server_path) = {
            let file = self.file_of(fd)?;
            let of = file.borrow();
            match &of.kind {
                Kind::Socket(SocketEndpoint::Unconnected {
                    sock_type,
                    local: Some(node),
                }) => {
                    if *sock_type == SocketType::Datagram {
                        return Err(err(EOPNOTSUPP));
                    }
                    let n = node.borrow();
                    if n.closed || !n.listening {
                        return Err(err(EINVAL));
                    }
                    (Rc::clone(node), n.path.clone())
                }
                Kind::Socket(SocketEndpoint::Unconnected { local: None, .. }) => {
                    return Err(err(EINVAL));
                }
                Kind::Socket(SocketEndpoint::Datagram { .. })
                | Kind::Socket(SocketEndpoint::BrokerDatagram { .. }) => {
                    return Err(err(EOPNOTSUPP));
                }
                Kind::Socket(SocketEndpoint::Pair { .. })
                | Kind::Socket(SocketEndpoint::BrokerStream { .. })
                | Kind::Socket(SocketEndpoint::BrokerListener { .. }) => {
                    return Err(err(EINVAL));
                }
                Kind::Socket(SocketEndpoint::Net(_)) => return Err(err(EOPNOTSUPP)),
                _ => return Err(err(ENOTSOCK)),
            }
        };
        let pending = {
            let mut n = node.borrow_mut();
            n.queue.pop_front()
        };
        let Some(pending) = pending else {
            return Err(err(EAGAIN));
        };
        let pair = pending.take();
        let peer = pair.borrow().peer_name(0);
        let sock_type = pair.borrow().sock_type().wire();
        let newfd = self.alloc_fd_from(crate::FIRST_FD)?;
        let ofd = self.next_ofd_id();
        let mut stat = socket_path_stat(&server_path);
        stat.st_mode = crate::abi::S_IFSOCK | 0o600;
        let of = OpenFile {
            kind: Kind::Socket(SocketEndpoint::Pair { state: pair, index: 0 }),
            offset: 0,
            flags: O_RDWR,
            guest_path: server_path,
            stat,
            writable: false,
            extra: locks::OfdState::new(ofd),
        };
        let _ = sock_type;
        self.fds.insert(
            newfd,
            crate::FdEntry {
                file: Rc::new(RefCell::new(of)),
                fd_flags: 0,
            },
        );
        Ok((newfd, peer))
    }

    /// `getsockname(fd)`: `Ok(None)` means an unnamed address (kernel emits a
    /// zero-path `sockaddr_un`), `Err(ENOTSOCK)` for non-sockets.
    pub fn getsockname(&self, fd: i32) -> Result<Option<String>, VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        match &of.kind {
            Kind::Socket(SocketEndpoint::Pair { state, index }) => {
                Ok(state.borrow().local_name(*index))
            }
            Kind::Socket(SocketEndpoint::Unconnected { local, .. }) => {
                Ok(local.as_ref().map(|n| n.borrow().path.clone()))
            }
            Kind::Socket(SocketEndpoint::Datagram { state, .. }) => {
                Ok(state.borrow().local.clone())
            }
            Kind::Socket(SocketEndpoint::Net(_)) => Ok(None),
            Kind::Socket(SocketEndpoint::BrokerListener { path, .. }) => Ok(Some(path.clone())),
            Kind::Socket(SocketEndpoint::BrokerStream { local, .. }) => Ok(local.clone()),
            Kind::Socket(SocketEndpoint::BrokerDatagram { local, .. }) => Ok(local.clone()),
            _ => Err(err(ENOTSOCK)),
        }
    }

    /// `getpeername(fd)`: `Ok(None)` for a connected unnamed peer;
    /// `ENOTCONN` when not connected.
    pub fn getpeername(&self, fd: i32) -> Result<Option<String>, VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        if let Some(path) = &of.extra.log_sink {
            return Ok(Some(path.clone()));
        }
        match &of.kind {
            Kind::Socket(SocketEndpoint::Pair { state, index }) => {
                Ok(state.borrow().peer_name(*index))
            }
            Kind::Socket(SocketEndpoint::Unconnected { .. }) => Err(err(ENOTCONN)),
            Kind::Socket(SocketEndpoint::Datagram { state, .. }) => state
                .borrow()
                .peer
                .clone()
                .map(Some)
                .ok_or_else(|| err(ENOTCONN)),
            Kind::Socket(SocketEndpoint::Net(_)) => Err(err(ENOTCONN)),
            Kind::Socket(SocketEndpoint::BrokerListener { .. }) => Err(err(ENOTCONN)),
            Kind::Socket(SocketEndpoint::BrokerStream { peer, .. })
            | Kind::Socket(SocketEndpoint::BrokerDatagram { peer, .. }) => {
                Ok(peer.clone())
            }
            _ => Err(err(ENOTSOCK)),
        }
    }

    /// Returns whether a descriptor is a connected local socket (used for
    /// `LOCAL_PEERCRED`).
    pub fn socket_connected(&self, fd: i32) -> Result<bool, VfsError> {
        let file = self.file_of(fd)?;
        let of = file.borrow();
        if of.extra.log_sink.is_some() {
            return Ok(true);
        }
        match &of.kind {
            Kind::Socket(SocketEndpoint::Pair { .. }) => Ok(true),
            Kind::Socket(SocketEndpoint::Datagram { state, .. }) => {
                let st = state.borrow();
                Ok(st.peer.is_some() || st.local.is_some())
            }
            Kind::Socket(SocketEndpoint::BrokerStream { .. }) => Ok(true),
            Kind::Socket(SocketEndpoint::BrokerListener { .. }) => Ok(false),
            Kind::Socket(SocketEndpoint::BrokerDatagram { local, peer, .. }) => {
                Ok(local.is_some() || peer.is_some())
            }
            Kind::Socket(SocketEndpoint::Unconnected { .. }) => Ok(false),
            Kind::Socket(SocketEndpoint::Net(_)) => Ok(false),
            _ => Err(err(ENOTSOCK)),
        }
    }

    /// Enqueues a datagram from `state` to the socket node named `dest_path`.
    pub(crate) fn send_dgram_state(
        &self,
        state: &Rc<RefCell<DgramState>>,
        dest_path: &str,
        data: &[u8],
    ) -> Result<usize, VfsError> {
        let node = self
            .socket_nodes
            .borrow()
            .get(dest_path)
            .cloned()
            .ok_or_else(|| err(ECONNREFUSED))?;
        let target = node.borrow();
        if target.sock_type != SocketType::Datagram {
            return Err(err(EPROTOTYPE));
        }
        if target.closed {
            return Err(err(ECONNREFUSED));
        }
        let dest_state = target.dgram.clone().ok_or_else(|| err(EPROTOTYPE))?;
        drop(target);
        if data.len() > SOCKET_CAPACITY {
            return Err(err(EMSGSIZE));
        }
        let from = state.borrow().local.clone();
        let mut target_state = dest_state.borrow_mut();
        if target_state.shutdown_rd {
            return Err(err(EPIPE));
        }
        if target_state.queue.len() >= SOCKET_DGRAM_MAX_QUEUE
            || target_state.bytes.saturating_add(data.len()) > SOCKET_CAPACITY
        {
            return Err(err(EAGAIN));
        }
        target_state.bytes += data.len();
        target_state.queue.push_back(DgramMessage {
            data: data.to_vec(),
            from,
        });
        Ok(data.len())
    }

    /// Sends data on a local socket. `dest` is `Some(path)` for `sendto` on a
    /// datagram socket; stream sockets must not carry a destination.
    pub fn send(
        &mut self,
        fd: i32,
        data: &[u8],
        flags: i32,
        dest: Option<&str>,
    ) -> Result<usize, VfsError> {
        self.send_with_fds(fd, data, flags, dest, &[])
    }

    /// Sends data with optional `SCM_RIGHTS` descriptors (guest fd numbers).
    /// Broker-backed descriptors can be passed; in-process mode without a
    /// broker rejects fd passing with `EOPNOTSUPP`.
    pub fn send_with_fds(
        &mut self,
        fd: i32,
        data: &[u8],
        _flags: i32,
        dest: Option<&str>,
        fds: &[i32],
    ) -> Result<usize, VfsError> {
        let endpoint = {
            let file = self.file_of(fd)?;
            let of = file.borrow();
            match &of.kind {
                Kind::Socket(endpoint) => endpoint.clone(),
                _ => return Err(err(ENOTSOCK)),
            }
        };
        let broker_fds = if fds.is_empty() {
            Vec::new()
        } else if self.broker.is_none() {
            return Err(err(EOPNOTSUPP));
        } else {
            self.broker_handles_for_fds(fds)?
        };
        match endpoint {
            SocketEndpoint::Pair { state, index } => {
                if dest.is_some() {
                    return Err(err(EISCONN));
                }
                if !fds.is_empty() {
                    return Err(err(EOPNOTSUPP));
                }
                state.borrow_mut().write(index, data)
            }
            SocketEndpoint::Unconnected { .. } => Err(err(ENOTCONN)),
            SocketEndpoint::Datagram { state, .. } => {
                if !fds.is_empty() {
                    return Err(err(EOPNOTSUPP));
                }
                let dest_path = match dest {
                    Some(raw) => {
                        let (path, _node) = self.lookup_socket_node(raw)?;
                        path
                    }
                    None => state
                        .borrow()
                        .peer
                        .clone()
                        .ok_or_else(|| err(EDESTADDRREQ))?,
                };
                self.send_dgram_state(&state, &dest_path, data)
            }
            SocketEndpoint::Net(_) => Err(err(EOPNOTSUPP)),
            SocketEndpoint::BrokerStream { client, handle, .. } => {
                if dest.is_some() {
                    return Err(err(EISCONN));
                }
                client.stream_send(handle, data, &broker_fds)
            }
            SocketEndpoint::BrokerDatagram {
                client,
                handle,
                peer,
                ..
            } => {
                let dest_path = match dest {
                    Some(raw) => Some(self.canonical_socket_path(raw)?),
                    None => {
                        if peer.is_none() {
                            return Err(err(EDESTADDRREQ));
                        }
                        None
                    }
                };
                client.dgram_send(handle, data, dest_path.as_deref(), &broker_fds)
            }
            SocketEndpoint::BrokerListener { .. } => Err(err(ENOTCONN)),
        }
    }

    /// Receives data from a local socket, returning the optional source
    /// address for `recvfrom`/`recvmsg`.
    pub fn recv(
        &mut self,
        fd: i32,
        buf: &mut [u8],
        flags: i32,
    ) -> Result<(usize, Option<String>), VfsError> {
        let (n, source, _) = self.recv_with_fds(fd, buf, flags, false)?;
        Ok((n, source))
    }

    /// Receives data and, when `want_fds` is set, any `SCM_RIGHTS` descriptors
    /// attached to the message as freshly allocated VFS descriptors.
    pub fn recv_with_fds(
        &mut self,
        fd: i32,
        buf: &mut [u8],
        flags: i32,
        want_fds: bool,
    ) -> Result<(usize, Option<String>, Vec<i32>), VfsError> {
        let endpoint = {
            let file = self.file_of(fd)?;
            let of = file.borrow();
            match &of.kind {
                Kind::Socket(endpoint) => endpoint.clone(),
                _ => return Err(err(ENOTSOCK)),
            }
        };
        let peek = flags & MSG_PEEK != 0;
        match endpoint {
            SocketEndpoint::Pair { state, index } => {
                let n = state.borrow_mut().read_flags(index, buf, peek)?;
                let name = state.borrow().peer_name(index);
                Ok((n, name, Vec::new()))
            }
            SocketEndpoint::Unconnected { .. } => Err(err(ENOTCONN)),
            SocketEndpoint::Datagram { state, .. } => {
                let mut st = state.borrow_mut();
                if st.shutdown_rd {
                    return Ok((0, None, Vec::new()));
                }
                let Some(front) = st.queue.front() else {
                    if st.peer.is_none() && st.local.is_none() {
                        return Err(err(ENOTCONN));
                    }
                    return Err(err(EAGAIN));
                };
                let msg_len = front.data.len();
                let n = buf.len().min(msg_len);
                let from = front.from.clone();
                buf[..n].copy_from_slice(&front.data[..n]);
                if !peek {
                    st.queue.pop_front();
                    st.bytes = st.bytes.saturating_sub(msg_len);
                }
                Ok((n, from, Vec::new()))
            }
            SocketEndpoint::Net(_) => Err(err(EOPNOTSUPP)),
            SocketEndpoint::BrokerStream { client, handle, .. } => {
                let (data, source, claimed) =
                    client.stream_recv(handle, buf.len(), flags, want_fds)?;
                let n = data.len();
                buf[..n].copy_from_slice(&data);
                let mut out_fds = Vec::with_capacity(claimed.len());
                for c in claimed {
                    let new_fd = self.insert_claimed_fd(&client, c)?;
                    out_fds.push(new_fd);
                }
                Ok((n, source, out_fds))
            }
            SocketEndpoint::BrokerDatagram { client, handle, .. } => {
                let (data, source, claimed) =
                    client.dgram_recv(handle, buf.len(), flags, want_fds)?;
                let n = data.len();
                buf[..n].copy_from_slice(&data);
                let mut out_fds = Vec::with_capacity(claimed.len());
                for c in claimed {
                    let new_fd = self.insert_claimed_fd(&client, c)?;
                    out_fds.push(new_fd);
                }
                Ok((n, source, out_fds))
            }
            SocketEndpoint::BrokerListener { .. } => Err(err(ENOTCONN)),
        }
    }

    /// Deletes a bound socket's filesystem name (called by `unlink`).
    pub(crate) fn unlink_socket_node(&self, guest: &str) -> bool {
        let local = self.socket_nodes.borrow_mut().remove(guest).is_some();
        let remote = match &self.broker {
            Some(client) => client.unlink(guest).unwrap_or(false),
            None => false,
        };
        local || remote
    }

    /// Attempts an unlink of a broker namespace socket path not mirrored in
    /// this VFS's local socket table (for example a socket bound by another
    /// worker process).
    pub(crate) fn unlink_broker_socket(&self, raw: &str) -> bool {
        let Some(client) = &self.broker else {
            return false;
        };
        let Ok(path) = self.canonical_socket_path(raw) else {
            return false;
        };
        let removed_mirror = self.socket_nodes.borrow_mut().remove(&path).is_some();
        let removed_remote = client.unlink(&path).unwrap_or(false);
        removed_mirror || removed_remote
    }
}
