//! Runtime process supervisor: spawns guest children as separate host worker
//! processes and supervises them over a loopback control channel.
//!
//! Guest memory is identity-mapped (`guest VA == host VA`) and the dyld shared
//! cache/images live at fixed addresses, so two guest address spaces cannot
//! share one host process. [`RuntimeProcessHost`] therefore builds a
//! self-contained launch descriptor for every `posix_spawn` child (process
//! record, file actions, cloned descriptor table, data root), starts a fresh
//! host worker (`macsandbox-run` in hidden worker mode) that maps its own copy
//! of the shared cache/image, and exchanges line-framed control messages over
//! a loopback TCP connection.
//!
//! Supported today:
//! * `posix_spawn` of a real guest image (fork + exec semantics).
//! * In-place `execve` / `posix_spawn(SETEXEC)` handled by the runtime loop
//!   (`RunOutcome::Exec` + [`Sandbox::reset_for_exec`]).
//! * Child exit/stop/continue reports (`Kernel::report_child_status`), SIGCHLD
//!   posting, `wait4`/`waitid` readiness and signal forwarding to workers.
//! * Descriptor inheritance for vnode-backed descriptors and stdio
//!   redirection; pipes/sockets are in-process objects and are not cloned.
//!
//! Limitation: plain `fork`/`vfork` without an immediate exec cannot clone a
//! live identity-mapped address space into a new host process here, so
//! `spawn_child` returns `ENOSYS` for `SpawnKind::Fork`/`VFork`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use macsandbox_arch::GuestState;
use macsandbox_kernel::identity::{CodeSignSnapshot, CodeSignatureMetadata};
use macsandbox_kernel::process::{
    AuditRef, ChildEvent, ExitStatus, FdOwnership, FdTableOwner, ProcessRecord, ProcessState,
    SpawnFileAction, SpawnKind, SpawnRequest, SpawnResult,
};
use macsandbox_kernel::signals::{DefaultAction, SigInfo, SignalCred, default_action};
use macsandbox_kernel::{
    EIO, ENOSYS, ESRCH, ExecRequest, ForkMemoryAlloc, ForkMemoryRun, ForkMemorySnapshot, Kernel,
    ProcessHost, Rlimit, SignalState,
};

use crate::mach_broker::{
    MACH_BROKER_ADDR_ENV, MACH_BROKER_TOKEN_ENV, MachBroker, MachBrokerEndpoint,
};

/// Darwin `NSIG` (signals 1..NSIG are valid).
const NSIG: usize = 32;
use macsandbox_vfs::FdSnapshot;
use macsandbox_vfs::broker::{
    BrokerClient, BrokerEndpoint, BrokerServer, ProcessSignal,
};

/// Environment variable carrying the supervisor control endpoint address.
pub const WORKER_ADDR_ENV: &str = "MACSANDBOX_WORKER_ADDR";
/// Environment variable carrying the per-spawn authentication token.
pub const WORKER_TOKEN_ENV: &str = "MACSANDBOX_WORKER_TOKEN";

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_LAUNCH_FRAME: usize = 1024 * 1024 * 1024;
const MAX_RELAYOUT_ATTEMPTS: u32 = 16;

static TOKEN_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Configuration for creating a [`RuntimeProcessHost`].
#[derive(Debug, Clone)]
pub struct ProcessHostConfig {
    /// Host executable to start for each guest child (normally the current
    /// `macsandbox-run` executable).
    pub worker_exe: PathBuf,
    /// Base CLI arguments forwarded to workers (userland root, cache dir,
    /// arch, config/data-dir/network flags, trace, ...) so children inherit
    /// the same sandbox policy and persistent data root as the parent.
    pub worker_args: Vec<OsString>,
    /// Enable worker handshake/supervision diagnostics on stderr.
    pub trace: bool,
}

impl ProcessHostConfig {
    /// Builds a config for the currently running CLI executable.
    pub fn current_cli(args: &[OsString], trace: bool) -> Option<Self> {
        let worker_exe = std::env::current_exe().ok()?;
        Some(Self {
            worker_exe,
            worker_args: args.iter().skip(1).cloned().collect(),
            trace,
        })
    }
}

/// Fork/VFork start state sent to a worker: the guest CPU registers at the
/// fork syscall return point (child x0 = 0) plus the parent's memory image.
#[derive(Debug, Clone)]
pub struct ForkLaunchWire {
    pub state: GuestState,
    pub cthread_self: u64,
    pub memory: ForkMemorySnapshot,
}

/// Launch description sent from a supervisor to a fresh worker process.
#[derive(Debug, Clone)]
pub struct WorkerLaunchWire {
    pub child: ProcessRecord,
    pub file_actions: Vec<SpawnFileAction>,
    pub fds: Vec<FdSnapshot>,
    /// Supervisor broker-backed descriptors (pipes, sockets, shm) exported
    /// as unowned transfer tokens claimed by the worker session.
    pub shared_fds: Vec<macsandbox_vfs::BrokerFdSnapshot>,
    /// Shared cross-process VFS broker endpoint for this worker tree.
    pub broker: Option<BrokerEndpoint>,
    /// Present for `fork`/`vfork` children: start from the parent's CPU and
    /// memory snapshot instead of a fresh dyld image.
    pub fork: Option<ForkLaunchWire>,
    /// Serialized parent Mach port namespace for `fork` children (cached
    /// port names in the copied memory must stay valid in the child kernel).
    pub fork_port_state: Option<Vec<u8>>,
    pub stdio_redirects: [Option<i32>; 3],
    pub data_root: Option<String>,
    pub suspended: bool,
    /// Inherited `TASK_BOOTSTRAP_PORT` global id (0 when no bridge).
    pub bootstrap_gid: u64,
    /// Inherited `mach_ports_register` stash entries as global port gids.
    pub registered_port_gids: [u64; 3],
}

/// Worker-side control session returned by [`worker_connect`].
pub struct WorkerSession {
    stream: Arc<Mutex<TcpStream>>,
    pub launch: WorkerLaunchWire,
}

impl WorkerSession {
    /// Shared socket handle for the worker's [`RuntimeProcessHost`].
    pub fn stream(&self) -> Arc<Mutex<TcpStream>> {
        Arc::clone(&self.stream)
    }

    /// Signals successful image setup to the supervisor.
    pub fn send_ready(&self) -> Result<(), u64> {
        write_all_blocking(&self.stream, b"OK\n")?;
        let guard = self.stream.lock().map_err(|_| EIO)?;
        guard.set_nonblocking(true).map_err(|_| EIO)?;
        Ok(())
    }

    /// Reports a setup failure (errno) and lets the supervisor roll back.
    pub fn send_error(&self, errno: u64) {
        let line = format!("ERR {errno}\n");
        let _ = write_all_blocking(&self.stream, line.as_bytes());
    }

    /// Reports a host address-space collision; the supervisor spawns a fresh
    /// worker process with a new ASLR layout.
    pub fn send_retry(&self) {
        let _ = write_all_blocking(&self.stream, b"RETRY\n");
    }

    /// Sends a child state-change event to the supervisor.
    pub fn send_event(&self, pid: i32, event: ChildEvent) {
        let line = event_line(pid, event);
        let _ = write_line(&self.stream, &line);
    }
}

/// Connects a hidden worker to its supervisor and reads the launch
/// descriptor. The caller answers with [`WorkerSession::send_ready`],
/// [`WorkerSession::send_error`] or [`WorkerSession::send_retry`].
pub fn worker_connect(addr: &str, token: &str) -> Result<WorkerSession, u64> {
    let socket: SocketAddr = addr.parse().map_err(|_| EIO)?;
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut stream = loop {
        match TcpStream::connect(socket) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return Err(EIO),
        }
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    stream.write_all(token.as_bytes()).map_err(|_| EIO)?;
    stream.write_all(b"\n").map_err(|_| EIO)?;
    stream.flush().map_err(|_| EIO)?;
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes).map_err(|_| EIO)?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len == 0 || len > MAX_LAUNCH_FRAME {
        return Err(EIO);
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).map_err(|_| EIO)?;
    let launch = decode_launch(&payload).ok_or(EIO)?;
    Ok(WorkerSession {
        stream: Arc::new(Mutex::new(stream)),
        launch,
    })
}

struct Upstream {
    stream: Arc<Mutex<TcpStream>>,
    rx_buf: Vec<u8>,
}

struct Worker {
    child: std::process::Child,
    stream: Arc<Mutex<TcpStream>>,
    rx_buf: Vec<u8>,
    reported_exit: bool,
    exited: bool,
    expected_signal: Option<u32>,
}

/// Supervisor [`ProcessHost`] spawning real guest workers.
pub struct RuntimeProcessHost {
    config: ProcessHostConfig,
    workers: BTreeMap<i32, Worker>,
    next_handle: u64,
    upstream: Option<Upstream>,
    self_pid: i32,
    /// Loopback broker coordinates handed to child workers (and their
    /// grandchildren).
    mach_broker: Option<MachBrokerEndpoint>,
    /// Local broker control handle (only the root supervisor hosts it).
    local_broker: Option<Arc<MachBroker>>,
    broker: Option<BrokerEndpoint>,
    /// Root supervisor keeps the broker server alive for its worker tree.
    broker_server: Option<Arc<BrokerServer>>,
    /// Separate broker session used to publish process records and list
    /// records published by other workers.
    broker_admin: Option<BrokerClient>,
    last_self_blob: Option<Vec<u8>>,
    /// Discovery file written when this host owns a data-root-scoped broker;
    /// removed on drop.
    broker_endpoint_file: Option<PathBuf>,
    /// Last broker poll for remote signals/metadata (throttled to avoid a
    /// loopback round trip on every process-host poll).
    remote_poll_last: Option<Instant>,
    metadata_poll_last: Option<Instant>,
    /// Last pid whose own record this host published (for explicit cleanup).
    published_self_pid: Option<i32>,
}

impl RuntimeProcessHost {
    /// Creates a supervisor host for the top-level guest process and starts a
    /// loopback VFS broker shared by the parent and all spawned workers.
    pub fn new(config: ProcessHostConfig) -> Self {
        let (broker_server, broker, broker_admin) = match BrokerServer::start() {
            Ok(server) => {
                let endpoint = server.endpoint().clone();
                let admin = server.client().ok();
                (Some(server), Some(endpoint), admin)
            }
            Err(_) => (None, None, None),
        };
        Self {
            config,
            workers: BTreeMap::new(),
            next_handle: 1,
            upstream: None,
            self_pid: 0,
            mach_broker: None,
            local_broker: None,
            broker,
            broker_server,
            broker_admin,
            last_self_blob: None,
            broker_endpoint_file: None,
            remote_poll_last: None,
            metadata_poll_last: None,
            published_self_pid: None,
        }
    }

    /// Creates a top-level supervisor whose broker is shared through a
    /// discovery file under `data_root`, so independent `macsandbox-run`
    /// invocations using the same Data directory (for example `launchd` as
    /// PID 1 and a separate `launchctl` process) share the AF_UNIX namespace,
    /// pipes and shm objects. If another live process already owns the
    /// broker, this host joins it instead of starting a second one.
    pub fn new_shared(config: ProcessHostConfig, data_root: Option<PathBuf>) -> Self {
        let Some(root) = data_root else {
            return Self::new(config);
        };
        let _ = std::fs::create_dir_all(&root);
        let root = std::fs::canonicalize(&root).unwrap_or(root);
        let file = root.join(".macsandbox-broker");
        if let Some(endpoint) = read_broker_endpoint(&file)
            && let Ok(admin) = BrokerClient::connect(&endpoint)
        {
            return Self {
                config,
                workers: BTreeMap::new(),
                next_handle: 1,
                upstream: None,
                self_pid: 0,
                mach_broker: None,
                local_broker: None,
                broker: Some(endpoint),
                broker_server: None,
                broker_admin: Some(admin),
                last_self_blob: None,
                broker_endpoint_file: None,
                remote_poll_last: None,
                metadata_poll_last: None,
                published_self_pid: None,
            };
        }
        let (broker_server, broker, broker_admin, broker_endpoint_file) =
            match BrokerServer::start() {
                Ok(server) => {
                    let endpoint = server.endpoint().clone();
                    let admin = server.client().ok();
                    if write_broker_endpoint(&file, &endpoint).is_ok() {
                        (Some(server), Some(endpoint), admin, Some(file))
                    } else {
                        (Some(server), Some(endpoint), admin, None)
                    }
                }
                Err(_) => (None, None, None, None),
            };
        Self {
            config,
            workers: BTreeMap::new(),
            next_handle: 1,
            upstream: None,
            self_pid: 0,
            mach_broker: None,
            local_broker: None,
            broker,
            broker_server,
            broker_admin,
            last_self_blob: None,
            broker_endpoint_file,
            remote_poll_last: None,
            metadata_poll_last: None,
            published_self_pid: None,
        }
    }

    /// Creates a worker host connected to its parent supervisor.
    pub fn new_worker(
        config: ProcessHostConfig,
        stream: Arc<Mutex<TcpStream>>,
        self_pid: i32,
    ) -> Self {
        Self {
            config,
            workers: BTreeMap::new(),
            next_handle: 1,
            upstream: Some(Upstream {
                stream,
                rx_buf: Vec::new(),
            }),
            self_pid,
            mach_broker: None,
            local_broker: None,
            broker: None,
            broker_server: None,
            broker_admin: None,
            last_self_blob: None,
            broker_endpoint_file: None,
            remote_poll_last: None,
            metadata_poll_last: None,
            published_self_pid: None,
        }
    }

    /// Configures the Mach broker endpoint passed to child workers via the
    /// environment. Returns `self` for builder-style use.
    pub fn with_mach_broker(mut self, endpoint: MachBrokerEndpoint) -> Self {
        self.mach_broker = Some(endpoint);
        self
    }

    /// Installs the root broker control handle so child exits immediately
    /// convert their ports into dead names.
    pub fn with_local_broker(mut self, broker: Arc<MachBroker>) -> Self {
        self.local_broker = Some(broker);
        self
    }

    /// Broker endpoint (present on the root supervisor host).
    pub fn broker_endpoint(&self) -> Option<&BrokerEndpoint> {
        self.broker.as_ref()
    }

    /// Connects a broker client session for the root supervisor's own VFS
    /// (works both when this host owns the broker and when it joined one
    /// through the shared Data-root discovery file).
    pub fn broker_client(&self) -> Option<BrokerClient> {
        if let Some(server) = &self.broker_server {
            return server.client().ok();
        }
        let endpoint = self.broker.as_ref()?;
        BrokerClient::connect(endpoint).ok()
    }

    /// Propagates the shared broker endpoint to a worker host so its own
    /// children join the same cross-process namespace.
    pub fn set_broker_endpoint(&mut self, endpoint: Option<BrokerEndpoint>) {
        self.broker_admin = endpoint
            .as_ref()
            .and_then(|e| BrokerClient::connect(e).ok());
        self.broker = endpoint;
    }

    fn publish_record(&self, rec: &ProcessRecord) {
        let Some(admin) = &self.broker_admin else {
            return;
        };
        let mut blob = Vec::new();
        encode_record(&mut blob, rec);
        let _ = admin.publish_process(rec.pid, &blob);
    }

    fn send_upstream_event(&self, pid: i32, event: ChildEvent) {
        if let Some(up) = &self.upstream {
            let _ = write_line(&up.stream, &event_line(pid, event));
        }
    }

    fn send_upstream_exec(&self, pid: i32, path: &str) {
        if let Some(up) = &self.upstream {
            let hex = encode_path_hex(path);
            let _ = write_line(&up.stream, &format!("EXEC {pid} {hex}"));
        }
    }

    fn send_worker_line(&self, pid: i32, line: &str) {
        if let Some(worker) = self.workers.get(&pid) {
            let _ = write_line(&worker.stream, line);
        }
    }

    fn spawn_worker_process(
        &self,
        child_pid: i32,
        payload: &[u8],
    ) -> Result<(std::process::Child, TcpStream), u64> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| EIO)?;
        listener.set_nonblocking(true).map_err(|_| EIO)?;
        let addr = listener.local_addr().map_err(|_| EIO)?;
        let addr_text = addr.to_string();

        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        for attempt in 0..MAX_RELAYOUT_ATTEMPTS {
            let token = format!(
                "{:x}-{:x}-{:x}-{:x}",
                std::process::id(),
                TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed),
                Instant::now().elapsed().as_nanos(),
                child_pid as u32
            );
            let mut command = std::process::Command::new(&self.config.worker_exe);
            command.args(&self.config.worker_args);
            command.env(WORKER_ADDR_ENV, &addr_text);
            command.env(WORKER_TOKEN_ENV, &token);
            if let Some(broker) = &self.mach_broker {
                command.env(MACH_BROKER_ADDR_ENV, &broker.addr);
                command.env(MACH_BROKER_TOKEN_ENV, &broker.token);
            }
            let mut child = command.spawn().map_err(|_| EIO)?;

            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        if let Ok(Some(_)) = child.try_wait() {
                            return Err(EIO);
                        }
                        if Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            return Err(EIO);
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(EIO);
                    }
                }
            };
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
            let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

            let received = match read_line_blocking(&stream, HANDSHAKE_TIMEOUT) {
                Some(line) => line,
                None => {
                    if self.config.trace {
                        eprintln!("[supervisor] worker pid {child_pid} sent no token");
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    continue;
                }
            };
            if self.config.trace {
                eprintln!("[supervisor] worker pid {child_pid} connected");
            }
            if received != token {
                let _ = child.kill();
                let _ = child.wait();
                return Err(EIO);
            }
            let mut frame = Vec::with_capacity(4 + payload.len());
            frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            frame.extend_from_slice(payload);
            let mut writer = &stream;
            if writer.write_all(&frame).is_err() || writer.flush().is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return Err(EIO);
            }
            let response = read_line_blocking(&stream, HANDSHAKE_TIMEOUT).unwrap_or_default();
            if self.config.trace {
                eprintln!("[supervisor] worker pid {child_pid} handshake response={response:?}");
            }
            if response == "OK" {
                let _ = stream.set_read_timeout(None);
                let _ = stream.set_write_timeout(None);
                stream.set_nonblocking(true).map_err(|_| EIO)?;
                return Ok((child, stream));
            }
            if response == "RETRY" {
                if self.config.trace {
                    eprintln!(
                        "[supervisor] worker for pid {child_pid} hit host address collision; \
                         retrying (attempt {})",
                        attempt + 2
                    );
                }
                let _ = child.kill();
                let _ = child.wait();
                continue;
            }
            let errno = response
                .strip_prefix("ERR ")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(EIO);
            let _ = child.kill();
            let _ = child.wait();
            return Err(if errno == 0 { EIO } else { errno });
        }
        Err(EIO)
    }

    fn poll_upstream(&mut self, kernel: &mut Kernel) {
        let Some(mut up) = self.upstream.take() else {
            return;
        };
        let (lines, closed) = pump_lines(&up.stream, &mut up.rx_buf);
        for line in lines {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.is_empty() {
                continue;
            }
            match parts[0] {
                "SIG" => {
                    if let Some(sig) = parts.get(1).and_then(|v| v.parse::<u32>().ok())
                        && let Some(event) = apply_self_signal(kernel, sig, 0, 0)
                        && matches!(
                            event,
                            ChildEvent::Exited(_)
                                | ChildEvent::Signaled { .. }
                                | ChildEvent::Stopped(_)
                                | ChildEvent::Continued
                        )
                    {
                        self.send_explicit_upstream(&up.stream, kernel.pid, event);
                    }
                }
                "CONT" => {
                    if kernel.signals.stopped {
                        kernel.signals.stopped = false;
                        kernel.signals.stop_signal = None;
                    }
                    let rec = kernel.current_process_mut();
                    if rec.state == ProcessState::Suspended || rec.state == ProcessState::Stopped {
                        rec.state = ProcessState::Runnable;
                        rec.stop_signal = None;
                        rec.continued = true;
                    }
                }
                "PGID" => {
                    if let Some(pgid) = parts.get(1).and_then(|v| v.parse::<i32>().ok()) {
                        kernel.apply_supervisor_pgid(pgid);
                    }
                }
                _ => {}
            }
        }
        if closed {
            // Parent worker/supervisor vanished: reparent to PID1 in the
            // guest view and publish the updated self record.
            kernel.on_parent_gone();
            let rec = kernel.current_process_snapshot();
            self.publish_record(&rec);
        } else {
            self.upstream = Some(up);
        }
    }

    /// Drains signals routed through the shared broker (siblings, parent,
    /// process groups) and refreshes job-control fields of local children
    /// from their published records. Throttled to one broker round trip per
    /// short interval since the runtime polls the host around every syscall.
    fn poll_remote(&mut self, kernel: &mut Kernel) {
        let Some(admin) = self.broker_admin.clone() else {
            return;
        };
        let now = Instant::now();
        let signal_due = self
            .remote_poll_last
            .is_none_or(|last| now.duration_since(last) >= Duration::from_millis(1));
        let metadata_due = self
            .metadata_poll_last
            .is_none_or(|last| now.duration_since(last) >= Duration::from_millis(10));
        if !signal_due && !metadata_due {
            return;
        }
        let self_pid = kernel.pid;
        if signal_due {
            self.remote_poll_last = Some(now);
            if let Ok(reqs) = admin.take_process_signals(self_pid) {
                for req in reqs {
                    if req.target_pid != self_pid || req.signal >= NSIG as u32 {
                        continue;
                    }
                    if !req.privileged {
                        let sender = SignalCred {
                            pid: req.sender_pid,
                            uid: req.sender_uid,
                            euid: req.sender_euid,
                            svuid: req.sender_suid,
                            sid: req.sender_sid,
                        };
                        let target = kernel.current_process_snapshot().signal_cred();
                        if !macsandbox_kernel::signals::can_signal(
                            &sender,
                            &target,
                            req.signal,
                        ) {
                            continue;
                        }
                    }
                    if req.signal == 0 {
                        continue;
                    }
                    if let Some(event) =
                        apply_self_signal(kernel, req.signal, req.sender_pid, req.sender_uid)
                    {
                        if self.self_pid != 0 {
                            self.send_upstream_event(self_pid, event);
                        }
                        let rec = kernel.current_process_snapshot();
                        self.publish_record(&rec);
                    }
                }
            }
        }
        if metadata_due {
            self.metadata_poll_last = Some(now);
            if let Ok(blobs) = admin.list_processes() {
                for blob in blobs {
                    if let Some(rec) = decode_record(&mut WireReader::new(&blob))
                        && rec.pid != self_pid
                    {
                        kernel.refresh_remote_process_fields(&rec);
                    }
                }
            }
        }
    }

    fn send_explicit_upstream(&self, stream: &Arc<Mutex<TcpStream>>, pid: i32, event: ChildEvent) {
        let _ = write_line(stream, &event_line(pid, event));
    }

    fn poll_workers(&mut self, kernel: &mut Kernel) {
        let pids: Vec<i32> = self.workers.keys().copied().collect();
        for pid in pids {
            let mut events: Vec<ChildEvent> = Vec::new();
            let mut exited = false;
            if let Some(worker) = self.workers.get_mut(&pid) {
                let (lines, _closed) = pump_lines(&worker.stream, &mut worker.rx_buf);
                for line in lines {
                    if handle_worker_exec_line(kernel, pid, &line) {
                        continue;
                    }
                    if let Some((event_pid, event)) = parse_event_line(&line)
                        && event_pid == pid
                    {
                        events.push(event);
                    }
                }
                match worker.child.try_wait() {
                    Ok(Some(status)) => {
                        if events.is_empty() && !worker.reported_exit {
                            events.push(event_from_os_status(status, worker.expected_signal));
                        }
                        exited = true;
                    }
                    Ok(None) => {}
                    Err(_) => {}
                }
            }
            if events.is_empty() && !exited {
                continue;
            }
            for event in events {
                // Ignore stop/continue echoes for a state transition the
                // supervisor already applied when it forwarded the signal.
                if let Some(rec) = kernel.process_record(pid).cloned() {
                    match event {
                        ChildEvent::Stopped(sig)
                            if rec.state == ProcessState::Stopped
                                && rec.stop_signal == Some(sig) =>
                        {
                            continue;
                        }
                        ChildEvent::Continued
                            if rec.state == ProcessState::Runnable && rec.continued =>
                        {
                            continue;
                        }
                        _ => {}
                    }
                }
                let final_event = matches!(
                    event,
                    ChildEvent::Exited(_) | ChildEvent::Signaled { .. }
                );
                let _ = kernel.report_child_status(pid, event);
                if final_event
                    && let Some(worker) = self.workers.get_mut(&pid)
                {
                    worker.reported_exit = true;
                }
            }
            if let Some(rec) = kernel.process_record(pid).cloned() {
                self.publish_record(&rec);
            }
            if exited
                && let Some(worker) = self.workers.get_mut(&pid)
            {
                worker.exited = true;
            }
            let remove = self
                .workers
                .get(&pid)
                .is_some_and(|worker| worker.exited && worker.reported_exit);
            if remove
                && let Some(mut worker) = self.workers.remove(&pid)
            {
                let host_node = worker.child.id();
                let _ = worker.child.wait();
                if let Some(broker) = &self.local_broker {
                    // Workers register with their host process id as the
                    // Mach bridge node id (see run_worker).
                    broker.node_exited(host_node);
                }
            }
        }
    }
}

fn apply_self_signal(
    kernel: &mut Kernel,
    sig: u32,
    sender_pid: i32,
    sender_uid: u32,
) -> Option<ChildEvent> {
    if !(1..NSIG as u32).contains(&sig) {
        return None;
    }
    if sig == macsandbox_kernel::signals::SIGCONT {
        let action = kernel.signals.action(sig);
        let rec_before = kernel.current_process().state;
        let was_stopped = kernel.signals.stopped
            || matches!(rec_before, ProcessState::Stopped | ProcessState::Suspended);
        kernel.signals.resume_from_stop();
        let rec = kernel.current_process_mut();
        rec.state = ProcessState::Runnable;
        rec.stop_signal = None;
        rec.continued = true;
        if action.is_caught() {
            kernel
                .signals
                .post_process(sig, SigInfo::user(sig, sender_pid, sender_uid));
        }
        return was_stopped.then_some(ChildEvent::Continued);
    }
    let action = kernel.signals.action(sig);
    if action.is_caught() {
        kernel
            .signals
            .post_process(sig, SigInfo::user(sig, sender_pid, sender_uid));
        return None;
    }
    match default_action(sig) {
        DefaultAction::Ignore => None,
        DefaultAction::Terminate => {
            kernel.finish_current_process(ExitStatus::Signaled {
                signal: sig,
                core: false,
            });
            Some(ChildEvent::Signaled {
                signal: sig,
                core: false,
            })
        }
        DefaultAction::CoreDump => {
            kernel.finish_current_process(ExitStatus::Signaled { signal: sig, core: true });
            Some(ChildEvent::Signaled { signal: sig, core: true })
        }
        DefaultAction::Stop => {
            kernel.signals.stopped = true;
            kernel.signals.stop_signal = Some(sig);
            let rec = kernel.current_process_mut();
            rec.state = ProcessState::Stopped;
            rec.stop_signal = Some(sig);
            let pid = rec.pid;
            for thread in kernel.threads.records_mut() {
                if thread.task_pid == pid && thread.is_active() {
                    thread.run_state = macsandbox_kernel::ThreadRunState::Stopped;
                }
            }
            Some(ChildEvent::Stopped(sig))
        }
        DefaultAction::Continue => None,
    }
}

impl ProcessHost for RuntimeProcessHost {
    fn allocate_pid(&mut self, _kernel: &mut Kernel) -> Option<i32> {
        self.broker_admin
            .as_ref()?
            .allocate_process_pid()
            .ok()
    }

    fn spawn_child(
        &mut self,
        kernel: &mut Kernel,
        request: SpawnRequest,
    ) -> Result<SpawnResult, u64> {
        let is_fork = matches!(request.kind, SpawnKind::Fork | SpawnKind::VFork);
        if is_fork {
            if request.exec.is_some() || request.fork_state.is_none() {
                return Err(ENOSYS);
            }
        } else if request.exec.is_none() {
            return Err(ENOSYS);
        }
        let fds = kernel
            .vfs
            .as_ref()
            .map(|vfs| vfs.export_fd_table())
            .unwrap_or_default();
        let shared_fds = kernel
            .vfs
            .as_ref()
            .map(|vfs| vfs.export_broker_fds())
            .unwrap_or_default();
        let stdio_redirects = kernel.stdio_redirect_backings();
        let data_root = kernel
            .vfs
            .as_ref()
            .and_then(|vfs| vfs.data_root().map(|p| p.to_string_lossy().into_owned()));
        let suspended = request.child.state == ProcessState::Suspended;
        let fork = if is_fork {
            Some(ForkLaunchWire {
                state: request.fork_state.clone().expect("checked fork state"),
                cthread_self: request.fork_cthread_self,
                memory: kernel.memory.export_fork_snapshot(),
            })
        } else {
            None
        };
        let fork_port_state = if is_fork {
            Some(kernel.export_fork_port_state())
        } else {
            None
        };
        let bootstrap_gid = if kernel.mach_node_id != 0 {
            kernel.ensure_task_bootstrap_port()
        } else {
            0
        };
        let registered_port_gids = kernel.registered_port_gids();
        let launch = WorkerLaunchWire {
            child: request.child.clone(),
            file_actions: request.file_actions.clone(),
            fds,
            shared_fds,
            broker: self.broker.clone(),
            fork,
            fork_port_state,
            stdio_redirects,
            data_root,
            suspended,
            bootstrap_gid,
            registered_port_gids,
        };
        let payload = encode_launch(&launch);
        let (child, stream) = self.spawn_worker_process(request.child_pid, &payload)?;
        let handle = self.next_handle;
        self.next_handle += 1;
        if self.config.trace {
            eprintln!(
                "[supervisor] spawned worker pid={} image={} path={}",
                request.child_pid, request.child.exec_path, request.child_pid
            );
        }
        self.workers.insert(
            request.child_pid,
            Worker {
                child,
                stream: Arc::new(Mutex::new(stream)),
                rx_buf: Vec::new(),
                reported_exit: false,
                exited: false,
                expected_signal: None,
            },
        );
        self.publish_record(&request.child);
        Ok(SpawnResult {
            handle: Some(handle),
            suspended,
        })
    }

    fn exec_current(&mut self, kernel: &mut Kernel, request: &ExecRequest) {
        // The runtime loop consumes `pending_exec` at the next syscall
        // boundary and rebuilds the Sandbox in place.
        let rec = kernel.current_process_snapshot();
        self.publish_record(&rec);
        if self.self_pid == rec.pid {
            self.send_upstream_exec(rec.pid, &request.path);
        }
    }

    fn on_child_event(&mut self, kernel: &mut Kernel, pid: i32, event: ChildEvent) {
        if self.self_pid != 0 && pid == self.self_pid {
            self.send_upstream_event(pid, event);
            let rec = kernel.current_process_snapshot();
            self.publish_record(&rec);
            return;
        }
        if self.self_pid != 0 && matches!(event, ChildEvent::Signaled { .. }) {
            // Kernel-induced termination of a grandchild: ensure the host
            // worker is killed for SIGKILL (signal_child already forwarded
            // the signal line, so do not duplicate it here).
            if let Some(worker) = self.workers.get_mut(&pid) {
                let signal = match event {
                    ChildEvent::Signaled { signal, .. } => signal,
                    _ => 0,
                };
                if signal == macsandbox_kernel::signals::SIGKILL {
                    worker.expected_signal = Some(signal);
                    let _ = worker.child.kill();
                }
            }
            return;
        }
        // Stop/continue/signal forwarding for child workers happens in
        // `signal_child` (kernel_deliver_signal), so on_child_event only
        // publishes the updated local record.
        let _ = kernel;
    }

    fn signal_child(
        &mut self,
        _kernel: &mut Kernel,
        pid: i32,
        signal: u32,
        _sender_pid: i32,
        _sender_uid: u32,
    ) {
        let Some(worker) = self.workers.get_mut(&pid) else {
            return;
        };
        let _ = write_line(&worker.stream, &format!("SIG {signal}"));
        if signal == macsandbox_kernel::signals::SIGKILL {
            worker.expected_signal = Some(signal);
            let _ = worker.child.kill();
        }
    }

    fn poll(&mut self, kernel: &mut Kernel) {
        if let Some(admin) = self.broker_admin.clone() {
            let rec = kernel.current_process_snapshot();
            let mut blob = Vec::new();
            encode_record(&mut blob, &rec);
            if self.last_self_blob.as_deref() != Some(blob.as_slice()) {
                let _ = admin.publish_process(rec.pid, &blob);
                self.last_self_blob = Some(blob);
                self.published_self_pid = Some(rec.pid);
            }
        }
        self.poll_remote(kernel);
        self.poll_upstream(kernel);
        self.poll_workers(kernel);
    }

    fn published_processes(&self) -> Vec<ProcessRecord> {
        let Some(admin) = &self.broker_admin else {
            return Vec::new();
        };
        let Ok(blobs) = admin.list_processes() else {
            return Vec::new();
        };
        blobs
            .iter()
            .filter_map(|blob| decode_record(&mut WireReader::new(blob)))
            .collect()
    }

    fn needs_poll(&self) -> bool {
        !self.workers.is_empty() || self.upstream.is_some()
    }

    fn set_child_pgid(&mut self, _kernel: &mut Kernel, pid: i32, pgid: i32) {
        if pgid > 0 {
            self.send_worker_line(pid, &format!("PGID {pgid}"));
        }
    }

    fn send_remote_signal(
        &mut self,
        _kernel: &mut Kernel,
        target_pid: i32,
        signal: u32,
        sender: SignalCred,
        privileged: bool,
    ) -> Result<(), u64> {
        let Some(admin) = &self.broker_admin else {
            return Err(ESRCH);
        };
        let req = ProcessSignal {
            target_pid,
            signal,
            sender_pid: sender.pid,
            sender_uid: sender.uid,
            sender_euid: sender.euid,
            sender_suid: sender.svuid,
            sender_sid: sender.sid,
            privileged,
        };
        admin
            .send_process_signal(&req)
            .map_err(|e| e.errno())
    }

    fn on_child_reaped(&mut self, _kernel: &mut Kernel, pid: i32) {
        if let Some(admin) = &self.broker_admin {
            let _ = admin.unpublish_process(pid);
        }
    }
}

impl Drop for RuntimeProcessHost {
    fn drop(&mut self) {
        if let Some(pid) = self.published_self_pid.take()
            && let Some(admin) = &self.broker_admin
        {
            let _ = admin.unpublish_process(pid);
        }
        if let Some(path) = &self.broker_endpoint_file {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn read_broker_endpoint(path: &std::path::Path) -> Option<BrokerEndpoint> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let addr = lines.next()?.trim().to_string();
    let token = lines.next()?.trim().to_string();
    if addr.is_empty() || token.is_empty() {
        return None;
    }
    Some(BrokerEndpoint { addr, token })
}

fn write_broker_endpoint(path: &std::path::Path, endpoint: &BrokerEndpoint) -> std::io::Result<()> {
    let _ = std::fs::remove_file(path);
    std::fs::write(path, format!("{}\n{}\n", endpoint.addr, endpoint.token))
}

fn event_from_os_status(
    status: std::process::ExitStatus,
    expected_signal: Option<u32>,
) -> ChildEvent {
    if let Some(signal) = expected_signal {
        return ChildEvent::Signaled { signal, core: false };
    }
    let code = status.code().unwrap_or(1);
    ChildEvent::Exited(code)
}

fn event_line(pid: i32, event: ChildEvent) -> String {
    match event {
        ChildEvent::Exited(code) => format!("EXIT {pid} E {code} 0"),
        ChildEvent::Signaled { signal, core } => {
            format!("EXIT {pid} S {signal} {}", u8::from(core))
        }
        ChildEvent::Stopped(sig) => format!("EV {pid} T {sig} 0"),
        ChildEvent::Continued => format!("EV {pid} C 0 0"),
    }
}

fn encode_path_hex(path: &str) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(path.len() * 2);
    for byte in path.bytes() {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn decode_hex(text: &str) -> Option<String> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(u8::try_from(hi * 16 + lo).ok()?);
    }
    String::from_utf8(out).ok()
}

fn parse_exec_line(line: &str) -> Option<(i32, String)> {
    let rest = line.strip_prefix("EXEC ")?;
    let mut parts = rest.split_whitespace();
    let pid = parts.next()?.parse::<i32>().ok()?;
    let hex = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    Some((pid, decode_hex(hex)?))
}

/// Applies an upstream worker `EXEC <pid> <hex-path>` line to the parent
/// kernel. Returns true when the line was an EXEC record (even if malformed or
/// addressed to another worker) so the caller does not parse it as an exit.
fn handle_worker_exec_line(kernel: &mut Kernel, worker_pid: i32, line: &str) -> bool {
    if !line.starts_with("EXEC ") {
        return false;
    }
    if let Some((exec_pid, path)) = parse_exec_line(line)
        && exec_pid == worker_pid
    {
        kernel.report_proc_exec(exec_pid, &path);
    }
    true
}

fn parse_event_line(line: &str) -> Option<(i32, ChildEvent)> {
    let mut parts = line.split_whitespace();
    let tag = parts.next()?;
    if tag != "EXIT" && tag != "EV" {
        return None;
    }
    let pid = parts.next()?.parse::<i32>().ok()?;
    let kind = parts.next()?;
    let a = parts.next()?.parse::<i64>().ok()?;
    let b = parts.next().and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    let event = match kind {
        "E" => ChildEvent::Exited(a as i32),
        "S" => ChildEvent::Signaled {
            signal: a as u32,
            core: b != 0,
        },
        "T" => ChildEvent::Stopped(a as u32),
        "C" => ChildEvent::Continued,
        _ => return None,
    };
    Some((pid, event))
}

// ---------------------------------------------------------------------------
// Nonblocking line I/O helpers
// ---------------------------------------------------------------------------

fn pump_lines(stream: &Arc<Mutex<TcpStream>>, rx_buf: &mut Vec<u8>) -> (Vec<String>, bool) {
    let mut guard = match stream.lock() {
        Ok(g) => g,
        Err(_) => return (Vec::new(), true),
    };
    let mut tmp = [0u8; 4096];
    let mut closed = false;
    loop {
        match guard.read(&mut tmp) {
            Ok(0) => {
                closed = true;
                break;
            }
            Ok(n) => {
                rx_buf.extend_from_slice(&tmp[..n]);
                if rx_buf.len() > 1024 * 1024 {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                closed = true;
                break;
            }
        }
    }
    let mut lines = Vec::new();
    while let Some(pos) = rx_buf.iter().position(|&b| b == b'\n') {
        let line: Vec<u8> = rx_buf.drain(..=pos).collect();
        let text = String::from_utf8_lossy(&line[..line.len().saturating_sub(1)])
            .trim_end_matches('\r')
            .to_string();
        if !text.is_empty() {
            lines.push(text);
        }
    }
    (lines, closed)
}

fn write_line(stream: &Arc<Mutex<TcpStream>>, line: &str) -> bool {
    let mut data = line.as_bytes().to_vec();
    data.push(b'\n');
    let Ok(mut guard) = stream.lock() else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_millis(500);
    let mut offset = 0usize;
    while offset < data.len() {
        match guard.write(&data[offset..]) {
            Ok(0) => return false,
            Ok(n) => offset += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return false;
                }
                drop(guard);
                std::thread::sleep(Duration::from_millis(1));
                guard = match stream.lock() {
                    Ok(g) => g,
                    Err(_) => return false,
                };
            }
            Err(_) => return false,
        }
    }
    let _ = guard.flush();
    true
}

fn write_all_blocking(stream: &Arc<Mutex<TcpStream>>, data: &[u8]) -> Result<(), u64> {
    let mut guard = stream.lock().map_err(|_| EIO)?;
    guard.write_all(data).map_err(|_| EIO)?;
    guard.flush().map_err(|_| EIO)
}

fn read_line_blocking(stream: &TcpStream, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match (&mut &*stream).read(&mut byte) {
            Ok(0) => return None,
            Ok(_) => {
                if byte[0] == b'\n' {
                    return Some(
                        String::from_utf8_lossy(&out)
                            .trim_end_matches('\r')
                            .to_string(),
                    );
                }
                out.push(byte[0]);
                if out.len() > 4096 {
                    return None;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                if Instant::now() >= deadline {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
}

// ---------------------------------------------------------------------------
// Binary wire encoding for the launch descriptor
// ---------------------------------------------------------------------------

struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.data.len() {
            return None;
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn bool(&mut self) -> Option<bool> {
        Some(self.u8()? != 0)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn i32(&mut self) -> Option<i32> {
        Some(i32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn bytes(&mut self) -> Option<Vec<u8>> {
        let len = self.u32()? as usize;
        if len > 16 * 1024 * 1024 {
            return None;
        }
        Some(self.take(len)?.to_vec())
    }

    fn opt_bytes(&mut self) -> Option<Option<Vec<u8>>> {
        if self.bool()? {
            Some(Some(self.bytes()?))
        } else {
            Some(None)
        }
    }

    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn string(&mut self) -> Option<String> {
        let len = self.u32()? as usize;
        let bytes = self.take(len)?;
        Some(String::from_utf8_lossy(bytes).into_owned())
    }

    fn opt_string(&mut self) -> Option<Option<String>> {
        if self.bool()? {
            Some(Some(self.string()?))
        } else {
            Some(None)
        }
    }

    fn strings(&mut self) -> Option<Vec<String>> {
        let count = self.u32()? as usize;
        if count > 1_000_000 {
            return None;
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.string()?);
        }
        Some(out)
    }

    fn opt_i32(&mut self) -> Option<Option<i32>> {
        if self.bool()? {
            Some(Some(self.i32()?))
        } else {
            Some(None)
        }
    }

    fn opt_u64(&mut self) -> Option<Option<u64>> {
        if self.bool()? {
            Some(Some(self.u64()?))
        } else {
            Some(None)
        }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
}

fn put_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_i32(out: &mut Vec<u8>, v: i32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_i64(out: &mut Vec<u8>, v: i64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_string(out: &mut Vec<u8>, v: &str) {
    put_u32(out, v.len() as u32);
    out.extend_from_slice(v.as_bytes());
}

fn put_opt_string(out: &mut Vec<u8>, v: &Option<String>) {
    match v {
        Some(s) => {
            put_u8(out, 1);
            put_string(out, s);
        }
        None => put_u8(out, 0),
    }
}

fn put_strings(out: &mut Vec<u8>, v: &[String]) {
    put_u32(out, v.len() as u32);
    for s in v {
        put_string(out, s);
    }
}

fn put_opt_i32(out: &mut Vec<u8>, v: Option<i32>) {
    match v {
        Some(x) => {
            put_u8(out, 1);
            put_i32(out, x);
        }
        None => put_u8(out, 0),
    }
}

fn put_opt_u64(out: &mut Vec<u8>, v: Option<u64>) {
    match v {
        Some(x) => {
            put_u8(out, 1);
            put_u64(out, x);
        }
        None => put_u8(out, 0),
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

fn put_opt_bytes(out: &mut Vec<u8>, bytes: &Option<Vec<u8>>) {
    match bytes {
        Some(v) => {
            put_u8(out, 1);
            put_bytes(out, v);
        }
        None => put_u8(out, 0),
    }
}

fn encode_code_sign(out: &mut Vec<u8>, cs: &CodeSignSnapshot) {
    put_u32(out, cs.cs_flags);
    put_u32(out, cs.validation_category);
    put_string(out, &cs.signing_id);
    put_string(out, &cs.team_id);
    put_u8(out, u8::from(cs.debug_entitled));
    put_strings(out, &cs.synthetic_entitlements);
    match &cs.code_signature {
        None => put_u8(out, 0),
        Some(meta) => {
            put_u8(out, 1);
            out.extend_from_slice(&meta.cdhash);
            put_u8(out, meta.cdhash_type);
            put_opt_string(out, &meta.identifier);
            put_opt_string(out, &meta.team_id);
            put_opt_bytes(out, &meta.entitlements_xml);
            put_opt_bytes(out, &meta.der_entitlements);
            put_u32(out, meta.code_directory_flags);
            put_u8(out, meta.platform);
            put_u64(out, meta.exec_segment_flags);
        }
    }
}

fn decode_code_sign(reader: &mut WireReader) -> Option<CodeSignSnapshot> {
    let cs_flags = reader.u32()?;
    let validation_category = reader.u32()?;
    let signing_id = reader.string()?;
    let team_id = reader.string()?;
    let debug_entitled = reader.bool()?;
    let synthetic_entitlements = reader.strings()?;
    let code_signature = if reader.bool()? {
        let cdhash_bytes = reader.take(20)?;
        let mut cdhash = [0u8; 20];
        cdhash.copy_from_slice(cdhash_bytes);
        Some(CodeSignatureMetadata {
            cdhash,
            cdhash_type: reader.u8()?,
            identifier: reader.opt_string()?,
            team_id: reader.opt_string()?,
            entitlements_xml: reader.opt_bytes()?,
            der_entitlements: reader.opt_bytes()?,
            code_directory_flags: reader.u32()?,
            platform: reader.u8()?,
            exec_segment_flags: reader.u64()?,
            raw_signature: None,
        })
    } else {
        None
    };
    Some(CodeSignSnapshot {
        cs_flags,
        validation_category,
        signing_id,
        team_id,
        code_signature,
        synthetic_entitlements,
        debug_entitled,
    })
}

fn state_to_u8(state: ProcessState) -> u8 {
    match state {
        ProcessState::Runnable => 0,
        ProcessState::Suspended => 1,
        ProcessState::Stopped => 2,
        ProcessState::Zombie => 3,
    }
}

fn state_from_u8(v: u8) -> ProcessState {
    match v {
        1 => ProcessState::Suspended,
        2 => ProcessState::Stopped,
        3 => ProcessState::Zombie,
        _ => ProcessState::Runnable,
    }
}

fn encode_signals(out: &mut Vec<u8>, signals: &SignalState) {
    for action in signals.actions.iter().take(NSIG) {
        put_u64(out, action.handler);
        put_u64(out, action.tramp);
        put_u32(out, action.mask);
        put_u32(out, action.flags);
    }
    put_u32(out, signals.mask);
    put_u32(out, signals.process_mask);
    put_u32(out, signals.pending);
    put_u32(out, signals.process_pending);
    put_u8(out, u8::from(signals.stopped));
    put_opt_i32(out, signals.stop_signal.map(|v| v as i32));
    put_u8(out, u8::from(signals.no_sigmask));
}

fn decode_signals(reader: &mut WireReader) -> Option<SignalState> {
    let mut signals = SignalState::default();
    for action in signals.actions.iter_mut().take(NSIG) {
        action.handler = reader.u64()?;
        action.tramp = reader.u64()?;
        action.mask = reader.u32()?;
        action.flags = reader.u32()?;
    }
    signals.mask = reader.u32()?;
    signals.process_mask = reader.u32()?;
    signals.pending = reader.u32()?;
    signals.process_pending = reader.u32()?;
    signals.stopped = reader.bool()?;
    signals.stop_signal = reader.opt_i32()?.and_then(|v| u32::try_from(v).ok());
    signals.no_sigmask = reader.bool()?;
    Some(signals)
}

fn encode_record(out: &mut Vec<u8>, rec: &ProcessRecord) {
    put_i32(out, rec.pid);
    put_i32(out, rec.ppid);
    put_i32(out, rec.pgid);
    put_i32(out, rec.sid);
    put_u32(out, rec.ruid);
    put_u32(out, rec.euid);
    put_u32(out, rec.suid);
    put_u32(out, rec.rgid);
    put_u32(out, rec.egid);
    put_u32(out, rec.sgid);
    put_u32(out, rec.groups.len() as u32);
    for group in &rec.groups {
        put_u32(out, *group);
    }
    put_u8(out, u8::from(rec.ugid_tainted));
    for limit in &rec.limits {
        put_u64(out, limit.cur);
        put_u64(out, limit.max);
    }
    put_u32(out, rec.umask);
    put_string(out, &rec.cwd);
    put_string(out, &rec.root);
    put_string(out, &rec.exec_path);
    put_string(out, &rec.process_name);
    put_strings(out, &rec.argv);
    put_strings(out, &rec.env);
    put_opt_string(out, &rec.controlling_tty);
    put_u64(out, rec.start_time_ns);
    put_opt_u64(out, rec.exec_time_ns);
    put_u8(out, state_to_u8(rec.state));
    put_i32(out, rec.nice);
    put_i32(out, rec.priority);
    put_u8(out, u8::from(rec.background));
    put_u64(out, rec.qos_clamp);
    put_i32(out, rec.darwin_role);
    for pref in rec.binprefs {
        put_i32(out, pref);
    }
    put_u16(out, rec.spawn_flags);
    put_u8(out, u8::from(rec.is_init));
    put_u32(out, rec.audit.auid);
    put_u32(out, rec.audit.asid);
    put_u32(out, rec.audit.pidversion);
    put_u32(out, rec.persona_id);
    put_u64(out, rec.coalition_id);
    put_u32(out, rec.task_port);
    encode_signals(out, &rec.signals);
    let owner = match rec.fds.owner {
        FdTableOwner::ConsoleOnly => 0u8,
        FdTableOwner::KernelVfs => 1,
        FdTableOwner::SupervisorWorker => 2,
    };
    put_u8(out, owner);
    put_u8(out, u8::from(rec.fds.vfs_attached));
    put_string(out, &rec.fds.cwd);
    put_string(out, &rec.fds.root);
    put_u8(out, u8::from(rec.fds.cloexec_default));
    put_u8(out, u8::from(rec.fds.clofork_default));
    encode_code_sign(out, &rec.code_sign);
}

fn decode_record(reader: &mut WireReader) -> Option<ProcessRecord> {
    let pid = reader.i32()?;
    let ppid = reader.i32()?;
    let pgid = reader.i32()?;
    let sid = reader.i32()?;
    let ruid = reader.u32()?;
    let euid = reader.u32()?;
    let suid = reader.u32()?;
    let rgid = reader.u32()?;
    let egid = reader.u32()?;
    let sgid = reader.u32()?;
    let group_count = reader.u32()? as usize;
    if group_count > 1_000_000 {
        return None;
    }
    let mut groups = Vec::with_capacity(group_count);
    for _ in 0..group_count {
        groups.push(reader.u32()?);
    }
    let ugid_tainted = reader.bool()?;
    let mut limits = [Rlimit::new(0, 0); macsandbox_kernel::limits::RLIMIT_NLIMITS];
    for limit in &mut limits {
        limit.cur = reader.u64()?;
        limit.max = reader.u64()?;
    }
    let umask = reader.u32()?;
    let cwd = reader.string()?;
    let root = reader.string()?;
    let exec_path = reader.string()?;
    let process_name = reader.string()?;
    let argv = reader.strings()?;
    let env = reader.strings()?;
    let controlling_tty = reader.opt_string()?;
    let start_time_ns = reader.u64()?;
    let exec_time_ns = reader.opt_u64()?;
    let state = state_from_u8(reader.u8()?);
    let nice = reader.i32()?;
    let priority = reader.i32()?;
    let background = reader.bool()?;
    let qos_clamp = reader.u64()?;
    let darwin_role = reader.i32()?;
    let mut binprefs = [0i32; 4];
    for pref in &mut binprefs {
        *pref = reader.i32()?;
    }
    let spawn_flags = reader.u16()?;
    let is_init = reader.bool()?;
    let audit = AuditRef {
        auid: reader.u32()?,
        asid: reader.u32()?,
        pidversion: reader.u32()?,
    };
    let persona_id = reader.u32()?;
    let coalition_id = reader.u64()?;
    let task_port = reader.u32()?;
    let signals = decode_signals(reader)?;
    let owner = match reader.u8()? {
        0 => FdTableOwner::ConsoleOnly,
        1 => FdTableOwner::KernelVfs,
        _ => FdTableOwner::SupervisorWorker,
    };
    let vfs_attached = reader.bool()?;
    let fds_cwd = reader.string()?;
    let fds_root = reader.string()?;
    let cloexec_default = reader.bool()?;
    let clofork_default = reader.bool()?;
    let code_sign = decode_code_sign(reader)?;

    let mut rec = ProcessRecord::new(pid, ppid, exec_path.clone());
    rec.pgid = pgid;
    rec.sid = sid;
    rec.ruid = ruid;
    rec.euid = euid;
    rec.suid = suid;
    rec.rgid = rgid;
    rec.egid = egid;
    rec.sgid = sgid;
    rec.groups = groups;
    rec.ugid_tainted = ugid_tainted;
    rec.limits = limits;
    rec.umask = umask;
    rec.cwd = cwd;
    rec.root = root;
    rec.exec_path = exec_path;
    rec.process_name = process_name;
    rec.argv = argv;
    rec.env = env;
    rec.controlling_tty = controlling_tty;
    rec.start_time_ns = start_time_ns;
    rec.exec_time_ns = exec_time_ns;
    rec.state = state;
    rec.nice = nice;
    rec.priority = priority;
    rec.background = background;
    rec.qos_clamp = qos_clamp;
    rec.darwin_role = darwin_role;
    rec.binprefs = binprefs;
    rec.spawn_flags = spawn_flags;
    rec.is_init = is_init;
    rec.audit = audit;
    rec.code_sign = code_sign;
    rec.persona_id = persona_id;
    rec.coalition_id = coalition_id;
    rec.task_port = task_port;
    rec.signals = signals;
    rec.fds = FdOwnership {
        owner,
        vfs_attached,
        cwd: fds_cwd,
        root: fds_root,
        cloexec_default,
        clofork_default,
    };
    Some(rec)
}

fn encode_file_action(out: &mut Vec<u8>, action: &SpawnFileAction) {
    match action {
        SpawnFileAction::Open {
            fd,
            oflag,
            mode,
            path,
        } => {
            put_u8(out, 0);
            put_i32(out, *fd);
            put_i32(out, *oflag);
            put_u16(out, *mode);
            put_string(out, path);
        }
        SpawnFileAction::Close { fd } => {
            put_u8(out, 1);
            put_i32(out, *fd);
        }
        SpawnFileAction::Dup2 { fd, new_fd } => {
            put_u8(out, 2);
            put_i32(out, *fd);
            put_i32(out, *new_fd);
        }
        SpawnFileAction::Inherit { fd } => {
            put_u8(out, 3);
            put_i32(out, *fd);
        }
        SpawnFileAction::FileportDup2 { port, new_fd } => {
            put_u8(out, 4);
            put_u32(out, *port);
            put_i32(out, *new_fd);
        }
        SpawnFileAction::Chdir { path } => {
            put_u8(out, 5);
            put_string(out, path);
        }
        SpawnFileAction::Fchdir { fd } => {
            put_u8(out, 6);
            put_i32(out, *fd);
        }
    }
}

fn decode_file_action(reader: &mut WireReader) -> Option<SpawnFileAction> {
    match reader.u8()? {
        0 => Some(SpawnFileAction::Open {
            fd: reader.i32()?,
            oflag: reader.i32()?,
            mode: reader.u16()?,
            path: reader.string()?,
        }),
        1 => Some(SpawnFileAction::Close { fd: reader.i32()? }),
        2 => Some(SpawnFileAction::Dup2 {
            fd: reader.i32()?,
            new_fd: reader.i32()?,
        }),
        3 => Some(SpawnFileAction::Inherit { fd: reader.i32()? }),
        4 => Some(SpawnFileAction::FileportDup2 {
            port: reader.u32()?,
            new_fd: reader.i32()?,
        }),
        5 => Some(SpawnFileAction::Chdir {
            path: reader.string()?,
        }),
        6 => Some(SpawnFileAction::Fchdir { fd: reader.i32()? }),
        _ => None,
    }
}

fn encode_guest_state(out: &mut Vec<u8>, state: &GuestState) {
    for reg in state.x {
        put_u64(out, reg);
    }
    put_u64(out, state.sp);
    put_u64(out, state.pc);
    put_u32(out, state.nzcv);
    put_u32(out, state._reserved);
}

fn decode_guest_state(reader: &mut WireReader) -> Option<GuestState> {
    let mut state = GuestState::default();
    for reg in &mut state.x {
        *reg = reader.u64()?;
    }
    state.sp = reader.u64()?;
    state.pc = reader.u64()?;
    state.nzcv = reader.u32()?;
    state._reserved = reader.u32()?;
    Some(state)
}

fn encode_fork_memory(out: &mut Vec<u8>, memory: &ForkMemorySnapshot) {
    put_u32(out, memory.allocs.len() as u32);
    for alloc in &memory.allocs {
        put_u64(out, alloc.start);
        put_u64(out, alloc.len);
        put_u8(out, u8::from(alloc.sealed));
    }
    put_u32(out, memory.runs.len() as u32);
    for run in &memory.runs {
        put_u64(out, run.start);
        put_u64(out, run.end);
        put_u8(out, run.perms);
        match &run.data {
            Some(data) => {
                put_u8(out, 1);
                put_u32(out, data.len() as u32);
                out.extend_from_slice(data);
            }
            None => put_u8(out, 0),
        }
    }
}

fn decode_fork_memory(reader: &mut WireReader) -> Option<ForkMemorySnapshot> {
    let alloc_count = reader.u32()? as usize;
    if alloc_count > 1_000_000 {
        return None;
    }
    let mut allocs = Vec::with_capacity(alloc_count);
    for _ in 0..alloc_count {
        allocs.push(ForkMemoryAlloc {
            start: reader.u64()?,
            len: reader.u64()?,
            sealed: reader.bool()?,
        });
    }
    let run_count = reader.u32()? as usize;
    if run_count > 4_000_000 {
        return None;
    }
    let mut runs = Vec::with_capacity(run_count);
    for _ in 0..run_count {
        let start = reader.u64()?;
        let end = reader.u64()?;
        let perms = reader.u8()?;
        let data = if reader.bool()? {
            let len = reader.u32()? as usize;
            Some(reader.take(len)?.to_vec())
        } else {
            None
        };
        runs.push(ForkMemoryRun {
            start,
            end,
            perms,
            data,
        });
    }
    Some(ForkMemorySnapshot { allocs, runs })
}

/// Encodes a launch descriptor for the worker handshake frame.
pub fn encode_launch(launch: &WorkerLaunchWire) -> Vec<u8> {
    let mut out = Vec::new();
    put_u32(&mut out, 2); // protocol version 2: broker/shared-fd/fork additions
    encode_record(&mut out, &launch.child);
    put_u32(&mut out, launch.file_actions.len() as u32);
    for action in &launch.file_actions {
        encode_file_action(&mut out, action);
    }
    put_u32(&mut out, launch.fds.len() as u32);
    for fd in &launch.fds {
        put_i32(&mut out, fd.fd);
        put_u32(&mut out, fd.fd_flags);
        put_i32(&mut out, fd.flags);
        put_i64(&mut out, fd.offset);
        put_string(&mut out, &fd.guest_path);
        put_u8(&mut out, u8::from(fd.writable));
    }
    put_u32(&mut out, launch.shared_fds.len() as u32);
    for fd in &launch.shared_fds {
        put_i32(&mut out, fd.fd);
        put_u32(&mut out, fd.fd_flags);
        put_i32(&mut out, fd.flags);
        put_i64(&mut out, fd.offset);
        put_u64(&mut out, fd.token);
    }
    match &launch.broker {
        Some(endpoint) => {
            put_u8(&mut out, 1);
            put_string(&mut out, &endpoint.addr);
            put_string(&mut out, &endpoint.token);
        }
        None => put_u8(&mut out, 0),
    }
    for slot in launch.stdio_redirects {
        put_opt_i32(&mut out, slot);
    }
    put_opt_string(&mut out, &launch.data_root);
    put_u8(&mut out, u8::from(launch.suspended));
    match &launch.fork {
        Some(fork) => {
            put_u8(&mut out, 1);
            encode_guest_state(&mut out, &fork.state);
            put_u64(&mut out, fork.cthread_self);
            encode_fork_memory(&mut out, &fork.memory);
        }
        None => put_u8(&mut out, 0),
    }
    // Additive trailing extension: older readers stop before this block.
    put_u32(&mut out, 0x4d41_4348); // "MACH"
    put_u32(&mut out, 3);
    put_u64(&mut out, launch.bootstrap_gid);
    for gid in launch.registered_port_gids {
        put_u64(&mut out, gid);
    }
    match &launch.fork_port_state {
        Some(state) => {
            put_u8(&mut out, 1);
            put_u32(&mut out, state.len() as u32);
            out.extend_from_slice(state);
        }
        None => put_u8(&mut out, 0),
    }
    out
}

/// Decodes a worker launch descriptor (returns `None` on malformed input).
pub fn decode_launch(data: &[u8]) -> Option<WorkerLaunchWire> {
    let mut reader = WireReader::new(data);
    let version = reader.u32()?;
    if version != 1 && version != 2 {
        return None;
    }
    let child = decode_record(&mut reader)?;
    let action_count = reader.u32()? as usize;
    if action_count > 100_000 {
        return None;
    }
    let mut file_actions = Vec::with_capacity(action_count);
    for _ in 0..action_count {
        file_actions.push(decode_file_action(&mut reader)?);
    }
    let fd_count = reader.u32()? as usize;
    if fd_count > 100_000 {
        return None;
    }
    let mut fds = Vec::with_capacity(fd_count);
    for _ in 0..fd_count {
        fds.push(FdSnapshot {
            fd: reader.i32()?,
            fd_flags: reader.u32()?,
            flags: reader.i32()?,
            offset: reader.i64()?,
            guest_path: reader.string()?,
            writable: reader.bool()?,
        });
    }
    let mut shared_fds = Vec::new();
    let mut broker = None;
    if version >= 2 {
        let shared_count = reader.u32()? as usize;
        if shared_count > 100_000 {
            return None;
        }
        for _ in 0..shared_count {
            shared_fds.push(macsandbox_vfs::BrokerFdSnapshot {
                fd: reader.i32()?,
                fd_flags: reader.u32()?,
                flags: reader.i32()?,
                offset: reader.i64()?,
                token: reader.u64()?,
            });
        }
        if reader.bool()? {
            let addr = reader.string()?;
            let token = reader.string()?;
            broker = Some(BrokerEndpoint { addr, token });
        }
    }
    let mut stdio_redirects = [None; 3];
    for slot in &mut stdio_redirects {
        *slot = reader.opt_i32()?;
    }
    let data_root = reader.opt_string()?;
    let suspended = reader.bool()?;
    let mut fork = None;
    if version >= 2 && reader.bool()? {
        let state = decode_guest_state(&mut reader)?;
        let cthread_self = reader.u64()?;
        let memory = decode_fork_memory(&mut reader)?;
        fork = Some(ForkLaunchWire {
            state,
            cthread_self,
            memory,
        });
    }
    let mut bootstrap_gid = 0u64;
    let mut registered_port_gids = [0u64; 3];
    let mut fork_port_state = None;
    if reader.remaining() >= 16 {
        let magic = reader.u32()?;
        let version = reader.u32()?;
        if magic == 0x4d41_4348 && version >= 1 {
            bootstrap_gid = reader.u64()?;
            if version >= 2 && reader.remaining() >= 24 {
                for gid in &mut registered_port_gids {
                    *gid = reader.u64()?;
                }
            }
            if version >= 3 && reader.bool()? {
                let len = reader.u32()? as usize;
                if len > 64 * 1024 * 1024 {
                    return None;
                }
                fork_port_state = Some(reader.take(len)?.to_vec());
            }
        }
    }
    Some(WorkerLaunchWire {
        child,
        file_actions,
        fds,
        shared_fds,
        broker,
        fork,
        fork_port_state,
        stdio_redirects,
        data_root,
        suspended,
        bootstrap_gid,
        registered_port_gids,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use macsandbox_kernel::SyscallOutcome;
    use macsandbox_kernel::abi::{EVFILT_PROC, EV_ADD, NOTE_EXEC, SYS_KEVENT, SYS_KQUEUE};

    fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> GuestState {
        let mut state = GuestState::default();
        state.x[16] = u64::from(number);
        for (i, arg) in args.iter().enumerate() {
            state.x[i] = *arg;
        }
        assert!(matches!(
            kernel.handle_syscall(&mut state),
            SyscallOutcome::Continue
        ));
        state
    }

    fn proc_kevent(ident: u64, fflags: u32) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[0..8].copy_from_slice(&ident.to_le_bytes());
        bytes[8..10].copy_from_slice(&EVFILT_PROC.to_le_bytes());
        bytes[10..12].copy_from_slice(&EV_ADD.to_le_bytes());
        bytes[12..16].copy_from_slice(&fflags.to_le_bytes());
        bytes
    }

    #[test]
    fn worker_exec_line_roundtrips_special_paths_and_posts_note_exec() {
        let mut kernel = Kernel::new();
        kernel.set_process(1000, 1, "/bin/parent");
        assert!(kernel.install_process(ProcessRecord::new(1001, 1000, "/bin/old")));

        let kq_state = call_bsd(&mut kernel, SYS_KQUEUE, &[]);
        assert!(!kq_state.carry());
        let kq = kq_state.x[0];
        let change = kernel.memory.map_anon(0x1000, 0).expect("scratch");
        let event = kernel.memory.map_anon(0x1000, 0).expect("scratch");
        assert!(
            kernel
                .memory
                .write_bytes(change, &proc_kevent(1001, NOTE_EXEC))
        );
        let state = call_bsd(&mut kernel, SYS_KEVENT, &[kq, change, 1, 0, 0, 0]);
        assert!(!state.carry());
        assert_eq!(state.x[0], 0);

        let path = "/tmp/naïve\tfile\nname with space";
        let hex = encode_path_hex(path);
        let line = format!("EXEC 1001 {hex}");
        assert!(!hex.chars().any(char::is_whitespace));
        assert_eq!(decode_hex(&hex), Some(path.to_string()));
        assert_eq!(parse_exec_line(&line), Some((1001, path.to_string())));
        assert_eq!(parse_exec_line("EXEC 1001"), None);
        assert_eq!(decode_hex("zz"), None);
        assert_eq!(decode_hex("0"), None);
        assert_eq!(decode_hex("ff"), None);

        // An EXEC line for a different worker's child must not update/mark it.
        assert!(handle_worker_exec_line(&mut kernel, 1002, &line));
        assert_eq!(kernel.process_record(1001).unwrap().exec_path, "/bin/old");

        assert!(handle_worker_exec_line(&mut kernel, 1001, &line));
        assert_eq!(kernel.process_record(1001).unwrap().exec_path, path);
        assert_eq!(
            kernel.process_record(1001).unwrap().process_name,
            "naïve\tfile\nname with space"
        );
        let state = call_bsd(&mut kernel, SYS_KEVENT, &[kq, 0, 0, event, 1, 0]);
        assert!(!state.carry());
        assert_eq!(state.x[0], 1);
        let bytes = kernel.memory.read_bytes(event, 32).expect("event bytes");
        let ident = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let filter = i16::from_le_bytes(bytes[8..10].try_into().unwrap());
        let fflags = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        assert_eq!(ident, 1001);
        assert_eq!(filter, EVFILT_PROC);
        assert_ne!(fflags & NOTE_EXEC, 0);

        // Malformed EXEC records are consumed as EXEC lines, not exit events.
        assert!(handle_worker_exec_line(&mut kernel, 1001, "EXEC 1001 nothex"));
        assert!(!handle_worker_exec_line(&mut kernel, 1001, "EXIT 1001 E 0 0"));
    }
}
