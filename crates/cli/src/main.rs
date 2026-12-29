//! `macsandbox-run`: runs one arm64 Mach-O image on the user-mode sandbox.
//!
//! Usage:
//!   macsandbox-run [--trace] [--network on|off] [--config <config.toml>] <image.macho>
//!   macsandbox-run --userland <os-root> --cache-dir <dyld-dir>
//!                  [--arch arm64e] [--trace] [--network on|off]
//!                  [--config <config.toml>] [--data-dir <dir>]
//!                  <path-to-main> [args...]
//!
//! `--config` loads the `[sandbox]` rules (and `data_root`) from a launcher
//! config.toml; `--network on|off` overrides the network rule. Without them
//! the standard policy applies (network allowed, shared folders empty).
//!
//! In the first form a single self-contained Mach-O image is mapped and run
//! from its entry point (the M1 hello path). In the second form the dyld
//! shared cache is pre-mapped at its unslid address, the VFS is rooted at
//! `<os-root>`, the main executable is mapped at its preferred address, and
//! execution starts at the cached dyld entry point inside the shared cache so
//! the real macOS dyld loads and runs the main executable.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use macsandbox_kernel::{ChildEvent, EINVAL, EIO, ENOENT, ExitStatus, ProcessState};
use macsandbox_loader::MachO;
use macsandbox_loader::dyld_cache::load_cache_layout;
use macsandbox_policy::Policy;
use macsandbox_runtime::display_sidecar::CaptureFormat;
use macsandbox_runtime::{
    FrameOutput, LaunchSpec, MachBridgeClient, MachBroker, MachBrokerEndpoint, ProcessHostConfig,
    RunError, RunOutcome, RuntimeProcessHost, Sandbox, WORKER_ADDR_ENV, WORKER_TOKEN_ENV,
    apply_macho_code_signature, apply_plugin_trust, load_guest_macho, map_cache_layout,
    prepare_direct_in_cache_bootstrap, prepare_exec_sandbox, protect_cache_layout,
    read_guest_image, resolve_exec_launch, worker_connect,
};
use macsandbox_vfs::{ROOT_DEV, Vfs, inode_of};

const USAGE: &str = "usage:\n  macsandbox-run [--trace] [--network on|off] [--config <config.toml>] <image.macho>\n  macsandbox-run --userland <os-root> --cache-dir <dyld-dir> [--arch arm64e] [--trace] [--network on|off] [--config <config.toml>] [--data-dir <dir>] [--init | --pid <n>] [--ppid <n>] [--uid <n>] [--gid <n>] [--standalone-bootstrap] [--cfprefsd] [--display-capture <dir>] [--display-capture-format ppm|png] [--display-capture-keep <n>] <path-to-main> [args...]";

/// Environment marker used while retrying in a fresh host address-space layout.
const RELAYOUT_ENV: &str = "MACSANDBOX_RELAYOUT_ATTEMPTS";
const MAX_RELAYOUT_ATTEMPTS: u32 = 32;

static RELAYOUT_REQUESTED: AtomicBool = AtomicBool::new(false);

fn request_relayout() {
    RELAYOUT_REQUESTED.store(true, Ordering::SeqCst);
}

fn relayout_attempt() -> u32 {
    std::env::var(RELAYOUT_ENV)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// Restarts the CLI in a fresh process so Windows ASLR picks new host thread
/// stack/heap locations. Guest memory is identity-mapped, and the host's own
/// random low-address allocations occasionally land on a guest-required
/// address (main image, shared cache, libmalloc's pointer range, ...). A new
/// host layout resolves the collision without weakening guest isolation.
fn relaunch_for_layout(args: &[OsString]) -> ExitCode {
    let attempt = relayout_attempt();
    if attempt >= MAX_RELAYOUT_ATTEMPTS {
        eprintln!(
            "macsandbox-run: host address space collides with a required guest mapping \
             (gave up after {attempt} relayout attempts)"
        );
        return ExitCode::FAILURE;
    }
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            eprintln!("macsandbox-run: cannot locate executable for relayout: {e}");
            return ExitCode::FAILURE;
        }
    };
    if std::env::var_os("MACSANDBOX_DEBUG_RELAYOUT").is_some() {
        eprintln!("[relayout] host address-space collision; retrying in a fresh process");
    }
    match std::process::Command::new(exe)
        .args(&args[1..])
        .env(RELAYOUT_ENV, (attempt + 1).to_string())
        .status()
    {
        Ok(status) => match status.code() {
            Some(code) => ExitCode::from((code & 0xFF) as u8),
            None => ExitCode::FAILURE,
        },
        Err(e) => {
            eprintln!("macsandbox-run: failed to restart after host address-space collision: {e}");
            ExitCode::FAILURE
        }
    }
}

/// CLI-provided process identity overrides (`--pid/--ppid/--uid/--gid`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct IdentityOptions {
    pid: Option<i32>,
    ppid: Option<i32>,
    uid: Option<u32>,
    gid: Option<u32>,
    /// `--init` convenience: default to pid 1 / ppid 0 / uid 0 / gid 0.
    init: bool,
}

/// Effective synthetic process identity selected for the guest launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResolvedIdentity {
    pid: i32,
    ppid: i32,
    uid: Option<u32>,
    gid: Option<u32>,
    /// True when the launch should install the full PID 1 root init process
    /// via `Kernel::configure_init_process`.
    init_process: bool,
}

impl IdentityOptions {
    /// Resolves defaults: without `--init` this stays pid 1000 / ppid 1 with
    /// the kernel's default uid 501 / gid 20 credentials; with `--init` the
    /// defaults are pid 1 / ppid 0 / uid 0 / gid 0. Explicit flags override
    /// either set of defaults.
    fn resolve(&self) -> Result<ResolvedIdentity, String> {
        let (default_pid, default_ppid) = if self.init { (1, 0) } else { (1000, 1) };
        let pid = self.pid.unwrap_or(default_pid);
        let ppid = self.ppid.unwrap_or(default_ppid);
        let uid = if self.init {
            Some(self.uid.unwrap_or(0))
        } else {
            self.uid
        };
        let gid = if self.init {
            Some(self.gid.unwrap_or(0))
        } else {
            self.gid
        };
        if pid <= 0 {
            return Err(format!("--pid must be positive (got {pid})"));
        }
        if ppid < 0 {
            return Err(format!("--ppid must be zero or positive (got {ppid})"));
        }
        let init_process = pid == 1 && ppid == 0 && uid == Some(0) && gid == Some(0);
        Ok(ResolvedIdentity {
            pid,
            ppid,
            uid,
            gid,
            init_process,
        })
    }
}

struct Options {
    trace: bool,
    standalone_bootstrap: bool,
    /// Opt-in: let CFPreferences clients use the synthetic cfprefsd by not
    /// forcing `CFPREFERENCES_AVOID_DAEMON=1` into their default environment.
    cfprefsd: bool,
    userland: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    arch: String,
    config: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    network: Option<bool>,
    identity: ResolvedIdentity,
    /// Opt-in headless display frame capture directory for the broker-hosted
    /// display sidecar (never written unless set).
    display_capture: Option<PathBuf>,
    display_capture_format: CaptureFormat,
    display_capture_keep: Option<usize>,
    positional: Vec<String>,
}

fn parse_args() -> Result<Options, String> {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from<I>(args: I) -> Result<Options, String>
where
    I: IntoIterator<Item = String>,
{
    let mut trace = false;
    let mut standalone_bootstrap = false;
    let mut cfprefsd = false;
    let mut userland = None;
    let mut cache_dir = None;
    let mut arch = "arm64e".to_string();
    let mut config = None;
    let mut data_dir = None;
    let mut network = None;
    let mut identity = IdentityOptions::default();
    let mut display_capture = None;
    let mut display_capture_format = CaptureFormat::Ppm;
    let mut display_capture_keep = None;
    let mut positional = Vec::new();
    let mut guest_args = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if guest_args {
            positional.push(arg);
            continue;
        }
        match arg.as_str() {
            "--trace" => trace = true,
            "--standalone-bootstrap" => standalone_bootstrap = true,
            "--cfprefsd" => cfprefsd = true,
            "--userland" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--userland requires a directory".to_string())?;
                userland = Some(PathBuf::from(value));
            }
            "--cache-dir" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--cache-dir requires a directory".to_string())?;
                cache_dir = Some(PathBuf::from(value));
            }
            "--arch" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--arch requires an architecture name".to_string())?;
                arch = value;
            }
            "--config" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--config requires a config.toml path".to_string())?;
                config = Some(PathBuf::from(value));
            }
            "--data-dir" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--data-dir requires a directory".to_string())?;
                data_dir = Some(PathBuf::from(value));
            }
            "--network" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--network requires on or off".to_string())?;
                network = Some(match value.as_str() {
                    "on" | "true" | "1" => true,
                    "off" | "false" | "0" => false,
                    other => {
                        return Err(format!("--network must be on or off (got {other:?})"));
                    }
                });
            }
            "--display-capture" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--display-capture requires a directory".to_string())?;
                display_capture = Some(PathBuf::from(value));
            }
            "--display-capture-format" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--display-capture-format requires ppm or png".to_string())?;
                display_capture_format = match value.as_str() {
                    "ppm" => CaptureFormat::Ppm,
                    "png" => CaptureFormat::Png,
                    other => {
                        return Err(format!(
                            "--display-capture-format must be ppm or png (got {other:?})"
                        ));
                    }
                };
            }
            "--display-capture-keep" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--display-capture-keep requires a count".to_string())?;
                display_capture_keep = Some(value.parse::<usize>().map_err(|_| {
                    format!(
                        "--display-capture-keep requires a non-negative integer (got {value:?})"
                    )
                })?);
            }
            "--init" => identity.init = true,
            "--pid" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--pid requires a positive integer".to_string())?;
                identity.pid = Some(
                    value
                        .parse::<i32>()
                        .map_err(|_| format!("--pid requires an integer (got {value:?})"))?,
                );
            }
            "--ppid" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--ppid requires a non-negative integer".to_string())?;
                identity.ppid = Some(
                    value
                        .parse::<i32>()
                        .map_err(|_| format!("--ppid requires an integer (got {value:?})"))?,
                );
            }
            "--uid" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--uid requires a non-negative integer".to_string())?;
                identity.uid = Some(
                    value
                        .parse::<u32>()
                        .map_err(|_| format!("--uid requires an integer (got {value:?})"))?,
                );
            }
            "--gid" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--gid requires a non-negative integer".to_string())?;
                identity.gid = Some(
                    value
                        .parse::<u32>()
                        .map_err(|_| format!("--gid requires an integer (got {value:?})"))?,
                );
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            _ if arg.starts_with("--") => {
                return Err(format!("unknown option: {arg}"));
            }
            _ => {
                positional.push(arg);
                guest_args = true;
            }
        }
    }
    Ok(Options {
        trace,
        standalone_bootstrap,
        cfprefsd,
        userland,
        cache_dir,
        arch,
        config,
        data_dir,
        network,
        identity: identity.resolve()?,
        display_capture,
        display_capture_format,
        display_capture_keep,
        positional,
    })
}

/// Builds the sandbox policy from `--config` (the launcher's `[sandbox]`
/// section) and the `--network` override, and returns the configured
/// `data_root` (if any) for `--data-dir` fallback. Shared folders in a loaded
/// config are re-validated and dropped if invalid or overlapping `data_root`.
fn resolve_policy(options: &Options) -> Result<(Policy, Option<PathBuf>), String> {
    let mut policy = Policy::standard();
    let mut config_data_root = None;
    if let Some(path) = &options.config {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read config {}: {e}", path.display()))?;
        let (loaded, data_root) = Policy::from_app_config_toml(&text)
            .map_err(|e| format!("invalid config {}: {e}", path.display()))?;
        policy = loaded;
        if let Some(root) = data_root {
            let dropped = policy.retain_valid(std::slice::from_ref(&root));
            if options.trace {
                for message in dropped {
                    eprintln!("[policy] {message}");
                }
            }
            config_data_root = Some(root);
        }
    }
    if let Some(network) = options.network {
        policy.network = network;
    }
    Ok((policy, config_data_root))
}

/// Builds a small, deterministic guest environment for the initial process.
///
/// The host environment is intentionally not forwarded (it can contain
/// credentials and Windows-specific paths). Tools still need the conventional
/// Unix variables expected by shells, Foundation/CoreFoundation, and scripts;
/// `CFPREFERENCES_AVOID_DAEMON` keeps preference clients on direct file I/O
/// when no cfprefsd is present. Pass `--cfprefsd` to omit those variables and
/// route CFPreferences through the synthetic broker-hosted cfprefsd service.
fn default_guest_env(identity: &ResolvedIdentity, cfprefsd: bool) -> Vec<String> {
    let uid = identity.uid;
    let gid = identity.gid;
    let user = if uid == Some(0) { "root" } else { "user" };
    let home = if uid == Some(0) { "/var/root" } else { "/var/empty" };
    let mut env = vec![
        "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/usr/libexec".to_string(),
        format!("HOME={home}"),
        format!("CFFIXED_USER_HOME={home}"),
        format!("USER={user}"),
        format!("LOGNAME={user}"),
        "SHELL=/bin/sh".to_string(),
        "TERM=dumb".to_string(),
        "TMPDIR=/tmp".to_string(),
        "LANG=C".to_string(),
        "LC_ALL=C".to_string(),
    ];
    if !cfprefsd {
        env.push("CFPREFERENCES_AVOID_DAEMON=1".to_string());
        env.push("__CFPREFERENCES_AVOID_DAEMON=1".to_string());
    }
    if let Some(gid) = gid {
        env.push(format!("GROUPS={gid}"));
    }
    env
}

/// Derives the guest path (`/bin/ls`) of a host executable path relative to
/// the userland root. Falls back to `/<file-name>` when the executable is not
/// under the provided tree.
fn guest_path_for(userland: &Path, host_path: &Path) -> String {
    let root = std::fs::canonicalize(userland).unwrap_or_else(|_| userland.to_path_buf());
    let host = std::fs::canonicalize(host_path).unwrap_or_else(|_| host_path.to_path_buf());
    if let Ok(relative) = host.strip_prefix(&root) {
        let mut guest = String::from("/");
        for (index, component) in relative.components().enumerate() {
            if index > 0 {
                guest.push('/');
            }
            guest.push_str(&component.as_os_str().to_string_lossy());
        }
        if guest.len() > 1 {
            return guest;
        }
    }
    let name = host_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "program".to_string());
    format!("/{name}")
}

fn run_userland(options: &Options, policy: &Policy, config_data_root: Option<PathBuf>) -> ExitCode {
    let (Some(userland), Some(cache_dir)) = (&options.userland, &options.cache_dir) else {
        eprintln!("macsandbox-run: --userland and --cache-dir must be given together");
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let Some(main_host) = options.positional.first() else {
        eprintln!("macsandbox-run: missing path to the main executable");
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let main_host_path = PathBuf::from(main_host);

    let layout = match load_cache_layout(cache_dir, &options.arch) {
        Ok(layout) => layout,
        Err(e) => {
            eprintln!("macsandbox-run: dyld cache layout: {e}");
            return ExitCode::FAILURE;
        }
    };

    // Resolve `#!` scripts up front so direct CLI runs of /usr/bin/shasum and
    // similar scripts launch their interpreter with `[interp, script, args...]`.
    let initial_guest_path = guest_path_for(userland, &main_host_path);
    let mut initial_argv = vec![initial_guest_path.clone()];
    initial_argv.extend(options.positional.iter().skip(1).cloned());
    let (guest_path, resolved_argv) =
        resolve_exec_launch(userland, &initial_guest_path, &initial_argv);
    let script_launch = guest_path != initial_guest_path;

    let data = if script_launch {
        match read_guest_image(userland, &guest_path) {
            Ok(data) => data,
            Err(errno) => {
                eprintln!(
                    "macsandbox-run: cannot load shebang interpreter {}: errno {errno}",
                    guest_path
                );
                return ExitCode::FAILURE;
            }
        }
    } else {
        match std::fs::read(&main_host_path) {
            Ok(data) => data,
            Err(e) => {
                eprintln!("macsandbox-run: cannot read {main_host}: {e}");
                return ExitCode::FAILURE;
            }
        }
    };
    let macho = match MachO::parse(data) {
        Ok(macho) => macho,
        Err(e) => {
            eprintln!("macsandbox-run: {main_host}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut sandbox = match Sandbox::from_macho(&macho) {
        Ok(sandbox) => sandbox,
        Err(RunError::HostAddressCollision) => {
            request_relayout();
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("macsandbox-run: {e}");
            return ExitCode::FAILURE;
        }
    };
    sandbox.trace = options.trace;
    sandbox.kernel.trace = options.trace;
    sandbox.kernel.set_policy(policy.clone());
    let data_dir = options
        .data_dir
        .clone()
        .or_else(|| config_data_root.clone());
    if let Some(data_dir) = &data_dir {
        sandbox
            .kernel
            .attach_vfs(Vfs::new_with_data(userland.clone(), data_dir.clone()));
    } else {
        sandbox.kernel.attach_vfs(Vfs::new(userland.clone()));
    }
    let plugin_trust = apply_plugin_trust(&mut sandbox.kernel, data_dir.as_deref());
    if options.trace && !plugin_trust.is_empty() {
        eprintln!(
            "[plugin-trust] {} Mach-O files, {} CDHashes (CSR_ALLOW_UNRESTRICTED_FS synthetic)",
            plugin_trust.files, plugin_trust.trusted_cdhashes
        );
    }

    if options.identity.init_process {
        sandbox.kernel.configure_init_process(guest_path.clone());
    } else {
        sandbox
            .kernel
            .set_process(options.identity.pid, options.identity.ppid, guest_path.clone());
        sandbox
            .kernel
            .set_process_credentials(options.identity.uid, options.identity.gid);
    }
    if options.standalone_bootstrap {
        let port = sandbox.kernel.install_standalone_bootstrap_ports();
        if options.trace {
            eprintln!("[bootstrap] installed standalone bootstrap port {port:#x}");
        }
    }
    // Install the main binary's embedded code signature before dyld runs so
    // csops/SecTask queries observe its real cdhash, identifier, team id,
    // flags and XML entitlements (unsigned images keep synthetic defaults).
    apply_macho_code_signature(&mut sandbox.kernel, &macho);
    // Attach the host Windows console as the guest controlling tty only when
    // stdin and stdout are both real consoles. Redirected/piped runs keep the
    // previous synthetic console behavior (`isatty` false).
    if sandbox.kernel.attach_console_if_available() && options.trace {
        eprintln!("[tty] attached host console as /dev/console");
    }

    let mapped = match map_cache_layout(&mut sandbox.kernel.memory, &layout) {
        Ok(mapped) => mapped,
        Err(e) => {
            if sandbox.kernel.memory.host_collision() || e.is_host_collision() {
                request_relayout();
            } else {
                eprintln!("macsandbox-run: {e}");
            }
            return ExitCode::FAILURE;
        }
    };
    sandbox.kernel.shared_region_base = Some(mapped.base);
    sandbox.kernel.shared_region_size = Some(mapped.size);
    if options.trace {
        eprintln!(
            "[dyldboot] mapped shared cache at {:#x}+{:#x} ({} mappings, shared={}, copied={:#x}); dyld mh={:#x} entry={:#x}; main {} at {:#x}",
            mapped.base,
            mapped.size,
            mapped.mapping_count,
            mapped.shared,
            mapped.bytes_copied,
            mapped.dyld_mach_header,
            mapped.dyld_entry,
            guest_path,
            macho.preferred_load_address()
        );
    }
    if mapped.dyld_entry == 0 {
        eprintln!("macsandbox-run: shared cache header has no dyldInCacheEntry");
        return ExitCode::FAILURE;
    }

    let all_image_info = match prepare_direct_in_cache_bootstrap(
        &mut sandbox.kernel.memory,
        mapped.dyld_mach_header,
    ) {
        Ok(addr) => addr,
        Err(e) => {
            if sandbox.kernel.memory.host_collision() {
                request_relayout();
            } else {
                eprintln!("macsandbox-run: {e}");
            }
            return ExitCode::FAILURE;
        }
    };
    if options.trace {
        eprintln!("[dyldboot] dyld_all_image_infos at {all_image_info:#x}");
    }
    if let Err(e) = protect_cache_layout(&mut sandbox.kernel.memory, &layout) {
        if sandbox.kernel.memory.host_collision() {
            request_relayout();
        } else {
            eprintln!("macsandbox-run: {e}");
        }
        return ExitCode::FAILURE;
    }

    // Start (or join) the supervisor Mach broker only after all fixed guest
    // mappings are in place, so its host threads cannot collide with them.
    // Top-level invocations sharing a Data root (launchd + separate launchctl)
    // join the same broker through a discovery file.
    let display_capture = options.display_capture.as_ref().map(|dir| {
        let mut output = FrameOutput::new(dir, options.display_capture_format);
        if let Some(keep) = options.display_capture_keep {
            output = output.with_kept_frames(keep);
        }
        output
    });
    let (keep_mach_broker, mach_endpoint, mach_endpoint_guard) =
        start_or_join_mach_broker(data_dir.as_deref(), display_capture);
    let _keep_mach_broker = keep_mach_broker;
    let _keep_mach_endpoint_guard = mach_endpoint_guard;
    if let Some(endpoint) = &mach_endpoint {
        // Node ids must be unique across every live host worker sharing this
        // Data root. Guest pids allocated by different supervisors collide
        // (launchd's first child and an independent top-level `launchctl`
        // both default to guest pid 1000), so use the host process id.
        let node_id = std::process::id();
        if let Ok(client) = MachBridgeClient::connect(endpoint, node_id, sandbox.kernel.pid) {
            sandbox.kernel.set_mach_bridge(Box::new(client));
            // Expose the broker-backed synthetic bootstrap namespace through
            // TASK_BOOTSTRAP_PORT (task_get_special_port flavor 4), which
            // libsystem_asl/libxpc use for bootstrap_look_up2.
            sandbox.kernel.ensure_task_bootstrap_port();
        } else {
            eprintln!("macsandbox-run: warning: could not connect root Mach bridge");
        }
    } else {
        eprintln!("macsandbox-run: warning: could not start Mach broker; continuing local-only");
    }
    if let Ok(worker_exe) = std::env::current_exe() {
        let host_config = ProcessHostConfig {
            worker_exe,
            worker_args: std::env::args_os().skip(1).collect(),
            trace: options.trace,
        };
        let mut host = RuntimeProcessHost::new_shared(host_config, data_dir.clone());
        if let Some(endpoint) = &mach_endpoint {
            host = host.with_mach_broker(endpoint.clone());
            if let Some(local) = &_keep_mach_broker {
                host = host.with_local_broker(Arc::clone(local));
            }
        }
        if let Some(client) = host.broker_client()
            && let Some(vfs) = sandbox.kernel.vfs.as_mut()
        {
            vfs.attach_broker(client);
        }
        sandbox.kernel.set_process_host(Box::new(host));
    }

    let argv = resolved_argv;
    let header_addr = macho.preferred_load_address();
    let mut spec = LaunchSpec::new(
        guest_path.clone(),
        argv,
        default_guest_env(&options.identity, options.cfprefsd),
        header_addr,
    )
        .with_ptrauth_disabled(!macho.is_arm64e())
        .with_macho_hashes(&macho);
    spec.executable_file = Some((ROOT_DEV as u64, inode_of(&guest_path)));

    let mut entry = mapped.dyld_entry;
    let result: Result<i32, RunError> = loop {
        match sandbox.start_dyld_in_cache_outcome(
            entry,
            &spec,
            mapped.dyld_mach_header,
            mapped.base,
        ) {
            Ok(RunOutcome::Exited(code)) => break Ok(code),
            Ok(RunOutcome::Exec(request)) => {
                if options.trace {
                    eprintln!("[exec] replacing image with {}", request.path);
                }
                match prepare_exec_sandbox(&mut sandbox, &request, &layout, &mapped, userland) {
                    Ok(new_spec) => {
                        match load_guest_macho(userland, &request.path) {
                            Ok(macho) => {
                                apply_macho_code_signature(&mut sandbox.kernel, &macho)
                            }
                            Err(_) => sandbox.kernel.clear_code_signature(),
                        }
                        spec = new_spec;
                        entry = mapped.dyld_entry;
                    }
                    Err(e) => break Err(e),
                }
            }
            Err(e) => break Err(e),
        }
    };
    let host_collision = result
        .as_ref()
        .err()
        .is_some_and(|e| matches!(e, RunError::HostAddressCollision))
        || sandbox.kernel.memory.host_collision();
    if host_collision {
        request_relayout();
        return ExitCode::FAILURE;
    }
    if (options.trace || result.is_err()) && sandbox.kernel.unimplemented_total() > 0 {
        sandbox.kernel.print_unimplemented_report();
    }
    match result {
        Ok(code) => {
            if options.trace {
                eprintln!("[run] guest exited with status {code}");
            }
            if code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from((code & 0xFF) as u8)
            }
        }
        Err(e) => {
            eprintln!("macsandbox-run: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_image(options: &Options, policy: &Policy) -> ExitCode {
    let Some(path) = options.positional.first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };

    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(e) => {
            eprintln!("macsandbox-run: cannot read {path}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let macho = match MachO::parse(data) {
        Ok(macho) => macho,
        Err(e) => {
            eprintln!("macsandbox-run: {path}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let entry = macho.entry;
    let mut sandbox = match Sandbox::from_macho(&macho) {
        Ok(sandbox) => sandbox,
        Err(RunError::HostAddressCollision) => {
            request_relayout();
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("macsandbox-run: {e}");
            return ExitCode::FAILURE;
        }
    };
    sandbox.trace = options.trace;
    sandbox.kernel.trace = options.trace;
    sandbox.kernel.set_policy(policy.clone());

    let result = sandbox.run(entry);
    if result
        .as_ref()
        .err()
        .is_some_and(|e| matches!(e, RunError::HostAddressCollision))
        || sandbox.kernel.memory.host_collision()
    {
        request_relayout();
        return ExitCode::FAILURE;
    }
    match result {
        Ok(code) => {
            if options.trace {
                eprintln!("[run] guest exited with status {code}");
            }
            if code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from((code & 0xFF) as u8)
            }
        }
        Err(e) => {
            eprintln!("macsandbox-run: {e}");
            ExitCode::FAILURE
        }
    }
}

fn event_for_exit(exit: ExitStatus) -> ChildEvent {
    match exit {
        ExitStatus::Exited(code) => ChildEvent::Exited(code),
        ExitStatus::Signaled { signal, core } => ChildEvent::Signaled { signal, core },
    }
}

/// Hidden worker mode: executes one spawned child process described by the
/// supervisor's launch frame over its loopback control connection.
fn run_worker(
    options: &Options,
    policy: &Policy,
    config_data_root: Option<PathBuf>,
    addr: &str,
    token: &str,
) -> ExitCode {
    let session = match worker_connect(addr, token) {
        Ok(session) => session,
        Err(_) => return ExitCode::FAILURE,
    };
    let launch = session.launch.clone();
    let pid = launch.child.pid;
    let Some(userland) = options.userland.clone() else {
        session.send_error(EINVAL);
        return ExitCode::FAILURE;
    };
    let Some(cache_dir) = options.cache_dir.clone() else {
        session.send_error(EINVAL);
        return ExitCode::FAILURE;
    };
    let layout = match load_cache_layout(&cache_dir, &options.arch) {
        Ok(layout) => layout,
        Err(e) => {
            eprintln!("[worker {pid}] dyld cache layout: {e}");
            session.send_error(ENOENT);
            return ExitCode::FAILURE;
        }
    };
    let path = launch.child.exec_path.clone();
    let (image_path, image_argv) = resolve_exec_launch(&userland, &path, &launch.child.argv);
    let macho = if launch.fork.is_some() {
        None
    } else {
        match load_guest_macho(&userland, &image_path) {
            Ok(macho) => Some(macho),
            Err(errno) => {
                eprintln!("[worker {pid}] cannot load guest image {path}: errno {errno}");
                session.send_error(errno);
                return ExitCode::FAILURE;
            }
        }
    };
    let mut sandbox = if let Some(macho) = &macho {
        match Sandbox::from_macho(macho) {
            Ok(sandbox) => sandbox,
            Err(RunError::HostAddressCollision) => {
                session.send_retry();
                return ExitCode::FAILURE;
            }
            Err(e) => {
                eprintln!("[worker {pid}] map guest image {path}: {e}");
                session.send_error(EIO);
                return ExitCode::FAILURE;
            }
        }
    } else {
        match Sandbox::new_blank() {
            Ok(sandbox) => sandbox,
            Err(RunError::HostAddressCollision) => {
                session.send_retry();
                return ExitCode::FAILURE;
            }
            Err(e) => {
                eprintln!("[worker {pid}] create fork sandbox: {e}");
                session.send_error(EIO);
                return ExitCode::FAILURE;
            }
        }
    };
    sandbox.trace = options.trace;
    sandbox.kernel.trace = options.trace;
    sandbox.kernel.set_policy(policy.clone());
    sandbox.kernel.configure_from_record(launch.child.clone());
    if let Some(macho) = &macho {
        apply_macho_code_signature(&mut sandbox.kernel, macho);
    }
    if let Some(fork) = &launch.fork {
        sandbox.kernel.thread.cthread_self = fork.cthread_self;
        if let Some(main) = sandbox.kernel.threads.record_mut(1) {
            main.cthread_self = fork.cthread_self;
        }
    }
    let broker_endpoint = MachBrokerEndpoint::from_env();

    let data_root = launch
        .data_root
        .as_ref()
        .map(PathBuf::from)
        .or_else(|| options.data_dir.clone())
        .or(config_data_root);
    if let Some(data_dir) = &data_root {
        sandbox
            .kernel
            .attach_vfs(Vfs::new_with_data(userland.clone(), data_dir.clone()));
    } else {
        sandbox.kernel.attach_vfs(Vfs::new(userland.clone()));
    }
    let plugin_trust = apply_plugin_trust(&mut sandbox.kernel, data_root.as_deref());
    if options.trace && !plugin_trust.is_empty() {
        eprintln!(
            "[worker {pid}] [plugin-trust] {} Mach-O files, {} CDHashes (CSR_ALLOW_UNRESTRICTED_FS synthetic)",
            plugin_trust.files, plugin_trust.trusted_cdhashes
        );
    }
    if let Some(endpoint) = &launch.broker {
        match macsandbox_vfs::broker::BrokerClient::connect(endpoint) {
            Ok(client) => {
                if let Some(vfs) = sandbox.kernel.vfs.as_mut() {
                    vfs.attach_broker(client);
                }
            }
            Err(_) => {
                eprintln!("[worker {pid}] broker connect failed");
                session.send_error(EIO);
                return ExitCode::FAILURE;
            }
        }
    }
    if let Some(vfs) = sandbox.kernel.vfs.as_mut() {
        let _ = vfs.chdir(&launch.child.cwd);
        vfs.import_fd_table(&launch.fds);
        vfs.import_broker_fds(&launch.shared_fds);
    }
    for (slot, backing) in launch.stdio_redirects.iter().enumerate() {
        if let Some(backing) = backing {
            sandbox.kernel.restore_stdio_redirect(slot, *backing);
        }
    }
    if let Err(errno) = sandbox.kernel.apply_spawn_file_actions(&launch.file_actions) {
        eprintln!("[worker {pid}] spawn file action failed: errno {errno}");
        session.send_error(errno);
        return ExitCode::FAILURE;
    }
    if launch.fork.is_none() {
        sandbox
            .kernel
            .finish_spawn_fd_table(&launch.file_actions, launch.child.fds.cloexec_default);
    }

    let mapped = match map_cache_layout(&mut sandbox.kernel.memory, &layout) {
        Ok(mapped) => mapped,
        Err(e) => {
            if sandbox.kernel.memory.host_collision() || e.is_host_collision() {
                session.send_retry();
            } else {
                eprintln!("[worker {pid}] map shared cache: {e}");
                session.send_error(EIO);
            }
            return ExitCode::FAILURE;
        }
    };
    sandbox.kernel.shared_region_base = Some(mapped.base);
    sandbox.kernel.shared_region_size = Some(mapped.size);
    if mapped.dyld_entry == 0 {
        session.send_error(ENOENT);
        return ExitCode::FAILURE;
    }
    if let Err(e) =
        prepare_direct_in_cache_bootstrap(&mut sandbox.kernel.memory, mapped.dyld_mach_header)
    {
        if sandbox.kernel.memory.host_collision() {
            session.send_retry();
        } else {
            eprintln!("[worker {pid}] dyld bootstrap: {e}");
            session.send_error(EIO);
        }
        return ExitCode::FAILURE;
    }
    if let Some(fork) = &launch.fork {
        if let Err(e) = sandbox.kernel.memory.import_fork_snapshot(&fork.memory) {
            if sandbox.kernel.memory.host_collision() {
                session.send_retry();
            } else {
                eprintln!("[worker {pid}] restore fork memory: {e}");
                session.send_error(EIO);
            }
            return ExitCode::FAILURE;
        }
    } else if let Err(e) = protect_cache_layout(&mut sandbox.kernel.memory, &layout) {
        if sandbox.kernel.memory.host_collision() {
            session.send_retry();
        } else {
            eprintln!("[worker {pid}] protect cache: {e}");
            session.send_error(EIO);
        }
        return ExitCode::FAILURE;
    }
    if let Some(state) = &launch.fork_port_state
        && !sandbox.kernel.import_fork_port_state(state)
    {
        eprintln!("[worker {pid}] invalid fork port namespace snapshot");
        session.send_error(EIO);
        return ExitCode::FAILURE;
    }

    if let Some(endpoint) = &broker_endpoint {
        let node_id = std::process::id();
        match MachBridgeClient::connect(endpoint, node_id, pid) {
            Ok(client) => {
                sandbox.kernel.set_mach_bridge(Box::new(client));
                if launch.fork_port_state.is_none() {
                    if launch.bootstrap_gid != 0 {
                        sandbox
                            .kernel
                            .inherit_task_bootstrap_gid(launch.bootstrap_gid);
                    }
                    sandbox
                        .kernel
                        .inherit_registered_port_gids(launch.registered_port_gids);
                }
                // Never leave a spawned child without TASK_BOOTSTRAP_PORT:
                // reuse the inherited port, else bind launchd's published root
                // bootstrap port, else create a private one.  A missing port
                // later makes libxpc's pipe/right setup fail with a BRK.
                sandbox.kernel.ensure_task_bootstrap_port();
            }
            Err(_) => {
                eprintln!("[worker {pid}] warning: Mach broker connect failed");
            }
        }
    }

    if let Ok(worker_exe) = std::env::current_exe() {
        let host_config = ProcessHostConfig {
            worker_exe,
            worker_args: std::env::args_os().skip(1).collect(),
            trace: options.trace,
        };
        let mut host = RuntimeProcessHost::new_worker(host_config, session.stream(), pid);
        host.set_broker_endpoint(launch.broker.clone());
        let host = match &broker_endpoint {
            Some(endpoint) => host.with_mach_broker(endpoint.clone()),
            None => host,
        };
        sandbox.kernel.set_process_host(Box::new(host));
    }
    if session.send_ready().is_err() {
        return ExitCode::FAILURE;
    }

    if launch.suspended {
        loop {
            sandbox.kernel.poll_process_host();
            if let Some(exit) = sandbox.kernel.current_exit_status() {
                session.send_event(pid, event_for_exit(exit));
                return ExitCode::from((exit.shell_code() & 0xFF) as u8);
            }
            if sandbox.kernel.current_process().state != ProcessState::Suspended {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    let mut fork_state = launch
        .fork
        .as_ref()
        .map(|fork| (fork.state.clone(), fork.cthread_self));
    let mut spec = if let Some(m) = &macho {
        let mut argv = image_argv.clone();
        if argv.is_empty() {
            argv.push(image_path.clone());
        }
        let mut spec = LaunchSpec::new(
            image_path.clone(),
            argv,
            launch.child.env.clone(),
            m.preferred_load_address(),
        )
        .with_ptrauth_disabled(!m.is_arm64e());
        spec.executable_file = Some((ROOT_DEV as u64, inode_of(&image_path)));
        Some(spec)
    } else {
        None
    };
    let mut entry = mapped.dyld_entry;
    let worker_code = loop {
        let outcome = if let Some((state, cthread_self)) = fork_state.take() {
            sandbox.run_fork_state_outcome(state, cthread_self)
        } else {
            let Some(current_spec) = spec.as_ref() else {
                eprintln!("[worker {pid}] missing launch spec");
                session.send_event(pid, ChildEvent::Exited(1));
                break 1;
            };
            sandbox.start_dyld_in_cache_outcome(
                entry,
                current_spec,
                mapped.dyld_mach_header,
                mapped.base,
            )
        };
        match outcome {
            Ok(RunOutcome::Exited(code)) => {
                let exit = sandbox
                    .kernel
                    .current_exit_status()
                    .unwrap_or(ExitStatus::Exited(code));
                session.send_event(pid, event_for_exit(exit));
                break exit.shell_code();
            }
            Ok(RunOutcome::Exec(request)) => {
                if options.trace {
                    eprintln!("[worker {pid}] exec {}", request.path);
                }
                match prepare_exec_sandbox(&mut sandbox, &request, &layout, &mapped, &userland) {
                    Ok(new_spec) => {
                        match load_guest_macho(&userland, &request.path) {
                            Ok(macho) => {
                                apply_macho_code_signature(&mut sandbox.kernel, &macho)
                            }
                            Err(_) => sandbox.kernel.clear_code_signature(),
                        }
                        spec = Some(new_spec);
                        entry = mapped.dyld_entry;
                    }
                    Err(e) => {
                        eprintln!("[worker {pid}] exec failed: {e}");
                        session.send_event(pid, ChildEvent::Exited(1));
                        break 1;
                    }
                }
            }
            Err(e) => {
                eprintln!("[worker {pid}] run error: {e}");
                let exit = sandbox
                    .kernel
                    .current_exit_status()
                    .unwrap_or(ExitStatus::Exited(1));
                session.send_event(pid, event_for_exit(exit));
                break exit.shell_code();
            }
        }
    };
    ExitCode::from((worker_code & 0xFF) as u8)
}

struct BrokerEndpointFileGuard(PathBuf);

impl Drop for BrokerEndpointFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn read_mach_endpoint(path: &Path) -> Option<MachBrokerEndpoint> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let addr = lines.next()?.trim().to_string();
    let token = lines.next()?.trim().to_string();
    if addr.is_empty() || token.is_empty() {
        return None;
    }
    Some(MachBrokerEndpoint { addr, token })
}

/// Starts a loopback Mach broker or joins the live broker recorded under the
/// shared Data root (so a separate `launchctl` process reaches launchd's
/// bootstrap services and port gids).
fn start_or_join_mach_broker(
    data_root: Option<&Path>,
    display_capture: Option<FrameOutput>,
) -> (
    Option<Arc<MachBroker>>,
    Option<MachBrokerEndpoint>,
    Option<BrokerEndpointFileGuard>,
) {
    let file = data_root.map(|root| {
        let _ = std::fs::create_dir_all(root);
        let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        root.join(".macsandbox-mach-broker")
    });
    if let Some(path) = &file
        && let Some(endpoint) = read_mach_endpoint(path)
        && std::net::TcpStream::connect(&endpoint.addr).is_ok()
    {
        if display_capture.is_some() {
            eprintln!(
                "macsandbox-run: warning: --display-capture applies only when this process \
                 hosts the Mach broker; ignoring for the already-running broker"
            );
        }
        return (None, Some(endpoint), None);
    }
    match MachBroker::start_with_display_capture(data_root.map(Path::to_path_buf), display_capture) {
        Ok(broker) => {
            let endpoint = broker.endpoint();
            let guard = file.and_then(|path| {
                let _ = std::fs::remove_file(&path);
                let text = format!("{}\n{}\n", endpoint.addr, endpoint.token);
                if std::fs::write(&path, text).is_ok() {
                    Some(BrokerEndpointFileGuard(path))
                } else {
                    None
                }
            });
            (Some(Arc::new(broker)), Some(endpoint), guard)
        }
        Err(_) => (None, None, None),
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let options = match parse_args() {
        Ok(options) => options,
        Err(message) => {
            eprintln!("macsandbox-run: {message}");
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let (policy, config_data_root) = match resolve_policy(&options) {
        Ok(result) => result,
        Err(message) => {
            eprintln!("macsandbox-run: {message}");
            return ExitCode::from(2);
        }
    };
    if let (Ok(addr), Ok(token)) = (
        std::env::var(WORKER_ADDR_ENV),
        std::env::var(WORKER_TOKEN_ENV),
    ) {
        return run_worker(&options, &policy, config_data_root, &addr, &token);
    }
    if options.positional.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    let result = if options.userland.is_some() || options.cache_dir.is_some() {
        run_userland(&options, &policy, config_data_root)
    } else {
        run_image(&options, &policy)
    };
    if RELAYOUT_REQUESTED.load(Ordering::SeqCst) {
        return relaunch_for_layout(&args);
    }
    result
}

#[cfg(test)]
mod tests_pid1;
#[cfg(test)]
mod tests_net_cli;
#[cfg(test)]
mod tests_cfprefsd;
#[cfg(test)]
mod tests_display_capture;
