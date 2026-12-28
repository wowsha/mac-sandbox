//! Helpers shared by the CLI and worker mode for loading guest images and
//! rebuilding a sandbox in place for `execve`/`posix_spawn(SETEXEC)`.

use std::path::{Path, PathBuf};

use macsandbox_kernel::ExecRequest;
use macsandbox_kernel::abi::{EACCES, ENOENT};
use macsandbox_loader::MachO;
use macsandbox_loader::dyld_cache::CacheLayout;

use crate::shared_cache::{
    MappedSharedCache, SharedCacheMapError, map_cache_layout, prepare_direct_in_cache_bootstrap,
    protect_cache_layout,
};
use crate::{LaunchSpec, RunError, Sandbox};

/// Maps a guest absolute path (`/bin/ls`) into the host userland tree,
/// rejecting `..` traversal components.
pub fn guest_host_path(userland: &Path, guest_path: &str) -> Option<PathBuf> {
    let mut path = userland.to_path_buf();
    for component in guest_path.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            return None;
        }
        path.push(component);
    }
    Some(path)
}

/// Resolves a guest host path, following flattened Windows-extracted symlink
/// stubs (tiny text files whose content is the relative or absolute target,
/// e.g. `/usr/bin/tar` containing `bsdtar`).
fn resolve_host_image_path(userland: &Path, guest_path: &str) -> Option<PathBuf> {
    let root = std::fs::canonicalize(userland).ok()?;
    let mut candidate = guest_host_path(userland, guest_path)?;
    if !candidate.exists()
        && matches!(
            guest_path,
            "/sbin/fsck_apfs"
                | "/sbin/mount_apfs"
                | "/System/Library/Filesystems/apfs.fs/Contents/Resources/fsck_apfs"
                | "/System/Library/Filesystems/apfs.fs/Contents/Resources/mount_apfs"
        )
    {
        // The synthetic APFS volumes are clean and already mounted. When a
        // probe root omits Apple's vendor check/mount helpers, execute the
        // guest's no-op true(1) image so the boot tasks observe successful
        // synthetic status instead of failing; real helpers always win.
        candidate = guest_host_path(userland, "/usr/bin/true")?;
    }
    let mut path = std::fs::canonicalize(candidate).ok()?;
    if !path.starts_with(&root) {
        return None;
    }
    for _ in 0..16 {
        let meta = std::fs::metadata(&path).ok()?;
        if !meta.is_file() || meta.len() == 0 || meta.len() > 256 {
            break;
        }
        let bytes = std::fs::read(&path).ok()?;
        if bytes.starts_with(b"#!")
            || bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
            || bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
        {
            break;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            break;
        };
        let target = text.trim_end_matches(['\r', '\n']).trim();
        if target.is_empty()
            || target.contains('\0')
            || target.chars().any(|c| c.is_control() || c == ' ')
        {
            break;
        }
        let target_path = if target.starts_with('/') {
            match guest_host_path(userland, target) {
                Some(p) => p,
                None => break,
            }
        } else {
            match path.parent() {
                Some(parent) => parent.join(target),
                None => break,
            }
        };
        let Ok(resolved) = std::fs::canonicalize(&target_path) else {
            break;
        };
        if !resolved.starts_with(&root) || resolved == path {
            break;
        }
        path = resolved;
    }
    Some(path)
}

/// Reads a guest executable from the userland tree, mapping a missing file to
/// `ENOENT` and a directory/non-regular entry to `EACCES`.
pub fn read_guest_image(userland: &Path, guest_path: &str) -> Result<Vec<u8>, u64> {
    let host = resolve_host_image_path(userland, guest_path).ok_or(ENOENT)?;
    let meta = std::fs::metadata(&host).map_err(|_| ENOENT)?;
    if !meta.is_file() {
        return Err(EACCES);
    }
    std::fs::read(&host).map_err(|_| ENOENT)
}

/// Resolves a `#!` script in the userland tree into its interpreter path and
/// argv (`[interpreter, optional-arg, script-path, original argv[1..]]`).
/// Returns `None` for non-scripts (or unreadable/empty shebang lines).
pub fn resolve_shebang(
    userland: &Path,
    guest_path: &str,
    argv: &[String],
) -> Option<(String, Vec<String>)> {
    use std::io::Read;
    let host = resolve_host_image_path(userland, guest_path)?;
    let mut file = std::fs::File::open(&host).ok()?;
    let mut head = [0u8; 512];
    let n = file.read(&mut head).ok()?;
    if n < 2 || head[0] != b'#' || head[1] != b'!' {
        return None;
    }
    let rest = &head[2..n];
    let end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
    let line = String::from_utf8_lossy(&rest[..end]);
    let line = line.trim_end_matches('\r').trim();
    if line.is_empty() {
        return None;
    }
    let mut parts = line.split_whitespace();
    let interpreter = parts.next()?.to_string();
    let optional_arg = parts.next().map(str::to_string);
    let mut out = Vec::with_capacity(argv.len() + 2);
    out.push(interpreter.clone());
    if let Some(arg) = optional_arg {
        out.push(arg);
    }
    out.push(guest_path.to_string());
    if argv.len() > 1 {
        out.extend(argv[1..].iter().cloned());
    }
    Some((interpreter, out))
}

/// Returns the actual executable image path and argv for `guest_path`,
/// applying `#!` interpreter resolution when present.
pub fn resolve_exec_launch(
    userland: &Path,
    guest_path: &str,
    argv: &[String],
) -> (String, Vec<String>) {
    match resolve_shebang(userland, guest_path, argv) {
        Some(resolved) => resolved,
        None => (guest_path.to_string(), argv.to_vec()),
    }
}

fn map_error(error: SharedCacheMapError) -> RunError {
    match error {
        SharedCacheMapError::Memory(_) => RunError::HostAddressCollision,
        other => RunError::Executor(other.to_string()),
    }
}

/// Rebuilds the guest memory in `sandbox` for an in-place `execve` request:
/// drops old image/stack/heap mappings (keeping the sealed shared cache),
/// remaps the commpage, maps the new Mach-O at its preferred address,
/// re-installs the dyld bootstrap page, and returns the launch spec for
/// [`Sandbox::start_dyld_in_cache_outcome`].
pub fn prepare_exec_sandbox(
    sandbox: &mut Sandbox,
    request: &ExecRequest,
    layout: &CacheLayout,
    mapped: &MappedSharedCache,
    userland: &Path,
) -> Result<LaunchSpec, RunError> {
    let _ = mapped;
    let (image_path, image_argv) = resolve_exec_launch(userland, &request.path, &request.argv);
    let bytes = read_guest_image(userland, &image_path).map_err(|errno| {
        RunError::Executor(format!("cannot load {}: errno {errno}", request.path))
    })?;
    let macho = MachO::parse(bytes)?;
    let keep_cache = if mapped.shared {
        sandbox.reset_for_exec();
        sandbox
            .kernel
            .memory
            .is_sealed_mapping(mapped.base, mapped.size as usize)
    } else {
        sandbox.reset_for_exec_discarding_cache();
        false
    };
    let fresh = if keep_cache {
        // The sealed shared-cache view survived the reset and was reloaded
        // from its pristine shared section; only the image/stack/commpage are
        // rebuilt below.
        *mapped
    } else {
        map_cache_layout(&mut sandbox.kernel.memory, layout).map_err(|e| {
            if sandbox.kernel.memory.host_collision() {
                RunError::HostAddressCollision
            } else {
                map_error(e)
            }
        })?
    };
    sandbox.kernel.shared_region_base = Some(fresh.base);
    sandbox.kernel.shared_region_size = Some(fresh.size);
    if let Err(e) = sandbox.kernel.map_image(&macho) {
        return Err(if sandbox.kernel.memory.host_collision() {
            RunError::HostAddressCollision
        } else {
            RunError::Kernel(e)
        });
    }
    prepare_direct_in_cache_bootstrap(&mut sandbox.kernel.memory, fresh.dyld_mach_header)
        .map_err(map_error)?;
    protect_cache_layout(&mut sandbox.kernel.memory, layout).map_err(map_error)?;
    let mut argv = image_argv;
    if argv.is_empty() {
        argv.push(image_path.clone());
    }
    let mut spec = LaunchSpec::new(
        image_path.clone(),
        argv,
        request.env.clone(),
        macho.preferred_load_address(),
    )
    .with_ptrauth_disabled(!macho.is_arm64e());
    let inode = macsandbox_vfs::inode_of(&image_path);
    spec.executable_file = Some((macsandbox_vfs::ROOT_DEV as u64, inode));
    Ok(spec)
}

/// Loads a guest image from the userland tree and parses it (used by worker
/// setup). Returns a kernel errno on host file failures.
pub fn load_guest_macho(userland: &Path, guest_path: &str) -> Result<MachO, u64> {
    let (image_path, _) = resolve_exec_launch(userland, guest_path, &[]);
    let bytes = read_guest_image(userland, &image_path)?;
    MachO::parse(bytes).map_err(|_| 8)
}
