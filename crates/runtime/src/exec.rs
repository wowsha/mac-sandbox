//! Helpers shared by the CLI and worker mode for loading guest images and
//! rebuilding a sandbox in place for `execve`/`posix_spawn(SETEXEC)`.

use std::path::{Path, PathBuf};

use macsandbox_kernel::abi::{ENOENT, EACCES};
use macsandbox_kernel::ExecRequest;
use macsandbox_loader::dyld_cache::CacheLayout;
use macsandbox_loader::MachO;

use crate::shared_cache::{
    MappedSharedCache, SharedCacheMapError, map_cache_layout,
    prepare_direct_in_cache_bootstrap, protect_cache_layout,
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

/// Reads a guest executable from the userland tree, mapping a missing file to
/// `ENOENT` and a directory/non-regular entry to `EACCES`.
pub fn read_guest_image(userland: &Path, guest_path: &str) -> Result<Vec<u8>, u64> {
    let host = guest_host_path(userland, guest_path).ok_or(ENOENT)?;
    let meta = std::fs::metadata(&host).map_err(|_| ENOENT)?;
    if !meta.is_file() {
        return Err(EACCES);
    }
    std::fs::read(&host).map_err(|_| ENOENT)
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
    let bytes = read_guest_image(userland, &request.path)
        .map_err(|errno| RunError::Executor(format!("cannot load {}: errno {errno}", request.path)))?;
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
    let mut argv = request.argv.clone();
    if argv.is_empty() {
        argv.push(request.path.clone());
    }
    let mut spec = LaunchSpec::new(
        request.path.clone(),
        argv,
        request.env.clone(),
        macho.preferred_load_address(),
    )
    .with_ptrauth_disabled(!macho.is_arm64e());
    let inode = macsandbox_vfs::inode_of(&request.path);
    spec.executable_file = Some((macsandbox_vfs::ROOT_DEV as u64, inode));
    Ok(spec)
}

/// Loads a guest image from the userland tree and parses it (used by worker
/// setup). Returns a kernel errno on host file failures.
pub fn load_guest_macho(userland: &Path, guest_path: &str) -> Result<MachO, u64> {
    let bytes = read_guest_image(userland, guest_path)?;
    MachO::parse(bytes).map_err(|_| 8)
}
