//! Synthetic read-only system files exposed only when the host tree (and any
//! writable Data-volume overlay) does not provide the path.
//!
//! launchd opens several metadata files during early boot that are supplied by
//! the installer or other volumes on a real macOS system but are absent from a
//! minimal extracted system tree:
//!
//! * `/System/Library/CoreServices/SystemVersion.plist` - primary version
//!   plist (`ProductVersion = 27.3`, `ProductBuildVersion = 26C62`).
//! * `/System/Library/CoreServices/SystemVersionCompat.plist` - compatibility
//!   version plist (`ProductVersion = 10.16`, `ProductName = Mac OS X`).
//! * `/System/Library/xpc/WorkloadProperties.plist` - valid empty workload
//!   property dictionary; launchd serializes it into `kern.workload_config`.
//! * `/private/etc/sysctl.conf` (also reachable as `/etc/sysctl.conf`) - empty
//!   configuration so launchd's boot-time sysctl pass succeeds instead of
//!   logging `ENOENT`.
//!
//! The contents are original, plausible XML/text; nothing here is copied from
//! Apple code. If a real file exists in the base tree or Data overlay it wins;
//! these entries never shadow or modify the extracted tree.

/// One synthetic regular file in the guest namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VirtualFile {
    /// Canonical guest path (after `/etc` -> `/private/etc` normalization).
    pub path: &'static str,
    /// Read-only file contents.
    pub data: &'static [u8],
}

const SYSTEM_VERSION_PLIST: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>ProductBuildVersion</key>
	<string>26C62</string>
	<key>ProductCopyright</key>
	<string>1983-2026 Apple Inc.</string>
	<key>ProductName</key>
	<string>macOS</string>
	<key>ProductUserVisibleVersion</key>
	<string>27.3</string>
	<key>ProductVersion</key>
	<string>27.3</string>
	<key>ReleaseType</key>
	<string>RELEASE</string>
	<key>iOSSupportVersion</key>
	<string>27.3</string>
</dict>
</plist>
"#;

const SYSTEM_VERSION_COMPAT_PLIST: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>BuildID</key>
	<string>03D9396E-F52E-11F1-80FE-784C210436B7</string>
	<key>ProductBuildVersion</key>
	<string>26C62</string>
	<key>ProductCopyright</key>
	<string>1983-2026 Apple Inc.</string>
	<key>ProductName</key>
	<string>Mac OS X</string>
	<key>ProductUserVisibleVersion</key>
	<string>10.16</string>
	<key>ProductVersion</key>
	<string>10.16</string>
	<key>ReleaseType</key>
	<string>RELEASE</string>
	<key>iOSSupportVersion</key>
	<string>27.3</string>
</dict>
</plist>
"#;

const WORKLOAD_PROPERTIES_PLIST: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>SystemCallMasks</key>
	<dict>
	</dict>
	<key>SystemCalls</key>
	<dict>
	</dict>
</dict>
</plist>
"#;

const SYSCTL_CONF: &[u8] = b"# Synthetic read-only sysctl configuration for the macsandbox guest.\n";

/// Synthetic regular files, sorted by canonical guest path.
pub(crate) const VIRTUAL_FILES: &[VirtualFile] = &[
    VirtualFile {
        path: "/System/Library/CoreServices/SystemVersion.plist",
        data: SYSTEM_VERSION_PLIST,
    },
    VirtualFile {
        path: "/System/Library/CoreServices/SystemVersionCompat.plist",
        data: SYSTEM_VERSION_COMPAT_PLIST,
    },
    VirtualFile {
        path: "/System/Library/xpc/WorkloadProperties.plist",
        data: WORKLOAD_PROPERTIES_PLIST,
    },
    VirtualFile {
        path: "/private/etc/sysctl.conf",
        data: SYSCTL_CONF,
    },
];

/// Returns the synthetic file for a canonical guest path, if any.
pub(crate) fn file_at(guest: &str) -> Option<&'static VirtualFile> {
    VIRTUAL_FILES.iter().find(|f| f.path == guest)
}

/// True when `guest` is a synthetic ancestor directory of a virtual file.
pub(crate) fn is_dir(guest: &str) -> bool {
    if guest == "/" || !guest.starts_with('/') {
        return false;
    }
    VIRTUAL_FILES.iter().any(|f| {
        let Some(parent) = f.path.strip_suffix(f.path.rsplit('/').next().unwrap_or("")) else {
            return false;
        };
        // `parent` ends in '/' here, so compare against `guest/`.
        parent.starts_with(&format!("{guest}/"))
    })
}

/// Immediate child names of a synthetic directory, with a flag indicating
/// whether the child is a synthetic file (`true`) or directory (`false`).
pub(crate) fn children_of(guest: &str) -> Vec<(&'static str, bool)> {
    let prefix = if guest == "/" {
        "/".to_string()
    } else {
        format!("{guest}/")
    };
    let mut out: Vec<(&'static str, bool)> = Vec::new();
    for file in VIRTUAL_FILES {
        let Some(rest) = file.path.strip_prefix(&prefix) else {
            continue;
        };
        let mut parts = rest.split('/');
        let Some(name) = parts.next() else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let is_file = parts.next().is_none();
        let name_static: &'static str = file
            .path
            .get(prefix.len()..prefix.len() + name.len())
            .unwrap_or(name);
        if !out.iter().any(|(n, _)| *n == name_static) {
            out.push((name_static, is_file));
        }
    }
    out
}

/// All synthetic ancestor directories, deepest-last order not significant.
pub(crate) fn all_dirs() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for file in VIRTUAL_FILES {
        for (idx, ch) in file.path.char_indices() {
            if ch == '/' && idx > 0 {
                let dir: &'static str = &file.path[..idx];
                if !out.contains(&dir) {
                    out.push(dir);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_paths_are_sorted_and_unique() {
        for pair in VIRTUAL_FILES.windows(2) {
            assert!(pair[0].path < pair[1].path);
        }
    }

    #[test]
    fn lookup_and_directory_helpers() {
        assert!(file_at("/System/Library/CoreServices/SystemVersionCompat.plist").is_some());
        assert!(file_at("/System/Library/xpc/WorkloadProperties.plist").is_some());
        assert!(file_at("/private/etc/sysctl.conf").is_some());
        assert!(file_at("/etc/sysctl.conf").is_none());
        assert!(is_dir("/System"));
        assert!(is_dir("/System/Library/CoreServices"));
        assert!(is_dir("/System/Library/xpc"));
        assert!(is_dir("/private"));
        assert!(is_dir("/private/etc"));
        assert!(!is_dir("/System/Library/CoreServices/SystemVersionCompat.plist"));
        assert!(!is_dir("/"));
        let dirs = all_dirs();
        assert!(dirs.contains(&"/System/Library/CoreServices"));
        assert!(dirs.contains(&"/private/etc"));
        let root = children_of("/");
        assert!(root.contains(&("System", false)));
        assert!(root.contains(&("private", false)));
        let cs = children_of("/System/Library/CoreServices");
        assert!(cs.contains(&("SystemVersionCompat.plist", true)));
    }
}
