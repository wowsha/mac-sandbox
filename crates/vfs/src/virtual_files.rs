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

/// Placeholder shader-library resource for stripped probe roots that omit
/// framework resource directories. CoreAnimation checks that the QuartzCore
/// `default.metallib` URL is non-nil before asking the Metal device for a
/// library; the synthetic Metal device ignores the file contents and returns
/// its own clean-room library object.
const SYNTHETIC_METALLIB_PLACEHOLDER: &[u8] =
    b"macsandbox synthetic Metal shader library placeholder\n";

const HOSTS: &[u8] = br#"##
# Host Database (synthetic; loopback only)
##
127.0.0.1	localhost localhost.localdomain macsandbox
255.255.255.255	broadcasthost
::1	localhost localhost.localdomain
"#;

/// Minimal passwd/group databases so `getpwuid(3)` / `getgrgid(3)` resolve
/// the synthetic default uid/gid (501/20) locally instead of waiting on an
/// unavailable DirectoryService responder.
const PASSWD: &[u8] = br#"##
# Synthetic user database for the macsandbox guest.
##
root:*:0:0:System Administrator:/var/root:/bin/sh
daemon:*:1:1:System Services:/var/root:/usr/bin/false
nobody:*:-2:-2:Unprivileged User:/var/empty:/usr/bin/false
user:*:501:20:User:/var/empty:/bin/sh
"#;

/// `/etc/master.passwd` carries BSD master.passwd's 10-field layout
/// (`class`, `change`, `expire` inserted after `gid`), which libc's privileged
/// `getpwnam` path parses when euid == 0.
const MASTER_PASSWD: &[u8] = br#"root:*:0:0::0:0:System Administrator:/var/root:/bin/sh
daemon:*:1:1::0:0:System Services:/var/root:/usr/bin/false
nobody:*:-2:-2::0:0:Unprivileged User:/var/empty:/usr/bin/false
user:*:501:20::0:0:User:/var/empty:/bin/sh
"#;

const GROUP: &[u8] = br#"wheel:*:0:root
daemon:*:1:root
kmem:x:2:root
sys:x:3:root
tty:x:4:root
operator:x:5:root
mail:x:6:root
bin:x:7:root
everyone:x:12:
staff:*:20:root,user
nobody:x:-2:
nogroup:x:-1:
"#;

/// Minimal `/etc/services` so `getservbyname(3)` / tools that accept service
/// names (for example `nc localhost http`) resolve the common loopback test
/// ports without an external network lookup.
const SERVICES: &[u8] = br#"tcpmux		1/tcp
echo		7/tcp
echo		7/udp
discard		9/tcp		sink null
discard		9/udp		sink null
daytime		13/tcp
daytime		13/udp
ftp-data	20/tcp
ftp		21/tcp
ssh		22/tcp
telnet		23/tcp
smtp		25/tcp		mail
time		37/tcp		timserver
time		37/udp		timserver
whois		43/tcp		nicname
domain		53/tcp
domain		53/udp
bootps		67/udp
bootpc		68/udp
tftp		69/udp
gopher		70/tcp
finger		79/tcp
http		80/tcp		www
kerberos	88/tcp
kerberos	88/udp
pop3		110/tcp		pop
sunrpc		111/tcp		portmapper
sunrpc		111/udp		portmapper
auth		113/tcp		ident
sftp		115/tcp
nntp		119/tcp		readnews
ntp		123/udp
imap		143/tcp		imap2
snmp		161/udp
snmptrap	162/udp
bgp		179/tcp
irc		194/tcp
ldap		389/tcp
https		443/tcp
smtps		465/tcp
submission	587/tcp
syslog		514/udp
ldaps		636/tcp
imaps		993/tcp
pop3s		995/tcp
socks		1080/tcp
openvpn		1194/udp
nfsd		2049/tcp
mysql		3306/tcp
postgresql	5432/tcp
redis		6379/tcp
http-alt	8080/tcp
https-alt	8443/tcp
iperf		5001/tcp
"#;

const PROTOCOLS: &[u8] = br#"ip		0	IP
hopopt		0	HOPOPT
icmp		1	ICMP
igmp		2	IGMP
ggp		3	GGP
ipencap		4	IP-ENCAP
st		5	ST
tcp		6	TCP
egp		8	EGP
igp		9	IGP
pup		12	PUP
udp		17	UDP
hmp		20	HMP
xns-idp		22	XNS-IDP
rdp		27	RDP
iso-tp4		29	ISO-TP4
dccp		33	DCCP
xtp		36	XTP
ddp		37	DDP
idpr-cmtp	38	IDPR-CMTP
ipv6		41	IPv6
ipv6-route	43	IPv6-Route
ipv6-frag	44	IPv6-Frag
idrp		45	IDRP
rsvp		46	RSVP
gre		47	GRE
esp		50	IPSEC-ESP
ah		51	IPSEC-AH
skip		57	SKIP
ipv6-icmp	58	IPv6-ICMP
icmpv6		58	ICMPV6
ipv6-nonxt	59	IPv6-NoNxt
ipv6-opts	60	IPv6-Opts
rspf		73	RSPF
vmtp		81	VMTP
eigrp		88	EIGRP
ospf		89	OSPFIGP
ax.25		93	AX.25
ipip		94	IPIP
etherip		97	ETHERIP
encap		98	ENCAP
pim		103	PIM
ipcomp		108	IPCOMP
vrrp		112	VRRP
l2tp		115	L2TP
isis		124	ISIS
sctp		132	SCTP
mobility-header	135	Mobility-Header
udplite		136	UDPLite
mpls-in-ip	137	MPLS-in-IP
raw		255	RAW
"#;

const EMPTY_PLACEHOLDER: &[u8] = b"";

/// Empty property-list dictionary used for FeatureFlags disclosure/global
/// files that libsystem_featureflags probes on every lookup.
const EMPTY_PLIST_DICT: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
</dict>
</plist>
"#;

/// CoreFoundation feature-flag domain data.  `CFPreferencesWorkloops`
/// switches CoreFoundation's direct-mode preferences engine onto dispatch
/// workloops for its local cfprefsd queue; the older workqueue path is not
/// serviceable without a running cfprefsd in the standalone sandbox.
/// FeatureFlags treats an entry carrying both `Enabled` and
/// `DevelopmentPhase` as disabled, so mirror the real domain plist and
/// declare the flag through `DevelopmentPhase` only.
const COREFOUNDATION_FEATURE_FLAGS_PLIST: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFPreferencesWorkloops</key>
	<dict>
		<key>DevelopmentPhase</key>
		<string>FeatureComplete</string>
	</dict>
</dict>
</plist>
"#;

/// Synthetic regular files, sorted by canonical guest path.
pub(crate) const VIRTUAL_FILES: &[VirtualFile] = &[
    VirtualFile {
        path: "/Library/Preferences/FeatureFlags/Domain/CoreFoundation.plist",
        data: COREFOUNDATION_FEATURE_FLAGS_PLIST,
    },
    VirtualFile {
        path: "/Library/Preferences/FeatureFlags/Global.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/Library/Preferences/FeatureFlags/GlobalDisclosures.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/Library/Preferences/FeatureFlags/Profiles.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/Library/Preferences/FeatureFlags/ProfilesDisclosures.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/Library/Preferences/FeatureFlags/Settings.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/Library/Preferences/FeatureFlags/SettingsDisclosures.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/AppleInternal/Library/FeatureFlags/GlobalDisclosureOverrides.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/CoreServices/SystemVersion.plist",
        data: SYSTEM_VERSION_PLIST,
    },
    VirtualFile {
        path: "/System/Library/CoreServices/SystemVersionCompat.plist",
        data: SYSTEM_VERSION_COMPAT_PLIST,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/Domain/CoreFoundation.plist",
        data: COREFOUNDATION_FEATURE_FLAGS_PLIST,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/Domain/Foundation.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/Domain/Libtrace.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/Global.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/GlobalDisclosures.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/Profiles.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/ProfilesDisclosures.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/Settings.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/SettingsDisclosures.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/Unified/Domain/CoreFoundation.plist",
        data: COREFOUNDATION_FEATURE_FLAGS_PLIST,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/Unified/Domain/Foundation.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/Unified/Domain/Libtrace.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/Unified/Global.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/Unified/GlobalDisclosures.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/Unified/Profiles.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/Unified/ProfilesDisclosures.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/Unified/Settings.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/FeatureFlags/Unified/SettingsDisclosures.plist",
        data: EMPTY_PLIST_DICT,
    },
    VirtualFile {
        path: "/System/Library/Frameworks/QuartzCore.framework/Resources/default.metallib",
        data: SYNTHETIC_METALLIB_PLACEHOLDER,
    },
    VirtualFile {
        path: "/System/Library/Frameworks/QuartzCore.framework/Versions/A/Resources/default.metallib",
        data: SYNTHETIC_METALLIB_PLACEHOLDER,
    },
    VirtualFile {
        path: "/System/Library/OpenDirectory/permissions.plist",
        data: crate::opendirectory_schema::PERMISSIONS_PLIST,
    },
    VirtualFile {
        path: "/System/Library/OpenDirectory/record-schema.plist",
        data: crate::opendirectory_schema::RECORD_SCHEMA_PLIST,
    },
    VirtualFile {
        path: "/System/Library/OpenDirectory/request-schema.plist",
        data: crate::opendirectory_schema::REQUEST_SCHEMA_PLIST,
    },
    VirtualFile {
        path: "/System/Library/OpenDirectory/triggers.plist",
        data: crate::opendirectory_schema::TRIGGERS_PLIST,
    },
    VirtualFile {
        path: "/System/Library/xpc/WorkloadProperties.plist",
        data: WORKLOAD_PROPERTIES_PLIST,
    },
    VirtualFile {
        path: "/private/etc/group",
        data: GROUP,
    },
    VirtualFile {
        path: "/private/etc/hosts",
        data: HOSTS,
    },
    VirtualFile {
        path: "/private/etc/master.passwd",
        data: MASTER_PASSWD,
    },
    VirtualFile {
        path: "/private/etc/passwd",
        data: PASSWD,
    },
    VirtualFile {
        path: "/private/etc/protocols",
        data: PROTOCOLS,
    },
    VirtualFile {
        path: "/private/etc/services",
        data: SERVICES,
    },
    VirtualFile {
        path: "/private/etc/sysctl.conf",
        data: SYSCTL_CONF,
    },
    VirtualFile {
        path: "/private/tmp/.keep",
        data: EMPTY_PLACEHOLDER,
    },
    VirtualFile {
        path: "/private/var/empty/.keep",
        data: EMPTY_PLACEHOLDER,
    },
    VirtualFile {
        path: "/private/var/root/.keep",
        data: EMPTY_PLACEHOLDER,
    },
    VirtualFile {
        path: "/private/var/tmp/.keep",
        data: EMPTY_PLACEHOLDER,
    },
    VirtualFile {
        path: "/usr/share/file/magic",
        data: crate::virtual_assets::FILE_MAGIC,
    },
    VirtualFile {
        path: "/usr/share/file/magic.mgc",
        data: crate::virtual_assets::FILE_MAGIC_MGC,
    },
    VirtualFile {
        path: "/usr/share/terminfo/61/alacritty",
        data: crate::virtual_assets::TERMINFO_ALACRITTY,
    },
    VirtualFile {
        path: "/usr/share/terminfo/61/ansi",
        data: crate::virtual_assets::TERMINFO_ANSI,
    },
    VirtualFile {
        path: "/usr/share/terminfo/64/dumb",
        data: crate::virtual_assets::TERMINFO_DUMB,
    },
    VirtualFile {
        path: "/usr/share/terminfo/6c/linux",
        data: crate::virtual_assets::TERMINFO_LINUX,
    },
    VirtualFile {
        path: "/usr/share/terminfo/73/screen",
        data: crate::virtual_assets::TERMINFO_SCREEN,
    },
    VirtualFile {
        path: "/usr/share/terminfo/73/screen-256color",
        data: crate::virtual_assets::TERMINFO_SCREEN_256COLOR,
    },
    VirtualFile {
        path: "/usr/share/terminfo/74/tmux",
        data: crate::virtual_assets::TERMINFO_TMUX,
    },
    VirtualFile {
        path: "/usr/share/terminfo/74/tmux-256color",
        data: crate::virtual_assets::TERMINFO_TMUX_256COLOR,
    },
    VirtualFile {
        path: "/usr/share/terminfo/76/vt100",
        data: crate::virtual_assets::TERMINFO_VT100,
    },
    VirtualFile {
        path: "/usr/share/terminfo/76/vt220",
        data: crate::virtual_assets::TERMINFO_VT220,
    },
    VirtualFile {
        path: "/usr/share/terminfo/78/xterm",
        data: crate::virtual_assets::TERMINFO_XTERM,
    },
    VirtualFile {
        path: "/usr/share/terminfo/78/xterm-256color",
        data: crate::virtual_assets::TERMINFO_XTERM_256COLOR,
    },
];

/// Explicit synthetic directories without backing files (always present in
/// the guest even when the extracted base tree omits the Data-volume folder).
pub(crate) const VIRTUAL_DIRS: &[&str] = &[
    "/Library/Preferences/Logging",
    // Synthetic com.apple.bsd.dirhelper temp directory; libsystem's
    // __set_user_dir_suffix resolves and stats this path before sandbox_init.
    "/private/var/tmp/windowserver",
];

/// Returns the synthetic file for a canonical guest path, if any.
pub(crate) fn file_at(guest: &str) -> Option<&'static VirtualFile> {
    VIRTUAL_FILES.iter().find(|f| f.path == guest)
}

fn path_under(path: &str, guest: &str) -> bool {
    path.len() > guest.len() && path.starts_with(guest) && path.as_bytes()[guest.len()] == b'/'
}

/// True when `guest` is a synthetic directory (explicit or an ancestor of a
/// virtual asset).
pub(crate) fn is_dir(guest: &str) -> bool {
    if guest.is_empty() || guest == "/" || !guest.starts_with('/') {
        return false;
    }
    VIRTUAL_DIRS.contains(&guest)
        || VIRTUAL_DIRS.iter().any(|dir| path_under(dir, guest))
        || VIRTUAL_FILES.iter().any(|f| path_under(f.path, guest))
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
    let mut add = |path: &'static str, is_file_leaf: bool| {
        let Some(rest) = path.strip_prefix(&prefix) else {
            return;
        };
        let mut parts = rest.split('/');
        let Some(name) = parts.next() else {
            return;
        };
        if name.is_empty() {
            return;
        }
        let is_file = is_file_leaf && parts.next().is_none();
        let name_static: &'static str = path
            .get(prefix.len()..prefix.len() + name.len())
            .unwrap_or(name);
        if !out.iter().any(|(n, _)| *n == name_static) {
            out.push((name_static, is_file));
        }
    };
    for file in VIRTUAL_FILES {
        add(file.path, true);
    }
    for dir in VIRTUAL_DIRS {
        add(dir, false);
    }
    out
}

/// All synthetic ancestor directories, deepest-last order not significant.
pub(crate) fn all_dirs() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = VIRTUAL_DIRS.to_vec();
    for path in VIRTUAL_FILES
        .iter()
        .map(|f| f.path)
        .chain(VIRTUAL_DIRS.iter().copied())
    {
        for (idx, ch) in path.char_indices() {
            if ch == '/' && idx > 0 {
                let dir: &'static str = &path[..idx];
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
        assert!(file_at("/System/Library/CoreServices/SystemVersion.plist").is_some());
        assert!(file_at("/System/Library/CoreServices/SystemVersionCompat.plist").is_some());
        assert!(is_dir("/System/Library/Frameworks/QuartzCore.framework/Resources"));
        assert!(is_dir("/System/Library/Frameworks/QuartzCore.framework/Versions/A/Resources"));
        assert!(
            file_at(
                "/System/Library/Frameworks/QuartzCore.framework/Resources/default.metallib"
            )
            .is_some()
        );
        assert!(
            file_at(
                "/System/Library/Frameworks/QuartzCore.framework/Versions/A/Resources/default.metallib"
            )
            .is_some()
        );
        assert!(file_at("/System/Library/xpc/WorkloadProperties.plist").is_some());
        assert!(file_at("/private/etc/sysctl.conf").is_some());
        assert!(file_at("/private/etc/hosts").is_some());
        assert!(file_at("/private/etc/services").is_some());
        assert!(file_at("/private/etc/protocols").is_some());
        assert!(file_at("/etc/sysctl.conf").is_none());
        assert!(is_dir("/System"));
        assert!(is_dir("/System/Library/CoreServices"));
        assert!(is_dir("/System/Library/xpc"));
        assert!(is_dir("/private"));
        assert!(is_dir("/private/etc"));
        assert!(!is_dir(
            "/System/Library/CoreServices/SystemVersionCompat.plist"
        ));
        assert!(!is_dir("/"));
        let dirs = all_dirs();
        assert!(dirs.contains(&"/System/Library/CoreServices"));
        assert!(dirs.contains(&"/private/etc"));
        let root = children_of("/");
        assert!(root.contains(&("System", false)));
        assert!(root.contains(&("private", false)));
        let cs = children_of("/System/Library/CoreServices");
        assert!(cs.contains(&("SystemVersionCompat.plist", true)));
        let magic = file_at("/usr/share/file/magic").expect("synthetic magic database");
        assert!(magic.data.starts_with(b"# Clean-room"));
        let mgc = file_at("/usr/share/file/magic.mgc").expect("compiled magic database");
        assert!(mgc.data.starts_with(&[0x1c, 0x04, 0x1e]));
        let xterm = file_at("/usr/share/terminfo/78/xterm").expect("xterm terminfo");
        assert_eq!(&xterm.data[..2], &[0x1a, 0x01]);
        assert!(file_at("/usr/share/terminfo/64/dumb").is_some());
        assert!(is_dir("/usr/share/file"));
        assert!(is_dir("/usr/share/terminfo"));
        assert!(is_dir("/usr/share/terminfo/78"));
        let share = children_of("/usr/share");
        assert!(share.contains(&("file", false)));
        assert!(share.contains(&("terminfo", false)));
        let terms = children_of("/usr/share/terminfo");
        assert!(terms.contains(&("78", false)));
        assert!(terms.contains(&("64", false)));
        // Empty synthetic logging directory and OpenDirectory schema assets
        // remain available even when the extracted base tree omits them.
        assert!(is_dir("/Library/Preferences/Logging"));
        let logging = children_of("/Library/Preferences/Logging");
        assert!(logging.is_empty());
        assert!(is_dir("/private/var/tmp/windowserver"));
        let temp_root = crate::Vfs::new(std::env::temp_dir());
        let st = temp_root
            .stat("/private/var/tmp/windowserver")
            .expect("synthetic dirhelper temp directory must resolve");
        assert_eq!(st.st_mode & crate::abi::S_IFMT, crate::abi::S_IFDIR);
        assert!(is_dir("/System/Library/OpenDirectory"));
        let od = children_of("/System/Library/OpenDirectory");
        assert!(od.contains(&("request-schema.plist", true)));
        for name in [
            "permissions.plist",
            "record-schema.plist",
            "request-schema.plist",
            "triggers.plist",
        ] {
            let file = file_at(&format!("/System/Library/OpenDirectory/{name}"))
                .unwrap_or_else(|| panic!("missing OpenDirectory asset {name}"));
            assert!(file.data.starts_with(b"bplist00"));
        }
    }
}
