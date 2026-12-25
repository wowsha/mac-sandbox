//! Appcompat virtual system files: synthetic passwd/group/hosts and the
//! conventional empty home/temp directories.

use super::*;
use crate::abi as vabi;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct Fixture {
    root: PathBuf,
    base: PathBuf,
    data: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-vfs-appcompat-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        let base = root.join("base");
        let data = root.join("data");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&data).unwrap();
        Self { root, base, data }
    }

    fn write_base(&self, rel: &str, bytes: &[u8]) {
        let path = self.base.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }

    fn vfs(&self) -> Vfs {
        Vfs::new_with_data(self.base.clone(), self.data.clone())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn read_all(vfs: &mut Vfs, path: &str) -> Vec<u8> {
    let fd = vfs.open(path, O_RDONLY).expect("open for read");
    let mut out = Vec::new();
    let mut buf = [0u8; 64];
    loop {
        let n = vfs.read(fd, &mut buf).expect("read");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    vfs.close(fd).unwrap();
    out
}

#[test]
fn virtual_passwd_group_hosts_and_dirs_are_visible() {
    let fx = Fixture::new();
    let mut vfs = fx.vfs();
    let passwd = String::from_utf8(read_all(&mut vfs, "/etc/passwd")).unwrap();
    assert!(passwd.contains("root:*:0:0:"));
    assert!(passwd.contains("user:*:501:20:"));
    assert_eq!(
        read_all(&mut vfs, "/etc/passwd"),
        read_all(&mut vfs, "/private/etc/passwd")
    );
    let group = String::from_utf8(read_all(&mut vfs, "/etc/group")).unwrap();
    assert!(group.contains("staff:*:20:"));
    let hosts = String::from_utf8(read_all(&mut vfs, "/etc/hosts")).unwrap();
    assert!(hosts.contains("127.0.0.1"));
    assert!(hosts.contains("localhost"));

    let empty = vfs.stat("/var/empty").expect("stat /var/empty");
    assert_eq!(empty.st_mode & vabi::S_IFMT, vabi::S_IFDIR);
    assert!(vfs.stat("/private/var/root").is_ok());
    assert!(vfs.stat("/tmp").is_ok());
    // Synthetic files stay read-only.
    assert_eq!(
        vfs.open("/etc/passwd", O_WRONLY).unwrap_err().errno(),
        EROFS
    );
}

#[test]
fn real_passwd_in_base_tree_shadows_synthetic_fallback() {
    let fx = Fixture::new();
    fx.write_base("etc/passwd", b"real:x:7:7::/:/bin/sh\n");
    let mut vfs = fx.vfs();
    assert_eq!(read_all(&mut vfs, "/etc/passwd"), b"real:x:7:7::/:/bin/sh\n");
}
