#![deny(unsafe_code)]
//! Resolve OCI `USER` specifications (`user[:group]` or `uid[:gid]`) against
//! an image rootfs's `/etc/passwd` and `/etc/group`.

use nix::fcntl::{OFlag, open, openat};
use nix::sys::stat::Mode;
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Maximum size of `/etc/passwd` or `/etc/group` read from an untrusted image.
const MAX_ETC_FILE_BYTES: u64 = 1024 * 1024;

/// Resolve a `user[:group]` or `uid[:gid]` string against a rootfs.
///
/// Numeric components are used as-is. Names are looked up in the rootfs' own
/// `/etc/passwd` and `/etc/group`, since the image's user database (not the
/// host's) is what applies inside the fragment. When only a user is given, the
/// gid defaults to that user's primary group from `/etc/passwd`, falling back to
/// the uid. Returns `None` when a name cannot be resolved.
pub fn resolve_uid_gid(rootfs: &Path, spec: &str) -> Option<(u32, u32)> {
    let (user_part, group_part) = match spec.split_once(':') {
        Some((user, group)) => (user, Some(group)),
        None => (spec, None),
    };
    let user_part = user_part.trim();
    if user_part.is_empty() {
        return None;
    }

    let (uid, primary_gid) = match parse_ascii_u32(user_part) {
        Some(uid) => (uid, None),
        None => lookup_passwd(rootfs, user_part)?,
    };

    let gid = match group_part.map(str::trim) {
        None | Some("") => primary_gid.unwrap_or(uid),
        Some(group) => match parse_ascii_u32(group) {
            Some(gid) => gid,
            None => lookup_group(rootfs, group)?,
        },
    };

    Some((uid, gid))
}

fn parse_ascii_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

/// Safely read `<rootfs>/etc/<filename>` without following symlinks at either
/// `etc` or `<filename>`, rejecting non-regular files and oversized inputs.
fn read_rootfs_etc_file(rootfs: &Path, filename: &str) -> Option<String> {
    let root_fd = open(
        rootfs,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let etc_fd = openat(
        &root_fd,
        "etc",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let file_fd = openat(
        &etc_fd,
        filename,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .ok()?;

    let file = File::from(file_fd);
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_ETC_FILE_BYTES {
        return None;
    }

    let mut content = String::new();
    let mut limited = file.take(MAX_ETC_FILE_BYTES + 1);
    limited.read_to_string(&mut content).ok()?;
    if content.len() as u64 > MAX_ETC_FILE_BYTES {
        return None;
    }
    Some(content)
}

/// Look up `name` in the rootfs' `/etc/passwd`, returning `(uid, primary_gid)`.
fn lookup_passwd(rootfs: &Path, name: &str) -> Option<(u32, Option<u32>)> {
    let content = read_rootfs_etc_file(rootfs, "passwd")?;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let mut fields = line.split(':');
        if fields.next() != Some(name) {
            continue;
        }

        // name:passwd:uid:gid:...
        let _passwd = fields.next();
        let Some(uid) = fields.next().and_then(|f| parse_ascii_u32(f.trim())) else {
            continue;
        };
        let gid = fields.next().and_then(|f| parse_ascii_u32(f.trim()));
        return Some((uid, gid));
    }

    None
}

/// Look up `name` in the rootfs' `/etc/group`, returning its gid.
fn lookup_group(rootfs: &Path, name: &str) -> Option<u32> {
    let content = read_rootfs_etc_file(rootfs, "group")?;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let mut fields = line.split(':');
        if fields.next() != Some(name) {
            continue;
        }

        // name:passwd:gid:members
        let _passwd = fields.next();
        return fields.next().and_then(|f| parse_ascii_u32(f.trim()));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TempRootfs {
        path: PathBuf,
    }

    impl TempRootfs {
        fn new() -> Self {
            use std::sync::atomic::{AtomicU32, Ordering};
            static COUNTER: AtomicU32 = AtomicU32::new(0);

            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "phantom-user-resolve-test-{}-{}",
                std::process::id(),
                n
            ));
            std::fs::create_dir_all(path.join("etc")).expect("create temp rootfs");
            Self { path }
        }

        fn write_etc(&self, file: &str, content: &str) {
            std::fs::write(self.path.join("etc").join(file), content).expect("write etc file");
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempRootfs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    const PASSWD_ROOT: &str = "root:x:0:0:root:/root:/bin/sh\n";
    const PASSWD_APP: &str = "root:x:0:0:root:/root:/bin/sh\napp:x:1000:1000::/home/app:/bin/sh\n";

    #[test]
    fn resolves_root_name() {
        let rootfs = TempRootfs::new();
        rootfs.write_etc("passwd", PASSWD_ROOT);
        assert_eq!(resolve_uid_gid(rootfs.path(), "root"), Some((0, 0)));
    }

    #[test]
    fn resolves_user_name_to_primary_gid() {
        let rootfs = TempRootfs::new();
        rootfs.write_etc("passwd", PASSWD_APP);
        assert_eq!(resolve_uid_gid(rootfs.path(), "app"), Some((1000, 1000)));
    }

    #[test]
    fn resolves_user_and_group_names() {
        let rootfs = TempRootfs::new();
        rootfs.write_etc("passwd", PASSWD_APP);
        rootfs.write_etc("group", "root:x:0:\napp:x:1000:\n");
        assert_eq!(
            resolve_uid_gid(rootfs.path(), "app:app"),
            Some((1000, 1000))
        );
    }

    #[test]
    fn passes_numeric_ids_through() {
        let rootfs = TempRootfs::new();
        assert_eq!(
            resolve_uid_gid(rootfs.path(), "1000:1001"),
            Some((1000, 1001))
        );
        assert_eq!(resolve_uid_gid(rootfs.path(), "+1000"), None);
        assert_eq!(resolve_uid_gid(rootfs.path(), "+0"), None);
        assert_eq!(resolve_uid_gid(rootfs.path(), "+1000:+1001"), None);
        assert_eq!(resolve_uid_gid(rootfs.path(), "1000:+1001"), None);
    }

    #[test]
    fn falls_back_to_uid_without_group_entry() {
        let rootfs = TempRootfs::new();
        rootfs.write_etc("passwd", PASSWD_APP);
        rootfs.write_etc("group", "root:x:0:\n");
        assert_eq!(resolve_uid_gid(rootfs.path(), "app"), Some((1000, 1000)));
    }

    #[test]
    fn unknown_user_is_none() {
        let rootfs = TempRootfs::new();
        rootfs.write_etc("passwd", PASSWD_APP);
        assert_eq!(resolve_uid_gid(rootfs.path(), "ghost"), None);
    }

    #[test]
    fn unknown_group_is_none() {
        let rootfs = TempRootfs::new();
        rootfs.write_etc("passwd", PASSWD_APP);
        rootfs.write_etc("group", "root:x:0:\n");
        assert_eq!(resolve_uid_gid(rootfs.path(), "app:ghosts"), None);
    }

    #[test]
    fn malformed_passwd_does_not_panic() {
        let rootfs = TempRootfs::new();
        rootfs.write_etc(
            "passwd",
            "\nnot-enough-fields\napp:x:not-a-number:1000::/home/app:/bin/sh\n",
        );
        assert_eq!(resolve_uid_gid(rootfs.path(), "app"), None);
    }

    #[test]
    fn missing_passwd_is_none() {
        let rootfs = TempRootfs::new();
        assert_eq!(resolve_uid_gid(rootfs.path(), "app"), None);
    }

    #[test]
    fn rejects_symlinked_passwd_and_etc() {
        let rootfs = TempRootfs::new();
        std::os::unix::fs::symlink("/etc/passwd", rootfs.path().join("etc/passwd"))
            .expect("create symlink");
        assert_eq!(resolve_uid_gid(rootfs.path(), "root"), None);

        let rootfs2 = TempRootfs::new();
        std::fs::remove_dir_all(rootfs2.path().join("etc")).expect("rm etc");
        std::os::unix::fs::symlink("/etc", rootfs2.path().join("etc")).expect("symlink etc");
        assert_eq!(resolve_uid_gid(rootfs2.path(), "root"), None);
    }
}
