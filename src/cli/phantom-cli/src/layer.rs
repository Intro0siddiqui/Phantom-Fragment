//! Per-fragment writable storage.
//!
//! The image rootfs under `~/.phantom/rootfs/<image>` is a shared, read-only
//! lower layer. Every fragment gets its own writable upper layer, mounted as an
//! overlay, so writes never reach the image and never reach another fragment:
//!
//! ```text
//! rootfs/<image>            lower   (shared, never written by a fragment)
//! layers/<id>/upper         upper   (this fragment only)
//! layers/<id>/work          scratch (same filesystem as upper)
//! layers/<id>/merged        the mount the fragment sees as /
//! ```
//!
//! Two kinds of upper exist:
//!
//! * `Tmpfs` — a size-capped tmpfs mounted inside the fragment's mount
//!   namespace. Used for one-shot `phantom run` and the shared warm pool: it is
//!   freed by the kernel when the namespace dies, and cannot fill the host disk.
//! * `Disk` — a directory on the host filesystem. Used for sessions, where the
//!   files must survive detach/attach and pause/unpause.
//!
//! Overlayfs must be mounted after `unshare(CLONE_NEWUSER | CLONE_NEWNS)`, in a
//! mount namespace owned by that user namespace (Linux 5.11+). This module
//! builds every string before the fork so the child performs only syscalls.

use anyhow::{Context, Result};
use nix::fcntl::{OFlag, open};
use nix::mount::{MsFlags, mount};
use nix::sys::stat::Mode;
use std::ffi::{CStr, CString};
use std::fs;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

/// Default cap for a tmpfs upper, in MiB.
pub const DEFAULT_UPPER_SIZE_MB: u64 = 512;

/// Where the writable part of a fragment lives, and what it is stacked on.
#[derive(Debug, Clone)]
pub struct LayerPaths {
    /// Directory that owns upper/work/merged (and the tmpfs mount point).
    pub root: PathBuf,
    /// Image root, shared and treated as read-only.
    pub lower: PathBuf,
    pub upper: PathBuf,
    pub work: PathBuf,
    pub merged: PathBuf,
}

impl LayerPaths {
    pub fn new(root: PathBuf, lower: PathBuf) -> Self {
        Self {
            upper: root.join("upper"),
            work: root.join("work"),
            merged: root.join("merged"),
            root,
            lower,
        }
    }
}

/// What backs the upper layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerKind {
    /// Size-capped tmpfs, mounted by the sandbox child.
    Tmpfs { size_mb: u64 },
    /// Host directory, created by the daemon before the fork.
    Disk,
}

/// Create the directories a layer needs before the sandbox child runs.
///
/// For `Tmpfs` only `root` is created: upper/work/merged are created by the
/// child *after* the tmpfs is mounted, because the parent cannot mount it.
pub fn prepare(root: PathBuf, lower: PathBuf, kind: LayerKind) -> Result<LayerPaths> {
    if let LayerKind::Tmpfs { size_mb: 0 } = kind {
        anyhow::bail!(
            "upper_size_mb must be greater than 0 (Linux tmpfs treats size=0M as unlimited)"
        );
    }
    fs::create_dir_all(&root)
        .with_context(|| format!("Failed to create layer root {}", root.display()))?;
    let paths = LayerPaths::new(root, lower);
    if kind == LayerKind::Disk {
        for dir in [&paths.upper, &paths.work, &paths.merged] {
            fs::create_dir_all(dir)
                .with_context(|| format!("Failed to create layer directory {}", dir.display()))?;
        }
    }
    Ok(paths)
}

/// Remove a layer tree. Mounts are per-namespace, so once the fragment's
/// namespace is gone there is nothing to unmount here.
///
/// The mother can still hold the overlay while the removal is attempted (it
/// sends the final exit status before it exits, and `phantom session kill`
/// removes immediately after signalling). A live overlay pins its upper/work
/// entries, so `remove_dir_all` returns `EBUSY` for a short window; retry
/// instead of leaking the directory.
pub fn remove(root: &Path) {
    use std::os::unix::fs::PermissionsExt;

    // Overlayfs creates its internal `work/work` directory with mode 000 on
    // some kernels and leaves it behind when the mount is torn down. A
    // non-root caller cannot descend into it, so `remove_dir_all` aborts with
    // EACCES instead of deleting the rest of the tree.
    let internal = root.join("work").join("work");
    if let Ok(meta) = fs::symlink_metadata(&internal)
        && !meta.file_type().is_symlink()
    {
        let mut perms: fs::Permissions = meta.permissions();
        perms.set_mode(0o700);
        let _ = fs::set_permissions(&internal, perms);
    }

    const ATTEMPTS: u32 = 20;
    for attempt in 0..ATTEMPTS {
        match fs::remove_dir_all(root) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                if attempt + 1 == ATTEMPTS {
                    log::debug!("Failed to remove layer {}: {}", root.display(), e);
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}

fn sanitize_layer_name(raw: &str) -> String {
    let sanitized = raw
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect::<String>()
        .replace("..", "_");
    if sanitized.is_empty() {
        "_".to_string()
    } else {
        sanitized
    }
}

/// The layer root for a named session.
pub fn session_layer_dir(base: &Path, name: &str) -> PathBuf {
    base.join(format!("session-{}", sanitize_layer_name(name)))
}

/// Legacy layer root for a shared warm pool mother (kept for cleanup).
pub fn pool_layer_dir(base: &Path, image: &str) -> PathBuf {
    base.join(format!("pool-{}", sanitize_layer_name(image)))
}

/// Unique layer root for a single-use warm mother instance.
/// Prefix `warm-<sanitized_image>-` lets `warm remove` sweep any leaked dirs
/// after SIGKILL without needing the daemon ID.
pub fn warm_mother_layer_dir(base: &Path, image: &str, daemon_id: u64, seq: u64) -> PathBuf {
    base.join(format!(
        "warm-{}-{}-{}",
        sanitize_layer_name(image),
        daemon_id,
        seq
    ))
}

/// Remove every `warm-<sanitized_image>-*` directory under `base` plus any
/// legacy `pool-<sanitized_image>` directory.
pub fn remove_warm_mother_layers(base: &Path, image: &str) {
    let prefix = format!("warm-{}-", sanitize_layer_name(image));
    if let Ok(entries) = fs::read_dir(base) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(&prefix) {
                remove(&entry.path());
            }
        }
    }
    remove(&pool_layer_dir(base, image));
}

/// A unique layer root for one cold run.
pub fn run_layer_dir(base: &Path) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    base.join(format!("run-{}-{}", std::process::id(), nanos))
}

/// Remove `run-<pid>-<nanos>` layer directories whose owning CLI pid is
/// gone. A cold run killed with SIGKILL cannot run `LayerGuard`'s Drop, so
/// its layer leaks; the next run sweeps dirs owned by dead pids. A live or
/// reused pid is never touched.
pub fn sweep_stale_run_layers(base: &Path) {
    let Ok(entries) = fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name
            .to_string_lossy()
            .strip_prefix("run-")
            .map(str::to_owned)
        else {
            continue;
        };
        let Some((pid_str, _)) = rest.split_once('-') else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid != std::process::id() && !crate::healthcheck::is_pid_alive(pid) {
            remove(&entry.path());
        }
    }
}

/// Removes a layer tree when it goes out of scope.
pub struct LayerGuard {
    pub paths: LayerPaths,
}

impl Drop for LayerGuard {
    fn drop(&mut self) {
        remove(&self.paths.root);
    }
}

/// Everything the sandbox child needs to mount its layer, built before `fork`.
///
/// No allocation happens while mounting: every path and option string is a
/// `CString` prepared here.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ChildLayer {
    tmpfs_root: Option<CString>,
    tmpfs_opts: CString,
    lower: CString,
    upper: CString,
    work: CString,
    merged: CString,
    overlay_opts: CString,
    overlay_opts_plain: CString,
    read_only: bool,
}

impl ChildLayer {
    /// Build the mount description. `read_only` binds the lower root read-only
    /// instead of stacking an overlay (profiles with `file_write = false`).
    pub fn new(paths: &LayerPaths, kind: LayerKind, read_only: bool) -> Result<Self> {
        let cstr = |p: &Path| {
            CString::new(p.to_string_lossy().as_bytes()).context("layer path contains a NUL byte")
        };
        let check_overlay_path = |p: &Path, label: &str| -> Result<()> {
            let s = p.to_string_lossy();
            if s.contains(',') || s.contains(':') {
                anyhow::bail!(
                    "layer {} path '{}' contains ',' or ':' which is invalid in overlayfs options",
                    label,
                    s
                );
            }
            Ok(())
        };
        check_overlay_path(&paths.lower, "lower")?;
        check_overlay_path(&paths.upper, "upper")?;
        check_overlay_path(&paths.work, "work")?;
        let (tmpfs_root, tmpfs_opts) = match kind {
            LayerKind::Tmpfs { size_mb: 0 } => {
                anyhow::bail!(
                    "upper_size_mb must be greater than 0 (Linux tmpfs treats size=0M as unlimited)"
                );
            }
            LayerKind::Tmpfs { size_mb } => (
                Some(cstr(&paths.root)?),
                CString::new(format!("size={}M,mode=0755", size_mb))
                    .expect("generated tmpfs options cannot contain a NUL byte"),
            ),
            LayerKind::Disk => (None, CString::new("").expect("empty string")),
        };
        let overlay_opts = CString::new(format!(
            "lowerdir={},upperdir={},workdir={},userxattr",
            paths.lower.display(),
            paths.upper.display(),
            paths.work.display()
        ))
        .expect("generated overlay options cannot contain a NUL byte");
        // Kernels before the userxattr default reject the option in a user
        // namespace; retrying without it costs one syscall and widens support.
        let overlay_opts_plain = CString::new(format!(
            "lowerdir={},upperdir={},workdir={}",
            paths.lower.display(),
            paths.upper.display(),
            paths.work.display()
        ))
        .expect("generated overlay options cannot contain a NUL byte");

        Ok(Self {
            tmpfs_root,
            tmpfs_opts,
            lower: cstr(&paths.lower)?,
            upper: cstr(&paths.upper)?,
            work: cstr(&paths.work)?,
            merged: cstr(&paths.merged)?,
            overlay_opts,
            overlay_opts_plain,
            read_only,
        })
    }

    pub fn merged(&self) -> &CStr {
        &self.merged
    }

    /// Mount the layer. Must run inside the fragment's user+mount namespaces.
    ///
    /// Returns a static step name on failure; the caller decides whether the
    /// failure is fallback-worthy (it is not: a fallback would run without
    /// per-fragment storage).
    pub fn mount_child(&self) -> Result<(), &'static str> {
        if let Some(root) = &self.tmpfs_root {
            if mount(
                Some(c"tmpfs"),
                root.as_c_str(),
                Some(c"tmpfs"),
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Some(self.tmpfs_opts.as_c_str()),
            )
            .is_err()
            {
                return Err("mount layer tmpfs");
            }
            for dir in [&self.upper, &self.work, &self.merged] {
                let _ = nix::unistd::mkdir(dir.as_c_str(), Mode::from_bits_truncate(0o755));
            }
        }

        if self.read_only {
            if mount(
                Some(self.lower.as_c_str()),
                self.merged.as_c_str(),
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            )
            .is_err()
            {
                return Err("bind layer lower");
            }
            return self.seal_read_only();
        }

        let mounted = mount(
            Some(c"overlay"),
            self.merged.as_c_str(),
            Some(c"overlay"),
            MsFlags::empty(),
            Some(self.overlay_opts.as_c_str()),
        );
        if mounted.is_err()
            && mount(
                Some(c"overlay"),
                self.merged.as_c_str(),
                Some(c"overlay"),
                MsFlags::empty(),
                Some(self.overlay_opts_plain.as_c_str()),
            )
            .is_err()
        {
            return Err("mount layer overlay");
        }
        Ok(())
    }

    /// Turn the read-only bind into an actual read-only mount.
    ///
    /// Called after the mount points and `/etc/resolv.conf` target have been
    /// created, because those need a writable bind first.
    ///
    /// `mount_setattr(2)` is used first: a classic
    /// `mount(MS_REMOUNT|MS_BIND|MS_RDONLY)` on a bind of a filesystem owned by
    /// the initial user namespace returns `EPERM` once the caller is in a
    /// nested user namespace with a non-root mapping. `mount_setattr` changes
    /// the per-mount attribute instead and is permitted for the owner of the
    /// mount namespace. The classic remount stays as a fallback for kernels
    /// before 5.12.
    pub fn seal_read_only(&self) -> Result<(), &'static str> {
        if !self.read_only {
            return Ok(());
        }

        let merged_fd = open(
            self.merged.as_c_str(),
            OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| "open layer mount point")?;

        let rc = kernel_rs::mount_setattr_rdonly(merged_fd.as_raw_fd());
        drop(merged_fd);
        if rc.is_ok() {
            return Ok(());
        }

        if mount(
            None::<&str>,
            self.merged.as_c_str(),
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
            None::<&str>,
        )
        .is_err()
        {
            return Err("remount layer read-only");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_layer_prepares_all_directories() {
        let dir = std::env::temp_dir().join(format!("phantom-layer-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let paths = prepare(dir.join("layers"), PathBuf::from("/lower"), LayerKind::Disk).unwrap();
        assert!(paths.upper.is_dir());
        assert!(paths.work.is_dir());
        assert!(paths.merged.is_dir());
        remove(&paths.root);
        assert!(!paths.root.exists());
    }

    #[test]
    fn tmpfs_layer_leaves_children_to_the_child() {
        let dir = std::env::temp_dir().join(format!("phantom-layer-tmpfs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let paths = prepare(
            dir.clone(),
            PathBuf::from("/lower"),
            LayerKind::Tmpfs { size_mb: 64 },
        )
        .unwrap();
        assert!(paths.root.is_dir());
        assert!(!paths.upper.exists());
        assert!(!paths.merged.exists());
        remove(&paths.root);
    }

    #[test]
    fn overlay_options_name_every_layer() {
        let dir = std::env::temp_dir().join(format!("phantom-layer-opts-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let paths = prepare(dir.clone(), PathBuf::from("/img"), LayerKind::Disk).unwrap();
        let child = ChildLayer::new(&paths, LayerKind::Disk, false).unwrap();
        let opts = child.overlay_opts.to_string_lossy().into_owned();
        assert!(opts.contains("lowerdir=/img"), "{}", opts);
        assert!(opts.contains("upperdir=/"), "{}", opts);
        assert!(opts.contains("userxattr"), "{}", opts);
        remove(&paths.root);
    }

    #[test]
    fn session_and_run_layers_are_distinct_paths() {
        let base = Path::new("/layers");
        let a = session_layer_dir(base, "alpha");
        let b = session_layer_dir(base, "beta");
        let r = run_layer_dir(base);
        assert_ne!(a, b);
        assert_ne!(a, r);
        assert!(a.ends_with("layers/session-alpha"));
        assert_eq!(r.parent(), Some(Path::new("/layers")));
        assert!(r.file_name().unwrap().to_string_lossy().starts_with("run-"));
    }

    #[test]
    fn sweep_removes_only_dead_pid_run_layers() {
        let dir = std::env::temp_dir().join(format!("phantom-layer-sweep-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Dead pid (far above pid_max on any sane host): swept.
        let dead = dir.join("run-99999999-1");
        fs::create_dir_all(&dead).unwrap();
        // Own pid: never swept.
        let alive = dir.join(format!("run-{}-1", std::process::id()));
        fs::create_dir_all(&alive).unwrap();
        // Non-run dirs: untouched.
        let other = dir.join("session-keep");
        fs::create_dir_all(&other).unwrap();

        sweep_stale_run_layers(&dir);

        assert!(!dead.exists());
        assert!(alive.exists());
        assert!(other.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
