//! Safe-Rust `--volume src:dst[:ro|:rw]` parser and bind-mount helper.

use anyhow::{Context, Result, bail};
use nix::fcntl::{OFlag, open, openat};
use nix::mount::{MsFlags, mount};
use nix::sys::stat::{Mode, SFlag, fstat, mkdirat};
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::os::fd::AsRawFd;
use std::path::{Component, Path, PathBuf};

/// Parsed volume mount specification resolved on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMount {
    /// Resolved host source path (file or directory).
    pub source: PathBuf,
    /// Absolute destination path inside the fragment rootfs.
    pub target: PathBuf,
    /// True when mounted with `:ro`.
    pub read_only: bool,
    /// Named volume identifier (`None` for host bind mounts).
    pub volume_name: Option<String>,
}

/// Pre-fork `CString` form suitable for calling inside the reaper/mother before `chroot`.
///
/// Stores `merged_root` and individual validated normal path components so
/// `mount_and_seal_binds` can walk every component with `openat(..., O_NOFOLLOW)`
/// without allocating after `fork(2)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChildBindMount {
    pub source: CString,
    pub merged_root: CString,
    pub target_components: Vec<CString>,
    pub target_is_dir: bool,
    pub read_only: bool,
    pub is_named_volume: bool,
}

impl VolumeMount {
    /// Converts this mount into pre-allocated `CString`s rooted at `merged_root`.
    pub fn to_child_bind(&self, merged_root: &Path) -> Result<ChildBindMount> {
        let mut target_components = Vec::new();
        for comp in self.target.components() {
            match comp {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(seg) => {
                    let s = CString::new(seg.as_encoded_bytes())
                        .context("volume target component contains NUL byte")?;
                    target_components.push(s);
                }
                Component::ParentDir | Component::Prefix(_) => {
                    bail!(
                        "volume target '{}' contains invalid path component",
                        self.target.display()
                    );
                }
            }
        }
        if target_components.is_empty() {
            bail!("volume target must not be '/'");
        }
        let target_is_dir = self.source.is_dir();
        Ok(ChildBindMount {
            source: CString::new(self.source.to_string_lossy().as_bytes())
                .context("volume source contains NUL byte")?,
            merged_root: CString::new(merged_root.to_string_lossy().as_bytes())
                .context("merged_root contains NUL byte")?,
            target_components,
            target_is_dir,
            read_only: self.read_only,
            is_named_volume: self.volume_name.is_some(),
        })
    }
}

/// Parses `src:dst[:ro|:rw]`, distinguishing host paths (`/`, `./`, `../`, `~`)
/// from named volumes stored under `volumes_dir/<name>`.
pub fn parse_volume_spec(raw: &str, volumes_dir: &Path) -> Result<VolumeMount> {
    if raw.contains('\0') {
        bail!("volume spec must not contain NUL bytes");
    }
    let parts: Vec<&str> = raw.splitn(4, ':').collect();
    if parts.len() < 2 || parts.len() > 3 {
        bail!("invalid volume spec '{raw}': expected src:dst[:ro|:rw]");
    }
    let src = parts[0];
    let dst = parts[1];
    if src.is_empty() || dst.is_empty() {
        bail!("invalid volume spec '{raw}': source and destination must be non-empty");
    }

    let read_only = match parts.get(2).copied() {
        None | Some("rw") => false,
        Some("ro") => true,
        Some(other) => bail!("invalid volume mode '{other}': expected 'ro' or 'rw'"),
    };

    let target = PathBuf::from(dst);
    if !target.is_absolute() {
        bail!("volume destination '{dst}' must be an absolute path");
    }
    if target == Path::new("/") {
        bail!("volume destination must not be '/'");
    }
    if target.components().any(|c| c == Component::ParentDir) {
        bail!("volume destination '{dst}' must not contain '..'");
    }

    let is_host_path = src.starts_with('/')
        || src.starts_with("./")
        || src == "."
        || src.starts_with("../")
        || src == "~"
        || src.starts_with("~/");

    if is_host_path {
        let expanded = if src == "~" {
            let home = std::env::var_os("HOME").context("HOME not set for '~' volume path")?;
            PathBuf::from(home)
        } else if let Some(rest) = src.strip_prefix("~/") {
            let home = std::env::var_os("HOME").context("HOME not set for '~/' volume path")?;
            PathBuf::from(home).join(rest)
        } else {
            PathBuf::from(src)
        };
        let canonical = std::fs::canonicalize(&expanded)
            .with_context(|| format!("volume source '{}' does not exist", expanded.display()))?;
        Ok(VolumeMount {
            source: canonical,
            target,
            read_only,
            volume_name: None,
        })
    } else {
        crate::commands::volume::validate_volume_name(src)?;
        let vol_path = volumes_dir.join(src);
        let meta = std::fs::symlink_metadata(&vol_path).with_context(|| {
            format!(
                "named volume '{src}' not found at {} (create it with `phantom volume create {src}`)",
                vol_path.display()
            )
        })?;
        if meta.file_type().is_symlink() {
            bail!("named volume '{src}' must not be a symlink");
        }
        if !meta.file_type().is_dir() {
            bail!("named volume '{src}' must be a directory");
        }
        let canon_volumes_dir = std::fs::canonicalize(volumes_dir).with_context(|| {
            format!(
                "volumes directory '{}' does not exist",
                volumes_dir.display()
            )
        })?;
        let canon_vol_path = std::fs::canonicalize(&vol_path).with_context(|| {
            format!(
                "named volume '{src}' not found at {} (create it with `phantom volume create {src}`)",
                vol_path.display()
            )
        })?;
        if !canon_vol_path.starts_with(&canon_volumes_dir) || canon_vol_path == canon_volumes_dir {
            bail!(
                "named volume '{src}' resolves outside volumes directory '{}'",
                canon_volumes_dir.display()
            );
        }
        Ok(VolumeMount {
            source: canon_vol_path,
            target,
            read_only,
            volume_name: Some(src.to_string()),
        })
    }
}

/// Re-validates a `VolumeMount` received over an IPC boundary (such as
/// `PHANTOM_VOLUMES`) so the warm daemon never trusts unvalidated client JSON.
pub fn revalidate_volume_mount(vol: &VolumeMount, volumes_dir: &Path) -> Result<VolumeMount> {
    if vol.target.to_string_lossy().contains('\0') || vol.source.to_string_lossy().contains('\0') {
        bail!("volume mount paths must not contain NUL bytes");
    }
    if !vol.target.is_absolute() {
        bail!(
            "volume destination '{}' must be an absolute path",
            vol.target.display()
        );
    }
    if vol.target == Path::new("/") {
        bail!("volume destination must not be '/'");
    }
    if vol.target.components().any(|c| c == Component::ParentDir) {
        bail!(
            "volume destination '{}' must not contain '..'",
            vol.target.display()
        );
    }

    if let Some(ref name) = vol.volume_name {
        crate::commands::volume::validate_volume_name(name)?;
        let vol_path = volumes_dir.join(name);
        let meta = std::fs::symlink_metadata(&vol_path).with_context(|| {
            format!("named volume '{name}' not found at {}", vol_path.display())
        })?;
        if meta.file_type().is_symlink() {
            bail!("named volume '{name}' must not be a symlink");
        }
        if !meta.file_type().is_dir() {
            bail!("named volume '{name}' must be a directory");
        }
        let canon_volumes_dir = std::fs::canonicalize(volumes_dir).with_context(|| {
            format!(
                "volumes directory '{}' does not exist",
                volumes_dir.display()
            )
        })?;
        let canonical = std::fs::canonicalize(&vol_path)
            .with_context(|| format!("failed to resolve named volume '{name}'"))?;
        if !canonical.starts_with(&canon_volumes_dir) || canonical == canon_volumes_dir {
            bail!("named volume '{name}' escapes volumes directory");
        }
        Ok(VolumeMount {
            source: canonical,
            target: vol.target.clone(),
            read_only: vol.read_only,
            volume_name: Some(name.clone()),
        })
    } else {
        if !vol.source.is_absolute() {
            bail!(
                "volume source '{}' must be an absolute path",
                vol.source.display()
            );
        }
        let canonical = std::fs::canonicalize(&vol.source)
            .with_context(|| format!("volume source '{}' does not exist", vol.source.display()))?;
        Ok(VolumeMount {
            source: canonical,
            target: vol.target.clone(),
            read_only: vol.read_only,
            volume_name: None,
        })
    }
}

/// Format `/proc/self/fd/<fd>\0` into a stack buffer (zero heap allocation,
/// async-signal-safe).
fn format_proc_fd(fd: i32, buf: &mut [u8; 48]) -> Result<&CStr, &'static str> {
    if fd < 0 {
        return Err("invalid mount target fd");
    }
    const PREFIX: &[u8] = b"/proc/self/fd/";
    buf[..PREFIX.len()].copy_from_slice(PREFIX);
    let mut digits = [0u8; 16];
    let mut n = fd as u32;
    let mut dlen = 0usize;
    if n == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while n > 0 {
            digits[dlen] = b'0' + (n % 10) as u8;
            n /= 10;
            dlen += 1;
        }
    }
    let mut pos = PREFIX.len();
    for i in (0..dlen).rev() {
        buf[pos] = digits[i];
        pos += 1;
    }
    buf[pos] = 0;
    CStr::from_bytes_with_nul(&buf[..=pos]).map_err(|_| "format /proc/self/fd path")
}

/// Applies bind mounts and optional read-only sealing on the host-side `merged`
/// rootfs *before* `chroot_chdir`. Walks every target component relative to
/// `merged_root` with `O_NOFOLLOW` so symlinks inside an untrusted image layer
/// cannot redirect directory creation or bind mounts onto host paths.
pub fn mount_and_seal_binds(binds: &[ChildBindMount]) -> Result<(), &'static str> {
    for b in binds {
        let Some((leaf, parents)) = b.target_components.split_last() else {
            return Err("empty volume target");
        };

        let mut dir_fd = open(
            b.merged_root.as_c_str(),
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| "open merged_root for volume")?;

        for comp in parents {
            if let Err(e) = mkdirat(&dir_fd, comp.as_c_str(), Mode::from_bits_truncate(0o755))
                && e != nix::errno::Errno::EEXIST
            {
                return Err("mkdir volume parent");
            }
            dir_fd = openat(
                &dir_fd,
                comp.as_c_str(),
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| "open volume parent (symlink or non-dir)")?;
        }

        let target_fd = if b.target_is_dir {
            if let Err(e) = mkdirat(&dir_fd, leaf.as_c_str(), Mode::from_bits_truncate(0o755))
                && e != nix::errno::Errno::EEXIST
            {
                return Err("mkdir volume target");
            }
            openat(
                &dir_fd,
                leaf.as_c_str(),
                OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| "open volume dir target (symlink or non-dir)")?
        } else {
            // Create regular file if absent using O_EXCL so we never block on a
            // pre-existing FIFO or open a device node for write before fstat.
            let target_path_fd = match openat(
                &dir_fd,
                leaf.as_c_str(),
                OFlag::O_CREAT
                    | OFlag::O_EXCL
                    | OFlag::O_WRONLY
                    | OFlag::O_NOFOLLOW
                    | OFlag::O_CLOEXEC,
                Mode::from_bits_truncate(0o644),
            ) {
                Ok(fd) => {
                    drop(fd);
                    openat(
                        &dir_fd,
                        leaf.as_c_str(),
                        OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|_| "open volume file target")?
                }
                Err(nix::errno::Errno::EEXIST) => openat(
                    &dir_fd,
                    leaf.as_c_str(),
                    OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| "open volume file target (symlink or error)")?,
                Err(_) => return Err("create volume file target (symlink or error)"),
            };
            let st = fstat(&target_path_fd).map_err(|_| "stat volume file target")?;
            if SFlag::from_bits_truncate(st.st_mode) != SFlag::S_IFREG {
                return Err("volume file target is not a regular file");
            }
            target_path_fd
        };

        let source_fd = if b.is_named_volume {
            Some(
                open(
                    b.source.as_c_str(),
                    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| "open named volume source (symlink or non-dir)")?,
            )
        } else {
            None
        };

        let mut proc_src_buf = [0u8; 48];
        let mount_source = match source_fd.as_ref() {
            Some(fd) => format_proc_fd(fd.as_raw_fd(), &mut proc_src_buf)?,
            None => b.source.as_c_str(),
        };

        let mut proc_buf = [0u8; 48];
        let proc_target = format_proc_fd(target_fd.as_raw_fd(), &mut proc_buf)?;
        mount(
            Some(mount_source),
            proc_target,
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            None::<&str>,
        )
        .map_err(|_| "bind mount volume")?;
        drop(source_fd);
        drop(target_fd);

        if b.read_only {
            // Re-open the mountpoint through `dir_fd` to obtain an FD on the
            // newly attached vfsmount rather than the covered directory.
            let oflags = OFlag::O_PATH
                | OFlag::O_NOFOLLOW
                | OFlag::O_CLOEXEC
                | if b.target_is_dir {
                    OFlag::O_DIRECTORY
                } else {
                    OFlag::empty()
                };
            let mounted_fd = openat(&dir_fd, leaf.as_c_str(), oflags, Mode::empty())
                .map_err(|_| "reopen mounted volume for read-only seal")?;
            let sealed = kernel_rs::mount_setattr_rdonly(mounted_fd.as_raw_fd()).is_ok();
            if !sealed {
                let mut remount_buf = [0u8; 48];
                let remount_target = format_proc_fd(mounted_fd.as_raw_fd(), &mut remount_buf)?;
                mount(
                    None::<&str>,
                    remount_target,
                    None::<&str>,
                    MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY | MsFlags::MS_REC,
                    None::<&str>,
                )
                .map_err(|_| "remount volume read-only")?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_host_and_named_volumes() {
        let tmp = tempfile::tempdir().unwrap();
        let host_dir = tmp.path().join("hostdata");
        std::fs::create_dir(&host_dir).unwrap();
        let vols_dir = tmp.path().join("volumes");
        std::fs::create_dir_all(vols_dir.join("appdata")).unwrap();

        let spec = format!("{}:/data:ro", host_dir.display());
        let m = parse_volume_spec(&spec, &vols_dir).unwrap();
        assert_eq!(m.source, std::fs::canonicalize(&host_dir).unwrap());
        assert_eq!(m.target, PathBuf::from("/data"));
        assert!(m.read_only);
        assert_eq!(m.volume_name, None);

        let nm = parse_volume_spec("appdata:/var/lib/app", &vols_dir).unwrap();
        assert_eq!(
            nm.source,
            std::fs::canonicalize(vols_dir.join("appdata")).unwrap()
        );
        assert_eq!(nm.target, PathBuf::from("/var/lib/app"));
        assert!(!nm.read_only);
        assert_eq!(nm.volume_name.as_deref(), Some("appdata"));
    }

    #[test]
    fn rejects_invalid_volume_specs() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(parse_volume_spec("/tmp:relative", tmp.path()).is_err());
        assert!(parse_volume_spec("/tmp:/", tmp.path()).is_err());
        assert!(parse_volume_spec("/tmp:/a/../b", tmp.path()).is_err());
        assert!(parse_volume_spec("/tmp:/data:exec", tmp.path()).is_err());
        assert!(parse_volume_spec("missing:/data", tmp.path()).is_err());
    }

    #[test]
    fn rejects_symlink_named_volume_parse_and_mount() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let vols_dir = tmp.path().join("volumes");
        std::fs::create_dir(&vols_dir).unwrap();
        let link_vol = vols_dir.join("evil");
        std::os::unix::fs::symlink(&outside, &link_vol).unwrap();

        assert!(parse_volume_spec("evil:/data", &vols_dir).is_err());

        let merged = tmp.path().join("merged");
        std::fs::create_dir(&merged).unwrap();
        let m = VolumeMount {
            source: link_vol,
            target: PathBuf::from("/data"),
            read_only: false,
            volume_name: Some("evil".to_string()),
        };
        let bind = m.to_child_bind(&merged).unwrap();
        assert!(bind.is_named_volume);
        assert_eq!(
            mount_and_seal_binds(&[bind]),
            Err("open named volume source (symlink or non-dir)")
        );
    }

    #[test]
    fn mount_and_seal_rejects_symlink_in_merged_root() {
        let tmp = tempfile::tempdir().unwrap();
        let merged = tmp.path().join("merged");
        std::fs::create_dir(&merged).unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir(&src).unwrap();
        std::os::unix::fs::symlink("/tmp", merged.join("escape")).unwrap();

        let m = VolumeMount {
            source: src,
            target: PathBuf::from("/escape/sub"),
            read_only: false,
            volume_name: None,
        };
        let bind = m.to_child_bind(&merged).unwrap();
        assert!(mount_and_seal_binds(&[bind]).is_err());
    }
}
