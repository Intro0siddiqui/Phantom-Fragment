//! Safe-Rust `--volume src:dst[:ro|:rw]` parser and bind-mount helper.

use anyhow::{Context, Result, bail};
use nix::fcntl::{OFlag, open};
use nix::mount::{MsFlags, mount};
use nix::sys::stat::Mode;
use nix::unistd::mkdir;
use serde::{Deserialize, Serialize};
use std::ffi::CString;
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
#[derive(Debug, Clone)]
pub struct ChildBindMount {
    pub source: CString,
    pub target: CString,
    pub target_is_dir: bool,
    pub read_only: bool,
}

impl VolumeMount {
    /// Converts this mount into pre-allocated `CString`s rooted at `merged_root`.
    pub fn to_child_bind(&self, merged_root: &Path) -> Result<ChildBindMount> {
        let rel = self.target.strip_prefix("/").unwrap_or(&self.target);
        let host_target = merged_root.join(rel);
        let target_is_dir = self.source.is_dir();
        Ok(ChildBindMount {
            source: CString::new(self.source.to_string_lossy().as_bytes())
                .context("volume source contains NUL byte")?,
            target: CString::new(host_target.to_string_lossy().as_bytes())
                .context("volume target contains NUL byte")?,
            target_is_dir,
            read_only: self.read_only,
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
        Ok(VolumeMount {
            source: vol_path,
            target,
            read_only,
            volume_name: Some(src.to_string()),
        })
    }
}

/// Applies bind mounts and optional read-only sealing on the host-side `merged`
/// rootfs *before* `chroot_chdir`. Uses `mount_setattr_rdonly` first (works
/// inside unprivileged nested user namespaces on Linux 5.12+), falling back to
/// `MS_BIND | MS_REMOUNT | MS_RDONLY`.
pub fn mount_and_seal_binds(binds: &[ChildBindMount]) -> Result<(), &'static str> {
    for b in binds {
        if b.target_is_dir {
            if let Err(e) = mkdir(b.target.as_c_str(), Mode::from_bits_truncate(0o755))
                && e != nix::errno::Errno::EEXIST
            {
                return Err("mkdir volume target");
            }
        } else {
            match open(
                b.target.as_c_str(),
                OFlag::O_CREAT | OFlag::O_WRONLY | OFlag::O_CLOEXEC,
                Mode::from_bits_truncate(0o644),
            ) {
                Ok(fd) => drop(fd),
                Err(_) => return Err("create volume file target"),
            }
        }

        mount(
            Some(b.source.as_c_str()),
            b.target.as_c_str(),
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            None::<&str>,
        )
        .map_err(|_| "bind mount volume")?;

        if b.read_only {
            let oflags = OFlag::O_PATH
                | OFlag::O_CLOEXEC
                | if b.target_is_dir {
                    OFlag::O_DIRECTORY
                } else {
                    OFlag::empty()
                };
            let sealed = match open(b.target.as_c_str(), oflags, Mode::empty()) {
                Ok(fd) => kernel_rs::mount_setattr_rdonly(fd.as_raw_fd()).is_ok(),
                Err(_) => false,
            };
            if !sealed {
                mount(
                    None::<&str>,
                    b.target.as_c_str(),
                    None::<&str>,
                    MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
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
        assert_eq!(nm.source, vols_dir.join("appdata"));
        assert_eq!(nm.target, PathBuf::from("/var/lib/app"));
        assert!(!nm.read_only);
        assert_eq!(nm.volume_name.as_deref(), Some("appdata"));

        assert!(parse_volume_spec("appdata:/:ro", &vols_dir).is_err());
        assert!(parse_volume_spec("appdata:/a/../b", &vols_dir).is_err());
        assert!(parse_volume_spec("appdata:/data:exec", &vols_dir).is_err());
        assert!(parse_volume_spec("bad/name:/data", &vols_dir).is_err());
        assert!(parse_volume_spec("missing:/data", &vols_dir).is_err());
    }
}
