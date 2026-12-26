//! Safe-Rust `--device host_path[:container_path][:r|w|rw|rm|rwm|m]` parser and bind-mount helper.

use anyhow::{Context, Result, bail};
use nix::fcntl::{OFlag, open, openat};
use nix::mount::{MsFlags, mount};
use nix::sys::stat::{Mode, mkdirat};
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileTypeExt;
use std::path::{Component, Path, PathBuf};

/// Parsed host device passthrough specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceMount {
    /// Canonicalized host device node path (verified under `/dev/` and char/block device).
    pub host_path: PathBuf,
    /// Absolute destination path inside the fragment rootfs (typically `/dev/...`).
    pub container_path: PathBuf,
    /// True when write access is not requested (e.g. `:r` or `:rm`).
    pub read_only: bool,
}

/// Pre-fork `CString` form suitable for mounting inside the cold sandbox child before `chroot`.
#[derive(Debug, Clone)]
pub struct ChildDeviceBind {
    pub source: CString,
    pub merged_root: CString,
    pub target_components: Vec<CString>,
    pub read_only: bool,
}

impl DeviceMount {
    /// Converts this device mount into pre-allocated `CString`s rooted at `merged_root`.
    pub fn to_child_bind(&self, merged_root: &Path) -> Result<ChildDeviceBind> {
        let mut target_components = Vec::new();
        for comp in self.container_path.components() {
            match comp {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(seg) => {
                    let s = CString::new(seg.as_encoded_bytes())
                        .context("device target component contains NUL byte")?;
                    target_components.push(s);
                }
                Component::ParentDir | Component::Prefix(_) => {
                    bail!(
                        "device target '{}' contains invalid path component",
                        self.container_path.display()
                    );
                }
            }
        }
        if target_components.is_empty() {
            bail!("device target must not be '/'");
        }
        Ok(ChildDeviceBind {
            source: CString::new(self.host_path.to_string_lossy().as_bytes())
                .context("device host path contains NUL byte")?,
            merged_root: CString::new(merged_root.to_string_lossy().as_bytes())
                .context("merged_root contains NUL byte")?,
            target_components,
            read_only: self.read_only,
        })
    }
}

fn is_valid_device_perms(s: &str) -> bool {
    !s.is_empty() && s.len() <= 3 && s.chars().all(|c| matches!(c, 'r' | 'w' | 'm'))
}

/// Parses `host_path[:container_path][:perms]` and validates that `host_path`
/// resolves to a real character or block device under `/dev/`.
pub fn parse_device_spec(raw: &str) -> Result<DeviceMount> {
    if raw.contains('\0') {
        bail!("device spec must not contain NUL bytes");
    }
    let parts: Vec<&str> = raw.splitn(4, ':').collect();
    if parts.is_empty() || parts.len() > 3 {
        bail!("invalid device spec '{raw}': expected host_path[:container_path][:rwm]");
    }

    let host_raw = parts[0].trim();
    if host_raw.is_empty() {
        bail!("invalid device spec '{raw}': host path must be non-empty");
    }

    let (container_raw, perms) = match parts.len() {
        1 => (host_raw, "rwm"),
        2 => {
            let second = parts[1].trim();
            if is_valid_device_perms(second) && !second.starts_with('/') {
                (host_raw, second)
            } else {
                (second, "rwm")
            }
        }
        3 => (parts[1].trim(), parts[2].trim()),
        _ => unreachable!(),
    };

    if !is_valid_device_perms(perms) {
        bail!("invalid device permissions '{perms}': expected combination of r, w, m");
    }

    let read_only = !perms.contains('w');
    validate_and_build_device_mount(Path::new(host_raw), Path::new(container_raw), read_only)
}

/// Validates a host device path and destination path, ensuring `host_path`
/// canonicalizes inside `/dev/` and is a character or block device.
pub fn validate_and_build_device_mount(
    host_path: &Path,
    container_path: &Path,
    read_only: bool,
) -> Result<DeviceMount> {
    if !host_path.is_absolute() {
        bail!(
            "device host path '{}' must be an absolute path under /dev/",
            host_path.display()
        );
    }
    if host_path.components().any(|c| c == Component::ParentDir) {
        bail!(
            "device host path '{}' must not contain '..'",
            host_path.display()
        );
    }
    if !container_path.is_absolute() {
        bail!(
            "device destination '{}' must be an absolute path",
            container_path.display()
        );
    }
    if container_path == Path::new("/") {
        bail!("device destination must not be '/'");
    }
    if container_path
        .components()
        .any(|c| c == Component::ParentDir)
    {
        bail!(
            "device destination '{}' must not contain '..'",
            container_path.display()
        );
    }

    let canonical = std::fs::canonicalize(host_path)
        .with_context(|| format!("device '{}' does not exist", host_path.display()))?;
    if !canonical.starts_with("/dev/") {
        bail!(
            "device '{}' resolves outside /dev/ ({})",
            host_path.display(),
            canonical.display()
        );
    }

    let meta = std::fs::metadata(&canonical)
        .with_context(|| format!("failed to stat device '{}'", canonical.display()))?;
    let ft = meta.file_type();
    if !ft.is_char_device() && !ft.is_block_device() {
        bail!(
            "path '{}' is not a character or block device",
            canonical.display()
        );
    }

    Ok(DeviceMount {
        host_path: canonical,
        container_path: container_path.to_path_buf(),
        read_only,
    })
}

/// Bind-mounts validated device nodes inside `merged_root` using `O_NOFOLLOW`
/// component walks so symlinks inside the container rootfs cannot redirect mounts.
pub fn mount_and_seal_devices(devices: &[ChildDeviceBind]) -> Result<(), &'static str> {
    for dev in devices {
        let mut dir_fd = open(
            dev.merged_root.as_c_str(),
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| "open merged_root for device")?;

        let (leaf, parents) = dev
            .target_components
            .split_last()
            .ok_or("empty device target")?;

        for seg in parents {
            if let Err(e) = mkdirat(&dir_fd, seg.as_c_str(), Mode::from_bits_truncate(0o755))
                && e != nix::errno::Errno::EEXIST
            {
                return Err("mkdir device parent");
            }
            dir_fd = openat(
                &dir_fd,
                seg.as_c_str(),
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| "traverse device parent")?;
        }

        let target_fd = openat(
            &dir_fd,
            leaf.as_c_str(),
            OFlag::O_CREAT
                | OFlag::O_WRONLY
                | OFlag::O_NOFOLLOW
                | OFlag::O_CLOEXEC
                | OFlag::O_NONBLOCK,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|_| "create device mountpoint")?;
        let st = nix::sys::stat::fstat(&target_fd).map_err(|_| "fstat device mountpoint")?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err("device mountpoint is not a regular file");
        }

        let mut proc_buf = [0u8; 48];
        let proc_cstr = format_proc_fd(target_fd.as_raw_fd(), &mut proc_buf)?;

        mount(
            Some(dev.source.as_c_str()),
            proc_cstr,
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .map_err(|_| "bind mount device")?;
        drop(target_fd);

        if dev.read_only {
            let mounted_fd = openat(
                &dir_fd,
                leaf.as_c_str(),
                OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| "reopen mounted device for read-only seal")?;
            let sealed = kernel_rs::mount_setattr_rdonly(mounted_fd.as_raw_fd()).is_ok();
            if !sealed {
                let mut remount_buf = [0u8; 48];
                let remount_target = format_proc_fd(mounted_fd.as_raw_fd(), &mut remount_buf)?;
                mount(
                    None::<&str>,
                    remount_target,
                    None::<&str>,
                    MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
                    None::<&str>,
                )
                .map_err(|_| "remount device read-only")?;
            }
        }
    }
    Ok(())
}

fn format_proc_fd(fd: i32, buf: &mut [u8; 48]) -> Result<&CStr, &'static str> {
    use std::io::Write;
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    write!(cursor, "/proc/self/fd/{fd}\0").map_err(|_| "format proc fd")?;
    let len = cursor.position() as usize;
    CStr::from_bytes_with_nul(&buf[..len]).map_err(|_| "proc fd cstr")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_dev_null_modes() {
        let rw = parse_device_spec("/dev/null").unwrap();
        assert_eq!(rw.host_path, PathBuf::from("/dev/null"));
        assert_eq!(rw.container_path, PathBuf::from("/dev/null"));
        assert!(!rw.read_only);

        let ro = parse_device_spec("/dev/null:r").unwrap();
        assert_eq!(ro.container_path, PathBuf::from("/dev/null"));
        assert!(ro.read_only);

        let mapped = parse_device_spec("/dev/null:/dev/custom-null:rm").unwrap();
        assert_eq!(mapped.container_path, PathBuf::from("/dev/custom-null"));
        assert!(mapped.read_only);
    }

    #[test]
    fn rejects_non_device_traversal_and_bad_perms() {
        assert!(parse_device_spec("/etc/hosts").is_err());
        assert!(parse_device_spec("/dev/../etc/hosts").is_err());
        assert!(parse_device_spec("dev/null").is_err());
        assert!(parse_device_spec("/dev/null:/dev/x:xyz").is_err());
        assert!(parse_device_spec("/dev/null:/").is_err());
        assert!(parse_device_spec("/dev/null:/dev/../escape").is_err());
        assert!(parse_device_spec("/dev/null\0").is_err());
    }
}
