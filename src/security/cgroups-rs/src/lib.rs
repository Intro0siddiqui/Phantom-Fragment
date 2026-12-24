//! Cgroup Management for Phantom Fragment
//!
//! This crate provides cgroup v2 resource management.
//! Note: Interactive prompts have been moved to the CLI layer for unified permission handling.
#![deny(unsafe_code)]

use nix::unistd::{getgid, getuid};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use thiserror::Error;

#[derive(Debug, Clone, Default)]
pub struct IoLimits {
    pub read_bps: Option<u64>,
    pub write_bps: Option<u64>,
    pub read_iops: Option<u64>,
    pub write_iops: Option<u64>,
}

#[derive(Error, Debug)]
pub enum CgroupError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid path")]
    InvalidPath,
    #[error("Parse error: {0}")]
    ParseInt(#[from] std::num::ParseIntError),
}

pub struct CgroupManager {
    full_path: PathBuf,
    valid: bool,
}

impl CgroupManager {
    pub fn new(path: &str) -> Self {
        let base = PathBuf::from("/sys/fs/cgroup");
        let raw = Path::new(path);
        let mut valid = true;

        let rel = if raw.is_absolute() {
            match raw.strip_prefix(&base) {
                Ok(stripped) => stripped,
                Err(_) => {
                    log::warn!("Rejecting cgroup path outside /sys/fs/cgroup: {}", path);
                    valid = false;
                    Path::new("")
                }
            }
        } else {
            raw
        };

        let mut full_path = base.clone();
        if valid {
            for component in rel.components() {
                match component {
                    Component::Normal(c) => full_path.push(c),
                    Component::CurDir => {}
                    Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                        log::warn!("Rejecting cgroup path with disallowed component: {}", path);
                        valid = false;
                        break;
                    }
                }
            }
        }

        if full_path == base {
            valid = false;
        }

        Self { full_path, valid }
    }

    fn ensure_valid(&self) -> Result<(), CgroupError> {
        if !self.valid {
            return Err(CgroupError::InvalidPath);
        }
        Ok(())
    }

    pub fn create(&self) -> Result<(), CgroupError> {
        self.ensure_valid()?;
        if !self.full_path.exists() {
            fs::create_dir_all(&self.full_path)?;
        }
        Ok(())
    }

    pub fn set_memory_limit(&self, limit_mb: u64) -> Result<(), CgroupError> {
        self.ensure_valid()?;
        let limit_bytes = limit_mb
            .checked_mul(1024)
            .and_then(|v| v.checked_mul(1024))
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "memory limit overflows u64 bytes",
                )
            })?;
        let path = self.full_path.join("memory.max");

        if !path.exists() {
            return Err(
                std::io::Error::new(std::io::ErrorKind::NotFound, "memory.max not found").into(),
            );
        }

        let mut file = File::create(path)?;
        if limit_mb == 0 {
            write!(file, "max")?;
        } else {
            write!(file, "{}", limit_bytes)?;
        }
        Ok(())
    }

    pub fn set_cpu_limit(&self, cpu_count: u64) -> Result<(), CgroupError> {
        self.ensure_valid()?;
        let path = self.full_path.join("cpu.max");

        if !path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "cpu.max not found (cgroup v2 cpu controller missing)",
            )
            .into());
        }

        if cpu_count == 0 {
            let mut file = File::create(path)?;
            write!(file, "max")?;
            return Ok(());
        }

        let period = 100000u64;
        let quota = cpu_count.checked_mul(period).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "cpu quota overflows u64")
        })?;
        let mut file = File::create(path)?;
        write!(file, "{} {}", quota, period)?;
        Ok(())
    }

    pub fn set_cpu_quota(&self, cpu_quota: f32) -> Result<(), CgroupError> {
        self.ensure_valid()?;
        if !cpu_quota.is_finite() || cpu_quota < 0.0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid cpu quota: {} (must be finite and >= 0)", cpu_quota),
            )
            .into());
        }

        let path = self.full_path.join("cpu.max");

        if !path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "cpu.max not found (cgroup v2 cpu controller missing)",
            )
            .into());
        }

        if cpu_quota == 0.0 {
            let mut file = File::create(path)?;
            write!(file, "max")?;
            return Ok(());
        }

        let period = 100_000u64;
        let quota_f64 = (cpu_quota as f64) * (period as f64);
        if !quota_f64.is_finite() || quota_f64 < 1.0 || quota_f64 > u64::MAX as f64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("cpu quota {} out of range for period {}", cpu_quota, period),
            )
            .into());
        }

        let quota = quota_f64.round() as u64;
        let mut file = File::create(path)?;
        write!(file, "{} {}", quota, period)?;
        Ok(())
    }

    pub fn set_cpu_weight(&self, weight: u64) -> Result<(), CgroupError> {
        self.ensure_valid()?;
        let path = self.full_path.join("cpu.weight");

        if !path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "cpu.weight not found (cgroup v2 cpu controller missing)",
            )
            .into());
        }

        let weight = weight.clamp(1, 10000);
        let mut file = File::create(path)?;
        write!(file, "{}", weight)?;
        Ok(())
    }

    pub fn add_process(&self, pid: i32) -> Result<(), CgroupError> {
        self.ensure_valid()?;
        let path = self.full_path.join("cgroup.procs");
        let mut file = File::options().write(true).open(path)?;
        write!(file, "{}", pid)?;
        Ok(())
    }

    fn wait_for_frozen_state(&self, expected_frozen: bool) -> Result<(), CgroupError> {
        let events_path = self.full_path.join("cgroup.events");
        if !events_path.exists() {
            return Ok(());
        }

        let target = if expected_frozen {
            "frozen 1"
        } else {
            "frozen 0"
        };
        for _ in 0..20 {
            let mut file = File::open(&events_path)?;
            let mut content = String::new();
            file.read_to_string(&mut content)?;
            if content.lines().any(|line| line.trim() == target) {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("Timed out waiting for cgroup.events to report '{}'", target),
        )
        .into())
    }

    /// Freeze all processes in this cgroup via cgroups v2 cgroup.freeze.
    pub fn freeze(&self) -> Result<(), CgroupError> {
        self.ensure_valid()?;
        let path = self.full_path.join("cgroup.freeze");
        if !path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "cgroup.freeze not found (cgroup v2 freezer missing or not delegated)",
            )
            .into());
        }
        let mut file = File::options().write(true).open(path)?;
        write!(file, "1")?;
        drop(file);
        self.wait_for_frozen_state(true)
    }

    /// Thaw/unfreeze all processes in this cgroup.
    pub fn unfreeze(&self) -> Result<(), CgroupError> {
        self.ensure_valid()?;
        let path = self.full_path.join("cgroup.freeze");
        if !path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "cgroup.freeze not found (cgroup v2 freezer missing or not delegated)",
            )
            .into());
        }
        let mut file = File::options().write(true).open(path)?;
        write!(file, "0")?;
        drop(file);
        self.wait_for_frozen_state(false)
    }

    /// Check if this cgroup is currently frozen.
    pub fn is_frozen(&self) -> Result<bool, CgroupError> {
        self.ensure_valid()?;
        let events_path = self.full_path.join("cgroup.events");
        if events_path.exists() {
            let mut file = File::open(events_path)?;
            let mut content = String::new();
            file.read_to_string(&mut content)?;
            return Ok(content.lines().any(|line| line.trim() == "frozen 1"));
        }

        let path = self.full_path.join("cgroup.freeze");
        if !path.exists() {
            return Ok(false);
        }
        let mut file = File::open(path)?;
        let mut content = String::new();
        file.read_to_string(&mut content)?;
        Ok(content.trim() == "1")
    }

    pub fn get_oom_count(&self) -> Result<u64, CgroupError> {
        self.ensure_valid()?;
        let path = self.full_path.join("memory.events");
        let mut file = File::open(path)?;
        let mut content = String::new();
        file.read_to_string(&mut content)?;

        for line in content.lines() {
            if line.starts_with("oom ") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    return Ok(parts[1].parse()?);
                }
            }
        }
        Ok(0)
    }

    pub fn set_pid_limit(&self, max_pids: u32) -> Result<(), CgroupError> {
        self.ensure_valid()?;
        let path = self.full_path.join("pids.max");

        if !path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "pids.max not found (cgroup v2 pids controller missing)",
            )
            .into());
        }

        let mut file = File::create(path)?;
        if max_pids == 0 {
            write!(file, "max")?;
        } else {
            write!(file, "{}", max_pids)?;
        }
        Ok(())
    }

    pub fn set_io_limit(
        &self,
        major: u32,
        minor: u32,
        limits: IoLimits,
    ) -> Result<(), CgroupError> {
        self.ensure_valid()?;
        let path = self.full_path.join("io.max");

        if !path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "io.max not found (cgroup v2 io controller missing)",
            )
            .into());
        }

        let mut parts = Vec::new();
        if let Some(bps) = limits.read_bps {
            parts.push(format!("rbps={}", bps));
        }
        if let Some(bps) = limits.write_bps {
            parts.push(format!("wbps={}", bps));
        }
        if let Some(iops) = limits.read_iops {
            parts.push(format!("riops={}", iops));
        }
        if let Some(iops) = limits.write_iops {
            parts.push(format!("wiops={}", iops));
        }

        if parts.is_empty() {
            return Ok(());
        }

        let limit_str = format!("{}:{} {}", major, minor, parts.join(" "));
        let mut file = File::create(path)?;
        write!(file, "{}", limit_str)?;
        Ok(())
    }

    /// Destroy the cgroup - removes the cgroup directory
    ///
    /// This is critical for preventing resource leaks. Every cgroup created
    /// must be destroyed when the process exits.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The cgroup directory doesn't exist
    /// - The cgroup still contains processes
    /// - Permission is denied
    pub fn destroy(&self) -> Result<(), CgroupError> {
        self.ensure_valid()?;

        // Check if cgroup is empty (no processes) without a separate exists() check.
        let procs_path = self.full_path.join("cgroup.procs");
        match File::open(&procs_path) {
            Ok(mut file) => {
                let mut content = String::new();
                file.read_to_string(&mut content)?;
                if content.lines().any(|line| !line.trim().is_empty()) {
                    return Err(CgroupError::Io(std::io::Error::other(
                        "Cannot destroy cgroup: processes still attached",
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }

        // Remove the cgroup directory atomically; NotFound means it was already destroyed.
        match fs::remove_dir(&self.full_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Get the cgroup path
    pub fn path(&self) -> &Path {
        &self.full_path
    }

    pub fn procs_path(&self) -> PathBuf {
        self.full_path.join("cgroup.procs")
    }

    /// Create a cgroup handle rooted under the caller's delegated cgroup v2
    /// subtree (parsed from `/proc/self/cgroup`), falling back to
    /// `/sys/fs/cgroup/<leaf_name>` when running as root.
    pub fn new_delegated(leaf_name: &str) -> Self {
        let valid_leaf = !leaf_name.is_empty()
            && !leaf_name.contains('\0')
            && Path::new(leaf_name).components().count() == 1
            && matches!(
                Path::new(leaf_name).components().next(),
                Some(Component::Normal(_))
            );
        if !valid_leaf {
            log::warn!(
                "Rejecting invalid delegated cgroup leaf name: {}",
                leaf_name
            );
            return Self {
                full_path: PathBuf::from("/sys/fs/cgroup"),
                valid: false,
            };
        }

        let Some(base) = delegated_cgroup_base() else {
            log::warn!(
                "No delegated cgroup v2 base available for '{}'; marking handle invalid",
                leaf_name
            );
            return Self {
                full_path: PathBuf::from("/sys/fs/cgroup"),
                valid: false,
            };
        };
        let full_path = base.join(leaf_name);
        Self {
            full_path,
            valid: true,
        }
    }
}

/// Extract the relative cgroup v2 path from `/proc/self/cgroup` content
/// (the unified hierarchy entry starting with `0::`).
pub fn parse_cgroup_v2_path(proc_cgroup: &str) -> Option<String> {
    for line in proc_cgroup.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let trimmed = rest.trim().trim_start_matches('/');
            return Some(trimmed.to_string());
        }
    }
    None
}

fn resolve_delegated_cgroup_base(root: &Path, proc_cgroup: &str) -> Option<PathBuf> {
    let rel = parse_cgroup_v2_path(proc_cgroup)?;
    if rel.is_empty() {
        return None;
    }
    let mut candidate = root.to_path_buf();
    for comp in Path::new(&rel).components() {
        match comp {
            Component::Normal(c) => candidate.push(c),
            Component::CurDir => {}
            _ => return None,
        }
    }
    if candidate.is_dir() && candidate.join("cgroup.controllers").exists() {
        Some(candidate)
    } else {
        None
    }
}

/// Resolve the writable cgroup v2 base directory for the current process.
///
/// Root uses `/sys/fs/cgroup` (when cgroup v2 is mounted); unprivileged users
/// resolve their delegated subtree from `/proc/self/cgroup` and verify it is
/// a cgroup v2 directory rather than falling back to `/sys/fs/cgroup`.
pub fn delegated_cgroup_base() -> Option<PathBuf> {
    let root = PathBuf::from("/sys/fs/cgroup");
    if nix::unistd::geteuid().as_raw() == 0 {
        return root.join("cgroup.controllers").exists().then_some(root);
    }
    let content = fs::read_to_string("/proc/self/cgroup").ok()?;
    resolve_delegated_cgroup_base(&root, &content)
}

// ============ Automatic Systemd User Slice Setup ============

/// Result of checking user slice availability
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserSliceStatus {
    /// User slice exists and is writable
    Available,
    /// User slice doesn't exist but can be created
    CanCreate,
    /// User slice exists but not writable
    NotWritable,
    /// Cannot create user slice (requires root or delegation)
    Unavailable,
}

/// Check if systemd user slice exists and is accessible
pub fn check_user_slice_status() -> UserSliceStatus {
    let uid = getuid().as_raw();
    let slice_path = format!("/sys/fs/cgroup/user.slice/user-{}.slice", uid);
    let path = Path::new(&slice_path);

    if !path.exists() {
        // Check if parent directory exists and is writable by the current user
        let parent = Path::new("/sys/fs/cgroup/user.slice");
        if parent.exists() {
            #[cfg(unix)]
            let can_create = {
                use std::os::unix::fs::MetadataExt;
                match parent.metadata() {
                    Ok(m) => {
                        let mode = m.mode();
                        uid == 0
                            || (m.uid() == uid && (mode & 0o200 != 0))
                            || (m.gid() == getgid().as_raw() && (mode & 0o020 != 0))
                            || (mode & 0o002 != 0)
                    }
                    Err(_) => false,
                }
            };
            #[cfg(not(unix))]
            let can_create = parent
                .metadata()
                .map(|m| !m.permissions().readonly())
                .unwrap_or(false);
            if can_create {
                return UserSliceStatus::CanCreate;
            }
        }
        return UserSliceStatus::Unavailable;
    }

    // Check if writable
    let test_file = path.join("cgroup.subtree_control");
    if test_file.exists() {
        // Try to open for writing to verify access
        match File::options().write(true).open(&test_file) {
            Ok(_) => UserSliceStatus::Available,
            Err(_) => UserSliceStatus::NotWritable,
        }
    } else {
        // cgroup.subtree_control might not exist, check cgroup.procs instead
        let procs_file = path.join("cgroup.procs");
        if procs_file.exists() {
            match File::options().write(true).open(&procs_file) {
                Ok(_) => UserSliceStatus::Available,
                Err(_) => UserSliceStatus::NotWritable,
            }
        } else {
            UserSliceStatus::NotWritable
        }
    }
}

/// Detect cgroup version (1 or 2)
pub fn detect_cgroup_version() -> u8 {
    // cgroup v2: unified hierarchy, single mount point
    let v2_mount = Path::new("/sys/fs/cgroup/cgroup.controllers");
    if v2_mount.exists() {
        return 2;
    }

    // cgroup v1: separate hierarchies
    let v1_memory = Path::new("/sys/fs/cgroup/memory");
    if v1_memory.exists() {
        return 1;
    }

    0 // Unknown
}

/// Attempt to setup user cgroup slice automatically
///
/// Tries multiple approaches in order:
/// 1. systemd-run --user --scope (cleanest, requires systemd user session)
/// 2. Manual cgroup v2 directory creation with proper ownership
/// 3. Direct cgroup fs manipulation (if already delegated)
///
/// Returns Ok(()) if setup succeeded or is not needed
pub fn setup_user_cgroup_slice() -> Result<(), CgroupError> {
    // First, check if we already have access
    match check_user_slice_status() {
        UserSliceStatus::Available => {
            log::debug!("User slice already available");
            return Ok(());
        }
        UserSliceStatus::NotWritable => {
            log::debug!("User slice exists but not writable, attempting setup");
        }
        UserSliceStatus::CanCreate | UserSliceStatus::Unavailable => {
            log::debug!("User slice needs creation");
        }
    }

    // Try systemd-run --user --scope first (preferred method)
    if try_systemd_run_user_scope() {
        log::info!("Successfully setup user slice via systemd-run");
        return Ok(());
    }

    // Fallback: try manual cgroup v2 setup
    match setup_cgroup_v2_user_slice() {
        Ok(_) => {
            log::info!("Successfully setup user slice via manual cgroup v2");
            return Ok(());
        }
        Err(e) => {
            log::warn!("Manual cgroup v2 setup failed: {}", e);
        }
    }

    // Final fallback: try cgroup v1 setup
    if detect_cgroup_version() == 1 && setup_cgroup_v1_user_slice().is_ok() {
        log::info!("Successfully setup user slice via cgroup v1");
        return Ok(());
    }

    // All methods failed
    Err(CgroupError::Io(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "Failed to setup user cgroup slice: all methods exhausted",
    )))
}

/// Try systemd-run --user --scope approach
///
/// This is the cleanest method as it properly integrates with systemd
/// and automatically handles cgroup delegation.
fn try_systemd_run_user_scope() -> bool {
    // First check if systemd --user is available
    let check_output = Command::new("systemctl")
        .args(["--user", "is-system-running"])
        .output();

    let systemd_user_available = match check_output {
        Ok(output) => output.status.success(),
        Err(_) => false,
    };

    if !systemd_user_available {
        log::debug!("systemd --user not available");
        return false;
    }

    // Try to create a transient scope using systemd-run
    // This will automatically place us in the user slice
    let output = Command::new("systemd-run")
        .args([
            "--user",
            "--scope",
            "--quiet",
            "--unit=phantom-fragment-cgroup-check",
            "true",
        ])
        .output();

    match output {
        Ok(result) => {
            if result.status.success() {
                // The scope was created successfully
                // Clean up the transient unit
                let _ = Command::new("systemctl")
                    .args(["--user", "stop", "phantom-fragment-cgroup-check.scope"])
                    .output();
                let _ = Command::new("systemctl")
                    .args([
                        "--user",
                        "reset-failed",
                        "phantom-fragment-cgroup-check.scope",
                    ])
                    .output();
                return true;
            }
            log::debug!(
                "systemd-run failed: {}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
        Err(e) => {
            log::debug!("systemd-run command failed: {}", e);
        }
    }

    false
}

/// Setup cgroup v2 user slice manually
///
/// Attempts to create the user slice directory with proper ownership.
/// This requires either root access or pre-existing delegation.
fn setup_cgroup_v2_user_slice() -> Result<(), CgroupError> {
    let uid = getuid().as_raw();
    let slice_path = format!("/sys/fs/cgroup/user.slice/user-{}.slice", uid);
    let path = Path::new(&slice_path);

    // Check if cgroup v2 is mounted
    if !Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        return Err(CgroupError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "cgroup v2 not mounted",
        )));
    }

    // Check if user.slice parent exists
    let parent = Path::new("/sys/fs/cgroup/user.slice");
    if !parent.exists() {
        // Try to create user.slice (requires root or delegation)
        fs::create_dir_all(parent).map_err(|e| {
            CgroupError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "Cannot create user.slice: {}. Requires root or cgroup delegation.",
                    e
                ),
            ))
        })?;
    }

    // Try to create user slice directory
    if !path.exists() {
        fs::create_dir_all(path).map_err(|e| {
            CgroupError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "Cannot create user slice: {}. Requires root or delegation.",
                    e
                ),
            ))
        })?;
    }

    // Enable controllers for the slice (optional but recommended)
    let subtree_control = path.join("cgroup.subtree_control");
    if !subtree_control.exists() {
        // Controllers might already be enabled at parent level
        log::debug!("cgroup.subtree_control not available, using parent settings");
    } else {
        // Enable common controllers (open write-only; cgroup.subtree_control is a pseudo-file)
        File::options()
            .write(true)
            .open(&subtree_control)
            .and_then(|mut f| write!(f, "+cpu +memory +pids +io"))?;
    }

    // Set ownership to current user (requires root)
    #[cfg(target_os = "linux")]
    {
        // Note: chown requires root, so this may fail
        // If it fails, the slice might still be usable if delegation exists
        match Command::new("chown")
            .args([format!("{}:{}", uid, uid), slice_path.clone()])
            .output()
        {
            Ok(output) if !output.status.success() => {
                log::warn!(
                    "Failed to chown {} to {}:{}: {}",
                    slice_path,
                    uid,
                    uid,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
            Err(e) => {
                log::warn!("Failed to execute chown on {}: {}", slice_path, e);
            }
            Ok(_) => {}
        }
    }

    Ok(())
}

/// Setup cgroup v1 user slice (legacy support)
fn setup_cgroup_v1_user_slice() -> Result<(), CgroupError> {
    let uid = getuid().as_raw();

    // cgroup v1 has separate hierarchies for each controller
    let controllers = ["memory", "cpu", "pids", "blkio"];
    let slice_name = format!("user-{}", uid);

    for controller in &controllers {
        let controller_path = format!("/sys/fs/cgroup/{}/{}", controller, slice_name);
        let path = Path::new(&controller_path);

        if !path.exists() {
            // Try to create (requires root or delegation)
            if let Err(e) = fs::create_dir_all(path) {
                log::warn!("Cannot create cgroup v1 {} slice: {}", controller, e);
                // Continue with other controllers
            }
        }

        // Try to set ownership
        match Command::new("chown")
            .args([format!("{}:{}", uid, uid), controller_path.clone()])
            .output()
        {
            Ok(output) if !output.status.success() => {
                log::warn!(
                    "Failed to chown {} to {}:{}: {}",
                    controller_path,
                    uid,
                    uid,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
            Err(e) => {
                log::warn!("Failed to execute chown on {}: {}", controller_path, e);
            }
            Ok(_) => {}
        }
    }

    Ok(())
}

/// Get the current user's cgroup slice path
pub fn get_user_slice_path() -> String {
    let uid = getuid().as_raw();
    format!("/sys/fs/cgroup/user.slice/user-{}.slice", uid)
}

/// Check if running inside a user slice
pub fn is_in_user_slice() -> bool {
    // Read current process cgroup
    let cgroup_path = Path::new("/proc/self/cgroup");
    if let Ok(content) = fs::read_to_string(cgroup_path) {
        let uid = getuid().as_raw();
        let user_slice_marker = format!("user-{}.slice", uid);
        return content.contains(&user_slice_marker);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cgroup_manager_paths() {
        let manager = CgroupManager::new("test_container");
        assert_eq!(
            manager.full_path,
            PathBuf::from("/sys/fs/cgroup/test_container")
        );

        let manager_abs = CgroupManager::new("/tmp/cgroup/test");
        assert!(matches!(
            manager_abs.create(),
            Err(CgroupError::InvalidPath)
        ));

        let manager_inside = CgroupManager::new("/sys/fs/cgroup/my_slice/sub");
        assert!(manager_inside.valid);
        assert_eq!(
            manager_inside.full_path,
            PathBuf::from("/sys/fs/cgroup/my_slice/sub")
        );

        let manager_trav = CgroupManager::new("../../etc/passwd");
        assert!(matches!(
            manager_trav.create(),
            Err(CgroupError::InvalidPath)
        ));
    }

    #[test]
    fn test_user_slice_status_enum() {
        // Test that all variants exist and are distinct
        assert_ne!(UserSliceStatus::Available, UserSliceStatus::Unavailable);
        assert_ne!(UserSliceStatus::CanCreate, UserSliceStatus::NotWritable);
    }

    #[test]
    fn test_get_user_slice_path() {
        let path = get_user_slice_path();
        let uid = getuid().as_raw();
        let expected = format!("/sys/fs/cgroup/user.slice/user-{}.slice", uid);
        assert_eq!(path, expected);
    }

    #[test]
    fn test_detect_cgroup_version() {
        let version = detect_cgroup_version();
        // Should return 0, 1, or 2
        assert!(version <= 2);
    }
}

#[cfg(test)]
mod delegated_tests {
    use super::*;

    #[test]
    fn parses_cgroup_v2_unified_line() {
        let sample = "0::/user.slice/user-1000.slice/user@1000.service/app.slice\n";
        assert_eq!(
            parse_cgroup_v2_path(sample).as_deref(),
            Some("user.slice/user-1000.slice/user@1000.service/app.slice")
        );
        assert_eq!(parse_cgroup_v2_path("0::/\n").as_deref(), Some(""));
        assert_eq!(parse_cgroup_v2_path("1:name=systemd:/foo\n"), None);
    }

    #[test]
    fn new_delegated_rejects_traversal_and_sets_procs_path() {
        assert!(!CgroupManager::new_delegated("../escape").valid);
        assert!(!CgroupManager::new_delegated("a/b").valid);
        assert!(!CgroupManager::new_delegated("").valid);

        let mgr = CgroupManager::new_delegated("phantom_cold_test");
        if delegated_cgroup_base().is_some() {
            assert!(mgr.valid);
            assert!(mgr.path().ends_with("phantom_cold_test"));
            assert_eq!(mgr.procs_path(), mgr.path().join("cgroup.procs"));
        } else {
            assert!(!mgr.valid);
        }
    }

    #[test]
    fn invalid_manager_rejects_limit_setters() {
        let invalid = CgroupManager::new("../escape");
        assert!(matches!(
            invalid.set_cpu_limit(1),
            Err(CgroupError::InvalidPath)
        ));
        assert!(matches!(
            invalid.set_cpu_quota(0.5),
            Err(CgroupError::InvalidPath)
        ));
        assert!(matches!(
            invalid.set_pid_limit(64),
            Err(CgroupError::InvalidPath)
        ));
        assert!(matches!(
            invalid.set_io_limit(8, 0, IoLimits::default()),
            Err(CgroupError::InvalidPath)
        ));
    }

    #[test]
    fn resolve_delegated_base_rejects_root_v1_and_missing_controllers() {
        let tmp = std::env::temp_dir().join(format!("pf-cg-test-{}", std::process::id()));
        let sub = tmp.join("user.slice/user-1000.slice");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&sub).expect("create temp cgroup dir");

        // Missing cgroup.controllers -> None
        assert_eq!(
            resolve_delegated_cgroup_base(&tmp, "0::/user.slice/user-1000.slice\n"),
            None
        );

        // Present cgroup.controllers -> Some(sub)
        fs::write(sub.join("cgroup.controllers"), "cpu memory pids\n")
            .expect("write cgroup.controllers");
        assert_eq!(
            resolve_delegated_cgroup_base(&tmp, "0::/user.slice/user-1000.slice\n"),
            Some(sub.clone())
        );

        // Root unified path, v1/hybrid without 0::, and traversal -> None
        assert_eq!(resolve_delegated_cgroup_base(&tmp, "0::/\n"), None);
        assert_eq!(
            resolve_delegated_cgroup_base(&tmp, "1:name=systemd:/user.slice/user-1000.slice\n"),
            None
        );
        assert_eq!(
            resolve_delegated_cgroup_base(&tmp, "0::/../escape\n"),
            None
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
