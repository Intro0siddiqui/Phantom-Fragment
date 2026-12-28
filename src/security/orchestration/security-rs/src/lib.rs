#![deny(unsafe_code)]

use anyhow::Result;
use cgroups_rs::{CgroupManager, IoLimits, UserSliceStatus};
#[cfg(target_arch = "x86_64")]
use libseccomp::ScmpArch;
use libseccomp::{ScmpAction, ScmpFilterContext, ScmpSyscall};
use log::{info, warn};
use std::os::linux::fs::MetadataExt;
use std::path::Path;
use types_rs::PhantomError;

/// Security features that may require elevated privileges
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecurityFeature {
    /// BPF-LSM for runtime syscall monitoring
    BpfLsm,
    /// Cgroups for resource limits
    Cgroups,
}

impl std::fmt::Display for SecurityFeature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecurityFeature::BpfLsm => write!(f, "BPF-LSM (runtime syscall monitoring)"),
            SecurityFeature::Cgroups => write!(f, "cgroups (resource limits)"),
        }
    }
}

/// Result of checking which security features need elevated privileges
#[derive(Debug, Clone)]
pub struct PrivilegeRequirements {
    /// Features that require elevated privileges
    pub required: Vec<SecurityFeature>,
    /// Features that are available without elevated privileges
    pub available: Vec<SecurityFeature>,
}

impl PrivilegeRequirements {
    /// Check if any features require elevated privileges
    pub fn needs_elevation(&self) -> bool {
        !self.required.is_empty()
    }

    /// Get a human-readable description of required features
    pub fn required_description(&self) -> String {
        if self.required.is_empty() {
            "None".to_string()
        } else {
            self.required
                .iter()
                .map(|f| f.to_string())
                .collect::<Vec<_>>()
                .join("\n  • ")
        }
    }
}

/// Check if the current process has CAP_SYS_ADMIN
fn has_cap_sys_admin() -> bool {
    // Try to read /proc/self/status for CapEff
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if line.starts_with("CapEff:") {
                let caps = line.split_whitespace().nth(1).unwrap_or("0");
                if let Ok(cap_mask) = u64::from_str_radix(caps, 16) {
                    return (cap_mask >> 21) & 1 == 1;
                }
            }
        }
    }
    // Fallback: check if we're running as root
    nix::unistd::geteuid().is_root()
}

/// Check which security features need elevated privileges
///
/// This performs a unified check for all security features that require
/// elevated privileges (CAP_SYS_ADMIN), avoiding duplicate prompts.
pub fn check_privilege_requirements() -> PrivilegeRequirements {
    let mut required = Vec::new();
    let mut available = Vec::new();

    let has_elevation = has_cap_sys_admin();

    // Check cgroup requirements
    match cgroups_rs::check_user_slice_status() {
        UserSliceStatus::Available => {
            available.push(SecurityFeature::Cgroups);
        }
        _ => {
            if has_elevation {
                // With sudo, cgroups will work
                available.push(SecurityFeature::Cgroups);
            } else {
                required.push(SecurityFeature::Cgroups);
            }
        }
    }

    PrivilegeRequirements {
        required,
        available,
    }
}

/// User choice from unified privilege prompt
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegeChoice {
    /// Re-run with sudo for full security
    UseSudo,
    /// Continue without elevated privileges (reduced security)
    ContinueWithout,
    /// Abort execution
    Abort,
}

/// Security Policy for a container
#[derive(Debug, Clone)]
pub struct SecurityPolicy {
    pub name: String,
    pub bpf_programs: Vec<String>,
    pub seccomp_rules: Vec<SeccompRule>,
    pub capabilities: Vec<String>,
    pub cgroups: CgroupPolicy,
}

#[derive(Debug, Clone, Default)]
pub struct CgroupPolicy {
    pub pids_limit: Option<u32>,
    pub memory_limit_mb: Option<u64>,
    pub cpu_quota: Option<f32>,
    pub io_limits: Option<IoLimits>,
}

#[derive(Debug, Clone)]
pub struct SeccompRule {
    pub syscall: String,
    pub action: String,
}

#[derive(Debug)]
pub struct BpfProgram {}

#[derive(Debug)]
pub struct SeccompFilter {
    rules: Vec<SeccompRule>,
}

impl SeccompFilter {
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    pub fn add_rule(&mut self, rule: SeccompRule) {
        self.rules.push(rule);
    }
}

impl Default for SeccompFilter {
    fn default() -> Self {
        Self::new()
    }
}

/// Runtime security monitor using eBPF
///
/// NOTE: eBPF monitoring is currently incomplete. The BPF programs exist in source form
/// but require compilation with bpf-linker. When eBPF is unavailable, the system falls
/// back to seccomp and Landlock for security enforcement.
///
/// To enable full eBPF monitoring:
/// 1. Install bpf-linker: `cargo install bpf-linker`
/// 2. Compile BPF programs: `cargo build-bpf` in the bpf/ directory
/// 3. Ensure the resulting monitor.o is placed in src/bpf/
pub struct RuntimeSecurityMonitor {
    bpf_available: bool,
}

impl std::fmt::Debug for RuntimeSecurityMonitor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeSecurityMonitor")
            .field("bpf_available", &self.bpf_available)
            .finish()
    }
}

impl RuntimeSecurityMonitor {
    pub fn new() -> Self {
        // Check if BPF object file exists
        let bpf_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("bpf/monitor.o");
        let bpf_available = bpf_path.exists();

        if !bpf_available {
            warn!(
                "eBPF monitoring unavailable: bpf/monitor.o not found. See security-rs/bpf/README.md for build instructions."
            );
        }

        Self { bpf_available }
    }

    pub fn start_monitoring(
        &mut self,
        container_id: &str,
        _policy: &SecurityPolicy,
    ) -> Result<(), PhantomError> {
        info!(
            "Starting security monitoring for container: {}",
            container_id
        );

        if !self.bpf_available {
            warn!(
                "eBPF monitoring not available for {}. Using seccomp/Landlock fallback.",
                container_id
            );
            return Ok(());
        }

        warn!(
            "eBPF-LSM monitoring is disabled in security-rs; using seccomp fallback for {}",
            container_id
        );

        Ok(())
    }
}

impl Default for RuntimeSecurityMonitor {
    fn default() -> Self {
        Self::new()
    }
}

/// Security Manager - container security orchestration
pub struct SecurityManager {
    seccomp_filters: SeccompFilter,
    runtime_monitor: RuntimeSecurityMonitor,
}

impl SecurityManager {
    pub fn new() -> Self {
        Self {
            seccomp_filters: SeccompFilter::new(),
            runtime_monitor: RuntimeSecurityMonitor::new(),
        }
    }

    /// Apply container security policy
    ///
    /// If `graceful` is true, failures in optional features (cgroups)
    /// will be logged as warnings but won't cause errors. Use this after
    /// the user has already been prompted about missing privileges.
    pub fn apply_container_security(
        &mut self,
        container_id: &str,
        policy: &SecurityPolicy,
        graceful: bool,
    ) -> Result<(), PhantomError> {
        info!(
            "Applying security policy '{}' to container: {}",
            policy.name, container_id
        );

        // Apply seccomp filters (always applied, doesn't need privileges)
        self.apply_seccomp_filters(container_id, &policy.seccomp_rules)?;

        // Apply cgroup limits (graceful fallback if unavailable)
        if let Err(e) = self.apply_cgroups(container_id, policy) {
            if graceful {
                log::warn!(
                    "⚠️ Cgroups failed to apply: {:?}. Continuing without resource limits.",
                    e
                );
            } else {
                return Err(e);
            }
        }

        // Start runtime monitoring
        self.runtime_monitor
            .start_monitoring(container_id, policy)?;

        Ok(())
    }

    fn apply_seccomp_filters(
        &mut self,
        container_id: &str,
        rules: &[SeccompRule],
    ) -> Result<(), PhantomError> {
        // Fail closed (KillThread) for allowlists (any SCMP_ACT_ALLOW rule).
        // Denylists (restrictive rules only) must default to Allow so unmentioned
        // syscalls are not killed.
        let is_allowlist = rules.iter().any(|r| r.action == "SCMP_ACT_ALLOW");
        let default_action = if is_allowlist {
            ScmpAction::KillThread
        } else {
            ScmpAction::Allow
        };

        if rules.is_empty() && default_action == ScmpAction::Allow {
            info!(
                "No seccomp rules configured for container: {}; skipping seccomp filter",
                container_id
            );
            return Ok(());
        }

        info!(
            "Applying {} seccomp rules to container: {}",
            rules.len(),
            container_id
        );

        let mut filter = ScmpFilterContext::new(default_action).map_err(|e| {
            PhantomError::Internal(format!("Failed to create seccomp filter: {}", e))
        })?;

        #[cfg(target_arch = "x86_64")]
        {
            // libseccomp 0.4's add_arch() already returns Ok when the arch is
            // already present (-EEXIST); any Err is a real failure and must fail closed.
            filter.add_arch(ScmpArch::X86).map_err(|e| {
                PhantomError::Internal(format!(
                    "Failed to add X86 compat arch to seccomp filter: {}",
                    e
                ))
            })?;
            filter.add_arch(ScmpArch::X32).map_err(|e| {
                PhantomError::Internal(format!(
                    "Failed to add X32 compat arch to seccomp filter: {}",
                    e
                ))
            })?;
        }

        for rule in rules {
            let syscall = ScmpSyscall::from_name(&rule.syscall).map_err(|_| {
                PhantomError::Internal(format!("Invalid syscall name: {}", rule.syscall))
            })?;

            let action = match rule.action.as_str() {
                "SCMP_ACT_ALLOW" => ScmpAction::Allow,
                "SCMP_ACT_KILL" => ScmpAction::KillThread,
                "SCMP_ACT_TRAP" => ScmpAction::Trap,
                "SCMP_ACT_ERRNO" => ScmpAction::Errno(1), // EPERM
                "SCMP_ACT_LOG" => ScmpAction::Log,
                _ => ScmpAction::KillThread, // Default to kill for unknown actions
            };

            filter.add_rule(action, syscall).map_err(|e| {
                PhantomError::Internal(format!("Failed to add seccomp rule: {}", e))
            })?;

            self.seccomp_filters.add_rule(rule.clone());
        }

        // Load the filter into the kernel
        filter
            .load()
            .map_err(|e| PhantomError::Internal(format!("Failed to load seccomp filter: {}", e)))?;

        info!("Seccomp filters loaded successfully for {}", container_id);
        Ok(())
    }

    fn apply_cgroups(
        &self,
        container_id: &str,
        policy: &SecurityPolicy,
    ) -> Result<(), PhantomError> {
        let cgroups = &policy.cgroups;
        if cgroups.pids_limit.is_none()
            && cgroups.memory_limit_mb.is_none()
            && cgroups.cpu_quota.is_none()
            && cgroups.io_limits.is_none()
        {
            return Ok(());
        }

        info!("Applying cgroup limits for container: {}", container_id);

        let manager = CgroupManager::new(container_id);

        // Try to create cgroup - if it fails due to permissions, return error
        // Caller should have already checked privilege requirements
        if let Err(e) = manager.create() {
            log::debug!("Cgroup creation failed: {:?}", e);
            return Err(PhantomError::Internal(format!(
                "Cgroup creation failed (may need elevated privileges): {}",
                e
            )));
        }

        struct CgroupCleanupGuard<'a> {
            manager: &'a CgroupManager,
            active: bool,
        }
        impl Drop for CgroupCleanupGuard<'_> {
            fn drop(&mut self) {
                if self.active {
                    let _ = self.manager.destroy();
                }
            }
        }
        let mut _cg_guard = CgroupCleanupGuard {
            manager: &manager,
            active: true,
        };

        info!("  Cgroup created: {}", container_id);

        if let Some(limit_mb) = cgroups.memory_limit_mb {
            manager.set_memory_limit(limit_mb).map_err(|e| {
                PhantomError::Internal(format!(
                    "Failed to set memory limit ({} MB): {}",
                    limit_mb, e
                ))
            })?;
            info!("  Memory limit set to {} MB", limit_mb);
        }

        if let Some(cpu_quota) = cgroups.cpu_quota {
            manager.set_cpu_quota(cpu_quota).map_err(|e| {
                PhantomError::Internal(format!("Failed to set CPU quota ({}): {}", cpu_quota, e))
            })?;
            info!("  CPU quota set to {}", cpu_quota);
        }

        if let Some(limit) = cgroups.pids_limit {
            manager.set_pid_limit(limit).map_err(|e| {
                PhantomError::Internal(format!("Failed to set PID limit ({}): {}", limit, e))
            })?;
            info!("  PID limit set to {}", limit);
        }

        if let Some(ref io_limits) = cgroups.io_limits {
            let meta = std::fs::metadata(".").map_err(|e| {
                PhantomError::Internal(format!("Failed to inspect working directory device: {}", e))
            })?;
            let dev = meta.st_dev();
            let major = libc::major(dev) as u32;
            let minor = libc::minor(dev) as u32;

            manager
                .set_io_limit(major, minor, io_limits.clone())
                .map_err(|e| {
                    PhantomError::Internal(format!(
                        "Failed to set I/O limits for device {}:{}: {}",
                        major, minor, e
                    ))
                })?;
            info!("  I/O limits set for device {}:{}", major, minor);
        }

        let pid = std::process::id() as i32;
        manager.add_process(pid).map_err(|e| {
            PhantomError::Internal(format!(
                "Failed to add process {} to cgroup {}: {}",
                pid, container_id, e
            ))
        })?;
        info!("  Process {} added to cgroup {}", pid, container_id);

        _cg_guard.active = false;
        info!("✅ Cgroup limits applied");
        Ok(())
    }
}

impl Default for SecurityManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_security_manager_creation() {
        let manager = SecurityManager::new();
        assert_eq!(manager.seccomp_filters.rules.len(), 0);
    }

    #[test]
    fn test_security_policy_creation() {
        let policy = SecurityPolicy {
            name: "test-policy".to_string(),
            bpf_programs: vec!["monitor_syscalls".to_string()],
            seccomp_rules: vec![SeccompRule {
                syscall: "execve".to_string(),
                action: "SCMP_ACT_ALLOW".to_string(),
            }],
            capabilities: vec!["CAP_NET_ADMIN".to_string()],
            cgroups: CgroupPolicy {
                pids_limit: Some(100),
                memory_limit_mb: None,
                cpu_quota: None,
                io_limits: None,
            },
        };

        assert_eq!(policy.name, "test-policy");
        assert_eq!(policy.bpf_programs.len(), 1);
    }
}
