//! Adaptive Execution Engine
//!
//! Automatically selects the optimal execution mode based on workload risk and performance requirements.

use serde::{Deserialize, Serialize};
use types_rs::PhantomError;

// BPF-LSM imports
#[cfg(feature = "bpf-lsm")]
use bpf_lsm_rs::BpfError;

/// Security mode for handling security feature failures
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SecurityMode {
    /// Fail if security features are unavailable (strict security)
    Strict,
    /// Log warning and continue (permissive, backward compatible)
    #[default]
    Permissive,
}

/// Execution modes with varying security/performance trade-offs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionMode {
    /// <25ms latency, standard namespace isolation. Default mode.
    Sandbox,
    /// <60ms latency, full seccomp + network restrictions. For high-risk workloads.
    Hardened,
    /// <30ms latency, WebAssembly sandbox. For untrusted plugins.
    Wasm,
}

/// Risk assessment factors
#[derive(Debug, Clone, Default)]
pub struct RiskProfile {
    pub network_access: bool,
    pub file_write: bool,
    pub privileged_ops: bool,
    pub untrusted_source: bool,
}

/// Performance requirements
#[derive(Debug, Clone, Default)]
pub struct PerformanceProfile {
    pub latency_sensitive: bool,
    pub high_throughput: bool,
}

/// Hardware isolation configuration
#[derive(Debug, Clone, Default)]
pub struct HardwareProfile {
    pub cpu_affinity: Option<Vec<u32>>,
    pub numa_node: Option<u32>,
    pub cpu_count: usize,
    pub memory_mb: usize,
}

#[cfg(feature = "bpf-lsm")]
use bpf_lsm_rs::{BpfLsmConfig, BpfLsmSecurity};
use capabilities_rs::drop_capabilities;
use cgroups_rs::CgroupManager;
use security_rs::{SecurityManager, SecurityPolicy};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use zygote_rs::{ZygoteCommand, ZygotePool};

/// Main engine for adaptive execution
pub struct AdaptiveEngine {
    default_mode: ExecutionMode,
    zygote_pool: Arc<Mutex<Option<ZygotePool>>>,
    /// Track PIDs spawned via zygote for proper release
    zygote_pids: Arc<Mutex<HashSet<i32>>>,
    /// Track cgroup names for cleanup (PID -> cgroup_name)
    cgroup_names: Arc<Mutex<std::collections::HashMap<i32, String>>>,
}

/// Distinguishes a running child PID (fork-exec) from an already-completed
/// exit code (Zygote or WASM fast path).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnOutcome {
    /// Child process PID still running; caller should wait/track via `wait_child`.
    Pid(i32),
    /// Synchronous execution completed with this exit code.
    Completed(i32),
}

impl std::fmt::Display for SpawnOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpawnOutcome::Pid(pid) => write!(f, "PID {}", pid),
            SpawnOutcome::Completed(code) => write!(f, "exit code {}", code),
        }
    }
}

impl AdaptiveEngine {
    pub fn new() -> Result<Self, PhantomError> {
        // Permissive mode should never fail - it gracefully handles initialization errors
        Self::with_security_mode(SecurityMode::Permissive)
    }

    /// Create a new AdaptiveEngine with specified security mode
    pub fn with_security_mode(_security_mode: SecurityMode) -> Result<Self, PhantomError> {
        // Initialize zygote pool
        let pool = match ZygotePool::new(5) {
            Ok(p) => Some(p),
            Err(e) => match _security_mode {
                SecurityMode::Strict => {
                    return Err(PhantomError::Internal(format!(
                        "Failed to initialize zygote pool (strict mode): {:?}",
                        e
                    )));
                }
                SecurityMode::Permissive => {
                    log::warn!(
                        "Failed to initialize zygote pool: {:?}. Continuing without zygote optimization.",
                        e
                    );
                    None
                }
            },
        };

        // Initialize BPF-LSM (note: privilege prompts are handled at CLI layer)
        #[cfg(feature = "bpf-lsm")]
        if BpfLsmSecurity::is_supported() {
            match BpfLsmSecurity::new(BpfLsmConfig::default()) {
                Ok(_lsm) => {
                    log::info!("✅ BPF-LSM initialized successfully");
                }
                Err(BpfError::PermissionDenied) => {
                    // Permission check handled at CLI layer - just log here
                    log::debug!("BPF-LSM requires elevated privileges (handled at CLI layer)");
                }
                Err(e) => match _security_mode {
                    SecurityMode::Strict => {
                        return Err(PhantomError::Internal(format!(
                            "Failed to initialize BPF-LSM (strict mode): {:?}",
                            e
                        )));
                    }
                    SecurityMode::Permissive => {
                        log::warn!(
                            "Failed to initialize BPF-LSM: {:?}. Continuing with reduced security.",
                            e
                        );
                    }
                },
            }
        } else {
            if _security_mode == SecurityMode::Strict {
                return Err(PhantomError::Internal(
                    "BPF-LSM not supported on this kernel (strict mode requires BPF-LSM)"
                        .to_string(),
                ));
            }
            log::info!("BPF-LSM not supported on this kernel");
        }

        Ok(Self {
            default_mode: ExecutionMode::Sandbox,
            zygote_pool: Arc::new(Mutex::new(pool)),
            zygote_pids: Arc::new(Mutex::new(HashSet::new())),
            cgroup_names: Arc::new(Mutex::new(std::collections::HashMap::new())),
        })
    }

    pub fn select_mode(&self, risk: &RiskProfile, _perf: &PerformanceProfile) -> ExecutionMode {
        if risk.untrusted_source && !risk.privileged_ops {
            return ExecutionMode::Wasm;
        }

        if risk.untrusted_source || (risk.privileged_ops && risk.network_access) {
            return ExecutionMode::Hardened;
        }

        self.default_mode
    }

    pub fn spawn(
        &self,
        mode: ExecutionMode,
        command: &str,
        hardware: Option<&HardwareProfile>,
        security_policy: Option<&SecurityPolicy>,
    ) -> Result<SpawnOutcome, PhantomError> {
        log::info!("Spawning command '{}' in {:?} mode", command, mode);

        match mode {
            ExecutionMode::Sandbox | ExecutionMode::Hardened => {
                self.spawn_sandboxed(command, mode, hardware, security_policy)
            }
            ExecutionMode::Wasm => self.spawn_wasm(command, hardware, security_policy),
        }
    }

    pub fn wait_child(&self, pid: i32, block: bool) -> Result<Option<i32>, PhantomError> {
        use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
        use nix::unistd::Pid;

        let options = if block {
            None
        } else {
            Some(WaitPidFlag::WNOHANG)
        };

        let status = match waitpid(Pid::from_raw(pid), options) {
            Ok(WaitStatus::StillAlive) => return Ok(None),
            Ok(ws) => ws,
            Err(err) => {
                return Err(PhantomError::Internal(format!(
                    "waitpid failed for PID {}: errno {} ({})",
                    pid, err as i32, err
                )));
            }
        };

        // Release zygote slot if this was a zygote-spawned process
        if let Ok(mut zygote_pids) = self.zygote_pids.lock()
            && zygote_pids.remove(&pid)
        {
            log::debug!("Releasing zygote slot for PID {}", pid);
            if let Ok(mut guard) = self.zygote_pool.lock()
                && let Some(ref mut pool) = *guard
            {
                pool.release(pid);
            }
        }

        // Clean up cgroup if one was created for this process
        if let Ok(mut cgroups) = self.cgroup_names.lock()
            && let Some(cgroup_name) = cgroups.remove(&pid)
        {
            log::debug!("Cleaning up cgroup {} for PID {}", cgroup_name, pid);
            let manager = CgroupManager::new(&cgroup_name);
            if let Err(e) = manager.destroy() {
                log::warn!("Failed to clean up cgroup {}: {:?}", cgroup_name, e);
            }
        }

        match status {
            WaitStatus::Exited(_, code) => Ok(Some(code)),
            WaitStatus::Signaled(_, sig, _) => {
                log::info!("Child {} killed by signal {}", pid, sig);
                Ok(Some(-1))
            }
            WaitStatus::Stopped(_, sig) => Ok(Some(sig as i32)),
            WaitStatus::Continued(_) => Ok(Some(0)),
            WaitStatus::StillAlive => Ok(None),
            _ => Ok(Some(-1)),
        }
    }

    fn spawn_sandboxed(
        &self,
        command: &str,
        mode: ExecutionMode,
        hardware: Option<&HardwareProfile>,
        security_policy: Option<&SecurityPolicy>,
    ) -> Result<SpawnOutcome, PhantomError> {
        // For sandboxed/hardened modes, we need security policies applied before exec.
        // Zygote can be used but security must be applied post-spawn where possible.
        // Note: seccomp/landlock/capabilities require pre-exec application, so we use
        // fork-exec for full security. Zygote is used for cgroup/BPF-LSM only.

        // The warm Zygote child only applies namespace-level isolation and does
        // NOT install Landlock, seccomp, network namespaces, or capability
        // drops. Because `ExecutionMode` has no unsandboxed `Direct` variant,
        // `Sandbox` and `Hardened` executions must always take the fork-exec
        // path below so security policies are enforced before exec.
        log::debug!("Using fork-exec for full security policy application");

        // Pre-allocate command and argument CStrings BEFORE fork() so the child
        // never performs heap allocation between fork() and execvp().
        let mut parts = command.split_whitespace();
        let program_str = parts.next().ok_or_else(|| {
            PhantomError::Internal("Empty command provided to spawn".to_string())
        })?;
        let program = std::ffi::CString::new(program_str).map_err(|_| {
            PhantomError::Internal("Invalid command: contains null byte".to_string())
        })?;
        let mut args: Vec<std::ffi::CString> = Vec::new();
        args.push(program.clone());
        for arg in parts {
            args.push(std::ffi::CString::new(arg).map_err(|_| {
                PhantomError::Internal("Invalid argument: contains null byte".to_string())
            })?);
        }

        // Fallback to fork-exec for full security policy application
        use nix::unistd::{ForkResult, fork};

        // SAFETY: Signal masking prevents race conditions where signals are delivered
        // to the child process before it can set up its own signal handlers.
        // We block all signals before fork, then restore them in both parent and child.
        unsafe {
            let mut sigmask: libc::sigset_t = std::mem::zeroed();
            let mut old_sigmask: libc::sigset_t = std::mem::zeroed();

            // Initialize sigset to block all signals
            libc::sigfillset(&mut sigmask);

            // Block all signals before fork - this is critical for thread safety
            // in multi-threaded programs to prevent signals being delivered to
            // the child before it can establish its own signal handlers.
            let ret = libc::pthread_sigmask(libc::SIG_SETMASK, &sigmask, &mut old_sigmask);
            if ret != 0 {
                return Err(PhantomError::Internal(format!(
                    "Failed to block signals before fork: errno {}",
                    ret
                )));
            }

            let fork_result = fork();

            // Restore signal mask in both parent and child immediately after fork
            // The child must restore signals before exec to avoid inheriting blocked signals
            let restore_ret =
                libc::pthread_sigmask(libc::SIG_SETMASK, &old_sigmask, std::ptr::null_mut());

            // Log signal restoration failure in parent only (async-signal-safety)
            if restore_ret != 0
                && fork_result.is_ok()
                && !matches!(fork_result, Ok(ForkResult::Child))
            {
                log::warn!(
                    "Failed to restore signal mask after fork: errno {}",
                    restore_ret
                );
            }

            match fork_result {
                Ok(ForkResult::Parent { child }) => {
                    let child_pid = child.as_raw() as u32;
                    log::info!(
                        "Spawned sandboxed child via fork-exec: {} (pid={})",
                        child,
                        child_pid
                    );

                    if let Some(hw) = hardware
                        && let Err(e) = self.apply_cgroup_limits(child_pid, hw)
                    {
                        log::warn!("Failed to apply cgroup limits: {:?}", e);
                    }

                    if mode == ExecutionMode::Hardened || security_policy.is_some() {
                        log::debug!("Hardened mode: Security policies applied in child process");
                    }

                    Ok(SpawnOutcome::Pid(child.as_raw()))
                }
                Ok(ForkResult::Child) => {
                    // CRITICAL: In child process, use only async-signal-safe functions.
                    // log! is NOT async-signal-safe (acquires global locks).
                    // Signal mask was already restored above.

                    if restore_ret != 0 {
                        let _ = nix::unistd::write(
                            std::io::stderr(),
                            b"fork: failed to restore signal mask\n",
                        );
                        libc::_exit(127);
                    }

                    if let Err(msg) = self.apply_security_policies(mode) {
                        let _ = nix::unistd::write(std::io::stderr(), msg.as_bytes());
                        libc::_exit(1);
                    }

                    if let Some(policy) = security_policy {
                        let mut manager = SecurityManager::new();
                        // In the child process after fork, use graceful mode since
                        // privilege checks were already done at CLI layer
                        if manager
                            .apply_container_security("fragment", policy, true)
                            .is_err()
                        {
                            let _ = nix::unistd::write(
                                std::io::stderr(),
                                b"Failed to apply security policy\n",
                            );
                            libc::_exit(1);
                        }
                    }

                    if let Some(hw) = hardware
                        && let Err(msg) = self.apply_hardware_isolation(hw)
                    {
                        let _ = nix::unistd::write(std::io::stderr(), msg.as_bytes());
                        libc::_exit(1);
                    }

                    self.exec_command(&program, &args);
                }
                Err(e) => Err(PhantomError::Internal(format!("Fork failed: {}", e))),
            }
        }
    }

    #[cfg(feature = "wasm")]
    fn spawn_wasm(
        &self,
        command: &str,
        hardware: Option<&HardwareProfile>,
        security_policy: Option<&SecurityPolicy>,
    ) -> Result<SpawnOutcome, PhantomError> {
        use std::path::Path;
        use wasm_rs::{WasmBackend, WasmConfig};

        let mut parts = command.split_whitespace();
        let wasm_path = match parts.next() {
            Some(p) => Path::new(p),
            None => return Err(PhantomError::Internal("Empty command".to_string())),
        };

        let args: Vec<String> = parts.map(|s| s.to_string()).collect();

        let mut config = WasmConfig::default();

        if let Some(hw) = hardware {
            config.max_memory_mb = hw.memory_mb;
        }

        if let Some(policy) = security_policy {
            log::info!(
                "Applying security policy '{}' to WASM execution",
                policy.name
            );

            config.allowed_dirs = vec![("/tmp".to_string(), std::path::PathBuf::from("/tmp"))];
            config.read_only_dirs = true;
            log::info!("WASM filesystem access restricted to read-only /tmp");

            log::warn!(
                "WASM network isolation not available - network access is determined by WASM runtime"
            );
        }

        let backend = WasmBackend::new()
            .map_err(|e| PhantomError::Internal(format!("WASM init failed: {}", e)))?;

        let backend = backend.with_config(config);

        match backend.run(wasm_path, &args) {
            Ok(code) => Ok(SpawnOutcome::Completed(code)),
            Err(e) => Err(PhantomError::Internal(format!(
                "WASM execution failed: {}",
                e
            ))),
        }
    }

    #[cfg(not(feature = "wasm"))]
    fn spawn_wasm(
        &self,
        _command: &str,
        _hardware: Option<&HardwareProfile>,
        _security_policy: Option<&SecurityPolicy>,
    ) -> Result<SpawnOutcome, PhantomError> {
        Err(PhantomError::Internal(
            "WASM execution mode requires building with --features wasm".to_string(),
        ))
    }

    /// Resolve a bare command name against `PATH` so raw `execve` inside the
    /// Zygote child does not fail with exit code 126.
    #[allow(dead_code)]
    fn resolve_in_path(cmd: &str) -> Option<String> {
        if cmd.contains('/') {
            return Some(cmd.to_string());
        }
        let path_var = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(cmd);
            if candidate.is_file() {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(&candidate)
                    && meta.permissions().mode() & 0o111 != 0
                {
                    return Some(candidate.to_string_lossy().into_owned());
                }
            }
        }
        None
    }

    /// Execute an unsandboxed command via the warm Zygote pool.
    ///
    /// Never call this for `ExecutionMode::Sandbox` or `ExecutionMode::Hardened`
    /// because the Zygote child does not apply Landlock, seccomp, netns, or
    /// capability drops.
    #[allow(dead_code)]
    fn try_zygote_fast_path(&self, command: &str) -> Option<Result<SpawnOutcome, PhantomError>> {
        let mut guard = self.zygote_pool.lock().ok()?;
        let pool = guard.as_mut()?;
        if pool.available() == 0 {
            log::debug!("Zygote pool empty/unavailable, falling back to cold start");
            return None;
        }

        let mut parts = command.split_whitespace();
        let raw_prog = parts.next()?;
        let exec_path = Self::resolve_in_path(raw_prog)?;
        let args: Vec<String> = parts.map(|s| s.to_string()).collect();

        let mut zygote_cmd = ZygoteCommand::new(exec_path)
            .args(args)
            .cwd(
                std::env::current_dir()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|_| "/".to_string()),
            )
            .flags(0);

        for (key, value) in std::env::vars() {
            zygote_cmd = zygote_cmd.env(&key, &value);
        }

        log::info!("Executing command via Zygote pool FFI...");
        match pool.execute(zygote_cmd) {
            Ok(status) => {
                let exit_code = zygote_rs::decode_exit_status(status);
                log::info!("Zygote execution completed with exit code {}", exit_code);
                Some(Ok(SpawnOutcome::Completed(exit_code)))
            }
            Err(e) => {
                log::warn!(
                    "Zygote pool execution failed: {:?}, falling back to cold start",
                    e
                );
                None
            }
        }
    }

    /// Execute a pre-allocated command and argument list in the post-fork child.
    /// Performs no heap allocation and never acquires logger locks.
    fn exec_command(&self, program: &std::ffi::CString, args: &[std::ffi::CString]) -> ! {
        use nix::unistd::execvp;

        match execvp(program, args) {
            Err(_) => {
                let _ = nix::unistd::write(
                    std::io::stderr(),
                    b"execvp failed (hint: use 'phantom run <image> <command>' to execute commands)\n",
                );
                // SAFETY: _exit is async-signal-safe and avoids flushing parent stdio buffers.
                unsafe { libc::_exit(127) };
            }
            Ok(_) => unreachable!("execvp should never return on success"),
        }
    }

    fn apply_security_policies(&self, mode: ExecutionMode) -> Result<(), &'static str> {
        self.apply_landlock(mode)?;
        self.apply_seccomp(mode)?;
        self.apply_network_isolation(mode)?;
        self.apply_capabilities(mode)?;
        Ok(())
    }

    fn apply_capabilities(&self, mode: ExecutionMode) -> Result<(), &'static str> {
        const SANDBOX_CAPS: &[&str] = &["CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SYS_PTRACE"];
        const HARDENED_CAPS: &[&str] = &[
            "CAP_SYS_ADMIN",
            "CAP_NET_ADMIN",
            "CAP_NET_RAW",
            "CAP_SYS_PTRACE",
            "CAP_MKNOD",
            "CAP_SYS_MODULE",
            "CAP_SYS_RAWIO",
        ];
        const WASM_CAPS: &[&str] = &[
            "CAP_SYS_ADMIN",
            "CAP_NET_ADMIN",
            "CAP_NET_RAW",
            "CAP_SYS_PTRACE",
            "CAP_MKNOD",
            "CAP_SYS_MODULE",
            "CAP_SYS_RAWIO",
            "CAP_FOWNER",
            "CAP_FSETID",
        ];

        let caps_to_drop: &[&str] = match mode {
            ExecutionMode::Sandbox => SANDBOX_CAPS,
            ExecutionMode::Hardened => HARDENED_CAPS,
            ExecutionMode::Wasm => WASM_CAPS,
        };

        if drop_capabilities(caps_to_drop).is_err() {
            return Err("Failed to drop capabilities\n");
        }
        Ok(())
    }

    fn apply_landlock(&self, mode: ExecutionMode) -> Result<(), &'static str> {
        let ctx = match landlock_rs::LandlockContext::new() {
            Some(c) => c,
            None => {
                return Err("Landlock not available (requires kernel 5.13+)\n");
            }
        };

        const SANDBOX_PATHS: &[&str] = &["/usr", "/lib", "/tmp"];
        const HARDENED_PATHS: &[&str] = &["/usr/bin"];
        const WASM_PATHS: &[&str] = &["/tmp"];

        let allowed_paths: &[&str] = match mode {
            ExecutionMode::Sandbox => SANDBOX_PATHS,
            ExecutionMode::Hardened => HARDENED_PATHS,
            ExecutionMode::Wasm => WASM_PATHS,
        };

        for path in allowed_paths {
            let access_rights = 0x5;
            let _ = ctx.add_rule(path, access_rights);
        }

        if ctx.apply().is_err() {
            return Err("Failed to apply Landlock ruleset\n");
        }

        Ok(())
    }

    fn apply_hardware_isolation(&self, profile: &HardwareProfile) -> Result<(), &'static str> {
        if let Some(ref cpus) = profile.cpu_affinity
            && !cpus.is_empty()
            && memory_rs::set_cpu_affinity(cpus).is_err()
        {
            return Err("Failed to set CPU affinity\n");
        }

        #[cfg(feature = "numa")]
        if let Some(node) = profile.numa_node {
            memory_rs::NumaManager::bind_node(node as i32);
        }

        Ok(())
    }

    fn apply_cgroup_limits(
        &self,
        child_pid: u32,
        profile: &HardwareProfile,
    ) -> Result<(), PhantomError> {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);

        let cgroup_name = format!("phantom_{}_{}", child_pid, timestamp);
        let cgroup = CgroupManager::new(&cgroup_name);

        if let Err(e) = cgroup.create() {
            log::warn!(
                "Failed to create cgroup '{}': {}. Continuing without resource limits.",
                cgroup_name,
                e
            );
            return Ok(());
        }

        let memory_mb = if profile.memory_mb > 0 {
            profile.memory_mb as u64
        } else {
            512
        };

        if let Err(e) = cgroup.set_memory_limit(memory_mb) {
            log::warn!(
                "Failed to set memory limit {}MB: {}. Continuing without memory limit.",
                memory_mb,
                e
            );
        } else {
            log::info!("✅ Cgroup memory limit set: {}MB", memory_mb);
        }

        if profile.cpu_count > 0 {
            if let Err(e) = cgroup.set_cpu_limit(profile.cpu_count as u64) {
                log::warn!(
                    "Failed to set CPU limit {} cores: {}. Continuing without CPU limit.",
                    profile.cpu_count,
                    e
                );
            } else {
                log::info!("✅ Cgroup CPU limit set: {} cores", profile.cpu_count);
            }
        }

        if let Err(e) = cgroup.add_process(child_pid as i32) {
            log::warn!(
                "Failed to add process {} to cgroup: {}. Continuing without resource limits.",
                child_pid,
                e
            );
            if let Err(destroy_err) = cgroup.destroy() {
                log::warn!(
                    "Failed to destroy unused cgroup '{}': {:?}",
                    cgroup_name,
                    destroy_err
                );
            }
            return Ok(());
        }

        // Store cgroup name for cleanup in wait_child
        if let Ok(mut cgroups) = self.cgroup_names.lock() {
            cgroups.insert(child_pid as i32, cgroup_name.clone());
        }

        log::info!(
            "✅ Cgroup '{}' created and configured for PID {}",
            cgroup_name,
            child_pid
        );
        Ok(())
    }

    fn apply_seccomp(&self, mode: ExecutionMode) -> Result<(), &'static str> {
        let profile_name = match mode {
            ExecutionMode::Sandbox => "default",
            ExecutionMode::Hardened => "hardened",
            ExecutionMode::Wasm => "strict",
        };

        if seccomp_rs::apply_profile(profile_name).is_err() {
            return Err("Failed to apply seccomp profile\n");
        }

        Ok(())
    }

    fn apply_network_isolation(&self, mode: ExecutionMode) -> Result<(), &'static str> {
        if mode == ExecutionMode::Sandbox || mode == ExecutionMode::Hardened {
            match network_rs::NetworkNamespace::new() {
                Some(_ns) => {}
                None => {
                    if mode == ExecutionMode::Hardened {
                        return Err("Failed to create network namespace in Hardened mode\n");
                    }
                    let _ = nix::unistd::write(
                        std::io::stderr(),
                        b"warning: failed to create network namespace for Sandbox mode; continuing with host network namespace\n",
                    );
                }
            };
        }

        Ok(())
    }

    pub fn apply_mode(&self, mode: ExecutionMode) -> Result<(), PhantomError> {
        log::info!("Mode {:?} selected (use spawn() for execution)", mode);
        Ok(())
    }

    /// Apply cgroup limits to an external PID (for forked warm fragments)
    pub fn apply_cgroup_limits_to_pid(
        pid: u32,
        profile: &HardwareProfile,
    ) -> Result<(), PhantomError> {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);

        let cgroup_name = format!("phantom_{}_{}", pid, timestamp);
        let cgroup = CgroupManager::new(&cgroup_name);

        if let Err(e) = cgroup.create() {
            log::warn!(
                "Failed to create cgroup '{}': {}. Continuing without resource limits.",
                cgroup_name,
                e
            );
            return Ok(());
        }

        let memory_mb = if profile.memory_mb > 0 {
            profile.memory_mb as u64
        } else {
            512
        };

        if let Err(e) = cgroup.set_memory_limit(memory_mb) {
            log::warn!(
                "Failed to set memory limit {}MB: {}. Continuing without memory limit.",
                memory_mb,
                e
            );
        } else {
            log::info!("✅ Cgroup memory limit set: {}MB", memory_mb);
        }

        if profile.cpu_count > 0 {
            if let Err(e) = cgroup.set_cpu_limit(profile.cpu_count as u64) {
                log::warn!(
                    "Failed to set CPU limit {} cores: {}. Continuing without CPU limit.",
                    profile.cpu_count,
                    e
                );
            } else {
                log::info!("✅ Cgroup CPU limit set: {} cores", profile.cpu_count);
            }
        }

        if let Err(e) = cgroup.add_process(pid as i32) {
            log::warn!(
                "Failed to add process {} to cgroup: {}. Continuing without resource limits.",
                pid,
                e
            );
            return Ok(());
        }

        log::info!(
            "✅ Cgroup '{}' created and configured for PID {}",
            cgroup_name,
            pid
        );
        Ok(())
    }
}

impl Default for AdaptiveEngine {
    fn default() -> Self {
        Self::new().expect("Failed to initialize AdaptiveEngine with default settings")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_high_risk_selection() {
        let engine = AdaptiveEngine::new().unwrap();
        let risk = RiskProfile {
            untrusted_source: true,
            ..Default::default()
        };
        let perf = PerformanceProfile::default();

        assert_eq!(engine.select_mode(&risk, &perf), ExecutionMode::Wasm);
    }

    #[test]
    fn test_performance_selection() {
        let engine = AdaptiveEngine::new().unwrap();
        let risk = RiskProfile::default();
        let perf = PerformanceProfile {
            latency_sensitive: true,
            ..Default::default()
        };

        assert_eq!(engine.select_mode(&risk, &perf), ExecutionMode::Sandbox);
    }

    #[test]
    fn test_default_selection() {
        let engine = AdaptiveEngine::new().unwrap();
        let risk = RiskProfile {
            network_access: true,
            ..Default::default()
        };
        let perf = PerformanceProfile::default();

        assert_eq!(engine.select_mode(&risk, &perf), ExecutionMode::Sandbox);
    }
}
