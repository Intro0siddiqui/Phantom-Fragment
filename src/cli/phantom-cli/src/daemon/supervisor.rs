//! Daemon Supervisor Module
//!
//! Provides automatic restart functionality for the warm fragment daemon.
//! Monitors daemon health and restarts it if it crashes or becomes unresponsive.
//!
//! Features:
//! - Automatic restart on crash
//! - Health check integration with health-rs
//! - Exponential backoff to prevent rapid restart loops
//! - Maximum retry limiting
//! - Comprehensive logging

use anyhow::{Context, Result};
use health_rs::{HealthConfig, HealthMonitor, HealthStatus as HealthRsStatus};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::daemon::warm::DaemonConfig;
use crate::daemon::warm::start_daemon_background;

/// Maximum number of restart attempts before giving up
const MAX_RESTART_ATTEMPTS: u32 = 10;

/// Initial backoff duration between restart attempts
const INITIAL_BACKOFF_MS: u64 = 100;

/// Maximum backoff duration (cap for exponential backoff)
const MAX_BACKOFF_MS: u64 = 30000; // 30 seconds

/// Health check interval
const HEALTH_CHECK_INTERVAL_MS: u64 = 5000;

/// Connection timeout for health checks
const HEALTH_CHECK_TIMEOUT_MS: u64 = 2000;

/// Supervisor state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorState {
    /// Supervisor is starting the daemon
    Starting,
    /// Daemon is running and healthy
    Running,
    /// Daemon crashed, waiting to restart
    Restarting,
    /// Supervisor is stopped
    Stopped,
    /// Maximum retries exceeded, supervisor gave up
    Failed,
}

impl SupervisorState {
    fn as_u8(self) -> u8 {
        match self {
            SupervisorState::Starting => 0,
            SupervisorState::Running => 1,
            SupervisorState::Restarting => 2,
            SupervisorState::Stopped => 3,
            SupervisorState::Failed => 4,
        }
    }

    fn from_u8(value: u8) -> Self {
        match value {
            0 => SupervisorState::Starting,
            1 => SupervisorState::Running,
            2 => SupervisorState::Restarting,
            4 => SupervisorState::Failed,
            _ => SupervisorState::Stopped,
        }
    }
}

/// Statistics about daemon restarts
#[derive(Debug, Clone, Default)]
pub struct SupervisorStats {
    /// Total number of restarts performed
    pub total_restarts: u32,
    /// Number of times max retries was exceeded
    pub max_retries_exceeded: u32,
    /// Total uptime in seconds (accumulated across restarts)
    pub total_uptime_secs: u64,
    /// Last restart timestamp (Unix epoch seconds)
    pub last_restart_timestamp: u64,
    /// Number of health check failures
    pub health_check_failures: u32,
    /// Number of successful health checks
    pub health_check_successes: u32,
}

/// Daemon supervisor configuration
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// Base daemon configuration
    pub daemon_config: DaemonConfig,
    /// Enable automatic restarts (default: true)
    pub auto_restart: bool,
    /// Maximum number of restart attempts (default: 10)
    pub max_restart_attempts: u32,
    /// Maximum backoff in milliseconds (default: 30000)
    pub max_backoff_ms: u64,
    /// Health check interval in milliseconds (default: 5000)
    pub health_check_interval_ms: u64,
    /// Enable verbose logging
    pub verbose: bool,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            daemon_config: DaemonConfig {
                socket_path: PathBuf::from("/tmp/phantom-warm.sock"),
                rootfs_path: PathBuf::from("/"),
                hardware_profile: None,
                metrics_port: 9090,
                security_profile: "sandbox".to_string(),
                mother_name: "sandbox".to_string(),
                image: "test-image".to_string(),
                max_sessions: 16,
                layers_path: crate::config::PhantomPaths::new().layers(),
                pool_size: 1,
            },
            auto_restart: true,
            max_restart_attempts: MAX_RESTART_ATTEMPTS,
            max_backoff_ms: MAX_BACKOFF_MS,
            health_check_interval_ms: HEALTH_CHECK_INTERVAL_MS,
            verbose: false,
        }
    }
}

/// Daemon Supervisor
///
/// Monitors the warm daemon process and automatically restarts it
/// if it crashes or becomes unresponsive.
pub struct DaemonSupervisor {
    /// Configuration
    config: SupervisorConfig,
    /// Current daemon PID (if running)
    daemon_pid: Option<u32>,
    /// Current state
    state: SupervisorState,
    /// Shared copy of `state` for `SupervisorHandle` observers
    state_flag: Arc<AtomicU8>,
    /// Running flag for the supervisor loop
    running: Arc<AtomicBool>,
    /// Current restart attempt count
    restart_attempts: Arc<AtomicU32>,
    /// Current backoff duration in milliseconds
    current_backoff_ms: Arc<AtomicU64>,
    /// Statistics
    stats: Arc<SupervisorStatsWrapper>,
    /// Start time of current daemon instance
    daemon_start_time: Option<Instant>,
    /// Total accumulated uptime
    total_uptime_secs: u64,
    /// Health monitor for centralized health checking
    health_monitor: HealthMonitor,
}

/// Thread-safe wrapper for stats
struct SupervisorStatsWrapper {
    inner: RwLock<SupervisorStats>,
}

impl SupervisorStatsWrapper {
    fn new() -> Self {
        Self {
            inner: RwLock::new(SupervisorStats::default()),
        }
    }

    fn update<F>(&self, f: F)
    where
        F: FnOnce(&mut SupervisorStats),
    {
        let mut stats = self.inner.write().unwrap_or_else(|e| e.into_inner());
        f(&mut stats);
    }

    fn get(&self) -> SupervisorStats {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl DaemonSupervisor {
    /// Create a new daemon supervisor
    pub fn new(config: SupervisorConfig) -> Self {
        let health_config = HealthConfig {
            timeout_ms: HEALTH_CHECK_TIMEOUT_MS,
            verbose: config.verbose,
        };
        Self {
            config,
            daemon_pid: None,
            state: SupervisorState::Stopped,
            state_flag: Arc::new(AtomicU8::new(SupervisorState::Stopped.as_u8())),
            running: Arc::new(AtomicBool::new(false)),
            restart_attempts: Arc::new(AtomicU32::new(0)),
            current_backoff_ms: Arc::new(AtomicU64::new(INITIAL_BACKOFF_MS)),
            stats: Arc::new(SupervisorStatsWrapper::new()),
            daemon_start_time: None,
            total_uptime_secs: 0,
            health_monitor: HealthMonitor::with_config(health_config),
        }
    }

    /// Update the supervisor state and publish it to observers.
    fn set_state(&mut self, state: SupervisorState) {
        self.state = state;
        self.state_flag.store(state.as_u8(), Ordering::SeqCst);
    }

    /// Get the current state
    ///
    /// Retained for callers that own the supervisor directly; background
    /// supervisors expose the same value through [`SupervisorHandle::state`].
    #[allow(dead_code)]
    pub fn state(&self) -> SupervisorState {
        self.state
    }

    /// Get supervisor statistics
    pub fn get_stats(&self) -> SupervisorStats {
        self.stats.get()
    }

    /// Start the supervisor and begin monitoring the daemon
    /// This runs in the current thread and blocks until stopped
    pub fn run(&mut self) -> Result<()> {
        log::info!("Starting daemon supervisor");
        self.running.store(true, Ordering::SeqCst);
        self.set_state(SupervisorState::Starting);

        // Start the daemon initially
        if let Err(e) = self.start_daemon() {
            log::error!("Failed to start initial daemon: {:?}", e);
            if !self.config.auto_restart {
                return Err(e);
            }
        }

        // Main monitoring loop
        while self.running.load(Ordering::SeqCst) {
            match self.state {
                SupervisorState::Starting | SupervisorState::Running => {
                    // Check daemon health
                    match self.check_daemon_health() {
                        Ok(healthy) => {
                            if healthy {
                                self.set_state(SupervisorState::Running);
                                self.restart_attempts.store(0, Ordering::Relaxed);
                                self.current_backoff_ms
                                    .store(INITIAL_BACKOFF_MS, Ordering::Relaxed);
                                if self.config.verbose {
                                    log::debug!("Daemon health check passed");
                                }
                            } else {
                                log::warn!("Daemon health check failed - daemon is unhealthy");
                                self.handle_daemon_crash();
                            }
                        }
                        Err(e) => {
                            log::warn!("Daemon health check error: {:?}", e);
                            self.stats.update(|s| s.health_check_failures += 1);
                            self.handle_daemon_crash();
                        }
                    }
                }
                SupervisorState::Restarting => {
                    // Wait for backoff period
                    let backoff_ms = self.current_backoff_ms.load(Ordering::Relaxed);
                    log::info!("Waiting {}ms before restart attempt", backoff_ms);

                    // Sleep in small increments to allow for stop signal
                    let sleep_interval = Duration::from_millis(100);
                    let mut elapsed = 0;
                    while elapsed < backoff_ms && self.running.load(Ordering::SeqCst) {
                        thread::sleep(sleep_interval);
                        elapsed += 100;
                    }

                    if !self.running.load(Ordering::SeqCst) {
                        break;
                    }

                    // Attempt restart
                    match self.start_daemon() {
                        Ok(_) => {
                            log::info!("Daemon restarted successfully");
                            self.set_state(SupervisorState::Running);
                            // Reset backoff on successful restart
                            self.current_backoff_ms
                                .store(INITIAL_BACKOFF_MS, Ordering::Relaxed);
                        }
                        Err(e) => {
                            log::error!("Failed to restart daemon: {:?}", e);
                            self.handle_restart_failure();
                        }
                    }
                }
                SupervisorState::Stopped | SupervisorState::Failed => {
                    // Exit the loop
                    break;
                }
            }

            // Sleep in small increments so stop() wakes promptly.
            let mut slept_ms = 0u64;
            while slept_ms < self.config.health_check_interval_ms
                && self.running.load(Ordering::SeqCst)
            {
                let step = (self.config.health_check_interval_ms - slept_ms).min(100);
                thread::sleep(Duration::from_millis(step));
                slept_ms += step;
            }
        }

        // Cleanup
        self.stop();
        Ok(())
    }

    /// Start the supervisor in a background thread
    /// Returns a handle to control the supervisor
    pub fn start_background(&mut self) -> Result<SupervisorHandle> {
        let running = Arc::clone(&self.running);
        let running_for_handle = Arc::clone(&self.running);
        let restart_attempts = Arc::clone(&self.restart_attempts);
        let current_backoff_ms = Arc::clone(&self.current_backoff_ms);
        let stats = Arc::clone(&self.stats);
        let state_flag = Arc::clone(&self.state_flag);

        // Create a channel for communication
        let (tx, rx) = std::sync::mpsc::channel();

        let config = self.config.clone();
        let socket_path = self.config.daemon_config.socket_path.clone();

        let handle = thread::spawn(move || {
            let mut supervisor = DaemonSupervisor::new(config);
            supervisor.running = running;
            supervisor.restart_attempts = restart_attempts;
            supervisor.current_backoff_ms = current_backoff_ms;
            supervisor.stats = stats;
            supervisor.state_flag = state_flag;

            // Run the supervisor
            let result = supervisor.run();

            // Send final state back
            let _ = tx.send((
                supervisor.daemon_pid,
                supervisor.state,
                supervisor.get_stats(),
            ));

            result
        });

        // Wait briefly for daemon to start
        for _ in 0..50 {
            thread::sleep(Duration::from_millis(20));
            if socket_path.exists() && std::os::unix::net::UnixStream::connect(&socket_path).is_ok()
            {
                break;
            }
        }

        Ok(SupervisorHandle {
            thread: Some(handle),
            _receiver: rx,
            running: running_for_handle,
            stats: Arc::clone(&self.stats),
            state_flag: Arc::clone(&self.state_flag),
        })
    }

    /// Stop the supervisor
    pub fn stop(&mut self) {
        log::info!("Stopping daemon supervisor");
        self.running.store(false, Ordering::SeqCst);
        self.set_state(SupervisorState::Stopped);

        // Kill the daemon if running
        if let Some(pid) = self.daemon_pid.take() {
            match kill_process(pid) {
                Ok(()) => log::info!("Killed daemon process {}", pid),
                Err(e) => log::warn!("Failed to kill daemon process {}: {:?}", pid, e),
            }
        }

        // Clean up socket file
        if self.config.daemon_config.socket_path.exists() {
            let _ = std::fs::remove_file(&self.config.daemon_config.socket_path);
        }
    }

    /// Start the daemon process
    fn start_daemon(&mut self) -> Result<()> {
        log::info!("Starting warm daemon");
        self.set_state(SupervisorState::Starting);

        // Clean up any existing socket
        if self.config.daemon_config.socket_path.exists() {
            let _ = std::fs::remove_file(&self.config.daemon_config.socket_path);
        }

        // Start the daemon
        let pid = start_daemon_background(self.config.daemon_config.clone())
            .context("Failed to start daemon process")?;

        self.daemon_pid = Some(pid);
        self.daemon_start_time = Some(Instant::now());

        self.stats.update(|s| {
            s.last_restart_timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            s.total_restarts += 1;
        });

        log::info!("Daemon started with PID {}", pid);
        Ok(())
    }

    /// Check daemon health using health-rs HealthMonitor
    fn check_daemon_health(&self) -> Result<bool> {
        let socket_path = &self.config.daemon_config.socket_path;

        // Use health-rs for centralized health checking
        match self.health_monitor.check_health(socket_path) {
            Ok(HealthRsStatus::Healthy) => {
                self.stats.update(|s| s.health_check_successes += 1);
                Ok(true)
            }
            Ok(HealthRsStatus::Degraded) => {
                // Degraded is still considered "running" but with issues
                self.stats.update(|s| s.health_check_failures += 1);
                Ok(true)
            }
            Ok(HealthRsStatus::Unhealthy) => {
                self.stats.update(|s| s.health_check_failures += 1);
                Ok(false)
            }
            Err(e) => {
                log::warn!("Health check error: {:?}", e);
                self.stats.update(|s| s.health_check_failures += 1);
                Ok(false)
            }
        }
    }

    /// Handle daemon crash - transition to restart state
    fn handle_daemon_crash(&mut self) {
        log::warn!("Daemon crashed or became unresponsive");

        // Update uptime stats
        if let Some(start_time) = self.daemon_start_time.take() {
            self.total_uptime_secs += start_time.elapsed().as_secs();
            self.stats
                .update(|s| s.total_uptime_secs = self.total_uptime_secs);
        }

        // A hung daemon can fail its health check while still holding its
        // socket. Terminate it before restarting; otherwise every restart
        // leaks another orphaned daemon.
        if let Some(pid) = self.daemon_pid.take() {
            match kill_process(pid) {
                Ok(()) => log::info!("Terminated unhealthy daemon PID {}", pid),
                Err(e) => log::warn!("Could not terminate unhealthy daemon PID {}: {:?}", pid, e),
            }
        }

        // Check if we've exceeded max restart attempts
        let attempts = self.restart_attempts.load(Ordering::Relaxed);
        if attempts >= self.config.max_restart_attempts {
            log::error!(
                "Maximum restart attempts ({}) exceeded, giving up",
                self.config.max_restart_attempts
            );
            self.stats.update(|s| s.max_retries_exceeded += 1);
            self.set_state(SupervisorState::Failed);
            return;
        }

        // Calculate exponential backoff
        let backoff_ms = self.current_backoff_ms.load(Ordering::Relaxed);
        log::info!(
            "Restart attempt {}/{} with {}ms backoff",
            attempts + 1,
            self.config.max_restart_attempts,
            backoff_ms
        );

        // Increase backoff for next time (exponential with cap)
        let next_backoff = backoff_ms.saturating_mul(2).min(self.config.max_backoff_ms);
        self.current_backoff_ms
            .store(next_backoff, Ordering::Relaxed);

        // Increment restart attempts
        self.restart_attempts.fetch_add(1, Ordering::Relaxed);

        // Transition to restarting state
        self.set_state(SupervisorState::Restarting);
    }

    /// Handle restart failure (when start_daemon fails)
    fn handle_restart_failure(&mut self) {
        let attempts = self.restart_attempts.load(Ordering::Relaxed);

        if attempts >= self.config.max_restart_attempts {
            log::error!(
                "Maximum restart attempts ({}) exceeded after start failures",
                self.config.max_restart_attempts
            );
            self.stats.update(|s| s.max_retries_exceeded += 1);
            self.set_state(SupervisorState::Failed);
        } else {
            // Increase backoff and try again
            let backoff_ms = self.current_backoff_ms.load(Ordering::Relaxed);
            let next_backoff = backoff_ms.saturating_mul(2).min(self.config.max_backoff_ms);
            self.current_backoff_ms
                .store(next_backoff, Ordering::Relaxed);
            self.restart_attempts.fetch_add(1, Ordering::Relaxed);
            self.set_state(SupervisorState::Restarting);
        }
    }
}

impl Drop for DaemonSupervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Handle for controlling a background supervisor
pub struct SupervisorHandle {
    thread: Option<thread::JoinHandle<Result<()>>>,
    _receiver: std::sync::mpsc::Receiver<(Option<u32>, SupervisorState, SupervisorStats)>,
    running: Arc<AtomicBool>,
    stats: Arc<SupervisorStatsWrapper>,
    state_flag: Arc<AtomicU8>,
}

impl SupervisorHandle {
    /// Live statistics of the background supervisor.
    ///
    /// Previously the command layer read these from the (never-run) foreground
    /// `DaemonSupervisor`, so it always displayed zeroed statistics.
    pub fn get_stats(&self) -> SupervisorStats {
        self.stats.get()
    }

    /// Current state of the background supervisor.
    pub fn state(&self) -> SupervisorState {
        SupervisorState::from_u8(self.state_flag.load(Ordering::SeqCst))
    }

    /// Signal the background supervisor to stop and wait for its thread to exit.
    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for SupervisorHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Returns true only if `pid` is one of our warm daemons.
///
/// The supervisor owns the PID it spawned, but PIDs are recycled once the
/// daemon dies. Checking `/proc/<pid>/cmdline` before signalling avoids
/// terminating an unrelated process that inherited a stale PID.
fn is_warm_daemon_process(pid: u32) -> bool {
    match std::fs::read(format!("/proc/{}/cmdline", pid)) {
        Ok(cmdline) => String::from_utf8_lossy(&cmdline).contains("--internal-warm-daemon"),
        Err(_) => false,
    }
}

/// Kill a process
fn kill_process(pid: u32) -> Result<()> {
    if !is_warm_daemon_process(pid) {
        anyhow::bail!("Refusing to kill PID {}: not a warm daemon", pid);
    }

    kill(Pid::from_raw(pid as i32), Signal::SIGTERM)
        .with_context(|| format!("Failed to kill process {}", pid))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_supervisor_creation() {
        let config = SupervisorConfig::default();
        let supervisor = DaemonSupervisor::new(config);

        assert_eq!(supervisor.state(), SupervisorState::Stopped);
        assert!(supervisor.daemon_pid.is_none());
    }

    #[test]
    fn test_exponential_backoff() {
        let config = SupervisorConfig {
            max_backoff_ms: 1000,
            ..Default::default()
        };

        // Simulate exponential backoff
        let mut backoff = 100u64;
        for _ in 0..10 {
            backoff = (backoff * 2).min(config.max_backoff_ms);
        }

        // Should be capped at max
        assert_eq!(backoff, config.max_backoff_ms);
    }

    #[test]
    fn test_is_process_alive() {
        // Current process should be alive
        let current_pid = std::process::id();
        assert!(health_rs::is_process_alive(current_pid));

        // Non-existent PID should not be alive
        assert!(!health_rs::is_process_alive(99999999));
    }

    #[test]
    fn test_supervisor_state_transitions() {
        let config = SupervisorConfig::default();
        let mut supervisor = DaemonSupervisor::new(config);

        assert_eq!(supervisor.state(), SupervisorState::Stopped);

        supervisor.state = SupervisorState::Starting;
        assert_eq!(supervisor.state(), SupervisorState::Starting);

        supervisor.state = SupervisorState::Running;
        assert_eq!(supervisor.state(), SupervisorState::Running);

        supervisor.state = SupervisorState::Restarting;
        assert_eq!(supervisor.state(), SupervisorState::Restarting);

        supervisor.state = SupervisorState::Failed;
        assert_eq!(supervisor.state(), SupervisorState::Failed);
    }

    #[test]
    fn test_supervisor_stats_update() {
        let config = SupervisorConfig::default();
        let supervisor = DaemonSupervisor::new(config);

        supervisor.stats.update(|s| {
            s.total_restarts = 5;
            s.health_check_successes = 10;
        });

        let stats = supervisor.get_stats();
        assert_eq!(stats.total_restarts, 5);
        assert_eq!(stats.health_check_successes, 10);
    }

    #[test]
    fn test_handle_daemon_crash_max_retries() {
        let config = SupervisorConfig {
            max_restart_attempts: 3,
            ..Default::default()
        };
        let mut supervisor = DaemonSupervisor::new(config);

        // Simulate 3 attempts
        supervisor.restart_attempts.store(3, Ordering::SeqCst);
        supervisor.handle_daemon_crash();

        assert_eq!(supervisor.state(), SupervisorState::Failed);
        assert_eq!(supervisor.get_stats().max_retries_exceeded, 1);
    }

    #[test]
    fn test_handle_daemon_crash_incremental() {
        let config = SupervisorConfig {
            max_restart_attempts: 10,
            ..Default::default()
        };
        let mut supervisor = DaemonSupervisor::new(config);

        supervisor.restart_attempts.store(0, Ordering::SeqCst);
        supervisor.handle_daemon_crash();

        assert_eq!(supervisor.state(), SupervisorState::Restarting);
        assert_eq!(supervisor.restart_attempts.load(Ordering::SeqCst), 1);
        // Initial backoff was 100, now should be 200
        assert_eq!(supervisor.current_backoff_ms.load(Ordering::SeqCst), 200);
    }

    #[test]
    fn test_state_is_mirrored_for_handles() {
        let mut supervisor = DaemonSupervisor::new(SupervisorConfig::default());
        supervisor.set_state(SupervisorState::Running);

        assert_eq!(supervisor.state(), SupervisorState::Running);
        assert_eq!(
            supervisor.state_flag.load(Ordering::SeqCst),
            SupervisorState::Running.as_u8()
        );
    }

    #[test]
    fn test_supervisor_state_u8_roundtrip() {
        for state in [
            SupervisorState::Starting,
            SupervisorState::Running,
            SupervisorState::Restarting,
            SupervisorState::Stopped,
            SupervisorState::Failed,
        ] {
            assert_eq!(SupervisorState::from_u8(state.as_u8()), state);
        }
    }
}
