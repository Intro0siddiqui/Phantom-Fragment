//! Safe-Rust healthcheck and restart policy configuration + probe runner.

use serde::{Deserialize, Serialize};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn default_hc_interval() -> u64 {
    30
}

fn default_hc_timeout() -> u64 {
    5
}

fn default_hc_retries() -> u32 {
    3
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    #[default]
    No,
    OnFailure,
    Always,
}

impl RestartPolicy {
    /// Returns `true` if a session exiting with `exit_code` should restart
    /// (assuming it was not explicitly stopped by the user or daemon shutdown).
    pub fn should_restart(self, exit_code: i32, stopped_explicitly: bool) -> bool {
        if stopped_explicitly {
            return false;
        }
        match self {
            Self::No => false,
            Self::OnFailure => exit_code != 0,
            Self::Always => true,
        }
    }

    /// Bounded exponential backoff: `1s * 2^min(restart_count, 6)` (capped at 64s -> 60s).
    pub fn backoff_duration(restart_count: u32) -> Duration {
        let shift = restart_count.min(6);
        Duration::from_secs((1u64 << shift).min(60))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthcheckConfig {
    /// Command and args executed directly without a shell.
    pub test: Vec<String>,
    #[serde(default = "default_hc_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_hc_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_hc_retries")]
    pub retries: u32,
}

/// Safe-Rust PID liveness check via `kill(pid, 0)`.
#[allow(dead_code)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), None).is_ok()
}

/// Runs a probe command directly (no shell) with a hard timeout, killing and
/// reaping the child if it exceeds `timeout` so zero zombies are left behind.
#[allow(dead_code)]
pub fn run_probe_with_timeout(test: &[String], timeout: Duration) -> bool {
    let Some((prog, args)) = test.split_first() else {
        return false;
    };
    let Ok(mut child) = Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_policy_decisions_and_backoff() {
        assert!(!RestartPolicy::No.should_restart(1, false));
        assert!(!RestartPolicy::OnFailure.should_restart(0, false));
        assert!(RestartPolicy::OnFailure.should_restart(1, false));
        assert!(!RestartPolicy::OnFailure.should_restart(1, true));
        assert!(RestartPolicy::Always.should_restart(0, false));
        assert!(!RestartPolicy::Always.should_restart(0, true));
        assert_eq!(RestartPolicy::backoff_duration(0), Duration::from_secs(1));
        assert_eq!(RestartPolicy::backoff_duration(10), Duration::from_secs(60));
    }

    #[test]
    fn probe_runner_and_pid_liveness() {
        assert!(is_pid_alive(std::process::id()));
        assert!(!is_pid_alive(0));
        assert!(run_probe_with_timeout(
            &["true".to_string()],
            Duration::from_secs(2)
        ));
        assert!(!run_probe_with_timeout(
            &["false".to_string()],
            Duration::from_secs(2)
        ));
        assert!(!run_probe_with_timeout(
            &["sleep".to_string(), "5".to_string()],
            Duration::from_millis(120)
        ));
    }
}
