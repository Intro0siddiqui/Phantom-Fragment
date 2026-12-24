//! Safe-Rust healthcheck and restart policy configuration + probe runner.

use serde::{Deserialize, Serialize};
use std::time::Duration;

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
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), None).is_ok()
}

/// Validate a healthcheck probe command vector before dispatching it into a
/// session's sandboxed mother via `MessageType::SessionExec`.
pub fn split_probe_command(test: &[String]) -> Option<(&str, &[String])> {
    let (prog, args) = test.split_first()?;
    if prog.is_empty() || prog.contains('\0') {
        return None;
    }
    if args.iter().any(|a| a.contains('\0')) {
        return None;
    }
    Some((prog.as_str(), args))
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
    fn probe_command_validation_and_pid_liveness() {
        assert!(is_pid_alive(std::process::id()));
        assert!(!is_pid_alive(0));
        assert_eq!(
            split_probe_command(&["true".to_string()]),
            Some(("true", &[][..]))
        );
        assert_eq!(split_probe_command(&[]), None);
        assert_eq!(split_probe_command(&["".to_string()]), None);
        assert_eq!(split_probe_command(&["sh\0".to_string()]), None);
    }
}
