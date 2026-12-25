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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    #[default]
    No,
    OnFailure,
    Always,
}

pub const MAX_RESTART_ATTEMPTS: u32 = 5;
pub const RESTART_BACKOFF_CAP_SECS: u64 = 30;
pub const HEALTHY_RESET_SECS: u64 = 60;

impl RestartPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::OnFailure => "on-failure",
            Self::Always => "always",
        }
    }

    pub fn parse_str(raw: &str) -> anyhow::Result<Self> {
        match raw.trim() {
            "no" => Ok(Self::No),
            "on-failure" => Ok(Self::OnFailure),
            "always" => Ok(Self::Always),
            other => anyhow::bail!(
                "invalid restart policy '{}': expected 'no', 'on-failure', or 'always'",
                other
            ),
        }
    }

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

    /// Bounded exponential backoff: 1s, 2s, 4s, 8s, 16s, capped at 30s.
    pub fn backoff_duration(restart_count: u32) -> Duration {
        let shift = restart_count.min(5);
        Duration::from_secs((1u64 << shift).min(RESTART_BACKOFF_CAP_SECS))
    }

    /// Returns the next retry count (resetting to 0 if the session ran healthy
    /// for at least `healthy_reset`), or `None` if `max_attempts` is exceeded.
    pub fn next_restart_count(
        current_count: u32,
        uptime: Duration,
        healthy_reset: Duration,
        max_attempts: u32,
    ) -> Option<u32> {
        let base = if uptime >= healthy_reset {
            0
        } else {
            current_count
        };
        if base >= max_attempts {
            None
        } else {
            Some(base + 1)
        }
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
        assert_eq!(RestartPolicy::backoff_duration(1), Duration::from_secs(2));
        assert_eq!(RestartPolicy::backoff_duration(2), Duration::from_secs(4));
        assert_eq!(RestartPolicy::backoff_duration(3), Duration::from_secs(8));
        assert_eq!(RestartPolicy::backoff_duration(4), Duration::from_secs(16));
        assert_eq!(RestartPolicy::backoff_duration(5), Duration::from_secs(30));
        assert_eq!(RestartPolicy::backoff_duration(10), Duration::from_secs(30));
        for policy in [
            RestartPolicy::No,
            RestartPolicy::OnFailure,
            RestartPolicy::Always,
        ] {
            assert_eq!(RestartPolicy::parse_str(policy.as_str()).unwrap(), policy);
        }
        assert!(RestartPolicy::parse_str("invalid").is_err());
    }

    #[test]
    fn next_restart_count_respects_cap_and_healthy_reset() {
        let reset = Duration::from_secs(HEALTHY_RESET_SECS);
        assert_eq!(
            RestartPolicy::next_restart_count(0, Duration::from_secs(2), reset, 5),
            Some(1)
        );
        assert_eq!(
            RestartPolicy::next_restart_count(4, Duration::from_secs(5), reset, 5),
            Some(5)
        );
        assert_eq!(
            RestartPolicy::next_restart_count(5, Duration::from_secs(5), reset, 5),
            None
        );
        assert_eq!(
            RestartPolicy::next_restart_count(5, Duration::from_secs(60), reset, 5),
            Some(1)
        );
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
