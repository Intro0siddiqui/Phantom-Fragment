use anyhow::Result;
use colored::*;
use std::fs;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::commands::CommandContext;
use crate::session::{FragmentStore, session_is_alive};
use crate::ui::{print_divider_full, print_header};

#[derive(clap::Args, Clone, Debug)]
pub struct StatusArgs {
    /// Fragment name
    #[arg(required = true)]
    pub name: String,
}

/// Format uptime from Unix timestamp
fn format_uptime(secs: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let age = now.saturating_sub(secs);

    let duration = Duration::from_secs(age);
    let days = duration.as_secs() / 86400;
    let hours = (duration.as_secs() % 86400) / 3600;
    let mins = (duration.as_secs() % 3600) / 60;

    if days > 0 {
        format!("{}d {}h {}m", days, hours, mins)
    } else if hours > 0 {
        format!("{}h {}m", hours, mins)
    } else {
        format!("{}m {}s", mins, duration.as_secs() % 60)
    }
}

/// Get process memory from /proc/<pid>/status
fn get_process_memory(pid: u32) -> Option<u64> {
    let content = fs::read_to_string(format!("/proc/{}/status", pid)).ok()?;
    for line in content.lines() {
        if line.starts_with("VmRSS:") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                return parts[1].parse::<u64>().ok();
            }
        }
    }
    None
}

/// Compute the display label for a security layer given process liveness and
/// whether the layer is configured on the fragment.
fn security_layer_state(is_alive: bool, configured: bool) -> &'static str {
    if is_alive && configured {
        "Active"
    } else if configured {
        "Inactive (stopped)"
    } else {
        "Inactive"
    }
}

pub fn exec(ctx: CommandContext, args: StatusArgs) -> Result<()> {
    let CommandContext { store, .. } = ctx;
    FragmentStore::validate_name(&args.name)?;

    let fragment = store
        .load(&args.name)?
        .ok_or_else(|| anyhow::anyhow!("Fragment '{}' not found", args.name))?;

    print_header(&format!("Fragment: {}", args.name));
    print_divider_full();

    println!("{}:", "Process State".cyan().bold());

    let is_alive = session_is_alive(&fragment);
    let profile = fragment.profile.as_deref().unwrap_or("sandbox");

    if fragment.command_pid > 0 {
        let status_str = if is_alive {
            fragment.state.to_string()
        } else {
            "stopped".to_string()
        };
        let status_colored = if is_alive {
            status_str.green()
        } else {
            status_str.yellow()
        };

        println!("  {} {}", "PID:".dimmed(), fragment.command_pid);
        if fragment.daemon_pid > 0 {
            println!("  {} {}", "Daemon PID:".dimmed(), fragment.daemon_pid);
        }
        println!("  {} {}", "Status:".dimmed(), status_colored);

        if !is_alive {
            println!("  {} Process no longer exists", "⚠".yellow());
        } else {
            let started = fragment.last_started_at.max(fragment.created_at);
            let uptime = format_uptime(started);
            println!("  {} {}", "Uptime:".dimmed(), uptime);

            if let Some(mem_kb) = get_process_memory(fragment.command_pid) {
                let mem_mb = mem_kb as f64 / 1024.0;
                if let Some(limit_mb) = fragment.launch_spec.as_ref().and_then(|s| s.memory_mb) {
                    println!(
                        "  {} {:.1} MB / {} MB",
                        "Memory:".dimmed(),
                        mem_mb,
                        limit_mb
                    );
                } else {
                    println!("  {} {:.1} MB", "Memory:".dimmed(), mem_mb);
                }
            }
        }
    } else {
        println!("  {} No PID assigned", "N/A".dimmed());
    }

    println!();

    println!("{}:", "Security Layers".cyan().bold());

    let has_mem_limit = fragment
        .launch_spec
        .as_ref()
        .and_then(|s| s.memory_mb)
        .is_some_and(|m| m > 0);
    let security_checks = vec![
        ("Namespace Isolation", profile != "direct"),
        ("Seccomp Filter", profile != "direct"),
        ("Landlock", profile != "direct"),
        ("BPF-LSM", profile != "direct"),
        ("Cgroups v2", has_mem_limit),
    ];

    for (name, configured) in security_checks {
        let status = security_layer_state(is_alive, configured);
        let icon = if is_alive && configured {
            "✓".green()
        } else if configured {
            "○".dimmed()
        } else {
            "⚠".yellow()
        };
        println!("  {} {}: {}", icon, name, status);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dead_or_unassigned_pid_never_reports_active_security_layers() {
        assert_eq!(security_layer_state(false, true), "Inactive (stopped)");
        assert_eq!(security_layer_state(false, false), "Inactive");
        assert_eq!(security_layer_state(true, true), "Active");
        assert_eq!(security_layer_state(true, false), "Inactive");
    }
}
