use anyhow::{Context, Result};
use colored::*;
use std::fs;
use std::path::PathBuf;
use tokio_stream::StreamExt;

use crate::commands::CommandContext;
use crate::fragment_registry::FragmentRegistry;
use crate::io_utils::{follow_file_from, get_log_path, tail_file};
use crate::session::{SessionStore, session_is_alive};
use crate::ui::print_header;

#[derive(clap::Args, Debug, Clone)]
pub struct MonitorArgs {
    /// Fragment or session name
    pub name: String,
    /// Show metrics
    #[arg(long)]
    pub metrics: bool,
    /// Show logs
    #[arg(long)]
    pub logs: bool,
    /// Follow output
    #[arg(short, long)]
    pub follow: bool,
}

fn read_process_rss_kb(pid: u32) -> Option<u64> {
    let content = fs::read_to_string(format!("/proc/{}/status", pid)).ok()?;
    for line in content.lines() {
        if line.starts_with("VmRSS:") {
            return line
                .split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u64>().ok());
        }
    }
    None
}

async fn show_or_follow_log_file(log_path: PathBuf, follow: bool) -> Result<()> {
    println!("{}:", "Recent Logs".yellow());
    let start_offset = if follow {
        fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0)
    } else {
        0
    };
    if let Ok(lines) = tail_file(log_path.clone(), 10) {
        for line in &lines {
            println!("  {}", line.dimmed());
        }
    }
    if follow {
        println!();
        println!("{} Following logs (Ctrl+C to exit)...", "→".yellow());
        let mut stream = follow_file_from(log_path, start_offset)
            .await
            .context("Failed to follow logs")?;
        while let Some(line_result) = stream.next().await {
            let line = line_result.context("Failed to read log line")?;
            println!("  {}", line);
        }
    }
    Ok(())
}

pub async fn exec(ctx: CommandContext<'_>, args: MonitorArgs) -> Result<()> {
    let CommandContext {
        registry, paths, ..
    } = ctx;

    let show_metrics = args.metrics || (!args.metrics && !args.logs);

    if let Some(fragment) = registry.get(&args.name).cloned() {
        print_header(&format!("Monitoring fragment: {}", args.name));

        if show_metrics {
            let is_alive = fragment
                .pid
                .map(FragmentRegistry::validate_pid)
                .unwrap_or(false);
            let live_status = if is_alive {
                "Running".green()
            } else {
                format!("{:?} (not running)", fragment.status).yellow()
            };

            println!("{}:", "Metrics".yellow());
            println!("  {:<20} {}", "Status:", live_status);
            println!("  {:<20} {:?}", "PID:", fragment.pid);
            if let Some(rss_kb) = fragment.pid.filter(|_| is_alive).and_then(read_process_rss_kb) {
                println!(
                    "  {:<20} {:.1} MB (limit: {} KB)",
                    "Memory:",
                    rss_kb as f64 / 1024.0,
                    fragment.memory_kb
                );
            } else {
                println!("  {:<20} {} KB (configured)", "Memory:", fragment.memory_kb);
            }
            println!("  {:<20} {}", "Mode:", fragment.mode);
            println!("  {:<20} {}", "Profile:", fragment.profile);
            println!();
        }

        if args.logs || args.follow {
            let log_path = paths.logs().join(format!("{}.log", args.name));
            if log_path.exists() {
                show_or_follow_log_file(log_path, args.follow).await?;
            } else {
                println!("{} No logs available", "Note:".yellow());
            }
        }
        return Ok(());
    }

    let store = SessionStore::new();
    if let Some(meta) = store.load(&args.name)? {
        print_header(&format!("Monitoring session: {}", args.name));
        let alive = session_is_alive(&meta);

        if show_metrics {
            println!("{}:", "Metrics".yellow());
            println!("  {:<20} Session", "Type:");
            println!("  {:<20} {}", "Image:", meta.image);
            println!(
                "  {:<20} {}",
                "Profile:",
                meta.profile.as_deref().unwrap_or("sandbox")
            );
            let state_str = if alive {
                meta.state.to_string().green()
            } else {
                format!("{} (stopped)", meta.state).yellow()
            };
            println!("  {:<20} {}", "State:", state_str);
            println!("  {:<20} {}", "Command PID:", meta.command_pid);
            println!("  {:<20} {}", "Daemon PID:", meta.daemon_pid);
            if alive && let Some(rss_kb) = read_process_rss_kb(meta.command_pid) {
                println!("  {:<20} {:.1} MB", "Memory (RSS):", rss_kb as f64 / 1024.0);
            }
            if alive && let Ok(dm) = crate::daemon::get_metrics_from_daemon(&meta.socket) {
                println!("  {:<20} {}s", "Daemon Uptime:", dm.uptime_secs);
                println!("  {:<20} {}", "Active Children:", dm.active_children);
                println!("  {:<20} {}", "Total Requests:", dm.total_requests);
            }
            println!();
        }

        if args.logs || args.follow {
            let log_path = get_log_path(&args.name);
            if log_path.exists() {
                show_or_follow_log_file(log_path, args.follow).await?;
            } else if alive {
                println!("{}:", "Session Logs".yellow());
                if args.follow {
                    println!("{} Following session logs (Ctrl+C to exit)...", "→".yellow());
                }
                let socket = meta.socket.clone();
                let name = args.name.clone();
                let follow = args.follow;
                tokio::task::spawn_blocking(move || {
                    crate::commands::services::fetch_daemon_session_logs(
                        &socket, &name, 10, follow, "",
                    )
                })
                .await
                .context("session monitor log task panicked")??;
            } else {
                println!("{} No logs available (session is not running)", "Note:".yellow());
            }
        }
        return Ok(());
    }

    anyhow::bail!("Fragment or session '{}' not found", args.name)
}
