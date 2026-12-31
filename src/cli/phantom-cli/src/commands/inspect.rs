use anyhow::Result;
use colored::*;

use crate::commands::CommandContext;
use crate::session::{FragmentStore, session_is_alive};

#[derive(clap::Args, Debug, Clone)]
pub struct InspectArgs {
    /// Fragment name
    pub name: String,
    /// Output format
    #[arg(long, default_value = "pretty")]
    pub format: String,
    /// Type of information (config, network, mounts)
    #[arg(long)]
    pub info_type: Option<String>,
}

pub fn exec(ctx: CommandContext, args: InspectArgs) -> Result<()> {
    let CommandContext { store, .. } = ctx;
    FragmentStore::validate_name(&args.name)?;

    let fragment = store
        .load(&args.name)?
        .ok_or_else(|| anyhow::anyhow!("Fragment '{}' not found", args.name))?;

    let alive = session_is_alive(&fragment);
    let profile = fragment.profile.as_deref().unwrap_or("sandbox");
    let memory_mb = fragment.launch_spec.as_ref().and_then(|s| s.memory_mb);
    let cpu_count = fragment.launch_spec.as_ref().and_then(|s| s.cpu_count);
    let network_mode = fragment
        .launch_spec
        .as_ref()
        .and_then(|s| s.network.as_deref());

    let inspect_data = serde_json::json!({
        "name": fragment.name,
        "image": fragment.image,
        "profile": profile,
        "state": fragment.state.to_string(),
        "alive": alive,
        "command_pid": fragment.command_pid,
        "daemon_pid": fragment.daemon_pid,
        "socket": fragment.socket,
        "pty": fragment.pty,
        "memory_mb": memory_mb,
        "cpu_count": cpu_count,
        "network": network_mode,
        "volumes": fragment.volumes,
        "ports": fragment.ports,
        "cap_add": fragment.cap_add,
        "restart_policy": format!("{:?}", fragment.restart_policy),
        "restart_count": fragment.restart_count,
        "exit_code": fragment.exit_code,
        "created_at": fragment.created_at,
        "created_at_human": format_unix_timestamp(fragment.created_at),
    });

    match args.info_type.as_deref() {
        Some("config") => {
            let config_json = serde_json::to_string_pretty(&serde_json::json!({
                "name": fragment.name,
                "image": fragment.image,
                "profile": profile,
                "memory_mb": memory_mb,
                "cpu_count": cpu_count,
                "cap_add": fragment.cap_add,
                "launch_spec": fragment.launch_spec,
            }))?;
            println!("{}", config_json);
        }
        Some("network") => {
            let network_json = serde_json::to_string_pretty(&serde_json::json!({
                "name": fragment.name,
                "network": network_mode.unwrap_or("default"),
                "ports": fragment.ports,
            }))?;
            println!("{}", network_json);
        }
        Some("mounts") => {
            let mounts_json = serde_json::to_string_pretty(&serde_json::json!({
                "name": fragment.name,
                "volumes": fragment.volumes,
            }))?;
            println!("{}", mounts_json);
        }
        _ => {
            if args.format == "json" {
                println!("{}", serde_json::to_string_pretty(&inspect_data)?);
            } else if args.format == "yaml" {
                println!("{}", serde_yaml_ng::to_string(&inspect_data)?);
            } else {
                println!("{}", "Fragment Details".cyan().bold());
                println!("{}", "─".repeat(60).dimmed());
                println!("  {:<15} {}", "Name:".yellow(), fragment.name.cyan());
                if !fragment.image.is_empty() {
                    println!("  {:<15} {}", "Image:".yellow(), fragment.image);
                }
                println!("  {:<15} {}", "Profile:".yellow(), profile);
                println!("  {:<15} {} (alive: {})", "State:".yellow(), fragment.state, alive);
                if fragment.command_pid > 0 {
                    println!("  {:<15} {}", "Command PID:".yellow(), fragment.command_pid);
                }
                if fragment.daemon_pid > 0 {
                    println!("  {:<15} {}", "Daemon PID:".yellow(), fragment.daemon_pid);
                }
                if let Some(mb) = memory_mb {
                    println!("  {:<15} {} MiB", "Memory Limit:".yellow(), mb);
                }
                if let Some(cpus) = cpu_count {
                    println!("  {:<15} {}", "CPU Limit:".yellow(), cpus);
                }
                if !fragment.volumes.is_empty() {
                    println!("  {:<15} {:?}", "Volumes:".yellow(), fragment.volumes);
                }
                if !fragment.ports.is_empty() {
                    println!("  {:<15} {:?}", "Ports:".yellow(), fragment.ports);
                }
            }
        }
    }
    Ok(())
}

fn format_unix_timestamp(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant's civil-from-days algorithm
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, min, sec
    )
}
