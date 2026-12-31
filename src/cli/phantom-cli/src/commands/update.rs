use anyhow::{Context, Result};
use colored::*;
use std::path::PathBuf;

use crate::commands::CommandContext;
use crate::commands::restart::{self, RestartArgs};
use crate::session::{FragmentStore, SessionLaunchSpec, session_is_alive};
use crate::ui::print_header;

#[derive(clap::Args, Debug, Clone)]
pub struct UpdateArgs {
    /// Fragment name
    pub name: String,
    /// CPU limit (cores, e.g. 0.5, 2)
    #[arg(long)]
    pub cpu: Option<f64>,
    /// Memory limit (e.g. 512M, 2G, or bare MiB number)
    #[arg(long)]
    pub memory: Option<String>,
    /// Restart after update
    #[arg(long)]
    pub restart: bool,
}

/// Parse a human-readable memory size string into KiB.
///
/// Accepts Docker-style suffixes (`K`/`KB`/`KiB`, `M`/`MB`/`MiB`, `G`/`GB`/`GiB`, `B`)
/// and bare integers interpreted as MiB (matching `phantom run -m`).
pub(crate) fn parse_memory_to_kb(raw: &str) -> Result<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("memory limit cannot be empty");
    }

    let split_at = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let (num_str, unit_raw) = trimmed.split_at(split_at);
    if num_str.is_empty() {
        anyhow::bail!("invalid memory limit '{}': missing numeric value", raw);
    }

    let value: u64 = num_str
        .parse()
        .with_context(|| format!("invalid memory limit '{}'", raw))?;
    if value == 0 {
        anyhow::bail!("memory limit must be greater than 0");
    }

    let kb = match unit_raw.trim().to_ascii_lowercase().as_str() {
        "" | "m" | "mb" | "mib" => value
            .checked_mul(1024)
            .ok_or_else(|| anyhow::anyhow!("memory limit '{}' overflows", raw))?,
        "k" | "kb" | "kib" => value,
        "g" | "gb" | "gib" => value
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow::anyhow!("memory limit '{}' overflows", raw))?,
        "b" => value.div_ceil(1024),
        other => anyhow::bail!(
            "unsupported memory unit '{}' in '{}' (use K, M, G, or bare MiB)",
            other,
            raw
        ),
    };

    Ok(kb)
}

fn validate_cpu_limit(cpu: f64) -> Result<u32> {
    if !cpu.is_finite() || cpu <= 0.0 {
        anyhow::bail!("CPU limit must be a positive finite number (got {})", cpu);
    }
    let rounded = cpu.ceil();
    if rounded > u32::MAX as f64 {
        anyhow::bail!("CPU limit {} exceeds maximum supported cores", cpu);
    }
    Ok(rounded as u32)
}

/// Attempt to locate a writable Phantom-owned cgroup v2 directory for `pid`.
fn find_writable_phantom_cgroup(pid: u32) -> Option<PathBuf> {
    let proc_cgroup = std::fs::read_to_string(format!("/proc/{}/cgroup", pid)).ok()?;
    let rel = cgroups_rs::parse_cgroup_v2_path(&proc_cgroup)?;
    let trimmed = rel.trim_start_matches('/');
    if trimmed.is_empty() || !trimmed.contains("phantom") {
        return None;
    }
    let full = PathBuf::from("/sys/fs/cgroup").join(trimmed);
    if full.is_dir() { Some(full) } else { None }
}

pub fn exec(ctx: CommandContext<'_>, args: UpdateArgs) -> Result<()> {
    FragmentStore::validate_name(&args.name)?;
    let fragment = ctx
        .store
        .load(&args.name)?
        .ok_or_else(|| anyhow::anyhow!("Fragment '{}' not found", args.name))?;

    if args.cpu.is_none() && args.memory.is_none() && !args.restart {
        print_header(&format!("Updating fragment: {}", args.name));
        println!("  {} No changes specified", "Warning:".yellow());
        return Ok(());
    }

    let parsed_memory_kb = match &args.memory {
        Some(raw) => Some(parse_memory_to_kb(raw)?),
        None => None,
    };
    let parsed_cpu_count = match args.cpu {
        Some(cpu) => Some(validate_cpu_limit(cpu)?),
        None => None,
    };

    print_header(&format!("Updating fragment: {}", args.name));

    if let Some(cpu_val) = args.cpu {
        println!("  {} CPU limit: {} cores", "→".yellow(), cpu_val);
    }
    if let Some(mem_kb) = parsed_memory_kb {
        println!(
            "  {} Memory limit: {} KB ({:.1} MiB)",
            "→".yellow(),
            mem_kb,
            mem_kb as f64 / 1024.0
        );
    }

    if parsed_memory_kb.is_some() || parsed_cpu_count.is_some() {
        ctx.store.update(&args.name, |meta| {
            let spec = meta
                .launch_spec
                .get_or_insert_with(SessionLaunchSpec::default);
            if let Some(mem_kb) = parsed_memory_kb {
                spec.memory_mb = Some(mem_kb.div_ceil(1024));
            }
            if let Some(cpus) = parsed_cpu_count {
                spec.cpu_count = Some(cpus as u64);
            }
        })?;
        println!("  {} Persisted updated limits to fragment store", "✓".green());
    }

    // Apply live cgroup v2 limits if the fragment is running inside a delegated
    // Phantom cgroup; degrade gracefully on rootless hosts without delegation.
    let pid = fragment.command_pid;
    if pid > 0
        && session_is_alive(&fragment)
        && health_rs::is_process_alive(pid)
        && (parsed_memory_kb.is_some() || args.cpu.is_some())
    {
        if let Some(cg_path) = find_writable_phantom_cgroup(pid) {
            let cg = cgroups_rs::CgroupManager::new(&cg_path.to_string_lossy());
            let mut applied_any = false;
            if let Some(mem_kb) = parsed_memory_kb {
                let mem_mb = mem_kb.div_ceil(1024);
                match cg.set_memory_limit(mem_mb) {
                    Ok(()) => {
                        println!(
                            "  {} Applied live cgroup memory.max ({} MiB)",
                            "✓".green(),
                            mem_mb
                        );
                        applied_any = true;
                    }
                    Err(e) => {
                        println!(
                            "  {} Could not apply live cgroup memory limit: {}",
                            "⚠".yellow(),
                            e
                        );
                    }
                }
            }
            if let Some(cpu_val) = args.cpu {
                match cg.set_cpu_quota(cpu_val as f32) {
                    Ok(()) => {
                        println!(
                            "  {} Applied live cgroup cpu.max ({} cores)",
                            "✓".green(),
                            cpu_val
                        );
                        applied_any = true;
                    }
                    Err(e) => {
                        println!(
                            "  {} Could not apply live cgroup CPU limit: {}",
                            "⚠".yellow(),
                            e
                        );
                    }
                }
            }
            if !applied_any {
                println!(
                    "  {} Saved limits will take effect once cgroups are writable or on restart",
                    "ℹ".cyan()
                );
            }
        } else {
            println!(
                "  {} No delegated cgroup for PID {}; limits saved to fragment store (will apply when cgroup delegation is available)",
                "ℹ".cyan(),
                pid
            );
        }
    }

    if args.restart {
        println!("  {} Restarting fragment...", "→".yellow());
        restart::exec(
            ctx,
            RestartArgs {
                name: args.name,
                timeout: "10s".to_string(),
                force: false,
            },
        )?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_memory_to_kb_handles_units_and_rejects_invalid() {
        assert_eq!(parse_memory_to_kb("512").unwrap(), 512 * 1024);
        assert_eq!(parse_memory_to_kb("256m").unwrap(), 256 * 1024);
        assert_eq!(parse_memory_to_kb("256MiB").unwrap(), 256 * 1024);
        assert_eq!(parse_memory_to_kb("2G").unwrap(), 2 * 1024 * 1024);
        assert_eq!(parse_memory_to_kb("1024K").unwrap(), 1024);
        assert_eq!(parse_memory_to_kb("2048B").unwrap(), 2);

        assert!(parse_memory_to_kb("").is_err());
        assert!(parse_memory_to_kb("0M").is_err());
        assert!(parse_memory_to_kb("abc").is_err());
        assert!(parse_memory_to_kb("10TB").is_err());
    }

    #[test]
    fn validate_cpu_limit_rejects_non_positive_and_non_finite() {
        assert_eq!(validate_cpu_limit(0.5).unwrap(), 1);
        assert_eq!(validate_cpu_limit(2.0).unwrap(), 2);
        assert!(validate_cpu_limit(0.0).is_err());
        assert!(validate_cpu_limit(-1.0).is_err());
        assert!(validate_cpu_limit(f64::NAN).is_err());
        assert!(validate_cpu_limit(f64::INFINITY).is_err());
    }
}
