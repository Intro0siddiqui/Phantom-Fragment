use crate::commands::CommandContext;
use crate::fragment_registry::FragmentStatus;
use crate::ui::print_header;
use colored::*;
use execution_rs::{AdaptiveEngine, ExecutionMode};
use nix::sys::signal::Signal;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(clap::Args, Debug, Clone)]
pub struct RestartArgs {
    /// Fragment name
    pub name: String,
    /// Shutdown timeout
    #[arg(long, default_value = "10s")]
    pub timeout: String,
    /// Force restart
    #[arg(short, long)]
    pub force: bool,
}

pub fn exec(ctx: CommandContext<'_>, args: RestartArgs) -> anyhow::Result<()> {
    let CommandContext {
        config, registry, ..
    } = ctx;
    print_header(&format!("Restarting fragment: {}", args.name));

    registry.with_locked_fragment(&args.name, |fragment| {
        let was_running = fragment.status == FragmentStatus::Running;

        if was_running {
            println!("  {} Stopping (timeout: {})...", "→".yellow(), args.timeout);
            if args.force {
                println!("  {} Force stop enabled", "→".yellow());
            }

            if let Some(pid) = fragment.pid {
                let signal = if args.force {
                    Signal::SIGKILL
                } else {
                    Signal::SIGTERM
                };
                let ref_ts = fragment
                    .last_validated
                    .unwrap_or(fragment.created_at)
                    .max(fragment.created_at);
                let _ = crate::commands::stop::send_validated_signal(pid, ref_ts, signal);
            }
        } else {
            println!("  {} Fragment is not running, starting...", "→".yellow());
        }

        let mode = parse_execution_mode(&fragment.mode);
        let (exec_mode, hardware) = if let Some(custom_profile) = config.get_profile(&fragment.profile) {
            (
                custom_profile.to_execution_mode(),
                custom_profile.to_hardware_profile(),
            )
        } else {
            (mode, None)
        };

        let init_command = "sleep 999999999";
        match AdaptiveEngine::new()?.spawn_detached(exec_mode, init_command, hardware.as_ref(), None) {
            Ok(execution_rs::SpawnOutcome::Completed(code)) => {
                fragment.status = FragmentStatus::Failed;
                Err(anyhow::anyhow!(
                    "Restarted fragment '{}' exited immediately (exit code {})",
                    args.name,
                    code
                ))
            }
            Ok(execution_rs::SpawnOutcome::Pid(new_pid)) => {
                println!("{} New PID {}", "✓ Spawned:".green().bold(), new_pid);

                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();

                fragment.status = FragmentStatus::Running;
                fragment.pid = Some(new_pid as u32);
                fragment.last_validated = Some(now);

                println!("{} Fragment restarted", "✓".green().bold());
                Ok(())
            }
            Err(e) => {
                println!("{} Failed to spawn: {:?}", "✗".red().bold(), e);
                fragment.status = FragmentStatus::Failed;
                Err(anyhow::anyhow!(
                    "Failed to spawn fragment '{}': {:?}",
                    args.name,
                    e
                ))
            }
        }
    })
}

fn parse_execution_mode(mode_str: &str) -> ExecutionMode {
    match mode_str.trim() {
        "Sandbox" => ExecutionMode::Sandbox,
        "Hardened" => ExecutionMode::Hardened,
        "Wasm" => ExecutionMode::Wasm,
        _ => ExecutionMode::Sandbox,
    }
}
