use crate::commands::CommandContext;
use crate::commands::session::{self, SessionCreateOptions};
use crate::session::{FragmentStore, SessionState, session_is_alive};
use crate::ui::print_header;
use colored::*;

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
    let CommandContext { store, .. } = ctx;
    FragmentStore::validate_name(&args.name)?;

    print_header(&format!("Restarting fragment: {}", args.name));

    let fragment = store
        .load(&args.name)?
        .ok_or_else(|| anyhow::anyhow!("Fragment '{}' not found", args.name))?;

    let spec = fragment.launch_spec.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "Fragment '{}' has no launch specification; use `phantom session create` to launch a runnable fragment",
            args.name
        )
    })?;

    if fragment.image.is_empty() || spec.command.is_empty() {
        anyhow::bail!(
            "Fragment '{}' has no runnable image/command; use `phantom session create` to launch it",
            args.name
        );
    }

    if session_is_alive(&fragment) {
        println!("  {} Stopping (timeout: {})...", "→".yellow(), args.timeout);
        if args.force {
            println!("  {} Force stop enabled", "→".yellow());
        }
        let _ = store.update(&args.name, |m| {
            m.stop_requested = true;
        });
        crate::commands::stop::signal_fragment(&fragment, args.force)?;
        let _ = store.update(&args.name, |m| {
            m.state = SessionState::Dead;
            m.stop_requested = true;
        });
    } else {
        println!("  {} Fragment is not running, starting...", "→".yellow());
    }

    let mut cmd = Vec::with_capacity(1 + spec.args.len());
    cmd.push(spec.command.clone());
    cmd.extend(spec.args.iter().cloned());

    let volume_specs: Vec<String> = fragment
        .volumes
        .iter()
        .map(|v| {
            let src = v
                .volume_name
                .as_deref()
                .map(str::to_string)
                .unwrap_or_else(|| v.source.display().to_string());
            let mode = if v.read_only { ":ro" } else { "" };
            format!("{src}:{}{mode}", v.target.display())
        })
        .collect();
    let port_specs: Vec<String> = fragment
        .ports
        .iter()
        .map(|p| format!("{}:{}:{}/{}", p.host_ip, p.host_port, p.guest_port, p.protocol))
        .collect();

    let profile = fragment.profile.as_deref().unwrap_or("sandbox");
    let opts = SessionCreateOptions {
        image: &fragment.image,
        cmd: &cmd,
        name: &args.name,
        profile,
        freeze_after: fragment.freeze_after,
        detach: true,
        restart: fragment.restart_policy,
        env: &spec.env,
        healthcheck: fragment.healthcheck.as_ref(),
        volumes: &volume_specs,
        cap_add: &fragment.cap_add,
        ports: &port_specs,
        tty: fragment.pty,
    };

    session::create_with_options_and_cwd(&opts, spec.cwd.as_deref())?;
    println!("{} Fragment restarted", "✓".green().bold());
    Ok(())
}
