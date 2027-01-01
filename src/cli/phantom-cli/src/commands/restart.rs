use crate::commands::CommandContext;
use crate::commands::session::{self, SessionCreateOptions};
use crate::session::{FragmentStore, SessionMeta, SessionState, session_is_alive};
use crate::ui::print_header;
use colored::*;
use std::time::{Duration, Instant};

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

fn parse_timeout(raw: &str) -> Duration {
    let s = raw.trim();
    if let Some(ms) = s.strip_suffix("ms").and_then(|v| v.parse::<u64>().ok()) {
        return Duration::from_millis(ms.max(100));
    }
    if let Some(secs) = s.strip_suffix('s').and_then(|v| v.parse::<u64>().ok()) {
        return Duration::from_secs(secs.max(1));
    }
    if let Some(mins) = s.strip_suffix('m').and_then(|v| v.parse::<u64>().ok()) {
        return Duration::from_secs(mins.max(1).saturating_mul(60));
    }
    if let Ok(secs) = s.parse::<u64>() {
        return Duration::from_secs(secs.max(1));
    }
    Duration::from_secs(10)
}

fn session_active_in_supervisor(meta: &SessionMeta) -> bool {
    if meta.socket.as_os_str().is_empty() || !meta.socket.exists() {
        return false;
    }
    match crate::daemon::list_sessions_in_daemon(&meta.socket) {
        Ok(sessions) => sessions.iter().any(|s| s == &meta.name),
        Err(_) => false,
    }
}

fn wait_for_session_teardown(store: &FragmentStore, meta: &SessionMeta, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let sup_active = session_active_in_supervisor(meta);
        let disk_alive = matches!(store.load(&meta.name), Ok(Some(ref m)) if session_is_alive(m));
        if !sup_active && !disk_alive {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let sup_active = session_active_in_supervisor(meta);
    let disk_alive = matches!(store.load(&meta.name), Ok(Some(ref m)) if session_is_alive(m));
    !sup_active && !disk_alive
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

    let timeout = parse_timeout(&args.timeout);
    if session_is_alive(&fragment) || session_active_in_supervisor(&fragment) {
        println!("  {} Stopping (timeout: {})...", "→".yellow(), args.timeout);
        if args.force {
            println!("  {} Force stop enabled", "→".yellow());
        }
        let _ = store.update(&args.name, |m| {
            m.stop_requested = true;
        });
        crate::commands::stop::signal_fragment(&fragment, args.force)?;
        if !wait_for_session_teardown(store, &fragment, timeout) {
            if !args.force {
                let _ = crate::commands::stop::signal_fragment(&fragment, true);
            }
            if !wait_for_session_teardown(store, &fragment, Duration::from_secs(2)) {
                anyhow::bail!(
                    "Timed out waiting for fragment '{}' to stop before restart",
                    args.name
                );
            }
        }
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

    if let Err(e) = session::create_with_options_and_cwd(&opts, spec.cwd.as_deref()) {
        // Restore dead fragment metadata if session::create deleted it before failing.
        if store.load(&args.name).ok().flatten().is_none() {
            let mut restored = fragment.clone();
            restored.state = SessionState::Dead;
            restored.stop_requested = true;
            let _ = FragmentStore::create(restored);
        }
        return Err(e);
    }
    println!("{} Fragment restarted", "✓".green().bold());
    Ok(())
}
