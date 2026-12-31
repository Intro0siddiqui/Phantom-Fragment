use crate::commands::CommandContext;
use crate::session::{FragmentStore, SessionLaunchSpec, SessionMeta, SessionState};
use crate::ui;
use colored::Colorize;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(clap::Args, Debug, Clone)]
pub struct CreateArgs {
    /// Fragment name
    #[arg(short, long, default_value = "myfragment")]
    pub name: String,

    /// Security profile (direct, sandbox, hardened, wasm)
    #[arg(short, long, default_value = "sandbox")]
    pub profile: String,

    /// Optional base image name to record on the fragment
    #[arg(short, long)]
    pub image: Option<String>,

    /// Persist fragment metadata to FragmentStore
    #[arg(long, default_value_t = true)]
    pub persist: bool,

    /// Network configuration (e.g., bridge, host, none)
    #[arg(long)]
    pub network: Option<String>,
}

pub async fn exec(ctx: CommandContext<'_>, args: CreateArgs) -> anyhow::Result<()> {
    let CommandContext { config, store, .. } = ctx;
    let CreateArgs {
        name,
        profile,
        image,
        persist,
        network,
    } = args;

    FragmentStore::validate_name(&name)?;

    println!("{} {}", "Creating fragment:".green().bold(), name.cyan());

    if let Some(ref net_config) = network {
        println!("  {} {}", "Network:".yellow(), net_config.cyan());
    }

    if store.load(&name)?.is_some() {
        ui::error_with_prefix("Error:", &format!("Fragment '{}' already exists", name));
        std::process::exit(1);
    }

    let hardware = config
        .get_profile(&profile)
        .and_then(|p| p.to_hardware_profile());

    let memory_mb = hardware.as_ref().map(|h| h.memory_mb as u64);
    let cpu_count = hardware.as_ref().map(|h| h.cpu_count as u64);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let meta = SessionMeta {
        name: name.clone(),
        image: image.unwrap_or_default(),
        profile: Some(profile.clone()),
        daemon_pid: 0,
        command_pid: 0,
        socket: PathBuf::new(),
        pty: false,
        state: SessionState::Dead,
        created_at: now,
        last_attached: 0,
        exit_code: None,
        freeze_after: None,
        checkpoint_dir: None,
        volumes: Vec::new(),
        ports: Vec::new(),
        cap_add: Vec::new(),
        healthcheck: None,
        restart_policy: crate::healthcheck::RestartPolicy::No,
        restart_count: 0,
        launch_spec: Some(SessionLaunchSpec {
            command: String::new(),
            args: Vec::new(),
            env: std::collections::HashMap::new(),
            cwd: None,
            user: None,
            network,
            memory_mb,
            cpu_count,
        }),
        stop_requested: true,
        last_started_at: 0,
    };

    if persist {
        let _lock = store.lock(&name)?;
        store.save_locked(&meta)?;
    }

    println!("  {} {}", "Profile:".yellow(), profile);
    println!("  {} stopped (use `phantom session create` to launch a live fragment)", "State:".yellow());
    println!("{} Fragment '{}' registered", "✓".green().bold(), name.cyan());

    Ok(())
}
