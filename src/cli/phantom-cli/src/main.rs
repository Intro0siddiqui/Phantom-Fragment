use clap::{Parser, Subcommand};
use colored::Colorize;

mod commands;
mod config;
mod daemon;
mod engine;
mod fragment_pool;
mod fragment_registry;
#[deny(unsafe_code)]
mod healthcheck;
mod io_utils;
mod layer;
mod permission_prompt;
pub mod session;
mod ui;
#[deny(unsafe_code)]
mod volume_spec;

use commands::CommandContext;
use fragment_registry::FragmentRegistry;

/// Initialize logging for the application
fn init_logging() {
    let use_json = std::env::var("PHANTOM_LOG_JSON")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let mut builder = env_logger::Builder::from_env(env_logger::Env::default());
    if use_json {
        builder.format(|buf, record| {
            use std::io::Write;
            let msg = serde_json::to_string(&record.args().to_string()).unwrap_or_default();
            writeln!(
                buf,
                r#"{{"level":"{}","target":"{}","message":{}}}"#,
                record.level(),
                record.target(),
                msg
            )
        });
    }
    let _ = builder.try_init();
    log::debug!("Logging initialized");
}

#[derive(Parser)]
#[command(name = "phantom")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "Phantom Fragment Runtime", long_about = None)]
struct Cli {
    /// Internal: Run as warm daemon (hidden)
    #[arg(long, hide = true)]
    internal_warm_daemon: bool,

    /// Internal: Socket path for daemon (hidden)
    #[arg(long, hide = true)]
    socket: Option<String>,

    /// Internal: Rootfs path for daemon (hidden)
    #[arg(long, hide = true)]
    rootfs: Option<String>,

    /// Internal: CPU count for daemon (hidden)
    #[arg(long, hide = true)]
    cpu_count: Option<usize>,

    /// Internal: Memory MB for daemon (hidden)
    #[arg(long, hide = true)]
    memory_mb: Option<usize>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a new fragment
    Create(commands::create::CreateArgs),
    /// Run a command in a fragment
    Run(commands::run::RunArgs),
    /// List active fragments
    List(commands::list::ListArgs),
    /// View logs from a fragment
    Logs(commands::logs::LogsArgs),
    /// Destroy a fragment
    Destroy(commands::delete::DeleteArgs),
    /// Check system health
    Health(commands::health::HealthArgs),
    /// Show system metrics and start metrics server
    Metrics {
        #[command(subcommand)]
        command: commands::metrics::MetricsCommands,
    },
    /// Clean up rootfs images
    Clean(commands::clean::CleanArgs),
    /// Search for images on Docker Hub
    #[command(visible_alias = "s")]
    Search(commands::search::SearchArgs),
    /// Migration tools
    Migrate(phantom_migrate::Args),
    /// Build images from Fragmentfiles
    Build(phantom_build::Args),
    /// List available images
    Images(commands::images::ImagesArgs),
    /// Network management commands
    Network {
        #[command(subcommand)]
        command: commands::network::NetworkCommands,
    },
    /// Profile management commands
    Profile {
        #[command(subcommand)]
        command: commands::profile::ProfileCommands,
    },
    /// Inspect fragment details
    Inspect(commands::inspect::InspectArgs),
    /// Update fragment configuration
    Update(commands::update::UpdateArgs),
    /// Restart a fragment
    Restart(commands::restart::RestartArgs),
    /// Monitor fragment in real-time
    Monitor(commands::monitor::MonitorArgs),
    /// Session management commands
    Session {
        #[command(subcommand)]
        command: commands::session::SessionCommands,
    },
    /// Warm fragment pool management (experimental)
    Warm {
        #[command(subcommand)]
        command: commands::warm::WarmCommands,
    },
    /// Run performance benchmarks
    Benchmark(commands::benchmark::BenchmarkArgs),
    /// Volume management commands
    Volume {
        #[command(subcommand)]
        command: commands::volume::VolumeCommands,
    },
    /// Security commands
    Security {
        #[command(subcommand)]
        command: commands::security::SecurityCommands,
    },
    /// Registry management commands
    Registry {
        #[command(subcommand)]
        command: commands::registry::RegistryCommands,
    },
    /// Debug commands
    Debug {
        #[command(subcommand)]
        command: commands::debug::DebugCommands,
    },
    /// Stop a running fragment
    Stop(commands::stop::StopArgs),
    /// Show detailed fragment status
    Status(commands::status::StatusArgs),
    /// Document the security model
    Explain(commands::explain::ExplainArgs),
}

// The CLI is sequential: every command awaits one thing at a time, and the only
// concurrency it needs (the warm daemon's listener) builds its own multi-thread
// runtime. A multi-thread runtime here spawned one worker per core before the
// command was even parsed, which measured ~1.4 ms of the process start.
#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    // Initialize structured logging with tracing
    init_logging();

    // Check for internal daemon mode BEFORE CLI parsing
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--internal-warm-daemon") {
        return daemon::run_daemon_mode(&args);
    }
    if args.iter().any(|a| a == "--internal-session-relay") {
        return daemon::relay::run_session_relay_from_args(&args);
    }

    // Try to run the main logic, handling NeedSudo errors
    match run_cli().await {
        Ok(()) => Ok(()),
        Err(e) => {
            // Check if this is a NeedSudo error by checking the error message
            let error_msg = e.to_string();
            if error_msg.contains("Permission denied") && error_msg.contains("sudo") {
                return reexec_with_sudo();
            }
            Err(e)
        }
    }
}

/// Re-execute the current process with sudo
fn reexec_with_sudo() -> anyhow::Result<()> {
    use std::process::Command;

    let args: Vec<String> = std::env::args().collect();
    let program = &args[0];

    println!("{} Re-executing with sudo...", "ℹ️".blue());

    let status = Command::new("sudo")
        .arg("-E") // Preserve environment
        .arg(program)
        .args(&args[1..])
        .status()?;

    if status.success() {
        Ok(())
    } else {
        anyhow::bail!("sudo execution failed with status: {}", status)
    }
}

async fn run_cli() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let app_config = config::Config::load().unwrap_or_else(|e| {
        eprintln!("Warning: Failed to load config: {}", e);
        config::Config::default()
    });

    let mut registry = FragmentRegistry::new()?;

    match cli.command {
        Commands::Create(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::create::exec(ctx, args).await?;
        }
        Commands::Run(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::run::exec(ctx, args).await?;
        }
        Commands::List(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::list::exec(ctx, args)?;
        }
        Commands::Logs(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::logs::exec(ctx, args).await?;
        }
        Commands::Destroy(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::delete::exec(ctx, args)?;
        }
        Commands::Health(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::health::exec(ctx, args)?;
        }
        Commands::Session { command } => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::session::exec(ctx, command)?;
        }
        Commands::Warm { command } => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::warm::exec(ctx, command).await?;
        }
        Commands::Metrics { command } => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::metrics::exec(ctx, command)?;
        }
        Commands::Clean(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::clean::exec(ctx, args)?;
        }
        Commands::Migrate(args) => {
            phantom_migrate::run(args)?;
        }
        Commands::Build(args) => {
            if args.verbose {
                let _ = env_logger::Builder::from_env(
                    env_logger::Env::default().default_filter_or("debug"),
                )
                .try_init();
            }
            phantom_build::run(args).await?;
        }
        Commands::Search(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::search::exec(ctx, args).await?;
        }
        Commands::Images(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::images::exec(ctx, args)?;
        }
        Commands::Network { command } => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::network::exec(ctx, command).await?;
        }
        Commands::Profile { command } => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::profile::exec(ctx, command)?;
        }
        Commands::Inspect(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::inspect::exec(ctx, args)?;
        }
        Commands::Update(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::update::exec(ctx, args)?;
        }
        Commands::Restart(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::restart::exec(ctx, args)?;
        }
        Commands::Monitor(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::monitor::exec(ctx, args)?;
        }
        Commands::Benchmark(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::benchmark::exec(ctx, args)?;
        }
        Commands::Volume { command } => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::volume::exec(ctx, command).await?;
        }
        Commands::Security { command } => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::security::exec(ctx, command).await?;
        }
        Commands::Registry { command } => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::registry::exec(ctx, command).await?;
        }
        Commands::Debug { command } => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::debug::exec(ctx, command)?;
        }
        Commands::Stop(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::stop::exec(ctx, args)?;
        }
        Commands::Status(args) => {
            let ctx = CommandContext::new(&app_config, &mut registry);
            commands::status::exec(ctx, args)?;
        }
        Commands::Explain(args) => {
            commands::explain::exec(args)?;
        }
    }

    Ok(())
}
