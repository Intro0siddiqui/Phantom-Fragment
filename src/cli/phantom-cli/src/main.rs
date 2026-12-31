use clap::{Parser, Subcommand};

#[deny(unsafe_code)]
mod cdi;
mod commands;
mod config;
mod daemon;
#[deny(unsafe_code)]
mod device_spec;
mod engine;
mod fragment_pool;
#[deny(unsafe_code)]
mod healthcheck;
mod io_utils;
mod layer;
mod permission_prompt;
pub mod session;
mod subid;
mod supervision;
mod ui;
#[deny(unsafe_code)]
mod volume_spec;

use commands::CommandContext;
use session::FragmentStore;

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
    #[cfg(feature = "migrate")]
    Migrate(phantom_migrate::Args),
    /// Build images from Fragmentfiles
    Build(phantom_build::Args),
    /// Pull an OCI image into the local rootfs cache
    Pull(commands::pull::PullArgs),
    /// List available images
    Images(commands::images::ImagesArgs),
    /// Remove a cached local image
    Rmi {
        /// Image reference to remove
        image: String,
    },
    /// Export a cached local image to an OCI archive tarball (.tar or .tar.gz)
    Save {
        /// Image reference to export
        image: String,
        /// Output tarball path (.tar or .tar.gz)
        #[arg(short = 'o', long = "output")]
        output: std::path::PathBuf,
    },
    /// Import an OCI archive tarball (.tar or .tar.gz) into the local image cache
    Load {
        /// Input tarball path (.tar or .tar.gz)
        #[arg(short = 'i', long = "input")]
        input: std::path::PathBuf,
        /// Optional image reference override
        #[arg(short = 't', long = "tag")]
        tag: Option<String>,
    },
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
    /// Optional Docker-compatible REST API over stdio or idle-exiting Unix socket
    #[cfg(feature = "docker-api")]
    Api(commands::api::ApiArgs),
    /// System transport commands (e.g. `dial-stdio` for `ssh://` clients)
    #[cfg(feature = "docker-api")]
    System {
        #[command(subcommand)]
        command: commands::api::SystemCommands,
    },
    /// Declarative TOML service orchestration commands
    #[command(visible_alias = "service")]
    Services {
        #[command(subcommand)]
        command: commands::services::ServicesCommands,
    },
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
    #[cfg(feature = "debug")]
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

// Keep `main()` synchronous so `--version`, `--help`, internal daemon/relay
// entrypoints, and the synchronous subcommands never spin up a Tokio reactor.
// Async commands build a single-threaded `current_thread` runtime on demand.
fn block_on<F: std::future::Future>(fut: F) -> anyhow::Result<F::Output> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| anyhow::anyhow!("Failed to build Tokio runtime: {}", e))?;
    Ok(rt.block_on(fut))
}

fn load_config_and_store() -> (config::Config, FragmentStore) {
    let app_config = config::Config::load().unwrap_or_else(|e| {
        eprintln!("Warning: Failed to load config: {}", e);
        config::Config::default()
    });
    let store = FragmentStore::new();
    (app_config, store)
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();

    // Fast path for `phantom --version` / `-V`: skip logger, clap tree, config, and Tokio.
    if args.len() == 2 && (args[1] == "--version" || args[1] == "-V") {
        println!("phantom {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    // Fast single-threaded path for re-exec'd warm mother (before logger/Tokio)
    if args.iter().any(|a| a == "--internal-warm-mother") {
        return daemon::run_warm_mother_from_args(&args);
    }

    // Initialize structured logging
    init_logging();

    // Check for internal daemon mode BEFORE CLI parsing
    if args.iter().any(|a| a == "--internal-warm-daemon") {
        return daemon::run_daemon_mode(&args);
    }
    if args.iter().any(|a| a == "--internal-supervisor") {
        return daemon::run_supervisor_mode(&args);
    }
    if args.iter().any(|a| a == "--internal-session-relay") {
        return daemon::relay::run_session_relay_from_args(&args);
    }

    // Try to run the main logic, handling NeedSudo errors
    match run_cli() {
        Ok(()) => Ok(()),
        Err(e) => {
            // Check if this is a NeedSudo error by checking the error message
            let error_msg = e.to_string();
            if error_msg.contains("Permission denied") && error_msg.contains("sudo") {
                return permission_prompt::reexec_with_sudo();
            }
            Err(e)
        }
    }
}

fn run_cli() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // Commands that need neither Config nor FragmentStore.
    match cli.command {
        #[cfg(feature = "migrate")]
        Commands::Migrate(args) => return phantom_migrate::run(args),
        Commands::Build(args) => {
            if args.verbose {
                let _ = env_logger::Builder::from_env(
                    env_logger::Env::default().default_filter_or("debug"),
                )
                .try_init();
            }
            return block_on(phantom_build::run(args))?;
        }
        Commands::Pull(args) => return block_on(commands::pull::exec(args))?,
        Commands::Save { image, output } => return commands::images::save(&image, &output),
        Commands::Load { input, tag } => return commands::images::load(&input, tag.as_deref()),
        Commands::Explain(args) => return commands::explain::exec(args),
        other => {
            let (app_config, store) = load_config_and_store();
            let ctx = CommandContext::new(&app_config, &store);

            match other {
                Commands::Create(args) => block_on(commands::create::exec(ctx, args))??,
                Commands::Run(args) => block_on(commands::run::exec(ctx, args))??,
                Commands::List(args) => commands::list::exec(ctx, args)?,
                Commands::Logs(args) => block_on(commands::logs::exec(ctx, args))??,
                Commands::Destroy(args) => commands::delete::exec(ctx, args)?,
                Commands::Health(args) => commands::health::exec(ctx, args)?,
                #[cfg(feature = "docker-api")]
                Commands::Api(args) => block_on(commands::api::exec(ctx, args))??,
                #[cfg(feature = "docker-api")]
                Commands::System { command } => {
                    block_on(commands::api::exec_system(ctx, command))??
                }
                Commands::Services { command } => {
                    block_on(commands::services::exec(ctx, command))??
                }
                Commands::Session { command } => commands::session::exec(ctx, command)?,
                Commands::Warm { command } => block_on(commands::warm::exec(ctx, command))??,
                Commands::Metrics { command } => commands::metrics::exec(ctx, command)?,
                Commands::Clean(args) => commands::clean::exec(ctx, args)?,
                Commands::Search(args) => block_on(commands::search::exec(ctx, args))??,
                Commands::Images(args) => commands::images::exec(ctx, args)?,
                Commands::Rmi { image } => commands::images::exec(
                    ctx,
                    commands::images::ImagesArgs {
                        list: false,
                        stats: false,
                        remove: Some(image),
                        prune: false,
                    },
                )?,
                Commands::Network { command } => block_on(commands::network::exec(ctx, command))??,
                Commands::Profile { command } => commands::profile::exec(ctx, command)?,
                Commands::Inspect(args) => commands::inspect::exec(ctx, args)?,
                Commands::Update(args) => commands::update::exec(ctx, args)?,
                Commands::Restart(args) => commands::restart::exec(ctx, args)?,
                Commands::Monitor(args) => block_on(commands::monitor::exec(ctx, args))??,
                Commands::Benchmark(args) => commands::benchmark::exec(ctx, args)?,
                Commands::Volume { command } => block_on(commands::volume::exec(ctx, command))??,
                Commands::Security { command } => {
                    block_on(commands::security::exec(ctx, command))??
                }
                Commands::Registry { command } => {
                    block_on(commands::registry::exec(ctx, command))??
                }
                #[cfg(feature = "debug")]
                Commands::Debug { command } => commands::debug::exec(ctx, command)?,
                Commands::Stop(args) => commands::stop::exec(ctx, args)?,
                Commands::Status(args) => commands::status::exec(ctx, args)?,
                #[cfg(feature = "migrate")]
                Commands::Migrate(_) => unreachable!(),
                Commands::Build(_)
                | Commands::Pull(_)
                | Commands::Save { .. }
                | Commands::Load { .. }
                | Commands::Explain(_) => unreachable!(),
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod cli_tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_debug_assert() {
        Cli::command().debug_assert();
    }
}
