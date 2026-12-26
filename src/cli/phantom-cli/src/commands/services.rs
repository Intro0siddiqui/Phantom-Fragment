use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio_stream::StreamExt;

use crate::commands::CommandContext;
use crate::commands::session::{self, SessionCreateOptions};
use crate::commands::warm::{self, WarmCommands};
use crate::config::{Config, ServiceConfig};
use crate::fragment_pool::FragmentPool;
use crate::healthcheck::RestartPolicy;
use crate::io_utils::{follow_file, get_log_path, read_file_lines, strip_timestamp, tail_file};
use crate::session::{SessionState, SessionStore, session_is_alive};
use crate::supervision::{SupervisionConfig, notify_ready, notify_stopping};
use crate::ui;

#[derive(clap::Subcommand, Clone, Debug)]
pub enum ServicesCommands {
    /// Start services defined in a phantom.toml file in dependency order
    Up {
        /// Path to the TOML file defining [services.*]
        #[arg(short = 'f', long, default_value = "phantom.toml")]
        file: PathBuf,
        /// Project name prefix for service sessions (defaults to parent directory name)
        #[arg(short = 'p', long)]
        project: Option<String>,
        /// Validate and print startup plan without launching sessions
        #[arg(long)]
        dry_run: bool,
        /// Stay in the foreground until SIGINT/SIGTERM and gracefully stop all services
        #[arg(long)]
        foreground: bool,
        /// Let an external init (runit/s6/dinit/systemd) own restarts (overrides restart policy to 'no')
        #[arg(long)]
        supervised: bool,
        /// Readiness notification file descriptor (s6 notification-fd / dinit pipefd; must be >= 3)
        #[arg(long)]
        ready_fd: Option<i32>,
        /// Graceful teardown timeout in seconds when stopping foreground services
        #[arg(long, default_value_t = 10)]
        stop_timeout: u64,
    },
    /// Stop and remove service sessions in reverse dependency order
    Down {
        /// Path to the TOML file defining [services.*]
        #[arg(short = 'f', long, default_value = "phantom.toml")]
        file: PathBuf,
        /// Project name prefix for service sessions (defaults to parent directory name)
        #[arg(short = 'p', long)]
        project: Option<String>,
    },
    /// Show status of services defined in a phantom.toml file
    Status {
        /// Path to the TOML file defining [services.*]
        #[arg(short = 'f', long, default_value = "phantom.toml")]
        file: PathBuf,
        /// Project name prefix for service sessions (defaults to parent directory name)
        #[arg(short = 'p', long)]
        project: Option<String>,
        /// Exit 0 only when all declared services are running & alive (for runit check scripts)
        #[arg(long)]
        check: bool,
    },
    /// Show or follow logs for one or all services in a phantom.toml file
    Logs {
        /// Path to the TOML file defining [services.*]
        #[arg(short = 'f', long, default_value = "phantom.toml")]
        file: PathBuf,
        /// Project name prefix for service sessions (defaults to parent directory name)
        #[arg(short = 'p', long)]
        project: Option<String>,
        /// Service name (omit to view logs for all services in the stack)
        service: Option<String>,
        /// Number of lines to show from the end
        #[arg(short = 'n', long)]
        tail: Option<usize>,
        /// Follow log output in real-time
        #[arg(long)]
        follow: bool,
        /// Show timestamps
        #[arg(short, long)]
        timestamps: bool,
    },
    /// Validate [services.*] definitions and print resolved startup order
    Validate {
        /// Path to the TOML file defining [services.*]
        #[arg(short = 'f', long, default_value = "phantom.toml")]
        file: PathBuf,
    },
}

pub async fn exec(mut ctx: CommandContext<'_>, cmd: ServicesCommands) -> Result<()> {
    match cmd {
        ServicesCommands::Up {
            file,
            project,
            dry_run,
            foreground,
            supervised,
            ready_fd,
            stop_timeout,
        } => {
            let sup_cfg = SupervisionConfig {
                foreground,
                supervised,
                ready_fd,
                stop_timeout: Duration::from_secs(stop_timeout),
            };
            up(&mut ctx, &file, project.as_deref(), dry_run, &sup_cfg).await
        }
        ServicesCommands::Down { file, project } => down(&file, project.as_deref()),
        ServicesCommands::Status {
            file,
            project,
            check,
        } => status(&file, project.as_deref(), check),
        ServicesCommands::Logs {
            file,
            project,
            service,
            tail,
            follow,
            timestamps,
        } => {
            logs(
                &file,
                project.as_deref(),
                service.as_deref(),
                tail,
                follow,
                timestamps,
            )
            .await
        }
        ServicesCommands::Validate { file } => validate(&ctx, &file),
    }
}

fn sanitize_identifier(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed
    }
}

pub(crate) fn derive_project_name(file: &Path, explicit: Option<&str>) -> Result<String> {
    if let Some(p) = explicit {
        let sanitized = sanitize_identifier(p);
        SessionStore::validate_name(&sanitized)
            .with_context(|| format!("invalid project name '{}'", p))?;
        return Ok(sanitized);
    }

    let resolved = std::fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
    let dir_name = resolved
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("default");
    Ok(sanitize_identifier(dir_name))
}

pub(crate) fn service_session_name(project: &str, service: &str) -> Result<String> {
    let name = format!("{}-{}", project, sanitize_identifier(service));
    SessionStore::validate_name(&name)
        .with_context(|| format!("derived session name '{}' is invalid", name))?;
    Ok(name)
}

pub(crate) fn check_service_runtime_support(name: &str, svc: &ServiceConfig) -> Result<()> {
    if !svc.ports.is_empty() {
        if !svc.network {
            anyhow::bail!(
                "service '{}' publishes ports ({}) but network = false",
                name,
                svc.ports.join(", ")
            );
        }
        network_rs::parse_port_specs(&svc.ports)
            .map_err(|e| anyhow::anyhow!("service '{}' has invalid port spec: {}", name, e))?;
    }
    Ok(())
}

fn load_services_file(file: &Path) -> Result<Config> {
    let cfg = Config::from_file(&file.to_path_buf())?;
    if cfg.services.is_empty() {
        anyhow::bail!("no [services.*] entries found in {}", file.display());
    }
    Ok(cfg)
}

fn validate(ctx: &CommandContext<'_>, file: &Path) -> Result<()> {
    let cfg = load_services_file(file)?;
    let order = cfg.validate_services(&ctx.paths.volumes())?;

    println!(
        "Validated {} service(s) in {}:",
        order.len(),
        file.display()
    );
    for (idx, name) in order.iter().enumerate() {
        let svc = &cfg.services[name];
        let profile = svc.profile.as_deref().unwrap_or("sandbox");
        println!(
            "  {}. {} (image={}, profile={}, restart={}, ports={})",
            idx + 1,
            name,
            svc.image,
            profile,
            svc.restart.as_str(),
            svc.ports.len()
        );
        if let Err(note) = check_service_runtime_support(name, svc) {
            ui::warn(&format!("runtime limitation: {}", note));
        }
    }
    Ok(())
}

async fn up(
    ctx: &mut CommandContext<'_>,
    file: &Path,
    project_arg: Option<&str>,
    dry_run: bool,
    sup_cfg: &SupervisionConfig,
) -> Result<()> {
    sup_cfg.validate()?;
    log::debug!(
        "services up using runtime_dir={}",
        ctx.paths.runtime_dir().display()
    );

    let cfg = load_services_file(file)?;
    let order = cfg.validate_services(&ctx.paths.volumes())?;
    let project = derive_project_name(file, project_arg)?;

    // Pre-validate session names and runtime constraints before starting anything.
    let mut plan: Vec<(String, String)> = Vec::with_capacity(order.len());
    for svc_name in &order {
        let svc = &cfg.services[svc_name];
        check_service_runtime_support(svc_name, svc)?;
        let sess_name = service_session_name(&project, svc_name)?;
        plan.push((svc_name.clone(), sess_name));
    }

    if dry_run {
        println!(
            "Dry run for project '{}' ({} service(s) from {}):",
            project,
            plan.len(),
            file.display()
        );
        for (idx, (svc_name, sess_name)) in plan.iter().enumerate() {
            let svc = &cfg.services[svc_name];
            let profile = svc.profile.as_deref().unwrap_or("sandbox");
            let effective_restart = if sup_cfg.supervised {
                RestartPolicy::No
            } else {
                svc.restart
            };
            println!(
                "  {}. {} -> session '{}' (image={}, profile={}, restart={}, env={}, volumes={}, ports={}, cap_add={}, healthcheck={})",
                idx + 1,
                svc_name,
                sess_name,
                svc.image,
                profile,
                effective_restart.as_str(),
                svc.env.len(),
                svc.volumes.len(),
                svc.ports.len(),
                svc.cap_add.len(),
                svc.healthcheck.is_some()
            );
        }
        return Ok(());
    }

    let mut started: Vec<String> = Vec::new();
    for (svc_name, sess_name) in &plan {
        let svc = &cfg.services[svc_name];
        let profile = svc.profile.as_deref().unwrap_or("sandbox");
        let effective_restart = if sup_cfg.supervised {
            RestartPolicy::No
        } else {
            svc.restart
        };

        if FragmentPool::load(&svc.image).is_err() {
            ui::info(
                "Warm pool",
                &format!(
                    "Creating pool for '{}' (profile '{}')...",
                    svc.image, profile
                ),
            );
            let warm_ctx = CommandContext::new(ctx.config, ctx.registry);
            if let Err(e) = warm::exec(
                warm_ctx,
                WarmCommands::Create {
                    image: svc.image.clone(),
                    size: 1,
                    supervise: true,
                    profile: profile.to_string(),
                    max_sessions: 16,
                },
            )
            .await
            {
                rollback_started(&started);
                return Err(e).with_context(|| {
                    format!(
                        "failed to prepare warm pool '{}' for service '{}'",
                        svc.image, svc_name
                    )
                });
            }
        }

        let opts = SessionCreateOptions {
            image: &svc.image,
            cmd: &svc.command,
            name: sess_name,
            profile,
            freeze_after: None,
            detach: true,
            restart: effective_restart,
            env: &svc.env,
            healthcheck: svc.healthcheck.as_ref(),
            volumes: &svc.volumes,
            cap_add: &svc.cap_add,
            ports: &svc.ports,
        };

        if let Err(e) = session::create_with_options(&opts) {
            rollback_started(&started);
            return Err(e).with_context(|| {
                format!(
                    "failed to start service '{}' (session '{}')",
                    svc_name, sess_name
                )
            });
        }

        started.push(sess_name.clone());
    }

    ui::success(&format!(
        "Started {} service(s) for project '{}'",
        started.len(),
        project
    ));

    if sup_cfg.foreground {
        run_foreground_loop(&started, sup_cfg)?;
    }

    Ok(())
}

fn run_foreground_loop(started: &[String], sup_cfg: &SupervisionConfig) -> Result<()> {
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_sig = Arc::clone(&shutdown);
    ctrlc::set_handler(move || {
        shutdown_sig.store(true, Ordering::SeqCst);
    })
    .context("failed to install SIGINT/SIGTERM handler")?;

    if let Err(e) = notify_ready(sup_cfg) {
        rollback_started(started);
        return Err(e).context("failed to notify supervisor readiness");
    }

    let store = SessionStore::new();
    let mut crashed_service: Option<String> = None;

    while !shutdown.load(Ordering::SeqCst) {
        if sup_cfg.supervised {
            for sess_name in started {
                let alive = store
                    .load(sess_name)
                    .ok()
                    .flatten()
                    .is_some_and(|m| session_is_alive(&m));
                if !alive {
                    crashed_service = Some(sess_name.clone());
                    break;
                }
            }
            if crashed_service.is_some() {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    notify_stopping();
    stop_with_timeout(started, sup_cfg.stop_timeout);

    if let Some(svc) = crashed_service {
        anyhow::bail!("supervised service session '{}' exited unexpectedly", svc);
    }

    Ok(())
}

fn stop_with_timeout(started: &[String], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    for sess_name in started.iter().rev() {
        if Instant::now() >= deadline {
            ui::warn(&format!(
                "Stop timeout ({:?}) reached; remaining services may still be stopping",
                timeout
            ));
            break;
        }
        if let Err(e) = session::kill(sess_name) {
            ui::warn(&format!("Failed to stop session '{}': {}", sess_name, e));
        }
    }
}

fn rollback_started(started: &[String]) {
    if started.is_empty() {
        return;
    }
    ui::warn(&format!(
        "Rolling back {} started service session(s)...",
        started.len()
    ));
    for sess_name in started.iter().rev() {
        if let Err(e) = session::kill(sess_name) {
            ui::warn(&format!(
                "Failed to stop session '{}' during rollback: {}",
                sess_name, e
            ));
        }
    }
}

fn down(file: &Path, project_arg: Option<&str>) -> Result<()> {
    let cfg = load_services_file(file)?;
    let order = cfg.resolve_service_order()?;
    let project = derive_project_name(file, project_arg)?;
    let store = SessionStore::new();

    let mut stopped = 0usize;
    for svc_name in order.iter().rev() {
        let sess_name = service_session_name(&project, svc_name)?;
        if store.load(&sess_name)?.is_some() {
            session::kill(&sess_name).with_context(|| {
                format!(
                    "failed to stop service '{}' (session '{}')",
                    svc_name, sess_name
                )
            })?;
            stopped += 1;
        }
    }

    ui::success(&format!(
        "Stopped {} service(s) for project '{}'",
        stopped, project
    ));
    Ok(())
}

fn status(file: &Path, project_arg: Option<&str>, check: bool) -> Result<()> {
    let cfg = load_services_file(file)?;
    let order = cfg.resolve_service_order()?;
    let project = derive_project_name(file, project_arg)?;
    let store = SessionStore::new();

    let mut unhealthy: Vec<String> = Vec::new();

    println!(
        "{:<18} {:<26} {:<18} {:<12} {:<10} {:<14}",
        "SERVICE", "SESSION", "IMAGE", "STATE", "PID", "RESTART"
    );
    for svc_name in &order {
        let svc = &cfg.services[svc_name];
        let sess_name = service_session_name(&project, svc_name)?;
        match store.load(&sess_name)? {
            Some(meta) => {
                let alive = session_is_alive(&meta);
                let state_str = match meta.state {
                    SessionState::Running => "running",
                    SessionState::Detached => "detached",
                    SessionState::Frozen => "frozen",
                    SessionState::Checkpointed => "checkpointed",
                    SessionState::Dead => "dead",
                };
                if !alive || !matches!(meta.state, SessionState::Running | SessionState::Detached) {
                    unhealthy.push(svc_name.clone());
                }
                let restart_str = if meta.restart_count > 0 {
                    format!("{} ({})", meta.restart_policy.as_str(), meta.restart_count)
                } else {
                    meta.restart_policy.as_str().to_string()
                };
                println!(
                    "{:<18} {:<26} {:<18} {:<12} {:<10} {:<14}",
                    svc_name, sess_name, svc.image, state_str, meta.command_pid, restart_str
                );
            }
            None => {
                unhealthy.push(svc_name.clone());
                println!(
                    "{:<18} {:<26} {:<18} {:<12} {:<10} {:<14}",
                    svc_name,
                    sess_name,
                    svc.image,
                    "stopped",
                    "-",
                    svc.restart.as_str()
                );
            }
        }
    }

    if check && !unhealthy.is_empty() {
        anyhow::bail!(
            "service check failed: unhealthy or stopped service(s): {}",
            unhealthy.join(", ")
        );
    }

    Ok(())
}

async fn logs(
    file: &Path,
    project_arg: Option<&str>,
    service: Option<&str>,
    tail: Option<usize>,
    follow: bool,
    timestamps: bool,
) -> Result<()> {
    let cfg = load_services_file(file)?;
    let order = cfg.resolve_service_order()?;
    let project = derive_project_name(file, project_arg)?;

    let targets: Vec<(String, String)> = if let Some(target_svc) = service {
        if !cfg.services.contains_key(target_svc) {
            anyhow::bail!("unknown service '{}' in {}", target_svc, file.display());
        }
        let sess_name = service_session_name(&project, target_svc)?;
        vec![(target_svc.to_string(), sess_name)]
    } else {
        order
            .iter()
            .map(|svc_name| {
                let sess_name = service_session_name(&project, svc_name)?;
                Ok((svc_name.clone(), sess_name))
            })
            .collect::<Result<Vec<_>>>()?
    };

    let mut found_any = false;
    let lines_to_show = tail.unwrap_or(50);

    for (svc_name, sess_name) in &targets {
        let log_path = get_log_path(sess_name);
        if !log_path.exists() {
            continue;
        }
        found_any = true;
        let prefix = if targets.len() > 1 {
            format!("[{}] ", svc_name)
        } else {
            String::new()
        };

        if follow && targets.len() == 1 {
            let lines = read_file_lines(log_path.clone()).context("Failed to read service logs")?;
            for line in lines {
                let rendered = if timestamps {
                    line
                } else {
                    strip_timestamp(&line)
                };
                println!("{}{}", prefix, rendered);
            }
            let mut stream = follow_file(log_path)
                .await
                .context("Failed to follow service logs")?;
            while let Some(line_result) = stream.next().await {
                let line = line_result.context("Failed to read log line")?;
                let rendered = if timestamps {
                    line
                } else {
                    strip_timestamp(&line)
                };
                println!("{}{}", prefix, rendered);
            }
            return Ok(());
        }

        let lines = tail_file(log_path, lines_to_show).context("Failed to read service logs")?;
        for line in &lines {
            let rendered = if timestamps {
                line.clone()
            } else {
                strip_timestamp(line)
            };
            println!("{}{}", prefix, rendered);
        }
    }

    if !found_any {
        anyhow::bail!(
            "no log files found for project '{}' (checked {} service(s))",
            project,
            targets.len()
        );
    }

    if follow && targets.len() > 1 {
        anyhow::bail!(
            "following logs across multiple services is not supported yet; specify a single service name"
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::collections::HashMap;

    #[derive(clap::Parser, Debug)]
    struct TestCli {
        #[command(subcommand)]
        cmd: ServicesCommands,
    }

    fn sample_service() -> ServiceConfig {
        ServiceConfig {
            image: "alpine".to_string(),
            command: vec!["sleep".to_string(), "60".to_string()],
            network: false,
            profile: Some("sandbox".to_string()),
            volumes: Vec::new(),
            ports: Vec::new(),
            env: HashMap::new(),
            healthcheck: None,
            restart: RestartPolicy::OnFailure,
            depends_on: Vec::new(),
            cap_add: Vec::new(),
        }
    }

    #[test]
    fn sanitize_and_session_naming() {
        assert_eq!(sanitize_identifier("My App!"), "my-app");
        assert_eq!(sanitize_identifier("___"), "___");
        assert_eq!(sanitize_identifier("---"), "default");
        assert_eq!(
            derive_project_name(Path::new("/tmp/Demo App/phantom.toml"), None).unwrap(),
            "demo-app"
        );
        assert_eq!(
            derive_project_name(Path::new("phantom.toml"), Some("Prod_Stack")).unwrap(),
            "prod_stack"
        );
        assert_eq!(
            service_session_name("demo-app", "api_v1").unwrap(),
            "demo-app-api_v1"
        );
    }

    #[test]
    fn runtime_support_validates_volumes_and_ports() {
        let mut svc = sample_service();
        assert!(check_service_runtime_support("api", &svc).is_ok());

        svc.volumes.push("./data:/data:rw".to_string());
        assert!(check_service_runtime_support("api", &svc).is_ok());

        // Ports with network = false fail closed.
        svc.ports.push("8080:80/tcp".to_string());
        assert!(check_service_runtime_support("api", &svc).is_err());

        // Ports with network = true and valid spec are now accepted.
        svc.network = true;
        assert!(check_service_runtime_support("api", &svc).is_ok());

        // Invalid port spec fails closed.
        svc.ports.push("0:80/tcp".to_string());
        assert!(check_service_runtime_support("api", &svc).is_err());
    }

    #[test]
    fn cli_parses_supervision_check_and_logs_flags() {
        let up_cli = TestCli::try_parse_from([
            "services",
            "up",
            "-f",
            "stack.toml",
            "--foreground",
            "--supervised",
            "--ready-fd",
            "4",
            "--stop-timeout",
            "15",
        ])
        .expect("parse services up");
        match up_cli.cmd {
            ServicesCommands::Up {
                file,
                foreground,
                supervised,
                ready_fd,
                stop_timeout,
                ..
            } => {
                assert_eq!(file, PathBuf::from("stack.toml"));
                assert!(foreground);
                assert!(supervised);
                assert_eq!(ready_fd, Some(4));
                assert_eq!(stop_timeout, 15);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let status_cli = TestCli::try_parse_from(["services", "status", "--check"])
            .expect("parse services status --check");
        match status_cli.cmd {
            ServicesCommands::Status { check, .. } => assert!(check),
            other => panic!("unexpected command: {other:?}"),
        }

        let logs_cli =
            TestCli::try_parse_from(["services", "logs", "web", "--tail", "25", "--follow", "-t"])
                .expect("parse services logs");
        match logs_cli.cmd {
            ServicesCommands::Logs {
                service,
                tail,
                follow,
                timestamps,
                ..
            } => {
                assert_eq!(service.as_deref(), Some("web"));
                assert_eq!(tail, Some(25));
                assert!(follow);
                assert!(timestamps);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
