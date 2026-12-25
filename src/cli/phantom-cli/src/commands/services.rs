use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

use crate::commands::CommandContext;
use crate::commands::session::{self, SessionCreateOptions};
use crate::commands::warm::{self, WarmCommands};
use crate::config::{Config, ServiceConfig};
use crate::fragment_pool::FragmentPool;
use crate::session::{SessionState, SessionStore};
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
        } => up(&mut ctx, &file, project.as_deref(), dry_run).await,
        ServicesCommands::Down { file, project } => down(&file, project.as_deref()),
        ServicesCommands::Status { file, project } => status(&file, project.as_deref()),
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
    if !svc.volumes.is_empty() {
        anyhow::bail!(
            "service '{}' declares volumes ({}), which are not yet supported on warm-session services; use `phantom run --volume` for cold volume mounts",
            name,
            svc.volumes.join(", ")
        );
    }
    if !svc.ports.is_empty() {
        anyhow::bail!(
            "service '{}' declares ports ({}), which are not yet supported on warm-session services; use `phantom run -p` or `network = true`",
            name,
            svc.ports.join(", ")
        );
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
            "  {}. {} (image={}, profile={}, restart={})",
            idx + 1,
            name,
            svc.image,
            profile,
            svc.restart.as_str()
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
) -> Result<()> {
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
            println!(
                "  {}. {} -> session '{}' (image={}, profile={}, restart={}, env={}, healthcheck={})",
                idx + 1,
                svc_name,
                sess_name,
                svc.image,
                profile,
                svc.restart.as_str(),
                svc.env.len(),
                svc.healthcheck.is_some()
            );
        }
        return Ok(());
    }

    let mut started: Vec<String> = Vec::new();
    for (svc_name, sess_name) in &plan {
        let svc = &cfg.services[svc_name];
        let profile = svc.profile.as_deref().unwrap_or("sandbox");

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
            restart: svc.restart,
            env: &svc.env,
            healthcheck: svc.healthcheck.as_ref(),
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
    Ok(())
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

fn status(file: &Path, project_arg: Option<&str>) -> Result<()> {
    let cfg = load_services_file(file)?;
    let order = cfg.resolve_service_order()?;
    let project = derive_project_name(file, project_arg)?;
    let store = SessionStore::new();

    println!(
        "{:<18} {:<26} {:<18} {:<12} {:<10} {:<14}",
        "SERVICE", "SESSION", "IMAGE", "STATE", "PID", "RESTART"
    );
    for svc_name in &order {
        let svc = &cfg.services[svc_name];
        let sess_name = service_session_name(&project, svc_name)?;
        match store.load(&sess_name)? {
            Some(meta) => {
                let state_str = match meta.state {
                    SessionState::Running => "running",
                    SessionState::Detached => "detached",
                    SessionState::Frozen => "frozen",
                    SessionState::Checkpointed => "checkpointed",
                    SessionState::Dead => "dead",
                };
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

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::healthcheck::RestartPolicy;
    use std::collections::HashMap;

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
    fn runtime_support_fails_closed_on_volumes_and_ports() {
        let mut svc = sample_service();
        assert!(check_service_runtime_support("api", &svc).is_ok());

        svc.volumes.push("./data:/data:rw".to_string());
        assert!(check_service_runtime_support("api", &svc).is_err());

        svc.volumes.clear();
        svc.ports.push("8080:80/tcp".to_string());
        assert!(check_service_runtime_support("api", &svc).is_err());
    }
}
