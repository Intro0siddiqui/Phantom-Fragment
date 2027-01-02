use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio_stream::StreamExt;

use crate::commands::CommandContext;
use crate::commands::session::{self, SessionCreateOptions};
use crate::config::{Config, ServiceConfig};
use crate::healthcheck::RestartPolicy;
use crate::io_utils::{follow_file_from, get_log_path, strip_timestamp, tail_file};
use crate::session::{SessionState, FragmentStore, session_is_alive};
use crate::supervision::{SupervisionConfig, notify_ready, notify_stopping};
use crate::ui;

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitSystem {
    Runit,
    Openrc,
    Systemd,
}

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
    /// Generate init-system service files (runit, openrc, systemd) for a stack
    Generate {
        /// Target init system
        #[arg(long, value_enum)]
        init: InitSystem,
        /// Path to the TOML file defining [services.*]
        #[arg(short = 'f', long, default_value = "phantom.toml")]
        file: PathBuf,
        /// Project name prefix for service sessions (defaults to parent directory name)
        #[arg(short = 'p', long)]
        project: Option<String>,
        /// Output directory to write generated files (prints to stdout if omitted)
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
        /// Path to the phantom binary to embed in generated units (defaults to "phantom")
        #[arg(long, default_value = "phantom")]
        phantom_bin: String,
        /// Graceful teardown timeout in seconds passed to `services up`
        #[arg(long, default_value_t = 10)]
        stop_timeout: u64,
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
        ServicesCommands::Generate {
            init,
            file,
            project,
            out,
            phantom_bin,
            stop_timeout,
        } => generate(
            &ctx,
            init,
            &file,
            project.as_deref(),
            out.as_deref(),
            &phantom_bin,
            stop_timeout,
        ),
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
        FragmentStore::validate_name(&sanitized)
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
    FragmentStore::validate_name(&name)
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GeneratedFile {
    pub(crate) rel_path: PathBuf,
    pub(crate) content: String,
    pub(crate) executable: bool,
}

fn shell_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn validate_init_path_arg(label: &str, value: &str) -> Result<()> {
    if value.contains(['\n', '\r', '\0']) {
        anyhow::bail!(
            "{} must not contain newline, carriage return, or NUL bytes",
            label
        );
    }
    Ok(())
}

fn systemd_quote(s: &str) -> Result<String> {
    validate_init_path_arg("systemd unit value", s)?;
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    Ok(out)
}

pub(crate) fn render_init_files(
    init: InitSystem,
    project: &str,
    config_file: &Path,
    phantom_bin: &str,
    stop_timeout: u64,
) -> Result<Vec<GeneratedFile>> {
    let unit_name = format!("phantom-{project}");
    let file_str = config_file.to_string_lossy();
    validate_init_path_arg("phantom_bin", phantom_bin)?;
    validate_init_path_arg("config_file", &file_str)?;
    let stop_timeout_str = stop_timeout.to_string();

    match init {
        InitSystem::Runit => {
            let bin_q = shell_single_quote(phantom_bin);
            let file_q = shell_single_quote(&file_str);
            let proj_q = shell_single_quote(project);
            let log_dir_q = shell_single_quote(&format!("/var/log/{unit_name}"));

            let run_script = format!(
                "#!/bin/sh\n\
                 set -eu\n\
                 exec 2>&1\n\
                 exec {bin_q} services up -f {file_q} -p {proj_q} --foreground --supervised --stop-timeout {stop_timeout_str}\n"
            );
            let check_script = format!(
                "#!/bin/sh\n\
                 set -eu\n\
                 exec {bin_q} services status -f {file_q} -p {proj_q} --check\n"
            );
            let log_run = format!(
                "#!/bin/sh\n\
                 set -eu\n\
                 mkdir -p {log_dir_q}\n\
                 exec svlogd -tt {log_dir_q}\n"
            );
            Ok(vec![
                GeneratedFile {
                    rel_path: PathBuf::from(&unit_name).join("run"),
                    content: run_script,
                    executable: true,
                },
                GeneratedFile {
                    rel_path: PathBuf::from(&unit_name).join("check"),
                    content: check_script,
                    executable: true,
                },
                GeneratedFile {
                    rel_path: PathBuf::from(&unit_name).join("log").join("run"),
                    content: log_run,
                    executable: true,
                },
            ])
        }
        InitSystem::Openrc => {
            let bin_q = shell_single_quote(phantom_bin);
            let file_q = shell_single_quote(&file_str);
            let proj_q = shell_single_quote(project);
            let log_out = format!("/var/log/{unit_name}.log");
            let log_err = format!("/var/log/{unit_name}.err");
            let pidfile = format!("/run/{unit_name}.pid");

            let script = format!(
                "#!/sbin/openrc-run\n\
                 name={name_q}\n\
                 description={desc_q}\n\
                 command={bin_q}\n\
                 command_args={args_q}\n\
                 supervisor=supervise-daemon\n\
                 pidfile={pid_q}\n\
                 respawn_delay=5\n\
                 respawn_max=0\n\
                 output_log={out_q}\n\
                 error_log={err_q}\n\
                 \n\
                 depend() {{\n\
                 \tneed net\n\
                 }}\n\
                 \n\
                 checkconfig() {{\n\
                 \t{bin_q} services validate -f {file_q}\n\
                 }}\n",
                name_q = shell_single_quote(&unit_name),
                desc_q = shell_single_quote(&format!("Phantom Fragment stack ({project})")),
                args_q = shell_single_quote(&format!(
                    "services up -f {file_q} -p {proj_q} --foreground --supervised --stop-timeout {stop_timeout_str}"
                )),
                pid_q = shell_single_quote(&pidfile),
                out_q = shell_single_quote(&log_out),
                err_q = shell_single_quote(&log_err),
            );
            Ok(vec![GeneratedFile {
                rel_path: PathBuf::from(&unit_name),
                content: script,
                executable: true,
            }])
        }
        InitSystem::Systemd => {
            let bin_q = systemd_quote(phantom_bin)?;
            let file_q = systemd_quote(&file_str)?;
            let proj_q = systemd_quote(project)?;
            let timeout_stop = stop_timeout.saturating_add(5);

            let unit = format!(
                "[Unit]\n\
                 Description=Phantom Fragment stack ({project})\n\
                 After=network-online.target\n\
                 Wants=network-online.target\n\
                 \n\
                 [Service]\n\
                 Type=simple\n\
                 ExecStart={bin_q} services up -f {file_q} -p {proj_q} --foreground --supervised --stop-timeout {stop_timeout_str}\n\
                 ExecStop={bin_q} services down -f {file_q} -p {proj_q}\n\
                 TimeoutStopSec={timeout_stop}\n\
                 Restart=on-failure\n\
                 RestartSec=5\n\
                 \n\
                 [Install]\n\
                 WantedBy=multi-user.target\n"
            );
            Ok(vec![GeneratedFile {
                rel_path: PathBuf::from(format!("{unit_name}.service")),
                content: unit,
                executable: false,
            }])
        }
    }
}

fn write_generated_files(out_dir: &Path, files: &[GeneratedFile]) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    for gf in files {
        let dest = out_dir.join(&gf.rel_path);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
        std::fs::write(&dest, &gf.content)
            .with_context(|| format!("failed to write {}", dest.display()))?;
        let mode = if gf.executable { 0o755 } else { 0o644 };
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("failed to set mode {:o} on {}", mode, dest.display()))?;
    }
    Ok(())
}

fn generate(
    ctx: &CommandContext<'_>,
    init: InitSystem,
    file: &Path,
    project: Option<&str>,
    out: Option<&Path>,
    phantom_bin: &str,
    stop_timeout: u64,
) -> Result<()> {
    if stop_timeout == 0 {
        anyhow::bail!("--stop-timeout must be greater than 0");
    }
    validate_init_path_arg("phantom_bin", phantom_bin)?;
    validate_init_path_arg("file", &file.to_string_lossy())?;
    let cfg = load_services_file(file)?;
    let _order = cfg.validate_services(&ctx.paths.volumes())?;
    let project_name = derive_project_name(file, project)?;
    let abs_file = std::fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
    let files = render_init_files(init, &project_name, &abs_file, phantom_bin, stop_timeout)?;

    if let Some(out_dir) = out {
        write_generated_files(out_dir, &files)?;
        for gf in &files {
            ui::success(&format!(
                "Generated {}",
                out_dir.join(&gf.rel_path).display()
            ));
        }
    } else {
        for (idx, gf) in files.iter().enumerate() {
            if idx > 0 {
                println!();
            }
            if files.len() > 1 {
                println!("# --- {} ---", gf.rel_path.display());
            }
            print!("{}", gf.content);
        }
    }
    Ok(())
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

const STACK_DNS_DOMAIN: &str = "phantom.local";

struct ForegroundDnsServer {
    local_addr: std::net::SocketAddr,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ForegroundDnsServer {
    fn start(domain: &str, records: &[(String, std::net::Ipv4Addr)]) -> Result<Self> {
        let domain_owned = domain.to_string();
        let records_owned = records.to_vec();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<std::net::SocketAddr>>(1);
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let thread = std::thread::Builder::new()
            .name("services-stack-dns".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(anyhow::anyhow!(
                            "failed to build stack DNS Tokio runtime: {e}"
                        )));
                        return;
                    }
                };
                rt.block_on(async move {
                    let bind_addr: std::net::SocketAddr =
                        std::net::SocketAddr::from(([127, 0, 0, 1], 0));
                    let handle =
                        match network_rs::StackDnsHandle::start(bind_addr, domain_owned).await {
                            Ok(h) => h,
                            Err(e) => {
                                let _ = ready_tx.send(Err(e));
                                return;
                            }
                        };
                    for (name, ip) in &records_owned {
                        handle.register(name, std::net::IpAddr::V4(*ip));
                    }
                    let addr = handle.local_addr();
                    let _ = ready_tx.send(Ok(addr));
                    let _ = shutdown_rx.await;
                    handle.wait_and_shutdown().await;
                });
            })
            .context("failed to spawn stack DNS thread")?;

        match ready_rx.recv() {
            Ok(Ok(local_addr)) => Ok(Self {
                local_addr,
                shutdown_tx: Some(shutdown_tx),
                thread: Some(thread),
            }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => {
                let _ = thread.join();
                anyhow::bail!("stack DNS thread exited before reporting readiness")
            }
        }
    }

    fn local_addr(&self) -> std::net::SocketAddr {
        self.local_addr
    }
}

impl Drop for ForegroundDnsServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

pub(crate) fn allocate_stack_ips(
    order: &[String],
) -> Result<(
    network_rs::SubnetAllocator,
    std::collections::HashMap<String, std::net::Ipv4Addr>,
)> {
    let mut ipam = network_rs::SubnetAllocator::default_stack_subnet();
    let mut assigned = std::collections::HashMap::with_capacity(order.len());
    for svc_name in order {
        let ip = ipam
            .allocate(svc_name)
            .with_context(|| format!("failed to allocate stack IP for service '{}'", svc_name))?;
        assigned.insert(svc_name.clone(), ip);
    }
    Ok((ipam, assigned))
}

pub(crate) fn build_service_env(
    base_env: &std::collections::HashMap<String, String>,
    service_ip: std::net::Ipv4Addr,
    stack_hosts: &str,
    dns_addr: Option<std::net::SocketAddr>,
) -> std::collections::HashMap<String, String> {
    let mut env = base_env.clone();
    env.insert("PHANTOM_SERVICE_IP".to_string(), service_ip.to_string());
    env.insert("PHANTOM_STACK_HOSTS".to_string(), stack_hosts.to_string());
    if let Some(addr) = dns_addr {
        env.insert("PHANTOM_DNS_ADDR".to_string(), addr.to_string());
    }
    env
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
    let (ipam, service_ips) = allocate_stack_ips(&order)?;
    let stack_hosts = ipam.render_hosts_entries(STACK_DNS_DOMAIN);

    // Pre-validate session names and runtime constraints before starting anything.
    let mut plan: Vec<(String, String, std::net::Ipv4Addr)> = Vec::with_capacity(order.len());
    for svc_name in &order {
        let svc = &cfg.services[svc_name];
        check_service_runtime_support(svc_name, svc)?;
        let sess_name = service_session_name(&project, svc_name)?;
        let ip = service_ips[svc_name];
        plan.push((svc_name.clone(), sess_name, ip));
    }

    if dry_run {
        println!(
            "Dry run for project '{}' ({} service(s) from {}):",
            project,
            plan.len(),
            file.display()
        );
        for (idx, (svc_name, sess_name, ip)) in plan.iter().enumerate() {
            let svc = &cfg.services[svc_name];
            let profile = svc.profile.as_deref().unwrap_or("sandbox");
            let effective_restart = if sup_cfg.supervised {
                RestartPolicy::No
            } else {
                svc.restart
            };
            println!(
                "  {}. {} -> session '{}' (image={}, profile={}, ip={}, restart={}, env={}, volumes={}, ports={}, cap_add={}, healthcheck={})",
                idx + 1,
                svc_name,
                sess_name,
                svc.image,
                profile,
                ip,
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

    let dns_server = if sup_cfg.foreground {
        let dns_records: Vec<(String, std::net::Ipv4Addr)> = plan
            .iter()
            .map(|(name, _, ip)| (name.clone(), *ip))
            .collect();
        let server = ForegroundDnsServer::start(STACK_DNS_DOMAIN, &dns_records)
            .context("failed to start foreground stack DNS server")?;
        ui::info(
            "Stack DNS",
            &format!(
                "Listening on {} (domain '{}')",
                server.local_addr(),
                STACK_DNS_DOMAIN
            ),
        );
        Some(server)
    } else {
        None
    };
    let dns_addr = dns_server.as_ref().map(ForegroundDnsServer::local_addr);

    let mut started: Vec<String> = Vec::new();
    for (svc_name, sess_name, service_ip) in &plan {
        let svc = &cfg.services[svc_name];
        let profile = svc.profile.as_deref().unwrap_or("sandbox");
        let effective_restart = if sup_cfg.supervised {
            RestartPolicy::No
        } else {
            svc.restart
        };

        // Ensure the image rootfs is cached locally before spawning on the unified supervisor.
        {
            let puller = image_puller::ImagePuller::new()
                .context("failed to initialize ImagePuller for service")?;
            let is_cached = puller
                .cached_rootfs_path(&svc.image)
                .map(|p| p.is_some())
                .unwrap_or(false);
            if !is_cached {
                ui::info(
                    "Image",
                    &format!("Pulling '{}' for service '{}'...", svc.image, svc_name),
                );
                if let Err(e) = puller.get_rootfs(&svc.image, true).await {
                    rollback_started(&started);
                    return Err(e).with_context(|| {
                        format!(
                            "failed to pull image '{}' for service '{}'",
                            svc.image, svc_name
                        )
                    });
                }
            }
        }

        let service_env = build_service_env(&svc.env, *service_ip, &stack_hosts, dns_addr);
        let opts = SessionCreateOptions {
            image: &svc.image,
            cmd: &svc.command,
            name: sess_name,
            profile,
            freeze_after: None,
            detach: true,
            restart: effective_restart,
            env: &service_env,
            healthcheck: svc.healthcheck.as_ref(),
            volumes: &svc.volumes,
            cap_add: &svc.cap_add,
            ports: &svc.ports,
            tty: true,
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
        let res = run_foreground_loop(&started, sup_cfg);
        drop(dns_server);
        res?;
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

    let store = FragmentStore::new();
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
    let deadline = Instant::now().checked_add(timeout);
    if deadline.is_none() {
        ui::warn(&format!(
            "Stop timeout ({:?}) overflows Instant; waiting without a deadline",
            timeout
        ));
    }
    for sess_name in started.iter().rev() {
        let now = Instant::now();
        let remaining = match deadline {
            Some(dl) => {
                if now >= dl {
                    ui::warn(&format!(
                        "Stop timeout ({:?}) reached; remaining services may still be stopping",
                        timeout
                    ));
                    break;
                }
                Some(dl.saturating_duration_since(now))
            }
            None => None,
        };
        let name = sess_name.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = std::thread::Builder::new()
            .name("services-stop".to_string())
            .spawn(move || {
                let res = session::kill(&name);
                let _ = tx.send(res);
            });
        let recv_result = match remaining {
            Some(rem) => rx.recv_timeout(rem),
            None => rx
                .recv()
                .map_err(|_| std::sync::mpsc::RecvTimeoutError::Disconnected),
        };
        match recv_result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                ui::warn(&format!("Failed to stop session '{}': {}", sess_name, e));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                ui::warn(&format!(
                    "Stop timeout ({:?}) reached while stopping session '{}'",
                    timeout, sess_name
                ));
                break;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                ui::warn(&format!(
                    "Stop worker exited unexpectedly while stopping session '{}'",
                    sess_name
                ));
            }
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
    let store = FragmentStore::new();

    let mut stopped = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for svc_name in order.iter().rev() {
        let sess_name = match service_session_name(&project, svc_name) {
            Ok(n) => n,
            Err(e) => {
                errors.push(format!("service '{}': {}", svc_name, e));
                continue;
            }
        };
        match store.load(&sess_name) {
            Ok(Some(_)) => match session::kill(&sess_name) {
                Ok(()) => {
                    stopped += 1;
                    ui::info("Stopped", &format!("{} ({})", svc_name, sess_name));
                }
                Err(e) => {
                    errors.push(format!(
                        "failed to stop service '{}' (session '{}'): {}",
                        svc_name, sess_name, e
                    ));
                }
            },
            Ok(None) => {}
            Err(e) => {
                errors.push(format!(
                    "failed to load session '{}' for service '{}': {}",
                    sess_name, svc_name, e
                ));
            }
        }
    }

    if stopped > 0 || errors.is_empty() {
        ui::success(&format!(
            "Stopped {} service(s) for project '{}'",
            stopped, project
        ));
    }
    if !errors.is_empty() {
        anyhow::bail!(
            "errors stopping service(s) for project '{}': {}",
            project,
            errors.join("; ")
        );
    }
    Ok(())
}

fn status(file: &Path, project_arg: Option<&str>, check: bool) -> Result<()> {
    let cfg = load_services_file(file)?;
    let order = cfg.resolve_service_order()?;
    let project = derive_project_name(file, project_arg)?;
    let store = FragmentStore::new();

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
                    SessionState::Running | SessionState::Detached => {
                        if alive {
                            "running"
                        } else {
                            "dead"
                        }
                    }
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

/// Extract all newline-terminated lines from `pending`, stripping any trailing
/// `\r` (PTY CRLF) and leaving any incomplete trailing bytes in `pending`.
fn drain_complete_lines(pending: &mut Vec<u8>) -> Vec<String> {
    let mut lines = Vec::new();
    while let Some(pos) = pending.iter().position(|&b| b == b'\n') {
        let mut raw: Vec<u8> = pending.drain(..=pos).collect();
        if raw.last() == Some(&b'\n') {
            raw.pop();
        }
        if raw.last() == Some(&b'\r') {
            raw.pop();
        }
        lines.push(String::from_utf8_lossy(&raw).into_owned());
    }
    lines
}

/// Attach to a live warm daemon session, emit its buffered tail lines, and
/// optionally stream subsequent output line-by-line until EOF or `shutdown`.
fn stream_daemon_session_logs(
    socket_path: &Path,
    session_name: &str,
    lines_to_show: usize,
    follow: bool,
    prefix: &str,
    shutdown: Option<&AtomicBool>,
    mut emit_line: impl FnMut(String) -> bool,
) -> Result<()> {
    use std::collections::VecDeque;
    use std::io::{Read, Write};
    use std::os::unix::io::{AsFd, FromRawFd};
    use std::os::unix::net::UnixStream;

    use crate::daemon::{
        Message, MessageType, close_fds, read_message_with_fds, write_message,
    };

    let mut control = UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to daemon at {:?}", socket_path))?;
    let msg = Message::new(MessageType::Attach, session_name.as_bytes().to_vec());
    write_message(&mut control, &msg)?;

    let mut fds = Vec::new();
    let response = read_message_with_fds(&control, &mut fds)?;

    if response.msg_type == MessageType::Error {
        close_fds(&fds);
        let err_msg = String::from_utf8_lossy(&response.payload).to_string();
        anyhow::bail!("daemon error fetching logs for '{}': {}", session_name, err_msg);
    }

    if response.msg_type == MessageType::ExecResponse {
        close_fds(&fds);
        return Ok(());
    }

    if response.msg_type != MessageType::Attach || fds.is_empty() {
        close_fds(&fds);
        anyhow::bail!("invalid attach response from daemon for '{}'", session_name);
    }

    let relay_fd = fds[0];
    if fds.len() > 1 {
        close_fds(&fds[1..]);
    }
    #[allow(unsafe_code)]
    let mut relay = unsafe { UnixStream::from_raw_fd(relay_fd) };
    let _ = relay.set_read_timeout(Some(Duration::from_millis(200)));

    // Drain currently buffered ring-buffer output (bounded to 1 MiB / 1s).
    const MAX_INITIAL_BYTES: usize = 1024 * 1024;
    let mut initial = Vec::new();
    let mut buf = [0u8; 4096];
    let drain_deadline = Instant::now() + Duration::from_secs(1);
    while initial.len() < MAX_INITIAL_BYTES && Instant::now() < drain_deadline {
        if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Ok(());
        }
        match relay.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => initial.extend_from_slice(&buf[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(_) => break,
        }
    }

    if !initial.is_empty() && lines_to_show > 0 {
        let text = String::from_utf8_lossy(&initial);
        let mut ring = VecDeque::with_capacity(lines_to_show);
        for line in text.lines() {
            if ring.len() == lines_to_show {
                ring.pop_front();
            }
            ring.push_back(line);
        }
        for line in ring {
            if !emit_line(format!("{}{}", prefix, line)) {
                return Ok(());
            }
        }
    }

    if !follow {
        return Ok(());
    }

    let _ = relay.set_read_timeout(None);
    let raw_passthrough = prefix.is_empty() && shutdown.is_none();
    let mut stdout = std::io::stdout();
    let mut pending = Vec::new();

    loop {
        if shutdown.is_some_and(|s| s.load(Ordering::Relaxed)) {
            break;
        }
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        let (ctrl_ev, relay_ev) = {
            let mut pfds = [
                PollFd::new(control.as_fd(), PollFlags::POLLIN),
                PollFd::new(relay.as_fd(), PollFlags::POLLIN),
            ];
            match poll(&mut pfds, PollTimeout::from(200u16)) {
                Ok(_) => (
                    pfds[0].revents().unwrap_or(PollFlags::empty()),
                    pfds[1].revents().unwrap_or(PollFlags::empty()),
                ),
                Err(nix::errno::Errno::EINTR) => continue,
                Err(_) => break,
            }
        };

        if ctrl_ev.contains(PollFlags::POLLIN) || ctrl_ev.contains(PollFlags::POLLHUP) {
            break;
        }
        if relay_ev.contains(PollFlags::POLLIN) {
            match relay.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if raw_passthrough {
                        let _ = stdout.write_all(&buf[..n]);
                        let _ = stdout.flush();
                    } else {
                        pending.extend_from_slice(&buf[..n]);
                        for line in drain_complete_lines(&mut pending) {
                            if !emit_line(format!("{}{}", prefix, line)) {
                                return Ok(());
                            }
                        }
                    }
                }
                Err(_) => break,
            }
        } else if relay_ev.contains(PollFlags::POLLHUP) {
            break;
        }
    }

    if !raw_passthrough && !pending.is_empty() {
        while pending.last() == Some(&b'\r') {
            pending.pop();
        }
        if !pending.is_empty() {
            let tail = String::from_utf8_lossy(&pending);
            let _ = emit_line(format!("{}{}", prefix, tail));
        }
    }

    Ok(())
}

pub(crate) fn fetch_daemon_session_logs(
    socket_path: &Path,
    session_name: &str,
    lines_to_show: usize,
    follow: bool,
    prefix: &str,
) -> Result<()> {
    stream_daemon_session_logs(
        socket_path,
        session_name,
        lines_to_show,
        follow,
        prefix,
        None,
        |line| {
            println!("{}", line);
            true
        },
    )
}

enum FollowSource {
    File {
        log_path: PathBuf,
        start_offset: u64,
        prefix: String,
        timestamps: bool,
    },
    DaemonSession {
        socket: PathBuf,
        session_name: String,
        service_name: String,
        lines_to_show: usize,
        prefix: String,
    },
}

/// Multiplex live log lines from multiple file-backed and daemon-session-backed
/// services over a single bounded channel so stdout lines never interleave.
async fn follow_log_sources(
    sources: Vec<FollowSource>,
    shutdown: Arc<AtomicBool>,
    mut emit_line: impl FnMut(String),
) -> Result<()> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(256);

    for source in sources {
        let tx = tx.clone();
        let shutdown_worker = Arc::clone(&shutdown);
        match source {
            FollowSource::File {
                log_path,
                start_offset,
                prefix,
                timestamps,
            } => {
                tokio::spawn(async move {
                    let Ok(mut stream) = follow_file_from(log_path, start_offset).await else {
                        return;
                    };
                    loop {
                        if shutdown_worker.load(Ordering::Relaxed) {
                            break;
                        }
                        match tokio::time::timeout(Duration::from_millis(200), stream.next()).await
                        {
                            Ok(Some(Ok(line))) => {
                                let rendered = if timestamps {
                                    line
                                } else {
                                    strip_timestamp(&line)
                                };
                                if tx.send(format!("{}{}", prefix, rendered)).await.is_err() {
                                    break;
                                }
                            }
                            Ok(Some(Err(_))) | Ok(None) => break,
                            Err(_) => continue,
                        }
                    }
                });
            }
            FollowSource::DaemonSession {
                socket,
                session_name,
                service_name,
                lines_to_show,
                prefix,
            } => {
                tokio::task::spawn_blocking(move || {
                    if let Err(e) = stream_daemon_session_logs(
                        &socket,
                        &session_name,
                        lines_to_show,
                        true,
                        &prefix,
                        Some(&shutdown_worker),
                        |line| tx.blocking_send(line).is_ok(),
                    ) {
                        eprintln!(
                            "Warning: failed to follow active session '{}' for service '{}': {}",
                            session_name, service_name, e
                        );
                    }
                });
            }
        }
    }

    drop(tx);

    while !shutdown.load(Ordering::Relaxed) {
        match tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
            Ok(Some(line)) => emit_line(line),
            Ok(None) => break,
            Err(_) => continue,
        }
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
    let store = FragmentStore::new();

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
    let mut follow_sources = Vec::new();

    for (svc_name, sess_name) in &targets {
        let log_path = get_log_path(sess_name);
        let prefix = if targets.len() > 1 {
            format!("[{}] ", svc_name)
        } else {
            String::new()
        };

        if !log_path.exists() {
            if let Some(meta) = store.load(sess_name)?
                && session_is_alive(&meta)
            {
                found_any = true;
                if follow && targets.len() > 1 {
                    follow_sources.push(FollowSource::DaemonSession {
                        socket: meta.socket,
                        session_name: sess_name.clone(),
                        service_name: svc_name.clone(),
                        lines_to_show,
                        prefix,
                    });
                } else {
                    fetch_daemon_session_logs(
                        &meta.socket,
                        sess_name,
                        lines_to_show,
                        follow,
                        &prefix,
                    )
                    .with_context(|| {
                        format!(
                            "Failed to read logs from active session '{}' for service '{}'",
                            sess_name, svc_name
                        )
                    })?;
                    if follow {
                        return Ok(());
                    }
                }
            }
            continue;
        }

        found_any = true;

        if follow && targets.len() == 1 {
            let start_offset = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
            let lines =
                tail_file(log_path.clone(), lines_to_show).context("Failed to read service logs")?;
            for line in lines {
                let rendered = if timestamps {
                    line
                } else {
                    strip_timestamp(&line)
                };
                println!("{}{}", prefix, rendered);
            }
            let mut stream = follow_file_from(log_path, start_offset)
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

        let start_offset = if follow {
            std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0)
        } else {
            0
        };
        let lines =
            tail_file(log_path.clone(), lines_to_show).context("Failed to read service logs")?;
        for line in &lines {
            let rendered = if timestamps {
                line.clone()
            } else {
                strip_timestamp(line)
            };
            println!("{}{}", prefix, rendered);
        }

        if follow {
            follow_sources.push(FollowSource::File {
                log_path,
                start_offset,
                prefix,
                timestamps,
            });
        }
    }

    if !found_any {
        anyhow::bail!(
            "no log files or active sessions found for project '{}' (checked {} service(s))",
            project,
            targets.len()
        );
    }

    if follow && !follow_sources.is_empty() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_sig = Arc::clone(&shutdown);
        let _ = ctrlc::set_handler(move || {
            shutdown_sig.store(true, Ordering::SeqCst);
        });
        follow_log_sources(follow_sources, shutdown, |line| {
            println!("{}", line);
        })
        .await?;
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
            _ => panic!("unexpected command variant"),
        }

        let status_cli = TestCli::try_parse_from(["services", "status", "--check"])
            .expect("parse services status --check");
        match status_cli.cmd {
            ServicesCommands::Status { check, .. } => assert!(check),
            _ => panic!("unexpected command variant"),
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
            _ => panic!("unexpected command variant"),
        }
    }

    #[test]
    fn drain_complete_lines_handles_crlf_and_partial_chunks() {
        let mut buf = b"first\r\nsecond\npart".to_vec();
        assert_eq!(drain_complete_lines(&mut buf), vec!["first", "second"]);
        assert_eq!(buf, b"part");

        buf.extend_from_slice(b"ial\n");
        assert_eq!(drain_complete_lines(&mut buf), vec!["partial"]);
        assert!(buf.is_empty());
    }

    #[tokio::test]
    async fn follow_log_sources_multiplexes_multiple_services() {
        use std::io::Write;

        let dir = tempfile::tempdir().expect("tempdir");
        let log_a = dir.path().join("svc_a.log");
        let log_b = dir.path().join("svc_b.log");
        std::fs::write(&log_a, "initial a\n").expect("write a");
        std::fs::write(&log_b, "initial b\n").expect("write b");

        let off_a = std::fs::metadata(&log_a).unwrap().len();
        let off_b = std::fs::metadata(&log_b).unwrap().len();

        let sources = vec![
            FollowSource::File {
                log_path: log_a.clone(),
                start_offset: off_a,
                prefix: "[api] ".to_string(),
                timestamps: true,
            },
            FollowSource::File {
                log_path: log_b.clone(),
                start_offset: off_b,
                prefix: "[worker] ".to_string(),
                timestamps: true,
            },
        ];

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_writer = Arc::clone(&shutdown);
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let mut fa = std::fs::OpenOptions::new().append(true).open(&log_a).unwrap();
            let mut fb = std::fs::OpenOptions::new().append(true).open(&log_b).unwrap();
            writeln!(fa, "api-1").unwrap();
            writeln!(fb, "worker-1").unwrap();
            writeln!(fa, "api-2").unwrap();
            fa.flush().unwrap();
            fb.flush().unwrap();

            tokio::time::sleep(Duration::from_millis(400)).await;
            shutdown_writer.store(true, Ordering::SeqCst);
        });

        let mut collected = Vec::new();
        follow_log_sources(sources, shutdown, |line| {
            collected.push(line);
        })
        .await
        .expect("follow_log_sources");

        writer.await.expect("writer task");
        assert!(collected.contains(&"[api] api-1".to_string()), "got: {collected:?}");
        assert!(collected.contains(&"[api] api-2".to_string()), "got: {collected:?}");
        assert!(collected.contains(&"[worker] worker-1".to_string()), "got: {collected:?}");
    }

    #[test]
    fn stack_ipam_allocation_and_env_wiring() {
        let order = vec!["db".to_string(), "api".to_string(), "web".to_string()];
        let (ipam, ips) = allocate_stack_ips(&order).expect("allocate stack IPs");

        assert_eq!(ips["db"], std::net::Ipv4Addr::new(10, 89, 0, 2));
        assert_eq!(ips["api"], std::net::Ipv4Addr::new(10, 89, 0, 3));
        assert_eq!(ips["web"], std::net::Ipv4Addr::new(10, 89, 0, 4));

        let hosts = ipam.render_hosts_entries(STACK_DNS_DOMAIN);
        assert_eq!(
            hosts,
            "10.89.0.3 api api.phantom.local\n\
             10.89.0.2 db db.phantom.local\n\
             10.89.0.4 web web.phantom.local\n"
        );

        let mut base_env = HashMap::new();
        base_env.insert("FOO".to_string(), "bar".to_string());
        let dns_addr: std::net::SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let env = build_service_env(&base_env, ips["api"], &hosts, Some(dns_addr));
        assert_eq!(env.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(
            env.get("PHANTOM_SERVICE_IP").map(String::as_str),
            Some("10.89.0.3")
        );
        assert_eq!(
            env.get("PHANTOM_STACK_HOSTS").map(String::as_str),
            Some(hosts.as_str())
        );
        assert_eq!(
            env.get("PHANTOM_DNS_ADDR").map(String::as_str),
            Some("127.0.0.1:5353")
        );

        let env_no_dns = build_service_env(&base_env, ips["db"], &hosts, None);
        assert_eq!(
            env_no_dns.get("PHANTOM_SERVICE_IP").map(String::as_str),
            Some("10.89.0.2")
        );
        assert!(!env_no_dns.contains_key("PHANTOM_DNS_ADDR"));
    }

    #[test]
    fn generate_runit_files_and_shell_syntax() {
        let files = render_init_files(
            InitSystem::Runit,
            "my-app",
            Path::new("/srv/my app/phantom.toml"),
            "/usr/local/bin/phantom",
            15,
        )
        .unwrap();
        assert_eq!(files.len(), 3);
        assert_eq!(files[0].rel_path, PathBuf::from("phantom-my-app/run"));
        assert!(files[0].executable);
        assert!(files[0].content.contains("--foreground --supervised --stop-timeout 15"));
        assert!(files[0].content.contains("'/srv/my app/phantom.toml'"));
        assert_eq!(files[1].rel_path, PathBuf::from("phantom-my-app/check"));
        assert!(files[1].content.contains("services status"));
        assert!(files[1].content.contains("--check"));
        assert_eq!(files[2].rel_path, PathBuf::from("phantom-my-app/log/run"));
        assert!(files[2].content.contains("svlogd -tt '/var/log/phantom-my-app'"));

        // Verify valid POSIX shell syntax with `sh -n` when available.
        if let Ok(sh) = which::which("sh") {
            let tmp = tempfile::tempdir().unwrap();
            write_generated_files(tmp.path(), &files).unwrap();
            for gf in &files {
                let path = tmp.path().join(&gf.rel_path);
                let status = std::process::Command::new(&sh)
                    .arg("-n")
                    .arg(&path)
                    .status()
                    .unwrap();
                assert!(status.success(), "sh -n failed for {}", path.display());
            }
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(tmp.path().join(&files[0].rel_path))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o755);
        }
    }

    #[test]
    fn generate_openrc_file_and_shell_syntax() {
        let files = render_init_files(
            InitSystem::Openrc,
            "web",
            Path::new("/etc/phantom/web's.toml"),
            "phantom",
            10,
        )
        .unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].rel_path, PathBuf::from("phantom-web"));
        assert!(files[0].executable);
        assert!(files[0].content.starts_with("#!/sbin/openrc-run\n"));
        assert!(files[0].content.contains("supervisor=supervise-daemon"));
        assert!(files[0].content.contains("checkconfig()"));
        assert!(files[0].content.contains("respawn_delay=5"));
        assert!(files[0].content.contains("--foreground --supervised --stop-timeout 10"));

        if let Ok(sh) = which::which("sh") {
            let tmp = tempfile::tempdir().unwrap();
            write_generated_files(tmp.path(), &files).unwrap();
            let path = tmp.path().join(&files[0].rel_path);
            let status = std::process::Command::new(&sh)
                .arg("-n")
                .arg(&path)
                .status()
                .unwrap();
            assert!(status.success(), "sh -n failed for OpenRC script");
        }
    }

    #[test]
    fn generate_systemd_unit_and_permissions() {
        let files = render_init_files(
            InitSystem::Systemd,
            "api",
            Path::new("/srv/api 100%/phantom.toml"),
            "/usr/bin/phantom",
            12,
        )
        .unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].rel_path, PathBuf::from("phantom-api.service"));
        assert!(!files[0].executable);
        let c = &files[0].content;
        assert!(c.contains("[Unit]"));
        assert!(c.contains("ExecStart=\"/usr/bin/phantom\" services up -f \"/srv/api 100%%/phantom.toml\" -p \"api\" --foreground --supervised --stop-timeout 12"));
        assert!(c.contains("ExecStop=\"/usr/bin/phantom\" services down -f \"/srv/api 100%%/phantom.toml\" -p \"api\""));
        assert!(c.contains("TimeoutStopSec=17"));
        assert!(c.contains("Restart=on-failure"));
        assert!(c.contains("WantedBy=multi-user.target"));

        let tmp = tempfile::tempdir().unwrap();
        write_generated_files(tmp.path(), &files).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(tmp.path().join(&files[0].rel_path))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);
    }

    #[test]
    fn systemd_quote_escapes_dollar_and_rejects_control_chars() {
        assert_eq!(
            systemd_quote("/srv/$HOME/${VAR}/phantom.toml").unwrap(),
            "\"/srv/$$HOME/$${VAR}/phantom.toml\""
        );
        for bad in ["a\nb", "a\rb", "a\0b"] {
            assert!(systemd_quote(bad).is_err(), "expected error for {bad:?}");
            assert!(
                render_init_files(
                    InitSystem::Systemd,
                    "api",
                    Path::new("/srv/phantom.toml"),
                    bad,
                    10,
                )
                .is_err(),
                "expected phantom_bin rejection for {bad:?}"
            );
            assert!(
                render_init_files(InitSystem::Systemd, "api", Path::new(bad), "phantom", 10)
                    .is_err(),
                "expected config_file rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn cli_parses_service_generate_alias_and_flags() {
        let cli = crate::Cli::try_parse_from([
            "phantom",
            "service",
            "generate",
            "--init",
            "runit",
            "-f",
            "stack.toml",
            "-p",
            "demo",
            "--out",
            "/tmp/out",
            "--stop-timeout",
            "20",
        ])
        .expect("parse service generate");
        match cli.command {
            crate::Commands::Services {
                command:
                    ServicesCommands::Generate {
                        init,
                        file,
                        project,
                        out,
                        phantom_bin,
                        stop_timeout,
                    },
            } => {
                assert_eq!(init, InitSystem::Runit);
                assert_eq!(file, PathBuf::from("stack.toml"));
                assert_eq!(project.as_deref(), Some("demo"));
                assert_eq!(out, Some(PathBuf::from("/tmp/out")));
                assert_eq!(phantom_bin, "phantom");
                assert_eq!(stop_timeout, 20);
            }
            _ => panic!("unexpected command variant"),
        }
    }
}
