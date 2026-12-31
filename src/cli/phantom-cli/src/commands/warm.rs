use anyhow::{Context, Result};
use colored::*;
use health_rs::is_process_alive;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::daemon::{DaemonConfig, start_daemon_background};
use crate::daemon::{DaemonSupervisor, SupervisorConfig};
use crate::fragment_pool::{FragmentPool, pool_dir};
use crate::ui::{info, print_divider_full, print_header, success};
use execution_rs::HardwareProfile;

#[derive(clap::Subcommand, Clone, Debug)]
pub enum WarmCommands {
    /// Create a warm fragment pool for an image
    Create {
        /// Image name to create fragment for (e.g., alpine, ubuntu)
        image: String,
        /// Pool size (number of pre-forked processes)
        #[arg(default_value = "3")]
        size: usize,
        /// Enable automatic daemon restart supervision
        #[arg(long, default_value = "true")]
        supervise: bool,
        /// Security profile bound to the pool's mother fragment
        #[arg(short = 'p', long, default_value = "sandbox")]
        profile: String,
        /// Maximum concurrent sessions per daemon (default: 16)
        #[arg(long, default_value_t = 16)]
        max_sessions: usize,
    },
    /// List fragment pools
    List,
    /// Remove a fragment pool
    Remove {
        /// Image name of the pool to remove
        image: String,
    },
    /// Remove all fragment pools
    RemoveAll,
    /// Run benchmark to compare warm vs cold start
    Benchmark {
        /// Number of iterations for benchmark
        #[arg(long, default_value = "50")]
        iterations: usize,
        /// Pool size for warm benchmark
        #[arg(long, default_value = "5")]
        size: usize,
        /// Optional pool image name to benchmark (defaults to first responsive pool)
        #[arg(long)]
        image: Option<String>,
    },
    /// Start daemon supervision for a pool (auto-restart on crash)
    Supervise {
        /// Image name of the pool to supervise
        image: String,
    },
    /// Check daemon health and supervisor status
    Status {
        /// Image name to check
        image: String,
    },
}

use crate::commands::CommandContext;

/// Returns true only if `pid` is one of our warm daemons.
///
/// PID files outlive their daemons, and PIDs get reused. Killing whatever now
/// owns a stale PID (an editor, a shell, ...) is unacceptable, so verify the
/// command line before signalling.
fn is_warm_daemon_process(pid: u32) -> bool {
    let cmdline = match std::fs::read(format!("/proc/{}/cmdline", pid)) {
        Ok(cmdline) => cmdline,
        Err(_) => return false,
    };

    let cmdline = String::from_utf8_lossy(&cmdline);
    cmdline.contains("--internal-warm-daemon")
}

fn kill_existing_daemons(pid_file_dir: &Path) -> Result<usize> {
    if !pid_file_dir.exists() {
        return Ok(0);
    }

    let mut killed_pids = Vec::new();

    if let Ok(entries) = std::fs::read_dir(pid_file_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("pid") {
                if let Ok(pid_str) = std::fs::read_to_string(&path)
                    && let Ok(pid) = pid_str.trim().parse::<u32>()
                    && is_warm_daemon_process(pid)
                {
                    let _ = kill(Pid::from_raw(pid as i32), Signal::SIGKILL);
                    killed_pids.push(pid);
                }
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    // Wait for the daemons to actually die before the caller binds new
    // sockets: a still-exiting daemon keeps its socket answering, which makes
    // the replacement daemon refuse to start ("already listening").
    let deadline = Instant::now() + Duration::from_secs(2);
    for pid in &killed_pids {
        while is_process_alive(*pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    Ok(killed_pids.len())
}

/// Write a file atomically (temp file + rename) so readers never observe a
/// partially written PID or socket path.
fn write_file_atomic(path: &Path, contents: &str) -> Result<()> {
    let temp_path = path.with_extension("tmp");
    std::fs::write(&temp_path, contents)
        .with_context(|| format!("Failed to write {:?}", temp_path))?;
    std::fs::rename(&temp_path, path)
        .with_context(|| format!("Failed to rename {:?} -> {:?}", temp_path, path))?;
    Ok(())
}

pub async fn exec(_ctx: CommandContext<'_>, args: WarmCommands) -> Result<()> {
    // Warn that warm fragments are beta/experimental
    println!(
        "{} Warm fragments are a beta feature: one command per fragment at a time",
        "⚠".yellow().bold()
    );
    println!();

    match args {
        WarmCommands::Create {
            image,
            size,
            supervise: _,
            profile,
            max_sessions: _,
        } => {
            if size == 0 {
                anyhow::bail!("Pool size must be at least 1");
            }
            print_header("Create Fragment Pool");
            print_divider_full();
            println!("\n{} Creating fragment pool for: {}", "→".yellow(), image);
            println!("{} Pool size: {}", "→".yellow(), size);
            println!("{} Security profile: {}", "→".yellow(), profile);

            use image_puller::ImagePuller;

            let puller = ImagePuller::new().context("Failed to create ImagePuller")?;

            print!("\n{} Pulling image... ", "→".yellow());
            let rootfs_path = puller.get_rootfs(&image, true).await?;
            println!("{}", "Done".green());
            info("Rootfs:", &rootfs_path.display().to_string());

            // Retire any legacy per-image warm daemon processes for this image so
            // they do not compete with the unified supervisor.
            let legacy_dir = pool_dir(&image);
            let killed = kill_existing_daemons(&legacy_dir).unwrap_or(0);
            if killed > 0 {
                println!("{} Stopped {} legacy per-image daemon(s)", "✓".green(), killed);
            }
            if legacy_dir.exists() {
                let _ = FragmentPool::remove(&image);
            }

            print!("\n{} Registering pool with unified supervisor... ", "→".yellow());
            let sup_sock = crate::daemon::ensure_supervisor()?;
            crate::daemon::pool_ensure(
                &sup_sock,
                &crate::daemon::PoolEnsureRequest {
                    image: image.clone(),
                    rootfs_path: rootfs_path.clone(),
                    security_profile: profile.clone(),
                    size,
                },
            )?;
            println!("{}", "Done".green());

            success(&format!(
                "Fragment pool created for '{}' (profile '{}', size {})",
                image, profile, size
            ));
            println!(
                "{} Use 'phantom run --warm {} <command>' to run commands",
                "→".cyan(),
                image
            );
            Ok(())
        }
        WarmCommands::List => {
            print_header("Fragment Pools");
            print_divider_full();
            let sup_sock = crate::config::PhantomPaths::new().supervisor_socket();
            let sup_pools = if sup_sock.exists()
                && crate::daemon::ping_daemon(&sup_sock).unwrap_or(false)
            {
                crate::daemon::pool_list(&sup_sock).unwrap_or_default()
            } else {
                Vec::new()
            };
            let legacy_pools = FragmentPool::list().unwrap_or_default();

            if sup_pools.is_empty() && legacy_pools.is_empty() {
                println!("\n{} No fragment pools found.", "ℹ".cyan());
            } else {
                println!();
                for entry in sup_pools {
                    println!("  Image: {}", entry.image.yellow());
                    println!("  Profile: {}", entry.security_profile);
                    println!(
                        "  Target: {} | Ready: {} | Warming: {}",
                        entry.target_size,
                        entry.ready.to_string().green(),
                        entry.in_flight.to_string().yellow()
                    );
                    println!();
                }
                for pool in legacy_pools {
                    println!("  Image: {} (legacy)", pool.image.yellow());
                    println!("  Rootfs: {}", pool.rootfs_path);
                    println!("  Pool Size: {}", pool.pool_size);
                    println!(
                        "  Available: {} | Busy: {}",
                        pool.available_pids.len().to_string().green(),
                        pool.busy_pids.len().to_string().yellow()
                    );
                    println!(
                        "  Created: {} | Last Used: {}",
                        pool.created_at, pool.last_used
                    );
                    println!();
                }
            }
            Ok(())
        }
        WarmCommands::Remove { image } => {
            print_header("Remove Fragment Pool");
            print_divider_full();
            println!("\n{} Removing fragment pool for: {}", "→".yellow(), image);
            let sup_sock = crate::config::PhantomPaths::new().supervisor_socket();
            if sup_sock.exists() && crate::daemon::ping_daemon(&sup_sock).unwrap_or(false) {
                crate::daemon::pool_remove(
                    &sup_sock,
                    &crate::daemon::PoolRemoveRequest {
                        image: image.clone(),
                        security_profile: None,
                    },
                )?;
            }
            // Also clean up any legacy per-image pool daemons and directories.
            let dir = pool_dir(&image);
            let killed = kill_existing_daemons(&dir).unwrap_or(0);
            if killed > 0 {
                println!("{} Stopped {} legacy daemon(s).", "→".yellow(), killed);
            }
            crate::layer::remove_warm_mother_layers(
                &crate::config::PhantomPaths::new().layers(),
                &image,
            );
            if dir.exists() {
                FragmentPool::remove(&image)?;
            }
            println!("{} Fragment pool removed.", "✓".green().bold());
            Ok(())
        }
        WarmCommands::RemoveAll => {
            print_header("Remove All Fragment Pools");
            print_divider_full();
            println!("\n{} Removing all fragment pools...", "→".yellow());
            let sup_sock = crate::config::PhantomPaths::new().supervisor_socket();
            if sup_sock.exists()
                && crate::daemon::ping_daemon(&sup_sock).unwrap_or(false)
                && let Ok(entries) = crate::daemon::pool_list(&sup_sock)
            {
                for entry in entries {
                    let _ = crate::daemon::pool_remove(
                        &sup_sock,
                        &crate::daemon::PoolRemoveRequest {
                            image: entry.image,
                            security_profile: Some(entry.security_profile),
                        },
                    );
                }
            }
            // Also stop and remove any legacy per-image daemons.
            let pools_dir = crate::config::PhantomPaths::new().fragment_pools();
            if pools_dir.exists()
                && let Ok(entries) = std::fs::read_dir(&pools_dir)
            {
                for entry in entries.flatten() {
                    let dir = entry.path();
                    if let Some(image) = dir.file_name().and_then(|s| s.to_str()) {
                        let _ = kill_existing_daemons(&dir);
                        crate::layer::remove_warm_mother_layers(
                            &crate::config::PhantomPaths::new().layers(),
                            image,
                        );
                    }
                }
            }
            FragmentPool::remove_all()?;
            println!("{} All fragment pools removed.", "✓".green().bold());
            Ok(())
        }
        WarmCommands::Benchmark {
            iterations,
            size,
            image,
        } => {
            run_benchmark(iterations, size, image.as_deref()).await?;
            Ok(())
        }
        WarmCommands::Supervise { image } => {
            print_header("Start Daemon Supervision");
            print_divider_full();
            println!("\n{} Starting supervision for: {}", "→".yellow(), image);

            // Load the pool
            let pool = FragmentPool::load(&image)?;
            let pool_meta = pool.get_pool();

            // Read socket path from socket.path file
            let pool_path = pool_dir(&image);
            let socket_path_file = pool_path.join("socket.path");

            let socket_path = if socket_path_file.exists() {
                let socket_path_str = std::fs::read_to_string(&socket_path_file)?;
                std::path::PathBuf::from(socket_path_str.trim())
            } else {
                // Fallback to the first daemon's per-daemon socket
                pool_path.join("daemon_0.sock")
            };

            // Create supervisor config
            let profile = pool_meta
                .profile
                .clone()
                .unwrap_or_else(|| "sandbox".to_string());
            let daemon_config = DaemonConfig {
                socket_path: socket_path.clone(),
                rootfs_path: PathBuf::from(&pool_meta.rootfs_path),
                hardware_profile: Some(HardwareProfile {
                    cpu_affinity: None,
                    numa_node: None,
                    cpu_count: 2,
                    memory_mb: 512,
                }),
                metrics_port: 9090,
                security_profile: profile.clone(),
                mother_name: profile,
                image: image.clone(),
                max_sessions: pool_meta.max_sessions,
                layers_path: crate::config::PhantomPaths::new().layers(),
                pool_size: 1,
            };

            let supervisor_config = SupervisorConfig {
                daemon_config,
                auto_restart: true,
                max_restart_attempts: 10,
                max_backoff_ms: 30000,
                health_check_interval_ms: 5000,
                verbose: true,
            };

            let mut supervisor = DaemonSupervisor::new(supervisor_config);

            println!("{} Starting supervisor...", "→".yellow());
            let handle = supervisor.start_background()?;

            println!("{} Supervisor started successfully", "✓".green());
            println!("{} Monitoring daemon at: {:?}", "→".cyan(), socket_path);
            println!(
                "\n{} The supervisor will automatically restart the daemon if it crashes.",
                "ℹ".cyan()
            );
            println!("{} Press Ctrl+C to stop supervision.", "ℹ".cyan());

            // Keep running until interrupted. Read the shared state/stats from
            // the handle: the foreground supervisor object is never run, so
            // querying it reported "Stopped" and zeroed counters forever.
            loop {
                tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;

                let stats = handle.get_stats();
                let state = handle.state();

                print!(
                    "\r{} State: {:?} | Restarts: {} | Health checks: {} succeeded, {} failed",
                    "→".cyan(),
                    state,
                    stats.total_restarts,
                    stats.health_check_successes,
                    stats.health_check_failures
                );
                std::io::Write::flush(&mut std::io::stdout()).ok();
            }
        }
        WarmCommands::Status { image } => {
            print_header("Daemon Status");
            print_divider_full();
            println!("\n{} Checking status for: {}", "→".yellow(), image);

            let sup_sock = crate::config::PhantomPaths::new().supervisor_socket();
            if sup_sock.exists()
                && crate::daemon::ping_daemon(&sup_sock).unwrap_or(false)
                && let Ok(entries) = crate::daemon::pool_list(&sup_sock)
            {
                let matching: Vec<_> = entries.into_iter().filter(|e| e.image == image).collect();
                if !matching.is_empty() {
                    println!("{} Unified supervisor is running and responsive", "✓".green());
                    println!("{} Socket: {:?}", "→".cyan(), sup_sock);
                    for entry in &matching {
                        println!(
                            "  Pool '{}' (profile '{}'): {} ready / {} target ({} warming)",
                            entry.image, entry.security_profile, entry.ready, entry.target_size, entry.in_flight
                        );
                    }
                    if let Ok(metrics) = crate::daemon::get_metrics_from_daemon(&sup_sock) {
                        println!("\n{} Metrics:", "→".yellow());
                        println!("  Uptime: {} seconds", metrics.uptime_secs);
                        println!("  Total requests: {}", metrics.total_requests);
                        println!("  Failed requests: {}", metrics.failed_requests);
                        println!("  Active children: {}", metrics.active_children);
                        println!("  Avg response time: {:.2}ms", metrics.avg_response_time_ms);
                        println!("  Cgroup active: {}", metrics.cgroup_active);
                    }
                    return Ok(());
                }
            }

            let pool_path = pool_dir(&image);

            // Read socket path from the socket.path file
            let socket_path_file = pool_path.join("socket.path");
            if !socket_path_file.exists() {
                println!(
                    "{} No socket path file found. Pool may not exist or daemon not started.",
                    "⚠".yellow()
                );
                return Ok(());
            }

            let socket_path_str = std::fs::read_to_string(&socket_path_file)
                .context("Failed to read socket path file")?;
            let socket_path = std::path::PathBuf::from(socket_path_str.trim());

            // Check if socket exists
            if !socket_path.exists() {
                println!(
                    "{} No daemon socket found at: {:?}",
                    "⚠".yellow(),
                    socket_path
                );
                println!("{} Daemon may not be running or crashed.", "ℹ".cyan());
                return Ok(());
            }

            // Try to connect and get health status
            let mut connect_err: Option<std::io::Error> = None;
            match std::os::unix::net::UnixStream::connect(&socket_path) {
                Ok(_) => {
                    println!("{} Daemon is running and responsive", "✓".green());
                    println!("{} Socket: {:?}", "→".cyan(), socket_path);

                    // Try to get metrics
                    match crate::daemon::get_metrics_from_daemon(&socket_path) {
                        Ok(metrics) => {
                            println!("\n{} Metrics:", "→".yellow());
                            println!("  Uptime: {} seconds", metrics.uptime_secs);
                            println!("  Total requests: {}", metrics.total_requests);
                            println!("  Failed requests: {}", metrics.failed_requests);
                            println!("  Active children: {}", metrics.active_children);
                            println!("  Avg response time: {:.2}ms", metrics.avg_response_time_ms);
                            println!("  Cgroup active: {}", metrics.cgroup_active);
                        }
                        Err(e) => {
                            println!("{} Could not get metrics: {:?}", "⚠".yellow(), e);
                        }
                    }
                }
                Err(e) => {
                    println!(
                        "{} Daemon socket exists but not responding: {}",
                        "⚠".yellow(),
                        e
                    );
                    println!("{} Daemon may be hung or in a bad state.", "ℹ".cyan());
                    connect_err = Some(e);
                }
            }

            // Check for PID files
            let pid_files: Vec<_> = std::fs::read_dir(&pool_path)
                .ok()
                .into_iter()
                .flat_map(|entries| entries.filter_map(|e| e.ok()))
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("pid"))
                .collect();

            if !pid_files.is_empty() {
                println!("\n{} Registered daemon PIDs:", "→".yellow());
                for pid_file in pid_files {
                    if let Ok(pid_str) = std::fs::read_to_string(pid_file.path())
                        && let Ok(pid) = pid_str.trim().parse::<u32>()
                    {
                        let is_alive = is_process_alive(pid);
                        let status = if is_alive {
                            "alive".green()
                        } else {
                            "dead".red()
                        };
                        println!("  PID {}: {}", pid, status);
                    }
                }
            }

            if let Some(e) = connect_err {
                anyhow::bail!(
                    "daemon socket {:?} exists but refused connection: {}",
                    socket_path,
                    e
                );
            }

            Ok(())
        }
    }
}

/// Locate a responsive warm daemon socket among registered pools.
///
/// Filters out stale/dead pools whose daemons have exited instead of blindly
/// picking `pools.first()`.
fn find_live_pool_socket(
    pools: &[crate::fragment_pool::FragmentPoolMeta],
    preferred_image: Option<&str>,
) -> Option<(crate::fragment_pool::FragmentPoolMeta, PathBuf)> {
    for pool_meta in pools {
        if let Some(img) = preferred_image
            && pool_meta.image != img
        {
            continue;
        }

        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(pool) = FragmentPool::load(&pool_meta.image) {
            let meta = pool.get_pool();
            for &pid in meta.available_pids.iter().chain(meta.busy_pids.iter()) {
                if is_process_alive(pid)
                    && let Some(sock) = pool.socket_path_for_pid(pid)
                    && !candidates.contains(&sock)
                {
                    candidates.push(sock);
                }
            }
        }

        let socket_path_file = pool_dir(&pool_meta.image).join("socket.path");
        if let Ok(raw) = std::fs::read_to_string(&socket_path_file) {
            let sock = PathBuf::from(raw.trim());
            if !sock.as_os_str().is_empty() && !candidates.contains(&sock) {
                candidates.push(sock);
            }
        }

        for sock in candidates {
            if sock.exists() && crate::daemon::ping_daemon(&sock).unwrap_or(false) {
                return Some((pool_meta.clone(), sock));
            }
        }
    }
    None
}

/// Run warm vs cold start benchmark
async fn run_benchmark(iterations: usize, _size: usize, image: Option<&str>) -> Result<()> {
    if iterations == 0 {
        anyhow::bail!("--iterations must be at least 1");
    }

    print_header("Warm Pool Benchmark");
    print_divider_full();

    println!(
        "
{} Running baseline host /bin/true benchmark ({} iterations)...
",
        "→".yellow(),
        iterations
    );

    let mut cold_total = 0.0;
    for _ in 0..iterations {
        let start = Instant::now();
        let _ = std::process::Command::new("/bin/true").output();
        cold_total += start.elapsed().as_secs_f64() * 1000.0;
    }
    let cold_avg = cold_total / iterations as f64;
    println!("Host /bin/true average: {:.2}ms", cold_avg);

    let sup_sock = crate::config::PhantomPaths::new().supervisor_socket();
    let sup_match = if sup_sock.exists()
        && crate::daemon::ping_daemon(&sup_sock).unwrap_or(false)
        && let Ok(entries) = crate::daemon::pool_list(&sup_sock)
    {
        entries
            .into_iter()
            .find(|e| image.is_none_or(|img| e.image == img))
    } else {
        None
    };

    let (bench_image, bench_slots, socket_path, bench_env) = if let Some(entry) = sup_match {
        let mut env = std::collections::HashMap::new();
        env.insert(crate::daemon::IMAGE_ENV.to_string(), entry.image.clone());
        env.insert(
            crate::daemon::PROFILE_ENV.to_string(),
            entry.security_profile.clone(),
        );
        (entry.image, entry.target_size, sup_sock, env)
    } else {
        let pools = FragmentPool::list().unwrap_or_default();
        let Some((pool_meta, socket_path)) = find_live_pool_socket(&pools, image) else {
            if let Some(img) = image {
                println!(
                    "\n{} No live warm daemon responding for image '{}'. Create one with `phantom warm create {} [size]`.",
                    "⚠".yellow(),
                    img,
                    img
                );
            } else if pools.is_empty() {
                println!(
                    "\n{} No active warm pools found. Create one with `phantom warm create <image> [size]`.",
                    "ℹ".cyan()
                );
            } else {
                println!(
                    "\n{} Found {} registered pool(s), but none have a live responding daemon. Recreate one with `phantom warm create <image> [size]`.",
                    "⚠".yellow(),
                    pools.len()
                );
            }
            return Ok(());
        };
        (
            pool_meta.image,
            pool_meta.pool_size,
            socket_path,
            std::collections::HashMap::new(),
        )
    };

    println!(
        "\n{} Benchmarking live warm pool '{}' ({} slots, socket {:?}) for {} iterations...",
        "→".yellow(),
        bench_image,
        bench_slots,
        socket_path,
        iterations
    );

    let request = crate::daemon::ExecRequest {
        command: "/bin/true".to_string(),
        args: Vec::new(),
        env: bench_env,
        cwd: None,
        hardware_profile: None,
        session: None,
        freeze_after: None,
        detach: false,
    };

    let mut warm_total = 0.0;
    let mut warm_min = f64::INFINITY;
    let mut warm_max = 0.0_f64;
    let mut succeeded = 0usize;
    let mut last_error: Option<String> = None;

    for _ in 0..iterations {
        let start = Instant::now();
        match crate::daemon::exec_in_daemon(&socket_path, &request) {
            Ok(resp) if resp.exit_code == 0 && resp.error.is_none() => {
                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                warm_total += elapsed_ms;
                warm_min = warm_min.min(elapsed_ms);
                warm_max = warm_max.max(elapsed_ms);
                succeeded += 1;
            }
            Ok(resp) => {
                last_error = Some(
                    resp.error
                        .unwrap_or_else(|| format!("exit code {}", resp.exit_code)),
                );
            }
            Err(e) => {
                last_error = Some(e.to_string());
            }
        }
    }

    if succeeded == 0 {
        println!(
            "{} Warm benchmark failed on all {} iterations: {}",
            "⚠".yellow(),
            iterations,
            last_error.as_deref().unwrap_or("unknown error")
        );
    } else {
        let warm_avg = warm_total / succeeded as f64;
        println!(
            "{} Warm '{}' /bin/true: avg {:.2}ms (min {:.2}ms, max {:.2}ms, {}/{} ok)",
            "✓".green(),
            bench_image,
            warm_avg,
            warm_min,
            warm_max,
            succeeded,
            iterations
        );
        if cold_avg > 0.0 {
            println!(
                "  Ratio vs host /bin/true: {:.2}x",
                warm_avg / cold_avg
            );
        }
        if succeeded < iterations
            && let Some(err) = last_error
        {
            println!("  {} Last failure: {}", "⚠".yellow(), err);
        }
    }

    Ok(())
}

/// Rebuild one pool slot whose daemon is gone.
///
/// Purging a dead slot only removes it from the pool; nothing replaced it, so a
/// pool that lost its daemons (crash, reboot) silently degraded to cold runs
/// for the rest of the machine's uptime. This starts a replacement with the
/// profile the pool was created with.
pub(crate) fn refill_slot(pool: &FragmentPool, slot: usize) -> Result<u32> {
    let meta = pool.get_pool();
    let Some(profile) = meta.profile.as_deref() else {
        anyhow::bail!(
            "pool for '{}' predates profile recording; recreate it with `phantom warm create {} -p <profile>`",
            meta.image,
            meta.image
        );
    };
    let pool_path = pool_dir(&meta.image);
    let pid_file = pool_path.join(format!("daemon_{}.pid", slot));
    let rootfs = PathBuf::from(&meta.rootfs_path);

    let max_sessions = meta.max_sessions;
    let pid = start_daemon_in_rootfs(&rootfs, &pid_file, profile, max_sessions)?;

    // Two clients can race to rebuild the same slot. The pid file records the
    // winner, so the loser must not leave a second daemon running.
    let winner = std::fs::read_to_string(&pid_file)
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok());
    if winner != Some(pid) {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        );
        anyhow::bail!("another client rebuilt warm slot {} first", slot);
    }

    Ok(pid)
}

/// Start a socket-based warm fragment daemon in the rootfs
///
/// This replaces the insecure shell-script daemon with a proper:
/// - Unix socket IPC (event-driven, no polling)
/// - Safe command execution (no eval, uses Command::new directly)
/// - Cgroup integration (applied before exec)
/// - Proper cleanup on exit
pub(crate) fn start_daemon_in_rootfs(
    rootfs_path: &Path,
    pid_file: &Path,
    profile: &str,
    max_sessions: usize,
) -> Result<u32> {
    let pool_path = pid_file
        .parent()
        .context("Daemon PID file has no parent directory")?;
    std::fs::create_dir_all(pool_path).ok();

    // Give every daemon its own socket. Sharing a single path meant each new
    // daemon unlinked the previous daemon's socket, so all but the last were
    // unreachable while still being listed as available in the pool.
    let daemon_name = pid_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("daemon");
    let socket_path = pool_path.join(format!("{}.sock", daemon_name));

    // Create hardware profile with default limits
    let hardware_profile = Some(HardwareProfile {
        cpu_affinity: None,
        numa_node: None,
        cpu_count: 2,
        memory_mb: 512,
    });

    let image_name = pool_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("default");

    let config = DaemonConfig {
        socket_path: socket_path.clone(),
        rootfs_path: rootfs_path.to_path_buf(),
        hardware_profile,
        metrics_port: 9090,
        security_profile: profile.to_string(),
        mother_name: profile.to_string(),
        image: image_name.to_string(),
        max_sessions,
        layers_path: crate::config::PhantomPaths::new().layers(),
        pool_size: 1,
    };

    // Start the daemon in background
    let daemon_pid =
        start_daemon_background(config).context("Failed to start warm fragment daemon")?;

    // Write PID file atomically so a concurrent reader never sees a partial PID
    write_file_atomic(pid_file, &daemon_pid.to_string())
        .context("Failed to write daemon PID file")?;

    // Keep a legacy default socket pointer for `warm status`/`warm supervise`.
    // Only the first daemon writes it so it keeps pointing at a stable socket.
    let socket_path_file = pool_path.join("socket.path");
    if !socket_path_file.exists() {
        write_file_atomic(&socket_path_file, &socket_path.to_string_lossy())
            .context("Failed to write socket path")?;
    }

    Ok(daemon_pid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fragment_pool::FragmentPoolMeta;
    use std::collections::HashMap;

    #[test]
    fn find_live_pool_socket_ignores_stale_pools() {
        let stale = FragmentPoolMeta {
            image: "stale-nonexistent-pool-test".to_string(),
            rootfs_path: "/nonexistent/rootfs".to_string(),
            pool_size: 1,
            available_pids: vec![999_999],
            busy_pids: vec![],
            created_at: 0,
            last_used: 0,
            zygote_enabled: false,
            profile: Some("sandbox".to_string()),
            busy_leases: HashMap::new(),
            sessions: HashMap::new(),
            max_sessions: 16,
        };
        assert!(find_live_pool_socket(&[stale], None).is_none());
    }
}
