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
    /// Create a warm fragment pool for an image (beta/experimental)
    Create {
        /// Image name to create fragment for (e.g., alpine, ubuntu)
        image: String,
        /// Pool size (number of pre-forked processes)
        #[arg(default_value = "3")]
        size: usize,
        /// Enable automatic daemon restart supervision
        #[arg(long, default_value = "true")]
        supervise: bool,
        /// Initialize zygote pool for ultra-fast spawning
        #[arg(long)]
        zygote: bool,
        /// Security profile bound to the pool's mother fragment
        #[arg(short = 'p', long, default_value = "sandbox")]
        profile: String,
        /// Maximum concurrent sessions per daemon (default: 16)
        #[arg(long, default_value_t = 16)]
        max_sessions: usize,
    },
    /// List fragment pools (beta/experimental)
    List,
    /// Remove a fragment pool (beta/experimental)
    Remove {
        /// Image name of the pool to remove
        image: String,
    },
    /// Remove all fragment pools (beta/experimental)
    RemoveAll,
    /// Run benchmark to compare warm vs cold start (beta/experimental)
    Benchmark {
        /// Number of iterations for benchmark
        #[arg(long, default_value = "50")]
        iterations: usize,
        /// Pool size for warm benchmark
        #[arg(long, default_value = "5")]
        size: usize,
    },
    /// Start daemon supervision for a pool (auto-restart on crash) (beta/experimental)
    Supervise {
        /// Image name of the pool to supervise
        image: String,
    },
    /// Check daemon health and supervisor status (beta/experimental)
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
                if let Ok(pid_str) = std::fs::read_to_string(&path) {
                    if let Ok(pid) = pid_str.trim().parse::<u32>() {
                        if is_warm_daemon_process(pid) {
                            let _ = kill(Pid::from_raw(pid as i32), Signal::SIGKILL);
                            killed_pids.push(pid);
                        }
                    }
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
            zygote,
            profile,
            max_sessions,
        } => {
            if size == 0 {
                anyhow::bail!("Pool size must be at least 1");
            }
            print_header("Create Fragment Pool (experimental)");
            print_divider_full();
            println!("\n{} Creating fragment pool for: {}", "→".yellow(), image);
            println!("{} Pool size: {}", "→".yellow(), size);
            println!("{} Security profile: {}", "→".yellow(), profile);
            if zygote {
                println!("{} Zygote pool: enabled", "→".yellow());
            }

            use image_puller::ImagePuller;

            let puller = ImagePuller::new().context("Failed to create ImagePuller")?;

            print!("\n{} Pulling image... ", "→".yellow());
            let rootfs_path = puller.get_rootfs(&image, true).await?;
            println!("{}", "Done".green());
            info("Rootfs:", &rootfs_path.display().to_string());

            let pid_file_dir = pool_dir(&image);
            std::fs::create_dir_all(&pid_file_dir).ok();

            let killed = kill_existing_daemons(&pid_file_dir)?;
            if killed > 0 {
                println!("{} Killed {} existing daemon(s)", "✓".green(), killed);
            }

            print!("\n{} Starting daemon processes... ", "→".yellow());

            let mut registered_pids: Vec<u32> = Vec::new();

            for i in 0..size {
                let pid_file = pid_file_dir.join(format!("daemon_{}.pid", i));

                match start_daemon_in_rootfs(&rootfs_path, &pid_file, &profile, max_sessions) {
                    Ok(pid) => {
                        println!("  {} Daemon {} started (PID: {})", "✓".green(), i, pid);
                        registered_pids.push(pid);
                    }
                    Err(e) => {
                        println!("  {} Failed to start daemon {}: {:?}", "⚠".yellow(), i, e);
                    }
                }
            }

            if registered_pids.is_empty() {
                println!("{}", "Failed".red());
                anyhow::bail!("Failed to start any daemon processes");
            }
            println!("{} {} fragments ready", "✓".green(), registered_pids.len());

            let rootfs_str = rootfs_path.display().to_string();
            let mut pool = FragmentPool::new_with_pids(
                image.clone(),
                rootfs_str,
                registered_pids.clone(),
                profile.clone(),
                max_sessions,
            )?;

            // Initialize zygote pool if requested
            let zygote_enabled = if zygote {
                use zygote_rs::ZygotePool;
                match ZygotePool::new(4) {
                    Ok(_pool) => {
                        println!(
                            "{} Zygote pool initialized (4 pre-forked processes)",
                            "✓".green()
                        );
                        // Mark pool as having zygote support
                        pool.get_pool_mut().zygote_enabled = true;
                        true
                    }
                    Err(e) => {
                        println!(
                            "{} Zygote pool initialization failed: {:?}",
                            "⚠".yellow(),
                            e
                        );
                        println!("   Requires CAP_SYS_ADMIN or unprivileged userns");
                        false
                    }
                }
            } else {
                false
            };

            success(&format!(
                "Fragment pool created for '{}' with {} fragments",
                image,
                registered_pids.len()
            ));
            if zygote && zygote_enabled {
                println!(
                    "{} Use 'phantom run --zygote {} <command>' for ultra-fast execution",
                    "→".cyan(),
                    image
                );
            } else {
                println!(
                    "{} Use 'phantom run --warm {} <command>' to run commands",
                    "→".cyan(),
                    image
                );
            }
            Ok(())
        }
        WarmCommands::List => {
            print_header("Fragment Pools (beta/experimental)");
            print_divider_full();
            let pools = FragmentPool::list()?;
            if pools.is_empty() {
                println!("\n{} No fragment pools found.", "ℹ".cyan());
            } else {
                println!();
                for pool in pools {
                    println!("  Image: {}", pool.image.yellow());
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
            print_header("Remove Fragment Pool (beta/experimental)");
            print_divider_full();
            println!("\n{} Removing fragment pool for: {}", "→".yellow(), image);
            // Kill the daemons before deleting the directory: otherwise the
            // PID files vanish with it and the daemons (now setsid'd and
            // reparented to init) leak as orphans listening on unlinked
            // sockets. See D12 in warm-exec-v2.md.
            let dir = pool_dir(&image);
            let killed = kill_existing_daemons(&dir).unwrap_or(0);
            if killed > 0 {
                println!("{} Stopped {} daemon(s).", "→".yellow(), killed);
            }
            // The daemons are SIGKILLed, so `Drop` never removes the pool
            // layer; do it here instead.
            crate::layer::remove(&crate::layer::pool_layer_dir(
                &crate::config::PhantomPaths::new().layers(),
                &image,
            ));
            FragmentPool::remove(&image)?;
            println!("{} Fragment pool removed.", "✓".green().bold());
            Ok(())
        }
        WarmCommands::RemoveAll => {
            print_header("Remove All Fragment Pools (beta/experimental)");
            print_divider_full();
            println!("\n{} Removing all fragment pools...", "→".yellow());
            // Stop every daemon first, same reason as Remove.
            let pools_dir = crate::config::PhantomPaths::new().fragment_pools();
            if pools_dir.exists() {
                if let Ok(entries) = std::fs::read_dir(&pools_dir) {
                    for entry in entries.flatten() {
                        let dir = entry.path();
                        if let Some(image) = dir.file_name().and_then(|s| s.to_str()) {
                            let _ = kill_existing_daemons(&dir);
                            crate::layer::remove(&crate::layer::pool_layer_dir(
                                &crate::config::PhantomPaths::new().layers(),
                                image,
                            ));
                        }
                    }
                }
            }
            FragmentPool::remove_all()?;
            println!("{} All fragment pools removed.", "✓".green().bold());
            Ok(())
        }
        WarmCommands::Benchmark { iterations, size } => {
            run_benchmark(iterations, size).await?;
            Ok(())
        }
        WarmCommands::Supervise { image } => {
            print_header("Start Daemon Supervision (beta/experimental)");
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
            print_header("Daemon Status (beta/experimental)");
            print_divider_full();
            println!("\n{} Checking status for: {}", "→".yellow(), image);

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
                    if let Ok(pid_str) = std::fs::read_to_string(pid_file.path()) {
                        if let Ok(pid) = pid_str.trim().parse::<u32>() {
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
            }

            Ok(())
        }
    }
}

/// Run warm vs cold start benchmark
async fn run_benchmark(iterations: usize, size: usize) -> Result<()> {
    if iterations == 0 {
        anyhow::bail!("--iterations must be at least 1");
    }
    if size == 0 {
        anyhow::bail!("--size must be at least 1");
    }
    use zygote_rs::ZygotePool;

    print_header("Zygote Pool Warm Up");
    print_divider_full();

    println!(
        "\n{} Running benchmark ({} iterations)...\n",
        "→".yellow(),
        iterations
    );

    println!("--- Cold Start ---");
    let mut cold_total = 0.0;
    for _ in 0..iterations {
        let start = Instant::now();
        let _ = std::process::Command::new("/bin/true").output();
        cold_total += start.elapsed().as_secs_f64() * 1000.0;
    }
    let cold_avg = cold_total / iterations as f64;
    println!("Average: {:.2}ms", cold_avg);

    println!("\n--- Warm Start (pool size: {}) ---", size);
    let pool_init_start = Instant::now();
    match ZygotePool::new(size) {
        Ok(mut pool) => {
            let pool_init = pool_init_start.elapsed().as_secs_f64() * 1000.0;
            println!("Pool init: {:.2}ms", pool_init);

            let mut warm_total = 0.0;
            for _ in 0..iterations {
                let start = Instant::now();
                let _ = pool.spawn();
                warm_total += start.elapsed().as_secs_f64() * 1000.0;
            }
            let warm_avg = warm_total / iterations as f64;
            println!("Average: {:.2}ms", warm_avg);

            println!("\n{}", "═".repeat(40).dimmed());
            println!("{} Cold: {:.2}ms", "Cold:".red(), cold_avg);
            println!("{} Warm: {:.2}ms", "Warm:".green(), warm_avg);
            if warm_avg > 0.0 {
                println!(
                    "{} Speedup: {:.1}x",
                    "Speedup:".yellow(),
                    cold_avg / warm_avg
                );
            } else {
                println!(
                    "{} Speedup: N/A (warm average was 0.00ms)",
                    "Speedup:".yellow()
                );
            }
            println!(
                "{} Pool init overhead: {:.2}ms",
                "Init:".dimmed(),
                pool_init
            );
            println!("{}", "═".repeat(40).dimmed());
        }
        Err(e) => {
            println!("{} Zygote pool unavailable: {:?}", "⚠".yellow(), e);
            println!("   This requires CAP_SYS_ADMIN or unprivileged userns.");
            println!("\n{} Cold: {:.2}ms", "Cold:".red(), cold_avg);
            println!("   Warm: (unavailable - needs kernel permissions)");
            println!(
                "\n{} The zygote pool provides faster spawn but requires",
                "ℹ".cyan()
            );
            println!("   privileges. On systems without permissions, cold spawn");
            println!("   at ~1ms is already very fast.");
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
