use anyhow::{Context, Result};
use colored::*;
use std::time::Instant;

use crate::commands::CommandContext;
use crate::ui::{info, print_divider_full, print_header, success};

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
    /// Check unified supervisor status for a pool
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
                "Warm pool ready for '{}' (profile '{}', size {})",
                image, profile, size
            ));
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

            if sup_pools.is_empty() {
                println!("\n{} No fragment pools found.", "ℹ".cyan());
            } else {
                println!();
                for entry in sup_pools {
                    println!("  Image: {}", entry.image.yellow());
                    println!("  Profile: {}", entry.security_profile);
                    println!(
                        "  Target: {} | Ready: {} | In-flight: {}",
                        entry.target_size,
                        entry.ready.to_string().green(),
                        entry.in_flight.to_string().yellow()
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
            crate::layer::remove_warm_mother_layers(
                &crate::config::PhantomPaths::new().layers(),
                &image,
            );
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
                    let image_name = entry.image.clone();
                    let _ = crate::daemon::pool_remove(
                        &sup_sock,
                        &crate::daemon::PoolRemoveRequest {
                            image: entry.image,
                            security_profile: Some(entry.security_profile),
                        },
                    );
                    crate::layer::remove_warm_mother_layers(
                        &crate::config::PhantomPaths::new().layers(),
                        &image_name,
                    );
                }
            }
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
            print_header("Unified Supervisor");
            print_divider_full();
            let sup_sock = crate::daemon::ensure_supervisor()?;
            println!(
                "\n{} Unified supervisor is active at {:?}",
                "✓".green(),
                sup_sock
            );
            let entries = crate::daemon::pool_list(&sup_sock).unwrap_or_default();
            let matching: Vec<_> = entries.into_iter().filter(|e| e.image == image).collect();
            if matching.is_empty() {
                println!(
                    "{} No warm pool currently registered for '{}'. Create one with `phantom warm create {} [size]`.",
                    "ℹ".cyan(),
                    image,
                    image
                );
            } else {
                for entry in matching {
                    println!(
                        "  Pool '{}' (profile '{}'): {} ready / {} target ({} in-flight)",
                        entry.image,
                        entry.security_profile,
                        entry.ready,
                        entry.target_size,
                        entry.in_flight
                    );
                }
            }
            println!(
                "{} Separate per-image daemon supervision is no longer needed; the unified supervisor manages all pools automatically.",
                "ℹ".cyan()
            );
            Ok(())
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
                            "  Pool '{}' (profile '{}'): {} ready / {} target ({} in-flight)",
                            entry.image,
                            entry.security_profile,
                            entry.ready,
                            entry.target_size,
                            entry.in_flight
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

            println!(
                "{} No active warm pool found for '{}'. Create one with `phantom warm create {} [size]`.",
                "⚠".yellow(),
                image,
                image
            );
            Ok(())
        }
    }
}

/// Run warm vs cold start benchmark
async fn run_benchmark(iterations: usize, _size: usize, image: Option<&str>) -> Result<()> {
    if iterations == 0 {
        anyhow::bail!("--iterations must be at least 1");
    }

    print_header("Warm Pool Benchmark");
    print_divider_full();

    println!(
        "\n{} Running baseline host /bin/true benchmark ({} iterations)...\n",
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

    let Some(entry) = sup_match else {
        if let Some(img) = image {
            println!(
                "\n{} No live warm pool responding for image '{}'. Create one with `phantom warm create {} [size]`.",
                "⚠".yellow(),
                img,
                img
            );
        } else {
            println!(
                "\n{} No active warm pools found. Create one with `phantom warm create <image> [size]`.",
                "ℹ".cyan()
            );
        }
        return Ok(());
    };

    let mut bench_env = std::collections::HashMap::new();
    bench_env.insert(crate::daemon::IMAGE_ENV.to_string(), entry.image.clone());
    bench_env.insert(
        crate::daemon::PROFILE_ENV.to_string(),
        entry.security_profile.clone(),
    );
    let bench_image = entry.image;
    let bench_slots = entry.target_size;
    let socket_path = sup_sock;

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
            println!("  Ratio vs host /bin/true: {:.2}x", warm_avg / cold_avg);
        }
        if succeeded < iterations
            && let Some(err) = last_error
        {
            println!("  {} Last failure: {}", "⚠".yellow(), err);
        }
    }

    Ok(())
}
