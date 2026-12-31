use crate::commands::CommandContext;
use crate::config::Config;
use crate::config::PhantomPaths;
use crate::io_utils::{chrono_lite_timestamp, parse_run_args};
use crate::permission_prompt::{self, print_continue_without_info};
use crate::ui;
use anyhow::Context;
use colored::*;
use image_puller::image_config::{
    OciImageConfig, parse_env_arg, parse_env_file, read_image_config, resolve_command,
};
use security_rs::{CgroupPolicy, PrivilegeChoice, SeccompRule, SecurityPolicy};
use std::collections::HashMap;
use std::path::PathBuf;

/// Reserved wire-carrier environment keys used internally by the warm daemon
/// protocol. These must always be stripped from user and image environments.
const RESERVED_WIRE_ENV_KEYS: [&str; 6] = [
    crate::daemon::PROFILE_ENV,
    crate::daemon::CAP_ADD_ENV,
    crate::daemon::PORTS_ENV,
    crate::daemon::VOLUMES_ENV,
    crate::daemon::RESTART_POLICY_ENV,
    crate::daemon::HEALTHCHECK_ENV,
];

fn is_reserved_wire_key(key: &str) -> bool {
    RESERVED_WIRE_ENV_KEYS.contains(&key)
}

fn load_image_config_for_name(image_name: &str, paths: &PhantomPaths) -> Option<OciImageConfig> {
    let primary = paths
        .rootfs()
        .join(image_name.replace(':', "-").replace('/', "_"));
    if let Some(cfg) = read_image_config(&primary) {
        return Some(cfg);
    }
    let legacy = paths.rootfs().join(image_name.replace([':', '/'], "_"));
    if legacy != primary {
        return read_image_config(&legacy);
    }
    None
}

fn parse_entrypoint_override(raw: Option<&str>) -> Option<Vec<String>> {
    raw.map(|s| {
        if s.is_empty() {
            Vec::new()
        } else {
            vec![s.to_string()]
        }
    })
}

fn validate_workdir(dir: &str) -> anyhow::Result<()> {
    if dir.contains('\0') {
        anyhow::bail!("--workdir / image WorkingDir cannot contain NUL byte");
    }
    Ok(())
}

fn resolve_effective_command(
    img_cfg: Option<&OciImageConfig>,
    entrypoint_override: Option<&str>,
    cli_cmd: &[String],
) -> Vec<String> {
    let ep_override = parse_entrypoint_override(entrypoint_override);
    let default_cfg = OciImageConfig::default();
    let cfg = img_cfg.unwrap_or(&default_cfg);
    let mut final_cmd = resolve_command(cfg, ep_override.as_deref(), cli_cmd);
    if final_cmd.is_empty() {
        final_cmd.push("/bin/sh".to_string());
    }
    final_cmd
}

fn resolve_effective_workdir(
    cli_workdir: Option<&str>,
    img_cfg: Option<&OciImageConfig>,
) -> anyhow::Result<Option<String>> {
    let wd = cli_workdir
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            img_cfg
                .and_then(|c| c.working_dir.as_deref())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
    if let Some(ref dir) = wd {
        validate_workdir(dir)?;
    }
    Ok(wd)
}

fn resolve_effective_user(
    root: bool,
    cli_user: Option<&str>,
    img_cfg: Option<&OciImageConfig>,
) -> Option<String> {
    if root {
        return None;
    }
    cli_user
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            img_cfg
                .and_then(|c| c.user.as_deref())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
}

fn upsert_env(env: &mut Vec<(String, String)>, key: String, val: String) {
    if is_reserved_wire_key(&key) {
        return;
    }
    env.retain(|(existing, _)| existing != &key);
    env.push((key, val));
}

fn resolve_container_env(
    base_env: Vec<(String, String)>,
    gpu_env: &HashMap<String, String>,
    image_env: &[String],
    env_file_entries: &[(String, String)],
    cli_env_entries: &[(String, String)],
) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = base_env
        .into_iter()
        .filter(|(key, _)| !is_reserved_wire_key(key) && key != "PATH")
        .collect();
    env.push((
        "PATH".to_string(),
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
    ));
    for (k, v) in gpu_env {
        upsert_env(&mut env, k.clone(), v.clone());
    }
    for raw in image_env {
        if let Some((k, v)) = raw.split_once('=')
            && !k.is_empty()
            && !k.contains('\0')
            && !v.contains('\0')
        {
            upsert_env(&mut env, k.to_string(), v.to_string());
        }
    }
    for (k, v) in env_file_entries {
        upsert_env(&mut env, k.clone(), v.clone());
    }
    for (k, v) in cli_env_entries {
        upsert_env(&mut env, k.clone(), v.clone());
    }
    env
}

fn validate_warm_flags(args: &RunArgs) -> anyhow::Result<()> {
    if !args.warm {
        return Ok(());
    }
    if !args.volumes.is_empty() {
        anyhow::bail!("--volume is not supported with --warm; re-run without --warm");
    }
    if !args.devices.is_empty() {
        anyhow::bail!("--device is not supported with --warm; re-run without --warm");
    }
    if !args.cap_add.is_empty() {
        anyhow::bail!("--cap-add is not supported with --warm; re-run without --warm");
    }
    if args.gpus.is_some() {
        anyhow::bail!("--gpus is not supported with --warm; re-run without --warm");
    }
    if args.entrypoint.is_some() {
        anyhow::bail!("--entrypoint is not supported with --warm; re-run without --warm");
    }
    if args.workdir.is_some() {
        anyhow::bail!("--workdir is not supported with --warm; re-run without --warm");
    }
    if args.user.is_some() {
        anyhow::bail!("--user is not supported with --warm; re-run without --warm");
    }
    if args.subuid {
        anyhow::bail!("--subuid is not supported with --warm; re-run without --warm");
    }
    Ok(())
}

#[derive(clap::Args, Debug, Clone)]
pub struct RunArgs {
    /// Fragment image OR first part of command
    pub image_or_command: Option<String>,

    /// Disable auto-pull (pull is enabled by default)
    #[arg(long)]
    pub no_pull: bool,

    /// Enable strict SHA256 verification of downloaded layers
    #[arg(long)]
    pub verify: bool,

    /// Enable network access
    #[arg(short = 'n', long)]
    pub network: bool,

    /// Bind-mount host path or named volume into the fragment (src:dst[:ro|:rw])
    #[arg(short = 'v', long = "volume")]
    pub volumes: Vec<String>,

    /// Pass through a host device node into the fragment (/dev/src[:/dev/dst][:rwm])
    #[arg(long = "device")]
    pub devices: Vec<String>,

    /// Add a rootless-safe Linux capability (repeatable; e.g. NET_BIND_SERVICE)
    #[arg(long = "cap-add")]
    pub cap_add: Vec<String>,

    /// Expose host GPUs via CDI specs or /dev/dri fallback (e.g. all, device=0, nvidia.com/gpu=all)
    #[arg(long = "gpus")]
    pub gpus: Option<String>,

    /// Publish a host port to the fragment (host_port:guest_port[/tcp|/udp] or host_ip:host_port:guest_port[/tcp|/udp])
    #[arg(short = 'p', long = "publish")]
    pub publish: Vec<String>,

    /// Set an environment variable inside the fragment (KEY=VAL or inherited KEY)
    #[arg(short = 'e', long = "env")]
    pub env: Vec<String>,

    /// Read environment variables from a file (repeatable)
    #[arg(long = "env-file")]
    pub env_file: Vec<PathBuf>,

    /// Working directory inside the fragment
    #[arg(short = 'w', long = "workdir")]
    pub workdir: Option<String>,

    /// User to run as inside the fragment (user[:group] or uid[:gid])
    #[arg(short = 'u', long = "user")]
    pub user: Option<String>,

    /// Override the image ENTRYPOINT (empty string clears it)
    #[arg(long = "entrypoint")]
    pub entrypoint: Option<String>,

    /// Enable rootless multi-UID/GID mapping via /etc/subuid and newuidmap
    #[arg(long)]
    pub subuid: bool,

    /// Run as true root (requires sudo)
    #[arg(short = 'r', long)]
    pub root: bool,

    /// Size cap for the fragment's writable layer, in MiB
    ///
    /// Every fragment gets its own writable layer over a shared read-only
    /// image. Writes past this cap fail with ENOSPC instead of filling the
    /// host disk.
    #[arg(long = "upper-size", default_value_t = crate::layer::DEFAULT_UPPER_SIZE_MB)]
    pub upper_size: u64,

    /// Memory limit in MiB for the fragment cgroup (0 disables the cap)
    #[arg(short = 'm', long = "memory")]
    pub memory: Option<u64>,

    /// CPU count limit for the fragment cgroup (0 disables the cap)
    #[arg(long = "cpus")]
    pub cpus: Option<u64>,

    /// Maximum number of processes/threads in the fragment cgroup (0 disables the cap)
    #[arg(long = "pids-limit")]
    pub pids_limit: Option<u32>,

    /// Security profile (sandbox, hardened, wasm, or custom from config)
    ///
    /// `None` means the caller did not choose one. Cold execution then uses
    /// `sandbox`, but the warm path lets the pool's bound profile decide.
    #[arg(short = 'P', long)]
    pub profile: Option<String>,

    /// Run as WebAssembly module
    #[arg(long, help = "Run as WebAssembly module")]
    pub wasm: bool,

    /// Use warm fragment pool (single-use replenished mother) for faster startup
    #[arg(long, help = "Use warm fragment pool for faster startup")]
    pub warm: bool,

    /// [Deprecated: no-op] Execution engine for image runs (native is now the only engine)
    #[arg(long, value_enum, hide = true)]
    pub engine: Option<crate::engine::EngineChoice>,

    /// Command and arguments (everything after image)
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,

    /// Path to configuration file
    #[arg(long)]
    pub config: Option<String>,
}

pub async fn exec(ctx: CommandContext<'_>, args: RunArgs) -> anyhow::Result<()> {
    if args.upper_size == 0 {
        anyhow::bail!(
            "--upper-size must be greater than 0 (Linux tmpfs treats size=0M as unlimited)"
        );
    }

    validate_warm_flags(&args)?;

    // ============ UNIFIED PRIVILEGE CHECK ============
    // Check security feature requirements BEFORE attempting to use them.
    // This ensures we only prompt ONCE for all features needing elevation.
    let privilege_choice = permission_prompt::handle_privilege_requirements();

    match privilege_choice {
        PrivilegeChoice::UseSudo => {
            permission_prompt::reexec_with_sudo()?;
            unreachable!("exec replaces the process");
        }
        PrivilegeChoice::Abort => {
            println!("{} Aborting.", "✗".red());
            std::process::exit(1);
        }
        PrivilegeChoice::ContinueWithout => {
            // Continue without elevated privileges - security features will gracefully degrade
            log::debug!("Continuing without elevated privileges");
        }
    }

    // Determine if we should use graceful mode for security features
    let graceful_security = privilege_choice == PrivilegeChoice::ContinueWithout;

    let CommandContext {
        config: app_config,
        paths,
        ..
    } = ctx;

    let RunArgs {
        image_or_command,
        no_pull,
        verify,
        network,
        volumes,
        devices,
        cap_add,
        gpus,
        publish,
        env: cli_env,
        env_file,
        workdir: cli_workdir,
        user: cli_user,
        entrypoint: entrypoint_override,
        subuid,
        root,
        upper_size,
        memory,
        cpus,
        pids_limit,
        profile,
        wasm,
        warm,
        engine,
        command,
        config: config_path_opt,
    } = args;

    if let Some(ref wd) = cli_workdir {
        validate_workdir(wd)?;
    }

    let mut env_file_entries: Vec<(String, String)> = Vec::new();
    for path in &env_file {
        env_file_entries.extend(parse_env_file(path)?);
    }
    let mut cli_env_entries: Vec<(String, String)> = Vec::new();
    for raw in &cli_env {
        cli_env_entries.push(parse_env_arg(raw)?);
    }

    let parsed_caps = capabilities_rs::cap_spec::parse_cap_list(&cap_add)
        .map_err(|e| anyhow::anyhow!("Invalid --cap-add specification: {e}"))?;
    let cap_add_mask = capabilities_rs::cap_spec::caps_to_mask(&parsed_caps)
        .map_err(|e| anyhow::anyhow!("Invalid --cap-add capability mask: {e}"))?;
    let mut parsed_volumes: Vec<crate::volume_spec::VolumeMount> = volumes
        .iter()
        .map(|raw| crate::volume_spec::parse_volume_spec(raw, &paths.volumes()))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut parsed_devices: Vec<crate::device_spec::DeviceMount> = devices
        .iter()
        .map(|raw| crate::device_spec::parse_device_spec(raw))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut gpu_env: HashMap<String, String> = HashMap::new();
    if let Some(ref gpu_spec) = gpus {
        let cdi_dirs: Vec<PathBuf> = crate::cdi::DEFAULT_CDI_DIRS
            .iter()
            .map(PathBuf::from)
            .collect();
        let resolved = crate::cdi::resolve_gpu_spec(gpu_spec, &cdi_dirs)?;
        parsed_devices.extend(resolved.devices);
        parsed_volumes.extend(resolved.volumes);
        gpu_env.extend(resolved.env);
    }

    let parsed_ports: Vec<network_rs::port_forward::PortForwardSpec> =
        network_rs::parse_port_specs(&publish)
            .map_err(|e| anyhow::anyhow!("Invalid --publish specification: {e}"))?;

    let app_config = if let Some(config_path) = config_path_opt {
        Config::from_file(&PathBuf::from(&config_path)).unwrap_or_else(|e| {
            eprintln!("Error: Failed to load config from {}: {}", config_path, e);
            std::process::exit(1);
        })
    } else {
        app_config.clone()
    };

    let (final_image, user_command) = parse_run_args(image_or_command, command);
    let pull = !no_pull;

    // Load OCI image config if already cached locally (used for warm path and
    // initial command display; refreshed from the actual rootfs on cold path).
    let img_cfg = final_image
        .as_deref()
        .and_then(|image_name| load_image_config_for_name(image_name, &paths));

    let mut final_command = resolve_effective_command(
        img_cfg.as_ref(),
        entrypoint_override.as_deref(),
        &user_command,
    );

    // Distinguish "no profile chosen" from "sandbox chosen explicitly": the
    // warm pool already carries a bound profile, and an explicit request that
    // disagrees with it must fail instead of falling back to another engine.
    let requested_profile = profile.clone();

    let profile_name = if wasm {
        "wasm".to_string()
    } else if let Some(ref img) = final_image {
        if img.ends_with(".wasm") {
            "wasm".to_string()
        } else {
            profile.unwrap_or_else(|| "sandbox".to_string())
        }
    } else if !final_command.is_empty() && final_command[0].ends_with(".wasm") {
        "wasm".to_string()
    } else {
        profile.unwrap_or_else(|| "sandbox".to_string())
    };

    if engine.is_some() {
        ui::warn("--engine is deprecated and has no effect; native is now the only image engine");
    }

    if profile_name == "wasm" && final_image.is_some() {
        anyhow::bail!(
            "--wasm and .wasm targets run via execution-rs, not the native Linux container engine; \
             pass a local path (e.g. ./module.wasm) instead of an image reference"
        );
    }

    // Get hardware profile from profile settings for cgroup limits
    let hardware_profile = app_config
        .get_profile(&profile_name)
        .and_then(|p| p.to_hardware_profile());

    if app_config.security.memory_limit_mb == Some(0) {
        anyhow::bail!("security.memory_limit_mb must be greater than 0");
    }
    if let Some(cpu_quota) = app_config.security.cpu_quota
        && (!cpu_quota.is_finite() || cpu_quota <= 0.0)
    {
        anyhow::bail!(
            "security.cpu_quota must be a finite positive number (got {})",
            cpu_quota
        );
    }

    let security_policy = if let Some(p) = app_config.get_profile(&profile_name) {
        let mut rules = vec![];
        if let Some(config_rules) = &p.seccomp_rules {
            for r in config_rules {
                rules.push(SeccompRule {
                    syscall: r.syscall.clone(),
                    action: r.action.clone(),
                });
            }
        }

        Some(SecurityPolicy {
            name: format!("{}-policy", profile_name),
            bpf_programs: vec![],
            seccomp_rules: rules,
            capabilities: vec![],
            cgroups: CgroupPolicy {
                pids_limit: app_config.security.pids_limit,
                memory_limit_mb: app_config.security.memory_limit_mb,
                cpu_quota: app_config.security.cpu_quota,
                io_limits: None,
            },
        })
    } else if app_config.security.pids_limit.is_some()
        || app_config.security.memory_limit_mb.is_some()
        || app_config.security.cpu_quota.is_some()
    {
        Some(SecurityPolicy {
            name: "default-policy".to_string(),
            bpf_programs: vec![],
            seccomp_rules: vec![],
            capabilities: vec![],
            cgroups: CgroupPolicy {
                pids_limit: app_config.security.pids_limit,
                memory_limit_mb: app_config.security.memory_limit_mb,
                cpu_quota: app_config.security.cpu_quota,
                io_limits: None,
            },
        })
    } else {
        None
    };

    if let Some(ref image_ref) = final_image {
        if final_command.is_empty() {
            final_command.push("/bin/sh".to_string());
        }

        ui::success_with_prefix("Running in fragment:", image_ref);
        ui::info("Command:", &format!("{:?}", final_command));

        // Warm first: a warm fragment already owns its rootfs, so resolving the
        // image (which builds a registry client and opens the image store)
        // would be pure latency. The cold path below does that work only when a
        // warm fragment cannot serve the request.
        if warm {
            let sup_sock = crate::config::PhantomPaths::new().supervisor_socket();
            if sup_sock.exists()
                && crate::daemon::ping_daemon(&sup_sock).unwrap_or(false)
                && let Ok(sup_pools) = crate::daemon::pool_list(&sup_sock)
            {
                let target_profile = requested_profile.as_deref().unwrap_or("sandbox");
                if let Some(entry) = sup_pools
                    .iter()
                    .find(|p| p.image == *image_ref && p.security_profile == target_profile)
                {
                    ui::info(
                        "Using warm pool:",
                        &format!(
                            "{} ready / {} target (profile '{}')",
                            entry.ready, entry.target_size, entry.security_profile
                        ),
                    );
                    let mut warm_env = HashMap::new();
                    for (k, v) in env_file_entries.iter().chain(cli_env_entries.iter()) {
                        if !is_reserved_wire_key(k) {
                            warm_env.insert(k.clone(), v.clone());
                        }
                    }
                    warm_env.insert(crate::daemon::IMAGE_ENV.to_string(), image_ref.clone());
                    match fork_from_daemon(
                        0,
                        &final_command,
                        &sup_sock,
                        hardware_profile.as_ref(),
                        Some(target_profile),
                        warm_env,
                    ) {
                        Ok(exit_code) => {
                            if exit_code != 0 {
                                ui::error_with_prefix(
                                    "✗",
                                    &format!("Command exited with code: {}", exit_code),
                                );
                                std::process::exit(exit_code);
                            }
                            return Ok(());
                        }
                        Err(e) => {
                            ui::warn(&format!(
                                "Warm pool execution failed: {:?}, falling back to cold",
                                e
                            ));
                        }
                    }
                }
            }

            use crate::fragment_pool::FragmentPool;
            if let Ok(pools) = FragmentPool::list() {
                if let Some(pool_meta) = pools.iter().find(|p| p.image == *image_ref) {
                    let pool_rootfs = pool_meta.rootfs_path.clone();
                    // Load even when no slot is currently free: `acquire_pid`
                    // reclaims slots whose client died before releasing (e.g. a
                    // SIGKILLed `run --warm`). Only genuine exhaustion falls
                    // back to cold.
                    {
                        match FragmentPool::load(image_ref) {
                            Ok(mut pool) => {
                                let mut acquired = pool.acquire_pid();
                                if acquired.is_none() {
                                    // A dead daemon's slot is purged, never replaced,
                                    // so a pool that loses its daemons (crash, reboot)
                                    // would silently run cold forever. Rebuild one slot
                                    // and retry once; the first run pays the build, the
                                    // rest are warm again.
                                    if let Some(slot) = pool.missing_slots().first().copied() {
                                        match crate::commands::warm::refill_slot(&pool, slot) {
                                            Ok(pid) => {
                                                let _ = pool.register_pid(pid);
                                                acquired = pool.acquire_pid();
                                            }
                                            Err(e) => ui::warn(&format!(
                                                "Failed to rebuild warm fragment: {:#}",
                                                e
                                            )),
                                        }
                                    }
                                }
                                if let Some(pid) = acquired {
                                    ui::info(
                                        "Using warm fragment:",
                                        &format!(
                                            "{} available",
                                            pool.get_pool().available_pids.len()
                                        ),
                                    );
                                    match pool.socket_path_for_pid(pid) {
                                        Some(socket_path) => {
                                            ui::info("Rootfs:", &pool_rootfs);
                                            let mut warm_env = HashMap::new();
                                            for (k, v) in env_file_entries
                                                .iter()
                                                .chain(cli_env_entries.iter())
                                            {
                                                if !is_reserved_wire_key(k) {
                                                    warm_env.insert(k.clone(), v.clone());
                                                }
                                            }
                                            match fork_from_daemon(
                                                pid,
                                                &final_command,
                                                &socket_path,
                                                hardware_profile.as_ref(),
                                                requested_profile.as_deref(),
                                                warm_env,
                                            ) {
                                                Ok(exit_code) => {
                                                    let _ = pool.release_pid(pid);
                                                    if exit_code != 0 {
                                                        ui::error_with_prefix(
                                                            "✗",
                                                            &format!(
                                                                "Command exited with code: {}",
                                                                exit_code
                                                            ),
                                                        );
                                                        std::process::exit(exit_code);
                                                    }
                                                    return Ok(());
                                                }
                                                Err(e) => {
                                                    let message = format!("{:#}", e);
                                                    if message.contains(
                                                        crate::daemon::PROFILE_MISMATCH_MARKER,
                                                    ) {
                                                        // The caller named a profile the pool
                                                        // was not built with. Do not purge a
                                                        // healthy daemon and do not answer the
                                                        // request through a different engine.
                                                        // Return the slot so the pool stays
                                                        // usable for matching requests.
                                                        let _ = pool.release_pid(pid);
                                                        ui::error_with_prefix("✗", &message);
                                                        return Err(anyhow::anyhow!(
                                                            "warm pool for '{}' uses a different security profile; \
                                                             create a pool with `phantom warm create {} -p {}` \
                                                             or omit --profile",
                                                            image_ref,
                                                            image_ref,
                                                            profile_name
                                                        ));
                                                    }
                                                    if message
                                                        .contains(crate::daemon::POOL_BUSY_MARKER)
                                                    {
                                                        let _ = pool.release_pid(pid);
                                                        ui::warn(
                                                            "Warm pool is replenishing; falling back to cold start",
                                                        );
                                                    } else {
                                                        ui::warn(&format!(
                                                            "Warm execution failed: {:?}, falling back to cold",
                                                            e
                                                        ));
                                                        let _ = pool.purge_pid(pid);
                                                    }
                                                }
                                            }
                                        }
                                        None => {
                                            ui::warn(&format!(
                                                "No socket found for warm daemon PID {}, purging and falling back to cold",
                                                pid
                                            ));
                                            let _ = pool.purge_pid(pid);
                                        }
                                    }
                                } else {
                                    ui::warn(
                                        "Fragment pool exhausted, falling back to cold execution",
                                    );
                                }
                            }
                            Err(e) => {
                                ui::warn(&format!(
                                    "Failed to load fragment pool: {:?}, falling back to cold",
                                    e
                                ));
                            }
                        }
                    }
                } else {
                    ui::info("No fragment pool for this image", "using cold execution");
                }
            }
        }

        use image_puller::{ImagePuller, PullConfig};

        let config = PullConfig { verify };
        let puller = ImagePuller::with_config(config).context("Failed to create ImagePuller")?;

        let rootfs_path = puller.get_rootfs(image_ref, pull).await?;

        ui::info("Rootfs:", &rootfs_path.display().to_string());

        let img_cfg = read_image_config(&rootfs_path).or(img_cfg);
        let final_command = resolve_effective_command(
            img_cfg.as_ref(),
            entrypoint_override.as_deref(),
            &user_command,
        );
        let effective_workdir =
            resolve_effective_workdir(cli_workdir.as_deref(), img_cfg.as_ref())?;
        let effective_user = resolve_effective_user(root, cli_user.as_deref(), img_cfg.as_ref());

        let effective_network = if let Some(p) = app_config.get_profile(&profile_name) {
            if !p.network {
                ui::error_with_prefix(
                    "🔒",
                    &format!(
                        "network isolation enforced by profile '{}'",
                        profile_name.cyan()
                    ),
                );
            }
            p.network
        } else {
            network
        };

        // Apply USER from CLI override or image config if specified
        if let Some(user) = &effective_user {
            ui::info("Running as user:", user);
        }

        if root {
            ui::error_bold("Running as ROOT (privileged)");
        } else {
            ui::success("Running as Rootless (unprivileged)");
        }

        let log_name = final_image.clone().unwrap_or_else(|| "unknown".to_string());
        let logs_dir = paths.logs();
        let _ = std::fs::create_dir_all(&logs_dir);
        let log_file = logs_dir.join(format!("{}.log", log_name.replace('/', "-")));

        let timestamp = chrono_lite_timestamp();
        let log_entry = format!("{} │ Fragment started: {:?}\n", timestamp, final_command);
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_file)
            .and_then(|mut f| std::io::Write::write_all(&mut f, log_entry.as_bytes()));

        let policy = crate::engine::sandbox::resolve_child_policy(&profile_name)?;

        let (inside_uid, inside_gid) = match &effective_user {
            Some(user) => match image_puller::resolve_uid_gid(&rootfs_path, user) {
                Some(ids) => ids,
                None => {
                    anyhow::bail!(
                        "Cannot resolve user '{}' in the image's /etc/passwd or /etc/group",
                        user
                    );
                }
            },
            None => (0, 0),
        };

        let image_env = img_cfg.as_ref().map(|c| c.env.as_slice()).unwrap_or(&[]);
        let env = resolve_container_env(
            std::env::vars().collect(),
            &gpu_env,
            image_env,
            &env_file_entries,
            &cli_env_entries,
        );

        // The image's own resolv.conf is kept; with network access a file with
        // public resolvers is bound over it so DNS works without mutating the
        // rootfs (the bubblewrap path rewrites the file instead).
        let resolv_conf = if effective_network {
            let path =
                std::env::temp_dir().join(format!("phantom-resolv-{}.conf", std::process::id()));
            match crate::engine::native::write_resolv_conf(&path) {
                Ok(()) => Some(path),
                Err(e) => {
                    ui::warn(&format!("Could not write DNS configuration: {}", e));
                    None
                }
            }
        } else {
            None
        };

        // Per-fragment writable layer: a size-capped tmpfs stacked over the
        // shared read-only image. The guard removes the (empty) directory when
        // the run ends. First sweep layers leaked by SIGKILLed runs, whose
        // guards never got to drop.
        crate::layer::sweep_stale_run_layers(&paths.layers());
        let layer_paths = crate::layer::prepare(
            crate::layer::run_layer_dir(&paths.layers()),
            rootfs_path.clone(),
            crate::layer::LayerKind::Tmpfs {
                size_mb: upper_size,
            },
        )
        .context("Failed to prepare the fragment's writable layer")?;
        let _layer_guard = crate::layer::LayerGuard {
            paths: layer_paths.clone(),
        };

        if !parsed_ports.is_empty() {
            if !effective_network {
                anyhow::bail!("--publish requires networking (--network / -n)");
            }
            for pf in &parsed_ports {
                if (pf.host_ip.is_loopback() || pf.host_ip.is_unspecified())
                    && pf.host_port == pf.guest_port
                {
                    anyhow::bail!(
                        "Port forward {}:{} -> 127.0.0.1:{} collides on the same loopback port",
                        pf.host_ip,
                        pf.host_port,
                        pf.guest_port
                    );
                }
            }
        }
        let volumes_dir = paths.volumes();
        let mut _volume_leases = Vec::new();
        for vol in &parsed_volumes {
            if let Some(ref vol_name) = vol.volume_name {
                _volume_leases.push(
                    crate::commands::volume::acquire_volume_lease(&volumes_dir, vol_name)
                        .with_context(|| {
                            format!("Failed to lock named volume '{}' for active run", vol_name)
                        })?,
                );
            }
        }

        let _port_forward_guard = if !parsed_ports.is_empty() {
            let guest_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
            Some(
                network_rs::port_forward::start_forwards(
                    &parsed_ports,
                    guest_ip,
                    network_rs::port_forward::DEFAULT_UDP_IDLE_TTL,
                )
                .await
                .context("Failed to start rootless port forwarders")?,
            )
        } else {
            None
        };

        let spec = crate::engine::native::NativeSpec {
            rootfs: rootfs_path.clone(),
            layer: Some(crate::engine::native::LayerRuntime {
                paths: layer_paths,
                kind: crate::layer::LayerKind::Tmpfs {
                    size_mb: upper_size,
                },
                // A read-only profile gets the image itself, bound read-only.
                read_only: !policy.file_write,
            }),
            command: final_command.clone(),
            network: effective_network,
            inside_uid,
            inside_gid,
            policy,
            env,
            resolv_conf: resolv_conf.clone(),
            volumes: parsed_volumes.clone(),
            devices: parsed_devices.clone(),
            privileged_root: root,
            limits: crate::config::ResourceLimits::resolve(
                memory,
                cpus,
                pids_limit,
                &app_config.security,
                app_config.get_profile(&profile_name),
            ),
            cap_add_mask,
            workdir: effective_workdir,
            use_subid: subuid || inside_uid != 0 || inside_gid != 0,
        };
        ui::info("Engine:", "native");
        let native_res = tokio::task::spawn_blocking(move || crate::engine::native::execute(&spec))
            .await
            .context("native engine task panicked")?;
        let exit_code = match native_res {
            Ok(code) => code,
            Err(crate::engine::native::NativeFailure::Unsupported(reason)) => {
                anyhow::bail!(
                    "native engine unavailable ({reason}); ensure unprivileged user namespaces are enabled (kernel.unprivileged_userns_clone=1 and AppArmor allows phantom) or re-run with sudo --root"
                );
            }
            Err(failure) => {
                anyhow::bail!("native engine: {}", failure);
            }
        };

        if let Some(path) = &resolv_conf {
            let _ = std::fs::remove_file(path);
        }

        let timestamp = chrono_lite_timestamp();
        let exit_entry = format!("{} │ Fragment exited with code: {}\n", timestamp, exit_code);
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_file)
            .and_then(|mut f| std::io::Write::write_all(&mut f, exit_entry.as_bytes()));

        if exit_code != 0 {
            ui::error_with_prefix("✗", &format!("Command exited with code: {}", exit_code));
            std::process::exit(exit_code);
        }
    } else {
        // Direct command execution (no image)
        ui::success_with_prefix("Running command:", &format!("{:?}", final_command));

        // Show info about reduced security if continuing without privileges
        if graceful_security {
            let reqs = security_rs::check_privilege_requirements();
            if !reqs.required.is_empty() {
                print_continue_without_info(&reqs.required);
            }
        }

        use execution_rs::{AdaptiveEngine, PerformanceProfile, RiskProfile};
        use security_rs::SecurityManager;
        let engine = AdaptiveEngine::new()?;

        let (mode, hardware) = if let Some(custom_profile) = app_config.get_profile(&profile_name) {
            let hw = custom_profile.to_hardware_profile();
            if let Some(ref h) = hw
                && let Some(node) = h.numa_node
            {
                ui::info("NUMA Node:", &node.to_string());
            }
            (custom_profile.to_execution_mode(), hw)
        } else {
            let risk = if profile_name == "hardened" {
                RiskProfile {
                    network_access: false,
                    file_write: false,
                    privileged_ops: false,
                    untrusted_source: true,
                }
            } else {
                RiskProfile::default()
            };

            let perf = if profile_name == "direct" {
                PerformanceProfile {
                    latency_sensitive: true,
                    high_throughput: false,
                }
            } else {
                PerformanceProfile::default()
            };

            (engine.select_mode(&risk, &perf), None)
        };

        ui::info("Mode:", &format!("{:?}", mode));

        let cmd_str = final_command.join(" ");

        // Create security manager and apply policy with graceful mode if needed
        let mut security_manager = SecurityManager::new();
        if let Some(ref policy) = security_policy {
            let container_id = format!("phantom-{}", std::process::id());
            if let Err(e) =
                security_manager.apply_container_security(&container_id, policy, graceful_security)
                && !graceful_security
            {
                ui::error_with_prefix("✗ Security Error:", &format!("{:?}", e));
                std::process::exit(1);
            }
            // In graceful mode, warnings were already logged
        }

        match engine.spawn(mode, &cmd_str, hardware.as_ref(), security_policy.as_ref()) {
            Ok(outcome) => {
                ui::success_with_prefix("✓", &format!("Executed ({})", outcome));
                // Host-command `run` is synchronous from the caller's point
                // of view: wait for the child and propagate its exit code
                // instead of detaching and masking failures with exit 0.
                let code = match outcome {
                    execution_rs::SpawnOutcome::Completed(code) => code,
                    execution_rs::SpawnOutcome::Pid(pid) => engine
                        .wait_child(pid, true)
                        .ok()
                        .flatten()
                        .filter(|c| *c >= 0)
                        .unwrap_or(1),
                };
                if code != 0 {
                    std::process::exit(code);
                }
            }
            Err(e) => {
                ui::error_with_prefix("✗ Error:", &format!("Execution failed: {:?}", e));
                std::process::exit(1);
            }
        }
    }

    Ok(())
}

/// Directories searched for a bare command name, matching a typical PATH.
fn fork_from_daemon(
    _daemon_pid: u32,
    command: &[String],
    socket_path: &std::path::Path,
    hardware_profile: Option<&execution_rs::HardwareProfile>,
    profile_name: Option<&str>,
    mut env: HashMap<String, String>,
) -> anyhow::Result<i32> {
    use crate::daemon::{ExecRequest, PROFILE_ENV, exec_in_daemon};

    if !socket_path.exists() {
        anyhow::bail!("Socket file not found - daemon may have crashed");
    }

    // Never allow caller-supplied reserved wire-carrier keys through.
    for key in RESERVED_WIRE_ENV_KEYS {
        env.remove(key);
    }
    // The v1 wire format has no profile field, so an explicitly chosen profile
    // name rides in the env map under a reserved key. When the caller did not
    // choose one, send nothing and let the pool's bound profile apply.
    if let Some(name) = profile_name {
        env.insert(PROFILE_ENV.to_string(), name.to_string());
    }

    // Build the execution request
    let request = ExecRequest {
        command: command.first().cloned().unwrap_or_default(),
        args: command.iter().skip(1).cloned().collect(),
        env,
        cwd: None,
        hardware_profile: hardware_profile.cloned(),
        session: None,
        freeze_after: None,
        detach: false,
    };

    // Send request via socket
    match exec_in_daemon(socket_path, &request) {
        Ok(response) => {
            if let Some(error) = response.error {
                anyhow::bail!("Daemon execution failed: {}", error);
            }
            Ok(response.exit_code)
        }
        Err(e) => {
            anyhow::bail!("Failed to communicate with daemon: {:?}", e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        run: RunArgs,
    }

    #[test]
    fn test_command_resolution_and_entrypoint_override() {
        let cfg = OciImageConfig {
            entrypoint: Some(vec!["/usr/bin/app".to_string()]),
            cmd: Some(vec!["--default".to_string()]),
            ..Default::default()
        };

        // Defaults: ENTRYPOINT + CMD
        assert_eq!(
            resolve_effective_command(Some(&cfg), None, &[]),
            vec!["/usr/bin/app", "--default"]
        );
        // CLI args replace CMD, keep ENTRYPOINT
        assert_eq!(
            resolve_effective_command(Some(&cfg), None, &["--custom".to_string()]),
            vec!["/usr/bin/app", "--custom"]
        );
        // Non-empty --entrypoint replaces ENTRYPOINT and drops image CMD
        assert_eq!(
            resolve_effective_command(Some(&cfg), Some("/bin/override"), &[]),
            vec!["/bin/override"]
        );
        assert_eq!(
            resolve_effective_command(
                Some(&cfg),
                Some("/bin/override"),
                &["-c".to_string(), "id".to_string()]
            ),
            vec!["/bin/override", "-c", "id"]
        );
        // Empty --entrypoint clears image ENTRYPOINT
        assert_eq!(
            resolve_effective_command(Some(&cfg), Some(""), &["/bin/echo".to_string()]),
            vec!["/bin/echo"]
        );
        // Empty --entrypoint with no CLI command falls back to /bin/sh
        assert_eq!(
            resolve_effective_command(Some(&cfg), Some(""), &[]),
            vec!["/bin/sh"]
        );
    }

    #[test]
    fn test_env_precedence_and_reserved_key_stripping() {
        let base_env = vec![
            ("BASE".to_string(), "base".to_string()),
            ("OVERRIDE".to_string(), "base".to_string()),
            ("PATH".to_string(), "/host/bin".to_string()),
            (crate::daemon::PROFILE_ENV.to_string(), "evil".to_string()),
            (crate::daemon::PORTS_ENV.to_string(), "evil".to_string()),
        ];
        let image_env = vec![
            "IMG=img".to_string(),
            "OVERRIDE=img".to_string(),
            "FILE_WIN=img".to_string(),
            "CLI_WIN=img".to_string(),
            format!("{}=evil", crate::daemon::CAP_ADD_ENV),
        ];
        let env_file_entries = vec![
            ("FILE_WIN".to_string(), "file".to_string()),
            ("CLI_WIN".to_string(), "file".to_string()),
            (crate::daemon::VOLUMES_ENV.to_string(), "evil".to_string()),
        ];
        let cli_env_entries = vec![
            ("CLI_WIN".to_string(), "cli".to_string()),
            (
                crate::daemon::RESTART_POLICY_ENV.to_string(),
                "evil".to_string(),
            ),
            (
                crate::daemon::HEALTHCHECK_ENV.to_string(),
                "evil".to_string(),
            ),
        ];

        let resolved: HashMap<String, String> = resolve_container_env(
            base_env,
            &HashMap::new(),
            &image_env,
            &env_file_entries,
            &cli_env_entries,
        )
        .into_iter()
        .collect();

        assert_eq!(resolved.get("BASE").map(String::as_str), Some("base"));
        assert_eq!(resolved.get("IMG").map(String::as_str), Some("img"));
        assert_eq!(resolved.get("OVERRIDE").map(String::as_str), Some("img"));
        assert_eq!(resolved.get("FILE_WIN").map(String::as_str), Some("file"));
        assert_eq!(resolved.get("CLI_WIN").map(String::as_str), Some("cli"));
        assert_eq!(
            resolved.get("PATH").map(String::as_str),
            Some("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        );

        for reserved in RESERVED_WIRE_ENV_KEYS {
            assert!(
                !resolved.contains_key(reserved),
                "reserved wire key {reserved} must be stripped"
            );
        }
    }

    #[test]
    fn test_workdir_and_user_precedence_and_validation() {
        let cfg = OciImageConfig {
            working_dir: Some("/srv/app".to_string()),
            user: Some("1000:1000".to_string()),
            ..Default::default()
        };

        assert_eq!(
            resolve_effective_workdir(None, Some(&cfg)).unwrap(),
            Some("/srv/app".to_string())
        );
        assert_eq!(
            resolve_effective_workdir(Some("/tmp/work"), Some(&cfg)).unwrap(),
            Some("/tmp/work".to_string())
        );
        assert!(resolve_effective_workdir(Some("/bad\0dir"), Some(&cfg)).is_err());

        assert_eq!(
            resolve_effective_user(false, None, Some(&cfg)),
            Some("1000:1000".to_string())
        );
        assert_eq!(
            resolve_effective_user(false, Some("nobody"), Some(&cfg)),
            Some("nobody".to_string())
        );
        assert_eq!(
            resolve_effective_user(true, Some("nobody"), Some(&cfg)),
            None
        );
    }

    #[test]
    fn test_warm_flag_rejection() {
        let base_args = TestCli::try_parse_from(["run", "--warm", "alpine"])
            .unwrap()
            .run;
        assert!(validate_warm_flags(&base_args).is_ok());

        // -e and --env-file are allowed on warm
        let env_warm = TestCli::try_parse_from([
            "run",
            "--warm",
            "-e",
            "FOO=bar",
            "--env-file",
            "/tmp/a.env",
            "alpine",
        ])
        .unwrap()
        .run;
        assert!(validate_warm_flags(&env_warm).is_ok());

        // --entrypoint, --workdir, --user are rejected on warm
        for flag in [
            ["--entrypoint", "/bin/sh"],
            ["--workdir", "/tmp"],
            ["--user", "1000:1000"],
        ] {
            let parsed = TestCli::try_parse_from(["run", "--warm", flag[0], flag[1], "alpine"])
                .unwrap()
                .run;
            assert!(
                validate_warm_flags(&parsed).is_err(),
                "expected {flag:?} with --warm to be rejected"
            );
        }
    }
}
