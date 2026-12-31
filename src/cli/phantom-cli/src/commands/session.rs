use anyhow::{Context, Result};
use std::collections::HashMap;

use crate::commands::CommandContext;
use crate::daemon::{
    CAP_ADD_ENV, ExecRequest, HEALTHCHECK_ENV, PORTS_ENV, PROFILE_ENV, RESTART_POLICY_ENV,
    TTY_ENV, VOLUMES_ENV, attach_session, exec_session_in_daemon,
};
use crate::fragment_pool::{FragmentPool, pool_dir};
use crate::session::{SessionState, FragmentStore, session_is_alive};

#[derive(clap::Subcommand, Clone, Debug)]
pub enum SessionCommands {
    /// Create a new session
    Create {
        /// Image name to run (e.g. alpine, ubuntu)
        image: String,
        /// Command to run inside the session (default: ["/bin/sh"])
        #[arg(trailing_var_arg = true)]
        command: Vec<String>,
        /// Unique session name ([a-zA-Z0-9._-], max 64)
        #[arg(long)]
        name: String,
        /// Security profile (default: "sandbox")
        #[arg(short = 'P', long, default_value = "sandbox")]
        profile: String,
        /// Idle duration in seconds after which to freeze the session
        #[arg(long)]
        freeze_after: Option<u64>,
        /// Run session detached in the background
        #[arg(long)]
        detach: bool,
        /// Automatic restart policy when the session exits (no, on-failure, always)
        #[arg(long, value_enum, default_value_t = crate::healthcheck::RestartPolicy::No)]
        restart: crate::healthcheck::RestartPolicy,
        /// Bind-mount host path or named volume into the session (src:dst[:ro|:rw])
        #[arg(short = 'v', long = "volume")]
        volumes: Vec<String>,
        /// Add a rootless-safe Linux capability (repeatable; e.g. NET_BIND_SERVICE)
        #[arg(long = "cap-add")]
        cap_add: Vec<String>,
        /// Set an environment variable inside the session (KEY=VAL or inherited KEY)
        #[arg(short = 'e', long = "env")]
        env: Vec<String>,
        /// Read environment variables from a file (repeatable)
        #[arg(long = "env-file")]
        env_file: Vec<std::path::PathBuf>,
        /// Publish a host port to the session (host_port:guest_port[/tcp|/udp] or host_ip:host_port:guest_port[/tcp|/udp])
        #[arg(short = 'p', long = "publish")]
        publish: Vec<String>,
    },
    /// List active sessions
    List,
    /// Attach to an existing session
    Attach {
        /// Name of the session to attach to
        name: String,
    },
    /// Kill a session
    Kill {
        /// Name of the session to kill
        name: String,
    },
    /// Pause a detached session (freeze processes via cgroups v2)
    Pause {
        /// Name of the session to pause
        name: String,
    },
    /// Unpause a frozen session (thaw processes via cgroups v2)
    Unpause {
        /// Name of the session to unpause
        name: String,
    },
    /// Checkpoint a session's process state and writable layer to disk (rootless, zero-CRIU)
    Checkpoint {
        /// Name of the session to checkpoint
        name: String,
        /// Keep the original session running after writing the checkpoint bundle
        #[arg(long)]
        leave_running: bool,
        /// Parent checkpoint bundle directory for an incremental delta checkpoint
        #[arg(long)]
        parent: Option<std::path::PathBuf>,
        /// Checkpoint the full descendant fork process tree (writes tree.json + proc_<pid>/)
        #[arg(long)]
        tree: bool,
    },
    /// Restore a checkpointed session from disk
    Restore {
        /// Name of the checkpointed session to restore
        name: String,
        /// Unshare a fresh rootless user+PID namespace before restoring
        #[arg(long)]
        user_pid_ns: bool,
        /// Preserve an exact target PID (> 1) inside a fresh rootless user+PID namespace
        #[arg(long)]
        preserve_pid: Option<i32>,
        /// Restore a multi-process checkpoint tree saved with `--tree`
        #[arg(long)]
        tree: bool,
    },
    /// Compact an incremental checkpoint delta chain into a standalone bundle
    Compact {
        /// Name of the checkpointed session whose bundle should be compacted
        name: String,
    },
}

pub fn exec(_ctx: CommandContext<'_>, cmd: SessionCommands) -> Result<()> {
    match cmd {
        SessionCommands::Create {
            image,
            command,
            name,
            profile,
            freeze_after,
            detach,
            restart,
            volumes,
            cap_add,
            env,
            env_file,
            publish,
        } => {
            let mut session_env = HashMap::new();
            for path in &env_file {
                for (k, v) in image_puller::image_config::parse_env_file(path)? {
                    session_env.insert(k, v);
                }
            }
            for raw in &env {
                let (k, v) = image_puller::image_config::parse_env_arg(raw)?;
                session_env.insert(k, v);
            }
            create_with_options(&SessionCreateOptions {
                image: &image,
                cmd: &command,
                name: &name,
                profile: &profile,
                freeze_after,
                detach,
                restart,
                env: &session_env,
                healthcheck: None,
                volumes: &volumes,
                cap_add: &cap_add,
                ports: &publish,
                tty: true,
            })
        }
        SessionCommands::List => list(),
        SessionCommands::Attach { name } => attach(&name),
        SessionCommands::Kill { name } => kill(&name),
        SessionCommands::Pause { name } => pause(&name),
        SessionCommands::Unpause { name } => unpause(&name),
        SessionCommands::Checkpoint {
            name,
            leave_running,
            parent,
            tree,
        } => checkpoint(&name, leave_running, parent.as_deref(), tree),
        SessionCommands::Restore {
            name,
            user_pid_ns,
            preserve_pid,
            tree,
        } => restore(&name, user_pid_ns, preserve_pid, tree),
        SessionCommands::Compact { name } => compact(&name),
    }
}

pub struct SessionCreateOptions<'a> {
    pub image: &'a str,
    pub cmd: &'a [String],
    pub name: &'a str,
    pub profile: &'a str,
    pub freeze_after: Option<u64>,
    pub detach: bool,
    pub restart: crate::healthcheck::RestartPolicy,
    pub env: &'a HashMap<String, String>,
    pub healthcheck: Option<&'a crate::healthcheck::HealthcheckConfig>,
    pub volumes: &'a [String],
    pub cap_add: &'a [String],
    pub ports: &'a [String],
    pub tty: bool,
}

#[cfg(test)]
pub fn create(
    image: &str,
    cmd: &[String],
    name: &str,
    profile: &str,
    freeze_after: Option<u64>,
    detach: bool,
    restart: crate::healthcheck::RestartPolicy,
) -> Result<()> {
    let empty_env = HashMap::new();
    create_with_options(&SessionCreateOptions {
        image,
        cmd,
        name,
        profile,
        freeze_after,
        detach,
        restart,
        env: &empty_env,
        healthcheck: None,
        volumes: &[],
        cap_add: &[],
        ports: &[],
        tty: true,
    })
}

pub fn create_with_options(opts: &SessionCreateOptions<'_>) -> Result<()> {
    create_with_options_and_cwd(opts, None)
}

pub fn create_with_options_and_cwd(opts: &SessionCreateOptions<'_>, cwd: Option<&str>) -> Result<()> {
    let image = opts.image;
    let cmd = opts.cmd;
    let name = opts.name;
    let profile = opts.profile;
    let freeze_after = opts.freeze_after;
    let detach = opts.detach;
    let restart = opts.restart;

    FragmentStore::validate_name(name)?;

    if freeze_after.is_some() {
        let cgroup_usable = std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
            && nix::unistd::access("/sys/fs/cgroup", nix::unistd::AccessFlags::W_OK).is_ok();
        if !cgroup_usable {
            crate::ui::warn(
                "--freeze-after is requested but cgroup v2 freezer is unavailable or unprivileged; session will not be frozen when idle",
            );
        }
    }

    let store = FragmentStore::new();
    if let Some(existing) = store.load(name)? {
        if session_is_alive(&existing) {
            anyhow::bail!("Session '{}' already exists and is active", name);
        } else {
            let _ = store.remove(name);
        }
    }

    // Prefer an existing per-image warm pool if one was explicitly created;
    // otherwise auto-start and reuse the single unified on-demand supervisor.
    let mut warm_lease: Option<(FragmentPool, u32)> = None;
    let mut unified_rootfs: Option<std::path::PathBuf> = None;

    let socket_path = if let Ok(mut pool) = FragmentPool::load(image) {
        let mut acquired = pool.acquire_session_pid(name);
        if acquired.is_err() {
            let mut refilled = false;
            while let Some(slot) = pool.missing_slots().first().copied() {
                if let Ok(pid) = crate::commands::warm::refill_slot(&pool, slot) {
                    let _ = pool.register_pid(pid);
                    refilled = true;
                } else {
                    break;
                }
            }
            if refilled {
                acquired = pool.acquire_session_pid(name);
            }
        }
        let pid = acquired?;
        let sock = match pool.socket_path_for_pid(pid) {
            Some(s) => s,
            None => {
                let _ = pool.release_session_pid(pid, name);
                anyhow::bail!("No socket found for warm daemon PID {}", pid);
            }
        };
        warm_lease = Some((pool, pid));
        sock
    } else {
        let puller = image_puller::ImagePuller::new()
            .context("Failed to initialize ImagePuller for on-demand session")?;
        let rootfs = puller
            .cached_rootfs_path(image)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "image '{}' is not cached locally; pull it first with `phantom pull {}`",
                    image,
                    image
                )
            })?;
        unified_rootfs = Some(rootfs);
        crate::daemon::ensure_supervisor()?
    };

    let command_name = cmd
        .first()
        .cloned()
        .unwrap_or_else(|| "/bin/sh".to_string());
    let args = if cmd.len() > 1 {
        cmd[1..].to_vec()
    } else {
        Vec::new()
    };

    let volumes_dir = crate::config::PhantomPaths::new().volumes();
    let parsed_volumes: Vec<crate::volume_spec::VolumeMount> = opts
        .volumes
        .iter()
        .map(|raw| crate::volume_spec::parse_volume_spec(raw, &volumes_dir))
        .collect::<Result<Vec<_>>>()?;

    let parsed_caps = capabilities_rs::cap_spec::parse_cap_list(opts.cap_add)
        .map_err(|e| anyhow::anyhow!("Invalid --cap-add specification: {e}"))?;
    let canonical_caps = capabilities_rs::cap_spec::canonical_names(&parsed_caps);

    let parsed_ports = network_rs::parse_port_specs(opts.ports)
        .map_err(|e| anyhow::anyhow!("Invalid --publish specification: {e}"))?;

    let mut env = opts.env.clone();
    env.remove(PROFILE_ENV);
    env.remove(RESTART_POLICY_ENV);
    env.remove(HEALTHCHECK_ENV);
    env.remove(VOLUMES_ENV);
    env.remove(CAP_ADD_ENV);
    env.remove(PORTS_ENV);
    env.remove(TTY_ENV);
    env.remove(crate::daemon::IMAGE_ENV);
    env.remove(crate::daemon::ROOTFS_ENV);
    env.insert(PROFILE_ENV.to_string(), profile.to_string());
    if let Some(ref rootfs) = unified_rootfs {
        env.insert(crate::daemon::IMAGE_ENV.to_string(), image.to_string());
        env.insert(
            crate::daemon::ROOTFS_ENV.to_string(),
            rootfs.to_string_lossy().into_owned(),
        );
    }
    if restart != crate::healthcheck::RestartPolicy::No {
        env.insert(RESTART_POLICY_ENV.to_string(), restart.as_str().to_string());
    }
    if let Some(hc) = opts.healthcheck {
        let serialized =
            serde_json::to_string(hc).context("failed to serialize healthcheck config")?;
        env.insert(HEALTHCHECK_ENV.to_string(), serialized);
    }
    if !parsed_volumes.is_empty() {
        let serialized =
            serde_json::to_string(&parsed_volumes).context("failed to serialize volume mounts")?;
        env.insert(VOLUMES_ENV.to_string(), serialized);
    }
    if !canonical_caps.is_empty() {
        let serialized =
            serde_json::to_string(&canonical_caps).context("failed to serialize cap_add list")?;
        env.insert(CAP_ADD_ENV.to_string(), serialized);
    }
    if !parsed_ports.is_empty() {
        let serialized =
            serde_json::to_string(&parsed_ports).context("failed to serialize port forwards")?;
        env.insert(PORTS_ENV.to_string(), serialized);
    }
    if !opts.tty {
        env.insert(TTY_ENV.to_string(), "false".to_string());
    }

    let request = ExecRequest {
        command: command_name,
        args,
        env,
        cwd: cwd.map(str::to_string),
        hardware_profile: None,
        session: Some(name.to_string()),
        freeze_after,
        detach,
    };

    let resp = match exec_session_in_daemon(&socket_path, &request) {
        Ok(r) => r,
        Err(e) => {
            if let Some((mut pool, pid)) = warm_lease {
                let _ = pool.release_session_pid(pid, name);
            }
            return Err(e);
        }
    };

    if detach {
        println!("Session '{}' created (detached)", name);
    } else if resp.exit_code != 0 {
        std::process::exit(resp.exit_code);
    }

    Ok(())
}

pub fn list() -> Result<()> {
    let store = FragmentStore::new();
    let sessions = store.list()?;
    if sessions.is_empty() {
        println!("No active sessions");
        return Ok(());
    }

    println!(
        "{:<20} {:<15} {:<10} {:<12} {:<12} {:<14}",
        "NAME", "IMAGE", "STATE", "COMMAND PID", "DAEMON PID", "RESTART"
    );
    for s in sessions {
        let state_str = match s.state {
            SessionState::Running => "running",
            SessionState::Detached => "detached",
            SessionState::Frozen => "frozen",
            SessionState::Checkpointed => "checkpointed",
            SessionState::Dead => "dead",
        };
        let restart_str = if s.restart_count > 0 {
            format!("{} ({})", s.restart_policy.as_str(), s.restart_count)
        } else {
            s.restart_policy.as_str().to_string()
        };
        println!(
            "{:<20} {:<15} {:<10} {:<12} {:<12} {:<14}",
            s.name, s.image, state_str, s.command_pid, s.daemon_pid, restart_str
        );
    }
    Ok(())
}

pub fn attach(name: &str) -> Result<()> {
    FragmentStore::validate_name(name)?;

    let store = FragmentStore::new();
    let meta = match store.load(name)? {
        Some(m) => m,
        None => {
            anyhow::bail!("session not found");
        }
    };

    if meta.state == SessionState::Checkpointed {
        anyhow::bail!(
            "Session '{}' is checkpointed on disk; run `phantom session restore {}` first",
            name,
            name
        );
    }

    if meta.state == SessionState::Dead {
        let code = meta.exit_code.unwrap_or(0);
        let _ = store.remove(name);
        println!("Session has exited with code {}", code);
        return Ok(());
    }

    if !session_is_alive(&meta) {
        if let Some(code) = meta.exit_code {
            let _ = store.remove(name);
            println!("Session has exited with code {}", code);
            return Ok(());
        } else {
            let _ = store.remove(name);
            anyhow::bail!("session not found");
        }
    }

    let exit_code = attach_session(&meta.socket, name)?;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
    Ok(())
}

fn terminate_session(name: &str, remove_metadata: bool) -> Result<()> {
    FragmentStore::validate_name(name)?;

    let store = FragmentStore::new();
    let meta = match store.load(name)? {
        Some(m) => m,
        None => {
            anyhow::bail!("Session '{}' not found", name);
        }
    };

    // Mark stop_requested on disk before signaling so auto-restart supervision
    // cannot respawn the session if the daemon observes exit before cleanup.
    let _ = FragmentStore::mark_stop_requested(name);

    // First signal the daemon if active
    if let Ok(mut stream) = std::os::unix::net::UnixStream::connect(&meta.socket) {
        let mut payload = vec![libc::SIGKILL as u8];
        payload.extend_from_slice(name.as_bytes());
        let msg = crate::daemon::Message::new(crate::daemon::MessageType::Signal, payload);
        let _ = crate::daemon::write_message(&mut stream, &msg);
    }

    // Terminate host process directly
    if meta.command_pid > 0 {
        let pid = nix::unistd::Pid::from_raw(meta.command_pid as i32);
        let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
        std::thread::sleep(std::time::Duration::from_millis(10));
        let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
    }

    let pool_path = pool_dir(&meta.image);
    if let Ok(mut pool) = FragmentPool::load_from_path(&pool_path) {
        let _ = pool.release_session_pid(meta.daemon_pid, name);
    }

    if remove_metadata {
        let _ = store.remove(name);
    } else {
        let _ = store.update(name, |m| {
            m.state = SessionState::Dead;
            m.stop_requested = true;
            m.exit_code.get_or_insert(137);
        });
    }

    // The daemon also removes this layer when the command exits; `kill` can run
    // after the daemon is gone, so the client does it too. Idempotent.
    let paths = crate::config::PhantomPaths::new();
    crate::layer::remove(&crate::layer::session_layer_dir(&paths.layers(), name));
    let ckpt_dir = paths.checkpoints().join(name);
    if ckpt_dir.exists() {
        let _ = std::fs::remove_dir_all(&ckpt_dir);
    }
    let relay_sock = crate::daemon::relay::relay_socket_path(store.dir(), name);
    if relay_sock.exists() {
        let _ = std::fs::remove_file(&relay_sock);
    }
    if let Some(legacy) = store.legacy_dir() {
        let legacy_sock = crate::daemon::relay::relay_socket_path(legacy, name);
        if legacy_sock.exists() {
            let _ = std::fs::remove_file(&legacy_sock);
        }
    }

    Ok(())
}

pub fn kill(name: &str) -> Result<()> {
    terminate_session(name, true)
}

#[cfg(feature = "docker-api")]
pub fn stop_keep_metadata(name: &str) -> Result<()> {
    terminate_session(name, false)
}

pub fn pause(name: &str) -> Result<()> {
    FragmentStore::validate_name(name)?;

    let store = FragmentStore::new();
    let meta = match store.load(name)? {
        Some(m) => m,
        None => anyhow::bail!("Session '{}' not found", name),
    };

    if !session_is_alive(&meta) {
        anyhow::bail!("Session '{}' is dead", name);
    }

    if meta.state == SessionState::Running {
        anyhow::bail!("cannot pause attached session: detach first");
    }

    if meta.state == SessionState::Frozen {
        println!("Session '{}' is already paused", name);
        return Ok(());
    }

    crate::daemon::freeze_session(&meta.socket, name)?;
    println!("Session '{}' paused", name);
    Ok(())
}

pub fn unpause(name: &str) -> Result<()> {
    FragmentStore::validate_name(name)?;

    let store = FragmentStore::new();
    let meta = match store.load(name)? {
        Some(m) => m,
        None => anyhow::bail!("Session '{}' not found", name),
    };

    if !session_is_alive(&meta) {
        anyhow::bail!("Session '{}' is dead", name);
    }

    if meta.state == SessionState::Detached || meta.state == SessionState::Running {
        println!("Session '{}' is not paused", name);
        return Ok(());
    }

    crate::daemon::unfreeze_session(&meta.socket, name)?;
    println!("Session '{}' unpaused", name);
    Ok(())
}

fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) -> Result<()> {
    if !src.exists() {
        return Ok(());
    }
    std::fs::create_dir_all(dst).with_context(|| format!("create directory {}", dst.display()))?;
    for entry in
        std::fs::read_dir(src).with_context(|| format!("read directory {}", src.display()))?
    {
        let entry = entry?;
        let ty = entry.file_type()?;
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path)?;
        } else if ty.is_symlink() {
            let target = std::fs::read_link(entry.path())?;
            let _ = std::fs::remove_file(&dst_path);
            std::os::unix::fs::symlink(target, &dst_path)?;
        } else if ty.is_file() {
            std::fs::copy(entry.path(), &dst_path)?;
        }
    }
    Ok(())
}

pub fn checkpoint(
    name: &str,
    leave_running: bool,
    parent: Option<&std::path::Path>,
    tree: bool,
) -> Result<()> {
    FragmentStore::validate_name(name)?;

    let store = FragmentStore::new();
    let meta = match store.load(name)? {
        Some(m) => m,
        None => anyhow::bail!("Session '{}' not found", name),
    };

    if meta.state == SessionState::Checkpointed {
        anyhow::bail!("Session '{}' is already checkpointed", name);
    }
    if !session_is_alive(&meta) {
        anyhow::bail!("Session '{}' is dead", name);
    }
    if meta.state == SessionState::Running {
        anyhow::bail!("cannot checkpoint attached session: detach first");
    }

    // If the session is cgroup-frozen, thaw briefly so PTRACE_SEIZE + the
    // 312-byte Zig parasite can execute read-only inspection syscalls.
    if meta.state == SessionState::Frozen {
        crate::daemon::unfreeze_session(&meta.socket, name)
            .context("unfreeze session prior to checkpoint")?;
    }

    let paths = crate::config::PhantomPaths::new();
    let ckpt_dir = paths.checkpoints().join(name);
    if ckpt_dir.exists() {
        let _ = std::fs::remove_dir_all(&ckpt_dir);
    }
    std::fs::create_dir_all(&ckpt_dir)
        .with_context(|| format!("create checkpoint dir {}", ckpt_dir.display()))?;

    // Snapshot the session's isolated overlay upper layer into `<ckpt_dir>/upper`.
    let session_layer = crate::layer::session_layer_dir(&paths.layers(), name);
    let upper_src = session_layer.join("upper");
    if upper_src.exists() {
        copy_dir_recursive(&upper_src, &ckpt_dir.join("upper"))
            .context("snapshot session overlay upper layer")?;
    }

    if tree {
        if parent.is_some() {
            anyhow::bail!("--parent cannot be combined with --tree");
        }
        let tree_manifest = checkpoint_rs::tree::checkpoint_process_tree(
            meta.command_pid as i32,
            &ckpt_dir,
            leave_running,
        )
        .with_context(|| format!("checkpoint process tree for session '{}'", name))?;
        if !leave_running {
            let pool_path = pool_dir(&meta.image);
            if let Ok(mut pool) = FragmentPool::load_from_path(&pool_path) {
                let _ = pool.release_session_pid(meta.daemon_pid, name);
            }
        }
        store
            .update(name, |m| {
                m.checkpoint_dir = Some(ckpt_dir.clone());
                if !leave_running {
                    m.state = SessionState::Checkpointed;
                    m.command_pid = 0;
                }
            })
            .context("save checkpointed session metadata")?;
        println!(
            "Session '{}' tree checkpointed to {} ({} processes{})",
            name,
            ckpt_dir.display(),
            tree_manifest.process_count,
            if leave_running { ", left running" } else { "" },
        );
        return Ok(());
    }

    let manifest = checkpoint_rs::dump::checkpoint_pid_incremental(
        meta.command_pid as i32,
        &ckpt_dir,
        parent,
        leave_running,
    )
    .with_context(|| format!("checkpoint session '{}' (pid {})", name, meta.command_pid))?;

    if !leave_running {
        let pool_path = pool_dir(&meta.image);
        if let Ok(mut pool) = FragmentPool::load_from_path(&pool_path) {
            let _ = pool.release_session_pid(meta.daemon_pid, name);
        }
    }
    store
        .update(name, |m| {
            m.checkpoint_dir = Some(ckpt_dir.clone());
            if !leave_running {
                m.state = SessionState::Checkpointed;
                m.command_pid = 0;
            }
        })
        .context("save checkpointed session metadata")?;

    println!(
        "Session '{}' checkpointed to {} ({} VMAs, {:.1} KiB pages, {} FDs{})",
        name,
        ckpt_dir.display(),
        manifest.vma_count,
        manifest.pages_len as f64 / 1024.0,
        manifest.fd_count,
        if leave_running { ", left running" } else { "" },
    );
    Ok(())
}

/// Rewrite file-backed VMA paths that were recorded against the session
/// overlay's `merged` view (only mounted inside the checkpointed
/// process's namespace, so the path does not exist host-side at restore
/// time) to real host paths: the restored session upper first, then the
/// image rootfs lower. Without this, `restore_in_child` fails opening
/// e.g. `<layers>/session-<name>/merged/bin/busybox` with ENOENT.
fn rewrite_merged_backing_paths(
    ckpt_dir: &std::path::Path,
    session_layer: &std::path::Path,
    image_rootfs: Option<&std::path::Path>,
) -> Result<()> {
    let proc_path = ckpt_dir.join(checkpoint_rs::bundle::PROC_FILE);
    let Ok(raw) = std::fs::read_to_string(&proc_path) else {
        return Ok(());
    };
    let mut doc: serde_json::Value =
        serde_json::from_str(&raw).context("parse checkpoint proc.json for backing rewrite")?;
    let merged_prefix = format!("{}/", session_layer.join("merged").display());
    let Some(paths) = doc.get_mut("vma_paths").and_then(|v| v.as_array_mut()) else {
        return Ok(());
    };
    let mut changed = false;
    for p in paths.iter_mut() {
        let Some(s) = p.as_str() else { continue };
        let Some(rel) = s.strip_prefix(&merged_prefix) else {
            continue;
        };
        let upper_cand = session_layer.join("upper").join(rel);
        let lower_cand = image_rootfs.map(|r| r.join(rel));
        let cand = if upper_cand.exists() {
            Some(upper_cand)
        } else {
            lower_cand.filter(|c| c.exists())
        };
        if let Some(cand) = cand {
            *p = serde_json::Value::String(cand.to_string_lossy().into_owned());
            changed = true;
        }
    }
    if changed {
        std::fs::write(&proc_path, serde_json::to_string_pretty(&doc)?)
            .context("write rewritten checkpoint proc.json")?;
    }
    Ok(())
}

pub fn restore(
    name: &str,
    use_user_pid_ns: bool,
    preserve_pid: Option<i32>,
    tree: bool,
) -> Result<()> {
    FragmentStore::validate_name(name)?;

    let paths = crate::config::PhantomPaths::new();
    let store = FragmentStore::new();
    let meta_opt = store.load(name)?;

    let ckpt_dir = meta_opt
        .as_ref()
        .and_then(|m| m.checkpoint_dir.clone())
        .unwrap_or_else(|| paths.checkpoints().join(name));

    if tree {
        let opts = checkpoint_rs::restore::RestoreOptions {
            use_user_pid_ns: use_user_pid_ns || preserve_pid.is_some(),
            preserve_pid,
            ..Default::default()
        };
        let restored =
            checkpoint_rs::tree::restore_process_tree(&ckpt_dir, &opts).with_context(|| {
                format!(
                    "restore process tree '{}' from {}",
                    name,
                    ckpt_dir.display()
                )
            })?;
        for w in &restored.warnings {
            crate::ui::warn(w);
        }
        println!(
            "Session '{}' tree restored from {} (root pid {}, {} processes)",
            name,
            ckpt_dir.display(),
            restored.root_pid,
            restored.pid_map.len(),
        );
        return Ok(());
    }

    if !ckpt_dir.join(checkpoint_rs::bundle::MANIFEST_FILE).exists() {
        anyhow::bail!(
            "No checkpoint bundle found for session '{}' at {}",
            name,
            ckpt_dir.display()
        );
    }

    // Restore the session's overlay upper layer if a snapshot was saved.
    let session_layer = crate::layer::session_layer_dir(&paths.layers(), name);
    let saved_upper = ckpt_dir.join("upper");
    if saved_upper.exists() {
        let upper_dst = session_layer.join("upper");
        copy_dir_recursive(&saved_upper, &upper_dst)
            .context("restore session overlay upper layer")?;
    }

    // Backing-file VMAs were recorded against the unmounted merged view;
    // point them at the restored upper / image rootfs before restoring.
    let image_rootfs = meta_opt.as_ref().map(|m| {
        paths
            .rootfs()
            .join(m.image.replace(':', "-").replace('/', "_"))
    });
    rewrite_merged_backing_paths(&ckpt_dir, &session_layer, image_rootfs.as_deref())
        .context("rewrite checkpoint backing paths")?;

    let allocate_pty = meta_opt.as_ref().is_none_or(|m| m.pty);
    let relay_sock = crate::daemon::relay::relay_socket_path(store.dir(), name);
    let (relay_pid, restored_pid) = crate::daemon::relay::spawn_session_relay(
        name,
        &ckpt_dir,
        &relay_sock,
        use_user_pid_ns,
        preserve_pid,
        allocate_pty,
    )
    .with_context(|| format!("restore session '{}' from {}", name, ckpt_dir.display()))?;

    if meta_opt.is_some() {
        let _ = store.update(name, |m| {
            m.state = SessionState::Detached;
            m.command_pid = restored_pid as u32;
            m.daemon_pid = relay_pid;
            m.socket = relay_sock.clone();
            m.pty = allocate_pty;
        });
    }

    println!(
        "Session '{}' restored from {} (pid {})",
        name,
        ckpt_dir.display(),
        restored_pid
    );
    Ok(())
}

pub fn compact(name: &str) -> Result<()> {
    FragmentStore::validate_name(name)?;

    let paths = crate::config::PhantomPaths::new();
    let store = FragmentStore::new();
    let meta_opt = store.load(name)?;
    let ckpt_dir = meta_opt
        .as_ref()
        .and_then(|m| m.checkpoint_dir.clone())
        .unwrap_or_else(|| paths.checkpoints().join(name));

    if !ckpt_dir.join(checkpoint_rs::bundle::MANIFEST_FILE).exists() {
        anyhow::bail!(
            "No checkpoint bundle found for session '{}' at {}",
            name,
            ckpt_dir.display()
        );
    }

    let tmp_dir = ckpt_dir.with_extension("compacting");
    if tmp_dir.exists() {
        std::fs::remove_dir_all(&tmp_dir)
            .with_context(|| format!("remove stale {}", tmp_dir.display()))?;
    }

    let manifest = checkpoint_rs::bundle::compact_bundle(&ckpt_dir, &tmp_dir)
        .with_context(|| format!("compact checkpoint bundle {}", ckpt_dir.display()))?;

    let saved_upper = ckpt_dir.join("upper");
    if saved_upper.exists() {
        copy_dir_recursive(&saved_upper, &tmp_dir.join("upper"))
            .context("preserve overlay upper layer during compact")?;
    }

    let backup_dir = ckpt_dir.with_extension("old");
    if backup_dir.exists() {
        std::fs::remove_dir_all(&backup_dir)
            .with_context(|| format!("remove stale {}", backup_dir.display()))?;
    }
    std::fs::rename(&ckpt_dir, &backup_dir)
        .with_context(|| format!("move old bundle {} aside", ckpt_dir.display()))?;
    if let Err(err) = std::fs::rename(&tmp_dir, &ckpt_dir) {
        let _ = std::fs::rename(&backup_dir, &ckpt_dir);
        return Err(err)
            .with_context(|| format!("install compacted bundle at {}", ckpt_dir.display()));
    }
    std::fs::remove_dir_all(&backup_dir)
        .with_context(|| format!("remove backup {}", backup_dir.display()))?;

    println!(
        "Session '{}' compacted at {} ({} VMAs, {:.1} KiB pages, {} FDs)",
        name,
        ckpt_dir.display(),
        manifest.vma_count,
        manifest.pages_len as f64 / 1024.0,
        manifest.fd_count,
    );
    Ok(())
}
