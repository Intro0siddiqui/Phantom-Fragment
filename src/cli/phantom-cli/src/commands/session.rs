use anyhow::{Context, Result};
use std::collections::HashMap;

use crate::commands::CommandContext;
use crate::daemon::{attach_session, exec_session_in_daemon, ExecRequest, PROFILE_ENV};
use crate::fragment_pool::FragmentPool;
use crate::session::{session_is_alive, SessionState, SessionStore};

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
        #[arg(short = 'p', long, default_value = "sandbox")]
        profile: String,
        /// Idle duration in seconds after which to freeze the session
        #[arg(long)]
        freeze_after: Option<u64>,
        /// Run session detached in the background
        #[arg(long)]
        detach: bool,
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
        } => create(&image, &command, &name, &profile, freeze_after, detach),
        SessionCommands::List => list(),
        SessionCommands::Attach { name } => attach(&name),
        SessionCommands::Kill { name } => kill(&name),
        SessionCommands::Pause { name } => pause(&name),
        SessionCommands::Unpause { name } => unpause(&name),
    }
}

pub fn create(
    image: &str,
    cmd: &[String],
    name: &str,
    profile: &str,
    freeze_after: Option<u64>,
    detach: bool,
) -> Result<()> {
    SessionStore::validate_name(name)?;

    if freeze_after.is_some() {
        let cgroup_usable = std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
            && nix::unistd::access("/sys/fs/cgroup", nix::unistd::AccessFlags::W_OK).is_ok();
        if !cgroup_usable {
            crate::ui::warn(
                "--freeze-after is requested but cgroup v2 freezer is unavailable or unprivileged; session will not be frozen when idle",
            );
        }
    }

    let store = SessionStore::new();
    if let Some(existing) = store.load(name)? {
        if session_is_alive(&existing) {
            anyhow::bail!("Session '{}' already exists and is active", name);
        } else {
            let _ = store.remove(name);
        }
    }

    let mut pool = FragmentPool::load(image).with_context(|| {
        format!(
            "warm pool for '{}' not found; create one with `phantom warm create {}`",
            image, image
        )
    })?;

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

    let socket_path = match pool.socket_path_for_pid(pid) {
        Some(s) => s,
        None => {
            let _ = pool.release_session_pid(pid, name);
            anyhow::bail!("No socket found for warm daemon PID {}", pid);
        }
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

    let mut env = HashMap::new();
    env.insert(PROFILE_ENV.to_string(), profile.to_string());

    let request = ExecRequest {
        command: command_name,
        args,
        env,
        cwd: None,
        hardware_profile: None,
        session: Some(name.to_string()),
        freeze_after,
        detach,
    };

    let resp = match exec_session_in_daemon(&socket_path, &request) {
        Ok(r) => r,
        Err(e) => {
            let _ = pool.release_session_pid(pid, name);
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
    let store = SessionStore::new();
    let sessions = store.list()?;
    if sessions.is_empty() {
        println!("No active sessions");
        return Ok(());
    }

    println!(
        "{:<20} {:<15} {:<10} {:<12} {:<12}",
        "NAME", "IMAGE", "STATE", "COMMAND PID", "DAEMON PID"
    );
    for s in sessions {
        let state_str = match s.state {
            SessionState::Running => "running",
            SessionState::Detached => "detached",
            SessionState::Frozen => "frozen",
            SessionState::Dead => "dead",
        };
        println!(
            "{:<20} {:<15} {:<10} {:<12} {:<12}",
            s.name, s.image, state_str, s.command_pid, s.daemon_pid
        );
    }
    Ok(())
}

pub fn attach(name: &str) -> Result<()> {
    SessionStore::validate_name(name)?;

    let store = SessionStore::new();
    let meta = match store.load(name)? {
        Some(m) => m,
        None => {
            anyhow::bail!("session not found");
        }
    };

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

pub fn kill(name: &str) -> Result<()> {
    SessionStore::validate_name(name)?;

    let store = SessionStore::new();
    let meta = match store.load(name)? {
        Some(m) => m,
        None => {
            anyhow::bail!("Session '{}' not found", name);
        }
    };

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

    let pool_path = crate::config::PhantomPaths::new()
        .fragment_pools()
        .join(&meta.image);
    if let Ok(mut pool) = FragmentPool::load_from_path(&pool_path) {
        let _ = pool.release_session_pid(meta.daemon_pid, name);
    }

    let _ = store.remove(name);

    // The daemon also removes this layer when the command exits; `kill` can run
    // after the daemon is gone, so the client does it too. Idempotent.
    crate::layer::remove(&crate::layer::session_layer_dir(
        &crate::config::PhantomPaths::new().layers(),
        name,
    ));

    Ok(())
}

pub fn pause(name: &str) -> Result<()> {
    SessionStore::validate_name(name)?;

    let store = SessionStore::new();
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
    SessionStore::validate_name(name)?;

    let store = SessionStore::new();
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
