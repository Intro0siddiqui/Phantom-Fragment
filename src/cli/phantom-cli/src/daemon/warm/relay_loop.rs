//! Attached PTY drainer, mother waiter, and client relay loops.

use super::*;

/// Maximum buffered bytes for a single unterminated log line before forcing a flush.
const MAX_PENDING_LOG_LINE: usize = 64 * 1024;

/// Appends timestamped lines from a warm session's PTY stream into the session's
/// persistent log file (`$HOME/.phantom/logs/<session>.log`) so both `phantom logs`
/// and the Docker API `/containers/{id}/logs` endpoint work during and after exit.
pub(super) struct SessionLogWriter {
    file: Option<std::fs::File>,
    pending_stdout: Vec<u8>,
    pending_stderr: Vec<u8>,
}

impl SessionLogWriter {
    pub(super) fn open(path: &Path) -> Self {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

        let file = (|| -> std::io::Result<std::fs::File> {
            if let Some(parent) = path.parent() {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(path)
        })()
        .ok();
        Self {
            file,
            pending_stdout: Vec::new(),
            pending_stderr: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn write_chunk(&mut self, data: &[u8]) {
        self.write_chunk_stream(data, false);
    }

    pub(super) fn write_chunk_stream(&mut self, data: &[u8], is_stderr: bool) {
        if self.file.is_none() || data.is_empty() {
            return;
        }
        let pending = if is_stderr {
            &mut self.pending_stderr
        } else {
            &mut self.pending_stdout
        };
        pending.extend_from_slice(data);
        let mut ready_lines: Vec<Vec<u8>> = Vec::new();
        while let Some(nl) = pending.iter().position(|&b| b == b'\n') {
            let mut line: Vec<u8> = pending.drain(..=nl).collect();
            line.pop(); // drop '\n'
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            ready_lines.push(line);
        }
        if pending.len() >= MAX_PENDING_LOG_LINE {
            ready_lines.push(std::mem::take(pending));
        }
        for line in ready_lines {
            self.write_line(&line, is_stderr);
        }
    }

    pub(super) fn flush_remaining(&mut self) {
        if self.file.is_none() {
            return;
        }
        if !self.pending_stdout.is_empty() {
            let mut line = std::mem::take(&mut self.pending_stdout);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            self.write_line(&line, false);
        }
        if !self.pending_stderr.is_empty() {
            let mut line = std::mem::take(&mut self.pending_stderr);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            self.write_line(&line, true);
        }
    }

    fn write_line(&mut self, line: &[u8], is_stderr: bool) {
        if let Some(ref mut f) = self.file {
            let ts = crate::io_utils::chrono_lite_timestamp();
            let text = String::from_utf8_lossy(line);
            let sep = if is_stderr { '┆' } else { '│' };
            let _ = writeln!(f, "{ts} {sep} {text}");
            let _ = f.flush();
        }
    }
}

pub(super) fn drain_pty_nonblocking(
    pty_master: &OwnedFd,
    buf: &mut [u8],
    ring_buffer: &Arc<Mutex<RingBuffer>>,
    state: &Arc<DaemonState>,
    session_name: &str,
    log_writer: &mut SessionLogWriter,
) -> bool {
    drain_stream_nonblocking(pty_master, buf, ring_buffer, state, session_name, log_writer, false)
}

pub(super) fn drain_stream_nonblocking(
    fd: &OwnedFd,
    buf: &mut [u8],
    ring_buffer: &Arc<Mutex<RingBuffer>>,
    state: &Arc<DaemonState>,
    session_name: &str,
    log_writer: &mut SessionLogWriter,
    is_stderr: bool,
) -> bool {
    loop {
        match nix::unistd::read(fd, buf) {
            Ok(0) => return true,
            Ok(n) => {
                let data = &buf[..n];
                ring_buffer.lock().unwrap().push(data);
                log_writer.write_chunk_stream(data, is_stderr);

                let mut session_guard = state.active_sessions.lock().unwrap();
                if let Some(session) = session_guard.get_mut(session_name)
                    && let Some(ref mut relay) = session.client_relay
                {
                    let mut written = 0usize;
                    let mut retries = 0u8;
                    let mut disconnected = false;
                    while written < data.len() {
                        match relay.write(&data[written..]) {
                            Ok(0) => {
                                disconnected = true;
                                break;
                            }
                            Ok(w) => {
                                written += w;
                                retries = 0;
                            }
                            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                retries += 1;
                                if retries >= 4 {
                                    // Avoid stalling the single-threaded epoll reactor on a
                                    // slow attached client; ring buffer & log file retain all bytes.
                                    break;
                                }
                                std::thread::yield_now();
                            }
                            Err(ref e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::BrokenPipe
                                        | std::io::ErrorKind::ConnectionReset
                                ) =>
                            {
                                disconnected = true;
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    if disconnected {
                        session.client_relay = None;
                        session.is_attached = false;
                    }
                }
            }
            Err(nix::errno::Errno::EAGAIN) => return false,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(nix::errno::Errno::EIO) => return true,
            Err(_) => return true,
        }
    }
}

/// Reap a session mother, killing it only if it ignores the closed channel.
///
/// The mother owns the session's mount namespace, so its exit is the point at
/// which the overlay no longer pins the layer's work directory.
pub(super) fn reap_mother(mother: Pid) {
    for _ in 0..100 {
        match nix::sys::wait::waitpid(mother, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
            Ok(nix::sys::wait::WaitStatus::StillAlive) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            // Reaped, or already gone (ECHILD).
            _ => return,
        }
    }
    let _ = kill(mother, Signal::SIGKILL);
    let _ = nix::sys::wait::waitpid(mother, None);
}

/// Pure decision helper for session restart policy evaluation.
/// Returns `Some((backoff_delay, next_restart_count))` when the session should
/// be automatically respawned, or `None` when it should transition to `Dead`.
pub(super) fn should_restart_session(
    policy: crate::healthcheck::RestartPolicy,
    exit_code: i32,
    daemon_running: bool,
    stop_requested: bool,
    restart_count: u32,
    uptime: Duration,
) -> Option<(Duration, u32)> {
    if !policy.should_restart(exit_code, !daemon_running || stop_requested) {
        return None;
    }
    let next_count = crate::healthcheck::RestartPolicy::next_restart_count(
        restart_count,
        uptime,
        Duration::from_secs(crate::healthcheck::HEALTHY_RESET_SECS),
        crate::healthcheck::MAX_RESTART_ATTEMPTS,
    )?;
    let delay = crate::healthcheck::RestartPolicy::backoff_duration(next_count - 1);
    Some((delay, next_count))
}

struct RespawnedSession {
    mother_pid: Pid,
    mother_stream: UnixStream,
    mother_cgroup: Option<CgroupManager>,
    pty_master: Arc<OwnedFd>,
    stderr_reader: Option<OwnedFd>,
    command_pid: u32,
    command_pid_is_host: bool,
    pidfd: Option<OwnedFd>,
}

#[allow(clippy::too_many_arguments)]
fn spawn_session_instance(
    state: &Arc<DaemonState>,
    session_cfg: &DaemonConfig,
    session_name: &str,
    launch_spec: &crate::session::SessionLaunchSpec,
    volumes: &[crate::volume_spec::VolumeMount],
    cap_add_mask: u64,
    generation: u32,
    session_pty: bool,
) -> Result<RespawnedSession> {
    struct MotherGuard {
        pid: Option<Pid>,
        cgroup: Option<CgroupManager>,
    }
    impl Drop for MotherGuard {
        fn drop(&mut self) {
            if let Some(pid) = self.pid.take() {
                let _ = kill(pid, Signal::SIGKILL);
                let _ = nix::sys::wait::waitpid(pid, None);
            }
            if let Some(cgroup) = self.cgroup.take() {
                let _ = cgroup.destroy();
            }
        }
    }

    struct FdVecGuard(Vec<RawFd>);
    impl Drop for FdVecGuard {
        fn drop(&mut self) {
            if !self.0.is_empty() {
                close_fds(&self.0);
                self.0.clear();
            }
        }
    }

    let (pty_master, stderr_reader, child_stdio_owners, child_stdio_raw): (
        Arc<OwnedFd>,
        Option<OwnedFd>,
        Vec<OwnedFd>,
        [RawFd; 3],
    ) = if session_pty {
        let pty = crate::daemon::pty::PtySession::open_raw(None)
            .context("Failed to allocate daemon PTY")?;
        let (master_fd, slave_fd) = pty.into_raw_parts();
        let master = Arc::new(unsafe { OwnedFd::from_raw_fd(master_fd) });
        let slave = unsafe { OwnedFd::from_raw_fd(slave_fd) };
        let sraw = slave.as_raw_fd();
        (master, None, vec![slave], [sraw, sraw, sraw])
    } else {
        let devnull = nix::fcntl::open(
            c"/dev/null",
            nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_CLOEXEC,
            nix::sys::stat::Mode::empty(),
        )
        .context("open /dev/null for restarted non-TTY session stdin")?;
        let (stdout_r, stdout_w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
            .context("create stdout pipe for restarted non-TTY session")?;
        let (stderr_r, stderr_w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
            .context("create stderr pipe for restarted non-TTY session")?;
        let raw = [devnull.as_raw_fd(), stdout_w.as_raw_fd(), stderr_w.as_raw_fd()];
        (
            Arc::new(stdout_r),
            Some(stderr_r),
            vec![devnull, stdout_w, stderr_w],
            raw,
        )
    };

    for rd in [pty_master.as_ref()]
        .into_iter()
        .chain(stderr_reader.as_ref())
    {
        if let Ok(flags) = nix::fcntl::fcntl(rd, nix::fcntl::FcntlArg::F_GETFL) {
            let mut oflags = nix::fcntl::OFlag::from_bits_truncate(flags);
            oflags.insert(nix::fcntl::OFlag::O_NONBLOCK);
            let _ = nix::fcntl::fcntl(rd, nix::fcntl::FcntlArg::F_SETFL(oflags));
        }
    }

    let mut env = launch_spec.env.clone();
    env.remove(PROFILE_ENV);
    env.remove(RESTART_POLICY_ENV);
    env.remove(HEALTHCHECK_ENV);
    env.remove(VOLUMES_ENV);
    env.remove(CAP_ADD_ENV);
    env.remove(PORTS_ENV);
    env.remove(TTY_ENV);
    env.remove(IMAGE_ENV);
    env.remove(ROOTFS_ENV);
    env.insert("PHANTOM_WARM".to_string(), "1".to_string());
    env.insert("PHANTOM_DAEMON_ID".to_string(), state.daemon_id.to_string());
    let rootfs_str = session_cfg.rootfs_path.to_string_lossy();
    if !rootfs_str.is_empty() && rootfs_str != "/" {
        env.insert("PHANTOM_ROOTFS".to_string(), rootfs_str.into_owned());
    }

    let mother_request = ExecRequest {
        command: launch_spec.command.clone(),
        args: launch_spec.args.clone(),
        env,
        cwd: launch_spec.cwd.clone(),
        hardware_profile: session_cfg.hardware_profile.clone(),
        session: Some(session_name.to_string()),
        freeze_after: None,
        detach: true,
    };
    let payload = serialize_exec_request(&mother_request)?;

    let session_cgroup_name = format!(
        "phantom_warm_mother_{}_{}_g{}",
        state.daemon_id, session_name, generation
    );
    let session_layer = crate::layer::session_layer_dir(&session_cfg.layers_path, session_name);
    let (mother_pid, mother_stream, mother_cgroup) = spawn_mother_process_with_volumes(
        session_cfg,
        &session_cgroup_name,
        None,
        Some((session_layer, LayerKind::Disk)),
        volumes,
        cap_add_mask,
    )?;
    let mut mother_guard = MotherGuard {
        pid: Some(mother_pid),
        cgroup: mother_cgroup,
    };

    write_message_with_fds(
        &mother_stream,
        &Message::new(MessageType::Exec, payload),
        &child_stdio_raw,
    )
    .context("Failed to send restart request to warm mother")?;

    drop(child_stdio_owners);

    let mut started_fds = FdVecGuard(Vec::new());
    let started_msg = read_message_with_fds(&mother_stream, &mut started_fds.0)
        .context("Failed to read start confirmation from restarted mother")?;
    let started_resp = parse_exec_response(&started_msg.payload)?;
    if started_resp.exit_code != 0 || started_resp.error.is_some() {
        anyhow::bail!(
            "restarted warm mother failed to start session '{}': exit_code={} error={}",
            session_name,
            started_resp.exit_code,
            started_resp.error.as_deref().unwrap_or("unknown error")
        );
    }
    let (command_pid, command_pid_is_host, command_pidfd) = if !started_fds.0.is_empty() {
        let pfd = started_fds.0.remove(0);
        let host_pid = super::handlers::extract_host_pid_from_pidfd(pfd);
        // SAFETY: `pfd` came from SCM_RIGHTS and was removed from `started_fds`,
        // so this `OwnedFd` is its sole owner.
        let owned = unsafe { OwnedFd::from_raw_fd(pfd) };
        drop(started_fds);
        match host_pid {
            Some(pid) => (pid, true, Some(owned)),
            None => (started_resp.pid, false, Some(owned)),
        }
    } else {
        drop(started_fds);
        (started_resp.pid, false, None)
    };

    mother_guard.pid = None;
    let mother_cgroup = mother_guard.cgroup.take();

    Ok(RespawnedSession {
        mother_pid,
        mother_stream,
        mother_cgroup,
        pty_master,
        stderr_reader,
        command_pid,
        command_pid_is_host,
        pidfd: command_pidfd,
    })
}

/// Pure decision helper preventing stale healthcheck SIGTERM signals if the
/// daemon is shutting down or the session entry was removed/replaced.
pub(super) fn should_signal_mother_pid(
    daemon_running: bool,
    current_mother_pid: Option<Pid>,
    expected_mother_pid: Pid,
) -> bool {
    daemon_running
        && expected_mother_pid.as_raw() > 0
        && current_mother_pid == Some(expected_mother_pid)
}

/// Blocking teardown and restart decision executed on the bounded worker pool
/// after the reactor observes a session's primary mother exiting.
pub(super) fn handle_mother_exit_blocking(
    state: &Arc<DaemonState>,
    session_name: &str,
    generation: u32,
    exit_code: i32,
) {
    let snapshot = {
        let mut session_guard = state.active_sessions.lock().unwrap();
        session_guard.get_mut(session_name).map(|session| {
            let old_pid = session.mother_pid;
            session.mother_pid = Pid::from_raw(0);
            let old_cgroup = session.mother_cgroup.take();
            let old_writer = session.mother_writer.take();
            let old_pidfd = session.pidfd.take();
            (
                old_pid,
                old_cgroup,
                old_writer,
                old_pidfd,
                session.restart_policy,
                session.restart_count,
                session.launch_spec.clone(),
                Arc::clone(&session.stop_requested),
                session.started_at,
                Arc::clone(&session.ring_buffer),
                session.healthcheck.clone(),
                session.volumes.clone(),
                session.cap_add.clone(),
            )
        })
    };

    let Some((
        old_pid,
        old_cgroup,
        old_writer,
        old_pidfd,
        in_mem_policy,
        restart_count,
        launch_spec_opt,
        stop_flag,
        started_at,
        ring_buffer,
        healthcheck,
        session_volumes,
        session_cap_add,
    )) = snapshot
    else {
        return;
    };

    drop(old_pidfd);
    drop(old_writer);
    if let Some(cgroup) = old_cgroup {
        let _ = cgroup.destroy();
    }
    reap_mother(old_pid);

    let disk_meta = FragmentStore::load_meta(session_name).ok().flatten();
    let effective_policy = disk_meta
        .as_ref()
        .map(|m| m.restart_policy)
        .unwrap_or(in_mem_policy);
    let disk_stop_requested = disk_meta.as_ref().is_none_or(|m| m.stop_requested);
    let stop_requested = stop_flag.load(Ordering::SeqCst) || disk_stop_requested;
    let launch_spec = launch_spec_opt.or_else(|| disk_meta.and_then(|m| m.launch_spec));

    let decision = should_restart_session(
        effective_policy,
        exit_code,
        state.running.load(Ordering::SeqCst),
        stop_requested,
        restart_count,
        started_at.elapsed(),
    );

    let (Some((delay, next_count)), Some(spec)) = (decision, launch_spec) else {
        finalize_dead_session(state, session_name, exit_code);
        return;
    };

    {
        let mut session_guard = state.active_sessions.lock().unwrap();
        if let Some(session) = session_guard.get_mut(session_name) {
            session.restarting = true;
            session.restart_count = next_count;
        } else {
            return;
        }
    }

    log::info!(
        "session '{}' exited with {}; restarting in {:?} (attempt {}/{})",
        session_name,
        exit_code,
        delay,
        next_count,
        crate::healthcheck::MAX_RESTART_ATTEMPTS
    );

    state.reactor.send(ReactorCmd::ScheduleRestart {
        session_name: session_name.to_string(),
        generation: generation.wrapping_add(1),
        restart_at: Instant::now() + delay,
        next_count,
        exit_code,
        launch_spec: Box::new(spec),
        volumes: session_volumes,
        cap_add: session_cap_add,
        ring_buffer,
        healthcheck,
        stop_flag,
    });
}

/// Blocking session respawn executed on the bounded worker pool once the
/// reactor's backoff deadline expires.
#[allow(clippy::too_many_arguments)]
pub(super) fn respawn_session_blocking(
    state: &Arc<DaemonState>,
    session_name: &str,
    generation: u32,
    next_count: u32,
    exit_code: i32,
    spec: &crate::session::SessionLaunchSpec,
    session_volumes: &[crate::volume_spec::VolumeMount],
    session_cap_add: &[String],
    ring_buffer: &Arc<Mutex<RingBuffer>>,
    healthcheck: Option<crate::healthcheck::HealthcheckConfig>,
    stop_flag: &Arc<AtomicBool>,
) {
    if !state.running.load(Ordering::SeqCst)
        || stop_flag.load(Ordering::SeqCst)
        || FragmentStore::load_meta(session_name)
            .ok()
            .flatten()
            .is_none_or(|m| m.stop_requested)
    {
        finalize_dead_session(state, session_name, exit_code);
        return;
    }

    let cap_add_mask = match capabilities_rs::cap_spec::parse_cap_list(session_cap_add)
        .and_then(|caps| capabilities_rs::cap_spec::caps_to_mask(&caps))
    {
        Ok(mask) => mask,
        Err(e) => {
            log::warn!(
                "session '{}' has invalid cap_add on respawn: {}; marking dead",
                session_name,
                e
            );
            finalize_dead_session(state, session_name, exit_code);
            return;
        }
    };

    let (session_cfg, session_pty) = {
        let sessions = state.active_sessions.lock().unwrap();
        let mut cfg = state.config.clone();
        let mut pty = true;
        if let Some(s) = sessions.get(session_name) {
            pty = s.pty;
            if !s.image.is_empty() {
                cfg.image = s.image.clone();
            }
            if !s.rootfs_path.as_os_str().is_empty() {
                cfg.rootfs_path = s.rootfs_path.clone();
            }
            if let Some(ref prof) = s.profile {
                cfg.security_profile = prof.clone();
                cfg.mother_name = prof.clone();
            }
        }
        (cfg, pty)
    };

    let mut respawned = match spawn_session_instance(
        state,
        &session_cfg,
        session_name,
        spec,
        session_volumes,
        cap_add_mask,
        generation,
        session_pty,
    ) {
        Ok(r) => r,
        Err(e) => {
            log::warn!(
                "session '{}' respawn attempt {} failed: {:#}; marking dead",
                session_name,
                next_count,
                e
            );
            finalize_dead_session(state, session_name, exit_code);
            return;
        }
    };

    let banner = format!(
        "\n[phantom] session restarted (attempt #{}, previous exit={})\n",
        next_count, exit_code
    );
    ring_buffer.lock().unwrap().push(banner.as_bytes());

    let new_writer = respawned.mother_stream.try_clone().ok().map(|s| {
        let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
        Arc::new(Mutex::new(s))
    });
    let new_pty_master = Arc::clone(&respawned.pty_master);
    let new_cmd_pid = respawned.command_pid;
    let new_mother_pid = respawned.mother_pid;

    let committed = {
        let mut session_guard = state.active_sessions.lock().unwrap();
        if !state.running.load(Ordering::SeqCst) || stop_flag.load(Ordering::SeqCst) {
            false
        } else if let Some(session) = session_guard.get_mut(session_name) {
            session.mother_pid = respawned.mother_pid;
            session.mother_cgroup = respawned.mother_cgroup.take();
            session.mother_writer = new_writer;
            session.pty_master = respawned.pty_master;
            session.command_pid = respawned.command_pid;
            session.command_pid_is_host = respawned.command_pid_is_host;
            session.pidfd = respawned.pidfd.take();
            session.restart_count = next_count;
            session.started_at = Instant::now();
            session.restarting = false;
            session.exit_code = None;
            session.is_frozen = false;
            true
        } else {
            false
        }
    };

    if !committed {
        let _ = respawned.mother_stream.shutdown(std::net::Shutdown::Both);
        drop(respawned.mother_stream);
        if let Some(cgroup) = respawned.mother_cgroup.take() {
            let _ = cgroup.destroy();
        }
        reap_mother(new_mother_pid);
        finalize_dead_session(state, session_name, exit_code);
        return;
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let _ = FragmentStore::record_restart(session_name, new_cmd_pid, next_count, now);

    state.reactor.send(ReactorCmd::RegisterSession {
        session_name: session_name.to_string(),
        generation,
        pty_master: new_pty_master,
        stderr_reader: respawned.stderr_reader,
        mother_stream: respawned.mother_stream,
        ring_buffer: Arc::clone(ring_buffer),
        healthcheck,
    });
}

/// Final session termination cleanup: notifies any attached client, releases
/// IPAM/cgroup/overlay layer, and marks the fragment Dead in `FragmentStore`.
pub(super) fn finalize_dead_session(
    state: &Arc<DaemonState>,
    session_name: &str,
    final_exit_code: i32,
) {
    let session_opt = {
        let mut session_guard = state.active_sessions.lock().unwrap();
        if let Some(session) = session_guard.get_mut(session_name) {
            session.restarting = false;
            session.exit_code = Some(final_exit_code);
            if let Some(tx) = session.exit_tx.take() {
                let _ = tx.try_send(final_exit_code);
            }
        }
        session_guard.remove(session_name)
    };

    if let Some(mut session) = session_opt {
        if session.service_ip.is_some() {
            state.ipam.lock().unwrap().release(session_name);
        }
        session.mother_writer.take();
        if let Some(cgroup) = session.mother_cgroup.take() {
            let _ = cgroup.destroy();
        }
    }

    let is_checkpointed = FragmentStore::new()
        .load(session_name)
        .ok()
        .flatten()
        .map(|m| m.state == crate::session::SessionState::Checkpointed)
        .unwrap_or(false);
    if !is_checkpointed {
        let _ = FragmentStore::set_dead(session_name, final_exit_code);
    }

    crate::layer::remove(&crate::layer::session_layer_dir(
        &state.config.layers_path,
        session_name,
    ));

}

pub(super) fn run_attached_client_relay(
    state: &Arc<DaemonState>,
    stream: &mut UnixStream,
    session_name: &str,
) -> Result<()> {
    let (exit_tx, exit_rx) = std::sync::mpsc::sync_channel::<i32>(1);
    let (command_pid, already_exited) = {
        let mut session_guard = state.active_sessions.lock().unwrap();
        let Some(s) = session_guard.get_mut(session_name) else {
            if let Ok(Some(meta)) = FragmentStore::load_meta(session_name)
                && let Some(code) = meta.exit_code
            {
                send_response(
                    stream,
                    MessageType::ExecResponse,
                    &ExecResponse {
                        exit_code: code,
                        pid: meta.command_pid,
                        error: None,
                    },
                )?;
                return Ok(());
            }
            anyhow::bail!("Session gone");
        };
        let exited = if s.restarting { None } else { s.exit_code };
        if exited.is_none() {
            s.exit_tx = Some(exit_tx);
        }
        (s.command_pid, exited)
    };
    if let Some(code) = already_exited {
        send_response(
            stream,
            MessageType::ExecResponse,
            &ExecResponse {
                exit_code: code,
                pid: command_pid,
                error: None,
            },
        )?;
        return Ok(());
    }

    loop {
        if !state.running.load(Ordering::SeqCst) {
            break;
        }
        match exit_rx.try_recv() {
            Ok(code) => {
                send_response(
                    stream,
                    MessageType::ExecResponse,
                    &ExecResponse {
                        exit_code: code,
                        pid: command_pid,
                        error: None,
                    },
                )?;
                break;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                let maybe_code = {
                    let session_guard = state.active_sessions.lock().unwrap();
                    session_guard.get(session_name).and_then(|s| s.exit_code)
                }
                .or_else(|| {
                    FragmentStore::load_meta(session_name)
                        .ok()
                        .flatten()
                        .and_then(|m| m.exit_code)
                });
                if let Some(code) = maybe_code {
                    send_response(
                        stream,
                        MessageType::ExecResponse,
                        &ExecResponse {
                            exit_code: code,
                            pid: command_pid,
                            error: None,
                        },
                    )?;
                }
                break;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }

        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        use std::os::unix::io::AsFd;

        let mut pfds = [PollFd::new(stream.as_fd(), PollFlags::POLLIN)];

        let ret = match poll(&mut pfds, PollTimeout::from(100u16)) {
            Ok(n) => n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => break,
        };
        let revents = pfds[0].revents().unwrap_or(PollFlags::empty());

        if ret > 0 && revents.contains(PollFlags::POLLIN) {
            let mut fds = Vec::new();
            match read_message_with_fds(stream, &mut fds) {
                Ok(msg) => match msg.msg_type {
                    MessageType::Resize => {
                        close_fds(&fds);
                        if msg.payload.len() >= 4 {
                            let rows = u16::from_le_bytes([msg.payload[0], msg.payload[1]]);
                            let cols = u16::from_le_bytes([msg.payload[2], msg.payload[3]]);
                            let guard = state.active_sessions.lock().unwrap();
                            if let Some(s) = guard.get(session_name) {
                                let _ =
                                    kernel_rs::tty_set_winsize(s.pty_master.as_raw_fd(), rows, cols);
                                super::handlers::signal_session_process(
                                    s.pidfd.as_ref(),
                                    s.command_pid,
                                    s.command_pid_is_host,
                                    Signal::SIGWINCH,
                                );
                            }
                        }
                    }
                    MessageType::Signal => {
                        close_fds(&fds);
                        if let Some(&signo) = msg.payload.first()
                            && let Ok(sig) = Signal::try_from(signo as i32)
                        {
                            let guard = state.active_sessions.lock().unwrap();
                            if let Some(s) = guard.get(session_name) {
                                super::handlers::signal_session_process(
                                    s.pidfd.as_ref(),
                                    s.command_pid,
                                    s.command_pid_is_host,
                                    sig,
                                );
                            }
                        }
                    }
                    MessageType::Detach => {
                        close_fds(&fds);
                        break;
                    }
                    _ => {
                        close_fds(&fds);
                    }
                },
                Err(_) => {
                    close_fds(&fds);
                    break;
                }
            }
        }

        // Check if relay stream has incoming data from client to master
        {
            let mut session_guard = state.active_sessions.lock().unwrap();
            if let Some(session) = session_guard.get_mut(session_name)
                && let Some(ref mut relay) = session.client_relay
            {
                let mut inbuf = [0u8; 1024];
                match relay.read(&mut inbuf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let _ = nix::unistd::write(session.pty_master.as_fd(), &inbuf[..n]);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => break,
                }
            }
        }

        if ret > 0 && revents.intersects(PollFlags::POLLHUP | PollFlags::POLLERR) {
            break;
        }
    }

    {
        let mut session_guard = state.active_sessions.lock().unwrap();
        if let Some(session) = session_guard.get_mut(session_name) {
            session.is_attached = false;
            session.client_relay = None;
            session.exit_tx = None;
            session.last_detached = Some(Instant::now());
            if session.exit_code.is_none() {
                let _ = FragmentStore::update_state(session_name, SessionState::Detached);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_signal_mother_pid_checks_running_and_exact_pid() {
        let p1 = Pid::from_raw(1234);
        let p2 = Pid::from_raw(5678);

        assert!(should_signal_mother_pid(true, Some(p1), p1));
        assert!(!should_signal_mother_pid(false, Some(p1), p1));
        assert!(!should_signal_mother_pid(true, None, p1));
        assert!(!should_signal_mother_pid(true, Some(p2), p1));
        assert!(!should_signal_mother_pid(
            true,
            Some(Pid::from_raw(0)),
            Pid::from_raw(0)
        ));
    }

    #[test]
    fn should_restart_session_matrix() {
        use crate::healthcheck::{HEALTHY_RESET_SECS, MAX_RESTART_ATTEMPTS, RestartPolicy};

        assert_eq!(
            should_restart_session(RestartPolicy::No, 1, true, false, 0, Duration::from_secs(5)),
            None
        );
        assert_eq!(
            should_restart_session(
                RestartPolicy::OnFailure,
                0,
                true,
                false,
                0,
                Duration::from_secs(5)
            ),
            None
        );
        assert_eq!(
            should_restart_session(
                RestartPolicy::OnFailure,
                1,
                true,
                false,
                0,
                Duration::from_secs(5)
            ),
            Some((Duration::from_secs(1), 1))
        );
        assert_eq!(
            should_restart_session(
                RestartPolicy::Always,
                0,
                true,
                false,
                2,
                Duration::from_secs(5)
            ),
            Some((Duration::from_secs(4), 3))
        );
        // Daemon shutdown or explicit stop suppresses restart
        assert_eq!(
            should_restart_session(
                RestartPolicy::Always,
                1,
                false,
                false,
                0,
                Duration::from_secs(5)
            ),
            None
        );
        assert_eq!(
            should_restart_session(
                RestartPolicy::Always,
                1,
                true,
                true,
                0,
                Duration::from_secs(5)
            ),
            None
        );
        // Max restart cap enforced on short crash loops
        assert_eq!(
            should_restart_session(
                RestartPolicy::Always,
                1,
                true,
                false,
                MAX_RESTART_ATTEMPTS,
                Duration::from_secs(10)
            ),
            None
        );
        // Healthy uptime resets restart counter
        assert_eq!(
            should_restart_session(
                RestartPolicy::Always,
                1,
                true,
                false,
                MAX_RESTART_ATTEMPTS,
                Duration::from_secs(HEALTHY_RESET_SECS + 5)
            ),
            Some((Duration::from_secs(1), 1))
        );
    }

    #[test]
    fn session_log_writer_formats_crlf_chunks_and_trailing_partial() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("logs").join("exp-log.log");
        let mut writer = SessionLogWriter::open(&path);
        writer.write_chunk(b"out-line\r\nerr-");
        writer.write_chunk(b"line\r\nEND");
        writer.flush_remaining();

        let content = std::fs::read_to_string(&path).unwrap();
        let stripped: Vec<String> = content
            .lines()
            .map(crate::io_utils::strip_timestamp)
            .collect();
        assert_eq!(stripped, vec!["out-line", "err-line", "END"]);
    }
}
