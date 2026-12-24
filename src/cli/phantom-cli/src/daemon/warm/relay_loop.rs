//! Attached PTY drainer, mother waiter, and client relay loops.

use super::*;

pub(super) fn pty_drainer_loop(
    state: Arc<DaemonState>,
    session_name: String,
    pty_master: Arc<OwnedFd>,
    ring_buffer: Arc<Mutex<RingBuffer>>,
) {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use std::os::unix::io::AsFd;

    let mut buf = [0u8; 4096];
    loop {
        if !state.running.load(Ordering::SeqCst) {
            break;
        }
        let mut pfds = [PollFd::new(pty_master.as_fd(), PollFlags::POLLIN)];
        let ret = match poll(&mut pfds, PollTimeout::from(100u16)) {
            Ok(n) => n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => break,
        };

        {
            let session_guard = state.active_sessions.lock().unwrap();
            if !session_guard.contains_key(&session_name) {
                break;
            }
        }

        if ret > 0
            && pfds[0]
                .revents()
                .is_some_and(|r| r.contains(PollFlags::POLLIN))
        {
            let mut eof = false;
            loop {
                match nix::unistd::read(pty_master.as_ref(), &mut buf) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        let data = &buf[..n];
                        ring_buffer.lock().unwrap().push(data);

                        let mut session_guard = state.active_sessions.lock().unwrap();
                        if let Some(session) = session_guard.get_mut(&session_name)
                            && let Some(ref mut relay) = session.client_relay
                        {
                            let _ = relay.write_all(data);
                        }
                    }
                    Err(nix::errno::Errno::EAGAIN) => break,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(nix::errno::Errno::EIO) => {
                        eof = true;
                        break;
                    }
                    Err(_) => break,
                }
            }
            if eof {
                break;
            }
        }

        if ret > 0
            && pfds[0]
                .revents()
                .is_some_and(|r| r.intersects(PollFlags::POLLHUP | PollFlags::POLLERR))
        {
            break;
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
pub(super) fn should_restart_session(
    policy: crate::healthcheck::RestartPolicy,
    exit_code: i32,
    daemon_running: bool,
) -> Option<Duration> {
    if policy.should_restart(exit_code, !daemon_running) {
        Some(Duration::from_secs(1))
    } else {
        None
    }
}

/// Pure decision helper preventing stale healthcheck SIGTERM signals if the
/// daemon is shutting down or the session entry was removed/replaced.
pub(super) fn should_signal_mother_pid(
    daemon_running: bool,
    current_mother_pid: Option<Pid>,
    expected_mother_pid: Pid,
) -> bool {
    daemon_running && current_mother_pid == Some(expected_mother_pid)
}

/// Dispatch a healthcheck probe inside the target session's sandboxed mother
/// via `MessageType::SessionExec` (never executing on the host).
fn run_sandboxed_session_probe(
    state: &Arc<DaemonState>,
    session_name: &str,
    test: &[String],
    timeout: Duration,
) -> bool {
    let Some((prog, args)) = crate::healthcheck::split_probe_command(test) else {
        return false;
    };

    let (writer, pending, req_id) = {
        let sessions = state.active_sessions.lock().unwrap();
        let Some(session) = sessions.get(session_name) else {
            return false;
        };
        let Some(ref writer) = session.mother_writer else {
            return false;
        };
        let req_id = session.session_exec_next_id.fetch_add(1, Ordering::Relaxed);
        (
            Arc::clone(writer),
            Arc::clone(&session.session_exec_pending),
            req_id,
        )
    };

    let (tx, rx) = std::sync::mpsc::sync_channel::<ExecResponse>(1);
    pending.lock().unwrap().insert(req_id, tx);

    let request = ExecRequest {
        command: prog.to_string(),
        args: args.to_vec(),
        env: std::collections::HashMap::new(),
        cwd: None,
        hardware_profile: None,
        session: Some(session_name.to_string()),
        freeze_after: None,
        detach: false,
    };
    let Ok(mut tagged_payload) = serialize_exec_request(&request) else {
        pending.lock().unwrap().remove(&req_id);
        return false;
    };
    tagged_payload.extend_from_slice(&req_id.to_le_bytes());

    let send_res = {
        let guard = writer.lock().unwrap();
        write_message_with_fds(
            &guard,
            &Message::new(MessageType::SessionExec, tagged_payload),
            &[],
        )
    };
    if send_res.is_err() {
        pending.lock().unwrap().remove(&req_id);
        return false;
    }

    match rx.recv_timeout(timeout) {
        Ok(resp) => resp.exit_code == 0 && resp.error.is_none(),
        Err(_) => {
            pending.lock().unwrap().remove(&req_id);
            false
        }
    }
}

/// Active healthcheck supervisor thread for a running session.
///
/// Checks both host PID liveness (when available) and the configured probe
/// command inside the session's sandboxed mother via `SessionExec`. After
/// `retries` consecutive failures, signals the session mother with SIGTERM.
pub(super) fn session_healthcheck_loop(
    state: Arc<DaemonState>,
    session_name: String,
    cfg: crate::healthcheck::HealthcheckConfig,
) {
    let interval = Duration::from_secs(cfg.interval_secs.max(1));
    let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
    let threshold = cfg.retries.max(1);
    let mut consecutive_failures: u32 = 0;

    loop {
        let mut waited = Duration::ZERO;
        let step = Duration::from_millis(250);
        while waited < interval {
            if !state.running.load(Ordering::SeqCst) {
                return;
            }
            let alive = state
                .active_sessions
                .lock()
                .unwrap()
                .contains_key(&session_name);
            if !alive {
                return;
            }
            let sleep_for = (interval - waited).min(step);
            std::thread::sleep(sleep_for);
            waited += sleep_for;
        }

        let (command_pid, command_pid_is_host, mother_pid, is_frozen) = {
            let guard = state.active_sessions.lock().unwrap();
            let Some(session) = guard.get(&session_name) else {
                return;
            };
            (
                session.command_pid,
                session.command_pid_is_host,
                session.mother_pid,
                session.is_frozen,
            )
        };
        if is_frozen {
            continue;
        }

        let pid_ok = !command_pid_is_host || crate::healthcheck::is_pid_alive(command_pid);
        let probe_ok =
            pid_ok && run_sandboxed_session_probe(&state, &session_name, &cfg.test, timeout);

        if probe_ok {
            consecutive_failures = 0;
        } else {
            consecutive_failures = consecutive_failures.saturating_add(1);
            log::warn!(
                "session '{}' healthcheck failed ({}/{})",
                session_name,
                consecutive_failures,
                threshold
            );
            if consecutive_failures >= threshold {
                let guard = state.active_sessions.lock().unwrap();
                let current_mother_pid = guard.get(&session_name).map(|s| s.mother_pid);
                let daemon_running = state.running.load(Ordering::SeqCst);
                if should_signal_mother_pid(daemon_running, current_mother_pid, mother_pid) {
                    log::warn!(
                        "session '{}' exceeded healthcheck retry threshold; signaling mother {:?}",
                        session_name,
                        mother_pid
                    );
                    let _ = kill(mother_pid, Signal::SIGTERM);
                } else {
                    log::debug!(
                        "session '{}' healthcheck skipped stale SIGTERM for mother {:?} (running={}, current={:?})",
                        session_name,
                        mother_pid,
                        daemon_running,
                        current_mother_pid
                    );
                }
                return;
            }
        }
    }
}

pub(super) fn mother_waiter_loop(
    state: Arc<DaemonState>,
    session_name: String,
    mut mother_stream: UnixStream,
) {
    let pending_map = state
        .active_sessions
        .lock()
        .unwrap()
        .get(&session_name)
        .map(|s| Arc::clone(&s.session_exec_pending));

    let final_resp = loop {
        match read_message(&mut mother_stream) {
            Ok(msg) => match parse_exec_response_with_id(&msg.payload) {
                Ok((resp, Some(req_id))) => {
                    if let Some(ref map) = pending_map
                        && let Some(tx) = map.lock().unwrap().remove(&req_id)
                    {
                        let _ = tx.try_send(resp);
                    } else {
                        log::warn!(
                            "session '{}' received stale/unmatched SessionExec response for req_id={}; ignoring",
                            session_name,
                            req_id
                        );
                    }
                    continue;
                }
                Ok((resp, None)) => break Some(resp),
                Err(_) => break None,
            },
            Err(_) => break None,
        }
    };

    // Fail any in-flight sibling SessionExec callers if the mother exited.
    if let Some(ref map) = pending_map {
        map.lock().unwrap().clear();
    }

    let exit_code = final_resp.map(|r| r.exit_code).unwrap_or(127);

    let session_opt = {
        let mut session_guard = state.active_sessions.lock().unwrap();
        if let Some(session) = session_guard.get_mut(&session_name) {
            session.exit_code = Some(exit_code);
            if let Some(tx) = session.exit_tx.take() {
                let _ = tx.try_send(exit_code);
            }
        }
        session_guard.remove(&session_name)
    };

    // The mother holds this session's overlay mount. Close the protocol
    // channel, then reap it: the layer below cannot be deleted while the
    // mount still pins its work directory.
    // Shut down both directions before dropping so the mother sees EOF immediately
    // even if a cloned writer FD is still being released on another thread.
    let _ = mother_stream.shutdown(std::net::Shutdown::Both);
    drop(mother_stream);
    if let Some(mut session) = session_opt {
        session.mother_writer.take();
        if let Some(cgroup) = session.mother_cgroup.take() {
            let _ = cgroup.destroy();
        }
        reap_mother(session.mother_pid);
    }

    if let Ok(Some(meta)) = SessionStore::load_meta(&session_name)
        && should_restart_session(
            meta.restart_policy,
            exit_code,
            state.running.load(Ordering::SeqCst),
        )
        .is_some()
    {
        log::warn!(
            "session '{}' exited with {} under restart policy {:?}, but automatic session restart supervision is not yet implemented; marking session dead",
            session_name,
            exit_code,
            meta.restart_policy
        );
    }

    let _ = SessionStore::set_dead(&session_name, exit_code);

    // The command is gone, so is the reason to keep its writable layer. The
    // namespace that held the mount died with the mother; only host files
    // remain and they belong to nobody now.
    crate::layer::remove(&crate::layer::session_layer_dir(
        &state.config.layers_path,
        &session_name,
    ));

    let pool_path = crate::fragment_pool::pool_dir(&state.config.image);
    if let Ok(mut pool) = crate::fragment_pool::FragmentPool::load_from_path(&pool_path) {
        let _ = pool.release_session_pid(std::process::id(), &session_name);
    }
}

pub(super) fn run_attached_client_relay(
    state: &Arc<DaemonState>,
    stream: &mut UnixStream,
    session_name: &str,
) -> Result<()> {
    let (exit_tx, exit_rx) = std::sync::mpsc::sync_channel::<i32>(1);
    let (pty_master, command_pid, command_pid_is_host, already_exited) = {
        let mut session_guard = state.active_sessions.lock().unwrap();
        let Some(s) = session_guard.get_mut(session_name) else {
            if let Ok(Some(meta)) = SessionStore::load_meta(session_name)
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
        let exited = s.exit_code;
        if exited.is_none() {
            s.exit_tx = Some(exit_tx);
        }
        (
            Arc::clone(&s.pty_master),
            s.command_pid,
            s.command_pid_is_host,
            exited,
        )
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
    let master_fd = pty_master.as_raw_fd();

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
                    SessionStore::load_meta(session_name)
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
                            let _ = kernel_rs::tty_set_winsize(master_fd, rows, cols);
                            if command_pid_is_host && command_pid > 0 {
                                let _ = kill(Pid::from_raw(command_pid as i32), Signal::SIGWINCH);
                            }
                        }
                    }
                    MessageType::Signal => {
                        close_fds(&fds);
                        if let Some(&signo) = msg.payload.first()
                            && command_pid_is_host
                            && command_pid > 0
                            && let Ok(sig) = Signal::try_from(signo as i32)
                        {
                            let _ = kill(Pid::from_raw(command_pid as i32), sig);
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
                        let _ = nix::unistd::write(
                            unsafe { std::os::fd::BorrowedFd::borrow_raw(master_fd) },
                            &inbuf[..n],
                        );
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
                let _ = SessionStore::update_state(session_name, SessionState::Detached);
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
    }
}
