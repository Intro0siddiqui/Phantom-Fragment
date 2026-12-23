//! Unix socket RPC handlers, command execution, and attached PTY relay loop.

use super::*;

pub(super) fn handle_client(state: &Arc<DaemonState>, stream: &mut UnixStream) -> Result<()> {
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();

    #[cfg(unix)]
    {
        use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
        use nix::unistd::getuid;
        let cred =
            getsockopt(&*stream, PeerCredentials).context("Failed to get peer credentials")?;
        let current_uid = getuid().as_raw();
        if cred.uid() != current_uid && cred.uid() != 0 {
            anyhow::bail!(
                "Connection rejected: peer UID {} does not match current UID {} (expected same user or root)",
                cred.uid(),
                current_uid
            );
        }
    }

    let mut fds: Vec<RawFd> = Vec::new();
    let msg = read_message_with_fds(stream, &mut fds)?;

    match msg.msg_type {
        MessageType::Exec => handle_exec(state, stream, &msg.payload, &fds),
        MessageType::Attach => {
            close_fds(&fds);
            handle_attach(state, stream, &msg.payload)
        }
        MessageType::Detach => {
            close_fds(&fds);
            handle_detach(state, stream, &msg.payload)
        }
        MessageType::SessionList => {
            close_fds(&fds);
            handle_session_list(state, stream)
        }
        MessageType::Signal => {
            close_fds(&fds);
            handle_signal(state, stream, &msg.payload)
        }
        MessageType::Freeze => {
            close_fds(&fds);
            handle_freeze(state, stream, &msg.payload)
        }
        MessageType::Unfreeze => {
            close_fds(&fds);
            handle_unfreeze(state, stream, &msg.payload)
        }
        MessageType::HealthCheck => {
            close_fds(&fds);
            handle_health_check(state, stream)
        }
        MessageType::GetMetrics => {
            close_fds(&fds);
            handle_get_metrics(state, stream)
        }
        MessageType::Shutdown => {
            close_fds(&fds);
            state.running.store(false, Ordering::SeqCst);
            send_response(
                stream,
                MessageType::ExecResponse,
                &ExecResponse {
                    exit_code: 0,
                    pid: 0,
                    error: None,
                },
            )
        }
        _ => {
            close_fds(&fds);
            let error = format!("Unknown message type: {:?}", msg.msg_type);
            send_error(stream, &error)
        }
    }
}

fn handle_exec(
    state: &Arc<DaemonState>,
    stream: &mut UnixStream,
    payload: &[u8],
    fds: &[RawFd],
) -> Result<()> {
    let start = Instant::now();
    let request = parse_exec_request(payload)?;

    if let Some(ref session_name) = request.session {
        close_fds(fds);
        handle_session_exec(state, stream, &request, session_name)
    } else {
        let (response, success) = match execute_command(state, &request, fds, stream) {
            Ok(response) => (response, true),
            Err(e) => {
                let response = ExecResponse {
                    exit_code: 127,
                    pid: 0,
                    error: Some(e.to_string()),
                };
                (response, false)
            }
        };

        let latency_ms = start.elapsed().as_millis() as u64;
        state.record_request(latency_ms, success);
        close_fds(fds);
        send_response(stream, MessageType::ExecResponse, &response)
    }
}

fn extract_host_pid_from_pidfd(pidfd: RawFd) -> Option<u32> {
    let path = format!("/proc/self/fdinfo/{}", pidfd);
    let content = std::fs::read_to_string(path).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Pid:\t") {
            return rest.trim().parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix("Pid:") {
            return rest.trim().parse::<u32>().ok();
        }
    }
    None
}

fn handle_session_exec(
    state: &Arc<DaemonState>,
    stream: &mut UnixStream,
    request: &ExecRequest,
    session_name: &str,
) -> Result<()> {
    SessionStore::validate_name(session_name)?;

    {
        let sessions = state.active_sessions.lock().unwrap();
        if sessions.len() >= state.config.max_sessions {
            anyhow::bail!(
                "Daemon active session capacity reached (max {})",
                state.config.max_sessions
            );
        }
        if sessions.contains_key(session_name) {
            anyhow::bail!("Session '{}' already exists and is active", session_name);
        }
    }

    if let Ok(Some(existing)) = SessionStore::load_meta(session_name)
        && crate::session::session_is_alive(&existing)
    {
        anyhow::bail!("Session '{}' already exists and is active", session_name);
    }

    let pty =
        crate::daemon::pty::PtySession::open_raw(None).context("Failed to allocate daemon PTY")?;
    let (master_fd, slave_fd) = pty.into_raw_parts();

    struct FdGuard(Option<RawFd>);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            if let Some(fd) = self.0.take()
                && fd >= 0
            {
                let _ = nix::unistd::close(fd);
            }
        }
    }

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

    let pty_master = Arc::new(unsafe { OwnedFd::from_raw_fd(master_fd) });
    let slave_guard = FdGuard(Some(slave_fd));

    if let Ok(flags) = nix::fcntl::fcntl(&pty_master, nix::fcntl::FcntlArg::F_GETFL) {
        let mut oflags = nix::fcntl::OFlag::from_bits_truncate(flags);
        oflags.insert(nix::fcntl::OFlag::O_NONBLOCK);
        let _ = nix::fcntl::fcntl(&pty_master, nix::fcntl::FcntlArg::F_SETFL(oflags));
    }

    let chroot_cwd = validate_and_translate_cwd(&state.config, request.cwd.as_deref())?;
    validate_command_in_rootfs(&state.config, &request.command)?;

    let mut mother_request = request.clone();
    mother_request.env.remove(PROFILE_ENV);
    mother_request
        .env
        .insert("PHANTOM_WARM".to_string(), "1".to_string());
    mother_request
        .env
        .insert("PHANTOM_DAEMON_ID".to_string(), state.daemon_id.to_string());
    let rootfs_str = state.config.rootfs_path.to_string_lossy();
    if !rootfs_str.is_empty() && rootfs_str != "/" {
        mother_request
            .env
            .insert("PHANTOM_ROOTFS".to_string(), rootfs_str.into_owned());
    }
    mother_request.cwd = Some(chroot_cwd);

    let payload = serialize_exec_request(&mother_request)?;

    let session_cgroup_name = format!("phantom_warm_mother_{}_{}", state.daemon_id, session_name);
    // A session keeps its writable layer on disk so files survive detach,
    // attach and pause. Anything left by a crashed session is discarded first:
    // the store says the session is dead, so its layer is garbage.
    let session_layer = crate::layer::session_layer_dir(&state.config.layers_path, session_name);
    crate::layer::remove(&session_layer);
    let (mother_pid, mother_stream, mother_cgroup) = spawn_mother_process(
        &state.config,
        &session_cgroup_name,
        None,
        Some((session_layer, LayerKind::Disk)),
    )?;
    let mut mother_guard = MotherGuard {
        pid: Some(mother_pid),
        cgroup: mother_cgroup,
    };

    write_message_with_fds(
        &mother_stream,
        &Message::new(MessageType::Exec, payload),
        &[slave_fd, slave_fd, slave_fd],
    )
    .context("Failed to send request to warm mother")?;

    drop(slave_guard);

    let mut started_fds = FdVecGuard(Vec::new());
    let started_msg = read_message_with_fds(&mother_stream, &mut started_fds.0)
        .context("Failed to read start confirmation from mother")?;
    let started_resp = parse_exec_response(&started_msg.payload)?;
    let (command_pid, command_pid_is_host) = if let Some(&pfd) = started_fds.0.first() {
        let host_pid = extract_host_pid_from_pidfd(pfd);
        drop(started_fds);
        match host_pid {
            Some(pid) => (pid, true),
            None => (started_resp.pid, false),
        }
    } else {
        drop(started_fds);
        (started_resp.pid, false)
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let meta = SessionMeta {
        name: session_name.to_string(),
        image: state.config.image.clone(),
        profile: Some(state.config.security_profile.clone()),
        daemon_pid: std::process::id(),
        command_pid,
        socket: state.config.socket_path.clone(),
        pty: true,
        state: if request.detach {
            SessionState::Detached
        } else {
            SessionState::Running
        },
        created_at: now,
        last_attached: now,
        exit_code: None,
        freeze_after: request.freeze_after,
        checkpoint_dir: None,
    };
    let ring_buffer = Arc::new(Mutex::new(RingBuffer::new(RING_BUFFER_CAPACITY)));
    let (client_relay_daemon, client_relay_client) = if !request.detach {
        let (d, c) = UnixStream::pair()?;
        d.set_nonblocking(true)?;
        c.set_nonblocking(true)?;
        (Some(d), Some(c))
    } else {
        (None, None)
    };

    let mother_cgroup = mother_guard.cgroup.take();
    let mut active = ActiveSession {
        name: session_name.to_string(),
        command_pid,
        command_pid_is_host,
        mother_pid,
        mother_cgroup,
        pty_master: Arc::clone(&pty_master),
        ring_buffer: Arc::clone(&ring_buffer),
        is_attached: !request.detach,
        freeze_after: request.freeze_after,
        last_detached: if request.detach {
            Some(Instant::now())
        } else {
            None
        },
        exit_code: None,
        image: state.config.image.clone(),
        profile: Some(state.config.security_profile.clone()),
        is_frozen: false,
        client_relay: client_relay_daemon,
        exit_tx: None,
    };

    {
        let mut sessions = state.active_sessions.lock().unwrap();
        if sessions.len() >= state.config.max_sessions {
            mother_guard.cgroup = active.mother_cgroup.take();
            drop(sessions);
            drop(mother_guard);
            crate::layer::remove(&crate::layer::session_layer_dir(
                &state.config.layers_path,
                session_name,
            ));
            anyhow::bail!(
                "Daemon active session capacity reached (max {})",
                state.config.max_sessions
            );
        }
        if sessions.contains_key(session_name) {
            mother_guard.cgroup = active.mother_cgroup.take();
            drop(sessions);
            drop(mother_guard);
            anyhow::bail!("Session '{}' already exists and is active", session_name);
        }
        sessions.insert(session_name.to_string(), active);
    }

    if let Err(e) = SessionStore::create(meta) {
        let removed = state.active_sessions.lock().unwrap().remove(session_name);
        if let Some(mut s) = removed {
            mother_guard.cgroup = s.mother_cgroup.take();
        }
        drop(mother_guard);
        crate::layer::remove(&crate::layer::session_layer_dir(
            &state.config.layers_path,
            session_name,
        ));
        return Err(e);
    }

    // Ownership of mother_pid and mother_cgroup has moved into active_sessions.
    // pty_master is ref-counted via Arc<OwnedFd> and closes only after all
    // holders (active_sessions, drainer, attached relay) drop their clones.
    mother_guard.pid = None;

    let state_drain = Arc::clone(state);
    let rb_drain = Arc::clone(&ring_buffer);
    let drain_name = session_name.to_string();
    let drain_master = Arc::clone(&pty_master);
    std::thread::spawn(move || {
        pty_drainer_loop(state_drain, drain_name, drain_master, rb_drain);
    });

    let state_waiter = Arc::clone(state);
    let waiter_name = session_name.to_string();
    std::thread::spawn(move || {
        mother_waiter_loop(state_waiter, waiter_name, mother_stream);
    });

    if request.detach {
        send_response(
            stream,
            MessageType::ExecResponse,
            &ExecResponse {
                exit_code: 0,
                pid: command_pid,
                error: None,
            },
        )?;
        Ok(())
    } else {
        let relay_client = client_relay_client.unwrap();
        let ack = Message::new(MessageType::Attach, vec![]);
        if let Err(e) = write_message_with_fds(stream, &ack, &[relay_client.as_raw_fd()]) {
            let mut session_guard = state.active_sessions.lock().unwrap();
            if let Some(session) = session_guard.get_mut(session_name) {
                session.is_attached = false;
                session.client_relay = None;
                session.last_detached = Some(Instant::now());
            }
            return Err(e);
        }
        drop(relay_client);

        run_attached_client_relay(state, stream, session_name)
    }
}

fn execute_command(
    state: &Arc<DaemonState>,
    request: &ExecRequest,
    stdio: &[RawFd],
    client: &UnixStream,
) -> Result<ExecResponse> {
    if !is_safe_command(&request.command) {
        anyhow::bail!("Invalid command: contains unsafe characters");
    }

    let profile_name = request
        .env
        .get(PROFILE_ENV)
        .map(String::as_str)
        .unwrap_or(state.config.security_profile.as_str());
    if profile_name != state.config.security_profile {
        anyhow::bail!(
            "{} warm pool '{}' is bound to profile '{}' but request asked for '{}'",
            PROFILE_MISMATCH_MARKER,
            state.config.mother_name,
            state.config.security_profile,
            profile_name
        );
    }

    let chroot_cwd = validate_and_translate_cwd(&state.config, request.cwd.as_deref())?;
    validate_command_in_rootfs(&state.config, &request.command)?;

    let mut mother_request = request.clone();
    mother_request.env.remove(PROFILE_ENV);
    mother_request
        .env
        .insert("PHANTOM_WARM".to_string(), "1".to_string());
    mother_request
        .env
        .insert("PHANTOM_DAEMON_ID".to_string(), state.daemon_id.to_string());
    let rootfs_str = state.config.rootfs_path.to_string_lossy();
    if !rootfs_str.is_empty() && rootfs_str != "/" {
        mother_request
            .env
            .insert("PHANTOM_ROOTFS".to_string(), rootfs_str.into_owned());
    }
    mother_request.cwd = Some(chroot_cwd);

    let mut payload = serialize_exec_request(&mother_request)?;
    let req_id = state.mother_next_req_id.fetch_add(1, Ordering::Relaxed);
    payload.extend_from_slice(&req_id.to_le_bytes());

    let wake_fd = Arc::new(OwnedFd::from(
        nix::sys::eventfd::EventFd::from_value_and_flags(
            0,
            nix::sys::eventfd::EfdFlags::EFD_NONBLOCK | nix::sys::eventfd::EfdFlags::EFD_CLOEXEC,
        )
        .context("Failed to create waiter eventfd")?,
    ));
    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Message>>(1);

    struct PendingGuard<'a> {
        pending: &'a Arc<Mutex<MotherPendingMap>>,
        req_id: u64,
        armed: bool,
    }
    impl Drop for PendingGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                self.pending.lock().unwrap().remove(&self.req_id);
            }
        }
    }

    state.mother_pending.lock().unwrap().insert(
        req_id,
        MotherWaiter {
            tx,
            wake_fd: Arc::clone(&wake_fd),
        },
    );
    let mut pending_guard = PendingGuard {
        pending: &state.mother_pending,
        req_id,
        armed: true,
    };

    // Only hold the writer lock for the duration of sendmsg, never while
    // waiting for the child process to run or exit.
    {
        let mother_guard = state.mother_writer.lock().unwrap();
        let mother_stream = mother_guard
            .as_ref()
            .context("warm mother is not running")?;
        write_message_with_fds(
            mother_stream,
            &Message::new(MessageType::Exec, payload),
            stdio,
        )
        .context("Failed to send request to warm mother")?;
    }

    let response = await_mother_response_pipelined(
        req_id,
        rx,
        wake_fd.as_ref(),
        &state.mother_writer,
        &state.mother_pending,
        client,
    )
    .context("Failed to read response from warm mother")?;
    pending_guard.armed = false;

    if !matches!(
        response.msg_type,
        MessageType::ExecResponse | MessageType::Error
    ) {
        anyhow::bail!(
            "Unexpected response type from warm mother: {:?}",
            response.msg_type
        );
    }

    parse_exec_response(&response.payload)
}

fn pty_drainer_loop(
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
fn reap_mother(mother: Pid) {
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

fn mother_waiter_loop(
    state: Arc<DaemonState>,
    session_name: String,
    mut mother_stream: UnixStream,
) {
    let final_resp = match read_message(&mut mother_stream) {
        Ok(msg) => parse_exec_response(&msg.payload).ok(),
        Err(_) => None,
    };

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
    drop(mother_stream);
    if let Some(session) = session_opt {
        if let Some(cgroup) = session.mother_cgroup {
            let _ = cgroup.destroy();
        }
        reap_mother(session.mother_pid);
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

fn run_attached_client_relay(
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

fn handle_attach(state: &Arc<DaemonState>, stream: &mut UnixStream, payload: &[u8]) -> Result<()> {
    let session_name = String::from_utf8_lossy(payload).trim().to_string();

    let (_master_fd, _command_pid, ring_buffer) = {
        let mut session_guard = state.active_sessions.lock().unwrap();
        let session = match session_guard.get_mut(&session_name) {
            Some(s) if s.exit_code.is_none() => s,
            _ => {
                if let Ok(Some(dead_meta)) = SessionStore::load_meta(&session_name)
                    && (dead_meta.state == SessionState::Dead || dead_meta.exit_code.is_some())
                {
                    let exit_code = dead_meta.exit_code.unwrap_or(0);
                    let pid = dead_meta.command_pid;
                    let _ = SessionStore::delete_session(&session_name);
                    crate::layer::remove(&crate::layer::session_layer_dir(
                        &state.config.layers_path,
                        &session_name,
                    ));
                    session_guard.remove(&session_name);
                    send_response(
                        stream,
                        MessageType::ExecResponse,
                        &ExecResponse {
                            exit_code,
                            pid,
                            error: None,
                        },
                    )?;
                    return Ok(());
                }
                session_guard.remove(&session_name);
                send_error(stream, "session not found")?;
                return Ok(());
            }
        };

        if session.is_attached {
            send_error(stream, "session busy")?;
            return Ok(());
        }

        if session.is_frozen {
            if let Some(ref cg) = session.mother_cgroup {
                cg.unfreeze()
                    .map_err(|e| anyhow::anyhow!("failed to unfreeze cgroup: {:?}", e))?;
            }
            session.is_frozen = false;
        }

        session.is_attached = true;
        session.last_detached = None;

        (
            Arc::clone(&session.pty_master),
            session.command_pid,
            Arc::clone(&session.ring_buffer),
        )
    };

    let _ = SessionStore::new().update(&session_name, |m| {
        m.state = SessionState::Running;
        m.last_attached = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
    });

    let (relay_daemon, relay_client) = UnixStream::pair()?;
    relay_daemon.set_nonblocking(true)?;
    relay_client.set_nonblocking(true)?;

    let buffered = ring_buffer.lock().unwrap().to_vec();
    if !buffered.is_empty() {
        let _ = (&relay_daemon).write_all(&buffered);
    }

    {
        let mut session_guard = state.active_sessions.lock().unwrap();
        if let Some(session) = session_guard.get_mut(&session_name) {
            session.client_relay = Some(relay_daemon);
        }
    }

    let ack = Message::new(MessageType::Attach, vec![]);
    if let Err(e) = write_message_with_fds(stream, &ack, &[relay_client.as_raw_fd()]) {
        let mut session_guard = state.active_sessions.lock().unwrap();
        if let Some(session) = session_guard.get_mut(&session_name) {
            session.is_attached = false;
            session.client_relay = None;
            session.last_detached = Some(Instant::now());
        }
        return Err(e);
    }
    drop(relay_client);

    run_attached_client_relay(state, stream, &session_name)
}

fn handle_detach(state: &Arc<DaemonState>, stream: &mut UnixStream, payload: &[u8]) -> Result<()> {
    let target_name = String::from_utf8_lossy(payload).trim().to_string();
    let mut session_guard = state.active_sessions.lock().unwrap();
    let session = if !target_name.is_empty() {
        session_guard.get_mut(&target_name)
    } else {
        session_guard.values_mut().next()
    };
    if let Some(session) = session {
        session.is_attached = false;
        session.client_relay = None;
        session.last_detached = Some(Instant::now());
        let _ = SessionStore::update_state(&session.name, SessionState::Detached);
    }
    send_response(
        stream,
        MessageType::ExecResponse,
        &ExecResponse {
            exit_code: 0,
            pid: 0,
            error: None,
        },
    )
}

fn handle_session_list(state: &Arc<DaemonState>, stream: &mut UnixStream) -> Result<()> {
    let session_guard = state.active_sessions.lock().unwrap();
    let names: Vec<String> = session_guard.keys().cloned().collect();
    let payload = serde_json::to_vec(&names).unwrap_or_default();
    let msg = Message::new(MessageType::SessionListResponse, payload);
    write_message(stream, &msg)
}

fn handle_signal(state: &Arc<DaemonState>, stream: &mut UnixStream, payload: &[u8]) -> Result<()> {
    if payload.is_empty() {
        return send_error(stream, "empty signal payload");
    }
    let signo = payload[0] as i32;
    let target_name = if payload.len() > 1 {
        String::from_utf8_lossy(&payload[1..]).trim().to_string()
    } else {
        String::new()
    };

    let session_guard = state.active_sessions.lock().unwrap();
    let session = if !target_name.is_empty() {
        session_guard.get(&target_name)
    } else {
        session_guard.values().next()
    };
    if let Some(session) = session {
        if !session.command_pid_is_host || session.command_pid == 0 {
            return send_error(
                stream,
                "cannot safely signal session: host PID unavailable (no pidfd)",
            );
        }
        if let Ok(sig) = Signal::try_from(signo) {
            let _ = kill(Pid::from_raw(session.command_pid as i32), sig);
        }
        return send_response(
            stream,
            MessageType::ExecResponse,
            &ExecResponse {
                exit_code: 0,
                pid: session.command_pid,
                error: None,
            },
        );
    }
    send_error(stream, "no active session to signal")
}

fn handle_freeze(state: &Arc<DaemonState>, stream: &mut UnixStream, payload: &[u8]) -> Result<()> {
    let target_name = String::from_utf8_lossy(payload).trim().to_string();
    let mut sessions_guard = state.active_sessions.lock().unwrap();

    let session = if !target_name.is_empty() {
        match sessions_guard.get_mut(&target_name) {
            Some(s) => s,
            None => return send_error(stream, &format!("session '{}' not found", target_name)),
        }
    } else if sessions_guard.len() == 1 {
        sessions_guard.values_mut().next().unwrap()
    } else if sessions_guard.is_empty() {
        return send_error(stream, "no active session to freeze");
    } else {
        return send_error(stream, "multiple active sessions: specify session name");
    };

    if session.is_attached {
        return send_error(stream, "cannot pause attached session: detach first");
    }
    if session.is_frozen {
        return send_response(
            stream,
            MessageType::ExecResponse,
            &ExecResponse {
                exit_code: 0,
                pid: session.command_pid,
                error: None,
            },
        );
    }
    if let Some(ref cg) = session.mother_cgroup {
        match cg.freeze() {
            Ok(()) => {
                if !cg.is_frozen().unwrap_or(false) {
                    return send_error(
                        stream,
                        "freeze controller rejected freeze: cgroup.freeze is not 1",
                    );
                }
                session.is_frozen = true;
                let _ = SessionStore::update_state(&session.name, SessionState::Frozen);
                send_response(
                    stream,
                    MessageType::ExecResponse,
                    &ExecResponse {
                        exit_code: 0,
                        pid: session.command_pid,
                        error: None,
                    },
                )
            }
            Err(e) => send_error(stream, &format!("failed to freeze cgroup: {:?}", e)),
        }
    } else {
        send_error(stream, "no cgroup delegated for session")
    }
}

fn handle_unfreeze(
    state: &Arc<DaemonState>,
    stream: &mut UnixStream,
    payload: &[u8],
) -> Result<()> {
    let target_name = String::from_utf8_lossy(payload).trim().to_string();
    let mut sessions_guard = state.active_sessions.lock().unwrap();

    let session = if !target_name.is_empty() {
        match sessions_guard.get_mut(&target_name) {
            Some(s) => s,
            None => return send_error(stream, &format!("session '{}' not found", target_name)),
        }
    } else if sessions_guard.len() == 1 {
        sessions_guard.values_mut().next().unwrap()
    } else if sessions_guard.is_empty() {
        return send_error(stream, "no active session to unfreeze");
    } else {
        return send_error(stream, "multiple active sessions: specify session name");
    };

    if !session.is_frozen {
        return send_response(
            stream,
            MessageType::ExecResponse,
            &ExecResponse {
                exit_code: 0,
                pid: session.command_pid,
                error: None,
            },
        );
    }
    if let Some(ref cg) = session.mother_cgroup {
        match cg.unfreeze() {
            Ok(()) => {
                if cg.is_frozen().unwrap_or(false) {
                    return send_error(
                        stream,
                        "freeze controller rejected unfreeze: cgroup.freeze is still 1",
                    );
                }
                session.is_frozen = false;
                let target_state = if session.is_attached {
                    SessionState::Running
                } else {
                    SessionState::Detached
                };
                let _ = SessionStore::update_state(&session.name, target_state);
                send_response(
                    stream,
                    MessageType::ExecResponse,
                    &ExecResponse {
                        exit_code: 0,
                        pid: session.command_pid,
                        error: None,
                    },
                )
            }
            Err(e) => send_error(stream, &format!("failed to unfreeze cgroup: {:?}", e)),
        }
    } else {
        send_error(stream, "no cgroup delegated for session")
    }
}

fn handle_health_check(state: &Arc<DaemonState>, stream: &mut UnixStream) -> Result<()> {
    let response = format!(
        "OK pid={} children={}",
        std::process::id(),
        state.children.lock().unwrap().len()
    );
    let msg = Message::new(MessageType::HealthResponse, response.into_bytes());
    let data = msg.serialize()?;
    stream.write_all(&data)?;
    Ok(())
}

fn handle_get_metrics(state: &Arc<DaemonState>, stream: &mut UnixStream) -> Result<()> {
    let health = state.get_health_status();
    let prometheus = state.export_prometheus_metrics();

    let response = MetricsResponse {
        uptime_secs: health.uptime_secs,
        total_requests: health.total_requests,
        failed_requests: health.failed_requests,
        successful_requests: health.total_requests.saturating_sub(health.failed_requests),
        avg_response_time_ms: health.avg_response_time_ms,
        active_children: health.active_children,
        cgroup_active: health.cgroup_active,
        prometheus_metrics: prometheus,
    };

    let mut payload = Vec::new();
    payload.extend_from_slice(&response.uptime_secs.to_le_bytes());
    payload.extend_from_slice(&response.total_requests.to_le_bytes());
    payload.extend_from_slice(&response.failed_requests.to_le_bytes());
    payload.extend_from_slice(&response.successful_requests.to_le_bytes());
    payload.extend_from_slice(&response.avg_response_time_ms.to_bits().to_le_bytes());
    payload.extend_from_slice(&(response.active_children as u32).to_le_bytes());
    payload.push(if response.cgroup_active { 1 } else { 0 });

    let prometheus_bytes = response.prometheus_metrics.as_bytes();
    let prometheus_len = u16::try_from(prometheus_bytes.len()).map_err(|_| {
        anyhow::anyhow!(
            "Metrics payload too large for wire format: {} bytes (max {})",
            prometheus_bytes.len(),
            u16::MAX
        )
    })?;
    payload.extend_from_slice(&prometheus_len.to_le_bytes());
    payload.extend_from_slice(prometheus_bytes);

    let msg = Message::new(MessageType::MetricsResponse, payload);
    let data = msg.serialize()?;
    stream.write_all(&data)?;
    Ok(())
}

pub(super) fn send_response(
    stream: &mut UnixStream,
    msg_type: MessageType,
    response: &ExecResponse,
) -> Result<()> {
    let msg = Message::new(msg_type, encode_exec_response(response));
    write_message(stream, &msg)
}

pub(super) fn send_error(stream: &mut UnixStream, error: &str) -> Result<()> {
    let response = ExecResponse {
        exit_code: 127,
        pid: 0,
        error: Some(error.to_string()),
    };
    send_response(stream, MessageType::Error, &response)
}

pub fn send_v1_error(stream: &UnixStream, error: &str) -> Result<()> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&PROTOCOL_MAGIC.to_le_bytes());
    buf.push(1);
    buf.push(MessageType::Error as u8);
    let payload = error.as_bytes();
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    (&*stream).write_all(&buf)?;
    Ok(())
}
