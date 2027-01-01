//! Unix socket RPC handlers, command execution, and attached PTY relay loop.

use super::*;

struct ActiveExecGuard(Arc<std::sync::atomic::AtomicUsize>);

impl ActiveExecGuard {
    fn new(counter: &Arc<std::sync::atomic::AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(counter))
    }
}

impl Drop for ActiveExecGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) fn handle_client(state: &Arc<DaemonState>, stream: &mut UnixStream) -> Result<()> {
    let _active_guard = ActiveExecGuard::new(&state.active_execs);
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
        MessageType::SessionExec => {
            let res = handle_session_sibling_exec(state, stream, &msg.payload, &fds);
            close_fds(&fds);
            res
        }
        MessageType::PoolEnsure => {
            close_fds(&fds);
            handle_pool_ensure(state, stream, &msg.payload)
        }
        MessageType::PoolRemove => {
            close_fds(&fds);
            handle_pool_remove(state, stream, &msg.payload)
        }
        MessageType::PoolList => {
            close_fds(&fds);
            handle_pool_list(state, stream)
        }
        MessageType::Shutdown => {
            close_fds(&fds);
            state.running.store(false, Ordering::SeqCst);
            state.reactor.wake();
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

fn resolve_request_config(state: &DaemonState, request: &ExecRequest) -> Result<DaemonConfig> {
    let mut cfg = state.config.clone();
    if let Some(image) = request.env.get(IMAGE_ENV)
        && !image.is_empty()
    {
        cfg.image = image.clone();
    }
    if let Some(rootfs) = request.env.get(ROOTFS_ENV)
        && !rootfs.is_empty()
    {
        let rootfs_pb = PathBuf::from(rootfs);
        if !rootfs_pb.is_dir() {
            anyhow::bail!(
                "Requested rootfs '{}' does not exist or is not a directory",
                rootfs_pb.display()
            );
        }
        cfg.rootfs_path = rootfs_pb;
    }
    if let Some(profile) = request.env.get(PROFILE_ENV)
        && !profile.is_empty()
    {
        cfg.security_profile = profile.clone();
        cfg.mother_name = profile.clone();
    }
    if cfg.rootfs_path.as_os_str().is_empty() && !cfg.image.is_empty() {
        let map = state.warm_pools.lock().unwrap();
        if let Some((pool_cfg, _)) = map.get(&(cfg.image.clone(), cfg.security_profile.clone())) {
            cfg.rootfs_path = pool_cfg.rootfs_path.clone();
        }
    }
    Ok(cfg)
}

fn handle_exec(
    state: &Arc<DaemonState>,
    stream: &mut UnixStream,
    payload: &[u8],
    fds: &[RawFd],
) -> Result<()> {
    struct BorrowedFdsGuard<'a> {
        fds: &'a [RawFd],
        armed: bool,
    }
    impl Drop for BorrowedFdsGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                close_fds(self.fds);
            }
        }
    }

    let mut fds_guard = BorrowedFdsGuard { fds, armed: true };
    let start = Instant::now();
    let request = parse_exec_request(payload)?;

    if let Some(ref session_name) = request.session {
        fds_guard.armed = false;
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
        fds_guard.armed = false;
        close_fds(fds);
        send_response(stream, MessageType::ExecResponse, &response)
    }
}

pub(super) fn extract_host_pid_from_pidfd(pidfd: RawFd) -> Option<u32> {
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

pub(super) fn signal_session_process(
    pidfd: Option<&OwnedFd>,
    command_pid: u32,
    command_pid_is_host: bool,
    sig: Signal,
) {
    if let Some(pfd) = pidfd {
        // SAFETY: `pfd` is an open pidfd owned by this session; passing null
        // siginfo and flags 0 sends `sig` directly to the process referred to
        // by `pfd` without PID-reuse races.
        let _ = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pfd.as_raw_fd(),
                sig as libc::c_int,
                std::ptr::null::<libc::siginfo_t>(),
                0 as libc::c_uint,
            )
        };
    } else if command_pid_is_host && command_pid > 0 {
        let _ = kill(Pid::from_raw(command_pid as i32), sig);
    }
}

fn handle_session_exec(
    state: &Arc<DaemonState>,
    stream: &mut UnixStream,
    request: &ExecRequest,
    session_name: &str,
) -> Result<()> {
    FragmentStore::validate_name(session_name)?;

    struct PendingSessionGuard<'a> {
        pending: &'a Arc<Mutex<std::collections::HashSet<String>>>,
        name: Option<String>,
    }
    impl Drop for PendingSessionGuard<'_> {
        fn drop(&mut self) {
            if let Some(name) = self.name.take() {
                self.pending.lock().unwrap().remove(&name);
            }
        }
    }

    {
        let sessions = state.active_sessions.lock().unwrap();
        let mut pending = state.pending_sessions.lock().unwrap();
        if sessions.len() + pending.len() >= state.config.max_sessions {
            anyhow::bail!(
                "Daemon active session capacity reached (max {})",
                state.config.max_sessions
            );
        }
        if sessions.contains_key(session_name) || pending.contains(session_name) {
            anyhow::bail!("Session '{}' already exists and is active", session_name);
        }
        pending.insert(session_name.to_string());
    }
    let mut pending_guard = PendingSessionGuard {
        pending: &state.pending_sessions,
        name: Some(session_name.to_string()),
    };

    // Cross-daemon non-blocking advisory lock on the session layer creation path so
    // concurrent `services up` / `session create` calls targeting different warm pool
    // daemons cannot race on removing/mounting the same `session-<name>` layer.
    let session_layer = crate::layer::session_layer_dir(&state.config.layers_path, session_name);
    if let Some(parent) = session_layer.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut create_lock_os = session_layer.as_os_str().to_os_string();
    create_lock_os.push(".create.lock");
    let create_lock_path = PathBuf::from(create_lock_os);
    let _layer_create_lock = {
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&create_lock_path)
            .with_context(|| {
                format!(
                    "Failed to open session creation lock: {}",
                    create_lock_path.display()
                )
            })?;
        match f.try_lock() {
            Ok(()) => f,
            Err(fs::TryLockError::WouldBlock) => {
                anyhow::bail!("Session '{}' already exists and is active", session_name);
            }
            Err(e) => {
                anyhow::bail!(
                    "Failed to lock session creation for '{}': {}",
                    session_name,
                    e
                );
            }
        }
    };

    if let Ok(Some(existing)) = FragmentStore::load_meta(session_name)
        && crate::session::session_is_alive(&existing)
    {
        anyhow::bail!("Session '{}' already exists and is active", session_name);
    }


    let session_pty = request
        .env
        .get(TTY_ENV)
        .map(|v| !matches!(v.as_str(), "0" | "false" | "FALSE"))
        .unwrap_or(true);

    struct MotherGuard {
        pid: Option<Pid>,
        cgroup: Option<CgroupManager>,
        session_layer: Option<PathBuf>,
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
            if let Some(layer) = self.session_layer.take() {
                crate::layer::remove(&layer);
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
        // SAFETY: `into_raw_parts` transfers sole ownership of both fds.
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
        .context("open /dev/null for non-TTY session stdin")?;
        let (stdout_r, stdout_w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
            .context("create stdout pipe for non-TTY session")?;
        let (stderr_r, stderr_w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
            .context("create stderr pipe for non-TTY session")?;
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

    let req_cfg = resolve_request_config(state, request)?;
    let chroot_cwd = validate_and_translate_cwd(&req_cfg, request.cwd.as_deref())?;
    validate_command_in_rootfs(&req_cfg, &request.command)?;

    let restart_policy = match request.env.get(RESTART_POLICY_ENV) {
        Some(raw) => crate::healthcheck::RestartPolicy::parse_str(raw)?,
        None => crate::healthcheck::RestartPolicy::No,
    };
    let healthcheck = match request.env.get(HEALTHCHECK_ENV) {
        Some(raw) => {
            let hc: crate::healthcheck::HealthcheckConfig =
                serde_json::from_str(raw).context("invalid PHANTOM_HEALTHCHECK payload")?;
            if crate::healthcheck::split_probe_command(&hc.test).is_none() {
                anyhow::bail!("invalid PHANTOM_HEALTHCHECK probe command");
            }
            Some(hc)
        }
        None => None,
    };

    let volumes: Vec<crate::volume_spec::VolumeMount> = match request.env.get(VOLUMES_ENV) {
        Some(raw) => {
            let parsed: Vec<crate::volume_spec::VolumeMount> =
                serde_json::from_str(raw).context("invalid PHANTOM_VOLUMES payload")?;
            let volumes_dir = crate::config::PhantomPaths::new().volumes();
            parsed
                .iter()
                .map(|v| crate::volume_spec::revalidate_volume_mount(v, &volumes_dir))
                .collect::<Result<Vec<_>>>()
                .context("invalid PHANTOM_VOLUMES mount entry")?
        }
        None => Vec::new(),
    };

    let (cap_add, cap_add_mask) =
        parse_cap_add_env(request.env.get(CAP_ADD_ENV).map(String::as_str))?;

    struct IpamGuard<'a> {
        ipam: &'a Arc<Mutex<network_rs::SubnetAllocator>>,
        name: Option<String>,
    }
    impl Drop for IpamGuard<'_> {
        fn drop(&mut self) {
            if let Some(name) = self.name.take() {
                self.ipam.lock().unwrap().release(&name);
            }
        }
    }

    let ports = parse_ports_env(request.env.get(PORTS_ENV).map(String::as_str))?;

    let service_ip = state
        .ipam
        .lock()
        .unwrap()
        .allocate(session_name)
        .with_context(|| format!("failed to allocate stack IP for session '{}'", session_name))?;
    let mut ipam_guard = IpamGuard {
        ipam: &state.ipam,
        name: Some(session_name.to_string()),
    };

    let mut clean_env = request.env.clone();
    clean_env.remove(PROFILE_ENV);
    clean_env.remove(RESTART_POLICY_ENV);
    clean_env.remove(HEALTHCHECK_ENV);
    clean_env.remove(VOLUMES_ENV);
    clean_env.remove(CAP_ADD_ENV);
    clean_env.remove(PORTS_ENV);
    clean_env.remove(TTY_ENV);

    let launch_spec = crate::session::SessionLaunchSpec {
        command: request.command.clone(),
        args: request.args.clone(),
        env: clean_env,
        cwd: Some(chroot_cwd.clone()),
        user: None,
        network: None,
        memory_mb: request
            .hardware_profile
            .as_ref()
            .map(|p| p.memory_mb as u64),
        cpu_count: request
            .hardware_profile
            .as_ref()
            .map(|p| p.cpu_count as u64),
    };

    let mut mother_request = request.clone();
    mother_request.env.remove(PROFILE_ENV);
    mother_request.env.remove(RESTART_POLICY_ENV);
    mother_request.env.remove(HEALTHCHECK_ENV);
    mother_request.env.remove(VOLUMES_ENV);
    mother_request.env.remove(CAP_ADD_ENV);
    mother_request.env.remove(PORTS_ENV);
    mother_request.env.remove(TTY_ENV);
    mother_request.env.remove(IMAGE_ENV);
    mother_request.env.remove(ROOTFS_ENV);
    mother_request
        .env
        .insert("PHANTOM_WARM".to_string(), "1".to_string());
    mother_request
        .env
        .insert("PHANTOM_DAEMON_ID".to_string(), state.daemon_id.to_string());
    let rootfs_str = req_cfg.rootfs_path.to_string_lossy();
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
    crate::layer::remove(&session_layer);
    let (mother_pid, mother_stream, mother_cgroup) = spawn_mother_process_with_volumes(
        &req_cfg,
        &session_cgroup_name,
        None,
        Some((session_layer.clone(), LayerKind::Disk)),
        &volumes,
        cap_add_mask,
    )?;
    let mut mother_guard = MotherGuard {
        pid: Some(mother_pid),
        cgroup: mother_cgroup,
        session_layer: Some(session_layer),
    };

    write_message_with_fds(
        &mother_stream,
        &Message::new(MessageType::Exec, payload),
        &child_stdio_raw,
    )
    .context("Failed to send request to warm mother")?;

    drop(child_stdio_owners);

    let mut started_fds = FdVecGuard(Vec::new());
    let started_msg = read_message_with_fds(&mother_stream, &mut started_fds.0)
        .context("Failed to read start confirmation from mother")?;
    let started_resp = parse_exec_response(&started_msg.payload)?;
    if started_resp.exit_code != 0 || started_resp.error.is_some() {
        anyhow::bail!(
            "warm mother failed to start session '{}': exit_code={} error={}",
            session_name,
            started_resp.exit_code,
            started_resp.error.as_deref().unwrap_or("unknown error")
        );
    }
    let (command_pid, command_pid_is_host, command_pidfd) = if !started_fds.0.is_empty() {
        let pfd = started_fds.0.remove(0);
        let host_pid = extract_host_pid_from_pidfd(pfd);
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

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let port_forwarder = if !ports.is_empty() {
        Some(
            SessionPortForwarder::start(
                &ports,
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            )
            .context("failed to start session port forwards")?,
        )
    } else {
        None
    };

    let meta = SessionMeta {
        name: session_name.to_string(),
        image: req_cfg.image.clone(),
        profile: Some(req_cfg.security_profile.clone()),
        daemon_pid: std::process::id(),
        command_pid,
        socket: state.config.socket_path.clone(),
        pty: session_pty,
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
        cap_add: cap_add.clone(),
        volumes: volumes.clone(),
        ports: ports.clone(),
        healthcheck,
        restart_policy,
        restart_count: 0,
        launch_spec: Some(launch_spec.clone()),
        stop_requested: false,
        last_started_at: now,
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
        pidfd: command_pidfd,
        mother_pid,
        mother_cgroup,
        pty_master: Arc::clone(&pty_master),
        pty: session_pty,
        ring_buffer: Arc::clone(&ring_buffer),
        is_attached: !request.detach,
        freeze_after: request.freeze_after,
        last_detached: if request.detach {
            Some(Instant::now())
        } else {
            None
        },
        exit_code: None,
        image: req_cfg.image.clone(),
        rootfs_path: req_cfg.rootfs_path.clone(),
        profile: Some(req_cfg.security_profile.clone()),
        is_frozen: false,
        client_relay: client_relay_daemon,
        exit_tx: None,
        mother_writer: mother_stream.try_clone().ok().map(|s| {
            let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
            Arc::new(Mutex::new(s))
        }),
        session_exec_pending: Arc::new(Mutex::new(HashMap::new())),
        session_exec_next_id: Arc::new(AtomicU64::new(1)),
        healthcheck: meta.healthcheck.clone(),
        restart_policy: meta.restart_policy,
        restart_count: 0,
        launch_spec: Some(launch_spec),
        stop_requested: Arc::new(AtomicBool::new(false)),
        started_at: Instant::now(),
        restarting: false,
        volumes,
        cap_add,
        ports,
        port_forwarder,
        service_ip: Some(service_ip),
    };

    {
        let mut sessions = state.active_sessions.lock().unwrap();
        let mut pending = state.pending_sessions.lock().unwrap();
        if sessions.len() >= state.config.max_sessions {
            mother_guard.cgroup = active.mother_cgroup.take();
            drop(pending);
            drop(sessions);
            drop(mother_guard);
            anyhow::bail!(
                "Daemon active session capacity reached (max {})",
                state.config.max_sessions
            );
        }
        if sessions.contains_key(session_name) {
            mother_guard.cgroup = active.mother_cgroup.take();
            drop(pending);
            drop(sessions);
            drop(mother_guard);
            anyhow::bail!("Session '{}' already exists and is active", session_name);
        }
        sessions.insert(session_name.to_string(), active);
        if let Some(name) = pending_guard.name.take() {
            pending.remove(&name);
        }
    }

    let hc_config = meta.healthcheck.clone();
    if let Err(e) = FragmentStore::create(meta) {
        let removed = state.active_sessions.lock().unwrap().remove(session_name);
        if let Some(mut s) = removed {
            mother_guard.cgroup = s.mother_cgroup.take();
        }
        drop(mother_guard);
        return Err(e);
    }
    drop(_layer_create_lock);

    // Ownership of mother_pid, mother_cgroup, and service_ip has moved into active_sessions.
    // pty_master is ref-counted via Arc<OwnedFd> and closes only after all
    // holders (active_sessions, drainer, attached relay) drop their clones.
    mother_guard.pid = None;
    mother_guard.session_layer = None;
    ipam_guard.name = None;

    state.reactor.send(ReactorCmd::RegisterSession {
        session_name: session_name.to_string(),
        generation: 0,
        pty_master: Arc::clone(&pty_master),
        stderr_reader,
        mother_stream,
        ring_buffer: Arc::clone(&ring_buffer),
        healthcheck: hc_config,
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

struct CheckedOutMother<'a> {
    pool: &'a Arc<MotherPool>,
    handle: Option<MotherHandle>,
}

impl Drop for CheckedOutMother<'_> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.pool.release_used(handle);
        }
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

    let is_unified = state.idle_exit || state.config.image.is_empty();
    let req_cfg = if is_unified {
        resolve_request_config(state, request)?
    } else {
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
        state.config.clone()
    };

    let chroot_cwd = validate_and_translate_cwd(&req_cfg, request.cwd.as_deref())?;
    validate_command_in_rootfs(&req_cfg, &request.command)?;

    enum ExecMother<'a> {
        Pooled(CheckedOutMother<'a>),
        MultiPooled {
            pool: Arc<MotherPool>,
            handle: Option<MotherHandle>,
        },
        Owned(MotherHandle),
    }
    impl ExecMother<'_> {
        fn handle_ref(&self) -> &MotherHandle {
            match self {
                ExecMother::Pooled(g) => g.handle.as_ref().unwrap(),
                ExecMother::MultiPooled { handle, .. } => handle.as_ref().unwrap(),
                ExecMother::Owned(h) => h,
            }
        }
    }
    impl Drop for ExecMother<'_> {
        fn drop(&mut self) {
            match self {
                ExecMother::MultiPooled { pool, handle } => {
                    if let Some(h) = handle.take() {
                        pool.release_used(h);
                    }
                }
                ExecMother::Owned(h) => h.teardown(),
                ExecMother::Pooled(_) => {}
            }
        }
    }

    let selected_pool: Option<(DaemonConfig, Arc<MotherPool>)> = if is_unified {
        state
            .warm_pools
            .lock()
            .unwrap()
            .get(&(req_cfg.image.clone(), req_cfg.security_profile.clone()))
            .cloned()
    } else {
        None
    };

    let guard = if !is_unified {
        let mother = {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            loop {
                if let Some(m) = state.mother_pool.checkout() {
                    break m;
                }
                if std::time::Instant::now() >= deadline
                    || !state.running.load(std::sync::atomic::Ordering::SeqCst)
                {
                    anyhow::bail!(
                        "{} no ready mother in pool '{}' (target={})",
                        POOL_BUSY_MARKER,
                        state.config.mother_name,
                        state.mother_pool.target_size
                    );
                }
                state
                    .mother_pool
                    .schedule_replenish(&state.config, state.daemon_id);
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        };
        state
            .mother_pool
            .schedule_replenish(&state.config, state.daemon_id);
        ExecMother::Pooled(CheckedOutMother {
            pool: &state.mother_pool,
            handle: Some(mother),
        })
    } else if let Some((ref pool_cfg, ref pool)) = selected_pool {
        if let Some(m) = pool.checkout() {
            pool.schedule_replenish(pool_cfg, state.daemon_id);
            ExecMother::MultiPooled {
                pool: Arc::clone(pool),
                handle: Some(m),
            }
        } else {
            let seq = state.mother_pool.next_seq.fetch_add(1, Ordering::Relaxed);
            ExecMother::Owned(spawn_pooled_mother(&req_cfg, state.daemon_id, seq, None)?)
        }
    } else {
        let seq = state.mother_pool.next_seq.fetch_add(1, Ordering::Relaxed);
        ExecMother::Owned(spawn_pooled_mother(&req_cfg, state.daemon_id, seq, None)?)
    };

    if request.env.contains_key(VOLUMES_ENV)
        || request.env.contains_key(CAP_ADD_ENV)
        || request.env.contains_key(PORTS_ENV)
    {
        anyhow::bail!(
            "PHANTOM_VOLUMES, PHANTOM_CAP_ADD, and PHANTOM_PORTS are only supported on session create requests"
        );
    }

    let mut mother_request = request.clone();
    mother_request.env.remove(PROFILE_ENV);
    mother_request.env.remove(RESTART_POLICY_ENV);
    mother_request.env.remove(HEALTHCHECK_ENV);
    mother_request.env.remove(VOLUMES_ENV);
    mother_request.env.remove(CAP_ADD_ENV);
    mother_request.env.remove(PORTS_ENV);
    mother_request.env.remove(TTY_ENV);
    mother_request.env.remove(IMAGE_ENV);
    mother_request.env.remove(ROOTFS_ENV);
    mother_request
        .env
        .insert("PHANTOM_WARM".to_string(), "1".to_string());
    mother_request
        .env
        .insert("PHANTOM_DAEMON_ID".to_string(), state.daemon_id.to_string());
    let rootfs_str = req_cfg.rootfs_path.to_string_lossy();
    if !rootfs_str.is_empty() && rootfs_str != "/" {
        mother_request
            .env
            .insert("PHANTOM_ROOTFS".to_string(), rootfs_str.into_owned());
    }
    mother_request.cwd = Some(chroot_cwd);

    let payload = serialize_exec_request(&mother_request)?;
    let mother_stream = guard
        .handle_ref()
        .stream
        .as_ref()
        .context("checked-out warm mother has no socket")?;

    write_message_with_fds(
        mother_stream,
        &Message::new(MessageType::Exec, payload),
        stdio,
    )
    .context("Failed to send request to warm mother")?;

    let response = await_exclusive_mother_response(mother_stream, client)
        .context("Failed to read response from warm mother")?;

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

use super::relay_loop::run_attached_client_relay;

fn handle_attach(state: &Arc<DaemonState>, stream: &mut UnixStream, payload: &[u8]) -> Result<()> {
    let session_name = String::from_utf8_lossy(payload).trim().to_string();

    let (_master_fd, _command_pid, ring_buffer) = {
        let mut session_guard = state.active_sessions.lock().unwrap();
        let session = match session_guard.get_mut(&session_name) {
            Some(s) if s.exit_code.is_none() || s.restarting => s,
            _ => {
                if let Ok(Some(dead_meta)) = FragmentStore::load_meta(&session_name)
                    && (dead_meta.state == SessionState::Dead || dead_meta.exit_code.is_some())
                {
                    let exit_code = dead_meta.exit_code.unwrap_or(0);
                    let pid = dead_meta.command_pid;
                    let _ = FragmentStore::delete_session(&session_name);
                    crate::layer::remove(&crate::layer::session_layer_dir(
                        &state.config.layers_path,
                        &session_name,
                    ));
                    if let Some(removed) = session_guard.remove(&session_name)
                        && removed.service_ip.is_some()
                    {
                        state.ipam.lock().unwrap().release(&session_name);
                    }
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
                if let Some(removed) = session_guard.remove(&session_name)
                    && removed.service_ip.is_some()
                {
                    state.ipam.lock().unwrap().release(&session_name);
                }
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

    let _ = FragmentStore::new().update(&session_name, |m| {
        m.state = SessionState::Running;
        m.last_attached = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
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
        let _ = FragmentStore::update_state(&session.name, SessionState::Detached);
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
        if session.pidfd.is_none() && (!session.command_pid_is_host || session.command_pid == 0) {
            return send_error(
                stream,
                "cannot safely signal session: host PID unavailable (no pidfd)",
            );
        }
        if let Ok(sig) = Signal::try_from(signo) {
            if matches!(sig, Signal::SIGTERM | Signal::SIGKILL) {
                session.stop_requested.store(true, Ordering::SeqCst);
                let _ = FragmentStore::mark_stop_requested(&session.name);
            }
            signal_session_process(
                session.pidfd.as_ref(),
                session.command_pid,
                session.command_pid_is_host,
                sig,
            );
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
                let _ = FragmentStore::update_state(&session.name, SessionState::Frozen);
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
                let _ = FragmentStore::update_state(&session.name, target_state);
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
    let (pool_ready, pool_spawning, pool_in_flight, pool_target) = state.mother_pool.stats();
    let response = format!(
        "OK pid={} children={} pool_ready={} pool_spawning={} pool_in_flight={} pool_target={}",
        std::process::id(),
        state.children.lock().unwrap().len(),
        pool_ready,
        pool_spawning,
        pool_in_flight,
        pool_target,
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

fn handle_session_sibling_exec(
    state: &Arc<DaemonState>,
    stream: &mut UnixStream,
    payload: &[u8],
    fds: &[RawFd],
) -> Result<()> {
    let mut request = parse_exec_request(payload)?;
    request.env.remove(PROFILE_ENV);
    request.env.remove(RESTART_POLICY_ENV);
    request.env.remove(HEALTHCHECK_ENV);
    request.env.remove(VOLUMES_ENV);
    request.env.remove(CAP_ADD_ENV);
    request.env.remove(PORTS_ENV);
    let Some(ref session_name) = request.session else {
        return send_error(stream, "SessionExec request requires a target session name");
    };
    FragmentStore::validate_name(session_name)?;
    if !is_safe_command(&request.command) {
        return send_error(stream, "Invalid command: contains unsafe characters");
    }

    let (writer, pending, req_id) = {
        let sessions = state.active_sessions.lock().unwrap();
        let Some(session) = sessions.get(session_name) else {
            return send_error(stream, &format!("Session '{}' is not active", session_name));
        };
        let Some(ref writer) = session.mother_writer else {
            return send_error(
                stream,
                &format!("Session '{}' mother writer is unavailable", session_name),
            );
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

    let mut tagged_payload = serialize_exec_request(&request)?;
    tagged_payload.extend_from_slice(&req_id.to_le_bytes());
    let send_res = {
        let guard = writer.lock().unwrap();
        write_message_with_fds(
            &guard,
            &Message::new(MessageType::SessionExec, tagged_payload),
            fds,
        )
    };
    if let Err(e) = send_res {
        pending.lock().unwrap().remove(&req_id);
        return send_error(stream, &format!("Failed to forward SessionExec: {}", e));
    }

    if request.detach {
        pending.lock().unwrap().remove(&req_id);
        return send_response(
            stream,
            MessageType::ExecResponse,
            &ExecResponse {
                exit_code: 0,
                pid: 0,
                error: None,
            },
        );
    }

    match rx.recv() {
        Ok(resp) => send_response(stream, MessageType::ExecResponse, &resp),
        Err(e) => {
            pending.lock().unwrap().remove(&req_id);
            send_error(
                stream,
                &format!("SessionExec timed out or disconnected: {}", e),
            )
        }
    }
}

/// Parse and re-validate the daemon-side `PHANTOM_CAP_ADD` wire-carrier payload.
pub(super) fn parse_cap_add_env(raw: Option<&str>) -> Result<(Vec<String>, u64)> {
    let Some(raw) = raw else {
        return Ok((Vec::new(), 0));
    };
    let parsed: Vec<String> =
        serde_json::from_str(raw).context("invalid PHANTOM_CAP_ADD payload")?;
    let validated = capabilities_rs::cap_spec::parse_cap_list(&parsed)
        .map_err(|e| anyhow::anyhow!("invalid PHANTOM_CAP_ADD entry: {e}"))?;
    let mask = capabilities_rs::cap_spec::caps_to_mask(&validated)
        .map_err(|e| anyhow::anyhow!("invalid PHANTOM_CAP_ADD mask: {e}"))?;
    Ok((capabilities_rs::cap_spec::canonical_names(&validated), mask))
}

/// Parse and re-validate the daemon-side `PHANTOM_PORTS` wire-carrier payload.
pub(super) fn parse_ports_env(raw: Option<&str>) -> Result<Vec<network_rs::PortForwardSpec>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let parsed: Vec<network_rs::PortForwardSpec> =
        serde_json::from_str(raw).context("invalid PHANTOM_PORTS payload")?;
    network_rs::validate_port_specs(&parsed)
        .map_err(|e| anyhow::anyhow!("invalid PHANTOM_PORTS entry: {e}"))?;
    Ok(parsed)
}

fn handle_pool_ensure(
    state: &Arc<DaemonState>,
    stream: &mut UnixStream,
    payload: &[u8],
) -> Result<()> {
    let req: PoolEnsureRequest =
        serde_json::from_slice(payload).context("Invalid PoolEnsureRequest payload")?;
    if req.image.is_empty() {
        return send_error(stream, "PoolEnsure requires a non-empty image name");
    }
    if !req.rootfs_path.is_dir() {
        return send_error(
            stream,
            &format!(
                "PoolEnsure rootfs '{}' does not exist",
                req.rootfs_path.display()
            ),
        );
    }

    let key = (req.image.clone(), req.security_profile.clone());
    let mut pool_cfg = state.config.clone();
    pool_cfg.image = req.image;
    pool_cfg.rootfs_path = req.rootfs_path;
    pool_cfg.security_profile = req.security_profile.clone();
    pool_cfg.mother_name = req.security_profile;
    pool_cfg.pool_size = req.size;

    let spawner: MotherSpawner =
        Arc::new(|cfg, d_id, seq| spawn_pooled_mother(cfg, d_id, seq, None));
    let new_pool = Arc::new(MotherPool::new(req.size, spawner));

    let old_pool = {
        let mut map = state.warm_pools.lock().unwrap();
        if req.size == 0 {
            map.remove(&key).map(|(_, p)| p)
        } else {
            map.insert(key, (pool_cfg.clone(), Arc::clone(&new_pool)))
                .map(|(_, p)| p)
        }
    };
    if let Some(old) = old_pool {
        for mut mother in old.shutdown() {
            mother.teardown();
        }
    }
    if req.size > 0 {
        new_pool.schedule_replenish(&pool_cfg, state.daemon_id);
    }

    send_response(
        stream,
        MessageType::ExecResponse,
        &ExecResponse {
            exit_code: 0,
            pid: std::process::id(),
            error: None,
        },
    )
}

fn handle_pool_remove(
    state: &Arc<DaemonState>,
    stream: &mut UnixStream,
    payload: &[u8],
) -> Result<()> {
    let req: PoolRemoveRequest =
        serde_json::from_slice(payload).context("Invalid PoolRemoveRequest payload")?;
    let removed: Vec<(String, Arc<MotherPool>)> = {
        let mut map = state.warm_pools.lock().unwrap();
        let keys: Vec<(String, String)> = map
            .keys()
            .filter(|(img, prof)| {
                img == &req.image
                    && req
                        .security_profile
                        .as_ref()
                        .is_none_or(|target| target == prof)
            })
            .cloned()
            .collect();
        keys.into_iter()
            .filter_map(|k| map.remove(&k).map(|(cfg, p)| (cfg.image, p)))
            .collect()
    };

    for (image, pool) in removed {
        for mut mother in pool.shutdown() {
            mother.teardown();
        }
        crate::layer::remove_warm_mother_layers(&state.config.layers_path, &image);
    }

    send_response(
        stream,
        MessageType::ExecResponse,
        &ExecResponse {
            exit_code: 0,
            pid: std::process::id(),
            error: None,
        },
    )
}

fn handle_pool_list(state: &Arc<DaemonState>, stream: &mut UnixStream) -> Result<()> {
    let entries: Vec<PoolStatusEntry> = {
        let map = state.warm_pools.lock().unwrap();
        let mut list: Vec<PoolStatusEntry> = map
            .iter()
            .map(|((image, profile), (_, pool))| {
                let inner = pool.inner.lock().unwrap();
                PoolStatusEntry {
                    image: image.clone(),
                    security_profile: profile.clone(),
                    target_size: pool.target_size,
                    ready: inner.ready.len(),
                    in_flight: inner.in_flight,
                }
            })
            .collect();
        list.sort_by(|a, b| {
            a.image
                .cmp(&b.image)
                .then(a.security_profile.cmp(&b.security_profile))
        });
        list
    };
    let payload = serde_json::to_vec(&entries)?;
    write_message(stream, &Message::new(MessageType::PoolListResponse, payload))
}

#[cfg(test)]
mod cap_add_tests {
    use super::*;

    #[test]
    fn parse_cap_add_env_handles_none_and_valid_list() {
        let (names, mask) = parse_cap_add_env(None).unwrap();
        assert!(names.is_empty());
        assert_eq!(mask, 0);

        let (names, mask) = parse_cap_add_env(Some(r#"["net_bind_service","CAP_CHOWN"]"#)).unwrap();
        assert_eq!(names, vec!["CAP_CHOWN", "CAP_NET_BIND_SERVICE"]);
        assert_eq!(mask, (1u64 << 0) | (1u64 << 10));
    }

    #[test]
    fn parse_cap_add_env_fails_closed_on_bad_json_or_denied_cap() {
        assert!(parse_cap_add_env(Some("not-json")).is_err());
        assert!(parse_cap_add_env(Some(r#"["CAP_SYS_ADMIN"]"#)).is_err());
        assert!(parse_cap_add_env(Some(r#"["ALL"]"#)).is_err());
        assert!(parse_cap_add_env(Some(r#"["UNKNOWN_CAP"]"#)).is_err());
    }

    #[test]
    fn parse_ports_env_handles_none_and_valid_specs() {
        let empty = parse_ports_env(None).unwrap();
        assert!(empty.is_empty());

        let json = r#"[
            {"host_ip":"127.0.0.1","host_port":8080,"guest_port":80,"protocol":"tcp"},
            {"host_ip":"127.0.0.1","host_port":8080,"guest_port":80,"protocol":"udp"}
        ]"#;
        let parsed = parse_ports_env(Some(json)).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].host_port, 8080);
        assert_eq!(parsed[0].guest_port, 80);
        assert_eq!(parsed[0].protocol, network_rs::Protocol::Tcp);
        assert_eq!(parsed[1].protocol, network_rs::Protocol::Udp);
    }

    #[test]
    fn parse_ports_env_fails_closed_on_bad_json_zero_port_or_collision() {
        assert!(parse_ports_env(Some("not-json")).is_err());
        assert!(
            parse_ports_env(Some(
                r#"[{"host_ip":"127.0.0.1","host_port":0,"guest_port":80,"protocol":"tcp"}]"#
            ))
            .is_err()
        );
        assert!(
            parse_ports_env(Some(
                r#"[{"host_ip":"127.0.0.1","host_port":8080,"guest_port":0,"protocol":"tcp"}]"#
            ))
            .is_err()
        );
        // Duplicate exact binding
        assert!(
            parse_ports_env(Some(
                r#"[
                    {"host_ip":"127.0.0.1","host_port":8080,"guest_port":80,"protocol":"tcp"},
                    {"host_ip":"127.0.0.1","host_port":8080,"guest_port":81,"protocol":"tcp"}
                ]"#
            ))
            .is_err()
        );
        // Wildcard collision (0.0.0.0 vs 127.0.0.1)
        assert!(
            parse_ports_env(Some(
                r#"[
                    {"host_ip":"0.0.0.0","host_port":8080,"guest_port":80,"protocol":"tcp"},
                    {"host_ip":"127.0.0.1","host_port":8080,"guest_port":81,"protocol":"tcp"}
                ]"#
            ))
            .is_err()
        );
    }
}
