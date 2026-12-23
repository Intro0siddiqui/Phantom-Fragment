//! Daemon state, session tracking, ring buffer, and `WarmDaemon` lifecycle.

use super::*;

/// Default capacity for session output scrollback: 64 KiB.
pub const RING_BUFFER_CAPACITY: usize = 64 * 1024;

/// Bounded in-memory ring buffer for session stdout/stderr scrollback.
/// Scrollback is bounded to 64 KiB and older output is discarded; no log file is retained.
#[derive(Debug, Clone)]
pub struct RingBuffer {
    buf: VecDeque<u8>,
    capacity: usize,
}

impl RingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            buf: VecDeque::with_capacity(capacity),
            capacity,
        }
    }

    pub fn push(&mut self, data: &[u8]) {
        for &b in data {
            if self.buf.len() == self.capacity {
                self.buf.pop_front();
            }
            self.buf.push_back(b);
        }
    }

    pub fn to_vec(&self) -> Vec<u8> {
        let (s1, s2) = self.buf.as_slices();
        let mut out = Vec::with_capacity(s1.len() + s2.len());
        out.extend_from_slice(s1);
        out.extend_from_slice(s2);
        out
    }
}

/// Active session running within this daemon instance.
#[allow(dead_code)]
pub struct ActiveSession {
    pub name: String,
    pub command_pid: u32,
    pub command_pid_is_host: bool,
    pub mother_pid: nix::unistd::Pid,
    pub mother_cgroup: Option<CgroupManager>,
    pub pty_master: Arc<OwnedFd>,
    pub ring_buffer: Arc<Mutex<RingBuffer>>,
    pub is_attached: bool,
    pub freeze_after: Option<u64>,
    pub last_detached: Option<Instant>,
    pub exit_code: Option<i32>,
    pub image: String,
    pub profile: Option<String>,
    pub is_frozen: bool,
    pub client_relay: Option<UnixStream>,
    pub exit_tx: Option<std::sync::mpsc::SyncSender<i32>>,
    pub mother_writer: Option<Arc<Mutex<UnixStream>>>,
    pub session_exec_pending: Arc<Mutex<HashMap<u64, std::sync::mpsc::SyncSender<ExecResponse>>>>,
    pub session_exec_next_id: Arc<AtomicU64>,
    pub healthcheck: Option<crate::healthcheck::HealthcheckConfig>,
    pub restart_policy: crate::healthcheck::RestartPolicy,
}

/// Warm fragment daemon configuration
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub rootfs_path: PathBuf,
    pub hardware_profile: Option<HardwareProfile>,
    /// Port for Prometheus metrics endpoint (default: 9090)
    pub metrics_port: u16,
    /// Security profile the mother is sandboxed with at pool-fill time.
    ///
    /// The profile is a property of the pool: a request carrying a different
    /// `PHANTOM_PROFILE` is refused rather than run with weaker confinement.
    pub security_profile: String,
    /// Name reserved for named-mother selection (next increment).
    ///
    /// Stored now so the pool metadata and future `--mother` selection have a
    /// stable identity; today it defaults to the security profile name.
    pub mother_name: String,
    pub image: String,
    pub max_sessions: usize,
    /// Where per-session writable layers live (`<base>/layers` by default).
    pub layers_path: PathBuf,
}

/// Running child process tracking
pub(crate) struct ChildProcess {
    cgroup: Option<CgroupManager>,
}

/// Everything the mother needs to apply its sandbox, resolved in the parent
/// before `fork(2)`.
///
/// The daemon is multi-threaded, so the forked child must not depend on
/// allocator state it cannot guarantee. Profile lookup, cgroup creation and
/// every path/mapping string are prepared here; the child only performs the
/// syscall sequence and the unavoidable allocations inside `libseccomp` and
/// Shared state for the warm fragment daemon
pub struct DaemonState {
    pub config: DaemonConfig,
    pub running: Arc<AtomicBool>,
    pub children: Arc<Mutex<HashMap<u32, ChildProcess>>>,
    pub daemon_id: u64,
    pub start_time: Instant,
    pub total_requests: Arc<AtomicU64>,
    pub failed_requests: Arc<AtomicU64>,
    pub total_response_time_ms: Arc<AtomicU64>,
    pub cgroup_active: Arc<AtomicBool>,
    pub mother_pid: AtomicI32,
    pub mother_fd: Arc<Mutex<Option<UnixStream>>>,
    pub(super) mother_writer: Arc<Mutex<Option<UnixStream>>>,
    pub(super) mother_next_req_id: AtomicU64,
    pub(super) mother_pending: Arc<Mutex<MotherPendingMap>>,
    pub mother_cgroup: Option<CgroupManager>,
    pub active_sessions: Arc<Mutex<HashMap<String, ActiveSession>>>,
}

impl DaemonState {
    #[allow(dead_code)]
    pub fn get_health_status(&self) -> HealthStatus {
        let uptime = self.start_time.elapsed().as_secs();
        let total = self.total_requests.load(Ordering::Relaxed);
        let failed = self.failed_requests.load(Ordering::Relaxed);
        let total_time = self.total_response_time_ms.load(Ordering::Relaxed);

        let avg_response_time = if total > 0 {
            total_time as f64 / total as f64
        } else {
            0.0
        };

        HealthStatus {
            uptime_secs: uptime,
            total_requests: total,
            failed_requests: failed,
            avg_response_time_ms: avg_response_time,
            active_children: self.children.lock().unwrap().len(),
            cgroup_active: self.cgroup_active.load(Ordering::Relaxed),
            daemon_pid: std::process::id(),
        }
    }

    pub fn record_request(&self, latency_ms: u64, success: bool) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.total_response_time_ms
            .fetch_add(latency_ms, Ordering::Relaxed);
        if !success {
            self.failed_requests.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[allow(dead_code)]
    pub fn prune_dead_children(&self) -> usize {
        let mut locked_children = self.children.lock().unwrap();
        let pids: Vec<u32> = locked_children.keys().copied().collect();
        let mut to_remove = Vec::new();

        for pid in pids {
            match nix::sys::wait::waitpid(
                nix::unistd::Pid::from_raw(pid as i32),
                Some(nix::sys::wait::WaitPidFlag::WNOHANG),
            ) {
                Ok(nix::sys::wait::WaitStatus::StillAlive) => {}
                Ok(_) => to_remove.push(pid),
                Err(nix::errno::Errno::ECHILD) => to_remove.push(pid),
                Err(_) => {}
            }
        }

        let mut pruned = 0;
        for pid in to_remove {
            if let Some(child) = locked_children.remove(&pid) {
                if let Some(cgroup) = child.cgroup {
                    if let Err(e) = cgroup.destroy() {
                        log::warn!("Failed to destroy cgroup for PID {}: {:?}", pid, e);
                    }
                    log::debug!("Removed dead child PID {} with cgroup", pid);
                } else {
                    log::debug!("Removed dead child PID {}", pid);
                }
                pruned += 1;
            }
        }

        pruned
    }

    #[allow(dead_code)]
    pub fn export_prometheus_metrics(&self) -> String {
        let health = self.get_health_status();
        let successful = health.total_requests.saturating_sub(health.failed_requests);

        format!(
            "# HELP phantom_warm_uptime_seconds Daemon uptime in seconds\n             # TYPE phantom_warm_uptime_seconds counter\n             phantom_warm_uptime_seconds {}\n             # HELP phantom_warm_requests_total Total requests handled\n             # TYPE phantom_warm_requests_total counter\n             phantom_warm_requests_total {}\n             # HELP phantom_warm_requests_failed Total failed requests\n             # TYPE phantom_warm_requests_failed counter\n             phantom_warm_requests_failed {}\n             # HELP phantom_warm_requests_successful Total successful requests\n             # TYPE phantom_warm_requests_successful counter\n             phantom_warm_requests_successful {}\n             # HELP phantom_warm_response_time_ms Average response time in milliseconds\n             # TYPE phantom_warm_response_time_ms gauge\n             phantom_warm_response_time_ms {}\n             # HELP phantom_warm_active_children Current active child processes\n             # TYPE phantom_warm_active_children gauge\n             phantom_warm_active_children {}\n             # HELP phantom_warm_cgroup_active Cgroup status (1=active, 0=inactive)\n             # TYPE phantom_warm_cgroup_active gauge\n             phantom_warm_cgroup_active {}\n             # HELP phantom_warm_daemon_pid Daemon process ID\n             # TYPE phantom_warm_daemon_pid gauge\n             phantom_warm_daemon_pid {}\n",
            health.uptime_secs,
            health.total_requests,
            health.failed_requests,
            successful,
            health.avg_response_time_ms,
            health.active_children,
            if health.cgroup_active { 1 } else { 0 },
            health.daemon_pid,
        )
    }

    pub fn check_idle_freeze(&self) {
        let mut sessions = self.active_sessions.lock().unwrap();
        for session in sessions.values_mut() {
            if !session.is_attached
                && !session.is_frozen
                && let (Some(secs), Some(last_detached)) =
                    (session.freeze_after, session.last_detached)
                && last_detached.elapsed() >= Duration::from_secs(secs)
                && let Some(ref cgroup) = session.mother_cgroup
            {
                match cgroup.freeze() {
                    Ok(()) => {
                        if !cgroup.is_frozen().unwrap_or(false) {
                            log::warn!(
                                "cgroup freeze rejected for idle session '{}'",
                                session.name
                            );
                        } else {
                            log::info!("Session '{}' idle frozen after {}s", session.name, secs);
                            session.is_frozen = true;
                            let _ = SessionStore::update_state(&session.name, SessionState::Frozen);
                        }
                    }
                    Err(e) => {
                        log::warn!(
                            "Failed to freeze cgroup for idle session '{}': {:?}",
                            session.name,
                            e
                        );
                    }
                }
            }
        }
    }
}

/// Socket-based warm fragment daemon
pub struct WarmDaemon {
    pub state: Arc<DaemonState>,
    listener: UnixListener,
    metrics_port: u16,
    mother_reader_handle: Option<std::thread::JoinHandle<()>>,
    metrics_server_handle: Option<std::thread::JoinHandle<()>>,
}

impl WarmDaemon {
    pub fn new(config: DaemonConfig) -> Result<Self> {
        if let Some(parent) = config.socket_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create socket directory: {:?}", parent))?;
        }

        if config.socket_path.exists() {
            if UnixStream::connect(&config.socket_path).is_ok() {
                anyhow::bail!(
                    "A warm daemon is already listening on {:?}; refusing to replace its socket",
                    config.socket_path
                );
            }
            fs::remove_file(&config.socket_path).with_context(|| {
                format!("Failed to remove stale socket: {:?}", config.socket_path)
            })?;
        }

        // Reconcile before binding: SessionStore::list() pings each session's
        // socket, which would deadlock against our own bound-but-unaccepted listener.
        let store = SessionStore::new();
        if let Ok(sessions) = store.list() {
            for s in sessions {
                if s.socket == config.socket_path {
                    let _ = SessionStore::delete_session(&s.name);
                    // The session's layer is unreachable now: nothing can attach
                    // to a session this daemon just dropped.
                    crate::layer::remove(&crate::layer::session_layer_dir(
                        &config.layers_path,
                        &s.name,
                    ));
                }
            }
        }

        let listener = UnixListener::bind(&config.socket_path)
            .with_context(|| format!("Failed to bind to socket: {:?}", config.socket_path))?;

        #[cfg(unix)]
        {
            let mut perms = fs::metadata(&config.socket_path)?.permissions();
            perms.set_mode(0o600);
            fs::set_permissions(&config.socket_path, perms)?;
        }

        listener
            .set_nonblocking(true)
            .context("Failed to set socket non-blocking")?;

        let daemon_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let default_cgroup = format!("phantom_warm_mother_{}", daemon_id);
        let listener_fd = listener.as_raw_fd();
        // The pool shares one mother, so it shares one upper layer. The image
        // stays read-only to every command in the pool; commands do not get
        // private storage from each other (sessions do).
        let (mother_pid, mother_stream, mother_cgroup) = spawn_mother_process(
            &config,
            &default_cgroup,
            Some(listener_fd),
            Some((
                crate::layer::pool_layer_dir(&config.layers_path, &config.image),
                LayerKind::Tmpfs {
                    size_mb: crate::layer::DEFAULT_UPPER_SIZE_MB,
                },
            )),
        )?;
        let metrics_port = config.metrics_port;

        let mother_writer_stream = mother_stream
            .try_clone()
            .context("Failed to clone warm mother stream for writer")?;
        let mother_reader_stream = mother_stream
            .try_clone()
            .context("Failed to clone warm mother stream for reader")?;
        let mother_pending: Arc<Mutex<MotherPendingMap>> = Arc::new(Mutex::new(HashMap::new()));
        let mother_pending_reader = Arc::clone(&mother_pending);
        let mother_reader_handle = std::thread::spawn(move || {
            mother_reader_loop(mother_reader_stream, mother_pending_reader);
        });

        let state = Arc::new(DaemonState {
            config,
            running: Arc::new(AtomicBool::new(true)),
            children: Arc::new(Mutex::new(HashMap::new())),
            daemon_id,
            start_time: Instant::now(),
            total_requests: Arc::new(AtomicU64::new(0)),
            failed_requests: Arc::new(AtomicU64::new(0)),
            total_response_time_ms: Arc::new(AtomicU64::new(0)),
            cgroup_active: Arc::new(AtomicBool::new(false)),
            mother_pid: AtomicI32::new(mother_pid.as_raw()),
            mother_fd: Arc::new(Mutex::new(Some(mother_stream))),
            mother_writer: Arc::new(Mutex::new(Some(mother_writer_stream))),
            mother_next_req_id: AtomicU64::new(1),
            mother_pending,
            mother_cgroup,
            active_sessions: Arc::new(Mutex::new(HashMap::new())),
        });

        let mut daemon = Self {
            state,
            listener,
            metrics_port,
            mother_reader_handle: Some(mother_reader_handle),
            metrics_server_handle: None,
        };

        daemon.start_metrics_server()?;
        Ok(daemon)
    }

    pub fn socket_path(&self) -> &Path {
        &self.state.config.socket_path
    }

    pub fn pid(&self) -> u32 {
        std::process::id()
    }

    #[allow(dead_code)]
    pub fn mother_pid(&self) -> u32 {
        self.state.mother_pid.load(Ordering::Relaxed) as u32
    }

    #[allow(dead_code)]
    pub fn get_health_status(&self) -> HealthStatus {
        self.state.get_health_status()
    }

    #[allow(dead_code)]
    pub fn export_prometheus_metrics(&self) -> String {
        self.state.export_prometheus_metrics()
    }

    #[allow(dead_code)]
    pub fn prune_dead_children(&self) -> usize {
        self.state.prune_dead_children()
    }

    pub fn set_cgroup_active(&self, active: bool) {
        self.state.cgroup_active.store(active, Ordering::Relaxed);
    }

    fn apply_daemon_cgroup(&self, profile: &HardwareProfile) -> Result<()> {
        let cgroup_name = format!("phantom_daemon_{}", self.state.daemon_id);
        let cgroup = CgroupManager::new(&cgroup_name);
        cgroup.create()?;

        if profile.memory_mb > 0 {
            cgroup.set_memory_limit(profile.memory_mb as u64)?;
        }
        if profile.cpu_count > 0 {
            cgroup.set_cpu_limit(profile.cpu_count as u64)?;
        }

        cgroup.add_process(self.pid() as i32)?;
        self.set_cgroup_active(true);
        Ok(())
    }

    fn start_metrics_server(&mut self) -> Result<()> {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let metrics_port = self.metrics_port;
        let state = Arc::clone(&self.state);

        let handle = std::thread::spawn(move || {
            let addr = format!("0.0.0.0:{}", metrics_port);
            let listener = match TcpListener::bind(&addr) {
                Ok(l) => {
                    log::info!("Metrics server listening on http://{}", addr);
                    l
                }
                Err(e) => {
                    log::warn!("Failed to start metrics server on {}: {}", addr, e);
                    return;
                }
            };

            listener.set_nonblocking(true).ok();

            for stream in listener.incoming() {
                if !state.running.load(Ordering::Relaxed) {
                    break;
                }

                let mut stream = match stream {
                    Ok(s) => s,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        continue;
                    }
                    Err(_) => continue,
                };

                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .ok();

                let mut buffer = [0u8; 1024];
                if stream.read(&mut buffer).is_err() {
                    continue;
                }

                let request = String::from_utf8_lossy(&buffer);
                if request.starts_with("GET /metrics") {
                    let health = state.get_health_status();
                    let mut metrics = String::new();
                    metrics.push_str(
                        "# HELP phantom_daemon_uptime_seconds Daemon uptime in seconds\n",
                    );
                    metrics.push_str("# TYPE phantom_daemon_uptime_seconds gauge\n");
                    metrics.push_str(&format!(
                        "phantom_daemon_uptime_seconds {}\n",
                        health.uptime_secs
                    ));

                    metrics.push_str("# HELP phantom_requests_total Total requests handled\n");
                    metrics.push_str("# TYPE phantom_requests_total counter\n");
                    metrics.push_str(&format!(
                        "phantom_requests_total {}\n",
                        health.total_requests
                    ));

                    metrics.push_str("# HELP phantom_requests_failed Total failed requests\n");
                    metrics.push_str("# TYPE phantom_requests_failed counter\n");
                    metrics.push_str(&format!(
                        "phantom_requests_failed {}\n",
                        health.failed_requests
                    ));

                    metrics.push_str("# HELP phantom_avg_response_time_ms Average response time in milliseconds\n");
                    metrics.push_str("# TYPE phantom_avg_response_time_ms gauge\n");
                    metrics.push_str(&format!(
                        "phantom_avg_response_time_ms {:.3}\n",
                        health.avg_response_time_ms
                    ));

                    metrics.push_str("# HELP phantom_cgroup_active Whether cgroups are active\n");
                    metrics.push_str("# TYPE phantom_cgroup_active gauge\n");
                    metrics.push_str(&format!(
                        "phantom_cgroup_active {}\n",
                        if health.cgroup_active { 1 } else { 0 }
                    ));

                    use metrics_rs::MetricsCollector;
                    let collector = MetricsCollector::new();
                    if let Ok(collected) = collector.export() {
                        metrics.push_str(&collected);
                    }

                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\n\r\n{}",
                        metrics.len(),
                        metrics
                    );
                    let _ = stream.write_all(response.as_bytes());
                } else if request.starts_with("GET /health") {
                    let response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nOK";
                    let _ = stream.write_all(response.as_bytes());
                } else {
                    let response = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nNot Found";
                    let _ = stream.write_all(response.as_bytes());
                }
                let _ = stream.flush();
            }
        });

        self.metrics_server_handle = Some(handle);
        Ok(())
    }

    pub fn run(&mut self) -> Result<()> {
        log::info!(
            "Warm daemon started (PID: {}, socket: {:?})",
            self.pid(),
            self.socket_path()
        );
        detach_daemon_session();

        if let Some(ref profile) = self.state.config.hardware_profile
            && let Err(e) = self.apply_daemon_cgroup(profile)
        {
            log::warn!("Failed to apply daemon cgroup: {:?}", e);
        }

        let running = Arc::clone(&self.state.running);
        ctrlc_handler(move || {
            log::info!("Received shutdown signal");
            running.store(false, Ordering::SeqCst);
        })?;

        self.run_inner(false)
    }

    #[cfg(test)]
    pub fn run_test_loop(&mut self) -> Result<()> {
        log::info!(
            "Warm daemon test loop started (PID: {}, socket: {:?})",
            self.pid(),
            self.socket_path()
        );
        detach_daemon_session();

        if let Some(ref profile) = self.state.config.hardware_profile
            && let Err(e) = self.apply_daemon_cgroup(profile)
        {
            log::warn!("Failed to apply daemon cgroup: {:?}", e);
        }

        self.run_inner(true)
    }

    fn run_inner(&mut self, is_test: bool) -> Result<()> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;

        rt.block_on(async {
            let listener = self
                .listener
                .try_clone()
                .context("Failed to clone daemon listener")?;
            let async_listener = tokio::net::UnixListener::from_std(listener)
                .context("Failed to register daemon listener with tokio")?;
            let mut prune_interval = tokio::time::interval(if is_test {
                Duration::from_millis(100)
            } else {
                Duration::from_secs(1)
            });

            loop {
                tokio::select! {
                    accept_result = async_listener.accept() => {
                        match accept_result {
                            Ok((stream, _addr)) => {
                                if !self.state.running.load(Ordering::SeqCst) {
                                    break;
                                }

                                let std_stream = match stream.into_std() {
                                    Ok(s) => s,
                                    Err(e) => {
                                        log::error!("Failed to convert client stream: {:?}", e);
                                        continue;
                                    }
                                };
                                if let Err(e) = std_stream.set_nonblocking(false) {
                                    log::error!("Failed to set client stream to blocking: {:?}", e);
                                    continue;
                                }

                                let state = Arc::clone(&self.state);
                                std::thread::spawn(move || {
                                    let mut s = std_stream;
                                    if let Err(e) = handle_client(&state, &mut s) {
                                        if is_client_gone(&e) {
                                            log::debug!("Client disconnected mid-request: {:?}", e);
                                        } else {
                                            log::error!("Client handler error: {:?}", e);
                                            let _ = send_error(&mut s, &e.to_string());
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                log::error!("Accept error: {:?}", e);
                            }
                        }
                    }
                    _ = prune_interval.tick() => {
                        let pruned = self.state.prune_dead_children();
                        if pruned > 0 {
                            log::debug!("Pruned {} dead children", pruned);
                        }
                        self.state.check_idle_freeze();
                    }
                }
                if !self.state.running.load(Ordering::SeqCst) {
                    break;
                }
            }

            Ok::<(), anyhow::Error>(())
        })?;

        self.cleanup()?;
        Ok(())
    }

    fn cleanup(&mut self) -> Result<()> {
        log::info!("Cleaning up warm daemon resources");
        self.state.running.store(false, Ordering::SeqCst);

        let mother_raw = self.state.mother_pid.swap(0, Ordering::SeqCst);
        if mother_raw > 0 {
            let mother_pid = Pid::from_raw(mother_raw);
            let _ = nix::sys::signal::kill(mother_pid, nix::sys::signal::Signal::SIGKILL);
            let _ = nix::sys::wait::waitpid(mother_pid, None);
        }

        if let Some(mother_fd) = self.state.mother_fd.lock().unwrap().take() {
            let _ = mother_fd.shutdown(std::net::Shutdown::Both);
        }
        let _ = self.state.mother_writer.lock().unwrap().take();
        if let Some(handle) = self.mother_reader_handle.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.metrics_server_handle.take() {
            let _ = handle.join();
        }
        let waiters: Vec<_> = self
            .state
            .mother_pending
            .lock()
            .unwrap()
            .drain()
            .map(|(_, w)| w)
            .collect();
        for waiter in waiters {
            waiter.notify(Err(anyhow::anyhow!("warm daemon shutting down")));
        }

        if let Some(ref cgroup) = self.state.mother_cgroup {
            let _ = cgroup.destroy();
        }

        let sessions: Vec<ActiveSession> = {
            let mut locked_sessions = self.state.active_sessions.lock().unwrap();
            locked_sessions.drain().map(|(_, s)| s).collect()
        };
        for session in sessions {
            let _ = kill(session.mother_pid, Signal::SIGKILL);
            let _ = nix::sys::wait::waitpid(session.mother_pid, None);
            if let Some(cgroup) = session.mother_cgroup {
                let _ = cgroup.destroy();
            }
        }

        if self.state.config.socket_path.exists() {
            fs::remove_file(&self.state.config.socket_path).ok();
        }

        let mut locked_children = self.state.children.lock().unwrap();
        for (pid, child) in locked_children.drain() {
            let raw_pid = nix::unistd::Pid::from_raw(pid as i32);
            let _ = nix::sys::signal::kill(raw_pid, nix::sys::signal::Signal::SIGTERM);
            let mut reaped = false;
            for _ in 0..20 {
                match nix::sys::wait::waitpid(raw_pid, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
                    Ok(nix::sys::wait::WaitStatus::StillAlive) => {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    Ok(_) | Err(nix::errno::Errno::ECHILD) => {
                        reaped = true;
                        break;
                    }
                    Err(_) => {}
                }
            }
            if !reaped {
                let _ = nix::sys::signal::kill(raw_pid, nix::sys::signal::Signal::SIGKILL);
                let _ = nix::sys::wait::waitpid(raw_pid, None);
            }
            if let Some(cgroup) = child.cgroup {
                let _ = cgroup.destroy();
            }
        }

        Ok(())
    }
}

impl Drop for WarmDaemon {
    fn drop(&mut self) {
        let _ = self.cleanup();
        // The pool's writable layer lives in this daemon's mount namespace, so
        // it is already unmounted by the time the mother is gone. Only the host
        // directory is left to remove.
        crate::layer::remove(&crate::layer::pool_layer_dir(
            &self.state.config.layers_path,
            &self.state.config.image,
        ));
    }
}

pub(super) fn validate_and_translate_cwd(
    config: &DaemonConfig,
    cwd: Option<&str>,
) -> Result<String> {
    if let Some(cwd) = cwd {
        let cwd_path = PathBuf::from(cwd);
        let canonical_cwd = cwd_path
            .canonicalize()
            .with_context(|| format!("Failed to canonicalize cwd: {}", cwd))?;
        if !canonical_cwd.starts_with(&config.rootfs_path) {
            anyhow::bail!("cwd escapes rootfs boundary: {}", cwd);
        }
        let relative = canonical_cwd
            .strip_prefix(&config.rootfs_path)
            .expect("cwd boundary checked above");
        if relative.as_os_str().is_empty() {
            Ok("/".to_string())
        } else {
            Ok(format!("/{}", relative.display()))
        }
    } else {
        Ok("/".to_string())
    }
}

pub(super) fn validate_command_in_rootfs(config: &DaemonConfig, command: &str) -> Result<()> {
    if !is_safe_command(command) {
        anyhow::bail!("Invalid command: contains unsafe characters");
    }
    let cmd_path = PathBuf::from(command);
    if command.contains("..") {
        anyhow::bail!("command contains path traversal: {}", command);
    }
    let full_path = if cmd_path.is_absolute() {
        config
            .rootfs_path
            .join(cmd_path.strip_prefix("/").unwrap_or(&cmd_path))
    } else if command.contains('/') {
        config.rootfs_path.join(&cmd_path)
    } else {
        ["bin", "usr/bin", "sbin", "usr/sbin"]
            .iter()
            .map(|dir| config.rootfs_path.join(dir).join(&cmd_path))
            .find(|candidate| candidate.symlink_metadata().is_ok())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "command not found in rootfs PATH: {} (searched {:?})",
                    command,
                    config.rootfs_path
                )
            })?
    };
    if full_path.symlink_metadata().is_err() {
        anyhow::bail!(
            "command not found in rootfs: {} (looked at {:?})",
            command,
            full_path
        );
    }
    Ok(())
}
