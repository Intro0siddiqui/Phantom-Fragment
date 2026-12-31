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

/// Background host-to-guest port forwarder bound to an [`ActiveSession`].
///
/// Dropping this value signals the dedicated single-threaded Tokio runtime to
/// shut down all listeners cleanly and waits for teardown.
pub struct SessionPortForwarder {
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl SessionPortForwarder {
    /// Validates and binds all `specs` toward `upstream_ip` before returning.
    /// Fails closed if validation or any listener bind fails.
    pub fn start(
        specs: &[network_rs::PortForwardSpec],
        upstream_ip: std::net::IpAddr,
    ) -> Result<Self> {
        if specs.is_empty() {
            return Ok(Self {
                shutdown_tx: None,
                thread: None,
            });
        }
        network_rs::validate_port_specs(specs)
            .map_err(|e| anyhow::anyhow!("invalid PHANTOM_PORTS binding: {e}"))?;

        let specs_owned = specs.to_vec();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("warm-port-fwd".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(anyhow::anyhow!(
                            "failed to build port-forward Tokio runtime: {e}"
                        )));
                        return;
                    }
                };
                rt.block_on(async move {
                    let group = match network_rs::PortForwardGroup::start(&specs_owned, upstream_ip)
                        .await
                    {
                        Ok(g) => g,
                        Err(e) => {
                            let _ = ready_tx.send(Err(e));
                            return;
                        }
                    };
                    let _ = ready_tx.send(Ok(()));
                    let _ = shutdown_rx.await;
                    group.wait_and_shutdown().await;
                });
            })
            .context("failed to spawn port-forward thread")?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                shutdown_tx: Some(shutdown_tx),
                thread: Some(thread),
            }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => {
                let _ = thread.join();
                anyhow::bail!("port-forward thread exited before reporting readiness")
            }
        }
    }
}

impl Drop for SessionPortForwarder {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Active session running within this daemon instance.
#[allow(dead_code)]
pub struct ActiveSession {
    pub name: String,
    pub command_pid: u32,
    pub command_pid_is_host: bool,
    pub pidfd: Option<OwnedFd>,
    pub mother_pid: nix::unistd::Pid,
    pub mother_cgroup: Option<CgroupManager>,
    pub pty_master: Arc<OwnedFd>,
    pub ring_buffer: Arc<Mutex<RingBuffer>>,
    pub is_attached: bool,
    pub freeze_after: Option<u64>,
    pub last_detached: Option<Instant>,
    pub exit_code: Option<i32>,
    pub image: String,
    pub rootfs_path: PathBuf,
    pub profile: Option<String>,
    pub is_frozen: bool,
    pub client_relay: Option<UnixStream>,
    pub exit_tx: Option<std::sync::mpsc::SyncSender<i32>>,
    pub mother_writer: Option<Arc<Mutex<UnixStream>>>,
    pub session_exec_pending: Arc<Mutex<HashMap<u64, std::sync::mpsc::SyncSender<ExecResponse>>>>,
    pub session_exec_next_id: Arc<AtomicU64>,
    pub volumes: Vec<crate::volume_spec::VolumeMount>,
    pub cap_add: Vec<String>,
    pub ports: Vec<network_rs::PortForwardSpec>,
    pub port_forwarder: Option<SessionPortForwarder>,
    pub service_ip: Option<std::net::Ipv4Addr>,
    pub healthcheck: Option<crate::healthcheck::HealthcheckConfig>,
    pub restart_policy: crate::healthcheck::RestartPolicy,
    pub restart_count: u32,
    pub launch_spec: Option<crate::session::SessionLaunchSpec>,
    /// Shared flag set by explicit stop/kill or daemon shutdown to cancel backoff sleeps.
    pub stop_requested: Arc<AtomicBool>,
    /// Monotonic start time of the current generation (used for healthy-uptime reset).
    pub started_at: Instant,
    /// True while the supervisor is in backoff sleep / respawning a new mother.
    pub restarting: bool,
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
    /// Target number of pre-sandboxed single-use warm mothers kept ready in this daemon.
    pub pool_size: usize,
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
/// Exclusive ownership of one pre-sandboxed, single-use warm mother.
///
/// Dropping a `MotherHandle` tears down the mother completely: closes the
/// socket, SIGKILLs + reaps the supervisor PID, destroys its cgroup, and
/// removes its unique overlayfs layer directory.
pub struct MotherHandle {
    pub seq: u64,
    pub pid: Option<Pid>,
    pub stream: Option<UnixStream>,
    pub cgroup: Option<CgroupManager>,
    pub layer_dir: Option<PathBuf>,
    pub torn_down: bool,
}

impl MotherHandle {
    pub fn teardown(&mut self) {
        if self.torn_down {
            return;
        }
        self.torn_down = true;

        if let Some(stream) = self.stream.take() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }

        if let Some(pid) = self.pid.take() {
            let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
            loop {
                match nix::sys::wait::waitpid(pid, None) {
                    Ok(_) | Err(nix::errno::Errno::ECHILD) => break,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(_) => break,
                }
            }
        }

        if let Some(cgroup) = self.cgroup.take() {
            let _ = cgroup.destroy();
        }

        if let Some(dir) = self.layer_dir.take() {
            crate::layer::remove(&dir);
        }
    }
}

impl Drop for MotherHandle {
    fn drop(&mut self) {
        self.teardown();
    }
}

pub struct MotherPoolInner {
    pub ready: VecDeque<MotherHandle>,
    pub spawning: usize,
    pub in_flight: usize,
    pub in_flight_layers: HashMap<u64, PathBuf>,
    pub consecutive_failures: u32,
    pub next_retry_at: Option<Instant>,
    pub shutting_down: bool,
}

pub type MotherSpawner = Arc<dyn Fn(&DaemonConfig, u64, u64) -> Result<MotherHandle> + Send + Sync>;

pub struct MotherPool {
    pub target_size: usize,
    pub next_seq: AtomicU64,
    pub inner: Mutex<MotherPoolInner>,
    spawner: MotherSpawner,
}

impl MotherPool {
    pub fn new(target_size: usize, spawner: MotherSpawner) -> Self {
        let cap = target_size;
        Self {
            target_size: cap,
            next_seq: AtomicU64::new(1),
            inner: Mutex::new(MotherPoolInner {
                ready: VecDeque::with_capacity(cap),
                spawning: 0,
                in_flight: 0,
                in_flight_layers: HashMap::new(),
                consecutive_failures: 0,
                next_retry_at: None,
                shutting_down: false,
            }),
            spawner,
        }
    }

    /// Push an already-spawned mother into the ready queue (used during initial
    /// synchronous warm-up). Tears down immediately if shutting down or full.
    pub fn push_ready(&self, mut handle: MotherHandle) {
        let mut inner = self.inner.lock().unwrap();
        if inner.shutting_down || inner.ready.len() >= self.target_size {
            drop(inner);
            handle.teardown();
        } else {
            inner.ready.push_back(handle);
        }
    }

    /// O(1) exclusive checkout. Returns `None` if no ready mother is available
    /// (burst > target_size or still replenishing). Never blocks.
    pub fn checkout(&self) -> Option<MotherHandle> {
        let mut inner = self.inner.lock().unwrap();
        if inner.shutting_down {
            return None;
        }
        let handle = inner.ready.pop_front()?;
        inner.in_flight += 1;
        if let Some(ref dir) = handle.layer_dir {
            inner.in_flight_layers.insert(handle.seq, dir.clone());
        }
        Some(handle)
    }

    /// Release an exclusively checked-out mother after its command completes,
    /// tearing down PID/cgroup/layer outside the pool mutex.
    pub fn release_used(&self, mut handle: MotherHandle) {
        {
            let mut inner = self.inner.lock().unwrap();
            inner.in_flight = inner.in_flight.saturating_sub(1);
            inner.in_flight_layers.remove(&handle.seq);
        }
        handle.teardown();
    }

    /// Reserve replenishment slots up to `target_size` and spawn background
    /// threads for each reserved slot. Caps `ready.len() + spawning <= target_size`.
    pub fn schedule_replenish(self: &Arc<Self>, config: &DaemonConfig, daemon_id: u64) -> usize {
        let to_spawn = {
            let mut inner = self.inner.lock().unwrap();
            if inner.shutting_down {
                return 0;
            }
            if let Some(retry_at) = inner.next_retry_at
                && Instant::now() < retry_at
            {
                return 0;
            }
            let deficit = self
                .target_size
                .saturating_sub(inner.ready.len() + inner.spawning);
            if deficit == 0 {
                return 0;
            }
            inner.spawning += deficit;
            deficit
        };

        let mut spawned = 0;
        for _ in 0..to_spawn {
            let pool = Arc::clone(self);
            let cfg = config.clone();
            match std::thread::Builder::new()
                .name("warm-replenish".to_string())
                .spawn(move || {
                    let seq = pool.next_seq.fetch_add(1, Ordering::Relaxed);
                    let res = (pool.spawner)(&cfg, daemon_id, seq);
                    let mut inner = pool.inner.lock().unwrap();
                    inner.spawning = inner.spawning.saturating_sub(1);
                    match res {
                        Ok(mut handle) => {
                            inner.consecutive_failures = 0;
                            inner.next_retry_at = None;
                            if inner.shutting_down || inner.ready.len() >= pool.target_size {
                                drop(inner);
                                handle.teardown();
                            } else {
                                inner.ready.push_back(handle);
                            }
                        }
                        Err(e) => {
                            inner.consecutive_failures =
                                inner.consecutive_failures.saturating_add(1);
                            let backoff_ms =
                                (50u64 << inner.consecutive_failures.min(6)).min(5_000);
                            inner.next_retry_at =
                                Some(Instant::now() + Duration::from_millis(backoff_ms));
                            log::warn!(
                                "warm mother replenish failed (seq={}, backoff={}ms): {:#}",
                                seq,
                                backoff_ms,
                                e
                            );
                        }
                    }
                }) {
                Ok(_) => spawned += 1,
                Err(e) => {
                    let mut inner = self.inner.lock().unwrap();
                    inner.spawning = inner.spawning.saturating_sub(1);
                    log::warn!("failed to spawn warm-replenish thread: {}", e);
                }
            }
        }
        spawned
    }

    /// Snapshot of `(ready, spawning, in_flight, target_size)`.
    pub fn stats(&self) -> (usize, usize, usize, usize) {
        let inner = self.inner.lock().unwrap();
        (
            inner.ready.len(),
            inner.spawning,
            inner.in_flight,
            self.target_size,
        )
    }

    /// Peek at the front ready mother's PID (for diagnostics/tests).
    pub fn front_ready_pid(&self) -> u32 {
        let inner = self.inner.lock().unwrap();
        inner
            .ready
            .front()
            .and_then(|m| m.pid)
            .map(|p| p.as_raw() as u32)
            .unwrap_or(0)
    }

    /// Drain all queued ready mothers and mark the pool as shutting down.
    pub fn shutdown(&self) -> Vec<MotherHandle> {
        let mut inner = self.inner.lock().unwrap();
        inner.shutting_down = true;
        inner.ready.drain(..).collect()
    }
}

pub type WarmPoolMap = HashMap<(String, String), (DaemonConfig, Arc<MotherPool>)>;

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
    pub mother_pool: Arc<MotherPool>,
    /// Multi-image warm pools keyed by `(image, security_profile)` for the unified supervisor.
    pub warm_pools: Arc<Mutex<WarmPoolMap>>,
    pub idle_exit: bool,
    pub idle_grace: Duration,
    pub last_activity: Arc<Mutex<Instant>>,
    pub active_sessions: Arc<Mutex<HashMap<String, ActiveSession>>>,
    pub pending_sessions: Arc<Mutex<std::collections::HashSet<String>>>,
    pub ipam: Arc<Mutex<network_rs::SubnetAllocator>>,
}

impl DaemonState {
    pub fn touch_activity(&self) {
        if let Ok(mut ts) = self.last_activity.lock() {
            *ts = Instant::now();
        }
    }

    pub fn is_completely_idle(&self) -> bool {
        if !self.idle_exit {
            return false;
        }
        let elapsed = self
            .last_activity
            .lock()
            .map(|t| t.elapsed())
            .unwrap_or_default();
        if elapsed < self.idle_grace {
            return false;
        }
        let no_sessions = self
            .active_sessions
            .lock()
            .map(|s| s.is_empty())
            .unwrap_or(false);
        let no_pending = self
            .pending_sessions
            .lock()
            .map(|p| p.is_empty())
            .unwrap_or(false);
        let no_children = self
            .children
            .lock()
            .map(|c| c.is_empty())
            .unwrap_or(false);
        let no_warm_pools = self
            .warm_pools
            .lock()
            .map(|pools| {
                pools.values().all(|(_, pool)| {
                    pool.target_size == 0
                        && pool
                            .inner
                            .lock()
                            .map(|i| i.in_flight == 0 && i.spawning == 0)
                            .unwrap_or(false)
                })
            })
            .unwrap_or(false);
        no_sessions && no_pending && no_children && no_warm_pools
    }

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

    pub fn export_prometheus_metrics(&self) -> String {
        let health = self.get_health_status();
        let successful = health.total_requests.saturating_sub(health.failed_requests);

        let (pool_ready, pool_spawning, pool_in_flight, pool_target) = self.mother_pool.stats();

        format!(
            "# HELP phantom_warm_uptime_seconds Daemon uptime in seconds\n             # TYPE phantom_warm_uptime_seconds counter\n             phantom_warm_uptime_seconds {}\n             # HELP phantom_warm_requests_total Total requests handled\n             # TYPE phantom_warm_requests_total counter\n             phantom_warm_requests_total {}\n             # HELP phantom_warm_requests_failed Total failed requests\n             # TYPE phantom_warm_requests_failed counter\n             phantom_warm_requests_failed {}\n             # HELP phantom_warm_requests_successful Total successful requests\n             # TYPE phantom_warm_requests_successful counter\n             phantom_warm_requests_successful {}\n             # HELP phantom_warm_response_time_ms Average response time in milliseconds\n             # TYPE phantom_warm_response_time_ms gauge\n             phantom_warm_response_time_ms {}\n             # HELP phantom_warm_active_children Current active child processes\n             # TYPE phantom_warm_active_children gauge\n             phantom_warm_active_children {}\n             # HELP phantom_warm_cgroup_active Cgroup status (1=active, 0=inactive)\n             # TYPE phantom_warm_cgroup_active gauge\n             phantom_warm_cgroup_active {}\n             # HELP phantom_warm_daemon_pid Daemon process ID\n             # TYPE phantom_warm_daemon_pid gauge\n             phantom_warm_daemon_pid {}\n             # HELP phantom_warm_pool_target Target single-use mother count\n             # TYPE phantom_warm_pool_target gauge\n             phantom_warm_pool_target {}\n             # HELP phantom_warm_pool_ready Ready single-use mothers\n             # TYPE phantom_warm_pool_ready gauge\n             phantom_warm_pool_ready {}\n             # HELP phantom_warm_pool_spawning Replenishing mothers\n             # TYPE phantom_warm_pool_spawning gauge\n             phantom_warm_pool_spawning {}\n             # HELP phantom_warm_pool_in_flight Checked-out mothers\n             # TYPE phantom_warm_pool_in_flight gauge\n             phantom_warm_pool_in_flight {}\n",
            health.uptime_secs,
            health.total_requests,
            health.failed_requests,
            successful,
            health.avg_response_time_ms,
            health.active_children,
            if health.cgroup_active { 1 } else { 0 },
            health.daemon_pid,
            pool_target,
            pool_ready,
            pool_spawning,
            pool_in_flight,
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
                            let _ = FragmentStore::update_state(&session.name, SessionState::Frozen);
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
    metrics_server_handle: Option<std::thread::JoinHandle<()>>,
}

impl WarmDaemon {
    pub fn new(config: DaemonConfig) -> Result<Self> {
        Self::new_with_options(config, false, Duration::from_secs(0))
    }

    /// Create a unified on-demand supervisor that starts with zero warm mothers
    /// and auto-exits after `idle_grace` when no sessions or warm pools remain.
    pub fn new_unified(config: DaemonConfig, idle_grace: Duration) -> Result<Self> {
        Self::new_with_options(config, true, idle_grace)
    }

    fn new_with_options(
        config: DaemonConfig,
        idle_exit: bool,
        idle_grace: Duration,
    ) -> Result<Self> {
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

        // Reconcile before binding: FragmentStore::list() pings each session's
        // socket, which would deadlock against our own bound-but-unaccepted listener.
        let store = FragmentStore::new();
        if let Ok(sessions) = store.list() {
            for s in sessions {
                if s.socket == config.socket_path {
                    let _ = FragmentStore::delete_session(&s.name);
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

        let listener_fd = listener.as_raw_fd();
        let target_size = if idle_exit {
            config.pool_size
        } else {
            config.pool_size.max(1)
        };
        let spawner: MotherSpawner =
            Arc::new(|cfg, d_id, seq| spawn_pooled_mother(cfg, d_id, seq, None));
        let mother_pool = Arc::new(MotherPool::new(target_size, spawner));

        // Synchronously warm the first single-use mother only when a non-zero
        // initial pool is requested (legacy per-image warm daemon).
        if target_size > 0 {
            let initial_seq = mother_pool.next_seq.fetch_add(1, Ordering::Relaxed);
            let first_mother =
                spawn_pooled_mother(&config, daemon_id, initial_seq, Some(listener_fd))?;
            mother_pool.push_ready(first_mother);
            if target_size > 1 {
                mother_pool.schedule_replenish(&config, daemon_id);
            }
        }

        let metrics_port = config.metrics_port;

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
            mother_pool,
            warm_pools: Arc::new(Mutex::new(HashMap::new())),
            idle_exit,
            idle_grace,
            last_activity: Arc::new(Mutex::new(Instant::now())),
            active_sessions: Arc::new(Mutex::new(HashMap::new())),
            pending_sessions: Arc::new(Mutex::new(std::collections::HashSet::new())),
            ipam: Arc::new(Mutex::new(
                network_rs::SubnetAllocator::default_stack_subnet(),
            )),
        });

        let mut daemon = Self {
            state,
            listener,
            metrics_port,
            metrics_server_handle: None,
        };

        if metrics_port > 0 {
            daemon.start_metrics_server()?;
        }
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
        self.state.mother_pool.front_ready_pid()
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
                                self.state.touch_activity();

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
                        if self.state.is_completely_idle() {
                            log::info!("Unified supervisor idle grace elapsed; shutting down cleanly");
                            self.state.running.store(false, Ordering::SeqCst);
                        }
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

        let drained = self.state.mother_pool.shutdown();
        for mut mother in drained {
            mother.teardown();
        }
        let multi_pools: Vec<Arc<MotherPool>> = self
            .state
            .warm_pools
            .lock()
            .map(|mut map| map.drain().map(|(_, (_, pool))| pool).collect())
            .unwrap_or_default();
        for pool in multi_pools {
            for mut mother in pool.shutdown() {
                mother.teardown();
            }
        }
        if let Some(handle) = self.metrics_server_handle.take() {
            let _ = handle.join();
        }

        let sessions: Vec<ActiveSession> = {
            let mut locked_sessions = self.state.active_sessions.lock().unwrap();
            locked_sessions.drain().map(|(_, s)| s).collect()
        };
        for session in sessions {
            if session.service_ip.is_some() {
                self.state.ipam.lock().unwrap().release(&session.name);
            }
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
        if !self.state.config.image.is_empty() {
            crate::layer::remove_warm_mother_layers(
                &self.state.config.layers_path,
                &self.state.config.image,
            );
        }
    }
}

pub(super) fn validate_and_translate_cwd(
    config: &DaemonConfig,
    cwd: Option<&str>,
) -> Result<String> {
    let Some(cwd) = cwd else {
        return Ok("/".to_string());
    };
    if cwd.is_empty() || cwd == "/" {
        return Ok("/".to_string());
    }
    if cwd.contains('\0') {
        anyhow::bail!("cwd contains NUL byte");
    }

    let cwd_path = PathBuf::from(cwd);
    if cwd_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        anyhow::bail!("cwd contains path traversal: {}", cwd);
    }

    let canonical_rootfs = config
        .rootfs_path
        .canonicalize()
        .unwrap_or_else(|_| config.rootfs_path.clone());

    // Accept either a host path already rooted under `config.rootfs_path` (CLI/tests)
    // or a container-relative path such as `/tmp` or `/app` (Docker API WorkingDir).
    let candidate = if cwd_path.starts_with(&config.rootfs_path)
        || cwd_path.starts_with(&canonical_rootfs)
    {
        cwd_path
    } else {
        canonical_rootfs.join(cwd.trim_start_matches('/'))
    };

    match candidate.canonicalize() {
        Ok(canonical_cwd) => {
            if !canonical_cwd.starts_with(&canonical_rootfs) {
                anyhow::bail!("cwd escapes rootfs boundary: {}", cwd);
            }
            let relative = canonical_cwd
                .strip_prefix(&canonical_rootfs)
                .expect("cwd boundary checked above");
            if relative.as_os_str().is_empty() {
                Ok("/".to_string())
            } else {
                Ok(format!("/{}", relative.display()))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Allow container-relative paths for mount points created at runtime
            // (e.g. tmpfs `/tmp` or `/run`) as long as the nearest existing
            // ancestor stays inside `canonical_rootfs`.
            let mut ancestor = candidate.as_path();
            while let Some(parent) = ancestor.parent() {
                if parent.exists() {
                    let canonical_parent = parent
                        .canonicalize()
                        .with_context(|| format!("Failed to canonicalize cwd ancestor: {}", cwd))?;
                    if !canonical_parent.starts_with(&canonical_rootfs) {
                        anyhow::bail!("cwd escapes rootfs boundary: {}", cwd);
                    }
                    break;
                }
                ancestor = parent;
            }
            let rel = cwd.trim_start_matches('/');
            Ok(format!("/{rel}"))
        }
        Err(e) => Err(e).with_context(|| format!("Failed to canonicalize cwd: {}", cwd)),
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

#[cfg(test)]
mod cwd_tests {
    use super::*;

    fn test_config(rootfs: PathBuf) -> DaemonConfig {
        DaemonConfig {
            socket_path: rootfs.join("daemon.sock"),
            rootfs_path: rootfs,
            hardware_profile: None,
            metrics_port: 0,
            security_profile: "default".to_string(),
            mother_name: "default".to_string(),
            image: "alpine".to_string(),
            max_sessions: 4,
            layers_path: PathBuf::from("/tmp"),
            pool_size: 1,
        }
    }

    #[test]
    fn validate_cwd_accepts_host_and_container_relative_paths() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rootfs = tmp.path().join("rootfs");
        std::fs::create_dir_all(rootfs.join("tmp")).expect("create tmp");
        std::fs::create_dir_all(rootfs.join("app/sub")).expect("create app/sub");
        let cfg = test_config(rootfs.clone());

        assert_eq!(validate_and_translate_cwd(&cfg, None).unwrap(), "/");
        assert_eq!(validate_and_translate_cwd(&cfg, Some("/")).unwrap(), "/");
        assert_eq!(validate_and_translate_cwd(&cfg, Some("/tmp")).unwrap(), "/tmp");
        assert_eq!(
            validate_and_translate_cwd(&cfg, Some("/app/sub")).unwrap(),
            "/app/sub"
        );
        // Host path already rooted under rootfs (CLI / existing daemon tests)
        let host_sub = rootfs.join("app/sub").to_string_lossy().to_string();
        assert_eq!(
            validate_and_translate_cwd(&cfg, Some(&host_sub)).unwrap(),
            "/app/sub"
        );
        // Runtime tmpfs mount point not yet on disk inside rootfs
        assert_eq!(validate_and_translate_cwd(&cfg, Some("/run")).unwrap(), "/run");
    }

    #[test]
    fn validate_cwd_rejects_traversal_and_symlink_escape() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rootfs = tmp.path().join("rootfs");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&rootfs).expect("create rootfs");
        std::fs::create_dir_all(&outside).expect("create outside");
        std::os::unix::fs::symlink(&outside, rootfs.join("escape")).expect("symlink");
        let cfg = test_config(rootfs);

        assert!(validate_and_translate_cwd(&cfg, Some("/../etc")).is_err());
        assert!(validate_and_translate_cwd(&cfg, Some("app/../../etc")).is_err());
        assert!(validate_and_translate_cwd(&cfg, Some("/escape")).is_err());
        assert!(validate_and_translate_cwd(&cfg, Some("/tmp\0bad")).is_err());
    }
}
