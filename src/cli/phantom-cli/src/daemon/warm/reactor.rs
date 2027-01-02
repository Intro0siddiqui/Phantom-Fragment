//! Single-threaded Linux `epoll` + `timerfd` + `eventfd` supervisor reactor
//! with a small bounded worker pool for blocking lifecycle operations.
//!
//! Replaces the per-daemon Tokio multi-thread runtime and the 3 per-session
//! steady-state OS threads (`pty_drainer_loop`, `mother_waiter_loop`,
//! `session_healthcheck_loop`) with one `epoll` event loop.

use super::relay_loop::{
    SessionLogWriter, drain_pty_nonblocking, drain_stream_nonblocking, finalize_dead_session,
    handle_mother_exit_blocking, respawn_session_blocking, should_signal_mother_pid,
};
use super::*;
use std::sync::Condvar;
use std::sync::atomic::AtomicUsize;

const TOKEN_LISTENER: u64 = 0;
const TOKEN_EVENTFD: u64 = 1;
const TOKEN_TIMERFD: u64 = 2;

const KIND_PTY: u64 = 1;
const KIND_MOTHER: u64 = 2;
const KIND_STDERR: u64 = 3;

const WORKER_POOL_SIZE: usize = 4;

fn encode_token(slot_id: u64, kind: u64) -> u64 {
    (slot_id << 2) | (kind & 0x3)
}

fn decode_token(token: u64) -> (u64, u64) {
    (token >> 2, token & 0x3)
}

/// RAII wrapper around a Linux `epoll` instance (`EPOLL_CLOEXEC`).
pub(super) struct Epoll {
    fd: OwnedFd,
}

impl Epoll {
    pub(super) fn new() -> std::io::Result<Self> {
        // SAFETY: `epoll_create1(EPOLL_CLOEXEC)` has no pointer arguments and
        // returns a new owned fd or -1 on error.
        let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly created valid fd owned exclusively by `Self`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self { fd })
    }

    pub(super) fn add(&self, fd: RawFd, token: u64, events: u32) -> std::io::Result<()> {
        let mut ev = libc::epoll_event {
            events,
            u64: token,
        };
        // SAFETY: `self.fd` is a valid epoll fd and `ev` is initialized.
        let rc = unsafe { libc::epoll_ctl(self.fd.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut ev) };
        if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn del(&self, fd: RawFd) {
        // SAFETY: `EPOLL_CTL_DEL` ignores the event pointer on Linux >= 2.6.9;
        // errors such as ENOENT/EBADF are benign during teardown.
        unsafe {
            libc::epoll_ctl(
                self.fd.as_raw_fd(),
                libc::EPOLL_CTL_DEL,
                fd,
                std::ptr::null_mut(),
            );
        }
    }

    pub(super) fn wait(
        &self,
        events: &mut [libc::epoll_event],
        timeout_ms: i32,
    ) -> std::io::Result<usize> {
        loop {
            // SAFETY: `events` is a valid writable slice of `epoll_event`.
            let rc = unsafe {
                libc::epoll_wait(
                    self.fd.as_raw_fd(),
                    events.as_mut_ptr(),
                    events.len() as i32,
                    timeout_ms,
                )
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Ok(rc as usize);
        }
    }
}

/// RAII wrapper around a Linux `timerfd` (`CLOCK_MONOTONIC | TFD_NONBLOCK | TFD_CLOEXEC`).
pub(super) struct TimerFd {
    fd: OwnedFd,
}

impl TimerFd {
    pub(super) fn new() -> std::io::Result<Self> {
        // SAFETY: `timerfd_create` takes integer flags and returns a new fd or -1.
        let raw = unsafe {
            libc::timerfd_create(
                libc::CLOCK_MONOTONIC,
                libc::TFD_NONBLOCK | libc::TFD_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly created valid fd owned exclusively by `Self`.
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(raw) },
        })
    }

    pub(super) fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub(super) fn arm_periodic(&self, interval: Duration) -> std::io::Result<()> {
        let secs = interval.as_secs() as libc::time_t;
        let nanos = interval.subsec_nanos() as libc::c_long;
        let spec = libc::itimerspec {
            it_interval: libc::timespec {
                tv_sec: secs,
                tv_nsec: nanos,
            },
            it_value: libc::timespec {
                tv_sec: secs,
                tv_nsec: nanos,
            },
        };
        // SAFETY: `self.fd` is a valid timerfd and `spec` is initialized.
        let rc = unsafe {
            libc::timerfd_settime(self.fd.as_raw_fd(), 0, &spec, std::ptr::null_mut())
        };
        if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn drain(&self) {
        let mut buf = [0u8; 8];
        loop {
            match nix::unistd::read(&self.fd, &mut buf) {
                Ok(n) if n > 0 => continue,
                Err(nix::errno::Errno::EINTR) => continue,
                _ => break,
            }
        }
    }
}

/// Commands sent from client handlers or background workers into the single
/// supervisor reactor thread.
pub enum ReactorCmd {
    RegisterSession {
        session_name: String,
        generation: u32,
        pty_master: Arc<OwnedFd>,
        stderr_reader: Option<OwnedFd>,
        mother_stream: UnixStream,
        ring_buffer: Arc<Mutex<RingBuffer>>,
        healthcheck: Option<crate::healthcheck::HealthcheckConfig>,
    },
    ScheduleRestart {
        session_name: String,
        generation: u32,
        restart_at: Instant,
        next_count: u32,
        exit_code: i32,
        launch_spec: Box<crate::session::SessionLaunchSpec>,
        volumes: Vec<crate::volume_spec::VolumeMount>,
        cap_add: Vec<String>,
        ring_buffer: Arc<Mutex<RingBuffer>>,
        healthcheck: Option<crate::healthcheck::HealthcheckConfig>,
        stop_flag: Arc<AtomicBool>,
    },
}

/// Cloneable handle stored in `DaemonState` for waking and submitting session
/// registrations or restart timers to the `epoll` reactor.
#[derive(Clone)]
pub struct ReactorHandle {
    eventfd: Arc<OwnedFd>,
    queue: Arc<Mutex<VecDeque<ReactorCmd>>>,
}

impl ReactorHandle {
    pub fn new() -> std::io::Result<Self> {
        // SAFETY: `eventfd` takes integer flags and returns a new fd or -1.
        let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly created valid fd owned by `Arc<OwnedFd>`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self {
            eventfd: Arc::new(fd),
            queue: Arc::new(Mutex::new(VecDeque::new())),
        })
    }

    pub fn send(&self, cmd: ReactorCmd) {
        if let Ok(mut q) = self.queue.lock() {
            q.push_back(cmd);
        }
        self.wake();
    }

    pub fn wake(&self) {
        let one: u64 = 1;
        let bytes = one.to_ne_bytes();
        // SAFETY: writing 8 bytes to a valid `eventfd` is async-signal-safe and
        // non-blocking (`EFD_NONBLOCK`).
        unsafe {
            libc::write(
                self.eventfd.as_raw_fd(),
                bytes.as_ptr() as *const libc::c_void,
                bytes.len(),
            );
        }
    }

    pub(super) fn eventfd_raw(&self) -> RawFd {
        self.eventfd.as_raw_fd()
    }

    pub(super) fn drain_eventfd(&self) {
        let mut buf = [0u8; 8];
        loop {
            match nix::unistd::read(&*self.eventfd, &mut buf) {
                Ok(n) if n > 0 => continue,
                Err(nix::errno::Errno::EINTR) => continue,
                _ => break,
            }
        }
    }

    pub(super) fn pop_all(&self) -> Vec<ReactorCmd> {
        match self.queue.lock() {
            Ok(mut q) => q.drain(..).collect(),
            Err(e) => e.into_inner().drain(..).collect(),
        }
    }
}

/// Non-blocking wire-frame reader for a session's `mother_stream`.
///
/// Accumulates partial reads across `EAGAIN` boundaries and decodes complete
/// `[magic:4][ver:1][type:1][len:4][payload:len]` frames.
pub(super) struct FrameReader {
    buf: Vec<u8>,
}

pub(super) enum FrameReadStatus {
    Messages(Vec<Message>),
    Eof(Vec<Message>),
}

impl FrameReader {
    pub(super) fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }

    fn drain_complete_frames(&mut self, msgs: &mut Vec<Message>) -> Result<()> {
        while self.buf.len() >= HEADER_SIZE {
            let magic = u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
            if magic != PROTOCOL_MAGIC {
                anyhow::bail!("invalid protocol magic on mother stream: 0x{:08x}", magic);
            }
            let version = self.buf[4];
            if version != PROTOCOL_VERSION {
                anyhow::bail!("unsupported protocol version on mother stream: {}", version);
            }
            let msg_type = MessageType::from(self.buf[5]);
            let length =
                u32::from_le_bytes([self.buf[6], self.buf[7], self.buf[8], self.buf[9]]) as usize;
            if length > MAX_MESSAGE_SIZE {
                anyhow::bail!(
                    "mother stream payload length {} exceeds maximum {}",
                    length,
                    MAX_MESSAGE_SIZE
                );
            }
            let total = HEADER_SIZE + length;
            if self.buf.len() < total {
                break;
            }
            let payload = self.buf[HEADER_SIZE..total].to_vec();
            self.buf.drain(..total);
            msgs.push(Message { msg_type, payload });
        }
        Ok(())
    }

    pub(super) fn read_nonblocking(&mut self, stream: &UnixStream) -> Result<FrameReadStatus> {
        let mut tmp = [0u8; 4096];
        let mut msgs = Vec::new();
        let mut eof = false;

        loop {
            match nix::unistd::read(stream, &mut tmp) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    self.drain_complete_frames(&mut msgs)?;
                    if self.buf.len() > MAX_MESSAGE_SIZE + HEADER_SIZE {
                        anyhow::bail!("mother stream buffer exceeded maximum frame size");
                    }
                }
                Err(nix::errno::Errno::EINTR) => continue,
                Err(nix::errno::Errno::EAGAIN) => break,
                Err(e) => return Err(anyhow::anyhow!("mother stream read error: {}", e)),
            }
        }

        if eof {
            Ok(FrameReadStatus::Eof(msgs))
        } else {
            Ok(FrameReadStatus::Messages(msgs))
        }
    }
}

type Job = Box<dyn FnOnce() + Send + 'static>;

struct WorkerQueue {
    jobs: VecDeque<Job>,
    shutdown: bool,
}

/// Bounded worker pool (4 OS threads) for blocking lifecycle operations
/// (`reap_mother`, `spawn_session_instance`, `layer::remove`) and short-lived
/// client RPCs, with an overflow fallback only when all workers are occupied
/// by long-lived interactive clients (e.g. multiple simultaneous `attach`).
pub(super) struct WorkerPool {
    queue: Arc<(Mutex<WorkerQueue>, Condvar)>,
    idle_workers: Arc<AtomicUsize>,
    handles: Vec<std::thread::JoinHandle<()>>,
}

impl WorkerPool {
    pub(super) fn new(num_workers: usize) -> Self {
        let count = num_workers.max(1);
        let queue = Arc::new((
            Mutex::new(WorkerQueue {
                jobs: VecDeque::new(),
                shutdown: false,
            }),
            Condvar::new(),
        ));
        let idle_workers = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(count);

        for idx in 0..count {
            let q = Arc::clone(&queue);
            let idle = Arc::clone(&idle_workers);
            if let Ok(h) = std::thread::Builder::new()
                .name(format!("supervisor-worker-{}", idx))
                .spawn(move || {
                    loop {
                        let job = {
                            let (lock, cvar) = &*q;
                            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                            idle.fetch_add(1, Ordering::AcqRel);
                            while guard.jobs.is_empty() && !guard.shutdown {
                                guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                            }
                            idle.fetch_sub(1, Ordering::AcqRel);
                            if let Some(j) = guard.jobs.pop_front() {
                                j
                            } else if guard.shutdown {
                                return;
                            } else {
                                continue;
                            }
                        };
                        if let Err(payload) =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(job))
                        {
                            log::error!("supervisor worker job panicked: {:?}", payload);
                        }
                    }
                })
            {
                handles.push(h);
            }
        }

        Self {
            queue,
            idle_workers,
            handles,
        }
    }

    /// Queue a blocking background job strictly onto the bounded worker pool.
    pub(super) fn submit_bg<F: FnOnce() + Send + 'static>(&self, job: F) {
        let (lock, cvar) = &*self.queue;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.shutdown {
            guard.jobs.push_back(Box::new(job));
            cvar.notify_one();
        }
    }

    /// Dispatch a client connection: uses an idle worker from the bounded pool
    /// in the common case, and falls back to an overflow thread only if all
    /// pool workers are currently occupied (e.g. by long-lived `attach` calls).
    pub(super) fn submit_client<F: FnOnce() + Send + 'static>(&self, job: F) {
        if self.idle_workers.load(Ordering::Acquire) > 0 {
            self.submit_bg(job);
        } else {
            let _ = std::thread::Builder::new()
                .name("supervisor-client-overflow".to_string())
                .spawn(job);
        }
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        {
            let (lock, cvar) = &*self.queue;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.shutdown = true;
            cvar.notify_all();
        }
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

struct HealthcheckState {
    cfg: crate::healthcheck::HealthcheckConfig,
    interval: Duration,
    timeout: Duration,
    threshold: u32,
    consecutive_failures: u32,
    next_check_at: Instant,
    in_flight: Option<(u64, Instant, Pid)>,
}

struct ReactorSession {
    name: String,
    generation: u32,
    pty_master: Option<Arc<OwnedFd>>,
    stderr_reader: Option<OwnedFd>,
    mother_stream: UnixStream,
    frame_reader: FrameReader,
    ring_buffer: Arc<Mutex<RingBuffer>>,
    log_writer: SessionLogWriter,
    healthcheck: Option<HealthcheckState>,
}

struct PendingRestart {
    session_name: String,
    generation: u32,
    restart_at: Instant,
    next_count: u32,
    exit_code: i32,
    launch_spec: crate::session::SessionLaunchSpec,
    volumes: Vec<crate::volume_spec::VolumeMount>,
    cap_add: Vec<String>,
    ring_buffer: Arc<Mutex<RingBuffer>>,
    healthcheck: Option<crate::healthcheck::HealthcheckConfig>,
    stop_flag: Arc<AtomicBool>,
}

pub(super) struct SupervisorReactor {
    state: Arc<DaemonState>,
    listener: UnixListener,
    epoll: Epoll,
    timerfd: TimerFd,
    workers: WorkerPool,
    next_slot_id: u64,
    sessions: HashMap<u64, ReactorSession>,
    pending_restarts: HashMap<String, PendingRestart>,
    maintenance_interval: Duration,
    last_maintenance: Instant,
}

impl SupervisorReactor {
    pub(super) fn new(
        state: Arc<DaemonState>,
        listener: UnixListener,
        is_test: bool,
    ) -> Result<Self> {
        let epoll = Epoll::new().context("Failed to create epoll instance")?;
        let timerfd = TimerFd::new().context("Failed to create timerfd")?;

        let tick_interval = if is_test {
            Duration::from_millis(50)
        } else {
            Duration::from_millis(250)
        };
        let maintenance_interval = if is_test {
            Duration::from_millis(100)
        } else {
            Duration::from_secs(1)
        };
        timerfd
            .arm_periodic(tick_interval)
            .context("Failed to arm reactor timerfd")?;

        epoll
            .add(listener.as_raw_fd(), TOKEN_LISTENER, libc::EPOLLIN as u32)
            .context("Failed to register listener with epoll")?;
        epoll
            .add(
                state.reactor.eventfd_raw(),
                TOKEN_EVENTFD,
                libc::EPOLLIN as u32,
            )
            .context("Failed to register eventfd with epoll")?;
        epoll
            .add(timerfd.as_raw_fd(), TOKEN_TIMERFD, libc::EPOLLIN as u32)
            .context("Failed to register timerfd with epoll")?;

        Ok(Self {
            state,
            listener,
            epoll,
            timerfd,
            workers: WorkerPool::new(WORKER_POOL_SIZE),
            next_slot_id: 1,
            sessions: HashMap::new(),
            pending_restarts: HashMap::new(),
            maintenance_interval,
            last_maintenance: Instant::now(),
        })
    }

    pub(super) fn run(&mut self) -> Result<()> {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
        let mut pty_buf = [0u8; 4096];

        while self.state.running.load(Ordering::SeqCst) {
            let n = match self.epoll.wait(&mut events, -1) {
                Ok(n) => n,
                Err(e) => {
                    log::error!("epoll_wait error: {:?}", e);
                    break;
                }
            };

            for ev in &events[..n] {
                let token = ev.u64;
                let mask = ev.events;
                match token {
                    TOKEN_LISTENER => self.handle_accept(),
                    TOKEN_EVENTFD => self.handle_commands(),
                    TOKEN_TIMERFD => self.handle_timer_tick(),
                    _ => {
                        let (slot_id, kind) = decode_token(token);
                        match kind {
                            KIND_PTY => self.handle_pty_event(slot_id, mask, &mut pty_buf),
                            KIND_STDERR => self.handle_stderr_event(slot_id, mask, &mut pty_buf),
                            KIND_MOTHER => {
                                self.handle_mother_event(slot_id, mask, &mut pty_buf);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        // Flush remaining PTY logs and unregister all watched FDs cleanly.
        let slot_ids: Vec<u64> = self.sessions.keys().copied().collect();
        for slot_id in slot_ids {
            if let Some(mut sess) = self.sessions.remove(&slot_id) {
                if let Some(ref pty) = sess.pty_master {
                    let _ = drain_pty_nonblocking(
                        pty.as_ref(),
                        &mut pty_buf,
                        &sess.ring_buffer,
                        &self.state,
                        &sess.name,
                        &mut sess.log_writer,
                    );
                    self.epoll.del(pty.as_raw_fd());
                }
                if let Some(ref stderr_fd) = sess.stderr_reader {
                    let _ = drain_stream_nonblocking(
                        stderr_fd,
                        &mut pty_buf,
                        &sess.ring_buffer,
                        &self.state,
                        &sess.name,
                        &mut sess.log_writer,
                        true,
                    );
                    self.epoll.del(stderr_fd.as_raw_fd());
                }
                self.epoll.del(sess.mother_stream.as_raw_fd());
                sess.log_writer.flush_remaining();
            }
        }

        Ok(())
    }

    fn handle_accept(&mut self) {
        loop {
            match self.listener.accept() {
                Ok((stream, _addr)) => {
                    if !self.state.running.load(Ordering::SeqCst) {
                        break;
                    }
                    self.state.touch_activity();
                    if let Err(e) = stream.set_nonblocking(false) {
                        log::error!("Failed to set client stream blocking: {:?}", e);
                        continue;
                    }
                    let state = Arc::clone(&self.state);
                    self.workers.submit_client(move || {
                        let mut s = stream;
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
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    log::error!("Accept error: {:?}", e);
                    break;
                }
            }
        }
    }

    fn handle_commands(&mut self) {
        self.state.reactor.drain_eventfd();
        for cmd in self.state.reactor.pop_all() {
            match cmd {
                ReactorCmd::RegisterSession {
                    session_name,
                    generation,
                    pty_master,
                    stderr_reader,
                    mother_stream,
                    ring_buffer,
                    healthcheck,
                } => {
                    self.register_session(
                        session_name,
                        generation,
                        pty_master,
                        stderr_reader,
                        mother_stream,
                        ring_buffer,
                        healthcheck,
                    );
                }
                ReactorCmd::ScheduleRestart {
                    session_name,
                    generation,
                    restart_at,
                    next_count,
                    exit_code,
                    launch_spec,
                    volumes,
                    cap_add,
                    ring_buffer,
                    healthcheck,
                    stop_flag,
                } => {
                    self.pending_restarts.insert(
                        session_name.clone(),
                        PendingRestart {
                            session_name,
                            generation,
                            restart_at,
                            next_count,
                            exit_code,
                            launch_spec: *launch_spec,
                            volumes,
                            cap_add,
                            ring_buffer,
                            healthcheck,
                            stop_flag,
                        },
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn register_session(
        &mut self,
        session_name: String,
        generation: u32,
        pty_master: Arc<OwnedFd>,
        stderr_reader: Option<OwnedFd>,
        mother_stream: UnixStream,
        ring_buffer: Arc<Mutex<RingBuffer>>,
        healthcheck: Option<crate::healthcheck::HealthcheckConfig>,
    ) {
        if let Err(e) = mother_stream.set_nonblocking(true) {
            log::error!(
                "Failed to set mother_stream non-blocking for '{}': {:?}",
                session_name,
                e
            );
        }

        let slot_id = self.next_slot_id;
        self.next_slot_id = self.next_slot_id.wrapping_add(1).max(1);

        let pty_fd = pty_master.as_raw_fd();
        let mother_fd = mother_stream.as_raw_fd();
        if let Err(e) = self.epoll.add(
            pty_fd,
            encode_token(slot_id, KIND_PTY),
            (libc::EPOLLIN | libc::EPOLLHUP | libc::EPOLLERR) as u32,
        ) {
            log::error!(
                "Failed to add pty_fd to epoll for session '{}': {:?}",
                session_name,
                e
            );
            let _ = mother_stream.shutdown(std::net::Shutdown::Both);
            let state_clone = Arc::clone(&self.state);
            self.workers.submit_bg(move || {
                handle_mother_exit_blocking(&state_clone, &session_name, generation, 127);
            });
            return;
        }
        if let Err(e) = self.epoll.add(
            mother_fd,
            encode_token(slot_id, KIND_MOTHER),
            (libc::EPOLLIN | libc::EPOLLHUP | libc::EPOLLERR) as u32,
        ) {
            log::error!(
                "Failed to add mother_fd to epoll for session '{}': {:?}",
                session_name,
                e
            );
            self.epoll.del(pty_fd);
            let _ = mother_stream.shutdown(std::net::Shutdown::Both);
            let state_clone = Arc::clone(&self.state);
            self.workers.submit_bg(move || {
                handle_mother_exit_blocking(&state_clone, &session_name, generation, 127);
            });
            return;
        }

        if let Some(ref stderr_fd) = stderr_reader
            && let Err(e) = self.epoll.add(
                stderr_fd.as_raw_fd(),
                encode_token(slot_id, KIND_STDERR),
                (libc::EPOLLIN | libc::EPOLLHUP | libc::EPOLLERR) as u32,
            )
        {
            log::error!(
                "Failed to add stderr_fd to epoll for session '{}': {:?}",
                session_name,
                e
            );
            self.epoll.del(pty_fd);
            self.epoll.del(mother_fd);
            let _ = mother_stream.shutdown(std::net::Shutdown::Both);
            let state_clone = Arc::clone(&self.state);
            self.workers.submit_bg(move || {
                handle_mother_exit_blocking(&state_clone, &session_name, generation, 127);
            });
            return;
        }

        let log_path = crate::io_utils::get_log_path(&session_name);
        let log_writer = SessionLogWriter::open(&log_path);

        let hc_state = healthcheck.map(|cfg| {
            let interval = Duration::from_secs(cfg.interval_secs.max(1));
            let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
            let threshold = cfg.retries.max(1);
            HealthcheckState {
                cfg,
                interval,
                timeout,
                threshold,
                consecutive_failures: 0,
                next_check_at: Instant::now() + interval,
                in_flight: None,
            }
        });

        self.sessions.insert(
            slot_id,
            ReactorSession {
                name: session_name,
                generation,
                pty_master: Some(pty_master),
                stderr_reader,
                mother_stream,
                frame_reader: FrameReader::new(),
                ring_buffer,
                log_writer,
                healthcheck: hc_state,
            },
        );
    }

    fn handle_pty_event(&mut self, slot_id: u64, mask: u32, pty_buf: &mut [u8]) {
        let Some(sess) = self.sessions.get_mut(&slot_id) else {
            return;
        };
        let Some(ref pty) = sess.pty_master else {
            return;
        };

        let eof = drain_pty_nonblocking(
            pty.as_ref(),
            pty_buf,
            &sess.ring_buffer,
            &self.state,
            &sess.name,
            &mut sess.log_writer,
        );
        if eof || (mask & (libc::EPOLLHUP | libc::EPOLLERR) as u32) != 0 {
            let _ = drain_pty_nonblocking(
                pty.as_ref(),
                pty_buf,
                &sess.ring_buffer,
                &self.state,
                &sess.name,
                &mut sess.log_writer,
            );
            sess.log_writer.flush_remaining();
            self.epoll.del(pty.as_raw_fd());
            sess.pty_master = None;
        }
    }

    fn handle_stderr_event(&mut self, slot_id: u64, mask: u32, pty_buf: &mut [u8]) {
        let Some(sess) = self.sessions.get_mut(&slot_id) else {
            return;
        };
        let Some(ref stderr_fd) = sess.stderr_reader else {
            return;
        };

        let eof = drain_stream_nonblocking(
            stderr_fd,
            pty_buf,
            &sess.ring_buffer,
            &self.state,
            &sess.name,
            &mut sess.log_writer,
            true,
        );
        if eof || (mask & (libc::EPOLLHUP | libc::EPOLLERR) as u32) != 0 {
            let _ = drain_stream_nonblocking(
                stderr_fd,
                pty_buf,
                &sess.ring_buffer,
                &self.state,
                &sess.name,
                &mut sess.log_writer,
                true,
            );
            sess.log_writer.flush_remaining();
            self.epoll.del(stderr_fd.as_raw_fd());
            sess.stderr_reader = None;
        }
    }

    /// Terminate an unhealthy session whose healthcheck exceeded its retry threshold.
    ///
    /// Signals the inner command process via `pidfd_send_signal` (or host PID) so
    /// PID-namespace PID 1 (`mother_pid`) does not silently ignore `SIGTERM`, and
    /// falls back to `SIGKILL` on `mother_pid` if no command handle is available.
    fn terminate_unhealthy_session(&self, sess_name: &str, mother_pid: Pid) {
        let guard = self.state.active_sessions.lock().unwrap();
        let Some(active) = guard.get(sess_name) else {
            return;
        };
        let current_mother_pid = Some(active.mother_pid);
        let daemon_running = self.state.running.load(Ordering::SeqCst);
        if !should_signal_mother_pid(daemon_running, current_mother_pid, mother_pid) {
            return;
        }
        if active.pidfd.is_some() || (active.command_pid_is_host && active.command_pid > 0) {
            log::warn!(
                "session '{}' exceeded healthcheck retry threshold; signaling command pid={} (mother {:?})",
                sess_name,
                active.command_pid,
                mother_pid
            );
            super::handlers::signal_session_process(
                active.pidfd.as_ref(),
                active.command_pid,
                active.command_pid_is_host,
                Signal::SIGTERM,
            );
        } else {
            log::warn!(
                "session '{}' exceeded healthcheck retry threshold; killing mother {:?}",
                sess_name,
                mother_pid
            );
            let _ = kill(mother_pid, Signal::SIGKILL);
        }
    }

    fn handle_mother_event(&mut self, slot_id: u64, mask: u32, pty_buf: &mut [u8]) {
        let mut primary_exit: Option<i32> = None;

        if let Some(sess) = self.sessions.get_mut(&slot_id) {
            match sess.frame_reader.read_nonblocking(&sess.mother_stream) {
                Ok(FrameReadStatus::Messages(msgs)) => {
                    for msg in msgs {
                        if let Some(code) = self.dispatch_mother_message(slot_id, msg) {
                            primary_exit = Some(code);
                            break;
                        }
                    }
                }
                Ok(FrameReadStatus::Eof(msgs)) => {
                    for msg in msgs {
                        if let Some(code) = self.dispatch_mother_message(slot_id, msg) {
                            primary_exit = Some(code);
                            break;
                        }
                    }
                    if primary_exit.is_none() {
                        primary_exit = Some(127);
                    }
                }
                Err(e) => {
                    log::debug!("mother stream read ended for slot {}: {:?}", slot_id, e);
                    primary_exit = Some(127);
                }
            }

            if primary_exit.is_none() && (mask & (libc::EPOLLHUP | libc::EPOLLERR) as u32) != 0 {
                primary_exit = Some(127);
            }
        }

        if let Some(exit_code) = primary_exit {
            self.on_session_mother_exit(slot_id, exit_code, pty_buf);
        }
    }

    /// Dispatch a single decoded `Message` from a session's `mother_stream`.
    /// Returns `Some(exit_code)` if the primary session process exited.
    fn dispatch_mother_message(&mut self, slot_id: u64, msg: Message) -> Option<i32> {
        let sess = self.sessions.get_mut(&slot_id)?;
        match parse_exec_response_with_id(&msg.payload) {
            Ok((resp, Some(req_id))) => {
                // Check if this matches an in-flight reactor healthcheck probe first.
                if let Some(ref mut hc) = sess.healthcheck
                    && let Some((hc_req_id, _, mother_pid)) = hc.in_flight
                    && hc_req_id == req_id
                {
                    hc.in_flight = None;
                    let ok = resp.exit_code == 0 && resp.error.is_none();
                    if ok {
                        hc.consecutive_failures = 0;
                    } else {
                        hc.consecutive_failures = hc.consecutive_failures.saturating_add(1);
                        log::warn!(
                            "session '{}' healthcheck failed ({}/{})",
                            sess.name,
                            hc.consecutive_failures,
                            hc.threshold
                        );
                        if hc.consecutive_failures >= hc.threshold {
                            let name = sess.name.clone();
                            sess.healthcheck = None;
                            self.terminate_unhealthy_session(&name, mother_pid);
                        }
                    }
                    return None;
                }

                // Otherwise deliver to a waiting `SessionExec` client caller.
                let pending_map = self
                    .state
                    .active_sessions
                    .lock()
                    .unwrap()
                    .get(&sess.name)
                    .map(|s| Arc::clone(&s.session_exec_pending));
                if let Some(map) = pending_map
                    && let Some(tx) = map.lock().unwrap().remove(&req_id)
                {
                    let _ = tx.try_send(resp);
                } else {
                    log::warn!(
                        "session '{}' received stale/unmatched SessionExec response for req_id={}; ignoring",
                        sess.name,
                        req_id
                    );
                }
                None
            }
            Ok((resp, None)) => Some(resp.exit_code),
            Err(_) => Some(127),
        }
    }

    fn on_session_mother_exit(&mut self, slot_id: u64, exit_code: i32, pty_buf: &mut [u8]) {
        let Some(mut sess) = self.sessions.remove(&slot_id) else {
            return;
        };

        // Drain any tail PTY bytes before closing descriptors or notifying waiters.
        if let Some(ref pty) = sess.pty_master {
            let _ = drain_pty_nonblocking(
                pty.as_ref(),
                pty_buf,
                &sess.ring_buffer,
                &self.state,
                &sess.name,
                &mut sess.log_writer,
            );
            self.epoll.del(pty.as_raw_fd());
        }
        if let Some(ref stderr_fd) = sess.stderr_reader {
            let _ = drain_stream_nonblocking(
                stderr_fd,
                pty_buf,
                &sess.ring_buffer,
                &self.state,
                &sess.name,
                &mut sess.log_writer,
                true,
            );
            self.epoll.del(stderr_fd.as_raw_fd());
        }
        sess.log_writer.flush_remaining();
        sess.pty_master = None;
        sess.stderr_reader = None;

        self.epoll.del(sess.mother_stream.as_raw_fd());
        let _ = sess.mother_stream.shutdown(std::net::Shutdown::Both);
        drop(sess.mother_stream);

        // Fail any in-flight sibling SessionExec callers immediately.
        if let Some(map) = self
            .state
            .active_sessions
            .lock()
            .unwrap()
            .get(&sess.name)
            .map(|s| Arc::clone(&s.session_exec_pending))
        {
            map.lock().unwrap().clear();
        }

        let state = Arc::clone(&self.state);
        let session_name = sess.name;
        let generation = sess.generation;
        self.workers.submit_bg(move || {
            handle_mother_exit_blocking(&state, &session_name, generation, exit_code);
        });
    }

    fn handle_timer_tick(&mut self) {
        self.timerfd.drain();
        let now = Instant::now();

        if now.duration_since(self.last_maintenance) >= self.maintenance_interval {
            self.last_maintenance = now;
            let pruned = self.state.prune_dead_children();
            if pruned > 0 {
                log::debug!("Pruned {} dead children", pruned);
            }
            self.state.check_idle_freeze();
            if self.state.is_completely_idle() && self.pending_restarts.is_empty() {
                log::info!("Unified supervisor idle grace elapsed; shutting down cleanly");
                self.state.running.store(false, Ordering::SeqCst);
            }
        }

        // 1. Drive session healthcheck probes (zero dedicated OS threads).
        let slot_ids: Vec<u64> = self.sessions.keys().copied().collect();
        for slot_id in slot_ids {
            self.tick_session_healthcheck(slot_id, now);
        }

        // 2. Drive pending restart backoffs (zero sleeping OS threads).
        let due_names: Vec<String> = self
            .pending_restarts
            .iter()
            .filter(|(_, pr)| {
                now >= pr.restart_at
                    || !self.state.running.load(Ordering::SeqCst)
                    || pr.stop_flag.load(Ordering::SeqCst)
            })
            .map(|(k, _)| k.clone())
            .collect();

        for name in due_names {
            if let Some(pr) = self.pending_restarts.remove(&name) {
                let state = Arc::clone(&self.state);
                if !state.running.load(Ordering::SeqCst) || pr.stop_flag.load(Ordering::SeqCst) {
                    let exit_code = pr.exit_code;
                    self.workers.submit_bg(move || {
                        finalize_dead_session(&state, &pr.session_name, exit_code);
                    });
                } else {
                    self.workers.submit_bg(move || {
                        respawn_session_blocking(
                            &state,
                            &pr.session_name,
                            pr.generation,
                            pr.next_count,
                            pr.exit_code,
                            &pr.launch_spec,
                            &pr.volumes,
                            &pr.cap_add,
                            &pr.ring_buffer,
                            pr.healthcheck,
                            &pr.stop_flag,
                        );
                    });
                }
            }
        }
    }

    fn tick_session_healthcheck(&mut self, slot_id: u64, now: Instant) {
        let Some(sess) = self.sessions.get_mut(&slot_id) else {
            return;
        };
        let Some(ref mut hc) = sess.healthcheck else {
            return;
        };

        // Check in-flight probe timeout first.
        if let Some((_, deadline, mother_pid)) = hc.in_flight {
            if now >= deadline {
                hc.in_flight = None;
                hc.consecutive_failures = hc.consecutive_failures.saturating_add(1);
                log::warn!(
                    "session '{}' healthcheck timed out ({}/{})",
                    sess.name,
                    hc.consecutive_failures,
                    hc.threshold
                );
                if hc.consecutive_failures >= hc.threshold {
                    let name = sess.name.clone();
                    sess.healthcheck = None;
                    self.terminate_unhealthy_session(&name, mother_pid);
                }
            }
            return;
        }

        if now < hc.next_check_at {
            return;
        }
        hc.next_check_at = now + hc.interval;

        let (command_pid, command_pid_is_host, mother_pid, is_frozen, writer, next_id) = {
            let guard = self.state.active_sessions.lock().unwrap();
            let Some(active) = guard.get(&sess.name) else {
                sess.healthcheck = None;
                return;
            };
            (
                active.command_pid,
                active.command_pid_is_host,
                active.mother_pid,
                active.is_frozen,
                active.mother_writer.clone(),
                Arc::clone(&active.session_exec_next_id),
            )
        };

        if is_frozen {
            return;
        }

        let pid_ok = !command_pid_is_host || crate::healthcheck::is_pid_alive(command_pid);
        let probe_cmd = crate::healthcheck::split_probe_command(&hc.cfg.test);

        let sent_req = if pid_ok
            && let (Some(writer), Some((prog, args))) = (writer, probe_cmd)
        {
            let req_id = next_id.fetch_add(1, Ordering::Relaxed);
            let request = ExecRequest {
                command: prog.to_string(),
                args: args.to_vec(),
                env: std::collections::HashMap::new(),
                cwd: None,
                hardware_profile: None,
                session: Some(sess.name.clone()),
                freeze_after: None,
                detach: false,
            };
            if let Ok(mut tagged_payload) = serialize_exec_request(&request) {
                tagged_payload.extend_from_slice(&req_id.to_le_bytes());
                let guard = writer.lock().unwrap();
                if write_message_with_fds(
                    &guard,
                    &Message::new(MessageType::SessionExec, tagged_payload),
                    &[],
                )
                .is_ok()
                {
                    Some(req_id)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        if let Some(req_id) = sent_req {
            hc.in_flight = Some((req_id, now + hc.timeout, mother_pid));
        } else {
            hc.consecutive_failures = hc.consecutive_failures.saturating_add(1);
            log::warn!(
                "session '{}' healthcheck failed ({}/{})",
                sess.name,
                hc.consecutive_failures,
                hc.threshold
            );
            if hc.consecutive_failures >= hc.threshold {
                let name = sess.name.clone();
                sess.healthcheck = None;
                self.terminate_unhealthy_session(&name, mother_pid);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_reader_reassembles_partial_nonblocking_reads() {
        let (mut tx, rx) = UnixStream::pair().expect("socketpair");
        rx.set_nonblocking(true).expect("set_nonblocking");

        let msg1 = Message::new(MessageType::ExecResponse, b"alpha".to_vec());
        let msg2 = Message::new(MessageType::HealthResponse, b"beta-payload".to_vec());
        let mut wire = msg1.serialize().unwrap();
        wire.extend_from_slice(&msg2.serialize().unwrap());

        let mut reader = FrameReader::new();

        // Feed the first 5 bytes (half a header) -> zero complete messages yet.
        tx.write_all(&wire[..5]).unwrap();
        match reader.read_nonblocking(&rx).unwrap() {
            FrameReadStatus::Messages(v) => assert!(v.is_empty()),
            FrameReadStatus::Eof(_) => panic!("unexpected EOF"),
        }

        // Feed remaining bytes -> both frames decoded cleanly.
        tx.write_all(&wire[5..]).unwrap();
        match reader.read_nonblocking(&rx).unwrap() {
            FrameReadStatus::Messages(v) => {
                assert_eq!(v.len(), 2);
                assert_eq!(v[0].msg_type, MessageType::ExecResponse);
                assert_eq!(v[0].payload, b"alpha");
                assert_eq!(v[1].msg_type, MessageType::HealthResponse);
                assert_eq!(v[1].payload, b"beta-payload");
            }
            FrameReadStatus::Eof(_) => panic!("unexpected EOF"),
        }

        drop(tx);
        match reader.read_nonblocking(&rx).unwrap() {
            FrameReadStatus::Eof(v) => assert!(v.is_empty()),
            FrameReadStatus::Messages(_) => panic!("expected EOF"),
        }
    }

    #[test]
    fn epoll_wakes_on_eventfd_and_timerfd() {
        let epoll = Epoll::new().expect("epoll");
        let handle = ReactorHandle::new().expect("eventfd");
        let timer = TimerFd::new().expect("timerfd");
        timer.arm_periodic(Duration::from_millis(20)).expect("arm");

        epoll
            .add(handle.eventfd_raw(), TOKEN_EVENTFD, libc::EPOLLIN as u32)
            .expect("add eventfd");
        epoll
            .add(timer.as_raw_fd(), TOKEN_TIMERFD, libc::EPOLLIN as u32)
            .expect("add timerfd");

        handle.wake();
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 8];
        let mut saw_eventfd = false;
        let mut saw_timerfd = false;
        let deadline = Instant::now() + Duration::from_secs(1);

        while (!saw_eventfd || !saw_timerfd) && Instant::now() < deadline {
            let n = epoll.wait(&mut events, 100).expect("wait");
            for ev in &events[..n] {
                if ev.u64 == TOKEN_EVENTFD {
                    handle.drain_eventfd();
                    saw_eventfd = true;
                } else if ev.u64 == TOKEN_TIMERFD {
                    timer.drain();
                    saw_timerfd = true;
                }
            }
        }
        assert!(saw_eventfd, "expected eventfd wakeup");
        assert!(saw_timerfd, "expected timerfd wakeup");
    }

    #[test]
    fn worker_pool_executes_bg_and_client_jobs() {
        let pool = WorkerPool::new(2);
        let counter = Arc::new(AtomicUsize::new(0));
        let (done_tx, done_rx) = std::sync::mpsc::channel();

        for _ in 0..8 {
            let c = Arc::clone(&counter);
            let tx = done_tx.clone();
            pool.submit_bg(move || {
                c.fetch_add(1, Ordering::SeqCst);
                let _ = tx.send(());
            });
        }
        for _ in 0..8 {
            done_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("job completed");
        }
        assert_eq!(counter.load(Ordering::SeqCst), 8);
    }
}
