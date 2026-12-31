//! Public client helpers, background daemon launcher, and signal relay.

use super::*;

pub fn exec_session_in_daemon(socket_path: &Path, request: &ExecRequest) -> Result<ExecResponse> {
    let payload = serialize_exec_request(request)?;
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to daemon at {:?}", socket_path))?;

    let msg = Message::new(MessageType::Exec, payload);
    write_message(&mut stream, &msg)?;

    let mut fds = Vec::new();
    let response = read_message_with_fds(&stream, &mut fds)?;

    if response.msg_type == MessageType::Error {
        close_fds(&fds);
        let err_msg = parse_exec_response(&response.payload)
            .ok()
            .and_then(|r| r.error)
            .unwrap_or_else(|| String::from_utf8_lossy(&response.payload).to_string());
        anyhow::bail!("{}", err_msg);
    }

    if request.detach {
        close_fds(&fds);
        if response.msg_type == MessageType::ExecResponse {
            let resp = parse_exec_response(&response.payload)?;
            if let Some(err) = resp.error {
                anyhow::bail!("{}", err);
            }
            return Ok(resp);
        }
        anyhow::bail!("Unexpected response from daemon: {:?}", response.msg_type);
    } else {
        if response.msg_type != MessageType::Attach || fds.is_empty() {
            close_fds(&fds);
            anyhow::bail!("Invalid attach response from daemon");
        }
        let relay_fd = fds[0];
        if fds.len() > 1 {
            close_fds(&fds[1..]);
        }
        let relay_stream = unsafe { UnixStream::from_raw_fd(relay_fd) };
        let _raw_guard = crate::daemon::pty::RawTerminalGuard::enter();
        let (code, exited) = proxy_attached_session(&stream, &relay_stream)?;
        if !exited {
            anyhow::bail!("Connection to warm daemon closed before session exited");
        }
        if let Some(ref name) = request.session {
            let _ = crate::session::FragmentStore::delete_session(name);
        }
        Ok(ExecResponse {
            exit_code: code,
            pid: 0,
            error: None,
        })
    }
}

pub fn freeze_session(socket_path: &Path, session_name: &str) -> Result<()> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to daemon at {:?}", socket_path))?;
    let msg = Message::new(MessageType::Freeze, session_name.as_bytes().to_vec());
    write_message(&mut stream, &msg)?;
    let resp = read_message(&mut stream)?;
    if resp.msg_type == MessageType::Error {
        let err = parse_exec_response(&resp.payload)
            .ok()
            .and_then(|r| r.error)
            .unwrap_or_else(|| String::from_utf8_lossy(&resp.payload).to_string());
        anyhow::bail!("{}", err);
    }
    Ok(())
}

pub fn unfreeze_session(socket_path: &Path, session_name: &str) -> Result<()> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to daemon at {:?}", socket_path))?;
    let msg = Message::new(MessageType::Unfreeze, session_name.as_bytes().to_vec());
    write_message(&mut stream, &msg)?;
    let resp = read_message(&mut stream)?;
    if resp.msg_type == MessageType::Error {
        let err = parse_exec_response(&resp.payload)
            .ok()
            .and_then(|r| r.error)
            .unwrap_or_else(|| String::from_utf8_lossy(&resp.payload).to_string());
        anyhow::bail!("{}", err);
    }
    Ok(())
}

pub fn attach_session(socket_path: &Path, session_name: &str) -> Result<i32> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to daemon at {:?}", socket_path))?;

    let msg = Message::new(MessageType::Attach, session_name.as_bytes().to_vec());
    write_message(&mut stream, &msg)?;

    let mut fds = Vec::new();
    let response = read_message_with_fds(&stream, &mut fds)?;

    if response.msg_type == MessageType::Error {
        close_fds(&fds);
        let err_msg = parse_exec_response(&response.payload)
            .ok()
            .and_then(|r| r.error)
            .unwrap_or_else(|| String::from_utf8_lossy(&response.payload).to_string());
        anyhow::bail!("{}", err_msg);
    }

    if response.msg_type == MessageType::ExecResponse {
        close_fds(&fds);
        let resp = parse_exec_response(&response.payload)?;
        println!("Session has exited with code {}", resp.exit_code);
        return Ok(resp.exit_code);
    }

    if response.msg_type != MessageType::Attach || fds.is_empty() {
        close_fds(&fds);
        anyhow::bail!("Invalid attach response from daemon");
    }

    let relay_fd = fds[0];
    if fds.len() > 1 {
        close_fds(&fds[1..]);
    }
    let relay_stream = unsafe { UnixStream::from_raw_fd(relay_fd) };

    let _raw_guard = crate::daemon::pty::RawTerminalGuard::enter();

    let (code, _exited) = proxy_attached_session(&stream, &relay_stream)?;
    Ok(code)
}

fn proxy_attached_session(control: &UnixStream, relay: &UnixStream) -> Result<(i32, bool)> {
    let control_fd = control.as_raw_fd();
    let is_tty = std::io::IsTerminal::is_terminal(&std::io::stdin());

    let mut buf = [0u8; 4096];
    let mut last_ws: (u16, u16) = (0, 0);

    let check_winsize = |ctrl: &UnixStream, lws: &mut (u16, u16)| {
        if is_tty
            && let Ok((rows, cols)) = kernel_rs::tty_get_winsize(libc::STDIN_FILENO)
            && (rows, cols) != *lws
        {
            *lws = (rows, cols);
            let mut payload = Vec::with_capacity(4);
            payload.extend_from_slice(&rows.to_le_bytes());
            payload.extend_from_slice(&cols.to_le_bytes());
            let msg = Message::new(MessageType::Resize, payload);
            let _ = write_message(&mut (&*ctrl), &msg);
        }
    };

    check_winsize(control, &mut last_ws);
    let _signal_relay = SignalRelay::install(control_fd);

    loop {
        check_winsize(control, &mut last_ws);

        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        use std::os::unix::io::AsFd;

        let stdin = std::io::stdin();
        let (r0, r1, r2) = {
            let mut pfds = [
                PollFd::new(control.as_fd(), PollFlags::POLLIN),
                PollFd::new(relay.as_fd(), PollFlags::POLLIN),
                PollFd::new(stdin.as_fd(), PollFlags::POLLIN),
            ];
            match poll(&mut pfds, PollTimeout::from(100u16)) {
                Ok(_) => (
                    pfds[0].revents().unwrap_or(PollFlags::empty()),
                    pfds[1].revents().unwrap_or(PollFlags::empty()),
                    pfds[2].revents().unwrap_or(PollFlags::empty()),
                ),
                Err(nix::errno::Errno::EINTR) => continue,
                Err(_) => break,
            }
        };

        if r0.contains(PollFlags::POLLIN) {
            let mut fds = Vec::new();
            if let Ok(msg) = read_message_with_fds(control, &mut fds) {
                close_fds(&fds);
                if msg.msg_type == MessageType::ExecResponse
                    && let Ok(resp) = parse_exec_response(&msg.payload)
                {
                    return Ok((resp.exit_code, true));
                }
            }
            break;
        }

        if r1.contains(PollFlags::POLLIN) {
            match nix::unistd::read(relay, &mut buf) {
                Ok(n) if n > 0 => {
                    let _ = std::io::stdout().write_all(&buf[..n]);
                    let _ = std::io::stdout().flush();
                }
                _ => break,
            }
        }

        if r2.contains(PollFlags::POLLIN)
            && let Ok(n) = nix::unistd::read(&stdin, &mut buf)
            && n > 0
        {
            let _ = (&*relay).write_all(&buf[..n]);
        }

        if (r0 | r1).intersects(PollFlags::POLLHUP | PollFlags::POLLERR) {
            break;
        }
    }

    Ok((0, false))
}

/// Execute a headless command on a running warm daemon or unified supervisor
/// with captured stdout and stderr streams (`stream_id = 1` for stdout, `2` for stderr).
///
/// When `request.session` is `Some(name)`, routes via `MessageType::SessionExec`
/// so the command runs inside that live session's mother, namespaces, and writable
/// overlay layer. When `request.session` is `None`, routes via `MessageType::Exec`.
#[cfg(feature = "docker-api")]
pub fn exec_oneshot_headless<F>(
    socket_path: &Path,
    request: &ExecRequest,
    mut on_output: F,
) -> Result<ExecResponse>
where
    F: FnMut(u8, &[u8]) -> bool,
{
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use std::os::unix::io::AsFd;

    let req = request.clone();
    let msg_type = if req.session.is_some() {
        MessageType::SessionExec
    } else {
        MessageType::Exec
    };
    let payload = serialize_exec_request(&req)?;

    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to daemon at {:?}", socket_path))?;
    stream.set_read_timeout(None).ok();
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();

    let devnull = nix::fcntl::open(
        c"/dev/null",
        nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )
    .context("open /dev/null for headless exec stdin")?;
    let (stdout_r, stdout_w) =
        nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC | nix::fcntl::OFlag::O_NONBLOCK)
            .context("create stdout pipe for headless exec")?;
    let (stderr_r, stderr_w) =
        nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC | nix::fcntl::OFlag::O_NONBLOCK)
            .context("create stderr pipe for headless exec")?;

    let msg = Message::new(msg_type, payload);
    let stdio = [
        devnull.as_raw_fd(),
        stdout_w.as_raw_fd(),
        stderr_w.as_raw_fd(),
    ];
    write_message_with_fds(&stream, &msg, &stdio)
        .context("Failed to send headless exec request to daemon")?;

    // Close write ends in the client so read ends hit EOF when the child exits.
    drop(devnull);
    drop(stdout_w);
    drop(stderr_w);

    if req.detach {
        drop(stdout_r);
        drop(stderr_r);
        let response = read_message(&mut stream)
            .context("Failed to read detached exec response from daemon")?;
        if !matches!(
            response.msg_type,
            MessageType::ExecResponse | MessageType::Error
        ) {
            anyhow::bail!("Unexpected response type from daemon: {:?}", response.msg_type);
        }
        let parsed = parse_exec_response(&response.payload)?;
        if let Some(err) = parsed.error {
            anyhow::bail!("{}", err);
        }
        return Ok(parsed);
    }

    const MAX_DRAIN_ITERS: usize = 512;
    const POST_EOF_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    let mut buf = [0u8; 8192];
    let mut stdout_open = true;
    let mut stderr_open = true;
    let mut pipes_closed_at: Option<std::time::Instant> = None;
    let mut final_resp: Option<ExecResponse> = None;

    let drain_pipe = |fd: &std::os::unix::io::OwnedFd,
                      stream_id: u8,
                      open: &mut bool,
                      buf: &mut [u8],
                      cb: &mut F| {
        for _ in 0..MAX_DRAIN_ITERS {
            match nix::unistd::read(fd, buf) {
                Ok(n) if n > 0 => {
                    if !cb(stream_id, &buf[..n]) {
                        *open = false;
                        break;
                    }
                }
                Ok(_) => {
                    *open = false;
                    break;
                }
                Err(nix::errno::Errno::EINTR) => continue,
                Err(nix::errno::Errno::EAGAIN) => break,
                Err(_) => {
                    *open = false;
                    break;
                }
            }
        }
    };

    loop {
        if !stdout_open && !stderr_open {
            let closed_at = *pipes_closed_at.get_or_insert_with(std::time::Instant::now);
            if closed_at.elapsed() >= POST_EOF_TIMEOUT {
                break;
            }
        }

        let mut pfds = Vec::with_capacity(3);
        pfds.push(PollFd::new(stream.as_fd(), PollFlags::POLLIN));
        let out_idx = if stdout_open {
            let i = pfds.len();
            pfds.push(PollFd::new(stdout_r.as_fd(), PollFlags::POLLIN));
            Some(i)
        } else {
            None
        };
        let err_idx = if stderr_open {
            let i = pfds.len();
            pfds.push(PollFd::new(stderr_r.as_fd(), PollFlags::POLLIN));
            Some(i)
        } else {
            None
        };

        match poll(&mut pfds, PollTimeout::from(100u16)) {
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => break,
        }

        if let Some(i) = out_idx {
            let rev = pfds[i].revents().unwrap_or(PollFlags::empty());
            if rev.contains(PollFlags::POLLIN) {
                drain_pipe(&stdout_r, 1, &mut stdout_open, &mut buf, &mut on_output);
            } else if rev.intersects(PollFlags::POLLHUP | PollFlags::POLLERR) {
                stdout_open = false;
            }
        }
        if let Some(i) = err_idx {
            let rev = pfds[i].revents().unwrap_or(PollFlags::empty());
            if rev.contains(PollFlags::POLLIN) {
                drain_pipe(&stderr_r, 2, &mut stderr_open, &mut buf, &mut on_output);
            } else if rev.intersects(PollFlags::POLLHUP | PollFlags::POLLERR) {
                stderr_open = false;
            }
        }

        let r0 = pfds[0].revents().unwrap_or(PollFlags::empty());
        if r0.contains(PollFlags::POLLIN) {
            let msg = read_message(&mut stream)
                .context("Failed to read exec response from daemon")?;
            if matches!(msg.msg_type, MessageType::ExecResponse | MessageType::Error) {
                let parsed = parse_exec_response(&msg.payload)?;
                if stdout_open {
                    drain_pipe(&stdout_r, 1, &mut stdout_open, &mut buf, &mut on_output);
                }
                if stderr_open {
                    drain_pipe(&stderr_r, 2, &mut stderr_open, &mut buf, &mut on_output);
                }
                final_resp = Some(parsed);
                break;
            }
        } else if r0.intersects(PollFlags::POLLHUP | PollFlags::POLLERR) {
            if stdout_open {
                drain_pipe(&stdout_r, 1, &mut stdout_open, &mut buf, &mut on_output);
            }
            if stderr_open {
                drain_pipe(&stderr_r, 2, &mut stderr_open, &mut buf, &mut on_output);
            }
            break;
        }
    }

    match final_resp {
        Some(resp) => {
            if let Some(err) = resp.error {
                anyhow::bail!("{}", err);
            }
            Ok(resp)
        }
        None => anyhow::bail!("Warm daemon closed connection before returning exec status"),
    }
}

/// Set up Ctrl+C handler
pub(super) fn ctrlc_handler<F>(f: F) -> Result<()>
where
    F: FnMut() + Send + 'static,
{
    ctrlc::set_handler(f).context("Failed to set Ctrl+C handler")
}

/// Detach the daemon from the session of the process that launched it.
///
/// `start_daemon_background` spawns the daemon with a plain `Command`, so it
/// inherits the launcher's session and process group: a `Ctrl+C` in the shell
/// that ran `phantom warm create` would signal the daemon and every warm child.
pub(super) fn detach_daemon_session() {
    // EPERM means the caller already leads a session: nothing to detach.
    if let Err(err) = nix::unistd::setsid()
        && err != nix::errno::Errno::EPERM
    {
        log::warn!("setsid() failed: {}", err);
    }

    // A detached daemon has no controlling terminal, but an explicit SIGHUP
    // (supervisor restart, shell job cleanup) must not take it down.
    // SAFETY: signal(2) with SIG_IGN and a valid signal number.
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }

    // The launcher exits as soon as the socket is ready; clear any inherited
    // parent-death signal so that does not kill the daemon.
    if let Err(err) = nix::sys::prctl::set_pdeathsig(None) {
        log::warn!("PR_SET_PDEATHSIG(0) failed: {}", err);
    }
}

/// Start daemon in background
pub fn start_daemon_background(config: DaemonConfig) -> Result<u32> {
    use std::process::Stdio;

    let socket_path = config.socket_path.clone();
    let rootfs_path = config.rootfs_path.clone();

    // Fork the daemon process
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("--internal-warm-daemon");
    cmd.arg("--socket");
    cmd.arg(&socket_path);
    cmd.arg("--rootfs");
    cmd.arg(&rootfs_path);
    cmd.arg("--profile");
    cmd.arg(&config.security_profile);
    cmd.arg("--image");
    cmd.arg(&config.image);
    cmd.arg("--max-sessions");
    cmd.arg(config.max_sessions.to_string());

    if let Some(ref profile) = config.hardware_profile {
        cmd.arg("--cpu-count");
        cmd.arg(profile.cpu_count.to_string());
        cmd.arg("--memory-mb");
        cmd.arg(profile.memory_mb.to_string());
    }

    cmd.stdin(Stdio::null());

    // Keep the daemon's output. A daemon that dies silently is undiagnosable,
    // and both the logger (stdout) and panic messages (stderr) would otherwise
    // disappear into /dev/null. Name the log after the image so `warm list` and
    // the log agree: the rootfs path ends in the image reference.
    let log_name = rootfs_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&config.mother_name)
        .to_string();
    let log_path = crate::config::PhantomPaths::new()
        .logs()
        .join(format!("{}-daemon.log", log_name));
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path);
    let (stdout, stderr) = match log_file {
        Ok(file) => {
            let stderr = file.try_clone().map(Stdio::from).unwrap_or(Stdio::null());
            (Stdio::from(file), stderr)
        }
        Err(_) => (Stdio::null(), Stdio::null()),
    };
    cmd.stdout(stdout);
    cmd.stderr(stderr);

    let mut child = cmd.spawn().context("Failed to spawn daemon")?;
    let pid = child.id();

    // Wait for socket to be ready
    for _ in 0..50 {
        std::thread::sleep(std::time::Duration::from_millis(20));

        // If the daemon exited early, reap it and report the failure instead of
        // waiting the full timeout and leaving a zombie behind.
        if let Ok(Some(status)) = child.try_wait() {
            anyhow::bail!("Daemon exited during startup with status: {}", status);
        }

        if socket_path.exists() {
            // A bare connect would leave the daemon reading an empty frame, so
            // probe with a real health handshake: ready means "answers", not
            // "listening".
            if ping_daemon(&socket_path).unwrap_or(false) {
                return Ok(pid);
            }
        }
    }

    // Startup timed out: do not leave an orphaned daemon or zombie process.
    let _ = child.kill();
    let _ = child.wait();

    anyhow::bail!("Daemon failed to start (socket not ready)");
}

/// Whether an error just means the client hung up (killed, terminal closed).
pub(super) fn is_client_gone(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            )
        })
    })
}

/// Ping a running daemon via Unix socket to verify it is responsive
pub fn ping_daemon(socket_path: &Path) -> Result<bool> {
    let mut stream = match std::os::unix::net::UnixStream::connect(socket_path) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };

    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .ok();
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(1)))
        .ok();

    let msg = Message::new(MessageType::HealthCheck, vec![]);
    if write_message(&mut stream, &msg).is_err() {
        return Ok(false);
    }

    // read_message validates magic, version and the length bound, so a broken
    // or malicious peer cannot make us allocate an absurd buffer.
    match read_message(&mut stream) {
        Ok(response) => Ok(response.msg_type == MessageType::HealthResponse),
        Err(_) => Ok(false),
    }
}

/// Connect to running daemon and send exec request with auto-reconnect retries and timeouts
/// Socket the terminal-signal handler writes to. `-1` means "no warm run in
/// progress", in which case the handler does nothing.
static SIGNAL_SOCKET_FD: AtomicI32 = AtomicI32::new(-1);

/// Async-signal-safe relay: forward the signal number to the daemon as one byte.
///
/// A warm command runs in the mother's PID namespace, so the CLI cannot signal
/// it directly. The daemon polls this byte and asks the mother to deliver the
/// signal, which is the only process that can.
extern "C" fn relay_terminal_signal(signo: libc::c_int) {
    let fd = SIGNAL_SOCKET_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte = [signo as u8];
        // SAFETY: write(2) is async-signal-safe.
        unsafe {
            libc::write(fd, byte.as_ptr() as *const libc::c_void, 1);
        }
    }
}

/// Installs SIGINT/SIGTERM handlers for the lifetime of one warm request and
/// restores the previous dispositions on drop.
struct SignalRelay {
    fd: RawFd,
    previous_int: libc::sigaction,
    previous_term: libc::sigaction,
}

impl SignalRelay {
    fn install(fd: RawFd) -> Option<Self> {
        // Claim the global slot exclusively so concurrent or nested callers
        // cannot clobber an active relay's socket fd or signal dispositions.
        if SIGNAL_SOCKET_FD
            .compare_exchange(-1, fd, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return None;
        }

        // SAFETY: zeroed sigaction is a valid starting point; sigemptyset
        // initialises the mask and sa_sigaction holds a valid handler.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = relay_terminal_signal as *const () as usize;
            action.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);

            let mut previous_int: libc::sigaction = std::mem::zeroed();
            let mut previous_term: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGINT, &action, &mut previous_int) != 0 {
                SIGNAL_SOCKET_FD.store(-1, Ordering::SeqCst);
                return None;
            }
            if libc::sigaction(libc::SIGTERM, &action, &mut previous_term) != 0 {
                libc::sigaction(libc::SIGINT, &previous_int, std::ptr::null_mut());
                SIGNAL_SOCKET_FD.store(-1, Ordering::SeqCst);
                return None;
            }

            Some(Self {
                fd,
                previous_int,
                previous_term,
            })
        }
    }
}

impl Drop for SignalRelay {
    fn drop(&mut self) {
        if SIGNAL_SOCKET_FD
            .compare_exchange(self.fd, -1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            // SAFETY: restoring the dispositions captured at install time.
            unsafe {
                libc::sigaction(libc::SIGINT, &self.previous_int, std::ptr::null_mut());
                libc::sigaction(libc::SIGTERM, &self.previous_term, std::ptr::null_mut());
            }
        }
    }
}

pub fn exec_in_daemon(socket_path: &Path, request: &ExecRequest) -> Result<ExecResponse> {
    if request.session.is_some() {
        return exec_session_in_daemon(socket_path, request);
    }

    // Reject requests whose length-prefixed fields cannot be represented by the
    // wire format instead of silently truncating them with `as u16`/`as u8`.
    let payload = serialize_exec_request(request)?;

    // Interactive runs get a pty owned by this process. Passing the caller's
    // own terminal instead would hand the command a descriptor it cannot read
    // (it is in the mother's session), so shells would run without job control
    // and anything reading stdin would see EIO.
    let mut pty = crate::daemon::pty::PtySession::open();

    let mut last_err = None;

    // Retry up to 3 times before failing back to cold execution
    for attempt in 1..=3 {
        let stream = match std::os::unix::net::UnixStream::connect(socket_path) {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(anyhow::anyhow!(
                    "Failed to connect to daemon at {:?}: {}",
                    socket_path,
                    e
                ));
                std::thread::sleep(std::time::Duration::from_millis(50 * attempt as u64));
                continue;
            }
        };

        // Only the write side has a deadline: it guards a daemon that stopped
        // reading. The response must be allowed to take as long as the command
        // does — a fixed read deadline used to abort (and re-run) any command
        // that lived longer than 5 seconds.
        stream.set_read_timeout(None).ok();
        stream
            .set_write_timeout(Some(std::time::Duration::from_secs(5)))
            .ok();

        let mut stream = stream;

        // From here on, Ctrl+C is relayed to the command instead of killing the
        // CLI and leaving the command orphaned.
        let _signal_relay = SignalRelay::install(stream.as_raw_fd());

        // A previous attempt handed its pty to the daemon and closed the slave
        // here, so a retry needs a fresh one; the raw-mode terminal is kept.
        if let Some(session) = pty.as_mut()
            && session.slave_fd() < 0
            && !session.reopen()
        {
            pty = None;
        }

        // Send request, handing the daemon our stdio so the command writes to
        // the caller's terminal instead of /dev/null (warm-exec-v2 D2). With a
        // pty, all three streams are the same slave; the client keeps only the
        // master.
        let msg = Message::new(MessageType::Exec, payload.clone());
        let stdio: Vec<RawFd> = match pty.as_ref() {
            Some(session) => vec![session.slave_fd(); 3],
            None => vec![libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO],
        };
        if let Err(e) = write_message_with_fds(&stream, &msg, &stdio) {
            // D4: never retry once we have attempted to send the Exec frame, to
            // avoid duplicate execution of non-idempotent commands.
            return Err(anyhow::anyhow!("Failed to send request to daemon: {}", e));
        }

        // The daemon holds its own copy now; the client's would keep the pty
        // from ever reporting EOF.
        if let Some(session) = pty.as_mut() {
            session.close_slave();
        }

        // Read the response, proxying the terminal while the command runs.
        // D4: the request has already been handed to the daemon; return read/proxy
        // failures directly instead of re-executing the command on a new connection.
        let response = match pty.as_mut() {
            Some(session) => session
                .proxy(&stream)
                .map_err(|e| anyhow::anyhow!("Failed to read response from daemon: {}", e))?,
            None => read_message(&mut stream)
                .map_err(|e| anyhow::anyhow!("Failed to read response from daemon: {}", e))?,
        };

        if !matches!(
            response.msg_type,
            MessageType::ExecResponse | MessageType::Error
        ) {
            return Err(anyhow::anyhow!(
                "Unexpected response type from daemon: {:?}",
                response.msg_type
            ));
        }

        return parse_exec_response(&response.payload);
    }

    Err(last_err
        .unwrap_or_else(|| anyhow::anyhow!("Failed to communicate with daemon after 3 attempts")))
}

/// Connect to running daemon and get metrics
pub fn get_metrics_from_daemon(socket_path: &Path) -> Result<MetricsResponse> {
    let mut stream = std::os::unix::net::UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to daemon at {:?}", socket_path))?;

    // Without timeouts a wedged daemon makes this call hang forever.
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();

    // Send GetMetrics request (empty payload)
    let msg = Message::new(MessageType::GetMetrics, vec![]);
    write_message(&mut stream, &msg)?;

    // Read response
    let response = read_message(&mut stream).context("Failed to read metrics response")?;
    if response.msg_type != MessageType::MetricsResponse {
        anyhow::bail!(
            "Unexpected response type from daemon: {:?}",
            response.msg_type
        );
    }

    // Parse MetricsResponse: [uptime:8][total:8][failed:8][successful:8][avg_ms:8][children:4][cgroup:1][prometheus_len:2][prometheus]
    let mut reader = PayloadReader::new(&response.payload);

    let uptime_secs = reader.read_u64("uptime")?;
    let total_requests = reader.read_u64("total requests")?;
    let failed_requests = reader.read_u64("failed requests")?;
    let successful_requests = reader.read_u64("successful requests")?;
    let avg_response_time_ms = f64::from_bits(reader.read_u64("avg response time")?);
    let active_children = reader.read_u32("active children")? as usize;
    let cgroup_active = reader.read_u8("cgroup active")? != 0;
    let prometheus_len = reader.read_u16("prometheus length")? as usize;
    let prometheus_metrics =
        String::from_utf8_lossy(reader.take(prometheus_len, "prometheus metrics")?).to_string();

    Ok(MetricsResponse {
        uptime_secs,
        total_requests,
        failed_requests,
        successful_requests,
        avg_response_time_ms,
        active_children,
        cgroup_active,
        prometheus_metrics,
    })
}

/// Entry point for running as a warm daemon
/// Called when --internal-warm-daemon flag is detected in main()
///
/// `WarmDaemon::run` builds its own Tokio runtime and blocks on it, which
/// panics with "Cannot start a runtime from within a runtime" when called from
/// `#[tokio::main]`. Run it on a dedicated OS thread so it owns a fresh runtime.
pub fn run_daemon_mode(args: &[String]) -> anyhow::Result<()> {
    let args = args.to_vec();
    std::thread::Builder::new()
        .name("warm-daemon".to_string())
        .spawn(move || daemon_main(&args))
        .context("Failed to spawn warm daemon thread")?
        .join()
        .map_err(|_| anyhow::anyhow!("Warm daemon thread panicked"))?
}

fn daemon_main(args: &[String]) -> anyhow::Result<()> {
    use clap::Parser;

    #[derive(Parser)]
    struct DaemonArgs {
        #[arg(long, hide = true)]
        internal_warm_daemon: bool,

        #[arg(long)]
        socket: String,

        #[arg(long)]
        rootfs: String,

        #[arg(long, default_value = "1")]
        cpu_count: usize,

        #[arg(long, default_value = "512")]
        memory_mb: usize,

        /// Security profile the mother is sandboxed with (bound at startup).
        #[arg(long, default_value = "sandbox")]
        profile: String,

        /// Image reference the daemon is serving.
        #[arg(long, default_value = "")]
        image: String,

        /// Maximum concurrent sessions hosted on this daemon.
        #[arg(long, default_value_t = 16)]
        max_sessions: usize,

        /// Target number of pre-sandboxed single-use warm mothers kept ready.
        #[arg(long, default_value_t = 1)]
        pool_size: usize,
    }

    let args = DaemonArgs::parse_from(args);

    let derived_image = if !args.image.is_empty() {
        args.image
    } else {
        PathBuf::from(&args.rootfs)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&args.profile)
            .to_string()
    };

    let config = DaemonConfig {
        socket_path: PathBuf::from(args.socket),
        rootfs_path: PathBuf::from(args.rootfs),
        hardware_profile: Some(HardwareProfile {
            cpu_affinity: None,
            numa_node: None,
            cpu_count: args.cpu_count,
            memory_mb: args.memory_mb,
        }),
        metrics_port: 9090,
        mother_name: args.profile.clone(),
        security_profile: args.profile,
        image: derived_image,
        max_sessions: args.max_sessions,
        layers_path: crate::config::PhantomPaths::new().layers(),
        pool_size: args.pool_size.max(1),
    };

    let mut daemon = WarmDaemon::new(config)?;
    daemon.run()?;

    Ok(())
}

/// Ensure the single unified on-demand supervisor (`<runtime_dir>/supervisor.sock`)
/// is running and responsive, auto-starting it under an advisory lock if needed.
pub fn ensure_supervisor() -> Result<PathBuf> {
    use std::process::Stdio;

    let paths = crate::config::PhantomPaths::new();
    let socket_path = paths.supervisor_socket();

    if socket_path.exists() && ping_daemon(&socket_path).unwrap_or(false) {
        return Ok(socket_path);
    }

    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create supervisor dir {:?}", parent))?;
    }

    let lock_path = paths.supervisor_lock();
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("Failed to open supervisor lock {:?}", lock_path))?;
    lock_file
        .lock()
        .with_context(|| format!("Failed to acquire supervisor lock {:?}", lock_path))?;

    // Double-check after acquiring lock in case another process just started it.
    if socket_path.exists() && ping_daemon(&socket_path).unwrap_or(false) {
        return Ok(socket_path);
    }

    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("--internal-supervisor");
    cmd.arg("--socket");
    cmd.arg(&socket_path);
    cmd.arg("--max-sessions");
    cmd.arg("64");
    cmd.arg("--idle-grace-secs");
    cmd.arg("5");
    cmd.stdin(Stdio::null());

    let log_dir = paths.logs();
    let _ = fs::create_dir_all(&log_dir);
    let log_path = log_dir.join("supervisor.log");
    let (stdout, stderr) = match fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        Ok(file) => {
            let stderr = file.try_clone().map(Stdio::from).unwrap_or(Stdio::null());
            (Stdio::from(file), stderr)
        }
        Err(_) => (Stdio::null(), Stdio::null()),
    };
    cmd.stdout(stdout);
    cmd.stderr(stderr);

    let mut child = cmd.spawn().context("Failed to spawn unified supervisor")?;

    for _ in 0..50 {
        std::thread::sleep(Duration::from_millis(20));
        if let Ok(Some(status)) = child.try_wait() {
            anyhow::bail!("Unified supervisor exited during startup with status: {}", status);
        }
        if socket_path.exists() && ping_daemon(&socket_path).unwrap_or(false) {
            return Ok(socket_path);
        }
    }

    let _ = child.kill();
    let _ = child.wait();
    anyhow::bail!("Unified supervisor failed to start (socket not ready)")
}

/// Ask the unified supervisor to ensure a warm mother pool of `size` for `(image, security_profile)`.
pub fn pool_ensure(socket_path: &Path, req: &PoolEnsureRequest) -> Result<()> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to supervisor at {:?}", socket_path))?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    let payload = serde_json::to_vec(req)?;
    write_message(&mut stream, &Message::new(MessageType::PoolEnsure, payload))?;
    let resp = read_message(&mut stream)?;
    if resp.msg_type == MessageType::Error {
        let parsed = parse_exec_response(&resp.payload).ok();
        anyhow::bail!(
            "{}",
            parsed
                .and_then(|r| r.error)
                .unwrap_or_else(|| "PoolEnsure failed".to_string())
        );
    }
    Ok(())
}

/// Ask the unified supervisor to remove a warm mother pool for `image` (optionally scoped to a profile).
pub fn pool_remove(socket_path: &Path, req: &PoolRemoveRequest) -> Result<()> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to supervisor at {:?}", socket_path))?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    let payload = serde_json::to_vec(req)?;
    write_message(&mut stream, &Message::new(MessageType::PoolRemove, payload))?;
    let resp = read_message(&mut stream)?;
    if resp.msg_type == MessageType::Error {
        let parsed = parse_exec_response(&resp.payload).ok();
        anyhow::bail!(
            "{}",
            parsed
                .and_then(|r| r.error)
                .unwrap_or_else(|| "PoolRemove failed".to_string())
        );
    }
    Ok(())
}

/// List active warm pools managed by the unified supervisor.
pub fn pool_list(socket_path: &Path) -> Result<Vec<PoolStatusEntry>> {
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("Failed to connect to supervisor at {:?}", socket_path))?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    write_message(&mut stream, &Message::new(MessageType::PoolList, vec![]))?;
    let resp = read_message(&mut stream)?;
    if resp.msg_type != MessageType::PoolListResponse {
        anyhow::bail!("Unexpected response type for PoolList: {:?}", resp.msg_type);
    }
    let entries: Vec<PoolStatusEntry> = serde_json::from_slice(&resp.payload)?;
    Ok(entries)
}

/// Entry point for running as the unified on-demand supervisor (`--internal-supervisor`).
pub fn run_supervisor_mode(args: &[String]) -> anyhow::Result<()> {
    let args = args.to_vec();
    std::thread::Builder::new()
        .name("phantom-supervisor".to_string())
        .spawn(move || supervisor_main(&args))
        .context("Failed to spawn supervisor thread")?
        .join()
        .map_err(|_| anyhow::anyhow!("Unified supervisor thread panicked"))?
}

fn supervisor_main(args: &[String]) -> anyhow::Result<()> {
    use clap::Parser;

    #[derive(Parser)]
    struct SupervisorArgs {
        #[arg(long, hide = true)]
        internal_supervisor: bool,

        #[arg(long)]
        socket: String,

        #[arg(long, default_value_t = 64)]
        max_sessions: usize,

        #[arg(long, default_value_t = 5)]
        idle_grace_secs: u64,
    }

    let args = SupervisorArgs::parse_from(args);
    let config = DaemonConfig {
        socket_path: PathBuf::from(args.socket),
        rootfs_path: PathBuf::new(),
        hardware_profile: None,
        metrics_port: 0,
        mother_name: "sandbox".to_string(),
        security_profile: "sandbox".to_string(),
        image: String::new(),
        max_sessions: args.max_sessions,
        layers_path: crate::config::PhantomPaths::new().layers(),
        pool_size: 0,
    };

    let mut daemon = WarmDaemon::new_unified(config, Duration::from_secs(args.idle_grace_secs))?;
    daemon.run()?;
    Ok(())
}
