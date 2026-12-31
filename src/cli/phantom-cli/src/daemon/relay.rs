//! Detached PTY relay child for restored sessions (`--internal-session-relay`).
//!
//! Speaks the same Unix-socket wire protocol as the warm daemon (`HealthCheck`,
//! `Attach`, `Detach`, `Resize`, `Signal`, `ExecResponse`) so `phantom session attach`
//! and `phantom session kill` work seamlessly after `phantom session restore`.

use anyhow::{Context, Result, bail};
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::signal::{Signal, kill};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{Pid, setsid};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::pty::PtySession;
use super::warm::{Message, MessageType, RingBuffer, ping_daemon, read_message, write_message};
use crate::session::FragmentStore;

/// Socket path for a restored session's PTY relay.
pub fn relay_socket_path(sessions_dir: &Path, name: &str) -> PathBuf {
    sessions_dir.join(format!("{name}.sock"))
}

/// Spawns a detached `--internal-session-relay` process that allocates an optional PTY,
/// restores the checkpoint bundle with `RestoreOptions::stdio_fds`, binds `socket_path`,
/// waits for the readiness handshake, and returns `(relay_pid, restored_pid)`.
pub fn spawn_session_relay(
    name: &str,
    ckpt_dir: &Path,
    socket_path: &Path,
    use_user_pid_ns: bool,
    preserve_pid: Option<i32>,
    allocate_pty: bool,
) -> Result<(u32, i32)> {
    // Reject if a live relay already owns this socket; remove stale socket otherwise.
    if socket_path.exists() {
        if ping_daemon(socket_path).unwrap_or(false) {
            bail!(
                "Session relay socket {} is already active",
                socket_path.display()
            );
        }
        let _ = std::fs::remove_file(socket_path);
    }

    let exe = std::env::current_exe().context("resolve current phantom executable")?;
    let mut cmd = Command::new(exe);
    cmd.arg("--internal-session-relay")
        .arg("--name")
        .arg(name)
        .arg("--ckpt-dir")
        .arg(ckpt_dir)
        .arg("--socket")
        .arg(socket_path);
    if use_user_pid_ns || preserve_pid.is_some() {
        cmd.arg("--user-pid-ns");
    }
    if let Some(pid) = preserve_pid {
        cmd.arg("--preserve-pid").arg(pid.to_string());
    }
    if !allocate_pty {
        cmd.arg("--no-pty");
    }

    // Read a single readiness line ("<restored_pid>\n") from the relay's stdout.
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let mut child = cmd.spawn().context("spawn --internal-session-relay")?;
    let relay_pid = child.id();
    let stdout = child
        .stdout
        .take()
        .context("relay child stdout pipe missing")?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .context("read relay readiness handshake")?;
    if n == 0 {
        let status = child.wait().ok();
        bail!("session relay exited before becoming ready (status={status:?})");
    }
    let trimmed = line.trim();
    if let Some(err) = trimmed.strip_prefix("ERR:") {
        let _ = child.wait();
        bail!("session relay failed: {err}");
    }
    let restored_pid: i32 = trimmed
        .parse()
        .with_context(|| format!("invalid restored PID from relay: {trimmed:?}"))?;
    Ok((relay_pid, restored_pid))
}

/// Entry point invoked when `main()` detects `--internal-session-relay`.
pub fn run_session_relay_from_args(args: &[String]) -> Result<()> {
    let mut name: Option<String> = None;
    let mut ckpt_dir: Option<PathBuf> = None;
    let mut socket_path: Option<PathBuf> = None;
    let mut use_user_pid_ns = false;
    let mut preserve_pid: Option<i32> = None;
    let mut allocate_pty = true;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--name" if i + 1 < args.len() => {
                name = Some(args[i + 1].clone());
                i += 2;
            }
            "--ckpt-dir" if i + 1 < args.len() => {
                ckpt_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--socket" if i + 1 < args.len() => {
                socket_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--user-pid-ns" => {
                use_user_pid_ns = true;
                i += 1;
            }
            "--preserve-pid" if i + 1 < args.len() => {
                preserve_pid = Some(args[i + 1].parse().context("parse --preserve-pid")?);
                i += 2;
            }
            "--no-pty" => {
                allocate_pty = false;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let name = name.context("--name required for --internal-session-relay")?;
    let ckpt_dir = ckpt_dir.context("--ckpt-dir required for --internal-session-relay")?;
    let socket_path = socket_path.context("--socket required for --internal-session-relay")?;

    let _ = setsid();

    let res = run_relay_inner(
        &name,
        &ckpt_dir,
        &socket_path,
        use_user_pid_ns,
        preserve_pid,
        allocate_pty,
    );
    if let Err(ref e) = res {
        println!("ERR:{e:#}");
        let _ = std::io::stdout().flush();
    }
    res
}

fn run_relay_inner(
    name: &str,
    ckpt_dir: &Path,
    socket_path: &Path,
    use_user_pid_ns: bool,
    preserve_pid: Option<i32>,
    allocate_pty: bool,
) -> Result<()> {
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create relay socket dir {}", parent.display()))?;
    }

    let (pty_master, slave_fd) = if allocate_pty {
        let pty = PtySession::open_raw(None).context("open PTY for restored session")?;
        let (master_raw, slave_raw) = pty.into_raw_parts();
        // Safety: open_raw just returned freshly owned master/slave FDs.
        let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
        let flags = fcntl(&master, FcntlArg::F_GETFL).context("fcntl(F_GETFL) on PTY master")?;
        fcntl(
            &master,
            FcntlArg::F_SETFL(OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK),
        )
        .context("fcntl(F_SETFL, O_NONBLOCK) on PTY master")?;
        (Some(Arc::new(master)), Some(slave_raw))
    } else {
        (None, None)
    };

    let opts = checkpoint_rs::restore::RestoreOptions {
        stdio_fds: slave_fd.map(|s| (s, s, s)),
        use_user_pid_ns: use_user_pid_ns || preserve_pid.is_some(),
        preserve_pid,
        ..Default::default()
    };

    let restored_pid = checkpoint_rs::restore::restore_bundle_with_options(ckpt_dir, &opts)
        .with_context(|| format!("restore bundle {}", ckpt_dir.display()))?;

    // Close slave FD in relay parent so EOF/EIO propagates cleanly on child exit.
    if let Some(s) = slave_fd {
        let _ = nix::unistd::close(s);
    }

    // Verify the restored child actually survived restore_in_child / restorer.bin
    // before advertising readiness to `phantom session restore`.
    verify_restored_child_alive(restored_pid, Duration::from_millis(150))?;

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("bind relay socket {}", socket_path.display()))?;
    listener
        .set_nonblocking(true)
        .context("set relay listener nonblocking")?;

    // Signal readiness to parent `phantom session restore`.
    println!("{restored_pid}");
    let _ = std::io::stdout().flush();

    serve_relay(name, socket_path, listener, restored_pid, pty_master)
}

fn describe_restore_exit_code(code: i32) -> &'static str {
    match code {
        99 => " (checkpoint-rs restore_in_child failed; check stderr)",
        98 => " (checkpoint-rs enter_rootless_user_pid_ns failed; check stderr)",
        97 => " (checkpoint-rs set_ns_last_pid failed; check stderr)",
        100..=113 => " (checkpoint-rs restorer.bin aborted)",
        _ => "",
    }
}

/// Polls `waitpid(WNOHANG)` for `grace` to confirm the forked restored child
/// did not immediately exit (`97`/`98`/`99`/`100..=113`) or die by signal (e.g. `SIGKILL` / `137`).
fn verify_restored_child_alive(restored_pid: i32, grace: Duration) -> Result<()> {
    let pid = Pid::from_raw(restored_pid);
    let step = Duration::from_millis(10);
    let start = std::time::Instant::now();
    loop {
        match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => {}
            Ok(WaitStatus::Exited(_, code)) => {
                bail!(
                    "restored process {restored_pid} exited immediately with code {code}{}",
                    describe_restore_exit_code(code)
                );
            }
            Ok(WaitStatus::Signaled(_, sig, _)) => {
                bail!(
                    "restored process {restored_pid} terminated immediately by signal {sig} (exit code {})",
                    128 + sig as i32
                );
            }
            Ok(other) => {
                bail!("restored process {restored_pid} stopped unexpectedly: {other:?}");
            }
            Err(nix::errno::Errno::EINTR) => continue,
            Err(err) => {
                bail!("waitpid({restored_pid}) failed while verifying restore: {err}");
            }
        }
        let elapsed = start.elapsed();
        if elapsed >= grace {
            return Ok(());
        }
        std::thread::sleep(step.min(grace - elapsed));
    }
}

struct RelayState {
    ring: RingBuffer,
    attached: bool,
    client_tx: Option<UnixStream>,
    exit_code: Option<i32>,
}

fn serve_relay(
    name: &str,
    socket_path: &Path,
    listener: UnixListener,
    restored_pid: i32,
    pty_master: Option<Arc<OwnedFd>>,
) -> Result<()> {
    let running = Arc::new(AtomicBool::new(true));
    let state = Arc::new(Mutex::new(RelayState {
        ring: RingBuffer::new(256 * 1024),
        attached: false,
        client_tx: None,
        exit_code: None,
    }));

    // PTY drainer thread: buffers output into ring buffer and forwards to attached client.
    if let Some(ref master) = pty_master {
        let m = Arc::clone(master);
        let st = Arc::clone(&state);
        let run = Arc::clone(&running);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while run.load(Ordering::Relaxed) {
                match nix::unistd::read(m.as_ref(), &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut guard = st.lock().unwrap_or_else(|e| e.into_inner());
                        guard.ring.push(&buf[..n]);
                        if let Some(ref mut tx) = guard.client_tx {
                            let _ = tx.write_all(&buf[..n]);
                        }
                    }
                    Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
    }

    // Waiter thread: reaps restored process, updates FragmentStore, unlinks socket.
    {
        let st = Arc::clone(&state);
        let run = Arc::clone(&running);
        let sname = name.to_string();
        let sock = socket_path.to_path_buf();
        std::thread::spawn(move || {
            let code = loop {
                match waitpid(Pid::from_raw(restored_pid), None) {
                    Ok(WaitStatus::Exited(_, c)) => break c,
                    Ok(WaitStatus::Signaled(_, sig, _)) => break 128 + sig as i32,
                    Err(nix::errno::Errno::EINTR) => continue,
                    _ => break 1,
                }
            };
            {
                let mut guard = st.lock().unwrap_or_else(|e| e.into_inner());
                guard.exit_code = Some(code);
                guard.client_tx = None;
            }
            if let Err(err) = FragmentStore::set_dead(&sname, code) {
                log::warn!("relay: failed to mark session '{sname}' dead (exit {code}): {err:#}");
            }
            let _ = std::fs::remove_file(&sock);
            run.store(false, Ordering::Release);
        });
    }

    while running.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let Ok(msg) = read_message(&mut stream) else {
                    continue;
                };
                match msg.msg_type {
                    MessageType::HealthCheck => {
                        let resp = Message::new(MessageType::HealthResponse, b"OK".to_vec());
                        let _ = write_message(&mut stream, &resp);
                    }
                    MessageType::Signal => {
                        if let Some(&sig_byte) = msg.payload.first()
                            && let Ok(sig) = Signal::try_from(sig_byte as i32)
                            && let Err(err) = kill(Pid::from_raw(restored_pid), sig)
                        {
                            log::warn!("relay: kill({restored_pid}, {sig}) failed: {err}");
                        }
                    }
                    MessageType::Attach => {
                        if let Some(ref master) = pty_master {
                            handle_attach(
                                &mut stream,
                                Arc::clone(master),
                                Arc::clone(&state),
                                Arc::clone(&running),
                                restored_pid,
                            );
                        } else {
                            let err =
                                Message::new(MessageType::Error, b"session has no PTY".to_vec());
                            let _ = write_message(&mut stream, &err);
                        }
                    }
                    MessageType::Freeze | MessageType::Unfreeze => {
                        let err = Message::new(
                            MessageType::Error,
                            b"freeze/unfreeze unsupported on restored relay sessions".to_vec(),
                        );
                        let _ = write_message(&mut stream, &err);
                    }
                    _ => {}
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

fn handle_attach(
    stream: &mut UnixStream,
    master: Arc<OwnedFd>,
    state: Arc<Mutex<RelayState>>,
    running: Arc<AtomicBool>,
    restored_pid: i32,
) {
    let Ok((relay_server, relay_client)) = UnixStream::pair() else {
        let err = Message::new(MessageType::Error, b"socketpair failed".to_vec());
        let _ = write_message(stream, &err);
        return;
    };

    let replay = {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.attached {
            let err = Message::new(MessageType::Error, b"session busy".to_vec());
            let _ = write_message(stream, &err);
            return;
        }
        guard.attached = true;
        guard.client_tx = relay_server.try_clone().ok();
        guard.ring.to_vec()
    };

    if !replay.is_empty()
        && let Some(ref mut tx) = state.lock().unwrap_or_else(|e| e.into_inner()).client_tx
    {
        let _ = tx.write_all(&replay);
    }

    let reply = Message::new(MessageType::Attach, Vec::new());
    let _ = super::warm::write_message_with_fds(stream, &reply, &[relay_client.as_raw_fd()]);
    drop(relay_client);

    // Forward client -> PTY master in a helper thread while main loop handles control frames.
    let master_w = Arc::clone(&master);
    let run_w = Arc::clone(&running);
    let mut relay_r = relay_server;
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while run_w.load(Ordering::Relaxed) {
            match relay_r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let _ = nix::unistd::write(master_w.as_ref(), &buf[..n]);
                }
            }
        }
    });

    while running.load(Ordering::Acquire) {
        match read_message(stream) {
            Ok(msg) => match msg.msg_type {
                MessageType::Detach => break,
                MessageType::Resize if msg.payload.len() >= 4 => {
                    let rows = u16::from_le_bytes([msg.payload[0], msg.payload[1]]);
                    let cols = u16::from_le_bytes([msg.payload[2], msg.payload[3]]);
                    if let Err(err) = kernel_rs::tty_set_winsize(master.as_raw_fd(), rows, cols) {
                        log::warn!("relay: tty_set_winsize({rows}x{cols}) failed: {err:#}");
                    }
                }
                MessageType::Signal => {
                    if let Some(&sig_byte) = msg.payload.first()
                        && let Ok(sig) = Signal::try_from(sig_byte as i32)
                    {
                        let _ = kill(Pid::from_raw(restored_pid), sig);
                    }
                }
                _ => {}
            },
            Err(_) => break,
        }
    }

    let exit_code = {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        guard.attached = false;
        guard.client_tx = None;
        guard.exit_code
    };
    if let Some(code) = exit_code {
        let resp = Message::new(MessageType::ExecResponse, code.to_le_bytes().to_vec());
        let _ = write_message(stream, &resp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_restored_child_alive_detects_exit_99() {
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            unsafe { libc::_exit(99) };
        }
        let err = verify_restored_child_alive(child, Duration::from_millis(200))
            .expect_err("expected exit 99 error");
        let msg = format!("{err:#}");
        assert!(msg.contains("code 99"), "unexpected message: {msg}");
        assert!(
            msg.contains("restore_in_child failed"),
            "unexpected message: {msg}"
        );
    }

    #[test]
    fn verify_restored_child_alive_detects_sigkill() {
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            unsafe {
                libc::kill(libc::getpid(), libc::SIGKILL);
                libc::_exit(1);
            }
        }
        let err = verify_restored_child_alive(child, Duration::from_millis(200))
            .expect_err("expected SIGKILL error");
        let msg = format!("{err:#}");
        assert!(msg.contains("exit code 137"), "unexpected message: {msg}");
    }

    #[test]
    fn verify_restored_child_alive_accepts_live_child() {
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            unsafe {
                libc::sleep(5);
                libc::_exit(0);
            }
        }
        let res = verify_restored_child_alive(child, Duration::from_millis(50));
        unsafe {
            libc::kill(child, libc::SIGKILL);
            let mut st = 0i32;
            libc::waitpid(child, &mut st, 0);
        }
        res.expect("live child should pass startup check");
    }
}
