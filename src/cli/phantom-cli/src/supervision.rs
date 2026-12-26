#![deny(unsafe_code)]

//! Init-agnostic supervision primitives usable by `runit`, `s6`, `dinit`,
//! `OpenRC`, and `systemd`.
//!
//! All readiness/notification operations avoid `libsystemd` dependencies and
//! fail closed on invalid configuration.

use anyhow::{Context, Result, bail};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::time::Duration;

const DEFAULT_READY_PAYLOAD: &[u8] = b"READY=1";
const DEFAULT_STOPPING_PAYLOAD: &[u8] = b"STOPPING=1";

/// Configuration governing how the runtime interacts with a service supervisor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisionConfig {
    /// Run in the foreground rather than daemonizing.
    pub foreground: bool,
    /// Running under an external process supervisor.
    pub supervised: bool,
    /// Optional readiness notification file descriptor (s6 `notification-fd` /
    /// dinit `pipefd` protocol). Must be `>= 3` when set so stdio fds are never
    /// targeted.
    pub ready_fd: Option<i32>,
    /// Maximum time to wait for a graceful stop. Must be non-zero.
    pub stop_timeout: Duration,
}

impl SupervisionConfig {
    /// Validate supervision configuration, failing closed on invalid inputs.
    pub fn validate(&self) -> Result<()> {
        if let Some(fd) = self.ready_fd
            && fd < 3
        {
            bail!(
                "invalid supervision ready_fd {fd}: must be >= 3 (cannot target stdin/stdout/stderr)"
            );
        }
        if self.stop_timeout == Duration::ZERO {
            bail!("invalid supervision stop_timeout: must be greater than zero");
        }
        Ok(())
    }
}

/// Notify the supervisor that the service is ready.
///
/// - Validates `cfg` first, failing closed on invalid configuration.
/// - If `cfg.ready_fd` is `Some(fd)`, opens `/proc/self/fd/{fd}` for writing,
///   writes a single newline (`b"\n"`), and flushes (matching s6
///   `notification-fd` / dinit `pipefd`). Returns an error if the fd is invalid
///   or unwritable.
/// - Best-effort: if `NOTIFY_SOCKET` is set, non-empty, and does not start with
///   `@` (abstract namespace sockets are ignored), sends `READY=1` via an
///   unbound `UnixDatagram`. Socket errors are logged at debug level and do not
///   fail startup on non-systemd setups.
pub fn notify_ready(cfg: &SupervisionConfig) -> Result<()> {
    cfg.validate()?;

    if let Some(fd) = cfg.ready_fd {
        write_ready_fd(fd)?;
    }

    if let Some(socket_path) = read_env_non_empty("NOTIFY_SOCKET") {
        send_notify_socket(&socket_path, DEFAULT_READY_PAYLOAD);
    }

    Ok(())
}

/// Best-effort notification to `NOTIFY_SOCKET` that the service is stopping.
pub fn notify_stopping() {
    if let Some(socket_path) = read_env_non_empty("NOTIFY_SOCKET") {
        send_notify_socket(&socket_path, DEFAULT_STOPPING_PAYLOAD);
    }
}

/// Resolve the persistent state directory.
///
/// Precedence: `PHANTOM_STATE_DIR` -> `default_home_subdir`.
/// Empty or NUL-containing environment values are ignored.
pub fn resolve_state_dir(default_home_subdir: &Path) -> PathBuf {
    let phantom_state = std::env::var("PHANTOM_STATE_DIR").ok();
    resolve_state_dir_with(phantom_state.as_deref(), default_home_subdir)
}

/// Resolve the runtime directory without assuming `/run/user/$UID` exists.
///
/// Precedence: `PHANTOM_RUNTIME_DIR` -> `XDG_RUNTIME_DIR` -> `default_fallback`.
/// Empty or NUL-containing environment values are ignored.
pub fn resolve_runtime_dir(default_fallback: &Path) -> PathBuf {
    let phantom_runtime = std::env::var("PHANTOM_RUNTIME_DIR").ok();
    let xdg_runtime = std::env::var("XDG_RUNTIME_DIR").ok();
    resolve_runtime_dir_with(
        phantom_runtime.as_deref(),
        xdg_runtime.as_deref(),
        default_fallback,
    )
}

fn write_ready_fd(fd: i32) -> Result<()> {
    let fd_path = format!("/proc/self/fd/{fd}");
    let mut file = OpenOptions::new()
        .write(true)
        .open(&fd_path)
        .with_context(|| format!("failed to open readiness fd {fd} ({fd_path}) for writing"))?;
    file.write_all(b"\n")
        .with_context(|| format!("failed to write readiness newline to fd {fd}"))?;
    file.flush()
        .with_context(|| format!("failed to flush readiness fd {fd}"))?;
    drop(file);
    nix::unistd::close(fd)
        .with_context(|| format!("failed to close inherited readiness fd {fd}"))?;
    Ok(())
}

fn send_notify_socket(socket_path: &str, payload: &[u8]) {
    if socket_path.is_empty() || socket_path.starts_with('@') || socket_path.contains('\0') {
        log::debug!("ignoring unsupported or empty NOTIFY_SOCKET value");
        return;
    }

    let datagram = match UnixDatagram::unbound() {
        Ok(sock) => sock,
        Err(err) => {
            log::debug!("failed to create unbound UnixDatagram for NOTIFY_SOCKET: {err}");
            return;
        }
    };

    if let Err(err) = datagram.send_to(payload, socket_path) {
        log::debug!("failed to send notification to NOTIFY_SOCKET ({socket_path}): {err}");
    }
}

fn read_env_non_empty(key: &str) -> Option<String> {
    let value = std::env::var(key).ok()?;
    if value.is_empty() || value.contains('\0') {
        return None;
    }
    Some(value)
}

fn clean_env_path(value: Option<&str>) -> Option<PathBuf> {
    let raw = value?;
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    Some(PathBuf::from(raw))
}

fn resolve_state_dir_with(phantom_state_dir: Option<&str>, default_home_subdir: &Path) -> PathBuf {
    clean_env_path(phantom_state_dir).unwrap_or_else(|| default_home_subdir.to_path_buf())
}

fn resolve_runtime_dir_with(
    phantom_runtime_dir: Option<&str>,
    xdg_runtime_dir: Option<&str>,
    default_fallback: &Path,
) -> PathBuf {
    clean_env_path(phantom_runtime_dir)
        .or_else(|| clean_env_path(xdg_runtime_dir))
        .unwrap_or_else(|| default_fallback.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::fd::AsRawFd;

    #[test]
    fn validate_rejects_invalid_ready_fds() {
        for bad_fd in [-1, 0, 1, 2] {
            let cfg = SupervisionConfig {
                foreground: true,
                supervised: true,
                ready_fd: Some(bad_fd),
                stop_timeout: Duration::from_secs(5),
            };
            assert!(
                cfg.validate().is_err(),
                "expected validate() to reject ready_fd={bad_fd}"
            );
        }
    }

    #[test]
    fn validate_rejects_zero_stop_timeout() {
        let cfg = SupervisionConfig {
            foreground: true,
            supervised: false,
            ready_fd: None,
            stop_timeout: Duration::ZERO,
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_accepts_valid_config() {
        let cfg = SupervisionConfig {
            foreground: true,
            supervised: true,
            ready_fd: Some(3),
            stop_timeout: Duration::from_secs(10),
        };
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn notify_ready_writes_newline_to_pipe_fd() {
        let (mut reader, writer) = std::io::pipe().expect("create pipe");
        let write_fd = writer.as_raw_fd();
        assert!(write_fd >= 3, "pipe write fd should be >= 3");

        let cfg = SupervisionConfig {
            foreground: true,
            supervised: true,
            ready_fd: Some(write_fd),
            stop_timeout: Duration::from_secs(5),
        };

        notify_ready(&cfg).expect("notify_ready should succeed on live pipe fd");
        // Original inherited fd was closed by notify_ready, so reader must reach EOF
        // without dropping `writer`. Forget `writer` to avoid double-closing the fd.
        std::mem::forget(writer);

        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).expect("read from pipe");
        assert_eq!(buf, b"\n");
    }

    #[test]
    fn notify_ready_fails_on_invalid_fd() {
        let cfg = SupervisionConfig {
            foreground: true,
            supervised: true,
            ready_fd: Some(999_999),
            stop_timeout: Duration::from_secs(5),
        };
        assert!(notify_ready(&cfg).is_err());
    }

    #[test]
    fn notify_socket_sends_ready_and_stopping() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let sock_path = dir.path().join("notify.sock");
        let sock_str = sock_path.to_str().expect("utf8 socket path");

        let receiver = UnixDatagram::bind(&sock_path).expect("bind notify socket");
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set timeout");

        send_notify_socket(sock_str, DEFAULT_READY_PAYLOAD);
        let mut buf = [0u8; 64];
        let n = receiver.recv(&mut buf).expect("recv READY=1");
        assert_eq!(&buf[..n], b"READY=1");

        send_notify_socket(sock_str, DEFAULT_STOPPING_PAYLOAD);
        let n = receiver.recv(&mut buf).expect("recv STOPPING=1");
        assert_eq!(&buf[..n], b"STOPPING=1");
    }

    #[test]
    fn notify_socket_ignores_abstract_empty_and_nul() {
        send_notify_socket("", DEFAULT_READY_PAYLOAD);
        send_notify_socket("@abstract_socket", DEFAULT_READY_PAYLOAD);
        send_notify_socket("/tmp/bad\0path", DEFAULT_READY_PAYLOAD);
    }

    #[test]
    fn notify_helpers_run_cleanly_without_crash() {
        notify_stopping();
        let cfg = SupervisionConfig {
            foreground: false,
            supervised: false,
            ready_fd: None,
            stop_timeout: Duration::from_secs(1),
        };
        assert!(notify_ready(&cfg).is_ok());
    }

    #[test]
    fn resolve_state_dir_precedence_and_sanitization() {
        let fallback = Path::new("/home/user/.phantom/state");

        assert_eq!(
            resolve_state_dir_with(Some("/var/lib/phantom"), fallback),
            PathBuf::from("/var/lib/phantom")
        );
        assert_eq!(resolve_state_dir_with(None, fallback), fallback);
        assert_eq!(resolve_state_dir_with(Some(""), fallback), fallback);
        assert_eq!(
            resolve_state_dir_with(Some("/bad\0state"), fallback),
            fallback
        );

        let _ = resolve_state_dir(fallback);
    }

    #[test]
    fn resolve_runtime_dir_precedence_and_sanitization() {
        let fallback = Path::new("/tmp/phantom-run");

        assert_eq!(
            resolve_runtime_dir_with(Some("/run/phantom"), Some("/run/user/1000"), fallback),
            PathBuf::from("/run/phantom")
        );
        assert_eq!(
            resolve_runtime_dir_with(Some(""), Some("/run/user/1000"), fallback),
            PathBuf::from("/run/user/1000")
        );
        assert_eq!(
            resolve_runtime_dir_with(Some("/bad\0rt"), Some("/run/user/1000"), fallback),
            PathBuf::from("/run/user/1000")
        );
        assert_eq!(
            resolve_runtime_dir_with(None, Some("/run/user/1000"), fallback),
            PathBuf::from("/run/user/1000")
        );
        assert_eq!(resolve_runtime_dir_with(None, Some(""), fallback), fallback);
        assert_eq!(
            resolve_runtime_dir_with(None, Some("/bad\0xdg"), fallback),
            fallback
        );
        assert_eq!(resolve_runtime_dir_with(None, None, fallback), fallback);

        let _ = resolve_runtime_dir(fallback);
    }
}
