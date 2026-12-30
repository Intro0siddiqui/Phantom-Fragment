//! Named sandboxed session registry and metadata store.
//!
//! A session is a live, sandboxed warm fragment kept running across client
//! disconnections. It is bound to an active warm daemon and mother fragment.
//! Sessions do not survive host reboots or daemon death (no CRIU, no snapshotting);
//! they provide persistence for running tasks and interactive workspaces.
//!
//! # Storage Layout
//!
//! Each session is recorded in its own JSON file under `<base>/sessions/<name>.json`,
//! paired with an atomic advisory lock `<base>/sessions/<name>.lock`. Storing each
//! session in its own file avoids contention between concurrent operations on
//! different sessions.
//!
//! # Concurrency & Atomic Writes
//!
//! Writers acquire `<name>.lock`, reload the latest state from disk, apply mutations,
//! serialize to a temporary file in the same directory (`<name>.json.tmp.<pid>.<time>`),
//! and atomically rename it onto `<name>.json`. Readers read `<name>.json` directly
//! without locks (relying on POSIX atomic rename semantics), tolerating missing files
//! and schema variations gracefully.
//!
//! Lock ordering rule to avoid deadlock: session lock first, then pool lock. Never reverse.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::config::PhantomPaths;

/// Lifecycle state of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionState {
    /// Command is running with a client attached.
    Running,
    /// Command is running in the background without an attached client.
    Detached,
    /// Command process tree is frozen via cgroup v2 freeze.
    Frozen,
    /// Process state has been checkpointed to disk (Rung 2).
    Checkpointed,
    /// Command has exited; awaiting cleanup or one-time exit status retrieval.
    Dead,
}

impl std::fmt::Display for SessionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionState::Running => write!(f, "running"),
            SessionState::Detached => write!(f, "detached"),
            SessionState::Frozen => write!(f, "frozen"),
            SessionState::Checkpointed => write!(f, "checkpointed"),
            SessionState::Dead => write!(f, "dead"),
        }
    }
}

/// Serializable specification required to respawn a dead session's mother and command.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionLaunchSpec {
    /// Executable path or name inside the rootfs.
    pub command: String,
    /// Arguments passed directly to `command` (no shell).
    #[serde(default)]
    pub args: Vec<String>,
    /// Environment variables captured at launch (excluding transient daemon-injected vars).
    #[serde(default)]
    pub env: std::collections::HashMap<String, String>,
    /// Translated chroot working directory (e.g. "/workspace").
    #[serde(default)]
    pub cwd: Option<String>,
    /// Optional numeric/named user override if supplied at launch.
    #[serde(default)]
    pub user: Option<String>,
    /// Optional network mode/flag string if supplied at launch.
    #[serde(default)]
    pub network: Option<String>,
    /// Optional resource limits mirrored from `HardwareProfile`.
    #[serde(default)]
    pub memory_mb: Option<u64>,
    #[serde(default)]
    pub cpu_count: Option<u64>,
}

/// Metadata describing a live or recently deceased session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionMeta {
    /// Unique session name: [a-zA-Z0-9._-], max 64 characters.
    pub name: String,
    /// Base image tag (e.g. alpine, ubuntu).
    pub image: String,
    /// Security profile bound to the session's mother fragment.
    pub profile: Option<String>,
    /// PID of the warm daemon supervising this session.
    pub daemon_pid: u32,
    /// PID of the executing command process inside the mother.
    pub command_pid: u32,
    /// Path to the Unix domain socket of the supervising daemon.
    pub socket: PathBuf,
    /// Whether the session allocates a pseudo-terminal.
    pub pty: bool,
    /// Current execution state.
    pub state: SessionState,
    /// Unix timestamp (seconds) when the session was created.
    pub created_at: u64,
    /// Unix timestamp (seconds) when a client was last attached.
    pub last_attached: u64,
    /// Exit code recorded when the command finishes.
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// Optional seconds of idle detachment before freezing via cgroups.
    #[serde(default)]
    pub freeze_after: Option<u64>,
    /// Path to on-disk checkpoint bundle when checkpointed (Rung 2).
    #[serde(default)]
    pub checkpoint_dir: Option<PathBuf>,
    /// Validated canonical capability names retained by the session (`--cap-add`).
    #[serde(default)]
    pub cap_add: Vec<String>,
    /// Bind mounts / named volumes attached to this session.
    #[serde(default)]
    pub volumes: Vec<crate::volume_spec::VolumeMount>,
    /// Host-to-guest port forward specifications attached to this session.
    #[serde(default)]
    pub ports: Vec<network_rs::PortForwardSpec>,
    /// Optional healthcheck probe configuration.
    #[serde(default)]
    pub healthcheck: Option<crate::healthcheck::HealthcheckConfig>,
    /// Restart policy applied when the session exits unexpectedly.
    #[serde(default)]
    pub restart_policy: crate::healthcheck::RestartPolicy,
    /// Number of automatic restarts performed so far.
    #[serde(default)]
    pub restart_count: u32,
    /// Persisted launch specification used by the daemon supervisor to respawn the session.
    #[serde(default)]
    pub launch_spec: Option<SessionLaunchSpec>,
    /// True once the user explicitly stopped/killed this session (suppresses auto-restart).
    #[serde(default)]
    pub stop_requested: bool,
    /// Unix timestamp (seconds) of the most recent start/restart attempt.
    #[serde(default)]
    pub last_started_at: u64,
}

/// File lock wrapper for atomic per-session operations.
pub struct SessionLock {
    file: File,
    _path: PathBuf,
}

impl SessionLock {
    pub fn acquire(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).ok();
        }

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .with_context(|| format!("Failed to open session lock file: {:?}", path))?;

        file.lock()
            .with_context(|| format!("Failed to acquire session lock: {:?}", path))?;

        Ok(Self {
            file,
            _path: path.to_path_buf(),
        })
    }
}

impl Drop for SessionLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Validate that a session name contains only safe characters and is bounded.
pub fn is_valid_session_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 {
        return false;
    }
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

/// Return standard sessions directory path under `<base>/sessions`.
pub fn sessions_dir() -> PathBuf {
    PhantomPaths::new().sessions()
}

/// Return path to a session's JSON metadata file.
pub fn session_file(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{}.json", name))
}

/// Return path to a session's advisory lock file.
pub fn lock_file(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{}.lock", name))
}

/// Check if a session's process and supervisor daemon are alive.
///
/// NOTE: This function performs socket I/O (`ping_daemon`). Never call this
/// while holding a session or pool advisory lock.
pub fn session_is_alive(meta: &SessionMeta) -> bool {
    if matches!(meta.state, SessionState::Dead | SessionState::Checkpointed) {
        return false;
    }

    // 1. Process existence check: kill(pid, 0)
    if !health_rs::is_process_alive(meta.command_pid) {
        return false;
    }

    // 2. Supervisor socket connectivity check
    if !crate::daemon::ping_daemon(&meta.socket).unwrap_or(false) {
        return false;
    }

    // 3. For sessions claiming Frozen, verify cgroup state if cgroups v2 is available
    if meta.state == SessionState::Frozen {
        let base_cgroup = Path::new("/sys/fs/cgroup");
        let candidate1 = base_cgroup.join(format!("phantom_warm_mother_{}", meta.daemon_pid));
        let candidate2 = base_cgroup.join(format!(
            "phantom_warm_mother_{}_{}",
            meta.daemon_pid, meta.name
        ));
        let cg_path = if candidate2.exists() {
            Some(candidate2)
        } else if candidate1.exists() {
            Some(candidate1)
        } else {
            None
        };

        if let Some(cg) = cg_path {
            let freeze_file = cg.join("cgroup.freeze");
            let procs_file = cg.join("cgroup.procs");
            if let Ok(freeze_val) = fs::read_to_string(freeze_file)
                && freeze_val.trim() != "1"
            {
                return false;
            }
            if let Ok(procs_val) = fs::read_to_string(procs_file)
                && procs_val.trim().is_empty()
            {
                return false;
            }
        }
    }

    true
}

/// Storage manager for session metadata records.
#[derive(Debug, Clone)]
pub struct SessionStore {
    dir: PathBuf,
}

impl SessionStore {
    /// Create a new session store using standard phantom paths.
    pub fn new() -> Self {
        Self {
            dir: sessions_dir(),
        }
    }

    pub fn validate_name(name: &str) -> Result<()> {
        if !is_valid_session_name(name) {
            anyhow::bail!("Invalid session name: '{}'", name);
        }
        Ok(())
    }

    pub fn create(meta: SessionMeta) -> Result<()> {
        let store = Self::new();
        let _lock = store.lock(&meta.name)?;
        store.save_locked(&meta)
    }

    pub fn load_meta(name: &str) -> Result<Option<SessionMeta>> {
        Self::new().load(name)
    }

    pub fn update_state(name: &str, state: SessionState) -> Result<SessionMeta> {
        Self::new().update(name, |m| m.state = state)
    }

    pub fn set_dead(name: &str, exit_code: i32) -> Result<SessionMeta> {
        Self::new().update(name, |m| {
            m.state = SessionState::Dead;
            m.exit_code = Some(exit_code);
        })
    }

    pub fn record_restart(
        name: &str,
        command_pid: u32,
        restart_count: u32,
        now: u64,
    ) -> Result<SessionMeta> {
        Self::new().update(name, |m| {
            m.command_pid = command_pid;
            m.restart_count = restart_count;
            m.last_started_at = now;
            m.exit_code = None;
            m.state = SessionState::Detached;
        })
    }

    pub fn mark_stop_requested(name: &str) -> Result<SessionMeta> {
        Self::new().update(name, |m| {
            m.stop_requested = true;
        })
    }

    pub fn delete_session(name: &str) -> Result<()> {
        Self::new().remove(name)
    }

    /// Create a session store pointing to an explicit directory (useful for testing).
    pub fn with_dir(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Acquire an exclusive lock on `<name>.lock`.
    pub fn lock(&self, name: &str) -> Result<SessionLock> {
        Self::validate_name(name)?;
        SessionLock::acquire(&lock_file(&self.dir, name))
    }

    /// Load a session metadata record from disk without taking a lock.
    /// Returns Ok(None) if file does not exist or JSON is corrupt.
    pub fn load(&self, name: &str) -> Result<Option<SessionMeta>> {
        Self::validate_name(name)?;
        let path = session_file(&self.dir, name);
        if !path.exists() {
            return Ok(None);
        }

        let content = match fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).context("Failed to read session file"),
        };

        match serde_json::from_str::<SessionMeta>(&content) {
            Ok(meta) => Ok(Some(meta)),
            Err(e) => {
                log::debug!("Ignoring unparseable session file {:?}: {}", path, e);
                Ok(None)
            }
        }
    }

    /// Atomically persist session metadata while the session lock is held.
    pub fn save_locked(&self, meta: &SessionMeta) -> Result<()> {
        if !is_valid_session_name(&meta.name) {
            anyhow::bail!("Invalid session name: '{}'", meta.name);
        }

        fs::create_dir_all(&self.dir)
            .with_context(|| format!("Failed to create sessions directory {:?}", self.dir))?;

        let target_path = session_file(&self.dir, &meta.name);
        let pid = std::process::id();
        let timestamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let temp_path = self
            .dir
            .join(format!("{}.json.tmp.{}.{}", meta.name, pid, timestamp));

        let data = serde_json::to_string_pretty(meta)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp_path)
            .with_context(|| format!("Failed to create temp session file {:?}", temp_path))?;

        file.write_all(data.as_bytes())
            .with_context(|| format!("Failed to write session file {:?}", temp_path))?;
        drop(file);

        fs::rename(&temp_path, &target_path).with_context(|| {
            format!(
                "Failed to atomically rename session file {:?} to {:?}",
                temp_path, target_path
            )
        })?;

        Ok(())
    }

    /// Mutate a session record under an exclusive lock, preserving concurrent changes.
    pub fn update<F>(&self, name: &str, mutate: F) -> Result<SessionMeta>
    where
        F: FnOnce(&mut SessionMeta),
    {
        let _lock = self.lock(name)?;
        let mut meta = self
            .load(name)?
            .ok_or_else(|| anyhow::anyhow!("Session '{}' not found", name))?;
        mutate(&mut meta);
        self.save_locked(&meta)?;
        Ok(meta)
    }

    /// Remove a session metadata file and its lock file.
    pub fn remove(&self, name: &str) -> Result<()> {
        Self::validate_name(name)?;
        let _lock = self.lock(name)?;
        let path = session_file(&self.dir, name);
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        // Leave the advisory lock file in place so concurrent waiters never
        // contend on different inodes after unlink.
        Ok(())
    }

    /// Atomically rename a stopped session record under dual ordered locks.
    pub fn rename(&self, old: &str, new: &str) -> Result<SessionMeta> {
        Self::validate_name(old)?;
        Self::validate_name(new)?;
        if old == new {
            let meta = self
                .load(old)?
                .ok_or_else(|| anyhow::anyhow!("Session '{}' not found", old))?;
            return Ok(meta);
        }
        let (first, second) = if old < new { (old, new) } else { (new, old) };
        let _lock1 = self.lock(first)?;
        let _lock2 = self.lock(second)?;

        let mut meta = self
            .load(old)?
            .ok_or_else(|| anyhow::anyhow!("Session '{}' not found", old))?;
        if session_is_alive(&meta) {
            anyhow::bail!("cannot rename running session '{}'; stop it first", old);
        }
        let new_path = session_file(&self.dir, new);
        if new_path.exists() {
            anyhow::bail!("session name '{}' is already in use", new);
        }
        meta.name = new.to_string();
        self.save_locked(&meta)?;
        let old_path = session_file(&self.dir, old);
        if old_path.exists() {
            fs::remove_file(&old_path).with_context(|| {
                format!(
                    "Failed to remove old session file {:?} after renaming '{}' to '{}'",
                    old_path, old, new
                )
            })?;
        }
        Ok(meta)
    }

    /// List all live sessions, reaping dead session records encountered.
    pub fn list(&self) -> Result<Vec<SessionMeta>> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }

        let mut live = Vec::new();
        for entry in fs::read_dir(&self.dir)?.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }

            let name = match path.file_stem().and_then(|s| s.to_str()) {
                Some(n) => n,
                None => continue,
            };

            if !is_valid_session_name(name) {
                continue;
            }

            let meta = match self.load(name) {
                Ok(Some(m)) => m,
                _ => continue,
            };

            let is_checkpointed = meta.state == SessionState::Checkpointed
                && meta.checkpoint_dir.as_ref().is_some_and(|d| d.exists());
            // A restartable session whose process just exited sits in
            // supervisor backoff with a dead pid until the daemon relay
            // respawns it. Reaping its record here would delete the JSON
            // the relay then reads to decide on respawn, permanently
            // vanishing the session; while the daemon is reachable the
            // relay loop owns the respawn/give-up decision.
            let restart_pending = meta.restart_policy != crate::healthcheck::RestartPolicy::No
                && !meta.stop_requested
                && crate::daemon::ping_daemon(&meta.socket).unwrap_or(false);
            if is_checkpointed || restart_pending || session_is_alive(&meta) {
                live.push(meta);
            } else {
                // Dead record: reap file and lock
                let _ = self.remove(name);
            }
        }

        live.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(live)
    }
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;
    use tempfile::TempDir;

    fn sample_meta(name: &str, cmd_pid: u32) -> SessionMeta {
        SessionMeta {
            name: name.to_string(),
            image: "alpine".to_string(),
            profile: Some("sandbox".to_string()),
            daemon_pid: 1234,
            command_pid: cmd_pid,
            socket: PathBuf::from("/tmp/nonexistent.sock"),
            pty: true,
            state: SessionState::Running,
            created_at: 1000,
            last_attached: 1000,
            exit_code: None,
            freeze_after: None,
            checkpoint_dir: None,
            volumes: Vec::new(),
            ports: Vec::new(),
            cap_add: Vec::new(),
            healthcheck: None,
            restart_policy: crate::healthcheck::RestartPolicy::No,
            restart_count: 0,
            launch_spec: None,
            stop_requested: false,
            last_started_at: 1000,
        }
    }

    #[test]
    fn test_name_validation() {
        assert!(is_valid_session_name("session-1"));
        assert!(is_valid_session_name("dev_test.01"));
        assert!(is_valid_session_name("my-workspace"));
        assert!(!is_valid_session_name(""));
        assert!(!is_valid_session_name("name/with/slashes"));
        assert!(!is_valid_session_name("../traversal"));
        assert!(!is_valid_session_name("has spaces"));
        assert!(!is_valid_session_name(&"a".repeat(65)));
    }

    #[test]
    fn test_save_and_load_roundtrip() {
        let temp = TempDir::new().unwrap();
        let store = SessionStore::with_dir(temp.path().to_path_buf());

        let meta = sample_meta("my-session", 42);
        let _lock = store.lock("my-session").unwrap();
        store.save_locked(&meta).unwrap();
        drop(_lock);

        let loaded = store.load("my-session").unwrap().expect("must exist");
        assert_eq!(loaded.name, "my-session");
        assert_eq!(loaded.command_pid, 42);
        assert_eq!(loaded.state, SessionState::Running);

        store.remove("my-session").unwrap();
        assert!(store.load("my-session").unwrap().is_none());
    }

    #[test]
    fn registry_write_preserves_concurrent_updates() {
        let temp = TempDir::new().unwrap();
        let store1 = SessionStore::with_dir(temp.path().to_path_buf());
        let store2 = SessionStore::with_dir(temp.path().to_path_buf());

        let meta = sample_meta("concurrent-sess", 100);
        let _lock = store1.lock("concurrent-sess").unwrap();
        store1.save_locked(&meta).unwrap();
        drop(_lock);

        // Store 1 updates exit code
        store1
            .update("concurrent-sess", |m| {
                m.exit_code = Some(42);
            })
            .unwrap();

        // Store 2 updates last_attached
        store2
            .update("concurrent-sess", |m| {
                m.last_attached = 9999;
            })
            .unwrap();

        let final_meta = store1.load("concurrent-sess").unwrap().unwrap();
        assert_eq!(final_meta.exit_code, Some(42));
        assert_eq!(final_meta.last_attached, 9999);
    }

    #[test]
    fn atomic_write_leaves_no_partial_file() {
        let temp = TempDir::new().unwrap();
        let store = SessionStore::with_dir(temp.path().to_path_buf());

        let meta = sample_meta("atomic-read", 500);
        let _lock = store.lock("atomic-read").unwrap();
        store.save_locked(&meta).unwrap();
        drop(_lock);

        let store_writer = store.clone();
        let store_reader = store.clone();

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_reader = Arc::clone(&stop);
        let barrier = Arc::new(Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);

        let writer_handle = thread::spawn(move || {
            b1.wait();
            for i in 0..200 {
                let _ = store_writer.update("atomic-read", |m| {
                    m.last_attached = i;
                });
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
        });

        let reader_handle = thread::spawn(move || {
            b2.wait();
            while !stop_reader.load(std::sync::atomic::Ordering::SeqCst) {
                if let Ok(Some(loaded)) = store_reader.load("atomic-read") {
                    assert_eq!(loaded.name, "atomic-read");
                    assert!(!loaded.name.is_empty());
                }
            }
        });

        writer_handle.join().unwrap();
        reader_handle.join().unwrap();
    }
    #[test]
    fn legacy_session_meta_without_launch_spec_deserializes() {
        let legacy_json = r#"{
            "name": "legacy-sess",
            "image": "alpine",
            "profile": "sandbox",
            "daemon_pid": 1234,
            "command_pid": 5678,
            "socket": "/tmp/daemon_0.sock",
            "pty": true,
            "state": "running",
            "created_at": 1700000000,
            "last_attached": 1700000000
        }"#;
        let meta: SessionMeta = serde_json::from_str(legacy_json).expect("legacy json parses");
        assert_eq!(meta.name, "legacy-sess");
        assert!(meta.launch_spec.is_none());
        assert!(!meta.stop_requested);
        assert_eq!(meta.last_started_at, 0);
        assert_eq!(meta.restart_count, 0);
    }

    #[test]
    fn test_store_rejects_path_traversal() {
        let temp = TempDir::new().unwrap();
        let store = SessionStore::with_dir(temp.path().to_path_buf());
        for bad in ["../../foo", "../evil", "dir/sub", ""] {
            assert!(store.load(bad).is_err(), "load should reject '{bad}'");
            assert!(store.remove(bad).is_err(), "remove should reject '{bad}'");
            assert!(store.lock(bad).is_err(), "lock should reject '{bad}'");
        }
    }
}
