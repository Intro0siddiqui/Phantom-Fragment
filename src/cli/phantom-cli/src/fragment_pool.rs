use anyhow::{Context, Result};
use health_rs::is_process_alive;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::config::PhantomPaths;

/// File lock wrapper for atomic pool operations
struct PoolLock {
    file: File,
    _path: PathBuf,
}

impl PoolLock {
    fn acquire(path: &PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).ok();
        }

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .with_context(|| format!("Failed to open lock file: {:?}", path))?;

        // Acquire exclusive lock
        file.lock()
            .with_context(|| format!("Failed to acquire lock: {:?}", path))?;

        Ok(Self {
            file,
            _path: path.clone(),
        })
    }
}

impl Drop for PoolLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn default_max_sessions() -> usize {
    16
}

fn deserialize_sessions<'de, D>(
    deserializer: D,
) -> std::result::Result<HashMap<u32, Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum SessionEntry {
        One(String),
        Many(Vec<String>),
    }

    let map = HashMap::<u32, SessionEntry>::deserialize(deserializer)?;
    Ok(map
        .into_iter()
        .map(|(k, v)| match v {
            SessionEntry::One(s) => (k, vec![s]),
            SessionEntry::Many(v) => (k, v),
        })
        .collect())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FragmentPoolMeta {
    pub image: String,
    pub rootfs_path: String,
    pub pool_size: usize,
    pub available_pids: Vec<u32>,
    pub busy_pids: Vec<u32>,
    pub created_at: u64,
    pub last_used: u64,
    /// Whether zygote pool is enabled for ultra-fast spawning
    #[serde(default)]
    pub zygote_enabled: bool,
    /// Security profile the pool was built with.
    ///
    /// `None` for pools created before this was recorded. A slot is only
    /// rebuilt when the profile is known: guessing would either weaken a
    /// hardened pool or produce a fragment the caller did not ask for.
    #[serde(default)]
    pub profile: Option<String>,
    /// Lease holder for each busy slot: daemon pid -> client pid.
    ///
    /// A slot is only busy while a client is actually using it. If the client
    /// dies without releasing (SIGKILL, crash), the lease lets the next caller
    /// reclaim the slot instead of shrinking the pool permanently.
    #[serde(default)]
    pub busy_leases: HashMap<u32, u32>,
    /// Daemons currently hosting active sessions: daemon pid -> session names
    #[serde(default, deserialize_with = "deserialize_sessions")]
    pub sessions: HashMap<u32, Vec<String>>,
    /// Maximum concurrent sessions per daemon (default: 16)
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
}

pub struct FragmentPool {
    pool_path: PathBuf,
    meta: FragmentPoolMeta,
}

impl FragmentPool {
    pub fn new_with_pids(
        image: String,
        rootfs_path: String,
        pids: Vec<u32>,
        profile: String,
        max_sessions: usize,
    ) -> Result<Self> {
        let pool_path = pool_dir(&image);

        if let Some(parent) = pool_path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create fragment pool directory: {:?}", parent)
            })?;
        }

        let pool_size = pids.len();
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let meta = FragmentPoolMeta {
            image,
            rootfs_path,
            pool_size,
            available_pids: pids,
            busy_pids: Vec::new(),
            created_at: now,
            last_used: now,
            zygote_enabled: false,
            profile: Some(profile),
            busy_leases: HashMap::new(),
            sessions: HashMap::new(),
            max_sessions,
        };
        let pool = Self { pool_path, meta };
        pool.save()?;

        Ok(pool)
    }

    pub fn load(image: &str) -> Result<Self> {
        Self::load_from_path(&pool_dir(image))
    }

    pub fn load_from_path(pool_path: &Path) -> Result<Self> {
        let meta_path = pool_path.join("meta.json");

        if !meta_path.exists() {
            return Err(anyhow::anyhow!(
                "Fragment pool not found at {:?}",
                meta_path
            ));
        }

        let data = fs::read_to_string(&meta_path)?;
        let meta: FragmentPoolMeta = serde_json::from_str(&data)
            .with_context(|| format!("Failed to parse fragment pool meta: {:?}", meta_path))?;

        Ok(Self {
            pool_path: pool_path.to_path_buf(),
            meta,
        })
    }

    pub fn get_pool(&self) -> &FragmentPoolMeta {
        &self.meta
    }

    pub fn get_pool_mut(&mut self) -> &mut FragmentPoolMeta {
        &mut self.meta
    }

    pub fn release_pid(&mut self, pid: u32) -> Result<()> {
        let lock_path = pool_lock_path(&self.pool_path);
        let _lock = PoolLock::acquire(&lock_path)?;

        self.reload_locked()?;

        // If this daemon is hosting active sessions, do not return it to available_pids
        if self.meta.sessions.get(&pid).map_or(0, |v| v.len()) > 0 {
            return Ok(());
        }

        self.meta.busy_leases.remove(&pid);
        self.meta.sessions.remove(&pid);
        if let Some(pos) = self.meta.busy_pids.iter().position(|&p| p == pid) {
            self.meta.busy_pids.remove(pos);
            self.meta.available_pids.push(pid);
            self.update_last_used();
            self.save_locked()?;
        }
        Ok(())
    }

    /// Release one session lease from a daemon.
    ///
    /// Removes the session name from the daemon's active sessions list.
    /// Only returns the daemon slot to `available_pids` when its sessions list becomes empty.
    pub fn release_session_pid(&mut self, daemon_pid: u32, session_name: &str) -> Result<()> {
        let lock_path = pool_lock_path(&self.pool_path);
        let _lock = PoolLock::acquire(&lock_path)?;

        self.reload_locked()?;

        if let Some(sessions) = self.meta.sessions.get_mut(&daemon_pid) {
            sessions.retain(|name| name != session_name);
            if sessions.is_empty() {
                self.meta.sessions.remove(&daemon_pid);
                self.meta.busy_leases.remove(&daemon_pid);
                if let Some(pos) = self.meta.busy_pids.iter().position(|&p| p == daemon_pid) {
                    self.meta.busy_pids.remove(pos);
                    self.meta.available_pids.push(daemon_pid);
                    self.update_last_used();
                }
            }
            self.save_locked()?;
        }
        Ok(())
    }

    /// Purge a dead or unresponsive PID slot from the pool completely
    pub fn purge_pid(&mut self, pid: u32) -> Result<()> {
        let lock_path = pool_lock_path(&self.pool_path);
        let _lock = PoolLock::acquire(&lock_path)?;

        self.reload_locked()?;

        self.meta.busy_leases.remove(&pid);
        self.meta.sessions.remove(&pid);
        if let Some(pos) = self.meta.busy_pids.iter().position(|&p| p == pid) {
            self.meta.busy_pids.remove(pos);
        }
        if let Some(pos) = self.meta.available_pids.iter().position(|&p| p == pid) {
            self.meta.available_pids.remove(pos);
        }
        // Force kill dead process if still lingering
        kill_warm_daemon_pid(pid);
        self.save_locked()?;
        Ok(())
    }

    /// Resolve the Unix socket belonging to the daemon that owns `pid`.
    ///
    /// Each daemon started by `phantom warm create` gets its own socket
    /// (`daemon_<n>.sock`) next to its PID file. Pools created by older
    /// versions have a single shared `socket.path`, so fall back to that.
    pub fn socket_path_for_pid(&self, pid: u32) -> Option<PathBuf> {
        if let Ok(entries) = fs::read_dir(&self.pool_path) {
            for entry in entries.flatten() {
                let pid_file = entry.path();
                if pid_file.extension().and_then(|s| s.to_str()) != Some("pid") {
                    continue;
                }
                let recorded = match fs::read_to_string(&pid_file) {
                    Ok(recorded) => recorded,
                    Err(_) => continue,
                };
                if recorded.trim().parse::<u32>().ok() != Some(pid) {
                    continue;
                }
                let socket = pid_file.with_extension("sock");
                if socket.exists() {
                    return Some(socket);
                }
            }
        }

        // Legacy single-socket layout.
        let legacy = fs::read_to_string(self.pool_path.join("socket.path")).ok()?;
        let socket = PathBuf::from(legacy.trim());
        if socket.exists() { Some(socket) } else { None }
    }

    pub fn acquire_pid(&mut self) -> Option<u32> {
        let lock_path = pool_lock_path(&self.pool_path);
        let _lock = PoolLock::acquire(&lock_path).ok()?;

        if let Err(e) = self.reload_locked() {
            log::warn!("Failed to reload pool metadata: {}", e);
            return None;
        }
        self.acquire_pid_inner()
    }

    /// Acquire a pool slot for a named session.
    ///
    /// Pass 1: find an active daemon currently hosting sessions with capacity available
    ///         (`sessions[pid].len() < meta.max_sessions`) and a responsive socket.
    /// Pass 2: acquire a free slot from `available_pids`.
    /// Failure: if all slots are at `max_sessions`, returns specific error:
    ///          "all N slots at max_sessions (M); raise it with warm create --max-sessions".
    pub fn acquire_session_pid(&mut self, session_name: &str) -> Result<u32> {
        let lock_path = pool_lock_path(&self.pool_path);
        let _lock = PoolLock::acquire(&lock_path)?;

        self.reload_locked()?;
        self.acquire_session_pid_inner(session_name)
    }

    fn acquire_session_pid_inner(&mut self, session_name: &str) -> Result<u32> {
        // Stale lease cleanup: never reclaim daemons with active sessions
        let stale: Vec<u32> = self
            .meta
            .busy_leases
            .iter()
            .filter(|(daemon, client)| {
                if self.meta.sessions.get(daemon).map_or(0, |v| v.len()) > 0 {
                    return false;
                }
                !is_process_alive(**client)
            })
            .map(|(daemon, _)| *daemon)
            .collect();
        for daemon_pid in stale {
            log::warn!(
                "Reclaiming warm slot {} (its client exited without releasing)",
                daemon_pid
            );
            self.meta.busy_leases.remove(&daemon_pid);
            if let Some(pos) = self.meta.busy_pids.iter().position(|&p| p == daemon_pid) {
                self.meta.busy_pids.remove(pos);
                self.meta.available_pids.push(daemon_pid);
            }
        }

        // Pass 1: a healthy daemon with sessions[pid].len() < meta.max_sessions and a live socket
        for &pid in &self.meta.busy_pids {
            let session_count = self.meta.sessions.get(&pid).map_or(0, |v| v.len());
            if session_count > 0 && session_count < self.meta.max_sessions {
                let mut healthy = is_process_alive(pid);
                if healthy {
                    match self.socket_path_for_pid(pid) {
                        Some(socket) => {
                            if !crate::daemon::ping_daemon(&socket).unwrap_or(false) {
                                healthy = false;
                            }
                        }
                        None => {
                            healthy = false;
                        }
                    }
                }
                if healthy {
                    self.meta
                        .sessions
                        .entry(pid)
                        .or_default()
                        .push(session_name.to_string());
                    self.meta.busy_leases.insert(pid, std::process::id());
                    self.update_last_used();
                    self.save_locked()?;
                    return Ok(pid);
                }
            }
        }

        // Pass 2: a free slot from available_pids
        while let Some(pid) = self.meta.available_pids.pop() {
            if self.meta.sessions.get(&pid).map_or(0, |v| v.len()) > 0 {
                continue;
            }

            let mut is_healthy = is_process_alive(pid);
            if is_healthy {
                match self.socket_path_for_pid(pid) {
                    Some(socket) => {
                        if !crate::daemon::ping_daemon(&socket).unwrap_or(false) {
                            is_healthy = false;
                        }
                    }
                    None => {
                        log::warn!("No socket found for daemon PID {}, purging from pool", pid);
                        is_healthy = false;
                    }
                }
            }

            if is_healthy {
                self.meta.busy_pids.push(pid);
                self.meta.busy_leases.insert(pid, std::process::id());
                self.meta
                    .sessions
                    .entry(pid)
                    .or_default()
                    .push(session_name.to_string());
                self.update_last_used();
                self.save_locked()?;
                return Ok(pid);
            } else {
                log::warn!("Daemon PID {} is dead/unresponsive, purging from pool", pid);
                kill_warm_daemon_pid(pid);
                self.save_locked()?;
            }
        }

        // Neither pass found a slot: check if all slots are at max_sessions
        let slots_at_max = self
            .meta
            .sessions
            .values()
            .filter(|v| v.len() >= self.meta.max_sessions)
            .count();
        if self.meta.pool_size > 0 && slots_at_max >= self.meta.pool_size {
            anyhow::bail!(
                "all {} slots at max_sessions ({}); raise it with warm create --max-sessions",
                self.meta.pool_size,
                self.meta.max_sessions
            );
        }

        anyhow::bail!(
            "Fragment pool for '{}' exhausted: no available daemons",
            self.meta.image
        )
    }

    /// Inner slot acquisition for normal warm runs while .meta.lock is guaranteed held
    fn acquire_pid_inner(&mut self) -> Option<u32> {
        let stale: Vec<u32> = self
            .meta
            .busy_leases
            .iter()
            .filter(|(daemon, client)| {
                if self.meta.sessions.get(daemon).map_or(0, |v| v.len()) > 0 {
                    return false;
                }
                !is_process_alive(**client)
            })
            .map(|(daemon, _)| *daemon)
            .collect();
        for daemon_pid in stale {
            log::warn!(
                "Reclaiming warm slot {} (its client exited without releasing)",
                daemon_pid
            );
            self.meta.busy_leases.remove(&daemon_pid);
            if let Some(pos) = self.meta.busy_pids.iter().position(|&p| p == daemon_pid) {
                self.meta.busy_pids.remove(pos);
                self.meta.available_pids.push(daemon_pid);
            }
        }

        while let Some(pid) = self.meta.available_pids.pop() {
            if self.meta.sessions.get(&pid).map_or(0, |v| v.len()) > 0 {
                continue;
            }

            let mut is_healthy = is_process_alive(pid);
            if is_healthy {
                match self.socket_path_for_pid(pid) {
                    Some(socket) => {
                        if !crate::daemon::ping_daemon(&socket).unwrap_or(false) {
                            is_healthy = false;
                        }
                    }
                    None => {
                        log::warn!("No socket found for daemon PID {}, purging from pool", pid);
                        is_healthy = false;
                    }
                }
            }

            if is_healthy {
                self.meta.busy_pids.push(pid);
                self.meta.busy_leases.insert(pid, std::process::id());
                self.update_last_used();
                if let Err(e) = self.save_locked() {
                    log::error!(
                        "Failed to persist pool state after acquiring PID {}: {}",
                        pid,
                        e
                    );
                    self.meta.busy_leases.remove(&pid);
                    self.meta.busy_pids.pop();
                    return None;
                }
                return Some(pid);
            } else {
                log::warn!("Daemon PID {} is dead/unresponsive, purging from pool", pid);
                kill_warm_daemon_pid(pid);
                if let Err(e) = self.save_locked() {
                    log::error!(
                        "Failed to persist pool state after purging PID {}: {}",
                        pid,
                        e
                    );
                    return None;
                }
            }
        }
        None
    }

    /// Slot indices whose daemon is gone.
    ///
    /// A slot is named by its `daemon_<n>.pid` file. A missing file, an
    /// unreadable pid or a dead process all mean the pool can no longer serve
    /// from that slot, which is exactly what has to be rebuilt.
    pub fn missing_slots(&self) -> Vec<usize> {
        (0..self.meta.pool_size)
            .filter(|slot| {
                let pid_file = self.pool_path.join(format!("daemon_{}.pid", slot));
                match fs::read_to_string(&pid_file) {
                    Ok(text) => match text.trim().parse::<u32>() {
                        Ok(pid) => !is_process_alive(pid),
                        Err(_) => true,
                    },
                    Err(_) => true,
                }
            })
            .collect()
    }

    /// Record a daemon that was just started for a slot the pool had lost.
    pub fn register_pid(&mut self, pid: u32) -> Result<()> {
        let lock_path = pool_lock_path(&self.pool_path);
        let _lock = PoolLock::acquire(&lock_path)?;

        self.reload_locked()?;

        if !self.meta.available_pids.contains(&pid) && !self.meta.busy_pids.contains(&pid) {
            self.meta.available_pids.push(pid);
            self.save_locked()?;
        }
        Ok(())
    }

    pub fn list() -> Result<Vec<FragmentPoolMeta>> {
        let pools_dir = PhantomPaths::new().fragment_pools();

        if !pools_dir.exists() {
            return Ok(Vec::new());
        }

        let mut pools = Vec::new();

        for entry in fs::read_dir(pools_dir)? {
            let entry = entry?;
            let meta_path = entry.path().join("meta.json");

            if !meta_path.exists() {
                continue;
            }

            // A single corrupt pool must not hide every other pool.
            let data = match fs::read_to_string(&meta_path) {
                Ok(data) => data,
                Err(e) => {
                    log::warn!("Skipping unreadable fragment pool {:?}: {}", meta_path, e);
                    continue;
                }
            };
            match serde_json::from_str::<FragmentPoolMeta>(&data) {
                Ok(meta) => pools.push(meta),
                Err(e) => {
                    log::warn!("Skipping corrupt fragment pool {:?}: {}", meta_path, e);
                }
            }
        }

        Ok(pools)
    }

    pub fn remove(image: &str) -> Result<()> {
        let dir = pool_dir(image);

        if dir.exists() {
            let lock_path = pool_lock_path(&dir);
            let _lock = PoolLock::acquire(&lock_path)?;
            fs::remove_dir_all(&dir)
                .with_context(|| format!("Failed to remove fragment pool: {:?}", dir))?;
        }

        Ok(())
    }

    pub fn remove_all() -> Result<()> {
        let paths = PhantomPaths::new();
        let pools_dir = paths.fragment_pools();

        if pools_dir.exists() {
            if let Ok(entries) = fs::read_dir(&pools_dir) {
                for entry in entries.flatten() {
                    let entry_path = entry.path();
                    if entry_path.is_dir() {
                        let lock_path = pool_lock_path(&entry_path);
                        let _lock = PoolLock::acquire(&lock_path)?;
                        fs::remove_dir_all(&entry_path).with_context(|| {
                            format!("Failed to remove fragment pool: {:?}", entry_path)
                        })?;
                    }
                }
            }
        }

        Ok(())
    }

    /// Reload latest metadata from disk while .meta.lock is held
    fn reload_locked(&mut self) -> Result<()> {
        let meta_path = self.pool_path.join("meta.json");
        match fs::read_to_string(&meta_path) {
            Ok(data) => {
                let fresh_meta = serde_json::from_str::<FragmentPoolMeta>(&data)
                    .with_context(|| format!("Failed to parse pool metadata: {:?}", meta_path))?;
                self.meta = fresh_meta;
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => {
                Err(e).with_context(|| format!("Failed to read pool metadata: {:?}", meta_path))
            }
        }
    }

    pub fn save(&self) -> Result<()> {
        let lock_path = pool_lock_path(&self.pool_path);
        let _lock = PoolLock::acquire(&lock_path)?;
        self.save_locked()
    }

    /// Save metadata without re-acquiring PoolLock when already held.
    fn save_locked(&self) -> Result<()> {
        let meta_path = self.pool_path.join("meta.json");

        if let Some(parent) = meta_path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create fragment pool directory: {:?}", parent)
            })?;
        }

        let data = serde_json::to_string_pretty(&self.meta)
            .context("Failed to serialize fragment pool meta")?;

        // Write to temp file first, then rename for atomicity
        let temp_path = meta_path.with_extension(format!("json.{}.tmp", std::process::id()));
        let mut temp_file = File::create(&temp_path)?;
        temp_file.write_all(data.as_bytes())?;
        // Atomic rename covers process-crash consistency; omit sync_all on hot path

        // Atomic rename
        fs::rename(&temp_path, &meta_path)
            .with_context(|| format!("Failed to rename fragment pool meta: {:?}", meta_path))?;

        Ok(())
    }

    fn update_last_used(&mut self) {
        self.meta.last_used = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
    }

    #[cfg(test)]
    fn with_meta(pool_path: PathBuf, meta: FragmentPoolMeta) -> Self {
        Self { pool_path, meta }
    }
}

pub(crate) fn sanitize_image_name(image: &str) -> String {
    image
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Directory containing a pool's metadata, PID files and sockets.
///
/// Image references such as `library/alpine:latest` must be sanitized the same
/// way everywhere; callers that build the path by hand end up looking in the
/// wrong directory and silently fall back to cold execution.
pub(crate) fn pool_dir(image: &str) -> PathBuf {
    PhantomPaths::new()
        .fragment_pools()
        .join(sanitize_image_name(image))
}

/// Return the advisory lock path for a pool directory.
///
/// Kept as a sibling (`<sanitized_image>.lock`) outside the pool directory so
/// `remove` / `remove_all` do not unlink the lock inode out from under
/// concurrent callers.
fn pool_lock_path(pool_path: &Path) -> PathBuf {
    let name = pool_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("pool");
    match pool_path.parent() {
        Some(parent) => parent.join(format!("{}.lock", name)),
        None => pool_path.with_extension("lock"),
    }
}

/// Send SIGKILL to a pool daemon PID only if it is in the valid positive PID
/// range and `/proc/<pid>/cmdline` confirms it is a warm daemon process.
fn kill_warm_daemon_pid(pid: u32) {
    if pid == 0 || pid > i32::MAX as u32 {
        log::warn!("Refusing to SIGKILL invalid daemon PID {}", pid);
        return;
    }
    let cmdline_path = format!("/proc/{}/cmdline", pid);
    match fs::read(&cmdline_path) {
        Ok(bytes) => {
            let is_warm_daemon = bytes
                .split(|&b| b == 0)
                .any(|arg| arg == b"--internal-warm-daemon");
            if !is_warm_daemon {
                log::warn!(
                    "Refusing to SIGKILL PID {}: cmdline does not contain --internal-warm-daemon",
                    pid
                );
                return;
            }
        }
        Err(_) => return,
    }
    let _ = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid as i32),
        nix::sys::signal::Signal::SIGKILL,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn test_meta(available_pids: Vec<u32>) -> FragmentPoolMeta {
        FragmentPoolMeta {
            image: "alpine".to_string(),
            rootfs_path: "/tmp/rootfs".to_string(),
            pool_size: available_pids.len(),
            available_pids,
            busy_pids: Vec::new(),
            created_at: 0,
            last_used: 0,
            zygote_enabled: false,
            profile: Some("sandbox".to_string()),
            busy_leases: HashMap::new(),
            sessions: HashMap::new(),
            max_sessions: 16,
        }
    }

    /// Spawn and reap a child, returning a PID that is known to be dead.
    fn dead_pid() -> u32 {
        let mut child = std::process::Command::new("/bin/true")
            .spawn()
            .expect("failed to spawn helper process");
        let pid = child.id();
        child.wait().expect("failed to reap helper process");
        pid
    }

    #[test]
    fn socket_path_for_pid_uses_per_daemon_socket() {
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().to_path_buf();

        fs::write(dir.join("daemon_0.pid"), "1234").unwrap();
        fs::write(dir.join("daemon_0.sock"), "").unwrap();
        fs::write(dir.join("daemon_1.pid"), "5678").unwrap();
        fs::write(dir.join("daemon_1.sock"), "").unwrap();

        let pool = FragmentPool::with_meta(dir.clone(), test_meta(vec![1234, 5678]));

        assert_eq!(
            pool.socket_path_for_pid(1234),
            Some(dir.join("daemon_0.sock"))
        );
        assert_eq!(
            pool.socket_path_for_pid(5678),
            Some(dir.join("daemon_1.sock"))
        );
        assert_eq!(pool.socket_path_for_pid(9999), None);
    }

    #[test]
    fn socket_path_for_pid_falls_back_to_legacy_socket_path() {
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().to_path_buf();
        let legacy_socket = dir.join("legacy.sock");
        fs::write(&legacy_socket, "").unwrap();
        fs::write(
            dir.join("socket.path"),
            legacy_socket.to_string_lossy().as_bytes(),
        )
        .unwrap();

        let pool = FragmentPool::with_meta(dir, test_meta(vec![42]));

        assert_eq!(pool.socket_path_for_pid(42), Some(legacy_socket));
    }

    #[test]
    fn save_writes_complete_meta_atomically() {
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().to_path_buf();
        let pool = FragmentPool::with_meta(dir.clone(), test_meta(vec![7, 8]));

        pool.save().unwrap();

        let data = fs::read_to_string(dir.join("meta.json")).unwrap();
        let parsed: FragmentPoolMeta = serde_json::from_str(&data).unwrap();
        assert_eq!(parsed.available_pids, vec![7, 8]);

        // The temporary file must not be left behind.
        assert!(!dir.join("meta.json.tmp").exists());
    }

    /// Minimal stand-in for a warm daemon: answers one health check, then exits.
    fn spawn_fake_daemon_multi(socket: PathBuf, mut count: usize) -> std::thread::JoinHandle<()> {
        use crate::daemon::{Message, MessageType, read_message, write_message};

        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || {
            while count > 0 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = read_message(&mut stream);
                    let _ = write_message(
                        &mut stream,
                        &Message::new(MessageType::HealthResponse, vec![]),
                    );
                    count -= 1;
                } else {
                    break;
                }
            }
        })
    }
    fn spawn_fake_daemon(socket: PathBuf) -> std::thread::JoinHandle<()> {
        use crate::daemon::{Message, MessageType, read_message, write_message};

        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = read_message(&mut stream);
                let _ = write_message(
                    &mut stream,
                    &Message::new(MessageType::HealthResponse, vec![]),
                );
            }
        })
    }

    #[test]
    fn acquire_pid_reclaims_slot_whose_client_died() {
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().to_path_buf();

        // The daemon is this test process, so it is alive; its lease holder is a
        // reaped child, i.e. the client died without releasing the slot.
        let daemon_pid = std::process::id();
        let client_pid = dead_pid();

        let socket = dir.join("daemon_0.sock");
        let handle = spawn_fake_daemon(socket.clone());
        fs::write(dir.join("daemon_0.pid"), daemon_pid.to_string()).unwrap();

        let mut meta = test_meta(Vec::new());
        meta.busy_pids = vec![daemon_pid];
        meta.busy_leases = HashMap::from([(daemon_pid, client_pid)]);
        let mut pool = FragmentPool::with_meta(dir.clone(), meta);

        assert_eq!(pool.acquire_pid(), Some(daemon_pid));
        assert_eq!(pool.meta.busy_pids, vec![daemon_pid]);
        assert!(pool.meta.available_pids.is_empty());

        handle.join().unwrap();
    }

    #[test]
    fn missing_slots_reports_slots_whose_daemon_died() {
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().to_path_buf();

        // Slot 0 is alive (this process), slot 1 names a reaped pid, slot 2 has
        // no pid file at all.
        fs::write(dir.join("daemon_0.pid"), std::process::id().to_string()).unwrap();
        fs::write(dir.join("daemon_1.pid"), dead_pid().to_string()).unwrap();

        let mut meta = test_meta(Vec::new());
        meta.pool_size = 3;
        let pool = FragmentPool::with_meta(dir, meta);

        assert_eq!(pool.missing_slots(), vec![1, 2]);
    }

    #[test]
    fn register_pid_persists_a_rebuilt_slot() {
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().to_path_buf();
        let mut pool = FragmentPool::with_meta(dir.clone(), test_meta(Vec::new()));

        pool.register_pid(4242).unwrap();

        assert_eq!(pool.meta.available_pids, vec![4242]);
        let data = fs::read_to_string(dir.join("meta.json")).unwrap();
        let parsed: FragmentPoolMeta = serde_json::from_str(&data).unwrap();
        assert_eq!(parsed.available_pids, vec![4242]);
    }

    #[test]
    fn acquire_pid_purges_dead_pid_without_socket() {
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().to_path_buf();
        let pid = dead_pid();

        let mut pool = FragmentPool::with_meta(dir.clone(), test_meta(vec![pid]));

        assert_eq!(pool.acquire_pid(), None);
        assert!(pool.meta.available_pids.is_empty());
        assert!(pool.meta.busy_pids.is_empty());

        // The purge must be persisted, not just applied in memory.
        let data = fs::read_to_string(dir.join("meta.json")).unwrap();
        let parsed: FragmentPoolMeta = serde_json::from_str(&data).unwrap();
        assert!(parsed.available_pids.is_empty());
    }

    #[test]
    fn concurrent_acquire_pid_never_hands_out_same_slot() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().to_path_buf();

        let num_slots = 6;
        let mut pids = Vec::new();
        let mut fake_handles = Vec::new();
        let mut procs = Vec::new();

        // Spawn actual sleeping processes so `is_process_alive` returns true
        for i in 0..num_slots {
            let child = std::process::Command::new("sleep")
                .arg("10")
                .spawn()
                .expect("failed to spawn helper sleep process");
            let pid = child.id();
            procs.push(child);
            pids.push(pid);

            let socket = dir.join(format!("daemon_{}.sock", i));
            fake_handles.push(spawn_fake_daemon(socket));
            fs::write(dir.join(format!("daemon_{}.pid", i)), pid.to_string()).unwrap();
        }

        let pool = FragmentPool::with_meta(dir.clone(), test_meta(pids.clone()));
        pool.save().unwrap();

        let num_threads = 16;
        let barrier = Arc::new(Barrier::new(num_threads));
        let acquired_pids = Arc::new(std::sync::Mutex::new(Vec::new()));

        let mut threads = Vec::new();
        for _ in 0..num_threads {
            let b = Arc::clone(&barrier);
            let results = Arc::clone(&acquired_pids);
            let pool_dir_clone = dir.clone();

            threads.push(thread::spawn(move || {
                let mut p = FragmentPool::load_from_path(&pool_dir_clone).unwrap();
                b.wait();
                if let Some(acquired) = p.acquire_pid() {
                    let mut lock = results.lock().unwrap();
                    lock.push(acquired);
                }
            }));
        }

        for t in threads {
            t.join().unwrap();
        }

        let results = acquired_pids.lock().unwrap().clone();
        assert_eq!(
            results.len(),
            num_slots,
            "All available slots must be acquired, no more"
        );

        // Verify all acquired PIDs are strictly unique
        let mut unique = results.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(
            results.len(),
            unique.len(),
            "Concurrent acquire must never hand out the same PID twice"
        );

        for h in fake_handles {
            h.join().unwrap();
        }
        for mut p in procs {
            let _ = p.kill();
            let _ = p.wait();
        }
    }

    #[test]
    fn register_pid_reloads_under_lock_preserving_concurrent_changes() {
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().to_path_buf();

        let pool = FragmentPool::with_meta(dir.clone(), test_meta(vec![100]));
        pool.save().unwrap();

        let mut pool1 = FragmentPool::load_from_path(&dir).unwrap();
        let mut pool2 = FragmentPool::load_from_path(&dir).unwrap();

        pool1.register_pid(200).unwrap();
        pool2.register_pid(300).unwrap();

        let final_pool = FragmentPool::load_from_path(&dir).unwrap();
        assert!(final_pool.meta.available_pids.contains(&100));
        assert!(final_pool.meta.available_pids.contains(&200));
        assert!(final_pool.meta.available_pids.contains(&300));
    }

    #[test]
    fn purge_pid_reloads_under_lock_preserving_concurrent_changes() {
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().to_path_buf();

        let pool = FragmentPool::with_meta(dir.clone(), test_meta(vec![100, 200]));
        pool.save().unwrap();

        let mut pool1 = FragmentPool::load_from_path(&dir).unwrap();
        let mut pool2 = FragmentPool::load_from_path(&dir).unwrap();

        pool1.register_pid(300).unwrap();
        pool2.purge_pid(100).unwrap();

        let final_pool = FragmentPool::load_from_path(&dir).unwrap();
        assert!(!final_pool.meta.available_pids.contains(&100));
        assert!(final_pool.meta.available_pids.contains(&200));
        assert!(final_pool.meta.available_pids.contains(&300));
    }

    #[test]
    fn acquire_session_pid_protects_slot_from_normal_acquire() {
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().to_path_buf();

        let daemon_pid = std::process::id();
        let socket = dir.join("daemon_0.sock");
        let handle = spawn_fake_daemon(socket.clone());
        fs::write(dir.join("daemon_0.pid"), daemon_pid.to_string()).unwrap();

        let meta = test_meta(vec![daemon_pid]);
        let mut pool = FragmentPool::with_meta(dir.clone(), meta);

        assert_eq!(pool.acquire_session_pid("my-session").unwrap(), daemon_pid);
        assert_eq!(pool.meta.busy_leases.get(&daemon_pid), Some(&daemon_pid));
        assert_eq!(
            pool.meta.sessions.get(&daemon_pid),
            Some(&vec!["my-session".to_string()])
        );

        // Normal acquire must now return None because the slot is reserved for the session
        assert_eq!(pool.acquire_pid(), None);

        // Releasing the session removes it and returns slot to available_pids
        pool.release_session_pid(daemon_pid, "my-session").unwrap();
        assert!(!pool.meta.sessions.contains_key(&daemon_pid));
        assert!(pool.meta.available_pids.contains(&daemon_pid));

        let _ = handle.join();
    }

    #[test]
    fn test_deserialize_sessions_backward_compat() {
        // Legacy format: pid -> String
        let legacy_json = r#"{
            "image": "alpine",
            "rootfs_path": "/tmp/rootfs",
            "pool_size": 1,
            "available_pids": [],
            "busy_pids": [100],
            "created_at": 0,
            "last_used": 0,
            "sessions": {"100": "legacy_session"}
        }"#;
        let meta: FragmentPoolMeta = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(meta.max_sessions, 16);
        assert_eq!(
            meta.sessions.get(&100),
            Some(&vec!["legacy_session".to_string()])
        );

        // New format: pid -> Vec<String>
        let new_json = r#"{
            "image": "alpine",
            "rootfs_path": "/tmp/rootfs",
            "pool_size": 1,
            "available_pids": [],
            "busy_pids": [100],
            "created_at": 0,
            "last_used": 0,
            "max_sessions": 4,
            "sessions": {"100": ["s1", "s2"]}
        }"#;
        let meta2: FragmentPoolMeta = serde_json::from_str(new_json).unwrap();
        assert_eq!(meta2.max_sessions, 4);
        assert_eq!(
            meta2.sessions.get(&100),
            Some(&vec!["s1".to_string(), "s2".to_string()])
        );
    }

    #[test]
    fn test_session_pool_reuse_and_max_sessions_limit() {
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().to_path_buf();

        let daemon_pid = std::process::id();
        let socket = dir.join("daemon_0.sock");
        let handle = spawn_fake_daemon_multi(socket.clone(), 3);
        fs::write(dir.join("daemon_0.pid"), daemon_pid.to_string()).unwrap();

        let mut meta = test_meta(vec![daemon_pid]);
        meta.max_sessions = 2;
        let mut pool = FragmentPool::with_meta(dir.clone(), meta);

        // First session acquires slot from available_pids
        let p1 = pool.acquire_session_pid("s1").unwrap();
        assert_eq!(p1, daemon_pid);
        assert_eq!(pool.meta.busy_pids, vec![daemon_pid]);
        assert!(pool.meta.available_pids.is_empty());
        assert_eq!(
            pool.meta.sessions.get(&daemon_pid),
            Some(&vec!["s1".to_string()])
        );

        // Second session reuses the same daemon via Pass 1
        let p2 = pool.acquire_session_pid("s2").unwrap();
        assert_eq!(p2, daemon_pid);
        assert_eq!(
            pool.meta.sessions.get(&daemon_pid),
            Some(&vec!["s1".to_string(), "s2".to_string()])
        );

        // Normal acquire is refused
        assert_eq!(pool.acquire_pid(), None);

        // Third session exceeds max_sessions (2) on 1 slot -> fails with specific error
        let err = pool.acquire_session_pid("s3").unwrap_err();
        assert_eq!(
            err.to_string(),
            "all 1 slots at max_sessions (2); raise it with warm create --max-sessions"
        );

        // Killing/releasing s1 keeps s2 active and slot busy
        pool.release_session_pid(daemon_pid, "s1").unwrap();
        assert_eq!(
            pool.meta.sessions.get(&daemon_pid),
            Some(&vec!["s2".to_string()])
        );
        assert_eq!(pool.meta.busy_pids, vec![daemon_pid]);
        assert!(pool.meta.available_pids.is_empty());

        // Now capacity is freed (1 of 2), so s3 can be acquired!
        let p3 = pool.acquire_session_pid("s3").unwrap();
        assert_eq!(p3, daemon_pid);
        assert_eq!(
            pool.meta.sessions.get(&daemon_pid),
            Some(&vec!["s2".to_string(), "s3".to_string()])
        );

        // Release remaining sessions -> slot returns to available_pids
        pool.release_session_pid(daemon_pid, "s2").unwrap();
        pool.release_session_pid(daemon_pid, "s3").unwrap();
        assert!(!pool.meta.sessions.contains_key(&daemon_pid));
        assert!(pool.meta.available_pids.contains(&daemon_pid));

        let _ = handle.join();
    }
}
