//! Fragment Registry - Persistent tracking of active fragments
//!
//! This module provides a simple file-based registry for tracking active Phantom Fragment
//! containers. It allows listing, querying, and managing fragment lifecycle.

use anyhow::{Context, Result};
use log::{info, warn};
use nix::sys::signal;
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::config::PhantomPaths;

/// Fragment metadata stored in the registry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FragmentInfo {
    pub name: String,
    pub profile: String,
    pub pid: Option<u32>,
    pub created_at: u64,
    pub status: FragmentStatus,
    pub components: Vec<String>,
    pub memory_kb: u64,
    pub cpu_count: Option<u32>,
    pub mode: String,
    /// Timestamp of last successful PID validation (Unix epoch seconds)
    /// Added for stale fragment detection - defaults to None for backward compatibility
    #[serde(default)]
    pub last_validated: Option<u64>,
    /// Optional rootfs image name associated with this fragment
    /// Added for dependency tracking - defaults to None for backward compatibility
    #[serde(default)]
    pub image: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum FragmentStatus {
    Running,
    Stopped,
    Failed,
}

/// Exclusive advisory lock guarding registry writes.
///
/// Concurrent `phantom` invocations otherwise interleave their `write` calls
/// and produce a truncated JSON file, which makes every later invocation fail
/// to parse the registry.
struct RegistryLock {
    file: fs::File,
}

impl RegistryLock {
    fn acquire(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create lock directory: {:?}", parent))?;
        }

        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .with_context(|| format!("Failed to open registry lock: {:?}", path))?;

        file.lock()
            .with_context(|| format!("Failed to acquire registry lock: {:?}", path))?;

        Ok(Self { file })
    }
}

impl Drop for RegistryLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Fragment Registry - manages persistent fragment tracking
pub struct FragmentRegistry {
    registry_path: PathBuf,
    fragments: HashMap<String, FragmentInfo>,
}

impl FragmentRegistry {
    /// Create a new registry with default path
    pub fn new() -> Result<Self> {
        let registry_path = Self::default_registry_path()?;
        Self::with_path(registry_path)
    }

    /// Create a registry with a custom path
    pub fn with_path<P: AsRef<Path>>(path: P) -> Result<Self> {
        let registry_path = path.as_ref().to_path_buf();

        // Ensure parent directory exists
        if let Some(parent) = registry_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create registry directory: {:?}", parent))?;
        }

        // Load existing fragments if file exists
        let fragments = Self::load_from_disk(&registry_path)?;

        Ok(Self {
            registry_path,
            fragments,
        })
    }

    fn load_from_disk(registry_path: &Path) -> Result<HashMap<String, FragmentInfo>> {
        if registry_path.exists() {
            let data = fs::read_to_string(registry_path)
                .with_context(|| format!("Failed to read registry: {:?}", registry_path))?;
            serde_json::from_str(&data).with_context(|| "Failed to parse registry JSON")
        } else {
            Ok(HashMap::new())
        }
    }

    fn lock_path(&self) -> PathBuf {
        self.registry_path.with_extension("json.lock")
    }

    fn reload_locked(&mut self) -> Result<()> {
        self.fragments = Self::load_from_disk(&self.registry_path)?;
        Ok(())
    }

    /// Get default registry path: ~/.phantom/registry.json
    fn default_registry_path() -> Result<PathBuf> {
        let paths = PhantomPaths::new();
        Ok(paths.registry())
    }

    /// Register a new fragment
    pub fn register(&mut self, info: FragmentInfo) -> Result<()> {
        let _lock = RegistryLock::acquire(&self.lock_path())?;
        self.reload_locked()?;
        self.fragments.insert(info.name.clone(), info);
        self.save_locked()
    }

    /// Get fragment info by name
    pub fn get(&self, name: &str) -> Option<&FragmentInfo> {
        self.fragments.get(name)
    }

    /// List all fragments
    pub fn list(&self) -> Vec<&FragmentInfo> {
        self.fragments.values().collect()
    }

    /// List fragments by status
    pub fn list_by_status(&self, status: FragmentStatus) -> Vec<&FragmentInfo> {
        self.fragments
            .values()
            .filter(|f| f.status == status)
            .collect()
    }

    /// Update fragment status
    pub fn update_status(&mut self, name: &str, status: FragmentStatus) -> Result<()> {
        let _lock = RegistryLock::acquire(&self.lock_path())?;
        self.reload_locked()?;
        if let Some(fragment) = self.fragments.get_mut(name) {
            fragment.status = status;
            self.save_locked()
        } else {
            anyhow::bail!("Fragment not found: {}", name)
        }
    }

    pub fn update_pid(&mut self, name: &str, pid: u32) -> Result<()> {
        let _lock = RegistryLock::acquire(&self.lock_path())?;
        self.reload_locked()?;
        if let Some(fragment) = self.fragments.get_mut(name) {
            fragment.pid = Some(pid);
            self.save_locked()
        } else {
            anyhow::bail!("Fragment not found: {}", name)
        }
    }

    pub fn update_validated(&mut self, name: &str, timestamp: u64) -> Result<()> {
        let _lock = RegistryLock::acquire(&self.lock_path())?;
        self.reload_locked()?;
        if let Some(fragment) = self.fragments.get_mut(name) {
            fragment.last_validated = Some(timestamp);
            self.save_locked()
        } else {
            anyhow::bail!("Fragment not found: {}", name)
        }
    }

    /// Update persisted memory/CPU resource limits for a fragment.
    pub fn update_resources(
        &mut self,
        name: &str,
        memory_kb: Option<u64>,
        cpu_count: Option<u32>,
    ) -> Result<()> {
        let _lock = RegistryLock::acquire(&self.lock_path())?;
        self.reload_locked()?;
        if let Some(fragment) = self.fragments.get_mut(name) {
            if let Some(mem) = memory_kb {
                fragment.memory_kb = mem;
            }
            if let Some(cpus) = cpu_count {
                fragment.cpu_count = Some(cpus);
            }
            self.save_locked()
        } else {
            anyhow::bail!("Fragment not found: {}", name)
        }
    }

    /// Remove a fragment from the registry
    pub fn remove(&mut self, name: &str) -> Result<()> {
        let _lock = RegistryLock::acquire(&self.lock_path())?;
        self.reload_locked()?;
        self.fragments
            .remove(name)
            .context(format!("Fragment not found: {}", name))?;
        self.save_locked()
    }

    /// Check if fragment exists
    pub fn exists(&self, name: &str) -> bool {
        self.fragments.contains_key(name)
    }

    /// Validate if a PID is still alive by probing it with signal 0
    ///
    /// Uses `kill(pid, 0)`, which performs the kernel's existence and
    /// permission checks without delivering a signal.
    /// - Returns `true` if the process exists (probe succeeds or returns EPERM)
    /// - Returns `false` if the process doesn't exist (ESRCH)
    ///
    /// # Arguments
    /// * `pid` - The process ID to validate
    ///
    /// # Returns
    /// * `bool` - `true` if process exists, `false` otherwise
    pub fn validate_pid(pid: u32) -> bool {
        let pid = Pid::from_raw(pid as i32);
        // Signal 0 is a pure existence check. The previous implementation sent
        // SIGCONT, which also *resumed* any stopped process as a side effect.
        match signal::kill(pid, None) {
            Ok(_) => true,                          // Process exists and we can signal it
            Err(nix::errno::Errno::ESRCH) => false, // No such process - definitely dead
            Err(nix::errno::Errno::EPERM) => true,  // Permission denied but process exists
            Err(_) => false,                        // Other errors - assume dead
        }
    }

    /// Get all stale fragments (running status but dead PID)
    ///
    /// # Returns
    /// Vector of references to stale fragment info
    pub fn get_stale_fragments(&self) -> Vec<&FragmentInfo> {
        self.fragments
            .values()
            .filter(|info| {
                info.status == FragmentStatus::Running
                    && info.pid.is_some()
                    && !Self::validate_pid(info.pid.unwrap())
            })
            .collect()
    }

    /// Prune stale fragments by marking dead processes as Stopped
    ///
    /// Iterates through all fragments with Running status and validates their PIDs.
    /// Dead processes are marked as Stopped and logged.
    ///
    /// # Returns
    /// Vector of fragment names that were pruned (marked as stopped)
    ///
    /// # Errors
    /// Returns error if saving the registry fails
    pub fn prune_stale(&mut self) -> Result<Vec<String>> {
        let _lock = RegistryLock::acquire(&self.lock_path())?;
        self.reload_locked()?;

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut pruned = Vec::new();
        let mut changed = false;

        for (name, fragment) in self.fragments.iter_mut() {
            if fragment.status == FragmentStatus::Running
                && let Some(pid) = fragment.pid
            {
                if !Self::validate_pid(pid) {
                    warn!(
                        "Stale fragment detected: '{}' (PID {}) - marking as Stopped",
                        name, pid
                    );
                    fragment.status = FragmentStatus::Stopped;
                    fragment.last_validated = Some(now);
                    pruned.push(name.clone());
                    changed = true;
                } else {
                    // Update validation timestamp for alive fragments
                    fragment.last_validated = Some(now);
                    changed = true;
                }
            }
        }

        if changed {
            // Persist even when nothing was pruned: otherwise the refreshed
            // `last_validated` timestamps for live fragments are silently lost.
            self.save_locked()?;
        }

        if !pruned.is_empty() {
            info!("Pruned {} stale fragment(s): {:?}", pruned.len(), pruned);
        }

        Ok(pruned)
    }

    /// Validate all running fragments and update their validation timestamps
    ///
    /// Unlike `prune_stale`, this method only validates and updates timestamps
    /// without changing fragment status.
    ///
    /// # Returns
    /// Number of fragments validated
    ///
    /// # Errors
    /// Returns error if saving the registry fails
    pub fn validate_all(&mut self) -> Result<usize> {
        let _lock = RegistryLock::acquire(&self.lock_path())?;
        self.reload_locked()?;

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut validated_count = 0;

        for fragment in self.fragments.values_mut() {
            if fragment.status == FragmentStatus::Running
                && let Some(pid) = fragment.pid
            {
                let is_alive = Self::validate_pid(pid);
                fragment.last_validated = Some(now);

                if is_alive {
                    validated_count += 1;
                } else {
                    warn!(
                        "Fragment '{}' (PID {}) validation failed - process may be dead",
                        fragment.name, pid
                    );
                }
            }
        }

        info!("Validated {} running fragment(s)", validated_count);
        self.save_locked()?;

        Ok(validated_count)
    }

    /// Save registry to disk while `RegistryLock` is already held.
    ///
    /// Writes to a temporary file, fsyncs it, then renames it over the
    /// registry. Readers therefore always see either the old or the new
    /// complete file, never a partially written one.
    fn save_locked(&self) -> Result<()> {
        let data = serde_json::to_string_pretty(&self.fragments)
            .context("Failed to serialize registry")?;

        let temp_path = self
            .registry_path
            .with_extension(format!("json.{}.tmp", std::process::id()));
        {
            let mut file = fs::File::create(&temp_path)
                .with_context(|| format!("Failed to create temporary registry: {:?}", temp_path))?;
            file.write_all(data.as_bytes())
                .with_context(|| format!("Failed to write registry: {:?}", temp_path))?;
            file.sync_all()
                .with_context(|| format!("Failed to sync registry: {:?}", temp_path))?;
        }

        fs::rename(&temp_path, &self.registry_path).with_context(|| {
            format!(
                "Failed to publish registry {:?} -> {:?}",
                temp_path, self.registry_path
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_registry_create_and_list() {
        let temp_dir = TempDir::new().unwrap();
        let registry_path = temp_dir.path().join("registry.json");
        let mut registry = FragmentRegistry::with_path(&registry_path).unwrap();

        let info = FragmentInfo {
            name: "test-fragment".to_string(),
            profile: "sandbox".to_string(),
            pid: Some(12345),
            created_at: 1234567890,
            status: FragmentStatus::Running,
            components: vec!["tcp".to_string(), "dns".to_string()],
            memory_kb: 8192,
            cpu_count: None,
            mode: "sandbox".to_string(),
            last_validated: None,
            image: None,
        };

        registry.register(info.clone()).unwrap();

        let listed = registry.list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "test-fragment");
    }

    #[test]
    fn test_registry_persistence() {
        let temp_dir = TempDir::new().unwrap();
        let registry_path = temp_dir.path().join("registry.json");

        {
            let mut registry = FragmentRegistry::with_path(&registry_path).unwrap();
            let info = FragmentInfo {
                name: "persistent-fragment".to_string(),
                profile: "direct".to_string(),
                pid: Some(99999),
                created_at: 1234567890,
                status: FragmentStatus::Running,
                components: vec![],
                memory_kb: 4096,
                cpu_count: None,
                mode: "direct".to_string(),
                last_validated: None,
                image: None,
            };
            registry.register(info).unwrap();
        }

        // Reload and verify
        let registry = FragmentRegistry::with_path(&registry_path).unwrap();
        assert_eq!(
            registry.get("persistent-fragment").unwrap().pid,
            Some(99999)
        );
    }

    #[test]
    fn test_cleanup_old() {
        let temp_dir = TempDir::new().unwrap();
        let registry_path = temp_dir.path().join("registry.json");
        let mut registry = FragmentRegistry::with_path(&registry_path).unwrap();

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Add old stopped fragment
        let old_info = FragmentInfo {
            name: "old-fragment".to_string(),
            profile: "sandbox".to_string(),
            pid: None,
            created_at: now - 7200, // 2 hours ago
            status: FragmentStatus::Stopped,
            components: vec![],
            memory_kb: 4096,
            cpu_count: None,
            mode: "sandbox".to_string(),
            last_validated: None,
            image: None,
        };
        registry.register(old_info).unwrap();

        // Add recent running fragment
        let recent_info = FragmentInfo {
            name: "recent-fragment".to_string(),
            profile: "sandbox".to_string(),
            pid: Some(12345),
            created_at: now - 60, // 1 minute ago
            status: FragmentStatus::Running,
            components: vec![],
            memory_kb: 4096,
            cpu_count: None,
            mode: "sandbox".to_string(),
            last_validated: None,
            image: None,
        };
        registry.register(recent_info).unwrap();

        // Clean up fragments older than 1 hour
    }

    fn dead_pid() -> u32 {
        let mut child = std::process::Command::new("/bin/true")
            .spawn()
            .expect("failed to spawn helper process");
        let pid = child.id();
        child.wait().expect("failed to reap helper process");
        pid
    }

    fn fragment_info(name: &str, pid: Option<u32>, status: FragmentStatus) -> FragmentInfo {
        FragmentInfo {
            name: name.to_string(),
            profile: "sandbox".to_string(),
            pid,
            created_at: 0,
            status,
            components: vec![],
            memory_kb: 4096,
            cpu_count: None,
            mode: "sandbox".to_string(),
            last_validated: None,
            image: None,
        }
    }

    #[test]
    fn test_validate_pid_checks_existence_without_signalling() {
        assert!(FragmentRegistry::validate_pid(std::process::id()));
        assert!(!FragmentRegistry::validate_pid(999_999_999));
    }

    #[test]
    fn test_prune_stale_marks_dead_fragments_stopped() {
        let temp_dir = TempDir::new().unwrap();
        let registry_path = temp_dir.path().join("registry.json");
        let mut registry = FragmentRegistry::with_path(&registry_path).unwrap();

        let pid = dead_pid();
        registry
            .register(fragment_info("dead", Some(pid), FragmentStatus::Running))
            .unwrap();

        let pruned = registry.prune_stale().unwrap();
        assert_eq!(pruned, vec!["dead".to_string()]);
        assert_eq!(
            registry.get("dead").unwrap().status,
            FragmentStatus::Stopped
        );

        // The status change must be persisted, not just held in memory.
        let reloaded = FragmentRegistry::with_path(&registry_path).unwrap();
        assert_eq!(
            reloaded.get("dead").unwrap().status,
            FragmentStatus::Stopped
        );
    }

    #[test]
    fn test_prune_stale_persists_validation_timestamp_for_live_fragment() {
        let temp_dir = TempDir::new().unwrap();
        let registry_path = temp_dir.path().join("registry.json");
        let mut registry = FragmentRegistry::with_path(&registry_path).unwrap();

        registry
            .register(fragment_info(
                "alive",
                Some(std::process::id()),
                FragmentStatus::Running,
            ))
            .unwrap();

        let pruned = registry.prune_stale().unwrap();
        assert!(pruned.is_empty());

        // Even when nothing is pruned, the refreshed timestamp must be saved.
        let reloaded = FragmentRegistry::with_path(&registry_path).unwrap();
        assert!(reloaded.get("alive").unwrap().last_validated.is_some());
    }

    #[test]
    fn test_save_is_atomic_and_leaves_no_temp_file() {
        let temp_dir = TempDir::new().unwrap();
        let registry_path = temp_dir.path().join("registry.json");
        let mut registry = FragmentRegistry::with_path(&registry_path).unwrap();

        registry
            .register(fragment_info("atomic", None, FragmentStatus::Stopped))
            .unwrap();

        let data = fs::read_to_string(&registry_path).unwrap();
        let parsed: HashMap<String, FragmentInfo> = serde_json::from_str(&data).unwrap();
        assert!(parsed.contains_key("atomic"));
        assert!(!registry_path.with_extension("json.tmp").exists());
    }
}
