//! Checkpoint bundle serialization (`manifest.json`, `proc.json`, `pages.img`, `fds/`).

use crate::abi::{ParasiteOutput, RestorerPageRun, RestorerRegs, RestorerVma};
use crate::procfs::FdInfo;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const MANIFEST_FILE: &str = "manifest.json";
pub const PROC_FILE: &str = "proc.json";
pub const PAGES_FILE: &str = "pages.img";
pub const FDS_DIR: &str = "fds";

/// Returns the running Linux kernel release string (e.g. `"6.12.105+"`).
pub fn current_kernel_release() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointManifest {
    pub version: u32,
    pub pid: i32,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub kernel_release: String,
    pub created_unix_secs: u64,
    pub pages_len: u64,
    pub vma_count: usize,
    pub page_run_count: usize,
    pub fd_count: usize,
}

/// Captured payload for a special file descriptor (`memfd`, unlinked `(deleted)` file,
/// or buffered pipe bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SavedFdPayload {
    /// Unlinked regular file (`... (deleted)`); payload stored in `fds/<filename>`.
    DeletedFile { filename: String },
    /// Anonymous `memfd_create` descriptor; payload stored in `fds/<filename>`.
    Memfd { name: String, filename: String },
    /// Pipe inode (`pipe:[inode]`) buffered bytes stored in `fds/<filename>`.
    Pipe {
        inode: u64,
        is_write_end: bool,
        filename: Option<String>,
    },
    /// `eventfd` counter and creation flags (e.g., `EFD_SEMAPHORE`, `EFD_NONBLOCK`).
    EventFd { counter: u64, flags: u32 },
    /// `timerfd` clock ID, flags, interval, and remaining time (nanoseconds).
    TimerFd {
        clock_id: i32,
        flags: u32,
        interval_sec: i64,
        interval_nsec: i64,
        value_sec: i64,
        value_nsec: i64,
    },
    /// `epoll` instance interest list parsed from `/proc/<pid>/fdinfo/<fd>`.
    Epoll { entries: Vec<EpollEntry> },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpollEntry {
    pub target_fd: i32,
    pub events: u32,
    pub data: u64,
}

/// Captured per-thread state for multi-threaded checkpoint/restore (Phase 2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadSnapshot {
    pub tid: i32,
    pub regs: RestorerRegs,
    pub xstate: Vec<u8>,
    pub sigmask: u64,
    pub fs_base: u64,
    #[serde(default)]
    pub clear_child_tid: u64,
}

/// Optional rootless namespace metadata for PID-preserving restore.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceInfo {
    #[serde(default)]
    pub target_pid: i32,
    #[serde(default)]
    pub use_user_pid_ns: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSnapshot {
    pub regs: RestorerRegs,
    pub xstate: Vec<u8>,
    pub sigmask: u64,
    pub parasite_output: ParasiteOutput,
    pub vmas: Vec<RestorerVma>,
    #[serde(default)]
    pub vma_paths: Vec<Option<String>>,
    pub page_runs: Vec<RestorerPageRun>,
    pub fds: Vec<FdInfo>,
    #[serde(default)]
    pub special_fds: BTreeMap<i32, SavedFdPayload>,
    pub cwd: String,
    #[serde(default)]
    pub threads: Vec<ThreadSnapshot>,
    #[serde(default)]
    pub namespace: Option<NamespaceInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedBundle {
    pub manifest: CheckpointManifest,
    pub snapshot: ProcessSnapshot,
    pub pages: Vec<u8>,
}

/// Writes `manifest.json`, `proc.json`, `pages.img`, and any captured special FD
/// payloads under `fds/` into `dir`.
pub fn save_bundle(
    dir: &Path,
    manifest: &CheckpointManifest,
    snapshot: &ProcessSnapshot,
    pages: &[u8],
) -> Result<()> {
    save_bundle_with_fd_blobs(dir, manifest, snapshot, pages, &BTreeMap::new())
}

/// Writes a checkpoint bundle along with binary blobs for special FDs (`fds/<name>`).
pub fn save_bundle_with_fd_blobs(
    dir: &Path,
    manifest: &CheckpointManifest,
    snapshot: &ProcessSnapshot,
    pages: &[u8],
    fd_blobs: &BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("create_dir_all {}", dir.display()))?;

    let manifest_json =
        serde_json::to_vec_pretty(manifest).context("serialize CheckpointManifest")?;
    let manifest_path = dir.join(MANIFEST_FILE);
    fs::write(&manifest_path, manifest_json)
        .with_context(|| format!("write {}", manifest_path.display()))?;

    let proc_json = serde_json::to_vec_pretty(snapshot).context("serialize ProcessSnapshot")?;
    let proc_path = dir.join(PROC_FILE);
    fs::write(&proc_path, proc_json).with_context(|| format!("write {}", proc_path.display()))?;

    let pages_path = dir.join(PAGES_FILE);
    fs::write(&pages_path, pages).with_context(|| format!("write {}", pages_path.display()))?;

    if !fd_blobs.is_empty() {
        let fds_dir = dir.join(FDS_DIR);
        fs::create_dir_all(&fds_dir)
            .with_context(|| format!("create_dir_all {}", fds_dir.display()))?;
        for (name, data) in fd_blobs {
            let blob_path = fds_dir.join(name);
            fs::write(&blob_path, data)
                .with_context(|| format!("write {}", blob_path.display()))?;
        }
    }

    Ok(())
}

/// Loads `manifest.json`, `proc.json`, and `pages.img` from `dir`.
pub fn load_bundle(dir: &Path) -> Result<LoadedBundle> {
    let manifest_path = dir.join(MANIFEST_FILE);
    let manifest_bytes =
        fs::read(&manifest_path).with_context(|| format!("read {}", manifest_path.display()))?;
    let manifest: CheckpointManifest =
        serde_json::from_slice(&manifest_bytes).context("deserialize CheckpointManifest")?;

    let proc_path = dir.join(PROC_FILE);
    let proc_bytes =
        fs::read(&proc_path).with_context(|| format!("read {}", proc_path.display()))?;
    let snapshot: ProcessSnapshot =
        serde_json::from_slice(&proc_bytes).context("deserialize ProcessSnapshot")?;

    let pages_path = dir.join(PAGES_FILE);
    let pages = fs::read(&pages_path).with_context(|| format!("read {}", pages_path.display()))?;

    Ok(LoadedBundle {
        manifest,
        snapshot,
        pages,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{PARASITE_MAGIC, VMA_FLAG_ANON, VMA_FLAG_HAS_PAGES};

    #[test]
    fn bundle_save_and_load_roundtrip() {
        let dir = std::env::temp_dir().join(format!("checkpoint_rs_bundle_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let pages = vec![0x42u8; 4096];
        let mut parasite = ParasiteOutput {
            magic: PARASITE_MAGIC,
            status: 0,
            sig_count: 1,
            fs_base: 0x7f00_0010,
            brk_addr: 0x5555_5557_0000,
            ..ParasiteOutput::default()
        };
        parasite.sigactions[2].sa_handler = 0x1234_5678;

        let snapshot = ProcessSnapshot {
            regs: RestorerRegs {
                rip: 0x401000,
                rsp: 0x7fff_fff0,
                rax: 42,
                ..RestorerRegs::default()
            },
            xstate: vec![1, 2, 3, 4],
            sigmask: 0x4002,
            parasite_output: parasite,
            vmas: vec![RestorerVma {
                start: 0x7f00_0000_0000,
                len: 4096,
                prot: 3,
                flags: VMA_FLAG_ANON | VMA_FLAG_HAS_PAGES,
                file_fd: -1,
                _pad: 0,
                file_offset: 0,
                pages_img_offset: 0,
            }],
            vma_paths: vec![None],
            page_runs: vec![RestorerPageRun {
                dest_addr: 0x7f00_0000_0000,
                len: 4096,
                img_offset: 0,
            }],
            fds: vec![FdInfo {
                fd: 0,
                target: "/dev/null".to_string(),
                pos: 0,
                flags: 0,
            }],
            special_fds: BTreeMap::new(),
            cwd: "/tmp".to_string(),
            threads: Vec::new(),
            namespace: None,
        };

        let manifest = CheckpointManifest {
            version: 1,
            pid: 1234,
            arch: "x86_64".to_string(),
            kernel_release: current_kernel_release(),
            created_unix_secs: 1_700_000_000,
            pages_len: pages.len() as u64,
            vma_count: snapshot.vmas.len(),
            page_run_count: snapshot.page_runs.len(),
            fd_count: snapshot.fds.len(),
        };

        save_bundle(&dir, &manifest, &snapshot, &pages).unwrap();
        assert!(dir.join(MANIFEST_FILE).exists());
        assert!(dir.join(PROC_FILE).exists());
        assert!(dir.join(PAGES_FILE).exists());

        let loaded = load_bundle(&dir).unwrap();
        assert_eq!(loaded.manifest, manifest);
        assert_eq!(loaded.snapshot, snapshot);
        assert_eq!(loaded.pages, pages);

        let _ = fs::remove_dir_all(&dir);
    }
}
