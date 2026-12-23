//! Checkpoint bundle serialization (`manifest.json`, `proc.json`, `pages.img`, `fds/`).

use crate::abi::{ParasiteOutput, RestorerPageRun, RestorerRegs, RestorerVma};
use crate::procfs::FdInfo;
use anyhow::{Context, Result, bail};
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
    /// Optional path to parent checkpoint bundle when this bundle is an incremental delta.
    #[serde(default)]
    pub parent_bundle: Option<String>,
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
    /// One end of a self-paired `AF_UNIX` `socketpair`.
    UnixSocketPair {
        pair_id: u64,
        sock_type: i32,
        end_index: u8,
        recv_blob: Option<String>,
    },
    /// Bound listening socket (`AF_INET` / `AF_INET6`).
    ListeningSocket {
        domain: i32,
        sock_type: i32,
        protocol: i32,
        addr: String,
        port: u16,
        backlog: i32,
        reuse_addr: bool,
    },
    /// Established TCP socket restored via `TCP_REPAIR` (requires `CAP_NET_ADMIN` / netns).
    TcpRepairSocket {
        domain: i32,
        local_addr: String,
        local_port: u16,
        #[serde(default)]
        local_scope_id: u32,
        remote_addr: String,
        remote_port: u16,
        #[serde(default)]
        remote_scope_id: u32,
        recv_seq: u32,
        send_seq: u32,
        recv_blob: Option<String>,
        send_blob: Option<String>,
        #[serde(default)]
        options: Option<TcpRepairOptions>,
        #[serde(default)]
        window: Option<TcpRepairWindow>,
    },
    /// Saved TTY `termios` + `winsize` settings.
    Tty(TtyState),
}

/// RFC 1323 negotiated TCP options captured from `TCP_INFO` + `TCP_TIMESTAMP`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpRepairOptions {
    #[serde(default)]
    pub tcpi_options: u8,
    #[serde(default)]
    pub snd_wscale: u8,
    #[serde(default)]
    pub rcv_wscale: u8,
    #[serde(default)]
    pub snd_mss: u32,
    #[serde(default)]
    pub timestamp: Option<u32>,
}

/// Snapshot of Linux `struct tcp_repair_window`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpRepairWindow {
    pub snd_wl1: u32,
    pub snd_wnd: u32,
    pub max_window: u32,
    pub rcv_wnd: u32,
    pub rcv_wup: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TtyState {
    pub c_iflag: u32,
    pub c_oflag: u32,
    pub c_cflag: u32,
    pub c_lflag: u32,
    pub c_cc: Vec<u8>,
    pub c_ispeed: u32,
    pub c_ospeed: u32,
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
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
    /// Exported dynamic symbol offsets captured from the tracee's `[vdso]` mapping
    /// for cross-kernel proxy trampoline restoration.
    #[serde(default)]
    pub vdso_symbols: Option<crate::vdso::VdsoSymbolMap>,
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

/// Loads a checkpoint bundle and, if `parent_bundle` is set, walks the ancestor
/// chain (oldest -> newest) so delta `pages.img` entries override parent pages
/// at the same virtual address while untouched pages are inherited.
pub fn load_bundle_resolved(dir: &Path) -> Result<LoadedBundle> {
    let mut chain: Vec<(std::path::PathBuf, LoadedBundle)> = Vec::new();
    let mut cur = dir.to_path_buf();
    let mut visited = std::collections::BTreeSet::new();

    loop {
        let canon = fs::canonicalize(&cur).unwrap_or_else(|_| cur.clone());
        if !visited.insert(canon) {
            bail!(
                "cycle detected in checkpoint parent_bundle chain at {}",
                cur.display()
            );
        }
        let b = load_bundle(&cur)?;
        let parent = b.manifest.parent_bundle.clone();
        chain.push((cur, b));
        match parent {
            Some(p) => {
                let p_path = Path::new(&p);
                cur = if p_path.is_absolute() {
                    p_path.to_path_buf()
                } else {
                    chain.last().unwrap().0.join(p_path)
                };
            }
            None => break,
        }
    }

    if chain.len() == 1 {
        return Ok(chain.remove(0).1);
    }

    let (_leaf_dir, leaf) = chain.remove(0);
    chain.reverse(); // oldest -> newest ancestor

    const PAGE_SIZE: usize = 4096;
    let mut page_map: BTreeMap<u64, &[u8]> = BTreeMap::new();
    for (_d, anc) in &chain {
        for run in &anc.snapshot.page_runs {
            let mut off = 0usize;
            while (off as u64) < run.len {
                let start = run.img_offset as usize + off;
                if start + PAGE_SIZE <= anc.pages.len() {
                    page_map.insert(
                        run.dest_addr + off as u64,
                        &anc.pages[start..start + PAGE_SIZE],
                    );
                }
                off += PAGE_SIZE;
            }
        }
    }
    for run in &leaf.snapshot.page_runs {
        let mut off = 0usize;
        while (off as u64) < run.len {
            let start = run.img_offset as usize + off;
            if start + PAGE_SIZE <= leaf.pages.len() {
                page_map.insert(
                    run.dest_addr + off as u64,
                    &leaf.pages[start..start + PAGE_SIZE],
                );
            }
            off += PAGE_SIZE;
        }
    }

    let mut resolved_pages = Vec::with_capacity(page_map.len() * PAGE_SIZE);
    let mut resolved_runs = Vec::new();
    let mut cur_start: Option<u64> = None;
    let mut cur_img_off = 0u64;
    let mut cur_len = 0u64;
    for (addr, data) in page_map {
        let img_off = resolved_pages.len() as u64;
        resolved_pages.extend_from_slice(data);
        if let Some(s) = cur_start {
            if addr == s + cur_len {
                cur_len += PAGE_SIZE as u64;
                continue;
            }
            resolved_runs.push(RestorerPageRun {
                dest_addr: s,
                len: cur_len,
                img_offset: cur_img_off,
            });
        }
        cur_start = Some(addr);
        cur_img_off = img_off;
        cur_len = PAGE_SIZE as u64;
    }
    if let Some(s) = cur_start {
        resolved_runs.push(RestorerPageRun {
            dest_addr: s,
            len: cur_len,
            img_offset: cur_img_off,
        });
    }

    let mut snapshot = leaf.snapshot;
    snapshot.page_runs = resolved_runs;
    let mut manifest = leaf.manifest;
    manifest.pages_len = resolved_pages.len() as u64;
    manifest.page_run_count = snapshot.page_runs.len();

    Ok(LoadedBundle {
        manifest,
        snapshot,
        pages: resolved_pages,
    })
}

/// Flattens an incremental delta checkpoint bundle chain at `src_dir` into a
/// standalone self-contained bundle at `dst_dir` (`parent_bundle: None`).
///
/// Copies `fds/` blobs from ancestors (oldest -> newest so leaf wins) and any
/// `upper/` overlay snapshot from `src_dir`.
pub fn compact_bundle(src_dir: &Path, dst_dir: &Path) -> Result<CheckpointManifest> {
    let mut loaded = load_bundle_resolved(src_dir)
        .with_context(|| format!("resolve bundle chain at {}", src_dir.display()))?;

    // Collect ancestor chain directories (oldest -> newest) for fds/ blob merging.
    let mut chain_dirs = Vec::<std::path::PathBuf>::new();
    let mut cur = src_dir.to_path_buf();
    let mut visited = std::collections::BTreeSet::new();
    loop {
        let canon = fs::canonicalize(&cur).unwrap_or_else(|_| cur.clone());
        if !visited.insert(canon) {
            break;
        }
        let b = load_bundle(&cur)?;
        let parent = b.manifest.parent_bundle.clone();
        chain_dirs.push(cur);
        match parent {
            Some(p) => {
                let p_path = Path::new(&p);
                cur = if p_path.is_absolute() {
                    p_path.to_path_buf()
                } else {
                    chain_dirs.last().unwrap().join(p_path)
                };
            }
            None => break,
        }
    }
    chain_dirs.reverse();

    let mut fd_blobs = BTreeMap::<String, Vec<u8>>::new();
    for d in &chain_dirs {
        let fds_dir = d.join(FDS_DIR);
        if fds_dir.is_dir() {
            for entry in fs::read_dir(&fds_dir)? {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let data = fs::read(entry.path())?;
                    fd_blobs.insert(name, data);
                }
            }
        }
    }

    loaded.manifest.parent_bundle = None;
    loaded.manifest.pages_len = loaded.pages.len() as u64;
    loaded.manifest.page_run_count = loaded.snapshot.page_runs.len();

    save_bundle_with_fd_blobs(
        dst_dir,
        &loaded.manifest,
        &loaded.snapshot,
        &loaded.pages,
        &fd_blobs,
    )?;

    Ok(loaded.manifest)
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
            vdso_symbols: None,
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
            parent_bundle: None,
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

    #[test]
    fn compact_bundle_flattens_delta_chain() {
        let tmp =
            std::env::temp_dir().join(format!("checkpoint_rs_compact_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let base_dir = tmp.join("base");
        let delta_dir = tmp.join("delta");
        let flat_dir = tmp.join("flat");

        let base_pages = {
            let mut v = vec![0x11u8; 4096];
            v.extend(vec![0x22u8; 4096]);
            v
        };
        let make_snap = |runs: Vec<RestorerPageRun>| ProcessSnapshot {
            regs: RestorerRegs::default(),
            xstate: Vec::new(),
            sigmask: 0,
            parasite_output: ParasiteOutput::default(),
            vmas: Vec::new(),
            vma_paths: Vec::new(),
            page_runs: runs,
            fds: Vec::new(),
            special_fds: BTreeMap::new(),
            cwd: "/tmp".to_string(),
            threads: Vec::new(),
            namespace: None,
            vdso_symbols: None,
        };
        let base_snap = make_snap(vec![RestorerPageRun {
            dest_addr: 0x1000_0000,
            len: 8192,
            img_offset: 0,
        }]);
        let base_manifest = CheckpointManifest {
            version: 1,
            pid: 1,
            arch: "x86_64".to_string(),
            kernel_release: current_kernel_release(),
            created_unix_secs: 1,
            pages_len: 8192,
            vma_count: 0,
            page_run_count: 1,
            fd_count: 0,
            parent_bundle: None,
        };
        save_bundle(&base_dir, &base_manifest, &base_snap, &base_pages).unwrap();

        let delta_pages = vec![0xAAu8; 4096];
        let delta_snap = make_snap(vec![RestorerPageRun {
            dest_addr: 0x1000_0000,
            len: 4096,
            img_offset: 0,
        }]);
        let delta_manifest = CheckpointManifest {
            parent_bundle: Some(base_dir.to_string_lossy().into_owned()),
            pages_len: 4096,
            ..base_manifest
        };
        save_bundle(&delta_dir, &delta_manifest, &delta_snap, &delta_pages).unwrap();

        let flat_manifest = compact_bundle(&delta_dir, &flat_dir).unwrap();
        assert_eq!(flat_manifest.parent_bundle, None);
        assert_eq!(flat_manifest.pages_len, 8192);

        // Delete ancestors; compacted bundle must load standalone with merged pages.
        fs::remove_dir_all(&base_dir).unwrap();
        fs::remove_dir_all(&delta_dir).unwrap();
        let loaded = load_bundle(&flat_dir).unwrap();
        assert_eq!(loaded.manifest.parent_bundle, None);
        assert_eq!(&loaded.pages[..4096], &[0xAAu8; 4096]);
        assert_eq!(&loaded.pages[4096..8192], &[0x22u8; 4096]);

        let _ = fs::remove_dir_all(&tmp);
    }
}
