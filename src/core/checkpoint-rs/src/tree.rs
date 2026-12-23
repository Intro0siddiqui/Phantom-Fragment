//! Multi-process `fork` tree discovery, checkpointing, and top-down restore.
//!
//! Discovers parent-child hierarchies via `/proc/<pid>/task/<tid>/children`
//! when available, falling back to a full `/proc` `stat` scan on kernels built
//! without `CONFIG_PROC_CHILDREN`.

use crate::dump::checkpoint_pid;
use crate::restore::{RestoreOptions, restore_bundle_with_options};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Manifest filename written at the root of a multi-process checkpoint tree.
pub const TREE_MANIFEST_FILE: &str = "tree.json";

/// Basic process relationship fields parsed from `/proc/<pid>/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcStatIds {
    pub pid: i32,
    pub ppid: i32,
    pub pgid: i32,
    pub sid: i32,
}

/// A single node in a discovered or checkpointed process tree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessTreeNode {
    pub pid: i32,
    pub ppid: i32,
    pub pgid: i32,
    pub sid: i32,
    /// Relative bundle directory inside the tree checkpoint root (e.g. `"proc_1234"`).
    pub bundle_dir: String,
    pub children: Vec<ProcessTreeNode>,
}

/// Top-level manifest saved to `<tree_dir>/tree.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessTreeManifest {
    pub version: u32,
    pub root_pid: i32,
    pub process_count: usize,
    pub root: ProcessTreeNode,
}

/// Result of restoring a multi-process tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredTree {
    pub root_pid: i32,
    /// Mapping from saved original PID to restored live PID.
    pub pid_map: BTreeMap<i32, i32>,
    /// Mapping from saved PGID to restored PGID (when applied).
    pub pgid_map: BTreeMap<i32, i32>,
    /// Non-fatal warnings (e.g., EPERM when setting pgid across sessions).
    pub warnings: Vec<String>,
}

/// Parses `(pid, ppid, pgid, sid)` from a `/proc/<pid>/stat` line, safely
/// handling `comm` names that contain spaces or parentheses.
pub fn parse_proc_stat_ids(line: &str) -> Result<ProcStatIds> {
    let close_paren = line
        .rfind(')')
        .context("malformed /proc/<pid>/stat: missing ')'")?;
    let pid: i32 = line[..line.find(' ').unwrap_or(0)]
        .trim()
        .parse()
        .context("invalid pid in /proc/<pid>/stat")?;
    let rest: Vec<&str> = line[close_paren + 1..].split_whitespace().collect();
    // Fields after ')': [0]=state, [1]=ppid, [2]=pgrp, [3]=session
    if rest.len() < 4 {
        bail!("truncated /proc/<pid>/stat line");
    }
    let ppid: i32 = rest[1]
        .parse()
        .context("invalid ppid in /proc/<pid>/stat")?;
    let pgid: i32 = rest[2]
        .parse()
        .context("invalid pgid in /proc/<pid>/stat")?;
    let sid: i32 = rest[3].parse().context("invalid sid in /proc/<pid>/stat")?;
    Ok(ProcStatIds {
        pid,
        ppid,
        pgid,
        sid,
    })
}

/// Reads `(pid, ppid, pgid, sid)` for a live process.
pub fn read_proc_stat_ids(pid: i32) -> Result<ProcStatIds> {
    let content = fs::read_to_string(format!("/proc/{pid}/stat"))
        .with_context(|| format!("failed to read /proc/{pid}/stat"))?;
    parse_proc_stat_ids(&content)
}

fn read_direct_children_proc_file(pid: i32) -> Result<Option<Vec<i32>>> {
    let task_dir = fs::read_dir(format!("/proc/{pid}/task"))
        .with_context(|| format!("failed to read /proc/{pid}/task"))?;
    let mut children = Vec::new();
    let mut saw_children_file = false;
    for entry in task_dir {
        let entry = entry.with_context(|| format!("error iterating /proc/{pid}/task"))?;
        let path = entry.path().join("children");
        match fs::read_to_string(&path) {
            Ok(text) => {
                saw_children_file = true;
                for tok in text.split_whitespace() {
                    let cpid = tok.parse::<i32>().with_context(|| {
                        format!("invalid child pid '{tok}' in {}", path.display())
                    })?;
                    children.push(cpid);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("failed to read {}", path.display()));
            }
        }
    }
    if saw_children_file {
        children.sort_unstable();
        children.dedup();
        Ok(Some(children))
    } else {
        Ok(None)
    }
}

fn scan_proc_children_map() -> BTreeMap<i32, Vec<i32>> {
    let mut map: BTreeMap<i32, Vec<i32>> = BTreeMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return map;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(pid) = name.parse::<i32>() else {
            continue;
        };
        if let Ok(ids) = read_proc_stat_ids(pid) {
            map.entry(ids.ppid).or_default().push(pid);
        }
    }
    for kids in map.values_mut() {
        kids.sort_unstable();
        kids.dedup();
    }
    map
}

fn build_tree_node(
    pid: i32,
    fallback_map: &Option<BTreeMap<i32, Vec<i32>>>,
) -> Result<(ProcessTreeNode, usize)> {
    let ids = read_proc_stat_ids(pid)?;
    let child_pids = if let Some(kids) = read_direct_children_proc_file(pid)? {
        kids
    } else if let Some(map) = fallback_map {
        map.get(&pid).cloned().unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut children = Vec::with_capacity(child_pids.len());
    let mut count = 1usize;
    for cpid in child_pids {
        if let Ok((child_node, child_count)) = build_tree_node(cpid, fallback_map) {
            children.push(child_node);
            count += child_count;
        }
    }

    Ok((
        ProcessTreeNode {
            pid: ids.pid,
            ppid: ids.ppid,
            pgid: ids.pgid,
            sid: ids.sid,
            bundle_dir: format!("proc_{}", ids.pid),
            children,
        },
        count,
    ))
}

/// Discovers the full descendant process tree rooted at `root_pid`.
pub fn discover_process_tree(root_pid: i32) -> Result<ProcessTreeManifest> {
    let fallback_map = if read_direct_children_proc_file(root_pid)?.is_some() {
        None
    } else {
        Some(scan_proc_children_map())
    };
    let (root, process_count) = build_tree_node(root_pid, &fallback_map)?;
    Ok(ProcessTreeManifest {
        version: 1,
        root_pid,
        process_count,
        root,
    })
}

fn checkpoint_node_recursive(
    node: &ProcessTreeNode,
    out_dir: &Path,
    leave_running: bool,
) -> Result<()> {
    let bundle_path = out_dir.join(&node.bundle_dir);
    checkpoint_pid(node.pid, &bundle_path, leave_running)
        .with_context(|| format!("failed to checkpoint pid {}", node.pid))?;
    for child in &node.children {
        checkpoint_node_recursive(child, out_dir, leave_running)?;
    }
    Ok(())
}

/// Checkpoints an entire process tree rooted at `root_pid` into `out_dir`.
///
/// Each process bundle is stored under `<out_dir>/proc_<pid>/` and the topology
/// is recorded in `<out_dir>/tree.json`.
///
/// When `leave_running` is false, children are killed after their parent is
/// checkpointed (root-first checkpoint order prevents new forks during dump).
pub fn checkpoint_process_tree(
    root_pid: i32,
    out_dir: &Path,
    leave_running: bool,
) -> Result<ProcessTreeManifest> {
    fs::create_dir_all(out_dir)
        .with_context(|| format!("failed to create tree checkpoint dir {}", out_dir.display()))?;
    let manifest = discover_process_tree(root_pid)?;
    checkpoint_node_recursive(&manifest.root, out_dir, leave_running)?;
    let manifest_path = out_dir.join(TREE_MANIFEST_FILE);
    let json = serde_json::to_string_pretty(&manifest).context("serialize tree manifest")?;
    fs::write(&manifest_path, json)
        .with_context(|| format!("failed to write {}", manifest_path.display()))?;
    Ok(manifest)
}

/// Loads a saved `tree.json` manifest from `tree_dir`.
pub fn load_process_tree_manifest(tree_dir: &Path) -> Result<ProcessTreeManifest> {
    let path = tree_dir.join(TREE_MANIFEST_FILE);
    let content =
        fs::read_to_string(&path).with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_str(&content).with_context(|| format!("failed to parse {}", path.display()))
}

fn apply_node_pgid(
    node: &ProcessTreeNode,
    new_pid: i32,
    pgid_map: &mut BTreeMap<i32, i32>,
    warnings: &mut Vec<String>,
) {
    let target_pgid = if node.pgid == node.pid {
        new_pid
    } else if let Some(&mapped) = pgid_map.get(&node.pgid) {
        mapped
    } else {
        return;
    };
    let rc = unsafe { libc::setpgid(new_pid, target_pgid) };
    if rc == 0 {
        pgid_map.insert(node.pgid, target_pgid);
    } else {
        let err = std::io::Error::last_os_error();
        warnings.push(format!(
            "setpgid({new_pid}, {target_pgid}) for saved pid {} failed: {err}",
            node.pid
        ));
    }
}

fn restore_node_recursive(
    node: &ProcessTreeNode,
    tree_dir: &Path,
    opts: &RestoreOptions,
    pid_map: &mut BTreeMap<i32, i32>,
    pgid_map: &mut BTreeMap<i32, i32>,
    warnings: &mut Vec<String>,
) -> Result<i32> {
    let bundle_path = tree_dir.join(&node.bundle_dir);
    let new_pid = restore_bundle_with_options(&bundle_path, opts).with_context(|| {
        format!(
            "failed to restore node pid {} from {}",
            node.pid,
            bundle_path.display()
        )
    })?;
    pid_map.insert(node.pid, new_pid);
    apply_node_pgid(node, new_pid, pgid_map, warnings);
    for child in &node.children {
        restore_node_recursive(child, tree_dir, opts, pid_map, pgid_map, warnings)?;
    }
    Ok(new_pid)
}

/// Restores a multi-process checkpoint tree top-down from `tree_dir`.
pub fn restore_process_tree(tree_dir: &Path, opts: &RestoreOptions) -> Result<RestoredTree> {
    let manifest = load_process_tree_manifest(tree_dir)?;
    let mut pid_map = BTreeMap::new();
    let mut pgid_map = BTreeMap::new();
    let mut warnings = Vec::new();
    let root_pid = restore_node_recursive(
        &manifest.root,
        tree_dir,
        opts,
        &mut pid_map,
        &mut pgid_map,
        &mut warnings,
    )?;
    Ok(RestoredTree {
        root_pid,
        pid_map,
        pgid_map,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::signal::{Signal, kill};
    use nix::sys::wait::waitpid;
    use nix::unistd::{ForkResult, Pid, fork, pipe, read, write};
    use std::os::fd::AsFd;

    #[test]
    fn parse_proc_stat_ids_handles_spaces_and_parens_in_comm() {
        let line = "4210 (my (weird) proc) S 100 4210 100 0 -1 4194304 0 0 0 0";
        let ids = parse_proc_stat_ids(line).unwrap();
        assert_eq!(
            ids,
            ProcStatIds {
                pid: 4210,
                ppid: 100,
                pgid: 4210,
                sid: 100,
            }
        );
    }

    #[test]
    fn live_discover_and_checkpoint_fork_tree() {
        let (rfd, wfd) = pipe().expect("pipe");
        // Spawn parent helper that forks a grandchild and sends grandchild PID back.
        let parent_pid = match unsafe { fork() }.expect("fork parent") {
            ForkResult::Child => {
                drop(rfd);
                let gpid = match unsafe { fork() }.expect("fork grandchild") {
                    ForkResult::Child => {
                        drop(wfd);
                        loop {
                            unsafe { libc::pause() };
                        }
                    }
                    ForkResult::Parent { child } => child.as_raw(),
                };
                let _ = write(wfd.as_fd(), &gpid.to_ne_bytes());
                drop(wfd);
                loop {
                    unsafe { libc::pause() };
                }
            }
            ForkResult::Parent { child } => {
                drop(wfd);
                child.as_raw()
            }
        };

        let mut buf = [0u8; 4];
        let n = read(rfd.as_fd(), &mut buf).expect("read grandchild pid");
        assert_eq!(n, 4);
        let grandchild_pid = i32::from_ne_bytes(buf);
        drop(rfd);

        let tree_dir =
            std::env::temp_dir().join(format!("pf_cr_tree_{}_{}", std::process::id(), parent_pid));
        let _ = fs::remove_dir_all(&tree_dir);

        let manifest =
            checkpoint_process_tree(parent_pid, &tree_dir, true).expect("checkpoint_process_tree");
        assert_eq!(manifest.root_pid, parent_pid);
        assert_eq!(manifest.process_count, 2);
        assert_eq!(manifest.root.children.len(), 1);
        assert_eq!(manifest.root.children[0].pid, grandchild_pid);
        assert!(tree_dir.join(TREE_MANIFEST_FILE).exists());
        assert!(
            tree_dir
                .join(format!("proc_{parent_pid}"))
                .join("manifest.json")
                .exists()
        );
        assert!(
            tree_dir
                .join(format!("proc_{grandchild_pid}"))
                .join("manifest.json")
                .exists()
        );

        let reloaded = load_process_tree_manifest(&tree_dir).expect("reload tree manifest");
        assert_eq!(reloaded, manifest);

        // Clean up both live processes and temp bundle dir.
        let _ = kill(Pid::from_raw(grandchild_pid), Signal::SIGKILL);
        let _ = kill(Pid::from_raw(parent_pid), Signal::SIGKILL);
        let _ = waitpid(Pid::from_raw(parent_pid), None);
        let _ = fs::remove_dir_all(&tree_dir);
    }
    #[test]
    fn live_restore_process_tree_and_pgid_map() {
        let (rfd, wfd) = pipe().expect("pipe");
        let parent_pid = match unsafe { fork() }.expect("fork parent") {
            ForkResult::Child => {
                drop(rfd);
                let gpid = match unsafe { fork() }.expect("fork grandchild") {
                    ForkResult::Child => {
                        drop(wfd);
                        loop {
                            unsafe { libc::pause() };
                        }
                    }
                    ForkResult::Parent { child } => child.as_raw(),
                };
                let _ = write(wfd.as_fd(), &gpid.to_ne_bytes());
                drop(wfd);
                loop {
                    unsafe { libc::pause() };
                }
            }
            ForkResult::Parent { child } => {
                drop(wfd);
                child.as_raw()
            }
        };

        let mut buf = [0u8; 4];
        assert_eq!(read(rfd.as_fd(), &mut buf).expect("read gpid"), 4);
        let grandchild_pid = i32::from_ne_bytes(buf);
        drop(rfd);

        let tree_dir = std::env::temp_dir().join(format!(
            "pf_cr_tree_restore_{}_{}",
            std::process::id(),
            parent_pid
        ));
        let _ = fs::remove_dir_all(&tree_dir);

        let manifest =
            checkpoint_process_tree(parent_pid, &tree_dir, false).expect("checkpoint tree");
        let _ = kill(Pid::from_raw(grandchild_pid), Signal::SIGKILL);
        let _ = waitpid(Pid::from_raw(parent_pid), None);

        let restored = restore_process_tree(&tree_dir, &RestoreOptions::default())
            .expect("restore_process_tree");
        assert_eq!(restored.pid_map.len(), manifest.process_count);
        assert!(restored.pid_map.contains_key(&parent_pid));
        assert!(restored.pid_map.contains_key(&grandchild_pid));

        for &new_pid in restored.pid_map.values() {
            assert!(new_pid > 0);
            let _ = kill(Pid::from_raw(new_pid), Signal::SIGKILL);
            let _ = waitpid(Pid::from_raw(new_pid), None);
        }
        let _ = fs::remove_dir_all(&tree_dir);
    }
}
