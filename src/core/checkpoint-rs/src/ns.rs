//! Rootless user + PID namespace helper for PID-preserving checkpoint/restore.
//!
//! Unsharing `CLONE_NEWUSER | CLONE_NEWPID` as an unprivileged user grants
//! capabilities strictly inside the new namespace, allowing the restored
//! workload to run in an isolated PID namespace with mapped UID/GID.

use anyhow::{Context, Result};
use nix::sched::{CloneFlags, unshare};
use nix::unistd::{Gid, Uid};
use std::fs;

/// Enters a new rootless user namespace + PID namespace and writes the
/// single-ID `uid_map`, `setgroups=deny`, and `gid_map` mapping the caller's
/// current UID/GID to 0 (or itself if `map_to_root` is false).
///
/// Note: `CLONE_NEWPID` takes effect for *children* spawned after this call,
/// not the calling process itself.
pub fn enter_rootless_user_pid_ns(map_to_root: bool) -> Result<()> {
    let uid = Uid::current();
    let gid = Gid::current();
    let inside_uid = if map_to_root { 0 } else { uid.as_raw() };
    let inside_gid = if map_to_root { 0 } else { gid.as_raw() };

    unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWPID)
        .context("unshare(CLONE_NEWUSER | CLONE_NEWPID) failed")?;

    // Must write "deny" before gid_map in unprivileged user namespaces.
    fs::write("/proc/self/setgroups", "deny").context("write /proc/self/setgroups")?;
    fs::write(
        "/proc/self/uid_map",
        format!("{inside_uid} {} 1\n", uid.as_raw()),
    )
    .context("write /proc/self/uid_map")?;
    fs::write(
        "/proc/self/gid_map",
        format!("{inside_gid} {} 1\n", gid.as_raw()),
    )
    .context("write /proc/self/gid_map")?;

    Ok(())
}

/// Checks whether unprivileged `CLONE_NEWUSER` namespaces appear available on
/// this host (best-effort probe via `/proc/sys/kernel/unprivileged_userns_clone`).
pub fn unprivileged_userns_available() -> bool {
    match fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone") {
        Ok(s) => s.trim() != "0",
        // Missing sysctl means the kernel does not have the Debian restriction knob.
        Err(_) => true,
    }
}

/// Sets `/proc/sys/kernel/ns_last_pid` to `target_pid - 1` so the next `SYS_fork`
/// inside the current PID namespace allocates `target_pid`.
///
/// Must be called inside a child of a freshly unshared `CLONE_NEWUSER | CLONE_NEWPID`
/// namespace (PID 1 helper) so the caller holds `CAP_CHECKPOINT_RESTORE` / `CAP_SYS_ADMIN`
/// in the owning user namespace.
pub fn set_ns_last_pid(target_pid: i32) -> Result<()> {
    if target_pid <= 1 {
        anyhow::bail!("target_pid must be > 1 for ns_last_pid (got {target_pid})");
    }
    let last_pid = target_pid - 1;
    fs::write("/proc/sys/kernel/ns_last_pid", format!("{last_pid}")).with_context(|| {
        format!(
            "write {last_pid} to /proc/sys/kernel/ns_last_pid (requires CAP_CHECKPOINT_RESTORE or user+PID namespace)"
        )
    })
}
