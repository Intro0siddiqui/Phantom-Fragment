//! Security stack shared by the warm mother and the native cold executor.
//!
//! The stack is applied inside the sandboxed process after the root/mount
//! switch and before `execve`: Landlock filesystem rules, then the capability
//! drop with `no_new_privs`, then the seccomp filter. The warm mother applies
//! it once at pool-fill time; the native cold executor applies it per run.

use anyhow::Result;
use std::path::Path;

/// Landlock access flags understood by `landlock-rs`'s rule encoding
/// (`0x2` = write, `0x4` = execute; read is always implied).
const LL_ACCESS_READ: u64 = 0x1;
const LL_ACCESS_WRITE: u64 = 0x2;
const LL_ACCESS_EXECUTE: u64 = 0x4;

/// Security policy enforced by the warm child, resolved from a config profile.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ChildPolicy {
    /// Whether the profile allows writes under the rootfs.
    pub(crate) file_write: bool,
    /// `seccomp-rs` filter to install before exec.
    pub(crate) seccomp: &'static str,
}

/// Resolve a profile name through the same config the CLI uses.
///
/// An unknown name is a hard error: silently running the command unconfined
/// when the caller asked for a profile would defeat the point of the profile.
pub(crate) fn resolve_child_policy(name: &str) -> Result<ChildPolicy> {
    let config = crate::config::Config::load().unwrap_or_else(|e| {
        log::warn!(
            "Failed to load phantom config while resolving warm profile '{}': {}",
            name,
            e
        );
        crate::config::Config::default()
    });

    let profile = config
        .get_profile(name)
        .ok_or_else(|| anyhow::anyhow!("unknown security profile: {}", name))?;

    Ok(ChildPolicy {
        file_write: profile.file_write,
        seccomp: seccomp_profile_for(profile),
    })
}

/// Map a config profile to the `seccomp-rs` filter for its isolation level,
/// mirroring the mode → profile mapping in `execution-rs`.
pub(crate) fn seccomp_profile_for(profile: &crate::config::Profile) -> &'static str {
    match profile.to_execution_mode() {
        execution_rs::ExecutionMode::Sandbox => "default",
        execution_rs::ExecutionMode::Hardened => "hardened",
        execution_rs::ExecutionMode::Wasm => "strict",
    }
}

/// Confine the calling process (the forked warm child) with Landlock.
///
/// Rules use paths as seen *after* `chroot(2)`, i.e. `/` is the image root and
/// `/tmp` / `/dev/shm` are the tmpfs mounts created just before this call. A
/// rule on `/` does not cover a separate mount, so the tmpfs roots get their own
/// rule.
pub(crate) fn apply_child_landlock(file_write: bool) -> std::result::Result<(), &'static str> {
    let ctx = landlock_rs::LandlockContext::new()
        .ok_or("Landlock unavailable or failed to initialize ruleset")?;

    let access = if file_write {
        LL_ACCESS_READ | LL_ACCESS_WRITE | LL_ACCESS_EXECUTE
    } else {
        LL_ACCESS_READ | LL_ACCESS_EXECUTE
    };

    for path in ["/", "/tmp", "/dev/shm"] {
        if !Path::new(path).is_dir() {
            continue;
        }
        ctx.add_rule(path, access)
            .map_err(|_| "Landlock rule failed")?;
    }

    // The standard device nodes live on their own mount, so the `/` rule does
    // not grant access to them. A read-only profile would otherwise make every
    // `2>/dev/null` and `>/dev/tty` fail, which breaks ordinary commands
    // without protecting anything: these nodes discard or pass through writes.
    for path in [
        "/dev/null",
        "/dev/zero",
        "/dev/full",
        "/dev/random",
        "/dev/urandom",
        "/dev/tty",
    ] {
        if !Path::new(path).exists() {
            continue;
        }
        // A device that cannot be opened (e.g. `/dev/tty` without a controlling
        // terminal) is simply left out: no rule means access stays denied, which
        // is the safe direction. No logging here because this runs post-fork.
        let _ = ctx.add_rule(path, LL_ACCESS_READ | LL_ACCESS_WRITE);
    }

    ctx.apply().map_err(|_| "Landlock restrict_self failed")
}

/// Drop all capabilities except those in `keep_mask`, raise retained
/// capabilities in the ambient set as supported, and always set `no_new_privs`.
///
/// When `keep_mask == 0`, behaves identically to `kernel_rs::drop_caps`.
pub(crate) fn drop_child_capabilities_except(
    last_cap: libc::c_int,
    keep_mask: u64,
) -> std::result::Result<(), &'static str> {
    kernel_rs::drop_caps_except(last_cap, keep_mask)
}

/// Write a single value to a procfs control file.
///
/// Used for `/proc/self/{setgroups,uid_map,gid_map}` after entering a user
/// namespace. The kernel requires the mapping to be written in one call.
pub(crate) fn write_proc_file(path: &str, data: &[u8]) -> std::io::Result<()> {
    use nix::fcntl::{OFlag, open};
    use nix::sys::stat::Mode;

    let bytes = path.as_bytes();
    let mut buf = [0u8; 128];
    if bytes.len() >= buf.len() || bytes.contains(&0) {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    buf[..bytes.len()].copy_from_slice(bytes);
    let cpath = std::ffi::CStr::from_bytes_until_nul(&buf)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;

    let fd = open(cpath, OFlag::O_WRONLY | OFlag::O_CLOEXEC, Mode::empty())
        .map_err(std::io::Error::from)?;

    let mut written = 0;
    while written < data.len() {
        match nix::unistd::write(&fd, &data[written..]) {
            Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero)),
            Ok(n) => written += n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => return Err(std::io::Error::from(e)),
        }
    }
    Ok(())
}
