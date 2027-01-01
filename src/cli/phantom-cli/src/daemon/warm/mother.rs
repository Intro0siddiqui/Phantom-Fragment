//! Mother process sandboxing, namespace setup, and fork/exec loop.

use super::*;
#[cfg(not(test))]
use std::os::unix::ffi::OsStringExt;

/// `prctl(2)` options that `libc` does not export for linux-gnu.
pub(super) const PR_SET_PDEATHSIG: libc::c_int = 1;

/// Fixed descriptor the mother keeps its daemon socketpair end on.
///
/// Everything except 0/1/2 is closed in the mother before the sandbox is
/// applied, so the mother end is moved here and the fd number is deterministic
/// for the rest of the process lifetime.
pub(super) const MOTHER_SOCKET_FD: RawFd = 3;

/// Fixed descriptor for the host `/dev/null` the mother opens before
/// `chroot(2)`. The image rootfs is not guaranteed to contain one, and every
/// exec child redirects 0/1/2 from it.
pub(super) const MOTHER_DEVNULL_FD: RawFd = 4;

/// Fixed descriptor carrying the serialized `WarmMotherBoot` JSON across
/// `execve` into the single-threaded `--internal-warm-mother` process.
const MOTHER_BOOT_FD: RawFd = 5;

/// Fixed descriptors for subid synchronization across `execve` when
/// `--subid-sync` is passed.
const MOTHER_SUBID_READY_FD: RawFd = 6;
const MOTHER_SUBID_DONE_FD: RawFd = 7;

#[cfg(not(test))]
const FIRST_TEMP_FD: RawFd = 8;

/// Serializable bootstrap payload passed across `execve` to eliminate
/// running Rust allocations/std I/O after `fork()` in a multithreaded daemon.
#[derive(serde::Serialize, serde::Deserialize)]
struct WarmMotherBoot {
    rootfs_path: PathBuf,
    policy_file_write: bool,
    policy_seccomp: String,
    cgroup_procs: Option<CString>,
    rootfs: CString,
    layer: Option<ChildLayer>,
    root_host: PathBuf,
    uid_map: CString,
    gid_map: CString,
    last_cap: libc::c_int,
    binds: Vec<crate::volume_spec::ChildBindMount>,
    cap_add_mask: u64,
}

impl WarmMotherBoot {
    #[cfg(not(test))]
    fn from_setup(config: &DaemonConfig, setup: &MotherSetup) -> Self {
        Self {
            rootfs_path: config.rootfs_path.clone(),
            policy_file_write: setup.policy.file_write,
            policy_seccomp: setup.policy.seccomp.to_string(),
            cgroup_procs: setup.cgroup_procs.clone(),
            rootfs: setup.rootfs.clone(),
            layer: setup.layer.clone(),
            root_host: setup.root_host.clone(),
            uid_map: setup.uid_map.clone(),
            gid_map: setup.gid_map.clone(),
            last_cap: setup.last_cap,
            binds: setup.binds.clone(),
            cap_add_mask: setup.cap_add_mask,
        }
    }

    fn into_parts(self) -> Result<(PathBuf, MotherSetup)> {
        let seccomp: &'static str = match self.policy_seccomp.as_str() {
            "none" => "none",
            "default" => "default",
            "sandbox" => "sandbox",
            "hardened" => "hardened",
            "strict" => "strict",
            other => anyhow::bail!("unknown seccomp profile in warm mother boot: {}", other),
        };
        Ok((
            self.rootfs_path,
            MotherSetup {
                policy: ChildPolicy {
                    file_write: self.policy_file_write,
                    seccomp,
                },
                cgroup_procs: self.cgroup_procs,
                rootfs: self.rootfs,
                layer: self.layer,
                root_host: self.root_host,
                uid_map: self.uid_map,
                gid_map: self.gid_map,
                last_cap: self.last_cap,
                binds: self.binds,
                cap_add_mask: self.cap_add_mask,
            },
        ))
    }
}

/// Entry point for the single-threaded re-exec'd warm mother process.
///
/// Called from `main()` before `init_logging()` and before any Tokio runtime
/// is created so `prepare_namespaces`, `enter_root`, and `mother_loop` never
/// execute inside a forked multithreaded address space.
pub fn run_warm_mother_from_args(args: &[String]) -> Result<()> {
    use std::io::Read;

    let _ = kernel_rs::set_cloexec(MOTHER_SOCKET_FD);
    let subid_sync = if args.iter().any(|a| a == "--subid-sync") {
        let _ = kernel_rs::set_cloexec(MOTHER_SUBID_READY_FD);
        let _ = kernel_rs::set_cloexec(MOTHER_SUBID_DONE_FD);
        Some((MOTHER_SUBID_READY_FD, MOTHER_SUBID_DONE_FD))
    } else {
        None
    };

    let mut boot_file = unsafe { std::fs::File::from_raw_fd(MOTHER_BOOT_FD) };
    let mut payload = Vec::new();
    boot_file
        .read_to_end(&mut payload)
        .context("warm mother: failed to read boot payload")?;
    drop(boot_file);

    let boot: WarmMotherBoot =
        serde_json::from_slice(&payload).context("warm mother: invalid boot payload")?;
    let (rootfs_path, setup) = boot.into_parts()?;

    sandbox_mother(&rootfs_path, &setup, subid_sync)
}

struct MotherSetup {
    policy: ChildPolicy,
    /// `/sys/fs/cgroup/<mother>/cgroup.procs`, if the cgroup was created.
    cgroup_procs: Option<CString>,
    /// Image root, as a C string for `chroot(2)`.
    rootfs: CString,
    /// Per-mother writable layer. When present, the merged directory becomes
    /// the root instead of the shared image.
    layer: Option<ChildLayer>,
    /// The path that becomes `/`, on the host side: the layer's merged
    /// directory or the image root. Used for mount-point mkdir before chroot.
    root_host: PathBuf,
    /// `"<uid> <uid> 1"` for `/proc/self/uid_map`.
    uid_map: CString,
    /// `"<gid> <gid> 1"` for `/proc/self/gid_map`.
    gid_map: CString,
    /// Highest capability number, read before the chroot hides procfs.
    last_cap: libc::c_int,
    /// User-requested bind mounts and named volumes pre-resolved against `root_host`.
    binds: Vec<crate::volume_spec::ChildBindMount>,
    /// Bitmask of validated rootless-safe capabilities to retain (`--cap-add`).
    cap_add_mask: u64,
}

impl MotherSetup {
    /// Resolve everything the forked mother needs.
    ///
    /// `layer` is `(root, kind)`: the writable layer that becomes the mother's
    /// root. It is built here, before the fork, so the child only mounts and
    /// chroots. A missing image or a `/` rootfs (direct mode) means no layer and
    /// the image root is used as before.
    fn prepare(
        config: &DaemonConfig,
        cgroup_name: &str,
        layer: Option<(PathBuf, LayerKind)>,
        volumes: &[crate::volume_spec::VolumeMount],
        cap_add_mask: u64,
    ) -> Result<(Self, Option<CgroupManager>)> {
        let policy = resolve_child_policy(&config.security_profile)?;

        let (layer, root_host) = match layer {
            Some((root, kind)) if config.rootfs_path != Path::new("/") => {
                let paths = crate::layer::prepare(root, config.rootfs_path.clone(), kind)
                    .context("Failed to prepare the warm layer")?;
                let child = ChildLayer::new(&paths, kind, !policy.file_write)
                    .context("Failed to describe the warm layer")?;
                (Some(child), paths.merged.clone())
            }
            _ => (None, config.rootfs_path.clone()),
        };

        let mut cgroup_manager = None;
        let mut cgroup_procs = None;

        let name = cgroup_name.to_string();
        let cgroup = CgroupManager::new(&name);
        match cgroup.create() {
            Ok(()) => {
                if let Some(profile) = config.hardware_profile.as_ref() {
                    if profile.memory_mb > 0
                        && let Err(e) = cgroup.set_memory_limit(profile.memory_mb as u64)
                    {
                        log::warn!("Failed to set mother memory limit: {:?}", e);
                    }
                    if profile.cpu_count > 0
                        && let Err(e) = cgroup.set_cpu_limit(profile.cpu_count as u64)
                    {
                        log::warn!("Failed to set mother CPU limit: {:?}", e);
                    }
                }
                cgroup_procs = Some(
                    CString::new(format!("/sys/fs/cgroup/{}/cgroup.procs", name))
                        .context("cgroup path contains a NUL byte")?,
                );
                cgroup_manager = Some(cgroup);
            }
            Err(e) => {
                // Graceful degradation, matching the old per-request path:
                // a host without delegated cgroups must still run warm.
                log::warn!("Failed to create mother cgroup {}: {:?}", name, e);
            }
        }

        let uid = nix::unistd::getuid().as_raw();
        let gid = nix::unistd::getgid().as_raw();

        let last_cap = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
            .ok()
            .and_then(|s| s.trim().parse::<libc::c_int>().ok())
            .unwrap_or(63);

        let binds = volumes
            .iter()
            .map(|v| {
                v.to_child_bind(&root_host)
                    .context("prepare session volume mount")
            })
            .collect::<Result<Vec<_>>>()?;

        Ok((
            Self {
                policy,
                cgroup_procs,
                rootfs: CString::new(config.rootfs_path.to_string_lossy().as_bytes())
                    .context("rootfs path contains a NUL byte")?,
                layer,
                root_host,
                uid_map: CString::new(format!("{} {} 1", uid, uid))
                    .expect("generated uid map cannot contain a NUL byte"),
                gid_map: CString::new(format!("{} {} 1", gid, gid))
                    .expect("generated gid map cannot contain a NUL byte"),
                last_cap,
                binds,
                cap_add_mask,
            },
            cgroup_manager,
        ))
    }
}

/// Close every descriptor above `keep` in the calling process.
///
/// Used by the mother immediately after `fork(2)` so it cannot hold the
/// daemon's listener, metrics socket, or any descriptor inherited from the
/// launcher. `close_range(2)` is one syscall; the loop is a fallback for
/// kernels older than 5.9.
fn close_inherited_fds(keep: RawFd) {
    let first = (keep + 1).max(3) as u32;
    if kernel_rs::close_range_from(first).is_ok() {
        return;
    }

    let max = match nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE) {
        Ok((soft, _)) if soft != libc::RLIM_INFINITY => soft as libc::c_int,
        _ => 1024,
    };

    for fd in (keep + 1)..max {
        let _ = nix::unistd::close(fd);
    }
}

fn write_stderr_raw(msg: &[u8]) {
    let mut off = 0usize;
    while off < msg.len() {
        match nix::unistd::write(std::io::stderr(), &msg[off..]) {
            Ok(0) => break,
            Ok(n) => off += n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => break,
        }
    }
}

fn read_one_byte_raw(fd: RawFd, buf: &mut [u8; 1]) -> usize {
    loop {
        // SAFETY: async-signal-safe read(2) into a 1-byte stack buffer.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), 1) };
        if n >= 0 {
            return n as usize;
        }
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return 0;
    }
}

fn write_one_byte_raw(fd: RawFd, byte: u8) -> bool {
    let buf = [byte];
    loop {
        // SAFETY: async-signal-safe write(2) from a 1-byte stack buffer.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast::<libc::c_void>(), 1) };
        if n == 1 {
            return true;
        }
        if n == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return false;
    }
}

fn read_one_byte_eintr(fd: &OwnedFd, buf: &mut [u8; 1]) -> usize {
    read_one_byte_raw(fd.as_raw_fd(), buf)
}

fn write_one_byte_eintr(fd: &OwnedFd, byte: u8) -> bool {
    write_one_byte_raw(fd.as_raw_fd(), byte)
}

fn insert_pending_signal(pending_signals: &mut HashMap<u64, u8>, target_id: u64, signo: u8) {
    if pending_signals.len() >= MAX_PENDING_EXECS
        && !pending_signals.contains_key(&target_id)
        && let Some(&oldest_id) = pending_signals.keys().min()
    {
        pending_signals.remove(&oldest_id);
    }
    pending_signals.insert(target_id, signo);
}

/// Apply the sandbox to the mother process, once, before it starts serving.
///
/// This is the per-request setup previously executed in `execute_command`'s
/// child branch, moved verbatim into the long-lived mother. Every failure is
/// fatal: the caller `_exit(127)`s, so a request can never be served without
/// the profile's confinement.
fn sandbox_mother(
    rootfs_path: &Path,
    setup: &MotherSetup,
    subid_sync: Option<(RawFd, RawFd)>,
) -> ! {
    if prepare_namespaces(setup, subid_sync).is_err() {
        write_stderr_raw(b"warm mother: namespace setup failed\n");
        // Fail closed: never serve a request without the sandbox.
        kernel_rs::exit_raw(127);
    }

    // `CLONE_NEWPID` only applies to children, so the process that mounts
    // /proc and serves requests must be a child of this one. That child is
    // PID 1 of the new namespace; this process supervises it and mirrors its
    // exit status, which is what the daemon waits on.
    // SAFETY: fork(2) from a single-threaded child of the daemon.
    match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            // SAFETY: socket EOF on MOTHER_SOCKET_FD handles daemon termination.
            // Do not use PR_SET_PDEATHSIG from multithreaded caller.
            if enter_root(rootfs_path, setup).is_err() {
                write_stderr_raw(b"warm mother: entering the rootfs failed\n");
                kernel_rs::exit_raw(127);
            }
            mother_loop(MOTHER_SOCKET_FD)
        }
        Ok(ForkResult::Parent { child }) => {
            // The supervisor is not the server: it must not keep the protocol
            // channel open, or the daemon would never see EOF.
            let _ = nix::unistd::close(MOTHER_SOCKET_FD);
            let code = loop {
                match nix::sys::wait::waitpid(child, None) {
                    Ok(nix::sys::wait::WaitStatus::Exited(_, code)) => break code,
                    Ok(nix::sys::wait::WaitStatus::Signaled(_, sig, _)) => break 128 + sig as i32,
                    Ok(_) => continue,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(_) => break 127,
                }
            };
            kernel_rs::exit_raw(code);
        }
        Err(_) => {
            write_stderr_raw(b"warm mother: fork failed\n");
            kernel_rs::exit_raw(127);
        }
    }
}

/// Namespace and identity setup that must happen before the PID-namespace init
/// exists: user/mount/PID/IPC/UTS namespaces, uid/gid maps, private mounts.
fn prepare_namespaces(setup: &MotherSetup, subid_sync: Option<(RawFd, RawFd)>) -> Result<()> {
    // Open the host's /dev/null before the root switch: the image is not
    // guaranteed to have one, and every exec child redirects 0/1/2 from it.
    // The fixed fd number keeps the loop free of bookkeeping.
    let null_fd = nix::fcntl::open(
        c"/dev/null",
        nix::fcntl::OFlag::O_RDWR | nix::fcntl::OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )
    .map_err(|e| anyhow::anyhow!("Failed to open /dev/null: {}", e))?;
    if null_fd.as_raw_fd() == MOTHER_DEVNULL_FD {
        let _ = null_fd.into_raw_fd();
    } else {
        match kernel_rs::dup_cloexec(null_fd.as_raw_fd(), MOTHER_DEVNULL_FD) {
            Ok(()) => {
                // Close the original descriptor through its OwnedFd
                // *now*: `close_inherited_fds` below closes every fd
                // above MOTHER_DEVNULL_FD behind Rust's back, and
                // dropping an already-closed OwnedFd afterwards trips
                // std's IO-safety abort.
                drop(null_fd);
            }
            Err(errno) => {
                anyhow::bail!(
                    "Failed to move /dev/null to fd {}: errno {}",
                    MOTHER_DEVNULL_FD,
                    errno
                );
            }
        }
    }

    // Join the cgroup the parent created. The path is precomputed so the
    // child does not have to format a string before the sandbox is applied.
    if let Some(ref procs) = setup.cgroup_procs
        && let Ok(fd) = nix::fcntl::open(
            procs.as_c_str(),
            nix::fcntl::OFlag::O_WRONLY | nix::fcntl::OFlag::O_CLOEXEC,
            nix::sys::stat::Mode::empty(),
        )
    {
        let _ = nix::unistd::write(&fd, b"0");
    }

    // ENFORCE NAMESPACE PURITY
    // A user namespace is required first: without it the daemon (unprivileged
    // uid 1000) has no CAP_SYS_CHROOT/CAP_SYS_ADMIN and both chroot(2) and
    // mount(2) would fail with EPERM. The mount namespace is owned by the new
    // user namespace.
    //
    // The set matches the cold engine (user, mount, PID, IPC, UTS). Without
    // the PID namespace the command would see host pids and procfs could not
    // be mounted at all; without IPC/UTS it would share host semaphores and
    // the host hostname.
    use nix::sched::{CloneFlags, unshare};

    let flags = CloneFlags::CLONE_NEWUSER
        | CloneFlags::CLONE_NEWNS
        | CloneFlags::CLONE_NEWPID
        | CloneFlags::CLONE_NEWIPC
        | CloneFlags::CLONE_NEWUTS;
    if let Err(e) = unshare(flags) {
        anyhow::bail!("unshare(user|mount|pid|ipc|uts) failed: {}", e);
    }

    let had_subid_sync = subid_sync.is_some();
    let outcome = if let Some((ready_w, done_r)) = subid_sync {
        let sent = write_one_byte_raw(ready_w, b'M');
        let _ = nix::unistd::close(ready_w);
        let mut reply = [0u8; 1];
        let got = if sent {
            read_one_byte_raw(done_r, &mut reply)
        } else {
            0
        };
        let _ = nix::unistd::close(done_r);
        if got == 1 {
            crate::subid::SubidApplyOutcome::from_sync_byte(reply[0])
        } else {
            crate::subid::SubidApplyOutcome {
                uid_mapped: false,
                gid_mapped: false,
            }
        }
    } else {
        crate::subid::SubidApplyOutcome {
            uid_mapped: false,
            gid_mapped: false,
        }
    };

    if had_subid_sync {
        close_inherited_fds(MOTHER_DEVNULL_FD);
    }

    if !outcome.uid_mapped
        && let Err(e) = write_proc_file("/proc/self/uid_map", setup.uid_map.as_bytes())
    {
        anyhow::bail!("Failed to write /proc/self/uid_map: {}", e);
    }
    if !outcome.gid_mapped {
        // `setgroups` does not exist on older kernels; anything else is fatal
        // because gid_map would then be unusable.
        if let Err(e) = write_proc_file("/proc/self/setgroups", b"deny")
            && e.kind() != std::io::ErrorKind::NotFound
        {
            anyhow::bail!("Failed to write /proc/self/setgroups: {}", e);
        }
        if let Err(e) = write_proc_file("/proc/self/gid_map", setup.gid_map.as_bytes()) {
            anyhow::bail!("Failed to write /proc/self/gid_map: {}", e);
        }
    }

    // Make all mounts private so they do not propagate to the parent.
    if let Err(e) = nix::mount::mount(
        None::<&str>,
        c"/",
        None::<&str>,
        nix::mount::MsFlags::MS_PRIVATE | nix::mount::MsFlags::MS_REC,
        None::<&str>,
    ) {
        anyhow::bail!("mount(/, MS_PRIVATE|MS_REC) failed: {}", e);
    }

    Ok(())
}

/// Finish the sandbox as PID 1 of the new namespace and never return.
///
/// The caller must already be inside the new PID namespace: mounting procfs
/// requires the mounting process to belong to it.
fn enter_root(rootfs_path: &Path, setup: &MotherSetup) -> Result<()> {
    // The writable layer is mounted first: the root switch below enters the
    // overlay's merged directory, so anything the mother or its children write
    // lands in the per-mother upper instead of the shared image. This has to
    // happen before chroot(2), because after it the image path is unreachable.
    if let Some(layer) = &setup.layer
        && let Err(step) = layer.mount_child()
    {
        anyhow::bail!(
            "warm mother: {} failed: {}",
            step,
            std::io::Error::last_os_error()
        );
    }

    let root = match &setup.layer {
        Some(layer) => layer.merged(),
        None => setup.rootfs.as_c_str(),
    };

    // Mount points for the tmpfs mounts below, created through the host path
    // while it is still reachable (after chroot(2) it is not). `create_dir_all`
    // returns quickly when the image already has them.
    for dir in ["proc", "tmp", "run", "var/tmp", "dev/shm"] {
        let _ = fs::create_dir_all(setup.root_host.join(dir));
    }

    // Apply user bind mounts / named volumes before sealing the rootfs read-only
    // so mount-point creation succeeds even under read-only profiles.
    if let Err(step) = crate::volume_spec::mount_and_seal_binds(&setup.binds) {
        anyhow::bail!(
            "warm mother: {} failed: {}",
            step,
            std::io::Error::last_os_error()
        );
    }

    // A read-only profile got the image bind-mounted read-only. Sealing must
    // happen before the root switch, while the merged path still resolves on
    // the host side.
    if let Some(layer) = &setup.layer
        && let Err(step) = layer.seal_read_only()
    {
        anyhow::bail!(
            "warm mother: {} failed: {}",
            step,
            std::io::Error::last_os_error()
        );
    }

    // Enter the image. Everything from here on runs inside the rootfs.
    if let Err(step) = kernel_rs::chroot_chdir(root) {
        anyhow::bail!("{}({}) failed", step, rootfs_path.display());
    }

    // procfs: a cold fragment mounts it, so a warm one must too. Without it
    // `ps`, `top` and even `ttyname(3)` fail, and `/proc/self` is missing.
    // Mounted once in the mother's private mount namespace; every child
    // inherits it. The mount namespace is owned by the new user namespace, so
    // CAP_SYS_ADMIN is still held here (caps are dropped below).
    if Path::new("/proc").is_dir()
        && let Err(e) = nix::mount::mount(
            Some(c"proc"),
            c"/proc",
            Some(c"proc"),
            nix::mount::MsFlags::MS_NOSUID
                | nix::mount::MsFlags::MS_NODEV
                | nix::mount::MsFlags::MS_NOEXEC,
            None::<&str>,
        )
    {
        anyhow::bail!("warm mother: mount(/proc) failed: {}", e);
    }

    // tmpfs hygiene inside the new root. `/run` and `/var/tmp` are included
    // because a session's upper layer is on disk: without them a service's
    // pidfile would be persisted forever.
    for (dir, path) in [
        (c"/tmp", "/tmp"),
        (c"/run", "/run"),
        (c"/var/tmp", "/var/tmp"),
        (c"/dev/shm", "/dev/shm"),
    ] {
        if !Path::new(path).is_dir() {
            continue;
        }
        if let Err(e) = nix::mount::mount(
            Some(c"tmpfs"),
            dir,
            Some(c"tmpfs"),
            nix::mount::MsFlags::empty(),
            Some(c"mode=1777"),
        ) {
            anyhow::bail!("warm mother: mount({}) failed: {}", path, e);
        }
    }

    // === Security stack ===
    // Order: landlock -> caps/no_new_privs -> seccomp -> serve.
    // Landlock and the capability drop need no privileges; the seccomp filter
    // goes last so it cannot block the remaining setup syscalls.
    apply_child_landlock(setup.policy.file_write).map_err(anyhow::Error::msg)?;
    drop_child_capabilities_except(setup.last_cap, setup.cap_add_mask)
        .map_err(anyhow::Error::msg)?;

    seccomp_rs::apply_profile(setup.policy.seccomp).with_context(|| {
        format!(
            "seccomp profile '{}' could not be installed",
            setup.policy.seccomp
        )
    })?;

    Ok(())
}

/// Maximum number of pipelined `Exec` frames queued in the warm mother while
/// a child process is executing.
const MAX_PENDING_EXECS: usize = 64;

/// Serve exec requests from the daemon forever.
///
/// The mother is already chrooted, namespaced, Landlocked, capability-dropped
/// and seccomp-filtered. Per request it reads a frame (or pops a pipelined
/// frame buffered while waiting on the previous child), forks, waits, and
/// writes the exit status back (echoing any optional `req_id` tag).
///
/// Because the mother is single-threaded and shares its PID namespace, child
/// execution itself remains strictly sequential (FIFO); however, incoming
/// `Exec` frames arriving while a child runs are queued instead of dropped so
/// the daemon never holds a mutex across blocking child waits.
fn mother_loop(mother_fd: RawFd) -> ! {
    // SAFETY: the fd was moved to MOTHER_SOCKET_FD in the child and is owned
    // by this stream for the rest of the process lifetime.
    let mut stream = unsafe { UnixStream::from_raw_fd(mother_fd) };
    let mut pending_execs: VecDeque<(Message, Vec<RawFd>)> = VecDeque::new();
    let mut pending_signals: HashMap<u64, u8> = HashMap::new();
    let mut siblings: Vec<(Pid, Option<u64>)> = Vec::new();

    loop {
        reap_siblings(&stream, &mut siblings);
        let (msg, fds) = if let Some(queued) = pending_execs.pop_front() {
            queued
        } else {
            let mut fds: Vec<RawFd> = Vec::new();
            let msg = match read_message_with_fds(&stream, &mut fds) {
                Ok(msg) => msg,
                Err(_) => kernel_rs::exit_raw(127),
            };
            (msg, fds)
        };

        if msg.msg_type == MessageType::Signal {
            // A relayed interrupt that arrived after its request already
            // finished. If it carries a target req_id, remember it only if a
            // queued request matches; otherwise drop it cleanly.
            if msg.payload.len() >= 9 {
                let signo = msg.payload[0];
                let target_id = u64::from_le_bytes([
                    msg.payload[1],
                    msg.payload[2],
                    msg.payload[3],
                    msg.payload[4],
                    msg.payload[5],
                    msg.payload[6],
                    msg.payload[7],
                    msg.payload[8],
                ]);
                insert_pending_signal(&mut pending_signals, target_id, signo);
            }
            close_fds(&fds);
            continue;
        }

        if msg.msg_type == MessageType::SessionExec {
            spawn_session_sibling(&stream, &msg, fds, &mut siblings);
            continue;
        }

        if msg.msg_type != MessageType::Exec {
            let response = ExecResponse {
                exit_code: 127,
                pid: 0,
                error: Some(format!(
                    "mother only accepts Exec requests, got {:?}",
                    msg.msg_type
                )),
            };
            if write_exec_response_with_id(&mut stream, &response, None).is_err() {
                kernel_rs::exit_raw(127);
            }
            close_fds(&fds);
            continue;
        }

        let (request, req_id) = match parse_exec_request_with_id(&msg.payload) {
            Ok(parsed) => parsed,
            Err(e) => {
                let parsed_req_id = if msg.payload.len() >= 8 {
                    let tail = &msg.payload[msg.payload.len() - 8..];
                    Some(u64::from_le_bytes([
                        tail[0], tail[1], tail[2], tail[3], tail[4], tail[5], tail[6], tail[7],
                    ]))
                } else {
                    None
                };
                let response = ExecResponse {
                    exit_code: 127,
                    pid: 0,
                    error: Some(e.to_string()),
                };
                if write_exec_response_with_id(&mut stream, &response, parsed_req_id).is_err() {
                    kernel_rs::exit_raw(127);
                }
                close_fds(&fds);
                continue;
            }
        };

        // SAFETY: fork(2) from the single-threaded mother. The child only
        // touches async-signal-safe libc entry points and execs.
        match unsafe { fork() } {
            Ok(ForkResult::Child) => mother_exec_child(&request, &fds),
            Ok(ForkResult::Parent { child }) => {
                // The child inherited its own copies; the mother must not keep
                // them or the client's terminal stays open for the pool's life.
                close_fds(&fds);
                if let Some(id) = req_id
                    && let Some(signo) = pending_signals.remove(&id)
                {
                    let signal = Signal::try_from(signo as i32).unwrap_or(Signal::SIGTERM);
                    let _ = kill(child, signal);
                }
                if request.session.is_some() {
                    let pidfd = kernel_rs::pidfd_open(child.as_raw(), 0).ok();
                    let started = ExecResponse {
                        exit_code: 0,
                        pid: child.as_raw() as u32,
                        error: None,
                    };
                    let started_payload = encode_exec_response_with_id(&started, req_id);
                    let started_msg = Message::new(MessageType::ExecResponse, started_payload);
                    let fds_to_send = pidfd
                        .as_ref()
                        .map(|fd| vec![fd.as_raw_fd()])
                        .unwrap_or_default();
                    let write_res = write_message_with_fds(&stream, &started_msg, &fds_to_send);
                    drop(pidfd);
                    if write_res.is_err() {
                        kernel_rs::exit_raw(127);
                    }
                }
                let exit_code = wait_for_child_interruptible(
                    child,
                    &stream,
                    req_id,
                    &mut pending_execs,
                    &mut pending_signals,
                    &mut siblings,
                );
                let response = ExecResponse {
                    exit_code,
                    pid: child.as_raw() as u32,
                    error: None,
                };
                let w_res = write_exec_response_with_id(&mut stream, &response, req_id);
                if w_res.is_err() {
                    kernel_rs::exit_raw(127);
                }
            }
            Err(e) => {
                close_fds(&fds);
                if let Some(id) = req_id {
                    pending_signals.remove(&id);
                }
                let response = ExecResponse {
                    exit_code: 127,
                    pid: 0,
                    error: Some(format!("mother fork failed: {}", e)),
                };
                if write_exec_response_with_id(&mut stream, &response, req_id).is_err() {
                    kernel_rs::exit_raw(127);
                }
            }
        }
    }
}

/// Forked child of the mother: redirect stdio, apply the request environment,
/// and exec the command. Never returns.
///
/// `stdio` holds the descriptors the client sent with the request (stdin,
/// stdout, stderr). Missing entries fall back to the mother's `/dev/null`, which
/// is the pre-handoff behaviour: a warm run without a terminal still reports an
/// exit code, it just has nowhere to print.
fn mother_exec_child(request: &ExecRequest, stdio: &[RawFd]) -> ! {
    // The mother is the parent: if it is killed (daemon cleanup, crash), the
    // command must not survive as an orphan.
    // SAFETY: prctl with PR_SET_PDEATHSIG takes a signal number as arg2.
    unsafe {
        libc::prctl(PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        // Rust's runtime ignores SIGPIPE; restore SIG_DFL so child pipelines
        // (e.g. `yes | head`) terminate cleanly on broken pipes instead of spinning.
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        for fd in 0..3i32 {
            let source = stdio.get(fd as usize).copied().unwrap_or(MOTHER_DEVNULL_FD);
            libc::dup2(source, fd);
        }
        // A pty from the client must become the command's controlling
        // terminal, otherwise the command can open it but cannot read it: it is
        // in the mother's session, so reads return EIO and job control is off.
        // setsid makes it a session leader; TIOCSCTTY then claims the slave.
        if libc::isatty(libc::STDIN_FILENO) == 1 {
            libc::setsid();
            let _ = kernel_rs::tty_set_ctty(libc::STDIN_FILENO);
        }
    }

    if let Some(ref cwd) = request.cwd {
        let Ok(c_cwd) = CString::new(cwd.as_str()) else {
            kernel_rs::exit_raw(127);
        };
        if nix::unistd::chdir(c_cwd.as_c_str()).is_err() {
            kernel_rs::exit_raw(127);
        }
    }

    for (key, val) in &request.env {
        if matches!(
            key.as_str(),
            PROFILE_ENV
                | RESTART_POLICY_ENV
                | HEALTHCHECK_ENV
                | VOLUMES_ENV
                | CAP_ADD_ENV
                | PORTS_ENV
        ) {
            continue;
        }
        let (Ok(c_key), Ok(c_val)) = (CString::new(key.as_str()), CString::new(val.as_str()))
        else {
            kernel_rs::exit_raw(127);
        };
        // SAFETY: setenv(3) with valid NUL-terminated strings; overwrite = 1.
        unsafe {
            libc::setenv(c_key.as_ptr(), c_val.as_ptr(), 1);
        }
    }

    // Daemon-only wire carriers must never leak into the command's environment,
    // even if inherited from the daemon itself.
    for reserved in [
        c"PHANTOM_PROFILE",
        c"PHANTOM_RESTART_POLICY",
        c"PHANTOM_HEALTHCHECK",
        c"PHANTOM_VOLUMES",
        c"PHANTOM_CAP_ADD",
        c"PHANTOM_PORTS",
    ] {
        // SAFETY: unsetenv(3) with static NUL-terminated ASCII key.
        unsafe {
            libc::unsetenv(reserved.as_ptr());
        }
    }

    let c_cmd = match CString::new(request.command.as_str()) {
        Ok(cmd) => cmd,
        Err(_) => kernel_rs::exit_raw(127),
    };

    let mut c_args: Vec<CString> = Vec::with_capacity(request.args.len() + 1);
    c_args.push(c_cmd.clone());
    for arg in &request.args {
        match CString::new(arg.as_str()) {
            Ok(c_arg) => c_args.push(c_arg),
            Err(_) => kernel_rs::exit_raw(127),
        }
    }

    let _ = execvp(&c_cmd, &c_args);
    kernel_rs::exit_raw(127)
}

/// Wait for the child while staying responsive to a `Signal` frame.
///
/// The mother is the only process that can signal the command: the command lives
/// in the mother's PID namespace, so a host-side pid is meaningless to it. The
/// daemon relays the caller's Ctrl+C as a frame, and this loop turns it into a
/// real signal. Without this the client's terminal interrupt would kill the CLI
/// and leave the command running.
/// Fork a secondary sibling process inside the mother's existing namespaces,
/// rootfs, and writable layer for `MessageType::SessionExec`.
fn spawn_session_sibling(
    mut stream: &UnixStream,
    msg: &Message,
    fds: Vec<RawFd>,
    siblings: &mut Vec<(Pid, Option<u64>)>,
) {
    let (request, req_id) = match parse_exec_request_with_id(&msg.payload) {
        Ok(parsed) => parsed,
        Err(e) => {
            close_fds(&fds);
            // Salvage trailing 8-byte req_id when present; never emit req_id=None
            // for SessionExec because mother_waiter_loop treats None as primary exit.
            if msg.payload.len() >= 8 {
                let tail = &msg.payload[msg.payload.len() - 8..];
                let salvaged_id = u64::from_le_bytes([
                    tail[0], tail[1], tail[2], tail[3], tail[4], tail[5], tail[6], tail[7],
                ]);
                let response = ExecResponse {
                    exit_code: 127,
                    pid: 0,
                    error: Some(format!("invalid SessionExec request: {}", e)),
                };
                if write_exec_response_with_id(&mut stream, &response, Some(salvaged_id)).is_err() {
                    kernel_rs::exit_raw(127);
                }
            }
            return;
        }
    };

    // SAFETY: fork(2) from the single-threaded mother. The child only touches
    // async-signal-safe setup and execs.
    match unsafe { fork() } {
        Ok(ForkResult::Child) => mother_exec_child(&request, &fds),
        Ok(ForkResult::Parent { child }) => {
            close_fds(&fds);
            siblings.push((child, req_id));
        }
        Err(e) => {
            close_fds(&fds);
            let response = ExecResponse {
                exit_code: 127,
                pid: 0,
                error: Some(format!("session sibling fork failed: {}", e)),
            };
            if write_exec_response_with_id(&mut stream, &response, req_id).is_err() {
                kernel_rs::exit_raw(127);
            }
        }
    }
}

/// Non-blockingly reap any exited `SessionExec` sibling children and send
/// their `req_id`-tagged exit responses back to the daemon.
fn reap_siblings(mut stream: &UnixStream, siblings: &mut Vec<(Pid, Option<u64>)>) {
    let mut idx = 0;
    while idx < siblings.len() {
        let (pid, req_id) = siblings[idx];
        let exit_code =
            match nix::sys::wait::waitpid(pid, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
                Ok(nix::sys::wait::WaitStatus::StillAlive) => {
                    idx += 1;
                    continue;
                }
                Ok(nix::sys::wait::WaitStatus::Exited(_, code)) => code,
                Ok(nix::sys::wait::WaitStatus::Signaled(_, sig, _)) => 128 + sig as i32,
                Ok(_) => {
                    idx += 1;
                    continue;
                }
                Err(nix::errno::Errno::EINTR) => continue,
                Err(_) => 127,
            };
        siblings.swap_remove(idx);
        let response = ExecResponse {
            exit_code,
            pid: pid.as_raw() as u32,
            error: None,
        };
        if write_exec_response_with_id(&mut stream, &response, req_id).is_err() {
            kernel_rs::exit_raw(127);
        }
    }
}

fn wait_for_child_interruptible(
    child: Pid,
    stream: &UnixStream,
    active_req_id: Option<u64>,
    pending_execs: &mut VecDeque<(Message, Vec<RawFd>)>,
    pending_signals: &mut HashMap<u64, u8>,
    siblings: &mut Vec<(Pid, Option<u64>)>,
) -> i32 {
    // A 50 ms poll cadence made every warm run wait up to a full tick for its
    // exit status — the dominant cost of a short command. A pidfd becomes
    // readable exactly when the child exits, so poll can block until either the
    // child is gone or the client sends a signal frame. Kernels before 5.3 have
    // no pidfd_open; there the old cadence remains as a fallback.
    let pidfd = kernel_rs::pidfd_open(child.as_raw(), 0).ok();
    wait_for_child_with_pidfd(
        child,
        stream,
        pidfd.as_ref(),
        active_req_id,
        pending_execs,
        pending_signals,
        siblings,
    )
}

fn wait_for_child_with_pidfd(
    child: Pid,
    stream: &UnixStream,
    pidfd: Option<&OwnedFd>,
    active_req_id: Option<u64>,
    pending_execs: &mut VecDeque<(Message, Vec<RawFd>)>,
    pending_signals: &mut HashMap<u64, u8>,
    siblings: &mut Vec<(Pid, Option<u64>)>,
) -> i32 {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use std::os::unix::io::AsFd;

    loop {
        reap_siblings(stream, siblings);
        match nix::sys::wait::waitpid(child, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
            Ok(nix::sys::wait::WaitStatus::Exited(_, code)) => {
                return code;
            }
            Ok(nix::sys::wait::WaitStatus::Signaled(_, sig, _)) => {
                return 128 + sig as i32;
            }
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => return 127,
        }

        let mut pfds = Vec::with_capacity(2);
        if let Some(pfd) = pidfd {
            pfds.push(PollFd::new(pfd.as_fd(), PollFlags::POLLIN));
        }
        let stream_idx = pfds.len();
        pfds.push(PollFd::new(stream.as_fd(), PollFlags::POLLIN));

        // With a pidfd the wait is exact: block until the child exits or a
        // frame arrives. Without one, fall back to the reap cadence.
        let timeout = if pidfd.is_some() && siblings.is_empty() {
            PollTimeout::NONE
        } else {
            PollTimeout::from(50u16)
        };
        let ready = match poll(&mut pfds, timeout) {
            Ok(n) => n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => return 127,
        };
        if ready == 0 {
            continue;
        }
        let stream_revents = pfds[stream_idx].revents().unwrap_or(PollFlags::empty());
        if !stream_revents.intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR) {
            // Child exited (pidfd readable; the next waitpid reaps it).
            continue;
        }
        if !stream_revents.contains(PollFlags::POLLIN) {
            // Socket hung up or errored with no readable frame left.
            return 127;
        }

        let mut fds = Vec::new();
        match read_message_with_fds(stream, &mut fds) {
            Ok(msg) if msg.msg_type == MessageType::Signal => {
                let signo = msg.payload.first().copied().unwrap_or(libc::SIGTERM as u8);
                let target_id = if msg.payload.len() >= 9 {
                    Some(u64::from_le_bytes([
                        msg.payload[1],
                        msg.payload[2],
                        msg.payload[3],
                        msg.payload[4],
                        msg.payload[5],
                        msg.payload[6],
                        msg.payload[7],
                        msg.payload[8],
                    ]))
                } else {
                    None
                };
                if target_id.is_none() || target_id == active_req_id {
                    let signal = Signal::try_from(signo as i32).unwrap_or(Signal::SIGTERM);
                    let _ = kill(child, signal);
                } else if let Some(id) = target_id {
                    insert_pending_signal(pending_signals, id, signo);
                }
                close_fds(&fds);
            }
            // Buffer pipelined Exec frames (and their stdio fds) for FIFO
            // execution once the current child exits.
            Ok(msg) if msg.msg_type == MessageType::SessionExec => {
                spawn_session_sibling(stream, &msg, fds, siblings);
            }
            Ok(msg) if msg.msg_type == MessageType::Exec => {
                if pending_execs.len() >= MAX_PENDING_EXECS {
                    close_fds(&fds);
                    let req_id = parse_exec_request_with_id(&msg.payload)
                        .ok()
                        .and_then(|(_, id)| id);
                    let response = ExecResponse {
                        exit_code: 127,
                        pid: 0,
                        error: Some("warm mother pending exec queue full".to_string()),
                    };
                    let mut writer = stream;
                    if write_exec_response_with_id(&mut writer, &response, req_id).is_err() {
                        return 127;
                    }
                } else {
                    pending_execs.push_back((msg, fds));
                }
            }
            Ok(_) => {
                close_fds(&fds);
            }
            Err(_) => {
                close_fds(&fds);
                return 127;
            }
        }
    }
}

/// Wait for a single response from an exclusively checked-out warm mother
/// while forwarding client interrupt signals (or `SIGKILL` on client disconnect).
pub(super) fn await_exclusive_mother_response(
    mother_stream: &UnixStream,
    client: &UnixStream,
) -> Result<Message> {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use std::os::unix::io::AsFd;

    let mut client_open = true;
    let ready_mask = PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR;

    loop {
        let mut pfds = Vec::with_capacity(2);
        pfds.push(PollFd::new(mother_stream.as_fd(), PollFlags::POLLIN));
        let client_idx = if client_open {
            let idx = pfds.len();
            pfds.push(PollFd::new(client.as_fd(), PollFlags::POLLIN));
            Some(idx)
        } else {
            None
        };

        match poll(&mut pfds, PollTimeout::NONE) {
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => return Err(std::io::Error::from(e)).context("poll failed"),
        }

        if pfds[0].revents().is_some_and(|r| r.intersects(ready_mask)) {
            let mut fds = Vec::new();
            let msg = read_message_with_fds(mother_stream, &mut fds);
            close_fds(&fds);
            return msg.context("warm mother connection closed before response arrived");
        }

        if client_idx.is_some_and(|i| pfds[i].revents().is_some_and(|r| r.intersects(ready_mask))) {
            let mut byte = [0u8; 1];
            let (signo, eof) = match nix::unistd::read(client, &mut byte) {
                Ok(n) if n > 0 => (byte[0], false),
                _ => (libc::SIGKILL as u8, true),
            };
            if eof {
                client_open = false;
            }
            let msg = Message::new(MessageType::Signal, vec![signo]);
            write_message_with_fds(mother_stream, &msg, &[])
                .context("Failed to relay signal to warm mother")?;
        }
    }
}

/// Spawn one pre-sandboxed single-use warm mother with its own unique cgroup
/// name and overlayfs layer directory.
pub(super) fn spawn_pooled_mother(
    config: &DaemonConfig,
    daemon_id: u64,
    seq: u64,
    listener_fd: Option<RawFd>,
) -> Result<MotherHandle> {
    let cgroup_name = format!("phantom_warm_mother_{}_{}", daemon_id, seq);
    let layer_dir =
        crate::layer::warm_mother_layer_dir(&config.layers_path, &config.image, daemon_id, seq);
    let (pid, stream, cgroup) = spawn_mother_process(
        config,
        &cgroup_name,
        listener_fd,
        Some((
            layer_dir.clone(),
            LayerKind::Tmpfs {
                size_mb: crate::layer::DEFAULT_UPPER_SIZE_MB,
            },
        )),
    )
    .inspect_err(|_| {
        crate::layer::remove(&layer_dir);
    })?;

    Ok(MotherHandle {
        seq,
        pid: Some(pid),
        stream: Some(stream),
        cgroup,
        layer_dir: Some(layer_dir),
        torn_down: false,
    })
}

pub(super) fn spawn_mother_process(
    config: &DaemonConfig,
    cgroup_name: &str,
    listener_fd: Option<RawFd>,
    layer: Option<(PathBuf, LayerKind)>,
) -> Result<(Pid, UnixStream, Option<CgroupManager>)> {
    spawn_mother_process_with_volumes(config, cgroup_name, listener_fd, layer, &[], 0)
}

pub(super) fn spawn_mother_process_with_volumes(
    config: &DaemonConfig,
    cgroup_name: &str,
    listener_fd: Option<RawFd>,
    layer: Option<(PathBuf, LayerKind)>,
    volumes: &[crate::volume_spec::VolumeMount],
    cap_add_mask: u64,
) -> Result<(Pid, UnixStream, Option<CgroupManager>)> {
    let (mother_setup, mother_cgroup) =
        MotherSetup::prepare(config, cgroup_name, layer, volumes, cap_add_mask)?;

    let (daemon_sock, mother_sock) = match UnixStream::pair() {
        Ok(pair) => pair,
        Err(e) => {
            if let Some(cgroup) = mother_cgroup {
                let _ = cgroup.destroy();
            }
            return Err(e).context("Failed to create daemon↔mother socketpair");
        }
    };

    let host_uid = nix::unistd::getuid().as_raw();
    let host_gid = nix::unistd::getgid().as_raw();
    let subid_sync_pipes =
        if let Some((uid_map, gid_map)) = crate::subid::resolve_subid_pair(host_uid, host_gid) {
            let (ready_r, ready_w) = match nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC) {
                Ok(fds) => fds,
                Err(e) => {
                    if let Some(cgroup) = mother_cgroup {
                        let _ = cgroup.destroy();
                    }
                    return Err(e).context("Failed to create subid ready pipe");
                }
            };
            let (done_r, done_w) = match nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC) {
                Ok(fds) => fds,
                Err(e) => {
                    if let Some(cgroup) = mother_cgroup {
                        let _ = cgroup.destroy();
                    }
                    return Err(e).context("Failed to create subid done pipe");
                }
            };
            Some((ready_r, ready_w, done_r, done_w, uid_map, gid_map))
        } else {
            None
        };

    // Under `cargo test`, `current_exe()` is the libtest harness binary, which
    // rejects `--internal-warm-mother`. Keep self-re-exec in production builds
    // and fall back to direct `sandbox_mother` inside unit tests.
    #[cfg(not(test))]
    let (boot_fd, exe_c, _argv_storage, argv_ptrs, _envp_storage, envp_ptrs) = {
        let boot_payload = match serde_json::to_vec(&WarmMotherBoot::from_setup(config, &mother_setup)) {
            Ok(bytes) => bytes,
            Err(e) => {
                if let Some(cgroup) = mother_cgroup {
                    let _ = cgroup.destroy();
                }
                return Err(e).context("Failed to serialize warm mother boot payload");
            }
        };
        let boot_fd = unsafe { libc::memfd_create(c"phantom-warm-mother".as_ptr(), libc::MFD_CLOEXEC) };
        if boot_fd < 0 {
            let e = std::io::Error::last_os_error();
            if let Some(cgroup) = mother_cgroup {
                let _ = cgroup.destroy();
            }
            return Err(e).context("Failed to create warm mother boot memfd");
        }
        let mut written = 0usize;
        while written < boot_payload.len() {
            let n = unsafe {
                libc::write(
                    boot_fd,
                    boot_payload[written..].as_ptr().cast(),
                    boot_payload.len() - written,
                )
            };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                #[cfg(not(test))]
            let _ = nix::unistd::close(boot_fd);
                if let Some(cgroup) = mother_cgroup {
                    let _ = cgroup.destroy();
                }
                return Err(e).context("Failed to write warm mother boot memfd");
            }
            written += n as usize;
        }
        if unsafe { libc::lseek(boot_fd, 0, libc::SEEK_SET) } < 0 {
            let e = std::io::Error::last_os_error();
            #[cfg(not(test))]
            let _ = nix::unistd::close(boot_fd);
            if let Some(cgroup) = mother_cgroup {
                let _ = cgroup.destroy();
            }
            return Err(e).context("Failed to rewind warm mother boot memfd");
        }

        let exe_path = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                #[cfg(not(test))]
            let _ = nix::unistd::close(boot_fd);
                if let Some(cgroup) = mother_cgroup {
                    let _ = cgroup.destroy();
                }
                return Err(e).context("Failed to resolve current executable for warm mother");
            }
        };
        let exe_c = match CString::new(exe_path.into_os_string().into_vec()) {
            Ok(c) => c,
            Err(e) => {
                #[cfg(not(test))]
            let _ = nix::unistd::close(boot_fd);
                if let Some(cgroup) = mother_cgroup {
                    let _ = cgroup.destroy();
                }
                return Err(e).context("Warm mother executable path contains NUL byte");
            }
        };
        let has_subid = subid_sync_pipes.is_some();
        let mut argv_storage: Vec<CString> = vec![
            exe_c.clone(),
            CString::new("--internal-warm-mother").expect("static arg"),
        ];
        if has_subid {
            argv_storage.push(CString::new("--subid-sync").expect("static arg"));
        }
        let mut argv_ptrs: Vec<*const libc::c_char> = argv_storage.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let envp_storage: Vec<CString> = std::env::vars_os()
            .filter_map(|(k, v)| {
                let mut kv = k.into_vec();
                kv.push(b'=');
                kv.extend_from_slice(v.as_encoded_bytes());
                CString::new(kv).ok()
            })
            .collect();
        let mut envp_ptrs: Vec<*const libc::c_char> = envp_storage.iter().map(|s| s.as_ptr()).collect();
        envp_ptrs.push(std::ptr::null());
        (boot_fd, exe_c, argv_storage, argv_ptrs, envp_storage, envp_ptrs)
    };

    let daemon_fd = daemon_sock.into_raw_fd();
    let mother_fd = mother_sock.into_raw_fd();

    let mother_pid = match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            #[cfg(not(test))]
            {
                // STRICTLY ASYNC-SIGNAL-SAFE: relocate target fds and execve()
                // immediately so the warm mother runs in a fresh single-threaded
                // process with zero inherited Tokio/allocator locks.
                let _ = nix::unistd::close(daemon_fd);
                if let Some(lfd) = listener_fd
                    && lfd != mother_fd
                    && lfd != boot_fd
                {
                    let _ = nix::unistd::close(lfd);
                }

                let stage_high = |fd: RawFd| -> RawFd {
                    // SAFETY: F_DUPFD_CLOEXEC is async-signal-safe.
                    let new_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, FIRST_TEMP_FD) };
                    if new_fd < 0 {
                        kernel_rs::exit_raw(127);
                    }
                    let _ = nix::unistd::close(fd);
                    new_fd
                };
                let place_inheritable = |src: RawFd, dst: RawFd| {
                    // dup2 clears O_CLOEXEC on dst, so dst survives execve().
                    if unsafe { libc::dup2(src, dst) } < 0 {
                        kernel_rs::exit_raw(127);
                    }
                    let _ = nix::unistd::close(src);
                };

                let staged_mother = stage_high(mother_fd);
                let staged_boot = stage_high(boot_fd);
                let staged_subid = subid_sync_pipes.map(|(ready_r, ready_w, done_r, done_w, _, _)| {
                    let ready_r_fd = ready_r.into_raw_fd();
                    let ready_w_fd = ready_w.into_raw_fd();
                    let done_r_fd = done_r.into_raw_fd();
                    let done_w_fd = done_w.into_raw_fd();
                    let _ = nix::unistd::close(ready_r_fd);
                    let _ = nix::unistd::close(done_w_fd);
                    (stage_high(ready_w_fd), stage_high(done_r_fd))
                });

                place_inheritable(staged_mother, MOTHER_SOCKET_FD);
                place_inheritable(staged_boot, MOTHER_BOOT_FD);
                if let Some((staged_ready, staged_done)) = staged_subid {
                    place_inheritable(staged_ready, MOTHER_SUBID_READY_FD);
                    place_inheritable(staged_done, MOTHER_SUBID_DONE_FD);
                }

                if nix::unistd::getppid().as_raw() == 1 {
                    kernel_rs::exit_raw(127);
                }

                // SAFETY: exe_c, argv_ptrs, and envp_ptrs were built before fork()
                // and remain valid NUL-terminated arrays in the child address space.
                unsafe {
                    libc::execve(exe_c.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
                }
                kernel_rs::exit_raw(127);
            }
            #[cfg(test)]
            {
                let _ = nix::unistd::close(daemon_fd);
                if let Some(lfd) = listener_fd
                    && lfd != MOTHER_SOCKET_FD
                    && lfd != mother_fd
                {
                    let _ = nix::unistd::close(lfd);
                }
                let child_subid_sync =
                    subid_sync_pipes.map(|(ready_r, ready_w, done_r, done_w, _, _)| {
                        let ready_r_fd = ready_r.into_raw_fd();
                        let ready_w_fd = ready_w.into_raw_fd();
                        let done_r_fd = done_r.into_raw_fd();
                        let done_w_fd = done_w.into_raw_fd();
                        let _ = nix::unistd::close(ready_r_fd);
                        let _ = nix::unistd::close(done_w_fd);
                        let relocate = |fd: RawFd| -> RawFd {
                            if fd > MOTHER_DEVNULL_FD {
                                fd
                            } else {
                                let new_fd = unsafe {
                                    libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, MOTHER_DEVNULL_FD + 1)
                                };
                                if new_fd < 0 {
                                    kernel_rs::exit_raw(127);
                                }
                                let _ = nix::unistd::close(fd);
                                new_fd
                            }
                        };
                        (relocate(ready_w_fd), relocate(done_r_fd))
                    });
                if mother_fd != MOTHER_SOCKET_FD {
                    if kernel_rs::dup_cloexec(mother_fd, MOTHER_SOCKET_FD).is_err() {
                        kernel_rs::exit_raw(127);
                    }
                    let _ = nix::unistd::close(mother_fd);
                } else {
                    let _ = kernel_rs::set_cloexec(MOTHER_SOCKET_FD);
                }
                if child_subid_sync.is_none() {
                    close_inherited_fds(MOTHER_SOCKET_FD);
                }
                if nix::unistd::getppid().as_raw() == 1 {
                    kernel_rs::exit_raw(127);
                }
                sandbox_mother(&config.rootfs_path, &mother_setup, child_subid_sync)
            }
        }
        Ok(ForkResult::Parent { child }) => {
            let _ = nix::unistd::close(mother_fd);
            #[cfg(not(test))]
            let _ = nix::unistd::close(boot_fd);
            if let Some((ready_r, ready_w, done_r, done_w, uid_map, gid_map)) = subid_sync_pipes {
                drop(ready_w);
                drop(done_r);
                let mut sig = [0u8; 1];
                if read_one_byte_eintr(&ready_r, &mut sig) == 1 && sig[0] == b'M' {
                    let reply = match crate::subid::apply_newidmap(
                        child.as_raw() as u32,
                        host_uid,
                        host_gid,
                        &uid_map,
                        &gid_map,
                    ) {
                        Ok(outcome) => outcome.to_sync_byte(),
                        Err(e) => {
                            log::debug!(
                                "warm mother: apply_newidmap validation failed for pid {}: {:#}; falling back to single-UID map",
                                child,
                                e
                            );
                            b'F'
                        }
                    };
                    let _ = write_one_byte_eintr(&done_w, reply);
                }
                drop(ready_r);
                drop(done_w);
            }
            child
        }
        Err(e) => {
            let _ = nix::unistd::close(daemon_fd);
            let _ = nix::unistd::close(mother_fd);
            #[cfg(not(test))]
            let _ = nix::unistd::close(boot_fd);
            if let Some(cgroup) = mother_cgroup {
                let _ = cgroup.destroy();
            }
            return Err(anyhow::anyhow!("Failed to fork warm mother: {:?}", e));
        }
    };

    let mother_stream = unsafe { UnixStream::from_raw_fd(daemon_fd) };
    Ok((mother_pid, mother_stream, mother_cgroup))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_boot(seccomp: &str) -> WarmMotherBoot {
        WarmMotherBoot {
            rootfs_path: PathBuf::from("/tmp/test-rootfs"),
            policy_file_write: false,
            policy_seccomp: seccomp.to_string(),
            cgroup_procs: Some(CString::new("/sys/fs/cgroup/phantom-test/cgroup.procs").unwrap()),
            rootfs: CString::new("/tmp/test-rootfs").unwrap(),
            layer: None,
            root_host: PathBuf::from("/tmp/test-rootfs"),
            uid_map: CString::new("1000 1000 1").unwrap(),
            gid_map: CString::new("1000 1000 1").unwrap(),
            last_cap: 40,
            binds: vec![crate::volume_spec::ChildBindMount {
                source: CString::new("/tmp/src").unwrap(),
                merged_root: CString::new("/tmp/test-rootfs").unwrap(),
                target_components: vec![CString::new("data").unwrap()],
                target_is_dir: true,
                read_only: true,
                is_named_volume: false,
            }],
            cap_add_mask: 1 << 10,
        }
    }

    #[test]
    fn warm_mother_boot_roundtrip_preserves_fields() {
        let boot = sample_boot("hardened");
        let encoded = serde_json::to_vec(&boot).expect("serialize WarmMotherBoot");
        let decoded: WarmMotherBoot =
            serde_json::from_slice(&encoded).expect("deserialize WarmMotherBoot");
        let (rootfs_path, setup) = decoded.into_parts().expect("into_parts");

        assert_eq!(rootfs_path, PathBuf::from("/tmp/test-rootfs"));
        assert!(!setup.policy.file_write);
        assert_eq!(setup.policy.seccomp, "hardened");
        assert_eq!(
            setup.cgroup_procs.as_deref(),
            Some(c"/sys/fs/cgroup/phantom-test/cgroup.procs")
        );
        assert_eq!(setup.rootfs.as_c_str(), c"/tmp/test-rootfs");
        assert_eq!(setup.uid_map.as_c_str(), c"1000 1000 1");
        assert_eq!(setup.gid_map.as_c_str(), c"1000 1000 1");
        assert_eq!(setup.last_cap, 40);
        assert_eq!(setup.binds.len(), 1);
        assert!(setup.binds[0].read_only);
        assert_eq!(setup.cap_add_mask, 1 << 10);
    }

    #[test]
    fn warm_mother_boot_rejects_unknown_seccomp_profile() {
        let boot = sample_boot("nonexistent-profile");
        let err = match boot.into_parts() {
            Ok(_) => panic!("expected unknown seccomp profile to fail"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("unknown seccomp profile"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn warm_mother_boot_rejects_malformed_json() {
        assert!(serde_json::from_slice::<WarmMotherBoot>(b"not valid json").is_err());
        assert!(serde_json::from_slice::<WarmMotherBoot>(b"").is_err());
    }
}
