//! Native cold executor.
//!
//! One-shot sandbox for `phantom run <image>`: user, mount, PID, IPC, UTS and
//! (when network is disabled) network namespaces, a private root, `/proc`,
//! `/tmp`, `/dev`, then the shared security stack from [`crate::engine::sandbox`]
//! applied in the command child right before `execve`.
//!
//! Process layout:
//!
//! ```text
//! phantom (CLI)                    host pid namespace
//!   └─ sandbox child               unshare + maps, then forks
//!        └─ reaper                 first process in the new pid namespace (PID 1)
//!             └─ command child     confined by Landlock + caps + seccomp
//! ```
//!
//! Two details drive this shape:
//!
//! * `/proc` can only be mounted from inside the new PID namespace. After
//!   `unshare(CLONE_NEWPID)` the caller is still in the old namespace, so the
//!   mount has to happen after the fork, in the reaper.
//! * The command cannot be PID 1. PID 1 ignores signals it has no handler for,
//!   so a `SIGTERM` sent to the namespace would be lost. The reaper installs
//!   handlers, forwards `SIGTERM`/`SIGINT`/`SIGHUP`/`SIGQUIT` to the command,
//!   reaps it and exits with its status. It also dies with the CLI
//!   (`PR_SET_PDEATHSIG`), which tears down the PID namespace and therefore the
//!   command.
//!
//! Mounts are made through the *host* paths (`<rootfs>/dev`, `<rootfs>/proc`, …)
//! and the root switch happens afterwards, as bubblewrap does. Bind-mounting
//! `/dev` nodes through `/proc/self/fd` does not work here: the magic link
//! resolves back to the same path inside the new root, which makes the bind a
//! file-onto-itself mount and fails with `EINVAL`.
//!
//! The security stack is applied in the command child, not in the reaper: the
//! reaper needs `kill(2)`/`wait4(2)` to do its job and the hardened seccomp
//! profile does not allow `kill`. Applying it per command keeps the filter on
//! the process that actually runs image code.

use anyhow::Result;
use std::ffi::{CStr, CString};
use std::io::Read;
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};

use crate::engine::sandbox::{
    ChildPolicy, apply_child_landlock, drop_child_capabilities_except, write_proc_file,
};
use crate::layer::{ChildLayer, LayerKind, LayerPaths};

/// Host device nodes bind-mounted into the image's `/dev`.
const DEV_BINDS: [&CStr; 6] = [
    c"/dev/null",
    c"/dev/zero",
    c"/dev/full",
    c"/dev/random",
    c"/dev/urandom",
    c"/dev/tty",
];

/// Exit code used by the sandbox child when it cannot set up the sandbox.
const SETUP_FAILED: i32 = 125;

/// The writable layer a cold run is given.
pub(crate) struct LayerRuntime {
    pub(crate) paths: LayerPaths,
    pub(crate) kind: LayerKind,
    /// `true` for profiles with `file_write = false`: bind the image read-only
    /// instead of stacking a writable overlay.
    pub(crate) read_only: bool,
}

/// What to run and how to confine it.
pub(crate) struct NativeSpec {
    pub(crate) rootfs: PathBuf,
    /// Per-fragment storage. `None` keeps the old shared-rootfs behaviour and
    /// is only reachable from tests.
    pub(crate) layer: Option<LayerRuntime>,
    pub(crate) command: Vec<String>,
    pub(crate) network: bool,
    /// UID the command runs as *inside* the image. The host UID is mapped onto
    /// it, so no setuid call is needed: the process is already that uid in the
    /// new user namespace.
    pub(crate) inside_uid: u32,
    pub(crate) inside_gid: u32,
    pub(crate) policy: ChildPolicy,
    /// Environment for the command. Replaces the CLI environment entirely.
    pub(crate) env: Vec<(String, String)>,
    /// Host file to bind over the image's `/etc/resolv.conf` (network enabled).
    pub(crate) resolv_conf: Option<PathBuf>,
    /// User-requested bind mounts and named volumes (`--volume src:dst[:ro|:rw]`).
    pub(crate) volumes: Vec<crate::volume_spec::VolumeMount>,
    /// User-requested host device nodes (`--device` and `--gpus` / CDI).
    pub(crate) devices: Vec<crate::device_spec::DeviceMount>,
    /// Run as real host root (`--root`) without `CLONE_NEWUSER`.
    pub(crate) privileged_root: bool,
    /// Per-fragment cgroup v2 resource limits (memory, CPU, PIDs).
    pub(crate) limits: crate::config::ResourceLimits,
    /// Bitmask of validated rootless-safe capabilities to retain (`--cap-add`).
    pub(crate) cap_add_mask: u64,
    /// Optional working directory inside the image rootfs (`-w` / OCI `WorkingDir`).
    pub(crate) workdir: Option<String>,
    /// Enable multi-UID/GID mapping via `/etc/subuid` + `newuidmap`/`newgidmap`.
    pub(crate) use_subid: bool,
}

/// Why the native engine could not run the command.
#[derive(Debug)]
pub(crate) enum NativeFailure {
    /// The kernel or the host cannot provide a namespace/mount primitive. The
    /// caller may fall back to bubblewrap, which needs different primitives.
    Unsupported(String),
    /// The sandbox was set up but the requested confinement could not be
    /// enforced, or the command could not be executed. Falling back would run
    /// the command with less isolation than requested, so this is fatal.
    Fatal(String),
}

impl std::fmt::Display for NativeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NativeFailure::Unsupported(m) | NativeFailure::Fatal(m) => write!(f, "{}", m),
        }
    }
}

/// Host pid of the reaper, for signal forwarding.
static REAPER_PID: AtomicI32 = AtomicI32::new(0);
/// Command pid inside the reaper's namespace, for signal forwarding.
static COMMAND_PID: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward_to_reaper(sig: libc::c_int) {
    let pid = REAPER_PID.load(Ordering::Relaxed);
    if pid > 0
        && let Ok(signal) = nix::sys::signal::Signal::try_from(sig)
    {
        let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), signal);
    }
}

extern "C" fn forward_to_command(sig: libc::c_int) {
    let pid = COMMAND_PID.load(Ordering::Relaxed);
    if pid > 0
        && let Ok(signal) = nix::sys::signal::Signal::try_from(sig)
    {
        let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), signal);
    }
}

/// Every path the reaper mounts, resolved against the image root.
struct RootSetup {
    rootfs: CString,
    proc_dir: CString,
    tmp_dir: CString,
    run_dir: CString,
    vartmp_dir: CString,
    dev_dir: CString,
    devpts_dir: CString,
    devshm_dir: CString,
    ptmx: CString,
    /// `(host device node, target inside the image)`.
    dev_targets: Vec<(&'static CStr, CString)>,
    /// `/etc` directory inside the image (ensured before creating `resolv.conf`).
    etc_dir: CString,
    /// `(host resolv.conf, target inside the image)`.
    resolv: Option<(CString, CString)>,
    /// User-requested bind mounts pre-resolved against `root`.
    binds: Vec<crate::volume_spec::ChildBindMount>,
    /// User-requested device bind mounts pre-resolved against `root`.
    devices: Vec<crate::device_spec::ChildDeviceBind>,
}

impl RootSetup {
    /// `root` is the path the fragment will see as `/`: the overlay's merged
    /// directory when a layer is used, the image root otherwise.
    fn new(spec: &NativeSpec, root: &Path) -> std::result::Result<Self, NativeFailure> {
        let path = |rel: &str| {
            CString::new(root.join(rel).to_string_lossy().as_bytes()).map_err(|_| {
                NativeFailure::Fatal(format!("{} contains a NUL byte", root.display()))
            })
        };

        let dev_targets = DEV_BINDS
            .iter()
            .map(|source| {
                let name = source.to_string_lossy();
                let name = name.trim_start_matches("/dev/");
                Ok((*source, path(&format!("dev/{}", name))?))
            })
            .collect::<std::result::Result<Vec<_>, NativeFailure>>()?;

        let resolv = match &spec.resolv_conf {
            Some(source) => Some((
                CString::new(source.to_string_lossy().as_bytes()).map_err(|_| {
                    NativeFailure::Fatal("resolv.conf path contains a NUL byte".into())
                })?,
                path("etc/resolv.conf")?,
            )),
            None => None,
        };

        Ok(Self {
            rootfs: CString::new(root.to_string_lossy().as_bytes())
                .map_err(|_| NativeFailure::Fatal("rootfs path contains a NUL byte".into()))?,
            etc_dir: path("etc")?,
            proc_dir: path("proc")?,
            tmp_dir: path("tmp")?,
            run_dir: path("run")?,
            vartmp_dir: path("var/tmp")?,
            dev_dir: path("dev")?,
            devpts_dir: path("dev/pts")?,
            devshm_dir: path("dev/shm")?,
            ptmx: path("dev/ptmx")?,
            dev_targets,
            resolv,
            binds: spec
                .volumes
                .iter()
                .map(|v| {
                    v.to_child_bind(root)
                        .map_err(|e| NativeFailure::Fatal(format!("prepare volume mount: {e}")))
                })
                .collect::<std::result::Result<Vec<_>, NativeFailure>>()?,
            devices: spec
                .devices
                .iter()
                .map(|d| {
                    d.to_child_bind(root)
                        .map_err(|e| NativeFailure::Fatal(format!("prepare device mount: {e}")))
                })
                .collect::<std::result::Result<Vec<_>, NativeFailure>>()?,
        })
    }
}

/// The command and the `execve(2)`-ready pointer arrays built from it.
///
/// The pointers are created before the fork so the children never allocate.
struct Command {
    argv: Vec<CString>,
    _envp: Vec<CString>,
    argv_ptrs: Vec<*const libc::c_char>,
    envp_ptrs: Vec<*const libc::c_char>,
    workdir: Option<CString>,
}

impl Command {
    fn new(spec: &NativeSpec) -> std::result::Result<Self, NativeFailure> {
        let argv: Vec<CString> = spec
            .command
            .iter()
            .map(|a| CString::new(a.as_str()))
            .collect::<std::result::Result<_, _>>()
            .map_err(|_| NativeFailure::Fatal("command contains a NUL byte".into()))?;
        if argv.is_empty() {
            return Err(NativeFailure::Fatal("command cannot be empty".into()));
        }
        let envp: Vec<CString> = spec
            .env
            .iter()
            .map(|(k, v)| CString::new(format!("{}={}", k, v)))
            .collect::<std::result::Result<_, _>>()
            .map_err(|_| NativeFailure::Fatal("environment contains a NUL byte".into()))?;
        let workdir = match &spec.workdir {
            Some(dir) if !dir.is_empty() => Some(
                CString::new(dir.as_str())
                    .map_err(|_| NativeFailure::Fatal("workdir contains a NUL byte".into()))?,
            ),
            _ => None,
        };

        // `execve(2)` wants an array of pointers, not an array of `CString`
        // (which is a fat pointer).
        Ok(Self {
            argv_ptrs: null_terminated(&argv),
            envp_ptrs: null_terminated(&envp),
            argv,
            _envp: envp,
            workdir,
        })
    }
}

/// Run `spec` in a fresh sandbox and return the command's exit code.
pub(crate) fn execute(spec: &NativeSpec) -> std::result::Result<i32, NativeFailure> {
    if spec.privileged_root && nix::unistd::geteuid().as_raw() != 0 {
        return Err(NativeFailure::Fatal(
            "--root requires root privileges (re-run with sudo)".into(),
        ));
    }
    let host_uid = nix::unistd::getuid().as_raw();
    let host_gid = nix::unistd::getgid().as_raw();

    let last_cap = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse::<libc::c_int>().ok())
        .unwrap_or(63);

    // The fragment sees `merged` once the layer is mounted. Without a layer the
    // image root is used directly (tests only).
    let root = spec
        .layer
        .as_ref()
        .map(|l| l.paths.merged.clone())
        .unwrap_or_else(|| spec.rootfs.clone());

    let setup = RootSetup::new(spec, &root)?;

    let child_layer = match &spec.layer {
        Some(layer) => Some(
            ChildLayer::new(&layer.paths, layer.kind, layer.read_only)
                .map_err(|e| NativeFailure::Fatal(e.to_string()))?,
        ),
        None => None,
    };

    let uid_map = CString::new(format!("{} {} 1", spec.inside_uid, host_uid))
        .expect("generated uid map cannot contain a NUL byte");
    let gid_map = CString::new(format!("{} {} 1", spec.inside_gid, host_gid))
        .expect("generated gid map cannot contain a NUL byte");

    struct CgroupGuard(Option<cgroups_rs::CgroupManager>);
    impl Drop for CgroupGuard {
        fn drop(&mut self) {
            if let Some(cg) = self.0.take() {
                destroy_cgroup_with_kill_retry(&cg);
            }
        }
    }

    let (cgroup_procs, _cgroup_guard) = if !spec.limits.is_empty() {
        static COLD_CG_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let leaf = format!(
            "phantom_cold_{}_{}",
            std::process::id(),
            COLD_CG_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let cg = cgroups_rs::CgroupManager::new_delegated(&leaf);
        match cg.create() {
            Ok(()) => {
                if let Some(mem_mb) = spec.limits.memory_mb
                    && let Err(e) = cg.set_memory_limit(mem_mb)
                {
                    log::warn!("cold cgroup memory.max ({mem_mb} MiB) failed: {e}");
                }
                if let Some(quota) = spec.limits.cpu_quota {
                    if let Err(e) = cg.set_cpu_quota(quota) {
                        log::warn!("cold cgroup cpu.max (quota {quota}) failed: {e}");
                    }
                } else if let Some(cpus) = spec.limits.cpu_count
                    && let Err(e) = cg.set_cpu_limit(cpus)
                {
                    log::warn!("cold cgroup cpu.max ({cpus} CPUs) failed: {e}");
                }
                if let Some(pids) = spec.limits.pids_limit
                    && let Err(e) = cg.set_pid_limit(pids)
                {
                    log::warn!("cold cgroup pids.max ({pids}) failed: {e}");
                }
                let procs =
                    CString::new(cg.procs_path().to_string_lossy().as_bytes()).map_err(|_| {
                        NativeFailure::Fatal("cgroup.procs path contains NUL byte".into())
                    })?;
                (Some(procs), CgroupGuard(Some(cg)))
            }
            Err(e) => {
                log::warn!(
                    "Could not create cold fragment cgroup '{}' (running without cgroup caps): {}",
                    cg.path().display(),
                    e
                );
                (None, CgroupGuard(None))
            }
        }
    } else {
        (None, CgroupGuard(None))
    };

    let command = Command::new(spec)?;

    let subid_pair = if !spec.privileged_root && spec.use_subid {
        crate::subid::resolve_subid_pair(host_uid, host_gid)
    } else {
        None
    };

    let subid_sync_pipes = if let Some((sub_uid_map, sub_gid_map)) = subid_pair {
        let (ready_r, ready_w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
            .map_err(|e| NativeFailure::Fatal(format!("subid ready pipe failed: {}", e)))?;
        let (done_r, done_w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
            .map_err(|e| NativeFailure::Fatal(format!("subid done pipe failed: {}", e)))?;
        Some((ready_r, ready_w, done_r, done_w, sub_uid_map, sub_gid_map))
    } else {
        None
    };
    let child_subid_sync =
        subid_sync_pipes
            .as_ref()
            .map(|(ready_r, ready_w, done_r, done_w, _, _)| {
                (
                    ready_r.as_raw_fd(),
                    ready_w.as_raw_fd(),
                    done_r.as_raw_fd(),
                    done_w.as_raw_fd(),
                )
            });

    let (read_pipe, write_pipe) =
        std::io::pipe().map_err(|e| NativeFailure::Fatal(format!("pipe failed: {}", e)))?;
    let write_fd = write_pipe.as_raw_fd();

    // Capture CLI PID before fork so the sandbox child can verify its parent
    // after installing PR_SET_PDEATHSIG.
    let cli_pid = nix::unistd::getpid().as_raw();

    let child = match unsafe { libc::fork() } {
        -1 => {
            return Err(NativeFailure::Fatal(format!(
                "fork failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        0 => {
            let sync_for_child = child_subid_sync.map(|(ready_r, ready_w, done_r, done_w)| {
                let _ = nix::unistd::close(ready_r);
                let _ = nix::unistd::close(done_w);
                (ready_w, done_r)
            });
            run_sandbox(
                cli_pid,
                write_fd,
                setup,
                child_layer,
                cgroup_procs,
                uid_map,
                gid_map,
                &SandboxCtx {
                    command: &command,
                    spec,
                    last_cap,
                    subid_sync: sync_for_child,
                },
            )
        }
        pid => pid,
    };

    forward_signals_to(child);

    // Closing our copy of the write end is required for EOF detection.
    drop(write_pipe);

    if let Some((ready_r, ready_w, done_r, done_w, sub_uid_map, sub_gid_map)) = subid_sync_pipes {
        drop(ready_w);
        drop(done_r);
        let mut sig = [0u8; 1];
        if read_one_byte_raw(ready_r.as_raw_fd(), &mut sig) == 1 && sig[0] == b'M' {
            let reply = match crate::subid::apply_newidmap(
                child as u32,
                spec.inside_uid,
                spec.inside_gid,
                &sub_uid_map,
                &sub_gid_map,
            ) {
                Ok(outcome) => outcome.to_sync_byte(),
                Err(e) => {
                    log::debug!(
                        "native: apply_newidmap validation failed for pid {}: {:#}; falling back to single-UID map",
                        child,
                        e
                    );
                    b'F'
                }
            };
            write_raw(done_w.as_raw_fd(), &[reply]);
        }
        drop(ready_r);
        drop(done_w);
    }

    let message = read_all(read_pipe);

    let code = wait_for_parent(child);
    clear_signal_forwarding();

    if !message.is_empty() {
        let kind = message[0];
        let text = String::from_utf8_lossy(&message[1..]).trim().to_string();
        return Err(if kind == b'U' {
            NativeFailure::Unsupported(text)
        } else {
            NativeFailure::Fatal(text)
        });
    }

    Ok(code)
}

/// Destroy a cold fragment cgroup, falling back to `cgroup.kill` + a brief
/// retry if destruction fails (e.g. `EBUSY` or lingering processes).
fn destroy_cgroup_with_kill_retry(cg: &cgroups_rs::CgroupManager) {
    if let Err(first_err) = cg.destroy() {
        let kill_path = cg.path().join("cgroup.kill");
        if kill_path.exists() {
            if let Err(kill_err) = std::fs::write(&kill_path, "1") {
                log::warn!(
                    "cold cgroup '{}' destroy failed ({first_err}); cgroup.kill failed: {kill_err}",
                    cg.path().display()
                );
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
            if let Err(retry_err) = cg.destroy() {
                log::warn!(
                    "cold cgroup '{}' destroy failed after cgroup.kill ({retry_err}); initial error: {first_err}",
                    cg.path().display()
                );
            }
        } else {
            log::warn!(
                "cold cgroup '{}' destroy failed: {first_err}",
                cg.path().display()
            );
        }
    }
}

/// Wait for `pid` using `nix`, retrying on `EINTR`.
fn wait_for_parent(pid: libc::pid_t) -> i32 {
    use nix::errno::Errno;
    use nix::sys::wait::{WaitStatus, waitpid};
    use nix::unistd::Pid;

    loop {
        match waitpid(Pid::from_raw(pid), None) {
            Ok(WaitStatus::Exited(_, code)) => return code,
            Ok(WaitStatus::Signaled(_, sig, _)) => return 128 + sig as i32,
            Ok(WaitStatus::StillAlive) => continue,
            Ok(_) => return SETUP_FAILED,
            Err(Errno::EINTR) => continue,
            Err(_) => return SETUP_FAILED,
        }
    }
}

fn read_all(mut reader: impl Read) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > 4096 {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
}

fn read_one_byte_raw(fd: RawFd, buf: &mut [u8; 1]) -> isize {
    loop {
        // SAFETY: reading 1 byte from a valid pipe fd created before fork.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), 1) };
        if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return n;
    }
}

fn write_raw(fd: RawFd, bytes: &[u8]) {
    // SAFETY: writing to the pipe created before the fork; caller owns the slice.
    unsafe {
        libc::write(fd, bytes.as_ptr().cast(), bytes.len());
    }
}

/// Report a setup failure to the parent and exit.
///
/// `kind` is `b'U'` for "this host cannot provide the primitive" and `b'F'`
/// for everything else.
fn report(fd: RawFd, kind: u8, step: &str) -> ! {
    write_raw(fd, &[kind]);
    write_raw(fd, step.as_bytes());
    kernel_rs::exit_raw(SETUP_FAILED);
}

/// Report a fatal (non-fallback) failure and exit.
fn fatal(fd: RawFd, msg: &str) -> ! {
    write_raw(fd, b"F");
    write_raw(fd, msg.as_bytes());
    kernel_rs::exit_raw(SETUP_FAILED);
}

/// Values both fork children need, bundled to keep the fork entry points from
/// growing an argument per setup step.
struct SandboxCtx<'a> {
    command: &'a Command,
    spec: &'a NativeSpec,
    last_cap: libc::c_int,
    subid_sync: Option<(RawFd, RawFd)>,
}

/// Body of the sandbox child: namespaces, maps, then fork the reaper.
///
/// This process stays in the host PID namespace; its child is PID 1 of the new
/// one. It waits for that child and mirrors its status.
#[allow(clippy::too_many_arguments)]
fn run_sandbox(
    cli_pid: libc::pid_t,
    report_fd: RawFd,
    setup: RootSetup,
    child_layer: Option<ChildLayer>,
    cgroup_procs: Option<CString>,
    uid_map: CString,
    gid_map: CString,
    ctx: &SandboxCtx<'_>,
) -> ! {
    // Die if the CLI exits unexpectedly. Checking getppid() immediately after
    // prctl closes the race where the CLI exits before PR_SET_PDEATHSIG is set.
    let _ = nix::sys::prctl::set_pdeathsig(nix::sys::signal::Signal::SIGKILL);
    if nix::unistd::getppid().as_raw() != cli_pid {
        kernel_rs::exit_raw(SETUP_FAILED);
    }

    // Join the per-run cgroup before unshare/chroot so the reaper and command
    // inherit its memory, CPU, and PID caps. Fail closed if the cgroup was
    // provisioned for this run but cannot be joined.
    if let Some(ref procs) = cgroup_procs {
        let fd = match nix::fcntl::open(
            procs.as_c_str(),
            nix::fcntl::OFlag::O_WRONLY | nix::fcntl::OFlag::O_CLOEXEC,
            nix::sys::stat::Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(_) => report(report_fd, b'F', "open cgroup.procs"),
        };
        let data = b"0";
        let mut written = 0usize;
        while written < data.len() {
            match nix::unistd::write(&fd, &data[written..]) {
                Ok(0) => report(report_fd, b'F', "write cgroup.procs"),
                Ok(n) => written += n,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(_) => report(report_fd, b'F', "write cgroup.procs"),
            }
        }
    }

    use nix::sched::{CloneFlags, unshare};

    let mut flags = CloneFlags::CLONE_NEWNS
        | CloneFlags::CLONE_NEWPID
        | CloneFlags::CLONE_NEWIPC
        | CloneFlags::CLONE_NEWUTS;
    if !ctx.spec.privileged_root {
        flags |= CloneFlags::CLONE_NEWUSER;
    }
    if !ctx.spec.network {
        flags |= CloneFlags::CLONE_NEWNET;
    }

    if unshare(flags).is_err() {
        report(report_fd, b'U', "unshare");
    }

    // Linux clears PR_SET_PDEATHSIG on unshare(CLONE_NEWUSER). Re-arm it and
    // re-check getppid() in case the CLI died during the unshare window.
    let _ = nix::sys::prctl::set_pdeathsig(nix::sys::signal::Signal::SIGKILL);
    if nix::unistd::getppid().as_raw() != cli_pid {
        kernel_rs::exit_raw(SETUP_FAILED);
    }

    if !ctx.spec.privileged_root {
        let outcome = if let Some((ready_w, done_r)) = ctx.subid_sync {
            write_raw(ready_w, b"M");
            let _ = nix::unistd::close(ready_w);
            let mut reply = [0u8; 1];
            let got = read_one_byte_raw(done_r, &mut reply);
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

        if !outcome.uid_mapped && write_proc_file("/proc/self/uid_map", uid_map.as_bytes()).is_err()
        {
            report(report_fd, b'U', "write /proc/self/uid_map");
        }
        if !outcome.gid_mapped {
            // Supplementary groups inherited from the host cannot be cleared here:
            // `setgroups(2)` is only allowed once `gid_map` exists, and an unprivileged
            // `gid_map` write requires `setgroups=deny`, which permanently blocks
            // `setgroups(2)`. They stay in the group list but none of them is mapped in
            // the new namespace, so they appear as the overflow gid (65534) and grant
            // nothing on the host. This matches the warm mother's behaviour.
            if let Err(e) = write_proc_file("/proc/self/setgroups", b"deny")
                && e.kind() != std::io::ErrorKind::NotFound
            {
                report(report_fd, b'U', "write /proc/self/setgroups");
            }
            if write_proc_file("/proc/self/gid_map", gid_map.as_bytes()).is_err() {
                report(report_fd, b'U', "write /proc/self/gid_map");
            }
        }
    }

    // Make all mounts private so they do not propagate to the host.
    if nix::mount::mount(
        None::<&str>,
        c"/",
        None::<&str>,
        nix::mount::MsFlags::MS_PRIVATE | nix::mount::MsFlags::MS_REC,
        None::<&str>,
    )
    .is_err()
    {
        report(report_fd, b'U', "mount / private");
    }

    // This is the process that becomes PID 1 of the new namespace.
    let reaper = match unsafe { libc::fork() } {
        -1 => report(report_fd, b'F', "fork reaper"),
        0 => run_reaper(report_fd, setup, child_layer, ctx),
        pid => pid,
    };

    // The reaper owns the report pipe from here on.
    let _ = nix::unistd::close(report_fd);

    let code = wait_for_parent(reaper);
    kernel_rs::exit_raw(code)
}

/// Body of the PID-1 reaper: mount the image root, switch into it, fork.
fn run_reaper(
    report_fd: RawFd,
    setup: RootSetup,
    child_layer: Option<ChildLayer>,
    ctx: &SandboxCtx<'_>,
) -> ! {
    // Die with the sandbox child (which itself dies with the CLI). When PID 1
    // of a PID namespace exits, the kernel kills every other process in that
    // namespace. Note: inside a new PID namespace `getppid()` always returns 0
    // for PID 1 because the parent lives in an outer PID namespace, so we do
    // NOT compare `getppid()` against the sandbox child's host PID here.
    let _ = nix::sys::prctl::set_pdeathsig(nix::sys::signal::Signal::SIGKILL);

    // The layer comes first: everything below writes into the fragment's own
    // upper, not into the shared image. A failure is fatal on purpose; falling
    // back would run the command against the image itself.
    if let Some(layer) = &child_layer
        && let Err(step) = layer.mount_child()
    {
        report(report_fd, b'F', step);
    }

    let read_only =
        !ctx.spec.policy.file_write || ctx.spec.layer.as_ref().is_some_and(|l| l.read_only);

    use nix::fcntl::{OFlag, open};
    use nix::mount::{MsFlags, mount};
    use nix::sys::stat::Mode;

    // Mount points must exist before the mounts. `mkdir` only, no allocation:
    // this process was forked from a multi-threaded runtime. Skip on read-only
    // roots so we never mutate the shared lower image.
    if !read_only {
        for dir in [
            &setup.proc_dir,
            &setup.tmp_dir,
            &setup.run_dir,
            &setup.vartmp_dir,
            &setup.dev_dir,
        ] {
            let _ = nix::unistd::mkdir(dir.as_c_str(), Mode::from_bits_truncate(0o755));
        }
    }

    if mount(
        Some(c"tmpfs"),
        setup.dev_dir.as_c_str(),
        Some(c"tmpfs"),
        MsFlags::MS_NOSUID,
        Some(c"mode=0755"),
    )
    .is_err()
    {
        report(report_fd, b'U', "mount /dev");
    }
    // The tmpfs hides the image's /dev, so its subdirectories have to be
    // recreated on the new filesystem.
    let _ = nix::unistd::mkdir(setup.devpts_dir.as_c_str(), Mode::from_bits_truncate(0o755));
    let _ = nix::unistd::mkdir(setup.devshm_dir.as_c_str(), Mode::from_bits_truncate(0o755));
    if mount(
        Some(c"tmpfs"),
        setup.tmp_dir.as_c_str(),
        Some(c"tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some(c"mode=1777"),
    )
    .is_err()
    {
        report(report_fd, b'U', "mount /tmp");
    }
    // Runtime directories stay writable even when the root is read-only.
    // They are per-fragment either way, so nothing here can leak.
    for dir in [&setup.run_dir, &setup.vartmp_dir] {
        let _ = mount(
            Some(c"tmpfs"),
            dir.as_c_str(),
            Some(c"tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some(c"mode=1777"),
        );
    }
    // procfs can only be mounted from the PID namespace that will own it,
    // which is why this happens here and not before the fork.
    if mount(
        Some(c"proc"),
        setup.proc_dir.as_c_str(),
        Some(c"proc"),
        MsFlags::empty(),
        None::<&str>,
    )
    .is_err()
    {
        report(report_fd, b'U', "mount /proc");
    }

    for (source, target) in &setup.dev_targets {
        // Create the target inode on the fresh tmpfs, then bind the host node
        // over it. The host path is still reachable: the root switch is below.
        let _ = open(
            target.as_c_str(),
            OFlag::O_CREAT | OFlag::O_WRONLY,
            Mode::from_bits_truncate(0o600),
        );
        if mount(
            Some(*source),
            target.as_c_str(),
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .is_err()
        {
            report(report_fd, b'U', "bind /dev node");
        }
    }

    // A fresh devpts instance keeps the host's terminals out of the image. The
    // kernel refuses `newinstance` on some configurations; binding the host's
    // /dev/pts read-only is the weaker fallback the design document calls for.
    let devpts = mount(
        Some(c"devpts"),
        setup.devpts_dir.as_c_str(),
        Some(c"devpts"),
        MsFlags::empty(),
        Some(c"newinstance,ptmxmode=0666,mode=0620"),
    );
    if devpts.is_err()
        && mount(
            Some(c"/dev/pts"),
            setup.devpts_dir.as_c_str(),
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_RDONLY,
            None::<&str>,
        )
        .is_err()
    {
        report(report_fd, b'U', "bind /dev/pts");
    }

    let _ = nix::unistd::unlink(setup.ptmx.as_c_str());
    let _ = nix::unistd::symlinkat(c"pts/ptmx", nix::fcntl::AT_FDCWD, setup.ptmx.as_c_str());
    let _ = mount(
        Some(c"tmpfs"),
        setup.devshm_dir.as_c_str(),
        Some(c"tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some(c"mode=1777"),
    );

    if let Some((source, target)) = &setup.resolv {
        if !read_only {
            let _ = nix::unistd::mkdir(setup.etc_dir.as_c_str(), Mode::from_bits_truncate(0o755));
            if open(
                target.as_c_str(),
                OFlag::O_CREAT | OFlag::O_WRONLY,
                Mode::from_bits_truncate(0o644),
            )
            .is_err()
            {
                report(report_fd, b'U', "create /etc/resolv.conf");
            }
        }
        let target_exists = !read_only
            || nix::unistd::access(target.as_c_str(), nix::unistd::AccessFlags::F_OK).is_ok();
        if target_exists
            && mount(
                Some(source.as_c_str()),
                target.as_c_str(),
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            )
            .is_err()
        {
            report(report_fd, b'U', "bind /etc/resolv.conf");
        }
    }

    // Apply user bind mounts / named volumes before sealing the rootfs read-only
    // so mount-point creation succeeds even under read-only profiles.
    if let Err(step) = crate::volume_spec::mount_and_seal_binds(&setup.binds) {
        report(report_fd, b'F', step);
    }
    if let Err(step) = crate::device_spec::mount_and_seal_devices(&setup.devices) {
        report(report_fd, b'F', step);
    }

    // A read-only profile gets the image bind-mounted read-only. Sealing happens
    // last: creating the mount points and the resolv.conf target above needs a
    // writable bind. Submounts (tmpfs, proc, dev) are unaffected.
    if let Some(layer) = &child_layer
        && let Err(step) = layer.seal_read_only()
    {
        report(report_fd, b'F', step);
    }

    // Enter the image. Everything below, including the command, runs inside it.
    if let Err(step) = kernel_rs::chroot_chdir(setup.rootfs.as_c_str()) {
        report(report_fd, b'U', step);
    }

    let child = match unsafe { libc::fork() } {
        -1 => report(report_fd, b'F', "fork command"),
        0 => run_command(report_fd, ctx),
        pid => pid,
    };

    COMMAND_PID.store(child, Ordering::SeqCst);

    // A PID-1 process without a handler ignores these signals, so without these
    // handlers `kill <phantom>` would never reach the command.
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT] {
        // SAFETY: installing a handler that only calls kill(2).
        unsafe { libc::signal(sig, forward_to_command as *const () as libc::sighandler_t) };
    }

    // The command child inherited the write end and keeps it until exec; ours
    // must be closed now or the CLI would block reading the pipe.
    let _ = nix::unistd::close(report_fd);

    let code = wait_for_parent(child);
    kernel_rs::exit_raw(code)
}

/// Write a decimal errno value into a stack buffer without heap allocation.
fn write_errno(fd: RawFd, errno: i32) {
    let mut buf = [0u8; 16];
    let mut n = if errno < 0 {
        errno.unsigned_abs()
    } else {
        errno as u32
    };
    let mut i = buf.len();
    if n == 0 {
        i -= 1;
        buf[i] = b'0';
    } else {
        while n > 0 && i > 0 {
            i -= 1;
            buf[i] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    if errno < 0 && i > 0 {
        i -= 1;
        buf[i] = b'-';
    }
    write_raw(fd, &buf[i..]);
}

/// Body of the command child: the security stack, then `execve`.
fn run_command(report_fd: RawFd, ctx: &SandboxCtx<'_>) -> ! {
    // Restore SIGPIPE to SIG_DFL before seccomp/exec (Rust's runtime sets
    // SIG_IGN, which otherwise survives fork/exec and breaks shell pipelines).
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

    let command = ctx.command;
    let policy = ctx.spec.policy;
    let last_cap = ctx.last_cap;

    if let Err(step) = apply_child_landlock(policy.file_write) {
        write_raw(report_fd, b"Flandlock: ");
        write_raw(report_fd, step.as_bytes());
        kernel_rs::exit_raw(SETUP_FAILED);
    }
    // Under `--root` (no user namespace), explicitly clear host supplementary
    // groups and drop GID/UID to the resolved image USER before dropping
    // CAP_SETGID/CAP_SETUID.
    if ctx.spec.privileged_root {
        if nix::unistd::setgroups(&[]).is_err() {
            fatal(report_fd, "setgroups");
        }
        if nix::unistd::setgid(nix::unistd::Gid::from_raw(ctx.spec.inside_gid)).is_err() {
            fatal(report_fd, "setgid");
        }
        if nix::unistd::setuid(nix::unistd::Uid::from_raw(ctx.spec.inside_uid)).is_err() {
            fatal(report_fd, "setuid");
        }
    }
    if let Some(ref wd) = command.workdir
        && nix::unistd::chdir(wd.as_c_str()).is_err()
    {
        fatal(report_fd, "chdir workdir");
    }
    if let Err(step) = drop_child_capabilities_except(last_cap, ctx.spec.cap_add_mask) {
        fatal(report_fd, step);
    }

    if seccomp_rs::apply_profile(policy.seccomp).is_err() {
        write_raw(report_fd, b"Fseccomp failed for profile: ");
        write_raw(report_fd, policy.seccomp.as_bytes());
        kernel_rs::exit_raw(SETUP_FAILED);
    }

    // SAFETY: execve(2) with argv/envp built before the fork; it only returns on
    // failure, and the CLOEXEC report pipe is closed by a successful exec.
    unsafe {
        libc::execvpe(
            command.argv[0].as_ptr(),
            command.argv_ptrs.as_ptr(),
            command.envp_ptrs.as_ptr(),
        );
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        write_raw(report_fd, b"Fexec failed: ");
        write_raw(report_fd, command.argv[0].as_bytes());
        write_raw(report_fd, b" (errno ");
        write_errno(report_fd, errno);
        write_raw(report_fd, b")");
        libc::_exit(SETUP_FAILED);
    }
}

/// Build a NUL-terminated array of `char *` for `execve(2)`.
fn null_terminated(args: &[CString]) -> Vec<*const libc::c_char> {
    let mut ptrs: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    ptrs
}

/// Install the signal handlers that forward to the reaper.
///
/// Terminal-generated signals already reach the command through the process
/// group; this covers `kill <phantom-pid>` and service managers that signal
/// only the direct child.
const FORWARDED_SIGNALS: [libc::c_int; 4] =
    [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT];
static PREV_SIGNAL_HANDLERS: [std::sync::atomic::AtomicUsize; 4] = [
    std::sync::atomic::AtomicUsize::new(libc::SIG_DFL),
    std::sync::atomic::AtomicUsize::new(libc::SIG_DFL),
    std::sync::atomic::AtomicUsize::new(libc::SIG_DFL),
    std::sync::atomic::AtomicUsize::new(libc::SIG_DFL),
];

fn forward_signals_to(reaper: libc::pid_t) {
    REAPER_PID.store(reaper, Ordering::SeqCst);
    for (slot, &sig) in PREV_SIGNAL_HANDLERS.iter().zip(FORWARDED_SIGNALS.iter()) {
        // SAFETY: installing a handler that only calls kill(2) and saving the
        // previous disposition so `clear_signal_forwarding` can restore it.
        let prev =
            unsafe { libc::signal(sig, forward_to_reaper as *const () as libc::sighandler_t) };
        slot.store(prev, Ordering::SeqCst);
    }
}

/// Forget the reaper and restore the previous signal handlers so late signals
/// do not hit a recycled pid or get swallowed.
fn clear_signal_forwarding() {
    REAPER_PID.store(0, Ordering::SeqCst);
    for (slot, &sig) in PREV_SIGNAL_HANDLERS.iter().zip(FORWARDED_SIGNALS.iter()) {
        let prev = slot.swap(libc::SIG_DFL, Ordering::SeqCst);
        if prev != libc::SIG_ERR {
            // SAFETY: restoring the handler previously returned by signal(2).
            unsafe { libc::signal(sig, prev) };
        }
    }
}

/// Write the resolv.conf that an image with network access gets bound over.
pub(crate) fn write_resolv_conf(path: &Path) -> Result<()> {
    std::fs::write(path, "nameserver 8.8.8.8\nnameserver 1.1.1.1\n")?;
    Ok(())
}
