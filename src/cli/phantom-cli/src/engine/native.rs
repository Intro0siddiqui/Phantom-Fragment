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
    ChildPolicy, apply_child_landlock, drop_child_capabilities, write_proc_file,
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

/// `prctl(2)` option that is not exported for linux-gnu by `libc`.
const PR_SET_PDEATHSIG: libc::c_int = 1;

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
    if pid > 0 {
        if let Ok(signal) = nix::sys::signal::Signal::try_from(sig) {
            let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), signal);
        }
    }
}

extern "C" fn forward_to_command(sig: libc::c_int) {
    let pid = COMMAND_PID.load(Ordering::Relaxed);
    if pid > 0 {
        // SAFETY: kill(2) is async-signal-safe.
        unsafe {
            libc::kill(pid, sig);
        }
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

        // `execve(2)` wants an array of pointers, not an array of `CString`
        // (which is a fat pointer).
        Ok(Self {
            argv_ptrs: null_terminated(&argv),
            envp_ptrs: null_terminated(&envp),
            argv,
            _envp: envp,
        })
    }
}

/// Run `spec` in a fresh sandbox and return the command's exit code.
pub(crate) fn execute(spec: &NativeSpec) -> std::result::Result<i32, NativeFailure> {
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

    let command = Command::new(spec)?;

    let (read_pipe, write_pipe) =
        std::io::pipe().map_err(|e| NativeFailure::Fatal(format!("pipe failed: {}", e)))?;
    let write_fd = write_pipe.as_raw_fd();

    // Capture CLI PID before fork so the sandbox child can verify its parent
    // after installing PR_SET_PDEATHSIG.
    // SAFETY: getpid(2) is always safe.
    let cli_pid = unsafe { libc::getpid() };

    let child = match unsafe { libc::fork() } {
        -1 => {
            return Err(NativeFailure::Fatal(format!(
                "fork failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        0 => run_sandbox(
            cli_pid,
            write_fd,
            setup,
            child_layer,
            uid_map,
            gid_map,
            &SandboxCtx {
                command: &command,
                spec,
                last_cap,
            },
        ),
        pid => pid,
    };

    forward_signals_to(child);

    // Closing our copy of the write end is required for EOF detection.
    drop(write_pipe);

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

/// Translate a wait status to a shell-style exit code.
fn exit_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        SETUP_FAILED
    }
}

/// Wait for `pid` from the parent using `nix`, retrying on `EINTR`.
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

/// Wait for `pid`, retrying on `EINTR`.
fn wait_for(pid: libc::pid_t) -> libc::c_int {
    let mut status = 0;
    loop {
        // SAFETY: waitpid writes into `status` for the given pid.
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r == pid {
            return status;
        }
        if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return -1;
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
    // SAFETY: _exit(2) does not run atexit handlers or flush shared buffers.
    unsafe { libc::_exit(SETUP_FAILED) };
}

/// Report a fatal (non-fallback) failure and exit.
fn fatal(fd: RawFd, msg: &str) -> ! {
    write_raw(fd, &[b'F']);
    write_raw(fd, msg.as_bytes());
    // SAFETY: _exit(2) does not run atexit handlers or flush shared buffers.
    unsafe { libc::_exit(SETUP_FAILED) };
}

/// Values both fork children need, bundled to keep the fork entry points from
/// growing an argument per setup step.
struct SandboxCtx<'a> {
    command: &'a Command,
    spec: &'a NativeSpec,
    last_cap: libc::c_int,
}

/// Body of the sandbox child: namespaces, maps, then fork the reaper.
///
/// This process stays in the host PID namespace; its child is PID 1 of the new
/// one. It waits for that child and mirrors its status.
fn run_sandbox(
    cli_pid: libc::pid_t,
    report_fd: RawFd,
    setup: RootSetup,
    child_layer: Option<ChildLayer>,
    uid_map: CString,
    gid_map: CString,
    ctx: &SandboxCtx<'_>,
) -> ! {
    // Die if the CLI exits unexpectedly. Checking getppid() immediately after
    // prctl closes the race where the CLI exits before PR_SET_PDEATHSIG is set.
    // SAFETY: prctl(2) and getppid(2) are async-signal-safe.
    unsafe {
        libc::prctl(PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        if libc::getppid() != cli_pid {
            libc::_exit(SETUP_FAILED);
        }
    }

    let mut flags = libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS;
    if !ctx.spec.network {
        flags |= libc::CLONE_NEWNET;
    }

    // SAFETY: unshare(2) with a flag mask.
    if unsafe { libc::unshare(flags) } != 0 {
        report(report_fd, b'U', "unshare");
    }

    // Supplementary groups inherited from the host cannot be cleared here:
    // `setgroups(2)` is only allowed once `gid_map` exists, and an unprivileged
    // `gid_map` write requires `setgroups=deny`, which permanently blocks
    // `setgroups(2)`. They stay in the group list but none of them is mapped in
    // the new namespace, so they appear as the overflow gid (65534) and grant
    // nothing on the host. This matches the warm mother's behaviour.
    if let Err(e) = write_proc_file("/proc/self/setgroups", b"deny") {
        if e.kind() != std::io::ErrorKind::NotFound {
            report(report_fd, b'U', "write /proc/self/setgroups");
        }
    }
    if write_proc_file("/proc/self/uid_map", uid_map.as_bytes()).is_err() {
        report(report_fd, b'U', "write /proc/self/uid_map");
    }
    if write_proc_file("/proc/self/gid_map", gid_map.as_bytes()).is_err() {
        report(report_fd, b'U', "write /proc/self/gid_map");
    }

    // Make all mounts private so they do not propagate to the host.
    // SAFETY: mount(2) with a static target and no source or data.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_PRIVATE | libc::MS_REC,
            std::ptr::null(),
        )
    } != 0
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
    // SAFETY: closing our copy of the report pipe.
    unsafe { libc::close(report_fd) };

    let status = wait_for(reaper);
    // SAFETY: _exit(2) does not run atexit handlers or flush shared buffers.
    unsafe { libc::_exit(exit_code(status)) }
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
    // SAFETY: prctl with PR_SET_PDEATHSIG takes a signal number as arg2.
    unsafe { libc::prctl(PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) };

    // The layer comes first: everything below writes into the fragment's own
    // upper, not into the shared image. A failure is fatal on purpose; falling
    // back would run the command against the image itself.
    if let Some(layer) = &child_layer {
        // SAFETY: inside the user+mount namespaces, with CAP_SYS_ADMIN.
        if let Err(step) = unsafe { layer.mount_child() } {
            report(report_fd, b'F', step);
        }
    }

    let read_only =
        !ctx.spec.policy.file_write || ctx.spec.layer.as_ref().is_some_and(|l| l.read_only);

    // Mount points must exist before the mounts. `mkdir` only, no allocation:
    // this process was forked from a multi-threaded runtime. Skip on read-only
    // roots so we never mutate the shared lower image.
    // SAFETY: mkdir(2) with C strings; EEXIST is the normal case.
    if !read_only {
        unsafe {
            for dir in [
                &setup.proc_dir,
                &setup.tmp_dir,
                &setup.run_dir,
                &setup.vartmp_dir,
                &setup.dev_dir,
            ] {
                libc::mkdir(dir.as_ptr(), 0o755);
            }
        }
    }

    // SAFETY: mount(2) calls with C strings built before the fork. A failure
    // here means the host cannot give us a usable /proc or writable /tmp, which
    // is what bubblewrap is a fallback for.
    unsafe {
        if libc::mount(
            c"tmpfs".as_ptr(),
            setup.dev_dir.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID,
            c"mode=0755".as_ptr().cast(),
        ) != 0
        {
            report(report_fd, b'U', "mount /dev");
        }
        // The tmpfs hides the image's /dev, so its subdirectories have to be
        // recreated on the new filesystem.
        libc::mkdir(setup.devpts_dir.as_ptr(), 0o755);
        libc::mkdir(setup.devshm_dir.as_ptr(), 0o755);
        if libc::mount(
            c"tmpfs".as_ptr(),
            setup.tmp_dir.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            c"mode=1777".as_ptr().cast(),
        ) != 0
        {
            report(report_fd, b'U', "mount /tmp");
        }
        // Runtime directories stay writable even when the root is read-only.
        // They are per-fragment either way, so nothing here can leak.
        for dir in [&setup.run_dir, &setup.vartmp_dir] {
            let _ = libc::mount(
                c"tmpfs".as_ptr(),
                dir.as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV,
                c"mode=1777".as_ptr().cast(),
            );
        }
        // procfs can only be mounted from the PID namespace that will own it,
        // which is why this happens here and not before the fork.
        if libc::mount(
            c"proc".as_ptr(),
            setup.proc_dir.as_ptr(),
            c"proc".as_ptr(),
            0,
            std::ptr::null(),
        ) != 0
        {
            report(report_fd, b'U', "mount /proc");
        }
    }

    for (source, target) in &setup.dev_targets {
        // Create the target inode on the fresh tmpfs, then bind the host node
        // over it. The host path is still reachable: the root switch is below.
        // SAFETY: open(2) with a valid C string.
        let created = unsafe { libc::open(target.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o600) };
        if created >= 0 {
            unsafe { libc::close(created) };
        }
        // SAFETY: mount(2) with a valid source and target.
        if unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        } != 0
        {
            report(report_fd, b'U', "bind /dev node");
        }
    }

    // A fresh devpts instance keeps the host's terminals out of the image. The
    // kernel refuses `newinstance` on some configurations; binding the host's
    // /dev/pts read-only is the weaker fallback the design document calls for.
    // SAFETY: mount(2) with static strings.
    let devpts = unsafe {
        libc::mount(
            c"devpts".as_ptr(),
            setup.devpts_dir.as_ptr(),
            c"devpts".as_ptr(),
            0,
            c"newinstance,ptmxmode=0666,mode=0620".as_ptr().cast(),
        )
    };
    if devpts != 0 {
        // SAFETY: mount(2) with a static source and a valid target.
        if unsafe {
            libc::mount(
                c"/dev/pts".as_ptr(),
                setup.devpts_dir.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_RDONLY,
                std::ptr::null(),
            )
        } != 0
        {
            report(report_fd, b'U', "bind /dev/pts");
        }
    }

    // SAFETY: unlink(2), symlink(2) and mount(2) with valid C strings.
    unsafe {
        libc::unlink(setup.ptmx.as_ptr());
        libc::symlink(c"pts/ptmx".as_ptr(), setup.ptmx.as_ptr());
        let _ = libc::mount(
            c"tmpfs".as_ptr(),
            setup.devshm_dir.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            c"mode=1777".as_ptr().cast(),
        );
    }

    if let Some((source, target)) = &setup.resolv {
        // SAFETY: mkdir(2), open(2), access(2), and mount(2) with valid C strings; EEXIST is normal.
        // Skip creation on read-only roots so we never mutate the shared lower image.
        unsafe {
            if !read_only {
                libc::mkdir(setup.etc_dir.as_ptr(), 0o755);
                let created = libc::open(target.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o644);
                if created < 0 {
                    report(report_fd, b'U', "create /etc/resolv.conf");
                }
                libc::close(created);
            }
            if !read_only || libc::access(target.as_ptr(), libc::F_OK) == 0 {
                if libc::mount(
                    source.as_ptr(),
                    target.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                ) != 0
                {
                    report(report_fd, b'U', "bind /etc/resolv.conf");
                }
            }
        }
    }

    // A read-only profile gets the image bind-mounted read-only. Sealing happens
    // last: creating the mount points and the resolv.conf target above needs a
    // writable bind. Submounts (tmpfs, proc, dev) are unaffected.
    if let Some(layer) = &child_layer {
        // SAFETY: remounts the bind mount created earlier.
        if let Err(step) = unsafe { layer.seal_read_only() } {
            report(report_fd, b'F', step);
        }
    }

    // Enter the image. Everything below, including the command, runs inside it.
    // SAFETY: chroot(2) and chdir(2) with valid C strings.
    unsafe {
        if libc::chroot(setup.rootfs.as_ptr()) != 0 {
            report(report_fd, b'U', "chroot");
        }
        if libc::chdir(c"/".as_ptr()) != 0 {
            report(report_fd, b'U', "chdir /");
        }
    }

    let child = match unsafe { libc::fork() } {
        -1 => report(report_fd, b'F', "fork command"),
        0 => run_command(report_fd, ctx.command, ctx.spec.policy, ctx.last_cap),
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
    // SAFETY: closing our copy of the report pipe.
    unsafe { libc::close(report_fd) };

    let status = wait_for(child);
    // SAFETY: _exit(2) does not run atexit handlers or flush shared buffers.
    unsafe { libc::_exit(exit_code(status)) }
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
fn run_command(
    report_fd: RawFd,
    command: &Command,
    policy: ChildPolicy,
    last_cap: libc::c_int,
) -> ! {
    if let Err(step) = apply_child_landlock(policy.file_write) {
        write_raw(report_fd, b"Flandlock: ");
        write_raw(report_fd, step.as_bytes());
        // SAFETY: _exit(2) does not run atexit handlers or flush shared buffers.
        unsafe { libc::_exit(SETUP_FAILED) };
    }
    if let Err(step) = drop_child_capabilities(last_cap) {
        fatal(report_fd, step);
    }

    if seccomp_rs::apply_profile(policy.seccomp).is_err() {
        write_raw(report_fd, b"Fseccomp failed for profile: ");
        write_raw(report_fd, policy.seccomp.as_bytes());
        // SAFETY: _exit(2) does not run atexit handlers or flush shared buffers.
        unsafe { libc::_exit(SETUP_FAILED) };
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
