//! Minimal rootless sandbox for `RUN` instructions.
//!
//! Replaces the external `bwrap` binary with the kernel primitives the native
//! engine uses: user, mount, PID, IPC and UTS namespaces, a fresh `/dev`,
//! `/proc` and `/tmp`, the build rootfs as `/`, and a read-only bind of the
//! host's resolver configuration. The network namespace is shared so build
//! steps can download packages.

use anyhow::{Context, Result};
use nix::fcntl::{OFlag, open};
use nix::mount::{MsFlags, mount};
use nix::sched::{CloneFlags, unshare};
use nix::sys::stat::Mode;
use nix::unistd::{chdir, chroot, getgid, getpid, getppid, getuid, mkdir, symlinkat, unlink};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Host device nodes exposed inside the sandbox's fresh `/dev`.
const DEV_BINDS: [&str; 6] = [
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
];

/// Exit code used when the sandbox cannot be set up.
const SETUP_FAILED: i32 = 125;

fn cstring(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("path contains a NUL byte: {}", path.display()))
}

/// Paths and credentials prepared before `fork`: the child of a fork in a
/// multithreaded process must not allocate.
struct Setup {
    rootfs: CString,
    workdir: CString,
    proc_dir: CString,
    tmp_dir: CString,
    dev_dir: CString,
    devpts_dir: CString,
    devshm_dir: CString,
    ptmx: CString,
    dev_targets: Vec<(CString, CString)>,
    dev_links: Vec<(&'static CStr, CString)>,
    resolv_source: Option<CString>,
    resolv_target: CString,
    uid_map: Vec<u8>,
    gid_map: Vec<u8>,
}

/// `execve(2)`-ready command and environment.
struct ExecData {
    path: CString,
    _argv: Vec<CString>,
    _envp: Vec<CString>,
    argv_ptrs: Vec<*const nix::libc::c_char>,
    envp_ptrs: Vec<*const nix::libc::c_char>,
}

/// Run `argv` inside `rootfs` and return its exit code.
///
/// `environment` is overlaid on the inherited host environment, matching the
/// previous bubblewrap-based path.
pub(crate) fn run(
    rootfs: &Path,
    workdir: &Path,
    argv: &[String],
    environment: &HashMap<String, String>,
) -> Result<i32> {
    if argv.is_empty() {
        anyhow::bail!("RUN command cannot be empty");
    }

    let setup = build_setup(rootfs, workdir)?;
    let exec = build_exec(rootfs, argv, environment)?;

    let (mut read_end, write_end) = std::io::pipe().context("create sandbox report pipe")?;
    let read_fd = read_end.as_raw_fd();
    let write_fd = write_end.as_raw_fd();
    let parent_pid = getpid().as_raw();

    // SAFETY: the child only calls async-signal-safe syscalls and uses data
    // allocated before the fork.
    let child = unsafe { nix::libc::fork() };
    match child {
        -1 => {
            anyhow::bail!(
                "fork build sandbox failed: {}",
                std::io::Error::last_os_error()
            );
        }
        0 => child_main(parent_pid, read_fd, write_fd, &setup, &exec),
        pid => {
            drop(write_end);

            use std::io::Read;
            let mut message = Vec::new();
            read_end
                .read_to_end(&mut message)
                .context("read build sandbox status")?;

            let code = wait_for(pid);
            if !message.is_empty() {
                anyhow::bail!(
                    "build sandbox setup failed: {}",
                    String::from_utf8_lossy(&message).trim()
                );
            }
            Ok(code)
        }
    }
}

fn build_setup(rootfs: &Path, workdir: &Path) -> Result<Setup> {
    let workdir_abs = if workdir.is_absolute() {
        workdir.to_path_buf()
    } else {
        Path::new("/").join(workdir)
    };

    // Mount points must exist below the rootfs before the mounts happen.
    for dir in ["proc", "tmp", "dev", "dev/pts", "dev/shm", "etc"] {
        std::fs::create_dir_all(rootfs.join(dir))
            .with_context(|| format!("create build mount point /{dir}"))?;
    }

    let host_resolv = Path::new("/etc/resolv.conf");
    let resolv_target_path = rootfs.join("etc/resolv.conf");
    let resolv_source = if host_resolv.exists() {
        if !resolv_target_path.exists() {
            std::fs::File::create(&resolv_target_path)
                .context("create /etc/resolv.conf mount point")?;
        }
        Some(cstring(host_resolv)?)
    } else {
        None
    };

    let mut dev_targets = Vec::new();
    for source in DEV_BINDS {
        let source_path = Path::new(source);
        if !source_path.exists() {
            continue;
        }
        let name = source_path
            .file_name()
            .context("device path has no file name")?;
        dev_targets.push((
            CString::new(source).context("device path contains a NUL byte")?,
            cstring(&rootfs.join("dev").join(name))?,
        ));
    }

    let dev_links = [
        (c"/proc/self/fd", "dev/fd"),
        (c"/proc/self/fd/0", "dev/stdin"),
        (c"/proc/self/fd/1", "dev/stdout"),
        (c"/proc/self/fd/2", "dev/stderr"),
    ]
    .into_iter()
    .map(|(target, rel)| Ok((target, cstring(&rootfs.join(rel))?)))
    .collect::<Result<Vec<_>>>()?;

    Ok(Setup {
        rootfs: cstring(rootfs)?,
        workdir: cstring(&workdir_abs)?,
        proc_dir: cstring(&rootfs.join("proc"))?,
        tmp_dir: cstring(&rootfs.join("tmp"))?,
        dev_dir: cstring(&rootfs.join("dev"))?,
        devpts_dir: cstring(&rootfs.join("dev/pts"))?,
        devshm_dir: cstring(&rootfs.join("dev/shm"))?,
        ptmx: cstring(&rootfs.join("dev/ptmx"))?,
        dev_targets,
        dev_links,
        resolv_source,
        resolv_target: cstring(&resolv_target_path)?,
        uid_map: format!("0 {} 1", getuid().as_raw()).into_bytes(),
        gid_map: format!("0 {} 1", getgid().as_raw()).into_bytes(),
    })
}

fn build_exec(
    rootfs: &Path,
    argv: &[String],
    environment: &HashMap<String, String>,
) -> Result<ExecData> {
    let mut env: Vec<(String, String)> = std::env::vars().collect();
    for (key, value) in environment {
        if let Some(existing) = env.iter_mut().find(|(k, _)| k == key) {
            existing.1 = value.clone();
        } else {
            env.push((key.clone(), value.clone()));
        }
    }

    let exec_path = resolve_executable(rootfs, &argv[0], &env);
    let path = CString::new(exec_path).context("executable path contains a NUL byte")?;

    let argv_cstrings = argv
        .iter()
        .map(|arg| CString::new(arg.as_str()))
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("RUN command contains a NUL byte")?;
    let envp = env
        .iter()
        .map(|(key, value)| CString::new(format!("{key}={value}")))
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("environment contains a NUL byte")?;

    let argv_ptrs = null_terminated(&argv_cstrings);
    let envp_ptrs = null_terminated(&envp);

    Ok(ExecData {
        path,
        _argv: argv_cstrings,
        _envp: envp,
        argv_ptrs,
        envp_ptrs,
    })
}

fn null_terminated(items: &[CString]) -> Vec<*const nix::libc::c_char> {
    items
        .iter()
        .map(|item| item.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect()
}

/// Resolve a bare program name against `PATH` inside the build rootfs so the
/// child can `execve` an absolute path without allocating after `fork`.
fn resolve_executable(rootfs: &Path, program: &str, env: &[(String, String)]) -> String {
    if program.contains('/') {
        return program.to_string();
    }

    let path_var = env
        .iter()
        .find(|(key, _)| key == "PATH")
        .map(|(_, value)| value.as_str())
        .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");

    for dir in path_var.split(':') {
        if !dir.starts_with('/') {
            continue;
        }
        let candidate_host = rootfs.join(dir.trim_start_matches('/')).join(program);
        let Ok(meta) = std::fs::symlink_metadata(&candidate_host) else {
            continue;
        };
        use std::os::unix::fs::PermissionsExt;
        let is_executable = meta.file_type().is_file() || meta.file_type().is_symlink();
        if is_executable && meta.permissions().mode() & 0o111 != 0 {
            return PathBuf::from(dir)
                .join(program)
                .to_string_lossy()
                .into_owned();
        }
    }

    // Let execve report the failure with the original name.
    program.to_string()
}

fn raw_write(fd: RawFd, bytes: &[u8]) {
    let mut offset = 0;
    while offset < bytes.len() {
        // SAFETY: writing to the pipe fd inherited from the parent.
        let rc =
            unsafe { nix::libc::write(fd, bytes[offset..].as_ptr().cast(), bytes.len() - offset) };
        if rc < 0 {
            if nix::errno::Errno::last() == nix::errno::Errno::EINTR {
                continue;
            }
            break;
        }
        if rc == 0 {
            break;
        }
        offset += rc as usize;
    }
}

fn fail(fd: RawFd, step: &str) -> ! {
    raw_write(fd, step.as_bytes());
    // SAFETY: `_exit(2)` is async-signal-safe and never unwinds.
    unsafe { nix::libc::_exit(SETUP_FAILED) }
}

fn write_proc_file(
    path: &CStr,
    data: &[u8],
    report_fd: RawFd,
    step: &'static str,
    missing_ok: bool,
) {
    let fd = match open(path, OFlag::O_WRONLY | OFlag::O_CLOEXEC, Mode::empty()) {
        Ok(fd) => fd,
        Err(nix::errno::Errno::ENOENT) if missing_ok => return,
        Err(_) => fail(report_fd, step),
    };
    let mut written = 0;
    while written < data.len() {
        match nix::unistd::write(&fd, &data[written..]) {
            Ok(0) => fail(report_fd, step),
            Ok(n) => written += n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => fail(report_fd, step),
        }
    }
}

fn child_main(
    parent_pid: i32,
    read_fd: RawFd,
    write_fd: RawFd,
    setup: &Setup,
    exec: &ExecData,
) -> ! {
    let _ = nix::sys::prctl::set_pdeathsig(nix::sys::signal::Signal::SIGKILL);
    if getppid().as_raw() != parent_pid {
        fail(write_fd, "parent exited");
    }
    // SAFETY: closing the pipe end we do not use is async-signal-safe.
    unsafe { nix::libc::close(read_fd) };

    let flags = CloneFlags::CLONE_NEWUSER
        | CloneFlags::CLONE_NEWNS
        | CloneFlags::CLONE_NEWPID
        | CloneFlags::CLONE_NEWIPC
        | CloneFlags::CLONE_NEWUTS;
    if unshare(flags).is_err() {
        fail(write_fd, "unshare namespaces");
    }

    write_proc_file(
        c"/proc/self/setgroups",
        b"deny",
        write_fd,
        "write setgroups",
        true,
    );
    write_proc_file(
        c"/proc/self/uid_map",
        &setup.uid_map,
        write_fd,
        "write uid_map",
        false,
    );
    write_proc_file(
        c"/proc/self/gid_map",
        &setup.gid_map,
        write_fd,
        "write gid_map",
        false,
    );

    if mount(
        None::<&str>,
        c"/",
        None::<&str>,
        MsFlags::MS_PRIVATE | MsFlags::MS_REC,
        None::<&str>,
    )
    .is_err()
    {
        fail(write_fd, "make mounts private");
    }

    // SAFETY: forking the PID-1 reaper after unsharing CLONE_NEWPID.
    let reaper = unsafe { nix::libc::fork() };
    match reaper {
        -1 => fail(write_fd, "fork reaper"),
        0 => reaper_main(write_fd, setup, exec),
        pid => {
            // The intermediate child stays in the host PID namespace and
            // mirrors the exit status of the PID-1 reaper.
            // SAFETY: async-signal-safe close and _exit.
            unsafe {
                nix::libc::close(write_fd);
            }
            let code = wait_for(pid);
            // SAFETY: async-signal-safe _exit.
            unsafe { nix::libc::_exit(code) };
        }
    }
}

fn reaper_main(report_fd: RawFd, setup: &Setup, exec: &ExecData) -> ! {
    let _ = nix::sys::prctl::set_pdeathsig(nix::sys::signal::Signal::SIGKILL);

    // /dev: fresh tmpfs with the standard device nodes.
    if mount(
        Some(c"tmpfs"),
        setup.dev_dir.as_c_str(),
        Some(c"tmpfs"),
        MsFlags::MS_NOSUID,
        Some(c"mode=0755"),
    )
    .is_err()
    {
        fail(report_fd, "mount /dev");
    }
    let _ = mkdir(setup.devpts_dir.as_c_str(), Mode::from_bits_truncate(0o755));
    let _ = mkdir(setup.devshm_dir.as_c_str(), Mode::from_bits_truncate(0o755));

    for (source, target) in &setup.dev_targets {
        let _ = open(
            target.as_c_str(),
            OFlag::O_CREAT | OFlag::O_WRONLY,
            Mode::from_bits_truncate(0o600),
        );
        if mount(
            Some(source.as_c_str()),
            target.as_c_str(),
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .is_err()
        {
            fail(report_fd, "bind /dev node");
        }
    }

    // A fresh devpts keeps the host's terminals out of the build; bind the
    // host's /dev/pts read-only if newinstance is refused.
    if mount(
        Some(c"devpts"),
        setup.devpts_dir.as_c_str(),
        Some(c"devpts"),
        MsFlags::empty(),
        Some(c"newinstance,ptmxmode=0666,mode=0620"),
    )
    .is_err()
        && mount(
            Some(c"/dev/pts"),
            setup.devpts_dir.as_c_str(),
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_RDONLY,
            None::<&str>,
        )
        .is_err()
    {
        fail(report_fd, "mount /dev/pts");
    }
    let _ = unlink(setup.ptmx.as_c_str());
    let _ = symlinkat(c"pts/ptmx", nix::fcntl::AT_FDCWD, setup.ptmx.as_c_str());
    for (target, link) in &setup.dev_links {
        let _ = symlinkat(*target, nix::fcntl::AT_FDCWD, link.as_c_str());
    }

    if mount(
        Some(c"tmpfs"),
        setup.devshm_dir.as_c_str(),
        Some(c"tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some(c"mode=1777"),
    )
    .is_err()
    {
        fail(report_fd, "mount /dev/shm");
    }

    if mount(
        Some(c"tmpfs"),
        setup.tmp_dir.as_c_str(),
        Some(c"tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some(c"mode=1777"),
    )
    .is_err()
    {
        fail(report_fd, "mount /tmp");
    }

    if mount(
        Some(c"proc"),
        setup.proc_dir.as_c_str(),
        Some(c"proc"),
        MsFlags::empty(),
        None::<&str>,
    )
    .is_err()
    {
        fail(report_fd, "mount /proc");
    }

    if let Some(source) = &setup.resolv_source {
        if mount(
            Some(source.as_c_str()),
            setup.resolv_target.as_c_str(),
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .is_err()
        {
            fail(report_fd, "bind /etc/resolv.conf");
        }
        // Best effort: the bound file is owned by host root, which the
        // sandbox's mapped root cannot write anyway.
        let _ = mount(
            None::<&str>,
            setup.resolv_target.as_c_str(),
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
            None::<&str>,
        );
    }

    if chroot(setup.rootfs.as_c_str()).is_err() {
        fail(report_fd, "chroot");
    }
    if chdir(setup.workdir.as_c_str()).is_err() {
        fail(report_fd, "chdir workdir");
    }

    // SAFETY: `exec.path` and the pointer arrays were built before `fork` and
    // outlive this call.
    unsafe {
        nix::libc::execve(
            exec.path.as_ptr(),
            exec.argv_ptrs.as_ptr(),
            exec.envp_ptrs.as_ptr(),
        );
    }
    fail(report_fd, "execve");
}

/// Wait for `pid` and translate its wait status into an exit code.
fn wait_for(pid: i32) -> i32 {
    loop {
        let mut status = 0;
        // SAFETY: waitpid writes into the local `status`.
        let rc = unsafe { nix::libc::waitpid(pid, &mut status, 0) };
        if rc < 0 {
            if nix::errno::Errno::last() == nix::errno::Errno::EINTR {
                continue;
            }
            return SETUP_FAILED;
        }
        if nix::libc::WIFEXITED(status) {
            return nix::libc::WEXITSTATUS(status);
        }
        if nix::libc::WIFSIGNALED(status) {
            return 128 + nix::libc::WTERMSIG(status);
        }
    }
}
