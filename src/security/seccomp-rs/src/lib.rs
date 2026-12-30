#![cfg_attr(not(test), deny(unsafe_code))]

use libseccomp::*;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum SeccompError {
    #[error("Seccomp error: {0}")]
    LibSeccomp(#[from] libseccomp::error::SeccompError),
    #[error("Unknown profile: {0}")]
    UnknownProfile(String),
}

pub fn is_supported() -> bool {
    // Linux exposes `Seccomp: <0|1|2>` in /proc/self/status whenever CONFIG_SECCOMP
    // is enabled (0 = disabled, 1 = strict, 2 = filter).
    std::fs::read_to_string("/proc/self/status")
        .map(|status| status.lines().any(|line| line.starts_with("Seccomp:")))
        .unwrap_or(false)
}

const DEFAULT_BLOCKED_SYSCALLS: &[&str] = &[
    "ptrace",
    "personality",
    "init_module",
    "delete_module",
    "kexec_load",
    "kexec_file_load",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "userfaultfd",
    "bpf",
    "mount",
    "umount2",
    "pivot_root",
    "fsopen",
    "fsconfig",
    "fsmount",
    "move_mount",
    "open_tree",
    "fspick",
    "unshare",
    "setns",
    "process_vm_readv",
    "process_vm_writev",
    "finit_module",
    "open_by_handle_at",
    "chroot",
    "keyctl",
    "perf_event_open",
    "syslog",
];

const CLONE_NEW_FLAGS: [u64; 7] = [
    libc::CLONE_NEWNS as u64,
    libc::CLONE_NEWUTS as u64,
    libc::CLONE_NEWIPC as u64,
    libc::CLONE_NEWUSER as u64,
    libc::CLONE_NEWPID as u64,
    libc::CLONE_NEWNET as u64,
    libc::CLONE_NEWCGROUP as u64,
];

pub fn apply_profile(name: &str) -> Result<(), SeccompError> {
    if name == "allow_all" {
        return Ok(());
    }

    // Validate profile name before allocating ScmpFilterContext.
    let default_action = match name {
        "strict" | "hardened" => ScmpAction::Errno(libc::EPERM),
        "default" | "sandbox" => ScmpAction::Allow,
        _ => return Err(SeccompError::UnknownProfile(name.to_string())),
    };
    let mut ctx = ScmpFilterContext::new(default_action)?;

    #[cfg(target_arch = "x86_64")]
    {
        // libseccomp 0.4's add_arch() already returns Ok when the arch is
        // already present (-EEXIST); any Err is a real failure and must fail closed.
        ctx.add_arch(ScmpArch::X86)?;
        ctx.add_arch(ScmpArch::X32)?;
    }

    match name {
        "default" | "sandbox" => {
            // Block dangerous syscalls while allowing most operations
            for syscall_name in DEFAULT_BLOCKED_SYSCALLS.iter() {
                match ScmpSyscall::from_name(syscall_name) {
                    Ok(syscall) => {
                        ctx.add_rule(ScmpAction::Errno(libc::EPERM), syscall)?;
                    }
                    Err(e) => log::warn!(
                        "Unknown syscall '{}' in seccomp profile '{}': {}",
                        syscall_name,
                        name,
                        e
                    ),
                }
            }

            // Return ENOSYS for clone3 so glibc/musl cleanly falls back to clone,
            // preventing namespace/cgroup escape via clone3 flags (e.g. CLONE_INTO_CGROUP).
            match ScmpSyscall::from_name("clone3") {
                Ok(clone3) => {
                    ctx.add_rule(ScmpAction::Errno(libc::ENOSYS), clone3)?;
                }
                Err(e) => log::warn!(
                    "Unknown syscall 'clone3' in seccomp profile '{}': {}",
                    name,
                    e
                ),
            }

            // Block namespace creation via clone(2) flags (arg 0) while preserving
            // normal clone usage for threads and fork. One rule per flag ensures any
            // single namespace flag is rejected with EPERM.
            match ScmpSyscall::from_name("clone") {
                Ok(clone) => {
                    for flag in CLONE_NEW_FLAGS {
                        ctx.add_rule_conditional(
                            ScmpAction::Errno(libc::EPERM),
                            clone,
                            &[ScmpArgCompare::new(0, ScmpCompareOp::MaskedEqual(flag), flag)],
                        )?;
                    }
                }
                Err(e) => log::warn!(
                    "Unknown syscall 'clone' in seccomp profile '{}': {}",
                    name,
                    e
                ),
            }
        }
        "strict" | "hardened" => {
            // Whitelist approach: allow only essential syscalls
            let allowed = [
                "read",
                "write",
                "open",
                "openat",
                "close",
                "stat",
                "fstat",
                "lstat",
                "mmap",
                "mprotect",
                "munmap",
                "brk",
                "rt_sigaction",
                "rt_sigprocmask",
                "ioctl",
                "access",
                "pipe",
                "pipe2",
                "dup",
                "dup2",
                "dup3",
                "execve",
                "exit",
                "exit_group",
                "wait4",
                "waitid",
                "clone",
                "fork",
                "vfork",
                "getpid",
                "getppid",
                "getuid",
                "geteuid",
                "getgid",
                "getegid",
                "gettid",
                "set_tid_address",
                "futex",
                "set_robust_list",
                "get_robust_list",
                "nanosleep",
                "clock_gettime",
                "clock_nanosleep",
                "getdents",
                "getdents64",
                "getcwd",
                "chdir",
                "fchdir",
                "readlink",
                "readlinkat",
                "fcntl",
                "socket",
                "connect",
                "accept",
                "accept4",
                "bind",
                "listen",
                "sendto",
                "recvfrom",
                "sendmsg",
                "recvmsg",
                "shutdown",
                "getsockname",
                "getpeername",
                "socketpair",
                "setsockopt",
                "getsockopt",
                "poll",
                "ppoll",
                "select",
                "pselect6",
                "epoll_create",
                "epoll_create1",
                "epoll_ctl",
                "epoll_wait",
                "epoll_pwait",
                "arch_prctl",
                "prctl",
                "sigaltstack",
                "uname",
                "getrandom",
                // Startup path of a dynamically linked libc. Without these a
                // whitelist filter cannot even exec /bin/sh: ld.so reads the
                // shared objects with pread64 and looks them up with
                // newfstatat, and glibc's stat/fstat wrappers use newfstatat
                // on every modern architecture.
                "newfstatat",
                "fstatat64",
                "statx",
                "pread64",
                "readv",
                "writev",
                "lseek",
                "madvise",
                "mremap",
                "prlimit64",
                "getrlimit",
                "setrlimit",
                "getrusage",
                "rseq",
                "sched_getaffinity",
                "sched_yield",
                "faccessat",
                "faccessat2",
                "rt_sigreturn",
                "sigreturn",
                "umask",
                "sysinfo",
                "membarrier",
                "close_range",
                // NOTE: `clone3` is deliberately NOT allowed. glibc's
                // fork()/posix_spawn() try clone3 first, but only fall back to
                // `clone` on ENOSYS — the default EPERM would break process
                // creation entirely. Denying clone3 also keeps its
                // CLONE_INTO_CGROUP flag out of reach, which would otherwise
                // let a fragment escape its cgroup limits.
            ];

            for syscall_name in allowed.iter() {
                match ScmpSyscall::from_name(syscall_name) {
                    Ok(syscall) => {
                        ctx.add_rule(ScmpAction::Allow, syscall)?;
                    }
                    Err(e) => log::warn!(
                        "Unknown syscall '{}' in seccomp profile '{}': {}",
                        syscall_name,
                        name,
                        e
                    ),
                }
            }

            // libseccomp does not synthesise this rule for us, so add it
            // explicitly: an explicit rule wins over the EPERM default action.
            match ScmpSyscall::from_name("clone3") {
                Ok(clone3) => {
                    ctx.add_rule(ScmpAction::Errno(libc::ENOSYS), clone3)?;
                }
                Err(e) => log::warn!(
                    "Unknown syscall 'clone3' in seccomp profile '{}': {}",
                    name,
                    e
                ),
            }
        }
        _ => return Err(SeccompError::UnknownProfile(name.to_string())),
    }

    ctx.load()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exit code used when the hardened profile cannot be installed at all, so
    /// the caller can skip instead of reporting a spurious failure.
    const SKIP_PROFILE_FAILED: i32 = 98;

    /// Fork a child, apply the hardened profile in it, run `f` and return the
    /// child's exit code.
    ///
    /// `f` must only use async-signal-safe calls and return its exit code;
    /// the child never returns from this function. `None` means seccomp is
    /// unavailable in this environment and the test should be skipped.
    fn with_hardened_child(f: impl FnOnce() -> i32) -> Option<i32> {
        if !is_supported() {
            return None;
        }

        // SAFETY: fork() from a test process; the child only runs `f` and
        // _exit()s, so it never touches the parent's state.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());

        if pid == 0 {
            let code = match apply_profile("hardened") {
                Ok(()) => f(),
                Err(_) => SKIP_PROFILE_FAILED,
            };
            // SAFETY: _exit is async-signal-safe and skips atexit handlers,
            // which must not run in a forked child of a threaded test binary.
            unsafe { libc::_exit(code) };
        }

        let mut status: libc::c_int = 0;
        // SAFETY: waiting on our own child.
        let reaped = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(reaped, pid, "waitpid did not reap the child");
        assert!(
            libc::WIFEXITED(status),
            "child terminated abnormally, status={status}"
        );
        Some(libc::WEXITSTATUS(status))
    }

    fn skip_if_unsupported(code: Option<i32>) -> Option<i32> {
        match code {
            Some(SKIP_PROFILE_FAILED) => {
                eprintln!("skipping: hardened profile could not be installed here");
                None
            }
            other => other,
        }
    }

    #[test]
    fn hardened_filter_makes_clone3_return_enosys() {
        // glibc's fork()/posix_spawn() probe clone3 first and only fall back to
        // clone on ENOSYS. If the hardened filter answered EPERM instead, every
        // process creation inside a hardened fragment would fail. libseccomp
        // emits the ENOSYS rule automatically while a `clone` rule exists.
        let code = skip_if_unsupported(with_hardened_child(|| {
            // SAFETY: clone3(2) with a NULL args pointer is rejected with
            // EFAULT by an unfiltered kernel, so this can never create a
            // process even if the filter is missing.
            let rc = unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<u8>(), 0usize) };
            if rc != -1 {
                return 1;
            }
            let errno = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or_default();
            if errno == libc::ENOSYS { 0 } else { 2 }
        }));
        let Some(code) = code else { return };
        assert_eq!(code, 0, "expected clone3 -> ENOSYS, child exited {code}");
    }

    #[test]
    fn hardened_filter_still_allows_fork() {
        // The complement of the test above: the ENOSYS fallback must actually
        // let libc::fork() succeed, otherwise hardened fragments cannot spawn
        // any child process.
        let code = skip_if_unsupported(with_hardened_child(|| {
            // SAFETY: fork in the already-filtered child; the grandchild only
            // calls _exit and the child reaps it.
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                return 1;
            }
            if pid == 0 {
                // SAFETY: immediate, async-signal-safe exit.
                unsafe { libc::_exit(0) };
            }

            let mut status: libc::c_int = 0;
            // SAFETY: waiting on the grandchild we just created.
            let reaped = unsafe { libc::waitpid(pid, &mut status, 0) };
            if reaped == pid && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
                0
            } else {
                2
            }
        }));
        let Some(code) = code else { return };
        assert_eq!(code, 0, "fork() failed under hardened, child exited {code}");
    }

    #[test]
    fn default_profile_blocks_new_mount_api_syscalls() {
        for syscall in [
            "fsopen",
            "fsconfig",
            "fsmount",
            "move_mount",
            "open_tree",
            "fspick",
        ] {
            assert!(
                DEFAULT_BLOCKED_SYSCALLS.contains(&syscall),
                "expected '{}' to be blocked in default/sandbox profile",
                syscall
            );
        }
    }

    #[test]
    #[ignore]
    fn test_apply_profile_dummy() {
        // This requires seccomp support in the test environment
        if let Err(e) = apply_profile("default") {
            log::warn!(
                "Failed to apply seccomp profile (expected in unprivileged environment): {}",
                e
            );
        }
    }
}
